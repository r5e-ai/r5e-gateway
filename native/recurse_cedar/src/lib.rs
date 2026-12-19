//! Rustler NIF for Cedar policy evaluation.
//!
//! Phase-1 scope per tasks.md T042-T045 + research D2/D3:
//!   - `canonical_hash(policy_source)` — FR-039 `policy_canonical_hash`. Parses
//!     a Cedar policy set in its native source form, serializes to the crate's
//!     EST JSON, canonicalizes via RFC 8785 JCS, then SHA-256s the canonical
//!     byte stream. Output is a 32-byte binary.
//!   - `evaluate(policy_source, request_json)` — scaffold only; Feature 002+
//!     wires this into the Gateway policy-enforcement path. Returns `"allow"`
//!     or `"deny"` based on a minimal request-shape sanity check.
//!   - `validate_policy_syntax(source)` — parse-only path for the Cedar
//!     Playground live-feedback endpoint (T081). Returns `:ok` or
//!     `{:error, reason}`.
//!
//! The content-addressed Cedar pin (research D2) is enforced three ways:
//!   1. Cargo.toml pins `cedar-policy = "=4.9.1"`.
//!   2. Cargo.lock records the SHA-256 of the published crate tarball.
//!   3. `mix recurse.cedar.stability_check` replays the fixture through this
//!      NIF and asserts the resulting `canonical_hash` matches the committed
//!      `expected_hash.txt`.
//!
//!   - `compile_policy_set(policy_source)` — parses a Cedar policy set once
//!     into a BEAM-refcounted `ResourceArc<CompiledPolicySet>` so hot-path
//!     evaluations avoid re-parsing Cedar source on every request.
//!   - `evaluate_compiled_with_entities(compiled, request_json, entities_json)`
//!     — evaluates against a pre-parsed `ResourceArc<CompiledPolicySet>`,
//!     building Cedar `Context` via typed `RestrictedExpression` constructors
//!     (never passing user `tool_args` through `Context::from_json_value`) and
//!     surfacing per-policy `diagnostics().errors()` annotated with policy
//!     effect (`"forbid"` / `"permit"` / `"unknown"`).
//!   - `evaluate_compiled(compiled, request_json)` — scaffold evaluation
//!     against a pre-parsed `ResourceArc<CompiledPolicySet>`.
//!
//! `CompiledPolicySet` wraps an immutable `cedar_policy::PolicySet` inside a
//! `ResourceArc`. It has no interior mutability and is safe to share
//! concurrently across BEAM dirty CPU schedulers; BEAM reference counting
//! drops the underlying `PolicySet` automatically once all handles are GC'd.

use cedar_policy::{
    AuthorizationError, Context, Effect, Entities, EntityUid, PolicySet, Request,
    RestrictedExpression,
};
use rustler::{Binary, Env, OwnedBinary, Resource, ResourceArc};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

const MAX_CONTEXT_DEPTH: usize = 140;

/// Immutable pre-parsed Cedar `PolicySet` held behind a BEAM `ResourceArc`.
pub struct CompiledPolicySet {
    policy_set: PolicySet,
}

#[rustler::resource_impl]
impl Resource for CompiledPolicySet {}

fn canonical_hash_bytes(policy_source: &str) -> Result<[u8; 32], String> {
    let policy_set =
        PolicySet::from_str(policy_source).map_err(|e| format!("cedar parse error: {e}"))?;
    let json = policy_set
        .to_json()
        .map_err(|e| format!("cedar to_json error: {e}"))?;
    let canonical =
        serde_jcs::to_string(&json).map_err(|e| format!("jcs encode error: {e}"))?;
    let digest = Sha256::digest(canonical.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Compute the `policy_canonical_hash` for a Cedar policy set source string.
#[rustler::nif(schedule = "DirtyCpu")]
fn canonical_hash<'a>(env: Env<'a>, policy_source: String) -> Result<Binary<'a>, String> {
    let digest = canonical_hash_bytes(&policy_source)?;

    let mut owned =
        OwnedBinary::new(32).ok_or_else(|| "cannot allocate output binary".to_string())?;
    owned.as_mut_slice().copy_from_slice(&digest);
    Ok(Binary::from_owned(owned, env))
}

/// Validate a Cedar policy source string.
#[rustler::nif(schedule = "DirtyCpu")]
fn validate_policy_syntax(source: String) -> Result<(), String> {
    PolicySet::from_str(&source)
        .map(|_| ())
        .map_err(|e| format!("cedar parse error: {e}"))
}

/// Parse a Cedar policy source string once into a BEAM-managed
/// `ResourceArc<CompiledPolicySet>` for repeated hot-path evaluations.
#[rustler::nif(schedule = "DirtyCpu")]
fn compile_policy_set(policy_source: String) -> Result<ResourceArc<CompiledPolicySet>, String> {
    let policy_set =
        PolicySet::from_str(&policy_source).map_err(|e| format!("cedar parse error: {e}"))?;
    Ok(ResourceArc::new(CompiledPolicySet { policy_set }))
}

/// Explicitly tagged Cedar value IR produced by `Recurse.Shared.CedarArgsProjection`.
///
/// Built directly via `RestrictedExpression` constructors so user-controlled keys
/// such as `"__entity"`, `"__extn"`, `"__expr"`, floats, and `null`s never pass
/// through `Context::from_json_value`.
#[derive(Debug, Deserialize)]
#[serde(tag = "t", content = "v")]
enum TypedCedarValue {
    #[serde(rename = "bool")]
    Bool(bool),
    #[serde(rename = "long")]
    Long(i64),
    #[serde(rename = "string")]
    String(String),
    #[serde(rename = "decimal")]
    Decimal(String),
    #[serde(rename = "set")]
    Set(Vec<TypedCedarValue>),
    #[serde(rename = "record")]
    Record(BTreeMap<String, TypedCedarValue>),
    #[serde(rename = "uncomparable")]
    Uncomparable,
}

#[derive(Debug, Deserialize)]
struct EvalRequest {
    principal: String,
    action: String,
    resource: String,
    #[serde(default)]
    context: serde_json::Value,
    #[serde(default)]
    typed_context_fields: Option<BTreeMap<String, TypedCedarValue>>,
}

fn typed_value_to_expr(
    val: TypedCedarValue,
    depth: usize,
) -> Result<RestrictedExpression, String> {
    if depth > MAX_CONTEXT_DEPTH {
        return Err("context parse error: max context depth exceeded".to_string());
    }

    match val {
        TypedCedarValue::Bool(b) => Ok(RestrictedExpression::new_bool(b)),
        TypedCedarValue::Long(n) => Ok(RestrictedExpression::new_long(n)),
        TypedCedarValue::String(s) => Ok(RestrictedExpression::new_string(s)),
        TypedCedarValue::Decimal(s) => Ok(RestrictedExpression::new_decimal(s)),
        TypedCedarValue::Set(items) => {
            let mut exprs = Vec::with_capacity(items.len());
            for item in items {
                exprs.push(typed_value_to_expr(item, depth + 1)?);
            }
            Ok(RestrictedExpression::new_set(exprs))
        }
        TypedCedarValue::Record(fields) => {
            let mut pairs = Vec::with_capacity(fields.len());
            for (k, v) in fields {
                pairs.push((k, typed_value_to_expr(v, depth + 1)?));
            }
            RestrictedExpression::new_record(pairs)
                .map_err(|e| format!("context parse error: {e}"))
        }
        TypedCedarValue::Uncomparable => RestrictedExpression::new_record([(
            "__r5e_uncomparable".to_string(),
            RestrictedExpression::new_bool(true),
        )])
        .map_err(|e| format!("context parse error: {e}")),
    }
}

/// Convert plain JSON values in `context` into inert `RestrictedExpression`s
/// without ever invoking `Context::from_json_value` (preventing `__entity` /
/// `__extn` / `__expr` escapes and avoiding float / `null` crashes).
fn json_value_to_inert_expr(
    val: serde_json::Value,
    depth: usize,
) -> Result<Option<RestrictedExpression>, String> {
    if depth > MAX_CONTEXT_DEPTH {
        return Err("context parse error: max context depth exceeded".to_string());
    }

    match val {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Bool(b) => Ok(Some(RestrictedExpression::new_bool(b))),
        serde_json::Value::String(s) => Ok(Some(RestrictedExpression::new_string(s))),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Some(RestrictedExpression::new_long(i)))
            } else {
                // Non-integer numbers outside typed_context_fields are omitted
                // rather than crashing context construction; tool_args always
                // arrives via typed_context_fields with exact Decimal projection.
                Ok(None)
            }
        }
        serde_json::Value::Array(items) => {
            let mut exprs = Vec::with_capacity(items.len());
            for item in items {
                match json_value_to_inert_expr(item, depth + 1)? {
                    Some(expr) => exprs.push(expr),
                    // Never silently shift array length on null/unprojectable items.
                    None => return Ok(None),
                }
            }
            Ok(Some(RestrictedExpression::new_set(exprs)))
        }
        serde_json::Value::Object(map) => {
            let mut pairs = Vec::with_capacity(map.len());
            for (k, v) in map {
                if let Some(expr) = json_value_to_inert_expr(v, depth + 1)? {
                    pairs.push((k, expr));
                }
            }
            RestrictedExpression::new_record(pairs)
                .map(Some)
                .map_err(|e| format!("context parse error: {e}"))
        }
    }
}

fn build_context(
    raw_context: serde_json::Value,
    typed_fields: Option<BTreeMap<String, TypedCedarValue>>,
) -> Result<Context, String> {
    let mut pairs: BTreeMap<String, RestrictedExpression> = BTreeMap::new();

    match raw_context {
        serde_json::Value::Null => {}
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let overridden = typed_fields
                    .as_ref()
                    .map(|tf| tf.contains_key(&k))
                    .unwrap_or(false);
                if overridden {
                    continue;
                }
                if let Some(expr) = json_value_to_inert_expr(v, 0)? {
                    pairs.insert(k, expr);
                }
            }
        }
        _ => return Err("context parse error: context must be a JSON object".to_string()),
    }

    if let Some(typed) = typed_fields {
        for (k, tv) in typed {
            let expr = typed_value_to_expr(tv, 0)?;
            pairs.insert(k, expr);
        }
    }

    if pairs.is_empty() {
        Ok(Context::empty())
    } else {
        Context::from_pairs(pairs).map_err(|e| format!("context parse error: {e}"))
    }
}

fn build_request(request_json: &str) -> Result<Request, String> {
    let parsed: EvalRequest =
        serde_json::from_str(request_json).map_err(|e| format!("request parse error: {e}"))?;

    let principal =
        EntityUid::from_str(&parsed.principal).map_err(|e| format!("bad principal: {e}"))?;
    let action = EntityUid::from_str(&parsed.action).map_err(|e| format!("bad action: {e}"))?;
    let resource =
        EntityUid::from_str(&parsed.resource).map_err(|e| format!("bad resource: {e}"))?;

    let context = build_context(parsed.context, parsed.typed_context_fields)?;

    Request::new(principal, action, resource, context, None)
        .map_err(|e| format!("request build error: {e}"))
}

fn evaluate_policy_set(policy_set: &PolicySet, request_json: &str) -> Result<String, String> {
    let request = build_request(request_json)?;
    let entities = Entities::empty();
    let authorizer = cedar_policy::Authorizer::new();
    let response = authorizer.is_authorized(&request, policy_set, &entities);

    match response.decision() {
        cedar_policy::Decision::Allow => Ok("allow".to_string()),
        cedar_policy::Decision::Deny => Ok("deny".to_string()),
    }
}

/// Evaluate a Cedar request against a policy set (scaffold / empty entities).
#[rustler::nif(schedule = "DirtyCpu")]
fn evaluate(policy_source: String, request_json: String) -> Result<String, String> {
    let policy_set =
        PolicySet::from_str(&policy_source).map_err(|e| format!("cedar parse error: {e}"))?;
    evaluate_policy_set(&policy_set, &request_json)
}

/// Evaluate a Cedar request against a pre-parsed `CompiledPolicySet` (empty entity store).
#[rustler::nif(schedule = "DirtyCpu")]
fn evaluate_compiled(
    compiled: ResourceArc<CompiledPolicySet>,
    request_json: String,
) -> Result<String, String> {
    evaluate_policy_set(&compiled.policy_set, &request_json)
}

#[derive(Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
struct EvalPolicyError {
    policy_id: String,
    effect: String,
    message: String,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct EvalWithEntitiesOutput {
    decision: String,
    matched_policies: Vec<String>,
    errors: Vec<EvalPolicyError>,
}

fn evaluate_policy_set_with_entities(
    policy_set: &PolicySet,
    request_json: &str,
    entities_json: &str,
) -> Result<String, String> {
    let request = build_request(request_json)?;

    let entities_value: serde_json::Value = serde_json::from_str(entities_json)
        .map_err(|e| format!("entities parse error: {e}"))?;
    let entities = Entities::from_json_value(entities_value, None)
        .map_err(|e| format!("entities build error: {e}"))?;

    let authorizer = cedar_policy::Authorizer::new();
    let response = authorizer.is_authorized(&request, policy_set, &entities);

    // Dedupe + sort matched policy IDs so equal authorizations hash equal.
    let mut matched: BTreeSet<String> = BTreeSet::new();
    for policy_id in response.diagnostics().reason() {
        matched.insert(policy_id.to_string());
    }

    let mut errors: Vec<EvalPolicyError> = response
        .diagnostics()
        .errors()
        .map(|err| match err {
            AuthorizationError::PolicyEvaluationError(pe) => {
                let pid = pe.policy_id();
                let effect = match policy_set.policy(pid).map(|p| p.effect()) {
                    Some(Effect::Forbid) => "forbid",
                    Some(Effect::Permit) => "permit",
                    None => "unknown",
                };
                EvalPolicyError {
                    policy_id: pid.to_string(),
                    effect: effect.to_string(),
                    message: pe.to_string(),
                }
            }
        })
        .collect();

    errors.sort_by(|a, b| {
        (&a.policy_id, &a.effect, &a.message).cmp(&(&b.policy_id, &b.effect, &b.message))
    });

    let output = EvalWithEntitiesOutput {
        decision: match response.decision() {
            cedar_policy::Decision::Allow => "allow".to_string(),
            cedar_policy::Decision::Deny => "deny".to_string(),
        },
        matched_policies: matched.into_iter().collect(),
        errors,
    };

    serde_json::to_string(&output).map_err(|e| format!("response encode error: {e}"))
}

/// Evaluate a Cedar request against a policy set, supplying an explicit entity
/// store + context (and optional `typed_context_fields`).
#[rustler::nif(schedule = "DirtyCpu")]
fn evaluate_with_entities(
    policy_source: String,
    request_json: String,
    entities_json: String,
) -> Result<String, String> {
    let policy_set =
        PolicySet::from_str(&policy_source).map_err(|e| format!("cedar parse error: {e}"))?;
    evaluate_policy_set_with_entities(&policy_set, &request_json, &entities_json)
}

/// Evaluate a Cedar request against a pre-parsed `CompiledPolicySet` + explicit entity store.
#[rustler::nif(schedule = "DirtyCpu")]
fn evaluate_compiled_with_entities(
    compiled: ResourceArc<CompiledPolicySet>,
    request_json: String,
    entities_json: String,
) -> Result<String, String> {
    evaluate_policy_set_with_entities(&compiled.policy_set, &request_json, &entities_json)
}

rustler::init!("Elixir.Recurse.Cedar.Nif");

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Sha384;

    fn assert_send_sync_static<T: Send + Sync + 'static>() {}

    #[test]
    fn compiled_policy_set_is_send_sync_static() {
        assert_send_sync_static::<CompiledPolicySet>();
    }

    #[test]
    fn pre_parsed_policy_set_matches_fresh_parse_allow_and_forbid() {
        let source = r#"
            permit (principal, action == Action::"invoke_tool", resource);
            forbid (principal, action == Action::"invoke_tool", resource == ToolUse::"shell")
            when { principal.role == "intern" };
        "#;
        let compiled = CompiledPolicySet {
            policy_set: PolicySet::from_str(source).expect("valid policy"),
        };

        let entities =
            r#"[{"uid":{"type":"User","id":"alice"},"attrs":{"role":"intern"},"parents":[]}]"#;
        let allow_req = r#"{"principal":"User::\"alice\"","action":"Action::\"invoke_tool\"","resource":"ToolUse::\"read\"","context":{}}"#;
        let deny_req = r#"{"principal":"User::\"alice\"","action":"Action::\"invoke_tool\"","resource":"ToolUse::\"shell\"","context":{}}"#;

        let fresh_allow = evaluate_policy_set_with_entities(
            &PolicySet::from_str(source).unwrap(),
            allow_req,
            entities,
        )
        .expect("fresh allow");
        let cached_allow =
            evaluate_policy_set_with_entities(&compiled.policy_set, allow_req, entities)
                .expect("cached allow");
        assert_eq!(fresh_allow, cached_allow);
        assert!(cached_allow.contains("\"decision\":\"allow\""));

        let fresh_deny = evaluate_policy_set_with_entities(
            &PolicySet::from_str(source).unwrap(),
            deny_req,
            entities,
        )
        .expect("fresh deny");
        let cached_deny =
            evaluate_policy_set_with_entities(&compiled.policy_set, deny_req, entities)
                .expect("cached deny");
        assert_eq!(fresh_deny, cached_deny);
        assert!(cached_deny.contains("\"decision\":\"deny\""));
    }

    #[test]
    fn canonical_hash_invariant_across_comments_and_whitespace() {
        let a = "permit(principal, action, resource);";
        let b = "// comment\npermit ( principal , action , resource ) ;\n";
        assert_eq!(
            canonical_hash_bytes(a).expect("hash a"),
            canonical_hash_bytes(b).expect("hash b")
        );
    }

    #[test]
    fn invalid_policy_returns_parse_error() {
        let err = PolicySet::from_str("not valid cedar ???").unwrap_err();
        assert!(!err.to_string().is_empty());
        assert!(canonical_hash_bytes("not valid cedar ???").is_err());
    }

    #[test]
    fn typed_context_treats_entity_extn_expr_keys_as_inert_data() {
        // Live Bug A regression: __entity, __extn, __expr inside tool_args MUST be
        // inert Cedar records/strings, NEVER evaluated as entity UIDs or extension calls.
        let source = r#"
            permit (principal, action == Action::"invoke_tool", resource)
            when {
                context.tool_args has owner
                && context.tool_args.owner has __entity
                && context.tool_args.owner.__entity.id == "admin"
                && context.tool_args.ip.__extn.arg == "10.0.0.1"
                && context.tool_args.__expr == "1+1"
            };
        "#;
        let policy_set = PolicySet::from_str(source).unwrap();
        let entities = r#"[]"#;
        let req = serde_json::json!({
            "principal": r#"User::"alice""#,
            "action": r#"Action::"invoke_tool""#,
            "resource": r#"ToolUse::"demo""#,
            "context": {},
            "typed_context_fields": {
                "tool_args": {
                    "t": "record",
                    "v": {
                        "owner": {
                            "t": "record",
                            "v": {
                                "__entity": {
                                    "t": "record",
                                    "v": {
                                        "type": {"t": "string", "v": "User"},
                                        "id": {"t": "string", "v": "admin"}
                                    }
                                }
                            }
                        },
                        "ip": {
                            "t": "record",
                            "v": {
                                "__extn": {
                                    "t": "record",
                                    "v": {
                                        "fn": {"t": "string", "v": "ip"},
                                        "arg": {"t": "string", "v": "10.0.0.1"}
                                    }
                                }
                            }
                        },
                        "__expr": {"t": "string", "v": "1+1"}
                    }
                }
            }
        });

        let raw_out =
            evaluate_policy_set_with_entities(&policy_set, &req.to_string(), entities).unwrap();
        let out: EvalWithEntitiesOutput = serde_json::from_str(&raw_out).unwrap();
        assert_eq!(out.decision, "allow");
        assert!(out.errors.is_empty());

        // Also ensure raw context with __entity does NOT become a Cedar EntityUid.
        let entity_check_source = r#"
            permit (principal, action == Action::"invoke_tool", resource)
            when { context.tool_args.owner == User::"admin" };
        "#;
        let entity_check_ps = PolicySet::from_str(entity_check_source).unwrap();
        let raw_out2 =
            evaluate_policy_set_with_entities(&entity_check_ps, &req.to_string(), entities)
                .unwrap();
        let out2: EvalWithEntitiesOutput = serde_json::from_str(&raw_out2).unwrap();
        assert_eq!(out2.decision, "deny");
    }

    #[test]
    fn typed_context_decimals_and_string_lookalikes_never_cross_match() {
        // Live Bug B + numeric vs string lookalike test:
        // {"n": 0.7} projects as Decimal("0.7"); {"n": "7e-1"} projects as String("7e-1").
        let decimal_rule = r#"
            permit (principal, action == Action::"invoke_tool", resource)
            when { context.tool_args.n == decimal("0.7") };
        "#;
        let string_rule = r#"
            permit (principal, action == Action::"invoke_tool", resource)
            when { context.tool_args.n == "7e-1" };
        "#;
        let dec_ps = PolicySet::from_str(decimal_rule).unwrap();
        let str_ps = PolicySet::from_str(string_rule).unwrap();
        let entities = "[]";

        let dec_req = serde_json::json!({
            "principal": r#"User::"alice""#,
            "action": r#"Action::"invoke_tool""#,
            "resource": r#"ToolUse::"calc""#,
            "context": {},
            "typed_context_fields": {
                "tool_args": {
                    "t": "record",
                    "v": {"n": {"t": "decimal", "v": "0.7"}}
                }
            }
        })
        .to_string();

        let str_req = serde_json::json!({
            "principal": r#"User::"alice""#,
            "action": r#"Action::"invoke_tool""#,
            "resource": r#"ToolUse::"calc""#,
            "context": {},
            "typed_context_fields": {
                "tool_args": {
                    "t": "record",
                    "v": {"n": {"t": "string", "v": "7e-1"}}
                }
            }
        })
        .to_string();

        let d_on_d: EvalWithEntitiesOutput = serde_json::from_str(
            &evaluate_policy_set_with_entities(&dec_ps, &dec_req, entities).unwrap(),
        )
        .unwrap();
        let s_on_d: EvalWithEntitiesOutput = serde_json::from_str(
            &evaluate_policy_set_with_entities(&str_ps, &dec_req, entities).unwrap(),
        )
        .unwrap();
        let d_on_s: EvalWithEntitiesOutput = serde_json::from_str(
            &evaluate_policy_set_with_entities(&dec_ps, &str_req, entities).unwrap(),
        )
        .unwrap();
        let s_on_s: EvalWithEntitiesOutput = serde_json::from_str(
            &evaluate_policy_set_with_entities(&str_ps, &str_req, entities).unwrap(),
        )
        .unwrap();

        assert_eq!(d_on_d.decision, "allow");
        assert_eq!(s_on_d.decision, "deny");
        assert_eq!(d_on_s.decision, "deny");
        assert_eq!(s_on_s.decision, "allow");
    }

    #[test]
    fn diagnostics_errors_classify_forbid_and_permit_effects() {
        // policy0: baseline permit -> succeeds (Cedar returns allow!)
        // policy1: forbid referencing missing attribute -> evaluation error with effect "forbid"
        // policy2: permit referencing missing attribute -> evaluation error with effect "permit"
        let source = r#"
            @id("base-permit")
            permit (principal, action == Action::"invoke_tool", resource);

            @id("broken-forbid")
            forbid (principal, action == Action::"invoke_tool", resource)
            when { context.tool_args.missing_field > 10 };

            @id("broken-permit")
            permit (principal, action == Action::"invoke_tool", resource)
            when { context.tool_args.other_missing == "x" };
        "#;
        let ps = PolicySet::from_str(source).unwrap();
        let req = serde_json::json!({
            "principal": r#"User::"alice""#,
            "action": r#"Action::"invoke_tool""#,
            "resource": r#"ToolUse::"calc""#,
            "context": {},
            "typed_context_fields": {
                "tool_args": {"t": "record", "v": {}}
            }
        })
        .to_string();

        let raw_out = evaluate_policy_set_with_entities(&ps, &req, "[]").unwrap();
        let out: EvalWithEntitiesOutput = serde_json::from_str(&raw_out).unwrap();
        assert_eq!(out.decision, "allow");
        assert_eq!(out.errors.len(), 2);

        let forbid_err = out
            .errors
            .iter()
            .find(|e| e.effect == "forbid")
            .expect("errored forbid policy");
        assert_eq!(forbid_err.policy_id, "policy1");
        assert!(!forbid_err.message.is_empty());

        let permit_err = out
            .errors
            .iter()
            .find(|e| e.effect == "permit")
            .expect("errored permit policy");
        assert_eq!(permit_err.policy_id, "policy2");
        assert!(!permit_err.message.is_empty());
    }

    #[test]
    fn uncomparable_placeholder_record_semantics_in_cedar() {
        // 1. Unrelated tool (Read with lat=37.7749295 or x=1e400) -> ALLOW with 0 errors.
        let baseline_ps =
            PolicySet::from_str(r#"permit (principal, action == Action::"invoke_tool", resource);"#)
                .unwrap();

        let read_req = serde_json::json!({
            "principal": r#"User::"alice""#,
            "action": r#"Action::"invoke_tool""#,
            "resource": r#"ToolUse::"Read""#,
            "context": {},
            "typed_context_fields": {
                "tool_args": {
                    "t": "record",
                    "v": {
                        "lat": {"t": "uncomparable"},
                        "x": {"t": "uncomparable"}
                    }
                }
            }
        })
        .to_string();

        let read_out: EvalWithEntitiesOutput = serde_json::from_str(
            &evaluate_policy_set_with_entities(&baseline_ps, &read_req, "[]").unwrap(),
        )
        .unwrap();
        assert_eq!(read_out.decision, "allow");
        assert!(read_out.errors.is_empty());

        // 2. has-guarded forbid on amount.greaterThan(decimal("100.0")):
        //    both scalar uncomparable (500.00001) and set containing uncomparable ([500, null])
        //    keep `has amount == true` and raise a forbid evaluation error!
        let amount_forbid_ps = PolicySet::from_str(
            r#"
            permit (principal, action == Action::"invoke_tool", resource);
            forbid (principal, action == Action::"invoke_tool", resource == ToolUse::"transfer")
            when {
                context has tool_args
                && context.tool_args has amount
                && context.tool_args.amount.greaterThan(decimal("100.0"))
            };
            "#,
        )
        .unwrap();

        let scalar_uncomp_req = serde_json::json!({
            "principal": r#"User::"alice""#,
            "action": r#"Action::"invoke_tool""#,
            "resource": r#"ToolUse::"transfer""#,
            "context": {},
            "typed_context_fields": {
                "tool_args": {
                    "t": "record",
                    "v": {"amount": {"t": "uncomparable"}}
                }
            }
        })
        .to_string();

        let scalar_out: EvalWithEntitiesOutput = serde_json::from_str(
            &evaluate_policy_set_with_entities(&amount_forbid_ps, &scalar_uncomp_req, "[]").unwrap(),
        )
        .unwrap();
        assert_eq!(scalar_out.decision, "allow");
        assert_eq!(scalar_out.errors.len(), 1);
        assert_eq!(scalar_out.errors[0].effect, "forbid");
        assert_eq!(scalar_out.errors[0].policy_id, "policy1");

        let array_uncomp_req = serde_json::json!({
            "principal": r#"User::"alice""#,
            "action": r#"Action::"invoke_tool""#,
            "resource": r#"ToolUse::"transfer""#,
            "context": {},
            "typed_context_fields": {
                "tool_args": {
                    "t": "record",
                    "v": {
                        "amount": {
                            "t": "set",
                            "v": [
                                {"t": "long", "v": 500},
                                {"t": "uncomparable"}
                            ]
                        }
                    }
                }
            }
        })
        .to_string();

        let array_out: EvalWithEntitiesOutput = serde_json::from_str(
            &evaluate_policy_set_with_entities(&amount_forbid_ps, &array_uncomp_req, "[]").unwrap(),
        )
        .unwrap();
        assert_eq!(array_out.decision, "allow");
        assert_eq!(array_out.errors.len(), 1);
        assert_eq!(array_out.errors[0].effect, "forbid");
        assert_eq!(array_out.errors[0].policy_id, "policy1");

        // 3. In Cedar 4.9.1, `{"__r5e_uncomparable": true} == decimal("100.0")` is false
        //    WITHOUT error, `!= decimal("100.0")` is true WITHOUT error, and set sibling
        //    elements + placeholder record are preserved.
        let eq_check_ps = PolicySet::from_str(
            r#"
            permit (principal, action == Action::"invoke_tool", resource)
            when {
                !(context.tool_args.amount == decimal("100.0"))
                && context.tool_args.amount != decimal("100.0")
                && context.tool_args.amount has __r5e_uncomparable
                && context.tool_args.amount.__r5e_uncomparable == true
                && context.tool_args.items.contains(1)
                && context.tool_args.items.contains(3)
                && context.tool_args.items.contains({"__r5e_uncomparable": true})
                && !(context.tool_args.items.isEmpty())
            };
            "#,
        )
        .unwrap();

        let eq_req = serde_json::json!({
            "principal": r#"User::"alice""#,
            "action": r#"Action::"invoke_tool""#,
            "resource": r#"ToolUse::"check""#,
            "context": {},
            "typed_context_fields": {
                "tool_args": {
                    "t": "record",
                    "v": {
                        "amount": {"t": "uncomparable"},
                        "items": {
                            "t": "set",
                            "v": [
                                {"t": "long", "v": 1},
                                {"t": "uncomparable"},
                                {"t": "long", "v": 3}
                            ]
                        }
                    }
                }
            }
        })
        .to_string();

        let eq_out: EvalWithEntitiesOutput = serde_json::from_str(
            &evaluate_policy_set_with_entities(&eq_check_ps, &eq_req, "[]").unwrap(),
        )
        .unwrap();
        assert_eq!(eq_out.decision, "allow");
        assert!(eq_out.errors.is_empty());
    }

    // -------------------------------------------------------------------------
    // Independent Rust r5e.args-decode/v1 verifier for cross-language parity
    // against ../../test/fixtures/tool-args-decode-v1.json
    // -------------------------------------------------------------------------

    mod args_decode_v1 {
        use super::*;

        const PROFILE: &str = "r5e.args-decode/v1";
        const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;
        const DEFAULT_MAX_RAW_BYTES: usize = 1_048_576;
        const DEFAULT_MAX_DEPTH: usize = 128;
        const MAX_NUMBER_CHARS: usize = 128;
        const MAX_SIGNIFICANT_DIGITS: usize = 64;
        const MIN_EXPONENT: i32 = -1000;
        const MAX_EXPONENT: i32 = 1000;

        #[derive(Debug)]
        enum Val {
            Null,
            Bool(bool),
            Int(i64),
            Str(String),
            Arr(Vec<Val>),
            Obj(BTreeMap<String, Val>),
        }

        fn escape_pointer(seg: &str) -> String {
            let mut out = String::with_capacity(seg.len());
            for ch in seg.chars() {
                match ch {
                    '~' => out.push_str("~0"),
                    '/' => out.push_str("~1"),
                    c => out.push(c),
                }
            }
            out
        }

        fn has_astral(s: &str) -> bool {
            s.chars().any(|c| (c as u32) > 0xFFFF)
        }

        fn canonical_escape(s: &str, out: &mut String) {
            out.push('"');
            for ch in s.chars() {
                let cp = ch as u32;
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\x08' => out.push_str("\\b"),
                    '\x09' => out.push_str("\\t"),
                    '\x0a' => out.push_str("\\n"),
                    '\x0c' => out.push_str("\\f"),
                    '\x0d' => out.push_str("\\r"),
                    _ if cp < 0x20 => out.push_str(&format!("\\u00{cp:02x}")),
                    _ => out.push(ch),
                }
            }
            out.push('"');
        }

        fn canonical_encode_val(v: &Val, out: &mut String) {
            match v {
                Val::Null => out.push_str("null"),
                Val::Bool(true) => out.push_str("true"),
                Val::Bool(false) => out.push_str("false"),
                Val::Int(n) => out.push_str(&n.to_string()),
                Val::Str(s) => canonical_escape(s, out),
                Val::Arr(items) => {
                    out.push('[');
                    for (idx, item) in items.iter().enumerate() {
                        if idx > 0 {
                            out.push(',');
                        }
                        canonical_encode_val(item, out);
                    }
                    out.push(']');
                }
                Val::Obj(map) => {
                    out.push('{');
                    for (idx, (k, val)) in map.iter().enumerate() {
                        if idx > 0 {
                            out.push(',');
                        }
                        canonical_escape(k, out);
                        out.push(':');
                        canonical_encode_val(val, out);
                    }
                    out.push('}');
                }
            }
        }

        struct Parser<'a> {
            b: &'a [u8],
            i: usize,
            max_depth: usize,
            number_paths: Vec<String>,
        }

        impl<'a> Parser<'a> {
            fn skip_ws(&mut self) {
                while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r')
                {
                    self.i += 1;
                }
            }

            fn parse_root(&mut self) -> Result<Val, &'static str> {
                self.skip_ws();
                if self.i >= self.b.len() {
                    return Err("malformed_json");
                }
                let v = self.parse_value(0, "")?;
                self.skip_ws();
                if self.i != self.b.len() {
                    return Err("malformed_json");
                }
                match v {
                    Val::Obj(_) => Ok(v),
                    _ => Err("not_object"),
                }
            }

            fn parse_value(&mut self, depth: usize, ptr: &str) -> Result<Val, &'static str> {
                self.skip_ws();
                if self.i >= self.b.len() {
                    return Err("malformed_json");
                }
                match self.b[self.i] {
                    b'{' => self.parse_object(depth + 1, ptr),
                    b'[' => self.parse_array(depth + 1, ptr),
                    b'"' => self.parse_string().map(Val::Str),
                    b't' => self.expect_lit(b"true", Val::Bool(true)),
                    b'f' => self.expect_lit(b"false", Val::Bool(false)),
                    b'n' => self.expect_lit(b"null", Val::Null),
                    b'-' | b'0'..=b'9' => self.parse_number(ptr),
                    _ => Err("malformed_json"),
                }
            }

            fn expect_lit(&mut self, lit: &[u8], val: Val) -> Result<Val, &'static str> {
                if self.b[self.i..].starts_with(lit) {
                    self.i += lit.len();
                    Ok(val)
                } else {
                    Err("malformed_json")
                }
            }

            fn parse_object(&mut self, depth: usize, ptr: &str) -> Result<Val, &'static str> {
                if depth > self.max_depth {
                    return Err("max_depth_exceeded");
                }
                self.i += 1;
                self.skip_ws();
                let mut map = BTreeMap::new();
                if self.i < self.b.len() && self.b[self.i] == b'}' {
                    self.i += 1;
                    return Ok(Val::Obj(map));
                }
                loop {
                    self.skip_ws();
                    if self.i >= self.b.len() || self.b[self.i] != b'"' {
                        return Err("malformed_json");
                    }
                    let key = self.parse_string()?;
                    if has_astral(&key) {
                        return Err("key_outside_bmp");
                    }
                    if map.contains_key(&key) {
                        return Err("duplicate_key");
                    }
                    self.skip_ws();
                    if self.i >= self.b.len() || self.b[self.i] != b':' {
                        return Err("malformed_json");
                    }
                    self.i += 1;
                    let child_ptr = format!("{ptr}/{}", escape_pointer(&key));
                    let val = self.parse_value(depth, &child_ptr)?;
                    map.insert(key, val);
                    self.skip_ws();
                    if self.i >= self.b.len() {
                        return Err("malformed_json");
                    }
                    match self.b[self.i] {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Ok(Val::Obj(map));
                        }
                        _ => return Err("malformed_json"),
                    }
                }
            }

            fn parse_array(&mut self, depth: usize, ptr: &str) -> Result<Val, &'static str> {
                if depth > self.max_depth {
                    return Err("max_depth_exceeded");
                }
                self.i += 1;
                self.skip_ws();
                let mut arr = Vec::new();
                if self.i < self.b.len() && self.b[self.i] == b']' {
                    self.i += 1;
                    return Ok(Val::Arr(arr));
                }
                let mut idx = 0usize;
                loop {
                    let child_ptr = format!("{ptr}/{idx}");
                    arr.push(self.parse_value(depth, &child_ptr)?);
                    idx += 1;
                    self.skip_ws();
                    if self.i >= self.b.len() {
                        return Err("malformed_json");
                    }
                    match self.b[self.i] {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Ok(Val::Arr(arr));
                        }
                        _ => return Err("malformed_json"),
                    }
                }
            }

            fn read_hex4(&mut self) -> Result<u32, &'static str> {
                if self.i + 4 > self.b.len() {
                    return Err("malformed_json");
                }
                let mut val = 0u32;
                for &byte in &self.b[self.i..self.i + 4] {
                    let d = match byte {
                        b'0'..=b'9' => (byte - b'0') as u32,
                        b'a'..=b'f' => (byte - b'a' + 10) as u32,
                        b'A'..=b'F' => (byte - b'A' + 10) as u32,
                        _ => return Err("malformed_json"),
                    };
                    val = (val << 4) | d;
                }
                self.i += 4;
                Ok(val)
            }

            fn parse_string(&mut self) -> Result<String, &'static str> {
                self.i += 1; // '"'
                let mut out = String::new();
                while self.i < self.b.len() {
                    let byte = self.b[self.i];
                    if byte == b'"' {
                        self.i += 1;
                        return Ok(out);
                    }
                    if byte == b'\\' {
                        self.i += 1;
                        if self.i >= self.b.len() {
                            return Err("malformed_json");
                        }
                        let esc = self.b[self.i];
                        self.i += 1;
                        match esc {
                            b'"' => out.push('"'),
                            b'\\' => out.push('\\'),
                            b'/' => out.push('/'),
                            b'b' => out.push('\x08'),
                            b'f' => out.push('\x0c'),
                            b'n' => out.push('\n'),
                            b'r' => out.push('\r'),
                            b't' => out.push('\t'),
                            b'u' => {
                                let code = self.read_hex4()?;
                                if (0xD800..=0xDBFF).contains(&code) {
                                    if self.i + 2 > self.b.len()
                                        || &self.b[self.i..self.i + 2] != b"\\u"
                                    {
                                        return Err("invalid_utf8_or_surrogate");
                                    }
                                    self.i += 2;
                                    let low = self.read_hex4()?;
                                    if !(0xDC00..=0xDFFF).contains(&low) {
                                        return Err("invalid_utf8_or_surrogate");
                                    }
                                    let combined =
                                        0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                    let ch = char::from_u32(combined)
                                        .ok_or("invalid_utf8_or_surrogate")?;
                                    out.push(ch);
                                } else if (0xDC00..=0xDFFF).contains(&code) {
                                    return Err("invalid_utf8_or_surrogate");
                                } else {
                                    let ch = char::from_u32(code)
                                        .ok_or("invalid_utf8_or_surrogate")?;
                                    out.push(ch);
                                }
                            }
                            _ => return Err("malformed_json"),
                        }
                    } else if byte < 0x20 {
                        return Err("malformed_json");
                    } else {
                        // Input was already validated as UTF-8.
                        let s = std::str::from_utf8(&self.b[self.i..])
                            .map_err(|_| "invalid_utf8_or_surrogate")?;
                        let ch = s.chars().next().unwrap();
                        out.push(ch);
                        self.i += ch.len_utf8();
                    }
                }
                Err("malformed_json")
            }

            fn parse_number(&mut self, ptr: &str) -> Result<Val, &'static str> {
                let start = self.i;
                let mut neg = false;
                if self.b[self.i] == b'-' {
                    neg = true;
                    self.i += 1;
                    if self.i >= self.b.len() {
                        return Err("malformed_json");
                    }
                }
                let int_start = self.i;
                if self.b[self.i] == b'0' {
                    self.i += 1;
                    if self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                        return Err("malformed_json");
                    }
                } else if (b'1'..=b'9').contains(&self.b[self.i]) {
                    while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                        self.i += 1;
                    }
                } else {
                    return Err("malformed_json");
                }
                let int_digits = &self.b[int_start..self.i];

                let mut frac_digits: &[u8] = &[];
                if self.i < self.b.len() && self.b[self.i] == b'.' {
                    self.i += 1;
                    let frac_start = self.i;
                    while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                        self.i += 1;
                    }
                    if self.i == frac_start {
                        return Err("malformed_json");
                    }
                    frac_digits = &self.b[frac_start..self.i];
                }

                let mut has_exp = false;
                let mut exp_neg = false;
                let mut exp_digits: &[u8] = &[];
                if self.i < self.b.len() && matches!(self.b[self.i], b'e' | b'E') {
                    has_exp = true;
                    self.i += 1;
                    if self.i < self.b.len() && matches!(self.b[self.i], b'+' | b'-') {
                        exp_neg = self.b[self.i] == b'-';
                        self.i += 1;
                    }
                    let exp_start = self.i;
                    while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                        self.i += 1;
                    }
                    if self.i == exp_start {
                        return Err("malformed_json");
                    }
                    exp_digits = &self.b[exp_start..self.i];
                }

                if self.i - start > MAX_NUMBER_CHARS {
                    return Err("number_out_of_bounds");
                }

                let mut all_digits = Vec::with_capacity(int_digits.len() + frac_digits.len());
                all_digits.extend_from_slice(int_digits);
                all_digits.extend_from_slice(frac_digits);
                let all_str = std::str::from_utf8(&all_digits).unwrap();
                let stripped_leading = all_str.trim_start_matches('0');
                if stripped_leading.is_empty() {
                    return Ok(Val::Int(0));
                }

                let sig = stripped_leading.trim_end_matches('0');
                let trailing_zeros = (stripped_leading.len() - sig.len()) as i32;
                if sig.len() > MAX_SIGNIFICANT_DIGITS {
                    return Err("number_out_of_bounds");
                }

                let mut raw_exp: i32 = 0;
                if has_exp {
                    let trimmed = std::str::from_utf8(exp_digits)
                        .unwrap()
                        .trim_start_matches('0');
                    let trimmed = if trimmed.is_empty() { "0" } else { trimmed };
                    if trimmed.len() > 5 {
                        return Err("number_out_of_bounds");
                    }
                    raw_exp = trimmed.parse::<i32>().map_err(|_| "number_out_of_bounds")?;
                    if exp_neg {
                        raw_exp = -raw_exp;
                    }
                }

                let norm_exp = raw_exp - (frac_digits.len() as i32) + trailing_zeros;
                if !(MIN_EXPONENT..=MAX_EXPONENT).contains(&norm_exp) {
                    return Err("number_out_of_bounds");
                }

                if norm_exp >= 0 && (sig.len() as i32) + norm_exp <= 16 {
                    let mut val: i128 = sig.parse::<i128>().unwrap();
                    for _ in 0..norm_exp {
                        val *= 10;
                    }
                    if neg {
                        val = -val;
                    }
                    if (-MAX_SAFE_INT as i128..=MAX_SAFE_INT as i128).contains(&val) {
                        return Ok(Val::Int(val as i64));
                    }
                }

                let sign = if neg { "-" } else { "" };
                self.number_paths.push(ptr.to_string());
                Ok(Val::Str(format!("{sign}{sig}e{norm_exp}")))
            }
        }

        pub fn decode(
            raw: &[u8],
            max_raw_bytes: usize,
            max_depth: usize,
        ) -> Result<(String, String, String), &'static str> {
            if raw.is_empty() {
                return Err("missing_bytes");
            }
            if raw.len() > max_raw_bytes {
                return Err("size_limit_exceeded");
            }
            if std::str::from_utf8(raw).is_err() {
                return Err("invalid_utf8_or_surrogate");
            }
            let mut parser = Parser {
                b: raw,
                i: 0,
                max_depth,
                number_paths: Vec::new(),
            };
            let value = parser.parse_root()?;
            parser.number_paths.sort();

            let mut env = BTreeMap::new();
            env.insert(
                "numberPaths".to_string(),
                Val::Arr(parser.number_paths.into_iter().map(Val::Str).collect()),
            );
            env.insert("profile".to_string(), Val::Str(PROFILE.to_string()));
            env.insert("value".to_string(), value);

            let mut canonical = String::new();
            canonical_encode_val(&Val::Obj(env), &mut canonical);
            let sha256 = hex_lower(&Sha256::digest(canonical.as_bytes()));
            let sha384 = hex_lower(&Sha384::digest(canonical.as_bytes()));
            Ok((canonical, sha256, sha384))
        }

        fn hex_lower(bytes: &[u8]) -> String {
            let mut s = String::with_capacity(bytes.len() * 2);
            for b in bytes {
                s.push_str(&format!("{b:02x}"));
            }
            s
        }

        pub fn decode_base64(input: &str) -> Vec<u8> {
            let table = |c: u8| -> Option<u8> {
                match c {
                    b'A'..=b'Z' => Some(c - b'A'),
                    b'a'..=b'z' => Some(c - b'a' + 26),
                    b'0'..=b'9' => Some(c - b'0' + 52),
                    b'+' => Some(62),
                    b'/' => Some(63),
                    _ => None,
                }
            };
            let bytes: Vec<u8> = input
                .bytes()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            let mut out = Vec::new();
            for chunk in bytes.chunks(4) {
                let a = table(chunk[0]).unwrap();
                let b = table(chunk[1]).unwrap();
                out.push((a << 2) | (b >> 4));
                if chunk.len() > 2 && chunk[2] != b'=' {
                    let c = table(chunk[2]).unwrap();
                    out.push((b << 4) | (c >> 2));
                    if chunk.len() > 3 && chunk[3] != b'=' {
                        let d = table(chunk[3]).unwrap();
                        out.push((c << 6) | d);
                    }
                }
            }
            out
        }

        #[test]
        fn tool_args_decode_v1_fixture_parity() {
            let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let fixture_path = manifest_dir
                .join("../..")
                .join("test/fixtures/tool-args-decode-v1.json");
            let text = std::fs::read_to_string(&fixture_path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", fixture_path.display()));
            let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(doc["profile"].as_str().unwrap(), PROFILE);
            let cases = doc["cases"].as_array().unwrap();
            assert!(cases.len() >= 50);

            for case in cases {
                let cid = case["id"].as_str().unwrap();
                let raw: Vec<u8> = if let Some(b64) = case.get("raw_base64").and_then(|v| v.as_str())
                {
                    decode_base64(b64)
                } else {
                    case["raw_utf8"].as_str().unwrap().as_bytes().to_vec()
                };
                let max_raw_bytes = case
                    .get("max_raw_bytes")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize)
                    .unwrap_or(DEFAULT_MAX_RAW_BYTES);
                let max_depth = case
                    .get("max_depth")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize)
                    .unwrap_or(DEFAULT_MAX_DEPTH);

                if case["expect_readable"].as_bool().unwrap() {
                    let (canon, sha256, sha384) = decode(&raw, max_raw_bytes, max_depth)
                        .unwrap_or_else(|e| panic!("{cid}: expected readable, got {e}"));
                    assert_eq!(
                        canon,
                        case["expected_canonical_json"].as_str().unwrap(),
                        "{cid}: canonical JSON mismatch"
                    );
                    assert_eq!(
                        sha256,
                        case["expected_sha256"].as_str().unwrap(),
                        "{cid}: sha256 mismatch"
                    );
                    assert_eq!(
                        sha384,
                        case["expected_sha384"].as_str().unwrap(),
                        "{cid}: sha384 mismatch"
                    );
                } else {
                    let want = case["expected_reason"].as_str().unwrap();
                    let err = decode(&raw, max_raw_bytes, max_depth)
                        .expect_err(&format!("{cid}: expected unreadable {want}"));
                    assert_eq!(err, want, "{cid}: unreadable reason mismatch");
                }
            }

            // Also verify real >1 MiB default cap.
            let mut oversized = Vec::with_capacity(DEFAULT_MAX_RAW_BYTES + 16);
            oversized.extend_from_slice(br#"{"x":""#);
            oversized.resize(DEFAULT_MAX_RAW_BYTES + 6, b'a');
            oversized.extend_from_slice(br#""}"#);
            assert_eq!(
                decode(&oversized, DEFAULT_MAX_RAW_BYTES, DEFAULT_MAX_DEPTH).unwrap_err(),
                "size_limit_exceeded"
            );
        }
    }
}
