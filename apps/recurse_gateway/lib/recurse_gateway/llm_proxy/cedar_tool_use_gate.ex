defmodule Recurse.Gateway.LlmProxy.CedarToolUseGate do
  @moduledoc """
  Per-`ToolUseIntent` Cedar policy gate (Spec 009 Phase 3 Sub-3.4 / T039-T044).

  Spec source of truth:
  `specs/009-llm-api-proxy/contracts/cedar_tool_use_gate.md` (typespec +
  Cedar context shape + bundle-snapshot semantic + decision-cache spec).

  ## Role

  The streaming proxy (HTTPS+SSE: `Recurse.Gateway.LlmProxy.StreamingProxy`;
  WebSocket: `Recurse.Gateway.LlmProxy.WebSocketBridge`) extracts a stream
  of `Recurse.Shared.LlmProxy.ToolUseIntent` values from the upstream
  response. For each intent, this module:

    1. Builds a Cedar context from the intent + per-call gate context
       (principal, model, tenant, session id, prompt hash, etc.). Per
       R-004, `tool_args` is projected via `Recurse.Shared.CedarArgsProjection`
       and supplied through typed Rust constructors (`typed_context_fields`)
       when readable and under the configured size threshold; otherwise only
       fingerprints and readability metadata are exposed.
    2. Derives the `DecisionCache` key structurally from the exact effective
       Cedar evaluation payload (`{principal_uid, action_uid, resource_uid,
       cedar_context, typed_fields, entities_payload, bundle.canonical_hash,
       deny_on_any_policy_error}`) so no policy-visible input can ever drift
       out of the cache key, skipping the Cedar NIF on identical repeat tool
       calls without cross-scoping leakage.
    3. On miss: invokes the Cedar Rustler NIF
       (`Recurse.Cedar.evaluate_with_entities/3`) against the
       call-start bundle snapshot and inspects per-policy evaluation errors.
    4. Returns `{:allow}`, `{:deny, %{rule_id, reason, suggested_alternative, ...}}`,
       or `{:error, reason_atom}` per the contract.

  ## Bundle-snapshot semantic (T041)

  The bundle active at call-START is captured by the proxy via
  `Recurse.Gateway.Policy.Active.current/0` (a `:persistent_term`
  lookup) and threaded into every per-intent evaluation as the
  `:bundle` field of `gate_context`. Even if a new bundle activates
  mid-stream, in-flight calls keep their captured snapshot. This
  avoids a race where bundle activation flips a deny into an allow
  (or vice versa) for a single in-flight call.

  ## Iron-Law check (`elixir:elixir-thinking`, `otp-thinking`)

  This module is PURE — no GenServer, no process state. It calls into
  `Recurse.Cedar.evaluate_with_entities/3` (NIF; stateless) and into
  the `DecisionCache` (whose state is owned by a sibling GenServer).

  ## Wiring into the proxy

  `StreamingProxy.proxy/2` and `WebSocketBridge.upgrade/2` capture
  `:cedar_bundle_ref` and a `:gate_context_base` at call-open. For
  each parser-emitted intent they call `evaluate/2` with that base
  plus the intent's `parallel_index`. The proxy records `{intent,
  decision}` tuples into `state.intents_seen` for denial injection and
  attestation emission. Both `:deny` and `:error` decisions fail-CLOSED:
  `StreamingProxy` suppresses denied tool calls and injects a synthetic
  denial via `suppress_and_inject/4`.

  ## Failure modes

    * Cedar NIF returns `{:error, reason}` → return `{:error, :cedar_eval_error}`.
      Caller (proxy) MUST fail-CLOSED (suppress the intent; the S4
      review made the proxy treat a gate error as a deny).
    * Bundle ref missing → return `{:error, :no_bundle}`.
    * `tool_args` encode failure (extreme edge: non-encodable map values)
      → return `{:error, :args_encode_error}`.

  `{:error, _}` decisions are never cached: a transient NIF failure
  must not pin a fail-closed answer for the cache TTL.

  ## Untrusted identifiers (spec 012 S4 review)

  Both entity ids the gate builds come from the wire: the principal id
  is client-asserted (`metadata.user_id` for Claude Code, the peeked JWT
  `sub` for Codex) and the tool name is whatever the model emitted. A
  `"`, `\\` or newline in either used to break the Cedar request parse
  and surface as `{:error, _}`. Two layers now stop that:

    * the tool name must match `#{inspect(~r/\A[A-Za-z0-9_.:-]{1,128}\z/)}`;
      anything else is DENIED with `reason: "invalid_tool_name"` before
      Cedar runs (the intent is still recorded, as a deny);
    * every id is Cedar-string-escaped (`\\` → `\\\\`, `"` → `\\"`,
      control bytes → `\\u{XXXX}`) when the request is built, so no input
      can make the request unparseable. Principal ids are validated at
      the source (`PrincipalExtractor.valid_account_uuid?/1`); the
      escaping here is the belt to that brace.

  Constitution Principle III (Fail-Closed on Policy): every error path
  is fail-CLOSED.
  """

  alias Recurse.Cedar
  alias Recurse.Gateway.LlmProxy.CedarToolUseGate.DecisionCache
  alias Recurse.Gateway.LlmProxy.TokenEstimator
  alias Recurse.Gateway.PolicyBundleRef
  alias Recurse.Shared.CedarArgsProjection
  alias Recurse.Shared.LlmProxy.ToolUseIntent
  alias Recurse.Shared.ToolArgsDecode

  require Logger

  @typedoc """
  Per-call gate context. Built once at call-open by the proxy and
  threaded into every per-intent evaluation. Per the contract:

    * `:principal` — actor identity + claims for the Cedar User entity.
    * `:model` — the LLM model id (used both as Cedar context and as the
      per-model selector for the TokenEstimator).
    * `:tenant`, `:session_id` — call-scoping for Cedar policies.
    * `:prompt_hash` / `:response_so_far_hash` — content-derived audit
      anchors so policies can key on "this exact prompt".
    * `:estimated_completion_tokens` — populated from `TokenEstimator`
      (FR-011); Cedar policies enforce per-principal token budgets.
    * `:parallel_tool_call_index` — `nil` for sequential calls;
      otherwise the position in the upstream parallel-tool-calls array
      (per `ToolUseIntent.parallel_index`).
    * `:cedar_bundle_hash` — hex-encoded SHA-256 of the call-start
      bundle (matches `PolicyBundleRef.bundle_id`); included in the
      Cedar context so policies can audit-trail-key on bundle versions
      AND used as the cache key fourth component.
    * `:upstream_domain`, `:transport` — provider/transport
      identification for policies that want to allow/deny per upstream.
    * `:started_at` — call-start `DateTime.t()`; lets time-of-day
      policies exist.
    * `:bundle` — the `%PolicyBundleRef{}` snapshot from call-start.
      The cedar_bundle_hash MUST match this bundle's canonical_hash.
    * `:cache` — keyword opts threaded into `DecisionCache.get/2` +
      `put/3`. Tests use this to swap in an isolated cache.
  """
  @type gate_context :: %{
          required(:principal) => principal_context(),
          required(:model) => String.t(),
          required(:tenant) => String.t(),
          required(:session_id) => String.t(),
          required(:prompt_hash) => binary(),
          required(:response_so_far_hash) => binary(),
          required(:estimated_completion_tokens) => non_neg_integer(),
          required(:cedar_bundle_hash) => binary(),
          required(:upstream_domain) => String.t(),
          required(:transport) => :wss | :https_sse,
          required(:started_at) => DateTime.t(),
          required(:bundle) => PolicyBundleRef.t(),
          optional(:parallel_tool_call_index) => non_neg_integer() | nil,
          optional(:upstream_route_id) => String.t(),
          optional(:upstream_zdr_pinned) => boolean(),
          optional(:args_inline_threshold_bytes) => pos_integer(),
          optional(:deny_on_any_policy_error) => boolean(),
          optional(:tool_schema) => map() | nil,
          optional(:tool_schemas) => %{optional(String.t()) => map()},
          optional(:cache) => keyword()
        }

  @type principal_context :: %{
          required(:id) => String.t(),
          required(:kind) => :obo_human | :service_account | :autonomous,
          optional(:chatgpt_account_id) => String.t() | nil,
          optional(:claims) => map()
        }

  @type deny_reason :: %{
          required(:rule_id) => String.t(),
          required(:reason) => String.t(),
          required(:suggested_alternative) => String.t() | nil,
          optional(:cedar_decision) => :allow | :deny,
          optional(:gateway_disposition) => :deny,
          optional(:errored_forbid_policies) => [String.t()],
          optional(:errored_permit_policies) => [String.t()],
          optional(:policy_errors) => [Cedar.policy_error()]
        }

  @type evaluation_source :: :cedar | :cache | :error

  @type eval_meta :: %{
          source: :cache | :live | :pre_cedar | :error,
          evaluation_source: evaluation_source(),
          cached: boolean(),
          cache_hit: boolean(),
          args_inlined: boolean(),
          args_readable: boolean(),
          cedar_decision: :allow | :deny | nil,
          effective_disposition: :allow | :deny | :error,
          errored_forbid_policies: [String.t()],
          args_uncomparable_paths: [String.t()],
          args_null_paths: [String.t()],
          tool_schema_used: boolean(),
          tool_schema_hash: String.t() | nil,
          cached_from_decision_ref: String.t() | nil
        }

  @type decision :: {:allow} | {:deny, deny_reason()} | {:error, atom()}

  @default_args_inline_threshold_bytes 10_000

  # `\A`/`\z`, not `^`/`$`: `$` also matches before a trailing newline.
  @tool_name_re ~r/\A[A-Za-z0-9_.:-]{1,128}\z/
  @invalid_tool_name_rule "gateway.invalid_tool_name"

  # ---------------------------------------------------------------------------
  # Public API
  # ---------------------------------------------------------------------------

  @doc """
  Evaluate a single `ToolUseIntent` against the current Cedar bundle in
  `context.bundle`. Returns `{:allow}`, `{:deny, reason_map}`, or
  `{:error, reason_atom}`.

  Callers should be ready for any of the three; `:error` is fail-CLOSED
  per Constitution Principle III — the proxy must close the call.
  """
  @spec evaluate(ToolUseIntent.t(), gate_context()) :: decision()
  def evaluate(intent, context) do
    {decision, _meta} = evaluate_with_meta(intent, context)
    decision
  end

  @doc """
  Evaluate a single `ToolUseIntent` and return `{decision, meta}` where `meta`
  explicitly carries the real evaluation outcome (`evaluation_source: :cedar |
  :cache | :error`, `args_inlined`, `args_readable`, `cedar_decision`,
  `effective_disposition`, `errored_forbid_policies`, `cache_hit`,
  `args_uncomparable_paths`, `args_null_paths`, `tool_schema_used`,
  `tool_schema_hash`, and `cached_from_decision_ref`)
  so `Provenance.Call` records exact provenance without reconstructing policy
  evaluation inputs from thresholds.
  """
  @spec evaluate_with_meta(ToolUseIntent.t(), gate_context()) :: {decision(), eval_meta()}
  def evaluate_with_meta(%ToolUseIntent{} = intent, %{bundle: %PolicyBundleRef{} = bundle} = ctx) do
    args_readable = intent.tool_args_readable == true

    if valid_tool_name?(intent.tool_name) do
      {decision, meta} = evaluate_cached(intent, ctx, bundle, args_readable)
      emit_evaluation_telemetry(intent, decision, meta)
      {decision, meta}
    else
      Logger.info(fn ->
        "cedar_tool_use_gate: tool name outside the safe charset " <>
          "(#{describe_shape(intent.tool_name)}); denied without evaluation"
      end)

      decision =
        {:deny,
         %{
           rule_id: @invalid_tool_name_rule,
           reason: "invalid_tool_name",
           suggested_alternative: nil
         }}

      meta = %{
        source: :pre_cedar,
        evaluation_source: :error,
        cached: false,
        cache_hit: false,
        args_inlined: false,
        args_readable: args_readable,
        cedar_decision: nil,
        effective_disposition: :deny,
        errored_forbid_policies: [],
        args_uncomparable_paths: [],
        args_null_paths: [],
        tool_schema_used: false,
        tool_schema_hash: nil,
        cached_from_decision_ref: nil
      }

      emit_evaluation_telemetry(intent, decision, meta)
      {decision, meta}
    end
  end

  def evaluate_with_meta(intent, _context) do
    args_readable = match?(%ToolUseIntent{tool_args_readable: true}, intent)

    {{:error, :no_bundle},
     %{
       source: :pre_cedar,
       evaluation_source: :error,
       cached: false,
       cache_hit: false,
       args_inlined: false,
       args_readable: args_readable,
       cedar_decision: nil,
       effective_disposition: :error,
       errored_forbid_policies: [],
       args_uncomparable_paths: [],
       args_null_paths: [],
       tool_schema_used: false,
       tool_schema_hash: nil,
       cached_from_decision_ref: nil
     }}
  end

  @doc """
  Build the structural `DecisionCache` key for `{intent, context, bundle}`.

  Constructs the exact effective Cedar evaluation payload (`principal_uid`,
  `action_uid`, `resource_uid`, `cedar_context`, `typed_fields`,
  `entities_payload`) plus `{bundle.canonical_hash, deny_on_any_policy_error}`
  and hashes its deterministic Erlang external term encoding so no
  policy-visible field can ever drift out of the cache key.
  """
  @spec cache_key(ToolUseIntent.t(), gate_context(), PolicyBundleRef.t()) :: DecisionCache.key()
  def cache_key(%ToolUseIntent{} = intent, %{} = context, %PolicyBundleRef{} = bundle) do
    intent
    |> build_evaluation_payload(context, bundle)
    |> cache_key_for_payload()
  end

  @doc """
  Compute the canonical digest string (`"sha256:<hex>"` / `"sha384:<hex>"`) for
  a client-declared tool JSON Schema map (`nil` when no schema was supplied).

  Uses `<alg>:<hex>` (rather than a `bytes:` content-blob reference) because
  Provenance v2 verifiers treat every `bytes:<alg>:<hex>` string in record
  bodies as a standalone attachment blob, whereas the full request declaring
  the schema is already anchored on `ModelCall`.
  """
  @spec tool_schema_hash(map() | nil) :: String.t() | nil
  def tool_schema_hash(nil), do: nil

  def tool_schema_hash(%{} = schema) do
    digest =
      case ToolArgsDecode.canonicalize_term(schema) do
        {:ok, canonical} -> ToolArgsDecode.hash_bytes(canonical)
        {:error, _} -> ToolArgsDecode.hash_bytes(:erlang.term_to_binary(schema, [:deterministic]))
      end

    format_digest(digest)
  end

  @doc """
  Returns `true` when `intent`'s decoded arguments are inlined into Cedar
  evaluation under `context`'s threshold.
  """
  @spec args_inlined?(ToolUseIntent.t(), map()) :: boolean()
  def args_inlined?(%ToolUseIntent{} = intent, %{} = context) do
    threshold =
      Map.get(context, :args_inline_threshold_bytes, @default_args_inline_threshold_bytes)

    should_inline_args?(intent, threshold)
  end

  @doc """
  Returns `true` when `intent` is readable and its raw byte size does not exceed
  `threshold`.
  """
  @spec should_inline_args?(ToolUseIntent.t(), pos_integer()) :: boolean()
  def should_inline_args?(%ToolUseIntent{tool_args: :too_large}, _threshold), do: false

  def should_inline_args?(
        %ToolUseIntent{
          tool_args_readable: true,
          tool_args: args,
          tool_args_size_bytes: size
        },
        threshold
      )
      when is_map(args) and is_integer(size) and is_integer(threshold) and threshold > 0 do
    size <= threshold
  end

  def should_inline_args?(_intent, _threshold), do: false

  @doc """
  `true` when `name` matches `#{inspect(@tool_name_re)}` — the charset the
  gate will put inside `ToolUse::"…"`. Everything else is denied with
  `reason: "invalid_tool_name"` (see the module doc).
  """
  @spec valid_tool_name?(term()) :: boolean()
  def valid_tool_name?(name) when is_binary(name), do: Regex.match?(@tool_name_re, name)
  def valid_tool_name?(_), do: false

  @doc """
  Escape a string for use inside a Cedar string literal / entity id:
  `\\`, `"` and `'` are backslash-escaped, `\\n` `\\r` `\\t` use their
  short forms, other control bytes become `\\u{h+}` (minimal lowercase
  hex, Cedar's normalized form). Bytes ≥ 0x80 (UTF-8 continuation + lead
  bytes) pass through unchanged. Total over any binary; never raises.
  Non-printable Unicode above U+007F (zero-width characters and the
  like) is not escaped; Cedar rejects such an id as un-normalized, which
  surfaces as `{:error, :cedar_eval_error}` — still fail-closed, and
  unreachable for the validated `claude-code:` principals and tool names.
  """
  @spec cedar_escape(binary()) :: binary()
  def cedar_escape(s) when is_binary(s) do
    s
    |> :binary.bin_to_list()
    |> Enum.map(&escape_byte/1)
    |> IO.iodata_to_binary()
  end

  # Cedar accepts an entity id only in its NORMALIZED form (the string
  # must round-trip through its own printer, Rust's `str::escape_debug`):
  # short escapes for `\t \r \n \\ \' \"`, control bytes as `\u{h+}` with
  # minimal lowercase hex, printable text untouched.
  defp escape_byte(?\\), do: "\\\\"
  defp escape_byte(?"), do: "\\\""
  defp escape_byte(?'), do: "\\'"
  defp escape_byte(?\n), do: "\\n"
  defp escape_byte(?\r), do: "\\r"
  defp escape_byte(?\t), do: "\\t"

  defp escape_byte(b) when b < 0x20 or b == 0x7F,
    do: "\\u{" <> String.downcase(Integer.to_string(b, 16)) <> "}"

  defp escape_byte(b), do: <<b>>

  defp describe_shape(v) when is_binary(v), do: "binary of #{byte_size(v)} bytes"
  defp describe_shape(_), do: "non-binary"

  defp evaluate_cached(intent, context, bundle, args_readable) do
    cache_opts = Map.get(context, :cache, [])
    payload = build_evaluation_payload(intent, context, bundle)
    key = cache_key_for_payload(payload)

    case DecisionCache.get(key, cache_opts) do
      {:hit, cached_entry} ->
        {decision, snapshot} = unpack_cached_entry(cached_entry, payload.snapshot)
        {decision, build_eval_meta(decision, :cache, args_readable, snapshot)}

      :miss ->
        {decision, cacheable?, snapshot} = evaluate_uncached(payload, intent, context, bundle)

        if cacheable? and not match?({:error, _}, decision) do
          DecisionCache.put(key, {:cached_eval, decision, snapshot}, cache_opts)
        end

        eval_kind = if match?({:error, _}, decision), do: :error, else: :cedar
        {decision, build_eval_meta(decision, eval_kind, args_readable, snapshot)}
    end
  end

  defp build_evaluation_payload(intent, context, bundle) do
    {cedar_context, typed_fields, snapshot} = build_cedar_request_inputs(intent, context)
    principal_uid = principal_uid(context.principal)
    action_uid = ~s[Action::"invoke_tool"]
    resource_uid = ~s[ToolUse::"#{cedar_escape(intent.tool_name)}"]
    entities_payload = build_entities_payload(context.principal, intent)
    deny_on_any_policy_error = Map.get(context, :deny_on_any_policy_error, false) == true

    %{
      principal_uid: principal_uid,
      action_uid: action_uid,
      resource_uid: resource_uid,
      cedar_context: cedar_context,
      typed_fields: typed_fields,
      entities_payload: entities_payload,
      bundle_hash: bundle.canonical_hash,
      deny_on_any_policy_error: deny_on_any_policy_error,
      snapshot: snapshot
    }
  end

  defp cache_key_for_payload(payload) do
    ToolArgsDecode.hash_bytes(
      :erlang.term_to_binary(
        {
          payload.principal_uid,
          payload.action_uid,
          payload.resource_uid,
          payload.cedar_context,
          payload.typed_fields,
          payload.entities_payload,
          payload.bundle_hash,
          payload.deny_on_any_policy_error
        },
        [:deterministic]
      )
    )
  end

  defp unpack_cached_entry({:cached_eval, decision, %{} = cached_snapshot}, current_snapshot) do
    snapshot =
      Map.put(
        current_snapshot,
        :cached_from_decision_ref,
        Map.get(cached_snapshot, :cached_from_decision_ref)
      )

    {decision, snapshot}
  end

  defp unpack_cached_entry(decision, current_snapshot), do: {decision, current_snapshot}

  defp build_eval_meta(_decision, :error, args_readable, _snapshot) do
    %{
      source: :error,
      evaluation_source: :error,
      cached: false,
      cache_hit: false,
      args_inlined: false,
      args_readable: args_readable,
      cedar_decision: nil,
      effective_disposition: :error,
      errored_forbid_policies: [],
      args_uncomparable_paths: [],
      args_null_paths: [],
      tool_schema_used: false,
      tool_schema_hash: nil,
      cached_from_decision_ref: nil
    }
  end

  defp build_eval_meta(decision, eval_source, args_readable, snapshot)
       when eval_source in [:cedar, :cache] do
    cache_hit? = eval_source == :cache

    %{
      source: if(cache_hit?, do: :cache, else: :live),
      evaluation_source: eval_source,
      cached: cache_hit?,
      cache_hit: cache_hit?,
      args_inlined: Map.get(snapshot, :args_inlined, false) == true,
      args_readable: args_readable,
      cedar_decision: decision_cedar_decision(decision),
      effective_disposition: decision_effective_disposition(decision),
      errored_forbid_policies: decision_errored_forbid_policies(decision),
      args_uncomparable_paths: Map.get(snapshot, :args_uncomparable_paths, []),
      args_null_paths: Map.get(snapshot, :args_null_paths, []),
      tool_schema_used: Map.get(snapshot, :tool_schema_used, false) == true,
      tool_schema_hash: Map.get(snapshot, :tool_schema_hash),
      cached_from_decision_ref:
        if(cache_hit?, do: Map.get(snapshot, :cached_from_decision_ref), else: nil)
    }
  end

  defp decision_cedar_decision({:allow}), do: :allow
  defp decision_cedar_decision({:deny, %{cedar_decision: d}}) when d in [:allow, :deny], do: d
  defp decision_cedar_decision({:deny, _}), do: :deny
  defp decision_cedar_decision(_), do: nil

  defp decision_effective_disposition({:allow}), do: :allow
  defp decision_effective_disposition({:deny, _}), do: :deny
  defp decision_effective_disposition(_), do: :error

  defp decision_errored_forbid_policies({:deny, %{errored_forbid_policies: ids}})
       when is_list(ids),
       do: ids

  defp decision_errored_forbid_policies(_), do: []

  defp emit_evaluation_telemetry(intent, decision, meta) do
    :telemetry.execute(
      [:recurse, :llm_proxy, :cedar_gate, :evaluation],
      %{count: 1},
      %{
        source: meta.source,
        evaluation_source: meta.evaluation_source,
        cached: meta.cached,
        cache_hit: meta.cache_hit,
        decision: decision_tag(decision),
        tool_name: intent.tool_name,
        args_readable: meta.args_readable,
        args_inlined: meta.args_inlined
      }
    )
  end

  defp decision_tag({:allow}), do: :allow
  defp decision_tag({:deny, _}), do: :deny
  defp decision_tag({:error, _}), do: :error

  @doc """
  Build the Cedar context map a Cedar policy sees as `context`. Extracted
  per Principle VII so `StreamingProxy` and `WebSocketBridge` share the
  same construction (and tests can introspect it without invoking
  Cedar). Threshold logic + projection metadata live here.
  """
  @spec build_cedar_context(ToolUseIntent.t(), gate_context()) :: map()
  def build_cedar_context(%ToolUseIntent{} = intent, %{} = context) do
    {base, typed_fields, _meta} = build_cedar_request_inputs(intent, context)

    if Map.has_key?(typed_fields, "tool_args") do
      Map.put(base, "tool_args", intent.tool_args)
    else
      base
    end
  end

  defp build_cedar_request_inputs(%ToolUseIntent{} = intent, %{} = context) do
    inline? = args_inlined?(intent, context)
    schema = resolve_tool_schema(context, intent.tool_name)

    {typed_fields, uncomparable_paths, null_paths} =
      project_inlined_args(intent, schema, inline?)

    # Never report `tool_args_inlined: true` if `tool_args` was not actually
    # emitted into `typed_fields` (e.g., fallback projection failure).
    actual_inlined? = Map.has_key?(typed_fields, "tool_args")
    schema_used? = actual_inlined? and is_map(schema)
    schema_hash = if schema_used?, do: tool_schema_hash(schema), else: nil

    raw_hash = intent.raw_args_hash || intent.tool_args_hash
    raw_hash_hex = Base.encode16(raw_hash, case: :lower)

    decoded_hash_hex =
      if is_binary(intent.decoded_args_hash),
        do: Base.encode16(intent.decoded_args_hash, case: :lower),
        else: ""

    base = %{
      "tool_args_hash" => raw_hash_hex,
      "raw_args_hash" => raw_hash_hex,
      "decoded_args_hash" => decoded_hash_hex,
      "tool_args_size_bytes" => intent.tool_args_size_bytes,
      "tool_args_readable" => intent.tool_args_readable == true,
      "tool_args_unreadable_reason" => unreadable_reason_string(intent),
      "tool_args_inlined" => actual_inlined?,
      "tool_args_uncomparable_paths" => uncomparable_paths,
      "tool_args_null_paths" => null_paths,
      "model" => context.model,
      "tenant" => context.tenant,
      "session_id" => context.session_id,
      "prompt_hash" => Base.encode16(context.prompt_hash, case: :lower),
      "response_so_far_hash" => Base.encode16(context.response_so_far_hash, case: :lower),
      "estimated_completion_tokens" => context.estimated_completion_tokens,
      "cedar_bundle_hash" => Base.encode16(context.cedar_bundle_hash, case: :lower),
      "upstream_domain" => context.upstream_domain,
      "upstream_route_id" => Map.get(context, :upstream_route_id, ""),
      "upstream_zdr_pinned" => Map.get(context, :upstream_zdr_pinned, false) == true,
      "transport" => Atom.to_string(context.transport),
      "started_at" => DateTime.to_iso8601(context.started_at),
      "principal_kind" => Atom.to_string(context.principal.kind),
      "chatgpt_account_id" => Map.get(context.principal, :chatgpt_account_id) || "",
      "principal_groups" => extract_groups(context.principal),
      "parallel_tool_call_index" => parallel_index_or(-1, context, intent)
    }

    snapshot = %{
      args_inlined: actual_inlined?,
      args_uncomparable_paths: uncomparable_paths,
      args_null_paths: null_paths,
      tool_schema_used: schema_used?,
      tool_schema_hash: schema_hash,
      cached_from_decision_ref: nil
    }

    {base, typed_fields, snapshot}
  end

  defp project_inlined_args(_intent, _schema, false), do: {%{}, [], []}

  defp project_inlined_args(%ToolUseIntent{decoded_envelope: %{} = env}, schema, true) do
    proj = CedarArgsProjection.project(env, tool_schema: schema)

    {%{
       "tool_args" => proj.typed_tool_args,
       "tool_args_text" => proj.typed_tool_args_text
     }, proj.uncomparable_paths, proj.null_paths}
  end

  defp project_inlined_args(%ToolUseIntent{tool_args: %{} = args}, schema, true) do
    case CedarArgsProjection.project_term(args, tool_schema: schema) do
      {:ok, proj, _decoded} ->
        {%{
           "tool_args" => proj.typed_tool_args,
           "tool_args_text" => proj.typed_tool_args_text
         }, proj.uncomparable_paths, proj.null_paths}

      {:error, _reason, _explanation} ->
        {%{}, [], []}
    end
  end

  defp project_inlined_args(_intent, _schema, true), do: {%{}, [], []}

  defp unreadable_reason_string(%ToolUseIntent{tool_args_unreadable_reason: reason})
       when is_atom(reason) and not is_nil(reason),
       do: Atom.to_string(reason)

  defp unreadable_reason_string(_intent), do: ""

  @doc """
  Capture the current Cedar bundle snapshot. Returns
  `{:ok, %PolicyBundleRef{}}` or `{:error, :not_loaded}`. Called by the
  proxy at call-open; the returned ref is threaded into every per-intent
  `evaluate/2` for the lifetime of the call.

  Thin wrapper over `Recurse.Gateway.Policy.Active.current/0` that
  unwraps the `%Active{}` envelope to return the inner
  `%PolicyBundleRef{}` (the gate context only needs bundle bytes +
  canonical_hash, not provenance). Tests can inject a fake via the
  `:active_module` opt to simulate alternate bundle states.
  """
  @spec snapshot_bundle(keyword()) :: {:ok, PolicyBundleRef.t()} | {:error, :not_loaded}
  def snapshot_bundle(opts \\ []) do
    active_mod = Keyword.get(opts, :active_module, Recurse.Gateway.Policy.Active)

    case active_mod.current() do
      {:ok, %Recurse.Gateway.Policy.Active{bundle: %PolicyBundleRef{} = ref}} -> {:ok, ref}
      {:error, :not_loaded} -> {:error, :not_loaded}
    end
  end

  @doc """
  Resolve the per-tenant args-inline threshold. Defaults to 10KB; tenants
  override via `LlmProviderConfig.metadata["cedar_args_inline_threshold_bytes"]`.
  """
  @spec resolve_args_inline_threshold(map() | nil) :: pos_integer()
  def resolve_args_inline_threshold(metadata) when is_map(metadata) do
    case Map.get(metadata, "cedar_args_inline_threshold_bytes") do
      n when is_integer(n) and n > 0 -> n
      _ -> @default_args_inline_threshold_bytes
    end
  end

  def resolve_args_inline_threshold(_), do: @default_args_inline_threshold_bytes

  @doc """
  Resolve the optional per-tenant `deny_on_any_policy_error` posture. Defaults
  to `false` (errored `forbid` policies withhold; errored `permit` policies
  surface diagnostics without overriding an allow). Tenants may opt into
  strict denial on any policy error via
  `LlmProviderConfig.metadata["deny_on_any_policy_error"] == true` or
  `LlmProviderConfig.metadata["cedar_deny_on_any_policy_error"] == true`.
  """
  @spec resolve_deny_on_any_policy_error(map() | nil) :: boolean()
  def resolve_deny_on_any_policy_error(metadata) when is_map(metadata) do
    Map.get(metadata, "deny_on_any_policy_error") == true or
      Map.get(metadata, "cedar_deny_on_any_policy_error") == true
  end

  def resolve_deny_on_any_policy_error(_), do: false

  @doc """
  Default args-inline threshold. Documented for tests + callers that
  want to hard-code it.
  """
  @spec default_args_inline_threshold_bytes() :: pos_integer()
  def default_args_inline_threshold_bytes, do: @default_args_inline_threshold_bytes

  @doc """
  Convenience builder used by `StreamingProxy` + `WebSocketBridge` at
  call-open to assemble the gate-context base (everything except the
  per-intent `:parallel_tool_call_index`). Returns a map shaped per
  `gate_context()` minus that one field.
  """
  @spec build_gate_context_base(map()) :: map()
  def build_gate_context_base(%{} = inputs) do
    Map.merge(
      %{
        estimated_completion_tokens: 0,
        prompt_hash: <<>>,
        response_so_far_hash: <<>>,
        parallel_tool_call_index: nil
      },
      inputs
    )
  end

  @doc """
  Wire-friendly: assemble the per-intent `gate_context` from a base and
  the intent's `parallel_index` plus any per-tool JSON Schema declared in
  `base[:tool_schemas]` for `intent.tool_name`. Used by the proxy dispatch loop.
  """
  @spec gate_context_for_intent(map(), ToolUseIntent.t()) :: gate_context()
  def gate_context_for_intent(base, %ToolUseIntent{parallel_index: idx, tool_name: tool_name}) do
    ctx = Map.put(base, :parallel_tool_call_index, idx)

    case resolve_tool_schema(base, tool_name) do
      %{} = schema -> Map.put(ctx, :tool_schema, schema)
      nil -> ctx
    end
  end

  @doc """
  Estimator wiring helper — populates `:estimated_completion_tokens` on
  the gate-context base from a prompt body + request params at
  call-open. Wraps `TokenEstimator.estimate_completion_tokens/3`.
  """
  @spec populate_estimated_tokens(map(), %{
          prompt_byte_size: non_neg_integer(),
          request_params: map()
        }) ::
          map()
  def populate_estimated_tokens(%{model: model} = base, %{
        prompt_byte_size: pbs,
        request_params: rp
      }) do
    estimate = TokenEstimator.estimate_completion_tokens(pbs, rp, model: model)
    Map.put(base, :estimated_completion_tokens, estimate)
  end

  # ---------------------------------------------------------------------------
  # Internal — uncached evaluate
  # ---------------------------------------------------------------------------

  defp evaluate_uncached(payload, intent, context, bundle) do
    with {:ok, request_json} <-
           encode_request(
             payload.principal_uid,
             payload.action_uid,
             payload.resource_uid,
             payload.cedar_context,
             payload.typed_fields
           ),
         {:ok, entities_json} <- encode_entities(payload.entities_payload),
         {:ok, %{decision: decision, matched_policies: matched} = eval_result} <-
           evaluate_bundle(bundle, request_json, entities_json) do
      errors = Map.get(eval_result, :errors, [])

      {final_decision, cacheable?} =
        finalize_decision(decision, matched, errors, intent, context, payload.snapshot)

      {final_decision, cacheable?, payload.snapshot}
    else
      {:error, reason} ->
        Logger.warning(fn ->
          "cedar_tool_use_gate: evaluation failed reason=#{inspect(reason)} " <>
            "tool=#{inspect(intent.tool_name)} principal=#{inspect(context.principal.id)}"
        end)

        {{:error, :cedar_eval_error}, false,
         %{
           args_inlined: false,
           args_uncomparable_paths: [],
           args_null_paths: [],
           tool_schema_used: false,
           tool_schema_hash: nil,
           cached_from_decision_ref: nil
         }}
    end
  end

  defp evaluate_bundle(%PolicyBundleRef{evaluator_handle: handle}, request_json, entities_json)
       when is_reference(handle) do
    Cedar.evaluate_compiled_with_entities(handle, request_json, entities_json)
  end

  defp evaluate_bundle(%PolicyBundleRef{bundle_bytes: bytes}, request_json, entities_json) do
    Cedar.evaluate_with_entities(bytes, request_json, entities_json)
  end

  # Cedar request shape — mirrors Recurse.Cedar.evaluate_with_entities/3
  # documented JSON. User `tool_args` is always sent in `typed_context_fields`
  # and never parsed through `Context::from_json_value`.
  defp encode_request(principal_uid, action_uid, resource_uid, context, typed_fields) do
    payload = %{
      "principal" => principal_uid,
      "action" => action_uid,
      "resource" => resource_uid,
      "context" => context
    }

    payload =
      if map_size(typed_fields) > 0,
        do: Map.put(payload, "typed_context_fields", typed_fields),
        else: payload

    {:ok, JSON.encode!(payload)}
  rescue
    e -> {:error, {:request_encode_error, Exception.message(e)}}
  end

  # Cedar entities — minimal: the User principal entity (with claims +
  # groups + chatgpt_account_id) and the ToolUse resource entity. The
  # NIF accepts an array; bundles that don't reference these entities
  # ignore them.
  defp build_entities_payload(principal, intent) do
    user_entity = %{
      "uid" => %{"type" => "User", "id" => principal.id},
      "attrs" => %{
        "kind" => Atom.to_string(principal.kind),
        "chatgpt_account_id" => Map.get(principal, :chatgpt_account_id) || "",
        "groups" => extract_groups(principal)
      },
      "parents" => []
    }

    tool_entity = %{
      "uid" => %{"type" => "ToolUse", "id" => intent.tool_name},
      "attrs" => %{},
      "parents" => []
    }

    [user_entity, tool_entity]
  end

  defp encode_entities(entities_payload) do
    {:ok, JSON.encode!(entities_payload)}
  rescue
    e -> {:error, {:entities_encode_error, Exception.message(e)}}
  end

  defp finalize_decision(:allow, _matched, [], _intent, _context, _snapshot), do: {{:allow}, true}

  defp finalize_decision(:allow, _matched, errors, intent, context, snapshot)
       when is_list(errors) do
    {permit_errors, non_permit_errors} = Enum.split_with(errors, &(&1.effect == "permit"))

    if non_permit_errors != [] do
      forbid_ids =
        non_permit_errors
        |> Enum.map(& &1.policy_id)
        |> Enum.uniq()
        |> Enum.sort()

      uncomparable_paths = Map.get(snapshot, :args_uncomparable_paths, [])

      emit_policy_error_diagnostic(intent, :deny, forbid_ids, [], errors)

      Logger.warning(fn ->
        "cedar_tool_use_gate: withholding tool call due to errored forbid policy " <>
          "tool=#{inspect(intent.tool_name)} errored_forbid_policies=#{inspect(forbid_ids)}"
      end)

      {{:deny,
        %{
          rule_id: "gateway.errored_forbid_policy",
          reason: errored_forbid_reason(forbid_ids, uncomparable_paths),
          suggested_alternative: nil,
          cedar_decision: :allow,
          gateway_disposition: :deny,
          errored_forbid_policies: forbid_ids,
          policy_errors: errors
        }}, true}
    else
      handle_permit_only_errors(permit_errors, errors, intent, context)
    end
  end

  defp finalize_decision(:deny, matched, errors, intent, _context, _snapshot) do
    fallback_rule =
      if intent.tool_args_readable == false, do: "default_deny_unreadable_args", else: "unknown"

    rule_id =
      matched
      |> Enum.reject(&(&1 in [:cedar_error, "cedar_error"]))
      |> Enum.find(&is_binary/1)
      |> Kernel.||(fallback_rule)

    deny_reason =
      if intent.tool_args_readable == false do
        intent.tool_args_unreadable_explanation ||
          ToolArgsDecode.explain(intent.tool_args_unreadable_reason || :malformed_json)
      else
        "denied_by_cedar_policy"
      end

    {{:deny,
      %{
        rule_id: rule_id,
        reason: deny_reason,
        suggested_alternative: nil,
        cedar_decision: :deny,
        gateway_disposition: :deny,
        policy_errors: errors
      }}, true}
  end

  defp handle_permit_only_errors(permit_errors, errors, intent, context) do
    permit_ids =
      permit_errors
      |> Enum.map(& &1.policy_id)
      |> Enum.uniq()
      |> Enum.sort()

    deny_on_any? = Map.get(context, :deny_on_any_policy_error, false) == true
    disposition = if deny_on_any?, do: :deny, else: :allow

    emit_policy_error_diagnostic(intent, disposition, [], permit_ids, errors)

    Logger.warning(fn ->
      "cedar_tool_use_gate: permit policy evaluation reported errors " <>
        "tool=#{inspect(intent.tool_name)} errored_permit_policies=#{inspect(permit_ids)} " <>
        "disposition=#{disposition}"
    end)

    if deny_on_any? do
      {{:deny,
        %{
          rule_id: "gateway.policy_evaluation_error",
          reason:
            "Withheld tool call because policy evaluation reported errors " <>
              "(#{Enum.join(permit_ids, ", ")}) and deny_on_any_policy_error is enabled.",
          suggested_alternative: nil,
          cedar_decision: :allow,
          gateway_disposition: :deny,
          errored_permit_policies: permit_ids,
          policy_errors: errors
        }}, true}
    else
      # Do not cache an allow with permit diagnostics so every repeat call still
      # surfaces the policy error telemetry diagnostic.
      {{:allow}, false}
    end
  end

  defp emit_policy_error_diagnostic(intent, disposition, forbid_ids, permit_ids, errors) do
    :telemetry.execute(
      [:recurse, :llm_proxy, :cedar_gate, :policy_error_diagnostic],
      %{count: length(errors)},
      %{
        tool_name: intent.tool_name,
        cedar_decision: :allow,
        gateway_disposition: disposition,
        errored_forbid_policies: forbid_ids,
        errored_permit_policies: permit_ids,
        errors: errors
      }
    )
  end

  # ---------------------------------------------------------------------------
  # Helpers
  # ---------------------------------------------------------------------------

  # The entity-store side (`encode_entities/2`) carries the raw id in
  # JSON, where the NIF decodes it structurally; only the request's
  # textual `Type::"id"` form needs Cedar escaping.
  defp principal_uid(%{id: id}) when is_binary(id), do: ~s[User::"#{cedar_escape(id)}"]
  defp principal_uid(%{id: id}), do: ~s[User::"#{cedar_escape(to_string(id))}"]

  defp extract_groups(%{claims: %{"groups" => groups}}) when is_list(groups),
    do: Enum.map(groups, &to_string/1)

  defp extract_groups(%{claims: %{groups: groups}}) when is_list(groups),
    do: Enum.map(groups, &to_string/1)

  defp extract_groups(_), do: []

  defp resolve_tool_schema(%{tool_schema: %{} = schema}, _tool_name), do: schema

  defp resolve_tool_schema(%{tool_schemas: %{} = schemas}, tool_name) when is_binary(tool_name) do
    case Map.get(schemas, tool_name) do
      %{} = schema -> schema
      _ -> nil
    end
  end

  defp resolve_tool_schema(_context, _tool_name), do: nil

  defp errored_forbid_reason(forbid_ids, []) do
    "Withheld tool call because forbid policy evaluation errored " <>
      "(#{Enum.join(forbid_ids, ", ")}); Cedar returned allow, gateway disposition is deny."
  end

  defp errored_forbid_reason(forbid_ids, uncomparable_paths) when is_list(uncomparable_paths) do
    paths_summary = format_uncomparable_paths_reason(uncomparable_paths)

    "Withheld tool call because forbid policy (#{Enum.join(forbid_ids, ", ")}) " <>
      "could not compare uncomparable argument value(s) at #{paths_summary}; " <>
      "Cedar returned allow, gateway disposition is deny."
  end

  defp format_uncomparable_paths_reason(paths) do
    max_shown = 8
    shown = Enum.take(paths, max_shown)
    rest = length(paths) - length(shown)

    if rest > 0 do
      Enum.join(shown, ", ") <> " (and #{rest} more)"
    else
      Enum.join(shown, ", ")
    end
  end

  defp format_digest(<<_::256>> = digest),
    do: "sha256:" <> Base.encode16(digest, case: :lower)

  defp format_digest(<<_::384>> = digest),
    do: "sha384:" <> Base.encode16(digest, case: :lower)

  # Per-intent override beats per-context default when both present.
  defp parallel_index_or(default, context, intent) do
    case Map.get(context, :parallel_tool_call_index) do
      nil ->
        case intent.parallel_index do
          nil -> default
          n when is_integer(n) -> n
        end

      n when is_integer(n) ->
        n
    end
  end
end
