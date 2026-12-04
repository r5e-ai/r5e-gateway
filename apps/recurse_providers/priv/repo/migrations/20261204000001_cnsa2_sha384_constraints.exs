defmodule Recurse.Providers.Repo.Migrations.Cnsa2Sha384Constraints do
  @moduledoc """
  Widen digest and content-reference CHECK constraints to accept CNSA 2.0
  SHA-384 (48-byte binary digests / 96-hex `bytes:sha384:` & `sha384:` refs)
  alongside historical SHA-256 (32-byte / 64-hex) rows.

  Uses the house `ADD CONSTRAINT ... NOT VALID` + `VALIDATE CONSTRAINT`
  pattern so existing rows remain valid without full-table rewrite locks.
  """

  use Ecto.Migration

  def up do
    # 1. tool_use_intent_records.tool_args_hash (32B legacy SHA-256 or 48B SHA-384)
    widen_check(
      "tool_use_intent_records",
      "tool_use_intent_records_tool_args_hash_len_check",
      "octet_length(tool_args_hash) IN (32, 48)"
    )

    # 2. llm_call_records hash columns (32B legacy SHA-256 or 48B SHA-384)
    widen_check(
      "llm_call_records",
      "llm_call_records_prompt_hash_len_check",
      "octet_length(prompt_hash) IN (32, 48)"
    )

    widen_check(
      "llm_call_records",
      "llm_call_records_response_hash_len_check",
      "octet_length(response_hash) IN (32, 48)"
    )

    widen_check(
      "llm_call_records",
      "llm_call_records_cedar_bundle_hash_len_check",
      "octet_length(cedar_bundle_hash) IN (32, 48)"
    )

    # 3. personal_e2ee_blobs.bytes_ref (`bytes:sha384:<96 hex>` or legacy `bytes:sha256:<64 hex>`)
    widen_check(
      "personal_e2ee_blobs",
      "personal_e2ee_blobs_bytes_ref_check",
      "bytes_ref ~ '^(bytes:sha384:[0-9a-f]{96}|bytes:sha256:[0-9a-f]{64})$'"
    )

    # 4. personal_erasure_proposals.request_digest (`sha384:<96 hex>` or legacy `sha256:<64 hex>`)
    widen_check(
      "personal_erasure_proposals",
      "personal_erasure_proposals_request_digest_check",
      "request_digest ~ '^(sha384:[0-9a-f]{96}|sha256:[0-9a-f]{64})$'"
    )

    # 5. personal_recovery_envelopes.recovery_x25519_key_id
    widen_check(
      "personal_recovery_envelopes",
      "personal_recovery_envelopes_recovery_x25519_key_id_check",
      "recovery_x25519_key_id ~ '^x25519:(sha384:[0-9a-f]{96}|sha256:[0-9a-f]{64})$'"
    )
  end

  def down do
    # Narrowing constraints would break existing SHA-384 rows; leave widened
    # constraints in place (strict superset of pre-A12 checks).
    :ok
  end

  defp widen_check(table, constraint_name, check_sql) do
    execute("ALTER TABLE #{table} DROP CONSTRAINT IF EXISTS #{constraint_name}")

    execute(
      "ALTER TABLE #{table} ADD CONSTRAINT #{constraint_name} CHECK (#{check_sql}) NOT VALID"
    )

    execute("ALTER TABLE #{table} VALIDATE CONSTRAINT #{constraint_name}")
  end
end
