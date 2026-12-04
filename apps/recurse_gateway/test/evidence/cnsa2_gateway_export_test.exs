defmodule Recurse.Gateway.Evidence.Cnsa2GatewayExportTest do
  @moduledoc """
  End-to-end Amendment A12 (`r5e.suite/cnsa2-v1`) live gateway capture,
  2-of-3 PQ+classical root quorum claim & grant (`ml-dsa-87` + `es384`),
  encrypted `R5EC3` content + `R5ES2` spool, SHA-384 RFC 9162 EpochSeal,
  and offline `r5e.provenance-export/v2` verification.
  """
  use ExUnit.Case, async: false

  @moduletag :tmp_dir

  alias Ecto.Adapters.SQL.Sandbox
  alias Recurse.Gateway.Provenance.{Call, Carried, Claim, Grants, Runtime, Signer}

  alias Recurse.Provenance.{
    Definitions,
    Envelope,
    Evidence,
    Export,
    Exporter,
    Key,
    Profile,
    Publication,
    Ref,
    Suite
  }

  alias Recurse.Providers.Impls.{LocalKeyService, LocalPemSecretsProvider, PostgresEvidenceStore}
  alias Recurse.Providers.Repo
  alias Recurse.Shared.LlmProxy.ToolUseIntent

  @base "provenance.r5e.io/v2"

  setup %{tmp_dir: dir} do
    :ok = Sandbox.checkout(Repo)
    Sandbox.mode(Repo, {:shared, self()})

    key_file = Path.join(dir, "content.key")
    :ok = LocalKeyService.generate(key_file)
    {:ok, keys} = LocalKeyService.open(key_file)
    store = {PostgresEvidenceStore, %{repo: Repo, keys: {LocalKeyService, keys}}}

    pem_path = Path.join(dir, "gateway-mldsa87.pem")

    {:ok, secrets_state} =
      LocalPemSecretsProvider.init(%{key_path: pem_path, algorithm: "ml-dsa-87"})

    {:ok, signer} = Signer.from_secrets(LocalPemSecretsProvider, secrets_state)
    assert signer.algorithm == "ml-dsa-87"
    assert String.starts_with?(signer.key_id, "key:ml-dsa-87:sha384:")

    publisher = Key.generate("ml-dsa-87")
    {:ok, published} = Publication.issue(publisher, name: "r5e-test-steward")
    deployment = "cnsa2-e2e-#{System.unique_integer([:positive])}"

    start_supervised!(
      {Runtime,
       deployment: deployment,
       signer: signer,
       store: store,
       dir: Path.join(dir, "evidence"),
       partitions: 1,
       flush_interval_ms: 20,
       start_chain?: false,
       publications: [published]}
    )

    on_exit(fn -> :persistent_term.erase({Runtime, :info}) end)

    %{
      dir: Path.join(dir, "evidence"),
      deployment: deployment,
      store: store,
      signer: signer,
      publisher: publisher
    }
  end

  test "live gateway emits r5e.suite/cnsa2-v1 bundle with 2-of-3 PQ+ES384 quorum and verifies with 0 failed / 0 incomplete",
       %{dir: dir, deployment: deployment, store: store, signer: gateway, publisher: publisher} do
    assert :unclaimed = Claim.ensure_started()
    claim_code = dir |> Path.join("claim.code") |> File.read!()

    # 2-of-3 root quorum: 2 ML-DSA-87 + 1 ES384 (count(es384) = 1 < threshold = 2).
    root_pq1 = Key.generate("ml-dsa-87")
    root_pq2 = Key.generate("ml-dsa-87")
    root_es384 = Key.generate("es384")

    # Claiming with ES384 as claimedBy is rejected fail-closed.
    assert {:error, :terms_do_not_match_the_definition} =
             Claim.prepare(%{
               "code" => claim_code,
               "claimedBy" => root_es384.key_id,
               "roots" => Enum.map([root_pq1, root_pq2, root_es384], &root_entry/1),
               "threshold" => 2
             })

    # Claiming with ML-DSA-87 succeeds and emits ChainStarted.body.suite = "r5e.suite/cnsa2-v1".
    {:ok, prepared} =
      Claim.prepare(%{
        "code" => claim_code,
        "claimedBy" => root_pq1.key_id,
        "roots" => Enum.map([root_pq1, root_pq2, root_es384], &root_entry/1),
        "threshold" => 2
      })

    {:ok, %{evidence: cs_ev}} = Envelope.open(prepared["chainStarted"]["envelope"])
    assert cs_ev["body"]["suite"] == Suite.cnsa2_v1().name
    assert String.starts_with?(cs_ev["body"]["bootstrap"], "key:ml-dsa-87:sha384:")

    {:ok, sig} = root_pq1.sign.(Envelope.message(Base.decode64!(prepared["payload"])))

    assert {:ok, :created, %{"chain" => chain}} =
             Claim.finalize(%{
               "code" => claim_code,
               "payload" => prepared["payload"],
               "ticket" => prepared["ticket"],
               "rootSignature" => %{"keyid" => root_pq1.key_id, "sig" => Base.encode64(sig)}
             })

    # Co-sign an L0 Endorsement for the gateway using 1 ML-DSA-87 root + 1 ES384 root (2-of-3).
    "key:ml-dsa-87:sha384:" <> root_hex = root_pq1.key_id
    grant_stream = "urn:r5e:stream:#{deployment}:authority:root:#{root_hex}"

    {:ok, grant_profile} =
      Profile.new(
        bindings: [
          %{
            stream_prefix: grant_stream,
            actor_prefixes: ["urn:r5e:"],
            issuer_keys: [root_pq1.key_id],
            sealer_keys: []
          }
        ],
        failure_domain: "offline quorum",
        deployment_policy_ref: Ref.bytes("root-policy"),
        policy_required_kinds: []
      )

    now = DateTime.utc_now() |> DateTime.truncate(:second)

    {:ok, grant_signed} =
      Evidence.new(
        kind_path: @base <> "/Endorsement",
        schema_ref: elem(Definitions.fetch(@base <> "/Endorsement"), 1).ref,
        profile_ref: Profile.ref(grant_profile),
        issuer: root_pq1.key_id,
        actor: "urn:r5e:root-ceremony",
        stream: grant_stream,
        seq: 1,
        previous: nil,
        captured_at: DateTime.utc_now(),
        body: %{
          "subject" => gateway.key_id,
          "kinds" =>
            Enum.map(
              ~w[ModelCall ModelResponse ToolCall ToolResult EpochSeal Badge],
              &(@base <> "/" <> &1)
            ),
          "mayEndorse" => true,
          "notBefore" => now |> DateTime.add(-60) |> DateTime.to_iso8601(),
          "notAfter" => now |> DateTime.add(3600) |> DateTime.to_iso8601(),
          "streamPrefixes" => ["urn:r5e:stream:#{deployment}:"]
        }
      )
      |> Envelope.sign([root_pq1, root_es384])

    gp_bytes = Profile.encode(grant_profile)

    assert {:ok, [_]} =
             Grants.accept(%{
               "records" => [%{"ref" => grant_signed.ref, "envelope" => grant_signed.envelope}],
               "keys" => [wire_key(root_pq1), wire_key(root_es384)],
               "blobs" => [%{"ref" => Ref.bytes(gp_bytes), "base64" => Base.encode64(gp_bytes)}]
             })

    # Capture a real proxied LLM call + tool call + response (SHA-384 hashes + R5EC3 encrypted content).
    prompt = ~s({"model":"test","messages":[{"role":"user","content":"list files"}]})

    response =
      ~s({"id":"msg_1","content":[{"type":"tool_use","name":"shell","input":{"cmd":"ls"}}]})

    {:ok, intent} =
      ToolUseIntent.new(%{
        call_id: "call_cnsa2_1",
        tool_name: "shell",
        tool_args: %{"cmd" => "ls"},
        raw_json: ~s({"cmd":"ls"}),
        provider_event_span: %{start_byte_offset: 0, end_byte_offset: 12, event_indices: [1]}
      })

    assert byte_size(intent.tool_args_hash) == 48

    now2 = DateTime.utc_now()

    call_state = %{
      tenant_id: "tenant-cnsa2",
      principal_id: "alice",
      principal_name: "urn:r5e:principal:tenant-cnsa2:alice",
      principal_kind: "obo_human",
      session_id: "sess-cnsa2-1",
      started_at: now2,
      completed_at: DateTime.add(now2, 120, :millisecond),
      model: "test-model",
      provider: "test-provider",
      upstream_host: "api.example.test",
      transport: :https_sse,
      api_format: :anthropic_messages,
      request_path: "/v1/messages",
      prompt_hash: :crypto.hash(:sha384, prompt),
      response_hash: :crypto.hash(:sha384, response),
      request_payload: {:ok, prompt},
      response_payload: {:ok, response},
      request_size: byte_size(prompt),
      response_size: byte_size(response),
      prompt_token_count: 10,
      completion_token_count: 15,
      cedar_bundle_hash: :crypto.hash(:sha384, "policy"),
      upstream_status_code: 200,
      intents: [{intent, {:allow}}],
      latency_ms: 120,
      added_latency_ms: 2
    }

    {:ok, _call_ref} = Call.record(call_state)
    :ok = Runtime.flush()
    {:ok, seals} = Runtime.seal()
    assert seals != []

    session =
      Recurse.Gateway.Provenance.SessionName.for(
        "tenant-cnsa2",
        "urn:r5e:principal:tenant-cnsa2:alice",
        "sess-cnsa2-1"
      )

    {:ok, bare_bundle} = Exporter.session(store, session, content: true)
    bundle = Carried.carry(bare_bundle)

    # Verify the live gateway bundle offline with zero failed and zero incomplete checks.
    report =
      Export.verify(bundle,
        trusted_chain: chain,
        trusted_roots: [root_pq1.key_id, root_es384.key_id],
        trusted_publishers: [publisher.key_id <> "=r5e.io"]
      )

    assert report.summary.failed == 0,
           "unexpected failures: #{inspect(Enum.filter(report.findings, &(&1.result == :failed)))}"

    assert report.summary.incomplete == 0,
           "unexpected incomplete: #{inspect(Enum.filter(report.findings, &(&1.result == :incomplete)))}"

    # Verify zero legacy algorithms or SHA-256 refs in the exported bundle.
    encoded_bundle = RecurseVerify.Canonical.encode(bundle)
    refute encoded_bundle =~ "bytes:sha256:"
    refute encoded_bundle =~ "evidence:sha256:"
    refute encoded_bundle =~ "key:ed25519:"
    refute encoded_bundle =~ "key:es256:"
    assert Enum.all?(bundle["keys"], &(&1["algorithm"] in ["ml-dsa-87", "es384"]))
  end

  defp root_entry(signer) do
    %{
      "publicKey" => %{
        "algorithm" => signer.algorithm,
        "bytes" => Base.encode64(signer.public_key)
      },
      "holder" => "person",
      "custody" => "hardware"
    }
  end

  defp wire_key(signer) do
    %{
      "keyid" => signer.key_id,
      "algorithm" => signer.algorithm,
      "bytes" => Base.encode64(signer.public_key)
    }
  end
end
