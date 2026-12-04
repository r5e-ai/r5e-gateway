defmodule Recurse.Provenance.PublicationTest do
  use ExUnit.Case, async: true

  alias Recurse.Provenance.{
    Body,
    Definitions,
    Envelope,
    Evidence,
    Export,
    Key,
    Profile,
    Publication,
    Ref,
    Suite
  }

  defp publisher, do: Key.generate("ml-dsa-87")

  defp sound_bundle do
    issuer = Key.generate("ml-dsa-87")
    args = ~s({"command":"ls -la"})
    policy = ~s[permit (principal, action == Action::"invoke_tool", resource);\n]

    {:ok, profile} =
      Profile.new(
        bindings: [
          %{
            stream_prefix: "urn:r5e:stream:test:",
            actor_prefixes: ["urn:r5e:principal:test:"],
            issuer_keys: [issuer.key_id],
            sealer_keys: [issuer.key_id]
          }
        ],
        failure_domain: "test",
        deployment_policy_ref: Ref.bytes("deployment")
      )

    profile_ref = Profile.ref(profile)
    path = "provenance.r5e.io/v2/ToolCall"
    {:ok, %{ref: schema_ref}} = Definitions.fetch(path)

    evidence =
      Evidence.new(
        kind_path: path,
        schema_ref: schema_ref,
        profile_ref: profile_ref,
        issuer: issuer.key_id,
        actor: "urn:r5e:principal:test:alice",
        stream: "urn:r5e:stream:test:gateway:0",
        seq: 1,
        previous: nil,
        captured_at: ~U[2026-12-03 12:00:00Z],
        body:
          Body.tool_call(
            tool: "shell",
            content_ref: Ref.bytes(args),
            media_type: "application/json",
            size: byte_size(args),
            policy:
              Body.policy_evaluation(
                policy_ref: Ref.bytes(policy),
                outcome: "allow",
                input_refs: [Ref.bytes(args)]
              )
          )
      )

    {:ok, signed} = Envelope.sign(evidence, issuer)

    {:ok, bundle} =
      Export.build(
        records: [signed.envelope],
        blobs: [{Profile.encode(profile), nil}, {args, nil}, {policy, nil}],
        keys: [
          %{key_id: issuer.key_id, algorithm: issuer.algorithm, public_key: issuer.public_key}
        ]
      )

    {bundle, [profile_ref]}
  end

  defp publication_codes(result) do
    for %{check: :publication, code: code} <- result.findings, uniq: true, do: code
  end

  test "an issued set names every installed definition and checks out" do
    signer = publisher()
    assert {:ok, set} = Publication.issue(signer, name: "meridian")
    assert {:ok, ^set} = Publication.check(set)
    assert Publication.publishers(set) == [signer.key_id]

    assert %{"records" => [_one], "keys" => [%{"keyid" => keyid}], "blobs" => blobs} = set
    assert keyid == signer.key_id
    # The publisher's profile, then one document per definition.
    assert length(blobs) == length(Definitions.documents()) + 1
  end

  test "a carried publication turns 'not carried' into 'ok' for a reader who trusts the publisher" do
    signer = publisher()
    {:ok, set} = Publication.issue(signer)
    {bundle, profiles} = sound_bundle()

    before =
      Export.verify(bundle, trusted_profiles: profiles, trusted_publishers: [signer.key_id])

    assert publication_codes(before) == ["publication_not_carried"]

    carried = Publication.carry(bundle, [set])
    [profile_blob | _] = set["blobs"]

    trusting =
      Export.verify(carried,
        trusted_profiles: profiles ++ [profile_blob["ref"]],
        trusted_publishers: [signer.key_id]
      )

    assert publication_codes(trusting) == ["ok"]
    assert %{failed: 0, incomplete: 0} = trusting.summary

    # The same file, read by someone who has not chosen to trust that key.
    stranger = Export.verify(carried, trusted_profiles: profiles, trusted_publishers: [])
    assert publication_codes(stranger) == ["publisher_not_trusted"]
    assert stranger.summary.failed == 0
  end

  test "es384 publisher is refused under cnsa2-v1 role rules" do
    signer = Key.generate("es384")
    assert {:ok, set} = Publication.issue(signer)
    assert {:error, :not_a_verifiable_publication} = Publication.check(set)
  end

  test "carrying twice adds nothing the second time" do
    {:ok, set} = Publication.issue(publisher())
    {bundle, _} = sound_bundle()
    once = Publication.carry(bundle, [set])
    assert Publication.carry(once, [set, set]) == once
  end

  test "a set is refused when its record, key or blob has been altered" do
    {:ok, set} = Publication.issue(publisher())
    {:ok, other} = Publication.issue(publisher())

    # Another publisher's key under this record: the signature cannot be checked.
    assert {:error, :not_a_verifiable_publication} =
             Publication.check(%{set | "keys" => other["keys"]})

    [%{"ref" => ref} | rest] = set["blobs"]
    swapped = [%{"ref" => ref, "base64" => Base.encode64("something else")} | rest]

    assert {:error, :blob_differs_from_its_reference} =
             Publication.check(%{set | "blobs" => swapped})

    [key] = set["keys"]

    assert {:error, :key_differs_from_its_id} =
             Publication.check(%{set | "keys" => [%{key | "bytes" => Base.encode64(<<0::256>>)}]})

    assert {:error, :not_a_carried_set} = Publication.check(%{"records" => "none"})
  end

  test "passing a set on keeps what is well formed and drops the rest" do
    {:ok, set} = Publication.issue(publisher())
    [record] = set["records"]
    [key] = set["keys"]

    mixed = %{
      "records" => [record, %{"ref" => record["ref"], "envelope" => %{}}, "nonsense"],
      "keys" => [key, %{key | "bytes" => Base.encode64(<<0::256>>)}],
      "blobs" => set["blobs"] ++ [%{"ref" => "bytes:sha384:00", "base64" => "AAAA"}]
    }

    assert Publication.readable(mixed) == set
    assert Publication.readable("nonsense") == %{"records" => [], "keys" => [], "blobs" => []}
    assert Publication.readable(%{"records" => "x"})["records"] == []
  end

  test "a record that is not a publication is not carried as one" do
    {bundle, _} = sound_bundle()

    assert {:error, :not_a_verifiable_publication} =
             Publication.check(Map.take(bundle, ["records", "keys", "blobs"]))
  end

  test "a private key file gives the signer its public half names" do
    # Default cnsa2-v1 suite accepts es384 PEM (root-only) and refuses ed25519/es256 PEM.
    {public, private} = :crypto.generate_key(:ecdh, :secp384r1)
    oid = :pubkey_cert_records.namedCurves(:secp384r1)

    der =
      :public_key.der_encode(
        :ECPrivateKey,
        {:ECPrivateKey, 1, private, {:namedCurve, oid}, :asn1_NOVALUE, :asn1_NOVALUE}
      )

    pem = :public_key.pem_encode([{:ECPrivateKey, der, :not_encrypted}])
    assert {:ok, signer} = Key.signer_from_pem(pem)
    assert signer.algorithm == "es384"
    assert signer.public_key == public
    assert {:ok, signature} = signer.sign.("message")
    assert Key.verify("es384", "message", signature, public)

    # Legacy ed25519 and es256 PEM require explicit legacy suite opt-in.
    for {type, curve, algorithm} <- [
          {:eddsa, :ed25519, "ed25519"},
          {:ecdh, :secp256r1, "es256"}
        ] do
      {pub, priv} = :crypto.generate_key(type, curve)
      c_oid = :pubkey_cert_records.namedCurves(curve)

      c_der =
        :public_key.der_encode(
          :ECPrivateKey,
          {:ECPrivateKey, 1, priv, {:namedCurve, c_oid}, :asn1_NOVALUE, :asn1_NOVALUE}
        )

      c_pem = :public_key.pem_encode([{:ECPrivateKey, c_der, :not_encrypted}])
      assert {:error, _} = Key.signer_from_pem(c_pem)

      assert {:ok, leg_signer} = Key.signer_from_pem(c_pem, Suite.legacy_v2_sha256())
      assert leg_signer.algorithm == algorithm
      assert leg_signer.public_key == pub
      assert {:ok, sig} = leg_signer.sign.("message")
      assert Key.verify(algorithm, "message", sig, pub, Suite.legacy_v2_sha256())
    end

    assert {:error, :unreadable_private_key} = Key.signer_from_pem("not a key")
  end
end
