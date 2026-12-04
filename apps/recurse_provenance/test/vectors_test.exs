defmodule Recurse.Provenance.VectorsTest do
  @moduledoc """
  The ratified Amendment A12 (`r5e.suite/cnsa2-v1`) conformance corpus,
  base definitions, NIST ACVP & C2SP Wycheproof ML-DSA-87 primitive vectors,
  and Founding Block 0 compatibility check.
  """
  use ExUnit.Case, async: true

  alias Recurse.Provenance.{Definitions, Export, Key, Ref}
  alias RecurseVerify.Canonical

  @dir Path.expand("vectors/cases", __DIR__)
  @primitives Path.expand("vectors/primitives", __DIR__)
  @block0 Path.expand("../../../genesis/block-0-r5e-api.json", __DIR__)
  @cases @dir
         |> File.ls!()
         |> Enum.filter(&File.regular?(Path.join([@dir, &1, "bundle.json"])))
         |> Enum.sort()

  for name <- @cases do
    test "case #{name}" do
      dir = Path.join(@dir, unquote(name))
      read = fn file -> dir |> Path.join(file) |> File.read!() |> JSON.decode!() end

      settings = read.("case.json")
      defs_dir = Path.join(dir, "definitions")

      defs =
        if File.dir?(defs_dir) do
          {:ok, map} = Export.load_definitions_dir(defs_dir)
          map
        else
          %{}
        end

      report =
        Export.verify(read.("bundle.json"),
          trusted_profiles: settings["trustedProfiles"] || [],
          trusted_publishers: settings["trustedPublishers"] || [],
          r5e_endorsers: settings["r5eEndorsers"] || [],
          trusted_roots: settings["trustedRoots"],
          trusted_chain: settings["trustedChain"],
          min_start_seq: settings["minStartSeq"],
          definitions: defs
        )

      expected_canon = Canonical.encode(read.("expected-report.json"))
      assert Export.report_json(report) == expected_canon
    end
  end

  test "active A12 conformance corpus has all 85 cases and covers core A12 finding codes" do
    assert length(@cases) == 85

    codes =
      for name <- @cases,
          finding <-
            (Path.join([@dir, name, "expected-report.json"])
             |> File.read!()
             |> JSON.decode!())["findings"],
          into: MapSet.new(),
          do: {finding["check"], finding["result"], finding["code"]}

    for expected <- [
          {"suite", "ok", "ok"},
          {"suite", "failed", "missing_suite_revision"},
          {"suite", "failed", "unsupported_suite_revision"},
          {"signature", "failed", "unsupported_algorithm"},
          {"signature", "failed", "algorithm_not_allowed_for_role"},
          {"signature", "failed", "bad_signature"},
          {"signature", "failed", "key_mismatch"},
          {"body", "failed", "core_definition_mismatch"},
          {"body", "failed", "body_does_not_match_definition"},
          {"body", "failed", "algorithm_not_allowed_for_role"},
          {"start", "failed", "insufficient_pq_root_quorum"},
          {"start", "failed", "pinned_root_not_in_chain"},
          {"authority", "failed", "quorum_not_met"},
          {"authority", "incomplete", "unauthenticated_definition"},
          {"cross_suite_citation", "incomplete", "cross_suite_membership_unchecked"},
          {"epoch", "ok", "ok"},
          {"membership", "ok", "ok"}
        ] do
      assert expected in codes, "no vector produces #{inspect(expected)}"
    end
  end

  test "all 28 base definition documents match the synced A12 index byte-for-byte" do
    dir = Path.expand("vectors/definitions", __DIR__)
    index = dir |> Path.join("index.json") |> File.read!() |> JSON.decode!()
    installed = Map.new(Definitions.documents(), &{&1.kind_path, &1})

    assert map_size(index) == 28
    assert index |> Map.values() |> Enum.uniq() |> length() == 28

    for {path, ref} <- index do
      bytes = File.read!(Path.join(dir, path <> ".json"))
      assert Ref.bytes(bytes) == ref
      assert installed[path].ref == ref
      assert installed[path].bytes == bytes
      assert %{"format" => "r5e.kind-definition/v1", "kind" => ^path} = JSON.decode!(bytes)
    end
  end

  test "Founding Block 0 verifies under explicit profile r5e-api and fails closed under cnsa2-v1" do
    bundle = @block0 |> File.read!() |> JSON.decode!()

    legacy = Export.verify(bundle, profile: "r5e-api")
    assert legacy.summary == %{ok: 122, failed: 0, incomplete: 0}

    legacy_sha =
      legacy
      |> Export.report_json()
      |> then(&:crypto.hash(:sha256, &1))
      |> Base.encode16(case: :lower)

    assert legacy_sha == "c379ee8e555219daad6e2e0c3c7cf2ab0009a2823ea6f75eb914aaef3365d9ed"

    default_res = Export.verify(bundle)
    assert default_res.summary.failed > 0

    default_sha =
      default_res
      |> Export.report_json()
      |> then(&:crypto.hash(:sha256, &1))
      |> Base.encode16(case: :lower)

    assert default_sha == "c0f634d0452881c4b6dab8485233bfb3366264ee8ccb596a955054e1c27e1761"
  end

  test "Ruling 2 rejects standalone trusted_roots without trusted_chain under cnsa2-v1" do
    bundle =
      Path.join([@dir, "valid-single-record-ml-dsa-87", "bundle.json"])
      |> File.read!()
      |> JSON.decode!()

    root = "key:ml-dsa-87:sha384:" <> String.duplicate("a", 96)

    assert_raise ArgumentError, ~r/trusted_roots requires trusted_chain/, fn ->
      Export.verify(bundle, trusted_roots: [root])
    end

    assert_raise ArgumentError, ~r/trusted_roots cannot be empty/, fn ->
      Export.verify(bundle,
        trusted_chain: "evidence:sha384:" <> String.duplicate("b", 96),
        trusted_roots: []
      )
    end
  end

  test "OTP 29 ML-DSA-87 passes all pure empty-context NIST ACVP sigVer vectors" do
    data =
      @primitives
      |> Path.join("nist-acvp-ml-dsa-87-sigver.json")
      |> File.read!()
      |> JSON.decode!()

    checked =
      for group <- data["testGroups"],
          group["signatureInterface"] == "external",
          group["preHash"] == "pure",
          t <- group["tests"],
          Map.get(t, "context", "") == "" do
        pk = Base.decode16!(t["pk"], case: :mixed)
        sig = Base.decode16!(t["signature"], case: :mixed)
        msg = Base.decode16!(t["message"], case: :mixed)
        assert Key.verify("ml-dsa-87", msg, sig, pk) == t["testPassed"], "ACVP tcId=#{t["tcId"]}"
        t["tcId"]
      end

    # OTP 29 :crypto.verify/5 implements pure empty-context ML-DSA-87 (matching r5e cnsa2-v1);
    # the other 14 external/pure vectors use non-empty FIPS 204 context strings and the 15
    # internal vectors use externalMu.
    assert length(checked) == 1
  end

  test "OTP 29 ML-DSA-87 passes all empty-context C2SP Wycheproof verify vectors" do
    data =
      @primitives
      |> Path.join("wycheproof-ml-dsa-87-verify.json")
      |> File.read!()
      |> JSON.decode!()

    checked =
      for group <- data["testGroups"],
          pk = Base.decode16!(group["publicKey"], case: :mixed),
          t <- group["tests"],
          Map.get(t, "ctx", "") == "" do
        sig = Base.decode16!(t["sig"], case: :mixed)
        msg = Base.decode16!(t["msg"], case: :mixed)
        expected = t["result"] == "valid"
        assert Key.verify("ml-dsa-87", msg, sig, pk) == expected, "Wycheproof tcId=#{t["tcId"]}"
        t["tcId"]
      end

    assert length(checked) == 38
  end
end
