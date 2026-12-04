defmodule Mix.Tasks.Recurse.Provenance.VerifyTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  alias Mix.Tasks.Recurse.Provenance.Verify

  @cases Path.expand("vectors/cases", __DIR__)
  @block0 Path.expand("../../../genesis/block-0-r5e-api.json", __DIR__)

  setup do
    shell = Mix.shell()
    Mix.shell(Mix.Shell.IO)
    on_exit(fn -> Mix.shell(shell) end)
  end

  defp flags(name) do
    settings =
      [@cases, name, "case.json"]
      |> Path.join()
      |> File.read!()
      |> JSON.decode!()

    Enum.flat_map(settings["trustedProfiles"] || [], &["--trust", &1]) ++
      Enum.flat_map(settings["trustedPublishers"] || [], &["--publisher", &1]) ++
      Enum.flat_map(settings["r5eEndorsers"] || [], &["--r5e-endorser", &1]) ++
      Enum.flat_map(settings["trustedRoots"] || [], &["--root", &1]) ++
      if(settings["trustedChain"], do: ["--chain", settings["trustedChain"]], else: []) ++
      if(settings["minStartSeq"],
        do: ["--min-start-seq", to_string(settings["minStartSeq"])],
        else: []
      )
  end

  @tag :tmp_dir
  test "a sound bundle prints its summary, writes the report and returns", %{tmp_dir: dir} do
    name = "extension-two-reader-trusted-publisher"
    report = Path.join(dir, "report.json")
    bundle = Path.join([@cases, name, "bundle.json"])

    output = capture_io(fn -> Verify.run([bundle, "--report", report] ++ flags(name)) end)

    assert output =~ "0 failed, 0 could not be checked"

    expected = [@cases, name, "expected-report.json"] |> Path.join() |> File.read!()
    assert JSON.decode!(File.read!(report)) == JSON.decode!(expected)
  end

  test "a bundle with a failed check exits 1 and names the check" do
    name = "mldsa87-tampered-payload-bad-signature"
    bundle = Path.join([@cases, name, "bundle.json"])

    output =
      capture_io(fn ->
        assert catch_exit(Verify.run([bundle] ++ flags(name))) == {:shutdown, 1}
      end)

    assert output =~ "failed  layer 1  signature  bad_signature"
  end

  test "a check that could not be performed exits 3, unless the reader accepts it" do
    bundle = Path.join([@cases, "valid-single-record-ml-dsa-87", "bundle.json"])

    output =
      capture_io(fn -> assert catch_exit(Verify.run([bundle])) == {:shutdown, 3} end)

    assert output =~ "incomplete  layer 2  authority  profile_not_trusted"

    accepted = capture_io(fn -> Verify.run([bundle, "--allow-incomplete"]) end)
    assert accepted =~ "incomplete  layer 2  authority  profile_not_trusted"
  end

  @tag :tmp_dir
  test "Founding Block 0 verifies under --profile r5e-api and fails closed under default cnsa2-v1",
       %{tmp_dir: dir} do
    report = Path.join(dir, "block0-report.json")

    output =
      capture_io(fn -> Verify.run([@block0, "--profile", "r5e-api", "--report", report]) end)

    assert output =~ "0 failed, 0 could not be checked"

    sha256 =
      report
      |> File.read!()
      |> then(&:crypto.hash(:sha256, &1))
      |> Base.encode16(case: :lower)

    assert sha256 == "c379ee8e555219daad6e2e0c3c7cf2ab0009a2823ea6f75eb914aaef3365d9ed"

    # Default cnsa2-v1 fails closed on historical SHA-256 Block 0.
    capture_io(fn ->
      assert catch_exit(Verify.run([@block0])) == {:shutdown, 1}
    end)
  end

  test "Ruling 2: standalone --root without --chain exits 2 under cnsa2-v1" do
    bundle = Path.join([@cases, "valid-single-record-ml-dsa-87", "bundle.json"])
    root = "key:ml-dsa-87:sha384:" <> String.duplicate("a", 96)

    capture_io(:stderr, fn ->
      assert catch_exit(Verify.run([bundle, "--root", root])) == {:shutdown, 2}
    end)
  end

  @tag :tmp_dir
  test "a file that is not JSON exits 2", %{tmp_dir: dir} do
    path = Path.join(dir, "not.json")
    File.write!(path, "not json")

    capture_io(:stderr, fn ->
      assert catch_exit(Verify.run([path])) == {:shutdown, 2}
    end)
  end
end
