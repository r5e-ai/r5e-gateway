defmodule Mix.Tasks.Recurse.Provenance.Verify do
  @shortdoc "Verify a Provenance v2 export bundle offline"
  @moduledoc """
  Verifies an export bundle offline under `r5e.suite/cnsa2-v1` (Amendment A12),
  or under explicit `--profile r5e-api` for historical Founding Block 0 bundles.

      mix recurse.provenance.verify BUNDLE
          [--profile r5e-api]
          [--trust PROFILE_REF | --trusted-profile PROFILE_REF]...
          [--publisher KEY_ID[=DOMAIN,...] | --trusted-publisher KEY_ID[=DOMAIN,...]]...
          [--r5e-endorser KEY_ID]...
          [--chain REF | --trusted-chain REF [--min-start-seq N]]
          [--root KEY_ID | --trusted-root KEY_ID]...
          [--definitions-dir PATH]
          [--report FILE]
          [--allow-incomplete]

  Under `r5e.suite/cnsa2-v1` (default), `--root` / `--trusted-root` requires
  `--chain` / `--trusted-chain` (A12 §4.2 Ruling 2); standalone `--root`
  without `--chain` exits with status `2`.

  Exit status:

    * 0 — every check was performed and held
    * 1 — a check failed
    * 2 — invalid arguments or unreadable input
    * 3 — nothing failed, but some check could not be performed
  """
  use Mix.Task

  @requirements ["app.config"]

  alias Recurse.Provenance.{Export, Suite}

  @impl true
  def run(args) do
    {:ok, _} = Application.ensure_all_started(:crypto)
    {:ok, _} = Application.ensure_all_started(:public_key)

    {opts, positional} = parse_args!(args)

    path =
      case positional do
        [path] ->
          path

        _ ->
          Mix.shell().error(
            "usage: mix recurse.provenance.verify BUNDLE [--profile r5e-api] [--chain REF]"
          )

          exit({:shutdown, 2})
      end

    bundle =
      with {:ok, text} <- File.read(path),
           {:ok, bundle} when is_map(bundle) <- JSON.decode(text) do
        bundle
      else
        _ ->
          Mix.shell().error("#{path} is not a readable JSON object")
          exit({:shutdown, 2})
      end

    trusted_profiles =
      Keyword.get_values(opts, :trust) ++ Keyword.get_values(opts, :trusted_profile)

    trusted_publishers =
      Keyword.get_values(opts, :publisher) ++ Keyword.get_values(opts, :trusted_publisher)

    r5e_endorsers = Keyword.get_values(opts, :r5e_endorser)

    raw_roots = Keyword.get_values(opts, :root) ++ Keyword.get_values(opts, :trusted_root)

    trusted_roots =
      cond do
        raw_roots != [] -> raw_roots
        Keyword.get(opts, :establish_authority, false) -> []
        true -> nil
      end

    trusted_chain = opts[:chain] || opts[:trusted_chain]

    if opts[:chain] && opts[:trusted_chain] do
      Mix.shell().error("--chain / --trusted-chain may not be specified more than once")
      exit({:shutdown, 2})
    end

    suite =
      case opts[:profile] do
        "r5e-api" -> Suite.legacy_v2_sha256()
        nil -> Suite.default()
        other -> fail_input("unknown --profile #{inspect(other)} (supported: r5e-api)")
      end

    definitions =
      case opts[:definitions_dir] do
        nil ->
          fn _ -> :error end

        dir ->
          case Export.load_definitions_dir(dir, suite) do
            {:ok, map} -> map
            {:error, msg} -> fail_input(msg)
          end
      end

    result =
      try do
        Export.verify(bundle,
          profile: opts[:profile],
          trusted_profiles: trusted_profiles,
          trusted_publishers: trusted_publishers,
          r5e_endorsers: r5e_endorsers,
          trusted_roots: trusted_roots,
          trusted_chain: trusted_chain,
          min_start_seq: opts[:min_start_seq],
          definitions: definitions
        )
      rescue
        e in ArgumentError -> fail_input(Exception.message(e))
      end

    if start = result.start do
      Mix.shell().info(
        "start of #{start["deployment"]}: carried to position #{start["headSeq"]} " <>
          "(#{start["headCapturedAt"]}); chain #{start["chain"] || "not established"}"
      )
    end

    if file = opts[:report], do: File.write!(file, Export.report_json(result))

    %{ok: ok, failed: failed, incomplete: incomplete} = result.summary
    Mix.shell().info("#{ok} held, #{failed} failed, #{incomplete} could not be checked")

    for f <- result.findings, f.result != :ok do
      Mix.shell().info(
        "  #{f.result}  layer #{f.layer}  #{f.check}  #{f.code}  #{f.subject}" <>
          if(f.about, do: "  (#{f.about})", else: "")
      )
    end

    cond do
      failed > 0 -> exit({:shutdown, 1})
      incomplete > 0 and not Keyword.get(opts, :allow_incomplete, false) -> exit({:shutdown, 3})
      true -> :ok
    end
  end

  defp parse_args!(args) do
    OptionParser.parse!(args,
      strict: [
        profile: :string,
        trust: :keep,
        trusted_profile: :keep,
        publisher: :keep,
        trusted_publisher: :keep,
        r5e_endorser: :keep,
        root: :keep,
        trusted_root: :keep,
        establish_authority: :boolean,
        chain: :string,
        trusted_chain: :string,
        min_start_seq: :integer,
        definitions_dir: :string,
        report: :string,
        allow_incomplete: :boolean
      ]
    )
  rescue
    e in OptionParser.ParseError -> fail_input(Exception.message(e))
  end

  defp fail_input(message) do
    Mix.shell().error(message)
    exit({:shutdown, 2})
  end
end
