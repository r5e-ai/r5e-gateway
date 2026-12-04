defmodule Recurse.Provenance.Export do
  @moduledoc """
  The offline export bundle and its verification (contract §8, Amendment A12).

  A bundle carries a selected set of signed records together with what a
  reader needs to check them without calling anyone: definitions and
  profiles as raw bytes, public keys, seals, membership proofs, and an
  explicit list of what was left out.

  `verify/2` defaults to `r5e.suite/cnsa2-v1` (SHA-384, ML-DSA-87,
  root-only ES384 bounded by `count(es384) < threshold`, R1 Uniform
  Quorum, frozen `core.r5e.io/*` & `provenance.r5e.io/*` definition
  pinning, namespace-scoped extension trust, and Ruling 2 requiring
  `:trusted_chain` whenever `:trusted_roots` is given). Historical
  pre-A12 bundles such as Founding Block 0 require explicit opt-in via
  `profile: "r5e-api"` or `suite: :legacy_v2_sha256`.
  """

  alias Recurse.Provenance.{
    Authority,
    Definitions,
    Envelope,
    Epoch,
    Evidence,
    Profile,
    Ref,
    Retention,
    Schema,
    Start,
    Suite
  }

  alias RecurseVerify.Canonical

  @format "r5e.provenance-export/v2"
  @report_format "r5e.provenance-verify-report/v2"
  @max_safe_integer 9_007_199_254_740_991

  @base "provenance.r5e.io/v2/"
  @seal_path @base <> "EpochSeal"
  @checkpoint_path @base <> "Checkpoint"
  @publication_path @base <> "DefinitionPublished"
  @chain_started_path @base <> "ChainStarted"
  @endorsement_path @base <> "Endorsement"
  @revocation_path @base <> "Revocation"
  @approval_path @base <> "RootChangeApproval"
  @principal_path @base <> "Principal"
  @succession_path @base <> "Succession"

  @auth_def_exempt_kinds [
    @chain_started_path,
    @base <> "Deployment",
    @base <> "RootsChanged",
    @approval_path,
    @publication_path
  ]
  @a5_exempt_kinds [@principal_path, @succession_path | @auth_def_exempt_kinds]

  @r5e_api_chain_ref "evidence:sha256:7c45caf3de9a3014b662d67c44705b6fdb180c06492abbb9e4a216828ef686c5"
  @r5e_api_publisher_pin "key:es256:sha256:2685eeac8d06dd75811f6b14fb45bde55c657957e3adface2ff8b0379c31cc33=r5e.io"

  @type finding :: %{
          layer: 1 | 2 | 3,
          subject: String.t(),
          check: atom(),
          result: :ok | :failed | :incomplete,
          code: String.t(),
          about: String.t() | nil
        }

  # -- building ----------------------------------------------------------

  @doc """
  Assemble a bundle.

    * `:query`, `:at` — the requested selection and frontier
    * `:records` — signed envelopes (maps)
    * `:blobs` — `[{bytes, media_type | nil}]`; references are computed
    * `:keys` — `[%{key_id:, algorithm:, public_key:}]`
    * `:seals`, `:checkpoints` — evidence references among the records
    * `:proofs` — `[%{record:, seal:, index:, siblings:}]`
    * `:omissions` — `[%{ref:, reason:, detail: nil}]`
    * `:suite` — cryptographic suite (default `Suite.default()`)
  """
  @spec build(keyword() | map()) :: {:ok, map()} | {:error, term()}
  def build(fields) do
    f = Map.new(fields)
    suite = Suite.resolve(Map.get(f, :suite))

    with {:ok, records} <- records(Map.get(f, :records, []), suite) do
      bundle = %{
        "format" => @format,
        "scope" => %{"query" => Map.get(f, :query, %{}), "at" => Map.get(f, :at, [])},
        "records" => records,
        "blobs" =>
          f
          |> Map.get(:blobs, [])
          |> Enum.map(fn {bytes, media_type} ->
            put_optional(
              %{"ref" => Ref.bytes(bytes, suite), "base64" => Base.encode64(bytes)},
              "mediaType",
              media_type
            )
          end)
          |> Enum.uniq_by(& &1["ref"]),
        "keys" =>
          f
          |> Map.get(:keys, [])
          |> Enum.map(
            &%{
              "keyid" => &1.key_id,
              "algorithm" => &1.algorithm,
              "bytes" => Base.encode64(&1.public_key)
            }
          )
          |> Enum.uniq_by(& &1["keyid"]),
        "seals" => Map.get(f, :seals, []),
        "checkpoints" => Map.get(f, :checkpoints, []),
        "proofs" =>
          Enum.map(Map.get(f, :proofs, []), fn p ->
            %{
              "record" => p.record,
              "seal" => p.seal,
              "index" => p.index,
              "siblings" => p.siblings
            }
          end),
        "publicationProofs" => [],
        "omissions" =>
          Enum.map(Map.get(f, :omissions, []), fn o ->
            put_optional(%{"ref" => o.ref, "reason" => o.reason}, "detail", o[:detail])
          end)
      }

      case Schema.validate(Definitions.export_schema(), bundle, suite) do
        :ok -> {:ok, bundle}
        {:error, problems} -> {:error, {:malformed_export, problems}}
      end
    end
  end

  defp records(envelopes, suite) do
    envelopes
    |> Enum.reduce_while({:ok, []}, fn envelope, {:ok, acc} ->
      case Envelope.open(envelope, suite: suite) do
        {:ok, %{ref: ref}} -> {:cont, {:ok, [%{"ref" => ref, "envelope" => envelope} | acc]}}
        {:error, reason} -> {:halt, {:error, {:unreadable_record, reason}}}
      end
    end)
    |> case do
      {:ok, acc} -> {:ok, Enum.reverse(acc)}
      error -> error
    end
  end

  # -- verifying ---------------------------------------------------------

  @doc """
  Verify a bundle offline.

  Options:

    * `:profile` — optional verification profile (`"r5e-api"` pins
      `Suite.legacy_v2_sha256()`, the Founding Block 0 chain reference,
      and the r5e.io publisher pin).
    * `:suite` — `Suite.t() | :cnsa2_v1 | :legacy_v2_sha256 | String.t()`
      (default `Suite.default()`).
    * `:trusted_profiles` — `profileRef`s the reader accepts as in force.
    * `:trusted_publishers` — publisher pins (`<keyid>` or `<keyid>=<d1>,<d2>`).
    * `:r5e_endorsers` — R5E endorsement publisher key IDs for `report.definitions`.
    * `:trusted_roots` — pinned root key IDs (under `cnsa2-v1`, requires
      `:trusted_chain` per A12 §4.2 Ruling 2).
    * `:trusted_chain` — pinned `Deployment` chain reference.
    * `:min_start_seq` — minimum required start-stream head sequence (>= 2).
    * `:definitions` — `(schema_ref -> {:ok, bytes} | :error)` or map `%{ref => bytes}`
      for reader-installed extension definitions.
  """
  @spec verify(map(), keyword()) :: %{
          start: map() | nil,
          definitions: [map()] | nil,
          findings: [finding()],
          summary: map()
        }
  def verify(bundle, opts \\ []) do
    {suite, opts} = resolve_profile_and_suite!(opts)
    validate_reader_options!(opts, suite)

    export_schema_suite = if suite.enforce_pq_quorum?, do: nil, else: suite

    {findings, start, definitions} =
      with true <- is_map(bundle),
           :ok <- Schema.validate(Definitions.export_schema(), bundle, export_schema_suite),
           true <-
             not suite.enforce_pq_quorum? or bundle_top_level_refs_match_suite?(bundle, suite),
           refs = Enum.map(bundle["records"], & &1["ref"]),
           true <- refs == Enum.uniq(refs) do
        verify_bundle(bundle, opts, suite)
      else
        _ -> {[finding(1, "bundle", :shape, :failed, "malformed_bundle")], nil, nil}
      end

    findings =
      Enum.sort_by(
        findings,
        &{&1.layer, &1.subject, Atom.to_string(&1.check), &1.code, &1.about || ""}
      )

    %{
      start: start,
      definitions: definitions,
      findings: findings,
      summary: %{
        ok: Enum.count(findings, &(&1.result == :ok)),
        failed: Enum.count(findings, &(&1.result == :failed)),
        incomplete: Enum.count(findings, &(&1.result == :incomplete))
      }
    }
  end

  @doc "Whether a report has no failed check. Incomplete checks are not failures and not successes."
  @spec sound?(%{summary: map()}) :: boolean()
  def sound?(%{summary: %{failed: failed}}), do: failed == 0

  @doc """
  The report as a plain JSON value, byte-identical across implementations
  for the same bundle and trust input.
  """
  @spec report(%{findings: [finding()], summary: map()}) :: map()
  def report(%{findings: findings, summary: summary} = result) do
    base = %{
      "format" => @report_format,
      "summary" => %{
        "ok" => summary.ok,
        "failed" => summary.failed,
        "incomplete" => summary.incomplete
      },
      "findings" =>
        Enum.map(findings, fn f ->
          %{
            "layer" => f.layer,
            "subject" => f.subject,
            "check" => Atom.to_string(f.check),
            "result" => Atom.to_string(f.result),
            "code" => f.code,
            "about" => f.about
          }
        end)
    }

    base =
      case Map.get(result, :start) do
        nil -> base
        head -> Map.put(base, "start", head)
      end

    case Map.get(result, :definitions) do
      [_ | _] = defs -> Map.put(base, "definitions", defs)
      _ -> base
    end
  end

  @doc "The report in Core canonical JSON bytes."
  @spec report_json(%{findings: [finding()], summary: map()}) :: binary()
  def report_json(result), do: Canonical.encode(report(result))

  @doc """
  Load reader-installed extension definitions from a directory tree (`*.json`),
  keyed by `bytes:<hash>:<hex>` under `suite`.
  """
  @spec load_definitions_dir(Path.t(), Suite.t()) ::
          {:ok, %{String.t() => binary()}} | {:error, String.t()}
  def load_definitions_dir(dir, suite \\ Suite.default()) do
    suite = Suite.resolve(suite)

    if File.dir?(dir) do
      files = Path.wildcard(Path.join(dir, "**/*.json")) |> Enum.sort()

      Enum.reduce_while(files, {:ok, %{}}, fn path, {:ok, acc} ->
        if File.regular?(path) do
          case File.read(path) do
            {:ok, raw} -> {:cont, {:ok, Map.put(acc, Ref.bytes(raw, suite), raw)}}
            {:error, reason} -> {:halt, {:error, "cannot read #{path}: #{inspect(reason)}"}}
          end
        else
          {:cont, {:ok, acc}}
        end
      end)
    else
      {:error, "no definitions directory at #{dir}"}
    end
  end

  # -- option & top-level suite checks -----------------------------------------

  defp resolve_profile_and_suite!(opts) do
    case Keyword.get(opts, :profile) do
      nil ->
        {Suite.resolve(Keyword.get(opts, :suite)), opts}

      "r5e-api" ->
        suite = Suite.legacy_v2_sha256()
        roots = Keyword.get(opts, :trusted_roots)
        chain = Keyword.get(opts, :trusted_chain)

        chain =
          if roots == nil do
            if chain != nil do
              raise ArgumentError,
                    "trusted_chain cannot be specified together with profile r5e-api"
            end

            @r5e_api_chain_ref
          else
            chain
          end

        pubs = Keyword.get(opts, :trusted_publishers, [])
        pubs = if @r5e_api_publisher_pin in pubs, do: pubs, else: pubs ++ [@r5e_api_publisher_pin]

        updated =
          opts
          |> Keyword.put(:trusted_chain, chain)
          |> Keyword.put(:trusted_publishers, pubs)

        {suite, updated}

      other ->
        raise ArgumentError, "unknown profile #{inspect(other)} (supported: \"r5e-api\")"
    end
  end

  defp validate_reader_options!(opts, suite) do
    roots = Keyword.get(opts, :trusted_roots)
    chain = Keyword.get(opts, :trusted_chain)
    min_seq = Keyword.get(opts, :min_start_seq)
    pubs = Keyword.get(opts, :trusted_publishers, [])
    endorsers = Keyword.get(opts, :r5e_endorsers, [])

    if suite.enforce_pq_quorum? do
      if roots != nil do
        if chain == nil do
          raise ArgumentError, "trusted_roots requires trusted_chain under r5e.suite/cnsa2-v1"
        end

        if not is_list(roots) or roots == [] do
          raise ArgumentError, "trusted_roots cannot be empty under r5e.suite/cnsa2-v1"
        end

        Enum.each(roots, fn r ->
          if not is_binary(r) or r == "",
            do: raise(ArgumentError, "invalid trusted_root entry: #{inspect(r)}")
        end)
      end
    else
      if roots != nil and chain != nil do
        raise ArgumentError, "trusted_roots and trusted_chain are mutually exclusive"
      end
    end

    if chain != nil and not Suite.valid_evidence_ref?(chain, suite) do
      raise ArgumentError, "invalid trusted_chain reference: #{inspect(chain)}"
    end

    if min_seq != nil and
         (not is_integer(min_seq) or min_seq < 2 or min_seq > @max_safe_integer) do
      raise ArgumentError, "min_start_seq must be an integer >= 2, got #{inspect(min_seq)}"
    end

    _ = parse_publishers!(pubs)

    Enum.each(endorsers, fn e ->
      if not is_binary(e) or e == "",
        do: raise(ArgumentError, "invalid r5e_endorser entry: #{inspect(e)}")
    end)

    :ok
  end

  defp bundle_top_level_refs_match_suite?(bundle, suite) do
    scope_ok? =
      case bundle["scope"] do
        %{"at" => at_entries} when is_list(at_entries) ->
          Enum.all?(at_entries, &(is_map(&1) and Suite.valid_evidence_ref?(&1["event"], suite)))

        _ ->
          true
      end

    seals_ok? = Enum.all?(bundle["seals"] || [], &Suite.valid_evidence_ref?(&1, suite))
    cps_ok? = Enum.all?(bundle["checkpoints"] || [], &Suite.valid_evidence_ref?(&1, suite))

    omissions_ok? =
      Enum.all?(
        bundle["omissions"] || [],
        &(is_map(&1) and Suite.valid_exact_ref?(&1["ref"], suite))
      )

    keys_ok? =
      Enum.all?(bundle["keys"] || [], &(is_map(&1) and Suite.valid_key_id?(&1["keyid"], suite)))

    proofs_ok? =
      Enum.all?(bundle["proofs"] || [], fn p ->
        is_map(p) and
          Suite.valid_evidence_ref?(p["record"], suite) and
          Suite.valid_evidence_ref?(p["seal"], suite) and
          Enum.all?(p["siblings"] || [], &Suite.valid_digest?(&1, suite))
      end)

    pub_proofs_ok? =
      Enum.all?(bundle["publicationProofs"] || [], fn pp ->
        is_map(pp) and
          Suite.valid_bytes_ref?(pp["targetProfileRef"], suite) and
          Suite.valid_evidence_ref?(pp["commitment"], suite) and
          Suite.valid_bytes_ref?(pp["proofRef"], suite)
      end)

    scope_ok? and seals_ok? and cps_ok? and omissions_ok? and keys_ok? and proofs_ok? and
      pub_proofs_ok?
  end

  # -- main verification pipeline ----------------------------------------------

  defp verify_bundle(bundle, opts, suite) do
    {blobs, blob_findings} = blobs(bundle["blobs"], suite)
    {keys, key_findings} = keys(bundle["keys"])

    omitted =
      Enum.reduce(bundle["omissions"], %{}, &Map.put_new(&2, &1["ref"], &1["reason"]))

    trusted_profiles = MapSet.new(Keyword.get(opts, :trusted_profiles, []))
    publisher_domains = parse_publishers!(Keyword.get(opts, :trusted_publishers, []))
    r5e_endorsers = MapSet.new(Keyword.get(opts, :r5e_endorsers, []))
    installed_fn = normalize_installed_defs(Keyword.get(opts, :definitions))

    ctx = %{
      suite: suite,
      blobs: blobs,
      keys: keys,
      omitted: omitted,
      trusted: trusted_profiles,
      publishers: publisher_domains,
      r5e_endorsers: r5e_endorsers,
      installed_fn: installed_fn,
      roots: Keyword.get(opts, :trusted_roots),
      chain: Keyword.get(opts, :trusted_chain),
      opts: opts
    }

    # Layer 1: identity, ChainStarted.body.suite revision, and signatures
    {opened, opened_order_rev, suite_failed_refs, record_findings_rev} =
      Enum.reduce(bundle["records"], {%{}, [], MapSet.new(), []}, fn entry,
                                                                     {opened, order, sf, acc} ->
        case layer1(entry, ctx) do
          {:ok, record, suite_failed?, fs} ->
            sf = if suite_failed?, do: MapSet.put(sf, record.ref), else: sf
            {Map.put(opened, record.ref, record), [record | order], sf, Enum.reverse(fs, acc)}

          {:error, fs} ->
            {opened, order, sf, Enum.reverse(fs, acc)}
        end
      end)

    opened_list = Enum.reverse(opened_order_rev)
    record_findings = Enum.reverse(record_findings_rev)

    signature_results =
      for %{check: :signature, subject: s, result: r} <- record_findings, reduce: %{} do
        acc -> Map.update(acc, s, [r], &[r | &1])
      end

    all_sigs_ok_by_ref =
      Map.new(opened_list, fn rec ->
        sigs = Map.get(signature_results, rec.ref, [])
        {rec.ref, sigs != [] and Enum.all?(sigs, &(&1 == :ok))}
      end)

    any_sig_failed_by_ref =
      Map.new(opened_list, fn rec ->
        sigs = Map.get(signature_results, rec.ref, [])
        {rec.ref, :failed in sigs}
      end)

    # Layer 2 Pass 1a: evaluate DefinitionPublished bodies first
    {dp_recs, other_recs} =
      Enum.split_with(opened_list, &(Evidence.kind_path(&1.evidence) == @publication_path))

    body_state = %{
      findings: [],
      body_results: %{},
      core_mismatch: MapSet.new(),
      extension_pairs: MapSet.new(),
      sig_mismatch_multi: MapSet.new()
    }

    body_state =
      Enum.reduce(dp_recs, body_state, fn rec, acc -> evaluate_record_body(rec, ctx, acc) end)

    # Collect verified DefinitionPublished statements & separate R5E endorser evidence
    {pub_statements, r5e_endorsed_by_pair} =
      collect_publications(
        dp_recs,
        all_sigs_ok_by_ref,
        body_state.body_results,
        r5e_endorsers,
        suite
      )

    # Layer 2 Pass 1b: evaluate remaining record bodies
    body_state =
      Enum.reduce(other_recs, body_state, fn rec, acc -> evaluate_record_body(rec, ctx, acc) end)

    body_findings = Enum.reverse(body_state.findings)
    body_results = body_state.body_results
    core_mismatch = body_state.core_mismatch

    ctx =
      ctx
      |> Map.put(:records, opened)
      |> Map.put(:signature_results, signature_results)
      |> Map.put(:all_sigs_ok, all_sigs_ok_by_ref)
      |> Map.put(:any_sig_failed, any_sig_failed_by_ref)
      |> Map.put(:body_results, body_results)
      |> Map.put(:pub_statements, pub_statements)
      |> Map.put(:core_mismatch, core_mismatch)

    # Layer 2 Pass 2: publication, def_authenticated, profile_bounds, and profile-mode authority
    {pass2_findings_rev, pub_results, def_authenticated} =
      Enum.reduce(opened_list, {[], %{}, %{}}, fn rec, {f_acc, pub_acc, def_acc} ->
        pub_f = evaluate_publication(rec, ctx)
        pub_res = pub_f.result
        def_auth? = compute_def_authenticated(rec, pub_res, ctx)

        prof_fs = evaluate_profile(rec, def_auth?, pub_res, ctx)

        {Enum.reverse([pub_f | prof_fs], f_acc), Map.put(pub_acc, rec.ref, pub_res),
         Map.put(def_acc, rec.ref, def_auth?)}
      end)

    pass2_findings = Enum.reverse(pass2_findings_rev)
    def_auth_fn = fn ref -> Map.get(def_authenticated, ref, false) end
    pub_res_fn = fn ref -> Map.get(pub_results, ref, :incomplete) end

    # Layer 2 stream links & Layer 3 seals, proofs, and cross-suite citations
    stream_findings = stream_links(opened_list)

    seal_findings =
      bundle
      |> seals_to_check()
      |> Enum.flat_map(&layer3_seal(&1, ctx))
      |> one_line(bundle, ctx)

    proof_findings = Enum.flat_map(bundle["proofs"], &layer3_proof(&1, ctx))

    cross_suite_findings =
      if suite.enforce_pq_quorum? do
        layer3_cross_suite_citations(opened_list, body_results)
      else
        []
      end

    findings =
      blob_findings ++
        key_findings ++
        record_findings ++
        body_findings ++
        pass2_findings ++
        stream_findings ++
        seal_findings ++
        proof_findings ++
        cross_suite_findings

    held = fn ref ->
      %{body: Map.get(body_results, ref), signatures: Map.get(signature_results, ref, [])}
    end

    {records, seal_cover} = for_authority(opened, findings, body_state.sig_mismatch_multi, ctx)

    start =
      Start.check(opened, held,
        suite: suite,
        trusted_roots: ctx.roots,
        trusted_chain: ctx.chain,
        min_start_seq: Keyword.get(opts, :min_start_seq),
        def_authenticated?: def_auth_fn,
        pub_result: pub_res_fn,
        suite_failed?: &MapSet.member?(suite_failed_refs, &1),
        binding: &binding(&1, &2, &3, &4, &5, &6, records, seal_cover, suite, def_auth_fn)
      )

    start_findings =
      for {subject, result, code, about} <- start.findings,
          do: finding(2, subject, :start, result, code, about)

    auth_opts = [
      suite: suite,
      revisions: start.revisions,
      def_authenticated?: def_auth_fn,
      pub_result: pub_res_fn,
      core_mismatch_refs: core_mismatch
    ]

    auth_findings =
      authority(opened_list, records, seal_cover, ctx, start, auth_opts)

    findings = findings ++ start_findings ++ auth_findings

    content_findings =
      content(opened, findings, records, seal_cover, ctx, start, auth_opts)

    definitions_member =
      build_definitions_report(body_state.extension_pairs, r5e_endorsed_by_pair)

    {findings ++ content_findings, start.head, definitions_member}
  end

  defp build_definitions_report(extension_pairs, r5e_endorsed_by_pair) do
    if MapSet.size(extension_pairs) == 0 do
      nil
    else
      extension_pairs
      |> MapSet.to_list()
      |> Enum.sort()
      |> Enum.map(fn {kp, sref} ->
        refs = Map.get(r5e_endorsed_by_pair, {kp, sref}, [])

        %{
          "kind" => kp,
          "r5eEndorsed" => refs != [],
          "r5eEndorsementRef" => if(refs != [], do: Enum.min(refs), else: nil),
          "schemaRef" => sref
        }
      end)
    end
  end

  # -- authority dispatch ------------------------------------------------------

  defp authority(_opened_list, _records, _seal_cover, %{roots: nil, chain: nil}, _start, _opts),
    do: []

  defp authority(opened_list, records, seal_cover, %{chain: chain} = ctx, start, auth_opts)
       when chain != nil do
    case start.state do
      :established ->
        walk(records, start.tenures, seal_cover, auth_opts)

      :failed ->
        walk(records, [], seal_cover, Keyword.put(auth_opts, :revisions, []))

      _incomplete ->
        incomplete_chain_authority(opened_list, ctx, auth_opts)
    end
  end

  defp authority(_opened_list, records, seal_cover, _ctx, start, auth_opts),
    do: walk(records, start.tenures, seal_cover, auth_opts)

  defp incomplete_chain_authority(opened_list, ctx, auth_opts) do
    def_auth? = Keyword.fetch!(auth_opts, :def_authenticated?)
    pub_res = Keyword.fetch!(auth_opts, :pub_result)

    for rec <- opened_list,
        kpath = Evidence.kind_path(rec.evidence),
        f = incomplete_chain_finding(rec, kpath, ctx, def_auth?, pub_res),
        f != nil,
        do: f
  end

  defp incomplete_chain_finding(rec, kpath, ctx, def_auth?, pub_res) do
    s_ref = if is_binary(rec.evidence["schemaRef"]), do: rec.evidence["schemaRef"], else: nil

    cond do
      kpath in @auth_def_exempt_kinds ->
        nil

      MapSet.member?(ctx.core_mismatch, rec.ref) ->
        finding(2, rec.ref, :authority, :failed, "core_definition_mismatch", s_ref)

      Map.get(ctx.body_results, rec.ref) == :ok and Map.get(ctx.all_sigs_ok, rec.ref, false) and
        not def_auth?.(rec.ref) and pub_res.(rec.ref) == :failed ->
        finding(2, rec.ref, :authority, :failed, "unauthenticated_definition", s_ref)

      kpath in @a5_exempt_kinds ->
        nil

      true ->
        finding(2, rec.ref, :authority, :incomplete, "chain_not_carried", ctx.chain)
    end
  end

  defp walk(records, roots, seal_cover, auth_opts) do
    for {ref, {result, code, about}} <- Authority.outcomes(records, roots, seal_cover, auth_opts) do
      finding(2, ref, :authority, result, code, about)
    end
  end

  defp for_authority(opened, findings, sig_mismatch_multi, ctx) do
    held = fn check ->
      for %{check: ^check, subject: s, result: r} <- findings, reduce: %{} do
        acc -> Map.update(acc, s, r == :ok, &(&1 and r == :ok))
      end
    end

    signed = held.(:signature)
    body = held.(:body)

    broken =
      for %{check: check, subject: s, result: :failed} <- findings,
          check in [:signature, :body],
          into: MapSet.new(),
          do: s

    records =
      Map.new(opened, fn {ref, record} ->
        {ref,
         %{
           ref: ref,
           evidence: record.evidence,
           signed?: Map.get(signed, ref, false),
           body_ok?: Map.get(body, ref, false),
           broken?: MapSet.member?(broken, ref),
           signers: Envelope.signers(record),
           count_differs?: MapSet.member?(sig_mismatch_multi, ref)
         }}
      end)

    by_epoch =
      for %{check: :epoch, result: :ok, subject: seal_ref} <- findings,
          {:ok, bytes} <- [Map.fetch(ctx.blobs, opened[seal_ref].evidence["body"]["manifestRef"])],
          {:ok, %{"events" => events}} <- [Canonical.decode_json(bytes)],
          do: {seal_ref, events}

    by_proof =
      for %{check: :membership, result: :ok, subject: record, about: seal_ref} <- findings,
          do: {seal_ref, [record]}

    out_of_line =
      for %{check: :seal_chain, result: :failed, subject: seal_ref} <- findings,
          into: MapSet.new(),
          do: seal_ref

    seal_cover =
      (by_epoch ++ by_proof)
      |> Enum.reject(fn {seal_ref, _refs} -> MapSet.member?(out_of_line, seal_ref) end)
      |> Enum.reduce(%{}, fn {seal_ref, refs}, acc ->
        Map.update(acc, seal_ref, MapSet.new(refs), &MapSet.union(&1, MapSet.new(refs)))
      end)

    {records, seal_cover}
  end

  defp content(opened, findings, records, seal_cover, ctx, start, auth_opts) do
    sound =
      for %{check: check, subject: s, result: r} <- findings,
          check in [:signature, :body, :authority],
          reduce: %{} do
        acc -> Map.update(acc, s, MapSet.new([{check, r}]), &MapSet.put(&1, {check, r}))
      end

    holds? = fn ref ->
      seen = Map.get(sound, ref, MapSet.new())

      Enum.all?([:signature, :body, :authority], fn check ->
        Enum.any?(seen, &(elem(&1, 0) == check))
      end) and Enum.all?(seen, &(elem(&1, 1) == :ok))
    end

    qualifying =
      cond do
        ctx.roots == nil and ctx.chain == nil ->
          for {seal_ref, _} <- seal_cover,
              holds?.(seal_ref),
              Enum.all?(findings, fn f ->
                f.subject != seal_ref or f.check not in [:sealer, :profile_bounds] or
                  f.result == :ok
              end),
              into: MapSet.new(),
              do: seal_ref

        ctx.chain != nil and start.state != :established ->
          MapSet.new()

        true ->
          Authority.qualifying_seals(records, start.tenures, seal_cover, auth_opts)
      end

    facts = %{
      suite: ctx.suite,
      blobs: ctx.blobs,
      omitted: ctx.omitted,
      base?: &Definitions.base_document?(&1, ctx.suite),
      holds?: holds?,
      seal_cover: seal_cover,
      qualifying: qualifying
    }

    for {ref, record} <- opened,
        {result, code, about} <- Retention.outcomes(record, opened, facts) do
      finding(2, ref, :content, result, code, about)
    end
  end

  # Late-bound custodian endorsement check (A6 Slice 2 §3.5 + A12 R1).
  defp binding(
         key,
         who,
         terms,
         prior_ref,
         approval,
         change,
         records,
         seal_cover,
         suite,
         def_auth?
       ) do
    roots = Enum.map(terms["roots"], & &1["key"])
    root_set = MapSet.new(roots)
    threshold = terms["threshold"]
    changed = instant(change["capturedAt"])
    approved = instant(approval["capturedAt"])

    root_signers_ok? = fn r ->
      if suite.enforce_r1_quorum? do
        length(r.signers) >= threshold and Enum.all?(r.signers, &MapSet.member?(root_set, &1))
      else
        r.evidence["issuer"] in roots
      end
    end

    revoked? = fn ref ->
      Enum.any?(records, fn {_ref, r} ->
        r.signed? and r.body_ok? and def_auth?.(r.ref) and
          Evidence.kind_path(r.evidence) == @revocation_path and
          r.evidence["body"]["target"] == ref and
          root_signers_ok?.(r) and
          instant(r.evidence["capturedAt"]) <= changed
      end)
    end

    bindings =
      for {ref, %{signed?: true, body_ok?: true, evidence: e} = r} <- records,
          def_auth?.(ref),
          Evidence.kind_path(e) == @endorsement_path,
          body = e["body"],
          is_nil(body["parent"]),
          root_signers_ok?.(r),
          body["subject"] == key,
          body["actsFor"] == who,
          @approval_path in body["kinds"],
          instant(body["notBefore"]) <= approved and approved <= instant(body["notAfter"]),
          not revoked?.(ref),
          do: {ref, instant(e["capturedAt"])}

    prior_revisions = [
      %{
        ref: prior_ref,
        roots: root_set,
        threshold: threshold,
        admitted_at: nil,
        superseded_by: nil
      }
    ]

    qualifying =
      Authority.qualifying_seals(records, roots, seal_cover,
        suite: suite,
        revisions: prior_revisions,
        def_authenticated?: def_auth?
      )

    sealed? = fn ref ->
      Enum.any?(seal_cover, fn {seal_ref, covered} ->
        MapSet.member?(covered, ref) and MapSet.member?(qualifying, seal_ref) and
          instant(records[seal_ref].evidence["capturedAt"]) < changed
      end)
    end

    earlier = for {ref, at} <- bindings, at < changed, do: ref

    cond do
      Enum.any?(bindings, fn {ref, _at} -> sealed?.(ref) end) -> :bound
      earlier != [] -> {:unsealed, Enum.min(earlier)}
      true -> :none
    end
  end

  defp instant(text) when is_binary(text) do
    case Recurse.Provenance.Grammar.Schema.timestamp_ns(text) do
      {:ok, ns} -> ns
      :error -> 0
    end
  end

  defp instant(_other), do: 0

  # -- blobs, keys, Layer 1 ----------------------------------------------------

  defp blobs(entries, suite) do
    {map, fs_rev} =
      Enum.reduce(entries, {%{}, []}, fn %{"ref" => ref, "base64" => b64}, {map, fs} ->
        case Base.decode64(b64) do
          {:ok, bytes} ->
            if Ref.matches?(ref, bytes, suite),
              do: {Map.put(map, ref, bytes), fs},
              else:
                {map,
                 [finding(2, ref, :content_hash, :failed, "bytes_do_not_match_reference") | fs]}

          :error ->
            {map, [finding(2, ref, :content_hash, :failed, "invalid_base64") | fs]}
        end
      end)

    {map, Enum.reverse(fs_rev)}
  end

  defp keys(entries) do
    {map, fs_rev} =
      Enum.reduce(entries, {%{}, []}, fn %{"keyid" => id, "algorithm" => alg, "bytes" => b64},
                                         {map, fs} ->
        with {:ok, bytes} <- Base.decode64(b64),
             false <- Map.has_key?(map, id) and map[id].bytes != bytes do
          {Map.put(map, id, %{algorithm: alg, bytes: bytes}), fs}
        else
          _ -> {map, [finding(1, id, :key, :failed, "conflicting_or_unreadable_key") | fs]}
        end
      end)

    {map, Enum.reverse(fs_rev)}
  end

  defp layer1(%{"ref" => ref, "envelope" => envelope}, ctx) do
    suite = ctx.suite

    case Envelope.open(envelope, suite: suite) do
      {:ok, %{ref: ^ref} = record} ->
        {suite_failed?, suite_findings} = check_chain_started_suite(ref, record.evidence, suite)

        signatures =
          for {keyid, result} <- Envelope.verify_each(record, ctx.keys, suite: suite),
              do: signature_finding(ref, keyid, result)

        {:ok, record, suite_failed?,
         [finding(1, ref, :identity, :ok, "ok")] ++ suite_findings ++ signatures}

      {:ok, %{ref: actual}} ->
        {:error,
         [finding(1, ref, :identity, :failed, "payload_hashes_to_another_reference", actual)]}

      {:error, reason} ->
        {:error, [finding(1, ref, :identity, :failed, open_code(reason))]}
    end
  end

  defp check_chain_started_suite(ref, evidence, %Suite{require_suite_field?: true} = suite) do
    if Evidence.kind_path(evidence) == @chain_started_path do
      body = evidence["body"]
      raw_suite = if is_map(body), do: body["suite"], else: nil

      cond do
        not is_map(body) or not is_binary(raw_suite) or raw_suite == "" ->
          {true, [finding(1, ref, :suite, :failed, "missing_suite_revision", nil)]}

        raw_suite != suite.name ->
          {true, [finding(1, ref, :suite, :failed, "unsupported_suite_revision", raw_suite)]}

        true ->
          {false, [finding(1, ref, :suite, :ok, "ok", suite.name)]}
      end
    else
      {false, []}
    end
  end

  defp check_chain_started_suite(_ref, _evidence, _suite), do: {false, []}

  defp signature_finding(ref, keyid, :ok), do: finding(1, ref, :signature, :ok, "ok", keyid)

  defp signature_finding(ref, keyid, {:error, :missing_key}),
    do: finding(1, ref, :signature, :incomplete, "missing_key", keyid)

  defp signature_finding(ref, keyid, {:error, reason}),
    do: finding(1, ref, :signature, :failed, Atom.to_string(reason), keyid)

  defp open_code({:malformed_envelope, _problems}), do: "malformed_envelope"
  defp open_code({:noncanonical_base64, _what}), do: "invalid_base64"
  defp open_code({:invalid_base64, _what}), do: "invalid_base64"
  defp open_code({:payload_not_canonical, _reason}), do: "payload_not_canonical"
  defp open_code(reason) when is_atom(reason), do: Atom.to_string(reason)

  # -- Layer 2: body & publications --------------------------------------------

  defp evaluate_record_body(%{ref: ref, evidence: evidence} = record, ctx, state) do
    suite = ctx.suite
    signers = Envelope.signers(record)
    definitions = fn schema_ref -> definition_bytes(schema_ref, ctx) end

    case Schema.validate(Definitions.envelope_schema(), evidence, suite) do
      {:error, _problems} ->
        f = finding(2, ref, :body, :failed, "envelope_does_not_match_schema")
        record_body_state(state, ref, f, false, nil, false)

      :ok ->
        causes = evidence["causes"]

        if is_list(causes) and (causes != Enum.sort(causes) or causes != Enum.uniq(causes)) do
          f = finding(2, ref, :body, :failed, "causes_not_sorted_and_unique")
          record_body_state(state, ref, f, false, nil, false)
        else
          evaluate_validated_envelope_body(ref, evidence, signers, definitions, suite, state)
        end
    end
  end

  defp evaluate_validated_envelope_body(ref, evidence, signers, definitions, suite, state) do
    kind_path = Evidence.kind_path(evidence)
    schema_ref = evidence["schemaRef"]
    core_ns? = Definitions.pinned_core_namespace?(kind_path)

    ext_pair = if not core_ns?, do: {kind_path, schema_ref}, else: nil

    case Evidence.validate(evidence, definitions: definitions, signers: signers, suite: suite) do
      {:ok, :validated} ->
        f = finding(2, ref, :body, :ok, "ok", kind_path)
        record_body_state(state, ref, f, false, ext_pair, false)

      {:ok, :body_unsupported} ->
        f = finding(2, ref, :body, :incomplete, "definition_not_available", schema_ref)
        record_body_state(state, ref, f, false, ext_pair, false)

      {:error, [{"/coreDefinition", _} | _]} ->
        f = finding(2, ref, :body, :failed, "core_definition_mismatch", schema_ref)
        record_body_state(state, ref, f, true, ext_pair, false)

      {:error, [{"/definition", _} | _]} ->
        f = finding(2, ref, :body, :failed, "invalid_definition", schema_ref)
        record_body_state(state, ref, f, false, ext_pair, false)

      {:error, [{"/signatures", _} | _]} ->
        f = finding(2, ref, :body, :failed, "signature_count_differs_from_definition")
        multi_sig? = declared_multi_signature?(schema_ref, definitions, suite)
        record_body_state(state, ref, f, false, ext_pair, multi_sig?)

      {:error, [{path, _message} | _]} ->
        f = finding(2, ref, :body, :failed, body_code(path))
        record_body_state(state, ref, f, false, ext_pair, false)
    end
  end

  defp record_body_state(state, ref, f, core_mismatch?, ext_pair, multi_sig_mismatch?) do
    %{
      state
      | findings: [f | state.findings],
        body_results: Map.put(state.body_results, ref, f.result),
        core_mismatch:
          if(core_mismatch?, do: MapSet.put(state.core_mismatch, ref), else: state.core_mismatch),
        extension_pairs:
          if(ext_pair,
            do: MapSet.put(state.extension_pairs, ext_pair),
            else: state.extension_pairs
          ),
        sig_mismatch_multi:
          if(multi_sig_mismatch?,
            do: MapSet.put(state.sig_mismatch_multi, ref),
            else: state.sig_mismatch_multi
          )
    }
  end

  defp declared_multi_signature?(schema_ref, definitions, suite) do
    bytes =
      case Definitions.base_document?(schema_ref, suite) and suite.enforce_pq_quorum? do
        true ->
          case Enum.find(Definitions.documents(), &(&1.ref == schema_ref)) do
            %{bytes: b} -> b
            _ -> nil
          end

        false ->
          case definitions.(schema_ref) do
            {:ok, b} -> b
            _ -> nil
          end
      end

    with true <- is_binary(bytes),
         {:ok, %{"signatures" => n}} when is_integer(n) and n > 1 <- Canonical.decode_json(bytes) do
      true
    else
      _ -> false
    end
  end

  defp body_code("/causes" <> _), do: "causes_not_sorted_and_unique"
  defp body_code("/definition" <> _), do: "invalid_definition"
  defp body_code("/schemaRef" <> _), do: "definition_is_for_another_kind"
  defp body_code("/session" <> _), do: "session_differs_from_body"
  defp body_code("/signatures" <> _), do: "signature_count_differs_from_definition"
  defp body_code("/roleAlgorithm" <> _), do: "algorithm_not_allowed_for_role"
  defp body_code("/body" <> _), do: "body_does_not_match_definition"

  defp collect_publications(dp_recs, all_sigs_ok, body_results, r5e_endorsers, suite) do
    Enum.reduce(dp_recs, {%{}, %{}}, fn %{ref: ref, evidence: evidence}, {stmts, endorsed} ->
      if Map.get(all_sigs_ok, ref, false) and Map.get(body_results, ref) == :ok do
        issuer = evidence["issuer"]
        defs = if is_map(evidence["body"]), do: evidence["body"]["definitions"], else: nil

        if is_binary(issuer) and is_list(defs) do
          Enum.reduce(defs, {stmts, endorsed}, fn
            %{"kind" => item_kind, "definition" => item_def}, {s_acc, e_acc}
            when is_binary(item_kind) and is_binary(item_def) ->
              cond do
                Definitions.pinned_core_namespace?(item_kind) ->
                  if Definitions.base_ref(item_kind, suite) == item_def do
                    {Map.update(
                       s_acc,
                       item_kind,
                       [{ref, issuer, item_def}],
                       &[{ref, issuer, item_def} | &1]
                     ), e_acc}
                  else
                    {s_acc, e_acc}
                  end

                true ->
                  e_acc =
                    if MapSet.member?(r5e_endorsers, issuer) do
                      Map.update(e_acc, {item_kind, item_def}, [ref], &[ref | &1])
                    else
                      e_acc
                    end

                  {Map.update(
                     s_acc,
                     item_kind,
                     [{ref, issuer, item_def}],
                     &[{ref, issuer, item_def} | &1]
                   ), e_acc}
              end

            _other, acc ->
              acc
          end)
        else
          {stmts, endorsed}
        end
      else
        {stmts, endorsed}
      end
    end)
  end

  defp evaluate_publication(%{ref: ref, evidence: evidence}, ctx) do
    kpath = Evidence.kind_path(evidence)
    body_ok? = Map.get(ctx.body_results, ref) == :ok

    cond do
      kpath == @publication_path and publication_from_stranger?(evidence, ctx) ->
        finding(2, ref, :publication, :incomplete, "publisher_not_trusted", ref)

      kpath == @chain_started_path and body_ok? ->
        verify_chain_started_publication(ref, evidence, ctx)

      true ->
        evaluate_ordinary_publication(ref, kpath, evidence["schemaRef"], ctx)
    end
  end

  defp publication_from_stranger?(evidence, ctx) do
    issuer = evidence["issuer"]

    cond do
      not is_binary(issuer) ->
        true

      MapSet.member?(ctx.r5e_endorsers, issuer) ->
        false

      not Map.has_key?(ctx.publishers, issuer) ->
        true

      true ->
        defs = if is_map(evidence["body"]), do: evidence["body"]["definitions"], else: nil

        if is_list(defs) do
          Enum.any?(defs, fn
            %{"kind" => k} when is_binary(k) -> not speaks_for?(ctx.publishers, issuer, k)
            _ -> false
          end)
        else
          false
        end
    end
  end

  defp verify_chain_started_publication(ref, evidence, ctx) do
    body = if is_map(evidence["body"]), do: evidence["body"], else: %{}
    schema_ref = if is_binary(evidence["schemaRef"]), do: evidence["schemaRef"], else: nil
    cited = body["publication"]
    pub_key = body["publisher"]

    if not is_binary(cited) do
      finding(2, ref, :publication, :incomplete, "publication_not_carried", nil)
    else
      case Map.get(ctx.records, cited) do
        nil ->
          finding(2, ref, :publication, :incomplete, "publication_not_carried", cited)

        p_rec ->
          p_body_ok? = Map.get(ctx.body_results, p_rec.ref) == :ok
          p_any_sig_failed? = Map.get(ctx.any_sig_failed, p_rec.ref, false)
          p_all_sigs_ok? = Map.get(ctx.all_sigs_ok, p_rec.ref, false)

          cond do
            Evidence.kind_path(p_rec.evidence) != @publication_path or
              not p_body_ok? or not is_binary(pub_key) or
              p_rec.evidence["issuer"] != pub_key or p_any_sig_failed? ->
              finding(2, ref, :publication, :failed, "cited_publication_mismatch", cited)

            not p_all_sigs_ok? ->
              finding(2, ref, :publication, :incomplete, "publication_not_verified", cited)

            true ->
              cs_extracted = extract_def_pairs(body["definitions"])

              p_extracted =
                extract_def_pairs(
                  if(is_map(p_rec.evidence["body"]), do: p_rec.evidence["body"]["definitions"])
                )

              case {cs_extracted, p_extracted} do
                {{cs_kinds, cs_pairs}, {_p_kinds, p_pairs}}
                when is_binary(schema_ref) ->
                  cond do
                    cs_kinds != Enum.uniq(cs_kinds) or
                      cs_pairs != p_pairs or
                        not MapSet.member?(cs_pairs, {@chain_started_path, schema_ref}) ->
                      finding(
                        2,
                        ref,
                        :publication,
                        :failed,
                        "definitions_differ_from_publication",
                        cited
                      )

                    not Enum.all?(cs_kinds, &speaks_for?(ctx.publishers, pub_key, &1)) ->
                      finding(2, ref, :publication, :incomplete, "publisher_not_trusted", cited)

                    true ->
                      finding(2, ref, :publication, :ok, "ok", cited)
                  end

                _ ->
                  finding(
                    2,
                    ref,
                    :publication,
                    :failed,
                    "definitions_differ_from_publication",
                    cited
                  )
              end
          end
      end
    end
  end

  defp extract_def_pairs(list) when is_list(list) do
    Enum.reduce_while(list, {[], MapSet.new()}, fn
      %{"kind" => k, "definition" => d}, {ks, ps} when is_binary(k) and is_binary(d) ->
        {:cont, {[k | ks], MapSet.put(ps, {k, d})}}

      _other, _acc ->
        {:halt, nil}
    end)
    |> case do
      nil -> nil
      {ks, ps} -> {Enum.reverse(ks), ps}
    end
  end

  defp extract_def_pairs(_other), do: nil

  defp evaluate_ordinary_publication(ref, kpath, schema_ref, ctx) do
    cited = if is_binary(schema_ref), do: schema_ref, else: nil
    stmts = if is_binary(kpath), do: Map.get(ctx.pub_statements, kpath, []), else: []

    {trusted, untrusted} =
      Enum.split_with(stmts, fn {_r, issuer, _def} ->
        speaks_for?(ctx.publishers, issuer, kpath)
      end)

    matching_trusted = for {r, _i, d} <- trusted, d == cited, do: r
    matching_untrusted = for {r, _i, d} <- untrusted, d == cited, do: r

    cond do
      matching_trusted != [] ->
        finding(2, ref, :publication, :ok, "ok", Enum.min(matching_trusted))

      trusted != [] ->
        first_ref = trusted |> Enum.map(&elem(&1, 0)) |> Enum.min()
        finding(2, ref, :publication, :failed, "definition_differs_from_published", first_ref)

      matching_untrusted != [] ->
        finding(
          2,
          ref,
          :publication,
          :incomplete,
          "publisher_not_trusted",
          Enum.min(matching_untrusted)
        )

      true ->
        finding(2, ref, :publication, :incomplete, "publication_not_carried", cited)
    end
  end

  defp compute_def_authenticated(%{ref: ref, evidence: evidence}, pub_res, ctx) do
    kpath = Evidence.kind_path(evidence)
    schema_ref = if is_binary(evidence["schemaRef"]), do: evidence["schemaRef"], else: nil

    cond do
      MapSet.member?(ctx.core_mismatch, ref) ->
        false

      Definitions.pinned_core_namespace?(kpath) ->
        is_binary(schema_ref) and Definitions.base_ref(kpath, ctx.suite) == schema_ref

      true ->
        installed? =
          is_binary(schema_ref) and
            case ctx.installed_fn.(schema_ref) do
              {:ok, bytes} when is_binary(bytes) -> Ref.matches?(schema_ref, bytes, ctx.suite)
              _ -> false
            end

        pub_res == :ok or installed?
    end
  end

  defp parse_publishers!(entries) do
    Enum.reduce(entries, %{}, fn entry, acc ->
      if not is_binary(entry) or entry == "" do
        raise ArgumentError, "invalid trusted_publisher entry: #{inspect(entry)}"
      end

      case String.split(entry, "=", parts: 2) do
        [""] ->
          raise ArgumentError, "invalid trusted_publisher entry: #{inspect(entry)}"

        [key] ->
          Map.put(acc, key, :every)

        ["", _] ->
          raise ArgumentError, "invalid trusted_publisher entry: #{inspect(entry)}"

        [key, domains_raw] ->
          domains = String.split(domains_raw, ",")

          if domains == [] or Enum.any?(domains, &(&1 == "")) do
            raise ArgumentError, "invalid trusted_publisher domains in #{inspect(entry)}"
          end

          Map.update(acc, key, domains, fn
            :every -> :every
            held -> Enum.uniq(held ++ domains)
          end)
      end
    end)
  end

  defp speaks_for?(publishers, issuer, kind) when is_binary(issuer) and is_binary(kind) do
    case publishers do
      %{^issuer => :every} ->
        true

      %{^issuer => domains} ->
        case String.split(kind, "/", parts: 2) do
          [group, _rest] ->
            Enum.any?(domains, &(group == &1 or String.ends_with?(group, "." <> &1)))

          _ ->
            false
        end

      _ ->
        false
    end
  end

  defp speaks_for?(_publishers, _issuer, _kind), do: false

  defp normalize_installed_defs(nil), do: fn _ -> :error end
  defp normalize_installed_defs(fun) when is_function(fun, 1), do: fun

  defp normalize_installed_defs(map) when is_map(map),
    do: fn ref -> Map.fetch(map, ref) end

  defp definition_bytes(schema_ref, ctx) do
    case ctx.installed_fn.(schema_ref) do
      {:ok, bytes} when is_binary(bytes) -> {:ok, bytes}
      _ -> Map.fetch(ctx.blobs, schema_ref)
    end
  end

  # -- Layer 2: profile bounds & profile-mode authority ------------------------

  defp evaluate_profile(%{ref: ref, evidence: evidence}, def_auth?, pub_res, ctx) do
    profile_ref = if is_binary(evidence["profileRef"]), do: evidence["profileRef"], else: nil
    schema_ref = if is_binary(evidence["schemaRef"]), do: evidence["schemaRef"], else: nil

    case profile_ref && Map.fetch(ctx.blobs, profile_ref) do
      {:ok, bytes} ->
        with {:ok, profile} when is_map(profile) <- Canonical.decode_json(bytes),
             true <- Canonical.encode(profile) == bytes,
             :ok <- Schema.validate(Definitions.profile_schema(), profile, ctx.suite) do
          bounds =
            case check_profile_bounds(profile, evidence) do
              :ok ->
                finding(2, ref, :profile_bounds, :ok, "ok", profile_ref)

              {:error, reason} ->
                finding(2, ref, :profile_bounds, :failed, Atom.to_string(reason), profile_ref)
            end

          if ctx.roots == nil and ctx.chain == nil do
            auth =
              cond do
                MapSet.member?(ctx.core_mismatch, ref) ->
                  finding(2, ref, :authority, :failed, "core_definition_mismatch", schema_ref)

                Map.get(ctx.body_results, ref) == :ok and
                  Map.get(ctx.all_sigs_ok, ref, false) and not def_auth? ->
                  auth_res = if pub_res == :failed, do: :failed, else: :incomplete
                  finding(2, ref, :authority, auth_res, "unauthenticated_definition", schema_ref)

                MapSet.member?(ctx.trusted, profile_ref) ->
                  finding(2, ref, :authority, :ok, "ok", profile_ref)

                true ->
                  finding(2, ref, :authority, :incomplete, "profile_not_trusted", profile_ref)
              end

            [bounds, auth]
          else
            [bounds]
          end
        else
          _ ->
            [finding(2, ref, :profile_bounds, :failed, "unreadable_profile", profile_ref)]
        end

      _ ->
        [finding(2, ref, :profile_bounds, :incomplete, "profile_not_available", profile_ref)]
    end
  end

  defp check_profile_bounds(profile, evidence) do
    path = Evidence.kind_path(evidence)
    stream = evidence["stream"]
    actor = evidence["actor"]
    issuer = evidence["issuer"]
    body = evidence["body"]

    bound? =
      is_binary(stream) and is_binary(actor) and is_binary(issuer) and
        Profile.issuer_bound?(profile, evidence)

    cond do
      path == nil or Map.get(profile["schemas"], path) != evidence["schemaRef"] ->
        {:error, :kind_not_in_profile}

      not bound? ->
        {:error, :issuer_not_bound}

      path in profile["policyRequiredKinds"] and
          not is_map(if(is_map(body), do: body["policy"])) ->
        {:error, :policy_required}

      true ->
        :ok
    end
  end

  # -- Layer 2: stream links ---------------------------------------------------

  defp stream_links(opened_list) do
    opened_list
    |> Enum.filter(fn rec ->
      is_binary(rec.evidence["stream"]) and is_integer(rec.evidence["seq"]) and
        rec.evidence["seq"] >= 1
    end)
    |> Enum.group_by(& &1.evidence["stream"])
    |> Enum.flat_map(fn {stream, records} ->
      by_seq = Enum.group_by(records, & &1.evidence["seq"])

      forks =
        for {seq, [_, _ | _]} <- by_seq,
            do: finding(2, stream, :fork, :failed, "two_records_at_one_position", "seq:#{seq}")

      links =
        for {seq, [record]} <- by_seq, [prior] <- [Map.get(by_seq, seq - 1, :none)] do
          if record.evidence["previous"] == prior.ref,
            do: finding(2, record.ref, :previous, :ok, "ok", prior.ref),
            else:
              finding(
                2,
                record.ref,
                :previous,
                :failed,
                "previous_is_not_the_prior_record",
                prior.ref
              )
        end

      forks ++ links
    end)
  end

  # -- Layer 3: seals, proofs, cross-suite citations ---------------------------

  defp seals_to_check(bundle),
    do: Enum.uniq(bundle["seals"] ++ Enum.map(bundle["proofs"], & &1["seal"]))

  defp layer3_seal(seal_ref, ctx) do
    with {:ok, %{evidence: seal}} <- Map.fetch(ctx.records, seal_ref),
         true <- Evidence.kind_path(seal) == @seal_path || :not_a_seal do
      body = if is_map(seal["body"]), do: seal["body"], else: %{}

      [sealer(seal_ref, seal, body, ctx)] ++
        complete(seal_ref, body, ctx) ++ predecessor(seal_ref, body, ctx)
    else
      :error -> [finding(3, seal_ref, :seal, :incomplete, "seal_record_not_carried")]
      :not_a_seal -> [finding(3, seal_ref, :seal, :failed, "not_an_epoch_seal")]
    end
  end

  defp one_line(findings, bundle, ctx) do
    ranges =
      for ref <- seals_to_check(bundle),
          %{
            evidence:
              %{"body" => %{"stream" => stream, "firstSeq" => first, "lastSeq" => last}} = seal
          } <- [ctx.records[ref]],
          Evidence.kind_path(seal) == @seal_path,
          is_binary(stream) and is_integer(first) and is_integer(last) and first <= last,
          do: {ref, stream, first, last}

    overlapping =
      for {ref, stream, first, last} <- ranges,
          others =
            for({other, ^stream, f, l} <- ranges, other != ref, f <= last, first <= l, do: other),
          others != [],
          into: %{},
          do: {ref, Enum.min(others)}

    already_failed =
      for %{check: :seal_chain, result: :failed, subject: ref} <- findings,
          into: MapSet.new(),
          do: ref

    kept =
      Enum.reject(findings, fn f ->
        f.check == :seal_chain and f.result == :ok and is_map_key(overlapping, f.subject)
      end)

    kept ++
      for {ref, other} <- Enum.sort(overlapping),
          not MapSet.member?(already_failed, ref),
          do: finding(3, ref, :seal_chain, :failed, "seal_ranges_overlap", other)
  end

  defp predecessor(seal_ref, %{"firstSeq" => 1} = body, _ctx) do
    if body["previousSeal"] != nil,
      do: [finding(3, seal_ref, :seal_chain, :failed, "first_seal_names_a_predecessor")],
      else: []
  end

  defp predecessor(seal_ref, %{"firstSeq" => first} = body, ctx)
       when is_integer(first) and first > 1 do
    case body["previousSeal"] do
      nil ->
        [finding(3, seal_ref, :seal_chain, :failed, "seal_predecessor_missing")]

      previous when is_binary(previous) ->
        case Map.fetch(ctx.records, previous) do
          {:ok, %{evidence: before}} ->
            pred_body = if is_map(before["body"]), do: before["body"], else: %{}

            if Evidence.kind_path(before) == @seal_path and
                 is_binary(body["stream"]) and
                 pred_body["stream"] == body["stream"] and
                 is_integer(pred_body["lastSeq"]) and
                 pred_body["lastSeq"] + 1 == first do
              [finding(3, seal_ref, :seal_chain, :ok, "ok", previous)]
            else
              [
                finding(
                  3,
                  seal_ref,
                  :seal_chain,
                  :failed,
                  "seal_predecessor_does_not_adjoin",
                  previous
                )
              ]
            end

          :error ->
            []
        end

      _other ->
        []
    end
  end

  defp predecessor(_seal_ref, _body, _ctx), do: []

  defp sealer(seal_ref, seal, body, ctx) do
    profile_ref = if is_binary(seal["profileRef"]), do: seal["profileRef"], else: nil
    sealed_stream = if is_binary(body["stream"]), do: body["stream"], else: nil
    seal_issuer = if is_binary(seal["issuer"]), do: seal["issuer"], else: nil

    with true <- is_binary(profile_ref),
         {:ok, bytes} <- Map.fetch(ctx.blobs, profile_ref),
         {:ok, profile} <- Canonical.decode_json(bytes),
         true <- Canonical.encode(profile) == bytes do
      bindings =
        case profile do
          %{"authority" => %{"bindings" => bs}} when is_list(bs) -> bs
          _ -> []
        end

      authorized? =
        sealed_stream != nil and seal_issuer != nil and
          Enum.any?(bindings, fn b ->
            is_map(b) and is_binary(b["streamPrefix"]) and
              String.starts_with?(sealed_stream, b["streamPrefix"]) and
              is_list(b["sealerKeys"]) and seal_issuer in b["sealerKeys"]
          end)

      if authorized?,
        do: finding(3, seal_ref, :sealer, :ok, "ok", seal_issuer),
        else: finding(3, seal_ref, :sealer, :failed, "unauthorized_seal", seal_issuer)
    else
      _ -> finding(3, seal_ref, :sealer, :incomplete, "profile_not_available", profile_ref)
    end
  end

  defp complete(seal_ref, body, ctx) do
    manifest_ref = if is_binary(body["manifestRef"]), do: body["manifestRef"], else: nil

    with true <- is_binary(manifest_ref),
         {:ok, bytes} <- Map.fetch(ctx.blobs, manifest_ref) do
      with {:ok, manifest} when is_map(manifest) <- Canonical.decode_json(bytes),
           true <- Canonical.encode(manifest) == bytes,
           :ok <- Schema.validate(Definitions.manifest_schema(), manifest, ctx.suite) do
        records = Enum.map(manifest["events"], &Map.get(ctx.records, &1))

        if Enum.any?(records, &is_nil/1) do
          [finding(3, seal_ref, :epoch, :incomplete, "not_every_covered_record_is_carried")]
        else
          prior = prior_last(body, records)

          case Epoch.check_complete(body, manifest, records, prior, ctx.suite) do
            :ok ->
              [
                finding(
                  3,
                  seal_ref,
                  :epoch,
                  :ok,
                  "ok",
                  "seq:#{body["firstSeq"]}-#{body["lastSeq"]}"
                )
              ]

            {:error, reason} ->
              [finding(3, seal_ref, :epoch, :failed, "epoch_" <> Atom.to_string(reason))]
          end
        end
      else
        _ ->
          [finding(3, seal_ref, :epoch, :failed, "unreadable_manifest", manifest_ref)]
      end
    else
      _ ->
        [finding(3, seal_ref, :epoch, :incomplete, "manifest_not_carried", manifest_ref)]
    end
  end

  defp prior_last(%{"firstSeq" => 1}, _records), do: nil
  defp prior_last(_body, [%{evidence: ev} | _]), do: Map.get(ev, "previous")
  defp prior_last(_body, _records), do: nil

  defp layer3_proof(
         %{"record" => record, "seal" => seal_ref, "index" => index, "siblings" => siblings},
         ctx
       ) do
    with {:ok, %{evidence: seal}} <- Map.fetch(ctx.records, seal_ref),
         {:ok, %{evidence: evidence}} <- Map.fetch(ctx.records, record) do
      body = if is_map(seal["body"]), do: seal["body"], else: %{}
      first_seq = body["firstSeq"]
      last_seq = body["lastSeq"]
      sealed_stream = body["stream"]
      seal_root = body["root"]

      cond do
        not is_binary(sealed_stream) or evidence["stream"] != sealed_stream or
          not is_integer(first_seq) or evidence["seq"] != first_seq + index ->
          [finding(3, record, :membership, :failed, "position_does_not_match_seal", seal_ref)]

        is_integer(last_seq) and
            Epoch.verify_proof(
              record,
              index,
              last_seq - first_seq + 1,
              siblings,
              seal_root,
              ctx.suite
            ) ->
          [finding(3, record, :membership, :ok, "ok", seal_ref)]

        true ->
          [finding(3, record, :membership, :failed, "proof_does_not_reach_root", seal_ref)]
      end
    else
      :error ->
        [finding(3, record, :membership, :incomplete, "seal_or_record_not_carried", seal_ref)]
    end
  end

  defp layer3_cross_suite_citations(opened_list, body_results) do
    for rec <- opened_list,
        Evidence.kind_path(rec.evidence) == @checkpoint_path,
        Map.get(body_results, rec.ref) == :ok,
        is_map(rec.evidence["body"]),
        citations when is_list(citations) <- [rec.evidence["body"]["crossSuiteCitations"]],
        %{"chain" => chain, "root" => root} when is_binary(chain) and is_binary(root) <- citations do
      finding(
        3,
        rec.ref,
        :cross_suite_citation,
        :incomplete,
        "cross_suite_membership_unchecked",
        "chain:" <> chain <> "/" <> root
      )
    end
  end

  defp finding(layer, subject, check, result, code, about \\ nil),
    do: %{layer: layer, subject: subject, check: check, result: result, code: code, about: about}

  defp put_optional(map, _key, nil), do: map
  defp put_optional(map, key, value), do: Map.put(map, key, value)
end
