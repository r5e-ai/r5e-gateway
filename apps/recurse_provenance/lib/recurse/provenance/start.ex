defmodule Recurse.Provenance.Start do
  @moduledoc """
  Checks how a deployment's chain began and how its roots have changed.

  A deployment's start stream holds, in order: `ChainStarted`, signed by
  a key the node made for itself, saying which published definitions the
  node was built from; `Deployment`, signed by that key and by one of
  the customer's roots, which accepts the first and names the customer's
  roots; and then any number of `RootsChanged` records, each replacing
  the terms before it. The `Deployment` record's reference is the
  chain's name and never changes.

  Under `r5e.suite/cnsa2-v1` (Amendment A12), `Deployment` and every
  `RootsChanged` must also satisfy `1 <= threshold <= 16` and the
  post-quantum root quorum invariant `count(non-PQ roots) < threshold`.
  When `--trusted-chain` and `--trusted-root` are combined, every pinned
  root must be present in the established head's authenticated root set.
  """

  alias Recurse.Provenance.{Envelope, Evidence, Key, Suite}
  alias Recurse.Provenance.Grammar.Schema, as: GrammarSchema

  @base "provenance.r5e.io/v2/"
  @chain_started @base <> "ChainStarted"
  @deployment @base <> "Deployment"
  @roots_changed @base <> "RootsChanged"
  @approval @base <> "RootChangeApproval"
  @principal @base <> "Principal"
  @kinds [@chain_started, @deployment, @roots_changed]

  @candidate ~r/\Aurn:r5e:stream:[^:]+:start\z/
  @well_named ~r/\Aurn:r5e:stream:[a-z0-9][a-z0-9-]*:start\z/

  # A start record that is sound in itself and merely not backed by the
  # reader's trust input. The record after it is still checked against it.
  @untrusted ["chain_not_trusted", "new_roots_not_trusted"]

  @type raw ::
          {subject :: String.t(), result :: :ok | :failed | :incomplete, code :: String.t(),
           about :: String.t() | nil}

  @typedoc """
  A stretch of time during which a key was a root: from when (in
  nanoseconds, 0 or nil for a key pinned directly), and the record
  that ended it, if one did.
  """
  @type tenure :: %{from: integer() | nil, ended: %{ref: String.t(), at: integer()} | nil}

  @typedoc """
  One authenticated root-set revision `R_i` (A12 §4.1.3).
  """
  @type revision :: %{
          ref: String.t() | nil,
          roots: MapSet.t(String.t()),
          threshold: pos_integer(),
          admitted_at: integer() | nil,
          superseded_by: %{ref: String.t(), at: integer()} | nil
        }

  @type state :: :none | :established | :incomplete | :failed

  @doc "The kinds judged here and not by the authority walk."
  @spec kinds() :: [String.t()]
  def kinds, do: @kinds ++ [@approval]

  @doc """
  Build synthetic `R_0` revision for a plain list of trusted root keys
  when no carried start stream establishes revisions (A12 §4.1).
  """
  @spec synthetic_revisions([String.t()], Suite.t()) :: [revision()]
  def synthetic_revisions(roots, suite \\ Suite.default()) when is_list(roots) do
    suite = Suite.resolve(suite)

    allowed =
      roots
      |> Enum.filter(
        &(Suite.valid_key_id?(&1, suite) and Key.algorithm_tag(&1) in suite.root_algs)
      )
      |> MapSet.new()

    cond do
      MapSet.size(allowed) == 0 ->
        []

      not suite.enforce_pq_quorum? ->
        [%{ref: nil, roots: allowed, threshold: 1, admitted_at: nil, superseded_by: nil}]

      true ->
        n_non_pq = Enum.count(allowed, &(Key.algorithm_tag(&1) not in suite.pq_root_algs))
        total = MapSet.size(allowed)

        cond do
          n_non_pq == total ->
            []

          true ->
            threshold = if n_non_pq == 0, do: 1, else: n_non_pq + 1

            if threshold > 16 do
              []
            else
              [
                %{
                  ref: nil,
                  roots: allowed,
                  threshold: threshold,
                  admitted_at: nil,
                  superseded_by: nil
                }
              ]
            end
        end
    end
  end

  @doc """
  Check every record on a start stream, and every off-stream approval.
  """
  @spec check(%{String.t() => map()}, (String.t() -> map()), keyword()) ::
          %{
            findings: [raw()],
            head: map() | nil,
            state: state(),
            tenures: %{String.t() => [tenure()]},
            revisions: [revision()]
          }
  def check(opened, held, opts) do
    suite = Suite.resolve(Keyword.get(opts, :suite))
    chain = Keyword.get(opts, :trusted_chain)
    roots = Keyword.get(opts, :trusted_roots)
    minimum = Keyword.get(opts, :min_start_seq)
    def_auth? = Keyword.get(opts, :def_authenticated?, fn _ -> true end)
    pub_result = Keyword.get(opts, :pub_result, fn _ -> :ok end)
    suite_failed? = Keyword.get(opts, :suite_failed?, fn _ -> false end)
    binding = Keyword.get(opts, :binding, fn _key, _who, _terms, _pref, _app, _chg -> :none end)

    all = Map.values(opened)

    stream_opened_count =
      Enum.reduce(all, %{}, fn r, acc ->
        case r.evidence["stream"] do
          s when is_binary(s) -> Map.update(acc, s, 1, &(&1 + 1))
          _ -> acc
        end
      end)

    candidate_set =
      Enum.reduce(all, MapSet.new(), fn r, acc ->
        case r.evidence["stream"] do
          s when is_binary(s) ->
            if Regex.match?(@candidate, s) or Evidence.kind_path(r.evidence) in @kinds,
              do: MapSet.put(acc, s),
              else: acc

          _ ->
            acc
        end
      end)

    names = candidate_set |> MapSet.to_list() |> Enum.sort()

    {by_stream, unstreamed, approvals} =
      Enum.reduce(all, {%{}, [], []}, fn r, {st_acc, un_acc, app_acc} ->
        s = r.evidence["stream"]
        kpath = Evidence.kind_path(r.evidence)

        cond do
          is_binary(s) and MapSet.member?(candidate_set, s) ->
            {Map.update(st_acc, s, [r], &[r | &1]), un_acc, app_acc}

          not is_binary(s) and kpath in @kinds ->
            {st_acc, [r | un_acc], app_acc}

          kpath == @approval ->
            {st_acc, un_acc, [r | app_acc]}

          true ->
            {st_acc, un_acc, app_acc}
        end
      end)

    streams = Enum.map(names, fn name -> {name, Map.get(by_stream, name, [])} end)

    agent_keys =
      for r <- all,
          Evidence.kind_path(r.evidence) == @principal,
          %{body: :ok, signatures: sigs} when sigs != [] <- [held.(r.ref)],
          Enum.all?(sigs, &(&1 == :ok)),
          def_auth?.(r.ref),
          is_map(r.evidence["body"]),
          r.evidence["body"]["holder"] == "agent",
          is_binary(r.evidence["body"]["key"]),
          into: MapSet.new(),
          do: r.evidence["body"]["key"]

    env = %{
      opened: opened,
      all: all,
      approvals: approvals,
      names: names,
      stream_opened_count: stream_opened_count,
      agent_keys: agent_keys,
      held: held,
      def_auth?: def_auth?,
      pub_result: pub_result,
      suite_failed?: suite_failed?,
      chain: chain,
      roots: roots,
      suite: suite,
      binding: binding
    }

    # Unstreamed start-kind records (e.g., malformed envelope missing stream).
    unstreamed_results =
      for r <- unstreamed, into: %{} do
        raw_seq = r.evidence["seq"]
        seq_about = if is_integer(raw_seq), do: "seq:#{raw_seq}", else: nil

        outcome =
          if length(names) > 1 do
            {:failed, "multiple_start_streams", hd(names)}
          else
            {:failed, "wrong_start_position", seq_about}
          end

        {r.ref, outcome}
      end

    # Start-stream records in order; each change of roots judges the
    # approvals that cite it just before counting them.
    {results, voted} =
      for {stream, records} <- streams, reduce: {unstreamed_results, %{}} do
        acc ->
          ordered =
            Enum.sort_by(records, fn r ->
              seq = r.evidence["seq"]
              {if(is_integer(seq), do: {0, seq}, else: {1, 0}), r.ref}
            end)

          {done, voted, _spent} =
            Enum.reduce(ordered, {elem(acc, 0), elem(acc, 1), MapSet.new()}, fn record,
                                                                                {done, voted,
                                                                                 spent} ->
              step_env =
                Map.merge(env, %{
                  stream: stream,
                  records: records,
                  done: done,
                  voted: voted,
                  spent: spent
                })

              {result, votes, next_spent} = judge(record, step_env)
              {Map.put(done, record.ref, result), Map.merge(voted, votes), next_spent}
            end)

          {done, voted}
      end

    # Approvals that cite nothing on a start stream (or were not yet judged) are judged last.
    stray =
      for a <- approvals, not Map.has_key?(voted, a.ref), into: %{} do
        {a.ref, approval(a, nil, Map.merge(env, %{done: results}))}
      end

    reach = reach(streams, results)

    has_pinned_dep? =
      chain != nil and
        case Map.get(opened, chain) do
          %{evidence: ev} -> Evidence.kind_path(ev) == @deployment
          _ -> false
        end

    emitted_mismatch_or_multi? =
      Enum.any?(results, fn {_ref, {_, code, _}} ->
        code in ["chain_mismatch", "multiple_start_streams"]
      end)

    missing_chain =
      if chain != nil and not has_pinned_dep? and not emitted_mismatch_or_multi? do
        [{chain, :incomplete, "chain_start_not_carried", nil}]
      else
        []
      end

    stream_failed_pre_below? =
      Enum.any?(results, fn {_ref, {result, _, _}} -> result == :failed end)

    contig_head = if reach, do: reach.seq, else: 0

    below =
      if minimum != nil and contig_head < minimum and not stream_failed_pre_below? do
        subject = if length(names) == 1, do: hd(names), else: "bundle"
        [{subject, :incomplete, "start_below_minimum_position", "seq:#{minimum}"}]
      else
        []
      end

    stream_incomplete? =
      Enum.any?(results, fn {_ref, {result, _, _}} -> result == :incomplete end) or
        missing_chain != [] or below != []

    # A12 §4.2 Ruling 2: combined trusted_chain + trusted_roots head-root pin check.
    {results, reach, stream_failed?} =
      if suite.enforce_pq_quorum? and chain != nil and is_list(roots) and
           not stream_failed_pre_below? and not stream_incomplete? and length(streams) == 1 and
           contig_head >= 2 do
        head_rec = reach.record
        head_roots = MapSet.new(root_keys(head_rec.evidence["body"]))
        missing_pinned = Enum.reject(roots, &MapSet.member?(head_roots, &1))

        if missing_pinned != [] do
          lowest = Enum.min(missing_pinned)
          updated = Map.put(results, head_rec.ref, {:failed, "pinned_root_not_in_chain", lowest})
          {updated, nil, true}
        else
          {results, reach, stream_failed_pre_below?}
        end
      else
        {results, reach, stream_failed_pre_below?}
      end

    stream_findings =
      for {ref, {result, code, about}} <- results do
        {ref, result, code, about}
      end ++ missing_chain ++ below

    approval_findings =
      for {ref, {result, code, about}} <- Enum.concat([voted, stray]),
          do: {ref, result, code, about}

    state =
      compute_state(chain, opened, streams, results, stream_failed?, stream_incomplete?, reach)

    {tenures, revisions} =
      build_authority_state(chain, roots, state, streams, results, reach, suite)

    %{
      findings: stream_findings ++ approval_findings,
      head: head(reach),
      state: state,
      tenures: tenures,
      revisions: revisions
    }
  end

  # -- one start-stream record -------------------------------------------------

  defp judge(record, env) do
    evidence = record.evidence
    kind = Evidence.kind_path(evidence)
    seq = evidence["seq"]
    seq_int = if is_integer(seq), do: seq, else: nil
    %{body: body, signatures: signatures} = env.held.(record.ref)
    all_sigs_ok? = signatures != [] and Enum.all?(signatures, &(&1 == :ok))
    any_sig_failed? = :failed in signatures

    simple = fn result -> {result, %{}, env.spent} end

    cond do
      length(env.names) > 1 ->
        simple.({:failed, "multiple_start_streams", Enum.find(env.names, &(&1 != env.stream))})

      kind not in @kinds ->
        simple.({:failed, "not_a_start_record", kind})

      not Regex.match?(@well_named, env.stream) or (kind == @chain_started and seq_int != 1) or
        (kind == @deployment and seq_int != 2) or
          (kind == @roots_changed and (seq_int == nil or seq_int < 3)) ->
        seq_about = if seq_int != nil, do: "seq:#{seq_int}", else: nil
        simple.({:failed, "wrong_start_position", seq_about})

      seq_int != nil and Enum.count(env.records, &(&1.evidence["seq"] == seq_int)) >= 2 ->
        simple.({:failed, "forked_start_stream", "seq:#{seq_int}"})

      body == :failed or any_sig_failed? or env.suite_failed?.(record.ref) ->
        simple.({:failed, "invalid_start_record", nil})

      body == :incomplete or not all_sigs_ok? ->
        simple.({:incomplete, "unverified_start_record", nil})

      not expected_start_shape?(record) ->
        simple.({:failed, "invalid_start_record", nil})

      not env.def_auth?.(record.ref) ->
        if env.pub_result.(record.ref) == :failed,
          do: simple.({:failed, "invalid_start_record", nil}),
          else: simple.({:incomplete, "unverified_start_record", nil})

      kind == @chain_started ->
        simple.(chain_started(evidence, env))

      kind == @deployment ->
        simple.(deployment(record, env))

      true ->
        roots_changed(record, env)
    end
  end

  defp chain_started(%{"body" => body} = evidence, env) do
    kinds = Enum.map(body["definitions"], & &1["kind"])

    cond do
      env.stream != "urn:r5e:stream:" <> body["deployment"] <> ":start" ->
        {:failed, "deployment_stream_mismatch", evidence["stream"]}

      kinds != Enum.uniq(kinds) ->
        {:failed, "invalid_start_record", nil}

      not Enum.any?(env.records, &(&1.evidence["seq"] == 2)) ->
        {:incomplete, "deployment_not_carried", nil}

      true ->
        {:ok, "ok", body["bootstrap"]}
    end
  end

  defp deployment(%{ref: ref, evidence: %{"body" => body} = evidence}, env) do
    first = before(env, 2, body["accepts"])
    first_result = first && Map.get(env.done, first.ref)
    max_thr = if env.suite.enforce_pq_quorum?, do: 16, else: nil

    cond do
      not terms_hold?(body, true, max_thr) ->
        {:failed, "invalid_deployment_terms", nil}

      env.suite.enforce_pq_quorum? and not sufficient_pq_root_quorum?(body, env.suite) ->
        {:failed, "insufficient_pq_root_quorum", nil}

      evidence["previous"] != body["accepts"] ->
        {:failed, "accepts_is_not_chain_started", body["accepts"]}

      first == nil ->
        {:incomplete, "chain_started_not_carried", body["accepts"]}

      first.ref != body["accepts"] or match?({:failed, _, _}, first_result) ->
        {:failed, "accepts_is_not_chain_started", first.ref}

      env.held.(first.ref).body == :ok and is_map(first.evidence["body"]) and
        is_binary(first.evidence["body"]["bootstrap"]) and
          body["bootstrap"] != first.evidence["body"]["bootstrap"] ->
        {:failed, "bootstrap_signer_mismatch", first.evidence["body"]["bootstrap"]}

      match?({:incomplete, _, _}, first_result) ->
        {:incomplete, "unverified_start_record", first.ref}

      env.chain != nil and ref != env.chain ->
        {:failed, "chain_mismatch", env.chain}

      not (env.chain == ref or (is_list(env.roots) and body["claimedBy"] in env.roots)) ->
        {:incomplete, "chain_not_trusted", ref}

      true ->
        {:ok, "ok", first.ref}
    end
  end

  # A change of roots. Returns its own result, the results of the
  # approvals that cite it, and the updated spent recovery keys set.
  defp roots_changed(%{ref: ref, evidence: %{"body" => body} = evidence} = record, env) do
    seq = evidence["seq"]
    prior = before(env, seq, body["replaces"])
    prior_result = prior && Map.get(env.done, prior.ref)
    prior_ok? = prior != nil and env.held.(prior.ref).body == :ok and expected_start_shape?(prior)
    terms = if prior_ok?, do: prior.evidence["body"], else: nil

    spent_at_n =
      if body["authorization"] == "recovery",
        do: MapSet.put(env.spent, body["signer"]),
        else: env.spent

    # Evaluate approvals citing this change (only once if not already evaluated).
    votes =
      for a <- env.approvals,
          not Map.has_key?(env.voted, a.ref),
          is_map(a.evidence["body"]),
          a.evidence["body"]["change"] == ref,
          into: %{} do
        {a.ref, approval(a, record, env)}
      end

    all_votes_for_change =
      Map.merge(
        for(
          a <- env.approvals,
          is_map(a.evidence["body"]),
          a.evidence["body"]["change"] == ref,
          Map.has_key?(env.voted, a.ref),
          into: %{},
          do: {a.ref, env.voted[a.ref]}
        ),
        votes
      )

    named =
      if prior_ok? do
        if seq == 3, do: prior.ref, else: terms["chain"]
      end

    retained =
      body
      |> Map.get("recoveryKeys", [])
      |> Enum.filter(&MapSet.member?(spent_at_n, &1))
      |> Enum.sort()

    max_thr = if env.suite.enforce_pq_quorum?, do: 16, else: nil
    signers = Envelope.signers(record)

    result =
      cond do
        not terms_hold?(body, false, max_thr) ->
          {:failed, "invalid_deployment_terms", nil}

        env.suite.enforce_pq_quorum? and not sufficient_pq_root_quorum?(body, env.suite) ->
          {:failed, "insufficient_pq_root_quorum", nil}

        evidence["previous"] != body["replaces"] ->
          {:failed, "replaces_is_not_prior_start", body["replaces"]}

        prior == nil ->
          {:incomplete, "prior_start_not_carried", body["replaces"]}

        prior.ref != body["replaces"] or match?({:failed, _, _}, prior_result) ->
          {:failed, "replaces_is_not_prior_start", prior.ref}

        prior_ok? and is_binary(named) and body["chain"] != named ->
          {:failed, "start_chain_mismatch", named}

        prior_ok? and instant(evidence) < instant(prior.evidence) ->
          {:failed, "start_timestamp_regression", prior.ref}

        match?({:incomplete, code, _} when code not in @untrusted, prior_result) ->
          {:incomplete, "unverified_start_record", prior.ref}

        body["authorization"] == "recovery" and
            (length(signers) != 1 or hd(signers) != body["signer"] or
               not is_list(terms["recoveryKeys"]) or body["signer"] not in terms["recoveryKeys"]) ->
          {:failed, "unauthorized_recovery_signer", body["signer"]}

        retained != [] ->
          {:failed, "spent_recovery_key_retained", hd(retained)}

        body["authorization"] == "quorum" and body["signer"] not in root_keys(terms) ->
          {:failed, "proposer_not_a_root", body["signer"]}

        body["authorization"] == "quorum" and
            (not is_list(terms["custodians"]) or length(terms["custodians"]) < terms["threshold"]) ->
          {:failed, "quorum_not_configured", nil}

        body["authorization"] == "quorum" and
            quorum(all_votes_for_change, env) < terms["threshold"] ->
          {:incomplete, "quorum_not_carried", "need:#{terms["threshold"]}"}

        env.chain != nil and body["chain"] != env.chain ->
          {:failed, "chain_mismatch", env.chain}

        env.chain == nil and is_list(env.roots) and root_keys(body) -- env.roots != [] ->
          {:incomplete, "new_roots_not_trusted", Enum.min(root_keys(body) -- env.roots)}

        env.chain == nil and env.roots == nil ->
          {:incomplete, "chain_not_trusted", body["chain"]}

        true ->
          {:ok, "ok", prior.ref}
      end

    {result, votes, spent_at_n}
  end

  defp quorum(votes, env) do
    held =
      for {ref, {:ok, _, _}} <- votes do
        body = env.opened[ref].evidence["body"]
        {body["root"], {body["custodian"], body["custodianKey"]}}
      end

    by_root = Enum.group_by(held, &elem(&1, 0), &elem(&1, 1))

    Enum.count(by_root, fn {root, pairs} ->
      case Enum.uniq(pairs) do
        [{who, key}] ->
          not Enum.any?(held, fn {other, {w, k}} -> other != root and (w == who or k == key) end)

        _ ->
          false
      end
    end)
  end

  # -- one approval --------------------------------------------------------------

  defp approval(%{ref: ref} = app_rec, change, env) do
    %{body: own_body, signatures: signatures} = env.held.(ref)
    all_sigs_ok? = signatures != [] and Enum.all?(signatures, &(&1 == :ok))
    any_sig_failed? = :failed in signatures

    cond do
      own_body == :failed or any_sig_failed? ->
        {:failed, "invalid_root_change_approval", nil}

      own_body == :incomplete or not all_sigs_ok? ->
        {:incomplete, "unverified_root_change_approval", nil}

      not expected_approval_shape?(app_rec) ->
        {:failed, "invalid_root_change_approval", nil}

      not env.def_auth?.(ref) ->
        if env.pub_result.(ref) == :failed,
          do: {:failed, "invalid_root_change_approval", nil},
          else: {:incomplete, "unverified_root_change_approval", nil}

      true ->
        approval_body(app_rec, change, env)
    end
  end

  defp approval_body(%{evidence: %{"body" => body} = evidence}, change, env) do
    a_stream = evidence["stream"]
    a_seq = evidence["seq"]
    cited = change || Map.get(env.opened, body["change"])

    sole_stream = if length(env.names) == 1, do: hd(env.names), else: nil

    on_start? =
      cited != nil and sole_stream != nil and Regex.match?(@well_named, sole_stream) and
        Evidence.kind_path(cited.evidence) == @roots_changed and
        cited.evidence["stream"] == sole_stream and is_integer(cited.evidence["seq"]) and
        cited.evidence["seq"] >= 3 and Enum.count(env.all, &same_position?(&1, cited)) == 1

    cited_body = cited && env.held.(cited.ref).body

    cond do
      a_seq != 1 or Map.get(env.stream_opened_count, a_stream, 0) != 1 ->
        {:failed, "approval_not_alone_on_stream", a_stream}

      cited == nil ->
        {:incomplete, "approved_change_not_carried", body["change"]}

      not on_start? or cited_body == :failed ->
        {:failed, "approval_not_for_quorum_change", body["change"]}

      cited_body == :incomplete ->
        {:incomplete, "unverified_start_record", body["change"]}

      not expected_start_shape?(cited) or cited.evidence["body"]["authorization"] != "quorum" ->
        {:failed, "approval_not_for_quorum_change", body["change"]}

      not env.def_auth?.(cited.ref) ->
        if env.pub_result.(cited.ref) == :failed,
          do: {:failed, "approval_not_for_quorum_change", body["change"]},
          else: {:incomplete, "unverified_start_record", body["change"]}

      true ->
        approval_against_prior(evidence, cited, env)
    end
  end

  defp approval_against_prior(evidence, cited, env) do
    prior = before_position(env, cited)
    prior_result = prior && Map.get(env.done, prior.ref)

    cond do
      prior == nil ->
        {:incomplete, "prior_start_not_carried", cited.evidence["body"]["replaces"]}

      prior.ref != cited.evidence["body"]["replaces"] or match?({:failed, _, _}, prior_result) ->
        {:failed, "approval_not_for_quorum_change", prior.ref}

      match?({:incomplete, code, _} when code not in @untrusted, prior_result) ->
        {:incomplete, "unverified_start_record", prior.ref}

      true ->
        approver(evidence, cited, prior, env)
    end
  end

  defp approver(%{"body" => body} = evidence, cited, prior, env) do
    terms = prior.evidence["body"]
    roots = root_keys(terms)
    recovery = Map.get(terms, "recoveryKeys", [])
    entry = Enum.find(Map.get(terms, "custodians", []), &(&1["identity"] == body["custodian"]))

    cond do
      body["root"] not in roots or MapSet.member?(env.agent_keys, body["root"]) ->
        {:failed, "approver_not_in_quorum", body["root"]}

      body["custodianKey"] in roots or body["custodianKey"] in recovery or
          MapSet.member?(env.agent_keys, body["custodianKey"]) ->
        {:failed, "approver_not_in_quorum", body["custodianKey"]}

      entry == nil ->
        {:failed, "approver_not_in_quorum", body["custodian"]}

      is_binary(entry["key"]) and entry["key"] != body["custodianKey"] ->
        {:failed, "custodian_key_not_bound", body["custodianKey"]}

      is_binary(entry["key"]) ->
        {:ok, "ok", body["change"]}

      true ->
        case env.binding.(
               body["custodianKey"],
               body["custodian"],
               terms,
               prior.ref,
               evidence,
               cited.evidence
             ) do
          :bound -> {:ok, "ok", body["change"]}
          {:unsealed, ref} -> {:incomplete, "custodian_key_not_sealed_before_change", ref}
          :none -> {:failed, "custodian_key_not_bound", body["custodianKey"]}
        end
    end
  end

  # -- shape & terms guards ----------------------------------------------------

  defp expected_start_shape?(%{evidence: evidence}) do
    kind = Evidence.kind_path(evidence)
    body = evidence["body"]

    with true <- is_binary(evidence["capturedAt"]),
         {:ok, _} <- GrammarSchema.timestamp_ns(evidence["capturedAt"]),
         true <- is_map(body) do
      expected_kind_shape?(kind, body)
    else
      _ -> false
    end
  end

  defp expected_kind_shape?(@chain_started, body) do
    defs = body["definitions"]

    is_binary(body["deployment"]) and is_binary(body["bootstrap"]) and is_list(defs) and
      Enum.all?(defs, &(is_map(&1) and is_binary(&1["kind"])))
  end

  defp expected_kind_shape?(kind, body) when kind in [@deployment, @roots_changed] do
    roots = body["roots"]

    base_ok? =
      is_integer(body["threshold"]) and is_list(roots) and roots != [] and
        Enum.all?(roots, fn r ->
          is_map(r) and is_binary(r["key"]) and
            (not Map.has_key?(r, "holder") or is_binary(r["holder"]))
        end)

    kind_ok? =
      if kind == @deployment do
        is_binary(body["accepts"]) and is_binary(body["bootstrap"]) and
          is_binary(body["claimedBy"])
      else
        is_binary(body["chain"]) and is_binary(body["replaces"]) and
          body["authorization"] in ["quorum", "recovery"] and is_binary(body["signer"])
      end

    recovery_ok? =
      not Map.has_key?(body, "recoveryKeys") or
        (is_list(body["recoveryKeys"]) and Enum.all?(body["recoveryKeys"], &is_binary/1))

    custodians_ok? =
      not Map.has_key?(body, "custodians") or
        (is_list(body["custodians"]) and
           Enum.all?(body["custodians"], fn c ->
             is_map(c) and is_binary(c["identity"]) and
               (not Map.has_key?(c, "key") or is_binary(c["key"]))
           end))

    base_ok? and kind_ok? and recovery_ok? and custodians_ok?
  end

  defp expected_kind_shape?(_kind, _body), do: false

  defp expected_approval_shape?(%{evidence: evidence}) do
    body = evidence["body"]

    with true <- is_binary(evidence["stream"]) and is_integer(evidence["seq"]),
         true <- is_binary(evidence["capturedAt"]),
         {:ok, _} <- GrammarSchema.timestamp_ns(evidence["capturedAt"]),
         true <- is_map(body) do
      is_binary(body["change"]) and is_binary(body["root"]) and
        is_binary(body["custodian"]) and is_binary(body["custodianKey"])
    else
      _ -> false
    end
  end

  defp root_keys(body), do: Enum.map(body["roots"], & &1["key"])

  defp terms_hold?(body, require_claimed_by?, max_threshold) do
    roots = root_keys(body)
    threshold = body["threshold"]
    recovery = Map.get(body, "recoveryKeys", [])
    custodians = Map.get(body, "custodians", [])
    identities = Enum.map(custodians, & &1["identity"])
    personal = for %{"key" => key} <- custodians, do: key

    unique?(roots) and
      threshold >= 1 and threshold <= length(roots) and
      (max_threshold == nil or threshold <= max_threshold) and
      (not require_claimed_by? or body["claimedBy"] in roots) and
      unique?(recovery) and
      Enum.all?(recovery, &(&1 not in roots)) and
      unique?(identities) and unique?(personal) and
      Enum.all?(personal, &(&1 not in roots and &1 not in recovery)) and
      Enum.all?(body["roots"], &(&1["holder"] != "agent"))
  end

  defp sufficient_pq_root_quorum?(body, suite) do
    threshold = body["threshold"]

    non_pq =
      Enum.count(body["roots"], fn r ->
        pk_alg = if is_map(r["publicKey"]), do: r["publicKey"]["algorithm"], else: nil
        kid_alg = Key.algorithm_tag(r["key"])
        pk_alg not in suite.pq_root_algs or kid_alg not in suite.pq_root_algs
      end)

    non_pq < threshold
  end

  defp unique?(list), do: list == Enum.uniq(list)

  defp before(env, seq, named) do
    env.records
    |> Enum.filter(&(&1.evidence["seq"] == seq - 1))
    |> Enum.sort_by(&{&1.ref != named, &1.ref})
    |> List.first()
  end

  defp before_position(env, cited) do
    env.all
    |> Enum.filter(
      &(&1.evidence["stream"] == cited.evidence["stream"] and
          &1.evidence["seq"] == cited.evidence["seq"] - 1)
    )
    |> Enum.sort_by(&{&1.ref != cited.evidence["body"]["replaces"], &1.ref})
    |> List.first()
  end

  defp same_position?(record, cited),
    do:
      record.evidence["stream"] == cited.evidence["stream"] and
        record.evidence["seq"] == cited.evidence["seq"]

  defp instant(evidence) do
    {:ok, ns} = GrammarSchema.timestamp_ns(evidence["capturedAt"])
    ns
  end

  # -- the stream as a whole ----------------------------------------------------------

  defp reach([{stream, records}], results) do
    by_seq = Enum.group_by(records, & &1.evidence["seq"])

    last =
      1
      |> Stream.iterate(&(&1 + 1))
      |> Enum.take_while(fn seq ->
        match?([_one], by_seq[seq]) and match?({:ok, _, _}, results[hd(by_seq[seq]).ref])
      end)
      |> List.last()

    last && %{stream: stream, seq: last, record: hd(by_seq[last]), by_seq: by_seq}
  end

  defp reach(_none_or_several, _results), do: nil

  defp head(nil), do: nil

  defp head(%{stream: stream, seq: seq, record: record, by_seq: by_seq}) do
    %{
      "stream" => stream,
      "deployment" => hd(by_seq[1]).evidence["body"]["deployment"],
      "chain" => if(seq >= 2, do: hd(by_seq[2]).ref),
      "headSeq" => seq,
      "headRef" => record.ref,
      "headCapturedAt" => record.evidence["capturedAt"]
    }
  end

  defp compute_state(nil, _opened, _streams, _results, _failed?, _incomplete?, _reach), do: :none

  defp compute_state(chain, opened, streams, results, failed?, incomplete?, reach) do
    cond do
      failed? ->
        :failed

      incomplete? ->
        :incomplete

      length(streams) == 1 and reach != nil and reach.seq >= 2 and
        match?(%{evidence: ev} when is_map(ev), Map.get(opened, chain)) and
        Evidence.kind_path(opened[chain].evidence) == @deployment and
          match?({:ok, _, _}, results[chain]) ->
        :established

      true ->
        :incomplete
    end
  end

  defp build_authority_state(
         chain,
         _roots,
         :established,
         [{_stream, _records}],
         _results,
         reach,
         _suite
       )
       when chain != nil do
    prefix = for i <- 2..reach.seq, do: hd(reach.by_seq[i])
    {build_tenures(prefix, false), build_revisions(prefix, false, nil)}
  end

  defp build_authority_state(chain, _roots, _state, _streams, _results, _reach, _suite)
       when chain != nil do
    {%{}, []}
  end

  defp build_authority_state(nil, roots, _state, streams, results, _reach, suite)
       when is_list(roots) do
    root_set = MapSet.new(roots)
    stream_failed? = Enum.any?(results, fn {_ref, {result, _, _}} -> result == :failed end)

    with false <- stream_failed?,
         [{_stream, records}] <- streams,
         by_seq = Enum.group_by(records, & &1.evidence["seq"]),
         [dep] <- Map.get(by_seq, 2, []),
         {:ok, _, _} <- Map.get(results, dep.ref) do
      last_m =
        2
        |> Stream.iterate(&(&1 + 1))
        |> Enum.take_while(fn seq ->
          case Map.get(by_seq, seq, []) do
            [r] when seq == 2 ->
              match?({:ok, _, _}, results[r.ref])

            [r] ->
              match?({:ok, _, _}, results[r.ref]) or
                match?({:incomplete, "new_roots_not_trusted", _}, results[r.ref])

            _ ->
              false
          end
        end)
        |> List.last()

      prefix = for i <- 2..last_m, do: hd(by_seq[i])
      prefix_tenures = build_tenures(prefix, true)

      tenures =
        Map.new(roots, fn rk ->
          {rk, Map.get(prefix_tenures, rk, [%{from: nil, ended: nil}])}
        end)

      revisions = build_revisions(prefix, true, root_set)
      {tenures, revisions}
    else
      _ ->
        tenures = Map.new(roots, &{&1, [%{from: nil, ended: nil}]})
        {tenures, synthetic_revisions(roots, suite)}
    end
  end

  defp build_authority_state(_chain, _roots, _state, _streams, _results, _reach, _suite),
    do: {%{}, []}

  defp build_tenures([], _initial_none?), do: %{}

  defp build_tenures([first | rest], initial_none?) do
    first_at = if initial_none?, do: nil, else: instant(first.evidence)
    initial_open = Map.new(root_keys(first.evidence["body"]), &{&1, first_at})

    {open, closed} =
      Enum.reduce(rest, {initial_open, %{}}, fn step, {open, closed} ->
        at = instant(step.evidence)
        listed = MapSet.new(root_keys(step.evidence["body"]))

        {open, closed} =
          Enum.reduce(open, {open, closed}, fn {k, adm}, {o_acc, c_acc} ->
            if MapSet.member?(listed, k) do
              {o_acc, c_acc}
            else
              ended = %{from: adm, ended: %{ref: step.ref, at: at}}
              {Map.delete(o_acc, k), Map.update(c_acc, k, [ended], &[ended | &1])}
            end
          end)

        open =
          Enum.reduce(listed, open, fn k, o_acc ->
            Map.put_new(o_acc, k, at)
          end)

        {open, closed}
      end)

    Enum.reduce(open, closed, fn {k, adm}, acc ->
      entry = %{from: adm, ended: nil}
      Map.update(acc, k, [entry], &[entry | &1])
    end)
  end

  defp build_revisions(prefix, initial_none?, pinned_roots) do
    prefix
    |> Enum.with_index()
    |> Enum.map(fn {step, idx} ->
      admitted = if idx == 0 and initial_none?, do: nil, else: instant(step.evidence)
      si_roots = MapSet.new(root_keys(step.evidence["body"]))

      si_roots =
        if pinned_roots != nil, do: MapSet.intersection(si_roots, pinned_roots), else: si_roots

      superseded =
        case Enum.at(prefix, idx + 1) do
          nil -> nil
          nxt -> %{ref: nxt.ref, at: instant(nxt.evidence)}
        end

      %{
        ref: step.ref,
        roots: si_roots,
        threshold: step.evidence["body"]["threshold"],
        admitted_at: admitted,
        superseded_by: superseded
      }
    end)
  end
end
