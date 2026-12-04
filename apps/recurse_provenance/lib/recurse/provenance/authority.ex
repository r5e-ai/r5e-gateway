defmodule Recurse.Provenance.Authority do
  @moduledoc """
  Establishes who was entitled to issue each record, starting from keys
  or authenticated root-set revisions the reader trusts and following
  signed `Endorsement`, `Badge`, `Succession`, and `Revocation` records.

  Under `r5e.suite/cnsa2-v1` (Amendment A12), root-signed acts
  (parentless `Endorsement` and direct root-signed `Revocation`) are
  evaluated under Uniform Quorum (`R1`) against authenticated root-set
  revisions `R_i`: every co-signer must verify and belong to `R_i` with
  zero stray signers, `count(signers) >= R_i.threshold`, and supersession
  ends `R_i` cleanly unless corroborated by an earlier qualifying seal.
  """

  alias Recurse.Provenance.{Evidence, Key, Start, Suite}
  alias Recurse.Provenance.Grammar.Schema, as: GrammarSchema

  @base "provenance.r5e.io/v2/"
  @endorsement @base <> "Endorsement"
  @badge @base <> "Badge"
  @succession @base <> "Succession"
  @revocation @base <> "Revocation"
  @principal @base <> "Principal"
  @publication @base <> "DefinitionPublished"
  @seal @base <> "EpochSeal"

  @auth_def_exempt_kinds [
    @base <> "ChainStarted",
    @base <> "Deployment",
    @base <> "RootsChanged",
    @base <> "RootChangeApproval",
    @publication
  ]

  @max_links 16

  @type opened_record :: %{
          ref: String.t(),
          evidence: map(),
          signed?: boolean(),
          body_ok?: boolean(),
          broken?: boolean(),
          signers: [String.t()],
          count_differs?: boolean()
        }

  @type outcome :: {:ok | :failed | :incomplete, String.t(), String.t() | nil}

  @doc """
  The authority outcome for every record that needs one.

  Options:
    * `:suite` — active `Suite.t()` (default `Suite.default()`)
    * `:revisions` — authenticated `[Start.revision()]` (synthesized from
      `roots` if `roots` is a plain list and `:revisions` is omitted)
    * `:def_authenticated?` — `(ref -> boolean())` (default `fn _ -> true end`)
    * `:pub_result` — `(ref -> :ok | :failed | :incomplete)` (default `fn _ -> :ok end`)
    * `:core_mismatch_refs` — `MapSet.t(String.t())` (default empty)
  """
  @spec outcomes(
          %{String.t() => opened_record()},
          [String.t()] | %{String.t() => [Start.tenure()]},
          %{String.t() => MapSet.t()},
          keyword()
        ) :: %{String.t() => outcome()}
  def outcomes(records, roots, seal_cover, opts \\ []) do
    world = world(records, roots, seal_cover, opts)
    def_auth? = world.def_auth?
    pub_result = Keyword.get(opts, :pub_result, fn _ -> :ok end)
    core_mismatch = Keyword.get(opts, :core_mismatch_refs, MapSet.new())

    Enum.reduce(records, %{}, fn {ref, record}, acc ->
      kind = Evidence.kind_path(record.evidence)

      cond do
        kind in @auth_def_exempt_kinds ->
          acc

        MapSet.member?(core_mismatch, ref) ->
          schema_ref =
            if is_binary(record.evidence["schemaRef"]),
              do: record.evidence["schemaRef"],
              else: nil

          Map.put(acc, ref, {:failed, "core_definition_mismatch", schema_ref})

        record.body_ok? and record.signed? and not def_auth?.(ref) ->
          res = if pub_result.(ref) == :failed, do: :failed, else: :incomplete

          schema_ref =
            if is_binary(record.evidence["schemaRef"]),
              do: record.evidence["schemaRef"],
              else: nil

          Map.put(acc, ref, {res, "unauthenticated_definition", schema_ref})

        kind in [@principal, @succession] ->
          acc

        true ->
          Map.put(acc, ref, outcome(kind, record, world))
      end
    end)
  end

  @doc """
  The seals whose sealer has standing: the ones that may be used to show
  that something existed by a certain time.
  """
  @spec qualifying_seals(
          %{String.t() => opened_record()},
          [String.t()] | %{String.t() => [Start.tenure()]},
          %{String.t() => MapSet.t()},
          keyword()
        ) :: MapSet.t()
  def qualifying_seals(records, roots, seal_cover, opts \\ []) do
    world(records, roots, seal_cover, opts).qualifying_seals
  end

  # -- world construction ------------------------------------------------------

  defp world(records, roots, seal_cover, opts) do
    suite = Suite.resolve(Keyword.get(opts, :suite))
    def_auth? = Keyword.get(opts, :def_authenticated?, fn _ -> true end)

    stated =
      for {_ref, r} <- records,
          r.signed? and r.body_ok? and def_auth?.(r.ref),
          do: r

    links =
      for r <- stated,
          Evidence.kind_path(r.evidence) in [@endorsement, @badge],
          link_shape_ok?(r),
          into: %{} do
        {r.ref, link(r)}
      end

    revocations_by_target =
      for r <- stated,
          Evidence.kind_path(r.evidence) == @revocation,
          is_map(r.evidence["body"]),
          is_binary(r.evidence["body"]["target"]),
          reduce: %{} do
        acc ->
          rv = %{
            ref: r.ref,
            issuer: r.evidence["issuer"],
            signers: Map.get(r, :signers, List.wrap(r.evidence["issuer"])),
            signed?: r.signed?,
            target: r.evidence["body"]["target"],
            at: at(r.evidence)
          }

          Map.update(acc, rv.target, [rv], &[rv | &1])
      end

    {stand_ins, key_ends} = successions(stated)

    tenures =
      if is_map(roots),
        do: roots,
        else: Map.new(roots, &{&1, [%{from: nil, ended: nil}]})

    revisions =
      case Keyword.fetch(opts, :revisions) do
        {:ok, revs} when is_list(revs) -> revs
        _ -> if is_list(roots), do: Start.synthetic_revisions(roots, suite), else: []
      end

    all_revision_roots =
      Enum.reduce(revisions, MapSet.new(), fn rev, acc -> MapSet.union(acc, rev.roots) end)

    base_world = %{
      suite: suite,
      def_auth?: def_auth?,
      records: records,
      tenures: tenures,
      revisions: revisions,
      all_revision_roots: all_revision_roots,
      links: links,
      revocations_by_target: revocations_by_target,
      stand_ins: stand_ins,
      key_ends: key_ends,
      seal_cover: seal_cover,
      seal_times: %{},
      qualifying_seals: MapSet.new()
    }

    {seal_times, qualifying} = compute_qualifying_seals(base_world)
    %{base_world | seal_times: seal_times, qualifying_seals: qualifying}
  end

  defp link_shape_ok?(%{evidence: evidence}) do
    kind = Evidence.kind_path(evidence)
    issuer = evidence["issuer"]
    body = evidence["body"]

    with true <- kind in [@endorsement, @badge],
         true <- is_binary(issuer),
         t when is_integer(t) <- at(evidence),
         true <- is_map(body),
         subject when is_binary(subject) and subject != issuer <- body["subject"],
         kinds when is_list(kinds) and kinds != [] <- body["kinds"],
         true <- Enum.all?(kinds, &is_binary/1),
         nb when is_integer(nb) <- ns(body["notBefore"]),
         na when is_integer(na) and nb <= na <- ns(body["notAfter"]),
         true <- kind_link_fields_ok?(kind, body),
         true <- optional_string_list_ok?(body, "streamPrefixes"),
         true <- optional_string_list_ok?(body, "actorPrefixes"),
         true <- not Map.has_key?(body, "actsFor") or is_binary(body["actsFor"]) do
      true
    else
      _ -> false
    end
  end

  defp kind_link_fields_ok?(@endorsement, body) do
    is_boolean(body["mayEndorse"]) and
      (not Map.has_key?(body, "parent") or is_binary(body["parent"]))
  end

  defp kind_link_fields_ok?(@badge, body), do: is_binary(body["parent"])

  defp optional_string_list_ok?(body, key) do
    case Map.fetch(body, key) do
      :error -> true
      {:ok, list} when is_list(list) and list != [] -> Enum.all?(list, &is_binary/1)
      _ -> false
    end
  end

  defp link(%{ref: ref, evidence: evidence} = rec) do
    body = evidence["body"]

    %{
      ref: ref,
      badge?: Evidence.kind_path(evidence) == @badge,
      issuer: evidence["issuer"],
      signers: Map.get(rec, :signers, List.wrap(evidence["issuer"])),
      signed?: rec.signed?,
      subject: body["subject"],
      kinds: body["kinds"],
      streams: body["streamPrefixes"],
      actors: body["actorPrefixes"],
      acts_for: body["actsFor"],
      not_before: ns(body["notBefore"]),
      not_after: ns(body["notAfter"]),
      parent: body["parent"],
      may_endorse?: body["mayEndorse"] == true,
      at: at(evidence)
    }
  end

  defp at(evidence), do: ns(evidence["capturedAt"])

  defp ns(text) when is_binary(text) do
    case GrammarSchema.timestamp_ns(text) do
      {:ok, ns} -> ns
      :error -> nil
    end
  end

  defp ns(_other), do: nil

  # -- successions -------------------------------------------------------------

  defp successions(stated) do
    all =
      for r <- stated,
          Evidence.kind_path(r.evidence) == @succession,
          is_map(r.evidence["body"]),
          pred = r.evidence["body"]["predecessor"],
          succ = r.evidence["body"]["successor"],
          is_binary(pred) and is_binary(succ),
          t = at(r.evidence),
          t != nil do
        %{ref: r.ref, from: pred, to: succ, at: t}
      end

    by_from = Enum.group_by(all, & &1.from)

    key_ends =
      Map.new(by_from, fn {from, list} ->
        first = Enum.min_by(list, &{&1.at, &1.ref})
        {from, %{ref: first.ref, at: first.at}}
      end)

    edges =
      for {from, list} <- by_from,
          [to] <- [list |> Enum.map(& &1.to) |> Enum.uniq()],
          into: %{} do
        {from, %{to: to, at: list |> Enum.map(& &1.at) |> Enum.min()}}
      end

    loops =
      for {from, _} <- edges, loop = loop_through(from, edges), loop != nil, do: {from, loop}

    looped = MapSet.new(loops, &elem(&1, 0))

    key_ends =
      Enum.reduce(loops, key_ends, fn {from, loop}, acc ->
        earliest = loop |> Enum.map(&Map.fetch!(key_ends, &1)) |> Enum.min_by(&{&1.at, &1.ref})
        Map.put(acc, from, earliest)
      end)

    edges = Map.reject(edges, fn {from, _} -> MapSet.member?(looped, from) end)

    stand_ins =
      Enum.reduce(edges, %{}, fn {from, _edge}, acc ->
        from
        |> forward(edges, nil, @max_links)
        |> Enum.reduce(acc, fn {successor, since}, acc ->
          Map.update(acc, successor, [{from, since}], &[{from, since} | &1])
        end)
      end)

    {stand_ins, key_ends}
  end

  defp loop_through(start, edges), do: loop_through(start, start, edges, [start])

  defp loop_through(start, key, edges, seen) do
    case edges do
      %{^key => %{to: ^start}} ->
        seen

      %{^key => %{to: to}} ->
        if to in seen, do: nil, else: loop_through(start, to, edges, [to | seen])

      _ ->
        nil
    end
  end

  defp forward(_key, _edges, _since, 0), do: []

  defp forward(key, edges, since, left) do
    case edges do
      %{^key => %{to: to, at: at}} ->
        since = if since, do: max(since, at), else: at
        [{to, since} | forward(to, edges, since, left - 1)]

      _ ->
        []
    end
  end

  defp acts_as?(key, key, _t, _world), do: true

  defp acts_as?(key, as, t, world) when is_integer(t) do
    world.stand_ins
    |> Map.get(key, [])
    |> Enum.any?(fn {original, since} -> original == as and since <= t end)
  end

  defp acts_as?(_key, _as, _t, _world), do: false

  # -- root tenures (legacy) & root-set revisions (A12 R1) ---------------------

  defp tenures_for_root_act(key, t_act, tenures) when is_binary(key) and is_integer(t_act) do
    tenures
    |> Map.get(key, [])
    |> Enum.filter(fn ten -> ten.from == nil or t_act >= ten.from end)
  end

  defp tenures_for_root_act(_key, _t_act, _tenures), do: []

  defp latest_tenure(matching) do
    Enum.max_by(matching, fn ten ->
      if ten.from != nil, do: {1, ten.from}, else: {0, 0}
    end)
  end

  defp evaluate_root_act(issuer, ref, t_act, world) do
    cond do
      not is_binary(issuer) or Map.get(world.tenures, issuer, []) == [] ->
        {:no_tenure, nil}

      t_act == nil ->
        {:before_tenure, nil}

      true ->
        matching = tenures_for_root_act(issuer, t_act, world.tenures)

        cond do
          matching == [] ->
            {:before_tenure, nil}

          Enum.any?(matching, &is_nil(&1.ended)) ->
            {:ok, nil}

          true ->
            %{ended: %{at: e_time, ref: e_ref}} = latest_tenure(matching)

            cond do
              Enum.any?(Map.get(world.seal_times, ref, []), &(&1 < e_time)) -> {:ok, nil}
              t_act >= e_time -> {:ended, e_ref}
              true -> {:clock_only, e_ref}
            end
        end
    end
  end

  defp latest_revision(matching) do
    Enum.max_by(matching, fn rev ->
      if rev.admitted_at != nil, do: {1, rev.admitted_at}, else: {0, 0}
    end)
  end

  defp matching_quorum_revisions(
         %{signed?: true, signers: [_ | _] = signers, at: t_act},
         revisions
       )
       when is_integer(t_act) do
    Enum.filter(revisions, fn rev ->
      (rev.admitted_at == nil or t_act >= rev.admitted_at) and
        length(signers) >= rev.threshold and
        Enum.all?(signers, &MapSet.member?(rev.roots, &1))
    end)
  end

  defp matching_quorum_revisions(_act, _revisions), do: []

  defp evaluate_root_act_revisions(act, world) do
    signers = act.signers
    all_roots = world.all_revision_roots

    cond do
      signers == [] or not MapSet.member?(all_roots, hd(signers)) ->
        {:no_standing, List.first(signers)}

      true ->
        member_revs =
          Enum.filter(world.revisions, fn rev ->
            Enum.all?(signers, &MapSet.member?(rev.roots, &1))
          end)

        if member_revs == [] do
          strays = Enum.reject(signers, &MapSet.member?(all_roots, &1))
          offender = if strays != [], do: Enum.min(strays), else: Enum.min(tl(signers))
          {:no_standing, offender}
        else
          evaluate_member_revisions(act, signers, member_revs, world)
        end
    end
  end

  defp evaluate_member_revisions(%{at: nil}, _signers, _member_revs, _world),
    do: {:not_covered, nil}

  defp evaluate_member_revisions(act, signers, member_revs, world) do
    t_act = act.at

    admitted_revs =
      Enum.filter(member_revs, fn rev -> rev.admitted_at == nil or t_act >= rev.admitted_at end)

    if admitted_revs == [] do
      {:not_covered, nil}
    else
      quorum_revs =
        Enum.filter(admitted_revs, fn rev ->
          act.signed? and length(signers) >= rev.threshold
        end)

      cond do
        quorum_revs == [] ->
          {:quorum_not_met, nil}

        Enum.any?(quorum_revs, &is_nil(&1.superseded_by)) ->
          {:ok, nil}

        true ->
          %{superseded_by: %{at: e_time, ref: e_ref}} = latest_revision(quorum_revs)

          cond do
            Enum.any?(Map.get(world.seal_times, act.ref, []), &(&1 < e_time)) -> {:ok, nil}
            t_act >= e_time -> {:ended, e_ref}
            true -> {:clock_only, e_ref}
          end
      end
    end
  end

  defp map_root_act_finding(:ok, _about, ok_about), do: {:ok, "ok", ok_about}
  defp map_root_act_finding(:ended, about, _ok_about), do: {:failed, "ended", about}

  defp map_root_act_finding(:clock_only, about, _ok_about),
    do: {:incomplete, "time_rests_on_the_signer", about}

  defp map_root_act_finding(:quorum_not_met, _about, _ok_about),
    do: {:failed, "quorum_not_met", nil}

  defp map_root_act_finding(:not_covered, _about, _ok_about), do: {:failed, "not_covered", nil}
  defp map_root_act_finding(_status, about, _ok_about), do: {:failed, "no_standing", about}

  # -- qualifying corroborating seals -----------------------------------------

  defp compute_qualifying_seals(world) do
    Enum.reduce(world.seal_cover, {%{}, MapSet.new()}, fn {seal_ref, covered}, {times, qual} ->
      if MapSet.size(covered) > 0 and seal_qualifies?(seal_ref, world) do
        t_seal = at(world.records[seal_ref].evidence)

        times =
          Enum.reduce(covered, times, fn c_ref, acc ->
            Map.update(acc, c_ref, [t_seal], &[t_seal | &1])
          end)

        {times, MapSet.put(qual, seal_ref)}
      else
        {times, qual}
      end
    end)
  end

  defp seal_qualifies?(seal_ref, world) do
    with %{signed?: true, body_ok?: true, evidence: evidence} <- Map.get(world.records, seal_ref),
         true <- Evidence.kind_path(evidence) == @seal,
         true <- world.def_auth?.(seal_ref),
         t_seal when is_integer(t_seal) <- at(evidence),
         s_issuer when is_binary(s_issuer) <- evidence["issuer"],
         false <- Map.has_key?(world.key_ends, s_issuer) do
      evidence
      |> links_for_ordinary(s_issuer, t_seal, world)
      |> Enum.any?(fn bottom_link ->
        case ancestry(bottom_link, world, nil) do
          {:complete, full_chain} ->
            Enum.all?(full_chain, &covers?(&1, evidence)) and
              chain_clean?(full_chain, world) and
              top_qualifies_seal?(hd(full_chain), evidence, s_issuer, world)

          _ ->
            false
        end
      end)
    else
      _ -> false
    end
  end

  defp top_qualifies_seal?(l0, seal_ev, s_issuer, %{suite: %{enforce_r1_quorum?: true}} = world) do
    if l0.at == nil do
      false
    else
      l0_revs = matching_quorum_revisions(l0, world.revisions)

      cond do
        l0_revs == [] ->
          false

        Enum.any?(l0_revs, &is_nil(&1.superseded_by)) ->
          true

        true ->
          %{superseded_by: %{at: end_at}} = latest_revision(l0_revs)
          l0.at < end_at and sealer_vouched_by_open_root?(seal_ev, s_issuer, world)
      end
    end
  end

  defp top_qualifies_seal?(l0, seal_ev, s_issuer, world) do
    if l0.at == nil do
      false
    else
      l0_tens = tenures_for_root_act(l0.issuer, l0.at, world.tenures)

      cond do
        l0_tens == [] ->
          false

        Enum.any?(l0_tens, &is_nil(&1.ended)) ->
          true

        true ->
          %{ended: %{at: end_at}} = latest_tenure(l0_tens)
          l0.at < end_at and sealer_vouched_by_open_root?(seal_ev, s_issuer, world)
      end
    end
  end

  defp sealer_vouched_by_open_root?(seal_ev, s_issuer, world) do
    world.links
    |> Map.values()
    |> Enum.any?(fn cand ->
      matches_subject? =
        if cand.badge?,
          do: s_issuer == cand.subject,
          else: cand.not_after != nil and acts_as?(s_issuer, cand.subject, cand.not_after, world)

      with true <- matches_subject?,
           true <- covers_any_window?(cand, seal_ev),
           {:complete, vouch_chain} <- ancestry(cand, world, nil),
           true <- Enum.all?(vouch_chain, &covers_any_window?(&1, seal_ev)),
           true <- top_is_open?(hd(vouch_chain), world) do
        chain_clean?(vouch_chain, world)
      else
        _ -> false
      end
    end)
  end

  defp top_is_open?(m0, %{suite: %{enforce_r1_quorum?: true}} = world) do
    m0
    |> matching_quorum_revisions(world.revisions)
    |> Enum.any?(&is_nil(&1.superseded_by))
  end

  defp top_is_open?(m0, world) do
    m0.at != nil and
      m0.issuer
      |> tenures_for_root_act(m0.at, world.tenures)
      |> Enum.any?(&is_nil(&1.ended))
  end

  defp chain_clean?(chain, world) do
    empty_world = %{world | seal_times: %{}}

    no_rev? =
      not Enum.any?(chain, fn link_k ->
        world.revocations_by_target
        |> Map.get(link_k.ref, [])
        |> Enum.any?(fn rv ->
          {entitled, _above, _own} = evaluate_revocation_entitlement(rv, link_k, empty_world)
          entitled
        end)
      end)

    no_succ? =
      not Enum.any?(tl(chain), fn child_link ->
        is_binary(child_link.issuer) and Map.has_key?(world.key_ends, child_link.issuer)
      end)

    no_rev? and no_succ?
  end

  # -- chains & coverage -------------------------------------------------------

  defp links_for_ordinary(evidence, signer, t_rec, world)
       when is_binary(signer) and is_integer(t_rec) do
    for {_ref, link} <- world.links,
        (link.badge? and signer == link.subject) or
          (not link.badge? and acts_as?(signer, link.subject, t_rec, world)),
        covers?(link, evidence),
        do: link
  end

  defp links_for_ordinary(_evidence, _signer, _t_rec, _world), do: []

  defp ancestry(bottom_link, world, extra_tail_ref) do
    max_links = if extra_tail_ref != nil, do: 15, else: 16
    max_missing = if extra_tail_ref != nil, do: 14, else: 15
    seen = MapSet.new([bottom_link.ref | List.wrap(extra_tail_ref)])
    walk_up(bottom_link, [bottom_link], seen, max_links, max_missing, world)
  end

  defp walk_up(%{parent: nil} = curr, run_rev, _seen, _max_links, _max_missing, world) do
    if curr.badge? do
      :invalid
    else
      rooted? =
        if world.suite.enforce_r1_quorum? do
          matching_quorum_revisions(curr, world.revisions) != []
        else
          curr.at != nil and tenures_for_root_act(curr.issuer, curr.at, world.tenures) != []
        end

      if rooted?, do: {:complete, run_rev}, else: :invalid
    end
  end

  defp walk_up(%{parent: p_ref} = curr, run_rev, seen, max_links, max_missing, world) do
    case Map.fetch(world.links, p_ref) do
      {:ok, p_link} ->
        if MapSet.member?(seen, p_ref) or length(run_rev) >= max_links or
             not step_ok?(p_link, curr, world) do
          :invalid
        else
          walk_up(
            p_link,
            [p_link | run_rev],
            MapSet.put(seen, p_ref),
            max_links,
            max_missing,
            world
          )
        end

      :error ->
        if not MapSet.member?(seen, p_ref) and length(run_rev) <= max_missing and
             might_yet_be_valid_grant?(p_ref, world) do
          {:missing, p_ref, run_rev}
        else
          :invalid
        end
    end
  end

  defp might_yet_be_valid_grant?(ref, world) do
    case Map.fetch(world.records, ref) do
      :error ->
        true

      {:ok, cand} ->
        kind = Evidence.kind_path(cand.evidence)

        cond do
          kind not in [@endorsement, @badge] -> false
          cand.broken? -> false
          cand.signed? and cand.body_ok? -> false
          cand.body_ok? and not link_shape_ok?(cand) -> false
          true -> true
        end
    end
  end

  defp step_ok?(parent, child, world) do
    not parent.badge? and parent.may_endorse? and parent.ref != child.ref and
      child.issuer != child.subject and child.parent == parent.ref and
      acts_as?(child.issuer, parent.subject, child.at, world) and
      within?(child.at, parent) and
      child.kinds -- parent.kinds == [] and
      parent.not_before <= child.not_before and child.not_after <= parent.not_after and
      narrower?(child.streams, parent.streams) and
      narrower?(child.actors, parent.actors) and
      (parent.acts_for == nil or child.acts_for == parent.acts_for)
  end

  defp within?(t, link), do: is_integer(t) and link.not_before <= t and t <= link.not_after

  defp narrower?(_child, nil), do: true
  defp narrower?(nil, _parent), do: false

  defp narrower?(child, parent),
    do: Enum.all?(child, fn c -> Enum.any?(parent, &String.starts_with?(c, &1)) end)

  defp covers_any_window?(link, evidence) do
    kind = Evidence.kind_path(evidence)

    stream =
      if kind == @seal do
        if is_map(evidence["body"]), do: evidence["body"]["stream"], else: nil
      else
        evidence["stream"]
      end

    kind != nil and kind in link.kinds and
      prefixed?(link.streams, stream) and
      prefixed?(link.actors, evidence["actor"]) and
      (link.acts_for == nil or evidence["onBehalfOf"] == link.acts_for)
  end

  defp covers?(link, evidence),
    do: covers_any_window?(link, evidence) and within?(at(evidence), link)

  defp prefixed?(nil, _value), do: true

  defp prefixed?(prefixes, value) when is_binary(value),
    do: Enum.any?(prefixes, &String.starts_with?(value, &1))

  defp prefixed?(_prefixes, _value), do: false

  # -- revocations & endings ---------------------------------------------------

  defp compare_step_with_ending(step_ref, step_at, ending_ref, ending_at, ending_kind, world) do
    if step_at == nil do
      :applies
    else
      step_seals = Map.get(world.seal_times, step_ref, [])

      case ending_kind do
        :above ->
          cond do
            Enum.any?(step_seals, &(&1 < ending_at)) -> :precedes
            step_at >= ending_at -> :applies
            true -> :clock_only
          end

        :self ->
          ending_seals = Map.get(world.seal_times, ending_ref, [])
          first_seals = Enum.reject(step_seals, fn s -> Enum.any?(ending_seals, &(&1 <= s)) end)

          cond do
            Enum.any?(first_seals, &(&1 < ending_at)) -> :precedes
            step_at >= ending_at and first_seals == [] -> :applies
            true -> :clock_only
          end
      end
    end
  end

  defp revoker_active_at?(rv, world) do
    cond do
      not is_binary(rv.issuer) or rv.at == nil ->
        false

      Map.has_key?(world.key_ends, rv.issuer) ->
        %{at: e_time, ref: e_ref} = world.key_ends[rv.issuer]
        compare_step_with_ending(rv.ref, rv.at, e_ref, e_time, :self, world) == :precedes

      true ->
        true
    end
  end

  defp walk_above_for_revocation(target_link, world) do
    init_above =
      if target_link.parent != nil, do: MapSet.new([target_link.issuer]), else: MapSet.new()

    walk_rev_ancestors(target_link, init_above, MapSet.new([target_link.ref]), world)
  end

  defp walk_rev_ancestors(%{parent: nil} = curr, above, _seen, _world),
    do: {curr, above, nil}

  defp walk_rev_ancestors(%{parent: p_ref} = curr, above, seen, world) do
    case Map.fetch(world.links, p_ref) do
      :error ->
        missing =
          if not MapSet.member?(seen, p_ref) and MapSet.size(seen) <= 15 and
               might_yet_be_valid_grant?(p_ref, world),
             do: p_ref,
             else: nil

        {curr, above, missing}

      {:ok, p_link} ->
        if MapSet.member?(seen, p_ref) or MapSet.size(seen) >= 16 or
             not step_ok?(p_link, curr, world) do
          {curr, above, nil}
        else
          above = if p_link.parent != nil, do: MapSet.put(above, p_link.issuer), else: above
          walk_rev_ancestors(p_link, above, MapSet.put(seen, p_ref), world)
        end
    end
  end

  defp evaluate_revocation_entitlement(rv, target_link, world) do
    if not is_binary(rv.issuer) or rv.at == nil do
      {false, false, {:failed, "no_standing", if(is_binary(rv.issuer), do: rv.issuer, else: nil)}}
    else
      {top, non_root_above, missing_ancestor} = walk_above_for_revocation(target_link, world)

      if world.suite.enforce_r1_quorum? do
        evaluate_revocation_r1(rv, target_link, top, non_root_above, missing_ancestor, world)
      else
        evaluate_revocation_legacy(rv, target_link, top, non_root_above, missing_ancestor, world)
      end
    end
  end

  defp evaluate_revocation_legacy(rv, target_link, top, non_root_above, missing_ancestor, world) do
    reaches_root? =
      top.parent == nil and not top.badge? and Map.get(world.tenures, top.issuer, []) != []

    active_root? =
      Map.get(world.tenures, rv.issuer, []) != [] and
        elem(evaluate_root_act(rv.issuer, rv.ref, rv.at, world), 0) == :ok

    non_root_active? = revoker_active_at?(rv, world)

    cond do
      active_root? and reaches_root? ->
        {true, true, {:ok, "ok", target_link.ref}}

      non_root_active? and Enum.any?(non_root_above, &acts_as?(rv.issuer, &1, rv.at, world)) ->
        {true, true, {:ok, "ok", target_link.ref}}

      non_root_active? and acts_as?(rv.issuer, target_link.subject, rv.at, world) ->
        {true, false, {:ok, "ok", target_link.ref}}

      not active_root? and not non_root_active? ->
        {false, false, {:failed, "no_standing", rv.issuer}}

      missing_ancestor != nil ->
        {false, false, {:incomplete, "chain_not_carried", missing_ancestor}}

      true ->
        {false, false, {:failed, "no_standing", rv.issuer}}
    end
  end

  defp evaluate_revocation_r1(rv, target_link, top, non_root_above, missing_ancestor, world) do
    reaches_root? =
      top.parent == nil and not top.badge? and
        Enum.any?(world.revisions, fn rev ->
          length(top.signers) >= rev.threshold and
            Enum.all?(top.signers, &MapSet.member?(rev.roots, &1))
        end)

    if length(rv.signers) == 1 do
      non_root_active? =
        Key.algorithm_tag(rv.issuer) in world.suite.non_root_algs and
          revoker_active_at?(rv, world)

      cond do
        non_root_active? and Enum.any?(non_root_above, &acts_as?(rv.issuer, &1, rv.at, world)) ->
          {true, true, {:ok, "ok", target_link.ref}}

        non_root_active? and acts_as?(rv.issuer, target_link.subject, rv.at, world) ->
          {true, false, {:ok, "ok", target_link.ref}}

        true ->
          {r_status, r_about} = evaluate_root_act_revisions(rv, world)

          cond do
            reaches_root? ->
              finding = map_root_act_finding(r_status, r_about, target_link.ref)
              {r_status == :ok, r_status == :ok, finding}

            missing_ancestor != nil ->
              if r_status == :ok or non_root_active?,
                do: {false, false, {:incomplete, "chain_not_carried", missing_ancestor}},
                else: {false, false, map_root_act_finding(r_status, r_about, target_link.ref)}

            true ->
              {false, false, {:failed, "no_standing", rv.issuer}}
          end
      end
    else
      {r_status, r_about} = evaluate_root_act_revisions(rv, world)

      cond do
        reaches_root? ->
          finding = map_root_act_finding(r_status, r_about, target_link.ref)
          {r_status == :ok, r_status == :ok, finding}

        missing_ancestor != nil ->
          if r_status == :ok,
            do: {false, false, {:incomplete, "chain_not_carried", missing_ancestor}},
            else: {false, false, map_root_act_finding(r_status, r_about, target_link.ref)}

        r_status == :ok ->
          {false, false, {:failed, "no_standing", rv.issuer}}

        true ->
          {false, false, map_root_act_finding(r_status, r_about, target_link.ref)}
      end
    end
  end

  defp evaluate_steps_endings(links, final_step, world) do
    steps = links ++ [final_step]

    # 0. Root tenure / revision ending on parentless L0
    {applies, clocks} =
      case links do
        [%{parent: nil} = l0 | _] ->
          {status, end_ref} =
            if world.suite.enforce_r1_quorum?,
              do: evaluate_root_act_revisions(l0, world),
              else: evaluate_root_act(l0.issuer, l0.ref, l0.at, world)

          case status do
            :ok -> {[], []}
            :ended when end_ref != nil -> {[end_ref], []}
            :clock_only when end_ref != nil -> {[], [end_ref]}
            _ -> {[l0.ref], []}
          end

        _ ->
          {[], []}
      end

    # 1. Revocations of link_k compared with every step after link_k
    {applies, clocks} =
      links
      |> Enum.with_index()
      |> Enum.reduce({applies, clocks}, fn {link_k, k}, acc ->
        after_steps = Enum.drop(steps, k + 1)

        world.revocations_by_target
        |> Map.get(link_k.ref, [])
        |> Enum.reduce(acc, fn rv, {app, clk} ->
          case evaluate_revocation_entitlement(rv, link_k, world) do
            {true, from_above, _own} when is_integer(rv.at) ->
              e_kind = if from_above, do: :above, else: :self

              Enum.reduce(after_steps, {app, clk}, fn step, {a, c} ->
                case compare_step_with_ending(step.ref, step.at, rv.ref, rv.at, e_kind, world) do
                  :applies -> {[rv.ref | a], c}
                  :clock_only -> {a, [rv.ref | c]}
                  :precedes -> {a, c}
                end
              end)

            _ ->
              {app, clk}
          end
        end)
      end)

    # 2. Non-root successions for non-root links and final_step
    non_root_steps =
      Enum.reject(links, &is_nil(&1.parent)) ++ [final_step]

    {applies, clocks} =
      Enum.reduce(non_root_steps, {applies, clocks}, fn step, {app, clk} ->
        case is_binary(step.issuer) and is_integer(step.at) and
               Map.get(world.key_ends, step.issuer) do
          %{at: e_time, ref: e_ref} ->
            case compare_step_with_ending(step.ref, step.at, e_ref, e_time, :self, world) do
              :applies -> {[e_ref | app], clk}
              :clock_only -> {app, [e_ref | clk]}
              :precedes -> {app, clk}
            end

          _ ->
            {app, clk}
        end
      end)

    cond do
      applies != [] -> {4, Enum.min(applies)}
      clocks != [] -> {2, Enum.min(clocks)}
      true -> {1, nil}
    end
  end

  # -- outcomes ---------------------------------------------------------------

  defp outcome(@revocation, %{ref: ref, evidence: evidence} = rec, world) do
    target = if is_map(evidence["body"]), do: evidence["body"]["target"], else: nil

    if not is_binary(target) do
      {:failed, "not_covered", nil}
    else
      case Map.fetch(world.links, target) do
        {:ok, target_link} ->
          rv = %{
            ref: ref,
            issuer: evidence["issuer"],
            signers: Map.get(rec, :signers, List.wrap(evidence["issuer"])),
            signed?: rec.signed?,
            target: target,
            at: at(evidence)
          }

          {_entitled, _above, own_finding} =
            evaluate_revocation_entitlement(rv, target_link, world)

          own_finding

        :error ->
          if might_yet_be_valid_grant?(target, world),
            do: {:incomplete, "chain_not_carried", target},
            else: {:failed, "not_covered", nil}
      end
    end
  end

  defp outcome(kind, %{body_ok?: false}, _world) when kind in [@endorsement, @badge],
    do: {:failed, "not_covered", nil}

  defp outcome(kind, %{ref: ref, evidence: evidence} = record, world)
       when kind in [@endorsement, @badge] do
    body = if is_map(evidence["body"]), do: evidence["body"], else: %{}
    issuer = if is_binary(evidence["issuer"]), do: evidence["issuer"], else: nil
    parent_ref = body["parent"]

    if parent_ref == nil do
      cond do
        issuer != nil and body["subject"] == issuer ->
          {:failed, "not_covered", nil}

        kind != @endorsement or issuer == nil ->
          {:failed, "no_standing", issuer}

        world.suite.enforce_r1_quorum? ->
          act = %{
            ref: ref,
            signers: Map.get(record, :signers, [issuer]),
            signed?: record.signed?,
            at: at(evidence)
          }

          {status, about} = evaluate_root_act_revisions(act, world)
          map_root_act_finding(status, about, issuer)

        Map.get(world.tenures, issuer, []) == [] ->
          {:failed, "no_standing", issuer}

        true ->
          case evaluate_root_act(issuer, ref, at(evidence), world) do
            {:ok, _} -> {:ok, "ok", issuer}
            {:ended, end_ref} -> {:failed, "ended", end_ref}
            {:clock_only, end_ref} -> {:incomplete, "time_rests_on_the_signer", end_ref}
            {:before_tenure, _} -> {:failed, "not_covered", nil}
            {:no_tenure, _} -> {:failed, "no_standing", issuer}
          end
      end
    else
      outcome_child_grant(record, parent_ref, world)
    end
  end

  defp outcome(_kind, %{count_differs?: true}, _world), do: {:failed, "not_covered", nil}

  defp outcome(_kind, %{evidence: evidence} = record, world) do
    signers = Map.get(record, :signers, List.wrap(evidence["issuer"]))
    t_rec = at(evidence)
    each = Enum.map(signers, &evaluate_ordinary_signer(record, &1, t_rec, world))

    cond do
      failed = Enum.find(each, &match?({:failed, _, _}, &1)) -> failed
      incomplete = Enum.find(each, &match?({:incomplete, _, _}, &1)) -> incomplete
      each != [] -> hd(each)
      true -> {:failed, "not_covered", nil}
    end
  end

  defp outcome_child_grant(%{ref: ref, evidence: evidence} = record, parent_ref, world) do
    if not is_binary(parent_ref) or not link_shape_ok?(record) do
      {:failed, "not_covered", nil}
    else
      child_link = link(record)
      final_step = %{ref: ref, issuer: evidence["issuer"], at: at(evidence)}

      case Map.fetch(world.links, parent_ref) do
        :error ->
          if parent_ref != ref and might_yet_be_valid_grant?(parent_ref, world) do
            {row_num, _} = evaluate_steps_endings([], final_step, world)

            if row_num != 4,
              do: {:incomplete, "chain_not_carried", parent_ref},
              else: {:failed, "not_covered", nil}
          else
            {:failed, "not_covered", nil}
          end

        {:ok, p_link} ->
          if step_ok?(p_link, child_link, world) do
            case ancestry(p_link, world, ref) do
              {:complete, full_chain} ->
                case evaluate_steps_endings(full_chain, final_step, world) do
                  {1, _} -> {:ok, "ok", parent_ref}
                  {2, end_ref} -> {:incomplete, "time_rests_on_the_signer", end_ref}
                  {4, end_ref} -> {:failed, "ended", end_ref}
                end

              {:missing, missing_ref, part_links} ->
                {row_num, _} = evaluate_steps_endings(part_links, final_step, world)

                if row_num != 4,
                  do: {:incomplete, "chain_not_carried", missing_ref},
                  else: {:failed, "not_covered", nil}

              :invalid ->
                {:failed, "not_covered", nil}
            end
          else
            {:failed, "not_covered", nil}
          end
      end
    end
  end

  defp evaluate_ordinary_signer(%{ref: ref, evidence: evidence}, signer, t_rec, world) do
    final_step = %{ref: ref, issuer: signer, at: t_rec}

    {r1, r2, r3, r4} =
      evidence
      |> links_for_ordinary(signer, t_rec, world)
      |> Enum.reduce({[], [], [], []}, fn bottom_link, {r1, r2, r3, r4} ->
        case ancestry(bottom_link, world, nil) do
          {:complete, full_chain} ->
            if Enum.all?(full_chain, &covers?(&1, evidence)) do
              case evaluate_steps_endings(full_chain, final_step, world) do
                {1, _} -> {[bottom_link.ref | r1], r2, r3, r4}
                {2, end_ref} when end_ref != nil -> {r1, [end_ref | r2], r3, r4}
                {4, end_ref} when end_ref != nil -> {r1, r2, r3, [end_ref | r4]}
                _ -> {r1, r2, r3, r4}
              end
            else
              {r1, r2, r3, r4}
            end

          {:missing, missing_ref, part_links} ->
            if Enum.all?(part_links, &covers?(&1, evidence)) do
              {row_num, _} = evaluate_steps_endings(part_links, final_step, world)
              if row_num != 4, do: {r1, r2, [missing_ref | r3], r4}, else: {r1, r2, r3, r4}
            else
              {r1, r2, r3, r4}
            end

          :invalid ->
            {r1, r2, r3, r4}
        end
      end)

    cond do
      r1 != [] -> {:ok, "ok", Enum.min(r1)}
      r2 != [] -> {:incomplete, "time_rests_on_the_signer", Enum.min(r2)}
      r3 != [] -> {:incomplete, "chain_not_carried", Enum.min(r3)}
      r4 != [] -> {:failed, "ended", Enum.min(r4)}
      not has_any_standing?(signer, t_rec, ref, world) -> {:failed, "no_standing", signer}
      true -> {:failed, "not_covered", nil}
    end
  end

  defp has_any_standing?(signer, t_act, ref, world) when is_binary(signer) do
    root_standing? =
      if world.suite.enforce_r1_quorum? do
        MapSet.member?(world.all_revision_roots, signer) and
          (t_act == nil or
             Enum.any?(world.revisions, fn rev ->
               MapSet.member?(rev.roots, signer) and
                 (rev.admitted_at == nil or t_act >= rev.admitted_at) and
                 (rev.superseded_by == nil or t_act < rev.superseded_by.at or
                    Enum.any?(Map.get(world.seal_times, ref, []), &(&1 < rev.superseded_by.at)))
             end))
      else
        if t_act == nil do
          Map.get(world.tenures, signer, []) != []
        else
          Map.get(world.tenures, signer, []) != [] and
            elem(evaluate_root_act(signer, ref, t_act, world), 0) in [:ok, :clock_only]
        end
      end

    root_standing? or
      Enum.any?(Map.values(world.links), fn lk ->
        lk.subject == signer or
          (t_act != nil and not lk.badge? and acts_as?(signer, lk.subject, t_act, world))
      end)
  end

  defp has_any_standing?(_signer, _t_act, _ref, _world), do: false
end
