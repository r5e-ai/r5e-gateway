defmodule Recurse.Gateway.Evidence.ApiHandler do
  @moduledoc """
  Provenance v2 evidence over HTTP.

    * `GET  /v1/evidence/records/:ref` — one signed record by its
      `evidence:sha256:…` reference.
    * `GET  /v1/evidence/records` — records newest first, a page at a
      time. Query: `kind` (a kind's full path), `session`, `actor`,
      `since` and `until` (RFC 3339; `since` is included, `until` is
      not), `limit` (1 to 200, 50 when absent) and `cursor`. Answers
      `{"records": […], "cursor": "…" | null}`; pass the cursor back to
      read on. A parameter this route does not know is refused, so that
      a filter that was not applied is never mistaken for one that
      matched nothing.
    * `GET  /v1/evidence/tail` — records as they arrive, over a
      WebSocket (`Recurse.Gateway.Evidence.TailSocket`). Query: `kind`,
      `session` and `actor`, as on the list. 426 for a request that is
      not a WebSocket handshake, 503 when this node is not capturing.
    * `GET  /v1/evidence/records/:ref/content/:bytes_ref` — one piece
      of content a record names, as a download. 404 when the record does
      not name it or it is not held, 410 when the record's content was
      disposed of, 503 when the key service did not answer.
    * `GET  /v1/evidence/sessions/:session_id` — a session's records in
      stream order. `:session_id` is the session's recorded name, or
      the part after the tenant, or the client's id alone; an id that
      different people used answers 409 with the names to choose from.
    * `POST /v1/evidence/export` — a session as an offline bundle.
      Body: `{"session": "<id>", "content": true | false}`. Content is
      withheld unless asked for.
    * `POST /v1/evidence/verify` — check a submitted bundle and return
      the report. Body: `{"bundle": {…}, "trustedProfiles": ["bytes:…"],
      "trustedPublishers": ["key:…"], "trustedRoots": ["key:…"]}`.
      With `trustedRoots`, authority is established by following
      endorsements and badges from those keys; without it, from the
      trusted profiles.

    * `POST /v1/authority/badges/prepare` and `…/finalize` — give a
      workload a badge, in two steps
      (`Recurse.Gateway.Provenance.Enrolment`). `prepare` takes
      `{"subjectKey": {"algorithm", "bytes"}, "holder", "workload",
      "requestedKinds", "requestedActorPrefixes", "requestedTtlSeconds"}`
      and returns `{"payloadType", "payload", "ticket"}`. `finalize`
      takes `{"payload", "ticket", "subjectSignature": {"keyid", "sig"}}`
      and returns the badge with the chain, keys and profile the
      workload needs to produce evidence that verifies offline.

    * `GET  /v1/evidence/retention` — the holds and disposals recorded.
    * `POST /v1/evidence/retention/holds` — place a hold. Body:
      `{"reason", "scope" | "targets", "until"?}`.
    * `POST /v1/evidence/retention/holds/release/prepare` and
      `…/finalize` — release a hold, in two steps, because the person
      releasing signs the record too. `prepare` takes `{"hold",
      "reason", "releasedBy": {"algorithm", "bytes"}}` and returns
      `{"payloadType", "payload", "ticket"}`. `finalize` takes
      `{"payload", "ticket", "signature": {"keyid", "sig"},
      "releasedBy", "authority"?}`.
    * `POST /v1/evidence/retention/disposals` — dispose of a scope's
      content. Body: `{"scope", "reason", "action"?}`. 409 when the
      scope has no content key left to destroy.
      (`Recurse.Gateway.Provenance.Retention`.)

    * `POST /v1/evidence/sessions` — open a session for the caller and
      return its recorded name. Body: `{}` for a new id the gateway
      makes, or `{"clientSessionId": "<id>"}` for the id the caller's
      own client uses on its model calls, which answers with the same
      session whether or not it was already open.
    * `POST /v1/evidence/records` — hand over records a workload signed
      itself, with its badge (`Recurse.Gateway.Provenance.Admission`).
    * `POST /v1/authority/badges/revoke` — take back a badge this
      gateway issued. Body: `{"badge", "reason"}`.

  The read routes read the index and the content store directly, so they answer
  whether or not this node is capturing.

  ## Who may call

  Cookie or bearer, then the policy bundle: `ReadReceipts` to read
  records and to verify, `ExportEvidence` to export, `ReadPayload`
  as well when an export asks for content or content is read directly, `EnrolWorkload` to be
  given a badge, and `ManageRetention` to place or release a hold or to
  dispose of content. `SubmitEvidence` to open a session or hand over
  a workload's records. A badge is taken back by the person it acts for
  (`EnrolWorkload`) or by an operator (`RevokeBadge`).

  A deployment records for one tenant, and a record does not carry a
  tenant of its own. So a caller is served only when their tenant is the
  deployment's; anyone else gets 404, the same answer as for a record
  that does not exist. A session is looked up under the caller's own
  tenant, so a session id from another tenant can never match.

  ## What is not here

  Reading and exporting are not yet recorded as evidence themselves, and
  a session's records are returned whole, without paging. A listing
  cannot be narrowed by anything inside a record's body, such as a
  policy outcome or a tool's name.
  """

  alias Recurse.Gateway.AuditPlane.Authz
  alias Recurse.Gateway.Evidence.{ReleaseGate, TailSocket}
  alias Recurse.Gateway.Provenance.{Admission, Carried, Disclosing, Enrolment, Retention, Runtime}
  alias Recurse.Gateway.Provenance.SessionName
  alias Recurse.Gateway.ProviderRegistry
  alias Recurse.Provenance.{Evidence, Export, Exporter, Key, Pipeline, Ref}
  alias Recurse.Shared.IdentityContext

  @read ~s(Recurse::Action::"ReadReceipts")
  @read_own ~s(Recurse::Action::"ReadOwnEvidence")
  @read_own_payload ~s(Recurse::Action::"ReadOwnPayload")
  @export ~s(Recurse::Action::"ExportEvidence")
  @payload ~s(Recurse::Action::"ReadPayload")
  @enrol ~s(Recurse::Action::"EnrolWorkload")
  @retention ~s(Recurse::Action::"ManageRetention")
  @disclose ~s(Recurse::Action::"DiscloseEvidence")
  @submit ~s(Recurse::Action::"SubmitEvidence")
  @revoke_badge ~s(Recurse::Action::"RevokeBadge")
  @payload_type "application/vnd.r5e.provenance-evidence+json;v=2"

  @default_limit 50
  @max_limit 200
  @filter_params ~w(kind session actor since until policyOutcome target reason q)
  @listing_params @filter_params ++ ~w(limit cursor)
  @default_buckets 60
  @max_buckets 240
  @tail_params ~w(kind session actor)

  @doc "`GET /v1/evidence/records`"
  @spec records(Plug.Conn.t()) :: Plug.Conn.t()
  def records(conn) do
    %Plug.Conn{query_params: params} = conn = Plug.Conn.fetch_query_params(conn)

    gated_or_own(conn, @read, "/v1/evidence/records", fn conn, ctx, index, scope ->
      case page(params, ctx, index, scope) do
        {:ok, page} -> json(conn, 200, page)
        :none -> json(conn, 200, %{"records" => [], "cursor" => nil})
        {:many, sessions} -> several(conn, sessions)
        {:bad, message} -> bad_request(conn, message)
        {:error, _} -> json(conn, 503, %{"error" => "ERR_UNAVAILABLE"})
      end
    end)
  end

  defp page(params, ctx, {module, handle} = index, scope) do
    with {:ok, asked} <- listing(params),
         {:ok, asked} <- of_session(asked, params["session"], ctx, index, scope),
         asked = apply_own_scope(asked, scope),
         # One more than asked for says whether there is more to read.
         {:ok, entries} <- module.list(handle, %{asked | limit: asked.limit + 1}) do
      {page, rest} = Enum.split(entries, asked.limit)
      cursor = if rest == [], do: nil, else: cursor(List.last(page))
      {:ok, %{"records" => Enum.map(page, &render/1), "cursor" => cursor}}
    end
  end

  defp apply_own_scope(asked, :all), do: asked

  defp apply_own_scope(asked, {:own, %{principal: principal, session_prefix: prefix}}),
    do: Map.put(asked, :own_principal, {principal, prefix})

  @doc """
  `GET /v1/evidence/facets`

  How many records match the filters, and how they divide by kind, by
  how policy decided and by what was called. Takes the filters the list
  route takes. The counts are of every matching record, so a reader's
  totals do not change as they page through the list.
  """
  @spec facets(Plug.Conn.t()) :: Plug.Conn.t()
  def facets(conn) do
    %Plug.Conn{query_params: params} = conn = Plug.Conn.fetch_query_params(conn)

    gated(conn, @read, "/v1/evidence/records", fn conn, ctx, index ->
      with {:ok, asked} <- filters(params, @filter_params, ctx, index),
           {:ok, found} <- counted(index, :facets, [asked]) do
        json(conn, 200, %{
          "total" => found.total,
          "facets" =>
            Map.new(found.facets, fn {name, values} ->
              {name, for({value, count} <- values, do: %{"value" => value, "count" => count})}
            end)
        })
      else
        other -> unanswered(conn, other, %{"total" => 0, "facets" => %{}})
      end
    end)
  end

  @doc """
  `GET /v1/evidence/histogram`

  Matching records counted over time, between `since` and `until`, in
  `buckets` equal spans (60 unless said, at most 240). Each span has its
  count and how that divides by how policy decided. Takes the filters
  the list route takes.
  """
  @spec histogram(Plug.Conn.t()) :: Plug.Conn.t()
  def histogram(conn) do
    %Plug.Conn{query_params: params} = conn = Plug.Conn.fetch_query_params(conn)

    gated(conn, @read, "/v1/evidence/records", fn conn, ctx, index ->
      with {:ok, buckets} <- buckets(params["buckets"]),
           {:ok, asked} <- filters(Map.delete(params, "buckets"), @filter_params, ctx, index),
           {:ok, %{since: since, until: until}} <- spanned(asked),
           {:ok, found} <- counted(index, :histogram, [asked, buckets]) do
        json(conn, 200, %{
          "since" => DateTime.to_iso8601(since),
          "until" => DateTime.to_iso8601(until),
          "bucketSeconds" => found.bucket_seconds,
          "buckets" =>
            for span <- found.buckets do
              %{
                "start" => DateTime.to_iso8601(span.start),
                "count" => span.count,
                "byOutcome" => span.by_outcome
              }
            end
        })
      else
        other -> unanswered(conn, other, %{"buckets" => []})
      end
    end)
  end

  defp filters(params, allowed, ctx, index) do
    with [] <- Map.keys(params) -- allowed,
         {:ok, asked} <- listing(params) do
      of_session(asked, params["session"], ctx, index)
    else
      [unknown | _] -> {:bad, "unknown parameter #{unknown}"}
      other -> other
    end
  end

  defp buckets(nil), do: {:ok, @default_buckets}

  defp buckets(stated) do
    case Integer.parse(stated) do
      {buckets, ""} when buckets in 1..@max_buckets -> {:ok, buckets}
      _ -> {:bad, "buckets is a whole number from 1 to #{@max_buckets}"}
    end
  end

  defp spanned(%{since: since, until: until} = asked) do
    if DateTime.compare(since, until) == :lt,
      do: {:ok, asked},
      else: {:bad, "since is not before until"}
  end

  defp spanned(_asked), do: {:bad, "since and until are both needed"}

  # A store that keeps no index of labels cannot count by them.
  defp counted({module, handle}, what, args) do
    if function_exported?(module, what, length(args) + 1),
      do: apply(module, what, [handle | args]),
      else: {:error, :not_supported}
  end

  defp unanswered(conn, :none, empty), do: json(conn, 200, empty)
  defp unanswered(conn, {:many, sessions}, _empty), do: several(conn, sessions)
  defp unanswered(conn, {:bad, message}, _empty), do: bad_request(conn, message)
  defp unanswered(conn, _error, _empty), do: json(conn, 503, %{"error" => "ERR_UNAVAILABLE"})

  @doc "`GET /v1/evidence/tail`"
  @spec tail(Plug.Conn.t()) :: Plug.Conn.t()
  def tail(conn) do
    %Plug.Conn{query_params: params} = conn = Plug.Conn.fetch_query_params(conn)

    gated(conn, @read, "/v1/evidence/tail", fn conn, ctx, index ->
      case watching(params, ctx, index) do
        {:ok, opening} -> TailSocket.upgrade(conn, opening)
        :none -> not_found(conn)
        {:many, sessions} -> several(conn, sessions)
        {:bad, message} -> bad_request(conn, message)
        :not_capturing -> json(conn, 503, %{"error" => "ERR_NOT_CAPTURING"})
        {:error, _} -> json(conn, 503, %{"error" => "ERR_UNAVAILABLE"})
      end
    end)
  end

  # What a tail connection is opened with, or why it cannot be.
  defp watching(params, ctx, index) do
    with [] <- Map.keys(params) -- @tail_params,
         true <- Runtime.running?() || :not_capturing,
         {:ok, asked} <- Enum.reduce_while(params, {:ok, %{}}, &asked/2),
         {:ok, filter} <- of_session(asked, params["session"], ctx, index) do
      {:ok,
       %{
         store: index,
         signals: Pipeline.signals(Runtime.pipeline()),
         stream_prefix: "urn:r5e:stream:#{deployment()}:",
         filter: filter
       }}
    else
      [unknown | _] -> {:bad, "unknown parameter #{unknown}"}
      other -> other
    end
  end

  # What the query asks for, or why it cannot be answered as asked.
  defp listing(params) do
    start = %{stream_prefix: "urn:r5e:stream:#{deployment()}:", limit: @default_limit}

    case Map.keys(params) -- @listing_params do
      [] -> Enum.reduce_while(params, {:ok, start}, &asked/2)
      [unknown | _] -> {:bad, "unknown parameter #{unknown}"}
    end
  end

  # One kind, or several separated by commas: a reader's own grouping
  # of kinds, such as "what agents did", is theirs to name.
  defp asked({"kind", kind}, {:ok, acc}) when kind != "" do
    case String.split(kind, ",", trim: true) do
      [one] ->
        {:cont, {:ok, Map.put(acc, :kind_path, one)}}

      [_ | _] = several when length(several) <= 50 ->
        {:cont, {:ok, Map.put(acc, :kind_paths, several)}}

      _ ->
        {:halt, {:bad, "kind is one kind, or up to 50 separated by commas"}}
    end
  end

  defp asked({"reason", reason}, {:ok, acc}) when reason != "",
    do: {:cont, {:ok, Map.put(acc, :reason, reason)}}

  defp asked({"actor", actor}, {:ok, acc}) when actor != "",
    do: {:cont, {:ok, Map.put(acc, :actor, actor)}}

  defp asked({"policyOutcome", outcome}, {:ok, acc}) when outcome != "",
    do: {:cont, {:ok, Map.put(acc, :policy_outcome, outcome)}}

  defp asked({"target", target}, {:ok, acc}) when target != "",
    do: {:cont, {:ok, Map.put(acc, :target, target)}}

  defp asked({"q", text}, {:ok, acc}) when text != "" and byte_size(text) <= 200,
    do: {:cont, {:ok, Map.put(acc, :q, text)}}

  defp asked({"q", text}, _acc) when text != "",
    do: {:halt, {:bad, "q is at most 200 bytes"}}

  # Resolved against the caller's tenant afterwards: see `of_session/4`.
  defp asked({"session", session}, acc) when session != "", do: {:cont, acc}

  defp asked({name, stated}, {:ok, acc}) when name in ["since", "until"] do
    case DateTime.from_iso8601(stated) do
      {:ok, at, _offset} -> {:cont, {:ok, Map.put(acc, String.to_existing_atom(name), at)}}
      _ -> {:halt, {:bad, "#{name} is not an RFC 3339 time"}}
    end
  end

  defp asked({"limit", stated}, {:ok, acc}) do
    case Integer.parse(stated) do
      {limit, ""} when limit in 1..@max_limit -> {:cont, {:ok, %{acc | limit: limit}}}
      _ -> {:halt, {:bad, "limit is a whole number from 1 to #{@max_limit}"}}
    end
  end

  defp asked({"cursor", cursor}, {:ok, acc}) do
    with {:ok, plain} <- Base.url_decode64(cursor, padding: false),
         [stated, ref] <- String.split(plain, " ", parts: 2),
         {:ok, at, 0} <- DateTime.from_iso8601(stated),
         true <- Ref.valid?(ref, :evidence) do
      {:cont, {:ok, Map.put(acc, :before, {at, ref})}}
    else
      _ -> {:halt, {:bad, "cursor is not one this route gave"}}
    end
  end

  defp asked({name, _}, _acc), do: {:halt, {:bad, "#{name} is empty"}}

  # The deployment whose records these are: the one this node captures
  # for, or the configured one when it only reads.
  defp deployment do
    case Runtime.info() do
      %{deployment: deployment} -> deployment
      _ -> Application.get_env(:recurse_gateway, :evidence_deployment, "default")
    end
  end

  # A session is only ever looked for among the caller's tenant's own (and
  # for self-scoped readers, strictly among the caller's own sessions).
  defp of_session(asked, session, ctx, index, scope \\ :all)
  defp of_session(asked, nil, _ctx, _index, _scope), do: {:ok, asked}

  defp of_session(asked, id, ctx, index, scope) do
    case named(ctx, id, index, scope) do
      {:ok, session} -> {:ok, Map.put(asked, :session, session)}
      other -> other
    end
  end

  # Where a listing left off: the last record's place in the order.
  defp cursor(entry),
    do: Base.url_encode64(entry.evidence["capturedAt"] <> " " <> entry.ref, padding: false)

  @doc "`GET /v1/evidence/records/:ref`"
  @spec record(Plug.Conn.t()) :: Plug.Conn.t()
  def record(%Plug.Conn{path_params: %{"ref" => ref}} = conn) do
    gated_or_own(conn, @read, "/v1/evidence/records", fn conn, _ctx, index, scope ->
      with true <- Ref.valid?(ref, :evidence),
           {:ok, entry} <- fetch_record(index, ref, scope) do
        json(conn, 200, render(entry))
      else
        _ -> not_found(conn)
      end
    end)
  end

  @disposition "provenance.r5e.io/v2/PayloadDisposition"

  @doc """
  `GET /v1/evidence/records/:ref/content/:bytes_ref`

  Content is reached through a record that names it, never by its
  reference alone: the record says which session's key opens it, and
  knowing a reference is not a right to the bytes. It is always sent as
  a download of unstated type. What was captured may be anything, and it
  must never be shown as a page on this origin.
  """
  @spec content(Plug.Conn.t()) :: Plug.Conn.t()
  def content(%Plug.Conn{path_params: %{"ref" => ref, "bytes_ref" => bytes_ref}} = conn) do
    endpoint = "/v1/evidence/records/content"

    gated_or_own(conn, @read, endpoint, fn conn, ctx, index, scope ->
      case content_allowed(conn, true, endpoint, scope) do
        :ok -> held(conn, ctx, index, ref, bytes_ref, scope)
        {:forbidden, error} -> Authz.dispatch_gate_error(conn, error)
      end
    end)
  end

  defp held(conn, ctx, index, ref, bytes_ref, scope) do
    release_opts = [
      record_ref: ref,
      caller: caller(ctx).principal,
      caller_subject: caller_subject(ctx),
      purpose: request_purpose(conn)
    ]

    with true <- Ref.valid?(ref, :evidence) and Ref.valid?(bytes_ref, :bytes),
         {:ok, entry} <- fetch_record(index, ref, scope),
         true <- bytes_ref in Exporter.content_refs([entry]),
         content_scope = Evidence.content_scope(entry.evidence),
         :ok <- ReleaseGate.authorize(index, content_scope, scope, release_opts),
         {:ok, bytes} <- readable(index, bytes_ref, content_scope) do
      download(conn, bytes_ref, bytes)
    else
      {:error, :release_grant_required} ->
        json(conn, 403, %{"error" => "release_grant_required"})

      {:error, :store_unavailable} ->
        json(conn, 503, %{"error" => "ERR_UNAVAILABLE"})

      {:error, :key_service_unavailable} ->
        json(conn, 503, %{"error" => "ERR_UNAVAILABLE"})

      {:unreadable, content_scope} ->
        if disposed?(index, content_scope), do: gone(conn), else: not_found(conn)

      _ ->
        not_found(conn)
    end
  end

  defp readable({module, handle}, bytes_ref, scope) do
    case module.get_content(handle, bytes_ref, scope) do
      :error -> {:unreadable, scope}
      other -> other
    end
  end

  defp download(conn, bytes_ref, bytes) do
    conn
    |> Plug.Conn.put_resp_content_type("application/octet-stream", nil)
    |> Plug.Conn.put_resp_header("content-disposition", "attachment")
    |> Plug.Conn.put_resp_header("x-content-type-options", "nosniff")
    |> Plug.Conn.put_resp_header("cache-control", "no-store, private")
    |> Plug.Conn.put_resp_header("x-r5e-content-ref", bytes_ref)
    |> Plug.Conn.send_resp(200, bytes)
  end

  # Whether a disposal of this scope's content is on record. Asked only
  # once the content has turned out not to be readable.
  defp disposed?(_index, nil), do: false

  defp disposed?({module, handle}, scope) do
    case module.by_kind(handle, @disposition, "urn:r5e:stream:#{deployment()}:") do
      {:ok, entries} -> Enum.any?(entries, &(&1.evidence["body"]["scope"] == scope))
      _ -> false
    end
  end

  defp gone(conn), do: json(conn, 410, %{"error" => "ERR_CONTENT_DISPOSED"})

  @doc "`GET /v1/evidence/sessions/:session_id`"
  @spec session(Plug.Conn.t()) :: Plug.Conn.t()
  def session(%Plug.Conn{path_params: %{"session_id" => id}} = conn) do
    gated_or_own(conn, @read, "/v1/evidence/sessions", fn conn, ctx, index, scope ->
      with {:ok, session} <- named(ctx, id, index, scope),
           {:ok, [_ | _] = entries} <- fetch_session(index, session, scope) do
        json(conn, 200, %{"session" => session, "records" => Enum.map(entries, &render/1)})
      else
        {:many, sessions} -> several(conn, sessions)
        _ -> not_found(conn)
      end
    end)
  end

  @doc "`POST /v1/evidence/export`"
  @spec export(Plug.Conn.t()) :: Plug.Conn.t()
  def export(%Plug.Conn{body_params: %{"session" => id} = body} = conn) when is_binary(id) do
    content? = body["content"] == true

    gated_or_own(conn, @export, "/v1/evidence/export", fn conn, ctx, index, scope ->
      with :ok <- content_allowed(conn, content?, "/v1/evidence/export", scope),
           {:ok, session} <- named(ctx, id, index, scope),
           :ok <- session_exportable?(index, session, scope),
           :ok <- export_release_allowed(conn, ctx, index, session, content?, scope, body),
           {:ok, %{"records" => [_ | _]} = bundle} <-
             Exporter.session(index, session, content: content?) do
        json(conn, 200, carry_for_scope(bundle, scope))
      else
        {:error, :release_grant_required} ->
          json(conn, 403, %{"error" => "release_grant_required"})

        {:error, :store_unavailable} ->
          json(conn, 503, %{"error" => "ERR_UNAVAILABLE"})

        {:forbidden, error} ->
          Authz.dispatch_gate_error(conn, error)

        {:many, sessions} ->
          several(conn, sessions)

        _ ->
          not_found(conn)
      end
    end)
  end

  def export(conn), do: bad_request(conn, ~s(expected {"session": "<id>"}))

  @doc "`POST /v1/evidence/verify`"
  @spec verify(Plug.Conn.t()) :: Plug.Conn.t()
  def verify(%Plug.Conn{body_params: %{"bundle" => bundle} = body} = conn) when is_map(bundle) do
    trusted = body["trustedProfiles"] || []
    publishers = body["trustedPublishers"] || []
    endorsers = body["r5eEndorsers"] || []
    roots = body["trustedRoots"]
    chain = body["trustedChain"]
    minimum = body["minStartSeq"]
    profile = body["profile"]

    suite =
      case profile do
        "r5e-api" -> Recurse.Provenance.Suite.legacy_v2_sha256()
        nil -> Recurse.Provenance.Suite.cnsa2_v1()
        _ -> :invalid
      end

    key_ids? = fn list ->
      is_list(list) and Enum.all?(list, &match?({:ok, _}, Key.algorithm_of(&1, suite)))
    end

    # A publisher is a key id, or a key id believed about named domains
    # only: `key:…=r5e.io,acme.example`.
    publishers? = fn list ->
      is_list(list) and
        Enum.all?(list, fn
          entry when is_binary(entry) ->
            case String.split(entry, "=", parts: 2) do
              [key] ->
                match?({:ok, _}, Key.algorithm_of(key, suite))

              [key, domains] ->
                match?({:ok, _}, Key.algorithm_of(key, suite)) and
                  Regex.match?(
                    ~r/\A[a-z0-9-]+(\.[a-z0-9-]+)*(,[a-z0-9-]+(\.[a-z0-9-]+)*)*\z/,
                    domains
                  )
            end

          _ ->
            false
        end)
    end

    roots_ok? =
      case {profile, roots, chain} do
        {nil, nil, _} -> true
        {nil, [_ | _], c} when is_binary(c) -> key_ids?.(roots)
        {nil, _, _} -> false
        {"r5e-api", nil, _} -> true
        {"r5e-api", r, nil} -> key_ids?.(r)
        {"r5e-api", _, _} -> false
        _ -> false
      end

    if suite != :invalid and
         is_list(trusted) and Enum.all?(trusted, &Ref.valid?(&1, :bytes, suite)) and
         publishers?.(publishers) and key_ids?.(endorsers) and roots_ok? and
         (is_nil(chain) or Ref.valid?(chain, :evidence, suite)) and
         (is_nil(minimum) or (is_integer(minimum) and minimum >= 2)) do
      # Verification reads nothing of this deployment's, so the tenant
      # rule does not apply; the caller only has to be allowed to read.
      case Authz.gate(conn, @read, resource("/v1/evidence/verify")) do
        {:ok, conn, _ctx, _bundle_ref} ->
          json(
            conn,
            200,
            Export.report(
              Export.verify(bundle,
                trusted_profiles: trusted,
                trusted_publishers: publishers,
                r5e_endorsers: endorsers,
                trusted_roots: roots,
                trusted_chain: chain,
                min_start_seq: minimum,
                profile: profile
              )
            )
          )

        error ->
          Authz.dispatch_gate_error(conn, error)
      end
    else
      bad_request(
        conn,
        "trustedProfiles must be bytes: references; trustedPublishers, r5eEndorsers and trustedRoots key ids; " <>
          "trustedChain an evidence: reference (required whenever trustedRoots is given under cnsa2-v1); " <>
          "minStartSeq 2 or more; profile omitted or \"r5e-api\""
      )
    end
  end

  def verify(conn), do: bad_request(conn, ~s(expected {"bundle": {…}}))

  @doc "`POST /v1/authority/badges/prepare`"
  @spec badge_prepare(Plug.Conn.t()) :: Plug.Conn.t()
  def badge_prepare(%Plug.Conn{body_params: %{"subjectKey" => _} = request} = conn) do
    gated(conn, @enrol, "/v1/authority/badges", fn conn, ctx, _index ->
      case Enrolment.prepare(request, acts_for(ctx)) do
        {:ok, %{payload: payload, ticket: ticket}} ->
          json(conn, 200, %{
            "payloadType" => @payload_type,
            "payload" => Base.encode64(payload),
            "ticket" => ticket
          })

        {:error, reason} ->
          enrolment_error(conn, reason)
      end
    end)
  end

  def badge_prepare(conn), do: bad_request(conn, ~s(expected {"subjectKey": {…}, …}))

  @doc "`POST /v1/authority/badges/finalize`"
  @spec badge_finalize(Plug.Conn.t()) :: Plug.Conn.t()
  def badge_finalize(%Plug.Conn{body_params: request} = conn) do
    gated(conn, @enrol, "/v1/authority/badges", fn conn, ctx, _index ->
      case Enrolment.finalize(request, acts_for(ctx)) do
        {:ok, body} -> json(conn, 201, body)
        {:error, reason} -> enrolment_error(conn, reason)
      end
    end)
  end

  @doc "`POST /v1/evidence/sessions`"
  @spec open_session(Plug.Conn.t()) :: Plug.Conn.t()
  def open_session(%Plug.Conn{body_params: request} = conn) do
    serving(conn, @submit, "/v1/evidence/sessions", fn conn, ctx ->
      case Admission.open_session(request, caller(ctx)) do
        {:ok, :opened, body} -> json(conn, 201, body)
        {:ok, :already, body} -> json(conn, 200, body)
        {:error, reason} -> json(conn, 422, %{"error" => Atom.to_string(reason)})
      end
    end)
  end

  @doc "`POST /v1/evidence/records`"
  @spec submit(Plug.Conn.t()) :: Plug.Conn.t()
  def submit(%Plug.Conn{body_params: request} = conn) do
    serving(conn, @submit, "/v1/evidence/records", fn conn, ctx ->
      submit_answer(conn, Admission.submit(request, caller(ctx)))
    end)
  end

  defp submit_answer(conn, {:ok, admitted}) do
    status = if Enum.all?(admitted, &(&1["status"] == "already_admitted")), do: 200, else: 201
    json(conn, status, %{"admitted" => admitted})
  end

  defp submit_answer(conn, {:error, :malformed_request}),
    do: bad_request(conn, ~s(expected {"records": [{"envelope": {…}}], …}, 1 to 64 records))

  defp submit_answer(conn, {:error, {:safeguarding_hold_failed, admitted_refs}}) do
    json(conn, 503, %{
      "error" => "safeguarding_hold_failed",
      "admitted" => admitted_refs,
      "hold" => "pending"
    })
  end

  defp submit_answer(conn, {:error, {reason, about}}) when is_atom(reason) and is_map(about),
    do: json(conn, 409, Map.put(about, "error", Atom.to_string(reason)))

  defp submit_answer(conn, {:error, reason})
       when reason in [
              :not_next_in_stream,
              :stream_fork_refused,
              :gateway_has_no_endorsement,
              :co_sign_required
            ],
       do: json(conn, 409, %{"error" => Atom.to_string(reason)})

  defp submit_answer(conn, {:error, reason}) when is_atom(reason),
    do: json(conn, 422, %{"error" => Atom.to_string(reason)})

  defp submit_answer(conn, {:error, _other}),
    do: json(conn, 422, %{"error" => "not_recorded"})

  @doc "`POST /v1/authority/badges/revoke`"
  @spec badge_revoke(Plug.Conn.t()) :: Plug.Conn.t()
  def badge_revoke(%Plug.Conn{body_params: %{"badge" => ref, "reason" => reason}} = conn) do
    serving(conn, @enrol, "/v1/authority/badges", fn conn, ctx ->
      with {:ok, body} <- Admission.badge(ref),
           :ok <- may_revoke(conn, ctx, body),
           {:ok, done} <- Admission.revoke_badge(ref, reason) do
        json(conn, 201, done)
      else
        :error -> not_found(conn)
        {:forbidden, error} -> Authz.dispatch_gate_error(conn, error)
        {:error, reason} -> json(conn, 422, %{"error" => Atom.to_string(reason)})
      end
    end)
  end

  def badge_revoke(conn), do: bad_request(conn, ~s(expected {"badge": "evidence:…", "reason"}))

  # One's own badge, or any badge for an operator.
  defp may_revoke(conn, ctx, %{"actsFor" => acts_for}) do
    if is_binary(acts_for) and acts_for == acts_for(ctx) do
      :ok
    else
      case Authz.gate(conn, @revoke_badge, resource("/v1/authority/badges")) do
        {:ok, _conn, _ctx, _bundle_ref} -> :ok
        error -> {:forbidden, error}
      end
    end
  end

  defp may_revoke(conn, ctx, body), do: may_revoke(conn, ctx, Map.put(body, "actsFor", nil))

  # These routes write, so they answer only on a node that is capturing,
  # and, where a deployment begins its own chain, only once it is claimed.
  defp serving(conn, action, endpoint, fun) do
    gated(conn, action, endpoint, fn conn, ctx, _index ->
      cond do
        not Runtime.running?() -> not_found(conn)
        not Runtime.serving?() -> json(conn, 503, %{"error" => "deployment_not_claimed"})
        true -> fun.(conn, ctx)
      end
    end)
  end

  # Who is calling, named the way the gateway names the same caller on a
  # proxied call. Never taken from the request.
  defp caller(%IdentityContext{tenant_id: tenant, principal: principal} = ctx) do
    encoded = URI.encode(to_string(tenant), &URI.char_unreserved?/1)

    named =
      case acts_for(ctx) do
        nil ->
          id =
            Map.get(principal, :spiffe_id) || Map.get(principal, :subject) ||
              Map.get(principal, :account_id) || "unknown"

          if String.starts_with?(to_string(id), "spiffe://"),
            do: id,
            else:
              "urn:r5e:principal:#{encoded}:" <>
                URI.encode(to_string(id), &URI.char_unreserved?/1)

        person ->
          person
      end

    %{tenant: encoded, principal: named}
  end

  @doc "`GET /v1/evidence/retention`"
  @spec retention(Plug.Conn.t()) :: Plug.Conn.t()
  def retention(conn) do
    capturing(conn, @read, fn conn, _ctx -> json(conn, 200, Retention.list()) end)
  end

  @doc "`POST /v1/evidence/retention/holds`"
  @spec hold(Plug.Conn.t()) :: Plug.Conn.t()
  def hold(%Plug.Conn{body_params: request} = conn) do
    capturing(conn, @retention, fn conn, ctx ->
      retention_answer(conn, 201, Retention.hold(request, acts_for(ctx)))
    end)
  end

  @doc """
  `POST /v1/evidence/disclosures`: provide named records to someone
  outside the deployment. Who may is policy: the caller needs
  `DiscloseEvidence`, and `ReadPayload` as well, since what is provided
  is content. Neither is limited to the caller's own records; a
  deployment that lets people publish needs to decide whose.
  """
  @spec disclose(Plug.Conn.t()) :: Plug.Conn.t()
  def disclose(%Plug.Conn{body_params: request} = conn) do
    gated(conn, @disclose, "/v1/evidence/disclosures", fn conn, ctx, index ->
      with true <- Runtime.running?() || :not_running,
           :ok <- content_allowed(conn, true, "/v1/evidence/export"),
           :ok <- disclosure_release_allowed(conn, ctx, index, request) do
        # Whoever asked is on the record, person or service.
        send_disclose_result(conn, Disclosing.disclose(request, caller(ctx).principal))
      else
        :not_running ->
          not_found(conn)

        {:error, :release_grant_required} ->
          json(conn, 403, %{"error" => "release_grant_required"})

        {:error, :store_unavailable} ->
          json(conn, 503, %{"error" => "ERR_UNAVAILABLE"})

        {:forbidden, error} ->
          Authz.dispatch_gate_error(conn, error)
      end
    end)
  end

  defp send_disclose_result(conn, {:ok, body}), do: json(conn, 201, body)

  defp send_disclose_result(conn, {:error, reason})
       when reason in [:stream_fork_refused, :gateway_may_not_record_this],
       do: json(conn, 409, %{"error" => Atom.to_string(reason)})

  # Nothing was recorded; the same request can be sent again.
  defp send_disclose_result(conn, {:error, :key_service_unavailable}),
    do: json(conn, 503, %{"error" => "key_service_unavailable"})

  defp send_disclose_result(conn, {:error, reason}),
    do: json(conn, 422, %{"error" => Atom.to_string(reason)})

  @doc """
  `GET /v1/public/chain`: bounded export bundle of the deployment's chain,
  with no login, when both `R5E_EVIDENCE_PUBLIC_READ` and
  `R5E_EVIDENCE_PUBLIC_CHAIN` are enabled. Answers `404 {"error": "not_found"}`
  otherwise so private deployments never expose chain data.
  """
  @spec public_chain(Plug.Conn.t()) :: Plug.Conn.t()
  def public_chain(conn) do
    if Disclosing.public_chain?() do
      serve_public_chain(Plug.Conn.fetch_query_params(conn))
    else
      json(conn, 404, %{"error" => "not_found"})
    end
  end

  defp serve_public_chain(conn) do
    with {:ok, limit} <- parse_public_chain_limit(conn.query_params["limit"]),
         {:ok, text} <- Disclosing.public_chain_bundle(limit) do
      conn
      |> Plug.Conn.put_resp_content_type("application/json")
      |> Plug.Conn.put_resp_header("cache-control", "public, max-age=5")
      |> Plug.Conn.send_resp(200, text)
    else
      {:error, :invalid_limit} ->
        bad_request(conn, "limit must be a positive integer (max 500)")

      {:error, :payload_too_large} ->
        json(conn, 413, %{
          "error" => "chain_export_too_large",
          "maxBytes" => Disclosing.public_chain_max_bytes()
        })

      {:error, :public_chain_conflict} ->
        json(conn, 403, %{"error" => "public_chain_content_conflict"})

      {:error, :busy} ->
        conn
        |> Plug.Conn.put_resp_header("retry-after", "2")
        |> json(503, %{"error" => "busy"})

      {:error, :not_public} ->
        json(conn, 404, %{"error" => "not_found"})
    end
  end

  defp parse_public_chain_limit(nil), do: {:ok, 250}
  defp parse_public_chain_limit(""), do: {:ok, 250}

  defp parse_public_chain_limit(raw) when is_binary(raw) do
    case Integer.parse(raw) do
      {n, ""} when n >= 1 -> {:ok, min(n, 500)}
      _ -> {:error, :invalid_limit}
    end
  end

  @doc """
  `GET /v1/public/evidence/:ref`: a record that was provided to the
  public, with no login. Answers 404 for anything else, and for
  everything when the deployment has not switched public reading on, so
  the route never says whether a record exists. 503 when too many are
  being put together at once.
  """
  @spec public(Plug.Conn.t()) :: Plug.Conn.t()
  def public(%Plug.Conn{path_params: %{"ref" => ref}} = conn) do
    case Disclosing.public_bundle(ref) do
      {:ok, text} ->
        conn
        |> Plug.Conn.put_resp_content_type("application/json")
        |> Plug.Conn.put_resp_header("cache-control", "public, max-age=300")
        |> Plug.Conn.send_resp(200, text)

      {:error, :public_chain_conflict} ->
        json(conn, 403, %{"error" => "public_chain_content_conflict"})

      {:error, :busy} ->
        conn
        |> Plug.Conn.put_resp_header("retry-after", "2")
        |> json(503, %{"error" => "busy"})

      {:error, :not_public} ->
        json(conn, 404, %{"error" => "not_found"})
    end
  end

  @doc "`POST /v1/evidence/retention/holds/release/prepare`"
  @spec release_prepare(Plug.Conn.t()) :: Plug.Conn.t()
  def release_prepare(%Plug.Conn{body_params: request} = conn) do
    capturing(conn, @retention, fn conn, ctx ->
      case Retention.release_prepare(request, acts_for(ctx)) do
        {:ok, %{payload: payload, ticket: ticket}} ->
          json(conn, 200, %{
            "payloadType" => @payload_type,
            "payload" => Base.encode64(payload),
            "ticket" => ticket
          })

        error ->
          retention_answer(conn, 200, error)
      end
    end)
  end

  @doc "`POST /v1/evidence/retention/holds/release/finalize`"
  @spec release_finalize(Plug.Conn.t()) :: Plug.Conn.t()
  def release_finalize(%Plug.Conn{body_params: request} = conn) do
    capturing(conn, @retention, fn conn, _ctx ->
      retention_answer(conn, 201, Retention.release_finalize(request))
    end)
  end

  @doc """
  `POST /v1/evidence/retention/disposals`

  With `scope`, one session or stream. With `owner`, every session of
  that person in the caller's tenant, each disposed of by a record of
  its own; the answer lists them and any that were refused.
  """
  @spec dispose(Plug.Conn.t()) :: Plug.Conn.t()
  def dispose(%Plug.Conn{body_params: %{"owner" => _} = request} = conn) do
    capturing(conn, @retention, fn conn, %IdentityContext{tenant_id: tenant} = ctx ->
      retention_answer(conn, 201, Retention.dispose_owner(request, tenant, acts_for(ctx)))
    end)
  end

  def dispose(%Plug.Conn{body_params: request} = conn) do
    capturing(conn, @retention, fn conn, ctx ->
      retention_answer(conn, 201, Retention.dispose(request, acts_for(ctx)))
    end)
  end

  # Retention records are written by the capturing gateway, so these
  # routes answer only on a node that is capturing.
  defp capturing(conn, action, fun) do
    gated(conn, action, "/v1/evidence/retention", fn conn, ctx, _index ->
      if Runtime.running?(), do: fun.(conn, ctx), else: not_found(conn)
    end)
  end

  defp retention_answer(conn, status, {:ok, body}), do: json(conn, status, body)

  defp retention_answer(conn, _status, {:error, :malformed_request}),
    do: bad_request(conn, "the request does not describe a hold, a release or a disposal")

  defp retention_answer(conn, _status, {:error, :nothing_to_dispose}),
    do:
      json(conn, 409, %{
        "error" => "ERR_NOTHING_TO_DISPOSE",
        "message" =>
          "No content key is held for this scope, so nothing would be made unreadable: " <>
            "its content was never encrypted, or was disposed of before. Nothing was recorded."
      })

  # Another request took the next position on the stream; ask again.
  defp retention_answer(conn, _status, {:error, :store_unavailable}),
    do: json(conn, 503, %{"error" => "ERR_UNAVAILABLE"})

  defp retention_answer(conn, _status, {:error, reason})
       when reason in [:stream_fork_refused, :not_next_in_stream],
       do: json(conn, 409, %{"error" => "retention_stream_moved"})

  # On the record, and its locks not yet added because the key service
  # could not be reached.
  defp retention_answer(conn, _status, {:error, {:hold_recorded_not_applied, ref}}),
    do:
      json(conn, 503, %{
        "error" => "hold_recorded_not_applied",
        "hold" => ref,
        "message" =>
          "The hold is recorded and no disposal will be made over it. The key service " <>
            "could not be reached, so its locks on the content are added when the gateway next starts."
      })

  defp retention_answer(conn, _status, {:error, {reason, ref}}) when is_atom(reason),
    do: json(conn, 409, %{"error" => Atom.to_string(reason), "about" => ref})

  defp retention_answer(conn, _status, {:error, reason}) when is_atom(reason),
    do: json(conn, 422, %{"error" => Atom.to_string(reason)})

  defp retention_answer(conn, _status, {:error, _other}),
    do: json(conn, 422, %{"error" => "not_recorded"})

  # A person's badge acts for that person; a service's acts for nobody
  # but itself. Never taken from the request.
  defp acts_for(%IdentityContext{
         tenant_id: tenant,
         principal: %{kind: :obo_human, subject: subject}
       })
       when is_binary(subject),
       do: "urn:r5e:principal:#{SessionName.encode(tenant)}:" <> SessionName.encode(subject)

  defp acts_for(_ctx), do: nil

  defp enrolment_error(conn, :gateway_has_no_endorsement),
    do: json(conn, 409, %{"error" => "gateway_has_no_endorsement"})

  defp enrolment_error(conn, reason), do: json(conn, 422, %{"error" => Atom.to_string(reason)})

  # -- shared ------------------------------------------------------------

  defp gated(conn, action, endpoint, fun) do
    case Authz.gate(conn, action, resource(endpoint)) do
      {:ok, conn, %IdentityContext{} = ctx, _bundle_ref} ->
        case index_for(ctx) do
          {:ok, index} -> fun.(conn, ctx, index)
          :error -> not_found(conn)
        end

      error ->
        Authz.dispatch_gate_error(conn, error)
    end
  end

  defp gated_or_own(conn, org_action, endpoint, fun) do
    case Authz.gate_any(conn, [org_action, @read_own], resource(endpoint)) do
      {:ok, conn, %IdentityContext{} = ctx, _bundle_ref, ^org_action} ->
        with_index(conn, ctx, :all, fun)

      {:ok, conn, %IdentityContext{} = ctx, _bundle_ref, @read_own} ->
        case own_scope(ctx) do
          {:ok, own} -> with_index(conn, ctx, {:own, own}, fun)
          :error -> Authz.send_forbidden(conn, :missing_subject)
        end

      error ->
        Authz.dispatch_gate_error(conn, error)
    end
  end

  defp with_index(conn, ctx, scope, fun) do
    case index_for(ctx) do
      {:ok, index} -> fun.(conn, ctx, index, scope)
      :error -> not_found(conn)
    end
  end

  defp own_scope(%IdentityContext{tenant_id: tenant, principal: principal} = ctx)
       when is_binary(tenant) and tenant != "" do
    if non_empty_principal_id?(principal) do
      %{principal: named} = caller(ctx)
      {:ok, %{principal: named, session_prefix: SessionName.for(tenant, named, "")}}
    else
      :error
    end
  end

  defp own_scope(_ctx), do: :error

  defp non_empty_principal_id?(%{kind: :obo_human, subject: sub}), do: non_empty_binary?(sub)
  defp non_empty_principal_id?(%{spiffe_id: spiffe}), do: non_empty_binary?(spiffe)
  defp non_empty_principal_id?(%{subject: sub}), do: non_empty_binary?(sub)
  defp non_empty_principal_id?(%{account_id: id}), do: non_empty_binary?(id)
  defp non_empty_principal_id?(_), do: false

  defp non_empty_binary?(value), do: is_binary(value) and value != ""

  defp fetch_record({module, handle}, ref, :all), do: module.fetch(handle, ref)

  defp fetch_record(
         {module, handle},
         ref,
         {:own, %{principal: principal, session_prefix: prefix}}
       ) do
    if function_exported?(module, :fetch_owned, 4) do
      module.fetch_owned(handle, ref, principal, prefix)
    else
      with {:ok, entry} <- module.fetch(handle, ref),
           true <- owned_entry?(entry, principal, prefix) do
        {:ok, entry}
      else
        _ -> :error
      end
    end
  end

  defp fetch_session({module, handle}, session, :all), do: module.by_session(handle, session)

  defp fetch_session(
         {module, handle},
         session,
         {:own, %{principal: principal, session_prefix: prefix}}
       ) do
    if function_exported?(module, :by_session_owned, 4) do
      module.by_session_owned(handle, session, principal, prefix)
    else
      with {:ok, entries} <- module.by_session(handle, session) do
        {:ok, Enum.filter(entries, &owned_entry?(&1, principal, prefix))}
      end
    end
  end

  defp owned_entry?(%{evidence: evidence}, principal, session_prefix) do
    evidence["actor"] == principal or
      (is_binary(evidence["session"]) and String.starts_with?(evidence["session"], session_prefix))
  end

  defp session_exportable?(_index, _session, :all), do: :ok

  defp session_exportable?(index, session, {:own, _} = scope) do
    case fetch_session(index, session, scope) do
      {:ok, [_ | _]} -> :ok
      _ -> :none
    end
  end

  defp carry_for_scope(bundle, :all), do: Carried.carry(bundle)

  defp carry_for_scope(bundle, {:own, _}),
    do: Carried.carry(bundle, retention: false, security: false)

  # Asking for content needs the right to read payloads too: `ReadPayload` on
  # org-wide reads, or `ReadOwnPayload` on self-scoped reads so deployments
  # (such as schools) can disable raw payload downloads independently of
  # self-scoped metadata listing.
  defp content_allowed(conn, want_content?, endpoint, scope \\ :all)
  defp content_allowed(_conn, false, _endpoint, _scope), do: :ok

  defp content_allowed(conn, true, endpoint, {:own, _}) do
    case Authz.gate(conn, @read_own_payload, resource(endpoint)) do
      {:ok, _conn, _ctx, _bundle_ref} -> :ok
      error -> {:forbidden, error}
    end
  end

  defp content_allowed(conn, true, endpoint, :all) do
    case Authz.gate(conn, @payload, resource(endpoint)) do
      {:ok, _conn, _ctx, _bundle_ref} -> :ok
      error -> {:forbidden, error}
    end
  end

  defp export_release_allowed(_conn, _ctx, _index, _session, false, _scope, _body), do: :ok

  defp export_release_allowed(conn, ctx, index, session, true, scope, body) do
    ReleaseGate.authorize(index, session, scope,
      caller: caller(ctx).principal,
      caller_subject: caller_subject(ctx),
      purpose: request_purpose(conn, body)
    )
  end

  defp disclosure_release_allowed(conn, ctx, index, request) do
    if ReleaseGate.enabled?() do
      authorize_disclosure_targets(conn, ctx, index, request)
    else
      :ok
    end
  end

  defp authorize_disclosure_targets(
         conn,
         ctx,
         {module, handle} = index,
         %{"records" => [_ | _] = refs, "recipient" => recipient} = req
       )
       when is_binary(recipient) and recipient != "" do
    base_opts = [
      caller: caller(ctx).principal,
      caller_subject: caller_subject(ctx),
      disclosure_recipient: recipient,
      purpose: request_purpose(conn, req)
    ]

    Enum.reduce_while(refs, :ok, fn ref, :ok ->
      case authorize_disclosure_ref(index, module, handle, ref, base_opts) do
        :ok -> {:cont, :ok}
        err -> {:halt, err}
      end
    end)
  end

  defp authorize_disclosure_targets(_conn, _ctx, _index, _req),
    do: {:error, :release_grant_required}

  defp authorize_disclosure_ref(index, module, handle, ref, base_opts) when is_binary(ref) do
    case module.fetch(handle, ref) do
      {:ok, entry} ->
        content_scope = Evidence.content_scope(entry.evidence)

        ReleaseGate.authorize(
          index,
          content_scope,
          :all,
          Keyword.put(base_opts, :record_ref, ref)
        )

      :error ->
        {:error, :release_grant_required}

      _ ->
        {:error, :store_unavailable}
    end
  end

  defp authorize_disclosure_ref(_index, _module, _handle, _ref, _base_opts),
    do: {:error, :release_grant_required}

  defp caller_subject(%IdentityContext{principal: principal}) when is_map(principal) do
    Map.get(principal, :subject) || Map.get(principal, :spiffe_id) ||
      Map.get(principal, :account_id)
  end

  defp caller_subject(_), do: nil

  defp request_purpose(conn, body \\ nil) do
    header_purpose(conn) || body_purpose(body) || query_purpose(conn)
  end

  defp header_purpose(conn) do
    case Plug.Conn.get_req_header(conn, "x-r5e-purpose") do
      [value | _] when is_binary(value) and value != "" -> String.trim(value)
      _ -> nil
    end
  end

  defp body_purpose(%{"purpose" => value}) when is_binary(value), do: value
  defp body_purpose(_), do: nil

  defp query_purpose(%Plug.Conn{query_params: %{"purpose" => value}})
       when is_binary(value) and value != "",
       do: value

  defp query_purpose(_), do: nil

  # The deployment's store, when the caller belongs to the deployment's tenant.
  defp index_for(%IdentityContext{tenant_id: tenant}) do
    case ProviderRegistry.fetch() do
      {:ok, %{tenant_id: ^tenant}} when is_binary(tenant) ->
        deployment = Application.get_env(:recurse_gateway, :evidence_deployment, "default")
        {:ok, Runtime.store(deployment)}

      _ ->
        :error
    end
  end

  # The recorded name of the session a reader asked for. A recorded
  # name carries its owner's fingerprint, which a reader looking for
  # "session abc" does not know, so three forms are taken: the whole
  # recorded name, the part after the tenant (`<fingerprint>.<id>`), or
  # the id alone. An id alone is looked up among the caller's tenant's
  # sessions; when different people used the same id the reader is given
  # the names to choose from. Nothing outside the caller's tenant is ever
  # matched. Under self-scoped `ReadOwnEvidence`, resolution is restricted
  # strictly to the caller's own fingerprint prefix so another user's
  # sessions are never matched or disclosed via 409 collisions.
  defp named(
         %IdentityContext{tenant_id: tenant},
         asked,
         _index,
         {:own, %{principal: principal, session_prefix: own_prefix}}
       ) do
    tenant_prefix = "urn:r5e:session:" <> SessionName.encode(tenant) <> ":"

    cond do
      String.starts_with?(asked, "urn:r5e:session:") ->
        if String.starts_with?(asked, own_prefix) and match?({:ok, _}, SessionName.parts(asked)),
          do: {:ok, asked},
          else: :none

      match?({:ok, _}, SessionName.parts(tenant_prefix <> asked)) ->
        if String.starts_with?(tenant_prefix <> asked, own_prefix),
          do: {:ok, tenant_prefix <> asked},
          else: :none

      true ->
        candidate = SessionName.for(tenant, principal, asked)
        if match?({:ok, _}, SessionName.parts(candidate)), do: {:ok, candidate}, else: :none
    end
  end

  defp named(%IdentityContext{tenant_id: tenant}, asked, {module, handle}, :all) do
    prefix = "urn:r5e:session:" <> SessionName.encode(tenant) <> ":"

    if String.starts_with?(asked, "urn:r5e:session:") do
      validate_prefixed_session(asked, prefix)
    else
      resolve_short_session(prefix, asked, module, handle)
    end
  end

  defp validate_prefixed_session(candidate, prefix) do
    if String.starts_with?(candidate, prefix) and valid_session_name?(candidate),
      do: {:ok, candidate},
      else: :none
  end

  defp resolve_short_session(prefix, asked, module, handle) do
    qualified = prefix <> asked

    if valid_session_name?(qualified) and has_records?(module, handle, qualified) do
      {:ok, qualified}
    else
      lookup_sessions_by_id(module, handle, prefix, asked)
    end
  end

  defp valid_session_name?(name), do: match?({:ok, _}, SessionName.parts(name))

  defp has_records?(module, handle, session),
    do: match?({:ok, [_ | _]}, module.by_session(handle, session))

  defp lookup_sessions_by_id(module, handle, prefix, asked) do
    case module.sessions_named(handle, prefix, SessionName.encode(asked)) do
      [session] -> {:ok, session}
      [_, _ | _] = sessions -> {:many, sessions}
      [] -> :none
    end
  end

  defp several(conn, sessions),
    do: json(conn, 409, %{"error" => "more_than_one_session_has_this_id", "sessions" => sessions})

  defp resource(endpoint) do
    %{
      type: "Recurse::Resource::AuditEndpoint",
      id: endpoint |> String.trim_leading("/") |> String.replace("/", "_"),
      attrs: %{"endpoint" => endpoint}
    }
  end

  defp render(entry), do: TailSocket.row(entry)

  defp json(conn, status, body) do
    conn
    |> Plug.Conn.put_resp_content_type("application/json")
    |> Plug.Conn.send_resp(status, JSON.encode!(body))
  end

  defp not_found(conn), do: json(conn, 404, %{"error" => "ERR_NOT_FOUND"})

  defp bad_request(conn, message),
    do: json(conn, 400, %{"error" => "ERR_BAD_REQUEST", "message" => message})
end
