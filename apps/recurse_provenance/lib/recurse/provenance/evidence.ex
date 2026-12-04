defmodule Recurse.Provenance.Evidence do
  @moduledoc """
  The Evidence payload: one attributed, signed fact (contract §3).

  An evidence value here is the wire map itself, with string keys, so
  what is validated is what is encoded and signed. Its identity is the
  hash of its Core canonical bytes; the signature is not part of it.
  """

  alias Recurse.Provenance.{Definitions, Ref, Schema, Suite}
  alias RecurseVerify.Canonical

  @type t :: %{String.t() => term()}
  @type problem :: Schema.problem()

  @doc """
  Assemble the wire map from named fields.

  Required: `:kind_path`, `:schema_ref`, `:profile_ref`, `:issuer`,
  `:actor`, `:stream`, `:seq`, `:previous`, `:captured_at`, `:body`.
  Optional: `:occurred_at`, `:session`, `:subject`, `:identity_ref`,
  `:on_behalf_of`, `:context_refs`, `:causes`. Causes are sorted and
  de-duplicated; empty optional lists are left out.
  """
  @spec new(keyword() | map()) :: t()
  def new(fields) do
    f = Map.new(fields)
    {api_version, kind} = split_kind_path!(Map.fetch!(f, :kind_path))

    %{
      "apiVersion" => api_version,
      "kind" => kind,
      "schemaRef" => Map.fetch!(f, :schema_ref),
      "profileRef" => Map.fetch!(f, :profile_ref),
      "issuer" => Map.fetch!(f, :issuer),
      "actor" => Map.fetch!(f, :actor),
      "stream" => Map.fetch!(f, :stream),
      "seq" => Map.fetch!(f, :seq),
      "previous" => Map.fetch!(f, :previous),
      "capturedAt" => timestamp(Map.fetch!(f, :captured_at)),
      "body" => Map.fetch!(f, :body)
    }
    |> put_optional("occurredAt", f[:occurred_at] && timestamp(f[:occurred_at]))
    |> put_optional("session", f[:session])
    |> put_optional("subject", f[:subject])
    |> put_optional("identityRef", f[:identity_ref])
    |> put_optional("onBehalfOf", f[:on_behalf_of])
    |> put_optional("contextRefs", nonempty(f[:context_refs]))
    |> put_optional("causes", nonempty(f[:causes] && f[:causes] |> Enum.uniq() |> Enum.sort()))
  end

  @doc "`<apiVersion>/<kind>` of an evidence value, or `nil` when absent or non-string."
  @spec kind_path(term()) :: String.t() | nil
  def kind_path(%{"apiVersion" => api_version, "kind" => kind})
      when is_binary(api_version) and is_binary(kind),
      do: Definitions.kind_path(api_version, kind)

  def kind_path(_other), do: nil

  @doc "Core canonical bytes of an evidence value. These are what is signed."
  @spec encode(t()) :: {:ok, binary()} | {:error, String.t()}
  def encode(evidence) when is_map(evidence) do
    {:ok, Canonical.encode(evidence)}
  rescue
    e in ArgumentError -> {:error, Exception.message(e)}
  end

  @doc "The `evidence:` reference of canonical payload bytes."
  @spec ref(binary(), Suite.t()) :: Ref.t()
  def ref(payload, suite \\ Suite.default()) when is_binary(payload),
    do: Ref.evidence(payload, suite)

  @doc """
  Check an evidence value: the common envelope, the ordering of `causes`,
  and its body against the definition its `schemaRef` names.

  `:definitions` is a function from a `schemaRef` to `{:ok, schema}` for
  installed extension definitions; base definitions are always known.
  `:signers` is the key ids that signed the record, in order; with it the
  number of signatures and any field a definition binds to a signer are
  checked too.

  Returns `{:ok, :validated}` when the body was checked against its
  definition, or `{:ok, :body_unsupported}` when the envelope is sound but
  the definition is not installed here. A reader must not report the
  latter as an understood body.
  """
  @spec validate(t(), keyword()) :: {:ok, :validated | :body_unsupported} | {:error, [problem()]}
  def validate(evidence, opts \\ []) do
    suite = Suite.resolve(Keyword.get(opts, :suite))

    with :ok <- Schema.validate(Definitions.envelope_schema(), evidence, suite),
         :ok <- causes_ordered(evidence),
         {:ok, status} <- body(evidence, opts, suite),
         :ok <- session_agrees(evidence) do
      {:ok, status}
    end
  end

  defp body(evidence, opts, suite) do
    fetch_bytes = Keyword.get(opts, :definitions, fn _ref -> :error end)

    case Definitions.check(
           kind_path(evidence),
           evidence["schemaRef"],
           evidence["body"],
           fetch_bytes,
           Keyword.get(opts, :signers),
           suite: suite,
           evidence: evidence
         ) do
      :ok ->
        {:ok, :validated}

      # The definition is not one this reader holds or was given.
      :unavailable ->
        {:ok, :body_unsupported}

      {:error, :core_definition_mismatch} ->
        {:error, [{"/coreDefinition", "core_definition_mismatch"}]}

      {:error, :definition_is_for_another_kind} ->
        {:error, [{"/schemaRef", "definition_is_for_another_kind"}]}

      {:error, :invalid_definition} ->
        {:error, [{"/definition", "invalid_definition"}]}

      {:error, :signature_count_differs} ->
        {:error, [{"/signatures", "signature_count_differs_from_definition"}]}

      {:error, :algorithm_not_allowed_for_role} ->
        {:error, [{"/roleAlgorithm", "algorithm_not_allowed_for_role"}]}

      {:error, :body_does_not_match_definition} ->
        {:error, [{"/body", "body_does_not_match_definition"}]}

      {:error, violations} ->
        {:error, Enum.map(violations, &{"/body" <> String.trim_leading(&1.path, "$"), &1.code})}
    end
  end

  defp causes_ordered(%{"causes" => causes}) do
    if causes == Enum.sort(causes) and causes == Enum.uniq(causes),
      do: :ok,
      else: {:error, [{"/causes", "must be sorted and unique"}]}
  end

  defp causes_ordered(_evidence), do: :ok

  # When a session record also carries the common `session`, they agree.
  defp session_agrees(%{"session" => common, "body" => %{"session" => body}, "kind" => kind})
       when kind in ["SessionOpened", "SessionClosed"] and common != body,
       do: {:error, [{"/session", "differs from body.session"}]}

  defp session_agrees(_evidence), do: :ok

  defp split_kind_path!(path) do
    case path |> String.split("/") |> Enum.split(-1) do
      {[_ | _] = group, [kind]} -> {Enum.join(group, "/"), kind}
      _ -> raise ArgumentError, "not a kind path: #{inspect(path)}"
    end
  end

  @doc "A UTC instant in the wire form (RFC 3339, `Z`)."
  @spec timestamp(DateTime.t() | String.t()) :: String.t()
  def timestamp(%DateTime{} = at),
    do: at |> DateTime.shift_zone!("Etc/UTC") |> DateTime.to_iso8601()

  def timestamp(text) when is_binary(text), do: text

  defp put_optional(map, _key, nil), do: map
  defp put_optional(map, key, value), do: Map.put(map, key, value)

  defp nonempty([]), do: nil
  defp nonempty(other), do: other

  @doc """
  What a record can be searched and counted by, beyond its kind, actor
  and session: how policy decided (`policyOutcome`) and what was called
  (`target`: a tool, a named target, or a provider and model), and the
  reason a policy decision gave (`reason`). Read from the body
  wherever a record has them, whatever its kind, so a new kind that
  carries a policy decision is found without anything being told about
  it. Empty for a record with neither.
  """
  @spec labels(t()) :: %{optional(String.t()) => String.t()}
  def labels(%{"body" => %{} = body}) do
    for {name, value} <- [
          {"policyOutcome", outcome_of(body)},
          {"target", target_of(body)},
          {"reason", reason_of(body)}
        ],
        is_binary(value) and value != "",
        into: %{},
        do: {name, value}
  end

  def labels(_evidence), do: %{}

  defp outcome_of(%{"policy" => %{"outcome" => outcome}}), do: outcome
  defp outcome_of(%{"evaluation" => %{"outcome" => outcome}}), do: outcome
  defp outcome_of(_body), do: nil

  defp reason_of(%{"policy" => %{"reason" => reason}}), do: reason
  defp reason_of(%{"evaluation" => %{"reason" => reason}}), do: reason
  defp reason_of(_body), do: nil

  defp target_of(%{"tool" => tool}) when is_binary(tool), do: tool
  defp target_of(%{"details" => %{"target" => target}}) when is_binary(target), do: target

  defp target_of(%{"model" => model, "provider" => provider})
       when is_binary(model) and is_binary(provider),
       do: provider <> "/" <> model

  defp target_of(%{"model" => model}), do: model
  defp target_of(_body), do: nil

  @doc """
  What a record's content is kept, read and disposed of together with:
  its session, or its stream when it has none. `nil` for a seal or a
  checkpoint, whose manifest is structure every reader needs, and for a
  hold, a release or a disposal, which are the records that keep and
  dispose of other records' content and have none of their own.
  """
  @spec content_scope(t()) :: String.t() | nil
  def content_scope(evidence) do
    cond do
      evidence["kind"] in ~w[EpochSeal Checkpoint RetentionHold RetentionHoldRelease
                              PayloadDisposition] ->
        nil

      is_binary(evidence["session"]) ->
        evidence["session"]

      true ->
        "stream:" <> evidence["stream"]
    end
  end
end
