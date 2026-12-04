defmodule Recurse.Shared.LlmProxy.ToolUseIntent do
  @moduledoc """
  Canonical, provider-agnostic representation of a single `tool_use` intent
  extracted from an LLM response stream.

  Spec source of truth: `specs/009-llm-api-proxy/contracts/tool_use_intent.md`.

  Per-provider parsers decode their wire-format-specific event taxonomies into
  instances of this struct using `Recurse.Shared.ToolArgsDecode`
  (`r5e.args-decode/v1`) directly on raw provider wire bytes before any native
  float conversion.

  ## Invariants

    * **I-001 (Two Fingerprints + Exact Raw Bytes, SHA-384)** —
      - `raw_args_hash` is the SHA-384 (48-byte) digest of the exact raw
        provider wire bytes preserved verbatim in `raw_json`.
      - `tool_args_hash` ALWAYS equals `raw_args_hash` (strictly raw bytes —
        never overloaded with `decoded_args_hash` on readable wire input).
      - `decoded_args_hash` is the separate SHA-384 (48-byte) digest of
        `RecurseVerify.Canonical.encode(decoded_envelope)` when
        `tool_args_readable == true`, and `nil` when `tool_args_readable == false`.
      - `raw_bytes_source` explicitly distinguishes verbatim wire bytes
        (`:wire_bytes`) from parsed-map fallback serialization
        (`:reconstructed_from_map`) or freeform custom-tool wrappers
        (`:synthetic_wrapper`) so reconstructed JSON is never silently treated
        as verbatim provider wire bytes.
      - Unreadable arguments (missing bytes, invalid UTF-8/surrogates, malformed
        JSON, non-object, duplicate keys, astral keys, depth > 128, size > 1 MiB,
        or out-of-bounds numbers) ALWAYS construct a `ToolUseIntent` with
        `tool_args_readable: false`, a stable `tool_args_unreadable_reason`, and
        a plain-language `tool_args_unreadable_explanation` so the block is
        NEVER dropped unevaluated before Cedar policy evaluation.
    * **I-002** — `provider_event_span` identifies the byte range and raw event
      indices that constituted the intent in the upstream wire stream.
    * **I-003** — `call_id` is provider-issued and preserved verbatim.
    * **I-004** — `parallel_index` is the ordinal in parallel tool calls, or
      `nil` for sequential calls.
  """

  alias Recurse.Shared.ToolArgsDecode

  @typedoc """
  Byte/event span that identifies which raw upstream events constituted this
  intent. Used by the denial injector to know exactly what to splice out
  before substituting a synthetic deny payload.
  """
  @type provider_span :: %{
          start_byte_offset: non_neg_integer(),
          end_byte_offset: non_neg_integer(),
          event_indices: [non_neg_integer()]
        }

  @type raw_bytes_source :: :wire_bytes | :reconstructed_from_map | :synthetic_wrapper

  @type t :: %__MODULE__{
          call_id: String.t(),
          tool_name: String.t(),
          tool_args: map() | :too_large | :unreadable,
          tool_args_hash: binary(),
          raw_args_hash: binary(),
          decoded_args_hash: binary() | nil,
          decoded_envelope: map() | nil,
          decoded_canonical_bytes: binary() | nil,
          tool_args_size_bytes: non_neg_integer(),
          tool_args_readable: boolean(),
          tool_args_unreadable_reason: ToolArgsDecode.unreadable_reason() | nil,
          tool_args_unreadable_explanation: String.t() | nil,
          raw_json: binary() | nil,
          raw_bytes_source: raw_bytes_source(),
          parallel_index: non_neg_integer() | nil,
          provider_event_span: provider_span(),
          extracted_at: DateTime.t()
        }

  @enforce_keys [
    :call_id,
    :tool_name,
    :tool_args,
    :tool_args_hash,
    :raw_args_hash,
    :tool_args_size_bytes,
    :tool_args_readable,
    :provider_event_span,
    :extracted_at
  ]

  defstruct [
    :call_id,
    :tool_name,
    :tool_args,
    :tool_args_hash,
    :raw_args_hash,
    :decoded_args_hash,
    :decoded_envelope,
    :decoded_canonical_bytes,
    :tool_args_size_bytes,
    :tool_args_readable,
    :tool_args_unreadable_reason,
    :tool_args_unreadable_explanation,
    :raw_json,
    :parallel_index,
    :provider_event_span,
    :extracted_at,
    raw_bytes_source: :wire_bytes
  ]

  @type new_input :: %{
          required(:call_id) => String.t(),
          required(:tool_name) => String.t(),
          required(:provider_event_span) => provider_span(),
          optional(:tool_args) => map() | :too_large | :unreadable | nil,
          optional(:parallel_index) => non_neg_integer() | nil,
          optional(:extracted_at) => DateTime.t(),
          optional(:raw_json) => binary() | nil,
          optional(:raw_bytes_source) => raw_bytes_source(),
          optional(:unreadable_reason) => ToolArgsDecode.unreadable_reason(),
          optional(:unreadable_explanation) => String.t(),
          optional(:max_canonicalize_bytes) => pos_integer(),
          optional(:max_raw_bytes) => pos_integer(),
          optional(:max_depth) => pos_integer()
        }

  @doc """
  Build a `t:t/0` from parser output or synthetic test input.

  When `:raw_json` is supplied, decodes directly from raw wire bytes via
  `Recurse.Shared.ToolArgsDecode.decode/2` before any native float conversion,
  computing 48-byte SHA-384 digests (`raw_args_hash`, `decoded_args_hash`,
  `tool_args_hash`). Unreadable wire payloads still return `{:ok, intent}` with
  `tool_args_readable: false` and a stable `:tool_args_unreadable_reason` so
  callers always evaluate Cedar and record `ToolCall` evidence.

  ## Examples

      iex> {:ok, intent} = Recurse.Shared.LlmProxy.ToolUseIntent.new(%{
      ...>   call_id: "call_abc",
      ...>   tool_name: "shell",
      ...>   tool_args: %{"cmd" => "ls"},
      ...>   provider_event_span: %{
      ...>     start_byte_offset: 0, end_byte_offset: 100, event_indices: [3, 4]
      ...>   }
      ...> })
      iex> intent.call_id
      "call_abc"
      iex> intent.tool_args_readable
      true
      iex> byte_size(intent.tool_args_hash)
      48
  """
  @spec new(new_input()) :: {:ok, t()} | {:error, term()}
  def new(input) when is_map(input) do
    with {:ok, call_id} <- fetch_required(input, :call_id, &is_binary/1),
         {:ok, tool_name} <- fetch_required(input, :tool_name, &is_binary/1),
         {:ok, span} <- fetch_required(input, :provider_event_span, &valid_span?/1),
         {:ok, decoded} <- decode_args(input) do
      parallel_index = Map.get(input, :parallel_index)
      extracted_at = Map.get_lazy(input, :extracted_at, fn -> DateTime.utc_now() end)

      {:ok,
       %__MODULE__{
         call_id: call_id,
         tool_name: tool_name,
         tool_args: decoded.tool_args,
         tool_args_hash: decoded.tool_args_hash,
         raw_args_hash: decoded.raw_args_hash,
         decoded_args_hash: decoded.decoded_args_hash,
         decoded_envelope: decoded.decoded_envelope,
         decoded_canonical_bytes: decoded.decoded_canonical_bytes,
         tool_args_size_bytes: decoded.tool_args_size_bytes,
         tool_args_readable: decoded.tool_args_readable,
         tool_args_unreadable_reason: decoded.tool_args_unreadable_reason,
         tool_args_unreadable_explanation: decoded.tool_args_unreadable_explanation,
         raw_json: decoded.raw_json,
         raw_bytes_source: decoded.raw_bytes_source,
         parallel_index: parallel_index,
         provider_event_span: span,
         extracted_at: extracted_at
       }}
    end
  end

  defp fetch_required(map, key, validate?) do
    case Map.fetch(map, key) do
      {:ok, value} ->
        if validate?.(value), do: {:ok, value}, else: {:error, {:invalid, key}}

      :error ->
        {:error, {:missing, key}}
    end
  end

  defp valid_span?(%{
         start_byte_offset: s,
         end_byte_offset: e,
         event_indices: indices
       })
       when is_integer(s) and s >= 0 and is_integer(e) and e >= s and is_list(indices) do
    Enum.all?(indices, &(is_integer(&1) and &1 >= 0))
  end

  defp valid_span?(_), do: false

  # ---------------------------------------------------------------------------
  # Decoding modes
  # ---------------------------------------------------------------------------

  # Explicit `:too_large` sentinel path: requires non-empty `:raw_json` so the
  # exact raw bytes are hashed and never collapsed into a constant sentinel hash.
  defp decode_args(%{tool_args: :too_large} = input) do
    case Map.fetch(input, :raw_json) do
      {:ok, raw} when is_binary(raw) and byte_size(raw) > 0 ->
        raw_hash = ToolArgsDecode.hash_bytes(raw)
        source = resolve_raw_bytes_source(input, :wire_bytes)

        {:ok,
         %{
           tool_args: :too_large,
           tool_args_hash: raw_hash,
           raw_args_hash: raw_hash,
           decoded_args_hash: nil,
           decoded_envelope: nil,
           decoded_canonical_bytes: nil,
           tool_args_size_bytes: byte_size(raw),
           tool_args_readable: false,
           tool_args_unreadable_reason: :size_limit_exceeded,
           tool_args_unreadable_explanation: ToolArgsDecode.explain(:size_limit_exceeded),
           raw_json: raw,
           raw_bytes_source: source
         }}

      _ ->
        {:error, {:missing, :raw_json}}
    end
  end

  # Explicit `:unreadable` with a forced `:unreadable_reason` (e.g. malformed
  # tool_use block missing a string id): preserve raw wire bytes verbatim while
  # keeping `tool_args_readable: false` so Cedar always evaluates and denies by
  # default.
  defp decode_args(%{tool_args: :unreadable, unreadable_reason: reason} = input)
       when is_atom(reason) and not is_nil(reason) do
    raw = Map.get(input, :raw_json)
    raw_bytes = if is_binary(raw), do: raw, else: <<>>
    raw_hash = ToolArgsDecode.hash_bytes(raw_bytes)
    source = resolve_raw_bytes_source(input, :wire_bytes)

    explanation =
      Map.get(input, :unreadable_explanation) || ToolArgsDecode.explain(reason)

    {:ok,
     %{
       tool_args: :unreadable,
       tool_args_hash: raw_hash,
       raw_args_hash: raw_hash,
       decoded_args_hash: nil,
       decoded_envelope: nil,
       decoded_canonical_bytes: nil,
       tool_args_size_bytes: byte_size(raw_bytes),
       tool_args_readable: false,
       tool_args_unreadable_reason: reason,
       tool_args_unreadable_explanation: explanation,
       raw_json: raw_bytes,
       raw_bytes_source: source
     }}
  end

  # Explicit `:unreadable` with optional `:raw_json`.
  defp decode_args(%{tool_args: :unreadable} = input) do
    raw = Map.get(input, :raw_json)
    source = resolve_raw_bytes_source(input, :wire_bytes)
    decode_raw_bytes(raw, decode_opts(input), source)
  end

  # Primary wire-bytes path: `:raw_json` is explicitly present (including empty
  # `""` or `nil` when the parser saw a tool_use with missing arguments).
  defp decode_args(%{raw_json: raw} = input)
       when is_binary(raw) or (is_nil(raw) and not is_map_key(input, :tool_args)) do
    source = resolve_raw_bytes_source(input, :wire_bytes)
    decode_raw_bytes(raw, decode_opts(input), source)
  end

  # Parsed-map fallback path (original provider wire bytes were unavailable,
  # e.g. synthetic unit tests or freeform custom-tool wrappers). Explicitly
  # tagged `:reconstructed_from_map` (or `:synthetic_wrapper` when specified)
  # so reconstructed JSON is never silently treated as verbatim wire bytes.
  defp decode_args(%{tool_args: args} = input) when is_map(args) do
    opts = decode_opts(input)
    source = resolve_raw_bytes_source(input, :reconstructed_from_map)

    case ToolArgsDecode.encode_term_to_json(args) do
      {:ok, synthetic_raw} ->
        raw_hash = ToolArgsDecode.hash_bytes(synthetic_raw)

        case ToolArgsDecode.decode(synthetic_raw, opts) do
          {:ok, res} ->
            {:ok,
             %{
               tool_args: res.envelope["value"],
               tool_args_hash: raw_hash,
               raw_args_hash: raw_hash,
               decoded_args_hash: res.decoded_hash,
               decoded_envelope: res.envelope,
               decoded_canonical_bytes: res.canonical_bytes,
               tool_args_size_bytes: byte_size(synthetic_raw),
               tool_args_readable: true,
               tool_args_unreadable_reason: nil,
               tool_args_unreadable_explanation: nil,
               raw_json: synthetic_raw,
               raw_bytes_source: source
             }}

          {:error, reason, explanation} ->
            {:ok,
             %{
               tool_args: :unreadable,
               tool_args_hash: raw_hash,
               raw_args_hash: raw_hash,
               decoded_args_hash: nil,
               decoded_envelope: nil,
               decoded_canonical_bytes: nil,
               tool_args_size_bytes: byte_size(synthetic_raw),
               tool_args_readable: false,
               tool_args_unreadable_reason: reason,
               tool_args_unreadable_explanation: explanation,
               raw_json: synthetic_raw,
               raw_bytes_source: source
             }}
        end

      {:error, _reason} ->
        {:error, {:invalid, :tool_args}}
    end
  end

  defp decode_args(_other), do: {:error, {:invalid, :tool_args}}

  defp decode_raw_bytes(raw, opts, source) do
    raw_bytes = if is_binary(raw), do: raw, else: <<>>
    raw_hash = ToolArgsDecode.hash_bytes(raw_bytes)

    case ToolArgsDecode.decode(raw, opts) do
      {:ok, res} ->
        {:ok,
         %{
           tool_args: res.envelope["value"],
           tool_args_hash: res.raw_hash,
           raw_args_hash: res.raw_hash,
           decoded_args_hash: res.decoded_hash,
           decoded_envelope: res.envelope,
           decoded_canonical_bytes: res.canonical_bytes,
           tool_args_size_bytes: res.raw_size,
           tool_args_readable: true,
           tool_args_unreadable_reason: nil,
           tool_args_unreadable_explanation: nil,
           raw_json: raw_bytes,
           raw_bytes_source: source
         }}

      {:error, reason, explanation} ->
        {:ok,
         %{
           tool_args: :unreadable,
           tool_args_hash: raw_hash,
           raw_args_hash: raw_hash,
           decoded_args_hash: nil,
           decoded_envelope: nil,
           decoded_canonical_bytes: nil,
           tool_args_size_bytes: byte_size(raw_bytes),
           tool_args_readable: false,
           tool_args_unreadable_reason: reason,
           tool_args_unreadable_explanation: explanation,
           raw_json: raw_bytes,
           raw_bytes_source: source
         }}
    end
  end

  defp resolve_raw_bytes_source(%{raw_bytes_source: src}, _default)
       when src in [:wire_bytes, :reconstructed_from_map, :synthetic_wrapper],
       do: src

  defp resolve_raw_bytes_source(_input, default), do: default

  defp decode_opts(input) do
    []
    |> maybe_opt(
      :max_raw_bytes,
      Map.get(input, :max_raw_bytes) || Map.get(input, :max_canonicalize_bytes)
    )
    |> maybe_opt(:max_depth, Map.get(input, :max_depth))
  end

  defp maybe_opt(opts, key, val) when is_integer(val) and val > 0, do: Keyword.put(opts, key, val)
  defp maybe_opt(opts, _key, _val), do: opts
end
