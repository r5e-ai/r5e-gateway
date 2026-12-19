defmodule Recurse.Shared.ToolArgsDecode do
  @moduledoc """
  Single-pass strict JSON decoder and canonical normalizer for `r5e.args-decode/v1`.

  Operates directly on raw provider wire bytes BEFORE any native IEEE-754 float
  conversion, enforcing upfront resource caps and emitting an out-of-band
  envelope 100% inside SETTLED 5.18 canonical JSON (hashed unchanged by
  `RecurseVerify.Canonical.encode/1` — the sole canonical JSON encoder):

      {
        "numberPaths": ["/n"],
        "profile": "r5e.args-decode/v1",
        "value": {"n": "7e-1"}
      }

  ## Numeric Normalization (pure digit arithmetic, zero IEEE-754 floats)

    * All zeros (`0`, `-0`, `0.0`, `-0.0`, `0e99`) normalize to bare integer `0`.
    * Whole-valued spellings (`1`, `1.0`, `1e0`, `100e-2`) within `±(2^53 - 1)`
      normalize to bare safe integers (NOT listed in `numberPaths`).
    * All other numbers (non-integers such as `0.7`/`0.70`/`7e-1`, or integers
      outside `±(2^53 - 1)` such as `10^21`/`2^64`) normalize to
      `<signed-coeff-no-trailing-zeros>e<minimal-signed-exp>` (`"7e-1"`,
      `"18446744073709551616e0"`, `"1e21"`, `"1e400"`) and record their RFC 6901
      JSON Pointer in `numberPaths` (sorted ascending by UTF-8 byte order).
    * User keys such as `"$r5e.num"`, `"__entity"`, `"__extn"`, and `"__expr"`
      are preserved untouched in `value` (zero reserved user keys).

  ## Upfront Caps

    * `max_raw_bytes`: `1_048_576` (1 MiB)
    * `max_depth`: `128` (exact: 128 nested containers accepted, 129 rejected)
    * `max_number_chars`: `128`
    * `max_significant_digits`: `64`
    * `exponent`: `[-1000, +1000]`
  """

  alias RecurseVerify.Canonical

  @profile "r5e.args-decode/v1"
  @max_safe_int 9_007_199_254_740_991
  @default_max_raw_bytes 1_048_576
  @default_max_depth 128
  @default_max_number_chars 128
  @default_max_significant_digits 64
  @min_exponent -1_000
  @max_exponent 1_000
  @max_raw_skip_depth 4_096

  @type unreadable_reason ::
          :missing_bytes
          | :invalid_utf8_or_surrogate
          | :malformed_json
          | :not_object
          | :duplicate_key
          | :key_outside_bmp
          | :max_depth_exceeded
          | :size_limit_exceeded
          | :number_out_of_bounds

  @type decoded :: %{
          profile: String.t(),
          envelope: %{
            required(String.t()) => term()
          },
          canonical_bytes: binary(),
          decoded_hash: binary(),
          raw_hash: binary(),
          raw_size: non_neg_integer()
        }

  @explanations %{
    missing_bytes: "Tool call arguments were empty or missing from the provider response.",
    invalid_utf8_or_surrogate:
      "Tool call arguments contained invalid UTF-8 bytes or an unpaired Unicode surrogate escape.",
    malformed_json: "Tool call arguments could not be parsed as valid RFC 8259 JSON.",
    not_object: "Tool call arguments must decode to a JSON object.",
    duplicate_key: "Tool call arguments contained a duplicate object key.",
    key_outside_bmp:
      "Tool call arguments contained an object key with a Unicode character above U+FFFF.",
    max_depth_exceeded:
      "Tool call arguments exceeded the maximum JSON nesting depth of 128 levels.",
    size_limit_exceeded:
      "Tool call arguments exceeded the maximum raw byte size limit of 1,048,576 bytes.",
    number_out_of_bounds:
      "Tool call arguments contained a numeric literal exceeding length (128 chars), precision (64 significant digits), or exponent ([-1000, +1000]) bounds."
  }

  @doc "Profile identifier (`\"r5e.args-decode/v1\"`)."
  @spec profile() :: String.t()
  def profile, do: @profile

  @doc "Default limits enforced by `decode/2`."
  @spec default_limits() :: map()
  def default_limits do
    %{
      max_raw_bytes: @default_max_raw_bytes,
      max_depth: @default_max_depth,
      max_number_chars: @default_max_number_chars,
      max_significant_digits: @default_max_significant_digits,
      min_exponent: @min_exponent,
      max_exponent: @max_exponent
    }
  end

  @doc "Return the plain-language human explanation for a stable unreadable reason."
  @spec explain(unreadable_reason()) :: String.t()
  def explain(reason) when is_map_key(@explanations, reason),
    do: Map.fetch!(@explanations, reason)

  def explain(other),
    do: "Tool call arguments could not be decoded (#{inspect(other)})."

  @doc "Escape a single key segment according to RFC 6901 JSON Pointer (`~` -> `~0`, `/` -> `~1`)."
  @spec escape_json_pointer(String.t()) :: String.t()
  def escape_json_pointer(segment) when is_binary(segment) do
    segment
    |> String.replace("~", "~0")
    |> String.replace("/", "~1")
  end

  @doc "Hash bytes using the active CNSA 2.0 digest algorithm (`:sha384`)."
  @spec hash_bytes(binary()) :: binary()
  def hash_bytes(bytes) when is_binary(bytes), do: :crypto.hash(:sha384, bytes)

  @doc """
  Decode raw provider wire bytes under `r5e.args-decode/v1`.

  Total over any binary or `nil`; never raises. Returns `{:ok, decoded}` or
  `{:error, reason, explanation}`.
  """
  @spec decode(binary() | nil, keyword()) ::
          {:ok, decoded()} | {:error, unreadable_reason(), String.t()}
  def decode(raw, opts \\ [])

  def decode(nil, _opts), do: {:error, :missing_bytes, explain(:missing_bytes)}
  def decode(<<>>, _opts), do: {:error, :missing_bytes, explain(:missing_bytes)}

  def decode(raw, opts) when is_binary(raw) do
    cfg = %{
      max_raw_bytes: Keyword.get(opts, :max_raw_bytes, @default_max_raw_bytes),
      max_depth: Keyword.get(opts, :max_depth, @default_max_depth),
      max_number_chars: Keyword.get(opts, :max_number_chars, @default_max_number_chars),
      max_significant_digits:
        Keyword.get(opts, :max_significant_digits, @default_max_significant_digits)
    }

    with :ok <- check_size(raw, cfg.max_raw_bytes),
         :ok <- check_utf8(raw),
         {:ok, value, number_paths} <- parse_root(raw, cfg) do
      sorted_paths = Enum.sort(number_paths)

      envelope = %{
        "numberPaths" => sorted_paths,
        "profile" => @profile,
        "value" => value
      }

      canonical_bytes = Canonical.encode(envelope)

      {:ok,
       %{
         profile: @profile,
         envelope: envelope,
         canonical_bytes: canonical_bytes,
         decoded_hash: hash_bytes(canonical_bytes),
         raw_hash: hash_bytes(raw),
         raw_size: byte_size(raw)
       }}
    else
      {:error, reason} -> {:error, reason, explain(reason)}
    end
  end

  def decode(_other, _opts), do: {:error, :malformed_json, explain(:malformed_json)}

  @doc """
  Encode a decoded Elixir map (e.g. synthetic test input without raw wire bytes)
  and decode it under `r5e.args-decode/v1`.
  """
  @spec decode_term(map(), keyword()) ::
          {:ok, decoded()} | {:error, unreadable_reason(), String.t()}
  def decode_term(map, opts \\ [])

  def decode_term(map, opts) when is_map(map) do
    case encode_term_to_json(map) do
      {:ok, raw} -> decode(raw, opts)
      {:error, reason} -> {:error, reason, explain(reason)}
    end
  end

  def decode_term(_other, _opts), do: {:error, :not_object, explain(:not_object)}

  @doc """
  Canonicalize an arbitrary JSON-compatible Elixir term via `RecurseVerify.Canonical`
  (normalizing floats/bigints through `r5e.args-decode/v1` when needed for maps).
  """
  @spec canonicalize_term(term()) :: {:ok, binary()} | {:error, term()}
  def canonicalize_term(term) do
    {:ok, Canonical.encode(term)}
  rescue
    ArgumentError ->
      if is_map(term) do
        case decode_term(term) do
          {:ok, %{canonical_bytes: bytes}} -> {:ok, bytes}
          {:error, reason, _msg} -> {:error, reason}
        end
      else
        {:error, :not_canonicalizable}
      end
  end

  @doc """
  Serialize an Elixir map to deterministic JSON bytes suitable as synthetic raw
  bytes when no raw provider wire bytes exist. Never raises.
  """
  @spec encode_term_to_json(map()) :: {:ok, binary()} | {:error, unreadable_reason()}
  def encode_term_to_json(map) when is_map(map) do
    {:ok, Canonical.encode(map)}
  rescue
    ArgumentError ->
      encode_with_stdlib_json(map)
  end

  defp encode_with_stdlib_json(map) do
    {:ok, JSON.encode!(map)}
  rescue
    ErlangError -> {:error, :invalid_utf8_or_surrogate}
    Protocol.UndefinedError -> {:error, :malformed_json}
    ArgumentError -> {:error, :malformed_json}
  end

  # ---------------------------------------------------------------------------
  # Raw-slice-preserving Anthropic non-streaming JSON message parser
  # ---------------------------------------------------------------------------

  @doc """
  Parse a non-streaming Anthropic Messages JSON response while preserving the
  exact raw wire byte slice of every `content[i].input` value on `tool_use`
  blocks.

  Unlike stdlib `JSON.decode/1`, this never converts numbers inside `input`
  through IEEE-754 floats (so `1E400` or `1e1001` does not abort the outer
  message parse), never deduplicates keys inside `input`, and never rejects
  deeply nested (129+) `input` objects before `ToolUseIntent` construction.

  Returns:
    * `{:ok, message_map, raw_tool_inputs}` where `raw_tool_inputs` maps
      `content_index => {:present, raw_binary} | :missing` for every `tool_use`
      content block.
    * `:partial` when `raw` is a truncated prefix of a valid JSON message.
    * `:error` when `raw` is malformed or not a JSON object.
  """
  @spec parse_anthropic_json_message(binary()) ::
          {:ok, map(), %{optional(non_neg_integer()) => {:present, binary()} | :missing}}
          | :partial
          | :error
  def parse_anthropic_json_message(<<>>), do: :partial

  def parse_anthropic_json_message(raw) when is_binary(raw) do
    if String.valid?(raw) do
      raw
      |> skip_ws()
      |> parse_outer_message_root(raw)
      |> finish_anthropic_message()
    else
      :error
    end
  end

  def parse_anthropic_json_message(_), do: :error

  defp finish_anthropic_message({:ok, msg, raw_inputs, rest}) do
    if skip_ws(rest) == <<>>, do: {:ok, msg, raw_inputs}, else: :error
  end

  defp finish_anthropic_message(:partial), do: :partial
  defp finish_anthropic_message(:error), do: :error

  @doc """
  Encode a rewritten Anthropic non-streaming JSON message where allowed
  `tool_use` blocks may carry `{:raw_json_slice, binary()}` as their `"input"`
  value so exact raw wire bytes (including `1E400`) serialize cleanly without
  failing stdlib `JSON.encode!/1`.
  """
  @spec encode_message_with_raw_slices(term()) :: binary()
  def encode_message_with_raw_slices(term) do
    term
    |> encode_raw_slice_iodata()
    |> IO.iodata_to_binary()
  end

  defp encode_raw_slice_iodata({:raw_json_slice, slice}) when is_binary(slice), do: slice

  defp encode_raw_slice_iodata(map) when is_map(map) do
    inner =
      map
      |> Enum.map(fn {k, v} -> [JSON.encode!(to_string(k)), ":", encode_raw_slice_iodata(v)] end)
      |> Enum.intersperse(",")

    ["{", inner, "}"]
  end

  defp encode_raw_slice_iodata(list) when is_list(list) do
    ["[", list |> Enum.map(&encode_raw_slice_iodata/1) |> Enum.intersperse(","), "]"]
  end

  defp encode_raw_slice_iodata(other), do: JSON.encode!(other)

  # ---------------------------------------------------------------------------
  # Upfront validation helpers
  # ---------------------------------------------------------------------------

  defp check_size(raw, max_raw_bytes) when byte_size(raw) > max_raw_bytes,
    do: {:error, :size_limit_exceeded}

  defp check_size(_raw, _max_raw_bytes), do: :ok

  defp check_utf8(raw) do
    if String.valid?(raw), do: :ok, else: {:error, :invalid_utf8_or_surrogate}
  end

  defp astral?(<<>>), do: false
  defp astral?(<<byte, _rest::binary>>) when byte >= 0xF0, do: true
  defp astral?(<<_byte, rest::binary>>), do: astral?(rest)

  # ---------------------------------------------------------------------------
  # Strict single-pass r5e.args-decode/v1 parser
  # ---------------------------------------------------------------------------

  defp parse_root(raw, cfg) do
    case skip_ws(raw) do
      <<>> ->
        {:error, :malformed_json}

      trimmed ->
        with {:ok, value, rest, paths} <- parse_value(trimmed, 0, "", [], cfg) do
          finish_parse_root(value, skip_ws(rest), paths)
        end
    end
  end

  defp finish_parse_root(value, <<>>, paths) when is_map(value), do: {:ok, value, paths}
  defp finish_parse_root(_value, <<>>, _paths), do: {:error, :not_object}
  defp finish_parse_root(_value, _trailing, _paths), do: {:error, :malformed_json}

  defp skip_ws(<<c, rest::binary>>) when c in [?\s, ?\t, ?\n, ?\r], do: skip_ws(rest)
  defp skip_ws(bin), do: bin

  defp parse_value(<<"{", rest::binary>>, depth, ptr, paths, cfg),
    do: parse_object(skip_ws(rest), depth + 1, ptr, paths, cfg)

  defp parse_value(<<"[", rest::binary>>, depth, ptr, paths, cfg),
    do: parse_array(skip_ws(rest), depth + 1, ptr, paths, cfg)

  defp parse_value(<<"\"", rest::binary>>, _depth, _ptr, paths, _cfg) do
    with {:ok, str, rest} <- parse_string(rest, []) do
      {:ok, str, rest, paths}
    end
  end

  defp parse_value(<<"true", rest::binary>>, _depth, _ptr, paths, _cfg),
    do: {:ok, true, rest, paths}

  defp parse_value(<<"false", rest::binary>>, _depth, _ptr, paths, _cfg),
    do: {:ok, false, rest, paths}

  defp parse_value(<<"null", rest::binary>>, _depth, _ptr, paths, _cfg),
    do: {:ok, nil, rest, paths}

  defp parse_value(<<c, _::binary>> = bin, _depth, ptr, paths, cfg)
       when c == ?- or (c >= ?0 and c <= ?9),
       do: parse_number(bin, ptr, paths, cfg)

  defp parse_value(_bin, _depth, _ptr, _paths, _cfg), do: {:error, :malformed_json}

  defp parse_object(_rest, depth, _ptr, _paths, %{max_depth: max_depth})
       when depth > max_depth,
       do: {:error, :max_depth_exceeded}

  defp parse_object(<<"}", rest::binary>>, _depth, _ptr, paths, _cfg),
    do: {:ok, %{}, rest, paths}

  defp parse_object(bin, depth, ptr, paths, cfg),
    do: parse_object_members(bin, depth, ptr, %{}, paths, cfg)

  defp parse_object_members(<<"\"", rest::binary>>, depth, ptr, acc, paths, cfg) do
    with {:ok, key, rest} <- parse_string(rest, []),
         :ok <- check_bmp_key(key),
         :ok <- check_fresh_key(acc, key),
         {:ok, rest} <- expect_colon(skip_ws(rest)),
         child_ptr = ptr <> "/" <> escape_json_pointer(key),
         {:ok, val, rest, paths} <- parse_value(skip_ws(rest), depth, child_ptr, paths, cfg) do
      acc = Map.put(acc, key, val)

      case skip_ws(rest) do
        <<",", rest::binary>> -> parse_object_members(skip_ws(rest), depth, ptr, acc, paths, cfg)
        <<"}", rest::binary>> -> {:ok, acc, rest, paths}
        _ -> {:error, :malformed_json}
      end
    end
  end

  defp parse_object_members(_other, _depth, _ptr, _acc, _paths, _cfg),
    do: {:error, :malformed_json}

  defp check_bmp_key(key) do
    if astral?(key), do: {:error, :key_outside_bmp}, else: :ok
  end

  defp check_fresh_key(acc, key) do
    if Map.has_key?(acc, key), do: {:error, :duplicate_key}, else: :ok
  end

  defp expect_colon(<<":", rest::binary>>), do: {:ok, rest}
  defp expect_colon(_), do: {:error, :malformed_json}

  defp parse_array(_rest, depth, _ptr, _paths, %{max_depth: max_depth})
       when depth > max_depth,
       do: {:error, :max_depth_exceeded}

  defp parse_array(<<"]", rest::binary>>, _depth, _ptr, paths, _cfg),
    do: {:ok, [], rest, paths}

  defp parse_array(bin, depth, ptr, paths, cfg),
    do: parse_array_items(bin, depth, ptr, 0, [], paths, cfg)

  defp parse_array_items(bin, depth, ptr, idx, acc, paths, cfg) do
    child_ptr = ptr <> "/" <> Integer.to_string(idx)

    with {:ok, val, rest, paths} <- parse_value(bin, depth, child_ptr, paths, cfg) do
      acc = [val | acc]

      case skip_ws(rest) do
        <<",", rest::binary>> ->
          parse_array_items(skip_ws(rest), depth, ptr, idx + 1, acc, paths, cfg)

        <<"]", rest::binary>> ->
          {:ok, Enum.reverse(acc), rest, paths}

        _ ->
          {:error, :malformed_json}
      end
    end
  end

  # -- Strict RFC 8259 string parser (with surrogate validation & binary slicing) -

  defp parse_string(bin, acc), do: scan_string(bin, bin, 0, acc)

  defp scan_string(<<"\"", rest::binary>>, start, len, []),
    do: {:ok, binary_part(start, 0, len), rest}

  defp scan_string(<<"\"", rest::binary>>, start, len, acc) do
    tail = if len > 0, do: [binary_part(start, 0, len) | acc], else: acc
    {:ok, tail |> Enum.reverse() |> IO.iodata_to_binary(), rest}
  end

  defp scan_string(<<"\\", rest::binary>>, start, len, acc) do
    acc = if len > 0, do: [binary_part(start, 0, len) | acc], else: acc
    parse_escape(rest, acc)
  end

  defp scan_string(<<c, _::binary>>, _start, _len, _acc) when c < 0x20,
    do: {:error, :malformed_json}

  defp scan_string(<<c, rest::binary>>, start, len, acc) when c < 0x80,
    do: scan_string(rest, start, len + 1, acc)

  defp scan_string(<<c::utf8, rest::binary>>, start, len, acc),
    do: scan_string(rest, start, len + utf8_byte_size(c), acc)

  defp scan_string(<<>>, _start, _len, _acc), do: {:error, :malformed_json}
  defp scan_string(_other, _start, _len, _acc), do: {:error, :invalid_utf8_or_surrogate}

  defp utf8_byte_size(c) when c <= 0x7FF, do: 2
  defp utf8_byte_size(c) when c <= 0xFFFF, do: 3
  defp utf8_byte_size(_c), do: 4

  defp parse_escape(<<"\"", rest::binary>>, acc), do: parse_string(rest, [?" | acc])
  defp parse_escape(<<"\\", rest::binary>>, acc), do: parse_string(rest, [?\\ | acc])
  defp parse_escape(<<"/", rest::binary>>, acc), do: parse_string(rest, [?/ | acc])
  defp parse_escape(<<"b", rest::binary>>, acc), do: parse_string(rest, [?\b | acc])
  defp parse_escape(<<"f", rest::binary>>, acc), do: parse_string(rest, [?\f | acc])
  defp parse_escape(<<"n", rest::binary>>, acc), do: parse_string(rest, [?\n | acc])
  defp parse_escape(<<"r", rest::binary>>, acc), do: parse_string(rest, [?\r | acc])
  defp parse_escape(<<"t", rest::binary>>, acc), do: parse_string(rest, [?\t | acc])

  defp parse_escape(<<"u", a, b, c, d, rest::binary>>, acc) do
    with {:ok, code} <- hex4(a, b, c, d) do
      cond do
        code in 0xD800..0xDBFF ->
          parse_low_surrogate(code, rest, acc)

        code in 0xDC00..0xDFFF ->
          {:error, :invalid_utf8_or_surrogate}

        true ->
          parse_string(rest, [<<code::utf8>> | acc])
      end
    end
  end

  defp parse_escape(_other, _acc), do: {:error, :malformed_json}

  defp parse_low_surrogate(high, <<"\\u", a, b, c, d, rest::binary>>, acc) do
    with {:ok, low} <- hex4(a, b, c, d) do
      if low in 0xDC00..0xDFFF do
        code = 0x10000 + (high - 0xD800) * 0x400 + (low - 0xDC00)
        parse_string(rest, [<<code::utf8>> | acc])
      else
        {:error, :invalid_utf8_or_surrogate}
      end
    end
  end

  defp parse_low_surrogate(_high, _rest, _acc), do: {:error, :invalid_utf8_or_surrogate}

  defp hex4(a, b, c, d) do
    if hex_digit?(a) and hex_digit?(b) and hex_digit?(c) and hex_digit?(d) do
      {:ok, String.to_integer(<<a, b, c, d>>, 16)}
    else
      {:error, :malformed_json}
    end
  end

  defp hex_digit?(c), do: c in ?0..?9 or c in ?a..?f or c in ?A..?F

  # -- Exact decimal number parser & normalizer (zero floats) ------------------

  defp parse_number(bin, ptr, paths, cfg) do
    start_size = byte_size(bin)

    with {:ok, neg?, rest} <- take_sign(bin),
         {:ok, int_digits, rest} <- take_int_part(rest),
         {:ok, frac_digits, rest} <- take_frac_part(rest),
         {:ok, exp_info, rest} <- take_exp_part(rest) do
      lexeme_len = start_size - byte_size(rest)

      with :ok <- check_number_len(lexeme_len, cfg.max_number_chars),
           {:ok, val, new_paths} <-
             normalize_decimal(neg?, int_digits, frac_digits, exp_info, ptr, paths, cfg) do
        {:ok, val, rest, new_paths}
      end
    end
  end

  defp take_sign(<<"-", rest::binary>>), do: {:ok, true, rest}
  defp take_sign(bin), do: {:ok, false, bin}

  defp take_int_part(<<"0", c, _::binary>>) when c in ?0..?9, do: {:error, :malformed_json}
  defp take_int_part(<<"0", rest::binary>>), do: {:ok, "0", rest}

  defp take_int_part(<<c, _::binary>> = bin) when c in ?1..?9 do
    {digits, rest} = take_digits(bin, 0)
    {:ok, digits, rest}
  end

  defp take_int_part(_), do: {:error, :malformed_json}

  defp take_frac_part(<<".", rest::binary>>) do
    case take_digits(rest, 0) do
      {"", _} -> {:error, :malformed_json}
      {digits, tail} -> {:ok, digits, tail}
    end
  end

  defp take_frac_part(bin), do: {:ok, "", bin}

  defp take_exp_part(<<e, rest::binary>>) when e in [?e, ?E] do
    {exp_neg?, rest} =
      case rest do
        <<"-", r::binary>> -> {true, r}
        <<"+", r::binary>> -> {false, r}
        r -> {false, r}
      end

    case take_digits(rest, 0) do
      {"", _} -> {:error, :malformed_json}
      {digits, tail} -> {:ok, {:exp, exp_neg?, digits}, tail}
    end
  end

  defp take_exp_part(bin), do: {:ok, :none, bin}

  defp take_digits(bin, count) do
    case bin do
      <<_::binary-size(^count), c, _::binary>> when c in ?0..?9 ->
        take_digits(bin, count + 1)

      _ ->
        {binary_part(bin, 0, count), binary_part(bin, count, byte_size(bin) - count)}
    end
  end

  defp check_number_len(len, max_len) when len > max_len, do: {:error, :number_out_of_bounds}
  defp check_number_len(_len, _max_len), do: :ok

  defp resolve_raw_exp(:none), do: {:ok, 0}

  defp resolve_raw_exp({:exp, exp_neg?, digits}) do
    trimmed = strip_leading_zeros(digits)

    cond do
      trimmed == "" ->
        {:ok, 0}

      # Raw lexeme is already capped at 128 chars, so frac_digits/trailing_zeros
      # can shift raw_exp by at most ±127. Any raw exponent >= 100_000 cannot
      # normalize back into [-1000, +1000].
      byte_size(trimmed) > 5 ->
        {:error, :number_out_of_bounds}

      true ->
        val = String.to_integer(trimmed)
        signed = if exp_neg?, do: -val, else: val
        {:ok, signed}
    end
  end

  defp normalize_decimal(neg?, int_digits, frac_digits, exp_info, ptr, paths, cfg) do
    stripped_leading = strip_leading_zeros(int_digits <> frac_digits)

    if stripped_leading == "" do
      # Zero folds before exponent normalization so e.g. `0e5000` (within the
      # 128-char lexeme cap) normalizes consistently to bare integer `0`.
      {:ok, 0, paths}
    else
      normalize_nonzero_decimal(neg?, stripped_leading, frac_digits, exp_info, ptr, paths, cfg)
    end
  end

  defp normalize_nonzero_decimal(neg?, stripped_leading, frac_digits, exp_info, ptr, paths, cfg) do
    sig = strip_trailing_zeros(stripped_leading)
    trailing_zeros = byte_size(stripped_leading) - byte_size(sig)

    with :ok <- check_sig_digits(sig, cfg.max_significant_digits),
         {:ok, raw_exp} <- resolve_raw_exp(exp_info),
         norm_exp = raw_exp - byte_size(frac_digits) + trailing_zeros,
         :ok <- check_norm_exp(norm_exp) do
      emit_normalized_number(neg?, sig, norm_exp, ptr, paths)
    end
  end

  defp check_norm_exp(norm_exp) when norm_exp < @min_exponent or norm_exp > @max_exponent,
    do: {:error, :number_out_of_bounds}

  defp check_norm_exp(_norm_exp), do: :ok

  defp check_sig_digits(sig, max_sig) when byte_size(sig) > max_sig,
    do: {:error, :number_out_of_bounds}

  defp check_sig_digits(_sig, _max_sig), do: :ok

  defp emit_normalized_number(neg?, sig, norm_exp, ptr, paths) do
    case maybe_safe_integer(neg?, sig, norm_exp) do
      {:ok, int_val} ->
        {:ok, int_val, paths}

      :not_safe_int ->
        sign = if neg?, do: "-", else: ""
        normal = sign <> sig <> "e" <> Integer.to_string(norm_exp)
        {:ok, normal, [ptr | paths]}
    end
  end

  defp maybe_safe_integer(neg?, sig, norm_exp)
       when norm_exp >= 0 and byte_size(sig) + norm_exp <= 16 do
    int_val = String.to_integer(sig) * pow10(norm_exp)
    signed = if neg?, do: -int_val, else: int_val

    if signed >= -@max_safe_int and signed <= @max_safe_int do
      {:ok, signed}
    else
      :not_safe_int
    end
  end

  defp maybe_safe_integer(_neg?, _sig, _norm_exp), do: :not_safe_int

  defp pow10(0), do: 1
  defp pow10(n) when n > 0, do: Integer.pow(10, n)

  defp strip_leading_zeros(<<"0", rest::binary>>), do: strip_leading_zeros(rest)
  defp strip_leading_zeros(bin), do: bin

  defp strip_trailing_zeros(bin) do
    len = byte_size(bin)
    trimmed_len = trailing_non_zero_len(bin, len)
    binary_part(bin, 0, trimmed_len)
  end

  defp trailing_non_zero_len(_bin, 0), do: 0

  defp trailing_non_zero_len(bin, len) do
    if :binary.at(bin, len - 1) == ?0 do
      trailing_non_zero_len(bin, len - 1)
    else
      len
    end
  end

  # ---------------------------------------------------------------------------
  # Anthropic non-streaming JSON message raw-slice extractor
  # ---------------------------------------------------------------------------

  defp parse_outer_message_root(<<>>, _orig), do: :partial

  defp parse_outer_message_root(<<"{", rest::binary>>, orig) do
    parse_outer_top_object(skip_ws(rest), orig, %{}, %{})
  end

  defp parse_outer_message_root(_other, _orig), do: :error

  defp parse_outer_top_object(<<>>, _orig, _acc, _raw_inputs), do: :partial

  defp parse_outer_top_object(<<"}", rest::binary>>, _orig, acc, raw_inputs),
    do: {:ok, acc, raw_inputs, rest}

  defp parse_outer_top_object(<<"\"", rest::binary>>, orig, acc, raw_inputs) do
    with {:ok, key, rest} <- parse_lenient_string(rest, []),
         {:ok, rest} <- expect_outer_colon(skip_ws(rest)),
         {:ok, val, raw_inputs, rest} <-
           parse_outer_top_member(key, skip_ws(rest), orig, raw_inputs) do
      acc = Map.put(acc, key, val)

      case skip_ws(rest) do
        <<>> -> :partial
        <<",", rest::binary>> -> parse_outer_top_object(skip_ws(rest), orig, acc, raw_inputs)
        <<"}", rest::binary>> -> {:ok, acc, raw_inputs, rest}
        _ -> :error
      end
    end
  end

  defp parse_outer_top_object(_other, _orig, _acc, _raw_inputs), do: :error

  defp parse_outer_top_member("content", <<"[", rest::binary>>, orig, _raw_inputs) do
    parse_content_array(skip_ws(rest), orig, 0, [], %{})
  end

  defp parse_outer_top_member(_key, bin, _orig, raw_inputs) do
    with {:ok, val, rest} <- parse_outer_value(bin, 0) do
      {:ok, val, raw_inputs, rest}
    end
  end

  defp parse_content_array(<<>>, _orig, _idx, _acc, _raw_inputs), do: :partial

  defp parse_content_array(<<"]", rest::binary>>, _orig, _idx, acc, raw_inputs),
    do: {:ok, Enum.reverse(acc), raw_inputs, rest}

  defp parse_content_array(bin, orig, idx, acc, raw_inputs) do
    with {:ok, item, raw_inputs, rest} <- parse_content_item(bin, orig, idx, raw_inputs) do
      acc = [item | acc]

      case skip_ws(rest) do
        <<>> ->
          :partial

        <<",", rest::binary>> ->
          parse_content_array(skip_ws(rest), orig, idx + 1, acc, raw_inputs)

        <<"]", rest::binary>> ->
          {:ok, Enum.reverse(acc), raw_inputs, rest}

        _ ->
          :error
      end
    end
  end

  defp parse_content_item(<<"{", rest::binary>>, orig, idx, raw_inputs) do
    with {:ok, block, raw_input, rest} <- parse_content_block(skip_ws(rest), orig, %{}, :missing) do
      raw_inputs =
        if Map.get(block, "type") == "tool_use" do
          Map.put(raw_inputs, idx, raw_input)
        else
          raw_inputs
        end

      {:ok, block, raw_inputs, rest}
    end
  end

  defp parse_content_item(bin, _orig, _idx, raw_inputs) do
    with {:ok, val, rest} <- parse_outer_value(bin, 0) do
      {:ok, val, raw_inputs, rest}
    end
  end

  defp parse_content_block(<<>>, _orig, _acc, _raw_input), do: :partial

  defp parse_content_block(<<"}", rest::binary>>, _orig, acc, raw_input),
    do: {:ok, acc, raw_input, rest}

  defp parse_content_block(<<"\"", rest::binary>>, orig, acc, raw_input) do
    with {:ok, key, rest} <- parse_lenient_string(rest, []),
         {:ok, rest} <- expect_outer_colon(skip_ws(rest)),
         {:ok, val, next_raw_input, rest} <-
           parse_content_block_member(key, skip_ws(rest), orig, raw_input) do
      acc = Map.put(acc, key, val)

      case skip_ws(rest) do
        <<>> ->
          :partial

        <<",", rest::binary>> ->
          parse_content_block(skip_ws(rest), orig, acc, next_raw_input)

        <<"}", rest::binary>> ->
          {:ok, acc, next_raw_input, rest}

        _ ->
          :error
      end
    end
  end

  defp parse_content_block(_other, _orig, _acc, _raw_input), do: :error

  # Preserve the exact raw JSON slice of `"input"` on content blocks without
  # evaluating numbers through float64 or enforcing depth <= 128 on the outer
  # message parse; `ToolUseIntent` + `ToolArgsDecode` inspect the exact bytes.
  defp parse_content_block_member("input", bin, orig, _prev_raw) do
    start_offset = byte_size(orig) - byte_size(bin)

    with {:ok, rest} <- skip_raw_json_value(bin, 0) do
      end_offset = byte_size(orig) - byte_size(rest)
      slice = binary_part(orig, start_offset, end_offset - start_offset)
      {:ok, {:raw_json_slice, slice}, {:present, slice}, rest}
    end
  end

  defp parse_content_block_member(_key, bin, _orig, raw_input) do
    with {:ok, val, rest} <- parse_outer_value(bin, 0) do
      {:ok, val, raw_input, rest}
    end
  end

  defp expect_outer_colon(<<>>), do: :partial
  defp expect_outer_colon(<<":", rest::binary>>), do: {:ok, rest}
  defp expect_outer_colon(_), do: :error

  defp parse_outer_value(<<>>, _depth), do: :partial

  defp parse_outer_value(_bin, depth) when depth > @max_raw_skip_depth, do: :error

  defp parse_outer_value(<<"{", rest::binary>>, depth),
    do: parse_outer_object(skip_ws(rest), depth + 1, %{})

  defp parse_outer_value(<<"[", rest::binary>>, depth),
    do: parse_outer_array(skip_ws(rest), depth + 1, [])

  defp parse_outer_value(<<"\"", rest::binary>>, _depth),
    do: parse_lenient_string(rest, [])

  defp parse_outer_value(<<"true", rest::binary>>, _depth), do: {:ok, true, rest}
  defp parse_outer_value(<<"false", rest::binary>>, _depth), do: {:ok, false, rest}
  defp parse_outer_value(<<"null", rest::binary>>, _depth), do: {:ok, nil, rest}

  defp parse_outer_value(<<c, _::binary>> = bin, _depth) when c in [?t, ?f, ?n] do
    if literal_prefix?(bin), do: :partial, else: :error
  end

  defp parse_outer_value(<<c, _::binary>> = bin, _depth)
       when c == ?- or (c >= ?0 and c <= ?9) do
    parse_outer_number(bin)
  end

  defp parse_outer_value(_other, _depth), do: :error

  defp literal_prefix?(bin) do
    Enum.any?(["true", "false", "null"], &String.starts_with?(&1, bin))
  end

  defp parse_outer_object(<<>>, _depth, _acc), do: :partial
  defp parse_outer_object(<<"}", rest::binary>>, _depth, acc), do: {:ok, acc, rest}

  defp parse_outer_object(<<"\"", rest::binary>>, depth, acc) do
    with {:ok, key, rest} <- parse_lenient_string(rest, []),
         {:ok, rest} <- expect_outer_colon(skip_ws(rest)),
         {:ok, val, rest} <- parse_outer_value(skip_ws(rest), depth) do
      acc = Map.put(acc, key, val)

      case skip_ws(rest) do
        <<>> -> :partial
        <<",", rest::binary>> -> parse_outer_object(skip_ws(rest), depth, acc)
        <<"}", rest::binary>> -> {:ok, acc, rest}
        _ -> :error
      end
    end
  end

  defp parse_outer_object(_other, _depth, _acc), do: :error

  defp parse_outer_array(<<>>, _depth, _acc), do: :partial
  defp parse_outer_array(<<"]", rest::binary>>, _depth, acc), do: {:ok, Enum.reverse(acc), rest}

  defp parse_outer_array(bin, depth, acc) do
    with {:ok, val, rest} <- parse_outer_value(bin, depth) do
      acc = [val | acc]

      case skip_ws(rest) do
        <<>> -> :partial
        <<",", rest::binary>> -> parse_outer_array(skip_ws(rest), depth, acc)
        <<"]", rest::binary>> -> {:ok, Enum.reverse(acc), rest}
        _ -> :error
      end
    end
  end

  defp parse_outer_number(bin) do
    case skip_raw_number(bin) do
      {:ok, rest} ->
        len = byte_size(bin) - byte_size(rest)
        lexeme = binary_part(bin, 0, len)

        case JSON.decode(lexeme) do
          {:ok, num} -> {:ok, num, rest}
          _ -> {:ok, {:raw_json_slice, lexeme}, rest}
        end

      other ->
        other
    end
  end

  defp parse_lenient_string(bin, acc), do: scan_lenient_string(bin, bin, 0, acc)

  defp scan_lenient_string(<<>>, _start, _len, _acc), do: :partial

  defp scan_lenient_string(<<"\"", rest::binary>>, start, len, []),
    do: {:ok, binary_part(start, 0, len), rest}

  defp scan_lenient_string(<<"\"", rest::binary>>, start, len, acc) do
    tail = if len > 0, do: [binary_part(start, 0, len) | acc], else: acc
    {:ok, tail |> Enum.reverse() |> IO.iodata_to_binary(), rest}
  end

  defp scan_lenient_string(<<"\\", rest::binary>>, start, len, acc) do
    acc = if len > 0, do: [binary_part(start, 0, len) | acc], else: acc
    parse_lenient_escape(rest, acc)
  end

  defp scan_lenient_string(<<c, _::binary>>, _start, _len, _acc) when c < 0x20, do: :error

  defp scan_lenient_string(<<c, rest::binary>>, start, len, acc) when c < 0x80,
    do: scan_lenient_string(rest, start, len + 1, acc)

  defp scan_lenient_string(<<c::utf8, rest::binary>>, start, len, acc),
    do: scan_lenient_string(rest, start, len + utf8_byte_size(c), acc)

  defp scan_lenient_string(_other, _start, _len, _acc), do: :error

  defp parse_lenient_escape(<<>>, _acc), do: :partial

  defp parse_lenient_escape(<<"\"", rest::binary>>, acc),
    do: parse_lenient_string(rest, [?" | acc])

  defp parse_lenient_escape(<<"\\", rest::binary>>, acc),
    do: parse_lenient_string(rest, [?\\ | acc])

  defp parse_lenient_escape(<<"/", rest::binary>>, acc),
    do: parse_lenient_string(rest, [?/ | acc])

  defp parse_lenient_escape(<<"b", rest::binary>>, acc),
    do: parse_lenient_string(rest, [?\b | acc])

  defp parse_lenient_escape(<<"f", rest::binary>>, acc),
    do: parse_lenient_string(rest, [?\f | acc])

  defp parse_lenient_escape(<<"n", rest::binary>>, acc),
    do: parse_lenient_string(rest, [?\n | acc])

  defp parse_lenient_escape(<<"r", rest::binary>>, acc),
    do: parse_lenient_string(rest, [?\r | acc])

  defp parse_lenient_escape(<<"t", rest::binary>>, acc),
    do: parse_lenient_string(rest, [?\t | acc])

  defp parse_lenient_escape(<<"u", a, b, c, d, rest::binary>>, acc) do
    case hex4(a, b, c, d) do
      {:ok, code} when code in 0xD800..0xDBFF ->
        parse_lenient_surrogate(code, rest, acc)

      {:ok, code} when code in 0xDC00..0xDFFF ->
        :error

      {:ok, code} ->
        parse_lenient_string(rest, [<<code::utf8>> | acc])

      _ ->
        :error
    end
  end

  defp parse_lenient_escape(<<"u", rest::binary>>, _acc) when byte_size(rest) < 4 do
    if Enum.all?(:binary.bin_to_list(rest), &hex_digit?/1), do: :partial, else: :error
  end

  defp parse_lenient_escape(_other, _acc), do: :error

  defp parse_lenient_surrogate(high, <<"\\u", a, b, c, d, rest::binary>>, acc) do
    case hex4(a, b, c, d) do
      {:ok, low} when low in 0xDC00..0xDFFF ->
        code = 0x10000 + (high - 0xD800) * 0x400 + (low - 0xDC00)
        parse_lenient_string(rest, [<<code::utf8>> | acc])

      _ ->
        :error
    end
  end

  defp parse_lenient_surrogate(_high, <<>>, _acc), do: :partial
  defp parse_lenient_surrogate(_high, <<"\\">>, _acc), do: :partial
  defp parse_lenient_surrogate(_high, <<"\\u">>, _acc), do: :partial

  defp parse_lenient_surrogate(_high, <<"\\u", rest::binary>>, _acc) when byte_size(rest) < 4 do
    if Enum.all?(:binary.bin_to_list(rest), &hex_digit?/1), do: :partial, else: :error
  end

  defp parse_lenient_surrogate(_high, _other, _acc), do: :error

  # Balanced raw JSON value skipper used for `content[i].input` so raw wire
  # slices survive 1E400, 1e1001, duplicate keys, 129+ depth, and even lone
  # surrogates inside `input` and get handed straight to `ToolArgsDecode`.
  defp skip_raw_json_value(<<>>, _depth), do: :partial
  defp skip_raw_json_value(_bin, depth) when depth > @max_raw_skip_depth, do: :error

  defp skip_raw_json_value(<<"{", rest::binary>>, depth),
    do: skip_raw_object(skip_ws(rest), depth + 1)

  defp skip_raw_json_value(<<"[", rest::binary>>, depth),
    do: skip_raw_array(skip_ws(rest), depth + 1)

  defp skip_raw_json_value(<<"\"", rest::binary>>, _depth),
    do: skip_raw_string(rest)

  defp skip_raw_json_value(<<"true", rest::binary>>, _depth), do: {:ok, rest}
  defp skip_raw_json_value(<<"false", rest::binary>>, _depth), do: {:ok, rest}
  defp skip_raw_json_value(<<"null", rest::binary>>, _depth), do: {:ok, rest}

  defp skip_raw_json_value(<<c, _::binary>> = bin, _depth) when c in [?t, ?f, ?n] do
    if literal_prefix?(bin), do: :partial, else: :error
  end

  defp skip_raw_json_value(<<c, _::binary>> = bin, _depth)
       when c == ?- or (c >= ?0 and c <= ?9),
       do: skip_raw_number(bin)

  defp skip_raw_json_value(_other, _depth), do: :error

  defp skip_raw_object(<<>>, _depth), do: :partial
  defp skip_raw_object(<<"}", rest::binary>>, _depth), do: {:ok, rest}

  defp skip_raw_object(<<"\"", rest::binary>>, depth) do
    with {:ok, rest} <- skip_raw_string(rest),
         {:ok, rest} <- expect_outer_colon(skip_ws(rest)),
         {:ok, rest} <- skip_raw_json_value(skip_ws(rest), depth) do
      case skip_ws(rest) do
        <<>> -> :partial
        <<",", rest::binary>> -> skip_raw_object(skip_ws(rest), depth)
        <<"}", rest::binary>> -> {:ok, rest}
        _ -> :error
      end
    end
  end

  defp skip_raw_object(_other, _depth), do: :error

  defp skip_raw_array(<<>>, _depth), do: :partial
  defp skip_raw_array(<<"]", rest::binary>>, _depth), do: {:ok, rest}

  defp skip_raw_array(bin, depth) do
    with {:ok, rest} <- skip_raw_json_value(bin, depth) do
      case skip_ws(rest) do
        <<>> -> :partial
        <<",", rest::binary>> -> skip_raw_array(skip_ws(rest), depth)
        <<"]", rest::binary>> -> {:ok, rest}
        _ -> :error
      end
    end
  end

  defp skip_raw_string(<<>>), do: :partial
  defp skip_raw_string(<<"\"", rest::binary>>), do: {:ok, rest}
  defp skip_raw_string(<<"\\", rest::binary>>), do: skip_raw_escape(rest)
  defp skip_raw_string(<<c, _::binary>>) when c < 0x20, do: :error
  defp skip_raw_string(<<c, rest::binary>>) when c < 0x80, do: skip_raw_string(rest)
  defp skip_raw_string(<<_c::utf8, rest::binary>>), do: skip_raw_string(rest)
  defp skip_raw_string(_other), do: :error

  defp skip_raw_escape(<<>>), do: :partial

  defp skip_raw_escape(<<esc, rest::binary>>) when esc in ~c'"\\/bfnrt',
    do: skip_raw_string(rest)

  defp skip_raw_escape(<<"u", a, b, c, d, rest::binary>>) do
    if hex_digit?(a) and hex_digit?(b) and hex_digit?(c) and hex_digit?(d) do
      skip_raw_string(rest)
    else
      :error
    end
  end

  defp skip_raw_escape(<<"u", rest::binary>>) when byte_size(rest) < 4 do
    if Enum.all?(:binary.bin_to_list(rest), &hex_digit?/1), do: :partial, else: :error
  end

  defp skip_raw_escape(_other), do: :error

  defp skip_raw_number(bin) do
    rest =
      case bin do
        <<"-", r::binary>> -> r
        r -> r
      end

    with {:ok, rest} <- skip_raw_int(rest),
         {:ok, rest} <- skip_raw_frac(rest),
         {:ok, rest} <- skip_raw_exp(rest) do
      # A bare number at EOF inside an object/array will still wait for `,`/`}`/`]`.
      {:ok, rest}
    end
  end

  defp skip_raw_int(<<>>), do: :partial
  defp skip_raw_int(<<"0", c, _::binary>>) when c in ?0..?9, do: :error
  defp skip_raw_int(<<"0", rest::binary>>), do: {:ok, rest}

  defp skip_raw_int(<<c, _::binary>> = bin) when c in ?1..?9 do
    {_digits, rest} = take_digits(bin, 0)
    {:ok, rest}
  end

  defp skip_raw_int(_), do: :error

  defp skip_raw_frac(<<".">>), do: :partial

  defp skip_raw_frac(<<".", rest::binary>>) do
    case take_digits(rest, 0) do
      {"", _} -> :error
      {_digits, tail} -> {:ok, tail}
    end
  end

  defp skip_raw_frac(bin), do: {:ok, bin}

  defp skip_raw_exp(<<e>>) when e in [?e, ?E], do: :partial
  defp skip_raw_exp(<<e, sign>>) when e in [?e, ?E] and sign in [?+, ?-], do: :partial

  defp skip_raw_exp(<<e, rest::binary>>) when e in [?e, ?E] do
    rest =
      case rest do
        <<sign, r::binary>> when sign in [?+, ?-] -> r
        r -> r
      end

    case take_digits(rest, 0) do
      {"", _} -> :error
      {_digits, tail} -> {:ok, tail}
    end
  end

  defp skip_raw_exp(bin), do: {:ok, bin}
end
