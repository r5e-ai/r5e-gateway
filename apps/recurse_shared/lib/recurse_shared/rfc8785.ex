defmodule Recurse.Shared.Rfc8785 do
  @moduledoc """
  Full RFC 8785 JSON Canonicalization Scheme (JCS) encoder and strict raw-JSON
  canonicalizer for untrusted / arbitrary JSON payloads (such as LLM tool-call
  arguments hashed into `ToolUseIntent.tool_args_hash`).

  Unlike `Recurse.Shared.Jcs` (Phase-1 integer-only encoder for internal
  attestations) and `RecurseVerify.Canonical` (Core Provenance v2 integer-only
  profile), this module safely encodes arbitrary JSON values including all
  finite IEEE-754 binary64 floating-point numbers, astral Unicode keys, and
  64-bit integers — and returns tagged `{:ok, binary()} | {:error, term()}`
  results without raising on malformed or uncanonicalizable inputs.

  ## Normative Rules

    * **Strings (RFC 8785 §3.2.2.2)** — UTF-8 validated; `"`, `\\`, and
      control characters `\\b`, `\\t`, `\\n`, `\\f`, `\\r` use their short
      escape forms; all other control bytes `0x00..0x1F` use lowercase
      `\\u00xx`; solidus `/` and all other Unicode scalar values pass through
      verbatim as UTF-8. Invalid UTF-8 returns `{:error, :invalid_utf8}`.
    * **Numbers — IEEE-754 Floats (RFC 8785 §3.2.2.3 / ECMA-262 §6.1.6.1.20)**
      — Finite floats are serialized using ECMAScript `Number::toString(x, 10)`
      over the shortest round-trip decimal significand (Ryu via
      `:erlang.float_to_binary(f, [:short])` formatted strictly per ECMA-262
      rules 5–9): `-0.0` → `"0"`, `1.0` → `"1"`, `1e20` → `"100000000000000000000"`,
      `1e21` → `"1e+21"`, `1e-6` → `"0.000001"`, `1e-7` → `"1e-7"`.
    * **Numbers — Integers beyond `±(2^53 - 1)` (documented extension)** —
      Integers within `-(2^53 - 1)..(2^53 - 1)` serialize identically to
      ECMAScript `Number::toString`. Integers outside `±(2^53 - 1)` (such as
      64-bit database/Snowflake IDs `9223372036854775807` vs
      `9223372036854775806`) are serialized verbatim as exact base-10 decimal
      via `Integer.to_string/1` rather than being lossily coerced to binary64,
      preventing silent hash collisions on large integer IDs while keeping
      `100000000000000000000` identical to `1e20`.
    * **Object Key Sorting (RFC 8785 §3.2.3)** — Object member names are sorted
      lexicographically by UTF-16 code units (big-endian unsigned 16-bit code
      unit order via `:unicode.characters_to_binary(k, :utf8, {:utf16, :big})`),
      so supplementary-plane characters (surrogates `0xD800..0xDFFF`) sort
      before BMP code points `0xE000..0xFFFF`.
    * **Duplicate Object Keys (documented rule)** — `canonicalize_json/2`
      decodes raw JSON in a single pass with `:json.decode/3` and rejects any
      object containing duplicate member names at any nesting depth with
      `{:error, {:duplicate_key, key}}` (RFC 8785 §3.2.3). Callers on the
      request path (such as `ToolUseIntent.new/1`) fall back to hashing the
      exact raw wire bytes so duplicate-key payloads never alias single-key
      payloads in caches or allowlists.
    * **Bounds** — `canonicalize_json/2` enforces `:max_bytes` (default 1 MiB)
      and both functions enforce `:max_depth` (default 128) so pathological
      inputs return `{:error, ...}` without raising or exhausting memory.
  """

  @default_max_bytes 1_048_576
  @default_max_depth 128

  @doc """
  Default maximum raw JSON byte size admitted by `canonicalize_json/2`.
  """
  @spec default_max_bytes() :: pos_integer()
  def default_max_bytes, do: @default_max_bytes

  @doc """
  Canonicalize an already-decoded Elixir term into RFC 8785 JCS bytes.

  Never raises on unsupported types, invalid UTF-8, key collisions, or
  excessive nesting depth; returns `{:ok, binary()}` or `{:error, reason}`.
  """
  @spec encode(term(), keyword()) :: {:ok, binary()} | {:error, term()}
  def encode(value, opts \\ []) do
    max_depth = Keyword.get(opts, :max_depth, @default_max_depth)

    try do
      {:ok, IO.iodata_to_binary(encode_value(value, max_depth))}
    catch
      :throw, {:jcs_error, reason} -> {:error, reason}
    end
  end

  @doc """
  Raising variant of `encode/2`.
  """
  @spec encode!(term(), keyword()) :: binary()
  def encode!(value, opts \\ []) do
    case encode(value, opts) do
      {:ok, bytes} -> bytes
      {:error, reason} -> raise ArgumentError, "RFC 8785 encode failed: #{inspect(reason)}"
    end
  end

  @doc """
  Parse raw JSON bytes strictly (rejecting duplicate object keys, invalid JSON,
  number overflow, and payloads exceeding `:max_bytes`) and return their
  RFC 8785 canonical byte representation.

  Never raises on arbitrary binary input.
  """
  @spec canonicalize_json(binary(), keyword()) :: {:ok, binary()} | {:error, term()}
  def canonicalize_json(raw_json, opts \\ [])

  def canonicalize_json(raw_json, opts) when is_binary(raw_json) do
    max_bytes = Keyword.get(opts, :max_bytes, @default_max_bytes)

    if byte_size(raw_json) > max_bytes do
      {:error, :payload_too_large}
    else
      with {:ok, decoded} <- decode_strict(raw_json) do
        encode(decoded, opts)
      end
    end
  end

  def canonicalize_json(_other, _opts), do: {:error, :not_binary}

  @doc """
  Format a finite IEEE-754 binary64 float per RFC 8785 §3.2.2.3
  (ECMA-262 `Number::toString(x, 10)`).
  """
  @spec format_float(float()) :: binary()
  def format_float(f) when is_float(f) do
    cond do
      f == 0.0 -> "0"
      f < 0.0 -> "-" <> format_positive_float(-f)
      true -> format_positive_float(f)
    end
  end

  # ---------------------------------------------------------------------------
  # Strict JSON decode with duplicate-key detection
  # ---------------------------------------------------------------------------

  defp decode_strict(raw_json) do
    decoders = %{
      null: nil,
      object_start: fn _acc -> %{} end,
      object_push: fn key, val, acc ->
        if Map.has_key?(acc, key), do: throw({:duplicate_key, key})
        Map.put(acc, key, val)
      end,
      object_finish: fn acc, old_acc -> {acc, old_acc} end
    }

    try do
      case :json.decode(raw_json, :ok, decoders) do
        {value, :ok, ""} -> {:ok, value}
        {_value, :ok, _trailing} -> {:error, :trailing_bytes}
      end
    catch
      :throw, {:duplicate_key, key} -> {:error, {:duplicate_key, key}}
      :error, reason -> {:error, {:invalid_json, reason}}
    end
  end

  # ---------------------------------------------------------------------------
  # RFC 8785 value encoding
  # ---------------------------------------------------------------------------

  defp encode_value(_value, depth) when depth < 0, do: throw({:jcs_error, :max_depth_exceeded})
  defp encode_value(nil, _depth), do: "null"
  defp encode_value(true, _depth), do: "true"
  defp encode_value(false, _depth), do: "false"
  defp encode_value(int, _depth) when is_integer(int), do: Integer.to_string(int)
  defp encode_value(float, _depth) when is_float(float), do: format_float(float)
  defp encode_value(bin, _depth) when is_binary(bin), do: encode_string(bin)

  defp encode_value(list, depth) when is_list(list) do
    next_depth = depth - 1
    items = Enum.map(list, &encode_value(&1, next_depth))
    ["[", Enum.intersperse(items, ","), "]"]
  end

  defp encode_value(%_{} = struct, _depth) do
    throw({:jcs_error, {:unsupported_struct, struct.__struct__}})
  end

  defp encode_value(map, depth) when is_map(map) do
    next_depth = depth - 1

    entries =
      map
      |> Enum.map(fn {k, v} ->
        key_str = normalize_key(k)
        {utf16_sort_key(key_str), key_str, v}
      end)
      |> Enum.sort_by(&elem(&1, 0))

    ensure_no_key_collision!(entries)

    pairs =
      Enum.map(entries, fn {_sort_key, key_str, v} ->
        [encode_string(key_str), ":", encode_value(v, next_depth)]
      end)

    ["{", Enum.intersperse(pairs, ","), "}"]
  end

  defp encode_value(other, _depth) do
    throw({:jcs_error, {:unsupported_type, other}})
  end

  defp normalize_key(k) when is_binary(k) do
    if String.valid?(k), do: k, else: throw({:jcs_error, :invalid_utf8})
  end

  defp normalize_key(k) when is_atom(k), do: Atom.to_string(k)
  defp normalize_key(other), do: throw({:jcs_error, {:invalid_object_key, other}})

  defp utf16_sort_key(key_str) do
    case :unicode.characters_to_binary(key_str, :utf8, {:utf16, :big}) do
      utf16 when is_binary(utf16) -> utf16
      _ -> throw({:jcs_error, :invalid_utf8})
    end
  end

  defp ensure_no_key_collision!([]), do: :ok
  defp ensure_no_key_collision!([_]), do: :ok

  defp ensure_no_key_collision!([{_s1, k, _v1}, {_s2, k, _v2} | _rest]) do
    throw({:jcs_error, {:duplicate_key, k}})
  end

  defp ensure_no_key_collision!([_ | rest]), do: ensure_no_key_collision!(rest)

  # ---------------------------------------------------------------------------
  # RFC 8785 §3.2.2.2 String escaping
  # ---------------------------------------------------------------------------

  defp encode_string(bin) do
    if String.valid?(bin) do
      [?", escape_bytes(bin), ?"]
    else
      throw({:jcs_error, :invalid_utf8})
    end
  end

  defp escape_bytes(bin), do: escape_scan(bin, bin, 0, 0, [])

  defp escape_scan(<<>>, orig, start, len, acc) do
    Enum.reverse([:binary.part(orig, start, len) | acc])
  end

  defp escape_scan(<<byte, rest::binary>>, orig, start, len, acc)
       when byte in [?", ?\\, 0x08, 0x09, 0x0A, 0x0C, 0x0D] or byte < 0x20 do
    chunk = if len > 0, do: [:binary.part(orig, start, len) | acc], else: acc
    next_start = start + len + 1
    escape_scan(rest, orig, next_start, 0, [escape_char(byte) | chunk])
  end

  defp escape_scan(<<_byte, rest::binary>>, orig, start, len, acc) do
    escape_scan(rest, orig, start, len + 1, acc)
  end

  defp escape_char(?"), do: "\\\""
  defp escape_char(?\\), do: "\\\\"
  defp escape_char(0x08), do: "\\b"
  defp escape_char(0x09), do: "\\t"
  defp escape_char(0x0A), do: "\\n"
  defp escape_char(0x0C), do: "\\f"
  defp escape_char(0x0D), do: "\\r"

  defp escape_char(byte) when byte < 0x20 do
    hex = byte |> Integer.to_string(16) |> String.downcase() |> String.pad_leading(4, "0")
    "\\u" <> hex
  end

  # ---------------------------------------------------------------------------
  # RFC 8785 §3.2.2.3 / ECMA-262 §6.1.6.1.20 Number::toString(x, 10)
  # ---------------------------------------------------------------------------

  defp format_positive_float(f) do
    short = :erlang.float_to_binary(f, [:short])
    {digits, n} = parse_ryu_short(short)
    k = byte_size(digits)

    cond do
      k <= n and n <= 21 ->
        digits <> String.duplicate("0", n - k)

      0 < n and n <= 21 ->
        <<head::binary-size(^n), tail::binary>> = digits
        head <> "." <> tail

      -6 < n and n <= 0 ->
        "0." <> String.duplicate("0", -n) <> digits

      k == 1 ->
        digits <> "e" <> format_exponent(n - 1)

      true ->
        <<head::binary-size(1), tail::binary>> = digits
        head <> "." <> tail <> "e" <> format_exponent(n - 1)
    end
  end

  defp format_exponent(exp) when exp >= 0, do: "+" <> Integer.to_string(exp)
  defp format_exponent(exp), do: Integer.to_string(exp)

  defp parse_ryu_short(bin) do
    {mantissa, exp} =
      case String.split(bin, "e", parts: 2) do
        [m, e] -> {m, String.to_integer(e)}
        [m] -> {m, 0}
      end

    {int_part, frac_part} =
      case String.split(mantissa, ".", parts: 2) do
        [i, f] -> {i, f}
        [i] -> {i, ""}
      end

    raw_digits = int_part <> frac_part
    trimmed_leading = String.trim_leading(raw_digits, "0")
    leading_zeros = byte_size(raw_digits) - byte_size(trimmed_leading)
    digits = String.trim_trailing(trimmed_leading, "0")
    n = byte_size(int_part) - leading_zeros + exp
    {digits, n}
  end
end
