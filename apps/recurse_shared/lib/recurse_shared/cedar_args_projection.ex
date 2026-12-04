defmodule Recurse.Shared.CedarArgsProjection do
  @moduledoc """
  Shared typed Cedar projection for decoded `r5e.args-decode/v1` tool arguments.

  Used by BOTH the live `Recurse.Gateway.LlmProxy.CedarToolUseGate` and the
  Admin Policy Simulator (`Recurse.Gateway.Admin.PolicySimulateHandler`) so live
  enforcement and simulation evaluate identical typed Cedar `Context` shapes.

  ## Projection Semantics

    * Whole-valued safe integers (not in `numberPaths`) project to Cedar `Long`
      (`%{"t" => "long", "v" => int}`), EXCEPT when an optional `tool_schema`
      declares `"number"` at that pointer and the integer fits Cedar's `Decimal`
      range (`-922_337_203_685_477..922_337_203_685_477`), in which case it
      projects to Cedar `Decimal` (`"<int>.0"`) so `500` and `500.5` compare
      cleanly.
    * `numberPaths` decimal strings (`<signed-coeff>e<exp>`) with 1–4 fractional
      digits inside Cedar's `Decimal` range (`-922337203685477.5808`..
      `922337203685477.5807`) project to Cedar `Decimal`.
    * `numberPaths` decimal strings outside Cedar's `Decimal` range or with >4
      fractional digits (e.g. GPS `37.7749295`, `1e400`, `2^64`) are NEVER
      rounded and NEVER emitted as user strings: they are omitted from the Cedar
      record slot and their RFC 6901 pointer is recorded in `uncomparable_paths`.
    * JSON `null` on object attributes is omitted from the Cedar record and
      recorded in `null_paths`. JSON `null` (or an uncomparable number) inside
      an array is recorded in `uncomparable_paths` and omits the enclosing array
      attribute without silently shifting array length.
    * User keys such as `"__entity"`, `"__extn"`, `"__expr"`, `"$r5e.num"` are
      emitted as plain inert typed record attributes (never Cedar JSON escapes).
  """

  alias Recurse.Shared.ToolArgsDecode

  @min_cedar_decimal_scaled -9_223_372_036_854_775_808
  @max_cedar_decimal_scaled 9_223_372_036_854_775_807
  @min_cedar_decimal_int -922_337_203_685_477
  @max_cedar_decimal_int 922_337_203_685_477

  @type typed_value :: %{required(String.t()) => term()}

  @type projection :: %{
          typed_tool_args: typed_value(),
          uncomparable_paths: [String.t()],
          null_paths: [String.t()]
        }

  @doc """
  Project a decoded `r5e.args-decode/v1` envelope into typed Cedar value IR +
  `uncomparable_paths` + `null_paths`.

  Options:
    * `:tool_schema` — optional JSON Schema map describing the tool's input.
  """
  @spec project(map(), keyword()) :: projection()
  def project(%{"profile" => "r5e.args-decode/v1", "value" => value} = envelope, opts \\ [])
      when is_map(value) do
    number_paths = MapSet.new(Map.get(envelope, "numberPaths", []))
    tool_schema = Keyword.get(opts, :tool_schema)

    {projected, acc} =
      project_object(value, "", tool_schema, number_paths, %{uncomparable: [], nulls: []})

    %{
      typed_tool_args: %{"t" => "record", "v" => projected},
      uncomparable_paths: acc.uncomparable |> Enum.uniq() |> Enum.sort(),
      null_paths: acc.nulls |> Enum.uniq() |> Enum.sort()
    }
  end

  @doc """
  Decode a raw Elixir map (such as `context["tool_args"]` in the Policy
  Simulator) under `r5e.args-decode/v1` and project it using `project/2`.
  """
  @spec project_term(map(), keyword()) ::
          {:ok, projection(), ToolArgsDecode.decoded()}
          | {:error, ToolArgsDecode.unreadable_reason(), String.t()}
  def project_term(args_map, opts \\ []) when is_map(args_map) do
    with {:ok, decoded} <- ToolArgsDecode.decode_term(args_map, opts) do
      {:ok, project(decoded.envelope, opts), decoded}
    end
  end

  # ---------------------------------------------------------------------------
  # Recursive typed projection
  # ---------------------------------------------------------------------------

  defp project_object(map, ptr, schema, number_paths, acc) do
    Enum.reduce(map, {%{}, acc}, fn {k, v}, {record_acc, path_acc} ->
      child_ptr = ptr <> "/" <> ToolArgsDecode.escape_json_pointer(k)
      child_schema = resolve_property_schema(schema, k)

      case project_value(v, child_ptr, child_schema, number_paths, path_acc, :object) do
        {:ok, typed_v, path_acc} ->
          {Map.put(record_acc, k, typed_v), path_acc}

        {:omit, path_acc} ->
          {record_acc, path_acc}
      end
    end)
  end

  defp project_value(nil, ptr, _schema, _number_paths, acc, :object) do
    {:omit, %{acc | nulls: [ptr | acc.nulls]}}
  end

  defp project_value(nil, ptr, _schema, _number_paths, acc, :array) do
    {:omit, %{acc | uncomparable: [ptr | acc.uncomparable]}}
  end

  defp project_value(b, _ptr, _schema, _number_paths, acc, _parent) when is_boolean(b) do
    {:ok, %{"t" => "bool", "v" => b}, acc}
  end

  defp project_value(n, _ptr, schema, _number_paths, acc, _parent) when is_integer(n) do
    if schema_number_type?(schema) and n >= @min_cedar_decimal_int and n <= @max_cedar_decimal_int do
      {:ok, %{"t" => "decimal", "v" => Integer.to_string(n) <> ".0"}, acc}
    else
      {:ok, %{"t" => "long", "v" => n}, acc}
    end
  end

  defp project_value(s, ptr, _schema, number_paths, acc, _parent) when is_binary(s) do
    if MapSet.member?(number_paths, ptr) do
      case normal_decimal_to_cedar_decimal(s) do
        {:ok, decimal_str} ->
          {:ok, %{"t" => "decimal", "v" => decimal_str}, acc}

        :uncomparable ->
          {:omit, %{acc | uncomparable: [ptr | acc.uncomparable]}}
      end
    else
      {:ok, %{"t" => "string", "v" => s}, acc}
    end
  end

  defp project_value(map, ptr, schema, number_paths, acc, _parent) when is_map(map) do
    {projected, acc} = project_object(map, ptr, schema, number_paths, acc)
    {:ok, %{"t" => "record", "v" => projected}, acc}
  end

  defp project_value(list, ptr, schema, number_paths, acc, _parent) when is_list(list) do
    {items_rev, any_omitted?, acc} =
      list
      |> Enum.with_index()
      |> Enum.reduce({[], false, acc}, fn {item, idx}, {items_acc, omitted?, path_acc} ->
        child_ptr = ptr <> "/" <> Integer.to_string(idx)
        item_schema = resolve_item_schema(schema, idx)

        case project_value(item, child_ptr, item_schema, number_paths, path_acc, :array) do
          {:ok, typed_item, path_acc} ->
            {[typed_item | items_acc], omitted?, path_acc}

          {:omit, path_acc} ->
            {items_acc, true, path_acc}
        end
      end)

    if any_omitted? do
      # Never silently shift array length when an element is null or uncomparable.
      {:omit, acc}
    else
      {:ok, %{"t" => "set", "v" => Enum.reverse(items_rev)}, acc}
    end
  end

  # ---------------------------------------------------------------------------
  # Cedar Decimal conversion (pure integer math, exact 1..4 frac digits)
  # ---------------------------------------------------------------------------

  defp normal_decimal_to_cedar_decimal(str) do
    with [coeff_str, exp_str] <- String.split(str, "e", parts: 2),
         {coeff, ""} <- Integer.parse(coeff_str),
         {exp, ""} <- Integer.parse(exp_str),
         true <- exp in -4..-1,
         scaled <- coeff * Integer.pow(10, exp + 4),
         true <- scaled >= @min_cedar_decimal_scaled and scaled <= @max_cedar_decimal_scaled do
      {:ok, format_fixed_decimal(coeff, -exp)}
    else
      _ -> :uncomparable
    end
  end

  defp format_fixed_decimal(coeff, frac_digits) when frac_digits in 1..4 do
    sign = if coeff < 0, do: "-", else: ""
    digits = coeff |> abs() |> Integer.to_string()
    padded = String.pad_leading(digits, frac_digits + 1, "0")
    split_at = byte_size(padded) - frac_digits
    int_part = binary_part(padded, 0, split_at)
    frac_part = binary_part(padded, split_at, frac_digits)
    sign <> int_part <> "." <> frac_part
  end

  # ---------------------------------------------------------------------------
  # JSON Schema lookup helpers
  # ---------------------------------------------------------------------------

  defp resolve_property_schema(%{"properties" => props}, key) when is_map(props) do
    case Map.fetch(props, key) do
      {:ok, prop_schema} when is_map(prop_schema) -> prop_schema
      _ -> nil
    end
  end

  defp resolve_property_schema(%{"additionalProperties" => add}, _key) when is_map(add), do: add
  defp resolve_property_schema(_, _), do: nil

  defp resolve_item_schema(%{"prefixItems" => prefix_items}, idx) when is_list(prefix_items) do
    Enum.at(prefix_items, idx)
  end

  defp resolve_item_schema(%{"items" => item_schema}, _idx) when is_map(item_schema),
    do: item_schema

  defp resolve_item_schema(_, _), do: nil

  defp schema_number_type?(%{"type" => "number"}), do: true

  defp schema_number_type?(%{"type" => types}) when is_list(types),
    do: "number" in types and "integer" not in types

  defp schema_number_type?(%{"anyOf" => branches}) when is_list(branches),
    do: Enum.any?(branches, &schema_number_type?/1)

  defp schema_number_type?(%{"oneOf" => branches}) when is_list(branches),
    do: Enum.any?(branches, &schema_number_type?/1)

  defp schema_number_type?(_), do: false
end
