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
      rounded and NEVER emitted as user strings: they remain PRESENT in the
      Cedar record/set as an uncomparable placeholder record
      (`%{"t" => "uncomparable"}`, built as `{"__r5e_uncomparable": true}` in
      Cedar — neither a number nor a string) and their RFC 6901 pointer is
      recorded in `uncomparable_paths`. That keeps `has`-guarded `forbid`
      predicates on that attribute from silently bypassing via omission while
      leaving unrelated tools (e.g. `Read` with GPS coordinates) unaffected.
    * JSON `null` on object attributes is omitted from the Cedar record and
      recorded in `null_paths`. JSON `null` inside an array is projected as the
      uncomparable placeholder record (`%{"t" => "uncomparable"}`) and recorded
      in `uncomparable_paths`, preserving array length and sibling elements.
    * User keys such as `"__entity"`, `"__extn"`, `"__expr"`, `"$r5e.num"` are
      emitted as plain inert typed record attributes (never Cedar JSON escapes).
  """

  alias Recurse.Shared.ToolArgsDecode

  @min_cedar_decimal_scaled -9_223_372_036_854_775_808
  @max_cedar_decimal_scaled 9_223_372_036_854_775_807
  @min_cedar_decimal_int -922_337_203_685_477
  @max_cedar_decimal_int 922_337_203_685_477
  @uncomparable_placeholder %{"t" => "uncomparable"}

  @type typed_value :: %{required(String.t()) => term()}

  @type projection :: %{
          typed_tool_args: typed_value(),
          typed_tool_args_text: typed_value(),
          uncomparable_paths: [String.t()],
          null_paths: [String.t()]
        }

  @doc """
  Extract declared tool JSON Schemas keyed by tool name from an outbound LLM
  request payload or WebSocket session/response configuration map.

  Supports:
    * Anthropic Messages: `tools[*].input_schema` keyed by `name`
    * OpenAI Chat Completions: `tools[*].function.parameters` keyed by `function.name`
    * OpenAI Responses / Realtime: `tools[*].parameters` keyed by `name`
      (at top-level `"tools"`, `"session.tools"`, or `"response.tools"`)
  """
  @spec extract_tool_schemas(map() | nil) :: %{optional(String.t()) => map()}
  def extract_tool_schemas(payload) when is_map(payload) do
    [
      Map.get(payload, "tools"),
      nested_tools(payload, "session"),
      nested_tools(payload, "response")
    ]
    |> Enum.filter(&is_list/1)
    |> List.flatten()
    |> Enum.reduce(%{}, fn entry, acc ->
      case extract_single_tool_schema(entry) do
        {name, schema} -> Map.put(acc, name, schema)
        nil -> acc
      end
    end)
  end

  def extract_tool_schemas(_), do: %{}

  defp nested_tools(payload, key) do
    case Map.get(payload, key) do
      %{"tools" => tools} when is_list(tools) -> tools
      _ -> nil
    end
  end

  defp extract_single_tool_schema(%{"name" => name, "input_schema" => %{} = schema})
       when is_binary(name) and name != "",
       do: {name, schema}

  defp extract_single_tool_schema(%{
         "function" => %{"name" => name, "parameters" => %{} = schema}
       })
       when is_binary(name) and name != "",
       do: {name, schema}

  defp extract_single_tool_schema(%{"name" => name, "parameters" => %{} = schema})
       when is_binary(name) and name != "",
       do: {name, schema}

  defp extract_single_tool_schema(_), do: nil

  @doc """
  Project a decoded `r5e.args-decode/v1` envelope into typed Cedar value IR +
  `typed_tool_args_text` (top-level string / argv-list-of-strings flattened to
  Cedar `String` for safe pattern matching without Set/String type errors) +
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

    text_fields = project_text_fields(value, number_paths)

    %{
      typed_tool_args: %{"t" => "record", "v" => projected},
      typed_tool_args_text: %{"t" => "record", "v" => text_fields},
      uncomparable_paths: acc.uncomparable |> Enum.uniq() |> Enum.sort(),
      null_paths: acc.nulls |> Enum.uniq() |> Enum.sort()
    }
  end

  # Top-level string attributes and homogeneous arrays of JSON strings (such as
  # shell argv arrays `["bash", "-lc", "ls"]`) project to plain Cedar Strings
  # under `context.tool_args_text` so `like` rules work uniformly on both string
  # and argv-list commands without raising Cedar Set/String type errors.
  # Numbers normalized as strings (`numberPaths`) are excluded.
  defp project_text_fields(value, number_paths) when is_map(value) do
    Enum.reduce(value, %{}, fn {k, v}, acc ->
      child_ptr = "/" <> ToolArgsDecode.escape_json_pointer(k)

      case text_projection_for(v, child_ptr, number_paths) do
        {:ok, str} -> Map.put(acc, k, %{"t" => "string", "v" => str})
        :skip -> acc
      end
    end)
  end

  defp text_projection_for(s, ptr, number_paths) when is_binary(s) do
    if MapSet.member?(number_paths, ptr), do: :skip, else: {:ok, s}
  end

  defp text_projection_for(list, ptr, number_paths) when is_list(list) do
    list
    |> Enum.with_index()
    |> Enum.reduce_while({:ok, []}, fn {item, idx}, {:ok, acc} ->
      item_ptr = ptr <> "/" <> Integer.to_string(idx)

      if is_binary(item) and not MapSet.member?(number_paths, item_ptr) do
        {:cont, {:ok, [item | acc]}}
      else
        {:halt, :skip}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, rev |> Enum.reverse() |> Enum.join(" ")}
      :skip -> :skip
    end
  end

  defp text_projection_for(_other, _ptr, _number_paths), do: :skip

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
    {:ok, @uncomparable_placeholder, %{acc | uncomparable: [ptr | acc.uncomparable]}}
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
          {:ok, @uncomparable_placeholder, %{acc | uncomparable: [ptr | acc.uncomparable]}}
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
    {items_rev, acc} =
      list
      |> Enum.with_index()
      |> Enum.reduce({[], acc}, fn {item, idx}, {items_acc, path_acc} ->
        child_ptr = ptr <> "/" <> Integer.to_string(idx)
        item_schema = resolve_item_schema(schema, idx)

        case project_value(item, child_ptr, item_schema, number_paths, path_acc, :array) do
          {:ok, typed_item, path_acc} ->
            {[typed_item | items_acc], path_acc}

          {:omit, path_acc} ->
            {[@uncomparable_placeholder | items_acc], path_acc}
        end
      end)

    {:ok, %{"t" => "set", "v" => Enum.reverse(items_rev)}, acc}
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
