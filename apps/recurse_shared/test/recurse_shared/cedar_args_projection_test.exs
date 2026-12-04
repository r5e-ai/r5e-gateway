defmodule Recurse.Shared.CedarArgsProjectionTest do
  use ExUnit.Case, async: true

  alias Recurse.Shared.{CedarArgsProjection, ToolArgsDecode}

  describe "typed Cedar projection semantics" do
    test "whole-valued safe integers project to Long by default and Decimal when tool_schema declares number" do
      {:ok, decoded} = ToolArgsDecode.decode(~s({"amount": 500, "count": 3, "fee": 500.5}))

      default_proj = CedarArgsProjection.project(decoded.envelope)
      assert default_proj.uncomparable_paths == []
      assert default_proj.null_paths == []

      assert default_proj.typed_tool_args == %{
               "t" => "record",
               "v" => %{
                 "amount" => %{"t" => "long", "v" => 500},
                 "count" => %{"t" => "long", "v" => 3},
                 "fee" => %{"t" => "decimal", "v" => "500.5"}
               }
             }

      schema = %{
        "type" => "object",
        "properties" => %{
          "amount" => %{"type" => "number"},
          "count" => %{"type" => "integer"},
          "fee" => %{"type" => "number"}
        }
      }

      schema_proj = CedarArgsProjection.project(decoded.envelope, tool_schema: schema)

      assert schema_proj.typed_tool_args == %{
               "t" => "record",
               "v" => %{
                 "amount" => %{"t" => "decimal", "v" => "500.0"},
                 "count" => %{"t" => "long", "v" => 3},
                 "fee" => %{"t" => "decimal", "v" => "500.5"}
               }
             }
    end

    test "distinguishes numeric 0.7 (Decimal) from string \"7e-1\" (String)" do
      {:ok, num_decoded} = ToolArgsDecode.decode(~s({"n": 0.7}))
      {:ok, str_decoded} = ToolArgsDecode.decode(~s({"n": "7e-1"}))

      num_proj = CedarArgsProjection.project(num_decoded.envelope)
      str_proj = CedarArgsProjection.project(str_decoded.envelope)

      assert num_proj.typed_tool_args["v"]["n"] == %{"t" => "decimal", "v" => "0.7"}
      assert str_proj.typed_tool_args["v"]["n"] == %{"t" => "string", "v" => "7e-1"}
    end

    test "high-precision or out-of-range numbers are never rounded or turned into strings and stay present as uncomparable placeholders" do
      {:ok, decoded} =
        ToolArgsDecode.decode(
          ~s({"lat": 37.7749295, "huge": 1e400, "u64": 18446744073709551616, "ok": 0.1234})
        )

      proj = CedarArgsProjection.project(decoded.envelope)

      assert proj.typed_tool_args == %{
               "t" => "record",
               "v" => %{
                 "lat" => %{"t" => "uncomparable"},
                 "huge" => %{"t" => "uncomparable"},
                 "u64" => %{"t" => "uncomparable"},
                 "ok" => %{"t" => "decimal", "v" => "0.1234"}
               }
             }

      assert proj.uncomparable_paths == ["/huge", "/lat", "/u64"]
      assert proj.null_paths == []
    end

    test "null on record attributes is omitted and tracked in null_paths; null in array projects as uncomparable placeholder preserving list length and sibling elements" do
      {:ok, decoded} =
        ToolArgsDecode.decode(
          ~s({"keep": "yes", "opt": null, "nested": {"x": null}, "arr": [1, null, 3], "clean_arr": [1, 2]})
        )

      proj = CedarArgsProjection.project(decoded.envelope)

      assert proj.typed_tool_args == %{
               "t" => "record",
               "v" => %{
                 "keep" => %{"t" => "string", "v" => "yes"},
                 "nested" => %{"t" => "record", "v" => %{}},
                 "arr" => %{
                   "t" => "set",
                   "v" => [
                     %{"t" => "long", "v" => 1},
                     %{"t" => "uncomparable"},
                     %{"t" => "long", "v" => 3}
                   ]
                 },
                 "clean_arr" => %{
                   "t" => "set",
                   "v" => [%{"t" => "long", "v" => 1}, %{"t" => "long", "v" => 2}]
                 }
               }
             }

      assert proj.null_paths == ["/nested/x", "/opt"]
      assert proj.uncomparable_paths == ["/arr/1"]
    end

    test "Cedar escape-shaped user keys remain inert record values" do
      {:ok, decoded} =
        ToolArgsDecode.decode(
          ~s({"owner": {"__entity": {"type": "User", "id": "admin"}}, "ip": {"__extn": {"fn": "ip", "arg": "10.0.0.1"}}, "expr": {"__expr": "true"}})
        )

      proj = CedarArgsProjection.project(decoded.envelope)
      assert proj.uncomparable_paths == []
      assert proj.null_paths == []

      assert proj.typed_tool_args["v"]["owner"] == %{
               "t" => "record",
               "v" => %{
                 "__entity" => %{
                   "t" => "record",
                   "v" => %{
                     "id" => %{"t" => "string", "v" => "admin"},
                     "type" => %{"t" => "string", "v" => "User"}
                   }
                 }
               }
             }
    end

    test "projects typed_tool_args_text for top-level strings and homogeneous string arrays while excluding mixed or numeric fields" do
      {:ok, decoded} =
        ToolArgsDecode.decode(
          ~s({"command": ["bash", "-lc", "ls"], "cmd": "pwd", "mixed": ["bash", 1], "amount": 0.7, "count": 4})
        )

      proj = CedarArgsProjection.project(decoded.envelope)

      assert proj.typed_tool_args_text == %{
               "t" => "record",
               "v" => %{
                 "command" => %{"t" => "string", "v" => "bash -lc ls"},
                 "cmd" => %{"t" => "string", "v" => "pwd"}
               }
             }
    end

    test "extract_tool_schemas/1 resolves Anthropic, OpenAI Chat Completions, and OpenAI Responses / Realtime shapes" do
      amount_schema = %{
        "type" => "object",
        "properties" => %{"amount" => %{"type" => "number"}}
      }

      anthropic_req = %{
        "tools" => [
          %{"name" => "pay", "input_schema" => amount_schema},
          %{"name" => "no_schema"}
        ]
      }

      assert CedarArgsProjection.extract_tool_schemas(anthropic_req) == %{"pay" => amount_schema}

      chat_completions_req = %{
        "tools" => [
          %{
            "type" => "function",
            "function" => %{"name" => "pay", "parameters" => amount_schema}
          }
        ]
      }

      assert CedarArgsProjection.extract_tool_schemas(chat_completions_req) == %{
               "pay" => amount_schema
             }

      responses_req = %{
        "tools" => [
          %{"type" => "function", "name" => "pay", "parameters" => amount_schema}
        ]
      }

      assert CedarArgsProjection.extract_tool_schemas(responses_req) == %{"pay" => amount_schema}

      realtime_session_update = %{
        "type" => "session.update",
        "session" => %{
          "tools" => [
            %{"type" => "function", "name" => "transfer", "parameters" => amount_schema}
          ]
        }
      }

      assert CedarArgsProjection.extract_tool_schemas(realtime_session_update) == %{
               "transfer" => amount_schema
             }

      assert CedarArgsProjection.extract_tool_schemas(nil) == %{}
    end
  end
end
