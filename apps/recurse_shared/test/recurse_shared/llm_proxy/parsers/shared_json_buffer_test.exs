defmodule Recurse.Shared.LlmProxy.Parsers.SharedJsonBufferTest do
  use ExUnit.Case, async: true

  alias Recurse.Shared.LlmProxy.Parsers.Shared

  describe "json_buffer_try_decode/1 streaming edge cases (stdlib JSON)" do
    test "classifies incomplete streaming fragments as {:partial, raw}" do
      partials = [
        "",
        "   ",
        "{",
        "{\"cmd\":",
        "{\"cmd\":\"ls",
        "{\"cmd\":\"escaped\\",
        "{\"cmd\":\"\\u00",
        "{\"cmd\":\"\\uD83D",
        "{\"cmd\":\"\\uD83D\\",
        "{\"cmd\":\"\\uD83D\\u",
        "{\"cmd\":\"\\uD83D\\uDE",
        "{\"ok\":tru",
        "{\"n\":-",
        "{\"n\":1.",
        "{\"n\":1e",
        "{\"n\":1e+",
        "{\"n\":123",
        "{\"s\":\"with } and ] inside",
        "{\"utf8\":\"" <> <<0xE2, 0x82>>
      ]

      for raw <- partials do
        buf = Shared.json_buffer_new() |> Shared.json_buffer_push(raw)

        assert {:partial, ^raw} = Shared.json_buffer_try_decode(buf),
               "expected partial for #{inspect(raw)}"
      end
    end

    test "classifies genuinely malformed inputs immediately as {:error, reason}" do
      malformed = [
        "}",
        "]",
        "{\"a\":1}}",
        "{\"a\":1} extra",
        "{\"a\": nope}",
        "{\"a\": xyz",
        "{123: 1}",
        "{\"a\": 01}",
        <<0xFF, 0xFE>>,
        "{\"a\":\"" <> <<0xFF>>,
        # Lone high surrogates at or near end of stream MUST fail closed, never :partial.
        "\"\\uD800\"",
        "{\"a\":\"\\uD800\"}",
        "{\"a\":\"\\uD800\"",
        "{\"a\":\"\\uD800x\"}",
        "{\"a\":\"\\uD800\\n\"}",
        "{\"a\":\"\\uD800\\u\"}",
        "{\"a\":\"\\uD800\\u00\"}",
        "{\"a\":\"\\uD800\\u00",
        "{\"a\":\"\\uD800\\uDA",
        "{\"a\":\"\\uDC00\"}",
        "{\"a\":\"\\uDC",
        "{\"a\":\"\\u\"",
        "{\"a\":\"\\u00\"",
        "{\"a\":trux"
      ]

      for raw <- malformed do
        buf = Shared.json_buffer_new() |> Shared.json_buffer_push(raw)

        assert {:error, _reason} = Shared.json_buffer_try_decode(buf),
               "expected error for #{inspect(raw)}"
      end
    end

    test "decodes streamed tool arguments containing braces, escapes, surrogates, and multibyte UTF-8" do
      deltas = [
        "{\"script\":\"if (x) { ",
        "echo \\\"hi\\\" }\",",
        "\"emoji\":\"\\uD83D",
        "\\uDE00\",\"euro\":\"",
        <<0xE2, 0x82>>,
        <<0xAC>> <> "\",\"temp\":0.7}"
      ]

      {final_buf, statuses} =
        Enum.reduce(deltas, {Shared.json_buffer_new(), []}, fn delta, {buf, acc} ->
          next = Shared.json_buffer_push(buf, delta)
          {next, [Shared.json_buffer_try_decode(next) | acc]}
        end)

      statuses = Enum.reverse(statuses)
      assert Enum.all?(Enum.take(statuses, 5), &match?({:partial, _}, &1))

      assert {:ok,
              %{
                "script" => "if (x) { echo \"hi\" }",
                "emoji" => "😀",
                "euro" => "€",
                "temp" => 0.7
              }} = List.last(statuses)

      assert Shared.json_buffer_raw(final_buf) == IO.iodata_to_binary(deltas)
    end
  end
end
