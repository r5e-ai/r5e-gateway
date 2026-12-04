defmodule Recurse.Shared.Rfc8785Test do
  use ExUnit.Case, async: true

  alias Recurse.Shared.Rfc8785

  describe "RFC 8785 §3.2.2.3 ECMAScript number serialization" do
    test "matches official RFC 8785 Appendix B and prompt float vectors" do
      vectors = [
        {"0.0", "0"},
        {"-0.0", "0"},
        {"-0", "0"},
        {"0.7", "0.7"},
        {"1.0", "1"},
        {"1e20", "100000000000000000000"},
        {"100000000000000000000", "100000000000000000000"},
        {"1e21", "1e+21"},
        {"1e+21", "1e+21"},
        {"1e-6", "0.000001"},
        {"0.000001", "0.000001"},
        {"1e-7", "1e-7"},
        {"0.0000001", "1e-7"},
        {"1.0e-7", "1e-7"},
        {"1e-21", "1e-21"},
        {"-1e21", "-1e+21"},
        {"-1e-7", "-1e-7"},
        {"-0.7", "-0.7"},
        {"333333333.33333329", "333333333.3333333"},
        {"1E30", "1e+30"},
        {"4.50", "4.5"},
        {"2e-3", "0.002"},
        {"0.000000000000000000000000001", "1e-27"},
        {"5e-324", "5e-324"},
        {"1.7976931348623157e308", "1.7976931348623157e+308"},
        {"2.2250738585072014e-308", "2.2250738585072014e-308"},
        {"0.30000000000000004", "0.30000000000000004"},
        {"1E2", "100"},
        {"9007199254740991.0", "9007199254740991"},
        {"9007199254740992.0", "9007199254740992"}
      ]

      for {raw, expected} <- vectors do
        assert {:ok, ^expected} = Rfc8785.canonicalize_json(raw),
               "expected #{raw} -> #{expected}"
      end
    end

    test "format_float/1 handles negative zero and boundaries directly" do
      <<neg_zero::float-64>> = <<0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00>>
      assert Rfc8785.format_float(neg_zero) == "0"
      assert Rfc8785.format_float(0.0) == "0"
      assert Rfc8785.format_float(0.7) == "0.7"
      assert Rfc8785.format_float(1.0) == "1"
      assert Rfc8785.format_float(1.0e20) == "100000000000000000000"
      assert Rfc8785.format_float(1.0e21) == "1e+21"
      assert Rfc8785.format_float(1.0e-6) == "0.000001"
      assert Rfc8785.format_float(1.0e-7) == "1e-7"
      assert Rfc8785.format_float(1.0e-21) == "1e-21"
      assert Rfc8785.format_float(1.5e21) == "1.5e+21"
      assert Rfc8785.format_float(1.23e-7) == "1.23e-7"
    end

    test "preserves exact base-10 decimal for integers beyond ±(2^53 - 1) without collision" do
      max_i64 = 9_223_372_036_854_775_807
      prev_i64 = 9_223_372_036_854_775_806
      min_i64 = -9_223_372_036_854_775_808
      max_u64 = 18_446_744_073_709_551_615

      assert {:ok, ~s({"id":9223372036854775807})} = Rfc8785.encode(%{"id" => max_i64})
      assert {:ok, ~s({"id":9223372036854775806})} = Rfc8785.encode(%{"id" => prev_i64})
      assert {:ok, ~s({"id":-9223372036854775808})} = Rfc8785.encode(%{"id" => min_i64})
      assert {:ok, ~s({"id":18446744073709551615})} = Rfc8785.encode(%{"id" => max_u64})

      assert {:ok, a} = Rfc8785.canonicalize_json(~s({"id": 9223372036854775807}))
      assert {:ok, b} = Rfc8785.canonicalize_json(~s({"id": 9223372036854775806}))
      refute a == b
    end
  end

  describe "RFC 8785 §3.2.3 UTF-16 key ordering and §3.2.2.2 string escaping" do
    test "sorts object keys by UTF-16 code units (astral plane before U+E000..U+FFFF)" do
      input = %{
        "\uFB33" => "Hebrew Letter Dalet With Dagesh",
        "😀" => "Emoji: Grinning Face",
        "€" => "Euro Sign",
        "1" => "One",
        "\r" => "Carriage Return",
        "\u0080" => "Control",
        "\u00F6" => "Latin Small Letter O With Diaeresis"
      }

      assert {:ok, encoded} = Rfc8785.encode(input)

      expected =
        ~S({"\\r":"Carriage Return","1":"One",)
        |> String.replace("\\\\r", "\\r")

      assert String.starts_with?(encoded, expected)

      # Exact UTF-16 order: \r (000D) < 1 (0031) < \u0080 < \u00F6 < € (20AC) < 😀 (D83D DE00) < \uFB33 (FB33)
      emoji_pos = :binary.match(encoded, "😀") |> elem(0)
      euro_pos = :binary.match(encoded, "€") |> elem(0)
      fb33_pos = :binary.match(encoded, "\uFB33") |> elem(0)
      assert euro_pos < emoji_pos
      assert emoji_pos < fb33_pos
    end

    test "escapes control characters, quotes, and backslashes per RFC 8785 §3.2.2.2" do
      assert {:ok, ~S("a\b\t\n\f\r\"\\/\u0000\u001f")} =
               Rfc8785.encode("a\b\t\n\f\r\"\\/" <> <<0, 0x1F>>)
    end
  end

  describe "duplicate keys, malformed inputs, and safety bounds" do
    test "rejects duplicate object keys at top level and nested levels" do
      assert {:error, {:duplicate_key, "a"}} = Rfc8785.canonicalize_json(~s({"a":1,"a":2}))

      assert {:error, {:duplicate_key, "k"}} =
               Rfc8785.canonicalize_json(~s({"outer":{"k":1,"other":2,"k":3}}))

      assert {:error, {:duplicate_key, "a"}} = Rfc8785.encode(%{:a => 1, "a" => 2})
    end

    test "returns tagged errors without raising on malformed, overflowing, oversized, or invalid UTF-8 inputs" do
      assert {:error, {:invalid_json, _}} = Rfc8785.canonicalize_json("{not json")
      assert {:error, :trailing_bytes} = Rfc8785.canonicalize_json(~s({"a":1} trailing))
      assert {:error, {:invalid_json, _}} = Rfc8785.canonicalize_json(~s({"x":1e400}))

      assert {:error, :payload_too_large} =
               Rfc8785.canonicalize_json(~s({"a":"123456"}), max_bytes: 8)

      assert {:error, :max_depth_exceeded} = Rfc8785.canonicalize_json("[[[[1]]]]", max_depth: 2)
      assert {:error, :invalid_utf8} = Rfc8785.encode(%{"a" => <<0xFF, 0xFE>>})

      assert {:error, {:unsupported_struct, URI}} =
               Rfc8785.encode(%{"u" => URI.parse("https://a.b")})

      assert {:error, {:unsupported_type, {:a, 1}}} = Rfc8785.encode(%{"t" => {:a, 1}})
    end
  end

  describe "external RFC 8785 corpus parity (2,000+ vectors)" do
    @corpus_dir Path.expand("../../recurse_provenance/test/fixtures/canonical", __DIR__)

    test "matches reference JCS SHA-256 across all 2,000 class 1..5 vectors (including astral keys) and all IEEE-754 class 6 floats" do
      corpus =
        @corpus_dir
        |> Path.join("corpus.jsonl")
        |> File.stream!()
        |> Stream.zip(File.stream!(Path.join(@corpus_dir, "jcs-reference.sha256")))
        |> Enum.map(fn {line, hash} -> {String.trim_trailing(line, "\n"), String.trim(hash)} end)

      for {line, expected_hash} <- corpus do
        %{"c" => class, "v" => value} = JSON.decode!(line)

        # Skip only class 6 arbitrary-precision integers outside ±(2^53-1) that
        # our documented extension preserves as exact base-10 integers rather
        # than coercing to binary64 (`9007199254740993`, `123456...`).
        if not String.starts_with?(class, "6") or is_float(value["k"]) or
             abs(value["k"]) <= 9_007_199_254_740_991 or value["k"] == 100_000_000_000_000_000_000 do
          assert {:ok, canonical} = Rfc8785.encode(value)
          actual_hash = Base.encode16(:crypto.hash(:sha256, canonical), case: :lower)

          assert actual_hash == expected_hash,
                 "JCS mismatch for class=#{class} line=#{line} got=#{canonical}"
        end
      end
    end
  end
end
