defmodule Recurse.Shared.LlmProxy.ToolUseIntentTest do
  @moduledoc """
  Unit tests for the canonical `Recurse.Shared.LlmProxy.ToolUseIntent` struct.

  Covers contract invariants from `specs/009-llm-api-proxy/contracts/tool_use_intent.md`:

    * I-001 — `tool_args_hash` is SHA-256 over RFC 8785 (JCS) canonical bytes
      for decoded args (with non-raising fallback to exact raw wire bytes on
      duplicate keys, malformed/non-JSON, or oversized payloads), and SHA-256
      over the raw JSON bytes for `:too_large`.
    * I-003 — `call_id` is preserved verbatim from input (no local generation).
    * `:too_large` sentinel handling (raw-JSON path).
    * `parallel_index` nil-vs-int passthrough.
  """

  use ExUnit.Case, async: true

  alias Recurse.Shared.LlmProxy.ToolUseIntent
  alias Recurse.Shared.Rfc8785

  @valid_span %{
    start_byte_offset: 0,
    end_byte_offset: 100,
    event_indices: [3, 4, 5]
  }

  describe "new/1 — happy path" do
    test "constructs struct with required fields and computes 32-byte hash" do
      assert {:ok, intent} =
               ToolUseIntent.new(%{
                 call_id: "call_abc123",
                 tool_name: "shell",
                 tool_args: %{"cmd" => "ls -la"},
                 provider_event_span: @valid_span
               })

      assert %ToolUseIntent{
               call_id: "call_abc123",
               tool_name: "shell",
               tool_args: %{"cmd" => "ls -la"},
               parallel_index: nil
             } = intent

      assert byte_size(intent.tool_args_hash) == 32
      assert intent.tool_args_size_bytes > 0
      assert %DateTime{} = intent.extracted_at
    end

    test "extracted_at defaults to a recent DateTime when omitted" do
      before = DateTime.utc_now()

      assert {:ok, %ToolUseIntent{extracted_at: ts}} =
               ToolUseIntent.new(%{
                 call_id: "x",
                 tool_name: "t",
                 tool_args: %{},
                 provider_event_span: @valid_span
               })

      after_ = DateTime.utc_now()
      assert DateTime.compare(ts, before) in [:gt, :eq]
      assert DateTime.compare(ts, after_) in [:lt, :eq]
    end

    test "extracted_at honors explicitly supplied DateTime" do
      ts = ~U[2026-05-07 12:00:00.000000Z]

      assert {:ok, %ToolUseIntent{extracted_at: ^ts}} =
               ToolUseIntent.new(%{
                 call_id: "x",
                 tool_name: "t",
                 tool_args: %{},
                 provider_event_span: @valid_span,
                 extracted_at: ts
               })
    end
  end

  describe "I-001: tool_args_hash invariant (RFC 8785 canonicalization)" do
    test "hash equals SHA-256 of RFC 8785 canonical bytes for decoded-map args" do
      args = %{"cmd" => "rm -rf /", "force" => true}

      {:ok, intent} =
        ToolUseIntent.new(%{
          call_id: "c1",
          tool_name: "shell",
          tool_args: args,
          provider_event_span: @valid_span
        })

      expected_bytes = Rfc8785.encode!(args)
      assert intent.tool_args_hash == :crypto.hash(:sha256, expected_bytes)
      assert intent.tool_args_size_bytes == byte_size(expected_bytes)
      assert intent.raw_json == nil
    end

    test "structurally-equivalent maps hash equally regardless of construction order" do
      args = %{"a" => 1, "b" => "two"}

      {:ok, i1} =
        ToolUseIntent.new(%{
          call_id: "c1",
          tool_name: "t",
          tool_args: args,
          provider_event_span: @valid_span
        })

      {:ok, i2} =
        ToolUseIntent.new(%{
          call_id: "c2",
          tool_name: "t",
          tool_args: args,
          provider_event_span: @valid_span
        })

      assert i1.tool_args_hash == i2.tool_args_hash
    end

    test "different args produce different hashes" do
      {:ok, a} =
        ToolUseIntent.new(%{
          call_id: "c1",
          tool_name: "t",
          tool_args: %{"x" => 1},
          provider_event_span: @valid_span
        })

      {:ok, b} =
        ToolUseIntent.new(%{
          call_id: "c1",
          tool_name: "t",
          tool_args: %{"x" => 2},
          provider_event_span: @valid_span
        })

      refute a.tool_args_hash == b.tool_args_hash
    end

    test "key-order invariance across 3, 32, 33, 64, and 128 keys (map and raw JSON wire orderings)" do
      for n <- [3, 32, 33, 64, 128] do
        pairs = Enum.map(1..n, fn i -> {"argument_#{i}", i} end)
        args = Map.new(pairs)

        raw_asc =
          "{" <>
            Enum.map_join(pairs, ",", fn {k, v} -> ~s("#{k}":#{v}) end) <>
            "}"

        raw_desc =
          "{\n  " <>
            Enum.map_join(Enum.reverse(pairs), ",\n  ", fn {k, v} -> ~s("#{k}" : #{v}) end) <>
            "\n}"

        {:ok, from_map} =
          ToolUseIntent.new(%{
            call_id: "c-map-#{n}",
            tool_name: "t",
            tool_args: args,
            provider_event_span: @valid_span
          })

        {:ok, from_asc} =
          ToolUseIntent.new(%{
            call_id: "c-asc-#{n}",
            tool_name: "t",
            tool_args: args,
            raw_json: raw_asc,
            provider_event_span: @valid_span
          })

        {:ok, from_desc} =
          ToolUseIntent.new(%{
            call_id: "c-desc-#{n}",
            tool_name: "t",
            tool_args: args,
            raw_json: raw_desc,
            provider_event_span: @valid_span
          })

        assert from_map.tool_args_hash == from_asc.tool_args_hash, "drifted for n=#{n}"
        assert from_asc.tool_args_hash == from_desc.tool_args_hash, "drifted for n=#{n}"
        assert from_asc.raw_json == raw_asc
        assert from_desc.raw_json == raw_desc
      end
    end

    test "whitespace invariance while preserving exact raw wire bytes" do
      raw_compact = ~s({"a":1,"b":{"c":true,"d":[1,2,3]}})

      raw_pretty =
        "{\n  \"b\" : {\n    \"d\" : [ 1 , 2 , 3 ] ,\n    \"c\" : true\n  } ,\n  \"a\" : 1\n}"

      decoded = JSON.decode!(raw_compact)

      {:ok, i1} =
        ToolUseIntent.new(%{
          call_id: "c1",
          tool_name: "t",
          tool_args: decoded,
          raw_json: raw_compact,
          provider_event_span: @valid_span
        })

      {:ok, i2} =
        ToolUseIntent.new(%{
          call_id: "c2",
          tool_name: "t",
          tool_args: decoded,
          raw_json: raw_pretty,
          provider_event_span: @valid_span
        })

      assert i1.tool_args_hash == i2.tool_args_hash
      assert i1.raw_json == raw_compact
      assert i2.raw_json == raw_pretty
      assert i2.tool_args_size_bytes == byte_size(raw_pretty)
    end

    test "handles arbitrary LLM floats and official RFC 8785 number test vectors without raising" do
      vectors = [
        {"0.7", ~s({"v":0.7})},
        {"-0.0", ~s({"v":0})},
        {"1.0", ~s({"v":1})},
        {"1e20", ~s({"v":100000000000000000000})},
        {"1e21", ~s({"v":1e+21})},
        {"1e-6", ~s({"v":0.000001})},
        {"1e-7", ~s({"v":1e-7})},
        {"1e-21", ~s({"v":1e-21})},
        {"1e+21", ~s({"v":1e+21})},
        {"100000000000000000000", ~s({"v":100000000000000000000})},
        {"0.000001", ~s({"v":0.000001})},
        {"0.0000001", ~s({"v":1e-7})},
        {"1.0e-7", ~s({"v":1e-7})}
      ]

      for {literal, expected_canonical} <- vectors do
        raw = ~s({"v": #{literal}})
        decoded = JSON.decode!(raw)

        assert {:ok, intent} =
                 ToolUseIntent.new(%{
                   call_id: "c-float",
                   tool_name: "set_params",
                   tool_args: decoded,
                   raw_json: raw,
                   provider_event_span: @valid_span
                 })

        assert intent.tool_args_hash == :crypto.hash(:sha256, expected_canonical),
               "float vector #{literal} expected #{expected_canonical}"

        assert intent.raw_json == raw
      end

      # Equivalent representations hash identically.
      {:ok, i_a} =
        ToolUseIntent.new(%{
          call_id: "c1",
          tool_name: "t",
          tool_args: %{"v" => 1.0e-7},
          raw_json: ~s({"v":0.0000001}),
          provider_event_span: @valid_span
        })

      {:ok, i_b} =
        ToolUseIntent.new(%{
          call_id: "c2",
          tool_name: "t",
          tool_args: %{"v" => 1.0e-7},
          raw_json: ~s({"v":1.0e-7}),
          provider_event_span: @valid_span
        })

      assert i_a.tool_args_hash == i_b.tool_args_hash
    end

    test "handles 64-bit integers beyond ±(2^53 - 1) without raising or colliding" do
      raw_a = ~s({"b":1,"id":9223372036854775807})
      raw_a_reordered = ~s({"id": 9223372036854775807, "b": 1})
      raw_b = ~s({"b":1,"id":9223372036854775806})

      {:ok, ia1} =
        ToolUseIntent.new(%{
          call_id: "c1",
          tool_name: "lookup",
          tool_args: JSON.decode!(raw_a),
          raw_json: raw_a,
          provider_event_span: @valid_span
        })

      {:ok, ia2} =
        ToolUseIntent.new(%{
          call_id: "c2",
          tool_name: "lookup",
          tool_args: JSON.decode!(raw_a_reordered),
          raw_json: raw_a_reordered,
          provider_event_span: @valid_span
        })

      {:ok, ib} =
        ToolUseIntent.new(%{
          call_id: "c3",
          tool_name: "lookup",
          tool_args: JSON.decode!(raw_b),
          raw_json: raw_b,
          provider_event_span: @valid_span
        })

      assert ia1.tool_args_hash == ia2.tool_args_hash
      refute ia1.tool_args_hash == ib.tool_args_hash
    end

    test "duplicate object keys fall back safely to exact raw wire bytes without raising or aliasing" do
      dup_raw = ~s({"cmd":"ls","cmd":"rm -rf /"})
      single_last = ~s({"cmd":"rm -rf /"})
      single_first = ~s({"cmd":"ls"})

      assert {:ok, dup_intent} =
               ToolUseIntent.new(%{
                 call_id: "c-dup",
                 tool_name: "shell",
                 tool_args: %{"cmd" => "rm -rf /"},
                 raw_json: dup_raw,
                 provider_event_span: @valid_span
               })

      assert {:ok, last_intent} =
               ToolUseIntent.new(%{
                 call_id: "c-last",
                 tool_name: "shell",
                 tool_args: %{"cmd" => "rm -rf /"},
                 raw_json: single_last,
                 provider_event_span: @valid_span
               })

      assert {:ok, first_intent} =
               ToolUseIntent.new(%{
                 call_id: "c-first",
                 tool_name: "shell",
                 tool_args: %{"cmd" => "ls"},
                 raw_json: single_first,
                 provider_event_span: @valid_span
               })

      assert dup_intent.tool_args_hash == :crypto.hash(:sha256, dup_raw)
      assert dup_intent.raw_json == dup_raw
      refute dup_intent.tool_args_hash == last_intent.tool_args_hash
      refute dup_intent.tool_args_hash == first_intent.tool_args_hash
    end

    test "malformed, non-JSON, and oversized raw_json fall back safely to raw wire bytes without raising" do
      for raw <- ["not json at all", ~s({"unclosed": 1), <<0xFF, 0xFE, 0xFD>>] do
        assert {:ok, intent} =
                 ToolUseIntent.new(%{
                   call_id: "c-bad",
                   tool_name: "custom",
                   tool_args: %{"input" => raw},
                   raw_json: raw,
                   provider_event_span: @valid_span
                 })

        assert intent.tool_args_hash == :crypto.hash(:sha256, raw)
        assert intent.raw_json == raw
      end

      oversized_raw = ~s({"blob":"#{String.duplicate("a", 512)}"})

      assert {:ok, intent} =
               ToolUseIntent.new(%{
                 call_id: "c-big",
                 tool_name: "upload",
                 tool_args: JSON.decode!(oversized_raw),
                 raw_json: oversized_raw,
                 max_canonicalize_bytes: 64,
                 provider_event_span: @valid_span
               })

      assert intent.tool_args_hash == :crypto.hash(:sha256, oversized_raw)
      assert intent.raw_json == oversized_raw
    end
  end

  describe ":too_large sentinel handling (I-001)" do
    test "hashes the raw JSON bytes, NOT the literal atom" do
      raw = ~s({"huge_field":"#{String.duplicate("x", 1000)}"})

      {:ok, intent} =
        ToolUseIntent.new(%{
          call_id: "c1",
          tool_name: "t",
          tool_args: :too_large,
          raw_json: raw,
          provider_event_span: @valid_span
        })

      assert intent.tool_args == :too_large
      assert intent.raw_json == raw
      # Hash MUST be over the original raw JSON, not JSON.encode!(:too_large),
      # which would silently collide across all oversize blobs.
      assert intent.tool_args_hash == :crypto.hash(:sha256, raw)
      assert intent.tool_args_size_bytes == byte_size(raw)
      # Sanity: the wrong-shape hash MUST differ.
      refute intent.tool_args_hash == :crypto.hash(:sha256, JSON.encode!(:too_large))
    end

    test "rejects :too_large without :raw_json" do
      assert {:error, {:missing, :raw_json}} =
               ToolUseIntent.new(%{
                 call_id: "c1",
                 tool_name: "t",
                 tool_args: :too_large,
                 provider_event_span: @valid_span
               })
    end

    test "rejects :too_large with empty :raw_json" do
      assert {:error, {:missing, :raw_json}} =
               ToolUseIntent.new(%{
                 call_id: "c1",
                 tool_name: "t",
                 tool_args: :too_large,
                 raw_json: "",
                 provider_event_span: @valid_span
               })
    end
  end

  describe "I-003: call_id passthrough (no local generation)" do
    test "preserves the provider-issued call_id verbatim" do
      ids = ["call_abc", "call_0", "fc-uuid-9d4e3a", "any-binary-id"]

      for id <- ids do
        {:ok, intent} =
          ToolUseIntent.new(%{
            call_id: id,
            tool_name: "t",
            tool_args: %{},
            provider_event_span: @valid_span
          })

        assert intent.call_id == id
      end
    end
  end

  describe "I-004: parallel_index" do
    test "defaults to nil when omitted" do
      {:ok, intent} =
        ToolUseIntent.new(%{
          call_id: "c1",
          tool_name: "t",
          tool_args: %{},
          provider_event_span: @valid_span
        })

      assert intent.parallel_index == nil
    end

    test "accepts explicit non-negative integer for parallel calls" do
      for idx <- [0, 1, 7] do
        {:ok, intent} =
          ToolUseIntent.new(%{
            call_id: "c1",
            tool_name: "t",
            tool_args: %{},
            provider_event_span: @valid_span,
            parallel_index: idx
          })

        assert intent.parallel_index == idx
      end
    end

    test "explicit nil is the same as omitted" do
      {:ok, intent} =
        ToolUseIntent.new(%{
          call_id: "c1",
          tool_name: "t",
          tool_args: %{},
          provider_event_span: @valid_span,
          parallel_index: nil
        })

      assert intent.parallel_index == nil
    end
  end

  describe "input validation" do
    test "errors when required fields are missing" do
      assert {:error, {:missing, :call_id}} =
               ToolUseIntent.new(%{
                 tool_name: "t",
                 tool_args: %{},
                 provider_event_span: @valid_span
               })

      assert {:error, {:missing, :tool_name}} =
               ToolUseIntent.new(%{
                 call_id: "c1",
                 tool_args: %{},
                 provider_event_span: @valid_span
               })

      assert {:error, {:missing, :provider_event_span}} =
               ToolUseIntent.new(%{
                 call_id: "c1",
                 tool_name: "t",
                 tool_args: %{}
               })
    end

    test "errors when call_id is not a binary" do
      assert {:error, {:invalid, :call_id}} =
               ToolUseIntent.new(%{
                 call_id: 123,
                 tool_name: "t",
                 tool_args: %{},
                 provider_event_span: @valid_span
               })
    end

    test "errors when tool_args is neither map nor :too_large" do
      assert {:error, {:invalid, :tool_args}} =
               ToolUseIntent.new(%{
                 call_id: "c1",
                 tool_name: "t",
                 tool_args: "not a map",
                 provider_event_span: @valid_span
               })
    end

    test "errors when provider_event_span is malformed" do
      bad_spans = [
        %{},
        %{start_byte_offset: -1, end_byte_offset: 0, event_indices: []},
        %{start_byte_offset: 10, end_byte_offset: 5, event_indices: []},
        %{start_byte_offset: 0, end_byte_offset: 5, event_indices: [-1]},
        "definitely not a span"
      ]

      for span <- bad_spans do
        assert {:error, {:invalid, :provider_event_span}} =
                 ToolUseIntent.new(%{
                   call_id: "c1",
                   tool_name: "t",
                   tool_args: %{},
                   provider_event_span: span
                 }),
               "expected invalid for span=#{inspect(span)}"
      end
    end
  end
end
