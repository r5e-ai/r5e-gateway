defmodule Recurse.Shared.LlmProxy.ToolUseIntentTest do
  @moduledoc """
  Unit tests for the canonical `Recurse.Shared.LlmProxy.ToolUseIntent` struct.

  Covers contract invariants under `r5e.args-decode/v1`
  (`Recurse.Shared.ToolArgsDecode`):

    * I-001 — Two fingerprints + exact raw bytes:
      - `raw_args_hash` is the digest of the exact raw bytes preserved verbatim
        in `raw_json`.
      - `tool_args_hash` ALWAYS equals `raw_args_hash` (strictly raw bytes —
        never overloaded with `decoded_args_hash`).
      - `decoded_args_hash` is the separate digest of
        `RecurseVerify.Canonical.encode(decoded_envelope)` when
        `tool_args_readable == true`, and `nil` when `tool_args_readable == false`.
      - `raw_bytes_source` explicitly distinguishes `:wire_bytes`,
        `:reconstructed_from_map`, and `:synthetic_wrapper`.
      - Unreadable wire inputs ALWAYS construct a `ToolUseIntent` with
        `tool_args_readable: false`, a stable `tool_args_unreadable_reason`, and
        a plain-language `tool_args_unreadable_explanation`.
    * I-003 — `call_id` is preserved verbatim from input (no local generation).
    * `:too_large` sentinel handling (raw-JSON path).
    * `parallel_index` nil-vs-int passthrough.
  """

  use ExUnit.Case, async: true

  alias Recurse.Shared.LlmProxy.ToolUseIntent
  alias Recurse.Shared.ToolArgsDecode

  @valid_span %{
    start_byte_offset: 0,
    end_byte_offset: 100,
    event_indices: [3, 4, 5]
  }

  describe "new/1 — happy path" do
    test "constructs struct with required fields and computes both fingerprints" do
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
               tool_args_readable: true,
               tool_args_unreadable_reason: nil,
               tool_args_unreadable_explanation: nil,
               parallel_index: nil
             } = intent

      assert byte_size(intent.tool_args_hash) == 32
      assert byte_size(intent.raw_args_hash) == 32
      assert byte_size(intent.decoded_args_hash) == 32
      assert intent.tool_args_hash == intent.raw_args_hash
      refute intent.tool_args_hash == intent.decoded_args_hash
      assert intent.raw_bytes_source == :reconstructed_from_map
      assert intent.decoded_envelope["profile"] == "r5e.args-decode/v1"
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

  describe "I-001: r5e.args-decode/v1 two-fingerprint invariant" do
    test "decoded_args_hash matches RecurseVerify.Canonical hash of r5e.args-decode/v1 envelope" do
      args = %{"cmd" => "rm -rf /", "force" => true}

      {:ok, intent} =
        ToolUseIntent.new(%{
          call_id: "c1",
          tool_name: "shell",
          tool_args: args,
          provider_event_span: @valid_span
        })

      {:ok, expected} = ToolArgsDecode.decode_term(args)
      assert intent.tool_args_readable == true
      assert intent.decoded_args_hash == expected.decoded_hash
      assert intent.tool_args_hash == intent.raw_args_hash
      refute intent.tool_args_hash == intent.decoded_args_hash
      assert intent.raw_bytes_source == :reconstructed_from_map
      assert intent.decoded_canonical_bytes == expected.canonical_bytes
      assert is_binary(intent.raw_json)
      assert intent.raw_args_hash == ToolArgsDecode.hash_bytes(intent.raw_json)
      assert intent.tool_args_size_bytes == byte_size(intent.raw_json)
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

      assert i1.decoded_args_hash == i2.decoded_args_hash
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
            raw_json: raw_asc,
            provider_event_span: @valid_span
          })

        {:ok, from_desc} =
          ToolUseIntent.new(%{
            call_id: "c-desc-#{n}",
            tool_name: "t",
            raw_json: raw_desc,
            provider_event_span: @valid_span
          })

        assert from_map.decoded_args_hash == from_asc.decoded_args_hash, "drifted for n=#{n}"
        assert from_asc.decoded_args_hash == from_desc.decoded_args_hash, "drifted for n=#{n}"
        assert from_asc.raw_json == raw_asc
        assert from_desc.raw_json == raw_desc
        assert from_asc.tool_args_hash == from_asc.raw_args_hash
        assert from_desc.tool_args_hash == from_desc.raw_args_hash
        assert from_asc.raw_bytes_source == :wire_bytes
        assert from_map.raw_bytes_source == :reconstructed_from_map
        refute from_asc.raw_args_hash == from_desc.raw_args_hash
        refute from_asc.tool_args_hash == from_desc.tool_args_hash
      end
    end

    test "whitespace invariance while preserving exact raw wire bytes" do
      raw_compact = ~s({"a":1,"b":{"c":true,"d":[1,2,3]}})

      raw_pretty =
        "{\n  \"b\" : {\n    \"d\" : [ 1 , 2 , 3 ] ,\n    \"c\" : true\n  } ,\n  \"a\" : 1\n}"

      {:ok, i1} =
        ToolUseIntent.new(%{
          call_id: "c1",
          tool_name: "t",
          raw_json: raw_compact,
          provider_event_span: @valid_span
        })

      {:ok, i2} =
        ToolUseIntent.new(%{
          call_id: "c2",
          tool_name: "t",
          raw_json: raw_pretty,
          provider_event_span: @valid_span
        })

      assert i1.decoded_args_hash == i2.decoded_args_hash
      assert i1.raw_json == raw_compact
      assert i2.raw_json == raw_pretty
      assert i1.raw_bytes_source == :wire_bytes
      assert i2.raw_bytes_source == :wire_bytes
      assert i1.tool_args_hash == i1.raw_args_hash
      assert i2.tool_args_hash == i2.raw_args_hash
      assert i2.tool_args_size_bytes == byte_size(raw_pretty)
      refute i1.raw_args_hash == i2.raw_args_hash
      refute i1.tool_args_hash == i2.tool_args_hash
    end

    test "normalizes equivalent decimals and distinguishes numeric 0.7 from string \"7e-1\"" do
      for {a, b} <- [
            {~s({"v": 1}), ~s({"v": 100e-2})},
            {~s({"v": -0.0}), ~s({"v": 0e99})},
            {~s({"v": 0.7}), ~s({"v": 7.0e-1})},
            {~s({"v": 1000000000000000000000}), ~s({"v": 1e21})}
          ] do
        {:ok, ia} =
          ToolUseIntent.new(%{
            call_id: "c1",
            tool_name: "t",
            raw_json: a,
            provider_event_span: @valid_span
          })

        {:ok, ib} =
          ToolUseIntent.new(%{
            call_id: "c2",
            tool_name: "t",
            raw_json: b,
            provider_event_span: @valid_span
          })

        assert ia.tool_args_readable == true
        assert ib.tool_args_readable == true
        assert ia.decoded_args_hash == ib.decoded_args_hash
      end

      {:ok, num_intent} =
        ToolUseIntent.new(%{
          call_id: "c-num",
          tool_name: "t",
          raw_json: ~s({"n": 0.7}),
          provider_event_span: @valid_span
        })

      {:ok, str_intent} =
        ToolUseIntent.new(%{
          call_id: "c-str",
          tool_name: "t",
          raw_json: ~s({"n": "7e-1"}),
          provider_event_span: @valid_span
        })

      refute num_intent.decoded_args_hash == str_intent.decoded_args_hash
      assert num_intent.decoded_envelope["numberPaths"] == ["/n"]
      assert str_intent.decoded_envelope["numberPaths"] == []
    end

    test "handles 64-bit integers beyond ±(2^53 - 1) without raising or colliding" do
      raw_a = ~s({"b":1,"id":9223372036854775807})
      raw_a_reordered = ~s({"id": 9223372036854775807, "b": 1})
      raw_b = ~s({"b":1,"id":9223372036854775806})

      {:ok, ia1} =
        ToolUseIntent.new(%{
          call_id: "c1",
          tool_name: "lookup",
          raw_json: raw_a,
          provider_event_span: @valid_span
        })

      {:ok, ia2} =
        ToolUseIntent.new(%{
          call_id: "c2",
          tool_name: "lookup",
          raw_json: raw_a_reordered,
          provider_event_span: @valid_span
        })

      {:ok, ib} =
        ToolUseIntent.new(%{
          call_id: "c3",
          tool_name: "lookup",
          raw_json: raw_b,
          provider_event_span: @valid_span
        })

      assert ia1.decoded_args_hash == ia2.decoded_args_hash
      refute ia1.decoded_args_hash == ib.decoded_args_hash
      assert ia1.decoded_envelope["numberPaths"] == ["/id"]
    end

    test "duplicate object keys produce unreadable intent preserving exact raw wire bytes" do
      dup_raw = ~s({"cmd":"ls","cmd":"rm -rf /"})
      single_last = ~s({"cmd":"rm -rf /"})

      assert {:ok, dup_intent} =
               ToolUseIntent.new(%{
                 call_id: "c-dup",
                 tool_name: "shell",
                 raw_json: dup_raw,
                 provider_event_span: @valid_span
               })

      assert {:ok, last_intent} =
               ToolUseIntent.new(%{
                 call_id: "c-last",
                 tool_name: "shell",
                 raw_json: single_last,
                 provider_event_span: @valid_span
               })

      assert dup_intent.tool_args_readable == false
      assert dup_intent.tool_args_unreadable_reason == :duplicate_key
      assert is_binary(dup_intent.tool_args_unreadable_explanation)
      assert dup_intent.decoded_args_hash == nil
      assert dup_intent.raw_args_hash == ToolArgsDecode.hash_bytes(dup_raw)
      assert dup_intent.tool_args_hash == dup_intent.raw_args_hash
      assert dup_intent.raw_json == dup_raw
      refute dup_intent.tool_args_hash == last_intent.tool_args_hash
    end

    test "malformed, non-UTF-8, missing, and oversized raw_json produce unreadable intents without raising" do
      cases = [
        {"", :missing_bytes},
        {"not json at all", :malformed_json},
        {~s({"unclosed": 1), :malformed_json},
        {<<0xFF, 0xFE, 0xFD>>, :invalid_utf8_or_surrogate},
        {~s([1, 2, 3]), :not_object},
        {~s({"n": 1e1001}), :number_out_of_bounds}
      ]

      for {raw, expected_reason} <- cases do
        assert {:ok, intent} =
                 ToolUseIntent.new(%{
                   call_id: "c-bad",
                   tool_name: "custom",
                   raw_json: raw,
                   provider_event_span: @valid_span
                 })

        assert intent.tool_args_readable == false
        assert intent.tool_args_unreadable_reason == expected_reason
        assert is_binary(intent.tool_args_unreadable_explanation)
        assert intent.raw_args_hash == ToolArgsDecode.hash_bytes(raw)
        assert intent.tool_args_hash == intent.raw_args_hash
        assert intent.decoded_args_hash == nil
        assert intent.raw_json == raw
      end

      oversized_raw = ~s({"blob":"#{String.duplicate("a", 512)}"})

      assert {:ok, intent} =
               ToolUseIntent.new(%{
                 call_id: "c-big",
                 tool_name: "upload",
                 raw_json: oversized_raw,
                 max_raw_bytes: 64,
                 provider_event_span: @valid_span
               })

      assert intent.tool_args_readable == false
      assert intent.tool_args_unreadable_reason == :size_limit_exceeded
      assert intent.tool_args_hash == ToolArgsDecode.hash_bytes(oversized_raw)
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
      assert intent.tool_args_readable == false
      assert intent.tool_args_unreadable_reason == :size_limit_exceeded
      assert intent.raw_json == raw
      assert intent.raw_args_hash == ToolArgsDecode.hash_bytes(raw)
      assert intent.tool_args_hash == ToolArgsDecode.hash_bytes(raw)
      assert intent.tool_args_size_bytes == byte_size(raw)
      refute intent.tool_args_hash == ToolArgsDecode.hash_bytes(JSON.encode!(:too_large))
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
