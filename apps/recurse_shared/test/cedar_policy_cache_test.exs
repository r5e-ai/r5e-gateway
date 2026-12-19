defmodule Recurse.Cedar.PolicyCacheTest do
  use ExUnit.Case, async: true

  alias Recurse.Cedar
  alias Recurse.Cedar.Nif
  alias Recurse.Cedar.PolicyCache

  @policy_allow_and_forbid ~S"""
  permit (principal, action == Action::"invoke_tool", resource);

  forbid (
    principal,
    action == Action::"invoke_tool",
    resource == ToolUse::"shell"
  ) when {
    principal.role == "intern"
  };
  """

  @entities_intern JSON.encode!([
                     %{
                       "uid" => %{"type" => "User", "id" => "alice"},
                       "attrs" => %{"role" => "intern"},
                       "parents" => []
                     }
                   ])

  @entities_admin JSON.encode!([
                    %{
                      "uid" => %{"type" => "User", "id" => "bob"},
                      "attrs" => %{"role" => "admin"},
                      "parents" => []
                    }
                  ])

  defp request_json(user_id, tool_name) do
    JSON.encode!(%{
      "principal" => ~s[User::"#{user_id}"],
      "action" => ~s[Action::"invoke_tool"],
      "resource" => ~s[ToolUse::"#{tool_name}"],
      "context" => %{}
    })
  end

  describe "ResourceArc<CompiledPolicySet> parity" do
    test "compiled evaluation matches uncached NIF across allow, deny, and matched policies" do
      {:ok, compiled} = Cedar.compile_policy_set(@policy_allow_and_forbid)
      assert is_reference(compiled)

      cases = [
        {request_json("alice", "read"), @entities_intern, :allow},
        {request_json("alice", "shell"), @entities_intern, :deny},
        {request_json("bob", "shell"), @entities_admin, :allow}
      ]

      for {req, ents, expected_decision} <- cases do
        {:ok, raw_json} = Nif.evaluate_with_entities(@policy_allow_and_forbid, req, ents)
        {:ok, compiled_json} = Nif.evaluate_compiled_with_entities(compiled, req, ents)
        assert compiled_json == raw_json

        assert {:ok, %{decision: ^expected_decision, matched_policies: matched}} =
                 Cedar.evaluate_compiled_with_entities(compiled, req, ents)

        assert is_list(matched)
        assert matched == Enum.sort(matched)

        assert {:ok, %{decision: ^expected_decision, matched_policies: ^matched}} =
                 Cedar.evaluate_with_entities(@policy_allow_and_forbid, req, ents)
      end
    end

    test "syntax errors return {:error, reason} and are never cached" do
      bad_source = "permit(principal, action ???;"
      table = :cedar_cache_err_test
      start_supervised!({PolicyCache, name: nil, table: table, max_entries: 16})

      assert {:error, reason} = PolicyCache.get_or_compile(bad_source, table: table, server: nil)
      assert is_binary(reason)
      assert String.contains?(reason, "cedar parse error")
      assert PolicyCache.size(table: table) == 0
    end
  end

  describe "ETS PolicyCache semantics" do
    test "reuses the exact same ResourceArc reference for identical source and canonical hash" do
      table = :cedar_cache_reuse_test
      {:ok, server} = start_supervised({PolicyCache, name: nil, table: table, max_entries: 16})
      opts = [table: table, server: server, max_entries: 16]

      canonical_hash = Cedar.canonical_hash(@policy_allow_and_forbid)

      assert :miss = PolicyCache.get_by_hash(canonical_hash, opts)

      assert {:ok, ref1} =
               PolicyCache.get_or_compile_by_hash(canonical_hash, @policy_allow_and_forbid, opts)

      assert is_reference(ref1)
      assert {:ok, ^ref1} = PolicyCache.get_by_hash(canonical_hash, opts)

      assert {:ok, ^ref1} =
               PolicyCache.get_or_compile_by_hash(canonical_hash, @policy_allow_and_forbid, opts)

      assert {:ok, ^ref1} = PolicyCache.get_or_compile(@policy_allow_and_forbid, opts)
    end

    test "evicts oldest entries once max_entries is exceeded" do
      table = :cedar_cache_evict_test
      max = 8
      {:ok, server} = start_supervised({PolicyCache, name: nil, table: table, max_entries: max})
      opts = [table: table, server: server, max_entries: max]

      for i <- 1..20 do
        src = ~s[permit(principal, action, resource == ToolUse::"t_#{i}");]
        assert {:ok, ref} = PolicyCache.get_or_compile(src, opts)
        assert is_reference(ref)
      end

      # Sync with the GenServer mailbox so async :maybe_evict casts have settled.
      _ = :sys.get_state(server)
      assert PolicyCache.size(opts) <= max
    end

    test "falls back cleanly to uncached compilation when ETS table does not exist" do
      missing_table = :cedar_cache_missing_test

      assert {:ok, ref} =
               PolicyCache.get_or_compile(@policy_allow_and_forbid,
                 table: missing_table,
                 server: nil
               )

      assert is_reference(ref)

      assert {:ok, %{decision: :deny}} =
               Cedar.evaluate_compiled_with_entities(
                 ref,
                 request_json("alice", "shell"),
                 @entities_intern
               )
    end
  end

  describe "concurrency, persistent_term, and GC safety" do
    test "concurrent evaluations across shared and distinct ResourceArc handles remain consistent" do
      {:ok, compiled} = Cedar.get_or_compile_policy_set(@policy_allow_and_forbid)

      req_allow = request_json("alice", "read")
      req_deny = request_json("alice", "shell")

      tasks =
        for worker <- 1..24 do
          Task.async(fn ->
            for iter <- 1..100 do
              if rem(worker + iter, 2) == 0 do
                assert {:ok, %{decision: :allow}} =
                         Cedar.evaluate_compiled_with_entities(
                           compiled,
                           req_allow,
                           @entities_intern
                         )
              else
                assert {:ok, %{decision: :deny}} =
                         Cedar.evaluate_compiled_with_entities(
                           compiled,
                           req_deny,
                           @entities_intern
                         )
              end
            end

            :ok
          end)
        end

      assert Enum.all?(Task.await_many(tasks, 15_000), &(&1 == :ok))
    end

    test "rapid allocation, persistent_term swap/erase, and forced GC are memory-safe" do
      pt_key = {__MODULE__, :pt_swap, System.unique_integer([:positive])}

      on_exit(fn ->
        _ = :persistent_term.erase(pt_key)
      end)

      policy_a = ~s[permit(principal, action, resource == ToolUse::"a");]
      policy_b = ~s[permit(principal, action, resource == ToolUse::"b");]

      {:ok, ref_a} = Cedar.compile_policy_set(policy_a)
      {:ok, ref_b} = Cedar.compile_policy_set(policy_b)
      :persistent_term.put(pt_key, ref_a)

      req_a = request_json("alice", "a")
      req_b = request_json("alice", "b")

      readers =
        for _ <- 1..12 do
          Task.async(fn ->
            for _ <- 1..100 do
              handle = :persistent_term.get(pt_key)

              {:ok, res_a} =
                Cedar.evaluate_compiled_with_entities(handle, req_a, @entities_intern)

              {:ok, res_b} =
                Cedar.evaluate_compiled_with_entities(handle, req_b, @entities_intern)

              # Exactly one of tool "a" or "b" is allowed depending on which handle was read.
              assert res_a.decision != res_b.decision
            end

            :ok
          end)
        end

      for i <- 1..25 do
        :persistent_term.put(pt_key, if(rem(i, 2) == 0, do: ref_a, else: ref_b))
        Process.sleep(1)
      end

      assert Enum.all?(Task.await_many(readers, 15_000), &(&1 == :ok))
      :persistent_term.erase(pt_key)

      # Allocate and immediately drop many compiled PolicySets to exercise ResourceArc destructor under GC.
      for i <- 1..150 do
        src = ~s[permit(principal, action, resource == ToolUse::"ephemeral_#{i}");]
        {:ok, ref} = Cedar.compile_policy_set(src)

        assert {:ok, %{decision: :allow}} =
                 Cedar.evaluate_compiled_with_entities(
                   ref,
                   request_json("alice", "ephemeral_#{i}"),
                   @entities_intern
                 )
      end

      :erlang.garbage_collect()

      # Pre-existing compiled handles remain completely usable after GC.
      assert {:ok, %{decision: :allow}} =
               Cedar.evaluate_compiled_with_entities(ref_a, req_a, @entities_intern)

      assert {:ok, %{decision: :deny}} =
               Cedar.evaluate_compiled_with_entities(ref_a, req_b, @entities_intern)
    end
  end
end
