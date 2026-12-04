defmodule Recurse.Shared.UlidLazyInitTest do
  use ExUnit.Case, async: false

  alias Recurse.Shared.Ulid

  @pt_key {Ulid, :atomic_state}

  test "concurrent cold-start generate/0 without prior init/0 is race-free and strictly monotonic" do
    :persistent_term.erase(@pt_key)
    on_exit(fn -> Ulid.init() end)

    parent = self()

    tasks =
      for _ <- 1..32 do
        Task.async(fn ->
          receive do
            :go ->
              for _ <- 1..200, do: Ulid.generate()
          end
        end)
      end

    Enum.each(tasks, &send(&1.pid, :go))

    all_ulids =
      tasks
      |> Enum.flat_map(fn task ->
        ulids = Task.await(task, 10_000)
        assert ulids == Enum.sort(ulids)
        assert length(Enum.uniq(ulids)) == 200
        ulids
      end)

    _ = parent
    assert length(all_ulids) == 32 * 200
    assert length(Enum.uniq(all_ulids)) == 32 * 200
    assert {ref, secret} = :persistent_term.get(@pt_key)
    assert is_reference(ref)
    assert byte_size(secret) == 32
  end
end
