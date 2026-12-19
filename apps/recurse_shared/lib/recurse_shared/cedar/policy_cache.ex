defmodule Recurse.Cedar.PolicyCache do
  @moduledoc """
  Supervised ETS cache of pre-parsed Cedar `PolicySet` NIF resource handles
  (`ResourceArc<CompiledPolicySet>`), keyed by policy hash.

  ## Design (ETS-owner GenServer)

  The GenServer exists strictly to own the ETS table lifetime and enforce the
  bounded-size cap (`:max_entries`, default `256`). Hot-path lookups read
  directly from ETS with `read_concurrency: true` without touching the
  GenServer mailbox.

  Entries are keyed either by:
    * `{:source_sha256, <<_::256>>}` — SHA-256 of exact Cedar source bytes
      (used transparently by `Recurse.Cedar.evaluate_with_entities/3`).
    * `{:canonical_hash, <<_::256>>}` — verified Cedar canonical policy hash
      (used by policy bundle loaders at activation time).

  Failed parses are never cached. If the cache table has not been started
  (e.g. isolated unit tests that bypass the application supervisor), callers
  transparently fall back to uncached NIF compilation.
  """

  use GenServer

  alias Recurse.Cedar.Nif

  @default_table :recurse_cedar_policy_cache
  @default_max_entries 256

  @type cache_key :: {:source_sha256, <<_::256>>} | {:canonical_hash, <<_::256>>}

  # ---------------------------------------------------------------------------
  # Public API
  # ---------------------------------------------------------------------------

  @doc """
  Start the supervised `PolicyCache` ETS owner.

  Options:
    * `:name` — GenServer registered name (default `__MODULE__`, or `nil` for unnamed).
    * `:table` — ETS table name (default `#{inspect(@default_table)}`).
    * `:max_entries` — soft cap before oldest entries are evicted (default `#{@default_max_entries}`).
  """
  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts \\ []) do
    {name, opts} = Keyword.pop(opts, :name, __MODULE__)

    gen_opts =
      if is_nil(name), do: [hibernate_after: 30_000], else: [name: name, hibernate_after: 30_000]

    GenServer.start_link(__MODULE__, opts, gen_opts)
  end

  @doc """
  Look up or compile a `ResourceArc<CompiledPolicySet>` by source bytes.

  Computes `SHA-256(policy_source)` and checks ETS lock-free before invoking
  `Recurse.Cedar.Nif.compile_policy_set/1`.
  """
  @spec get_or_compile(binary(), keyword()) :: {:ok, reference()} | {:error, binary()}
  def get_or_compile(policy_source, opts \\ []) when is_binary(policy_source) do
    table = Keyword.get(opts, :table, @default_table)
    server = Keyword.get(opts, :server, __MODULE__)
    max_entries = Keyword.get(opts, :max_entries, @default_max_entries)
    key = {:source_sha256, :crypto.hash(:sha256, policy_source)}

    case lookup(table, key) do
      {:ok, ref} ->
        {:ok, ref}

      :miss ->
        compile_and_store(table, server, max_entries, [key], policy_source)
    end
  end

  @doc """
  Look up or compile a `ResourceArc<CompiledPolicySet>` keyed by a verified
  32-byte `policy_hash` (e.g. `PolicyBundleRef.canonical_hash`).

  Checks `{:canonical_hash, policy_hash}` first (zero hashing on hit), then
  falls back to `{:source_sha256, SHA-256(policy_source)}` before compiling
  once and caching under both keys.
  """
  @spec get_or_compile_by_hash(<<_::256>>, binary(), keyword()) ::
          {:ok, reference()} | {:error, binary()}
  def get_or_compile_by_hash(<<_::256>> = policy_hash, policy_source, opts \\ [])
      when is_binary(policy_source) do
    table = Keyword.get(opts, :table, @default_table)
    server = Keyword.get(opts, :server, __MODULE__)
    max_entries = Keyword.get(opts, :max_entries, @default_max_entries)
    hash_key = {:canonical_hash, policy_hash}

    case lookup(table, hash_key) do
      {:ok, ref} ->
        {:ok, ref}

      :miss ->
        source_key = {:source_sha256, :crypto.hash(:sha256, policy_source)}

        case lookup(table, source_key) do
          {:ok, ref} ->
            put_entries(table, server, max_entries, [hash_key], ref)
            {:ok, ref}

          :miss ->
            compile_and_store(table, server, max_entries, [hash_key, source_key], policy_source)
        end
    end
  end

  @doc """
  Direct lock-free lookup by verified 32-byte `policy_hash`.
  """
  @spec get_by_hash(<<_::256>>, keyword()) :: {:ok, reference()} | :miss
  def get_by_hash(<<_::256>> = policy_hash, opts \\ []) do
    table = Keyword.get(opts, :table, @default_table)
    lookup(table, {:canonical_hash, policy_hash})
  end

  @doc """
  Remove all cached compiled handles (primarily for tests).
  """
  @spec clear(keyword()) :: :ok
  def clear(opts \\ []) do
    table = Keyword.get(opts, :table, @default_table)

    if table_exists?(table) do
      :ets.delete_all_objects(table)
    end

    :ok
  end

  @doc """
  Return current ETS entry count (or `0` if cache table is not started).
  """
  @spec size(keyword()) :: non_neg_integer()
  def size(opts \\ []) do
    table = Keyword.get(opts, :table, @default_table)

    case :ets.info(table, :size) do
      n when is_integer(n) -> n
      :undefined -> 0
    end
  end

  # ---------------------------------------------------------------------------
  # GenServer callbacks
  # ---------------------------------------------------------------------------

  @impl true
  def init(opts) do
    table = Keyword.get(opts, :table, @default_table)
    max_entries = Keyword.get(opts, :max_entries, @default_max_entries)
    Process.set_label({:recurse_cedar_policy_cache, table})

    tid =
      :ets.new(table, [
        :named_table,
        :public,
        :set,
        read_concurrency: true,
        write_concurrency: true
      ])

    {:ok, %{table: tid, table_name: table, max_entries: max_entries}}
  end

  @impl true
  def handle_cast(:maybe_evict, %{table: tid, max_entries: max_entries} = state) do
    evict_overflow(tid, max_entries)
    {:noreply, state}
  end

  # ---------------------------------------------------------------------------
  # Internal helpers
  # ---------------------------------------------------------------------------

  defp lookup(table, key) do
    case :ets.lookup(table, key) do
      [{^key, ref, _ts}] when is_reference(ref) -> {:ok, ref}
      _ -> :miss
    end
  rescue
    ArgumentError -> :miss
  end

  defp compile_and_store(table, server, max_entries, keys, policy_source) do
    case Nif.compile_policy_set(policy_source) do
      {:ok, ref} when is_reference(ref) ->
        put_entries(table, server, max_entries, keys, ref)
        {:ok, ref}

      {:error, _reason} = err ->
        err
    end
  end

  defp put_entries(table, server, max_entries, keys, ref) do
    now = System.monotonic_time(:nanosecond)
    rows = Enum.map(keys, fn key -> {key, ref, now} end)

    try do
      :ets.insert(table, rows)

      case :ets.info(table, :size) do
        size when is_integer(size) and size > max_entries ->
          maybe_notify_evict(server)

        _ ->
          :ok
      end
    rescue
      ArgumentError -> :ok
    end
  end

  defp maybe_notify_evict(nil), do: :ok

  defp maybe_notify_evict(server) do
    GenServer.cast(server, :maybe_evict)
  catch
    :exit, _ -> :ok
  end

  defp evict_overflow(tid, max_entries) do
    size = :ets.info(tid, :size)

    if is_integer(size) and size > max_entries do
      excess = size - max_entries

      tid
      |> :ets.tab2list()
      |> Enum.sort_by(fn {_key, _ref, ts} -> ts end)
      |> Enum.take(excess)
      |> Enum.each(fn {key, _ref, _ts} -> :ets.delete(tid, key) end)
    end
  end

  defp table_exists?(table) do
    :ets.info(table) != :undefined
  end
end
