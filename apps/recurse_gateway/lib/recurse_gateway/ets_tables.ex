defmodule Recurse.Gateway.EtsTables do
  @moduledoc """
  Supervised owner for gateway-wide public ETS tables whose lifetimes must
  outlive ephemeral HTTP request processes.

  Reads and writes bypass this GenServer and hit ETS directly; the process
  exists solely to own the tables for the lifetime of `RecurseGateway.Supervisor`
  and hibernates immediately after creating them.
  """

  use GenServer

  @tables [
    {:r5e_bypass_dns_cache, [:set, :public, :named_table, read_concurrency: true]},
    {Recurse.Gateway.Admin.AuditAgent.Runtime.RateLimit,
     [:public, :named_table, :duplicate_bag, read_concurrency: true]}
  ]

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts \\ []) do
    name = Keyword.get(opts, :name, __MODULE__)
    GenServer.start_link(__MODULE__, opts, name: name)
  end

  @doc """
  Ensure named ETS table `name` exists, owned by this supervised process
  whenever it is running rather than by the calling (potentially ephemeral)
  request process.
  """
  @spec ensure_table!(atom(), [term()]) :: :ok
  def ensure_table!(name, opts) when is_atom(name) and is_list(opts) do
    case :ets.whereis(name) do
      :undefined ->
        if Process.whereis(__MODULE__) do
          GenServer.call(__MODULE__, {:ensure_table, name, opts})
        else
          create_table(name, opts)
        end

      _ref ->
        :ok
    end
  end

  @impl true
  def init(_opts) do
    Enum.each(@tables, fn {name, opts} -> create_table(name, opts) end)
    {:ok, %{}, :hibernate}
  end

  @impl true
  def handle_call({:ensure_table, name, opts}, _from, state) do
    create_table(name, opts)
    {:reply, :ok, state, :hibernate}
  end

  defp create_table(name, opts) do
    case :ets.whereis(name) do
      :undefined ->
        try do
          :ets.new(name, opts)
          :ok
        rescue
          ArgumentError -> :ok
        end

      _ref ->
        :ok
    end
  end
end
