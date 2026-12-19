defmodule Recurse.Gateway.Provenance.SpoolKeys do
  @moduledoc """
  Holds the keys recorded content is encrypted under while it waits on
  this gateway's disk (`Recurse.Gateway.Provenance.Spool`), and retires
  them once nothing waits under them.

  ## The keys

    * **Spool identity.** A pure FIPS 203 ML-KEM-1024 key pair (`v2`,
      CNSA 2.0) per deployment. Its public half (1,568 bytes) is on disk;
      its private half (3,168 bytes) is envelope-sealed under a random
      32-byte key locked by the customer's key service
      (`Recurse.Providers.KeyService.wrap/3`, with context
      `urn:r5e:spool-identity-v2:<deployment>:<id>:<sha384(public)>`,
      so a locked key moved to another identity, or a public key swapped
      on disk, does not unlock). Legacy `v1` X25519 identities on disk
      remain readable until their epochs retire. Each identity is written
      once, wrapped key and public key together in one file, fsynced and
      renamed into place and its directory fsynced, before anything is
      sealed to it.
    * **Epoch keys.** A random 32-byte key per epoch. Every new file is
      written under the current epoch. A new epoch begins at start, every
      `epoch_seconds`, and whenever a disposal is recorded. An epoch's key
      is sealed to the identity's public key (no key service call) and
      written to disk, fsynced, before it is used for a single byte.

  So encrypting needs nothing but memory: no key service call and no
  public-key operation on any request. Reading back what an earlier run
  left behind needs the identity's private key, and so the key service.
  It is unlocked at start (and retried in the background while the key
  service cannot be reached), used to open the earlier epochs' keys, and
  dropped again.

  If the key service cannot be reached when a new `v2` identity must be
  written, the gateway still records: the current epoch's key is held in
  memory only and sealed to disk as soon as a `v2` identity can be made.
  Content written during any memory-only window and not yet shipped is lost
  if the gateway stops before sealing completes; every such window is logged:

    * First boot of a deployment while the key service is unreachable.
    * Upgrading from a legacy `v1` X25519 identity to a `v2` ML-KEM-1024
      identity while the key service is unreachable (`v1` identities are
      read-only and are never sealed to).
    * Replacement `v2` identity creation failing after an existing identity
      fails public-key verification or becomes `:not_unwrappable` while the
      key service is unreachable.
    * Disk write failure when sealing a new epoch key file to disk.

  ## Retiring

  An epoch that is no longer current, has been so for `grace_seconds`,
  and under which no file waits (in the spool or the content directory)
  is retired: its key is dropped from memory and its sealed key file
  overwritten with zeros, synced and removed. From then on nothing
  written under it can be read, including whatever is left of shipped
  and removed files in freed disk blocks. Overwriting in place is
  best-effort on copy-on-write file systems and SSDs (APFS among them):
  old blocks of the sealed key file may survive, but they open only with
  the identity's private key, that is with the customer's key service,
  whose administrator can end even that by retiring the key version.
  Operators should drain waiting spool content before disabling a KMS key
  version or raising OpenBao Transit's `min_decryption_version`: when the
  key service reports `:key_not_available` / `:not_unwrappable` at startup,
  this process marks that spool identity and its waiting epochs `:lost` in
  memory/ETS, provisions a fresh `v2` identity so new traffic does not
  wedge, and logs loudly — while preserving the wrapped identity and
  waiting epoch key files on disk so operators can recover waiting epochs
  after restoring the KMS key configuration and restarting the gateway.

  ## What is in memory

  Epoch keys live in a `:protected` ETS table owned by this process, so
  that capture reads them without a message round trip. Like any memory
  of this node they are readable by code running in the node and are
  included in crash dumps; `format_status/1` keeps them out of crash
  reports of this process. The identity's private key is held only while
  earlier epochs are being opened.

  ## Files that are not waiting for anything

  A temporary file of a call whose process died is removed a little
  after the process went (`orphan_grace_seconds`); at start, any left by
  an earlier run of the node are removed. A file placed in the content
  directory whose record never reached the log (the gateway stopped in
  between) is removed after the pipeline has been flushed and shipped
  completely, when it is older than `gc_margin_seconds` before the flush
  began. `Recurse.Provenance.Pipeline.flush/1` answers `:ok` only when
  every shipper has put every record captured before it into the index
  and the content they name into the content store; during an outage of
  either it answers an error and nothing is removed, however long the
  outage lasts. After an `:ok`, a file that old is named by no record
  still waiting, and shipped content is no longer needed on disk. Placing
  content that already waits touches the file, so a file still wanted by
  a newer record is never that old.
  """

  use GenServer

  require Logger

  alias Recurse.Gateway.Provenance.Spool

  @table __MODULE__
  @default_epoch_seconds 900
  @default_grace_seconds 60
  @default_sweep_ms 30_000
  @default_gc_ms 300_000
  @default_gc_margin_seconds 600
  @default_orphan_grace_seconds 120
  @retry_ms 5_000
  @verify_timeout_ms 5_000

  # -- reading keys (any process) -------------------------------------------

  @doc "Whether encrypted staging is running on this node."
  @spec running?() :: boolean()
  def running?, do: :ets.whereis(@table) != :undefined

  @doc "The current epoch and its key, for writing."
  @spec current() :: {:ok, Spool.epoch_id(), Spool.key()} | :error
  def current do
    case :ets.lookup(@table, :current) do
      [{:current, epoch, dek}] -> {:ok, epoch, dek}
      [] -> :error
    end
  rescue
    ArgumentError -> :error
  end

  @doc """
  The key of an epoch, for reading. `{:error, {:key_service_unavailable,
  _}}` while the identity that opens it cannot be unlocked yet;
  `{:error, :staged_content_lost}` when it never will be.
  """
  @spec fetch(Spool.epoch_id()) :: {:ok, Spool.key()} | {:error, term()}
  def fetch(<<_::128>> = epoch) do
    case :ets.lookup(@table, {:epoch, epoch}) do
      [{_, :ready, dek}] -> {:ok, dek}
      [{_, :pending}] -> {:error, {:key_service_unavailable, :spool_identity_locked}}
      [{_, :lost}] -> {:error, :staged_content_lost}
      [] -> {:error, :staged_content_lost}
    end
  rescue
    ArgumentError -> {:error, {:key_service_unavailable, :spool_keys_not_running}}
  end

  def fetch(_other), do: {:error, :staged_content_lost}

  @doc "Where streaming calls keep their temporary files."
  @spec spool_dir() :: Path.t() | nil
  def spool_dir do
    case :ets.lookup(@table, :spool_dir) do
      [{:spool_dir, dir}] -> dir
      [] -> nil
    end
  rescue
    ArgumentError -> nil
  end

  @doc """
  Note a temporary file owned by the calling process, so it is removed
  if that process dies without finishing with it. Never waits.
  """
  @spec watch(Path.t()) :: :ok
  def watch(path), do: GenServer.cast(__MODULE__, {:watch, self(), path})

  @doc """
  A temporary file noted with `watch/1` has been finished with or
  removed by its owner. A process that serves many calls would otherwise
  be watched once more for each of them until it ends. Never waits.
  """
  @spec unwatch(Path.t()) :: :ok
  def unwatch(path) do
    if running?(), do: GenServer.cast(__MODULE__, {:unwatch, path})
    :ok
  end

  @doc "Begin a new epoch now, as after a disposal. Uses EEP-76 priority delivery; never waits."
  @spec rotate_async() :: :ok
  def rotate_async do
    case priority_alias() do
      {:ok, alias_ref} ->
        :erlang.send(alias_ref, :priority_rotate, [:priority])
        :ok

      :error ->
        if running?(), do: GenServer.cast(__MODULE__, :rotate)
        :ok
    end
  end

  @doc """
  Begin a new epoch and answer when it is in use.

  Uses an OTP 28/29 EEP-76 priority message (`:erlang.alias([:priority])`) so
  urgent key rotation jumps ahead of queued `:watch` / `:unwatch` traffic.
  """
  @spec rotate(timeout()) :: :ok
  def rotate(timeout \\ 30_000) do
    case priority_call(:priority_rotate_sync, timeout) do
      {:ok, :ok} -> :ok
      {:error, :no_alias} -> GenServer.call(__MODULE__, :rotate_now, timeout)
    end
  end

  @doc """
  Emergency kill-switch / pause for new spool writes.

  Delivered via EEP-76 priority message so it jumps ahead of any mailbox
  backlog, immediately removing `:current` from ETS (failing closed for new
  staged writes) while keeping existing epoch keys readable for in-flight
  shippers.
  """
  @spec emergency_pause(timeout()) :: :ok
  def emergency_pause(timeout \\ 30_000) do
    case priority_call(:priority_pause, timeout) do
      {:ok, :ok} -> :ok
      {:error, :no_alias} -> GenServer.call(__MODULE__, :pause_now, timeout)
    end
  end

  @doc """
  Resume spool writes after `emergency_pause/1`, rotating to a fresh epoch key
  before exposing `:current` in ETS. Delivered via EEP-76 priority message.
  """
  @spec resume(timeout()) :: :ok
  def resume(timeout \\ 30_000) do
    case priority_call(:priority_resume, timeout) do
      {:ok, :ok} -> :ok
      {:error, :no_alias} -> GenServer.call(__MODULE__, :resume_now, timeout)
    end
  end

  @doc "Whether spool writes are currently halted via `emergency_pause/1`."
  @spec paused?() :: boolean()
  def paused? do
    case :ets.lookup(@table, :paused) do
      [{:paused, true}] -> true
      _ -> false
    end
  rescue
    ArgumentError -> false
  end

  @doc "Retire what can be retired now and answer which epochs remain. For tests."
  @spec sweep() :: %{current: Spool.epoch_id(), held: [Spool.epoch_id()]}
  def sweep, do: GenServer.call(__MODULE__, :sweep_now, 60_000)

  @doc "Remove content files no record waits for, now. For tests."
  @spec collect() :: {:ok, non_neg_integer()} | {:error, term()}
  def collect, do: GenServer.call(__MODULE__, :collect_now, 120_000)

  defp priority_alias do
    case :ets.lookup(@table, :priority_alias) do
      [{:priority_alias, ref}] when is_reference(ref) -> {:ok, ref}
      _ -> :error
    end
  rescue
    ArgumentError -> :error
  end

  defp priority_call(tag, timeout) do
    with {:ok, alias_ref} <- priority_alias(),
         pid when is_pid(pid) <- Process.whereis(__MODULE__) do
      mon = Process.monitor(pid)
      ref = make_ref()
      :erlang.send(alias_ref, {tag, self(), ref}, [:priority])

      receive do
        {^ref, reply} ->
          Process.demonitor(mon, [:flush])
          {:ok, reply}

        {:DOWN, ^mon, :process, ^pid, reason} ->
          exit({reason, {__MODULE__, tag, []}})
      after
        timeout ->
          Process.demonitor(mon, [:flush])
          exit({:timeout, {__MODULE__, tag, []}})
      end
    else
      _ -> {:error, :no_alias}
    end
  end

  # -- process -----------------------------------------------------------------

  @doc """
  Start the key holder.

    * `:dir` — the deployment's evidence directory (required)
    * `:deployment` — the deployment id (required)
    * `:keys` — `{module, state}` of a `Recurse.Providers.KeyService` (required)
    * `:pipeline` — the pipeline whose content directory is swept
    * `:epoch_seconds`, `:grace_seconds`, `:sweep_ms`, `:gc_ms`,
      `:gc_margin_seconds`, `:orphan_grace_seconds` — see the moduledoc
    * `:retry_ms` — how often an identity that cannot be unlocked or
      written yet is tried again (default #{@retry_ms})
  """
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @impl true
  def init(opts) do
    dir = Keyword.fetch!(opts, :dir)
    deployment = Keyword.fetch!(opts, :deployment)
    Process.set_label({:recurse_spool_keys, deployment})

    keys_dir = Path.join(dir, "spool-keys")
    spool = Path.join(dir, "spool")
    content = Path.join(dir, "content")

    for d <- [dir, keys_dir, spool, content, Path.join(dir, "quarantine")] do
      File.mkdir_p!(d)
      File.chmod!(d, 0o700)
    end

    priority_alias = :erlang.alias([:priority])
    table = :ets.new(@table, [:named_table, :protected, :set, read_concurrency: true])
    :ets.insert(table, {:spool_dir, spool})
    :ets.insert(table, {:priority_alias, priority_alias})
    :ets.insert(table, {:paused, false})

    state = %{
      deployment: deployment,
      keys: Keyword.fetch!(opts, :keys),
      keys_dir: keys_dir,
      spool_dir: spool,
      content_dir: content,
      pipeline: Keyword.get(opts, :pipeline),
      epoch_seconds: Keyword.get(opts, :epoch_seconds, @default_epoch_seconds),
      grace_seconds: Keyword.get(opts, :grace_seconds, @default_grace_seconds),
      gc_margin_seconds: Keyword.get(opts, :gc_margin_seconds, @default_gc_margin_seconds),
      orphan_grace_ms:
        Keyword.get_lazy(opts, :orphan_grace_ms, fn ->
          Keyword.get(opts, :orphan_grace_seconds, @default_orphan_grace_seconds) * 1000
        end),
      identity: nil,
      identities: %{},
      # epoch => %{since: monotonic seconds it stopped being current | nil,
      #            identity: id | nil (memory-only), file: path | nil}
      epochs: %{},
      current: nil,
      watched: %{},
      retry: nil,
      retry_ms: Keyword.get(opts, :retry_ms, @retry_ms),
      priority_alias: priority_alias,
      paused?: false
    }

    sweep_orphans_from_earlier_runs(spool)

    state =
      state
      |> load_identities()
      |> load_epochs()
      |> open_or_make_identity()
      |> new_epoch()

    schedule(:rotate, state.epoch_seconds * 1000)
    schedule(:sweep, Keyword.get(opts, :sweep_ms, @default_sweep_ms))
    schedule(:collect, Keyword.get(opts, :gc_ms, @default_gc_ms))

    {:ok,
     Map.merge(state, %{
       sweep_ms: Keyword.get(opts, :sweep_ms, @default_sweep_ms),
       gc_ms: Keyword.get(opts, :gc_ms, @default_gc_ms)
     })}
  end

  # Nothing secret in a crash report of this process.
  @impl true
  def format_status(status) do
    Map.update(status, :state, nil, fn
      %{} = state -> Map.drop(state, [:identities, :epochs, :keys]) |> Map.put(:keys, :redacted)
      other -> other
    end)
  end

  @impl true
  def handle_cast(:rotate, state), do: {:noreply, rotate_now(state)}

  def handle_cast({:watch, pid, path}, state) do
    ref = Process.monitor(pid)
    {:noreply, %{state | watched: Map.put(state.watched, ref, path)}}
  end

  def handle_cast({:unwatch, path}, state) do
    case Enum.find(state.watched, fn {_ref, watched} -> watched == path end) do
      {ref, _path} ->
        Process.demonitor(ref, [:flush])
        {:noreply, %{state | watched: Map.delete(state.watched, ref)}}

      nil ->
        {:noreply, state}
    end
  end

  @impl true
  def handle_call(:rotate_now, _from, state), do: {:reply, :ok, rotate_now(state)}
  def handle_call(:pause_now, _from, state), do: {:reply, :ok, pause_now(state)}
  def handle_call(:resume_now, _from, state), do: {:reply, :ok, resume_now(state)}

  def handle_call(:sweep_now, _from, state) do
    state = retire(state, in_use(state), System.monotonic_time(:second))
    {:reply, %{current: state.current, held: Map.keys(state.epochs) -- [state.current]}, state}
  end

  def handle_call(:collect_now, _from, state), do: {:reply, collect_now(state), state}

  @impl true
  def handle_info(:priority_rotate, state), do: {:noreply, rotate_now(state)}

  def handle_info({:priority_rotate_sync, caller, ref}, state) do
    state = rotate_now(state)
    send(caller, {ref, :ok})
    {:noreply, state}
  end

  def handle_info({:priority_pause, caller, ref}, state) do
    state = pause_now(state)
    send(caller, {ref, :ok})
    {:noreply, state}
  end

  def handle_info({:priority_resume, caller, ref}, state) do
    state = resume_now(state)
    send(caller, {ref, :ok})
    {:noreply, state}
  end

  def handle_info(:rotate, state) do
    schedule(:rotate, state.epoch_seconds * 1000)
    {:noreply, rotate_now(state)}
  end

  def handle_info(:sweep, state) do
    schedule(:sweep, state.sweep_ms)
    me = self()
    started = System.monotonic_time(:second)
    dirs = {state.spool_dir, state.content_dir}
    Task.start(fn -> send(me, {:in_use, scan(dirs), started}) end)
    {:noreply, state}
  end

  def handle_info({:in_use, used, started}, state), do: {:noreply, retire(state, used, started)}

  def handle_info(:collect, state) do
    schedule(:collect, state.gc_ms)
    snapshot = Map.take(state, [:pipeline, :content_dir, :gc_margin_seconds])
    Task.start(fn -> collect_now(snapshot) end)
    {:noreply, state}
  end

  def handle_info(:retry_identity, state),
    do: {:noreply, open_or_make_identity(%{state | retry: nil})}

  def handle_info({:DOWN, ref, :process, _pid, _reason}, state) do
    {path, watched} = Map.pop(state.watched, ref)
    if path, do: Process.send_after(self(), {:reap, path}, state.orphan_grace_ms)
    {:noreply, %{state | watched: watched}}
  end

  # A call that ended normally removed or moved its file long ago.
  def handle_info({:reap, path}, state) do
    case File.rm(path) do
      :ok -> Logger.info("evidence: removed the temporary file of a call that did not finish")
      _ -> :ok
    end

    {:noreply, state}
  end

  def handle_info(_other, state), do: {:noreply, state}

  # -- identity ----------------------------------------------------------------

  defp load_identities(state) do
    identities =
      for path <- Path.wildcard(Path.join(state.keys_dir, "identity-*.json")),
          {:ok, text} <- [File.read(path)],
          {:ok, doc} <- [JSON.decode(text)],
          {:ok, id, identity} <- [decode_identity_doc(doc, state.deployment, path)],
          into: %{} do
        {id, identity}
      end

    # Legacy v1 (X25519) identities are strictly READ-ONLY. Never select a v1
    # identity as the active sealing identity for new durable epoch wraps.
    newest_v2 =
      identities
      |> Enum.filter(fn {_id, i} -> i.version == 2 end)
      |> Enum.max_by(fn {_id, i} -> i.created end, fn -> nil end)
      |> case do
        nil -> nil
        {id, _} -> id
      end

    %{state | identities: identities, identity: newest_v2}
  end

  defp decode_identity_doc(
         %{
           "v" => 2,
           "alg" => "ml-kem-1024",
           "deployment" => deployment,
           "identity" => id,
           "public" => pub64,
           "wrapped" => wrapped64,
           "sealedPrivate" => sealed_priv64
         } = doc,
         deployment,
         path
       ) do
    with true <- is_binary(id) and id =~ ~r/\A[0-9a-f]{32}\z/,
         {:ok, <<_::12_544>> = public} <- Base.decode64(pub64),
         {:ok, wrapped} <- Base.decode64(wrapped64),
         {:ok, <<_::25_472>> = sealed_private} <- Base.decode64(sealed_priv64) do
      {:ok, id,
       %{
         version: 2,
         alg: "ml-kem-1024",
         public: public,
         wrapped: wrapped,
         sealed_private: sealed_private,
         created: doc["createdAt"],
         file: path,
         private: nil,
         verified?: false
       }}
    else
      _ -> :error
    end
  end

  defp decode_identity_doc(
         %{
           "deployment" => deployment,
           "identity" => id,
           "public" => pub64,
           "wrapped" => wrapped64
         } = doc,
         deployment,
         path
       ) do
    with true <- Map.get(doc, "v", 1) == 1,
         true <- is_binary(id) and id =~ ~r/\A[0-9a-f]{32}\z/,
         {:ok, <<_::256>> = public} <- Base.decode64(pub64),
         {:ok, wrapped} <- Base.decode64(wrapped64) do
      {:ok, id,
       %{
         version: 1,
         alg: "x25519",
         public: public,
         wrapped: wrapped,
         sealed_private: nil,
         created: doc["createdAt"],
         file: path,
         private: nil,
         verified?: false
       }}
    else
      _ -> :error
    end
  end

  defp decode_identity_doc(_doc, _deployment, _path), do: :error

  # Unlock the identities (to check each public key and to open what earlier
  # runs left), or make a fresh ML-KEM-1024 identity if there is none.
  defp open_or_make_identity(state) do
    state = Enum.reduce(Map.keys(state.identities), state, &unlock_identity/2)
    state = if active_v2_identity?(state), do: state, else: make_identity(state)
    state = reseal_epochs(state) |> drop_private_keys()

    waiting? =
      not active_v2_identity?(state) or
        Enum.any?(state.identities, fn {_, i} -> not i.verified? and not lost?(i) end)

    if waiting? and is_nil(state.retry),
      do: %{state | retry: Process.send_after(self(), :retry_identity, state.retry_ms)},
      else: state
  end

  defp active_v2_identity?(%{identity: nil}), do: false

  defp active_v2_identity?(%{identity: id, identities: identities}),
    do: match?(%{version: 2}, Map.get(identities, id))

  defp unlock_identity(id, state) do
    identity = state.identities[id]

    cond do
      identity.verified? or lost?(identity) ->
        state

      true ->
        case bounded(fn -> unwrap(state, id, identity) end) do
          {:ok, private} ->
            if Spool.public_of(private) == identity.public do
              identity = %{identity | private: private, verified?: true}
              state = put_in(state.identities[id], identity)
              open_epochs_of(state, id, private)
            else
              # Unlocking binds the public key, so this means the file was
              # altered after the unlock check was made. Never seal to it.
              Logger.error(
                "evidence: spool identity #{id} does not match its public key; it is not used"
              )

              lose_identity(state, id)
            end

          {:error, :not_unwrappable} ->
            Logger.error(
              "evidence: the key service cannot unlock spool identity #{id} " <>
                "(:not_unwrappable); marking waiting epochs lost in memory while preserving " <>
                "identity and epoch key files on disk for recovery after KMS configuration is restored and the gateway restarts"
            )

            lose_identity(state, id)

          {:error, reason} ->
            Logger.warning(
              "evidence: spool identity #{id} cannot be unlocked yet (#{inspect(reason)}); " <>
                "content an earlier run left waiting is shipped once it can"
            )

            state
        end
    end
  end

  defp lost?(identity), do: Map.get(identity, :lost?, false)

  # Epochs whose keys are only on disk under this identity cannot be opened
  # in this run. Those begun in this run still have their keys in memory
  # and are sealed again to another identity by `reseal_epochs/1`.
  #
  # Never destructively shred `identity-*.json` or waiting `epoch-*.json`
  # files here: a transient KMS misconfiguration (for example raising
  # `min_decryption_version` too early) must remain recoverable once the
  # operator fixes KMS and restarts the gateway.
  defp lose_identity(state, id) do
    identity = Map.get(state.identities, id)

    identities =
      case identity do
        %{} -> Map.put(state.identities, id, Map.put(identity, :lost?, true))
        nil -> state.identities
      end

    epochs =
      Enum.reduce(state.epochs, state.epochs, fn
        {epoch, %{identity: ^id} = e}, acc ->
          if match?([{_, :ready, _}], :ets.lookup(@table, {:epoch, epoch})) do
            acc
          else
            :ets.insert(@table, {{:epoch, epoch}, :lost})
            Map.put(acc, epoch, Map.put(e, :lost?, true))
          end

        _other, acc ->
          acc
      end)

    state = %{state | identities: identities, epochs: epochs}
    if state.identity == id, do: %{state | identity: nil}, else: state
  end

  defp make_identity(state) do
    {public, private} = Spool.identity_keypair_v2()
    wrap_key = :crypto.strong_rand_bytes(32)
    id = Base.encode16(:crypto.strong_rand_bytes(16), case: :lower)
    created_at = DateTime.utc_now() |> DateTime.to_iso8601()
    identity_path = Path.join(state.keys_dir, "identity-#{id}.json")

    with {:ok, sealed_private} <-
           Spool.seal_identity_private_v2(wrap_key, private, state.deployment, id, public),
         {:ok, wrapped} <- bounded(fn -> wrap_v2(state, id, public, wrap_key) end),
         :ok <-
           write_durably(identity_path, %{
             "v" => 2,
             "alg" => "ml-kem-1024",
             "deployment" => state.deployment,
             "identity" => id,
             "public" => Base.encode64(public),
             "wrapped" => Base.encode64(wrapped),
             "sealedPrivate" => Base.encode64(sealed_private),
             "keyService" => describe(state),
             "createdAt" => created_at
           }) do
      Logger.info(
        "evidence: content waiting on this gateway's disk is encrypted " <>
          "(spool identity #{id}, ml-kem-1024)"
      )

      identity = %{
        version: 2,
        alg: "ml-kem-1024",
        public: public,
        wrapped: wrapped,
        sealed_private: sealed_private,
        created: created_at,
        file: identity_path,
        private: nil,
        verified?: true
      }

      %{state | identity: id, identities: Map.put(state.identities, id, identity)}
    else
      {:error, reason} ->
        Logger.error(
          "evidence: no spool identity could be written (#{inspect(reason)}); content waiting " <>
            "on this gateway's disk is encrypted under a key held in memory only, and is lost if " <>
            "the gateway stops before the key service can be reached"
        )

        # Fail closed to memory-only behavior: never leave state.identity
        # pointing at a non-v2 identity.
        if active_v2_identity?(state), do: state, else: %{state | identity: nil}
    end
  end

  defp context(state, id, public),
    do:
      "urn:r5e:spool-identity:#{state.deployment}:#{id}:" <>
        Base.encode16(:crypto.hash(:sha256, public), case: :lower)

  defp context_v2(state, id, public),
    do:
      "urn:r5e:spool-identity-v2:#{state.deployment}:#{id}:" <>
        Base.encode16(:crypto.hash(:sha384, public), case: :lower)

  defp wrap_v2(%{keys: {module, keys}} = state, id, public, wrap_key),
    do: module.wrap(keys, wrap_key, context_v2(state, id, public))

  defp unwrap(%{keys: {module, keys}} = state, id, %{version: 2} = identity) do
    with {:ok, wrap_key} <-
           module.unwrap(keys, identity.wrapped, context_v2(state, id, identity.public)) do
      case Spool.open_identity_private_v2(
             wrap_key,
             identity.sealed_private,
             state.deployment,
             id,
             identity.public
           ) do
        {:ok, private} -> {:ok, private}
        {:error, :not_decryptable} -> {:error, :not_unwrappable}
      end
    end
  end

  defp unwrap(%{keys: {module, keys}} = state, id, identity),
    do: module.unwrap(keys, identity.wrapped, context(state, id, identity.public))

  defp describe(%{keys: {module, keys}}), do: module.describe(keys)

  # A key service that does not answer must not hold up the gateway's start.
  defp bounded(fun) do
    task = Task.async(fn -> safely(fun) end)

    case Task.yield(task, @verify_timeout_ms) || Task.shutdown(task, :brutal_kill) do
      {:ok, result} -> result
      _ -> {:error, {:key_service_unavailable, :timeout}}
    end
  end

  defp safely(fun) do
    fun.()
  rescue
    error -> {:error, {:key_service_unavailable, Exception.message(error)}}
  end

  defp drop_private_keys(state) do
    identities = Map.new(state.identities, fn {id, i} -> {id, %{i | private: nil}} end)
    %{state | identities: identities}
  end

  # -- epochs ------------------------------------------------------------------

  defp load_epochs(state) do
    now = System.monotonic_time(:second)

    epochs =
      for path <- Path.wildcard(Path.join(state.keys_dir, "epoch-*.json")),
          {:ok, text} <- [File.read(path)],
          {:ok, %{"epoch" => hex, "identity" => id} = doc} <- [JSON.decode(text)],
          doc["deployment"] == state.deployment,
          hex =~ ~r/\A[0-9a-f]{32}\z/,
          into: %{} do
        epoch = Base.decode16!(hex, case: :lower)
        :ets.insert(@table, {{:epoch, epoch}, :pending})
        {epoch, %{since: now, identity: id, file: path, doc: doc}}
      end

    %{state | epochs: epochs}
  end

  defp open_epochs_of(state, id, private) do
    Enum.reduce(state.epochs, state, fn
      {epoch, %{identity: ^id} = entry}, state ->
        open_single_epoch(state, epoch, entry, private)

      _other, state ->
        state
    end)
  end

  defp open_single_epoch(state, epoch, entry, private) do
    {doc, state} = resolve_epoch_doc(state, epoch, entry)

    case {:ets.lookup(@table, {:epoch, epoch}), doc} do
      {[{_, :ready, _}], _} ->
        state

      {_, %{} = resolved_doc} ->
        insert_opened_epoch(epoch, open_epoch_doc(resolved_doc, epoch, state.deployment, private))
        state

      _ ->
        Logger.error(
          "evidence: spool epoch #{Base.encode16(epoch, case: :lower)} cannot be opened (missing epoch document)"
        )

        :ets.insert(@table, {{:epoch, epoch}, :lost})
        state
    end
  end

  defp insert_opened_epoch(epoch, {:ok, dek}),
    do: :ets.insert(@table, {{:epoch, epoch}, :ready, dek})

  defp insert_opened_epoch(epoch, _error) do
    Logger.error("evidence: spool epoch #{Base.encode16(epoch, case: :lower)} cannot be opened")
    :ets.insert(@table, {{:epoch, epoch}, :lost})
  end

  defp resolve_epoch_doc(state, _epoch, %{doc: %{} = doc}), do: {doc, state}

  defp resolve_epoch_doc(state, epoch, %{doc: nil, file: path} = entry) when is_binary(path) do
    hex = Base.encode16(epoch, case: :lower)

    with {:ok, text} <- File.read(path),
         {:ok, %{"epoch" => ^hex, "deployment" => dep} = doc} <- JSON.decode(text),
         true <- dep == state.deployment do
      {doc, put_in(state.epochs[epoch], %{entry | doc: doc})}
    else
      _ -> {nil, state}
    end
  end

  defp resolve_epoch_doc(state, _epoch, _entry), do: {nil, state}

  defp open_epoch_doc(
         %{"v" => 2, "ciphertext" => ct64, "sealed" => sealed64},
         epoch,
         deployment,
         private
       ) do
    with {:ok, ct} <- Base.decode64(ct64),
         {:ok, sealed} <- Base.decode64(sealed64) do
      Spool.open_epoch_v2(ct, sealed, epoch, deployment, private)
    end
  end

  defp open_epoch_doc(%{} = doc, epoch, deployment, private) do
    with true <- Map.get(doc, "v", 1) == 1,
         {:ok, e} <- Base.decode64(doc["ephemeral"] || ""),
         {:ok, sealed} <- Base.decode64(doc["sealed"] || "") do
      Spool.open_epoch(e, sealed, epoch, deployment, private)
    end
  end

  defp new_epoch(state) do
    epoch = :crypto.strong_rand_bytes(16)
    dek = :crypto.strong_rand_bytes(32)

    state =
      case seal_to_identity(state, epoch, dek) do
        {:ok, file, doc} ->
          put_in(state.epochs[epoch], %{
            since: nil,
            identity: state.identity,
            file: file,
            doc: doc
          })

        :memory_only ->
          put_in(state.epochs[epoch], %{since: nil, identity: nil, file: nil, doc: nil})
      end

    # Written and synced before a single byte is encrypted under it.
    :ets.insert(@table, {{:epoch, epoch}, :ready, dek})

    unless Map.get(state, :paused?, false) do
      :ets.insert(@table, {:current, epoch, dek})
    end

    now = System.monotonic_time(:second)

    epochs =
      Map.new(state.epochs, fn
        {^epoch, e} -> {epoch, e}
        {other, %{since: nil} = e} -> {other, %{e | since: now}}
        pair -> pair
      end)

    %{state | epochs: epochs, current: epoch}
  end

  defp seal_to_identity(%{identity: nil}, _epoch, _dek), do: :memory_only

  defp seal_to_identity(state, epoch, dek) do
    # Strict v2 (ML-KEM-1024) sealing policy: never fall back to v1 X25519
    # for new durable epoch wraps.
    case Map.get(state.identities, state.identity) do
      %{version: 2} = identity ->
        hex = Base.encode16(epoch, case: :lower)
        path = Path.join(state.keys_dir, "epoch-#{hex}.json")

        with {:ok, doc} <- build_epoch_doc(identity, state, epoch, hex, dek),
             :ok <- write_durably(path, doc) do
          {:ok, path, doc}
        else
          error ->
            Logger.error(
              "evidence: a spool epoch key could not be written (#{inspect(error)}); held in memory only"
            )

            :memory_only
        end

      _ ->
        :memory_only
    end
  end

  defp build_epoch_doc(%{version: 2} = identity, state, epoch, hex, dek) do
    with {:ok, %{ciphertext: ct, sealed: sealed}} <-
           Spool.seal_epoch_v2(dek, epoch, state.deployment, identity.public) do
      {:ok,
       %{
         "v" => 2,
         "alg" => "ml-kem-1024",
         "deployment" => state.deployment,
         "epoch" => hex,
         "identity" => state.identity,
         "ciphertext" => Base.encode64(ct),
         "sealed" => Base.encode64(sealed),
         "createdAt" => DateTime.utc_now() |> DateTime.to_iso8601()
       }}
    end
  end

  # An epoch whose key is in memory but sealed to no usable v2 identity (one
  # begun while there was none, or sealed to an identity found not to be
  # what it claimed) is sealed to the current v2 identity as soon as there
  # is one, and the old sealed file is removed.
  defp reseal_epochs(%{identity: nil} = state), do: state

  defp reseal_epochs(state) do
    if active_v2_identity?(state) do
      Enum.reduce(state.epochs, state, &maybe_reseal_epoch/2)
    else
      state
    end
  end

  defp maybe_reseal_epoch({epoch, e}, state) do
    if usable_v2_epoch_identity?(state, e.identity) do
      state
    else
      reseal_ready_epoch(state, epoch, e)
    end
  end

  defp usable_v2_epoch_identity?(_state, nil), do: false

  defp usable_v2_epoch_identity?(state, id) do
    case Map.get(state.identities, id) do
      %{version: 2} = ident -> not lost?(ident)
      _ -> false
    end
  end

  defp reseal_ready_epoch(state, epoch, e) do
    with [{_, :ready, dek}] <- :ets.lookup(@table, {:epoch, epoch}),
         {:ok, file, doc} <- seal_to_identity(state, epoch, dek) do
      if e.file && e.file != file, do: shred(e.file)
      put_in(state.epochs[epoch], %{e | identity: state.identity, file: file, doc: doc})
    else
      _ -> state
    end
  end

  defp rotate_now(state), do: new_epoch(state)

  defp pause_now(state) do
    :ets.insert(@table, {:paused, true})
    :ets.delete(@table, :current)
    %{state | paused?: true}
  end

  defp resume_now(state) do
    :ets.insert(@table, {:paused, false})
    new_epoch(%{state | paused?: false})
  end

  # -- retiring -----------------------------------------------------------------

  defp scan({spool, content}) do
    for dir <- [spool, content],
        name <- ls(dir),
        path = Path.join(dir, name),
        {:ok, epoch} <- [Spool.epoch_of(path)],
        into: MapSet.new(),
        do: epoch
  end

  defp in_use(state), do: scan({state.spool_dir, state.content_dir})

  defp ls(dir) do
    case File.ls(dir) do
      {:ok, names} -> names
      _ -> []
    end
  end

  # Only epochs that were already past their grace when the scan began are
  # retired, so a file begun under an epoch just before it stopped being
  # current is always seen. Any read-only legacy v1 identity with no remaining
  # epochs is shredded and removed once its last epoch retires.
  defp retire(state, used, scan_started) do
    state =
      Enum.reduce(state.epochs, state, fn
        {epoch, %{since: since} = e}, state
        when epoch != state.current and is_integer(since) ->
          if not Map.get(e, :lost?, false) and since + state.grace_seconds <= scan_started and
               not MapSet.member?(used, epoch) do
            :ets.delete(@table, {:epoch, epoch})
            if e.file, do: shred(e.file)
            %{state | epochs: Map.delete(state.epochs, epoch)}
          else
            state
          end

        _other, state ->
          state
      end)

    retire_v1_identities(state)
  end

  defp retire_v1_identities(state) do
    case disk_epoch_identities(state.keys_dir) do
      {:ok, disk_referenced} ->
        mem_referenced =
          state.epochs
          |> Map.values()
          |> Enum.map(& &1.identity)
          |> Enum.reject(&is_nil/1)
          |> MapSet.new()

        referenced = MapSet.union(mem_referenced, disk_referenced)
        Enum.reduce(state.identities, state, &maybe_retire_v1_identity(&1, &2, referenced))

      :unsafe ->
        # Never retire a legacy v1 identity if any epoch file on disk cannot
        # be read or parsed; fail safe so waiting content stays recoverable.
        state
    end
  end

  defp disk_epoch_identities(keys_dir) do
    case File.ls(keys_dir) do
      {:ok, names} ->
        names
        |> Enum.filter(&(String.starts_with?(&1, "epoch-") and String.ends_with?(&1, ".json")))
        |> collect_disk_epoch_identities(keys_dir)

      {:error, _} ->
        :unsafe
    end
  end

  defp collect_disk_epoch_identities(names, keys_dir) do
    Enum.reduce_while(names, {:ok, MapSet.new()}, fn name, {:ok, acc} ->
      case read_epoch_identity(Path.join(keys_dir, name)) do
        {:ok, id} -> {:cont, {:ok, MapSet.put(acc, id)}}
        :error -> {:halt, :unsafe}
      end
    end)
  end

  defp read_epoch_identity(path) do
    with {:ok, text} <- File.read(path),
         {:ok, %{"identity" => id}} when is_binary(id) and id != "" <- JSON.decode(text) do
      {:ok, id}
    else
      _ -> :error
    end
  end

  defp maybe_retire_v1_identity({id, %{version: 1} = identity}, acc, referenced) do
    if lost?(identity) or MapSet.member?(referenced, id) do
      acc
    else
      if is_binary(identity[:file]), do: shred(identity.file)
      %{acc | identities: Map.delete(acc.identities, id)}
    end
  end

  defp maybe_retire_v1_identity(_other, acc, _referenced), do: acc

  defp shred(path) do
    with {:ok, %{size: size}} <- File.stat(path),
         {:ok, device} <- :file.open(path, [:raw, :binary, :write, :read]) do
      _ = :file.pwrite(device, 0, :binary.copy(<<0>>, size))
      _ = :file.datasync(device)
      :file.close(device)
    end

    _ = File.rm(path)
    sync_dir(Path.dirname(path))
  end

  # -- files no record waits for --------------------------------------------------

  defp collect_now(%{pipeline: nil}), do: {:ok, 0}

  defp collect_now(%{pipeline: pipeline, content_dir: dir, gc_margin_seconds: margin}) do
    started = System.os_time(:second)

    case Recurse.Provenance.Pipeline.flush(pipeline) do
      :ok ->
        limit = started - margin

        removed =
          for name <- ls(dir),
              path = Path.join(dir, name),
              {:ok, %{mtime: mtime, type: :regular}} <- [File.stat(path, time: :posix)],
              mtime < limit,
              File.rm(path) == :ok,
              reduce: 0,
              do: (n -> n + 1)

        if removed > 0,
          do:
            Logger.info(
              "evidence: removed #{removed} waiting content file(s) no record refers to"
            )

        {:ok, removed}

      error ->
        error
    end
  catch
    :exit, reason -> {:error, {:not_flushed, reason}}
  end

  # A file left by an earlier run of this node belonged to a call that can
  # no longer finish: no record refers to it.
  defp sweep_orphans_from_earlier_runs(spool) do
    {uptime_ms, _} = :erlang.statistics(:wall_clock)
    started = System.os_time(:second) - div(uptime_ms, 1000) - 1

    for name <- ls(spool),
        path = Path.join(spool, name),
        {:ok, %{mtime: mtime}} <- [File.stat(path, time: :posix)],
        mtime < started,
        do: File.rm(path)
  end

  # -- files ----------------------------------------------------------------------

  # Written beside, synced, renamed into place, and the directory synced,
  # so the file is either absent or whole, and is on disk when this returns.
  defp write_durably(path, doc) do
    partial = path <> ".partial-" <> Integer.to_string(System.unique_integer([:positive]))

    with {:ok, device} <- :file.open(partial, [:raw, :binary, :write, :exclusive]),
         :ok <- :file.change_mode(partial, 0o600),
         :ok <- :file.write(device, JSON.encode!(doc)),
         :ok <- :file.sync(device),
         :ok <- :file.close(device),
         :ok <- :file.rename(partial, path) do
      sync_dir(Path.dirname(path))
    else
      error ->
        _ = File.rm(partial)
        error
    end
  end

  defp sync_dir(dir) do
    with {:ok, device} <- :file.open(dir, [:raw, :read, :directory]) do
      _ = :file.sync(device)
      :file.close(device)
    end

    :ok
  rescue
    _ -> :ok
  end

  defp schedule(message, ms) when is_integer(ms) and ms > 0,
    do: Process.send_after(self(), message, ms)

  defp schedule(_message, _ms), do: nil
end
