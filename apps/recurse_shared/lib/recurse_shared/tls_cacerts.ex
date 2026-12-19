defmodule Recurse.Shared.TlsCacerts do
  @moduledoc """
  Boot-time `:persistent_term` cache for system CA certificates
  (`:public_key.cacerts_get/0`).

  Reading OS CA bundles parses dozens to hundreds of PEM/DER certificates on
  every invocation. Caching the decoded DER list once at boot in
  `:persistent_term` makes outbound TLS handshakes (`StreamingProxy`,
  `WebSocketBridge`, `AuthPassthrough`, `EnvFlags.database_ssl_opts!/2`)
  lock-free and allocation-free on the hot path.
  """

  @pt_key {__MODULE__, :cacerts}

  @doc """
  Return the cached system CA certificates list, loading and caching once on
  first call if `warm/0` has not yet run.
  """
  @spec get() :: [term()]
  def get do
    case :persistent_term.get(@pt_key, :unset) do
      :unset -> load_and_cache()
      cacerts -> cacerts
    end
  end

  @doc """
  Pre-populate the `:persistent_term` cache at application boot.

  Returns `:ok` on success or `{:error, reason}` if the host has no readable
  OS CA trust store (so boot never crashes in minimal test environments).
  """
  @spec warm() :: :ok | {:error, term()}
  def warm do
    _ = load_and_cache()
    :ok
  rescue
    error -> {:error, error}
  catch
    kind, reason -> {:error, {kind, reason}}
  end

  @doc """
  Reload system CA certificates from `:public_key.cacerts_get/0` and replace
  the cached `:persistent_term` entry.
  """
  @spec refresh() :: [term()]
  def refresh do
    load_and_cache()
  end

  @doc """
  Erase the cached `:persistent_term` entry (for tests).
  """
  @spec clear() :: :ok
  def clear do
    _ = :persistent_term.erase(@pt_key)
    :ok
  end

  defp load_and_cache do
    cacerts = :public_key.cacerts_get()
    :persistent_term.put(@pt_key, cacerts)
    cacerts
  end
end
