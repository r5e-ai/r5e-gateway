defmodule RecurseShared.Application do
  # See https://hexdocs.pm/elixir/Application.html
  # for more information on OTP Applications
  @moduledoc false

  use Application

  @impl true
  def start(_type, _args) do
    # Warm boot-time :persistent_term caches once (lock-free hot-path reads).
    :ok = Recurse.Shared.Ulid.init()
    _ = Recurse.Shared.TlsCacerts.warm()

    children = [
      # Owns the ETS cache of pre-parsed Cedar PolicySet ResourceArc handles
      # keyed by policy hash so hot evaluations skip Cedar DSL re-parsing.
      Recurse.Cedar.PolicyCache
    ]

    opts = [strategy: :one_for_one, name: RecurseShared.Supervisor]
    Supervisor.start_link(children, opts)
  end
end
