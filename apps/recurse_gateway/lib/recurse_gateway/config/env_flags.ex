defmodule Recurse.Gateway.Config.EnvFlags do
  @moduledoc """
  Strict boolean parsing for security-relevant runtime env switches
  (spec 012 S1 review).

  `config/runtime.exs`'s general `env_bool` helper treats anything other
  than the literal `"true"` as `false`. For switches whose `false` side
  is the *insecure* side — `R5E_DATABASE_SSL`, `R5E_SECURE_COOKIE` — a
  typo (`R5E_SECURE_COOKIE=ture`, `R5E_DATABASE_SSL=0`) silently failed
  open. `strict_bool!/2` accepts only the literals `true` / `false`
  (unset or empty → the default) and raises on anything else, so the
  misspelling is a boot failure that names the variable rather than a
  cookie without `Secure` or a database connection without TLS.

  Pure function; called from `config/runtime.exs`, where the gateway's
  modules are loaded before the file is evaluated (Mix evaluates
  `runtime.exs` after compilation; releases load the code path first).
  """

  @doc """
  Parse `System.get_env(name)` as a strict boolean.

    * unset or `""` → `default`
    * `"true"` → `true`; `"false"` → `false` (exact, lower-case literals)
    * anything else → `ArgumentError` naming the variable

      iex> System.delete_env("R5E_EXAMPLE_FLAG")
      iex> Recurse.Gateway.Config.EnvFlags.strict_bool!("R5E_EXAMPLE_FLAG", true)
      true
  """
  @spec strict_bool!(String.t(), boolean()) :: boolean()
  def strict_bool!(name, default) when is_binary(name) and is_boolean(default) do
    name |> System.get_env() |> parse!(name, default)
  end

  @doc "Same as `strict_bool!/2` for an already-read value."
  @spec parse!(String.t() | nil, String.t(), boolean()) :: boolean()
  def parse!(nil, _name, default), do: default
  def parse!("", _name, default), do: default
  def parse!("true", _name, _default), do: true
  def parse!("false", _name, _default), do: false

  def parse!(other, name, _default) do
    raise ArgumentError,
          ~s(#{name} must be exactly "true" or "false" \(got #{inspect(other)}\); ) <>
            "refusing to guess for a security switch"
  end

  @doc """
  Build Postgrex `:ssl_opts` for the database connection.

  When `ssl?` is `false`, returns `[]`.

  When `ssl?` is `true`, defaults to strict peer verification using the system
  CA trust store (`verify: :verify_peer`, `cacerts: :public_key.cacerts_get()`,
  and HTTPS wildcard hostname matching). Operators running against self-signed
  dev databases may opt out explicitly with `DATABASE_SSL_VERIFY=none` (or
  `R5E_DATABASE_SSL_VERIFY=none`), or supply a custom CA bundle via
  `DATABASE_SSL_CACERTFILE` (or `R5E_DATABASE_SSL_CACERTFILE`). Any other
  value raises `ArgumentError` rather than failing open.
  """
  @spec database_ssl_opts!(boolean(), keyword()) :: keyword()
  def database_ssl_opts!(ssl?, opts \\ [])
  def database_ssl_opts!(false, _opts), do: []

  def database_ssl_opts!(true, opts) when is_list(opts) do
    verify_mode =
      opts
      |> Keyword.get_lazy(:verify, fn ->
        read_aliased_env!("DATABASE_SSL_VERIFY", "R5E_DATABASE_SSL_VERIFY")
      end)
      |> parse_ssl_verify!()

    case verify_mode do
      :verify_none ->
        [verify: :verify_none]

      :verify_peer ->
        cacertfile =
          Keyword.get_lazy(opts, :cacertfile, fn ->
            read_aliased_env!("DATABASE_SSL_CACERTFILE", "R5E_DATABASE_SSL_CACERTFILE")
          end)

        trust_opt =
          case cacertfile do
            path when is_binary(path) and path != "" ->
              {:cacertfile, path}

            _ ->
              cacerts_fun = Keyword.get(opts, :cacerts_fun, &Recurse.Shared.TlsCacerts.get/0)
              {:cacerts, cacerts_fun.()}
          end

        [
          verify: :verify_peer,
          customize_hostname_check: [
            match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
          ]
        ]
        |> Keyword.put(elem(trust_opt, 0), elem(trust_opt, 1))
    end
  end

  defp parse_ssl_verify!(nil), do: :verify_peer
  defp parse_ssl_verify!(""), do: :verify_peer
  defp parse_ssl_verify!("peer"), do: :verify_peer
  defp parse_ssl_verify!("verify_peer"), do: :verify_peer
  defp parse_ssl_verify!("none"), do: :verify_none
  defp parse_ssl_verify!("verify_none"), do: :verify_none

  defp parse_ssl_verify!(other) do
    raise ArgumentError,
          ~s(DATABASE_SSL_VERIFY must be "peer", "verify_peer", "none", or "verify_none" ) <>
            "(got #{inspect(other)}); refusing to guess for a security switch"
  end

  defp read_aliased_env!(primary, alias_name) do
    a = non_empty_env(primary)
    b = non_empty_env(alias_name)

    cond do
      is_nil(a) ->
        b

      is_nil(b) ->
        a

      a == b ->
        a

      true ->
        raise ArgumentError,
              "#{primary} (#{inspect(a)}) and #{alias_name} (#{inspect(b)}) disagree"
    end
  end

  defp non_empty_env(name) do
    case System.get_env(name) do
      nil -> nil
      "" -> nil
      value -> value
    end
  end
end
