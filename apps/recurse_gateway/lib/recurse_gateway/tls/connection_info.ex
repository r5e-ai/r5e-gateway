defmodule Recurse.Gateway.Tls.ConnectionInfo do
  @moduledoc """
  Captures OTP 29 `:ssl.connection_information/2` (`:selected_group`,
  `:protocol`, `:selected_cipher_suite`) and optional PROXY Protocol v2
  peer information for inbound gateway requests.

  When mounted as a Plug:

    1. Extracts TLS connection metadata cleanly (returning `nil` on plain
       TCP or test connections without TLS).
    2. Stores the normalized map under `conn.private[:recurse_tls_info]`.
    3. When `ProxyProtocolV2SslTransport` parsed a client address, updates
       `conn.remote_ip` to the true client IP.
    4. Emits `[:recurse, :gateway, :tls, :connection]` telemetry with the
       negotiated `selected_group` (e.g. `"secp384r1mlkem1024"`),
       `protocol`, and `cipher_suite`.
  """

  @behaviour Plug

  @private_key :recurse_tls_info

  @type t :: %{
          selected_group: String.t() | nil,
          protocol: String.t() | nil,
          cipher_suite: String.t() | nil,
          proxy_v2_peer: {:inet.ip_address(), :inet.port_number()} | nil
        }

  @impl Plug
  def init(opts), do: opts

  @impl Plug
  def call(%Plug.Conn{} = conn, _opts) do
    info = extract_from_adapter(conn)

    conn =
      conn
      |> Plug.Conn.put_private(@private_key, info)
      |> apply_proxy_v2_remote_ip(info)

    if is_map(info) do
      :telemetry.execute(
        [:recurse, :gateway, :tls, :connection],
        %{count: 1},
        %{
          selected_group: info.selected_group,
          protocol: info.protocol,
          cipher_suite: info.cipher_suite,
          request_path: conn.request_path
        }
      )
    end

    conn
  end

  @doc """
  Return captured TLS connection info for `conn`, or `nil` on plain TCP.
  """
  @spec from_conn(Plug.Conn.t()) :: t() | nil
  def from_conn(%Plug.Conn{private: %{@private_key => info}}), do: info
  def from_conn(%Plug.Conn{} = conn), do: extract_from_adapter(conn)

  @doc """
  Extract TLS connection info directly from an `:ssl.sslsocket()` using
  OTP 29 `:ssl.connection_information/2`, returning `nil` for plain TCP
  or closed/non-TLS sockets.
  """
  @spec from_ssl_socket(term()) :: t() | nil
  def from_ssl_socket(socket) when is_tuple(socket) and elem(socket, 0) == :sslsocket do
    case :ssl.connection_information(socket, [:selected_group, :protocol, :selected_cipher_suite]) do
      {:ok, info} when is_list(info) -> normalize(info)
      _ -> nil
    end
  rescue
    _ -> nil
  end

  def from_ssl_socket(_other), do: nil

  @doc """
  Normalize a keyword list returned by `:ssl.connection_information/1` or `/2`.
  """
  @spec normalize(keyword() | nil) :: t() | nil
  def normalize(nil), do: nil
  def normalize([]), do: nil

  def normalize(info) when is_list(info) do
    %{
      selected_group: format_atom(Keyword.get(info, :selected_group)),
      protocol: format_atom(Keyword.get(info, :protocol)),
      cipher_suite:
        format_cipher_suite(
          Keyword.get(info, :selected_cipher_suite) || Keyword.get(info, :cipher_suite)
        ),
      proxy_v2_peer: Keyword.get(info, :proxy_v2_peer)
    }
  end

  def normalize(_other), do: nil

  defp extract_from_adapter(%Plug.Conn{adapter: {adapter, payload}}) do
    if function_exported?(adapter, :get_ssl_data, 1) do
      adapter.get_ssl_data(payload) |> normalize()
    else
      nil
    end
  rescue
    _ -> nil
  catch
    :exit, _ -> nil
  end

  defp apply_proxy_v2_remote_ip(conn, %{proxy_v2_peer: {ip, _port}}), do: %{conn | remote_ip: ip}
  defp apply_proxy_v2_remote_ip(conn, _info), do: conn

  defp format_atom(nil), do: nil
  defp format_atom(atom) when is_atom(atom), do: Atom.to_string(atom)
  defp format_atom(bin) when is_binary(bin), do: bin
  defp format_atom(_), do: nil

  defp format_cipher_suite(nil), do: nil
  defp format_cipher_suite(bin) when is_binary(bin), do: bin

  defp format_cipher_suite(%{key_exchange: :any, cipher: :aes_256_gcm, prf: :sha384}),
    do: "TLS_AES_256_GCM_SHA384"

  defp format_cipher_suite(%{key_exchange: :any, cipher: :aes_128_gcm, prf: :sha256}),
    do: "TLS_AES_128_GCM_SHA256"

  defp format_cipher_suite(%{key_exchange: :any, cipher: :chacha20_poly1305, prf: :sha256}),
    do: "TLS_CHACHA20_POLY1305_SHA256"

  defp format_cipher_suite(%{key_exchange: :any, cipher: :aes_128_ccm, prf: :sha256}),
    do: "TLS_AES_128_CCM_SHA256"

  defp format_cipher_suite(%{key_exchange: kx, cipher: cipher, prf: prf}) do
    Enum.map_join([kx, cipher, prf], "_", fn part ->
      part |> to_string() |> String.upcase()
    end)
  end

  defp format_cipher_suite(other) when is_list(other), do: List.to_string(other)
  defp format_cipher_suite(_), do: nil
end
