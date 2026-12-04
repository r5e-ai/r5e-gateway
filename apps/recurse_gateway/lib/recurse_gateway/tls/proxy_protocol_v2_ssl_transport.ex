defmodule Recurse.Gateway.Tls.ProxyProtocolV2SslTransport do
  @moduledoc """
  `ThousandIsland.Transport` implementation that reads a HAProxy PROXY
  Protocol v2 binary header from an incoming TCP connection and then
  upgrades the socket to TLS via `:ssl.handshake/3`.

  Intended for gateway-terminated post-quantum TLS behind TCP-passthrough
  load balancers (AWS NLB, GCP Passthrough NLB, HAProxy `send-proxy-v2`).

  ## Lifecycle & Security Properties

    * PROXY v2 parsing runs in `handshake/2` (inside the per-connection
      handler process, never in the acceptor loop) and enforces a strict
      header payload cap (`2,048` bytes) and timeout so slow or malformed
      clients cannot stall acceptors or exhaust memory.
    * Only TCP peers inside the configured `proxy_protocol_v2_trusted_peers`
      IP/CIDR allowlist are permitted to send PROXY v2 headers. Connections
      from outside the allowlist — or when no trusted peers are configured —
      fail closed immediately (`{:error, :untrusted_proxy_v2_peer}`) before
      any PROXY header bytes are parsed, preventing client-IP spoofing.
    * Non-PROXY-v2 or malformed headers fail closed before TLS begins.
    * Once parsed, `:ssl.handshake/3` returns the native `:ssl.sslsocket()`
      so `ThousandIsland.Handler` receives `{:ssl, sock, data}` messages
      directly with zero wrapper overhead.
    * The parsed client `{ip, port}` is stored in the connection owner
      process dictionary and surfaced through `connection_information/1`
      alongside OTP 29's `:selected_group`, `:protocol`, and
      `:selected_cipher_suite`, making it available to both HTTP/1.1 and
      HTTP/2 requests via `Recurse.Gateway.Tls.ConnectionInfo`.
  """

  @behaviour ThousandIsland.Transport

  alias Recurse.Gateway.Tls.Config

  @v2_signature <<0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A>>
  @v2_prefix_bytes 16
  @max_payload_bytes 2_048
  @default_proxy_timeout 5_000

  @tcp_listen_keys [
    :ip,
    :ifaddr,
    :backlog,
    :nodelay,
    :send_timeout,
    :send_timeout_close,
    :reuseaddr,
    :reuseport,
    :reuseport_lb,
    :buffer,
    :recbuf,
    :sndbuf,
    :keepalive,
    :linger,
    :tos,
    :tclass,
    :inet_backend,
    :ipv6_v6only,
    :mode,
    :active
  ]

  @tcp_bare_flags [:inet, :inet6, :local]

  @peer_pdict_key {__MODULE__, :proxy_v2_peer}

  @type proxy_peer :: {:inet.ip_address(), :inet.port_number()} | :local

  # -- Pure PROXY Protocol v2 header parser ------------------------------------

  @doc """
  Parse a complete binary PROXY Protocol v2 header (`16 + len` bytes).

  Returns:
    * `{:ok, %{command: :proxy, src: {ip, port}, dst: {ip, port}}, rest}`
    * `{:ok, %{command: :local, src: nil, dst: nil}, rest}`
    * `{:error, reason}` on invalid signature, version, command, family, or length
  """
  @spec parse_header(binary()) ::
          {:ok,
           %{
             command: :local | :proxy,
             src: {:inet.ip_address(), :inet.port_number()} | nil,
             dst: {:inet.ip_address(), :inet.port_number()} | nil
           }, binary()}
          | {:error, atom()}
  def parse_header(
        <<@v2_signature, 2::4, cmd::4, fam::4, proto::4, len::unsigned-big-16, rest::binary>>
      )
      when len <= @max_payload_bytes and byte_size(rest) >= len do
    <<payload::binary-size(^len), trailing::binary>> = rest

    case decode_command_and_addrs(cmd, fam, proto, payload) do
      {:ok, info} -> {:ok, info, trailing}
      error -> error
    end
  end

  def parse_header(<<@v2_signature, 2::4, _::4, _::8, len::unsigned-big-16, _::binary>>)
      when len > @max_payload_bytes,
      do: {:error, :proxy_v2_header_too_large}

  def parse_header(<<@v2_signature, _::binary>>), do: {:error, :invalid_proxy_v2_header}
  def parse_header(_other), do: {:error, :not_proxy_v2}

  defp decode_command_and_addrs(0, _fam, _proto, _payload),
    do: {:ok, %{command: :local, src: nil, dst: nil}}

  defp decode_command_and_addrs(1, 0, _proto, _payload),
    do: {:ok, %{command: :proxy, src: nil, dst: nil}}

  defp decode_command_and_addrs(
         1,
         1,
         proto,
         <<s1, s2, s3, s4, d1, d2, d3, d4, sport::unsigned-big-16, dport::unsigned-big-16,
           _tlvs::binary>>
       )
       when proto in [1, 2] do
    {:ok, %{command: :proxy, src: {{s1, s2, s3, s4}, sport}, dst: {{d1, d2, d3, d4}, dport}}}
  end

  defp decode_command_and_addrs(
         1,
         2,
         proto,
         <<s1::16, s2::16, s3::16, s4::16, s5::16, s6::16, s7::16, s8::16, d1::16, d2::16, d3::16,
           d4::16, d5::16, d6::16, d7::16, d8::16, sport::unsigned-big-16, dport::unsigned-big-16,
           _tlvs::binary>>
       )
       when proto in [1, 2] do
    {:ok,
     %{
       command: :proxy,
       src: {{s1, s2, s3, s4, s5, s6, s7, s8}, sport},
       dst: {{d1, d2, d3, d4, d5, d6, d7, d8}, dport}
     }}
  end

  defp decode_command_and_addrs(_cmd, _fam, _proto, _payload),
    do: {:error, :invalid_proxy_v2_address}

  @doc "Encode a PROXY Protocol v2 header (IPv4/IPv6 or `:local`). Useful for tests."
  @spec encode_header(
          :local
          | {{:inet.ip_address(), :inet.port_number()}, {:inet.ip_address(), :inet.port_number()}}
        ) ::
          binary()
  def encode_header(:local) do
    <<@v2_signature, 0x20, 0x00, 0::unsigned-big-16>>
  end

  def encode_header({{{s1, s2, s3, s4}, sport}, {{d1, d2, d3, d4}, dport}}) do
    <<@v2_signature, 0x21, 0x11, 12::unsigned-big-16, s1, s2, s3, s4, d1, d2, d3, d4,
      sport::unsigned-big-16, dport::unsigned-big-16>>
  end

  def encode_header(
        {{{s1, s2, s3, s4, s5, s6, s7, s8}, sport}, {{d1, d2, d3, d4, d5, d6, d7, d8}, dport}}
      ) do
    <<@v2_signature, 0x21, 0x21, 36::unsigned-big-16, s1::16, s2::16, s3::16, s4::16, s5::16,
      s6::16, s7::16, s8::16, d1::16, d2::16, d3::16, d4::16, d5::16, d6::16, d7::16, d8::16,
      sport::unsigned-big-16, dport::unsigned-big-16>>
  end

  @doc """
  Return `true` when `peer_ip` falls within at least one CIDR in
  `trusted_peers`. Fails closed (`false`) when `trusted_peers` is empty.
  IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are matched against both
  IPv6 CIDRs and IPv4 CIDRs.
  """
  @spec trusted_peer?(:inet.ip_address(), [Config.trusted_cidr()]) :: boolean()
  def trusted_peer?(_peer_ip, []), do: false

  def trusted_peer?(peer_ip, trusted_peers) when is_list(trusted_peers) do
    Enum.any?(trusted_peers, &ip_matches_cidr?(peer_ip, &1))
  end

  defp ip_matches_cidr?({a, b, c, d}, {:v4, net_bin, prefix}) do
    <<net::bits-size(^prefix), _::bits>> = net_bin
    <<ip_prefix::bits-size(^prefix), _::bits>> = <<a, b, c, d>>
    ip_prefix == net
  end

  defp ip_matches_cidr?({0, 0, 0, 0, 0, 0xFFFF, hi, lo}, {:v4, net_bin, prefix}) do
    <<net::bits-size(^prefix), _::bits>> = net_bin
    <<ip_prefix::bits-size(^prefix), _::bits>> = <<hi::16, lo::16>>
    ip_prefix == net
  end

  defp ip_matches_cidr?({a, b, c, d, e, f, g, h}, {:v6, net_bin, prefix}) do
    <<net::bits-size(^prefix), _::bits>> = net_bin

    <<ip_prefix::bits-size(^prefix), _::bits>> =
      <<a::16, b::16, c::16, d::16, e::16, f::16, g::16, h::16>>

    ip_prefix == net
  end

  defp ip_matches_cidr?(_peer_ip, _cidr), do: false

  # -- ThousandIsland.Transport callbacks --------------------------------------

  @impl ThousandIsland.Transport
  def listen(port, user_options) do
    resolved = ThousandIsland.Transport.resolve_options(user_options)
    validate_ssl_options!(resolved)

    {proxy_timeout, trusted_peers, rest} = extract_proxy_options!(resolved)
    {tcp_opts, ssl_opts} = split_tcp_and_ssl_opts(rest)

    with {:ok, tcp_listen} <- :gen_tcp.listen(port, tcp_opts) do
      {:ok,
       %{
         tcp_listen: tcp_listen,
         ssl_opts: ssl_opts,
         proxy_timeout: proxy_timeout,
         trusted_peers: trusted_peers
       }}
    end
  end

  @impl ThousandIsland.Transport
  def accept(%{
        tcp_listen: tcp_listen,
        ssl_opts: ssl_opts,
        proxy_timeout: proxy_timeout,
        trusted_peers: trusted_peers
      }) do
    with {:ok, tcp_sock} <- :gen_tcp.accept(tcp_listen) do
      {:ok,
       {:pending_proxy_v2, tcp_sock,
        %{ssl_opts: ssl_opts, proxy_timeout: proxy_timeout, trusted_peers: trusted_peers}}}
    end
  end

  @impl ThousandIsland.Transport
  def handshake(socket), do: handshake(socket, :infinity)

  @impl ThousandIsland.Transport
  def handshake(
        {:pending_proxy_v2, tcp_sock,
         %{ssl_opts: ssl_opts, proxy_timeout: proxy_timeout, trusted_peers: trusted_peers}},
        timeout
      ) do
    header_timeout = effective_timeout(proxy_timeout, timeout)

    with {:ok, {peer_ip, _peer_port}} <- :inet.peername(tcp_sock),
         true <- trusted_peer?(peer_ip, trusted_peers) || {:error, :untrusted_proxy_v2_peer},
         {:ok, %{src: src}} <- read_proxy_v2_from_socket(tcp_sock, header_timeout),
         :ok <- maybe_store_peer(src),
         {:ok, ssl_sock} <- upgrade_to_ssl(tcp_sock, ssl_opts, timeout) do
      {:ok, ssl_sock}
    else
      {:error, _} = err ->
        _ = :gen_tcp.close(tcp_sock)
        err
    end
  end

  def handshake(ssl_sock, timeout) do
    case :ssl.handshake(ssl_sock, timeout) do
      {:ok, socket} -> {:ok, socket}
      {:ok, socket, _ext} -> {:ok, socket}
      other -> other
    end
  end

  @impl ThousandIsland.Transport
  def upgrade(socket, opts) do
    case :ssl.handshake(socket, opts) do
      {:ok, ssl_sock, _ext} -> {:ok, ssl_sock}
      other -> other
    end
  end

  @impl ThousandIsland.Transport
  def controlling_process({:pending_proxy_v2, tcp_sock, _cfg}, pid),
    do: :gen_tcp.controlling_process(tcp_sock, pid)

  def controlling_process(ssl_sock, pid), do: :ssl.controlling_process(ssl_sock, pid)

  @impl ThousandIsland.Transport
  def recv(ssl_sock, length, timeout), do: :ssl.recv(ssl_sock, length, timeout)

  @impl ThousandIsland.Transport
  def send(ssl_sock, data), do: :ssl.send(ssl_sock, data)

  @impl ThousandIsland.Transport
  def sendfile(ssl_sock, filename, offset, length),
    do: ThousandIsland.Transports.SSL.sendfile(ssl_sock, filename, offset, length)

  @impl ThousandIsland.Transport
  def getopts({:pending_proxy_v2, tcp_sock, _cfg}, options),
    do: :inet.getopts(tcp_sock, options)

  def getopts(ssl_sock, options), do: :ssl.getopts(ssl_sock, options)

  @impl ThousandIsland.Transport
  def setopts({:pending_proxy_v2, tcp_sock, _cfg}, options),
    do: :inet.setopts(tcp_sock, options)

  def setopts(ssl_sock, options), do: :ssl.setopts(ssl_sock, options)

  @impl ThousandIsland.Transport
  def shutdown({:pending_proxy_v2, tcp_sock, _cfg}, way),
    do: :gen_tcp.shutdown(tcp_sock, way)

  def shutdown(ssl_sock, way), do: :ssl.shutdown(ssl_sock, way)

  @impl ThousandIsland.Transport
  def close(%{tcp_listen: tcp_listen}), do: :gen_tcp.close(tcp_listen)
  def close({:pending_proxy_v2, tcp_sock, _cfg}), do: :gen_tcp.close(tcp_sock)
  def close(ssl_sock), do: :ssl.close(ssl_sock)

  @impl ThousandIsland.Transport
  def sockname(%{tcp_listen: tcp_listen}), do: :inet.sockname(tcp_listen)
  def sockname({:pending_proxy_v2, tcp_sock, _cfg}), do: :inet.sockname(tcp_sock)
  def sockname(ssl_sock), do: :ssl.sockname(ssl_sock)

  @impl ThousandIsland.Transport
  def peername({:pending_proxy_v2, tcp_sock, _cfg}), do: :inet.peername(tcp_sock)
  def peername(ssl_sock), do: :ssl.peername(ssl_sock)

  @impl ThousandIsland.Transport
  def peercert({:pending_proxy_v2, _tcp_sock, _cfg}), do: {:error, :no_peercert}
  def peercert(ssl_sock), do: :ssl.peercert(ssl_sock)

  @impl ThousandIsland.Transport
  def secure?, do: true

  @impl ThousandIsland.Transport
  def getstat({:pending_proxy_v2, tcp_sock, _cfg}), do: :inet.getstat(tcp_sock)
  def getstat(ssl_sock), do: :ssl.getstat(ssl_sock)

  @impl ThousandIsland.Transport
  def negotiated_protocol({:pending_proxy_v2, _tcp_sock, _cfg}),
    do: {:error, :protocol_not_negotiated}

  def negotiated_protocol(ssl_sock), do: :ssl.negotiated_protocol(ssl_sock)

  @impl ThousandIsland.Transport
  def connection_information({:pending_proxy_v2, _tcp_sock, _cfg}),
    do: {:error, :not_secure}

  def connection_information(ssl_sock) do
    with {:ok, info} <-
           :ssl.connection_information(ssl_sock, [
             :selected_group,
             :protocol,
             :selected_cipher_suite
           ]) do
      case Process.get(@peer_pdict_key) do
        {ip, port} -> {:ok, [{:proxy_v2_peer, {ip, port}} | info]}
        _ -> {:ok, info}
      end
    end
  end

  # -- Internal helpers --------------------------------------------------------

  defp read_proxy_v2_from_socket(tcp_sock, timeout) do
    with {:ok, <<@v2_signature, 2::4, _::4, _::8, len::unsigned-big-16>> = prefix} <-
           :gen_tcp.recv(tcp_sock, @v2_prefix_bytes, timeout),
         true <- len <= @max_payload_bytes || {:error, :proxy_v2_header_too_large},
         {:ok, payload} <- recv_payload(tcp_sock, len, timeout),
         {:ok, info, <<>>} <- parse_header(prefix <> payload) do
      {:ok, info}
    else
      {:ok, _bad_prefix} -> {:error, :not_proxy_v2}
      {:error, _} = err -> err
    end
  end

  defp recv_payload(_tcp_sock, 0, _timeout), do: {:ok, <<>>}
  defp recv_payload(tcp_sock, len, timeout), do: :gen_tcp.recv(tcp_sock, len, timeout)

  defp maybe_store_peer(nil), do: :ok

  defp maybe_store_peer({ip, port}) do
    Process.put(@peer_pdict_key, {ip, port})
    :ok
  end

  defp upgrade_to_ssl(tcp_sock, ssl_opts, timeout) do
    case :ssl.handshake(tcp_sock, ssl_opts, timeout) do
      {:ok, ssl_sock} -> {:ok, ssl_sock}
      {:ok, ssl_sock, _ext} -> {:ok, ssl_sock}
      other -> other
    end
  end

  defp effective_timeout(proxy_timeout, :infinity), do: proxy_timeout
  defp effective_timeout(proxy_timeout, timeout), do: min(proxy_timeout, timeout)

  defp validate_ssl_options!(opts) do
    unless has_any_opt?(opts, [:certs_keys, :keyfile, :key, :sni_hosts, :sni_fun]) do
      raise "transport_options must include one of keyfile, key, sni_hosts or sni_fun"
    end

    unless has_any_opt?(opts, [:certs_keys, :certfile, :cert, :sni_hosts, :sni_fun]) do
      raise "transport_options must include one of certfile, cert, sni_hosts or sni_fun"
    end
  end

  defp has_any_opt?(opts, keys) do
    Enum.any?(opts, fn
      {k, _v} -> k in keys
      _ -> false
    end)
  end

  defp extract_proxy_options!(opts) do
    timeout =
      Enum.find_value(opts, @default_proxy_timeout, fn
        {:proxy_protocol_v2_timeout, ms} when is_integer(ms) and ms > 0 -> ms
        _ -> nil
      end)

    raw_trusted =
      Enum.find_value(opts, nil, fn
        {:proxy_protocol_v2_trusted_peers, peers} -> peers
        _ -> nil
      end)

    trusted_peers = Config.parse_trusted_peers!(raw_trusted)

    if trusted_peers == [] do
      raise ArgumentError,
            "proxy_protocol_v2?: true requires non-empty proxy_protocol_v2_trusted_peers " <>
              "(set R5E_PROXY_PROTOCOL_V2_TRUSTED_PEERS to the load balancer IP/CIDR allowlist)"
    end

    rest =
      Enum.reject(opts, fn
        {:proxy_protocol_v2_timeout, _} -> true
        {:proxy_protocol_v2_trusted_peers, _} -> true
        _ -> false
      end)

    {timeout, trusted_peers, rest}
  end

  defp split_tcp_and_ssl_opts(opts) do
    Enum.split_with(opts, fn
      {key, _val} -> key in @tcp_listen_keys
      flag when is_atom(flag) -> flag in @tcp_bare_flags
      _ -> false
    end)
  end
end
