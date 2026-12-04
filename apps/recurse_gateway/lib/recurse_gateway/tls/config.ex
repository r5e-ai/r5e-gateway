defmodule Recurse.Gateway.Tls.Config do
  @moduledoc """
  Post-quantum TLS 1.3 and PROXY Protocol v2 listener configuration for
  Bandit (`ThousandIsland`) on OTP 29+.

  Defaults prefer CNSA 2.0 hybrid post-quantum key exchange groups and
  `TLS_AES_256_GCM_SHA384`:

    * `supported_groups`: `[:secp384r1mlkem1024, :x25519mlkem768, :secp384r1, :x25519]`
    * `versions`: `[:"tlsv1.3"]`
    * `ciphers`: `TLS_AES_256_GCM_SHA384` preferred, followed by
      `TLS_CHACHA20_POLY1305_SHA256` and `TLS_AES_128_GCM_SHA256`
    * `honor_cipher_order: true`, `honor_ecc_order: true`

  When `proxy_protocol_v2?: true` is set, the listener uses
  `Recurse.Gateway.Tls.ProxyProtocolV2SslTransport` so TCP-passthrough load
  balancers (AWS NLB, GCP TCP Passthrough LB, HAProxy `send-proxy-v2`) can
  terminate PQ TLS directly in the gateway while preserving real client IPs.

  TLS is disabled by default in dev/test unless certificates are configured.
  """

  alias Recurse.Gateway.Tls.ProxyProtocolV2SslTransport

  @default_supported_groups [
    :secp384r1mlkem1024,
    :x25519mlkem768,
    :secp384r1,
    :x25519
  ]

  @tls13_ciphers [
    %{key_exchange: :any, cipher: :aes_256_gcm, mac: :aead, prf: :sha384},
    %{key_exchange: :any, cipher: :chacha20_poly1305, mac: :aead, prf: :sha256},
    %{key_exchange: :any, cipher: :aes_128_gcm, mac: :aead, prf: :sha256}
  ]

  @tls12_fallback_ciphers [
    %{key_exchange: :ecdhe_ecdsa, cipher: :aes_256_gcm, mac: :aead, prf: :sha384},
    %{key_exchange: :ecdhe_rsa, cipher: :aes_256_gcm, mac: :aead, prf: :sha384},
    %{key_exchange: :ecdhe_ecdsa, cipher: :chacha20_poly1305, mac: :aead, prf: :sha256},
    %{key_exchange: :ecdhe_rsa, cipher: :chacha20_poly1305, mac: :aead, prf: :sha256},
    %{key_exchange: :ecdhe_ecdsa, cipher: :aes_128_gcm, mac: :aead, prf: :sha256},
    %{key_exchange: :ecdhe_rsa, cipher: :aes_128_gcm, mac: :aead, prf: :sha256}
  ]

  @doc "Default ordered key-exchange groups preferring CNSA 2.0 PQ hybrids."
  @spec default_supported_groups() :: [atom()]
  def default_supported_groups, do: @default_supported_groups

  @doc "Default TLS 1.3 cipher suite order preferring `TLS_AES_256_GCM_SHA384`."
  @spec tls13_ciphers() :: [map()]
  def tls13_ciphers, do: @tls13_ciphers

  @doc """
  Parse a comma-separated group list (e.g. from `R5E_TLS_SUPPORTED_GROUPS`)
  into validated OTP `:ssl` group atoms. Raises `ArgumentError` if an
  unknown or unsupported group is requested.
  """
  @spec parse_supported_groups!(String.t() | [atom()] | nil) :: [atom()]
  def parse_supported_groups!(nil), do: filter_available_groups!(@default_supported_groups)
  def parse_supported_groups!(""), do: filter_available_groups!(@default_supported_groups)

  def parse_supported_groups!(raw) when is_binary(raw) do
    available = Map.new(:ssl.groups(), fn g -> {Atom.to_string(g), g} end)

    groups =
      raw
      |> String.split(",", trim: true)
      |> Enum.map(&String.trim/1)
      |> Enum.reject(&(&1 == ""))
      |> Enum.map(fn name ->
        case Map.fetch(available, name) do
          {:ok, group} ->
            group

          :error ->
            raise ArgumentError,
                  "unsupported TLS group #{inspect(name)}; supported groups: #{inspect(:ssl.groups())}"
        end
      end)

    if groups == [] do
      filter_available_groups!(@default_supported_groups)
    else
      Enum.uniq(groups)
    end
  end

  def parse_supported_groups!(groups) when is_list(groups) do
    filter_available_groups!(groups)
  end

  @type trusted_cidr :: {:v4, <<_::32>>, 0..32} | {:v6, <<_::128>>, 0..128}

  @doc """
  Parse a trusted PROXY Protocol v2 peer IP/CIDR allowlist (e.g. from
  `R5E_PROXY_PROTOCOL_V2_TRUSTED_PEERS` or keyword config) into validated
  CIDR tuples.

  Accepts `nil`, `""`, comma-separated strings (e.g. `"10.0.0.0/8, 127.0.0.1/32, ::1/128"`),
  bare IPs (treated as `/32` for IPv4 or `/128` for IPv6), or lists of
  strings / IP tuples / `{ip_tuple, prefix}` / pre-parsed CIDR tuples.
  Raises `ArgumentError` on malformed entries.
  """
  @spec parse_trusted_peers!(
          nil
          | String.t()
          | [
              String.t()
              | :inet.ip_address()
              | {:inet.ip_address(), non_neg_integer()}
              | trusted_cidr()
            ]
        ) :: [trusted_cidr()]
  def parse_trusted_peers!(nil), do: []
  def parse_trusted_peers!(""), do: []

  def parse_trusted_peers!(raw) when is_binary(raw) do
    raw
    |> String.split(",", trim: true)
    |> Enum.map(&String.trim/1)
    |> Enum.reject(&(&1 == ""))
    |> Enum.map(&parse_trusted_peer_entry!/1)
    |> Enum.uniq()
  end

  def parse_trusted_peers!(entries) when is_list(entries) do
    entries
    |> Enum.map(&parse_trusted_peer_entry!/1)
    |> Enum.uniq()
  end

  def parse_trusted_peers!(other) do
    raise ArgumentError,
          "invalid proxy_protocol_v2_trusted_peers #{inspect(other)}; expected string or list of IP/CIDRs"
  end

  @doc """
  Build Bandit child options for `:http` or `:https` (including OTP 29 PQ
  TLS 1.3 defaults and optional PROXY Protocol v2 transport).
  """
  @spec bandit_opts(keyword()) :: keyword()
  def bandit_opts(opts) when is_list(opts) do
    plug = Keyword.fetch!(opts, :plug)
    port = Keyword.fetch!(opts, :port)
    scheme = Keyword.get(opts, :scheme, :http)

    base =
      [plug: plug, port: port, scheme: scheme]
      |> maybe_put(:ip, Keyword.get(opts, :ip))
      |> maybe_put(:startup_log, Keyword.get(opts, :startup_log))

    case scheme do
      :https -> Keyword.merge(base, https_opts(opts))
      _ -> base
    end
  end

  @doc """
  Build OTP `:ssl` server `transport_options` for PQ TLS 1.3 termination.

  PROXY Protocol v2 options (`:proxy_protocol_v2_timeout`,
  `:proxy_protocol_v2_trusted_peers`) are included ONLY when
  `proxy_protocol_v2?: true` is explicitly set; stock Bandit/ThousandIsland
  SSL transport passes `transport_options` directly to `:ssl.listen/2`, which
  rejects unknown options with `badarg`.
  """
  @spec ssl_transport_options(keyword()) :: keyword()
  def ssl_transport_options(opts \\ []) do
    versions = resolve_versions(Keyword.get(opts, :min_version, :"tlsv1.3"))
    ciphers = resolve_ciphers(versions)
    groups = parse_supported_groups!(Keyword.get(opts, :supported_groups))
    alpn = Keyword.get(opts, :alpn_preferred_protocols, ["h2", "http/1.1"])
    proxy_v2? = Keyword.get(opts, :proxy_protocol_v2?, false) == true

    base =
      [
        versions: versions,
        ciphers: ciphers,
        honor_cipher_order: true,
        honor_ecc_order: true,
        supported_groups: groups,
        alpn_preferred_protocols: alpn
      ]
      |> maybe_put(:cacertfile, Keyword.get(opts, :cacertfile))

    with_proxy =
      if proxy_v2? do
        trusted_peers = parse_trusted_peers!(Keyword.get(opts, :proxy_protocol_v2_trusted_peers))

        if trusted_peers == [] do
          raise ArgumentError,
                "proxy_protocol_v2?: true requires non-empty proxy_protocol_v2_trusted_peers " <>
                  "(set R5E_PROXY_PROTOCOL_V2_TRUSTED_PEERS to the load balancer IP/CIDR allowlist)"
        end

        base
        |> maybe_put(:proxy_protocol_v2_timeout, Keyword.get(opts, :proxy_protocol_v2_timeout))
        |> Keyword.put(:proxy_protocol_v2_trusted_peers, trusted_peers)
      else
        base
      end

    extra =
      opts
      |> Keyword.get(:extra_transport_options, [])
      |> then(fn kw ->
        if proxy_v2? do
          kw
        else
          Keyword.drop(kw, [:proxy_protocol_v2_timeout, :proxy_protocol_v2_trusted_peers])
        end
      end)

    Keyword.merge(with_proxy, extra)
  end

  defp https_opts(opts) do
    certfile = Keyword.fetch!(opts, :certfile)
    keyfile = Keyword.fetch!(opts, :keyfile)
    proxy_v2? = Keyword.get(opts, :proxy_protocol_v2?, false) == true
    transport_options = ssl_transport_options(opts)

    ti_opts =
      [transport_options: transport_options]
      |> then(fn ti ->
        if proxy_v2? do
          Keyword.put(ti, :transport_module, ProxyProtocolV2SslTransport)
        else
          ti
        end
      end)
      |> Keyword.merge(Keyword.get(opts, :thousand_island_options, []))

    [
      certfile: certfile,
      keyfile: keyfile,
      otp_app: Keyword.get(opts, :otp_app, :recurse_gateway),
      thousand_island_options: ti_opts
    ]
  end

  defp parse_trusted_peer_entry!({:v4, <<_::32>>, prefix} = cidr) when prefix in 0..32, do: cidr
  defp parse_trusted_peer_entry!({:v6, <<_::128>>, prefix} = cidr) when prefix in 0..128, do: cidr

  defp parse_trusted_peer_entry!({a, b, c, d})
       when a in 0..255 and b in 0..255 and c in 0..255 and d in 0..255 do
    {:v4, <<a, b, c, d>>, 32}
  end

  defp parse_trusted_peer_entry!({a, b, c, d, e, f, g, h})
       when a in 0..65_535 and b in 0..65_535 and c in 0..65_535 and d in 0..65_535 and
              e in 0..65_535 and f in 0..65_535 and g in 0..65_535 and h in 0..65_535 do
    {:v6, <<a::16, b::16, c::16, d::16, e::16, f::16, g::16, h::16>>, 128}
  end

  defp parse_trusted_peer_entry!({{a, b, c, d}, prefix})
       when a in 0..255 and b in 0..255 and c in 0..255 and d in 0..255 and prefix in 0..32 do
    {:v4, <<a, b, c, d>>, prefix}
  end

  defp parse_trusted_peer_entry!({{a, b, c, d, e, f, g, h}, prefix})
       when a in 0..65_535 and b in 0..65_535 and c in 0..65_535 and d in 0..65_535 and
              e in 0..65_535 and f in 0..65_535 and g in 0..65_535 and h in 0..65_535 and
              prefix in 0..128 do
    {:v6, <<a::16, b::16, c::16, d::16, e::16, f::16, g::16, h::16>>, prefix}
  end

  defp parse_trusted_peer_entry!(raw) when is_binary(raw) do
    trimmed = String.trim(raw)

    case String.split(trimmed, "/") do
      [ip_str] ->
        ip_str |> parse_strict_ip!(trimmed) |> parse_trusted_peer_entry!()

      [ip_str, prefix_str] ->
        ip = parse_strict_ip!(ip_str, trimmed)
        max_prefix = if tuple_size(ip) == 4, do: 32, else: 128

        case Integer.parse(prefix_str) do
          {prefix, ""} when prefix >= 0 and prefix <= max_prefix ->
            parse_trusted_peer_entry!({ip, prefix})

          _ ->
            raise ArgumentError,
                  "invalid CIDR prefix length in proxy_protocol_v2_trusted_peers entry #{inspect(trimmed)}"
        end

      _ ->
        raise ArgumentError,
              "invalid CIDR in proxy_protocol_v2_trusted_peers entry #{inspect(trimmed)}"
    end
  end

  defp parse_trusted_peer_entry!(other) do
    raise ArgumentError,
          "invalid proxy_protocol_v2_trusted_peers entry #{inspect(other)}"
  end

  defp parse_strict_ip!(ip_str, original) do
    case :inet.parse_strict_address(String.to_charlist(ip_str)) do
      {:ok, ip} ->
        ip

      {:error, _} ->
        raise ArgumentError,
              "invalid IP address in proxy_protocol_v2_trusted_peers entry #{inspect(original)}"
    end
  end

  defp resolve_versions(:"tlsv1.3"), do: [:"tlsv1.3"]
  defp resolve_versions("tlsv1.3"), do: [:"tlsv1.3"]
  defp resolve_versions(:"tlsv1.2"), do: [:"tlsv1.3", :"tlsv1.2"]
  defp resolve_versions("tlsv1.2"), do: [:"tlsv1.3", :"tlsv1.2"]

  defp resolve_versions(other) do
    raise ArgumentError,
          "unsupported TLS min_version #{inspect(other)}; expected \"tlsv1.3\" or \"tlsv1.2\""
  end

  defp resolve_ciphers([:"tlsv1.3"]), do: @tls13_ciphers
  defp resolve_ciphers([:"tlsv1.3", :"tlsv1.2"]), do: @tls13_ciphers ++ @tls12_fallback_ciphers

  defp filter_available_groups!(groups) do
    available = MapSet.new(:ssl.groups())
    unknown = Enum.reject(groups, &MapSet.member?(available, &1))

    if unknown != [] do
      raise ArgumentError,
            "unsupported TLS group(s) #{inspect(unknown)}; supported groups: #{inspect(:ssl.groups())}"
    end

    Enum.uniq(groups)
  end

  defp maybe_put(kw, _key, nil), do: kw
  defp maybe_put(kw, _key, ""), do: kw
  defp maybe_put(kw, key, val), do: Keyword.put(kw, key, val)
end
