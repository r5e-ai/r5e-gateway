defmodule Recurse.Gateway.TlsPqIntegrationTest do
  @moduledoc """
  Live loopback integration tests for gateway-terminated post-quantum TLS 1.3
  (`SecP384r1MLKEM1024` and `X25519MLKEM768` + `TLS_AES_256_GCM_SHA384`),
  PROXY Protocol v2 over TLS, OTP 29 `:ssl.connection_information/2` capture,
  telemetry emission, and end-to-end signed Provenance v2 `ModelCall` recording.
  """

  use ExUnit.Case, async: false

  @moduletag :tmp_dir

  alias Recurse.Gateway.LlmProxy.StreamingProxy
  alias Recurse.Gateway.ProviderRegistry
  alias Recurse.Gateway.Test.{EvidenceCapture, MockHttpUpstream}
  alias Recurse.Gateway.Tls.{Config, ConnectionInfo, ProxyProtocolV2SslTransport}
  alias Recurse.Providers.Impls.PostgresMerkleLedger
  alias Recurse.Providers.Impls.PostgresMerkleLedger.Schemas.Tenant
  alias Recurse.Providers.Repo
  alias Recurse.Providers.Schemas.LlmProviderConfig

  @tenant_id "01TEN_PQ_TLS_INTEGRATION"

  defmodule InspectPlug do
    @moduledoc false
    use Plug.Router

    plug(Recurse.Gateway.Tls.ConnectionInfo)
    plug(:match)
    plug(:dispatch)

    get "/inspect" do
      info = ConnectionInfo.from_conn(conn)

      body =
        JSON.encode!(%{
          "remote_ip" => conn.remote_ip |> :inet.ntoa() |> to_string(),
          "tls" =>
            if(info,
              do: %{
                "selected_group" => info.selected_group,
                "protocol" => info.protocol,
                "cipher_suite" => info.cipher_suite
              },
              else: nil
            )
        })

      conn
      |> Plug.Conn.put_resp_content_type("application/json")
      |> Plug.Conn.send_resp(200, body)
    end
  end

  defmodule DirectProxyPlug do
    @moduledoc false
    @behaviour Plug

    @impl true
    def init(opts), do: opts

    @impl true
    def call(conn, opts) do
      conn = ConnectionInfo.call(conn, [])

      StreamingProxy.proxy(conn, %{
        llm_provider_config: Keyword.fetch!(opts, :config),
        tenant_id: Keyword.fetch!(opts, :tenant_id)
      })
    end
  end

  describe "Tls.Config" do
    test "prefers CNSA 2.0 PQ groups and TLS_AES_256_GCM_SHA384 by default" do
      assert Config.default_supported_groups() == [
               :secp384r1mlkem1024,
               :x25519mlkem768,
               :secp384r1,
               :x25519
             ]

      ssl_opts = Config.ssl_transport_options()
      assert ssl_opts[:versions] == [:"tlsv1.3"]
      assert ssl_opts[:honor_cipher_order] == true
      assert ssl_opts[:honor_ecc_order] == true

      assert ssl_opts[:supported_groups] == [
               :secp384r1mlkem1024,
               :x25519mlkem768,
               :secp384r1,
               :x25519
             ]

      assert [%{cipher: :aes_256_gcm, prf: :sha384} | _] = ssl_opts[:ciphers]
    end

    test "parses comma-separated groups and rejects unknown groups" do
      assert Config.parse_supported_groups!("secp384r1mlkem1024, x25519mlkem768") == [
               :secp384r1mlkem1024,
               :x25519mlkem768
             ]

      assert_raise ArgumentError, ~r/unsupported TLS group/, fn ->
        Config.parse_supported_groups!("not_a_real_group")
      end
    end

    test "leaves plain HTTP untouched when scheme is :http, omits PROXY v2 opts when disabled, and wires PROXY v2 when requested" do
      http = Config.bandit_opts(plug: InspectPlug, port: 0, scheme: :http)
      assert http[:scheme] == :http
      refute Keyword.has_key?(http, :thousand_island_options)

      https_default =
        Config.bandit_opts(
          plug: InspectPlug,
          port: 0,
          scheme: :https,
          certfile: "/tmp/cert.pem",
          keyfile: "/tmp/key.pem",
          proxy_protocol_v2?: false,
          proxy_protocol_v2_timeout: 5_000,
          proxy_protocol_v2_trusted_peers: "127.0.0.1/32"
        )

      ti_default = https_default[:thousand_island_options]
      refute Keyword.has_key?(ti_default, :transport_module)
      refute Keyword.has_key?(ti_default[:transport_options], :proxy_protocol_v2_timeout)
      refute Keyword.has_key?(ti_default[:transport_options], :proxy_protocol_v2_trusted_peers)

      https_proxy =
        Config.bandit_opts(
          plug: InspectPlug,
          port: 0,
          scheme: :https,
          certfile: "/tmp/cert.pem",
          keyfile: "/tmp/key.pem",
          proxy_protocol_v2?: true,
          proxy_protocol_v2_timeout: 5_000,
          proxy_protocol_v2_trusted_peers: "127.0.0.1/32, 10.0.0.0/8"
        )

      assert https_proxy[:thousand_island_options][:transport_module] ==
               ProxyProtocolV2SslTransport

      assert https_proxy[:thousand_island_options][:transport_options][:proxy_protocol_v2_timeout] ==
               5_000

      assert length(
               https_proxy[:thousand_island_options][:transport_options][
                 :proxy_protocol_v2_trusted_peers
               ]
             ) == 2
    end

    test "parses trusted PROXY v2 peer CIDRs and matches IPv4, IPv6, and IPv4-mapped IPv6 peers" do
      cidrs = Config.parse_trusted_peers!("10.0.0.0/8, 127.0.0.1, ::1/128, 2001:db8::/32")

      assert ProxyProtocolV2SslTransport.trusted_peer?({10, 42, 0, 9}, cidrs)
      assert ProxyProtocolV2SslTransport.trusted_peer?({127, 0, 0, 1}, cidrs)

      assert ProxyProtocolV2SslTransport.trusted_peer?(
               {0, 0, 0, 0, 0, 0xFFFF, 0x0A00, 0x0001},
               cidrs
             )

      assert ProxyProtocolV2SslTransport.trusted_peer?({0, 0, 0, 0, 0, 0, 0, 1}, cidrs)
      assert ProxyProtocolV2SslTransport.trusted_peer?({0x2001, 0x0DB8, 1, 2, 0, 0, 0, 9}, cidrs)

      refute ProxyProtocolV2SslTransport.trusted_peer?({192, 168, 1, 1}, cidrs)
      refute ProxyProtocolV2SslTransport.trusted_peer?({127, 0, 0, 2}, cidrs)
      refute ProxyProtocolV2SslTransport.trusted_peer?({0x2001, 0x0DB9, 0, 0, 0, 0, 0, 1}, cidrs)
      refute ProxyProtocolV2SslTransport.trusted_peer?({127, 0, 0, 1}, [])

      assert_raise ArgumentError, ~r/invalid CIDR prefix length/, fn ->
        Config.parse_trusted_peers!("10.0.0.0/33")
      end

      assert_raise ArgumentError, ~r/invalid IP address/, fn ->
        Config.parse_trusted_peers!("not-an-ip/24")
      end

      for empty_peers <- [nil, "", " , ", []] do
        assert_raise ArgumentError, ~r/requires non-empty proxy_protocol_v2_trusted_peers/, fn ->
          Config.ssl_transport_options(
            proxy_protocol_v2?: true,
            proxy_protocol_v2_trusted_peers: empty_peers
          )
        end
      end
    end
  end

  describe "PROXY Protocol v2 parser" do
    test "parses IPv4, IPv6, and LOCAL headers and rejects malformed frames" do
      v4 =
        ProxyProtocolV2SslTransport.encode_header(
          {{{203, 0, 113, 42}, 54_321}, {{10, 0, 0, 1}, 443}}
        )

      assert {:ok,
              %{command: :proxy, src: {{203, 0, 113, 42}, 54_321}, dst: {{10, 0, 0, 1}, 443}},
              <<>>} = ProxyProtocolV2SslTransport.parse_header(v4)

      v6 =
        ProxyProtocolV2SslTransport.encode_header(
          {{{0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1}, 44_321}, {{0, 0, 0, 0, 0, 0, 0, 1}, 443}}
        )

      assert {:ok,
              %{
                command: :proxy,
                src: {{0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1}, 44_321},
                dst: {{0, 0, 0, 0, 0, 0, 0, 1}, 443}
              }, <<>>} = ProxyProtocolV2SslTransport.parse_header(v6)

      local = ProxyProtocolV2SslTransport.encode_header(:local)

      assert {:ok, %{command: :local, src: nil, dst: nil}, <<>>} =
               ProxyProtocolV2SslTransport.parse_header(local)

      assert {:error, :not_proxy_v2} =
               ProxyProtocolV2SslTransport.parse_header("GET / HTTP/1.1\r\n")

      assert {:error, :proxy_v2_header_too_large} =
               ProxyProtocolV2SslTransport.parse_header(
                 <<0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21,
                   0x11, 4096::16>>
               )
    end
  end

  describe "ConnectionInfo graceful plain TCP handling" do
    test "returns nil on Plug.Test conn and non-SSL sockets" do
      conn = Plug.Test.conn(:get, "/healthz")
      assert ConnectionInfo.from_conn(conn) == nil
      assert ConnectionInfo.from_ssl_socket(:not_a_socket) == nil
      assert ConnectionInfo.normalize(nil) == nil
    end
  end

  describe "live loopback PQ TLS 1.3 end-to-end" do
    setup %{tmp_dir: tmp_dir} do
      :ok = Ecto.Adapters.SQL.Sandbox.checkout(Repo)
      Ecto.Adapters.SQL.Sandbox.mode(Repo, {:shared, self()})

      {certfile, keyfile} = generate_self_signed_p384_cert!(tmp_dir)
      capture = EvidenceCapture.start(tmp_dir)

      Repo.insert!(
        Tenant.changeset(%Tenant{}, %{
          tenant_id: @tenant_id,
          display_name: "PQ TLS integration test tenant",
          tier: :standalone_gateway,
          created_at: DateTime.utc_now()
        }),
        on_conflict: :nothing,
        conflict_target: :tenant_id
      )

      ProviderRegistry.install_raw!(%{
        llm: {Recurse.Gateway.Test.StubLLM, %{}},
        ledger: {PostgresMerkleLedger, %{repo: Repo, pubsub: Recurse.PubSub, config: %{}}},
        storage: {Recurse.Gateway.Test.StubStorage, %{}},
        secrets: {Recurse.Gateway.Test.StubSecretsProvider, %{}},
        tenant_id: @tenant_id,
        signer: "observed://gateway/pq-tls-test"
      })

      {:ok, upstream} = MockHttpUpstream.start()

      on_exit(fn ->
        MockHttpUpstream.stop(upstream)
        ProviderRegistry.uninstall()
      end)

      %{
        certfile: certfile,
        keyfile: keyfile,
        upstream: upstream,
        capture: capture
      }
    end

    test "negotiates :secp384r1mlkem1024 and :x25519mlkem768 live and records selected_group in telemetry and signed ModelCall",
         %{certfile: certfile, keyfile: keyfile, upstream: upstream, capture: capture} do
      cfg = %LlmProviderConfig{
        tenant_id: @tenant_id,
        provider: "anthropic",
        upstream_host: "127.0.0.1",
        upstream_port: upstream.port,
        transport_modes: ["https-sse"],
        auth_mode: :passthrough,
        api_format: :anthropic_messages,
        enabled: true,
        metadata: %{"scheme" => "http"}
      }

      bandit_opts =
        Config.bandit_opts(
          plug: {DirectProxyPlug, config: cfg, tenant_id: @tenant_id},
          port: 0,
          ip: {127, 0, 0, 1},
          scheme: :https,
          certfile: certfile,
          keyfile: keyfile,
          alpn_preferred_protocols: ["http/1.1"],
          startup_log: false
        )

      {:ok, server_pid} = start_supervised({Bandit, bandit_opts})
      {:ok, {_ip, port}} = ThousandIsland.listener_info(server_pid)

      test_pid = self()
      handler_id = "pq-tls-telemetry-#{System.unique_integer([:positive])}"

      :ok =
        :telemetry.attach(
          handler_id,
          [:recurse, :gateway, :tls, :connection],
          fn _event, measurements, metadata, _cfg ->
            send(test_pid, {:tls_telemetry, measurements, metadata})
          end,
          nil
        )

      on_exit(fn -> :telemetry.detach(handler_id) end)

      sse_body =
        Enum.join(
          [
            ~s(event: message_start\ndata: {"type":"message_start","message":{"id":"msg_pq_1","type":"message","role":"assistant","model":"test-model-pq","content":[],"stop_reason":null,"usage":{"input_tokens":12,"output_tokens":0}}}\n\n),
            ~s(event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n),
            ~s(event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}\n\n),
            ~s(event: content_block_stop\ndata: {"type":"content_block_stop","index":0}\n\n),
            ~s(event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}\n\n),
            ~s(event: message_stop\ndata: {"type":"message_stop"}\n\n)
          ],
          ""
        )

      req_body =
        JSON.encode!(%{
          "model" => "test-model-pq",
          "max_tokens" => 16,
          "stream" => true,
          "messages" => [%{"role" => "user", "content" => "ping"}]
        })

      for {group_atom, group_str} <- [
            {:secp384r1mlkem1024, "secp384r1mlkem1024"},
            {:x25519mlkem768, "x25519mlkem768"}
          ] do
        MockHttpUpstream.serve_sse(upstream, sse_body, chunk_size: 64)

        {client_info, status, resp_body} =
          https_post_raw!(port, "/v1/messages", req_body, [group_atom])

        assert status == 200
        assert resp_body == sse_body
        assert client_info.selected_group == group_str
        assert client_info.protocol == "tlsv1.3"
        assert client_info.cipher_suite == "TLS_AES_256_GCM_SHA384"

        assert_receive {:tls_telemetry, %{count: 1},
                        %{
                          selected_group: ^group_str,
                          protocol: "tlsv1.3",
                          cipher_suite: "TLS_AES_256_GCM_SHA384",
                          request_path: "/v1/messages"
                        }},
                       5_000
      end

      calls =
        capture
        |> EvidenceCapture.records()
        |> EvidenceCapture.of_kind("ModelCall")

      assert length(calls) == 2

      recorded_groups =
        calls
        |> Enum.map(fn rec -> EvidenceCapture.details(rec)["inboundTlsSelectedGroup"] end)
        |> Enum.sort()

      assert recorded_groups == ["secp384r1mlkem1024", "x25519mlkem768"]

      for rec <- calls do
        details = EvidenceCapture.details(rec)
        assert details["inboundTlsProtocol"] == "tlsv1.3"
        assert details["inboundTlsCipherSuite"] == "TLS_AES_256_GCM_SHA384"
        refute Map.has_key?(details, "tlsSelectedGroup")
        refute Map.has_key?(details, "tlsProtocol")
        refute Map.has_key?(details, "tlsCipherSuite")
      end
    end

    test "boots stock Bandit HTTPS cleanly with proxy_protocol_v2?: false (even when timeout is present) and completes PQ TLS 1.3 handshake",
         %{certfile: certfile, keyfile: keyfile} do
      bandit_opts =
        Config.bandit_opts(
          plug: InspectPlug,
          port: 0,
          ip: {127, 0, 0, 1},
          scheme: :https,
          certfile: certfile,
          keyfile: keyfile,
          proxy_protocol_v2?: false,
          proxy_protocol_v2_timeout: 5_000,
          alpn_preferred_protocols: ["http/1.1"],
          startup_log: false
        )

      {:ok, server_pid} = start_supervised({Bandit, bandit_opts}, id: :default_https_bandit)
      {:ok, {_ip, port}} = ThousandIsland.listener_info(server_pid)

      {:ok, ssl_sock} =
        :ssl.connect(
          {127, 0, 0, 1},
          port,
          [
            :binary,
            active: false,
            versions: [:"tlsv1.3"],
            verify: :verify_none,
            supported_groups: [:secp384r1mlkem1024]
          ],
          5_000
        )

      try do
        assert %{selected_group: "secp384r1mlkem1024", protocol: "tlsv1.3"} =
                 ConnectionInfo.from_ssl_socket(ssl_sock)

        request = "GET /inspect HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        :ok = :ssl.send(ssl_sock, request)
        {200, json_body} = read_http_response!(ssl_sock, :ssl)
        decoded = JSON.decode!(json_body)

        assert decoded["remote_ip"] == "127.0.0.1"
        assert decoded["tls"]["selected_group"] == "secp384r1mlkem1024"
        assert decoded["tls"]["protocol"] == "tlsv1.3"
        assert decoded["tls"]["cipher_suite"] == "TLS_AES_256_GCM_SHA384"
      after
        :ssl.close(ssl_sock)
      end
    end

    test "terminates PROXY Protocol v2 + PQ TLS 1.3 from trusted CIDR peers and rejects non-PROXY or untrusted peers",
         %{certfile: certfile, keyfile: keyfile} do
      bandit_opts =
        Config.bandit_opts(
          plug: InspectPlug,
          port: 0,
          ip: {127, 0, 0, 1},
          scheme: :https,
          certfile: certfile,
          keyfile: keyfile,
          proxy_protocol_v2?: true,
          proxy_protocol_v2_timeout: 2_000,
          proxy_protocol_v2_trusted_peers: "127.0.0.0/8",
          alpn_preferred_protocols: ["http/1.1"],
          startup_log: false
        )

      {:ok, server_pid} = start_supervised({Bandit, bandit_opts}, id: :proxy_v2_bandit)
      {:ok, {_ip, port}} = ThousandIsland.listener_info(server_pid)

      # 1. Valid PROXY v2 header from trusted peer (127.0.0.1 in 127.0.0.0/8)
      {:ok, tcp_sock} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false], 5_000)

      header =
        ProxyProtocolV2SslTransport.encode_header(
          {{{203, 0, 113, 42}, 54_321}, {{127, 0, 0, 1}, port}}
        )

      :ok = :gen_tcp.send(tcp_sock, header)

      {:ok, ssl_sock} =
        :ssl.connect(
          tcp_sock,
          [
            :binary,
            active: false,
            versions: [:"tlsv1.3"],
            verify: :verify_none,
            supported_groups: [:secp384r1mlkem1024]
          ],
          5_000
        )

      try do
        assert %{selected_group: "secp384r1mlkem1024", protocol: "tlsv1.3"} =
                 ConnectionInfo.from_ssl_socket(ssl_sock)

        request = "GET /inspect HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        :ok = :ssl.send(ssl_sock, request)
        {200, json_body} = read_http_response!(ssl_sock, :ssl)
        decoded = JSON.decode!(json_body)

        assert decoded["remote_ip"] == "203.0.113.42"
        assert decoded["tls"]["selected_group"] == "secp384r1mlkem1024"
        assert decoded["tls"]["protocol"] == "tlsv1.3"
        assert decoded["tls"]["cipher_suite"] == "TLS_AES_256_GCM_SHA384"
      after
        :ssl.close(ssl_sock)
      end

      # 2. Direct TLS without PROXY v2 header MUST fail closed
      assert {:error, _reason} =
               :ssl.connect(
                 {127, 0, 0, 1},
                 port,
                 [
                   versions: [:"tlsv1.3"],
                   verify: :verify_none,
                   supported_groups: [:secp384r1mlkem1024]
                 ],
                 2_000
               )

      # 3. Untrusted peer (127.0.0.1 outside trusted CIDR 10.0.0.0/8) MUST close immediately
      #    before reading any PROXY header bytes (no hang / timeout)
      untrusted_opts =
        Config.bandit_opts(
          plug: InspectPlug,
          port: 0,
          ip: {127, 0, 0, 1},
          scheme: :https,
          certfile: certfile,
          keyfile: keyfile,
          proxy_protocol_v2?: true,
          proxy_protocol_v2_timeout: 5_000,
          proxy_protocol_v2_trusted_peers: "10.0.0.0/8",
          alpn_preferred_protocols: ["http/1.1"],
          startup_log: false
        )

      {:ok, untrusted_srv} =
        start_supervised({Bandit, untrusted_opts}, id: :proxy_v2_untrusted_bandit)

      {:ok, {_ip, untrusted_port}} = ThousandIsland.listener_info(untrusted_srv)

      {:ok, spoof_tcp} =
        :gen_tcp.connect({127, 0, 0, 1}, untrusted_port, [:binary, active: false], 5_000)

      # Even without sending a single byte, server immediately closes the untrusted socket.
      t0 = System.monotonic_time(:millisecond)
      assert {:error, :closed} = :gen_tcp.recv(spoof_tcp, 0, 1_000)
      assert System.monotonic_time(:millisecond) - t0 < 500
      _ = :gen_tcp.close(spoof_tcp)

      # 4. Empty trusted peers MUST raise loudly at config/boot time (both Config and transport)
      assert_raise ArgumentError, ~r/requires non-empty proxy_protocol_v2_trusted_peers/, fn ->
        Config.bandit_opts(
          plug: InspectPlug,
          port: 0,
          ip: {127, 0, 0, 1},
          scheme: :https,
          certfile: certfile,
          keyfile: keyfile,
          proxy_protocol_v2?: true,
          proxy_protocol_v2_timeout: 2_000,
          alpn_preferred_protocols: ["http/1.1"],
          startup_log: false
        )
      end

      assert_raise ArgumentError, ~r/requires non-empty proxy_protocol_v2_trusted_peers/, fn ->
        ProxyProtocolV2SslTransport.listen(0,
          certfile: certfile,
          keyfile: keyfile,
          proxy_protocol_v2_trusted_peers: []
        )
      end
    end

    test "closes PROXY Protocol v2 connections promptly when trusted peer times out sending header",
         %{certfile: certfile, keyfile: keyfile} do
      timeout_opts =
        Config.bandit_opts(
          plug: InspectPlug,
          port: 0,
          ip: {127, 0, 0, 1},
          scheme: :https,
          certfile: certfile,
          keyfile: keyfile,
          proxy_protocol_v2?: true,
          proxy_protocol_v2_timeout: 150,
          proxy_protocol_v2_trusted_peers: "127.0.0.1/32",
          alpn_preferred_protocols: ["http/1.1"],
          startup_log: false
        )

      {:ok, timeout_srv} =
        start_supervised({Bandit, timeout_opts}, id: :proxy_v2_timeout_bandit)

      {:ok, {_ip, timeout_port}} = ThousandIsland.listener_info(timeout_srv)

      # Case A: trusted peer connects and sends zero bytes -> closed after ~150ms
      {:ok, silent_tcp} =
        :gen_tcp.connect({127, 0, 0, 1}, timeout_port, [:binary, active: false], 5_000)

      t0 = System.monotonic_time(:millisecond)
      assert {:error, :closed} = :gen_tcp.recv(silent_tcp, 0, 1_500)
      elapsed_silent = System.monotonic_time(:millisecond) - t0
      assert elapsed_silent >= 100 and elapsed_silent < 1_200
      _ = :gen_tcp.close(silent_tcp)

      # Case B: trusted peer sends only a partial PROXY v2 signature prefix -> closed after ~150ms
      {:ok, partial_tcp} =
        :gen_tcp.connect({127, 0, 0, 1}, timeout_port, [:binary, active: false], 5_000)

      :ok = :gen_tcp.send(partial_tcp, <<0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D>>)
      t1 = System.monotonic_time(:millisecond)
      assert {:error, :closed} = :gen_tcp.recv(partial_tcp, 0, 1_500)
      elapsed_partial = System.monotonic_time(:millisecond) - t1
      assert elapsed_partial >= 100 and elapsed_partial < 1_200
      _ = :gen_tcp.close(partial_tcp)
    end

    test "plain TCP Bandit listener yields nil ConnectionInfo cleanly" do
      bandit_opts =
        Config.bandit_opts(
          plug: InspectPlug,
          port: 0,
          ip: {127, 0, 0, 1},
          scheme: :http,
          startup_log: false
        )

      {:ok, server_pid} = start_supervised({Bandit, bandit_opts}, id: :plain_http_bandit)
      {:ok, {_ip, port}} = ThousandIsland.listener_info(server_pid)

      {:ok, tcp_sock} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false], 5_000)

      try do
        request = "GET /inspect HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        :ok = :gen_tcp.send(tcp_sock, request)
        {200, json_body} = read_http_response!(tcp_sock, :gen_tcp)
        decoded = JSON.decode!(json_body)
        assert decoded["remote_ip"] == "127.0.0.1"
        assert decoded["tls"] == nil
      after
        :gen_tcp.close(tcp_sock)
      end
    end
  end

  # -- Helpers -----------------------------------------------------------------

  defp generate_self_signed_p384_cert!(dir) do
    certfile = Path.join(dir, "pq-test-cert.pem")
    keyfile = Path.join(dir, "pq-test-key.pem")

    {out, 0} =
      System.cmd(
        "openssl",
        [
          "req",
          "-x509",
          "-newkey",
          "ec",
          "-pkeyopt",
          "ec_paramgen_curve:secp384r1",
          "-keyout",
          keyfile,
          "-out",
          certfile,
          "-days",
          "1",
          "-nodes",
          "-subj",
          "/CN=localhost"
        ],
        stderr_to_stdout: true
      )

    _ = out
    {certfile, keyfile}
  end

  defp https_post_raw!(port, path, body, supported_groups) do
    {:ok, ssl_sock} =
      :ssl.connect(
        {127, 0, 0, 1},
        port,
        [
          :binary,
          active: false,
          versions: [:"tlsv1.3"],
          verify: :verify_none,
          supported_groups: supported_groups
        ],
        5_000
      )

    try do
      client_info = ConnectionInfo.from_ssl_socket(ssl_sock)

      request = [
        "POST ",
        path,
        " HTTP/1.1\r\n",
        "Host: localhost:",
        Integer.to_string(port),
        "\r\n",
        "Content-Type: application/json\r\n",
        "Content-Length: ",
        Integer.to_string(byte_size(body)),
        "\r\n",
        "Connection: close\r\n\r\n",
        body
      ]

      :ok = :ssl.send(ssl_sock, request)
      {status, resp_body} = read_http_response!(ssl_sock, :ssl)
      {client_info, status, resp_body}
    after
      :ssl.close(ssl_sock)
    end
  end

  defp read_http_response!(sock, mod) do
    raw = recv_all(sock, mod, [])
    [head, body] = String.split(raw, "\r\n\r\n", parts: 2)
    [status_line | header_lines] = String.split(head, "\r\n")
    [_, status_str | _] = String.split(status_line, " ")
    status = String.to_integer(status_str)

    chunked? =
      Enum.any?(header_lines, fn line ->
        line |> String.downcase() |> String.contains?("transfer-encoding: chunked")
      end)

    decoded_body = if chunked?, do: decode_chunked(body, []), else: body
    {status, decoded_body}
  end

  defp recv_all(sock, mod, acc) do
    case mod.recv(sock, 0, 5_000) do
      {:ok, chunk} -> recv_all(sock, mod, [acc, chunk])
      {:error, :closed} -> IO.iodata_to_binary(acc)
    end
  end

  defp decode_chunked(data, acc) do
    case String.split(data, "\r\n", parts: 2) do
      [size_hex, rest] ->
        size = size_hex |> String.trim() |> String.to_integer(16)

        if size == 0 do
          IO.iodata_to_binary(Enum.reverse(acc))
        else
          <<chunk::binary-size(^size), "\r\n", tail::binary>> = rest
          decode_chunked(tail, [chunk | acc])
        end

      _ ->
        IO.iodata_to_binary(Enum.reverse(acc))
    end
  end
end
