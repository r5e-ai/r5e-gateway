defmodule Recurse.Gateway.Config.EnvFlagsTest do
  use ExUnit.Case, async: true, group: :env_flags

  alias Recurse.Gateway.Config.EnvFlags

  doctest EnvFlags

  @var "R5E_ENV_FLAGS_TEST_FLAG"

  setup do
    on_exit(fn -> System.delete_env(@var) end)
    :ok
  end

  test "unset or empty falls back to the default" do
    System.delete_env(@var)
    assert EnvFlags.strict_bool!(@var, true)
    refute EnvFlags.strict_bool!(@var, false)

    System.put_env(@var, "")
    assert EnvFlags.strict_bool!(@var, true)
  end

  test "only the literals true / false are accepted" do
    System.put_env(@var, "true")
    assert EnvFlags.strict_bool!(@var, false)

    System.put_env(@var, "false")
    refute EnvFlags.strict_bool!(@var, true)
  end

  test "any other spelling raises and names the variable (no fail-open)" do
    for bad <- ["ture", "0", "1", "TRUE", "False", "yes", "no", "off"] do
      System.put_env(@var, bad)

      assert_raise ArgumentError, ~r/#{@var} must be exactly "true" or "false"/, fn ->
        EnvFlags.strict_bool!(@var, true)
      end
    end
  end

  describe "database_ssl_opts!/2" do
    @ssl_env_vars [
      "DATABASE_SSL_VERIFY",
      "R5E_DATABASE_SSL_VERIFY",
      "DATABASE_SSL_CACERTFILE",
      "R5E_DATABASE_SSL_CACERTFILE"
    ]

    setup do
      saved = Map.new(@ssl_env_vars, &{&1, System.get_env(&1)})
      Enum.each(@ssl_env_vars, &System.delete_env/1)

      on_exit(fn ->
        Enum.each(saved, fn
          {k, nil} -> System.delete_env(k)
          {k, v} -> System.put_env(k, v)
        end)
      end)

      :ok
    end

    test "returns empty list when ssl is disabled" do
      assert [] == EnvFlags.database_ssl_opts!(false)
    end

    test "defaults to verify_peer with system cacerts when ssl is enabled" do
      opts = EnvFlags.database_ssl_opts!(true)

      assert Keyword.fetch!(opts, :verify) == :verify_peer
      cacerts = Keyword.fetch!(opts, :cacerts)
      assert is_list(cacerts) and cacerts != []
      assert cacerts == :public_key.cacerts_get()
      assert [match_fun: fun] = Keyword.fetch!(opts, :customize_hostname_check)
      assert is_function(fun, 2)
    end

    test "supports explicit DATABASE_SSL_VERIFY=none opt-out for self-signed dev environments" do
      System.put_env("DATABASE_SSL_VERIFY", "none")
      assert [verify: :verify_none] == EnvFlags.database_ssl_opts!(true)

      System.put_env("DATABASE_SSL_VERIFY", "verify_none")
      assert [verify: :verify_none] == EnvFlags.database_ssl_opts!(true)

      System.delete_env("DATABASE_SSL_VERIFY")
      System.put_env("R5E_DATABASE_SSL_VERIFY", "none")
      assert [verify: :verify_none] == EnvFlags.database_ssl_opts!(true)
    end

    test "supports custom CA bundle via DATABASE_SSL_CACERTFILE" do
      System.put_env("DATABASE_SSL_CACERTFILE", "/etc/ssl/certs/rds-ca-bundle.pem")
      opts = EnvFlags.database_ssl_opts!(true)

      assert Keyword.fetch!(opts, :verify) == :verify_peer
      assert Keyword.fetch!(opts, :cacertfile) == "/etc/ssl/certs/rds-ca-bundle.pem"
      refute Keyword.has_key?(opts, :cacerts)
    end

    test "raises on unrecognized DATABASE_SSL_VERIFY value instead of failing open" do
      for bad <- ["false", "0", "off", "skip", "verify_peeer"] do
        System.put_env("DATABASE_SSL_VERIFY", bad)

        assert_raise ArgumentError, ~r/DATABASE_SSL_VERIFY must be/, fn ->
          EnvFlags.database_ssl_opts!(true)
        end
      end
    end

    test "raises when DATABASE_SSL_VERIFY and R5E_DATABASE_SSL_VERIFY disagree" do
      System.put_env("DATABASE_SSL_VERIFY", "peer")
      System.put_env("R5E_DATABASE_SSL_VERIFY", "none")

      assert_raise ArgumentError, ~r/disagree/, fn ->
        EnvFlags.database_ssl_opts!(true)
      end
    end

    @tag :tmp_dir
    test "real loopback TLS handshake with private CA enforces peer trust and hostname verification",
         %{tmp_dir: dir} do
      {ca_cert, srv_cert, srv_key} = generate_private_ca_and_server_cert!(dir, "db.internal.test")

      {:ok, listen} =
        :ssl.listen(0, [
          :binary,
          active: false,
          reuseaddr: true,
          certfile: String.to_charlist(srv_cert),
          keyfile: String.to_charlist(srv_key)
        ])

      {:ok, {_ip, port}} = :ssl.sockname(listen)

      on_exit(fn -> :ssl.close(listen) end)

      accept_once = fn ->
        Task.async(fn ->
          with {:ok, raw} <- :ssl.transport_accept(listen, 5_000),
               {:ok, sock} <- :ssl.handshake(raw, 5_000) do
            :ssl.close(sock)
            :ok
          end
        end)
      end

      # 1. Valid private CA + matching SNI hostname => handshake succeeds.
      System.put_env("DATABASE_SSL_CACERTFILE", ca_cert)
      opts_with_ca = EnvFlags.database_ssl_opts!(true)

      srv1 = accept_once.()

      assert {:ok, client_sock} =
               :ssl.connect(
                 {127, 0, 0, 1},
                 port,
                 opts_with_ca ++ [server_name_indication: ~c"db.internal.test"],
                 5_000
               )

      :ssl.close(client_sock)
      assert :ok = Task.await(srv1, 5_000)

      # 2. Same private CA + mismatched SNI hostname => rejected by hostname check.
      srv2 = accept_once.()

      assert {:error, {:tls_alert, _}} =
               :ssl.connect(
                 {127, 0, 0, 1},
                 port,
                 opts_with_ca ++ [server_name_indication: ~c"wrong-host.internal.test"],
                 5_000
               )

      _ = Task.await(srv2, 5_000)

      # 3. No private CA (system trust store only) => rejected as unknown CA.
      System.delete_env("DATABASE_SSL_CACERTFILE")
      opts_default = EnvFlags.database_ssl_opts!(true)

      srv3 = accept_once.()

      assert {:error, {:tls_alert, _}} =
               :ssl.connect(
                 {127, 0, 0, 1},
                 port,
                 opts_default ++ [server_name_indication: ~c"db.internal.test"],
                 5_000
               )

      _ = Task.await(srv3, 5_000)
    end
  end

  defp generate_private_ca_and_server_cert!(dir, dns_name) do
    ca_key = Path.join(dir, "ca.key")
    ca_cert = Path.join(dir, "ca.pem")
    srv_key = Path.join(dir, "srv.key")
    srv_csr = Path.join(dir, "srv.csr")
    srv_cert = Path.join(dir, "srv.pem")
    ext_file = Path.join(dir, "srv.ext")

    File.write!(
      ext_file,
      """
      basicConstraints=CA:FALSE
      keyUsage=digitalSignature,keyEncipherment
      extendedKeyUsage=serverAuth
      subjectAltName=DNS:#{dns_name}
      """
    )

    {_, 0} =
      System.cmd(
        "openssl",
        [
          "req",
          "-x509",
          "-newkey",
          "ec",
          "-pkeyopt",
          "ec_paramgen_curve:prime256v1",
          "-keyout",
          ca_key,
          "-out",
          ca_cert,
          "-days",
          "1",
          "-nodes",
          "-subj",
          "/CN=r5e-test-private-ca"
        ],
        stderr_to_stdout: true
      )

    {_, 0} =
      System.cmd(
        "openssl",
        [
          "req",
          "-newkey",
          "ec",
          "-pkeyopt",
          "ec_paramgen_curve:prime256v1",
          "-keyout",
          srv_key,
          "-out",
          srv_csr,
          "-nodes",
          "-subj",
          "/CN=#{dns_name}"
        ],
        stderr_to_stdout: true
      )

    {_, 0} =
      System.cmd(
        "openssl",
        [
          "x509",
          "-req",
          "-in",
          srv_csr,
          "-CA",
          ca_cert,
          "-CAkey",
          ca_key,
          "-CAcreateserial",
          "-out",
          srv_cert,
          "-days",
          "1",
          "-extfile",
          ext_file
        ],
        stderr_to_stdout: true
      )

    {ca_cert, srv_cert, srv_key}
  end
end
