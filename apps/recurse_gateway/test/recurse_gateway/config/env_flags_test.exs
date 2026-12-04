defmodule Recurse.Gateway.Config.EnvFlagsTest do
  use ExUnit.Case, async: false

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
  end
end
