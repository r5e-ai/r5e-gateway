# Runtime config. Provider bootstrap is now driven directly by
# `R5E_PROVIDER_<ROLE>_IMPL` env vars (see
# `Recurse.Gateway.Config.EnvProviderRegistry`); the prior YAML
# `RECURSE_TIER_CONFIG` / `RECURSE_TIER_CONFIG_HASH_FILE` contract was
# retired in MR !119 prep work. Per-impl config (`POSTGRES_*`,
# `OPENAI_API_KEY`, `KMS_KEY_ID`, `CAS_BUCKET`, `R5E_CEDAR_*`, ...) stays
# in the operator's env file.

import Config

blank? = fn
  value when is_binary(value) -> String.trim(value) == ""
  _ -> true
end

env = fn name ->
  case System.get_env(name) do
    value when is_binary(value) and value != "" -> value
    _ -> nil
  end
end

env_bool = fn name, default ->
  case env.(name) do
    nil -> default
    value -> value == "true"
  end
end

env_int = fn name, default ->
  name
  |> env.()
  |> Kernel.||(default)
  |> String.to_integer()
end

origin_from_uri = fn uri ->
  case URI.parse(uri || "") do
    %URI{scheme: scheme, host: host, port: port} when is_binary(scheme) and is_binary(host) ->
      default_port? =
        is_nil(port) or (scheme == "https" and port == 443) or
          (scheme == "http" and port == 80)

      if default_port? do
        "#{scheme}://#{host}"
      else
        "#{scheme}://#{host}:#{port}"
      end

    _ ->
      nil
  end
end

require_envs! = fn label, envs ->
  missing = for {name, value} <- envs, blank?.(value), do: name

  if missing != [] do
    raise """
    #{label} missing.

    Required env vars: #{envs |> Enum.map(fn {name, _} -> name end) |> Enum.join(", ")}
    Currently missing: #{Enum.join(missing, ", ")}
    """
  end
end

port = env.("PORT") || "4000"
audit_console_enabled? = env_bool.("R5E_AUDIT_CONSOLE_ENABLED", true)
broker_mode = env.("R5E_BROKER_MODE") || "collapsed"
workos_redirect_uri = env.("WORKOS_REDIRECT_URI")

public_hostname =
  env.("R5E_PUBLIC_HOSTNAME") ||
    origin_from_uri.(workos_redirect_uri) ||
    if config_env() == :prod do
      raise """
      Production public hostname config missing.

      Set R5E_PUBLIC_HOSTNAME, OR set WORKOS_REDIRECT_URI to an absolute URI.
      """
    else
      "http://127.0.0.1:#{port}"
    end

broker_jwt_audience = public_hostname
internal_jwt_issuer = "#{public_hostname}/internal"

broker_jwks_url =
  env.("BROKER_JWKS_URL") ||
    case broker_mode do
      "collapsed" ->
        "http://127.0.0.1:#{port}/v1/auth/jwks"

      "split" ->
        if config_env() == :prod do
          raise """
          Production split-broker config missing.

          Set BROKER_JWKS_URL when R5E_BROKER_MODE=split.
          """
        else
          nil
        end

      other ->
        raise "R5E_BROKER_MODE must be collapsed or split, got #{inspect(other)}"
    end

browser_oidc_provider = env.("BROWSER_OIDC_PROVIDER") || "workos"

if config_env() == :prod and audit_console_enabled? do
  # WorkOS credentials are only meaningful on the WorkOS path. The
  # `oidc` / `broker` providers (spec 012 Compose quickstart runs
  # `BROWSER_OIDC_PROVIDER=oidc` with dev login and no IdP) must not be
  # forced to provision an unused WorkOS tenant.
  if browser_oidc_provider == "workos" do
    require_envs!.("Production WorkOS config", [
      {"WORKOS_API_KEY", env.("WORKOS_API_KEY")},
      {"WORKOS_CLIENT_ID", env.("WORKOS_CLIENT_ID")},
      {"WORKOS_REDIRECT_URI", workos_redirect_uri}
    ])
  end

  require_envs!.("Production broker JWT config", [
    {"BROKER_JWT_SIGNING_KEY_PATH", env.("BROKER_JWT_SIGNING_KEY_PATH")}
  ])
end

# Dev fallback for the broker JWT keyring: when no
# BROKER_JWT_SIGNING_KEY_PATH is configured AND we're not in prod,
# spin up an ephemeral in-memory keypair so `iex -S mix run` boots
# cleanly. Production already raises (require_envs!.) if the path is
# missing; this branch only fires for dev / test runs without an
# explicit key path. (Test config wires `keyring: [generate_ephemeral?: true]`
# in `config/test.exs`; this picks up the dev case symmetrically.)
if config_env() != :prod and is_nil(env.("BROKER_JWT_SIGNING_KEY_PATH")) do
  config :recurse_broker, keyring: [generate_ephemeral?: true]
end

# ---------------------------------------------------------------------------
# Import defaults — settings consumed by the `mix r5e.import.*` tasks.
#
# `:default_tenant_id` is the third resolution layer for the Claude Code
# session importer (`Mix.Tasks.R5e.Import.ClaudeCodeSession`). The task
# resolves tenant_id as: CLI flag → `RECURSE_IMPORT_DEFAULT_TENANT_ID`
# env var → this config key → synthetic ULID fallback. Setting this key
# from the env var here means operators can wire the env
# variable once in the runtime environment and every release
# that runs the importer picks up the right tenant without a CLI flag.
# ---------------------------------------------------------------------------
config :recurse_gateway, :import,
  default_tenant_id: System.get_env("RECURSE_IMPORT_DEFAULT_TENANT_ID")

# ---------------------------------------------------------------------------
# WorkOS AuthKit wiring for the Audit Console.
#
# Reads `WORKOS_*` env vars from the runtime environment. The Gateway's
# `BrowserAuth.Workos` adapter + the boot-time JwksCache child both pull
# from these app-env keys.
#
# `BROWSER_OIDC_PROVIDER` defaults to `"workos"` so a vanilla dogfood
# deploy that sets nothing extra still picks the WorkOS path. To switch
# back to the broker-mediated F002/F004 path, set
# `BROWSER_OIDC_PROVIDER=oidc`.
# ---------------------------------------------------------------------------

config :recurse_gateway, :workos,
  api_key: System.get_env("WORKOS_API_KEY"),
  client_id: System.get_env("WORKOS_CLIENT_ID"),
  redirect_uri: System.get_env("WORKOS_REDIRECT_URI"),
  default_organization_id: System.get_env("WORKOS_DEFAULT_ORGANIZATION_ID"),
  api_base: System.get_env("WORKOS_API_BASE", "https://api.workos.com"),
  # WORKOS_ROLE_MAP_JSON: optional JSON map from WorkOS role slug → Recurse
  # role slug. Consumed by `BrowserAuth.Workos.pick_role/2`; the post-mapping
  # value is allowlist-checked against `@canonical_console_roles`
  # (`tenant_auditor` | `platform_operator`) before a cookie is issued.
  # Empty default = secure-by-default; deploys that use canonical Recurse
  # slugs in WorkOS need not set this. Deploys that use WorkOS default
  # `member` / `admin` slugs (or any non-canonical naming) must set it.
  # Example: WORKOS_ROLE_MAP_JSON='{"member":"tenant_auditor","admin":"platform_operator"}'
  # Parens around the multi-line case are load-bearing — without them
  # Elixir's parser treats `case ... end` as ambiguous in a keyword-list
  # value position and reports `undefined function config/4` at boot
  # (it splits the call into 4 args around the case-end boundary).
  recurse_role_map:
    (case System.get_env("WORKOS_ROLE_MAP_JSON") do
       nil -> %{}
       "" -> %{}
       json -> JSON.decode!(json)
     end)

config :recurse_gateway, :browser_oidc_idp,
  provider: browser_oidc_provider,
  issuer_url:
    env.("BROWSER_OIDC_ISSUER_URL") || env.("WORKOS_API_BASE") || "https://api.workos.com",
  audience: System.get_env("WORKOS_CLIENT_ID")

# Non-WorkOS providers (`oidc` / `broker`) make the JwksCache demand an IdP
# `jwks_url` at boot. `BROWSER_OIDC_JWKS_URL` names the real IdP. The
# collapsed-broker fallback (the gateway's own `/v1/auth/jwks`, the same
# trick `config/dev.exs` uses) applies ONLY when dev login is on — that is
# the one configuration where cookies are minted with the broker's key and
# no IdP exists (the Compose quickstart). With dev login off, `jwks_url`
# stays unset so the boot-time raise in
# `Recurse.Gateway.Application.generic_oidc_jwks_entries/0` still names the
# missing `BROWSER_OIDC_JWKS_URL` instead of silently trusting a JWKS that
# nothing signs against (spec 012 S1 review).
# `config/dev.exs` already sets `jwks_url` for dev; leaving it alone there.
dev_login_enabled? = env.("R5E_DEV_LOGIN_ENABLED") == "true"

# In dev the gateway is its own identity provider, so its JWKS is wherever
# it listens. `config/dev.exs` names port 4000; a run on another PORT
# would otherwise look for its keys on a port that is someone else's.
if config_env() == :dev and is_binary(broker_jwks_url) and is_nil(env.("BROWSER_OIDC_JWKS_URL")) do
  config :recurse_gateway, :browser_oidc_idp, jwks_url: broker_jwks_url
end

if browser_oidc_provider != "workos" and config_env() != :dev do
  case env.("BROWSER_OIDC_JWKS_URL") || (dev_login_enabled? and broker_jwks_url) do
    url when is_binary(url) ->
      config :recurse_gateway, :browser_oidc_idp, jwks_url: url

    _ ->
      :ok
  end
end

# Internal JWT signing config — the WorkOS path mints
# broker-shaped `X-Observed-Identity` JWTs in-process so Cedar-gated
# F004 endpoints work post-WorkOS-login (GAN-fix #1, 2026-04-26). The
# signing key is the SAME ES256 PEM the broker reads from
# `BROKER_JWT_SIGNING_KEY_PATH`; collapsed-broker deploys mount one PEM file
# into the gateway pod.
#
# `:audience` MUST match the gateway's `:jwt_validator_opts.audience`
# (i.e., the broker audience the F002 production wiring uses) so the
# downstream JwtValidator accepts the minted token.
#
# R5E-54 (done): the EC2-era hostname/audience placeholders that used to
# live here were removed; `:audience` and `:issuer` are derived once above
# from the public gateway
# origin so the mint side and validator side cannot drift independently.
config :recurse_gateway, :internal_jwt,
  signing_key_path: System.get_env("BROKER_JWT_SIGNING_KEY_PATH"),
  audience: broker_jwt_audience,
  issuer: internal_jwt_issuer,
  ttl_seconds: env_int.("INTERNAL_JWT_TTL_SECONDS", "900")

# JWKS endpoint URL for the BROKER's signing key (the one we mint with above).
# `Recurse.Gateway.Admin.BrokerJwksHandler` publishes to `/v1/auth/jwks` on
# this gateway; in collapsed-broker deploys the URL points back at this pod
# using the configured `PORT`. Split-broker mode must set `BROKER_JWKS_URL`
# explicitly.
config :recurse_gateway,
  broker_jwks_url: broker_jwks_url

# JwtValidator opts read by every cookie-authed audit-plane handler
# (`Authz.authenticate/1`) AND by the OIDC login path's broker-JWT
# verification. Without this block the validator falls into its
# catch-all `unknown_kid` rejection because no `:known_kids` resolver
# is configured — every audit-plane request 401s even with a valid
# cookie. (Issue #19.)
#
# `:audience` and `:issuer` MUST match what the WorkOS adapter's
# `mint_internal_jwt/6` stamps into the JWT (see `:internal_jwt`
# block above) — they're the audience/issuer the broker-shaped JWT
# carries.
#
# `:known_kids: {:cache, JwksCache}` routes kid lookups through the
# in-process JwksCache GenServer. The cache is configured at boot
# (`Recurse.Gateway.Application.jwks_cache_children/0`) with an
# entry for the broker-issuer + broker-jwks-url so its first lookup
# fetches the JWKS document and populates the kid → JWK map.
config :recurse_gateway, :jwt_validator_opts,
  audience: broker_jwt_audience,
  issuer: internal_jwt_issuer,
  known_kids: {:cache, Recurse.Gateway.Identity.JwksCache},
  clock_skew_seconds: 60

# Cedar policy bundle paths read by `Recurse.Gateway.Policy.BundleLoader`
# at boot. The loader synchronously parses the bundle and stashes the
# result in `:persistent_term`; every audit-plane handler reads from
# there via `Authz.gate` → `BundleLoader.current_bundle/0`.
#
# Defaults are empty (NOT a filesystem path that may not exist).
# `application.ex#policy_bundle_loader_children/0` skips starting the
# BundleLoader entirely when bundle_path or schema_path is empty/nil,
# so an unset config = no Cedar enforcement = BEAM boots clean. (See
# the matching no-op default for `R5E_PROVIDER_POLICY_IMPL` on the OCI
# path — chart `infra/helm/audit-console/values.yaml`.)
#
# Operators opt in by setting RECURSE_POLICY_BUNDLE_PATH +
# RECURSE_POLICY_SCHEMA_PATH to file paths that exist in the runtime
# container. The previous default (an absolute path under the EC2 host's etc dir)
# was specific to the legacy EC2 deploy where a deploy step copied the
# bundle there from the release tarball; EKS containers don't have
# that path provisioned, so the loader's fail-closed init/1 crashed
# every pod at boot. (Issue #23.)
#
# R5E_POLICY_BUNDLE_POLL_MS (spec 012 S5): 0 (default) = reload only on
# SIGHUP; > 0 = also stat the bundle file every N ms and reload when it
# changed (how the compose `policy-sync` sidecar hands over a new bundle
# from another container). compose sets 5000.
config :recurse_gateway, :policy_bundle,
  bundle_path: System.get_env("RECURSE_POLICY_BUNDLE_PATH", ""),
  entity_schema_path: System.get_env("RECURSE_POLICY_SCHEMA_PATH", ""),
  poll_ms: env_int.("R5E_POLICY_BUNDLE_POLL_MS", "0")

# ---------------------------------------------------------------------------
# ex_aws HTTP client — wires the S3 StorageProvider over the supervised
# `:s3_pool` Finch pool via `ExAws.Request.Req` (Req → Finch → :s3_pool).
#
# Without this, ex_aws falls back to its default HTTP client (`:hackney`),
# which we deliberately don't carry in the release — the umbrella standardizes
# on Finch (KMS uses a custom FinchHttpClient adapter; LLM upstream uses
# Req over its own Finch pool). The S3 provider's @moduledoc explicitly
# states "Production wires `ExAws.Request.Req`"; this is that wiring.
#
# Caught 2026-04-29 during MR !34 audit-dev triage — the @moduledoc
# documented the architectural intent but the runtime config didn't
# implement it, so dogfood `/healthz` reported `storage: down:function
# :hackney.request/5 is undefined`. Issue #30 / Task F follow-up:
# replace this with a per-tier `http_client` config knob if/when we need
# different backends per tier.
config :ex_aws, http_client: ExAws.Request.Req

# ---------------------------------------------------------------------------
# Postgres Repo runtime override.
#
# `config/config.exs` reads `POSTGRES_*` env vars at COMPILE time, baking the
# build-host defaults into the release. For a release deployed into a different
# runtime (Kubernetes pod, customer VPC, dedicated VM) those defaults are wrong.
#
# Re-evaluate the same env vars at runtime so the deployed Repo points at the
# real Postgres host. Defaults match config.exs to keep dev/test behavior
# identical when no env is set.
# ---------------------------------------------------------------------------

if config_env() == :prod do
  # Postgres config — fail-fast when neither DATABASE_URL nor the discrete
  # POSTGRES_* set is fully populated. The previous version silently fell
  # through to localhost:5432 + a "recurse" user, which masked config
  # mistakes until first query. EKS deploy 2026-05-06 caught this when a
  # POSTGRES_URL secret key didn't get renamed to DATABASE_URL: the BEAM
  # booted clean, took readiness traffic, and failed on the first /admin
  # request with `(DBConnection.ConnectionError) ... localhost:5432`.
  #
  # Resolution rules (in order):
  #   1. If DATABASE_URL is set + non-empty, use it as-is.
  #   2. Else, if all four discrete vars are present (POSTGRES_HOST,
  #      POSTGRES_USER, POSTGRES_PASSWORD, POSTGRES_DB), synthesize a URL
  #      from them. POSTGRES_PORT defaults to 5432; POSTGRES_POOL_SIZE
  #      defaults to "10" (both fine to default — they're not host-routable).
  #   3. Otherwise, raise with a clear error listing which vars were missing.
  #
  database_url_env = System.get_env("DATABASE_URL")

  resolved_database_url =
    cond do
      is_binary(database_url_env) and database_url_env != "" ->
        database_url_env

      true ->
        required = %{
          "POSTGRES_HOST" => System.get_env("POSTGRES_HOST"),
          "POSTGRES_USER" => System.get_env("POSTGRES_USER"),
          "POSTGRES_PASSWORD" => System.get_env("POSTGRES_PASSWORD"),
          "POSTGRES_DB" => System.get_env("POSTGRES_DB")
        }

        missing = for {k, v} <- required, v in [nil, ""], do: k

        if missing != [] do
          raise """
          Production database config missing.

          Set DATABASE_URL, OR set all of POSTGRES_HOST, POSTGRES_USER,
          POSTGRES_PASSWORD, POSTGRES_DB.

          Currently missing: #{Enum.join(missing, ", ")}
          DATABASE_URL: #{inspect(database_url_env)}
          POSTGRES_PORT: #{inspect(System.get_env("POSTGRES_PORT"))}

          (POSTGRES_PORT defaults to 5432, POSTGRES_POOL_SIZE to 10 — those
          are fine to default. Host/user/password/db are not.)
          """
        end

        pg_user = URI.encode_www_form(required["POSTGRES_USER"])
        pg_password = URI.encode_www_form(required["POSTGRES_PASSWORD"])
        pg_host = required["POSTGRES_HOST"]
        pg_port = System.get_env("POSTGRES_PORT", "5432")
        pg_db = required["POSTGRES_DB"]

        url = "postgres://#{pg_user}:#{pg_password}@#{pg_host}:#{pg_port}/#{pg_db}"
        # Mirror into the env so EnvProviderRegistry + any direct
        # `System.get_env("DATABASE_URL")` callers see a single value.
        System.put_env("DATABASE_URL", url)
        url
    end

  # Drive the Repo from the resolved URL so a single source of truth wins.
  #
  # SSL — RDS forces TLS. Postgrex doesn't honor `sslmode=require` in the URL
  # query string (that's a libpq convention; Postgrex's URL parser ignores it),
  # so the connection comes through unencrypted and pg_hba.conf rejects with
  # `no pg_hba.conf entry for host "<ip>", user "<u>", database "<db>", no
  # encryption`. Need explicit `:ssl, true` on the Repo config to make
  # Postgrex negotiate TLS during the startup handshake.
  #
  # Peer certificate verification defaults to `:verify_peer` against the OS
  # trust store (`:public_key.cacerts_get/0`) with HTTPS wildcard hostname
  # matching, or a custom CA file via `DATABASE_SSL_CACERTFILE` (alias
  # `R5E_DATABASE_SSL_CACERTFILE`). Self-signed dev databases can explicitly
  # opt out via `DATABASE_SSL_VERIFY=none` (alias `R5E_DATABASE_SSL_VERIFY=none`).
  #
  # `R5E_DATABASE_SSL=false` turns TLS off for a Postgres that does not
  # speak it — the Compose quickstart's `postgres:16-alpine` on the
  # private compose network (spec 012). Default stays `true` (RDS).
  # Strict: only the literals true/false; anything else raises rather
  # than failing open to no-TLS (spec 012 S1 review).
  database_ssl? = Recurse.Gateway.Config.EnvFlags.strict_bool!("R5E_DATABASE_SSL", true)
  database_ssl_opts = Recurse.Gateway.Config.EnvFlags.database_ssl_opts!(database_ssl?)

  # Release log level (spec 012 S2 review). Elixir's Logger defaults to
  # :debug, and at :debug Ecto logs every INSERT with its parameters —
  # receipt tags, session ids — into `docker compose logs`. Default :info;
  # LOGGER_LEVEL=debug opts back in, and only then does Ecto query logging
  # come along (`log: false` otherwise). Anything else is a boot error
  # rather than a silent fallback.
  log_level =
    case env.("LOGGER_LEVEL") do
      nil ->
        :info

      level when level in ~w[debug info notice warning error critical alert emergency] ->
        String.to_atom(level)

      other ->
        raise """
        LOGGER_LEVEL must be one of debug|info|notice|warning|error|critical|alert|emergency, \
        got #{inspect(other)}.
        """
    end

  config :logger, level: log_level

  config :recurse_providers, Recurse.Providers.Repo,
    url: resolved_database_url,
    pool_size: String.to_integer(System.get_env("POSTGRES_POOL_SIZE", "10")),
    ssl: database_ssl?,
    ssl_opts: database_ssl_opts,
    # Some hosts publish their Postgres on an IPv6-only private network.
    # `ECTO_IPV6=true` has the database connection resolve and dial IPv6.
    socket_options: if(env_bool.("ECTO_IPV6", false), do: [:inet6], else: []),
    log: if(log_level == :debug, do: :debug, else: false)

  # Gateway HTTP listener — start Bandit on :PORT for the audit_console
  # release. Default in `config.exs` is `start_http?: false` so `mix test`
  # doesn't bind a port; production releases must opt in. The
  # standalone_gateway compile-time config does this for the docker-compose
  # path; the audit_console release goes through runtime.exs instead.
  # NOTE: `application.ex:608` reads these as top-level keys, NOT nested
  # under `:gateway` (the moduledoc is wrong; the code is what counts).
  config :recurse_gateway,
    start_http?: env_bool.("R5E_START_HTTP", true),
    http_port: String.to_integer(port),
    http_scheme: :http,
    # `:audit_console_enabled?` gates the JwksCache + Task.Supervisor
    # children in `application.ex#jwks_cache_children/0`. Without
    # JwksCache running the LoginHandler callback crashes at
    # `JwtValidator.resolve_kid/3` with `(EXIT) no process` — every
    # WorkOS sign-in 500s. Default to true for the audit_console
    # release.
    audit_console_enabled?: audit_console_enabled?,
    # Telemetry poller drives gauge measurements (memory, process
    # count, Repo pool stats). Cheap; safe to enable in prod.
    # Default false in code (so `mix test` doesn't spawn a poller),
    # default true here so audit_console releases get observability
    # out of the box.
    telemetry_poller_enabled?: env_bool.("R5E_TELEMETRY_POLLER", true),
    telemetry_poller_period_ms: env_int.("R5E_TELEMETRY_POLLER_PERIOD_MS", "10000"),
    public_hostname: public_hostname

  # BrowserSessionPlug encrypts the OIDC-success cookie envelope with a
  # 32-byte key. SECRET_KEY_BASE is conventionally a high-entropy
  # string. Container deploys should source it from their secrets backend;
  # SHA-256 derives the 32-byte key used by the cookie envelope. Rotation
  # should happen via `:browser_session.secondary_keys` once supported.
  skb = env.("SECRET_KEY_BASE") || ""

  if byte_size(skb) < 32 do
    raise "SECRET_KEY_BASE must be at least 32 chars (got #{byte_size(skb)}). Generate with `openssl rand -hex 32`."
  end

  # `R5E_SECURE_COOKIE=false` drops the cookie's `Secure` attribute for a
  # plain-http origin (the quickstart serves http://localhost:4000; curl
  # and browsers will not send a Secure cookie over http). Default true.
  # Strict: only the literals true/false; a misspelling raises instead
  # of shipping a cookie without `Secure` (spec 012 S1 review).
  config :recurse_gateway, :browser_session,
    secret_key_base: :crypto.hash(:sha256, skb),
    secure_cookie?: Recurse.Gateway.Config.EnvFlags.strict_bool!("R5E_SECURE_COOKIE", true)
end

# ---------------------------------------------------------------------------
# Dev login (`POST /admin/test/login`) — spec 012 runtime switch.
#
# Compile-time default is `false` (config/config.exs); `config/dev.exs`
# sets it `true`. When `R5E_DEV_LOGIN_ENABLED` is set it wins for every
# env, so the Compose quickstart's prod release can mint a browser cookie
# without an IdP. Unset → compile-time value stands. The handler reads the
# Application env at request time, so this is the only switch.
# ---------------------------------------------------------------------------
case env.("R5E_DEV_LOGIN_ENABLED") do
  nil -> :ok
  value -> config :recurse_gateway, dev_login_enabled?: value == "true"
end

# ---------------------------------------------------------------------------
# 009 T028 / T073 — LLM API proxy runtime wiring.
#
# This block is evaluated for every config_env() (dev / test / prod) so the
# `iex -S mix` dev BEAM can flip the proxy on for the real-Codex demo
# (`scripts/dev/llm-proxy-up.sh` exports the env vars below).
#
# Default off in test (mix test relies on the legacy in-tree
# `:llm_proxy_enabled?` Application.put_env/4 stub in test_helper.exs).
# Default off in prod unless `R5E_LLM_PROXY_ENABLED=true` is set, since
# production tier configs activate the proxy explicitly per deployment.
#
# Env vars:
#   R5E_LLM_PROXY_ENABLED        — "true" to start the listener.
#   R5E_LLM_PROXY_PORT           — listener port (default 4443).
#   R5E_LLM_PROXY_SCHEME         — "http" or "https" (default "https"
#                                  whenever proxy is enabled).
#   RECURSE_GATEWAY_LLM_PROXY_CERT / RECURSE_GATEWAY_LLM_PROXY_KEY —
#       PEM paths for the TLS cert. Defaulted in `application.ex` to
#       `_build/dev/recurse-gateway-dev.{crt,key}`. Operators override
#       per deploy.
#   R5E_LLM_PROXY_DEFAULT_UPSTREAM_HOST — spec 012 D3. Upstream used when
#       the inbound Host is the gateway itself (ANTHROPIC_BASE_URL mode).
#       Default `api.anthropic.com`; `none` disables default-upstream mode
#       (pure Host-header routing).
#   R5E_LLM_PROXY_FALLBACK_UNKNOWN_HOSTS — spec 012 S2 review. "true" also
#       routes a Host with NO LlmProviderConfig row to the default upstream
#       (logged at warning per request). Default false: an unknown Host
#       answers ERR_NO_UPSTREAM_CONFIG, so a DNS-override client pointed at
#       the wrong provider cannot have its credential forwarded elsewhere.
#   R5E_LLM_PROXY_UPSTREAMS      — spec 012 S2. Comma list of preset names
#       (`anthropic`, `openai_api`) upserted as LlmProviderConfig rows
#       under R5E_TENANT_ID at boot by
#       `Recurse.Gateway.LlmProxy.UpstreamSeed`. Compose sets `anthropic`.
# ---------------------------------------------------------------------------
# Allow dev (`mix run --no-halt` / `iex -S mix`) to flip the audit-plane
# HTTP listener on too — useful for the real-Codex demo runbook
# (`curl http://localhost:4000/healthz` smoke). The :prod block above
# already wires `start_http?` from R5E_START_HTTP; this branch covers
# dev/test without polluting the prod config path.
if config_env() != :prod and env_bool.("R5E_START_HTTP", false) do
  config :recurse_gateway,
    start_http?: true,
    http_port: env_int.("PORT", "4000"),
    http_scheme: :http
end

llm_proxy_enabled? = env_bool.("R5E_LLM_PROXY_ENABLED", false)

if llm_proxy_enabled? do
  llm_proxy_port = env_int.("R5E_LLM_PROXY_PORT", "4443")

  llm_proxy_scheme =
    case env.("R5E_LLM_PROXY_SCHEME") do
      "http" -> :http
      "https" -> :https
      nil -> :https
      _ -> :https
    end

  # Spec 012 D3 — default-upstream mode. `none` opts out.
  llm_proxy_default_upstream_host =
    case env.("R5E_LLM_PROXY_DEFAULT_UPSTREAM_HOST") do
      nil -> "api.anthropic.com"
      "none" -> nil
      host -> host
    end

  # Spec 012 S2 — boot-time upstream seeding (see UpstreamSeed).
  llm_proxy_upstreams =
    (env.("R5E_LLM_PROXY_UPSTREAMS") || "")
    |> String.split(",")
    |> Enum.map(&String.trim/1)
    |> Enum.reject(&(&1 == ""))
    |> Enum.uniq()

  config :recurse_gateway,
    llm_proxy_enabled?: true,
    llm_proxy_port: llm_proxy_port,
    llm_proxy_scheme: llm_proxy_scheme,
    # Falls back to the deployment tenant so proxied receipts land in the
    # same tenant the dashboard cookie is scoped to (spec 012).
    llm_proxy_default_tenant_id:
      env.("R5E_LLM_PROXY_DEFAULT_TENANT_ID") || env.("R5E_TENANT_ID") ||
        "01TEN_DEV_009_LLM_PROXY",
    llm_proxy_default_upstream_host: llm_proxy_default_upstream_host,
    llm_proxy_fallback_unknown_hosts: env_bool.("R5E_LLM_PROXY_FALLBACK_UNKNOWN_HOSTS", false),
    llm_proxy_upstreams: llm_proxy_upstreams
end

# ---------------------------------------------------------------------------
# Spec 012 S6b — detached payload retention for proxied LLM calls.
#
#   R5E_RETAIN_PAYLOADS           — "true" to keep the upstream request body
#       and the concatenated upstream response bytes (the bytes the
#       receipt's prompt_hash / response_hash cover) in the StorageProvider
#       and record their URIs on the LlmCallRecord, so an evidence export
#       can pack them and recurse-verify step 7 can check them. Default
#       false: these bytes contain prompt content and the StorageProvider
#       (S3 bucket, `cas` volume) is the operator's own store. compose sets
#       true for the quickstart.
#   R5E_RETAIN_PAYLOADS_MAX_BYTES — per-direction cap (default 8 MiB). A
#       direction that exceeds it is not stored at all and the record
#       carries payload_truncated=true (a prefix cannot be verified).
#
# The JCS predicate body behind every receipt's payload_hash is always
# retained (no prompt content; it is the receipt itself).
# Evidence for proxied calls: signed records in the deployment's streams.
#
#   R5E_EVIDENCE_DEPLOYMENT        name used in stream and actor ids
#   R5E_EVIDENCE_DIR               where the local evidence log is kept; point
#                                  it at storage that survives a restart
#   R5E_EVIDENCE_POLICY_REQUIRED   refuse to record a tool call that has
#                                  no policy evaluation (default false)
#   R5E_EVIDENCE_SEAL_INTERVAL_MS  how often unsealed records are sealed
#                                  (default 60000)
#   R5E_EVIDENCE_AUTHORITY_FILE    JSON file of the signed records that give this
#                                  gateway's key its standing to enrol workloads
#                                  ({"records": [{ref, envelope}], "keys": [...]})
#   R5E_EVIDENCE_PUBLICATIONS_FILE JSON file, in the same form, of a publisher's
#                                  signed statement of whose definitions these
#                                  are (made by `mix recurse.provenance.publish`);
#                                  carried in every export and enrolment reply
#   R5E_EVIDENCE_CONTENT_KEY_FILE  file holding the key that locks each session's
#                                  content key (32 random bytes, base64, owner-
#                                  readable only). With it, recorded content is
#                                  encrypted before it is stored and a session's
#                                  content can be erased by destroying its key.
#                                  Without it, content is stored unencrypted.
#   R5E_EVIDENCE_START_CHAIN       "true" has the node begin its own chain at
#                                  first start (it needs a publication file)
#                                  and wait to be claimed through
#                                  /v1/deployment/claim. Off by default until
#                                  the rest of the claim is built: today a
#                                  node that has not been claimed still serves.
#   R5E_EVIDENCE_MAX_BODY_BYTES    largest request or response body kept
#                                  as content; a larger one is recorded
#                                  by hash and marked not held
#                                  (default 268435456)
#   R5E_EVIDENCE_KEY_SERVICE       "openbao" to lock content keys with an
#                                  OpenBao or Vault Transit engine in place
#                                  of a local key file. Then also:
#     R5E_OPENBAO_URL              its address, e.g. http://127.0.0.1:8200
#     R5E_OPENBAO_KEY              the Transit key's name
#     R5E_OPENBAO_TOKEN_FILE       a file holding the token, readable only
#                                  by the gateway's user
#     R5E_OPENBAO_MOUNT            the engine's mount (default "transit")
#     R5E_OPENBAO_NAMESPACE        its namespace, if it uses them
#                                  "gcp_kms" to lock them with a Google
#                                  Cloud KMS symmetric key. Then also:
#     R5E_GCP_KMS_KEY              the key's full resource name,
#                                  projects/…/locations/…/keyRings/…/cryptoKeys/…
#     R5E_GCP_KMS_TOKEN_FILE       a file holding a current access token,
#                                  readable only by the gateway's user. Such
#                                  tokens are short-lived: whatever writes the
#                                  file must keep it fresh.
#                                  Any other value stops the node: a
#                                  misspelt name must not quietly mean
#                                  "no key service".
config :recurse_gateway,
  evidence_key_service:
    (case env.("R5E_EVIDENCE_KEY_SERVICE") do
       "openbao" ->
         %{
           kind: :openbao,
           url: env.("R5E_OPENBAO_URL"),
           key_name: env.("R5E_OPENBAO_KEY"),
           token_path: env.("R5E_OPENBAO_TOKEN_FILE"),
           mount: env.("R5E_OPENBAO_MOUNT") || "transit",
           namespace: env.("R5E_OPENBAO_NAMESPACE")
         }

       "gcp_kms" ->
         %{
           kind: :gcp_kms,
           crypto_key: env.("R5E_GCP_KMS_KEY"),
           token_path: env.("R5E_GCP_KMS_TOKEN_FILE")
         }

       none when none in [nil, ""] ->
         nil

       other ->
         raise "R5E_EVIDENCE_KEY_SERVICE=#{inspect(other)} is not a key service this node knows " <>
                 "(openbao, gcp_kms). Unset it to use R5E_EVIDENCE_CONTENT_KEY_FILE."
     end)

#   R5E_EVIDENCE_KEEP_CONTENT_SECONDS
#                                  how long recorded content must be kept
#                                  before an operator may dispose of it.
#                                  Unset, content is never disposed of.
config :recurse_gateway,
  evidence_keep_content_seconds:
    (case env.("R5E_EVIDENCE_KEEP_CONTENT_SECONDS") do
       nil -> nil
       text -> String.to_integer(text)
     end)

config :recurse_gateway,
  evidence_deployment: env.("R5E_EVIDENCE_DEPLOYMENT") || "default",
  evidence_dir: env.("R5E_EVIDENCE_DIR"),
  evidence_authority_file: env.("R5E_EVIDENCE_AUTHORITY_FILE"),
  evidence_publications_file: env.("R5E_EVIDENCE_PUBLICATIONS_FILE"),
  # Whose definitions this deployment admits while running, and about
  # which domains: "key:…=r5e.io key:…=acme.example". Unset, none.
  evidence_publishers: env.("R5E_EVIDENCE_PUBLISHERS"),
  # The file listing the MCP servers this deployment knows. Unset, the
  # deployment starts with none.
  mcp_registry_path: env.("R5E_MCP_REGISTRY_PATH"),
  evidence_content_key_file: env.("R5E_EVIDENCE_CONTENT_KEY_FILE"),
  evidence_start_chain?: env_bool.("R5E_EVIDENCE_START_CHAIN", false),
  # Serve what was provided to the public with no login. Off unless set.
  evidence_public_read?: env_bool.("R5E_EVIDENCE_PUBLIC_READ", false),
  # Serve the full bounded chain on `/v1/public/chain` (and any record on
  # `/v1/public/evidence/:ref`) when `R5E_EVIDENCE_PUBLIC_READ` is also true.
  # Strictly off unless explicitly enabled on public dev/demo chains.
  evidence_public_chain?: env_bool.("R5E_EVIDENCE_PUBLIC_CHAIN", false),
  # Carry undisclosed content payloads on `/v1/public/chain` (and non-disclosed
  # `/v1/public/evidence/:ref`). Defaults to false (records, seals, definitions,
  # and explicitly disclosed content only). Refused at boot if personal or
  # custody release-gate modes are enabled.
  evidence_public_chain_include_content?:
    env_bool.("R5E_EVIDENCE_PUBLIC_CHAIN_INCLUDE_CONTENT", false),
  # Hard response byte ceiling for `/v1/public/chain` (default 4 MiB).
  evidence_public_chain_max_bytes: env_int.("R5E_EVIDENCE_PUBLIC_CHAIN_MAX_BYTES", "4194304"),
  evidence_policy_required?: env_bool.("R5E_EVIDENCE_POLICY_REQUIRED", false),
  evidence_seal_interval_ms: env_int.("R5E_EVIDENCE_SEAL_INTERVAL_MS", "60000"),
  evidence_max_body_bytes: env_int.("R5E_EVIDENCE_MAX_BODY_BYTES", "268435456")

config :recurse_gateway,
  retain_payloads?: env_bool.("R5E_RETAIN_PAYLOADS", false),
  retain_payloads_max_bytes: env_int.("R5E_RETAIN_PAYLOADS_MAX_BYTES", "8388608")

# ---------------------------------------------------------------------------
# Unified r5e App CORS allowlist — opt-in via R5E_APP_CORS_ORIGINS.
#
# Comma-separated exact origins (e.g. "tauri://localhost,http://localhost:5173").
# Defaults safely to empty (`[]`, CORS disabled) unless explicitly configured.
# Wildcard `"*"` entries are stripped because credentials are enabled.
# ---------------------------------------------------------------------------
app_cors_origins =
  (env.("R5E_APP_CORS_ORIGINS") || "")
  |> String.split(",", trim: true)
  |> Enum.map(&String.trim/1)
  |> Enum.reject(&(&1 == "" or &1 == "*"))
  |> Enum.uniq()

config :recurse_gateway, app_cors_origins: app_cors_origins

# ---------------------------------------------------------------------------
# Automatic RetentionHold trigger kinds — R5E_EVIDENCE_AUTO_HOLD_KINDS.
#
# Comma-separated record kind paths (`namespace/version/Kind`) whose admission
# automatically places an indefinite gateway-signed `RetentionHold` on the
# record's session (for example `"education.r5e.io/v1/SafeguardingFlag"` in
# school deployments). Defaults to `[]` (disabled) when unset so non-school
# deployments do not enable domain-specific hold rules implicitly.
#
# Note: any workload holding an active badge permitted to submit a configured
# auto-hold kind can place an indefinite hold on its own sessions, blocking
# owner disposal until the two-step release completes.
# ---------------------------------------------------------------------------
evidence_auto_hold_kinds =
  (env.("R5E_EVIDENCE_AUTO_HOLD_KINDS") || "")
  |> String.split(",", trim: true)
  |> Enum.map(&String.trim/1)
  |> Enum.reject(&(&1 == ""))
  |> Enum.uniq()

config :recurse_gateway, evidence_auto_hold_kinds: evidence_auto_hold_kinds

# ---------------------------------------------------------------------------
# Structured route-bound ZDR upstream routes — R5E_UPSTREAM_ZDR_ROUTES.
#
# JSON array (or `{"routes": [...], "failClosedOnNonZdrFallback": true}`) of
# contracted upstream routes (`routeId`, `endpointUrl`, `providerCredentialRef`,
# `projectRef`, `zdrContracted`, `zdrEvidenceRef`, `fallbackRouteId`,
# `failClosedOnNonZdrFallback`). Raises on malformed JSON at boot rather than
# silently failing open. Defaults to `[]` when unset.
# ---------------------------------------------------------------------------
upstream_zdr_routes =
  case env.("R5E_UPSTREAM_ZDR_ROUTES") do
    nil ->
      []

    raw ->
      Recurse.Gateway.LlmProxy.ZdrRoutes.parse_env!(raw)
  end

config :recurse_gateway, upstream_zdr_routes: upstream_zdr_routes

# ---------------------------------------------------------------------------
# Custody release gate — R5E_CUSTODY_REQUIRE_RELEASE_GRANT (default false).
#
# When true, direct operator content reads (`GET /v1/evidence/records/:ref/content/:bytes_ref`)
# and `POST /v1/evidence/export` with `content: true` require a verified admitted
# `custody.r5e.io/v1/ReleaseGranted` covering the target scope (while preserving
# self-scoped `ReadOwnPayload` and `WorkloadTerms` routine-debug carveouts).
# ---------------------------------------------------------------------------
custody_require_release_grant? = env_bool.("R5E_CUSTODY_REQUIRE_RELEASE_GRANT", false)

config :recurse_gateway,
  custody_require_release_grant?: custody_require_release_grant?

# ---------------------------------------------------------------------------
# Personal household, E2EE key-wrap store, pairing & recovery surface —
# R5E_PERSONAL_ENABLED (default false).
#
# When false, all `/v1/personal/*` routes return 404 ERR_NOT_FOUND.
# ---------------------------------------------------------------------------
personal_enabled? = env_bool.("R5E_PERSONAL_ENABLED", false)

config :recurse_gateway,
  personal_enabled?: personal_enabled?

# Fail closed at boot if full-content public chain export is combined with
# private household or custody-gated modes.
if env_bool.("R5E_EVIDENCE_PUBLIC_CHAIN_INCLUDE_CONTENT", false) and
     (personal_enabled? or custody_require_release_grant?) do
  raise ArgumentError,
        "R5E_EVIDENCE_PUBLIC_CHAIN_INCLUDE_CONTENT=true cannot be enabled alongside " <>
          "R5E_PERSONAL_ENABLED=true or R5E_CUSTODY_REQUIRE_RELEASE_GRANT=true"
end

# ---------------------------------------------------------------------------
# Gateway-terminated post-quantum TLS 1.3 + PROXY Protocol v2 (OTP 29).
#
# Disabled by default in dev/test when `R5E_TLS_CERTFILE` / `R5E_TLS_KEYFILE`
# are unset. When certs are provided (or `R5E_TLS_ENABLED=true`), terminates
# TLS 1.3 directly in Bandit preferring `SecP384r1MLKEM1024`,
# `X25519MLKEM768`, `SecP384r1`, `X25519` and `TLS_AES_256_GCM_SHA384`.
# Set `R5E_PROXY_PROTOCOL_V2=true` and `R5E_PROXY_PROTOCOL_V2_TRUSTED_PEERS`
# (comma-separated IP/CIDR allowlist) when fronted by a TCP-passthrough load
# balancer (e.g. NLB / HAProxy `send-proxy-v2`). The LLM proxy port keeps
# PROXY Protocol v2 strictly opt-in via `R5E_LLM_PROXY_PROXY_PROTOCOL_V2=true`.
# ---------------------------------------------------------------------------
tls_certfile = env.("R5E_TLS_CERTFILE")
tls_keyfile = env.("R5E_TLS_KEYFILE")
tls_cacertfile = env.("R5E_TLS_CACERTFILE")
tls_certs_present? = is_binary(tls_certfile) and is_binary(tls_keyfile)
tls_enabled? = env_bool.("R5E_TLS_ENABLED", tls_certs_present?)
proxy_v2? = env_bool.("R5E_PROXY_PROTOCOL_V2", false)
proxy_v2_timeout_ms = env_int.("R5E_PROXY_PROTOCOL_V2_TIMEOUT_MS", "5000")
proxy_v2_trusted_peers = env.("R5E_PROXY_PROTOCOL_V2_TRUSTED_PEERS")

if tls_enabled? and not tls_certs_present? do
  raise ArgumentError,
        "R5E_TLS_ENABLED=true requires both R5E_TLS_CERTFILE and R5E_TLS_KEYFILE"
end

if tls_enabled? do
  if proxy_v2? and
       (is_nil(proxy_v2_trusted_peers) or
          proxy_v2_trusted_peers
          |> String.split(",", trim: true)
          |> Enum.map(&String.trim/1)
          |> Enum.reject(&(&1 == "")) == []) do
    raise ArgumentError,
          "R5E_PROXY_PROTOCOL_V2=true requires R5E_PROXY_PROTOCOL_V2_TRUSTED_PEERS to be set to a non-empty comma-separated IP/CIDR allowlist"
  end

  http_tls_opts =
    [
      certfile: tls_certfile,
      keyfile: tls_keyfile,
      cacertfile: tls_cacertfile,
      supported_groups: env.("R5E_TLS_SUPPORTED_GROUPS"),
      min_version: env.("R5E_TLS_MIN_VERSION") || "tlsv1.3",
      proxy_protocol_v2?: proxy_v2?
    ] ++
      if proxy_v2? do
        [
          proxy_protocol_v2_timeout: proxy_v2_timeout_ms,
          proxy_protocol_v2_trusted_peers: proxy_v2_trusted_peers
        ]
      else
        []
      end

  config :recurse_gateway,
    http_scheme: :https,
    http_tls: http_tls_opts
end

if llm_proxy_enabled? do
  llm_proxy_v2? = env_bool.("R5E_LLM_PROXY_PROXY_PROTOCOL_V2", false)

  llm_proxy_v2_trusted_peers =
    env.("R5E_LLM_PROXY_PROXY_PROTOCOL_V2_TRUSTED_PEERS") || proxy_v2_trusted_peers

  if llm_proxy_v2? and
       (is_nil(llm_proxy_v2_trusted_peers) or
          llm_proxy_v2_trusted_peers
          |> String.split(",", trim: true)
          |> Enum.map(&String.trim/1)
          |> Enum.reject(&(&1 == "")) == []) do
    raise ArgumentError,
          "R5E_LLM_PROXY_PROXY_PROTOCOL_V2=true requires R5E_LLM_PROXY_PROXY_PROTOCOL_V2_TRUSTED_PEERS (or R5E_PROXY_PROTOCOL_V2_TRUSTED_PEERS) to be set to a non-empty comma-separated IP/CIDR allowlist"
  end

  llm_proxy_tls_opts =
    [
      supported_groups: env.("R5E_TLS_SUPPORTED_GROUPS"),
      min_version: env.("R5E_TLS_MIN_VERSION") || "tlsv1.3",
      proxy_protocol_v2?: llm_proxy_v2?
    ] ++
      if llm_proxy_v2? do
        [
          proxy_protocol_v2_timeout: proxy_v2_timeout_ms,
          proxy_protocol_v2_trusted_peers: llm_proxy_v2_trusted_peers
        ]
      else
        []
      end

  config :recurse_gateway,
    llm_proxy_tls: llm_proxy_tls_opts
end
