defmodule Recurse.Providers.Impls.LocalPemSecretsProvider do
  @moduledoc """
  `Recurse.Providers.SecretsProvider` backed by a single software signing
  key persisted as a PEM file on the local filesystem (spec 012 D4,
  registry shortname `local_pem`).

  This is the zero-cloud signer for the Docker Compose quickstart. The
  KMS-backed `Recurse.Providers.Impls.AwsKmsSecretsProvider` is the
  production shape; this module exists so a stranger's machine can boot
  the gateway and produce receipts that `docs/auditor/recurse-verify`
  verifies offline, with no AWS account.

  Ported from `FableDemo.DevSecretsProvider` (`scripts/fable_demo/demo.exs`).
  Deliberately thin: it will be swapped for the kernel's `R5e.Signer.Local`
  once the export paths converge.

  ## Config

    * `:key_path` — PEM file holding the private key. Default
      `/secrets/local-signing-key.pem` (the compose `secrets` volume).
      Generated on first boot if absent; persisted so receipts stay
      verifiable across restarts.
    * `:algorithm` — `:es256` (default), `:ed25519`, `:es384`, or `:ml_dsa_87`.
      Accepts the string forms `"es256"`, `"ed25519"`, `"es384"`, and
      `"ml-dsa-87"` too (the env-registry passes the raw
      `R5E_LOCAL_SIGNING_ALG` value through).

  ES256 is the default because it is the same algorithm family as the
  KMS signer (`ECDSA_SHA_256`), so every existing verifier — the
  `LocalVerifyHandler`, the export zip + `recurse-verify` — works
  unchanged. Ed25519 matches r5e-core's signer and is available behind
  the flag; the enterprise offline verifier does not yet verify it.

  ## Signature encoding

    * ES256 → `:public_key.sign/3` output, i.e. ASN.1 DER
      `SEQUENCE { INTEGER r, INTEGER s }` — byte-for-byte what KMS returns,
      which `Recurse.Shared.Attestation.Dsse.verify_es256/4` accepts.
    * Ed25519 → raw 64-byte signature (`:crypto.sign(:eddsa, ...)`).

  ## Key handle

  `active_signing_key/1` returns `key_version: 1` and a `key_id` that
  embeds a fingerprint of the public key (`local-pem-<alg>-<12 hex>`), so
  deleting the PEM and rebooting yields a *different* key id rather than
  silently reusing the old one in the `signing_keys` archive.

  ## Security posture

  The private key is plain on disk (mode 0600). That is the whole point
  of this provider (no KMS) and is stated in the quickstart's security
  notes. Never point production at it.

  In memory the key is held only inside the `:signer` closure, never as a
  bare term in the state map: `inspect(state)` (a crash report, a
  `FunctionClauseError` on a bad call, a `Logger` line that dumps the
  provider state) renders `#Function<...>`, not the ECDSA scalar or the
  Ed25519 seed. `sign/3` rescues inside the closure so a signing failure
  reports the exception type only, not the arguments.
  """

  @behaviour Recurse.Providers.SecretsProvider

  @default_key_path "/secrets/local-signing-key.pem"
  @default_algorithm :es256
  @algorithms [:es256, :ed25519, :es384, :ml_dsa_87]
  @ml_dsa_87_oid {2, 16, 840, 1, 101, 3, 4, 3, 19}

  @type algorithm :: :es256 | :ed25519 | :es384 | :ml_dsa_87

  @typedoc """
  Provider state. `:signer` is a 1-arity closure over the private key
  (`payload -> signature`); see "Security posture" in the moduledoc.
  """
  @type state :: %{
          key_path: String.t(),
          algorithm: algorithm(),
          signer: (binary() -> binary()),
          public_pem: String.t(),
          key_id: String.t()
        }

  # ---------------------------------------------------------------------------
  # Lifecycle
  # ---------------------------------------------------------------------------

  @impl true
  def init(config) when is_map(config) do
    key_path = config |> Map.get(:key_path, @default_key_path) |> Path.expand()

    with {:ok, algorithm} <- normalize_algorithm(Map.get(config, :algorithm, @default_algorithm)),
         :ok <- ensure_parent_dir(key_path),
         {:ok, key_material} <- load_or_generate(key_path, algorithm),
         :ok <- assert_key_matches(key_material, algorithm, key_path) do
      public_pem = public_pem(key_material, algorithm)

      {:ok,
       %{
         key_path: key_path,
         algorithm: algorithm,
         signer: signer_from_key(key_material, algorithm),
         public_pem: public_pem,
         key_id: key_id(algorithm, public_pem)
       }}
    end
  end

  def init(_config), do: {:error, :config_must_be_a_map}

  @impl true
  def terminate(_state, _reason), do: :ok

  # ---------------------------------------------------------------------------
  # Document-signing key release (FR-046)
  # ---------------------------------------------------------------------------

  @impl true
  def active_signing_key(%{key_id: key_id, algorithm: algorithm}) do
    {:ok, %{key_id: key_id, key_version: 1, algorithm: handle_algorithm(algorithm)}}
  end

  @impl true
  def sign(%{signer: signer}, _handle, payload)
      when is_function(signer, 1) and is_binary(payload) do
    {:ok, signer.(payload)}
  rescue
    # Never let the closure's arguments (the key) ride along in a raise.
    exception -> {:error, {:sign_failed, exception.__struct__}}
  end

  @impl true
  def public_key(%{public_pem: pem}, _handle), do: {:ok, pem}

  # ---------------------------------------------------------------------------
  # Downstream credential cache (FR-047) — not supported by a local signer.
  # ---------------------------------------------------------------------------

  @impl true
  def store_user_token(_state, _identity_ctx, _token, _ttl), do: :ok

  @impl true
  def exchange_for_downstream_token(_state, _identity_ctx, _service_id, _scope),
    do: {:error, :not_supported}

  @impl true
  def capabilities(_state), do: [:sign, :public_key_export]

  @impl true
  def healthcheck(%{key_path: key_path}) do
    if File.regular?(key_path) do
      :ok
    else
      {:degraded, {:signing_key_file_missing, key_path}}
    end
  end

  # ---------------------------------------------------------------------------
  # Internals
  # ---------------------------------------------------------------------------

  @doc """
  The algorithms this provider can generate + sign with. The env-registry
  reads this for its error message so the list lives in one place.
  """
  @spec algorithms() :: [algorithm()]
  def algorithms, do: @algorithms

  @doc """
  Normalise an algorithm given as an atom or an env-var string
  (`"es256"`, `"ED25519"`, ...). Shared with
  `Recurse.Gateway.Config.EnvProviderRegistry`, which raises with the env
  var name on `{:error, _}`.
  """
  @spec normalize_algorithm(term()) :: {:ok, algorithm()} | {:error, term()}
  def normalize_algorithm(alg) when alg in @algorithms, do: {:ok, alg}

  def normalize_algorithm(alg) when is_binary(alg) do
    case String.downcase(String.trim(alg)) do
      "es256" -> {:ok, :es256}
      "ed25519" -> {:ok, :ed25519}
      "es384" -> {:ok, :es384}
      "ml-dsa-87" -> {:ok, :ml_dsa_87}
      "ml_dsa_87" -> {:ok, :ml_dsa_87}
      "mldsa87" -> {:ok, :ml_dsa_87}
      other -> {:error, {:unsupported_algorithm, other}}
    end
  end

  def normalize_algorithm(other), do: {:error, {:unsupported_algorithm, other}}

  defp handle_algorithm(:es256), do: :ecdsa_p256
  defp handle_algorithm(:ed25519), do: :ed25519
  defp handle_algorithm(:es384), do: :ecdsa_p384
  defp handle_algorithm(:ml_dsa_87), do: :ml_dsa_87

  defp ensure_parent_dir(key_path) do
    dir = Path.dirname(key_path)

    case File.mkdir_p(dir) do
      :ok -> :ok
      {:error, reason} -> {:error, {:key_dir_unavailable, dir, reason}}
    end
  end

  defp load_or_generate(key_path, algorithm) do
    if File.regular?(key_path) do
      load_pem(key_path, algorithm)
    else
      generate_and_persist(key_path, algorithm)
    end
  end

  defp load_pem(key_path, :ml_dsa_87) do
    with {:ok, pem} <- File.read(key_path),
         {:ok, key} <- decode_mldsa87_pem(pem) do
      {:ok, key}
    else
      _ ->
        # Try JOSE so a mismatched classical key reports :key_algorithm_mismatch.
        case load_jwk_pem(key_path) do
          {:ok, jwk} -> {:ok, jwk}
          _ -> {:error, {:invalid_key_pem, key_path}}
        end
    end
  end

  defp load_pem(key_path, _classical) do
    case load_jwk_pem(key_path) do
      {:ok, jwk} ->
        {:ok, jwk}

      {:error, _} ->
        case File.read(key_path) do
          {:ok, pem} ->
            case decode_mldsa87_pem(pem) do
              {:ok, key} -> {:ok, key}
              _ -> {:error, {:invalid_key_pem, key_path}}
            end

          _ ->
            {:error, {:invalid_key_pem, key_path}}
        end
    end
  end

  defp load_jwk_pem(key_path) do
    case JOSE.JWK.from_pem_file(key_path) do
      %JOSE.JWK{} = jwk -> {:ok, jwk}
      _ -> {:error, {:invalid_key_pem, key_path}}
    end
  rescue
    err -> {:error, {:invalid_key_pem, key_path, err}}
  end

  defp generate_and_persist(key_path, :ml_dsa_87) do
    {pub, priv} = :crypto.generate_key(:mldsa87, [])
    pem = encode_mldsa87_private_pem(priv)

    with :ok <- write_pem_atomic(key_path, pem) do
      {:ok, {:mldsa87, pub, priv}}
    end
  end

  defp generate_and_persist(key_path, algorithm) do
    jwk = generate(algorithm)
    {_meta, pem} = JOSE.JWK.to_pem(jwk)

    with :ok <- write_pem_atomic(key_path, pem) do
      {:ok, jwk}
    end
  end

  defp write_pem_atomic(key_path, pem) do
    tmp = key_path <> ".tmp-" <> Integer.to_string(System.unique_integer([:positive]))

    with :ok <- File.write(tmp, pem, [:exclusive]),
         :ok <- File.chmod(tmp, 0o600),
         :ok <- File.rename(tmp, key_path) do
      :ok
    else
      {:error, reason} ->
        _ = File.rm(tmp)
        {:error, {:key_write_failed, key_path, reason}}
    end
  end

  defp generate(:es256), do: JOSE.JWK.generate_key({:ec, :secp256r1})
  defp generate(:es384), do: JOSE.JWK.generate_key({:ec, :secp384r1})
  defp generate(:ed25519), do: JOSE.JWK.generate_key({:okp, :Ed25519})

  defp assert_key_matches({:mldsa87, _pub, _priv}, :ml_dsa_87, _key_path), do: :ok

  defp assert_key_matches({:mldsa87, _pub, _priv}, algorithm, key_path) do
    {:error,
     {:key_algorithm_mismatch,
      expected: algorithm, found: {"ML-DSA", "ML-DSA-87"}, key_path: key_path}}
  end

  defp assert_key_matches(jwk, algorithm, key_path) do
    case {algorithm, JOSE.JWK.to_map(jwk)} do
      {:es256, {_, %{"kty" => "EC", "crv" => "P-256", "d" => _}}} ->
        :ok

      {:es384, {_, %{"kty" => "EC", "crv" => "P-384", "d" => _}}} ->
        :ok

      {:ed25519, {_, %{"kty" => "OKP", "crv" => "Ed25519", "d" => _}}} ->
        :ok

      {_, {_, %{"kty" => kty} = map}} ->
        {:error,
         {:key_algorithm_mismatch,
          expected: algorithm, found: {kty, Map.get(map, "crv")}, key_path: key_path}}
    end
  end

  # The private key is captured by the returned closure and nowhere else,
  # so it never appears in `inspect(state)`.
  defp signer_from_key({:mldsa87, _pub, priv}, :ml_dsa_87) do
    fn payload -> :crypto.sign(:mldsa87, :none, payload, priv) end
  end

  defp signer_from_key(jwk, :es256) do
    {_kty, ec_private_key} = JOSE.JWK.to_key(jwk)
    fn payload -> :public_key.sign(payload, :sha256, ec_private_key) end
  end

  defp signer_from_key(jwk, :es384) do
    {_kty, ec_private_key} = JOSE.JWK.to_key(jwk)
    fn payload -> :public_key.sign(payload, :sha384, ec_private_key) end
  end

  defp signer_from_key(jwk, :ed25519) do
    {_, %{"d" => d_b64}} = JOSE.JWK.to_map(jwk)
    seed = Base.url_decode64!(d_b64, padding: false)
    fn payload -> :crypto.sign(:eddsa, :none, payload, [seed, :ed25519]) end
  end

  defp public_pem({:mldsa87, pub, _priv}, :ml_dsa_87) do
    spki = {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, @ml_dsa_87_oid, :asn1_NOVALUE}, pub}
    der = :public_key.der_encode(:SubjectPublicKeyInfo, spki)
    :public_key.pem_encode([{:SubjectPublicKeyInfo, der, :not_encrypted}])
  end

  defp public_pem(jwk, _classical) do
    {_meta, pem} = jwk |> JOSE.JWK.to_public() |> JOSE.JWK.to_pem()
    pem
  end

  defp encode_mldsa87_private_pem(priv) when byte_size(priv) == 4896 do
    inner = :public_key.der_encode(:"ML-DSA-87-PrivateKey", {:expandedKey, priv})

    pki =
      {:PrivateKeyInfo, :v1, {:PrivateKeyInfo_privateKeyAlgorithm, @ml_dsa_87_oid, :asn1_NOVALUE},
       inner, :asn1_NOVALUE, :asn1_NOVALUE}

    der = :public_key.der_encode(:PrivateKeyInfo, pki)
    :public_key.pem_encode([{:PrivateKeyInfo, der, :not_encrypted}])
  end

  defp decode_mldsa87_pem(pem) do
    with [{:PrivateKeyInfo, der, :not_encrypted}] <- :public_key.pem_decode(pem),
         {:ok,
          {:OneAsymmetricKey, _v, {:PrivateKeyAlgorithmIdentifier, @ml_dsa_87_oid, _}, inner, _,
           _}} <- :"PKCS-FRAME".decode(:PrivateKeyInfo, der),
         {:expandedKey, priv} when byte_size(priv) == 4896 <-
           :public_key.der_decode(:"ML-DSA-87-PrivateKey", inner),
         {pub, _} when byte_size(pub) == 2592 <- :crypto.generate_key(:mldsa87, [], priv) do
      {:ok, {:mldsa87, pub, priv}}
    else
      _ -> :error
    end
  rescue
    _ -> :error
  end

  defp key_id(algorithm, public_pem) do
    fingerprint =
      :sha384
      |> :crypto.hash(public_pem)
      |> Base.encode16(case: :lower)
      |> binary_part(0, 12)

    label = if algorithm == :ml_dsa_87, do: "ml-dsa-87", else: Atom.to_string(algorithm)
    "local-pem-#{label}-#{fingerprint}"
  end
end
