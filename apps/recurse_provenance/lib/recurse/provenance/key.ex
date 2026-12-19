defmodule Recurse.Provenance.Key do
  @moduledoc """
  Signing keys and signature checks for Provenance v2 evidence (contract §3,
  Amendment A12 §2–§3).

  Under the default suite (`r5e.suite/cnsa2-v1`), two algorithms are registered:

    * `ml-dsa-87` (NIST FIPS 204) — 2,592-byte public key, 4,627-byte signature,
      empty FIPS 204 context over DSSEv1 PAE bytes. Permitted for all signers
      and required for every non-root key and `Deployment.claimedBy`.
    * `es384` (ECDSA P-384 over SHA-384) — 97-byte uncompressed SEC1 public key,
      96-byte low-S `r || s` signature. Permitted solely for hardware-backed
      root keys bounded by the post-quantum quorum invariant.

  A key id under `r5e.suite/cnsa2-v1` is `key:<alg>:sha384:<96 lowercase hex>`,
  the SHA-384 hash of `uvarint(len(tag)) || tag || public key bytes`.

  Historical `ed25519` and `es256` with `sha256` key ids are accepted ONLY when
  an explicit `Suite.legacy_v2_sha256()` is passed (never by default).
  """

  alias Recurse.Provenance.Suite
  alias RecurseVerify.DSSE, as: Core

  @p256_p 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
  @p256_b 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
  @p256_n 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551

  @p384_p Integer.pow(2, 384) - Integer.pow(2, 128) - Integer.pow(2, 96) + Integer.pow(2, 32) - 1
  @p384_b 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
  @p384_n 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973

  @mldsa87_pk_bytes 2592
  @mldsa87_sig_bytes 4627

  @algorithms %{
    "ml-dsa-87" => %{public_key_bytes: @mldsa87_pk_bytes, signature_bytes: @mldsa87_sig_bytes},
    "es384" => %{public_key_bytes: 97, signature_bytes: 96},
    "ed25519" => %{public_key_bytes: 32, signature_bytes: 64},
    "es256" => %{public_key_bytes: 65, signature_bytes: 64}
  }

  @type algorithm :: String.t()
  @type signer :: %{
          algorithm: algorithm(),
          key_id: String.t(),
          public_key: binary(),
          sign: (binary() -> {:ok, binary()} | {:error, term()})
        }

  @doc "The registered algorithm names under `suite` (default `cnsa2-v1`)."
  @spec algorithms(Suite.t()) :: [algorithm()]
  def algorithms(suite \\ Suite.default()), do: Suite.allowed_algs(suite)

  @doc "The key id for a public key under an algorithm and suite."
  @spec id(algorithm(), binary(), Suite.t()) :: {:ok, String.t()} | {:error, String.t()}
  def id(algorithm, public_key, suite \\ Suite.default())

  def id(algorithm, public_key, %Suite{} = suite)
      when is_binary(algorithm) and is_binary(public_key) do
    allowed = Suite.allowed_algs(suite)

    with true <- algorithm in allowed || :unsupported,
         {:ok, %{public_key_bytes: size}} <- Map.fetch(@algorithms, algorithm),
         true <- byte_size(public_key) == size,
         true <- admissible_public_key?(algorithm, public_key) do
      digest =
        Suite.hash_hex(Core.uvarint(byte_size(algorithm)) <> algorithm <> public_key, suite)

      {:ok, "key:#{algorithm}:#{suite.hash_tag}:" <> digest}
    else
      :unsupported -> {:error, "unsupported algorithm #{inspect(algorithm)} for #{suite.name}"}
      :error -> {:error, "unknown algorithm #{inspect(algorithm)}"}
      false -> {:error, "not an admissible #{algorithm} public key"}
    end
  end

  def id(algorithm, _public_key, _suite), do: {:error, "unknown algorithm #{inspect(algorithm)}"}

  @doc "Split a key id string into `{alg, hash_tag, hex}` without enforcing suite."
  @spec parts(term()) :: {:ok, String.t(), String.t(), String.t()} | :error
  def parts("key:" <> rest) do
    case String.split(rest, ":") do
      [alg, hash_tag, hex] when alg != "" and hash_tag != "" and hex != "" ->
        {:ok, alg, hash_tag, hex}

      _ ->
        :error
    end
  end

  def parts(_other), do: :error

  @doc "The algorithm tag in a `key:<alg>:<hash>:<hex>` string, or `nil`."
  @spec algorithm_tag(term()) :: String.t() | nil
  def algorithm_tag(key_id) do
    case parts(key_id) do
      {:ok, alg, _hash, _hex} -> alg
      :error -> nil
    end
  end

  @doc "The algorithm named in a key id, when it is valid under `suite`."
  @spec algorithm_of(term(), Suite.t()) :: {:ok, algorithm()} | :error
  def algorithm_of(key_id, suite \\ Suite.default())

  def algorithm_of("key:" <> rest, %Suite{hash_tag: tag, digest_hex_len: len} = suite) do
    allowed = Suite.allowed_algs(suite)

    case String.split(rest, ":") do
      [alg, ^tag, hex] ->
        if alg in allowed and Suite.lower_hex?(hex, len), do: {:ok, alg}, else: :error

      _ ->
        :error
    end
  end

  def algorithm_of(_other, _suite), do: :error

  @doc """
  Check a raw signature over `message` under a public key and suite.

  `false` for a bad signature, an algorithm disallowed by `suite`, or any
  encoding the profile refuses; never raises on malformed inputs.
  """
  @spec verify(algorithm(), binary(), binary(), binary(), Suite.t()) :: boolean()
  def verify(algorithm, message, signature, public_key, suite \\ Suite.default())

  def verify(algorithm, message, signature, public_key, %Suite{} = suite)
      when is_binary(algorithm) and is_binary(message) and is_binary(signature) and
             is_binary(public_key) do
    if algorithm in Suite.allowed_algs(suite) do
      do_verify(algorithm, message, signature, public_key)
    else
      false
    end
  end

  def verify(_algorithm, _message, _signature, _public_key, _suite), do: false

  defp do_verify("ml-dsa-87", message, signature, public_key)
       when byte_size(public_key) == @mldsa87_pk_bytes and
              byte_size(signature) == @mldsa87_sig_bytes do
    :crypto.verify(:mldsa87, :none, message, signature, public_key)
  rescue
    ErlangError -> false
  end

  defp do_verify("es384", message, <<r::unsigned-384, s::unsigned-384>>, public_key)
       when byte_size(public_key) == 97 do
    r >= 1 and r < @p384_n and s >= 1 and s <= div(@p384_n, 2) and
      admissible_public_key?("es384", public_key) and
      :crypto.verify(:ecdsa, :sha384, message, der(r, s), [public_key, :secp384r1])
  rescue
    ErlangError -> false
  end

  defp do_verify("ed25519", message, signature, public_key),
    do: Core.verify_ed25519(message, signature, public_key)

  defp do_verify("es256", message, <<r::unsigned-256, s::unsigned-256>>, public_key)
       when byte_size(public_key) == 65 do
    r >= 1 and r < @p256_n and s >= 1 and s <= div(@p256_n, 2) and
      admissible_public_key?("es256", public_key) and
      :crypto.verify(:ecdsa, :sha256, message, der(r, s), [public_key, :secp256r1])
  rescue
    ErlangError -> false
  end

  defp do_verify(_algorithm, _message, _signature, _public_key), do: false

  @doc """
  Convert a DER ECDSA signature to the 96-byte low-S `r || s` wire form of
  `es384`.
  """
  @spec es384_raw_from_der(binary()) :: {:ok, <<_::768>>} | {:error, :invalid_der}
  def es384_raw_from_der(der) when is_binary(der) do
    {:"ECDSA-Sig-Value", r, s} = :public_key.der_decode(:"ECDSA-Sig-Value", der)

    if r >= 1 and r < @p384_n and s >= 1 and s < @p384_n do
      s = if s > div(@p384_n, 2), do: @p384_n - s, else: s
      {:ok, <<r::unsigned-384, s::unsigned-384>>}
    else
      {:error, :invalid_der}
    end
  rescue
    _ -> {:error, :invalid_der}
  end

  @doc """
  Convert a DER ECDSA signature to the 64-byte low-S `r || s` wire form.
  """
  @spec es256_raw_from_der(binary()) :: {:ok, <<_::512>>} | {:error, :invalid_der}
  def es256_raw_from_der(der) when is_binary(der) do
    {:"ECDSA-Sig-Value", r, s} = :public_key.der_decode(:"ECDSA-Sig-Value", der)

    if r >= 1 and r < @p256_n and s >= 1 and s < @p256_n do
      s = if s > div(@p256_n, 2), do: @p256_n - s, else: s
      {:ok, <<r::unsigned-256, s::unsigned-256>>}
    else
      {:error, :invalid_der}
    end
  rescue
    _ -> {:error, :invalid_der}
  end

  @doc "Generate a local key pair (default `ml-dsa-87` under `cnsa2-v1`)."
  @spec generate(algorithm(), Suite.t()) :: signer()
  def generate(algorithm \\ "ml-dsa-87", suite \\ Suite.default())

  def generate("ml-dsa-87", suite) do
    {public, private} = :crypto.generate_key(:mldsa87, [])
    local_signer("ml-dsa-87", public, private, suite)
  end

  def generate("es384", suite) do
    {public, private} = :crypto.generate_key(:ecdh, :secp384r1)
    local_signer("es384", public, private, suite)
  end

  def generate("ed25519", suite) do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    local_signer("ed25519", public, private, suite)
  end

  def generate("es256", suite) do
    {public, private} = :crypto.generate_key(:ecdh, :secp256r1)
    local_signer("es256", public, private, suite)
  end

  @doc """
  A signer over a private key held in a PEM file (PKCS#8 or SEC1), for
  the few keys used by hand and kept offline, such as a publisher's.
  Supports `ml-dsa-87` (PKCS#8 PrivateKeyInfo) and EC (`es384`, and legacy
  `ed25519`/`es256` when `suite` allows).
  """
  @spec signer_from_pem(binary(), Suite.t()) ::
          {:ok, signer()} | {:error, :unreadable_private_key}
  def signer_from_pem(pem, suite \\ Suite.default())

  def signer_from_pem(pem, %Suite{} = suite) when is_binary(pem) do
    with [entry] <- :public_key.pem_decode(pem),
         {:ok, algorithm, public, private} <- decode_pem_entry(entry),
         true <- algorithm in Suite.allowed_algs(suite) do
      {:ok, local_signer(algorithm, public, private, suite)}
    else
      _ -> {:error, :unreadable_private_key}
    end
  rescue
    _ -> {:error, :unreadable_private_key}
  end

  # ML-DSA-87 OID: 2.16.840.1.101.3.4.3.19
  @mldsa87_oid {2, 16, 840, 1, 101, 3, 4, 3, 19}

  defp decode_pem_entry({:PrivateKeyInfo, _der, _} = entry) do
    case :public_key.pem_entry_decode(entry) do
      {:ECPrivateKey, _version, private, {:namedCurve, curve}, _public, _} ->
        decode_ec_private(curve, private)

      {:OneAsymmetricKey, _v, {:PrivateKeyAlgorithmIdentifier, @mldsa87_oid, _}, priv_bytes, _, _} ->
        decode_mldsa87_private(priv_bytes)

      {:PrivateKeyInfo, _v, {:PrivateKeyInfo_privateKeyAlgorithm, @mldsa87_oid, _}, priv_bytes, _} ->
        decode_mldsa87_private(priv_bytes)

      {:MLDSAPrivateKey, :mldsa87, priv_bytes, _pub} ->
        decode_mldsa87_private(priv_bytes)

      {:MLDSAPrivateKey, :mldsa87, priv_bytes} ->
        decode_mldsa87_private(priv_bytes)

      _ ->
        :error
    end
  end

  defp decode_pem_entry(entry) do
    case :public_key.pem_entry_decode(entry) do
      {:ECPrivateKey, _version, private, {:namedCurve, curve}, _public, _} ->
        decode_ec_private(curve, private)

      {:MLDSAPrivateKey, :mldsa87, priv_bytes, _pub} ->
        decode_mldsa87_private(priv_bytes)

      {:MLDSAPrivateKey, :mldsa87, priv_bytes} ->
        decode_mldsa87_private(priv_bytes)

      _ ->
        :error
    end
  end

  defp decode_ec_private(curve, private) do
    with {:ok, algorithm, type, name} <- curve(curve) do
      {public, _} = :crypto.generate_key(type, name, private)
      {:ok, algorithm, public, private}
    end
  end

  defp decode_mldsa87_private(raw) when is_binary(raw) do
    # PKCS#8 ML-DSA-87 privateKey can be 4896B expanded key, 32B seed, or
    # DER-wrapped OCTET STRING / context-specific [0] 32B seed.
    priv = unwrap_mldsa87_priv(raw)
    {public, expanded_priv} = :crypto.generate_key(:mldsa87, [], priv)
    {:ok, "ml-dsa-87", public, expanded_priv}
  rescue
    _ -> :error
  end

  defp unwrap_mldsa87_priv(<<0x80, 0x20, seed::binary-32>>), do: seed
  defp unwrap_mldsa87_priv(<<0x04, 0x82, 0x13, 0x20, key::binary-4896>>), do: key
  defp unwrap_mldsa87_priv(<<0x04, 0x20, seed::binary-32>>), do: seed
  defp unwrap_mldsa87_priv(raw), do: raw

  defp curve({1, 3, 101, 112}), do: {:ok, "ed25519", :eddsa, :ed25519}
  defp curve({1, 2, 840, 10_045, 3, 1, 7}), do: {:ok, "es256", :ecdh, :secp256r1}
  defp curve({1, 3, 132, 0, 34}), do: {:ok, "es384", :ecdh, :secp384r1}
  defp curve(_other), do: :error

  @doc "A signer over locally held private key bytes."
  @spec local_signer(algorithm(), binary(), binary(), Suite.t()) :: signer()
  def local_signer(algorithm, public, private, suite \\ Suite.default())

  def local_signer("ml-dsa-87" = algorithm, public, private, suite) do
    {:ok, key_id} = id(algorithm, public, suite)

    %{
      algorithm: algorithm,
      key_id: key_id,
      public_key: public,
      sign: fn message ->
        # OTP 29 requires 4-arity :crypto.sign/4 for :mldsa87 (5-arity rejects options).
        {:ok, :crypto.sign(:mldsa87, :none, message, private)}
      end
    }
  end

  def local_signer("es384" = algorithm, public, private, suite) do
    {:ok, key_id} = id(algorithm, public, suite)

    %{
      algorithm: algorithm,
      key_id: key_id,
      public_key: public,
      sign: fn message ->
        :ecdsa
        |> :crypto.sign(:sha384, message, [private, :secp384r1])
        |> es384_raw_from_der()
      end
    }
  end

  def local_signer("ed25519" = algorithm, public, private, suite) do
    {:ok, key_id} = id(algorithm, public, suite)

    %{
      algorithm: algorithm,
      key_id: key_id,
      public_key: public,
      sign: fn message ->
        {:ok, :crypto.sign(:eddsa, :none, message, [private, :ed25519])}
      end
    }
  end

  def local_signer("es256" = algorithm, public, private, suite) do
    {:ok, key_id} = id(algorithm, public, suite)

    %{
      algorithm: algorithm,
      key_id: key_id,
      public_key: public,
      sign: fn message ->
        :ecdsa
        |> :crypto.sign(:sha256, message, [private, :secp256r1])
        |> es256_raw_from_der()
      end
    }
  end

  @doc """
  A signer backed by an external service that returns DER ECDSA
  signatures over SHA-384 of the message (a KMS `ECDSA_SHA_384` key).
  """
  @spec es384_der_signer(binary(), (binary() -> {:ok, binary()} | {:error, term()}), Suite.t()) ::
          {:ok, signer()} | {:error, String.t()}
  def es384_der_signer(public_key, sign_der, suite \\ Suite.default())
      when is_function(sign_der, 1) do
    with {:ok, key_id} <- id("es384", public_key, suite) do
      {:ok,
       %{
         algorithm: "es384",
         key_id: key_id,
         public_key: public_key,
         sign: fn message ->
           with {:ok, der} <- sign_der.(message), do: es384_raw_from_der(der)
         end
       }}
    end
  end

  @doc """
  A signer backed by an external service that returns DER ECDSA
  signatures over SHA-256 of the message (legacy KMS `ECDSA_SHA_256` key).
  """
  @spec es256_der_signer(binary(), (binary() -> {:ok, binary()} | {:error, term()}), Suite.t()) ::
          {:ok, signer()} | {:error, String.t()}
  def es256_der_signer(public_key, sign_der, suite \\ Suite.legacy_v2_sha256())
      when is_function(sign_der, 1) do
    with {:ok, key_id} <- id("es256", public_key, suite) do
      {:ok,
       %{
         algorithm: "es256",
         key_id: key_id,
         public_key: public_key,
         sign: fn message ->
           with {:ok, der} <- sign_der.(message), do: es256_raw_from_der(der)
         end
       }}
    end
  end

  # -- admissibility -----------------------------------------------------

  defp admissible_public_key?("ml-dsa-87", public_key),
    do: byte_size(public_key) == @mldsa87_pk_bytes

  defp admissible_public_key?("es384", <<4, x::unsigned-384, y::unsigned-384>>) do
    x < @p384_p and y < @p384_p and
      rem(y * y, @p384_p) == rem(x * x * x + (@p384_p - 3) * x + @p384_b, @p384_p)
  end

  defp admissible_public_key?("ed25519", public_key) do
    Core.ed25519_admissible?(<<0::512>>, public_key) and ed25519_on_curve?(public_key)
  end

  defp admissible_public_key?("es256", <<4, x::unsigned-256, y::unsigned-256>>) do
    x < @p256_p and y < @p256_p and
      rem(y * y, @p256_p) == rem(x * x * x + (@p256_p - 3) * x + @p256_b, @p256_p)
  end

  defp admissible_public_key?(_algorithm, _public_key), do: false

  @ed_p Integer.pow(2, 255) - 19
  @ed_d 37_095_705_934_669_439_343_138_083_508_754_565_189_542_113_879_843_219_016_388_785_533_085_940_283_555

  defp ed25519_on_curve?(<<head::binary-31, last>>) do
    <<y::little-unsigned-256>> = head <> <<Bitwise.band(last, 0x7F)>>
    u = Integer.mod(y * y - 1, @ed_p)
    v = Integer.mod(@ed_d * y * y + 1, @ed_p)
    x2 = Integer.mod(u * mod_pow(v, @ed_p - 2, @ed_p), @ed_p)
    x2 == 0 or mod_pow(x2, div(@ed_p - 1, 2), @ed_p) == 1
  end

  defp mod_pow(base, exponent, modulus),
    do: :binary.decode_unsigned(:crypto.mod_pow(base, exponent, modulus))

  # Pure-Elixir ASN.1 DER encoder for ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }.
  # Avoids relying on :public_key / :asn1 code-path availability during offline verification.
  defp der(r, s) when r >= 1 and s >= 1 do
    content = der_int(r) <> der_int(s)
    <<0x30, byte_size(content), content::binary>>
  end

  defp der_int(n) do
    bytes =
      case :binary.encode_unsigned(n) do
        <<1::1, _::bitstring>> = raw -> <<0, raw::binary>>
        raw -> raw
      end

    <<0x02, byte_size(bytes), bytes::binary>>
  end
end
