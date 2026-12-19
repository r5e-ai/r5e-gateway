defmodule Recurse.Gateway.Provenance.Signer do
  @moduledoc """
  A `Recurse.Provenance.Key` signer over the deployment's SecretsProvider.

  The provider keeps the private key (local PEM, KMS, Vault); this adapts
  its document-signing key to the evidence wire forms. The key id is
  derived from the public key bytes, so it does not change when the same
  key is reached through another provider, and it is not a provider's
  name for the key.
  """

  alias Recurse.Provenance.{Key, Suite}

  @ml_dsa_87_oid {2, 16, 840, 1, 101, 3, 4, 3, 19}

  @doc "Build a signer from a SecretsProvider module and its state."
  @spec from_secrets(module(), term(), Suite.t()) :: {:ok, Key.signer()} | {:error, term()}
  def from_secrets(module, state, suite \\ Suite.default()) do
    with {:ok, handle} <- module.active_signing_key(state),
         {:ok, pem} <- module.public_key(state, handle),
         {:ok, algorithm, public_key} <- public_key_bytes(pem),
         :ok <- check_gateway_algorithm(algorithm, suite),
         {:ok, key_id} <- key_id(algorithm, public_key, suite) do
      {:ok,
       %{
         algorithm: algorithm,
         key_id: key_id,
         public_key: public_key,
         sign: fn message ->
           with {:ok, signature} <- module.sign(state, handle, message),
                do: wire_signature(algorithm, signature)
         end
       }}
    end
  end

  @doc "The algorithm and raw public key bytes inside a SubjectPublicKeyInfo PEM."
  @spec public_key_bytes(binary()) :: {:ok, Key.algorithm(), binary()} | {:error, term()}
  def public_key_bytes(pem) when is_binary(pem) do
    with [{:SubjectPublicKeyInfo, der, _} | _] <- :public_key.pem_decode(pem),
         {:SubjectPublicKeyInfo, algorithm_id, bytes} <-
           :public_key.der_decode(:SubjectPublicKeyInfo, der) do
      case {algorithm_id, byte_size(bytes)} do
        {{:AlgorithmIdentifier, @ml_dsa_87_oid, _}, 2592} -> {:ok, "ml-dsa-87", bytes}
        {_, 97} -> {:ok, "es384", bytes}
        {_, 65} -> {:ok, "es256", bytes}
        {_, 32} -> {:ok, "ed25519", bytes}
        _ -> {:error, :unsupported_public_key}
      end
    else
      _ -> {:error, :unreadable_public_key}
    end
  rescue
    _ -> {:error, :unreadable_public_key}
  end

  defp check_gateway_algorithm(algorithm, suite) do
    resolved = Suite.resolve(suite)

    if algorithm in resolved.non_root_algs do
      :ok
    else
      {:error, {:algorithm_not_allowed_for_gateway, algorithm, resolved.non_root_algs}}
    end
  end

  defp key_id(algorithm, public_key, suite) do
    case Key.id(algorithm, public_key, suite) do
      {:ok, id} -> {:ok, id}
      {:error, reason} -> {:error, {:public_key_refused, reason}}
    end
  end

  defp wire_signature("ml-dsa-87", signature) when byte_size(signature) == 4627,
    do: {:ok, signature}

  defp wire_signature("es384", signature) do
    case Key.es384_raw_from_der(signature) do
      {:ok, raw} -> {:ok, raw}
      {:error, _} when byte_size(signature) == 96 -> normalise_raw_es384(signature)
      {:error, reason} -> {:error, reason}
    end
  end

  # ES256 providers answer in DER; the wire form is the 64-byte low-S pair.
  defp wire_signature("es256", signature) do
    case Key.es256_raw_from_der(signature) do
      {:ok, raw} -> {:ok, raw}
      {:error, _} when byte_size(signature) == 64 -> normalise_raw_es256(signature)
      {:error, reason} -> {:error, reason}
    end
  end

  defp wire_signature("ed25519", signature) when byte_size(signature) == 64, do: {:ok, signature}
  defp wire_signature(_algorithm, _signature), do: {:error, :unexpected_signature_form}

  defp normalise_raw_es384(<<r::unsigned-384, s::unsigned-384>>) do
    {:"ECDSA-Sig-Value", r, s}
    |> then(&:public_key.der_encode(:"ECDSA-Sig-Value", &1))
    |> Key.es384_raw_from_der()
  end

  defp normalise_raw_es256(<<r::unsigned-256, s::unsigned-256>>) do
    {:"ECDSA-Sig-Value", r, s}
    |> then(&:public_key.der_encode(:"ECDSA-Sig-Value", &1))
    |> Key.es256_raw_from_der()
  end
end
