defmodule Recurse.Provenance.Suite do
  @moduledoc """
  Immutable cryptographic suite parameters for Provenance v2.

  `r5e.suite/cnsa2-v1` (Amendment A12) is the sole default suite:

    * Hash algorithm: SHA-384 (`sha384`, 48 bytes / 96 lowercase hex).
    * Signature algorithms: NIST FIPS 204 `ml-dsa-87` for all roles, plus
      root-only `es384` bounded by `count(es384 roots) < threshold`.
    * Uniform root quorum (`R1`) over authenticated root-set revisions.
    * Required `ChainStarted.body.suite == "r5e.suite/cnsa2-v1"`.

  `r5e.suite/legacy-v2-sha256` (pre-A12 SHA-256, `ed25519` / `es256` / `es384`)
  is strictly opt-in for historical archives such as Founding Block 0
  (`--profile r5e-api`). There is never a silent legacy fallback.
  """

  @cnsa2_v1_name "r5e.suite/cnsa2-v1"
  @legacy_v2_sha256_name "r5e.suite/legacy-v2-sha256"

  @enforce_keys [
    :id,
    :name,
    :hash,
    :hash_tag,
    :digest_bytes,
    :digest_hex_len,
    :root_algs,
    :non_root_algs,
    :pq_root_algs,
    :enforce_pq_quorum?,
    :enforce_r1_quorum?,
    :require_suite_field?
  ]

  defstruct @enforce_keys

  @type id :: :cnsa2_v1 | :legacy_v2_sha256
  @type t :: %__MODULE__{
          id: id(),
          name: String.t(),
          hash: :sha384 | :sha256,
          hash_tag: String.t(),
          digest_bytes: 48 | 32,
          digest_hex_len: 96 | 64,
          root_algs: [String.t()],
          non_root_algs: [String.t()],
          pq_root_algs: [String.t()],
          enforce_pq_quorum?: boolean(),
          enforce_r1_quorum?: boolean(),
          require_suite_field?: boolean()
        }

  @doc "The sole default cryptographic suite (`r5e.suite/cnsa2-v1`)."
  @spec default() :: t()
  def default, do: cnsa2_v1()

  @doc "The CNSA 2.0 suite (`r5e.suite/cnsa2-v1`)."
  @spec cnsa2_v1() :: t()
  def cnsa2_v1 do
    %__MODULE__{
      id: :cnsa2_v1,
      name: @cnsa2_v1_name,
      hash: :sha384,
      hash_tag: "sha384",
      digest_bytes: 48,
      digest_hex_len: 96,
      root_algs: ["ml-dsa-87", "es384"],
      non_root_algs: ["ml-dsa-87"],
      pq_root_algs: ["ml-dsa-87"],
      enforce_pq_quorum?: true,
      enforce_r1_quorum?: true,
      require_suite_field?: true
    }
  end

  @doc "The opt-in historical pre-A12 suite (`r5e.suite/legacy-v2-sha256`)."
  @spec legacy_v2_sha256() :: t()
  def legacy_v2_sha256 do
    %__MODULE__{
      id: :legacy_v2_sha256,
      name: @legacy_v2_sha256_name,
      hash: :sha256,
      hash_tag: "sha256",
      digest_bytes: 32,
      digest_hex_len: 64,
      root_algs: ["ed25519", "es256", "es384"],
      non_root_algs: ["ed25519", "es256", "es384"],
      pq_root_algs: ["ed25519", "es256", "es384"],
      enforce_pq_quorum?: false,
      enforce_r1_quorum?: false,
      require_suite_field?: false
    }
  end

  @doc "The canonical name of the default suite (`\"r5e.suite/cnsa2-v1\"`)."
  @spec default_name() :: String.t()
  def default_name, do: @cnsa2_v1_name

  @doc "Resolve a suite identifier, name, or struct. Raises `ArgumentError` on unknown values."
  @spec resolve(t() | id() | String.t() | nil) :: t()
  def resolve(nil), do: cnsa2_v1()
  def resolve(%__MODULE__{} = suite), do: suite
  def resolve(:cnsa2_v1), do: cnsa2_v1()
  def resolve(@cnsa2_v1_name), do: cnsa2_v1()
  def resolve(:legacy_v2_sha256), do: legacy_v2_sha256()
  def resolve(:v2_sha256), do: legacy_v2_sha256()
  def resolve(@legacy_v2_sha256_name), do: legacy_v2_sha256()
  def resolve("r5e.suite/v2-sha256"), do: legacy_v2_sha256()

  def resolve(other) do
    raise ArgumentError, "unsupported provenance suite: #{inspect(other)}"
  end

  @doc "Compute raw digest bytes under `suite`."
  @spec hash_bytes(binary(), t()) :: binary()
  def hash_bytes(data, %__MODULE__{hash: hash}) when is_binary(data),
    do: :crypto.hash(hash, data)

  @doc "Compute lowercase hex digest under `suite`."
  @spec hash_hex(binary(), t()) :: String.t()
  def hash_hex(data, %__MODULE__{} = suite),
    do: data |> hash_bytes(suite) |> Base.encode16(case: :lower)

  @doc "All algorithms registered under `suite` (union of root and non-root algorithms)."
  @spec allowed_algs(t()) :: [String.t()]
  def allowed_algs(%__MODULE__{root_algs: r, non_root_algs: n}), do: Enum.uniq(r ++ n)

  @doc "Whether `value` is a valid `bytes:<hash>:<hex>` reference under `suite`."
  @spec valid_bytes_ref?(term(), t()) :: boolean()
  def valid_bytes_ref?(value, %__MODULE__{hash_tag: tag, digest_hex_len: len})
      when is_binary(value),
      do: valid_prefixed_hex?(value, "bytes:" <> tag <> ":", len)

  def valid_bytes_ref?(_value, _suite), do: false

  @doc "Whether `value` is a valid `evidence:<hash>:<hex>` reference under `suite`."
  @spec valid_evidence_ref?(term(), t()) :: boolean()
  def valid_evidence_ref?(value, %__MODULE__{hash_tag: tag, digest_hex_len: len})
      when is_binary(value),
      do: valid_prefixed_hex?(value, "evidence:" <> tag <> ":", len)

  def valid_evidence_ref?(_value, _suite), do: false

  @doc "Whether `value` is a valid `event:<hash>:<hex>` reference under `suite`."
  @spec valid_event_ref?(term(), t()) :: boolean()
  def valid_event_ref?(value, %__MODULE__{hash_tag: tag, digest_hex_len: len})
      when is_binary(value),
      do: valid_prefixed_hex?(value, "event:" <> tag <> ":", len)

  def valid_event_ref?(_value, _suite), do: false

  @doc "Whether `value` is a valid `evidence:|bytes:|event:` reference under `suite`."
  @spec valid_exact_ref?(term(), t()) :: boolean()
  def valid_exact_ref?(value, %__MODULE__{} = suite) do
    valid_evidence_ref?(value, suite) or valid_bytes_ref?(value, suite) or
      valid_event_ref?(value, suite)
  end

  @doc "Whether `value` is a valid `<hash>:<hex>` digest under `suite`."
  @spec valid_digest?(term(), t()) :: boolean()
  def valid_digest?(value, %__MODULE__{hash_tag: tag, digest_hex_len: len}) when is_binary(value),
    do: valid_prefixed_hex?(value, tag <> ":", len)

  def valid_digest?(_value, _suite), do: false

  @doc "Whether `value` is a valid `key:<alg>:<hash>:<hex>` key identifier under `suite`."
  @spec valid_key_id?(term(), t()) :: boolean()
  def valid_key_id?(
        "key:" <> rest,
        %__MODULE__{hash_tag: tag, digest_hex_len: len, enforce_pq_quorum?: pq?}
      ) do
    case String.split(rest, ":") do
      [alg, ^tag, hex] ->
        alg_re = if pq?, do: ~r/\A[a-z0-9._-]+\z/, else: ~r/\A[a-z0-9-]+\z/
        Regex.match?(alg_re, alg) and lower_hex?(hex, len)

      _ ->
        false
    end
  end

  def valid_key_id?(_value, _suite), do: false

  @doc "Whether `value` is a valid `bytes:<hash>:<hex>#<kind_path>` definition ref under `suite`."
  @spec valid_definition_ref?(term(), t()) :: boolean()
  def valid_definition_ref?(value, %__MODULE__{} = suite) when is_binary(value) do
    case String.split(value, "#", parts: 2) do
      [ref, kind_path] ->
        valid_bytes_ref?(ref, suite) and
          Regex.match?(~r/\A[a-z0-9.-]+\/v[0-9a-z]+\/[A-Za-z0-9]+\z/, kind_path)

      _ ->
        false
    end
  end

  def valid_definition_ref?(_value, _suite), do: false

  @doc "Whether `hex` is exact length `len` of lowercase hexadecimal digits."
  @spec lower_hex?(term(), pos_integer()) :: boolean()
  def lower_hex?(hex, len) when is_binary(hex) and byte_size(hex) == len do
    all_lower_hex?(hex)
  end

  def lower_hex?(_hex, _len), do: false

  @suite_bytes_patterns MapSet.new([
                          "^bytes:[a-z0-9-]+:[0-9a-f]+$",
                          "^bytes:sha256:[0-9a-f]{64}$"
                        ])
  @suite_evidence_patterns MapSet.new([
                             "^evidence:[a-z0-9-]+:[0-9a-f]+$",
                             "^evidence:sha256:[0-9a-f]{64}$"
                           ])
  @suite_event_patterns MapSet.new([
                          "^event:[a-z0-9-]+:[0-9a-f]+$",
                          "^event:sha256:[0-9a-f]{64}$"
                        ])
  @suite_exact_ref_patterns MapSet.new([
                              "^(?:evidence|bytes|event):[a-z0-9-]+:[0-9a-f]+$",
                              "^(evidence|bytes|event):[a-z0-9-]+:[0-9a-f]+$",
                              "^(?:bytes|evidence|event):[a-z0-9-]+:[0-9a-f]+$",
                              "^(bytes|evidence|event):[a-z0-9-]+:[0-9a-f]+$",
                              "^(?:evidence|bytes|event):sha256:[0-9a-f]{64}$",
                              "^(evidence|bytes|event):sha256:[0-9a-f]{64}$"
                            ])
  @suite_manifest_member_patterns MapSet.new([
                                    "^bytes:[a-z0-9-]+:[0-9a-f]+#[a-z0-9.-]+/v[0-9a-z]+/[A-Za-z0-9]+$",
                                    "^bytes:sha256:[0-9a-f]{64}#[a-z0-9.-]+/v[0-9a-z]+/[A-Za-z0-9]+$"
                                  ])
  @suite_key_id_patterns MapSet.new([
                           "^key:[a-z0-9-]+:[a-z0-9-]+:[0-9a-f]+$",
                           "^key:[a-z0-9._-]+:[a-z0-9-]+:[0-9a-f]+$",
                           "^key:[a-z0-9-]+:sha256:[0-9a-f]{64}$",
                           "^key:[a-z0-9._-]+:sha256:[0-9a-f]{64}$"
                         ])
  @suite_digest_patterns MapSet.new([
                           "^[a-z0-9-]+:[0-9a-f]+$",
                           "^sha256:[0-9a-f]{64}$"
                         ])

  @any_typed_ref_re ~r/\A(?:bytes|evidence|event):([a-z0-9-]+):([0-9a-f]+)(?:#.*)?\z/
  @any_cross_chain_ref_re ~r/\Achain:evidence:([a-z0-9-]+):([0-9a-f]+)\/(?:bytes|evidence|event):([a-z0-9-]+):([0-9a-f]+)\z/
  @any_key_id_re ~r/\Akey:[a-z0-9._-]+:[a-z0-9-]+:[0-9a-f]+\z/
  @any_known_digest_re ~r/\A(?:sha1|md5|sha256|sha384|sha512|sha3-256|sha3-384|sha3-512|blake2b|blake2s|blake3):[0-9a-f]{16,}\z/

  @doc """
  Enforce the active suite's hash tag and digest length on ref, key ID,
  and digest patterns during wire-schema and body-schema validation.
  """
  @spec check_suite_string_pattern?(String.t(), String.t(), t()) :: boolean()
  def check_suite_string_pattern?(pattern, value, %__MODULE__{} = suite)
      when is_binary(pattern) and is_binary(value) do
    cond do
      MapSet.member?(@suite_bytes_patterns, pattern) ->
        valid_bytes_ref?(value, suite)

      MapSet.member?(@suite_evidence_patterns, pattern) ->
        valid_evidence_ref?(value, suite)

      MapSet.member?(@suite_event_patterns, pattern) ->
        valid_event_ref?(value, suite)

      MapSet.member?(@suite_exact_ref_patterns, pattern) ->
        valid_exact_ref?(value, suite)

      MapSet.member?(@suite_manifest_member_patterns, pattern) ->
        valid_definition_ref?(value, suite)

      MapSet.member?(@suite_key_id_patterns, pattern) ->
        valid_key_id?(value, suite)

      MapSet.member?(@suite_digest_patterns, pattern) ->
        valid_digest?(value, suite)

      suite.enforce_pq_quorum? ->
        check_arbitrary_suite_value?(value, suite)

      true ->
        true
    end
  end

  defp check_arbitrary_suite_value?(value, %__MODULE__{} = suite) do
    cond do
      match = Regex.run(@any_typed_ref_re, value) ->
        [_, alg, hex] = match

        if String.contains?(value, "#") do
          alg == suite.hash_tag and byte_size(hex) == suite.digest_hex_len
        else
          valid_exact_ref?(value, suite)
        end

      match = Regex.run(@any_cross_chain_ref_re, value) ->
        [_, c_alg, c_hex, i_alg, i_hex] = match

        c_alg == suite.hash_tag and byte_size(c_hex) == suite.digest_hex_len and
          i_alg == suite.hash_tag and byte_size(i_hex) == suite.digest_hex_len

      Regex.match?(@any_key_id_re, value) ->
        valid_key_id?(value, suite)

      Regex.match?(@any_known_digest_re, value) ->
        valid_digest?(value, suite)

      true ->
        true
    end
  end

  defp valid_prefixed_hex?(value, prefix, len) do
    prefix_len = byte_size(prefix)

    if byte_size(value) == prefix_len + len and binary_part(value, 0, prefix_len) == prefix do
      all_lower_hex?(binary_part(value, prefix_len, len))
    else
      false
    end
  end

  defp all_lower_hex?(<<c, rest::binary>>) when c in ?0..?9 or c in ?a..?f,
    do: all_lower_hex?(rest)

  defp all_lower_hex?(<<>>), do: true
  defp all_lower_hex?(_), do: false
end
