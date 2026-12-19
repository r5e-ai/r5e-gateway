defmodule Recurse.Provenance.Epoch do
  @moduledoc """
  Epoch seals: a commitment to a contiguous run of one stream (contract §6,
  Amendment A12 §1.4).

  A seal's manifest lists the covered records' references in stream order.
  Its root is an RFC 9162 Merkle tree over the raw digests inside those
  references: `leaf(d) = H(0x00 || d)`, `node(l, r) = H(0x01 || l || r)`,
  split at the largest power of two strictly below the size, with no
  padding and no duplicated last leaf.

  Under the default suite (`r5e.suite/cnsa2-v1`), `H = SHA-384` (48-byte
  digests, `sha384:<96 lowercase hex>`). Under explicit opt-in legacy
  `r5e.suite/legacy-v2-sha256`, `H = SHA-256` (32-byte digests,
  `sha256:<64 lowercase hex>`).
  """

  import Bitwise, only: [<<<: 2, >>>: 2]

  alias Recurse.Provenance.{Definitions, Ref, Suite}
  alias RecurseVerify.Canonical

  @format "r5e.provenance-epoch/v2"

  @doc "The manifest value for an ordered, non-empty list of evidence references."
  @spec manifest([Ref.t(), ...]) :: map()
  def manifest([_ | _] = refs), do: %{"format" => @format, "events" => refs}

  @doc "Canonical bytes of a manifest and their `bytes:` reference."
  @spec manifest_bytes(map(), Suite.t()) :: {binary(), Ref.t()}
  def manifest_bytes(manifest, suite \\ Suite.default()) do
    bytes = Canonical.encode(manifest)
    {bytes, Ref.bytes(bytes, suite)}
  end

  @doc "The Merkle root over the references, as `<hash_tag>:<hex>`."
  @spec root([Ref.t(), ...], Suite.t()) :: String.t()
  def root([_ | _] = refs, suite \\ Suite.default()) do
    root_hash = merkle_root(leaves(refs, suite), suite)
    suite.hash_tag <> ":" <> Base.encode16(root_hash, case: :lower)
  end

  @doc """
  The body of an `EpochSeal` covering `refs`, which occupy positions
  `first_seq..first_seq + length - 1` of `stream`. `previous_seal` is nil
  only when `first_seq` is 1, and is then left out of the body.
  """
  @spec seal_body(String.t(), pos_integer(), [Ref.t(), ...], Ref.t() | nil, Suite.t()) ::
          {body :: map(), manifest_bytes :: binary()}
  def seal_body(stream, first_seq, [_ | _] = refs, previous_seal, suite \\ Suite.default()) do
    {bytes, manifest_ref} = refs |> manifest() |> manifest_bytes(suite)

    body = %{
      "stream" => stream,
      "firstSeq" => first_seq,
      "lastSeq" => first_seq + length(refs) - 1,
      "root" => root(refs, suite),
      "manifestRef" => manifest_ref
    }

    body = if previous_seal, do: Map.put(body, "previousSeal", previous_seal), else: body

    {body, bytes}
  end

  @doc "The kind path and definition reference of an `EpochSeal`."
  @spec seal_kind() :: {String.t(), Ref.t()}
  def seal_kind do
    path = Definitions.api_version() <> "/EpochSeal"
    {:ok, %{ref: ref}} = Definitions.fetch(path)
    {path, ref}
  end

  @doc "Bottom-up sibling hashes proving the record at `index` is in the tree."
  @spec proof([Ref.t(), ...], non_neg_integer(), Suite.t()) ::
          {:ok, [String.t()]} | {:error, :index_out_of_range}
  def proof(refs, index, suite \\ Suite.default()) do
    with {:ok, path} <- inclusion_proof(leaves(refs, suite), index, suite) do
      {:ok, Enum.map(path, &(suite.hash_tag <> ":" <> Base.encode16(&1, case: :lower)))}
    end
  end

  @doc """
  Check a membership proof: `record` sits at zero-based `index` in a tree
  of `size` leaves with root `root`. Every sibling is used; none may be
  left over.
  """
  @spec verify_proof(
          Ref.t(),
          non_neg_integer(),
          pos_integer(),
          [String.t()],
          String.t(),
          Suite.t()
        ) :: boolean()
  def verify_proof(record, index, size, siblings, root_str, suite \\ Suite.default())

  def verify_proof(record, index, size, siblings, root_str, %Suite{} = suite)
      when is_binary(root_str) and is_list(siblings) and is_integer(index) and index >= 0 and
             is_integer(size) and size > 0 do
    with {:ok, :evidence, digest} <- Ref.parse(record, suite),
         {:ok, root_bytes} <- decode_digest(root_str, suite),
         {:ok, path} <- decode_siblings(siblings, suite) do
      verify_inclusion(digest, index, size, path, root_bytes, suite)
    else
      _ -> false
    end
  end

  def verify_proof(_record, _index, _size, _siblings, _root, _suite), do: false

  @doc """
  Check a complete seal against its manifest and the opened records it
  covers, in order: length, stream, contiguous positions, each record's
  `previous`, and the root. `prior_last` is the reference of the record
  before `firstSeq`, or nil when the seal starts the stream.
  """
  @spec check_complete(map(), map(), [%{ref: Ref.t(), evidence: map()}], Ref.t() | nil, Suite.t()) ::
          :ok | {:error, atom()}
  def check_complete(seal_body, manifest, records, prior_last, suite \\ Suite.default()) do
    refs = manifest["events"]
    first = seal_body["firstSeq"]

    cond do
      manifest["format"] != @format ->
        {:error, :manifest_format}

      elem(manifest_bytes(manifest, suite), 1) != seal_body["manifestRef"] ->
        {:error, :manifest_ref}

      not is_integer(first) or not is_integer(seal_body["lastSeq"]) or
          seal_body["lastSeq"] - first + 1 != length(refs) ->
        {:error, :range_length}

      Enum.map(records, & &1.ref) != refs ->
        {:error, :records_do_not_match_manifest}

      not Enum.all?(refs, &Ref.valid?(&1, :evidence, suite)) ->
        {:error, :root}

      root(refs, suite) != seal_body["root"] ->
        {:error, :root}

      true ->
        chain(records, seal_body["stream"], first, prior_last)
    end
  end

  defp chain(records, stream, first, prior_last) do
    records
    |> Enum.with_index(first)
    |> Enum.reduce_while({:ok, prior_last}, fn {%{ref: ref, evidence: e}, seq}, {:ok, previous} ->
      cond do
        e["stream"] != stream -> {:halt, {:error, :stream}}
        e["seq"] != seq -> {:halt, {:error, :sequence}}
        e["previous"] != previous -> {:halt, {:error, :previous}}
        true -> {:cont, {:ok, ref}}
      end
    end)
    |> case do
      {:ok, _last} -> :ok
      error -> error
    end
  end

  defp leaves(refs, suite), do: Enum.map(refs, &Ref.digest!(&1, :evidence, suite))

  defp decode_digest(str, %Suite{hash_tag: tag, digest_hex_len: len}) when is_binary(str) do
    prefix = tag <> ":"
    plen = byte_size(prefix)

    if byte_size(str) == plen + len and binary_part(str, 0, plen) == prefix do
      hex = binary_part(str, plen, len)

      if Suite.lower_hex?(hex, len),
        do: {:ok, Base.decode16!(hex, case: :lower)},
        else: :error
    else
      :error
    end
  end

  defp decode_siblings(siblings, suite) do
    Enum.reduce_while(siblings, {:ok, []}, fn entry, {:ok, acc} ->
      case decode_digest(entry, suite) do
        {:ok, hash} -> {:cont, {:ok, [hash | acc]}}
        :error -> {:halt, :error}
      end
    end)
    |> case do
      {:ok, acc} -> {:ok, Enum.reverse(acc)}
      :error -> :error
    end
  end

  # -- RFC 9162 Merkle tree over suite.hash ----------------------------------

  defp leaf_hash(data, %Suite{hash: h}), do: :crypto.hash(h, <<0x00>> <> data)

  defp node_hash(left, right, %Suite{hash: h}),
    do: :crypto.hash(h, <<0x01>> <> left <> right)

  defp merkle_root([], %Suite{hash: h}), do: :crypto.hash(h, <<>>)
  defp merkle_root([single], suite), do: leaf_hash(single, suite)

  defp merkle_root([_ | _] = leaves, suite) do
    {left, right} = Enum.split(leaves, split_point(length(leaves)))
    node_hash(merkle_root(left, suite), merkle_root(right, suite), suite)
  end

  defp inclusion_proof(leaves, index, suite)
       when is_list(leaves) and is_integer(index) and index >= 0 do
    if leaves != [] and index < length(leaves) do
      {:ok, audit_path(leaves, index, suite)}
    else
      {:error, :index_out_of_range}
    end
  end

  defp inclusion_proof(_, _, _), do: {:error, :index_out_of_range}

  defp audit_path([_one], 0, _suite), do: []

  defp audit_path(leaves, index, suite) do
    k = split_point(length(leaves))
    {left, right} = Enum.split(leaves, k)

    if index < k do
      audit_path(left, index, suite) ++ [merkle_root(right, suite)]
    else
      audit_path(right, index - k, suite) ++ [merkle_root(left, suite)]
    end
  end

  defp verify_inclusion(
         leaf_data,
         index,
         tree_size,
         proof,
         expected_root,
         %Suite{
           digest_bytes: dlen
         } = suite
       ) do
    with true <- index < tree_size,
         true <- byte_size(expected_root) == dlen,
         true <- Enum.all?(proof, &(byte_size(&1) == dlen)),
         {:ok, hash} <-
           fold_inclusion(leaf_hash(leaf_data, suite), index, tree_size - 1, proof, suite) do
      hash == expected_root
    else
      _ -> false
    end
  end

  defp fold_inclusion(hash, 0, 0, [], _suite), do: {:ok, hash}
  defp fold_inclusion(_hash, _fn_, 0, [_ | _], _suite), do: :error
  defp fold_inclusion(_hash, _fn_, _sn, [], _suite), do: :error

  defp fold_inclusion(hash, fn_, sn, [sibling | rest], suite) do
    cond do
      fn_ == sn and rem(fn_, 2) == 0 ->
        fold_inclusion(hash, fn_ >>> 1, sn >>> 1, [sibling | rest], suite)

      rem(fn_, 2) == 1 ->
        continue_inclusion(node_hash(sibling, hash, suite), fn_ >>> 1, sn >>> 1, rest, suite)

      true ->
        continue_inclusion(node_hash(hash, sibling, suite), fn_ >>> 1, sn >>> 1, rest, suite)
    end
  end

  defp continue_inclusion(hash, 0, 0, [], _suite), do: {:ok, hash}
  defp continue_inclusion(_hash, _fn_, _sn, [], _suite), do: :error

  defp continue_inclusion(hash, fn_, sn, rest, suite),
    do: fold_inclusion(hash, fn_, sn, rest, suite)

  defp split_point(n) when n > 1, do: 1 <<< (bit_length(n - 1) - 1)
  defp bit_length(n), do: do_bit_length(n, 0)
  defp do_bit_length(0, acc), do: acc
  defp do_bit_length(n, acc), do: do_bit_length(n >>> 1, acc + 1)
end
