defmodule Recurse.Gateway.Provenance.Spool do
  @moduledoc """
  The format recorded content is kept in while it waits on this
  gateway's own disk, and the sealing of the keys it is kept under.

  Recorded content waits on the gateway's disk in two places before the
  content store has it: a temporary file while a large request or
  response is still streaming, and the evidence pipeline's content
  directory until the shipper has stored it. Both are written in this
  format, so nothing recorded is ever on the gateway's disk in the
  clear, and once the key a file was written under is retired, the
  file, and whatever of it is left in freed disk blocks, cannot be read.

  Pure functions only; the keys are held by
  `Recurse.Gateway.Provenance.SpoolKeys`. No function here matches keys
  in its head or hands a key of the wrong size to `:crypto`: either
  would put the key's bytes into a crash report's arguments. Sizes are
  checked first and a wrong one is an error that names no bytes.

  ## File format (`R5ES2`, default write format)

      header   = "R5ES2" ‖ epoch_id (16 bytes) ‖ file_id (16 bytes)     37 bytes
      frame_i  = length_i (4 bytes BE) ‖ AES-256-GCM(file_key, nonce_i, comp_i, aad_i) ‖ tag (16 bytes)
      trailer  = plain_size (8 bytes BE)                                8 bytes

    * `file_key = HKDF-SHA384(ikm = epoch DEK, salt = file_id,
      info = "r5e spool file v2" ‖ epoch_id)` truncated to 32 bytes;
      `file_id` is random per file, so no two files share a key and the
      counter nonces never repeat under one key.
    * Plaintext is compressed as a single `:zstd` stream (level 3) and
      sliced into compressed chunks of at most 65 536 bytes. Each chunk
      is encrypted with a per-file reusable AES-256-GCM context
      (`:crypto.crypto_one_time_aead_init/4`).
    * `nonce_i = i (8 bytes BE) ‖ last (1 byte, 0 or 1) ‖ 0 (3 bytes)`
    * `aad_i = header ‖ i (8 bytes BE) ‖ 0 (1 byte)` for non-final chunks
    * `aad_last = header ‖ i (8 bytes BE) ‖ 1 (1 byte) ‖ plain_size (8 bytes BE)`
      for the final chunk, binding the 8-byte trailer under AEAD so
      plain size can be read in O(1) and any trailer modification fails
      authentication.

  ## Legacy file format (`R5ES1`, backward-read compatible)

      header  = "R5ES1" ‖ epoch_id (16 bytes) ‖ file_id (16 bytes)      37 bytes
      chunk_i = AES-256-GCM(file_key, nonce_i, plain_i, aad_i) ‖ tag (16 bytes)

  `open/2`, `open_reader/3`, `digest_file/2`, `epoch_of/1`, and
  `plain_size_of_file/1` read both `R5ES2` and legacy `R5ES1` files.

  ## Sealed epoch keys (`v2`, pure FIPS 203 ML-KEM-1024 + HKDF-SHA384)

  An epoch's 32-byte key (DEK) is kept on disk sealed to the deployment's
  pure FIPS 203 ML-KEM-1024 spool identity (CNSA 2.0, no ad-hoc classical
  hybrid):

      (ss, ct) = ML-KEM-1024.Encaps(identity_pub)
      kek      = HKDF-SHA384(ikm = ss, salt = ct ‖ identity_pub,
                             info = "r5e spool epoch v2|" ‖ deployment ‖ "|" ‖ epoch_hex)[0..31]
      sealed   = AES-256-GCM(kek, nonce = 0^12, dek,
                             aad = "r5e-spool-epoch-v2|" ‖ deployment ‖ "|" ‖ epoch_hex) ‖ tag

  `kek` is single-use per encapsulation, so the zero nonce never repeats.
  Legacy `v1` X25519 + HKDF-SHA256 epoch sealing (`seal_epoch/5`,
  `open_epoch/5`) remains supported for reading existing epochs on disk.
  """

  @magic_v1 "R5ES1"
  @magic_v2 "R5ES2"
  @header_bytes 37
  @trailer_bytes 8
  @chunk 65_536
  @tag 16
  @framed_v1 @chunk + @tag
  @zstd_level 3
  @min_v2_size @header_bytes + 4 + @tag + @trailer_bytes

  @file_info_v1 "r5e spool file v1"
  @file_info_v2 "r5e spool file v2"
  @epoch_info_v1 "r5e spool epoch v1|"
  @epoch_aad_v1 "r5e-spool-epoch-v1|"
  @epoch_info_v2 "r5e spool epoch v2|"
  @epoch_aad_v2 "r5e-spool-epoch-v2|"
  @identity_info_v2 "r5e spool identity v2|"
  @identity_aad_v2 "r5e-spool-identity-v2|"

  @mlkem_pub_bytes 1_568
  @mlkem_priv_bytes 3_168
  @mlkem_ct_bytes 1_568
  @mlkem_ek_offset 1_536
  @mlkem_hek_offset 3_104
  @mlkem_zero_pub <<0::@mlkem_pub_bytes*8>>

  @type epoch_id :: <<_::128>>
  @type key :: <<_::256>>

  @doc "Bytes in a file's header."
  @spec header_bytes() :: pos_integer()
  def header_bytes, do: @header_bytes

  @doc "Plain (v1) or compressed (v2) bytes in every chunk but the last."
  @spec chunk_bytes() :: pos_integer()
  def chunk_bytes, do: @chunk

  # -- whole files in memory -------------------------------------------------

  @doc """
  Seal `plain` as a whole `R5ES2` file (HKDF-SHA384 + `:zstd` + reusable
  AES-256-GCM). `file_id` is random unless given, which only a test vector does.
  """
  @spec seal(binary(), epoch_id(), key(), <<_::128>> | nil) :: iodata()
  def seal(plain, epoch_id, dek, file_id \\ nil) do
    file_id = file_id || :crypto.strong_rand_bytes(16)

    unless sizes_ok?(epoch_id, dek) and is_binary(file_id) and byte_size(file_id) == 16 and
             is_binary(plain),
           do: raise(ArgumentError, "a spool key, epoch id or file id of the wrong size")

    plain_size = byte_size(plain)
    {header, aead_ctx} = start_v2(epoch_id, dek, file_id, true)
    compressed = compress_all(plain)
    {chunks, index, rest} = full_v2_chunks(compressed, header, aead_ctx, 0, [])

    [
      header,
      Enum.reverse(chunks),
      seal_v2_chunk(rest, header, aead_ctx, index, true, plain_size),
      <<plain_size::unsigned-big-64>>
    ]
  end

  @doc """
  Seal `plain` in legacy `R5ES1` format (uncompressed, HKDF-SHA256).
  Retained for frozen `R5ES1` test vectors and backward-compatibility tests.
  """
  @spec seal_v1(binary(), epoch_id(), key(), <<_::128>> | nil) :: iodata()
  def seal_v1(plain, epoch_id, dek, file_id \\ nil) do
    file_id = file_id || :crypto.strong_rand_bytes(16)

    unless sizes_ok?(epoch_id, dek) and is_binary(file_id) and byte_size(file_id) == 16 and
             is_binary(plain),
           do: raise(ArgumentError, "a spool key, epoch id or file id of the wrong size")

    {header, aead_ctx} = start_v1(epoch_id, dek, file_id, true)
    {chunks, index, rest} = full_v1_chunks(plain, header, aead_ctx, 0, [])
    [header, Enum.reverse(chunks), seal_v1_chunk(rest, header, aead_ctx, index, true)]
  end

  defp full_v1_chunks(<<piece::binary-size(@chunk), rest::binary>>, header, ctx, index, acc)
       when byte_size(rest) > 0,
       do:
         full_v1_chunks(rest, header, ctx, index + 1, [
           seal_v1_chunk(piece, header, ctx, index, false) | acc
         ])

  defp full_v1_chunks(rest, _header, _ctx, index, acc), do: {acc, index, rest}

  defp full_v2_chunks(<<piece::binary-size(@chunk), rest::binary>>, header, ctx, index, acc)
       when byte_size(rest) > 0,
       do:
         full_v2_chunks(rest, header, ctx, index + 1, [
           seal_v2_chunk(piece, header, ctx, index, false, 0) | acc
         ])

  defp full_v2_chunks(rest, _header, _ctx, index, acc), do: {acc, index, rest}

  @doc """
  Open a whole sealed file held in memory (`R5ES2` or legacy `R5ES1`).
  For tests and small files; shipping reads with `open_reader/3`.
  """
  @spec open(binary(), (epoch_id() -> {:ok, key()} | {:error, term()})) ::
          {:ok, binary()} | {:error, term()}
  def open(<<@magic_v2, epoch_id::binary-16, file_id::binary-16, rest::binary>> = whole, key_for) do
    if byte_size(whole) < @min_v2_size do
      {:error, {:staged_content_unreadable, :truncated}}
    else
      body_len = byte_size(rest) - @trailer_bytes
      <<body::binary-size(^body_len), plain_size::unsigned-big-64>> = rest

      with {:ok, dek} <- key_for.(epoch_id),
           true <- sizes_ok?(epoch_id, dek) || {:error, :bad_key},
           header = binary_part(whole, 0, @header_bytes),
           aead_ctx = init_aead(file_key_v2(dek, epoch_id, file_id), false),
           {:ok, compressed} <- open_v2_frames(body, header, aead_ctx, 0, plain_size, []) do
        decompress_bounded(compressed, plain_size)
      end
    end
  end

  def open(<<@magic_v1, epoch_id::binary-16, file_id::binary-16, body::binary>> = whole, key_for) do
    with {:ok, dek} <- key_for.(epoch_id),
         true <- sizes_ok?(epoch_id, dek) || {:error, :bad_key},
         {:ok, count} <- chunk_count(byte_size(body)) do
      header = binary_part(whole, 0, @header_bytes)
      aead_ctx = init_aead(file_key(dek, epoch_id, file_id), false)

      Enum.reduce_while(0..(count - 1)//1, {:ok, []}, fn index, {:ok, acc} ->
        last? = index == count - 1
        length = if last?, do: byte_size(body) - index * @framed_v1, else: @framed_v1

        case open_v1_chunk(
               binary_part(body, index * @framed_v1, length),
               header,
               aead_ctx,
               index,
               last?
             ) do
          {:ok, plain} -> {:cont, {:ok, [acc, plain]}}
          error -> {:halt, error}
        end
      end)
      |> case do
        {:ok, plain} -> {:ok, IO.iodata_to_binary(plain)}
        error -> error
      end
    end
  end

  def open(_other, _key_for), do: {:error, {:staged_content_unreadable, :malformed_header}}

  defp open_v2_frames(
         <<frame_len::unsigned-big-32, framed::binary-size(frame_len), rest::binary>>,
         header,
         aead_ctx,
         index,
         plain_size,
         acc
       )
       when frame_len >= @tag and frame_len <= @framed_v1 do
    last? = rest == <<>>

    case open_v2_chunk(framed, header, aead_ctx, index, last?, plain_size) do
      {:ok, comp} when last? ->
        {:ok, IO.iodata_to_binary(Enum.reverse([comp | acc]))}

      {:ok, comp} ->
        open_v2_frames(rest, header, aead_ctx, index + 1, plain_size, [comp | acc])

      error ->
        error
    end
  end

  defp open_v2_frames(_other, _header, _aead_ctx, _index, _plain_size, _acc),
    do: {:error, {:staged_content_unreadable, :truncated}}

  # -- streaming writes (`R5ES2`) ----------------------------------------------

  defmodule Writer do
    @moduledoc false
    @derive {Inspect, only: [:path, :index, :size]}
    defstruct [:path, :device, :header, :aead_ctx, :zstd, :hash, index: 0, size: 0, buffer: <<>>]

    @type t :: %__MODULE__{}
  end

  @doc """
  Create an `R5ES2` sealed file at `path` and write its header. Fails if
  the file exists. The file is readable by its owner only.
  """
  @spec create(Path.t(), epoch_id(), key()) :: {:ok, Writer.t()} | {:error, term()}
  def create(path, epoch_id, dek) do
    with true <- sizes_ok?(epoch_id, dek) || {:error, :bad_key},
         {header, aead_ctx} = start_v2(epoch_id, dek, :crypto.strong_rand_bytes(16), true),
         {:ok, device} <- :file.open(path, [:raw, :binary, :write, :exclusive]) do
      with :ok <- :file.change_mode(path, 0o600),
           :ok <- :file.write(device, header),
           {:ok, zstd} <- :zstd.context(:compress, %{compressionLevel: @zstd_level}) do
        {:ok,
         %Writer{
           path: path,
           device: device,
           header: header,
           aead_ctx: aead_ctx,
           zstd: zstd,
           hash: :crypto.hash_init(:sha384)
         }}
      else
        error ->
          _ = :file.close(device)
          _ = File.rm(path)
          error
      end
    end
  end

  @doc """
  Add plain bytes. Plaintext is compressed into `:zstd` and full chunks
  are sealed and written as they fill; at most one chunk's worth is held
  in memory.
  """
  @spec append(Writer.t(), binary()) :: {:ok, Writer.t()} | {:error, term()}
  def append(%Writer{} = w, bytes) when is_binary(bytes) do
    compressed = IO.iodata_to_binary(feed_compress(w.zstd, bytes))
    w = %{w | hash: :crypto.hash_update(w.hash, bytes), size: w.size + byte_size(bytes)}
    drain(%{w | buffer: w.buffer <> compressed})
  end

  # A full compressed chunk is written only once more bytes follow it, so
  # the last chunk is always the one left in hand at `finish/1`.
  defp drain(%Writer{buffer: <<piece::binary-size(@chunk), rest::binary>>} = w)
       when byte_size(rest) > 0 do
    case :file.write(w.device, seal_v2_chunk(piece, w.header, w.aead_ctx, w.index, false, 0)) do
      :ok -> drain(%{w | buffer: rest, index: w.index + 1})
      {:error, reason} -> {:error, reason}
    end
  end

  defp drain(w), do: {:ok, w}

  @doc """
  Finish the `:zstd` stream, seal the final chunk (binding `plain_size`
  in AAD), append the 8-byte trailer, and close the file. Answers the
  SHA-384 and size of the plain bytes written.
  """
  @spec finish(Writer.t()) ::
          {:ok, %{sha384: <<_::384>>, size: non_neg_integer()}} | {:error, term()}
  def finish(%Writer{} = w) do
    result =
      try do
        {:done, tail} = :zstd.finish(w.zstd, <<>>)

        with {:ok, w} <- drain(%{w | buffer: w.buffer <> IO.iodata_to_binary(tail)}),
             :ok <-
               :file.write(w.device, [
                 seal_v2_chunk(w.buffer, w.header, w.aead_ctx, w.index, true, w.size),
                 <<w.size::unsigned-big-64>>
               ]) do
          {:ok, %{sha384: :crypto.hash_final(w.hash), size: w.size}}
        end
      after
        safe_zstd_close(w.zstd)
      end

    case {result, :file.close(w.device)} do
      {{:ok, _} = ok, :ok} -> ok
      {{:ok, _}, {:error, reason}} -> {:error, reason}
      {error, _} -> error
    end
  end

  @doc "Close and remove a file that will not be finished."
  @spec abort(Writer.t()) :: :ok
  def abort(%Writer{device: device, path: path, zstd: zstd}) do
    safe_zstd_close(zstd)
    _ = :file.close(device)
    _ = File.rm(path)
    :ok
  end

  # -- streaming reads (`R5ES2` and legacy `R5ES1`) ----------------------------

  @doc """
  The epoch a file was written under (`R5ES2` or legacy `R5ES1`), `:plain`
  for a file not in spool format, or an error when it cannot be read.
  """
  @spec epoch_of(Path.t()) :: {:ok, epoch_id()} | :plain | {:error, term()}
  def epoch_of(path) do
    with {:ok, device} <- :file.open(path, [:raw, :binary, :read]) do
      try do
        case :file.read(device, @header_bytes) do
          {:ok, <<@magic_v2, epoch_id::binary-16, _file_id::binary-16>>} ->
            {:ok, epoch_id}

          {:ok, <<@magic_v1, epoch_id::binary-16, _file_id::binary-16>>} ->
            {:ok, epoch_id}

          {:ok, <<@magic_v2, _::binary>>} ->
            {:error, {:staged_content_unreadable, :malformed_header}}

          {:ok, <<@magic_v1, _::binary>>} ->
            {:error, {:staged_content_unreadable, :malformed_header}}

          {:ok, _other} ->
            :plain

          :eof ->
            :plain

          {:error, reason} ->
            {:error, reason}
        end
      after
        :file.close(device)
      end
    end
  end

  @doc """
  How many plain bytes the file at `path` claims to hold: read in O(1) from
  the 8-byte trailer for `R5ES2` (unauthenticated until decrypted by
  `open/2`, `open_reader/3`, or `digest_file/2`, which bind the trailer into
  the final chunk's AEAD AAD), computed from file size for `R5ES1`, `:plain`
  for a non-spool file, or `:error` if malformed or unreadable.
  """
  @spec plain_size_of_file(Path.t()) :: {:ok, non_neg_integer()} | :plain | :error
  def plain_size_of_file(path) do
    with {:ok, %{size: size}} <- File.stat(path),
         {:ok, device} <- :file.open(path, [:raw, :binary, :read]) do
      try do
        classify_plain_size(:file.read(device, @header_bytes), device, size)
      after
        :file.close(device)
      end
    else
      _ -> :error
    end
  end

  defp classify_plain_size({:ok, <<@magic_v2, _::binary-32>>}, device, size),
    do: read_v2_trailer_size(device, size)

  defp classify_plain_size({:ok, <<@magic_v1, _::binary-32>>}, _device, size) do
    case plain_size(size) do
      nil -> :error
      n -> {:ok, n}
    end
  end

  defp classify_plain_size({:ok, <<@magic_v2, _::binary>>}, _device, _size), do: :error
  defp classify_plain_size({:ok, <<@magic_v1, _::binary>>}, _device, _size), do: :error
  defp classify_plain_size({:ok, _other}, _device, _size), do: :plain
  defp classify_plain_size(:eof, _device, _size), do: :plain
  defp classify_plain_size({:error, _}, _device, _size), do: :error

  defp read_v2_trailer_size(device, size) when size >= @min_v2_size do
    case :file.pread(device, size - @trailer_bytes, @trailer_bytes) do
      {:ok, <<plain_size::unsigned-big-64>>} -> {:ok, plain_size}
      _ -> :error
    end
  end

  defp read_v2_trailer_size(_device, _size), do: :error

  @doc """
  Open a sealed file (`R5ES2` or legacy `R5ES1`) for reading as a
  content-store reader (see `Recurse.Provenance.Store`):
  `{:ok, source, read, close}`.

  `read` answers one piece of plain bytes at a time and `:eof` only after
  the last chunk, when the SHA-384 (or legacy 32-byte SHA-256) digest of
  everything it answered equals `expected`. Any failure is
  `{:staged_content_unreadable, why}`, apart from the key lookup's own
  errors, which are passed on as they are.
  """
  @spec open_reader(
          Path.t(),
          <<_::384>> | <<_::256>>,
          (epoch_id() -> {:ok, key()} | {:error, term()})
        ) ::
          {:ok, term(), (term() -> {:ok, binary(), term()} | :eof | {:error, term()}), (-> :ok)}
          | {:error, term()}
  def open_reader(path, <<_::384>> = expected, key_for),
    do: open_stream(path, expected, key_for)

  def open_reader(path, <<_::256>> = expected, key_for),
    do: open_stream(path, expected, key_for)

  @doc """
  Stream a sealed file chunk by chunk and answer the SHA-384 of its plain
  bytes without holding the full file in memory.
  """
  @spec digest_file(Path.t(), (epoch_id() -> {:ok, key()} | {:error, term()})) ::
          {:ok, <<_::384>>} | {:error, term()}
  def digest_file(path, key_for) do
    with {:ok, source, read, close} <- open_stream(path, :none, key_for) do
      try do
        digest_chunks(read, source)
      after
        close.()
      end
    end
  end

  defp open_stream(path, expected, key_for) do
    with {:ok, %{size: size}} <- File.stat(path),
         true <- size >= @header_bytes || {:error, {:staged_content_unreadable, :truncated}},
         {:ok, device} <- :file.open(path, [:raw, :binary, :read, :read_ahead]) do
      case read_exact(device, @header_bytes) do
        {:ok, <<@magic_v2, epoch_id::binary-16, file_id::binary-16>> = header} ->
          open_stream_v2(device, size, header, epoch_id, file_id, expected, key_for)

        {:ok, <<@magic_v1, epoch_id::binary-16, file_id::binary-16>> = header} ->
          open_stream_v1(device, size, header, epoch_id, file_id, expected, key_for)

        {:ok, _not_a_header} ->
          :file.close(device)
          {:error, {:staged_content_unreadable, :malformed_header}}

        error ->
          :file.close(device)
          error
      end
    end
  end

  defp open_stream_v2(device, size, header, epoch_id, file_id, expected, key_for) do
    with true <- size >= @min_v2_size || {:error, {:staged_content_unreadable, :truncated}},
         {:ok, <<plain_size::unsigned-big-64>>} <-
           read_trailer_at(device, size - @trailer_bytes),
         {:ok, dek} <- key_for.(epoch_id),
         true <- sizes_ok?(epoch_id, dek) || {:error, :bad_key},
         {:ok, zstd} <- :zstd.context(:decompress) do
      source = %{
        device: device,
        header: header,
        aead_ctx: init_aead(file_key_v2(dek, epoch_id, file_id), false),
        zstd: zstd,
        pos: @header_bytes,
        data_end: size - @trailer_bytes,
        plain_size: plain_size,
        emitted: 0,
        index: 0,
        zstd_rem: <<>>,
        chunks_done?: false,
        zstd_finished?: false,
        hash: :crypto.hash_init(hash_alg_for_expected(expected)),
        expected: expected
      }

      close = fn ->
        safe_zstd_close(zstd)
        _ = :file.close(device)
        :ok
      end

      {:ok, source, &read_v2/1, close}
    else
      error ->
        _ = :file.close(device)
        error
    end
  end

  defp read_trailer_at(device, offset) do
    case :file.pread(device, offset, @trailer_bytes) do
      {:ok, <<_::64>> = bytes} -> {:ok, bytes}
      :eof -> {:error, {:staged_content_unreadable, :truncated}}
      {:ok, _short} -> {:error, {:staged_content_unreadable, :truncated}}
      {:error, reason} -> {:error, reason}
    end
  end

  defp open_stream_v1(device, size, header, epoch_id, file_id, expected, key_for) do
    with {:ok, count} <- chunk_count(size - @header_bytes),
         {:ok, dek} <- key_for.(epoch_id),
         true <- sizes_ok?(epoch_id, dek) || {:error, :bad_key} do
      source = %{
        device: device,
        header: header,
        aead_ctx: init_aead(file_key(dek, epoch_id, file_id), false),
        index: 0,
        count: count,
        last_length: size - @header_bytes - (count - 1) * @framed_v1,
        hash: :crypto.hash_init(hash_alg_for_expected(expected)),
        expected: expected
      }

      {:ok, source, &read_v1/1, fn -> :file.close(device) end}
    else
      error ->
        _ = :file.close(device)
        error
    end
  end

  defp digest_chunks(read, source) do
    case read.(source) do
      {:ok, _plain, next} -> digest_chunks(read, next)
      {:done, digest} -> {:ok, digest}
      {:error, _} = error -> error
    end
  end

  defp hash_alg_for_expected(<<_::256>>), do: :sha256
  defp hash_alg_for_expected(_), do: :sha384

  defp read_v1(%{index: index, count: count, expected: :none} = s) when index == count,
    do: {:done, :crypto.hash_final(s.hash)}

  defp read_v1(%{index: index, count: count} = s) when index == count do
    if :crypto.hash_final(s.hash) == s.expected,
      do: :eof,
      else: {:error, {:staged_content_unreadable, :does_not_match_ref}}
  end

  defp read_v1(%{index: index, count: count} = s) do
    last? = index == count - 1
    length = if last?, do: s.last_length, else: @framed_v1

    with {:ok, framed} <- read_exact(s.device, length),
         {:ok, plain} <- open_v1_chunk(framed, s.header, s.aead_ctx, index, last?) do
      {:ok, plain, %{s | index: index + 1, hash: :crypto.hash_update(s.hash, plain)}}
    end
  end

  # Case 1: drain remaining compressed bytes from the current chunk without
  # buffering unbounded decompressed output in memory.
  defp read_v2(%{zstd_rem: rem} = s) when rem != <<>> do
    case step_decompress(s.zstd, rem) do
      {:ok, plain, next_rem} ->
        emit_v2_plain(s, plain, next_rem, false)

      {:error, reason} ->
        {:error, {:staged_content_unreadable, reason}}
    end
  end

  # Case 2: read and authenticate the next length-prefixed encrypted chunk.
  defp read_v2(%{chunks_done?: false} = s) do
    with true <- s.pos + 4 <= s.data_end || {:error, {:staged_content_unreadable, :truncated}},
         {:ok, <<frame_len::unsigned-big-32>>} <- read_exact(s.device, 4),
         true <-
           (frame_len >= @tag and frame_len <= @framed_v1 and s.pos + 4 + frame_len <= s.data_end) ||
             {:error, {:staged_content_unreadable, :truncated}},
         next_pos = s.pos + 4 + frame_len,
         last? = next_pos == s.data_end,
         {:ok, framed} <- read_exact(s.device, frame_len),
         {:ok, comp_chunk} <-
           open_v2_chunk(framed, s.header, s.aead_ctx, s.index, last?, s.plain_size) do
      read_v2(%{
        s
        | pos: next_pos,
          index: s.index + 1,
          chunks_done?: last?,
          zstd_rem: comp_chunk
      })
    end
  end

  # Case 3: all encrypted chunks have been authenticated and fed; finish zstd.
  defp read_v2(%{zstd_finished?: false} = s) do
    case finish_decompress(s.zstd) do
      {:done, plain} ->
        emit_v2_plain(s, plain, <<>>, true)

      {:continue, plain} ->
        emit_v2_plain(s, plain, <<>>, false)

      {:error, reason} ->
        {:error, {:staged_content_unreadable, reason}}
    end
  end

  # Case 4: verify exact plain_size and final SHA-256 digest.
  defp read_v2(%{emitted: emitted, plain_size: plain_size}) when emitted != plain_size,
    do: {:error, {:staged_content_unreadable, :corrupt_compressed_stream}}

  defp read_v2(%{expected: :none} = s), do: {:done, :crypto.hash_final(s.hash)}

  defp read_v2(s) do
    if :crypto.hash_final(s.hash) == s.expected,
      do: :eof,
      else: {:error, {:staged_content_unreadable, :does_not_match_ref}}
  end

  defp emit_v2_plain(s, plain, next_rem, finished?) do
    new_emitted = s.emitted + byte_size(plain)

    if new_emitted > s.plain_size do
      {:error, {:staged_content_unreadable, :corrupt_compressed_stream}}
    else
      next = %{
        s
        | zstd_rem: next_rem,
          zstd_finished?: finished?,
          emitted: new_emitted,
          hash: :crypto.hash_update(s.hash, plain)
      }

      if byte_size(plain) > 0, do: {:ok, plain, next}, else: read_v2(next)
    end
  end

  defp read_exact(device, length) do
    case :file.read(device, length) do
      {:ok, bytes} when byte_size(bytes) == length -> {:ok, bytes}
      {:ok, _short} -> {:error, {:staged_content_unreadable, :truncated}}
      :eof -> {:error, {:staged_content_unreadable, :truncated}}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  How many plain bytes an `R5ES1` sealed file of `file_size` bytes holds,
  or nil when no well-formed `R5ES1` file has that size.
  """
  @spec plain_size(non_neg_integer()) :: non_neg_integer() | nil
  def plain_size(file_size) do
    case chunk_count(file_size - @header_bytes) do
      {:ok, count} -> file_size - @header_bytes - count * @tag
      _ -> nil
    end
  end

  # Every chunk but the last is exactly `@framed_v1` bytes and the last is at
  # least a tag, so the count follows from the size.
  defp chunk_count(body) when is_integer(body) and body >= @tag,
    do: {:ok, div(body - @tag, @framed_v1) + 1}

  defp chunk_count(_body), do: {:error, {:staged_content_unreadable, :truncated}}

  # -- chunks & compression ----------------------------------------------------

  defp sizes_ok?(epoch_id, dek),
    do:
      is_binary(epoch_id) and byte_size(epoch_id) == 16 and is_binary(dek) and
        byte_size(dek) == 32

  defp start_v1(epoch_id, dek, file_id, encrypt?) do
    header = <<@magic_v1, epoch_id::binary, file_id::binary>>
    {header, init_aead(file_key(dek, epoch_id, file_id), encrypt?)}
  end

  defp start_v2(epoch_id, dek, file_id, encrypt?) do
    header = <<@magic_v2, epoch_id::binary, file_id::binary>>
    {header, init_aead(file_key_v2(dek, epoch_id, file_id), encrypt?)}
  end

  defp init_aead(key, encrypt?),
    do: :crypto.crypto_one_time_aead_init(:aes_256_gcm, key, @tag, encrypt?)

  @doc false
  # Exposed for R5ES1 test vectors.
  def file_key(dek, epoch_id, file_id), do: hkdf_sha256(dek, file_id, [@file_info_v1, epoch_id])

  @doc false
  # Exposed for R5ES2 test vectors.
  def file_key_v2(dek, epoch_id, file_id),
    do: hkdf_sha384_32(dek, file_id, [@file_info_v2, epoch_id])

  defp seal_v1_chunk(plain, header, aead_ctx, index, last?) do
    flag = if last?, do: 1, else: 0

    :crypto.crypto_one_time_aead(
      aead_ctx,
      nonce(index, flag),
      plain,
      [header, <<index::64, flag::8>>]
    )
  end

  defp open_v1_chunk(framed, header, aead_ctx, index, last?) when byte_size(framed) >= @tag do
    flag = if last?, do: 1, else: 0

    case :crypto.crypto_one_time_aead(
           aead_ctx,
           nonce(index, flag),
           framed,
           [header, <<index::64, flag::8>>]
         ) do
      plain when is_binary(plain) -> {:ok, plain}
      :error -> {:error, {:staged_content_unreadable, :tag_mismatch}}
    end
  end

  defp open_v1_chunk(_short, _header, _aead_ctx, _index, _last?),
    do: {:error, {:staged_content_unreadable, :truncated}}

  defp seal_v2_chunk(comp, header, aead_ctx, index, last?, plain_size) do
    flag = if last?, do: 1, else: 0
    aad = v2_aad(header, index, flag, last?, plain_size)
    ct_and_tag = :crypto.crypto_one_time_aead(aead_ctx, nonce(index, flag), comp, aad)
    [<<byte_size(ct_and_tag)::unsigned-big-32>>, ct_and_tag]
  end

  defp open_v2_chunk(framed, header, aead_ctx, index, last?, plain_size)
       when byte_size(framed) >= @tag do
    flag = if last?, do: 1, else: 0
    aad = v2_aad(header, index, flag, last?, plain_size)

    case :crypto.crypto_one_time_aead(aead_ctx, nonce(index, flag), framed, aad) do
      comp when is_binary(comp) -> {:ok, comp}
      :error -> {:error, {:staged_content_unreadable, :tag_mismatch}}
    end
  end

  defp open_v2_chunk(_short, _header, _aead_ctx, _index, _last?, _plain_size),
    do: {:error, {:staged_content_unreadable, :truncated}}

  defp v2_aad(header, index, 1, true, plain_size),
    do: [header, <<index::64, 1::8, plain_size::unsigned-big-64>>]

  defp v2_aad(header, index, 0, false, _plain_size),
    do: [header, <<index::64, 0::8>>]

  defp nonce(index, flag), do: <<index::64, flag::8, 0::24>>

  defp compress_all(plain) do
    {:ok, zstd} = :zstd.context(:compress, %{compressionLevel: @zstd_level})

    try do
      p1 = feed_compress(zstd, plain)
      {:done, p2} = :zstd.finish(zstd, <<>>)
      IO.iodata_to_binary([p1, p2])
    after
      safe_zstd_close(zstd)
    end
  end

  defp feed_compress(zstd, bytes) do
    case :zstd.stream(zstd, bytes) do
      {:continue, out} -> out
      {:continue, remainder, out} -> [out | feed_compress(zstd, remainder)]
    end
  end

  defp decompress_bounded(compressed, plain_size) do
    {:ok, zstd} = :zstd.context(:decompress)

    try do
      decompress_loop(zstd, compressed, plain_size, 0, [])
    after
      safe_zstd_close(zstd)
    end
  end

  defp decompress_loop(zstd, <<>>, plain_size, emitted, acc) do
    case finish_decompress(zstd) do
      {:done, plain} ->
        total = emitted + byte_size(plain)

        if total == plain_size do
          {:ok, IO.iodata_to_binary(Enum.reverse([plain | acc]))}
        else
          {:error, {:staged_content_unreadable, :corrupt_compressed_stream}}
        end

      {:continue, plain} ->
        total = emitted + byte_size(plain)

        if total > plain_size do
          {:error, {:staged_content_unreadable, :corrupt_compressed_stream}}
        else
          decompress_loop(zstd, <<>>, plain_size, total, [plain | acc])
        end

      {:error, reason} ->
        {:error, {:staged_content_unreadable, reason}}
    end
  end

  defp decompress_loop(zstd, rem, plain_size, emitted, acc) do
    case step_decompress(zstd, rem) do
      {:ok, plain, next_rem} ->
        total = emitted + byte_size(plain)

        if total > plain_size do
          {:error, {:staged_content_unreadable, :corrupt_compressed_stream}}
        else
          decompress_loop(zstd, next_rem, plain_size, total, [plain | acc])
        end

      {:error, reason} ->
        {:error, {:staged_content_unreadable, reason}}
    end
  end

  defp step_decompress(zstd, bytes) do
    case :zstd.stream(zstd, bytes) do
      {:continue, out} -> {:ok, IO.iodata_to_binary(out), <<>>}
      {:continue, remainder, out} -> {:ok, IO.iodata_to_binary(out), remainder}
      {:done, out} -> {:ok, IO.iodata_to_binary(out), <<>>}
      {:done, remainder, out} -> {:ok, IO.iodata_to_binary(out), remainder}
    end
  rescue
    ErlangError -> {:error, :corrupt_compressed_stream}
    ArgumentError -> {:error, :corrupt_compressed_stream}
  end

  defp finish_decompress(zstd) do
    case :zstd.finish(zstd, <<>>) do
      {:done, out} -> {:done, IO.iodata_to_binary(out)}
      {:continue, out} -> {:continue, IO.iodata_to_binary(out)}
      {:continue, _rem, out} -> {:continue, IO.iodata_to_binary(out)}
    end
  rescue
    ErlangError -> {:error, :corrupt_compressed_stream}
    ArgumentError -> {:error, :corrupt_compressed_stream}
  end

  defp safe_zstd_close(nil), do: :ok

  defp safe_zstd_close(zstd) do
    :zstd.close(zstd)
    :ok
  rescue
    ArgumentError -> :ok
  end

  # -- sealed epoch keys (v2 ML-KEM-1024 + legacy v1 X25519) -------------------

  @doc "A fresh pure FIPS 203 ML-KEM-1024 key pair: `{public (1568B), private (3168B)}`."
  @spec identity_keypair_v2() :: {<<_::12_544>>, <<_::25_344>>}
  def identity_keypair_v2 do
    {public, private} = :crypto.generate_key(:mlkem1024, [])
    {public, private}
  end

  @doc "A fresh legacy X25519 key pair: `{public, private}`."
  @spec identity_keypair() :: {<<_::256>>, <<_::256>>}
  def identity_keypair do
    {public, private} = :crypto.generate_key(:ecdh, :x25519)
    {public, private}
  end

  @doc """
  The public half of a spool identity private key: supports both pure
  FIPS 203 ML-KEM-1024 (3,168 bytes) and legacy X25519 (32 bytes).

  Never matches key bytes in its function head so invalid inputs return `<<>>`
  without placing raw key bytes in crash reports.
  """
  @spec public_of(term()) :: binary()
  def public_of(private) do
    cond do
      is_binary(private) and byte_size(private) == @mlkem_priv_bytes ->
        ek = binary_part(private, @mlkem_ek_offset, @mlkem_pub_bytes)
        h_ek = binary_part(private, @mlkem_hek_offset, 32)
        if :crypto.hash(:sha3_256, ek) == h_ek, do: ek, else: <<>>

      is_binary(private) and byte_size(private) == 32 ->
        {public, _} = :crypto.generate_key(:ecdh, :x25519, private)
        public

      true ->
        <<>>
    end
  end

  @doc """
  Envelope-seal a 3,168-byte ML-KEM-1024 identity private key under a
  fresh 32-byte `wrap_key` (which is itself locked by the customer's
  `KeyService`).
  """
  @spec seal_identity_private_v2(key(), binary(), String.t(), String.t(), binary()) ::
          {:ok, binary()} | {:error, :bad_key}
  def seal_identity_private_v2(wrap_key, private, deployment, id, public) do
    if is_binary(wrap_key) and byte_size(wrap_key) == 32 and
         is_binary(private) and byte_size(private) == @mlkem_priv_bytes and
         is_binary(public) and byte_size(public) == @mlkem_pub_bytes and
         is_binary(deployment) and is_binary(id) do
      pub_hash = :crypto.hash(:sha384, public)
      env_key = identity_envelope_key_v2(wrap_key, pub_hash, deployment, id)
      aad = identity_envelope_aad_v2(deployment, id, pub_hash)

      {text, tag} =
        :crypto.crypto_one_time_aead(:aes_256_gcm, env_key, <<0::96>>, private, aad, @tag, true)

      {:ok, text <> tag}
    else
      {:error, :bad_key}
    end
  end

  @doc "Open an ML-KEM-1024 identity private key sealed by `seal_identity_private_v2/5`."
  @spec open_identity_private_v2(key(), binary(), String.t(), String.t(), binary()) ::
          {:ok, <<_::25_344>>} | {:error, :not_decryptable}
  def open_identity_private_v2(wrap_key, sealed_private, deployment, id, public) do
    with true <- (is_binary(wrap_key) and byte_size(wrap_key) == 32) || :bad,
         true <- (is_binary(public) and byte_size(public) == @mlkem_pub_bytes) || :bad,
         true <- (is_binary(deployment) and is_binary(id)) || :bad,
         <<text::binary-size(@mlkem_priv_bytes), tag::binary-size(@tag)>> <- sealed_private do
      pub_hash = :crypto.hash(:sha384, public)
      env_key = identity_envelope_key_v2(wrap_key, pub_hash, deployment, id)
      aad = identity_envelope_aad_v2(deployment, id, pub_hash)

      case :crypto.crypto_one_time_aead(:aes_256_gcm, env_key, <<0::96>>, text, aad, tag, false) do
        <<_::@mlkem_priv_bytes*8>> = private -> {:ok, private}
        _ -> {:error, :not_decryptable}
      end
    else
      _ -> {:error, :not_decryptable}
    end
  end

  @doc """
  Seal an epoch's 32-byte DEK to a pure FIPS 203 ML-KEM-1024 spool identity
  public key using HKDF-SHA384 + AES-256-GCM (CNSA 2.0, no X25519 hybrid).
  """
  @spec seal_epoch_v2(key(), epoch_id(), String.t(), binary()) ::
          {:ok, %{ciphertext: <<_::12_544>>, sealed: binary()}}
          | {:error, :bad_key | :weak_identity_key}
  def seal_epoch_v2(dek, epoch_id, deployment, identity_pub) do
    with true <- (sizes_ok?(epoch_id, dek) and is_binary(deployment)) || {:error, :bad_key},
         true <-
           (is_binary(identity_pub) and byte_size(identity_pub) == @mlkem_pub_bytes and
              identity_pub != @mlkem_zero_pub) || {:error, :weak_identity_key},
         {:ok, shared_secret, kem_ct} <- mlkem_encapsulate(identity_pub) do
      kek = epoch_kek_v2(shared_secret, kem_ct, identity_pub, deployment, epoch_id)

      {text, tag} =
        :crypto.crypto_one_time_aead(
          :aes_256_gcm,
          kek,
          <<0::96>>,
          dek,
          epoch_aad_v2(deployment, epoch_id),
          @tag,
          true
        )

      {:ok, %{ciphertext: kem_ct, sealed: text <> tag}}
    end
  end

  @doc "Open an epoch DEK sealed by `seal_epoch_v2/4`."
  @spec open_epoch_v2(binary(), binary(), epoch_id(), String.t(), binary()) ::
          {:ok, key()} | {:error, :not_decryptable}
  def open_epoch_v2(kem_ct, sealed, epoch_id, deployment, identity_priv) do
    with true <- open_v2_args_ok?(kem_ct, identity_priv, deployment, epoch_id) || :bad,
         <<text::binary-32, tag::binary-16>> <- sealed,
         <<_::@mlkem_pub_bytes*8>> = identity_pub <- public_of(identity_priv),
         {:ok, shared_secret} <- mlkem_decapsulate(identity_priv, kem_ct) do
      kek = epoch_kek_v2(shared_secret, kem_ct, identity_pub, deployment, epoch_id)
      decrypt_epoch_dek(kek, text, tag, epoch_aad_v2(deployment, epoch_id))
    else
      _ -> {:error, :not_decryptable}
    end
  end

  defp open_v2_args_ok?(kem_ct, identity_priv, deployment, epoch_id) do
    is_binary(kem_ct) and byte_size(kem_ct) == @mlkem_ct_bytes and
      is_binary(identity_priv) and byte_size(identity_priv) == @mlkem_priv_bytes and
      is_binary(deployment) and is_binary(epoch_id) and byte_size(epoch_id) == 16
  end

  defp decrypt_epoch_dek(kek, text, tag, aad) do
    case :crypto.crypto_one_time_aead(:aes_256_gcm, kek, <<0::96>>, text, aad, tag, false) do
      <<_::256>> = dek -> {:ok, dek}
      _ -> {:error, :not_decryptable}
    end
  end

  defp mlkem_encapsulate(identity_pub) do
    {shared_secret, kem_ct} = :crypto.encapsulate_key(:mlkem1024, identity_pub)
    {:ok, shared_secret, kem_ct}
  rescue
    ErlangError -> {:error, :weak_identity_key}
  end

  defp mlkem_decapsulate(identity_priv, kem_ct) do
    {:ok, :crypto.decapsulate_key(:mlkem1024, identity_priv, kem_ct)}
  rescue
    ErlangError -> {:error, :not_decryptable}
  end

  defp epoch_kek_v2(shared_secret, kem_ct, identity_pub, deployment, epoch_id) do
    hkdf_sha384_32(shared_secret, [kem_ct, identity_pub], [
      @epoch_info_v2,
      deployment,
      "|",
      Base.encode16(epoch_id, case: :lower)
    ])
  end

  defp epoch_aad_v2(deployment, epoch_id),
    do: [@epoch_aad_v2, deployment, "|", Base.encode16(epoch_id, case: :lower)]

  defp identity_envelope_key_v2(wrap_key, pub_hash, deployment, id),
    do: hkdf_sha384_32(wrap_key, pub_hash, [@identity_info_v2, deployment, "|", id])

  defp identity_envelope_aad_v2(deployment, id, pub_hash),
    do: [@identity_aad_v2, deployment, "|", id, "|", Base.encode16(pub_hash, case: :lower)]

  @doc """
  Seal an epoch's key to a legacy X25519 spool identity. `ephemeral` is a
  fresh key pair unless given, which only a test vector does.
  """
  @spec seal_epoch(key(), epoch_id(), String.t(), <<_::256>>, {binary(), binary()} | nil) ::
          {:ok, %{ephemeral: <<_::256>>, sealed: binary()}}
          | {:error, :bad_key | :weak_identity_key}
  def seal_epoch(dek, epoch_id, deployment, identity_pub, ephemeral \\ nil) do
    {e_pub, e_priv} = ephemeral || :crypto.generate_key(:ecdh, :x25519)

    with true <- (sizes_ok?(epoch_id, dek) and is_binary(deployment)) || {:error, :bad_key},
         true <- all_32?([identity_pub, e_pub, e_priv]) || {:error, :weak_identity_key},
         {:ok, kek} <- epoch_kek(e_priv, e_pub, identity_pub, deployment, epoch_id) do
      {text, tag} =
        :crypto.crypto_one_time_aead(
          :aes_256_gcm,
          kek,
          <<0::96>>,
          dek,
          epoch_aad(deployment, epoch_id),
          @tag,
          true
        )

      {:ok, %{ephemeral: e_pub, sealed: text <> tag}}
    end
  end

  @doc "Open a legacy X25519 epoch key sealed by `seal_epoch/5`."
  @spec open_epoch(binary(), binary(), epoch_id(), String.t(), <<_::256>>) ::
          {:ok, key()} | {:error, :not_decryptable | :weak_identity_key}
  def open_epoch(e_pub, sealed, epoch_id, deployment, identity_priv) do
    with true <- (all_32?([e_pub, identity_priv]) and is_binary(deployment)) || :bad,
         true <- (is_binary(epoch_id) and byte_size(epoch_id) == 16) || :bad,
         <<text::binary-32, tag::binary-16>> <- sealed,
         {:ok, kek} <-
           epoch_kek(identity_priv, e_pub, public_of(identity_priv), deployment, epoch_id) do
      case :crypto.crypto_one_time_aead(
             :aes_256_gcm,
             kek,
             <<0::96>>,
             text,
             epoch_aad(deployment, epoch_id),
             tag,
             false
           ) do
        <<_::256>> = dek -> {:ok, dek}
        _ -> {:error, :not_decryptable}
      end
    else
      {:error, :weak_identity_key} = error -> error
      _ -> {:error, :not_decryptable}
    end
  end

  defp all_32?(keys), do: Enum.all?(keys, &(is_binary(&1) and byte_size(&1) == 32))

  @doc false
  # The key-encryption key of a sealed v1 epoch, for test vectors only.
  def kek_for_vector(e_priv, e_pub, identity_pub, deployment, epoch_id),
    do: epoch_kek(e_priv, e_pub, identity_pub, deployment, epoch_id)

  # Either side's private key with the other's public key gives the same
  # shared secret. An all-zero result means a low-order public key was
  # supplied, and is refused.
  defp epoch_kek(private, e_pub, identity_pub, deployment, epoch_id) do
    peer = if public_of(private) == identity_pub, do: e_pub, else: identity_pub
    shared = :crypto.compute_key(:ecdh, peer, private, :x25519)

    if shared == <<0::256>> do
      {:error, :weak_identity_key}
    else
      {:ok,
       hkdf_sha256(shared, e_pub <> identity_pub, [
         @epoch_info_v1,
         deployment,
         "|",
         Base.encode16(epoch_id, case: :lower)
       ])}
    end
  rescue
    # Sizes are checked before this is reached; what is left is the
    # library refusing a public key that is not a usable point.
    ErlangError -> {:error, :weak_identity_key}
  end

  defp epoch_aad(deployment, epoch_id),
    do: [@epoch_aad_v1, deployment, "|", Base.encode16(epoch_id, case: :lower)]

  # HKDF-SHA256 (RFC 5869), one 32-byte output block (legacy R5ES1).
  defp hkdf_sha256(ikm, salt, info) do
    prk = :crypto.mac(:hmac, :sha256, salt, ikm)
    :crypto.mac(:hmac, :sha256, prk, [info, <<1>>])
  end

  # HKDF-SHA384 (RFC 5869), one 48-byte block truncated to 32 bytes for AES-256-GCM (R5ES2).
  defp hkdf_sha384_32(ikm, salt, info) do
    prk = :crypto.mac(:hmac, :sha384, salt, ikm)
    <<key::binary-32, _::binary-16>> = :crypto.mac(:hmac, :sha384, prk, [info, <<1>>])
    key
  end
end
