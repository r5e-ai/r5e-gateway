defmodule Recurse.Gateway.Provenance.SpoolTest do
  use ExUnit.Case, async: true

  alias Recurse.Gateway.Provenance.Spool

  @moduletag :tmp_dir

  @epoch :binary.list_to_bin(Enum.to_list(0..15))
  @dek :binary.list_to_bin(Enum.to_list(32..63))
  @file_id :binary.list_to_bin(Enum.to_list(64..79))
  @chunk 65_536

  defp key_for(epoch \\ @epoch, dek \\ @dek), do: fn ^epoch -> {:ok, dek} end

  defp vectors,
    do: "test/fixtures/spool/vectors.json" |> File.read!() |> JSON.decode!()

  defp pattern(n, k), do: :binary.list_to_bin(for i <- 0..(n - 1)//1, do: rem(i * k, 251))

  defp write_sealed(dir, plain, pieces \\ 4096) do
    path = Path.join(dir, "f-#{System.unique_integer([:positive])}")
    {:ok, w} = Spool.create(path, @epoch, @dek)

    w =
      plain
      |> chunks(pieces)
      |> Enum.reduce(w, fn piece, w ->
        {:ok, w} = Spool.append(w, piece)
        w
      end)

    {:ok, %{sha256: sha, size: size}} = Spool.finish(w)
    assert sha == :crypto.hash(:sha256, plain)
    assert size == byte_size(plain)
    path
  end

  defp chunks(<<>>, _n), do: []
  defp chunks(bin, n) when byte_size(bin) <= n, do: [bin]

  defp chunks(bin, n) do
    <<piece::binary-size(^n), rest::binary>> = bin
    [piece | chunks(rest, n)]
  end

  defp read_all(path, expected) do
    with {:ok, source, read, close} <- Spool.open_reader(path, expected, key_for()) do
      try do
        drain(read, source, [])
      after
        close.()
      end
    end
  end

  defp drain(read, source, acc) do
    case read.(source) do
      {:ok, piece, source} -> drain(read, source, [acc, piece])
      :eof -> {:ok, IO.iodata_to_binary(acc)}
      {:error, _} = error -> error
    end
  end

  describe "fixed vectors (checked by an independent implementation, test/support/spool_vectors_check.py)" do
    test "legacy R5ES1 file format vectors remain byte-identical and readable", %{tmp_dir: dir} do
      plain = %{
        "empty" => "",
        "short" => "hello spool",
        "chunk_plus_5" => pattern(@chunk + 5, 7),
        "exact_chunk" => pattern(@chunk, 3),
        "two_full_chunks" => pattern(2 * @chunk, 5)
      }

      for {name, want} <- vectors()["files"] do
        sealed = IO.iodata_to_binary(Spool.seal_v1(plain[name], @epoch, @dek, @file_id))
        assert Base.encode16(:crypto.hash(:sha256, sealed), case: :lower) == want, name
        assert {:ok, plain[name]} == Spool.open(sealed, key_for())

        path = Path.join(dir, "legacy-v1-#{name}")
        File.write!(path, sealed)
        assert {:ok, @epoch} = Spool.epoch_of(path)
        assert {:ok, byte_size(plain[name])} == Spool.plain_size_of_file(path)
        assert Spool.plain_size(byte_size(sealed)) == byte_size(plain[name])
        assert {:ok, plain[name]} == read_all(path, :crypto.hash(:sha256, plain[name]))
        assert {:ok, :crypto.hash(:sha256, plain[name])} == Spool.digest_file(path, key_for())
      end
    end

    test "sealed epoch key" do
      %{"identity_pub" => id_pub, "ephemeral_pub" => e_pub, "sealed" => sealed, "kek" => kek} =
        vectors()["epoch"]

      identity = :binary.list_to_bin(Enum.to_list(80..111))
      ephemeral = :binary.list_to_bin(Enum.to_list(112..143))

      assert Base.encode16(Spool.public_of(identity), case: :lower) == id_pub
      assert Base.encode16(Spool.public_of(ephemeral), case: :lower) == e_pub

      assert {:ok, %{ephemeral: e, sealed: s}} =
               Spool.seal_epoch(
                 @dek,
                 @epoch,
                 "dep-vector",
                 Spool.public_of(identity),
                 {Spool.public_of(ephemeral), ephemeral}
               )

      assert Base.encode16(s, case: :lower) == sealed

      assert {:ok, k} =
               Spool.kek_for_vector(
                 ephemeral,
                 Spool.public_of(ephemeral),
                 Spool.public_of(identity),
                 "dep-vector",
                 @epoch
               )

      assert Base.encode16(k, case: :lower) == kek
      assert {:ok, @dek} == Spool.open_epoch(e, s, @epoch, "dep-vector", identity)
    end
  end

  describe "streaming writer and reader" do
    test "round-trips every size around the chunk edges, in odd pieces", %{tmp_dir: dir} do
      for n <- [0, 1, 4095, @chunk - 1, @chunk, @chunk + 1, 3 * @chunk, 350_000],
          pieces <- [1_000, 4096, 70_000] do
        plain = :crypto.strong_rand_bytes(n)
        path = write_sealed(dir, plain, pieces)
        assert {:ok, ^plain} = read_all(path, :crypto.hash(:sha256, plain))
        assert {:ok, ^n} = Spool.plain_size_of_file(path)
        assert {:ok, @epoch} = Spool.epoch_of(path)
        raw = File.read!(path)
        assert <<"R5ES2", _::binary>> = raw
        assert {:ok, ^plain} = Spool.open(raw, key_for())
      end
    end

    test "R5ES2 compresses repetitive payloads with :zstd and streams multi-block decompression",
         %{
           tmp_dir: dir
         } do
      plain =
        :binary.copy(
          ~s({"event":"content_block_delta","delta":{"type":"text_delta","text":"hello world"}}\n),
          5_000
        )

      path = write_sealed(dir, plain, 8_192)
      file_size = File.stat!(path).size
      assert file_size * 20 < byte_size(plain)
      assert {:ok, byte_size(plain)} == Spool.plain_size_of_file(path)
      assert {:ok, ^plain} = read_all(path, :crypto.hash(:sha256, plain))
      assert {:ok, ^plain} = Spool.open(File.read!(path), key_for())
      assert {:ok, :crypto.hash(:sha256, plain)} == Spool.digest_file(path, key_for())
    end

    test "no plaintext reaches the disk", %{tmp_dir: dir} do
      canary = String.duplicate("STAGE_DISK_CANARY_7f3a", 20_000)
      path = write_sealed(dir, canary)
      refute File.read!(path) =~ "STAGE_DISK_CANARY"
    end

    test "files are created for their owner only, and never over an existing file", %{
      tmp_dir: dir
    } do
      path = write_sealed(dir, "x")
      assert File.stat!(path).mode |> Bitwise.band(0o777) == 0o600
      assert {:error, :eexist} = Spool.create(path, @epoch, @dek)
    end

    test "two files under one epoch never share a key", %{tmp_dir: dir} do
      a = File.read!(write_sealed(dir, String.duplicate("a", 100)))
      b = File.read!(write_sealed(dir, String.duplicate("a", 100)))
      assert binary_part(a, 37, byte_size(a) - 37) != binary_part(b, 37, byte_size(b) - 37)
    end

    test "a plain file is told apart", %{tmp_dir: dir} do
      path = Path.join(dir, "plain")
      File.write!(path, "just some bytes")
      assert :plain = Spool.epoch_of(path)
    end
  end

  describe "the reader refuses" do
    setup %{tmp_dir: dir} do
      plain = :crypto.strong_rand_bytes(3 * @chunk + 10)
      path = write_sealed(dir, plain)
      %{plain: plain, path: path, sha: :crypto.hash(:sha256, plain), bytes: File.read!(path)}
    end

    defp rewrite(path, bytes) do
      File.write!(path, bytes)
      path
    end

    test "an altered byte in any chunk or trailer", %{path: path, sha: sha, bytes: bytes} do
      for offset <- [42, 37 + 65_556 + 6, byte_size(bytes) - 10, byte_size(bytes) - 1] do
        <<head::binary-size(^offset), b, tail::binary>> = bytes
        rewrite(path, <<head::binary, Bitwise.bxor(b, 1), tail::binary>>)
        assert {:error, {:staged_content_unreadable, :tag_mismatch}} = read_all(path, sha)
      end
    end

    test "a file cut at a chunk boundary (missing final chunk)", %{
      path: path,
      sha: sha,
      bytes: bytes
    } do
      <<header::binary-37, l0::32, c0::binary-size(l0), l1::32, c1::binary-size(l1), _::binary>> =
        bytes

      rewrite(path, <<header::binary, l0::32, c0::binary, l1::32, c1::binary>>)
      assert {:error, {:staged_content_unreadable, _}} = read_all(path, sha)
    end

    test "a file cut inside a chunk", %{path: path, sha: sha, bytes: bytes} do
      rewrite(path, binary_part(bytes, 0, byte_size(bytes) - 5))
      assert {:error, {:staged_content_unreadable, _}} = read_all(path, sha)
    end

    test "bytes after the final chunk", %{path: path, sha: sha, bytes: bytes} do
      rewrite(path, bytes <> "trailing")
      assert {:error, {:staged_content_unreadable, :tag_mismatch}} = read_all(path, sha)
    end

    test "chunks swapped or repeated", %{path: path, sha: sha, bytes: bytes} do
      <<header::binary-37, l0::32, c0::binary-size(l0), l1::32, c1::binary-size(l1),
        rest::binary>> =
        bytes

      rewrite(path, <<header::binary, l1::32, c1::binary, l0::32, c0::binary, rest::binary>>)
      assert {:error, {:staged_content_unreadable, :tag_mismatch}} = read_all(path, sha)
      rewrite(path, <<header::binary, l0::32, c0::binary, l0::32, c0::binary, rest::binary>>)
      assert {:error, {:staged_content_unreadable, :tag_mismatch}} = read_all(path, sha)
    end

    test "a chunk spliced from another file of the same epoch", %{
      path: path,
      sha: sha,
      bytes: bytes,
      tmp_dir: dir
    } do
      other = File.read!(write_sealed(dir, :crypto.strong_rand_bytes(3 * @chunk + 10)))
      <<header::binary-37, l0::32, _c0::binary-size(l0), rest::binary>> = bytes
      <<_::binary-37, ol0::32, o0::binary-size(ol0), _::binary>> = other
      rewrite(path, <<header::binary, ol0::32, o0::binary, rest::binary>>)
      assert {:error, {:staged_content_unreadable, :tag_mismatch}} = read_all(path, sha)
    end

    test "relabelled R5ES2 <-> R5ES1 magic", %{path: path, sha: sha, bytes: bytes} do
      <<"R5ES2", rest::binary>> = bytes
      rewrite(path, <<"R5ES1", rest::binary>>)
      assert {:error, {:staged_content_unreadable, _}} = read_all(path, sha)
    end

    test "a header naming another file id", %{path: path, sha: sha, bytes: bytes} do
      <<magic::binary-5, epoch::binary-16, _id::binary-16, rest::binary>> = bytes
      rewrite(path, magic <> epoch <> :crypto.strong_rand_bytes(16) <> rest)
      assert {:error, {:staged_content_unreadable, :tag_mismatch}} = read_all(path, sha)
    end

    test "a short header or no chunk at all", %{path: path, sha: sha, bytes: bytes} do
      rewrite(path, binary_part(bytes, 0, 20))
      assert {:error, {:staged_content_unreadable, :truncated}} = read_all(path, sha)
      rewrite(path, binary_part(bytes, 0, 37))
      assert {:error, {:staged_content_unreadable, :truncated}} = read_all(path, sha)
    end

    test "content that is not what the reference names", %{path: path} do
      assert {:error, {:staged_content_unreadable, :does_not_match_ref}} =
               read_all(path, :crypto.hash(:sha256, "something else"))
    end

    test "the wrong key, and passes on the key lookup's own error", %{path: path, sha: sha} do
      wrong = fn _ -> {:ok, :crypto.strong_rand_bytes(32)} end
      {:ok, s, read, close} = Spool.open_reader(path, sha, wrong)
      assert {:error, {:staged_content_unreadable, :tag_mismatch}} = read.(s)
      close.()

      outage = fn _ -> {:error, {:key_service_unavailable, :timeout}} end
      assert {:error, {:key_service_unavailable, :timeout}} = Spool.open_reader(path, sha, outage)
    end
  end

  test "keys of the wrong size are refused without reaching :crypto", %{tmp_dir: dir} do
    assert {:error, :bad_key} = Spool.create(Path.join(dir, "k"), @epoch, "short")

    assert {:error, :bad_key} =
             Spool.seal_epoch("short", @epoch, "dep", :crypto.strong_rand_bytes(32))

    assert {:error, :not_decryptable} = Spool.open_epoch("x", "y", @epoch, "dep", "z")
    assert_raise ArgumentError, ~r/wrong size/, fn -> Spool.seal("p", @epoch, "short") end
  end

  describe "sealed epoch keys" do
    test "bind the deployment, the epoch and the identity" do
      {id_pub, id_priv} = Spool.identity_keypair()
      {:ok, %{ephemeral: e, sealed: s}} = Spool.seal_epoch(@dek, @epoch, "dep-a", id_pub)

      assert {:ok, @dek} = Spool.open_epoch(e, s, @epoch, "dep-a", id_priv)
      assert {:error, :not_decryptable} = Spool.open_epoch(e, s, @epoch, "dep-b", id_priv)

      assert {:error, :not_decryptable} =
               Spool.open_epoch(e, s, :crypto.strong_rand_bytes(16), "dep-a", id_priv)

      {_other_pub, other_priv} = Spool.identity_keypair()
      assert {:error, :not_decryptable} = Spool.open_epoch(e, s, @epoch, "dep-a", other_priv)
    end

    test "each sealing uses a fresh ephemeral key" do
      {id_pub, _} = Spool.identity_keypair()
      {:ok, a} = Spool.seal_epoch(@dek, @epoch, "dep", id_pub)
      {:ok, b} = Spool.seal_epoch(@dek, @epoch, "dep", id_pub)
      assert a.ephemeral != b.ephemeral and a.sealed != b.sealed
    end

    test "a low-order identity public key is refused" do
      assert {:error, :weak_identity_key} = Spool.seal_epoch(@dek, @epoch, "dep", <<0::256>>)

      assert {:error, :weak_identity_key} =
               Spool.seal_epoch(@dek, @epoch, "dep", <<1::256-little>>)
    end
  end

  describe "v2 pure FIPS 203 ML-KEM-1024 + HKDF-SHA384 sealed epoch keys" do
    test "generates compliant ML-KEM-1024 keypairs and derives public key from private key" do
      {id_pub, id_priv} = Spool.identity_keypair_v2()
      assert byte_size(id_pub) == 1_568
      assert byte_size(id_priv) == 3_168
      assert Spool.public_of(id_priv) == id_pub

      # Corrupting H(ek) inside dk causes public_of/1 to reject cleanly.
      <<head::binary-3104, h_byte, tail::binary>> = id_priv
      corrupt_priv = <<head::binary, Bitwise.bxor(h_byte, 1), tail::binary>>
      assert Spool.public_of(corrupt_priv) == <<>>
    end

    test "binds deployment, epoch, ciphertext, and identity with pure ML-KEM-1024" do
      {id_pub, id_priv} = Spool.identity_keypair_v2()

      assert {:ok, %{ciphertext: ct, sealed: s}} =
               Spool.seal_epoch_v2(@dek, @epoch, "dep-a", id_pub)

      assert byte_size(ct) == 1_568
      assert byte_size(s) == 48

      assert {:ok, @dek} = Spool.open_epoch_v2(ct, s, @epoch, "dep-a", id_priv)
      assert {:error, :not_decryptable} = Spool.open_epoch_v2(ct, s, @epoch, "dep-b", id_priv)

      assert {:error, :not_decryptable} =
               Spool.open_epoch_v2(ct, s, :crypto.strong_rand_bytes(16), "dep-a", id_priv)

      {_other_pub, other_priv} = Spool.identity_keypair_v2()
      assert {:error, :not_decryptable} = Spool.open_epoch_v2(ct, s, @epoch, "dep-a", other_priv)

      # Tampering a single bit in KEM ciphertext triggers implicit rejection -> GCM mismatch.
      <<c0, c_rest::binary>> = ct

      assert {:error, :not_decryptable} =
               Spool.open_epoch_v2(
                 <<Bitwise.bxor(c0, 1), c_rest::binary>>,
                 s,
                 @epoch,
                 "dep-a",
                 id_priv
               )

      # Tampering a single bit in the sealed DEK tag fails cleanly.
      <<s_head::binary-47, s_last>> = s

      assert {:error, :not_decryptable} =
               Spool.open_epoch_v2(
                 ct,
                 <<s_head::binary, Bitwise.bxor(s_last, 1)>>,
                 @epoch,
                 "dep-a",
                 id_priv
               )
    end

    test "each v2 sealing produces a fresh ML-KEM-1024 encapsulation" do
      {id_pub, _} = Spool.identity_keypair_v2()
      {:ok, a} = Spool.seal_epoch_v2(@dek, @epoch, "dep", id_pub)
      {:ok, b} = Spool.seal_epoch_v2(@dek, @epoch, "dep", id_pub)
      assert a.ciphertext != b.ciphertext and a.sealed != b.sealed
    end

    test "refuses malformed, all-zero, or out-of-modulus ML-KEM-1024 public keys" do
      assert {:error, :bad_key} = Spool.seal_epoch_v2("short", @epoch, "dep", <<0::1568*8>>)

      assert {:error, :weak_identity_key} =
               Spool.seal_epoch_v2(@dek, @epoch, "dep", <<0::1568*8>>)

      assert {:error, :weak_identity_key} =
               Spool.seal_epoch_v2(@dek, @epoch, "dep", :binary.copy(<<0xFF>>, 1_568))

      assert {:error, :weak_identity_key} =
               Spool.seal_epoch_v2(@dek, @epoch, "dep", :crypto.strong_rand_bytes(32))

      assert {:error, :not_decryptable} = Spool.open_epoch_v2("short", "y", @epoch, "dep", "z")
    end

    test "envelope-seals and opens the 3168-byte ML-KEM-1024 private key bound to context" do
      {id_pub, id_priv} = Spool.identity_keypair_v2()
      wrap_key = :crypto.strong_rand_bytes(32)
      id = String.duplicate("ab", 16)

      assert {:ok, sealed_priv} =
               Spool.seal_identity_private_v2(wrap_key, id_priv, "dep-a", id, id_pub)

      assert byte_size(sealed_priv) == 3_168 + 16

      assert {:ok, ^id_priv} =
               Spool.open_identity_private_v2(wrap_key, sealed_priv, "dep-a", id, id_pub)

      assert {:error, :not_decryptable} =
               Spool.open_identity_private_v2(
                 :crypto.strong_rand_bytes(32),
                 sealed_priv,
                 "dep-a",
                 id,
                 id_pub
               )

      assert {:error, :not_decryptable} =
               Spool.open_identity_private_v2(wrap_key, sealed_priv, "dep-b", id, id_pub)

      assert {:error, :not_decryptable} =
               Spool.open_identity_private_v2(
                 wrap_key,
                 sealed_priv,
                 "dep-a",
                 String.duplicate("cd", 16),
                 id_pub
               )
    end

    test "public_of/1 returns empty binary on wrong-size or non-binary keys without crashing" do
      assert Spool.public_of(<<>>) == <<>>
      assert Spool.public_of(:crypto.strong_rand_bytes(16)) == <<>>
      assert Spool.public_of(:crypto.strong_rand_bytes(64)) == <<>>
      assert Spool.public_of(nil) == <<>>
      assert Spool.public_of(:not_a_key) == <<>>
    end
  end
end
