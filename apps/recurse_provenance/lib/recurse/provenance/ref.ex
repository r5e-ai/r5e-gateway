defmodule Recurse.Provenance.Ref do
  @moduledoc """
  The reference strings of Provenance v2 (contract §2, Amendment A12 §1.4).

  A reference is a plain string. The field it sits in declares the
  relationship; the prefix declares what kind of thing is addressed.
  Under the default suite (`r5e.suite/cnsa2-v1`), all references use SHA-384
  (48 bytes / 96 lowercase hex digits):

    * `evidence:sha384:<hex>` — the exact signed payload of one record
    * `bytes:sha384:<hex>` — exact raw content bytes, wherever they are held
    * `event:sha384:<hex>` — a Core admission event, read under its own version

  Historical pre-A12 archives (`r5e.suite/legacy-v2-sha256`) are handled only
  when an explicit `Suite.t()` is passed.
  """

  alias Recurse.Provenance.Suite

  @type kind :: :evidence | :bytes | :event
  @type t :: String.t()

  @doc "The `bytes:` address of raw content under `suite` (default `cnsa2-v1`)."
  @spec bytes(binary(), Suite.t()) :: t()
  def bytes(content, suite \\ Suite.default())

  def bytes(content, %Suite{hash_tag: tag} = suite) when is_binary(content),
    do: "bytes:#{tag}:" <> Suite.hash_hex(content, suite)

  @doc "The `evidence:` address of a canonical Evidence payload under `suite`."
  @spec evidence(binary(), Suite.t()) :: t()
  def evidence(payload, suite \\ Suite.default())

  def evidence(payload, %Suite{hash_tag: tag} = suite) when is_binary(payload),
    do: "evidence:#{tag}:" <> Suite.hash_hex(payload, suite)

  @doc "Split a reference into its kind and raw digest bytes under `suite`."
  @spec parse(term(), Suite.t()) :: {:ok, kind(), binary()} | :error
  def parse(ref, suite \\ Suite.default())

  def parse(ref, %Suite{hash_tag: tag, digest_hex_len: len}) when is_binary(ref) do
    case String.split(ref, ":") do
      ["evidence", ^tag, hex] -> decode(:evidence, hex, len)
      ["bytes", ^tag, hex] -> decode(:bytes, hex, len)
      ["event", ^tag, hex] -> decode(:event, hex, len)
      _ -> :error
    end
  end

  def parse(_other, _suite), do: :error

  @doc "Whether `value` is a well-formed reference of the given kind under `suite`."
  @spec valid?(term(), kind(), Suite.t()) :: boolean()
  def valid?(value, kind, suite \\ Suite.default()),
    do: match?({:ok, ^kind, _}, parse(value, suite))

  @doc "The raw digest bytes inside a reference of the given kind under `suite`."
  @spec digest!(t(), kind(), Suite.t()) :: binary()
  def digest!(ref, kind, suite \\ Suite.default()) do
    case parse(ref, suite) do
      {:ok, ^kind, digest} -> digest
      _ -> raise ArgumentError, "not a #{kind}: reference for #{suite.name}: #{inspect(ref)}"
    end
  end

  @doc "Whether raw content matches a `bytes:` reference under `suite`."
  @spec matches?(t(), binary(), Suite.t()) :: boolean()
  def matches?(ref, content, suite \\ Suite.default()) when is_binary(content),
    do: ref == bytes(content, suite)

  defp decode(kind, hex, len) do
    if Suite.lower_hex?(hex, len),
      do: {:ok, kind, Base.decode16!(hex, case: :lower)},
      else: :error
  end
end
