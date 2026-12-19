defmodule Recurse.Shared.Ulid do
  @moduledoc """
  Lock-free monotonic ULID generator + parser.

  Canonical 26-character Crockford-Base32 form per
  [ulid/spec](https://github.com/ulid/spec). Used throughout Recurse for
  `session_id`, `run_id`, `step_id`, `turn_id`, `correlation_id`, `tenant_id`,
  and related identifiers (see spec.md FR-018, FR-021, FR-026, FR-036).

  ## Lock-free Monotonicity (`:atomics` CAS)

  Concurrency-safe monotonic generation uses a single unsigned 64-bit
  `:atomics` slot stored in `:persistent_term` alongside a per-boot 256-bit
  CSPRNG secret (no GenServer mailbox bottleneck):

    * Packed 64-bit atomic word: `<<ts_ms::44, seq::20>>` (valid through
      year 2527 AD, supporting up to 1,048,576 ULIDs per millisecond =
      >1B ULIDs/sec before borrowing the next millisecond cleanly).
    * Per-millisecond 79-bit cryptographic base:
      `SHA-256(boot_secret || <<ts_ms::48>>)` truncated to 79 bits, plus
      the atomically claimed 20-bit sequence `seq` (`base_79 + seq < 2^80`),
      guaranteeing strict monotonicity within and across milliseconds, full
      80-bit unpredictability across milliseconds/restarts, and 100%
      uniqueness under concurrent schedulers.

  ## Invariants (property-tested in `test/ulid_property_test.exs`)

    * Length is always 26 Crockford-Base32 characters (`0-9A-HJKMNP-TV-Z`).
    * ULIDs generated within the same millisecond are monotonically
      increasing and strictly unique across concurrent callers.
    * `generate/0` → `parse!/1` is reversible: the string form round-trips
      through `parse!/1` and `to_string/1`.
  """

  import Bitwise

  @type t :: %__MODULE__{
          timestamp_ms: non_neg_integer(),
          randomness: non_neg_integer(),
          string: String.t()
        }

  defstruct [:timestamp_ms, :randomness, :string]

  @pt_key {__MODULE__, :atomic_state}
  @seq_bits 20
  @seq_mask (1 <<< @seq_bits) - 1
  @max_packed_ts (1 <<< 44) - 1

  # Crockford-Base32 alphabet (excludes I, L, O, U to avoid ambiguity).
  @crockford ~c"0123456789ABCDEFGHJKMNPQRSTVWXYZ"
  @crockford_tuple List.to_tuple(@crockford)
  @char_to_val @crockford
               |> Enum.with_index()
               |> Map.new(fn {ch, idx} -> {ch, idx} end)

  @doc """
  Initialize the lock-free `:atomics` generator state in `:persistent_term`.

  Idempotent and safe to call at application boot; `generate/0` also
  lazy-initializes if called outside the application supervision tree.
  """
  @spec init() :: :ok
  def init do
    _ = ensure_state()
    :ok
  end

  @doc """
  Generate a new ULID string (canonical 26-char Crockford-Base32 form).
  """
  @spec generate() :: String.t()
  def generate do
    {atomic_ref, secret} = ensure_state()
    now_ms = System.system_time(:millisecond)

    {ts_ms, rand} =
      if now_ms >= 0 and now_ms <= @max_packed_ts do
        {claimed_ts, seq} = claim_slot(atomic_ref, now_ms)

        <<base_79::unsigned-integer-size(79), _::1, _::binary>> =
          :crypto.hash(
            :sha256,
            <<secret::binary-size(32), claimed_ts::unsigned-integer-size(48)>>
          )

        {claimed_ts, base_79 + seq}
      else
        <<rand80::unsigned-integer-size(80)>> = :crypto.strong_rand_bytes(10)
        {now_ms, rand80}
      end

    encode(ts_ms, rand)
  end

  @doc """
  Generate a new ULID and return the parsed struct form.
  """
  @spec generate_struct() :: t()
  def generate_struct do
    str = generate()
    parse!(str)
  end

  @doc """
  Parse a canonical 26-char Crockford-Base32 ULID string into a struct.

  Raises `ArgumentError` if the input is not a valid ULID.
  """
  @spec parse!(String.t()) :: t()
  def parse!(string) when is_binary(string) do
    case parse(string) do
      {:ok, ulid} -> ulid
      {:error, reason} -> raise ArgumentError, "invalid ULID: #{inspect(reason)}"
    end
  end

  @doc """
  Parse a canonical 26-char Crockford-Base32 ULID string into a struct.

  Returns `{:ok, %Recurse.Shared.Ulid{}}` or `{:error, reason}`.
  """
  @spec parse(String.t()) :: {:ok, t()} | {:error, atom()}
  def parse(string) when is_binary(string) do
    upcased = String.upcase(string)

    with :ok <- check_length(upcased),
         {:ok, value} <- decode_to_integer(upcased) do
      <<timestamp::unsigned-integer-size(48), randomness::unsigned-integer-size(80)>> =
        <<value::unsigned-integer-size(128)>>

      {:ok,
       %__MODULE__{
         timestamp_ms: timestamp,
         randomness: randomness,
         string: upcased
       }}
    end
  end

  @doc """
  Convert a ULID struct back to its canonical string form.
  """
  @spec to_string(t()) :: String.t()
  def to_string(%__MODULE__{string: s}), do: s

  @doc """
  Assert that a string is a syntactically valid ULID.
  """
  @spec valid?(String.t()) :: boolean()
  def valid?(string) when is_binary(string) do
    case parse(string) do
      {:ok, _} -> true
      _ -> false
    end
  end

  def valid?(_), do: false

  # ---- internals ----

  defp ensure_state do
    case :persistent_term.get(@pt_key, :unset) do
      :unset -> init_state_once()
      state -> state
    end
  end

  # Serialize cold-start lazy initialization on the local node so concurrent
  # callers that race before `init/0` share one `:atomics` slot and boot secret
  # without overwriting `:persistent_term`. Each caller passes `self()` as the
  # `:global` lock requester id so locks are mutually exclusive across processes.
  defp init_state_once do
    :global.trans(
      {{__MODULE__, :init}, self()},
      fn ->
        case :persistent_term.get(@pt_key, :unset) do
          :unset ->
            state = {:atomics.new(1, signed: false), :crypto.strong_rand_bytes(32)}
            :persistent_term.put(@pt_key, state)
            state

          state ->
            state
        end
      end,
      [node()]
    )
  end

  defp claim_slot(atomic_ref, now_ms) do
    claim_slot_loop(atomic_ref, now_ms, :atomics.get(atomic_ref, 1))
  end

  defp claim_slot_loop(atomic_ref, now_ms, prev) do
    prev_ts = prev >>> @seq_bits
    prev_seq = prev &&& @seq_mask

    {next_ts, next_seq} =
      cond do
        now_ms > prev_ts ->
          {now_ms, 0}

        prev_seq < @seq_mask ->
          {prev_ts, prev_seq + 1}

        true ->
          {prev_ts + 1, 0}
      end

    next_packed = next_ts <<< @seq_bits ||| next_seq

    case :atomics.compare_exchange(atomic_ref, 1, prev, next_packed) do
      :ok -> {next_ts, next_seq}
      actual -> claim_slot_loop(atomic_ref, now_ms, actual)
    end
  end

  @spec encode(non_neg_integer(), non_neg_integer()) :: String.t()
  defp encode(ts, rand)
       when ts >= 0 and ts < 1 <<< 48 and rand >= 0 and rand < 1 <<< 80 do
    # 128 bits = 26 * 5 - 2 bits (top character carries top 3 bits of ts).
    <<
      elem(@crockford_tuple, ts >>> 45 &&& 31),
      elem(@crockford_tuple, ts >>> 40 &&& 31),
      elem(@crockford_tuple, ts >>> 35 &&& 31),
      elem(@crockford_tuple, ts >>> 30 &&& 31),
      elem(@crockford_tuple, ts >>> 25 &&& 31),
      elem(@crockford_tuple, ts >>> 20 &&& 31),
      elem(@crockford_tuple, ts >>> 15 &&& 31),
      elem(@crockford_tuple, ts >>> 10 &&& 31),
      elem(@crockford_tuple, ts >>> 5 &&& 31),
      elem(@crockford_tuple, ts &&& 31),
      elem(@crockford_tuple, rand >>> 75 &&& 31),
      elem(@crockford_tuple, rand >>> 70 &&& 31),
      elem(@crockford_tuple, rand >>> 65 &&& 31),
      elem(@crockford_tuple, rand >>> 60 &&& 31),
      elem(@crockford_tuple, rand >>> 55 &&& 31),
      elem(@crockford_tuple, rand >>> 50 &&& 31),
      elem(@crockford_tuple, rand >>> 45 &&& 31),
      elem(@crockford_tuple, rand >>> 40 &&& 31),
      elem(@crockford_tuple, rand >>> 35 &&& 31),
      elem(@crockford_tuple, rand >>> 30 &&& 31),
      elem(@crockford_tuple, rand >>> 25 &&& 31),
      elem(@crockford_tuple, rand >>> 20 &&& 31),
      elem(@crockford_tuple, rand >>> 15 &&& 31),
      elem(@crockford_tuple, rand >>> 10 &&& 31),
      elem(@crockford_tuple, rand >>> 5 &&& 31),
      elem(@crockford_tuple, rand &&& 31)
    >>
  end

  defp check_length(s) when byte_size(s) == 26, do: :ok
  defp check_length(_), do: {:error, :wrong_length}

  defp decode_to_integer(s) do
    value =
      s
      |> :binary.bin_to_list()
      |> Enum.reduce(0, fn ch, acc ->
        case Map.fetch(@char_to_val, ch) do
          {:ok, v} -> acc * 32 + v
          :error -> throw({:invalid_char, ch})
        end
      end)

    if value < 1 <<< 128 do
      {:ok, value}
    else
      {:error, :overflow}
    end
  catch
    {:invalid_char, _} -> {:error, :invalid_character}
  end
end
