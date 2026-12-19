defmodule Recurse.Gateway.Provenance.SpoolKeysPriorityTest do
  @moduledoc """
  Verifies OTP 28/29 EEP-76 priority delivery (`:erlang.alias([:priority])` +
  `:erlang.send(alias, msg, [:priority])`) for non-barrier `SpoolKeys`
  interrupts (`:rotate`, `emergency_pause`), `Process.set_label/1`
  observability, and that `Recurse.Provenance.Log.flush/1` remains a strict
  FIFO barrier.
  """
  use ExUnit.Case, async: false

  @moduletag :tmp_dir

  alias Recurse.Gateway.Provenance.SpoolKeys
  alias Recurse.Provenance.Log
  alias Recurse.Providers.Impls.FakeKeyService

  setup %{tmp_dir: tmp_dir} do
    {:ok, fake} = FakeKeyService.start_link()
    deployment = "eep76-#{System.unique_integer([:positive])}"

    start_supervised!(
      {SpoolKeys,
       dir: Path.join(tmp_dir, "evidence"),
       deployment: deployment,
       keys: {FakeKeyService, fake},
       epoch_seconds: 3_600,
       sweep_ms: 0,
       gc_ms: 0}
    )

    %{deployment: deployment, tmp_dir: tmp_dir}
  end

  test "sets an informative Process.set_label/1 on SpoolKeys", %{deployment: deployment} do
    pid = Process.whereis(SpoolKeys)
    assert is_pid(pid)
    {:dictionary, dict} = Process.info(pid, :dictionary)
    assert Keyword.get(dict, :"$process_label") == {:recurse_spool_keys, deployment}
  end

  test "EEP-76 priority :rotate jumps ahead of a 10,000-message mailbox queue" do
    pid = Process.whereis(SpoolKeys)
    {:ok, epoch_before, _dek} = SpoolKeys.current()

    # Hold the GenServer briefly only to build a deterministic 10,000-message backlog.
    :ok = :sys.suspend(pid)

    for i <- 1..10_000 do
      GenServer.cast(SpoolKeys, {:unwatch, "/tmp/nonexistent-backlog-#{i}"})
    end

    # Enqueue a normal FIFO barrier call behind the 10,000 casts.
    fifo_task =
      Task.async(fn ->
        t0 = System.monotonic_time(:microsecond)
        _ = SpoolKeys.sweep()
        System.monotonic_time(:microsecond) - t0
      end)

    # Enqueue the EEP-76 priority :rotate AFTER the 10,000 casts and FIFO call.
    priority_task =
      Task.async(fn ->
        t0 = System.monotonic_time(:microsecond)
        :ok = SpoolKeys.rotate()
        done_at = System.monotonic_time(:microsecond)
        {:message_queue_len, remaining} = Process.info(pid, :message_queue_len)
        {done_at - t0, remaining}
      end)

    # Wait until both tasks have actually delivered their messages into SpoolKeys's mailbox.
    wait_for_queue_depth(pid, 10_002)

    :ok = :sys.resume(pid)

    {priority_us, remaining_after_priority} = Task.await(priority_task, 10_000)
    fifo_us = Task.await(fifo_task, 10_000)

    {:ok, epoch_after, _dek} = SpoolKeys.current()
    assert epoch_after != epoch_before

    # The priority rotate MUST execute while thousands of normal queued messages
    # are still sitting behind it in the mailbox, and finish before FIFO tail.
    assert remaining_after_priority > 1_000,
           "expected priority :rotate to jump ahead of backlog, remaining=#{remaining_after_priority}"

    assert priority_us < fifo_us or remaining_after_priority > 5_000
  end

  test "EEP-76 priority emergency_pause (kill-switch) jumps ahead of 10,000 queued messages and fails closed" do
    pid = Process.whereis(SpoolKeys)
    {:ok, old_epoch, old_dek} = SpoolKeys.current()
    refute SpoolKeys.paused?()

    :ok = :sys.suspend(pid)

    for i <- 1..10_000 do
      GenServer.cast(SpoolKeys, {:unwatch, "/tmp/nonexistent-pause-#{i}"})
    end

    fifo_task = Task.async(fn -> SpoolKeys.sweep() end)

    pause_task =
      Task.async(fn ->
        :ok = SpoolKeys.emergency_pause()
        {:message_queue_len, remaining} = Process.info(pid, :message_queue_len)
        remaining
      end)

    wait_for_queue_depth(pid, 10_002)
    :ok = :sys.resume(pid)

    remaining = Task.await(pause_task, 10_000)
    assert remaining > 1_000
    assert SpoolKeys.paused?()
    assert :error = SpoolKeys.current()
    # Existing epoch keys remain readable for in-flight shippers during pause.
    assert {:ok, ^old_dek} = SpoolKeys.fetch(old_epoch)

    _ = Task.await(fifo_task, 10_000)

    # Resume re-enables writes under a fresh rotated epoch key.
    assert :ok = SpoolKeys.resume()
    refute SpoolKeys.paused?()
    assert {:ok, resumed_epoch, _new_dek} = SpoolKeys.current()
    assert resumed_epoch != old_epoch
  end

  test "Provenance.Log.flush/1 remains a strict ordered FIFO barrier", %{tmp_dir: tmp_dir} do
    log_dir = Path.join(tmp_dir, "fifo-log")
    start_supervised!({Registry, keys: :duplicate, name: :spool_priority_fifo_signals})

    log =
      start_supervised!(
        {Log,
         dir: log_dir,
         signals: :spool_priority_fifo_signals,
         flush_interval_ms: 60_000,
         max_batch: 100_000}
      )

    {:dictionary, dict} = Process.info(log, :dictionary)
    assert Keyword.get(dict, :"$process_label") == {:recurse_provenance_log, log_dir}

    for seq <- 1..200 do
      Log.append(log, %{
        stream: "urn:r5e:stream:fifo-test:gateway:0",
        seq: seq,
        ref: "evidence:sha256:#{seq}",
        kind_path: "provenance.r5e.io/v2/ToolCall",
        envelope: %{},
        content: []
      })
    end

    assert :ok = Log.flush(log)

    [seg] = Path.wildcard(Path.join(log_dir, "*.seg"))
    {entries, _used} = Log.decode(File.read!(seg))
    assert Enum.map(entries, & &1["seq"]) == Enum.to_list(1..200)
  end

  defp wait_for_queue_depth(pid, target, attempts \\ 100)
  defp wait_for_queue_depth(_pid, _target, 0), do: :ok

  defp wait_for_queue_depth(pid, target, attempts) do
    case Process.info(pid, :message_queue_len) do
      {:message_queue_len, n} when n >= target ->
        :ok

      _ ->
        Process.sleep(1)
        wait_for_queue_depth(pid, target, attempts - 1)
    end
  end
end
