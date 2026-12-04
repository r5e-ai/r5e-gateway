defmodule Recurse.Gateway.Admin.AuditAgent.RuntimeEtsTest do
  @moduledoc """
  Verifies that `Recurse.Gateway.Admin.AuditAgent.Runtime`'s rate-limit ETS
  table is owned by the supervised `Recurse.Gateway.EtsTables` process rather
  than by an ephemeral request process, so cached rate-limit windows survive
  after the originating caller process exits.
  """

  use ExUnit.Case, async: false

  alias Recurse.Gateway.Admin.AuditAgent.Runtime
  alias Recurse.Shared.{IdentityContext, Principal}

  @rate_limit_table Recurse.Gateway.Admin.AuditAgent.Runtime.RateLimit

  setup do
    on_exit(fn ->
      Runtime.reset_rate_limit_table_for_tests!()
    end)

    :ok
  end

  test "rate-limit ETS table is owned by EtsTables and survives ephemeral caller exit" do
    owner = Process.whereis(Recurse.Gateway.EtsTables)
    assert is_pid(owner) and Process.alive?(owner)

    if :ets.whereis(@rate_limit_table) != :undefined do
      :ets.delete(@rate_limit_table)
    end

    subject = "ephemeral-auditor-#{System.unique_integer([:positive])}@example.test"

    ctx =
      IdentityContext.new(%{
        machine_identity: "observed://gateway/audit-agent-ets-test",
        tenant_id: "tenant-ets-test",
        correlation_id: "corr-ets-test",
        principal:
          Principal.obo_human(%{
            issuer: "https://idp.example.test",
            subject: subject,
            recurse_role: "tenant_auditor"
          })
      })

    {pid, ref} =
      spawn_monitor(fn ->
        # Dispatches through input validation and check_rate_limit/2; even if
        # Cedar rejects because no policy bundle is loaded in this unit test,
        # the rate-limit table entry is already recorded.
        _result =
          Runtime.dispatch(
            "query_receipts",
            %{},
            %{identity_ctx: ctx, tenant_id: "tenant-ets-test", conversation_id: "conv-ets-test"}
          )
      end)

    assert_receive {:DOWN, ^ref, :process, ^pid, :normal}, 2_000
    refute Process.alive?(pid)

    assert :ets.whereis(@rate_limit_table) != :undefined
    assert :ets.info(@rate_limit_table, :owner) == owner
    assert [{^subject, ts}] = :ets.lookup(@rate_limit_table, subject)
    assert is_integer(ts)
  end
end
