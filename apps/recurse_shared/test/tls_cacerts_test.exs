defmodule Recurse.Shared.TlsCacertsTest do
  use ExUnit.Case, async: true, group: :tls_cacerts

  alias Recurse.Shared.TlsCacerts

  test "caches system CA certificates in :persistent_term across calls" do
    TlsCacerts.clear()
    assert :ok = TlsCacerts.warm()

    first = TlsCacerts.get()
    second = TlsCacerts.get()

    assert is_list(first)
    assert first != []
    assert Enum.all?(first, &(is_binary(&1) or match?({:cert, _, _}, &1)))
    assert first == second
    assert first == :public_key.cacerts_get()
  end

  test "refresh/0 reloads and repopulates the cached CA bundle" do
    refreshed = TlsCacerts.refresh()
    assert refreshed == TlsCacerts.get()
    assert refreshed == :public_key.cacerts_get()
  end
end
