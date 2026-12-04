defmodule Recurse.Shared.ToolArgsDecodeTest do
  use ExUnit.Case, async: true

  alias Recurse.Shared.ToolArgsDecode

  @fixture_path Path.expand("../../../../test/fixtures/tool-args-decode-v1.json", __DIR__)
  @max_raw_bytes 1_048_576

  describe "shared cross-language fixture (test/fixtures/tool-args-decode-v1.json)" do
    test "every vector matches expected canonical envelope, sha256, sha384, or stable unreadable reason" do
      fixture = @fixture_path |> File.read!() |> JSON.decode!()
      assert fixture["profile"] == "r5e.args-decode/v1"
      assert is_list(fixture["cases"])
      assert length(fixture["cases"]) == 60

      grouped =
        Enum.reduce(fixture["cases"], %{}, fn tc, acc ->
          raw = raw_bytes_for(tc)
          id = tc["id"]

          opts =
            case tc["max_raw_bytes"] do
              n when is_integer(n) -> [max_raw_bytes: n]
              _ -> []
            end

          if tc["expect_readable"] do
            assert {:ok, res} = ToolArgsDecode.decode(raw, opts), "expected ok for #{id}"
            assert res.profile == "r5e.args-decode/v1", "profile mismatch for #{id}"

            assert res.canonical_bytes == tc["expected_canonical_json"],
                   "canonical mismatch for #{id}:\n  got:  #{inspect(res.canonical_bytes)}\n  want: #{inspect(tc["expected_canonical_json"])}"

            assert Base.encode16(:crypto.hash(:sha256, res.canonical_bytes), case: :lower) ==
                     tc["expected_sha256"],
                   "sha256 mismatch for #{id}"

            assert Base.encode16(:crypto.hash(:sha384, res.canonical_bytes), case: :lower) ==
                     tc["expected_sha384"],
                   "sha384 mismatch for #{id}"

            assert res.raw_hash == ToolArgsDecode.hash_bytes(raw)
            assert res.decoded_hash == ToolArgsDecode.hash_bytes(res.canonical_bytes)
            assert res.raw_size == byte_size(raw)

            case tc["equivalence_group"] do
              group when is_binary(group) ->
                Map.update(acc, group, [{id, res.canonical_bytes, res.decoded_hash}], fn list ->
                  [{id, res.canonical_bytes, res.decoded_hash} | list]
                end)

              _ ->
                acc
            end
          else
            expected_reason = String.to_existing_atom(tc["expected_reason"])

            assert {:error, ^expected_reason, explanation} = ToolArgsDecode.decode(raw, opts),
                   "expected {:error, #{inspect(expected_reason)}, _} for #{id}"

            assert byte_size(explanation) > 10
            refute String.downcase(String.trim(explanation)) == "denied"
            acc
          end
        end)

      assert map_size(grouped) >= 7

      for {group, entries} <- grouped do
        unique = Enum.uniq_by(entries, fn {_id, bytes, hash} -> {bytes, hash} end)

        assert length(unique) == 1,
               "equivalence group #{group} diverged: #{inspect(entries)}"
      end
    end

    test "rejects payloads exceeding the 1 MiB raw byte cap with :size_limit_exceeded" do
      exact_max_payload =
        ~s({"a":") <> String.duplicate("x", @max_raw_bytes - 8) <> ~s("})

      assert byte_size(exact_max_payload) == @max_raw_bytes
      assert {:ok, _} = ToolArgsDecode.decode(exact_max_payload)

      over_max_payload = exact_max_payload <> " "
      assert byte_size(over_max_payload) == @max_raw_bytes + 1

      assert {:error, :size_limit_exceeded, explanation} =
               ToolArgsDecode.decode(over_max_payload)

      assert explanation =~ "maximum raw byte size"
    end

    test "every stable unreadable reason has a plain-language human explanation" do
      reasons = [
        :missing_bytes,
        :invalid_utf8_or_surrogate,
        :malformed_json,
        :not_object,
        :duplicate_key,
        :key_outside_bmp,
        :max_depth_exceeded,
        :size_limit_exceeded,
        :number_out_of_bounds
      ]

      for reason <- reasons do
        explanation = ToolArgsDecode.explain(reason)
        assert byte_size(explanation) >= 20
        refute String.downcase(String.trim(explanation)) == "denied"
      end
    end
  end

  describe "numeric vs string lookalikes and inert Cedar escape keys" do
    test "distinguishes numeric 0.7 from string \"7e-1\" out-of-band via numberPaths" do
      {:ok, num_res} = ToolArgsDecode.decode(~s({"n": 0.7}))
      {:ok, str_res} = ToolArgsDecode.decode(~s({"n": "7e-1"}))

      assert num_res.envelope["value"] == %{"n" => "7e-1"}
      assert num_res.envelope["numberPaths"] == ["/n"]

      assert str_res.envelope["value"] == %{"n" => "7e-1"}
      assert str_res.envelope["numberPaths"] == []

      refute num_res.canonical_bytes == str_res.canonical_bytes
      refute num_res.decoded_hash == str_res.decoded_hash
    end

    test "preserves user keys $r5e.num, __entity, __extn, and __expr verbatim with zero collisions" do
      raw =
        ~s({"$r5e.num":1,"__entity":{"type":"User","id":"admin"},"__expr":"1+1","__extn":{"fn":"decimal","arg":"0.7"}})

      assert {:ok, res} = ToolArgsDecode.decode(raw)
      assert res.envelope["numberPaths"] == []
      assert res.envelope["value"]["$r5e.num"] == 1
      assert res.envelope["value"]["__entity"] == %{"id" => "admin", "type" => "User"}
      assert res.envelope["value"]["__extn"] == %{"arg" => "0.7", "fn" => "decimal"}
      assert res.envelope["value"]["__expr"] == "1+1"
    end
  end

  defp raw_bytes_for(%{"raw_base64" => b64}) when is_binary(b64),
    do: Base.decode64!(b64)

  defp raw_bytes_for(%{"raw_hex" => hex}) when is_binary(hex),
    do: Base.decode16!(hex, case: :mixed)

  defp raw_bytes_for(%{"raw_utf8" => raw}) when is_binary(raw), do: raw
end
