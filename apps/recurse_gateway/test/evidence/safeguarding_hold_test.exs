defmodule Recurse.Gateway.Evidence.SafeguardingHoldTest do
  @moduledoc """
  Admitting a valid `education.r5e.io/v1/SafeguardingFlag` record automatically
  places an idempotent gateway-signed `RetentionHold` on that session so no
  guardian/owner disposal or retention sweep can erase active safeguarding
  evidence before counselor review releases the hold.
  """
  use ExUnit.Case, async: false

  @moduletag :tmp_dir

  alias Ecto.Adapters.SQL.Sandbox
  alias Recurse.Gateway.Evidence.ApiHandler
  alias Recurse.Gateway.Policy.BundleLoader
  alias Recurse.Gateway.Provenance.{Published, Retention, Runtime}
  alias Recurse.Gateway.ProviderRegistry
  alias Recurse.Gateway.Test.JwtTestHelper

  alias Recurse.Provenance.{
    Body,
    Definitions,
    Envelope,
    Evidence,
    Key,
    Pipeline,
    Profile,
    Publication,
    Ref,
    Suite
  }

  alias Recurse.Providers.Impls.{LocalKeyService, PostgresEvidenceStore, PostgresMerkleLedger}
  alias Recurse.Providers.Repo
  alias RecurseVerify.Canonical

  @tenant "01HQZN5K7J8M9N0P1Q2R3S4T5V"
  @base "provenance.r5e.io/v2"
  @safeguarding_kind "education.r5e.io/v1/SafeguardingFlag"
  @student_sub "student-0042"
  @student_urn "urn:r5e:principal:#{@tenant}:#{@student_sub}"

  setup %{tmp_dir: tmp_dir} = context do
    owner = Sandbox.start_owner!(Repo, shared: true)
    on_exit(fn -> Sandbox.stop_owner(owner) end)

    start_supervised!(
      Supervisor.child_spec(
        {BundleLoader,
         bundle_path: write_bundle(),
         entity_schema_path:
           Path.join([
             Application.app_dir(:recurse_gateway, "priv"),
             "cedar",
             "schema.cedarschema.json"
           ]),
         trap_sighup: false,
         name: nil},
        id: make_ref()
      )
    )

    ProviderRegistry.install_raw!(%{
      llm: {Recurse.Gateway.Test.StubLLM, %{}},
      ledger: {PostgresMerkleLedger, %{repo: Repo, pubsub: Recurse.PubSub, config: %{}}},
      storage: {Recurse.Gateway.Test.StubStorage, %{}},
      secrets: {Recurse.Gateway.Test.StubSecretsProvider, %{}},
      tenant_id: @tenant,
      signer: "observed://gateway/test"
    })

    key_file = Path.join(tmp_dir, "content.key")
    :ok = LocalKeyService.generate(key_file)
    {:ok, keys} = LocalKeyService.open(key_file)
    store = {PostgresEvidenceStore, %{repo: Repo, keys: {LocalKeyService, keys}}}

    publisher = Key.generate("ml-dsa-87")
    deployment = "safeguarding-#{System.unique_integer([:positive])}"
    root = Key.generate("ml-dsa-87")
    gateway = Key.generate("ml-dsa-87")

    custom_kind = Map.get(context, :custom_auto_hold_kind)
    active_kind = custom_kind || @safeguarding_kind
    publisher_ns = active_kind |> String.split("/") |> hd()

    endorsed = root_endorsement(root, gateway, active_kind)
    {start_records, start_keys, start_blobs} = start_chain(root, deployment, publisher)

    chain = %{
      "records" => start_records ++ [%{"ref" => endorsed.ref, "envelope" => endorsed.envelope}],
      "keys" => start_keys ++ [wire(root)],
      "blobs" => start_blobs
    }

    restore = [
      put_env(:evidence_content_key_file, key_file),
      put_env(:evidence_publishers, "#{publisher.key_id}=#{publisher_ns}"),
      put_env(
        :evidence_auto_hold_kinds,
        if(custom_kind, do: [custom_kind], else: [@safeguarding_kind])
      ),
      put_env(:jwt_validator_opts,
        audience: "recurse-gateway-test",
        issuer: "https://test-broker.example.invalid",
        known_kids: [{"test-key-rs256", JwtTestHelper.public_jwk(:rs256)}]
      ),
      put_env(:browser_session,
        cookie_name: "r5e_session",
        secret_key_base: :crypto.strong_rand_bytes(64),
        secure_cookie?: false,
        absent_cookie_redirect: :always_401
      )
    ]

    start_supervised!(
      {Runtime,
       deployment: deployment,
       signer: gateway,
       store: store,
       authority: chain,
       retention: {:keep_for_seconds, 0},
       dir: Path.join(tmp_dir, "evidence"),
       partitions: 1,
       flush_interval_ms: 20}
    )

    on_exit(fn ->
      :persistent_term.erase({Runtime, :info})
      Published.unload()
      ProviderRegistry.uninstall()
      Enum.each(restore, & &1.())
    end)

    # Publish the configured auto-hold kind definition.
    flag_doc = safeguarding_flag_definition(active_kind)

    {:ok, pub_set} =
      Publication.issue(
        publisher,
        name: "education-pack",
        package: "education.safeguarding",
        documents: [flag_doc],
        stream_prefix: "urn:r5e:stream:#{deployment}:definitions:"
      )

    assert {:ok, [_]} = Published.admit(pub_set)
    assert Published.admitted?(active_kind, flag_doc.ref)

    # Enrol a detector workload badge covering the active auto-hold kind.
    detector = Key.generate("ml-dsa-87")
    badge = enrol_detector(detector, active_kind)

    %{
      deployment: deployment,
      store: store,
      detector: detector,
      badge: badge,
      active_kind: active_kind,
      flag_schema_ref: flag_doc.ref
    }
  end

  test "admitting a SafeguardingFlag automatically places a gateway-signed RetentionHold that blocks disposal",
       ctx do
    # Open two student sessions and record encrypted content in both.
    {201, %{"session" => flagged_session}} =
      post(
        &ApiHandler.open_session/1,
        %{"clientSessionId" => "tutor-flagged"},
        "caller",
        @student_sub
      )

    {201, %{"session" => unflagged_session}} =
      post(
        &ApiHandler.open_session/1,
        %{"clientSessionId" => "tutor-other"},
        "caller",
        @student_sub
      )

    flagged_args = ~s({"topic":"fractions"})
    other_args = ~s({"topic":"spelling"})

    flagged_call = capture_call(flagged_session, flagged_args)
    other_call = capture_call(unflagged_session, other_args)
    :ok = Runtime.flush()

    # Submit a valid education.r5e.io/v1/SafeguardingFlag for flagged_session.
    detail_bytes = ~s({"category":"counselor_review","notes":"encrypted"})

    {flag_record, flag_profile_blob, detail_blob} =
      build_safeguarding_flag(ctx, flagged_session, 1, nil, detail_bytes)

    {201, %{"admitted" => [%{"ref" => flag_ref, "status" => "admitted"}]}} =
      post(
        &ApiHandler.submit/1,
        %{
          "records" => [%{"ref" => flag_record.ref, "envelope" => flag_record.envelope}],
          "keys" => [wire(ctx.detector)],
          "blobs" => [flag_profile_blob, detail_blob],
          "authority" => %{"records" => [%{"ref" => ctx.badge.ref}]}
        },
        "caller",
        @student_sub
      )

    # A gateway-signed RetentionHold was placed automatically on flagged_session.
    assert %{"holds" => [hold]} = Retention.list()
    assert hold["scope"] == flagged_session
    assert hold["reason"] == "auto_hold"
    assert hold["releasedBy"] == nil
    hold_ref = hold["ref"]

    # Confirm the hold record itself is signed by the gateway key and records the trigger ref.
    {:ok, %{evidence: hold_evidence}} =
      PostgresEvidenceStore.fetch(elem(ctx.store, 1), hold_ref)

    assert hold_evidence["issuer"] == Runtime.info().key_id
    assert hold_evidence["body"]["details"]["triggerKind"] == @safeguarding_kind
    assert hold_evidence["body"]["details"]["triggerRef"] == flag_ref

    # Direct session disposal is blocked with HTTP 409 under_hold.
    {409, %{"error" => "under_hold", "about" => ^hold_ref}} =
      post(
        &ApiHandler.dispose/1,
        %{"scope" => flagged_session, "reason" => "guardian erasure request"},
        "platform_operator"
      )

    # Owner-based erasure refuses the flagged session with a neutral reason
    # (never leaking domain-specific safeguarding details) while disposing of unflagged ones.
    {201,
     %{
       "owner" => @student_urn,
       "complete" => false,
       "disposed" => [%{"session" => ^unflagged_session, "outcome" => "disposed"}],
       "refused" =>
         [
           %{
             "session" => ^flagged_session,
             "error" => %{"reason" => "under_hold", "about" => ^hold_ref}
           }
         ] = refused_entries
     }} =
      post(
        &ApiHandler.dispose/1,
        %{"owner" => @student_urn, "reason" => "ferpa erasure request"},
        "platform_operator"
      )

    refute String.contains?(String.downcase(JSON.encode!(refused_entries)), "safeguarding")

    # Flagged content is preserved while unflagged content is disposed.
    assert {:ok, ^flagged_args} =
             PostgresEvidenceStore.get_content(
               elem(ctx.store, 1),
               Ref.bytes(flagged_args),
               flagged_session
             )

    assert {:ok, ^detail_bytes} =
             PostgresEvidenceStore.get_content(
               elem(ctx.store, 1),
               Ref.bytes(detail_bytes),
               flagged_session
             )

    assert :error =
             PostgresEvidenceStore.get_content(
               elem(ctx.store, 1),
               Ref.bytes(other_args),
               unflagged_session
             )

    assert flagged_call.ref != other_call.ref

    # Idempotency: retrying the same flag OR admitting a second SafeguardingFlag on the
    # same session does not create duplicate RetentionHold records.
    {200, %{"admitted" => [%{"status" => "already_admitted"}]}} =
      post(
        &ApiHandler.submit/1,
        %{
          "records" => [%{"ref" => flag_record.ref, "envelope" => flag_record.envelope}],
          "keys" => [wire(ctx.detector)],
          "blobs" => [flag_profile_blob, detail_blob],
          "authority" => %{"records" => [%{"ref" => ctx.badge.ref}]}
        },
        "caller",
        @student_sub
      )

    detail_bytes_2 = ~s({"category":"counselor_review","notes":"second-alert"})

    {flag_record_2, _, detail_blob_2} =
      build_safeguarding_flag(ctx, flagged_session, 2, flag_record.ref, detail_bytes_2)

    {201, %{"admitted" => [%{"status" => "admitted"}]}} =
      post(
        &ApiHandler.submit/1,
        %{
          "records" => [%{"ref" => flag_record_2.ref, "envelope" => flag_record_2.envelope}],
          "keys" => [wire(ctx.detector)],
          "blobs" => [flag_profile_blob, detail_blob_2],
          "authority" => %{"records" => [%{"ref" => ctx.badge.ref}]}
        },
        "caller",
        @student_sub
      )

    assert %{"holds" => [%{"ref" => ^hold_ref}]} = Retention.list()

    # Once counselor review releases the hold, disposal succeeds.
    counselor = Key.generate("ml-dsa-87")

    released_by = %{
      "algorithm" => counselor.algorithm,
      "bytes" => Base.encode64(counselor.public_key)
    }

    assert {:ok, %{payload: payload, ticket: ticket}} =
             Retention.release_prepare(
               %{
                 "hold" => hold_ref,
                 "reason" => "counselor_review_complete",
                 "releasedBy" => released_by
               },
               nil
             )

    {:ok, sig} = counselor.sign.(Envelope.message(payload))

    assert {:ok, %{"hold" => ^hold_ref}} =
             Retention.release_finalize(%{
               "payload" => Base.encode64(payload),
               "ticket" => ticket,
               "signature" => %{"keyid" => counselor.key_id, "sig" => Base.encode64(sig)},
               "releasedBy" => released_by
             })

    {201, %{"outcome" => "disposed"}} =
      post(
        &ApiHandler.dispose/1,
        %{"scope" => flagged_session, "reason" => "post-review erasure"},
        "platform_operator"
      )
  end

  test "a session with only a time-bounded hold receives an indefinite auto-hold on SafeguardingFlag",
       ctx do
    {201, %{"session" => session}} =
      post(
        &ApiHandler.open_session/1,
        %{"clientSessionId" => "tutor-temp-hold"},
        "caller",
        @student_sub
      )

    capture_call(session, ~s({"topic":"algebra"}))
    :ok = Runtime.flush()

    until =
      DateTime.utc_now()
      |> DateTime.add(3600, :second)
      |> DateTime.truncate(:second)
      |> DateTime.to_iso8601()

    assert {:ok, %{"hold" => temp_hold}} =
             Retention.hold(
               %{"scope" => session, "reason" => "short_review", "until" => until},
               nil
             )

    detail_bytes = ~s({"category":"counselor_review"})

    {flag_record, flag_profile_blob, detail_blob} =
      build_safeguarding_flag(ctx, session, 1, nil, detail_bytes)

    {201, %{"admitted" => [%{"status" => "admitted"}]}} =
      post(
        &ApiHandler.submit/1,
        %{
          "records" => [%{"ref" => flag_record.ref, "envelope" => flag_record.envelope}],
          "keys" => [wire(ctx.detector)],
          "blobs" => [flag_profile_blob, detail_blob],
          "authority" => %{"records" => [%{"ref" => ctx.badge.ref}]}
        },
        "caller",
        @student_sub
      )

    %{"holds" => holds} = Retention.list()
    assert length(holds) == 2
    assert Enum.any?(holds, &(&1["ref"] == temp_hold and &1["until"] == until))

    assert Enum.any?(
             holds,
             &(&1["scope"] == session and &1["reason"] == "auto_hold" and
                 is_nil(&1["until"]))
           )
  end

  test "auto-hold failure fails closed on admission (503 with admitted refs + pending hold) and blocks disposal with neutral hold_pending (409)",
       ctx do
    {201, %{"session" => session}} =
      post(&ApiHandler.open_session/1, %{}, "caller", @student_sub)

    call_args = ~s({"prompt":"protected safeguarding transcript"})
    capture_call(session, call_args)
    :ok = Runtime.flush()

    {flag, profile_blob, detail_blob} =
      build_safeguarding_flag(ctx, session, 1, nil, ~s({"summary":"hold-placement-error"}))

    # Simulate a gateway signer outage while placing the automatic RetentionHold.
    info = Runtime.info()
    failing_signer = %{info.signer | sign: fn _msg -> {:error, :kms_unavailable} end}
    :persistent_term.put({Runtime, :info}, %{info | signer: failing_signer})

    # Admission MUST NOT fail open with 201 and instead fails closed with 503,
    # reporting the durably admitted record refs and hold: "pending" for retry.
    expected_ref = flag.ref

    {503,
     %{
       "error" => "safeguarding_hold_failed",
       "admitted" => [^expected_ref],
       "hold" => "pending"
     }} =
      post(
        &ApiHandler.submit/1,
        %{
          "records" => [%{"envelope" => flag.envelope}],
          "keys" => [wire(ctx.detector)],
          "blobs" => [profile_blob, detail_blob]
        },
        "caller",
        @student_sub
      )

    # Restore gateway signer so disposal can attempt to record a PayloadDisposition.
    :persistent_term.put({Runtime, :info}, info)

    # Confirm no RetentionHold record exists on the retention stream.
    assert %{"holds" => []} = Retention.list()

    # Belt-and-braces: even without a RetentionHold record, direct scope
    # disposal MUST fail closed with neutral 409 hold_pending.
    {409, %{"error" => "hold_pending", "about" => about_ref} = direct_refusal} =
      post(
        &ApiHandler.dispose/1,
        %{"scope" => session, "reason" => "attempt_erasure_after_hold_error"},
        "platform_operator"
      )

    assert about_ref == flag.ref
    refute String.contains?(String.downcase(JSON.encode!(direct_refusal)), "safeguarding")

    # Owner disposal is refused with neutral hold_pending (no safeguarding leak).
    {201, %{"complete" => false, "disposed" => [], "refused" => [refused]}} =
      post(
        &ApiHandler.dispose/1,
        %{"owner" => @student_urn, "reason" => "ferpa_erasure_after_hold_error"},
        "platform_operator"
      )

    assert refused["session"] == session
    assert refused["error"]["reason"] == "hold_pending"
    assert refused["error"]["about"] == flag.ref
    refute String.contains?(String.downcase(JSON.encode!(refused)), "safeguarding")

    # Encrypted student session content remains intact and decryptable.
    {store_mod, store_handle} = ctx.store
    assert {:ok, ^call_args} = store_mod.get_content(store_handle, Ref.bytes(call_args), session)
  end

  test "admitted SafeguardingFlag without a hold blocks disposal until retry places hold and counselor releases it",
       ctx do
    {201, %{"session" => session}} =
      post(&ApiHandler.open_session/1, %{}, "caller", @student_sub)

    call_args = ~s({"prompt":"race window test"})
    capture_call(session, call_args)
    :ok = Runtime.flush()

    {flag, profile_blob, detail_blob} =
      build_safeguarding_flag(ctx, session, 1, nil, ~s({"summary":"race-window"}))

    # Simulate a crash/window between admission and auto-hold recording.
    Application.put_env(:recurse_gateway, :evidence_auto_hold_kinds, [])

    {201, %{"admitted" => [%{"ref" => flag_ref}]}} =
      post(
        &ApiHandler.submit/1,
        %{
          "records" => [%{"envelope" => flag.envelope}],
          "keys" => [wire(ctx.detector)],
          "blobs" => [profile_blob, detail_blob]
        },
        "caller",
        @student_sub
      )

    Application.put_env(:recurse_gateway, :evidence_auto_hold_kinds, [@safeguarding_kind])
    assert %{"holds" => []} = Retention.list()

    # Disposal is refused with neutral hold_pending until hold+release occur.
    {409, %{"error" => "hold_pending", "about" => ^flag_ref}} =
      post(
        &ApiHandler.dispose/1,
        %{"scope" => session, "reason" => "premature_disposal"},
        "platform_operator"
      )

    # Idempotent retry of the same flag places the gateway-signed RetentionHold.
    {200, %{"admitted" => [%{"status" => "already_admitted"}]}} =
      post(
        &ApiHandler.submit/1,
        %{
          "records" => [%{"envelope" => flag.envelope}],
          "keys" => [wire(ctx.detector)],
          "blobs" => [profile_blob, detail_blob]
        },
        "caller",
        @student_sub
      )

    assert %{"holds" => [%{"ref" => hold_ref, "scope" => ^session}]} = Retention.list()

    {409, %{"error" => "under_hold", "about" => ^hold_ref}} =
      post(
        &ApiHandler.dispose/1,
        %{"scope" => session, "reason" => "still_held"},
        "platform_operator"
      )

    # Counselor completes two-step release -> disposal now succeeds.
    counselor = Key.generate("ml-dsa-87")

    released_by = %{
      "algorithm" => counselor.algorithm,
      "bytes" => Base.encode64(counselor.public_key)
    }

    {200, %{"payload" => payload64, "ticket" => ticket}} =
      post(
        &ApiHandler.release_prepare/1,
        %{
          "hold" => hold_ref,
          "reason" => "counselor_review_complete",
          "releasedBy" => released_by
        },
        "platform_operator"
      )

    {:ok, sig} = counselor.sign.(Envelope.message(Base.decode64!(payload64)))

    {201, %{"hold" => ^hold_ref}} =
      post(
        &ApiHandler.release_finalize/1,
        %{
          "payload" => payload64,
          "ticket" => ticket,
          "signature" => %{"keyid" => counselor.key_id, "sig" => Base.encode64(sig)},
          "releasedBy" => released_by
        },
        "platform_operator"
      )

    {201, %{"outcome" => "disposed"}} =
      post(
        &ApiHandler.dispose/1,
        %{"scope" => session, "reason" => "post_release_disposal"},
        "platform_operator"
      )
  end

  test "auto-hold is disabled by default when R5E_EVIDENCE_AUTO_HOLD_KINDS is unset", ctx do
    Application.delete_env(:recurse_gateway, :evidence_auto_hold_kinds)
    assert Retention.auto_hold_kinds() == []
    assert Retention.parse_auto_hold_kinds(nil) == []

    {201, %{"session" => session}} =
      post(&ApiHandler.open_session/1, %{}, "caller", @student_sub)

    capture_call(session, ~s({"prompt":"non-school deployment check"}))
    :ok = Runtime.flush()

    {flag, profile_blob, detail_blob} =
      build_safeguarding_flag(ctx, session, 1, nil, ~s({"summary":"default-disabled"}))

    {201, %{"admitted" => [%{"status" => "admitted"}]}} =
      post(
        &ApiHandler.submit/1,
        %{
          "records" => [%{"envelope" => flag.envelope}],
          "keys" => [wire(ctx.detector)],
          "blobs" => [profile_blob, detail_blob]
        },
        "caller",
        @student_sub
      )

    assert %{"holds" => []} = Retention.list()

    {201, %{"outcome" => "disposed"}} =
      post(
        &ApiHandler.dispose/1,
        %{"scope" => session, "reason" => "disposal_unblocked_when_auto_hold_disabled"},
        "platform_operator"
      )
  end

  @tag custom_auto_hold_kind: "district.example.edu/v1/SafetyAlert"
  test "R5E_EVIDENCE_AUTO_HOLD_KINDS supports custom district namespace kinds", ctx do
    assert Retention.parse_auto_hold_kinds(nil) == []
    assert Retention.parse_auto_hold_kinds("") == []

    assert Retention.parse_auto_hold_kinds(
             " district.example.edu/v1/SafetyAlert , education.r5e.io/v1/SafeguardingFlag , "
           ) == ["district.example.edu/v1/SafetyAlert", "education.r5e.io/v1/SafeguardingFlag"]

    {201, %{"session" => session}} =
      post(&ApiHandler.open_session/1, %{}, "caller", @student_sub)

    call_args = ~s({"prompt":"district safety check"})
    capture_call(session, call_args)
    :ok = Runtime.flush()

    {alert, profile_blob, detail_blob} =
      build_safeguarding_flag(ctx, session, 1, nil, ~s({"summary":"district-alert"}))

    {201, %{"admitted" => [%{"ref" => alert_ref, "status" => "admitted"}]}} =
      post(
        &ApiHandler.submit/1,
        %{
          "records" => [%{"envelope" => alert.envelope}],
          "keys" => [wire(ctx.detector)],
          "blobs" => [profile_blob, detail_blob]
        },
        "caller",
        @student_sub
      )

    assert %{"holds" => [%{"ref" => hold_ref, "scope" => ^session}]} = Retention.list()

    {store_mod, store_handle} = ctx.store
    assert {:ok, hold_entry} = store_mod.fetch(store_handle, hold_ref)

    assert hold_entry.evidence["body"]["details"] == %{
             "triggerKind" => "district.example.edu/v1/SafetyAlert",
             "triggerRef" => alert_ref
           }

    {409, %{"error" => "under_hold", "about" => ^hold_ref}} =
      post(
        &ApiHandler.dispose/1,
        %{"scope" => session, "reason" => "blocked_by_district_auto_hold"},
        "platform_operator"
      )
  end

  test "foreign body.session in a SafeguardingFlag cannot place a hold on or block disposal of another user's session",
       ctx do
    # Victim opens a session and captures encrypted content.
    {201, %{"session" => victim_session}} =
      post(
        &ApiHandler.open_session/1,
        %{"clientSessionId" => "victim-session"},
        "caller",
        @student_sub
      )

    capture_call(victim_session, ~s({"prompt":"victim transcript"}))
    :ok = Runtime.flush()

    # Attacker is a distinct authenticated principal badged for SafeguardingFlag.
    attacker_sub = "other-student-9999"
    attacker_urn = "urn:r5e:principal:#{@tenant}:#{attacker_sub}"
    attacker_key = Key.generate("ml-dsa-87")
    attacker_badge = enrol_detector(attacker_key, @safeguarding_kind, attacker_sub)

    {201, %{"session" => attacker_session}} =
      post(
        &ApiHandler.open_session/1,
        %{"clientSessionId" => "attacker-session"},
        "caller",
        attacker_sub
      )

    # 1) Sessionless flag naming the victim's session in body.session.
    {flag1, profile_blob, detail_blob1} =
      build_custom_flag(ctx, %{
        signer: attacker_key,
        badge: attacker_badge,
        on_behalf_of: attacker_urn,
        envelope_session: nil,
        body_session: victim_session,
        seq: 1,
        previous: nil,
        detail_bytes: ~s({"summary":"forged-body-session-1"})
      })

    # 2) Flag in attacker's own envelope session naming victim's session in body.session.
    {flag2, _profile_blob, detail_blob2} =
      build_custom_flag(ctx, %{
        signer: attacker_key,
        badge: attacker_badge,
        on_behalf_of: attacker_urn,
        envelope_session: attacker_session,
        body_session: victim_session,
        seq: 2,
        previous: flag1.ref,
        detail_bytes: ~s({"summary":"forged-body-session-2"})
      })

    # 3) Sessionless flag naming a cross-tenant session that reuses attacker's fingerprint.
    cross_tenant_session =
      Recurse.Gateway.Provenance.SessionName.for("other-tenant", attacker_urn, "cross-tenant")

    {flag3, _profile_blob, detail_blob3} =
      build_custom_flag(ctx, %{
        signer: attacker_key,
        badge: attacker_badge,
        on_behalf_of: attacker_urn,
        envelope_session: nil,
        body_session: cross_tenant_session,
        seq: 3,
        previous: flag2.ref,
        detail_bytes: ~s({"summary":"cross-tenant-body-session"})
      })

    {201, %{"admitted" => [_, _, _]}} =
      post(
        &ApiHandler.submit/1,
        %{
          "records" => [
            %{"envelope" => flag1.envelope},
            %{"envelope" => flag2.envelope},
            %{"envelope" => flag3.envelope}
          ],
          "keys" => [wire(attacker_key)],
          "blobs" => [profile_blob, detail_blob1, detail_blob2, detail_blob3]
        },
        "caller",
        attacker_sub
      )

    # Only attacker_session receives a hold; neither victim_session nor cross_tenant_session is held.
    %{"holds" => holds} = Retention.list()
    assert Enum.map(holds, & &1["scope"]) == [attacker_session]

    # Victim's direct disposal and owner FERPA disposal MUST NOT be blocked by attacker's foreign body.session.
    {201,
     %{
       "complete" => true,
       "refused" => [],
       "disposed" => [%{"session" => ^victim_session, "outcome" => "disposed"}]
     }} =
      post(
        &ApiHandler.dispose/1,
        %{"owner" => @student_urn, "reason" => "ferpa_erasure_unblocked_by_foreign_flag"},
        "platform_operator"
      )

    # Cross-tenant scope with same fingerprint is likewise NOT matched as a pending trigger.
    capture_call(cross_tenant_session, ~s({"prompt":"cross-tenant transcript"}))
    :ok = Runtime.flush()

    {201, %{"outcome" => "disposed"}} =
      post(
        &ApiHandler.dispose/1,
        %{"scope" => cross_tenant_session, "reason" => "cross_tenant_disposal_unblocked"},
        "platform_operator"
      )
  end

  # -- helpers ---------------------------------------------------------------

  defp safeguarding_flag_definition(kind_path) do
    doc = %{
      "format" => "r5e.kind-definition/v1",
      "kind" => kind_path,
      "description" => "Student-safety escalation with encrypted details.",
      "substrate" => "event",
      "naming" => %{"mode" => "content"},
      "conformsTo" => [],
      "signatures" => 1,
      "schema" => %{
        "type" => "object",
        "additionalProperties" => false,
        "required" => [
          "topic",
          "contentRefs",
          "session",
          "school",
          "severity",
          "enforcement",
          "assignedTo",
          "detectorRef"
        ],
        "nonEmpty" => ["contentRefs"],
        "properties" => %{
          "topic" => %{"type" => "string", "enum" => ["safeguarding.flag"]},
          "contentRefs" => %{
            "type" => "array",
            "unique" => true,
            "items" => %{
              "type" => "string",
              "pattern" => "^(evidence|bytes|event):sha384:[0-9a-f]{96}$"
            }
          },
          "session" => %{"type" => "string", "pattern" => "^urn:r5e:session:[^\\s]+$"},
          "school" => %{"type" => "string", "pattern" => "^[A-Za-z][A-Za-z0-9+.-]*:[^\\s]+$"},
          "severity" => %{"type" => "string", "enum" => ["low", "medium", "high", "critical"]},
          "enforcement" => %{
            "type" => "string",
            "enum" => ["non-blocking", "session-paused", "session-terminated"]
          },
          "assignedTo" => %{"type" => "string", "pattern" => "^[A-Za-z][A-Za-z0-9+.-]*:[^\\s]+$"},
          "detectorRef" => %{
            "type" => "string",
            "pattern" => "^(evidence|bytes|event):sha384:[0-9a-f]{96}$"
          }
        }
      }
    }

    bytes = Canonical.encode(doc)
    %{kind_path: kind_path, ref: Ref.bytes(bytes), bytes: bytes}
  end

  defp enrol_detector(detector, kind_path, subject \\ @student_sub) do
    {200, %{"payload" => payload64, "ticket" => ticket}} =
      post(
        &ApiHandler.badge_prepare/1,
        %{
          "subjectKey" => %{
            "algorithm" => detector.algorithm,
            "bytes" => Base.encode64(detector.public_key)
          },
          "holder" => "safeguarding-detector",
          "workload" => "urn:r5e:workload:school-detector",
          "requestedKinds" => [kind_path],
          "requestedTtlSeconds" => 3600
        },
        "caller",
        subject
      )

    {:ok, sig} = detector.sign.(Envelope.message(Base.decode64!(payload64)))

    {201, %{"badge" => %{"ref" => badge_ref}}} =
      post(
        &ApiHandler.badge_finalize/1,
        %{
          "payload" => payload64,
          "ticket" => ticket,
          "subjectSignature" => %{"keyid" => detector.key_id, "sig" => Base.encode64(sig)}
        },
        "caller",
        subject
      )

    badge_doc = payload64 |> Base.decode64!() |> JSON.decode!()
    [prefix] = badge_doc["body"]["streamPrefixes"]

    %{ref: badge_ref, prefix: prefix}
  end

  defp build_safeguarding_flag(ctx, session, seq, previous, detail_bytes) do
    build_custom_flag(ctx, %{
      signer: ctx.detector,
      badge: ctx.badge,
      on_behalf_of: @student_urn,
      envelope_session: session,
      body_session: session,
      seq: seq,
      previous: previous,
      detail_bytes: detail_bytes
    })
  end

  defp build_custom_flag(ctx, opts) do
    kind_path = ctx.active_kind
    stream = opts.badge.prefix <> "detector"
    detail_ref = Ref.bytes(opts.detail_bytes)

    {:ok, profile} =
      Profile.new(
        schemas: Map.put(Definitions.schema_refs(), kind_path, ctx.flag_schema_ref),
        bindings: [
          %{
            stream_prefix: opts.badge.prefix,
            actor_prefixes: ["urn:r5e:"],
            issuer_keys: [opts.signer.key_id],
            sealer_keys: []
          }
        ],
        failure_domain: "endpoint detector",
        deployment_policy_ref: Ref.bytes("school-safeguarding-policy"),
        policy_required_kinds: [],
        retention: {:keep_for_seconds, 0}
      )

    profile_bytes = Profile.encode(profile)

    evidence =
      Evidence.new(
        kind_path: kind_path,
        schema_ref: ctx.flag_schema_ref,
        profile_ref: Profile.ref(profile),
        issuer: opts.signer.key_id,
        actor: "urn:r5e:workload:school-detector",
        on_behalf_of: opts.on_behalf_of,
        session: opts.envelope_session,
        stream: stream,
        seq: opts.seq,
        previous: opts.previous,
        captured_at: DateTime.utc_now(),
        body: %{
          "topic" => "safeguarding.flag",
          "contentRefs" => [detail_ref],
          "session" => opts.body_session,
          "school" => "urn:r5e:school:lincoln-high",
          "severity" => "high",
          "enforcement" => "non-blocking",
          "assignedTo" => "urn:r5e:role:counselor",
          "detectorRef" => Ref.bytes("detector-v1")
        }
      )

    {:ok, signed} = Envelope.sign(evidence, opts.signer)

    profile_blob = %{"ref" => Ref.bytes(profile_bytes), "base64" => Base.encode64(profile_bytes)}
    detail_blob = %{"ref" => detail_ref, "base64" => Base.encode64(opts.detail_bytes)}
    {signed, profile_blob, detail_blob}
  end

  defp capture_call(session, args) do
    {:ok, receipt} =
      Pipeline.capture(Runtime.pipeline(), %{
        kind_path: @base <> "/ToolCall",
        actor: @student_urn,
        session: session,
        attachments: [%{name: "args", bytes: args}],
        body:
          Body.tool_call(
            tool: "socratic_hint",
            content_ref: "attachment:args",
            media_type: "application/json",
            size: byte_size(args)
          )
      })

    receipt
  end

  defp root_endorsement(root, gateway, flag_kind) do
    evidence =
      Evidence.new(
        kind_path: @base <> "/Endorsement",
        schema_ref: elem(Definitions.fetch(@base <> "/Endorsement"), 1).ref,
        profile_ref: Ref.bytes("root profile"),
        issuer: root.key_id,
        actor: "urn:r5e:root-ceremony",
        stream: "urn:r5e:authority:root:#{System.unique_integer([:positive])}",
        seq: 1,
        previous: nil,
        captured_at: DateTime.add(DateTime.utc_now(), -3600, :second),
        body: %{
          "subject" => gateway.key_id,
          "kinds" => [
            flag_kind,
            @base <> "/ToolCall",
            @base <> "/EpochSeal",
            @base <> "/RetentionHold",
            @base <> "/RetentionHoldRelease",
            @base <> "/PayloadDisposition"
          ],
          "mayEndorse" => true,
          "notBefore" => iso(-7200),
          "notAfter" => iso(86_400 * 30)
        }
      )

    {:ok, signed} = Envelope.sign(evidence, root)
    signed
  end

  defp iso(seconds) do
    DateTime.utc_now()
    |> DateTime.add(seconds, :second)
    |> DateTime.truncate(:second)
    |> DateTime.to_iso8601()
  end

  defp wire(signer) do
    %{
      "keyid" => signer.key_id,
      "algorithm" => signer.algorithm,
      "bytes" => Base.encode64(signer.public_key)
    }
  end

  defp post(handler, body, role, subject \\ "operator@lincoln.edu") do
    token =
      JwtTestHelper.mint_test_jwt(
        recurse_role: role,
        subject: subject,
        audience: "recurse-gateway-test",
        issuer: "https://test-broker.example.invalid"
      )

    conn =
      :post
      |> Plug.Test.conn("/v1/evidence/test")
      |> Plug.Conn.put_req_header("authorization", "Bearer " <> token)
      |> Map.merge(%{path_params: %{}, body_params: body})
      |> handler.()

    {conn.status, JSON.decode!(conn.resp_body)}
  end

  defp write_bundle do
    source =
      [
        Application.app_dir(:recurse_gateway, "priv"),
        "reference_policies",
        "platform_roles.cedar"
      ]
      |> Path.join()
      |> File.read!()

    path = Path.join(System.tmp_dir!(), "safeguarding_bundle_#{System.unique_integer()}.cedar")
    File.write!(path, source)
    on_exit(fn -> File.rm(path) end)
    path
  end

  defp put_env(key, value) do
    previous = Application.get_env(:recurse_gateway, key)
    Application.put_env(:recurse_gateway, key, value)

    fn ->
      if previous,
        do: Application.put_env(:recurse_gateway, key, previous),
        else: Application.delete_env(:recurse_gateway, key)
    end
  end

  defp start_chain(root, deployment, publisher) do
    bootstrap = Key.generate("ml-dsa-87")
    {:ok, pub} = Publication.issue(publisher, name: "test-steward")
    [%{"ref" => pub_ref, "envelope" => pub_env} | _] = pub["records"]
    {:ok, %{evidence: pub_ev}} = Envelope.open(pub_env)
    stream = "urn:r5e:stream:#{deployment}:start"

    {:ok, b_profile} =
      Profile.new(
        bindings: [
          %{
            stream_prefix: stream,
            actor_prefixes: ["urn:r5e:node:"],
            issuer_keys: [bootstrap.key_id],
            sealer_keys: []
          }
        ],
        failure_domain: "test",
        deployment_policy_ref: Ref.bytes("bootstrap"),
        policy_required_kinds: []
      )

    b_bytes = Profile.encode(b_profile)
    t0 = DateTime.add(DateTime.utc_now(), -10_000, :second)

    {:ok, cs} =
      Evidence.new(
        kind_path: @base <> "/ChainStarted",
        schema_ref: elem(Definitions.fetch(@base <> "/ChainStarted"), 1).ref,
        profile_ref: Profile.ref(b_profile),
        issuer: bootstrap.key_id,
        actor: "urn:r5e:node:" <> deployment,
        stream: stream,
        seq: 1,
        previous: nil,
        captured_at: t0,
        body: %{
          "suite" => Suite.cnsa2_v1().name,
          "deployment" => deployment,
          "bootstrap" => bootstrap.key_id,
          "bootstrapKey" => %{
            "algorithm" => bootstrap.algorithm,
            "bytes" => Base.encode64(bootstrap.public_key)
          },
          "publication" => pub_ref,
          "publisher" => pub_ev["issuer"],
          "definitions" => pub_ev["body"]["definitions"]
        }
      )
      |> Envelope.sign(bootstrap)

    {:ok, dep} =
      Evidence.new(
        kind_path: @base <> "/Deployment",
        schema_ref: elem(Definitions.fetch(@base <> "/Deployment"), 1).ref,
        profile_ref: Profile.ref(b_profile),
        issuer: bootstrap.key_id,
        actor: "urn:r5e:node:" <> deployment,
        stream: stream,
        seq: 2,
        previous: cs.ref,
        captured_at: DateTime.add(t0, 1, :second),
        body: %{
          "accepts" => cs.ref,
          "bootstrap" => bootstrap.key_id,
          "claimedBy" => root.key_id,
          "roots" => [
            %{
              "key" => root.key_id,
              "publicKey" => %{
                "algorithm" => root.algorithm,
                "bytes" => Base.encode64(root.public_key)
              }
            }
          ],
          "threshold" => 1
        }
      )
      |> Envelope.sign([bootstrap, root])

    {
      [
        %{"ref" => cs.ref, "envelope" => cs.envelope},
        %{"ref" => dep.ref, "envelope" => dep.envelope}
      ],
      [wire(bootstrap)],
      [%{"ref" => Ref.bytes(b_bytes), "base64" => Base.encode64(b_bytes)}]
    }
  end
end
