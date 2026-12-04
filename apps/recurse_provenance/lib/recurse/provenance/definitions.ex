defmodule Recurse.Provenance.Definitions do
  @moduledoc """
  The installed base definitions of `provenance.r5e.io/v2`, and the check
  of a record's body against the definition it cites.

  ## What a record cites

  A record's `schemaRef` is the content reference of one **definition
  document**: the complete definition of one kind, with every ancestor,
  override and shared type already applied. Nothing has to be resolved
  to read it, so checking a body needs a small validator and no
  knowledge of inheritance. Each kind has its own document and its own
  reference.

      {"format": "r5e.kind-definition/v1",
       "kind": "provenance.r5e.io/v2/ToolCall",
       "description": "…",
       "substrate": "artifact",
       "naming": {…}, "signatures": 1, "requiresAuthority": false,
       "schema": {…the whole shape of the body…},
       "extends": "bytes:sha256:…",
       "conformsTo": ["bytes:sha256:…"]}

  `extends` is the reference of the parent kind's document, and
  `conformsTo` lists the documents of every ancestor whose guarantees
  this kind still keeps, so "is this an Artifact" is a lookup.

  ## How it is written

  Nobody writes those documents by hand. Kinds are authored in packages
  in the definition grammar (`Recurse.Provenance.Grammar`), where a kind
  states only what it adds to its parent; the packages live in
  `priv/definitions`. `expand/1` turns a compiled set of packages into
  the documents. A document does not name the package it came from, so
  adding or changing one kind never changes another kind's reference.

  The base packages are compiled and expanded once per VM, on first use.
  A document beyond the base set (an extension kind) is read from bytes
  the caller supplies and used only if they hash to the cited reference.

  The schemas for the envelope, the signed wrapper, a capture profile,
  an epoch manifest and an export bundle are fixed parts of the wire
  format, not kind definitions, and remain JSON Schema documents here.
  """

  alias Recurse.Provenance.{Grammar, Key, Ref, Schema, Suite}
  alias Recurse.Provenance.Grammar.{Compiler, Validate}
  alias Recurse.Provenance.Grammar.Schema, as: GrammarSchema
  alias RecurseVerify.Canonical

  @api_version "provenance.r5e.io/v2"
  @kinds ~w[ModelCall ModelResponse ToolCall ToolResult PolicyDecision SessionOpened
            SessionClosed Observation PublishedView EpochSeal Checkpoint RetentionHold
            RetentionHoldRelease PayloadDisposition Disclosure Verification
            DefinitionPublished Principal Endorsement Badge Succession Revocation
            ChainStarted Deployment RootsChanged RootChangeApproval]
  @recorder_only ~w[EpochSeal Checkpoint]
  @document_format "r5e.kind-definition/v1"

  @chain_started_kind "provenance.r5e.io/v2/ChainStarted"
  @deployment_kind "provenance.r5e.io/v2/Deployment"
  @roots_changed_kind "provenance.r5e.io/v2/RootsChanged"
  @root_change_approval_kind "provenance.r5e.io/v2/RootChangeApproval"
  @endorsement_kind "provenance.r5e.io/v2/Endorsement"
  @revocation_kind "provenance.r5e.io/v2/Revocation"
  @succession_kind "provenance.r5e.io/v2/Succession"
  @badge_kind "provenance.r5e.io/v2/Badge"
  @principal_kind "provenance.r5e.io/v2/Principal"
  @epoch_seal_kind "provenance.r5e.io/v2/EpochSeal"
  @checkpoint_kind "provenance.r5e.io/v2/Checkpoint"
  @definition_published_kind "provenance.r5e.io/v2/DefinitionPublished"
  @retention_hold_release_kind "provenance.r5e.io/v2/RetentionHoldRelease"

  @core_11_kinds MapSet.new([
                   @chain_started_kind,
                   @deployment_kind,
                   @roots_changed_kind,
                   @root_change_approval_kind,
                   @endorsement_kind,
                   @revocation_kind,
                   @succession_kind,
                   @badge_kind,
                   @epoch_seal_kind,
                   @checkpoint_kind,
                   @definition_published_kind
                 ])

  @legacy_v2_sha256_base_refs %{
    "core.r5e.io/v1/Artifact" =>
      "bytes:sha256:c0245e19bae4ad88907b86a9b714fb5b1d2359b600c6409a676c199d643e4dd4",
    "core.r5e.io/v1/KindDefinition" =>
      "bytes:sha256:c3d3d2feea558830c84b144179bce1ec045011b417e5d80548fd06e801ed3be4",
    @badge_kind =>
      "bytes:sha256:47de1ec5b6251304b14c43433b8208035a40733bfa8daeeb5ca00ba08c08df5f",
    @chain_started_kind =>
      "bytes:sha256:8a2095f031e761d5dd606fdea9f1d6a5e4ca4c46860c621c2d7a51f3f3c3feb5",
    @checkpoint_kind =>
      "bytes:sha256:9b8cb0bd2245e80fee471a9fdc1083affd78cad61aaffd3b4a1a238745f8d820",
    @definition_published_kind =>
      "bytes:sha256:3e83debc49b46aa26838559d0f33ba0fd225d305b792a20666f05716e0b209c9",
    @deployment_kind =>
      "bytes:sha256:f1f731b69ef1b43e56f7818ec19f0ba241dcb13e329810b28d5f726da4d11915",
    "provenance.r5e.io/v2/Disclosure" =>
      "bytes:sha256:b6941f90f798d87a63ad1a22520f1e836b7ea69980cecafbe729378740928e68",
    @endorsement_kind =>
      "bytes:sha256:db4c300394eb395309caf0a23fee82eb78486685e52c18ecad47a33ff03ca0b9",
    @epoch_seal_kind =>
      "bytes:sha256:b0867d96e6bc35395dc0d78b8514cefe051d986a0f53f843d040918db4a5a5ad",
    "provenance.r5e.io/v2/ModelCall" =>
      "bytes:sha256:5b53d5dfadc42ed6c16fbd8cb1ac8759194240a67639abf2851032e3b44bd93c",
    "provenance.r5e.io/v2/ModelResponse" =>
      "bytes:sha256:147086a8b72c753bbe3c89bf63f3d3796a3b82221fa6165fea861d3a81f4af29",
    "provenance.r5e.io/v2/Observation" =>
      "bytes:sha256:382a10f48f2dd4f202b00c13459bce02bf243177e9f9ea1cfe14272b6542b157",
    "provenance.r5e.io/v2/PayloadDisposition" =>
      "bytes:sha256:6c3afdfa4e5adb47188e5027ed671830a0e399e17705d97653e40cd5a637cce5",
    "provenance.r5e.io/v2/PolicyDecision" =>
      "bytes:sha256:06fa7e3e4188200a1ee7668c544954cdad1e98f0a483e55b0b896d5a4f537ebf",
    @principal_kind =>
      "bytes:sha256:1c7539a0ae25c2bc1b9175a5a933d2d26122e588d8a210caa6ea6777d9996a01",
    "provenance.r5e.io/v2/PublishedView" =>
      "bytes:sha256:fd0f5356c43c275c61045d537b6b201fea38a154501eab3ec875a2190a0127fd",
    "provenance.r5e.io/v2/RetentionHold" =>
      "bytes:sha256:37d3d08f778c42f62685938e82cf2f0a3d185e574777ac1a83f6a12191c3443c",
    @retention_hold_release_kind =>
      "bytes:sha256:44e73b344f8c8b70ac5b73873c72dc9a0b35b7da6b2c841f870c3b093d145862",
    @revocation_kind =>
      "bytes:sha256:04a0eb543161e1d7d45e08e6f838bad52002aa3345a95aa6a19963055311d524",
    @root_change_approval_kind =>
      "bytes:sha256:413277956c0e8e5ffa475a8c74abda264b4537653de2fcea93b3cb37ac4bc8db",
    @roots_changed_kind =>
      "bytes:sha256:44f32d8799989c7d8eb8afd734a59d8cd186c2b83ccec241d5dbb1eff3a11d98",
    "provenance.r5e.io/v2/SessionClosed" =>
      "bytes:sha256:5feb99a5d12b59e513b61c81b377f215d1b1ad57e939ec159c654894e5f973b7",
    "provenance.r5e.io/v2/SessionOpened" =>
      "bytes:sha256:6d75de43a06d6e425759ef692b9bd5665e72c91ed5b2c2d7b4cb7df6048b4615",
    @succession_kind =>
      "bytes:sha256:f21f17796139f30c78601ac2b6c21b0549455752b3892b17de1c86512b3348a3",
    "provenance.r5e.io/v2/ToolCall" =>
      "bytes:sha256:753c8b79b6ace378f9bc6b899564881c48cbef6c048608a37b1c6f7e4246c975",
    "provenance.r5e.io/v2/ToolResult" =>
      "bytes:sha256:837142723e7ba7e5195fd8ca23352d7cccfc83374d872c4bbae9fb76f3c271a7",
    "provenance.r5e.io/v2/Verification" =>
      "bytes:sha256:c6f76239086b22fe24cd6a311de6a45c17c2bdda4fd68a9d505bf31f92257cb2"
  }
  @legacy_v2_sha256_base_ref_set MapSet.new(Map.values(@legacy_v2_sha256_base_refs))

  @packages_dir Path.expand("../../../priv/definitions", __DIR__)
  @package_files ~w[r5e.core.huml r5e.provenance.huml]
  for file <- @package_files, do: @external_resource(Path.join(@packages_dir, file))
  @package_sources Enum.map(@package_files, &{&1, File.read!(Path.join(@packages_dir, &1))})

  @dir Path.expand("../../../priv/schemas", __DIR__)
  @files ~w[common bodies capture-profile epoch-manifest export signed-evidence evidence-envelope]

  for file <- @files, do: @external_resource(Path.join(@dir, file <> ".schema.json"))

  @sources Map.new(@files, fn file ->
             name = file <> ".schema.json"
             {name, @dir |> Path.join(name) |> File.read!() |> JSON.decode!()}
           end)

  bundle! = fn entry ->
    {:ok, doc} = Schema.bundle(entry, @sources)
    :ok = Schema.check(doc)
    doc
  end

  @envelope bundle!.("evidence-envelope.schema.json")
  @signed bundle!.("signed-evidence.schema.json")
  @profile bundle!.("capture-profile.schema.json")
  @manifest bundle!.("epoch-manifest.schema.json")
  @export bundle!.("export.schema.json")

  @typedoc "A function that returns the bytes behind a `bytes:` reference."
  @type fetch_bytes :: (Ref.t() -> {:ok, binary()} | :error)

  @typedoc "One rule a body breaks: where, and a fixed word for which rule."
  @type violation :: %{path: String.t(), code: String.t()}

  @doc "The base API group and version."
  @spec api_version() :: String.t()
  def api_version, do: @api_version

  @doc "`<apiVersion>/<kind>`, the name of a definition."
  @spec kind_path(String.t(), String.t()) :: String.t()
  def kind_path(api_version, kind), do: api_version <> "/" <> kind

  @doc "The base kind names."
  @spec kinds() :: [String.t()]
  def kinds, do: @kinds

  @doc "Whether a base kind may only be issued by the recorder itself."
  @spec recorder_only?(String.t()) :: boolean()
  def recorder_only?(kind_path),
    do: kind_path in Enum.map(@recorder_only, &(@api_version <> "/" <> &1))

  @doc "The compiled base packages. Compiled on first use and kept."
  @spec compiled() :: Grammar.compiled()
  def compiled, do: base().compiled

  @doc """
  The definition document of every kind in the base packages, Core's
  included: kind path, exact bytes and reference. A deployment holds
  these so an export can carry the ones its records cite.
  """
  @spec documents() :: [%{kind_path: String.t(), ref: Ref.t(), bytes: binary()}]
  def documents do
    for {path, %{ref: ref, bytes: bytes}} <- Enum.sort(base().documents),
        do: %{kind_path: path, ref: ref, bytes: bytes}
  end

  @doc """
  The manifests of the authored base packages, Core first. These are
  what a publication names; no record cites them.
  """
  @spec manifests() :: [%{package: String.t(), ref: Ref.t(), bytes: binary()}]
  def manifests, do: base().manifests

  @doc "The kind-path to `schemaRef` map a capture profile carries."
  @spec schema_refs() :: %{String.t() => Ref.t()}
  def schema_refs do
    documents = base().documents
    Map.new(@kinds, &{@api_version <> "/" <> &1, documents[@api_version <> "/" <> &1].ref})
  end

  @doc "The definition of a base-package kind: its `schemaRef`, bytes and document."
  @spec fetch(String.t()) :: {:ok, %{ref: Ref.t(), bytes: binary(), document: map()}} | :error
  def fetch(kind_path) do
    case base().documents do
      %{^kind_path => %{ref: ref, bytes: bytes, document: document}} ->
        {:ok, %{ref: ref, bytes: bytes, document: document}}

      _ ->
        :error
    end
  end

  @doc "Whether `kind_path` belongs to the frozen `core.r5e.io/*` or `provenance.r5e.io/*` namespace."
  @spec pinned_core_namespace?(term()) :: boolean()
  def pinned_core_namespace?(kind_path) when is_binary(kind_path) do
    String.starts_with?(kind_path, "core.r5e.io/") or
      String.starts_with?(kind_path, "provenance.r5e.io/")
  end

  def pinned_core_namespace?(_other), do: false

  @doc "The frozen base `schemaRef` for `kind_path` under `suite`, or `nil` if not a base kind."
  @spec base_ref(String.t(), Suite.t()) :: Ref.t() | nil
  def base_ref(kind_path, suite \\ Suite.default()) do
    suite = Suite.resolve(suite)

    if suite.enforce_pq_quorum? do
      case base().documents do
        %{^kind_path => %{ref: ref}} -> ref
        _ -> nil
      end
    else
      Map.get(@legacy_v2_sha256_base_refs, kind_path)
    end
  end

  @doc "Whether `ref` is the reference of a base definition document under `suite`."
  @spec base_document?(Ref.t(), Suite.t()) :: boolean()
  def base_document?(ref, suite \\ Suite.default()) do
    suite = Suite.resolve(suite)

    if suite.enforce_pq_quorum? do
      is_map_key(base().by_ref, ref)
    else
      MapSet.member?(@legacy_v2_sha256_base_ref_set, ref)
    end
  end

  @doc """
  Turn compiled packages into definition documents, one per kind.
  Returns each kind path with its document, the document's canonical
  bytes and their reference.
  """
  @spec expand(Grammar.compiled()) ::
          %{String.t() => %{ref: Ref.t(), bytes: binary(), document: map()}}
  def expand(%Compiler{compiled: kinds}) do
    Enum.reduce(Map.keys(kinds), %{}, &expand_kind(&1, kinds, &2))
  end

  # A kind's document names its ancestors' documents by reference, so
  # ancestors are expanded first.
  defp expand_kind(path, _kinds, done) when is_map_key(done, path), do: done

  defp expand_kind(path, kinds, done) do
    kind = Map.fetch!(kinds, path)
    ancestors = kind |> Compiler.Kind.conforms_to_paths() |> MapSet.delete(path) |> Enum.to_list()
    parents = if kind.extends, do: [kind.extends | ancestors], else: ancestors

    # A kind made under a meta-kind names that meta-kind's document too.
    meta =
      if kind.defined_by not in [nil, Compiler.root_definition_kind(), path], do: kind.defined_by

    done = Enum.reduce(parents ++ List.wrap(meta), done, &expand_kind(&1, kinds, &2))

    document =
      %{
        "format" => @document_format,
        "kind" => path,
        "description" => kind.authored["description"],
        "substrate" => kind.substrate,
        "naming" => kind.effective_naming,
        "signatures" => kind.effective_signatures,
        "requiresAuthority" => kind.effective_requires_authority,
        "schema" => kind.effective_schema,
        "conformsTo" => ancestors |> Enum.map(&done[&1].ref) |> Enum.sort()
      }
      |> put_present("extends", kind.extends && done[kind.extends].ref)
      |> put_present("terminal", kind.effective_terminal)
      # What makes a kind one "of a sort": the meta-kind it was made
      # under, by the hash of that meta-kind's own document; the fields
      # the meta-kind asked it to declare; and, on a meta-kind, the rules
      # it lays on kinds made under it. Present only when there is
      # something to say, so a kind with none of these has the same
      # document it always had.
      |> put_present("definedBy", meta && done[meta].ref)
      |> put_present("predicates", non_empty(kind.effective_predicates))
      |> then(&Map.merge(Compiler.metakind_fields(kind), &1))

    bytes = Canonical.encode(document)
    Map.put(done, path, %{ref: Ref.bytes(bytes), bytes: bytes, document: document})
  end

  defp non_empty([_ | _] = list), do: list
  defp non_empty(_none), do: nil

  defp put_present(map, _key, nil), do: map
  defp put_present(map, key, value), do: Map.put(map, key, value)

  @doc """
  Check `body` against the definition document `schema_ref` names, as a
  record of kind `kind_path`.

    * `:ok` — the body has the declared shape
    * `{:error, violations}` — it does not; every broken rule is listed
    * `{:error, :definition_is_for_another_kind}` — the document defines
      a different kind
    * `{:error, :signature_count_differs}` — the record does not carry
      exactly as many signatures as the document's `signatures`
    * `{:error, :invalid_definition}` — the supplied bytes matched `schema_ref`
      but are not a structurally valid, coherent kind definition document
    * `:unavailable` — the document is neither a base one nor returned
      by `fetch_bytes`, or uses an unknown future schema keyword this build
      cannot enforce
  """
  @spec check(String.t(), Ref.t(), term(), fetch_bytes(), [String.t()] | nil, keyword()) ::
          :ok
          | {:error,
             [violation()]
             | :core_definition_mismatch
             | :definition_is_for_another_kind
             | :invalid_definition
             | :signature_count_differs
             | :algorithm_not_allowed_for_role
             | :body_does_not_match_definition}
          | :unavailable
  def check(
        kind_path,
        schema_ref,
        body,
        fetch_bytes \\ fn _ref -> :error end,
        signers \\ nil,
        opts \\ []
      ) do
    suite = Suite.resolve(Keyword.get(opts, :suite))
    evidence = Keyword.get(opts, :evidence)
    core_ns? = pinned_core_namespace?(kind_path)

    with :ok <- check_pinned_core_ref(core_ns?, kind_path, schema_ref, suite),
         {:ok, loaded_kind, %{plan: plan, signatures: count}} <-
           load(schema_ref, fetch_bytes, suite, core_ns?) do
      exempt_prop =
        if loaded_kind == @checkpoint_kind and kind_path == @checkpoint_kind,
          do: "crossSuiteCitations",
          else: nil

      cond do
        loaded_kind != kind_path ->
          {:error, :definition_is_for_another_kind}

        is_list(signers) and
            (not sig_count_ok?(kind_path, body, signers, count, suite) or
               not core_sig_count_ok?(kind_path, body, signers, suite)) ->
          {:error, :signature_count_differs}

        true ->
          case Validate.validate(plan, body,
                 signers: signers,
                 suite: suite,
                 exempt_citation_array_prop: exempt_prop
               ) do
            {:error, _} = error ->
              error

            :ok ->
              cond do
                is_list(signers) and evidence != nil and
                    not core_signer_bindings_ok?(kind_path, evidence, body, signers, suite) ->
                  {:error, :body_does_not_match_definition}

                suite.enforce_pq_quorum? and is_map(body) ->
                  case body_role_algorithm_error(kind_path, body, suite) do
                    nil -> :ok
                    err -> {:error, err}
                  end

                true ->
                  :ok
              end
          end
      end
    end
  end

  defp check_pinned_core_ref(false, _kind_path, _schema_ref, _suite), do: :ok

  defp check_pinned_core_ref(true, kind_path, schema_ref, suite) do
    case base_ref(kind_path, suite) do
      ^schema_ref when is_binary(schema_ref) -> :ok
      _ -> {:error, :core_definition_mismatch}
    end
  end

  defp sig_count_ok?(kind_path, body, signers, _declared_count, %Suite{enforce_r1_quorum?: true})
       when (kind_path == @endorsement_kind and is_map(body) and not is_map_key(body, "parent")) or
              kind_path == @revocation_kind do
    len = length(signers)
    len >= 1 and len <= 16
  end

  defp sig_count_ok?(_kind_path, _body, signers, declared_count, _suite),
    do: length(signers) == declared_count

  @doc "Enforce normative code-level signature count for all Core 11 kinds."
  @spec core_sig_count_ok?(String.t(), term(), [String.t()], Suite.t()) :: boolean()
  def core_sig_count_ok?(kind_path, body, signers, %Suite{} = suite) do
    if not MapSet.member?(@core_11_kinds, kind_path) do
      true
    else
      len = length(signers)

      cond do
        kind_path in [
          @chain_started_kind,
          @roots_changed_kind,
          @epoch_seal_kind,
          @checkpoint_kind,
          @definition_published_kind
        ] ->
          len == 1

        kind_path in [
          @deployment_kind,
          @root_change_approval_kind,
          @succession_kind,
          @badge_kind
        ] ->
          len == 2

        kind_path == @endorsement_kind ->
          if is_map(body) and Map.has_key?(body, "parent") do
            len == 1
          else
            if suite.enforce_r1_quorum?, do: len >= 1 and len <= 16, else: len == 1
          end

        kind_path == @revocation_kind ->
          if suite.enforce_r1_quorum?, do: len >= 1 and len <= 16, else: len == 1

        true ->
          true
      end
    end
  end

  @doc "Enforce normative code-level envelope signer and key-derivation bindings for Core 11 kinds."
  @spec core_signer_bindings_ok?(String.t(), map(), term(), [String.t()], Suite.t()) :: boolean()
  def core_signer_bindings_ok?(kind_path, payload, body, signers, %Suite{} = suite) do
    if not MapSet.member?(@core_11_kinds, kind_path) do
      true
    else
      case signers do
        [s0 | _] when is_map(body) ->
          if s0 != Map.get(payload, "issuer") do
            false
          else
            core_kind_bindings_ok?(kind_path, body, signers, suite)
          end

        _ ->
          false
      end
    end
  end

  defp core_kind_bindings_ok?(@chain_started_kind, body, [s0 | _], suite) do
    body["bootstrap"] == s0 and
      key_obj_derives_id?(body["bootstrapKey"], body["bootstrap"], suite)
  end

  defp core_kind_bindings_ok?(@deployment_kind, body, [s0, s1 | _], suite) do
    roots = body["roots"]

    body["bootstrap"] == s0 and body["claimedBy"] == s1 and is_list(roots) and
      Enum.all?(roots, &(is_map(&1) and key_obj_derives_id?(&1["publicKey"], &1["key"], suite)))
  end

  defp core_kind_bindings_ok?(@roots_changed_kind, body, [s0 | _], suite) do
    roots = body["roots"]

    body["signer"] == s0 and key_obj_derives_id?(body["signerKey"], body["signer"], suite) and
      is_list(roots) and
      Enum.all?(roots, &(is_map(&1) and key_obj_derives_id?(&1["publicKey"], &1["key"], suite)))
  end

  defp core_kind_bindings_ok?(@root_change_approval_kind, body, [s0, s1 | _], suite) do
    body["root"] == s0 and body["custodianKey"] == s1 and
      key_obj_derives_id?(body["custodianPublicKey"], body["custodianKey"], suite)
  end

  defp core_kind_bindings_ok?(@succession_kind, body, [s0, s1 | _], suite) do
    body["predecessor"] == s0 and body["successor"] == s1 and
      key_obj_derives_id?(body["successorKey"], body["successor"], suite)
  end

  defp core_kind_bindings_ok?(@badge_kind, body, [_s0, s1 | _], suite) do
    body["subject"] == s1 and key_obj_derives_id?(body["subjectKey"], body["subject"], suite)
  end

  defp core_kind_bindings_ok?(kind, _body, _signers, _suite)
       when kind in [
              @deployment_kind,
              @root_change_approval_kind,
              @succession_kind,
              @badge_kind
            ],
       do: false

  defp core_kind_bindings_ok?(_kind, _body, _signers, _suite), do: true

  defp key_obj_derives_id?(%{"algorithm" => alg, "bytes" => b64}, expected_kid, suite)
       when is_binary(alg) and is_binary(b64) and is_binary(expected_kid) do
    with {:ok, raw} <- Base.decode64(b64),
         true <- Base.encode64(raw) == b64,
         {:ok, ^expected_kid} <- Key.id(alg, raw, suite) do
      true
    else
      _ -> false
    end
  end

  defp key_obj_derives_id?(_obj, _expected, _suite), do: false

  @doc """
  Check A12 §4.1 non-root body key fields.

  Returns `:body_does_not_match_definition`, `:algorithm_not_allowed_for_role`, or `nil`.
  """
  @spec body_role_algorithm_error(String.t(), map(), Suite.t()) ::
          :body_does_not_match_definition | :algorithm_not_allowed_for_role | nil
  def body_role_algorithm_error(kind_path, body, %Suite{} = suite) when is_map(body) do
    checks = role_checks_for_kind(kind_path, body, suite)

    cond do
      :body_does_not_match_definition in checks -> :body_does_not_match_definition
      :algorithm_not_allowed_for_role in checks -> :algorithm_not_allowed_for_role
      true -> nil
    end
  end

  defp role_checks_for_kind(@chain_started_kind, body, suite) do
    [
      check_non_root_key_id(body["bootstrap"], suite),
      check_non_root_key_obj(body["bootstrapKey"], suite),
      check_non_root_key_id(body["publisher"], suite)
    ]
  end

  defp role_checks_for_kind(@deployment_kind, body, suite) do
    custs =
      for c when is_map(c) <- List.wrap(body["custodians"]),
          Map.has_key?(c, "key"),
          do: check_non_root_key_id(c["key"], suite)

    rks = for rk <- List.wrap(body["recoveryKeys"]), do: check_non_root_key_id(rk, suite)

    [
      check_non_root_key_id(body["bootstrap"], suite),
      check_non_root_key_id(body["claimedBy"], suite)
      | custs ++ rks
    ]
  end

  defp role_checks_for_kind(@roots_changed_kind, body, suite) do
    signer_checks =
      if body["authorization"] == "recovery" do
        [
          check_non_root_key_id(body["signer"], suite),
          check_non_root_key_obj(body["signerKey"], suite)
        ]
      else
        []
      end

    custs =
      for c when is_map(c) <- List.wrap(body["custodians"]),
          Map.has_key?(c, "key"),
          do: check_non_root_key_id(c["key"], suite)

    rks = for rk <- List.wrap(body["recoveryKeys"]), do: check_non_root_key_id(rk, suite)
    signer_checks ++ custs ++ rks
  end

  defp role_checks_for_kind(@root_change_approval_kind, body, suite) do
    root_check =
      case body["root"] do
        root when is_binary(root) ->
          if Key.algorithm_tag(root) in Suite.allowed_algs(suite),
            do: nil,
            else: :body_does_not_match_definition

        _ ->
          nil
      end

    [
      root_check,
      check_non_root_key_id(body["custodianKey"], suite),
      check_non_root_key_obj(body["custodianPublicKey"], suite)
    ]
  end

  defp role_checks_for_kind(@endorsement_kind, body, suite),
    do: [check_non_root_key_id(body["subject"], suite)]

  defp role_checks_for_kind(@badge_kind, body, suite) do
    [
      check_non_root_key_id(body["subject"], suite),
      check_non_root_key_obj(body["subjectKey"], suite)
    ]
  end

  defp role_checks_for_kind(@succession_kind, body, suite) do
    [
      check_non_root_key_id(body["predecessor"], suite),
      check_non_root_key_id(body["successor"], suite),
      check_non_root_key_obj(body["successorKey"], suite)
    ]
  end

  defp role_checks_for_kind(@principal_kind, body, suite) do
    [
      check_non_root_key_id(body["key"], suite),
      check_non_root_key_obj(body["publicKey"], suite)
    ]
  end

  defp role_checks_for_kind(@retention_hold_release_kind, body, suite),
    do: [check_non_root_key_id(body["releasedBy"], suite)]

  defp role_checks_for_kind(_kind, _body, _suite), do: []

  defp check_non_root_key_id(val, suite) when is_binary(val) do
    alg = Key.algorithm_tag(val)

    cond do
      alg not in Suite.allowed_algs(suite) -> :body_does_not_match_definition
      alg not in suite.non_root_algs -> :algorithm_not_allowed_for_role
      true -> nil
    end
  end

  defp check_non_root_key_id(_val, _suite), do: nil

  defp check_non_root_key_obj(%{"algorithm" => alg}, suite) do
    cond do
      alg not in Suite.allowed_algs(suite) -> :body_does_not_match_definition
      alg not in suite.non_root_algs -> :algorithm_not_allowed_for_role
      true -> nil
    end
  end

  defp check_non_root_key_obj(_val, _suite), do: nil

  # -- loading -----------------------------------------------------------

  defp base do
    case :persistent_term.get({__MODULE__, :base}, nil) do
      nil ->
        {:ok, compiled} = Grammar.compile(@package_sources)

        manifests =
          for name <- ["r5e.core", "r5e.provenance"] do
            {:ok, %{bytes: bytes, ref: ref}} = Grammar.manifest(compiled, name)
            %{package: name, ref: ref, bytes: bytes}
          end

        documents = expand(compiled)

        by_ref =
          Map.new(documents, fn {path, %{ref: ref, document: document}} ->
            {ref,
             {path,
              %{plan: Validate.prepare(document["schema"]), signatures: document["signatures"]}}}
          end)

        base = %{compiled: compiled, manifests: manifests, documents: documents, by_ref: by_ref}
        :persistent_term.put({__MODULE__, :base}, base)
        base

      base ->
        base
    end
  end

  defp load(schema_ref, fetch_bytes, suite, core_ns?) do
    case base().by_ref do
      %{^schema_ref => {kind_path, loaded}} ->
        {:ok, kind_path, loaded}

      _ when core_ns? and suite.enforce_pq_quorum? ->
        :unavailable

      _ ->
        # The bytes must be supplied on every call: a kept plan saves
        # the work, it does not stand in for the document.
        with {:ok, bytes} when is_binary(bytes) <- fetch_bytes.(schema_ref),
             true <- Ref.matches?(schema_ref, bytes, suite) do
          prepare_once(schema_ref, bytes)
        else
          _ -> :unavailable
        end
    end
  end

  defp prepare_once(schema_ref, bytes) do
    case :persistent_term.get({__MODULE__, :document, schema_ref}, nil) do
      nil ->
        case parse_and_check_definition(bytes) do
          {:ok, _, _} = loaded ->
            :persistent_term.put({__MODULE__, :document, schema_ref}, loaded)
            loaded

          other ->
            other
        end

      loaded ->
        loaded
    end
  end

  defp parse_and_check_definition(bytes) do
    with {:ok, %{"format" => @document_format, "kind" => kind_path, "schema" => schema} = doc}
         when is_binary(kind_path) and is_map(schema) <- Canonical.decode_json(bytes),
         # Unknown future schema keywords remain :unavailable (forward compat),
         # whereas structurally invalid / incoherent definitions whose bytes
         # hash-match schema_ref fail closed with {:error, :invalid_definition}.
         :ok <- coherent(schema),
         count when is_integer(count) and count >= 1 and count <= 16 <-
           Map.get(doc, "signatures", 1),
         :ok <- GrammarSchema.signer_positions_fit(schema, count) do
      {:ok, kind_path, %{plan: Validate.prepare(schema), signatures: count}}
    else
      :unsupported -> :unavailable
      _ -> {:error, :invalid_definition}
    end
  end

  defp coherent(schema) do
    case GrammarSchema.check_coherence(schema, "$") do
      :ok -> :ok
      {:error, {:unsupported_schema_keys, _, _}} -> :unsupported
      {:error, _} -> :error
    end
  rescue
    _ -> :error
  end

  @doc "Schema for the common Evidence envelope (any kind)."
  def envelope_schema, do: @envelope
  @doc "Schema for the DSSE wrapper."
  def signed_schema, do: @signed
  @doc "Schema for a capture profile."
  def profile_schema, do: @profile
  @doc "Schema for an epoch manifest."
  def manifest_schema, do: @manifest
  @doc "Schema for an export bundle."
  def export_schema, do: @export
end
