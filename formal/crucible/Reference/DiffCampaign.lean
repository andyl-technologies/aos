import Crucible.Campaign
import Crucible.Campaign.Exec
import Crucible.Codec.ContentEnvelope
import Crucible.Core.Trace
import Crucible.Crypto.Blake3
import Crucible.Store.Exec
import Reference.DiffRun
import Reference.Json
import Reference.Run

/-!
# Reference command `"diff-campaign"` and CLI `crucible-model diff-campaign`

Exposes:

1. Vector command `"diff-campaign"` dispatching on `"mode"`:
   * `"campaign_lineage"` — exact canonical encoding & `ContentId` derivation
     for `CampaignLineage` (v1 unguided and v2 with `FormalOracleLineagePin`)
     plus fail-closed `verifyFormalOraclePin`.
   * `"selection"` — exact canonical encoding & `ContentId` derivation for
     `ChoiceValue` / `Selection` and `deriveBranchEdge`.
   * `"finding_candidate"` — exact `FindingSignature` / `FindingReplaySignature`
     cluster keys and two-pass `FindingCandidate` verification.
   * `"hot_fork_continuation"` — hot-fork branch continuation DAG verification
     (`child.parent_state_root_v0 == parent.checkpoint_state_root_v0`).
   * `"fat_thin_tape"` — `Fat == Thin` tape equivalence driving M12's `diffRun`.
   * `"store_closure"` — `StoreGraph` `ContentId::for_bytes` + `CRUCOBJE`
     child-bearing closure and cycle verification.
   * `"exact_manifest"` — `ExactManifest` -> `RamExtent` + `DiskExtent` +
     `DeviceState` extent completeness verification.
   * `"gc_sweep"` — GC reachability sweep soundness verification.
   * `"bundle"` — combined campaign + store bundle verification returning the
     same verdict JSON as the direct CLI.
2. Direct CLI subcommand:
   `crucible-model diff-campaign <MANIFEST_OR_DIR | ->`
   Accepting either a JSON campaign/store bundle file (or `-` stdin) OR a live
   Crucible store directory (scanning `objects/` on disk in either
   `objects/<prefix>/<kind>.<schema>.<digest>` or
   `objects/<kind>/v<schema>/<prefix>/<digest>` layout plus optional `refs/`),
   printing structured JSON verdict and exiting `0` on pass or `1` on any
   fail-closed integrity violation (`2` on CLI usage error).
-/

open Lean
open Crucible.Campaign (FindingKind)
open Crucible.Campaign.Exec
open Crucible.Codec.ContentEnvelope
open Crucible.Core.Digest (ObjectKind)
open Crucible.Core.Trace (TraceChannel)
open Crucible.Crypto.Blake3 (Blake3Digest bytesOfHex? bytesToHex)
open Crucible.Store.Exec

namespace Reference.DiffCampaign

/-! ## JSON Parsing Helpers -/

private def fieldOptObj (j : Json) (key : String) : Option Json :=
  match j.getObjVal? key with
  | .ok Json.null => none
  | .ok v => some v
  | .error _ => none

private def parseU32 (j : Json) (key : String) (default : UInt32 := 0) : UInt32 :=
  UInt32.ofNat (fieldOr Nat j key default.toNat)

private def parseU64 (j : Json) (key : String) (default : UInt64 := 0) : UInt64 :=
  UInt64.ofNat (fieldOr Nat j key default.toNat)

private def parseDigestStr (s : String) (label : String) : Except String Blake3Digest :=
  match Blake3Digest.ofHex? s with
  | some d => .ok d
  | none => .error s!"invalid 32-byte hex digest in '{label}': '{s}'"

private def parseDigestField (j : Json) (key : String) : Except String Blake3Digest := do
  let s ← field String j key
  parseDigestStr s key

private def parseOptDigestField (j : Json) (key : String) : Except String (Option Blake3Digest) := do
  match fieldOpt String j key with
  | none => .ok none
  | some s => .ok (some (← parseDigestStr s key))

/-- Parses either a bare `kind.schema.digest` or a typed `tag@kind.schema.digest`. -/
private def parseContentIdStr (s : String) (label : String) : Except String ContentId :=
  let raw := match s.splitOn "@" with
    | [_, cid] => cid
    | _ => s
  match ContentId.parse? raw with
  | some cid => .ok cid
  | none => .error s!"invalid ContentId in '{label}': '{s}'"

private def parseContentIdField (j : Json) (key : String) : Except String ContentId := do
  let s ← field String j key
  parseContentIdStr s key

private def parseOptContentIdField (j : Json) (key : String) : Except String (Option ContentId) := do
  match fieldOpt String j key with
  | none => .ok none
  | some s => .ok (some (← parseContentIdStr s key))

private def parseTraceChannelStr (s : String) : Except String TraceChannel :=
  let normalized := s.replace "-" "_"
  match TraceChannel.ofName? normalized with
  | some ch => .ok ch
  | none => .error s!"unknown trace channel '{s}'"

private def parseDedupModeStr (s : String) : Except String AbstractDedupMode :=
  match AbstractDedupMode.fromStr? s with
  | some m => .ok m
  | none => .error s!"unknown dedup mode '{s}'"

private def parseOraclePin (j : Json) : Except String FormalOracleLineagePin := do
  let digest ← field String j "oracle_digest"
  let reqs ← (items j "required_channels").mapM fun rj => do
    let ch ← parseTraceChannelStr (← field String rj "channel")
    let minBytes := parseU32 rj "min_payload_bytes" 0
    .ok { channel := ch, minPayloadBytes := minBytes }
  let dedupMode ← parseDedupModeStr (fieldOr String j "dedup_mode" "soft")
  .ok { oracleDigest := digest, requiredChannels := reqs, dedupMode }

private def parseProtocolVersions (j : Json) : Except String (List (String × UInt32)) := do
  match j.getObjVal? "protocol_versions" with
  | .error _ => .ok []
  | .ok (.arr arr) =>
    arr.toList.mapM fun ej => do
      let k ← field String ej "component"
      let v := parseU32 ej "version" 0
      .ok (k, v)
  | .ok (.obj m) =>
    let pairs := m.foldl (fun (acc : Array (String × Json)) k v => acc.push (k, v)) #[]
    pairs.toList.mapM fun (k, vj) => do
      match vj.getNat? with
      | .ok n => .ok (k, UInt32.ofNat n)
      | .error _ => .error s!"protocol_versions['{k}'] must be a non-negative integer"
  | .ok _ => .error "protocol_versions must be an object or array"

private def parseCampaignLineage (j : Json) : Except String CampaignLineage := do
  let scenario ← parseDigestField j "scenario"
  let scenarioContent ← parseContentIdField j "scenario_content"
  let genesis ← parseDigestField j "genesis"
  let genesisContent ← parseContentIdField j "genesis_content"
  let crucibleVersion ← field String j "crucible_version"
  let qemuBuild ← field String j "qemu_build"
  let protocolVersions ← parseProtocolVersions j
  let scenarioSchema := parseU32 j "scenario_schema" 0
  let exactClosureSchema := parseU32 j "exact_closure_schema" 0
  let formalOracle ← match fieldOptObj j "formal_oracle" with
    | some pj => .ok (some (← parseOraclePin pj))
    | none => .ok none
  .ok
    { scenario, scenarioContent, genesis, genesisContent,
      crucibleVersion, qemuBuild, protocolVersions,
      scenarioSchema, exactClosureSchema, formalOracle }

private partial def parseChoiceValue (j : Json) : Except String ChoiceValue := do
  let kind ← field String j "kind"
  match kind with
  | "boolean" => .ok (.boolean (flag j "value"))
  | "discrete" => .ok (.discrete (← parseDigestField j "alternative_id"))
  | "integer" =>
    let signed := flag j "signed"
    if signed then
      let v ← field Int j "value"
      .ok (.integer (.signed v))
    else
      .ok (.integer (.unsigned (parseU64 j "value" 0)))
  | "group" =>
    let gid ← parseContentIdField j "group_id"
    let members ← (items j "members").mapM fun mj => do
      let sid ← parseContentIdField mj "selectable_id"
      let vj ← match mj.getObjVal? "value" with
        | .ok v => .ok v
        | .error _ => .error "missing 'value' in group member"
      let val ← parseChoiceValue vj
      .ok (sid, val)
    .ok (.group gid members)
  | _ => .error s!"unknown ChoiceValue kind '{kind}'"

private def parseSelectionOrigin (j : Json) : Except String SelectionOrigin := do
  let kind ← field String j "kind"
  match kind with
  | "default" => .ok .default
  | "model_sample" =>
    let model ← parseDigestField j "model"
    let stream ← parseDigestField j "stream"
    let draw := parseU64 j "draw" 0
    .ok (.modelSample { model, stream, draw })
  | "campaign_branch" =>
    let bp ← parseDigestField j "branch_point"
    let edge ← parseDigestField j "edge"
    .ok (.campaignBranch bp edge)
  | "locked_replay" => .ok .lockedReplay
  | _ => .error s!"unknown SelectionOrigin kind '{kind}'"

private def parseSelection (j : Json) : Except String Selection := do
  let opportunity ← parseContentIdField j "opportunity"
  let domain ← parseContentIdField j "domain"
  let vj ← match j.getObjVal? "value" with
    | .ok v => .ok v
    | .error _ => .error "missing 'value' in selection"
  let value ← parseChoiceValue vj
  let oj ← match j.getObjVal? "origin" with
    | .ok o => .ok o
    | .error _ => .error "missing 'origin' in selection"
  let origin ← parseSelectionOrigin oj
  .ok { opportunity, domain, value, origin }

private def parseFindingTarget (j : Json) : Except String FindingTarget := do
  let kind ← field String j "kind"
  let id ← parseContentIdField j "id"
  match kind with
  | "configuration" => .ok (.configuration id)
  | "choice_opportunity" => .ok (.choiceOpportunity id)
  | _ => .error s!"unknown FindingTarget kind '{kind}'"

private def parseFindingSignature (j : Json) : Except String FindingSignature := do
  let kindStr ← field String j "kind"
  let kind ← match FindingKind.fromStr? kindStr with
    | some k => .ok k
    | none => .error s!"unknown FindingKind '{kindStr}'"
  let fingerprint ← parseDigestField j "fingerprint"
  let property := fieldOpt String j "property"
  let failureClass ← field String j "failure_class"
  let target ← match fieldOptObj j "target" with
    | some tj => .ok (some (← parseFindingTarget tj))
    | none => .ok none
  let evidence ← (items j "causal_evidence").mapM fun ej => do
    match ej.getStr? with
    | .ok s => parseContentIdStr s "causal_evidence"
    | .error _ => .error "causal_evidence entries must be strings"
  .ok { kind, fingerprint, property, failureClass, target, causalEvidence := evidence }

private def parseOptSignatureList (j : Json) (key : String) :
    Except String (List (Option FindingSignature)) :=
  (items j key).mapM fun sj => do
    match sj with
    | Json.null => .ok none
    | _ => .ok (some (← parseFindingSignature sj))

private def parseFindingCandidate (j : Json) : Except String FindingCandidate := do
  let observation ← parseContentIdField j "observation"
  let sigJson ← match j.getObjVal? "signature" with
    | .ok s => .ok s
    | .error _ => .error "missing 'signature' in finding candidate"
  let signature ← parseFindingSignature sigJson
  let reproduction ← parseContentIdField j "reproduction"
  let minimized ← parseContentIdField j "minimized"
  let targetReplaySignature ← parseDigestField j "target_replay_signature"
  let minimizationPass ← parseOptSignatureList j "minimization_pass"
  let verificationPass ← parseOptSignatureList j "verification_pass"
  .ok
    { observation, signature, reproduction, minimized,
      targetReplaySignature, minimizationPass, verificationPass }

private def parseHotForkBranch (j : Json) : Except String HotForkBranchRecord := do
  let branchId ← field String j "branch_id"
  let parentBranchId := fieldOpt String j "parent_branch_id"
  let parentStateRootV0 ← parseOptDigestField j "parent_state_root_v0"
  let checkpointStateRootV0 ← parseDigestField j "checkpoint_state_root_v0"
  let terminalStateRootV0 ← parseDigestField j "terminal_state_root_v0"
  let lineageId ← parseOptContentIdField j "lineage_id"
  .ok
    { branchId, parentBranchId, parentStateRootV0,
      checkpointStateRootV0, terminalStateRootV0, lineageId }

private def parseFatThinPair (j : Json) : Except String FatThinTapePair := do
  let label := fieldOr String j "label" "fat_vs_thin"
  let fatJson ← match j.getObjVal? "fat_tape" with
    | .ok v => .ok v
    | .error _ => .error "missing 'fat_tape'"
  let thinJson ← match j.getObjVal? "thin_tape" with
    | .ok v => .ok v
    | .error _ => .error "missing 'thin_tape'"
  let fatTape ← Reference.DiffRun.parseGuestTape fatJson
  let thinTape ← Reference.DiffRun.parseGuestTape thinJson
  let mode ← Reference.DiffRun.parseDiffRunMode (fieldOr String j "diff_mode" "verify_checkpoints")
  .ok { label, fatTape, thinTape, mode }

private def parseRawObjectBytes (j : Json) : Except String ByteArray := do
  match fieldOpt String j "bytes_hex" with
  | some h =>
    match bytesOfHex? h with
    | some bs => .ok bs
    | none => .error "invalid hex in 'bytes_hex'"
  | none =>
    match fieldOpt String j "bytes_utf8" with
    | some s => .ok s.toUTF8
    | none =>
      match fieldOptObj j "envelope" with
      | some ej =>
        let schemaName ← field String ej "schema_name"
        let schemaVersion := parseU32 ej "schema_version" 1
        let children ← (items ej "children").mapM fun cj => do
          let role ← field String cj "role"
          let cid ← parseContentIdField cj "id"
          .ok { role, id := cid }
        let body ← match fieldOpt String ej "body_hex" with
          | some h =>
            match bytesOfHex? h with
            | some bs => .ok bs
            | none => .error "invalid hex in 'envelope.body_hex'"
          | none =>
            .ok ((fieldOr String ej "body_utf8" "").toUTF8)
        match ContentEnvelope.new schemaName schemaVersion children body with
        | .ok env => .ok env.encode
        | .error err => .error s!"invalid envelope builder: {repr err}"
      | none => .error "store object requires 'bytes_hex', 'bytes_utf8', or 'envelope'"

private def parseRawStoreObject (j : Json) : Except String RawStoreObject := do
  let bytes ← parseRawObjectBytes j
  match fieldOpt String j "id" with
  | some idStr =>
    match idStr.splitOn "." with
    | [kindTag, verStr, digestHex] =>
      let verNat ← match verStr.toNat? with
        | some n => if n < 2 ^ 32 then .ok n else .error s!"schema_version out of range: '{verStr}'"
        | none => .error s!"invalid schema_version in id '{idStr}'"
      .ok { kindTag, schemaVersion := UInt32.ofNat verNat, claimedDigestHex := digestHex, bytes }
    | _ => .error s!"malformed store object id '{idStr}'"
  | none =>
    let kindTag ← field String j "kind"
    let schemaVersion := parseU32 j "schema_version" 1
    let claimedDigestHex ← field String j "digest_hex"
    .ok { kindTag, schemaVersion, claimedDigestHex, bytes }

private def parseRefs (j : Json) : Except String (List (String × ContentId)) := do
  match j.getObjVal? "refs" with
  | .error _ | .ok Json.null => .ok []
  | .ok (.arr arr) =>
    arr.toList.mapM fun rj => do
      let name ← field String rj "name"
      let target ← parseContentIdField rj "target"
      .ok (name, target)
  | .ok (.obj m) =>
    let pairs := m.foldl (fun (acc : Array (String × Json)) k v => acc.push (k, v)) #[]
    pairs.toList.mapM fun (name, vj) => do
      match vj.getStr? with
      | .ok s => .ok (name, ← parseContentIdStr s s!"refs['{name}']")
      | .error _ => .error s!"ref '{name}' target must be a string"
  | .ok _ => .error "'refs' must be an array or object"

private def buildStoreGraph (rawObjs : List RawStoreObject) (refs : List (String × ContentId)) :
    Except StoreExecError StoreGraph := do
  let objs ← rawObjs.mapM verifyRawObjectHash
  return { objects := objs, refs }

/-! ## JSON Verdict Rendering -/

private def renderFail (errCode details : String) : Json :=
  Json.mkObj [
    ("ok", toJson false),
    ("error", toJson errCode),
    ("details", toJson details)
  ]

private def renderPass
    (objectsVerified branchesVerified tapesVerified reachableCount : Nat) : Json :=
  Json.mkObj [
    ("ok", toJson true),
    ("objects_verified", toJson objectsVerified),
    ("branches_verified", toJson branchesVerified),
    ("tapes_verified", toJson tapesVerified),
    ("reachable_count", toJson reachableCount)
  ]

/-! ## Combined Campaign/Store Bundle Verifier -/

/-- Structured verdict from verifying a JSON campaign/store bundle. -/
private structure BundleSummary where
  objectsVerified : Nat
  branchesVerified : Nat
  tapesVerified : Nat
  reachableCount : Nat

private def verifyCampaignBundleJson (j : Json) : Except (String × String) BundleSummary := do
  -- 1. Store objects & refs closure
  let rawObjs ← match (items j "objects").mapM parseRawStoreObject with
    | .ok xs => .ok xs
    | .error msg => .error ("invalid_bundle_json", msg)
  let refs ← match parseRefs j with
    | .ok rs => .ok rs
    | .error msg => .error ("invalid_bundle_json", msg)
  let storeGraph ← match buildStoreGraph rawObjs refs with
    | .ok g => .ok g
    | .error err => .error (err.code, err.message)
  let storeReport ← match verifyStoreGraph storeGraph with
    | .ok r => .ok r
    | .error err => .error (err.code, err.message)

  -- 2. ExactCheckpoint manifests
  let manifestIdStrs := fieldOr (List String) j "exact_manifests" []
  for mStr in manifestIdStrs do
    let mid ← match parseContentIdStr mStr "exact_manifests" with
      | .ok id => .ok id
      | .error msg => .error ("invalid_bundle_json", msg)
    match verifyExactCheckpointManifest storeGraph mid with
    | .ok _ => pure ()
    | .error err => throw (err.code, err.message)

  -- 3. Optional GC deletion soundness check
  match j.getObjVal? "gc_deleted" with
  | .ok (.arr arr) =>
    let delIds ← arr.toList.mapM fun dj =>
      match dj.getStr? with
      | .ok s =>
        match parseContentIdStr s "gc_deleted" with
        | .ok cid => .ok cid
        | .error msg => .error ("invalid_bundle_json", msg)
      | .error _ => .error ("invalid_bundle_json", "gc_deleted entries must be ContentId strings")
    match verifyGcSweepSound storeGraph delIds with
    | .ok _ => pure ()
    | .error err => throw (err.code, err.message)
  | _ => pure ()

  -- 4. Optional CampaignLineage checks
  for lj in items j "lineages" do
    let lin ← match parseCampaignLineage lj with
      | .ok l => .ok l
      | .error msg => .error ("invalid_bundle_json", msg)
    let cid ← match lin.contentId with
      | .ok c => .ok c
      | .error err => .error (err.code, err.message)
    match fieldOpt String lj "expected_content_id" with
    | some exp =>
      if cid.encode != exp then
        throw ("lineage_content_id_mismatch",
          s!"expected lineage content_id '{exp}', computed '{cid.encode}'")
    | none => pure ()
    match fieldOpt String lj "expected_canonical_hex" with
    | some expHex =>
      let actHex := bytesToHex lin.canonicalBytes
      if actHex != expHex then
        throw ("lineage_canonical_bytes_mismatch",
          s!"expected lineage canonical_hex '{expHex}', computed '{actHex}'")
    | none => pure ()
    match lj.getObjVal? "active_oracle_pin" with
    | .ok Json.null =>
      match lin.verifyFormalOraclePin none with
      | .ok () => pure ()
      | .error err => throw (err.code, err.message)
    | .ok pj =>
      let active ← match parseOraclePin pj with
        | .ok p => .ok p
        | .error msg => .error ("invalid_bundle_json", msg)
      match lin.verifyFormalOraclePin (some active) with
      | .ok () => pure ()
      | .error err => throw (err.code, err.message)
    | .error _ => pure ()

  -- 5. Optional Selection checks
  for sj in items j "selections" do
    let sel ← match parseSelection sj with
      | .ok s => .ok s
      | .error msg => .error ("invalid_bundle_json", msg)
    let cid ← match sel.contentId with
      | .ok c => .ok c
      | .error err => .error (err.code, err.message)
    match fieldOpt String sj "expected_content_id" with
    | some exp =>
      if cid.encode != exp then
        throw ("selection_content_id_mismatch",
          s!"expected selection content_id '{exp}', computed '{cid.encode}'")
    | none => pure ()

  -- 6. Optional FindingCandidate checks
  for fj in items j "finding_candidates" do
    let cand ← match parseFindingCandidate fj with
      | .ok c => .ok c
      | .error msg => .error ("invalid_bundle_json", msg)
    match verifyFindingCandidate cand with
    | .ok _ => pure ()
    | .error err => throw (err.code, err.message)

  -- 7. Hot-fork branch continuation DAG
  let branches ← match (items j "branches").mapM parseHotForkBranch with
    | .ok bs => .ok bs
    | .error msg => .error ("invalid_bundle_json", msg)
  let branchesVerified ← match verifyCampaignBranchDag branches with
    | .ok n => .ok n
    | .error err => .error (err.code, err.message)

  -- 8. Fat == Thin tape equivalence pairs
  let pairs ← match (items j "fat_thin_tapes").mapM parseFatThinPair with
    | .ok ps => .ok ps
    | .error msg => .error ("invalid_bundle_json", msg)
  let mut tapesVerified : Nat := 0
  for pair in pairs do
    match verifyFatThinTapeEquivalence pair with
    | .ok _ => tapesVerified := tapesVerified + 1
    | .error err => throw (err.code, err.message)

  return {
    objectsVerified := storeReport.objectsVerified
    branchesVerified
    tapesVerified
    reachableCount := storeReport.reachableCount
  }

/-! ## Vector Command `"diff-campaign"` -/

private def runDiffCampaignVector (input : Json) : Except String Json := do
  let mode := fieldOr String input "mode" "bundle"
  match mode with
  | "campaign_lineage" =>
    let lin ← parseCampaignLineage input
    match lin.envelope, lin.contentId, lin.idText with
    | .ok env, .ok cid, .ok idTxt =>
      let pinFields : List (String × Json) :=
        match input.getObjVal? "active_oracle_pin" with
        | .error _ => []
        | .ok Json.null =>
          match lin.verifyFormalOraclePin none with
          | .ok () => [("pin_check_ok", toJson true)]
          | .error err => [("pin_check_ok", toJson false), ("pin_error", toJson err.code)]
        | .ok pj =>
          match parseOraclePin pj with
          | .error msg => [("pin_check_ok", toJson false), ("pin_error", toJson msg)]
          | .ok active =>
            match lin.verifyFormalOraclePin (some active) with
            | .ok () => [("pin_check_ok", toJson true)]
            | .error err => [("pin_check_ok", toJson false), ("pin_error", toJson err.code)]
      .ok (Json.mkObj ([
        ("ok", toJson true),
        ("schema_version", toJson lin.effectiveSchemaVersion.toNat),
        ("canonical_hex", toJson (bytesToHex lin.canonicalBytes)),
        ("envelope_hex", toJson (bytesToHex env.encode)),
        ("content_id", toJson cid.encode),
        ("lineage_id", toJson idTxt)
      ] ++ pinFields))
    | .error err, _, _ | _, .error err, _ | _, _, .error err =>
      .ok (renderFail err.code err.message)
  | "selection" =>
    let sel ← parseSelection input
    let edgeField ← match fieldOpt String input "edge_branch_point",
                          fieldOpt String input "edge_domain_semantic_id" with
      | some bpStr, some domStr =>
        let bp ← parseDigestStr bpStr "edge_branch_point"
        let dom ← parseDigestStr domStr "edge_domain_semantic_id"
        .ok [("branch_edge_hex", toJson (deriveBranchEdge bp dom sel.value).toHex)]
      | _, _ => .ok []
    match sel.contentId, sel.idText with
    | .ok cid, .ok idTxt =>
      .ok (Json.mkObj ([
        ("ok", toJson true),
        ("canonical_hex", toJson (bytesToHex sel.canonicalBytes)),
        ("value_hex", toJson (bytesToHex sel.value.encode)),
        ("content_id", toJson cid.encode),
        ("selection_id", toJson idTxt)
      ] ++ edgeField))
    | .error err, _ | _, .error err =>
      .ok (renderFail err.code err.message)
  | "finding_candidate" =>
    let cand ← parseFindingCandidate input
    let sigKey := cand.signature.clusterKey.toHex
    let replaySig := FindingReplaySignature.fromObserved cand.signature
    let replayKey := replaySig.clusterKey.toHex
    match verifyFindingCandidate cand with
    | .ok _ =>
      .ok (Json.mkObj [
        ("ok", toJson true),
        ("signature_cluster_key", toJson sigKey),
        ("replay_signature_cluster_key", toJson replayKey),
        ("replay_signature_hex", toJson (bytesToHex replaySig.canonicalBytes))
      ])
    | .error err =>
      .ok (Json.mkObj [
        ("ok", toJson false),
        ("error", toJson err.code),
        ("details", toJson err.message),
        ("signature_cluster_key", toJson sigKey),
        ("replay_signature_cluster_key", toJson replayKey)
      ])
  | "hot_fork_continuation" =>
    let branches ← (items input "branches").mapM parseHotForkBranch
    match verifyCampaignBranchDag branches with
    | .ok n =>
      .ok (Json.mkObj [
        ("ok", toJson true),
        ("branches_verified", toJson n)
      ])
    | .error err =>
      .ok (renderFail err.code err.message)
  | "fat_thin_tape" =>
    let pair ← parseFatThinPair input
    match verifyFatThinTapeEquivalence pair with
    | .ok v =>
      .ok (Json.mkObj [
        ("ok", toJson true),
        ("label", toJson v.label),
        ("fat_quanta", toJson v.fatQuanta.toNat),
        ("thin_quanta", toJson v.thinQuanta.toNat),
        ("terminal_state_root_v0_hex", toJson v.terminalStateRootV0Hex),
        ("terminal_entry_prefix_digest_hex", toJson v.terminalEntryPrefixDigestHex)
      ])
    | .error err =>
      .ok (renderFail err.code err.message)
  | "store_closure" =>
    let rawObjs ← (items input "objects").mapM parseRawStoreObject
    let refs ← parseRefs input
    match buildStoreGraph rawObjs refs >>= verifyStoreGraph with
    | .ok rep =>
      .ok (Json.mkObj [
        ("ok", toJson true),
        ("objects_verified", toJson rep.objectsVerified),
        ("reachable_count", toJson rep.reachableCount)
      ])
    | .error err =>
      .ok (renderFail err.code err.message)
  | "exact_manifest" =>
    let rawObjs ← (items input "objects").mapM parseRawStoreObject
    let refs ← parseRefs input
    let manifestId ← parseContentIdField input "manifest_id"
    match buildStoreGraph rawObjs refs >>= (fun g => verifyExactCheckpointManifest g manifestId) with
    | .ok rep =>
      .ok (Json.mkObj [
        ("ok", toJson true),
        ("manifest_id", toJson rep.manifestId.encode),
        ("total_objects", toJson rep.totalObjects),
        ("ram_extents", toJson rep.ramExtents),
        ("disk_extents", toJson rep.diskExtents),
        ("device_states", toJson rep.deviceStates)
      ])
    | .error err =>
      .ok (renderFail err.code err.message)
  | "gc_sweep" =>
    let rawObjs ← (items input "objects").mapM parseRawStoreObject
    let refs ← parseRefs input
    let deleted ← (items input "deleted").mapM fun dj =>
      match dj.getStr? with
      | .ok s => parseContentIdStr s "deleted"
      | .error _ => .error "deleted entries must be ContentId strings"
    match buildStoreGraph rawObjs refs >>= (fun g => verifyGcSweepSound g deleted) with
    | .ok reachable =>
      .ok (Json.mkObj [
        ("ok", toJson true),
        ("reachable_count", toJson reachable.length),
        ("deleted_count", toJson deleted.length)
      ])
    | .error err =>
      .ok (renderFail err.code err.message)
  | "bundle" =>
    match verifyCampaignBundleJson input with
    | .ok s => .ok (renderPass s.objectsVerified s.branchesVerified s.tapesVerified s.reachableCount)
    | .error (code, details) => .ok (renderFail code details)
  | _ => .error s!"unknown diff-campaign mode '{mode}'"

/-- Vector commands contributed by `Reference.DiffCampaign`. -/
def commands : List Command :=
  [("diff-campaign", runDiffCampaignVector)]

/-! ## Live Crucible Store Directory Scanner & Direct CLI `diff-campaign` -/

private def isLowerHexChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f')

private def isTwoLowerHex (s : String) : Bool :=
  s.length == 2 && s.toList.all isLowerHexChar

private partial def collectRefFiles
    (baseDir : System.FilePath)
    (prefixPath : String) :
    IO (Except (String × String) (List (String × ContentId))) := do
  let entries ← baseDir.readDir
  let mut acc : List (String × ContentId) := []
  for entry in entries do
    let name := entry.fileName
    if name.startsWith "." then
      continue
    let relName := if prefixPath.isEmpty then name else s!"{prefixPath}/{name}"
    if ← entry.path.isDir then
      match ← collectRefFiles entry.path relName with
      | .error err => return .error err
      | .ok sub => acc := acc ++ sub
    else
      let rawText ← IO.FS.readFile entry.path
      let trimmed := if rawText.endsWith "\n" then rawText.dropEnd 1 |>.toString else rawText
      match ContentId.parse? trimmed with
      | none =>
        return .error ("invalid_ref_target",
          s!"ref file '{relName}' contains invalid ContentId '{trimmed}'")
      | some cid =>
        acc := acc ++ [(relName, cid)]
  return .ok acc

/-- Scans a live Crucible store directory supporting both on-disk layouts:
1. `DirectoryBlobBackend`: `<root>/objects/<2-hex-prefix>/<kind>.<schema>.<digest>`
2. Nested layout: `<root>/objects/<kind>/v<schema>/<2-hex-prefix>/<digest>`
plus optional `<root>/refs/<RefName>` files. -/
private def scanStoreDirectory (rootDir : System.FilePath) :
    IO (Except (String × String) StoreGraph) := do
  let objectsDir := rootDir / "objects"
  if !(← objectsDir.isDir) then
    return .error ("missing_objects_dir",
      s!"store directory '{rootDir}' does not contain an 'objects/' subdirectory")
  let topEntries ← objectsDir.readDir
  let mut rawObjects : List RawStoreObject := []
  for e1 in topEntries do
    let name1 := e1.fileName
    if name1.startsWith "." then
      continue
    if !(← e1.path.isDir) then
      return .error ("invalid_store_layout",
        s!"unexpected file '{name1}' directly under '{objectsDir}'")
    if isTwoLowerHex name1 then
      -- Layout A: objects/<2-hex>/<kind>.<schema>.<digest>
      let blobEntries ← e1.path.readDir
      for e2 in blobEntries do
        let fname := e2.fileName
        if fname.startsWith "." then
          continue
        if ← e2.path.isDir then
          return .error ("invalid_store_layout",
            s!"unexpected subdirectory '{fname}' inside shard '{e1.path}'")
        match fname.splitOn "." with
        | [kindTag, verStr, digestHex] =>
          if !digestHex.startsWith name1 then
            return .error ("misplaced_shard_object",
              s!"object '{fname}' does not belong in digest shard '{name1}'")
          match verStr.toNat? with
          | none =>
            return .error ("invalid_object_filename",
              s!"object filename '{fname}' has non-numeric schema version '{verStr}'")
          | some verNat =>
            if verNat ≥ 2 ^ 32 then
              return .error ("invalid_object_filename",
                s!"object filename '{fname}' schema version out of u32 range")
            let bytes ← IO.FS.readBinFile e2.path
            rawObjects := rawObjects ++
              [{ kindTag, schemaVersion := UInt32.ofNat verNat,
                 claimedDigestHex := digestHex, bytes }]
        | _ =>
          return .error ("invalid_object_filename",
            s!"object filename '{fname}' is not canonical '<kind>.<schema>.<digest>'")
    else
      -- Layout B: objects/<kind>/v<schema>/<2-hex>/<digest>
      let kindTag := name1
      if (objectKindParse? kindTag).isNone then
        return .error ("unknown_object_kind",
          s!"unknown ObjectKind directory '{kindTag}' outside the 14 canonical kinds")
      let schemaEntries ← e1.path.readDir
      for e2 in schemaEntries do
        let vName := e2.fileName
        if vName.startsWith "." then
          continue
        if !(← e2.path.isDir) || !vName.startsWith "v" then
          return .error ("invalid_store_layout",
            s!"expected 'v<schema>' directory under '{e1.path}', found '{vName}'")
        let verStr := (vName.drop 1).toString
        let verNat ← match verStr.toNat? with
          | some n =>
            if n < 2 ^ 32 then pure n
            else return .error ("invalid_store_layout", s!"schema dir '{vName}' out of u32 range")
          | none =>
            return .error ("invalid_store_layout", s!"invalid schema dir '{vName}'")
        let prefixEntries ← e2.path.readDir
        for e3 in prefixEntries do
          let pfx := e3.fileName
          if pfx.startsWith "." then
            continue
          if !(← e3.path.isDir) || !isTwoLowerHex pfx then
            return .error ("invalid_store_layout",
              s!"expected 2-char lowercase hex shard under '{e2.path}', found '{pfx}'")
          let hashEntries ← e3.path.readDir
          for e4 in hashEntries do
            let digestHex := e4.fileName
            if digestHex.startsWith "." then
              continue
            if ← e4.path.isDir then
              return .error ("invalid_store_layout",
                s!"unexpected directory '{digestHex}' inside shard '{e3.path}'")
            if !digestHex.startsWith pfx then
              return .error ("misplaced_shard_object",
                s!"blob '{digestHex}' does not belong in digest shard '{pfx}'")
            let bytes ← IO.FS.readBinFile e4.path
            rawObjects := rawObjects ++
              [{ kindTag, schemaVersion := UInt32.ofNat verNat,
                 claimedDigestHex := digestHex, bytes }]
  -- Optional refs/ directory
  let refsDir := rootDir / "refs"
  let refs ←
    if ← refsDir.isDir then
      match ← collectRefFiles refsDir "" with
      | .ok rs => pure rs
      | .error err => return .error err
    else
      pure []
  match buildStoreGraph rawObjects refs with
  | .ok g => return .ok g
  | .error err => return .error (err.code, err.message)

private partial def readAllStdin : IO String := do
  let stdin ← IO.getStdin
  let rec loop (acc : ByteArray) : IO ByteArray := do
    let chunk ← stdin.read 65536
    if chunk.size == 0 then
      return acc
    loop (acc ++ chunk)
  let bytes ← loop ByteArray.empty
  match String.fromUTF8? bytes with
  | some s => return s
  | none => throw <| IO.userError "stdin is not valid UTF-8"

private def runBundleOrModeJson (j : Json) : IO UInt32 := do
  match fieldOpt String j "mode" with
  | some m =>
    if m == "bundle" then
      match verifyCampaignBundleJson j with
      | .ok s =>
        IO.println (Layout.render
          (renderPass s.objectsVerified s.branchesVerified s.tapesVerified s.reachableCount))
        return 0
      | .error (code, details) =>
        IO.println (Layout.render (renderFail code details))
        return 1
    else
      match runDiffCampaignVector j with
      | .error msg =>
        IO.println (Layout.render (renderFail "invalid_vector_input" msg))
        return 1
      | .ok out =>
        IO.println (Layout.render out)
        match out.getObjValAs? Bool "ok" with
        | .ok false => return 1
        | _ => return 0
  | none =>
    match verifyCampaignBundleJson j with
    | .ok s =>
      IO.println (Layout.render
        (renderPass s.objectsVerified s.branchesVerified s.tapesVerified s.reachableCount))
      return 0
    | .error (code, details) =>
      IO.println (Layout.render (renderFail code details))
      return 1

/-- Entry point for `crucible-model diff-campaign <MANIFEST_OR_DIR | ->`.
Exits `0` on verified pass, `1` on any fail-closed integrity/closure/branch/tape
error, and `2` on CLI usage errors. -/
def runDiffCampaignCli (args : List String) : IO UInt32 := do
  match args with
  | [target] =>
    if target == "-" then
      let text ← readAllStdin
      match Json.parse text with
      | .error msg =>
        IO.println (Layout.render (renderFail "invalid_json" msg))
        return 1
      | .ok j => runBundleOrModeJson j
    else
      let path : System.FilePath := target
      if ← path.isDir then
        match ← scanStoreDirectory path with
        | .error (code, details) =>
          IO.println (Layout.render (renderFail code details))
          return 1
        | .ok storeGraph =>
          match verifyStoreGraph storeGraph with
          | .ok rep =>
            IO.println (Layout.render (renderPass rep.objectsVerified 0 0 rep.reachableCount))
            return 0
          | .error err =>
            IO.println (Layout.render (renderFail err.code err.message))
            return 1
      else if ← path.pathExists then
        let text ← IO.FS.readFile path
        match Json.parse text with
        | .error msg =>
          IO.println (Layout.render (renderFail "invalid_json" msg))
          return 1
        | .ok j => runBundleOrModeJson j
      else
        IO.println (Layout.render
          (renderFail "path_not_found" s!"manifest or store directory '{target}' does not exist"))
        return 1
  | _ =>
    IO.eprintln "usage: crucible-model diff-campaign <MANIFEST_OR_DIR | ->"
    return 2

end Reference.DiffCampaign
