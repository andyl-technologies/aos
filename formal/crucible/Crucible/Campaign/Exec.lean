import Crucible.Codec.ContentEnvelope
import Crucible.Codec.Jcs
import Crucible.Core.Digest
import Crucible.Core.Trace
import Crucible.Crypto.Blake3
import Crucible.Engine.StateRootV0

/-!
# Executable Campaign Lineage, Selection, Finding, Hot-Fork & Fat/Thin Tape Verifier

Bit-for-bit executable Lean 4 specification of Crucible's persistent campaign
encoding, content-addressed identity derivation, hot-fork branch continuation
lineage, and `Fat == Thin` differential tape equivalence verification:

* `crates/crucible/crucible-campaign/src/codec.rs` & `identity.rs`:
  fixed-width big-endian canonical binary primitives, `CampaignHash::derive`
  (`"crucible.campaign.identity.v1"`), and typed `ContentObjectId` framing.
* `crates/crucible/crucible-campaign/src/model.rs` & `formal_guidance/wire.rs`:
  `CampaignLineage` (v1 unguided and v2 with `FormalOracleLineagePin`),
  `ObjectEnvelope::for_lineage` (`"crucible.campaign.lineage"`, schema 1,
  `ObjectKind::CampaignFact`), and fail-closed `verify_formal_oracle_pin`.
* `crates/crucible/crucible-campaign/src/choice/{domain,group,model}.rs`:
  `IntegerValue`, `ChoiceValue`, `SelectionOrigin`, `Selection`, and
  `derive_branch_edge` (`"crucible.branch-edge.v1"`).
* `crates/crucible/crucible-campaign/src/finding.rs` &
  `finding_candidate/replay_signature.rs`:
  `FindingSignature` (`"crucible.campaign.finding-signature.v1"`),
  `FindingReplaySignature` (`"crucible.campaign.finding-replay-signature.v1"`),
  and two-pass `FindingCandidate` signature-minimization basis verification.
* Hot-fork branch continuation lineage (`child.parentStateRootV0 ==
  some parent.checkpointStateRootV0`, acyclic parent DAG, lineage consistency)
  and `Fat == Thin` tape equivalence driving M12's `diffRun` on both tapes and
  asserting identical terminal `StateRootV0` and `EntryPrefixDigest`.

## Theorems

* `campaignHashDerive_size`: every derived `CampaignHash` is 32 bytes.
* `campaignLineage_hash_deterministic`: `CampaignLineage.canonicalBytes` and
  `CampaignLineage.contentId` are strictly deterministic.
* `campaignLineage_v1_vs_v2_version`: unguided lineages encode body version `1`
  and oracle-pinned lineages encode body version `2`.
* `campaignLineage_pin_rejects_mismatch`: `verifyFormalOraclePin` fails closed
  on unexpected, missing, or mismatched pins.
* `selection_encode_deterministic`: `ChoiceValue.encode`,
  `Selection.canonicalBytes`, and `Selection.contentId` are strictly deterministic.
* `branchEdge_deterministic` & `branchEdge_size`: `deriveBranchEdge` is
  deterministic and produces a 32-byte digest.
* `replaySignature_deterministic` & `replaySignature_clusterKey_size`:
  `FindingReplaySignature.clusterKey` is deterministic and 32 bytes.
* `hotFork_continuation_rejects_mismatched_parent_root`: mismatched parent
  `StateRootV0` fails closed.
* `fat_thin_tape_diff_rejects_divergence`: any `diffRun` failure or terminal
  `StateRootV0`/`EntryPrefixDigest` mismatch between fat and thin tapes fails
  closed.
-/

namespace Crucible.Campaign.Exec

open Crucible.Codec.ContentEnvelope
  (ContentChild ContentEnvelope ContentId EnvelopeError cmpBytes)
open Crucible.Codec.Jcs (u32BE u64BE)
open Crucible.Core.Digest (ObjectKind)
open Crucible.Core.Trace (TraceChannel)
open Crucible.Crypto.Blake3 (Blake3Digest hash hash_size)
open Crucible.Engine.StateRootV0
  (DiffRunMode DiffRunOutcome DivergenceReport GuestTape QuantumDigestSnapshot diffRun)

/-! ## Constants & Type Tags -/

/-- Domain separator for `CampaignHash::derive` in `crucible-campaign/src/identity.rs`. -/
def CAMPAIGN_HASH_DOMAIN : String := "crucible.campaign.identity.v1"

/-- Canonical `CampaignLineage` body schema version without formal oracle pin. -/
def LINEAGE_SCHEMA_VERSION_V1 : UInt32 := 1

/-- Canonical `CampaignLineage` body schema version with `FormalOracleLineagePin`. -/
def LINEAGE_SCHEMA_VERSION_V2 : UInt32 := 2

/-- Envelope schema name for `CampaignRecordKind::Lineage`. -/
def LINEAGE_RECORD_SCHEMA_NAME : String := "crucible.campaign.lineage"

/-- Envelope schema version for `CampaignRecordKind::Lineage` (`RECORD_SCHEMA_VERSION = 1`). -/
def LINEAGE_RECORD_SCHEMA_VERSION : UInt32 := 1

/-- Envelope schema name for `CampaignRecordKind::Selection`. -/
def SELECTION_RECORD_SCHEMA_NAME : String := "crucible.campaign.selection"

/-- Canonical `Selection` schema version (`1`). -/
def SELECTION_SCHEMA_VERSION : UInt32 := 1

/-- Canonical `FindingReplaySignature` schema version (`1`). -/
def REPLAY_SIGNATURE_SCHEMA_VERSION : UInt32 := 1

/-- Typed content-object ID tags matching `crates/crucible/crucible-campaign/src/identity.rs`. -/
def SCENARIO_ARTIFACT_TAG : String := "crucible.campaign.scenario-artifact"
def CONFIGURATION_ARTIFACT_TAG : String := "crucible.campaign.configuration-artifact"
def LINEAGE_ID_TAG : String := "crucible.campaign.lineage"
def CHOICE_OPPORTUNITY_TAG : String := "crucible.campaign.choice-opportunity"
def CHOICE_DOMAIN_TAG : String := "crucible.campaign.choice-domain"
def CHOICE_GROUP_TAG : String := "crucible.campaign.choice-group"
def SELECTABLE_DECLARATION_TAG : String := "crucible.campaign.selectable-declaration"
def SELECTION_ID_TAG : String := "crucible.campaign.selection"

/-- Domain separators for semantic campaign hashes. -/
def BRANCH_EDGE_DOMAIN : String := "crucible.branch-edge.v1"
def FINDING_SIGNATURE_DOMAIN : String := "crucible.campaign.finding-signature.v1"
def FINDING_REPLAY_SIGNATURE_DOMAIN : String := "crucible.campaign.finding-replay-signature.v1"

/-- Maximum identifier byte length (`MAX_IDENTIFIER_BYTES = 512`). -/
def MAX_IDENTIFIER_BYTES : Nat := 512

/-- Maximum protocol-version components in `CampaignLineage` (`256`). -/
def MAX_VERSION_COMPONENTS : Nat := 256

/-- Maximum required channels in `FormalOracleLineagePin` (`64`). -/
def MAX_LINEAGE_REQUIRED_CHANNELS : Nat := 64

/-- Maximum causal evidence items in `FindingSignature` (`4096`). -/
def MAX_FINDING_CAUSAL_EVIDENCE : Nat := 4096

/-! ## Errors -/

/-- Fail-closed error returned by campaign encoding, lineage, hot-fork, or
fat/thin tape verification. -/
inductive CampaignExecError where
  | invalidIdentifier (field value : String)
  | invalidValue (reason : String)
  | invalidContentId (field expectedKind : String) (expectedSchema : UInt32)
  | duplicateKey (field key : String)
  | limitExceeded (limit : String)
  | envelopeError (err : EnvelopeError)
  | unexpectedOraclePin (actualDigest : String)
  | missingOraclePin (expectedDigest : String)
  | oracleDigestMismatch (expected actual : String)
  | oracleDedupModeMismatch (expected actual : String)
  | oracleChannelsMismatch
  | duplicateBranchId (branchId : String)
  | unknownParentBranch (childId parentId : String)
  | branchCycle (branchId : String)
  | hotForkParentIdMismatch (childId expectedParent actualParent : String)
  | hotForkParentRootMismatch (childId expectedHex actualHex : String)
  | hotForkLineageMismatch (childId : String)
  | fatTapeDiverged (label : String) (divergence : DivergenceReport)
  | thinTapeDiverged (label : String) (divergence : DivergenceReport)
  | fatThinStateRootMismatch (label fatHex thinHex : String)
  | fatThinEntryPrefixMismatch (label fatHex thinHex : String)
  deriving DecidableEq, Repr, BEq

namespace CampaignExecError

/-- Stable machine-readable error code for JSON verdicts. -/
def code : CampaignExecError → String
  | .invalidIdentifier _ _ => "invalid_identifier"
  | .invalidValue _ => "invalid_value"
  | .invalidContentId _ _ _ => "invalid_content_id"
  | .duplicateKey _ _ => "duplicate_key"
  | .limitExceeded _ => "limit_exceeded"
  | .envelopeError _ => "envelope_error"
  | .unexpectedOraclePin _ => "unexpected_oracle_pin"
  | .missingOraclePin _ => "missing_oracle_pin"
  | .oracleDigestMismatch _ _ => "oracle_digest_mismatch"
  | .oracleDedupModeMismatch _ _ => "oracle_dedup_mode_mismatch"
  | .oracleChannelsMismatch => "oracle_channels_mismatch"
  | .duplicateBranchId _ => "duplicate_branch_id"
  | .unknownParentBranch _ _ => "unknown_parent_branch"
  | .branchCycle _ => "branch_cycle"
  | .hotForkParentIdMismatch _ _ _ => "hot_fork_parent_id_mismatch"
  | .hotForkParentRootMismatch _ _ _ => "hot_fork_parent_root_mismatch"
  | .hotForkLineageMismatch _ => "hot_fork_lineage_mismatch"
  | .fatTapeDiverged _ _ => "fat_tape_diverged"
  | .thinTapeDiverged _ _ => "thin_tape_diverged"
  | .fatThinStateRootMismatch _ _ _ => "fat_thin_state_root_mismatch"
  | .fatThinEntryPrefixMismatch _ _ _ => "fat_thin_entry_prefix_mismatch"

/-- Human-readable error details. -/
def message : CampaignExecError → String
  | .invalidIdentifier field val => s!"invalid identifier for {field}: '{val}'"
  | .invalidValue reason => reason
  | .invalidContentId field kind ver =>
    s!"content id for {field} must have kind '{kind}' and schema version {ver.toNat}"
  | .duplicateKey field k => s!"duplicate key '{k}' in {field}"
  | .limitExceeded lim => s!"limit exceeded: {lim}"
  | .envelopeError err => s!"content envelope error: {repr err}"
  | .unexpectedOraclePin actual =>
    s!"unguided lineage rejected unexpected formal oracle pin '{actual}'"
  | .missingOraclePin expected =>
    s!"guided lineage requires formal oracle pin '{expected}'"
  | .oracleDigestMismatch exp act =>
    s!"formal oracle digest mismatch: expected '{exp}', got '{act}'"
  | .oracleDedupModeMismatch exp act =>
    s!"formal oracle dedup mode mismatch: expected '{exp}', got '{act}'"
  | .oracleChannelsMismatch =>
    "formal oracle required trace channels do not match lineage pin"
  | .duplicateBranchId bid => s!"duplicate branch id '{bid}'"
  | .unknownParentBranch child parent =>
    s!"branch '{child}' references missing parent branch '{parent}'"
  | .branchCycle bid => s!"cycle detected in campaign branch DAG at '{bid}'"
  | .hotForkParentIdMismatch child exp act =>
    s!"branch '{child}' parent_branch_id mismatch: expected '{exp}', got '{act}'"
  | .hotForkParentRootMismatch child exp act =>
    s!"hot-fork branch '{child}' parent_state_root_v0 mismatch: expected {exp}, got {act}"
  | .hotForkLineageMismatch child =>
    s!"hot-fork branch '{child}' lineage_id disagrees with parent branch"
  | .fatTapeDiverged label div =>
    s!"fat tape '{label}' diverged at quantum {div.quantumIndex.toNat} ({div.subsystem}.{div.field}): expected {div.expected}, got {div.actual}"
  | .thinTapeDiverged label div =>
    s!"thin tape '{label}' diverged at quantum {div.quantumIndex.toNat} ({div.subsystem}.{div.field}): expected {div.expected}, got {div.actual}"
  | .fatThinStateRootMismatch label fatHex thinHex =>
    s!"fat/thin tape '{label}' terminal StateRootV0 diverged: fat={fatHex}, thin={thinHex}"
  | .fatThinEntryPrefixMismatch label fatHex thinHex =>
    s!"fat/thin tape '{label}' terminal EntryPrefixDigest diverged: fat={fatHex}, thin={thinHex}"

end CampaignExecError

/-! ## Canonical Binary Codec Primitives (`crucible-campaign/src/codec.rs`) -/

/-- Encodes a single byte (`Encoder::u8`). -/
def encU8 (v : UInt8) : ByteArray :=
  ByteArray.mk #[v]

/-- Encodes a canonical boolean (`0 = false`, `1 = true`). -/
def encBool (b : Bool) : ByteArray :=
  encU8 (if b then 1 else 0)

/-- Encodes a signed 64-bit integer in two's-complement big-endian order
matching Rust `i64::to_be_bytes`. -/
def i64BE (v : Int) : ByteArray :=
  let m : Int := (2 ^ 64 : Nat)
  let norm := ((v % m) + m) % m
  u64BE (UInt64.ofNat norm.toNat)

/-- Encodes a `u64be`-length-prefixed byte slice (`Encoder::bytes`). -/
def encBytes (bs : ByteArray) : ByteArray :=
  u64BE bs.size.toUInt64 ++ bs

/-- Encodes a `u64be`-length-prefixed UTF-8 string (`Encoder::string`). -/
def encString (s : String) : ByteArray :=
  encBytes s.toUTF8

/-- Encodes an `Option α` (`0` for `none`, `1 || enc(v)` for `some v`). -/
def encOption {α : Type} (enc : α → ByteArray) : Option α → ByteArray
  | none => encU8 0
  | some v => encU8 1 ++ enc v

/-- Encodes a `u64be`-count-prefixed sequence (`Encoder::sequence`). -/
def encList {α : Type} (enc : α → ByteArray) (xs : List α) : ByteArray :=
  xs.foldl (fun acc x => acc ++ enc x) (u64BE xs.length.toUInt64)

/-- Encodes a `ContentId` as its canonical text string (`Canonical for ContentId`). -/
def encContentId (id : ContentId) : ByteArray :=
  encString id.encode

/-- Encodes a record-typed content ID (`type_tag || ContentId`, matching
`content_object_id!` in `crates/crucible/crucible-campaign/src/identity.rs`). -/
def encTypedContentId (typeTag : String) (id : ContentId) : ByteArray :=
  encString typeTag ++ encContentId id

/-- Exact domain-separated `CampaignHash::derive(domain, canonical_bytes)`
matching `crates/crucible/crucible-campaign/src/identity.rs`. -/
def campaignHashDerive (domain : String) (canonicalBytes : ByteArray) : Blake3Digest :=
  hash (encString CAMPAIGN_HASH_DOMAIN ++ encString domain ++ encBytes canonicalBytes)

/-- Validates an ASCII identifier matching `policy/campaign.rs::validate_identifier`. -/
def validateIdentifier (value : String) : Bool :=
  let bs := value.toUTF8
  if bs.size = 0 || bs.size > MAX_IDENTIFIER_BYTES then
    false
  else
    bs.data.all fun b =>
      (0x30 ≤ b && b ≤ 0x39)
        || (0x41 ≤ b && b ≤ 0x5A)
        || (0x61 ≤ b && b ≤ 0x7A)
        || b = 0x2E -- '.'
        || b = 0x5F -- '_'
        || b = 0x2D -- '-'
        || b = 0x2F -- '/'
        || b = 0x3A -- ':'

private def checkTypedId (field : String) (kind : ObjectKind) (schema : UInt32) (id : ContentId) :
    Except CampaignExecError Unit :=
  if id.kind = kind && id.schemaVersion = schema then
    .ok ()
  else
    .error (.invalidContentId field kind.tag schema)

/-! ## `FormalOracleLineagePin` (`formal_guidance/wire.rs`) -/

/-- Exact bit index (`0..=13`) matching `TraceChannel::bit_index` in `wire.rs`. -/
def traceChannelBitIndex : TraceChannel → UInt8
  | .barrier => 0
  | .lifecycle => 1
  | .hotForkCkpt => 2
  | .ramPaging => 3
  | .storageGc => 4
  | .campaign => 5
  | .shmemRr => 6
  | .scheduler => 7
  | .netFrames => 8
  | .diskIo => 9
  | .faultSignal => 10
  | .triggers => 11
  | .guestMarkers => 12
  | .searchGraph => 13

/-- Parses a `TraceChannel` from its bit index `0..=13`. -/
def traceChannelFromBitIndex? : UInt8 → Option TraceChannel
  | 0 => some .barrier
  | 1 => some .lifecycle
  | 2 => some .hotForkCkpt
  | 3 => some .ramPaging
  | 4 => some .storageGc
  | 5 => some .campaign
  | 6 => some .shmemRr
  | 7 => some .scheduler
  | 8 => some .netFrames
  | 9 => some .diskIo
  | 10 => some .faultSignal
  | 11 => some .triggers
  | 12 => some .guestMarkers
  | 13 => some .searchGraph
  | _ => none

/-- Reports whether a trace channel carries variable-length payload prefixes
(`net_frames` or `disk_io`), matching `TraceChannel::is_payload_bearing`. -/
def traceChannelIsPayloadBearing : TraceChannel → Bool
  | .netFrames | .diskIo => true
  | _ => false

/-- Abstract deduplication mode (`AbstractDedupMode` in `wire.rs`). -/
inductive AbstractDedupMode where
  | soft
  | hard
  deriving DecidableEq, Repr, BEq

namespace AbstractDedupMode

/-- Canonical `u8` wire tag (`0 = soft`, `1 = hard`). -/
def tag : AbstractDedupMode → UInt8
  | .soft => 0
  | .hard => 1

/-- Canonical `snake_case` name. -/
def toStr : AbstractDedupMode → String
  | .soft => "soft"
  | .hard => "hard"

/-- Parses `"soft"` or `"hard"`. -/
def fromStr? : String → Option AbstractDedupMode
  | "soft" => some .soft
  | "hard" => some .hard
  | _ => none

end AbstractDedupMode

/-- One channel requirement inside `FormalOracleLineagePin` (`ChannelRequirement`). -/
structure OracleChannelRequirement where
  channel : TraceChannel
  minPayloadBytes : UInt32 := 0
  deriving DecidableEq, Repr, BEq

namespace OracleChannelRequirement

/-- Canonical binary encoding (`u8(bit_index) || u32be(min_payload_bytes)`). -/
def encode (req : OracleChannelRequirement) : ByteArray :=
  encU8 (traceChannelBitIndex req.channel) ++ u32BE req.minPayloadBytes

end OracleChannelRequirement

/-- Collapses duplicate `TraceChannel` entries by taking the maximum
`minPayloadBytes` per channel and sorts in ascending `traceChannelBitIndex`
order, matching `FormalOracleLineagePin::new` and `encode`. -/
def canonicalizeOracleChannels (reqs : List OracleChannelRequirement) :
    List OracleChannelRequirement :=
  let merged := reqs.foldl (fun (acc : List OracleChannelRequirement) req =>
    if acc.any (fun r => r.channel == req.channel) then
      acc.map fun r =>
        if r.channel == req.channel then
          { r with minPayloadBytes := max r.minPayloadBytes req.minPayloadBytes }
        else r
    else
      acc ++ [req]) []
  merged.mergeSort fun a b => traceChannelBitIndex a.channel ≤ traceChannelBitIndex b.channel

/-- Immutable formal-oracle compatibility pin committed inside `CampaignLineage`
(schema v2), matching `FormalOracleLineagePin` in `formal_guidance/wire.rs`. -/
structure FormalOracleLineagePin where
  oracleDigest : String
  requiredChannels : List OracleChannelRequirement := []
  dedupMode : AbstractDedupMode := .soft
  deriving DecidableEq, Repr, BEq

namespace FormalOracleLineagePin

/-- Validates and canonically normalizes a `FormalOracleLineagePin`. -/
def validate (pin : FormalOracleLineagePin) : Except CampaignExecError FormalOracleLineagePin := do
  if !validateIdentifier pin.oracleDigest then
    throw (.invalidIdentifier "oracle_digest" pin.oracleDigest)
  if pin.requiredChannels.length > MAX_LINEAGE_REQUIRED_CHANNELS then
    throw (.limitExceeded "formal-oracle-required-channel-count")
  for req in pin.requiredChannels do
    if req.minPayloadBytes > 0 && !traceChannelIsPayloadBearing req.channel then
      throw (.invalidValue "non-payload trace channel has nonzero min_payload_bytes")
  return { pin with requiredChannels := canonicalizeOracleChannels pin.requiredChannels }

/-- Exact canonical bytes matching `Canonical for FormalOracleLineagePin`. -/
def encode (pin : FormalOracleLineagePin) : ByteArray :=
  let canonical := canonicalizeOracleChannels pin.requiredChannels
  encString pin.oracleDigest
    ++ encList OracleChannelRequirement.encode canonical
    ++ encU8 pin.dedupMode.tag

end FormalOracleLineagePin

/-! ## `CampaignLineage` (v1 unguided & v2 oracle-pinned) -/

/-- Canonically sorts `(String × UInt32)` pairs by unsigned UTF-8 byte order
matching Rust `BTreeMap<String, u32>`. -/
def canonicalizeProtocolVersions (entries : List (String × UInt32)) : List (String × UInt32) :=
  let sorted := entries.mergeSort fun a b => cmpBytes a.1.toUTF8 b.1.toUTF8 != .gt
  let rec dedup : List (String × UInt32) → List (String × UInt32)
    | [] => []
    | [x] => [x]
    | x :: y :: rest =>
      if x.1 == y.1 then dedup (y :: rest)
      else x :: dedup (y :: rest)
  dedup sorted

private def findDuplicateStringKey : List String → Option String
  | [] => none
  | k :: rest =>
    if rest.contains k then some k else findDuplicateStringKey rest

/-- Immutable compatibility boundary for one campaign lineage matching
`crates/crucible/crucible-campaign/src/model.rs::CampaignLineage`. -/
structure CampaignLineage where
  scenario : Blake3Digest
  scenarioContent : ContentId
  genesis : Blake3Digest
  genesisContent : ContentId
  crucibleVersion : String
  qemuBuild : String
  protocolVersions : List (String × UInt32)
  scenarioSchema : UInt32
  exactClosureSchema : UInt32
  formalOracle : Option FormalOracleLineagePin := none
  deriving DecidableEq, BEq

namespace CampaignLineage

/-- Effective body schema version (`1` unguided, `2` with `FormalOracleLineagePin`). -/
def effectiveSchemaVersion (l : CampaignLineage) : UInt32 :=
  if l.formalOracle.isSome then LINEAGE_SCHEMA_VERSION_V2 else LINEAGE_SCHEMA_VERSION_V1

/-- Validates all `CampaignLineage` invariants fail-closed. -/
def validate (l : CampaignLineage) : Except CampaignExecError Unit := do
  checkTypedId "scenario_content" .scenario 1 l.scenarioContent
  checkTypedId "genesis_content" .configuration 1 l.genesisContent
  if !validateIdentifier l.crucibleVersion then
    throw (.invalidIdentifier "crucible_version" l.crucibleVersion)
  if !validateIdentifier l.qemuBuild then
    throw (.invalidIdentifier "qemu_build" l.qemuBuild)
  if l.protocolVersions.isEmpty || l.protocolVersions.length > MAX_VERSION_COMPONENTS then
    throw (.invalidValue "protocol-version set is empty or oversized")
  match findDuplicateStringKey (l.protocolVersions.map (·.1)) with
  | some dup => throw (.duplicateKey "protocol_versions" dup)
  | none => pure ()
  for (comp, ver) in l.protocolVersions do
    if !validateIdentifier comp then
      throw (.invalidIdentifier "protocol_component" comp)
    if ver = 0 then
      throw (.invalidValue "protocol version is zero")
  if l.scenarioSchema = 0 || l.exactClosureSchema = 0 then
    throw (.invalidValue "lineage schema version is zero")
  match l.formalOracle with
  | none => pure ()
  | some pin =>
    let _ ← pin.validate
    pure ()

/-- Exact canonical body bytes matching `CampaignLineage::canonical_bytes`. -/
def canonicalBytes (l : CampaignLineage) : ByteArray :=
  let pvs := canonicalizeProtocolVersions l.protocolVersions
  let encPvs := pvs.foldl (fun acc (k, v) => acc ++ encString k ++ u32BE v)
    (u64BE pvs.length.toUInt64)
  let base :=
    u32BE l.effectiveSchemaVersion
      ++ l.scenario.bytes
      ++ encTypedContentId SCENARIO_ARTIFACT_TAG l.scenarioContent
      ++ l.genesis.bytes
      ++ encTypedContentId CONFIGURATION_ARTIFACT_TAG l.genesisContent
      ++ encString l.crucibleVersion
      ++ encString l.qemuBuild
      ++ encPvs
      ++ u32BE l.scenarioSchema
      ++ u32BE l.exactClosureSchema
  match l.formalOracle with
  | none => base
  | some pin => base ++ pin.encode

/-- Exact `CRUCOBJE` v1 envelope matching `ObjectEnvelope::for_lineage`. -/
def envelope (l : CampaignLineage) : Except CampaignExecError ContentEnvelope := do
  l.validate
  match ContentEnvelope.new LINEAGE_RECORD_SCHEMA_NAME LINEAGE_RECORD_SCHEMA_VERSION
      [{ role := "scenario", id := l.scenarioContent },
       { role := "genesis", id := l.genesisContent }]
      l.canonicalBytes with
  | .ok env => .ok env
  | .error err => .error (.envelopeError err)

/-- Exact domain-separated `ContentId` matching `CampaignLineage::id().content_id()`. -/
def contentId (l : CampaignLineage) : Except CampaignExecError ContentId := do
  let env ← l.envelope
  return env.contentId .campaignFact

/-- Canonical typed text representation (`crucible.campaign.lineage@<ContentId>`). -/
def idText (l : CampaignLineage) : Except CampaignExecError String := do
  let cid ← l.contentId
  return s!"{LINEAGE_ID_TAG}@{cid.encode}"

/-- Fail-closed oracle pin verification matching `CampaignLineage::verify_formal_oracle_pin`. -/
def verifyFormalOraclePin (l : CampaignLineage) (active : Option FormalOracleLineagePin) :
    Except CampaignExecError Unit :=
  match l.formalOracle, active with
  | none, none => .ok ()
  | none, some actual => .error (.unexpectedOraclePin actual.oracleDigest)
  | some expected, none => .error (.missingOraclePin expected.oracleDigest)
  | some expected, some actual =>
    if expected.oracleDigest != actual.oracleDigest then
      .error (.oracleDigestMismatch expected.oracleDigest actual.oracleDigest)
    else if expected.dedupMode != actual.dedupMode then
      .error (.oracleDedupModeMismatch expected.dedupMode.toStr actual.dedupMode.toStr)
    else
      let expCh := canonicalizeOracleChannels expected.requiredChannels
      let actCh := canonicalizeOracleChannels actual.requiredChannels
      if expCh != actCh then
        .error .oracleChannelsMismatch
      else
        .ok ()

end CampaignLineage

/-! ## `ChoiceValue`, `Selection`, and `deriveBranchEdge` -/

/-- Fixed-width integer value (`IntegerValue` in `choice/domain.rs`). -/
inductive IntegerValue where
  | signed (value : Int)
  | unsigned (value : UInt64)
  deriving DecidableEq, Repr, BEq

namespace IntegerValue

/-- Exact canonical encoding (`0 || i64be` or `1 || u64be`). -/
def encode : IntegerValue → ByteArray
  | .signed v => encU8 0 ++ i64BE v
  | .unsigned v => encU8 1 ++ u64BE v

end IntegerValue

/-- Concrete legal choice value (`ChoiceValue` in `choice/domain.rs`). -/
inductive ChoiceValue where
  | boolean (value : Bool)
  | discrete (alternativeId : Blake3Digest)
  | integer (value : IntegerValue)
  | group (groupId : ContentId) (members : List (ContentId × ChoiceValue))
  deriving BEq

private def sortEncodedChoiceEntries (entries : List (ContentId × ByteArray)) :
    List (ContentId × ByteArray) :=
  entries.mergeSort fun a b => ContentId.cmp a.1 b.1 != .gt

mutual
  /-- Exact canonical binary encoding matching `Canonical for ChoiceValue`. -/
  def ChoiceValue.encode : ChoiceValue → ByteArray
    | .boolean b => encU8 0 ++ encBool b
    | .discrete altId => encU8 1 ++ altId.bytes
    | .integer iv => encU8 2 ++ iv.encode
    | .group groupId members =>
      let encoded := encodeChoiceMembers members
      let sorted := sortEncodedChoiceEntries encoded
      let encTuple := sorted.foldl
        (fun acc (selId, encVal) =>
          acc ++ encTypedContentId SELECTABLE_DECLARATION_TAG selId ++ encVal)
        (u64BE sorted.length.toUInt64)
      encU8 3 ++ encTypedContentId CHOICE_GROUP_TAG groupId ++ encTuple

  private def encodeChoiceMembers : List (ContentId × ChoiceValue) → List (ContentId × ByteArray)
    | [] => []
    | (selId, val) :: rest => (selId, ChoiceValue.encode val) :: encodeChoiceMembers rest
end

/-- Exact model-sample draw evidence (`ModelSampleEvidence` in `choice/model.rs`). -/
structure ModelSampleEvidence where
  model : Blake3Digest
  stream : Blake3Digest
  draw : UInt64
  deriving DecidableEq, BEq

namespace ModelSampleEvidence

/-- Exact canonical encoding (`model[32] || stream[32] || u64be(draw)`). -/
def encode (ev : ModelSampleEvidence) : ByteArray :=
  ev.model.bytes ++ ev.stream.bytes ++ u64BE ev.draw

end ModelSampleEvidence

/-- Modeled delivery provenance (`SelectionOrigin` in `choice/model.rs`). -/
inductive SelectionOrigin where
  | default
  | modelSample (evidence : ModelSampleEvidence)
  | campaignBranch (branchPoint edge : Blake3Digest)
  | lockedReplay
  deriving DecidableEq, BEq

namespace SelectionOrigin

/-- Exact canonical encoding matching `Canonical for SelectionOrigin`. -/
def encode : SelectionOrigin → ByteArray
  | .default => encU8 0
  | .modelSample ev => encU8 1 ++ ev.encode
  | .campaignBranch bp edge => encU8 2 ++ bp.bytes ++ edge.bytes
  | .lockedReplay => encU8 3

end SelectionOrigin

/-- Exact branch-edge identity derivation matching `derive_branch_edge` in
`crates/crucible/crucible-campaign/src/choice/model.rs`. -/
def deriveBranchEdge
    (branchPoint domainSemanticId : Blake3Digest)
    (value : ChoiceValue) : Blake3Digest :=
  campaignHashDerive BRANCH_EDGE_DOMAIN
    (branchPoint.bytes ++ domainSemanticId.bytes ++ value.encode)

/-- Canonical modeled selection (`Selection` in `choice/model.rs`). -/
structure Selection where
  opportunity : ContentId
  domain : ContentId
  value : ChoiceValue
  origin : SelectionOrigin
  deriving BEq

namespace Selection

/-- Validates `Selection` typed content IDs. -/
def validate (s : Selection) : Except CampaignExecError Unit := do
  checkTypedId "opportunity" .campaignFact 1 s.opportunity
  checkTypedId "domain" .campaignFact 2 s.domain

/-- Exact canonical body bytes matching `Selection::canonical_bytes`. -/
def canonicalBytes (s : Selection) : ByteArray :=
  u32BE SELECTION_SCHEMA_VERSION
    ++ encTypedContentId CHOICE_OPPORTUNITY_TAG s.opportunity
    ++ encTypedContentId CHOICE_DOMAIN_TAG s.domain
    ++ s.value.encode
    ++ s.origin.encode

/-- Exact `CRUCOBJE` v1 envelope matching `Selection::id`. -/
def envelope (s : Selection) : Except CampaignExecError ContentEnvelope := do
  s.validate
  match ContentEnvelope.new SELECTION_RECORD_SCHEMA_NAME SELECTION_SCHEMA_VERSION
      [{ role := "opportunity", id := s.opportunity },
       { role := "domain", id := s.domain }]
      s.canonicalBytes with
  | .ok env => .ok env
  | .error err => .error (.envelopeError err)

/-- Exact `ContentId` matching `Selection::id().content_id()`. -/
def contentId (s : Selection) : Except CampaignExecError ContentId := do
  let env ← s.envelope
  return env.contentId .campaignFact

/-- Canonical typed text representation (`crucible.campaign.selection@<ContentId>`). -/
def idText (s : Selection) : Except CampaignExecError String := do
  let cid ← s.contentId
  return s!"{SELECTION_ID_TAG}@{cid.encode}"

end Selection

/-! ## `FindingSignature`, `FindingReplaySignature`, and `FindingCandidate` -/

/-- Closed failure class (`FindingKind` in `finding.rs`). -/
inductive FindingKind where
  | propertyViolation
  | divergence
  | timeout
  deriving DecidableEq, Repr, BEq

namespace FindingKind

/-- Exact `u8` tag (`0 = PropertyViolation`, `1 = Divergence`, `2 = Timeout`). -/
def tag : FindingKind → UInt8
  | .propertyViolation => 0
  | .divergence => 1
  | .timeout => 2

/-- Parses canonical `snake_case` finding kind. -/
def fromStr? : String → Option FindingKind
  | "property_violation" | "PropertyViolation" => some .propertyViolation
  | "divergence" | "Divergence" => some .divergence
  | "timeout" | "Timeout" => some .timeout
  | _ => none

end FindingKind

/-- Optional modeled target (`FindingTarget` in `finding.rs`). -/
inductive FindingTarget where
  | configuration (id : ContentId)
  | choiceOpportunity (id : ContentId)
  deriving DecidableEq, BEq

namespace FindingTarget

/-- Validates target `ContentId` kind and schema version. -/
def validate : FindingTarget → Except CampaignExecError Unit
  | .configuration id => checkTypedId "target.configuration" .configuration 1 id
  | .choiceOpportunity id => checkTypedId "target.choice_opportunity" .campaignFact 1 id

/-- Exact canonical encoding matching `Canonical for FindingTarget`. -/
def encode : FindingTarget → ByteArray
  | .configuration id => encU8 0 ++ encTypedContentId CONFIGURATION_ARTIFACT_TAG id
  | .choiceOpportunity id => encU8 1 ++ encTypedContentId CHOICE_OPPORTUNITY_TAG id

end FindingTarget

/-- Canonical sorted & deduplicated `ContentId` list matching `BTreeSet<ContentId>`. -/
def canonicalizeContentIds (ids : List ContentId) : List ContentId :=
  let sorted := ids.mergeSort fun a b => ContentId.cmp a b != .gt
  let rec dedup : List ContentId → List ContentId
    | [] => []
    | [x] => [x]
    | x :: y :: rest =>
      if x == y then dedup (y :: rest)
      else x :: dedup (y :: rest)
  dedup sorted

/-- Operational-data-free failure signature (`FindingSignature` in `finding.rs`). -/
structure FindingSignature where
  kind : FindingKind
  fingerprint : Blake3Digest
  property : Option String := none
  failureClass : String
  target : Option FindingTarget := none
  causalEvidence : List ContentId := []
  deriving DecidableEq, BEq

namespace FindingSignature

/-- Validates `FindingSignature` invariants matching `FindingSignature::new`. -/
def validate (sig : FindingSignature) : Except CampaignExecError Unit := do
  if sig.causalEvidence.length > MAX_FINDING_CAUSAL_EVIDENCE then
    throw (.limitExceeded "finding-causal-evidence-count")
  match sig.property with
  | some prop =>
    if !validateIdentifier prop then
      throw (.invalidIdentifier "property" prop)
  | none => pure ()
  if !validateIdentifier sig.failureClass then
    throw (.invalidIdentifier "failure_class" sig.failureClass)
  if (sig.kind == .propertyViolation) != sig.property.isSome then
    throw (.invalidValue "finding property identity disagrees with failure kind")
  match sig.target with
  | some t => t.validate
  | none => pure ()

/-- Exact canonical bytes matching `Canonical for FindingSignature`. -/
def canonicalBytes (sig : FindingSignature) : ByteArray :=
  encU8 sig.kind.tag
    ++ sig.fingerprint.bytes
    ++ encOption encString sig.property
    ++ encString sig.failureClass
    ++ encOption FindingTarget.encode sig.target
    ++ encList encContentId (canonicalizeContentIds sig.causalEvidence)

/-- Exact deterministic cluster key (`FindingSignature::cluster_key`). -/
def clusterKey (sig : FindingSignature) : Blake3Digest :=
  campaignHashDerive FINDING_SIGNATURE_DOMAIN sig.canonicalBytes

end FindingSignature

/-- Target category retained by `FindingReplaySignature` (`FindingReplayTargetKind`). -/
inductive FindingReplayTargetKind where
  | configuration
  | choiceOpportunity
  deriving DecidableEq, Repr, BEq

namespace FindingReplayTargetKind

/-- Exact `u8` tag (`0 = Configuration`, `1 = ChoiceOpportunity`). -/
def tag : FindingReplayTargetKind → UInt8
  | .configuration => 0
  | .choiceOpportunity => 1

end FindingReplayTargetKind

/-- Stable replay signature (`FindingReplaySignature` in
`finding_candidate/replay_signature.rs`). -/
structure FindingReplaySignature where
  schemaVersion : UInt32 := REPLAY_SIGNATURE_SCHEMA_VERSION
  kind : FindingKind
  fingerprint : Blake3Digest
  property : Option String := none
  failureClass : String
  targetKind : Option FindingReplayTargetKind := none
  deriving DecidableEq, BEq

namespace FindingReplaySignature

/-- Projects one observed `FindingSignature` into its stable replay signature
(`FindingReplaySignature::from_observed`). -/
def fromObserved (sig : FindingSignature) : FindingReplaySignature :=
  { schemaVersion := REPLAY_SIGNATURE_SCHEMA_VERSION
    kind := sig.kind
    fingerprint := sig.fingerprint
    property := sig.property
    failureClass := sig.failureClass
    targetKind := sig.target.map fun
      | .configuration _ => .configuration
      | .choiceOpportunity _ => .choiceOpportunity }

/-- Exact canonical bytes matching `Canonical for FindingReplaySignature`. -/
def canonicalBytes (sig : FindingReplaySignature) : ByteArray :=
  u32BE sig.schemaVersion
    ++ encU8 sig.kind.tag
    ++ sig.fingerprint.bytes
    ++ encOption encString sig.property
    ++ encString sig.failureClass
    ++ encOption (fun tk => encU8 tk.tag) sig.targetKind

/-- Exact deterministic replay cluster key (`FindingReplaySignature::cluster_key`). -/
def clusterKey (sig : FindingReplaySignature) : Blake3Digest :=
  campaignHashDerive FINDING_REPLAY_SIGNATURE_DOMAIN sig.canonicalBytes

end FindingReplaySignature

/-- Two-pass minimized finding candidate verification input matching
`FindingCandidateCore` and `FindingSignatureMinimizationEvidence::validate_signature_basis`. -/
structure FindingCandidate where
  observation : ContentId
  signature : FindingSignature
  reproduction : ContentId
  minimized : ContentId
  targetReplaySignature : Blake3Digest
  minimizationPass : List (Option FindingSignature)
  verificationPass : List (Option FindingSignature)
  deriving DecidableEq, BEq

/-- Verifies a `FindingCandidate` fail-closed against `FindingSignature`,
artifact schema versions, and two-pass `FindingReplaySignature` consistency. -/
def verifyFindingCandidate (cand : FindingCandidate) : Except CampaignExecError Blake3Digest := do
  checkTypedId "observation" .observation 14 cand.observation
  checkTypedId "reproduction" .finding 2 cand.reproduction
  checkTypedId "minimized" .finding 2 cand.minimized
  cand.signature.validate
  let replayKey := (FindingReplaySignature.fromObserved cand.signature).clusterKey
  if cand.targetReplaySignature != replayKey then
    throw (.invalidValue "finding candidate target_replay_signature disagrees with observed signature")
  if cand.minimizationPass.isEmpty || cand.verificationPass.isEmpty then
    throw (.invalidValue "finding candidate minimization/verification pass is empty")
  if cand.minimizationPass.head? != some (some cand.signature)
      || cand.verificationPass.head? != some (some cand.signature) then
    throw (.invalidValue "finding candidate passes must begin with the original observed signature")
  if cand.minimizationPass != cand.verificationPass then
    throw (.invalidValue "finding candidate minimization and verification passes disagree")
  return replayKey

/-! ## Hot-Fork Branch Continuation Lineage -/

/-- One campaign branch record carrying its optional parent link, parent
`StateRootV0` continuation anchor, checkpoint `StateRootV0`, terminal
`StateRootV0`, and optional `CampaignLineage` `ContentId`. -/
structure HotForkBranchRecord where
  branchId : String
  parentBranchId : Option String := none
  parentStateRootV0 : Option Blake3Digest := none
  checkpointStateRootV0 : Blake3Digest
  terminalStateRootV0 : Blake3Digest
  lineageId : Option ContentId := none
  deriving DecidableEq, BEq

/-- Verifies fail-closed that `child` is a valid hot-fork continuation of `parent`:
1. `child.parentBranchId == some parent.branchId`,
2. `child.parentStateRootV0 == some parent.checkpointStateRootV0`, and
3. when both declare `lineageId`, they belong to the same `CampaignLineage`. -/
def verifyHotForkContinuation (parent child : HotForkBranchRecord) :
    Except CampaignExecError Unit :=
  match child.parentBranchId with
  | none =>
    .error (.hotForkParentIdMismatch child.branchId parent.branchId "<none>")
  | some pid =>
    if pid != parent.branchId then
      .error (.hotForkParentIdMismatch child.branchId parent.branchId pid)
    else
      match child.parentStateRootV0 with
      | none =>
        .error (.hotForkParentRootMismatch child.branchId parent.checkpointStateRootV0.toHex "<none>")
      | some childParentRoot =>
        if childParentRoot ≠ parent.checkpointStateRootV0 then
          .error (.hotForkParentRootMismatch child.branchId
            parent.checkpointStateRootV0.toHex childParentRoot.toHex)
        else
          match parent.lineageId, child.lineageId with
          | some pLin, some cLin =>
            if pLin ≠ cLin then
              .error (.hotForkLineageMismatch child.branchId)
            else
              .ok ()
          | _, _ => .ok ()

private def checkBranchAcyclic
    (lookup : String → Option HotForkBranchRecord)
    (fuel : Nat)
    (seen : List String)
    (currentId : String) : Except CampaignExecError Unit :=
  match fuel with
  | 0 => .error (.branchCycle currentId)
  | f + 1 =>
    if seen.contains currentId then
      .error (.branchCycle currentId)
    else
      match lookup currentId with
      | none => .ok ()
      | some rec =>
        match rec.parentBranchId with
        | none => .ok ()
        | some pid => checkBranchAcyclic lookup f (currentId :: seen) pid

/-- Verifies a complete campaign branch DAG fail-closed:
* all `branchId`s are unique,
* the parent graph is acyclic,
* every non-root branch's `parentBranchId` resolves to an existing branch and
  satisfies `verifyHotForkContinuation parent child`, and
* root branches (`parentBranchId = none`) do not carry an orphaned `parentStateRootV0`. -/
def verifyCampaignBranchDag (branches : List HotForkBranchRecord) :
    Except CampaignExecError Nat := do
  match findDuplicateStringKey (branches.map (·.branchId)) with
  | some dup => throw (.duplicateBranchId dup)
  | none => pure ()
  let lookup (bid : String) : Option HotForkBranchRecord :=
    branches.find? (fun b => b.branchId == bid)
  for b in branches do
    checkBranchAcyclic lookup (branches.length + 1) [] b.branchId
    match b.parentBranchId with
    | none =>
      if b.parentStateRootV0.isSome then
        throw (.invalidValue s!"root branch '{b.branchId}' must not specify parent_state_root_v0")
    | some pid =>
      match lookup pid with
      | none => throw (.unknownParentBranch b.branchId pid)
      | some parent => verifyHotForkContinuation parent b
  return branches.length

/-! ## `Fat == Thin` Tape Equivalence Verification (M12 `diffRun`) -/

/-- A paired fat-from-checkpoint and thin-from-root `crucible.guest-tape.v1`
differential replay obligation. -/
structure FatThinTapePair where
  label : String := "fat_vs_thin"
  fatTape : GuestTape
  thinTape : GuestTape
  mode : DiffRunMode := .verifyCheckpoints

/-- Structured pass verdict from `verifyFatThinTapeEquivalence`. -/
structure FatThinVerdict where
  label : String
  fatQuanta : UInt64
  thinQuanta : UInt64
  terminalStateRootV0Hex : String
  terminalEntryPrefixDigestHex : String
  deriving DecidableEq, Repr, BEq

/-- Drives M12's `diffRun` on both the fat-from-checkpoint tape and the
thin-from-root tape and asserts bit-identical terminal `StateRootV0` and
`EntryPrefixDigest`, failing closed on any divergence. -/
def verifyFatThinTapeEquivalence (pair : FatThinTapePair) :
    Except CampaignExecError FatThinVerdict :=
  match diffRun pair.fatTape pair.mode with
  | .diverged div _ => .error (.fatTapeDiverged pair.label div)
  | .ok fatQuanta fatSnap _ _ =>
    match diffRun pair.thinTape pair.mode with
    | .diverged div _ => .error (.thinTapeDiverged pair.label div)
    | .ok thinQuanta thinSnap _ _ =>
      if fatSnap.stateRootV0Hex != thinSnap.stateRootV0Hex then
        .error (.fatThinStateRootMismatch pair.label fatSnap.stateRootV0Hex thinSnap.stateRootV0Hex)
      else if fatSnap.entryPrefixDigestHex != thinSnap.entryPrefixDigestHex then
        .error (.fatThinEntryPrefixMismatch pair.label
          fatSnap.entryPrefixDigestHex thinSnap.entryPrefixDigestHex)
      else
        .ok
          { label := pair.label
            fatQuanta
            thinQuanta
            terminalStateRootV0Hex := fatSnap.stateRootV0Hex
            terminalEntryPrefixDigestHex := fatSnap.entryPrefixDigestHex }

/-! ## Theorems -/

/-- Every `campaignHashDerive` digest is exactly 32 bytes. -/
theorem campaignHashDerive_size (domain : String) (bytes : ByteArray) :
    (campaignHashDerive domain bytes).bytes.size = 32 :=
  hash_size _

/-- `CampaignLineage` canonical encoding and content-ID hashing are strictly
deterministic. -/
theorem campaignLineage_hash_deterministic (l1 l2 : CampaignLineage) (h : l1 = l2) :
    l1.canonicalBytes = l2.canonicalBytes ∧ l1.contentId = l2.contentId := by
  subst h
  exact ⟨rfl, rfl⟩

/-- Unguided lineages (`formalOracle = none`) carry body schema version `1`,
while oracle-pinned lineages (`formalOracle = some pin`) carry body schema
version `2`. -/
theorem campaignLineage_v1_vs_v2_version (l : CampaignLineage) :
    (l.formalOracle = none → l.effectiveSchemaVersion = LINEAGE_SCHEMA_VERSION_V1) ∧
    (∀ pin, l.formalOracle = some pin → l.effectiveSchemaVersion = LINEAGE_SCHEMA_VERSION_V2) := by
  constructor
  · intro h
    simp [CampaignLineage.effectiveSchemaVersion, h]
  · intro pin h
    simp [CampaignLineage.effectiveSchemaVersion, h]

/-- `verifyFormalOraclePin` fails closed when an unguided lineage receives an
unexpected pin, when a guided lineage lacks an active pin, or when digests
disagree. -/
theorem campaignLineage_pin_rejects_mismatch (l : CampaignLineage) :
    (∀ actual, l.formalOracle = none →
      l.verifyFormalOraclePin (some actual) = .error (.unexpectedOraclePin actual.oracleDigest)) ∧
    (∀ expected, l.formalOracle = some expected →
      l.verifyFormalOraclePin none = .error (.missingOraclePin expected.oracleDigest)) ∧
    (∀ expected actual, l.formalOracle = some expected →
      expected.oracleDigest ≠ actual.oracleDigest →
      l.verifyFormalOraclePin (some actual) =
        .error (.oracleDigestMismatch expected.oracleDigest actual.oracleDigest)) := by
  refine ⟨?_, ?_, ?_⟩
  · intro actual h
    simp [CampaignLineage.verifyFormalOraclePin, h]
  · intro expected h
    simp [CampaignLineage.verifyFormalOraclePin, h]
  · intro expected actual h hne
    have hbeq : (expected.oracleDigest != actual.oracleDigest) = true := by
      simp [bne_iff_ne, hne]
    simp [CampaignLineage.verifyFormalOraclePin, h, hbeq]

/-- `ChoiceValue` and `Selection` canonical encoding and content-ID derivation
are strictly deterministic. -/
theorem selection_encode_deterministic (s1 s2 : Selection) (h : s1 = s2) :
    s1.canonicalBytes = s2.canonicalBytes ∧ s1.contentId = s2.contentId := by
  subst h
  exact ⟨rfl, rfl⟩

/-- `deriveBranchEdge` always produces a 32-byte digest. -/
theorem branchEdge_size (bp dom : Blake3Digest) (v : ChoiceValue) :
    (deriveBranchEdge bp dom v).bytes.size = 32 :=
  campaignHashDerive_size _ _

/-- `deriveBranchEdge` is strictly deterministic. -/
theorem branchEdge_deterministic
    (bp1 bp2 dom1 dom2 : Blake3Digest) (v1 v2 : ChoiceValue)
    (h1 : bp1 = bp2) (h2 : dom1 = dom2) (h3 : v1 = v2) :
    deriveBranchEdge bp1 dom1 v1 = deriveBranchEdge bp2 dom2 v2 := by
  subst h1; subst h2; subst h3; rfl

/-- `FindingReplaySignature.clusterKey` always produces a 32-byte digest. -/
theorem replaySignature_clusterKey_size (sig : FindingReplaySignature) :
    sig.clusterKey.bytes.size = 32 :=
  campaignHashDerive_size _ _

/-- `FindingReplaySignature.clusterKey` is strictly deterministic. -/
theorem replaySignature_deterministic (s1 s2 : FindingReplaySignature) (h : s1 = s2) :
    s1.clusterKey = s2.clusterKey := by
  subst h; rfl

/-- Hot-fork continuation verification fails closed whenever
`child.parentStateRootV0 ≠ some parent.checkpointStateRootV0`. -/
theorem hotFork_continuation_rejects_mismatched_parent_root
    (parent child : HotForkBranchRecord)
    (hpid : child.parentBranchId = some parent.branchId)
    (hroot : child.parentStateRootV0 ≠ some parent.checkpointStateRootV0) :
    ∃ err, verifyHotForkContinuation parent child = .error err := by
  unfold verifyHotForkContinuation
  rw [hpid]
  simp only [bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
  cases hcr : child.parentStateRootV0 with
  | none =>
    exact ⟨_, rfl⟩
  | some root =>
    have hne : root ≠ parent.checkpointStateRootV0 := by
      intro heq
      apply hroot
      rw [hcr, heq]
    simp [hne]

/-- `Fat == Thin` tape verification fails closed whenever either tape diverges
under `diffRun`, or their terminal `StateRootV0` or `EntryPrefixDigest` differs. -/
theorem fat_thin_tape_diff_rejects_divergence (pair : FatThinTapePair) :
    (∀ div p, diffRun pair.fatTape pair.mode = .diverged div p →
      verifyFatThinTapeEquivalence pair = .error (.fatTapeDiverged pair.label div)) ∧
    (∀ fq fs fc fsn div p,
      diffRun pair.fatTape pair.mode = .ok fq fs fc fsn →
      diffRun pair.thinTape pair.mode = .diverged div p →
      verifyFatThinTapeEquivalence pair = .error (.thinTapeDiverged pair.label div)) ∧
    (∀ fq fs fc fsn tq ts tc tsn,
      diffRun pair.fatTape pair.mode = .ok fq fs fc fsn →
      diffRun pair.thinTape pair.mode = .ok tq ts tc tsn →
      (fs.stateRootV0Hex ≠ ts.stateRootV0Hex ∨
        fs.entryPrefixDigestHex ≠ ts.entryPrefixDigestHex) →
      ∃ err, verifyFatThinTapeEquivalence pair = .error err) := by
  refine ⟨?_, ?_, ?_⟩
  · intro div p hf
    simp [verifyFatThinTapeEquivalence, hf]
  · intro fq fs fc fsn div p hf ht
    simp [verifyFatThinTapeEquivalence, hf, ht]
  · intro fq fs fc fsn tq ts tc tsn hf ht hdiv
    unfold verifyFatThinTapeEquivalence
    rw [hf, ht]
    by_cases hsr : fs.stateRootV0Hex = ts.stateRootV0Hex
    · cases hdiv with
      | inl hne => exact absurd hsr hne
      | inr hep =>
        have hsrFalse : (fs.stateRootV0Hex != ts.stateRootV0Hex) = false := by
          simp [hsr]
        have hepTrue : (fs.entryPrefixDigestHex != ts.entryPrefixDigestHex) = true := by
          simp [bne_iff_ne, hep]
        simp [hsrFalse, hepTrue]
    · have hsrTrue : (fs.stateRootV0Hex != ts.stateRootV0Hex) = true := by
        simp [bne_iff_ne, hsr]
      simp [hsrTrue]

end Crucible.Campaign.Exec
