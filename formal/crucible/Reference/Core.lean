import Crucible.Core.Digest
import Crucible.Core.Order
import Crucible.Core.Rng
import Crucible.Core.Time
import Crucible.Core.Trace
import Reference.Json
import Reference.Run

/-!
# Reference commands for `Crucible.Core.*`

Exposes four vector commands:

* `time-grid` — exercises `Crucible.Core.Time` (`Position`, `QuantumGrid`,
  `TimingModel.verifyCeiling`, `TimingModel.alignCeiling`).
* `rng-domain` — exercises `Crucible.Core.Rng` (`admitAlgorithm`, `encodeKey`,
  and the `noLengthPrefix` collision counterexample) and `Crucible.Core.Digest`
  (`ContentTag.envelope`).
* `order-key` — exercises `Crucible.Core.Order` (`DeliveryKey.canonicalSort`
  and `DeliveryKey.cmp`).
* `trace-profile` — exercises `Crucible.Core.Trace` (`TraceProfile`,
  `TraceConfig`, and fail-closed `validateCoverage`).
-/

open Lean
open Crucible.Core.Time
open Crucible.Core.Rng
open Crucible.Core.Order
open Crucible.Core.Digest
open Crucible.Core.Trace

namespace Reference.Core

/-! ## Shared JSON codecs for `Time` -/

/-- Decodes a `Phase` from its numeric rank (`0..3`) or canonical name. -/
def parsePhase (j : Json) : Except String Phase :=
  match j with
  | .num _ =>
    match j.getNat? with
    | .ok n =>
      match Phase.ofNat? n with
      | some p => .ok p
      | none => .error s!"unsupported superdense phase {n}"
    | .error e => .error e
  | .str "boundary_control" => .ok .boundaryControl
  | .str "publication" => .ok .publication
  | .str "delivery" => .ok .delivery
  | .str "reaction" => .ok .reaction
  | _ => .error "expected phase rank (0..3) or phase name"

/-- Encodes a `Phase` as its wire rank. -/
def phaseJson (p : Phase) : Json :=
  Json.num p.rank

/-- Decodes a `Position` object. -/
def parsePosition (j : Json) : Except String Position := do
  let timePs ← field Nat j "time_ps"
  let microstep := nat j "microstep"
  let phase ←
    match j.getObjVal? "phase" with
    | .ok pj => parsePhase pj
    | .error _ => .ok .boundaryControl
  return { timePs, microstep, phase }

/-- Encodes a `Position` object. -/
def positionJson (p : Position) : Json :=
  Json.mkObj
    [("time_ps", Json.num p.timePs),
     ("microstep", Json.num p.microstep),
     ("phase", phaseJson p.phase)]

/-- Decodes a `TimingModel` object (`exact` or `quantized`). -/
def parseTimingModel (j : Json) : Except String TimingModel := do
  let kind ← field String j "kind"
  match kind with
  | "exact" =>
    let e : ExactTiming :=
      { orderingProfile := fieldOr String j "ordering_profile" EXACT_ORDERING_PROFILE
        maxMicrosteps := fieldOr Nat j "max_microsteps" 1024
        instructionGranularityPs := fieldOr Nat j "instruction_granularity_ps" TICKS_PER_INSTRUCTION
        supportsExactPause := fieldOr Bool j "supports_exact_pause" true
        supportsDeterministicReplay := fieldOr Bool j "supports_deterministic_replay" true }
    match e.validate with
    | .ok () => .ok (.exact e)
    | .error msg => .error msg
  | "quantized" =>
    let qps ← field Nat j "quantum_ps"
    let pps := nat j "phase_ps"
    let grid ← QuantumGrid.mk? qps pps
    let q : QuantizedTiming :=
      { grid
        stopBudgetNs := fieldOr Nat j "stop_budget_ns" 1_000_000
        clockRatioNum := fieldOr Nat j "clock_ratio_num" 1
        clockRatioDen := fieldOr Nat j "clock_ratio_den" 1
        admittedNondeterminism := fieldOr Bool j "admitted_nondeterminism" true }
    match q.validate with
    | .ok () => .ok (.quantized q)
    | .error msg => .error msg
  | other => .error s!"unknown timing model kind '{other}'"

/-! ## `time-grid` command -/

private def runTimeGrid (input : Json) : Except String Json := do
  let op ← field String input "op"
  match op with
  | "grid_ops" =>
    let qps ← field Nat input "quantum_ps"
    let pps := nat input "phase_ps"
    match QuantumGrid.mk? qps pps with
    | .error msg =>
      return Json.mkObj [("valid", Json.bool false), ("error", Json.str msg)]
    | .ok g =>
      let indices := fieldOr (List Nat) input "indices" []
      let instants := fieldOr (List Nat) input "instants" []
      let boundaries := listJson (fun (i : Nat) => Json.num (g.boundary i)) indices
      let queries := listJson (fun (t : Nat) =>
        Json.mkObj
          [("instant", Json.num t),
           ("contains", Json.bool (g.contains t)),
           ("predecessor", optJson (fun (p : Nat) => Json.num p) (g.predecessor t)),
           ("successor", Json.num (g.successor t))]) instants
      return Json.mkObj
        [("valid", Json.bool true),
         ("quantum_ps", Json.num g.quantumPs),
         ("phase_ps", Json.num g.phasePs),
         ("boundaries", boundaries),
         ("queries", queries)]
  | "verify_ceiling" =>
    let timingJson ← input.getObjVal? "timing"
    let targetPs ← field Nat input "target_ps"
    match parseTimingModel timingJson with
    | .error msg =>
      return Json.mkObj
        [("valid_model", Json.bool false),
         ("accepted", Json.bool false),
         ("error", Json.str msg)]
    | .ok m =>
      let aligned := m.alignCeiling targetPs
      match m.verifyCeiling targetPs with
      | .ok ceiling =>
        return Json.mkObj
          [("valid_model", Json.bool true),
           ("accepted", Json.bool true),
           ("ceiling_ps", Json.num ceiling),
           ("aligned_ps", Json.num aligned)]
      | .error msg =>
        return Json.mkObj
          [("valid_model", Json.bool true),
           ("accepted", Json.bool false),
           ("aligned_ps", Json.num aligned),
           ("error", Json.str msg)]
  | "position_ops" =>
    let posJson ← input.getObjVal? "position"
    let pos ← parsePosition posJson
    let maxMicrosteps := fieldOr Nat input "max_microsteps" 1024
    let deltaPs := nat input "delta_ps"
    let pubJson :=
      match pos.reactionPublication maxMicrosteps with
      | .ok next => Json.mkObj [("ok", Json.bool true), ("position", positionJson next)]
      | .error msg => Json.mkObj [("ok", Json.bool false), ("error", Json.str msg)]
    let advJson :=
      match pos.advancePs deltaPs with
      | .ok next => Json.mkObj [("ok", Json.bool true), ("position", positionJson next)]
      | .error msg => Json.mkObj [("ok", Json.bool false), ("error", Json.str msg)]
    let cmpJson :=
      match (input.getObjVal? "other").toOption with
      | none => Json.null
      | some oj =>
        match parsePosition oj with
        | .ok other =>
          let rel := if pos.lt other then "lt" else if pos == other then "eq" else "gt"
          Json.str rel
        | .error _ => Json.null
    return Json.mkObj
      [("ticks_per_instruction", Json.num TICKS_PER_INSTRUCTION),
       ("ticks_per_ns", Json.num TICKS_PER_NS),
       ("reaction_publication", pubJson),
       ("advance_ps", advJson),
       ("compare", cmpJson)]
  | other => .error s!"unknown time-grid op '{other}'"

/-! ## `rng-domain` command -/

private def parseKey (j : Json) : Except String DecisionKey := do
  let rootSeed ← field Nat j "root_seed"
  let domain ← field String j "domain"
  let name ← field String j "name"
  let event : Option (List UInt8) :=
    match fieldOpt (List Nat) j "event" with
    | some ns => some (ns.map UInt8.ofNat)
    | none =>
      match fieldOpt String j "event_text" with
      | some txt => some txt.toUTF8.toList
      | none => none
  let pos := nat j "pos"
  return { rootSeed, domain, name, event, pos }

private def parseObjectKind (s : String) : Except String ObjectKind :=
  match s with
  | "campaign-fact" => .ok .campaignFact
  | "campaign-snapshot" => .ok .campaignSnapshot
  | "merkle-node" => .ok .merkleNode
  | "scenario" => .ok .scenario
  | "configuration" => .ok .configuration
  | "policy" => .ok .policy
  | "exact-manifest" => .ok .exactManifest
  | "ram-extent" => .ok .ramExtent
  | "disk-extent" => .ok .diskExtent
  | "device-state" => .ok .deviceState
  | "observation" => .ok .observation
  | "finding" => .ok .finding
  | "projection" => .ok .projection
  | "trace" => .ok .trace
  | other => .error s!"unknown object kind '{other}'"

private def runRngDomain (input : Json) : Except String Json := do
  let op ← field String input "op"
  match op with
  | "admit_algorithm" =>
    let alg ← field String input "algorithm"
    match admitAlgorithm alg with
    | .ok () =>
      return Json.mkObj [("accepted", Json.bool true), ("algorithm", Json.str alg)]
    | .error (.legacyAlgorithmRejected _) =>
      return Json.mkObj
        [("accepted", Json.bool false), ("reason", Json.str "legacy_algorithm_rejected")]
    | .error (.unsupportedAlgorithm _) =>
      return Json.mkObj
        [("accepted", Json.bool false), ("reason", Json.str "unsupported_algorithm")]
  | "compare_keys" =>
    let left ← input.getObjVal? "left" >>= parseKey
    let right ← input.getObjVal? "right" >>= parseKey
    let encLeft := encodeKey left
    let encRight := encodeKey right
    return Json.mkObj
      [("keys_equal", Json.bool (left == right)),
       ("encodings_equal", Json.bool (encLeft == encRight)),
       ("left_len", Json.num encLeft.length),
       ("right_len", Json.num encRight.length)]
  | "counterexample_no_length_prefix" =>
    let rootSeed := fieldOr Nat input "root_seed" 42
    let domA ← field String input "domain_a"
    let nameA ← field String input "name_a"
    let domB ← field String input "domain_b"
    let nameB ← field String input "name_b"
    let strictEqual :=
      encodeStreamWith {} rootSeed domA nameA == encodeStreamWith {} rootSeed domB nameB
    let weakenedEqual :=
      encodeStreamWith noLengthPrefix rootSeed domA nameA ==
        encodeStreamWith noLengthPrefix rootSeed domB nameB
    return Json.mkObj
      [("strict_collides", Json.bool strictEqual),
       ("no_length_prefix_collides", Json.bool weakenedEqual)]
  | "content_tag_disjoint" =>
    let domA ← field String input "domain_a"
    let kindA ← field String input "kind_a" >>= parseObjectKind
    let verA := fieldOr Nat input "version_a" 1
    let domB ← field String input "domain_b"
    let kindB ← field String input "kind_b" >>= parseObjectKind
    let verB := fieldOr Nat input "version_b" 1
    let payload := fieldOr (List Nat) input "payload" []
    let tagA : ContentTag := { domain := domA, kind := kindA, version := verA }
    let tagB : ContentTag := { domain := domB, kind := kindB, version := verB }
    return Json.mkObj
      [("tags_equal", Json.bool (tagA == tagB)),
       ("envelopes_equal", Json.bool (tagA.envelope payload == tagB.envelope payload))]
  | other => .error s!"unknown rng-domain op '{other}'"

/-! ## `order-key` command -/

private def parseDeliveryKey (j : Json) : Except String DeliveryKey := do
  let virtualTime ← field Nat j "virtual_time"
  let consumer ← field Nat j "consumer"
  let producer ← field Nat j "producer"
  let seq ← field Nat j "seq"
  return { virtualTime, consumer, producer, seq }

private def deliveryKeyJson (k : DeliveryKey) : Json :=
  Json.mkObj
    [("virtual_time", Json.num k.virtualTime),
     ("consumer", Json.num k.consumer),
     ("producer", Json.num k.producer),
     ("seq", Json.num k.seq)]

private def orderingName : Ordering → String
  | .lt => "lt"
  | .eq => "eq"
  | .gt => "gt"

private def runOrderKey (input : Json) : Except String Json := do
  let keys ← (items input "keys").mapM parseDeliveryKey
  let sorted := DeliveryKey.canonicalSort keys
  let cmpJson ←
    match (input.getObjVal? "left").toOption, (input.getObjVal? "right").toOption with
    | some lj, some rj => do
      let l ← parseDeliveryKey lj
      let r ← parseDeliveryKey rj
      pure (Json.str (orderingName (DeliveryKey.cmp l r)))
    | _, _ => pure Json.null
  return Json.mkObj
    [("sorted", listJson deliveryKeyJson sorted),
     ("compare", cmpJson)]

/-! ## `trace-profile` command -/

private def parseChannelName (name : String) : Except String TraceChannel :=
  match TraceChannel.ofName? name with
  | some ch => .ok ch
  | none => .error s!"unknown trace channel '{name}'"

private def parseProfileName (name : String) : Except String TraceProfile :=
  match TraceProfile.ofName? name with
  | some p => .ok p
  | none => .error s!"unknown trace profile '{name}'"

private def parseRequirement (j : Json) : Except String ChannelRequirement := do
  let chName ← field String j "channel"
  let channel ← parseChannelName chName
  let minPayloadCapBytes :=
    match fieldOpt Nat j "min_payload_bytes" with
    | some n => n
    | none => nat j "min_payload_cap_bytes"
  return { channel, minPayloadCapBytes }

private def runTraceProfile (input : Json) : Except String Json := do
  let profileName ← field String input "profile"
  let profile ← parseProfileName profileName
  let extraNames := fieldOr (List String) input "extra_enabled" []
  let extraEnabled ← extraNames.mapM parseChannelName
  let payloadCapBytes := nat input "payload_cap_bytes"
  let reqs ← (items input "requirements").mapM parseRequirement
  let cfg : TraceConfig := { profile, extraEnabled, payloadCapBytes }
  let enabled :=
    TraceChannel.all.filter (cfg.isEnabled)
  let coverageJson :=
    match validateCoverage cfg reqs with
    | .ok () =>
      Json.mkObj [("ok", Json.bool true)]
    | .error (.missingChannel ch) =>
      Json.mkObj
        [("ok", Json.bool false),
         ("reason", Json.str "missing_channel"),
         ("channel", Json.str ch.name)]
    | .error (.insufficientPayloadCap ch reqCap actualCap) =>
      Json.mkObj
        [("ok", Json.bool false),
         ("reason", Json.str "insufficient_payload_cap"),
         ("channel", Json.str ch.name),
         ("required", Json.num reqCap),
         ("actual", Json.num actualCap)]
  return Json.mkObj
    [("profile", Json.str profile.name),
     ("enabled_channels", listJson (fun ch => Json.str ch.name) enabled),
     ("coverage", coverageJson)]

/-- Vector commands exported by `Reference.Core`. -/
def commands : List Reference.Command :=
  [("time-grid", runTimeGrid),
   ("rng-domain", runRngDomain),
   ("order-key", runOrderKey),
   ("trace-profile", runTraceProfile)]

end Reference.Core
