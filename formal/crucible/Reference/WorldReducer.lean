import Crucible.Core.RngExec
import Crucible.Crypto.Blake3
import Crucible.Crypto.StableHasher
import Crucible.Device.NetLinkExec
import Crucible.Engine.FaultSignal.Catalog
import Crucible.Engine.Scheduler.EventCodec
import Crucible.Engine.Scheduler.WorldReducer
import Crucible.Engine.Trigger.ConditionsExec
import Reference.Json
import Reference.Run

/-!
# Reference command `"world-reducer"`

Exposes the `"world-reducer"` vector command dispatching on `"mode"`:

* `"catalog_manifest"` — emits all **56 canonical `EventKind`s** from
  `EVENT_KIND_CATALOG` v8 (43 Causal + 13 Observational, sorted alphabetically,
  with exact `sources`, `attributes`, and BLAKE3 catalog hash), all **17
  `ConditionKind`s** (13 leaves + 4 combinators, exact binary tags `0..16`),
  and wire-codec framing constants (`CRUCIBLE-ELOGSEG` v6,
  `CRUCIBLE-RUN-JOURNAL-V1\0` v1, 8 MiB seal target).
* `"condition_eval"` — evaluates `Condition` ASTs across all 17 node kinds,
  roundtrips `"crucible.predicate.v2\0"` compact binary (plus fail-closed
  unknown tag rejection), drives `ConsoleAutomaton`, computes
  `conditionDistanceToSatisfaction`, steps `EventGraphState` +
  `toCompactBinary` (`"crucible.event-graph-state.v2\0"`), and runs
  `HostAssertionEvaluator` + `canonicalBytes`
  (`"crucible.host-assertion-continuation.v2\0"` CBOR).
* `"event_codec"` — encodes/decodes `CRUCIBLE-ELOGSEG` v6 binary segments,
  tests fail-closed rejection (bad magic, version ≠ 6, unknown event kind tag,
  trailing bytes), computes `EventLogOffset` rolling prefix hashes
  (`"crucible.scheduler.event-log.prefix.v2"`), and runs `RunJournalWriter`
  (`CRUCIBLE-RUN-JOURNAL-V1\0` CBOR segments, `ContentId(Trace, 1)`, O(1)
  BLAKE3 `EntryPrefixDigest`, `CausalPrefixDigest`, `SegmentChainDigest`, and
  size-threshold sealing).
* `"reduce_world"` — executes `pickNextHorizon` (`ConservativeFloor`),
  multi-quantum `reduceWorld` over `GuestTapeStep`s, `commitConcurrentGuestSteps`
  across distinct-node arrival permutations verifying bit-identical outputs, and
  fail-closed rejection of ceiling overruns, unknown event kinds, and unknown
  fault effect keys.
-/

open Lean
open Crucible.Core.RngExec (DecisionRng)
open Crucible.Crypto.Blake3 (bytesToHex bytesOfHex?)
open Crucible.Crypto.StableHasher (MaterialHash)
open Crucible.Device.NetLinkExec (LinkFaults NetLinkState)
open Crucible.Engine.Scheduler.EventCodec
open Crucible.Engine.Scheduler.WorldReducer
open Crucible.Engine.Trigger.ConditionsExec

namespace Reference.WorldReducer

/-! ## Common JSON parsing & rendering helpers -/

private def fieldOptObj (j : Json) (key : String) : Option Json :=
  match j.getObjVal? key with
  | .ok Json.null => none
  | .ok v => some v
  | .error _ => none

private def parseHex (j : Json) (key : String) (default : ByteArray := ByteArray.empty) :
    Except String ByteArray := do
  match fieldOpt String j key with
  | none => return default
  | some s =>
    match bytesOfHex? s with
    | some bs => return bs
    | none => throw s!"invalid hex in '{key}'"

private def parseBytesOrUtf8 (j : Json) (hexKey utf8Key : String) : Except String ByteArray := do
  match fieldOpt String j hexKey with
  | some h =>
    match bytesOfHex? h with
    | some bs => return bs
    | none => throw s!"invalid hex in '{hexKey}'"
  | none =>
    match fieldOpt String j utf8Key with
    | some s => return s.toUTF8
    | none => return ByteArray.empty

private def parseU64 (j : Json) (key : String) (default : UInt64 := 0) : UInt64 :=
  UInt64.ofNat (fieldOr Nat j key default.toNat)

private def parseU32 (j : Json) (key : String) (default : UInt32 := 0) : UInt32 :=
  UInt32.ofNat (fieldOr Nat j key default.toNat)

private def parseOptU64 (j : Json) (key : String) : Option UInt64 :=
  (fieldOpt Nat j key).map UInt64.ofNat

private def parseNodeLifecycle (s : String) : Except String NodeLifecycle :=
  match s with
  | "started" | "Started" => .ok .started
  | "crashed" | "Crashed" => .ok .crashed
  | "hung" | "Hung" => .ok .hung
  | "exited" | "Exited" => .ok .exited
  | _ => .error s!"unknown NodeLifecycle '{s}'"

private def parseIoEventKind (s : String) : Except String IoEventKind :=
  match s with
  | "any" | "Any" => .ok .any
  | "block-read" | "block_read" | "BlockRead" => .ok .blockRead
  | "block-write" | "block_write" | "BlockWrite" => .ok .blockWrite
  | "fsync" | "Fsync" => .ok .fsync
  | "ninep" | "nine_p" | "NineP" => .ok .nineP
  | "network" | "Network" => .ok .network
  | _ => .error s!"unknown IoEventKind '{s}'"

private def parseMemoryWidth (s : String) : Except String MemoryWidth :=
  match s with
  | "u8" | "U8" => .ok .u8
  | "u16" | "U16" => .ok .u16
  | "u32" | "U32" => .ok .u32
  | "u64" | "U64" => .ok .u64
  | _ => .error s!"unknown MemoryWidth '{s}'"

private def parseMemoryCmp (s : String) : Except String MemoryCmp :=
  match s with
  | "eq" | "Eq" => .ok .eq
  | "ne" | "Ne" => .ok .ne
  | "lt" | "Lt" => .ok .lt
  | "le" | "Le" => .ok .le
  | "gt" | "Gt" => .ok .gt
  | "ge" | "Ge" => .ok .ge
  | _ => .error s!"unknown MemoryCmp '{s}'"

private def parseAssertionPhase (s : String) : Except String AssertionPhase :=
  match s with
  | "satisfied" | "Satisfied" => .ok .satisfied
  | "violated" | "Violated" => .ok .violated
  | _ => .error s!"unknown AssertionPhase '{s}'"

private def parseGuestAssertionKind (s : String) : Except String GuestAssertionKind :=
  match s with
  | "always" | "Always" => .ok .always
  | "sometimes" | "Sometimes" => .ok .sometimes
  | "reachable" | "Reachable" => .ok .reachable
  | "unreachable" | "Unreachable" => .ok .unreachable
  | _ => .error s!"unknown GuestAssertionKind '{s}'"

private def parseWhiteBoxPolicy (s : String) : Except String WhiteBoxPolicy :=
  match s with
  | "enabled" | "Enabled" => .ok .enabled
  | "disabled" | "Disabled" => .ok .disabled
  | _ => .error s!"unknown WhiteBoxPolicy '{s}'"

private def parseEvaluationPointKind (s : String) : Except String EvaluationPointKind :=
  match s with
  | "genesis" | "Genesis" => .ok .genesis
  | "event_boundary" | "EventBoundary" => .ok .eventBoundary
  | "quantum_boundary" | "QuantumBoundary" => .ok .quantumBoundary
  | "rendezvous_boundary" | "RendezvousBoundary" => .ok .rendezvousBoundary
  | "assertion_deadline" | "AssertionDeadline" => .ok .assertionDeadline
  | _ => .error s!"unknown EvaluationPointKind '{s}'"

private def parseFramePredicate (j : Json) : Except String FramePredicate := do
  let kind ← field String j "kind"
  match kind with
  | "any" => .ok .any
  | "exact" => .ok (.exact (← parseBytesOrUtf8 j "hex" "utf8"))
  | "contains" => .ok (.contains (← parseBytesOrUtf8 j "hex" "utf8"))
  | "prefix" | "prefix_bytes" => .ok (.prefixBytes (← parseBytesOrUtf8 j "hex" "utf8"))
  | _ => .error s!"unknown FramePredicate kind '{kind}'"

private def parseCodePoint (j : Json) : Except String CodePoint := do
  let kind ← field String j "kind"
  match kind with
  | "guest_address" => .ok (.guestAddress (parseU64 j "address"))
  | "symbol" => .ok (.symbol (← field String j "name"))
  | _ => .error s!"unknown CodePoint kind '{kind}'"

private def parseMemPlace (j : Json) : Except String MemPlace := do
  let kind ← field String j "kind"
  let w ← parseMemoryWidth (fieldOr String j "width" "u64")
  match kind with
  | "physical_address" => .ok (.physicalAddress (parseU64 j "address") w)
  | "virtual_address" => .ok (.virtualAddress (parseU64 j "address") w)
  | "symbol" => .ok (.symbol (← field String j "name") w)
  | "register" => .ok (.register (← field String j "name") w)
  | _ => .error s!"unknown MemPlace kind '{kind}'"

private def parseResolvedMemPlace (j : Json) : Except String ResolvedMemPlace := do
  let kind ← field String j "kind"
  let wb := UInt8.ofNat (fieldOr Nat j "width_bytes" 8)
  match kind with
  | "physical_address" => .ok (.physicalAddress (parseU64 j "address") wb)
  | "register" => .ok (.register (← field String j "name") wb)
  | _ => .error s!"unknown ResolvedMemPlace kind '{kind}'"

private def parseConditionFuel : Nat → Json → Except String Condition
  | 0, _ => .error "condition JSON nesting exceeded"
  | fuel + 1, j => do
    let kind ← field String j "kind"
    match kind with
    | "at" => .ok (.at (parseU64 j "ticks"))
    | "after" => .ok (.after (parseU64 j "duration") (← field String j "of"))
    | "timer" => .ok (.timer (← field String j "name"))
    | "network-match" | "network_match" =>
      let link := fieldOpt String j "link"
      let predJson ← field Json j "predicate"
      let fp ← parseFramePredicate predJson
      .ok (.networkMatch link fp)
    | "console-match" | "console_match" =>
      .ok (.consoleMatch (← field String j "node") (← field String j "pattern"))
    | "coverage-point" | "coverage_point" =>
      let ptJson ← field Json j "point"
      .ok (.coveragePoint (← field String j "node") (← parseCodePoint ptJson))
    | "memory-predicate" | "memory_predicate" =>
      let plJson ← field Json j "place"
      let cmp ← parseMemoryCmp (← field String j "cmp")
      .ok (.memoryPredicate (← field String j "node") (← parseMemPlace plJson) cmp (parseU64 j "value"))
    | "io-pattern" | "io_pattern" =>
      .ok (.ioPattern (← field String j "node") (← parseIoEventKind (← field String j "io_kind")))
    | "node-state" | "node_state" =>
      .ok (.nodeState (← field String j "node") (← parseNodeLifecycle (← field String j "state")))
    | "assertion-state" | "assertion_state" =>
      .ok (.assertionState (← field String j "name") (← parseAssertionPhase (← field String j "state")))
    | "quiescent" => .ok .quiescent
    | "named" =>
      let name ← field String j "name"
      let nodes := fieldOr (List String) j "nodes" []
      .ok (.named name nodes)
    | "guest-marker" | "guest_marker" => .ok (.guestMarker (← field String j "marker"))
    | "all-of" | "all_of" =>
      let ps ← (items j "predicates").mapM (parseConditionFuel fuel)
      .ok (.allOf ps)
    | "any-of" | "any_of" =>
      let ps ← (items j "predicates").mapM (parseConditionFuel fuel)
      .ok (.anyOf ps)
    | "once" =>
      let p ← parseConditionFuel fuel (← field Json j "predicate")
      .ok (.once p)
    | "not" =>
      let p ← parseConditionFuel fuel (← field Json j "predicate")
      .ok (.not p)
    | _ => .error s!"unknown Condition kind '{kind}'"

private def parseCondition (j : Json) : Except String Condition :=
  parseConditionFuel 64 j

private def parseObservablePayload (j : Json) : Except String ObservableEventPayload := do
  let kind ← field String j "kind"
  match kind with
  | "network_delivered" =>
    .ok (.networkDelivered (fieldOpt String j "link") (← parseBytesOrUtf8 j "payload_hex" "payload_utf8"))
  | "console_output" =>
    .ok (.consoleOutput (← field String j "node") (← parseBytesOrUtf8 j "bytes_hex" "bytes_utf8"))
  | "coverage_block" =>
    .ok (.coverageBlock (parseU64 j "icount") (← field String j "node")
      (parseU64 j "guest_pc") (parseU32 j "block_len" 4))
  | "coverage_marker" =>
    .ok (.coverageMarker (parseU64 j "icount") (← field String j "node") (← field String j "marker"))
  | "memory_sample" =>
    .ok (.memorySample (parseU64 j "icount") (← field String j "node")
      (← parseResolvedMemPlace (← field Json j "place")) (parseU64 j "value"))
  | "io_completion" =>
    .ok (.ioCompletion (← field String j "node")
      (← parseIoEventKind (← field String j "io_kind"))
      (← parseBytesOrUtf8 j "payload_hex" "payload_utf8"))
  | "node_state" =>
    .ok (.nodeState (← field String j "node") (← parseNodeLifecycle (← field String j "state")))
  | "assertion_state_changed" =>
    .ok (.assertionStateChanged (← field String j "name") (← parseAssertionPhase (← field String j "state")))
  | "guest_marker" =>
    .ok (.guestMarker (parseU64 j "icount") (← field String j "node") (← field String j "marker"))
  | "guest_semantic_marker" =>
    .ok (.guestSemanticMarker (parseU64 j "icount") (← field String j "node")
      (← field String j "marker") (fieldOr String j "instance_key" ""))
  | "guest_assertion_marker" =>
    let ic := parseU64 j "icount"
    let node ← field String j "node"
    let id ← field String j "id"
    let msg := fieldOr String j "message" ""
    let gkind ← parseGuestAssertionKind (← field String j "assertion_kind")
    let cond := flag j "condition"
    let mustHit := flag j "must_hit"
    let loc := fieldOr String j "location" ""
    .ok (.guestAssertionMarker ic node
      { id, message := msg, kind := gkind, condition := cond, mustHit, details := [], location := loc })
  | _ => .error s!"unknown ObservableEventPayload kind '{kind}'"

private def parseConditionEnv (j : Json) : Except String ConditionEnv := do
  let atTicks := parseU64 j "at_ticks"
  let pk ← parseEvaluationPointKind (fieldOr String j "point_kind" "quantum_boundary")
  let eventsCount := parseU64 j "events_count" 1
  let quiescent := fieldOpt Bool j "quiescent"
  let lastEventFirings ← (items j "last_firing").mapM fun entry => do
    .ok (← field String entry "event", parseU64 entry "ticks")
  let timerFires ← (items j "timer_fires").mapM fun entry => do
    .ok (← field String entry "name", parseU64 entry "ticks")
  let obs ← (items j "observable_events").mapM fun entry => do
    let t := parseU64 entry "at_ticks" atTicks
    let p ← parseObservablePayload entry
    .ok { atTicks := t, payload := p }
  let wbp ← (items j "white_box_policies").mapM fun entry => do
    .ok (← field String entry "node", ← parseWhiteBoxPolicy (← field String entry "policy"))
  let namedOracle ← (items j "named_oracle").mapM fun entry => do
    let name ← field String entry "name"
    let nodes := fieldOr (List String) entry "nodes" []
    let v := flag entry "value"
    .ok (name, nodes, v)
  .ok
    { atTicks
      pointKind := pk
      eventsCount
      lastEventFirings
      timerFires
      observableEvents := obs
      quiescent
      whiteBoxPolicies := wbp
      namedOracle }

/-! ## Mode 1: `catalog_manifest` -/

private def runCatalogManifest : Json :=
  Json.mkObj [
    ("event_kind_catalog_version", toJson EVENT_KIND_CATALOG_VERSION.toNat),
    ("event_kind_count", toJson EventKind.all.length),
    ("causal_event_kind_count", toJson EventKind.causalKinds.length),
    ("observational_event_kind_count", toJson EventKind.observationalKinds.length),
    ("event_kind_catalog_hash_hex", toJson eventKindCatalogHash.toHex),
    ("event_kinds", listJson (fun k =>
      Json.mkObj [
        ("kind", toJson k.toStr),
        ("class", toJson k.eventClass.label),
        ("sources", listJson toJson k.sources),
        ("attributes", listJson toJson k.attributes)
      ]) EventKind.all),
    ("condition_kind_count", toJson ConditionKind.all.length),
    ("condition_leaf_count", toJson ConditionKind.leaves.length),
    ("condition_combinator_count", toJson ConditionKind.combinators.length),
    ("condition_kinds", listJson (fun c =>
      Json.mkObj [
        ("kind", toJson c.asStr),
        ("binary_tag", toJson c.binaryTag.toNat),
        ("is_combinator", toJson c.isCombinator)
      ]) ConditionKind.all),
    ("elogseg_magic_hex", toJson (bytesToHex EVENT_LOG_SEGMENT_BINARY_MAGIC)),
    ("elogseg_version", toJson EVENT_LOG_SEGMENT_BINARY_VERSION.toNat),
    ("run_journal_magic_hex", toJson (bytesToHex RUN_JOURNAL_SEGMENT_MAGIC)),
    ("run_journal_schema_version", toJson RUN_JOURNAL_SEGMENT_SCHEMA_VERSION.toNat),
    ("run_journal_seal_target_bytes", toJson RUN_JOURNAL_SEAL_TARGET_BYTES)
  ]

/-! ## Mode 2: `condition_eval` -/

private def parseHostProperty (j : Json) : Except String HostProperty := do
  let q ← field String j "quantifier"
  match q with
  | "always" => .ok (.always (← parseCondition (← field Json j "predicate")))
  | "sometimes" => .ok (.sometimes (← parseCondition (← field Json j "predicate")))
  | "eventually" =>
    let trig ← parseCondition (← field Json j "trigger")
    let prop ← parseCondition (← field Json j "property")
    let dl := parseU64 j "deadline_ticks"
    .ok (.eventually trig prop dl)
  | "after_quiescence" => .ok (.afterQuiescence (← parseCondition (← field Json j "predicate")))
  | "reachable" =>
    let pred ← parseCondition (← field Json j "predicate")
    let exp ← match fieldOr String j "expectation" "reachable_fail" with
      | "reachable_warn" => .ok (ReachabilityExpectation.reachable .warn)
      | "reachable_fail" => .ok (ReachabilityExpectation.reachable .fail)
      | "unreachable" => .ok ReachabilityExpectation.unreachable
      | other => .error s!"unknown ReachabilityExpectation '{other}'"
    .ok (.reachable pred exp)
  | _ => .error s!"unknown HostProperty quantifier '{q}'"

private def parseHostAssertionDef (j : Json) : Except String HostAssertionDef := do
  .ok
    { id := ← field String j "id"
      message := fieldOr String j "message" ""
      property := ← parseHostProperty j }

private def parseTriggerAction (j : Json) : Except String TriggerAction := do
  let kind := fieldOr String j "action_kind" "pass"
  match kind with
  | "pass" => .ok .pass
  | "fail" => .ok (.fail (fieldOr String j "reason" "failed"))
  | "arm_timer" => .ok (.armTimer (← field String j "timer_name") (parseU64 j "delay_ticks"))
  | "cancel_timer" => .ok (.cancelTimer (← field String j "timer_name"))
  | "start_node" => .ok (.startNode (← field String j "node"))
  | "stop_node" => .ok (.stopNode (← field String j "node"))
  | "create_savepoint" => .ok (.createSavepoint (← field String j "savepoint"))
  | "log" => .ok (.log .info (fieldOr String j "message" ""))
  | other => .error s!"unknown TriggerAction kind '{other}'"

private def parseGraphEvent (j : Json) : Except String GraphEvent := do
  let evId ← field String j "id"
  let trig ← match fieldOptObj j "trigger" with
    | some tj => .ok (some (← parseCondition tj))
    | none => .ok none
  let act ← parseTriggerAction j
  let pol := match fieldOr String j "policy" "once" with
    | "repeatable" => FirePolicy.repeatable
    | _ => FirePolicy.once
  .ok { id := evId, trigger := trig, action := act, policy := pol }

private def runConditionEval (input : Json) : Except String Json := do
  let op := fieldOr String input "op" "evaluate"
  match op with
  | "evaluate" =>
    let cond ← parseCondition (← field Json input "condition")
    let env ← parseConditionEnv ((fieldOptObj input "env").getD (Json.mkObj []))
    let initLatches ← (items input "once_latches").mapM parseCondition
    let (sat, nextLatches) := evaluateCondition env initLatches cond
    let dist := conditionDistanceToSatisfaction env initLatches cond
    let bin := cond.toCompactBinary
    let roundtripOk := match Condition.fromCompactBinary bin with
      | .ok decoded => decoded == cond
      | .error _ => false
    .ok (Json.mkObj [
      ("kind", toJson cond.kind.asStr),
      ("binary_tag", toJson cond.kind.binaryTag.toNat),
      ("satisfied", toJson sat),
      ("distance_to_satisfaction", toJson (toString dist)),
      ("canonical_summary", toJson cond.canonicalSummary),
      ("compact_binary_hex", toJson (bytesToHex bin)),
      ("compact_binary_len", toJson bin.size),
      ("roundtrip_ok", toJson roundtripOk),
      ("once_latches_count", toJson nextLatches.length)
    ])
  | "decode_predicate" =>
    let bs ← parseHex input "hex"
    match Condition.fromCompactBinary bs with
    | .ok c =>
      .ok (Json.mkObj [
        ("ok", toJson true),
        ("kind", toJson c.kind.asStr),
        ("canonical_summary", toJson c.canonicalSummary)
      ])
    | .error err =>
      .ok (Json.mkObj [
        ("ok", toJson false),
        ("error", toJson err)
      ])
  | "console_automaton" =>
    let pat ← field String input "pattern"
    let plain := ConsoleAutomaton.isPlainLiteralRegex pat
    let chunks ← (items input "chunks").mapM fun c => parseBytesOrUtf8 c "hex" "utf8"
    let rec runChunks (a : ConsoleAutomaton) (acc : List Bool) : List ByteArray → ConsoleAutomaton × List Bool
      | [] => (a, acc.reverse)
      | ch :: rest =>
        let (a', newly) := a.feedDetectNewMatch ch
        runChunks a' (newly :: acc) rest
    let (finalAut, chunkHits) := runChunks (ConsoleAutomaton.new pat.toUTF8) [] chunks
    .ok (Json.mkObj [
      ("pattern", toJson pat),
      ("is_plain_literal_regex", toJson plain),
      ("ever_matched", toJson finalAut.matched),
      ("chunk_new_matches", listJson toJson chunkHits)
    ])
  | "event_graph" =>
    let events ← (items input "events").mapM parseGraphEvent
    let steps ← (items input "steps").mapM parseConditionEnv
    let (finalState, stepFirings) := steps.foldl (fun (acc : EventGraphState × List (List EventFiring)) env =>
      let (st', fired) := acc.1.evaluateStep events env
      (st', acc.2 ++ [fired])) (EventGraphState.empty, [])
    let bin := finalState.toCompactBinary
    let roundtripOk := match EventGraphState.fromCompactBinary bin with
      | .ok decoded => decoded == finalState
      | .error _ => false
    .ok (Json.mkObj [
      ("step_firings", listJson (fun fs =>
        listJson (fun f => Json.mkObj [
          ("event", toJson f.eventId),
          ("at_ticks", toJson f.atTicks.toNat),
          ("action_kind", toJson f.action.kindLabel),
          ("condition_summary", toJson f.conditionSummary)
        ]) fs) stepFirings),
      ("consumed_once", listJson toJson finalState.consumedOnce),
      ("compact_binary_hex", toJson (bytesToHex bin)),
      ("compact_binary_len", toJson bin.size),
      ("roundtrip_ok", toJson roundtripOk)
    ])
  | "host_assertions" =>
    let defs ← (items input "assertions").mapM parseHostAssertionDef
    let steps ← (items input "steps").mapM parseConditionEnv
    let doFinalize := flag input "finalize"
    let zeroHash : MaterialHash := ⟨ByteArray.mk (Array.replicate 32 0)⟩
    let stepOffset (env : ConditionEnv) : EventLogOffsetWire :=
      { prefixHash := zeroHash, appendedSegment := none, bytes := 0, events := env.eventsCount }
    let hasTerminalQuiescence : Option Bool :=
      match steps.reverse with
      | lastEnv :: _ => if lastEnv.quiescent == some true then some true else none
      | [] => none
    let ev0 : HostAssertionEvaluator :=
      { HostAssertionEvaluator.new defs with terminalQuiescence := hasTerminalQuiescence }
    let ev1 := steps.foldl (fun acc env => acc.observePrefix env (some (stepOffset env))) ev0
    let evFinal :=
      if doFinalize then
        match steps.reverse with
        | lastEnv :: _ => ev1.finalizePrefix lastEnv (some (stepOffset lastEnv))
        | [] => ev1.finalizePrefix { atTicks := 0 } (some (stepOffset { atTicks := 0 }))
      else ev1
    let canonBytes := evFinal.canonicalBytes
    let canonDigest := Crucible.Crypto.Blake3.hash canonBytes
    .ok (Json.mkObj [
      ("assertions", listJson (fun st =>
        Json.mkObj [
          ("id", toJson st.assertion.id),
          ("lifecycle", toJson st.lifecycle.serdeName),
          ("terminal_kind", optJson (fun t => toJson t.kind.serdeName) st.terminal),
          ("terminal_at_ticks", optJson (fun t => toJson t.atTicks.toNat) st.terminal)
        ]) evFinal.states),
      ("guest_markers", listJson (fun gm =>
        Json.mkObj [
          ("id", toJson gm.id),
          ("lifecycle", toJson gm.lifecycle.serdeName),
          ("terminal_kind", optJson (fun t => toJson t.kind.serdeName) gm.terminal)
        ]) evFinal.guestMarkerStates),
      ("canonical_bytes_hex", toJson (bytesToHex canonBytes)),
      ("canonical_bytes_len", toJson canonBytes.size),
      ("canonical_bytes_blake3_hex", toJson canonDigest.toHex)
    ])
  | other => .error s!"unknown condition_eval op '{other}'"

/-! ## Mode 3: `event_codec` -/

private def parseEventSource (j : Json) : Except String EventSource := do
  let kind := fieldOr String j "kind" "engine"
  match kind with
  | "engine" => .ok .engine
  | "scenario" => .ok (.scenario (← field String j "event"))
  | "node" => .ok (.node (← field String j "node"))
  | "guest" => .ok (.guest (← field String j "node"))
  | "command" => .ok (.command (parseU64 j "command_id"))
  | _ => .error s!"unknown EventSource kind '{kind}'"

private def parseEventLevel (s : String) : Except String EventLevel :=
  match s with
  | "trace" | "Trace" => .ok .trace
  | "debug" | "Debug" => .ok .debug
  | "info" | "Info" => .ok .info
  | "warn" | "Warn" => .ok .warn
  | "error" | "Error" => .ok .error
  | _ => .error s!"unknown EventLevel '{s}'"

private def parseEventLogClass (s : String) : Except String EventLogClass :=
  match s with
  | "causal" | "Causal" => .ok .causal
  | "observational" | "Observational" => .ok .observational
  | _ => .error s!"unknown EventLogClass '{s}'"

private def parseEventAttrValue (j : Json) : Except String EventAttributeValue := do
  let t ← field String j "type"
  match t with
  | "bool" => .ok (.bool (flag j "value"))
  | "u64" => .ok (.u64 (parseU64 j "value"))
  | "u128" => .ok (.u128 (nat j "value"))
  | "string" => .ok (.string (← field String j "value"))
  | "bytes" => .ok (.bytes (← parseBytesOrUtf8 j "hex" "utf8"))
  | "node" => .ok (.node (← field String j "value"))
  | "event" => .ok (.event (← field String j "value"))
  | "virtual_time" => .ok (.virtualTime (parseU64 j "value"))
  | "icount" => .ok (.icount (parseU64 j "value"))
  | "level" => .ok (.level (← parseEventLevel (← field String j "value")))
  | _ => .error s!"unknown EventAttributeValue type '{t}'"

private def parseEntryPayloadBody (j : Json) : Except String EntryPayloadBody := do
  let kind := fieldOr String j "kind" "evaluation_boundary"
  match kind with
  | "evaluation_boundary" =>
    match fieldOr String j "boundary" "quantum" with
    | "quantum" | "Quantum" => .ok (.evaluationBoundary .quantum)
    | "rendezvous" | "Rendezvous" => .ok (.evaluationBoundary .rendezvous)
    | other => .error s!"unknown EvaluationBoundaryKind '{other}'"
  | "diagnostic" =>
    let name ← field String j "name"
    let lvl ← parseEventLevel (fieldOr String j "level" "info")
    let details ← (items j "details").mapM fun kv => do
      .ok (← field String kv "key", ← parseEventAttrValue kv)
    .ok (.diagnostic name lvl details)
  | "observable_console_output" =>
    .ok (.observableConsoleOutput (← field String j "node") (← parseBytesOrUtf8 j "hex" "utf8"))
  | "observable_node_state" =>
    .ok (.observableNodeState (← field String j "node") (← parseNodeLifecycle (← field String j "state")))
  | "observable_assertion_state_changed" =>
    .ok (.observableAssertionStateChanged (← field String j "name")
      (← parseAssertionPhase (← field String j "state")))
  | "raw_material" =>
    .ok (.rawMaterial (← field String j "tag") (← field String j "lines"))
  | _ => .error s!"unknown EntryPayloadBody kind '{kind}'"

private def parseEventLogEntry (j : Json) : Except String EventLogEntry := do
  let seq := parseU64 j "sequence"
  let vt := parseU64 j "at_virtual_time_ticks"
  let tick := parseU64 j "at_tick" vt
  let stampNode := fieldOpt String j "at_node"
  let stampRetired := parseOptU64 j "at_raw_retired"
  let atTime : EventLogTime :=
    { virtualTimeTicks := vt, stampNode, stampTick := tick, stampRetired }
  let source ← match fieldOptObj j "source" with
    | some sj => parseEventSource sj
    | none => .ok .engine
  let level ← parseEventLevel (fieldOr String j "level" "info")
  let kind ← field String j "kind"
  let evClass ← match fieldOpt String j "class" with
    | some cs => parseEventLogClass cs
    | none =>
      match EventKind.fromStr? kind with
      | some ck => .ok ck.eventClass
      | none => .ok .observational
  let attrs ← (items j "attributes").mapM fun kv => do
    .ok (← field String kv "key", ← parseEventAttrValue kv)
  let body ← match fieldOptObj j "body" with
    | some bj => parseEntryPayloadBody bj
    | none => .ok (.evaluationBoundary .quantum)
  .ok (EventLogEntry.build seq atTime source level evClass { kind, attributes := attrs } body)

private def renderDecodeError : ElogsegDecodeError → String
  | .truncated f => s!"truncated:{f}"
  | .invalidMagic => "invalid_magic"
  | .unsupportedVersion v => s!"unsupported_version:{v.toNat}"
  | .invalidUtf8 f => s!"invalid_utf8:{f}"
  | .invalidFlag f v => s!"invalid_flag:{f}:{v.toNat}"
  | .invalidLevel v => s!"invalid_level:{v.toNat}"
  | .invalidClass v => s!"invalid_class:{v.toNat}"
  | .unknownEventKind k => s!"unknown_event_kind:{k}"
  | .classCatalogMismatch k => s!"class_catalog_mismatch:{k}"
  | .invalidBackendInputStamp s => s!"invalid_backend_input_stamp:{s.toNat}"
  | .trailingBytes n => s!"trailing_bytes:{n}"

private def runEventCodec (input : Json) : Except String Json := do
  let op := fieldOr String input "op" "encode_and_journal"
  match op with
  | "decode_event_kind" =>
    let k ← field String input "kind"
    match EventKind.fromStr? k with
    | some ck =>
      .ok (Json.mkObj [
        ("known", toJson true),
        ("kind", toJson ck.toStr),
        ("class", toJson ck.eventClass.label)
      ])
    | none =>
      .ok (Json.mkObj [
        ("known", toJson false),
        ("kind", toJson k)
      ])
  | "decode_elogseg" =>
    let bs ← parseHex input "hex"
    match decodeElogseg bs with
    | .ok seg =>
      .ok (Json.mkObj [
        ("ok", toJson true),
        ("previous_prefix_hex", toJson seg.previousPrefix.toHex),
        ("entry_count", toJson seg.entries.length),
        ("entries", listJson (fun e => Json.mkObj [
          ("sequence", toJson e.sequence.toNat),
          ("kind", toJson e.payloadKind),
          ("class", toJson e.evClass.label),
          ("content_hash_hex", toJson e.contentHash.toHex)
        ]) seg.entries)
      ])
    | .error err =>
      .ok (Json.mkObj [
        ("ok", toJson false),
        ("error", toJson (renderDecodeError err))
      ])
  | "encode_and_journal" =>
    let entries ← (items input "entries").mapM parseEventLogEntry
    let sealTarget := fieldOr Nat input "seal_target_bytes" RUN_JOURNAL_SEAL_TARGET_BYTES
    let finalizeSeal := flag input "finalize_seal"
    let includeElogsegHex := fieldOr Bool input "include_elogseg_hex" true
    let includeCborHex := flag input "include_cbor_hex"
    let w0 := RunJournalWriter.empty sealTarget
    match w0.appendEntries entries with
    | .error msg =>
      .ok (Json.mkObj [
        ("ok", toJson false),
        ("error", toJson msg)
      ])
    | .ok (w1, elogsegBytes, _) =>
      let wFinal ← if finalizeSeal then
        match w1.sealAtModeledStop with
        | .ok (wf, _) => .ok wf
        | .error msg => .error msg
      else .ok w1
      let decodeOk := match decodeElogseg elogsegBytes with
        | .ok seg => seg.entries.length == entries.length
        | .error _ => false
      let cborHex : Json :=
        if includeCborHex && !entries.isEmpty then
          match encodeRunJournalSegment entries with
          | .ok bs => toJson (bytesToHex bs)
          | .error _ => Json.null
        else Json.null
      .ok (Json.mkObj [
        ("ok", toJson true),
        ("empty_offset_prefix_hex", toJson emptyEventLogPrefix.toHex),
        ("entries", listJson (fun e => Json.mkObj [
          ("sequence", toJson e.sequence.toNat),
          ("kind", toJson e.eventPayload.kind),
          ("class", toJson e.evClass.label),
          ("content_hash_hex", toJson e.contentHash.toHex)
        ]) entries),
        ("elogseg_len", toJson elogsegBytes.size),
        ("elogseg_hex", if includeElogsegHex then toJson (bytesToHex elogsegBytes) else Json.null),
        ("elogseg_decode_ok", toJson decodeOk),
        ("next_offset_prefix_hex", toJson wFinal.offsetPrefix.toHex),
        ("offset_bytes", toJson wFinal.offset.bytes.toNat),
        ("offset_events", toJson wFinal.offset.events.toNat),
        ("entry_prefix_digest_hex", toJson wFinal.entryPrefix.digest.toHex),
        ("entry_prefix_count", toJson wFinal.entryPrefix.entryCount.toNat),
        ("causal_prefix_digest_hex", toJson wFinal.causalPrefix.digest.toHex),
        ("causal_prefix_count", toJson wFinal.causalPrefix.causalCount.toNat),
        ("segment_chain_digest_hex", toJson wFinal.segmentChain.digest.toHex),
        ("sealed_segment_count", toJson wFinal.sealedSegments.length),
        ("sealed_segments", listJson (fun s => Json.mkObj [
          ("content_id", toJson s.id.encode),
          ("first_sequence", toJson s.firstSequence.toNat),
          ("entry_count", toJson s.entryCount.toNat),
          ("encoded_bytes", toJson s.encodedBytes.toNat)
        ]) wFinal.sealedSegments),
        ("run_journal_cbor_hex", cborHex)
      ])
  | other => .error s!"unknown event_codec op '{other}'"

/-! ## Mode 4: `reduce_world` -/

private def parseNodeActivity (s : String) : Except String NodeActivity :=
  match s with
  | "runnable" => .ok .runnable
  | "idle" => .ok .idle
  | "halted" => .ok .halted
  | "done" => .ok .done
  | _ => .error s!"unknown NodeActivity '{s}'"

private def parseWorldNode (j : Json) : Except String WorldNodeState := do
  .ok
    { nodeId := ← field String j "node_id"
      counter := parseU64 j "counter" 0
      ticksPerCounter := parseU64 j "ticks_per_counter" 50
      activity := ← parseNodeActivity (fieldOr String j "activity" "runnable")
      localDeadlineTicks := parseOptU64 j "local_deadline_ticks"
      whiteBoxPolicy := ← parseWhiteBoxPolicy (fieldOr String j "white_box_policy" "disabled") }

private def parseWorldEdge (j : Json) : Except String WorldLookaheadEdge := do
  .ok
    { fromNode := ← field String j "from"
      toNode := ← field String j "to"
      latencyTicks := parseU64 j "latency_ticks" 100 }

private def parseWorldLink (j : Json) : Except String WorldLinkState := do
  let linkId ← field String j "link_id"
  let srcNode := parseU32 j "src_node" 0
  let latencyTicks := parseU64 j "latency_ticks" 50
  let floorTicks := parseU64 j "floor_ticks" (if latencyTicks == 0 then 1 else latencyTicks)
  match NetLinkState.new srcNode latencyTicks floorTicks LinkFaults.none with
  | .ok link => .ok { linkId, link }
  | .error _ => .error s!"invalid NetLinkState parameters for link '{linkId}'"

private def parseProposedEvent (j : Json) : Except String ProposedWorldEvent := do
  let kind ← field String j "kind"
  let source ← match fieldOptObj j "source" with
    | some sj => parseEventSource sj
    | none => .ok .engine
  let level ← parseEventLevel (fieldOr String j "level" "info")
  let attrs ← (items j "attributes").mapM fun kv => do
    .ok (← field String kv "key", ← parseEventAttrValue kv)
  let body ← match fieldOptObj j "body" with
    | some bj => parseEntryPayloadBody bj
    | none => .ok (.evaluationBoundary .quantum)
  let obs ← match fieldOptObj j "observable" with
    | some oj => .ok (some (← parseObservablePayload oj))
    | none => .ok none
  .ok { eventKind := kind, source, level, attributes := attrs, body, observable := obs }

private def parseGuestTapeStep (j : Json) : Except String GuestTapeStep := do
  let nodeId ← field String j "node_id"
  let beforeIcount := parseU64 j "before_icount"
  let publishedCeiling := parseU64 j "published_ceiling"
  let reachedIcount := parseU64 j "reached_icount"
  let proposedEvents ← (items j "proposed_events").mapM parseProposedEvent
  let emittedFrames ← (items j "emitted_frames").mapM fun fj => do
    .ok { linkId := ← field String fj "link_id", payload := ← parseBytesOrUtf8 fj "hex" "utf8" }
  let faultEffects ← (items j "fault_effects").mapM fun efj => do
    .ok { effectKey := ← field String efj "effect_key" }
  let consoleOutput ← match fieldOpt String j "console_utf8" with
    | some s => .ok (some s.toUTF8)
    | none =>
      match fieldOpt String j "console_hex" with
      | some h =>
        match bytesOfHex? h with
        | some bs => .ok (some bs)
        | none => .error "invalid console_hex"
      | none => .ok none
  .ok
    { nodeId, beforeIcount, publishedCeiling, reachedIcount
      proposedEvents, emittedFrames, faultEffects, consoleOutput }

private def parseWorldState (j : Json) : Except String WorldState := do
  let nodes ← (items j "nodes").mapM parseWorldNode
  let edges ← (items j "edges").mapM parseWorldEdge
  let links ← (items j "links").mapM parseWorldLink
  let seed := parseU64 j "seed" 0
  let timeLimitTicks := parseU64 j "time_limit_ticks" 1_000_000
  let sealTarget := fieldOr Nat j "seal_target_bytes" RUN_JOURNAL_SEAL_TARGET_BYTES
  let eventGraph ← (items j "event_graph").mapM parseGraphEvent
  let assertions ← (items j "assertions").mapM parseHostAssertionDef
  .ok
    { timeLimitTicks
      nodes
      edges
      links
      rng := DecisionRng.new seed
      eventGraph
      assertionEvaluator := HostAssertionEvaluator.new assertions
      journal := RunJournalWriter.empty sealTarget }

private def renderWorldError : WorldReducerError → String × String
  | .unknownNode n => ("unknown_node", n)
  | .counterMismatch n exp act => ("counter_mismatch", s!"{n}: expected {exp.toNat}, got {act.toNat}")
  | .ceilingOverrun n r c => ("ceiling_overrun", s!"{n}: reached {r.toNat} > ceiling {c.toNat}")
  | .icountRegression n b r => ("icount_regression", s!"{n}: {r.toNat} < {b.toNat}")
  | .unknownEventKind k => ("unknown_event_kind", k)
  | .unknownEffectKind k => ("unknown_effect_kind", k)
  | .invalidEffectAdapter k r => ("invalid_effect_adapter", s!"{k}: {r}")
  | .netLinkError lid r => ("netlink_error", s!"{lid}: {r}")
  | .blockDeviceError did r => ("block_device_error", s!"{did}: {r}")
  | .ninepDeviceError did r => ("ninep_device_error", s!"{did}: {r}")
  | .journalError m => ("journal_error", m)
  | .duplicateConcurrentNode n => ("duplicate_concurrent_node", n)

private def runReduceWorld (input : Json) : Except String Json := do
  let op := fieldOr String input "op" "run_steps"
  match op with
  | "pick_horizon" =>
    let nodes ← (items input "nodes").mapM parseWorldNode
    let edges ← (items input "edges").mapM parseWorldEdge
    let pending ← (items input "pending_deliveries").mapM fun p => do
      .ok (← field String p "node_id", parseU64 p "ticks")
    let limit := parseU64 input "time_limit_ticks" 1_000_000
    let picked := pickNextHorizon nodes edges pending limit
    .ok (Json.mkObj [
      ("picked", optJson (fun h => Json.mkObj [
        ("node_id", toJson h.nodeId),
        ("before_icount", toJson h.beforeIcount.toNat),
        ("published_ceiling_icount", toJson h.publishedCeilingIcount.toNat),
        ("target_time_ticks", toJson h.targetTimeTicks.toNat),
        ("published_ceiling_time_ticks", toJson h.publishedCeilingTimeTicks.toNat)
      ]) picked)
    ])
  | "run_steps" =>
    let w0 ← parseWorldState ((fieldOptObj input "world").getD input)
    let steps ← (items input "steps").mapM parseGuestTapeStep
    match reduceWorld w0 steps with
    | .error err =>
      let (ek, detail) := renderWorldError err
      .ok (Json.mkObj [
        ("ok", toJson false),
        ("error_kind", toJson ek),
        ("error_detail", toJson detail)
      ])
    | .ok (wFinal, firings, sealed) =>
      .ok (Json.mkObj [
        ("ok", toJson true),
        ("quanta", toJson wFinal.quanta.toNat),
        ("frontier_ticks", toJson wFinal.frontierTicks.toNat),
        ("nodes", listJson (fun n => Json.mkObj [
          ("node_id", toJson n.nodeId),
          ("counter", toJson n.counter.toNat),
          ("logical_time", toJson n.logicalTime.toNat)
        ]) wFinal.nodes),
        ("last_elogseg_len", toJson wFinal.lastSegmentBytes.size),
        ("last_elogseg_hex", toJson (bytesToHex wFinal.lastSegmentBytes)),
        ("offset_prefix_hex", toJson wFinal.journal.offsetPrefix.toHex),
        ("offset_bytes", toJson wFinal.journal.offset.bytes.toNat),
        ("offset_events", toJson wFinal.journal.offset.events.toNat),
        ("entry_prefix_digest_hex", toJson wFinal.journal.entryPrefix.digest.toHex),
        ("entry_prefix_count", toJson wFinal.journal.entryPrefix.entryCount.toNat),
        ("causal_prefix_digest_hex", toJson wFinal.journal.causalPrefix.digest.toHex),
        ("causal_prefix_count", toJson wFinal.journal.causalPrefix.causalCount.toNat),
        ("segment_chain_digest_hex", toJson wFinal.journal.segmentChain.digest.toHex),
        ("sealed_segment_count", toJson sealed.length),
        ("firings", listJson (fun f => Json.mkObj [
          ("event", toJson f.eventId),
          ("at_ticks", toJson f.atTicks.toNat),
          ("action_kind", toJson f.action.kindLabel)
        ]) firings),
        ("assertions", listJson (fun st => Json.mkObj [
          ("id", toJson st.assertion.id),
          ("lifecycle", toJson st.lifecycle.serdeName),
          ("terminal_kind", optJson (fun t => toJson t.kind.serdeName) st.terminal)
        ]) wFinal.assertionEvaluator.states)
      ])
  | "concurrent_commit" =>
    let w0 ← parseWorldState ((fieldOptObj input "world").getD input)
    let stepsA ← (items input "steps_a").mapM parseGuestTapeStep
    let stepsB ← (items input "steps_b").mapM parseGuestTapeStep
    match commitConcurrentGuestSteps w0 stepsA, commitConcurrentGuestSteps w0 stepsB with
    | .ok (wa, _, _), .ok (wb, _, _) =>
      .ok (Json.mkObj [
        ("ok", toJson true),
        ("identical_offset_prefix", toJson (wa.journal.offsetPrefix == wb.journal.offsetPrefix)),
        ("identical_entry_prefix", toJson (wa.journal.entryPrefix == wb.journal.entryPrefix)),
        ("identical_causal_prefix", toJson (wa.journal.causalPrefix == wb.journal.causalPrefix)),
        ("identical_frontier", toJson (wa.frontierTicks == wb.frontierTicks)),
        ("quanta", toJson wa.quanta.toNat),
        ("frontier_ticks", toJson wa.frontierTicks.toNat),
        ("offset_prefix_hex", toJson wa.journal.offsetPrefix.toHex),
        ("entry_prefix_digest_hex", toJson wa.journal.entryPrefix.digest.toHex),
        ("causal_prefix_digest_hex", toJson wa.journal.causalPrefix.digest.toHex)
      ])
    | .error err, _ =>
      let (ek, detail) := renderWorldError err
      .ok (Json.mkObj [("ok", toJson false), ("error_kind", toJson ek), ("error_detail", toJson detail)])
    | _, .error err =>
      let (ek, detail) := renderWorldError err
      .ok (Json.mkObj [("ok", toJson false), ("error_kind", toJson ek), ("error_detail", toJson detail)])
  | other => .error s!"unknown reduce_world op '{other}'"

/-! ## Command entry point -/

private def runWorldReducer (input : Json) : Except String Json := do
  let mode ← field String input "mode"
  match mode with
  | "catalog_manifest" => .ok runCatalogManifest
  | "condition_eval" => runConditionEval input
  | "event_codec" => runEventCodec input
  | "reduce_world" => runReduceWorld input
  | _ => .error s!"unknown world-reducer mode '{mode}'"

/-- Commands contributed by `Reference.WorldReducer`. -/
def commands : List Command :=
  [("world-reducer", runWorldReducer)]

end Reference.WorldReducer
