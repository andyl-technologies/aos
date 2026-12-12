import Crucible.Crypto.Blake3
import Crucible.Crypto.StableHasher
import Crucible.Engine.FaultSignal.Values
import Crucible.Engine.FaultSignal.Spatial
import Crucible.Engine.FaultSignal.SourcesAndPure

/-!
# Closed stateful signal operators (9), multi-tick DAG evaluator, and binding mappings

Complete closed enumeration and bit-exact executable state machines for all 9
`StatefulSignalOperator`s, full multi-tick `SignalProgram` / `SignalEvaluator`
execution, and `BindingMapping` (`ThresholdComparison`, `MappedEffectParameter`,
`CompositionAlgebra`) matching:

* `crates/crucible/crucible-engine/src/model/fault_signal/mod.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/evaluator.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/evaluator/math/{coordinates,spatial_and_stateful}.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/binding/mapping.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/binding_runtime/mapping_helpers.rs`
* `crates/crucible/crucible-engine/src/model/fault_signal/effect_registry/vocabulary.rs`

## Theorems

* `statefulOp_all_length`: `StatefulSignalOperator.all.length = 9`.
* `statefulOp_all_nodup`: `StatefulSignalOperator.all.Nodup`.
* `statefulOp_all_complete`: every `StatefulSignalOperator` appears in
  `StatefulSignalOperator.all`.
* `stateful_step_deterministic`: single-node stateful transition execution is
  strictly deterministic.
* `dag_eval_deterministic`: full multi-tick `SignalProgram` DAG evaluation is
  strictly deterministic.
* `thresholdComparison_reverse_involutive`: reversing a `ThresholdComparison`
  twice yields the original comparison.
* `binding_catalog_counts`: exact closed counts for `ThresholdComparison` (4),
  `MappedEffectParameter` (8), and `CompositionAlgebra` (10).
-/

namespace Crucible.Engine.FaultSignal.Stateful

open Crucible.Engine.FaultSignal.Values
open Crucible.Engine.FaultSignal.Spatial
open Crucible.Engine.FaultSignal.SourcesAndPure
open Crucible.Crypto.Blake3 (bytesToHex)
open Crucible.Crypto.StableHasher (contentHashFromCanonicalMaterial)

/-! ## Closed stateful operator enumeration (9 operators) -/

/-- Closed stateful operator vocabulary (all 9 operators) matching Rust
`StatefulSignalOperator`. -/
inductive StatefulSignalOperator where
  | hysteresis
  | debounce
  | integrator
  | leakyIntegrator
  | finiteStateMachine
  | markovChain
  | burstProcess
  | counter
  | queueModel
  deriving DecidableEq, Repr, BEq

namespace StatefulSignalOperator

/-- All 9 accepted stateful operators in canonical Rust reference order. -/
def all : List StatefulSignalOperator :=
  [.hysteresis, .debounce, .integrator, .leakyIntegrator, .finiteStateMachine,
   .markovChain, .burstProcess, .counter, .queueModel]

/-- Exact scenario-schema spelling matching Rust `StatefulSignalOperator::as_str`. -/
def asStr : StatefulSignalOperator → String
  | .hysteresis => "hysteresis"
  | .debounce => "debounce"
  | .integrator => "integrator"
  | .leakyIntegrator => "leaky_integrator"
  | .finiteStateMachine => "finite_state_machine"
  | .markovChain => "markov_chain"
  | .burstProcess => "burst_process"
  | .counter => "counter"
  | .queueModel => "queue_model"

end StatefulSignalOperator

/-! ## Stateful specifications and mutable node state -/

/-- One closed finite-state-machine timer operation. -/
inductive StateMachineTimerOp where
  | start (timer : String) (durationNanos : Nat)
  | cancel (timer : String)
  deriving DecidableEq, Repr, BEq

/-- One finite-state-machine transition row. -/
structure StateMachineTransition where
  fromState : String
  event : String
  guard : Option String := none
  toState : String
  emit : Option String := none
  timerOperations : List StateMachineTimerOp := []
  deriving DecidableEq, Repr, BEq

/-- One side-band event emitted by a stateful node transition. -/
structure StatefulSignalEvent where
  node : String
  variant : String
  coordinate : SignalCoordinate
  sameCoordinateSequence : Nat
  deriving DecidableEq, Repr, BEq

/-- Closed parameter specification covering all 9 `StatefulSignalOperator`s,
matching Rust `StatefulSignalSpecification`. -/
inductive StatefulSignalSpec where
  | hysteresis
      (initial : Bool)
      (setWhen clearWhen : SignalValue)
      (minimumResidenceNanos : Nat)
  | debounce (initial : SignalValue) (residenceNanos : Nat)
  | integrator
      (initial : SignalValue)
      (cadenceNanos timeUnitNanos : Nat)
      (rounding : SignalRounding)
      (overflow : SignalOverflow)
  | leakyIntegrator
      (initial : SignalValue)
      (cadenceNanos timeUnitNanos : Nat)
      (decayRatio : ExactRatio)
      (maximumCatchUpSteps : Nat)
      (rounding : SignalRounding)
      (overflow : SignalOverflow)
  | finiteStateMachine
      (states : List String)
      (initial : String)
      (transitions : List StateMachineTransition)
      (unmatchedEvent : String)
  | markovChain
      (states : List String)
      (initial opportunity : String)
      (probabilityRows : List (List Nat))
  | burstProcess
      (initialBad : Bool)
      (goodToBadMillionths badToGoodMillionths : Nat)
      (opportunity : String)
  | counter
      (initial maximum : Nat)
      (overflow : SignalOverflow)
      (resetEvent : Option String)
  | queueModel (capacity : Nat) (discipline overflow : String)
  deriving DecidableEq, BEq

namespace StatefulSignalSpec

/-- Projects any `StatefulSignalSpec` to its closed `StatefulSignalOperator`. -/
def operator : StatefulSignalSpec → StatefulSignalOperator
  | .hysteresis _ _ _ _ => .hysteresis
  | .debounce _ _ => .debounce
  | .integrator _ _ _ _ _ => .integrator
  | .leakyIntegrator _ _ _ _ _ _ _ => .leakyIntegrator
  | .finiteStateMachine _ _ _ _ => .finiteStateMachine
  | .markovChain _ _ _ _ => .markovChain
  | .burstProcess _ _ _ _ => .burstProcess
  | .counter _ _ _ _ => .counter
  | .queueModel _ _ _ => .queueModel

end StatefulSignalSpec

/-- Mutable per-node runtime state matching Rust `EvaluatorNodeState`. -/
inductive EvaluatorNodeState where
  | hysteresis (value : Bool) (lastTransitionTicks : Nat)
  | debounce
      (committed : SignalValue)
      (candidate : Option SignalValue)
      (candidateSinceTicks : Option Nat)
  | integrator
      (accumulator pending : SignalValue)
      (previousInput : Option SignalValue)
      (lastTicks : Option Nat)
  | leakyIntegrator
      (accumulator : SignalValue)
      (previousInput : Option SignalValue)
      (lastTicks : Option Nat)
  | finiteStateMachine (state : String) (timers : List (String × Nat))
  | markovChain (state : String) (transitionSequence : Nat)
  | burstProcess (bad : Bool) (transitionSequence : Nat)
  | counter (count : Nat)
  | queueModel (backlog serviceRemainder : Nat) (lastTicks : Option Nat)
  deriving DecidableEq, BEq

/-! ## Sorted association list helpers (matching Rust `BTreeMap` iteration order) -/

/-- Inserts or updates `(k, v)` in a key-sorted association list. -/
def assocSetSorted {α : Type} (k : String) (v : α) : List (String × α) → List (String × α)
  | [] => [(k, v)]
  | (k', v') :: rest =>
    match compare k k' with
    | .lt => (k, v) :: (k', v') :: rest
    | .eq => (k, v) :: rest
    | .gt => (k', v') :: assocSetSorted k v rest

/-- Removes key `k` from a key-sorted association list. -/
def assocEraseSorted {α : Type} (k : String) : List (String × α) → List (String × α)
  | [] => []
  | (k', v') :: rest =>
    if k == k' then rest else (k', v') :: assocEraseSorted k rest

/-! ## Initial state and single-node stateful step matching `spatial_and_stateful.rs` -/

/-- Builds the initial `EvaluatorNodeState` for a `StatefulSignalSpec`,
matching Rust `initial_states`. -/
def initialNodeState : StatefulSignalSpec → Except SignalEvalError EvaluatorNodeState
  | .hysteresis initial _ _ _ => .ok (.hysteresis initial 0)
  | .debounce initial _ => .ok (.debounce initial none none)
  | .integrator initial _ _ rounding overflow => do
    let zero ← scaleValueFraction initial 0 1 rounding overflow
    return .integrator initial zero none none
  | .leakyIntegrator initial _ _ _ _ _ _ => .ok (.leakyIntegrator initial none none)
  | .finiteStateMachine _ initial _ _ => .ok (.finiteStateMachine initial [])
  | .markovChain _ initial _ _ => .ok (.markovChain initial 0)
  | .burstProcess initialBad _ _ _ => .ok (.burstProcess initialBad 0)
  | .counter initial _ _ _ => .ok (.counter initial)
  | .queueModel _ _ _ => .ok (.queueModel 0 0 none)

/-- Projects the current observable output of a stateful node, matching Rust
`state_output`. -/
def stateOutput (outputShape : SignalShape) :
    EvaluatorNodeState → Except SignalEvalError EvaluatedSignal
  | .hysteresis v _ | .burstProcess v _ => .ok (.value (.bool v))
  | .debounce committed _ _
  | .integrator committed _ _ _
  | .leakyIntegrator committed _ _ => .ok (.value committed)
  | .finiteStateMachine st _ | .markovChain st _ =>
    match outputShape.valueType with
    | .enum schema => .ok (.value (.enum schema st))
    | _ => .error .typeMismatch
  | .counter count => .ok (.value (.u64 count))
  | .queueModel backlog _ _ => .ok (.value (.u64 backlog))

/-- Exact cadence-bucketed integration helper matching Rust
`integrate_to_cadence` (`coordinates.rs` lines 111-182). -/
def integrateToCadence
    (accumulator pending previousInput : SignalValue)
    (lastTicks nowTicks cadenceTicks timeUnitTicks : Nat)
    (rounding : SignalRounding)
    (overflow : SignalOverflow) : Except SignalEvalError (SignalValue × SignalValue) := do
  if cadenceTicks == 0 || timeUnitTicks == 0 then
    .error .invalidPeriod
  else
    let lastBucket := lastTicks / cadenceTicks
    let nowBucket := nowTicks / cadenceTicks
    if lastBucket == nowBucket then
      let contrib ← scaleValueFraction previousInput (nowTicks - lastTicks) timeUnitTicks rounding overflow
      let nextPend ← arithmeticValues pending contrib false overflow
      return (accumulator, nextPend)
    else
      let firstBoundary ← checkedMulU64 (← checkedAddU64 lastBucket 1) cadenceTicks
      let first ← scaleValueFraction previousInput (firstBoundary - lastTicks) timeUnitTicks rounding overflow
      let pend1 ← arithmeticValues pending first false overflow
      let mut acc := ← arithmeticValues accumulator pend1 false overflow
      let mut pend := ← scaleValueFraction previousInput 0 1 rounding overflow
      let completeCadences := nowBucket - lastBucket - 1
      if completeCadences > 0 then
        let perCadence ← scaleValueFraction previousInput cadenceTicks timeUnitTicks rounding overflow
        let complete ← scaleValueFraction perCadence completeCadences 1 rounding overflow
        acc ← arithmeticValues acc complete false overflow
      let finalBoundary ← checkedMulU64 nowBucket cadenceTicks
      let tail ← scaleValueFraction previousInput (nowTicks - finalBoundary) timeUnitTicks rounding overflow
      pend ← arithmeticValues pend tail false overflow
      return (acc, pend)

/-- Executes one stateful node transition across all 9 `StatefulSignalOperator`s,
matching Rust `evaluate_stateful_node` (`spatial_and_stateful.rs` lines 221-624)
bit-for-bit. Returns `(output, nextState, newlyEmittedEvents)`. -/
def stepStatefulNode
    (nodeId : String)
    (outputShape : SignalShape)
    (nodeInputIds : List String)
    (spec : StatefulSignalSpec)
    (request : SignalEvaluationRequest)
    (inputs : List EvaluatedSignal)
    (state : EvaluatorNodeState) :
    Except SignalEvalError (EvaluatedSignal × EvaluatorNodeState × List StatefulSignalEvent) := do
  let (nextState, emitted) ←
    match spec, state with
    | .hysteresis _ setWhen clearWhen minResNanos, .hysteresis curVal lastTransTicks =>
      let now ← request.coordinate.requireTicks
      let inp ←
        match inputs.head? with
        | some s => s.requireValue
        | none => .error .typeMismatch
      let desired ←
        if curVal then
          pure ((← compareNumeric inp clearWhen) != .lt)
        else
          pure ((← compareNumeric inp setWhen) != .lt)
      let elapsed := now - lastTransTicks
      let reqTicks := minResNanos * SIM_TICKS_PER_NS
      if desired != curVal && elapsed ≥ reqTicks then
        .ok (.hysteresis desired now, [])
      else
        .ok (.hysteresis curVal lastTransTicks, [])
    | .debounce _ resNanos, .debounce committed cand candSince =>
      let now ← request.coordinate.requireTicks
      let inp ←
        match inputs.head? with
        | some s => s.requireValue
        | none => .error .typeMismatch
      if inp == committed then
        .ok (.debounce committed none none, [])
      else if cand != some inp then
        .ok (.debounce committed (some inp) (some now), [])
      else
        let reqTicks := resNanos * SIM_TICKS_PER_NS
        match candSince with
        | some since =>
          if now - since ≥ reqTicks then
            .ok (.debounce inp none none, [])
          else
            .ok (.debounce committed cand candSince, [])
        | none => .ok (.debounce committed cand candSince, [])
    | .integrator _ cadenceNanos timeUnitNanos rounding overflow,
      .integrator acc pend prevIn lastTicks =>
      let now ← request.coordinate.requireTicks
      let curIn ←
        match inputs.head? with
        | some s => s.requireValue
        | none => .error .typeMismatch
      let (nextAcc, nextPend) ←
        match lastTicks with
        | none => .ok (acc, pend)
        | some last =>
          if now < last then
            .error .nonMonotoneEvaluation
          else
            let delta := now - last
            match prevIn with
            | none => .error .invalidState
            | some prior =>
              if cadenceNanos == 0 then
                let contrib ← scaleValueFraction prior delta (timeUnitNanos * SIM_TICKS_PER_NS) rounding overflow
                let a' ← arithmeticValues acc contrib false overflow
                .ok (a', pend)
              else if delta > 0 then
                let cadTicks ← checkedMulU64 cadenceNanos SIM_TICKS_PER_NS
                let unitTicks ← checkedMulU64 timeUnitNanos SIM_TICKS_PER_NS
                integrateToCadence acc pend prior last now cadTicks unitTicks rounding overflow
              else
                .ok (acc, pend)
      .ok (.integrator nextAcc nextPend (some curIn) (some now), [])
    | .leakyIntegrator _ cadenceNanos timeUnitNanos decayRatio maxCatchUp rounding overflow,
      .leakyIntegrator acc prevIn lastTicks =>
      let now ← request.coordinate.requireTicks
      let curIn ←
        match inputs.head? with
        | some s => s.requireValue
        | none => .error .typeMismatch
      match lastTicks with
      | none =>
        .ok (.leakyIntegrator acc (some curIn) (some now), [])
      | some last =>
        if now < last then
          .error .nonMonotoneEvaluation
        else
          let elapsed := now - last
          let cadTicks ← checkedMulU64 cadenceNanos SIM_TICKS_PER_NS
          if cadTicks == 0 then
            .error .invalidPeriod
          else
            let steps := elapsed / cadTicks
            if steps > maxCatchUp then
              .error (.catchUpLimitExceeded steps maxCatchUp)
            else
              match prevIn with
              | none => .error .invalidState
              | some prior =>
                let contrib ← scaleValueFraction prior cadTicks (timeUnitNanos * SIM_TICKS_PER_NS) rounding overflow
                let mut curAcc := acc
                for _ in List.range steps do
                  let decayed ← scaleValue curAcc decayRatio ExactRatio.zero rounding overflow
                  curAcc ← arithmeticValues decayed contrib false overflow
                let advanced ← checkedAddU64 last (← checkedMulU64 steps cadTicks)
                .ok (.leakyIntegrator curAcc (some curIn) (some advanced), [])
    | .finiteStateMachine _ _ transitions unmatchedEvent,
      .finiteStateMachine curState timers =>
      let now ← request.coordinate.requireTicks
      let expired? := (timers.find? (fun (_, deadline) => deadline ≤ now)).map (·.1)
      let inputEvent? ←
        match inputs.head? with
        | some (.value (.event schema _)) => .ok (some schema)
        | some .inactive | none => .ok expired?
        | some (.value _) => .error .typeMismatch
      let timersAfterExpire :=
        match expired? with
        | some exp => assocEraseSorted exp timers
        | none => timers
      match inputEvent? with
      | none => .ok (.finiteStateMachine curState timersAfterExpire, [])
      | some ev =>
        let guardHolds (guardId : String) : Bool :=
          match nodeInputIds.idxOf? guardId with
          | none => false
          | some idx =>
            match inputs[idx]? with
            | some (.value (.bool true)) => true
            | _ => false
        let matched? := transitions.find? fun tr =>
          tr.fromState == curState && tr.event == ev &&
          match tr.guard with
          | none => true
          | some g => guardHolds g
        match matched? with
        | some tr =>
          let mut nextTimers := timersAfterExpire
          for op in tr.timerOperations do
            match op with
            | .start timer durNanos =>
              let deadline ← checkedAddU64 now (← checkedMulU64 durNanos SIM_TICKS_PER_NS)
              nextTimers := assocSetSorted timer deadline nextTimers
            | .cancel timer =>
              nextTimers := assocEraseSorted timer nextTimers
          let newEvents :=
            match tr.emit with
            | some variant =>
              [{ node := nodeId
                 variant
                 coordinate := request.coordinate
                 sameCoordinateSequence := request.sameCoordinateSequence }]
            | none => []
          .ok (.finiteStateMachine tr.toState nextTimers, newEvents)
        | none =>
          if unmatchedEvent == "ignore" then
            .ok (.finiteStateMachine curState timersAfterExpire, [])
          else
            .error (.unmatchedStateMachineEvent curState ev)
    | .markovChain states _ opp probRows, .markovChain curState transSeq =>
      let actual ←
        match request.choice.opportunity with
        | some o => .ok o
        | none => .error .opportunityIdentityRequired
      if !operationMatchesDeclared actual.operation opp then
        .error .opportunityKindMismatch
      else
        let row ←
          match states.idxOf? curState >>= fun idx => probRows[idx]? with
          | some r => .ok r
          | none => .error .invalidState
        let draw := (keyedTransitionU64 nodeId request transSeq).toNat % PROBABILITY_MAX
        let rec selectRow (idx cum : Nat) : List Nat → Option Nat
          | [] => none
          | p :: rest =>
            let cum' := cum + p
            if draw < cum' then some idx else selectRow (idx + 1) cum' rest
        match selectRow 0 0 row >>= fun idx => states[idx]? with
        | none => .error .invalidProbabilityRow
        | some nextSt =>
          let nextSeq ← checkedAddU64 transSeq 1
          .ok (.markovChain nextSt nextSeq, [])
    | .burstProcess _ g2b b2g opp, .burstProcess bad transSeq =>
      let actual ←
        match request.choice.opportunity with
        | some o => .ok o
        | none => .error .opportunityIdentityRequired
      if !operationMatchesDeclared actual.operation opp then
        .error .opportunityKindMismatch
      else
        let prob := if bad then b2g else g2b
        let draw := (keyedTransitionU64 nodeId request transSeq).toNat % PROBABILITY_MAX
        let nextBad := if draw < prob then !bad else bad
        let nextSeq ← checkedAddU64 transSeq 1
        .ok (.burstProcess nextBad nextSeq, [])
    | .counter _ maximum overflow resetEvent, .counter count =>
      match inputs.head? with
      | some (.value (.event schema _)) =>
        if resetEvent == some schema then
          .ok (.counter 0, [])
        else if count == maximum then
          match overflow with
          | .error => .error .arithmeticOverflow
          | .saturate => .ok (.counter count, [])
        else
          .ok (.counter (count + 1), [])
      | _ => .ok (.counter count, [])
    | .queueModel capacity _ overflow, .queueModel backlog serviceRem lastTicks =>
      let now ← request.coordinate.requireTicks
      let (backlogAfterService, nextRem) ←
        match lastTicks with
        | none => .ok (backlog, serviceRem)
        | some last =>
          if now < last then
            .error .nonMonotoneEvaluation
          else
            let elapsed := now - last
            let rate ←
              match inputs[1]? with
              | some s =>
                match ← s.requireValue with
                | .ratePerSecond r | .u64 r => .ok r
                | _ => .error .typeMismatch
              | none => .error .typeMismatch
            let service ← checkedAddU128 (← checkedMulU128 rate elapsed) serviceRem
            let ticksPerSecond : Nat := 1000000000 * SIM_TICKS_PER_NS
            let completed := min (service / ticksPerSecond) U32_MAX
            let rem ← checkU64 (service % ticksPerSecond)
            .ok (backlog - completed, rem)
      let finalBacklog ←
        match inputs.head? with
        | some (.value (.event _ _)) =>
          if backlogAfterService < capacity then
            .ok (backlogAfterService + 1)
          else if overflow == "error" then
            .error .queueOverflow
          else if overflow == "drop-newest" || overflow == "drop-oldest" then
            .ok backlogAfterService
          else
            .error (.unknownQueueOverflow overflow)
        | _ => .ok backlogAfterService
      .ok (.queueModel finalBacklog nextRem (some now), [])
    | _, _ => .error .stateVariantMismatch
  let out ← stateOutput outputShape nextState
  return (out, nextState, emitted)

/-! ## Complete `SignalProgram` & multi-tick `SignalEvaluatorState` -/

/-- Closed node behavior covering constants/sources, pure operators, and stateful
operators. -/
inductive SignalNodeKind where
  | source (spec : SignalSourceSpec)
  | pure (spec : PureSignalSpec)
  | stateful (spec : StatefulSignalSpec)
  deriving DecidableEq, BEq

/-- One node in a typed signal program. -/
structure SignalNode where
  id : String
  domain : SignalDomain
  output : SignalShape
  inputs : List String := []
  kind : SignalNodeKind
  deriving DecidableEq, BEq

/-- A validated signal DAG program. -/
structure SignalProgram where
  nodes : List SignalNode
  exportedOutputs : List String
  deriving DecidableEq, BEq

namespace SignalProgram

/-- Finds a node by ID. -/
def findNode? (p : SignalProgram) (id : String) : Option SignalNode :=
  p.nodes.find? (fun n => n.id == id)

/-- Computes per-input history retention limits matching Rust `history_limits`. -/
def historyLimits (p : SignalProgram) : List (String × Nat) :=
  p.nodes.foldl (fun acc node =>
    let pair? : Option (String × Nat) :=
      match node.kind, node.inputs.head? with
      | .pure (.delay _ ret), some inp => some (inp, ret)
      | .pure (.sampleHold _ _ ret), some inp => some (inp, ret)
      | .pure (.window _ _ _ ret _ _), some inp => some (inp, ret)
      | .pure (.simple .edgeRising _), some inp => some (inp, 1)
      | .pure (.simple .edgeFalling _), some inp => some (inp, 1)
      | _, _ => none
    match pair? with
    | none => acc
    | some (inp, ret) =>
      let prev := (acc.lookup inp).getD 0
      assocSetSorted inp (max prev ret) acc) []

end SignalProgram

/-- Mutable checkpointable execution state for one `SignalProgram`. -/
structure SignalEvaluatorState where
  boundary : SignalBoundarySnapshot := {}
  nodeStates : List (String × EvaluatorNodeState) := []
  stateCoordinates : List (String × (SignalCoordinate × Nat)) := []
  history : List (String × List HistoryEntry) := []
  historyLimits : List (String × Nat) := []
  emittedEvents : List StatefulSignalEvent := []
  deriving DecidableEq, BEq

namespace SignalEvaluatorState

/-- Initializes mutable state and history retention limits for `program`. -/
def init
    (program : SignalProgram)
    (boundary : SignalBoundarySnapshot := {}) :
    Except SignalEvalError SignalEvaluatorState := do
  let mut states : List (String × EvaluatorNodeState) := []
  for node in program.nodes do
    match node.kind with
    | .stateful spec =>
      let st ← initialNodeState spec
      states := assocSetSorted node.id st states
    | _ => pure ()
  return {
    boundary
    nodeStates := states
    stateCoordinates := []
    history := []
    historyLimits := program.historyLimits
    emittedEvents := []
  }

/-- Validates that an `EvaluatedSignal` matches the node's declared output shape. -/
private def validateOutput (node : SignalNode) (out : EvaluatedSignal) :
    Except SignalEvalError Unit :=
  match out with
  | .inactive => .ok ()
  | .value v =>
    if v.valueType == some node.output.valueType then
      .ok ()
    else
      .error (.outputShapeMismatch node.id)

private abbrev EvalMemo := List ((String × SignalCoordinate × Nat) × EvaluatedSignal)

private def recordHistoryEntry
    (st : SignalEvaluatorState)
    (id : String)
    (coord : SignalCoordinate)
    (seq : Nat)
    (out : EvaluatedSignal) : Except SignalEvalError SignalEvaluatorState :=
  match st.historyLimits.lookup id with
  | none => .ok st
  | some limit =>
    let entries := (st.history.lookup id).getD []
    match entries.getLast? with
    | some last =>
      let cmpLast :=
        match SignalCoordinate.cmp coord last.coordinate with
        | .eq => compare seq last.sameCoordinateSequence
        | other => other
      match cmpLast with
      | .lt => .error .nonMonotoneEvaluation
      | .eq =>
        if out != last.output then .error .nonDeterministicRepeat else .ok st
      | .gt =>
        let trimmed := if entries.length ≥ limit && limit > 0 then entries.drop 1 else entries
        let nextEntries :=
          if limit == 0 then [] else trimmed ++ [{ coordinate := coord, sameCoordinateSequence := seq, output := out }]
        .ok { st with history := assocSetSorted id nextEntries st.history }
    | none =>
      let nextEntries :=
        if limit == 0 then [] else [{ coordinate := coord, sameCoordinateSequence := seq, output := out }]
      .ok { st with history := assocSetSorted id nextEntries st.history }

private def evalNodeFuel
    (program : SignalProgram)
    (artifacts : SignalArtifactBundle)
    (id : String)
    (request : SignalEvaluationRequest)
    (st : SignalEvaluatorState)
    (memo : EvalMemo)
    (fuel : Nat) : Except SignalEvalError (EvaluatedSignal × SignalEvaluatorState × EvalMemo) :=
  match fuel with
  | 0 => .error .resourceLimit
  | fuel' + 1 => do
    let memoKey := (id, request.coordinate, request.sameCoordinateSequence)
    match memo.lookup memoKey with
    | some cached => return (cached, st, memo)
    | none =>
      let node ←
        match program.findNode? id with
        | some n => .ok n
        | none => .error (.missingNode id)
      let actualDomain := request.coordinate.domain
      if node.domain != actualDomain then
        throw (.domainMismatch id node.domain actualDomain)
      -- Evaluate inputs according to special dispatch rules (MergeEvents, FieldSample, ZoneContains)
      let (inputs, st1, memo1) ←
        match node.kind with
        | .pure (.mergeEvents limit) =>
          if limit == 0 then
            .error .invalidPeriod
          else
            let srcIdx := request.sameCoordinateSequence / limit
            match node.inputs[srcIdx]? with
            | none => .ok ([.inactive], st, memo)
            | some srcId =>
              let localReq := { request with sameCoordinateSequence := request.sameCoordinateSequence % limit }
              let (v, st', memo') ← evalNodeFuel program artifacts srcId localReq st memo fuel'
              .ok ([v], st', memo')
        | .pure .fieldSample =>
          match node.inputs with
          | [fieldId, posId] =>
            let (posSig, stA, memoA) ← evalNodeFuel program artifacts posId request st memo fuel'
            let pos ← positionVector (← posSig.requireValue)
            let fieldNode ←
              match program.findNode? fieldId with
              | some n => .ok n
              | none => .error (.missingNode fieldId)
            let frame ←
              match fieldNode.kind with
              | .source src =>
                match src.spatialFrame? with
                | some f => .ok f
                | none => .error (.spatialFieldRequired fieldId)
              | _ => .error (.spatialFieldRequired fieldId)
            let spatialReq := {
              request with
              coordinate := .spatial frame pos.x pos.y pos.z 0 0 0
            }
            let (sampled, stB, memoB) ← evalNodeFuel program artifacts fieldId spatialReq stA memoA fuel'
            .ok ([sampled, posSig], stB, memoB)
          | _ => .error .typeMismatch
        | .pure (.zoneContains _) =>
          match node.inputs with
          | [posId, fieldId] =>
            let (posSig, stA, memoA) ← evalNodeFuel program artifacts posId request st memo fuel'
            let pos ← positionVector (← posSig.requireValue)
            let fieldNode ←
              match program.findNode? fieldId with
              | some n => .ok n
              | none => .error (.missingNode fieldId)
            let frame ←
              match fieldNode.kind with
              | .source src =>
                match src.spatialFrame? with
                | some f => .ok f
                | none => .error (.spatialFieldRequired fieldId)
              | _ => .error (.spatialFieldRequired fieldId)
            let spatialReq := {
              request with
              coordinate := .spatial frame pos.x pos.y pos.z 0 0 0
            }
            let (sampled, stB, memoB) ← evalNodeFuel program artifacts fieldId spatialReq stA memoA fuel'
            .ok ([sampled, posSig], stB, memoB)
          | _ => .error .typeMismatch
        | _ =>
          let mut curSt := st
          let mut curMemo := memo
          let mut accIn : List EvaluatedSignal := []
          for inpId in node.inputs do
            let (v, st', memo') ← evalNodeFuel program artifacts inpId request curSt curMemo fuel'
            curSt := st'
            curMemo := memo'
            accIn := accIn ++ [v]
          .ok (accIn, curSt, curMemo)
      -- Evaluate the node itself
      let (output, st2) ←
        match node.kind with
        | .source spec =>
          let out ← evaluateSource node.id node.output spec request inputs st1.boundary artifacts
          .ok (out, st1)
        | .pure spec =>
          let firstHist := node.inputs.head?.bind fun inpId => st1.history.lookup inpId
          let out ← evaluatePure node.output spec request inputs firstHist
          .ok (out, st1)
        | .stateful spec =>
          let curCoord := (request.coordinate, request.sameCoordinateSequence)
          let prev? := st1.stateCoordinates.lookup node.id
          let curNodeSt ←
            match st1.nodeStates.lookup node.id with
            | some ns => .ok ns
            | none => .error (.missingState node.id)
          match prev? with
          | some (pCoord, pSeq) =>
            let ord :=
              match SignalCoordinate.cmp request.coordinate pCoord with
              | .eq => compare request.sameCoordinateSequence pSeq
              | other => other
            match ord with
            | .lt => .error .nonMonotoneEvaluation
            | .eq =>
              let out ← stateOutput node.output curNodeSt
              .ok (out, st1)
            | .gt =>
              let (out, nextNs, newEvs) ←
                stepStatefulNode node.id node.output node.inputs spec request inputs curNodeSt
              let st' := {
                st1 with
                nodeStates := assocSetSorted node.id nextNs st1.nodeStates
                stateCoordinates := assocSetSorted node.id curCoord st1.stateCoordinates
                emittedEvents := st1.emittedEvents ++ newEvs
              }
              .ok (out, st')
          | none =>
            let (out, nextNs, newEvs) ←
              stepStatefulNode node.id node.output node.inputs spec request inputs curNodeSt
            let st' := {
              st1 with
              nodeStates := assocSetSorted node.id nextNs st1.nodeStates
              stateCoordinates := assocSetSorted node.id curCoord st1.stateCoordinates
              emittedEvents := st1.emittedEvents ++ newEvs
            }
            .ok (out, st')
      validateOutput node output
      let memo2 := (memoKey, output) :: memo1
      return (output, st2, memo2)

/-- Evaluates one exported output of `program` at `request`, updating stateful
nodes and recording retained history, matching Rust `SignalEvaluator::evaluate`. -/
def evaluate
    (program : SignalProgram)
    (artifacts : SignalArtifactBundle)
    (st : SignalEvaluatorState)
    (request : SignalEvaluationRequest) :
    Except SignalEvalError (EvaluatedSignal × SignalEvaluatorState) := do
  if !program.exportedOutputs.contains request.output then
    .error (.notExported request.output)
  else
    let fuel := program.nodes.length + 2
    let (res, stAfter, memo) ←
      evalNodeFuel program artifacts request.output request st [] fuel
    let mut finalSt := stAfter
    for ((nid, coord, seq), out) in memo.reverse do
      finalSt ← recordHistoryEntry finalSt nid coord seq out
    return (res, finalSt)

/-- Evaluates a sequence of sample ticks against `program`, returning every
output and the final evaluator state. -/
def runTrace
    (program : SignalProgram)
    (artifacts : SignalArtifactBundle)
    (initSt : SignalEvaluatorState)
    (requests : List SignalEvaluationRequest) :
    Except SignalEvalError (List EvaluatedSignal × SignalEvaluatorState) := do
  let mut st := initSt
  let mut outputs : List EvaluatedSignal := []
  for req in requests do
    let (out, nextSt) ← evaluate program artifacts st req
    st := nextSt
    outputs := outputs ++ [out]
  return (outputs, st)

end SignalEvaluatorState

/-! ## Binding mappings, `ThresholdComparison`, `MappedEffectParameter`, `CompositionAlgebra` -/

/-- Closed comparison vocabulary used by threshold activation, matching Rust
`ThresholdComparison`. -/
inductive ThresholdComparison where
  | lessThan
  | lessThanOrEqual
  | greaterThan
  | greaterThanOrEqual
  deriving DecidableEq, Repr, BEq

namespace ThresholdComparison

/-- All 4 accepted threshold comparisons in canonical order. -/
def all : List ThresholdComparison :=
  [.lessThan, .lessThanOrEqual, .greaterThan, .greaterThanOrEqual]

/-- Exact schema spelling matching Rust. -/
def asStr : ThresholdComparison → String
  | .lessThan => "less_than"
  | .lessThanOrEqual => "less_than_or_equal"
  | .greaterThan => "greater_than"
  | .greaterThanOrEqual => "greater_than_or_equal"

/-- Negated/clearing comparison matching Rust `reverse_comparison`. -/
def reverse : ThresholdComparison → ThresholdComparison
  | .lessThan => .greaterThanOrEqual
  | .lessThanOrEqual => .greaterThan
  | .greaterThan => .lessThanOrEqual
  | .greaterThanOrEqual => .lessThan

/-- Tests `value` against `threshold` under `c`, matching Rust `threshold_matches`. -/
def matchesValue (c : ThresholdComparison) (value threshold : SignalValue) :
    Except SignalEvalError Bool := do
  let ord ← compareNumeric value threshold
  return match c with
    | .lessThan => ord == .lt
    | .lessThanOrEqual => ord != .gt
    | .greaterThan => ord == .gt
    | .greaterThanOrEqual => ord != .lt

end ThresholdComparison

/-- Closed effect fields driven dynamically by signals, matching Rust
`MappedEffectParameter`. -/
inductive MappedEffectParameter where
  | probability
  | durationNanos
  | bitsPerSecond
  | bytesPerSecond
  | operationsPerSecond
  | capacityRatio
  | signedOffset
  | unsignedCount
  deriving DecidableEq, Repr, BEq

namespace MappedEffectParameter

/-- All 8 accepted mapped effect parameters in canonical order. -/
def all : List MappedEffectParameter :=
  [.probability, .durationNanos, .bitsPerSecond, .bytesPerSecond,
   .operationsPerSecond, .capacityRatio, .signedOffset, .unsignedCount]

/-- Stable campaign-facing kebab-case identifier matching Rust `as_str`. -/
def asStr : MappedEffectParameter → String
  | .probability => "probability"
  | .durationNanos => "duration-nanos"
  | .bitsPerSecond => "bits-per-second"
  | .bytesPerSecond => "bytes-per-second"
  | .operationsPerSecond => "operations-per-second"
  | .capacityRatio => "capacity-ratio"
  | .signedOffset => "signed-offset"
  | .unsignedCount => "unsigned-count"

/-- Checks whether `shape` satisfies this parameter contract, matching Rust
`MappedEffectParameter::accepts`. -/
def acceptsShape (p : MappedEffectParameter) (s : SignalShape) : Bool :=
  match p with
  | .probability =>
    s.valueType == .probabilityMillionths && s.unit == .probabilityMillionths &&
      s.scaleDecimalExponent == 0
  | .durationNanos =>
    s.valueType == .durationNanos && s.unit == .virtualNanoseconds
  | .bitsPerSecond =>
    (s.valueType == .u64 || s.valueType == .ratePerSecond) && s.unit == .bitsPerSecond
  | .bytesPerSecond =>
    (s.valueType == .u64 || s.valueType == .ratePerSecond) && s.unit == .bytesPerSecond
  | .operationsPerSecond =>
    (s.valueType == .u64 || s.valueType == .ratePerSecond) && s.unit == .operationsPerSecond
  | .capacityRatio =>
    s.valueType == .ratio && s.unit == .dimensionless
  | .signedOffset => s.valueType == .i64
  | .unsignedCount => s.valueType == .u64 && s.unit == .dimensionless

/-- Checks whether a concrete `SignalValue` satisfies this parameter contract,
matching Rust `MappedEffectParameter::accepts_value`. -/
def acceptsValue (p : MappedEffectParameter) (v : SignalValue) : Bool :=
  match p, v with
  | .probability, .probabilityMillionths n => n ≤ PROBABILITY_MAX
  | .durationNanos, .durationNanos _ => true
  | .bitsPerSecond, .u64 _ | .bitsPerSecond, .ratePerSecond _ => true
  | .bytesPerSecond, .u64 _ | .bytesPerSecond, .ratePerSecond _ => true
  | .operationsPerSecond, .u64 _ | .operationsPerSecond, .ratePerSecond _ => true
  | .capacityRatio, .ratio _ => true
  | .signedOffset, .i64 _ => true
  | .unsignedCount, .u64 _ => true
  | _, _ => false

end MappedEffectParameter

/-- Deterministic algebra combining simultaneous fault contributions, matching
Rust `CompositionAlgebra` (`effect_registry/vocabulary.rs`). -/
inductive CompositionAlgebra where
  | outageOr
  | checkedSum
  | minimum
  | rationalProduct
  | orderedTransform
  | severity
  | stateMachine
  | independentHazards
  | conflict
  | composite
  deriving DecidableEq, Repr, BEq

namespace CompositionAlgebra

/-- All 10 composition algebras in canonical Rust order. -/
def all : List CompositionAlgebra :=
  [.outageOr, .checkedSum, .minimum, .rationalProduct, .orderedTransform,
   .severity, .stateMachine, .independentHazards, .conflict, .composite]

/-- Exact schema spelling matching Rust `serde(rename_all = "snake_case")`. -/
def asStr : CompositionAlgebra → String
  | .outageOr => "outage_or"
  | .checkedSum => "checked_sum"
  | .minimum => "minimum"
  | .rationalProduct => "rational_product"
  | .orderedTransform => "ordered_transform"
  | .severity => "severity"
  | .stateMachine => "state_machine"
  | .independentHazards => "independent_hazards"
  | .conflict => "conflict"
  | .composite => "composite"

/-- Deterministic composition of simultaneous contributor values under `algebra`. -/
def composeValues (algebra : CompositionAlgebra) (values : List SignalValue) :
    Except SignalEvalError SignalValue :=
  match algebra, values with
  | _, [] => .error (.bindingError "empty_composition_group")
  | .outageOr, vs => do
    let bs ← vs.mapM boolValue
    return .bool (bs.any id)
  | .checkedSum, first :: rest =>
    rest.foldlM (fun acc v => arithmeticValues acc v false .error) first
  | .minimum, first :: rest =>
    rest.foldlM (fun acc v => do
      if (← compareNumeric v acc) == .lt then return v else return acc) first
  | .rationalProduct, first :: rest =>
    rest.foldlM (fun acc v =>
      match acc, v with
      | .ratio a, .ratio b => do
        let num ← checkedMulI128 a.numerator b.numerator
        let den ← checkedMulU64 a.denominator b.denominator
        return .ratio (← ExactRatio.fromInt128 num den .error)
      | _, _ => .error .typeMismatch) first
  | .severity, first :: rest =>
    rest.foldlM (fun acc v => do
      if (← compareNumeric v acc) == .gt then return v else return acc) first
  | .independentHazards, vs => do
    -- Combined independent hazard probability: 1 - Π(1 - p_i) in exact rational form
    let mut survNum : Int := 1
    let mut survDen : Nat := 1
    for v in vs do
      match v with
      | .probabilityMillionths p =>
        if p > PROBABILITY_MAX then
          throw .arithmeticOverflow
        let s := PROBABILITY_MAX - p
        let g := Nat.gcd s PROBABILITY_MAX
        let sn := s / g
        let sd := PROBABILITY_MAX / g
        let n1 ← checkedMulI128 survNum (sn : Int)
        let d1 ← checkedMulU128 survDen sd
        let g2 := Nat.gcd n1.natAbs d1
        survNum := Int.tdiv n1 (g2 : Int)
        survDen := d1 / g2
      | _ => throw .typeMismatch
    let fireNum ← checkedSubI128 (survDen : Int) survNum
    let fireProb ← roundSigned (← checkedMulI128 fireNum (PROBABILITY_MAX : Int)) survDen .nearestTiesToEven
    return .probabilityMillionths (← narrowProbability fireProb .error)
  | .conflict, [single] => .ok single
  | .conflict, first :: rest =>
    if rest.all (fun v => v == first) then .ok first
    else .error (.bindingError "composition_conflict")
  | .orderedTransform, vs =>
    match vs.getLast? with
    | some last => .ok last
    | none => .error (.bindingError "empty_composition_group")
  | .stateMachine, first :: _ => .ok first
  | .composite, first :: _ => .ok first

end CompositionAlgebra

/-- One exact piecewise binding transfer point. -/
structure BindingMapPoint where
  input : SignalValue
  output : SignalValue
  deriving DecidableEq, BEq

/-- Closed signal-to-effect mapping vocabulary matching Rust `BindingMapping`. -/
inductive BindingMapping where
  | activeWhenTrue (invert : Bool)
  | activeWhenEqual (value : String)
  | threshold
      (comparison : ThresholdComparison)
      (threshold : SignalValue)
      (clearThreshold : Option SignalValue)
      (residenceNanos : Nat)
  | mapParameter (parameter : MappedEffectParameter)
  | piecewiseParameter
      (parameter : MappedEffectParameter)
      (points : List BindingMapPoint)
      (rounding : SignalRounding)
      (overflow : SignalOverflow)
  | hazard
  | impulseOnEvent
  | stateTransition (transitionTable : String)
  | serviceProfile (serviceProfile : String)
  deriving DecidableEq, BEq

/-- Mutable activation/residence state for one binding. -/
structure BindingRuntimeState where
  active : Bool := false
  pendingActivation : Option Bool := none
  pendingSinceTicks : Option Nat := none
  deriving DecidableEq, Repr, BEq

/-- Outcome produced by `mapBinding`, matching Rust `MappingDecision`. -/
inductive MappingDecision where
  | persistent (active : Bool)
  | apply
  | noAction
  deriving DecidableEq, Repr, BEq

/-- Exact keyed hazard draw in `[0, 999_999]` matching Rust `exact_hazard_draw`
(`binding_runtime/mapping_helpers.rs` lines 99-126) byte-for-byte. -/
def exactHazardDraw
    (scenarioSeed : ByteArray)
    (bindingId : String)
    (opportunityId : ByteArray) : Except SignalEvalError Nat :=
  let width : Nat := PROBABILITY_MAX
  let rejection : Nat := U64_MAX - U64_MAX % width
  let seedHex := bytesToHex scenarioSeed
  let oppHex := bytesToHex opportunityId
  let rec loop (counter fuel : Nat) : Except SignalEvalError Nat :=
    match fuel with
    | 0 => .error .keyStreamExhausted
    | fuel' + 1 =>
      let mat := s!"seed={seedHex};binding={bindingId};opportunity={oppHex};counter={counter}"
      let digest := contentHashFromCanonicalMaterial "crucible.binding-hazard.v1" mat.toUTF8
      let draw := (readU64BE digest.bytes).toNat
      if draw < rejection then
        .ok (draw % width)
      else
        loop (counter + 1) fuel'
  loop 0 64

/-- Evaluates a `BindingMapping` against sampled `values`, updating
`BindingRuntimeState` and returning `(decision, mappedValues, nextState)`,
matching Rust `map_binding` and `map_parameter_values`. -/
def evalBindingMapping
    (mapping : BindingMapping)
    (persistentLifetime : Bool)
    (bindingId : String)
    (values : List SignalValue)
    (state : BindingRuntimeState)
    (nowTicks : Nat)
    (opportunityId : Option ByteArray)
    (scenarioSeed : ByteArray) :
    Except SignalEvalError (MappingDecision × List SignalValue × BindingRuntimeState) := do
  match mapping with
  | .activeWhenTrue invert =>
    match values.head? with
    | some (.bool b) =>
      let nextActive := b != invert
      return (.persistent nextActive, values, { state with active := nextActive, pendingActivation := none, pendingSinceTicks := none })
    | _ => .error .typeMismatch
  | .activeWhenEqual expected =>
    match values.head? with
    | some (.enum _ variant) =>
      let nextActive := variant == expected
      return (.persistent nextActive, values, { state with active := nextActive, pendingActivation := none, pendingSinceTicks := none })
    | _ => .error .typeMismatch
  | .threshold cmp thr clearThr resNanos =>
    let val ←
      match values.head? with
      | some v => .ok v
      | none => .error .typeMismatch
    let desired ←
      if state.active then
        match clearThr with
        | some ct => pure (!(← cmp.reverse.matchesValue val ct))
        | none => cmp.matchesValue val thr
      else
        cmp.matchesValue val thr
    if desired == state.active then
      return (.noAction, values, { state with pendingActivation := none, pendingSinceTicks := none })
    else
      let (st1, earlyReturn) : BindingRuntimeState × Bool :=
        if state.pendingActivation != some desired then
          ({ state with pendingActivation := some desired, pendingSinceTicks := some nowTicks },
            decide (resNanos > 0))
        else
          (state, false)
      if earlyReturn then
        return (.noAction, values, st1)
      else
        let since := st1.pendingSinceTicks.getD nowTicks
        if nowTicks - since < resNanos * SIM_TICKS_PER_NS then
          return (.noAction, values, st1)
        else
          return (.persistent desired, values, { active := desired, pendingActivation := none, pendingSinceTicks := none })
  | .mapParameter param =>
    match values.head? with
    | some v =>
      if !param.acceptsValue v then
        .error .typeMismatch
      else
        let dec := if persistentLifetime then MappingDecision.persistent true else .apply
        return (dec, values, state)
    | none => .error .typeMismatch
  | .piecewiseParameter param points rounding overflow =>
    let val ←
      match values.head? with
      | some v => .ok v
      | none => .error .typeMismatch
    let transfer := points.map (fun pt => (pt.input, pt.output))
    match ← evaluatePiecewiseLinear val transfer rounding overflow with
    | .value mapped =>
      if !param.acceptsValue mapped then
        .error .typeMismatch
      else
        let dec := if persistentLifetime then MappingDecision.persistent true else .apply
        return (dec, [mapped], state)
    | .inactive => .error .typeMismatch
  | .hazard =>
    match values.head?, opportunityId with
    | some (.probabilityMillionths prob), some oppId =>
      let draw ← exactHazardDraw scenarioSeed bindingId oppId
      let dec := if draw < prob then MappingDecision.apply else .noAction
      return (dec, values, state)
    | some (.probabilityMillionths _), none => .error .opportunityIdentityRequired
    | _, _ => .error .typeMismatch
  | .impulseOnEvent =>
    match values.head? with
    | some (.event _ _) => return (.apply, values, state)
    | _ => return (.noAction, values, state)
  | .stateTransition _ =>
    match values.head? with
    | some (.event _ _) | some (.enum _ _) => return (.apply, values, state)
    | _ => return (.noAction, values, state)
  | .serviceProfile _ =>
    let dec := if persistentLifetime then MappingDecision.persistent true else .apply
    return (dec, values, state)

/-! ## Closed-world catalog and determinism theorems -/

/-- `StatefulSignalOperator.all` has exact cardinality 9. -/
theorem statefulOp_all_length : StatefulSignalOperator.all.length = 9 := by
  decide +kernel

/-- `StatefulSignalOperator.all` has no duplicate variants. -/
theorem statefulOp_all_nodup : StatefulSignalOperator.all.Nodup := by
  decide +kernel

/-- Every `StatefulSignalOperator` constructor appears in
`StatefulSignalOperator.all`. -/
theorem statefulOp_all_complete (op : StatefulSignalOperator) :
    op ∈ StatefulSignalOperator.all := by
  cases op <;> simp [StatefulSignalOperator.all]

/-- Single-node stateful operator transitions are strictly deterministic. -/
theorem stateful_step_deterministic
    (id₁ id₂ : String) (sh₁ sh₂ : SignalShape) (inIds₁ inIds₂ : List String)
    (sp₁ sp₂ : StatefulSignalSpec) (req₁ req₂ : SignalEvaluationRequest)
    (in₁ in₂ : List EvaluatedSignal) (st₁ st₂ : EvaluatorNodeState)
    (hid : id₁ = id₂) (hsh : sh₁ = sh₂) (hids : inIds₁ = inIds₂)
    (hsp : sp₁ = sp₂) (hreq : req₁ = req₂) (hin : in₁ = in₂) (hst : st₁ = st₂) :
    stepStatefulNode id₁ sh₁ inIds₁ sp₁ req₁ in₁ st₁ =
      stepStatefulNode id₂ sh₂ inIds₂ sp₂ req₂ in₂ st₂ := by
  subst hid; subst hsh; subst hids; subst hsp; subst hreq; subst hin; subst hst; rfl

/-- Full multi-tick `SignalProgram` DAG evaluation is strictly deterministic. -/
theorem dag_eval_deterministic
    (p₁ p₂ : SignalProgram) (a₁ a₂ : SignalArtifactBundle)
    (s₁ s₂ : SignalEvaluatorState) (reqs₁ reqs₂ : List SignalEvaluationRequest)
    (hp : p₁ = p₂) (ha : a₁ = a₂) (hs : s₁ = s₂) (hr : reqs₁ = reqs₂) :
    SignalEvaluatorState.runTrace p₁ a₁ s₁ reqs₁ =
      SignalEvaluatorState.runTrace p₂ a₂ s₂ reqs₂ := by
  subst hp; subst ha; subst hs; subst hr; rfl

/-- Reversing a `ThresholdComparison` twice is the identity. -/
theorem thresholdComparison_reverse_involutive (c : ThresholdComparison) :
    c.reverse.reverse = c := by
  cases c <;> rfl

/-- Closed-world cardinalities and duplicate-free guarantees for
`ThresholdComparison` (4), `MappedEffectParameter` (8), and
`CompositionAlgebra` (10). -/
theorem binding_catalog_counts :
    ThresholdComparison.all.length = 4 ∧ ThresholdComparison.all.Nodup ∧
    MappedEffectParameter.all.length = 8 ∧ MappedEffectParameter.all.Nodup ∧
    CompositionAlgebra.all.length = 10 ∧ CompositionAlgebra.all.Nodup := by
  decide +kernel

end Crucible.Engine.FaultSignal.Stateful
