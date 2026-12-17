import Crucible.Crypto.Blake3
import Crucible.Workload.Env
import Crucible.Workload.Guidance
import Crucible.Workload.SpatialPacing
import Crucible.Workload.Spec
import Lean.Data.Json

/-!
# The `crucible.formal-oracle.v2` stateful checkpoint & choice-scoring model

Formalizes the `crucible.formal-oracle.v2` session semantics extending
`crucible.formal-oracle.v1` with:

* **Version negotiation (`negotiateProtocol`)**: advertises
  `"crucible.formal-oracle.v2"` by default while negotiating down cleanly to
  `"crucible.formal-oracle.v1"` for older clients and failing closed on unknown
  protocol strings.
* **O(1) persistent snapshots (`checkpoint`, `restore`, `dropCheckpoint`)**:
  captures and restores the exact immutable workload model snapshot
  `(state, acceptedSteps, inputSeq, causalHistory, lastGuidance)` keyed by
  `checkpoint_id` in a bounded map, eliminating the `v1` hot-fork prefix-loss
  bug where post-anchor suffixes replayed from genesis missed prefix-dependent
  invariant violations.
* **Pure action-conditioned choice scoring (`scoreChoices`)**: evaluates
  candidate controllable decisions against the current model state without
  mutating any session field.

## Theorems

* `suffixOnly_from_genesis_misses_violation`: pre-fix counterexample exhibiting
  a concrete `SpatialPacing` prefix `prefix` and post-anchor suffix `delta`
  where `prefix ++ delta` triggers a `bdpCeilingExceeded` violation, while
  replaying only `delta` from `State.init` silently accepts and produces a
  different final state.
* `checkpoint_restore_equiv`: running `prefix`, calling `checkpoint cid`,
  running any branch `branchA`, calling `restore cid`, and running `branchB`
  produces the exact same active snapshot and exact same `branchB` verdicts and
  guidance as running `prefix ++ branchB` from genesis.
* `score_choices_pure`: `scoreChoices` never mutates `OracleSessionState`.
* `v1_compat_step_equiv`: `v1` negotiation succeeds and every `v1` step or
  batch sequence produces identical active state and verdicts under the `v2`
  server.
* `checkpoint_rejects_empty_id`, `checkpoint_rejects_duplicate`,
  `checkpoint_rejects_when_full`, `restore_rejects_unknown`,
  `dropCheckpoint_rejects_unknown`, `restore_after_drop_fails`: fail-closed
  guarantees for checkpoint lifecycle operations.
-/

namespace Crucible.Workload.OracleV2

open Lean
open Crucible.Workload

/-! ## Part 1: Protocol negotiation -/

/-- Legacy v1 formal-oracle wire protocol identifier. -/
def protocolVersionV1 : String := "crucible.formal-oracle.v1"

/-- Current v2 formal-oracle wire protocol identifier. -/
def protocolVersionV2 : String := "crucible.formal-oracle.v2"

/-- Default bounded capacity for concurrently retained session checkpoints. -/
def defaultMaxCheckpoints : Nat := 256

/-- Maximum number of causal predecessor sequence indices retained in a session. -/
def maxSessionCausalHistory : Nat := 16

/-- Negotiated formal-oracle wire protocol version. -/
inductive ProtocolVersion where
  /-- Legacy v1 protocol (`hello`, `reset`, `step`, `step_batch`, `query`). -/
  | v1
  /-- Extended v2 protocol adding `checkpoint`, `restore`, `drop_checkpoint`,
  and `score_choices`. -/
  | v2
  deriving DecidableEq, Repr, BEq

namespace ProtocolVersion

/-- Canonical wire identifier string for a `ProtocolVersion`. -/
def wireName : ProtocolVersion → String
  | .v1 => protocolVersionV1
  | .v2 => protocolVersionV2

/-- RPC operation names advertised during `hello` for each protocol version. -/
def advertisedOps : ProtocolVersion → List String
  | .v1 => ["hello", "reset", "step", "step_batch", "query"]
  | .v2 =>
    ["hello", "reset", "step", "step_batch", "query",
     "checkpoint", "restore", "drop_checkpoint", "score_choices"]

end ProtocolVersion

/-- Negotiates the wire protocol version during `hello`.
Omitting `"protocol"` defaults to `v2`; requesting `v1` negotiates down cleanly;
any unknown protocol string fails closed. -/
def negotiateProtocol (requested : Option String) : Except String ProtocolVersion :=
  match requested with
  | none => .ok .v2
  | some s =>
    if s == protocolVersionV2 then
      .ok .v2
    else if s == protocolVersionV1 then
      .ok .v1
    else
      .error s!"unsupported protocol '{s}', expected '{protocolVersionV2}' or '{protocolVersionV1}'"

/-! ## Part 2: Persistent session snapshot and checkpoint store -/

/-- Exact immutable active session snapshot captured by `checkpoint` and
restored by `restore`. -/
structure SavedCheckpoint (σ : Type) where
  /-- Workload specification state at the checkpoint boundary. -/
  state : σ
  /-- Number of accepted observations since the last `reset`. -/
  acceptedSteps : Nat := 0
  /-- Monotonic count of all input observations processed since `reset`. -/
  inputSeq : Nat := 0
  /-- Bounded tail of causally relevant input sequence numbers. -/
  causalHistory : List Nat := []
  /-- Most recent `GuidanceSnapshot` emitted at or before the checkpoint. -/
  lastGuidance : Option GuidanceSnapshot := none
  deriving DecidableEq, Repr, BEq

/-- Fail-closed errors returned by checkpoint lifecycle operations. -/
inductive CheckpointError where
  /-- Caller supplied an empty `checkpoint_id`. -/
  | emptyId
  /-- Caller attempted to overwrite an already-stored `checkpoint_id`. -/
  | duplicateId (checkpointId : String)
  /-- Checkpoint store already holds `maxCheckpoints` entries. -/
  | capacityExceeded (limit : Nat)
  /-- Caller attempted to restore or drop a non-existent `checkpoint_id`. -/
  | unknownId (checkpointId : String)
  deriving DecidableEq, Repr, BEq

namespace CheckpointError

/-- Stable machine-readable error tag for wire responses and vectors. -/
def tag : CheckpointError → String
  | .emptyId => "empty_checkpoint_id"
  | .duplicateId _ => "duplicate_checkpoint_id"
  | .capacityExceeded _ => "checkpoint_capacity_exceeded"
  | .unknownId _ => "unknown_checkpoint_id"

/-- Human-readable diagnostic error message. -/
def message : CheckpointError → String
  | .emptyId => "checkpoint_id must not be empty"
  | .duplicateId cid => s!"duplicate checkpoint_id '{cid}'"
  | .capacityExceeded limit => s!"checkpoint capacity exceeded (limit={limit})"
  | .unknownId cid => s!"unknown checkpoint_id '{cid}'"

end CheckpointError

/-- Complete stateful oracle session including the persistent checkpoint map. -/
structure OracleSessionState (σ : Type) where
  /-- Negotiated wire protocol version for this session. -/
  protocol : ProtocolVersion := .v2
  /-- Active workload model snapshot. -/
  active : SavedCheckpoint σ
  /-- Persistent map of retained checkpoints keyed by `checkpoint_id`. -/
  checkpoints : List (String × SavedCheckpoint σ) := []
  /-- Maximum number of checkpoints retained simultaneously. -/
  maxCheckpoints : Nat := defaultMaxCheckpoints
  deriving DecidableEq, Repr, BEq

/-- Pure step outcome for one `WorldObs` evaluated against `OracleSessionState`. -/
inductive SessionStepVerdict where
  /-- Observation satisfied all guards; carries step index and optional guidance. -/
  | accepted (stepIndex : Nat) (guidance : Option GuidanceSnapshot)
  /-- Observation violated an invariant; carries step index, diagnostic, and causal seqs. -/
  | rejected (stepIndex : Nat) (violation : Violation) (causalSeqs : List Nat)
  deriving DecidableEq, Repr, BEq

/-- Deterministic 64-character lowercase hex BLAKE3 digest of a rendered JSON
state snapshot, domain-separated for `crucible.formal-oracle.v2` checkpoints. -/
def stateDigestHex (stateJson : Json) : String :=
  (Crucible.Crypto.Blake3.deriveKey
    "crucible.formal-oracle.v2.checkpoint-state"
    stateJson.compress.toUTF8).toHex

private def pushCausalSeq (history : List Nat) (seq : Nat) : List Nat :=
  let next := history ++ [seq]
  if next.length > maxSessionCausalHistory then
    next.drop (next.length - maxSessionCausalHistory)
  else
    next

private def lookupCheckpoint {σ : Type} (cid : String) :
    List (String × SavedCheckpoint σ) → Option (SavedCheckpoint σ)
  | [] => none
  | (k, v) :: rest => if k == cid then some v else lookupCheckpoint cid rest

private def hasCheckpoint {σ : Type} (cid : String) (cps : List (String × SavedCheckpoint σ)) :
    Bool :=
  (lookupCheckpoint cid cps).isSome

private def removeCheckpoint {σ : Type} (cid : String) :
    List (String × SavedCheckpoint σ) → List (String × SavedCheckpoint σ)
  | [] => []
  | (k, v) :: rest =>
    if k == cid then removeCheckpoint cid rest else (k, v) :: removeCheckpoint cid rest

namespace OracleSessionState

variable {σ ε ρ : Type}

/-- Initializes a fresh session at genesis state `initState`. -/
def init (initState : σ) (proto : ProtocolVersion := .v2)
    (maxCheckpoints : Nat := defaultMaxCheckpoints) : OracleSessionState σ :=
  { protocol := proto
    active := { state := initState }
    checkpoints := []
    maxCheckpoints := maxCheckpoints }

/-- Resets the session to `nextState`, clearing active history and retained
checkpoints. -/
def reset (sess : OracleSessionState σ) (nextState : σ) : OracleSessionState σ :=
  { sess with
    active := { state := nextState }
    checkpoints := [] }

/-- Advances the active snapshot by one `WorldObs` without modifying
`checkpoints`, `protocol`, or `maxCheckpoints`. -/
def stepOne (spec : WorkloadSpec σ ε ρ) (guidance? : Option (WorkloadGuidance σ ε))
    (sess : OracleSessionState σ) (obs : WorldObs) :
    OracleSessionState σ × SessionStepVerdict :=
  let cur := sess.active
  let seq := cur.inputSeq
  let projected := spec.project obs
  match spec.stepObs cur.state obs with
  | .ok nextState =>
    let isCausal :=
      match guidance? with
      | some g => projected.any (g.causallyRelevant cur.state)
      | none => !projected.isEmpty
    let nextCausal :=
      if isCausal then pushCausalSeq cur.causalHistory seq else cur.causalHistory
    let nextSnap? : Option GuidanceSnapshot :=
      guidance?.map fun g =>
        let transKind :=
          match projected.getLast? with
          | some act => g.transitionKind act
          | none => obs.kindName
        g.snapshotWithKind nextState transKind nextCausal
    let nextActive : SavedCheckpoint σ :=
      { state := nextState
        acceptedSteps := cur.acceptedSteps + 1
        inputSeq := seq + 1
        causalHistory := nextCausal
        lastGuidance := nextSnap? }
    ({ sess with active := nextActive }, .accepted cur.acceptedSteps nextSnap?)
  | .error refusal =>
    let v := spec.describeRefusal refusal
    let causal := cur.causalHistory ++ [seq]
    let nextActive : SavedCheckpoint σ := { cur with inputSeq := seq + 1 }
    ({ sess with active := nextActive }, .rejected cur.acceptedSteps v causal)

/-- Steps a sequence of `WorldObs` observations, returning the final session
state and per-observation verdicts in order. -/
def stepBatch (spec : WorkloadSpec σ ε ρ) (guidance? : Option (WorkloadGuidance σ ε))
    (sess : OracleSessionState σ) :
    List WorldObs → OracleSessionState σ × List SessionStepVerdict
  | [] => (sess, [])
  | obs :: rest =>
    let (sess1, v) := stepOne spec guidance? sess obs
    let (sessFinal, vs) := stepBatch spec guidance? sess1 rest
    (sessFinal, v :: vs)

/-- Captures an immutable O(1) persistent snapshot of `sess.active` under `cid`.
Fails closed if `cid` is empty, already present, or `checkpoints` is at
capacity. -/
def checkpoint (sess : OracleSessionState σ) (cid : String) :
    Except CheckpointError (OracleSessionState σ) :=
  if cid.isEmpty then
    .error .emptyId
  else if hasCheckpoint cid sess.checkpoints then
    .error (.duplicateId cid)
  else if sess.checkpoints.length ≥ sess.maxCheckpoints then
    .error (.capacityExceeded sess.maxCheckpoints)
  else
    .ok { sess with checkpoints := (cid, sess.active) :: sess.checkpoints }

/-- Restores `sess.active` in O(1) from the stored checkpoint `cid`, retaining
the checkpoint map so sibling branches may restore the same anchor. Fails
closed if `cid` is unknown. -/
def restore (sess : OracleSessionState σ) (cid : String) :
    Except CheckpointError (OracleSessionState σ) :=
  match lookupCheckpoint cid sess.checkpoints with
  | none => .error (.unknownId cid)
  | some saved => .ok { sess with active := saved }

/-- Removes `cid` from `sess.checkpoints` without modifying `sess.active`. Fails
closed if `cid` is unknown. -/
def dropCheckpoint (sess : OracleSessionState σ) (cid : String) :
    Except CheckpointError (OracleSessionState σ) :=
  if hasCheckpoint cid sess.checkpoints then
    .ok { sess with checkpoints := removeCheckpoint cid sess.checkpoints }
  else
    .error (.unknownId cid)

/-- Pure action-conditioned choice scoring returning `(sess, scores)` with
`sess` guaranteed unchanged. -/
def scoreChoices (guidance? : Option (WorkloadGuidance σ ε))
    (sess : OracleSessionState σ) (choices : List ChoiceCandidate) :
    OracleSessionState σ × List SuggestedChoice :=
  let scored :=
    match guidance? with
    | some g => g.scoreChoices sess.active.state choices
    | none => choices.map (defaultScoreChoice sess.active.state)
  (sess, scored)

end OracleSessionState

/-! ## Part 3: Pre-fix counterexample & positive equivalence theorems -/

/-- Concrete prefix that shrinks `SpatialPacing`'s BDP ceiling to `500` bytes
and puts `400` bytes in flight. -/
def bdpPrefix : List WorldObs :=
  [.linkStateChange
     { virtualTimeTicks := 10
       linkId := "sat-ground-0"
       up := true
       bandwidthBps := 1000000
       rttUs := 4000
       lossPpm := 0
       beamId := "beam-a" },
   .netFrame
     { virtualTimeTicks := 20
       srcNode := "sat-tx"
       dstNode := "ground-rx"
       linkId := "sat-ground-0"
       priority := 0
       seq := 1
       bytes := 400
       action := "emit" }]

/-- Post-anchor suffix emitting a `256`-byte frame. Under the `4000`-byte
genesis BDP this succeeds, but after `bdpPrefix` (`400 + 256 > 500`) it
violates `bdp_inflight_ceiling`. -/
def bdpSuffix : List WorldObs :=
  [.netFrame
     { virtualTimeTicks := 30
       srcNode := "sat-tx"
       dstNode := "ground-rx"
       linkId := "sat-ground-0"
       priority := 0
       seq := 2
       bytes := 256
       action := "emit" }]

/-- **Pre-fix counterexample (v1 hot-fork prefix-loss bug)**:
Replaying only the post-anchor suffix `bdpSuffix` from `SpatialPacing.State.init`
silently accepts (`Except.ok`) and reaches a state distinct from replaying
`bdpPrefix ++ bdpSuffix`, completely missing the `bdpCeilingExceeded`
invariant violation detected on the full trace. -/
theorem suffixOnly_from_genesis_misses_violation :
    ∃ (fullErr : Nat × SpatialPacing.Refusal) (suffixState : SpatialPacing.State),
      SpatialPacing.spec.replayObsStrict SpatialPacing.State.init (bdpPrefix ++ bdpSuffix) =
        .error fullErr ∧
      fullErr.2 = .bdpCeilingExceeded ∧
      SpatialPacing.spec.replayObsStrict SpatialPacing.State.init bdpSuffix =
        .ok suffixState ∧
      (OracleSessionState.stepBatch SpatialPacing.spec (some SpatialPacing.guidance)
        (OracleSessionState.init SpatialPacing.State.init) (bdpPrefix ++ bdpSuffix)).1.active.state ≠
      suffixState := by
  refine ⟨(2, .bdpCeilingExceeded),
    (OracleSessionState.stepBatch SpatialPacing.spec (some SpatialPacing.guidance)
      (OracleSessionState.init SpatialPacing.State.init) bdpSuffix).1.active.state,
    rfl, rfl, rfl, by decide⟩

/-! ### Helper lemmas for `stepOne` and `stepBatch` -/

private theorem stepOne_checkpoints {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) (sess : OracleSessionState σ) (obs : WorldObs) :
    (sess.stepOne spec guidance? obs).1.checkpoints = sess.checkpoints := by
  unfold OracleSessionState.stepOne
  dsimp only
  cases spec.stepObs sess.active.state obs <;> rfl

private theorem stepBatch_checkpoints {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) :
    ∀ (sess : OracleSessionState σ) (events : List WorldObs),
      (sess.stepBatch spec guidance? events).1.checkpoints = sess.checkpoints
  | _, [] => rfl
  | sess, obs :: rest => by
    unfold OracleSessionState.stepBatch
    dsimp only
    rw [stepBatch_checkpoints spec guidance? _ rest, stepOne_checkpoints]

private theorem stepOne_maxCheckpoints {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) (sess : OracleSessionState σ) (obs : WorldObs) :
    (sess.stepOne spec guidance? obs).1.maxCheckpoints = sess.maxCheckpoints := by
  unfold OracleSessionState.stepOne
  dsimp only
  cases spec.stepObs sess.active.state obs <;> rfl

private theorem stepBatch_maxCheckpoints {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) :
    ∀ (sess : OracleSessionState σ) (events : List WorldObs),
      (sess.stepBatch spec guidance? events).1.maxCheckpoints = sess.maxCheckpoints
  | _, [] => rfl
  | sess, obs :: rest => by
    unfold OracleSessionState.stepBatch
    dsimp only
    rw [stepBatch_maxCheckpoints spec guidance? _ rest, stepOne_maxCheckpoints]

private theorem stepOne_depends_only_on_active {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) (s1 s2 : OracleSessionState σ) (obs : WorldObs)
    (hact : s1.active = s2.active) :
    (s1.stepOne spec guidance? obs).1.active = (s2.stepOne spec guidance? obs).1.active ∧
      (s1.stepOne spec guidance? obs).2 = (s2.stepOne spec guidance? obs).2 := by
  unfold OracleSessionState.stepOne
  dsimp only
  rw [hact]
  cases spec.stepObs s2.active.state obs <;> exact ⟨rfl, rfl⟩

private theorem stepBatch_depends_only_on_active {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) :
    ∀ (events : List WorldObs) (s1 s2 : OracleSessionState σ),
      s1.active = s2.active →
      (s1.stepBatch spec guidance? events).1.active =
        (s2.stepBatch spec guidance? events).1.active ∧
      (s1.stepBatch spec guidance? events).2 =
        (s2.stepBatch spec guidance? events).2
  | [], s1, s2, hact => ⟨hact, rfl⟩
  | obs :: rest, s1, s2, hact => by
    unfold OracleSessionState.stepBatch
    dsimp only
    have h1 := stepOne_depends_only_on_active spec guidance? s1 s2 obs hact
    have hrest := stepBatch_depends_only_on_active spec guidance? rest _ _ h1.1
    exact ⟨hrest.1, by rw [h1.2, hrest.2]⟩

private theorem stepBatch_append {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε)) :
    ∀ (xs ys : List WorldObs) (sess : OracleSessionState σ),
      let r1 := sess.stepBatch spec guidance? xs
      let r2 := r1.1.stepBatch spec guidance? ys
      sess.stepBatch spec guidance? (xs ++ ys) = (r2.1, r1.2 ++ r2.2)
  | [], ys, sess => by
    simp [OracleSessionState.stepBatch]
  | x :: xs, ys, sess => by
    simp only [List.cons_append, OracleSessionState.stepBatch]
    have ih := stepBatch_append spec guidance? xs ys (sess.stepOne spec guidance? x).1
    dsimp only at ih ⊢
    rw [ih]

private theorem lookupCheckpoint_cons_self {σ : Type} (cid : String)
    (saved : SavedCheckpoint σ) (rest : List (String × SavedCheckpoint σ)) :
    lookupCheckpoint cid ((cid, saved) :: rest) = some saved := by
  simp [lookupCheckpoint]

private theorem lookupCheckpoint_remove_self {σ : Type} (cid : String) :
    ∀ (cps : List (String × SavedCheckpoint σ)),
      lookupCheckpoint cid (removeCheckpoint cid cps) = none
  | [] => rfl
  | (k, v) :: rest => by
    unfold removeCheckpoint
    by_cases hk : (k == cid) = true
    · simp only [hk, ↓reduceIte]
      exact lookupCheckpoint_remove_self cid rest
    · have hfalse : (k == cid) = false := by
        cases h : (k == cid) <;> simp_all
      simp only [hfalse, Bool.false_eq_true, ↓reduceIte, lookupCheckpoint]
      exact lookupCheckpoint_remove_self cid rest

/-- **Positive theorem (`checkpoint_restore_equiv`)**:
Running `prefix`, calling `checkpoint cid`, exploring an arbitrary divergent
branch `branchA`, calling `restore cid`, and running `branchB` succeeds and
yields the **exact same** active snapshot `(state, acceptedSteps, inputSeq,
causalHistory, lastGuidance)` AND the **exact same** per-step verdicts and
guidance snapshots on `branchB` as running `prefix ++ branchB` from genesis. -/
theorem checkpoint_restore_equiv {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε))
    (sess0 : OracleSessionState σ)
    (pfx branchA branchB : List WorldObs)
    (cid : String)
    (hnonempty : cid.isEmpty = false)
    (hfresh : hasCheckpoint cid sess0.checkpoints = false)
    (hcap : sess0.checkpoints.length < sess0.maxCheckpoints) :
    ∃ (sessCkpt sessRestored : OracleSessionState σ),
      let afterPrefix := (sess0.stepBatch spec guidance? pfx).1
      let afterBranchA := (sessCkpt.stepBatch spec guidance? branchA).1
      let afterBranchB := sessRestored.stepBatch spec guidance? branchB
      let coldFull := sess0.stepBatch spec guidance? (pfx ++ branchB)
      afterPrefix.checkpoint cid = .ok sessCkpt ∧
      afterBranchA.restore cid = .ok sessRestored ∧
      afterBranchB.1.active = coldFull.1.active ∧
      afterBranchB.2 = (afterPrefix.stepBatch spec guidance? branchB).2 := by
  let afterPrefix := (sess0.stepBatch spec guidance? pfx).1
  have hcp_pfx : afterPrefix.checkpoints = sess0.checkpoints :=
    stepBatch_checkpoints spec guidance? sess0 pfx
  have hmax_pfx : afterPrefix.maxCheckpoints = sess0.maxCheckpoints :=
    stepBatch_maxCheckpoints spec guidance? sess0 pfx
  let sessCkpt : OracleSessionState σ :=
    { afterPrefix with checkpoints := (cid, afterPrefix.active) :: afterPrefix.checkpoints }
  have hckpt : afterPrefix.checkpoint cid = .ok sessCkpt := by
    unfold OracleSessionState.checkpoint
    have hfresh' : hasCheckpoint cid afterPrefix.checkpoints = false := by
      rw [hcp_pfx]
      exact hfresh
    have hge : ¬ (afterPrefix.checkpoints.length ≥ afterPrefix.maxCheckpoints) := by
      rw [hcp_pfx, hmax_pfx]
      omega
    simp only [hnonempty, Bool.false_eq_true, ↓reduceIte, hfresh', hge]
    rfl
  let afterBranchA := (sessCkpt.stepBatch spec guidance? branchA).1
  let sessRestored : OracleSessionState σ := { afterBranchA with active := afterPrefix.active }
  have hcp_a : afterBranchA.checkpoints = (cid, afterPrefix.active) :: afterPrefix.checkpoints :=
    stepBatch_checkpoints spec guidance? sessCkpt branchA
  have hlookup : lookupCheckpoint cid afterBranchA.checkpoints = some afterPrefix.active := by
    rw [hcp_a, lookupCheckpoint_cons_self]
  have hrestore : afterBranchA.restore cid = .ok sessRestored := by
    unfold OracleSessionState.restore
    rw [hlookup]
  have hbranchB :=
    stepBatch_depends_only_on_active spec guidance? branchB sessRestored afterPrefix rfl
  have hcold := stepBatch_append spec guidance? pfx branchB sess0
  refine ⟨sessCkpt, sessRestored, hckpt, hrestore, ?_, hbranchB.2⟩
  rw [hcold]
  exact hbranchB.1

/-- **Purity theorem (`score_choices_pure`)**:
Calling `scoreChoices` on any session never mutates model state, step counters,
causal history, guidance, or checkpoints. -/
theorem score_choices_pure {σ ε : Type} (guidance? : Option (WorkloadGuidance σ ε))
    (sess : OracleSessionState σ) (choices : List ChoiceCandidate) :
    (sess.scoreChoices guidance? choices).1 = sess :=
  rfl

/-- **Backward compatibility theorem (`v1_compat_step_equiv`)**:
A `v1` client negotiates down cleanly to `.v1` under `negotiateProtocol`, and
every `stepOne` / `stepBatch` sequence produces the exact same active model
state and verdicts under `.v1` as under `.v2`. -/
theorem v1_compat_step_equiv {σ ε ρ : Type} (spec : WorkloadSpec σ ε ρ)
    (guidance? : Option (WorkloadGuidance σ ε))
    (initState : σ) (events : List WorldObs) :
    negotiateProtocol (some protocolVersionV1) = .ok .v1 ∧
      let rV1 := (OracleSessionState.init initState .v1).stepBatch spec guidance? events
      let rV2 := (OracleSessionState.init initState .v2).stepBatch spec guidance? events
      rV1.1.active = rV2.1.active ∧ rV1.2 = rV2.2 := by
  refine ⟨rfl, ?_⟩
  exact stepBatch_depends_only_on_active spec guidance? events
    (OracleSessionState.init initState .v1)
    (OracleSessionState.init initState .v2)
    rfl

/-! ### Fail-closed checkpoint lifecycle theorems -/

/-- Empty checkpoint IDs are rejected fail-closed. -/
theorem checkpoint_rejects_empty_id {σ : Type} (sess : OracleSessionState σ) :
    sess.checkpoint "" = .error .emptyId := by
  rfl

/-- Duplicate checkpoint IDs are rejected fail-closed without overwriting the
existing snapshot. -/
theorem checkpoint_rejects_duplicate {σ : Type} (sess : OracleSessionState σ) (cid : String)
    (hnonempty : cid.isEmpty = false)
    (hexists : hasCheckpoint cid sess.checkpoints = true) :
    sess.checkpoint cid = .error (.duplicateId cid) := by
  unfold OracleSessionState.checkpoint
  simp [hnonempty, hexists]

/-- Capturing a checkpoint when `checkpoints` is at `maxCheckpoints` fails closed. -/
theorem checkpoint_rejects_when_full {σ : Type} (sess : OracleSessionState σ) (cid : String)
    (hnonempty : cid.isEmpty = false)
    (hfresh : hasCheckpoint cid sess.checkpoints = false)
    (hfull : sess.checkpoints.length ≥ sess.maxCheckpoints) :
    sess.checkpoint cid = .error (.capacityExceeded sess.maxCheckpoints) := by
  unfold OracleSessionState.checkpoint
  simp [hnonempty, hfresh, hfull]

/-- Restoring an unknown checkpoint ID fails closed. -/
theorem restore_rejects_unknown {σ : Type} (sess : OracleSessionState σ) (cid : String)
    (hmissing : lookupCheckpoint cid sess.checkpoints = none) :
    sess.restore cid = .error (.unknownId cid) := by
  unfold OracleSessionState.restore
  rw [hmissing]

/-- Dropping an unknown checkpoint ID fails closed. -/
theorem dropCheckpoint_rejects_unknown {σ : Type} (sess : OracleSessionState σ) (cid : String)
    (hmissing : hasCheckpoint cid sess.checkpoints = false) :
    sess.dropCheckpoint cid = .error (.unknownId cid) := by
  unfold OracleSessionState.dropCheckpoint
  simp [hmissing]

/-- Restoring a checkpoint after `dropCheckpoint` succeeds always fails closed
with `.unknownId`. -/
theorem restore_after_drop_fails {σ : Type} (sess sessAfter : OracleSessionState σ)
    (cid : String) (hdrop : sess.dropCheckpoint cid = .ok sessAfter) :
    sessAfter.restore cid = .error (.unknownId cid) := by
  unfold OracleSessionState.dropCheckpoint at hdrop
  by_cases h : hasCheckpoint cid sess.checkpoints = true
  · simp only [h, ↓reduceIte, Except.ok.injEq] at hdrop
    subst hdrop
    exact restore_rejects_unknown _ cid (lookupCheckpoint_remove_self cid sess.checkpoints)
  · simp [h] at hdrop

end Crucible.Workload.OracleV2
