import Hub.Base
import Hub.Machine

/-!
# Git pack admission control

Git pack and pack-index publication requests have two distinct resource profiles
modeled in `crates/hub/aos-hub-service/src/service/pack_admission.rs`:

* **Body retention** (`bodyCap`, `bodyPerTenantCap`): collecting a request body
  and performing placement verification or writes retains up to a full pack
  payload in memory while waiting on network or storage I/O. Body admission caps
  both total concurrency and per-tenant concurrency so a single tenant cannot
  monopolize every buffered slot.
* **Pack validation** (`valCap`, `valPerTenantCap`): parsing and verifying pack
  and index structure is CPU- and memory-intensive, so validation admission
  serializes that phase across the process while keeping slow placement I/O
  outside the validation permit.

Both tiers share a bounded, tenant-fair waiter queue (`queueCap`) that rotates
away from the last granted tenant whenever another eligible tenant is waiting.
Every admitted operation is bounded by one total deadline (`deadlineSecs`)
covering time spent waiting in admission queues as well as body collection,
validation, and placement.

## Production policy

`Policy.production` mirrors the Rust service constants:

* `bodyCap := 4`, `bodyPerTenantCap := 2` (at least two body slots remain
  available for other tenants when one tenant saturates its cap)
* `valCap := 1`, `valPerTenantCap := 1` (exclusive pack validation)
* `queueCap := 32` (hard upper bound on waiters per tier)
* `deadlineSecs := 120` (total wall-clock deadline per operation)

## Design decisions

* **Two-tier permit discipline.** A body permit is acquired on entry and held
  across body collection, validation wait, validation, and placement. A
  validation permit is acquired only while holding a body permit and is released
  before placement begins.
* **Tenant-fair rotation.** When a permit becomes free (or a new waiter arrives
  behind blocked waiters), dispatch prefers the oldest eligible waiter whose
  tenant differs from `lastGranted`, falling back to the oldest eligible waiter
  of any tenant.
* **Cancellation- and timeout-safe handoffs.** Cancelling or timing out a
  waiting operation removes it from its wait queue without consuming any permit;
  cancelling, timing out, or failing an active operation releases every permit
  it holds and immediately dispatches eligible waiters.
* **Bounded queues.** New work that cannot be admitted immediately on an empty
  queue is rejected once the tier's wait queue reaches `queueCap`.

## Theorems

* `Policy.production_valid`, `Policy.production_reserves_body`: the production
  policy is valid and reserves body capacity across tenants.
* `check_sound`, `check_complete`, `trace_reaches`: the executable check accepts
  exactly the allowed events, and replaying any trace takes only valid steps.
* `Inv.initial`, `Inv.step`, `Inv.reach`: unique operation ids, exact permit
  conservation (global and per-tenant), cap bounds, queue bounds, queue
  uniqueness, exact queue membership, and work-conserving quiescence hold in
  every reachable state.
* `placing_never_holds_validation`: placing operations never hold validation
  permits.
* `validation_always_holds_body`: every validation holder holds a body permit,
  so validation usage never exceeds body usage.
* `cross_tenant_body_reservation`: when `bodyPerTenantCap < bodyCap`, one tenant
  saturating its cap cannot block another tenant from acquiring a body permit.
* `validation_rotates_away_from_last`: releasing exclusive validation grants a
  waiting different tenant ahead of same-tenant waiters.
* `no_permit_leak_on_exit`: when all operations are terminal, no body or
  validation permits remain in use and both queues are empty.
* `op_can_exit_by_cancel`, `op_can_exit_by_timeout`, `system_can_drain`: every
  non-terminal operation can exit by cancel or timeout, and every reachable
  state can drain completely to zero permits and empty queues.
* Necessity counterexamples (`NoPerTenantCap`, `FifoNoRotation`,
  `HoldValidationInPlacement`, `LeakOnValidationFail`,
  `CancelledWaiterConsumesPermit`, `UnboundedQueue`): dropping each rule reaches
  a concrete bad state proved by `decide`.
-/

namespace Hub.Publish.PackAdmission

/-! ## Policy -/

/-- Admission limits and deadline policy for Git pack publication. -/
structure Policy where
  /-- Maximum concurrent buffered pack bodies across the process. -/
  bodyCap : Nat
  /-- Maximum concurrent buffered pack bodies for any single tenant. -/
  bodyPerTenantCap : Nat
  /-- Maximum concurrent CPU/memory-intensive pack validations. -/
  valCap : Nat
  /-- Maximum concurrent pack validations for any single tenant. -/
  valPerTenantCap : Nat
  /-- Hard upper bound on queued waiters per admission tier. -/
  queueCap : Nat
  /-- Total wall-clock deadline in seconds covering waiting plus execution. -/
  deadlineSecs : Nat
  deriving DecidableEq, Repr

/-- A policy is valid when every capacity and the deadline are positive and
per-tenant caps do not exceed global caps. -/
def Policy.Valid (p : Policy) : Prop :=
  0 < p.bodyCap ∧
  0 < p.bodyPerTenantCap ∧
  p.bodyPerTenantCap ≤ p.bodyCap ∧
  0 < p.valCap ∧
  0 < p.valPerTenantCap ∧
  p.valPerTenantCap ≤ p.valCap ∧
  0 < p.deadlineSecs

instance (p : Policy) : Decidable p.Valid := by
  unfold Policy.Valid
  infer_instance

/-- The production admission policy from `pack_admission.rs`. -/
def Policy.production : Policy :=
  { bodyCap := 4
    bodyPerTenantCap := 2
    valCap := 1
    valPerTenantCap := 1
    queueCap := 32
    deadlineSecs := 120 }

/-- The production policy is valid. -/
theorem Policy.production_valid : Policy.production.Valid := by
  decide

/-- The production policy strictly caps a single tenant below global body
capacity, reserving body slots for other tenants. -/
theorem Policy.production_reserves_body :
    Policy.production.bodyPerTenantCap < Policy.production.bodyCap := by
  decide

/-! ## Phases, operations, and state -/

/-- Lifecycle phase of a pack publication operation under admission control. -/
inductive Phase where
  /-- Queued waiting for a body admission permit. -/
  | waitingBody
  /-- Holds a body permit while collecting the request body. -/
  | collectingBody
  /-- Holds a body permit and is queued waiting for a validation permit. -/
  | waitingValidation
  /-- Holds both a body permit and a validation permit during pack parsing. -/
  | validating
  /-- Released the validation permit; holds only the body permit during placement. -/
  | placing
  /-- Completed successfully; holds no permits. -/
  | succeeded
  /-- Failed during body collection, validation, or placement; holds no permits. -/
  | failed
  /-- Cancelled by caller or shutdown; holds no permits. -/
  | cancelled
  /-- Exceeded total operation deadline; holds no permits. -/
  | timedOut
  deriving DecidableEq, Repr

/-- Whether an operation in this phase currently holds a body admission permit. -/
@[simp] def Phase.holdsBody : Phase → Bool
  | .collectingBody | .waitingValidation | .validating | .placing => true
  | .waitingBody | .succeeded | .failed | .cancelled | .timedOut => false

/-- Whether an operation in this phase currently holds a validation permit. -/
@[simp] def Phase.holdsValidation : Phase → Bool
  | .validating => true
  | _ => false

/-- Whether this phase is terminal (no further transitions allowed). -/
@[simp] def Phase.isTerminal : Phase → Bool
  | .succeeded | .failed | .cancelled | .timedOut => true
  | _ => false

/-- A tracked pack publication operation. -/
structure Op (τ : Type) where
  /-- Unique operation identifier. -/
  id : Nat
  /-- Tenant owning the operation. -/
  tenant : τ
  /-- Current lifecycle phase. -/
  phase : Phase
  /-- Timestamp when the operation was submitted (start of deadline). -/
  startedAt : Time
  deriving DecidableEq, Repr

/-- Full state of the two-tier fair admission controller. -/
structure State (τ : Type) where
  /-- All submitted operations, in submission order. -/
  ops : List (Op τ)
  /-- Number of currently granted body permits. -/
  bodyUsed : Nat
  /-- Number of currently granted body permits per tenant. -/
  bodyByTenant : τ → Nat
  /-- FIFO wait queue of operation ids waiting for a body permit. -/
  bodyQueue : List Nat
  /-- Tenant most recently granted a body permit, for fair rotation. -/
  bodyLastGranted : Option τ
  /-- Number of currently granted validation permits. -/
  valUsed : Nat
  /-- Number of currently granted validation permits per tenant. -/
  valByTenant : τ → Nat
  /-- FIFO wait queue of operation ids waiting for a validation permit. -/
  valQueue : List Nat
  /-- Tenant most recently granted a validation permit, for fair rotation. -/
  valLastGranted : Option τ

/-- Initial empty admission state with no operations and zero permits used. -/
def State.initial {τ : Type} : State τ :=
  { ops := []
    bodyUsed := 0
    bodyByTenant := fun _ => 0
    bodyQueue := []
    bodyLastGranted := none
    valUsed := 0
    valByTenant := fun _ => 0
    valQueue := []
    valLastGranted := none }

/-! ## Events and refusals -/

/-- Events driving pack admission control. -/
inductive Event (τ : Type) where
  /-- Submit a new pack publication operation for `tenant` at time `now`. -/
  | submit (id : Nat) (tenant : τ) (now : Time)
  /-- Request exclusive validation admission after collecting the body. -/
  | requestValidation (id : Nat)
  /-- Complete pack validation and enter placement, releasing validation permit. -/
  | finishValidation (id : Nat)
  /-- Fail pack validation, releasing both validation and body permits. -/
  | failValidation (id : Nat)
  /-- Fail during body collection or placement, releasing the body permit. -/
  | failBodyOrPlacement (id : Nat)
  /-- Finish placement and succeed, releasing the body permit. -/
  | finishPlacement (id : Nat)
  /-- Cancel a non-terminal operation, releasing any held permits or queue entry. -/
  | cancel (id : Nat)
  /-- Expire a non-terminal operation whose total deadline has been reached. -/
  | timeout (id : Nat) (now : Time)
  deriving DecidableEq, Repr

/-- Reasons an event may be refused. -/
inductive Refusal where
  /-- An operation with this id already exists. -/
  | duplicateOp
  /-- No operation with this id exists. -/
  | noSuchOp
  /-- The operation is already in a terminal phase. -/
  | alreadyTerminal
  /-- The operation is in a non-terminal phase that does not permit this step. -/
  | wrongPhase
  /-- The body wait queue is at `queueCap`. -/
  | bodyQueueFull
  /-- The validation wait queue is at `queueCap`. -/
  | validationQueueFull
  /-- The operation's total deadline has not been reached at `now`. -/
  | deadlineNotReached
  deriving DecidableEq, Repr

/-! ## Operation lookup, counting, and updates -/

/-- Look up an operation by id. -/
def findOp {τ : Type} (ops : List (Op τ)) (id : Nat) : Option (Op τ) :=
  ops.find? (fun op => op.id == id)

/-- Update the phase of the operation with identifier `id`. -/
def setPhase {τ : Type} (ops : List (Op τ)) (id : Nat) (ph : Phase) : List (Op τ) :=
  ops.map (fun op => if op.id = id then { op with phase := ph } else op)

/-- Count operations currently holding a body permit. -/
def countBody {τ : Type} (ops : List (Op τ)) : Nat :=
  ops.countP (fun op => op.phase.holdsBody)

/-- Count operations of `tenant` currently holding a body permit. -/
def countBodyTenant {τ : Type} [DecidableEq τ] (t : τ) (ops : List (Op τ)) : Nat :=
  ops.countP (fun op => op.phase.holdsBody && decide (op.tenant = t))

/-- Count operations currently holding a validation permit. -/
def countVal {τ : Type} (ops : List (Op τ)) : Nat :=
  ops.countP (fun op => op.phase.holdsValidation)

/-- Count operations of `tenant` currently holding a validation permit. -/
def countValTenant {τ : Type} [DecidableEq τ] (t : τ) (ops : List (Op τ)) : Nat :=
  ops.countP (fun op => op.phase.holdsValidation && decide (op.tenant = t))

/-- Increment one tenant's active permit count. -/
def incTenant {τ : Type} [DecidableEq τ] (f : τ → Nat) (t : τ) : τ → Nat :=
  fun t' => if t' = t then f t' + 1 else f t'

/-- Decrement one tenant's active permit count (saturating at zero). -/
def decTenant {τ : Type} [DecidableEq τ] (f : τ → Nat) (t : τ) : τ → Nat :=
  fun t' => if t' = t then f t' - 1 else f t'

/-! ## Two-tier tenant-fair dispatch -/

/-- Whether `tenant` can currently be granted a body permit under `p`. -/
def canAdmitBody {τ : Type} (p : Policy) (s : State τ) (t : τ) : Bool :=
  decide (s.bodyUsed < p.bodyCap ∧ s.bodyByTenant t < p.bodyPerTenantCap)

/-- Whether `tenant` can currently be granted a validation permit under `p`. -/
def canAdmitVal {τ : Type} (p : Policy) (s : State τ) (t : τ) : Bool :=
  decide (s.valUsed < p.valCap ∧ s.valByTenant t < p.valPerTenantCap)

/-- Whether queued operation `id` is eligible for a body permit now. -/
def waiterEligibleBody {τ : Type} (p : Policy) (s : State τ) (id : Nat) : Bool :=
  match findOp s.ops id with
  | some op => (op.phase == .waitingBody) && canAdmitBody p s op.tenant
  | none => false

/-- Whether queued operation `id` is eligible for a body permit and rotates away
from `bodyLastGranted`. -/
def waiterPreferredBody {τ : Type} [DecidableEq τ] (p : Policy) (s : State τ) (id : Nat) : Bool :=
  match findOp s.ops id with
  | some op =>
    (op.phase == .waitingBody) && canAdmitBody p s op.tenant &&
      decide (s.bodyLastGranted ≠ some op.tenant)
  | none => false

/-- Choose the next waiter to receive a body permit: prefer the oldest eligible
waiter from a tenant other than `bodyLastGranted`, else the oldest eligible
waiter. -/
def pickBody {τ : Type} [DecidableEq τ] (p : Policy) (s : State τ) : Option (Op τ) :=
  match s.bodyQueue.find? (waiterPreferredBody p s) with
  | some id => findOp s.ops id
  | none =>
    match s.bodyQueue.find? (waiterEligibleBody p s) with
    | some id => findOp s.ops id
    | none => none

/-- Grant a body permit to a queued waiter `op`, removing it from `bodyQueue`. -/
def grantBodyQueued {τ : Type} [DecidableEq τ] (s : State τ) (op : Op τ) : State τ :=
  { s with
    ops := setPhase s.ops op.id .collectingBody
    bodyUsed := s.bodyUsed + 1
    bodyByTenant := incTenant s.bodyByTenant op.tenant
    bodyQueue := s.bodyQueue.erase op.id
    bodyLastGranted := some op.tenant }

/-- Iteratively dispatch body permits with structural fuel. -/
def dispatchBodyAux {τ : Type} [DecidableEq τ] (p : Policy) : Nat → State τ → State τ
  | 0, s => s
  | fuel + 1, s =>
    match pickBody p s with
    | none => s
    | some op => dispatchBodyAux p fuel (grantBodyQueued s op)

/-- Dispatch available body permits until no queued waiter is eligible. -/
def dispatchBody {τ : Type} [DecidableEq τ] (p : Policy) (s : State τ) : State τ :=
  dispatchBodyAux p s.bodyQueue.length s

/-- Whether queued operation `id` is eligible for a validation permit now. -/
def waiterEligibleVal {τ : Type} (p : Policy) (s : State τ) (id : Nat) : Bool :=
  match findOp s.ops id with
  | some op => (op.phase == .waitingValidation) && canAdmitVal p s op.tenant
  | none => false

/-- Whether queued operation `id` is eligible for a validation permit and
rotates away from `valLastGranted`. -/
def waiterPreferredVal {τ : Type} [DecidableEq τ] (p : Policy) (s : State τ) (id : Nat) : Bool :=
  match findOp s.ops id with
  | some op =>
    (op.phase == .waitingValidation) && canAdmitVal p s op.tenant &&
      decide (s.valLastGranted ≠ some op.tenant)
  | none => false

/-- Choose the next waiter to receive a validation permit: prefer the oldest
eligible waiter from a tenant other than `valLastGranted`, else the oldest
eligible waiter. -/
def pickVal {τ : Type} [DecidableEq τ] (p : Policy) (s : State τ) : Option (Op τ) :=
  match s.valQueue.find? (waiterPreferredVal p s) with
  | some id => findOp s.ops id
  | none =>
    match s.valQueue.find? (waiterEligibleVal p s) with
    | some id => findOp s.ops id
    | none => none

/-- Grant a validation permit to a queued waiter `op`, removing it from `valQueue`. -/
def grantValQueued {τ : Type} [DecidableEq τ] (s : State τ) (op : Op τ) : State τ :=
  { s with
    ops := setPhase s.ops op.id .validating
    valUsed := s.valUsed + 1
    valByTenant := incTenant s.valByTenant op.tenant
    valQueue := s.valQueue.erase op.id
    valLastGranted := some op.tenant }

/-- Iteratively dispatch validation permits with structural fuel. -/
def dispatchValAux {τ : Type} [DecidableEq τ] (p : Policy) : Nat → State τ → State τ
  | 0, s => s
  | fuel + 1, s =>
    match pickVal p s with
    | none => s
    | some op => dispatchValAux p fuel (grantValQueued s op)

/-- Dispatch available validation permits until no queued waiter is eligible. -/
def dispatchVal {τ : Type} [DecidableEq τ] (p : Policy) (s : State τ) : State τ :=
  dispatchValAux p s.valQueue.length s

/-! ## Transition guards, total apply, and executable check -/

/-- When an event is allowed under policy `p` in state `s`. -/
def Allowed {τ : Type} (p : Policy) (s : State τ) : Event τ → Prop
  | .submit id tenant _ =>
    findOp s.ops id = none ∧
      ((s.bodyUsed < p.bodyCap ∧ s.bodyByTenant tenant < p.bodyPerTenantCap ∧ s.bodyQueue = []) ∨
        s.bodyQueue.length < p.queueCap)
  | .requestValidation id =>
    match findOp s.ops id with
    | some op =>
      op.phase = .collectingBody ∧
        ((s.valUsed < p.valCap ∧ s.valByTenant op.tenant < p.valPerTenantCap ∧ s.valQueue = []) ∨
          s.valQueue.length < p.queueCap)
    | none => False
  | .finishValidation id =>
    match findOp s.ops id with
    | some op => op.phase = .validating
    | none => False
  | .failValidation id =>
    match findOp s.ops id with
    | some op => op.phase = .validating
    | none => False
  | .failBodyOrPlacement id =>
    match findOp s.ops id with
    | some op => op.phase = .collectingBody ∨ op.phase = .placing
    | none => False
  | .finishPlacement id =>
    match findOp s.ops id with
    | some op => op.phase = .placing
    | none => False
  | .cancel id =>
    match findOp s.ops id with
    | some op => op.phase.isTerminal = false
    | none => False
  | .timeout id now =>
    match findOp s.ops id with
    | some op => op.phase.isTerminal = false ∧ op.startedAt + p.deadlineSecs ≤ now
    | none => False

/-- Whether an event is allowed is decidable. -/
instance {τ : Type} (p : Policy) (s : State τ) (e : Event τ) : Decidable (Allowed p s e) := by
  cases e with
  | submit id tenant now =>
    dsimp only [Allowed]
    infer_instance
  | requestValidation id =>
    dsimp only [Allowed]
    cases findOp s.ops id <;> infer_instance
  | finishValidation id =>
    dsimp only [Allowed]
    cases findOp s.ops id <;> infer_instance
  | failValidation id =>
    dsimp only [Allowed]
    cases findOp s.ops id <;> infer_instance
  | failBodyOrPlacement id =>
    dsimp only [Allowed]
    cases findOp s.ops id <;> infer_instance
  | finishPlacement id =>
    dsimp only [Allowed]
    cases findOp s.ops id <;> infer_instance
  | cancel id =>
    dsimp only [Allowed]
    cases findOp s.ops id <;> infer_instance
  | timeout id now =>
    dsimp only [Allowed]
    cases findOp s.ops id <;> infer_instance

/-- Transition a non-terminal operation into `terminal` (`.cancelled` or
`.timedOut`), releasing every permit it holds, removing it from any wait queue,
and dispatching eligible waiters. -/
def exitOp {τ : Type} [DecidableEq τ] (p : Policy) (s : State τ) (op : Op τ)
    (terminal : Phase) : State τ :=
  match op.phase with
  | .waitingBody =>
    { s with
      ops := setPhase s.ops op.id terminal
      bodyQueue := s.bodyQueue.erase op.id }
  | .collectingBody | .placing =>
    dispatchBody p
      { s with
        ops := setPhase s.ops op.id terminal
        bodyUsed := s.bodyUsed - 1
        bodyByTenant := decTenant s.bodyByTenant op.tenant }
  | .waitingValidation =>
    dispatchBody p
      { s with
        ops := setPhase s.ops op.id terminal
        bodyUsed := s.bodyUsed - 1
        bodyByTenant := decTenant s.bodyByTenant op.tenant
        valQueue := s.valQueue.erase op.id }
  | .validating =>
    let s1 :=
      { s with
        ops := setPhase s.ops op.id terminal
        bodyUsed := s.bodyUsed - 1
        bodyByTenant := decTenant s.bodyByTenant op.tenant
        valUsed := s.valUsed - 1
        valByTenant := decTenant s.valByTenant op.tenant }
    dispatchBody p (dispatchVal p s1)
  | .succeeded | .failed | .cancelled | .timedOut => s

/-- Total transition function applying event `e` under policy `p`. -/
def apply {τ : Type} [DecidableEq τ] (p : Policy) (s : State τ) : Event τ → State τ
  | .submit id tenant now =>
    if canAdmitBody p s tenant && s.bodyQueue.isEmpty then
      { s with
        ops := s.ops ++ [{ id, tenant, phase := .collectingBody, startedAt := now }]
        bodyUsed := s.bodyUsed + 1
        bodyByTenant := incTenant s.bodyByTenant tenant
        bodyLastGranted := some tenant }
    else
      dispatchBody p
        { s with
          ops := s.ops ++ [{ id, tenant, phase := .waitingBody, startedAt := now }]
          bodyQueue := s.bodyQueue ++ [id] }
  | .requestValidation id =>
    match findOp s.ops id with
    | none => s
    | some op =>
      if canAdmitVal p s op.tenant && s.valQueue.isEmpty then
        { s with
          ops := setPhase s.ops id .validating
          valUsed := s.valUsed + 1
          valByTenant := incTenant s.valByTenant op.tenant
          valLastGranted := some op.tenant }
      else
        dispatchVal p
          { s with
            ops := setPhase s.ops id .waitingValidation
            valQueue := s.valQueue ++ [id] }
  | .finishValidation id =>
    match findOp s.ops id with
    | none => s
    | some op =>
      dispatchVal p
        { s with
          ops := setPhase s.ops id .placing
          valUsed := s.valUsed - 1
          valByTenant := decTenant s.valByTenant op.tenant }
  | .failValidation id =>
    match findOp s.ops id with
    | none => s
    | some op =>
      let s1 :=
        { s with
          ops := setPhase s.ops id .failed
          bodyUsed := s.bodyUsed - 1
          bodyByTenant := decTenant s.bodyByTenant op.tenant
          valUsed := s.valUsed - 1
          valByTenant := decTenant s.valByTenant op.tenant }
      dispatchBody p (dispatchVal p s1)
  | .failBodyOrPlacement id =>
    match findOp s.ops id with
    | none => s
    | some op =>
      dispatchBody p
        { s with
          ops := setPhase s.ops id .failed
          bodyUsed := s.bodyUsed - 1
          bodyByTenant := decTenant s.bodyByTenant op.tenant }
  | .finishPlacement id =>
    match findOp s.ops id with
    | none => s
    | some op =>
      dispatchBody p
        { s with
          ops := setPhase s.ops id .succeeded
          bodyUsed := s.bodyUsed - 1
          bodyByTenant := decTenant s.bodyByTenant op.tenant }
  | .cancel id =>
    match findOp s.ops id with
    | none => s
    | some op => exitOp p s op .cancelled
  | .timeout id _ =>
    match findOp s.ops id with
    | none => s
    | some op => exitOp p s op .timedOut

/-- Step relation of the pack admission protocol under policy `p`. -/
abbrev Step {τ : Type} [DecidableEq τ] (p : Policy) : State τ → State τ → Prop :=
  StepOf (Allowed p) (apply p)

/-- Reason a disallowed event is refused. -/
def reason {τ : Type} (_p : Policy) (s : State τ) : Event τ → Refusal
  | .submit id _ _ =>
    if (findOp s.ops id).isSome then .duplicateOp else .bodyQueueFull
  | .requestValidation id =>
    match findOp s.ops id with
    | none => .noSuchOp
    | some op =>
      if op.phase.isTerminal then .alreadyTerminal
      else if op.phase ≠ .collectingBody then .wrongPhase
      else .validationQueueFull
  | .finishValidation id | .failValidation id | .failBodyOrPlacement id | .finishPlacement id =>
    match findOp s.ops id with
    | none => .noSuchOp
    | some op => if op.phase.isTerminal then .alreadyTerminal else .wrongPhase
  | .cancel id =>
    match findOp s.ops id with
    | none => .noSuchOp
    | some _ => .alreadyTerminal
  | .timeout id _ =>
    match findOp s.ops id with
    | none => .noSuchOp
    | some op => if op.phase.isTerminal then .alreadyTerminal else .deadlineNotReached

/-- Executable admission check returning `.ok ()` when allowed or the refusal reason. -/
def check {τ : Type} (p : Policy) : State τ → Event τ → Except Refusal Unit :=
  checkWith (Allowed p) (reason p)

/-- The executable check accepts exactly the allowed events. -/
theorem check_iff {τ : Type} {p : Policy} {s : State τ} {e : Event τ} :
    check p s e = .ok () ↔ Allowed p s e :=
  checkWith_iff

/-- Soundness of `check`: every accepted event is allowed. -/
theorem check_sound {τ : Type} {p : Policy} {s : State τ} {e : Event τ}
    (ok : check p s e = .ok ()) : Allowed p s e :=
  check_iff.mp ok

/-- Completeness of `check`: every allowed event is accepted. -/
theorem check_complete {τ : Type} {p : Policy} {s : State τ} {e : Event τ}
    (allowed : Allowed p s e) : check p s e = .ok () :=
  check_iff.mpr allowed

/-- Replay a list of events, skipping refused ones without changing state. -/
def trace {τ : Type} [DecidableEq τ] (p : Policy) :
    State τ → List (Event τ) → List (Except Refusal Unit) × State τ :=
  traceWith (check p) (apply p)

/-- Replaying any trace reaches its final state through valid protocol steps. -/
theorem trace_reaches {τ : Type} [DecidableEq τ] (p : Policy) (s : State τ)
    (events : List (Event τ)) :
    Star (Step p) s (trace p s events).2 :=
  traceWith_reaches (fun _ _ ok => check_sound ok) s events

/-! ## Structural list lemmas -/

section ListHelpers

variable {τ : Type}

@[simp] private theorem findOp_nil (id : Nat) : findOp ([] : List (Op τ)) id = none := rfl

private theorem findOp_cons (op : Op τ) (ops : List (Op τ)) (id : Nat) :
    findOp (op :: ops) id = if op.id = id then some op else findOp ops id := by
  unfold findOp
  by_cases h : op.id = id
  · simp [h]
  · simp [h]

private theorem findOp_some_mem {ops : List (Op τ)} {id : Nat} {op : Op τ}
    (h : findOp ops id = some op) : op ∈ ops ∧ op.id = id := by
  unfold findOp at h
  have hmem := List.mem_of_find?_eq_some h
  have hpred := List.find?_some h
  exact ⟨hmem, beq_iff_eq.mp hpred⟩

private theorem findOp_none_iff {ops : List (Op τ)} {id : Nat} :
    findOp ops id = none ↔ id ∉ ops.map Op.id := by
  unfold findOp
  rw [List.find?_eq_none]
  constructor
  · intro h hmem
    rcases List.mem_map.mp hmem with ⟨op, hop, hid⟩
    exact h op hop (beq_iff_eq.mpr hid)
  · intro h op hop heq
    exact h (List.mem_map.mpr ⟨op, hop, beq_iff_eq.mp heq⟩)

private theorem findOp_of_mem_nodup {ops : List (Op τ)} {op : Op τ}
    (hnd : (ops.map Op.id).Nodup) (hmem : op ∈ ops) :
    findOp ops op.id = some op := by
  induction ops with
  | nil => cases hmem
  | cons hd tl ih =>
    simp only [List.map_cons, List.nodup_cons] at hnd
    rw [findOp_cons]
    rcases List.mem_cons.mp hmem with rfl | htl
    · simp
    · have hne : hd.id ≠ op.id := fun heq => hnd.1 (heq ▸ List.mem_map_of_mem htl)
      simp [hne, ih hnd.2 htl]

private theorem findOp_append_single {ops : List (Op τ)} {newOp : Op τ} {j : Nat}
    (hfresh : findOp ops newOp.id = none) :
    findOp (ops ++ [newOp]) j = if j = newOp.id then some newOp else findOp ops j := by
  induction ops with
  | nil =>
    simp only [List.nil_append, findOp_cons, findOp_nil]
    by_cases h : j = newOp.id
    · subst h; simp
    · have hne : newOp.id ≠ j := Ne.symm h
      simp [h, hne]
  | cons hd tl ih =>
    rw [findOp_cons] at hfresh
    have hhd : hd.id ≠ newOp.id := by
      intro heq
      simp only [heq, ↓reduceIte] at hfresh
      cases hfresh
    simp only [hhd, ↓reduceIte] at hfresh
    simp only [List.cons_append, findOp_cons]
    by_cases hj : hd.id = j
    · subst hj
      simp [hhd]
    · simp [hj, ih hfresh]

private theorem nodup_map_id_append_single {ops : List (Op τ)} {newOp : Op τ}
    (hnd : (ops.map Op.id).Nodup) (hfresh : findOp ops newOp.id = none) :
    ((ops ++ [newOp]).map Op.id).Nodup := by
  rw [List.map_append, List.map_singleton, List.nodup_append]
  refine ⟨hnd, by simp, ?_⟩
  intro x hx y hy
  simp only [List.mem_singleton] at hy
  subst hy
  intro hxy
  subst hxy
  exact (findOp_none_iff.mp hfresh) hx

@[simp] private theorem setPhase_map_id (ops : List (Op τ)) (id : Nat) (ph : Phase) :
    (setPhase ops id ph).map Op.id = ops.map Op.id := by
  induction ops with
  | nil => rfl
  | cons hd tl ih =>
    simp only [setPhase, List.map_cons] at ih ⊢
    by_cases h : hd.id = id
    · simp [h, ih]
    · simp [h, ih]

private theorem setPhase_eq_self {ops : List (Op τ)} {id : Nat} (ph : Phase)
    (hnot : id ∉ ops.map Op.id) :
    setPhase ops id ph = ops := by
  induction ops with
  | nil => rfl
  | cons hd tl ih =>
    simp only [List.map_cons, List.mem_cons, not_or] at hnot
    have hne : hd.id ≠ id := Ne.symm hnot.1
    change (if hd.id = id then { hd with phase := ph } else hd) :: setPhase tl id ph = hd :: tl
    simp only [hne, ↓reduceIte, ih hnot.2]

private theorem findOp_setPhase_same (ops : List (Op τ)) (id : Nat) (ph : Phase) :
    findOp (setPhase ops id ph) id = (findOp ops id).map (fun op => { op with phase := ph }) := by
  induction ops with
  | nil => rfl
  | cons hd tl ih =>
    change findOp ((if hd.id = id then { hd with phase := ph } else hd) :: setPhase tl id ph) id = _
    by_cases h : hd.id = id
    · simp [findOp_cons, h]
    · simp [findOp_cons, h, ih]

private theorem findOp_setPhase_other (ops : List (Op τ)) {id j : Nat} (ph : Phase) (hne : j ≠ id) :
    findOp (setPhase ops id ph) j = findOp ops j := by
  induction ops with
  | nil => rfl
  | cons hd tl ih =>
    change findOp ((if hd.id = id then { hd with phase := ph } else hd) :: setPhase tl id ph) j = _
    by_cases h : hd.id = id
    · have hneq : id ≠ j := Ne.symm hne
      simp [findOp_cons, h, hneq, ih]
    · simp [findOp_cons, h, ih]

private theorem countP_setPhase {ops : List (Op τ)} {id : Nat} {op : Op τ} (ph : Phase)
    (P : Op τ → Bool) (hnd : (ops.map Op.id).Nodup) (hfind : findOp ops id = some op) :
    (setPhase ops id ph).countP P + (if P op then 1 else 0) =
      ops.countP P + (if P { op with phase := ph } then 1 else 0) := by
  induction ops with
  | nil => cases hfind
  | cons hd tl ih =>
    simp only [List.map_cons, List.nodup_cons] at hnd
    rw [findOp_cons] at hfind
    by_cases h : hd.id = id
    · simp only [h, ↓reduceIte] at hfind
      have heq : hd = op := Option.some.inj hfind
      subst heq
      have htl : setPhase tl id ph = tl := setPhase_eq_self ph (h ▸ hnd.1)
      change ((if hd.id = id then { hd with phase := ph } else hd) :: setPhase tl id ph).countP P +
        (if P hd then 1 else 0) =
        (hd :: tl).countP P + (if P { hd with phase := ph } then 1 else 0)
      simp only [h, ↓reduceIte, htl, List.countP_cons]
      omega
    · simp only [h, ↓reduceIte] at hfind
      change ((if hd.id = id then { hd with phase := ph } else hd) :: setPhase tl id ph).countP P +
        (if P op then 1 else 0) =
        (hd :: tl).countP P + (if P { op with phase := ph } then 1 else 0)
      simp only [h, ↓reduceIte, List.countP_cons]
      have hrec := ih hnd.2 hfind
      omega

private theorem countBody_setPhase {ops : List (Op τ)} {id : Nat} {op : Op τ} (ph : Phase)
    (hnd : (ops.map Op.id).Nodup) (hfind : findOp ops id = some op) :
    countBody (setPhase ops id ph) + (if op.phase.holdsBody then 1 else 0) =
      countBody ops + (if ph.holdsBody then 1 else 0) :=
  countP_setPhase ph (fun o => o.phase.holdsBody) hnd hfind

private theorem countBodyTenant_setPhase [DecidableEq τ] {ops : List (Op τ)} {id : Nat} {op : Op τ}
    (t : τ) (ph : Phase) (hnd : (ops.map Op.id).Nodup) (hfind : findOp ops id = some op) :
    countBodyTenant t (setPhase ops id ph) +
        (if (op.phase.holdsBody && decide (op.tenant = t)) then 1 else 0) =
      countBodyTenant t ops + (if (ph.holdsBody && decide (op.tenant = t)) then 1 else 0) :=
  countP_setPhase ph (fun o => o.phase.holdsBody && decide (o.tenant = t)) hnd hfind

private theorem countVal_setPhase {ops : List (Op τ)} {id : Nat} {op : Op τ} (ph : Phase)
    (hnd : (ops.map Op.id).Nodup) (hfind : findOp ops id = some op) :
    countVal (setPhase ops id ph) + (if op.phase.holdsValidation then 1 else 0) =
      countVal ops + (if ph.holdsValidation then 1 else 0) :=
  countP_setPhase ph (fun o => o.phase.holdsValidation) hnd hfind

private theorem countValTenant_setPhase [DecidableEq τ] {ops : List (Op τ)} {id : Nat} {op : Op τ}
    (t : τ) (ph : Phase) (hnd : (ops.map Op.id).Nodup) (hfind : findOp ops id = some op) :
    countValTenant t (setPhase ops id ph) +
        (if (op.phase.holdsValidation && decide (op.tenant = t)) then 1 else 0) =
      countValTenant t ops + (if (ph.holdsValidation && decide (op.tenant = t)) then 1 else 0) :=
  countP_setPhase ph (fun o => o.phase.holdsValidation && decide (o.tenant = t)) hnd hfind

private theorem countBody_append_single (ops : List (Op τ)) (op : Op τ) :
    countBody (ops ++ [op]) = countBody ops + (if op.phase.holdsBody then 1 else 0) := by
  unfold countBody
  rw [List.countP_append, List.countP_singleton]

private theorem countBodyTenant_append_single [DecidableEq τ] (t : τ) (ops : List (Op τ)) (op : Op τ) :
    countBodyTenant t (ops ++ [op]) =
      countBodyTenant t ops + (if (op.phase.holdsBody && decide (op.tenant = t)) then 1 else 0) := by
  unfold countBodyTenant
  rw [List.countP_append, List.countP_singleton]

private theorem countVal_append_single (ops : List (Op τ)) (op : Op τ) :
    countVal (ops ++ [op]) = countVal ops + (if op.phase.holdsValidation then 1 else 0) := by
  unfold countVal
  rw [List.countP_append, List.countP_singleton]

private theorem countValTenant_append_single [DecidableEq τ] (t : τ) (ops : List (Op τ)) (op : Op τ) :
    countValTenant t (ops ++ [op]) =
      countValTenant t ops + (if (op.phase.holdsValidation && decide (op.tenant = t)) then 1 else 0) := by
  unfold countValTenant
  rw [List.countP_append, List.countP_singleton]

private theorem countP_pos_of_mem {ops : List (Op τ)} {op : Op τ} {P : Op τ → Bool}
    (hmem : op ∈ ops) (hp : P op = true) : 0 < ops.countP P := by
  induction ops with
  | nil => cases hmem
  | cons hd tl ih =>
    rw [List.countP_cons]
    rcases List.mem_cons.mp hmem with rfl | htl
    · simp [hp]
    · have := ih htl
      omega

private theorem countP_zero_of_forall {ops : List (Op τ)} {P : Op τ → Bool}
    (h : ∀ op ∈ ops, P op = false) : ops.countP P = 0 := by
  rw [List.countP_eq_zero]
  intro op hop
  simp [h op hop]

private theorem countP_le_of_imp {ops : List (Op τ)} {P Q : Op τ → Bool}
    (h : ∀ op ∈ ops, P op = true → Q op = true) :
    ops.countP P ≤ ops.countP Q := by
  induction ops with
  | nil => simp
  | cons hd tl ih =>
    rw [List.countP_cons, List.countP_cons]
    have htl := ih (fun op hop => h op (List.mem_cons_of_mem hd hop))
    cases hp : P hd
    · simp; omega
    · have hq := h hd (List.mem_cons_self ..) hp
      simp [hq]; omega

private theorem countP_eq_of_forall {ops : List (Op τ)} {P Q : Op τ → Bool}
    (h : ∀ op ∈ ops, P op = Q op) :
    ops.countP P = ops.countP Q := by
  induction ops with
  | nil => simp
  | cons hd tl ih =>
    rw [List.countP_cons, List.countP_cons, h hd (List.mem_cons_self ..),
      ih (fun op hop => h op (List.mem_cons_of_mem hd hop))]

private theorem mem_erase_iff_of_nodup {q : List Nat} {x y : Nat} (hnd : q.Nodup) :
    y ∈ q.erase x ↔ y ∈ q ∧ y ≠ x := by
  induction q with
  | nil => simp
  | cons hd tl ih =>
    simp only [List.nodup_cons] at hnd
    by_cases h : hd = x
    · subst h
      simp only [List.erase_cons_head, List.mem_cons]
      constructor
      · intro hy
        exact ⟨.inr hy, fun heq => hnd.1 (heq ▸ hy)⟩
      · rintro ⟨rfl | hy, hne⟩
        · exact absurd rfl hne
        · exact hy
    · have hbeq : (hd == x) = false := beq_false_of_ne h
      simp only [List.erase_cons, hbeq, Bool.false_eq_true, ↓reduceIte, List.mem_cons, ih hnd.2]
      constructor
      · rintro (rfl | ⟨hy, hne⟩)
        · exact ⟨.inl rfl, h⟩
        · exact ⟨.inr hy, hne⟩
      · rintro ⟨rfl | hy, hne⟩
        · exact .inl rfl
        · exact .inr ⟨hy, hne⟩

private theorem nodup_append_single {q : List Nat} {x : Nat} (hnd : q.Nodup) (hnot : x ∉ q) :
    (q ++ [x]).Nodup := by
  rw [List.nodup_append]
  refine ⟨hnd, by simp, ?_⟩
  intro a ha b hb
  simp only [List.mem_singleton] at hb
  subst hb
  intro hab
  subst hab
  exact hnot ha

end ListHelpers

/-! ## Core invariant and full inductive invariant -/

/-- Structural safety invariant preserved before and after queue dispatch. -/
structure CoreInv {τ : Type} [DecidableEq τ] (p : Policy) (s : State τ) : Prop where
  /-- Operation identifiers in `ops` are unique. -/
  ids_unique : (s.ops.map Op.id).Nodup
  /-- Global body permit count matches operations holding a body permit. -/
  body_eq : s.bodyUsed = countBody s.ops
  /-- Per-tenant body permit counts match operations holding a body permit. -/
  body_tenant_eq : ∀ t, s.bodyByTenant t = countBodyTenant t s.ops
  /-- Global validation permit count matches operations holding a validation permit. -/
  val_eq : s.valUsed = countVal s.ops
  /-- Per-tenant validation permit counts match operations holding a validation permit. -/
  val_tenant_eq : ∀ t, s.valByTenant t = countValTenant t s.ops
  /-- Global body usage never exceeds `bodyCap`. -/
  body_cap : s.bodyUsed ≤ p.bodyCap
  /-- Per-tenant body usage never exceeds `bodyPerTenantCap`. -/
  body_tenant_cap : ∀ t, s.bodyByTenant t ≤ p.bodyPerTenantCap
  /-- Global validation usage never exceeds `valCap`. -/
  val_cap : s.valUsed ≤ p.valCap
  /-- Per-tenant validation usage never exceeds `valPerTenantCap`. -/
  val_tenant_cap : ∀ t, s.valByTenant t ≤ p.valPerTenantCap
  /-- Body wait queue length never exceeds `queueCap`. -/
  body_queue_cap : s.bodyQueue.length ≤ p.queueCap
  /-- Validation wait queue length never exceeds `queueCap`. -/
  val_queue_cap : s.valQueue.length ≤ p.queueCap
  /-- Body wait queue has no duplicate entries. -/
  body_queue_nodup : s.bodyQueue.Nodup
  /-- Validation wait queue has no duplicate entries. -/
  val_queue_nodup : s.valQueue.Nodup
  /-- Body wait queue contains exactly the operations in `waitingBody`. -/
  body_queue_mem :
    ∀ id, id ∈ s.bodyQueue ↔ ∃ op, findOp s.ops id = some op ∧ op.phase = .waitingBody
  /-- Validation wait queue contains exactly the operations in `waitingValidation`. -/
  val_queue_mem :
    ∀ id, id ∈ s.valQueue ↔ ∃ op, findOp s.ops id = some op ∧ op.phase = .waitingValidation

/-- Full inductive invariant of reachable admission states: structural safety
plus work-conserving quiescence on both queues. -/
structure Inv {τ : Type} [DecidableEq τ] (p : Policy) (s : State τ) : Prop extends CoreInv p s where
  /-- No waiter in `bodyQueue` is currently eligible for a body permit. -/
  body_quiescent : pickBody p s = none
  /-- No waiter in `valQueue` is currently eligible for a validation permit. -/
  val_quiescent : pickVal p s = none

/-! ## Dispatch preservation and quiescence lemmas -/

section DispatchLemmas

variable {τ : Type} [DecidableEq τ]

private theorem pickBody_some {p : Policy} {s : State τ} {op : Op τ}
    (hpick : pickBody p s = some op) :
    op.id ∈ s.bodyQueue ∧
      findOp s.ops op.id = some op ∧
      op.phase = .waitingBody ∧
      s.bodyUsed < p.bodyCap ∧
      s.bodyByTenant op.tenant < p.bodyPerTenantCap := by
  unfold pickBody at hpick
  cases hpref : s.bodyQueue.find? (waiterPreferredBody p s) with
  | some id =>
    simp only [hpref] at hpick
    have hmem := List.mem_of_find?_eq_some hpref
    have hpred := List.find?_some hpref
    unfold waiterPreferredBody at hpred
    simp only [hpick, Bool.and_eq_true, beq_iff_eq, canAdmitBody, decide_eq_true_eq] at hpred
    have hid := (findOp_some_mem hpick).2
    rw [← hid] at hmem hpick
    exact ⟨hmem, hpick, hpred.1.1, hpred.1.2.1, hpred.1.2.2⟩
  | none =>
    simp only [hpref] at hpick
    cases helig : s.bodyQueue.find? (waiterEligibleBody p s) with
    | none => simp only [helig] at hpick; cases hpick
    | some id =>
      simp only [helig] at hpick
      have hmem := List.mem_of_find?_eq_some helig
      have hpred := List.find?_some helig
      unfold waiterEligibleBody at hpred
      simp only [hpick, Bool.and_eq_true, beq_iff_eq, canAdmitBody, decide_eq_true_eq] at hpred
      have hid := (findOp_some_mem hpick).2
      rw [← hid] at hmem hpick
      exact ⟨hmem, hpick, hpred.1, hpred.2.1, hpred.2.2⟩

private theorem pickBody_none_iff {p : Policy} {s : State τ} :
    pickBody p s = none ↔ ∀ id ∈ s.bodyQueue, waiterEligibleBody p s id = false := by
  constructor
  · intro h id hid
    unfold pickBody at h
    cases hpref : s.bodyQueue.find? (waiterPreferredBody p s) with
    | some j =>
      simp only [hpref] at h
      have hpred := List.find?_some hpref
      unfold waiterPreferredBody at hpred
      simp only [h] at hpred
      cases hpred
    | none =>
      simp only [hpref] at h
      cases helig : s.bodyQueue.find? (waiterEligibleBody p s) with
      | some j =>
        simp only [helig] at h
        have hpred := List.find?_some helig
        unfold waiterEligibleBody at hpred
        simp only [h] at hpred
        cases hpred
      | none =>
        have hnone := List.find?_eq_none.mp helig id hid
        cases he : waiterEligibleBody p s id
        · rfl
        · exact absurd he hnone
  · intro h
    have hpref : s.bodyQueue.find? (waiterPreferredBody p s) = none := by
      rw [List.find?_eq_none]
      intro id hid
      have he := h id hid
      unfold waiterPreferredBody waiterEligibleBody at *
      cases hfind : findOp s.ops id with
      | none => simp
      | some op =>
        simp only [hfind] at he ⊢
        simp [he]
    have helig : s.bodyQueue.find? (waiterEligibleBody p s) = none := by
      rw [List.find?_eq_none]
      intro id hid
      simp [h id hid]
    simp [pickBody, hpref, helig]

private theorem pickVal_some {p : Policy} {s : State τ} {op : Op τ}
    (hpick : pickVal p s = some op) :
    op.id ∈ s.valQueue ∧
      findOp s.ops op.id = some op ∧
      op.phase = .waitingValidation ∧
      s.valUsed < p.valCap ∧
      s.valByTenant op.tenant < p.valPerTenantCap := by
  unfold pickVal at hpick
  cases hpref : s.valQueue.find? (waiterPreferredVal p s) with
  | some id =>
    simp only [hpref] at hpick
    have hmem := List.mem_of_find?_eq_some hpref
    have hpred := List.find?_some hpref
    unfold waiterPreferredVal at hpred
    simp only [hpick, Bool.and_eq_true, beq_iff_eq, canAdmitVal, decide_eq_true_eq] at hpred
    have hid := (findOp_some_mem hpick).2
    rw [← hid] at hmem hpick
    exact ⟨hmem, hpick, hpred.1.1, hpred.1.2.1, hpred.1.2.2⟩
  | none =>
    simp only [hpref] at hpick
    cases helig : s.valQueue.find? (waiterEligibleVal p s) with
    | none => simp only [helig] at hpick; cases hpick
    | some id =>
      simp only [helig] at hpick
      have hmem := List.mem_of_find?_eq_some helig
      have hpred := List.find?_some helig
      unfold waiterEligibleVal at hpred
      simp only [hpick, Bool.and_eq_true, beq_iff_eq, canAdmitVal, decide_eq_true_eq] at hpred
      have hid := (findOp_some_mem hpick).2
      rw [← hid] at hmem hpick
      exact ⟨hmem, hpick, hpred.1, hpred.2.1, hpred.2.2⟩

private theorem pickVal_none_iff {p : Policy} {s : State τ} :
    pickVal p s = none ↔ ∀ id ∈ s.valQueue, waiterEligibleVal p s id = false := by
  constructor
  · intro h id hid
    unfold pickVal at h
    cases hpref : s.valQueue.find? (waiterPreferredVal p s) with
    | some j =>
      simp only [hpref] at h
      have hpred := List.find?_some hpref
      unfold waiterPreferredVal at hpred
      simp only [h] at hpred
      cases hpred
    | none =>
      simp only [hpref] at h
      cases helig : s.valQueue.find? (waiterEligibleVal p s) with
      | some j =>
        simp only [helig] at h
        have hpred := List.find?_some helig
        unfold waiterEligibleVal at hpred
        simp only [h] at hpred
        cases hpred
      | none =>
        have hnone := List.find?_eq_none.mp helig id hid
        cases he : waiterEligibleVal p s id
        · rfl
        · exact absurd he hnone
  · intro h
    have hpref : s.valQueue.find? (waiterPreferredVal p s) = none := by
      rw [List.find?_eq_none]
      intro id hid
      have he := h id hid
      unfold waiterPreferredVal waiterEligibleVal at *
      cases hfind : findOp s.ops id with
      | none => simp
      | some op =>
        simp only [hfind] at he ⊢
        simp [he]
    have helig : s.valQueue.find? (waiterEligibleVal p s) = none := by
      rw [List.find?_eq_none]
      intro id hid
      simp [h id hid]
    simp [pickVal, hpref, helig]

private theorem grantBodyQueued_coreInv {p : Policy} {s : State τ} {op : Op τ}
    (inv : CoreInv p s) (hpick : pickBody p s = some op) :
    CoreInv p (grantBodyQueued s op) := by
  obtain ⟨_hmem, hfind, hph, hcap, htcap⟩ := pickBody_some hpick
  refine
    { ids_unique := by simpa [grantBodyQueued] using inv.ids_unique
      body_eq := by
        dsimp only [grantBodyQueued]
        have hc := countBody_setPhase .collectingBody inv.ids_unique hfind
        rw [hph] at hc; simp only [Phase.holdsBody, Bool.false_eq_true, ↓reduceIte] at hc
        have := inv.body_eq; omega
      body_tenant_eq := by
        intro t
        dsimp only [grantBodyQueued, incTenant]
        have hc := countBodyTenant_setPhase t .collectingBody inv.ids_unique hfind
        rw [hph] at hc
        have := inv.body_tenant_eq t
        by_cases ht : t = op.tenant
        · subst ht
          simp only [Phase.holdsBody, Bool.false_and, Bool.false_eq_true, Bool.true_and,
            decide_true, ↓reduceIte] at hc ⊢
          omega
        · have hne : op.tenant ≠ t := Ne.symm ht
          simp only [Phase.holdsBody, Bool.false_and, Bool.false_eq_true, Bool.true_and,
            decide_eq_false hne, ↓reduceIte] at hc
          simp only [ht, ↓reduceIte]; omega
      val_eq := by
        dsimp only [grantBodyQueued]
        have hc := countVal_setPhase .collectingBody inv.ids_unique hfind
        rw [hph] at hc; simp only [Phase.holdsValidation, Bool.false_eq_true, ↓reduceIte] at hc
        have := inv.val_eq; omega
      val_tenant_eq := by
        intro t
        dsimp only [grantBodyQueued]
        have hc := countValTenant_setPhase t .collectingBody inv.ids_unique hfind
        rw [hph] at hc
        simp only [Phase.holdsValidation, Bool.false_and, Bool.false_eq_true, ↓reduceIte] at hc
        have := inv.val_tenant_eq t; omega
      body_cap := by simp only [grantBodyQueued]; omega
      body_tenant_cap := by
        intro t
        dsimp only [grantBodyQueued, incTenant]
        by_cases ht : t = op.tenant
        · subst ht; simp only [↓reduceIte]; omega
        · simp only [ht, ↓reduceIte]; exact inv.body_tenant_cap t
      val_cap := inv.val_cap
      val_tenant_cap := inv.val_tenant_cap
      body_queue_cap := by
        dsimp only [grantBodyQueued]
        exact Nat.le_trans List.length_erase_le inv.body_queue_cap
      val_queue_cap := inv.val_queue_cap
      body_queue_nodup := by
        dsimp only [grantBodyQueued]
        exact inv.body_queue_nodup.erase op.id
      val_queue_nodup := inv.val_queue_nodup
      body_queue_mem := by
        intro j
        dsimp only [grantBodyQueued]
        rw [mem_erase_iff_of_nodup inv.body_queue_nodup, inv.body_queue_mem]
        by_cases hj : j = op.id
        · subst hj
          simp [findOp_setPhase_same, hfind]
        · simp [hj, findOp_setPhase_other _ _ hj]
      val_queue_mem := by
        intro j
        dsimp only [grantBodyQueued]
        rw [inv.val_queue_mem]
        by_cases hj : j = op.id
        · subst hj
          simp [findOp_setPhase_same, hfind, hph]
        · simp [findOp_setPhase_other _ _ hj] }

private theorem dispatchBodyAux_coreInv (p : Policy) (fuel : Nat) (s : State τ)
    (inv : CoreInv p s) : CoreInv p (dispatchBodyAux p fuel s) := by
  induction fuel generalizing s with
  | zero => exact inv
  | succ k ih =>
    simp only [dispatchBodyAux]
    cases hpick : pickBody p s with
    | none => exact inv
    | some op => exact ih (grantBodyQueued s op) (grantBodyQueued_coreInv inv hpick)

private theorem dispatchBody_coreInv (p : Policy) (s : State τ) (inv : CoreInv p s) :
    CoreInv p (dispatchBody p s) :=
  dispatchBodyAux_coreInv p s.bodyQueue.length s inv

private theorem pickBody_dispatchBodyAux (p : Policy) (fuel : Nat) (s : State τ)
    (hfuel : s.bodyQueue.length ≤ fuel) :
    pickBody p (dispatchBodyAux p fuel s) = none := by
  induction fuel generalizing s with
  | zero =>
    have hnil : s.bodyQueue = [] := List.eq_nil_of_length_eq_zero (Nat.eq_zero_of_le_zero hfuel)
    simp [dispatchBodyAux, pickBody, hnil]
  | succ k ih =>
    simp only [dispatchBodyAux]
    cases hpick : pickBody p s with
    | none => exact hpick
    | some op =>
      have hmem := (pickBody_some hpick).1
      have hlen : (grantBodyQueued s op).bodyQueue.length ≤ k := by
        simp only [grantBodyQueued, List.length_erase_of_mem hmem]
        omega
      exact ih (grantBodyQueued s op) hlen

private theorem pickBody_dispatchBody (p : Policy) (s : State τ) :
    pickBody p (dispatchBody p s) = none :=
  pickBody_dispatchBodyAux p s.bodyQueue.length s (Nat.le_refl _)

private theorem dispatchBodyAux_val_eq (p : Policy) (fuel : Nat) (s : State τ) :
    (dispatchBodyAux p fuel s).valUsed = s.valUsed ∧
      (dispatchBodyAux p fuel s).valByTenant = s.valByTenant ∧
      (dispatchBodyAux p fuel s).valQueue = s.valQueue ∧
      (dispatchBodyAux p fuel s).valLastGranted = s.valLastGranted ∧
      (∀ id op, findOp s.ops id = some op → op.phase ≠ .waitingBody →
        findOp (dispatchBodyAux p fuel s).ops id = some op) := by
  induction fuel generalizing s with
  | zero => exact ⟨rfl, rfl, rfl, rfl, fun _ _ h _ => h⟩
  | succ k ih =>
    simp only [dispatchBodyAux]
    cases hpick : pickBody p s with
    | none => exact ⟨rfl, rfl, rfl, rfl, fun _ _ h _ => h⟩
    | some op =>
      have hph := (pickBody_some hpick).2.2.1
      have hfindOp := (pickBody_some hpick).2.1
      obtain ⟨h1, h2, h3, h4, h5⟩ := ih (grantBodyQueued s op)
      refine ⟨h1, h2, h3, h4, ?_⟩
      intro id o hfind hne
      have hneq : id ≠ op.id := by
        intro heq
        subst heq
        rw [hfindOp] at hfind
        have ho : op = o := Option.some.inj hfind
        subst ho
        exact hne hph
      apply h5 id o _ hne
      dsimp only [grantBodyQueued]
      rw [findOp_setPhase_other _ _ hneq]
      exact hfind

private theorem pickVal_dispatchBodyAux (p : Policy) (fuel : Nat) (s : State τ)
    (hq : pickVal p s = none) :
    pickVal p (dispatchBodyAux p fuel s) = none := by
  induction fuel generalizing s with
  | zero => exact hq
  | succ k ih =>
    simp only [dispatchBodyAux]
    cases hpick : pickBody p s with
    | none => exact hq
    | some op =>
      have hfindOp := (pickBody_some hpick).2.1
      apply ih (grantBodyQueued s op)
      rw [pickVal_none_iff] at hq ⊢
      intro id hid
      have hold := hq id hid
      unfold waiterEligibleVal at hold ⊢
      dsimp only [grantBodyQueued] at hid ⊢
      by_cases hj : id = op.id
      · subst hj
        rw [findOp_setPhase_same, hfindOp]
        simp
      · rw [findOp_setPhase_other _ _ hj]
        simpa [canAdmitVal] using hold

private theorem pickVal_dispatchBody (p : Policy) (s : State τ) (hq : pickVal p s = none) :
    pickVal p (dispatchBody p s) = none :=
  pickVal_dispatchBodyAux p s.bodyQueue.length s hq

private theorem grantValQueued_coreInv {p : Policy} {s : State τ} {op : Op τ}
    (inv : CoreInv p s) (hpick : pickVal p s = some op) :
    CoreInv p (grantValQueued s op) := by
  obtain ⟨_hmem, hfind, hph, hcap, htcap⟩ := pickVal_some hpick
  refine
    { ids_unique := by simpa [grantValQueued] using inv.ids_unique
      body_eq := by
        dsimp only [grantValQueued]
        have hc := countBody_setPhase .validating inv.ids_unique hfind
        rw [hph] at hc; simp only [Phase.holdsBody, ↓reduceIte] at hc
        have := inv.body_eq; omega
      body_tenant_eq := by
        intro t
        dsimp only [grantValQueued]
        have hc := countBodyTenant_setPhase t .validating inv.ids_unique hfind
        rw [hph] at hc; simp only [Phase.holdsBody, Bool.true_and] at hc
        have := inv.body_tenant_eq t; omega
      val_eq := by
        dsimp only [grantValQueued]
        have hc := countVal_setPhase .validating inv.ids_unique hfind
        rw [hph] at hc; simp only [Phase.holdsValidation, Bool.false_eq_true, ↓reduceIte] at hc
        have := inv.val_eq; omega
      val_tenant_eq := by
        intro t
        dsimp only [grantValQueued, incTenant]
        have hc := countValTenant_setPhase t .validating inv.ids_unique hfind
        rw [hph] at hc
        have := inv.val_tenant_eq t
        by_cases ht : t = op.tenant
        · subst ht
          simp only [Phase.holdsValidation, Bool.false_and, Bool.false_eq_true, Bool.true_and,
            decide_true, ↓reduceIte] at hc ⊢
          omega
        · have hne : op.tenant ≠ t := Ne.symm ht
          simp only [Phase.holdsValidation, Bool.false_and, Bool.false_eq_true, Bool.true_and,
            decide_eq_false hne, ↓reduceIte] at hc
          simp only [ht, ↓reduceIte]; omega
      body_cap := inv.body_cap
      body_tenant_cap := inv.body_tenant_cap
      val_cap := by simp only [grantValQueued]; omega
      val_tenant_cap := by
        intro t
        dsimp only [grantValQueued, incTenant]
        by_cases ht : t = op.tenant
        · subst ht; simp only [↓reduceIte]; omega
        · simp only [ht, ↓reduceIte]; exact inv.val_tenant_cap t
      body_queue_cap := inv.body_queue_cap
      val_queue_cap := by
        dsimp only [grantValQueued]
        exact Nat.le_trans List.length_erase_le inv.val_queue_cap
      body_queue_nodup := inv.body_queue_nodup
      val_queue_nodup := by
        dsimp only [grantValQueued]
        exact inv.val_queue_nodup.erase op.id
      body_queue_mem := by
        intro j
        dsimp only [grantValQueued]
        rw [inv.body_queue_mem]
        by_cases hj : j = op.id
        · subst hj
          simp [findOp_setPhase_same, hfind, hph]
        · simp [findOp_setPhase_other _ _ hj]
      val_queue_mem := by
        intro j
        dsimp only [grantValQueued]
        rw [mem_erase_iff_of_nodup inv.val_queue_nodup, inv.val_queue_mem]
        by_cases hj : j = op.id
        · subst hj
          simp [findOp_setPhase_same, hfind]
        · simp [hj, findOp_setPhase_other _ _ hj] }

private theorem dispatchValAux_coreInv (p : Policy) (fuel : Nat) (s : State τ)
    (inv : CoreInv p s) : CoreInv p (dispatchValAux p fuel s) := by
  induction fuel generalizing s with
  | zero => exact inv
  | succ k ih =>
    simp only [dispatchValAux]
    cases hpick : pickVal p s with
    | none => exact inv
    | some op => exact ih (grantValQueued s op) (grantValQueued_coreInv inv hpick)

private theorem dispatchVal_coreInv (p : Policy) (s : State τ) (inv : CoreInv p s) :
    CoreInv p (dispatchVal p s) :=
  dispatchValAux_coreInv p s.valQueue.length s inv

private theorem pickVal_dispatchValAux (p : Policy) (fuel : Nat) (s : State τ)
    (hfuel : s.valQueue.length ≤ fuel) :
    pickVal p (dispatchValAux p fuel s) = none := by
  induction fuel generalizing s with
  | zero =>
    have hnil : s.valQueue = [] := List.eq_nil_of_length_eq_zero (Nat.eq_zero_of_le_zero hfuel)
    simp [dispatchValAux, pickVal, hnil]
  | succ k ih =>
    simp only [dispatchValAux]
    cases hpick : pickVal p s with
    | none => exact hpick
    | some op =>
      have hmem := (pickVal_some hpick).1
      have hlen : (grantValQueued s op).valQueue.length ≤ k := by
        simp only [grantValQueued, List.length_erase_of_mem hmem]
        omega
      exact ih (grantValQueued s op) hlen

private theorem pickVal_dispatchVal (p : Policy) (s : State τ) :
    pickVal p (dispatchVal p s) = none :=
  pickVal_dispatchValAux p s.valQueue.length s (Nat.le_refl _)

private theorem dispatchValAux_body_eq (p : Policy) (fuel : Nat) (s : State τ) :
    (dispatchValAux p fuel s).bodyUsed = s.bodyUsed ∧
      (dispatchValAux p fuel s).bodyByTenant = s.bodyByTenant ∧
      (dispatchValAux p fuel s).bodyQueue = s.bodyQueue ∧
      (dispatchValAux p fuel s).bodyLastGranted = s.bodyLastGranted ∧
      (∀ id op, findOp s.ops id = some op → op.phase ≠ .waitingValidation →
        findOp (dispatchValAux p fuel s).ops id = some op) := by
  induction fuel generalizing s with
  | zero => exact ⟨rfl, rfl, rfl, rfl, fun _ _ h _ => h⟩
  | succ k ih =>
    simp only [dispatchValAux]
    cases hpick : pickVal p s with
    | none => exact ⟨rfl, rfl, rfl, rfl, fun _ _ h _ => h⟩
    | some op =>
      have hph := (pickVal_some hpick).2.2.1
      have hfindOp := (pickVal_some hpick).2.1
      obtain ⟨h1, h2, h3, h4, h5⟩ := ih (grantValQueued s op)
      refine ⟨h1, h2, h3, h4, ?_⟩
      intro id o hfind hne
      have hneq : id ≠ op.id := by
        intro heq
        subst heq
        rw [hfindOp] at hfind
        have ho : op = o := Option.some.inj hfind
        subst ho
        exact hne hph
      apply h5 id o _ hne
      dsimp only [grantValQueued]
      rw [findOp_setPhase_other _ _ hneq]
      exact hfind

private theorem pickBody_dispatchValAux (p : Policy) (fuel : Nat) (s : State τ)
    (hq : pickBody p s = none) :
    pickBody p (dispatchValAux p fuel s) = none := by
  induction fuel generalizing s with
  | zero => exact hq
  | succ k ih =>
    simp only [dispatchValAux]
    cases hpick : pickVal p s with
    | none => exact hq
    | some op =>
      have hfindOp := (pickVal_some hpick).2.1
      apply ih (grantValQueued s op)
      rw [pickBody_none_iff] at hq ⊢
      intro id hid
      have hold := hq id hid
      unfold waiterEligibleBody at hold ⊢
      dsimp only [grantValQueued] at hid ⊢
      by_cases hj : id = op.id
      · subst hj
        rw [findOp_setPhase_same, hfindOp]
        simp
      · rw [findOp_setPhase_other _ _ hj]
        simpa [canAdmitBody] using hold

private theorem pickBody_dispatchVal (p : Policy) (s : State τ) (hq : pickBody p s = none) :
    pickBody p (dispatchVal p s) = none :=
  pickBody_dispatchValAux p s.valQueue.length s hq

end DispatchLemmas

/-! ## Inductive invariant proofs -/

/-- The initial empty state satisfies the invariant for every policy. -/
theorem Inv.initial {τ : Type} [DecidableEq τ] (p : Policy) : Inv p (State.initial : State τ) :=
  { ids_unique := List.nodup_nil
    body_eq := rfl
    body_tenant_eq := fun _ => rfl
    val_eq := rfl
    val_tenant_eq := fun _ => rfl
    body_cap := Nat.zero_le _
    body_tenant_cap := fun _ => Nat.zero_le _
    val_cap := Nat.zero_le _
    val_tenant_cap := fun _ => Nat.zero_le _
    body_queue_cap := Nat.zero_le _
    val_queue_cap := Nat.zero_le _
    body_queue_nodup := List.nodup_nil
    val_queue_nodup := List.nodup_nil
    body_queue_mem := fun _ => by simp [State.initial]
    val_queue_mem := fun _ => by simp [State.initial]
    body_quiescent := rfl
    val_quiescent := rfl }

private theorem releaseBody_coreInv {τ : Type} [DecidableEq τ] {p : Policy} {s : State τ}
    {op : Op τ} {terminal : Phase} (inv : CoreInv p s) (hfind : findOp s.ops op.id = some op)
    (hholds : op.phase.holdsBody = true) (hnoval : op.phase.holdsValidation = false)
    (hnotwb : op.phase ≠ .waitingBody) (hnotwv : op.phase ≠ .waitingValidation)
    (htermB : terminal.holdsBody = false) (htermV : terminal.holdsValidation = false)
    (htermWB : terminal ≠ .waitingBody) (htermWV : terminal ≠ .waitingValidation) :
    CoreInv p
      { s with
        ops := setPhase s.ops op.id terminal
        bodyUsed := s.bodyUsed - 1
        bodyByTenant := decTenant s.bodyByTenant op.tenant } := by
  have hmem := (findOp_some_mem hfind).1
  have hbpos : 0 < s.bodyUsed := by
    rw [inv.body_eq]
    exact countP_pos_of_mem hmem hholds
  have hbtpos : 0 < s.bodyByTenant op.tenant := by
    rw [inv.body_tenant_eq]
    exact countP_pos_of_mem hmem (by rw [hholds]; simp)
  refine
    { ids_unique := by simpa using inv.ids_unique
      body_eq := by
        dsimp only
        have hc := countBody_setPhase terminal inv.ids_unique hfind
        rw [hholds, htermB] at hc; simp only [Bool.false_eq_true, ↓reduceIte] at hc
        have := inv.body_eq; omega
      body_tenant_eq := by
        intro t
        dsimp only [decTenant]
        have hc := countBodyTenant_setPhase t terminal inv.ids_unique hfind
        rw [hholds, htermB] at hc
        have := inv.body_tenant_eq t
        by_cases ht : t = op.tenant
        · subst ht
          simp only [Bool.true_and, Bool.false_and, decide_true, Bool.false_eq_true,
            ↓reduceIte] at hc ⊢
          omega
        · have hne : op.tenant ≠ t := Ne.symm ht
          simp only [Bool.true_and, Bool.false_and, decide_eq_false hne, Bool.false_eq_true,
            ↓reduceIte] at hc
          simp only [ht, ↓reduceIte]; omega
      val_eq := by
        dsimp only
        have hc := countVal_setPhase terminal inv.ids_unique hfind
        rw [hnoval, htermV] at hc; simp only [Bool.false_eq_true, ↓reduceIte] at hc
        have := inv.val_eq; omega
      val_tenant_eq := by
        intro t
        dsimp only
        have hc := countValTenant_setPhase t terminal inv.ids_unique hfind
        rw [hnoval, htermV] at hc
        simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte] at hc
        have := inv.val_tenant_eq t; omega
      body_cap := Nat.le_trans (Nat.sub_le _ _) inv.body_cap
      body_tenant_cap := by
        intro t; dsimp only [decTenant]
        by_cases ht : t = op.tenant
        · subst ht; simp only [↓reduceIte]; exact Nat.le_trans (Nat.sub_le _ _) (inv.body_tenant_cap _)
        · simp only [ht, ↓reduceIte]; exact inv.body_tenant_cap t
      val_cap := inv.val_cap
      val_tenant_cap := inv.val_tenant_cap
      body_queue_cap := inv.body_queue_cap
      val_queue_cap := inv.val_queue_cap
      body_queue_nodup := inv.body_queue_nodup
      val_queue_nodup := inv.val_queue_nodup
      body_queue_mem := by
        intro j
        rw [inv.body_queue_mem]
        by_cases hj : j = op.id
        · subst hj; simp [findOp_setPhase_same, hfind, hnotwb, htermWB]
        · simp [findOp_setPhase_other _ _ hj]
      val_queue_mem := by
        intro j
        rw [inv.val_queue_mem]
        by_cases hj : j = op.id
        · subst hj; simp [findOp_setPhase_same, hfind, hnotwv, htermWV]
        · simp [findOp_setPhase_other _ _ hj] }

private theorem releaseBoth_coreInv {τ : Type} [DecidableEq τ] {p : Policy} {s : State τ}
    {op : Op τ} {terminal : Phase} (inv : CoreInv p s) (hfind : findOp s.ops op.id = some op)
    (hph : op.phase = .validating)
    (htermB : terminal.holdsBody = false) (htermV : terminal.holdsValidation = false)
    (htermWB : terminal ≠ .waitingBody) (htermWV : terminal ≠ .waitingValidation) :
    CoreInv p
      { s with
        ops := setPhase s.ops op.id terminal
        bodyUsed := s.bodyUsed - 1
        bodyByTenant := decTenant s.bodyByTenant op.tenant
        valUsed := s.valUsed - 1
        valByTenant := decTenant s.valByTenant op.tenant } := by
  have hmem := (findOp_some_mem hfind).1
  have hbpos : 0 < s.bodyUsed := by
    rw [inv.body_eq]; exact countP_pos_of_mem hmem (by simp [hph])
  have hbtpos : 0 < s.bodyByTenant op.tenant := by
    rw [inv.body_tenant_eq]; exact countP_pos_of_mem hmem (by simp [hph])
  have hvpos : 0 < s.valUsed := by
    rw [inv.val_eq]; exact countP_pos_of_mem hmem (by simp [hph])
  have hvtpos : 0 < s.valByTenant op.tenant := by
    rw [inv.val_tenant_eq]; exact countP_pos_of_mem hmem (by simp [hph])
  refine
    { ids_unique := by simpa using inv.ids_unique
      body_eq := by
        dsimp only
        have hc := countBody_setPhase terminal inv.ids_unique hfind
        rw [hph, htermB] at hc; simp only [Phase.holdsBody, Bool.false_eq_true, ↓reduceIte] at hc
        have := inv.body_eq; omega
      body_tenant_eq := by
        intro t; dsimp only [decTenant]
        have hc := countBodyTenant_setPhase t terminal inv.ids_unique hfind
        rw [hph, htermB] at hc
        have := inv.body_tenant_eq t
        by_cases ht : t = op.tenant
        · subst ht
          simp only [Phase.holdsBody, Bool.true_and, Bool.false_and, decide_true,
            Bool.false_eq_true, ↓reduceIte] at hc ⊢
          omega
        · have hne : op.tenant ≠ t := Ne.symm ht
          simp only [Phase.holdsBody, Bool.true_and, Bool.false_and, decide_eq_false hne,
            Bool.false_eq_true, ↓reduceIte] at hc
          simp only [ht, ↓reduceIte]; omega
      val_eq := by
        dsimp only
        have hc := countVal_setPhase terminal inv.ids_unique hfind
        rw [hph, htermV] at hc
        simp only [Phase.holdsValidation, Bool.false_eq_true, ↓reduceIte] at hc
        have := inv.val_eq; omega
      val_tenant_eq := by
        intro t; dsimp only [decTenant]
        have hc := countValTenant_setPhase t terminal inv.ids_unique hfind
        rw [hph, htermV] at hc
        have := inv.val_tenant_eq t
        by_cases ht : t = op.tenant
        · subst ht
          simp only [Phase.holdsValidation, Bool.true_and, Bool.false_and, decide_true,
            Bool.false_eq_true, ↓reduceIte] at hc ⊢
          omega
        · have hne : op.tenant ≠ t := Ne.symm ht
          simp only [Phase.holdsValidation, Bool.true_and, Bool.false_and, decide_eq_false hne,
            Bool.false_eq_true, ↓reduceIte] at hc
          simp only [ht, ↓reduceIte]; omega
      body_cap := Nat.le_trans (Nat.sub_le _ _) inv.body_cap
      body_tenant_cap := by
        intro t; dsimp only [decTenant]
        by_cases ht : t = op.tenant
        · subst ht; simp only [↓reduceIte]; exact Nat.le_trans (Nat.sub_le _ _) (inv.body_tenant_cap _)
        · simp only [ht, ↓reduceIte]; exact inv.body_tenant_cap t
      val_cap := Nat.le_trans (Nat.sub_le _ _) inv.val_cap
      val_tenant_cap := by
        intro t; dsimp only [decTenant]
        by_cases ht : t = op.tenant
        · subst ht; simp only [↓reduceIte]; exact Nat.le_trans (Nat.sub_le _ _) (inv.val_tenant_cap _)
        · simp only [ht, ↓reduceIte]; exact inv.val_tenant_cap t
      body_queue_cap := inv.body_queue_cap
      val_queue_cap := inv.val_queue_cap
      body_queue_nodup := inv.body_queue_nodup
      val_queue_nodup := inv.val_queue_nodup
      body_queue_mem := by
        intro j
        rw [inv.body_queue_mem]
        by_cases hj : j = op.id
        · subst hj; simp [findOp_setPhase_same, hfind, hph, htermWB]
        · simp [findOp_setPhase_other _ _ hj]
      val_queue_mem := by
        intro j
        rw [inv.val_queue_mem]
        by_cases hj : j = op.id
        · subst hj; simp [findOp_setPhase_same, hfind, hph, htermWV]
        · simp [findOp_setPhase_other _ _ hj] }

private theorem releaseWaitingVal_coreInv {τ : Type} [DecidableEq τ] {p : Policy} {s : State τ}
    {op : Op τ} {terminal : Phase} (inv : CoreInv p s) (hfind : findOp s.ops op.id = some op)
    (hph : op.phase = .waitingValidation)
    (htermB : terminal.holdsBody = false) (htermV : terminal.holdsValidation = false)
    (htermWB : terminal ≠ .waitingBody) (htermWV : terminal ≠ .waitingValidation) :
    CoreInv p
      { s with
        ops := setPhase s.ops op.id terminal
        bodyUsed := s.bodyUsed - 1
        bodyByTenant := decTenant s.bodyByTenant op.tenant
        valQueue := s.valQueue.erase op.id } := by
  have hmem := (findOp_some_mem hfind).1
  have hbpos : 0 < s.bodyUsed := by
    rw [inv.body_eq]; exact countP_pos_of_mem hmem (by simp [hph])
  have hbtpos : 0 < s.bodyByTenant op.tenant := by
    rw [inv.body_tenant_eq]; exact countP_pos_of_mem hmem (by simp [hph])
  refine
    { ids_unique := by simpa using inv.ids_unique
      body_eq := by
        dsimp only
        have hc := countBody_setPhase terminal inv.ids_unique hfind
        rw [hph, htermB] at hc; simp only [Phase.holdsBody, Bool.false_eq_true, ↓reduceIte] at hc
        have := inv.body_eq; omega
      body_tenant_eq := by
        intro t; dsimp only [decTenant]
        have hc := countBodyTenant_setPhase t terminal inv.ids_unique hfind
        rw [hph, htermB] at hc
        have := inv.body_tenant_eq t
        by_cases ht : t = op.tenant
        · subst ht
          simp only [Phase.holdsBody, Bool.true_and, Bool.false_and, decide_true,
            Bool.false_eq_true, ↓reduceIte] at hc ⊢
          omega
        · have hne : op.tenant ≠ t := Ne.symm ht
          simp only [Phase.holdsBody, Bool.true_and, Bool.false_and, decide_eq_false hne,
            Bool.false_eq_true, ↓reduceIte] at hc
          simp only [ht, ↓reduceIte]; omega
      val_eq := by
        dsimp only
        have hc := countVal_setPhase terminal inv.ids_unique hfind
        rw [hph, htermV] at hc
        simp only [Phase.holdsValidation, Bool.false_eq_true, ↓reduceIte] at hc
        have := inv.val_eq; omega
      val_tenant_eq := by
        intro t; dsimp only
        have hc := countValTenant_setPhase t terminal inv.ids_unique hfind
        rw [hph, htermV] at hc
        simp only [Phase.holdsValidation, Bool.false_and, Bool.false_eq_true, ↓reduceIte] at hc
        have := inv.val_tenant_eq t; omega
      body_cap := Nat.le_trans (Nat.sub_le _ _) inv.body_cap
      body_tenant_cap := by
        intro t; dsimp only [decTenant]
        by_cases ht : t = op.tenant
        · subst ht; simp only [↓reduceIte]; exact Nat.le_trans (Nat.sub_le _ _) (inv.body_tenant_cap _)
        · simp only [ht, ↓reduceIte]; exact inv.body_tenant_cap t
      val_cap := inv.val_cap
      val_tenant_cap := inv.val_tenant_cap
      body_queue_cap := inv.body_queue_cap
      val_queue_cap := Nat.le_trans List.length_erase_le inv.val_queue_cap
      body_queue_nodup := inv.body_queue_nodup
      val_queue_nodup := inv.val_queue_nodup.erase op.id
      body_queue_mem := by
        intro j; rw [inv.body_queue_mem]
        by_cases hj : j = op.id
        · subst hj; simp [findOp_setPhase_same, hfind, hph, htermWB]
        · simp [findOp_setPhase_other _ _ hj]
      val_queue_mem := by
        intro j
        rw [mem_erase_iff_of_nodup inv.val_queue_nodup, inv.val_queue_mem]
        by_cases hj : j = op.id
        · subst hj; simp [findOp_setPhase_same, hfind, htermWV]
        · simp [hj, findOp_setPhase_other _ _ hj] }

private theorem releaseValToPlacing_coreInv {τ : Type} [DecidableEq τ] {p : Policy} {s : State τ}
    {op : Op τ} (inv : CoreInv p s) (hfind : findOp s.ops op.id = some op)
    (hph : op.phase = .validating) :
    CoreInv p
      { s with
        ops := setPhase s.ops op.id .placing
        valUsed := s.valUsed - 1
        valByTenant := decTenant s.valByTenant op.tenant } := by
  have hmem := (findOp_some_mem hfind).1
  have hvpos : 0 < s.valUsed := by
    rw [inv.val_eq]; exact countP_pos_of_mem hmem (by simp [hph])
  have hvtpos : 0 < s.valByTenant op.tenant := by
    rw [inv.val_tenant_eq]; exact countP_pos_of_mem hmem (by simp [hph])
  refine
    { ids_unique := by simpa using inv.ids_unique
      body_eq := by
        dsimp only
        have hc := countBody_setPhase .placing inv.ids_unique hfind
        rw [hph] at hc; simp only [Phase.holdsBody, ↓reduceIte] at hc
        have := inv.body_eq; omega
      body_tenant_eq := by
        intro t; dsimp only
        have hc := countBodyTenant_setPhase t .placing inv.ids_unique hfind
        rw [hph] at hc; simp only [Phase.holdsBody, Bool.true_and] at hc
        have := inv.body_tenant_eq t; omega
      val_eq := by
        dsimp only
        have hc := countVal_setPhase .placing inv.ids_unique hfind
        rw [hph] at hc; simp only [Phase.holdsValidation, Bool.false_eq_true, ↓reduceIte] at hc
        have := inv.val_eq; omega
      val_tenant_eq := by
        intro t; dsimp only [decTenant]
        have hc := countValTenant_setPhase t .placing inv.ids_unique hfind
        rw [hph] at hc
        have := inv.val_tenant_eq t
        by_cases ht : t = op.tenant
        · subst ht
          simp only [Phase.holdsValidation, Bool.true_and, Bool.false_and, decide_true,
            Bool.false_eq_true, ↓reduceIte] at hc ⊢
          omega
        · have hne : op.tenant ≠ t := Ne.symm ht
          simp only [Phase.holdsValidation, Bool.true_and, Bool.false_and, decide_eq_false hne,
            Bool.false_eq_true, ↓reduceIte] at hc
          simp only [ht, ↓reduceIte]; omega
      body_cap := inv.body_cap
      body_tenant_cap := inv.body_tenant_cap
      val_cap := Nat.le_trans (Nat.sub_le _ _) inv.val_cap
      val_tenant_cap := by
        intro t; dsimp only [decTenant]
        by_cases ht : t = op.tenant
        · subst ht; simp only [↓reduceIte]; exact Nat.le_trans (Nat.sub_le _ _) (inv.val_tenant_cap _)
        · simp only [ht, ↓reduceIte]; exact inv.val_tenant_cap t
      body_queue_cap := inv.body_queue_cap
      val_queue_cap := inv.val_queue_cap
      body_queue_nodup := inv.body_queue_nodup
      val_queue_nodup := inv.val_queue_nodup
      body_queue_mem := by
        intro j; rw [inv.body_queue_mem]
        by_cases hj : j = op.id
        · subst hj; simp [findOp_setPhase_same, hfind, hph]
        · simp [findOp_setPhase_other _ _ hj]
      val_queue_mem := by
        intro j; rw [inv.val_queue_mem]
        by_cases hj : j = op.id
        · subst hj; simp [findOp_setPhase_same, hfind, hph]
        · simp [findOp_setPhase_other _ _ hj] }

private theorem exitOp_inv {τ : Type} [DecidableEq τ] {p : Policy} {s : State τ}
    {op : Op τ} {terminal : Phase} (inv : Inv p s) (hfind : findOp s.ops op.id = some op)
    (htermB : terminal.holdsBody = false) (htermV : terminal.holdsValidation = false)
    (htermWB : terminal ≠ .waitingBody) (htermWV : terminal ≠ .waitingValidation) :
    Inv p (exitOp p s op terminal) := by
  unfold exitOp
  cases hph : op.phase with
  | waitingBody =>
    refine
      { ids_unique := by simpa using inv.ids_unique
        body_eq := by
          dsimp only
          have hc := countBody_setPhase terminal inv.ids_unique hfind
          rw [hph, htermB] at hc; simp only [Phase.holdsBody, Bool.false_eq_true, ↓reduceIte] at hc
          have := inv.body_eq; omega
        body_tenant_eq := by
          intro t; dsimp only
          have hc := countBodyTenant_setPhase t terminal inv.ids_unique hfind
          rw [hph, htermB] at hc
          simp only [Phase.holdsBody, Bool.false_and, Bool.false_eq_true, ↓reduceIte] at hc
          have := inv.body_tenant_eq t; omega
        val_eq := by
          dsimp only
          have hc := countVal_setPhase terminal inv.ids_unique hfind
          rw [hph, htermV] at hc
          simp only [Phase.holdsValidation, Bool.false_eq_true, ↓reduceIte] at hc
          have := inv.val_eq; omega
        val_tenant_eq := by
          intro t; dsimp only
          have hc := countValTenant_setPhase t terminal inv.ids_unique hfind
          rw [hph, htermV] at hc
          simp only [Phase.holdsValidation, Bool.false_and, Bool.false_eq_true, ↓reduceIte] at hc
          have := inv.val_tenant_eq t; omega
        body_cap := inv.body_cap
        body_tenant_cap := inv.body_tenant_cap
        val_cap := inv.val_cap
        val_tenant_cap := inv.val_tenant_cap
        body_queue_cap := Nat.le_trans List.length_erase_le inv.body_queue_cap
        val_queue_cap := inv.val_queue_cap
        body_queue_nodup := inv.body_queue_nodup.erase op.id
        val_queue_nodup := inv.val_queue_nodup
        body_queue_mem := by
          intro j
          rw [mem_erase_iff_of_nodup inv.body_queue_nodup, inv.body_queue_mem]
          by_cases hj : j = op.id
          · subst hj; simp [findOp_setPhase_same, hfind, htermWB]
          · simp [hj, findOp_setPhase_other _ _ hj]
        val_queue_mem := by
          intro j
          rw [inv.val_queue_mem]
          by_cases hj : j = op.id
          · subst hj; simp [findOp_setPhase_same, hfind, hph, htermWV]
          · simp [findOp_setPhase_other _ _ hj]
        body_quiescent := by
          rw [pickBody_none_iff]
          intro j hj
          have ⟨hjmem, hjne⟩ := (mem_erase_iff_of_nodup inv.body_queue_nodup).mp hj
          have hold := pickBody_none_iff.mp inv.body_quiescent j hjmem
          unfold waiterEligibleBody at hold ⊢
          rw [findOp_setPhase_other _ _ hjne]
          simpa [canAdmitBody] using hold
        val_quiescent := by
          rw [pickVal_none_iff]
          intro j hj
          have hold := pickVal_none_iff.mp inv.val_quiescent j hj
          unfold waiterEligibleVal at hold ⊢
          by_cases hjne : j = op.id
          · subst hjne
            rw [findOp_setPhase_same, hfind]
            simp [htermWV]
          · rw [findOp_setPhase_other _ _ hjne]
            simpa [canAdmitVal] using hold }
  | collectingBody | placing =>
    have hcore := releaseBody_coreInv inv.toCoreInv hfind (by simp [hph]) (by simp [hph])
      (by simp [hph]) (by simp [hph]) htermB htermV htermWB htermWV
    have hvalq : pickVal p
        { s with
          ops := setPhase s.ops op.id terminal
          bodyUsed := s.bodyUsed - 1
          bodyByTenant := decTenant s.bodyByTenant op.tenant } = none := by
      rw [pickVal_none_iff]
      intro j hj
      have hold := pickVal_none_iff.mp inv.val_quiescent j hj
      unfold waiterEligibleVal at hold ⊢
      by_cases hjne : j = op.id
      · subst hjne
        rw [findOp_setPhase_same, hfind]
        simp [htermWV]
      · rw [findOp_setPhase_other _ _ hjne]
        simpa [canAdmitVal] using hold
    exact
      { toCoreInv := dispatchBody_coreInv p _ hcore
        body_quiescent := pickBody_dispatchBody p _
        val_quiescent := pickVal_dispatchBody p _ hvalq }
  | waitingValidation =>
    have hcore := releaseWaitingVal_coreInv inv.toCoreInv hfind hph htermB htermV htermWB htermWV
    have hvalq : pickVal p
        { s with
          ops := setPhase s.ops op.id terminal
          bodyUsed := s.bodyUsed - 1
          bodyByTenant := decTenant s.bodyByTenant op.tenant
          valQueue := s.valQueue.erase op.id } = none := by
      rw [pickVal_none_iff]
      intro j hj
      have ⟨hjmem, hjne⟩ := (mem_erase_iff_of_nodup inv.val_queue_nodup).mp hj
      have hold := pickVal_none_iff.mp inv.val_quiescent j hjmem
      unfold waiterEligibleVal at hold ⊢
      rw [findOp_setPhase_other _ _ hjne]
      simpa [canAdmitVal] using hold
    exact
      { toCoreInv := dispatchBody_coreInv p _ hcore
        body_quiescent := pickBody_dispatchBody p _
        val_quiescent := pickVal_dispatchBody p _ hvalq }
  | validating =>
    let s1 : State τ :=
      { s with
        ops := setPhase s.ops op.id terminal
        bodyUsed := s.bodyUsed - 1
        bodyByTenant := decTenant s.bodyByTenant op.tenant
        valUsed := s.valUsed - 1
        valByTenant := decTenant s.valByTenant op.tenant }
    have hcore : CoreInv p s1 :=
      releaseBoth_coreInv inv.toCoreInv hfind hph htermB htermV htermWB htermWV
    have hcore1 : CoreInv p (dispatchVal p s1) := dispatchVal_coreInv p s1 hcore
    have hvalq1 : pickVal p (dispatchVal p s1) = none := pickVal_dispatchVal p s1
    exact
      { toCoreInv := dispatchBody_coreInv p (dispatchVal p s1) hcore1
        body_quiescent := pickBody_dispatchBody p (dispatchVal p s1)
        val_quiescent := pickVal_dispatchBody p (dispatchVal p s1) hvalq1 }
  | succeeded | failed | cancelled | timedOut =>
    exact inv

/-- Every valid step of the pack admission protocol preserves the invariant. -/
theorem Inv.step {τ : Type} [DecidableEq τ] {p : Policy} {s t : State τ}
    (inv : Inv p s) (step : Step p s t) : Inv p t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | submit opId tenant now =>
    obtain ⟨hfresh, hcapOrQ⟩ := allowed
    simp only [apply]
    by_cases hfast : canAdmitBody p s tenant && s.bodyQueue.isEmpty
    · simp only [hfast, ↓reduceIte]
      simp only [Bool.and_eq_true, canAdmitBody, decide_eq_true_eq, List.isEmpty_iff] at hfast
      obtain ⟨⟨hbcap, htcap⟩, hqnil⟩ := hfast
      let newOp : Op τ := { id := opId, tenant, phase := .collectingBody, startedAt := now }
      refine
        { ids_unique := nodup_map_id_append_single inv.ids_unique hfresh
          body_eq := by
            dsimp only
            rw [countBody_append_single]
            simp only [Phase.holdsBody, ↓reduceIte]
            have := inv.body_eq; omega
          body_tenant_eq := by
            intro t'
            dsimp only [incTenant]
            rw [countBodyTenant_append_single]
            have := inv.body_tenant_eq t'
            by_cases ht : t' = tenant
            · subst ht; simp only [Phase.holdsBody, Bool.true_and, decide_true, ↓reduceIte]; omega
            · have hne : tenant ≠ t' := Ne.symm ht
              simp only [Phase.holdsBody, Bool.true_and, decide_eq_false hne, Bool.false_eq_true,
                ht, ↓reduceIte]
              omega
          val_eq := by
            dsimp only
            rw [countVal_append_single]
            simp only [Phase.holdsValidation, Bool.false_eq_true, ↓reduceIte]
            have := inv.val_eq; omega
          val_tenant_eq := by
            intro t'; dsimp only
            rw [countValTenant_append_single]
            simp only [Phase.holdsValidation, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
            have := inv.val_tenant_eq t'; omega
          body_cap := by dsimp only; omega
          body_tenant_cap := by
            intro t'; dsimp only [incTenant]
            by_cases ht : t' = tenant
            · subst ht; simp only [↓reduceIte]; omega
            · simp only [ht, ↓reduceIte]; exact inv.body_tenant_cap t'
          val_cap := inv.val_cap
          val_tenant_cap := inv.val_tenant_cap
          body_queue_cap := inv.body_queue_cap
          val_queue_cap := inv.val_queue_cap
          body_queue_nodup := inv.body_queue_nodup
          val_queue_nodup := inv.val_queue_nodup
          body_queue_mem := by
            intro j; dsimp only
            rw [inv.body_queue_mem, findOp_append_single (newOp := newOp) hfresh]
            by_cases hj : j = opId
            · subst hj; simp [newOp, hfresh]
            · simp [newOp, hj]
          val_queue_mem := by
            intro j; dsimp only
            rw [inv.val_queue_mem, findOp_append_single (newOp := newOp) hfresh]
            by_cases hj : j = opId
            · subst hj; simp [newOp, hfresh]
            · simp [newOp, hj]
          body_quiescent := by simp [pickBody, hqnil]
          val_quiescent := by
            rw [pickVal_none_iff]
            intro j hj
            have hne : j ≠ opId := by
              intro heq; subst heq
              rcases (inv.val_queue_mem j).mp hj with ⟨op, hfind, _⟩
              rw [hfresh] at hfind; cases hfind
            have hold := pickVal_none_iff.mp inv.val_quiescent j hj
            unfold waiterEligibleVal at hold ⊢
            dsimp only
            rw [findOp_append_single (newOp := newOp) hfresh]
            simp only [newOp, hne, ↓reduceIte]
            simpa [canAdmitVal] using hold }
    · simp only [hfast]
      have hqlt : s.bodyQueue.length < p.queueCap := by
        rcases hcapOrQ with ⟨h1, h2, h3⟩ | hlt
        · exfalso
          apply hfast
          simp [canAdmitBody, h1, h2, h3]
        · exact hlt
      have hnotq : opId ∉ s.bodyQueue := by
        rw [inv.body_queue_mem]
        rintro ⟨op, hfind, _⟩
        rw [hfresh] at hfind; cases hfind
      let newOp : Op τ := { id := opId, tenant, phase := .waitingBody, startedAt := now }
      let s1 : State τ :=
        { s with
          ops := s.ops ++ [newOp]
          bodyQueue := s.bodyQueue ++ [opId] }
      have hcore : CoreInv p s1 :=
        { ids_unique := nodup_map_id_append_single inv.ids_unique hfresh
          body_eq := by
            dsimp only [s1]
            rw [countBody_append_single]
            simp only [newOp, Phase.holdsBody, Bool.false_eq_true, ↓reduceIte]
            have := inv.body_eq; omega
          body_tenant_eq := by
            intro t'; dsimp only [s1]
            rw [countBodyTenant_append_single]
            simp only [newOp, Phase.holdsBody, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
            have := inv.body_tenant_eq t'; omega
          val_eq := by
            dsimp only [s1]
            rw [countVal_append_single]
            simp only [newOp, Phase.holdsValidation, Bool.false_eq_true, ↓reduceIte]
            have := inv.val_eq; omega
          val_tenant_eq := by
            intro t'; dsimp only [s1]
            rw [countValTenant_append_single]
            simp only [newOp, Phase.holdsValidation, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
            have := inv.val_tenant_eq t'; omega
          body_cap := inv.body_cap
          body_tenant_cap := inv.body_tenant_cap
          val_cap := inv.val_cap
          val_tenant_cap := inv.val_tenant_cap
          body_queue_cap := by simp only [s1, List.length_append, List.length_singleton]; omega
          val_queue_cap := inv.val_queue_cap
          body_queue_nodup := nodup_append_single inv.body_queue_nodup hnotq
          val_queue_nodup := inv.val_queue_nodup
          body_queue_mem := by
            intro j
            simp only [s1, List.mem_append, List.mem_singleton]
            rw [findOp_append_single (newOp := newOp) hfresh, inv.body_queue_mem]
            by_cases hj : j = opId
            · subst hj; simp [newOp]
            · simp [newOp, hj]
          val_queue_mem := by
            intro j
            dsimp only [s1]
            rw [findOp_append_single (newOp := newOp) hfresh, inv.val_queue_mem]
            by_cases hj : j = opId
            · subst hj; simp [newOp, hfresh]
            · simp [newOp, hj] }
      have hvalq : pickVal p s1 = none := by
        rw [pickVal_none_iff]
        intro j hj
        have hne : j ≠ opId := by
          intro heq; subst heq
          rcases (inv.val_queue_mem j).mp hj with ⟨op, hfind, _⟩
          rw [hfresh] at hfind; cases hfind
        have hold := pickVal_none_iff.mp inv.val_quiescent j hj
        unfold waiterEligibleVal at hold ⊢
        dsimp only [s1]
        rw [findOp_append_single (newOp := newOp) hfresh]
        simp only [newOp, hne, ↓reduceIte]
        simpa [canAdmitVal] using hold
      exact
        { toCoreInv := dispatchBody_coreInv p s1 hcore
          body_quiescent := pickBody_dispatchBody p s1
          val_quiescent := pickVal_dispatchBody p s1 hvalq }
  | requestValidation id =>
    simp only [Allowed] at allowed
    cases hfind : findOp s.ops id with
    | none => simp only [hfind] at allowed
    | some op =>
      simp only [hfind] at allowed
      obtain ⟨hph, hcapOrQ⟩ := allowed
      have hid := (findOp_some_mem hfind).2
      subst hid
      simp only [apply, hfind]
      by_cases hfast : canAdmitVal p s op.tenant && s.valQueue.isEmpty
      · simp only [hfast, ↓reduceIte]
        simp only [Bool.and_eq_true, canAdmitVal, decide_eq_true_eq, List.isEmpty_iff] at hfast
        obtain ⟨⟨hvcap, htcap⟩, hqnil⟩ := hfast
        refine
          { ids_unique := by simpa using inv.ids_unique
            body_eq := by
              dsimp only
              have hc := countBody_setPhase .validating inv.ids_unique hfind
              rw [hph] at hc; simp only [Phase.holdsBody, ↓reduceIte] at hc
              have := inv.body_eq; omega
            body_tenant_eq := by
              intro t'; dsimp only
              have hc := countBodyTenant_setPhase t' .validating inv.ids_unique hfind
              rw [hph] at hc; simp only [Phase.holdsBody, Bool.true_and] at hc
              have := inv.body_tenant_eq t'; omega
            val_eq := by
              dsimp only
              have hc := countVal_setPhase .validating inv.ids_unique hfind
              rw [hph] at hc; simp only [Phase.holdsValidation, Bool.false_eq_true, ↓reduceIte] at hc
              have := inv.val_eq; omega
            val_tenant_eq := by
              intro t'; dsimp only [incTenant]
              have hc := countValTenant_setPhase t' .validating inv.ids_unique hfind
              rw [hph] at hc
              have := inv.val_tenant_eq t'
              by_cases ht : t' = op.tenant
              · subst ht
                simp only [Phase.holdsValidation, Bool.false_and, Bool.true_and, decide_true,
                  Bool.false_eq_true, ↓reduceIte] at hc ⊢
                omega
              · have hne : op.tenant ≠ t' := Ne.symm ht
                simp only [Phase.holdsValidation, Bool.false_and, Bool.true_and,
                  decide_eq_false hne, Bool.false_eq_true, ↓reduceIte] at hc
                simp only [ht, ↓reduceIte]; omega
            body_cap := inv.body_cap
            body_tenant_cap := inv.body_tenant_cap
            val_cap := by dsimp only; omega
            val_tenant_cap := by
              intro t'; dsimp only [incTenant]
              by_cases ht : t' = op.tenant
              · subst ht; simp only [↓reduceIte]; omega
              · simp only [ht, ↓reduceIte]; exact inv.val_tenant_cap t'
            body_queue_cap := inv.body_queue_cap
            val_queue_cap := inv.val_queue_cap
            body_queue_nodup := inv.body_queue_nodup
            val_queue_nodup := inv.val_queue_nodup
            body_queue_mem := by
              intro j; rw [inv.body_queue_mem]
              by_cases hj : j = op.id
              · subst hj; simp [findOp_setPhase_same, hfind, hph]
              · simp [findOp_setPhase_other _ _ hj]
            val_queue_mem := by
              intro j; rw [inv.val_queue_mem]
              by_cases hj : j = op.id
              · subst hj; simp [findOp_setPhase_same, hfind, hph]
              · simp [findOp_setPhase_other _ _ hj]
            body_quiescent := by
              rw [pickBody_none_iff]
              intro j hj
              have hold := pickBody_none_iff.mp inv.body_quiescent j hj
              unfold waiterEligibleBody at hold ⊢
              by_cases hjne : j = op.id
              · subst hjne; rw [findOp_setPhase_same, hfind]; simp
              · rw [findOp_setPhase_other _ _ hjne]; simpa [canAdmitBody] using hold
            val_quiescent := by simp [pickVal, hqnil] }
      · simp only [hfast]
        have hqlt : s.valQueue.length < p.queueCap := by
          rcases hcapOrQ with ⟨h1, h2, h3⟩ | hlt
          · exfalso
            apply hfast
            simp [canAdmitVal, h1, h2, h3]
          · exact hlt
        have hnotq : op.id ∉ s.valQueue := by
          rw [inv.val_queue_mem]
          rintro ⟨o, hf, hoph⟩
          rw [hfind] at hf
          have := Option.some.inj hf
          subst this
          rw [hph] at hoph
          cases hoph
        let s1 : State τ :=
          { s with
            ops := setPhase s.ops op.id .waitingValidation
            valQueue := s.valQueue ++ [op.id] }
        have hcore : CoreInv p s1 :=
          { ids_unique := by simpa [s1] using inv.ids_unique
            body_eq := by
              dsimp only [s1]
              have hc := countBody_setPhase .waitingValidation inv.ids_unique hfind
              rw [hph] at hc; simp only [Phase.holdsBody, ↓reduceIte] at hc
              have := inv.body_eq; omega
            body_tenant_eq := by
              intro t'; dsimp only [s1]
              have hc := countBodyTenant_setPhase t' .waitingValidation inv.ids_unique hfind
              rw [hph] at hc; simp only [Phase.holdsBody, Bool.true_and] at hc
              have := inv.body_tenant_eq t'; omega
            val_eq := by
              dsimp only [s1]
              have hc := countVal_setPhase .waitingValidation inv.ids_unique hfind
              rw [hph] at hc; simp only [Phase.holdsValidation, Bool.false_eq_true, ↓reduceIte] at hc
              have := inv.val_eq; omega
            val_tenant_eq := by
              intro t'; dsimp only [s1]
              have hc := countValTenant_setPhase t' .waitingValidation inv.ids_unique hfind
              rw [hph] at hc
              simp only [Phase.holdsValidation, Bool.false_and, Bool.false_eq_true, ↓reduceIte] at hc
              have := inv.val_tenant_eq t'; omega
            body_cap := inv.body_cap
            body_tenant_cap := inv.body_tenant_cap
            val_cap := inv.val_cap
            val_tenant_cap := inv.val_tenant_cap
            body_queue_cap := inv.body_queue_cap
            val_queue_cap := by simp only [s1, List.length_append, List.length_singleton]; omega
            body_queue_nodup := inv.body_queue_nodup
            val_queue_nodup := nodup_append_single inv.val_queue_nodup hnotq
            body_queue_mem := by
              intro j; dsimp only [s1]; rw [inv.body_queue_mem]
              by_cases hj : j = op.id
              · subst hj; simp [findOp_setPhase_same, hfind, hph]
              · simp [findOp_setPhase_other _ _ hj]
            val_queue_mem := by
              intro j; simp only [s1, List.mem_append, List.mem_singleton]
              rw [inv.val_queue_mem]
              by_cases hj : j = op.id
              · subst hj; simp [findOp_setPhase_same, hfind]
              · simp [hj, findOp_setPhase_other _ _ hj] }
        have hbodyq : pickBody p s1 = none := by
          rw [pickBody_none_iff]
          intro j hj
          have hold := pickBody_none_iff.mp inv.body_quiescent j hj
          unfold waiterEligibleBody at hold ⊢
          dsimp only [s1]
          by_cases hjne : j = op.id
          · subst hjne; rw [findOp_setPhase_same, hfind]; simp
          · rw [findOp_setPhase_other _ _ hjne]; simpa [canAdmitBody] using hold
        exact
          { toCoreInv := dispatchVal_coreInv p s1 hcore
            body_quiescent := pickBody_dispatchVal p s1 hbodyq
            val_quiescent := pickVal_dispatchVal p s1 }
  | finishValidation id =>
    simp only [Allowed] at allowed
    cases hfind : findOp s.ops id with
    | none => simp only [hfind] at allowed
    | some op =>
      simp only [hfind] at allowed
      have hid := (findOp_some_mem hfind).2
      subst hid
      have hcore := releaseValToPlacing_coreInv inv.toCoreInv hfind allowed
      have hbodyq : pickBody p
          { s with
            ops := setPhase s.ops op.id .placing
            valUsed := s.valUsed - 1
            valByTenant := decTenant s.valByTenant op.tenant } = none := by
        rw [pickBody_none_iff]
        intro j hj
        have hold := pickBody_none_iff.mp inv.body_quiescent j hj
        unfold waiterEligibleBody at hold ⊢
        by_cases hjne : j = op.id
        · subst hjne; rw [findOp_setPhase_same, hfind]; simp
        · rw [findOp_setPhase_other _ _ hjne]; simpa [canAdmitBody] using hold
      simp only [apply, hfind]
      exact
        { toCoreInv := dispatchVal_coreInv p _ hcore
          body_quiescent := pickBody_dispatchVal p _ hbodyq
          val_quiescent := pickVal_dispatchVal p _ }
  | failValidation id =>
    simp only [Allowed] at allowed
    cases hfind : findOp s.ops id with
    | none => simp only [hfind] at allowed
    | some op =>
      simp only [hfind] at allowed
      have hid := (findOp_some_mem hfind).2
      subst hid
      let s1 : State τ :=
        { s with
          ops := setPhase s.ops op.id .failed
          bodyUsed := s.bodyUsed - 1
          bodyByTenant := decTenant s.bodyByTenant op.tenant
          valUsed := s.valUsed - 1
          valByTenant := decTenant s.valByTenant op.tenant }
      have hcore : CoreInv p s1 := releaseBoth_coreInv (terminal := .failed) inv.toCoreInv hfind allowed
        rfl rfl (by decide) (by decide)
      have hcore1 : CoreInv p (dispatchVal p s1) := dispatchVal_coreInv p s1 hcore
      have hvalq1 : pickVal p (dispatchVal p s1) = none := pickVal_dispatchVal p s1
      simp only [apply, hfind]
      exact
        { toCoreInv := dispatchBody_coreInv p (dispatchVal p s1) hcore1
          body_quiescent := pickBody_dispatchBody p (dispatchVal p s1)
          val_quiescent := pickVal_dispatchBody p (dispatchVal p s1) hvalq1 }
  | failBodyOrPlacement id =>
    simp only [Allowed] at allowed
    cases hfind : findOp s.ops id with
    | none => simp only [hfind] at allowed
    | some op =>
      simp only [hfind] at allowed
      have hid := (findOp_some_mem hfind).2
      subst hid
      have hholds : op.phase.holdsBody = true := by rcases allowed with h | h <;> simp [h]
      have hnoval : op.phase.holdsValidation = false := by rcases allowed with h | h <;> simp [h]
      have hnotwb : op.phase ≠ .waitingBody := by rcases allowed with h | h <;> simp [h]
      have hnotwv : op.phase ≠ .waitingValidation := by rcases allowed with h | h <;> simp [h]
      have hcore := releaseBody_coreInv (terminal := .failed) inv.toCoreInv hfind hholds hnoval
        hnotwb hnotwv rfl rfl (by decide) (by decide)
      have hvalq : pickVal p
          { s with
            ops := setPhase s.ops op.id .failed
            bodyUsed := s.bodyUsed - 1
            bodyByTenant := decTenant s.bodyByTenant op.tenant } = none := by
        rw [pickVal_none_iff]
        intro j hj
        have hold := pickVal_none_iff.mp inv.val_quiescent j hj
        unfold waiterEligibleVal at hold ⊢
        by_cases hjne : j = op.id
        · subst hjne; rw [findOp_setPhase_same, hfind]; simp
        · rw [findOp_setPhase_other _ _ hjne]; simpa [canAdmitVal] using hold
      simp only [apply, hfind]
      exact
        { toCoreInv := dispatchBody_coreInv p _ hcore
          body_quiescent := pickBody_dispatchBody p _
          val_quiescent := pickVal_dispatchBody p _ hvalq }
  | finishPlacement id =>
    simp only [Allowed] at allowed
    cases hfind : findOp s.ops id with
    | none => simp only [hfind] at allowed
    | some op =>
      simp only [hfind] at allowed
      have hid := (findOp_some_mem hfind).2
      subst hid
      have hcore := releaseBody_coreInv (terminal := .succeeded) inv.toCoreInv hfind
        (by simp [allowed]) (by simp [allowed]) (by simp [allowed]) (by simp [allowed])
        rfl rfl (by decide) (by decide)
      have hvalq : pickVal p
          { s with
            ops := setPhase s.ops op.id .succeeded
            bodyUsed := s.bodyUsed - 1
            bodyByTenant := decTenant s.bodyByTenant op.tenant } = none := by
        rw [pickVal_none_iff]
        intro j hj
        have hold := pickVal_none_iff.mp inv.val_quiescent j hj
        unfold waiterEligibleVal at hold ⊢
        by_cases hjne : j = op.id
        · subst hjne; rw [findOp_setPhase_same, hfind]; simp
        · rw [findOp_setPhase_other _ _ hjne]; simpa [canAdmitVal] using hold
      simp only [apply, hfind]
      exact
        { toCoreInv := dispatchBody_coreInv p _ hcore
          body_quiescent := pickBody_dispatchBody p _
          val_quiescent := pickVal_dispatchBody p _ hvalq }
  | cancel id =>
    simp only [Allowed] at allowed
    cases hfind : findOp s.ops id with
    | none => simp only [hfind] at allowed
    | some op =>
      have hid := (findOp_some_mem hfind).2
      subst hid
      simp only [apply, hfind]
      exact exitOp_inv (terminal := .cancelled) inv hfind rfl rfl (by decide) (by decide)
  | timeout id now =>
    simp only [Allowed] at allowed
    cases hfind : findOp s.ops id with
    | none => simp only [hfind] at allowed
    | some op =>
      have hid := (findOp_some_mem hfind).2
      subst hid
      simp only [apply, hfind]
      exact exitOp_inv (terminal := .timedOut) inv hfind rfl rfl (by decide) (by decide)

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {τ : Type} [DecidableEq τ] {p : Policy} {s t : State τ}
    (run : Star (Step p) s t) (inv : Inv p s) : Inv p t :=
  Star.invariant (fun _ _ h step => h.step step) run inv

/-! ## Headline safety and fairness theorems -/

/-- An operation in `placing` never holds a validation permit, and whenever no
operation is in `validating` (for example, when active operations are only
collecting or placing), zero validation permits are held. -/
theorem placing_never_holds_validation {τ : Type} [DecidableEq τ] {p : Policy} {s : State τ}
    (inv : Inv p s) {id : Nat} {op : Op τ} (_hfind : findOp s.ops id = some op)
    (hplacing : op.phase = .placing) :
    op.phase.holdsValidation = false ∧
      ((∀ o ∈ s.ops, o.phase ≠ .validating) → s.valUsed = 0) := by
  refine ⟨by simp [hplacing], ?_⟩
  intro hno
  rw [inv.val_eq]
  apply countP_zero_of_forall
  intro o ho
  have hne := hno o ho
  cases hph : o.phase <;> simp_all

/-- Every operation holding a validation permit also holds a body permit, so
validation usage never exceeds body usage globally or for any tenant. -/
theorem validation_always_holds_body {τ : Type} [DecidableEq τ] {p : Policy} {s : State τ}
    (inv : Inv p s) :
    (∀ op ∈ s.ops, op.phase.holdsValidation = true → op.phase.holdsBody = true) ∧
      s.valUsed ≤ s.bodyUsed ∧
      (∀ t, s.valByTenant t ≤ s.bodyByTenant t) := by
  have hphase : ∀ op ∈ s.ops, op.phase.holdsValidation = true → op.phase.holdsBody = true := by
    intro op _ h
    cases hph : op.phase <;> simp_all
  refine ⟨hphase, ?_, ?_⟩
  · rw [inv.val_eq, inv.body_eq]
    exact countP_le_of_imp hphase
  · intro t
    rw [inv.val_tenant_eq, inv.body_tenant_eq]
    apply countP_le_of_imp
    intro op hop h
    simp only [Bool.and_eq_true] at h ⊢
    exact ⟨hphase op hop h.1, h.2⟩

/-- When `bodyPerTenantCap < bodyCap`, one tenant alone (regardless of how many
active or queued body operations it has) can never prevent another tenant from
being admitted directly to `collectingBody` while queue space remains. -/
theorem cross_tenant_body_reservation {τ : Type} [DecidableEq τ] {p : Policy} {s : State τ}
    {t1 t2 : τ} {id : Nat} {now : Time}
    (inv : Inv p s) (hv : p.Valid) (hres : p.bodyPerTenantCap < p.bodyCap)
    (hne : t2 ≠ t1) (honly : ∀ op ∈ s.ops, op.tenant = t1)
    (hfresh : findOp s.ops id = none)
    (hq : s.bodyQueue = [] ∨ s.bodyQueue.length < p.queueCap) :
    Allowed p s (.submit id t2 now) ∧
      ∃ op, findOp (apply p s (.submit id t2 now)).ops id = some op ∧
        op.phase = .collectingBody := by
  have hbodyEq : s.bodyUsed = s.bodyByTenant t1 := by
    rw [inv.body_eq, inv.body_tenant_eq]
    apply countP_eq_of_forall
    intro op hop
    simp [honly op hop]
  have hbodyLt : s.bodyUsed < p.bodyCap := by
    have := inv.body_tenant_cap t1
    omega
  have ht2Zero : s.bodyByTenant t2 = 0 := by
    rw [inv.body_tenant_eq]
    apply countP_zero_of_forall
    intro op hop
    have ht1 := honly op hop
    have : op.tenant ≠ t2 := by rw [ht1]; exact Ne.symm hne
    simp [this]
  have ht2Lt : s.bodyByTenant t2 < p.bodyPerTenantCap := by
    have := hv.2.1
    omega
  have hcanT2 : canAdmitBody p s t2 = true := by
    simp [canAdmitBody, hbodyLt, ht2Lt]
  have hallow : Allowed p s (.submit id t2 now) := by
    refine ⟨hfresh, ?_⟩
    rcases hq with hnil | hlt
    · exact .inl ⟨hbodyLt, ht2Lt, hnil⟩
    · exact .inr hlt
  refine ⟨hallow, ?_⟩
  simp only [apply]
  cases hqcases : s.bodyQueue with
  | nil =>
    have hfast : (canAdmitBody p s t2 && ([] : List Nat).isEmpty) = true := by
      simp [hcanT2]
    simp only [hfast, ↓reduceIte]
    refine ⟨{ id, tenant := t2, phase := .collectingBody, startedAt := now }, ?_, rfl⟩
    rw [findOp_append_single hfresh]
    simp
  | cons q0 qs =>
    have hfast : (canAdmitBody p s t2 && (q0 :: qs).isEmpty) = false := by simp
    simp only [hfast, Bool.false_eq_true, ↓reduceIte]
    let newOp : Op τ := { id, tenant := t2, phase := .waitingBody, startedAt := now }
    let s1 : State τ :=
      { s with
        ops := s.ops ++ [newOp]
        bodyQueue := (q0 :: qs) ++ [id] }
    have hnoOldElig : ∀ j ∈ q0 :: qs, waiterEligibleBody p s1 j = false := by
      intro j hj
      have hjne : j ≠ id := by
        intro heq; subst heq
        rcases (inv.body_queue_mem j).mp (hqcases ▸ hj) with ⟨op, hf, _⟩
        rw [hfresh] at hf; cases hf
      have hold := pickBody_none_iff.mp inv.body_quiescent j (hqcases ▸ hj)
      unfold waiterEligibleBody at hold ⊢
      dsimp only [s1]
      rw [findOp_append_single (by simpa [newOp] using hfresh)]
      simp only [newOp, hjne, ↓reduceIte]
      simpa [canAdmitBody] using hold
    have hnoOldPref : ∀ j ∈ q0 :: qs, waiterPreferredBody p s1 j = false := by
      intro j hj
      have he := hnoOldElig j hj
      unfold waiterPreferredBody waiterEligibleBody at *
      cases hf : findOp s1.ops j with
      | none => simp
      | some op =>
        simp only [hf] at he ⊢
        simp [he]
    have hfindId : findOp s1.ops id = some newOp := by
      dsimp only [s1]
      rw [findOp_append_single (by simpa [newOp] using hfresh)]
      simp [newOp]
    have hEligId : waiterEligibleBody p s1 id = true := by
      unfold waiterEligibleBody
      rw [hfindId]
      simpa [newOp, s1, canAdmitBody] using ⟨hbodyLt, ht2Lt⟩
    have hpick : pickBody p s1 = some newOp := by
      unfold pickBody
      have hprefNone : (q0 :: qs).find? (waiterPreferredBody p s1) = none := by
        rw [List.find?_eq_none]
        intro j hj; simp [hnoOldPref j hj]
      have heligNone : (q0 :: qs).find? (waiterEligibleBody p s1) = none := by
        rw [List.find?_eq_none]
        intro j hj; simp [hnoOldElig j hj]
      have hq1 : s1.bodyQueue = (q0 :: qs) ++ [id] := rfl
      rw [hq1, List.find?_append, List.find?_append, hprefNone, heligNone, Option.none_or,
        Option.none_or]
      cases hprefId : waiterPreferredBody p s1 id
      · simp only [List.find?, hprefId, hEligId, hfindId]
      · simp only [List.find?, hprefId, hfindId]
    have hlen : s1.bodyQueue.length = (q0 :: qs).length + 1 := by
      simp [s1]
    have hstep : dispatchBody p s1 = dispatchBodyAux p (q0 :: qs).length (grantBodyQueued s1 newOp) := by
      unfold dispatchBody
      rw [hlen]
      simp [dispatchBodyAux, hpick]
    change ∃ op, findOp (dispatchBody p s1).ops id = some op ∧ op.phase = .collectingBody
    rw [hstep]
    have hgranted : findOp (grantBodyQueued s1 newOp).ops id =
        some { newOp with phase := .collectingBody } := by
      dsimp only [grantBodyQueued]
      rw [findOp_setPhase_same, hfindId]
      rfl
    have hfinal := (dispatchBodyAux_val_eq p (q0 :: qs).length (grantBodyQueued s1 newOp)).2.2.2.2
      id { newOp with phase := .collectingBody } hgranted (by simp)
    exact ⟨{ newOp with phase := .collectingBody }, hfinal, rfl⟩

/-- Releasing an exclusive validation permit (`valCap = 1`, `valPerTenantCap = 1`)
rotates to the oldest queued waiter from a tenant other than `valLastGranted`,
even when same-tenant waiters sit ahead of it in `valQueue`. -/
theorem validation_rotates_away_from_last {τ : Type} [DecidableEq τ] {p : Policy} {s : State τ}
    {activeId idB : Nat} {opActive opB : Op τ} {pre post : List Nat} {t1 t2 : τ}
    (inv : Inv p s) (hcap : p.valCap = 1) (htcap : p.valPerTenantCap = 1)
    (hlast : s.valLastGranted = some t1)
    (hact : findOp s.ops activeId = some opActive) (hactPh : opActive.phase = .validating)
    (hq : s.valQueue = pre ++ idB :: post)
    (hpre : ∀ q ∈ pre, ∃ o, findOp s.ops q = some o ∧ o.tenant = t1)
    (hB : findOp s.ops idB = some opB) (hBtenant : opB.tenant = t2) (hne : t2 ≠ t1) :
    let s' := apply p s (.finishValidation activeId)
    (∃ o, findOp s'.ops idB = some o ∧ o.phase = .validating) ∧
      s'.valLastGranted = some t2 ∧
      (∀ q ∈ pre, ∃ o, findOp s'.ops q = some o ∧ o.phase = .waitingValidation) := by
  have hactId : opActive.id = activeId := (findOp_some_mem hact).2
  have hBId : opB.id = idB := (findOp_some_mem hB).2
  have hactMem := (findOp_some_mem hact).1
  have hvpos : 0 < s.valUsed := by
    rw [inv.val_eq]; exact countP_pos_of_mem hactMem (by simp [hactPh])
  have hv1 : s.valUsed = 1 := by
    have := inv.val_cap; omega
  have hBmem : idB ∈ s.valQueue := by rw [hq]; simp
  have hBph : opB.phase = .waitingValidation := by
    rcases (inv.val_queue_mem idB).mp hBmem with ⟨o, hf, hoph⟩
    rw [hB] at hf
    have := Option.some.inj hf
    subst this; exact hoph
  have hBneAct : idB ≠ activeId := by
    intro heq; subst heq
    rw [hact] at hB
    have := Option.some.inj hB
    subst this; rw [hactPh] at hBph; cases hBph
  let s1 : State τ :=
    { s with
      ops := setPhase s.ops activeId .placing
      valUsed := s.valUsed - 1
      valByTenant := decTenant s.valByTenant opActive.tenant }
  have hcore1 : CoreInv p s1 := by
    have hact' : findOp s.ops opActive.id = some opActive := hactId ▸ hact
    simpa [s1, hactId] using releaseValToPlacing_coreInv inv.toCoreInv hact' hactPh
  have hs1ValZero : s1.valUsed = 0 := by simp [s1, hv1]
  have hs1TenantZero : ∀ t, s1.valByTenant t = 0 := by
    intro t
    have hle : countValTenant t s1.ops ≤ countVal s1.ops := by
      apply countP_le_of_imp
      intro o _ h
      exact (Bool.and_eq_true _ _ |>.mp h).1
    rw [hcore1.val_tenant_eq]
    have hcv : countVal s1.ops = 0 := by rw [← hcore1.val_eq, hs1ValZero]
    omega
  have hpreNotPref : ∀ q ∈ pre, waiterPreferredVal p s1 q = false := by
    intro q hqmem
    rcases hpre q hqmem with ⟨o, hfo, hot⟩
    have hqne : q ≠ activeId := by
      intro heq; subst heq
      have hqv : q ∈ s.valQueue := by rw [hq]; exact List.mem_append_left _ hqmem
      rcases (inv.val_queue_mem q).mp hqv with ⟨o', hf', hoph'⟩
      rw [hact] at hf'
      have := Option.some.inj hf'
      subst this; rw [hactPh] at hoph'; cases hoph'
    unfold waiterPreferredVal
    dsimp only [s1]
    rw [findOp_setPhase_other _ _ hqne, hfo]
    dsimp only
    rw [hlast, hot]
    simp
  have hBPref : waiterPreferredVal p s1 idB = true := by
    unfold waiterPreferredVal
    dsimp only [s1]
    rw [findOp_setPhase_other _ _ hBneAct, hB]
    dsimp only
    rw [hlast, hBph, hBtenant]
    have hcan : canAdmitVal p s1 t2 = true := by
      simp [canAdmitVal, hs1ValZero, hs1TenantZero, hcap, htcap]
    have hne' : t1 ≠ t2 := Ne.symm hne
    simpa [s1, canAdmitVal, hBtenant, hne'] using hcan
  have hfindB1 : findOp s1.ops idB = some opB := by
    dsimp only [s1]; rw [findOp_setPhase_other _ _ hBneAct, hB]
  have hpick1 : pickVal p s1 = some opB := by
    unfold pickVal
    have hpreNone : pre.find? (waiterPreferredVal p s1) = none := by
      rw [List.find?_eq_none]
      intro q hqm; simp [hpreNotPref q hqm]
    have hq1 : s1.valQueue = pre ++ idB :: post := hq
    rw [hq1, List.find?_append, hpreNone, Option.none_or]
    simp only [List.find?, hBPref]
    exact hfindB1
  let s2 := grantValQueued s1 opB
  have hpick2 : pickVal p s2 = none := by
    rw [pickVal_none_iff]
    intro j _
    unfold waiterEligibleVal
    cases findOp s2.ops j with
    | none => rfl
    | some o =>
      have hused2 : s2.valUsed = 1 := by simp [s2, grantValQueued, hs1ValZero]
      simp [canAdmitVal, hused2, hcap]
  have hqlen : s1.valQueue.length = pre.length + post.length + 1 := by
    simp [s1, hq]; omega
  have hdisp : dispatchVal p s1 = s2 := by
    unfold dispatchVal
    rw [hqlen]
    simp only [dispatchValAux, hpick1]
    cases pre.length + post.length with
    | zero => rfl
    | succ k =>
      change dispatchValAux p (k + 1) s2 = s2
      simp only [dispatchValAux, hpick2]
  have happly : apply p s (.finishValidation activeId) = s2 := by
    simp only [apply, hact]
    exact hdisp
  dsimp only
  rw [happly]
  refine ⟨?_, ?_, ?_⟩
  · refine ⟨{ opB with phase := .validating }, ?_, rfl⟩
    dsimp only [s2, grantValQueued]
    rw [hBId, findOp_setPhase_same, hfindB1]
    simp [hBId]
  · simp [s2, grantValQueued, hBtenant]
  · intro q hqmem
    have hqin : q ∈ s.valQueue := by rw [hq]; exact List.mem_append_left _ hqmem
    rcases (inv.val_queue_mem q).mp hqin with ⟨o, hfo, hoph⟩
    have hqneAct : q ≠ activeId := by
      intro heq; subst heq
      rw [hact] at hfo
      have := Option.some.inj hfo; subst this
      rw [hactPh] at hoph; cases hoph
    have hqneB : q ≠ idB := by
      have hnd := inv.val_queue_nodup
      rw [hq, List.nodup_append] at hnd
      intro heq; subst heq
      exact hnd.2.2 q hqmem q (List.mem_cons_self ..) rfl
    refine ⟨o, ?_, hoph⟩
    dsimp only [s2, grantValQueued]
    rw [hBId, findOp_setPhase_other _ _ hqneB]
    dsimp only [s1]
    rw [findOp_setPhase_other _ _ hqneAct, hfo]

/-- When every submitted operation has reached a terminal phase, zero body
permits and zero validation permits remain in use, and both wait queues are
empty. -/
theorem no_permit_leak_on_exit {τ : Type} [DecidableEq τ] {p : Policy} {s : State τ}
    (inv : Inv p s) (hall : ∀ op ∈ s.ops, op.phase.isTerminal = true) :
    s.bodyUsed = 0 ∧
      (∀ t, s.bodyByTenant t = 0) ∧
      s.valUsed = 0 ∧
      (∀ t, s.valByTenant t = 0) ∧
      s.bodyQueue = [] ∧
      s.valQueue = [] := by
  have hnob : ∀ op ∈ s.ops, op.phase.holdsBody = false := by
    intro op hop
    have ht := hall op hop
    cases hph : op.phase <;> simp_all
  have hnov : ∀ op ∈ s.ops, op.phase.holdsValidation = false := by
    intro op hop
    have ht := hall op hop
    cases hph : op.phase <;> simp_all
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [inv.body_eq]; exact countP_zero_of_forall hnob
  · intro t; rw [inv.body_tenant_eq]
    exact countP_zero_of_forall (fun op hop => by rw [hnob op hop]; rfl)
  · rw [inv.val_eq]; exact countP_zero_of_forall hnov
  · intro t; rw [inv.val_tenant_eq]
    exact countP_zero_of_forall (fun op hop => by rw [hnov op hop]; rfl)
  · cases hq : s.bodyQueue with
    | nil => rfl
    | cons id _ =>
      have hmem : id ∈ s.bodyQueue := by rw [hq]; simp
      rcases (inv.body_queue_mem id).mp hmem with ⟨op, hfind, hph⟩
      have ht := hall op (findOp_some_mem hfind).1
      rw [hph] at ht; cases ht
  · cases hq : s.valQueue with
    | nil => rfl
    | cons id _ =>
      have hmem : id ∈ s.valQueue := by rw [hq]; simp
      rcases (inv.val_queue_mem id).mp hmem with ⟨op, hfind, hph⟩
      have ht := hall op (findOp_some_mem hfind).1
      rw [hph] at ht; cases ht

/-! ## Reachable exits (`CanReach`) -/

private theorem findOp_exitOp_same {τ : Type} [DecidableEq τ] (p : Policy) (s : State τ)
    {op : Op τ} {terminal : Phase} (hfind : findOp s.ops op.id = some op)
    (hnonterm : op.phase.isTerminal = false)
    (htermWB : terminal ≠ .waitingBody) (htermWV : terminal ≠ .waitingValidation) :
    findOp (exitOp p s op terminal).ops op.id = some { op with phase := terminal } := by
  unfold exitOp
  cases hph : op.phase with
  | waitingBody =>
    simp [findOp_setPhase_same, hfind]
  | collectingBody | placing | waitingValidation =>
    have hset : findOp (setPhase s.ops op.id terminal) op.id = some { op with phase := terminal } := by
      rw [findOp_setPhase_same, hfind]; rfl
    exact (dispatchBodyAux_val_eq p _ _).2.2.2.2 op.id { op with phase := terminal } hset htermWB
  | validating =>
    let s1 : State τ :=
      { s with
        ops := setPhase s.ops op.id terminal
        bodyUsed := s.bodyUsed - 1
        bodyByTenant := decTenant s.bodyByTenant op.tenant
        valUsed := s.valUsed - 1
        valByTenant := decTenant s.valByTenant op.tenant }
    have hset : findOp s1.ops op.id = some { op with phase := terminal } := by
      dsimp only [s1]; rw [findOp_setPhase_same, hfind]; rfl
    have h1 : findOp (dispatchVal p s1).ops op.id = some { op with phase := terminal } :=
      (dispatchValAux_body_eq p s1.valQueue.length s1).2.2.2.2 op.id
        { op with phase := terminal } hset htermWV
    exact (dispatchBodyAux_val_eq p (dispatchVal p s1).bodyQueue.length (dispatchVal p s1)).2.2.2.2
      op.id { op with phase := terminal } h1 htermWB
  | succeeded | failed | cancelled | timedOut =>
    rw [hph] at hnonterm; cases hnonterm

/-- Any non-terminal operation can exit in one step via `cancel`. -/
theorem op_can_exit_by_cancel {τ : Type} [DecidableEq τ] {p : Policy} {s : State τ}
    {id : Nat} {op : Op τ} (hfind : findOp s.ops id = some op)
    (hnonterm : op.phase.isTerminal = false) :
    CanReach (Step p)
      (fun t => ∃ op', findOp t.ops id = some op' ∧ op'.phase = .cancelled) s := by
  have hid := (findOp_some_mem hfind).2
  subst hid
  have hallow : Allowed p s (.cancel op.id) := by
    simp only [Allowed, hfind]
    exact hnonterm
  refine CanReach.after ⟨.cancel op.id, hallow, rfl⟩ (CanReach.now ?_)
  refine ⟨{ op with phase := .cancelled }, ?_, rfl⟩
  simp only [apply, hfind]
  exact findOp_exitOp_same p s hfind hnonterm (by decide) (by decide)

/-- Any non-terminal operation can exit in one step via `timeout` once its total
deadline has elapsed. -/
theorem op_can_exit_by_timeout {τ : Type} [DecidableEq τ] {p : Policy} {s : State τ}
    {id : Nat} {op : Op τ} (hfind : findOp s.ops id = some op)
    (hnonterm : op.phase.isTerminal = false) :
    CanReach (Step p)
      (fun t => ∃ op', findOp t.ops id = some op' ∧ op'.phase = .timedOut) s := by
  have hid := (findOp_some_mem hfind).2
  subst hid
  have hallow : Allowed p s (.timeout op.id (op.startedAt + p.deadlineSecs)) := by
    simp only [Allowed, hfind]
    exact ⟨hnonterm, Nat.le_refl _⟩
  refine CanReach.after ⟨.timeout op.id (op.startedAt + p.deadlineSecs), hallow, rfl⟩
    (CanReach.now ?_)
  refine ⟨{ op with phase := .timedOut }, ?_, rfl⟩
  simp only [apply, hfind]
  exact findOp_exitOp_same p s hfind hnonterm (by decide) (by decide)

/-- Count of operations not yet in a terminal phase. -/
private def nonTerminalCount {τ : Type} (ops : List (Op τ)) : Nat :=
  ops.countP (fun op => !op.phase.isTerminal)

private theorem nonTerminalCount_setPhase {τ : Type} {ops : List (Op τ)} {id : Nat} {op : Op τ}
    (ph : Phase) (hnd : (ops.map Op.id).Nodup) (hfind : findOp ops id = some op) :
    nonTerminalCount (setPhase ops id ph) + (if !op.phase.isTerminal then 1 else 0) =
      nonTerminalCount ops + (if !ph.isTerminal then 1 else 0) :=
  countP_setPhase ph (fun o => !o.phase.isTerminal) hnd hfind

private theorem dispatchBodyAux_nonTerminalCount {τ : Type} [DecidableEq τ] (p : Policy)
    (fuel : Nat) (s : State τ) (inv : CoreInv p s) :
    nonTerminalCount (dispatchBodyAux p fuel s).ops = nonTerminalCount s.ops := by
  induction fuel generalizing s with
  | zero => rfl
  | succ k ih =>
    simp only [dispatchBodyAux]
    cases hpick : pickBody p s with
    | none => rfl
    | some op =>
      have hfind := (pickBody_some hpick).2.1
      have hph := (pickBody_some hpick).2.2.1
      rw [ih (grantBodyQueued s op) (grantBodyQueued_coreInv inv hpick)]
      dsimp only [grantBodyQueued]
      have hc := nonTerminalCount_setPhase .collectingBody inv.ids_unique hfind
      rw [hph] at hc; simp only [Phase.isTerminal, Bool.not_false, ↓reduceIte] at hc
      omega

private theorem dispatchValAux_nonTerminalCount {τ : Type} [DecidableEq τ] (p : Policy)
    (fuel : Nat) (s : State τ) (inv : CoreInv p s) :
    nonTerminalCount (dispatchValAux p fuel s).ops = nonTerminalCount s.ops := by
  induction fuel generalizing s with
  | zero => rfl
  | succ k ih =>
    simp only [dispatchValAux]
    cases hpick : pickVal p s with
    | none => rfl
    | some op =>
      have hfind := (pickVal_some hpick).2.1
      have hph := (pickVal_some hpick).2.2.1
      rw [ih (grantValQueued s op) (grantValQueued_coreInv inv hpick)]
      dsimp only [grantValQueued]
      have hc := nonTerminalCount_setPhase .validating inv.ids_unique hfind
      rw [hph] at hc; simp only [Phase.isTerminal, Bool.not_false, ↓reduceIte] at hc
      omega

private theorem cancel_decreases_nonTerminalCount {τ : Type} [DecidableEq τ] {p : Policy}
    {s : State τ} {op : Op τ} (inv : Inv p s) (hfind : findOp s.ops op.id = some op)
    (hnonterm : op.phase.isTerminal = false) :
    nonTerminalCount (apply p s (.cancel op.id)).ops < nonTerminalCount s.ops := by
  have hsetDec : nonTerminalCount (setPhase s.ops op.id .cancelled) + 1 = nonTerminalCount s.ops := by
    have hc := nonTerminalCount_setPhase .cancelled inv.ids_unique hfind
    rw [hnonterm] at hc
    simp only [Phase.isTerminal, Bool.not_false, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hc
    omega
  simp only [apply, hfind, exitOp]
  cases hph : op.phase with
  | waitingBody =>
    dsimp only; omega
  | collectingBody | placing =>
    have hcore := releaseBody_coreInv (terminal := .cancelled) inv.toCoreInv hfind
      (by simp [hph]) (by simp [hph]) (by simp [hph]) (by simp [hph])
      rfl rfl (by decide) (by decide)
    unfold dispatchBody
    rw [dispatchBodyAux_nonTerminalCount p _ _ hcore]
    dsimp only; omega
  | waitingValidation =>
    have hcore := releaseWaitingVal_coreInv (terminal := .cancelled) inv.toCoreInv hfind hph
      rfl rfl (by decide) (by decide)
    unfold dispatchBody
    rw [dispatchBodyAux_nonTerminalCount p _ _ hcore]
    dsimp only; omega
  | validating =>
    let s1 : State τ :=
      { s with
        ops := setPhase s.ops op.id .cancelled
        bodyUsed := s.bodyUsed - 1
        bodyByTenant := decTenant s.bodyByTenant op.tenant
        valUsed := s.valUsed - 1
        valByTenant := decTenant s.valByTenant op.tenant }
    have hcore : CoreInv p s1 :=
      releaseBoth_coreInv (terminal := .cancelled) inv.toCoreInv hfind hph
        rfl rfl (by decide) (by decide)
    have hcore1 : CoreInv p (dispatchVal p s1) := dispatchVal_coreInv p s1 hcore
    change nonTerminalCount (dispatchBody p (dispatchVal p s1)).ops < nonTerminalCount s.ops
    unfold dispatchBody
    rw [dispatchBodyAux_nonTerminalCount p _ (dispatchVal p s1) hcore1]
    unfold dispatchVal
    rw [dispatchValAux_nonTerminalCount p _ s1 hcore]
    dsimp only [s1]; omega
  | succeeded | failed | cancelled | timedOut =>
    rw [hph] at hnonterm; cases hnonterm

private theorem system_can_drain_aux {τ : Type} [DecidableEq τ] {p : Policy} :
    ∀ n (s : State τ), Inv p s → nonTerminalCount s.ops ≤ n →
      CanReach (Step p)
        (fun t => (∀ op ∈ t.ops, op.phase.isTerminal = true) ∧
          t.bodyUsed = 0 ∧ t.valUsed = 0 ∧ t.bodyQueue = [] ∧ t.valQueue = []) s
  | 0, s, inv, hle => by
    have hall : ∀ op ∈ s.ops, op.phase.isTerminal = true := by
      intro op hop
      have hzero : s.ops.countP (fun o => !o.phase.isTerminal) = 0 := Nat.eq_zero_of_le_zero hle
      have hfalse := (List.countP_eq_zero.mp hzero) op hop
      cases hterm : op.phase.isTerminal
      · exfalso; apply hfalse; rw [hterm]; rfl
      · rfl
    obtain ⟨hb, _, hv, _, hbq, hvq⟩ := no_permit_leak_on_exit inv hall
    exact CanReach.now ⟨hall, hb, hv, hbq, hvq⟩
  | n + 1, s, inv, hle => by
    by_cases hzero : nonTerminalCount s.ops = 0
    · exact system_can_drain_aux 0 s inv (Nat.le_of_eq hzero)
    · have hpos : 0 < s.ops.countP (fun o => !o.phase.isTerminal) := Nat.pos_of_ne_zero hzero
      obtain ⟨op, hop, hnt⟩ := List.countP_pos_iff.mp hpos
      have hntFalse : op.phase.isTerminal = false := by
        cases ht : op.phase.isTerminal
        · rfl
        · rw [ht] at hnt; cases hnt
      have hfind := findOp_of_mem_nodup inv.ids_unique hop
      have hallow : Allowed p s (.cancel op.id) := by
        simp only [Allowed, hfind]
        exact hntFalse
      have hstep : Step p s (apply p s (.cancel op.id)) := ⟨.cancel op.id, hallow, rfl⟩
      have inv' := inv.step hstep
      have hlt := cancel_decreases_nonTerminalCount inv hfind hntFalse
      exact CanReach.after hstep (system_can_drain_aux n _ inv' (by omega))

/-- From any reachable state, the admission controller can drain completely so
every operation is terminal, zero permits remain in use, and both queues are
empty. -/
theorem system_can_drain {τ : Type} [DecidableEq τ] {p : Policy} {s : State τ} (inv : Inv p s) :
    CanReach (Step p)
      (fun t => (∀ op ∈ t.ops, op.phase.isTerminal = true) ∧
        t.bodyUsed = 0 ∧ t.valUsed = 0 ∧ t.bodyQueue = [] ∧ t.valQueue = []) s :=
  system_can_drain_aux (nonTerminalCount s.ops) s inv (Nat.le_refl _)

/-! ## Necessity counterexamples

Each sub-namespace weakens one rule of `Hub.Publish.PackAdmission` and exhibits
a concrete `Star` run (proved by `decide`) reaching a bad state that the real
protocol prevents. -/

/-! ### 1. Without a per-tenant body cap -/

namespace NoPerTenantCap

def canAdmitBodyWeak (p : Policy) (s : State Nat) : Bool :=
  decide (s.bodyUsed < p.bodyCap)

def AllowedWeak (p : Policy) (s : State Nat) : Event Nat → Prop
  | .submit id _ _ =>
    findOp s.ops id = none ∧
      ((s.bodyUsed < p.bodyCap ∧ s.bodyQueue = []) ∨ s.bodyQueue.length < p.queueCap)
  | e => Allowed p s e

instance (p : Policy) (s : State Nat) (e : Event Nat) : Decidable (AllowedWeak p s e) := by
  cases e <;> dsimp only [AllowedWeak] <;> infer_instance

def applyWeak (p : Policy) (s : State Nat) : Event Nat → State Nat
  | .submit id tenant now =>
    if canAdmitBodyWeak p s && s.bodyQueue.isEmpty then
      { s with
        ops := s.ops ++ [{ id, tenant, phase := .collectingBody, startedAt := now }]
        bodyUsed := s.bodyUsed + 1
        bodyByTenant := incTenant s.bodyByTenant tenant
        bodyLastGranted := some tenant }
    else
      { s with
        ops := s.ops ++ [{ id, tenant, phase := .waitingBody, startedAt := now }]
        bodyQueue := s.bodyQueue ++ [id] }
  | e => apply p s e

abbrev StepWeak (p : Policy) : State Nat → State Nat → Prop :=
  StepOf (AllowedWeak p) (applyWeak p)

def schedule : List (Event Nat) :=
  [ .submit 1 1 0, .submit 2 1 0, .submit 3 1 0, .submit 4 1 0, .submit 5 2 0 ]

theorem tenant_monopolizes_body_slots :
    ∃ s, Star (StepWeak Policy.production) State.initial s ∧
      s.bodyByTenant 1 = 4 ∧
      (∃ op, findOp s.ops 5 = some op ∧ op.phase = .waitingBody) :=
  ⟨run (applyWeak Policy.production) State.initial schedule,
    star_run (allowed := AllowedWeak Policy.production) (by decide),
    by decide,
    ⟨{ id := 5, tenant := 2, phase := .waitingBody, startedAt := 0 }, by decide, rfl⟩⟩

theorem real_model_admits_second_tenant :
    ∃ op, findOp (run (apply Policy.production) State.initial schedule).ops 5 = some op ∧
      op.phase = .collectingBody :=
  ⟨{ id := 5, tenant := 2, phase := .collectingBody, startedAt := 0 }, by decide, rfl⟩

end NoPerTenantCap

/-! ### 2. Pure FIFO validation dispatch without tenant rotation -/

namespace FifoNoRotation

def pickValFifo (p : Policy) (s : State Nat) : Option (Op Nat) :=
  match s.valQueue.find? (waiterEligibleVal p s) with
  | some id => findOp s.ops id
  | none => none

def dispatchValFifoAux (p : Policy) : Nat → State Nat → State Nat
  | 0, s => s
  | fuel + 1, s =>
    match pickValFifo p s with
    | none => s
    | some op => dispatchValFifoAux p fuel (grantValQueued s op)

def applyFifo (p : Policy) (s : State Nat) : Event Nat → State Nat
  | .finishValidation id =>
    match findOp s.ops id with
    | none => s
    | some op =>
      let s1 :=
        { s with
          ops := setPhase s.ops id .placing
          valUsed := s.valUsed - 1
          valByTenant := decTenant s.valByTenant op.tenant }
      dispatchValFifoAux p s1.valQueue.length s1
  | e => apply p s e

abbrev StepFifo (p : Policy) : State Nat → State Nat → Prop :=
  StepOf (Allowed p) (applyFifo p)

def schedule : List (Event Nat) :=
  [ .submit 1 1 0, .requestValidation 1,
    .submit 2 1 0, .requestValidation 2,
    .submit 3 2 0, .requestValidation 3,
    .finishValidation 1 ]

theorem fifo_repeats_same_tenant :
    ∃ s, Star (StepFifo Policy.production) State.initial s ∧
      (∃ op, findOp s.ops 2 = some op ∧ op.phase = .validating) ∧
      (∃ op, findOp s.ops 3 = some op ∧ op.phase = .waitingValidation) :=
  ⟨run (applyFifo Policy.production) State.initial schedule,
    star_run (allowed := Allowed Policy.production) (by decide),
    ⟨{ id := 2, tenant := 1, phase := .validating, startedAt := 0 }, by decide, rfl⟩,
    ⟨{ id := 3, tenant := 2, phase := .waitingValidation, startedAt := 0 }, by decide, rfl⟩⟩

theorem real_model_rotates_to_second_tenant :
    (∃ op, findOp (run (apply Policy.production) State.initial schedule).ops 3 = some op ∧
      op.phase = .validating) ∧
    (∃ op, findOp (run (apply Policy.production) State.initial schedule).ops 2 = some op ∧
      op.phase = .waitingValidation) :=
  ⟨⟨{ id := 3, tenant := 2, phase := .validating, startedAt := 0 }, by decide, rfl⟩,
   ⟨{ id := 2, tenant := 1, phase := .waitingValidation, startedAt := 0 }, by decide, rfl⟩⟩

end FifoNoRotation

/-! ### 3. Holding the validation permit during placement -/

namespace HoldValidationInPlacement

def applyHoldVal (p : Policy) (s : State Nat) : Event Nat → State Nat
  | .finishValidation id =>
    { s with ops := setPhase s.ops id .placing }
  | e => apply p s e

abbrev StepHoldVal (p : Policy) : State Nat → State Nat → Prop :=
  StepOf (Allowed p) (applyHoldVal p)

def schedule : List (Event Nat) :=
  [ .submit 1 1 0, .requestValidation 1, .finishValidation 1,
    .submit 2 2 0, .requestValidation 2 ]

theorem placement_blocks_validation :
    ∃ s, Star (StepHoldVal Policy.production) State.initial s ∧
      s.valUsed = 1 ∧ countVal s.ops = 0 ∧
      (∃ op, findOp s.ops 2 = some op ∧ op.phase = .waitingValidation) :=
  ⟨run (applyHoldVal Policy.production) State.initial schedule,
    star_run (allowed := Allowed Policy.production) (by decide),
    by decide, by decide,
    ⟨{ id := 2, tenant := 2, phase := .waitingValidation, startedAt := 0 }, by decide, rfl⟩⟩

theorem real_model_admits_second_validation :
    ∃ op, findOp (run (apply Policy.production) State.initial schedule).ops 2 = some op ∧
      op.phase = .validating :=
  ⟨{ id := 2, tenant := 2, phase := .validating, startedAt := 0 }, by decide, rfl⟩

end HoldValidationInPlacement

/-! ### 4. Failing validation without releasing the body permit -/

namespace LeakOnValidationFail

def leakPolicy : Policy :=
  { bodyCap := 1
    bodyPerTenantCap := 1
    valCap := 1
    valPerTenantCap := 1
    queueCap := 2
    deadlineSecs := 120 }

def applyLeak (p : Policy) (s : State Nat) : Event Nat → State Nat
  | .failValidation id =>
    match findOp s.ops id with
    | none => s
    | some op =>
      dispatchVal p
        { s with
          ops := setPhase s.ops id .failed
          valUsed := s.valUsed - 1
          valByTenant := decTenant s.valByTenant op.tenant }
  | e => apply p s e

abbrev StepLeak (p : Policy) : State Nat → State Nat → Prop :=
  StepOf (Allowed p) (applyLeak p)

def schedule : List (Event Nat) :=
  [ .submit 1 1 0, .requestValidation 1, .failValidation 1, .submit 2 2 0 ]

theorem leaked_body_stalls_next_op :
    ∃ s, Star (StepLeak leakPolicy) State.initial s ∧
      s.bodyUsed = 1 ∧ countBody s.ops = 0 ∧
      (∃ op, findOp s.ops 2 = some op ∧ op.phase = .waitingBody) :=
  ⟨run (applyLeak leakPolicy) State.initial schedule,
    star_run (allowed := Allowed leakPolicy) (by decide),
    by decide, by decide,
    ⟨{ id := 2, tenant := 2, phase := .waitingBody, startedAt := 0 }, by decide, rfl⟩⟩

theorem real_model_admits_after_fail :
    ∃ op, findOp (run (apply leakPolicy) State.initial schedule).ops 2 = some op ∧
      op.phase = .collectingBody :=
  ⟨{ id := 2, tenant := 2, phase := .collectingBody, startedAt := 0 }, by decide, rfl⟩

end LeakOnValidationFail

/-! ### 5. Cancelled waiter consuming a freed body permit -/

namespace CancelledWaiterConsumesPermit

def cancelPolicy : Policy :=
  { bodyCap := 1
    bodyPerTenantCap := 1
    valCap := 1
    valPerTenantCap := 1
    queueCap := 2
    deadlineSecs := 120 }

def dispatchBodyUnchecked (p : Policy) (s : State Nat) : State Nat :=
  match s.bodyQueue with
  | [] => s
  | id :: rest =>
    match findOp s.ops id with
    | none => s
    | some op =>
      if canAdmitBody p s op.tenant then
        { s with
          bodyUsed := s.bodyUsed + 1
          bodyByTenant := incTenant s.bodyByTenant op.tenant
          bodyQueue := rest
          bodyLastGranted := some op.tenant }
      else s

def applyBuggy (p : Policy) (s : State Nat) : Event Nat → State Nat
  | .cancel id =>
    match findOp s.ops id with
    | none => s
    | some op =>
      match op.phase with
      | .waitingBody =>
        { s with ops := setPhase s.ops op.id .cancelled }
      | _ => exitOp p s op .cancelled
  | .failBodyOrPlacement id =>
    match findOp s.ops id with
    | none => s
    | some op =>
      dispatchBodyUnchecked p
        { s with
          ops := setPhase s.ops id .failed
          bodyUsed := s.bodyUsed - 1
          bodyByTenant := decTenant s.bodyByTenant op.tenant }
  | e => apply p s e

abbrev StepBuggy (p : Policy) : State Nat → State Nat → Prop :=
  StepOf (Allowed p) (applyBuggy p)

def schedule : List (Event Nat) :=
  [ .submit 1 1 0, .submit 2 2 0, .cancel 2, .failBodyOrPlacement 1, .submit 3 3 0 ]

theorem cancelled_waiter_leaks_permit :
    ∃ s, Star (StepBuggy cancelPolicy) State.initial s ∧
      s.bodyUsed = 1 ∧ countBody s.ops = 0 ∧
      (∃ op, findOp s.ops 3 = some op ∧ op.phase = .waitingBody) :=
  ⟨run (applyBuggy cancelPolicy) State.initial schedule,
    star_run (allowed := Allowed cancelPolicy) (by decide),
    by decide, by decide,
    ⟨{ id := 3, tenant := 3, phase := .waitingBody, startedAt := 0 }, by decide, rfl⟩⟩

theorem real_model_admits_third_op :
    ∃ op, findOp (run (apply cancelPolicy) State.initial schedule).ops 3 = some op ∧
      op.phase = .collectingBody :=
  ⟨{ id := 3, tenant := 3, phase := .collectingBody, startedAt := 0 }, by decide, rfl⟩

end CancelledWaiterConsumesPermit

/-! ### 6. Dropping the wait-queue cap check -/

namespace UnboundedQueue

def queuePolicy : Policy :=
  { bodyCap := 1
    bodyPerTenantCap := 1
    valCap := 1
    valPerTenantCap := 1
    queueCap := 1
    deadlineSecs := 120 }

def AllowedUnbounded (p : Policy) (s : State Nat) : Event Nat → Prop
  | .submit id _ _ => findOp s.ops id = none
  | e => Allowed p s e

instance (p : Policy) (s : State Nat) (e : Event Nat) : Decidable (AllowedUnbounded p s e) := by
  cases e <;> dsimp only [AllowedUnbounded] <;> infer_instance

abbrev StepUnbounded (p : Policy) : State Nat → State Nat → Prop :=
  StepOf (AllowedUnbounded p) (apply p)

def prefixSchedule : List (Event Nat) :=
  [ .submit 1 1 0, .submit 2 2 0 ]

theorem queue_exceeds_bound :
    ∃ s, Star (StepUnbounded queuePolicy) State.initial s ∧
      queuePolicy.queueCap < s.bodyQueue.length :=
  ⟨run (apply queuePolicy) State.initial (prefixSchedule ++ [.submit 3 3 0]),
    star_run (allowed := AllowedUnbounded queuePolicy) (by decide),
    by decide⟩

theorem real_model_refuses_beyond_bound :
    ¬ Allowed queuePolicy (run (apply queuePolicy) State.initial prefixSchedule) (.submit 3 3 0) := by
  decide

end UnboundedQueue

end Hub.Publish.PackAdmission
