import Hub.Upload.Cleanup

/-!
# The upload journal

Every direct upload has a durable journal: a Durable Object addressed by the
deployment, the principal, and the client's operation identifier (a journal
row in the standalone native runtime). It is a single-writer store, so each
operation below is one atomic turn. This module specifies what the journal
keeps and what each turn checks.

```text
admission/v1        the admission (here: its expiry)
complete/v1         the frozen Complete request: the ordered part manifest
abort/v1            the abort request
effect/v1/<op>      one ledger entry per staging effect
part/v1/<n>         one grant per part number, with the reported tag
clock-floor/v1      the largest clock reading a turn has used
cleanup-at/v1       the cleanup alarm's deadline
```

## The effect ledger

An entry is created by `begin` with an attempt nonce, and ended by `finish`
with the receipt, naming the same nonce:

```text
absent --begin--> pending(nonce) --finish--> terminal(receipt)
```

* `begin` on a terminal entry answers with the receipt and changes nothing.
* A **mutation** with a pending attempt never begins again
  (`pending_mutation_refused`): its outcome is unknown, and a second request
  could be overtaken by the first. It is ended only by `finish`, which
  records what the provider reported or what a settlement observed.
  Consequently a mutation is attempted at most once (`mutation_once`).
* An **immutable read** (verification of the closed staging object) may take
  a new attempt while one is pending; only the latest nonce can finish.
* One mutation at a time: a mutation begins only while no other mutation of
  this upload is pending (`Inv.busyIs`), so two requests against the staging
  object are never outstanding together.

## The markers

`freeze`, `retainAbort`, and `markSettled` are first-writer-wins: the first
value stays, an equal replay is accepted, a different value is refused.

* After `retainAbort`, no completion-side mutation begins and `freeze` is
  refused; an abort-side mutation begins only after it. The two pipelines
  therefore never both have a mutation outstanding.
* `markSettled true` (committed) is refused beside an abort marker and needs
  the frozen Complete request; `markSettled false` (aborted) needs the abort
  marker; `retainAbort` is refused once the journal is settled as committed.
  So the journal records at most one outcome, and it is consistent with its
  markers (`one_outcome`).
* `markSettled` is refused while a mutation is pending, and no mutation
  begins afterwards (`settled_quiet`). A settled journal is exactly the kind
  `Hub.Upload.Cleanup` may delete.

## Parts

A part number is granted once, for one checksum and length. Granting it
again for the same content is accepted, so a client may retry the same part;
different content is refused (`part_content_fixed`). A report records the tag
the client observed, first-writer-wins. Both are refused once the Complete
request is frozen. `freeze` is accepted only for a manifest that lists, in
part order from 1, exactly the tags reported (`freeze_needs_reports`). The
manifest is what the client claims; `Hub.Upload.Complete` trusts only the
verification of the closed object.

## The turn clock

A journal reads its own clock once per turn and never lets time go
backwards: a reading at or above the persisted floor is used and becomes the
floor; a reading below it by at most `clockClamp` is replaced by the floor;
a larger regression refuses the turn (`resolveTurnClock`). The time a turn
uses is therefore never below the floor (`resolve_not_below_floor`,
`floor_monotone`).

## Theorems

* `resolve_not_below_floor`, `resolve_forward`, `resolve_clamps`,
  `resolve_refuses`: the turn clock never goes backwards, clamps a small
  regression, and refuses a large one.
* `check_iff`, `run_reaches`: the executable check accepts exactly the allowed
  turns, and a replay takes only turns of the journal.
* `Inv.init`, `Inv.begin_`, `Inv.finish`, `Inv.step`, `Inv.reach`: the invariant
  holds in every reachable state.
* `pending_mutation_refused`: a mutation whose attempt is pending cannot begin again.
* `mutation_once`: a mutation is attempted at most once.
* `one_outcome`: the settled marker is consistent with the other markers, so at
  most one outcome is recorded.
* `settled_quiet`: a settled journal has no pending mutation.
* `part_content_fixed`: a granted part's checksum and length never change.
* `freeze_needs_reports`: a manifest is frozen only if it matches the reported tags.
* `floor_monotone`: the clock floor never decreases.
-/

namespace Hub.Upload.Journal

/-! ## The turn clock -/

/-- The time a turn uses, and whether to persist it as the new floor; or
nothing, when the clock has regressed too far. -/
def resolveTurnClock (tm : Timing) (floor : Option Nat) (now : Nat) : Option (Nat × Bool) :=
  match floor with
  | none => some (now, true)
  | some floor =>
    if floor < now then some (now, true)
    else if now = floor then some (floor, false)
    else if floor - now ≤ tm.clockClamp then some (floor, false)
    else none

/-- The time a turn uses is never below the floor. -/
theorem resolve_not_below_floor {tm : Timing} {floor now effective : Nat} {persist : Bool}
    (resolved : resolveTurnClock tm (some floor) now = some (effective, persist)) :
    floor ≤ effective ∧ now ≤ effective := by
  simp only [resolveTurnClock] at resolved
  by_cases ahead : floor < now
  · simp [ahead] at resolved
    omega
  · by_cases same : now = floor
    · subst same
      simp at resolved
      omega
    · by_cases small : floor - now ≤ tm.clockClamp
      · simp [ahead, same, small] at resolved
        omega
      · simp [ahead, same, small] at resolved

/-- A reading above the floor is used as it is and becomes the floor. -/
theorem resolve_forward (tm : Timing) {floor now : Nat} (ahead : floor < now) :
    resolveTurnClock tm (some floor) now = some (now, true) := by
  simp [resolveTurnClock, ahead]

/-- A reading below the floor by at most the clamp is replaced by the
floor. -/
theorem resolve_clamps (tm : Timing) {floor now : Nat} (behind : now < floor)
    (small : floor - now ≤ tm.clockClamp) :
    resolveTurnClock tm (some floor) now = some (floor, false) := by
  have notAhead : ¬floor < now := by omega
  have differs : now ≠ floor := by omega
  simp [resolveTurnClock, notAhead, differs, small]

/-- A reading below the floor by more than the clamp refuses the turn. -/
theorem resolve_refuses (tm : Timing) {floor now : Nat} (far : tm.clockClamp < floor - now) :
    resolveTurnClock tm (some floor) now = none := by
  have notAhead : ¬floor < now := by omega
  have differs : now ≠ floor := by omega
  have large : ¬floor - now ≤ tm.clockClamp := by omega
  simp [resolveTurnClock, notAhead, differs, large]

/-! ## State -/

/-- One ledger entry. -/
structure Entry where
  /-- Whether the effect is an immutable read. -/
  read : Bool
  /-- The nonce of the attempt whose outcome is not recorded. -/
  pending : Option Nat
  /-- The recorded receipt. -/
  terminal : Option Nat
  /-- How many attempts were begun. -/
  attempts : Nat
  deriving DecidableEq, Repr

/-- Which pipeline an effect belongs to. -/
inductive Side where
  /-- Creating, closing, or verifying staging on the way to commit. -/
  | completion
  /-- Removing staging. -/
  | abort
  deriving DecidableEq, Repr

/-- One part grant. -/
structure Part where
  /-- The checksum the part was granted for. -/
  checksum : Nat
  /-- The length the part was granted for. -/
  length : Nat
  /-- The tag the client reported. -/
  observed : Option Nat
  deriving DecidableEq, Repr

/-- The journal's storage. -/
structure State where
  /-- `admission/v1`: the admission's expiry. -/
  admitted : Option Nat
  /-- `complete/v1`: the frozen manifest, the reported tags in part order. -/
  complete : Option (List Nat)
  /-- `abort/v1`: the abort request. -/
  abort : Option Nat
  /-- The settled marker: `true` for committed, `false` for aborted. -/
  outcome : Option Bool
  /-- `effect/v1/<op>`: the ledger. -/
  effects : Map Nat Entry
  /-- The mutation whose attempt is pending, if any. -/
  busy : Option Nat
  /-- `part/v1/<n>`: the grants. -/
  parts : Map Nat Part
  /-- `clock-floor/v1`. -/
  clockFloor : Option Nat
  /-- `cleanup-at/v1`. -/
  cleanupAt : Option Nat

/-- An empty journal. -/
def State.init : State :=
  { admitted := none, complete := none, abort := none, outcome := none, effects := Map.empty,
    busy := none, parts := Map.empty, clockFloor := none, cleanupAt := none }

/-- One operation. -/
inductive Op where
  /-- Retain the admission. -/
  | admit (expiresAt : Nat)
  /-- Begin an attempt of an effect. -/
  | «begin» (op : Nat) (read : Bool) (side : Side) (nonce : Nat)
  /-- Record the receipt of the pending attempt. -/
  | finish (op nonce receipt : Nat)
  /-- Grant a part for a checksum and length. -/
  | register (part checksum length : Nat)
  /-- Record the tag the client observed for a part. -/
  | report (part etag : Nat)
  /-- Freeze the Complete request with its manifest. -/
  | freeze (manifest : List Nat)
  /-- Retain the abort request. -/
  | retainAbort (request : Nat)
  /-- Retain the settled marker. -/
  | markSettled (committed : Bool)
  deriving DecidableEq, Repr

/-- One turn: an operation and the journal's clock reading. -/
structure Turn where
  /-- The journal's clock. -/
  now : Nat
  /-- The operation. -/
  op : Op
  deriving DecidableEq, Repr

/-- Why a turn is refused. -/
inductive Refusal where
  /-- The clock went backwards by more than the clamp. -/
  | clockRegressed
  /-- No admission is retained. -/
  | admissionAbsent
  /-- A different admission is retained. -/
  | admissionChanged
  /-- The effect was begun as a different kind. -/
  | originalDiffers
  /-- The mutation has a pending attempt; its outcome is unknown. -/
  | outcomeUnknown
  /-- Another mutation has a pending attempt. -/
  | effectBusy
  /-- The journal is settled. -/
  | alreadySettled
  /-- The effect's pipeline is closed: an abort marker blocks completion, and
  removal needs one. -/
  | sideClosed
  /-- No attempt with that nonce is pending. -/
  | attemptDiffers
  /-- The Complete request is frozen. -/
  | frozen
  /-- An abort marker is retained. -/
  | abortRetained
  /-- The part was granted for different content. -/
  | contentChanged
  /-- The part was not granted. -/
  | noGrant
  /-- A different tag was reported. -/
  | reportChanged
  /-- The manifest does not match the reported tags. -/
  | manifestMismatch
  /-- A different Complete request is frozen. -/
  | completeChanged
  /-- A different abort request is retained. -/
  | abortChanged
  /-- The journal is settled as committed. -/
  | alreadyCompleted
  /-- A different outcome is settled. -/
  | outcomeChanged
  /-- The markers do not support the outcome. -/
  | markerMismatch
  deriving DecidableEq, Repr

/-! ## Guards -/

/-- Whether the manifest lists the reported tags, in part order from
`first`. -/
def manifestMatches (parts : Map Nat Part) (first : Nat) : List Nat → Bool
  | [] => true
  | etag :: rest =>
    (match parts first with
      | some part => decide (part.observed = some etag)
      | none => false) && manifestMatches parts (first + 1) rest

/-- Whether an attempt of `op` would only replay its receipt. -/
def State.answered (s : State) (op : Nat) : Bool :=
  match s.effects op with
  | some entry => entry.terminal.isSome
  | none => false

/-- The conditions of an operation with the reason each one fails, in the
order they are reported. Every operation but `admit` first needs the
admission. -/
def conditions (s : State) : Op → List (Bool × Refusal)
  | .admit expiresAt =>
    [(decide (s.admitted = none ∨ s.admitted = some expiresAt), .admissionChanged)]
  | .begin op read side _ =>
    [(s.admitted.isSome, .admissionAbsent),
     (decide (∀ entry, s.effects op = some entry → entry.read = read), .originalDiffers),
     (s.answered op || read ||
        decide (∀ entry, s.effects op = some entry → entry.pending = none), .outcomeUnknown),
     (s.answered op || read || s.busy.isNone, .effectBusy),
     (s.answered op || read || s.outcome.isNone, .alreadySettled),
     (s.answered op || read ||
        (match side with
          | .completion => s.abort.isNone
          | .abort => s.abort.isSome), .sideClosed)]
  | .finish op nonce _ =>
    [(s.admitted.isSome, .admissionAbsent),
     (decide (∃ entry, s.effects op = some entry ∧ entry.pending = some nonce), .attemptDiffers)]
  | .register part checksum length =>
    [(s.admitted.isSome, .admissionAbsent), (s.complete.isNone, .frozen),
     (s.abort.isNone, .abortRetained),
     (decide (∀ granted, s.parts part = some granted →
        granted.checksum = checksum ∧ granted.length = length), .contentChanged)]
  | .report part etag =>
    [(s.admitted.isSome, .admissionAbsent), (s.complete.isNone, .frozen),
     ((s.parts part).isSome, .noGrant),
     (decide (∀ granted, s.parts part = some granted →
        granted.observed = none ∨ granted.observed = some etag), .reportChanged)]
  | .freeze manifest =>
    [(s.admitted.isSome, .admissionAbsent), (s.abort.isNone, .abortRetained),
     (decide (s.complete = none ∨ s.complete = some manifest), .completeChanged),
     (manifestMatches s.parts 1 manifest, .manifestMismatch)]
  | .retainAbort request =>
    [(s.admitted.isSome, .admissionAbsent), (decide (s.outcome ≠ some true), .alreadyCompleted),
     (decide (s.abort = none ∨ s.abort = some request), .abortChanged)]
  | .markSettled committed =>
    [(s.admitted.isSome, .admissionAbsent), (s.busy.isNone, .effectBusy),
     (decide (s.outcome = none ∨ s.outcome = some committed), .outcomeChanged),
     (if committed then s.abort.isNone && s.complete.isSome else s.abort.isSome,
        .markerMismatch)]

/-- Whether an entry, if present, has the given kind is decidable. -/
instance (s : State) (op : Nat) (read : Bool) :
    Decidable (∀ entry, s.effects op = some entry → entry.read = read) := by
  cases h : s.effects op with
  | none => exact isTrue (fun _ hne => nomatch hne)
  | some e =>
    exact decidable_of_iff (e.read = read)
      ⟨fun same entry held => by cases held; exact same, fun all => all e rfl⟩

/-- Whether a turn is allowed: the clock has not regressed too far, and
every condition of the operation holds. -/
def Allowed (tm : Timing) (s : State) (turn : Turn) : Prop :=
  (resolveTurnClock tm s.clockFloor turn.now).isSome = true ∧
    ∀ c ∈ conditions s turn.op, c.1 = true

/-! ## Effects -/

/-- The journal after an operation, at the time the turn uses. -/
def applyOp (tm : Timing) (effective : Nat) (s : State) : Op → State
  | .admit expiresAt =>
    { s with
      admitted := some expiresAt
      cleanupAt := if s.admitted.isNone then some (abandonedCleanupAt tm expiresAt)
        else s.cleanupAt }
  | .begin op read _ nonce =>
    { s with
      effects :=
        if s.answered op then s.effects
        else s.effects.set op
          ⟨read, some nonce, none, (match s.effects op with
            | some entry => entry.attempts
            | none => 0) + 1⟩
      busy := if s.answered op || read then s.busy else some op }
  | .finish op _ receipt =>
    { s with
      effects :=
        match s.effects op with
        | some entry => s.effects.set op { entry with pending := none, terminal := some receipt }
        | none => s.effects
      busy := if s.busy = some op then none else s.busy }
  | .register part checksum length =>
    { s with
      parts := match s.parts part with
        | some _ => s.parts
        | none => s.parts.set part ⟨checksum, length, none⟩ }
  | .report part etag =>
    { s with
      parts := match s.parts part with
        | some granted => s.parts.set part { granted with observed := some etag }
        | none => s.parts }
  | .freeze manifest => { s with complete := some (s.complete.getD manifest) }
  | .retainAbort request =>
    { s with
      abort := some (s.abort.getD request)
      cleanupAt :=
        if s.abort.isNone then some (abortCleanupAt tm (s.admitted.getD 0) effective)
        else s.cleanupAt }
  | .markSettled committed =>
    { s with
      outcome := some (s.outcome.getD committed)
      cleanupAt :=
        if s.outcome.isNone then some (terminalCleanupAt tm effective) else s.cleanupAt }

/-- The time a turn uses. -/
def effectiveNow (tm : Timing) (s : State) (now : Nat) : Nat :=
  match resolveTurnClock tm s.clockFloor now with
  | some (effective, _) => effective
  | none => now

/-- The journal after a turn: the operation's effect, and the clock floor
raised to the time the turn used. -/
def apply (tm : Timing) (s : State) (turn : Turn) : State :=
  { applyOp tm (effectiveNow tm s turn.now) s turn.op with
    clockFloor := some (effectiveNow tm s turn.now) }

/-- One turn of the journal. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ turn, Allowed tm s turn ∧ t = apply tm s turn

/-! ## The executable check -/

/-- Decides `Allowed`, with the reason for a refusal. -/
def check (tm : Timing) (s : State) (turn : Turn) : Except Refusal Unit :=
  if (resolveTurnClock tm s.clockFloor turn.now).isSome then firstFailure (conditions s turn.op)
  else .error .clockRegressed

/-- The check accepts exactly the allowed turns. -/
theorem check_iff (tm : Timing) (s : State) (turn : Turn) :
    check tm s turn = .ok () ↔ Allowed tm s turn := by
  unfold check Allowed
  cases (resolveTurnClock tm s.clockFloor turn.now).isSome <;> simp [firstFailure_ok]

/-- Runs turns in order. A refused turn changes nothing and the run
continues. -/
def run (tm : Timing) (s : State) : List Turn → List (Except Refusal Unit) × State
  | [] => ([], s)
  | turn :: rest =>
    match check tm s turn with
    | .ok () =>
      let out := run tm (apply tm s turn) rest
      (.ok () :: out.1, out.2)
    | .error why =>
      let out := run tm s rest
      (.error why :: out.1, out.2)

/-- A replay takes only turns of the journal. -/
theorem run_reaches (tm : Timing) (s : State) (turns : List Turn) :
    Star (Step tm) s (run tm s turns).2 := by
  induction turns generalizing s with
  | nil => exact .refl s
  | cons turn rest ih =>
    simp only [run]
    cases verdict : check tm s turn with
    | error why => exact ih s
    | ok u =>
      cases u
      exact .head ⟨turn, (check_iff tm s turn).mp verdict, rfl⟩ (ih _)

/-! ## The invariant -/

/-- What holds of a journal in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- An entry is pending or terminal, never both and never neither. -/
  pendingOrTerminal : ∀ op entry, s.effects op = some entry →
    (entry.pending.isSome = true ∧ entry.terminal = none) ∨
      (entry.pending = none ∧ entry.terminal.isSome = true)
  /-- A mutation was attempted at most once. -/
  once : ∀ op entry, s.effects op = some entry → entry.read = false → entry.attempts ≤ 1
  /-- A mutation with a pending attempt is the one recorded as busy. -/
  busyIs : ∀ op entry, s.effects op = some entry → entry.read = false →
    entry.pending.isSome = true → s.busy = some op
  /-- Settled as committed: no abort marker and a frozen request. -/
  committedOk : s.outcome = some true → s.abort = none ∧ s.complete.isSome = true
  /-- Settled as aborted: an abort marker. -/
  abortedOk : s.outcome = some false → s.abort.isSome = true
  /-- A settled journal has no busy mutation. -/
  settledIdle : s.outcome.isSome = true → s.busy = none

namespace Inv

variable {tm : Timing} {s : State}

/-- An empty journal satisfies the invariant. -/
theorem init : Inv .init where
  pendingOrTerminal := fun _ _ h => nomatch h
  once := fun _ _ h => nomatch h
  busyIs := fun _ _ h => nomatch h
  committedOk := fun h => nomatch h
  abortedOk := fun h => nomatch h
  settledIdle := fun h => nomatch h

/-- Beginning an attempt keeps the invariant. -/
theorem begin_ (inv : Inv s) {op : Nat} {read : Bool} {side : Side} {nonce : Nat} (effective : Nat)
    (allowed : ∀ c ∈ conditions s (.begin op read side nonce), c.1 = true) :
    Inv (applyOp tm effective s (.begin op read side nonce)) := by
  simp only [conditions, List.forall_mem_cons, List.not_mem_nil, false_imp_iff, implies_true,
    and_true, Bool.or_eq_true, decide_eq_true_eq] at allowed
  obtain ⟨_, original, unknown, busy, settled, _⟩ := allowed
  cases answered : s.answered op with
  | true =>
    simpa [applyOp, answered] using inv
  | false =>
    simp only [answered, Bool.false_eq_true, false_or] at unknown busy settled
    have fresh : read = false → s.effects op = none ∧ s.busy = none ∧ s.outcome = none := by
      intro mutation
      simp only [mutation, Bool.false_eq_true, false_or, Option.isNone_iff_eq_none] at unknown busy settled
      refine ⟨?_, busy, settled⟩
      cases held : s.effects op with
      | none => rfl
      | some entry =>
        rcases inv.pendingOrTerminal op entry held with ⟨pending, _⟩ | ⟨_, terminal⟩
        · rw [unknown entry held] at pending
          cases pending
        · simp [State.answered, held, terminal] at answered
    simp only [applyOp, answered, Bool.false_or, Bool.false_eq_true, ↓reduceIte]
    exact
      { pendingOrTerminal := fun op' entry held => by
          simp only [Map.set] at held
          split at held
          · cases held
            exact .inl ⟨rfl, rfl⟩
          · exact inv.pendingOrTerminal op' entry held
        once := fun op' entry held mutation => by
          simp only [Map.set] at held
          split at held
          · cases held
            simp only at mutation
            simp [(fresh mutation).1]
          · exact inv.once op' entry held mutation
        busyIs := fun op' entry held mutation pending => by
          simp only [Map.set] at held
          split at held
          · rename_i same
            cases held
            simp only at mutation
            simp [mutation, same]
          · have before := inv.busyIs op' entry held mutation pending
            cases read with
            | true => simpa using before
            | false =>
              rw [(fresh rfl).2.1] at before
              cases before
        committedOk := inv.committedOk
        abortedOk := inv.abortedOk
        settledIdle := fun marked => by
          have idle := inv.settledIdle marked
          cases read with
          | true => simpa using idle
          | false =>
            have open_ := (fresh rfl).2.2
            simp only [] at marked
            rw [open_] at marked
            cases marked }

/-- Recording a receipt keeps the invariant. -/
theorem finish (inv : Inv s) {op nonce receipt : Nat} (effective : Nat) :
    Inv (applyOp tm effective s (.finish op nonce receipt)) := by
  simp only [applyOp]
  cases held : s.effects op with
  | none =>
    exact
      { pendingOrTerminal := inv.pendingOrTerminal
        once := inv.once
        busyIs := fun op' entry held' mutation pending => by
          have before := inv.busyIs op' entry held' mutation pending
          have differs : op' ≠ op := fun same => by
            rw [same, held] at held'
            cases held'
          simp [before, differs]
        committedOk := inv.committedOk
        abortedOk := inv.abortedOk
        settledIdle := fun marked => by simp [inv.settledIdle marked] }
  | some original =>
    exact
      { pendingOrTerminal := fun op' entry held' => by
          simp only [Map.set] at held'
          split at held'
          · cases held'
            exact .inr ⟨rfl, rfl⟩
          · exact inv.pendingOrTerminal op' entry held'
        once := fun op' entry held' mutation => by
          simp only [Map.set] at held'
          split at held'
          · rename_i same
            cases held'
            exact inv.once op original held mutation
          · exact inv.once op' entry held' mutation
        busyIs := fun op' entry held' mutation pending => by
          simp only [Map.set] at held'
          split at held'
          · cases held'
            cases pending
          · rename_i differs
            have before := inv.busyIs op' entry held' mutation pending
            simp [before, differs]
        committedOk := inv.committedOk
        abortedOk := inv.abortedOk
        settledIdle := fun marked => by simp [inv.settledIdle marked] }

/-- Every turn keeps the invariant. -/
theorem step {t : State} (inv : Inv s) (h : Step tm s t) : Inv t := by
  obtain ⟨⟨now, op⟩, ⟨_, allowed⟩, rfl⟩ := h
  have lift : ∀ {u : State}, Inv u → Inv { u with clockFloor := some (effectiveNow tm s now) } :=
    fun inv' => ⟨inv'.pendingOrTerminal, inv'.once, inv'.busyIs, inv'.committedOk,
      inv'.abortedOk, inv'.settledIdle⟩
  refine lift ?_
  cases op with
  | admit expiresAt =>
    exact ⟨inv.pendingOrTerminal, inv.once, inv.busyIs, inv.committedOk, inv.abortedOk,
      inv.settledIdle⟩
  | «begin» op read side nonce => exact inv.begin_ _ allowed
  | finish op nonce receipt => exact inv.finish _
  | register part checksum length =>
    exact ⟨inv.pendingOrTerminal, inv.once, inv.busyIs, inv.committedOk, inv.abortedOk,
      inv.settledIdle⟩
  | report part etag =>
    exact ⟨inv.pendingOrTerminal, inv.once, inv.busyIs, inv.committedOk, inv.abortedOk,
      inv.settledIdle⟩
  | freeze manifest =>
    exact ⟨inv.pendingOrTerminal, inv.once, inv.busyIs,
      fun marked => ⟨(inv.committedOk marked).1, rfl⟩, inv.abortedOk, inv.settledIdle⟩
  | retainAbort request =>
    simp only [conditions, List.forall_mem_cons, List.not_mem_nil, false_imp_iff, implies_true,
      and_true, decide_eq_true_eq] at allowed
    exact ⟨inv.pendingOrTerminal, inv.once, inv.busyIs,
      fun marked => absurd marked allowed.2.1, fun _ => rfl, inv.settledIdle⟩
  | markSettled committed =>
    simp only [conditions, List.forall_mem_cons, List.not_mem_nil, false_imp_iff, implies_true,
      and_true, decide_eq_true_eq, Option.isNone_iff_eq_none] at allowed
    obtain ⟨_, idle, first, markers⟩ := allowed
    have settled : s.outcome.getD committed = committed := by
      rcases first with none_ | same <;> simp [*]
    refine ⟨inv.pendingOrTerminal, inv.once, inv.busyIs, fun marked => ?_, fun marked => ?_,
      fun _ => idle⟩
    · simp only [applyOp, Option.some.injEq] at marked ⊢
      rw [settled] at marked
      subst marked
      simpa using markers
    · simp only [applyOp, Option.some.injEq] at marked ⊢
      rw [settled] at marked
      subst marked
      simpa using markers

/-- The invariant holds in every reachable state. -/
theorem reach (run : Star (Step tm) .init s) : Inv s :=
  Star.invariant (fun _ _ inv h => inv.step h) run Inv.init

end Inv

/-! ## What the journal guarantees -/

variable {tm : Timing} {s : State}

/-- A mutation whose attempt is pending cannot begin again, under any nonce
and at any time: its outcome is unknown until `finish` records it. -/
theorem pending_mutation_refused {op : Nat} {entry : Entry} (held : s.effects op = some entry)
    (pending : entry.pending.isSome = true) (unanswered : entry.terminal = none)
    (now nonce : Nat) (side : Side) : ¬Allowed tm s ⟨now, .begin op false side nonce⟩ := by
  rintro ⟨_, allowed⟩
  simp only [conditions, List.forall_mem_cons, List.not_mem_nil, false_imp_iff, implies_true,
    and_true, Bool.or_eq_true, decide_eq_true_eq] at allowed
  have unknown := allowed.2.2.1
  simp only [State.answered, held, unanswered, Option.isSome_none, Bool.false_eq_true,
    false_or] at unknown
  rw [unknown entry rfl] at pending
  cases pending

/-- A mutation is attempted at most once, however often its request is
retried. -/
theorem mutation_once (run : Star (Step tm) .init s) {op : Nat} {entry : Entry}
    (held : s.effects op = some entry) (mutation : entry.read = false) : entry.attempts ≤ 1 :=
  (Inv.reach run).once op entry held mutation

/-- The journal records at most one outcome, consistent with its markers: a
journal settled as committed has no abort marker, and one settled as aborted
has one. -/
theorem one_outcome (run : Star (Step tm) .init s) :
    (s.outcome = some true → s.abort = none) ∧ (s.outcome = some false → s.abort.isSome = true) :=
  ⟨fun marked => ((Inv.reach run).committedOk marked).1, (Inv.reach run).abortedOk⟩

/-- A settled journal has no mutation with a pending attempt. -/
theorem settled_quiet (run : Star (Step tm) .init s) (settled : s.outcome.isSome = true)
    {op : Nat} {entry : Entry} (held : s.effects op = some entry) (mutation : entry.read = false) :
    entry.pending = none := by
  have inv := Inv.reach run
  cases pending : entry.pending with
  | none => rfl
  | some nonce =>
    have busy := inv.busyIs op entry held mutation (by simp [pending])
    rw [inv.settledIdle settled] at busy
    cases busy

/-- A granted part's checksum and length never change: a retry of the same
content is accepted and anything else is refused. -/
theorem part_content_fixed {t : State} (h : Step tm s t) {part : Nat} {granted : Part}
    (held : s.parts part = some granted) :
    ∃ after, t.parts part = some after ∧ after.checksum = granted.checksum ∧
      after.length = granted.length := by
  obtain ⟨⟨now, op⟩, _, rfl⟩ := h
  cases op with
  | register part' checksum length =>
    simp only [apply, applyOp]
    cases existing : s.parts part' with
    | some _ => exact ⟨granted, held, rfl, rfl⟩
    | none =>
      have differs : part ≠ part' := fun same => by
        rw [same, existing] at held
        cases held
      exact ⟨granted, by simp [Map.set, differs, held], rfl, rfl⟩
  | report part' etag =>
    simp only [apply, applyOp]
    cases existing : s.parts part' with
    | none => exact ⟨granted, held, rfl, rfl⟩
    | some other =>
      by_cases same : part = part'
      · subst same
        rw [held] at existing
        cases existing
        exact ⟨{ granted with observed := some etag }, by simp [Map.set], rfl, rfl⟩
      · exact ⟨granted, by simp [Map.set, same, held], rfl, rfl⟩
  | admit expiresAt => exact ⟨granted, held, rfl, rfl⟩
  | «begin» op read side nonce => exact ⟨granted, held, rfl, rfl⟩
  | finish op nonce receipt => exact ⟨granted, held, rfl, rfl⟩
  | freeze manifest => exact ⟨granted, held, rfl, rfl⟩
  | retainAbort request => exact ⟨granted, held, rfl, rfl⟩
  | markSettled committed => exact ⟨granted, held, rfl, rfl⟩

/-- A manifest is frozen only if it lists, in part order, exactly the tags
the client reported. -/
theorem freeze_needs_reports {now : Nat} {manifest : List Nat}
    (allowed : Allowed tm s ⟨now, .freeze manifest⟩) :
    manifestMatches s.parts 1 manifest = true := by
  obtain ⟨_, allowed⟩ := allowed
  simp only [conditions, List.forall_mem_cons, List.not_mem_nil, false_imp_iff, implies_true,
    and_true] at allowed
  exact allowed.2.2.2

/-- The clock floor never decreases. -/
theorem floor_monotone {t : State} (h : Step tm s t) {floor : Nat}
    (before : s.clockFloor = some floor) : ∃ later, t.clockFloor = some later ∧ floor ≤ later := by
  obtain ⟨turn, ⟨clock, _⟩, rfl⟩ := h
  refine ⟨effectiveNow tm s turn.now, rfl, ?_⟩
  unfold effectiveNow
  rw [before] at clock ⊢
  cases resolved : resolveTurnClock tm (some floor) turn.now with
  | none => simp [resolved] at clock
  | some pair =>
    obtain ⟨effective, persist⟩ := pair
    exact (resolve_not_below_floor resolved).1

end Hub.Upload.Journal
