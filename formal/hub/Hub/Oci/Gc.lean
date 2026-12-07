import Hub.Oci.Catalog
import Hub.Sql.Guard

/-!
# The OCI registry: steps

Every step any party can take against one registry: pushers, taggers,
planners, appliers, deletion workers, the provider, and registry deletion.
`Hub.Oci.Catalog` describes the state. `Hub.Oci.Invariant` proves what the
steps preserve and `Hub.Oci.Liveness` that nothing gets stuck.

## Writers

A writer is **catalog-affecting** when its change can make a collection plan
wrong: it adds a root, catalogues a row, takes a claim, changes the grace, or
enables a route. Every such writer runs its change in one transaction with
`UPDATE oci_registry_state SET mutation_epoch = mutation_epoch + 1 WHERE
gc_run_id IS NULL AND purge_operation_id IS NULL`, expecting one row. It is
refused while a run holds the lock or a deletion holds the fence, and a plan
captured before it can no longer apply.

Every other writer is **quiet**: it neither compares nor advances the state
row. That is allowed only for a step that cannot make any applicable plan
inapplicable and cannot endanger any kept object, and
`Hub.Oci.quiet_keeps_applicable` proves it of each one here:
removing a root, releasing a claim, object writes, and the deletion workers'
own steps. There is no third class. `Hub.Oci.Writers` lists the Hub's real
writers and assigns each to one of the two.

## Push

1. `claim`: take the right to materialize a digest that is not catalogued.
   Refused under the lock, so a push never adopts a digest that a run is
   deleting; it waits for the run or fails.
2. `put`: write the canonical object and record the upload version the
   provider returned. The holder always writes. It never adopts bytes it
   finds at the key, because a delete request for those bytes may still be
   in flight.
3. `catalog`: insert the blob row. Only the claim holder can, only for
   placements it wrote under this claim, and only if every child the manifest
   names is catalogued, active, and present on the same placements. The row
   names at least one placement: a collection run removes a row by deleting
   its objects, so a row on no placement could never be removed
   (`Hub.Oci.unplaced_row_is_restored`). The claim is released in the same
   transaction.

The upload session that drives these steps, its staging objects, its quota,
and its completion lease are `Hub.Oci.Upload`.

## Roots and grace

`addRoot` clears `unreferenced_since` in its own transaction. `dropRoot`
sets it, in its own transaction, when it removes the last root. Nothing else
writes the column. A planner never stamps a row it found unstamped: there is
no such row (`Inv.unrooted_stamped`).

## Garbage collection

```text
 plan ----------> planned --apply--> applying --finalize--> complete
 planBlocked --> failed      |
                             +--abort | expire--> aborted
```

* `plan` stores the candidates, the epoch, and one action per candidate and
  placement with the upload version observed there.
* `apply` is one transaction. It compares the epoch, takes the lock, checks
  every candidate again (`collectable`), tombstones the candidates, stamps
  them, and advances the epoch. A retiring apply also requires that no
  enabled route serves the registry and removes the candidates' catalog-owned
  roots.
* `dispatch` records a delete request and moves the row to `deleting`, in one
  transaction, before the request is sent. A manifest goes before its
  children: a child's request is recorded only when every catalogued manifest
  that names it is already `deleting`.
* `providerDelete` is the provider acting on a recorded request, at any time
  after it was recorded. The delete is conditional on the upload version
  (`Hub.Oci.Actions.conditional_delete_exact`); `Hub.Oci.Actions` covers providers
  with no conditional delete.
* `confirm` records that the provider reported the object deleted or absent.
* `giveUp` records an action dead: out of attempts, or abandoned.
* `repair` records a delete request for an object that the catalog does not
  know: no row and no claim for its digest. It is the one way an object with
  no catalog row is removed, and it cannot touch a pushed object, because a
  push writes its object under a claim and so at a later upload version.
* `finalize` requires every action terminal. It removes every `deleting` row,
  makes every `tombstoned` row active again, records which candidates were
  removed, restored, and leaked, releases the lock, and advances the epoch.

An `applying` run therefore always has an exit, and the lock is owned by a
run that can always finish.

## What backs each guard

`guards` lists every guard of every transaction-shaped step with what holds
it true until commit; `guards_backed` checks that none is an unprotected
snapshot read. The pattern is uniform: a step that reads other tables first
compares the state row (epoch, lock, or fence), and every transaction that
could change what it read compares and advances the same row or is refused
by the lock column on it.

## Theorems

* `State.action_eq`: what looking an action up returns.
* `allowed_iff`: a step is allowed when its guard evaluates true.
* `check_sound`, `check_complete`: the decision accepts exactly the allowed
  steps.
* `replayFrom_reaches`, `replay_reaches`, `trace_reaches`: a replay takes only steps of the
  protocol.
* `guards_backed`: every guard is backed.
-/

namespace Hub.Oci

/-! ## Steps -/

/-- One step of one party. Clock readings are the reading of the party that
takes the step. -/
inductive Event where
  /-- A pusher takes the materialization claim on a digest. -/
  | claim (d : Nat)
  /-- The claim holder writes the canonical object on a placement and records
  the upload version it was given. -/
  | put (d p : Nat)
  /-- A write of the canonical object that nobody records: a request from a
  holder that has since lost its claim or crashed, arriving late. -/
  | latePut (d p : Nat)
  /-- The claim holder inserts the blob row and releases the claim. -/
  | catalog (d : Nat) (children placed : List Nat) (size now : Nat)
  /-- A claim is released without a row: its session was cancelled, failed,
  or lost its lease. -/
  | releaseClaim (d : Nat)
  /-- A writer adds a root: a tag, a release root, a lease, a session. -/
  | addRoot (kind : RootKind) (source d : Nat)
  /-- A writer removes a root. -/
  | dropRoot (kind : RootKind) (source d now : Nat)
  /-- An administrator changes the untagged grace. -/
  | setGrace (seconds : Nat)
  /-- A route serving the registry's OCI paths is enabled or disabled. -/
  | setRoute (enabled : Bool)
  /-- A planner stores a run for review. Each target is a digest, a
  placement, and the upload version observed there. -/
  | plan (r captured : Nat) (candidates : List Nat) (targets : List (Nat × Nat × Nat))
      (retire : Bool) (expires : Nat)
  /-- A planner found a blocker and stores the run already failed. -/
  | planBlocked (r : Nat)
  /-- A reviewer applies a planned run. -/
  | apply (r now : Nat)
  /-- A reviewer or registry deletion cancels a planned run. -/
  | abort (r : Nat)
  /-- A sweeper finds a planned run's review window closed. -/
  | expire (r now : Nat)
  /-- A deletion worker records the delete request of action `i`. -/
  | dispatch (r i : Nat)
  /-- The provider acts on a recorded delete request. -/
  | providerDelete (p d v : Nat)
  /-- A deletion worker records that the provider reported the object of
  action `i` deleted or absent. -/
  | confirm (r i : Nat)
  /-- Action `i` is recorded dead. -/
  | giveUp (r i : Nat)
  /-- The run is finalized. -/
  | finalize (r : Nat)
  /-- An untracked-object repair records a delete request for an object that
  has no catalog row and no claim (`Hub.Oci.Repair`). -/
  | repair (p d v : Nat)
  /-- A registry-deletion operation takes the purge fence. -/
  | fenceTake (op : Nat)
  /-- The operation releases the fence. -/
  | fenceRelease (op : Nat)
  deriving DecidableEq, Repr

/-- The run `r` together with its action at position `i`. -/
def State.action (s : State) (r i : Nat) : Option (Run × Action) :=
  match s.runs r with
  | some run => run.actions[i]?.map fun a => (run, a)
  | none => none

/-- Looking an action up returns the run and the action at that position. -/
theorem State.action_eq {s : State} {r i : Nat} {run : Run} {a : Action} :
    s.action r i = some (run, a) ↔ s.runs r = some run ∧ run.actions[i]? = some a := by
  unfold State.action
  cases hr : s.runs r with
  | none => simp
  | some found =>
    constructor
    · intro h
      cases ha : found.actions[i]? with
      | none => simp [ha] at h
      | some b =>
        simp only [ha, Option.map_some, Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, rfl⟩ := h
        exact ⟨rfl, ha⟩
    · rintro ⟨h1, h2⟩
      cases h1
      simp [h2]

/-! ## The apply-time check of one candidate -/

/-- No root keeps the candidate, except that a retiring run tolerates the
catalog-owned roots it is about to drop. -/
def unrootedFor (s : State) (run : Run) (d : Nat) : Bool :=
  s.roots.all fun root => root.digest != d || (run.retire && root.kind.catalogOwned)

/-- Every catalogued manifest that names the candidate is a candidate too. -/
def parentsIn (s : State) (run : Run) (d : Nat) : Bool :=
  s.parentsAll d fun m _ => run.candidates.contains m

/-- The candidate has been unreferenced for the grace period by the
applier's clock. A retiring run does not wait. -/
def graceOk (s : State) (run : Run) (now : Nat) (row : Blob) : Bool :=
  run.retire ||
    match row.since with
    | some stamped => decide (stamped + s.grace ≤ now)
    | none => false

/-- The run has an action for every placement the candidate is recorded on. -/
def covered (run : Run) (d : Nat) (row : Blob) : Bool :=
  row.placed.all fun p => run.actions.any fun a => a.digest == d && a.placement == p

/-- Whether a candidate may be tombstoned now. Apply evaluates this for every
candidate inside its transaction; a plan is never trusted for it. -/
def collectable (s : State) (run : Run) (now : Nat) (d : Nat) : Bool :=
  match s.blobs d with
  | some row =>
    row.lifecycle == .active && unrootedFor s run d && parentsIn s run d &&
      graceOk s run now row && covered run d row
  | none => false

/-! ## Guards -/

/-- Whether a step may happen. See `guards` for what backs each condition.

* `claim`: unlocked, no claim on the digest, and no row for it.
* `put`: the claim exists. `latePut`: always; it is the provider acting.
* `catalog`: unlocked; the claim exists and records a write on every
  placement named; every child is catalogued, active, and recorded on every
  placement named; and at least one placement is named.
* `releaseClaim`: the claim exists.
* `addRoot`: unlocked; a catalog-owned root names a catalogued digest.
* `dropRoot`: the root exists.
* `setGrace`, `setRoute`, `fenceTake`: unlocked.
* `plan`: unlocked; the run identity is new; the captured epoch is current;
  every target version is one the provider has issued.
* `planBlocked`: the run identity is new.
* `apply`: unlocked; the run is planned, its epoch is current, its window is
  open by the applier's clock, a retiring run finds no enabled route, and
  every candidate is `collectable`.
* `abort`: the run is planned. `expire`: and its window has closed.
* `dispatch`: the run holds the lock; the action is waiting; its row is not
  active; every catalogued manifest naming its digest is `deleting`.
* `providerDelete`: the request was recorded.
* `confirm`: the run holds the lock; the action is sent; the object is
  absent, which is what the provider's answer attests.
* `giveUp`: the run holds the lock; the action is not terminal.
* `finalize`: the run holds the lock; every action is terminal.
* `repair`: the digest has no row and no claim, and the version named is one
  the provider has issued.
* `fenceRelease`: the operation holds the fence. -/
def guard (s : State) : Event → Bool
  | .claim d => s.unlocked && (s.claims d).isNone && (s.blobs d).isNone
  | .put d _ => (s.claims d).isSome
  | .latePut _ _ => true
  | .catalog d children placed _ _ =>
    s.unlocked &&
      match s.claims d with
      | some wrote =>
        placed.all (fun p => wrote.any fun w => w.1 == p) &&
          (children.all fun c =>
            match s.blobs c with
            | some child =>
              child.lifecycle == .active && placed.all fun p => child.placed.contains p
            | none => false) &&
          !placed.isEmpty
      | none => false
  | .releaseClaim d => (s.claims d).isSome
  | .addRoot kind _ d => s.unlocked && (!kind.catalogOwned || (s.blobs d).isSome)
  | .dropRoot kind source d _ => s.roots.contains ⟨kind, source, d⟩
  | .setGrace _ => s.unlocked
  | .setRoute _ => s.unlocked
  | .plan r captured _ targets _ _ =>
    s.unlocked && (s.runs r).isNone && captured == s.epoch &&
      targets.all fun target => decide (target.2.2 < s.nextVersion)
  | .planBlocked r => (s.runs r).isNone
  | .apply r now =>
    s.unlocked &&
      match s.runs r with
      | some run =>
        run.phase == .planned && run.captured == s.epoch && decide (now < run.expires) &&
          !(run.retire && s.routeEnabled) && run.candidates.all (collectable s run now)
      | none => false
  | .abort r =>
    match s.runs r with
    | some run => run.phase == .planned
    | none => false
  | .expire r now =>
    match s.runs r with
    | some run => run.phase == .planned && decide (run.expires ≤ now)
    | none => false
  | .dispatch r i =>
    s.lock == some r &&
      match s.action r i with
      | some (_, a) =>
        a.phase == .waiting &&
          (match s.blobs a.digest with
            | some row => row.lifecycle != .active
            | none => false) &&
          s.parentsAll a.digest fun _ parent => parent.lifecycle == .deleting
      | none => false
  | .providerDelete p d v => s.intents.contains ⟨p, d, v⟩
  | .confirm r i =>
    s.lock == some r &&
      match s.action r i with
      | some (_, a) => a.phase == .sent && (s.store a.placement a.digest).isNone
      | none => false
  | .giveUp r i =>
    s.lock == some r &&
      match s.action r i with
      | some (_, a) => !a.phase.terminal
      | none => false
  | .finalize r =>
    s.lock == some r &&
      match s.runs r with
      | some run => run.actions.all fun a => a.phase.terminal
      | none => false
  | .repair _ d v => (s.blobs d).isNone && (s.claims d).isNone && decide (v < s.nextVersion)
  | .fenceTake _ => s.unlocked
  | .fenceRelease op => s.fence == some op

/-- A step may happen when its guard holds. -/
def Allowed (s : State) (e : Event) : Prop :=
  guard s e = true

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  unfold Allowed; infer_instance

/-- A step is allowed when its guard evaluates true. -/
theorem allowed_iff {s : State} {e : Event} : Allowed s e ↔ guard s e = true :=
  Iff.rfl

/-! ## Effects -/

/-- A run as `plan` stores it. -/
def Run.planned (captured : Nat) (candidates : List Nat) (targets : List (Nat × Nat × Nat))
    (retire : Bool) (expires : Nat) : Run :=
  { phase := .planned, captured, retire, expires, candidates,
    actions := targets.map fun target => ⟨target.1, target.2.1, target.2.2, .waiting⟩,
    removed := [], restored := [], leaked := [] }

/-- A run with one of its actions moved to a phase. -/
def Run.setPhase (run : Run) (i : Nat) (a : Action) (phase : ActionPhase) : Run :=
  { run with actions := run.actions.set i { a with phase := phase } }

/-- A row after a root is added for digest `d`: the row of `d` loses its
unreferenced stamp, in the transaction that adds the root. -/
def clearStamp (d d' : Nat) (row : Blob) : Blob :=
  if d' = d then { row with since := none } else row

/-- A row after a root of digest `d` is removed: the row of `d` is stamped
unreferenced at the remover's reading when no other root still names it, in
the transaction that removes the root. -/
def stampAt (d now : Nat) (stillRooted : Bool) (d' : Nat) (row : Blob) : Blob :=
  if d' = d ∧ stillRooted = false then row.stamp now else row

/-- A row after an apply: a candidate's row is tombstoned and stamped. -/
def tombstoneIn (candidates : List Nat) (now d : Nat) (row : Blob) : Blob :=
  if candidates.contains d then { row.stamp now with lifecycle := .tombstoned } else row

/-- A row after a delete request for `target` is recorded: the row of
`target` is `deleting`. -/
def markDeleting (target d : Nat) (row : Blob) : Blob :=
  if d = target then { row with lifecycle := .deleting } else row

/-- The catalog after finalization: `deleting` rows are removed, `tombstoned`
rows are active again, and active rows are untouched. -/
def settle (blobs : Map Nat Blob) : Map Nat Blob :=
  fun d =>
    match blobs d with
    | some row =>
      match row.lifecycle with
      | .active => some row
      | .tombstoned => some { row with lifecycle := .active }
      | .deleting => none
    | none => none

/-- Whether a digest's row has a given lifecycle. -/
def State.lifecycleIs (s : State) (d : Nat) (lifecycle : Lifecycle) : Bool :=
  match s.blobs d with
  | some row => row.lifecycle == lifecycle
  | none => false

/-- A run as `finalize` leaves it, with the fate of every candidate. -/
def Run.finalized (s : State) (run : Run) : Run :=
  { run with
    phase := .complete
    removed := run.candidates.filter fun d => s.lifecycleIs d .deleting
    restored := run.candidates.filter fun d => s.lifecycleIs d .tombstoned
    leaked :=
      (run.actions.filter fun a => a.phase != .confirmed && s.lifecycleIs a.digest .deleting).map
        fun a => (a.digest, a.placement) }

/-- What a step does. Every catalog-affecting writer, `apply`, `finalize`,
and `fenceTake` advance the epoch with their change. -/
def apply (s : State) : Event → State
  | .claim d => { s with claims := s.claims.set d [], epoch := s.epoch + 1 }
  | .put d p =>
    match s.claims d with
    | some wrote =>
      { s with
        store := setObject s.store p d (some s.nextVersion)
        nextVersion := s.nextVersion + 1
        claims := s.claims.set d ((p, s.nextVersion) :: wrote) }
    | none => s
  | .latePut d p =>
    { s with
      store := setObject s.store p d (some s.nextVersion)
      nextVersion := s.nextVersion + 1 }
  | .catalog d children placed size now =>
    { s with
      blobs := s.blobs.set d
        { children, placed, size, lifecycle := .active,
          since := if rooted s.roots d then none else some now }
      known := d :: s.known
      claims := s.claims.erase d
      epoch := s.epoch + 1 }
  | .releaseClaim d => { s with claims := s.claims.erase d }
  | .addRoot kind source d =>
    { s with
      roots := ⟨kind, source, d⟩ :: s.roots
      blobs := fun d' => (s.blobs d').map (clearStamp d d')
      epoch := s.epoch + 1 }
  | .dropRoot kind source d now =>
    { s with
      roots := s.roots.filter fun root => root != ⟨kind, source, d⟩
      blobs := fun d' =>
        (s.blobs d').map
          (stampAt d now (rooted (s.roots.filter fun root => root != ⟨kind, source, d⟩) d) d') }
  | .setGrace seconds => { s with grace := seconds, epoch := s.epoch + 1 }
  | .setRoute enabled => { s with routeEnabled := enabled, epoch := s.epoch + 1 }
  | .plan r captured candidates targets retire expires =>
    { s with runs := s.runs.set r (Run.planned captured candidates targets retire expires) }
  | .planBlocked r =>
    { s with runs := s.runs.set r { Run.planned s.epoch [] [] false 0 with phase := .failed } }
  | .apply r now =>
    match s.runs r with
    | some run =>
      { s with
        lock := some r
        epoch := s.epoch + 1
        blobs := fun d => (s.blobs d).map (tombstoneIn run.candidates now d)
        roots := s.roots.filter fun root =>
          !(run.retire && root.kind.catalogOwned && run.candidates.contains root.digest)
        runs := s.runs.set r { run with phase := .applying } }
    | none => s
  | .abort r =>
    match s.runs r with
    | some run => { s with runs := s.runs.set r { run with phase := .aborted } }
    | none => s
  | .expire r _ =>
    match s.runs r with
    | some run => { s with runs := s.runs.set r { run with phase := .aborted } }
    | none => s
  | .dispatch r i =>
    match s.action r i with
    | some (run, a) =>
      { s with
        blobs := fun d => (s.blobs d).map (markDeleting a.digest d)
        intents := ⟨a.placement, a.digest, a.version⟩ :: s.intents
        runs := s.runs.set r (run.setPhase i a .sent) }
    | none => s
  | .providerDelete p d v =>
    { s with store := if s.store p d = some v then setObject s.store p d none else s.store }
  | .confirm r i =>
    match s.action r i with
    | some (run, a) => { s with runs := s.runs.set r (run.setPhase i a .confirmed) }
    | none => s
  | .giveUp r i =>
    match s.action r i with
    | some (run, a) => { s with runs := s.runs.set r (run.setPhase i a .dead) }
    | none => s
  | .finalize r =>
    match s.runs r with
    | some run =>
      { s with
        lock := none
        epoch := s.epoch + 1
        blobs := settle s.blobs
        runs := s.runs.set r (run.finalized s) }
    | none => s
  | .repair p d v => { s with intents := ⟨p, d, v⟩ :: s.intents }
  | .fenceTake op => { s with fence := some op, epoch := s.epoch + 1 }
  | .fenceRelease _ => { s with fence := none }

/-- One step of the registry: any party takes any step it is allowed. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- A run holds the registry lock. The writer waits for it to finish. -/
  | locked
  /-- A registry deletion holds the purge fence. -/
  | fenced
  /-- Claim: another session holds the claim on this digest. -/
  | claimHeld
  /-- Claim: the digest is catalogued; the upload links to it instead. -/
  | alreadyCatalogued
  /-- Put, catalog, or release: there is no claim on the digest. -/
  | noClaim
  /-- Catalog: the claim records no write on a placement the row names. -/
  | notMaterialized
  /-- Catalog: a child is not catalogued, not active, or not on a placement
  the row names. -/
  | childMissing
  /-- Catalog: the row names no placement. A row recorded on no placement has
  no object for a collection run to delete, so no run could ever remove it. -/
  | noPlacement
  /-- A catalog-owned root names a digest that is not catalogued. -/
  | targetMissing
  /-- Drop: there is no such root. -/
  | noSuchRoot
  /-- Plan: a run with this identity exists. -/
  | runExists
  /-- Plan or apply: the epoch named is not current; a writer committed in
  between. The planner must plan again. -/
  | staleEpoch
  /-- Plan: a target names an upload version the provider never issued. -/
  | unobservedVersion
  /-- There is no run with this identity. -/
  | noSuchRun
  /-- The run is not planned. -/
  | notPlanned
  /-- Apply: the review window has closed. -/
  | planExpired
  /-- Expire: the review window is still open by this clock. -/
  | notExpired
  /-- A retiring apply found an enabled route serving the registry. -/
  | routeEnabled
  /-- Apply: a candidate is not an active catalogued row. -/
  | candidateMissing
  /-- Apply: a root keeps a candidate. -/
  | candidateRooted
  /-- Apply: a catalogued manifest outside the run names a candidate. -/
  | candidateReferenced
  /-- Apply: a candidate's grace has not elapsed by the applier's clock. -/
  | graceNotElapsed
  /-- Apply: a candidate is recorded on a placement the run has no action
  for. -/
  | actionMissing
  /-- The run does not hold the registry lock. -/
  | notLockOwner
  /-- The run has no action at this position. -/
  | noSuchAction
  /-- Dispatch: the action is not waiting. -/
  | notWaiting
  /-- Dispatch: the action's row is active or gone. -/
  | notTombstoned
  /-- Dispatch: a manifest that names the digest has no delete request
  recorded yet. Manifests go first. -/
  | parentKept
  /-- The provider has no such request. -/
  | noIntent
  /-- Confirm: no delete request was recorded for the action. -/
  | notSent
  /-- Confirm: the object is still there. -/
  | objectPresent
  /-- Give up: the action is already terminal. -/
  | alreadyTerminal
  /-- Finalize: an action is not terminal. -/
  | actionsPending
  /-- Release: the operation does not hold the fence. -/
  | notFenceOwner
  deriving DecidableEq, Repr

/-- Which of the lock and the fence refuses a writer. -/
def State.heldReason (s : State) : Refusal :=
  if s.lock.isSome then .locked else .fenced

/-- Why a candidate fails the apply-time check: the first condition that
fails. -/
def candidateReason (s : State) (run : Run) (now d : Nat) : Refusal :=
  match s.blobs d with
  | none => .candidateMissing
  | some row =>
    if row.lifecycle != .active then .candidateMissing
    else if !unrootedFor s run d then .candidateRooted
    else if !parentsIn s run d then .candidateReferenced
    else if !graceOk s run now row then .graceNotElapsed
    else .actionMissing

/-- Why a step of a run's action is refused when the lock is the run's. -/
def actionReason (s : State) (r i : Nat) (found : Action → Refusal) : Refusal :=
  if s.lock != some r then .notLockOwner
  else
    match s.runs r with
    | none => .noSuchRun
    | some run =>
      match run.actions[i]? with
      | none => .noSuchAction
      | some a => found a

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .claim d =>
    if !s.unlocked then s.heldReason
    else if (s.claims d).isSome then .claimHeld
    else .alreadyCatalogued
  | .put _ _ => .noClaim
  | .latePut _ _ => .noClaim
  | .catalog d _ placed _ _ =>
    if !s.unlocked then s.heldReason
    else
      match s.claims d with
      | none => .noClaim
      | some wrote =>
        if placed.isEmpty then .noPlacement
        else if placed.all (fun p => wrote.any fun w => w.1 == p) then .childMissing
        else .notMaterialized
  | .releaseClaim _ => .noClaim
  | .addRoot _ _ _ => if !s.unlocked then s.heldReason else .targetMissing
  | .dropRoot _ _ _ _ => .noSuchRoot
  | .setGrace _ => s.heldReason
  | .setRoute _ => s.heldReason
  | .plan r captured _ _ _ _ =>
    if !s.unlocked then s.heldReason
    else if (s.runs r).isSome then .runExists
    else if captured != s.epoch then .staleEpoch
    else .unobservedVersion
  | .planBlocked _ => .runExists
  | .apply r now =>
    if !s.unlocked then s.heldReason
    else
      match s.runs r with
      | none => .noSuchRun
      | some run =>
        if run.phase != .planned then .notPlanned
        else if run.captured != s.epoch then .staleEpoch
        else if run.expires ≤ now then .planExpired
        else if run.retire && s.routeEnabled then .routeEnabled
        else
          match run.candidates.find? fun d => !collectable s run now d with
          | some d => candidateReason s run now d
          | none => .notPlanned
  | .abort r =>
    match s.runs r with
    | none => .noSuchRun
    | some _ => .notPlanned
  | .expire r _ =>
    match s.runs r with
    | none => .noSuchRun
    | some run => if run.phase != .planned then .notPlanned else .notExpired
  | .dispatch r i =>
    actionReason s r i fun a =>
      if a.phase != .waiting then .notWaiting
      else
        match s.blobs a.digest with
        | none => .notTombstoned
        | some row => if row.lifecycle == .active then .notTombstoned else .parentKept
  | .providerDelete _ _ _ => .noIntent
  | .confirm r i =>
    actionReason s r i fun a => if a.phase != .sent then .notSent else .objectPresent
  | .giveUp r i => actionReason s r i fun _ => .alreadyTerminal
  | .finalize r =>
    if s.lock != some r then .notLockOwner
    else
      match s.runs r with
      | none => .noSuchRun
      | some _ => .actionsPending
  | .repair _ d _ =>
    if (s.blobs d).isSome then .alreadyCatalogued
    else if (s.claims d).isSome then .claimHeld
    else .unobservedVersion
  | .fenceTake _ => s.heldReason
  | .fenceRelease _ => .notFenceOwner

/-- Decides whether a step is allowed, and says why not. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  if guard s e then .ok () else .error (reason s e)

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check s e = .ok ()) : Allowed s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (allowed : Allowed s e) : check s e = .ok () := by
  unfold Allowed at allowed
  simp [check, allowed]

/-- Replays steps from a state, stopping at the first refusal with its
position and reason. -/
def replayFrom (index : Nat) (s : State) : List Event → Except (Nat × Refusal) State
  | [] => .ok s
  | e :: rest =>
    match check s e with
    | .ok () => replayFrom (index + 1) (apply s e) rest
    | .error why => .error (index, why)

/-- Replays steps from a state, stopping at the first refusal. -/
def replay (s : State) (events : List Event) : Except (Nat × Refusal) State :=
  replayFrom 0 s events

/-- Replays steps from a state, recording for each whether it was accepted. A
refused step changes nothing and the replay continues. -/
def trace (s : State) : List Event → List (Except Refusal Unit) × State
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () => (.ok () :: (trace (apply s e) rest).1, (trace (apply s e) rest).2)
    | .error why => (.error why :: (trace s rest).1, (trace s rest).2)

/-- A replay that finishes took only steps of the protocol. -/
theorem replayFrom_reaches :
    ∀ (events : List Event) (index : Nat) (s t : State),
      replayFrom index s events = .ok t → Star Step s t
  | [], _, s, t, done => by
    simp only [replayFrom, Except.ok.injEq] at done
    exact done ▸ .refl s
  | e :: rest, index, s, t, done => by
    simp only [replayFrom] at done
    split at done
    · next accepted =>
      exact Star.head ⟨e, check_sound accepted, rfl⟩ (replayFrom_reaches rest _ _ t done)
    · cases done

/-- A replay that finishes took only steps of the protocol, so every theorem
about reachable states holds of its result. -/
theorem replay_reaches {events : List Event} {s t : State} (done : replay s events = .ok t) :
    Star Step s t :=
  replayFrom_reaches events 0 s t done

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches : ∀ (events : List Event) (s : State), Star Step s (trace s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

/-! ## What backs each guard -/

open Hub.Sql in
/-- Every guard of every transaction-shaped step, with what holds it true
until the transaction commits. `put`, `latePut`, and `providerDelete` are
provider effects and have no transaction. -/
def guards : List GuardDecl :=
  [ ⟨"claim", "no run holds the lock and no deletion holds the fence", .compareAndSwap,
      "oci_registry_state.gc_run_id, purge_operation_id"⟩,
    ⟨"claim", "no claim on the digest", .uniqueKey, "oci_blob_claims(registry_id, digest)"⟩,
    ⟨"claim", "no row for the digest", .sharedGuardRow,
      "oci_registry_state.mutation_epoch: every insert or removal of a blob row advances it"⟩,
    ⟨"catalog", "no run holds the lock and no deletion holds the fence", .compareAndSwap,
      "oci_registry_state.gc_run_id, purge_operation_id"⟩,
    ⟨"catalog", "the session holds the claim and it records the placements", .compareAndSwap,
      "oci_blob_claims row deleted by this statement"⟩,
    ⟨"catalog", "every child is catalogued, active, and placed", .sharedGuardRow,
      "oci_registry_state: only an apply changes a lifecycle and it takes the lock column"⟩,
    ⟨"releaseClaim", "the claim exists", .compareAndSwap, "oci_blob_claims row deleted"⟩,
    ⟨"addRoot", "no run holds the lock and no deletion holds the fence", .compareAndSwap,
      "oci_registry_state.gc_run_id, purge_operation_id"⟩,
    ⟨"addRoot", "the digest is catalogued", .sharedGuardRow,
      "oci_registry_state: only a finalize removes a row and it holds the lock column"⟩,
    ⟨"dropRoot", "the root exists", .compareAndSwap, "the root row deleted by this statement"⟩,
    ⟨"dropRoot", "no other root names the digest", .lockedRow,
      "oci_blobs row of the digest, locked first by this transaction and by every addRoot"⟩,
    ⟨"setGrace", "no run holds the lock and no deletion holds the fence", .compareAndSwap,
      "oci_registry_state.gc_run_id, purge_operation_id"⟩,
    ⟨"setRoute", "no run holds the lock and no deletion holds the fence", .compareAndSwap,
      "oci_registry_state.gc_run_id, purge_operation_id"⟩,
    ⟨"plan", "the run identity is new", .uniqueKey, "oci_gc_runs.id"⟩,
    ⟨"plan", "the captured epoch is current and the registry is unlocked", .compareAndSwap,
      "oci_registry_state.mutation_epoch"⟩,
    ⟨"planBlocked", "the run identity is new", .uniqueKey, "oci_gc_runs.id"⟩,
    ⟨"apply", "the epoch is the captured one, and lock and fence are free", .compareAndSwap,
      "oci_registry_state.mutation_epoch, gc_run_id, purge_operation_id"⟩,
    ⟨"apply", "the run is planned and its window is open", .compareAndSwap, "oci_gc_runs.state"⟩,
    ⟨"apply", "no enabled route serves the registry (retiring run)", .sharedGuardRow,
      "oci_registry_state.mutation_epoch: enabling a route advances it"⟩,
    ⟨"apply", "every candidate is active, unrooted, unreferenced, past grace, and covered",
      .sharedGuardRow,
      "oci_registry_state.mutation_epoch: every writer that could falsify it advances it"⟩,
    ⟨"abort", "the run is planned", .compareAndSwap, "oci_gc_runs.state"⟩,
    ⟨"expire", "the run is planned and its window has closed", .compareAndSwap,
      "oci_gc_runs.state, expires_at"⟩,
    ⟨"dispatch", "the run holds the lock", .lockedRow, "oci_registry_state.gc_run_id"⟩,
    ⟨"dispatch", "the action is waiting", .compareAndSwap, "oci_gc_placement_actions.state"⟩,
    ⟨"dispatch", "the row is tombstoned or deleting", .compareAndSwap,
      "oci_blobs.lifecycle_state"⟩,
    ⟨"dispatch", "every manifest naming the digest is deleting", .sharedGuardRow,
      "oci_registry_state.gc_run_id: lifecycles change only under the lock this run holds"⟩,
    ⟨"confirm", "the run holds the lock", .lockedRow, "oci_registry_state.gc_run_id"⟩,
    ⟨"confirm", "the action is sent", .compareAndSwap, "oci_gc_placement_actions.state"⟩,
    ⟨"giveUp", "the run holds the lock", .lockedRow, "oci_registry_state.gc_run_id"⟩,
    ⟨"giveUp", "the action is not terminal", .compareAndSwap, "oci_gc_placement_actions.state"⟩,
    ⟨"finalize", "the run holds the lock", .compareAndSwap, "oci_registry_state.gc_run_id"⟩,
    ⟨"finalize", "every action is terminal", .stableFact,
      "a terminal action never changes (Hub.Job.terminal_final)"⟩,
    ⟨"repair", "the digest has no row and no claim", .sharedGuardRow,
      "oci_registry_state.mutation_epoch: a claim or a catalogued row advances it"⟩,
    ⟨"fenceTake", "no run holds the lock and no deletion holds the fence", .compareAndSwap,
      "oci_registry_state.gc_run_id, purge_operation_id"⟩,
    ⟨"fenceRelease", "the operation holds the fence", .compareAndSwap,
      "oci_registry_state.purge_operation_id"⟩ ]

/-- No guard of the registry protocol is an unprotected snapshot read. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

end Hub.Oci
