import Hub.Oci.Counterexample
import Hub.Oci.Upload
import Hub.Oci.Manifest
import Hub.Oci.Inventory
import Hub.Oci.Purge

/-!
# The OCI registry: replaying a design with one rule dropped

Each design choice of the OCI registry is justified by a counterexample: the
protocol with that one rule dropped, and a run of it that reaches a bad
state. A counterexample that is only a theorem cannot be shown to an
implementation. This module makes each dropped rule *replayable*, so that
the same schedule can be run twice: once under the rules of the
specification, where the offending step is refused, and once with one rule
dropped, where the run goes through to the bad state.

For every mechanism there is a `Rules` structure of Booleans. Each field is
named for the rule it enforces, `true` enforces it, and `Rules.strict`
enforces all of them. `verdict rules` decides one step under the rules and
`effect rules` says what the step does; `replayWith` folds them over a schedule.

| Mechanism | Rule | Dropped, the replay admits |
| --- | --- | --- |
| registry | `backedLock` | an `addRoot` that compares nothing (`Hub.Oci.StaleWrite`) |
| registry | `stampWithRoot` | a planner's standalone stamp (`Hub.Oci.LateStamp`) |
| registry | `applyingExits` | no `giveUp`; `finalize` only when all confirmed (`Hub.Oci.RigidStep`) |
| registry | `placedRows` | a `catalog` that names no placement (`UnplacedInsert`) |
| tags | `registryWideStamp` | a manifest delete that stamps on its own repository's roots (`Hub.Oci.Manifest.LaxDelete`) |
| deletion | `settledInventory` | listing and commit with a request in flight (`Hub.Oci.Purge.LaxStep`) |
| upload | `renewableClaim` | no `renew` |
| inventory | `uniqueToken` | a token derived from the placement (`Hub.Oci.Inventory.Step false`) |

Three things are proved of every replay. Under `Rules.strict` an accepted
step is a step of the protocol, so every theorem of the mechanism holds of
the result. With one rule dropped an accepted step is a step of the lax
relation the mechanism's counterexample is stated in, so the replay really
is a run of the refuted design and nothing else. And each schedule a vector
replays is run here, by evaluation, to the bad fact its counterexample
theorem states, next to the same schedule under the strict rules.

A step that exists only in a refuted design (the standalone stamp, or a
renewal in the design without one) has the verdict `notAStep` wherever the
rule that removes it is in force: the protocol being replayed has no such
transaction, which is different from having it and refusing it.

## Theorems

* `replayWith_reaches`: a replay takes only steps of any relation that contains
  every accepted step.
* `verdict_strict`, `strict_reaches`: under the strict rules the
  registry replay decides as `Hub.Oci.check` does and takes only protocol
  steps.
* `accepted_lax`, `replay_lax`: with rules dropped it takes only
  protocol steps and the extra steps of the dropped rules.
* `unbackedLock_reaches`, `standaloneStamp_reaches`,
  `noExit_reaches`: each single dropped rule replays the relation its
  counterexample is stated in.
* `stale_lock_run`, `stale_lock_refused`: the unbacked lock check
  deletes a tagged digest; the strict rules refuse the tag.
* `standalone_stamp_run`, `standalone_stamp_refused`: the standalone
  stamp skips the grace; the strict rules make the run wait.
* `rigid_run`, `rigid_exits`: without an exit the lock stays held; the
  strict rules finalize the same run.
* `unplaced_run`, `unplaced_refused`: a row on no placement is
  restored, never removed; the strict rules refuse to insert it.
* `Manifest.strict_reaches`, `Manifest.lax_reaches`, `Manifest.scoped_run`,
  `Manifest.scoped_refused`: the repository-scoped stamp.
* `Purge.strict_reaches`, `Purge.lax_reaches`, `Purge.unsettled_run`,
  `Purge.unsettled_refused`: the unsettled inventory.
* `Upload.accepted_step`, `Upload.reaches`, `Upload.no_renewal_run`,
  `Upload.renewal_run`: the claim without renewal.
* `Inventory.accepted_step`, `Inventory.reaches`, `Inventory.derived_run`,
  `Inventory.unique_run`: the derived token.
-/

namespace Hub.Oci

/-! ## Replaying under rules -/

/-- What a replay decides about one step. -/
inductive Verdict (ρ : Type) where
  /-- The step commits. -/
  | accepted
  /-- The protocol has this step and refuses it now, for this reason. -/
  | refused (why : ρ)
  /-- The protocol being replayed has no such step. -/
  | notAStep
  deriving DecidableEq, Repr

/-- The verdict of a protocol's own decision. -/
def Verdict.ofCheck {ρ : Type} : Except ρ Unit → Verdict ρ
  | .ok () => .accepted
  | .error why => .refused why

/-- A protocol's decision yields `accepted` exactly when it accepts. -/
theorem Verdict.ofCheck_accepted {ρ : Type} {result : Except ρ Unit}
    (accepted : Verdict.ofCheck result = .accepted) : result = .ok () := by
  cases result with
  | ok _ => rfl
  | error why => cases accepted

/-- Replays a schedule: each step is decided, an accepted step takes effect,
and any other step changes nothing. -/
def replayWith {σ ι ρ : Type} (verdict : σ → ι → Verdict ρ) (effect : σ → ι → σ) (s : σ) :
    List ι → List (Verdict ρ) × σ
  | [] => ([], s)
  | i :: rest =>
    match verdict s i with
    | .accepted =>
      (.accepted :: (replayWith verdict effect (effect s i) rest).1,
        (replayWith verdict effect (effect s i) rest).2)
    | other => (other :: (replayWith verdict effect s rest).1, (replayWith verdict effect s rest).2)

/-- A replay takes only steps of any relation that contains every accepted
step. -/
theorem replayWith_reaches {σ ι ρ : Type} {verdict : σ → ι → Verdict ρ} {effect : σ → ι → σ}
    {rel : σ → σ → Prop} (sound : ∀ s i, verdict s i = .accepted → rel s (effect s i)) :
    ∀ (inputs : List ι) (s : σ), Star rel s (replayWith verdict effect s inputs).2
  | [], s => .refl s
  | i :: rest, s => by
    simp only [replayWith]
    split
    · next accepted => exact Star.head (sound s i accepted) (replayWith_reaches sound rest _)
    · exact replayWith_reaches sound rest s

/-! ## The registry -/

/-- The rules of the registry protocol that a replay can drop. -/
structure Rules where
  /-- A writer that adds a root compares the lock and the fence on the
  registry state row, in the statement that advances the epoch. -/
  backedLock : Bool
  /-- The unreferenced stamp is written only by the transaction that removes
  the last root or inserts the row. -/
  stampWithRoot : Bool
  /-- An applying run has an exit: an action can be recorded dead, and
  `finalize` needs only every action terminal. -/
  applyingExits : Bool
  /-- A blob row names at least one placement. -/
  placedRows : Bool
  deriving DecidableEq, Repr

/-- The rules of the specification. -/
def Rules.strict : Rules :=
  { backedLock := true, stampWithRoot := true, applyingExits := true, placedRows := true }

/-- One step of a schedule: a step of the protocol, or the one step that
exists only in a refuted design. -/
inductive Input where
  /-- A step of the registry protocol. -/
  | step (e : Event)
  /-- A planner stamps a row unreferenced in a statement of its own. -/
  | lateStamp (d now : Nat)
  deriving DecidableEq, Repr

/-- The guard of `catalog` without the requirement of a placement. -/
def catalogGuardUnplaced (s : State) (d : Nat) (children placed : List Nat) : Bool :=
  s.unlocked &&
    match s.claims d with
    | some wrote =>
      placed.all (fun p => wrote.any fun w => w.1 == p) &&
        children.all fun c =>
          match s.blobs c with
          | some child => child.lifecycle == .active && placed.all fun p => child.placed.contains p
          | none => false
    | none => false

/-- The extra step of a `catalog` that may name no placement. -/
def UnplacedInsert (s t : State) : Prop :=
  ∃ d children placed size now, catalogGuardUnplaced s d children placed = true ∧
    t = apply s (.catalog d children placed size now)

/-- Whether a dropped rule admits a protocol step without its check: an
`addRoot` when the lock check is not backed, and a `catalog` that passes
every check but the placement one when rows need no placement. -/
def waived (rules : Rules) (s : State) : Event → Bool
  | .addRoot _ _ _ => !rules.backedLock
  | .catalog d children placed _ _ => !rules.placedRows && catalogGuardUnplaced s d children placed
  | _ => false

/-- Whether the design without an exit lacks or forbids a protocol step. -/
def barred (rules : Rules) (s : State) (e : Event) : Bool :=
  !rules.applyingExits && !rigidOk s e

/-- Decides one step under the rules. -/
def verdict (rules : Rules) (s : State) : Input → Verdict Refusal
  | .lateStamp _ _ => if rules.stampWithRoot then .notAStep else .accepted
  | .step e =>
    if barred rules s e then
      match e with
      | .giveUp _ _ => .notAStep
      | _ =>
        .refused
          (match check s e with
            | .ok () => .actionsPending
            | .error why => why)
    else if waived rules s e then .accepted
    else Verdict.ofCheck (check s e)

/-- What an accepted step does. -/
def effect (s : State) : Input → State
  | .step e => apply s e
  | .lateStamp d now => { s with blobs := fun d' => (s.blobs d').map (stampAt d now false d') }

/-- The extra steps the dropped rules admit. -/
def Extra (rules : Rules) (s t : State) : Prop :=
  (rules.backedLock = false ∧ StaleWrite s t) ∨ (rules.stampWithRoot = false ∧ LateStamp s t) ∨
    (rules.placedRows = false ∧ UnplacedInsert s t)

/-- Replays a schedule of the registry under the rules. -/
def traceWith (rules : Rules) (s : State) (inputs : List Input) :
    List (Verdict Refusal) × State :=
  replayWith (verdict rules) effect s inputs

/-- Under the strict rules a protocol step is decided as the protocol
decides it, and the standalone stamp is not a step. -/
theorem verdict_strict (s : State) (e : Event) (d now : Nat) :
    verdict Rules.strict s (.step e) = Verdict.ofCheck (check s e) ∧
      verdict Rules.strict s (.lateStamp d now) = .notAStep := by
  refine ⟨?_, rfl⟩
  have open_ : barred Rules.strict s e = false := rfl
  have kept : waived Rules.strict s e = false := by
    cases e <;> rfl
  simp [verdict, open_, kept]

/-- What an accepted protocol step establishes: the design has the step, and
either a dropped rule waives its check or the protocol allows it. -/
theorem accepted_step {rules : Rules} {s : State} {e : Event}
    (accepted : verdict rules s (.step e) = .accepted) :
    barred rules s e = false ∧ (waived rules s e = true ∨ Allowed s e) := by
  unfold verdict at accepted
  cases stuck : barred rules s e with
  | true =>
    simp only [stuck, ite_true] at accepted
    split at accepted <;> cases accepted
  | false =>
    refine ⟨rfl, ?_⟩
    simp only [stuck, Bool.false_eq_true, ite_false] at accepted
    cases skip : waived rules s e with
    | true => exact .inl rfl
    | false =>
      simp only [skip, Bool.false_eq_true, ite_false] at accepted
      exact .inr (check_sound (Verdict.ofCheck_accepted accepted))

/-- A step whose check a dropped rule waives is one of the extra steps. -/
theorem waived_extra {rules : Rules} {s : State} {e : Event} (skip : waived rules s e = true) :
    Extra rules s (apply s e) := by
  cases e <;> try (simp [waived] at skip; done)
  · next d children placed size now =>
    simp only [waived, Bool.and_eq_true, Bool.not_eq_true'] at skip
    exact .inr (.inr ⟨skip.1, d, children, placed, size, now, skip.2, rfl⟩)
  · next kind source d =>
    exact .inl ⟨by simpa [waived] using skip, kind, source, d, rfl⟩

/-- With rules dropped, an accepted step is a step of the protocol or one of
the extra steps of the dropped rules. -/
theorem accepted_lax {rules : Rules} (s : State) (i : Input)
    (accepted : verdict rules s i = .accepted) : LaxStep (Extra rules) s (effect s i) := by
  cases i with
  | lateStamp d now =>
    refine .inr (.inr (.inl ⟨?_, d, now, rfl⟩))
    cases enforced : rules.stampWithRoot with
    | false => rfl
    | true => simp [verdict, enforced] at accepted
  | step e =>
    rcases (accepted_step accepted).2 with skip | ok
    · exact .inr (waived_extra skip)
    · exact .inl ⟨e, ok, rfl⟩

/-- A replay with rules dropped is a run of the protocol with the extra
steps of those rules. -/
theorem replay_lax (rules : Rules) (s : State) (inputs : List Input) :
    Star (LaxStep (Extra rules)) s (traceWith rules s inputs).2 :=
  replayWith_reaches accepted_lax inputs s

/-- Under the strict rules a replay takes only steps of the protocol, so
every theorem about reachable states holds of its result. -/
theorem strict_reaches (s : State) (inputs : List Input) :
    Star Step s (traceWith Rules.strict s inputs).2 := by
  refine replayWith_reaches (rel := Step) ?_ inputs s
  intro s i accepted
  cases i with
  | lateStamp d now => cases accepted
  | step e =>
    rw [(verdict_strict s e 0 0).1] at accepted
    exact ⟨e, check_sound (Verdict.ofCheck_accepted accepted), rfl⟩

/-- A relation that contains another contains its runs. -/
theorem Star.mono {σ : Type} {small large : σ → σ → Prop}
    (sub : ∀ s t, small s t → large s t) {s t : σ} (run : Star small s t) : Star large s t := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact .tail ih (sub _ _ step)

/-- The rules with only the lock check not backed. -/
def Rules.unbackedLock : Rules :=
  { Rules.strict with backedLock := false }

/-- The rules with only the standalone stamp admitted. -/
def Rules.standaloneStamp : Rules :=
  { Rules.strict with stampWithRoot := false }

/-- The rules with only the exit from `applying` removed. -/
def Rules.noExit : Rules :=
  { Rules.strict with applyingExits := false }

/-- The rules with only the placement requirement dropped. -/
def Rules.unplaced : Rules :=
  { Rules.strict with placedRows := false }

/-- With only the lock check not backed, a replay is a run of
`Hub.Oci.StaleStep`. -/
theorem unbackedLock_reaches (s : State) (inputs : List Input) :
    Star StaleStep s (traceWith Rules.unbackedLock s inputs).2 := by
  refine Star.mono ?_ (replay_lax Rules.unbackedLock s inputs)
  rintro s t (step | ⟨_, stale⟩ | ⟨off, _⟩ | ⟨off, _⟩)
  · exact .inl step
  · exact .inr stale
  · cases off
  · cases off

/-- With only the standalone stamp admitted, a replay is a run of
`Hub.Oci.StampStep`. -/
theorem standaloneStamp_reaches (s : State) (inputs : List Input) :
    Star StampStep s (traceWith Rules.standaloneStamp s inputs).2 := by
  refine Star.mono ?_ (replay_lax Rules.standaloneStamp s inputs)
  rintro s t (step | ⟨off, _⟩ | ⟨_, late⟩ | ⟨off, _⟩)
  · exact .inl step
  · cases off
  · exact .inr late
  · cases off

/-- With only the exit removed, a replay is a run of `Hub.Oci.RigidStep`. -/
theorem noExit_reaches (s : State) (inputs : List Input) :
    Star RigidStep s (traceWith Rules.noExit s inputs).2 := by
  refine replayWith_reaches (rel := RigidStep) ?_ inputs s
  intro s i accepted
  cases i with
  | lateStamp d now => cases accepted
  | step e =>
    obtain ⟨open_, skipOrOk⟩ := accepted_step accepted
    have rigid : rigidOk s e = true := by simpa [barred, Rules.noExit, Rules.strict] using open_
    have kept : waived Rules.noExit s e = false := by
      cases e <;> rfl
    rcases skipOrOk with skip | ok
    · rw [kept] at skip
      cases skip
    · exact ⟨e, rigid, ok, rfl⟩

/-! ### The schedules the vectors replay -/

/-- Digest 7 is pushed; a run plans and applies its collection; a writer
tags it while the run holds the lock; the run deletes and finalizes. -/
def staleLockSchedule : List Input :=
  [.step (.claim 7), .step (.put 7 0), .step (.catalog 7 [] [0] 10 0),
    .step (.plan 1 2 [7] [(7, 0, 0)] false 100),
    .step (.apply 1 5), .step (.addRoot .tag 1 7), .step (.dispatch 1 0),
    .step (.providerDelete 0 7 0),
    .step (.confirm 1 0), .step (.finalize 1)]

/-- With the lock check not backed the tag commits under the lock, and the
run then deletes what it names: a tag names digest 7, which has no row and no
object. This is the run of `Hub.Oci.stale_lock_deletes_tagged`. -/
theorem stale_lock_run :
    (traceWith Rules.unbackedLock State.initial staleLockSchedule).1 =
        List.replicate 10 .accepted ∧
      rooted (traceWith Rules.unbackedLock State.initial staleLockSchedule).2.roots 7 = true ∧
      (traceWith Rules.unbackedLock State.initial staleLockSchedule).2.blobs 7 = none ∧
      (traceWith Rules.unbackedLock State.initial staleLockSchedule).2.store 0 7 = none := by
  decide

/-- Under the strict rules the same schedule refuses the tag, because the
run holds the lock on the row the writer compares; no root names the deleted
digest. -/
theorem stale_lock_refused :
    (traceWith Rules.strict State.initial staleLockSchedule).1[5]? = some (.refused .locked) ∧
      rooted (traceWith Rules.strict State.initial staleLockSchedule).2.roots 7 = false := by
  decide

/-- Digest 7 is pushed, an hour of grace is set, and the manifest is tagged.
A planner that read the roots before the tag stamps the row at reading 100.
The tag is removed at reading 5000 and a run plans and applies at once. -/
def standaloneStampSchedule : List Input :=
  [.step (.claim 7), .step (.put 7 0), .step (.catalog 7 [] [0] 10 0), .step (.setGrace 3600),
    .step (.addRoot .tag 1 7), .lateStamp 7 100, .step (.dropRoot .tag 1 7 5000),
    .step (.plan 1 4 [7] [(7, 0, 0)] false 6000), .step (.apply 1 5000)]

/-- With the standalone stamp admitted, the manifest is tombstoned at the
reading at which it was untagged, with an hour of grace configured. This is
the run of `Hub.Oci.standalone_stamp_skips_grace`. -/
theorem standalone_stamp_run :
    (traceWith Rules.standaloneStamp State.initial standaloneStampSchedule).1 =
        List.replicate 9 .accepted ∧
      (traceWith Rules.standaloneStamp State.initial standaloneStampSchedule).2.grace = 3600 ∧
      ((traceWith Rules.standaloneStamp State.initial standaloneStampSchedule).2.blobs 7).map
        (·.lifecycle) = some .tombstoned := by
  decide

/-- Under the strict rules the stamp is not a step, the removal of the tag
starts the grace at reading 5000, and the apply at that reading is refused:
the row stays active. -/
theorem standalone_stamp_refused :
    (traceWith Rules.strict State.initial standaloneStampSchedule).1[5]? = some .notAStep ∧
      (traceWith Rules.strict State.initial standaloneStampSchedule).1[8]? =
        some (.refused .graceNotElapsed) ∧
      ((traceWith Rules.strict State.initial standaloneStampSchedule).2.blobs 7).map
        (fun row => (row.lifecycle, row.since)) = some (.active, some 5000) := by
  decide

/-- Digest 7 is pushed and a run planned against upload version 0. A late
write replaces the object. The run is applied and its delete, which names
version 0, removes nothing; the confirmation is refused; the action is given
up and the run finalized. -/
def rigidSchedule : List Input :=
  [.step (.claim 7), .step (.put 7 0), .step (.catalog 7 [] [0] 10 0),
    .step (.plan 1 2 [7] [(7, 0, 0)] false 100),
    .step (.latePut 7 0), .step (.apply 1 5), .step (.dispatch 1 0), .step (.providerDelete 0 7 0),
    .step (.confirm 1 0), .step (.giveUp 1 0), .step (.finalize 1)]

/-- Without an exit, the design has no `giveUp` and refuses the finalize:
the run still holds the lock and every writer is refused. `Hub.Oci.rigid_stuck`
proves it stays so in every continuation. -/
theorem rigid_run :
    (traceWith Rules.noExit State.initial rigidSchedule).1.drop 8 =
        [.refused .objectPresent, .notAStep, .refused .actionsPending] ∧
      (traceWith Rules.noExit State.initial rigidSchedule).2.lock = some 1 ∧
      verdict Rules.noExit (traceWith Rules.noExit State.initial rigidSchedule).2
        (.step (.addRoot .tag 1 7)) = .refused .locked := by
  decide

/-- Under the strict rules the action is recorded dead and the run
finalized: the lock is free, the row is gone, and the object the delete
could not remove is recorded as leaked. -/
theorem rigid_exits :
    (traceWith Rules.strict State.initial rigidSchedule).1.drop 8 =
        [.refused .objectPresent, .accepted, .accepted] ∧
      (traceWith Rules.strict State.initial rigidSchedule).2.lock = none ∧
      ((traceWith Rules.strict State.initial rigidSchedule).2.runs 1).map
        (fun run => (run.phase, run.removed, run.leaked)) =
          some (.complete, [7], [(7, 0)]) := by
  decide

/-- Digest 7 is catalogued on no placement. A run plans its collection with
no action, since there is no object to delete, applies, and finalizes. -/
def unplacedSchedule : List Input :=
  [.step (.claim 7), .step (.catalog 7 [] [] 10 0), .step (.plan 1 2 [7] [] false 100),
    .step (.apply 1 5),
    .step (.finalize 1)]

/-- With rows allowed on no placement, the run tombstones the row and then
puts it back: no delete request was ever recorded for it, so finalize
restores it. The row is active again and nothing can remove it. -/
theorem unplaced_run :
    (traceWith Rules.unplaced State.initial unplacedSchedule).1 = List.replicate 5 .accepted ∧
      ((traceWith Rules.unplaced State.initial unplacedSchedule).2.blobs 7).map
        (fun row => (row.lifecycle, row.placed)) = some (.active, []) ∧
      ((traceWith Rules.unplaced State.initial unplacedSchedule).2.runs 1).map
        (fun run => (run.phase, run.removed, run.restored)) = some (.complete, [], [7]) := by
  decide

/-- Under the strict rules the insert is refused, so there is no such row to
strand. -/
theorem unplaced_refused :
    (traceWith Rules.strict State.initial unplacedSchedule).1[1]? =
        some (.refused .noPlacement) ∧
      (traceWith Rules.strict State.initial unplacedSchedule).2.blobs 7 = none := by
  decide

/-! ## Tags and manifests -/

namespace Manifest

/-- The rule of the tag writers that a replay can drop. -/
structure Rules where
  /-- Deleting a manifest stamps the shared blob row only if no tag and no
  release root in any repository names the digest. -/
  registryWideStamp : Bool
  deriving DecidableEq, Repr

/-- The rules of the specification. -/
def Rules.strict : Rules :=
  { registryWideStamp := true }

/-- The rules with the stamp decided on the deleting repository alone. -/
def Rules.repositoryScoped : Rules :=
  { registryWideStamp := false }

/-- Decides one step. The guards are the protocol's under either rule; the
dropped rule changes what a manifest delete does. -/
def verdict (s : State) (e : Event) : Verdict Refusal :=
  Verdict.ofCheck (check s e)

/-- What an accepted step does under the rules. With the registry-wide check
dropped, a manifest delete stamps the digest whatever other repositories
tag. -/
def effect (rules : Rules) (s : State) (e : Event) : State :=
  if rules.registryWideStamp then apply s e
  else
    match e with
    | .deleteManifest repo d =>
      { s with links := s.links.filter fun l => l != (repo, d), stamped := d :: s.stamped }
    | _ => apply s e

/-- Replays a schedule of tag and manifest writers under the rules. -/
def traceWith (rules : Rules) (s : State) (events : List Event) :
    List (Verdict Refusal) × State :=
  replayWith verdict (effect rules) s events

/-- Under the strict rules a replay takes only steps of the protocol. -/
theorem strict_reaches (s : State) (events : List Event) :
    Star Step s (traceWith Rules.strict s events).2 := by
  refine replayWith_reaches (rel := Step) ?_ events s
  intro s e accepted
  exact ⟨e, check_sound (Verdict.ofCheck_accepted accepted), rfl⟩

/-- With the registry-wide check dropped a replay is a run of
`Hub.Oci.Manifest.LaxStep`. -/
theorem lax_reaches (s : State) (events : List Event) :
    Star LaxStep s (traceWith Rules.repositoryScoped s events).2 := by
  refine replayWith_reaches (rel := LaxStep) ?_ events s
  intro s e accepted
  have ok : Allowed s e := check_sound (Verdict.ofCheck_accepted accepted)
  cases e with
  | deleteManifest repo d => exact .inr ⟨repo, d, ok, rfl⟩
  | link repo d => exact .inl ⟨_, ok, rfl⟩
  | setTag repo name d => exact .inl ⟨_, ok, rfl⟩
  | publishTag repo name d => exact .inl ⟨_, ok, rfl⟩
  | deleteTag repo name => exact .inl ⟨_, ok, rfl⟩

/-- Digest 7 is pushed to repositories 1 and 2 and tagged in repository 2;
repository 1 deletes its link. -/
def scopedSchedule : List Event :=
  [.link 1 7, .link 2 7, .setTag 2 0 7, .deleteManifest 1 7]

/-- With the check scoped to the deleting repository, digest 7 is stamped
unreferenced while repository 2 still tags it. This is the run of
`Hub.Oci.Manifest.same_repository_check_stamps_tagged`. -/
theorem scoped_run :
    (traceWith Rules.repositoryScoped State.initial scopedSchedule).1 =
        List.replicate 4 .accepted ∧
      7 ∈ (traceWith Rules.repositoryScoped State.initial scopedSchedule).2.stamped ∧
      current (traceWith Rules.repositoryScoped State.initial scopedSchedule).2.tags 2 0 =
        some 7 := by
  decide

/-- Under the strict rules the same delete unlinks and stamps nothing. -/
theorem scoped_refused :
    (traceWith Rules.strict State.initial scopedSchedule).1 = List.replicate 4 .accepted ∧
      (traceWith Rules.strict State.initial scopedSchedule).2.stamped = [] ∧
      (traceWith Rules.strict State.initial scopedSchedule).2.links = [(2, 7)] := by
  decide

end Manifest

/-! ## Registry deletion -/

namespace Purge

/-- The rule of registry deletion that a replay can drop. -/
structure Rules where
  /-- A placement is listed, and the deletion committed, only once every
  write request sent before the fence is settled. -/
  settledInventory : Bool
  deriving DecidableEq, Repr

/-- The rules of the specification. -/
def Rules.strict : Rules :=
  { settledInventory := true }

/-- The rules with listings and commit not waiting for write requests. -/
def Rules.unsettled : Rules :=
  { settledInventory := false }

/-- Decides one step under the rules. With the rule dropped, `inventory` and
`commit` are decided without looking at the requests in flight. -/
def verdict (rules : Rules) (s : State) (e : Event) : Verdict Refusal :=
  if rules.settledInventory then Verdict.ofCheck (check s e)
  else
    match e with
    | .inventory placement =>
      if s.phase != .fenced then .refused .notFenced
      else if emptyAt s placement then .accepted
      else .refused .placementNotEmpty
    | .commit =>
      if s.phase != .fenced then .refused .notFenced
      else if !s.retired then .refused .notRetired
      else if s.placements.all fun p => s.listedEmpty.contains p then .accepted
      else .refused .inventoryMissing
    | _ => Verdict.ofCheck (check s e)

/-- Replays a schedule of writers, the provider, and the deletion operation
under the rules. -/
def traceWith (rules : Rules) (s : State) (events : List Event) :
    List (Verdict Refusal) × State :=
  replayWith (verdict rules) apply s events

/-- Under the strict rules a replay takes only steps of the protocol. -/
theorem strict_reaches (s : State) (events : List Event) :
    Star Step s (traceWith Rules.strict s events).2 := by
  refine replayWith_reaches (rel := Step) ?_ events s
  intro s e accepted
  exact ⟨e, check_sound (Verdict.ofCheck_accepted accepted), rfl⟩

/-- With the rule dropped a replay is a run of `Hub.Oci.Purge.LaxStep`. -/
theorem lax_reaches (s : State) (events : List Event) :
    Star LaxStep s (traceWith Rules.unsettled s events).2 := by
  refine replayWith_reaches (rel := LaxStep) ?_ events s
  intro s e accepted
  have protocol : Verdict.ofCheck (check s e) = .accepted → LaxStep s (apply s e) :=
    fun ok => .inl ⟨e, check_sound (Verdict.ofCheck_accepted ok), rfl⟩
  cases e with
  | inventory placement =>
    simp only [verdict, Rules.unsettled, Bool.false_eq_true, ite_false] at accepted
    split at accepted
    · cases accepted
    · next fenced =>
      split at accepted
      · next empty => exact .inr (.inl ⟨placement, by simpa using fenced, empty, rfl⟩)
      · cases accepted
  | commit =>
    simp only [verdict, Rules.unsettled, Bool.false_eq_true, ite_false] at accepted
    split at accepted
    · cases accepted
    · next fenced =>
      split at accepted
      · cases accepted
      · next retired =>
        split at accepted
        · next listed =>
          refine .inr (.inr ⟨by simpa using fenced, by simpa using retired, ?_, rfl⟩)
          intro p hp
          simpa using List.all_eq_true.mp listed p hp
        · cases accepted
  | write placement digest => exact protocol accepted
  | land => exact protocol accepted
  | settle => exact protocol accepted
  | remove placement digest => exact protocol accepted
  | retire => exact protocol accepted
  | fence => exact protocol accepted
  | fail => exact protocol accepted
  | cancel => exact protocol accepted
  | retry => exact protocol accepted

/-- A writer sends a request for digest 7 to placement 0, a retire run
completes, and the fence is taken with the request still in flight. The
placement is listed, the request arrives, and the deletion is committed. -/
def unsettledSchedule : List Event :=
  [.write 0 7, .retire, .fence, .inventory 0, .land, .commit]

/-- Without settling write requests the deletion commits with the object
stored. This is the run of
`Hub.Oci.Purge.unsettled_inventory_strands_object`. -/
theorem unsettled_run :
    (traceWith Rules.unsettled (State.initial [0] []) unsettledSchedule).1 =
        List.replicate 6 .accepted ∧
      (traceWith Rules.unsettled (State.initial [0] []) unsettledSchedule).2.phase = .committed ∧
      (traceWith Rules.unsettled (State.initial [0] []) unsettledSchedule).2.objects =
        [(0, 7)] := by
  decide

/-- Under the strict rules the listing is refused while the request is in
flight, and the deletion does not commit. -/
theorem unsettled_refused :
    (traceWith Rules.strict (State.initial [0] []) unsettledSchedule).1.drop 3 =
        [.refused .writesUnsettled, .accepted, .refused .inventoryMissing] ∧
      (traceWith Rules.strict (State.initial [0] []) unsettledSchedule).2.phase = .fenced := by
  decide

end Purge

/-! ## The upload session -/

namespace Upload

/-- The rule of the upload session that a replay can drop. -/
structure Rules where
  /-- The holder of the completion claim can renew it. -/
  renewableClaim : Bool
  deriving DecidableEq, Repr

/-- The rules of the specification. -/
def Rules.strict : Rules :=
  { renewableClaim := true }

/-- The rules of a claim that is taken once and never renewed. -/
def Rules.noRenewal : Rules :=
  { renewableClaim := false }

/-- Decides one step under the rules. Without renewal the design has no
`renew` step. -/
def verdict (rules : Rules) (s : State) (e : Event) : Verdict Refusal :=
  match e with
  | .renew _ _ => if rules.renewableClaim then Verdict.ofCheck (check s e) else .notAStep
  | _ => Verdict.ofCheck (check s e)

/-- Replays a schedule of one upload session under the rules. -/
def traceWith (rules : Rules) (tm : Timing) (s : State) (events : List Event) :
    List (Verdict Refusal) × State :=
  replayWith (verdict rules) (apply tm) s events

/-- Under either rule an accepted step is a step of the session: dropping
renewal removes a step and adds none. -/
theorem accepted_step {rules : Rules} {s : State} {e : Event}
    (accepted : verdict rules s e = .accepted) : Allowed s e := by
  have protocol : Verdict.ofCheck (check s e) = .accepted → Allowed s e :=
    fun ok => check_sound (Verdict.ofCheck_accepted ok)
  cases e <;> first | exact protocol accepted | skip
  next claim now =>
    simp only [verdict] at accepted
    split at accepted
    · exact protocol accepted
    · cases accepted

/-- A replay takes only steps of the session under either rule. -/
theorem reaches (rules : Rules) (tm : Timing) (s : State) (events : List Event) :
    Star (Step tm) s (traceWith rules tm s events).2 :=
  replayWith_reaches (rel := Step tm) (fun _ e accepted => ⟨e, accepted_step accepted, rfl⟩)
    events s

/-- A holder claims at reading 0 work that takes 1000 seconds and writes the
canonical object. It tries to renew at reading 800. A sweeper tries to fail
the session at reading 1000, and the holder to finish at that reading. -/
def longPushSchedule : List Event :=
  [.claim 0 1000, .materialize, .renew 1 800, .fail 1000, .finish 1 1000 false]

/-- Without renewal the claim ends at reading 900, the sweeper fails the
session, and the finish is refused: the object is written, the push failed,
and its quota is released. This is the run of
`Hub.Oci.Upload.unrenewed_run`. -/
theorem no_renewal_run :
    (traceWith Rules.noRenewal Timing.standard (State.initial 3600) longPushSchedule).1 =
        [.accepted, .accepted, .notAStep, .accepted, .refused .notCompleting] ∧
      (traceWith Rules.noRenewal Timing.standard (State.initial 3600) longPushSchedule).2.phase =
        .failed ∧
      (traceWith Rules.noRenewal Timing.standard (State.initial 3600) longPushSchedule).2.quota =
        .released := by
  decide

/-- With renewal the same schedule refuses the sweeper and the push
completes. -/
theorem renewal_run :
    (traceWith Rules.strict Timing.standard (State.initial 3600) longPushSchedule).1 =
        [.accepted, .accepted, .accepted, .refused .notExpired, .accepted] ∧
      (traceWith Rules.strict Timing.standard (State.initial 3600) longPushSchedule).2.phase =
        .complete ∧
      (traceWith Rules.strict Timing.standard (State.initial 3600) longPushSchedule).2.quota =
        .committed := by
  decide

end Upload

/-! ## Provider inventory -/

namespace Inventory

/-- The rule of the inventory build that a replay can drop. -/
structure Rules where
  /-- The lease token is unique to the acquisition. -/
  uniqueToken : Bool
  deriving DecidableEq, Repr

/-- The rules of the specification. -/
def Rules.strict : Rules :=
  { uniqueToken := true }

/-- The rules with a token derived from the placement. -/
def Rules.derivedToken : Rules :=
  { uniqueToken := false }

/-- Decides one step. The guards are the protocol's under either rule; the
dropped rule changes which token an acquisition receives. -/
def verdict (s : State) (e : Event) : Verdict Refusal :=
  Verdict.ofCheck (check s e)

/-- Replays a schedule of builders and writers under the rules. -/
def traceWith (rules : Rules) (s : State) (events : List Event) :
    List (Verdict Refusal) × State :=
  replayWith verdict (apply rules.uniqueToken) s events

/-- An accepted step is a step of the protocol with the token rule in
force. -/
theorem accepted_step (rules : Rules) {s : State} {e : Event}
    (accepted : verdict s e = .accepted) : Step rules.uniqueToken s (apply rules.uniqueToken s e) :=
  ⟨e, check_sound (Verdict.ofCheck_accepted accepted), rfl⟩

/-- A replay takes only steps of the protocol with the token rule in force:
`Step true` is the specification and `Step false` the refuted design. -/
theorem reaches (rules : Rules) (s : State) (events : List Event) :
    Star (Step rules.uniqueToken) s (traceWith rules s events).2 :=
  replayWith_reaches (rel := Step rules.uniqueToken)
    (fun _ _ accepted => accepted_step rules accepted)
    events s

/-- With a derived token the stalled holder seals the other holder's empty
generation: it is complete, current, and lists nothing, for a placement that
holds two objects. This is the run of
`Hub.Oci.Inventory.derived_token_seals_incomplete`. -/
theorem derived_run :
    (traceWith Rules.derivedToken (State.initial [10, 11]) stalledSeal).1 =
        List.replicate 5 .accepted ∧
      (traceWith Rules.derivedToken (State.initial [10, 11]) stalledSeal).2.generation =
        ⟨0, [], true⟩ ∧
      (traceWith Rules.derivedToken (State.initial [10, 11]) stalledSeal).2.objects =
        [10, 11] := by
  decide

/-- With a unique token the stalled holder's seal is refused and the
generation is not complete. -/
theorem unique_run :
    (traceWith Rules.strict (State.initial [10, 11]) stalledSeal).1[4]? =
        some (.refused .notHolder) ∧
      (traceWith Rules.strict (State.initial [10, 11]) stalledSeal).2.generation.sealed =
        false := by
  decide

end Inventory

end Hub.Oci
