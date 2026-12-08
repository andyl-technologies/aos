import Hub.Publish.Liveness

/-!
# Registry publication: why each rule is there

Each section weakens one rule of `Hub.Publish.Publication` to a simpler
behavior and exhibits a concrete run that reaches a state the full design
excludes. The runs are short and executable; the reference executable
replays the same schedules against the full design, where the offending step
is refused.

* **A slot that lapses.** If the pointer slot may be taken by another
  publication once its expiry has passed on the taker's clock, and nothing
  fails the first holder, two publications are in the pointer phase at once.
  Each holds a pending watermark on a placement the other needs, and neither
  can finish. This is what a publish lease that only gates admission amounts
  to; `Hub.Lease.admission_only_double_write` is the same failure in general.
* **An abort that restores nothing.** If aborting a publication only marks
  it failed and frees the slot, the pointers it wrote stay in the store, the
  watermark stays pending for it, and the next publication can never advance
  that placement.
* **Ready before head.** If marking a publication `ready` and making it the
  head are two transactions and the process dies between them, the
  publication is ready and not current. A sibling created against the same
  parent then commits, and the registry has a ready publication behind its
  head.
* **No reaper.** If nothing fails a publication at its deadline, a publisher
  that walked away leaves its publication `preparing` forever: no background
  step moves it.
* **An epoch bumped by every failure.** If failing any publication bumps the
  slot's epoch, giving up a publication that is still `preparing` revokes the
  token of an unrelated publication that is writing pointers. That
  publication can then do nothing until recovery fails it, so any publisher
  can cancel every pointer phase of the registry. The design bumps the epoch
  only when the slot's holder is failed.

## Theorems

* `lapsing_slot_two_pointer_phases`: a slot that lapses yields two
  publications writing pointers, each blocking the other.
* `abort_without_restore_strands_placement`: an abort that restores nothing
  leaves a failed publication's pointers installed and its placement
  unusable.
* `ready_without_flip_is_overtaken`: a ready publication that is not the head
  is overtaken by a sibling.
* `no_reaper_stuck`: without the deadline, an abandoned publication never
  leaves `preparing`.
* `sibling_abort_revokes_holder`: with an epoch bumped by every failure,
  giving up a `preparing` publication revokes the slot holder's token.
* `sibling_failure_keeps_holder`: in the design, failing another publication
  leaves the holder's token valid.
-/

namespace Hub.Publish.Publication

/-! ## A slot that lapses -/

/-- The guard with the slot handed over once its expiry has passed on the
taker's clock. -/
def AllowedLapsing (s : State) : Event → Prop
  | .openPointers id now =>
    s.phase id = some .preparing ∧ (s.slot = none ∨ s.slotExpires ≤ now) ∧
      (s.pubs id).parent = s.head ∧ complete (s.pubs id)
  | e => Allowed s e

/-- The weakened guard is decided by evaluating it. -/
instance (s : State) (e : Event) : Decidable (AllowedLapsing s e) := by
  cases e <;> unfold AllowedLapsing <;> infer_instance

/-- One step under the lapsing slot. -/
def StepLapsing (tm : Timing) (s t : State) : Prop :=
  ∃ e, AllowedLapsing s e ∧ t = apply tm s e

/-- Publication 1 takes the slot and marks placement 1 pending. 300 seconds
later publication 2 takes the lapsed slot and marks placement 2 pending. -/
def lapsingSchedule : List Event :=
  [ .create 1 none [1, 2] 0, .create 2 none [1, 2] 0, .openPointers 1 0, .beginAdvance 1 1 1,
    .openPointers 2 300, .beginAdvance 2 2 2 ]

/-- With a slot that lapses, two publications are writing pointers at once.
Each holds a pending watermark on a placement the other requires, the second
cannot advance the first's placement, and the first no longer holds the
slot. -/
theorem lapsing_slot_two_pointer_phases :
    ∃ s, Star (StepLapsing .standard) (State.initial [1, 2]) s ∧
      s.phase 1 = some .writingPointers ∧ s.phase 2 = some .writingPointers ∧
      (s.wm 1).pending = some 1 ∧ (s.wm 2).pending = some 2 ∧
      ¬ AllowedLapsing s (.beginAdvance 2 2 1) ∧ ¬ holds s 1 1 :=
  ⟨run (apply .standard) (State.initial [1, 2]) lapsingSchedule,
    star_run (allowed := AllowedLapsing) (by decide), by decide, by decide, by decide, by decide,
    by decide, by decide⟩

/-! ## An abort that restores nothing -/

/-- The effect with an abort that only marks the publication failed and frees
the slot. -/
def applyNoRestore (tm : Timing) (s : State) : Event → State
  | .abort id _ => { s with phase := setPhase s id .failed, slot := none }
  | e => apply tm s e

/-- One step with the abort that restores nothing. -/
def StepNoRestore (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = applyNoRestore tm s e

/-- Publication 1 writes its pointers to placement 1 and is aborted before it
verifies them. Publication 2 is created and takes the slot. -/
def noRestoreSchedule : List Event :=
  [ .create 1 none [1] 0, .openPointers 1 0, .beginAdvance 1 1 1, .dispatch 1 1 1, .land 1,
    .settle 1, .abort 1 1, .create 2 none [1] 0, .openPointers 2 0 ]

/-- With an abort that restores nothing, the failed publication's pointers
stay physically installed while it is not the head, the watermark stays
pending for it, and the next publication cannot advance the placement. -/
theorem abort_without_restore_strands_placement :
    ∃ s, Star (StepNoRestore .standard) (State.initial [1]) s ∧
      s.phase 1 = some .failed ∧ s.head = none ∧ s.pointer 1 = some 1 ∧
      (s.wm 1).pending = some 1 ∧ ¬ Allowed s (.beginAdvance 2 2 1) :=
  ⟨run (applyNoRestore .standard) (State.initial [1]) noRestoreSchedule,
    star_run (allowed := Allowed) (by decide), by decide, by decide, by decide, by decide,
    by decide⟩

/-! ## Ready before head -/

/-- The effect where the commit of one publication dies after marking it
ready and freeing the slot, before the head moves. -/
def applyCrashed (victim : Nat) (tm : Timing) (s : State) : Event → State
  | .commit id token =>
    if id = victim then { s with phase := setPhase s id .ready, slot := none }
    else apply tm s (.commit id token)
  | e => apply tm s e

/-- One step where the victim's commit dies between its two transactions. -/
def StepCrashed (victim : Nat) (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = applyCrashed victim tm s e

/-- Publication 1 installs its pointers and its commit dies after `ready`.
Publication 2, created against the same parent, installs its own pointers
and commits. -/
def crashedSchedule : List Event :=
  [ .create 1 none [1] 0, .openPointers 1 0, .beginAdvance 1 1 1, .dispatch 1 1 1, .land 1,
    .settle 1, .finalize 1 1 1, .commit 1 1,
    .create 2 none [1] 0, .openPointers 2 0, .beginAdvance 2 2 1, .dispatch 2 2 1, .land 1,
    .settle 1, .finalize 2 2 1, .commit 2 2 ]

/-- With `ready` and the head flip in two transactions, a crash between them
leaves a ready publication that a sibling overtakes: publication 1 is ready
and publication 2 is the head. -/
theorem ready_without_flip_is_overtaken :
    ∃ s, Star (StepCrashed 1 .standard) (State.initial [1]) s ∧
      s.phase 1 = some .ready ∧ s.head = some 2 :=
  ⟨run (applyCrashed 1 .standard) (State.initial [1]) crashedSchedule,
    star_run (allowed := Allowed) (by decide), by decide, by decide⟩

/-! ## No reaper -/

/-- One background step when nothing fails a publication at its deadline. -/
def StepNoReaper (tm : Timing) (s t : State) : Prop :=
  ∃ e, Auto e ∧ (∀ id now, e ≠ .expire id now) ∧ Allowed s e ∧ t = apply tm s e

/-- Without the deadline, a publication whose publisher walked away never
leaves `preparing`: no background step moves it, so it blocks the registry's
index for as long as the registry exists. -/
theorem no_reaper_stuck {tm : Timing} {s t : State} {id : Nat}
    (abandoned : s.phase id = some .preparing) (run : Star (StepNoReaper tm) s t) :
    t.phase id = some .preparing := by
  induction run with
  | refl => exact abandoned
  | tail _ step ih =>
    obtain ⟨e, auto, noExpire, allowed, rfl⟩ := step
    cases e <;> simp only [Auto] at auto <;> simp only [Allowed] at allowed <;>
      simp only [apply] <;> (try split) <;> grind [setPhase]

/-! ## An epoch bumped by every failure -/

/-- The effect where failing any publication bumps the slot's epoch, whether
or not that publication holds the slot. -/
def applyBumpAlways (tm : Timing) (s : State) : Event → State
  | .abort id _ => { failed s id with epoch := s.epoch + 1 }
  | .expire id _ => { failed s id with epoch := s.epoch + 1 }
  | e => apply tm s e

/-- One step where every failure bumps the epoch. -/
def StepBumpAlways (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = applyBumpAlways tm s e

/-- Publication 1 takes the slot with token 1. Publication 2, still
`preparing`, is given up by its own publisher. -/
def bumpSchedule : List Event :=
  [ .create 1 none [1] 0, .create 2 none [1] 0, .openPointers 1 0, .abort 2 0 ]

/-- With an epoch bumped by every failure, giving up an unrelated `preparing`
publication revokes the token of the publication that holds the slot: it is
still writing pointers and still names the slot, and every step it takes is
refused until recovery fails it at its deadline. -/
theorem sibling_abort_revokes_holder :
    ∃ s, Star (StepBumpAlways .standard) (State.initial [1]) s ∧
      s.slot = some 1 ∧ s.phase 1 = some .writingPointers ∧ ¬ holds s 1 1 ∧
      ¬ Allowed s (.beginAdvance 1 1 1) :=
  ⟨run (applyBumpAlways .standard) (State.initial [1]) bumpSchedule,
    star_run (allowed := Allowed) (by decide), by decide, by decide, by decide, by decide⟩

/-- In the design, failing another publication leaves the holder's token
valid. -/
theorem sibling_failure_keeps_holder {s : State} {id other token : Nat}
    (held : holds s id token) (distinct : other ≠ id) : holds (failed s other) id token := by
  simp only [holds, failed, setPhase] at *
  grind

end Hub.Publish.Publication
