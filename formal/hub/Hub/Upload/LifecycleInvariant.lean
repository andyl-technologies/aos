import Hub.Upload.Lifecycle

/-!
# What holds of a staging upload

`Inv` is what holds of the staging upload of `Hub.Upload.Lifecycle` in every
state the protocol reaches, at a qualified provider or under the fail-closed
rule (`Setup.Safe`). The theorems below are its consequences. Each is one of
the promises `Hub.Upload.Complete` makes about a staging object, now with
the create effect, the part capabilities, and late part requests in the
picture.

**The create effect is settled before anything depends on it.** While its
outcome is unknown no part is granted, cleanup does not begin, no leak is
recorded, and the session does not end (`unknown_create_blocks`). An ended
session's create is recorded done or settled as not performed, with no
request in flight (`create_settled_before_end`).

**The staging upload is accounted for.** An ended session's upload is gone,
or a leak is recorded for it (`accounted`). "Gone" stays true: nothing
re-creates stored bytes after the removal was recorded, because a qualified
provider ignores late parts and the fail-closed rule does not start the
removal until none can arrive.

**What was verified is what is staged.** While the completed object exists
it is exactly the object that was verified (`verified_is_staged`), and a late
part request does not change a completed or removed upload
(`late_part_harmless`). This is the condition `stage.isOpen` of the `upload`
step in `Hub.Upload.Complete`, derived here instead of assumed.

**Parts are bound to their content.** A part is granted only while the
session is live and its staging upload is recorded created
(`grant_needs_created`); granting it again for the same checksum changes
nothing and a different checksum is refused (`grant_retry_keeps_parts`,
`changed_content_refused`); after the freeze no part is granted or reported
(`frozen_refuses_parts`); and the freeze needs every granted part reported
(`freeze_needs_reports`).

**Removal never touches a live session.** While the session is live or
frozen, no step leaves its staging upload removed (`live_bytes_kept`), and a
sweep request takes effect only for an ended session (`sweep_spares_live`).

**The lifecycle is the staging object of `Hub.Upload.Complete`.** `view`
maps the upload to the `Stage` of that module, and `view_step` shows every
step does to it one of the four things that module's steps do: nothing, a
client `upload` to an open object, the close, or the removal.

## Without the qualification

`Setup.unqualified` is a provider that lets a late part request take effect
on a completed or aborted upload, with a journal that does not wait.

* `unqualified_part_resurrects`: a part request lands after the removal was
  confirmed and the session ended. Bytes are stored again under the staging
  key and nothing records them.
* `unqualified_part_corrupts`: a part request lands after the completed
  object was verified. The object that would be promoted is not the one
  verified.

`Setup.failClosed` is the same provider with the rule applied.
`failClosed_refuses_early` shows the same two runs refused at the step that
would have been unsafe, and `failClosed_after_wait` shows the session
completing once the wait has passed, with the late part request refused by
then.

## Theorems

* `Inv.init`, `Inv.step`, `Inv.reach`: the invariant holds in every reachable
  state. One lemma per step (`Inv.createBegin_` to `Inv.tick_`) carries the
  proof.
* `unknown_create_blocks`: a pending create blocks grants, cleanup, the leak record, and the end.
* `create_settled_before_end`: an ended session's create is settled and has no request in flight.
* `accounted`: an ended session's staging upload is gone or recorded as a leak.
* `verified_is_staged`: the completed object, while it exists, is the one verified.
* `late_part_harmless`: a late part request leaves a completed or removed upload as it was.
* `grant_needs_created`, `grant_retry_keeps_parts`, `changed_content_refused`:
  parts are granted only for a created upload and are bound to their checksum.
* `frozen_refuses_parts`, `freeze_needs_reports`: the freeze ends granting and
  reporting, and needs every granted part reported.
* `live_bytes_kept`, `sweep_spares_live`: no removal reaches a live or frozen
  session's staging upload.
* `view_step`: every step does to the staging object what a step of `Hub.Upload.Complete` does.
* `unqualified_part_resurrects`, `unqualified_part_corrupts`: what breaks at an
  unqualified provider without the rule.
* `failClosed_refuses_early`, `failClosed_after_wait`: the fail-closed rule
  refuses those runs and still completes.
-/

namespace Hub.Upload.Lifecycle

open Hub.Store (Body)

variable {su : Setup} {s : State}

/-- What holds in every reachable state, at a qualified provider or under
the fail-closed rule. -/
structure Inv (su : Setup) (s : State) : Prop where
  /-- A create request in flight belongs to a pending create. -/
  flightC : s.createFlight = true → s.create = .pending
  /-- While a create request is in flight, no upload exists. -/
  flightAbsent : s.createFlight = true → s.stage = none
  /-- A create that is idle created nothing. -/
  idleC : s.create = .idle → s.stage = none
  /-- A create recorded done created an upload. -/
  doneC : s.create = .done → s.stage ≠ none
  /-- While the create is pending the session has not ended, and no removal
  or leak record exists. -/
  pendC : s.create = .pending →
    s.phase ≠ .ended ∧ s.clean = .idle ∧ s.cleanFlight = false ∧ s.leak = none
  /-- Before the session winds down nothing is removed and no leak is
  recorded. -/
  early : s.phase = .live ∨ s.phase = .frozen →
    s.clean = .idle ∧ s.cleanFlight = false ∧ s.leak = none ∧ s.stage ≠ some .removed
  /-- While parts may be granted, the upload is not being closed. -/
  liveOpen : s.phase = .live →
    s.close = .idle ∧ s.closeFlight = false ∧ isClosed s.stage = false ∧ s.verified = none
  /-- The sweep runs only after the session ended. -/
  notEnded : s.phase ≠ .ended → s.sweep = .idle ∧ s.sweepFlight = false
  /-- At an unqualified provider, once the upload is completed or removed,
  or a request to do so is in flight, no part request can land any more. -/
  dead : su.qualified = false →
    isClosed s.stage = true ∨ s.stage = some .removed ∨ s.closeFlight = true ∨
      s.cleanFlight = true ∨ s.sweepFlight = true →
    s.lastExpiry + su.partTimeout < s.now
  /-- What was verified is the completed object, until it is removed. -/
  verifiedStage : ∀ c, s.verified = some c → s.stage = some (.closed c) ∨ s.stage = some .removed
  /-- A removal recorded as done left nothing stored. -/
  cleanDone : s.clean = .done → gone s.stage = true
  /-- A removal request in flight belongs to a removal on record. -/
  flightK : s.cleanFlight = true → s.clean ≠ .idle
  /-- A sweep request in flight belongs to a sweep on record. -/
  flightS : s.sweepFlight = true → s.sweep ≠ .idle
  /-- A removed upload was removed by an effect that is still on record. -/
  removedTracked : s.stage = some .removed → s.clean ≠ .idle ∨ s.sweep ≠ .idle
  /-- An ended session's create is settled, and its staging upload is gone
  or recorded as a leak. -/
  ended : s.phase = .ended → s.create ≠ .pending ∧ (s.leak.isSome = true ∨ gone s.stage = true)

/-! ## One lemma per step -/

/-- `createBegin` keeps the invariant. -/
theorem Inv.createBegin_ (inv : Inv su s)
    (allowed : Allowed su s .createBegin) : Inv su (apply su s .createBegin) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `createLand` keeps the invariant. -/
theorem Inv.createLand_ (inv : Inv su s)
    (allowed : Allowed su s .createLand) : Inv su (apply su s .createLand) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  cases q : su.qualified
  all_goals
    rcases stage : s.stage with _ | (_ | _ | _) <;> constructor <;>
      (try simp_all [apply, created, gone, isClosed]) <;>
      (try omega)

/-- `createDrop` keeps the invariant. -/
theorem Inv.createDrop_ (inv : Inv su s)
    (allowed : Allowed su s .createDrop) : Inv su (apply su s .createDrop) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `createFinish` keeps the invariant. -/
theorem Inv.createFinish_ (inv : Inv su s)
    (allowed : Allowed su s .createFinish) : Inv su (apply su s .createFinish) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  cases q : su.qualified
  all_goals
    rcases stage : s.stage with _ | (_ | _ | _) <;> constructor <;>
      (try simp_all [apply, gone, isClosed]) <;>
      (try omega)

/-- `createGiveUp` keeps the invariant. -/
theorem Inv.createGiveUp_ (inv : Inv su s)
    (allowed : Allowed su s .createGiveUp) : Inv su (apply su s .createGiveUp) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `grant` keeps the invariant. -/
theorem Inv.grant_ {part checksum jnow : Nat} (inv : Inv su s)
    (allowed : Allowed su s (.grant part checksum jnow)) :
    Inv su (apply su s (.grant part checksum jnow)) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `partLand` keeps the invariant. -/
theorem Inv.partLand_ {content : Body} (inv : Inv su s)
    (allowed : Allowed su s (.partLand content)) : Inv su (apply su s (.partLand content)) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  cases q : su.qualified
  all_goals
    rcases stage : s.stage with _ | (_ | _ | _) <;> constructor <;>
      (try simp_all [apply, landed, gone, isClosed]) <;>
      (try omega)

/-- `report` keeps the invariant. -/
theorem Inv.report_ {part : Nat} (inv : Inv su s)
    (allowed : Allowed su s (.report part)) : Inv su (apply su s (.report part)) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `freeze` keeps the invariant. -/
theorem Inv.freeze_ (inv : Inv su s)
    (allowed : Allowed su s .freeze) : Inv su (apply su s .freeze) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `abort` keeps the invariant. -/
theorem Inv.abort_ (inv : Inv su s)
    (allowed : Allowed su s .abort) : Inv su (apply su s .abort) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  cases q : su.qualified
  all_goals
    rcases stage : s.stage with _ | (_ | _ | _) <;> constructor <;>
      (try simp_all [apply, gone, isClosed]) <;>
      (try omega) <;>
      (try (rcases allowed with h | h <;> simp_all))

/-- `closeBegin` keeps the invariant. -/
theorem Inv.closeBegin_ {jnow : Nat} (safe : su.Safe) (inv : Inv su s)
    (allowed : Allowed su s (.closeBegin jnow)) : Inv su (apply su s (.closeBegin jnow)) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  rcases safe with q | w
  all_goals
    rcases stage : s.stage with _ | (_ | _ | _) <;> constructor <;>
      (try simp_all [apply, gone, isClosed, Quiet, Past]) <;>
      (try omega) <;>
      (try (intro q; simp_all <;> omega))

/-- `closeLand` keeps the invariant. -/
theorem Inv.closeLand_ (inv : Inv su s)
    (allowed : Allowed su s .closeLand) : Inv su (apply su s .closeLand) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  cases q : su.qualified
  all_goals
    rcases stage : s.stage with _ | (_ | _ | _) <;> constructor <;>
      (try simp_all [apply, gone, isClosed, Stage.close]) <;>
      (try omega)

/-- `closeDrop` keeps the invariant. -/
theorem Inv.closeDrop_ (inv : Inv su s)
    (allowed : Allowed su s .closeDrop) : Inv su (apply su s .closeDrop) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `closeFinish` keeps the invariant. -/
theorem Inv.closeFinish_ (inv : Inv su s)
    (allowed : Allowed su s .closeFinish) : Inv su (apply su s .closeFinish) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `closeGiveUp` keeps the invariant. -/
theorem Inv.closeGiveUp_ (inv : Inv su s)
    (allowed : Allowed su s .closeGiveUp) : Inv su (apply su s .closeGiveUp) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `verify` keeps the invariant. -/
theorem Inv.verify_ (inv : Inv su s)
    (allowed : Allowed su s .verify) : Inv su (apply su s .verify) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  cases q : su.qualified
  all_goals
    rcases stage : s.stage with _ | (_ | _ | _) <;> constructor <;>
      (try simp_all [apply, gone, isClosed, Stage.closedBody]) <;>
      (try omega)

/-- `promoted` keeps the invariant. -/
theorem Inv.promoted_ (inv : Inv su s)
    (allowed : Allowed su s .promoted) : Inv su (apply su s .promoted) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `cleanBegin` keeps the invariant. -/
theorem Inv.cleanBegin_ {jnow : Nat} (safe : su.Safe) (inv : Inv su s)
    (allowed : Allowed su s (.cleanBegin jnow)) : Inv su (apply su s (.cleanBegin jnow)) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  rcases safe with q | w
  all_goals
    rcases stage : s.stage with _ | (_ | _ | _) <;> constructor <;>
      (try simp_all [apply, gone, isClosed, Quiet, Past]) <;>
      (try omega) <;>
      (try (intro q; simp_all <;> omega))

/-- `cleanLand` keeps the invariant. -/
theorem Inv.cleanLand_ (inv : Inv su s)
    (allowed : Allowed su s .cleanLand) : Inv su (apply su s .cleanLand) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  cases q : su.qualified
  all_goals
    rcases stage : s.stage with _ | (_ | _ | _) <;> constructor <;>
      (try simp_all [apply, removed, gone, isClosed]) <;>
      (try omega)

/-- `cleanDrop` keeps the invariant. -/
theorem Inv.cleanDrop_ (inv : Inv su s)
    (allowed : Allowed su s .cleanDrop) : Inv su (apply su s .cleanDrop) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `cleanFinish` keeps the invariant. -/
theorem Inv.cleanFinish_ (inv : Inv su s)
    (allowed : Allowed su s .cleanFinish) : Inv su (apply su s .cleanFinish) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `cleanGiveUp` keeps the invariant. -/
theorem Inv.cleanGiveUp_ (inv : Inv su s)
    (allowed : Allowed su s .cleanGiveUp) : Inv su (apply su s .cleanGiveUp) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> (try simp_all [apply]) <;>
    (try (intro h; rw [h] at allowed; simp [gone] at allowed))

/-- `recordLeak` keeps the invariant. -/
theorem Inv.recordLeak_ {size : Nat} (inv : Inv su s)
    (allowed : Allowed su s (.recordLeak size)) : Inv su (apply su s (.recordLeak size)) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `finish` keeps the invariant. -/
theorem Inv.finish_ (inv : Inv su s)
    (allowed : Allowed su s .finish) : Inv su (apply su s .finish) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  cases q : su.qualified
  all_goals
    rcases stage : s.stage with _ | (_ | _ | _) <;> constructor <;>
      (try simp_all [apply, gone, isClosed, State.disposed]) <;>
      (try omega)

/-- `sweepBegin` keeps the invariant. -/
theorem Inv.sweepBegin_ {jnow : Nat} (inv : Inv su s)
    (allowed : Allowed su s (.sweepBegin jnow)) : Inv su (apply su s (.sweepBegin jnow)) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  cases q : su.qualified
  all_goals
    rcases stage : s.stage with _ | (_ | _ | _) <;> constructor <;>
      (try simp_all [apply, gone, isClosed, Past]) <;>
      (try omega)

/-- `sweepLand` keeps the invariant. -/
theorem Inv.sweepLand_ (inv : Inv su s)
    (allowed : Allowed su s .sweepLand) : Inv su (apply su s .sweepLand) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  cases q : su.qualified
  all_goals
    rcases stage : s.stage with _ | (_ | _ | _) <;> constructor <;>
      (try simp_all [apply, removed, gone, isClosed]) <;>
      (try omega)

/-- `sweepDrop` keeps the invariant. -/
theorem Inv.sweepDrop_ (inv : Inv su s)
    (allowed : Allowed su s .sweepDrop) : Inv su (apply su s .sweepDrop) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `sweepFinish` keeps the invariant. -/
theorem Inv.sweepFinish_ (inv : Inv su s)
    (allowed : Allowed su s .sweepFinish) : Inv su (apply su s .sweepFinish) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> simp_all [apply]

/-- `sweepGiveUp` keeps the invariant. -/
theorem Inv.sweepGiveUp_ (inv : Inv su s)
    (allowed : Allowed su s .sweepGiveUp) : Inv su (apply su s .sweepGiveUp) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  simp [Allowed, conditions] at allowed
  constructor <;> (try simp_all [apply]) <;>
    (try (intro h; rw [h] at allowed; simp [gone] at allowed))

/-- `tick` keeps the invariant. -/
theorem Inv.tick_ {elapsed : Nat} (inv : Inv su s)
    (_allowed : Allowed su s (.tick elapsed)) : Inv su (apply su s (.tick elapsed)) := by
  obtain ⟨flightC, flightAbsent, idleC, doneC, pendC, early, liveOpen, notEnded, dead,
    verifiedStage, cleanDone, flightK, flightS, removedTracked, ended⟩ := inv
  cases q : su.qualified
  all_goals
    rcases stage : s.stage with _ | (_ | _ | _) <;> constructor <;>
      (try simp_all [apply, gone, isClosed]) <;>
      (try omega) <;>
      (try (intro h; have := dead h; omega))

/-- A session just admitted satisfies the invariant. -/
theorem Inv.init : Inv su .init := by
  constructor <;> simp [State.init, isClosed, gone]

/-- Every step keeps the invariant. -/
theorem Inv.step (safe : su.Safe) (inv : Inv su s) {e : Event} (allowed : Allowed su s e) :
    Inv su (apply su s e) := by
  cases e with
  | createBegin => exact inv.createBegin_ allowed
  | createLand => exact inv.createLand_ allowed
  | createDrop => exact inv.createDrop_ allowed
  | createFinish => exact inv.createFinish_ allowed
  | createGiveUp => exact inv.createGiveUp_ allowed
  | grant part checksum jnow => exact inv.grant_ allowed
  | partLand content => exact inv.partLand_ allowed
  | report part => exact inv.report_ allowed
  | freeze => exact inv.freeze_ allowed
  | abort => exact inv.abort_ allowed
  | closeBegin jnow => exact inv.closeBegin_ safe allowed
  | closeLand => exact inv.closeLand_ allowed
  | closeDrop => exact inv.closeDrop_ allowed
  | closeFinish => exact inv.closeFinish_ allowed
  | closeGiveUp => exact inv.closeGiveUp_ allowed
  | verify => exact inv.verify_ allowed
  | promoted => exact inv.promoted_ allowed
  | cleanBegin jnow => exact inv.cleanBegin_ safe allowed
  | cleanLand => exact inv.cleanLand_ allowed
  | cleanDrop => exact inv.cleanDrop_ allowed
  | cleanFinish => exact inv.cleanFinish_ allowed
  | cleanGiveUp => exact inv.cleanGiveUp_ allowed
  | recordLeak size => exact inv.recordLeak_ allowed
  | finish => exact inv.finish_ allowed
  | sweepBegin jnow => exact inv.sweepBegin_ allowed
  | sweepLand => exact inv.sweepLand_ allowed
  | sweepDrop => exact inv.sweepDrop_ allowed
  | sweepFinish => exact inv.sweepFinish_ allowed
  | sweepGiveUp => exact inv.sweepGiveUp_ allowed
  | tick elapsed => exact inv.tick_ allowed

/-- The invariant holds in every reachable state. -/
theorem Inv.reach (safe : su.Safe) (run : Star (Step su) .init s) : Inv su s := by
  refine Star.invariant (inv := Inv su) ?_ run Inv.init
  rintro a b inv ⟨e, allowed, rfl⟩
  exact inv.step safe allowed

/-! ## The create effect -/

/-- While the create's outcome is unknown, no part is granted, cleanup does
not begin, no leak is recorded, and the session does not end. -/
theorem unknown_create_blocks (unknown : s.create = .pending) :
    (∀ part checksum jnow, ¬Allowed su s (.grant part checksum jnow)) ∧
      (∀ jnow, ¬Allowed su s (.cleanBegin jnow)) ∧ (∀ size, ¬Allowed su s (.recordLeak size)) ∧
      ¬Allowed su s .finish := by
  refine ⟨?_, ?_, ?_, ?_⟩ <;> intros <;> simp [Allowed, conditions, unknown]

/-- An ended session's create is settled, and no create request can still
take effect. -/
theorem create_settled_before_end (inv : Inv su s) (over : s.phase = .ended) :
    s.create ≠ .pending ∧ s.createFlight = false := by
  have settled := (inv.ended over).1
  refine ⟨settled, ?_⟩
  cases flight : s.createFlight with
  | false => rfl
  | true => exact absurd (inv.flightC flight) settled

/-- An ended session's staging upload is gone, or it is recorded as a
leak. -/
theorem accounted (inv : Inv su s) (over : s.phase = .ended) :
    gone s.stage = true ∨ s.leak.isSome = true :=
  (inv.ended over).2.symm

/-! ## The completed object -/

/-- While the completed object exists, it is the object that was
verified. -/
theorem verified_is_staged (inv : Inv su s) {c : Body} (verified : s.verified = some c)
    (present : gone s.stage = false) : s.stage = some (.closed c) := by
  rcases inv.verifiedStage c verified with closed | removed
  · exact closed
  · simp [removed, gone] at present

/-- A part request that completes after the upload was completed or removed
changes nothing: the provider ignores it, or the fail-closed rule made sure
it could not arrive. -/
theorem late_part_harmless (inv : Inv su s) {content : Body}
    (settled : isClosed s.stage = true ∨ s.stage = some .removed)
    (allowed : Allowed su s (.partLand content)) :
    (apply su s (.partLand content)).stage = s.stage := by
  simp [Allowed, conditions] at allowed
  cases q : su.qualified with
  | true =>
    rcases stage : s.stage with _ | (_ | _ | _) <;> simp_all [apply, landed, isClosed]
  | false =>
    have dead := inv.dead q (by
      rcases settled with closed | removed
      · exact .inl closed
      · exact .inr (.inl removed))
    omega

/-! ## Parts -/

/-- A part is granted only while the session is live and its staging upload
is recorded created. -/
theorem grant_needs_created {part checksum jnow : Nat}
    (allowed : Allowed su s (.grant part checksum jnow)) :
    s.phase = .live ∧ s.create = .done ∧ jnow < su.expiresAt := by
  simp [Allowed, conditions] at allowed
  exact ⟨allowed.1, allowed.2.1, allowed.2.2.1⟩

/-- Granting a part again leaves the recorded checksums as they were: a
retry extends the capability and nothing else. -/
theorem grant_retry_keeps_parts {part checksum : Nat} (other jnow : Nat)
    (granted : s.parts.lookup part = some checksum) :
    (apply su s (.grant part other jnow)).parts = s.parts := by
  simp [apply, granted]

/-- A granted part is refused for any other checksum. -/
theorem changed_content_refused {part checksum other jnow : Nat}
    (granted : s.parts.lookup part = some checksum) (differs : other ≠ checksum) :
    ¬Allowed su s (.grant part other jnow) := by
  intro allowed
  simp [Allowed, conditions, granted] at allowed
  exact differs allowed.2.2.2.symm

/-- Once the session is no longer live, no part is granted or reported. -/
theorem frozen_refuses_parts (past : s.phase ≠ .live) :
    (∀ part checksum jnow, ¬Allowed su s (.grant part checksum jnow)) ∧
      ∀ part, ¬Allowed su s (.report part) := by
  refine ⟨?_, ?_⟩ <;> intros <;> simp [Allowed, conditions, past]

/-- The Complete request is frozen only when at least one part was granted
and every granted part was reported. -/
theorem freeze_needs_reports (allowed : Allowed su s .freeze) :
    s.parts ≠ [] ∧ ∀ p ∈ s.parts, p.1 ∈ s.reported := by
  simp [Allowed, conditions] at allowed
  obtain ⟨_, _, some_, all⟩ := allowed
  exact ⟨some_, fun p member => all p.1 p.2 member⟩

/-! ## Removal and the live session -/

/-- A sweep request takes effect only for an ended session. -/
theorem sweep_spares_live (inv : Inv su s) (allowed : Allowed su s .sweepLand) :
    s.phase = .ended := by
  simp [Allowed, conditions] at allowed
  cases over : s.phase <;> first | rfl | simp [inv.notEnded (by simp [over])] at allowed

/-- While the session is live or frozen, no step leaves its staging upload
removed: neither the cleanup nor the sweep reaches a live session's bytes. -/
theorem live_bytes_kept (inv : Inv su s) (live : s.phase = .live ∨ s.phase = .frozen)
    {e : Event} (allowed : Allowed su s e) : (apply su s e).stage ≠ some .removed := by
  have early := inv.early live
  have quiet := inv.notEnded (by rcases live with h | h <;> simp [h])
  have dead := inv.dead
  simp [Allowed] at allowed
  rcases stage : s.stage with _ | (_ | _ | _) <;> cases e <;>
    simp_all [apply, conditions, created, landed, Stage.close] <;>
    split <;> simp_all

/-! ## The staging object of the composite protocol -/

/-- The staging object as `Hub.Upload.Complete` sees it: an upload that
does not exist yet is an open, empty one. -/
def view : Option Stage → Stage
  | none => .open ⟨0, 0⟩
  | some stage => stage

/-- Every step does to the staging object one of the four things a step of
`Hub.Upload.Complete` does: nothing; a client's `upload`, which needs it
open; the close; or the removal. In particular a part request changes only
an open object, which is the condition the composite protocol puts on
`upload`. -/
theorem view_step (inv : Inv su s) {e : Event} (allowed : Allowed su s e) :
    view (apply su s e).stage = view s.stage ∨
      ((view s.stage).isOpen = true ∧ ∃ content, view (apply su s e).stage = .open content) ∨
      view (apply su s e).stage = (view s.stage).close ∨
      view (apply su s e).stage = .removed := by
  cases e with
  | createLand =>
    left
    rcases stage : s.stage with _ | (_ | _ | _) <;> simp [apply, stage, created, view]
  | partLand content =>
    by_cases settled : isClosed s.stage = true ∨ s.stage = some .removed
    · exact .inl (by rw [late_part_harmless inv settled allowed])
    · rcases stage : s.stage with _ | (_ | _ | _) <;>
        simp_all [apply, landed, view, isClosed, Stage.isOpen]
  | closeLand =>
    rcases stage : s.stage with _ | (_ | _ | _)
    · exact .inl (by simp [apply, stage])
    all_goals exact .inr (.inr (.inl (by simp [apply, stage, view, Stage.close])))
  | cleanLand =>
    rcases stage : s.stage with _ | (_ | _ | _) <;> simp [apply, stage, view, removed]
  | sweepLand =>
    rcases stage : s.stage with _ | (_ | _ | _) <;> simp [apply, stage, view, removed]
  | _ => exact .inl rfl

/-! ## Without the qualification -/

/-- A provider that lets a late part request take effect on a completed or
aborted upload, with a journal that does not wait. -/
def Setup.unqualified : Setup :=
  { Setup.standard with qualified := false }

/-- The same provider with the fail-closed rule applied. -/
def Setup.failClosed : Setup :=
  { Setup.standard with qualified := false, waits := true }

/-- A session is created, granted one part, aborted, and cleaned up; then a
part request that was in flight completes. -/
def lateAfterAbort : List Event :=
  [.createBegin, .createLand, .createFinish, .grant 1 7 0, .report 1, .abort, .cleanBegin 0,
   .cleanLand, .cleanFinish, .finish, .partLand ⟨9, 50⟩]

/-- A session uploads its part, freezes, closes, and verifies; then a part
request that was in flight completes. -/
def lateAfterVerify : List Event :=
  [.createBegin, .createLand, .createFinish, .grant 1 7 0, .partLand ⟨7, 100⟩, .report 1,
   .freeze, .closeBegin 0, .closeLand, .closeFinish, .verify, .partLand ⟨9, 100⟩]

/-- At an unqualified provider without the rule, a part request lands after
the removal was confirmed and the session ended: bytes are stored under the
staging key again, and neither the removal record nor a leak record accounts
for them. -/
theorem unqualified_part_resurrects :
    (run Setup.unqualified .init lateAfterAbort).1 = List.replicate 11 none ∧
      (run Setup.unqualified .init lateAfterAbort).2.phase = .ended ∧
      (run Setup.unqualified .init lateAfterAbort).2.clean = .done ∧
      (run Setup.unqualified .init lateAfterAbort).2.leak = none ∧
      (run Setup.unqualified .init lateAfterAbort).2.stage = some (.open ⟨9, 50⟩) := by
  decide

/-- At an unqualified provider without the rule, a part request lands after
the completed object was verified: what a promotion would copy is not what
was verified. -/
theorem unqualified_part_corrupts :
    (run Setup.unqualified .init lateAfterVerify).1 = List.replicate 12 none ∧
      (run Setup.unqualified .init lateAfterVerify).2.verified = some ⟨7, 100⟩ ∧
      (run Setup.unqualified .init lateAfterVerify).2.stage = some (.closed ⟨9, 100⟩) := by
  decide

/-- With the fail-closed rule, both runs are refused at the unsafe step: the
removal and the close do not begin while a part request can still land. -/
theorem failClosed_refuses_early :
    (run Setup.failClosed .init lateAfterAbort).1[6]? = some (some .notQuiet) ∧
      (run Setup.failClosed .init lateAfterAbort).2.phase = .winding ∧
      (run Setup.failClosed .init lateAfterVerify).1[7]? = some (some .notQuiet) ∧
      (run Setup.failClosed .init lateAfterVerify).2.verified = none := by
  decide

/-- With the fail-closed rule the session still completes: once the last
capability's expiry, the part timeout, and the skew have passed, the close
is accepted, and a part request can no longer land. -/
theorem failClosed_after_wait :
    (run Setup.failClosed .init
        [.createBegin, .createLand, .createFinish, .grant 1 7 0, .partLand ⟨7, 100⟩, .report 1,
         .freeze, .tick 606, .closeBegin 606, .closeLand, .closeFinish, .verify,
         .partLand ⟨9, 100⟩]).1 = List.replicate 12 none ++ [some .noPartInFlight] ∧
      (run Setup.failClosed .init
        [.createBegin, .createLand, .createFinish, .grant 1 7 0, .partLand ⟨7, 100⟩, .report 1,
         .freeze, .tick 606, .closeBegin 606, .closeLand, .closeFinish, .verify,
         .partLand ⟨9, 100⟩]).2.stage = some (.closed ⟨7, 100⟩) := by
  decide

end Hub.Upload.Lifecycle
