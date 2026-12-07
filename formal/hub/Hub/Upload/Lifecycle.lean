import Hub.Upload.Complete

/-!
# The staging upload, from creation to reclamation

`Hub.Upload.Complete` treats a session's staging object as something that
is simply there, changed by one `upload` step while it is open. This module
is the staging object's own protocol, with the parts that abstraction leaves
out: the effect that creates the multipart upload and may or may not have
happened; the per-part capabilities and what the journal records about
them; part requests that are still in flight at the provider when the
upload is closed or aborted; and the reclamation of a staging object that
was recorded as leaked. `Hub.Upload.LifecycleInvariant` proves what holds of
it, and that what it does to the staging object is what
`Hub.Upload.Complete` says can happen to one.

One session is modelled. Its row is reduced to four phases: `live` (admitted,
parts may be granted), `frozen` (the Complete request is frozen), `winding`
(aborting, or committed and cleaning up), and `ended` (the row is terminal
and the journal settled).

## Creating the staging upload

Creating the multipart upload is a provider request like any other: the
reply can be lost. It goes through the journal's effect ledger. `createBegin`
records the attempt and sends the request; the request lands or is lost;
`createFinish` records it done on seeing the upload; `createGiveUp` settles
it as not performed once the request can no longer land and the upload is
not there. While the attempt is pending, nobody knows whether a staging
upload exists, and the rules treat it so:

* no part is granted until the create is recorded done;
* cleanup does not begin, a leak is not recorded, and the session does not
  end, while the create is pending. A cleanup that ran first could be
  followed by the create landing, leaving an upload nobody accounts for.

## Parts

A part is granted for one checksum. Granting it again for the same checksum
is how a client retries, and extends nothing but the capability; a different
checksum is refused. A report is recorded once per granted part. Freezing
needs every granted part reported, and after it no part is granted or
reported. Each grant advances `lastExpiry`, the latest expiry of any
capability the journal has issued; the journal persists it, because it is
what later steps wait for.

A part request that the provider accepted before its capability expired may
still be running when the session freezes or aborts, and completes later.
`partLand` is that completion. It is possible whenever some capability was
valid within the last `partTimeout` seconds on the provider's clock, whether
or not the client is still there. What it does depends on the provider.

## The provider qualification

> **Qualified provider.** Once a multipart upload is completed or aborted,
> a part request for it has no effect, even one that the provider accepted
> before the completion or the abort.

At a qualified provider (`Setup.qualified`), `partLand` changes only an open
upload. At a provider without the property it replaces the content of a
completed object and re-creates stored parts under an aborted upload.

**The fail-closed rule.** A provider that is not qualified may still be
used, at a price: the journal does not close, remove, or declare gone a
staging upload until no part request can land any more, that is, until
`lastExpiry + partTimeout + skew` has passed on its own clock (`Quiet`). The
session then waits out the capability lifetime before it completes or
finishes aborting. `Setup.waits` says whether the journal applies the rule;
`Setup.Safe` is "qualified, or waits". The theorems need `Safe`, and
`Hub.Upload.LifecycleInvariant` gives the runs that break without it.

## Ending, and the leak

A session ends only when its staging upload is disposed of: the removal is
recorded done, or a leak is recorded with the size seen and no removal is
outstanding, or the create was settled as not performed so there is nothing
to remove.

A recorded leak is not the end of the object. `sweepBegin` starts a removal
of everything under the session's staging prefix. It is accepted only for an
ended session, and only after `lastExpiry + partTimeout + skew` on the
journal's clock, at every provider: the sweep is the last thing that happens
to the prefix, so nothing may still be on its way there. It goes through the
ledger like every other effect, and `sweepFinish` clears the leak record on
seeing the prefix empty.

## Clocks

`now` is the provider's clock. A journal step that waits carries the
journal's own reading `jnow`, and is accepted only if that reading is at most
`Timing.skew` ahead of the provider's clock. That is the skew assumption,
stated as a condition of the step (`Refusal.clockAhead`): a run in which a
journal's clock is further ahead is not a run of this protocol.

## What backs each guard

Every step of the journal is one turn of a single-writer store, and its
conditions on the ledger, the parts, and `lastExpiry` are reads of that
store. A condition on the provider's object is an observation made under the
ledger entry that fences it: the entry is pending, so no other effect on the
object is outstanding (`guards`, `guards_backed`).

## Theorems

* `check_iff`: the executable check accepts exactly the allowed steps.
* `run_reaches`: a replay takes only steps of the protocol.
* `guards_backed`: every guard is backed.
-/

namespace Hub.Upload.Lifecycle

open Hub.Store (Body)

/-! ## Configuration and state -/

/-- The constants and the provider's class. -/
structure Setup where
  /-- The upload durations. -/
  tm : Timing
  /-- The longest a part request the provider accepted takes to complete or
  fail, on the provider's clock. -/
  partTimeout : Nat
  /-- The admission's expiry. -/
  expiresAt : Nat
  /-- Whether a part request has no effect on a completed or aborted
  upload. -/
  qualified : Bool
  /-- Whether the journal waits out the part capabilities before it closes
  or removes the upload. -/
  waits : Bool
  deriving DecidableEq, Repr

/-- The provider is qualified, or the journal applies the fail-closed
rule. -/
def Setup.Safe (su : Setup) : Prop :=
  su.qualified = true ∨ su.waits = true

/-- A qualified provider with the deployed durations, a five minute part
timeout, and an admission that expires at 1000. -/
def Setup.standard : Setup :=
  { tm := Timing.standard, partTimeout := 300, expiresAt := 1000, qualified := true,
    waits := false }

/-- The session, as far as its staging upload is concerned. -/
inductive Phase where
  /-- Admitted; parts may be granted and reported. -/
  | live
  /-- The Complete request is frozen. -/
  | frozen
  /-- Aborting, or committed and cleaning up. -/
  | winding
  /-- The row is terminal and the journal settled. -/
  | ended
  deriving DecidableEq, Repr

/-- One session's staging upload and everything recorded about it. -/
structure State where
  /-- The session. -/
  phase : Phase
  /-- Journal: the abort marker. -/
  abortJ : Bool
  /-- Journal effect `create-stage`. -/
  create : Eff
  /-- Network: a create request that may still take effect. -/
  createFlight : Bool
  /-- Provider: the staging upload; `none` until one is created. -/
  stage : Option Stage
  /-- Journal: the checksum each granted part is bound to. -/
  parts : List (Nat × Nat)
  /-- Journal: the parts the client reported uploaded. -/
  reported : List Nat
  /-- Journal: the latest expiry of any capability issued. -/
  lastExpiry : Nat
  /-- Journal effect `close-stage`. -/
  close : Eff
  /-- Network: a close request that may still take effect. -/
  closeFlight : Bool
  /-- Journal effect `verify-stage`: what the closed object was read as. -/
  verified : Option Body
  /-- Journal effect `abort-stage`. -/
  clean : Eff
  /-- Network: a removal request that may still take effect. -/
  cleanFlight : Bool
  /-- The staging upload recorded as leaked, with the size seen. -/
  leak : Option Nat
  /-- Effect `sweep-stage`: removal of everything under the staging prefix. -/
  sweep : Eff
  /-- Network: a sweep request that may still take effect. -/
  sweepFlight : Bool
  /-- The provider's clock. -/
  now : Nat
  deriving DecidableEq, Repr

/-- A session just admitted: no upload, no parts, nothing begun. -/
def State.init : State :=
  { phase := .live, abortJ := false, create := .idle, createFlight := false, stage := none,
    parts := [], reported := [], lastExpiry := 0, close := .idle, closeFlight := false,
    verified := none, clean := .idle, cleanFlight := false, leak := none, sweep := .idle,
    sweepFlight := false, now := 0 }

/-- Whether nothing is stored for the session: no upload was created, or it
was removed. -/
def gone : Option Stage → Bool
  | none | some .removed => true
  | _ => false

/-- Whether the upload is completed. -/
def isClosed : Option Stage → Bool
  | some (.closed _) => true
  | _ => false

/-- The bytes stored for the session. -/
def stored : Option Stage → Nat
  | some stage => stage.size
  | none => 0

/-- The upload after a create request takes effect: a new, empty upload if
there was none. -/
def created : Option Stage → Option Stage
  | none => some (.open ⟨0, 0⟩)
  | other => other

/-- The upload after a removal takes effect. -/
def removed : Option Stage → Option Stage
  | none => none
  | some _ => some .removed

/-- The upload after a part request completes, leaving `content` behind. An
open upload takes the part. A qualified provider ignores it otherwise. An
unqualified provider lets it replace the content of a completed object and
re-create stored parts under an aborted upload. -/
def landed (qualified : Bool) (content : Body) : Option Stage → Option Stage
  | some (.open _) => some (.open content)
  | some (.closed was) => if qualified then some (.closed was) else some (.closed content)
  | some .removed => if qualified then some .removed else some (.open content)
  | none => none

/-- Whether the journal's reading shows that no part request can land any
more. -/
def Past (su : Setup) (s : State) (jnow : Nat) : Bool :=
  decide (s.lastExpiry + su.partTimeout + su.tm.skew < jnow)

/-- Whether the journal may close or remove the upload: the provider is
qualified, or the journal does not apply the fail-closed rule, or the wait
has passed. -/
def Quiet (su : Setup) (s : State) (jnow : Nat) : Bool :=
  su.qualified || !su.waits || Past su s jnow

/-- Whether the staging upload is disposed of: removed and recorded so; or
recorded as a leak with no removal outstanding; or never created. -/
def State.disposed (s : State) : Bool :=
  decide (s.clean = .done) || (decide (s.clean = .idle) && (s.leak.isSome || decide (s.create = .idle)))

/-! ## Events -/

/-- One step of one actor. -/
inductive Event where
  /-- Journal and provider: begin the create effect and send the request. -/
  | createBegin
  /-- Environment: the create request takes effect. -/
  | createLand
  /-- Environment: the create request is lost. -/
  | createDrop
  /-- Journal: record the create as done, having seen the upload. -/
  | createFinish
  /-- Journal: settle a create that can no longer land as not performed. -/
  | createGiveUp
  /-- Journal: grant a part for this checksum and issue its capability.
  `jnow` is the journal's clock. -/
  | grant (part checksum jnow : Nat)
  /-- Environment: a part request the provider accepted completes, leaving
  this content. -/
  | partLand (content : Body)
  /-- Journal: record that the client reported a part uploaded. -/
  | report (part : Nat)
  /-- SQL and journal: freeze the Complete request. -/
  | freeze
  /-- SQL and journal: abort, by the client or the reaper. -/
  | abort
  /-- Journal and provider: begin the close effect and send the request. -/
  | closeBegin (jnow : Nat)
  /-- Environment: the close request takes effect. -/
  | closeLand
  /-- Environment: the close request is lost. -/
  | closeDrop
  /-- Journal: record the close as done, having seen the completed object. -/
  | closeFinish
  /-- Journal: settle a close that can no longer land as not performed. -/
  | closeGiveUp
  /-- Journal: read the completed object and record what it is. -/
  | verify
  /-- SQL: the promotion committed; the session is cleaning up. -/
  | promoted
  /-- Journal and provider: begin removing the upload. -/
  | cleanBegin (jnow : Nat)
  /-- Environment: the removal takes effect. -/
  | cleanLand
  /-- Environment: the removal request is lost. -/
  | cleanDrop
  /-- Journal: record the removal as done, having seen nothing stored. -/
  | cleanFinish
  /-- Journal: settle a removal that can no longer land as not performed. -/
  | cleanGiveUp
  /-- Journal: record the upload as leaked, with its size. -/
  | recordLeak (size : Nat)
  /-- SQL and journal: the row is terminal and the journal settled. -/
  | finish
  /-- Sweeper and provider: begin removing everything under the staging
  prefix. -/
  | sweepBegin (jnow : Nat)
  /-- Environment: the sweep takes effect. -/
  | sweepLand
  /-- Environment: the sweep request is lost. -/
  | sweepDrop
  /-- Sweeper: record the leak reclaimed, having seen nothing stored. -/
  | sweepFinish
  /-- Sweeper: settle a sweep that can no longer land as not performed. -/
  | sweepGiveUp
  /-- Environment: the provider's clock advances. -/
  | tick (elapsed : Nat)
  deriving DecidableEq, Repr

/-- Why a step is refused. -/
inductive Refusal where
  /-- The step does not apply in the session's phase. -/
  | wrongPhase
  /-- The effect has an attempt outstanding or is done. -/
  | effectNotIdle
  /-- The effect has no attempt outstanding. -/
  | effectNotPending
  /-- No request is in flight. -/
  | notInFlight
  /-- The request may still take effect. -/
  | stillInFlight
  /-- The request took effect; record it instead. -/
  | effectLanded
  /-- The staging upload is not recorded as created. -/
  | notCreated
  /-- There is no staging upload. -/
  | stagingAbsent
  /-- Something is still stored for the session. -/
  | stagingPresent
  /-- The upload is not completed. -/
  | stagingNotClosed
  /-- The admission has expired on the journal's clock. -/
  | admissionExpired
  /-- The part is granted for another checksum. -/
  | contentChanged
  /-- The part was never granted. -/
  | notGranted
  /-- A granted part has no report, or no part was granted. -/
  | partsMissing
  /-- A part request may still land; the fail-closed rule says wait. -/
  | notQuiet
  /-- The journal's reading is further ahead of the provider's clock than
  the skew bound allows. -/
  | clockAhead
  /-- The create effect's outcome is unknown. -/
  | createUnsettled
  /-- The close effect's outcome is unknown. -/
  | closeUnsettled
  /-- A leak is already recorded. -/
  | leakRecorded
  /-- No leak is recorded. -/
  | noLeak
  /-- The recorded size is not what is stored. -/
  | sizeMismatch
  /-- The completed object was not verified. -/
  | notVerified
  /-- The staging upload is not disposed of. -/
  | notDisposed
  /-- No capability was valid recently enough for a part to land. -/
  | noPartInFlight
  deriving DecidableEq, Repr

/-- The conditions of each step with the reason each one fails, in the order
they are reported. -/
def conditions (su : Setup) (s : State) : Event → List (Bool × Refusal)
  | .createBegin =>
    [(decide (s.phase = .live), .wrongPhase), (decide (s.create = .idle), .effectNotIdle)]
  | .createLand => [(s.createFlight, .notInFlight)]
  | .createDrop => [(s.createFlight, .notInFlight)]
  | .createFinish =>
    [(decide (s.create = .pending), .effectNotPending), (s.stage.isSome, .stagingAbsent)]
  | .createGiveUp =>
    [(decide (s.create = .pending), .effectNotPending), (!s.createFlight, .stillInFlight),
     (s.stage.isNone, .effectLanded)]
  | .grant part checksum jnow =>
    [(decide (s.phase = .live), .wrongPhase), (decide (s.create = .done), .notCreated),
     (decide (jnow < su.expiresAt), .admissionExpired),
     (decide (s.parts.lookup part = none ∨ s.parts.lookup part = some checksum), .contentChanged)]
  | .partLand _ =>
    [(decide (0 < s.lastExpiry ∧ s.now < s.lastExpiry + su.partTimeout), .noPartInFlight)]
  | .report part =>
    [(decide (s.phase = .live), .wrongPhase), ((s.parts.lookup part).isSome, .notGranted)]
  | .freeze =>
    [(decide (s.phase = .live), .wrongPhase), (decide (s.create = .done), .notCreated),
     (!s.parts.isEmpty && s.parts.all (fun p => s.reported.contains p.1), .partsMissing)]
  | .abort => [(decide (s.phase = .live ∨ s.phase = .frozen), .wrongPhase)]
  | .closeBegin jnow =>
    [(decide (s.phase = .frozen), .wrongPhase), (decide (s.close = .idle), .effectNotIdle),
     (decide (jnow ≤ s.now + su.tm.skew), .clockAhead), (Quiet su s jnow, .notQuiet)]
  | .closeLand => [(s.closeFlight, .notInFlight)]
  | .closeDrop => [(s.closeFlight, .notInFlight)]
  | .closeFinish =>
    [(decide (s.close = .pending), .effectNotPending), (isClosed s.stage, .stagingNotClosed)]
  | .closeGiveUp =>
    [(decide (s.close = .pending), .effectNotPending), (!s.closeFlight, .stillInFlight),
     (!isClosed s.stage, .effectLanded)]
  | .verify =>
    [(decide (s.close = .done), .stagingNotClosed), (isClosed s.stage, .stagingNotClosed)]
  | .promoted => [(decide (s.phase = .frozen), .wrongPhase), (s.verified.isSome, .notVerified)]
  | .cleanBegin jnow =>
    [(decide (s.phase = .winding), .wrongPhase), (decide (s.clean = .idle), .effectNotIdle),
     (s.leak.isNone, .leakRecorded), (decide (s.create ≠ .pending), .createUnsettled),
     (decide (jnow ≤ s.now + su.tm.skew), .clockAhead), (Quiet su s jnow, .notQuiet)]
  | .cleanLand => [(s.cleanFlight, .notInFlight)]
  | .cleanDrop => [(s.cleanFlight, .notInFlight)]
  | .cleanFinish =>
    [(decide (s.clean = .pending), .effectNotPending), (gone s.stage, .stagingPresent)]
  | .cleanGiveUp =>
    [(decide (s.clean = .pending), .effectNotPending), (!s.cleanFlight, .stillInFlight),
     (!gone s.stage, .effectLanded)]
  | .recordLeak size =>
    [(decide (s.phase = .winding), .wrongPhase), (decide (s.clean = .idle), .effectNotIdle),
     (s.leak.isNone, .leakRecorded), (decide (s.create ≠ .pending), .createUnsettled),
     (!gone s.stage, .stagingAbsent), (decide (size = stored s.stage), .sizeMismatch)]
  | .finish =>
    [(decide (s.phase = .winding), .wrongPhase), (decide (s.create ≠ .pending), .createUnsettled),
     (decide (s.close ≠ .pending), .closeUnsettled), (s.disposed, .notDisposed)]
  | .sweepBegin jnow =>
    [(decide (s.phase = .ended), .wrongPhase), (s.leak.isSome, .noLeak),
     (decide (s.sweep ≠ .pending), .effectNotIdle),
     (decide (jnow ≤ s.now + su.tm.skew), .clockAhead), (Past su s jnow, .notQuiet)]
  | .sweepLand => [(s.sweepFlight, .notInFlight)]
  | .sweepDrop => [(s.sweepFlight, .notInFlight)]
  | .sweepFinish =>
    [(decide (s.sweep = .pending), .effectNotPending), (gone s.stage, .stagingPresent)]
  | .sweepGiveUp =>
    [(decide (s.sweep = .pending), .effectNotPending), (!s.sweepFlight, .stillInFlight),
     (!gone s.stage, .effectLanded)]
  | .tick _ => []

/-- The guard of each step: every one of its conditions. -/
def Allowed (su : Setup) (s : State) (e : Event) : Prop :=
  ∀ c ∈ conditions su s e, c.1 = true

/-- Whether a step is allowed is decidable. -/
instance (su : Setup) (s : State) (e : Event) : Decidable (Allowed su s e) := by
  unfold Allowed
  infer_instance

/-- The state after a step. -/
def apply (su : Setup) (s : State) : Event → State
  | .createBegin => { s with create := .pending, createFlight := true }
  | .createLand => { s with stage := created s.stage, createFlight := false }
  | .createDrop => { s with createFlight := false }
  | .createFinish => { s with create := .done }
  | .createGiveUp => { s with create := .idle }
  | .grant part checksum jnow =>
    { s with
      parts := if (s.parts.lookup part).isSome then s.parts else (part, checksum) :: s.parts
      lastExpiry := max s.lastExpiry (grantExpiry su.tm jnow su.expiresAt) }
  | .partLand content => { s with stage := landed su.qualified content s.stage }
  | .report part =>
    { s with reported := if s.reported.contains part then s.reported else part :: s.reported }
  | .freeze => { s with phase := .frozen }
  | .abort => { s with phase := .winding, abortJ := true }
  | .closeBegin _ => { s with close := .pending, closeFlight := true }
  | .closeLand =>
    { s with stage := s.stage.map Stage.close, closeFlight := false }
  | .closeDrop => { s with closeFlight := false }
  | .closeFinish => { s with close := .done }
  | .closeGiveUp => { s with close := .idle }
  | .verify => { s with verified := s.stage.bind Stage.closedBody }
  | .promoted => { s with phase := .winding }
  | .cleanBegin _ => { s with clean := .pending, cleanFlight := true }
  | .cleanLand => { s with stage := removed s.stage, cleanFlight := false }
  | .cleanDrop => { s with cleanFlight := false }
  | .cleanFinish => { s with clean := .done }
  | .cleanGiveUp => { s with clean := .idle }
  | .recordLeak size => { s with leak := some size }
  | .finish => { s with phase := .ended }
  | .sweepBegin _ => { s with sweep := .pending, sweepFlight := true }
  | .sweepLand => { s with stage := removed s.stage, sweepFlight := false }
  | .sweepDrop => { s with sweepFlight := false }
  | .sweepFinish => { s with sweep := .done, leak := none }
  | .sweepGiveUp => { s with sweep := .idle }
  | .tick elapsed => { s with now := s.now + elapsed }

/-- One step of the protocol. -/
def Step (su : Setup) (s t : State) : Prop :=
  ∃ e, Allowed su s e ∧ t = apply su s e

/-- Decides `Allowed`, with the reason for a refusal. -/
def check (su : Setup) (s : State) (e : Event) : Except Refusal Unit :=
  firstFailure (conditions su s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff (su : Setup) (s : State) (e : Event) : check su s e = .ok () ↔ Allowed su s e :=
  firstFailure_ok _

/-- Runs steps in order. A refused step changes nothing and the run
continues, so the result has a verdict for every step. -/
def run (su : Setup) (s : State) : List Event → List (Option Refusal) × State
  | [] => ([], s)
  | e :: rest =>
    match check su s e with
    | .ok () =>
      let out := run su (apply su s e) rest
      (none :: out.1, out.2)
    | .error why =>
      let out := run su s rest
      (some why :: out.1, out.2)

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (su : Setup) (s : State) (events : List Event) :
    Star (Step su) s (run su s events).2 := by
  induction events generalizing s with
  | nil => exact .refl s
  | cons e rest ih =>
    simp only [run]
    cases verdict : check su s e with
    | error why => exact ih s
    | ok u =>
      cases u
      exact .head ⟨e, (check_iff su s e).mp verdict, rfl⟩ (ih _)

/-! ## What backs each guard -/

open Hub.Sql in
/-- One declaration per guard that is not a plain read of the journal's own
storage in the turn that writes it. -/
def guards : List GuardDecl :=
  [ ⟨"createFinish, createGiveUp", "the upload exists, or does not and no request is in flight",
      .lockedRow, "journal ledger: create-stage is pending, so no other create is outstanding"⟩,
    ⟨"grant", "the part is not granted for another checksum", .uniqueKey,
      "journal parts, by part number"⟩,
    ⟨"grant, freeze", "the create is recorded done", .stableFact,
      "journal ledger: a done effect is never reopened"⟩,
    ⟨"closeBegin, cleanBegin, sweepBegin", "no part request can still land", .stableFact,
      "journal lastExpiry is final once the session left live; the journal's clock only advances"⟩,
    ⟨"closeFinish, closeGiveUp", "the object is completed, or is not and no request is in flight",
      .lockedRow, "journal ledger: close-stage is pending"⟩,
    ⟨"cleanBegin, recordLeak, finish", "the create is settled", .stableFact,
      "journal ledger: create-stage begins only while the session is live"⟩,
    ⟨"cleanFinish, cleanGiveUp", "nothing is stored, or something is and no request is in flight",
      .lockedRow, "journal ledger: abort-stage is pending"⟩,
    ⟨"finish", "the staging upload is disposed of", .stableFact,
      "journal ledger: a done removal, a recorded leak, or a create settled as not performed"⟩,
    ⟨"sweepBegin", "the session ended and a leak is recorded", .stableFact,
      "the terminal row and its leak record; cleared only by the sweep itself"⟩,
    ⟨"sweepFinish, sweepGiveUp", "nothing is stored, or something is and no request is in flight",
      .lockedRow, "sweep ledger: sweep-stage is pending"⟩ ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by decide

end Hub.Upload.Lifecycle
