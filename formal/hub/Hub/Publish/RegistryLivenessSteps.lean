import Hub.Publish.HeadExit
import Hub.Publish.RegistryInvariant

/-!
# One registry: the pieces of a run

`Hub.Publish.RegistryLiveness` shows that a registry can always publish. Its
runs are built from the pieces in this module.

## Transactions as steps

`Hub.Publish.RegistryShape` reads a step of the registry as one of twenty
cases. The `step_...` theorems go the other way for the cases a run needs:
given what a case requires of each row, the transaction is allowed and
produces the registry the case names.

## What else holds in every reachable state

`Wiring` adds five facts to the invariant of `Hub.Publish.RegistryInvariant`.
None is needed for safety; a run needs each of them.

* The authority row and the publication rows list the same placements.
* A discarded or pruned stage is bound to no publication.
* A stage records its publication as writing pointers only while frozen.
* `Pinned`: every publication requires only placements of the registry, and a
  publication writing pointers was created against the current head.
* `Publication.Bounded`: some publication identifier is unused.

## What a publication's state can no longer become

A publication that exists keeps existing (`born_stays`); a head, or a
retired publication, is from then on the head or retired (`done_stays`); and
a background step changes the state of no publication that is the head,
retired, or absent (`AutoStep.settled`).

## Quiet runs

A publisher's declarations, uploads, and pointer writes change no
publication's fate, so they involve no other row. `QuietStep` is such a step
of the publication rows, and `lift_quiet` turns a run of them into a run of
the registry that changes nothing else. `q_install` installs the pointers of
the slot's holder on one placement from wherever an earlier attempt stopped:
it takes the watermark if no attempt did, gives up whatever write is in
transit, sends the pointers again, and records them verified.

## Theorems

* `step_authority`, `step_manifest`, `step_plain`, `step_create`,
  `step_revise`, `step_open`, `step_freeze`, `step_commit`, `step_expire`,
  `step_release`, `step_retire`, `step_index`, `step_attest`, `step_advance`,
  `step_stage_index`, `step_stage_complete`: each transaction, from what it
  requires of each row.
* `pub_step`, `pub_star`: a run of the registry is a run of its publication
  rows.
* `Pinned.initial`, `Pinned.step`, `Pinned.reach`: publications require only
  the registry's placements, and a pointer phase is against the head.
* `auth_placements`, `auth_run_placements`, `pub_run_placements`: no step
  changes either placement list.
* `Wiring.initial`, `Wiring.step`, `Wiring.reach`: the additional facts hold
  in every reachable state.
* `bound_born`: the publication a stage is bound to exists.
* `born_stays`, `done_stays`, `born_stays_run`, `done_stays_run`: what a
  publication's state can no longer become.
* `AutoStep.settled`, `auto_run_settled`: background steps leave finished
  and absent publications alone.
* `lift_quiet`, `quiet_run_is_run`: a quiet run is a run of the registry, and
  of the publication rows.
* `Still.refl`, `Still.trans`, `Still.holds`: the rows a pointer write leaves
  alone.
* `q_declare`, `q_present`: a preparing publication can declare and upload
  any objects by quiet steps.
* `q_clear`: a pointer write in transit can be given up and settled.
* `q_install`, `q_install_all`: the slot's holder can install its pointers on
  any required placement, and on all of them, from any state.
-/

namespace Hub.Publish.Registry

variable {tm : Timing} {ptm : Publication.Timing}

/-! ## Transactions as steps -/

/-- Reduces a transaction's guard and effect to the guards and effects of the
steps it contains. -/
local macro "parts" : tactic =>
  `(tactic| simp [Allowed, Joined, pubPart, authPart, indexPart, channelPart, releasePart,
      stagedPart, effect, pubEffect, accepted, apply, run, bind, holders, sessions,
      publicationJoin, writerRequired, freezeJoin, *])

/-- The same for a publication step whose effect is already known. -/
local macro "plain_parts" : tactic =>
  `(tactic| simp [Allowed, Joined, pubPart, authPart, indexPart, channelPart, releasePart,
      stagedPart, effect, accepted, apply, run, bind, holders, sessions, *])

/-- A step of the authority row is a step of the registry. -/
theorem step_authority {s : State} (a : Authority.Event) (join : authorityJoin s a)
    (ok : Authority.Allowed s.auth a) :
    Step tm s { s with auth := Authority.apply s.auth a } :=
  ⟨.authority a, by parts, by parts⟩

/-- A step of a manifest session is a step of the registry. -/
theorem step_manifest {s : State} (id : Nat) (m : Manifest.Event) (join : manifestJoin s id m)
    (ok : Manifest.Allowed (s.manifest id) m) :
    Step tm s { s with manifest := fun j =>
      if j = id then Manifest.apply tm.manifest (s.manifest j) m else s.manifest j } :=
  ⟨.manifest id m, by parts, by parts⟩

/-- A publication step that changes no publication's fate is a step of the
registry that changes only the publication rows. -/
theorem step_plain {s : State} (e : Publication.Event) (calm : quiet e)
    (ok : Publication.Allowed s.pub e) :
    Step tm s { s with pub := Publication.apply tm.publication s.pub e } := by
  have none := quiet_effect s calm
  have join : publicationJoin s e := by cases e <;> first | exact calm.elim | trivial
  exact ⟨.publication e, by plain_parts, by plain_parts⟩

/-- A publication is created under the effective writer and takes a
ticket. -/
theorem step_create {s : State} (id : Nat) (parent : Option Nat) (required : List Nat)
    (now w : Nat) (writer : Authority.effective s.auth = some w) (needed : w ∈ required)
    (ok : Publication.Allowed s.pub (.create id parent required now)) :
    Step tm s { s with
      pub := Publication.apply tm.publication s.pub (.create id parent required now)
      auth := Authority.apply s.auth (.openTicket w)
      live := id :: s.live } :=
  have ticket : Authority.Allowed s.auth (.openTicket w) := writer
  ⟨.publication (.create id parent required now), by parts, by parts⟩

/-- The draft stage gets a new revision with a new publication. -/
theorem step_revise {s : State} (id : Nat) (required : List Nat) (now w : Nat)
    (writer : Authority.effective s.auth = some w) (needed : w ∈ required)
    (ok : Publication.Allowed s.pub (.create id s.pub.head required now))
    (draft : Staged.Allowed tm.staged s.stage (.edit now)) :
    Step tm s { s with
      pub := Publication.apply tm.publication s.pub (.create id s.pub.head required now)
      auth := Authority.apply s.auth (.openTicket w)
      stage := Staged.apply s.stage (.edit now)
      stagePub := some id
      live := id :: s.live } :=
  have ticket : Authority.Allowed s.auth (.openTicket w) := writer
  ⟨.stageEdit id required now, by parts, by parts⟩

/-- A publication that is not the stage's opens its pointer phase. -/
theorem step_open {s : State} (id now : Nat) (unbound : s.stagePub ≠ some id)
    (whole : sealed (s.manifest id)) (ok : Publication.Allowed s.pub (.openPointers id now))
    (idle : Index.Allowed s.index .publicationBegins) :
    Step tm s { s with
      pub := Publication.apply tm.publication s.pub (.openPointers id now)
      index := Index.apply s.index .publicationBegins } :=
  ⟨.publication (.openPointers id now), by parts, by parts⟩

/-- The stage is frozen and its publication opens its pointer phase. -/
theorem step_freeze {s : State} (id now : Nat) (bound : s.stagePub = some id)
    (whole : sealed (s.manifest id)) (ok : Publication.Allowed s.pub (.openPointers id now))
    (idle : Index.Allowed s.index .publicationBegins)
    (draft : Staged.Allowed tm.staged s.stage (.freeze now))
    (frozen : Staged.Allowed tm.staged (Staged.apply s.stage (.freeze now)) .writePointers) :
    Step tm s { s with
      pub := Publication.apply tm.publication s.pub (.openPointers id now)
      index := Index.apply s.index .publicationBegins
      stage := Staged.apply (Staged.apply s.stage (.freeze now)) .writePointers } :=
  ⟨.stageFreeze now, by parts, by parts⟩

/-- A publication becomes the head. -/
theorem step_commit {s : State} (id token : Nat) (fresh : s.pub.head ≠ some id)
    (ok : Publication.Allowed s.pub (.commit id token))
    (ticket : Authority.Allowed s.auth .closeTicket)
    (busy : Index.Allowed s.index (.publicationEnds true))
    (undecided : Release.Allowed s.release (.commitPublication id))
    (finalizing : s.stagePub = some id → Staged.Allowed tm.staged s.stage .commit) :
    Step tm s { s with
      pub := Publication.apply tm.publication s.pub (.commit id token)
      auth := Authority.apply s.auth .closeTicket
      index := Index.apply s.index (.publicationEnds true)
      release := Release.apply s.release (.commitPublication id)
      stage := if s.stagePub = some id then Staged.apply s.stage .commit else s.stage
      live := s.live.erase id } := by
  by_cases bound : s.stagePub = some id
  · have stage := finalizing bound
    exact ⟨.publication (.commit id token), by parts, by parts⟩
  · exact ⟨.publication (.commit id token), by parts, by parts⟩

/-- Recovery fails a publication that is past its deadline. -/
theorem step_expire {s : State} (id now : Nat)
    (ok : Publication.Allowed s.pub (.expire id now))
    (undecided : Release.Allowed s.release (.failPublication id))
    (draft : s.stagePub = some id → Staged.Allowed tm.staged s.stage .failPublication) :
    Step tm s { s with
      pub := Publication.failed s.pub id
      release := Release.apply s.release (.failPublication id)
      stage :=
        if s.stagePub = some id then Staged.apply s.stage .failPublication else s.stage } := by
  by_cases bound : s.stagePub = some id
  · have stage := draft bound
    exact ⟨.publication (.expire id now), by parts, by parts <;> rfl⟩
  · exact ⟨.publication (.expire id now), by parts, by parts <;> rfl⟩

/-- Recovery frees the slot of a failed publication. -/
theorem step_release {s : State} (id : Nat) (ok : Publication.Allowed s.pub (.release id))
    (busy : Index.Allowed s.index (.publicationEnds false)) :
    Step tm s { s with
      pub := Publication.apply tm.publication s.pub (.release id)
      index := Index.apply s.index (.publicationEnds false) } :=
  ⟨.publication (.release id), by parts, by parts⟩

/-- Recovery retires a failed publication and closes its ticket. -/
theorem step_retire {s : State} (id : Nat) (ok : Publication.Allowed s.pub (.retire id))
    (ticket : Authority.Allowed s.auth .closeTicket) :
    Step tm s { s with
      pub := Publication.apply tm.publication s.pub (.retire id)
      auth := Authority.apply s.auth .closeTicket
      live := s.live.erase id } := by
  exact ⟨.publication (.retire id), by parts, by parts⟩

/-- A step of an index builder is a step of the registry. -/
theorem step_index {s : State} (i : Index.Event) (join : indexJoin i)
    (ok : Index.Allowed s.index i) : Step tm s { s with index := Index.apply s.index i } :=
  ⟨.index i, by parts, by parts⟩

/-- A fresh index attests a release for the channel. -/
theorem step_attest {s : State} (r : Nat) (fresh : s.index.status = .fresh) :
    Step tm s { s with channel := Channel.apply s.channel (.attest r) } :=
  ⟨.attest r, by parts; trivial, by parts⟩

/-- The indexer moves the channel. -/
theorem step_advance {s : State} (expected target : Nat)
    (ok : Channel.Allowed s.channel (.advance .projection expected target)) :
    Step tm s { s with
      channel := Channel.apply s.channel (.advance .projection expected target) } :=
  ⟨.advance expected target, by parts, by parts⟩

/-- The index picks up the release of a bound stage. -/
theorem step_stage_index {s : State} (bound : s.stagePub.isSome = true)
    (fresh : s.index.status = .fresh) (ok : Staged.Allowed tm.staged s.stage .index) :
    Step tm s { s with stage := Staged.apply s.stage .index } :=
  ⟨.staged .index, by parts; exact ⟨bound, fresh⟩, by parts⟩

/-- Finalization records the stage released. -/
theorem step_stage_complete {s : State} (now : Nat)
    (ok : Staged.Allowed tm.staged s.stage (.complete now)) :
    Step tm s { s with stage := Staged.apply s.stage (.complete now) } :=
  ⟨.staged (.complete now), by parts; trivial, by parts⟩

/-! ## Runs of the publication rows -/

/-- A step of the registry is a run of its publication rows. -/
theorem pub_step {s t : State} (step : Step tm s t) :
    Star (Publication.Step tm.publication) s.pub t.pub := by
  obtain ⟨e, allowed, rfl⟩ := step
  exact star_run allowed.2.1

/-- A run of the registry is a run of its publication rows. -/
theorem pub_star {s t : State} (run : Star (Step tm) s t) :
    Star (Publication.Step tm.publication) s.pub t.pub := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact ih.trans (pub_step step)

/-! ## What a publication's state can no longer become -/

/-- A publication that exists keeps existing. -/
theorem born_stays {s t : Publication.State} (step : Publication.Step ptm s t) {j : Nat}
    (born : s.phase j ≠ none) : t.phase j ≠ none := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e <;> simp only [Publication.Allowed, Publication.overdue] at allowed <;>
    simp only [Publication.apply, Publication.failed] <;> (try split) <;>
    grind [Publication.setPhase, Publication.holds]

/-- The head, or a retired publication, is from then on the head or
retired. -/
theorem done_stays {s t : Publication.State} (step : Publication.Step ptm s t) {j : Nat}
    (done : s.phase j = some .ready ∨ s.phase j = some .retired) :
    t.phase j = some .ready ∨ t.phase j = some .retired := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e <;> simp only [Publication.Allowed, Publication.overdue] at allowed <;>
    simp only [Publication.apply, Publication.failed] <;> (try split) <;>
    grind [Publication.setPhase, Publication.holds]

/-- A publication that exists keeps existing over any run. -/
theorem born_stays_run {s t : Publication.State} (run : Star (Publication.Step ptm) s t)
    {j : Nat} (born : s.phase j ≠ none) : t.phase j ≠ none := by
  induction run with
  | refl => exact born
  | tail _ step ih => exact born_stays step ih

/-- The head, or a retired publication, is the head or retired after any
run. -/
theorem done_stays_run {s t : Publication.State} (run : Star (Publication.Step ptm) s t)
    {j : Nat} (done : s.phase j = some .ready ∨ s.phase j = some .retired) :
    t.phase j = some .ready ∨ t.phase j = some .retired := by
  induction run with
  | refl => exact done
  | tail _ step ih => exact done_stays step ih

/-- A background step changes the state of no publication that is the head,
retired, or absent. -/
theorem AutoStep.settled {s t : Publication.State} (step : Publication.AutoStep ptm s t)
    {j : Nat}
    (settled : s.phase j = some .ready ∨ s.phase j = some .retired ∨ s.phase j = none) :
    t.phase j = s.phase j := by
  obtain ⟨e, auto, allowed, rfl⟩ := step
  cases e <;> simp only [Publication.Auto] at auto <;>
    simp only [Publication.Allowed, Publication.overdue] at allowed <;>
    simp only [Publication.apply, Publication.failed] <;> (try split) <;>
    grind [Publication.setPhase]

/-- A run of background steps changes the state of no publication that is
the head, retired, or absent. -/
theorem auto_run_settled {s t : Publication.State} (run : Star (Publication.AutoStep ptm) s t)
    {j : Nat}
    (settled : s.phase j = some .ready ∨ s.phase j = some .retired ∨ s.phase j = none) :
    t.phase j = s.phase j := by
  induction run with
  | refl => rfl
  | tail _ step ih => rw [← ih]; exact AutoStep.settled step (by rw [ih]; exact settled)

/-! ## What else holds in every reachable state -/

/-- Every publication requires only placements of the registry, and a
publication writing pointers was created against the current head. -/
def Pinned (s : Publication.State) : Prop :=
  (∀ id, s.phase id ≠ none → ∀ q ∈ (s.pubs id).required, q ∈ s.placements) ∧
    ∀ id, s.phase id = some .writingPointers → (s.pubs id).parent = s.head

/-- A registry with no publication is pinned. -/
theorem Pinned.initial (placements : List Nat) : Pinned (.initial placements) := by
  constructor <;> simp [Publication.State.initial]

/-- Every step of the publication rows keeps them pinned. -/
theorem Pinned.step {s t : Publication.State} (inv : Publication.Inv s) (pinned : Pinned s)
    (step : Publication.Step ptm s t) : Pinned t := by
  obtain ⟨e, allowed, rfl⟩ := step
  obtain ⟨required, parent⟩ := pinned
  have writing := inv.writing_slot
  have ready := inv.head_ready
  cases e <;> simp only [Publication.Allowed, Publication.overdue] at allowed <;>
    constructor <;> simp only [Publication.apply, Publication.failed] <;> (try split) <;>
    grind [Publication.setPhase, Publication.setPub, Publication.holds]

/-- The publication rows are pinned after any run from pinned rows. -/
theorem Pinned.reach {s t : Publication.State} (run : Star (Publication.Step ptm) s t)
    (inv : Publication.Inv s) (pinned : Pinned s) : Pinned t := by
  induction run with
  | refl => exact pinned
  | tail run step ih => exact ih.step (Publication.Inv.reach run inv) step

/-- No step of the authority row changes its placement list. -/
theorem auth_placements (a : Authority.State) (e : Authority.Event) :
    (Authority.apply a e).placements = a.placements := by
  cases e <;> simp only [Authority.apply] <;> (try split) <;> rfl

/-- No list of authority steps changes the placement list. -/
theorem auth_run_placements (l : List Authority.Event) :
    ∀ a : Authority.State, (run Authority.apply a l).placements = a.placements := by
  induction l with
  | nil => exact fun _ => rfl
  | cons e rest ih => exact fun a => (ih _).trans (auth_placements a e)

/-- No list of publication steps changes the placement list. -/
theorem pub_run_placements (l : List Publication.Event) :
    ∀ a : Publication.State, (run (Publication.apply ptm) a l).placements = a.placements := by
  induction l with
  | nil => exact fun _ => rfl
  | cons e rest ih => exact fun a => (ih _).trans (Publication.placements_fixed a e)

/-- What a run needs of a registry beyond its invariant. -/
structure Wiring (s : State) : Prop where
  /-- The authority row and the publication rows list the same placements. -/
  placements : s.auth.placements = s.pub.placements
  /-- A discarded or pruned stage is bound to no publication. -/
  unbound : s.stage.phase = some .discarded ∨ s.stage.phase = none → s.stagePub = none
  /-- The stage records its publication as writing pointers only while
  frozen. -/
  writing_frozen : s.stage.publication = .writingPointers → s.stage.phase = some .releasing
  /-- Publications require the registry's placements, and a pointer phase is
  against the head. -/
  pinned : Pinned s.pub
  /-- Some publication identifier is unused. -/
  bounded : Publication.Bounded s.pub

/-- A new registry is wired. -/
theorem Wiring.initial (placements : List Nat) (writer : Authority.Writer) :
    Wiring (State.initial placements writer) where
  placements := rfl
  unbound := by simp [State.initial, Staged.State.initial]
  writing_frozen := by simp [State.initial, Staged.State.initial]
  pinned := Pinned.initial placements
  bounded := Publication.Bounded.initial placements

/-- Reduces the stage steps named by a case of `Shape` to their definitions. -/
local macro "reduce_stage" : tactic =>
  `(tactic| simp only [Staged.apply, Staged.Allowed, stagedJoin, unbind] at *)

/-- Every transaction keeps the registry wired. -/
theorem Wiring.step {s t : State} (inv : Inv s) (wiring : Wiring s) (step : Step tm s t) :
    Wiring t := by
  have pubs := pub_step step
  have shape := step.shape
  obtain ⟨w1, w2, w3, w4, w5⟩ := wiring
  refine ⟨?_, ?_, ?_, w4.reach pubs inv.pub, w5.reach pubs⟩
  · obtain ⟨e, allowed, rfl⟩ := step
    simp only [apply, auth_run_placements, pub_run_placements]
    exact w1
  · cases shape with
    | staged x join ok => cases x <;> reduce_stage <;> grind
    | _ => (try reduce_stage) <;> grind
  · cases shape with
    | staged x join ok => cases x <;> reduce_stage <;> grind
    | _ => (try reduce_stage) <;> grind

/-- The registry is wired in every state reachable from a wired one that
satisfies the invariant. -/
theorem Wiring.reach {s t : State} (run : Star (Step tm) s t) (inv : Inv s)
    (wiring : Wiring s) : Wiring t := by
  induction run with
  | refl => exact wiring
  | tail run step ih => exact ih.step (inv.reach run) step

/-- The publication a stage is bound to exists. -/
theorem bound_born {s : State} (inv : Inv s) {id : Nat} (bound : s.stagePub = some id) :
    s.pub.phase id ≠ none := by
  have s1 := inv.staged.stage_preparing id bound
  have s2 := inv.staged.stage_writing id bound
  have s3 := inv.staged.stage_ready id bound
  have s4 := inv.staged.stage_failed id bound
  have l3 := inv.links.committed_phase id
  have l4 := inv.links.failed_phase id
  cases progress : s.stage.publication <;> grind

/-! ## Quiet runs -/

/-- One step of the publication rows that changes no publication's fate. -/
def QuietStep (ptm : Publication.Timing) (a b : Publication.State) : Prop :=
  ∃ e, quiet e ∧ Publication.Allowed a e ∧ b = Publication.apply ptm a e

/-- A quiet run is a run of the registry that changes only the publication
rows. -/
theorem lift_quiet (s : State) {a b : Publication.State}
    (run : Star (QuietStep tm.publication) a b) :
    Star (Step tm) { s with pub := a } { s with pub := b } := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    obtain ⟨e, calm, ok, rfl⟩ := step
    exact .tail ih (step_plain (s := { s with pub := _ }) e calm ok)

/-- A quiet run is a run of the publication rows. -/
theorem quiet_run_is_run {a b : Publication.State} (run : Star (QuietStep ptm) a b) :
    Star (Publication.Step ptm) a b := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    obtain ⟨e, _, ok, rfl⟩ := step
    exact .tail ih ⟨e, ok, rfl⟩

/-- A preparing publication can declare any list of objects by quiet steps.
Afterwards it declares those objects and the ones it declared before, and
nothing else changed. -/
theorem q_declare {n : Nat} (objects : List Nat) :
    ∀ s : Publication.State, s.phase n = some .preparing →
      ∃ t, Star (QuietStep ptm) s t ∧ Publication.Kept n s t ∧
        (t.pubs n).present = (s.pubs n).present ∧
        ∀ o, o ∈ (t.pubs n).objects ↔ o ∈ objects ∨ o ∈ (s.pubs n).objects := by
  induction objects with
  | nil => exact fun s _ => ⟨s, .refl s, .refl n s, rfl, by simp⟩
  | cons o rest ih =>
    intro s preparing
    let u := Publication.apply ptm s (.declare n o)
    have step : QuietStep ptm s u := ⟨.declare n o, trivial, preparing, rfl⟩
    have row : u.pubs n = { s.pubs n with objects := o :: (s.pubs n).objects } := by
      simp [u, Publication.apply, Publication.setPub]
    have kept : Publication.Kept n s u :=
      ⟨rfl, rfl, rfl, rfl, rfl, rfl, by rw [row], by rw [row]⟩
    obtain ⟨t, run, keptT, present, declared⟩ := ih u preparing
    refine ⟨t, .head step run, kept.trans keptT, by rw [present, row], fun x => ?_⟩
    rw [declared x, row]
    simp only [List.mem_cons]
    grind

/-- A preparing publication can record any list of declared objects present
on required placements by quiet steps. Afterwards every listed pair is
recorded, the declarations are the same, and nothing else changed. -/
theorem q_present {n : Nat} (pairs : List (Nat × Nat)) :
    ∀ s : Publication.State, s.phase n = some .preparing →
      (∀ x ∈ pairs, x.1 ∈ (s.pubs n).required ∧ x.2 ∈ (s.pubs n).objects) →
      ∃ t, Star (QuietStep ptm) s t ∧ Publication.Kept n s t ∧
        (t.pubs n).objects = (s.pubs n).objects ∧ (∀ x ∈ pairs, x ∈ (t.pubs n).present) ∧
        ∀ x ∈ (s.pubs n).present, x ∈ (t.pubs n).present := by
  induction pairs with
  | nil => exact fun s _ _ => ⟨s, .refl s, .refl n s, rfl, by simp, fun _ h => h⟩
  | cons x rest ih =>
    intro s preparing declared
    obtain ⟨p, o⟩ := x
    have here := declared (p, o) List.mem_cons_self
    let u := Publication.apply ptm s (.present n p o)
    have step : QuietStep ptm s u :=
      ⟨.present n p o, trivial, ⟨preparing, here.1, here.2⟩, rfl⟩
    have row : u.pubs n = { s.pubs n with present := (p, o) :: (s.pubs n).present } := by
      simp [u, Publication.apply, Publication.setPub]
    have kept : Publication.Kept n s u :=
      ⟨rfl, rfl, rfl, rfl, rfl, rfl, by rw [row], by rw [row]⟩
    have declaredU : ∀ y ∈ rest, y.1 ∈ (u.pubs n).required ∧ y.2 ∈ (u.pubs n).objects := by
      intro y member
      rw [row]
      exact declared y (List.mem_cons_of_mem _ member)
    obtain ⟨t, run, keptT, objects, done, before⟩ := ih u preparing declaredU
    refine ⟨t, .head step run, kept.trans keptT, by rw [objects, row], ?_, ?_⟩
    · intro y member
      rcases List.mem_cons.mp member with rfl | inRest
      · exact before _ (by rw [row]; exact List.mem_cons_self)
      · exact done y inRest
    · intro y member
      exact before y (by rw [row]; exact List.mem_cons_of_mem _ member)

/-- The rows a pointer write leaves alone: every publication's state and row,
the head, the slot and its epoch, and the placements. -/
structure Still (s t : Publication.State) : Prop where
  /-- No publication changed state. -/
  phase : t.phase = s.phase
  /-- The head did not move. -/
  head : t.head = s.head
  /-- The slot is with whoever had it. -/
  slot : t.slot = s.slot
  /-- The holder's token is the same. -/
  epoch : t.epoch = s.epoch
  /-- No publication row changed. -/
  pubs : t.pubs = s.pubs
  /-- The placement list is the same. -/
  placements : t.placements = s.placements

/-- Doing nothing leaves every row alone. -/
theorem Still.refl (s : Publication.State) : Still s s := ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩

/-- Rows left alone across two runs are left alone across both. -/
theorem Still.trans {s t u : Publication.State} (first : Still s t) (second : Still t u) :
    Still s u :=
  ⟨second.phase.trans first.phase, second.head.trans first.head, second.slot.trans first.slot,
    second.epoch.trans first.epoch, second.pubs.trans first.pubs,
    second.placements.trans first.placements⟩

/-- The slot's holder still holds it when those rows are left alone. -/
theorem Still.holds {s t : Publication.State} (still : Still s t) {n token : Nat}
    (held : Publication.holds s n token) : Publication.holds t n token := by
  obtain ⟨slot, epoch, phase⟩ := held
  exact ⟨still.slot.trans slot, still.epoch.trans epoch, by rw [still.phase]; exact phase⟩

/-- The pointer write in transit to a placement can be given up and settled
by quiet steps. No pointer and no watermark changes. -/
theorem q_clear (s : Publication.State) (p : Nat) :
    ∃ t, Star (QuietStep ptm) s t ∧ t.op p = none ∧ Still s t ∧ t.wm = s.wm := by
  cases hop : s.op p with
  | none => exact ⟨s, .refl s, hop, .refl s, rfl⟩
  | some o =>
    obtain ⟨v, status⟩ := o
    have settle : ∀ u : Publication.State,
        (∃ w, u.op p = some ⟨w, .landed⟩ ∨ u.op p = some ⟨w, .lost⟩) →
        QuietStep ptm u (Publication.apply ptm u (.settle p)) :=
      fun u h => ⟨.settle p, trivial, h, rfl⟩
    cases status with
    | flying =>
      have lost : QuietStep ptm s (Publication.apply ptm s (.lose p)) :=
        ⟨.lose p, trivial, ⟨v, hop⟩, rfl⟩
      refine ⟨_, .tail (.single lost) (settle _ ⟨v, .inr ?_⟩), ?_, ⟨?_, ?_, ?_, ?_, ?_, ?_⟩, ?_⟩ <;>
        simp [Publication.apply, hop, Publication.setOp]
    | landed =>
      refine ⟨_, .single (settle s ⟨v, .inl hop⟩), ?_, ⟨?_, ?_, ?_, ?_, ?_, ?_⟩, ?_⟩ <;>
        simp [Publication.apply, Publication.setOp]
    | lost =>
      refine ⟨_, .single (settle s ⟨v, .inr hop⟩), ?_, ⟨?_, ?_, ?_, ?_, ?_, ?_⟩, ?_⟩ <;>
        simp [Publication.apply, Publication.setOp]

/-- The slot's holder can install its pointers on one required placement from
any state. If no attempt took the watermark, it takes it; whatever write is
in transit is given up; the pointers are sent, land, are settled, and are
recorded verified. No other watermark changes. -/
theorem q_install {s : Publication.State} {n token p : Nat} (inv : Publication.Inv s)
    (held : Publication.holds s n token) (required : p ∈ (s.pubs n).required)
    (placed : p ∈ s.placements) :
    ∃ t, Star (QuietStep ptm) s t ∧ Still s t ∧ (t.wm p).mutable = some n ∧
      ∀ q, q ≠ p → t.wm q = s.wm q := by
  by_cases done : (s.wm p).mutable = some n
  · exact ⟨s, .refl s, .refl s, done, fun _ _ => rfl⟩
  -- Take the watermark, unless an earlier attempt did.
  have taken : ∃ a, Star (QuietStep ptm) s a ∧ Still s a ∧ (a.wm p).pending = some n ∧
      ∀ q, q ≠ p → a.wm q = s.wm q := by
    cases pending : (s.wm p).pending with
    | some id =>
      have slot := (inv.pending_slot p id pending).1
      rw [held.1] at slot
      cases slot
      exact ⟨s, .refl s, .refl s, pending, fun _ _ => rfl⟩
    | none =>
      refine ⟨Publication.apply ptm s (.beginAdvance n token p),
        .single ⟨.beginAdvance n token p, trivial, ⟨held, required, placed, pending, done⟩, rfl⟩,
        ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩, by simp [Publication.apply, Publication.setWm],
        fun q other => by simp [Publication.apply, Publication.setWm, other]⟩
  obtain ⟨a, runA, stillA, pendingA, otherA⟩ := taken
  -- Give up whatever write is in transit.
  obtain ⟨b, runB, clearB, stillB, wmB⟩ := q_clear (ptm := ptm) a p
  have heldB : Publication.holds b n token := (stillA.trans stillB).holds held
  have pendingB : (b.wm p).pending = some n := by rw [wmB]; exact pendingA
  -- Send the pointers, let them land, settle the write, record them verified.
  let c := Publication.apply ptm b (.dispatch n token p)
  have stepC : QuietStep ptm b c := ⟨.dispatch n token p, trivial, ⟨heldB, pendingB, clearB⟩, rfl⟩
  have opC : c.op p = some ⟨some n, .flying⟩ := by simp [c, Publication.apply, Publication.setOp]
  let d := Publication.apply ptm c (.land p)
  have stepD : QuietStep ptm c d := ⟨.land p, trivial, ⟨_, opC⟩, rfl⟩
  have shapeD : d = { c with
      pointer := fun q => if q = p then some n else c.pointer q
      op := Publication.setOp c p (some ⟨some n, .landed⟩) } := by
    simp only [d, Publication.apply, opC]
  have opD : d.op p = some ⟨some n, .landed⟩ := by rw [shapeD]; simp [Publication.setOp]
  have stillCD : Still c d := by rw [shapeD]; exact ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
  have wmD : d.wm = c.wm := by rw [shapeD]
  have pointerD : d.pointer p = some n := by rw [shapeD]; simp
  let e := Publication.apply ptm d (.settle p)
  have stepE : QuietStep ptm d e := ⟨.settle p, trivial, ⟨_, .inl opD⟩, rfl⟩
  have stillBE : Still b e :=
    (Still.trans (s := b) (t := c) ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩ stillCD).trans
      (t := d) ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
  have wmE : e.wm = b.wm := wmD
  have opE : e.op p = none := by simp [e, Publication.apply, Publication.setOp]
  let f := Publication.apply ptm e (.finalize n token p)
  have stepF : QuietStep ptm e f :=
    ⟨.finalize n token p, trivial,
      ⟨stillBE.holds heldB, by rw [wmE]; exact pendingB, opE, pointerD⟩, rfl⟩
  have stillEF : Still e f := ⟨rfl, rfl, rfl, rfl, rfl, rfl⟩
  refine ⟨f, (runA.trans runB).trans (.tail (.tail (.tail (.single stepC) stepD) stepE) stepF),
    ((stillA.trans stillB).trans stillBE).trans stillEF,
    by simp [f, Publication.apply, Publication.setWm], fun q other => ?_⟩
  have : f.wm q = e.wm q := by simp [f, Publication.apply, Publication.setWm, other]
  rw [this, wmE, wmB]
  exact otherA q other

/-- The slot's holder can install its pointers on every listed placement,
from any state. -/
theorem q_install_all {n token : Nat} (l : List Nat) :
    ∀ s : Publication.State, Publication.Inv s → Publication.holds s n token →
      (∀ p ∈ l, p ∈ (s.pubs n).required ∧ p ∈ s.placements) →
      ∃ t, Star (QuietStep ptm) s t ∧ Still s t ∧ (∀ p ∈ l, (t.wm p).mutable = some n) ∧
        ∀ q, (s.wm q).mutable = some n → (t.wm q).mutable = some n := by
  induction l with
  | nil => exact fun s _ _ _ => ⟨s, .refl s, .refl s, by simp, fun _ h => h⟩
  | cons p rest ih =>
    intro s inv held listed
    have here := listed p List.mem_cons_self
    obtain ⟨a, runA, stillA, doneA, otherA⟩ := q_install (ptm := ptm) inv held here.1 here.2
    have keptA : ∀ q, (s.wm q).mutable = some n → (a.wm q).mutable = some n := by
      intro q named
      by_cases same : q = p
      · rw [same]; exact doneA
      · rw [otherA q same]; exact named
    have listedA : ∀ q ∈ rest, q ∈ (a.pubs n).required ∧ q ∈ a.placements := by
      intro q member
      rw [stillA.pubs, stillA.placements]
      exact listed q (List.mem_cons_of_mem _ member)
    obtain ⟨b, runB, stillB, doneB, keptB⟩ :=
      ih a (Publication.Inv.reach (quiet_run_is_run runA) inv) (stillA.holds held) listedA
    refine ⟨b, runA.trans runB, stillA.trans stillB, ?_, fun q h => keptB q (keptA q h)⟩
    intro q member
    rcases List.mem_cons.mp member with rfl | inRest
    · exact keptB _ doneA
    · exact doneB q inRest

end Hub.Publish.Registry
