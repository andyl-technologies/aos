import Hub.Oci.Parts
import Hub.Oci.RefineManifestUse
import Hub.Oci.RefineUpload
import Hub.Oci.RefineQuota

/-!
# One registry: every mechanism on one state

The other modules of `Hub.Oci` each join one mechanism to the registry and
prove its theorems there. This module puts all of them on **one** registry
with **one** mutation epoch and states the headline theorem once.

## The composite

A `State` holds the registry and its write requests in flight
(`Hub.Oci.Wire.State`) once, and next to it the rows of every mechanism:
the upload sessions, the tag tables, the organization's ledger, the deletion
operation, the inventory builds, the repair plans, and the jobs of the
delete actions. Each mechanism's rows are kept as the state of its joined
machine, and `Good` says they all hold the same registry.

A step is one transaction. It carries a list of registry statements, and
every mechanism *takes part* in it (`Hub.Oci.Machine.Acts`): it observes the
statements, or some of them are the statements of its own transaction. Two
mechanisms take part actively in one transaction when they write together:
the catalog insert of a push is the session's `finish` and the ledger's
`commit`; the finalize of a run is the registry's `finalize`, the ledger's
uncharge, and the tag tables' dropping of the links of removed rows.

So a composite step is, for every mechanism, a run of that mechanism's
joined machine, and for the registry a run of `Hub.Oci.Step`. Nothing has to
be proved again: every invariant of every joined machine holds in the
composite (`Good.step`).

The population of sessions, builds, plans, and jobs is fixed over a run: a
step changes the rows that exist. Any population can be the start, since
`Good` asks only that each instance agrees with the registry when the run
begins (each `Agree.initial`).

## The headline

`Good` is the composite invariant, and `Good.reach` says it holds for ever.
From it, in every reachable state:

* `reachable_present`: every blob reachable from a root is `active` and
  present on every placement its row names;
* `tagged_present`: in particular what a pull can name, a tagged manifest
  and every child it names;
* `push_present`: when a session's push returns success, in that
  transaction, its digest is catalogued, `active`, and present on every
  placement of its row;
* `kept_unless_applied`: a row stops being `active` only by the apply of a
  collection run that re-checked, in that transaction and against that
  state, that the row is still collectable; with
  `Hub.Oci.rooted_blocks_apply`, a run planned before a blob became
  reachable fails that re-check;
* `quota_joined`: use is the bytes of the committed reservations plus the
  bytes of the reserved ones, and every catalogued blob has exactly one
  committed reservation, carrying its size.

## Exits

`Step.quiet_repair` and `Step.quiet_build` lift a transaction of one plan or
one build that carries no registry statement to the composite, whatever the
other mechanisms are doing, and `repair_can_abort` uses it: a planned repair
can always be abandoned. The exits of the other mechanisms are proved on
their joined machines (`Hub.Oci.Refine.*`); lifting one whose transactions
carry registry statements needs every other mechanism to observe those
statements, which is what `Step` asks and is not discharged here in
general.

## Theorems

* `refines`, `reaches`: a composite step is a run of the registry.
* `part`, `parts`, `Good.step`, `Good.reach`: the composite invariant.
* `reachable_present`, `tagged_present`, `push_present`,
  `kept_unless_applied`, `quota_joined`: the headline.
* `follows_session`: observing never changes a session's own row.
* `quiet_all`, `quiet_at`: instances that observe an empty transaction.
* `Step.quiet_repair`, `Step.quiet_build`, `repair_can_abort`: exits.
-/

namespace Hub.Oci.Registry

open Hub.Oci

/-! ## State -/

/-- The clocks of the two leased mechanisms. -/
structure Timing where
  /-- The upload session's completion lease. -/
  upload : Oci.Upload.Timing
  /-- The delete actions' job leases. -/
  job : Hub.Job.Timing

/-- One registry and the rows of every mechanism. -/
structure State where
  /-- The registry and its write requests in flight. -/
  wire : Wire.State
  /-- The upload sessions. -/
  sessions : List Refine.Upload.State
  /-- The tag tables. -/
  tags : Refine.Manifest.State
  /-- The organization's ledger. -/
  quota : Refine.Quota.State
  /-- The deletion operation. -/
  purge : Refine.Purge.State
  /-- The inventory builds, one per placement. -/
  builds : List Refine.Inventory.State
  /-- The repair plans. -/
  repairs : List Refine.Repair.State
  /-- The jobs of the delete actions. -/
  jobs : List Refine.Actions.State

/-- One transaction: it carries a list of registry statements, they commit,
and every mechanism takes part. -/
def Step (tm : Timing) (c c' : State) : Prop :=
  ∃ xs, Wire.run c.wire xs = some c'.wire ∧
    (Refine.Upload.machine tm.upload).All xs c.sessions c'.sessions ∧
    Refine.Manifest.machine.Acts xs c.tags c'.tags ∧
    Refine.Quota.machine.Acts xs c.quota c'.quota ∧
    Refine.Purge.machine.Acts xs c.purge c'.purge ∧
    Refine.Inventory.machine.All xs c.builds c'.builds ∧
    Refine.Repair.machine.All xs c.repairs c'.repairs ∧
    (Refine.Actions.machine tm.job).All xs c.jobs c'.jobs

variable {tm : Timing} {c c' : State}

/-- A composite step is a run of the registry with its requests. -/
theorem refines (step : Step tm c c') : Star Wire.Step c.wire c'.wire := by
  obtain ⟨xs, ran, _⟩ := step
  exact Wire.run_reaches xs _ _ ran

/-- A composite run is a run of the registry protocol. -/
theorem reaches (run : Star (Step tm) c c') : Star Oci.Step c.wire.reg c'.wire.reg := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact ih.trans (Wire.reaches (refines step))

/-! ## The composite invariant -/

/-- The composite invariant: every mechanism holds the one registry, the
registry invariant holds, and every mechanism agrees with the registry. -/
structure Good (c : State) : Prop where
  /-- The registry invariant. -/
  inv : Oci.Inv c.wire.reg
  /-- Every session holds the registry and agrees with it. -/
  sessions : ∀ a ∈ c.sessions, a.wire = c.wire ∧ Refine.Upload.Agree a
  /-- The tag tables hold the registry and agree with it. -/
  tags : c.tags.wire = c.wire ∧ Refine.Manifest.Agree c.tags
  /-- The ledger holds the registry, satisfies its own invariant, and agrees
  with the registry. -/
  quota : c.quota.wire = c.wire ∧ Oci.Quota.Inv c.quota.ledger ∧ Refine.Quota.Agree c.quota
  /-- The deletion operation holds the registry and agrees with it. -/
  purge : c.purge.wire = c.wire ∧ Refine.Purge.Agree c.purge
  /-- Every build holds the registry and agrees with it. -/
  builds : ∀ a ∈ c.builds, a.wire = c.wire ∧ Refine.Inventory.Agree a
  /-- Every plan holds the registry and agrees with it. -/
  repairs : ∀ a ∈ c.repairs, a.wire = c.wire ∧ Refine.Repair.Agree a
  /-- Every job holds the registry and agrees with it. -/
  jobs : ∀ a ∈ c.jobs, a.wire = c.wire ∧ Refine.Actions.Agree a

/-- One part of `Good.step`: a mechanism that held the registry and agreed
with it still does after the transaction. -/
theorem part {σ : Type} (m : Machine σ) {good : σ → Prop}
    (keep : ∀ a b, Oci.Inv (m.wire a).reg → good a → m.step a b → good b)
    {xs : List Wire.Event} {w w' : Wire.State} (ran : Wire.run w xs = some w')
    (inv : Oci.Inv w.reg) {a b : σ} (acts : m.Acts xs a b) (init : m.wire a = w ∧ good a) :
    m.wire b = w' ∧ good b := by
  have after := Machine.Acts.wire m acts
  rw [init.1, ran] at after
  exact ⟨(Option.some.inj after).symm,
    (Machine.Acts.invariant m keep acts (by rw [init.1]; exact inv) init.2).2⟩

/-- The same for a list of instances of one mechanism. -/
theorem parts {σ : Type} (m : Machine σ) {good : σ → Prop}
    (keep : ∀ a b, Oci.Inv (m.wire a).reg → good a → m.step a b → good b)
    {xs : List Wire.Event} {w w' : Wire.State} (ran : Wire.run w xs = some w')
    (inv : Oci.Inv w.reg) {as bs : List σ} (all : m.All xs as bs)
    (init : ∀ a ∈ as, m.wire a = w ∧ good a) : ∀ b ∈ bs, m.wire b = w' ∧ good b :=
  fun b hb =>
    ⟨Machine.All.wire m ran as bs all (fun a ha => (init a ha).1) b hb,
      Machine.All.invariant m keep as bs all
        (fun a ha => ⟨by rw [(init a ha).1]; exact inv, (init a ha).2⟩) b hb⟩

/-- **Every transaction preserves the composite invariant.** -/
theorem Good.step (good : Good c) (step : Step tm c c') : Good c' := by
  have inv' := Wire.Inv.wire (refines step) good.inv
  obtain ⟨xs, ran, sessions, tags, quota, purge, builds, repairs, jobs⟩ := step
  exact
    { inv := inv'
      sessions := parts (Refine.Upload.machine tm.upload) (fun _ _ inv g st => g.step inv st) ran
        good.inv sessions good.sessions
      tags := part Refine.Manifest.machine (fun _ _ inv g st => g.step inv st) ran good.inv tags
        good.tags
      quota := part Refine.Quota.machine
        (good := fun a => Oci.Quota.Inv a.ledger ∧ Refine.Quota.Agree a)
        (fun _ _ inv g st => ⟨Refine.Quota.ledger_inv g.1 st, g.2.step inv st⟩) ran good.inv quota
        good.quota
      purge := part Refine.Purge.machine (fun _ _ _ g st => g.step st) ran good.inv purge good.purge
      builds := parts Refine.Inventory.machine (fun _ _ _ g st => g.step st) ran good.inv builds
        good.builds
      repairs := parts Refine.Repair.machine (fun _ _ _ g st => g.step st) ran good.inv repairs
        good.repairs
      jobs := parts (Refine.Actions.machine tm.job) (fun _ _ _ g st => g.step st) ran good.inv jobs
        good.jobs }

/-- **The composite invariant holds in every reachable state.** -/
theorem Good.reach (run : Star (Step tm) c c') (good : Good c) : Good c' :=
  Star.invariant (fun _ _ g st => g.step st) run good

/-! ## The headline -/

/-- **Every blob reachable from a root is `active` and present on every
placement its row names**, in the one registry every mechanism writes. -/
theorem reachable_present (good : Good c) {d : Nat} {row : Blob} (reach : Reachable c.wire.reg d)
    (hb : c.wire.reg.blobs d = some row) :
    row.lifecycle = .active ∧ ∀ p ∈ row.placed, (c.wire.reg.store p d).isSome = true := by
  have live := reachable_active good.inv reach row hb
  exact ⟨live, fun p hp => kept_present good.inv hb (by rw [live]; decide) hp⟩

/-- **What a pull can name is there.** A tagged manifest that is catalogued
is `active` and present, and so is every child it names. -/
theorem tagged_present (good : Good c) {tag : Oci.Manifest.Tag}
    (present : tag ∈ c.tags.tables.tags) {manifest : Blob}
    (hb : c.wire.reg.blobs tag.digest = some manifest) :
    (manifest.lifecycle = .active ∧
        ∀ p ∈ manifest.placed, (c.wire.reg.store p tag.digest).isSome = true) ∧
      ∀ k ∈ manifest.children, ∃ child, c.wire.reg.blobs k = some child ∧
        child.lifecycle = .active ∧ ∀ p ∈ child.placed, (c.wire.reg.store p k).isSome = true := by
  have reach : Reachable c.wire.reg tag.digest := by
    rw [← good.tags.1]
    exact Refine.Manifest.tag_reaches good.tags.2 present
  refine ⟨reachable_present good reach hb, ?_⟩
  intro k hk
  obtain ⟨child, hchild, _⟩ := reachable_child_catalogued good.inv reach hb hk
  obtain ⟨live, stored⟩ := reachable_present good (.edge reach hb hk) hchild
  exact ⟨child, hchild, live, stored⟩

/-- Observing never changes a session's own row or what it is uploading. -/
theorem follows_session (tm : Oci.Upload.Timing) :
    ∀ (xs : List Wire.Event) (a b : Refine.Upload.State),
      (Refine.Upload.machine tm).follows xs a b →
      b.up = a.up ∧ b.digest = a.digest
  | [], a, b, done => by
    cases done
    exact ⟨rfl, rfl⟩
  | x :: rest, a, b, ⟨k, first, more⟩ => by
    obtain ⟨up, digest⟩ := follows_session tm rest k b more
    have one : k.up = a.up ∧ k.digest = a.digest := by
      have first' : Refine.Upload.next tm a (.wire x) = some k := first
      simp only [Refine.Upload.next] at first'
      split at first'
      · cases first'
        exact ⟨rfl, rfl⟩
      · cases first'
    exact ⟨up.trans one.1, digest.trans one.2⟩

/-- **A push that returned success left its content catalogued and
present.** When a transaction moves a session from `completing` to
`complete`, the session's own `finish` is part of it, and right after the
statements of that `finish` the digest has a row that is `active` and
present on every placement it names. (`after` is whatever else the same
transaction carries.) -/
theorem push_present {tm : Oci.Upload.Timing} {xs : List Wire.Event} {a b : Refine.Upload.State}
    (acts : (Refine.Upload.machine tm).Acts xs a b) (inv : Oci.Inv a.wire.reg)
    (agree : Refine.Upload.Agree a)
    (completing : a.up.phase = .completing) (complete : b.up.phase = .complete) :
    ∃ b' after, (Refine.Upload.machine tm).follows after b' b ∧
      ∃ row, b'.wire.reg.blobs a.digest = some row ∧ row.lifecycle = .active ∧
        ∀ p ∈ row.placed, (b'.wire.reg.store p a.digest).isSome = true := by
  rcases acts with followed | ⟨before, mine, after, a', b', _, first, ⟨ev, _, _, done⟩, last⟩
  · have same := (follows_session tm xs a b followed).1
    rw [same, completing] at complete
    cases complete
  · obtain ⟨up1, digest1⟩ := follows_session tm before a a' first
    obtain ⟨up2, _⟩ := follows_session tm after b' b last
    obtain ⟨inv', agree'⟩ := Machine.Acts.invariant (Refine.Upload.machine tm)
      (good := Refine.Upload.Agree) (fun _ _ inv g st => g.step inv st) (.inl first) inv agree
    have c1 : a'.up.phase = .completing := by rw [up1]; exact completing
    have c2 : b'.up.phase = .complete := by rw [← up2]; exact complete
    obtain ⟨claim, at_, deduplicated, now, rfl⟩ := Refine.Upload.finished_by_finish done c1 c2
    have there := Refine.Upload.finish_present inv' agree' done
    rw [digest1] at there
    exact ⟨b', after, last, there⟩

/-- **A row stops being `active` only by an apply that re-checked it.** If a
registry statement leaves an `active` row not `active`, the statement is the
apply of a collection run, the row is one of its candidates, and the apply
found it collectable in the state it ran against. -/
theorem kept_unless_applied {w : Wire.State} {x : Wire.Event} (ok : Wire.Allowed w x) {d : Nat}
    {before after : Blob} (hb : w.reg.blobs d = some before) (live : before.lifecycle = .active)
    (ha : (Wire.apply w x).reg.blobs d = some after) (dead : after.lifecycle ≠ .active) :
    ∃ r now run, x = .gc (.apply r now) ∧ w.reg.runs r = some run ∧ d ∈ run.candidates ∧
      collectable w.reg run now d = true := by
  cases x with
  | gc e =>
    have allowed : Oci.Allowed w.reg e := by
      have guarded : Wire.guard w (.gc e) = true := ok
      simp only [Wire.guard, Bool.and_eq_true] at guarded
      exact guarded.1
    obtain ⟨r, now, run, rfl, rest⟩ := inactive_only_by_apply allowed hb live ha dead
    exact ⟨r, now, run, rfl, rest⟩
  | send p q =>
    rw [show (Wire.apply w (.send p q)).reg = w.reg from rfl, hb] at ha
    cases ha
    exact absurd live dead
  | lapse =>
    rw [show (Wire.apply w .lapse).reg = w.reg from rfl, hb] at ha
    cases ha
    exact absurd live dead
  | land =>
    simp only [Wire.apply] at ha
    split at ha
    · next p q rest _ =>
      obtain ⟨r, now, run, isApply, _⟩ :=
        inactive_only_by_apply (Wire.landing_allowed w.reg p q) hb live ha dead
      unfold Wire.landing at isApply
      split at isApply <;> cases isApply
    · rw [hb] at ha
      cases ha
      exact absurd live dead

/-- **Quota is the catalog.** Use is the bytes of the committed
reservations plus the bytes of the reserved ones, and every catalogued blob
has exactly one committed reservation, which carries the blob's size. -/
theorem quota_joined (good : Good c) :
    c.quota.ledger.used = Refine.Quota.committedBytes c.quota.ledger.rows +
        Refine.Quota.reservedBytes c.quota.ledger.rows ∧
      ∀ d row, c.wire.reg.blobs d = some row →
        ∃ (i : Nat) (r : Oci.Quota.Reservation), c.quota.ledger.rows[i]? = some r ∧
          r.phase = .committed ∧ r.digest = d ∧ r.bytes = row.size ∧
          ∀ (j : Nat) (r' : Oci.Quota.Reservation), c.quota.ledger.rows[j]? = some r' →
            r'.phase = .committed → r'.digest = d → j = i := by
  refine ⟨Refine.Quota.use_explained good.quota.2.1, fun d row hb => ?_⟩
  rw [← good.quota.1] at hb
  exact Refine.Quota.blob_charged_once good.quota.2.1 good.quota.2.2 hb

/-! ## Exits -/

/-- Every instance observes a transaction that carries nothing. -/
theorem quiet_all {σ : Type} (m : Machine σ) : ∀ as : List σ, m.All [] as as
  | [] => rfl
  | a :: rest => ⟨a, rest, rfl, .inl rfl, quiet_all m rest⟩

/-- One instance runs an own transaction that carries nothing, and the
others observe it. -/
theorem quiet_at {σ : Type} (m : Machine σ) {a b : σ} (own : m.own a [] b) (post : List σ) :
    ∀ pre : List σ, m.All [] (pre ++ a :: post) (pre ++ b :: post)
  | [] => ⟨b, post, rfl, Machine.Acts.whole m own, quiet_all m post⟩
  | p :: pre => ⟨p, pre ++ b :: post, rfl, .inl rfl, quiet_at m own post pre⟩

/-- A transaction of one repair plan that carries no registry statement is
a composite step, whatever the other mechanisms are doing. -/
theorem Step.quiet_repair {pre post : List Refine.Repair.State} {a b : Refine.Repair.State}
    (at_ : c.repairs = pre ++ a :: post) (own : Refine.Repair.machine.own a [] b) :
    Step tm c { c with repairs := pre ++ b :: post } :=
  ⟨[], rfl, quiet_all _ _, .inl rfl, .inl rfl, .inl rfl, quiet_all _ _,
    by rw [at_]; exact quiet_at Refine.Repair.machine own post pre, quiet_all _ _⟩

/-- A transaction of one inventory build is a composite step, whatever the
other mechanisms are doing: a build carries no registry statement. -/
theorem Step.quiet_build {pre post : List Refine.Inventory.State} {a b : Refine.Inventory.State}
    (at_ : c.builds = pre ++ a :: post) (own : Refine.Inventory.machine.own a [] b) :
    Step tm c { c with builds := pre ++ b :: post } :=
  ⟨[], rfl, quiet_all _ _, .inl rfl, .inl rfl, .inl rfl,
    by rw [at_]; exact quiet_at Refine.Inventory.machine own post pre, quiet_all _ _, quiet_all _ _⟩

/-- **A planned repair can always be abandoned**, in the composite, whatever
every other mechanism is doing, and the registry is left as it was. -/
theorem repair_can_abort {pre post : List Refine.Repair.State} {a : Refine.Repair.State}
    (at_ : c.repairs = pre ++ a :: post) (planned : a.plan.phase = .planned) :
    CanReach (Step tm)
      (fun c' => ∃ b, c'.repairs = pre ++ b :: post ∧ b.plan.phase = .aborted ∧
        c'.wire = c.wire) c :=
  CanReach.after
    (Step.quiet_repair at_
      ⟨.abort, rfl,
        ⟨rfl, by simp [Oci.Repair.Allowed, Oci.Repair.guard, planned], rfl, rfl⟩, rfl⟩)
    (CanReach.now ⟨_, rfl, rfl, rfl⟩)

end Hub.Oci.Registry
