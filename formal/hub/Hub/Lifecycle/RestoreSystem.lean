import Hub.Lifecycle.ReconcileInvariant
import Hub.Lifecycle.RestoreLease
import Hub.Lifecycle.RestoreEpoch
import Hub.Lifecycle.RestoreJob

/-!
# Restore as one step

`Hub.Lifecycle.Reconcile` says what a restore does to the rows that refer to
objects, publications, uploads, deletions, and quota.
`Hub.Lifecycle.RestoreLease`, `Hub.Lifecycle.RestoreEpoch`, and
`Hub.Lifecycle.RestoreJob` say what it does to a lease row, an epoch row, and
a job table. Each is proved on its own, with its own `restore` step. A real
backup holds all of these rows, and a real restore installs them together.
This module is that one restore.

## The machine

The state holds a deployment's data (`Hub.Lifecycle.Reconcile.State`), one
lease, one epoch-fenced resource (a list of referenced objects), and one job
table. A backup holds an image of each. The steps are the ordinary steps of
each part, and two steps of the whole:

* `capture d` takes a backup: the SQL image of deployment `d`, the lease row,
  the epoch row and its resource, and the job table.
* `restore i leaseFloor epochFloor` installs backup `i`, in one step:
  - the data is installed under a new incarnation, reconciling, and the old
    incarnation is fenced (`Hub.Lifecycle.Reconcile`);
  - the lease is vacated and its generation raised to `leaseFloor`;
  - the epoch is set strictly above `epochFloor`;
  - the job table carries the new incarnation, the one the data was given.

  The two floors come from outside the database and must be at least the
  values in use (`Hub.Lifecycle.Floor`); the incarnation is the authority's.

A part's own `restore` or `capture` is not a step of this machine: a backup
is taken and installed whole.

Every step of the machine is a step of each part it touches, so every run
projects to a run of each part (`data_reach`, `lease_reach`, `epoch_reach`,
`jobs_reach`) and the parts' theorems hold of the whole.

What backs each guard is what backs it in the part. That the four happen as
one step is one transaction on the restored database for the SQL rows
(lease, epoch, job table, the reconciling mark), committed before the
authority admits the new incarnation: until that admission nothing can read
them.

## Theorems

* `check_sound`, `check_complete`: `check` accepts exactly the allowed steps.
* `data_reach`, `lease_reach`, `epoch_reach`, `jobs_reach`: a run of the
  machine is a run of each part.
* `Linked.initial`, `Linked.step`, `Linked.reach`: every backup holds an
  image of every part, and the job table's incarnation is never ahead of the
  authority's.
* `published_never_deleted`, `pointer_never_dangles`: nothing published
  before a restore is deleted by it or after it.
* `served_is_published`: in ordinary serving the deployment serves exactly
  what the guards record: a restore loses no publication and revives none
  withdrawn after the backup.
* `writes_never_interleave`, `writes_by_current`: no two incarnations of the
  deployment both write.
* `deletions_execute_once`, `results_recorded_once`: completed work is not
  redone.
* `writers_exclusive`, `applied_plans_valid`: one lease writer per
  generation, and every applied collection plan was valid, across restores.
* `restore_fences_all`: after the one restore step, every lease grant, every
  collector's capture, and every job ticket from before it is refused.
* `reconciling_can_serve`, `can_serve`, `restore_not_a_trap`: any backup in
  the binary's schema range can be restored, and the machine then reaches
  ordinary serving under the new incarnation, with the lease free.
* `lease_unfloored_regrants`, `epoch_unfloored_applies_stale_plan`,
  `jobs_unstamped_reissue_claim`: a restore that floors the other parts and
  leaves one as the backup has it still has that part's fault.
-/

namespace Hub.Lifecycle.RestoreSystem

/-! ## State -/

/-- The lease of the machine: numbered tokens, a number as the resource. -/
abbrev Leases := Hub.Lease.State Nat Nat Nat

/-- The epoch-fenced resource of the machine: the referenced objects. -/
abbrev Epochs := Hub.Epoch.State (List Nat) Nat Nat

/-- The job table of the machine, with its incarnation and backups. -/
abbrev Jobs := RestoreJob.State Nat Nat Nat Unit

/-- No mutation of the resource skips the epoch bump. -/
abbrev quiet : Bool × Nat → Bool := fun _ => false

/-- The release and the time constants the machine runs under. -/
structure Config where
  /-- The schema generations the binary supports. -/
  release : Reconcile.Release
  /-- The lease's constants. -/
  lease : Hub.Lease.Timing
  /-- The job table's constants. -/
  job : Hub.Job.Timing

/-- The deployed constants, for a binary at generation zero. -/
def Config.standard : Config :=
  { release := ⟨0, 0⟩, lease := Hub.Lease.Timing.controller, job := Hub.Job.Timing.webhook }

/-- The coordination rows a backup holds beside the data. The job table is
kept by the job part itself. -/
structure Image where
  /-- The lease row. -/
  lease : RestoreLease.Image Nat
  /-- The epoch row and its resource. -/
  epoch : RestoreEpoch.Image (List Nat)
  deriving DecidableEq, Repr

/-- One deployment lineage: its data, its coordination rows, its backups. -/
structure State where
  /-- Objects, publications, uploads, deletions, quota, schema generation,
  and the state outside the database. -/
  data : Reconcile.State
  /-- The lease row and what its holders remember. -/
  lease : Leases
  /-- The epoch row, the resource, and what collectors remember. -/
  epoch : Epochs
  /-- The job table. -/
  jobs : Jobs
  /-- The coordination rows of each backup, in the order taken. -/
  images : List Image

/-- A new deployment whose collected resource references `objects`. -/
def State.initial (rel : Reconcile.Release) (objects : List Nat) : State :=
  { data := Reconcile.State.initial rel, lease := Hub.Lease.State.initial 0,
    epoch := Hub.Epoch.State.initial objects, jobs := RestoreJob.State.initial, images := [] }

/-! ## Steps -/

/-- A step of one part, a backup, or a restore. -/
inductive Event where
  /-- A step of the data part, other than its own capture and restore. -/
  | data (e : Reconcile.Event)
  /-- A step of the lease. -/
  | lease (e : Hub.Lease.Event Nat Nat Nat)
  /-- A step of the epoch-fenced resource. -/
  | epoch (e : Hub.Epoch.Event (Bool × Nat) Nat Nat)
  /-- A step of the job table; `stamp` is the incarnation on the ticket. -/
  | job (stamp : Nat) (e : Hub.Job.Event Nat Nat Nat Unit)
  /-- Take a backup of everything. -/
  | capture (deployment : Nat)
  /-- Install a backup, with the floors for the lease and the epoch. -/
  | restore (snapshot : Nat) (leaseFloor epochFloor : Nat)

/-- Whether a data step may be taken on its own. -/
def separate : Reconcile.Event → Bool
  | .capture _ => false
  | .restore _ => false
  | _ => true

/-- The data part of a step. -/
def dataPart : Event → Option Reconcile.Event
  | .data e => some e
  | .capture d => some (.capture d)
  | .restore i _ _ => some (.restore i)
  | _ => none

/-- The lease part of a step. -/
def leasePart (s : State) : Event → Option (RestoreLease.Event Nat Nat)
  | .lease e => some (.lease e)
  | .restore i floor _ => (s.images[i]?).map fun image => .restore image.lease floor
  | _ => none

/-- The epoch part of a step. -/
def epochPart (s : State) : Event → Option (RestoreEpoch.Event (List Nat) (Bool × Nat) Nat Nat)
  | .epoch e => some (.epoch e)
  | .restore i _ floor => (s.images[i]?).map fun image => .restore image.epoch floor
  | _ => none

/-- The job part of a step. A restore gives the table the incarnation the
authority is about to mint for the data. -/
def jobPart (s : State) : Event → Option (RestoreJob.Event Nat Nat Nat Unit)
  | .job stamp e => some (.job stamp e)
  | .capture _ => some .capture
  | .restore i _ _ => some (.restore i (s.data.authority.minted + 1))
  | _ => none

/-- Why a step is refused. -/
inductive Refusal where
  /-- The data part refuses. -/
  | data (why : Reconcile.Refusal)
  /-- A data capture or restore on its own: use the step of the whole. -/
  | notSeparate
  /-- Restore: the backup has no coordination rows. -/
  | noSuchBackup
  /-- The lease refuses. -/
  | lease (why : RestoreLease.Refusal)
  /-- The epoch-fenced resource refuses. -/
  | epoch (why : RestoreEpoch.Refusal)
  /-- The job table refuses. -/
  | job (why : RestoreJob.Refusal)
  deriving Repr

/-- What the whole asks of a step beyond its parts. -/
def wholeVerdict (s : State) : Event → Option Refusal
  | .data e => if separate e then none else some .notSeparate
  | .restore i _ _ => if (s.images[i]?).isSome then none else some .noSuchBackup
  | _ => none

/-- When a step may happen: each part allows its part. -/
def Allowed (cfg : Config) (s : State) (e : Event) : Prop :=
  (∀ x, dataPart e = some x → Reconcile.Allowed cfg.release s.data x) ∧
    wholeVerdict s e = none ∧
    (∀ x, leasePart s e = some x → RestoreLease.Allowed s.lease x) ∧
    (∀ x, epochPart s e = some x → RestoreEpoch.Allowed RestoreEpoch.references quiet s.epoch x) ∧
    (∀ x, jobPart s e = some x → RestoreJob.Allowed cfg.job s.jobs x)

/-- The data after a step. -/
def dataAfter (s : State) (e : Event) : Reconcile.State :=
  match dataPart e with
  | some x => Reconcile.apply s.data x
  | none => s.data

/-- The backups' coordination rows after a step. -/
def imagesAfter (s : State) : Event → List Image
  | .capture _ =>
    s.images ++
      [⟨⟨s.lease.holder, s.lease.generation, s.lease.resource⟩, ⟨s.epoch.resource, s.epoch.epoch⟩⟩]
  | _ => s.images

/-- What a step does: each part takes its part. -/
def apply (cfg : Config) (s : State) (e : Event) : State :=
  { data := dataAfter s e
    lease :=
      match leasePart s e with
      | some x => RestoreLease.apply cfg.lease s.lease x
      | none => s.lease
    epoch :=
      match epochPart s e with
      | some x => RestoreEpoch.apply RestoreEpoch.references s.epoch x
      | none => s.epoch
    jobs :=
      match jobPart s e with
      | some x => RestoreJob.apply cfg.job s.jobs x
      | none => s.jobs
    images := imagesAfter s e }

/-- Any allowed step. -/
abbrev Step (cfg : Config) : State → State → Prop := StepOf (Allowed cfg) (apply cfg)

/-! ## Deciding a step -/

/-- The first refusal of a list of verdicts. -/
def firstSome {ρ : Type} : List (Option ρ) → Option ρ
  | [] => none
  | some why :: _ => some why
  | none :: rest => firstSome rest

/-- A list of verdicts passes when its first passes and the rest pass. -/
theorem firstSome_cons {ρ : Type} {v : Option ρ} {rest : List (Option ρ)} :
    firstSome (v :: rest) = none ↔ v = none ∧ firstSome rest = none := by
  cases v <;> simp [firstSome]

/-- The empty list of verdicts passes. -/
theorem firstSome_nil {ρ : Type} : firstSome ([] : List (Option ρ)) = none := rfl

/-- A part's verdict on its part of a step. -/
def verdict {ε ρ : Type} (part : Option ε) (decide : ε → Option ρ) (wrap : ρ → Refusal) :
    Option Refusal :=
  match part with
  | some x => (decide x).map wrap
  | none => none

/-- A part passes when it has no part in the step or accepts its part. -/
theorem verdict_none {ε ρ : Type} {part : Option ε} {decide : ε → Option ρ}
    {wrap : ρ → Refusal} :
    verdict part decide wrap = none ↔ ∀ x, part = some x → decide x = none := by
  cases part with
  | none => exact ⟨fun _ _ h => (nomatch h), fun _ => rfl⟩
  | some x =>
    cases h : decide x with
    | none => exact ⟨fun _ y hy => by cases hy; exact h, fun _ => by simp only [verdict, h]; rfl⟩
    | some why =>
      refine ⟨fun bad => ?_, fun all => ?_⟩
      · simp only [verdict, h] at bad
        cases bad
      · have := all x rfl
        rw [h] at this
        cases this

/-- Decides whether a step is allowed and says why not: the data part's
reason first, then the whole's, the lease's, the epoch's, the job table's. -/
def check (cfg : Config) (s : State) (e : Event) : Option Refusal :=
  firstSome
    [verdict (dataPart e) (Reconcile.check cfg.release s.data) .data, wholeVerdict s e,
     verdict (leasePart s e) (RestoreLease.check s.lease) .lease,
     verdict (epochPart s e) (RestoreEpoch.check RestoreEpoch.references quiet s.epoch) .epoch,
     verdict (jobPart s e) (RestoreJob.check cfg.job s.jobs) .job]

variable {cfg : Config}

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check cfg s e = none) :
    Allowed cfg s e := by
  simp only [check, firstSome_cons, firstSome_nil, and_true, verdict_none] at accepted
  obtain ⟨d, w, l, p, j⟩ := accepted
  exact ⟨fun x h => Reconcile.check_sound (d x h), w, fun x h => RestoreLease.check_sound (l x h),
    fun x h => RestoreEpoch.check_sound (p x h), fun x h => RestoreJob.check_sound (j x h)⟩

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (allowed : Allowed cfg s e) :
    check cfg s e = none := by
  obtain ⟨d, w, l, p, j⟩ := allowed
  simp only [check, firstSome_cons, firstSome_nil, and_true, verdict_none]
  exact ⟨fun x h => Reconcile.check_complete (d x h), w,
    fun x h => RestoreLease.check_complete (l x h), fun x h => RestoreEpoch.check_complete (p x h),
    fun x h => RestoreJob.check_complete (j x h)⟩

/-! ## Every run is a run of each part -/

/-- A step is a step of the data part, or leaves it alone. -/
theorem data_step {s t : State} (step : Step cfg s t) :
    Reconcile.Step cfg.release s.data t.data ∨ t.data = s.data := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases part : dataPart e with
  | none => exact .inr (by simp only [apply, dataAfter, part])
  | some x => exact .inl ⟨x, allowed.1 x part, by simp only [apply, dataAfter, part]⟩

/-- A step is a step of the lease, or leaves it alone. -/
theorem lease_step {s t : State} (step : Step cfg s t) :
    RestoreLease.Step cfg.lease s.lease t.lease ∨ t.lease = s.lease := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases part : leasePart s e with
  | none => exact .inr (by simp only [apply, part])
  | some x => exact .inl ⟨x, allowed.2.2.1 x part, by simp only [apply, part]⟩

/-- A step is a step of the epoch-fenced resource, or leaves it alone. -/
theorem epoch_step {s t : State} (step : Step cfg s t) :
    RestoreEpoch.Step RestoreEpoch.references quiet s.epoch t.epoch ∨ t.epoch = s.epoch := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases part : epochPart s e with
  | none => exact .inr (by simp only [apply, part])
  | some x => exact .inl ⟨x, allowed.2.2.2.1 x part, by simp only [apply, part]⟩

/-- A step is a step of the job table, or leaves it alone. -/
theorem jobs_step {s t : State} (step : Step cfg s t) :
    RestoreJob.Step cfg.job s.jobs t.jobs ∨ t.jobs = s.jobs := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases part : jobPart s e with
  | none => exact .inr (by simp only [apply, part])
  | some x => exact .inl ⟨x, allowed.2.2.2.2 x part, by simp only [apply, part]⟩

/-- The data of a run is a run of the data part. -/
theorem data_reach {s t : State} (run : Star (Step cfg) s t) :
    Star (Reconcile.Step cfg.release) s.data t.data :=
  Refines.star (view := (·.data)) (fun _ _ step => data_step step) run

/-- The lease of a run is a run of the lease. -/
theorem lease_reach {s t : State} (run : Star (Step cfg) s t) :
    Star (RestoreLease.Step cfg.lease) s.lease t.lease :=
  Refines.star (view := (·.lease)) (fun _ _ step => lease_step step) run

/-- The resource of a run is a run of the epoch-fenced resource. -/
theorem epoch_reach {s t : State} (run : Star (Step cfg) s t) :
    Star (RestoreEpoch.Step RestoreEpoch.references quiet) s.epoch t.epoch :=
  Refines.star (view := (·.epoch)) (fun _ _ step => epoch_step step) run

/-- The job table of a run is a run of the job table. -/
theorem jobs_reach {s t : State} (run : Star (Step cfg) s t) :
    Star (RestoreJob.Step cfg.job) s.jobs t.jobs :=
  Refines.star (view := (·.jobs)) (fun _ _ step => jobs_step step) run

/-! ## What ties the parts together -/

/-- What holds of the parts jointly in every reachable state. -/
structure Linked (s : State) : Prop where
  /-- Every backup has its coordination rows. -/
  images : s.images.length = s.data.snapshots.length
  /-- Every backup has its job table. -/
  tables : s.jobs.snapshots.length = s.data.snapshots.length
  /-- The job table's incarnation is not ahead of the authority's. -/
  incarnation : s.jobs.incarnation ≤ s.data.authority.minted

/-- A data step taken on its own adds no backup and mints no incarnation. -/
theorem separate_keeps (d : Reconcile.State) {x : Reconcile.Event} (alone : separate x = true) :
    (Reconcile.apply d x).snapshots = d.snapshots ∧
      (Reconcile.apply d x).authority.minted = d.authority.minted := by
  cases x with
  | capture i => cases alone
  | restore i => cases alone
  | _ => simp only [Reconcile.apply] <;> split <;> exact ⟨rfl, rfl⟩

/-- The link holds of a new deployment. -/
theorem Linked.initial (rel : Reconcile.Release) (objects : List Nat) :
    Linked (State.initial rel objects) :=
  ⟨rfl, rfl, Nat.le_refl _⟩

/-- Every step preserves the link. -/
theorem Linked.step {s t : State} (link : Linked s) (step : Step cfg s t) : Linked t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | data x =>
    have alone : separate x = true := by
      have := allowed.2.1
      simp only [wholeVerdict] at this
      cases h : separate x with
      | true => rfl
      | false => rw [h] at this; cases this
    obtain ⟨snaps, minted⟩ := separate_keeps s.data alone
    refine ⟨link.images.trans (congrArg List.length snaps.symm),
      link.tables.trans (congrArg List.length snaps.symm), ?_⟩
    show s.jobs.incarnation ≤ (Reconcile.apply s.data x).authority.minted
    rw [minted]
    exact link.incarnation
  | lease x => exact ⟨link.images, link.tables, link.incarnation⟩
  | epoch x => exact ⟨link.images, link.tables, link.incarnation⟩
  | job stamp x => exact ⟨link.images, link.tables, link.incarnation⟩
  | capture d =>
    obtain ⟨db, hdb⟩ := allowed.1 (.capture d) rfl
    have data : (apply cfg s (.capture d)).data =
        { s.data with snapshots := s.data.snapshots ++ [db] } := by
      simp only [apply, dataAfter, dataPart, Reconcile.apply, hdb]
    refine ⟨?_, ?_, ?_⟩
    · rw [data]
      simp only [apply, imagesAfter, List.length_append, List.length_cons, List.length_nil]
      exact congrArg (· + 1) link.images
    · rw [data]
      simp only [apply, jobPart, RestoreJob.apply, List.length_append, List.length_cons,
        List.length_nil]
      exact congrArg (· + 1) link.tables
    · rw [data]
      exact link.incarnation
  | restore i leaseFloor epochFloor =>
    obtain ⟨image, taken, _, _⟩ := allowed.1 (.restore i) rfl
    obtain ⟨present, _⟩ := allowed.2.2.2.2 (.restore i (s.data.authority.minted + 1)) rfl
    obtain ⟨table, kept⟩ := Option.isSome_iff_exists.mp present
    have snaps : (apply cfg s (.restore i leaseFloor epochFloor)).data.snapshots =
        s.data.snapshots := by
      simp only [apply, dataAfter, dataPart, Reconcile.apply, taken]
      rfl
    have minted : (apply cfg s (.restore i leaseFloor epochFloor)).data.authority.minted =
        s.data.authority.minted + 1 := by
      simp only [apply, dataAfter, dataPart, Reconcile.apply, taken]
    have jobs : (apply cfg s (.restore i leaseFloor epochFloor)).jobs =
        { s.jobs with table := table, incarnation := s.data.authority.minted + 1 } := by
      simp only [apply, jobPart, RestoreJob.apply, kept]
    refine ⟨?_, ?_, ?_⟩
    · rw [snaps]; exact link.images
    · rw [snaps, jobs]; exact link.tables
    · rw [minted, jobs]; exact Nat.le_refl _

/-- The link holds in every reachable state. -/
theorem Linked.reach {rel : Reconcile.Release} {objects : List Nat} {s : State}
    (reach : Star (Step cfg) (State.initial rel objects) s) : Linked s :=
  Star.invariant (inv := Linked) (fun _ _ link step => link.step step) reach
    (Linked.initial rel objects)

/-! ## The headline statements, of the one machine -/

section Headline

variable {objects : List Nat} {s : State}

/-- Every key whose guard records a publication has its object, across any
restores: nothing published before a restore is deleted by it or after it. -/
theorem published_never_deleted (reach : Star (Step cfg) (State.initial cfg.release objects) s)
    {o : Nat} (published : o ∈ s.data.authority.published) : o ∈ s.data.store :=
  Reconcile.published_never_deleted (data_reach reach) published

/-- The pointer names an object that is published and stored. -/
theorem pointer_never_dangles (reach : Star (Step cfg) (State.initial cfg.release objects) s)
    {o : Nat} (named : s.data.authority.head = some o) :
    o ∈ s.data.authority.published ∧ o ∈ s.data.store :=
  Reconcile.pointer_never_dangles (data_reach reach) named

/-- In ordinary serving the admitted deployment serves exactly the keys whose
guard records a publication: a restore loses no publication made after the
backup and revives none withdrawn after it. -/
theorem served_is_published (reach : Star (Step cfg) (State.initial cfg.release objects) s)
    {db : Reconcile.Db} (writer : s.data.dbs s.data.authority.current = some db)
    (normal : db.mode = .normal) (o : Nat) : o ∈ db.live ↔ o ∈ s.data.authority.published :=
  Reconcile.served_is_published (data_reach reach) writer normal o

/-- The incarnations of the admitted writes never decrease: once the
restored deployment has written, the one it replaced never writes again. -/
theorem writes_never_interleave (reach : Star (Step cfg) (State.initial cfg.release objects) s) :
    s.data.writes.Pairwise (· ≥ ·) :=
  Reconcile.writes_never_interleave (data_reach reach)

/-- No write is by an incarnation newer than the one the authority admits. -/
theorem writes_by_current (reach : Star (Step cfg) (State.initial cfg.release objects) s)
    {w : Nat} (mem : w ∈ s.data.writes) : w ≤ s.data.authority.current :=
  Reconcile.writes_by_current (data_reach reach) mem

/-- No deletion is executed twice, across any restores. -/
theorem deletions_execute_once (reach : Star (Step cfg) (State.initial cfg.release objects) s) :
    s.data.executions.Nodup :=
  Reconcile.deletions_execute_once (data_reach reach)

/-- No job has two results, across any restores. -/
theorem results_recorded_once (valid : cfg.job.Valid)
    (reach : Star (Step cfg) (State.initial cfg.release objects) s)
    {j : Hub.Job.Job Nat Nat Nat Unit} (row : j ∈ s.jobs.table.jobs) : j.recorded.length ≤ 1 :=
  RestoreJob.results_recorded_once valid (jobs_reach reach) row

/-- Two lease writes under one generation are by one holder, across any
restores. -/
theorem writers_exclusive (reach : Star (Step cfg) (State.initial cfg.release objects) s)
    {c c' : Hub.Lease.Commit Nat Nat Nat} (hc : c ∈ s.lease.log) (hc' : c' ∈ s.lease.log)
    (same : c.generation = c'.generation) : c.actor = c'.actor ∧ c.token = c'.token :=
  RestoreLease.writers_exclusive (lease_reach reach) hc hc' same

/-- Every collection plan that was applied was valid for the resource it was
applied to, across any restores. -/
theorem applied_plans_valid (reach : Star (Step cfg) (State.initial cfg.release objects) s) :
    ∀ a ∈ s.epoch.applied, a.valid = true :=
  RestoreEpoch.applied_plans_valid
    (show Hub.Epoch.Sound RestoreEpoch.references quiet from fun _ h => nomatch h)
    (epoch_reach reach)

end Headline

/-! ## Everything from before the restore is fenced -/

/-- After the one restore step, everything handed out before it is refused,
however the machine runs on. No lease grant from before is the holder's or
writes; no collector's capture from before passes its comparison; no job
ticket from before is accepted for an owner step. -/
theorem restore_fences_all {objects : List Nat} {s t : State}
    (reach : Star (Step cfg) (State.initial cfg.release objects) s) {i leaseFloor epochFloor : Nat}
    (allowed : Allowed cfg s (.restore i leaseFloor epochFloor))
    (run : Star (Step cfg) (apply cfg s (.restore i leaseFloor epochFloor)) t) :
    (∀ g ∈ s.lease.grants,
        (∀ h, t.lease.holder = some h → h.token ≠ g.token) ∧
          ∀ c ∈ t.lease.log, c ∈ s.lease.log ∨ c.token ≠ g.token) ∧
      (∀ c cap, t.epoch.captures c = some cap → cap.epoch ≤ s.epoch.epoch →
        Hub.Epoch.ready t.epoch c = false) ∧
      ∀ stamp e, stamp ≤ s.jobs.incarnation → RestoreJob.owner e = true →
        ¬ Allowed cfg t (.job stamp e) := by
  cases himg : s.images[i]? with
  | none => exact absurd allowed.2.1 (by simp [wholeVerdict, himg])
  | some rows =>
    have leaseAfter : (apply cfg s (.restore i leaseFloor epochFloor)).lease =
        RestoreLease.restored s.lease rows.lease leaseFloor := by
      simp only [apply, leasePart, himg, Option.map_some, RestoreLease.apply]
    have leaseBound : s.lease.generation ≤ leaseFloor :=
      allowed.2.2.1 (.restore rows.lease leaseFloor)
        (by simp only [leasePart, himg, Option.map_some])
    have epochAfter : (apply cfg s (.restore i leaseFloor epochFloor)).epoch =
        RestoreEpoch.restored s.epoch rows.epoch epochFloor := by
      simp only [apply, epochPart, himg, Option.map_some, RestoreEpoch.apply]
    have epochBound : s.epoch.epoch ≤ epochFloor :=
      allowed.2.2.2.1 (.restore rows.epoch epochFloor)
        (by simp only [epochPart, himg, Option.map_some])
    have jobsAllowed :
        RestoreJob.Allowed cfg.job s.jobs (.restore i (s.data.authority.minted + 1)) :=
      allowed.2.2.2.2 _ rfl
    have leaseRun := lease_reach run
    have epochRun := epoch_reach run
    rw [leaseAfter] at leaseRun
    rw [epochAfter] at epochRun
    have sound : RestoreLease.Sound s.lease :=
      RestoreLease.Sound.reach (lease_reach reach) (RestoreLease.Sound.initial 0)
    refine ⟨fun g granted => ?_, fun c cap held before => ?_, fun stamp e issued isOwner bad => ?_⟩
    · exact RestoreLease.restore_fences_holders sound rows.lease leaseBound leaseRun granted
    · exact RestoreEpoch.restore_fences_captures rows.epoch epochBound epochRun held before
    · exact RestoreJob.restore_fences_owners jobsAllowed (jobs_reach run) issued isOwner
        (bad.2.2.2.2 (.job stamp e) rfl)

/-! ## Restore is not a trap -/

/-- A reconciling deployment that is `n` generations behind the binary can
migrate `n` times, reconcile, and serve, as the same incarnation, without
touching the lease, the resource, or the job table. -/
theorem reconciling_can_serve (n : Nat) :
    ∀ (s : State) (db : Reconcile.Db), s.data.dbs s.data.authority.current = some db →
      db.mode = .reconciling → db.generation + n = cfg.release.newest →
      CanReach (Step cfg)
        (fun t => t.data.authority.current = s.data.authority.current ∧
          (∃ db', t.data.dbs t.data.authority.current = some db' ∧ db'.mode = .normal) ∧
          t.lease = s.lease ∧ t.epoch = s.epoch ∧ t.jobs = s.jobs) s := by
  induction n with
  | zero =>
    intro s db hdb hm hg
    have allowed : Allowed cfg s (.data (.reconcile s.data.authority.current)) :=
      ⟨fun x h => by cases h; exact ⟨db, hdb, rfl, hm, hg⟩, rfl, (fun _ h => nomatch h),
        (fun _ h => nomatch h), (fun _ h => nomatch h)⟩
    refine .after ⟨_, allowed, rfl⟩ (.now ⟨?_, ?_, rfl, rfl, rfl⟩)
    · show (Reconcile.apply s.data (.reconcile s.data.authority.current)).authority.current = _
      simp only [Reconcile.apply, hdb]
    · show ∃ db',
        (Reconcile.apply s.data (.reconcile s.data.authority.current)).dbs
            (Reconcile.apply s.data (.reconcile s.data.authority.current)).authority.current =
          some db' ∧ db'.mode = .normal
      simp only [Reconcile.apply, hdb]
      exact ⟨_, Reconcile.State.setDb_same _ _ _, rfl⟩
  | succ n ih =>
    intro s db hdb hm hg
    have allowed : Allowed cfg s (.data (.migrate s.data.authority.current)) :=
      ⟨fun x h => by cases h; exact ⟨db, hdb, rfl, hm, by omega⟩, rfl, (fun _ h => nomatch h),
        (fun _ h => nomatch h), (fun _ h => nomatch h)⟩
    have shape : apply cfg s (.data (.migrate s.data.authority.current)) =
        { s with
          data :=
            s.data.setDb s.data.authority.current
              { db with generation := db.generation + 1 } } := by
      simp only [apply, dataAfter, dataPart, leasePart, epochPart, jobPart, imagesAfter,
        Reconcile.apply, hdb]
    have step : Step cfg s
        { s with
          data :=
            s.data.setDb s.data.authority.current { db with generation := db.generation + 1 } } :=
      ⟨_, allowed, shape.symm⟩
    obtain ⟨t, run, same, served, l, p, j⟩ :=
      ih
        { s with
          data :=
            s.data.setDb s.data.authority.current { db with generation := db.generation + 1 } }
        { db with generation := db.generation + 1 } (Reconcile.State.setDb_same _ _ _) hm (by
          show db.generation + 1 + n = cfg.release.newest
          omega)
    exact ⟨t, Star.head step run, same, served, l, p, j⟩

/-- The deployment the authority admits can always reach ordinary serving,
as the same incarnation. -/
theorem can_serve {objects : List Nat} {s : State}
    (reach : Star (Step cfg) (State.initial cfg.release objects) s) :
    CanReach (Step cfg)
      (fun t => t.data.authority.current = s.data.authority.current ∧
        (∃ db', t.data.dbs t.data.authority.current = some db' ∧ db'.mode = .normal) ∧
        t.lease = s.lease ∧ t.epoch = s.epoch ∧ t.jobs = s.jobs) s := by
  have inv : Reconcile.Inv cfg.release s.data := Reconcile.Inv.reach (data_reach reach)
  obtain ⟨db, hdb⟩ := inv.current
  cases hm : db.mode with
  | normal => exact .now ⟨rfl, ⟨db, hdb, hm⟩, rfl, rfl, rfl⟩
  | reconciling =>
    have := inv.bounded db hdb
    exact reconciling_can_serve (cfg.release.newest - db.generation) s db hdb hm (by omega)

/-- Any backup within the binary's schema range can be restored at any time,
by the one step, and the machine then reaches ordinary serving under the new
incarnation, with the lease free and the job table carrying that
incarnation. -/
theorem restore_not_a_trap {objects : List Nat} {s : State}
    (reach : Star (Step cfg) (State.initial cfg.release objects) s) {i : Nat}
    {image : Reconcile.Db} (taken : s.data.snapshots[i]? = some image)
    (notOlder : cfg.release.oldest ≤ image.generation)
    (notNewer : image.generation ≤ cfg.release.newest) :
    CanReach (Step cfg)
      (fun t => t.data.authority.current = s.data.authority.minted + 1 ∧
        (∃ db, t.data.dbs t.data.authority.current = some db ∧ db.mode = .normal) ∧
        t.lease.holder = none ∧ t.jobs.incarnation = s.data.authority.minted + 1) s := by
  have link := Linked.reach reach
  have inside : i < s.data.snapshots.length := by
    cases Nat.lt_or_ge i s.data.snapshots.length with
    | inl h => exact h
    | inr h => rw [List.getElem?_eq_none_iff.mpr h] at taken; cases taken
  cases himg : s.images[i]? with
  | none =>
    have := List.getElem?_eq_none_iff.mp himg
    have := link.images
    omega
  | some rows =>
    cases hjob : s.jobs.snapshots[i]? with
    | none =>
      have := List.getElem?_eq_none_iff.mp hjob
      have := link.tables
      omega
    | some table =>
      have allowed : Allowed cfg s (.restore i s.lease.generation s.epoch.epoch) :=
        ⟨fun x h => by cases h; exact ⟨image, taken, notOlder, notNewer⟩,
          by simp only [wholeVerdict, himg, Option.isSome_some, ite_true],
          fun x h => by
            simp only [leasePart, himg, Option.map_some, Option.some.injEq] at h
            subst h
            exact Nat.le_refl _,
          fun x h => by
            simp only [epochPart, himg, Option.map_some, Option.some.injEq] at h
            subst h
            exact Nat.le_refl _,
          fun x h => by
            cases h
            exact ⟨by rw [hjob]; rfl, Nat.lt_succ_of_le link.incarnation⟩⟩
      have step : Step cfg s (apply cfg s (.restore i s.lease.generation s.epoch.epoch)) :=
        ⟨_, allowed, rfl⟩
      have current :
          (apply cfg s (.restore i s.lease.generation s.epoch.epoch)).data.authority.current =
            s.data.authority.minted + 1 := by
        simp only [apply, dataAfter, dataPart, Reconcile.apply, taken]
      have vacant :
          (apply cfg s (.restore i s.lease.generation s.epoch.epoch)).lease.holder = none := by
        simp only [apply, leasePart, himg, Option.map_some, RestoreLease.apply,
          RestoreLease.restored]
      have stamped :
          (apply cfg s (.restore i s.lease.generation s.epoch.epoch)).jobs.incarnation =
            s.data.authority.minted + 1 := by
        simp only [apply, jobPart, RestoreJob.apply, hjob]
      obtain ⟨t, run, same, served, l, _, j⟩ := can_serve (reach.tail step)
      exact ⟨t, Star.head step run, same.trans current, served, by rw [l]; exact vacant,
        by rw [j]; exact stamped⟩

/-! ## A restore that floors only some of the rows -/

/-- Which coordination rows a restore treats. A row that is not treated is
installed as the backup has it. -/
structure Floors where
  /-- The lease is vacated and its generation floored. -/
  lease : Bool
  /-- The epoch is set above its floor. -/
  epoch : Bool
  /-- The job table is given the new incarnation. -/
  jobs : Bool
  deriving DecidableEq, Repr

/-- What a step does when the restore treats only the rows `f` names. -/
def applyWith (f : Floors) (cfg : Config) (s : State) (e : Event) : State :=
  { data := dataAfter s e
    lease :=
      match leasePart s e with
      | some x =>
        if f.lease then RestoreLease.apply cfg.lease s.lease x
        else RestoreLease.rawApply cfg.lease s.lease x
      | none => s.lease
    epoch :=
      match epochPart s e with
      | some x =>
        if f.epoch then RestoreEpoch.apply RestoreEpoch.references s.epoch x
        else RestoreEpoch.rawApply RestoreEpoch.references s.epoch x
      | none => s.epoch
    jobs :=
      match jobPart s e with
      | some x =>
        if f.jobs then RestoreJob.apply cfg.job s.jobs x else RestoreJob.rawApply cfg.job s.jobs x
      | none => s.jobs
    images := imagesAfter s e }

/-- Whether a part lets its part of a step through: under its specified rule
when the restore treats it, under the rule without a floor when it does not. -/
def passes {ε ρ : Type} (part : Option ε) (treated : Bool) (strict : ε → Option ρ)
    (raw : ε → Bool) : Bool :=
  match part with
  | some x => if treated then (strict x).isNone else raw x
  | none => true

/-- Whether a step is permitted when the restore treats only the rows `f`
names. -/
def permitWith (f : Floors) (cfg : Config) (s : State) (e : Event) : Bool :=
  (verdict (dataPart e) (Reconcile.check cfg.release s.data) .data).isNone &&
    (wholeVerdict s e).isNone &&
    passes (leasePart s e) f.lease (RestoreLease.check s.lease)
      (fun x => decide (RestoreLease.RawAllowed s.lease x)) &&
    passes (epochPart s e) f.epoch (RestoreEpoch.check RestoreEpoch.references quiet s.epoch)
      (fun x => decide (RestoreEpoch.RawAllowed RestoreEpoch.references quiet s.epoch x)) &&
    passes (jobPart s e) f.jobs (RestoreJob.check cfg.job s.jobs)
      (fun x => decide (RestoreJob.RawAllowed cfg.job s.jobs x))

/-- The step relation when the restore treats only the rows `f` names. -/
abbrev StepWith (f : Floors) (cfg : Config) : State → State → Prop :=
  StepOf (fun s e => permitWith f cfg s e = true) (applyWith f cfg)

/-- A restore that reconciles the data, floors the epoch, and stamps the job
table, but installs the lease row as the backup has it, grants a generation
twice. Actor 1 acquires generation 1 after the backup. The restore brings
the lease back to generation 0; actor 2 acquires generation 1, and both
write under it. -/
theorem lease_unfloored_regrants :
    ∃ t, Star (StepWith ⟨false, true, true⟩ Config.standard) (State.initial ⟨0, 0⟩ []) t ∧
      ∃ c ∈ t.lease.log, ∃ c' ∈ t.lease.log, c.generation = c'.generation ∧ c.actor ≠ c'.actor :=
  ⟨run (applyWith ⟨false, true, true⟩ Config.standard) (State.initial ⟨0, 0⟩ [])
      [.capture 0, .lease (.acquire 1 0 1), .restore 0 0 0, .lease (.acquire 2 0 1),
       .lease (.write 2 0 6), .lease (.write 1 0 7)],
    run_star (permit := permitWith ⟨false, true, true⟩ Config.standard) (fun _ _ h => h)
      (by decide),
    ⟨1, 1, 1, 7⟩, by decide, ⟨2, 1, 1, 6⟩, by decide, rfl, by decide⟩

/-- A restore that reconciles the data, floors the lease, and stamps the job
table, but installs the epoch row as the backup has it, lets a collector
apply a plan computed before the restore. Object 1 is referenced when the
backup is taken; the reference is removed and a collector plans to delete
the object; the restore brings the reference back at the old epoch, one
unrelated mutation makes the epochs equal, and the plan is applied to a
referenced object. -/
theorem epoch_unfloored_applies_stale_plan :
    ∃ t, Star (StepWith ⟨true, false, true⟩ Config.standard) (State.initial ⟨0, 0⟩ [1]) t ∧
      ∃ a ∈ t.epoch.applied, a.valid = false :=
  ⟨run (applyWith ⟨true, false, true⟩ Config.standard) (State.initial ⟨0, 0⟩ [1])
      [.capture 0, .epoch (.mutate (false, 1) none), .epoch (.capture 0), .epoch (.plan 0 1),
       .restore 0 0 0, .epoch (.mutate (true, 2) none), .epoch (.apply 0)],
    run_star (permit := permitWith ⟨true, false, true⟩ Config.standard) (fun _ _ h => h)
      (by decide),
    ⟨0, 1, 1, false⟩, by decide, rfl⟩

/-- A restore that reconciles the data and floors the lease and the epoch,
but leaves the job table's incarnation as it was, issues a claim number
twice. Worker 7 holds claim 1 of job 1. The restore brings the job back as
pending; worker 8 claims it and is given claim 1 as well; worker 7's
completion, with the ticket it has held all along, is accepted on worker 8's
row. -/
theorem jobs_unstamped_reissue_claim :
    ∃ t, Star (StepWith ⟨true, true, false⟩ Config.standard) (State.initial ⟨0, 0⟩ []) t ∧
      (∃ j ∈ t.jobs.table.jobs, j.id = 1 ∧ j.phase = .claimed 8 30 ∧ j.claims = 1) ∧
      permitWith ⟨true, true, false⟩ Config.standard t (.job 0 (.complete 1 1 99 0)) = true :=
  ⟨run (applyWith ⟨true, true, false⟩ Config.standard) (State.initial ⟨0, 0⟩ [])
      [.job 0 (.submit 1 () []), .capture 0, .job 0 (.claim 1 7 0), .restore 0 0 0,
       .job 0 (.claim 1 8 0)],
    run_star (permit := permitWith ⟨true, true, false⟩ Config.standard) (fun _ _ h => h)
      (by decide),
    ⟨⟨1, (), [], .claimed 8 30, 0, 1, none, []⟩, by decide, rfl, rfl, rfl⟩, by decide⟩

end Hub.Lifecycle.RestoreSystem
