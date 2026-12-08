import Hub.Oci.Registry

/-!
# One registry, run from empty

`Hub.Oci.Registry` says what a transaction of the composite is: a list of
registry statements in which every mechanism takes part. It does not say
which transactions there are, and it never creates a session, a plan, or a
job. This module does both. It names the transactions (`Label`), gives a
function that runs one (`exec`), and starts from the empty registry
(`World.initial`), so that the composite invariant and the headline hold of
every state a run can reach, with nothing assumed about the start.

## The transactions

* `open_`: a client begins an upload. One transaction inserts the session
  row, adds its root (`addRoot .upload`), and opens its reservation in the
  ledger. Every other mechanism observes the root statement. The session id
  must be new.
* `session`: a step of one session. Three kinds also write the ledger, in
  the same transaction (`ledgerFor`): a chunk `append` reserves its bytes;
  a `finish` that inserts the row is the ledger's `commit`, on the same
  `catalog` statement; a deduplicated `finish`, a `cancel`, and a `fail`
  release the reservation.
* `send`: the claim holder of one session sends its object write.
* `tag`, `purge`, `build`, `repair`, `job`: a step of the tag writers, the
  deletion operation, one inventory build, one repair plan, or the job of
  one delete action.
* `finalize`: the finalize of a collection run, which is the registry's
  statement and the ledger's uncharge of the rows it removes.
* `registry`: one registry statement that no mechanism owns: planning,
  applying, expiring, or cancelling a run, a provider delete, a lease, a
  route change, a landing. A mechanism that owns the statement refuses to
  observe it, so this label cannot stand in for another.
* `planRepair`: an operator plans a repair of objects that are untracked
  now, while the deletion operation is neither fenced nor committed.
  `enqueue`: the job row of a waiting delete action is created, once the
  action's run holds the lock. Neither carries a registry statement.

An inventory build exists for every placement of the registry from the
start; a generation is created by the build's own `begin_`. A collection
run is created by the registry's `plan` statement.

## How a transaction is run

`turn` runs the statements on the registry and gives every mechanism its
part: the acting mechanisms run their own transaction on their share of the
statements (`Actor`) and observe the rest; all others observe every
statement (`Watcher`). If any mechanism cannot, the transaction is refused.
`turn_step` says an accepted `turn` is a step of `Hub.Oci.Registry.Step`,
which is all the composite invariant needs.

A `World` is the composite state together with `held`: for each session, in
order, the index of its reservation in the ledger; and `plans`: the
identity of every collection run ever planned, which the `registry` label
records when its statement is a `plan`.

## The deletion fence

The deletion operation's `fence` carries two conditions beyond its own
guard and the registry's comparison of the collection lock: every upload
session has ended and holds no claim (`settled`), and no collection run is
still planned and every repair plan has ended (`quiesced`). So a fenced
registry is quiet, and it stays quiet through the commit.

## Theorems

* `Watcher.all_sound`, `Watcher.part_sound`, `Watcher.each_sound`,
  `each_length`: the computed parts are the parts `Hub.Oci.Registry.Step`
  asks for.
* `turn_step`: an accepted turn is a composite step.
* `run_one`: a single statement that commits is its `Wire.apply`.
* `Good.initial`: the empty registry satisfies the composite invariant.
* `exec_good`: every transaction preserves the composite invariant,
  creations included.
* `exec_wire`: every transaction is a run of the registry.
* `Reached.good`: the composite invariant holds in every state reachable
  from the empty registry.
* `Reached.reachable_present`, `Reached.tagged_present`,
  `Reached.quota_joined`, `Reached.registry_run`: the headline, for every
  reachable state.
-/

namespace Hub.Oci.Registry

open Hub.Oci

/-! ## Computing a mechanism's part -/

/-- A way to compute how a mechanism observes one statement. -/
structure Watcher (σ : Type) (m : Machine σ) where
  /-- The state after observing, or nothing when it cannot observe. -/
  watch : σ → Wire.Event → Option σ
  /-- A computed observation is an observation. -/
  sound : ∀ {a b : σ} {x : Wire.Event}, watch a x = some b → m.follow a x b

/-- A way to compute one own transaction of a mechanism: its statements and
the state after it. -/
structure Actor (σ : Type) (m : Machine σ) where
  /-- The statements and the state after, or nothing when it is refused. -/
  run : σ → Option (List Wire.Event × σ)
  /-- A computed transaction is an own transaction. -/
  sound : ∀ {a b : σ} {mine : List Wire.Event}, run a = some (mine, b) → m.own a mine b

namespace Watcher

variable {σ : Type} {m : Machine σ}

/-- Observe a list of statements in order. -/
def all (w : Watcher σ m) : List Wire.Event → σ → Option σ
  | [], a => some a
  | x :: rest, a =>
    match w.watch a x with
    | some b => w.all rest b
    | none => none

/-- Computed observation of a list is observation of the list. -/
theorem all_sound (w : Watcher σ m) :
    ∀ (xs : List Wire.Event) (a b : σ), w.all xs a = some b → m.follows xs a b
  | [], a, b, done => (Option.some.inj done).symm
  | x :: rest, a, b, done => by
    simp only [all] at done
    split at done
    · next k first => exact ⟨k, w.sound first, all_sound w rest k b done⟩
    · cases done

/-- A mechanism's part in a transaction: with no actor it observes every
statement; with one, it runs the actor's transaction on the first
statements and observes the rest. -/
def part (w : Watcher σ m) (actor : Option (Actor σ m)) (xs : List Wire.Event) (a : σ) :
    Option σ :=
  match actor with
  | none => w.all xs a
  | some act =>
    match act.run a with
    | some (mine, b) =>
      if xs.take mine.length = mine then w.all (xs.drop mine.length) b else none
    | none => none

/-- A computed part is a way of taking part. -/
theorem part_sound (w : Watcher σ m) {actor : Option (Actor σ m)} {xs : List Wire.Event}
    {a b : σ} (done : w.part actor xs a = some b) : m.Acts xs a b := by
  cases actor with
  | none => exact .inl (all_sound w xs a b done)
  | some act =>
    simp only [part] at done
    split at done
    · next mine k ran =>
      split at done
      · next starts =>
        refine .inr ⟨[], mine, xs.drop mine.length, a, k, ?_, rfl, act.sound ran,
          all_sound w _ k b done⟩
        have whole := (List.take_append_drop mine.length xs).symm
        rw [starts] at whole
        exact whole
      · cases done
    · cases done

/-- The actor of instance `k`, when the transaction's actor is that
instance. -/
def pick (who : Option (Nat × Actor σ m)) (k : Nat) : Option (Actor σ m) :=
  match who with
  | some (i, act) => if i = k then some act else none
  | none => none

/-- The parts of a list of instances, counted from `k`: the instance the
transaction names runs its actor, the others observe. -/
def each (w : Watcher σ m) (who : Option (Nat × Actor σ m)) (xs : List Wire.Event) :
    Nat → List σ → Option (List σ)
  | _, [] => some []
  | k, a :: rest =>
    match w.part (pick who k) xs a, w.each who xs (k + 1) rest with
    | some b, some more => some (b :: more)
    | _, _ => none

/-- Computed parts of a list of instances are parts of every instance. -/
theorem each_sound (w : Watcher σ m) {who : Option (Nat × Actor σ m)} {xs : List Wire.Event} :
    ∀ (k : Nat) (as bs : List σ), w.each who xs k as = some bs → m.All xs as bs
  | _, [], bs, done => (Option.some.inj done).symm
  | k, a :: rest, bs, done => by
    simp only [each] at done
    split at done
    · next b more first others =>
      cases done
      exact ⟨b, more, rfl, part_sound w first, each_sound w (k + 1) rest more others⟩
    · cases done

/-- A transaction neither adds nor removes an instance. -/
theorem each_length (w : Watcher σ m) {who : Option (Nat × Actor σ m)} {xs : List Wire.Event} :
    ∀ (k : Nat) (as bs : List σ), w.each who xs k as = some bs → bs.length = as.length
  | _, [], bs, done => by
    cases done
    rfl
  | k, a :: rest, bs, done => by
    simp only [each] at done
    split at done
    · next b more first others =>
      cases done
      simp [each_length w (k + 1) rest more others]
    · cases done

end Watcher

/-! ## The mechanisms' watchers and actors -/

/-- Whether a step of a repair plan joined to the registry is allowed is
decided by evaluating its guards. -/
instance (s : Refine.Repair.State) (e : Refine.Repair.Event) :
    Decidable (Refine.Repair.Allowed s e) := by
  cases e <;> (simp only [Refine.Repair.Allowed]; infer_instance)

/-- Whether a step of an action's job joined to the registry is allowed is
decided by evaluating its guards. -/
instance (tm : Hub.Job.Timing) (s : Refine.Actions.State) (e : Refine.Actions.Event) :
    Decidable (Refine.Actions.Allowed tm s e) := by
  cases e <;> (simp only [Refine.Actions.Allowed]; infer_instance)

/-- How an upload session observes. -/
def sessionWatcher (tm : Oci.Upload.Timing) : Watcher _ (Refine.Upload.machine tm) where
  watch a x := Refine.Upload.next tm a (.wire x)
  sound h := h

/-- How the ledger observes. -/
def ledgerWatcher : Watcher _ Refine.Quota.machine where
  watch a x := Refine.Quota.next a (.wire x)
  sound h := h

/-- How the tag tables observe. -/
def tagWatcher : Watcher _ Refine.Manifest.machine where
  watch a x :=
    if Refine.Manifest.Allowed a (.wire x) then some (Refine.Manifest.apply a (.wire x)) else none
  sound h := by
    split at h
    · next ok => exact ⟨ok, (Option.some.inj h).symm⟩
    · cases h

/-- How the deletion operation observes. -/
def purgeWatcher : Watcher _ Refine.Purge.machine where
  watch a x :=
    if Refine.Purge.Allowed a (.wire x) then some (Refine.Purge.apply a (.wire x)) else none
  sound h := by
    split at h
    · next ok => exact ⟨ok, (Option.some.inj h).symm⟩
    · cases h

/-- How an inventory build observes. -/
def buildWatcher : Watcher _ Refine.Inventory.machine where
  watch a x :=
    if Refine.Inventory.Allowed a (.wire x) then some (Refine.Inventory.apply a (.wire x))
    else none
  sound h := by
    split at h
    · next ok => exact ⟨ok, (Option.some.inj h).symm⟩
    · cases h

/-- How a repair plan observes. -/
def repairWatcher : Watcher _ Refine.Repair.machine where
  watch a x :=
    if Refine.Repair.Allowed a (.wire x) then some (Refine.Repair.apply a (.wire x)) else none
  sound h := by
    split at h
    · next ok => exact ⟨ok, (Option.some.inj h).symm⟩
    · cases h

/-- How the job of a delete action observes. -/
def jobWatcher (tm : Hub.Job.Timing) : Watcher _ (Refine.Actions.machine tm) where
  watch a x :=
    if Refine.Actions.Allowed tm a (.wire x) then some (Refine.Actions.apply tm a (.wire x))
    else none
  sound h := by
    split at h
    · next ok => exact ⟨ok, (Option.some.inj h).symm⟩
    · cases h

/-- An own step of an upload session. -/
def sessionActor (tm : Oci.Upload.Timing) (ev : Refine.Upload.Event) :
    Actor _ (Refine.Upload.machine tm) where
  run a :=
    match ev with
    | .wire _ => none
    | ev => (Refine.Upload.next tm a ev).map fun b => (Refine.Upload.statements a ev, b)
  sound := by
    intro a b mine h
    cases ev with
    | wire x => cases h
    | send =>
      obtain ⟨k, done, eq⟩ := Option.map_eq_some_iff.mp h
      cases eq
      exact ⟨.send, (by intro x hx; cases hx), rfl, done⟩
    | step e now =>
      obtain ⟨k, done, eq⟩ := Option.map_eq_some_iff.mp h
      cases eq
      exact ⟨.step e now, (by intro x hx; cases hx), rfl, done⟩

/-- An own step of the ledger. -/
def ledgerActor (ev : Refine.Quota.Event) : Actor _ Refine.Quota.machine where
  run a :=
    match ev with
    | .wire _ => none
    | ev => (Refine.Quota.next a ev).map fun b => (Refine.Quota.statements a ev, b)
  sound := by
    intro a b mine h
    cases ev with
    | wire x => cases h
    | _ =>
      obtain ⟨k, done, eq⟩ := Option.map_eq_some_iff.mp h
      cases eq
      exact ⟨_, (by intro x hx; cases hx), rfl, done⟩

/-- A step of a tag writer. -/
def tagActor (e : Oci.Manifest.Event) (now : Nat) : Actor _ Refine.Manifest.machine where
  run a :=
    if Refine.Manifest.Allowed a (.own e now) then
      some (Refine.Manifest.emit a.tables now e, Refine.Manifest.apply a (.own e now))
    else none
  sound := by
    intro a b mine h
    split at h
    · next ok =>
      cases h
      exact ⟨e, now, rfl, ok, rfl⟩
    · cases h

/-- A step of the deletion operation. -/
def purgeActor (e : Refine.Purge.Own) : Actor _ Refine.Purge.machine where
  run a :=
    if Refine.Purge.Allowed a (.own e) then
      some (Refine.Purge.emit e, Refine.Purge.apply a (.own e))
    else none
  sound := by
    intro a b mine h
    split at h
    · next ok =>
      cases h
      exact ⟨e, rfl, ok, rfl⟩
    · cases h

/-- A step of an inventory builder. -/
def buildActor (e : Refine.Inventory.Own) : Actor _ Refine.Inventory.machine where
  run a :=
    if Refine.Inventory.Allowed a (.own e) then some ([], Refine.Inventory.apply a (.own e))
    else none
  sound := by
    intro a b mine h
    split at h
    · next ok =>
      cases h
      exact ⟨e, rfl, ok, rfl⟩
    · cases h

/-- A step of a repair plan. -/
def repairActor (e : Oci.Repair.Event) : Actor _ Refine.Repair.machine where
  run a :=
    if Refine.Repair.Allowed a (.own e) then
      some (Refine.Repair.emit a e, Refine.Repair.apply a (.own e))
    else none
  sound := by
    intro a b mine h
    split at h
    · next ok =>
      cases h
      exact ⟨e, rfl, ok, rfl⟩
    · cases h

/-- A step on the job of a delete action. -/
def jobActor (tm : Hub.Job.Timing) (w : Refine.Actions.Work) :
    Actor _ (Refine.Actions.machine tm) where
  run a :=
    if Refine.Actions.Allowed tm a (.own w) then
      some (Refine.Actions.emit tm a w, Refine.Actions.apply tm a (.own w))
    else none
  sound := by
    intro a b mine h
    split at h
    · next ok =>
      cases h
      exact ⟨w, rfl, ok, rfl⟩
    · cases h

/-! ## One turn -/

/-- Who acts in a transaction. Every mechanism not named observes. -/
structure Cast (tm : Timing) where
  /-- The session that acts, by position, and its step. -/
  session : Option (Nat × Actor _ (Refine.Upload.machine tm.upload)) := none
  /-- The tag writer's step. -/
  tag : Option (Actor _ Refine.Manifest.machine) := none
  /-- The ledger's step. -/
  ledger : Option (Actor _ Refine.Quota.machine) := none
  /-- The deletion operation's step. -/
  purge : Option (Actor _ Refine.Purge.machine) := none
  /-- The build that acts, by position, and its step. -/
  build : Option (Nat × Actor _ Refine.Inventory.machine) := none
  /-- The repair plan that acts, by position, and its step. -/
  repair : Option (Nat × Actor _ Refine.Repair.machine) := none
  /-- The job that acts, by position, and its step. -/
  job : Option (Nat × Actor _ (Refine.Actions.machine tm.job)) := none

/-- Run one transaction: the statements commit on the registry and every
mechanism takes its part, or the transaction is refused. -/
def turn (tm : Timing) (c : State) (xs : List Wire.Event) (cast : Cast tm) : Option State :=
  match Wire.run c.wire xs, (sessionWatcher tm.upload).each cast.session xs 0 c.sessions,
    tagWatcher.part cast.tag xs c.tags, ledgerWatcher.part cast.ledger xs c.quota,
    purgeWatcher.part cast.purge xs c.purge, buildWatcher.each cast.build xs 0 c.builds,
    repairWatcher.each cast.repair xs 0 c.repairs,
    (jobWatcher tm.job).each cast.job xs 0 c.jobs with
  | some wire, some sessions, some tags, some quota, some purge, some builds, some repairs,
    some jobs => some { wire, sessions, tags, quota, purge, builds, repairs, jobs }
  | _, _, _, _, _, _, _, _ => none

variable {tm : Timing}

/-- **An accepted turn is a composite step.** -/
theorem turn_step {c c' : State} {xs : List Wire.Event} {cast : Cast tm}
    (done : turn tm c xs cast = some c') : Step tm c c' := by
  simp only [turn] at done
  split at done
  · next wire sessions tags quota purge builds repairs jobs hw hs ht hq hp hb hr hj =>
    cases done
    exact ⟨xs, hw, Watcher.each_sound _ 0 _ _ hs, Watcher.part_sound _ ht,
      Watcher.part_sound _ hq, Watcher.part_sound _ hp, Watcher.each_sound _ 0 _ _ hb,
      Watcher.each_sound _ 0 _ _ hr, Watcher.each_sound _ 0 _ _ hj⟩
  · cases done

/-- A single statement that commits is its `Wire.apply`. -/
theorem run_one {w w' : Wire.State} {x : Wire.Event} (ran : Wire.run w [x] = some w') :
    w' = Wire.apply w x := by
  simp only [Wire.run] at ran
  split at ran
  · exact (Option.some.inj ran).symm
  · cases ran

/-! ## The transactions -/

/-- The composite state and, for each session in order, the index of its
reservation in the ledger. -/
structure World where
  /-- The registry and every mechanism's rows. -/
  core : State
  /-- The reservation of each session, by the session's position. -/
  held : List Nat
  /-- The identity of every collection run ever planned. Bookkeeping: it
  stands for the database's ability to scan the runs table for the runs that
  are still planned, which the deletion fence does. -/
  plans : List Nat

/-- The empty registry of an organization with a quota limit: no session,
plan, or job, and an idle inventory build for each placement. -/
def World.initial (placements : List Nat) (limit : Nat) : World :=
  { core :=
      { wire := Wire.State.initial
        sessions := []
        tags := Refine.Manifest.State.initial
        quota := Refine.Quota.State.initial limit
        purge := Refine.Purge.State.initial placements
        builds := placements.map Refine.Inventory.State.initial
        repairs := []
        jobs := [] }
    held := []
    plans := [] }

/-- One transaction of the composite. -/
inductive Label where
  /-- A client begins an upload: the session row, its root, and its
  reservation. -/
  | open_ (id digest placement : Nat) (children : List Nat) (expires : Nat)
  /-- A step of the session at position `k`, at the actor's reading. -/
  | session (k : Nat) (e : Oci.Upload.Event) (now : Nat)
  /-- The claim holder of the session at position `k` sends its write. -/
  | send (k : Nat)
  /-- A step of a tag writer. -/
  | tag (e : Oci.Manifest.Event) (now : Nat)
  /-- A step of the deletion operation. -/
  | purge (e : Refine.Purge.Own)
  /-- A step of the inventory build at position `k`. -/
  | build (k : Nat) (e : Refine.Inventory.Own)
  /-- An operator plans a repair of untracked objects. -/
  | planRepair (expires : Nat) (actions : List Oci.Action)
  /-- A step of the repair plan at position `k`. -/
  | repair (k : Nat) (e : Oci.Repair.Event)
  /-- The job row of a waiting delete action is created. -/
  | enqueue (run index : Nat) (payload : Oci.Actions.Target)
  /-- A step on the job at position `k`. -/
  | job (k : Nat) (w : Refine.Actions.Work)
  /-- The finalize of a collection run, with the ledger's uncharge. -/
  | finalize (r : Nat)
  /-- A registry statement no mechanism owns. -/
  | registry (x : Wire.Event)
  deriving Repr

/-- The ledger step a session step carries in its transaction: an append
reserves its bytes, an inserting finish commits, and any other end
releases. `i` is the session's reservation. -/
def ledgerFor (i : Nat) (a : Refine.Upload.State) (now : Nat) :
    Oci.Upload.Event → Option Refine.Quota.Event
  | .append _ _ size => some (.reserve i size)
  | .finish _ _ false => some (.commit i a.children [a.placement] now)
  | .finish _ _ true | .cancel | .fail _ => some (.release i)
  | _ => none

/-- Whether every target of a repair is untracked now: no row, no claim,
and an upload version the provider has already issued. -/
def untracked (reg : Oci.State) (actions : List Oci.Action) : Bool :=
  actions.all fun a =>
    (reg.blobs a.digest).isNone && (reg.claims a.digest).isNone &&
      decide (a.version < reg.nextVersion)

/-- Whether the job of a delete action may be created: the action's run holds
the collection lock, the action is waiting, and it has no job yet. A job is
created only for an applied run, because a job's steps are the registry's
`dispatch`, `confirm`, and `giveUp`, which the registry allows only to the
run that holds the lock: the job of a run that was never applied could not
take one of them, and so could never end
(`Hub.Oci.Registry.Reached.job_run_holds_lock`). -/
def enqueueable (c : State) (r i : Nat) : Bool :=
  c.wire.reg.lock == some r &&
  (match c.wire.reg.runs r with
    | some run =>
      match run.actions[i]? with
      | some a => a.phase == .waiting
      | none => false
    | none => false) &&
    c.jobs.all fun j => !(j.run == r && j.index == i)

/-- Whether a session has ended and holds no claim. -/
def closed (a : Refine.Upload.State) : Bool :=
  a.up.phase.terminal && !a.owns

/-- The condition the deletion operation adds to its own guard in the
composite: the fence is taken only when every upload session has ended and
holds no claim. (The registry's own `fenceTake` compares the collection
lock.) Without it a deletion could commit while a session is open, and that
session could never close: `Hub.Oci.Registry.Reached.shut`. -/
def settled (c : State) : Refine.Purge.Own → Bool
  | .fence => c.sessions.all closed
  | _ => true

/-- Whether a collection run is still planned. -/
def isPlanned (reg : Oci.State) (r : Nat) : Bool :=
  match reg.runs r with
  | some run => run.phase == .planned
  | none => false

/-- Whether the deletion operation holds the fence or has committed. -/
def shut (c : State) : Bool :=
  c.purge.loc.phase == .fenced || c.purge.loc.phase == .committed

/-- The second condition the deletion operation adds to its own guard in the
composite: the fence is taken only when no collection run is still planned
and every repair plan has ended. With `settled` and the registry's own
comparison of the collection lock, a fenced registry has no work in
progress of any kind, and none can start under the fence: a plan and the
job of an action need the registry unlocked or the collection lock, and a
repair is not planned while the operation is shut
(`Hub.Oci.Registry.Reached.shut_quiet`). Without it a run that is planned
when the registry is deleted stays planned for ever, because a deleted
registry accepts no statement but a late delete. -/
def quiesced (w : World) : Refine.Purge.Own → Bool
  | .fence =>
    w.plans.all (fun r => !isPlanned w.core.wire.reg r) &&
      w.core.repairs.all fun a => a.plan.phase.terminal
  | _ => true

/-- The run a registry statement plans, if it is a `plan`. -/
def planned : Wire.Event → List Nat
  | .gc (.plan r _ _ _ _ _) => [r]
  | _ => []

/-- Run one transaction, or refuse it. -/
def exec (tm : Timing) (w : World) : Label → Option World
  | .open_ id digest placement children expires =>
    if w.core.sessions.all (fun a => a.id != id) then
      (turn tm w.core [.gc (.addRoot .upload id digest)]
          { ledger := some (ledgerActor (.open_ digest)) }).map fun c =>
        { core :=
            { c with
              sessions := c.sessions ++
                [Refine.Upload.State.opened w.core.wire id digest placement children expires] }
          held := w.held ++ [w.core.quota.ledger.rows.length]
          plans := w.plans }
    else none
  | .session k e now =>
    match w.core.sessions[k]?, w.held[k]? with
    | some a, some i =>
      (turn tm w.core (Refine.Upload.statements a (.step e now))
          { session := some (k, sessionActor tm.upload (.step e now))
            ledger := (ledgerFor i a now e).map ledgerActor }).map fun c => { w with core := c }
    | _, _ => none
  | .send k =>
    match w.core.sessions[k]? with
    | some a =>
      (turn tm w.core (Refine.Upload.statements a .send)
          { session := some (k, sessionActor tm.upload .send) }).map fun c => { w with core := c }
    | none => none
  | .tag e now =>
    (turn tm w.core (Refine.Manifest.emit w.core.tags.tables now e)
        { tag := some (tagActor e now) }).map fun c => { w with core := c }
  | .purge e =>
    if settled w.core e && quiesced w e then
      (turn tm w.core (Refine.Purge.emit e) { purge := some (purgeActor e) }).map fun c =>
        { w with core := c }
    else none
  | .build k e =>
    if k < w.core.builds.length then
      (turn tm w.core [] { build := some (k, buildActor e) }).map fun c => { w with core := c }
    else none
  | .planRepair expires actions =>
    if untracked w.core.wire.reg actions && !shut w.core then
      some
        { w with
          core :=
            { w.core with
              repairs := w.core.repairs ++
                [Refine.Repair.State.initial w.core.wire expires actions] } }
    else none
  | .repair k e =>
    match w.core.repairs[k]? with
    | some a =>
      (turn tm w.core (Refine.Repair.emit a e) { repair := some (k, repairActor e) }).map
        fun c => { w with core := c }
    | none => none
  | .enqueue r i payload =>
    if enqueueable w.core r i then
      some
        { w with
          core :=
            { w.core with
              jobs := w.core.jobs ++ [Refine.Actions.State.initial w.core.wire r i payload] } }
    else none
  | .job k wk =>
    match w.core.jobs[k]? with
    | some a =>
      (turn tm w.core (Refine.Actions.emit tm.job a wk)
          { job := some (k, jobActor tm.job wk) }).map fun c => { w with core := c }
    | none => none
  | .finalize r =>
    (turn tm w.core [.gc (.finalize r)] { ledger := some (ledgerActor (.finalize r)) }).map
      fun c => { w with core := c }
  | .registry x =>
    (turn tm w.core [x] {}).map fun c => { w with core := c, plans := planned x ++ w.plans }

/-- One transaction of the composite run from the empty registry. -/
def Run (tm : Timing) (w w' : World) : Prop :=
  ∃ l, exec tm w l = some w'

/-! ## The invariant from the empty registry -/

/-- **The empty registry satisfies the composite invariant.** -/
theorem Good.initial (placements : List Nat) (limit : Nat) :
    Good (World.initial placements limit).core where
  inv := Oci.Inv.initial
  sessions := by intro a h; cases h
  tags := ⟨rfl, Refine.Manifest.Agree.initial⟩
  quota := ⟨rfl, Oci.Quota.Inv.initial limit, Refine.Quota.Agree.initial limit⟩
  purge := ⟨rfl, Refine.Purge.Agree.initial placements⟩
  builds := by
    intro a h
    obtain ⟨p, _, rfl⟩ := List.mem_map.mp h
    exact ⟨rfl, Refine.Inventory.Agree.initial p⟩
  repairs := by intro a h; cases h
  jobs := by intro a h; cases h

variable {w w' : World}

/-- **Every transaction preserves the composite invariant**, the ones that
create a session, a plan, or a job included. -/
theorem exec_good {l : Label} (good : Good w.core) (done : exec tm w l = some w') :
    Good w'.core := by
  have viaTurn : ∀ {xs : List Wire.Event} {cast : Cast tm},
      (turn tm w.core xs cast).map (fun c => ({ w with core := c } : World)) = some w' →
      Good w'.core := by
    intro xs cast h
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp h
    exact good.step (turn_step ran)
  cases l with
  | open_ id digest placement children expires =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    have mid := good.step (turn_step ran)
    have wire : c.wire = Wire.apply w.core.wire (.gc (.addRoot .upload id digest)) := by
      obtain ⟨xs, hw, _⟩ := turn_step ran
      simp only [turn] at ran
      split at ran
      · next wire _ _ _ _ _ _ _ first _ _ _ _ _ _ _ =>
        cases ran
        exact run_one first
      · cases ran
    exact
      { mid with
        sessions := by
          intro a h
          rcases List.mem_append.mp h with old | new
          · exact mid.sessions a old
          · rw [List.mem_singleton.mp new]
            exact ⟨wire.symm, Refine.Upload.Agree.initial _ _ _ _ _ _⟩ }
  | session k e now =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | send k =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | tag e now => exact viaTurn done
  | purge e =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | build k e =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | planRepair expires actions =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    next both =>
    cases done
    have ok := (Bool.and_eq_true _ _ ▸ both : _ ∧ _).1
    exact
      { good with
        repairs := by
          intro a h
          rcases List.mem_append.mp h with old | new
          · exact good.repairs a old
          · rw [List.mem_singleton.mp new]
            refine ⟨rfl, Refine.Repair.Agree.initial _ _ _ ?_⟩
            intro t ht
            have one := List.all_eq_true.mp ok t ht
            simp only [Bool.and_eq_true, Option.isNone_iff_eq_none, decide_eq_true_eq] at one
            exact ⟨one.1.1, one.1.2, one.2⟩ }
  | repair k e =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | enqueue r i payload =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    next ok =>
    cases done
    simp only [enqueueable, Bool.and_eq_true] at ok
    exact
      { good with
        jobs := by
          intro a h
          rcases List.mem_append.mp h with old | new
          · exact good.jobs a old
          · rw [List.mem_singleton.mp new]
            have waiting := ok.1.2
            split at waiting
            · next run hr =>
              split at waiting
              · next act hi =>
                exact ⟨rfl, Refine.Actions.Agree.initial _ r i payload hr hi
                  (eq_of_beq waiting)⟩
              · cases waiting
            · cases waiting }
  | job k wk =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | finalize r => exact viaTurn done
  | registry x =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact good.step (turn_step ran)

/-- **Every transaction is a run of the registry and its requests.** -/
theorem exec_wire {l : Label} (done : exec tm w l = some w') :
    Star Wire.Step w.core.wire w'.core.wire := by
  have viaTurn : ∀ {xs : List Wire.Event} {cast : Cast tm},
      (turn tm w.core xs cast).map (fun c => ({ w with core := c } : World)) = some w' →
      Star Wire.Step w.core.wire w'.core.wire := by
    intro xs cast h
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp h
    exact refines (turn_step ran)
  cases l with
  | open_ id digest placement children expires =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact (refines (turn_step ran) : Star Wire.Step w.core.wire c.wire)
  | session k e now =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | send k =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | tag e now => exact viaTurn done
  | purge e =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | build k e =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | planRepair expires actions =>
    simp only [exec] at done
    split at done
    · cases done; exact .refl _
    · cases done
  | repair k e =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | enqueue r i payload =>
    simp only [exec] at done
    split at done
    · cases done; exact .refl _
    · cases done
  | job k wk =>
    simp only [exec] at done
    split at done
    · exact viaTurn done
    · cases done
  | finalize r => exact viaTurn done
  | registry x =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact refines (turn_step ran)

/-! ## The headline, for every reachable state -/

/-- A state reachable from the empty registry. -/
def Reached (tm : Timing) (placements : List Nat) (limit : Nat) (w : World) : Prop :=
  Star (Run tm) (World.initial placements limit) w

variable {placements : List Nat} {limit : Nat}

/-- **The composite invariant holds in every state reachable from the empty
registry.** -/
theorem Reached.good (reached : Reached tm placements limit w) : Good w.core :=
  Star.invariant (inv := fun u => Good u.core)
    (fun _ _ g st => let ⟨_, done⟩ := st; exec_good g done)
    reached (Good.initial placements limit)

/-- **Every blob reachable from a root is `active` and present on every
placement its row names**, in every reachable state. -/
theorem Reached.reachable_present (reached : Reached tm placements limit w) {d : Nat}
    {row : Blob} (reach : Reachable w.core.wire.reg d) (hb : w.core.wire.reg.blobs d = some row) :
    row.lifecycle = .active ∧ ∀ p ∈ row.placed, (w.core.wire.reg.store p d).isSome = true :=
  Registry.reachable_present reached.good reach hb

/-- **What a pull can name is there**, in every reachable state. -/
theorem Reached.tagged_present (reached : Reached tm placements limit w)
    {tag : Oci.Manifest.Tag} (present : tag ∈ w.core.tags.tables.tags) {manifest : Blob}
    (hb : w.core.wire.reg.blobs tag.digest = some manifest) :
    (manifest.lifecycle = .active ∧
        ∀ p ∈ manifest.placed, (w.core.wire.reg.store p tag.digest).isSome = true) ∧
      ∀ k ∈ manifest.children, ∃ child, w.core.wire.reg.blobs k = some child ∧
        child.lifecycle = .active ∧
        ∀ p ∈ child.placed, (w.core.wire.reg.store p k).isSome = true :=
  Registry.tagged_present reached.good present hb

/-- **Quota is the catalog**, in every reachable state. -/
theorem Reached.quota_joined (reached : Reached tm placements limit w) :
    w.core.quota.ledger.used = Refine.Quota.committedBytes w.core.quota.ledger.rows +
        Refine.Quota.reservedBytes w.core.quota.ledger.rows ∧
      ∀ d row, w.core.wire.reg.blobs d = some row →
        ∃ (i : Nat) (r : Oci.Quota.Reservation), w.core.quota.ledger.rows[i]? = some r ∧
          r.phase = .committed ∧ r.digest = d ∧ r.bytes = row.size ∧
          ∀ (j : Nat) (r' : Oci.Quota.Reservation), w.core.quota.ledger.rows[j]? = some r' →
            r'.phase = .committed → r'.digest = d → j = i :=
  Registry.quota_joined reached.good

/-- Every reachable registry is reachable by the registry protocol from the
empty registry, so every theorem of `Hub.Oci` about reachable registries
holds of it. -/
theorem Reached.registry_run (reached : Reached tm placements limit w) :
    Star Oci.Step Oci.State.initial w.core.wire.reg := by
  have wires : Star Wire.Step Wire.State.initial w.core.wire := by
    induction reached with
    | refl => exact .refl _
    | tail _ step ih =>
      obtain ⟨_, done⟩ := step
      exact ih.trans (exec_wire done)
  exact Wire.reaches wires

end Hub.Oci.Registry
