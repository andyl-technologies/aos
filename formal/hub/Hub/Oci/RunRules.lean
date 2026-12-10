import Hub.Oci.Run

/-!
# The composite registry with one joining rule dropped

Joining the mechanisms to one registry found places where a mechanism and
the registry disagreed, and one side was changed. This module makes the old
rule selectable again, on the composite, so that a run of the old design can
be replayed next to the specification's refusal of the same run.

`execWith rules` is `Hub.Oci.Registry.exec` with the rules of a `Rules`
value. Each field is one rule the specification enforces; setting it to
`false` replays the design without it:

| Field | The old design | What goes wrong |
| --- | --- | --- |
| `linkNeedsRow` | a manifest link may name any digest | a linked digest has no row, and a tag on it is refused by the registry |
| `fenceChecksLock` | the purge fence is taken without looking at the collection lock | the lock and the fence are held together |
| `landingNeedsSend` | an object may land with no request recorded | a deleted registry holds an object |
| `registryStamp` | a digest is stamped unreferenced when no tag and no release root names it | a digest held by a lease or a session is stamped |
| `deletesMirrored` | the deletion operation does not see a delete that lands under its fence | its listing names an object that is gone |
| `settledBegin` | an inventory generation may begin under the fence with a request in flight | (with the landing that follows) a sealed, current, empty generation of a placement that holds an object |
| `enqueueNeedsLock` | the job row of a delete action may be created while its run is only planned | the run is cancelled and its job stays `pending` for ever |
| `fenceNeedsQuiet` | the purge fence is taken while a collection run is still planned or a repair plan is unfinished | the registry is deleted and the run stays `planned` for ever |

Three of the nine differences found are not rules of the composite and have
no field here. A `catalog` with no placement cannot be written by a
composite transaction at all, since a session's insert names its one
placement (`Hub.Oci.unplaced_row_is_restored` is the registry-level
counterexample). The projection of a retrying job to `waiting` was an error
in a definition used by proofs, not in a guard
(`Hub.Oci.Refine.Actions.old_projection_returns_to_waiting`). And a retiring
apply removing tags without history is the behavior the composite keeps
(`Hub.Oci.Refine.Manifest.retire_drops_tag_without_history`).

A dropped rule changes the composite in one of three ways. `waive` accepts a
transaction the specification refuses and gives its effect under the old
design. `lax` accepts a transaction that only a condition added by the
composite refuses, and runs it as the composite would without that
condition. `patch` changes the effect of a transaction the specification
accepts. None is consulted under `Rules.strict`.

## Theorems

* `execWith_strict`: with every rule enforced, `execWith` is `exec`.
* `link_without_row`: the old link rule accepts a link of an uncatalogued
  digest, whatever the state, and leaves a link with no row.
* `fence_with_lock`: the old fence rule accepts the fence under a held lock
  and leaves both held.
* `landing_without_send`: the old landing rule stores an object for which
  no request was recorded.
* `begin_unsettled`: the old inventory rule begins a generation that the
  builder's own guard allows, whatever is in flight.
* `link_refused`, `fence_refused`, `landing_refused`: the specification
  refuses the same transactions, on concrete runs from the empty registry.
* `fence_run`: the concrete run on which the old fence rule holds the lock
  and the fence together.
* `begin_run`, `begin_strict`: a build begun under the fence with a request
  in flight seals a current, empty generation of a placement that then holds
  an object; the specification refuses the begin.
* `stamp_run`, `stamp_strict`: deleting the last tag of a leased digest
  stamps it under the old rule and not under the specification.
* `unseen_run`, `unseen_strict`: a delete landing under the fence leaves the
  operation's listing stale under the old rule and current under the
  specification.
* `planned_run`, `planned_strict`: a deletion that commits while a run is
  planned leaves the run planned for ever under the old rule; the
  specification refuses the fence until the run is cancelled
  (`Hub.Oci.Registry.Reached.deleted_ended` is the general statement).
* `orphan_run`, `orphan_strict`: a job created for a planned run that is then
  cancelled is left `pending`, with its claim and its abandon both refused,
  under the old rule; the specification refuses to create it
  (`Hub.Oci.Refine.Actions.orphan_never_ends` is the general statement).
-/

namespace Hub.Oci.Registry

open Hub.Oci

/-- The joining rules of the composite; `true` enforces a rule. -/
structure Rules where
  /-- A manifest link names a catalogued digest. -/
  linkNeedsRow : Bool := true
  /-- Taking the purge fence compares the collection lock. -/
  fenceChecksLock : Bool := true
  /-- An object lands only for a recorded write request. -/
  landingNeedsSend : Bool := true
  /-- The unreferenced stamp is the registry's, which counts every root. -/
  registryStamp : Bool := true
  /-- The deletion operation sees every delete, also under its fence. -/
  deletesMirrored : Bool := true
  /-- A generation begun under the fence begins with nothing in flight. -/
  settledBegin : Bool := true
  /-- The job row of a delete action is created only once the action's run
  holds the collection lock. -/
  enqueueNeedsLock : Bool := true
  /-- The purge fence is taken only when no collection run is still planned
  and every repair plan has ended. -/
  fenceNeedsQuiet : Bool := true
  deriving DecidableEq, Repr

/-- The specification: every rule enforced. -/
def Rules.strict : Rules :=
  {}

/-- The composite with every mechanism holding the given registry. A dropped
rule that writes the registry outside a transaction writes it for
everyone. -/
def withWire (c : State) (wire : Wire.State) : State :=
  { wire
    sessions := c.sessions.map fun a => { a with wire }
    tags := { c.tags with wire }
    quota := { c.quota with wire }
    purge := { c.purge with wire }
    builds := c.builds.map fun a => { a with wire }
    repairs := c.repairs.map fun a => { a with wire }
    jobs := c.jobs.map fun a => { a with wire } }

/-- The composite with the registry state replaced and the requests in
flight kept. -/
def withReg (c : State) (reg : Oci.State) : State :=
  withWire c { c.wire with reg }

/-- The old test for creating a job row: the action is waiting and has no
job. It does not look at the collection lock. -/
def waitingUnqueued (c : State) (r i : Nat) : Bool :=
  (match c.wire.reg.runs r with
    | some run =>
      match run.actions[i]? with
      | some a => a.phase == .waiting
      | none => false
    | none => false) &&
    c.jobs.all fun j => !(j.run == r && j.index == i)

/-- A transaction the specification refuses and a dropped rule accepts, with
its effect under the old design. -/
def waive (rules : Rules) (w : World) : Label → Option World
  | .tag (.link repo d) _ =>
    if !rules.linkNeedsRow && (w.core.wire.reg.blobs d).isNone then
      some
        { w with
          core :=
            { w.core with
              tags :=
                { w.core.tags with
                  tables := Oci.Manifest.apply w.core.tags.tables (.link repo d) } } }
    else none
  | .purge .fence =>
    if !rules.fenceChecksLock && w.core.wire.reg.lock.isSome &&
        Oci.Purge.guard w.core.purge.loc .fence then
      let fenced := withReg w.core { w.core.wire.reg with fence := some Refine.Purge.op }
      some
        { w with
          core :=
            { fenced with
              purge := { fenced.purge with loc := Oci.Purge.apply w.core.purge.loc .fence } } }
    else none
  | .registry (.gc (.latePut d p)) =>
    if !rules.landingNeedsSend then
      some { w with core := withReg w.core (Oci.apply w.core.wire.reg (.latePut d p)) }
    else none
  | .build k (.begin_ r) =>
    match w.core.builds[k]? with
    | some a =>
      if !rules.settledBegin && !decide (Refine.Inventory.Allowed a (.own (.begin_ r))) &&
          decide (Oci.Inventory.Allowed a.loc (.begin_ r)) then
        some
          { w with
            core :=
              { w.core with
                builds := w.core.builds.set k (Refine.Inventory.apply a (.own (.begin_ r))) } }
      else none
    | none => none
  | .enqueue r i payload =>
    if !rules.enqueueNeedsLock && waitingUnqueued w.core r i then
      some
        { w with
          core :=
            { w.core with
              jobs := w.core.jobs ++ [Refine.Actions.State.initial w.core.wire r i payload] } }
    else none
  | _ => none

/-- A transaction that only a condition added by the composite refuses, run
without that condition: the fence of a deletion on a registry that is not
quiet. -/
def lax (rules : Rules) (tm : Timing) (w : World) : Label → Option World
  | .purge .fence =>
    if !rules.fenceNeedsQuiet && settled w.core .fence && !quiesced w .fence then
      (turn tm w.core (Refine.Purge.emit .fence) { purge := some (purgeActor .fence) }).map
        fun c => { w with core := c }
    else none
  | _ => none

/-- The digests the tag tables stamp unreferenced, written to the registry's
rows at the given reading: the old stamp, which looks at tags and release
roots only. -/
def stampFromTables (reg : Oci.State) (stamped : List Nat) (now : Nat) : Oci.State :=
  { reg with
    blobs := fun d =>
      match reg.blobs d with
      | some row => some (if stamped.contains d then { row with since := some now } else row)
      | none => none }

/-- What a dropped rule changes in the effect of a transaction the
specification accepts: `before` is the state it ran against and `after` the
specification's result. -/
def patch (rules : Rules) (before : World) (after : World) : Label → World
  | .tag (.deleteTag _ _) now =>
    if rules.registryStamp then after
    else
      { after with
        core := withReg after.core
          (stampFromTables after.core.wire.reg after.core.tags.tables.stamped now) }
  | .registry (.gc (.providerDelete _ _ _)) =>
    if rules.deletesMirrored || !before.core.purge.loc.fence then after
    else
      { after with
        core :=
          { after.core with purge := { after.core.purge with loc := before.core.purge.loc } } }
  | _ => after

/-- One transaction of the composite under the given rules. -/
def execWith (rules : Rules) (tm : Timing) (w : World) (l : Label) : Option World :=
  match waive rules w l with
  | some w' => some w'
  | none =>
    match lax rules tm w l with
    | some w' => some w'
    | none => (exec tm w l).map fun w' => patch rules w w' l

/-- The states a schedule passes through are not kept: the outcome of each
transaction, and the final state. A refused transaction changes nothing. -/
def replayWith (rules : Rules) (tm : Timing) : World → List Label → List Bool × World
  | w, [] => ([], w)
  | w, l :: rest =>
    match execWith rules tm w l with
    | some w' =>
      let (outcomes, final) := replayWith rules tm w' rest
      (true :: outcomes, final)
    | none =>
      let (outcomes, final) := replayWith rules tm w rest
      (false :: outcomes, final)

variable {tm : Timing} {w : World}

/-- **With every rule enforced, the replay is the specification.** -/
theorem execWith_strict (l : Label) : execWith Rules.strict tm w l = exec tm w l := by
  have none_ : waive Rules.strict w l = none := by
    unfold waive
    split <;> first | rfl | (simp [Rules.strict]; done) | (split <;> simp [Rules.strict])
  have strict : lax Rules.strict tm w l = none := by
    unfold lax
    split <;> first | rfl | simp [Rules.strict]
  have same : ∀ w', patch Rules.strict w w' l = w' := by
    intro w'
    unfold patch
    split <;> simp [Rules.strict]
  simp only [execWith, none_, strict, same]
  cases exec tm w l <;> rfl

/-- **The old link rule leaves a link with no row.** A link of an
uncatalogued digest is accepted in every state, and afterwards the tables
link a digest the registry has no row for, which the specification's
`Hub.Oci.Refine.Manifest.Agrees.linked` forbids. -/
theorem link_without_row {repo d now : Nat} (absent : w.core.wire.reg.blobs d = none) :
    ∃ w', execWith { linkNeedsRow := false } tm w (.tag (.link repo d) now) = some w' ∧
      (repo, d) ∈ w'.core.tags.tables.links ∧ w'.core.wire.reg.blobs d = none := by
  simp [execWith, waive, absent, Oci.Manifest.apply]

/-- **The old fence rule holds the lock and the fence together.** With a
collection run holding the lock and a deletion pending, the fence is
accepted, and afterwards both are held, which the specification's
`Hub.Oci.Excl` forbids. -/
theorem fence_with_lock {r : Nat} (locked : w.core.wire.reg.lock = some r)
    (pending : w.core.purge.loc.phase = .pending) :
    ∃ w', execWith { fenceChecksLock := false } tm w (.purge .fence) = some w' ∧
      w'.core.wire.reg.lock = some r ∧ w'.core.wire.reg.fence = some Refine.Purge.op := by
  simp [execWith, waive, locked, pending, Oci.Purge.guard, withReg, withWire]

/-- **The old landing rule stores an object nobody sent.** A late landing
is accepted in every state, with or without a request in flight, and
afterwards the placement holds the digest. -/
theorem landing_without_send (d p : Nat) :
    ∃ w', execWith { landingNeedsSend := false } tm w (.registry (.gc (.latePut d p))) = some w' ∧
      w'.core.wire.flight = w.core.wire.flight ∧
      w'.core.wire.reg = Oci.apply w.core.wire.reg (.latePut d p) := by
  simp [execWith, waive, withReg, withWire]

/-- **The old inventory rule begins a generation with a request in
flight.** Whenever the builder's own guard allows the begin and the
specification's extra condition refuses it, the old rule accepts it. -/
theorem begin_unsettled {k r : Nat} {a : Refine.Inventory.State}
    (found : w.core.builds[k]? = some a)
    (own : Oci.Inventory.Allowed a.loc (.begin_ r))
    (refused : ¬ Refine.Inventory.Allowed a (.own (.begin_ r))) :
    ∃ w', execWith { settledBegin := false } tm w (.build k (.begin_ r)) = some w' ∧
      w'.core.builds = w.core.builds.set k (Refine.Inventory.apply a (.own (.begin_ r))) ∧
      w'.core.wire = w.core.wire := by
  simp [execWith, waive, found, own, refused]

/-! ## The same transactions under the specification -/

/-- The clocks used by the concrete runs. -/
def sampleTiming : Timing :=
  { upload := Oci.Upload.Timing.standard, job := Oci.Actions.Timing.action }

/-- A run that takes the collection lock with an empty run, requests a
deletion, and then asks for the fence. -/
def fenceSchedule : List Label :=
  [.registry (.gc (.plan 1 0 [] [] false 5000)), .registry (.gc (.apply 1 10)), .purge .retry,
    .purge .fence]

/-- The specification refuses a link of an uncatalogued digest. -/
theorem link_refused :
    (exec sampleTiming (World.initial [0] 100) (.tag (.link 1 9) 0)).isSome = false := by
  decide

/-- The specification refuses a landing nobody sent. -/
theorem landing_refused :
    (exec sampleTiming (World.initial [0] 100) (.registry (.gc (.latePut 7 0)))).isSome =
      false := by
  decide

/-- The specification refuses the fence while a run holds the lock. -/
theorem fence_refused :
    (replayWith Rules.strict sampleTiming (World.initial [0] 100) fenceSchedule).1 =
      [true, true, true, false] := by
  decide

/-- Under the old fence rule the same run is accepted throughout and ends
with the lock and the fence both held. -/
theorem fence_run :
    let run := replayWith { fenceChecksLock := false } sampleTiming (World.initial [0] 100)
      fenceSchedule
    run.1 = [true, true, true, true] ∧ run.2.core.wire.reg.lock = some 1 ∧
      run.2.core.wire.reg.fence = some Refine.Purge.op := by
  decide

/-- A complete push of digest 7, eight bytes, by session 0 on placement 0. -/
def pushSchedule : List Label :=
  [.open_ 1 7 0 [] 3600, .session 0 .intend 0, .session 0 (.land 0) 0, .session 0 (.record 0) 0,
    .session 0 (.append 0 0 8) 0, .session 0 (.claim 0 0) 0, .send 0,
    .session 0 .materialize 0, .session 0 (.finish 1 0 false) 0]

/-- A session sends its canonical write and then fails, leaving the request
in flight; the deletion operation takes the fence; a builder begins and
seals a generation; the write lands. -/
def beginSchedule : List Label :=
  [.open_ 1 7 0 [] 3600, .session 0 .intend 0, .session 0 (.land 0) 0, .session 0 (.record 0) 0,
    .session 0 (.append 0 0 8) 0, .session 0 (.claim 0 0) 0, .send 0,
    .session 0 (.fail 100000) 100000, .purge .retry, .purge .fence, .build 0 (.begin_ 1),
    .build 0 (.complete 1), .registry .land]

/-- Under the old inventory rule the generation is sealed, begun at the
current epoch, under the fence, and empty, and the placement holds digest
7. -/
theorem begin_run :
    let run := replayWith { settledBegin := false } sampleTiming (World.initial [0] 100)
      beginSchedule
    run.1 = List.replicate 13 true ∧
      run.2.core.builds.map (fun a => (a.loc.generation.sealed, a.loc.generation.pages,
        a.loc.generation.epoch == run.2.core.wire.reg.epoch)) = [(true, [], true)] ∧
      run.2.core.wire.reg.fence.isSome = true ∧
      (run.2.core.wire.reg.store 0 7).isSome = true := by
  decide

/-- The specification refuses that begin, so nothing is sealed. -/
theorem begin_strict :
    let run := replayWith Rules.strict sampleTiming (World.initial [0] 100) beginSchedule
    run.1 = List.replicate 10 true ++ [false, false, true] ∧
      run.2.core.builds.map (fun a => a.loc.generation.sealed) = [false] := by
  decide

/-- A push, a lease on the pushed digest, a tag on it, and the tag's
deletion. -/
def stampSchedule : List Label :=
  pushSchedule ++
    [.registry (.gc (.addRoot .lease 1 7)), .tag (.link 1 7) 20, .tag (.setTag 1 1 7) 20,
      .tag (.deleteTag 1 1) 30]

/-- Under the old stamp the digest is stamped unreferenced while the lease
still holds it. -/
theorem stamp_run :
    let run := replayWith { registryStamp := false } sampleTiming (World.initial [0] 100)
      stampSchedule
    run.1 = List.replicate 13 true ∧
      (run.2.core.wire.reg.blobs 7).map (·.since) = some (some 30) ∧
      rooted run.2.core.wire.reg.roots 7 = true := by
  decide

/-- Under the specification the leased digest is not stamped. -/
theorem stamp_strict :
    let run := replayWith Rules.strict sampleTiming (World.initial [0] 100) stampSchedule
    run.1 = List.replicate 13 true ∧
      (run.2.core.wire.reg.blobs 7).map (·.since) = some none := by
  decide

/-- A push; a collection run whose delete request is recorded and then
abandoned; the deletion operation's fence; the recorded delete landing. -/
def unseenSchedule : List Label :=
  pushSchedule ++
    [.registry (.gc (.setGrace 0)), .registry (.gc (.plan 1 4 [7] [(7, 0, 0)] false 5000)),
      .registry (.gc (.apply 1 30)), .enqueue 1 0 ⟨0, 7, 0⟩, .job 0 (.claim 1 31),
      .job 0 (.abandon 32), .finalize 1, .purge .retry, .purge .fence,
      .registry (.gc (.providerDelete 0 7 0))]

/-- Under the old rule the operation still lists the object the delete
removed. -/
theorem unseen_run :
    let run := replayWith { deletesMirrored := false } sampleTiming (World.initial [0] 100)
      unseenSchedule
    run.1 = List.replicate 19 true ∧ run.2.core.purge.loc.objects = [(0, 7)] ∧
      run.2.core.wire.reg.store 0 7 = none := by
  decide

/-- Under the specification the operation's listing follows the delete. -/
theorem unseen_strict :
    let run := replayWith Rules.strict sampleTiming (World.initial [0] 100) unseenSchedule
    run.1 = List.replicate 19 true ∧ run.2.core.purge.loc.objects = [] ∧
      run.2.core.wire.reg.store 0 7 = none := by
  decide

/-- A push; a collection run is planned for the pushed digest and the job of
its one action is created at once; the run is cancelled; a worker tries to
claim the job and an operator tries to abandon it. -/
def orphanSchedule : List Label :=
  pushSchedule ++
    [.registry (.gc (.setGrace 0)), .registry (.gc (.plan 1 4 [7] [(7, 0, 0)] false 5000)),
      .enqueue 1 0 ⟨0, 7, 0⟩, .registry (.gc (.abort 1)), .job 0 (.claim 1 31),
      .job 0 (.abandon 32)]

/-- Under the old rule the job is created for the planned run, and after
the run is cancelled neither the claim nor the abandon is accepted: the job
row is `pending` and nothing can end it. -/
theorem orphan_run :
    let run := replayWith { enqueueNeedsLock := false } sampleTiming (World.initial [0] 100)
      orphanSchedule
    run.1 = List.replicate 13 true ++ [false, false] ∧
      run.2.core.jobs.map (fun j => j.job.phase) = [.pending] ∧
      (run.2.core.wire.reg.runs 1).map (fun r => r.phase) = some .aborted := by
  decide

/-- The specification refuses to create the job of a run that does not hold
the lock, so no job is left behind when the run is cancelled. -/
theorem orphan_strict :
    let run := replayWith Rules.strict sampleTiming (World.initial [0] 100) orphanSchedule
    run.1 = List.replicate 11 true ++ [false, true, false, false] ∧ run.2.core.jobs.length = 0 := by
  decide

/-- A retiring run empties the registry and completes; a second run is
planned; the deletion is requested, takes the fence, lists the one
placement empty, and commits; the planned run is then cancelled. -/
def plannedSchedule : List Label :=
  [.registry (.gc (.plan 1 0 [] [] true 5000)), .registry (.gc (.apply 1 10)), .finalize 1,
    .registry (.gc (.plan 2 2 [] [] false 5000)), .purge .retry, .purge .fence,
    .purge (.inventory 0), .purge .commit, .registry (.gc (.abort 2))]

/-- Under the old fence rule the deletion commits with run 2 still planned,
and the cancellation that would end the run is refused: a deleted registry
observes no statement but a late delete. The run is `planned` for ever. -/
theorem planned_run :
    let run := replayWith { fenceNeedsQuiet := false } sampleTiming (World.initial [0] 100)
      plannedSchedule
    run.1 = List.replicate 8 true ++ [false] ∧
      run.2.core.purge.loc.phase = .committed ∧
      (run.2.core.wire.reg.runs 2).map (fun r => r.phase) = some .planned := by
  decide

/-- The specification refuses the fence while run 2 is planned, so nothing
is deleted, and the run can still be cancelled. -/
theorem planned_strict :
    let run := replayWith Rules.strict sampleTiming (World.initial [0] 100) plannedSchedule
    run.1 = List.replicate 5 true ++ [false, false, false, true] ∧
      run.2.core.purge.loc.phase = .pending ∧
      (run.2.core.wire.reg.runs 2).map (fun r => r.phase) = some .aborted := by
  decide

end Hub.Oci.Registry
