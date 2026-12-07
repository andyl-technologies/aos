import Hub.Job
import Hub.Sql.Guard
import Hub.Iam.Replay

/-!
# Background loops and queue jobs

Every native replica runs every background loop, and there is no leader.
A Worker's queue delivers every message at least once, to any isolate. Both
are the same problem: many actors are offered the same items, and each
item's effect must happen once. This module states the rule that makes that
true and proves that any number of actors working at once produce exactly
the state some one actor would have produced working through the items one
at a time.

## The rule

**Every loop body is item-exclusive by a durable fence, and idempotent.**

* A loop iteration is a sequence of per-item claims. An item is a row of
  `Hub.Job`; the claim increments the row's claim number in the statement
  that takes it, in one statement. There is no separate "is it free" read
  followed by a later update.
* The item's effect on the database is committed **in the transaction that
  completes the row**, and that transaction compares the claim number. A
  worker that was taken over commits nothing. A fence compared only at
  completion, with the effect committed earlier, does not protect the
  effect (`Hub.Runtime.Counterexample.completion_only_fence_runs_twice`).
* An effect outside the database (an object-store write, an outbound
  request) goes through the mechanism that fences it: the per-key guard
  with the job's request identity as operation identifier
  (`Hub.Runtime.Mutation`), or the egress nonce. It is idempotent under a
  repeat of the same request identity, which is what a reclaim sends
  (`Hub.Job.claim_keeps_request`).
* A shutdown is a crash. Loops are given ten seconds and then dropped at an
  arbitrary point; there is no release step. The claim runs out and another
  replica takes the item (`Hub.Job.claimed_can_exit`).

In-memory state of a loop (a cursor, a continuation) is an optimization: it
chooses which item to offer next and nothing else
(`Hub.Runtime.Topology.Mechanism.role`).

## The model

`State` is a job table, a `domain` value standing for everything the items'
effects change, and two pieces of bookkeeping: the effects `applied`, newest
first, and every identity ever `issued`. An item's effect is `body payload`,
a function on the domain. `Event.job` is any step of `Hub.Job`; a
`complete` also applies the body. `Event.finish` is the queue consumer's
completing transaction: complete the row and insert the follow-up rows.

## Queue jobs

A queue job is an item whose offers arrive as queue messages.

* **The execution record exists before any message.** A producer inserts
  the row and then sends the message. A consumer claims the row the message
  names. A message whose row is absent is dropped: delivery never creates a
  row. A late redelivery, after the row completed or was pruned, is
  therefore a no-op by construction (`redelivery_after_done_refused`,
  `delivery_without_record_refused`), with no assumption about how late a
  message can arrive.
* **Follow-ups are inserted by the parent's completing transaction**
  (`Event.finish`), under identities derived deterministically from the
  parent's identity and the cursor. The parent completes once, so its
  follow-ups are inserted once. Their messages are sent after the commit; a
  sweeper re-sends for rows still pending. A parent that enqueued follow-ups
  *before* completing would re-send them on every redelivery for as long as
  it can be redelivered, and a follow-up's row could be pruned while its
  message can still be produced
  (`Hub.Runtime.Counterexample.chain_outlives_retention`).
* **Identities are never reused.** A root identity comes from a source that
  does not repeat; a follow-up identity is a collision-resistant hash of
  parent and cursor. The model carries this as the `issued` list: an
  identity that was ever submitted cannot be submitted again.
* **Pruning.** A completed row is deleted after `retention`. `QueueTiming`
  names the platform bound `redelivery`: the longest after a message is sent
  that the queue may still deliver it. `QueueTiming.Valid` requires the
  retention to cover it plus the skew, so that when a row is pruned no
  message for it remains (`pruned_after_last_delivery`). With records first
  this is hygiene, not safety. With a consumer that creates the row on
  delivery it is the only protection, and it is not enough
  (`Hub.Runtime.Counterexample.early_prune_reruns`).
* **Restore.** A database restored from a backup can hold a pending row for
  a job that completed after the backup. This module does not cover that;
  `Hub.Runtime.Restore` does, on top of `Hub.Lifecycle.Restore`: a restored
  deployment starts in reconciling mode and compares its jobs with the
  terminal receipts held outside SQL before it runs any.
* **Shutdown and rolling deploys.** `Hub.Runtime.LoopRollout` covers a loop
  stopped in the middle of an iteration and a loop run by two binary
  versions at once.

## What backs each guard

The guards of `Hub.Job` are as stated there. `finish` adds the inserts of
the follow-up rows, backed by the primary key on the job identity
(`guards`).

## Theorems

* `QueueTiming.standard_valid`: the deployed constants satisfy the
  inequalities.
* `check_iff`, `run_reaches`: the executable check accepts exactly the
  allowed steps; a replay takes only steps of the protocol.
* `Inv.basic`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `finish_run`: the completing transaction is a run of single job steps.
* `serial_execution`: with any number of workers, the domain is the result
  of applying the completed items' bodies one at a time, in completion
  order.
* `applied_once`: no item's effect is applied twice.
* `applied_terminal`: an item whose effect was applied is terminal for as
  long as its row exists.
* `redelivery_after_done_refused`: a delivery for a finished job claims
  nothing.
* `delivery_without_record_refused`: a delivery for a job with no row
  claims nothing.
* `applied_never_resubmitted`: an identity whose effect was applied can
  never be submitted again, pruned or not.
* `takeover_fences_completion`: after a reclaim, the previous owner's
  completion and its follow-ups are refused.
* `finish_once`: a parent whose row is terminal cannot finish again, so its
  follow-ups are inserted at most once.
* `shutdown_is_crash`: a crash changes nothing durable.
* `pruned_after_last_delivery`: by the time a row may be pruned, every
  message sent before it finished is past the redelivery bound.
-/

namespace Hub.Runtime.Loops

open Hub.Job (Timing Job Lawful)

/-! ## Queue timing -/

/-- The constants of a queue consumer. -/
structure QueueTiming where
  /-- The execution record's job constants. -/
  job : Timing
  /-- The platform bound: the longest after a message is sent that the queue
  may still deliver it. -/
  redelivery : Nat
  /-- The assumed bound on clock disagreement between isolates. -/
  skew : Nat
  deriving DecidableEq, Repr

/-- The inequalities the consumer rests on. -/
structure QueueTiming.Valid (q : QueueTiming) : Prop where
  /-- The job constants are valid. -/
  job : q.job.Valid
  /-- A completed record outlives every message for it. -/
  retention_covers : q.redelivery + q.skew ≤ q.job.retention

/-- The deployed constants: a 900 second claim, six deliveries (five
retries), records kept 14 days, and messages retained by the queue for at
most four days. -/
def QueueTiming.standard : QueueTiming :=
  { job :=
      { lease := 900, backoffBase := 10, backoffCap := 3600, maxAttempts := 6, maxClaims := 18,
        retention := 14 * 86400 }
    redelivery := 4 * 86400
    skew := 5 }

/-- The deployed constants satisfy the inequalities. -/
theorem QueueTiming.standard_valid : QueueTiming.standard.Valid :=
  ⟨⟨by decide, by decide, by decide, by decide, by decide⟩, by decide⟩

/-- By the time a record may be pruned, every message sent before the job
finished is past the redelivery bound. `sent` is when a message was sent and
`reference` the current time, both on a reference clock; `finished` and
`pruner` are readings of clocks that run at most `skew` ahead of it. -/
theorem pruned_after_last_delivery {q : QueueTiming} (valid : q.Valid)
    {sent finished pruner reference : Nat} (before : sent ≤ finished)
    (prunable : finished + q.job.retention ≤ pruner) (ahead : pruner ≤ reference + q.skew) :
    sent + q.redelivery ≤ reference := by
  have := valid.retention_covers
  omega

/-! ## State and steps -/

variable {ι ω ρ β σ : Type}

/-- The job table, what the items' effects change, and the bookkeeping the
theorems speak about. -/
structure State (ι ω ρ β σ : Type) where
  /-- The job rows. Durable. -/
  table : Hub.Job.State ι ω ρ β
  /-- Everything the items' effects change. Durable. -/
  domain : σ
  /-- The effects applied, newest first. Bookkeeping. -/
  applied : List (ι × β)
  /-- Every identity ever submitted. Bookkeeping: it stands for identities
  that are never reused. -/
  issued : List ι

/-- An empty table over an initial domain. -/
def State.initial (domain : σ) : State ι ω ρ β σ :=
  ⟨Hub.Job.State.initial, domain, [], []⟩

/-- One step. -/
inductive Event (ι ω ρ β : Type) where
  /-- A step of the job protocol by a producer, a worker, a reaper, or an
  operator. A `complete` commits the item's effect with the row. -/
  | job (event : Hub.Job.Event ι ω ρ β)
  /-- A queue consumer's completing transaction: complete the row, commit
  its effect, and insert the follow-up rows. -/
  | finish (id : ι) (claim : Nat) (result : ρ) (now : Nat) (children : List (ι × β))

section Steps

variable [DecidableEq ι]

/-- When a job step may happen: when the job protocol allows it, and, for a
submit, when the identity was never issued. -/
def AllowedJob (tm : Timing) (s : State ι ω ρ β σ) : Hub.Job.Event ι ω ρ β → Prop
  | .submit id payload needs =>
    Hub.Job.Allowed tm s.table (.submit id payload needs) ∧ id ∉ s.issued
  | e => Hub.Job.Allowed tm s.table e

/-- Whether a job step is allowed is decidable. -/
instance (tm : Timing) (s : State ι ω ρ β σ) (e : Hub.Job.Event ι ω ρ β) :
    Decidable (AllowedJob tm s e) := by
  cases e <;> unfold AllowedJob <;> infer_instance

/-- What a job step does. A submit records the identity as issued; a
complete applies the item's body to the domain. -/
def applyJob (tm : Timing) (body : β → σ → σ) (s : State ι ω ρ β σ)
    (e : Hub.Job.Event ι ω ρ β) : State ι ω ρ β σ :=
  match e with
  | .submit id _ _ => { s with table := Hub.Job.apply tm s.table e, issued := id :: s.issued }
  | .complete id _ _ _ =>
    match s.table.find id with
    | some j =>
      { s with
        table := Hub.Job.apply tm s.table e
        domain := body j.payload s.domain
        applied := (id, j.payload) :: s.applied }
    | none => { s with table := Hub.Job.apply tm s.table e }
  | _ => { s with table := Hub.Job.apply tm s.table e }

/-- The state after inserting follow-up rows, in order. -/
def insertAll (tm : Timing) (body : β → σ → σ) (s : State ι ω ρ β σ) :
    List (ι × β) → State ι ω ρ β σ
  | [] => s
  | child :: rest => insertAll tm body (applyJob tm body s (.submit child.1 child.2 [])) rest

/-- When a step may happen. A `finish` needs the completion to be allowed
and its follow-up identities to be distinct and never issued. -/
def Allowed (tm : Timing) (s : State ι ω ρ β σ) : Event ι ω ρ β → Prop
  | .job e => AllowedJob tm s e
  | .finish id claim result now children =>
    Hub.Job.Allowed tm s.table (.complete id claim result now) ∧
      (children.map Prod.fst).Nodup ∧ ∀ child ∈ children, child.1 ∉ s.issued

/-- Whether a step is allowed is decidable. -/
instance (tm : Timing) (s : State ι ω ρ β σ) (e : Event ι ω ρ β) : Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (tm : Timing) (body : β → σ → σ) (s : State ι ω ρ β σ) :
    Event ι ω ρ β → State ι ω ρ β σ
  | .job e => applyJob tm body s e
  | .finish id claim result now children =>
    insertAll tm body (applyJob tm body s (.complete id claim result now)) children

/-- One step of the system. -/
def Step (tm : Timing) (body : β → σ → σ) (s t : State ι ω ρ β σ) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm body s e

/-- One job step: the system without the composite `finish`. -/
def Basic (tm : Timing) (body : β → σ → σ) (s t : State ι ω ρ β σ) : Prop :=
  ∃ e, AllowedJob tm s e ∧ t = applyJob tm body s e

/-- The guards `finish` adds to those of the job protocol. -/
def guards : List Hub.Sql.GuardDecl :=
  [{ transition := "finish", guard := "the claim number is the row's current claim",
     backing := .compareAndSwap, row := "job.claims" },
   { transition := "finish", guard := "no row has a follow-up's identity",
     backing := .uniqueKey, row := "job.id" },
   { transition := "submit", guard := "no row has the identity",
     backing := .uniqueKey, row := "job.id" }]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The job protocol refused, for its own reason. -/
  | job (why : Hub.Job.Refusal)
  /-- Submit or finish: the identity was issued before. -/
  | identityReused
  /-- Finish: two follow-ups share an identity. -/
  | duplicateChild
  deriving DecidableEq, Repr

/-- The reason a refused step is refused. -/
def reason (tm : Timing) (s : State ι ω ρ β σ) : Event ι ω ρ β → Refusal
  | .job e => if Hub.Job.Allowed tm s.table e then .identityReused else .job (Hub.Job.reason tm s.table e)
  | .finish id claim result now children =>
    if Hub.Job.Allowed tm s.table (.complete id claim result now) then
      if (children.map Prod.fst).Nodup then .identityReused else .duplicateChild
    else .job (Hub.Job.reason tm s.table (.complete id claim result now))

/-- Decides a step, naming a reason when it refuses. -/
def check (tm : Timing) (s : State ι ω ρ β σ) (e : Event ι ω ρ β) : Except Refusal Unit :=
  if Allowed tm s e then .ok () else .error (reason tm s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {tm : Timing} {s : State ι ω ρ β σ} {e : Event ι ω ρ β} :
    check tm s e = .ok () ↔ Allowed tm s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run (tm : Timing) (body : β → σ → σ) (s : State ι ω ρ β σ) (events : List (Event ι ω ρ β)) :
    List (Option Refusal) × State ι ω ρ β σ :=
  Hub.Iam.replay (check tm) (apply tm body) s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (tm : Timing) (body : β → σ → σ) (s : State ι ω ρ β σ)
    (events : List (Event ι ω ρ β)) : Star (Step tm body) s (run tm body s events).2 :=
  Hub.Iam.replay_reaches (fun _ _ => check_iff.mp) s events

/-! ## The invariant -/

variable {tm : Timing} {body : β → σ → σ} {start : σ}

/-- What holds in every reachable state, for a run that began with the
domain `start`. -/
structure Inv (tm : Timing) (body : β → σ → σ) (start : σ) (s : State ι ω ρ β σ) : Prop where
  /-- The job table satisfies its own invariant. -/
  table : Hub.Job.Inv tm s.table
  /-- Every row's identity was issued. -/
  rows : ∀ j ∈ s.table.jobs, j.id ∈ s.issued
  /-- Every applied effect's identity was issued. -/
  known : ∀ x ∈ s.applied, x.1 ∈ s.issued
  /-- No identity's effect was applied twice. -/
  once : (s.applied.map Prod.fst).Nodup
  /-- A row whose effect was applied is terminal. -/
  final : ∀ x ∈ s.applied, ∀ j ∈ s.table.jobs, j.id = x.1 → j.phase.terminal = true
  /-- The domain is the applied bodies run one at a time, oldest first. -/
  serial : s.domain = s.applied.foldr (fun x d => body x.2 d) start

omit [DecidableEq ι] in
/-- The empty table satisfies the invariant. -/
theorem Inv.initial (tm : Timing) (body : β → σ → σ) (start : σ) :
    Inv tm body start (State.initial start : State ι ω ρ β σ) :=
  { table := Hub.Job.Inv.initial tm
    rows := fun _ h => by simp [State.initial, Hub.Job.State.initial] at h
    known := fun _ h => by simp [State.initial] at h
    once := List.nodup_nil
    final := fun _ h => by simp [State.initial] at h
    serial := rfl }

/-- A lawful row transition that changes only the table keeps the
invariant. -/
theorem Inv.retable {s : State ι ω ρ β σ} (inv : Inv tm body start s) (id : ι)
    {f : Job ι ω ρ β → Job ι ω ρ β} (lawful : Lawful tm s.table.jobs f) :
    Inv tm body start { s with table := s.table.update id f } := by
  have law := Hub.Job.touch_lawful lawful id
  refine ⟨inv.table.update id lawful, fun j' hj' => ?_, inv.known, inv.once,
    fun x hx j' hj' same => ?_, inv.serial⟩
  · obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hj'
    rw [law.id]
    exact inv.rows k hk
  · obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hj'
    rw [law.id] at same
    have done := inv.final x hx k hk same
    rw [law.settled k done]
    exact done

omit [DecidableEq ι] in
/-- A row that a claim number owns is not terminal. -/
theorem owned_live {j : Job ι ω ρ β} {claim : Nat} (mine : Hub.Job.owned claim j = true) :
    j.phase.terminal = false := by
  cases hp : j.phase <;> simp_all [Hub.Job.owned, Hub.Job.Phase.terminal]

/-- Every single job step keeps the invariant. -/
theorem Inv.basic (valid : tm.Valid) {s t : State ι ω ρ β σ} (inv : Inv tm body start s)
    (step : Basic tm body s t) : Inv tm body start t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | submit id payload needs =>
    obtain ⟨permitted, fresh⟩ := allowed
    refine ⟨inv.table.submit permitted, fun j hj => ?_,
      fun x hx => List.mem_cons_of_mem _ (inv.known x hx), inv.once, fun x hx j hj same => ?_,
      inv.serial⟩
    · simp only [applyJob, Hub.Job.apply, List.mem_append, List.mem_singleton] at hj
      rcases hj with old | rfl
      · exact List.mem_cons_of_mem _ (inv.rows j old)
      · exact List.mem_cons_self
    · simp only [applyJob, Hub.Job.apply, List.mem_append, List.mem_singleton] at hj
      rcases hj with old | rfl
      · exact inv.final x hx j old same
      · have named : id = x.1 := same
        exact absurd (named ▸ inv.known x hx) fresh
  | complete id claim result now =>
    have lawful := Hub.Job.completeRow_lawful (tm := tm) s.table.jobs claim result now
    have moved := inv.retable id lawful
    cases found : s.table.find id with
    | none =>
      simp only [applyJob, found]
      exact moved
    | some j =>
      obtain ⟨w, hw, wid, mine⟩ := allowed
      have live := owned_live mine
      have unapplied : id ∉ s.applied.map Prod.fst := by
        intro listed
        obtain ⟨x, hx, same⟩ := List.mem_map.mp listed
        have done := inv.final x hx w hw (wid.trans same.symm)
        rw [live] at done
        cases done
      simp only [applyJob, found]
      refine ⟨moved.table, moved.rows, fun x hx => ?_,
        List.nodup_cons.mpr ⟨unapplied, inv.once⟩, fun x hx j' hj' same => ?_, ?_⟩
      · rcases List.mem_cons.mp hx with rfl | earlier
        · exact wid ▸ inv.rows w hw
        · exact inv.known x earlier
      · rcases List.mem_cons.mp hx with rfl | earlier
        · obtain ⟨k, hk, rfl⟩ := List.mem_map.mp hj'
          have law := Hub.Job.touch_lawful lawful id
          rw [law.id] at same
          have isW : k = w := Hub.Job.unique_row inv.table.ids_unique hk hw (same.trans wid.symm)
          subst isW
          simp [Hub.Job.touch, same, Hub.Job.completeRow, mine, Hub.Job.Phase.terminal]
        · exact moved.final x earlier j' hj' same
      · simp only [List.foldr_cons]
        rw [inv.serial]
  | release id => exact inv.retable id (Hub.Job.releaseRow_lawful s.table.jobs)
  | claim id worker now =>
    exact inv.retable id (Hub.Job.claimRow_lawful valid s.table.jobs worker now)
  | heartbeat id claim now => exact inv.retable id (Hub.Job.beatRow_lawful s.table.jobs claim now)
  | fail id claim now => exact inv.retable id (Hub.Job.failRow_lawful s.table.jobs claim now)
  | lapse id now => exact inv.retable id (Hub.Job.lapseRow_lawful s.table.jobs now)
  | cascade id now => exact inv.retable id (Hub.Job.cascadeRow_lawful s.table.jobs now)
  | abandon id now => exact inv.retable id (Hub.Job.abandonRow_lawful s.table.jobs now)
  | prune id now =>
    have permitted : Hub.Job.Allowed tm s.table (.prune id now) := allowed
    refine ⟨inv.table.prune permitted, fun j hj => ?_, inv.known, inv.once,
      fun x hx j hj same => ?_, inv.serial⟩
    · simp only [applyJob, Hub.Job.apply, List.mem_filter] at hj
      exact inv.rows j hj.1
    · simp only [applyJob, Hub.Job.apply, List.mem_filter] at hj
      exact inv.final x hx j hj.1 same
  | crash worker => exact inv

/-- Inserting follow-ups with distinct, never-issued identities is a run of
single job steps. -/
theorem insertAll_run (valid : tm.Valid) :
    ∀ (children : List (ι × β)) (s : State ι ω ρ β σ), Inv tm body start s →
      (children.map Prod.fst).Nodup → (∀ child ∈ children, child.1 ∉ s.issued) →
      Star (Basic tm body) s (insertAll tm body s children)
  | [], s, _, _, _ => .refl s
  | child :: rest, s, inv, distinct, fresh => by
    have unissued := fresh child List.mem_cons_self
    have absent : ∀ j ∈ s.table.jobs, j.id ≠ child.1 :=
      fun j hj same => unissued (same ▸ inv.rows j hj)
    have step : Basic tm body s (applyJob tm body s (.submit child.1 child.2 [])) :=
      ⟨.submit child.1 child.2 [], ⟨⟨absent, fun _ h => nomatch h⟩, unissued⟩, rfl⟩
    have parts : child.1 ∉ rest.map Prod.fst ∧ (rest.map Prod.fst).Nodup :=
      List.nodup_cons.mp distinct
    refine Star.head step (insertAll_run valid rest _ (inv.basic valid step) parts.2 ?_)
    intro later mem listed
    simp only [applyJob] at listed
    rcases List.mem_cons.mp listed with same | old
    · exact parts.1 (same ▸ List.mem_map_of_mem mem)
    · exact fresh later (List.mem_cons_of_mem _ mem) old

/-- The completing transaction is a run of single job steps: the completion
followed by one submit per follow-up. Every safety property of single steps
therefore holds of it. -/
theorem finish_run (valid : tm.Valid) {s : State ι ω ρ β σ} (inv : Inv tm body start s)
    {id : ι} {claim : Nat} {result : ρ} {now : Nat} {children : List (ι × β)}
    (allowed : Allowed tm s (.finish id claim result now children)) :
    Star (Basic tm body) s (apply tm body s (.finish id claim result now children)) := by
  obtain ⟨permitted, distinct, fresh⟩ := allowed
  have step : Basic tm body s (applyJob tm body s (.complete id claim result now)) :=
    ⟨.complete id claim result now, permitted, rfl⟩
  refine Star.head step (insertAll_run valid children _ (inv.basic valid step) distinct ?_)
  intro child mem
  have kept : (applyJob tm body s (.complete id claim result now)).issued = s.issued := by
    simp only [applyJob]
    split <;> rfl
  rw [kept]
  exact fresh child mem

/-- Every step keeps the invariant. -/
theorem Inv.step (valid : tm.Valid) {s t : State ι ω ρ β σ} (inv : Inv tm body start s)
    (step : Step tm body s t) : Inv tm body start t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | job e => exact inv.basic valid ⟨e, allowed, rfl⟩
  | finish id claim result now children =>
    exact Star.invariant (inv := Inv tm body start) (fun _ _ held st => held.basic valid st)
      (finish_run valid inv allowed) inv

/-- The invariant holds in every reachable state. -/
theorem Inv.reach (valid : tm.Valid) {s : State ι ω ρ β σ}
    (run : Star (Step tm body) (State.initial start) s) : Inv tm body start s :=
  Star.invariant (inv := Inv tm body start) (fun _ _ held st => held.step valid st) run
    (Inv.initial tm body start)

/-! ## Safety -/

/-- **Concurrent equals sequential.** With any number of workers claiming,
crashing, being taken over, and completing in any interleaving, the domain
is exactly what applying the completed items' bodies one at a time, in the
order they completed, produces from the starting domain; and no item
appears twice in that order. -/
theorem serial_execution (valid : tm.Valid) {s : State ι ω ρ β σ}
    (run : Star (Step tm body) (State.initial start) s) :
    s.domain = s.applied.foldr (fun x d => body x.2 d) start ∧
      (s.applied.map Prod.fst).Nodup :=
  ⟨(Inv.reach valid run).serial, (Inv.reach valid run).once⟩

/-- No item's effect is applied twice. -/
theorem applied_once (valid : tm.Valid) {s : State ι ω ρ β σ}
    (run : Star (Step tm body) (State.initial start) s) : (s.applied.map Prod.fst).Nodup :=
  (Inv.reach valid run).once

omit [DecidableEq ι] in
/-- An item whose effect was applied is terminal for as long as its row
exists. -/
theorem applied_terminal {s : State ι ω ρ β σ} (inv : Inv tm body start s) {x : ι × β}
    (was : x ∈ s.applied) {j : Job ι ω ρ β} (hj : j ∈ s.table.jobs) (same : j.id = x.1) :
    j.phase.terminal = true :=
  inv.final x was j hj same

/-- A delivery for a job that has finished claims nothing: a redelivery
after completion is a no-op. -/
theorem redelivery_after_done_refused {s : State ι ω ρ β σ} (inv : Inv tm body start s)
    {j : Job ι ω ρ β} (hj : j ∈ s.table.jobs) (done : j.phase.terminal = true) (worker : ω)
    (now : Nat) : ¬ Allowed tm s (.job (.claim j.id worker now)) := by
  rintro ⟨k, hk, same, can⟩
  have isJ : k = j := Hub.Job.unique_row inv.table.ids_unique hk hj same
  subst isJ
  cases hp : k.phase <;> simp_all [Hub.Job.claimable, Hub.Job.Phase.terminal]

/-- A delivery for a job with no row claims nothing. Delivery never creates
a row, so a message that outlives its record, however late, runs nothing. -/
theorem delivery_without_record_refused {s : State ι ω ρ β σ} {id : ι}
    (absent : ∀ j ∈ s.table.jobs, j.id ≠ id) (worker : ω) (now : Nat) :
    ¬ Allowed tm s (.job (.claim id worker now)) := by
  rintro ⟨k, hk, same, _⟩
  exact absent k hk same

/-- An identity whose effect was applied can never be submitted again,
whether or not its row has been pruned. -/
theorem applied_never_resubmitted {s : State ι ω ρ β σ} (inv : Inv tm body start s)
    {x : ι × β} (was : x ∈ s.applied) (payload : β) (needs : List ι) :
    ¬ Allowed tm s (.job (.submit x.1 payload needs)) :=
  fun allowed => allowed.2 (inv.known x was)

/-- After a reclaim the previous owner is fenced out: its completion, alone
or with follow-ups, is refused, so its effect is not committed. -/
theorem takeover_fences_completion (valid : tm.Valid) {s : State ι ω ρ β σ}
    (inv : Inv tm body start s) {j : Job ι ω ρ β} (hj : j ∈ s.table.jobs) {worker : ω}
    {now : Nat} (allowed : Allowed tm s (.job (.claim j.id worker now))) (result : ρ)
    (later : Nat) (children : List (ι × β)) :
    ¬ Allowed tm (apply tm body s (.job (.claim j.id worker now)))
        (.job (.complete j.id j.claims result later)) ∧
      ¬ Allowed tm (apply tm body s (.job (.claim j.id worker now)))
        (.finish j.id j.claims result later children) := by
  have claimed : Hub.Job.Allowed tm s.table (.claim j.id worker now) := allowed
  have fenced :=
    (Hub.Job.reclaim_fences_old_owner valid inv.table hj claimed result later).2.1
  exact ⟨fenced, fun again => fenced again.1⟩

/-- A parent whose row is terminal cannot finish again, so its follow-ups
are inserted at most once. -/
theorem finish_once {s : State ι ω ρ β σ} (inv : Inv tm body start s) {j : Job ι ω ρ β}
    (hj : j ∈ s.table.jobs) (done : j.phase.terminal = true) (claim : Nat) (result : ρ)
    (now : Nat) (children : List (ι × β)) :
    ¬ Allowed tm s (.finish j.id claim result now children) := by
  rintro ⟨⟨k, hk, same, mine⟩, _⟩
  have isJ : k = j := Hub.Job.unique_row inv.table.ids_unique hk hj same
  subst isJ
  rw [owned_live mine] at done
  cases done

/-- A shutdown is a crash, and a crash changes nothing durable: the claim
stays until it expires and nothing is released. -/
theorem shutdown_is_crash (s : State ι ω ρ β σ) (worker : ω) :
    applyJob tm body s (.crash worker) = s :=
  rfl

end Steps

end Hub.Runtime.Loops
