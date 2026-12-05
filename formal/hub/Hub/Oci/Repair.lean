import Hub.Oci.Catalog
import Hub.Sql.Guard

/-!
# Repairing untracked objects

An inventory can find objects that nothing in the database accounts for: no
catalog row has the digest and no pusher holds a claim on it
(`Hub.Oci.Inventory.classify`). They are left by crashes between a write to
the provider and the transaction that would have recorded it. A repair plan
(`oci_untracked_repair_plans`) deletes them.

```text
 planned --apply--> applying --finish--> executed
    |
    | abort, expire
    v
 aborted
```

* **Plan.** A plan lists targets (placement, digest, upload version) taken
  from one inventory generation, and stores the registry mutation epoch that
  generation was built at. Planning deletes nothing.
* **Apply.** `apply` is one transaction. It commits only if the plan has not
  expired, the registry is not locked by a garbage-collection run or fenced
  by a deletion, and the mutation epoch still equals the plan's. Every
  writer that could catalogue or claim one of the digests advances the
  epoch, so at that instant every target is still untracked. The transaction
  records one delete intent per target (the `repair` step of `Hub.Oci.Gc`)
  and one placement action per target.
* **Execute.** Each action is a `Hub.Job` job (`Hub.Oci.Actions`): sent,
  then confirmed or dead. `finish` marks the plan executed when every action
  is terminal.

An applied plan is never cancelled, because its delete requests may be in
flight. It always has an exit instead: each action can be given up, which
records the object as leaked, and then the plan finishes
(`applying_can_execute`). A plan nobody applies expires (`planned_can_abort`).

## What backs each guard

`guards_backed` lists them. The freshness of the plan is the epoch on the
registry state row, compared in the applying statement.

## Theorems

* `check_sound`, `check_complete`, `trace_reaches`: the decision accepts
  exactly the allowed steps and a replay takes only steps of the protocol.
* `guards_backed`: every guard is backed.
* `mutation_voids_plan`: after any catalog-affecting writer, the plan cannot
  be applied.
* `busy_blocks_apply`: a locked or fenced registry refuses the plan.
* `unapplied_sends_nothing`: no delete is sent for a plan that was not
  applied.
* `Inv.initial`, `Inv.step`, `Inv.reach`, `executed_accounts`: an executed
  plan has every action confirmed or dead.
* `terminal_final`: an executed or aborted plan never changes.
* `planned_can_abort`, `actions_can_settle`, `applying_can_execute`: every
  plan reaches `executed` or `aborted`.
-/

namespace Hub.Oci.Repair

/-! ## State -/

/-- Where a repair plan is. -/
inductive Phase where
  /-- Built from an inventory; nothing recorded for deletion. -/
  | planned
  /-- Delete intents and actions are recorded; deletes may be in flight. -/
  | applying
  /-- Every action is confirmed or dead. Terminal. -/
  | executed
  /-- Withdrawn or expired before it was applied. Terminal. -/
  | aborted
  deriving DecidableEq, Repr

/-- Whether a phase is terminal. -/
def Phase.terminal : Phase → Bool
  | .executed | .aborted => true
  | .planned | .applying => false

/-- One repair plan and the registry facts its steps compare. -/
structure State where
  /-- Where the plan is. -/
  phase : Phase
  /-- The registry mutation epoch the plan's inventory was built at. -/
  captured : Nat
  /-- The registry mutation epoch now. -/
  epoch : Nat
  /-- Whether a garbage-collection run holds the registry lock or a deletion
  holds the purge fence. -/
  busy : Bool
  /-- When an unapplied plan expires. -/
  expires : Nat
  /-- One action per target. -/
  actions : List Action
  deriving DecidableEq, Repr

/-- A plan just built at the current epoch. -/
def State.initial (epoch expires : Nat) (actions : List Action) : State :=
  { phase := .planned, captured := epoch, epoch, busy := false, expires, actions }

/-- One step of an operator, a worker, or another writer of the registry. -/
inductive Event where
  /-- A catalog-affecting writer of the registry commits. -/
  | mutate
  /-- A garbage-collection run or a deletion takes or releases the
  registry. -/
  | setBusy (busy : Bool)
  /-- The plan is applied at a reading. -/
  | apply (now : Nat)
  /-- An operator withdraws an unapplied plan. -/
  | abort
  /-- An unapplied plan expires. -/
  | expire (now : Nat)
  /-- A worker claims action `i` and may send its delete. -/
  | send (i : Nat)
  /-- The provider confirmed the object of action `i` deleted or absent. -/
  | confirm (i : Nat)
  /-- Action `i` ran out of attempts; its object is recorded as leaked. -/
  | giveUp (i : Nat)
  /-- Every action is terminal: the plan is executed. -/
  | finish
  deriving DecidableEq, Repr

/-! ## Guards and effects -/

/-- Whether action `i` exists and its phase passes a test. -/
def actionIs (s : State) (i : Nat) (test : ActionPhase → Bool) : Bool :=
  match s.actions[i]? with
  | some a => test a.phase
  | none => false

/-- Whether a step may happen.

* `mutate`, `setBusy`: always; they are other writers.
* `apply`: the plan is planned and not expired, the registry is not busy,
  and the epoch is the plan's.
* `abort`: the plan is planned.
* `expire`: the plan is planned and its expiry has passed.
* `send`: the plan is applying and the action is waiting.
* `confirm`: the plan is applying and the action is sent.
* `giveUp`: the plan is applying and the action is not terminal.
* `finish`: the plan is applying and every action is terminal. -/
def guard (s : State) : Event → Bool
  | .mutate | .setBusy _ => true
  | .apply now =>
    s.phase == .planned && decide (now < s.expires) && !s.busy && s.captured == s.epoch
  | .abort => s.phase == .planned
  | .expire now => s.phase == .planned && decide (s.expires ≤ now)
  | .send i => s.phase == .applying && actionIs s i fun p => p == .waiting
  | .confirm i => s.phase == .applying && actionIs s i fun p => p == .sent
  | .giveUp i => s.phase == .applying && actionIs s i fun p => !p.terminal
  | .finish => s.phase == .applying && s.actions.all fun a => a.phase.terminal

/-- A step may happen when its guard holds. -/
def Allowed (s : State) (e : Event) : Prop :=
  guard s e = true

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  unfold Allowed; infer_instance

/-- The plan with the phase of action `i` replaced. -/
def State.setAction (s : State) (i : Nat) (phase : ActionPhase) : State :=
  match s.actions[i]? with
  | some a => { s with actions := s.actions.set i { a with phase } }
  | none => s

/-- What a step does. -/
def apply (s : State) : Event → State
  | .mutate => { s with epoch := s.epoch + 1 }
  | .setBusy busy => { s with busy }
  | .apply _ => { s with phase := .applying }
  | .abort | .expire _ => { s with phase := .aborted }
  | .send i => s.setAction i .sent
  | .confirm i => s.setAction i .confirmed
  | .giveUp i => s.setAction i .dead
  | .finish => { s with phase := .executed }

/-- One step. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The plan is not planned. -/
  | notPlanned
  /-- Apply: the plan expired. -/
  | planExpired
  /-- Apply: a garbage-collection run or a deletion holds the registry. -/
  | registryBusy
  /-- Apply: a writer changed the registry since the plan's inventory. Take
  a new inventory and plan again. -/
  | staleEpoch
  /-- Expire: the expiry has not passed. -/
  | notExpired
  /-- The plan is not applying. -/
  | notApplying
  /-- There is no action at this position. -/
  | noSuchAction
  /-- Send: the action is not waiting. -/
  | notWaiting
  /-- Confirm: the action is not sent. -/
  | notSent
  /-- Give up: the action is already terminal. -/
  | alreadyTerminal
  /-- Finish: some action is not terminal. -/
  | actionsPending
  deriving DecidableEq, Repr

/-- The reason a refused action step is refused. -/
def actionReason (s : State) (i : Nat) (otherwise : Refusal) : Refusal :=
  if s.phase != .applying then .notApplying
  else
    match s.actions[i]? with
    | none => .noSuchAction
    | some _ => otherwise

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .mutate | .setBusy _ | .abort => .notPlanned
  | .apply now =>
    if s.phase != .planned then .notPlanned
    else if s.expires ≤ now then .planExpired
    else if s.busy then .registryBusy
    else .staleEpoch
  | .expire _ => if s.phase != .planned then .notPlanned else .notExpired
  | .send i => actionReason s i .notWaiting
  | .confirm i => actionReason s i .notSent
  | .giveUp i => actionReason s i .alreadyTerminal
  | .finish => if s.phase != .applying then .notApplying else .actionsPending

/-- Decides whether a step is allowed, and says why not. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  if guard s e then .ok () else .error (reason s e)

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check s e = .ok ()) : Allowed s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (allowed : Allowed s e) : check s e = .ok () := by
  unfold Allowed at allowed
  simp [check, allowed]

/-- Replays steps from a state, recording for each whether it was accepted. A
refused step changes nothing and the replay continues. -/
def trace (s : State) : List Event → List (Except Refusal Unit) × State
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () => (.ok () :: (trace (apply s e) rest).1, (trace (apply s e) rest).2)
    | .error why => (.error why :: (trace s rest).1, (trace s rest).2)

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches : ∀ (events : List Event) (s : State), Star Step s (trace s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

open Hub.Sql in
/-- Every guard of the plan's statements, with what backs it. -/
def guards : List GuardDecl :=
  [ ⟨"apply", "the plan is planned and not expired", .compareAndSwap,
      "oci_untracked_repair_plans.state, expires_at"⟩,
    ⟨"apply", "the registry is not locked or fenced", .compareAndSwap,
      "oci_registry_state.gc_run_id, purge_operation_id, on the row the statement updates"⟩,
    ⟨"apply", "no writer committed since the plan's inventory", .compareAndSwap,
      "oci_registry_state.mutation_epoch, on the row the statement updates"⟩,
    ⟨"abort", "the plan is planned", .compareAndSwap, "oci_untracked_repair_plans.state"⟩,
    ⟨"expire", "the plan is planned and expired", .compareAndSwap,
      "oci_untracked_repair_plans.state, expires_at"⟩,
    ⟨"send", "the action is waiting", .compareAndSwap, "the action's job row"⟩,
    ⟨"confirm", "the action is sent under this claim", .compareAndSwap, "the action's job row"⟩,
    ⟨"finish", "the plan is applying", .compareAndSwap, "oci_untracked_repair_plans.state"⟩,
    ⟨"finish", "every action is terminal", .stableFact, "a terminal job never changes"⟩ ]

/-- No guard of the repair plan is an unprotected snapshot read. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## Safety -/

variable {s : State}

/-- **Any catalog-affecting writer voids the plan.** After one commits, the
plan cannot be applied at any reading: a digest it lists may have been
catalogued or claimed since. -/
theorem mutation_voids_plan (fresh : s.captured ≤ s.epoch) (now : Nat) :
    ¬ Allowed (apply s .mutate) (.apply now) := by
  have : s.captured ≠ s.epoch + 1 := by omega
  simp [Allowed, guard, apply, this]

/-- A registry held by a garbage-collection run or a deletion refuses the
plan. -/
theorem busy_blocks_apply (busy : s.busy = true) (now : Nat) : ¬ Allowed s (.apply now) := by
  simp [Allowed, guard, busy]

/-- No delete is sent for a plan that was not applied. -/
theorem unapplied_sends_nothing (unapplied : s.phase ≠ .applying) (i : Nat) :
    ¬ Allowed s (.send i) := by
  simp [Allowed, guard, unapplied]

/-- What every reachable plan satisfies: an executed plan has every action
terminal. -/
def Inv (s : State) : Prop :=
  s.phase = .executed → s.actions.all (fun a => a.phase.terminal) = true

/-- A new plan satisfies the invariant. -/
theorem Inv.initial (epoch expires : Nat) (actions : List Action) :
    Inv (State.initial epoch expires actions) := by
  intro h
  cases h

/-- Every step preserves the invariant. -/
theorem Inv.step {t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, ok, rfl⟩ := step
  have busyAction : ∀ i phase, s.phase = .applying → Inv (s.setAction i phase) := by
    intro i phase applying done
    have same : (s.setAction i phase).phase = s.phase := by
      unfold State.setAction
      split <;> rfl
    rw [same, applying] at done
    cases done
  cases e with
  | mutate => exact inv
  | setBusy busy => exact inv
  | apply now => intro h; cases h
  | abort => intro h; cases h
  | expire now => intro h; cases h
  | send i =>
    simp only [Allowed, guard, Bool.and_eq_true, beq_iff_eq] at ok
    exact busyAction i _ ok.1
  | confirm i =>
    simp only [Allowed, guard, Bool.and_eq_true, beq_iff_eq] at ok
    exact busyAction i _ ok.1
  | giveUp i =>
    simp only [Allowed, guard, Bool.and_eq_true, beq_iff_eq] at ok
    exact busyAction i _ ok.1
  | finish =>
    simp only [Allowed, guard, Bool.and_eq_true] at ok
    exact fun _ => ok.2

/-- The invariant holds in every state reachable from one that satisfies
it. -/
theorem Inv.reach {t : State} (run : Star Step s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => Inv.step i st) run inv

/-- **An executed plan accounts for every target.** Each action is confirmed
or dead; none is waiting or in flight. -/
theorem executed_accounts {epoch expires : Nat} {actions : List Action} {t : State}
    (run : Star Step (State.initial epoch expires actions) t) (executed : t.phase = .executed) :
    ∀ a ∈ t.actions, a.phase = .confirmed ∨ a.phase = .dead := by
  intro a ha
  have done := List.all_eq_true.mp (Inv.reach run (Inv.initial epoch expires actions) executed) a ha
  cases phase : a.phase <;> simp_all [ActionPhase.terminal]

/-- An executed or aborted plan never changes phase and its actions never
change. -/
theorem terminal_final {t : State} (step : Step s t) (done : s.phase.terminal = true) :
    t.phase = s.phase ∧ t.actions = s.actions := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e <;> simp only [Allowed, guard, Bool.and_eq_true, beq_iff_eq] at ok <;>
    first
    | exact ⟨rfl, rfl⟩
    | (exfalso
       first
       | (rw [ok] at done; cases done)
       | (rw [ok.1] at done; cases done)
       | (rw [ok.1.1] at done; cases done)
       | (rw [ok.1.1.1] at done; cases done))

/-! ## Exits -/

/-- **A plan nobody applies can be ended.** An unapplied plan can be aborted
with no other condition. -/
theorem planned_can_abort (planned : s.phase = .planned) :
    CanReach Step (fun t => t.phase = .aborted) s :=
  CanReach.after ⟨.abort, by simp [Allowed, guard, planned], rfl⟩ (CanReach.now rfl)

/-- Every unfinished action of an applying plan can be brought to a terminal
phase. -/
theorem actions_can_settle :
    ∀ (n : Nat) (s : State), s.phase = .applying → pending s.actions = n →
      CanReach Step (fun t => t.phase = .applying ∧ pending t.actions = 0) s := by
  intro n
  induction n using Nat.strongRecOn with
  | _ n ih =>
    intro s applying count
    by_cases done : n = 0
    · exact CanReach.now ⟨applying, count.trans done⟩
    · obtain ⟨i, a, found, live⟩ := pending_pos s.actions (by omega)
      have ok : Allowed s (.giveUp i) := by simp [Allowed, guard, applying, actionIs, found, live]
      have eq : apply s (.giveUp i) =
          { s with actions := s.actions.set i { a with phase := .dead } } := by
        simp only [apply, State.setAction, found]
      have fewer : pending (apply s (.giveUp i)).actions < n := by
        rw [eq, ← count]
        exact pending_set_lt s.actions i a found live
      refine CanReach.after ⟨.giveUp i, ok, rfl⟩ (ih _ fewer _ ?_ rfl)
      rw [eq]
      exact applying

/-- **An applying plan always has an exit.** Whatever its workers did and
whatever the provider answers, some continuation executes it: each action
still open is given up, recording its object as leaked, and the plan
finishes. -/
theorem applying_can_execute (applying : s.phase = .applying) :
    CanReach Step (fun t => t.phase = .executed) s := by
  obtain ⟨t, reach, stillApplying, zero⟩ := actions_can_settle _ s applying rfl
  refine CanReach.extend reach ?_
  have ok : Allowed t .finish := by
    simp only [Allowed, guard, stillApplying, beq_self_eq_true, Bool.true_and]
    exact pending_zero t.actions zero
  exact CanReach.after ⟨.finish, ok, rfl⟩ (CanReach.now rfl)

end Hub.Oci.Repair
