import Hub.Base
import Hub.Sql.Guard

/-!
# Accepting a Worker's result

Exactly one database is authoritative, and in hybrid mode only the native
Hub commits to it. A Worker cannot write Hub SQL. What a Worker returns for
a storage work plan is **evidence**: native decides whether it may change
anything. This module is that decision for one piece of storage work (an
inventory, an inspection batch, a verification), and the proof that a
stale, replayed, or substituted result never changes current state.

## The work

The work inspects an ordered, duplicate-free list of `targets` (paths, or
the positions of a listing). It proceeds in pages. Native keeps, in SQL:

* the **current fences** (`Fence`): the placement and its resource version,
  the binding and its resource version, the binding snapshot revision, the
  authority admission generation, and the job generation (the claim number
  of the job row, `Hub.Job`). Topology changes, credential rotations,
  authority decisions, and a reclaim of the job each advance one of them;
* the **outstanding plan** (`Issued`): its identifier, the fences and cursor
  it was issued against, and its expiry on native's clock;
* the committed `cursor` and the `observed` evidence so far, in order;
* whether the work is `complete`.

## Steps

* `issue`. Native issues a plan from *current* state: the current fences,
  the committed cursor, a plan identifier never used before, and an expiry
  `lifetime` seconds ahead on its own clock. Issuing replaces whatever plan
  was outstanding. This is the only way a plan comes to exist: a plan that
  timed out or expired is **reissued, never extended**, and nothing a Worker
  holds can lengthen its life.
* `change`. Something advances a fence. Nothing else happens; the
  outstanding plan is now stale.
* `deliver`. A result arrives: from the Worker native called, from a retry,
  from an old call that finally returned, or from anyone else. It is
  committed only if (`Accepts`):
  1. it names the outstanding plan's identifier;
  2. it echoes that plan's placement, binding, their resource versions, and
     the snapshot revision;
  3. the outstanding plan's fences are still the current ones, and its
     cursor is still the committed one;
  4. the plan has not expired by native's clock;
  5. its page is well formed: it starts at the committed cursor, its `next`
     position is strictly later and within the targets, and its items are
     exactly the targets from `start` up to `next`, in order, none omitted;
  6. it is within the result size cap.
  Committing appends the page, moves the cursor to `next`, consumes the
  plan, and marks the work complete only when the cursor has reached the
  end.

## What backs each guard

One transaction (`guards`): a compare-and-swap on the job row covers the
job generation, the outstanding plan identifier, and the cursor (all three
are columns of that row, and the transaction advances the cursor and clears
the plan identifier); the placement, binding, and authority rows are locked
by an earlier statement of the same transaction, so their versions are
compared against rows that cannot change before commit.

## The Worker's side of a page

`page` is what an executor computes for a plan: the next `budget` targets
from the cursor, each with what it observed. It is a function of the plan
and the observed objects, so a retried call returns the same page
(`page_deterministic`), and any split of the work into pages assembles to
the same snapshot (`pages_assemble`). Reads may therefore be retried freely
against the exact object versions the plan names.

## No clock assumption

Safety here needs no bound on clock skew. The expiry is compared on
native's own clock against a time native wrote. Fences are compared for
equality.

## Theorems

* `Config.standard_valid`: the deployed constants satisfy the inequality.
* `check_iff`, `run_reaches`: the executable check accepts exactly the
  allowed steps; a replay takes only steps of the protocol.
* `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `accepted_exact`: a committed result named the outstanding plan, echoed
  its placement and binding, and arrived while its fences were current.
* `no_plan_refused`: with no outstanding plan, every result is refused.
* `foreign_plan_refused`: a result for any other plan is refused.
* `stale_refused`: once a fence has moved, every result for the outstanding
  plan is refused until native reissues.
* `substituted_refused`: a result echoing another placement, binding, or
  version is refused.
* `expired_refused`: a result arriving after the plan's expiry is refused.
* `replay_refused`: a result for a plan that was already committed is
  refused forever.
* `committed_once`: no plan's result is committed twice.
* `cursor_advances`: every committed page strictly advances the cursor.
* `observed_in_order`: the committed evidence covers exactly the targets
  before the cursor, in order.
* `complete_is_whole`: work marked complete covers every target, in order;
  a partial page is never committed as a complete inventory.
* `complete_final`: once complete, the evidence never changes.
* `issue_fresh`: a reissued plan has an identifier different from every
  earlier plan's.
* `change_keeps_evidence`: a fence change alters no committed evidence.
* `page_wellformed`, `page_deterministic`, `pages_assemble`: the executor's
  page is well formed, is a function of its inputs, and assembles to the
  same snapshot however the work is paged.
-/

namespace Hub.Runtime.Result

/-! ## Configuration -/

/-- The constants of result acceptance. -/
structure Config where
  /-- How long a plan lives, in seconds of native's clock. -/
  lifetime : Nat
  /-- The most bytes a result may carry. -/
  cap : Nat
  deriving DecidableEq, Repr

/-- The inequality liveness rests on. -/
structure Config.Valid (cfg : Config) : Prop where
  /-- A plan lives for some time. -/
  lifetime_pos : 0 < cfg.lifetime

/-- The deployed constants: 30 second plans and 256 KiB results. -/
def Config.standard : Config := { lifetime := 30, cap := 256 * 1024 }

/-- The deployed constants satisfy the inequality. -/
theorem Config.standard_valid : Config.standard.Valid :=
  ⟨by decide⟩

/-! ## State -/

variable {ι κ ν : Type}

/-- The SQL facts a plan is issued against and a result is accepted under. -/
structure Fence (ι : Type) where
  /-- The placement. -/
  placement : ι
  /-- The placement's resource version. -/
  placementVersion : Nat
  /-- The binding. -/
  binding : ι
  /-- The binding's resource version. -/
  bindingVersion : Nat
  /-- The binding snapshot revision. -/
  snapshot : Nat
  /-- The storage authority's admission generation. -/
  authority : Nat
  /-- The job generation: the claim number of the job row. -/
  job : Nat
  deriving DecidableEq, Repr

/-- A component of the fence. -/
inductive Part where
  /-- The placement's resource version. -/
  | placement
  /-- The binding's resource version. -/
  | binding
  /-- The binding snapshot revision. -/
  | snapshot
  /-- The authority admission generation. -/
  | authority
  /-- The job generation. -/
  | job
  deriving DecidableEq, Repr

/-- The fence after one component advances. -/
def Fence.bump (f : Fence ι) : Part → Fence ι
  | .placement => { f with placementVersion := f.placementVersion + 1 }
  | .binding => { f with bindingVersion := f.bindingVersion + 1 }
  | .snapshot => { f with snapshot := f.snapshot + 1 }
  | .authority => { f with authority := f.authority + 1 }
  | .job => { f with job := f.job + 1 }

/-- The plan native has outstanding. -/
structure Issued (ι : Type) where
  /-- The plan's identifier. -/
  planId : Nat
  /-- The fences it was issued against. -/
  fence : Fence ι
  /-- The cursor it was issued at. -/
  cursor : Nat
  /-- When it expires on native's clock. -/
  expires : Nat
  deriving DecidableEq, Repr

/-- A result as it arrives at the native Hub. -/
structure Result (ι κ ν : Type) where
  /-- The plan it answers. -/
  planId : Nat
  /-- The placement it was executed against. -/
  placement : ι
  /-- That placement's resource version, echoed from the plan. -/
  placementVersion : Nat
  /-- The binding it was executed against. -/
  binding : ι
  /-- That binding's resource version, echoed from the plan. -/
  bindingVersion : Nat
  /-- The snapshot revision used. -/
  snapshot : Nat
  /-- The position of the page's first item. -/
  start : Nat
  /-- The observations, in order. -/
  items : List (κ × ν)
  /-- The first position not returned. -/
  next : Nat
  /-- The size of the encoded result. -/
  bytes : Nat
  deriving DecidableEq, Repr

/-- Native's record of one piece of storage work. -/
structure State (ι κ ν : Type) where
  /-- What is to be inspected, in order. Fixed. -/
  targets : List κ
  /-- The current fences. -/
  current : Fence ι
  /-- The outstanding plan. -/
  issued : Option (Issued ι)
  /-- The next plan identifier. -/
  nextPlan : Nat
  /-- The committed position. -/
  cursor : Nat
  /-- The committed evidence, in order. -/
  observed : List (κ × ν)
  /-- Whether the work is complete. -/
  complete : Bool
  /-- The plans whose result was committed, newest first. Bookkeeping. -/
  commits : List Nat

/-- Work that has not started. Work with nothing to inspect is complete. -/
def State.initial (targets : List κ) (fence : Fence ι) : State ι κ ν :=
  { targets := targets, current := fence, issued := none, nextPlan := 0, cursor := 0,
    observed := [], complete := decide (0 = targets.length), commits := [] }

/-- One step. -/
inductive Event (ι κ ν : Type) where
  /-- Native issues a plan from current state, at its clock reading. -/
  | issue (clock : Nat)
  /-- A fence advances. -/
  | change (part : Part)
  /-- A result arrives, at native's clock reading. -/
  | deliver (clock : Nat) (result : Result ι κ ν)

/-- Whether a result's page is well formed against the committed state. -/
def WellFormed [DecidableEq κ] (s : State ι κ ν) (r : Result ι κ ν) : Prop :=
  r.start = s.cursor ∧ r.start < r.next ∧ r.next ≤ s.targets.length ∧
    r.items.map Prod.fst = (s.targets.drop r.start).take (r.next - r.start)

/-- Whether a result echoes a plan. -/
def Echoes (i : Issued ι) (r : Result ι κ ν) : Prop :=
  r.planId = i.planId ∧ r.placement = i.fence.placement ∧
    r.placementVersion = i.fence.placementVersion ∧ r.binding = i.fence.binding ∧
    r.bindingVersion = i.fence.bindingVersion ∧ r.snapshot = i.fence.snapshot

/-- Whether native commits a result against the outstanding plan `i`. -/
def Accepts [DecidableEq ι] [DecidableEq κ] (cfg : Config) (s : State ι κ ν) (clock : Nat)
    (r : Result ι κ ν) (i : Issued ι) : Prop :=
  Echoes i r ∧ i.fence = s.current ∧ i.cursor = s.cursor ∧ clock < i.expires ∧
    WellFormed s r ∧ r.bytes ≤ cfg.cap

/-- Acceptance is decided by comparisons. -/
instance [DecidableEq ι] [DecidableEq κ] (cfg : Config) (s : State ι κ ν) (clock : Nat)
    (r : Result ι κ ν) (i : Issued ι) : Decidable (Accepts cfg s clock r i) := by
  unfold Accepts Echoes WellFormed; infer_instance

/-- Whether a result is committed given the outstanding plan, if any. -/
def Delivers [DecidableEq ι] [DecidableEq κ] (cfg : Config) (s : State ι κ ν) (clock : Nat)
    (r : Result ι κ ν) : Option (Issued ι) → Prop
  | none => False
  | some i => Accepts cfg s clock r i

/-- Whether a result is committed is decidable. -/
instance [DecidableEq ι] [DecidableEq κ] (cfg : Config) (s : State ι κ ν) (clock : Nat)
    (r : Result ι κ ν) (outstanding : Option (Issued ι)) :
    Decidable (Delivers cfg s clock r outstanding) := by
  cases outstanding <;> unfold Delivers <;> infer_instance

/-- When a step may happen. -/
def Allowed [DecidableEq ι] [DecidableEq κ] (cfg : Config) (s : State ι κ ν) :
    Event ι κ ν → Prop
  | .issue _ => s.complete = false
  | .change _ => True
  | .deliver clock r => Delivers cfg s clock r s.issued

/-- Whether a step is allowed is decidable. -/
instance [DecidableEq ι] [DecidableEq κ] (cfg : Config) (s : State ι κ ν) (e : Event ι κ ν) :
    Decidable (Allowed cfg s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (cfg : Config) (s : State ι κ ν) : Event ι κ ν → State ι κ ν
  | .issue clock =>
    { s with
      issued := some ⟨s.nextPlan, s.current, s.cursor, clock + cfg.lifetime⟩
      nextPlan := s.nextPlan + 1 }
  | .change part => { s with current := s.current.bump part }
  | .deliver _ r =>
    { s with
      issued := none
      cursor := r.next
      observed := s.observed ++ r.items
      complete := decide (r.next = s.targets.length)
      commits := r.planId :: s.commits }

/-- One step of the system. -/
def Step [DecidableEq ι] [DecidableEq κ] (cfg : Config) (s t : State ι κ ν) : Prop :=
  ∃ e, Allowed cfg s e ∧ t = apply cfg s e

/-- The guards of the committing transaction. -/
def guards : List Hub.Sql.GuardDecl :=
  [{ transition := "deliver", guard := "the result names the outstanding plan",
     backing := .compareAndSwap, row := "job.plan_id" },
   { transition := "deliver", guard := "the job generation is the one the plan was issued under",
     backing := .compareAndSwap, row := "job.claims" },
   { transition := "deliver", guard := "the page starts at the committed cursor",
     backing := .compareAndSwap, row := "job.cursor" },
   { transition := "deliver", guard := "the placement resource version is unchanged",
     backing := .lockedRow, row := "surface_placements.resource_version" },
   { transition := "deliver", guard := "the binding resource version and snapshot are unchanged",
     backing := .lockedRow, row := "storage_bindings.resource_version" },
   { transition := "deliver", guard := "the authority admission generation is unchanged",
     backing := .lockedRow, row := "storage_authorities.desired_generation" },
   { transition := "issue", guard := "the work is not complete",
     backing := .compareAndSwap, row := "job.phase" }]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Issue: the work is complete. -/
  | alreadyComplete
  /-- Deliver: no plan is outstanding. -/
  | noPlan
  /-- Deliver: the result answers a different plan. -/
  | otherPlan
  /-- Deliver: the result echoes a different placement, binding, version,
  or snapshot than the plan named. -/
  | substituted
  /-- Deliver: a fence moved since the plan was issued. -/
  | stale
  /-- Deliver: the plan expired by native's clock. -/
  | expired
  /-- Deliver: the page does not start at the committed cursor. -/
  | wrongStart
  /-- Deliver: the page does not advance, or runs past the end. -/
  | badCursor
  /-- Deliver: the items are not exactly the next targets in order. -/
  | wrongItems
  /-- Deliver: the result exceeds the size cap. -/
  | tooLarge
  deriving DecidableEq, Repr

/-- The first failing reason in a list of diagnostics. -/
def firstFailure (fallback : Refusal) : List (Bool × Refusal) → Refusal
  | [] => fallback
  | (ok, why) :: rest => if ok then firstFailure fallback rest else why

/-- The reason a refused step is refused. -/
def reason [DecidableEq ι] [DecidableEq κ] (s : State ι κ ν) :
    Event ι κ ν → Refusal
  | .issue _ => .alreadyComplete
  | .change _ => .alreadyComplete
  | .deliver clock r =>
    match s.issued with
    | none => .noPlan
    | some i =>
      firstFailure .tooLarge
        [(decide (r.planId = i.planId), .otherPlan),
         (decide (r.placement = i.fence.placement ∧
            r.placementVersion = i.fence.placementVersion ∧ r.binding = i.fence.binding ∧
            r.bindingVersion = i.fence.bindingVersion ∧ r.snapshot = i.fence.snapshot),
           .substituted),
         (decide (i.fence = s.current ∧ i.cursor = s.cursor), .stale),
         (decide (clock < i.expires), .expired),
         (decide (r.start = s.cursor), .wrongStart),
         (decide (r.start < r.next ∧ r.next ≤ s.targets.length), .badCursor),
         (decide (r.items.map Prod.fst = (s.targets.drop r.start).take (r.next - r.start)),
           .wrongItems)]

/-- Decides a step, naming a reason when it refuses. -/
def check [DecidableEq ι] [DecidableEq κ] (cfg : Config) (s : State ι κ ν) (e : Event ι κ ν) :
    Except Refusal Unit :=
  if Allowed cfg s e then .ok () else .error (reason s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff [DecidableEq ι] [DecidableEq κ] {cfg : Config} {s : State ι κ ν}
    {e : Event ι κ ν} : check cfg s e = .ok () ↔ Allowed cfg s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps, recording for each whether it was accepted. A refused
step changes nothing and the replay continues. -/
def run [DecidableEq ι] [DecidableEq κ] (cfg : Config) (s : State ι κ ν) :
    List (Event ι κ ν) → List (Option Refusal) × State ι κ ν
  | [] => ([], s)
  | e :: rest =>
    match check cfg s e with
    | .ok () => (none :: (run cfg (apply cfg s e) rest).1, (run cfg (apply cfg s e) rest).2)
    | .error why => (some why :: (run cfg s rest).1, (run cfg s rest).2)

/-- A replay takes only steps of the protocol. -/
theorem run_reaches [DecidableEq ι] [DecidableEq κ] (cfg : Config) :
    ∀ (events : List (Event ι κ ν)) (s : State ι κ ν), Star (Step cfg) s (run cfg s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [run]
    split
    · next accepted =>
      exact Star.head ⟨e, check_iff.mp accepted, rfl⟩ (run_reaches cfg rest _)
    · exact run_reaches cfg rest s

/-! ## The invariant -/

section Invariant

variable [DecidableEq ι] [DecidableEq κ] {cfg : Config}

/-- What holds in every reachable state. -/
structure Inv (s : State ι κ ν) : Prop where
  /-- The committed evidence covers exactly the targets before the cursor,
  in order. -/
  covered : s.observed.map Prod.fst = s.targets.take s.cursor
  /-- The cursor is within the targets. -/
  within : s.cursor ≤ s.targets.length
  /-- The work is complete exactly when the cursor is at the end. -/
  whole : s.complete = decide (s.cursor = s.targets.length)
  /-- No plan was committed twice. -/
  once : s.commits.Nodup
  /-- Every committed plan identifier was issued. -/
  minted : ∀ id ∈ s.commits, id < s.nextPlan
  /-- The outstanding plan was issued and has not been committed. -/
  outstanding : ∀ i, s.issued = some i → i.planId < s.nextPlan ∧ i.planId ∉ s.commits
  /-- Complete work has no outstanding plan. -/
  settled : s.complete = true → s.issued = none

omit [DecidableEq ι] [DecidableEq κ] in
/-- Work that has not started satisfies the invariant. -/
theorem Inv.initial (targets : List κ) (fence : Fence ι) :
    Inv (State.initial targets fence : State ι κ ν) :=
  ⟨by simp [State.initial], Nat.zero_le _, rfl, List.nodup_nil,
    fun _ mem => absurd mem List.not_mem_nil, fun _ h => by simp [State.initial] at h,
    fun _ => rfl⟩

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State ι κ ν} (inv : Inv s) (step : Step cfg s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | issue clock =>
    have open_ : s.complete = false := allowed
    refine ⟨inv.covered, inv.within, inv.whole, inv.once,
      fun id mem => Nat.lt_succ_of_lt (inv.minted id mem), fun i h => ?_, fun done => ?_⟩
    · simp only [apply, Option.some.injEq] at h
      subst h
      exact ⟨Nat.lt_succ_self _, fun mem => Nat.lt_irrefl _ (inv.minted _ mem)⟩
    · simp only [apply] at done
      rw [open_] at done
      cases done
  | change part =>
    exact ⟨inv.covered, inv.within, inv.whole, inv.once, inv.minted, inv.outstanding,
      inv.settled⟩
  | deliver clock r =>
    cases held : s.issued with
    | none => simp [Allowed, held, Delivers] at allowed
    | some i =>
      simp only [Allowed, held, Delivers] at allowed
      obtain ⟨⟨named, _⟩, _, _, _, ⟨start, advances, inside, items⟩, _⟩ := allowed
      have fresh := inv.outstanding i held
      refine ⟨?_, inside, rfl, List.nodup_cons.mpr ⟨named ▸ fresh.2, inv.once⟩,
        fun id mem => ?_, fun _ h => by simp [apply] at h, fun _ => rfl⟩
      · simp only [apply, List.map_append, inv.covered, items, start]
        have split : r.next = s.cursor + (r.next - s.cursor) := by omega
        rw [split, List.take_add]
        simp
      · rcases List.mem_cons.mp mem with rfl | earlier
        · exact named ▸ fresh.1
        · exact inv.minted id earlier

/-- The invariant holds in every state reachable from one that satisfies
it. -/
theorem Inv.reach {s t : State ι κ ν} (run : Star (Step cfg) s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ held step => Inv.step held step) run inv

/-! ## A result is evidence -/

/-- A committed result named the outstanding plan, echoed its placement,
binding, versions, and snapshot, and arrived while that plan's fences and
cursor were the current ones and before it expired. -/
theorem accepted_exact {s : State ι κ ν} {clock : Nat} {r : Result ι κ ν}
    (allowed : Allowed cfg s (.deliver clock r)) :
    ∃ i, s.issued = some i ∧ Echoes i r ∧ i.fence = s.current ∧ i.cursor = s.cursor ∧
      clock < i.expires := by
  cases held : s.issued with
  | none => simp [Allowed, held, Delivers] at allowed
  | some i =>
    simp only [Allowed, held, Delivers] at allowed
    exact ⟨i, rfl, allowed.1, allowed.2.1, allowed.2.2.1, allowed.2.2.2.1⟩

/-- With no outstanding plan, every result is refused. -/
theorem no_plan_refused {s : State ι κ ν} (idle : s.issued = none) (clock : Nat)
    (r : Result ι κ ν) : ¬ Allowed cfg s (.deliver clock r) := by
  simp [Allowed, idle, Delivers]

/-- A result for any plan but the outstanding one is refused. -/
theorem foreign_plan_refused {s : State ι κ ν} {i : Issued ι} (held : s.issued = some i)
    (clock : Nat) {r : Result ι κ ν} (other : r.planId ≠ i.planId) :
    ¬ Allowed cfg s (.deliver clock r) := by
  intro allowed
  simp only [Allowed, held, Delivers] at allowed
  exact other allowed.1.1

/-- Once a fence has moved, every result for the outstanding plan is
refused, whatever it contains and whenever it arrives. Native must reissue
from current state. -/
theorem stale_refused {s : State ι κ ν} {i : Issued ι} (held : s.issued = some i)
    (moved : i.fence ≠ s.current) (clock : Nat) (r : Result ι κ ν) :
    ¬ Allowed cfg s (.deliver clock r) := by
  intro allowed
  simp only [Allowed, held, Delivers] at allowed
  exact moved allowed.2.1

/-- A result that echoes another placement, binding, version, or snapshot
than the plan named is refused: an executor cannot substitute what it
worked on. -/
theorem substituted_refused {s : State ι κ ν} {i : Issued ι} (held : s.issued = some i)
    (clock : Nat) {r : Result ι κ ν}
    (differs : r.placement ≠ i.fence.placement ∨
      r.placementVersion ≠ i.fence.placementVersion ∨ r.binding ≠ i.fence.binding ∨
      r.bindingVersion ≠ i.fence.bindingVersion ∨ r.snapshot ≠ i.fence.snapshot) :
    ¬ Allowed cfg s (.deliver clock r) := by
  intro allowed
  simp only [Allowed, held, Delivers] at allowed
  obtain ⟨⟨_, a, b, c, d, e⟩, _⟩ := allowed
  rcases differs with w | w | w | w | w
  · exact w a
  · exact w b
  · exact w c
  · exact w d
  · exact w e

/-- A result that arrives at or after the plan's expiry on native's clock is
refused. -/
theorem expired_refused {s : State ι κ ν} {i : Issued ι} (held : s.issued = some i)
    {clock : Nat} (past : i.expires ≤ clock) (r : Result ι κ ν) :
    ¬ Allowed cfg s (.deliver clock r) := by
  intro allowed
  simp only [Allowed, held, Delivers] at allowed
  have := allowed.2.2.2.1
  omega

/-- A result for a plan that was already committed is refused forever: a
replayed result changes nothing. -/
theorem replay_refused {s : State ι κ ν} (inv : Inv s) (clock : Nat) {r : Result ι κ ν}
    (was : r.planId ∈ s.commits) : ¬ Allowed cfg s (.deliver clock r) := by
  intro allowed
  obtain ⟨i, held, ⟨named, _⟩, _⟩ := accepted_exact allowed
  exact (inv.outstanding i held).2 (named ▸ was)

omit [DecidableEq ι] [DecidableEq κ] in
/-- No plan's result is committed twice. -/
theorem committed_once {s : State ι κ ν} (inv : Inv s) : s.commits.Nodup :=
  inv.once

/-- Every committed page strictly advances the cursor. -/
theorem cursor_advances {s : State ι κ ν} {clock : Nat} {r : Result ι κ ν}
    (allowed : Allowed cfg s (.deliver clock r)) :
    s.cursor < (apply cfg s (.deliver clock r)).cursor := by
  cases held : s.issued with
  | none => simp [Allowed, held, Delivers] at allowed
  | some i =>
    simp only [Allowed, held, Delivers] at allowed
    obtain ⟨_, _, _, _, ⟨start, advances, _⟩, _⟩ := allowed
    simp only [apply]
    omega

omit [DecidableEq ι] [DecidableEq κ] in
/-- The committed evidence covers exactly the targets before the cursor, in
order: no position is omitted, repeated, or reordered. -/
theorem observed_in_order {s : State ι κ ν} (inv : Inv s) :
    s.observed.map Prod.fst = s.targets.take s.cursor :=
  inv.covered

omit [DecidableEq ι] [DecidableEq κ] in
/-- Work marked complete covers every target, in order. A partial page is
never committed as a complete inventory. -/
theorem complete_is_whole {s : State ι κ ν} (inv : Inv s) (done : s.complete = true) :
    s.observed.map Prod.fst = s.targets := by
  have at_end : s.cursor = s.targets.length := by
    have := inv.whole
    rw [done] at this
    exact of_decide_eq_true this.symm
  rw [inv.covered, at_end, List.take_length]

/-- Once the work is complete its evidence never changes: no result is
accepted and no plan is issued. -/
theorem complete_final {s t : State ι κ ν} (inv : Inv s) (done : s.complete = true)
    (step : Step cfg s t) : t.observed = s.observed ∧ t.complete = true := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | issue clock =>
    have open_ : s.complete = false := allowed
    rw [done] at open_
    cases open_
  | change part => exact ⟨rfl, done⟩
  | deliver clock r => exact absurd allowed (no_plan_refused (inv.settled done) clock r)

omit [DecidableEq ι] [DecidableEq κ] in
/-- A reissued plan has an identifier different from the plan it replaces
and from every plan ever committed. Nothing addressed to an earlier plan
can be accepted for it. -/
theorem issue_fresh {s : State ι κ ν} (inv : Inv s) (clock : Nat) :
    ∃ i, (apply cfg s (.issue clock)).issued = some i ∧ i.planId ∉ s.commits ∧
      (∀ old, s.issued = some old → old.planId ≠ i.planId) ∧ i.fence = s.current ∧
      i.cursor = s.cursor :=
  ⟨_, rfl, fun mem => Nat.lt_irrefl _ (inv.minted _ mem),
    fun old held same => Nat.lt_irrefl _ (same ▸ (inv.outstanding old held).1), rfl, rfl⟩

omit [DecidableEq ι] [DecidableEq κ] in
/-- A fence change alters no committed evidence. -/
theorem change_keeps_evidence (s : State ι κ ν) (part : Part) :
    (apply cfg s (.change part)).observed = s.observed ∧
      (apply cfg s (.change part)).cursor = s.cursor :=
  ⟨rfl, rfl⟩

end Invariant

/-! ## The executor's page -/

/-- The page an executor computes: the next `budget` targets from the
cursor, each with what it observed. -/
def page (observe : κ → ν) (targets : List κ) (cursor budget : Nat) : List (κ × ν) :=
  ((targets.drop cursor).take budget).map fun k => (k, observe k)

/-- An executor's page lists exactly the next targets, in order. -/
theorem page_wellformed (observe : κ → ν) (targets : List κ) (cursor budget : Nat) :
    (page observe targets cursor budget).map Prod.fst = (targets.drop cursor).take budget := by
  simp [page, Function.comp_def]

/-- A page is a function of the plan and the objects observed: a retried
call against the same object versions returns the same page. -/
theorem page_deterministic {observe again : κ → ν} (same : ∀ k, observe k = again k)
    (targets : List κ) (cursor budget : Nat) :
    page observe targets cursor budget = page again targets cursor budget := by
  simp [page, same]

/-- However the work is split into pages, the pages assemble to the same
snapshot: a page of `first` targets followed by a page of `second` from
where it stopped is the single page of `first + second`. -/
theorem pages_assemble (observe : κ → ν) (targets : List κ) (cursor first second : Nat) :
    page observe targets cursor first ++ page observe targets (cursor + first) second =
      page observe targets cursor (first + second) := by
  simp only [page, ← List.map_append]
  congr 1
  rw [List.take_add, List.drop_drop]

end Hub.Runtime.Result
