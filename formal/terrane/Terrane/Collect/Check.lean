import Terrane.Collect

/-!
# Deciding the collector protocol's steps

`Terrane.Collect` says when a step is allowed as a proposition. This module
decides it. `check` answers for one step in one state: accepted, or refused
with the first reason that applies (`Refusal`). It is what a gateway and a
collector evaluate before acting, and what the reference executable prints.

The conditions that quantify over the object graph (a commit's closure, a
mark's completeness) are decided by walking the graph with `Store.closure?`,
which spends fuel. A walk that runs out refuses with `outOfFuel`; it never
accepts. Apart from that one answer `check` is exact: it accepts a step only
if the step is allowed (`check_sound`), and it refuses a step only if the
step is not allowed (`check_complete`).

`replay` runs a list of steps through `check` and `Collect.apply`. A refused
step changes nothing. Its result is a state the protocol reaches
(`replay_reaches`), so every theorem of `Terrane.Collect` holds of it.

## Theorems

* `check_sound`: a step `check` accepts is allowed.
* `check_complete`: an allowed step is accepted, unless a walk ran out of fuel.
* `check_exact`: a refusal for any reason but fuel means the step is not allowed.
* `replay_reaches`: a replay takes only steps of the protocol.
-/

namespace Terrane.Collect

open Terrane.Store

/-- Why a step is refused. -/
inductive Refusal where
  /-- `has`: no pack without a tombstone holds the object. -/
  | notResolvable
  /-- Read: no ref of this name holds a commit. -/
  | noSuchRef
  /-- Commit: the writer has no session. -/
  | noSession
  /-- Commit: the session is older than the commit window. -/
  | windowExpired
  /-- Read or commit: the ref does not hold the value named. -/
  | refMoved
  /-- Commit: the swap claims to descend, and the new commit does not reach
  the value it replaces. -/
  | notDescendant
  /-- Commit: an object under the new commit is not known to the session,
  not under the replaced value, and not under a commit the session read. -/
  | closureMissing
  /-- The graph walk ran out of fuel. -/
  | outOfFuel
  /-- A collector step named an epoch that is not the lease's. -/
  | staleLease
  /-- Mark: the mark omits an object a listed ref reaches. -/
  | incompleteMark
  /-- Tombstone or delete: the lease holder has no mark. -/
  | noMark
  /-- MarkEnd: no in-flight non-atomic mark was started (`markStart`). -/
  | noMarkStarted
  /-- MarkEnd: Phase 1 ref snapshot exceeded `Timing.markBudget`. -/
  | markBudgetExceeded
  /-- Tombstone: the current mark was taken before the pack's grace window expired (`p.born + tm.grace ≤ m.taken` failed). -/
  | staleMark
  /-- No pack has this identifier. -/
  | noSuchPack
  /-- Tombstone: the pack already has one. -/
  | alreadyTombstoned
  /-- Tombstone: the pack is younger than the grace window. -/
  | tooYoung
  /-- Tombstone or delete: the pack alone holds a marked object. -/
  | memberNeeded
  /-- Delete: the pack has no tombstone. -/
  | notTombstoned
  /-- Delete: the mark was taken less than `delay` after the tombstone. -/
  | waitNotOver
  /-- Compact: a pack with this identifier exists. -/
  | packExists
  /-- Compact: an object to copy is in no pack. -/
  | sourceMissing
  deriving DecidableEq, Repr

/-- The reason attached to the first check that fails. -/
def firstFailure : List (Bool × Refusal) → Option Refusal
  | [] => none
  | (ok, why) :: rest => if ok then firstFailure rest else some why

/-- A list of checks passes exactly when its first check holds and the rest
pass. -/
theorem firstFailure_cons {ok : Bool} {why : Refusal} {rest : List (Bool × Refusal)} :
    firstFailure ((ok, why) :: rest) = none ↔ ok = true ∧ firstFailure rest = none := by
  cases ok <;> simp [firstFailure]

variable {ι α ρ ω : Type} {tm : Timing} {g : Graph α}
variable [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω]

/-- `Spare` is decided by looking through the packs. -/
instance (packs : List (Pack ι α)) (i : ι) (live : List α) (p : Pack ι α) :
    Decidable (Spare packs i live p) := by
  unfold Spare; infer_instance

/-- `Expects` is decided by looking through the refs. -/
instance (refs : List (Ref ρ α)) (r : ρ) (expect : Option α) :
    Decidable (Expects refs r expect) := by
  unfold Expects; infer_instance

/-- `Candidate` is decided by looking through the packs. -/
instance (s : State ι α ρ ω) (m : Mark α) (i : ι) : Decidable (Candidate tm s m i) := by
  unfold Candidate; infer_instance

/-- `Doomed` is decided by looking through the packs. -/
instance (s : State ι α ρ ω) (m : Mark α) (i : ι) : Decidable (Doomed tm s m i) := by
  unfold Doomed; infer_instance

/-- The roots a mark must walk: the values, current and retained, of the refs
LIST must show. -/
def listedRoots (tm : Timing) (s : State ι α ρ ω) : List α :=
  (s.refs.filter fun x => decide (x.created + tm.listLag ≤ s.now)).flatMap
    fun x => x.values tm s.now

/-- Decides whether a step is allowed and says why not. `none` accepts. The
last check of each list is the step's whole condition; the ones before it
only give a more exact reason. -/
def check (tm : Timing) (g : Graph α) (fuel : Nat) (s : State ι α ρ ω) :
    Event ι α ρ ω → Option Refusal
  | .has _ o => firstFailure [(decide (Resolvable s.packs o), .notResolvable)]
  | .read _ r c => firstFailure [(decide (∃ x ∈ s.refs, x.name = r ∧ x.head = some c), .refMoved)]
  | .upload _ _ _ => none
  | .commit w r expect c descends =>
    match s.writers w with
    | none => some .noSession
    | some session =>
      match closure? g fuel [c], closure? g fuel expect.toList, closure? g fuel session.seen with
      | some fresh, some kept, some read =>
        firstFailure
          [(decide (s.now ≤ session.first + tm.window + tm.skew), .windowExpired),
           (decide (Expects s.refs r expect), .refMoved),
           (decide (descends = true → ∀ old, expect = some old → old ∈ fresh), .notDescendant),
           (fresh.all fun o => decide (o ∈ session.known ∨ o ∈ kept ∨ o ∈ read),
             .closureMissing)]
      | _, _, _ => some .outOfFuel
  | .abandon _ => none
  | .unref _ => none
  | .mark epoch live =>
    match closure? g fuel (listedRoots tm s) with
    | some reached =>
      firstFailure
        [(decide (epoch = s.lease), .staleLease),
         (reached.all fun o => decide (o ∈ live), .incompleteMark)]
    | none => some .outOfFuel
  | .markStart epoch =>
    firstFailure [(decide (epoch = s.lease), .staleLease)]
  | .markEnd epoch live =>
    match s.markStarted with
    | none => firstFailure [(decide (epoch = s.lease), .staleLease), (false, .noMarkStarted)]
    | some startedAt =>
      match closure? g fuel (listedRoots tm s) with
      | some reached =>
        firstFailure
          [(decide (epoch = s.lease), .staleLease),
           (decide (s.now < startedAt + tm.markBudget), .markBudgetExceeded),
           (reached.all fun o => decide (o ∈ live), .incompleteMark)]
      | none => some .outOfFuel
  | .tombstone epoch i =>
    match s.mark with
    | none => firstFailure [(decide (epoch = s.lease), .staleLease), (false, .noMark)]
    | some m =>
      firstFailure
        [(decide (epoch = s.lease), .staleLease),
         (decide (∃ p ∈ s.packs, p.id = i), .noSuchPack),
         (decide (∀ p ∈ s.packs, p.id = i → p.tombstone = none), .alreadyTombstoned),
         (decide (∀ p ∈ s.packs, p.id = i → p.born + tm.grace < s.now), .tooYoung),
         (decide (∀ p ∈ s.packs, p.id = i → p.born + tm.grace ≤ m.taken), .staleMark),
         (decide (Candidate tm s m i), .memberNeeded)]
  | .restore epoch _ => firstFailure [(decide (epoch = s.lease), .staleLease)]
  | .delete epoch i =>
    match s.mark with
    | none => firstFailure [(decide (epoch = s.lease), .staleLease), (false, .noMark)]
    | some m =>
      firstFailure
        [(decide (epoch = s.lease), .staleLease),
         (decide (∃ p ∈ s.packs, p.id = i), .noSuchPack),
         (decide (∀ p ∈ s.packs, p.id = i → p.tombstone.isSome = true), .notTombstoned),
         (decide (∀ p ∈ s.packs, p.id = i → waited tm m p = true), .waitNotOver),
         (decide (Doomed tm s m i), .memberNeeded)]
  | .compact epoch j members =>
    firstFailure
      [(decide (epoch = s.lease), .staleLease),
       (decide (∀ p ∈ s.packs, p.id ≠ j), .packExists),
       (decide (∀ o ∈ members, Readable s.packs o), .sourceMissing)]
  | .takeover => none
  | .tick _ => none

omit [DecidableEq ι] [DecidableEq ρ] [DecidableEq ω] in
/-- A complete mark is one that holds the closure of the listed roots. -/
theorem complete_iff {s : State ι α ρ ω} {live reached : List α} {fuel : Nat}
    (walked : closure? g fuel (listedRoots tm s) = some reached) :
    Complete tm g s live ↔ ∀ o ∈ reached, o ∈ live := by
  have root : ∀ c, c ∈ listedRoots tm s ↔
      ∃ x ∈ s.refs, x.created + tm.listLag ≤ s.now ∧ c ∈ x.values tm s.now := by
    intro c
    simp only [listedRoots, List.mem_flatMap, List.mem_filter, decide_eq_true_eq]
    exact ⟨fun ⟨x, ⟨hx, listed⟩, hc⟩ => ⟨x, hx, listed, hc⟩,
      fun ⟨x, hx, listed, hc⟩ => ⟨x, ⟨hx, listed⟩, hc⟩⟩
  constructor
  · intro complete o ho
    obtain ⟨c, hc, reach⟩ := ((closure?_spec walked o).mp ho).exists_root
    obtain ⟨x, hx, listed, hc⟩ := (root c).mp hc
    exact complete x hx listed c hc o reach
  · intro all x hx listed c hc o reach
    refine all o ((closure?_spec walked o).mpr (reach.mono fun r hr => ?_))
    rw [List.mem_singleton.mp hr]
    exact (root c).mpr ⟨x, hx, listed, hc⟩

omit [DecidableEq ω] in
/-- A step the check accepts is allowed. -/
theorem check_sound {fuel : Nat} {s : State ι α ρ ω} {e : Event ι α ρ ω}
    (accepted : check tm g fuel s e = none) : Allowed tm g s e := by
  cases e with
  | has w o =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | read w r c =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | upload w i members => trivial
  | commit w r expect c descends =>
    simp only [check] at accepted
    split at accepted
    · cases accepted
    · rename_i session hw
      split at accepted
      · rename_i fresh kept read hfresh hkept hread
        simp only [firstFailure_cons, decide_eq_true_eq] at accepted
        obtain ⟨window, expects, descending, all, _⟩ := accepted
        refine ⟨session, hw, window, expects,
          fun flag old isOld => (closure?_spec hfresh old).mp (descending flag old isOld),
          fun o reach => ?_⟩
        rcases of_decide_eq_true
          (List.all_eq_true.mp all o ((closure?_spec hfresh o).mpr reach)) with ho | ho | ho
        · exact .inl ho
        · exact .inr (.inl ((closure?_spec hkept o).mp ho))
        · exact .inr (.inr ((closure?_spec hread o).mp ho))
      · cases accepted
  | abandon w => trivial
  | unref r => trivial
  | mark epoch live =>
    simp only [check] at accepted
    split at accepted
    · rename_i reached walked
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      exact ⟨accepted.1, (complete_iff walked).mpr fun o ho =>
        of_decide_eq_true (List.all_eq_true.mp accepted.2.1 o ho)⟩
    · cases accepted
  | markStart epoch =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | markEnd epoch live =>
    simp only [check] at accepted
    split at accepted
    · simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    · rename_i startedAt hStart
      split at accepted
      · rename_i reached walked
        simp only [firstFailure_cons, decide_eq_true_eq] at accepted
        exact ⟨accepted.1, startedAt, hStart, accepted.2.1,
          (complete_iff walked).mpr fun o ho =>
            of_decide_eq_true (List.all_eq_true.mp accepted.2.2.1 o ho)⟩
      · cases accepted
  | tombstone epoch i =>
    simp only [check] at accepted
    split at accepted
    · simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    · rename_i m hm
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      exact ⟨accepted.1, m, hm, accepted.2.2.2.2.2.1⟩
  | restore epoch i =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact accepted.1
  | delete epoch i =>
    simp only [check] at accepted
    split at accepted
    · simp only [firstFailure_cons] at accepted
      cases accepted.2.1
    · rename_i m hm
      simp only [firstFailure_cons, decide_eq_true_eq] at accepted
      exact ⟨accepted.1, m, hm, accepted.2.2.2.2.1⟩
  | compact epoch j members =>
    simp only [check, firstFailure_cons, decide_eq_true_eq] at accepted
    exact ⟨accepted.1, accepted.2.1, accepted.2.2.1⟩
  | takeover => trivial
  | tick elapsed => trivial

omit [DecidableEq ω] in
/-- An allowed step is accepted. The one exception is a graph walk that ran
out of fuel, which refuses with `outOfFuel`. -/
theorem check_complete {fuel : Nat} {s : State ι α ρ ω} {e : Event ι α ρ ω}
    (allowed : Allowed tm g s e) :
    check tm g fuel s e = none ∨ check tm g fuel s e = some .outOfFuel := by
  have empty : firstFailure [] = none := rfl
  cases e with
  | has w o =>
    exact .inl (by simp only [check, firstFailure_cons, decide_eq_true_eq]; exact ⟨allowed, empty⟩)
  | read w r c =>
    exact .inl (by simp only [check, firstFailure_cons, decide_eq_true_eq]; exact ⟨allowed, empty⟩)
  | upload w i members => exact .inl rfl
  | commit w r expect c descends =>
    obtain ⟨session, hw, window, expects, descending, closure⟩ := allowed
    simp only [check, hw]
    split
    · rename_i fresh kept read hfresh hkept hread
      refine .inl ?_
      simp only [firstFailure_cons, decide_eq_true_eq]
      refine ⟨window, expects,
        fun flag old isOld => (closure?_spec hfresh old).mpr (descending flag old isOld),
        List.all_eq_true.mpr fun o ho => decide_eq_true ?_, empty⟩
      rcases closure o ((closure?_spec hfresh o).mp ho) with h | h | h
      · exact .inl h
      · exact .inr (.inl ((closure?_spec hkept o).mpr h))
      · exact .inr (.inr ((closure?_spec hread o).mpr h))
    · exact .inr rfl
  | abandon w => exact .inl rfl
  | unref r => exact .inl rfl
  | mark epoch live =>
    simp only [check]
    split
    · rename_i reached walked
      refine .inl ?_
      simp only [firstFailure_cons, decide_eq_true_eq]
      exact ⟨allowed.1, List.all_eq_true.mpr fun o ho =>
        decide_eq_true ((complete_iff walked).mp allowed.2 o ho), empty⟩
    · exact .inr rfl
  | markStart epoch =>
    exact .inl (by simp only [check, firstFailure_cons, decide_eq_true_eq]; exact ⟨allowed, empty⟩)
  | markEnd epoch live =>
    obtain ⟨current, startedAt, hStart, hBudget, hComplete⟩ := allowed
    simp only [check, hStart]
    split
    · rename_i reached walked
      refine .inl ?_
      simp only [firstFailure_cons, decide_eq_true_eq]
      exact ⟨current, hBudget, List.all_eq_true.mpr fun o ho =>
        decide_eq_true ((complete_iff walked).mp hComplete o ho), empty⟩
    · exact .inr rfl
  | tombstone epoch i =>
    obtain ⟨current, m, hm, candidate⟩ := allowed
    refine .inl ?_
    simp only [check, hm, firstFailure_cons, decide_eq_true_eq]
    exact ⟨current, candidate.1, fun p hp named => (candidate.2 p hp named).1,
      fun p hp named => (candidate.2 p hp named).2.2.1,
      fun p hp named => (candidate.2 p hp named).2.1, candidate, empty⟩
  | restore epoch i =>
    exact .inl (by simp only [check, firstFailure_cons, decide_eq_true_eq]; exact ⟨allowed, empty⟩)
  | delete epoch i =>
    obtain ⟨current, m, hm, doomed⟩ := allowed
    refine .inl ?_
    simp only [check, hm, firstFailure_cons, decide_eq_true_eq]
    refine ⟨current, doomed.1, fun p hp named => ?_, fun p hp named => (doomed.2 p hp named).1,
      doomed, empty⟩
    obtain ⟨time, ht, _⟩ := waited_iff.mp (doomed.2 p hp named).1
    simp [ht]
  | compact epoch j members =>
    refine .inl ?_
    simp only [check, firstFailure_cons, decide_eq_true_eq]
    exact ⟨allowed.1, allowed.2.1, allowed.2.2, empty⟩
  | takeover => exact .inl rfl
  | tick elapsed => exact .inl rfl

omit [DecidableEq ω] in
/-- A refusal means the step is not allowed, unless the reason is fuel. -/
theorem check_exact {fuel : Nat} {s : State ι α ρ ω} {e : Event ι α ρ ω} {why : Refusal}
    (refused : check tm g fuel s e = some why) (walked : why ≠ .outOfFuel) :
    ¬ Allowed tm g s e := by
  intro allowed
  rcases check_complete (fuel := fuel) allowed with accepted | fuelled
  · rw [accepted] at refused
    cases refused
  · rw [fuelled] at refused
    exact walked (Option.some.inj refused).symm

/-- A step as the reference executable is given it: an event spelled out, or
one the model completes from the state at that point. -/
inductive Input (ι α ρ ω : Type) where
  /-- This event. -/
  | event (e : Event ι α ρ ω)
  /-- The mark a collector with this epoch takes now: everything reachable
  from every value, current or retained, of every ref, listed or not. -/
  | markAll (epoch : Nat)
  /-- A writer reads a ref and finds whatever it holds. -/
  | readRef (writer : ω) (ref : ρ)

/-- The event an input stands for in a state. A mark whose walk runs out of
fuel and a read of a ref that holds nothing are refused here. -/
def Input.event? (tm : Timing) (g : Graph α) (fuel : Nat) (s : State ι α ρ ω) :
    Input ι α ρ ω → Except Refusal (Event ι α ρ ω)
  | .event e => .ok e
  | .markAll epoch =>
    match closure? g fuel (s.refs.flatMap fun x => x.values tm s.now) with
    | some live => .ok (.mark epoch live)
    | none => .error .outOfFuel
  | .readRef w r =>
    match (s.refs.filter fun x => decide (x.name = r)).filterMap Ref.head with
    | c :: _ => .ok (.read w r c)
    | [] => .error .noSuchRef

/-- Replays inputs in order from a state. An input that is refused is
reported with its reason and changes nothing; the inputs after it still
run. -/
def replay (tm : Timing) (g : Graph α) (fuel : Nat) (s : State ι α ρ ω) :
    List (Input ι α ρ ω) → List (Option Refusal) × State ι α ρ ω
  | [] => ([], s)
  | input :: rest =>
    match input.event? tm g fuel s with
    | .error why => (some why :: (replay tm g fuel s rest).1, (replay tm g fuel s rest).2)
    | .ok e =>
      match check tm g fuel s e with
      | none =>
        (none :: (replay tm g fuel (apply tm s e) rest).1,
          (replay tm g fuel (apply tm s e) rest).2)
      | some why => (some why :: (replay tm g fuel s rest).1, (replay tm g fuel s rest).2)

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A step followed by a run is a run. -/
theorem star_head {σ : Type} {step : σ → σ → Prop} {s t u : σ} (first : step s t)
    (rest : Star step t u) : Star step s u := by
  induction rest with
  | refl => exact (Star.refl s).tail first
  | tail _ next ih => exact ih.tail next

/-- A replay only takes steps of the protocol, so its final state is one the
guarantee covers. -/
theorem replay_reaches {fuel : Nat} :
    ∀ (inputs : List (Input ι α ρ ω)) (s : State ι α ρ ω),
      Star (Step tm g) s (replay tm g fuel s inputs).2
  | [], s => .refl s
  | input :: rest, s => by
    simp only [replay]
    split
    · exact replay_reaches (fuel := fuel) rest s
    · rename_i e _
      split
      · rename_i accepted
        exact star_head ⟨e, check_sound accepted, rfl⟩
          (replay_reaches (fuel := fuel) rest (apply tm s e))
      · exact replay_reaches (fuel := fuel) rest s

end Terrane.Collect
