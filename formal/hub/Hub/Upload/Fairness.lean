import Hub.Upload.Reaper

/-!
# The reaper's cursor while sessions keep arriving

`Hub.Upload.Reaper` specifies a round-robin cursor over the sessions that
are due and proves every one of them is inspected within a bounded number of
sweeps, for a fixed set of sessions. A running Hub does not have a fixed
set: sessions are admitted, expire, and become due all the time. This
module asks whether the bound survives that, finds that the round-robin rule
does not give it, and specifies the rule that does.

## What goes wrong

The round-robin cursor scans in key order and starts over only when it runs
off the end. A session that becomes due with a key ahead of the cursor joins
the pass in progress. If such sessions arrive at least as fast as a sweep
inspects them, the pass never ends, and a session behind the cursor is never
inspected again. `roundRobin_starves` is that schedule, for any number of
sweeps. A session behind the cursor is not an idle case: the reaper inspects
an aborting session repeatedly until its cleanup evidence is there, so every
session that is not finished in one visit is behind the cursor.

## The rule

**Scan in expiry order, in passes with a fixed horizon.**

* The scan order is `(expires_at, id)`.
* The reaper persists two values: the *horizon*, its own clock when the
  current pass began, and the *mark*, the last `(expires_at, id)` it
  inspected in this pass.
* A sweep inspects the next `budget` sessions after the mark that were due
  at the horizon (`expires_at + grace <= horizon`), and advances the mark.
* When no such session is left, the next sweep begins a new pass: the
  horizon becomes the reaper's clock now, and the mark is reset.

A pass is therefore a fixed, finite list: sessions that become due after the
horizon wait for the next pass. And they cannot jump the queue of the next
pass either, because a session admitted now expires later than every
session that is already due (`arrival_sorts_last`): the reaper's grace
exceeds the clock skew, so "already due on the reaper's clock" implies
"expired on the admitter's clock before this admission".

The model keeps exactly that: `pass`, the sessions still to inspect in the
current pass, in order; and `due`, every due session in expiry order. An
arrival appends to `due` and never touches `pass`. A session that is
finished leaves both.

## The bound

`Within budget s x n` says `x` will be inspected within `n` more sweeps. It
is kept by every arrival and every departure of another session
(`arrive_within`, `leave_within`), and every sweep either inspects `x` or
lowers `n` by one (`sweep_progress`). So `x` is inspected within `n` sweeps
of any schedule whatever (`inspected_within`). A session at position `i` of
`due` has

```text
 n = ceil(pass.length / budget) + i / budget + 1
```

(`due_within`, `every_due_session_inspected`): the rest of the current pass,
then its own place in the next. Both terms are fixed by the backlog at the
moment the session is due; no later arrival changes them.

The cursor is fairness only. Losing the mark or the horizon restarts a pass
and delays sessions by at most one pass; it cannot cause a wrong claim,
because every claim is a compare-and-swap on the row (`Hub.Upload.Reaper`).

## Theorems

* `arrival_sorts_last`: a session admitted after another became due expires later than it.
* `erase_index`, `erase_length_le`: removing another element moves a position
  down or leaves it, and never lengthens a list.
* `arrive_within`, `leave_within`: an arrival or a departure of another session keeps the bound.
* `sweep_progress`: a sweep inspects the session or lowers its bound by one.
* `inspected_within`: a session with bound `n` is inspected within `n` sweeps of
  any schedule of arrivals, departures, and sweeps.
* `due_within`, `every_due_session_inspected`: every due session has the stated
  bound, so it is inspected within that many sweeps whatever arrives.
* `position_get`, `bound_within`: the bound the reference executable prints is a bound.
* `roundRobin_starves`: under the round-robin rule, with arrivals joining the
  pass in progress, a session behind the cursor is never inspected, for any
  number of sweeps.
-/

namespace Hub.Upload.Fairness

/-! ## Why arrivals sort last -/

/-- A session admitted after another became due expires later than it. The
older session was due on the reaper's clock, the new one is not yet expired
on its admitter's clock, the two clocks agree within the skew bound, and the
reaper's grace exceeds the skew. In expiry order a new session therefore
sorts after every session that is already due. -/
theorem arrival_sorts_last {tm : Timing} (valid : tm.Valid) {oldExpiry newExpiry : Nat}
    {reaper admitter : Nat} (due : oldExpiry + tm.reapGrace ≤ reaper)
    (agree : Hub.Clock.Agree ⟨tm.skew⟩ reaper admitter) (live : admitter < newExpiry) :
    oldExpiry < newExpiry := by
  have grace := valid.grantBeforeReap
  have near : reaper ≤ admitter + tm.skew := agree.1
  omega

/-! ## The cursor -/

/-- The persisted scan state, as the lists it stands for. -/
structure Cursor where
  /-- The sessions still to inspect in the current pass, in expiry order:
  those after the mark that were due at the horizon. -/
  pass : List Nat
  /-- Every due session, in expiry order. -/
  due : List Nat
  deriving DecidableEq, Repr

/-- The list a sweep reads from: the current pass, or a new pass over every
due session when the current one is exhausted. -/
def current (s : Cursor) : List Nat :=
  match s.pass with
  | [] => s.due
  | pass => pass

/-- The sessions a sweep inspects. -/
def inspected (budget : Nat) (s : Cursor) : List Nat :=
  (current s).take budget

/-- The cursor after a sweep: the inspected sessions leave the pass. -/
def sweep (budget : Nat) (s : Cursor) : Cursor :=
  { s with pass := (current s).drop budget }

/-- The cursor after a session becomes due: it joins the end of `due`, and
the pass in progress is untouched. -/
def arrive (s : Cursor) (x : Nat) : Cursor :=
  { s with due := s.due ++ [x] }

/-- The cursor after a session is finished and no longer due. -/
def leave (s : Cursor) (x : Nat) : Cursor :=
  { pass := s.pass.erase x, due := s.due.erase x }

/-- One event of a schedule. -/
inductive Event where
  /-- A session becomes due. -/
  | arrive (x : Nat)
  /-- The reaper sweeps. -/
  | sweep
  /-- A session is finished and leaves. -/
  | leave (x : Nat)
  deriving DecidableEq, Repr

/-- The cursor after an event. -/
def step (budget : Nat) (s : Cursor) : Event → Cursor
  | .arrive x => arrive s x
  | .sweep => sweep budget s
  | .leave x => leave s x

/-- Every session inspected during a schedule, in order. -/
def seen (budget : Nat) (s : Cursor) : List Event → List Nat
  | [] => []
  | .sweep :: rest => inspected budget s ++ seen budget (sweep budget s) rest
  | e :: rest => seen budget (step budget s e) rest

/-- The cursor and the sessions inspected by each sweep of a schedule. -/
def run (budget : Nat) (s : Cursor) : List Event → Cursor × List (List Nat)
  | [] => (s, [])
  | .sweep :: rest =>
    let out := run budget (sweep budget s) rest
    (out.1, inspected budget s :: out.2)
  | e :: rest => run budget (step budget s e) rest

/-- The number of sweeps in a schedule. -/
def sweeps : List Event → Nat
  | [] => 0
  | .sweep :: rest => sweeps rest + 1
  | _ :: rest => sweeps rest

/-! ## The bound -/

/-- `x` will be inspected within `n` more sweeps: it stands in the current
pass at a position the next `n` sweeps cover; or it stands in `due`, the
current pass is exhausted within `m` sweeps, and its position in `due` is
covered by the `n - m` sweeps after that. -/
def Within (budget : Nat) (s : Cursor) (x n : Nat) : Prop :=
  (∃ i, s.pass[i]? = some x ∧ i < n * budget) ∨
    ∃ i m, s.due[i]? = some x ∧ s.pass.length ≤ m * budget ∧ m < n ∧ i < (n - m) * budget

/-- Removing another element leaves an element at its position or moves it
down. -/
theorem erase_index {l : List Nat} {i x y : Nat} (found : l[i]? = some x) (other : y ≠ x) :
    ∃ j, j ≤ i ∧ (l.erase y)[j]? = some x := by
  induction l generalizing i with
  | nil => simp at found
  | cons a rest ih =>
    cases i with
    | zero =>
      have same : a = x := by simpa using found
      subst same
      have differs : ¬a = y := fun h => other h.symm
      exact ⟨0, Nat.le_refl 0, by simp [differs]⟩
    | succ i =>
      have inner : rest[i]? = some x := by simpa using found
      by_cases same : a = y
      · exact ⟨i, Nat.le_succ i, by simp [same, inner]⟩
      · obtain ⟨j, bound, at_⟩ := ih inner
        exact ⟨j + 1, Nat.succ_le_succ bound, by simp [same, at_]⟩

/-- Removing an element never lengthens a list. -/
theorem erase_length_le (l : List Nat) (y : Nat) : (l.erase y).length ≤ l.length := by
  induction l with
  | nil => simp
  | cons a rest ih =>
    by_cases same : a = y
    · simp [same]
    · simp only [List.erase_cons, beq_iff_eq, same, ite_false, List.length_cons]
      omega

variable {budget : Nat} {s : Cursor} {x n : Nat}

/-- An arrival keeps the bound: the pass in progress is untouched and the
arrival stands after every session already due. -/
theorem arrive_within (h : Within budget s x n) (y : Nat) : Within budget (arrive s y) x n := by
  rcases h with inPass | ⟨i, m, at_, len, soon, covered⟩
  · exact .inl inPass
  · refine .inr ⟨i, m, ?_, len, soon, covered⟩
    have inside : i < s.due.length := (List.getElem?_eq_some_iff.mp at_).1
    simp only [arrive]
    rw [List.getElem?_append_left inside]
    exact at_

/-- A departure of another session keeps the bound: positions only move
down and the pass only shrinks. -/
theorem leave_within (h : Within budget s x n) {y : Nat} (other : y ≠ x) :
    Within budget (leave s y) x n := by
  rcases h with ⟨i, at_, covered⟩ | ⟨i, m, at_, len, soon, covered⟩
  · obtain ⟨j, bound, moved⟩ := erase_index at_ other
    exact .inl ⟨j, moved, Nat.lt_of_le_of_lt bound covered⟩
  · obtain ⟨j, bound, moved⟩ := erase_index at_ other
    exact .inr ⟨j, m, moved, Nat.le_trans (erase_length_le _ _) len, soon,
      Nat.lt_of_le_of_lt bound covered⟩

/-- A sweep inspects the session, or lowers its bound by one. -/
theorem sweep_progress (h : Within budget s x (n + 1)) :
    x ∈ inspected budget s ∨ Within budget (sweep budget s) x n := by
  have first : ∀ (l : List Nat) (i : Nat), l[i]? = some x → i < (n + 1) * budget →
      x ∈ l.take budget ∨ ∃ j, (l.drop budget)[j]? = some x ∧ j < n * budget := by
    intro l i at_ covered
    by_cases early : i < budget
    · left
      refine List.mem_of_getElem? (i := i) ?_
      rw [List.getElem?_take]
      simp [early, at_]
    · right
      refine ⟨i - budget, ?_, ?_⟩
      · rw [List.getElem?_drop]
        have back : budget + (i - budget) = i := by omega
        rw [back]
        exact at_
      · rw [Nat.succ_mul] at covered
        omega
  rcases h with ⟨i, at_, covered⟩ | ⟨i, m, at_, len, soon, covered⟩
  · have reads : current s = s.pass := by
      unfold current
      cases pass : s.pass with
      | nil => simp [pass] at at_
      | cons a rest => rfl
    rcases first s.pass i at_ covered with seen | ⟨j, moved, less⟩
    · exact .inl (by simpa [inspected, reads] using seen)
    · exact .inr (.inl ⟨j, by simpa [sweep, reads] using moved, less⟩)
  · cases pass : s.pass with
    | nil =>
      have reads : current s = s.due := by simp [current, pass]
      have wide : i < (n + 1) * budget :=
        Nat.lt_of_lt_of_le covered (Nat.mul_le_mul_right _ (Nat.sub_le _ _))
      rcases first s.due i at_ wide with seen | ⟨j, moved, less⟩
      · exact .inl (by simpa [inspected, reads] using seen)
      · exact .inr (.inl ⟨j, by simpa [sweep, reads] using moved, less⟩)
    | cons a rest =>
      have reads : current s = a :: rest := by simp [current, pass]
      right; right
      cases m with
      | zero => simp [pass] at len
      | succ k =>
        refine ⟨i, k, at_, ?_, by omega, ?_⟩
        · simp only [sweep, reads, List.length_drop]
          rw [pass, Nat.succ_mul] at len
          omega
        · rwa [Nat.succ_sub_succ] at covered

/-- A session with bound `n` is inspected within `n` sweeps of any schedule:
whatever arrives, whatever other sessions leave, in any interleaving. -/
theorem inspected_within :
    ∀ (events : List Event) (s : Cursor) (n : Nat), Within budget s x n → n ≤ sweeps events →
      (∀ e ∈ events, e ≠ .leave x) → x ∈ seen budget s events := by
  intro events
  induction events with
  | nil =>
    intro s n h enough _
    have none_ : n = 0 := by simpa [sweeps] using enough
    subst none_
    rcases h with ⟨i, _, covered⟩ | ⟨i, m, _, _, soon, _⟩
    · simp at covered
    · cases soon
  | cons e rest ih =>
    intro s n h enough stays
    have later : ∀ e ∈ rest, e ≠ .leave x := fun e member => stays e (List.mem_cons_of_mem _ member)
    cases e with
    | arrive y => exact ih _ n (arrive_within h y) (by simpa [sweeps] using enough) later
    | leave y =>
      have other : y ≠ x := by
        intro same
        exact stays (.leave y) (List.mem_cons_self ..) (by rw [same])
      exact ih _ n (leave_within h other) (by simpa [sweeps] using enough) later
    | sweep =>
      simp only [seen, List.mem_append]
      cases n with
      | zero =>
        rcases h with ⟨i, _, covered⟩ | ⟨i, m, _, _, soon, _⟩
        · simp at covered
        · cases soon
      | succ k =>
        rcases sweep_progress h with now | still
        · exact .inl now
        · exact .inr (ih _ k still (by simpa [sweeps] using enough) later)

/-- Every due session has a bound: the sweeps that exhaust the current pass,
then its place in the next. -/
theorem due_within (positive : 0 < budget) {i : Nat} (at_ : s.due[i]? = some x) :
    Within budget s x ((s.pass.length + budget - 1) / budget + i / budget + 1) := by
  refine .inr ⟨i, (s.pass.length + budget - 1) / budget, at_, ?_,
    Nat.lt_succ_of_le (Nat.le_add_right _ _), ?_⟩
  · have key := Nat.lt_mul_div_succ (s.pass.length + budget - 1) positive
    generalize (s.pass.length + budget - 1) / budget = q at key ⊢
    rw [Nat.mul_succ] at key
    rw [Nat.mul_comm q budget]
    omega
  · have same : (s.pass.length + budget - 1) / budget + i / budget + 1 -
        (s.pass.length + budget - 1) / budget = i / budget + 1 := by
      rw [Nat.add_assoc, Nat.add_sub_cancel_left]
    rw [same, Nat.mul_comm]
    exact Nat.lt_mul_div_succ i positive

/-- The first position of a session in a list. -/
def position : List Nat → Nat → Option Nat
  | [], _ => none
  | a :: rest, x => if a = x then some 0 else (position rest x).map (· + 1)

/-- A position found is a position held. -/
theorem position_get {l : List Nat} {x i : Nat} (found : position l x = some i) :
    l[i]? = some x := by
  induction l generalizing i with
  | nil => cases found
  | cons a rest ih =>
    simp only [position] at found
    split at found
    · cases found
      simpa
    · cases inner : position rest x with
      | none => simp [inner] at found
      | some j =>
        simp only [inner, Option.map_some, Option.some.injEq] at found
        subst found
        simpa using ih inner

/-- The number of sweeps within which a due session is inspected, computed
from the cursor: the sweeps that exhaust the current pass, then its place in
the next. `none` if the session is not due. -/
def bound (budget : Nat) (s : Cursor) (x : Nat) : Option Nat :=
  (position s.due x).map fun i => (s.pass.length + budget - 1) / budget + i / budget + 1

/-- The computed bound is a bound. -/
theorem bound_within (positive : 0 < budget) (found : bound budget s x = some n) :
    Within budget s x n := by
  unfold bound at found
  cases place : position s.due x with
  | none => simp [place] at found
  | some i =>
    simp only [place, Option.map_some, Option.some.injEq] at found
    subst found
    exact due_within positive (position_get place)

/-- Every due session is inspected within a number of sweeps fixed by the
backlog at this moment, in any schedule: sessions may keep becoming due and
other sessions may be finished, in any order, and the bound does not
move. -/
theorem every_due_session_inspected (positive : 0 < budget) {i : Nat}
    (at_ : s.due[i]? = some x) (events : List Event)
    (enough : (s.pass.length + budget - 1) / budget + i / budget + 1 ≤ sweeps events)
    (stays : ∀ e ∈ events, e ≠ .leave x) : x ∈ seen budget s events :=
  inspected_within events s _ (due_within positive at_) enough stays

/-! ## The round-robin rule under arrivals -/

/-- The sessions that become due before sweep `k` of the starving schedule:
`budget` of them, none of them `x`. -/
def flood (budget x k : Nat) : List Nat :=
  (List.range budget).map fun j => x + 1 + k * budget + j

/-- One round under the round-robin rule: the arrivals join the pass in
progress, and the sweep inspects its first `budget` sessions. The result is
the sessions inspected and the pass left. -/
def roundRobin (budget x : Nat) (pass : List Nat) (k : Nat) : List Nat × List Nat :=
  ((pass ++ flood budget x k).take budget, (pass ++ flood budget x k).drop budget)

/-- The sessions inspected in `n` rounds of the starving schedule. -/
def roundRobinSeen (budget x : Nat) : Nat → Nat → List Nat → List Nat
  | 0, _, _ => []
  | n + 1, k, pass =>
    (roundRobin budget x pass k).1 ++ roundRobinSeen budget x n (k + 1) (roundRobin budget x pass k).2

/-- The flood never contains `x`. -/
theorem flood_avoids (budget x k : Nat) : x ∉ flood budget x k := by
  simp only [flood, List.mem_map, List.mem_range, not_exists, not_and]
  intro j _ same
  omega

/-- Under the round-robin rule, with sessions becoming due ahead of the
cursor as fast as a sweep inspects them, a session behind the cursor is
never inspected, however many sweeps run: the pass in progress never ends,
so the cursor never returns. -/
theorem roundRobin_starves (budget x : Nat) :
    ∀ (n k : Nat) (pass : List Nat), pass ≠ [] → x ∉ pass →
      x ∉ roundRobinSeen budget x n k pass := by
  intro n
  induction n with
  | zero =>
    intro k pass _ _
    simp [roundRobinSeen]
  | succ n ih =>
    intro k pass nonempty absent
    have outside : x ∉ pass ++ flood budget x k := by
      simp only [List.mem_append, not_or]
      exact ⟨absent, flood_avoids budget x k⟩
    simp only [roundRobinSeen, roundRobin, List.mem_append, not_or]
    refine ⟨fun member => outside (List.mem_of_mem_take member), ih _ _ ?_ ?_⟩
    · intro empty
      have length : ((pass ++ flood budget x k).drop budget).length = pass.length := by
        simp [flood]
      rw [empty] at length
      exact nonempty (List.length_eq_zero_iff.mp length.symm)
    · exact fun member => outside (List.mem_of_mem_drop member)

end Hub.Upload.Fairness
