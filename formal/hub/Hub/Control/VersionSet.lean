import Hub.Control.Version

/-!
# Writing several resources in one step

A reviewed change often touches more than one resource: a route and the
gateway it attaches to, a binding and the placement that names it, a
membership and the invitation it consumes. Such a change must take effect on
all of them or on none, and each of them must still be at the version the
reviewer saw. This module specifies the *change set*: a list of writes
(`Hub.Control.Version.Event`), each with the version it expects, committed
by one transaction.

## The rule

A change set is accepted against a table when

* it is **separate**: no two of its writes name the same key, and no two of
  its creates allocate the same stable identity; and
* **every** write is allowed against the table as it stands *before* the
  set: every expected version is the resource's current version, every
  created key is absent, every allocated identity is fresh.

Every expected version is thus compared with the state the transaction
started from, which is the state the plan was computed from if nothing moved.
Because the set is separate, performing the writes one after another gives
the same result in any order, and each named resource ends at exactly the
version its own write produces (`current_applyAll`); a key the set does not
name is untouched (`current_applyAll_other`).

**All or none.** The transaction is one checked batch: each write is a
compare-and-swap whose affected row count is checked, and any failed check
rolls the whole batch back. One write that no longer fits therefore refuses
the entire set (`member_refused_all`, `stale_member_refuses_all`), and a
refused set changes nothing.

**One winner.** Two change sets computed from the same versions that share a
resource cannot both commit: whichever commits first moves the shared
resource off the version the other expects (`overlap_one_winner`). When the
loser's write on the shared resource is an update or a delete, the version it
expects is spent, so the loser is refused in every later state as well
(`overlap_loser_refused_forever`). Two sets that share no resource and
allocate different identities do not interfere.

## What backs each guard

Each member's guard is the guard of the single write
(`Hub.Control.Version.guards`): a unique key for a create, a compare-and-swap
on the row for an update or delete. The set adds no cross-row read: it is the
conjunction of per-row checks inside one transaction, so it holds under
statement-snapshot isolation exactly as the single write does. An
implementation should take the rows in a fixed order (for example by stable
identity) so that two overlapping sets cannot deadlock.

## Theorems

* `allowed_after`: a write stays allowed after a write it does not clash
  with.
* `applyAll_star`, `applyAll_inv`: an accepted set is a run of single allowed
  writes, so it keeps the table's invariant.
* `current_applyAll`, `current_applyAll_other`: after a separate set, each
  named resource is at its own write's outcome and every other key is
  unchanged.
* `member_refused_all`, `stale_member_refuses_all`: one write that does not
  fit, or that names a replaced version, refuses the whole set.
* `spent_applyAll`: an accepted set spends every version it replaces.
* `overlap_one_winner`: of two sets accepted against the same table that
  share a resource, the second is refused once the first has committed.
* `overlap_loser_refused_forever`: if the loser's write on the shared
  resource is an update or delete, the loser is refused in every later state.
-/

namespace Hub.Control.Version

variable {κ ν : Type} [DecidableEq κ]

/-! ## Change sets -/

/-- The stable identity a write allocates: a create's, and none otherwise. -/
def Event.newId : Event κ ν → Option Nat
  | .create _ id _ => some id
  | _ => none

/-- The version a write expects its key to have: none for a create, which
needs the key absent, and the expected token for an update or delete. -/
def Event.expects : Event κ ν → Option Token
  | .create _ _ _ => none
  | .update _ expected _ => some expected
  | .delete _ expected => some expected

/-- Whether two writes cannot be in one set: they name the same key, or both
create with the same stable identity. -/
def clash (a b : Event κ ν) : Bool :=
  decide (a.key = b.key) || (a.newId.isSome && decide (a.newId = b.newId))

/-- Whether a set is separate: no two of its writes clash. -/
def separate : List (Event κ ν) → Bool
  | [] => true
  | e :: rest => rest.all (fun e' => !clash e e') && separate rest

/-- When a change set may commit: it is separate and every write is allowed
against the table as it stands before the set. -/
def AllowedAll (s : State κ ν) (changes : List (Event κ ν)) : Prop :=
  separate changes = true ∧ ∀ e ∈ changes, Allowed s e

/-- Whether a set may commit is decided by evaluating its guard. -/
instance (s : State κ ν) (changes : List (Event κ ν)) : Decidable (AllowedAll s changes) := by
  unfold AllowedAll
  infer_instance

/-- What a committed set does: every write, one after another. -/
def applyAll (s : State κ ν) (changes : List (Event κ ν)) : State κ ν :=
  changes.foldl apply s

/-- The version each write of a set leaves on its key, in the set's order.
This is the result an apply records. -/
def outcomes (changes : List (Event κ ν)) : List (Option Token) :=
  changes.map outcome

/-- The reason a set whose writes do not all fit is refused: the reason of
its first write that is not allowed. -/
def firstReason (s : State κ ν) (changes : List (Event κ ν)) : Refusal :=
  match changes.find? fun e => !decide (Allowed s e) with
  | some e => reason s e
  | none => .staleVersion

/-! ## One write after another -/

/-- A write leaves the version of every other key as it was. -/
theorem current_apply_other (s : State κ ν) (e : Event κ ν) {k : κ} (other : k ≠ e.key) :
    (apply s e).current k = s.current k := by
  cases e <;> simp only [Event.key] at other <;>
    simp [apply, State.current, Map.set_other _ _ other, Map.erase_other _ other]

omit [DecidableEq κ] in
/-- An allowed write finds its key at the version it expects. -/
theorem allowed_current {s : State κ ν} {e : Event κ ν} (allowed : Allowed s e) :
    s.current e.key = e.expects := by
  cases e with
  | create key id value => exact allowed.1
  | update key expected value => exact allowed
  | delete key expected => exact allowed

omit [DecidableEq κ] in
/-- The version a write leaves is never the version it expected. -/
theorem outcome_ne_expects (e : Event κ ν) : outcome e ≠ e.expects := by
  cases e with
  | create key id value => simp [outcome, Event.expects]
  | update key expected value =>
    intro same
    simp only [outcome, Event.expects, Option.some.injEq] at same
    have := congrArg Token.revision same
    simp at this
  | delete key expected => simp [outcome, Event.expects]

/-- A write stays allowed after a write it does not clash with: the other
write touches a different key and allocates a different identity. -/
theorem allowed_after {s : State κ ν} {a b : Event κ ν} (allowed : Allowed s b)
    (apart : clash a b = false) : Allowed (apply s a) b := by
  simp only [clash, Bool.or_eq_false_iff, decide_eq_false_iff_not, Bool.and_eq_false_iff] at apart
  obtain ⟨otherKey, otherId⟩ := apart
  have key : b.key ≠ a.key := fun same => otherKey same.symm
  cases b with
  | create k id value =>
    have cur : (apply s a).current k = s.current k := current_apply_other s a key
    refine ⟨cur.trans allowed.1, ?_⟩
    cases a with
    | create k' id' value' =>
      have differ : id ≠ id' := by
        intro same
        subst same
        simp [Event.newId] at otherId
      simp [apply, differ, allowed.2]
    | update k' expected value' => simpa [apply] using allowed.2
    | delete k' expected => simpa [apply] using allowed.2
  | update k expected value =>
    have cur : (apply s a).current k = s.current k := current_apply_other s a key
    exact cur.trans allowed
  | delete k expected =>
    have cur : (apply s a).current k = s.current k := current_apply_other s a key
    exact cur.trans allowed

/-- The rest of an accepted set is accepted after its first write. -/
theorem AllowedAll.tail {s : State κ ν} {e : Event κ ν} {rest : List (Event κ ν)}
    (allowed : AllowedAll s (e :: rest)) : AllowedAll (apply s e) rest := by
  obtain ⟨apart, each⟩ := allowed
  simp only [separate, Bool.and_eq_true, List.all_eq_true, Bool.not_eq_true'] at apart
  exact ⟨apart.2, fun e' he' =>
    allowed_after (each e' (List.mem_cons_of_mem _ he')) (apart.1 e' he')⟩

/-- An accepted set is a run of single allowed writes. -/
theorem applyAll_star :
    ∀ (changes : List (Event κ ν)) (s : State κ ν), AllowedAll s changes →
      Star Step s (applyAll s changes)
  | [], s, _ => .refl s
  | e :: rest, _, allowed =>
    Star.head ⟨e, allowed.2 e List.mem_cons_self, rfl⟩ (applyAll_star rest _ allowed.tail)

/-- An accepted set keeps the table's invariant. -/
theorem applyAll_inv {s : State κ ν} (inv : Inv s) {changes : List (Event κ ν)}
    (allowed : AllowedAll s changes) : Inv (applyAll s changes) :=
  Inv.reach (applyAll_star changes s allowed) inv

/-- A set leaves every key it does not name at the version it had. -/
theorem current_applyAll_other :
    ∀ (changes : List (Event κ ν)) (s : State κ ν) {k : κ}, (∀ e ∈ changes, k ≠ e.key) →
      (applyAll s changes).current k = s.current k
  | [], _, _, _ => rfl
  | e :: rest, s, k, other => by
    have := current_applyAll_other rest (apply s e) (k := k)
      fun e' he' => other e' (List.mem_cons_of_mem _ he')
    exact this.trans (current_apply_other s e (other e List.mem_cons_self))

/-- **As reviewed, for every member.** After a separate set, each resource it
names is at exactly the version its own write produces. -/
theorem current_applyAll :
    ∀ (changes : List (Event κ ν)) (s : State κ ν), separate changes = true →
      ∀ e ∈ changes, (applyAll s changes).current e.key = outcome e
  | [], _, _, _, he => nomatch he
  | first :: rest, s, apart, e, he => by
    simp only [separate, Bool.and_eq_true, List.all_eq_true, Bool.not_eq_true'] at apart
    rcases List.mem_cons.mp he with rfl | he
    · have others : ∀ e' ∈ rest, e.key ≠ e'.key := by
        intro e' he' same
        have := apart.1 e' he'
        simp [clash, same] at this
      exact (current_applyAll_other rest (apply s e) others).trans (current_after s e)
    · exact current_applyAll rest (apply s first) apart.2 e he

/-! ## All or none -/

/-- **All or none.** A set with one write that is not allowed is refused as a
whole. -/
theorem member_refused_all {s : State κ ν} {changes : List (Event κ ν)} {e : Event κ ν}
    (member : e ∈ changes) (refused : ¬ Allowed s e) : ¬ AllowedAll s changes :=
  fun allowed => refused (allowed.2 e member)

/-- A set with a write that names a replaced version is refused as a whole:
a plan over several resources cannot commit once any one of them has moved,
or was deleted and created again. -/
theorem stale_member_refuses_all {s : State κ ν} (inv : Inv s) {changes : List (Event κ ν)}
    {e : Event κ ν} (member : e ∈ changes) {t : Token} (expects : e.expects = some t)
    (spent : s.spent t = true) : ¬ AllowedAll s changes := by
  refine member_refused_all member fun allowed => ?_
  exact spent_never_current inv spent e.key ((allowed_current allowed).trans expects)

/-- An accepted set spends every version it replaces. -/
theorem spent_applyAll :
    ∀ (changes : List (Event κ ν)) (s : State κ ν), AllowedAll s changes →
      ∀ e ∈ changes, ∀ t, e.expects = some t → (applyAll s changes).spent t = true
  | [], _, _, _, he, _, _ => nomatch he
  | first :: rest, s, allowed, e, he, t, expects => by
    rcases List.mem_cons.mp he with rfl | he
    · refine spent_forever (applyAll_star rest _ allowed.tail) ?_
      cases e with
      | create key id value => cases expects
      | update key expected value =>
        simp only [Event.expects, Option.some.injEq] at expects
        simp [apply, expects]
      | delete key expected =>
        simp only [Event.expects, Option.some.injEq] at expects
        simp [apply, expects]
    · exact spent_applyAll rest (apply s first) allowed.tail e he t expects

/-! ## One winner -/

/-- **One winner.** Two change sets accepted against the same table that
share a resource: once the first has committed, the second is refused. The
shared resource is no longer at the version the second expects. -/
theorem overlap_one_winner {s : State κ ν} {first second : List (Event κ ν)}
    (winner : AllowedAll s first) (loser : AllowedAll s second) {a b : Event κ ν}
    (ha : a ∈ first) (hb : b ∈ second) (shared : a.key = b.key) :
    ¬ AllowedAll (applyAll s first) second := by
  intro again
  have before : a.expects = b.expects :=
    (allowed_current (winner.2 a ha)).symm.trans
      (shared ▸ allowed_current (loser.2 b hb))
  have after := allowed_current (again.2 b hb)
  rw [← shared, current_applyAll first s winner.1 a ha, ← before] at after
  exact outcome_ne_expects a after

/-- The loser stays refused. If its write on the shared resource is an update
or a delete, the version it expects was spent by the winner, so the losing
set is refused in every state reachable afterwards, whatever is written
later. (A create is not bound to a version: it becomes possible again if the
winner's resource is later deleted, with a fresh identity.) -/
theorem overlap_loser_refused_forever {s u : State κ ν} (inv : Inv s)
    {first second : List (Event κ ν)} (winner : AllowedAll s first)
    (loser : AllowedAll s second) {a b : Event κ ν} (ha : a ∈ first) (hb : b ∈ second)
    (shared : a.key = b.key) {t : Token} (bound : b.expects = some t)
    (later : Star Step (applyAll s first) u) : ¬ AllowedAll u second := by
  have before : a.expects = some t :=
    ((allowed_current (winner.2 a ha)).symm.trans
      (shared ▸ allowed_current (loser.2 b hb))).trans bound
  have spent := spent_forever later (spent_applyAll first s winner a ha t before)
  exact stale_member_refuses_all (Inv.reach later (applyAll_inv inv winner)) hb bound spent

end Hub.Control.Version
