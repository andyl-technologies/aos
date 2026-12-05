import Hub.Base
import Hub.Sql.Guard

/-!
# The OCI quota ledger

An organization's storage use (`org_usage`) and the reservations that
explain it (`oci_quota_reservations`). The ledger must stay exact through
every crash and retry for years: a byte charged twice is never given back,
and a byte released twice makes room that does not exist.

```text
 open --> pending --reserve--> reserved --commit--> committed --uncharge--> released
             |                    |  ^
             | release            |  +-- reserve (more bytes)
             v                    v release
          released             released
```

* `open` creates a reservation for an upload of one digest, charging nothing.
* `reserve` adds bytes to it and to the organization's use, in one
  transaction, and only within the limit. An upload reserves as chunks
  arrive.
* `commit` is the step in which the reservation becomes the charge of a
  catalogued blob. It is taken in the transaction that inserts the blob row.
  A digest is charged once: `commit` is refused while another reservation is
  committed for the same digest, and the caller releases instead. That is
  the deduplicated upload.
* `release` gives the bytes back: the upload was cancelled, failed, or
  deduplicated.
* `uncharge` gives a committed charge back, in the transaction in which
  garbage collection removes the blob row.

Every transition names the phase it leaves and is refused from any other, so
a retry of a step that already committed is refused and changes nothing
(`release_once`, `commit_once`). `Inv.conserved` is the ledger equation: use
equals the sum of the bytes of the reservations that are `reserved` or
`committed`, in every reachable state.

## What backs each guard

Each transition is one transaction that locks the organization's usage row
first, then compares and swaps the reservation's phase. `commit` also reads
"no other committed reservation for this digest", which is backed by a
unique index on the digest among committed reservations.

## Theorems

* `total_set`, `total_append`: how the sum changes when one reservation is
  replaced or added.
* `set_cases`, `rowIs_iff`, `once_set`: lookups after one reservation is
  replaced, and what the guard on a reservation establishes.
* `check_sound`, `check_complete`, `trace_reaches`: the decision accepts
  exactly the allowed steps and a replay takes only steps of the protocol.
* `guards_backed`: every guard is backed.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `conservation`: over any run from an empty ledger, use equals the bytes of
  the live reservations and is within the limit.
* `charged_once`: at most one committed reservation per digest.
* `settled_frees_all`: when every reservation is released, nothing is in use.
* `release_once`, `commit_once`: a retry of a committed transition is
  refused.
* `can_release`: every reservation can reach `released`.
-/

namespace Hub.Oci.Quota

/-! ## State -/

/-- Where a reservation is (`oci_quota_reservations.state`). -/
inductive Phase where
  /-- Created; nothing charged. -/
  | pending
  /-- Bytes are held against the limit. -/
  | reserved
  /-- The bytes are the charge of a catalogued blob. -/
  | committed
  /-- The bytes were given back. Terminal. -/
  | released
  deriving DecidableEq, Repr

/-- One reservation. -/
structure Reservation where
  /-- The digest the upload is of. -/
  digest : Nat
  /-- The bytes reserved. -/
  bytes : Nat
  /-- Where the reservation is. -/
  phase : Phase
  deriving DecidableEq, Repr

/-- What a reservation counts toward use: its bytes while it is reserved or
committed, and nothing otherwise. -/
def Reservation.charge (r : Reservation) : Nat :=
  match r.phase with
  | .reserved | .committed => r.bytes
  | .pending | .released => 0

/-- The organization's ledger. -/
structure State where
  /-- The limit (`org_usage.max_bytes`). -/
  limit : Nat
  /-- The bytes in use (`org_usage.used_bytes`). -/
  used : Nat
  /-- The reservations. A reservation is named by its position. -/
  rows : List Reservation
  deriving DecidableEq, Repr

/-- An empty ledger. -/
def State.initial (limit : Nat) : State :=
  { limit, used := 0, rows := [] }

/-- The bytes the reservations account for. -/
def total : List Reservation → Nat
  | [] => 0
  | r :: rest => r.charge + total rest

/-- One step of an upload, a catalog writer, or garbage collection. -/
inductive Event where
  /-- An upload of `digest` begins. -/
  | open_ (digest : Nat)
  /-- Reservation `i` takes `bytes` more. -/
  | reserve (i bytes : Nat)
  /-- Reservation `i` becomes the charge of the catalogued blob. -/
  | commit (i : Nat)
  /-- Reservation `i` is given back before it was committed. -/
  | release (i : Nat)
  /-- The blob that reservation `i` charges was removed. -/
  | uncharge (i : Nat)
  /-- A process dies. Nothing durable changes. -/
  | crash
  deriving DecidableEq, Repr

/-! ## Guards and effects -/

/-- Whether reservation `i` exists and passes a test. -/
def rowIs (s : State) (i : Nat) (test : Reservation → Bool) : Bool :=
  match s.rows[i]? with
  | some r => test r
  | none => false

/-- Whether no reservation is committed for a digest. -/
def uncharged (s : State) (digest : Nat) : Bool :=
  s.rows.all fun r => !(r.phase == .committed && r.digest == digest)

/-- Whether a step may happen.

* `open_`, `crash`: always.
* `reserve`: the reservation is pending or reserved, and the bytes fit under
  the limit.
* `commit`: the reservation is reserved and no reservation is committed for
  its digest.
* `release`: the reservation is pending or reserved.
* `uncharge`: the reservation is committed. -/
def guard (s : State) : Event → Bool
  | .open_ _ => true
  | .reserve i bytes =>
    rowIs s i (fun r => r.phase == .pending || r.phase == .reserved) &&
      decide (s.used + bytes ≤ s.limit)
  | .commit i => rowIs s i fun r => r.phase == .reserved && uncharged s r.digest
  | .release i => rowIs s i fun r => r.phase == .pending || r.phase == .reserved
  | .uncharge i => rowIs s i fun r => r.phase == .committed
  | .crash => true

/-- A step may happen when its guard holds. -/
def Allowed (s : State) (e : Event) : Prop :=
  guard s e = true

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  unfold Allowed; infer_instance

/-- What a step does. Use changes in the same step as the reservation. -/
def apply (s : State) : Event → State
  | .open_ digest => { s with rows := s.rows ++ [⟨digest, 0, .pending⟩] }
  | .reserve i bytes =>
    match s.rows[i]? with
    | some r =>
      { s with
        used := s.used + bytes
        rows := s.rows.set i { r with bytes := r.charge + bytes, phase := .reserved } }
    | none => s
  | .commit i =>
    match s.rows[i]? with
    | some r => { s with rows := s.rows.set i { r with phase := .committed } }
    | none => s
  | .release i =>
    match s.rows[i]? with
    | some r =>
      { s with used := s.used - r.charge, rows := s.rows.set i { r with phase := .released } }
    | none => s
  | .uncharge i =>
    match s.rows[i]? with
    | some r =>
      { s with used := s.used - r.charge, rows := s.rows.set i { r with phase := .released } }
    | none => s
  | .crash => s

/-- One step of the ledger. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- There is no reservation at this position. -/
  | noSuchReservation
  /-- Reserve or release: the reservation is committed or released. -/
  | alreadySettled
  /-- Reserve: the bytes do not fit under the limit. -/
  | overLimit
  /-- Commit: the reservation is not reserved. -/
  | notReserved
  /-- Commit: the digest is already charged by another reservation. Release
  this one: the upload was deduplicated. -/
  | alreadyCharged
  /-- Uncharge: the reservation is not committed. -/
  | notCommitted
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .open_ _ | .crash => .noSuchReservation
  | .reserve i _ =>
    match s.rows[i]? with
    | none => .noSuchReservation
    | some r => if r.phase == .pending || r.phase == .reserved then .overLimit else .alreadySettled
  | .commit i =>
    match s.rows[i]? with
    | none => .noSuchReservation
    | some r => if r.phase == .reserved then .alreadyCharged else .notReserved
  | .release i =>
    match s.rows[i]? with
    | none => .noSuchReservation
    | some _ => .alreadySettled
  | .uncharge i =>
    match s.rows[i]? with
    | none => .noSuchReservation
    | some _ => .notCommitted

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
/-- Every guard of every transition, with what backs it. -/
def guards : List GuardDecl :=
  [ ⟨"reserve", "the reservation is pending or reserved", .compareAndSwap,
      "oci_quota_reservations.state"⟩,
    ⟨"reserve", "the bytes fit under the limit", .compareAndSwap,
      "org_usage.used_bytes, updated by this statement"⟩,
    ⟨"commit", "the reservation is reserved", .compareAndSwap, "oci_quota_reservations.state"⟩,
    ⟨"commit", "no reservation is committed for the digest", .uniqueKey,
      "unique index on (registry_id, digest) where state = 'committed'"⟩,
    ⟨"release", "the reservation is pending or reserved", .compareAndSwap,
      "oci_quota_reservations.state"⟩,
    ⟨"uncharge", "the reservation is committed", .compareAndSwap,
      "oci_quota_reservations.state"⟩ ]

/-- No guard of the ledger is an unprotected snapshot read. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## The ledger equation -/

/-- Replacing one reservation changes the sum by the difference of the two
charges. -/
theorem total_set :
    ∀ (rows : List Reservation) (i : Nat) (old new : Reservation), rows[i]? = some old →
      total (rows.set i new) + old.charge = total rows + new.charge
  | [], _, _, _, found => by simp at found
  | r :: rest, 0, old, new, found => by
    simp only [List.getElem?_cons_zero, Option.some.injEq] at found
    subst found
    simp only [List.set_cons_zero, total]
    omega
  | r :: rest, i + 1, old, new, found => by
    simp only [List.getElem?_cons_succ] at found
    have := total_set rest i old new found
    simp only [List.set_cons_succ, total]
    omega

/-- Adding a reservation adds its charge to the sum. -/
theorem total_append (rows : List Reservation) (r : Reservation) :
    total (rows ++ [r]) = total rows + r.charge := by
  induction rows with
  | nil => simp [total]
  | cons head rest ih =>
    simp only [List.cons_append, total, ih]
    omega

/-- What every reachable ledger satisfies. -/
structure Inv (s : State) : Prop where
  /-- Use equals the bytes of the reserved and committed reservations. -/
  conserved : s.used = total s.rows
  /-- Use is within the limit. -/
  bounded : s.used ≤ s.limit
  /-- At most one reservation is committed per digest. -/
  once : ∀ (i j : Nat) (ri rj : Reservation), s.rows[i]? = some ri → s.rows[j]? = some rj →
    ri.phase = .committed → rj.phase = .committed → ri.digest = rj.digest → i = j

/-- An empty ledger satisfies the invariant. -/
theorem Inv.initial (limit : Nat) : Inv (State.initial limit) :=
  ⟨rfl, Nat.zero_le _, (by intro i j ri rj h; simp [State.initial] at h)⟩

variable {s : State}

/-- A lookup after one reservation is replaced finds the replacement or an
untouched reservation. -/
theorem set_cases {rows : List Reservation} {k i : Nat} {new r : Reservation}
    (h : (rows.set k new)[i]? = some r) : (i = k ∧ r = new) ∨ (i ≠ k ∧ rows[i]? = some r) := by
  rw [List.getElem?_set] at h
  by_cases same : k = i
  · subst same
    simp only [ite_true] at h
    split at h
    · exact .inl ⟨rfl, (Option.some.inj h).symm⟩
    · cases h
  · simp only [same, ite_false] at h
    exact .inr ⟨fun eq => same eq.symm, h⟩

/-- What the guard on reservation `i` establishes. -/
theorem rowIs_iff {i : Nat} {test : Reservation → Bool} :
    rowIs s i test = true ↔ ∃ r, s.rows[i]? = some r ∧ test r = true := by
  unfold rowIs
  cases s.rows[i]? <;> simp

/-- Replacing reservation `k` by one that is not committed keeps the charges
unique. -/
theorem once_set (inv : Inv s) (k : Nat) {new : Reservation} (open_ : new.phase ≠ .committed) :
    ∀ (i j : Nat) (ri rj : Reservation), (s.rows.set k new)[i]? = some ri →
      (s.rows.set k new)[j]? = some rj → ri.phase = .committed → rj.phase = .committed →
      ri.digest = rj.digest → i = j := by
  intro i j ri rj hi hj ci cj same
  rcases set_cases hi with ⟨_, rfl⟩ | ⟨_, oldi⟩
  · exact absurd ci open_
  · rcases set_cases hj with ⟨_, rfl⟩ | ⟨_, oldj⟩
    · exact absurd cj open_
    · exact inv.once i j ri rj oldi oldj ci cj same

/-- Every step preserves the invariant. -/
theorem Inv.step {t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | open_ digest =>
    refine ⟨?_, inv.bounded, ?_⟩
    · show s.used = total (s.rows ++ [⟨digest, 0, .pending⟩])
      rw [total_append, inv.conserved]
      rfl
    · intro i j ri rj hi hj ci cj same
      have old : ∀ {i : Nat} {r : Reservation},
          (s.rows ++ [⟨digest, 0, .pending⟩])[i]? = some r → r.phase = .committed →
            s.rows[i]? = some r := by
        intro i r h committed
        by_cases inside : i < s.rows.length
        · rwa [List.getElem?_append_left inside] at h
        · rw [List.getElem?_append_right (Nat.le_of_not_lt inside)] at h
          have : r = ⟨digest, 0, .pending⟩ := by
            cases hk : i - s.rows.length with
            | zero => simpa [hk] using h.symm
            | succ m => simp [hk] at h
          rw [this] at committed
          cases committed
      exact inv.once i j ri rj (old hi ci) (old hj cj) ci cj same
  | reserve i bytes =>
    simp only [Allowed, guard, Bool.and_eq_true, decide_eq_true_eq] at ok
    obtain ⟨r, found, _⟩ := rowIs_iff.mp ok.1
    simp only [apply, found]
    refine ⟨?_, ok.2, once_set inv i (by simp)⟩
    have := total_set s.rows i r { r with bytes := r.charge + bytes, phase := .reserved } found
    have conserved := inv.conserved
    simp only [Reservation.charge] at this ⊢
    omega
  | commit i =>
    simp only [Allowed, guard] at ok
    obtain ⟨r, found, test⟩ := rowIs_iff.mp ok
    simp only [Bool.and_eq_true, beq_iff_eq] at test
    simp only [apply, found]
    refine ⟨?_, inv.bounded, ?_⟩
    · have := total_set s.rows i r { r with phase := .committed } found
      have conserved := inv.conserved
      simp only [Reservation.charge, test.1] at this ⊢
      omega
    · have alone : ∀ (j : Nat) (rj : Reservation), s.rows[j]? = some rj → rj.phase = .committed →
          rj.digest ≠ r.digest := by
        intro j rj hj committed same
        have none := List.all_eq_true.mp test.2 rj (List.mem_of_getElem? hj)
        simp [committed, same] at none
      intro a b ra rb ha hb ca cb same
      rcases set_cases ha with ⟨rfl, rfl⟩ | ⟨na, olda⟩
      · rcases set_cases hb with ⟨rfl, _⟩ | ⟨_, oldb⟩
        · rfl
        · exact absurd same.symm (alone b rb oldb cb)
      · rcases set_cases hb with ⟨rfl, rfl⟩ | ⟨_, oldb⟩
        · exact absurd same (alone a ra olda ca)
        · exact inv.once a b ra rb olda oldb ca cb same
  | release i =>
    simp only [Allowed, guard] at ok
    obtain ⟨r, found, _⟩ := rowIs_iff.mp ok
    simp only [apply, found]
    have := total_set s.rows i r { r with phase := .released } found
    have conserved := inv.conserved
    have bounded := inv.bounded
    refine ⟨?_, by show s.used - r.charge ≤ s.limit; omega, once_set inv i (by simp)⟩
    simp only [Reservation.charge] at this ⊢
    omega
  | uncharge i =>
    simp only [Allowed, guard] at ok
    obtain ⟨r, found, _⟩ := rowIs_iff.mp ok
    simp only [apply, found]
    have := total_set s.rows i r { r with phase := .released } found
    have conserved := inv.conserved
    have bounded := inv.bounded
    refine ⟨?_, by show s.used - r.charge ≤ s.limit; omega, once_set inv i (by simp)⟩
    simp only [Reservation.charge] at this ⊢
    omega
  | crash => exact inv

/-- The invariant holds in every state reachable from one that satisfies
it. -/
theorem Inv.reach {t : State} (run : Star Step s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => Inv.step i st) run inv

/-! ## Safety -/

/-- **Conservation.** Over any run from an empty ledger, through every crash
and retry, use equals the bytes of the reservations that are reserved or
committed, and stays within the limit. -/
theorem conservation {limit : Nat} {t : State} (run : Star Step (State.initial limit) t) :
    t.used = total t.rows ∧ t.used ≤ t.limit :=
  let inv := Inv.reach run (Inv.initial limit)
  ⟨inv.conserved, inv.bounded⟩

/-- **A digest is charged once.** Two committed reservations for one digest
are the same reservation. -/
theorem charged_once (inv : Inv s) {i j : Nat} {ri rj : Reservation} (hi : s.rows[i]? = some ri)
    (hj : s.rows[j]? = some rj) (ci : ri.phase = .committed) (cj : rj.phase = .committed)
    (same : ri.digest = rj.digest) : i = j :=
  inv.once i j ri rj hi hj ci cj same

/-- When every reservation is released, nothing is in use. -/
theorem settled_frees_all (inv : Inv s) (all : ∀ r ∈ s.rows, r.phase = .released) :
    s.used = 0 := by
  rw [inv.conserved]
  have zero : ∀ (rows : List Reservation), (∀ r ∈ rows, r.phase = .released) → total rows = 0 := by
    intro rows
    induction rows with
    | nil => intro _; rfl
    | cons head rest ih =>
      intro h
      have first := h head List.mem_cons_self
      simp [total, Reservation.charge, first, ih fun r hr => h r (List.mem_cons_of_mem _ hr)]
  exact zero s.rows all

/-- **A release is taken once.** After a reservation is released, a second
release, a commit, a reserve, and an uncharge of it are all refused: a retry
after a lost reply gives nothing back twice. -/
theorem release_once {i : Nat} (ok : Allowed s (.release i)) (bytes : Nat) :
    ¬ Allowed (apply s (.release i)) (.release i) ∧
      ¬ Allowed (apply s (.release i)) (.commit i) ∧
      ¬ Allowed (apply s (.release i)) (.uncharge i) ∧
      ¬ Allowed (apply s (.release i)) (.reserve i bytes) := by
  simp only [Allowed, guard] at ok
  obtain ⟨r, found, _⟩ := rowIs_iff.mp ok
  have len : i < s.rows.length := (List.getElem?_eq_some_iff.mp found).1
  refine ⟨?_, ?_, ?_, ?_⟩ <;> simp [Allowed, guard, apply, rowIs, len]

/-- **A commit is taken once.** After a reservation is committed, a second
commit of it is refused, and so is a release: the charge can only be given
back by removing the blob. -/
theorem commit_once {i : Nat} (ok : Allowed s (.commit i)) :
    ¬ Allowed (apply s (.commit i)) (.commit i) ∧
      ¬ Allowed (apply s (.commit i)) (.release i) := by
  simp only [Allowed, guard] at ok
  obtain ⟨r, found, _⟩ := rowIs_iff.mp ok
  have len : i < s.rows.length := (List.getElem?_eq_some_iff.mp found).1
  refine ⟨?_, ?_⟩ <;> simp [Allowed, guard, apply, rowIs, len]

/-! ## Exits -/

/-- **Every reservation can be released.** A pending or reserved reservation
is released by its upload ending; a committed one by its blob being
removed. -/
theorem can_release {i : Nat} {r : Reservation} (found : s.rows[i]? = some r) :
    CanReach Step (fun t => ∃ after, t.rows[i]? = some after ∧ after.phase = .released) s := by
  have len : i < s.rows.length := (List.getElem?_eq_some_iff.mp found).1
  have released : ({ r with phase := .released } : Reservation).phase = .released := rfl
  have afterRelease :
      (apply s (.release i)).rows[i]? = some { r with phase := .released } := by
    have eq : apply s (.release i) =
        { s with
          used := s.used - r.charge
          rows := s.rows.set i { r with phase := .released } } := by
      simp only [apply, found]
    rw [eq]
    simp [len]
  have afterUncharge :
      (apply s (.uncharge i)).rows[i]? = some { r with phase := .released } := by
    have eq : apply s (.uncharge i) =
        { s with
          used := s.used - r.charge
          rows := s.rows.set i { r with phase := .released } } := by
      simp only [apply, found]
    rw [eq]
    simp [len]
  cases phase : r.phase with
  | released => exact CanReach.now ⟨r, found, phase⟩
  | committed =>
    exact CanReach.after ⟨.uncharge i, by simp [Allowed, guard, rowIs, found, phase], rfl⟩
      (CanReach.now ⟨_, afterUncharge, released⟩)
  | pending =>
    exact CanReach.after ⟨.release i, by simp [Allowed, guard, rowIs, found, phase], rfl⟩
      (CanReach.now ⟨_, afterRelease, released⟩)
  | reserved =>
    exact CanReach.after ⟨.release i, by simp [Allowed, guard, rowIs, found, phase], rfl⟩
      (CanReach.now ⟨_, afterRelease, released⟩)

end Hub.Oci.Quota
