import Hub.Base
import Hub.Sql.Guard

/-!
# Quota and count caps

The Hub limits what a tenant may consume: stored bytes per organization,
registries per organization, organizations per owner, webhooks per
organization. Every one of these is the same mechanism, specified once here:
a **meter** with a usage counter row and a cap, and **charges** against it.

```text
 meter                         one charge is               amount
 ----------------------------  --------------------------  ------
 (org, stored bytes)           an object, or a reservation its size
 (org, registries)             a registry                  1
 (owner, organizations)        an organization             1
 (org, webhooks)               a webhook                   1
```

## Design decisions

**The charge is in the transaction of the write, with the cap in its
guard.** The statement that adds to the usage row is
`UPDATE usage SET used = used + :n WHERE meter = :m AND used + :n <= :cap`,
in the checked batch that inserts the charged row. If the cap would be
exceeded the statement affects no row and the whole write rolls back. Usage
therefore equals the sum of the live charges at every instant
(`conservation`) and never exceeds the cap (`never_over_cap`), whatever the
interleaving: of two writes that each fit alone but not together, the second
to commit is refused (`pair_cannot_exceed`).

**A count cap is a meter, not a `COUNT(*)`.** Reading the number of rows and
then inserting in a later statement, or in the same transaction without the
counter row, lets two creators both see room and both insert
(`Hub.Control.Counterexample`). The creating step instead compares and swaps
the meter's usage row, which serializes the creators.

**A reservation is a charge with an expiry.** A long upload reserves its
size before the bytes exist. The reservation is charged like any write. It
ends in exactly one of three ways, each of which removes or converts the
charge row by its identity in the transaction that adjusts the usage row:
`commit` turns it into the charge of the stored object with no change in
usage, `release` returns it, and `reap` returns it after its expiry when the
reserver is gone. A charge row can be removed only once, so usage is
returned exactly once (`released_once`), and a reservation whose holder
crashed does not hold quota forever (`reservation_can_be_reaped`).

**Rate limiting is not part of this.** Request rate limits are advisory:
they are process-local or best-effort and fail open. No theorem in this
model depends on them. The hard limits are the meters above.

## What backs each guard

`guards` lists them. The cap is a predicate on the usage row the statement
updates. Charge identities are a unique key. A release is the deletion of
the charge row, checked for one affected row.

## Theorems

* `check_sound`, `check_complete`, `trace_reaches`, `guards_backed`.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `conservation`: a meter's usage equals the sum of its live charges.
* `never_over_cap`: a capped meter's usage never exceeds its cap.
* `pair_cannot_exceed`: of two charges that do not fit together, the second
  is refused after the first commits.
* `released_once`: after a charge is released, a second release of it is
  refused, and the usage returned is exactly its amount.
* `commit_keeps_usage`: turning a reservation into a stored object changes
  no usage.
* `reservation_can_be_reaped`, `charge_can_be_released`: every charge has an
  exit.
-/

namespace Hub.Control.Quota

/-! ## State -/

/-- One live charge against a meter. -/
structure Charge (κ : Type) where
  /-- The charge's identity: the row it pays for. Unique. -/
  id : Nat
  /-- The meter charged. -/
  meter : κ
  /-- How much is charged. One for a counted row; a size for bytes. -/
  amount : Nat
  /-- For a reservation, when it expires on the reserver's clock. None for a
  committed row. -/
  reservedUntil : Option Nat
  deriving DecidableEq, Repr

/-- The meters and the charges against them. -/
structure State (κ : Type) where
  /-- Each meter's usage counter row. -/
  usage : κ → Nat
  /-- The live charges, newest first. -/
  charges : List (Charge κ)

/-- Nothing charged. -/
def State.initial {κ : Type} : State κ :=
  { usage := fun _ => 0, charges := [] }

/-- One step of a writer or a reaper. Each is one checked transaction. -/
inductive Event (κ : Type) where
  /-- A metered write commits its row and charges the meter. -/
  | charge (meter : κ) (id : Nat) (amount : Nat)
  /-- A writer reserves an amount before the row exists, until an expiry. -/
  | reserve (meter : κ) (id : Nat) (amount : Nat) (expires : Nat)
  /-- A reserved write commits: the reservation becomes the row's charge. -/
  | commit (id : Nat)
  /-- A charged row is deleted, or a reservation is given back. -/
  | release (id : Nat)
  /-- A reaper returns a reservation whose expiry has passed. -/
  | reap (id : Nat) (now : Nat)

variable {κ : Type} [DecidableEq κ]

/-- The sum of the charges against a meter. -/
def owed : List (Charge κ) → κ → Nat
  | [], _ => 0
  | c :: rest, meter => (if c.meter = meter then c.amount else 0) + owed rest meter

/-- The charge with an identity, if any. -/
def State.find (s : State κ) (id : Nat) : Option (Charge κ) :=
  s.charges.find? fun c => decide (c.id = id)

/-- Whether an amount fits under a meter's cap. A meter with no cap is
unlimited. -/
def fits (caps : κ → Option Nat) (s : State κ) (meter : κ) (amount : Nat) : Bool :=
  match caps meter with
  | none => true
  | some cap => decide (s.usage meter + amount ≤ cap)

/-- Whether a charge is a reservation that has expired by a reading. -/
def lapsed (now : Nat) (c : Charge κ) : Bool :=
  match c.reservedUntil with
  | some expires => decide (expires ≤ now)
  | none => false

/-- When a step may happen.

* `charge`, `reserve`: no charge has this identity, and the amount fits
  under the cap.
* `commit`: the charge is a reservation.
* `release`: the charge exists.
* `reap`: the charge is a reservation whose expiry has passed by the
  reaper's clock. -/
def Allowed (caps : κ → Option Nat) (s : State κ) : Event κ → Prop
  | .charge meter id amount => s.find id = none ∧ fits caps s meter amount = true
  | .reserve meter id amount _ => s.find id = none ∧ fits caps s meter amount = true
  | .commit id => (s.find id).any (·.reservedUntil.isSome) = true
  | .release id => (s.find id).isSome = true
  | .reap id now => (s.find id).any (lapsed now) = true

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (caps : κ → Option Nat) (s : State κ) (e : Event κ) : Decidable (Allowed caps s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- The state after a charge is added. -/
def add (s : State κ) (c : Charge κ) : State κ :=
  { usage := fun m => if m = c.meter then s.usage m + c.amount else s.usage m
    charges := c :: s.charges }

/-- The state after a charge is removed and its amount returned. -/
def remove (s : State κ) (c : Charge κ) : State κ :=
  { usage := fun m => if m = c.meter then s.usage m - c.amount else s.usage m
    charges := s.charges.filter fun d => decide (d.id ≠ c.id) }

/-- A charge with its reservation flag cleared, if it is the one named. -/
def settle (id : Nat) (c : Charge κ) : Charge κ :=
  if c.id = id then { c with reservedUntil := none } else c

/-- What a step does. -/
def apply (s : State κ) : Event κ → State κ
  | .charge meter id amount => add s ⟨id, meter, amount, none⟩
  | .reserve meter id amount expires => add s ⟨id, meter, amount, some expires⟩
  | .commit id => { s with charges := s.charges.map (settle id) }
  | .release id =>
    match s.find id with
    | none => s
    | some c => remove s c
  | .reap id _ =>
    match s.find id with
    | none => s
    | some c => remove s c

/-- One step of the system: any actor takes any step it is allowed. -/
def Step (caps : κ → Option Nat) (s t : State κ) : Prop :=
  ∃ e, Allowed caps s e ∧ t = apply s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Charge or reserve: a charge with this identity exists. -/
  | duplicateCharge
  /-- Charge or reserve: the amount does not fit under the cap. -/
  | overCap
  /-- No charge has this identity. It was already released, or never made. -/
  | noSuchCharge
  /-- Commit: the charge is not a reservation. -/
  | notReserved
  /-- Reap: the reservation has not expired by the reaper's clock, or the
  charge is a committed row. -/
  | notExpired
  deriving DecidableEq, Repr

/-- The reason a refused step is refused. -/
def reason (s : State κ) : Event κ → Refusal
  | .charge _ id _ => if (s.find id).isSome then .duplicateCharge else .overCap
  | .reserve _ id _ _ => if (s.find id).isSome then .duplicateCharge else .overCap
  | .commit id => if (s.find id).isSome then .notReserved else .noSuchCharge
  | .release _ => .noSuchCharge
  | .reap id _ => if (s.find id).isSome then .notExpired else .noSuchCharge

/-- Decides whether a step is allowed, and says why not. -/
def check (caps : κ → Option Nat) (s : State κ) (e : Event κ) : Except Refusal Unit :=
  if Allowed caps s e then .ok () else .error (reason s e)

variable {caps : κ → Option Nat}

omit [DecidableEq κ] in
/-- A step the check accepts is allowed. -/
theorem check_sound {s : State κ} {e : Event κ} (accepted : check caps s e = .ok ()) :
    Allowed caps s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

omit [DecidableEq κ] in
/-- An allowed step is accepted. -/
theorem check_complete {s : State κ} {e : Event κ} (allowed : Allowed caps s e) :
    check caps s e = .ok () := by
  simp [check, allowed]

/-- Replays steps, recording for each whether it was accepted. A refused step
changes nothing and the replay continues. -/
def trace (caps : κ → Option Nat) (s : State κ) :
    List (Event κ) → List (Except Refusal Unit) × State κ
  | [] => ([], s)
  | e :: rest =>
    match check caps s e with
    | .ok () => (.ok () :: (trace caps (apply s e) rest).1, (trace caps (apply s e) rest).2)
    | .error why => (.error why :: (trace caps s rest).1, (trace caps s rest).2)

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches :
    ∀ (events : List (Event κ)) (s : State κ), Star (Step caps) s (trace caps s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

/-! ## What backs each guard -/

open Hub.Sql in
/-- The guards of the quota transactions. -/
def guards : List GuardDecl :=
  [ { transition := "charge", guard := "no charge has this identity",
      backing := .uniqueKey, row := "the charged row's primary key" },
    { transition := "charge", guard := "usage plus the amount is within the cap",
      backing := .compareAndSwap, row := "org_usage (used + :n <= cap, in the UPDATE that adds)" },
    { transition := "reserve", guard := "no charge has this identity",
      backing := .uniqueKey, row := "reservation row primary key" },
    { transition := "reserve", guard := "usage plus the amount is within the cap",
      backing := .compareAndSwap, row := "org_usage (used + :n <= cap, in the UPDATE that adds)" },
    { transition := "commit", guard := "the charge is a reservation",
      backing := .compareAndSwap, row := "reservation row (state)" },
    { transition := "release", guard := "the charge exists",
      backing := .compareAndSwap, row := "charged row (deleted, one row affected)" },
    { transition := "reap", guard := "the reservation exists and has expired",
      backing := .compareAndSwap, row := "reservation row (deleted WHERE expires_at <= :now)" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (caps : κ → Option Nat) (s : State κ) : Prop where
  /-- No two charges share an identity. -/
  ids_unique : s.charges.Pairwise fun a b => a.id ≠ b.id
  /-- Each meter's usage is the sum of its live charges. -/
  conserved : ∀ meter, s.usage meter = owed s.charges meter
  /-- Each capped meter's usage is within its cap. -/
  within : ∀ meter cap, caps meter = some cap → s.usage meter ≤ cap

/-- The initial state satisfies the invariant. -/
theorem Inv.initial : Inv caps (State.initial : State κ) :=
  ⟨.nil, fun _ => rfl, fun _ _ _ => Nat.zero_le _⟩

omit [DecidableEq κ] in
/-- A charge found by identity is live and has that identity. -/
theorem find_spec {s : State κ} {id : Nat} {c : Charge κ} (found : s.find id = some c) :
    c ∈ s.charges ∧ c.id = id := by
  simp only [State.find] at found
  exact ⟨List.mem_of_find?_eq_some found, by simpa using List.find?_some found⟩

omit [DecidableEq κ] in
/-- No charge has an identity that is not found. -/
theorem find_none {s : State κ} {id : Nat} (absent : s.find id = none) :
    ∀ c ∈ s.charges, c.id ≠ id := by
  simp only [State.find, List.find?_eq_none] at absent
  exact fun c hc => by simpa using absent c hc

/-- Removing a charge from a list with unique identities lowers what its
meter owes by its amount, and leaves every other meter alone. -/
theorem owed_remove {l : List (Charge κ)} (unique : l.Pairwise fun a b => a.id ≠ b.id)
    {c : Charge κ} (hc : c ∈ l) (meter : κ) :
    owed l meter =
      owed (l.filter fun d => decide (d.id ≠ c.id)) meter +
        (if c.meter = meter then c.amount else 0) := by
  induction l with
  | nil => cases hc
  | cons head rest ih =>
    obtain ⟨first, others⟩ := List.pairwise_cons.mp unique
    rcases List.mem_cons.mp hc with rfl | hc
    · have kept : rest.filter (fun d => decide (d.id ≠ c.id)) = rest :=
        List.filter_eq_self.mpr fun d hd => by simpa using (first d hd).symm
      simp only [List.filter_cons, ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true,
        ↓reduceIte, kept, owed]
      omega
    · have other : head.id ≠ c.id := first c hc
      simp only [List.filter_cons, ne_eq, other, not_false_eq_true, decide_true, ↓reduceIte, owed,
        ih others hc]
      omega

/-- Clearing a reservation flag changes what no meter owes. -/
theorem owed_settle (id : Nat) (l : List (Charge κ)) (meter : κ) :
    owed (l.map (settle id)) meter = owed l meter := by
  induction l with
  | nil => rfl
  | cons head rest ih =>
    simp only [List.map_cons, owed, ih]
    simp only [settle]
    split <;> rfl

/-- After a charge is removed, no charge has its identity. -/
theorem find_remove (s : State κ) (c : Charge κ) : (remove s c).find c.id = none := by
  simp only [remove, State.find, List.find?_eq_none, List.mem_filter]
  rintro d ⟨_, other⟩
  simpa using other

/-- Adding a charge with a new identity that fits keeps the invariant. -/
theorem Inv.add {s : State κ} (inv : Inv caps s) {c : Charge κ} (fresh : s.find c.id = none)
    (room : fits caps s c.meter c.amount = true) : Inv caps (add s c) := by
  refine ⟨List.pairwise_cons.mpr ⟨fun d hd => (find_none fresh d hd).symm, inv.ids_unique⟩, ?_, ?_⟩
  · intro meter
    simp only [Quota.add, owed, inv.conserved meter]
    by_cases same : meter = c.meter
    · simp [same]; omega
    · simp [same, Ne.symm same]
  · intro meter cap capped
    simp only [Quota.add]
    by_cases same : meter = c.meter
    · subst same
      simp only [fits, capped, decide_eq_true_eq] at room
      simpa using room
    · simpa [same] using inv.within meter cap capped

/-- Removing a live charge keeps the invariant. -/
theorem Inv.remove {s : State κ} (inv : Inv caps s) {c : Charge κ} (hc : c ∈ s.charges) :
    Inv caps (remove s c) := by
  refine ⟨inv.ids_unique.sublist List.filter_sublist, ?_, ?_⟩
  · intro meter
    have split := owed_remove inv.ids_unique hc meter
    have was := inv.conserved meter
    simp only [Quota.remove]
    by_cases same : meter = c.meter
    · simp only [same, ↓reduceIte] at split ⊢
      rw [same] at was
      omega
    · simp only [same, Ne.symm same, ↓reduceIte] at split ⊢
      omega
  · intro meter cap capped
    have := inv.within meter cap capped
    simp only [Quota.remove]
    split <;> omega

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State κ} (inv : Inv caps s) (step : Step caps s t) : Inv caps t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | charge meter id amount => exact inv.add (c := ⟨id, meter, amount, none⟩) allowed.1 allowed.2
  | reserve meter id amount expires =>
    exact inv.add (c := ⟨id, meter, amount, some expires⟩) allowed.1 allowed.2
  | commit id =>
    refine ⟨?_, fun meter => ?_, inv.within⟩
    · refine List.pairwise_map.mpr (inv.ids_unique.imp ?_)
      intro a b apart
      have keeps : ∀ c : Charge κ, (settle id c).id = c.id := fun c => by
        simp only [settle]; split <;> rfl
      rw [keeps, keeps]
      exact apart
    · simp only [apply, owed_settle]
      exact inv.conserved meter
  | release id =>
    simp only [apply]
    cases found : s.find id with
    | none => exact inv
    | some c => exact inv.remove (find_spec found).1
  | reap id now =>
    simp only [apply]
    cases found : s.find id with
    | none => exact inv
    | some c => exact inv.remove (find_spec found).1

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach {s t : State κ} (run : Star (Step caps) s t) (inv : Inv caps s) : Inv caps t :=
  Star.invariant (inv := Inv caps) (fun _ _ i st => i.step st) run inv

/-! ## Safety -/

/-- **Conservation.** A meter's usage is exactly the sum of the charges
against it: nothing is charged without a row, and nothing is left charged
after its row is gone. -/
theorem conservation {s : State κ} (inv : Inv caps s) (meter : κ) :
    s.usage meter = owed s.charges meter :=
  inv.conserved meter

/-- A capped meter's usage never exceeds its cap. -/
theorem never_over_cap {s : State κ} (inv : Inv caps s) {meter : κ} {cap : Nat}
    (capped : caps meter = some cap) : s.usage meter ≤ cap :=
  inv.within meter cap capped

/-- Two charges against one capped meter that do not both fit: once the
first commits, the second is refused. No concurrent pair exceeds the cap. -/
theorem pair_cannot_exceed {s : State κ} {meter : κ} {cap : Nat} (capped : caps meter = some cap)
    {first second amount₁ amount₂ : Nat} (together : cap < s.usage meter + amount₁ + amount₂) :
    ¬ Allowed caps (apply s (.charge meter first amount₁)) (.charge meter second amount₂) := by
  rintro ⟨_, room⟩
  simp only [fits, capped, apply, add, ↓reduceIte, decide_eq_true_eq] at room
  omega

/-- **Released exactly once.** Releasing a charge returns exactly its amount
to its meter and removes the charge, so a second release of it is refused. -/
theorem released_once {s : State κ} (inv : Inv caps s) {c : Charge κ} (hc : c ∈ s.charges) :
    (apply s (.release c.id)).usage c.meter = s.usage c.meter - c.amount ∧
      ¬ Allowed caps (apply s (.release c.id)) (.release c.id) ∧
      ¬ Allowed caps (apply s (.release c.id)) (.reap c.id 0) := by
  have found : s.find c.id = some c := by
    cases h : s.find c.id with
    | none => exact absurd rfl (find_none h c hc)
    | some d =>
      obtain ⟨hd, same⟩ := find_spec h
      have unique := inv.ids_unique
      generalize s.charges = l at hc hd unique
      induction l with
      | nil => cases hc
      | cons head rest ih =>
        obtain ⟨apart, others⟩ := List.pairwise_cons.mp unique
        rcases List.mem_cons.mp hc with hc | hc <;> rcases List.mem_cons.mp hd with hd | hd
        · rw [hc, hd]
        · exact absurd (hc ▸ same).symm (apart d hd)
        · exact absurd (hd ▸ same) (apart c hc)
        · exact ih hc hd others
  have removed : apply s (.release c.id) = remove s c := by simp only [apply, found]
  have gone : (apply s (.release c.id)).find c.id = none := removed ▸ find_remove s c
  refine ⟨by simp [removed, remove], ?_, ?_⟩
  · simp [Allowed, gone]
  · simp [Allowed, gone]

/-- Turning a reservation into a stored object's charge changes no usage. -/
theorem commit_keeps_usage (s : State κ) (id : Nat) (meter : κ) :
    (apply s (.commit id)).usage meter = s.usage meter :=
  rfl

/-! ## Every charge has an exit -/

/-- A reservation is returned by a reaper once the reaper's clock passes its
expiry, without the reserver: a crashed upload does not hold quota
forever. -/
theorem reservation_can_be_reaped {s : State κ} {id : Nat} {c : Charge κ}
    (found : s.find id = some c) {expires : Nat} (reserved : c.reservedUntil = some expires) :
    CanReach (Step caps) (fun t => t.find id = none) s := by
  refine CanReach.after ⟨.reap id expires, by simp [Allowed, found, lapsed, reserved], rfl⟩
    (CanReach.now ?_)
  have removed : apply s (.reap id expires) = remove s c := by simp only [apply, found]
  exact removed ▸ (find_spec found).2 ▸ find_remove s c

/-- Any charge can be released: deleting the charged row returns its
amount. -/
theorem charge_can_be_released {s : State κ} {id : Nat} {c : Charge κ}
    (found : s.find id = some c) : CanReach (Step caps) (fun t => t.find id = none) s := by
  refine CanReach.after ⟨.release id, by simp [Allowed, found], rfl⟩ (CanReach.now ?_)
  have removed : apply s (.release id) = remove s c := by simp only [apply, found]
  exact removed ▸ (find_spec found).2 ▸ find_remove s c

end Hub.Control.Quota
