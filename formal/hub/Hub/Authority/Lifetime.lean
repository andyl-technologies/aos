import Hub.Authority.Issuer

/-!
# The lifetime of an authority's journals

An authority's issuer journal and its object guards' floors must outlive
everything around them: the issuer's signing key, the address the issuer is
served from, the deployment, and any partial attempt to install or move
them. This module is the small state machine of those lifecycle operations
and the rules they obey.

**The state.** The global registry's permanent name reservations; the
authority's *used* flag (whether its bucket or prefix has ever been served by
an issuer, or was adopted with prior content); the journal's high-water marks
(generation, last sequence, largest expiry) once installed; whether the
installation was activated; every key the issuer has ever signed with; the
issuer's current address; and each object guard's floor generation.

**The rules.**

* *Reserve, then install, then activate*, as three separate durable steps.
  Installation requires the authority's reservation and an unused namespace.
  A crash between any two leaves what was written: a reservation without an
  installation is an unused reservation, never a rollback of ownership.
* *A used namespace never gets an empty journal.* `install` is refused when
  the flag is set, and activation sets it. An authority created over storage
  that was used before starts with the flag set and so can never be installed
  empty; it must be continued from its retained journal
  (`Hub.Authority.Continuation.attach`).
* *Rotating the signing key* adds a key to the verifier history. It does not
  touch the journal or any guard. This machine never removes a key, so leases
  and receipts signed by an old key stay verifiable; `Hub.Authority.Reclaim`
  specifies when a retired key may stop being published.
* *Rebinding the issuer to a new address* changes the address and nothing
  else. Guards are addressed by the object key, not by the issuer, so a new
  issuer address selects no new guards and resets no sequence.

**What backs each step.** Reservations are the ledger's (`Hub.Authority.Ledger`).
Installation is an insert of the journal's singleton row; activation, key
rotation, and rebinding are compare-and-swap writes of the installation
record.

## Theorems

* `empty_journal_refused`: installation is refused for a used namespace.
* `used_namespace_never_installs`: an authority that starts used never has a
  journal installed by this protocol.
* `used_uninstalled_step`: a step keeps a used, uninstalled namespace used and uninstalled.
* `crash_changes_nothing`: a crash loses nothing durable.
* `step_keeps_reservations`, `reservations_permanent`: reservations are never removed.
* `Inv.init`, `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `reservation_never_transfers`: a reserved name keeps its owner.
* `step_marks_monotone`, `marks_never_roll_back`: once installed, the journal
  stays installed and its generation, sequence, and largest expiry never
  decrease.
* `rotate_keeps_history`: key rotation keeps the journal, the floors, and every earlier key.
* `keys_permanent`: no key ever leaves the verifier history.
* `rebind_selects_nothing_new`: a new issuer address changes neither the
  journal, nor any guard's floor, nor the keys.
* `step_floors_monotone`: no step lowers a guard's floor.
* `activated_is_used`: an activated installation has marked its namespace used.
* `partial_install_completes`: a reserved, unused, uninstalled authority can
  still be installed and activated.
-/

namespace Hub.Authority.Lifetime

/-! ## State -/

/-- The journal's high-water marks. -/
structure Marks where
  /-- The current generation. -/
  generation : Nat
  /-- The last sequence issued. -/
  lastSequence : Nat
  /-- The largest expiry issued. -/
  largestExpiry : Nat
  deriving DecidableEq, Repr

/-- One authority's permanent records and the things around them that
change. -/
structure State where
  /-- Registry: permanent name reservations. -/
  reservations : List Claim
  /-- Whether the authority's namespace has ever been used. -/
  used : Bool
  /-- The issuer journal's marks, once installed. -/
  journal : Option Marks
  /-- Whether the installation was activated. -/
  activated : Bool
  /-- Every key the issuer has signed with, newest first. -/
  keys : List Nat
  /-- The issuer's current address. -/
  address : Nat
  /-- Each object guard's floor generation, by object key. -/
  floors : Nat → Nat

/-- An authority before anything is reserved. `used` is true when it is
created over storage that was used before. -/
def State.init (used : Bool) : State :=
  { reservations := [], used := used, journal := none, activated := false, keys := [],
    address := 0, floors := fun _ => 0 }

/-- One lifecycle step. -/
inductive Event where
  /-- Registry: reserve a name for an authority. -/
  | reserve (c : Claim)
  /-- Issuer: install an empty journal for the authority. -/
  | install (authority : Nat)
  /-- Issuer: activate the installation. -/
  | activate
  /-- Any process dies. Nothing durable changes. -/
  | crash
  /-- Operator: rotate the issuer's signing key. -/
  | rotateKey (key : Nat)
  /-- Operator: serve the issuer from a new address. -/
  | rebind (address : Nat)
  /-- Issuer: commit a lease with this expiry. -/
  | issue (expiry : Nat)
  /-- Issuer: move to a later generation. -/
  | advance (generation : Nat)
  /-- Object guard: raise its floor. -/
  | raiseFloor (objectKey : Nat) (generation : Nat)

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .reserve c => ∀ d ∈ s.reservations, d.name = c.name → d.owner = c.owner
  | .install authority =>
    (∃ c ∈ s.reservations, c.owner = authority) ∧ s.journal = none ∧ s.used = false
  | .activate => s.journal ≠ none ∧ s.activated = false
  | .crash => True
  | .rotateKey _ => True
  | .rebind _ => True
  | .issue _ => s.journal ≠ none ∧ s.activated = true
  | .advance generation => ∃ m, s.journal = some m ∧ m.generation < generation
  | .raiseFloor objectKey generation => s.floors objectKey ≤ generation

/-- What a step does. -/
def apply (s : State) : Event → State
  | .reserve c => { s with reservations := c :: s.reservations }
  | .install _ => { s with journal := some ⟨1, 0, 0⟩ }
  | .activate => { s with activated := true, used := true }
  | .crash => s
  | .rotateKey key => { s with keys := key :: s.keys }
  | .rebind address => { s with address := address }
  | .issue expiry =>
    { s with journal := s.journal.map fun m =>
        { m with lastSequence := m.lastSequence + 1, largestExpiry := max m.largestExpiry expiry } }
  | .advance generation =>
    { s with journal := s.journal.map fun m => { m with generation := generation } }
  | .raiseFloor objectKey generation =>
    { s with floors := fun k => if k = objectKey then generation else s.floors k }

/-- One lifecycle step. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-! ## An empty journal is never fresh for a used namespace -/

/-- Installation of an empty journal is refused for a used namespace. -/
theorem empty_journal_refused {s : State} (used : s.used = true) (authority : Nat) :
    ¬ Allowed s (.install authority) := by
  intro ⟨_, _, unused⟩
  rw [used] at unused
  cases unused

/-- A step keeps a used namespace used, and uninstalled if it was. -/
theorem used_uninstalled_step {s t : State} (h : Step s t)
    (kept : s.used = true ∧ s.journal = none) : t.used = true ∧ t.journal = none := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | install authority => exact absurd allowed (empty_journal_refused kept.1 authority)
  | activate => exact absurd kept.2 allowed.1
  | issue expiry => exact absurd kept.2 allowed.1
  | advance generation =>
    obtain ⟨m, installed, _⟩ := allowed
    rw [kept.2] at installed
    cases installed
  | _ => exact kept

/-- An authority created over storage that was used before never has an
empty journal installed, whatever is tried and in whatever order. -/
theorem used_namespace_never_installs {s : State} (run : Star Step (State.init true) s) :
    s.journal = none :=
  (Star.invariant (inv := fun s => s.used = true ∧ s.journal = none)
    (fun _ _ kept h => used_uninstalled_step h kept) run ⟨rfl, rfl⟩).2

/-! ## Partial installation -/

/-- A crash loses nothing durable. -/
theorem crash_changes_nothing (s : State) : apply s .crash = s :=
  rfl

/-- No step removes a reservation. -/
theorem step_keeps_reservations {s t : State} (h : Step s t) {c : Claim}
    (member : c ∈ s.reservations) : c ∈ t.reservations := by
  obtain ⟨e, _, rfl⟩ := h
  cases e with
  | reserve d => exact List.mem_cons_of_mem _ member
  | _ => exact member

/-- Reservations are permanent: a partial installation leaves its
reservations in place, used or not. -/
theorem reservations_permanent {s t : State} (run : Star Step s t) {c : Claim}
    (member : c ∈ s.reservations) : c ∈ t.reservations := by
  induction run with
  | refl => exact member
  | tail _ h ih => exact step_keeps_reservations h ih

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- No name is reserved to two owners. -/
  functional : ∀ c ∈ s.reservations, ∀ d ∈ s.reservations, c.name = d.name → c.owner = d.owner
  /-- An activated installation has a journal and has marked its namespace
  used. -/
  activated : s.activated = true → s.used = true ∧ s.journal ≠ none

/-- The invariant holds before anything is reserved. -/
theorem Inv.init (used : Bool) : Inv (State.init used) :=
  { functional := fun _ m => by cases m
    activated := fun h => by cases h }

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (h : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | reserve c =>
    refine ⟨fun x inX y inY same => ?_, inv.activated⟩
    rcases List.mem_cons.mp inX with rfl | oldX <;> rcases List.mem_cons.mp inY with rfl | oldY
    · rfl
    · exact (allowed y oldY same.symm).symm
    · exact allowed x oldX same
    · exact inv.functional x oldX y oldY same
  | install authority =>
    exact ⟨inv.functional, fun h => ⟨(inv.activated h).1, by simp [apply]⟩⟩
  | activate => exact ⟨inv.functional, fun _ => ⟨rfl, allowed.1⟩⟩
  | crash => exact inv
  | rotateKey key => exact ⟨inv.functional, inv.activated⟩
  | rebind address => exact ⟨inv.functional, inv.activated⟩
  | issue expiry =>
    refine ⟨inv.functional, fun h => ⟨(inv.activated h).1, ?_⟩⟩
    have installed := allowed.1
    cases journal : s.journal with
    | none => exact absurd journal installed
    | some m => simp [apply, journal]
  | advance generation =>
    obtain ⟨m, installed, _⟩ := allowed
    exact ⟨inv.functional, fun h => ⟨(inv.activated h).1, by simp [apply, installed]⟩⟩
  | raiseFloor objectKey generation => exact ⟨inv.functional, inv.activated⟩

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (run : Star Step s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ kept h => Inv.step kept h) run inv

/-- Ownership never rolls back or moves: a name reserved to an authority is
reserved to that authority in every later state. -/
theorem reservation_never_transfers {s t : State} (inv : Inv s) (run : Star Step s t)
    {c d : Claim} (before : c ∈ s.reservations) (after : d ∈ t.reservations)
    (same : c.name = d.name) : c.owner = d.owner :=
  (inv.reach run).functional c (reservations_permanent run before) d after same

/-- An activated installation has marked its namespace used, so no empty
journal can ever replace it. -/
theorem activated_is_used {s t : State} (run : Star Step s t) (inv : Inv s)
    (activated : t.activated = true) : t.used = true :=
  ((inv.reach run).activated activated).1

/-! ## The journal's marks never go back -/

/-- Marks compared component by component. -/
def Marks.le (a b : Marks) : Prop :=
  a.generation ≤ b.generation ∧ a.lastSequence ≤ b.lastSequence ∧
    a.largestExpiry ≤ b.largestExpiry

/-- No step removes an installed journal or lowers its generation, sequence,
or largest expiry. Key rotation and rebinding are among the steps. -/
theorem step_marks_monotone {s t : State} (h : Step s t) {m : Marks}
    (installed : s.journal = some m) : ∃ m', t.journal = some m' ∧ m.le m' := by
  have same : m.le m := ⟨Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | install authority =>
    rw [allowed.2.1] at installed
    cases installed
  | issue expiry =>
    refine ⟨⟨m.generation, m.lastSequence + 1, max m.largestExpiry expiry⟩,
      by simp only [apply, installed, Option.map_some], ?_⟩
    exact ⟨Nat.le_refl _, Nat.le_succ _, Nat.le_max_left _ _⟩
  | advance generation =>
    obtain ⟨m', installed', above⟩ := allowed
    rw [installed] at installed'
    cases installed'
    refine ⟨⟨generation, m.lastSequence, m.largestExpiry⟩,
      by simp only [apply, installed, Option.map_some], ?_⟩
    exact ⟨Nat.le_of_lt above, Nat.le_refl _, Nat.le_refl _⟩
  | _ => exact ⟨m, installed, same⟩

/-- Once installed, the journal stays installed and its marks never decrease
in any run: no epoch change, key rotation, rebinding, or crash resets the
sequence or forgets an expiry. -/
theorem marks_never_roll_back {s t : State} (run : Star Step s t) {m : Marks}
    (installed : s.journal = some m) : ∃ m', t.journal = some m' ∧ m.le m' := by
  induction run with
  | refl => exact ⟨m, installed, Nat.le_refl _, Nat.le_refl _, Nat.le_refl _⟩
  | tail _ h ih =>
    obtain ⟨mid, installedMid, ⟨g, q, e⟩⟩ := ih
    obtain ⟨m', installed', ⟨g', q', e'⟩⟩ := step_marks_monotone h installedMid
    exact ⟨m', installed', Nat.le_trans g g', Nat.le_trans q q', Nat.le_trans e e'⟩

/-! ## Keys and addresses -/

/-- Key rotation keeps verifier history: the journal and every guard's floor
are untouched, and every earlier key is still in the history. -/
theorem rotate_keeps_history (s : State) (key : Nat) :
    (apply s (.rotateKey key)).journal = s.journal ∧
      (apply s (.rotateKey key)).floors = s.floors ∧
      ∀ old ∈ s.keys, old ∈ (apply s (.rotateKey key)).keys :=
  ⟨rfl, rfl, fun _ member => List.mem_cons_of_mem _ member⟩

/-- No key ever leaves the verifier history. -/
theorem keys_permanent {s t : State} (run : Star Step s t) {key : Nat} (member : key ∈ s.keys) :
    key ∈ t.keys := by
  induction run with
  | refl => exact member
  | tail _ h ih =>
    obtain ⟨e, _, rfl⟩ := h
    cases e with
    | rotateKey newer => exact List.mem_cons_of_mem _ ih
    | _ => exact ih

/-- A new issuer address selects no new guards and resets nothing: the
journal, every guard's floor, the keys, and the reservations are unchanged. -/
theorem rebind_selects_nothing_new (s : State) (address : Nat) :
    (apply s (.rebind address)).journal = s.journal ∧
      (apply s (.rebind address)).floors = s.floors ∧
      (apply s (.rebind address)).keys = s.keys ∧
      (apply s (.rebind address)).reservations = s.reservations :=
  ⟨rfl, rfl, rfl, rfl⟩

/-- No step lowers any object guard's floor. -/
theorem step_floors_monotone {s t : State} (h : Step s t) (objectKey : Nat) :
    s.floors objectKey ≤ t.floors objectKey := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | raiseFloor raised generation =>
    simp only [apply]
    split
    · next same => rw [same]; exact allowed
    · exact Nat.le_refl _
  | _ => exact Nat.le_refl _

/-! ## Exit -/

/-- A partial installation can always be completed: an authority with its
reservation, an unused namespace, and no journal yet can still be installed
and activated. -/
theorem partial_install_completes {s : State} {c : Claim} (reserved : c ∈ s.reservations)
    (unused : s.used = false) (uninstalled : s.journal = none) (idle : s.activated = false) :
    CanReach Step (fun t => t.activated = true ∧ t.journal = some ⟨1, 0, 0⟩) s :=
  .after ⟨.install c.owner, ⟨⟨c, reserved, rfl⟩, uninstalled, unused⟩, rfl⟩
    (.after ⟨.activate, ⟨by simp [apply], idle⟩, rfl⟩ (.now ⟨rfl, rfl⟩))

end Hub.Authority.Lifetime
