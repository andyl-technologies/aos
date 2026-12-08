import Hub.Oci.Join
import Hub.Oci.Quota

/-!
# The quota ledger joined to the registry

`Hub.Oci.Quota` is the organization's ledger on its own: reservations move
`pending → reserved → committed | released`, and use equals the bytes of the
reservations that are reserved or committed. `Hub.Oci.Gc` has blob rows with
sizes and removes them at `finalize`, with no ledger. This module runs the
two over one state and proves the sentence that joins them: **use is the
bytes of the catalogued blobs, each counted once, plus the bytes of the
reservations still in flight; and finalizing a collection run gives back
exactly the bytes of the rows it removes.**

## Which transactions touch both

Two transactions write the ledger and the catalog together.

* **The catalog insert commits the reservation.** `commit i` runs the
  registry's `catalog` for the reservation's digest, with the reservation's
  bytes as the row's size, and moves the reservation to `committed`, in one
  transaction. (A reservation that never reserved a byte, for an empty blob,
  is first moved to `reserved` with zero bytes by the same transaction.)
* **Finalize uncharges what it removes.** `finalize r` runs the registry's
  `finalize` and, in the same transaction, releases the committed
  reservation of every digest whose row that finalize removes (the rows that
  are `deleting`), and subtracts their bytes from use. `sweep` is that
  update. It is what `Hub.Oci.Quota.Event.uncharge` does, applied to each
  such reservation.

Every other ledger step (`open_`, `reserve`, `release`) leaves the registry
alone, and every other registry step leaves the ledger alone. `foreign`
names the two registry steps nobody may take without the ledger: `catalog`
and `finalize`.

## What the ledger and the registry agree on

`Agree` is a one-to-one correspondence, in two fields:

* `charged`: a committed reservation's digest has a blob row, and the row's
  size is the reservation's bytes;
* `covered`: every blob row has a committed reservation for its digest.

`Hub.Oci.Quota.Inv.once` says at most one reservation is committed per
digest, so the correspondence is one-to-one: every catalogued blob is
charged exactly once, whatever its lifecycle, until the finalize that
removes it.

`use_explained` then reads the ledger equation through that correspondence:
use is the sum of the committed reservations (one per catalogued blob, the
blob's size each) plus the sum of the reserved ones (the uploads in flight).
The sums run over the ledger's rows, which is how an implementation would
audit `org_usage.used_bytes`.

## What backs each guard

The `commit` transaction locks the organization's usage row, then runs the
catalog statement of `Hub.Oci.guards`; "no reservation is committed for the
digest" is the unique index of `Hub.Oci.Quota.guards`. The `finalize`
transaction holds the registry lock, under which no row changes lifecycle
except by its own run, so the set of `deleting` rows it reads is the set it
removes.

## Theorems

* `refines`: every step is zero or more steps of the registry.
* `total_split`, `use_explained`: use is the committed bytes plus the
  reserved bytes.
* `sweep_total`, `sweep_inv`, `ledger_inv`: the ledger invariant of
  `Hub.Oci.Quota` holds after every step, including the sweep.
* `Agree.initial`, `Agree.reg_step`, `Agree.step`, `Agree.reach`: the
  correspondence holds in every reachable state.
* `blob_charged_once`: every catalogued blob has exactly one committed
  reservation, carrying its size.
* `finalize_returns`: finalize gives back exactly the bytes of the rows it
  removes, and releases their reservations.
* `commit_charges`: the catalog insert charges the row's size.
* `can_release`: a reservation that was never committed can always be
  released.
-/

namespace Hub.Oci.Refine.Quota

open Hub.Oci
open Hub.Oci.Quota (Reservation)

/-! ## State -/

/-- The registry and the ledger of the organization that owns it. -/
structure State where
  /-- The registry and its write requests in flight. -/
  wire : Wire.State
  /-- The organization's ledger. -/
  ledger : Oci.Quota.State

/-- An empty registry and an empty ledger with a limit. -/
def State.initial (limit : Nat) : State :=
  { wire := Wire.State.initial, ledger := Oci.Quota.State.initial limit }

/-- One step. -/
inductive Event where
  /-- An upload of a digest begins: a reservation is created. -/
  | open_ (digest : Nat)
  /-- Reservation `i` takes more bytes. -/
  | reserve (i bytes : Nat)
  /-- Reservation `i` is given back before it was committed. -/
  | release (i : Nat)
  /-- The catalog insert for reservation `i`: the registry's `catalog` and
  the ledger's commit, in one transaction. -/
  | commit (i : Nat) (children placed : List Nat) (now : Nat)
  /-- The finalize of run `r`: the registry's `finalize` and the release of
  the reservations of the rows it removes, in one transaction. -/
  | finalize (r : Nat)
  /-- A step of any other party of the registry. -/
  | wire (x : Wire.Event)
  deriving DecidableEq, Repr

/-! ## The sweep -/

/-- Whether a finalize taken now removes a reservation's blob: the
reservation is committed and the row of its digest is `deleting`. -/
def removes (reg : Oci.State) (r : Reservation) : Bool :=
  r.phase == .committed && reg.lifecycleIs r.digest .deleting

/-- A reservation after the sweep: released if its blob is removed. -/
def sweepRow (reg : Oci.State) (r : Reservation) : Reservation :=
  if removes reg r then { r with phase := .released } else r

/-- The bytes the sweep gives back: those of the reservations whose blob is
removed. -/
def freed (reg : Oci.State) : List Reservation → Nat
  | [] => 0
  | r :: rest => (if removes reg r then r.bytes else 0) + freed reg rest

/-- The ledger after a finalize: the reservation of every removed row is
released and its bytes are subtracted from use. -/
def sweep (reg : Oci.State) (q : Oci.Quota.State) : Oci.Quota.State :=
  { q with used := q.used - freed reg q.rows, rows := q.rows.map (sweepRow reg) }

/-! ## Steps -/

/-- Which steps other parties may take: all but the two that write the
catalog and the ledger together. -/
def foreign : Wire.Event → Bool
  | .gc (.catalog _ _ _ _ _) | .gc (.finalize _) => false
  | _ => true

/-- The state after a step, or nothing when the step is refused. -/
def next (s : State) : Event → Option State
  | .open_ digest => some { s with ledger := Oci.Quota.apply s.ledger (.open_ digest) }
  | .reserve i bytes =>
    if Oci.Quota.guard s.ledger (.reserve i bytes) then
      some { s with ledger := Oci.Quota.apply s.ledger (.reserve i bytes) }
    else none
  | .release i =>
    if Oci.Quota.guard s.ledger (.release i) then
      some { s with ledger := Oci.Quota.apply s.ledger (.release i) }
    else none
  | .commit i children placed now =>
    match s.ledger.rows[i]? with
    | some row =>
      if Oci.Quota.guard s.ledger (.reserve i 0) &&
          Oci.Quota.guard (Oci.Quota.apply s.ledger (.reserve i 0)) (.commit i) &&
          Wire.guard s.wire (.gc (.catalog row.digest children placed row.charge now)) then
        some
          { wire := Wire.apply s.wire (.gc (.catalog row.digest children placed row.charge now))
            ledger := Oci.Quota.apply (Oci.Quota.apply s.ledger (.reserve i 0)) (.commit i) }
      else none
    | none => none
  | .finalize r =>
    if Wire.guard s.wire (.gc (.finalize r)) then
      some { wire := Wire.apply s.wire (.gc (.finalize r)), ledger := sweep s.wire.reg s.ledger }
    else none
  | .wire x =>
    if Wire.guard s.wire x && foreign x then some { s with wire := Wire.apply s.wire x }
    else none

/-- One step of the ledger joined to the registry. -/
def Step (s t : State) : Prop :=
  ∃ ev, next s ev = some t

variable {s : State}

/-! ## Refinement -/

/-- **Every step is zero or more steps of the registry.** -/
theorem refines {t : State} (step : Step s t) : Star Wire.Step s.wire t.wire := by
  obtain ⟨ev, done⟩ := step
  cases ev with
  | open_ digest => cases done; exact .refl _
  | reserve i bytes =>
    simp only [next] at done
    split at done
    · cases done; exact .refl _
    · cases done
  | release i =>
    simp only [next] at done
    split at done
    · cases done; exact .refl _
    · cases done
  | commit i children placed now =>
    simp only [next] at done
    split at done
    · split at done
      · next ok =>
        simp only [Bool.and_eq_true] at ok
        cases done
        exact .single ⟨_, ok.2, rfl⟩
      · cases done
    · cases done
  | finalize r =>
    simp only [next] at done
    split at done
    · next ok => cases done; exact .single ⟨_, ok, rfl⟩
    · cases done
  | wire x =>
    simp only [next] at done
    split at done
    · next ok =>
      simp only [Bool.and_eq_true] at ok
      cases done
      exact .single ⟨x, ok.1, rfl⟩
    · cases done

/-! ## The ledger equation -/

/-- The bytes of the committed reservations. -/
def committedBytes : List Reservation → Nat
  | [] => 0
  | r :: rest => (if r.phase = .committed then r.bytes else 0) + committedBytes rest

/-- The bytes of the reserved reservations. -/
def reservedBytes : List Reservation → Nat
  | [] => 0
  | r :: rest => (if r.phase = .reserved then r.bytes else 0) + reservedBytes rest

/-- The ledger's sum is the committed bytes plus the reserved bytes. -/
theorem total_split (rows : List Reservation) :
    Oci.Quota.total rows = committedBytes rows + reservedBytes rows := by
  induction rows with
  | nil => rfl
  | cons r rest ih =>
    simp only [Oci.Quota.total, committedBytes, reservedBytes, ih, Reservation.charge]
    cases r.phase <;> simp <;> omega

/-- **Use is the committed bytes plus the reserved bytes.** With `Agree`,
the committed reservations are the catalogued blobs, one each, at the blob's
size; the reserved ones are the uploads in flight. -/
theorem use_explained (ledger : Oci.Quota.Inv s.ledger) :
    s.ledger.used = committedBytes s.ledger.rows + reservedBytes s.ledger.rows := by
  rw [ledger.conserved, total_split]

/-- The sweep takes from the ledger's sum exactly the bytes it frees. -/
theorem sweep_total (reg : Oci.State) (rows : List Reservation) :
    Oci.Quota.total (rows.map (sweepRow reg)) + freed reg rows = Oci.Quota.total rows := by
  induction rows with
  | nil => rfl
  | cons r rest ih =>
    simp only [List.map_cons, Oci.Quota.total, freed, sweepRow]
    cases gone : removes reg r with
    | false =>
      simp only [Bool.false_eq_true, ite_false]
      omega
    | true =>
      have committed : r.phase = .committed := by
        simp only [removes, Bool.and_eq_true, beq_iff_eq] at gone
        exact gone.1
      simp only [ite_true, Reservation.charge, committed]
      omega

/-- A row found after the sweep is the sweep of the row that was there. -/
theorem sweep_row {reg : Oci.State} {rows : List Reservation} {i : Nat} {after : Reservation}
    (found : (rows.map (sweepRow reg))[i]? = some after) :
    ∃ before, rows[i]? = some before ∧ after = sweepRow reg before := by
  rw [List.getElem?_map] at found
  obtain ⟨before, hb, rfl⟩ := Option.map_eq_some_iff.mp found
  exact ⟨before, hb, rfl⟩

/-- A reservation that is committed after the sweep was committed before it,
was not removed, and is unchanged. -/
theorem sweepRow_committed {reg : Oci.State} {r : Reservation}
    (committed : (sweepRow reg r).phase = .committed) :
    sweepRow reg r = r ∧ removes reg r = false := by
  unfold sweepRow at committed ⊢
  cases gone : removes reg r with
  | false => simp
  | true => simp [gone] at committed

/-- The sweep preserves the ledger invariant: use still equals the bytes of
the live reservations, stays within the limit, and a digest is still charged
at most once. -/
theorem sweep_inv (reg : Oci.State) {q : Oci.Quota.State} (inv : Oci.Quota.Inv q) :
    Oci.Quota.Inv (sweep reg q) where
  conserved := by
    have := sweep_total reg q.rows
    have conserved := inv.conserved
    show q.used - freed reg q.rows = Oci.Quota.total (q.rows.map (sweepRow reg))
    omega
  bounded := by
    have := inv.bounded
    show q.used - freed reg q.rows ≤ q.limit
    omega
  once := by
    intro i j ri rj hi hj ci cj same
    obtain ⟨bi, hbi, rfl⟩ := sweep_row hi
    obtain ⟨bj, hbj, rfl⟩ := sweep_row hj
    obtain ⟨keptI, _⟩ := sweepRow_committed ci
    obtain ⟨keptJ, _⟩ := sweepRow_committed cj
    rw [keptI] at ci same
    rw [keptJ] at cj same
    exact inv.once i j bi bj hbi hbj ci cj same

/-- **The ledger invariant holds after every step.** The ledger's part of
each step is one or two steps of `Hub.Oci.Quota`, or the sweep. -/
theorem ledger_inv {t : State} (inv : Oci.Quota.Inv s.ledger) (step : Step s t) :
    Oci.Quota.Inv t.ledger := by
  obtain ⟨ev, done⟩ := step
  cases ev with
  | open_ digest => cases done; exact inv.step ⟨.open_ digest, rfl, rfl⟩
  | reserve i bytes =>
    simp only [next] at done
    split at done
    · next ok => cases done; exact inv.step ⟨_, ok, rfl⟩
    · cases done
  | release i =>
    simp only [next] at done
    split at done
    · next ok => cases done; exact inv.step ⟨_, ok, rfl⟩
    · cases done
  | commit i children placed now =>
    simp only [next] at done
    split at done
    · split at done
      · next ok =>
        simp only [Bool.and_eq_true] at ok
        cases done
        exact (inv.step ⟨_, ok.1.1, rfl⟩).step ⟨_, ok.1.2, rfl⟩
      · cases done
    · cases done
  | finalize r =>
    simp only [next] at done
    split at done
    · cases done; exact sweep_inv _ inv
    · cases done
  | wire x =>
    simp only [next] at done
    split at done
    · cases done; exact inv
    · cases done

/-! ## The correspondence -/

/-- What the ledger and the registry agree on. -/
structure Agree (s : State) : Prop where
  /-- A committed reservation's digest has a blob row whose size is the
  reservation's bytes. -/
  charged : ∀ (i : Nat) (r : Reservation), s.ledger.rows[i]? = some r → r.phase = .committed →
    ∃ row, s.wire.reg.blobs r.digest = some row ∧ row.size = r.bytes
  /-- Every blob row has a committed reservation for its digest. -/
  covered : ∀ (d : Nat) (row : Blob), s.wire.reg.blobs d = some row →
    ∃ (i : Nat) (r : Reservation), s.ledger.rows[i]? = some r ∧ r.phase = .committed ∧
      r.digest = d

/-- An empty registry and an empty ledger agree. -/
theorem Agree.initial (limit : Nat) : Agree (State.initial limit) :=
  ⟨(by intro i r h; simp [State.initial, Oci.Quota.State.initial] at h),
    (by intro d row h; cases h)⟩

/-- The correspondence survives a registry step that is neither a catalog
insert nor a finalize, whatever happens to the requests in flight. -/
theorem Agree.reg_step (inv : Oci.Inv s.wire.reg) (agree : Agree s) {e : Oci.Event}
    (ok : Oci.Allowed s.wire.reg e)
    (notCatalog : ∀ d children placed size now, e ≠ .catalog d children placed size now)
    (notFinalize : ∀ r, e ≠ .finalize r) (flight : List (Nat × Nat)) :
    Agree { s with wire := { reg := Oci.apply s.wire.reg e, flight } } where
  charged := by
    intro i r found committed
    obtain ⟨row, hb, size⟩ := agree.charged i r found committed
    rcases row_kept inv ok hb with ⟨after, ha, same, _⟩ | ⟨⟨run, rfl⟩, _⟩
    · exact ⟨after, ha, same.trans size⟩
    · exact absurd rfl (notFinalize run)
  covered := by
    intro d row ha
    rcases row_added (s := s.wire.reg) (e := e) ha with ⟨before, hb, _⟩ |
      ⟨children, placed, size, now, rfl, _⟩
    · exact agree.covered d before hb
    · exact absurd rfl (notCatalog d children placed size now)

/-- A lookup after one reservation is replaced, away from the replaced
position, finds what was there. -/
theorem set_other {rows : List Reservation} {k j : Nat} {new r : Reservation} (ne : j ≠ k)
    (found : rows[j]? = some r) : (rows.set k new)[j]? = some r := by
  rw [List.getElem?_set_ne (Ne.symm ne)]
  exact found

/-- The correspondence survives a ledger change that replaces one
reservation that was not committed by one that is not committed. -/
theorem Agree.replace (agree : Agree s) {k : Nat} {old new : Reservation}
    (found : s.ledger.rows[k]? = some old) (wasOpen : old.phase ≠ .committed)
    (staysOpen : new.phase ≠ .committed) (used : Nat) :
    Agree { s with ledger := { s.ledger with used, rows := s.ledger.rows.set k new } } where
  charged := by
    intro i r hi committed
    rcases Oci.Quota.set_cases hi with ⟨_, rfl⟩ | ⟨_, old'⟩
    · exact absurd committed staysOpen
    · exact agree.charged i r old' committed
  covered := by
    intro d row hb
    obtain ⟨j, r, hj, committed, same⟩ := agree.covered d row hb
    have ne : j ≠ k := by
      rintro rfl
      rw [found] at hj
      cases hj
      exact wasOpen committed
    exact ⟨j, r, set_other ne hj, committed, same⟩

/-- **Every step preserves the correspondence.** -/
theorem Agree.step {t : State} (inv : Oci.Inv s.wire.reg) (agree : Agree s) (step : Step s t) :
    Agree t := by
  obtain ⟨ev, done⟩ := step
  cases ev with
  | open_ digest =>
    cases done
    refine ⟨?_, ?_⟩
    · intro i r hi committed
      have old : s.ledger.rows[i]? = some r := by
        have hi' : (s.ledger.rows ++ [⟨digest, 0, .pending⟩])[i]? = some r := hi
        by_cases inside : i < s.ledger.rows.length
        · rwa [List.getElem?_append_left inside] at hi'
        · rw [List.getElem?_append_right (Nat.le_of_not_lt inside)] at hi'
          have : r = ⟨digest, 0, .pending⟩ := by
            cases hk : i - s.ledger.rows.length with
            | zero => simpa [hk] using hi'.symm
            | succ m => simp [hk] at hi'
          rw [this] at committed
          cases committed
      exact agree.charged i r old committed
    · intro d row hb
      obtain ⟨j, r, hj, committed, same⟩ := agree.covered d row hb
      refine ⟨j, r, ?_, committed, same⟩
      show (s.ledger.rows ++ [⟨digest, 0, .pending⟩])[j]? = some r
      rw [List.getElem?_append_left (List.getElem?_eq_some_iff.mp hj).1]
      exact hj
  | reserve i bytes =>
    simp only [next] at done
    split at done
    case isFalse => cases done
    next ok =>
    cases done
    simp only [Oci.Quota.guard, Bool.and_eq_true] at ok
    obtain ⟨r, found, test⟩ := Oci.Quota.rowIs_iff.mp ok.1
    have wasOpen : r.phase ≠ .committed := by
      intro committed
      simp [committed] at test
    simp only [Oci.Quota.apply, found]
    exact agree.replace found wasOpen (by simp) _
  | release i =>
    simp only [next] at done
    split at done
    case isFalse => cases done
    next ok =>
    cases done
    simp only [Oci.Quota.guard] at ok
    obtain ⟨r, found, test⟩ := Oci.Quota.rowIs_iff.mp ok
    have wasOpen : r.phase ≠ .committed := by
      intro committed
      simp [committed] at test
    simp only [Oci.Quota.apply, found]
    exact agree.replace found wasOpen (by simp) _
  | commit i children placed now =>
    simp only [next] at done
    split at done
    case h_2 => cases done
    next row found =>
    split at done
    case isFalse => cases done
    next ok =>
    cases done
    simp only [Bool.and_eq_true] at ok
    obtain ⟨⟨reserveOk, _⟩, catalogOk⟩ := ok
    simp only [Wire.guard, Bool.and_eq_true] at catalogOk
    simp only [Oci.Quota.guard, Bool.and_eq_true] at reserveOk
    obtain ⟨row', found', test⟩ := Oci.Quota.rowIs_iff.mp reserveOk.1
    rw [found] at found'
    cases found'
    have wasOpen : row.phase ≠ .committed := by
      intro committed
      simp [committed] at test
    have len : i < s.ledger.rows.length := (List.getElem?_eq_some_iff.mp found).1
    -- The ledger after the two steps: reservation `i` is committed with its charge.
    have ledger : Oci.Quota.apply (Oci.Quota.apply s.ledger (.reserve i 0)) (.commit i) =
        { s.ledger with
          used := s.ledger.used + 0
          rows := s.ledger.rows.set i
            { row with bytes := row.charge + 0, phase := .committed } } := by
      simp only [Oci.Quota.apply, found, List.getElem?_set_self len, List.set_set]
    rw [ledger]
    obtain ⟨_, wrote, hc, _, _⟩ := guard_catalog catalogOk.1
    have absent : s.wire.reg.blobs row.digest = none := inv.store.claim_fresh _ wrote hc
    refine ⟨?_, ?_⟩
    · intro j r hj committed
      rcases Oci.Quota.set_cases hj with ⟨_, rfl⟩ | ⟨_, old⟩
      · exact ⟨_, Map.set_same _ _ _, by simp⟩
      · obtain ⟨blob, hb, size⟩ := agree.charged j r old committed
        have ne : r.digest ≠ row.digest := by
          intro eq
          rw [eq, absent] at hb
          cases hb
        exact ⟨blob, (Map.set_other _ _ ne).trans hb, size⟩
    · intro d blob hb
      by_cases here : d = row.digest
      · exact ⟨i, _, List.getElem?_set_self len, rfl, here.symm⟩
      · have old : s.wire.reg.blobs d = some blob := (Map.set_other _ _ here).symm.trans hb
        obtain ⟨j, r, hj, committed, same⟩ := agree.covered d blob old
        have ne : j ≠ i := by
          rintro rfl
          rw [found] at hj
          cases hj
          exact wasOpen committed
        exact ⟨j, r, set_other ne hj, committed, same⟩
  | finalize r =>
    simp only [next] at done
    split at done
    case isFalse => cases done
    next ok =>
    cases done
    simp only [Wire.guard, Bool.and_eq_true] at ok
    obtain ⟨_, run, hr, _⟩ := guard_finalize ok.1
    have blobs : (Oci.apply s.wire.reg (.finalize r)).blobs = settle s.wire.reg.blobs := by
      rw [apply_finalize hr]
    refine ⟨?_, ?_⟩
    · intro i after hi committed
      obtain ⟨before, hb, rfl⟩ := sweep_row hi
      obtain ⟨same, kept⟩ := sweepRow_committed committed
      rw [same] at committed ⊢
      obtain ⟨row, hrow, size⟩ := agree.charged i before hb committed
      have alive : row.lifecycle ≠ .deleting := by
        intro gone
        have taken : removes s.wire.reg before = true := by
          simp [removes, committed, Oci.State.lifecycleIs, hrow, gone]
        rw [taken] at kept
        cases kept
      exact ⟨_, (congrFun blobs _).trans (settle_keeps hrow alive), size⟩
    · intro d row ha
      obtain ⟨before, hb, alive, _⟩ := settle_some ((congrFun blobs d).symm.trans ha)
      obtain ⟨j, res, hj, committed, same⟩ := agree.covered d before hb
      have kept : sweepRow s.wire.reg res = res := by
        unfold sweepRow
        have : removes s.wire.reg res = false := by
          have hb' : s.wire.reg.blobs res.digest = some before := by rw [same]; exact hb
          simp [removes, Oci.State.lifecycleIs, hb', alive]
        simp [this]
      refine ⟨j, res, ?_, committed, same⟩
      show (s.ledger.rows.map (sweepRow s.wire.reg))[j]? = some res
      rw [List.getElem?_map, hj, Option.map_some, kept]
  | wire x =>
    simp only [next] at done
    split at done
    case isFalse => cases done
    next ok =>
    cases done
    simp only [Bool.and_eq_true] at ok
    obtain ⟨allowed, other⟩ := ok
    cases x with
    | gc e =>
      simp only [Wire.guard, Bool.and_eq_true] at allowed
      refine agree.reg_step inv allowed.1 ?_ ?_ s.wire.flight
      · rintro d children placed size now rfl
        simp [foreign] at other
      · rintro run rfl
        simp [foreign] at other
    | send d p => exact ⟨agree.charged, agree.covered⟩
    | land =>
      simp only [Wire.apply]
      split
      · next p d rest _ =>
        refine agree.reg_step inv (Wire.landing_allowed s.wire.reg p d) ?_ ?_ rest <;>
          (intros; unfold Wire.landing; split <;> simp)
      · exact agree
    | lapse => exact ⟨agree.charged, agree.covered⟩

/-- The registry invariant, the ledger invariant, and the correspondence
hold in every state reachable from one that satisfies them. -/
theorem Agree.reach {t : State} (run : Star Step s t) (inv : Oci.Inv s.wire.reg)
    (ledger : Oci.Quota.Inv s.ledger) (agree : Agree s) :
    Oci.Inv t.wire.reg ∧ Oci.Quota.Inv t.ledger ∧ Agree t :=
  Star.invariant (inv := fun u => Oci.Inv u.wire.reg ∧ Oci.Quota.Inv u.ledger ∧ Agree u)
    (fun _ _ h st =>
      ⟨Wire.Inv.wire (refines st) h.1, ledger_inv h.2.1 st, h.2.2.step h.1 st⟩)
    run ⟨inv, ledger, agree⟩

/-! ## What the correspondence says -/

/-- **Every catalogued blob is charged exactly once, at its size.** A blob
row has a committed reservation for its digest carrying the row's size, and
any other committed reservation for that digest is the same reservation. -/
theorem blob_charged_once (ledger : Oci.Quota.Inv s.ledger) (agree : Agree s) {d : Nat}
    {row : Blob} (hb : s.wire.reg.blobs d = some row) :
    ∃ (i : Nat) (r : Reservation), s.ledger.rows[i]? = some r ∧ r.phase = .committed ∧
      r.digest = d ∧ r.bytes = row.size ∧
      ∀ (j : Nat) (r' : Reservation), s.ledger.rows[j]? = some r' → r'.phase = .committed →
        r'.digest = d → j = i := by
  obtain ⟨i, r, hi, committed, same⟩ := agree.covered d row hb
  obtain ⟨row', hb', size⟩ := agree.charged i r hi committed
  rw [same, hb] at hb'
  cases hb'
  exact ⟨i, r, hi, committed, same, size.symm,
    fun j r' hj cj dj => ledger.once j i r' r hj hi cj committed (dj.trans same.symm)⟩

/-- **Finalize returns exactly the bytes it removes.** After the finalize of
a run, use has gone down by the bytes of the reservations whose rows were
`deleting`; each of those reservations carried the size of its row, is
released, and its row is gone; and every other reservation is untouched. -/
theorem finalize_returns {t : State} {r : Nat} (agree : Agree s)
    (ledger : Oci.Quota.Inv s.ledger) (done : next s (.finalize r) = some t) :
    t.ledger.used + freed s.wire.reg s.ledger.rows = s.ledger.used ∧
      ∀ (i : Nat) (res : Reservation), s.ledger.rows[i]? = some res →
        (removes s.wire.reg res = true →
          (∃ row, s.wire.reg.blobs res.digest = some row ∧ row.size = res.bytes) ∧
            t.wire.reg.blobs res.digest = none ∧
            t.ledger.rows[i]? = some { res with phase := .released }) ∧
        (removes s.wire.reg res = false → t.ledger.rows[i]? = some res) := by
  simp only [next] at done
  split at done
  case isFalse => cases done
  next ok =>
  cases done
  simp only [Wire.guard, Bool.and_eq_true] at ok
  obtain ⟨_, run, hr, _⟩ := guard_finalize ok.1
  have blobs : (Oci.apply s.wire.reg (.finalize r)).blobs = settle s.wire.reg.blobs := by
    rw [apply_finalize hr]
  refine ⟨?_, fun i res hi => ⟨fun gone => ⟨?_, ?_, ?_⟩, fun kept => ?_⟩⟩
  · have := sweep_total s.wire.reg s.ledger.rows
    have conserved := ledger.conserved
    show s.ledger.used - freed s.wire.reg s.ledger.rows + freed s.wire.reg s.ledger.rows =
      s.ledger.used
    omega
  · simp only [removes, Bool.and_eq_true, beq_iff_eq] at gone
    exact agree.charged i res hi gone.1
  · simp only [removes, Bool.and_eq_true, beq_iff_eq] at gone
    obtain ⟨row, hb, deleting⟩ := lifecycleIs_iff.mp gone.2
    refine (congrFun blobs _).trans ?_
    simp [settle, hb, deleting]
  · show (s.ledger.rows.map (sweepRow s.wire.reg))[i]? = _
    rw [List.getElem?_map, hi, Option.map_some]
    simp [sweepRow, gone]
  · show (s.ledger.rows.map (sweepRow s.wire.reg))[i]? = _
    rw [List.getElem?_map, hi, Option.map_some]
    simp [sweepRow, kept]

/-- **The catalog insert charges the row's size.** After an accepted
`commit`, the reservation is committed, the digest has a row, and the row's
size is the bytes the reservation held. -/
theorem commit_charges {t : State} {i : Nat} {children placed : List Nat} {now : Nat}
    {res : Reservation} (found : s.ledger.rows[i]? = some res)
    (done : next s (.commit i children placed now) = some t) :
    (∃ row, t.wire.reg.blobs res.digest = some row ∧ row.size = res.charge ∧
        row.lifecycle = .active) ∧
      t.ledger.rows[i]? = some { res with bytes := res.charge + 0, phase := .committed } := by
  simp only [next, found] at done
  split at done
  case isFalse => cases done
  next ok =>
  cases done
  have len : i < s.ledger.rows.length := (List.getElem?_eq_some_iff.mp found).1
  refine ⟨⟨_, Map.set_same _ _ _, rfl, rfl⟩, ?_⟩
  simp only [Oci.Quota.apply, found, List.getElem?_set_self len, List.set_set]

/-! ## Exits -/

/-- **A reservation that was never committed can always be released,**
whatever the registry is doing: the release compares nothing in the
registry. A committed reservation is released by the finalize that removes
its row (`finalize_returns`). -/
theorem can_release {i : Nat} {res : Reservation} (found : s.ledger.rows[i]? = some res)
    (open_ : res.phase = .pending ∨ res.phase = .reserved) :
    CanReach Step (fun t => ∃ after : Reservation, t.ledger.rows[i]? = some after ∧
      after.phase = .released ∧ t.wire = s.wire) s := by
  have len : i < s.ledger.rows.length := (List.getElem?_eq_some_iff.mp found).1
  have ok : Oci.Quota.guard s.ledger (.release i) = true := by
    rcases open_ with phase | phase <;> simp [Oci.Quota.guard, Oci.Quota.rowIs, found, phase]
  have done : next s (.release i) =
      some { s with ledger := Oci.Quota.apply s.ledger (.release i) } := by
    simp only [next, ok, ite_true]
  refine CanReach.after ⟨_, done⟩ (CanReach.now ⟨{ res with phase := .released }, ?_, rfl, rfl⟩)
  simp only [Oci.Quota.apply, found, List.getElem?_set_self len]

/-! ## Taking part in a transaction of the composite -/

/-- The registry statements a step carries. -/
def statements (s : State) : Event → List Wire.Event
  | .open_ _ | .reserve _ _ | .release _ => []
  | .commit i children placed now =>
    match s.ledger.rows[i]? with
    | some row => [.gc (.catalog row.digest children placed row.charge now)]
    | none => []
  | .finalize r => [.gc (.finalize r)]
  | .wire x => [x]

/-- The ledger as a mechanism joined to the registry: it observes the
statements of other parties with `Event.wire`, and every other step is its
own transaction. -/
def machine : Machine State where
  wire := State.wire
  step := Step
  follow a x b := next a (.wire x) = some b
  own a xs b := ∃ ev, (∀ x, ev ≠ .wire x) ∧ xs = statements a ev ∧ next a ev = some b
  follow_step h := ⟨_, h⟩
  own_step h := let ⟨ev, _, _, done⟩ := h; ⟨ev, done⟩
  follow_wire := by
    intro a b x done
    simp only [next] at done
    split at done
    · next ok =>
      simp only [Bool.and_eq_true] at ok
      cases done
      exact ⟨ok.1, rfl⟩
    · cases done
  own_wire := by
    rintro a b xs ⟨ev, own, rfl, done⟩
    cases ev with
    | wire x => exact absurd rfl (own x)
    | open_ digest => cases done; rfl
    | reserve i bytes =>
      simp only [next] at done
      split at done
      · cases done; rfl
      · cases done
    | release i =>
      simp only [next] at done
      split at done
      · cases done; rfl
      · cases done
    | commit i children placed now =>
      simp only [next] at done
      split at done
      · next row found =>
        split at done
        · next ok =>
          simp only [Bool.and_eq_true] at ok
          cases done
          simp only [statements, found, Wire.run, ok.2, ite_true]
        · cases done
      · cases done
    | finalize r =>
      simp only [next] at done
      split at done
      · next ok =>
        cases done
        simp only [statements, Wire.run, ok, ite_true]
      · cases done
  refines := refines

end Hub.Oci.Refine.Quota
