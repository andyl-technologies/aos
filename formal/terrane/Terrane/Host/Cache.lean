import Terrane.Base
import Terrane.Relation

/-!
# The host cache: quota, leases, and delete

`terrane-cached` holds verified bytes on one machine: chunk bodies under
`chunks/` and whole files under `sealed/`. This module specifies what it
keeps account of. An entry is a key (a content id), its bytes, and where it
is: resident, in the first phase of delete, or quarantined.

## Space

The cache has a byte limit, and the filesystem's project quota is set to the
same number. Space is taken in three steps: reserve an upper bound before
fetching, write, then settle to the measured size (`Op.reserve`, `Op.admit`).
The ledger holds three counters, and `resident + reserved + pending <= limit`
always. A body is admitted only after its bytes measured to its key
(verify-before-admit), so nothing unverified is ever resident.

## Leases

A reader takes a lease on a set of keys with an expiry. The lease table is
written durably before the lease is answered, so a lease survives a restart.
While a lease is live its keys are pinned. Releasing a lease starts a grace
period during which its keys stay pinned, so a reader that releases and asks
again a moment later finds its entries. A lease may name keys that are not
resident yet; they are pinned from the moment they are admitted.

## Delete

Delete is two steps: rename out of the resident name (`Op.retire`), then
unlink (`Op.unlink`). Between them `Op.restore` renames back, which is how a
lease request for a key in the first phase is served: restore, then lease.
A pinned key is never retired, and a lease is refused while one of its keys
is in the first phase, so a pinned key is never unlinked. For a sealed file
the cache sends both steps to the sealer, which alone writes `sealed/` and
`pending/`; for a chunk body the cache does them itself.

## Quarantine

Every read re-verifies. An entry whose bytes no longer measure to its key
(`Op.rot` models the disk changing them) is moved to `quarantine/` on the
read that finds it and is never served. It keeps its quota charge until
`Op.purge` removes it. The reader sees a miss and the cache fetches the
content again from a tier.

## Theorems

* `reachable_inv`, `within_limit`: in every reachable state
  `resident + reserved + pending <= limit`.
* `ledger_exact`: the counters equal what the entries and reservations add
  up to in every reachable state, so every charge is released exactly once.
* `admit_verified`: a body is admitted only if it measures to its key.
* `pinned_not_pending`: no pinned key is in the first phase of delete.
* `pinned_not_deleted`: retiring or unlinking a pinned key is refused.
* `pinned_stays`: a resident pinned entry is still present after any step,
  and still resident unless its bytes had stopped verifying.
* `lease_persists`: a lease leaves the table only by release or after its
  expiry. (Restart keeps the table: `Terrane.Host.Recover.recover_leases`.)
* `reader_opens`: a reader with a live lease on an intact resident entry is
  served it, and the read changes nothing.
* `served_verified`: whatever is served measures to the key asked for.
-/

namespace Terrane.Host.Cache

/-- Where an entry's bytes are. -/
inductive Place where
  /-- Under its name, readable. -/
  | resident
  /-- Renamed away in the first phase of delete; an unlink will follow. -/
  | pending
  /-- In `quarantine/` after failing verification on read. -/
  | quarantined
  deriving DecidableEq, Repr

/-- One cached object. `κ` is the type of keys: a content id together with
whether it names a chunk body or a sealed file. -/
structure Entry (κ : Type) where
  /-- The id the bytes were verified against when admitted. -/
  key : κ
  /-- The bytes on disk now. -/
  body : Bytes
  /-- Where they are. -/
  place : Place
  deriving DecidableEq, Repr

/-- An entry's quota charge: its length. -/
def Entry.size {κ : Type} (e : Entry κ) : Nat :=
  e.body.length

/-- A reader's pin on a set of keys. -/
structure Lease (κ : Type) where
  /-- The lease's identifier, chosen by the cache. -/
  id : Nat
  /-- The pinned keys. -/
  keys : List κ
  /-- The time the pin ends: the requested expiry, or the end of the grace
  period once released. -/
  expiry : Nat
  /-- Whether the reader released the lease. -/
  released : Bool
  deriving DecidableEq, Repr

/-- The three counters the cache keeps in memory and checks before every
reservation. -/
structure Ledger where
  /-- Bytes of resident and quarantined entries. -/
  resident : Nat
  /-- Bytes promised to writes in progress. -/
  reserved : Nat
  /-- Bytes of entries in the first phase of delete. -/
  pending : Nat
  deriving DecidableEq, Repr

/-- Everything charged against the limit. -/
def Ledger.total (l : Ledger) : Nat :=
  l.resident + l.reserved + l.pending

/-- The cache's state. -/
structure State (κ : Type) where
  /-- The byte limit, equal to the project quota. -/
  limit : Nat
  /-- Length of the grace period after a release. -/
  grace : Nat
  /-- The clock. -/
  now : Nat
  /-- What is on disk. -/
  entries : List (Entry κ)
  /-- Open reservations: identifier and bytes. -/
  reservations : List (Nat × Nat)
  /-- The durable lease table. -/
  leases : List (Lease κ)
  /-- The in-memory counters. -/
  ledger : Ledger

/-- An empty cache. -/
def State.empty {κ : Type} (limit grace : Nat) : State κ :=
  ⟨limit, grace, 0, [], [], [], ⟨0, 0, 0⟩⟩

variable {κ : Type} [DecidableEq κ]

/-! ## Entries and sums -/

/-- Bytes of the entries whose place satisfies `sel`. -/
def usage (sel : Place → Bool) : List (Entry κ) → Nat
  | [] => 0
  | e :: es => (if sel e.place then e.size else 0) + usage sel es

/-- Places charged to the `resident` counter: a quarantined entry still
occupies the disk. -/
def Place.charged : Place → Bool
  | .pending => false
  | _ => true

/-- Places charged to the `pending` counter. -/
def Place.leaving : Place → Bool
  | .pending => true
  | _ => false

/-- Bytes in open reservations. -/
def reservedBytes : List (Nat × Nat) → Nat
  | [] => 0
  | r :: rs => r.2 + reservedBytes rs

/-- The counters computed from the entries and reservations. -/
def measured (entries : List (Entry κ)) (reservations : List (Nat × Nat)) : Ledger :=
  ⟨usage Place.charged entries, reservedBytes reservations, usage Place.leaving entries⟩

/-- The entry with a key. -/
def find (k : κ) (es : List (Entry κ)) : Option (Entry κ) :=
  es.find? fun e => e.key == k

/-- Replaces the entry with a key by `g` of it. -/
def update (k : κ) (g : Entry κ → Entry κ) (es : List (Entry κ)) : List (Entry κ) :=
  es.map fun e => if e.key = k then g e else e

/-- Removes the entry with a key. -/
def remove (k : κ) (es : List (Entry κ)) : List (Entry κ) :=
  es.filter fun e => e.key != k

/-- A reservation's amount. -/
def reservation (id : Nat) (rs : List (Nat × Nat)) : Option Nat :=
  (rs.find? fun r => r.1 == id).map (·.2)

/-! ## Leases -/

/-- Whether a lease pins its keys at a time: until its expiry, which after a
release is the end of the grace period. -/
def Lease.pins (l : Lease κ) (now : Nat) : Bool :=
  decide (now < l.expiry)

/-- Whether a lease is live: not released and not expired. -/
def Lease.live (l : Lease κ) (now : Nat) : Bool :=
  !l.released && decide (now < l.expiry)

/-- Whether a key is pinned: some lease that names it is live or in grace. -/
def pinned (s : State κ) (k : κ) : Bool :=
  s.leases.any fun l => l.keys.contains k && l.pins s.now

/-- Whether a read of `k` under lease `lease` is served: the lease is live
and names the key, and the entry is resident and its bytes measure to the
key. -/
def serves (measure : Bytes → κ) (s : State κ) (lease : Nat) (k : κ) : Bool :=
  (s.leases.any fun l => l.id == lease && l.live s.now && l.keys.contains k) &&
    (s.entries.any fun e => e.key == k && e.place == .resident && decide (measure e.body = k))

/-! ## Operations -/

/-- One thing the cache does, or one thing that happens to it. -/
inductive Op (κ : Type) where
  /-- Reserve `amount` bytes for a write, under a new identifier. -/
  | reserve (id amount : Nat)
  /-- Give a reservation back unused. -/
  | cancel (id : Nat)
  /-- Store a fetched body under `key`, settling reservation `id` to the
  body's length. -/
  | admit (id : Nat) (key : κ) (body : Bytes)
  /-- Grant a lease. -/
  | lease (id : Nat) (keys : List κ) (expiry : Nat)
  /-- Release a live lease; its keys enter grace. -/
  | release (id : Nat)
  /-- Drop every lease whose pin has ended from the table. -/
  | reap
  /-- The clock advances. -/
  | tick (now : Nat)
  /-- A reader opens a key under its lease. The bytes are verified; a
  mismatch moves the entry to quarantine. -/
  | read (lease : Nat) (key : κ)
  /-- First phase of delete: rename away. -/
  | retire (key : κ)
  /-- Undo the first phase: rename back. -/
  | restore (key : κ)
  /-- Second phase of delete: unlink. -/
  | unlink (key : κ)
  /-- Remove a quarantined entry. -/
  | purge (key : κ)
  /-- The disk changes an entry's bytes without changing its length. -/
  | rot (key : κ) (body : Bytes)

/-- The state after an operation, or `none` when the cache refuses it.
`measure` computes the key a body verifies against. -/
def apply (measure : Bytes → κ) (s : State κ) : Op κ → Option (State κ)
  | .reserve id amount =>
    if reservation id s.reservations = none ∧ s.ledger.total + amount ≤ s.limit then
      some { s with
        reservations := (id, amount) :: s.reservations
        ledger := { s.ledger with reserved := s.ledger.reserved + amount } }
    else none
  | .cancel id =>
    match reservation id s.reservations with
    | some amount =>
      some { s with
        reservations := s.reservations.erase (id, amount)
        ledger := { s.ledger with reserved := s.ledger.reserved - amount } }
    | none => none
  | .admit id key body =>
    match reservation id s.reservations with
    | some amount =>
      if measure body = key ∧ body.length ≤ amount ∧ find key s.entries = none then
        some { s with
          entries := ⟨key, body, .resident⟩ :: s.entries
          reservations := s.reservations.erase (id, amount)
          ledger := { s.ledger with
            reserved := s.ledger.reserved - amount
            resident := s.ledger.resident + body.length } }
      else none
    | none => none
  | .lease id keys expiry =>
    if (s.leases.all fun l => l.id != id) ∧ s.now < expiry ∧
        (s.entries.all fun e => !keys.contains e.key || e.place == .resident) then
      some { s with leases := ⟨id, keys, expiry, false⟩ :: s.leases }
    else none
  | .release id =>
    if s.leases.any fun l => l.id == id && l.live s.now then
      some { s with
        leases := s.leases.map fun l =>
          if l.id = id ∧ l.live s.now then { l with released := true, expiry := s.now + s.grace }
          else l }
    else none
  | .reap => some { s with leases := s.leases.filter fun l => l.pins s.now }
  | .tick now => if s.now ≤ now then some { s with now := now } else none
  | .read lease key =>
    if s.leases.any fun l => l.id == lease && l.live s.now && l.keys.contains key then
      match find key s.entries with
      | some e =>
        if e.place = .resident then
          if measure e.body = key then some s
          else
            some { s with
              entries := update key (fun e => { e with place := .quarantined }) s.entries }
        else none
      | none => none
    else none
  | .retire key =>
    match find key s.entries with
    | some e =>
      if e.place = .resident ∧ pinned s key = false then
        some { s with
          entries := update key (fun e => { e with place := .pending }) s.entries
          ledger := { s.ledger with
            resident := s.ledger.resident - e.size
            pending := s.ledger.pending + e.size } }
      else none
    | none => none
  | .restore key =>
    match find key s.entries with
    | some e =>
      if e.place = .pending then
        some { s with
          entries := update key (fun e => { e with place := .resident }) s.entries
          ledger := { s.ledger with
            resident := s.ledger.resident + e.size
            pending := s.ledger.pending - e.size } }
      else none
    | none => none
  | .unlink key =>
    match find key s.entries with
    | some e =>
      if e.place = .pending then
        some { s with
          entries := remove key s.entries
          ledger := { s.ledger with pending := s.ledger.pending - e.size } }
      else none
    | none => none
  | .purge key =>
    match find key s.entries with
    | some e =>
      if e.place = .quarantined then
        some { s with
          entries := remove key s.entries
          ledger := { s.ledger with resident := s.ledger.resident - e.size } }
      else none
    | none => none
  | .rot key body =>
    match find key s.entries with
    | some e =>
      if body.length = e.body.length then
        some { s with entries := update key (fun e => { e with body := body }) s.entries }
      else none
    | none => none

/-- One step of the cache: any accepted operation. -/
def Step (measure : Bytes → κ) (s t : State κ) : Prop :=
  ∃ op, apply measure s op = some t

/-- The states reachable from an empty cache. -/
def Reachable (measure : Bytes → κ) (limit grace : Nat) (s : State κ) : Prop :=
  Star (Step measure) (State.empty limit grace) s

/-- What holds of the cache in every reachable state. -/
structure Inv (s : State κ) : Prop where
  /-- The resident counter is the bytes of resident and quarantined entries. -/
  resident : s.ledger.resident = usage Place.charged s.entries
  /-- The reserved counter is the bytes of open reservations. -/
  reserved : s.ledger.reserved = reservedBytes s.reservations
  /-- The pending counter is the bytes of entries awaiting unlink. -/
  pending : s.ledger.pending = usage Place.leaving s.entries
  /-- The charge is within the limit. -/
  within : s.ledger.resident + s.ledger.reserved + s.ledger.pending ≤ s.limit
  /-- A key has one entry, so it is in one place. -/
  distinct : (s.entries.map (·.key)).Nodup
  /-- No pinned key is in the first phase of delete. -/
  unpinned : ∀ e ∈ s.entries, e.place = .pending → pinned s e.key = false

/-- Unfolds an accepted operation into its accepting branches. -/
local macro "accepted " h:ident : tactic =>
  `(tactic| (
    simp only [apply] at $h:ident
    (repeat' split at $h:ident)
    all_goals try cases $h:ident))

/-! ## Lemmas about entries -/

/-- A found entry is in the list and has the key asked for. -/
theorem find_some {k : κ} {es : List (Entry κ)} {e : Entry κ} (h : find k es = some e) :
    e ∈ es ∧ e.key = k :=
  ⟨List.mem_of_find?_eq_some h, by simpa using List.find?_some h⟩

/-- A key with no entry is not among the keys. -/
theorem find_none {k : κ} {es : List (Entry κ)} (h : find k es = none) :
    k ∉ es.map (·.key) := by
  intro mem
  obtain ⟨e, he, rfl⟩ := List.mem_map.mp mem
  have := List.find?_eq_none.mp h e he
  simp at this

/-- An update that keeps keys keeps the list of keys. -/
theorem keys_update {k : κ} {g : Entry κ → Entry κ} (keep : ∀ e, (g e).key = e.key)
    (es : List (Entry κ)) : (update k g es).map (·.key) = es.map (·.key) := by
  simp only [update, List.map_map]
  refine List.map_congr_left fun e _ => ?_
  by_cases h : e.key = k <;> simp [h, keep]

/-- Removal keeps keys distinct. -/
theorem nodup_remove {k : κ} {es : List (Entry κ)} (h : (es.map (·.key)).Nodup) :
    ((remove k es).map (·.key)).Nodup :=
  h.sublist (List.Sublist.map _ List.filter_sublist)

/-- Updating a key that has no entry changes nothing. -/
theorem update_absent {k : κ} {g : Entry κ → Entry κ} :
    ∀ {es : List (Entry κ)}, k ∉ es.map (·.key) → update k g es = es
  | [], _ => rfl
  | e :: es, absent => by
    simp only [List.map_cons, List.mem_cons, not_or] at absent
    have head : ¬e.key = k := fun h => absent.1 h.symm
    have ih := update_absent (g := g) absent.2
    simp only [update] at ih ⊢
    simp [head, ih]

/-- Removing a key that has no entry changes nothing. -/
theorem remove_absent {k : κ} : ∀ {es : List (Entry κ)}, k ∉ es.map (·.key) → remove k es = es
  | [], _ => rfl
  | e :: es, absent => by
    simp only [List.map_cons, List.mem_cons, not_or] at absent
    have head : ¬e.key = k := fun h => absent.1 h.symm
    have ih := remove_absent absent.2
    simp only [remove] at ih ⊢
    simp only [List.filter_cons, bne_iff_ne, ne_eq, head, not_false_eq_true, ↓reduceIte, ih]

/-- What an update does to a sum: the old entry's share is replaced by the
new one's. -/
theorem usage_update (sel : Place → Bool) {g : Entry κ → Entry κ} :
    ∀ {es : List (Entry κ)} {e : Entry κ}, (es.map (·.key)).Nodup → e ∈ es →
      usage sel (update e.key g es) + (if sel e.place then e.size else 0) =
        usage sel es + (if sel (g e).place then (g e).size else 0)
  | x :: xs, e, distinct, mem => by
    simp only [List.map_cons, List.nodup_cons] at distinct
    by_cases head : x = e
    · subst head
      have rest : update x.key g xs = xs := update_absent distinct.1
      simp only [update] at rest
      simp only [update, List.map_cons, ↓reduceIte, usage, rest]
      omega
    · have tail : e ∈ xs := (List.mem_cons.mp mem).resolve_left fun h => head h.symm
      have differ : x.key ≠ e.key := fun h => distinct.1 (h ▸ List.mem_map_of_mem tail)
      have ih := usage_update sel (g := g) distinct.2 tail
      simp only [update] at ih
      simp only [update, List.map_cons, differ, ↓reduceIte, usage]
      omega

/-- What a removal does to a sum: the entry's share is gone. -/
theorem usage_remove (sel : Place → Bool) :
    ∀ {es : List (Entry κ)} {e : Entry κ}, (es.map (·.key)).Nodup → e ∈ es →
      usage sel (remove e.key es) + (if sel e.place then e.size else 0) = usage sel es
  | x :: xs, e, distinct, mem => by
    simp only [List.map_cons, List.nodup_cons] at distinct
    by_cases head : x = e
    · subst head
      have rest : remove x.key xs = xs := remove_absent distinct.1
      simp only [remove] at rest
      simp only [remove, List.filter_cons, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte,
        usage, rest]
      omega
    · have tail : e ∈ xs := (List.mem_cons.mp mem).resolve_left fun h => head h.symm
      have differ : x.key ≠ e.key := fun h => distinct.1 (h ▸ List.mem_map_of_mem tail)
      have ih := usage_remove sel distinct.2 tail
      simp only [remove] at ih
      simp only [remove, List.filter_cons, bne_iff_ne, ne_eq, differ, not_false_eq_true,
        ↓reduceIte, usage]
      omega

/-- An entry of an updated list is an old entry or the image of the one with
the key. -/
theorem mem_update {k : κ} {g : Entry κ → Entry κ} {es : List (Entry κ)} {x : Entry κ}
    (h : x ∈ update k g es) : x ∈ es ∨ ∃ e ∈ es, e.key = k ∧ x = g e := by
  obtain ⟨e, he, eq⟩ := List.mem_map.mp h
  by_cases same : e.key = k
  · simp only [same, ↓reduceIte] at eq
    exact .inr ⟨e, he, same, eq.symm⟩
  · simp only [same, ↓reduceIte] at eq
    exact .inl (eq ▸ he)

/-- An entry stays in an updated list, changed if it has the key. -/
theorem update_mem {k : κ} {g : Entry κ → Entry κ} {es : List (Entry κ)} {e : Entry κ}
    (h : e ∈ es) : (if e.key = k then g e else e) ∈ update k g es :=
  List.mem_map.mpr ⟨e, h, rfl⟩

omit [DecidableEq κ] in
/-- With distinct keys, two entries with one key are one entry. -/
theorem key_unique :
    ∀ {es : List (Entry κ)} {a b : Entry κ}, (es.map (·.key)).Nodup → a ∈ es → b ∈ es →
      a.key = b.key → a = b
  | x :: xs, a, b, distinct, ha, hb, same => by
    simp only [List.map_cons, List.nodup_cons, List.mem_map, not_exists, not_and] at distinct
    cases List.mem_cons.mp ha with
    | inl ha =>
      cases List.mem_cons.mp hb with
      | inl hb => exact ha.trans hb.symm
      | inr hb => exact absurd (ha ▸ same).symm (distinct.1 b hb)
    | inr ha =>
      cases List.mem_cons.mp hb with
      | inl hb => exact absurd (hb ▸ same) (distinct.1 a ha)
      | inr hb => exact key_unique distinct.2 ha hb same

/-- A found reservation is in the list. -/
theorem reservation_mem {id amount : Nat} {rs : List (Nat × Nat)}
    (h : reservation id rs = some amount) : (id, amount) ∈ rs := by
  unfold reservation at h
  cases found : rs.find? fun r => r.1 == id with
  | none => simp [found] at h
  | some r =>
    simp only [found, Option.map_some, Option.some.injEq] at h
    have key : r.1 = id := by simpa using List.find?_some found
    have mem := List.mem_of_find?_eq_some found
    rw [← key, ← h]
    exact mem

/-- Erasing a reservation gives its bytes back once. -/
theorem reservedBytes_erase {id amount : Nat} :
    ∀ {rs : List (Nat × Nat)}, (id, amount) ∈ rs →
      reservedBytes (rs.erase (id, amount)) + amount = reservedBytes rs
  | x :: xs, mem => by
    by_cases head : x = (id, amount)
    · subst head
      simp [reservedBytes, Nat.add_comm]
    · have tail : (id, amount) ∈ xs :=
        (List.mem_cons.mp mem).resolve_left fun h => head h.symm
      have ih := reservedBytes_erase tail
      simp only [List.erase_cons, beq_iff_eq, head, ↓reduceIte, reservedBytes]
      omega

/-! ## The invariant holds -/

/-- Both sums after an entry changes place. -/
theorem sums_update {es : List (Entry κ)} {e : Entry κ} (distinct : (es.map (·.key)).Nodup)
    (mem : e ∈ es) (p : Place) :
    usage Place.charged (update e.key (fun x => { x with place := p }) es) +
          (if e.place.charged then e.size else 0) =
        usage Place.charged es + (if p.charged then e.size else 0) ∧
      usage Place.leaving (update e.key (fun x => { x with place := p }) es) +
          (if e.place.leaving then e.size else 0) =
        usage Place.leaving es + (if p.leaving then e.size else 0) :=
  ⟨usage_update Place.charged distinct mem, usage_update Place.leaving distinct mem⟩

/-- Both sums after an entry is removed. -/
theorem sums_remove {es : List (Entry κ)} {e : Entry κ} (distinct : (es.map (·.key)).Nodup)
    (mem : e ∈ es) :
    usage Place.charged (remove e.key es) + (if e.place.charged then e.size else 0) =
        usage Place.charged es ∧
      usage Place.leaving (remove e.key es) + (if e.place.leaving then e.size else 0) =
        usage Place.leaving es :=
  ⟨usage_remove Place.charged distinct mem, usage_remove Place.leaving distinct mem⟩

/-- An update that keeps keys keeps them distinct. -/
theorem nodup_update {k : κ} {g : Entry κ → Entry κ} {es : List (Entry κ)}
    (keep : ∀ e, (g e).key = e.key) (distinct : (es.map (·.key)).Nodup) :
    ((update k g es).map (·.key)).Nodup :=
  keys_update (k := k) keep es ▸ distinct

/-- An update keeps pinned keys out of the first phase if the changed entry
does not enter it pinned. -/
theorem unpinned_update {s : State κ} {k : κ} {g : Entry κ → Entry κ}
    (unpinned : ∀ e ∈ s.entries, e.place = .pending → pinned s e.key = false)
    (new : ∀ x ∈ s.entries, x.key = k → (g x).place = .pending → pinned s (g x).key = false) :
    ∀ x ∈ update k g s.entries, x.place = .pending → pinned s x.key = false := by
  intro x member place
  cases mem_update member with
  | inl old => exact unpinned x old place
  | inr changed =>
    obtain ⟨y, old, same, rfl⟩ := changed
    exact new y old same place

/-- The invariant from its parts, with the ledger facts as one statement. -/
theorem Inv.of {s : State κ}
    (ledger : s.ledger.resident = usage Place.charged s.entries ∧
      s.ledger.reserved = reservedBytes s.reservations ∧
      s.ledger.pending = usage Place.leaving s.entries ∧
      s.ledger.resident + s.ledger.reserved + s.ledger.pending ≤ s.limit)
    (distinct : (s.entries.map (·.key)).Nodup)
    (unpinned : ∀ e ∈ s.entries, e.place = .pending → pinned s e.key = false) : Inv s :=
  ⟨ledger.1, ledger.2.1, ledger.2.2.1, ledger.2.2.2, distinct, unpinned⟩

/-- Every accepted operation keeps the invariant. -/
theorem inv_step {measure : Bytes → κ} {s t : State κ} {op : Op κ} (inv : Inv s)
    (h : apply measure s op = some t) : Inv t := by
  obtain ⟨resident, reserved, pending, within, distinct, unpinned⟩ := inv
  cases op with
  | reserve id amount =>
    accepted h
    rename_i ok
    simp only [Ledger.total] at ok
    exact Inv.of (by dsimp only [reservedBytes]; omega) distinct unpinned
  | cancel id =>
    accepted h
    rename_i amount found
    have back := reservedBytes_erase (reservation_mem found)
    exact Inv.of (by dsimp only; omega) distinct unpinned
  | admit id key body =>
    accepted h
    rename_i amount found ok
    have back := reservedBytes_erase (reservation_mem found)
    refine Inv.of ?_ (List.nodup_cons.mpr ⟨find_none ok.2.2, distinct⟩) fun e mem place => ?_
    · simp only [usage, Place.charged, Place.leaving, Entry.size, ↓reduceIte, Bool.false_eq_true]
      omega
    · cases List.mem_cons.mp mem with
      | inl new => simp [new] at place
      | inr old => exact unpinned e old place
  | lease id keys expiry =>
    accepted h
    rename_i ok
    refine ⟨resident, reserved, pending, within, distinct, fun e mem place => ?_⟩
    have old := unpinned e mem place
    have allowed := List.all_eq_true.mp ok.2.2 e mem
    simp only [pinned, List.any_cons, Bool.or_eq_false_iff] at old ⊢
    refine ⟨?_, old⟩
    cases named : keys.contains e.key
    · simp
    · rw [named] at allowed
      simp [place] at allowed
  | release id =>
    accepted h
    refine ⟨resident, reserved, pending, within, distinct, fun e mem place => ?_⟩
    have old := unpinned e mem place
    simp only [pinned, List.any_eq_false, List.any_map] at old ⊢
    intro l member
    have before := old l member
    simp only [Function.comp]
    split
    · next live =>
      simp only [Lease.live, Bool.and_eq_true] at live
      have pins : l.pins s.now = true := live.2.2
      have unnamed : l.keys.contains e.key = false := by simpa [pins] using before
      simp only [unnamed, Bool.false_and, Bool.false_eq_true, not_false_eq_true]
    · exact before
  | reap =>
    accepted h
    refine ⟨resident, reserved, pending, within, distinct, fun e mem place => ?_⟩
    have old := unpinned e mem place
    simp only [pinned, List.any_eq_false] at old ⊢
    exact fun l member => old l (List.mem_filter.mp member).1
  | tick now =>
    accepted h
    rename_i later
    refine ⟨resident, reserved, pending, within, distinct, fun e mem place => ?_⟩
    have old := unpinned e mem place
    simp only [pinned, List.any_eq_false, Lease.pins, Bool.and_eq_true, decide_eq_true_eq,
      not_and] at old ⊢
    exact fun l member named => by
      have := old l member named
      omega
  | read lease key =>
    accepted h
    · exact ⟨resident, reserved, pending, within, distinct, unpinned⟩
    · rename_i e found place _
      obtain ⟨mem, rfl⟩ := find_some found
      have sums := sums_update distinct mem .quarantined
      simp only [place, Place.charged, Place.leaving, ↓reduceIte, Bool.false_eq_true] at sums
      exact Inv.of (by dsimp only; omega) (nodup_update (fun _ => rfl) distinct)
        (unpinned_update unpinned fun _ _ _ p => by simp at p)
  | retire key =>
    accepted h
    rename_i e found ok
    obtain ⟨mem, rfl⟩ := find_some found
    have sums := sums_update distinct mem .pending
    simp only [ok.1, Place.charged, Place.leaving, ↓reduceIte, Bool.false_eq_true] at sums
    exact Inv.of (by dsimp only; omega) (nodup_update (fun _ => rfl) distinct)
      (unpinned_update unpinned fun _ _ same _ => (congrArg (pinned s) same).trans ok.2)
  | restore key =>
    accepted h
    rename_i e found place
    obtain ⟨mem, rfl⟩ := find_some found
    have sums := sums_update distinct mem .resident
    simp only [place, Place.charged, Place.leaving, ↓reduceIte, Bool.false_eq_true] at sums
    exact Inv.of (by dsimp only; omega) (nodup_update (fun _ => rfl) distinct)
      (unpinned_update unpinned fun _ _ _ p => by simp at p)
  | unlink key =>
    accepted h
    rename_i e found place
    obtain ⟨mem, rfl⟩ := find_some found
    have sums := sums_remove distinct mem
    simp only [place, Place.charged, Place.leaving, ↓reduceIte, Bool.false_eq_true] at sums
    exact Inv.of (by dsimp only; omega) (nodup_remove distinct) fun x member p =>
      unpinned x (List.mem_filter.mp member).1 p
  | purge key =>
    accepted h
    rename_i e found place
    obtain ⟨mem, rfl⟩ := find_some found
    have sums := sums_remove distinct mem
    simp only [place, Place.charged, Place.leaving, ↓reduceIte, Bool.false_eq_true] at sums
    exact Inv.of (by dsimp only; omega) (nodup_remove distinct) fun x member p =>
      unpinned x (List.mem_filter.mp member).1 p
  | rot key body =>
    accepted h
    rename_i e found same
    obtain ⟨mem, rfl⟩ := find_some found
    have charged := usage_update Place.charged (g := fun x => { x with body := body }) distinct mem
    have leaving := usage_update Place.leaving (g := fun x => { x with body := body }) distinct mem
    simp only [Entry.size, same] at charged leaving
    exact Inv.of (by dsimp only; omega) (nodup_update (fun _ => rfl) distinct)
      (unpinned_update unpinned fun x old _ p => unpinned x old p)

/-- The empty cache satisfies the invariant. -/
theorem empty_inv (limit grace : Nat) : Inv (State.empty limit grace : State κ) :=
  ⟨rfl, rfl, rfl, Nat.zero_le _, List.nodup_nil, fun _ mem => by simp [State.empty] at mem⟩

/-- The invariant holds in every reachable state. -/
theorem reachable_inv {measure : Bytes → κ} {limit grace : Nat} {s : State κ}
    (reach : Reachable measure limit grace s) : Inv s :=
  Star.invariant (fun _ _ inv step => step.elim fun _ h => inv_step inv h) reach
    (empty_inv limit grace)

/-- In every reachable state `resident + reserved + pending <= limit`. -/
theorem within_limit {measure : Bytes → κ} {limit grace : Nat} {s : State κ}
    (reach : Reachable measure limit grace s) :
    s.ledger.resident + s.ledger.reserved + s.ledger.pending ≤ s.limit :=
  (reachable_inv reach).within

/-- In every reachable state the ledger is exactly what the entries and
reservations add up to. A charge is therefore released exactly once: twice
would leave a counter below its sum, never would leave it above. -/
theorem ledger_exact {measure : Bytes → κ} {limit grace : Nat} {s : State κ}
    (reach : Reachable measure limit grace s) : s.ledger = measured s.entries s.reservations := by
  obtain ⟨resident, reserved, pending, _, _, _⟩ := reachable_inv reach
  cases ledger : s.ledger with
  | mk a b c =>
    rw [ledger] at resident reserved pending
    exact congr (congr (congrArg Ledger.mk resident) reserved) pending

/-! ## What the cache promises -/

/-- Verify-before-admit: a body is stored only if it measures to its key. -/
theorem admit_verified {measure : Bytes → κ} {s t : State κ} {id : Nat} {key : κ} {body : Bytes}
    (h : apply measure s (.admit id key body) = some t) :
    measure body = key ∧ ⟨key, body, .resident⟩ ∈ t.entries := by
  accepted h
  rename_i ok
  exact ⟨ok.1, List.mem_cons_self ..⟩

/-- No pinned key is in the first phase of delete. -/
theorem pinned_not_pending {s : State κ} (inv : Inv s) {e : Entry κ} (mem : e ∈ s.entries)
    (pin : pinned s e.key = true) : e.place ≠ .pending :=
  fun place => by simp [inv.unpinned e mem place] at pin

/-- A pinned key is never deleted: both the rename away and the unlink are
refused while a live or in-grace lease names it. -/
theorem pinned_not_deleted {measure : Bytes → κ} {s : State κ} (inv : Inv s) {k : κ}
    (pin : pinned s k = true) :
    apply measure s (.retire k) = none ∧ apply measure s (.unlink k) = none := by
  constructor
  · simp only [apply]
    split
    · simp [pin]
    · rfl
  · simp only [apply]
    split
    · next e found =>
      obtain ⟨mem, rfl⟩ := find_some found
      simp [pinned_not_pending inv mem pin]
    · rfl

/-- A resident pinned entry is still present after any operation, and it is
still resident unless its bytes had already stopped measuring to its key, in
which case a read moved it to quarantine. -/
theorem pinned_stays {measure : Bytes → κ} {s t : State κ} {op : Op κ} {e : Entry κ}
    (inv : Inv s) (h : apply measure s op = some t) (mem : e ∈ s.entries)
    (resident : e.place = .resident) (pin : pinned s e.key = true) :
    ∃ e' ∈ t.entries, e'.key = e.key ∧ (e'.place = .resident ∨ measure e.body ≠ e.key) := by
  cases op with
  | admit id key body =>
    accepted h
    exact ⟨e, List.mem_cons_of_mem _ mem, rfl, .inl resident⟩
  | read lease key =>
    accepted h
    · exact ⟨e, mem, rfl, .inl resident⟩
    · rename_i x found _ bad
      refine ⟨_, update_mem mem, ?_⟩
      by_cases same : e.key = key
      · obtain ⟨member, named⟩ := find_some found
        have := key_unique inv.distinct member mem (named.trans same.symm)
        subst this
        exact ⟨by simp [same], .inr (same ▸ bad)⟩
      · simp [same, resident]
  | retire key =>
    accepted h
    rename_i ok
    refine ⟨_, update_mem mem, ?_⟩
    by_cases same : e.key = key
    · simp [← same, pin] at ok
    · simp [same, resident]
  | restore key | rot key body =>
    accepted h
    refine ⟨_, update_mem mem, ?_⟩
    by_cases same : e.key = key <;> simp [same, resident]
  | unlink key | purge key =>
    accepted h
    rename_i x found place
    obtain ⟨member, named⟩ := find_some found
    have differ : e.key ≠ x.key := fun same => by
      have := key_unique inv.distinct member mem same.symm
      subst this
      simp [resident] at place
    exact ⟨e, List.mem_filter.mpr ⟨mem, by rw [← named]; simpa using differ⟩, rfl,
      .inl resident⟩
  | _ =>
    accepted h
    exact ⟨e, mem, rfl, .inl resident⟩

/-- A lease leaves the table only by its own release, which replaces it with
its in-grace form, or by reaping after its expiry. No other operation, and
no operation on another lease, touches it. -/
theorem lease_persists {measure : Bytes → κ} {s t : State κ} {op : Op κ} {l : Lease κ}
    (h : apply measure s op = some t) (mem : l ∈ s.leases) :
    l ∈ t.leases ∨ op = .release l.id ∨ l.expiry ≤ s.now := by
  cases op with
  | lease id keys expiry =>
    simp only [apply] at h
    split at h
    · cases h
      exact .inl (List.mem_cons_of_mem _ mem)
    · simp at h
  | release id =>
    simp only [apply] at h
    split at h
    · cases h
      by_cases mine : l.id = id ∧ l.live s.now = true
      · exact .inr (.inl (mine.1 ▸ rfl))
      · exact .inl (List.mem_map.mpr ⟨l, mem, by simp only [mine, ↓reduceIte]⟩)
    · simp at h
  | reap =>
    simp only [apply, Option.some.injEq] at h
    subst h
    by_cases pins : l.pins s.now = true
    · exact .inl (List.mem_filter.mpr ⟨mem, pins⟩)
    · simp only [Lease.pins, decide_eq_true_eq] at pins
      exact .inr (.inr (by omega))
  | _ =>
    accepted h
    all_goals exact .inl mem

/-- With distinct keys, looking up an entry's key finds that entry. -/
theorem find_mem {es : List (Entry κ)} {e : Entry κ} (distinct : (es.map (·.key)).Nodup)
    (mem : e ∈ es) : find e.key es = some e := by
  cases found : find e.key es with
  | none => exact absurd (List.mem_map_of_mem mem) (find_none found)
  | some x =>
    obtain ⟨member, same⟩ := find_some found
    rw [key_unique distinct member mem same]

/-- A reader that holds a live lease naming an entry that is resident and
intact is served it, and the read changes nothing. With `pinned_stays` and
`lease_persists` the entry stays resident for as long as the lease is live,
so the reader can open it at any time until it releases or the lease
expires. -/
theorem reader_opens {measure : Bytes → κ} {s : State κ} {l : Lease κ} {e : Entry κ}
    (inv : Inv s) (lease : l ∈ s.leases) (live : l.live s.now = true) (named : e.key ∈ l.keys)
    (mem : e ∈ s.entries) (resident : e.place = .resident) (intact : measure e.body = e.key) :
    serves measure s l.id e.key = true ∧ apply measure s (.read l.id e.key) = some s := by
  have held : (s.leases.any fun x => x.id == l.id && x.live s.now && x.keys.contains e.key) =
      true :=
    List.any_eq_true.mpr ⟨l, lease, by simp [live, named]⟩
  refine ⟨?_, ?_⟩
  · simp only [serves, held, Bool.true_and]
    exact List.any_eq_true.mpr ⟨e, mem, by simp [resident, intact]⟩
  · simp only [apply, held, ↓reduceIte, find_mem inv.distinct mem, resident, intact]

/-- Whatever is served is a resident entry whose bytes measure to the key
asked for, under a live lease that names the key. -/
theorem served_verified {measure : Bytes → κ} {s : State κ} {lease : Nat} {k : κ}
    (h : serves measure s lease k = true) :
    (∃ l ∈ s.leases, l.id = lease ∧ l.live s.now = true ∧ k ∈ l.keys) ∧
      ∃ e ∈ s.entries, e.key = k ∧ e.place = .resident ∧ measure e.body = k := by
  simp only [serves, Bool.and_eq_true, List.any_eq_true, beq_iff_eq, decide_eq_true_eq,
    List.contains_iff_mem] at h
  obtain ⟨⟨l, lmem, ⟨lid, live⟩, named⟩, e, emem, ⟨key, place⟩, intact⟩ := h
  exact ⟨⟨l, lmem, lid, live, named⟩, e, emem, key, place, intact⟩

end Terrane.Host.Cache
