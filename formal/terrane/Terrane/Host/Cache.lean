import Terrane.Base
import Terrane.Relation

/-!
# The host cache: quota, leases, and delete

`terrane-cached` holds verified bytes on one machine: chunk bodies under
`chunks/` and whole files under `sealed/`. This module specifies what it
keeps account of. An active entry in `entries` is a key (a content id), its
bytes, and where it is: resident or in the first phase of delete. Quarantined
objects live in a separate `quarantined` list keyed by distinct quarantine
identifiers so a corrupted object never wedges its content key.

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
read that finds it and is never served. Moving it removes the key from the
active `entries` map and records a distinct `Quarantined` entry in
`quarantined`. Its bytes stay charged to `ledger.resident` until `Op.purge`
removes the quarantine id, while the freed key slot lets `Op.admit` and
`Op.lease` re-fetch, re-admit, and serve the key immediately without waiting
for `Op.purge`.

## Theorems

* `reachable_inv`, `within_limit`: in every reachable state
  `resident + reserved + pending <= limit`.
* `ledger_exact`: the counters equal what the entries, quarantined objects,
  and reservations add up to in every reachable state, so every charge is
  released exactly once.
* `admit_verified`: a body is admitted only if it measures to its key.
* `pinned_not_pending`: no pinned key is in the first phase of delete.
* `pinned_not_deleted`: retiring or unlinking a pinned key is refused.
* `pinned_stays`: a resident pinned entry stays resident after any step
  unless its bytes had stopped verifying, in which case a read moved it to
  `quarantined`.
* `quarantine_frees_key`, `quarantine_allows_readmit_and_lease`: quarantining
  a rotted entry keeps its quota charge while immediately freeing its key for
  re-admission and leasing without waiting for `Op.purge`.
* `lease_persists`: a lease leaves the table only by release or after its
  expiry. (Restart keeps the table: `Terrane.Host.Recover.recover_leases`.)
* `reader_opens`: a reader with a live lease on an intact resident entry is
  served it, and the read changes nothing.
* `served_verified`: whatever is served measures to the key asked for.
-/

namespace Terrane.Host.Cache

/-- Where an active entry's bytes are. -/
inductive Place where
  /-- Under its name, readable. -/
  | resident
  /-- Renamed away in the first phase of delete; an unlink will follow. -/
  | pending
  deriving DecidableEq, Repr

/-- One active cached object. `κ` is the type of keys: a content id together
with whether it names a chunk body or a sealed file. -/
structure Entry (κ : Type) where
  /-- The id the bytes were verified against when admitted. -/
  key : κ
  /-- The bytes on disk now. -/
  body : Bytes
  /-- Where they are. -/
  place : Place
  deriving DecidableEq, Repr

/-- An entry's logical length in bytes. -/
def Entry.size {κ : Type} (e : Entry κ) : Nat :=
  e.body.length

/-- An entry's quota charge in bytes under `diskCharge` (defaults to logical
length `id`; `Host.System` instantiates `diskCharge` with
`sealedDiskCharge blockSize` to account for 4 KiB block rounding and fs-verity
Merkle tree overhead). -/
def Entry.charge {κ : Type} (diskCharge : Nat → Nat) (e : Entry κ) : Nat :=
  diskCharge e.body.length

/-- One quarantined object under `quarantine/<hex>-<id>`, held out of the
active `entries` key map so the key can be re-fetched, re-admitted, and leased
immediately while its bytes remain charged until `Op.purge`. -/
structure Quarantined (κ : Type) where
  /-- Unique quarantine identifier assigned by the cache. -/
  id : Nat
  /-- The content id the corrupted bytes were stored under. -/
  key : κ
  /-- The corrupted object's quota charge in bytes. -/
  size : Nat
  deriving DecidableEq, Repr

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
  /-- Bytes of resident entries and quarantined objects. -/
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
  /-- Active objects on disk (`resident` or `pending`), keyed uniquely. -/
  entries : List (Entry κ)
  /-- Quarantined objects on disk, still charged to `ledger.resident` until
  `Op.purge`, separated from `entries` so keys are never wedged. -/
  quarantined : List (Quarantined κ)
  /-- Next distinct quarantine identifier. -/
  nextQuarantine : Nat
  /-- Open reservations: identifier and bytes. -/
  reservations : List (Nat × Nat)
  /-- The durable lease table. -/
  leases : List (Lease κ)
  /-- The in-memory counters. -/
  ledger : Ledger
  /-- Maps logical body length to on-disk quota charge in bytes (default `id`;
  `Host.System` binds `sealedDiskCharge blockSize`). -/
  diskCharge : Nat → Nat := id

/-- An empty cache. -/
def State.empty {κ : Type} (limit grace : Nat) (diskCharge : Nat → Nat := id) : State κ :=
  ⟨limit, grace, 0, [], [], 0, [], [], ⟨0, 0, 0⟩, diskCharge⟩

variable {κ : Type} [DecidableEq κ]

/-! ## Entries and sums -/

/-- Bytes of the entries whose place satisfies `sel`, charged under `diskCharge`. -/
def usage (sel : Place → Bool) (es : List (Entry κ)) (diskCharge : Nat → Nat := id) : Nat :=
  match es with
  | [] => 0
  | e :: rest => (if sel e.place then e.charge diskCharge else 0) + usage sel rest diskCharge

/-- Places charged to the `resident` counter. -/
def Place.charged : Place → Bool
  | .resident => true
  | .pending => false

/-- Places charged to the `pending` counter. -/
def Place.leaving : Place → Bool
  | .resident => false
  | .pending => true

/-- Bytes of quarantined objects still on disk. -/
def quarantinedBytes : List (Quarantined κ) → Nat
  | [] => 0
  | q :: qs => q.size + quarantinedBytes qs

/-- Bytes in open reservations. -/
def reservedBytes : List (Nat × Nat) → Nat
  | [] => 0
  | r :: rs => r.2 + reservedBytes rs

/-- The counters computed from the entries, quarantined objects, and
reservations under `diskCharge`. -/
def measured (entries : List (Entry κ)) (quarantined : List (Quarantined κ))
    (reservations : List (Nat × Nat)) (diskCharge : Nat → Nat := id) : Ledger :=
  ⟨usage Place.charged entries diskCharge + quarantinedBytes quarantined,
    reservedBytes reservations, usage Place.leaving entries diskCharge⟩

/-- The entry with a key. -/
def find (k : κ) (es : List (Entry κ)) : Option (Entry κ) :=
  es.find? fun e => e.key == k

/-- Replaces the entry with a key by `g` of it. -/
def update (k : κ) (g : Entry κ → Entry κ) (es : List (Entry κ)) : List (Entry κ) :=
  es.map fun e => if e.key = k then g e else e

/-- Removes the entry with a key. -/
def remove (k : κ) (es : List (Entry κ)) : List (Entry κ) :=
  es.filter fun e => e.key != k

/-- The quarantined object with an identifier. -/
def findQuarantined (id : Nat) (qs : List (Quarantined κ)) : Option (Quarantined κ) :=
  qs.find? fun q => q.id == id

/-- Removes the quarantined object with an identifier. -/
def removeQuarantined (id : Nat) (qs : List (Quarantined κ)) : List (Quarantined κ) :=
  qs.filter fun q => q.id != id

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
  /-- Extend a live lease's expiry so long-lived mounts stay pinned without
  teardown (`s.now < expiry`, setting `expiry := max l.expiry expiry`). -/
  | renewLease (lease : Nat) (expiry : Nat)
  /-- Release a live lease; its keys enter grace. -/
  | release (id : Nat)
  /-- Drop every lease whose pin has ended from the table. -/
  | reap
  /-- The clock advances. -/
  | tick (now : Nat)
  /-- A reader opens a key under its lease. The bytes are verified; a
  mismatch moves the entry out of `entries` into `quarantined`, keeping its
  quota charge while immediately freeing the key slot. -/
  | read (lease : Nat) (key : κ)
  /-- First phase of delete: rename away. -/
  | retire (key : κ)
  /-- Undo the first phase: rename back. -/
  | restore (key : κ)
  /-- Second phase of delete: unlink. -/
  | unlink (key : κ)
  /-- Remove a quarantined object by its quarantine identifier. -/
  | purge (id : Nat)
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
      let charged := s.diskCharge body.length
      if measure body = key ∧ charged ≤ amount ∧ find key s.entries = none then
        some { s with
          entries := ⟨key, body, .resident⟩ :: s.entries
          reservations := s.reservations.erase (id, amount)
          ledger := { s.ledger with
            reserved := s.ledger.reserved - amount
            resident := s.ledger.resident + charged } }
      else none
    | none => none
  | .lease id keys expiry =>
    if (s.leases.all fun l => l.id != id) ∧ s.now < expiry ∧
        (s.entries.all fun e => !keys.contains e.key || e.place == .resident) then
      some { s with leases := ⟨id, keys, expiry, false⟩ :: s.leases }
    else none
  | .renewLease lease expiry =>
    if (s.leases.any fun l => l.id == lease && l.live s.now) ∧ s.now < expiry then
      some { s with
        leases := s.leases.map fun l =>
          if l.id = lease ∧ l.live s.now then { l with expiry := max l.expiry expiry }
          else l }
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
              entries := remove key s.entries
              quarantined := ⟨s.nextQuarantine, key, e.charge s.diskCharge⟩ :: s.quarantined
              nextQuarantine := s.nextQuarantine + 1 }
        else none
      | none => none
    else none
  | .retire key =>
    match find key s.entries with
    | some e =>
      if e.place = .resident ∧ pinned s key = false then
        let charged := e.charge s.diskCharge
        some { s with
          entries := update key (fun e => { e with place := .pending }) s.entries
          ledger := { s.ledger with
            resident := s.ledger.resident - charged
            pending := s.ledger.pending + charged } }
      else none
    | none => none
  | .restore key =>
    match find key s.entries with
    | some e =>
      if e.place = .pending then
        let charged := e.charge s.diskCharge
        some { s with
          entries := update key (fun e => { e with place := .resident }) s.entries
          ledger := { s.ledger with
            resident := s.ledger.resident + charged
            pending := s.ledger.pending - charged } }
      else none
    | none => none
  | .unlink key =>
    match find key s.entries with
    | some e =>
      if e.place = .pending then
        let charged := e.charge s.diskCharge
        some { s with
          entries := remove key s.entries
          ledger := { s.ledger with pending := s.ledger.pending - charged } }
      else none
    | none => none
  | .purge id =>
    match findQuarantined id s.quarantined with
    | some q =>
      some { s with
        quarantined := removeQuarantined id s.quarantined
        ledger := { s.ledger with resident := s.ledger.resident - q.size } }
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
def Reachable (measure : Bytes → κ) (limit grace : Nat) (s : State κ)
    (diskCharge : Nat → Nat := id) : Prop :=
  Star (Step measure) (State.empty limit grace diskCharge) s

/-- What holds of the cache in every reachable state. -/
structure Inv (s : State κ) : Prop where
  /-- The resident counter is the bytes of resident entries plus quarantined objects. -/
  resident :
    s.ledger.resident = usage Place.charged s.entries s.diskCharge + quarantinedBytes s.quarantined
  /-- The reserved counter is the bytes of open reservations. -/
  reserved : s.ledger.reserved = reservedBytes s.reservations
  /-- The pending counter is the bytes of entries awaiting unlink. -/
  pending : s.ledger.pending = usage Place.leaving s.entries s.diskCharge
  /-- The charge is within the limit. -/
  within : s.ledger.resident + s.ledger.reserved + s.ledger.pending ≤ s.limit
  /-- A key has at most one active entry. -/
  distinct : (s.entries.map (·.key)).Nodup
  /-- Quarantined objects have distinct identifiers. -/
  quarantinedDistinct : (s.quarantined.map (·.id)).Nodup
  /-- Every existing quarantine identifier is below `nextQuarantine`. -/
  quarantinedBelow : ∀ q ∈ s.quarantined, q.id < s.nextQuarantine
  /-- No pinned key is in the first phase of delete. -/
  unpinned : ∀ e ∈ s.entries, e.place = .pending → pinned s e.key = false

/-- Unfolds an accepted operation into its accepting branches. -/
local macro "accepted " h:ident : tactic =>
  `(tactic| (
    simp only [apply] at $h:ident
    (repeat' split at $h:ident)
    all_goals try cases $h:ident))

/-! ## Lemmas about entries and quarantined objects -/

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
theorem usage_update (sel : Place → Bool) (diskCharge : Nat → Nat := id) {g : Entry κ → Entry κ} :
    ∀ {es : List (Entry κ)} {e : Entry κ}, (es.map (·.key)).Nodup → e ∈ es →
      usage sel (update e.key g es) diskCharge + (if sel e.place then e.charge diskCharge else 0) =
        usage sel es diskCharge + (if sel (g e).place then (g e).charge diskCharge else 0)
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
      have ih := usage_update sel diskCharge (g := g) distinct.2 tail
      simp only [update] at ih
      simp only [update, List.map_cons, differ, ↓reduceIte, usage]
      omega

/-- What a removal does to a sum: the entry's share is gone. -/
theorem usage_remove (sel : Place → Bool) (diskCharge : Nat → Nat := id) :
    ∀ {es : List (Entry κ)} {e : Entry κ}, (es.map (·.key)).Nodup → e ∈ es →
      usage sel (remove e.key es) diskCharge + (if sel e.place then e.charge diskCharge else 0) =
        usage sel es diskCharge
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
      have ih := usage_remove sel diskCharge distinct.2 tail
      simp only [remove] at ih
      simp only [remove, List.filter_cons, bne_iff_ne, ne_eq, differ, not_false_eq_true,
        ↓reduceIte, usage]
      omega

omit [DecidableEq κ] in
/-- A found quarantined object is in the list and has the identifier asked for. -/
theorem findQuarantined_some {id : Nat} {qs : List (Quarantined κ)} {q : Quarantined κ}
    (h : findQuarantined id qs = some q) : q ∈ qs ∧ q.id = id :=
  ⟨List.mem_of_find?_eq_some h, by simpa using List.find?_some h⟩

omit [DecidableEq κ] in
/-- Removing a quarantine identifier that is absent changes nothing. -/
theorem removeQuarantined_absent {id : Nat} :
    ∀ {qs : List (Quarantined κ)}, id ∉ qs.map (·.id) → removeQuarantined id qs = qs
  | [], _ => rfl
  | q :: qs, absent => by
    simp only [List.map_cons, List.mem_cons, not_or] at absent
    have head : ¬q.id = id := fun h => absent.1 h.symm
    have ih := removeQuarantined_absent absent.2
    simp only [removeQuarantined] at ih ⊢
    simp only [List.filter_cons, bne_iff_ne, ne_eq, head, not_false_eq_true, ↓reduceIte, ih]

omit [DecidableEq κ] in
/-- Removing a quarantined object releases its bytes once. -/
theorem quarantinedBytes_remove :
    ∀ {qs : List (Quarantined κ)} {q : Quarantined κ}, (qs.map (·.id)).Nodup → q ∈ qs →
      quarantinedBytes (removeQuarantined q.id qs) + q.size = quarantinedBytes qs
  | x :: xs, q, distinct, mem => by
    simp only [List.map_cons, List.nodup_cons] at distinct
    by_cases head : x = q
    · subst head
      have rest : removeQuarantined x.id xs = xs := removeQuarantined_absent distinct.1
      simp only [removeQuarantined] at rest
      simp only [removeQuarantined, List.filter_cons, bne_self_eq_false, Bool.false_eq_true,
        ↓reduceIte, quarantinedBytes, rest]
      omega
    · have tail : q ∈ xs := (List.mem_cons.mp mem).resolve_left fun h => head h.symm
      have differ : x.id ≠ q.id := fun h => distinct.1 (h ▸ List.mem_map_of_mem tail)
      have ih := quarantinedBytes_remove distinct.2 tail
      simp only [removeQuarantined] at ih
      simp only [removeQuarantined, List.filter_cons, bne_iff_ne, ne_eq, differ, not_false_eq_true,
        ↓reduceIte, quarantinedBytes]
      omega

omit [DecidableEq κ] in
/-- Removing a quarantined object keeps quarantine identifiers distinct. -/
theorem nodup_removeQuarantined {id : Nat} {qs : List (Quarantined κ)}
    (h : (qs.map (·.id)).Nodup) : ((removeQuarantined id qs).map (·.id)).Nodup :=
  h.sublist (List.Sublist.map _ List.filter_sublist)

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
theorem sums_update (diskCharge : Nat → Nat := id) {es : List (Entry κ)} {e : Entry κ}
    (distinct : (es.map (·.key)).Nodup) (mem : e ∈ es) (p : Place) :
    usage Place.charged (update e.key (fun x => { x with place := p }) es) diskCharge +
          (if e.place.charged then e.charge diskCharge else 0) =
        usage Place.charged es diskCharge + (if p.charged then e.charge diskCharge else 0) ∧
      usage Place.leaving (update e.key (fun x => { x with place := p }) es) diskCharge +
          (if e.place.leaving then e.charge diskCharge else 0) =
        usage Place.leaving es diskCharge + (if p.leaving then e.charge diskCharge else 0) :=
  ⟨usage_update Place.charged diskCharge distinct mem,
    usage_update Place.leaving diskCharge distinct mem⟩

/-- Both sums after an entry is removed. -/
theorem sums_remove (diskCharge : Nat → Nat := id) {es : List (Entry κ)} {e : Entry κ}
    (distinct : (es.map (·.key)).Nodup) (mem : e ∈ es) :
    usage Place.charged (remove e.key es) diskCharge +
          (if e.place.charged then e.charge diskCharge else 0) =
        usage Place.charged es diskCharge ∧
      usage Place.leaving (remove e.key es) diskCharge +
          (if e.place.leaving then e.charge diskCharge else 0) =
        usage Place.leaving es diskCharge :=
  ⟨usage_remove Place.charged diskCharge distinct mem,
    usage_remove Place.leaving diskCharge distinct mem⟩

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
    (ledger :
      s.ledger.resident = usage Place.charged s.entries s.diskCharge + quarantinedBytes s.quarantined ∧
      s.ledger.reserved = reservedBytes s.reservations ∧
      s.ledger.pending = usage Place.leaving s.entries s.diskCharge ∧
      s.ledger.resident + s.ledger.reserved + s.ledger.pending ≤ s.limit)
    (distinct : (s.entries.map (·.key)).Nodup)
    (qDistinct : (s.quarantined.map (·.id)).Nodup)
    (qBelow : ∀ q ∈ s.quarantined, q.id < s.nextQuarantine)
    (unpinned : ∀ e ∈ s.entries, e.place = .pending → pinned s e.key = false) : Inv s :=
  ⟨ledger.1, ledger.2.1, ledger.2.2.1, ledger.2.2.2, distinct, qDistinct, qBelow, unpinned⟩

/-- Every accepted operation keeps the invariant. -/
theorem inv_step {measure : Bytes → κ} {s t : State κ} {op : Op κ} (inv : Inv s)
    (h : apply measure s op = some t) : Inv t := by
  obtain ⟨resident, reserved, pending, within, distinct, qDistinct, qBelow, unpinned⟩ := inv
  cases op with
  | reserve id amount =>
    accepted h
    rename_i ok
    simp only [Ledger.total] at ok
    exact Inv.of (by dsimp only [reservedBytes]; omega) distinct qDistinct qBelow unpinned
  | cancel id =>
    accepted h
    rename_i amount found
    have back := reservedBytes_erase (reservation_mem found)
    exact Inv.of (by dsimp only; omega) distinct qDistinct qBelow unpinned
  | admit id key body =>
    accepted h
    rename_i amount found ok
    have back := reservedBytes_erase (reservation_mem found)
    refine Inv.of ?_ (List.nodup_cons.mpr ⟨find_none ok.2.2, distinct⟩) qDistinct qBelow
      fun e mem place => ?_
    · simp only [usage, Place.charged, Place.leaving, Entry.charge, ↓reduceIte, Bool.false_eq_true]
      omega
    · cases List.mem_cons.mp mem with
      | inl new => simp [new] at place
      | inr old => exact unpinned e old place
  | lease id keys expiry =>
    accepted h
    rename_i ok
    refine ⟨resident, reserved, pending, within, distinct, qDistinct, qBelow,
      fun e mem place => ?_⟩
    have old := unpinned e mem place
    have allowed := List.all_eq_true.mp ok.2.2 e mem
    simp only [pinned, List.any_cons, Bool.or_eq_false_iff] at old ⊢
    refine ⟨?_, old⟩
    cases named : keys.contains e.key
    · simp
    · rw [named] at allowed
      simp [place] at allowed
  | renewLease lease expiry =>
    accepted h
    refine ⟨resident, reserved, pending, within, distinct, qDistinct, qBelow,
      fun e mem place => ?_⟩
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
  | release id =>
    accepted h
    refine ⟨resident, reserved, pending, within, distinct, qDistinct, qBelow,
      fun e mem place => ?_⟩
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
    refine ⟨resident, reserved, pending, within, distinct, qDistinct, qBelow,
      fun e mem place => ?_⟩
    have old := unpinned e mem place
    simp only [pinned, List.any_eq_false] at old ⊢
    exact fun l member => old l (List.mem_filter.mp member).1
  | tick now =>
    accepted h
    rename_i later
    refine ⟨resident, reserved, pending, within, distinct, qDistinct, qBelow,
      fun e mem place => ?_⟩
    have old := unpinned e mem place
    simp only [pinned, List.any_eq_false, Lease.pins, Bool.and_eq_true, decide_eq_true_eq,
      not_and] at old ⊢
    exact fun l member named => by
      have := old l member named
      omega
  | read lease key =>
    accepted h
    · exact ⟨resident, reserved, pending, within, distinct, qDistinct, qBelow, unpinned⟩
    · rename_i e found place _
      obtain ⟨mem, rfl⟩ := find_some found
      have sums := sums_remove s.diskCharge distinct mem
      simp only [place, Place.charged, Place.leaving, ↓reduceIte, Bool.false_eq_true] at sums
      have freshQ : s.nextQuarantine ∉ s.quarantined.map (·.id) := by
        intro inQ
        obtain ⟨q, qmem, qeq⟩ := List.mem_map.mp inQ
        have lt := qBelow q qmem
        omega
      refine Inv.of (by dsimp only [quarantinedBytes]; omega) (nodup_remove distinct)
        (List.nodup_cons.mpr ⟨freshQ, qDistinct⟩) (fun q qmem => ?_) (fun x member p =>
          unpinned x (List.mem_filter.mp member).1 p)
      cases List.mem_cons.mp qmem with
      | inl head => subst head; dsimp only; omega
      | inr tail => have := qBelow q tail; dsimp only; omega
  | retire key =>
    accepted h
    rename_i e found ok
    obtain ⟨mem, rfl⟩ := find_some found
    have sums := sums_update s.diskCharge distinct mem .pending
    simp only [ok.1, Place.charged, Place.leaving, ↓reduceIte, Bool.false_eq_true] at sums
    exact Inv.of (by dsimp only; omega) (nodup_update (fun _ => rfl) distinct) qDistinct qBelow
      (unpinned_update unpinned fun _ _ same _ => (congrArg (pinned s) same).trans ok.2)
  | restore key =>
    accepted h
    rename_i e found place
    obtain ⟨mem, rfl⟩ := find_some found
    have sums := sums_update s.diskCharge distinct mem .resident
    simp only [place, Place.charged, Place.leaving, ↓reduceIte, Bool.false_eq_true] at sums
    exact Inv.of (by dsimp only; omega) (nodup_update (fun _ => rfl) distinct) qDistinct qBelow
      (unpinned_update unpinned fun _ _ _ p => by simp at p)
  | unlink key =>
    accepted h
    rename_i e found place
    obtain ⟨mem, rfl⟩ := find_some found
    have sums := sums_remove s.diskCharge distinct mem
    simp only [place, Place.charged, Place.leaving, ↓reduceIte, Bool.false_eq_true] at sums
    exact Inv.of (by dsimp only; omega) (nodup_remove distinct) qDistinct qBelow
      fun x member p => unpinned x (List.mem_filter.mp member).1 p
  | purge id =>
    accepted h
    rename_i q found
    obtain ⟨qmem, rfl⟩ := findQuarantined_some found
    have qsum := quarantinedBytes_remove qDistinct qmem
    exact Inv.of (by dsimp only; omega) distinct (nodup_removeQuarantined qDistinct)
      (fun x xmem => qBelow x (List.mem_filter.mp xmem).1) unpinned
  | rot key body =>
    accepted h
    rename_i e found same
    obtain ⟨mem, rfl⟩ := find_some found
    have charged := usage_update Place.charged s.diskCharge (g := fun x => { x with body := body })
      distinct mem
    have leaving := usage_update Place.leaving s.diskCharge (g := fun x => { x with body := body })
      distinct mem
    simp only [Entry.charge, same] at charged leaving
    exact Inv.of (by dsimp only; omega) (nodup_update (fun _ => rfl) distinct) qDistinct qBelow
      (unpinned_update unpinned fun x old _ p => unpinned x old p)

/-- The empty cache satisfies the invariant. -/
theorem empty_inv (limit grace : Nat) (diskCharge : Nat → Nat := id) :
    Inv (State.empty limit grace diskCharge : State κ) :=
  ⟨rfl, rfl, rfl, Nat.zero_le _, List.nodup_nil, List.nodup_nil,
    fun _ mem => by simp [State.empty] at mem,
    fun _ mem => by simp [State.empty] at mem⟩

/-- The invariant holds in every reachable state. -/
theorem reachable_inv {measure : Bytes → κ} {limit grace : Nat} {diskCharge : Nat → Nat}
    {s : State κ} (reach : Reachable measure limit grace s diskCharge) : Inv s :=
  Star.invariant (fun _ _ inv step => step.elim fun _ h => inv_step inv h) reach
    (empty_inv limit grace diskCharge)

/-- In every reachable state `resident + reserved + pending <= limit`. -/
theorem within_limit {measure : Bytes → κ} {limit grace : Nat} {diskCharge : Nat → Nat}
    {s : State κ} (reach : Reachable measure limit grace s diskCharge) :
    s.ledger.resident + s.ledger.reserved + s.ledger.pending ≤ s.limit :=
  (reachable_inv reach).within

/-- In every reachable state the ledger is exactly what the entries,
quarantined objects, and reservations add up to. A charge is therefore
released exactly once: twice would leave a counter below its sum, never would
leave it above. -/
theorem ledger_exact {measure : Bytes → κ} {limit grace : Nat} {diskCharge : Nat → Nat}
    {s : State κ} (reach : Reachable measure limit grace s diskCharge) :
    s.ledger = measured s.entries s.quarantined s.reservations s.diskCharge := by
  obtain ⟨resident, reserved, pending, _, _, _, _, _⟩ := reachable_inv reach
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

/-- A resident pinned entry stays resident after any operation unless its bytes
had already stopped measuring to its key, in which case a read moved it to
`quarantined`. -/
theorem pinned_stays {measure : Bytes → κ} {s t : State κ} {op : Op κ} {e : Entry κ}
    (inv : Inv s) (h : apply measure s op = some t) (mem : e ∈ s.entries)
    (resident : e.place = .resident) (pin : pinned s e.key = true) :
    (∃ e' ∈ t.entries, e'.key = e.key ∧ e'.place = .resident) ∨
      (measure e.body ≠ e.key ∧ ∃ q ∈ t.quarantined, q.key = e.key) := by
  cases op with
  | admit id key body =>
    accepted h
    exact .inl ⟨e, List.mem_cons_of_mem _ mem, rfl, resident⟩
  | read lease key =>
    accepted h
    · exact .inl ⟨e, mem, rfl, resident⟩
    · rename_i x found _ bad
      by_cases same : e.key = key
      · obtain ⟨member, named⟩ := find_some found
        have := key_unique inv.distinct member mem (named.trans same.symm)
        subst this
        exact .inr ⟨same ▸ bad, ⟨s.nextQuarantine, key, x.charge s.diskCharge⟩,
          List.mem_cons_self .., same.symm⟩
      · exact .inl ⟨e, List.mem_filter.mpr ⟨mem, by simpa using same⟩, rfl, resident⟩
  | retire key =>
    accepted h
    rename_i ok
    by_cases same : e.key = key
    · simp [← same, pin] at ok
    · exact .inl ⟨_, update_mem mem, by simp [same], by simp [same, resident]⟩
  | restore key | rot key body =>
    accepted h
    refine .inl ⟨_, update_mem mem, ?_, ?_⟩ <;> (by_cases same : e.key = key <;> simp [same, resident])
  | unlink key =>
    accepted h
    rename_i x found place
    obtain ⟨member, named⟩ := find_some found
    have differ : e.key ≠ x.key := fun same => by
      have := key_unique inv.distinct member mem same.symm
      subst this
      simp [resident] at place
    exact .inl ⟨e, List.mem_filter.mpr ⟨mem, by rw [← named]; simpa using differ⟩, rfl, resident⟩
  | _ =>
    accepted h
    exact .inl ⟨e, mem, rfl, resident⟩

/-- Renewing a live lease preserves `Cache.Inv` and never unpins any currently
pinned key (`pinned s k = true → pinned t k = true`), allowing long-lived FUSE
mounts to extend their lease without teardown. -/
theorem renewLease_inv {measure : Bytes → κ} {s t : State κ} {lease expiry : Nat}
    (inv : Inv s) (h : apply measure s (.renewLease lease expiry) = some t) :
    Inv t ∧ (∀ k, pinned s k = true → pinned t k = true) := by
  refine ⟨inv_step inv h, fun k hp => ?_⟩
  accepted h
  simp only [pinned, List.any_eq_true, Lease.pins, Bool.and_eq_true, decide_eq_true_eq] at hp ⊢
  obtain ⟨l, hlMem, hlKey, hlPins⟩ := hp
  refine ⟨if l.id = lease ∧ l.live s.now then { l with expiry := max l.expiry expiry } else l,
    List.mem_map.mpr ⟨l, hlMem, rfl⟩, ?_, ?_⟩
  · split <;> exact hlKey
  · split
    · exact Nat.lt_of_lt_of_le hlPins (Nat.le_max_left _ _)
    · exact hlPins

/-- A lease leaves the table only by its own release, which replaces it with
its in-grace form, by its own renewal, which extends its expiry, or by reaping
after its expiry. No other operation, and no operation on another lease, touches it. -/
theorem lease_persists {measure : Bytes → κ} {s t : State κ} {op : Op κ} {l : Lease κ}
    (h : apply measure s op = some t) (mem : l ∈ s.leases) :
    l ∈ t.leases ∨ op = .release l.id ∨ (∃ exp, op = .renewLease l.id exp) ∨ l.expiry ≤ s.now := by
  cases op with
  | lease id keys expiry =>
    simp only [apply] at h
    split at h
    · cases h
      exact .inl (List.mem_cons_of_mem _ mem)
    · simp at h
  | renewLease id expiry =>
    simp only [apply] at h
    split at h
    · cases h
      by_cases mine : l.id = id ∧ l.live s.now = true
      · exact .inr (.inr (.inl ⟨expiry, mine.1 ▸ rfl⟩))
      · exact .inl (List.mem_map.mpr ⟨l, mem, by simp only [mine, ↓reduceIte]⟩)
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
      exact .inr (.inr (.inr (by omega)))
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

/-- Quarantining a rotted entry removes its key from `entries` immediately
(preventing key wedging), records a distinct quarantined object, and preserves
the quota charge until `Op.purge`. -/
theorem quarantine_frees_key {measure : Bytes → κ} {s t : State κ} {lease : Nat} {key : κ}
    {e : Entry κ} (h : apply measure s (.read lease key) = some t)
    (found : find key s.entries = some e) (bad : measure e.body ≠ key) :
    find key t.entries = none ∧ ⟨s.nextQuarantine, key, e.charge s.diskCharge⟩ ∈ t.quarantined ∧
      t.ledger = s.ledger := by
  simp only [apply] at h
  split at h
  · rw [found] at h
    dsimp only at h
    split at h
    · cases h
      refine ⟨?_, List.mem_cons_self .., rfl⟩
      simp only [find, remove, List.find?_eq_none]
      intro x hx
      have neq : (x.key != key) = true := (List.mem_filter.mp hx).2
      simp only [bne_iff_ne, ne_eq] at neq
      simp [neq]
    · simp at h
  · simp at h

/-- After quarantining a rotted entry, the same key can be re-admitted and
leased immediately without calling `Op.purge` first. -/
theorem quarantine_allows_readmit_and_lease {measure : Bytes → κ} {s t : State κ}
    {lease resId amount newLease expiry : Nat} {key : κ} {e : Entry κ} {freshBody : Bytes}
    (quarantined : apply measure s (.read lease key) = some t)
    (found : find key s.entries = some e) (bad : measure e.body ≠ key)
    (res : reservation resId t.reservations = some amount)
    (verified : measure freshBody = key) (fits : t.diskCharge freshBody.length ≤ amount)
    (freshLease : (t.leases.all fun l => l.id != newLease) = true) (future : t.now < expiry) :
    (apply measure t (.admit resId key freshBody)).isSome = true ∧
      (apply measure t (.lease newLease [key] expiry)).isSome = true := by
  obtain ⟨free, _, _⟩ := quarantine_frees_key quarantined found bad
  refine ⟨by simp [apply, res, verified, fits, free], ?_⟩
  simp only [apply, freshLease, future, true_and]
  split
  · rfl
  · rename_i notOk
    exfalso
    apply notOk
    rw [List.all_eq_true]
    intro x hx
    have notKey : x.key ≠ key := by
      have := List.find?_eq_none.mp free x hx
      simpa using this
    simp [notKey]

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
