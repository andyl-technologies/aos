import Hub.Cache.Tickets

/-!
# Inventory generations

A cache's catalog is made by **inventory**: a scan of every placement, staged
privately and published in one transaction. Inventory is the only step that
creates or reactivates a catalog object, the only one that sets a presence
row to `present`, and the only one that covers a write ticket. This module
is the inventory row, the staging area, and the pure function that computes
what a publication writes; `Hub.Cache.Protocol` supplies the guards.

## The generation and its lease

`Inventory.generation` counts published generations. `Inventory.begun`
counts attempts, and the attempt number is the scanner's owner token, as in
`Hub.Lease.counted_fresh`: a second scanner that takes over an expired
attempt gets the next number, the abandoned staging area is discarded in the
same step, and every staging write and the publication compare the token in
the statement that writes. A scanner that was taken over is refused whatever
its clock says. The lease is fifteen minutes with a five minute heartbeat.

## What a scan observes

`Build.scan` records, for one placement, what is stored under every key. A
real scanner pages through a listing over many requests; the model takes the
placement's contents at one instant between begin and publish, which is the
weakest thing the proofs use: each observation is of the store at *some*
moment inside the scan.

That is why an observation cannot always be believed. `Build.touched` lists
the keys an upload wrote after the scan began. The implementation does not
keep that list; it is bookkeeping for the proof that publication never
believes an observation of a key whose write ticket it does not cover. The
other way an observation goes stale, a deletion landing mid-scan, is excluded
outright: see `Hub.Cache.Protocol`.

## What a publication writes

`publishObjects` and `publishPresence` are functions of the staging area, the
tickets, and the catalog:

* every presence row becomes what the scan observed;
* a tombstoned object whose narinfo was observed on some placement is
  reactivated, with a new version;
* a store path whose narinfo ticket this generation covers, and whose narinfo
  was observed, is catalogued;
* every ticket that completed before this attempt began is covered.

A publication also keeps the **orphan** table: the archives that are stored
and that no catalogued narinfo names. An archive is uploaded before the
narinfo that names it, so an upload that stops halfway (its narinfo ticket
aborted, or never begun) leaves an archive nothing in the catalog refers to
and no collection of objects would ever find. `publishOrphans` records such
an archive when this generation covers the ticket that wrote it, with the
publisher's clock reading as its first-seen time, keeps a recorded orphan
for as long as it is still observed and still unnamed, and drops it
otherwise. An orphan past its grace is deleted through a plan like any other
archive (`Hub.Cache.Plan`).

Nothing else can be in the cache: bytes arrive only through tickets, so a
narinfo that no covered ticket and no catalog row accounts for is absent.
`changed` says whether a publication altered the catalog or a catalogued
object's presence. A publication that changed something advances the cache
epoch; one that changed nothing does not, so a reviewed plan survives a
no-op rescan.

## Theorems

* `Build.scan_staged`, `Build.scan_scanned`: what a scan records.
* `revive_hash`, `revive_active`: reactivation keeps the hash and never
  tombstones.
* `mem_publishObjects`: every published row is an old row, possibly
  reactivated, or a newly catalogued store path.
* `publishObjects_catalogued`, `discovered_catalogued`: publication forgets
  no catalogued hash and catalogues every covered, observed store path.
* `covered_not_coverable`: a ticket left uncovered completed during or after
  this attempt.
* `revive_tombstoned`: an object publication leaves tombstoned was
  tombstoned.
* `mem_publishOrphans`: a recorded orphan was observed by the scan and is
  named by no published catalog row.
* `publishOrphans_kept`, `publishOrphans_found`: publication keeps an orphan
  that is still observed and unnamed, with its first-seen time, and records
  a covered, observed, unnamed archive.
-/

namespace Hub.Cache

variable [Placements]

/-- One inventory attempt's private staging area. -/
structure Build where
  /-- The attempt number, which is also the scanner's owner token. -/
  attempt : Nat
  /-- When the scanner's lease runs out, on the clock that set it. -/
  expires : Nat
  /-- The placements scanned so far. -/
  scanned : List Placement
  /-- What the scans observed under each location. -/
  staged : Store
  /-- The keys an upload wrote after this attempt began. Proof bookkeeping;
  an implementation does not store it. -/
  touched : List Key

/-- The inventory row of one cache: `cache_gc_state.inventory_generation`
and the building `cache_inventory_generations` row. -/
structure Inventory where
  /-- How many generations have been published. -/
  generation : Nat
  /-- How many attempts have begun. -/
  begun : Nat
  /-- The attempt being staged, if any. -/
  building : Option Build

/-- No inventory has ever begun. -/
def Inventory.initial : Inventory := ⟨0, 0, none⟩

/-- The staging area after a placement is scanned: its observation is the
store's contents for that placement. -/
def Build.scan (b : Build) (store : Store) (p : Placement) : Build :=
  { b with
    scanned := if p ∈ b.scanned then b.scanned else p :: b.scanned
    staged := fun l => if l.placement = p then store l else b.staged l }

/-- Whether every placement has been scanned. -/
def Build.complete (b : Build) : Bool :=
  Placement.all.all fun p => decide (p ∈ b.scanned)

/-- Whether a store path's narinfo was observed on some placement. -/
def observed (staged : Store) (h : Hash) : Bool :=
  Placement.all.any fun p => (staged ⟨p, .narinfo h⟩).isSome

/-- A catalog row after publication: a tombstoned object whose narinfo was
observed is active again, under a new version. -/
def revive (staged : Store) (o : Obj) : Obj :=
  if !o.active && observed staged o.hash then
    { o with tombstoned := none, version := o.version + 1, unreferencedSince := none }
  else o

/-- The store paths whose narinfo ticket an attempt covers. -/
def coveredHashes (attempt : Nat) (tickets : List Ticket) : List Hash :=
  tickets.filterMap fun t =>
    if t.coverable attempt then
      match t.key with
      | .narinfo h => some h
      | .nar _ => none
    else none

/-- The store paths a publication catalogues for the first time: covered by
this attempt, observed, and not yet in the catalog. -/
def discovered (staged : Store) (attempt : Nat) (tickets : List Ticket) (objects : List Obj) :
    List Hash :=
  ((coveredHashes attempt tickets).filter fun h =>
    observed staged h && !catalogued objects h).eraseDups

/-- A newly catalogued object. -/
def freshObj (h : Hash) : Obj :=
  { hash := h, version := 0, tombstoned := none, unreferencedSince := none }

/-- The catalog a publication writes. -/
def publishObjects (staged : Store) (attempt : Nat) (tickets : List Ticket) (objects : List Obj) :
    List Obj :=
  objects.map (revive staged) ++ (discovered staged attempt tickets objects).map freshObj

/-- The presence rows a publication writes: what the scan observed. -/
def publishPresence (staged : Store) : Loc → Pres :=
  fun l => Pres.ofObserved (staged l)

/-- The tickets after a publication: those completed before the attempt
began are covered by the new generation. -/
def publishTickets (attempt generation : Nat) (tickets : List Ticket) : List Ticket :=
  tickets.map (Ticket.coverRow attempt generation)

/-- Whether a publication alters the catalog or the presence of a catalogued
object. -/
def changed (w : World) (objects published : List Obj) (presence observed : Loc → Pres) : Bool :=
  decide (published ≠ objects) ||
    objects.any fun o =>
      Placement.all.any fun p =>
        decide (presence ⟨p, .narinfo o.hash⟩ ≠ observed ⟨p, .narinfo o.hash⟩) ||
          decide (presence ⟨p, .nar (w.narOf o.hash)⟩ ≠ observed ⟨p, .nar (w.narOf o.hash)⟩)

/-- One orphan: an archive stored on some placement that no catalogued
narinfo names. -/
structure Orphan where
  /-- The archive. -/
  nar : NarId
  /-- When a publication first recorded it, on that publisher's clock. -/
  since : Nat
  deriving DecidableEq, Repr

/-- The archives whose write ticket an attempt covers. -/
def coveredNars (attempt : Nat) (tickets : List Ticket) : List NarId :=
  tickets.filterMap fun t =>
    if t.coverable attempt then
      match t.key with
      | .nar n => some n
      | .narinfo _ => none
    else none

/-- Whether an archive was observed on some placement. -/
def observedNar (staged : Store) (n : NarId) : Bool :=
  Placement.all.any fun p => (staged ⟨p, .nar n⟩).isSome

/-- Whether some catalog row's narinfo names an archive. -/
def named (w : World) (objects : List Obj) (n : NarId) : Bool :=
  objects.any fun o => decide (w.narOf o.hash = n)

/-- Whether an archive is recorded as an orphan. -/
def isOrphan (orphans : List Orphan) (n : NarId) : Bool :=
  orphans.any fun x => decide (x.nar = n)

/-- The orphan table a publication writes, given the catalog it publishes:
the recorded orphans that are still observed and still unnamed, and the
archives of tickets this attempt covers that are observed and unnamed. -/
def publishOrphans (w : World) (staged : Store) (attempt now : Nat) (tickets : List Ticket)
    (published : List Obj) (orphans : List Orphan) : List Orphan :=
  (orphans.filter fun x => observedNar staged x.nar && !named w published x.nar) ++
    (((coveredNars attempt tickets).filter fun n =>
      observedNar staged n && !named w published n && !isOrphan orphans n).eraseDups.map
        fun n => ⟨n, now⟩)

/-! ## Theorems -/

/-- A recorded orphan was observed by the scan, and no published catalog row
names it. -/
theorem mem_publishOrphans {w : World} {staged : Store} {attempt now : Nat}
    {tickets : List Ticket} {published : List Obj} {orphans : List Orphan} {x : Orphan}
    (mem : x ∈ publishOrphans w staged attempt now tickets published orphans) :
    observedNar staged x.nar = true ∧ named w published x.nar = false := by
  simp only [publishOrphans, List.mem_append, List.mem_filter, List.mem_map, List.mem_eraseDups,
    Bool.and_eq_true, Bool.not_eq_true'] at mem
  rcases mem with ⟨_, seen, unnamed⟩ | ⟨n, ⟨_, ⟨seen, unnamed⟩, _⟩, rfl⟩
  · exact ⟨seen, unnamed⟩
  · exact ⟨seen, unnamed⟩

/-- A publication keeps a recorded orphan, with its first-seen time, while
it is still observed and unnamed. -/
theorem publishOrphans_kept {w : World} {staged : Store} {attempt now : Nat}
    {tickets : List Ticket} {published : List Obj} {orphans : List Orphan} {x : Orphan}
    (was : x ∈ orphans) (seen : observedNar staged x.nar = true)
    (unnamed : named w published x.nar = false) :
    x ∈ publishOrphans w staged attempt now tickets published orphans :=
  List.mem_append.mpr (.inl (List.mem_filter.mpr ⟨was, by simp [seen, unnamed]⟩))

/-- A publication records, or already has recorded, every archive whose
ticket it covers and that it observed and found unnamed. -/
theorem publishOrphans_found {w : World} {staged : Store} {attempt now : Nat}
    {tickets : List Ticket} {published : List Obj} {orphans : List Orphan} {t : Ticket}
    {n : NarId} (ht : t ∈ tickets) (covers : t.coverable attempt = true) (key : t.key = .nar n)
    (seen : observedNar staged n = true) (unnamed : named w published n = false) :
    isOrphan (publishOrphans w staged attempt now tickets published orphans) n = true := by
  simp only [isOrphan, List.any_eq_true, decide_eq_true_eq]
  cases was : isOrphan orphans n
  · refine ⟨⟨n, now⟩, List.mem_append.mpr (.inr (List.mem_map.mpr ⟨n, ?_, rfl⟩)), rfl⟩
    simp only [List.mem_eraseDups, List.mem_filter, seen, unnamed, was, Bool.not_false,
      Bool.and_self, and_true, coveredNars, List.mem_filterMap]
    exact ⟨t, ht, by simp [covers, key]⟩
  · simp only [isOrphan, List.any_eq_true, decide_eq_true_eq] at was
    obtain ⟨x, hx, rfl⟩ := was
    exact ⟨x, publishOrphans_kept hx seen unnamed, rfl⟩

/-- A scan records the store's contents for its placement and leaves other
placements' observations alone. -/
theorem Build.scan_staged (b : Build) (store : Store) (p : Placement) (l : Loc) :
    (b.scan store p).staged l = if l.placement = p then store l else b.staged l := rfl

/-- After a scan the placement counts as scanned, and so does every
placement that did before. -/
theorem Build.scan_scanned (b : Build) (store : Store) (p q : Placement) :
    q ∈ (b.scan store p).scanned ↔ q = p ∨ q ∈ b.scanned := by
  simp only [Build.scan]
  split
  · next has =>
    constructor
    · exact .inr
    · rintro (rfl | h)
      · exact has
      · exact h
  · simp

/-- Reactivation keeps the hash. -/
@[simp] theorem revive_hash (staged : Store) (o : Obj) : (revive staged o).hash = o.hash := by
  unfold revive; split <;> rfl

/-- Reactivation never tombstones: an active row stays the row it was. -/
theorem revive_active {staged : Store} {o : Obj} (h : o.active = true) : revive staged o = o := by
  simp [revive, h]

/-- A row that is tombstoned after publication was tombstoned before it. -/
theorem revive_tombstoned {staged : Store} {o : Obj} (h : (revive staged o).active = false) :
    o.active = false := by
  cases ha : o.active
  · rfl
  · rw [revive_active ha] at h
    exact absurd ha (by simp [h])

/-- Every published row is an old row, possibly reactivated, or a newly
catalogued, active one. -/
theorem mem_publishObjects {staged : Store} {attempt : Nat} {tickets : List Ticket}
    {objects : List Obj} {o : Obj} (mem : o ∈ publishObjects staged attempt tickets objects) :
    (∃ old ∈ objects, o = revive staged old) ∨
      (o.active = true ∧ o.hash ∈ discovered staged attempt tickets objects) := by
  simp only [publishObjects, List.mem_append, List.mem_map] at mem
  rcases mem with ⟨old, hold, rfl⟩ | ⟨h, hh, rfl⟩
  · exact .inl ⟨old, hold, rfl⟩
  · exact .inr ⟨rfl, hh⟩

/-- A publication forgets no catalogued hash. -/
theorem publishObjects_catalogued {staged : Store} {attempt : Nat} {tickets : List Ticket}
    {objects : List Obj} {h : Hash} (was : catalogued objects h = true) :
    catalogued (publishObjects staged attempt tickets objects) h = true := by
  simp only [catalogued, List.any_eq_true, decide_eq_true_eq] at was ⊢
  obtain ⟨o, ho, rfl⟩ := was
  exact ⟨revive staged o,
    List.mem_append.mpr (.inl (List.mem_map.mpr ⟨o, ho, rfl⟩)), by simp⟩

/-- A publication catalogues every store path whose narinfo ticket it covers
and whose narinfo it observed. -/
theorem discovered_catalogued {staged : Store} {attempt : Nat} {tickets : List Ticket}
    {objects : List Obj} {t : Ticket} {h : Hash} (ht : t ∈ tickets)
    (covers : t.coverable attempt = true) (key : t.key = .narinfo h)
    (seen : observed staged h = true) :
    catalogued (publishObjects staged attempt tickets objects) h = true := by
  cases was : catalogued objects h
  · have mem : h ∈ discovered staged attempt tickets objects := by
      simp only [discovered, List.mem_eraseDups, List.mem_filter, Bool.and_eq_true, seen, was,
        Bool.not_false, and_self, and_true, coveredHashes, List.mem_filterMap]
      exact ⟨t, ht, by simp [covers, key]⟩
    simp only [catalogued, List.any_eq_true, decide_eq_true_eq]
    exact ⟨freshObj h, List.mem_append.mpr (.inr (List.mem_map.mpr ⟨h, mem, rfl⟩)), rfl⟩
  · exact publishObjects_catalogued was

/-- A ticket left uncovered by a publication is one that was not coverable:
it was not completed, or it completed during or after the attempt. -/
theorem covered_not_coverable {attempt generation : Nat} {t : Ticket}
    (h : (t.coverRow attempt generation).uncovered = true) : t.coverable attempt = false := by
  cases hc : t.coverable attempt
  · rfl
  · simp [Ticket.coverRow, hc, Ticket.uncovered] at h

end Hub.Cache
