import Hub.Base
import Hub.Clock
import Hub.Job

/-!
# Cache objects, placements, and what a collection may reach

The vocabulary of the binary-cache model: store paths, the two surface
objects each path publishes, placements, the identity a stored object has,
the catalog row, the presence row, the constants, and the definition of what
a set of roots keeps alive.

## What a cache holds

A store path is named by its **hash**. Publishing it writes two surface
objects to a placement:

* the **narinfo**, under a key derived from the hash, which makes the path
  discoverable and names its NAR and its references;
* the **NAR**, under a key derived from the archive, which several store
  paths may share.

`World` fixes, for a deployment, which NAR each hash names (`narOf`) and
which hashes it refers to (`refsOf`). Both are functions of the store path:
a narinfo for a given hash always carries the same references and the same
archive name, which is what lets inventory insist that a rescanned object
matches its catalog row exactly.

A deployment has a finite list of **placements** (`Placements`): buckets
that each hold a copy of the cache. The model fixes neither their number nor
their roles; a placement is a position in the list.

A **location** is a placement and a key. The object store holds at most one
object per location, and an object has an `Identity`: its strong tag, its
size, and the provider's **upload version**. Two uploads of the same bytes
carry the same tag and size and different upload versions. Deletion names all
three (`Identity.accepts` with `exact := true`). A comparison of tag and size
alone accepts a byte-identical replacement (`etag_size_accepts_identical`),
which is why the specification never uses it; `Hub.Store` proves the same
fact about the provider.

## Catalog and presence

`Obj` is the logical cache object (`cache_objects`): active or tombstoned,
with a version and the time it was first absent from a complete mark.
`Pres` is the per-location presence row (`object_placements`): `missing`,
`present` with the identity a complete inventory observed, or `deleting`
with the identity a deletion job was created for. `Agrees` says a presence
row is true of the store.

## Reachability

`Reach w objects roots h` says `h` is kept alive: it is a root that is an
active object, or an active object referred to by one that is kept alive.
Collection is monotone in the roots. Adding a reason never makes anything
collectable (`Reach.mono`), and removing reasons removes only the protection
those reasons gave (`Reach.split`): an object kept alive by the remaining
reasons is still kept alive.

## Constants

`Timing.standard` carries the deployed values: a 15 minute inventory lease
with a 5 minute heartbeat, a 300 second upload capability with a 60 second
server-side fence, a 7 day unreferenced grace, a 30 day tombstone retention,
a 7 day grace for an archive no catalogued narinfo names, a 15 minute plan
lifetime, cleanup pages of 128, and the deletion retry policy (60 seconds
doubling to an hour, 10 attempts). `Timing.Valid` holds
the inequalities the protocol rests on; the one that matters for safety is
`capability_fenced`: an upload capability's lifetime plus the clock-skew
grace ends no later than the moment its ticket may be treated as expired, and
the grace is at least the deployment's skew bound.

## Theorems

* `Timing.standard_valid`: the deployed constants satisfy the inequalities.
* `capability_dead_before_recovery`: a recoverer whose clock agrees with the
  provider's within the skew bound never treats a ticket as expired while
  its capability can still be used.
* `Placement.mem_all`, `Placement.nodup_all`: the placement list is complete
  and names no placement twice.
* `Identity.accepts_exact`: the exact comparison accepts only the identity
  named.
* `etag_size_accepts_identical`: tag and size accept a byte-identical
  replacement.
* `condDelete_other`, `condDelete_exact`, `condDelete_spares_later_upload`,
  `condDelete_shrinks`: what a conditional delete changes.
* `Store.put_same`, `Store.put_other`: what a write changes.
* `isActive_iff`, `inactive_iff`: what the catalog tests mean.
* `Reach.active`, `Reach.mono`, `Reach.split`: reachable objects are active;
  adding roots keeps everything reachable; an object reachable from two sets
  of roots together is reachable from one of them.
* `collectable_antitone`: adding roots never makes an object collectable.
* `Agrees.ofObserved`: the presence recorded from an observation agrees
  with what was observed.
* `nar_mem_needs`, `ref_mem_needs`: what a narinfo needs beside it.
-/

namespace Hub.Cache

/-! ## Names -/

/-- The hash that names a store path. -/
abbrev Hash := Nat

/-- The name of a NAR archive. Several store paths may share one. -/
abbrev NarId := Nat

/-- The placements of a deployment: how many buckets (with their prefixes)
the cache is stored in. It is part of the world a cache runs in, like
`World`; it is a class, not a field of `World`, because the type of a
location depends on it. Every definition and theorem of the cache model is
stated for an arbitrary instance, so it holds for any finite list of
placements, the empty list included. -/
class Placements where
  /-- The number of placements. -/
  count : Nat

/-- A placement of the cache: one bucket and prefix, named by its position
in the deployment's list. -/
abbrev Placement [Placements] := Fin Placements.count

/-- Every placement, in the deployment's order. -/
def Placement.all [Placements] : List Placement := List.finRange Placements.count

/-- The placement list is complete. -/
theorem Placement.mem_all [Placements] (p : Placement) : p ∈ Placement.all :=
  List.mem_finRange p

/-- The placement list names no placement twice. -/
theorem Placement.nodup_all [Placements] : (Placement.all).Nodup :=
  List.nodup_finRange _

variable [Placements]

/-- A surface object key. -/
inductive Key where
  /-- The narinfo of a store path. -/
  | narinfo (h : Hash)
  /-- A NAR archive. -/
  | nar (n : NarId)
  deriving DecidableEq, Repr

/-- One key at one placement. -/
structure Loc where
  /-- The placement. -/
  placement : Placement
  /-- The key. -/
  key : Key
  deriving DecidableEq, Repr

/-- The store paths a deployment can hold, as far as their fixed content
goes. -/
structure World where
  /-- The NAR a store path's narinfo names. -/
  narOf : Hash → NarId
  /-- The store paths a store path's narinfo refers to. -/
  refsOf : Hash → List Hash
  /-- The owning organization's byte quota. -/
  quota : Nat

/-- The keys a store path's narinfo needs beside it on a placement: its
archive, and the narinfo of every other store path it refers to. A narinfo
is admitted only when these are stored, and none of them is deleted from
under it. -/
def needs (w : World) (h : Hash) : List Key :=
  .nar (w.narOf h) :: ((w.refsOf h).filter fun r => !decide (r = h)).map .narinfo

omit [Placements] in
/-- A narinfo needs its archive. -/
theorem nar_mem_needs (w : World) (h : Hash) : .nar (w.narOf h) ∈ needs w h :=
  List.mem_cons_self

omit [Placements] in
/-- A narinfo needs the narinfo of every other store path it refers to. -/
theorem ref_mem_needs {w : World} {h r : Hash} (ref : r ∈ w.refsOf h) (other : r ≠ h) :
    .narinfo r ∈ needs w h := by
  refine List.mem_cons_of_mem _ (List.mem_map.mpr ⟨r, List.mem_filter.mpr ⟨ref, ?_⟩, rfl⟩)
  simp [other]

/-! ## Stored objects -/

/-- What identifies a stored object. -/
structure Identity where
  /-- The strong entity tag, a function of the bytes. -/
  etag : Nat
  /-- The length of the bytes. -/
  size : Nat
  /-- The provider's upload version. Every upload receives a new one. -/
  upload : Nat
  deriving DecidableEq, Repr

/-- Whether a stored object is the one a deletion names. With `exact` the
upload version is compared too; without it only the tag and the size are. -/
def Identity.accepts (exact : Bool) (expect found : Identity) : Bool :=
  decide (expect.etag = found.etag) && decide (expect.size = found.size) &&
    (!exact || decide (expect.upload = found.upload))

omit [Placements] in
/-- The exact comparison accepts only the identity named. -/
theorem Identity.accepts_exact {expect found : Identity} :
    expect.accepts true found = true ↔ found = expect := by
  cases expect; cases found
  simp only [accepts, Bool.not_true, Bool.false_or, Bool.and_eq_true, decide_eq_true_eq,
    Identity.mk.injEq]
  constructor
  · rintro ⟨⟨a, b⟩, c⟩; exact ⟨a.symm, b.symm, c.symm⟩
  · rintro ⟨a, b, c⟩; exact ⟨⟨a.symm, b.symm⟩, c.symm⟩

omit [Placements] in
/-- A comparison of tag and size accepts a later upload of the same bytes. -/
theorem etag_size_accepts_identical (reviewed : Identity) (later : Nat) :
    reviewed.accepts false { reviewed with upload := later } = true := by
  simp [Identity.accepts]

/-- The object store: the object under each location, if any. -/
abbrev Store := Loc → Option Identity

/-- The store after a write. -/
def Store.put (st : Store) (loc : Loc) (i : Identity) : Store :=
  fun l => if l = loc then some i else st l

/-- The store after a conditional delete lands: the object goes only if it is
the one named. -/
def Store.condDelete (exact : Bool) (st : Store) (loc : Loc) (expect : Identity) : Store :=
  fun l =>
    if l = loc then
      match st loc with
      | some found => if expect.accepts exact found then none else some found
      | none => none
    else st l

/-- A write is read back. -/
@[simp] theorem Store.put_same (st : Store) (loc : Loc) (i : Identity) :
    st.put loc i loc = some i := by
  simp [Store.put]

/-- A write leaves other locations alone. -/
@[simp] theorem Store.put_other (st : Store) {l loc : Loc} (i : Identity) (h : l ≠ loc) :
    st.put loc i l = st l := by
  simp [Store.put, h]

/-- A conditional delete leaves other locations alone. -/
@[simp] theorem condDelete_other (exact : Bool) (st : Store) {l loc : Loc} (expect : Identity)
    (h : l ≠ loc) : st.condDelete exact loc expect l = st l := by
  simp [Store.condDelete, h]

/-- An exact conditional delete removes the named identity and nothing
else. -/
theorem condDelete_exact (st : Store) (loc : Loc) (expect : Identity) :
    st.condDelete true loc expect loc = if st loc = some expect then none else st loc := by
  simp only [Store.condDelete, ite_true]
  cases h : st loc with
  | none => simp
  | some found =>
    by_cases same : found = expect
    · subst same
      simp [Identity.accepts_exact.mpr rfl]
    · have : expect.accepts true found = false := by
        cases hacc : expect.accepts true found
        · rfl
        · exact absurd (Identity.accepts_exact.mp hacc) same
      simp [this, same]

/-- **A deletion that names a reviewed object spares everything written
since**, identical bytes included: a different upload version is never
removed by an exact conditional delete. -/
theorem condDelete_spares_later_upload {st : Store} {loc : Loc} {expect found : Identity}
    (here : st loc = some found) (later : found.upload ≠ expect.upload) :
    st.condDelete true loc expect loc = some found := by
  rw [condDelete_exact, here]
  have : found ≠ expect := fun same => later (by rw [same])
  simp [this]

/-- A conditional delete never creates an object: what is there afterwards
was there before. -/
theorem condDelete_shrinks {exact : Bool} {st : Store} {loc l : Loc} {expect i : Identity}
    (after : st.condDelete exact loc expect l = some i) : st l = some i := by
  by_cases h : l = loc
  · subst h
    simp only [Store.condDelete, ite_true] at after
    cases hs : st l with
    | none => simp [hs] at after
    | some found =>
      simp only [hs] at after
      split at after
      · cases after
      · exact after
  · simpa [Store.condDelete, h] using after

/-! ## Catalog and presence -/

/-- One logical cache object: a row of `cache_objects`. -/
structure Obj where
  /-- The store path's hash. -/
  hash : Hash
  /-- The row's resource version. -/
  version : Nat
  /-- When the object was tombstoned, on the applier's clock; `none` while it
  is active. -/
  tombstoned : Option Nat
  /-- The cutoff of the first complete mark the object was absent from. -/
  unreferencedSince : Option Nat
  deriving DecidableEq, Repr

/-- Whether an object row is active. -/
def Obj.active (o : Obj) : Bool := o.tombstoned.isNone

/-- Whether some active row has the hash. -/
def isActive (objects : List Obj) (h : Hash) : Bool :=
  objects.any fun o => decide (o.hash = h) && o.active

/-- Whether some row, active or tombstoned, has the hash. -/
def catalogued (objects : List Obj) (h : Hash) : Bool :=
  objects.any fun o => decide (o.hash = h)

omit [Placements] in
/-- An active hash is one with an active row. -/
theorem isActive_iff {objects : List Obj} {h : Hash} :
    isActive objects h = true ↔ ∃ o ∈ objects, o.hash = h ∧ o.active = true := by
  simp [isActive]

omit [Placements] in
/-- A hash is not active exactly when every row with it is tombstoned. -/
theorem inactive_iff {objects : List Obj} {h : Hash} :
    isActive objects h = false ↔ ∀ o ∈ objects, o.hash = h → o.active = false := by
  simp [isActive]

/-- A presence row: what the catalog believes about one location. -/
inductive Pres where
  /-- A complete inventory, or a confirmed deletion, found nothing. -/
  | missing
  /-- A complete inventory observed this identity. -/
  | present (i : Identity)
  /-- A deletion job exists for this identity. -/
  | deleting (i : Identity)
  deriving DecidableEq, Repr

/-- The presence row an observation produces. -/
def Pres.ofObserved : Option Identity → Pres
  | some i => .present i
  | none => .missing

/-- Whether a presence row is true of the store. A `deleting` row is true of
either the named object or nothing, because the deletion may have landed. -/
def Agrees : Pres → Option Identity → Prop
  | .missing, found => found = none
  | .present i, found => found = some i
  | .deleting i, found => found = none ∨ found = some i

omit [Placements] in
/-- An observation agrees with what was observed. -/
theorem Agrees.ofObserved (found : Option Identity) : Agrees (Pres.ofObserved found) found := by
  cases found <;> simp [Pres.ofObserved, Agrees]

/-! ## Reachability -/

/-- A store path kept alive by a set of roots: a root that is an active
object, or an active object referred to by one that is kept alive. A root or
a reference that is not an active object keeps nothing alive; marking
reports it as a coverage error instead. -/
inductive Reach (w : World) (objects : List Obj) (roots : List Hash) : Hash → Prop where
  /-- A root that is an active object. -/
  | root {h : Hash} : h ∈ roots → isActive objects h = true → Reach w objects roots h
  /-- An active object referred to by a reachable one. -/
  | step {h r : Hash} : Reach w objects roots h → r ∈ w.refsOf h → isActive objects r = true →
      Reach w objects roots r

variable {w : World} {objects : List Obj}

omit [Placements] in
/-- Everything reachable is an active object. -/
theorem Reach.active {roots : List Hash} {h : Hash} (reach : Reach w objects roots h) :
    isActive objects h = true := by
  cases reach <;> assumption

omit [Placements] in
/-- **Adding roots never unprotects.** Everything kept alive by a set of
roots is kept alive by any larger set. -/
theorem Reach.mono {roots more : List Hash} (sub : ∀ r ∈ roots, r ∈ more) {h : Hash}
    (reach : Reach w objects roots h) : Reach w objects more h := by
  induction reach with
  | root isRoot act => exact .root (sub _ isRoot) act
  | step _ ref act ih => exact .step ih ref act

omit [Placements] in
/-- **Removing roots removes only their protection.** An object kept alive
by two sets of roots together is kept alive by one of them alone, so taking
one set away leaves everything the other protects. -/
theorem Reach.split {kept removed : List Hash} {h : Hash}
    (reach : Reach w objects (kept ++ removed) h) :
    Reach w objects kept h ∨ Reach w objects removed h := by
  induction reach with
  | root isRoot act =>
    rcases List.mem_append.mp isRoot with left | right
    · exact .inl (.root left act)
    · exact .inr (.root right act)
  | step _ ref act ih =>
    rcases ih with left | right
    · exact .inl (.step left ref act)
    · exact .inr (.step right ref act)

/-- An active object that no root keeps alive. -/
def Collectable (w : World) (objects : List Obj) (roots : List Hash) (h : Hash) : Prop :=
  isActive objects h = true ∧ ¬ Reach w objects roots h

omit [Placements] in
/-- **Collection is monotone in the roots.** An object collectable under a
larger set of roots is collectable under any smaller one; equivalently,
adding a root reason never makes anything collectable. -/
theorem collectable_antitone {roots more : List Hash} (sub : ∀ r ∈ roots, r ∈ more) {h : Hash}
    (collectable : Collectable w objects more h) : Collectable w objects roots h :=
  ⟨collectable.1, fun reach => collectable.2 (reach.mono sub)⟩

/-! ## Constants -/

/-- The constants of the cache pipeline. Times are seconds on the clock of
whichever actor uses them. -/
structure Timing where
  /-- How long an inventory lease or heartbeat lasts. -/
  inventoryLease : Nat
  /-- How often the scanner heartbeats. -/
  inventoryHeartbeat : Nat
  /-- How long a retention refresh's lease lasts. -/
  refreshLease : Nat
  /-- How long an upload capability (a presigned URL) is valid at the
  provider. -/
  capabilityLifetime : Nat
  /-- The extra time the server keeps the ticket's fence after the
  capability's advertised expiry. -/
  skewGrace : Nat
  /-- How long after begin a ticket may be treated as expired. -/
  ticketLifetime : Nat
  /-- The bound on how far two clocks differ. -/
  skew : Nat
  /-- How long an object must stay absent from complete marks before it may
  be planned for collection. -/
  unreferencedGrace : Nat
  /-- How long a stored archive that no catalogued narinfo names must stay
  recorded as an orphan before it may be planned for deletion. -/
  orphanGrace : Nat
  /-- How long a superseded refresh generation keeps rooting. -/
  removalGrace : Nat
  /-- How long a plan may be applied after it is created. -/
  planTtl : Nat
  /-- How long a tombstone is kept before it may be reaped. -/
  tombstoneRetention : Nat
  /-- How long a covered or aborted ticket is kept before it may be pruned. -/
  ticketRetention : Nat
  /-- How long an expired or applied plan is kept before it may be pruned. -/
  planRetention : Nat
  /-- How many expired tickets, and how many tombstones, one cleanup pass
  handles. -/
  cleanupPage : Nat
  /-- The deletion job constants. -/
  job : Hub.Job.Timing
  deriving DecidableEq, Repr

/-- The inequalities the protocol rests on. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- An inventory lease lasts some positive time. -/
  lease_pos : 0 < tm.inventoryLease
  /-- The scanner may miss one heartbeat and still hold its lease. -/
  heartbeat_twice : 2 * tm.inventoryHeartbeat < tm.inventoryLease
  /-- A refresh lease lasts some positive time. -/
  refresh_pos : 0 < tm.refreshLease
  /-- An upload capability's lifetime plus the grace ends no later than the
  moment its ticket may be treated as expired. -/
  capability_fenced : tm.capabilityLifetime + tm.skewGrace ≤ tm.ticketLifetime
  /-- The grace covers the clock-skew bound. -/
  grace_covers_skew : tm.skew ≤ tm.skewGrace
  /-- A cleanup pass makes progress. -/
  page_pos : 0 < tm.cleanupPage
  /-- The deletion job constants are valid. -/
  job_valid : tm.job.Valid

/-- The deployed deletion job constants: a 5 minute claim, retry delays
doubling from 60 seconds to an hour, 10 attempts, at most 30 claims, kept 30
days. -/
def Timing.deletion : Hub.Job.Timing :=
  { lease := 300, backoffBase := 60, backoffCap := 3600, maxAttempts := 10, maxClaims := 30,
    retention := 30 * 86400 }

/-- The deployed constants. -/
def Timing.standard : Timing :=
  { inventoryLease := 900, inventoryHeartbeat := 300, refreshLease := 900,
    capabilityLifetime := 300, skewGrace := 60, ticketLifetime := 360,
    skew := Hub.Clock.Skew.standard.bound,
    unreferencedGrace := 7 * 86400, orphanGrace := 7 * 86400, removalGrace := 0,
    planTtl := 900,
    tombstoneRetention := 30 * 86400, ticketRetention := 14 * 86400,
    planRetention := 30 * 86400, cleanupPage := 128, job := Timing.deletion }

omit [Placements] in
/-- The deployed constants satisfy the inequalities. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  { lease_pos := by decide
    heartbeat_twice := by decide
    refresh_pos := by decide
    capability_fenced := by decide
    grace_covers_skew := by decide
    page_pos := by decide
    job_valid := ⟨by decide, by decide, by decide, by decide, by decide⟩ }

omit [Placements] in
/-- **A capability is dead before its ticket is recovered.** A ticket begun at
`begun` on the server's clock carries a capability the provider honours until
its own clock passes `begun + capabilityLifetime` (give or take the skew
between the server that signed it and the provider). A recoverer may treat
the ticket as expired once its clock reads `begun + ticketLifetime`. If the
recoverer's reading and the provider's simultaneous reading differ by at
most the skew bound, the provider's clock is by then past the capability's
expiry plus the skew, so no upload under the ticket can still be accepted. -/
theorem capability_dead_before_recovery {tm : Timing} (valid : tm.Valid)
    {begun recoverer provider : Nat} (expired : begun + tm.ticketLifetime ≤ recoverer)
    (agree : recoverer ≤ provider + tm.skew) :
    begun + tm.capabilityLifetime ≤ provider := by
  have fenced := valid.capability_fenced
  have grace := valid.grace_covers_skew
  omega

end Hub.Cache
