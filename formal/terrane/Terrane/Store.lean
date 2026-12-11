import Terrane.Base
import Terrane.Relation
import Terrane.Domains

/-!
# The object store, packs, and the content store

Terrane keeps everything in an object store: a bucket or a local directory,
with no database beside it. This module states what Terrane asks of that
store, how keys are used, and what "the store has an object" means.

**Primitives.** A `Bucket` maps keys to entries. Four requests change or read
one key (`Request`): GET, create-if-absent PUT, compare-and-swap PUT against
the entity tag a GET returned, and DELETE. `Bucket.apply` is their meaning.
GET is read-after-write: it answers from the bucket as the last write left
it. Tags are never reused, so a swap that holds a tag from before another
writer's swap fails (`swap_excludes`). LIST is weaker than the rest
(`Listing`): it returns every key that has existed for at least the listing
lag and may omit younger ones. Nothing in Terrane may rely on LIST showing a
key it has just written; `Terrane.Collect.Catalog` carries the lag in its timing.

**Key classes.** Every key belongs to one of three classes (`KeyClass`), and
the class fixes which requests are ever sent to it (`KeyClass.permits`):

* `immutable`: packs, pack indexes, WAL segments, catalog/provenance objects,
  and the store descriptor. Written once with create-if-absent and never
  overwritten. Only the collector deletes one.
* `swap`: the collector's lease and compaction lease. Created with
  create-if-absent, changed only by compare-and-swap, never deleted.
* `tombstone`: the collector's marks on packs. Its presence is its meaning;
  it is created with create-if-absent and removed with DELETE.

A key that follows its class never changes value while it exists
(`immutable_stable`), and a `swap` key never disappears (`swap_persists`).

**Keys.** `Key` lists every key a store holds and `Key.cls` gives each its
class. One key, `PROBE`, belongs to no class: only the startup probe touches
it.

**Startup probe.** Some stores accept conditional writes and ignore the
condition. Before a program opens a store for writing it runs `probe` on a
fresh per-invocation `PROBE/<nonce>` key (`probeStore`) with two distinct
values `a ≠ b` (so content-hashed ETags such as S3 MD5 differ across the
swap): (1) create it (if `taken`, fail immediately without deleting),
(2) create it again (must be refused), (3) read it back, (4) swap with a wrong
tag (must be refused), (5) swap with the right tag (producing a new tag
`u ≠ t`), (6) swap again with the now stale tag `t` (must be refused),
(7) read it back (`found b u`), (8) delete our own key (`deleted`), (9) read it
back (`absent`), (10) swap on the now-absent key with the pre-delete tag `u`
(must be refused as `mismatch`), and (11) read it back (`absent`). Every answer
must be the one `Bucket.apply` gives. A store that passes is opened `readWrite`;
any other answer opens it `readOnly`, and a read-only store is only ever sent
GET (`readOnly_only_reads`).

**Packs.** Objects are stored many to a pack. A `Pack` here is what its index
says: an identifier, the objects it holds, the store's modification time, and
the time of its tombstone if the collector has marked it. Two predicates
answer "does the store have this object", and they are deliberately
different:

* `Readable`: some pack that exists holds it. This is what a read needs. A
  tombstone does not hide a pack from readers.
* `Resolvable`: some pack that exists *and has no tombstone* holds it. This
  is what `has` answers, and so what a writer may deduplicate against.

A tombstone therefore stops new writes from coming to depend on a pack
without taking anything away from a catalog entry that already does. The
collector's safety proof in `Terrane.Collect.Catalog` needs exactly this split.

**Content store.** `Content` is the pack view plus the bytes a body read
returns. `Content.put` skips an object the store already resolves, so it is
idempotent. `Content.get` checks the bytes against the identifier asked for
and returns nothing when they differ, so no fault in the bucket can make a
read return wrong bytes (`get_exact`).

**Object graph.** `Graph` gives each object the objects it references (a
commit its tree and parents, a node its children, a manifest its chunks).
`Reachable` is the closure the collector and the ref check walk, and
`closure?` computes it.

## Theorems

* `closure?_spec`: an answer of `closure?` is exactly the reachable set.
* `create_once`: create-if-absent never replaces an existing entry.
* `swap_excludes`: after a successful swap the same tag is refused.
* `swap_preserves_created`: compare-and-swap keeps the entry's creation time.
* `immutable_stable`: an entry of an `immutable` or `tombstone` key keeps its value.
* `swap_persists`: a `swap` key that exists keeps existing.
* `probe_faithful`: a bucket that implements the primitives passes the probe for distinct `a ≠ b`.
* `probe_requires_distinct`: passing identical values fails the probe without touching the store.
* `probe_taken_preserves`: when the probe key is already taken, the probe never deletes it.
* `probe_rejects_unconditional`: a bucket that ignores conditions fails it.
* `probe_rejects_no_delete`: a store whose `DELETE` fails or leaves the key present fails the probe and opens `readOnly`.
* `probe_rejects_swap_on_absent`: a store whose conditional `swap` succeeds on an absent key fails the probe and opens `readOnly`.
* `probe_rejects_resurrect_on_deleted_tag`: a store that resurrects a deleted key on its pre-delete tag `u` fails the probe and opens `readOnly`.
* `ScopedStore.confined`: under `store.apply` (`applyWith Bucket.apply`), a writer with credentials restricted to a prefix can mutate only keys matching a permitted route's prefix.
* `ScopedStore.probePrefix_rejects_route_divergence`: the prefix probe refuses a store when `<prefix_>PROBE/<nonce>` matches a different route than `prefix_`.
* `ScopedStore.probePrefix_faithful`: a faithful `readWrite` prefix passes the prefix probe when `<prefix_>PROBE/<nonce>` resolves to the same route as `prefix_`.
* `ScopedStore.probePrefix_createOnly_faithful`: a faithful `createOnly` prefix passes the prefix probe without needing `swap` or `delete` permissions.
* `ScopedStore.probePrefix_rejects_unconditional`: an unconditional bucket backend that ignores conditional headers fails the prefix probe under every route mode.
* `ScopedStore.probePrefix_clean`: the prefix probe leaves every key in every physical bucket unchanged (except the per-invocation `PROBE/<nonce>` key on `createOnly` and `createSwap` prefixes).
* `readOnly_only_reads`: a read-only store is never changed.
* `probeStore_clean`: the probe leaves every key in the bucket unchanged, whether or not the probe key was vacant.
* `Resolvable.readable`: what `has` reports can be read.
* `Content.has_iff`: `has` answers resolvability.
* `Content.put_idempotent`: storing the same bytes twice equals storing them once.
* `Content.get_verified`, `Content.get_exact`: a read returns only bytes with the identifier asked for.
* `Content.get_put`: bytes just stored read back.
* `plain_collisionFree`: the collision-freedom hypothesis is satisfiable.
-/

namespace Terrane.Store

variable {α ι κ ν : Type}

/-! ## The object graph -/

/-- The reference graph over objects. -/
structure Graph (α : Type) where
  /-- The objects an object references directly. An object the graph does not
  know has none. -/
  refs : α → List α

/-- `o` is one of `roots` or is reached from one by following references. -/
inductive Reachable (g : Graph α) (roots : List α) : α → Prop where
  | root {o : α} : o ∈ roots → Reachable g roots o
  | ref {o q : α} : Reachable g roots o → q ∈ g.refs o → Reachable g roots q

namespace Reachable

variable {g : Graph α} {roots roots' : List α} {o : α}

/-- More roots reach at least as much. -/
theorem mono (sub : ∀ r ∈ roots, r ∈ roots') (h : Reachable g roots o) :
    Reachable g roots' o := by
  induction h with
  | root hr => exact .root (sub _ hr)
  | ref _ hq ih => exact .ref ih hq

/-- Whatever a list of roots reaches, one of them reaches alone. -/
theorem exists_root (h : Reachable g roots o) : ∃ r ∈ roots, Reachable g [r] o := by
  induction h with
  | root hr => exact ⟨_, hr, .root (List.mem_singleton.mpr rfl)⟩
  | ref _ hq ih =>
    obtain ⟨r, hr, reach⟩ := ih
    exact ⟨r, hr, .ref reach hq⟩

/-- A set that holds the roots and every reference of its members holds
everything reachable. -/
theorem mem_of_closed {s : List α} (closed : ∀ p ∈ s, ∀ q ∈ g.refs p, q ∈ s)
    (sub : ∀ r ∈ roots, r ∈ s) (h : Reachable g roots o) : o ∈ s := by
  induction h with
  | root hr => exact sub _ hr
  | ref _ hq ih => exact closed _ ih _ hq

/-- Reachability composes. -/
theorem trans {a b : α} (first : Reachable g [a] b) (second : Reachable g [b] o) :
    Reachable g [a] o := by
  induction second with
  | root hr => rw [List.mem_singleton.mp hr]; exact first
  | ref _ hq ih => exact .ref ih hq

/-- Nothing is reachable from no roots. -/
theorem not_nil (h : Reachable g [] o) : False := by
  obtain ⟨r, hr, _⟩ := h.exists_root
  cases hr

end Reachable

section Closure

variable [DecidableEq α]

/-- Whether a list holds every reference of each of its members. -/
def closed (g : Graph α) (s : List α) : Bool :=
  s.all fun p => (g.refs p).all fun q => decide (q ∈ s)

/-- The objects reachable from `s`, found by adding the references of every
member until nothing new appears. Each round costs one unit of fuel; `none`
means the fuel ran out, never a partial answer. A round that does not finish
adds at least one new object, so a caller gives more fuel than the graph has
objects. -/
def closure? (g : Graph α) : Nat → List α → Option (List α)
  | 0, _ => none
  | fuel + 1, s =>
    if closed g s then some s
    else closure? g fuel (s ++ (s.flatMap g.refs).filter fun q => decide (q ∉ s))

/-- The walk's invariant: a list that holds the roots and only reachable
objects ends, if it ends, as exactly the reachable set. -/
theorem closure?_from {g : Graph α} {roots : List α} :
    ∀ (fuel : Nat) (s t : List α), (∀ r ∈ roots, r ∈ s) → (∀ o ∈ s, Reachable g roots o) →
      closure? g fuel s = some t → ∀ o, o ∈ t ↔ Reachable g roots o
  | 0, _, _, _, _, h => by simp [closure?] at h
  | fuel + 1, s, t, sub, sound, h => by
    unfold closure? at h
    split at h
    · rename_i isClosed
      cases h
      intro o
      refine ⟨sound o, Reachable.mem_of_closed ?_ sub⟩
      simpa [closed] using isClosed
    · refine closure?_from fuel _ t (fun r hr => List.mem_append_left _ (sub r hr)) ?_ h
      intro o ho
      rcases List.mem_append.mp ho with ho | ho
      · exact sound o ho
      · obtain ⟨p, hp, hq⟩ := List.mem_flatMap.mp (List.mem_filter.mp ho).1
        exact .ref (sound p hp) hq

/-- An answer of `closure?` is exactly the set reachable from the roots. -/
theorem closure?_spec {g : Graph α} {roots t : List α} {fuel : Nat}
    (h : closure? g fuel roots = some t) : ∀ o, o ∈ t ↔ Reachable g roots o :=
  closure?_from fuel roots t (fun _ hr => hr) (fun _ ho => .root ho) h

end Closure

/-! ## The bucket -/

/-- What a key is used for. The class fixes the requests the key ever
receives. -/
inductive KeyClass where
  /-- Written once, never overwritten: packs, indexes, WAL segments,
  catalog/provenance objects, and the store descriptor. -/
  | immutable
  /-- Changed only by compare-and-swap and never deleted: the collector's lease
  and compaction lease. -/
  | swap
  /-- Present or absent, with no meaningful value: the collector's mark on a
  pack. -/
  | tombstone
  deriving DecidableEq, Repr

/-- One stored value. -/
structure Entry (ν : Type) where
  /-- The bytes under the key. -/
  value : ν
  /-- The entity tag. A swap names the tag it expects. -/
  tag : Nat
  /-- The store's own clock when the key was created. Preserved across
  compare-and-swap updates so active keys keep their creation time for
  `Listing`. -/
  created : Nat
  /-- The store's own clock when the entry was last written. -/
  modified : Nat

/-- A bucket. -/
structure Bucket (κ ν : Type) where
  /-- The entry under each key. -/
  entries : κ → Option (Entry ν)
  /-- The tag the next write receives. It only rises, so no tag is issued
  twice, not even to a key that was deleted and created again. -/
  nextTag : Nat
  /-- The store's clock. -/
  now : Nat

/-- A request on one key. -/
inductive Request (κ ν : Type) where
  /-- Read the entry. -/
  | get (key : κ)
  /-- Write the value if the key is absent. -/
  | create (key : κ) (value : ν)
  /-- Write the value if the key's tag is `tag`. -/
  | swap (key : κ) (tag : Nat) (value : ν)
  /-- Remove the key. -/
  | delete (key : κ)

/-- The key a request addresses. -/
def Request.key : Request κ ν → κ
  | .get k | .create k _ | .swap k _ _ | .delete k => k

/-- The store's answer. -/
inductive Answer (ν : Type) where
  /-- GET: the value and its tag. -/
  | found (value : ν) (tag : Nat)
  /-- GET: no such key. -/
  | absent
  /-- Create: written, with the new tag. -/
  | created (tag : Nat)
  /-- Create: refused, the key exists. -/
  | taken
  /-- Swap: written, with the new tag. -/
  | swapped (tag : Nat)
  /-- Swap: refused, the key is absent or carries another tag. -/
  | mismatch
  /-- Delete: the key is absent now. -/
  | deleted
  deriving DecidableEq, Repr

section Apply

variable [DecidableEq κ]

/-- The bucket after an unconditional write of `value` under `key`. Preserves
`created` when overwriting an existing entry; sets `created := b.now` when
creating a new key. -/
def Bucket.write (b : Bucket κ ν) (key : κ) (value : ν) : Bucket κ ν :=
  let created := ((b.entries key).map Entry.created).getD b.now
  { b with
    entries := fun k => if k = key then some ⟨value, b.nextTag, created, b.now⟩ else b.entries k
    nextTag := b.nextTag + 1 }

/-- What each request answers and does. This is the behavior Terrane
requires of a store. -/
def Bucket.apply (b : Bucket κ ν) : Request κ ν → Answer ν × Bucket κ ν
  | .get key =>
    match b.entries key with
    | some e => (.found e.value e.tag, b)
    | none => (.absent, b)
  | .create key value =>
    match b.entries key with
    | some _ => (.taken, b)
    | none => (.created b.nextTag, b.write key value)
  | .swap key tag value =>
    match b.entries key with
    | some e => if e.tag = tag then (.swapped b.nextTag, b.write key value) else (.mismatch, b)
    | none => (.mismatch, b)
  | .delete key =>
    (.deleted, { b with entries := fun k => if k = key then none else b.entries k })

/-- A store that takes conditional writes and ignores the condition: the
fault the startup probe exists to catch. -/
def Bucket.applyUnconditional (b : Bucket κ ν) : Request κ ν → Answer ν × Bucket κ ν
  | .create key value => (.created b.nextTag, b.write key value)
  | .swap key _ value => (.swapped b.nextTag, b.write key value)
  | request => b.apply request

/-- Every tag in use was issued before `nextTag`. -/
def Bucket.Fresh (b : Bucket κ ν) : Prop :=
  ∀ k e, b.entries k = some e → e.tag < b.nextTag

/-- Requests keep tags fresh. -/
theorem Bucket.Fresh.apply {b : Bucket κ ν} (fresh : b.Fresh) (request : Request κ ν) :
    (b.apply request).2.Fresh := by
  have written : ∀ key value, (b.write key value).Fresh := by
    intro key value k e he
    simp only [Bucket.write] at he ⊢
    split at he
    · cases he
      exact Nat.lt_succ_self _
    · exact Nat.lt_succ_of_lt (fresh k e he)
  cases request with
  | get key => simp only [Bucket.apply]; split <;> exact fresh
  | create key value => simp only [Bucket.apply]; split <;> first | exact fresh | exact written _ _
  | swap key tag value =>
    simp only [Bucket.apply]
    split
    · split <;> first | exact fresh | exact written _ _
    · exact fresh
  | delete key =>
    intro k e he
    simp only [Bucket.apply] at he
    split at he
    · cases he
    · exact fresh k e he

/-- Create-if-absent never replaces an entry: on an existing key it answers
`taken` and changes nothing. -/
theorem create_once {b : Bucket κ ν} {key : κ} {e : Entry ν} (value : ν)
    (existing : b.entries key = some e) : b.apply (.create key value) = (.taken, b) := by
  simp [Bucket.apply, existing]

/-- Of the swaps that hold one tag, at most one succeeds: after a successful
swap, a second swap naming the same tag is refused. This is what makes a
compactor or collector lease takeover exclusive. -/
theorem swap_excludes {b b' : Bucket κ ν} {key : κ} {tag tag' : Nat} {value : ν}
    (fresh : b.Fresh) (first : b.apply (.swap key tag value) = (.swapped tag', b'))
    (again : ν) : b'.apply (.swap key tag again) = (.mismatch, b') := by
  simp only [Bucket.apply] at first
  split at first
  · rename_i e he
    split at first
    · rename_i same
      cases first
      have stale : b.nextTag ≠ tag := fun eq => Nat.lt_irrefl _ (eq ▸ same ▸ fresh key e he)
      simp [Bucket.apply, Bucket.write, stale]
    · cases first
  · cases first

/-- A successful swap preserves the entry's creation time. -/
theorem swap_preserves_created {b b' : Bucket κ ν} {key : κ} {tag tag' : Nat} {value : ν}
    {e : Entry ν} (before : b.entries key = some e)
    (swapped : b.apply (.swap key tag value) = (.swapped tag', b')) :
    ∃ e', b'.entries key = some e' ∧ e'.created = e.created := by
  simp only [Bucket.apply, before] at swapped
  split at swapped
  · cases swapped
    exact ⟨⟨value, b.nextTag, e.created, b.now⟩, by simp [Bucket.write, before], rfl⟩
  · cases swapped

end Apply

/-- The requests a key of each class receives. Every class may be read. -/
def KeyClass.permits : KeyClass → Request κ ν → Bool
  | _, .get _ => true
  | .immutable, .create _ _ => true
  | .immutable, .delete _ => true
  | .swap, .create _ _ => true
  | .swap, .swap _ _ _ => true
  | .tombstone, .create _ _ => true
  | .tombstone, .delete _ => true
  | _, _ => false

section Classes

variable [DecidableEq κ]

/-- A key used as `immutable` or `tombstone` never changes value: while the
key exists its entry is the one first written. A reader may cache a pack or
an index forever. -/
theorem immutable_stable {b : Bucket κ ν} {cls : κ → KeyClass} {request : Request κ ν}
    (allowed : (cls request.key).permits request = true) {key : κ} (notSwap : cls key ≠ .swap)
    {e e' : Entry ν} (before : b.entries key = some e)
    (after : (b.apply request).2.entries key = some e') : e' = e := by
  cases request with
  | get k =>
    simp only [Bucket.apply] at after
    split at after <;> exact Option.some.inj (after.symm.trans before)
  | create k value =>
    simp only [Bucket.apply] at after
    split at after
    · exact Option.some.inj (after.symm.trans before)
    · rename_i isAbsent
      simp only [Bucket.write] at after
      split at after
      · rename_i same
        rw [same, isAbsent] at before
        cases before
      · exact Option.some.inj (after.symm.trans before)
  | swap k tag value =>
    by_cases same : key = k
    · subst same
      cases h : cls key <;> simp_all [KeyClass.permits, Request.key]
    · have untouched : (b.apply (.swap k tag value)).2.entries key = b.entries key := by
        simp only [Bucket.apply]
        split
        · split <;> simp [Bucket.write, same]
        · rfl
      exact Option.some.inj ((untouched ▸ after).symm.trans before)
  | delete k =>
    simp only [Bucket.apply] at after
    split at after
    · cases after
    · exact Option.some.inj (after.symm.trans before)

/-- A `swap` key that exists keeps existing: no permitted request removes a
collector or compactor lease. -/
theorem swap_persists {b : Bucket κ ν} {cls : κ → KeyClass} {request : Request κ ν}
    (allowed : (cls request.key).permits request = true) {key : κ} (isSwap : cls key = .swap)
    (before : (b.entries key).isSome) : ((b.apply request).2.entries key).isSome := by
  cases request with
  | get k => simp only [Bucket.apply]; split <;> exact before
  | create k value =>
    simp only [Bucket.apply]
    split
    · exact before
    · simp only [Bucket.write]; split <;> first | rfl | exact before
  | swap k tag value =>
    simp only [Bucket.apply]
    split
    · split
      · simp only [Bucket.write]; split <;> first | rfl | exact before
      · exact before
    · exact before
  | delete k =>
    by_cases same : key = k
    · subst same
      simp [KeyClass.permits, Request.key, isSwap] at allowed
    · simpa [Bucket.apply, same] using before

end Classes

/-- A LIST answer under a listing lag: it holds every key whose entry was
created at least `lag` ago (matching `Collect.Catalog.Complete`, which checks
`x.created + listLag ≤ now`). Updating an existing key by compare-and-swap
preserves `created`, so active leases never vanish from LIST. It may hold or
omit anything younger. A caller that needs a key it cannot wait for reads the
key directly. -/
def Listing (b : Bucket κ ν) (lag : Nat) (keys : List κ) : Prop :=
  ∀ k e, b.entries k = some e → e.created + lag ≤ b.now → k ∈ keys

/-! ## The startup probe -/

/-- How a store or prefix route is opened. -/
inductive Mode where
  /-- Full conditional read/write/delete access (`get`, `create`, `swap`, `delete`). -/
  | readWrite
  /-- Conditional create-and-swap access (`get`, `create`, `swap`; forbids `delete`),
  suitable for `terrane-compact`, which needs `swap` for leases/`_latest`/`timestamp`
  but is denied `DELETE` by `compactor_never_deletes`. -/
  | createSwap
  /-- Append-only create-if-absent access (`get`, `create`; forbids `swap` and `delete`),
  suitable for writer WAL inboxes `<domain>/wal/<writer_id>/`. -/
  | createOnly
  /-- The store or route is read-only; only `get` / `list` are permitted. -/
  | readOnly
  deriving DecidableEq, Repr

/-- The requests permitted in each mode. -/
def Mode.allows : Mode → Request κ ν → Bool
  | .readWrite, _ => true
  | .createSwap, .delete _ => false
  | .createSwap, _ => true
  | .createOnly, .get _ => true
  | .createOnly, .create _ _ => true
  | .createOnly, _ => false
  | .readOnly, .get _ => true
  | .readOnly, _ => false

section Probe

variable {σ : Type} [DecidableEq ν]

/-- Sends the probe's requests to a store through `run` and compares each
answer with the one the primitives require. `key` is a per-invocation key of
the probe's own (`PROBE/<nonce>`) that nothing else uses; `a` and `b` MUST be
distinct (`a ≠ b`) so that stores using content hashes (such as S3 MD5 ETags)
assign a distinct entity tag across the swap. If `a = b`, the probe fails
immediately without touching the store.

The store passes only if all eleven answers are right:

1. create `key` with `a`: `created t` (if `taken` or any other answer, fail
   immediately and NEVER delete `key`, which may belong to another process);
2. create `key` with `b`: `taken`;
3. get `key`: `found a t`;
4. swap `key` from tag `t + 1` to `b`: `mismatch`;
5. swap `key` from tag `t` to `b`: `swapped u` with `u ≠ t`;
6. swap `key` from tag `t` to `a`: `mismatch`;
7. get `key`: `found b u`;
8. delete `key`: `deleted`;
9. get `key`: `absent`;
10. swap `key` from tag `u` (the pre-delete tag from step 5) to `a` (on the now-absent key): `mismatch`;
11. get `key`: `absent`.

Only when step 1 succeeded in creating `key` does the probe delete `key` at
the end, and it checks both the `DELETE` response, a follow-up `GET`, and a
post-delete conditional `swap` on the absent key using the pre-delete tag `u`
(followed by `GET`) so a store whose deletes silently fail, whose `If-Match`
succeeds on an absent key, or that resurrects deleted keys from a cached
pre-delete ETag never opens in `readWrite` mode. -/
def probe (run : σ → Request κ ν → Answer ν × σ) (s : σ) (key : κ) (a b : ν) : Bool × σ :=
  if a = b then (false, s)
  else
    let (r₁, s) := run s (.create key a)
    match r₁ with
    | .created t =>
      let (r₂, s) := run s (.create key b)
      let (r₃, s) := run s (.get key)
      let (r₄, s) := run s (.swap key (t + 1) b)
      let (r₅, s) := run s (.swap key t b)
      let (r₆, s) := run s (.swap key t a)
      let (r₇, s) := run s (.get key)
      let (r₈, s) := run s (.delete key)
      let (r₉, s) := run s (.get key)
      let deletedTag := match r₅ with | .swapped u => u | _ => t
      let (r₁₀, s) := run s (.swap key deletedTag a)
      let (r₁₁, s) := run s (.get key)
      let passed :=
        match r₅ with
        | .swapped u =>
          u != t && r₂ = .taken && r₃ = .found a t && r₄ = .mismatch && r₆ = .mismatch &&
            r₇ = .found b u && r₈ = .deleted && r₉ = .absent &&
            r₁₀ = .mismatch && r₁₁ = .absent
        | _ => false
      (passed, s)
    | _ => (false, s)

/-- The mode a probe result opens the store in. -/
def openMode (passed : Bool) : Mode :=
  if passed then .readWrite else .readOnly

/-- A store whose `DELETE` fails (does not return `.deleted`) or fails to remove
the probe key (subsequent `GET` does not return `.absent`) fails `probe` and
therefore opens in `.readOnly` mode. -/
theorem probe_rejects_no_delete {σ : Type}
    (run : σ → Request κ ν → Answer ν × σ) (s : σ) (key : κ) (a b : ν)
    (noDel : ∀ st, (run st (.delete key)).1 ≠ .deleted ∨
      (run (run st (.delete key)).2 (.get key)).1 ≠ .absent) :
    (probe run s key a b).1 = false ∧ openMode (probe run s key a b).1 = .readOnly := by
  have hFalse : (probe run s key a b).1 = false := by
    unfold probe
    split
    · rfl
    · dsimp only
      split
      · rename_i t _
        dsimp only
        cases h5 : (run (run (run (run (run s (.create key a)).2 (.create key b)).2 (.get key)).2
            (.swap key (t + 1) b)).2 (.swap key t b)).1 with
        | swapped u =>
          let s7 := (run (run (run (run (run (run (run s (.create key a)).2 (.create key b)).2
            (.get key)).2 (.swap key (t + 1) b)).2 (.swap key t b)).2 (.swap key t a)).2
            (.get key)).2
          rcases noDel s7 with hDel | hGet
          · simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not]
            exact .inl (.inl (.inl (.inr hDel)))
          · simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not]
            exact .inl (.inl (.inr hGet))
        | _ => rfl
      · rfl
  exact ⟨hFalse, by simp [openMode, hFalse]⟩

/-- A store where conditional `swap` (`If-Match`) succeeds on an absent key (or
creates an entry when invoked on an absent key) fails `probe` and therefore
opens in `.readOnly` mode. -/
theorem probe_rejects_swap_on_absent {σ : Type}
    (run : σ → Request κ ν → Answer ν × σ) (s : σ) (key : κ) (a b : ν)
    (badSwap : ∀ st tag val,
      (run st (.get key)).1 = .absent →
      (run (run st (.get key)).2 (.swap key tag val)).1 ≠ .mismatch ∨
      (run (run (run st (.get key)).2 (.swap key tag val)).2 (.get key)).1 ≠ .absent) :
    (probe run s key a b).1 = false ∧ openMode (probe run s key a b).1 = .readOnly := by
  have hFalse : (probe run s key a b).1 = false := by
    unfold probe
    split
    · rfl
    · dsimp only
      split
      · rename_i t _
        dsimp only
        cases h5 : (run (run (run (run (run s (.create key a)).2 (.create key b)).2 (.get key)).2
            (.swap key (t + 1) b)).2 (.swap key t b)).1 with
        | swapped u =>
          let s8 := (run (run (run (run (run (run (run (run s (.create key a)).2
            (.create key b)).2 (.get key)).2 (.swap key (t + 1) b)).2 (.swap key t b)).2
            (.swap key t a)).2 (.get key)).2 (.delete key)).2
          by_cases hAbsent : (run s8 (.get key)).1 = .absent
          · rcases badSwap s8 u a hAbsent with hSwap | hGet
            · simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not]
              exact .inl (.inr hSwap)
            · simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not]
              exact .inr hGet
          · simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not]
            exact .inl (.inl (.inr hAbsent))
        | _ => rfl
      · rfl
  exact ⟨hFalse, by simp [openMode, hFalse]⟩

/-- A store that remembers a deleted key's pre-delete entity tag `u` and lets
`swap key u a` resurrect the deleted key (even if it rejects stale tags like
`t`) fails `probe` and therefore opens in `.readOnly` mode. -/
theorem probe_rejects_resurrect_on_deleted_tag {σ : Type}
    (run : σ → Request κ ν → Answer ν × σ) (s : σ) (key : κ) (a b : ν)
    (resurrects : ∀ st u val,
      (run st (.get key)).1 = .found b u →
      let sDel := (run (run st (.get key)).2 (.delete key)).2
      let sGet := (run sDel (.get key)).2
      (run sGet (.swap key u val)).1 ≠ .mismatch ∨
      (run (run sGet (.swap key u val)).2 (.get key)).1 ≠ .absent) :
    (probe run s key a b).1 = false ∧ openMode (probe run s key a b).1 = .readOnly := by
  have hFalse : (probe run s key a b).1 = false := by
    unfold probe
    split
    · rfl
    · dsimp only
      split
      · rename_i t _
        dsimp only
        cases h5 : (run (run (run (run (run s (.create key a)).2 (.create key b)).2 (.get key)).2
            (.swap key (t + 1) b)).2 (.swap key t b)).1 with
        | swapped u =>
          let s6 := (run (run (run (run (run (run s (.create key a)).2
            (.create key b)).2 (.get key)).2 (.swap key (t + 1) b)).2 (.swap key t b)).2
            (.swap key t a)).2
          by_cases hFound : (run s6 (.get key)).1 = .found b u
          · rcases resurrects s6 u a hFound with hSwap | hGet
            · simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not]
              exact .inl (.inr hSwap)
            · simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not]
              exact .inr hGet
          · simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not]
            exact .inl (.inl (.inl (.inl (.inr hFound))))
        | _ => rfl
      · rfl
  exact ⟨hFalse, by simp [openMode, hFalse]⟩

variable [DecidableEq κ]

/-- A store that implements the primitives passes the probe when `a ≠ b` and
the probe key is unused. -/
theorem probe_faithful (bucket : Bucket κ ν) (key : κ) (a b : ν) (distinct : a ≠ b)
    (unused : bucket.entries key = none) : (probe Bucket.apply bucket key a b).1 = true := by
  simp [probe, distinct, Bucket.apply, Bucket.write, unused]

omit [DecidableEq κ] in
/-- Passing identical values `a = b` fails the probe immediately without
touching the store (preventing identical MD5 ETag false-failures on S3). -/
theorem probe_requires_distinct (run : σ → Request κ ν → Answer ν × σ) (s : σ) (key : κ) (a : ν) :
    probe run s key a a = (false, s) := by
  simp [probe]

/-- When the probe key already exists (`create` returns `taken`), the probe
fails without deleting the key or mutating the bucket. -/
theorem probe_taken_preserves (bucket : Bucket κ ν) (key : κ) (a b : ν) {e : Entry ν}
    (existing : bucket.entries key = some e) :
    probe Bucket.apply bucket key a b = (false, bucket) := by
  by_cases same : a = b
  · simp [probe, same]
  · simp [probe, same, Bucket.apply, existing]

/-- A store that ignores the condition of a conditional write fails the
probe and is opened read-only. -/
theorem probe_rejects_unconditional (bucket : Bucket κ ν) (key : κ) (a b : ν) :
    openMode (probe Bucket.applyUnconditional bucket key a b).1 = .readOnly := by
  by_cases same : a = b
  · simp [probe, openMode, same]
  · simp [probe, openMode, same, Bucket.applyUnconditional, Bucket.apply, Bucket.write]

omit [DecidableEq ν] in
/-- A store opened read-only is never changed: the only request it is sent
leaves the bucket as it was. -/
theorem readOnly_only_reads (bucket : Bucket κ ν) (request : Request κ ν)
    (allowed : Mode.readOnly.allows request = true) : (bucket.apply request).2 = bucket := by
  cases request with
  | get key => simp only [Bucket.apply]; split <;> rfl
  | create _ _ => cases allowed
  | swap _ _ _ => cases allowed
  | delete _ => cases allowed

end Probe

/-! ## Keys -/

/-- Abstract key algebra for a store (`Terrane.Store`). `δ` names disclosure
domains, `π` unique non-reusable pack upload identifiers (`(id, nonce)`), and
`ω` writer identifiers. Concrete object-store paths for the WAL/L1 catalog live
in `Terrane.Format.Keys` (`Key`, `CatalogKey`) and `Terrane.Wal.Keys` (`WalKey`). -/
inductive Key (δ π ω : Type) where
  /-- The store descriptor: store identifier and format. -/
  | store
  /-- A per-invocation startup probe key (`PROBE/<nonce>`). Absent except
  while that probe runs. -/
  | probe (nonce : Bytes)
  /-- A pack. -/
  | pack (domain : δ) (id : π)
  /-- A pack's index. -/
  | index (domain : δ) (id : π)
  /-- A writer-scoped immutable WAL segment (`<domain>/wal/<writer>/<seq>.wal`). -/
  | wal (domain : δ) (writer : ω) (seq : Nat)
  /-- An immutable L1 catalog manifest (`<domain>/manifests/<epoch>/<seq>.manifest`). -/
  | manifest (domain : δ) (epoch : Nat) (seq : Nat)
  /-- The collector's lease. -/
  | lease
  /-- A domain's compactor lease. -/
  | compactLease (domain : δ)
  /-- A pack's tombstone. -/
  | trash (domain : δ) (id : π)
  deriving DecidableEq, Repr

/-- The class of each key. `PROBE/<nonce>` has none: the probe sends it every
kind of request, and nothing else sends it any. -/
def Key.cls {δ π ω : Type} : Key δ π ω → Option KeyClass
  | .store | .pack _ _ | .index _ _ | .wal _ _ _ | .manifest _ _ _ => some .immutable
  | .lease | .compactLease _ => some .swap
  | .trash _ _ => some .tombstone
  | .probe _ => none

/-- The startup probe of a store, run on a per-invocation `PROBE/<nonce>` key
so concurrent startups never collide. -/
def probeStore {δ π ρ σ : Type} [DecidableEq ν]
    (run : σ → Request (Key δ π ρ) ν → Answer ν × σ) (s : σ) (nonce : Bytes) (a b : ν) :
    Bool × σ :=
  probe run s (.probe nonce) a b

/-- A probe of a store that implements the primitives leaves every key in the
bucket as it found it — whether `PROBE/<nonce>` was absent (created and
cleaned up) or already occupied (refused without deleting). It can run at
every startup, beside concurrent startups, writers, and the collector. -/
theorem probeStore_clean {δ π ρ : Type} [DecidableEq δ] [DecidableEq π] [DecidableEq ρ]
    [DecidableEq ν] (bucket : Bucket (Key δ π ρ) ν) (nonce : Bytes) (a b : ν)
    (key : Key δ π ρ) :
    (probeStore Bucket.apply bucket nonce a b).2.entries key = bucket.entries key := by
  by_cases eq : a = b
  · simp [probeStore, probe, eq]
  · cases existing : bucket.entries (.probe nonce) with
    | some e =>
      simp [probeStore, probe_taken_preserves bucket (.probe nonce) a b existing]
    | none =>
      by_cases same : key = .probe nonce
      · subst same
        simp [probeStore, probe, eq, Bucket.apply, Bucket.write, existing]
      · simp [probeStore, probe, eq, Bucket.apply, Bucket.write, existing, same]

/-! ## Packs -/

/-- A pack as its index describes it. A pack's identifier is the digest of
its bytes, so two packs with one identifier hold the same objects and
uploading a pack again changes nothing. -/
structure Pack (ι α : Type) where
  /-- The pack's identifier. -/
  id : ι
  /-- The objects whose bodies the pack holds. -/
  members : List α
  /-- The store's birth time for the pack: `max(pack.mtime, idx.mtime)`, the
  later of the `.pack` and `.idx` modification times so a pack is never
  tombstoned before `grace` has elapsed since it became resolvable. -/
  born : Nat
  /-- The store's modification time of the pack's tombstone, when it has one. -/
  tombstone : Option Nat
  deriving DecidableEq, Repr

/-- Some existing pack holds the object, so its body can be read. A tombstone
does not hide a pack from a reader. -/
def Readable (packs : List (Pack ι α)) (o : α) : Prop :=
  ∃ p ∈ packs, o ∈ p.members

/-- Some existing pack without a tombstone holds the object. This is the
answer of `has`, and the only ground on which a writer may skip an upload. -/
def Resolvable (packs : List (Pack ι α)) (o : α) : Prop :=
  ∃ p ∈ packs, p.tombstone = none ∧ o ∈ p.members

/-- `Readable` is decided by looking through the packs. -/
instance [DecidableEq α] (packs : List (Pack ι α)) (o : α) : Decidable (Readable packs o) := by
  unfold Readable; infer_instance

/-- `Resolvable` is decided by looking through the packs. -/
instance [DecidableEq α] (packs : List (Pack ι α)) (o : α) : Decidable (Resolvable packs o) := by
  unfold Resolvable; infer_instance

/-- What `has` reports can be read. -/
theorem Resolvable.readable {packs : List (Pack ι α)} {o : α} (h : Resolvable packs o) :
    Readable packs o :=
  let ⟨p, hp, _, ho⟩ := h
  ⟨p, hp, ho⟩

/-- With no tombstones in the store, everything readable is resolvable. -/
theorem Readable.resolvable {packs : List (Pack ι α)} {o : α} (h : Readable packs o)
    (clean : ∀ p ∈ packs, p.tombstone = none) : Resolvable packs o :=
  let ⟨p, hp, ho⟩ := h
  ⟨p, hp, clean p hp, ho⟩

/-- Adding packs keeps everything resolvable. -/
theorem Resolvable.mono {packs packs' : List (Pack ι α)} {o : α}
    (sub : ∀ p ∈ packs, p ∈ packs') (h : Resolvable packs o) : Resolvable packs' o :=
  let ⟨p, hp, live, ho⟩ := h
  ⟨p, sub p hp, live, ho⟩

/-- The objects `has` answers for, in pack order. -/
def resolvableSet (packs : List (Pack ι α)) : List α :=
  (packs.filter fun p => p.tombstone.isNone).flatMap Pack.members

/-- `resolvableSet` lists exactly the resolvable objects. -/
theorem mem_resolvableSet {packs : List (Pack ι α)} {o : α} :
    o ∈ resolvableSet packs ↔ Resolvable packs o := by
  simp only [resolvableSet, List.mem_flatMap, List.mem_filter, Resolvable, Option.isNone_iff_eq_none]
  constructor
  · rintro ⟨p, ⟨hp, live⟩, ho⟩
    exact ⟨p, hp, live, ho⟩
  · rintro ⟨p, hp, live, ho⟩
    exact ⟨p, ⟨hp, live⟩, ho⟩

/-! ## The content store -/

/-- The bytes of an answer if they have the identifier asked for, else
nothing. Every reader applies this to every body, whoever served it. -/
def verified (hash : Hash) (kind : Kind) (id : Digest) (answer : Option Bytes) : Option Bytes :=
  answer.filter fun bytes => decide (hash kind bytes = id)

/-- An answer verifies as `bytes` exactly when it is `bytes` and `bytes` has
the identifier. -/
theorem verified_eq_some {hash : Hash} {kind : Kind} {id : Digest} {answer : Option Bytes}
    {bytes : Bytes} :
    verified hash kind id answer = some bytes ↔ answer = some bytes ∧ hash kind bytes = id := by
  cases answer with
  | none => simp [verified]
  | some b =>
    by_cases h : hash kind b = id
    · simp only [verified, Option.filter, h, decide_true, ite_true, Option.some.injEq]
      constructor
      · rintro rfl; exact ⟨rfl, h⟩
      · exact fun same => same.1
    · simp only [verified, Option.filter, h, decide_false, Option.some.injEq]
      constructor
      · intro contra; cases contra
      · rintro ⟨rfl, same⟩; exact absurd same h

/-- No answer verifies. -/
theorem verified_none (hash : Hash) (kind : Kind) (id : Digest) :
    verified hash kind id none = none := rfl

/-- An answer verifies exactly when its bytes have the identifier. -/
theorem verified_some (hash : Hash) (kind : Kind) (id : Digest) (bytes : Bytes) :
    verified hash kind id (some bytes) = if hash kind bytes = id then some bytes else none := by
  simp [verified, Option.filter]

/-- A content store: the packs, and the bytes a body read returns. The bytes
are whatever the bucket hands back; nothing trusts them unverified. -/
structure Content (ι : Type) where
  /-- The packs and what each holds. -/
  packs : List (Pack ι Digest)
  /-- The body the bucket returns for an object. -/
  body : Digest → Option Bytes

namespace Content

/-- Whether the store resolves an object: the answer to `has`. -/
def has (c : Content ι) (id : Digest) : Bool :=
  decide (Resolvable c.packs id)

/-- Reads an object. The object must be readable and its bytes must have the
identifier asked for. -/
def get (hash : Hash) (c : Content ι) (kind : Kind) (id : Digest) : Option Bytes :=
  if Readable c.packs id then verified hash kind id (c.body id) else none

/-- Stores bytes as `kind`. If the store already resolves the object nothing
is written; otherwise the body goes into a new pack `pack` at time `now`. -/
def put (hash : Hash) (c : Content ι) (pack : ι) (now : Nat) (kind : Kind) (bytes : Bytes) :
    Content ι :=
  if c.has (hash kind bytes) then c
  else
    { packs := c.packs ++ [⟨pack, [hash kind bytes], now, none⟩]
      body := fun id => if id = hash kind bytes then some bytes else c.body id }

/-- `has` answers resolvability. -/
theorem has_iff {c : Content ι} {id : Digest} : c.has id = true ↔ Resolvable c.packs id := by
  simp [has]

/-- After a put the store resolves the object. -/
theorem put_has (hash : Hash) (c : Content ι) (pack : ι) (now : Nat) (kind : Kind)
    (bytes : Bytes) : (put hash c pack now kind bytes).has (hash kind bytes) = true := by
  unfold put
  split
  · assumption
  · exact has_iff.mpr ⟨_, List.mem_append_right _ (List.mem_singleton.mpr rfl), rfl,
      List.mem_singleton.mpr rfl⟩

/-- Storing the same bytes again changes nothing, whatever pack name and time
the second attempt carries. A writer may retry any put. -/
theorem put_idempotent (hash : Hash) (c : Content ι) (pack pack' : ι) (now now' : Nat)
    (kind : Kind) (bytes : Bytes) :
    put hash (put hash c pack now kind bytes) pack' now' kind bytes =
      put hash c pack now kind bytes := by
  have resolved := put_has hash c pack now kind bytes
  generalize put hash c pack now kind bytes = c' at resolved ⊢
  simp [put, resolved]

/-- A read returns only bytes whose digest is the identifier asked for. -/
theorem get_verified {hash : Hash} {c : Content ι} {kind : Kind} {id : Digest} {bytes : Bytes}
    (h : get hash c kind id = some bytes) : hash kind bytes = id := by
  unfold get at h
  split at h
  · exact (verified_eq_some.mp h).2
  · cases h

/-- A read of an object's identifier returns nothing or exactly the object's
bytes, whatever the bucket holds. -/
theorem get_exact {hash : Hash} (free : CollisionFree hash) {c : Content ι} {kind : Kind}
    {bytes found : Bytes} (h : get hash c kind (hash kind bytes) = some found) : found = bytes :=
  (free _ _ _ _ (get_verified h)).2

/-- Bytes stored into a store that did not resolve them read back. -/
theorem get_put (hash : Hash) (c : Content ι) (pack : ι) (now : Nat) (kind : Kind) (bytes : Bytes)
    (absent : c.has (hash kind bytes) = false) :
    get hash (put hash c pack now kind bytes) kind (hash kind bytes) = some bytes := by
  have readable : Readable (c.packs ++ [⟨pack, [hash kind bytes], now, none⟩]) (hash kind bytes) :=
    ⟨_, List.mem_append_right _ (List.mem_singleton.mpr rfl), List.mem_singleton.mpr rfl⟩
  simp [put, absent, get, readable, verified, Option.filter]

end Content

/-! ## A transparent digest -/

/-- A digest that is its own input: one byte for the kind, then the bytes.
It is not a hash anyone would deploy. It shows that `CollisionFree` can be
met, and the reference vectors for tiers use it so that their identifiers
can be read by eye. -/
def plain : Hash := fun kind bytes =>
  let tag : UInt8 :=
    match kind with
    | .chunk => 0
    | .manifest => 1
    | .node => 2
    | .commit => 3
    | .pack => 4
    | .token => 5
  ⟨tag :: bytes⟩

/-- The transparent digest has no collisions, so the theorems that assume
`CollisionFree` are not vacuous. -/
theorem plain_collisionFree : CollisionFree plain := by
  intro k₁ k₂ b₁ b₂ h
  cases k₁ <;> cases k₂ <;> simp_all [plain]

/-! ## Prefix-routed storage (`ScopedStore`) -/

/-- Whether `pre` is a byte prefix of `key`. -/
def bytesPrefix : Bytes → Bytes → Bool
  | [], _ => true
  | _ :: _, [] => false
  | a :: as, b :: bs => decide (a = b) && bytesPrefix as bs

/-- `bytesPrefix pre key = true` iff `key` begins with `pre`. -/
theorem bytesPrefix_iff : ∀ (pre key : Bytes),
    bytesPrefix pre key = true ↔ ∃ rest, key = pre ++ rest
  | [], key => by simp [bytesPrefix]
  | _ :: _, [] => by simp [bytesPrefix]
  | a :: as, b :: bs => by
    simp only [bytesPrefix, Bool.and_eq_true, decide_eq_true_eq, bytesPrefix_iff]
    constructor
    · rintro ⟨rfl, rest, rfl⟩
      exact ⟨rest, rfl⟩
    · rintro ⟨rest, h⟩
      cases h
      exact ⟨rfl, rest, rfl⟩

/-- Every byte list is a prefix of itself followed by any suffix. -/
theorem bytesPrefix_append (pre rest : Bytes) : bytesPrefix pre (pre ++ rest) = true :=
  (bytesPrefix_iff pre (pre ++ rest)).mpr ⟨rest, rfl⟩

/-- Prefix matching is transitive. -/
theorem bytesPrefix_trans {a b c : Bytes} (ab : bytesPrefix a b = true)
    (bc : bytesPrefix b c = true) : bytesPrefix a c = true := by
  obtain ⟨r₁, rfl⟩ := (bytesPrefix_iff a b).mp ab
  obtain ⟨r₂, rfl⟩ := (bytesPrefix_iff (a ++ r₁) c).mp bc
  exact (bytesPrefix_iff a _).mpr ⟨r₁ ++ r₂, by simp [List.append_assoc]⟩

/-- One prefix route mapping a key prefix to a credential handle, an underlying
physical bucket identifier, and a permission mode. Separating `cred` from
`bucket` lets multiple prefix-scoped credentials (for example, Cloudflare R2
RO bucket credentials on `""` and create-only/RW writer credentials on
`<domain>/wal/<writer_id>/`, or GCS CAB / S3 STS multi-rule policies) share
one physical `Bucket`, while distinct `bucket` IDs model multi-bucket stores. -/
structure Route (credId bucketId : Type) where
  /-- Key prefix matched by this route (empty `[]` for bucket root, or ending
  with `/` `0x2F` so prefix boundaries never split path components). -/
  prefix_ : Bytes
  /-- Credential handle used to authenticate requests matching `prefix_`. -/
  cred : credId
  /-- Physical bucket identifier addressed by this route. -/
  bucket : bucketId
  /-- Whether this credential permits `readWrite`, `createSwap`, `createOnly`, or `readOnly`. -/
  mode : Mode
  deriving DecidableEq, Repr

/-- Splits bytes at every `/` (`0x2F`), preserving empty components so leading `/`,
trailing `/`, and `//` are never silently collapsed. -/
def splitSlash : Bytes → List Bytes
  | [] => [[]]
  | b :: rest =>
    if b = 0x2F then [] :: splitSlash rest
    else
      match splitSlash rest with
      | [] => [[b]]
      | first :: others => (b :: first) :: others

/-- Whether a route prefix respects clean `/` directory boundaries: either `""`
(bucket root) or a trailing-`/` prefix whose `/`-separated components are all
valid UTF-8 protocol names (`validUtf8Name`, rejecting leading `/`, `//`, `.`,
`..`, NUL, control characters, and invalid UTF-8). -/
def Route.boundaryValid {credId bucketId : Type} (r : Route credId bucketId) : Bool :=
  r.prefix_.isEmpty ||
    (r.prefix_.getLast? == some 0x2F &&
      (splitSlash r.prefix_.dropLast).all validUtf8Name)

/-- Well-formedness of a routing table: every route respects `/` boundaries
and no two routes declare the same prefix. -/
def RoutesWellFormed {credId bucketId : Type} (routes : List (Route credId bucketId)) : Prop :=
  (∀ r ∈ routes, r.boundaryValid = true) ∧ (routes.map Route.prefix_).Nodup

/-- Longest-prefix selector among matching routes; ties keep the earlier route
deterministically. -/
def pickLongest {credId bucketId : Type} (key : Bytes) :
    Option (Route credId bucketId) → List (Route credId bucketId) →
      Option (Route credId bucketId)
  | best, [] => best
  | best, r :: rs =>
    let next :=
      if bytesPrefix r.prefix_ key then
        match best with
        | none => some r
        | some b => if b.prefix_.length < r.prefix_.length then some r else some b
      else best
    pickLongest key next rs

/-- Longest-prefix route match for `key`. -/
def matchRoute {credId bucketId : Type} (routes : List (Route credId bucketId)) (key : Bytes) :
    Option (Route credId bucketId) :=
  pickLongest key none routes

private theorem pickLongest_inv {credId bucketId : Type} (key : Bytes)
    (best : Option (Route credId bucketId)) (routes : List (Route credId bucketId))
    (bestOk : ∀ b, best = some b → bytesPrefix b.prefix_ key = true) :
    ∀ r, pickLongest key best routes = some r →
      (best = some r ∨ r ∈ routes) ∧
      bytesPrefix r.prefix_ key = true ∧
      (∀ b, best = some b → b.prefix_.length ≤ r.prefix_.length) ∧
      (∀ r' ∈ routes, bytesPrefix r'.prefix_ key = true → r'.prefix_.length ≤ r.prefix_.length) := by
  induction routes generalizing best with
  | nil =>
    intro r hr
    simp only [pickLongest] at hr
    refine ⟨.inl hr, bestOk r hr, fun b hb => by rw [hb] at hr; cases hr; exact Nat.le_refl _,
      fun r' hr' => by cases hr'⟩
  | cons hd tl ih =>
    intro r hr
    simp only [pickLongest] at hr
    by_cases hmatch : bytesPrefix hd.prefix_ key = true
    · simp only [hmatch, ite_true] at hr
      cases best with
      | none =>
        have h := ih (some hd) (fun b hb => by cases hb; exact hmatch) r hr
        refine ⟨?_, h.2.1, (fun _ hb => by cases hb), fun r' hr' hpre => ?_⟩
        · rcases h.1 with hEq | hMem
          · cases hEq; exact .inr List.mem_cons_self
          · exact .inr (List.mem_cons_of_mem _ hMem)
        · rcases List.mem_cons.mp hr' with rfl | htl
          · exact h.2.2.1 r' rfl
          · exact h.2.2.2 r' htl hpre
      | some b =>
        by_cases hlt : b.prefix_.length < hd.prefix_.length
        · simp only [hlt, ite_true] at hr
          have h := ih (some hd) (fun x hx => by cases hx; exact hmatch) r hr
          refine ⟨?_, h.2.1, fun b' hb' => ?_, fun r' hr' hpre => ?_⟩
          · rcases h.1 with hEq | hMem
            · cases hEq; exact .inr List.mem_cons_self
            · exact .inr (List.mem_cons_of_mem _ hMem)
          · cases hb'
            exact Nat.le_trans (Nat.le_of_lt hlt) (h.2.2.1 hd rfl)
          · rcases List.mem_cons.mp hr' with rfl | htl
            · exact h.2.2.1 r' rfl
            · exact h.2.2.2 r' htl hpre
        · simp only [hlt, ite_false] at hr
          have h := ih (some b) bestOk r hr
          refine ⟨?_, h.2.1, h.2.2.1, fun r' hr' hpre => ?_⟩
          · rcases h.1 with hEq | hMem
            · exact .inl hEq
            · exact .inr (List.mem_cons_of_mem _ hMem)
          · rcases List.mem_cons.mp hr' with rfl | htl
            · exact Nat.le_trans (Nat.not_lt.mp hlt) (h.2.2.1 b rfl)
            · exact h.2.2.2 r' htl hpre
    · simp only [hmatch] at hr
      have h := ih best bestOk r hr
      refine ⟨?_, h.2.1, h.2.2.1, fun r' hr' hpre => ?_⟩
      · rcases h.1 with hEq | hMem
        · exact .inl hEq
        · exact .inr (List.mem_cons_of_mem _ hMem)
      · rcases List.mem_cons.mp hr' with rfl | htl
        · exact absurd hpre hmatch
        · exact h.2.2.2 r' htl hpre

/-- Any route returned by `matchRoute` belongs to `routes`, matches `key`, and
has prefix length at least as long as every other matching route. -/
theorem matchRoute_longest {credId bucketId : Type} {routes : List (Route credId bucketId)}
    {key : Bytes} {r : Route credId bucketId} (matched : matchRoute routes key = some r) :
    r ∈ routes ∧ bytesPrefix r.prefix_ key = true ∧
      ∀ r' ∈ routes, bytesPrefix r'.prefix_ key = true → r'.prefix_.length ≤ r.prefix_.length := by
  have h := pickLongest_inv key none routes (fun _ hb => by cases hb) r matched
  refine ⟨?_, h.2.1, h.2.2.2⟩
  rcases h.1 with hNone | hMem
  · cases hNone
  · exact hMem

/-- An abstract object store routing each key by longest prefix to a credential
handle and an underlying physical bucket (`backend`). Multiple routes may target
the same `bucketId` with different credentials and `Mode`s. -/
structure ScopedStore (credId bucketId ν : Type) where
  /-- Prefix routes mapping key prefixes to `(cred, bucket, mode)`. -/
  routes : List (Route credId bucketId)
  /-- Underlying physical bucket state per `bucketId`. -/
  backend : bucketId → Bucket Bytes ν

namespace ScopedStore

variable {credId bucketId ν : Type}

/-- Applies a request through longest-prefix routing while enforcing the
matched route's `Mode` (`readWrite`, `createSwap`, `createOnly`, or `readOnly`)
on the route's physical bucket. Returns `none` (leaving every bucket unchanged)
when no route matches or the matched credential forbids the request. -/
def applyWith [DecidableEq bucketId] (applyBucket : Bucket Bytes ν → Request Bytes ν → Answer ν × Bucket Bytes ν)
    (store : ScopedStore credId bucketId ν) (req : Request Bytes ν) :
    Option (Answer ν) × ScopedStore credId bucketId ν :=
  match matchRoute store.routes req.key with
  | none => (none, store)
  | some route =>
    if route.mode.allows req then
      let (ans, next) := applyBucket (store.backend route.bucket) req
      (some ans,
        { store with backend := fun b => if b = route.bucket then next else store.backend b })
    else
      (none, store)

/-- Standard faithful conditional-write `ScopedStore.apply`. -/
def apply [DecidableEq bucketId] (store : ScopedStore credId bucketId ν) (req : Request Bytes ν) :
    Option (Answer ν) × ScopedStore credId bucketId ν :=
  applyWith Bucket.apply store req

/-- Prefix-scoped LIST answer (`Listing` under listing lag `lag`): every key
starting with `prefix_` whose entry in the matched route's physical bucket is
at least `lag` seconds old appears in `keys`. -/
def PrefixListing (store : ScopedStore credId bucketId ν) (prefix_ : Bytes)
    (lag : Nat) (keys : List Bytes) : Prop :=
  ∀ k route e,
    bytesPrefix prefix_ k = true →
    matchRoute store.routes k = some route →
    (store.backend route.bucket).entries k = some e →
    e.created + lag ≤ (store.backend route.bucket).now →
    k ∈ keys

/-- A key routed to a read-only credential rejects every non-GET request
without mutating any physical bucket. -/
theorem readOnly_unchanged [DecidableEq bucketId] (store : ScopedStore credId bucketId ν)
    {req : Request Bytes ν} {route : Route credId bucketId}
    (matched : matchRoute store.routes req.key = some route) (ro : route.mode = .readOnly)
    (notGet : Mode.readOnly.allows req = false) :
    store.apply req = (none, store) := by
  simp [apply, applyWith, matched, ro, notGet]

/-- A key routed to a `createOnly` credential rejects `swap` and `delete`
without mutating any physical bucket. -/
theorem createOnly_no_swap_or_delete [DecidableEq bucketId] (store : ScopedStore credId bucketId ν)
    {req : Request Bytes ν} {route : Route credId bucketId}
    (matched : matchRoute store.routes req.key = some route) (co : route.mode = .createOnly)
    (forbidden : Mode.createOnly.allows req = false) :
    store.apply req = (none, store) := by
  simp [apply, applyWith, matched, co, forbidden]

/-- Shared-bucket visibility: when two routes (for example, a read-only bucket
route and a create-only writer route) point to the same physical `bucketId`, a
create written through the writer route is immediately visible to a GET through
the read-only route. -/
theorem shared_bucket_read_after_write [DecidableEq bucketId]
    (store : ScopedStore credId bucketId ν) {key : Bytes} {val : ν}
    {wRoute rRoute : Route credId bucketId}
    (hW : matchRoute store.routes key = some wRoute)
    (hWritable : wRoute.mode = .readWrite ∨ wRoute.mode = .createSwap ∨ wRoute.mode = .createOnly)
    (hVacant : (store.backend wRoute.bucket).entries key = none)
    (hSameBucket : rRoute.bucket = wRoute.bucket) :
    let (_, store') := store.apply (.create key val)
    (store'.backend rRoute.bucket).entries key =
      some ⟨val, (store.backend wRoute.bucket).nextTag,
        (store.backend wRoute.bucket).now, (store.backend wRoute.bucket).now⟩ := by
  rcases hWritable with hMode | hMode | hMode <;>
    simp [apply, applyWith, Request.key, hW, hMode, Mode.allows, Bucket.apply, Bucket.write,
      hVacant, hSameBucket]

/-- Writer confinement: if every non-`readOnly` route in `store` lies under
prefix `confinedPrefix`, then no request targeting a key outside
`confinedPrefix` can ever mutate any physical bucket. -/
theorem confined [DecidableEq bucketId] (store : ScopedStore credId bucketId ν)
    (confinedPrefix : Bytes)
    (writableConfined : ∀ r ∈ store.routes, r.mode ≠ .readOnly →
      bytesPrefix confinedPrefix r.prefix_ = true)
    {req : Request Bytes ν} (outside : bytesPrefix confinedPrefix req.key = false) :
    (store.apply req).2 = store := by
  unfold apply applyWith
  cases hm : matchRoute store.routes req.key with
  | none => rfl
  | some route =>
    have ⟨hMem, hPre, _⟩ := matchRoute_longest hm
    cases hMode : route.mode with
    | readWrite =>
      have hConf := writableConfined route hMem (by rw [hMode]; decide)
      have hIn := bytesPrefix_trans hConf hPre
      rw [outside] at hIn
      cases hIn
    | createSwap =>
      have hConf := writableConfined route hMem (by rw [hMode]; decide)
      have hIn := bytesPrefix_trans hConf hPre
      rw [outside] at hIn
      cases hIn
    | createOnly =>
      have hConf := writableConfined route hMem (by rw [hMode]; decide)
      have hIn := bytesPrefix_trans hConf hPre
      rw [outside] at hIn
      cases hIn
    | readOnly =>
      cases req with
      | get k =>
        have hSame : ((store.backend route.bucket).apply (.get k)).2 = store.backend route.bucket :=
          readOnly_only_reads (store.backend route.bucket) (.get k) rfl
        cases store with
        | mk routes backend =>
          simp only [hMode, Mode.allows, ite_true, hSame]
          congr
          funext b
          split <;> simp_all
      | create _ _ => simp [hMode, Mode.allows]
      | swap _ _ _ => simp [hMode, Mode.allows]
      | delete _ => simp [hMode, Mode.allows]

/-- Whether a byte is a lowercase hexadecimal ASCII digit (`0-9` or `a-f`). -/
def isLowerHexByte (b : UInt8) : Bool :=
  (0x30 ≤ b && b ≤ 0x39) || (0x61 ≤ b && b ≤ 0x66)

/-- Whether a probe hex nonce is exactly 32 lowercase hexadecimal characters
(the canonical encoding of a 16-byte nonce). -/
def hexNonceValid (hexNonce : Bytes) : Bool :=
  hexNonce.length == 32 && hexNonce.all isLowerHexByte

/-- Whether a writer name is a valid non-wildcard UTF-8 protocol name
(`validUtf8Name`, neither `*` nor `**`). Reuses `Terrane.validWriterName`. -/
abbrev probeWriterNameValid : Bytes → Bool := Terrane.validWriterName

/-- Whether `prefix_` is a permitted startup probe prefix: `""` (bucket root
`PROBE/<hex-nonce>`), a domain-scoped compactor prefix `<domain>/` (`public/`
or `private/<domName>/` with `Domains.Domain.valid`), or a canonical writer WAL
inbox prefix `<domain>/wal/<writer>/` (`public/wal/<writer>/` or
`private/<domName>/wal/<writer>/` with `Domains.Domain.valid` and
`probeWriterNameValid`). Forbids arbitrary prefixes such as `public/manifests/`
or `public/catalog/` where `<prefix_>PROBE/<hex>` could overlap non-probe areas,
as well as traversal prefixes like `../`. -/
def probePrefixValid (prefix_ : Bytes) : Bool :=
  prefix_.isEmpty ||
    (prefix_.getLast? == some 0x2F &&
      match splitSlash prefix_.dropLast with
      | [d] =>
        d == [0x70, 0x75, 0x62, 0x6C, 0x69, 0x63]
      | [p, domName] =>
        p == [0x70, 0x72, 0x69, 0x76, 0x61, 0x74, 0x65] &&
          (Domains.Domain.private domName).valid
      | [d, area, writer] =>
        d == [0x70, 0x75, 0x62, 0x6C, 0x69, 0x63] &&
          area == [0x77, 0x61, 0x6C] &&
          probeWriterNameValid writer
      | [p, domName, area, writer] =>
        p == [0x70, 0x72, 0x69, 0x76, 0x61, 0x74, 0x65] &&
          (Domains.Domain.private domName).valid &&
          area == [0x77, 0x61, 0x6C] &&
          probeWriterNameValid writer
      | _ => false)

/-- Prefix-scoped startup probe key `<prefix_>PROBE/<hex-nonce>`, aligned with
`Format.Keys.scopedProbe`. When `prefix_` is `""`, a compactor domain prefix
`<domain>/`, or a writer's WAL inbox `<domain>/wal/<writer_id>/` (all accepted
by `probePrefixValid`), the startup probe never collides with any non-probe key
in the store. -/
def prefixProbeKey (prefix_ hexNonce : Bytes) : Bytes :=
  prefix_ ++ [0x50, 0x52, 0x4F, 0x42, 0x45, 0x2F] ++ hexNonce

/-- Create-only conditional-write probe for `Mode.createOnly` prefixes: tests
`create a = created t`, `create b = taken`, and `get = found a t` without
requiring `swap` or `delete` permissions (catching unconditional stores that
silently overwrite on `If-None-Match: *`). -/
def probeCreateOnly {σ : Type} [DecidableEq ν] (run : σ → Request Bytes ν → Answer ν × σ)
    (s : σ) (key : Bytes) (a b : ν) : Bool × σ :=
  if a = b then (false, s)
  else
    let (r₁, s) := run s (.create key a)
    match r₁ with
    | .created t =>
      let (r₂, s) := run s (.create key b)
      let (r₃, s) := run s (.get key)
      (r₂ = .taken && r₃ = .found a t, s)
    | _ => (false, s)

/-- 9-step create-and-swap conditional-write probe for `Mode.createSwap`
prefixes (such as `terrane-compact`, which requires `swap` for leases,
`_latest`, and `timestamp.cbor` while `compactor_never_deletes` denies
`s3:DeleteObject`). Runs absent-key swap verification followed by steps 1–7 of
`probe`:
1. `swap key 0 b` (on absent key) -> `mismatch`
2. `get key` -> `absent`
3. `create key a` -> `created t`
4. `create key b` -> `taken`
5. `get key` -> `found a t`
6. `swap key (t + 1) b` -> `mismatch`
7. `swap key t b` -> `swapped u` (`u ≠ t`)
8. `swap key t a` -> `mismatch`
9. `get key` -> `found b u`
Never issues `DELETE`, leaving `<domain>/PROBE/<nonce>` for `terrane-gc`
just like `probeCreateOnly`. -/
def probeCreateSwap {σ : Type} [DecidableEq ν] (run : σ → Request Bytes ν → Answer ν × σ)
    (s : σ) (key : Bytes) (a b : ν) : Bool × σ :=
  if a = b then (false, s)
  else
    let (r₀, s) := run s (.swap key 0 b)
    let (r₀', s) := run s (.get key)
    let (r₁, s) := run s (.create key a)
    match r₁ with
    | .created t =>
      let (r₂, s) := run s (.create key b)
      let (r₃, s) := run s (.get key)
      let (r₄, s) := run s (.swap key (t + 1) b)
      let (r₅, s) := run s (.swap key t b)
      let (r₆, s) := run s (.swap key t a)
      let (r₇, s) := run s (.get key)
      let passed :=
        match r₅ with
        | .swapped u =>
          r₀ = .mismatch && r₀' = .absent &&
            u != t && r₂ = .taken && r₃ = .found a t && r₄ = .mismatch &&
            r₆ = .mismatch && r₇ = .found b u
        | _ => false
      (passed, s)
    | _ => (false, s)

/-- `probeCreateSwap` NEVER issues a `.delete` request: any two runners that
agree on every non-`.delete` request produce identical results and states. -/
theorem probeCreateSwap_no_delete {σ : Type} [DecidableEq ν]
    (run₁ run₂ : σ → Request Bytes ν → Answer ν × σ) (s : σ) (key : Bytes) (a b : ν)
    (hAgree : ∀ st req, (∀ k, req ≠ .delete k) → run₁ st req = run₂ st req) :
    probeCreateSwap run₁ s key a b = probeCreateSwap run₂ s key a b := by
  unfold probeCreateSwap
  by_cases hEq : a = b
  · simp [hEq]
  · simp only [hEq, ite_false]
    rw [hAgree s (.swap key 0 b) (by intro _ h; cases h)]
    rw [hAgree _ (.get key) (by intro _ h; cases h)]
    rw [hAgree _ (.create key a) (by intro _ h; cases h)]
    cases hR1 : (run₂ (run₂ (run₂ s (.swap key 0 b)).2 (.get key)).2 (.create key a)).1 with
    | created t =>
      dsimp only
      rw [hAgree _ (.create key b) (by intro _ h; cases h)]
      rw [hAgree _ (.get key) (by intro _ h; cases h)]
      rw [hAgree _ (.swap key (t + 1) b) (by intro _ h; cases h)]
      rw [hAgree _ (.swap key t b) (by intro _ h; cases h)]
      rw [hAgree _ (.swap key t a) (by intro _ h; cases h)]
      rw [hAgree _ (.get key) (by intro _ h; cases h)]
    | _ => rfl

/-- A store where `swap` fails (never returns `.swapped _`) ALWAYS fails
`probeCreateSwap`. -/
theorem probeCreateSwap_rejects_no_swap {σ : Type} [DecidableEq ν]
    (run : σ → Request Bytes ν → Answer ν × σ) (s : σ) (key : Bytes) (a b : ν)
    (hNoSwap : ∀ st tag val u, (run st (.swap key tag val)).1 ≠ .swapped u) :
    (probeCreateSwap run s key a b).1 = false := by
  unfold probeCreateSwap
  split
  · rfl
  · dsimp only
    split
    · rename_i t _
      dsimp only
      cases h5 : (run (run (run (run (run (run (run s (.swap key 0 b)).2 (.get key)).2
          (.create key a)).2 (.create key b)).2 (.get key)).2
          (.swap key (t + 1) b)).2 (.swap key t b)).1 with
      | swapped u => exact absurd h5 (hNoSwap _ t b u)
      | _ => rfl
    · rfl

/-- Runs the conditional-write startup probe under `prefix_` using `applyBucket`.
Refuses invalid prefixes (`probePrefixValid`), malformed nonces
(`hexNonceValid`), and routing tables where the probe key
`<prefix_>PROBE/<nonce>` does not match the exact same route as `prefix_`
itself (preventing a narrower `PROBE/` sub-route from spoofing a `readOnly` or
differently-routed prefix). On a `readWrite` route runs the full 11-step probe
(including `DELETE`, follow-up `GET`, and post-delete `swap`-on-absent
verification); on a `createSwap` route runs 9-step `probeCreateSwap` (testing
`create` + `swap` with NO `DELETE`, for `terrane-compact`); on a `createOnly`
route runs `probeCreateOnly` (no `swap`/`delete` required); on `readOnly` or
unrouted prefixes returns `false` without mutating any bucket. -/
def probePrefixWith [DecidableEq credId] [DecidableEq bucketId] [DecidableEq ν]
    (applyBucket : Bucket Bytes ν → Request Bytes ν → Answer ν × Bucket Bytes ν)
    (store : ScopedStore credId bucketId ν) (prefix_ hexNonce : Bytes) (a b : ν) :
    Bool × ScopedStore credId bucketId ν :=
  if !probePrefixValid prefix_ || !hexNonceValid hexNonce then (false, store)
  else
    let key := prefixProbeKey prefix_ hexNonce
    if matchRoute store.routes key == matchRoute store.routes prefix_ then
      let runner := fun s req =>
        match applyWith applyBucket s req with
        | (some ans, s') => (ans, s')
        | (none, s') => (.mismatch, s')
      match matchRoute store.routes key with
      | some route =>
        match route.mode with
        | .readWrite => probe runner store key a b
        | .createSwap => probeCreateSwap runner store key a b
        | .createOnly => probeCreateOnly runner store key a b
        | .readOnly => (false, store)
      | none => (false, store)
    else (false, store)

/-- Standard startup probe on a faithful `ScopedStore`. -/
def probePrefix [DecidableEq credId] [DecidableEq bucketId] [DecidableEq ν]
    (store : ScopedStore credId bucketId ν) (prefix_ hexNonce : Bytes) (a b : ν) :
    Bool × ScopedStore credId bucketId ν :=
  probePrefixWith Bucket.apply store prefix_ hexNonce a b

/-- If the probe key `<prefix_>PROBE/<nonce>` routes differently from `prefix_`
itself (for example, a dedicated writable `PROBE/` sub-route shadowing a
`readOnly` prefix), `probePrefixWith` refuses immediately without mutating any
bucket. -/
theorem probePrefix_rejects_route_divergence [DecidableEq credId] [DecidableEq bucketId] [DecidableEq ν]
    (applyBucket : Bucket Bytes ν → Request Bytes ν → Answer ν × Bucket Bytes ν)
    (store : ScopedStore credId bucketId ν) (prefix_ hexNonce : Bytes) (a b : ν)
    (diverged : matchRoute store.routes (prefixProbeKey prefix_ hexNonce) ≠
      matchRoute store.routes prefix_) :
    probePrefixWith applyBucket store prefix_ hexNonce a b = (false, store) := by
  unfold probePrefixWith
  split
  · rfl
  · simp [diverged]

/-- A faithful `readWrite` prefix passes `probePrefix` without requiring write
permission on the bucket root `PROBE/<nonce>`, provided the probe key resolves
to the same route as `prefix_` itself. -/
theorem probePrefix_faithful [DecidableEq credId] [DecidableEq bucketId] [DecidableEq ν]
    (store : ScopedStore credId bucketId ν) (prefix_ hexNonce : Bytes) (a b : ν) (distinct : a ≠ b)
    (validPre : probePrefixValid prefix_ = true)
    (validNonce : hexNonceValid hexNonce = true)
    {route : Route credId bucketId}
    (matched : matchRoute store.routes (prefixProbeKey prefix_ hexNonce) = some route)
    (matchedPrefix : matchRoute store.routes prefix_ = some route)
    (writable : route.mode = .readWrite)
    (unused : (store.backend route.bucket).entries (prefixProbeKey prefix_ hexNonce) = none) :
    (store.probePrefix prefix_ hexNonce a b).1 = true := by
  simp [probePrefix, probePrefixWith, validPre, validNonce, probe, distinct, applyWith, matched,
    matchedPrefix, writable, Mode.allows, Request.key, Bucket.apply, Bucket.write, unused]

/-- A faithful `createSwap` prefix passes `probePrefix` WITHOUT needing
`DELETE` permission (`Mode.createSwap.allows (.delete _) = false`), unblocking
`terrane-compact` under `compactor_never_deletes`. -/
theorem probeCreateSwap_accepts_no_delete [DecidableEq credId] [DecidableEq bucketId] [DecidableEq ν]
    (store : ScopedStore credId bucketId ν) (prefix_ hexNonce : Bytes) (a b : ν) (distinct : a ≠ b)
    (validPre : probePrefixValid prefix_ = true)
    (validNonce : hexNonceValid hexNonce = true)
    {route : Route credId bucketId}
    (matched : matchRoute store.routes (prefixProbeKey prefix_ hexNonce) = some route)
    (matchedPrefix : matchRoute store.routes prefix_ = some route)
    (cs : route.mode = .createSwap)
    (unused : (store.backend route.bucket).entries (prefixProbeKey prefix_ hexNonce) = none) :
    (store.probePrefix prefix_ hexNonce a b).1 = true ∧
      route.mode.allows (Request.delete (ν := ν) (prefixProbeKey prefix_ hexNonce)) = false := by
  refine ⟨?_, by simp [cs, Mode.allows]⟩
  simp [probePrefix, probePrefixWith, validPre, validNonce, probeCreateSwap, distinct, applyWith,
    matched, matchedPrefix, cs, Mode.allows, Request.key, Bucket.apply, Bucket.write, unused]

/-- A faithful `createOnly` prefix passes `probePrefix` without needing `swap`
or `delete` permissions, provided the probe key resolves to the same route as
`prefix_` itself. -/
theorem probePrefix_createOnly_faithful [DecidableEq credId] [DecidableEq bucketId] [DecidableEq ν]
    (store : ScopedStore credId bucketId ν) (prefix_ hexNonce : Bytes) (a b : ν) (distinct : a ≠ b)
    (validPre : probePrefixValid prefix_ = true)
    (validNonce : hexNonceValid hexNonce = true)
    {route : Route credId bucketId}
    (matched : matchRoute store.routes (prefixProbeKey prefix_ hexNonce) = some route)
    (matchedPrefix : matchRoute store.routes prefix_ = some route)
    (co : route.mode = .createOnly)
    (unused : (store.backend route.bucket).entries (prefixProbeKey prefix_ hexNonce) = none) :
    (store.probePrefix prefix_ hexNonce a b).1 = true := by
  simp [probePrefix, probePrefixWith, validPre, validNonce, probeCreateOnly, distinct, applyWith,
    matched, matchedPrefix, co, Mode.allows, Request.key, Bucket.apply, Bucket.write, unused]

/-- An unconditional backend that ignores `If-None-Match` / `If-Match` ALWAYS
fails `probePrefixWith` under every route mode (`readWrite`, `createSwap`,
`createOnly`, `readOnly`, or unrouted). -/
theorem probePrefix_rejects_unconditional [DecidableEq credId] [DecidableEq bucketId] [DecidableEq ν]
    (store : ScopedStore credId bucketId ν) (prefix_ hexNonce : Bytes) (a b : ν) :
    (probePrefixWith Bucket.applyUnconditional store prefix_ hexNonce a b).1 = false := by
  unfold probePrefixWith
  cases hPre : probePrefixValid prefix_ with
  | false => simp
  | true =>
    cases hNonce : hexNonceValid hexNonce with
    | false => simp
    | true =>
      simp only [Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
      split
      · cases hm : matchRoute store.routes (prefixProbeKey prefix_ hexNonce) with
        | none => rfl
        | some route =>
          cases hMode : route.mode with
          | readOnly => simp [hMode]
          | readWrite =>
            by_cases eq : a = b
            · simp [hMode, probe, eq]
            · simp [probe, eq, applyWith, hm, hMode, Mode.allows, Request.key,
                Bucket.applyUnconditional, Bucket.apply, Bucket.write]
          | createSwap =>
            by_cases eq : a = b
            · simp [hMode, probeCreateSwap, eq]
            · simp [probeCreateSwap, eq, applyWith, hm, hMode, Mode.allows, Request.key,
                Bucket.applyUnconditional, Bucket.apply, Bucket.write]
          | createOnly =>
            by_cases eq : a = b
            · simp [hMode, probeCreateOnly, eq]
            · simp [probeCreateOnly, eq, applyWith, hm, hMode, Mode.allows, Request.key,
                Bucket.applyUnconditional, Bucket.apply, Bucket.write]
      · rfl

/-- On `readWrite`, `readOnly`, or unrouted prefixes, `probePrefix` leaves
every key in every physical bucket unchanged. (On `createOnly` and `createSwap`
prefixes, the per-invocation `PROBE/<nonce>` key cannot be deleted by the
caller and is left for GC; every other key in every bucket is unchanged.) -/
theorem probePrefix_clean [DecidableEq credId] [DecidableEq bucketId] [DecidableEq ν]
    (store : ScopedStore credId bucketId ν) (prefix_ hexNonce : Bytes) (a b : ν)
    (bkt : bucketId) (key : Bytes)
    (notNoDeleteOnProbeKey :
      key ≠ prefixProbeKey prefix_ hexNonce ∨
        ∀ r, matchRoute store.routes (prefixProbeKey prefix_ hexNonce) = some r →
          r.mode ≠ .createOnly ∧ r.mode ≠ .createSwap) :
    ((store.probePrefix prefix_ hexNonce a b).2.backend bkt).entries key =
      (store.backend bkt).entries key := by
  unfold probePrefix probePrefixWith
  cases hPre : probePrefixValid prefix_ with
  | false => simp
  | true =>
    cases hNonce : hexNonceValid hexNonce with
    | false => simp
    | true =>
      simp only [Bool.not_true, Bool.or_self, Bool.false_eq_true, ↓reduceIte]
      split
      · cases hm : matchRoute store.routes (prefixProbeKey prefix_ hexNonce) with
        | none => rfl
        | some route =>
          cases hMode : route.mode with
          | readOnly => simp [hMode]
          | readWrite =>
            by_cases eq : a = b
            · simp [hMode, probe, eq]
            · cases hExist : (store.backend route.bucket).entries (prefixProbeKey prefix_ hexNonce) with
              | some e =>
                simp only [probe, eq, ite_false, applyWith, hm, hMode, Mode.allows, Request.key,
                  ite_true, Bucket.apply, hExist]
                split <;> simp_all
              | none =>
                by_cases hb : bkt = route.bucket
                · subst hb
                  by_cases hk : key = prefixProbeKey prefix_ hexNonce
                  · subst hk
                    simp [probe, eq, applyWith, hm, hMode, Mode.allows, Request.key,
                      Bucket.apply, Bucket.write, hExist]
                  · simp [probe, eq, applyWith, hm, hMode, Mode.allows, Request.key,
                      Bucket.apply, Bucket.write, hExist, hk]
                · simp [probe, eq, applyWith, hm, hMode, Mode.allows, Request.key,
                    Bucket.apply, Bucket.write, hExist, hb]
          | createSwap =>
            have hk : key ≠ prefixProbeKey prefix_ hexNonce := by
              rcases notNoDeleteOnProbeKey with hNe | hNotNoDel
              · exact hNe
              · exact absurd hMode (hNotNoDel route hm).2
            by_cases eq : a = b
            · simp [hMode, probeCreateSwap, eq]
            · cases hExist : (store.backend route.bucket).entries (prefixProbeKey prefix_ hexNonce) with
              | some e =>
                by_cases hTag : e.tag = 0
                · by_cases hb : bkt = route.bucket
                  · subst hb
                    simp [probeCreateSwap, eq, applyWith, hm, hMode, Mode.allows,
                      Request.key, Bucket.apply, Bucket.write, hExist, hTag, hk]
                  · simp [probeCreateSwap, eq, applyWith, hm, hMode, Mode.allows,
                      Request.key, Bucket.apply, Bucket.write, hExist, hTag, hb]
                · by_cases hb : bkt = route.bucket
                  · subst hb
                    simp [probeCreateSwap, eq, applyWith, hm, hMode, Mode.allows,
                      Request.key, Bucket.apply, hExist, hTag]
                  · simp [probeCreateSwap, eq, applyWith, hm, hMode, Mode.allows,
                      Request.key, Bucket.apply, hExist, hTag, hb]
              | none =>
                by_cases hb : bkt = route.bucket
                · subst hb
                  simp [probeCreateSwap, eq, applyWith, hm, hMode, Mode.allows, Request.key,
                    Bucket.apply, Bucket.write, hExist, hk]
                · simp [probeCreateSwap, eq, applyWith, hm, hMode, Mode.allows, Request.key,
                    Bucket.apply, Bucket.write, hExist, hb]
          | createOnly =>
            have hk : key ≠ prefixProbeKey prefix_ hexNonce := by
              rcases notNoDeleteOnProbeKey with hNe | hNotNoDel
              · exact hNe
              · exact absurd hMode (hNotNoDel route hm).1
            by_cases eq : a = b
            · simp [hMode, probeCreateOnly, eq]
            · cases hExist : (store.backend route.bucket).entries (prefixProbeKey prefix_ hexNonce) with
              | some e =>
                simp only [probeCreateOnly, eq, ite_false, applyWith, hm, hMode, Mode.allows, Request.key,
                  ite_true, Bucket.apply, hExist]
                split <;> simp_all
              | none =>
                by_cases hb : bkt = route.bucket
                · subst hb
                  simp [probeCreateOnly, eq, applyWith, hm, hMode, Mode.allows, Request.key,
                    Bucket.apply, Bucket.write, hExist, hk]
                · simp [probeCreateOnly, eq, applyWith, hm, hMode, Mode.allows, Request.key,
                    Bucket.apply, Bucket.write, hExist, hb]
      · rfl

end ScopedStore

end Terrane.Store
