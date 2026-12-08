import Terrane.Base
import Terrane.Relation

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
key it has just written; `Terrane.Collect` carries the lag in its timing.

**Key classes.** Every key belongs to one of three classes (`KeyClass`), and
the class fixes which requests are ever sent to it (`KeyClass.permits`):

* `immutable`: packs, pack indexes, ref log entries, and the store
  descriptor. Written once with create-if-absent and never overwritten. Only
  the collector deletes one.
* `swap`: refs and the collector's lease. Created with create-if-absent,
  changed only by compare-and-swap, never deleted. Deleting a branch swaps in
  a record that says so.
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
swap): create it, if `taken` fail immediately without deleting, otherwise
create it again (must be refused), read it back, swap with a wrong tag (must
be refused), swap with the right tag (producing a new tag `u ≠ t`), swap
again with the now stale tag (must be refused), read it back, and delete our
own key. Every answer must be the one `Bucket.apply` gives. A store that
passes is opened `readWrite`; any other answer opens it `readOnly`, and a
read-only store is only ever sent GET (`readOnly_only_reads`).

**Packs.** Objects are stored many to a pack. A `Pack` here is what its index
says: an identifier, the objects it holds, the store's modification time, and
the time of its tombstone if the collector has marked it. Two predicates
answer "does the store have this object", and they are deliberately
different:

* `Readable`: some pack that exists holds it. This is what a read needs. A
  tombstone does not hide a pack from readers.
* `Resolvable`: some pack that exists *and has no tombstone* holds it. This
  is what `has` answers, and so what a writer may deduplicate against.

A tombstone therefore stops new commits from coming to depend on a pack
without taking anything away from a commit that already does. The collector's
safety proof in `Terrane.Collect` needs exactly this split.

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
  /-- Written once, never overwritten: packs, indexes, log entries, the store
  descriptor. -/
  | immutable
  /-- Changed only by compare-and-swap and never deleted: refs and the
  collector's lease. -/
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
swap, a second swap naming the same tag is refused. This is what makes a ref
update and a lease takeover exclusive. -/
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
ref or the lease. -/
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
created at least `lag` ago (matching `Collect.Complete`, which checks
`x.created + listLag ≤ now`). Updating an existing key by compare-and-swap
preserves `created`, so active refs never vanish from LIST. It may hold or
omit anything younger. A caller that needs a key it cannot wait for reads the
key directly. -/
def Listing (b : Bucket κ ν) (lag : Nat) (keys : List κ) : Prop :=
  ∀ k e, b.entries k = some e → e.created + lag ≤ b.now → k ∈ keys

/-! ## The startup probe -/

/-- How a store is opened. -/
inductive Mode where
  /-- The conditional writes work; the store may be written. -/
  | readWrite
  /-- The store failed the probe; only reads are sent. -/
  | readOnly
  deriving DecidableEq, Repr

/-- The requests sent to a store in each mode. -/
def Mode.allows : Mode → Request κ ν → Bool
  | .readWrite, _ => true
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

The store passes only if all seven answers are right:

1. create `key` with `a`: `created t` (if `taken` or any other answer, fail
   immediately and NEVER delete `key`, which may belong to another process);
2. create `key` with `b`: `taken`;
3. get `key`: `found a t`;
4. swap `key` from tag `t + 1` to `b`: `mismatch`;
5. swap `key` from tag `t` to `b`: `swapped u` with `u ≠ t`;
6. swap `key` from tag `t` to `a`: `mismatch`;
7. get `key`: `found b u`.

Only when step 1 succeeded in creating `key` does the probe delete `key` at
the end. -/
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
      let passed :=
        match r₅ with
        | .swapped u =>
          u != t && r₂ = .taken && r₃ = .found a t && r₄ = .mismatch && r₆ = .mismatch &&
            r₇ = .found b u
        | _ => false
      (passed, (run s (.delete key)).2)
    | _ => (false, s)

/-- The mode a probe result opens the store in. -/
def openMode (passed : Bool) : Mode :=
  if passed then .readWrite else .readOnly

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

/-- The keys of a store. `δ` names disclosure domains, `π` unique
non-reusable pack upload identifiers (`(id, nonce)`), and `ρ` refs. Their
text forms (`Terrane.Format.Keys`) are `STORE`, `PROBE/<nonce>`,
`<domain>/packs/<aa>/<id>-<nonce>.pack`,
`<domain>/packs/<aa>/<id>-<nonce>.idx`, `<domain>/refs/<name>`,
`<domain>/logs/<name>/<seq>`, `gc/lease`, and
`gc/trash/<domain>/<id>-<nonce>`. -/
inductive Key (δ π ρ : Type) where
  /-- The store descriptor: store identifier and format. -/
  | store
  /-- A per-invocation startup probe key (`PROBE/<nonce>`). Absent except
  while that probe runs. -/
  | probe (nonce : Bytes)
  /-- A pack. -/
  | pack (domain : δ) (id : π)
  /-- A pack's index. -/
  | index (domain : δ) (id : π)
  /-- A ref. -/
  | ref (domain : δ) (name : ρ)
  /-- A ref log entry. -/
  | log (domain : δ) (name : ρ) (seq : Nat)
  /-- The collector's lease. -/
  | lease
  /-- A pack's tombstone. -/
  | trash (domain : δ) (id : π)
  deriving DecidableEq, Repr

/-- The class of each key. `PROBE/<nonce>` has none: the probe sends it every
kind of request, and nothing else sends it any. -/
def Key.cls {δ π ρ : Type} : Key δ π ρ → Option KeyClass
  | .store | .pack _ _ | .index _ _ | .log _ _ _ => some .immutable
  | .ref _ _ | .lease => some .swap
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

end Terrane.Store
