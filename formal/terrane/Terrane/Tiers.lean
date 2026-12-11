import Terrane.Store

/-!
# Tiers

A client reads and writes through an ordered list of stores. The last is the
*home* store, the one the data lives in. The ones before it are *cache
tiers*: the host cache on the same machine, a shared directory, an edge
cache. They exist to make reads fast and are trusted with nothing.

**Reads.** A read asks each tier in order and takes the first answer whose
bytes have the identifier asked for (`Store.verified`). An answer that fails
the check is treated as a miss. Having found the bytes, the read may copy
them into the tiers it passed on the way (`readThrough`). Because every
answer is checked, a tier that withholds, corrupts, or substitutes bytes can
make a read slower and can make it fail, and can do nothing else.

**Writes.** A write goes to the home store first. Only when the home store
holds the bytes is the write acknowledged; the cache tiers are filled
afterwards. If the home store does not take the write, nothing is
acknowledged and nothing is cached. A cache tier is therefore never the only
holder of data a writer was told is stored: losing every cache tier loses no
acknowledged write.

**WAL & L1 catalog.** WAL segment appends (create-if-absent per `(writer, seq)`)
and L1 catalog resolution happen at the home store only. Cache tiers never
mutate catalog state and only cache verified immutable packs and L1 shards
(`catalog_home_only`), so no cache tier can serve a stale or forged catalog
decision.

**Shared directories.** A tier may be read-only: a directory another
instance owns, mounted so a nested instance reuses the host's bytes without
copying. Such a tier is never written by this instance, neither by a fill
nor by a write. What it holds can still change under the instance, which is
one more reason every answer is verified.

`Step` lets the cache tiers change arbitrarily between any two operations
(`Step.meddle`); the theorems hold for every such run.

## Theorems

* `read_verified`: a read returns only bytes with the identifier asked for.
* `read_exact`: a read of an object's identifier returns nothing or exactly the object's bytes, whatever any tier holds.
* `fill_read`: filling tiers during a read changes the result of no later read.
* `store_readOnly`, `readThrough_readOnly`, `write_readOnly`: a read-only tier is never written.
* `write_refused`: a write the home store did not take is not acknowledged and changes nothing.
* `ack_means_home`: an acknowledged write is in the home store.
* `Durable.step`, `Durable.reach`: every acknowledged write stays in the home store.
* `cache_never_sole_holder`: an acknowledged write reads back exactly, whatever the cache tiers have become, including nothing.
* `appendWal_create_once`: a home-store WAL slot `(writer, seq)` is strictly create-if-absent.
* `catalog_home_only`: cache tiers never mutate catalog state and play no part in WAL appends or L1 catalog resolution.
-/

namespace Terrane.Tiers

open Terrane.Store

/-- A cache tier: a store in front of the home store. -/
structure Tier where
  /-- What the tier answers for an identifier. Nothing trusts the answer. -/
  blobs : Digest → Option Bytes
  /-- Whether this instance may write to the tier. A shared directory owned
  by another instance is not writable. -/
  writable : Bool

/-- The tier after this instance stores bytes in it. A read-only tier does
not accept the put. -/
def Tier.store (t : Tier) (id : Digest) (bytes : Bytes) : Tier :=
  if t.writable then { t with blobs := fun d => if d = id then some bytes else t.blobs d } else t

/-- The tier after a read that passed it found `found` further down. -/
def Tier.fill (t : Tier) (id : Digest) : Option Bytes → Tier
  | some bytes => t.store id bytes
  | none => t

/-- A stack of tiers over a home WAL/L1 store. -/
structure State (ω ν : Type) where
  /-- The cache tiers, in the order a read asks them. They cache only
  verified immutable packs and L1 shards. -/
  caches : List Tier
  /-- The home store's immutable bodies (packs and L1 shards). -/
  home : Digest → Option Bytes
  /-- Home-store writer-scoped immutable WAL segments keyed by `(writer, seq)`. -/
  wals : ω × Nat → Option ν
  /-- Home-store L1 catalog resolution state (derived strictly at home). -/
  catalog : List ν
  /-- The immutable body writes that were acknowledged, as kind and bytes. -/
  acked : List (Kind × Bytes)

variable {ω ν : Type} {hash : Hash}

/-- Reads `id` through the tiers and then the home store. Returns the first
verified answer and the tiers after the tiers above the hit are filled with
it. -/
def readThrough (hash : Hash) (kind : Kind) (id : Digest) (home : Digest → Option Bytes) :
    List Tier → Option Bytes × List Tier
  | [] => (verified hash kind id (home id), [])
  | t :: rest =>
    match verified hash kind id (t.blobs id) with
    | some bytes => (some bytes, t :: rest)
    | none =>
      ((readThrough hash kind id home rest).1,
        t.fill id (readThrough hash kind id home rest).1 :: (readThrough hash kind id home rest).2)

/-- What a read returns. -/
def read (hash : Hash) (s : State ω ν) (kind : Kind) (id : Digest) : Option Bytes :=
  (readThrough hash kind id s.home s.caches).1

/-- The stack after a read has filled the tiers it passed. -/
def readFill (hash : Hash) (s : State ω ν) (kind : Kind) (id : Digest) : State ω ν :=
  { s with caches := (readThrough hash kind id s.home s.caches).2 }

/-- The home store after a put. Bytes it already holds under the identifier
are kept if they verify. -/
def homePut (hash : Hash) (home : Digest → Option Bytes) (kind : Kind) (bytes : Bytes) :
    Digest → Option Bytes :=
  if (verified hash kind (hash kind bytes) (home (hash kind bytes))).isSome then home
  else fun d => if d = hash kind bytes then some bytes else home d

/-- A write. `homeAccepts` is whether the home store took the put. The
answer is whether the write is acknowledged. The home store is written
first; the cache tiers are filled only after it has the bytes. -/
def write (hash : Hash) (s : State ω ν) (kind : Kind) (bytes : Bytes) (homeAccepts : Bool) :
    Bool × State ω ν :=
  if homeAccepts then
    (true,
      { s with
        home := homePut hash s.home kind bytes
        caches := s.caches.map fun t => t.store (hash kind bytes) bytes
        acked := (kind, bytes) :: s.acked })
  else (false, s)

/-- Reads a home-store WAL segment `(writer, seq)`. -/
def readWal (s : State ω ν) (writer : ω) (seq : Nat) : Option ν :=
  s.wals (writer, seq)

/-- Resolves the L1 catalog at the home store. -/
def resolveCatalog (s : State ω ν) : List ν :=
  s.catalog

/-- Appends an immutable WAL segment at the home store with create-if-absent
semantics on `(writer, seq)`. Fails without mutating anything when the home
store refuses the write or `(writer, seq)` already exists. -/
def appendWal [DecidableEq ω] (s : State ω ν) (writer : ω) (seq : Nat) (segment : ν)
    (homeAccepts : Bool) : Bool × State ω ν :=
  if homeAccepts && (s.wals (writer, seq)).isNone then
    (true,
      { s with
        wals := fun k => if k = (writer, seq) then some segment else s.wals k
        catalog := segment :: s.catalog })
  else (false, s)

/-! ## Reads -/

/-- A tier whose answer verifies ends the read; nothing is filled. -/
theorem readThrough_hit {kind : Kind} {id : Digest} {home : Digest → Option Bytes} {t : Tier}
    {rest : List Tier} {bytes : Bytes} (hit : verified hash kind id (t.blobs id) = some bytes) :
    readThrough hash kind id home (t :: rest) = (some bytes, t :: rest) := by
  simp [readThrough, hit]

/-- A tier whose answer does not verify is passed, and filled with whatever
the rest of the stack returns. -/
theorem readThrough_miss {kind : Kind} {id : Digest} {home : Digest → Option Bytes} {t : Tier}
    {rest : List Tier} (miss : verified hash kind id (t.blobs id) = none) :
    readThrough hash kind id home (t :: rest) =
      ((readThrough hash kind id home rest).1,
        t.fill id (readThrough hash kind id home rest).1 ::
          (readThrough hash kind id home rest).2) := by
  simp [readThrough, miss]

/-- A read returns only bytes with the identifier asked for. -/
theorem readThrough_verified {kind : Kind} {id : Digest} {home : Digest → Option Bytes}
    {bytes : Bytes} :
    ∀ {tiers : List Tier}, (readThrough hash kind id home tiers).1 = some bytes →
      hash kind bytes = id
  | [], h => (verified_eq_some.mp h).2
  | t :: rest, h => by
    cases hit : verified hash kind id (t.blobs id) with
    | some found =>
      rw [readThrough_hit hit] at h
      cases h
      exact (verified_eq_some.mp hit).2
    | none =>
      rw [readThrough_miss hit] at h
      exact readThrough_verified h

/-- A read returns only bytes with the identifier asked for. -/
theorem read_verified {s : State ω ν} {kind : Kind} {id : Digest} {bytes : Bytes}
    (h : read hash s kind id = some bytes) : hash kind bytes = id :=
  readThrough_verified h

/-- Whatever any tier does, a read of an object's identifier returns nothing
or exactly the object's bytes. -/
theorem read_exact (free : CollisionFree hash) {s : State ω ν} {kind : Kind} {bytes found : Bytes}
    (h : read hash s kind (hash kind bytes) = some found) : found = bytes :=
  (free _ _ _ _ (read_verified h)).2

/-- What the home store holds verified, a read finds, whatever the tiers
answer. -/
theorem readThrough_home {kind : Kind} {id : Digest} {home : Digest → Option Bytes}
    {bytes : Bytes} (held : verified hash kind id (home id) = some bytes) :
    ∀ tiers : List Tier, ((readThrough hash kind id home tiers).1).isSome = true
  | [] => by simp [readThrough, held]
  | t :: rest => by
    cases hit : verified hash kind id (t.blobs id) with
    | some found => rw [readThrough_hit hit]; rfl
    | none => rw [readThrough_miss hit]; exact readThrough_home held rest

/-- How a fill changes one tier's verified answers: not at all, or the tier
missed the filled object and now answers it. -/
theorem fill_answer (free : CollisionFree hash) {kind kind' : Kind} {id id' : Digest} {t : Tier}
    {found : Option Bytes} (miss : verified hash kind id (t.blobs id) = none)
    (sound : ∀ bytes, found = some bytes → hash kind bytes = id) :
    verified hash kind' id' ((t.fill id found).blobs id') = verified hash kind' id' (t.blobs id') ∨
      (kind' = kind ∧ id' = id ∧ verified hash kind' id' (t.blobs id') = none ∧
        verified hash kind' id' ((t.fill id found).blobs id') = found ∧ found.isSome = true) := by
  cases found with
  | none => exact .inl rfl
  | some bytes =>
    have digest := sound bytes rfl
    by_cases writable : t.writable = true
    · by_cases same : id' = id
      · subst same
        by_cases other : hash kind' bytes = id'
        · obtain ⟨rfl, _⟩ := free _ _ _ _ (other.trans digest.symm)
          exact .inr ⟨rfl, rfl, miss, by simp [Tier.fill, Tier.store, writable, verified_some, other],
            rfl⟩
        · refine .inl ?_
          have filled : verified hash kind' id' ((t.fill id' (some bytes)).blobs id') = none := by
            simp [Tier.fill, Tier.store, writable, verified_some, other]
          rw [filled]
          cases old : verified hash kind' id' (t.blobs id') with
          | none => rfl
          | some x =>
            obtain ⟨_, same⟩ := free _ _ _ _ ((verified_eq_some.mp old).2.trans digest.symm)
            exact absurd (same ▸ (verified_eq_some.mp old).2) other
      · exact .inl (by simp [Tier.fill, Tier.store, writable, same])
    · exact .inl (by simp [Tier.fill, Tier.store, writable])

/-- Filling a tier never changes what a read returns: after a read has
copied its result into the tiers it passed, every read, of any object,
returns what it would have returned before. -/
theorem fill_read (free : CollisionFree hash) (kind kind' : Kind) (id id' : Digest)
    (home : Digest → Option Bytes) :
    ∀ tiers : List Tier,
      (readThrough hash kind' id' home (readThrough hash kind id home tiers).2).1 =
        (readThrough hash kind' id' home tiers).1
  | [] => rfl
  | t :: rest => by
    have ih := fill_read free kind kind' id id' home rest
    cases hit : verified hash kind id (t.blobs id) with
    | some found => rw [readThrough_hit hit]
    | none =>
      rw [readThrough_miss hit]
      rcases fill_answer (kind' := kind') (id' := id') free hit
        (fun bytes h => readThrough_verified h) with same | ⟨rfl, rfl, old, new, some⟩
      · cases old : verified hash kind' id' (t.blobs id') with
        | some x => rw [readThrough_hit (same.trans old), readThrough_hit old]
        | none => rw [readThrough_miss (same.trans old), readThrough_miss old]; exact ih
      · obtain ⟨bytes, found⟩ := Option.isSome_iff_exists.mp some
        rw [readThrough_miss old, readThrough_hit (new.trans found), found]

/-- Filling during a read changes the result of no later read. -/
theorem readFill_read (free : CollisionFree hash) (s : State ω ν) (kind kind' : Kind)
    (id id' : Digest) : read hash (readFill hash s kind id) kind' id' = read hash s kind' id' :=
  fill_read free kind kind' id id' s.home s.caches

/-! ## Read-only tiers -/

/-- A read-only tier never accepts a put. -/
theorem store_readOnly {t : Tier} (readOnly : t.writable = false) (id : Digest) (bytes : Bytes) :
    t.store id bytes = t := by
  simp [Tier.store, readOnly]

/-- A read leaves every read-only tier as it was. -/
theorem readThrough_readOnly {kind : Kind} {id : Digest} {home : Digest → Option Bytes} :
    ∀ (tiers : List Tier) (i : Nat) (t : Tier), tiers[i]? = some t → t.writable = false →
      (readThrough hash kind id home tiers).2[i]? = some t
  | [], _, _, h, _ => by simp at h
  | head :: rest, i, t, h, readOnly => by
    cases hit : verified hash kind id (head.blobs id) with
    | some found => rw [readThrough_hit hit]; exact h
    | none =>
      rw [readThrough_miss hit]
      cases i with
      | zero =>
        simp only [List.getElem?_cons_zero, Option.some.injEq] at h ⊢
        subst h
        cases (readThrough hash kind id home rest).1 with
        | none => rfl
        | some bytes => exact store_readOnly readOnly id bytes
      | succ i =>
        simp only [List.getElem?_cons_succ] at h ⊢
        exact readThrough_readOnly rest i t h readOnly

/-- A write leaves every read-only tier as it was. -/
theorem write_readOnly (s : State ω ν) (kind : Kind) (bytes : Bytes) (homeAccepts : Bool)
    (i : Nat) (t : Tier) (h : s.caches[i]? = some t) (readOnly : t.writable = false) :
    (write hash s kind bytes homeAccepts).2.caches[i]? = some t := by
  cases homeAccepts with
  | false => exact h
  | true => simp [write, h, store_readOnly readOnly]

/-! ## Writes -/

/-- A write the home store did not take is not acknowledged and changes
nothing, in any tier. -/
theorem write_refused (s : State ω ν) (kind : Kind) (bytes : Bytes) :
    write hash s kind bytes false = (false, s) := rfl

/-- After a put the home store holds the bytes. -/
theorem homePut_holds (free : CollisionFree hash) (home : Digest → Option Bytes) (kind : Kind)
    (bytes : Bytes) : homePut hash home kind bytes (hash kind bytes) = some bytes := by
  unfold homePut
  split
  · rename_i kept
    obtain ⟨found, hfound⟩ := Option.isSome_iff_exists.mp kept
    obtain ⟨held, digest⟩ := verified_eq_some.mp hfound
    rw [held, (free _ _ _ _ digest).2]
  · simp

/-- A put keeps what the home store held for every other object. -/
theorem homePut_keeps (free : CollisionFree hash) (home : Digest → Option Bytes)
    (kind kind' : Kind) (bytes bytes' : Bytes)
    (held : home (hash kind' bytes') = some bytes') :
    homePut hash home kind bytes (hash kind' bytes') = some bytes' := by
  by_cases same : hash kind' bytes' = hash kind bytes
  · rw [same, homePut_holds free, (free _ _ _ _ same).2]
  · unfold homePut
    split
    · exact held
    · simp [same, held]

/-- An acknowledged write is in the home store. -/
theorem ack_means_home (free : CollisionFree hash) (s : State ω ν) (kind : Kind) (bytes : Bytes)
    (homeAccepts : Bool) (acked : (write hash s kind bytes homeAccepts).1 = true) :
    (write hash s kind bytes homeAccepts).2.home (hash kind bytes) = some bytes := by
  cases homeAccepts with
  | false => cases acked
  | true => exact homePut_holds free s.home kind bytes

/-- Every acknowledged write is in the home store. -/
def Durable (hash : Hash) (s : State ω ν) : Prop :=
  ∀ entry ∈ s.acked, s.home (hash entry.1 entry.2) = some entry.2

section Steps

variable [DecidableEq ω]

/-- One step of a stack of tiers. -/
inductive Step (hash : Hash) : State ω ν → State ω ν → Prop where
  /-- A write of an immutable pack or L1 shard, whether or not the home store takes it. -/
  | write (s : State ω ν) (kind : Kind) (bytes : Bytes) (homeAccepts : Bool) :
    Step hash s (write hash s kind bytes homeAccepts).2
  /-- A read of an immutable pack or L1 shard, with its fill. -/
  | read (s : State ω ν) (kind : Kind) (id : Digest) : Step hash s (readFill hash s kind id)
  /-- A create-if-absent WAL segment append at the home store. -/
  | appendWal (s : State ω ν) (writer : ω) (seq : Nat) (segment : ν) (homeAccepts : Bool) :
    Step hash s (appendWal s writer seq segment homeAccepts).2
  /-- The cache tiers become anything at all: eviction, corruption, a tier
  added or removed, another instance changing a shared directory. -/
  | meddle (s : State ω ν) (caches : List Tier) : Step hash s { s with caches := caches }

/-- Every step keeps acknowledged writes in the home store. -/
theorem Durable.step (free : CollisionFree hash) {s t : State ω ν} (durable : Durable hash s)
    (step : Step hash s t) : Durable hash t := by
  cases step with
  | write kind bytes homeAccepts =>
    cases homeAccepts with
    | false => exact durable
    | true =>
      intro entry member
      rcases List.mem_cons.mp member with rfl | member
      · exact homePut_holds free s.home kind bytes
      · exact homePut_keeps free s.home kind entry.1 bytes entry.2 (durable entry member)
  | read kind id => exact durable
  | appendWal writer seq segment homeAccepts =>
    unfold Tiers.appendWal
    split <;> exact durable
  | meddle caches => exact durable

/-- In every reachable state every acknowledged write is in the home
store. -/
theorem Durable.reach (free : CollisionFree hash) {s t : State ω ν} (run : Star (Step hash) s t)
    (init : Durable hash s) : Durable hash t :=
  Star.invariant (fun _ _ durable step => durable.step free step) run init

/-- A cache tier is never the only holder of acknowledged data. In every
reachable state, replace the cache tiers by anything, including nothing: a
read of an acknowledged write still returns exactly the bytes written. -/
theorem cache_never_sole_holder (free : CollisionFree hash) {s t : State ω ν}
    (run : Star (Step hash) s t) (init : Durable hash s) {kind : Kind} {bytes : Bytes}
    (acked : (kind, bytes) ∈ t.acked) (caches : List Tier) :
    read hash { t with caches := caches } kind (hash kind bytes) = some bytes := by
  have held : t.home (hash kind bytes) = some bytes := Durable.reach free run init _ acked
  have verifies : verified hash kind (hash kind bytes) (t.home (hash kind bytes)) = some bytes :=
    verified_eq_some.mpr ⟨held, rfl⟩
  obtain ⟨found, hfound⟩ := Option.isSome_iff_exists.mp (readThrough_home verifies caches)
  have exact : found = bytes := (free _ _ _ _ (readThrough_verified hfound)).2
  exact exact ▸ hfound

/-- Home-store WAL slots are strictly create-if-absent: once `(writer, seq)`
holds a segment, any subsequent `appendWal` for `(writer, seq)` is refused
without mutating state. -/
theorem appendWal_create_once {s : State ω ν} {writer : ω} {seq : Nat} {existing : ν}
    (hExist : s.wals (writer, seq) = some existing) (segment : ν) (homeAccepts : Bool) :
    appendWal s writer seq segment homeAccepts = (false, s) := by
  simp [appendWal, hExist]

/-- **WAL/L1 Catalog Home-Only Isolation (`catalog_home_only`):**
WAL appends and L1 catalog resolution live strictly at the home store:
1. Arbitrary cache-tier changes (`caches`) change neither `readWal` nor
   `resolveCatalog`.
2. A home-store `appendWal` leaves `caches` and `home` untouched.
3. Cache-tier reads (`readFill`) leave `wals` and `catalog` untouched. -/
theorem catalog_home_only (s : State ω ν) (caches : List Tier) (writer : ω) (seq : Nat)
    (segment : ν) (homeAccepts : Bool) (kind : Kind) (id : Digest) :
    readWal { s with caches := caches } writer seq = readWal s writer seq ∧
      resolveCatalog { s with caches := caches } = resolveCatalog s ∧
      (appendWal s writer seq segment homeAccepts).2.caches = s.caches ∧
      (appendWal s writer seq segment homeAccepts).2.home = s.home ∧
      (readFill hash s kind id).wals = s.wals ∧
      (readFill hash s kind id).catalog = s.catalog := by
  refine ⟨rfl, rfl, ?_, ?_, rfl, rfl⟩ <;> (unfold appendWal; split <;> rfl)

end Steps

end Terrane.Tiers
