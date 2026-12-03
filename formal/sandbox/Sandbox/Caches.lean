/-!
# Build caches

A shared writable cache is a poisoning channel: one sandbox writes a bad
entry and every later reader uses it. Most build caches cannot detect this.
An action cache is keyed by a hash of the inputs, so a reader cannot verify
the output it is handed, and several package managers trust an already
downloaded archive without hashing it again.

A cache in a spec is therefore two layers. The sandbox reads a *seed*, a host
directory attached read-only and chosen by the owner, through a *private*
layer that takes all of its writes. The private layer lives in the sandbox
directory, outside the writable layer: it is charged to the sandbox's quota,
never copied into a snapshot, fork, or export, and removed with the sandbox.

* What a sandbox reads from a cache it wrote itself or the seed holds
  (`view_origin`).
* A sandbox's writes change no seed and no other sandbox's cache
  (`write_private`).
* A fork starts with an empty private layer, and a restore empties it, so
  stale incremental state never meets restored sources (`fresh_empty`).

The rule for users follows: nothing a sandbox writes to a cache is read by
anything else, unless its owner attached the same writable directory to
both. Sharing writes stays possible, as an explicit writable attachment.
-/

namespace Sandbox.Caches

/-- Who wrote a cache entry. -/
inductive Writer where
  /-- A host user, into a seed directory. -/
  | host (uid : Nat)
  /-- A sandbox, through its cache mount. -/
  | sandbox (id : Nat)
  deriving Repr, DecidableEq

/-- A cache directory: who wrote the entry under each key, if any. -/
abbrev Dir := Nat → Option Writer

/-- One sandbox's cache. -/
structure Cache where
  /-- The sandbox's private layer. -/
  priv : Dir
  /-- The seed beneath it; empty when the spec names none. -/
  seed : Dir

/-- The entry a lookup finds: the private layer's, else the seed's. -/
def view (cache : Cache) (key : Nat) : Option Writer :=
  match cache.priv key with
  | some writer => some writer
  | none => cache.seed key

/-- A sandbox writes an entry through its cache mount. -/
def write (id : Nat) (cache : Cache) (key : Nat) : Cache :=
  { cache with priv := fun k => if k = key then some (.sandbox id) else cache.priv k }

/-- The cache of a new fork or a restored sandbox: the same seed, nothing
private. -/
def fresh (cache : Cache) : Cache :=
  { cache with priv := fun _ => none }

/-- Only its own sandbox has written a cache's private layer. -/
def Own (id : Nat) (cache : Cache) : Prop :=
  ∀ key writer, cache.priv key = some writer → writer = .sandbox id

/-- What a sandbox reads from its cache, it wrote itself or the seed holds. -/
theorem view_origin {id : Nat} {cache : Cache} {key : Nat} {writer : Writer} (own : Own id cache)
    (found : view cache key = some writer) : writer = .sandbox id ∨ cache.seed key = some writer := by
  unfold view at found
  split at found
  · next mine isMine =>
    rw [Option.some.injEq] at found
    exact .inl (found ▸ own key mine isMine)
  · exact .inr found

/-- A write goes to the private layer: the seed is unchanged, and the layer
is still the sandbox's own. -/
theorem write_private {id : Nat} {cache : Cache} (own : Own id cache) (key : Nat) :
    (write id cache key).seed = cache.seed ∧ Own id (write id cache key) := by
  refine ⟨rfl, ?_⟩
  intro k writer found
  simp only [write] at found
  split at found
  · exact (Option.some.inj found).symm
  · exact own k writer found

/-- A fork or a restore starts from the seed alone. -/
theorem fresh_empty (cache : Cache) (key : Nat) :
    view (fresh cache) key = cache.seed key ∧ ∀ id, Own id (fresh cache) := by
  refine ⟨rfl, ?_⟩
  intro id k writer found
  simp [fresh] at found

/-! ## Multi-sandbox cache isolation -/

/-- A host-wide pool of sandboxes sharing read-only seeds while keeping
per-sandbox private upper layers. -/
structure Pool where
  /-- Shared read-only seed directories, keyed by seed identifier. -/
  seeds : Nat → Dir
  /-- Which seed each sandbox uses, if any. -/
  seedOf : Nat → Option Nat
  /-- Each sandbox's private writable cache layer. -/
  priv : Nat → Dir

/-- The seed directory visible beneath sandbox `id`. -/
def Pool.seedDir (pool : Pool) (id : Nat) : Dir :=
  match pool.seedOf id with
  | some sid => pool.seeds sid
  | none => fun _ => none

/-- The single-sandbox cache view for sandbox `id`. -/
def Pool.cacheOf (pool : Pool) (id : Nat) : Cache :=
  { priv := pool.priv id, seed := pool.seedDir id }

/-- What sandbox `id` reads at `key`. -/
def Pool.view (pool : Pool) (id key : Nat) : Option Writer :=
  Caches.view (pool.cacheOf id) key

/-- Sandbox `id` writes `key` into its own private layer. -/
def Pool.write (pool : Pool) (id key : Nat) : Pool :=
  { pool with
    priv := fun j =>
      if j = id then (Caches.write id (pool.cacheOf id) key).priv else pool.priv j }

/-- Clearing or forking sandbox `id`'s cache empties only its own private layer. -/
def Pool.clear (pool : Pool) (id : Nat) : Pool :=
  { pool with priv := fun j => if j = id then fun _ => none else pool.priv j }

/-- Every sandbox's private layer holds only entries written by that sandbox. -/
def Pool.Wf (pool : Pool) : Prop :=
  ∀ id, Own id (pool.cacheOf id)

/-- Multi-sandbox cache non-interference: a write by sandbox `i` changes
nothing that any other sandbox `j ≠ i` reads, even when both share the same
seed directory. -/
theorem pool_write_isolated (pool : Pool) {i j : Nat} (other : j ≠ i) (key k : Nat) :
    (pool.write i key).view j k = pool.view j k := by
  simp [Pool.view, Pool.cacheOf, Pool.write, Pool.seedDir, other]

/-- A sandbox's cache write never modifies any shared seed directory and keeps
the pool invariant. -/
theorem pool_write_wf {pool : Pool} (wf : pool.Wf) (i key : Nat) :
    (pool.write i key).seeds = pool.seeds ∧ (pool.write i key).Wf := by
  refine ⟨rfl, fun j => ?_⟩
  by_cases same : j = i
  · subst same
    have h := (write_private (wf j) key).2
    intro k writer found
    simp only [Pool.cacheOf, Pool.write, ↓reduceIte] at found
    exact h k writer found
  · simpa [Pool.cacheOf, Pool.write, Pool.seedDir, same] using wf j

/-- Clearing one sandbox's cache never affects another sandbox and resets the
cleared sandbox to its seed alone. -/
theorem pool_clear_isolated (pool : Pool) {i j : Nat} (other : j ≠ i) (k : Nat) :
    (pool.clear i).view j k = pool.view j k ∧
      (pool.clear i).view i k = pool.seedDir i k := by
  simp [Pool.view, Pool.cacheOf, Pool.clear, Pool.seedDir, Caches.view, other]

/-- In a well-formed pool, every entry sandbox `id` reads was written either by
`id` itself or by the shared seed beneath it, never by another sandbox. -/
theorem pool_view_origin {pool : Pool} (wf : pool.Wf) {id key : Nat} {writer : Writer}
    (found : pool.view id key = some writer) :
    writer = .sandbox id ∨ pool.seedDir id key = some writer :=
  view_origin (wf id) found

end Sandbox.Caches
