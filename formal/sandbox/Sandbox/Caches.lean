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

end Sandbox.Caches
