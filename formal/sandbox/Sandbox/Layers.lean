import Sandbox.Relation

/-!
# Writable layers, snapshots, and forks

A sandbox's root filesystem is a read-only base image under an overlay. What
the sandbox owns is its *image*: the overlay's upper layer together with the
workspace directory mounted at `/work`, and the store roots they were written
against. Secrets, cache layers, and attachments are not part of the image. A snapshot keeps a copy of the image, a
restore puts a snapshot's image back, and a fork starts a new sandbox from a
copy of the image. `Lifecycle` decides when each is allowed; this module says
what each does.

An upper layer holds references into `/nix/store`: profile links, build
outputs, scripts with store paths in them. The design decision the theorems
depend on is therefore that **a snapshot captures the roots together with the
upper layer**, and keeps them registered in its own GC-root directory for as
long as it exists. The base image is a store path and is rooted the same way.

* a snapshot never changes after it is taken (`snapshot_kept`), so a restore
  returns exactly the image the snapshot captured, whatever happened in
  between (`snapshot_restore`);
* a restore's roots are already pinned, so it needs no realization and cannot
  lose a path to the garbage collector (`restore_pinned`);
* only a store update pins a path that was not pinned before
  (`pinned_step`), and a workspace seed pins nothing (`create_pinned`); and
* a fork's image and pins come from its parent (`fork_pinned`), so the child's
  roots are registered while the parent's still hold the same paths.
-/

namespace Sandbox.Layers

/-- What a sandbox owns of its filesystem: the overlay's upper layer and the
store roots that layer refers to. -/
structure Image (κ α : Type) where
  /-- The contents of the overlay's upper layer. -/
  upper : κ
  /-- The sandbox's store roots. -/
  roots : List α

/-- One sandbox's persistent filesystem state. -/
structure Box (κ α : Type) where
  /-- The store path of the read-only base image. -/
  base : α
  /-- The current image. -/
  image : Image κ α
  /-- The snapshots by name. -/
  snapshots : Nat → Option (Image κ α)

/-- A change to a sandbox's filesystem state. -/
inductive Op (κ α : Type) where
  /-- A process in the sandbox changes the upper layer. -/
  | write (upper : κ)
  /-- A store update replaces the roots. -/
  | setRoots (roots : List α)
  /-- Keeps a copy of the image under a new name. -/
  | snapshot (name : Nat)
  /-- Replaces the image with a snapshot's. -/
  | restore (name : Nat)
  /-- Deletes a snapshot. -/
  | discard (name : Nat)

variable {κ α : Type}

/-- The state after a change, or `none` when the change is rejected: a
snapshot name is used once, and a restore or discard needs an existing
snapshot. -/
def step (b : Box κ α) : Op κ α → Option (Box κ α)
  | .write upper => some { b with image := { b.image with upper := upper } }
  | .setRoots roots => some { b with image := { b.image with roots := roots } }
  | .snapshot name =>
    match b.snapshots name with
    | some _ => none
    | none =>
      some { b with snapshots := fun n => if n = name then some b.image else b.snapshots n }
  | .restore name =>
    match b.snapshots name with
    | none => none
    | some image => some { b with image := image }
  | .discard name =>
    match b.snapshots name with
    | none => none
    | some _ => some { b with snapshots := fun n => if n = name then none else b.snapshots n }

/-- The state after a sequence of changes. -/
def run (b : Box κ α) : List (Op κ α) → Option (Box κ α)
  | [] => some b
  | op :: ops => (step b op).bind fun b' => run b' ops

/-- The child of a fork: the parent's base and image, and no snapshots. -/
def fork (b : Box κ α) : Box κ α :=
  { base := b.base, image := b.image, snapshots := fun _ => none }

/-- A new sandbox: a base image and a writable layer holding the workspace
seed, with no store roots yet. The seed is copied in once at creation from a
tree the client streams to the daemon; nothing refers to its source
afterwards. -/
def create (base : α) (seeded : κ) : Box κ α :=
  { base := base, image := { upper := seeded, roots := [] }, snapshots := fun _ => none }

/-- A path one of the sandbox's GC-root directories holds: the base image, a
current root, or a snapshot's root. -/
def Pinned (b : Box κ α) (r : α) : Prop :=
  r = b.base ∨ r ∈ b.image.roots ∨ ∃ name image, b.snapshots name = some image ∧ r ∈ image.roots

/-- No change replaces the base image. -/
theorem step_base {b b' : Box κ α} {op : Op κ α} (h : step b op = some b') : b'.base = b.base := by
  cases op <;> simp only [step] at h <;> (try split at h) <;> simp_all <;> subst h <;> rfl

/-- A snapshot stays as it was taken until it is discarded. -/
theorem snapshot_kept {b b' : Box κ α} {op : Op κ α} {name : Nat} {image : Image κ α}
    (h : step b op = some b') (taken : b.snapshots name = some image)
    (kept : op ≠ .discard name) : b'.snapshots name = some image := by
  cases op with
  | write _ | setRoots _ =>
    simp only [step, Option.some.injEq] at h
    subst h
    exact taken
  | restore n =>
    simp only [step] at h
    split at h
    · simp at h
    · simp only [Option.some.injEq] at h
      subst h
      exact taken
  | snapshot n =>
    simp only [step] at h
    split at h
    · simp at h
    · next free =>
      simp only [Option.some.injEq] at h
      subst h
      have distinct : name ≠ n := fun eq => by simp [eq, free] at taken
      simp [distinct, taken]
  | discard n =>
    simp only [step] at h
    split at h
    · simp at h
    · simp only [Option.some.injEq] at h
      subst h
      have distinct : name ≠ n := fun eq => kept (by rw [eq])
      simp [distinct, taken]

/-- A snapshot survives any sequence of changes that does not discard it. -/
theorem run_snapshot_kept {name : Nat} {image : Image κ α} :
    ∀ {ops : List (Op κ α)} {b b' : Box κ α}, run b ops = some b' →
      b.snapshots name = some image → .discard name ∉ ops → b'.snapshots name = some image
  | [], _, _, h, taken, _ => by
    simp only [run, Option.some.injEq] at h
    subst h
    exact taken
  | op :: ops, b, b', h, taken, kept => by
    simp only [run] at h
    cases hstep : step b op with
    | none => simp [hstep] at h
    | some b₁ =>
      simp only [hstep, Option.bind_some] at h
      have keptHead : op ≠ .discard name := fun eq => kept (by simp [eq])
      have keptTail : .discard name ∉ ops := fun mem => kept (List.mem_cons_of_mem _ mem)
      exact run_snapshot_kept h (snapshot_kept hstep taken keptHead) keptTail

/-- Restoring a snapshot returns exactly the image it captured, whatever the
sandbox wrote and whichever roots it changed in between. -/
theorem snapshot_restore {b b₁ b₂ : Box κ α} {name : Nat} {ops : List (Op κ α)}
    (taken : step b (.snapshot name) = some b₁) (later : run b₁ ops = some b₂)
    (kept : .discard name ∉ ops) :
    ∃ b₃, step b₂ (.restore name) = some b₃ ∧ b₃.image = b.image := by
  have captured : b₁.snapshots name = some b.image := by
    simp only [step] at taken
    split at taken
    · simp at taken
    · simp only [Option.some.injEq] at taken
      subst taken
      simp
  have still := run_snapshot_kept later captured kept
  exact ⟨{ b₂ with image := b.image }, by simp [step, still], rfl⟩

/-- Every root a restore brings back is already pinned by the snapshot, so a
restore realizes nothing and no collection in between can have deleted it. -/
theorem restore_pinned {b b' : Box κ α} {name : Nat} (h : step b (.restore name) = some b') :
    ∀ r ∈ b'.image.roots, Pinned b r := by
  simp only [step] at h
  split at h
  · simp at h
  · next image taken =>
    simp only [Option.some.injEq] at h
    subst h
    exact fun r hr => .inr (.inr ⟨name, image, taken, hr⟩)

/-- Only a store update pins a path that was not pinned before. Every other
change keeps or shrinks the pinned set, so only `aos-sbx-store` ever asks the
Nix daemon to realize a path. -/
theorem pinned_step {b b' : Box κ α} {op : Op κ α} {r : α} (h : step b op = some b')
    (pinned : Pinned b' r) : Pinned b r ∨ ∃ roots, op = .setRoots roots ∧ r ∈ roots := by
  cases op with
  | write _ =>
    simp only [step, Option.some.injEq] at h
    subst h
    exact .inl pinned
  | setRoots roots =>
    simp only [step, Option.some.injEq] at h
    subst h
    rcases pinned with base | current | snap
    · exact .inl (.inl base)
    · exact .inr ⟨roots, rfl, current⟩
    · exact .inl (.inr (.inr snap))
  | restore n =>
    simp only [step] at h
    split at h
    · simp at h
    · next image taken =>
      simp only [Option.some.injEq] at h
      subst h
      rcases pinned with base | current | snap
      · exact .inl (.inl base)
      · exact .inl (.inr (.inr ⟨n, image, taken, current⟩))
      · exact .inl (.inr (.inr snap))
  | snapshot n =>
    simp only [step] at h
    split at h
    · simp at h
    · simp only [Option.some.injEq] at h
      subst h
      rcases pinned with base | current | ⟨m, image, taken, hr⟩
      · exact .inl (.inl base)
      · exact .inl (.inr (.inl current))
      · by_cases same : m = n
        · simp only [same, ite_true, Option.some.injEq] at taken
          subst taken
          exact .inl (.inr (.inl hr))
        · simp only [same, ite_false] at taken
          exact .inl (.inr (.inr ⟨m, image, taken, hr⟩))
  | discard n =>
    simp only [step] at h
    split at h
    · simp at h
    · simp only [Option.some.injEq] at h
      subst h
      rcases pinned with base | current | ⟨m, image, taken, hr⟩
      · exact .inl (.inl base)
      · exact .inl (.inr (.inl current))
      · by_cases same : m = n
        · simp [same] at taken
        · simp only [same, ite_false] at taken
          exact .inl (.inr (.inr ⟨m, image, taken, hr⟩))

/-- A seed pins nothing: a new sandbox holds only its base image. -/
theorem create_pinned {base r : α} {seeded : κ} : Pinned (create base seeded) r ↔ r = base := by
  simp [Pinned, create]

/-- A fork starts from its parent's image. -/
theorem fork_image (b : Box κ α) : (fork b).image = b.image ∧ (fork b).base = b.base :=
  ⟨rfl, rfl⟩

/-- Everything a new fork pins, its parent pins. The child's roots are
registered while the daemon holds the parent's lock, so each path is rooted
by the parent throughout. -/
theorem fork_pinned {b : Box κ α} {r : α} (pinned : Pinned (fork b) r) : Pinned b r := by
  rcases pinned with base | current | ⟨_, _, taken, _⟩
  · exact .inl base
  · exact .inr (.inl current)
  · simp [fork] at taken

/-- One accepted filesystem-layer transition. -/
def StepRel (b b' : Box κ α) : Prop :=
  ∃ op : Op κ α, step b op = some b'

/-- The base image never changes across any sequence of writes, root updates,
snapshots, restores, or snapshot discards. -/
theorem star_base {b b' : Box κ α} (reach : Star StepRel b b') : b'.base = b.base :=
  Star.invariant (inv := fun x => x.base = b.base)
    (fun _ _ eq ⟨_, h⟩ => (step_base h).trans eq) reach rfl

end Sandbox.Layers
