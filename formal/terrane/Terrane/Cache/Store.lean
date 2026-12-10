import Terrane.Cache.Layout
import Terrane.Format.Manifest
import Terrane.Store

/-!
# The cache surfaces over the real file store

The cache surfaces read and write file bytes through a content store whose
round-trip property says what was written reads back. This module constructs
two non-vacuous instantiations:

* **Abstract collision-free store (`ReadsWith`, `storedWith`)**: parameterized
  over any `hash : Hash` with `CollisionFree hash` (genuinely inhabited by
  `Store.plain_collisionFree` via `readsWith_plain_inhabited`), avoiding any
  pigeonhole impossibility on fixed-width digests over infinite inputs.
* **Concrete finite-domain BLAKE3 store (`ReadsFor`, `ObjectsDistinct`,
  `FiniteContents`, `storedFor`)**: scoped to any concrete finite file list
  `files` whose emitted BLAKE3 objects have distinct `(id, body)` pairs
  (`ObjectsDistinct files`), genuinely inhabited by a computable finite lookup
  table (`readsFor_inhabited_of_distinct`, `readsFor_nil_inhabited`).

## Theorems

* `readsWith_of_holds`: every representable file whose objects the source holds
  reads back under `hash`.
* `readsWith_inhabited`, `readsWith_plain_inhabited`: `ReadsWith hash` is
  inhabited for every `CollisionFree hash` (in particular `Store.plain`).
* `storedWith_file`, `storedWith_canonical`: `storedWith` writes the exact
  `Format.Manifest.storeWith` reference and reads canonically.
* `readsFor_of_holds`, `readsFor_inhabited_of_distinct`,
  `readsFor_nil_inhabited`: finite-domain concrete BLAKE3 stores are genuinely
  inhabited whenever emitted objects are distinct.
* `storedFor_file`, `storedFor_canonical`: `storedFor` writes the concrete
  `Format.Manifest.store` reference and reads canonically.
-/

namespace Terrane.Cache.Store

/-! ## Abstract collision-free store (`ReadsWith`) -/

/-- A source returns every file representable under `hash` from its stored
reference. -/
def ReadsWith (hash : Hash) (fetch : Content.Fetch) : Prop :=
  ∀ bytes,
    (Format.Gear.profile.min < bytes.length →
      Format.Manifest.Representable
        (Content.Manifest.of hash (Chunker.chunk Format.Gear.profile bytes))) →
    Format.Manifest.readWith hash fetch (Format.Manifest.storeWith hash bytes).1 = some bytes

/-- A representable file reads back under `hash` from any source holding the
objects `storeWith hash` wrote for it. -/
theorem readsWith_of_holds {hash : Hash} {fetch : Content.Fetch} {bytes : Bytes}
    (ok : Format.Gear.profile.min < bytes.length →
      Format.Manifest.Representable
        (Content.Manifest.of hash (Chunker.chunk Format.Gear.profile bytes)))
    (holds : ∀ o ∈ (Format.Manifest.storeWith hash bytes).2, fetch o.id = some o.body) :
    Format.Manifest.readWith hash fetch (Format.Manifest.storeWith hash bytes).1 = some bytes :=
  Format.Manifest.readWith_store ok holds

private theorem storeWith_object_id (hash : Hash) (bytes : Bytes) :
    ∀ o ∈ (Format.Manifest.storeWith hash bytes).2, o.id = hash o.kind o.body := by
  intro o ho
  unfold Format.Manifest.storeWith Content.store at ho
  split at ho
  · simp only [List.mem_singleton] at ho
    subst ho; rfl
  · simp only [List.mem_cons, List.mem_map] at ho
    rcases ho with rfl | ⟨c, _, rfl⟩ <;> rfl

/-- `ReadsWith hash` is genuinely inhabited for every collision-free `hash`. -/
theorem readsWith_inhabited {hash : Hash} (free : CollisionFree hash) :
    ∃ fetch, ReadsWith hash fetch := by
  classical
  let fetch : Content.Fetch := fun d =>
    if h : ∃ bytes, ∃ o ∈ (Format.Manifest.storeWith hash bytes).2, o.id = d then
      some (Classical.choose (Classical.choose_spec h)).body
    else none
  refine ⟨fetch, fun bytes ok => readsWith_of_holds ok fun o ho => ?_⟩
  have hEx : ∃ bs, ∃ o' ∈ (Format.Manifest.storeWith hash bs).2, o'.id = o.id := ⟨bytes, o, ho, rfl⟩
  simp only [fetch, hEx, ↓reduceDIte, Option.some.injEq]
  let bs' := Classical.choose hEx
  let hBs' := Classical.choose_spec hEx
  let o' := Classical.choose hBs'
  have ho' : o' ∈ (Format.Manifest.storeWith hash bs').2 ∧ o'.id = o.id := Classical.choose_spec hBs'
  have hId1 : o'.id = hash o'.kind o'.body := storeWith_object_id hash bs' o' ho'.1
  have hId2 : o.id = hash o.kind o.body := storeWith_object_id hash bytes o ho
  exact (free o'.kind o.kind o'.body o.body (hId1.symm.trans (ho'.2.trans hId2))).2

/-- Concrete non-vacuity witness: `ReadsWith Store.plain` is inhabited. -/
theorem readsWith_plain_inhabited : ∃ fetch, ReadsWith Terrane.Store.plain fetch :=
  readsWith_inhabited Terrane.Store.plain_collisionFree

/-- A content store parameterized over `hash` whose round-trip guarantee covers
every file representable under `hash`. -/
structure RepresentableContents (hash : Hash) where
  /-- The bytes a content reference names, when the store holds them. -/
  read : ContentRef → Option Bytes
  /-- Stores bytes and returns their reference. -/
  write : Bytes → ContentRef
  /-- Every representable file reads back after writing. -/
  round : ∀ bytes,
    (Format.Gear.profile.min < bytes.length →
      Format.Manifest.Representable
        (Content.Manifest.of hash (Chunker.chunk Format.Gear.profile bytes))) →
    read (write bytes) = some bytes

/-- A regular, non-executable file holding `bytes`. -/
def RepresentableContents.file {hash : Hash} (contents : RepresentableContents hash)
    (bytes : Bytes) : Node :=
  .file false bytes.length (contents.write bytes)

/-- The file store under `hash` as the cache surfaces see it. -/
def storedWith (hash : Hash) (fetch : Content.Fetch) (reads : ReadsWith hash fetch) :
    RepresentableContents hash where
  read := Format.Manifest.readWith hash fetch
  write bytes := (Format.Manifest.storeWith hash bytes).1
  round := reads

/-- A file node written through `storedWith` holds the `storeWith` reference. -/
theorem storedWith_file (hash : Hash) (fetch : Content.Fetch) (reads : ReadsWith hash fetch)
    (bytes : Bytes) :
    (storedWith hash fetch reads).file bytes =
      .file false bytes.length (Format.Manifest.storeWith hash bytes).1 :=
  rfl

/-- A reference that reads through `storedWith` is the reference written for
the bytes read. -/
theorem storedWith_canonical (hash : Hash) (fetch : Content.Fetch) (reads : ReadsWith hash fetch)
    {ref : ContentRef} {bytes : Bytes} (read : (storedWith hash fetch reads).read ref = some bytes) :
    (storedWith hash fetch reads).write bytes = ref :=
  Format.Manifest.readWith_canonical read

/-! ## Concrete finite-domain BLAKE3 store (`ReadsFor`, `FiniteContents`) -/

/-- A file of at most `Format.Manifest.maxFileSize` bytes reads back under
concrete BLAKE3 `Format.Manifest.store` from any source holding its objects. -/
theorem reads_of_holds {fetch : Content.Fetch} {bytes : Bytes}
    (small : bytes.length ≤ Format.Manifest.maxFileSize)
    (holds : ∀ o ∈ (Format.Manifest.store bytes).2, fetch o.id = some o.body) :
    Format.Manifest.read fetch (Format.Manifest.store bytes).1 = some bytes :=
  Format.Manifest.read_store small holds

/-- The source returns every representable file in a concrete finite list
`files` (each at most `Format.Manifest.maxFileSize` bytes) from its stored
BLAKE3 reference. -/
def ReadsFor (files : List Bytes) (fetch : Content.Fetch) : Prop :=
  ∀ bytes ∈ files, bytes.length ≤ Format.Manifest.maxFileSize →
    Format.Manifest.read fetch (Format.Manifest.store bytes).1 = some bytes

/-- Every representable file in `files` reads back from a source that holds the
objects `Format.Manifest.store` wrote for it. -/
theorem readsFor_of_holds {files : List Bytes} {fetch : Content.Fetch}
    (holds : ∀ bytes ∈ files, bytes.length ≤ Format.Manifest.maxFileSize →
      ∀ o ∈ (Format.Manifest.store bytes).2, fetch o.id = some o.body) :
    ReadsFor files fetch :=
  fun bytes hMem small => reads_of_holds small (holds bytes hMem small)

/-- No two emitted objects across `files` share an identifier with different
bodies (a concrete, checkable condition for any finite file set). -/
def ObjectsDistinct (files : List Bytes) : Prop :=
  let objs := files.flatMap fun bs => (Format.Manifest.store bs).2
  ∀ o₁ ∈ objs, ∀ o₂ ∈ objs, o₁.id = o₂.id → o₁.body = o₂.body

private theorem list_lookup_eq_some_of_mem_agree {α β : Type} [BEq α] [LawfulBEq α]
    {table : List (α × β)} {k : α} {v : β}
    (hMem : (k, v) ∈ table)
    (hAgree : ∀ v', (k, v') ∈ table → v' = v) :
    table.lookup k = some v := by
  induction table with
  | nil => cases hMem
  | cons hd tl ih =>
    obtain ⟨k', v'⟩ := hd
    simp only [List.lookup]
    by_cases hEq : k == k'
    · rw [hEq]
      have hk : k = k' := beq_iff_eq.mp hEq
      subst hk
      exact congrArg some (hAgree v' List.mem_cons_self)
    · simp only [Bool.not_eq_true] at hEq
      rw [hEq]
      rcases List.mem_cons.mp hMem with hHd | hTl
      · cases hHd; simp at hEq
      · exact ih hTl (fun w hw => hAgree w (List.mem_cons_of_mem _ hw))

/-- Constructive finite-domain inhabitance of `ReadsFor`: whenever the finite
file set `files` has `ObjectsDistinct files`, the computable finite lookup
table built directly from `Format.Manifest.store` satisfies `ReadsFor files`. -/
theorem readsFor_inhabited_of_distinct {files : List Bytes} (distinct : ObjectsDistinct files) :
    ∃ fetch, ReadsFor files fetch := by
  let objs : List Content.Object := files.flatMap fun bs => (Format.Manifest.store bs).2
  let table : List (Digest × Bytes) := objs.map fun o => (o.id, o.body)
  refine ⟨fun d => table.lookup d, readsFor_of_holds fun bytes hMem _ o ho => ?_⟩
  have hoObjs : o ∈ objs := List.mem_flatMap.mpr ⟨bytes, hMem, ho⟩
  have hoTable : (o.id, o.body) ∈ table := List.mem_map.mpr ⟨o, hoObjs, rfl⟩
  refine list_lookup_eq_some_of_mem_agree hoTable fun v' hv' => ?_
  obtain ⟨o', ho'Objs, hPair⟩ := List.mem_map.mp hv'
  obtain ⟨hIdEq, hBodyEq⟩ := Prod.mk.inj hPair
  subst hBodyEq
  exact distinct o' ho'Objs o hoObjs hIdEq

/-- Trivial non-vacuity witness: `ReadsFor []` is inhabited. -/
theorem readsFor_nil_inhabited : ∃ fetch, ReadsFor [] fetch :=
  readsFor_inhabited_of_distinct (by intro o₁ h1; simp at h1)

/-- A concrete BLAKE3 content store whose round-trip guarantee is scoped to a
finite domain `files` of representable files (at most `maxFileSize` bytes). -/
structure FiniteContents (files : List Bytes) where
  /-- The bytes a content reference names, when the store holds them. -/
  read : ContentRef → Option Bytes
  /-- Stores bytes and returns their reference. -/
  write : Bytes → ContentRef
  /-- Every representable file in `files` reads back after writing. -/
  round : ∀ bytes ∈ files, bytes.length ≤ Format.Manifest.maxFileSize →
    read (write bytes) = some bytes

/-- A regular, non-executable file holding `bytes`. -/
def FiniteContents.file {files : List Bytes} (contents : FiniteContents files)
    (bytes : Bytes) : Node :=
  .file false bytes.length (contents.write bytes)

/-- The concrete BLAKE3 file store scoped to a finite file list `files`. -/
def storedFor (files : List Bytes) (fetch : Content.Fetch) (reads : ReadsFor files fetch) :
    FiniteContents files where
  read := Format.Manifest.read fetch
  write bytes := (Format.Manifest.store bytes).1
  round := reads

/-- A file node written through `storedFor` holds the concrete store reference. -/
theorem storedFor_file (files : List Bytes) (fetch : Content.Fetch) (reads : ReadsFor files fetch)
    (bytes : Bytes) :
    (storedFor files fetch reads).file bytes =
      .file false bytes.length (Format.Manifest.store bytes).1 :=
  rfl

/-- A reference that reads through `storedFor` is the reference written for the
bytes read. -/
theorem storedFor_canonical (files : List Bytes) (fetch : Content.Fetch)
    (reads : ReadsFor files fetch) {ref : ContentRef} {bytes : Bytes}
    (read : (storedFor files fetch reads).read ref = some bytes) :
    (storedFor files fetch reads).write bytes = ref :=
  Format.Manifest.read_canonical read

end Terrane.Cache.Store
