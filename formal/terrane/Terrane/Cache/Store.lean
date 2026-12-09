import Terrane.Cache.Layout
import Terrane.Format.Manifest

/-!
# The cache surfaces over the real file store

The cache surfaces read and write file bytes through `Cache.Contents`, which
asks one thing of a store: what was written reads back. This module builds
that record from the real store, `Format.Manifest.store` and
`Format.Manifest.read`: the production chunker, BLAKE3 identifiers, and the
CBOR manifest.

The real store reads through a source of bodies, `Content.Fetch`. Writing
puts a file's objects where the source finds them. `Reads` says the source
finds every representable file up to `Format.Manifest.maxFileSize`
(`381300 * 262144` ≈ 93.1 GiB, the maximum file guaranteed to fit inside
`Pack.maxDecompressed .manifest` = 16 MiB), while `ReadsFor files` scopes the
same guarantee to a concrete finite file domain `files` (genuinely inhabited
by a computable finite lookup table without pigeonhole bounds over all
representable files). `reads_of_holds` and `readsFor_of_holds` discharge
round-trip reading from size bounds and object presence; `reads_inhabited` and
`readsFor_inhabited` witness satisfiability modulo `Blake3Collision`.

## Theorems

* `reads_of_holds`: a file of at most `Format.Manifest.maxFileSize` bytes whose
  objects the source holds reads back.
* `reads_inhabited`: either `Reads` is inhabited or a `Blake3Collision` exists.
* `readsFor_of_holds`: every representable file in a finite file list whose
  objects the source holds reads back.
* `readsFor_inhabited`: constructively builds a finite lookup-table `fetch`
  satisfying `ReadsFor files fetch`, or exhibits a `Blake3Collision`.
* `stored_file`: a file node written through `stored` holds the reference
  `Format.Manifest.store` gives its bytes.
* `stored_canonical`: a reference that reads through `stored` is the one
  `stored` writes for the bytes read, so equal files are equal nodes.
-/

namespace Terrane.Cache.Store

/-- The source returns every representable file (at most
`Format.Manifest.maxFileSize` bytes) from its stored reference. -/
def Reads (fetch : Content.Fetch) : Prop :=
  ∀ bytes, bytes.length ≤ Format.Manifest.maxFileSize →
    Format.Manifest.read fetch (Format.Manifest.store bytes).1 = some bytes

/-- A file of at most `Format.Manifest.maxFileSize` bytes reads back from a
source that holds the objects `store` wrote for it. -/
theorem reads_of_holds {fetch : Content.Fetch} {bytes : Bytes}
    (small : bytes.length ≤ Format.Manifest.maxFileSize)
    (holds : ∀ o ∈ (Format.Manifest.store bytes).2, fetch o.id = some o.body) :
    Format.Manifest.read fetch (Format.Manifest.store bytes).1 = some bytes :=
  Format.Manifest.read_store small holds

/-- Every object emitted by `Format.Manifest.store` has `o.id = Ident.id o.kind o.body`. -/
private theorem store_object_id (bytes : Bytes) :
    ∀ o ∈ (Format.Manifest.store bytes).2, o.id = Ident.id o.kind o.body := by
  intro o ho
  unfold Format.Manifest.store Content.store at ho
  split at ho
  · simp only [List.mem_singleton] at ho
    subst ho; rfl
  · simp only [List.mem_cons, List.mem_map] at ho
    rcases ho with rfl | ⟨c, _, rfl⟩ <;> rfl

/-- Either `Reads` is inhabited (an oracle object store holding every object
emitted by `Format.Manifest.store` for files up to `Format.Manifest.maxFileSize`
reads back every such file), or a `Blake3Collision` exists. -/
theorem reads_inhabited : (∃ fetch, Reads fetch) ∨ Blake3Collision := by
  classical
  by_cases hColl : Blake3Collision
  · exact .inr hColl
  · refine .inl ?_
    let fetch : Content.Fetch := fun d =>
      if h : ∃ bytes, bytes.length ≤ Format.Manifest.maxFileSize ∧
          ∃ o ∈ (Format.Manifest.store bytes).2, o.id = d then
        some (Classical.choose (Classical.choose_spec h).2).body
      else none
    refine ⟨fetch, fun bytes small => reads_of_holds small fun o ho => ?_⟩
    have hEx : ∃ bs, bs.length ≤ Format.Manifest.maxFileSize ∧
        ∃ o' ∈ (Format.Manifest.store bs).2, o'.id = o.id := ⟨bytes, small, o, ho, rfl⟩
    simp only [fetch, hEx, ↓reduceDIte, Option.some.injEq]
    let bs' := Classical.choose hEx
    let hBs' := Classical.choose_spec hEx
    let o' := Classical.choose hBs'.2
    have ho' : o' ∈ (Format.Manifest.store bs').2 ∧ o'.id = o.id := Classical.choose_spec hBs'.2
    have hId1 : o'.id = Ident.id o'.kind o'.body := store_object_id bs' o' ho'.1
    have hId2 : o.id = Ident.id o.kind o.body := store_object_id bytes o ho
    rcases Ident.collisionFree (hId1.symm.trans (ho'.2.trans hId2)) with hEq | hC
    · exact hEq.2
    · exact absurd hC hColl

/-- The source returns every representable file in a concrete finite list
`files` (each at most `Format.Manifest.maxFileSize` bytes) from its stored
reference. Scoped to a finite domain, `ReadsFor` avoids pigeonhole bounds on
256-bit digests over all representable files. -/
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

/-- Constructive finite-domain inhabitance of `ReadsFor`: for any finite file
list `files`, either the concrete finite lookup table built directly from the
objects emitted by `Format.Manifest.store` satisfies `ReadsFor files`, or two
emitted objects constructively exhibit a `Blake3Collision`. -/
theorem readsFor_inhabited (files : List Bytes) :
    (∃ fetch, ReadsFor files fetch) ∨ Blake3Collision := by
  let objs : List Content.Object := files.flatMap fun bs => (Format.Manifest.store bs).2
  let table : List (Digest × Bytes) := objs.map fun o => (o.id, o.body)
  have hObjId : ∀ o ∈ objs, o.id = Ident.id o.kind o.body := by
    intro o ho
    obtain ⟨bs, _, hoBs⟩ := List.mem_flatMap.mp ho
    exact store_object_id bs o hoBs
  by_cases hDiff : ∃ o₁ ∈ objs, ∃ o₂ ∈ objs, o₁.id = o₂.id ∧ o₁.body ≠ o₂.body
  · obtain ⟨o₁, h1, o₂, h2, hSameId, hNeBody⟩ := hDiff
    have hIdEq : Ident.id o₁.kind o₁.body = Ident.id o₂.kind o₂.body :=
      (hObjId o₁ h1).symm.trans (hSameId.trans (hObjId o₂ h2))
    rcases Ident.collisionFree hIdEq with hEq | hColl
    · exact absurd hEq.2 hNeBody
    · exact .inr hColl
  · refine .inl ⟨fun d => table.lookup d, readsFor_of_holds fun bytes hMem _ o ho => ?_⟩
    have hoObjs : o ∈ objs := List.mem_flatMap.mpr ⟨bytes, hMem, ho⟩
    have hoTable : (o.id, o.body) ∈ table := List.mem_map.mpr ⟨o, hoObjs, rfl⟩
    refine list_lookup_eq_some_of_mem_agree hoTable fun v' hv' => ?_
    obtain ⟨o', ho'Objs, hPair⟩ := List.mem_map.mp hv'
    obtain ⟨hIdEq, hBodyEq⟩ := Prod.mk.inj hPair
    subst hBodyEq
    by_cases hEq : o'.body = o.body
    · exact hEq
    · exact absurd ⟨o', ho'Objs, o, hoObjs, hIdEq, hEq⟩ hDiff

/-- A content store whose round-trip guarantee is scoped to representable files
of at most `bound` bytes (such as `Format.Manifest.maxFileSize`). -/
structure BoundedContents (bound : Nat) where
  /-- The bytes a content reference names, when the store holds them. -/
  read : ContentRef → Option Bytes
  /-- Stores bytes and returns their reference. -/
  write : Bytes → ContentRef
  /-- Every file up to `bound` bytes reads back after writing. -/
  round : ∀ bytes, bytes.length ≤ bound → read (write bytes) = some bytes

/-- A regular, non-executable file holding `bytes`. -/
def BoundedContents.file {bound : Nat} (contents : BoundedContents bound) (bytes : Bytes) : Node :=
  .file false bytes.length (contents.write bytes)

/-- The real file store as the cache surfaces see it, scoped to
`Format.Manifest.maxFileSize`. -/
def stored (fetch : Content.Fetch) (reads : Reads fetch) :
    BoundedContents Format.Manifest.maxFileSize where
  read := Format.Manifest.read fetch
  write bytes := (Format.Manifest.store bytes).1
  round := reads

/-- A file node written through `stored` holds the real store's reference. -/
theorem stored_file (fetch : Content.Fetch) (reads : Reads fetch) (bytes : Bytes) :
    (stored fetch reads).file bytes =
      .file false bytes.length (Format.Manifest.store bytes).1 :=
  rfl

/-- A reference that reads is the reference written for the bytes read. Two
files with the same bytes therefore have the same reference in every cache
tree. -/
theorem stored_canonical (fetch : Content.Fetch) (reads : Reads fetch) {ref : ContentRef}
    {bytes : Bytes} (read : (stored fetch reads).read ref = some bytes) :
    (stored fetch reads).write bytes = ref :=
  Format.Manifest.read_canonical read

end Terrane.Cache.Store
