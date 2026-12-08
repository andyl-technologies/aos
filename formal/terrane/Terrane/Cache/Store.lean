import Terrane.Cache.Layout
import Terrane.Format.Manifest

/-!
# The cache surfaces over the real file store

The cache surfaces read and write file bytes through `Cache.Contents`, which
asks one thing of a store: what was written reads back. This module builds
that record from the real store, `Format.Manifest.store` and
`Format.Manifest.read`: the production chunker, SHA-256 identifiers, and the
CBOR manifest.

The real store reads through a source of bodies, `Content.Fetch`. Writing
puts a file's objects where the source finds them, and `Reads` says the
source finds every representable file up to `Format.Manifest.maxFileSize`
(`381300 * 262144` ≈ 93.1 GiB, the maximum file guaranteed to fit inside
`Pack.maxDecompressed .manifest` = 16 MiB). `reads_of_holds` discharges that
for one file from two facts: `bytes.length ≤ Format.Manifest.maxFileSize` and
the source holds the objects `store` wrote. `reads_inhabited` witnesses that either `Reads` is satisfiable or a
`Blake3Collision` exists.

## Theorems

* `reads_of_holds`: a file of at most `Format.Manifest.maxFileSize` bytes whose
  objects the source holds reads back.
* `reads_inhabited`: either `Reads` is inhabited or a `Blake3Collision` exists.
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
