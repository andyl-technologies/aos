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
source does find them: every file reads back from its stored reference.
`reads_of_holds` discharges that for one file from two facts, that the file
is shorter than 2^64 bytes and that the source holds the objects `store`
wrote. No real file is longer, so a deployment's obligation is only that
its object store keeps what it was given.

## Theorems

* `reads_of_holds`: a file under 2^64 bytes whose objects the source holds
  reads back.
* `stored_file`: a file node written through `stored` holds the reference
  `Format.Manifest.store` gives its bytes.
* `stored_canonical`: a reference that reads through `stored` is the one
  `stored` writes for the bytes read, so equal files are equal nodes.
-/

namespace Terrane.Cache.Store

/-- The source returns every file from its stored reference. -/
def Reads (fetch : Content.Fetch) : Prop :=
  ∀ bytes, Format.Manifest.read fetch (Format.Manifest.store bytes).1 = some bytes

/-- A file shorter than 2^64 bytes reads back from a source that holds the
objects `store` wrote for it. -/
theorem reads_of_holds {fetch : Content.Fetch} {bytes : Bytes}
    (small : bytes.length < Cbor.limit)
    (holds : ∀ o ∈ (Format.Manifest.store bytes).2, fetch o.id = some o.body) :
    Format.Manifest.read fetch (Format.Manifest.store bytes).1 = some bytes :=
  Format.Manifest.read_store small holds

/-- The real file store as the cache surfaces see it. -/
def stored (fetch : Content.Fetch) (reads : Reads fetch) : Contents where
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
