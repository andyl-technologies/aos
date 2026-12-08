import Terrane.Ident
import Terrane.Chunker

/-!
# The production chunker profile

`Terrane.Chunker` cuts a file by a rule that takes a gear table: one 64-bit
word per byte value. This module fixes that table, and with it the one
profile every store uses.

The table is not chosen by hand and is not stored anywhere. It is derived
from a constant:

```text
seed  = "terrane-gear-v1" ++ [0x00]                     16 bytes
bytes = the first 2048 bytes of BLAKE3's extended output over seed
gear b = the little-endian 64-bit word at bytes[8 * b .. 8 * b + 8]
```

There is no per-store seed. The same bytes are cut at the same places in
every store, by every writer, which is what lets stores exchange chunks and
lets a reader check a manifest's boundaries without asking the writer for
anything.

The production profile is `Chunker.production gear`: at least 262144 bytes
are skipped before the first cut can fire, the harder mask applies up to
1048576 bytes, and a chunk is cut at 4194304 bytes regardless.

## What an implementer must do

Compute the 2048 bytes once, at build time or at start, and keep the 256
words in a table indexed by the byte. Check the table against the `gear`
vectors before using it: one wrong word changes every chunk boundary and
therefore every identifier of a large file.

## Theorems

* `tableBytes_length`: the derived output is 2048 bytes.
* `table_size`: the table has 256 words.
* `gear_eq`: entry `b` is the word at offset `8 * b` of the derived output.
* `profile_wellFormed`: the production profile is a usable profile, so every
  `Chunker` theorem applies to it.
* `profile_sizes`: its three sizes.
-/

namespace Terrane.Format.Gear

/-- What the table is derived from: the domain string and a zero byte. -/
def seed : Bytes := Ident.ascii "terrane-gear-v1" ++ [0x00]

/-- The 2048 bytes the table is read from: BLAKE3's extended output over
`seed`. -/
def tableBytes : Bytes := Blake3.hash seed 2048

/-- The number the first eight bytes of `bytes` denote, least significant
byte first. Missing bytes count as zero. -/
def wordAt (bytes : Bytes) : UInt64 :=
  (bytes.take 8).foldr (fun b acc => b.toUInt64 + (acc <<< 8)) 0

/-- The gear table: word `i` is read from `tableBytes` at offset `8 * i`. It
is a constant, computed once. -/
def table : Array UInt64 :=
  Array.ofFn (n := 256) fun i => wordAt (tableBytes.drop (8 * i.val))

/-- The gear word of a byte. -/
def gear (b : UInt8) : UInt64 := table[b.toNat]!

/-- The production profile: the production sizes and masks over `gear`. This
is the profile of every file in every store. -/
def profile : Chunker.Profile := Chunker.production gear

/-- The derived output is 2048 bytes: eight for each of the 256 words. -/
theorem tableBytes_length : tableBytes.length = 2048 :=
  Blake3.hash_length seed 2048

/-- The table has one word per byte value. -/
theorem table_size : table.size = 256 := by
  simp [table]

/-- Reading inside an array built from a function gives the function's
value. -/
theorem getElem!_ofFn {n : Nat} (f : Fin n → UInt64) (i : Nat) (inside : i < n) :
    (Array.ofFn f)[i]! = f ⟨i, inside⟩ := by
  simp [inside]

/-- Entry `b` of the table is the little-endian word at offset `8 * b` of the
derived output. -/
theorem gear_eq (b : UInt8) : gear b = wordAt (tableBytes.drop (8 * b.toNat)) := by
  unfold gear table
  exact getElem!_ofFn _ b.toNat b.toNat_lt

/-- The production profile is well-formed, so every theorem of `Chunker`
that asks for a well-formed profile holds for it. -/
theorem profile_wellFormed : profile.WellFormed :=
  Chunker.production_wellFormed gear

/-- The production sizes: 256 KiB, 1 MiB, 4 MiB. -/
theorem profile_sizes :
    profile.min = 262144 ∧ profile.target = 1048576 ∧ profile.max = 4194304 :=
  ⟨rfl, rfl, rfl⟩

end Terrane.Format.Gear
