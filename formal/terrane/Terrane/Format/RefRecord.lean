import Terrane.Refs
import Terrane.Format.Manifest

/-!
# The ref record

A ref's value is one small object under the key `<domain>/refs/<name>`. It
is the only object in a store that is ever replaced, and it is replaced only
by compare-and-swap. This module fixes its bytes and the entity tag a
gateway reports for it.

```text
record  = [target, seq, epoch, [retired, ...]]
target  = [0, commitId]       the ref points at this commit; commitId is bytes (32)
        | [1]                 the ref was deleted
seq     = uint                the number of writes to this name, this one included
epoch   = uint                the fencing epoch
retired = [commitId, time]    a commit the ref stopped reaching, and when; newest first
```

The retired list is always present and may be empty.

The record is `Refs.Record`; nothing is added to it. The rules for which
record may replace which are `Refs.allowed`.

## The entity tag

The tag of a record is its `seq` in decimal: ASCII digits, no sign, no
leading zero, `0` for zero (`tag`). The gateway sends it as the `ETag` of
`GET /v1/<domain>/refs/<name>` and compares it, byte for byte, with the
`If-Match` of a `PUT`. HTTP's quotation marks around an entity tag belong to
the header syntax and are not part of `tag`.

A name's `seq` rises by one with every accepted write and never restarts,
so among all the records one name has ever held, a tag names at most one
(`tag_unique`). A conditional write that names a tag therefore replaces the
record its writer read, or nothing.

## What an implementer must do

* Write a record with `encode`; read one with `decode` and refuse anything
  else, including a record without its retired list, a deleted target with
  trailing items, and a commit identifier that is not 32 bytes.
* Report `tag record` as the entity tag. Do not use the object store's own
  entity tag for the HTTP protocol: it differs between backends.

## Theorems

* `valid_iff`: a record is valid exactly when its numbers are below 2^64 and
  its commit identifiers are 32 bytes.
* `decode_encode`, `encode_of_decode`: the round trip, in both directions.
* `encode_injective`: different records have different bytes.
* `readDecimal_decimal`, `decimal_injective`: different numbers have
  different decimal texts.
* `tag_eq_iff`: two records have the same tag exactly when they have the
  same `seq`.
* `Chain.tag_unique`, `tag_unique`: two accepted writes to one name that
  stored records with the same tag stored the same record.
* `tag_current`: if a name's current record has the tag an accepted write
  stored, it is the record that write stored.
-/

namespace Terrane.Format.RefRecord

open Refs

/-! ## The layout -/

/-- A target as a value: `[0, commitId]` or `[1]`. -/
def targetValue : Target → Cbor.Value
  | .commit id => .array [.uint 0, digestValue id]
  | .deleted => .array [.uint 1]

/-- Reads a target. -/
def readTarget : Cbor.Value → Option Target
  | .array [.uint 0, id] => (readDigest id).map .commit
  | .array [.uint 1] => some .deleted
  | _ => none

/-- One retired commit as a value: `[commitId, time]`. -/
def retiredValue (entry : Digest × Nat) : Cbor.Value :=
  .array [digestValue entry.1, .uint entry.2]

/-- Reads one retired commit. -/
def readRetired : Cbor.Value → Option (Digest × Nat)
  | .array [id, .uint time] => (readDigest id).map (·, time)
  | _ => none

/-- The ref record layout: `[target, seq, epoch, [[commitId, time], ...]]`. -/
def layout : Layout Record where
  toValue r :=
    .array [targetValue r.target, .uint r.seq, .uint r.epoch, .array (r.retired.map retiredValue)]
  fromValue
    | .array [target, .uint seq, .uint epoch, .array retired] =>
      (readTarget target).bind fun target =>
      (traverse readRetired retired).map fun retired => ⟨target, seq, epoch, retired⟩
    | _ => none

/-- The bytes of a ref record. -/
def encode (record : Record) : Bytes := layout.encode record

/-- The ref record some bytes hold, or `none` if they are not exactly one. -/
def decode (bytes : Bytes) : Option Record := layout.decode bytes

/-- A record that can be stored: `seq`, `epoch`, the number of retired
commits, and every time are below 2^64, and every commit identifier is 32
bytes. -/
structure Representable (record : Record) : Prop where
  /-- `seq` is below 2^64. -/
  seq : record.seq < Cbor.limit
  /-- `epoch` is below 2^64. -/
  epoch : record.epoch < Cbor.limit
  /-- A target commit identifier is 32 bytes. -/
  target : ∀ id, record.target = .commit id → id.bytes.length = 32
  /-- The number of retired commits is below 2^64. -/
  retiredCount : record.retired.length < Cbor.limit
  /-- Every retired commit identifier is 32 bytes and its time is below
  2^64. -/
  retired : ∀ entry ∈ record.retired, entry.1.bytes.length = 32 ∧ entry.2 < Cbor.limit

/-- A target is read back exactly when its commit identifier, if it has one,
is 32 bytes. -/
theorem readTarget_targetValue_iff (target : Target) :
    readTarget (targetValue target) = some target ↔
      ∀ id, target = .commit id → id.bytes.length = 32 := by
  cases target <;> simp [readTarget, targetValue, readDigest, digestValue]

/-- A value read as a target is that target's value. -/
theorem targetValue_of_readTarget {v : Cbor.Value} {target : Target}
    (h : readTarget v = some target) : targetValue target = v := by
  unfold readTarget at h
  split at h
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨id, read, rfl⟩ := h
    simp [targetValue, digestValue_of_readDigest read]
  · cases h
    rfl
  · cases h

/-- A retired commit is read back exactly when its identifier is 32 bytes. -/
theorem readRetired_retiredValue_iff (entry : Digest × Nat) :
    readRetired (retiredValue entry) = some entry ↔ entry.1.bytes.length = 32 := by
  simp [readRetired, retiredValue, readDigest, digestValue]

/-- A value read as a retired commit is that entry's value. -/
theorem retiredValue_of_readRetired (v : Cbor.Value) (entry : Digest × Nat)
    (h : readRetired v = some entry) : retiredValue entry = v := by
  unfold readRetired at h
  split at h
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨id, read, rfl⟩ := h
    simp [retiredValue, digestValue_of_readDigest read]
  · cases h

/-- The ref record layout reads only what it writes. -/
theorem exact : layout.Exact := by
  intro v record h
  simp only [layout] at h
  split at h
  · simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
    obtain ⟨target, readTarget, retired, readRetired, rfl⟩ := h
    simp [layout, targetValue_of_readTarget readTarget,
      traverse_inv retiredValue_of_readRetired readRetired]
  · cases h

/-- A representable record is valid. -/
theorem valid_of {record : Record} (ok : Representable record) : layout.Valid record := by
  have four := lt_limit (n := 4) (by omega)
  have digest := lt_limit (n := 32) (by omega)
  have retiredRead : traverse readRetired (record.retired.map retiredValue) = some record.retired :=
    traverse_self_iff.mpr fun entry member =>
      (readRetired_retiredValue_iff entry).mpr (ok.retired entry member).1
  have targetWritten : (targetValue record.target).wellFormed = true := by
    cases shape : record.target with
    | commit id =>
      simp only [targetValue, digestValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
        List.length_cons, List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq,
        ok.target id shape]
      omega
    | deleted =>
      simp only [targetValue, Cbor.Value.wellFormed, Cbor.wellFormedItems, List.length_cons,
        List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
      omega
  constructor
  · simp only [layout, targetWritten, Cbor.Value.wellFormed, Cbor.wellFormedItems,
      Cbor.wellFormedItems_iff, List.length_cons, List.length_nil, List.length_map, List.mem_map,
      Bool.and_true, Bool.and_eq_true, decide_eq_true_eq, true_and]
    refine ⟨four, ok.seq, ok.epoch, ok.retiredCount, ?_⟩
    rintro v ⟨entry, member, rfl⟩
    have ⟨whole, timeSmall⟩ := ok.retired entry member
    simp only [retiredValue, digestValue, whole, Cbor.Value.wellFormed, Cbor.wellFormedItems,
      List.length_cons, List.length_nil, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
    omega
  · simp [layout, (readTarget_targetValue_iff _).mpr ok.target, retiredRead]

/-- A valid record is representable. -/
theorem representable_of {record : Record} (valid : layout.Valid record) :
    Representable record := by
  obtain ⟨wellFormed, read⟩ := valid
  simp only [layout, Option.bind_eq_some_iff, Option.map_eq_some_iff] at read
  obtain ⟨target, readTarget, retired, readRetired, same⟩ := read
  have targetWhole := (readTarget_targetValue_iff record.target).mp (by rw [readTarget, ← same])
  have retiredWhole := traverse_self_iff.mp
    (show traverse RefRecord.readRetired (record.retired.map retiredValue) = some record.retired by
      rw [readRetired, ← same])
  simp only [layout, Cbor.Value.wellFormed, Cbor.wellFormedItems, Cbor.wellFormedItems_iff,
    List.length_map, List.mem_map, Bool.and_true, Bool.and_eq_true, decide_eq_true_eq]
    at wellFormed
  obtain ⟨_, _, seqSmall, epochSmall, count, each⟩ := wellFormed
  refine ⟨seqSmall, epochSmall, targetWhole, count, fun entry member =>
    ⟨(readRetired_retiredValue_iff entry).mp (retiredWhole entry member), ?_⟩⟩
  have written := each _ ⟨entry, member, rfl⟩
  simp only [retiredValue, Cbor.Value.wellFormed, Cbor.wellFormedItems, Bool.and_true,
    Bool.and_eq_true, decide_eq_true_eq] at written
  exact written.2.2

/-- A record is valid exactly when it is representable. -/
theorem valid_iff (record : Record) : layout.Valid record ↔ Representable record :=
  ⟨representable_of, valid_of⟩

/-- A representable record is read back from its bytes. -/
theorem decode_encode {record : Record} (ok : Representable record) :
    decode (encode record) = some record :=
  layout.decode_encode ((valid_iff record).mpr ok)

/-- Bytes that decode as a record are its encoding, and it is
representable. -/
theorem encode_of_decode {bytes : Bytes} {record : Record} (h : decode bytes = some record) :
    encode record = bytes ∧ Representable record :=
  ⟨(Layout.encode_of_decode exact h).1,
    (valid_iff record).mp (Layout.encode_of_decode exact h).2⟩

/-- Different representable records have different bytes. -/
theorem encode_injective {a b : Record} (okA : Representable a) (okB : Representable b)
    (same : encode a = encode b) : a = b :=
  layout.encode_injective ((valid_iff a).mpr okA) ((valid_iff b).mpr okB) same

/-! ## Decimal text -/

/-- Writes `n` in decimal in front of `acc`, most significant digit first.
`fuel` bounds the number of digits; any value above `n` is enough. -/
def decimalFrom : Nat → Nat → Bytes → Bytes
  | 0, _, acc => acc
  | fuel + 1, n, acc =>
    if n < 10 then UInt8.ofNat (48 + n) :: acc
    else decimalFrom fuel (n / 10) (UInt8.ofNat (48 + n % 10) :: acc)

/-- A number in decimal: ASCII digits, no leading zero, `0` for zero. -/
def decimal (n : Nat) : Bytes :=
  decimalFrom (n + 1) n []

/-- The number a run of ASCII digits denotes. It is defined on every byte
string and is used only to show that `decimal` loses nothing; a gateway
compares tags as bytes and never parses one. -/
def readDecimal (text : Bytes) : Nat :=
  text.foldl (fun acc b => acc * 10 + (b.toNat - 48)) 0

/-- Reading digits written in front of `acc` continues from the number
written. -/
theorem foldl_decimalFrom : ∀ (fuel n : Nat) (acc : Bytes), n < fuel →
    (decimalFrom fuel n acc).foldl (fun acc b => acc * 10 + (b.toNat - 48)) 0 =
      acc.foldl (fun acc b => acc * 10 + (b.toNat - 48)) n := by
  intro fuel
  induction fuel with
  | zero => intro n acc below; omega
  | succ fuel ih =>
    intro n acc below
    unfold decimalFrom
    split
    · next small =>
      have digit : (UInt8.ofNat (48 + n)).toNat - 48 = n := by
        rw [UInt8.toNat_ofNat']
        omega
      simp only [List.foldl_cons, digit, Nat.zero_mul, Nat.zero_add]
    · next large =>
      have digit : (UInt8.ofNat (48 + n % 10)).toNat - 48 = n % 10 := by
        rw [UInt8.toNat_ofNat']
        omega
      rw [ih (n / 10) _ (by omega)]
      simp only [List.foldl_cons, digit]
      congr 1
      omega

/-- A number is read back from its decimal text. -/
theorem readDecimal_decimal (n : Nat) : readDecimal (decimal n) = n := by
  simpa [readDecimal, decimal] using foldl_decimalFrom (n + 1) n [] (by omega)

/-- Different numbers have different decimal texts. -/
theorem decimal_injective {a b : Nat} (same : decimal a = decimal b) : a = b := by
  rw [← readDecimal_decimal a, same, readDecimal_decimal]

/-! ## The entity tag -/

/-- The entity tag of a record: its `seq` in decimal. -/
def tag (record : Record) : Bytes :=
  decimal record.seq

/-- Two records have the same tag exactly when they have the same `seq`. -/
theorem tag_eq_iff (a b : Record) : tag a = tag b ↔ a.seq = b.seq :=
  ⟨decimal_injective, fun same => by rw [tag, tag, same]⟩

/-- Among the accepted writes to one name, the tag identifies the record:
two writes that stored records with the same tag stored the same record. -/
theorem Chain.tag_unique {log : List Write} (chain : Chain log) {a b : Write} (memA : a ∈ log)
    (memB : b ∈ log) (sameName : a.name = b.name) (sameTag : tag a.new = tag b.new) :
    a.new = b.new := by
  have sameSeq := (tag_eq_iff _ _).mp sameTag
  obtain ⟨newer, older, rfl⟩ := List.append_of_mem memA
  rcases List.mem_append.mp memB with inNewer | inRest
  · -- `b` was accepted after `a`, so it stored a higher `seq`.
    obtain ⟨newest, between, rfl⟩ := List.append_of_mem inNewer
    have later : a ∈ between ++ a :: older := by simp
    have order := Refs.Chain.seq_lt (newer := newest) (by simpa using chain) later sameName
    omega
  · rcases List.mem_cons.mp inRest with rfl | inOlder
    · rfl
    · -- `b` was accepted before `a`, so it stored a lower `seq`.
      have order := Refs.Chain.seq_lt chain inOlder sameName.symm
      omega

/-- In any state a store reaches, two accepted writes to one name that
stored records with the same tag stored the same record. -/
theorem tag_unique {delay : Nat} {s : State} (run : Star (Step delay) State.init s) {a b : Write} (memA : a ∈ s.log)
    (memB : b ∈ s.log) (sameName : a.name = b.name) (sameTag : tag a.new = tag b.new) :
    a.new = b.new :=
  Chain.tag_unique (reachable_logged run).1 memA memB sameName sameTag

/-- The newest write to a name is one of the accepted writes. -/
theorem latest_mem : ∀ {log : List Write} {name : Name} {record : Record},
    latest log name = some record → ∃ w ∈ log, w.name = name ∧ w.new = record := by
  intro log
  induction log with
  | nil => intro name record h; cases h
  | cons w older ih =>
    intro name record h
    by_cases here : name = w.name
    · simp only [latest, here, ↓reduceIte, Option.some.injEq] at h
      exact ⟨w, List.mem_cons_self, here.symm, h⟩
    · simp only [latest, here, ↓reduceIte] at h
      obtain ⟨found, member, named, stored⟩ := ih h
      exact ⟨found, List.mem_cons_of_mem w member, named, stored⟩

/-- A tag read earlier still names the record that was read, for as long as
it is the current tag: if a name's current record has the tag an accepted
write stored, the current record is the one that write stored. A writer that
sends `If-Match` with the tag it read replaces that record or nothing. -/
theorem tag_current {delay : Nat} {s : State} (run : Star (Step delay) State.init s) {w : Write} (member : w ∈ s.log)
    {current : Record} (held : s.refs w.name = some current) (sameTag : tag current = tag w.new) :
    current = w.new := by
  have ⟨_, agrees⟩ := reachable_logged run
  obtain ⟨newest, inLog, named, stored⟩ := latest_mem ((agrees w.name).symm.trans held)
  rw [← stored] at sameTag ⊢
  exact tag_unique run inLog member named sameTag

end Terrane.Format.RefRecord
