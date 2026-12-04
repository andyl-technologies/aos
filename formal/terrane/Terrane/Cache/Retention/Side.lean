import Terrane.Cache.Layout
import Terrane.Wire

/-!
# The side file `.terrane/used`

A cache's tree holds no times, and retention needs two for every entry: when
it was written and when it was last used. Both normally come from elsewhere,
the first from history and the second from nowhere at all, since a read
leaves no trace. The side file `.terrane/used` holds what history cannot
supply. No surface shows it to a client.

## Rows

The file is text, one row per line:

```text
c 1700000000 cas/2cf24d...    carried: this entry was written at this time
u 1700003600 cas/2cf24d...    used: this entry was last served at this time
```

A row is a kind (`c` or `u`), a space, a time in decimal seconds, a space,
and the entry's path with `/` between names, then a line feed. Rows are in
ascending path order, a path's `c` row before its `u` row (`put`).

* A `u` row is a use mark. A gateway remembers which entries it served and
  from time to time commits one batch of marks (`record`), keeping the later
  time for each entry. That commit is the only write a read ever causes.
* A `c` row is a carried time. A retention commit replaces the ref's history
  with one commit, so the commit that added each surviving entry is gone.
  Before that happens the retention job writes a `c` row with each
  survivor's written time (`squash`).

## Times

An entry's *stamp* is its written time: the commit time of the commit that
added it when history still has that commit, and otherwise its carried time
(`stamp`). History is asked first, so a stale `c` row for a path that was
removed and written again is never used. `added entry` is the history's
answer: the time of the commit that added the entry, or nothing when the
entry has been there since the ref's first commit.

An entry was *last seen* at the later of its stamp and its use mark (`seen`),
and is expired when that is more than `age` before `now` (`expired`).

Marks only lengthen an entry's life. A batch of marks that is lost, because
the gateway stopped before committing it, can only make an entry expire
sooner than it would have. The cost is a cache miss and a rebuild, never a
wrong answer.

## Fail-closed parsing, sharding, and concurrency

* **Fail-closed parsing**: When `.terrane/used` is absent, `sideOf` returns
  `some []` (a fresh cache with no marks yet). When `.terrane/used` is present
  but corrupt or unreadable (e.g., a truncated line without the second space
  separator, an empty path component, or a non-file node), `sideOf` returns
  `none` so retention aborts the sweep (`corrupt_side_aborts_sweep`) rather
  than silently treating every entry's timestamp as `0` and wiping the cache.
* **Sharded `.terrane/used/<prefix>` layout**: Production gateways serving
  large caches may shard the logical `Side` table across 256 files under
  `.terrane/used/<00..ff>` keyed by the first byte of the entry path's hash,
  using the identical row grammar (`encodeRow` / `decodeRow`) per shard.
  Flushing a batch of use marks then rewrites only the touched shards, and the
  logical side file is the union of all shards (failing closed if any shard
  fails to decode).
* **Gateway CAS write-coalescing**: A gateway accumulates use marks in memory
  and commits them periodically in a single ref compare-and-swap. On CAS
  conflict with another writer, the gateway re-reads the new head's side file,
  re-applies `record` (which is associative, commutative, and idempotent via
  `max`), and retries with any newly accumulated marks coalesced into the same
  batch.
* **Rebase-safe retention**: Because retention publishes a parentless root
  commit via ref CAS, any concurrent cache write advances the ref and causes
  retention's CAS to fail rather than overwrite concurrent additions. The
  retention job then re-reads the updated head (preserving all newly added
  entries and merged use marks) before computing and committing a fresh sweep.

## Theorems

* `timeOf_put`: writing a row raises that row's time and changes no other.
* `record_extends`, `record_carried`, `lost_batch`: recording use moves use
  times forward only, leaves carried times alone, and fewer marks never keep
  an entry longer.
* `timeOf_squash`, `squash_stamp`, `squash_seen`, `squash_expired`: after a
  retention commit every surviving entry has the stamp, last seen time, and
  expiry it had before.
* `stamp_added`: an entry that history says was added later has that
  commit's time as its stamp, whatever the file carries.
* `squash_paths`: the rows a retention commit writes name survivors only.
* `decodeRow_encodeRow`, `decodeSide_encodeSide`, `sideOf_setSide`,
  `sideOf_squashTree`: the file reads back as written, and the file a
  retention commit publishes always does.
* `decodeRow_missing_space`, `sideOf_corrupt`, `corrupt_side_aborts_sweep`:
  a malformed line or corrupt `.terrane/used` fails closed and aborts any
  retention sweep.
-/

namespace Terrane.Cache.Retention

open Terrane.Tree (Canonical)

/-! ## Rows -/

/-- One row of the side file. -/
structure Row where
  /-- Whether this is a carried written time (`c`); otherwise it is a use
  mark (`u`). -/
  carried : Bool
  /-- The entry's path in the tree. -/
  path : Path
  /-- Seconds since the Unix epoch. -/
  time : Nat
  deriving DecidableEq, Repr

/-- The content of the side file. -/
abbrev Side := List Row

/-- The time the rows of one kind give a path; 0 when there is none. A path
listed twice counts with its later time. -/
def timeOf (carried : Bool) : Side → Path → Nat
  | [], _ => 0
  | row :: rest, entry =>
    if row.carried = carried ∧ row.path = entry then max row.time (timeOf carried rest entry)
    else timeOf carried rest entry

/-- When an entry was last recorded as used. -/
def usedAt (side : Side) (entry : Path) : Nat :=
  timeOf false side entry

/-- Whether a new row for `path` goes before `row`: its path is less, or the
paths are equal and the new row is the carried one. -/
def before (carried : Bool) (path : Path) (row : Row) : Bool :=
  decide (path < row.path) || (decide (path = row.path) && carried && !row.carried)

/-- Writes one row, keeping the file's order. A row of the same kind and path
keeps the later of the two times. -/
def put (carried : Bool) (path : Path) (time : Nat) : Side → Side
  | [] => [⟨carried, path, time⟩]
  | row :: rest =>
    if before carried path row then ⟨carried, path, time⟩ :: row :: rest
    else if row.carried = carried ∧ row.path = path then { row with time := max row.time time } :: rest
    else row :: put carried path time rest

/-- Merges a batch of use marks. -/
def record (side : Side) (batch : List (Path × Nat)) : Side :=
  batch.foldl (fun rows used => put false used.1 used.2 rows) side

/-- Writing a row raises the time of its own kind and path to at least the
new time, and changes no other. -/
theorem timeOf_put (kind carried : Bool) (path : Path) (time : Nat) (side : Side) (entry : Path) :
    timeOf kind (put carried path time side) entry =
      if kind = carried ∧ entry = path then max (timeOf kind side path) time
      else timeOf kind side entry := by
  induction side with
  | nil =>
    by_cases same : kind = carried ∧ entry = path
    · obtain ⟨rfl, rfl⟩ := same
      simp [put, timeOf]
    · have flipped : ¬ (carried = kind ∧ path = entry) := fun h => same ⟨h.1.symm, h.2.symm⟩
      simp [put, timeOf, same, flipped]
  | cons row rest ih =>
    simp only [put]
    split
    · by_cases same : kind = carried ∧ entry = path
      · obtain ⟨rfl, rfl⟩ := same
        simp only [timeOf, and_self, ite_true]
        omega
      · have flipped : ¬ (carried = kind ∧ path = entry) := fun h => same ⟨h.1.symm, h.2.symm⟩
        simp [timeOf, same, flipped]
    · split
      · next merged =>
        obtain ⟨rfl, rfl⟩ := merged
        by_cases same : kind = row.carried ∧ entry = row.path
        · obtain ⟨rfl, rfl⟩ := same
          simp only [timeOf, and_self, ite_true]
          omega
        · have flipped : ¬ (row.carried = kind ∧ row.path = entry) :=
            fun h => same ⟨h.1.symm, h.2.symm⟩
          simp [timeOf, same, flipped]
      · next differ =>
        by_cases same : kind = carried ∧ entry = path
        · obtain ⟨rfl, rfl⟩ := same
          simp [timeOf, differ, ih]
        · simp [timeOf, ih, same]

/-- Recording use only moves use times forward. -/
theorem record_extends (side : Side) (batch : List (Path × Nat)) (entry : Path) :
    usedAt side entry ≤ usedAt (record side batch) entry := by
  unfold record usedAt
  induction batch generalizing side with
  | nil => exact Nat.le_refl _
  | cons used rest ih =>
    refine Nat.le_trans ?_ (ih (put false used.1 used.2 side))
    rw [timeOf_put]
    split
    · next same =>
      rw [same.2]
      omega
    · exact Nat.le_refl _

/-- Recording use changes no carried time. -/
theorem record_carried (side : Side) (batch : List (Path × Nat)) (entry : Path) :
    timeOf true (record side batch) entry = timeOf true side entry := by
  unfold record
  induction batch generalizing side with
  | nil => rfl
  | cons used rest ih =>
    rw [List.foldl_cons, ih, timeOf_put]
    simp

/-! ## Stamps and age -/

/-- An entry's written time. `added entry` is the commit time of the commit
that added the entry, from blame along the ref's first-parent history, or
nothing when the entry is part of the ref's first commit; then the carried
time counts. -/
def stamp (side : Side) (added : Path → Option Nat) (entry : Path) : Nat :=
  match added entry with
  | some time => time
  | none => timeOf true side entry

/-- When an entry was last seen: written or used, whichever is later. -/
def seen (side : Side) (added : Path → Option Nat) (entry : Path) : Nat :=
  max (stamp side added entry) (usedAt side entry)

/-- Whether an entry was last seen more than `age` before `now`. -/
def expired (age now : Nat) (side : Side) (added : Path → Option Nat) (entry : Path) : Bool :=
  decide (seen side added entry + age < now)

/-- An entry that a commit after the ref's first one added has that commit's
time as its stamp. Nothing in the side file overrides history. -/
theorem stamp_added (side : Side) {added : Path → Option Nat} {entry : Path} {time : Nat}
    (found : added entry = some time) : stamp side added entry = time := by
  simp [stamp, found]

/-- Losing a batch of marks never keeps an entry longer: whatever is expired
with the batch recorded is expired without it. -/
theorem lost_batch {age now : Nat} {side : Side} {added : Path → Option Nat}
    (batch : List (Path × Nat)) {entry : Path}
    (late : expired age now (record side batch) added entry = true) :
    expired age now side added entry = true := by
  have grows := record_extends side batch entry
  have carried := record_carried side batch entry
  have late' : seen (record side batch) added entry + age < now := of_decide_eq_true late
  refine decide_eq_true ?_
  unfold seen stamp at late' ⊢
  rw [carried] at late'
  split at late' <;> omega

/-! ## The retention commit's rows -/

/-- The side file a retention commit writes: for each surviving entry, its
stamp as a carried time and its use mark. Everything else is dropped. -/
def squash (side : Side) (added : Path → Option Nat) (survivors : List Path) : Side :=
  survivors.foldl
    (fun rows entry =>
      put false entry (usedAt side entry) (put true entry (stamp side added entry) rows))
    []

/-- The time a retention commit's rows give a path, over rows already
written. -/
theorem timeOf_squashFrom (side : Side) (added : Path → Option Nat) (kind : Bool) (entry : Path) :
    ∀ (survivors : List Path) (rows : Side),
      timeOf kind (survivors.foldl
          (fun rows entry =>
            put false entry (usedAt side entry) (put true entry (stamp side added entry) rows))
          rows) entry =
        if entry ∈ survivors then
          max (timeOf kind rows entry) (if kind then stamp side added entry else usedAt side entry)
        else timeOf kind rows entry := by
  intro survivors
  induction survivors with
  | nil => intro rows; rfl
  | cons first rest ih =>
    intro rows
    rw [List.foldl_cons, ih, timeOf_put, timeOf_put, timeOf_put]
    cases kind <;> by_cases same : entry = first <;> by_cases later : entry ∈ rest <;>
      simp [same, later] <;> omega

/-- A retention commit's rows give each survivor its stamp and its use mark,
and nothing to any other path. -/
theorem timeOf_squash (side : Side) (added : Path → Option Nat) (survivors : List Path)
    (kind : Bool) (entry : Path) :
    timeOf kind (squash side added survivors) entry =
      if entry ∈ survivors then (if kind then stamp side added entry else usedAt side entry)
      else 0 := by
  rw [squash, timeOf_squashFrom]
  simp [timeOf]

/-- A survivor's stamp is unchanged by a retention commit. Afterwards the
entry is part of the ref's first commit, so history has nothing to say and
the carried time is its stamp. -/
theorem squash_stamp (side : Side) (added : Path → Option Nat) {survivors : List Path}
    {entry : Path} (survives : entry ∈ survivors) {after : Path → Option Nat}
    (first : after entry = none) :
    stamp (squash side added survivors) after entry = stamp side added entry := by
  simp [stamp, first, timeOf_squash, survives]

/-- A survivor's last seen time is unchanged by a retention commit. -/
theorem squash_seen (side : Side) (added : Path → Option Nat) {survivors : List Path}
    {entry : Path} (survives : entry ∈ survivors) {after : Path → Option Nat}
    (first : after entry = none) :
    seen (squash side added survivors) after entry = seen side added entry := by
  rw [seen, squash_stamp side added survives first, usedAt, timeOf_squash]
  simp [survives, seen]

/-- A survivor is expired after a retention commit exactly when it was
before, for the same age and clock. -/
theorem squash_expired (age now : Nat) (side : Side) (added : Path → Option Nat)
    {survivors : List Path} {entry : Path} (survives : entry ∈ survivors)
    {after : Path → Option Nat} (first : after entry = none) :
    expired age now (squash side added survivors) after entry =
      expired age now side added entry := by
  rw [expired, squash_seen side added survives first, expired]

/-- Every row after a `put` has the new path or the path of an old row. -/
theorem put_paths {carried : Bool} {path : Path} {time : Nat} {side : Side} {row : Row}
    (mem : row ∈ put carried path time side) : row.path = path ∨ ∃ old ∈ side, row.path = old.path := by
  induction side with
  | nil =>
    simp only [put, List.mem_singleton] at mem
    exact .inl (mem ▸ rfl)
  | cons head rest ih =>
    simp only [put] at mem
    split at mem
    · rcases List.mem_cons.mp mem with new | old
      · exact .inl (new ▸ rfl)
      · exact .inr ⟨row, old, rfl⟩
    · split at mem
      · rcases List.mem_cons.mp mem with merged | old
        · exact .inr ⟨head, List.mem_cons_self, merged ▸ rfl⟩
        · exact .inr ⟨row, List.mem_cons_of_mem _ old, rfl⟩
      · rcases List.mem_cons.mp mem with same | later
        · exact .inr ⟨head, List.mem_cons_self, same ▸ rfl⟩
        · rcases ih later with new | ⟨old, inRest, eq⟩
          · exact .inl new
          · exact .inr ⟨old, List.mem_cons_of_mem _ inRest, eq⟩

/-- The rows a retention commit writes name survivors only. -/
theorem squash_paths (side : Side) (added : Path → Option Nat) (survivors : List Path) :
    ∀ row ∈ squash side added survivors, row.path ∈ survivors := by
  have general : ∀ (paths : List Path) (rows : Side),
      ∀ row ∈ paths.foldl
          (fun rows entry =>
            put false entry (usedAt side entry) (put true entry (stamp side added entry) rows))
          rows,
        row.path ∈ paths ∨ ∃ old ∈ rows, row.path = old.path := by
    intro paths
    induction paths with
    | nil => intro rows row mem; exact .inr ⟨row, mem, rfl⟩
    | cons first rest ih =>
      intro rows row mem
      rw [List.foldl_cons] at mem
      rcases ih _ row mem with later | ⟨old, inPut, eq⟩
      · exact .inl (List.mem_cons_of_mem _ later)
      · rcases put_paths inPut with new | ⟨older, inInner, eq'⟩
        · exact .inl (by rw [eq, new]; exact List.mem_cons_self)
        · rcases put_paths inInner with new | ⟨oldest, inRows, eq''⟩
          · exact .inl (by rw [eq, eq', new]; exact List.mem_cons_self)
          · exact .inr ⟨oldest, inRows, by rw [eq, eq', eq'']⟩
  intro row mem
  rcases general survivors [] row mem with listed | ⟨old, inNil, _⟩
  · exact listed
  · cases inNil

/-! ## The file's bytes -/

/-- `.terrane`, the directory of side files. -/
def sideDir : Bytes := [0x2E, 0x74, 0x65, 0x72, 0x72, 0x61, 0x6E, 0x65]

/-- `used`, the side file's name. -/
def usedFile : Bytes := [0x75, 0x73, 0x65, 0x64]

/-- A row's kind as its letter: `c` or `u`. -/
def kindByte (carried : Bool) : UInt8 :=
  if carried then 0x63 else 0x75

/-- One row as a line, without its line feed. -/
def encodeRow (row : Row) : Bytes :=
  kindByte row.carried :: 0x20 :: (Wire.decimal row.time ++ 0x20 :: Refs.join row.path)

/-- The bytes of `.terrane/used`. -/
def encodeSide (side : Side) : Bytes :=
  unlines (side.map encodeRow)

/-- Splits text at its first space (`0x20`): what is before it and what is
after. Fails (`none`) when there is no space. -/
def cutSpace : Bytes → Option (Bytes × Bytes)
  | [] => none
  | b :: rest =>
    if b = 0x20 then some ([], rest)
    else (cutSpace rest).map fun (first, after) => (b :: first, after)

/-- Reads one line. Refuses any kind but `c` and `u`, a missing first or second
space (`0x20`), a time that is not a canonical decimal number, an empty path,
or any empty path component. -/
def decodeRow (line : Bytes) : Option Row :=
  match line with
  | kind :: space :: rest =>
    if space = 0x20 ∧ (kind = 0x63 ∨ kind = 0x75) then
      match cutSpace rest with
      | some (timeBytes, pathBytes) =>
        if pathBytes.isEmpty then none
        else
          let parts := Refs.split pathBytes
          if parts.all (!·.isEmpty) then
            (Wire.parseDecimal timeBytes).map fun time =>
              ⟨decide (kind = 0x63), parts, time⟩
          else none
      | none => none
    else none
  | _ => none

/-- Reads lines as rows; one bad line refuses the file. -/
def decodeRows : List Bytes → Option Side
  | [] => some []
  | line :: rest =>
    match decodeRow line, decodeRows rest with
    | some row, some rows => some (row :: rows)
    | _, _ => none

/-- Reads the bytes of `.terrane/used`. -/
def decodeSide (bytes : Bytes) : Option Side :=
  decodeRows (lines bytes)

/-- A row that can be written on one line: its path has at least one component,
and every component is non-empty and holds no `/` or line feed. Every path a
cache surface gives an entry is such a path. -/
def Row.Clean (row : Row) : Prop :=
  row.path ≠ [] ∧ ∀ name ∈ row.path, name ≠ [] ∧ 0x2F ∉ name ∧ 0x0A ∉ name

/-- Text without a space, then a space, is cut at that space. -/
theorem cutSpace_append (first rest : Bytes) (clean : 0x20 ∉ first) :
    cutSpace (first ++ 0x20 :: rest) = some (first, rest) := by
  induction first with
  | nil => simp [cutSpace]
  | cons b tail ih =>
    have differ : b ≠ 0x20 := fun eq => clean (eq ▸ List.mem_cons_self)
    simp [cutSpace, differ, ih fun mem => clean (List.mem_cons_of_mem _ mem)]

/-- A line without a second space separator (such as `u 12345`) is refused. -/
theorem decodeRow_missing_space (kind : UInt8) (rest : Bytes) (noSpace : 0x20 ∉ rest) :
    decodeRow (kind :: 0x20 :: rest) = none := by
  have noneCut : cutSpace rest = none := by
    induction rest with
    | nil => rfl
    | cons b tail ih =>
      have differ : b ≠ 0x20 := fun eq => noSpace (eq ▸ List.mem_cons_self)
      simp [cutSpace, differ, ih fun mem => noSpace (List.mem_cons_of_mem _ mem)]
  simp [decodeRow, noneCut]

/-- Joining a non-empty list of non-empty components gives non-empty bytes. -/
theorem join_ne_nil {parts : List Bytes} (nonempty : parts ≠ [])
    (each : ∀ name ∈ parts, name ≠ []) : Refs.join parts ≠ [] := by
  cases parts with
  | nil => exact absurd rfl nonempty
  | cons first rest =>
    cases rest with
    | nil => exact each first List.mem_cons_self
    | cons second tail =>
      simp [Refs.join]

/-- Text that reads as digits holds only digits. -/
theorem digits_of_readDigits : ∀ (text : Bytes) (sofar : Nat) {n : Nat},
    Wire.readDigits text sofar = some n → ∀ c ∈ text, 48 ≤ c.toNat ∧ c.toNat ≤ 57
  | [], _, _, _, _, mem => nomatch mem
  | b :: rest, sofar, n, read, c, mem => by
    simp only [Wire.readDigits] at read
    cases value : Wire.digit b with
    | none => simp [value] at read
    | some d =>
      rw [value, Option.bind_some] at read
      rcases List.mem_cons.mp mem with rfl | later
      · unfold Wire.digit at value
        split at value
        · assumption
        · cases value
      · exact digits_of_readDigits rest _ read c later

/-- A decimal number holds no space and no line feed. -/
theorem decimal_clean (n : Nat) : 0x20 ∉ Wire.decimal n ∧ 0x0A ∉ Wire.decimal n := by
  have digits := digits_of_readDigits _ _ (Wire.readDigits_decimal n)
  constructor <;> intro mem <;> have range := digits _ mem <;> revert range <;> decide

/-- A joined path holds only `/` and the bytes of its names. -/
theorem mem_join {b : UInt8} : ∀ {parts : List Bytes}, b ∈ Refs.join parts →
    b = 0x2F ∨ ∃ name ∈ parts, b ∈ name
  | [], mem => nomatch mem
  | [last], mem => .inr ⟨last, List.mem_cons_self, mem⟩
  | first :: second :: rest, mem => by
    simp only [Refs.join, List.mem_append, List.mem_cons] at mem
    rcases mem with inFirst | slash | later
    · exact .inr ⟨first, List.mem_cons_self, inFirst⟩
    · exact .inl slash
    · rcases mem_join later with slash | ⟨name, listed, inName⟩
      · exact .inl slash
      · exact .inr ⟨name, List.mem_cons_of_mem _ listed, inName⟩

/-- A clean row is read back from its line. -/
theorem decodeRow_encodeRow {row : Row} (clean : row.Clean) : decodeRow (encodeRow row) = some row := by
  obtain ⟨carried, path, time⟩ := row
  have split := Refs.split_join clean.1 fun name mem => (clean.2 name mem).2.1
  have joinedNe : (Refs.join path).isEmpty = false :=
    List.isEmpty_eq_false_iff.mpr (join_ne_nil clean.1 fun name mem => (clean.2 name mem).1)
  have partsNe : path.all (fun p => !p.isEmpty) = true :=
    List.all_eq_true.mpr fun name mem => by
      simp [List.isEmpty_eq_false_iff.mpr (clean.2 name mem).1]
  have kind : (kindByte carried = 0x63 ∨ kindByte carried = 0x75) ∧
      decide (kindByte carried = 0x63) = carried := by
    cases carried <;> decide
  simp only [decodeRow, encodeRow, cutSpace_append _ _ (decimal_clean time).1, Wire.parseDecimal_decimal,
    kind.1, and_self, joinedNe, Bool.false_eq_true, ↓reduceIte, Option.map_some, kind.2]
  simp only at split
  simp [split, partsNe]

/-- A clean row's line holds no line feed. -/
theorem encodeRow_clean {row : Row} (clean : row.Clean) : 0x0A ∉ encodeRow row := by
  intro mem
  simp only [encodeRow, List.mem_cons, List.mem_append] at mem
  rcases mem with kind | space | digit | space | path
  · cases h : row.carried <;> simp [kindByte, h] at kind
  · cases space
  · exact (decimal_clean row.time).2 digit
  · cases space
  · rcases mem_join path with slash | ⟨name, listed, inName⟩
    · cases slash
    · exact (clean.2 name listed).2.2 inName

/-- Clean rows are read back from their lines. -/
theorem decodeRows_encode {side : Side} (clean : ∀ row ∈ side, row.Clean) :
    decodeRows (side.map encodeRow) = some side := by
  induction side with
  | nil => rfl
  | cons row rest ih =>
    simp [decodeRows, decodeRow_encodeRow (clean row List.mem_cons_self),
      ih fun other mem => clean other (List.mem_cons_of_mem _ mem)]

/-- The side file reads back as written. -/
theorem decodeSide_encodeSide {side : Side} (clean : ∀ row ∈ side, row.Clean) :
    decodeSide (encodeSide side) = some side := by
  rw [decodeSide, encodeSide, lines_unlines, decodeRows_encode clean]
  intro line mem
  obtain ⟨row, listed, rfl⟩ := List.mem_map.mp mem
  exact encodeRow_clean (clean row listed)

/-! ## The file in a tree -/

/-- Reads the side file of a tree. When `.terrane/used` is absent, there are
no rows (`some []`). When `.terrane/used` is present, its bytes must decode
cleanly (`decodeSide`); a corrupt or unreadable `.terrane/used` returns `none`
so retention fails closed instead of treating every entry as having timestamp
`0`. -/
def sideOf (contents : Contents) (tree : Node) : Option Side :=
  match Tree.lookup tree [sideDir, usedFile] with
  | none => some []
  | some (.file _ _ content) => (contents.read content).bind decodeSide
  | some _ => none

/-- A corrupt `.terrane/used` file fails closed (`none`). -/
theorem sideOf_corrupt {contents : Contents} {tree : Node} {executable : Bool} {size : Nat}
    {content : ContentRef} {bytes : Bytes}
    (present : Tree.lookup tree [sideDir, usedFile] = some (.file executable size content))
    (stored : contents.read content = some bytes) (corrupt : decodeSide bytes = none) :
    sideOf contents tree = none := by
  simp [sideOf, present, stored, corrupt]

/-- Any retention commit that gates on `sideOf` aborts (`none`) when
`.terrane/used` is corrupt, never wiping the cache. -/
theorem corrupt_side_aborts_sweep {α : Type} {contents : Contents} {tree : Node}
    {executable : Bool} {size : Nat} {content : ContentRef} {bytes : Bytes}
    (present : Tree.lookup tree [sideDir, usedFile] = some (.file executable size content))
    (stored : contents.read content = some bytes) (corrupt : decodeSide bytes = none)
    (run : Side → α) :
    (sideOf contents tree).map run = none := by
  rw [sideOf_corrupt present stored corrupt]
  rfl

/-- The tree with its side file replaced. -/
def setSide (contents : Contents) (tree : Node) (side : Side) : Node :=
  setEntry tree sideDir usedFile (contents.file (encodeSide side))

/-- The tree after a gateway commits a batch of use marks, failing closed
(`none`) if the existing side file is corrupt. This is the only write a read
ever causes. -/
def recordUse (contents : Contents) (tree : Node) (batch : List (Path × Nat)) : Option Node :=
  (sideOf contents tree).map fun side => setSide contents tree (record side batch)

/-- A side file that was written is the side file that is read. -/
theorem sideOf_setSide (contents : Contents) (tree : Node) {side : Side}
    (clean : ∀ row ∈ side, row.Clean) : sideOf contents (setSide contents tree side) = some side := by
  simp [sideOf, setSide, lookup_setEntry, Contents.file, contents.round, decodeSide_encodeSide clean]

/-- Writing the side file keeps a tree canonical. -/
theorem setSide_canonical {contents : Contents} {tree : Node} (canon : Canonical tree) (side : Side) :
    Canonical (setSide contents tree side) :=
  canonical_setEntry canon (by decide) (by decide) (.file _ _ _)

/-- Whether a path can be written on one line of the side file. -/
def cleanPath (path : Path) : Bool :=
  decide (path ≠ [] ∧ ∀ name ∈ path, name ≠ [] ∧ 0x2F ∉ name ∧ 0x0A ∉ name)

/-- The tree a retention commit publishes: the swept tree with the side file
replaced by the survivors' rows. A survivor whose path cannot be written on
one line gets no row, so the file always reads back; such an entry is not
one any surface wrote. -/
def squashTree (contents : Contents) (side : Side) (added : Path → Option Nat)
    (survivors : List Path) (tree : Node) : Node :=
  setSide contents tree (squash side added (survivors.filter cleanPath))

/-- The side file of a published retention commit is the survivors' rows. -/
theorem sideOf_squashTree (contents : Contents) (side : Side) (added : Path → Option Nat)
    (survivors : List Path) (tree : Node) :
    sideOf contents (squashTree contents side added survivors tree) =
      some (squash side added (survivors.filter cleanPath)) := by
  refine sideOf_setSide contents tree fun row mem => ?_
  have listed := squash_paths side added _ row mem
  have clean : row.path ≠ [] ∧ ∀ name ∈ row.path, name ≠ [] ∧ 0x2F ∉ name ∧ 0x0A ∉ name :=
    of_decide_eq_true (List.mem_filter.mp listed).2
  exact clean

end Terrane.Cache.Retention
