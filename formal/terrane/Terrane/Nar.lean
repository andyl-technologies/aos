import Terrane.Tree
import Terrane.Content

/-!
# The Nix archive format

A Nix archive (NAR) is the serialization of one filesystem tree that Nix
hashes and signs. Terrane's tree data model is the NAR data model, so a tree
and its archive determine each other, and a store path served from a tree
has the hash its narinfo names.

## Format

Everything is built from one primitive, the *string*: the length as 8 bytes
little-endian, the bytes, then zero bytes up to the next multiple of 8
(`str`). An archive is

```text
archive   = str "nix-archive-1" node
node      = str "(" body str ")"
body      = str "type" str "regular" [ str "executable" str "" ] str "contents" str BYTES
          | str "type" str "symlink" str "target" str BYTES
          | str "type" str "directory" entry*
entry     = str "entry" str "(" str "name" str NAME str "node" node str ")"
```

Entries are in strictly ascending order of name, by unsigned byte. A name is
a valid entry name (`validName`). Every length is below 2^64.

`serialize` writes a tree, reading each file's bytes through a reader given
to it. It fails when the tree is not canonical, and when the reader has no
bytes for a file or gives bytes of another size than the tree records. `parse` reads an archive into a tree
with literal file contents (`Lit`). `parse` is strict: it accepts exactly
the output of `encode`. A wrong token, a name out of order or invalid, a
non-zero padding byte, a truncated string, or one byte after the closing
parenthesis is a refusal. An implementation may stream both directions; the
functions here fix the bytes.

## Theorems

* `parse_encode`: an encoded tree parses back to itself.
* `parse_sound`: whatever `parse` accepts is canonical and is the encoding
  of the tree it returns, byte for byte. With `parse_encode`, an archive has
  one tree and a tree has one archive, so a hash of the archive identifies
  the tree.
* `encode_injective`: two canonical trees with one archive are equal.
* `serialize_total`, `parse_serialize`: a canonical `Node` whose files the
  reader supplies serializes, and every archive `serialize` writes parses to
  the node's literal form.
* `serialize_injective`: two `Node`s with one archive are the same node,
  when a file's reference is a function of its bytes.
* `expressible_iff`: the nodes an archive can express are exactly the
  canonical trees (`Tree.Canonical`) whose sizes fit 64 bits.
* `serialize_supplied`: such a node serializes whenever the reader returns
  the bytes of every file in it.
* `serialize_injective_content`, `serialize_store_content`: the same facts
  for the content store's own reader and writer, for any manifest codec
  that holds the manifest of every file shorter than 2^64 bytes.
* `serialize_store`, `store_expressible`: every accepted archive is a
  canonical `Node`, given a way to store file contents, and that node
  serializes to the same archive. `Node` holds exactly what NAR expresses.
-/

namespace Terrane.Nar

/-! ## Strings -/

/-- The lowest `count` bytes of a number, least significant first. -/
def le : Nat → Nat → Bytes
  | 0, _ => []
  | count + 1, value => UInt8.ofNat (value % 256) :: le count (value / 256)

/-- The number that bytes spell, least significant first. -/
def unle : Bytes → Nat
  | [] => 0
  | byte :: rest => byte.toNat + 256 * unle rest

/-- Lengths are below this bound, 2^64, so that 8 bytes hold them. -/
def limit : Nat := 256 ^ 8

/-- The number of zero bytes after a string of the given length. -/
def pad (length : Nat) : Nat :=
  (8 - length % 8) % 8

/-- A string: 8-byte little-endian length, the bytes, zero padding to a
multiple of 8. -/
def str (text : Bytes) : Bytes :=
  le 8 text.length ++ text ++ List.replicate (pad text.length) 0

/-- Reads one string from the front: the string and what follows it. Fails
when `length > limit - 8` (preventing `u64` padding wraparound on `length +
pad length`), when fewer bytes remain than the length and padding need, or
when a padding byte is not zero. -/
def takeStr (bytes : Bytes) : Option (Bytes × Bytes) :=
  let header := bytes.take 8
  let body := bytes.drop 8
  let length := unle header
  let padded := length + pad length
  if header.length = 8 ∧ length ≤ limit - 8 ∧ padded ≤ body.length ∧
      (body.take padded).drop length = List.replicate (pad length) 0 then
    some (body.take length, body.drop padded)
  else none

/-- Reads one string that must be the given token; what follows it. -/
def expect (token : Bytes) (bytes : Bytes) : Option Bytes :=
  match takeStr bytes with
  | some (text, rest) => if text = token then some rest else none
  | none => none

/-- `le` gives as many bytes as asked. -/
theorem length_le (count value : Nat) : (le count value).length = count := by
  induction count generalizing value with
  | zero => rfl
  | succ count ih => simp [le, ih]

/-- Reading back what `le` wrote gives the number, reduced to the bytes
written. -/
theorem unle_le (count value : Nat) : unle (le count value) = value % 256 ^ count := by
  induction count generalizing value with
  | zero => simp [le, unle, Nat.mod_one]
  | succ count ih =>
    have low : (UInt8.ofNat (value % 256)).toNat = value % 256 := by simp
    rw [le, unle, ih, low, Nat.pow_succ, Nat.mul_comm (256 ^ count) 256, Nat.mod_mul]

/-- Bytes spell a number below 256 to the power of their count. -/
theorem unle_lt (bytes : Bytes) : unle bytes < 256 ^ bytes.length := by
  induction bytes with
  | nil => simp [unle]
  | cons byte rest ih =>
    have small := byte.toNat_lt
    simp only [unle, List.length_cons, Nat.pow_succ]
    omega

/-- Writing the number that bytes spell gives the bytes. -/
theorem le_unle (bytes : Bytes) : le bytes.length (unle bytes) = bytes := by
  induction bytes with
  | nil => rfl
  | cons byte rest ih =>
    have small := byte.toNat_lt
    have low : (byte.toNat + 256 * unle rest) % 256 = byte.toNat := by omega
    have high : (byte.toNat + 256 * unle rest) / 256 = unle rest := by omega
    simp [le, unle, low, high, ih]

/-- A string's length: header, bytes, padding. -/
theorem length_str (text : Bytes) : (str text).length = 8 + text.length + pad text.length := by
  simp [str, length_le, Nat.add_assoc]

/-- A string is read back exactly, leaving what follows. -/
theorem takeStr_str (text rest : Bytes) (fits : text.length ≤ limit - 8) :
    takeStr (str text ++ rest) = some (text, rest) := by
  have fitsLt : text.length < limit := by
    have : 8 < limit := by decide
    omega
  have header : (str text ++ rest).take 8 = le 8 text.length := by
    simp only [str, List.append_assoc]
    exact List.take_left' (length_le 8 _)
  have body : (str text ++ rest).drop 8 = text ++ (List.replicate (pad text.length) 0 ++ rest) := by
    simp only [str, List.append_assoc]
    exact List.drop_left' (length_le 8 _)
  have length : unle (le 8 text.length) = text.length := by
    rw [unle_le]
    exact Nat.mod_eq_of_lt fitsLt
  have padding : ((text ++ (List.replicate (pad text.length) 0 ++ rest)).take
      (text.length + pad text.length)).drop text.length = List.replicate (pad text.length) 0 := by
    rw [← List.append_assoc, List.take_left' (by simp), List.drop_left' rfl]
  have payload : (text ++ (List.replicate (pad text.length) 0 ++ rest)).take text.length = text :=
    List.take_left' rfl
  have after : (text ++ (List.replicate (pad text.length) 0 ++ rest)).drop
      (text.length + pad text.length) = rest := by
    rw [← List.append_assoc]
    exact List.drop_left' (by simp)
  simp only [takeStr, header, body, length, padding, payload, after, length_le, fits]
  simp

/-- Whatever `takeStr` reads was a well-formed string at the front, with
`text.length ≤ limit - 8` so `u64` 8-byte padding never wraps around. -/
theorem takeStr_sound {bytes text rest : Bytes} (taken : takeStr bytes = some (text, rest)) :
    bytes = str text ++ rest ∧ text.length ≤ limit - 8 := by
  unfold takeStr at taken
  simp only at taken
  split at taken
  · next accepted =>
    obtain ⟨whole, noWrap, enough, zeros⟩ := accepted
    simp only [Option.some.injEq, Prod.mk.injEq] at taken
    have size : text.length = unle (bytes.take 8) := by
      rw [← taken.1, List.length_take]
      omega
    refine ⟨?_, size ▸ noWrap⟩
    have written : le 8 text.length = bytes.take 8 := by
      rw [size]
      have := le_unle (bytes.take 8)
      rwa [whole] at this
    have split : text ++ List.replicate (pad text.length) 0 =
        (bytes.drop 8).take (unle (bytes.take 8) + pad (unle (bytes.take 8))) := by
      rw [size, ← zeros, ← taken.1]
      have inner : (bytes.drop 8).take (unle (bytes.take 8)) =
          ((bytes.drop 8).take (unle (bytes.take 8) + pad (unle (bytes.take 8)))).take
            (unle (bytes.take 8)) := by
        rw [List.take_take]
        congr 1
        omega
      rw [inner, List.take_append_drop]
    rw [str, written, List.append_assoc, List.append_assoc, ← List.append_assoc text, split, ← taken.2,
      List.take_append_drop, List.take_append_drop]
  · simp at taken

/-- A token is read back, leaving what follows. -/
theorem expect_str (token rest : Bytes) (fits : token.length ≤ limit - 8) :
    expect token (str token ++ rest) = some rest := by
  simp [expect, takeStr_str token rest fits]

/-- Whatever `expect` accepts was the token's string at the front. -/
theorem expect_sound {token bytes rest : Bytes} (read : expect token bytes = some rest) :
    bytes = str token ++ rest := by
  unfold expect at read
  split at read
  · next text after taken =>
    split at read
    · next same =>
      simp only [Option.some.injEq] at read
      rw [← same, ← read]
      exact (takeStr_sound taken).1
    · simp at read
  · simp at read

/-! ## Tokens -/

/-- `nix-archive-1`, the first string of every archive. -/
def tokMagic : Bytes := [0x6E, 0x69, 0x78, 0x2D, 0x61, 0x72, 0x63, 0x68, 0x69, 0x76, 0x65, 0x2D, 0x31]

/-- `(`. -/
def tokOpen : Bytes := [0x28]

/-- `)`. -/
def tokClose : Bytes := [0x29]

/-- `type`. -/
def tokType : Bytes := [0x74, 0x79, 0x70, 0x65]

/-- `regular`. -/
def tokRegular : Bytes := [0x72, 0x65, 0x67, 0x75, 0x6C, 0x61, 0x72]

/-- `symlink`. -/
def tokSymlink : Bytes := [0x73, 0x79, 0x6D, 0x6C, 0x69, 0x6E, 0x6B]

/-- `directory`. -/
def tokDirectory : Bytes := [0x64, 0x69, 0x72, 0x65, 0x63, 0x74, 0x6F, 0x72, 0x79]

/-- `executable`. -/
def tokExecutable : Bytes := [0x65, 0x78, 0x65, 0x63, 0x75, 0x74, 0x61, 0x62, 0x6C, 0x65]

/-- `contents`. -/
def tokContents : Bytes := [0x63, 0x6F, 0x6E, 0x74, 0x65, 0x6E, 0x74, 0x73]

/-- `target`. -/
def tokTarget : Bytes := [0x74, 0x61, 0x72, 0x67, 0x65, 0x74]

/-- `entry`. -/
def tokEntry : Bytes := [0x65, 0x6E, 0x74, 0x72, 0x79]

/-- `name`. -/
def tokName : Bytes := [0x6E, 0x61, 0x6D, 0x65]

/-- `node`. -/
def tokNode : Bytes := [0x6E, 0x6F, 0x64, 0x65]

/-! ## Trees with literal contents -/

/-- A tree as an archive holds it: like `Node`, with each file's bytes in
place of a reference to them. -/
inductive Lit where
  /-- A regular file and its bytes. -/
  | file (executable : Bool) (contents : Bytes)
  /-- A symbolic link and its target. -/
  | symlink (target : Bytes)
  /-- A directory. -/
  | dir (entries : List (Bytes × Lit))

/-- Whether a name may follow the previous name of its directory: it is
strictly greater, or it is the first. -/
def follows : Option Bytes → Bytes → Bool
  | none, _ => true
  | some previous, name => decide (previous < name)

mutual

/-- Whether a tree is canonical: every name is valid, every directory's
names strictly ascend, and every content and target has length at most
`limit - 8` (preventing `u64` 8-byte padding wraparound). -/
def canonical : Lit → Bool
  | .file _ contents => decide (contents.length ≤ limit - 8)
  | .symlink target => decide (target.length ≤ limit - 8)
  | .dir entries => canonicalEntries none entries

/-- Whether entries are canonical after a directory's previous name. -/
def canonicalEntries (previous : Option Bytes) : List (Bytes × Lit) → Bool
  | [] => true
  | (name, node) :: rest =>
    validName name && follows previous name && canonical node && canonicalEntries (some name) rest

end

mutual

/-- A node's archive bytes, without the leading magic string. -/
def encodeNode : Lit → Bytes
  | .file executable contents =>
    str tokOpen ++ (str tokType ++ (str tokRegular ++
      ((if executable then str tokExecutable ++ str [] else []) ++
        (str tokContents ++ (str contents ++ str tokClose)))))
  | .symlink target =>
    str tokOpen ++ (str tokType ++ (str tokSymlink ++ (str tokTarget ++ (str target ++ str tokClose))))
  | .dir entries =>
    str tokOpen ++ (str tokType ++ (str tokDirectory ++ (encodeEntries entries ++ str tokClose)))

/-- A directory's entries, in the order given. -/
def encodeEntries : List (Bytes × Lit) → Bytes
  | [] => []
  | (name, node) :: rest =>
    str tokEntry ++ (str tokOpen ++ (str tokName ++ (str name ++ (str tokNode ++
      (encodeNode node ++ (str tokClose ++ encodeEntries rest))))))

end

/-- A tree's archive. -/
def encode (tree : Lit) : Bytes :=
  str tokMagic ++ encodeNode tree

mutual

/-- Reads one node from the front: the node and what follows it. `fuel`
bounds the nesting and entry count; `parse` supplies enough. -/
def parseNode : Nat → Bytes → Option (Lit × Bytes)
  | 0, _ => none
  | fuel + 1, bytes =>
    (expect tokOpen bytes).bind fun bytes => (expect tokType bytes).bind fun bytes =>
    (takeStr bytes).bind fun (kind, bytes) =>
      if kind = tokRegular then
        (takeStr bytes).bind fun (tag, bytes) =>
          if tag = tokExecutable then
            (expect [] bytes).bind fun bytes => (expect tokContents bytes).bind fun bytes =>
            (takeStr bytes).bind fun (contents, bytes) =>
            (expect tokClose bytes).bind fun bytes => some (.file true contents, bytes)
          else if tag = tokContents then
            (takeStr bytes).bind fun (contents, bytes) =>
            (expect tokClose bytes).bind fun bytes => some (.file false contents, bytes)
          else none
      else if kind = tokSymlink then
        (expect tokTarget bytes).bind fun bytes => (takeStr bytes).bind fun (target, bytes) =>
        (expect tokClose bytes).bind fun bytes => some (.symlink target, bytes)
      else if kind = tokDirectory then
        (parseEntries fuel none bytes).bind fun (entries, bytes) => some (.dir entries, bytes)
      else none

/-- Reads a directory's entries and its closing parenthesis. `previous` is
the name of the entry before, which the next name must exceed. -/
def parseEntries : Nat → Option Bytes → Bytes → Option (List (Bytes × Lit) × Bytes)
  | 0, _, _ => none
  | fuel + 1, previous, bytes =>
    (takeStr bytes).bind fun (tag, bytes) =>
      if tag = tokClose then some ([], bytes)
      else if tag = tokEntry then
        (expect tokOpen bytes).bind fun bytes => (expect tokName bytes).bind fun bytes =>
        (takeStr bytes).bind fun (name, bytes) =>
          if validName name && follows previous name then
            (expect tokNode bytes).bind fun bytes => (parseNode fuel bytes).bind fun (node, bytes) =>
            (expect tokClose bytes).bind fun bytes =>
            (parseEntries fuel (some name) bytes).bind fun (rest, bytes) =>
            some ((name, node) :: rest, bytes)
          else none
      else none

end

/-- Reads an archive. Accepts exactly the encodings of canonical trees. -/
def parse (bytes : Bytes) : Option Lit :=
  match expect tokMagic bytes with
  | none => none
  | some body =>
    match parseNode body.length body with
    | some (tree, []) => some tree
    | _ => none

/-! ## Round trip -/

mutual

/-- The fuel a tree needs: one per node and one per entry list cell. -/
def size : Lit → Nat
  | .file _ _ => 1
  | .symlink _ => 1
  | .dir entries => 1 + sizeEntries entries

/-- The fuel a directory's entries need. -/
def sizeEntries : List (Bytes × Lit) → Nat
  | [] => 1
  | (_, node) :: rest => 1 + size node + sizeEntries rest

end

mutual

/-- A node's archive is at least as long as the fuel the node needs. -/
theorem size_le_length : ∀ tree : Lit, size tree ≤ (encodeNode tree).length
  | .file executable contents => by cases executable <;> simp [size, encodeNode, length_str] <;> omega
  | .symlink target => by simp [size, encodeNode, length_str]; omega
  | .dir entries => by
    have inner := sizeEntries_le_length entries
    simp [size, encodeNode, length_str]
    omega

/-- The same for entries, short by the closing parenthesis. -/
theorem sizeEntries_le_length : ∀ entries : List (Bytes × Lit),
    sizeEntries entries ≤ (encodeEntries entries).length + 1
  | [] => by simp [sizeEntries, encodeEntries]
  | (name, node) :: rest => by
    have first := size_le_length node
    have others := sizeEntries_le_length rest
    simp [sizeEntries, encodeEntries, length_str]
    omega

end

/-- With enough fuel, a canonical node's bytes are read back exactly,
leaving what follows; and so are a directory's entries with its closing
parenthesis. -/
theorem parseNode_encodeNode (fuel : Nat) :
    (∀ tree rest, size tree ≤ fuel → canonical tree = true →
      parseNode fuel (encodeNode tree ++ rest) = some (tree, rest)) ∧
    (∀ entries previous rest, sizeEntries entries ≤ fuel → canonicalEntries previous entries = true →
      parseEntries fuel previous (encodeEntries entries ++ (str tokClose ++ rest)) = some (entries, rest)) := by
  have small : ∀ count : Nat, count ≤ 16 → count ≤ limit - 8 := fun _ short =>
    Nat.le_trans short (by decide)
  induction fuel with
  | zero =>
    refine ⟨fun tree _ enough _ => ?_, fun entries _ _ enough _ => ?_⟩
    · cases tree <;> simp [size] at enough
    · cases entries <;> simp [sizeEntries] at enough
  | succ fuel ih =>
    refine ⟨fun tree rest enough valid => ?_, fun entries previous rest enough valid => ?_⟩
    · cases tree with
      | file executable contents =>
        have fits : contents.length ≤ limit - 8 := by simpa [canonical] using valid
        cases executable <;>
          simp [encodeNode, parseNode, expect_str, takeStr_str, small, fits, tokOpen, tokType, tokRegular,
            tokExecutable, tokContents, tokClose]
      | symlink target =>
        have fits : target.length ≤ limit - 8 := by simpa [canonical] using valid
        simp [encodeNode, parseNode, expect_str, takeStr_str, small, fits, tokOpen, tokType, tokRegular,
          tokSymlink, tokTarget, tokClose]
      | dir entries =>
        have inner := ih.2 entries none rest (by simp only [size] at enough; omega)
          (by simpa [canonical] using valid)
        simp only [tokClose] at inner
        simp [encodeNode, parseNode, expect_str, takeStr_str, small, tokOpen, tokType, tokRegular,
          tokSymlink, tokDirectory, tokClose, inner]
    · cases entries with
      | nil =>
        simp [encodeEntries, parseEntries, takeStr_str, small, tokClose]
      | cons head others =>
        obtain ⟨name, node⟩ := head
        simp only [canonicalEntries, Bool.and_eq_true] at valid
        obtain ⟨⟨⟨named, ordered⟩, nodeValid⟩, othersValid⟩ := valid
        simp only [sizeEntries] at enough
        have nameFits : name.length ≤ limit - 8 := by
          have : name.length ≤ 255 := by
            simp only [validName, Bool.and_eq_true, decide_eq_true_eq] at named
            exact named.1.1.1.1.2
          exact Nat.le_trans this (by decide)
        have first := ih.1 node (str tokClose ++ (encodeEntries others ++ (str tokClose ++ rest)))
          (by omega) nodeValid
        have later := ih.2 others (some name) rest (by omega) othersValid
        simp only [tokClose] at first later
        simp [encodeEntries, parseEntries, expect_str, takeStr_str, small, nameFits, tokOpen, tokEntry,
          tokName, tokNode, tokClose, named, ordered, first, later]

/-- Whatever the node reader accepts is canonical and is exactly the
encoding of what it returns, followed by what it leaves. -/
theorem parseNode_sound (fuel : Nat) :
    (∀ bytes tree rest, parseNode fuel bytes = some (tree, rest) →
      canonical tree = true ∧ bytes = encodeNode tree ++ rest) ∧
    (∀ bytes previous entries rest, parseEntries fuel previous bytes = some (entries, rest) →
      canonicalEntries previous entries = true ∧ bytes = encodeEntries entries ++ (str tokClose ++ rest)) := by
  induction fuel with
  | zero => exact ⟨fun _ _ _ read => by simp [parseNode] at read,
      fun _ _ _ _ read => by simp [parseEntries] at read⟩
  | succ fuel ih =>
    refine ⟨fun bytes tree rest read => ?_, fun bytes previous entries rest read => ?_⟩
    · simp only [parseNode, Option.bind_eq_some_iff] at read
      obtain ⟨afterOpen, readOpen, afterType, readType, ⟨kind, afterKind⟩, readKind, read⟩ := read
      have atOpen := expect_sound readOpen
      have atType := expect_sound readType
      have atKind := (takeStr_sound readKind).1
      subst atOpen atType atKind
      simp only at read
      split at read
      · next regular =>
        subst regular
        simp only [Option.bind_eq_some_iff] at read
        obtain ⟨⟨tag, afterTag⟩, readTag, read⟩ := read
        have atTag := (takeStr_sound readTag).1
        subst atTag
        simp only at read
        split at read
        · next isExecutable =>
          subst isExecutable
          simp only [Option.bind_eq_some_iff, Option.some.injEq, Prod.mk.injEq] at read
          obtain ⟨afterEmpty, readEmpty, afterContents, readContents, ⟨contents, afterBytes⟩, readBytes,
            afterClose, readClose, isTree, isRest⟩ := read
          have atEmpty := expect_sound readEmpty
          have atContents := expect_sound readContents
          have atBytes := takeStr_sound readBytes
          have atClose := expect_sound readClose
          subst atEmpty atContents atClose isTree isRest
          rw [atBytes.1]
          simp [canonical, encodeNode, atBytes.2]
        · split at read
          · next notExecutable isContents =>
            subst isContents
            simp only [Option.bind_eq_some_iff, Option.some.injEq, Prod.mk.injEq] at read
            obtain ⟨⟨contents, afterBytes⟩, readBytes, afterClose, readClose, isTree, isRest⟩ := read
            have atBytes := takeStr_sound readBytes
            have atClose := expect_sound readClose
            subst atClose isTree isRest
            rw [atBytes.1]
            simp [canonical, encodeNode, atBytes.2]
          · simp at read
      · split at read
        · next notRegular isSymlink =>
          subst isSymlink
          simp only [Option.bind_eq_some_iff, Option.some.injEq, Prod.mk.injEq] at read
          obtain ⟨afterTarget, readTarget, ⟨target, afterBytes⟩, readBytes, afterClose, readClose, isTree,
            isRest⟩ := read
          have atTarget := expect_sound readTarget
          have atBytes := takeStr_sound readBytes
          have atClose := expect_sound readClose
          subst atTarget atClose isTree isRest
          rw [atBytes.1]
          simp [canonical, encodeNode, atBytes.2]
        · split at read
          · next notRegular notSymlink isDirectory =>
            subst isDirectory
            simp only [Option.bind_eq_some_iff, Option.some.injEq, Prod.mk.injEq] at read
            obtain ⟨⟨entries, afterEntries⟩, readEntries, isTree, isRest⟩ := read
            obtain ⟨valid, atEntries⟩ := ih.2 _ _ _ _ readEntries
            subst isTree isRest atEntries
            simp [canonical, encodeNode, valid]
          · simp at read
    · simp only [parseEntries, Option.bind_eq_some_iff] at read
      obtain ⟨⟨tag, afterTag⟩, readTag, read⟩ := read
      have atTag := (takeStr_sound readTag).1
      subst atTag
      simp only at read
      split at read
      · next isClose =>
        subst isClose
        simp only [Option.some.injEq, Prod.mk.injEq] at read
        obtain ⟨isEntries, isRest⟩ := read
        subst isEntries isRest
        simp [canonicalEntries, encodeEntries]
      · split at read
        · next notClose isEntry =>
          subst isEntry
          simp only [Option.bind_eq_some_iff] at read
          obtain ⟨afterOpen, readOpen, afterName, readName, ⟨name, afterBytes⟩, readBytes, read⟩ := read
          simp only at read
          split at read
          · next named =>
            simp only [Option.bind_eq_some_iff, Option.some.injEq, Prod.mk.injEq] at read
            obtain ⟨afterNode, readNode, ⟨node, afterTree⟩, readTree, afterClose, readClose,
              ⟨others, afterOthers⟩, readOthers, isEntries, isRest⟩ := read
            have atOpen := expect_sound readOpen
            have atName := expect_sound readName
            have atBytes := (takeStr_sound readBytes).1
            have atNode := expect_sound readNode
            obtain ⟨nodeValid, atTree⟩ := ih.1 _ _ _ readTree
            have atClose := expect_sound readClose
            obtain ⟨othersValid, atOthers⟩ := ih.2 _ _ _ _ readOthers
            subst atOpen atName atBytes atNode atTree atClose atOthers isEntries isRest
            simp only [Bool.and_eq_true] at named
            simp [canonicalEntries, encodeEntries, named, nodeValid, othersValid]
          · simp at read
        · simp at read

/-- Round trip: a canonical tree's archive parses back to the tree. -/
theorem parse_encode (tree : Lit) (valid : canonical tree = true) : parse (encode tree) = some tree := by
  have read := (parseNode_encodeNode (encodeNode tree).length).1 tree [] (size_le_length tree) valid
  rw [List.append_nil] at read
  simp [parse, encode, expect_str tokMagic _ (by decide), read]

/-- `parse` accepts only canonical archives: the tree it returns is
canonical, and encoding that tree gives back the input, every byte of it.
So there is no second archive for any tree, no padding to vary, and nothing
after the end. -/
theorem parse_sound {bytes : Bytes} {tree : Lit} (parsed : parse bytes = some tree) :
    canonical tree = true ∧ encode tree = bytes := by
  unfold parse at parsed
  split at parsed
  · simp at parsed
  · next body readMagic =>
    split at parsed
    · next found rest readNode =>
      simp only [Option.some.injEq] at parsed
      subst parsed
      obtain ⟨valid, atNode⟩ := (parseNode_sound body.length).1 _ _ _ readNode
      refine ⟨valid, ?_⟩
      rw [expect_sound readMagic, atNode, List.append_nil, encode]
    · simp at parsed

/-- Two canonical trees with the same archive are the same tree. A hash of
the archive therefore names one tree. -/
theorem encode_injective {first second : Lit} (firstValid : canonical first = true)
    (secondValid : canonical second = true) (same : encode first = encode second) : first = second := by
  have one := parse_encode first firstValid
  rw [same, parse_encode second secondValid] at one
  exact (Option.some.inj one).symm

/-! ## Nodes -/

mutual

/-- A node with every file's bytes read in. Fails when the reader has no
bytes for a file, or gives bytes of another size than the node records. -/
def literal (read : ContentRef → Option Bytes) : Node → Option Lit
  | .file executable size content =>
    match read content with
    | some bytes => if bytes.length = size then some (.file executable bytes) else none
    | none => none
  | .symlink target => some (.symlink target)
  | .dir entries => (literalEntries read entries).map .dir

/-- The same for a directory's entries. -/
def literalEntries (read : ContentRef → Option Bytes) : List (Bytes × Node) → Option (List (Bytes × Lit))
  | [] => some []
  | (name, node) :: rest =>
    match literal read node, literalEntries read rest with
    | some first, some others => some ((name, first) :: others)
    | _, _ => none

end


mutual

/-- A literal tree as a node, storing each file's bytes with `put`, which
returns the reference they are stored under. -/
def store (put : Bytes → ContentRef) : Lit → Node
  | .file executable contents => .file executable contents.length (put contents)
  | .symlink target => .symlink target
  | .dir entries => .dir (storeEntries put entries)

/-- The same for a directory's entries. -/
def storeEntries (put : Bytes → ContentRef) : List (Bytes × Lit) → List (Bytes × Node)
  | [] => []
  | (name, node) :: rest => (name, store put node) :: storeEntries put rest

end

mutual

/-- Whether a node is one an archive can express: every name is valid, every
directory's names strictly ascend, and every file size and link target is at
most `limit - 8` (preventing `u64` padding wraparound). -/
def expressible : Node → Bool
  | .file _ size _ => decide (size ≤ limit - 8)
  | .symlink target => decide (target.length ≤ limit - 8)
  | .dir entries => expressibleEntries none entries

/-- The same for entries after a directory's previous name. -/
def expressibleEntries (previous : Option Bytes) : List (Bytes × Node) → Bool
  | [] => true
  | (name, node) :: rest =>
    validName name && follows previous name && expressible node && expressibleEntries (some name) rest

end

/-- A node's archive, reading file bytes through `read`. Fails for a node
that is not expressible, and for a file the reader cannot supply. -/
def serialize (read : ContentRef → Option Bytes) (node : Node) : Option Bytes :=
  if expressible node then (literal read node).map encode else none

mutual

/-- Reading files in keeps a tree canonical. -/
theorem literal_canonical (read : ContentRef → Option Bytes) : ∀ (node : Node) (tree : Lit),
    literal read node = some tree → expressible node = true → canonical tree = true
  | .file executable size content, tree, loaded, valid => by
    simp only [literal] at loaded
    split at loaded
    · split at loaded
      · next sized =>
        simp only [Option.some.injEq] at loaded
        subst loaded
        simpa [canonical, expressible, sized] using valid
      · simp at loaded
    · simp at loaded
  | .symlink target, tree, loaded, valid => by
    simp only [literal, Option.some.injEq] at loaded
    subst loaded
    simpa [canonical, expressible] using valid
  | .dir entries, tree, loaded, valid => by
    simp only [literal, Option.map_eq_some_iff] at loaded
    obtain ⟨inner, loadedInner, isTree⟩ := loaded
    subst isTree
    simp only [expressible] at valid
    simpa [canonical] using literalEntries_canonical read entries inner none loadedInner valid

/-- The same for entries. -/
theorem literalEntries_canonical (read : ContentRef → Option Bytes) : ∀ (entries : List (Bytes × Node))
    (trees : List (Bytes × Lit)) (previous : Option Bytes), literalEntries read entries = some trees →
    expressibleEntries previous entries = true → canonicalEntries previous trees = true
  | [], trees, previous, loaded, valid => by
    simp only [literalEntries, Option.some.injEq] at loaded
    subst loaded
    rfl
  | (name, node) :: rest, trees, previous, loaded, valid => by
    simp only [literalEntries] at loaded
    split at loaded
    · next first others loadedFirst loadedOthers =>
      simp only [Option.some.injEq] at loaded
      subst loaded
      simp only [expressibleEntries, Bool.and_eq_true] at valid
      simp [canonicalEntries, valid.1.1.1, valid.1.1.2, literal_canonical read node first loadedFirst valid.1.2,
        literalEntries_canonical read rest others (some name) loadedOthers valid.2]
    · simp at loaded

end

/-- What `serialize` succeeding means: the node is expressible, the reader
supplied its literal form, and the archive is that form's encoding. -/
theorem serialize_some {read : ContentRef → Option Bytes} {node : Node} {bytes : Bytes}
    (written : serialize read node = some bytes) :
    expressible node = true ∧ ∃ tree, literal read node = some tree ∧ encode tree = bytes := by
  unfold serialize at written
  split at written
  · next valid => exact ⟨valid, by simpa [Option.map_eq_some_iff] using written⟩
  · simp at written

/-- A canonical node whose files the reader supplies serializes. -/
theorem serialize_total {read : ContentRef → Option Bytes} {node : Node} {tree : Lit}
    (valid : expressible node = true) (loaded : literal read node = some tree) :
    serialize read node = some (encode tree) := by
  simp [serialize, valid, loaded]

/-- Every archive `serialize` writes parses, to the node's literal form. -/
theorem parse_serialize {read : ContentRef → Option Bytes} {node : Node} {bytes : Bytes}
    (written : serialize read node = some bytes) :
    ∃ tree, literal read node = some tree ∧ parse bytes = some tree := by
  obtain ⟨valid, tree, loaded, encoded⟩ := serialize_some written
  exact ⟨tree, loaded, encoded ▸ parse_encode tree (literal_canonical read node tree loaded valid)⟩

mutual

/-- A node is the stored form of its literal form, when `put` gives back the
reference the reader was asked for. -/
theorem store_literal {read : ContentRef → Option Bytes} {put : Bytes → ContentRef}
    (names : ∀ content bytes, read content = some bytes → put bytes = content) :
    ∀ (node : Node) (tree : Lit), literal read node = some tree → store put tree = node
  | .file executable size content, tree, loaded => by
    simp only [literal] at loaded
    split at loaded
    · next bytes found =>
      split at loaded
      · next sized =>
        simp only [Option.some.injEq] at loaded
        subst loaded
        simp [store, sized, names content bytes found]
      · simp at loaded
    · simp at loaded
  | .symlink target, tree, loaded => by
    simp only [literal, Option.some.injEq] at loaded
    subst loaded
    rfl
  | .dir entries, tree, loaded => by
    simp only [literal, Option.map_eq_some_iff] at loaded
    obtain ⟨inner, loadedInner, isTree⟩ := loaded
    subst isTree
    simp [store, storeEntries_literal names entries inner loadedInner]

/-- The same for entries. -/
theorem storeEntries_literal {read : ContentRef → Option Bytes} {put : Bytes → ContentRef}
    (names : ∀ content bytes, read content = some bytes → put bytes = content) :
    ∀ (entries : List (Bytes × Node)) (trees : List (Bytes × Lit)),
      literalEntries read entries = some trees → storeEntries put trees = entries
  | [], trees, loaded => by
    simp only [literalEntries, Option.some.injEq] at loaded
    subst loaded
    rfl
  | (name, node) :: rest, trees, loaded => by
    simp only [literalEntries] at loaded
    split at loaded
    · next first others loadedFirst loadedOthers =>
      simp only [Option.some.injEq] at loaded
      subst loaded
      simp [storeEntries, store_literal names node first loadedFirst,
        storeEntries_literal names rest others loadedOthers]
    · simp at loaded

end

/-- `serialize` is injective: two nodes with the same archive are the same
node, and both are canonical. `put` is the function from a file's
bytes to its reference; that one exists says a reference is determined by
the bytes, which is how file content is identified. -/
theorem serialize_injective {read : ContentRef → Option Bytes} {put : Bytes → ContentRef}
    (names : ∀ content bytes, read content = some bytes → put bytes = content) {first second : Node}
    {bytes : Bytes} (one : serialize read first = some bytes) (two : serialize read second = some bytes) :
    first = second := by
  obtain ⟨firstValid, tree, loaded, encoded⟩ := serialize_some one
  obtain ⟨secondValid, tree', loaded', encoded'⟩ := serialize_some two
  have same := encode_injective (literal_canonical read first tree loaded firstValid)
    (literal_canonical read second tree' loaded' secondValid) (encoded.trans encoded'.symm)
  rw [← store_literal names first tree loaded, ← store_literal names second tree' loaded', same]

mutual

/-- Storing a tree and reading it back gives the tree, when the reader
returns what was stored. -/
theorem literal_store {read : ContentRef → Option Bytes} {put : Bytes → ContentRef}
    (kept : ∀ bytes, read (put bytes) = some bytes) : ∀ tree : Lit,
    literal read (store put tree) = some tree
  | .file _ _ => by simp [store, literal, kept]
  | .symlink _ => by simp [store, literal]
  | .dir entries => by simp [store, literal, literalEntries_store kept entries]

/-- The same for entries. -/
theorem literalEntries_store {read : ContentRef → Option Bytes} {put : Bytes → ContentRef}
    (kept : ∀ bytes, read (put bytes) = some bytes) : ∀ entries : List (Bytes × Lit),
    literalEntries read (storeEntries put entries) = some entries
  | [] => rfl
  | (name, node) :: rest => by
    simp [storeEntries, literalEntries, literal_store kept node, literalEntries_store kept rest]

end

mutual

/-- A stored canonical tree is a canonical node. -/
theorem store_canonical (put : Bytes → ContentRef) : ∀ tree : Lit,
    canonical tree = true → expressible (store put tree) = true
  | .file _ _, valid => by simpa [store, expressible, canonical] using valid
  | .symlink _, valid => by simpa [store, expressible, canonical] using valid
  | .dir entries, valid => by
    simp only [canonical] at valid
    simpa [store, expressible] using storeEntries_canonical put entries none valid

/-- The same for entries. -/
theorem storeEntries_canonical (put : Bytes → ContentRef) : ∀ (entries : List (Bytes × Lit))
    (previous : Option Bytes), canonicalEntries previous entries = true →
    expressibleEntries previous (storeEntries put entries) = true
  | [], _, _ => rfl
  | (name, node) :: rest, previous, valid => by
    simp only [canonicalEntries, Bool.and_eq_true] at valid
    simp [storeEntries, expressibleEntries, valid.1.1.1, valid.1.1.2, store_canonical put node valid.1.2,
      storeEntries_canonical put rest (some name) valid.2]

end

/-- Every accepted archive is a canonical node: stored, it is expressible. -/
theorem store_expressible (put : Bytes → ContentRef) {bytes : Bytes} {tree : Lit}
    (parsed : parse bytes = some tree) : expressible (store put tree) = true :=
  store_canonical put tree (parse_sound parsed).1

/-- Every accepted archive is the archive of the node it stores as: unpacking
an archive and serializing the result gives back the same bytes. -/
theorem serialize_store {read : ContentRef → Option Bytes} {put : Bytes → ContentRef}
    (kept : ∀ bytes, read (put bytes) = some bytes) {bytes : Bytes} {tree : Lit}
    (parsed : parse bytes = some tree) : serialize read (store put tree) = some bytes := by
  simp [serialize, store_expressible put parsed, literal_store kept tree, (parse_sound parsed).2]

/-! ## Canonical trees and the content store -/

mutual

/-- Whether every file size and link target in a node is at most `limit - 8`. -/
def bounded : Node → Bool
  | .file _ size _ => decide (size ≤ limit - 8)
  | .symlink target => decide (target.length ≤ limit - 8)
  | .dir entries => boundedEntries entries

/-- The same for a directory's entries. -/
def boundedEntries : List (Bytes × Node) → Bool
  | [] => true
  | (_, node) :: rest => bounded node && boundedEntries rest

end

/-- Entries are bounded when each is. -/
theorem boundedEntries_iff (entries : List (Bytes × Node)) :
    boundedEntries entries = true ↔ ∀ name node, (name, node) ∈ entries → bounded node = true := by
  induction entries with
  | nil => simp [boundedEntries]
  | cons head rest ih =>
    obtain ⟨key, value⟩ := head
    simp only [boundedEntries, Bool.and_eq_true, ih]
    constructor
    · rintro ⟨first, others⟩ name node member
      rcases List.mem_cons.mp member with isHead | inRest
      · cases isHead
        exact first
      · exact others name node inRest
    · intro all
      exact ⟨all key value List.mem_cons_self,
        fun name node member => all name node (List.mem_cons_of_mem _ member)⟩

/-- The archive's entry order, each name greater than the one before, is
the tree's: names strictly ascending. -/
theorem expressibleEntries_iff (entries : List (Bytes × Node)) : ∀ previous : Option Bytes,
    expressibleEntries previous entries = true ↔
      (∀ before, previous = some before → ∀ entry ∈ entries, before < entry.1) ∧ Tree.Sorted entries ∧
        ∀ name node, (name, node) ∈ entries → validName name = true ∧ expressible node = true := by
  induction entries with
  | nil => intro previous; simp [expressibleEntries, Tree.Sorted]
  | cons head rest ih =>
    intro previous
    obtain ⟨key, value⟩ := head
    have after : follows previous key = true ↔ ∀ before, previous = some before → before < key := by
      cases previous <;> simp [follows]
    simp only [expressibleEntries, Bool.and_eq_true, ih (some key), after]
    constructor
    · rintro ⟨⟨⟨valid, ordered⟩, good⟩, below, sorted, all⟩
      refine ⟨?_, List.pairwise_cons.mpr ⟨fun entry member => below key rfl entry member, sorted⟩, ?_⟩
      · intro before isBefore entry member
        rcases List.mem_cons.mp member with isHead | inRest
        · exact isHead ▸ ordered before isBefore
        · exact List.lt_trans (ordered before isBefore) (below key rfl entry inRest)
      · intro name node member
        rcases List.mem_cons.mp member with isHead | inRest
        · cases isHead
          exact ⟨valid, good⟩
        · exact all name node inRest
    · rintro ⟨bound, sorted, all⟩
      obtain ⟨below, sortedRest⟩ := List.pairwise_cons.mp sorted
      exact ⟨⟨⟨(all key value List.mem_cons_self).1,
        fun before isBefore => bound before isBefore (key, value) List.mem_cons_self⟩,
        (all key value List.mem_cons_self).2⟩,
        fun before isBefore entry member => Option.some.inj isBefore ▸ below entry member, sortedRest,
        fun name node member => all name node (List.mem_cons_of_mem _ member)⟩

/-- What an archive can express is exactly a canonical tree whose file sizes
and link targets fit 64 bits. NAR adds no constraint of its own to the tree
data model, and lifts none. -/
theorem expressible_iff (node : Node) :
    expressible node = true ↔ Tree.Canonical node ∧ bounded node = true := by
  induction node using Tree.Node.induct with
  | file executable size content => simp [expressible, bounded, Tree.Canonical.file]
  | symlink target => simp [expressible, bounded, Tree.Canonical.symlink]
  | dir entries ih =>
    simp only [expressible, bounded, expressibleEntries_iff, boundedEntries_iff]
    constructor
    · rintro ⟨_, sorted, all⟩
      exact ⟨.dir entries sorted (fun name node member => (all name node member).1)
        (fun name node member => ((ih name node member).mp (all name node member).2).1),
        fun name node member => ((ih name node member).mp (all name node member).2).2⟩
    · rintro ⟨canonical, sized⟩
      exact ⟨fun before isBefore => (by cases isBefore), canonical.sorted, fun name node member =>
        ⟨(canonical.entry member).1,
          (ih name node member).mpr ⟨(canonical.entry member).2, sized name node member⟩⟩⟩

/-- Entries read in when each node does. -/
theorem literalEntries_some {read : ContentRef → Option Bytes} : ∀ entries : List (Bytes × Node),
    (∀ name node, (name, node) ∈ entries → ∃ tree, literal read node = some tree) →
    ∃ trees, literalEntries read entries = some trees
  | [], _ => ⟨[], rfl⟩
  | (name, node) :: rest, each => by
    obtain ⟨first, loaded⟩ := each name node List.mem_cons_self
    obtain ⟨others, loadedRest⟩ := literalEntries_some rest fun other value member =>
      each other value (List.mem_cons_of_mem _ member)
    exact ⟨(name, first) :: others, by simp [literalEntries, loaded, loadedRest]⟩

/-- A canonical node reads in whenever the reader returns, for every file at
every path in it, bytes of the size the file records. -/
theorem literal_supplied {read : ContentRef → Option Bytes} (node : Node) :
    Tree.Canonical node →
    (∀ path executable size content, Tree.lookup node path = some (.file executable size content) →
      ∃ bytes, read content = some bytes ∧ bytes.length = size) →
    ∃ tree, literal read node = some tree := by
  induction node using Tree.Node.induct with
  | file executable size content =>
    intro _ supplied
    obtain ⟨bytes, found, sized⟩ := supplied [] executable size content rfl
    exact ⟨.file executable bytes, by simp [literal, found, sized]⟩
  | symlink target => exact fun _ _ => ⟨.symlink target, rfl⟩
  | dir entries ih =>
    intro canonical supplied
    obtain ⟨trees, loaded⟩ := literalEntries_some (read := read) entries fun name node member =>
      ih name node member (canonical.entry member).2 fun path executable size content found =>
        supplied (name :: path) executable size content
          (by simp [Tree.lookup, Tree.child, Tree.find_of_mem canonical.sorted member, found])
    exact ⟨.dir trees, by simp [literal, loaded]⟩

/-- Every canonical node serializes, given a reader that returns the bytes of
every file in it. -/
theorem serialize_supplied {read : ContentRef → Option Bytes} {node : Node}
    (valid : expressible node = true)
    (supplied : ∀ path executable size content,
      Tree.lookup node path = some (.file executable size content) →
      ∃ bytes, read content = some bytes ∧ bytes.length = size) :
    ∃ bytes, serialize read node = some bytes := by
  obtain ⟨tree, loaded⟩ := literal_supplied node ((expressible_iff node).mp valid).1 supplied
  exact ⟨encode tree, serialize_total valid loaded⟩

mutual

/-- The contents of every file in a tree. -/
def files : Lit → List Bytes
  | .file _ contents => [contents]
  | .symlink _ => []
  | .dir entries => filesIn entries

/-- The contents of every file in a directory's entries. -/
def filesIn : List (Bytes × Lit) → List Bytes
  | [] => []
  | (_, node) :: rest => files node ++ filesIn rest

end

mutual

/-- Storing a tree and reading it back gives the tree, when the reader
returns what was stored for each file of the tree. -/
theorem literal_store_files {read : ContentRef → Option Bytes} {put : Bytes → ContentRef} : ∀ tree : Lit,
    (∀ contents ∈ files tree, read (put contents) = some contents) →
    literal read (store put tree) = some tree
  | .file _ contents, kept => by simp [store, literal, kept contents (by simp [files])]
  | .symlink _, _ => by simp [store, literal]
  | .dir entries, kept => by
    simp [store, literal, literalEntries_store_files entries (by simpa [files] using kept)]

/-- The same for entries. -/
theorem literalEntries_store_files {read : ContentRef → Option Bytes} {put : Bytes → ContentRef} :
    ∀ entries : List (Bytes × Lit), (∀ contents ∈ filesIn entries, read (put contents) = some contents) →
    literalEntries read (storeEntries put entries) = some entries
  | [], _ => rfl
  | (name, node) :: rest, kept => by
    simp [storeEntries, literalEntries,
      literal_store_files node (fun contents member => kept contents (by simp [filesIn, member])),
      literalEntries_store_files rest (fun contents member => kept contents (by simp [filesIn, member]))]

end

mutual

/-- Every file of a canonical tree is shorter than 2^64 bytes (`≤ limit - 8 < limit`). -/
theorem files_bounded : ∀ tree : Lit, canonical tree = true → ∀ contents ∈ files tree,
    contents.length < limit
  | .file _ _, valid, contents, member => by
    simp only [files, List.mem_singleton] at member
    have hLe : contents.length ≤ limit - 8 := by simpa [canonical, member] using valid
    have hLim : 8 < limit := by decide
    omega
  | .symlink _, _, _, member => by simp [files] at member
  | .dir entries, valid, contents, member => by
    simp only [canonical] at valid
    exact filesIn_bounded entries none valid contents (by simpa [files] using member)

/-- The same for entries. -/
theorem filesIn_bounded : ∀ (entries : List (Bytes × Lit)) (previous : Option Bytes),
    canonicalEntries previous entries = true → ∀ contents ∈ filesIn entries, contents.length < limit
  | [], _, _, _, member => by simp [filesIn] at member
  | (name, node) :: rest, previous, valid, contents, member => by
    simp only [canonicalEntries, Bool.and_eq_true] at valid
    simp only [filesIn, List.mem_append] at member
    rcases member with first | later
    · exact files_bounded node valid.1.2 contents first
    · exact filesIn_bounded rest (some name) valid.2 contents later

end

/-- With the content store's reader, two nodes with the same archive are the
same node. The reader verifies every body against its identifier, so a
reference that reads is the one reference of those bytes. `fits` is the set
of manifests the codec can hold; nothing is asked of it here, because a
file that was read has a manifest that was decoded. -/
theorem serialize_injective_content (profile : Chunker.Profile) (hash : Hash) {codec : Content.Codec}
    {fits : Content.Manifest → Prop} (lawful : codec.Lawful fits) (fetch : Content.Fetch)
    {first second : Node} {bytes : Bytes}
    (one : serialize (Content.read profile hash codec fetch) first = some bytes)
    (two : serialize (Content.read profile hash codec fetch) second = some bytes) : first = second :=
  serialize_injective (put := fun contents => (Content.store profile hash codec contents).1)
    (fun _ _ found => Content.read_canonical lawful found) one two

/-- Unpacking an archive into the content store and serializing the result
gives back the archive, from any source that holds the objects written for
the archive's files. `fits` is the set of manifests the codec can hold. The
codec must hold the manifest of every file shorter than 2^64 bytes, which is
every file an archive can carry; the stored format's codec does. -/
theorem serialize_store_content (profile : Chunker.Profile) (wf : profile.WellFormed)
    (hash : Hash) {codec : Content.Codec}
    {fits : Content.Manifest → Prop} (lawful : codec.Lawful fits) {fetch : Content.Fetch}
    {bytes : Bytes} {tree : Lit} (parsed : parse bytes = some tree)
    (holds : ∀ contents ∈ files tree, ∀ object ∈ (Content.store profile hash codec contents).2,
      fetch object.id = some object.body)
    (sized : ∀ contents : Bytes, contents.length < limit → profile.min < contents.length →
      fits (Content.Manifest.of hash (Chunker.chunk profile contents))) :
    serialize (Content.read profile hash codec fetch)
      (store (fun contents => (Content.store profile hash codec contents).1) tree) = some bytes := by
  have valid := (parse_sound parsed).1
  have loaded := literal_store_files (read := Content.read profile hash codec fetch)
    (put := fun contents => (Content.store profile hash codec contents).1) tree fun contents member =>
      Content.read_store profile wf hash lawful contents (holds contents member)
        (sized contents (files_bounded tree valid contents member))
  simp [serialize, store_expressible _ parsed, loaded, (parse_sound parsed).2]

end Terrane.Nar
