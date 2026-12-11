import Terrane.Overlay
import Terrane.Surface

/-!
# Mounts

Three mounts present a tree as a filesystem.

The *read-only mount* is `terrane-fuse`, a FUSE server. What it reports for
a node is a function of the node alone (`attr`): a tree records no owner,
time, or mode beyond the executable bit, so the server fills those with
fixed values. A file is mode 0444, or 0555 when executable; a directory is
0555; a symbolic link is 0777. Owner and group are 0. Every time is second
1. A directory lists `.`, `..`, then its entries in stored order, which is
ascending by name (`listing`). Inode numbers are the one thing that is not a
function of the tree: the server numbers nodes per connection, in the order
the kernel first looks them up, starting at 16 and never reusing a number
(`Conn`). The root is inode 1.

The *image mount* serves a tree whose files are all sealed on the host. It
is overlayfs with no upper layer: the lower layer is a mounted composefs
image holding only metadata, and the sealed directory is a data-only layer
that the image's files redirect into. `verity=require` makes the kernel
refuse a file whose sealed bytes do not match the digest in the image.

The *writable mount* is overlayfs with the read-only mount below and a
private upper and work directory, which must be two directories on one
filesystem that supports `user.*` extended attributes (`userxattr`).
`Overlay` says how its upper directory becomes a commit.

Using `userxattr` is mandatory: without it, overlayfs records opaque
directories and xwhiteouts in `trusted.overlay.*`, which the kernel hides
with `-ENODATA` from any process lacking `CAP_SYS_ADMIN` in the initial
user namespace — silently corrupting commits into treating opaque
directories as merged directories and xwhiteouts as normal files. With
`userxattr`, overlayfs uses `user.overlay.*` (readable by the unprivileged
owner of the upper directory) and emits Linux 6.7+ `user.overlay.whiteout`
xwhiteouts when `mknod` of char device `0:0` is unavailable.

### Writable mount ownership (FUSE-layer presentation and user namespaces)

Linux rejects `mount_setattr(..., MOUNT_ATTR_IDMAP)` on overlayfs `fsmount`
descriptors with `-EINVAL` (`overlay_fs_type` does not advertise
`FS_ALLOW_IDMAP`). To let an unprivileged build user write to a writable
overlayfs mount and commit safely without running as root or holding
`CAP_SYS_ADMIN`, Terrane uses two valid Linux mechanisms:

* **FUSE-layer presentation (`fuseAttr`):** when `terrane-fuse` serves the
  read-only lower layer for a writable overlayfs mount (`forWritableLower = true`),
  it reports the build user's `(uid, gid)` and owner-writable modes (`0644` /
  `0755` for files, `0755` for directories) while the FUSE mount itself stays
  read-only (`MOUNT_ATTR_RDONLY`). Overlayfs sees the build user as owner of
  lower entries and triggers normal copy-up to `upperdir` on write, while
  preserving the executable bit (`copyUp_stable_fuseAttr`).
* **Unprivileged user namespace (`UsernsMap`):** alternatively, the build runs
  inside a user namespace whose `uid_map`/`gid_map` maps container `(0, 0)` to
  the host build user's `(buildUid, buildGid)` alongside `upperdir`/`workdir`
  owned by that user and `userxattr` so upper-layer overlayfs metadata lives in
  `user.overlay.*`. Inside the user namespace, host `buildUid:buildGid` files
  (`upperdir`, `workdir`, or a `fuseAttr buildUid buildGid true` /
  `buildUid:buildGid`-owned composefs lower layer) appear as container `(0, 0)`
  (`UsernsMap.toInsideOwner`), new files created by container root `(0, 0)` are
  owned by host `buildUid:buildGid` (`UsernsMap.toHostOwner`), and overlayfs
  copy-up succeeds (`userns_can_copy_up_mapped_owner`). On Linux 6.x
  (post-CVE-2023-0386), `ovl_copy_up_one()` rejects copying up any lower inode
  whose host UID/GID is unmapped in the user namespace with `-EOVERFLOW`
  (`userns_cannot_copy_up_hostRoot`), so any lower layer mounted beneath a
  userns writable overlayfs MUST report mapped host `(buildUid, buildGid)`
  ownership (via `fuseAttr buildUid buildGid true` or a composefs image built
  with `buildUid:buildGid` inodes) rather than host `(0, 0)`.

In both cases `upperdir` and `workdir` MUST be owned by the build/commit user
on a filesystem supporting `user.*` xattrs, and `writableMountAttrs` attaches
overlayfs with `MOUNT_ATTR_NOSUID` and `MOUNT_ATTR_NODEV` — NEVER
`MOUNT_ATTR_IDMAP` (`writable_no_idmap_on_overlay`).

The read-only mount is read by users other than the one the server runs
as: build users, and the kernel acting for the overlayfs mounts above it. It
is therefore mounted with `allow_other`, without which the kernel refuses
every other user before looking at a mode, and with `default_permissions`,
which makes the kernel check the reported modes itself. With the fixed
attributes this gives one policy for every mount of every tree: anyone may
read any file and enter any directory, and nobody may write.

## How the mounts are made

The overlay mounts and the read-only FUSE mount are made with the new mount
interface: `fsopen` (`"overlay"` or `"fuse"`), one `fsconfig` call per entry
of `readOnlyConfig`, `imageConfig`, or `writableConfig`, `fsconfig` with
`FSCONFIG_CMD_CREATE`, then `fsmount` and `move_mount`. Using `fsopen` +
`fsconfig` + `fsmount` for the read-only FUSE mount (`readOnlyConfig`)
produces a detached mount descriptor that `Realize.replace` can atomically
install beneath an existing mount via `move_mount(..., MOVE_MOUNT_BENEATH)`.
Every overlay layer is passed as an open directory descriptor
(`FSCONFIG_SET_FD`), never as a path string. A descriptor carries no text
for the kernel to parse, so no byte of a path can be read as a separator,
there is nothing to escape, and no length limit applies (`config_layers`).
This needs Linux 6.13 or later for descriptor-based overlayfs layers.

Checked against the Linux 6.18 source (`fs/overlayfs/params.c`,
`fs/fsopen.c`) and `Documentation/filesystems/overlayfs.rst`:

* the keys `lowerdir+` and `datadir+` exist since 6.8, and each call appends
  one layer; a `datadir+` layer is data-only;
* all of `lowerdir+`, `datadir+`, `upperdir`, and `workdir` accept a
  descriptor since 6.13;
* a string value is at most 255 bytes, and a string `upperdir` or `workdir`
  still has its backslashes removed, which is why strings are not used.

On a kernel older than 6.13 the fallback is `mount(2)` with one data string
(`imageCall`, `writableCall`). There the kernel splits the string at commas
and a `lowerdir` value at colons, and a backslash makes the next byte
ordinary (`splitFrom`, `unescapeFrom`, which follow `ovl_next_opt`,
`ovl_parse_param_split_lowerdirs`, and `ovl_unescape` of that source). A
path goes into the string with a backslash before every backslash, comma,
and colon (`escape`). A path that is not absolute or contains a NUL byte,
and a data string longer than a page allows, are refused (`writableMount`,
`imageMount`).

The model of the kernel's string parsing is a reading of one kernel
version's source, not a kernel guarantee. An implementation must confirm it
with a test in a virtual machine on each kernel it supports: mount with
paths that contain a comma, a colon, a backslash, and the text of another
option, and compare `/proc/self/mountinfo` with the intended layers. The
same test covers the descriptor form.

## Theorems

* `stat_attr`: the attributes `stat` reports for a path do not depend on the
  connection. Two mounts of one tree differ only in inode numbers.
* `copyUp_stable`: a file overlayfs copies up with its mode unchanged
  commits to the node it was.
* `open_valid`, `lookup_valid`, `lookup_assigns`, `lookup_stable`,
  `ino_distinct`, `ino_ne_unknown`: on one connection a node keeps its
  number, two nodes never share one, and no node ever receives the
  `unknownIno` (`0xFFFFFFFF`) sentinel.
* `everyone_reaches`, `everyone_reads`, `everyone_traverses`,
  `nobody_writes`, `no_write_bits`: every user can read every file and list
  and enter every directory of the read-only mount, and no user can write.
* `config_layers`: with descriptors, the layers the kernel uses are the
  given paths, for any bytes.
* `unescape_escape`, `writable_options`, `image_options`, `image_layers`,
  `writable_layers`: in the fallback, whatever bytes the paths hold, the
  kernel reads the data string as exactly the intended options and layers.
-/

namespace Terrane.Mount

/-! ## Attributes -/

/-- The file type a node is reported as. -/
inductive FileKind where
  /-- A regular file. -/
  | regular
  /-- A symbolic link. -/
  | symlink
  /-- A directory. -/
  | directory
  deriving DecidableEq, Repr

/-- What `stat` reports for a node, apart from its inode number. -/
structure Attr where
  /-- The file type. -/
  kind : FileKind
  /-- The permission bits. -/
  mode : Nat
  /-- The owner. -/
  uid : Nat
  /-- The group. -/
  gid : Nat
  /-- The link count. -/
  nlink : Nat
  /-- The size in bytes. -/
  size : Nat
  /-- The number of 512-byte blocks. -/
  blocks : Nat
  /-- The access, modification, and change time, in seconds; the nanosecond
  part is zero. -/
  time : Nat
  deriving DecidableEq, Repr

/-- The number of directories among a directory's entries. -/
def subdirectories : List (Bytes × Node) → Nat
  | [] => 0
  | (_, .dir _) :: rest => subdirectories rest + 1
  | _ :: rest => subdirectories rest

/-- The attributes of a node. A file's size is its content's size and its
link count is 1. A link's size is its target's length. A directory's size is
0 and its link count is 2 plus the number of its subdirectories. -/
def attr : Node → Attr
  | .file executable size _ =>
    { kind := .regular, mode := if executable then 0o555 else 0o444, uid := 0, gid := 0, nlink := 1,
      size := size, blocks := (size + 511) / 512, time := 1 }
  | .symlink target =>
    { kind := .symlink, mode := 0o777, uid := 0, gid := 0, nlink := 1, size := target.length,
      blocks := 0, time := 1 }
  | .dir entries =>
    { kind := .directory, mode := 0o555, uid := 0, gid := 0, nlink := 2 + subdirectories entries,
      size := 0, blocks := 0, time := 1 }

/-- What reading a directory returns, in order: `.`, `..`, then each entry's
name and file type in stored order. Anything but a directory has no
listing. -/
def listing : Node → List (Bytes × FileKind)
  | .dir entries =>
    (Surface.dot, .directory) :: (Surface.dotDot, .directory) ::
      entries.map fun entry => (entry.1, (attr entry.2).kind)
  | _ => []

/-- A file that overlayfs copied into the upper directory with the mode the
read-only mount gave it commits to the node it was: the two fixed file
modes are told apart by the executable bit. -/
theorem copyUp_stable (below : Option Node) (executable : Bool) (size : Nat) (content : ContentRef) :
    Overlay.present below (.file (attr (.file executable size content)).mode size content) =
      some (.file executable size content) := by
  cases executable <;> simp [Overlay.present, attr, Overlay.executable]

/-! ## Inode numbers -/

/-- The root's inode number, fixed by FUSE. -/
def rootIno : Nat := 1

/-- The first inode number given to a node other than the root. -/
def firstIno : Nat := 16

/-- The sentinel inode number reserved for unlooked-up directory entries
(`FUSE_UNKNOWN_INO`, `0xFFFFFFFF`). `Conn.lookup` skips it so no live node
can ever collide with the sentinel. -/
def unknownIno : Nat := 0xFFFFFFFF

/-- The next candidate inode number strictly above `n`, skipping `unknownIno`. -/
def nextIno (n : Nat) : Nat :=
  if n + 1 = unknownIno then n + 2 else n + 1

/-- One connection's inode table. A node is known by its path from the
mount's root: the tree never changes while mounted and has no hard links. -/
structure Conn where
  /-- The next number to give out. -/
  next : Nat
  /-- The numbers given out so far, newest first. -/
  assigned : List (Path × Nat)

/-- A new connection. -/
def Conn.open : Conn :=
  { next := firstIno, assigned := [] }

/-- The number recorded for a path. -/
def assignedTo (path : Path) : List (Path × Nat) → Option Nat
  | [] => none
  | (key, ino) :: rest => if path = key then some ino else assignedTo path rest

/-- The inode number of a node the kernel has looked up on this connection. -/
def Conn.ino (conn : Conn) (path : Path) : Option Nat :=
  if path = [] then some rootIno else assignedTo path conn.assigned

/-- A lookup of an existing node: its inode number and the connection
afterwards. The first lookup of a node gives it the next number, skipping
`unknownIno` (`0xFFFFFFFF`) if ever reached. The entry stays for the life of
the connection, also after the kernel forgets the inode, so a later lookup
answers the same number. -/
def Conn.lookup (conn : Conn) (path : Path) : Conn × Nat :=
  match conn.ino path with
  | some ino => (conn, ino)
  | none =>
    let ino := if conn.next = unknownIno then conn.next + 1 else conn.next
    ({ next := nextIno ino, assigned := (path, ino) :: conn.assigned }, ino)

/-- What holds of every connection: numbers given out lie between the first
number and the next one, none equals the `unknownIno` sentinel, and no number
was given to two paths. -/
structure Valid (conn : Conn) : Prop where
  /-- Numbering starts at `firstIno`. -/
  floor : firstIno ≤ conn.next
  /-- The next candidate number is never `unknownIno`. -/
  nextNotUnknown : conn.next ≠ unknownIno
  /-- Every number given out is at least `firstIno`, below `next`, and never
  `unknownIno`. -/
  range : ∀ path ino, assignedTo path conn.assigned = some ino →
    firstIno ≤ ino ∧ ino < conn.next ∧ ino ≠ unknownIno
  /-- No number was given out twice. -/
  distinct : ∀ first second ino, assignedTo first conn.assigned = some ino →
    assignedTo second conn.assigned = some ino → first = second

/-- A new connection is valid. -/
theorem open_valid : Valid Conn.open :=
  ⟨Nat.le_refl _, by decide, fun _ _ found => by simp [Conn.open, assignedTo] at found,
    fun _ _ _ found => by simp [Conn.open, assignedTo] at found⟩

/-- A lookup keeps a connection valid. -/
theorem lookup_valid {conn : Conn} (valid : Valid conn) (path : Path) : Valid (conn.lookup path).1 := by
  unfold Conn.lookup
  split
  · exact valid
  · have notUnknown : conn.next ≠ unknownIno := valid.nextNotUnknown
    have floor : firstIno ≤ conn.next := valid.floor
    simp only [notUnknown, ↓reduceIte]
    show Valid { next := nextIno conn.next, assigned := (path, conn.next) :: conn.assigned }
    have stepGt : conn.next < nextIno conn.next := by
      unfold nextIno
      split <;> omega
    have stepNotUnknown : nextIno conn.next ≠ unknownIno := by
      unfold nextIno
      split <;> omega
    refine ⟨by show firstIno ≤ nextIno conn.next; omega, stepNotUnknown, ?_, ?_⟩
    · intro other ino found
      show firstIno ≤ ino ∧ ino < nextIno conn.next ∧ ino ≠ unknownIno
      simp only [assignedTo] at found
      split at found
      · simp only [Option.some.injEq] at found
        omega
      · have := valid.range other ino found
        omega
    · intro first second ino one two
      simp only [assignedTo] at one two
      split at one <;> split at two
      · next isFirst isSecond => rw [isFirst, isSecond]
      · have := valid.range second ino two
        simp only [Option.some.injEq] at one
        omega
      · have := valid.range first ino one
        simp only [Option.some.injEq] at two
        omega
      · exact valid.distinct first second ino one two

/-- After a lookup the node has the number the lookup answered. -/
theorem lookup_assigns (conn : Conn) (path : Path) :
    (conn.lookup path).1.ino path = some (conn.lookup path).2 := by
  unfold Conn.lookup
  split
  · next ino known => exact known
  · next unknown =>
    have notRoot : path ≠ [] := fun isRoot => by simp [Conn.ino, isRoot] at unknown
    simp [Conn.ino, notRoot, assignedTo]

/-- A lookup never changes a number already given: a node's inode number is
stable for the connection. -/
theorem lookup_stable {conn : Conn} {other : Path} {ino : Nat} (path : Path)
    (known : conn.ino other = some ino) : (conn.lookup path).1.ino other = some ino := by
  unfold Conn.lookup
  split
  · exact known
  · next unknown =>
    have differ : other ≠ path := fun same => by simp [same, unknown] at known
    simpa [Conn.ino, assignedTo, differ] using known

/-- Two nodes on one connection never have the same inode number, so a
number, once given, is never given again. -/
theorem ino_distinct {conn : Conn} (valid : Valid conn) {first second : Path} {ino : Nat}
    (one : conn.ino first = some ino) (two : conn.ino second = some ino) : first = second := by
  unfold Conn.ino at one two
  split at one <;> split at two
  · next isFirst isSecond => rw [isFirst, isSecond]
  · have := valid.range second ino two
    simp only [Option.some.injEq, rootIno, firstIno] at one this
    omega
  · have := valid.range first ino one
    simp only [Option.some.injEq, rootIno, firstIno] at two this
    omega
  · exact valid.distinct first second ino one two

/-- No node on a valid connection ever receives the `unknownIno` sentinel. -/
theorem ino_ne_unknown {conn : Conn} (valid : Valid conn) {path : Path} {ino : Nat}
    (found : conn.ino path = some ino) : ino ≠ unknownIno := by
  unfold Conn.ino at found
  split at found
  · simp only [Option.some.injEq] at found
    rw [← found]
    decide
  · exact (valid.range path ino found).2.2

/-- What `stat` reports. -/
structure Stat where
  /-- The inode number on this connection. -/
  ino : Nat
  /-- Everything else. -/
  attr : Attr

/-- `stat` of a path in a mounted tree, without following a final symbolic
link: the report and the connection afterwards, or nothing when the path
names no node. -/
def stat (conn : Conn) (tree : Node) (path : Path) : Option (Conn × Stat) :=
  match Tree.lookup tree path with
  | some node => some ((conn.lookup path).1, { ino := (conn.lookup path).2, attr := attr node })
  | none => none

/-- Apart from the inode number, `stat` is a function of the tree and the
path: no connection state, mount, host, or time enters it. -/
theorem stat_attr (first second : Conn) (tree : Node) (path : Path) :
    (stat first tree path).map (·.2.attr) = (stat second tree path).map (·.2.attr) := by
  unfold stat
  cases Tree.lookup tree path <;> rfl

/-! ## Option strings -/

/-- ASCII text as bytes. -/
def ascii (text : String) : Bytes :=
  text.toList.map fun char => UInt8.ofNat char.toNat

/-- A number in decimal. -/
def decimal (value : Nat) : Bytes :=
  ascii (toString value)

/-- The byte `\`. -/
def backslash : UInt8 := 0x5C

/-- The byte `,`, which separates options. -/
def comma : UInt8 := 0x2C

/-- The byte `:`, which separates lower layers. -/
def colon : UInt8 := 0x3A

/-- Whether a byte is escaped in a path: backslash, comma, or colon. -/
def needsEscape (byte : UInt8) : Bool :=
  byte == backslash || byte == comma || byte == colon

/-- A path as it is written into an overlayfs option: a backslash before
every backslash, comma, and colon. -/
def escape : Bytes → Bytes
  | [] => []
  | byte :: rest => if needsEscape byte then backslash :: byte :: escape rest else byte :: escape rest

/-- How overlayfs reads an option's path: a backslash is dropped and the
byte after it is kept. `escaped` is whether the byte before was such a
backslash. -/
def unescapeFrom (escaped : Bool) : Bytes → Bytes
  | [] => []
  | byte :: rest =>
    if escaped then byte :: unescapeFrom false rest
    else if byte = backslash then unescapeFrom true rest
    else byte :: unescapeFrom false rest

/-- How overlayfs reads an option's path. -/
def unescape (text : Bytes) : Bytes :=
  unescapeFrom false text

/-- Puts a byte at the front of the first piece. -/
def consHead (byte : UInt8) : List Bytes → List Bytes
  | [] => [[byte]]
  | piece :: pieces => (byte :: piece) :: pieces

/-- How overlayfs splits text at a separator: a separator ends a piece
unless a backslash precedes it, and backslashes stay in the pieces.
`escaped` is whether the byte before was an escaping backslash. -/
def splitFrom (separator : UInt8) (escaped : Bool) : Bytes → List Bytes
  | [] => [[]]
  | byte :: rest =>
    if escaped then consHead byte (splitFrom separator false rest)
    else if byte = separator then [] :: splitFrom separator false rest
    else consHead byte (splitFrom separator (decide (byte = backslash)) rest)

/-- How overlayfs splits text at a separator. -/
def split (separator : UInt8) (text : Bytes) : List Bytes :=
  splitFrom separator false text

/-- Pieces joined with a separator. -/
def join (separator : UInt8) : List Bytes → Bytes
  | [] => []
  | [piece] => piece
  | piece :: next :: more => piece ++ separator :: join separator (next :: more)

/-- Whether text is one piece when split: no separator outside an escape,
and no escaping backslash at the very end. -/
def sealedFrom (separator : UInt8) (escaped : Bool) : Bytes → Bool
  | [] => !escaped
  | byte :: rest =>
    if escaped then sealedFrom separator false rest
    else if byte = separator then false
    else sealedFrom separator (decide (byte = backslash)) rest

/-- Whether text is one piece when split. -/
def sealed (separator : UInt8) (text : Bytes) : Bool :=
  sealedFrom separator false text

/-- Whether text has neither the separator nor a backslash. -/
def plain (separator : UInt8) (text : Bytes) : Bool :=
  text.all fun byte => byte != separator && byte != backslash

/-- The kernel recovers a path from its escaped form exactly. -/
theorem unescape_escape (path : Bytes) : unescape (escape path) = path := by
  unfold unescape
  induction path with
  | nil => rfl
  | cons byte rest ih =>
    cases special : needsEscape byte
    · have notBackslash : byte ≠ backslash := by
        intro same
        simp [needsEscape, same] at special
      simp [escape, special, unescapeFrom, notBackslash, ih]
    · simp [escape, special, unescapeFrom, ih]

/-- A sealed piece followed by a separator splits off whole. -/
theorem splitFrom_sealed_append (separator : UInt8) (more : Bytes) : ∀ (piece : Bytes) (escaped : Bool),
    sealedFrom separator escaped piece = true →
    splitFrom separator escaped (piece ++ separator :: more) = piece :: splitFrom separator false more
  | [], escaped, whole => by
    simp only [sealedFrom, Bool.not_eq_true'] at whole
    simp [whole, splitFrom]
  | byte :: rest, escaped, whole => by
    cases escaped
    · by_cases cut : byte = separator
      · simp [sealedFrom, cut] at whole
      · simp only [sealedFrom, cut, ite_false, Bool.false_eq_true] at whole
        simp [splitFrom, cut, consHead, splitFrom_sealed_append separator more rest _ whole]
    · simp only [sealedFrom, ite_true] at whole
      simp [splitFrom, consHead, splitFrom_sealed_append separator more rest _ whole]

/-- A sealed piece splits into itself. -/
theorem splitFrom_sealed (separator : UInt8) : ∀ (piece : Bytes) (escaped : Bool),
    sealedFrom separator escaped piece = true → splitFrom separator escaped piece = [piece]
  | [], _, _ => rfl
  | byte :: rest, escaped, whole => by
    cases escaped
    · by_cases cut : byte = separator
      · simp [sealedFrom, cut] at whole
      · simp only [sealedFrom, cut, ite_false, Bool.false_eq_true] at whole
        simp [splitFrom, cut, consHead, splitFrom_sealed separator rest _ whole]
    · simp only [sealedFrom, ite_true] at whole
      simp [splitFrom, consHead, splitFrom_sealed separator rest _ whole]

/-- Joined sealed pieces split back into the same pieces: no piece is cut,
and none is added. -/
theorem split_join (separator : UInt8) : ∀ pieces : List Bytes, pieces ≠ [] →
    (∀ piece ∈ pieces, sealed separator piece = true) → split separator (join separator pieces) = pieces
  | [], nonempty, _ => absurd rfl nonempty
  | [piece], _, whole => splitFrom_sealed separator piece false (whole piece (by simp))
  | piece :: next :: more, _, whole => by
    have rest := split_join separator (next :: more) (List.cons_ne_nil _ _)
      (fun other member => whole other (List.mem_cons_of_mem _ member))
    unfold split at rest ⊢
    rw [join, splitFrom_sealed_append separator _ piece false (whole piece (by simp)), rest]

/-- Text without separator or backslash does not change whether what
follows it is sealed. -/
theorem sealed_plain_append (separator : UInt8) (text tail : Bytes) (clean : plain separator text = true) :
    sealed separator (text ++ tail) = sealed separator tail := by
  unfold sealed
  induction text with
  | nil => rfl
  | cons byte rest ih =>
    simp only [plain, List.all_cons, Bool.and_eq_true, bne_iff_ne, ne_eq] at clean
    simp [sealedFrom, clean.1.1, clean.1.2, ih clean.2]

/-- An escaped path does not change whether what follows it is sealed,
whether the separator is the comma or the colon. -/
theorem sealed_escape_append {separator : UInt8} (special : separator = comma ∨ separator = colon)
    (path tail : Bytes) : sealed separator (escape path ++ tail) = sealed separator tail := by
  have notBackslash : backslash ≠ separator := by
    rcases special with isComma | isColon
    · rw [isComma]; decide
    · rw [isColon]; decide
  unfold sealed
  induction path with
  | nil => rfl
  | cons byte rest ih =>
    cases escaped : needsEscape byte
    · simp only [needsEscape, Bool.or_eq_false_iff, beq_eq_false_iff_ne, ne_eq] at escaped
      have differs : byte ≠ separator := by
        rcases special with isComma | isColon
        · exact isComma ▸ escaped.1.2
        · exact isColon ▸ escaped.2
      have unescaped : needsEscape byte = false := by simp [needsEscape, escaped]
      simp [escape, unescaped, sealedFrom, differs, escaped.1.1, ih]
    · simp [escape, escaped, sealedFrom, notBackslash, ih]

/-- An escaped path is one piece, for commas and for colons. -/
theorem sealed_escape {separator : UInt8} (special : separator = comma ∨ separator = colon) (path : Bytes) :
    sealed separator (escape path) = true := by
  have := sealed_escape_append special path []
  rwa [List.append_nil] at this

/-! ## Mount calls -/

/-- A `mount(2)` flag. -/
inductive Flag where
  /-- `MS_RDONLY`, written `ro`. -/
  | readOnly
  /-- `MS_NOSUID`, written `nosuid`. -/
  | noSuid
  /-- `MS_NODEV`, written `nodev`. -/
  | noDev
  deriving DecidableEq, Repr

/-- A flag's name in a mount option list. -/
def Flag.text : Flag → Bytes
  | .readOnly => ascii "ro"
  | .noSuid => ascii "nosuid"
  | .noDev => ascii "nodev"

/-- One `mount(2)` call, apart from the target directory. -/
structure MountCall where
  /-- The filesystem type. -/
  fstype : Bytes
  /-- The source argument. -/
  source : Bytes
  /-- The flags. -/
  flags : List Flag
  /-- The options of the data argument, in order. -/
  options : List Bytes

/-- The data argument: the options joined with commas. -/
def MountCall.data (call : MountCall) : Bytes :=
  join comma call.options

/-- The longest data argument: one page less the terminating NUL. -/
def dataLimit : Nat := 4095

/-- The read-only mount: flags `ro,nosuid,nodev`; the kernel checks
permissions from the reported modes (`default_permissions`) and lets users
other than the server's reach the mount (`allow_other`). `fd` is the FUSE
device descriptor, and `uid` and `gid` are the server's own. -/
def readOnlyMount (fd uid gid : Nat) : MountCall :=
  { fstype := ascii "fuse.terrane", source := ascii "terrane", flags := [.readOnly, .noSuid, .noDev],
    options := [ascii "fd=" ++ decimal fd, ascii "rootmode=40000", ascii "user_id=" ++ decimal uid,
      ascii "group_id=" ++ decimal gid, ascii "default_permissions", ascii "allow_other"] }

/-- The image mount. `image` is where the composefs image is mounted; it is
the only metadata layer. `sealedDir` is the sealed directory; after `::` it
is a data-only layer, reachable only through the image's redirects.
`verity=require` refuses any file whose sealed bytes lack the fs-verity
digest the image records. -/
def imageCall (image sealedDir : Bytes) : MountCall :=
  { fstype := ascii "overlay", source := ascii "overlay", flags := [.readOnly, .noSuid, .noDev],
    options := [ascii "lowerdir=" ++ (escape image ++ (ascii "::" ++ escape sealedDir)), ascii "metacopy=on",
      ascii "redirect_dir=follow", ascii "verity=require"] }

/-- The writable mount. `lower` is where the read-only mount is mounted.
`redirect_dir=nofollow`, `metacopy=off`, and `index=off` keep the upper
directory to the three forms `Overlay` reads while remaining compatible with
`userxattr` (Linux overlayfs rejects `redirect_dir=off` with `userxattr`
because `off` leaves `redirect_follow` enabled). `userxattr` stores overlayfs
metadata in `user.overlay.*` so an unprivileged committer can read opaque and
xwhiteout markers without `CAP_SYS_ADMIN` silent `-ENODATA` corruption. -/
def writableCall (lower upper work : Bytes) : MountCall :=
  { fstype := ascii "overlay", source := ascii "overlay", flags := [.noSuid, .noDev],
    options := [ascii "lowerdir=" ++ escape lower, ascii "upperdir=" ++ escape upper,
      ascii "workdir=" ++ escape work, ascii "redirect_dir=nofollow", ascii "metacopy=off", ascii "index=off",
      ascii "userxattr"] }

/-- Whether a path can be passed to the kernel: absolute, and without a NUL
byte. -/
def acceptable (path : Bytes) : Bool :=
  path.head? = some 0x2F && !path.contains 0x00

/-- The image mount's call, or nothing when a path is unacceptable or the
data argument is too long. -/
def imageMount (image sealedDir : Bytes) : Option MountCall :=
  if acceptable image && acceptable sealedDir && decide ((imageCall image sealedDir).data.length ≤ dataLimit)
  then some (imageCall image sealedDir) else none

/-- The writable mount's call, or nothing when a path is unacceptable or the
data argument is too long. -/
def writableMount (lower upper work : Bytes) : Option MountCall :=
  if acceptable lower && acceptable upper && acceptable work &&
      decide ((writableCall lower upper work).data.length ≤ dataLimit)
  then some (writableCall lower upper work) else none

/-- A fixed key followed by an escaped path is one option. -/
theorem sealed_option (key path : Bytes) (clean : plain comma key = true) :
    sealed comma (key ++ escape path) = true := by
  rw [sealed_plain_append comma key _ clean]
  exact sealed_escape (.inl rfl) path

/-- Fixed text without comma or backslash is one option. -/
theorem sealed_fixed (text : Bytes) (clean : plain comma text = true) : sealed comma text = true := by
  have := sealed_plain_append comma text [] clean
  rwa [List.append_nil] at this

/-- The kernel reads the writable mount's data argument as exactly its seven
options, whatever bytes the three paths hold. No path can end its option
early, add an option, or change another. -/
theorem writable_options (lower upper work : Bytes) :
    split comma (writableCall lower upper work).data = (writableCall lower upper work).options := by
  refine split_join comma _ (by simp [writableCall]) ?_
  intro option member
  simp only [writableCall, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with h | h | h | h | h | h | h <;> subst h
  · exact sealed_option _ _ (by decide)
  · exact sealed_option _ _ (by decide)
  · exact sealed_option _ _ (by decide)
  · exact sealed_fixed _ (by decide)
  · exact sealed_fixed _ (by decide)
  · exact sealed_fixed _ (by decide)
  · exact sealed_fixed _ (by decide)

/-- The kernel reads the image mount's data argument as exactly its four
options, whatever bytes the two paths hold. -/
theorem image_options (image sealedDir : Bytes) :
    split comma (imageCall image sealedDir).data = (imageCall image sealedDir).options := by
  refine split_join comma _ (by simp [imageCall]) ?_
  intro option member
  simp only [imageCall, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with h | h | h | h <;> subst h
  · rw [sealed_plain_append comma _ _ (by decide), sealed_escape_append (.inl rfl),
      sealed_plain_append comma _ _ (by decide)]
    exact sealed_escape (.inl rfl) sealedDir
  · exact sealed_fixed _ (by decide)
  · exact sealed_fixed _ (by decide)
  · exact sealed_fixed _ (by decide)

/-- The kernel reads the image mount's `lowerdir` value as the image, an
empty piece, and the sealed directory: one metadata layer, then the mark
that what follows is data-only, then one data-only layer. -/
theorem image_layers (image sealedDir : Bytes) :
    split colon (escape image ++ (ascii "::" ++ escape sealedDir)) = [escape image, [], escape sealedDir] := by
  have second : ascii "::" ++ escape sealedDir = colon :: ([] ++ colon :: escape sealedDir) := by
    simp [show ascii "::" = [colon, colon] by decide]
  unfold split
  rw [second, splitFrom_sealed_append colon _ _ false (sealed_escape (.inr rfl) image),
    splitFrom_sealed_append colon _ _ false rfl,
    splitFrom_sealed colon _ false (sealed_escape (.inr rfl) sealedDir)]

/-- The kernel reads the writable mount's `lowerdir` value as one layer. -/
theorem writable_layers (lower : Bytes) : split colon (escape lower) = [escape lower] :=
  splitFrom_sealed colon _ false (sealed_escape (.inr rfl) lower)

/-! ## Who may do what on the read-only mount -/

/-- A kind of access. -/
inductive Access where
  /-- Read a file's bytes or list a directory. -/
  | read
  /-- Change a file or a directory's entries. -/
  | write
  /-- Execute a file or look a name up in a directory. -/
  | execute
  deriving DecidableEq, Repr

/-- The permission bit of an access within one class's three bits. -/
def Access.bit : Access → Nat
  | .read => 4
  | .write => 2
  | .execute => 1

/-- The three permission bits that apply to a caller: the owner's when the
caller's user is the owner, else the group's when the caller is in the
group, else the others'. -/
def classBits (attr : Attr) (uid : Nat) (groups : List Nat) : Nat :=
  if uid = attr.uid then attr.mode / 64 % 8
  else if attr.gid ∈ groups then attr.mode / 8 % 8
  else attr.mode % 8

/-- Whether the mode bits grant an access to a caller without privilege.
This is the check `default_permissions` makes the kernel perform. -/
def permits (attr : Attr) (uid : Nat) (groups : List Nat) (access : Access) : Bool :=
  classBits attr uid groups / access.bit % 2 = 1

/-- Whether the kernel lets a user reach a FUSE mount at all: the user is
the server's, or the mount has `allow_other`. -/
def reaches (call : MountCall) (server uid : Nat) : Bool :=
  decide (uid = server ∨ ascii "allow_other" ∈ call.options)

/-- Whether a caller may make an access to a node through a mount: the
caller reaches the mount, a write is not to a read-only mount, and the mode
bits grant it. -/
def mayAccess (call : MountCall) (server : Nat) (attr : Attr) (uid : Nat) (groups : List Nat)
    (access : Access) : Bool :=
  reaches call server uid && !(decide (access = .write) && decide (Flag.readOnly ∈ call.flags)) &&
    permits attr uid groups access

/-- Every user reaches the read-only mount. -/
theorem everyone_reaches (fd server gid uid : Nat) : reaches (readOnlyMount fd server gid) server uid = true := by
  simp [reaches, readOnlyMount]

/-- A file's or directory's mode gives the owner, the group, and everyone
else the same three bits, so the caller's identity does not matter. -/
theorem classBits_attr (node : Node) (uid : Nat) (groups : List Nat) :
    classBits (attr node) uid groups = (attr node).mode % 8 := by
  cases node with
  | file executable size content =>
    cases executable <;> simp only [classBits, attr] <;> by_cases owner : uid = 0 <;>
      by_cases member : 0 ∈ groups <;> simp [owner, member]
  | symlink target =>
    simp only [classBits, attr]
    by_cases owner : uid = 0 <;> by_cases member : 0 ∈ groups <;> simp [owner, member]
  | dir entries =>
    simp only [classBits, attr]
    by_cases owner : uid = 0 <;> by_cases member : 0 ∈ groups <;> simp [owner, member]

/-- Every user, in any groups, can read every file of the read-only mount. -/
theorem everyone_reads (fd server gid uid : Nat) (groups : List Nat) (executable : Bool) (size : Nat)
    (content : ContentRef) :
    mayAccess (readOnlyMount fd server gid) server (attr (.file executable size content)) uid groups .read =
      true := by
  simp only [mayAccess, everyone_reaches, permits, classBits_attr]
  cases executable <;> simp [attr, Access.bit]

/-- Every user, in any groups, can list and enter every directory of the
read-only mount. -/
theorem everyone_traverses (fd server gid uid : Nat) (groups : List Nat) (entries : List (Bytes × Node)) :
    mayAccess (readOnlyMount fd server gid) server (attr (.dir entries)) uid groups .read = true ∧
      mayAccess (readOnlyMount fd server gid) server (attr (.dir entries)) uid groups .execute = true := by
  simp only [mayAccess, everyone_reaches, permits, classBits_attr]
  simp [attr, Access.bit]

/-- Nobody can write through the read-only mount, whatever the node and
whoever the caller: the mount is read-only. -/
theorem nobody_writes (fd server gid uid : Nat) (groups : List Nat) (node : Node) :
    mayAccess (readOnlyMount fd server gid) server (attr node) uid groups .write = false := by
  simp [mayAccess, readOnlyMount]

/-- No file or directory has a write bit for anyone, so the modes alone
refuse a write, also through a mount stacked above this one. -/
theorem no_write_bits (uid : Nat) (groups : List Nat) (node : Node) (notLink : (attr node).kind ≠ .symlink) :
    permits (attr node) uid groups .write = false := by
  simp only [permits, classBits_attr]
  cases node with
  | file executable size content => cases executable <;> simp [attr, Access.bit]
  | symlink target => simp [attr] at notLink
  | dir entries => simp [attr, Access.bit]

/-! ## Mounts by the new mount interface (`fsopen` / `fsconfig`) -/

/-- One `fsconfig` call on a filesystem context (`fsopen("overlay")` or
`fsopen("fuse")`). -/
inductive Config where
  /-- `FSCONFIG_SET_FD`: the layer `key` is the directory at `path`, passed
  as a descriptor opened with `O_PATH | O_DIRECTORY | O_CLOEXEC`. -/
  | descriptor (key : Bytes) (path : Bytes)
  /-- `FSCONFIG_SET_STRING` of a fixed value. -/
  | string (key : Bytes) (value : Bytes)
  /-- `FSCONFIG_SET_FLAG`. -/
  | flag (key : Bytes)
  deriving DecidableEq, Repr

/-- The read-only FUSE mount's `fsconfig` calls on `fsopen("fuse")`, in order,
before `FSCONFIG_CMD_CREATE` and `fsmount`. Using the new mount interface
produces a detached mount descriptor that `Realize.replace` can install
beneath an existing mount via `move_mount(..., MOVE_MOUNT_BENEATH)`. The
detached mount is attached with `MOUNT_ATTR_RDONLY`, `MOUNT_ATTR_NOSUID`,
and `MOUNT_ATTR_NODEV`. -/
def readOnlyConfig (fd uid gid : Nat) : List Config :=
  [.string (ascii "source") (ascii "terrane"), .string (ascii "subtype") (ascii "terrane"),
    .string (ascii "fd") (decimal fd), .string (ascii "rootmode") (ascii "40000"),
    .string (ascii "user_id") (decimal uid), .string (ascii "group_id") (decimal gid),
    .flag (ascii "default_permissions"), .flag (ascii "allow_other"), .flag (ascii "ro")]

/-- The image mount's `fsconfig` calls on `fsopen("overlay")`, in order,
before `FSCONFIG_CMD_CREATE`. The mount is then attached with `nosuid` and
`nodev`. -/
def imageConfig (image sealedDir : Bytes) : List Config :=
  [.descriptor (ascii "lowerdir+") image, .descriptor (ascii "datadir+") sealedDir,
    .string (ascii "metacopy") (ascii "on"), .string (ascii "redirect_dir") (ascii "follow"),
    .string (ascii "verity") (ascii "require"), .flag (ascii "ro")]

/-- The writable mount's `fsconfig` calls on `fsopen("overlay")`, in order,
before `FSCONFIG_CMD_CREATE`. `userxattr` keeps overlayfs metadata in
`user.overlay.*` so unprivileged committers never hit silent `-ENODATA` on
`trusted.overlay.*`. Attach the detached mount descriptor from `fsmount` with
`writableMountAttrs` (`nosuid` and `nodev`, NEVER `MOUNT_ATTR_IDMAP`, which
Linux rejects with `-EINVAL` on overlayfs); non-root build-user ownership comes
from FUSE-layer presentation (`fuseAttr`) or an unprivileged user namespace
(`UsernsMap`). -/
def writableConfig (lower upper work : Bytes) : List Config :=
  [.descriptor (ascii "lowerdir+") lower, .descriptor (ascii "upperdir") upper,
    .descriptor (ascii "workdir") work, .string (ascii "redirect_dir") (ascii "nofollow"),
    .string (ascii "metacopy") (ascii "off"), .string (ascii "index") (ascii "off"),
    .flag (ascii "userxattr")]

/-- Mount attributes passed to `mount_setattr` / `fsmount` when attaching a
mount descriptor. -/
inductive MountAttr where
  | rdonly
  | nosuid
  | nodev
  | idmap
  deriving DecidableEq, Repr

/-- Whether Linux permits `attr` directly on an overlayfs `fsmount` descriptor.
Linux rejects `MOUNT_ATTR_IDMAP` directly on overlayfs with `-EINVAL`. -/
def MountAttr.validOnOverlay : MountAttr → Bool
  | .idmap => false
  | _ => true

/-- Attach attributes for the writable overlayfs mount (`nosuid`, `nodev`). -/
def writableMountAttrs : List MountAttr :=
  [.nosuid, .nodev]

/-- Every attribute attached to the writable overlayfs mount is valid on Linux
overlayfs; `MOUNT_ATTR_IDMAP` is never passed on an overlayfs descriptor. -/
theorem writable_no_idmap_on_overlay :
    .idmap ∉ writableMountAttrs ∧ writableMountAttrs.all MountAttr.validOnOverlay = true := by
  decide

/-- FUSE-layer attribute presentation for a read-only lower mount. When
`forWritableLower = false`, this is the standalone read-only policy `attr`
(`uid = 0, gid = 0, 0444/0555`). When `forWritableLower = true`, `terrane-fuse`
reports `(uid, gid)` and owner-writable modes (`0644`/`0755` for files, `0755`
for directories) so overlayfs DAC allows the build user to copy-up and mutate
directories while the FUSE mount itself remains `MOUNT_ATTR_RDONLY`. -/
def fuseAttr (uid gid : Nat) (forWritableLower : Bool) (node : Node) : Attr :=
  if !forWritableLower then attr node
  else
    match node with
    | .file executable size _ =>
      { kind := .regular, mode := if executable then 0o755 else 0o644, uid := uid, gid := gid,
        nlink := 1, size := size, blocks := (size + 511) / 512, time := 1 }
    | .symlink target =>
      { kind := .symlink, mode := 0o777, uid := uid, gid := gid, nlink := 1,
        size := target.length, blocks := 0, time := 1 }
    | .dir entries =>
      { kind := .directory, mode := 0o755, uid := uid, gid := gid,
        nlink := 2 + subdirectories entries, size := 0, blocks := 0, time := 1 }

/-- When `forWritableLower = false`, `fuseAttr` is identical to `attr`. -/
theorem fuseAttr_readOnly (uid gid : Nat) (node : Node) :
    fuseAttr uid gid false node = attr node := rfl

/-- In writable-lower FUSE presentation, every regular file and directory is
owned by `(uid, gid)` with owner-write (`0o200`) and owner-read (`0o400`)
enabled, and directories have owner-traverse (`0o100`) enabled, permitting
unprivileged overlayfs copy-up without `MOUNT_ATTR_IDMAP`. -/
theorem fuseAttr_owner_writable (uid gid : Nat) (node : Node) :
    (fuseAttr uid gid true node).uid = uid ∧
      (fuseAttr uid gid true node).gid = gid ∧
      ((fuseAttr uid gid true node).mode &&& 0o600 = 0o600) ∧
      (∀ entries, node = .dir entries → (fuseAttr uid gid true node).mode &&& 0o700 = 0o700) := by
  cases node with
  | file exec size id =>
    cases exec <;> simp [fuseAttr]
  | symlink target =>
    simp [fuseAttr]
  | dir entries =>
    simp [fuseAttr]

/-- A file copied up from a `fuseAttr uid gid true` lower layer with its mode
unchanged still commits to the exact same Terrane node (`Overlay.present`). -/
theorem copyUp_stable_fuseAttr (below : Option Node) (uid gid : Nat) (executable : Bool)
    (size : Nat) (content : ContentRef) :
    Overlay.present below (.file (fuseAttr uid gid true (.file executable size content)).mode size
        content) =
      some (.file executable size content) := by
  cases executable <;> simp [Overlay.present, fuseAttr, Overlay.executable]

/-- Linux `overflowuid` / `overflowgid` (`65534`, `nobody`/`nogroup`) reported
inside a user namespace for host inodes whose UID/GID has no entry in
`uid_map`/`gid_map`. -/
def overflowId : Nat := 65534

/-- A single-entry Linux user-namespace UID/GID mapping (`uid_map`/`gid_map`:
`inside outside 1`), associating `inside` inside the user namespace with
`outside` on the host. -/
structure UsernsMap where
  insideUid : Nat
  outsideUid : Nat
  insideGid : Nat
  outsideGid : Nat
  deriving DecidableEq, Repr

/-- Translates an inside-namespace `(uid, gid)` to the host `(uid, gid)` (the
ownership assigned on the host when a process inside the userns creates a file
in `upperdir`), returning `none` if unmapped. -/
def UsernsMap.toHostOwner (m : UsernsMap) (insideUid insideGid : Nat) : Option (Nat × Nat) :=
  if insideUid = m.insideUid ∧ insideGid = m.insideGid then
    some (m.outsideUid, m.outsideGid)
  else none

/-- Translates a host-layer inode's `(hostUid, hostGid)` as observed from
inside the user namespace (`from_kuid_munged` / `from_kgid_munged`): host
`outsideUid`/`outsideGid` appears as `insideUid`/`insideGid`, while any
unmapped host owner (such as host `0:0` on a composefs lower layer when
`outsideUid ≠ 0`) appears as `overflowId` (`65534`, `nobody`). -/
def UsernsMap.toInsideOwner (m : UsernsMap) (hostUid hostGid : Nat) : Nat × Nat :=
  (if hostUid = m.outsideUid then m.insideUid else overflowId,
   if hostGid = m.outsideGid then m.insideGid else overflowId)

/-- Inside the userns, files created by container root `(0, 0)` are owned on
the host by `(buildUid, buildGid)`. -/
theorem userns_toHost_root_is_build (buildUid buildGid : Nat) :
    (UsernsMap.mk 0 buildUid 0 buildGid).toHostOwner 0 0 = some (buildUid, buildGid) := rfl

/-- Host files owned by `(buildUid, buildGid)` (`upperdir`, `workdir`, or a
`fuseAttr buildUid buildGid` lower layer) appear as container root `(0, 0)`
inside the userns. -/
theorem userns_toInside_build_is_root (buildUid buildGid : Nat) :
    (UsernsMap.mk 0 buildUid 0 buildGid).toInsideOwner buildUid buildGid = (0, 0) := by
  simp [UsernsMap.toInsideOwner]

/-- Unmapped host `(0, 0)` lower-layer inodes (e.g., an initial-userns
composefs image when `buildUid ≠ 0 ∧ buildGid ≠ 0`) appear inside the userns as
`overflowId` (`65534`, `nobody`) rather than root or `buildUid` — they remain
readable via world-read `0444`/`0555` bits, but Linux 6.x `ovl_copy_up_one()`
refuses copy-up with `-EOVERFLOW` (`userns_cannot_copy_up_hostRoot`). -/
theorem userns_toInside_hostRoot_is_overflow {buildUid buildGid : Nat}
    (hUid : buildUid ≠ 0) (hGid : buildGid ≠ 0) :
    (UsernsMap.mk 0 buildUid 0 buildGid).toInsideOwner 0 0 = (overflowId, overflowId) := by
  simp [UsernsMap.toInsideOwner, hUid.symm, hGid.symm]

/-- Whether Linux 6.x `ovl_copy_up_one()` permits copying up a lower-layer inode
with host ownership `(hostUid, hostGid)` inside the user namespace `m` (requiring
both UID and GID to be mapped in `m`, otherwise copy-up fails with `-EOVERFLOW`). -/
def UsernsMap.canCopyUp (m : UsernsMap) (hostUid hostGid : Nat) : Bool :=
  decide (hostUid = m.outsideUid ∧ hostGid = m.outsideGid)

/-- On Linux 6.x (post-CVE-2023-0386), an unprivileged `0 buildUid 1` user
namespace (`buildUid ≠ 0 ∨ buildGid ≠ 0`) CANNOT copy up host-`(0, 0)` lower
inodes (`ovl_copy_up_one()` fails with `-EOVERFLOW`). -/
theorem userns_cannot_copy_up_hostRoot {buildUid buildGid : Nat}
    (hUnmapped : buildUid ≠ 0 ∨ buildGid ≠ 0) :
    (UsernsMap.mk 0 buildUid 0 buildGid).canCopyUp 0 0 = false := by
  simp only [UsernsMap.canCopyUp, decide_eq_false_iff_not, not_and]
  intro hU hG
  rcases hUnmapped with hNeU | hNeG
  · exact hNeU hU.symm
  · exact hNeG hG.symm

/-- Lower-layer inodes reporting mapped host `(buildUid, buildGid)` ownership
(from `fuseAttr buildUid buildGid true` or a composefs image built with
`buildUid:buildGid` inodes) copy up cleanly inside a `0 buildUid 1` userns. -/
theorem userns_can_copy_up_mapped_owner (buildUid buildGid : Nat) :
    (UsernsMap.mk 0 buildUid 0 buildGid).canCopyUp buildUid buildGid = true := by
  simp [UsernsMap.canCopyUp]

/-- The image mount's calls, or nothing when a path is not absolute or
contains a NUL byte. -/
def imageSetup (image sealedDir : Bytes) : Option (List Config) :=
  if acceptable image && acceptable sealedDir then some (imageConfig image sealedDir) else none

/-- The writable mount's calls, or nothing when a path is not absolute or
contains a NUL byte. -/
def writableSetup (lower upper work : Bytes) : Option (List Config) :=
  if acceptable lower && acceptable upper && acceptable work then some (writableConfig lower upper work)
  else none

/-- The layer a call gives the kernel: its key and the directory the
descriptor is open on. The kernel takes the directory from the descriptor
and parses nothing. -/
def Config.layer : Config → Option (Bytes × Bytes)
  | .descriptor key path => some (key, path)
  | .string _ _ => none
  | .flag _ => none

/-- With descriptors the kernel's layers are the given directories, in the
given roles, for any bytes in their paths: nothing is escaped and nothing
can be misread. -/
theorem config_layers (image sealedDir lower upper work : Bytes) :
    (imageConfig image sealedDir).filterMap Config.layer =
        [(ascii "lowerdir+", image), (ascii "datadir+", sealedDir)] ∧
      (writableConfig lower upper work).filterMap Config.layer =
        [(ascii "lowerdir+", lower), (ascii "upperdir", upper), (ascii "workdir", work)] :=
  ⟨rfl, rfl⟩

end Terrane.Mount
