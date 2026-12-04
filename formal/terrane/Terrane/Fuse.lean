import Terrane.Format.Index
import Terrane.Host.Seal
import Terrane.Content
import Terrane.Wire.Errors

/-!
# The read-only FUSE server

`terrane-fuse` serves one tree over one FUSE connection. It holds a
validated structural index (`Format.Index`) and nothing else about the tree:
every metadata reply is read from the index, and file bytes come from sealed
files on the host. The server never writes. This module is its request
handling, as a function from a state and a request to a state and a reply
(`step`). The index, the cache, and the sealed directory are arguments of
`step` and are not part of what it returns: no request can change them.

## State

The state is the connection's inode table (`Mount.Conn`), a lookup count per
inode number, and the open handles.

* A node gets its number the first time the kernel is told of it, by a
  LOOKUP reply or a READDIRPLUS entry, and keeps it for the life of the
  connection. Each such reply adds one to the number's count (`enter`).
* FORGET subtracts what the kernel says it forgot. A number whose count is
  zero is forgotten: a request that names it is answered `ESTALE`
  (`State.path`), and so is a request naming a number never given out. The
  root, number 1, is never forgotten. BATCH_FORGET is one FORGET per item.
* A later LOOKUP of a forgotten node answers the same number again.

The model finds a number's entry by its path (`State.path`, then
`Format.Index.locate`). An implementation stores the entry's index beside
the number when it gives the number out; the path is a function of the
number, so the two agree.

## Requests

* LOOKUP, GETATTR, READLINK answer from the index. Each entry and attribute
  reply carries a cache timeout: unlimited when the view is pinned to a
  commit, zero when it follows a ref (`timeout`). Generation is 0.
* OPENDIR gives a handle. READDIR and READDIRPLUS take an offset, which is a
  position in the directory's listing: 0 is `.`, 1 is `..`, and `2 + k` is
  entry `k` of the directory's run. A reply holds as many whole entries from
  that position as fit the kernel's buffer (`page`); each entry carries the
  offset of the one after it. READDIR reports inode number `unknownIno` for
  every entry, because it does not count as a lookup. READDIRPLUS gives each
  child its number and attributes and counts one lookup for it; `.` and `..`
  carry no attributes and count nothing.
* OPEN of a file asks the host cache for a descriptor of the file's sealed
  file, by sealed-file id, under the mount's lease (`Env.obtain`). When the
  file is not resident the cache fetches, verifies, and seals it first; the
  server waits. The reply names the descriptor as the backing file when the
  connection negotiated passthrough, so the kernel reads it without calling
  the server. Otherwise READ answers from the same descriptor. A file's
  bytes are never copied into the server's memory to be checked: the sealed
  file was verified when it was sealed and cannot change (`Host.Seal`).
* STATFS reports a full, read-only filesystem.
* Every request that would change anything is answered `EROFS`. Any other
  request is answered `ENOSYS`.

Errors are `Errno`. Three share their number with the gateway's outcomes in
`Wire.Outcome.errno` (`errno_matches_wire`); the rest exist only here.

## Theorems

* `start_inv`, `step_inv`: every number given out names a node of the tree,
  on every connection state a request sequence can reach.
* `attrAt_tree`, `linkAt_tree`, `listAt_tree`, `sealedAt_tree`: what the
  server reads from the index at a path is what the tree holds there.
* `lookup_reply`, `lookup_absent`, `getattr_reply`, `readlink_reply`: LOOKUP
  answers what `Mount.stat` specifies, and every reply's attributes are the
  tree's.
* `readdir_reply`, `page_prefix`, `page_progress`, `readAll_exact`: READDIR
  from any offset returns the listing from that position, at least one entry
  while any remain, and reading on from each reply's last offset returns
  every entry once, in order, `.` and `..` first.
* `lookup_counts`, `forget_counts`, `enterAll_counts`, `quiet_counts`,
  `step_counts`: a count rises by one per reply that names the number, falls
  by what FORGET says, and changes in no other way.
* `number_kept`, `numbers_distinct`: a number never moves to another node.
* `unknown_refused`, `path_unknown`: a request naming a forgotten number or
  a number never given out is refused.
* `write_refused`: a write-class request is answered `EROFS` and changes
  nothing.
* `open_reply`, `read_reply`, `read_exact`: OPEN returns a descriptor of
  the file's sealed file, and READ returns exactly the file's bytes in the
  requested range.
-/

namespace Terrane.Fuse

open Mount (Attr FileKind Conn)
open Format.Index (Index locate attrOf readlink readdir sealedOf)

/-! ## Errors -/

/-- The errors the server answers. -/
inductive Errno where
  /-- `ENOENT`: the directory has no entry of that name. -/
  | absent
  /-- `EIO`: the cache could not provide the sealed file. -/
  | io
  /-- `EBADF`: the handle is not open, or is not a handle of that kind for
  that inode. -/
  | badHandle
  /-- `ENOTDIR`: a directory operation on something else. -/
  | notDirectory
  /-- `EISDIR`: OPEN of a directory. -/
  | isDirectory
  /-- `EINVAL`: READLINK of something that is not a link, or a READDIR
  buffer too small for one entry. -/
  | invalid
  /-- `EROFS`: the request would change the filesystem. -/
  | readOnly
  /-- `ENOSYS`: the server does not handle this request. -/
  | notImplemented
  /-- `ELOOP`: OPEN of a symbolic link. -/
  | loop
  /-- `ESTALE`: the inode number is not one the kernel currently holds. -/
  | stale
  deriving DecidableEq, Repr

/-- The Linux errno number. -/
def Errno.code : Errno → Nat
  | .absent => 2
  | .io => 5
  | .badHandle => 9
  | .notDirectory => 20
  | .isDirectory => 21
  | .invalid => 22
  | .readOnly => 30
  | .notImplemented => 38
  | .loop => 40
  | .stale => 116

/-- The errno's name. -/
def Errno.name : Errno → String
  | .absent => "ENOENT"
  | .io => "EIO"
  | .badHandle => "EBADF"
  | .notDirectory => "ENOTDIR"
  | .isDirectory => "EISDIR"
  | .invalid => "EINVAL"
  | .readOnly => "EROFS"
  | .notImplemented => "ENOSYS"
  | .loop => "ELOOP"
  | .stale => "ESTALE"

/-- The errors that also exist as gateway outcomes have the same numbers
there. -/
theorem errno_matches_wire :
    Errno.absent.code = Wire.Outcome.absent.errno ∧ Errno.invalid.code = Wire.Outcome.invalid.errno ∧
      Errno.readOnly.code = Wire.Outcome.readOnly.errno :=
  ⟨rfl, rfl, rfl⟩

/-! ## Configuration and environment -/

/-- How long the kernel may cache an entry or attributes. -/
inductive Timeout where
  /-- For the life of the mount. On the wire: the largest value the seconds
  field holds. -/
  | unlimited
  /-- Not at all. -/
  | zero
  deriving DecidableEq, Repr

/-- The timeout of every entry and attribute reply: unlimited for a pinned
view, zero for a following view. -/
def timeout : Surface.ReaderMode → Timeout
  | .pinned => .unlimited
  | .following => .zero

/-- The seconds field of a timeout. The nanoseconds field is 0. -/
def Timeout.seconds : Timeout → Nat
  | .unlimited => 2 ^ 64 - 1
  | .zero => 0

/-- What is fixed for one mount. -/
structure Config where
  /-- Whether the view is pinned or following. -/
  mode : Surface.ReaderMode
  /-- The mount's lease in the host cache. It pins every sealed file the
  mount has opened. -/
  lease : Nat
  /-- Whether the connection negotiated passthrough reads at INIT. -/
  passthrough : Bool

/-- The host as the server sees it. A descriptor is the file it is open on,
so it is modelled as the file's inode number. -/
structure Env where
  /-- The sealed directory. -/
  fs : Host.Seal.Fs Digest
  /-- Asks the cache, under a lease, for a descriptor of the sealed file
  with an id. The cache fetches, verifies, and seals the file first when it
  is not resident. Nothing is returned when that fails. -/
  obtain : Nat → Digest → Option Nat

/-- What the server relies on from the host: a descriptor the cache returns
is open on the file under that id's sealed name, and every sealed name
denotes a finished file whose bytes measure to the name. The second is
`Host.Seal.reachable_inv`. -/
structure Env.Sound (env : Env) : Prop where
  /-- A returned descriptor is the sealed file of that id. -/
  sealed : ∀ lease id file, env.obtain lease id = some file → env.fs.sealed id = some file
  /-- The sealed directory's invariant. -/
  inv : Host.Seal.Inv Format.Index.fileId env.fs

/-- The bytes a descriptor reads. -/
def Env.bytes (env : Env) (file : Nat) : Bytes :=
  ((env.fs.inode file).map (·.content)).getD []

/-! ## State -/

/-- What a handle is open on. -/
inductive Handle where
  /-- A directory, by inode number. -/
  | dir (ino : Nat)
  /-- A file, by inode number, and the descriptor of its sealed file. -/
  | file (ino : Nat) (descriptor : Nat)
  deriving DecidableEq, Repr

/-- One connection's state. -/
structure State where
  /-- The inode numbers given out. -/
  conn : Conn
  /-- The lookup count of each number. -/
  counts : Nat → Nat
  /-- The open handles. -/
  handles : List (Nat × Handle)
  /-- The next handle to give out. -/
  nextHandle : Nat

/-- A new connection: no number given out, no handle open. -/
def State.start : State :=
  { conn := Conn.open, counts := fun _ => 0, handles := [], nextHandle := 1 }

/-- The path of the node an inode number names now: the root's for number 1,
and the assigned path for a number whose count is not zero. A forgotten
number and a number never given out name nothing. -/
def State.path (state : State) (ino : Nat) : Option Path :=
  if ino = Mount.rootIno then some []
  else if 0 < state.counts ino then (state.conn.assigned.find? (·.2 == ino)).map (·.1)
  else none

/-- Tells the kernel of the node at a path: gives the node its number, the
one it has or the next one, and counts one lookup. -/
def enter (state : State) (path : Path) : State × Nat :=
  ({ state with
      conn := (state.conn.lookup path).1
      counts := fun ino => if ino = (state.conn.lookup path).2 then state.counts ino + 1 else state.counts ino },
    (state.conn.lookup path).2)

/-- Opens a handle. -/
def State.allocate (state : State) (handle : Handle) : State × Nat :=
  ({ state with handles := (state.nextHandle, handle) :: state.handles, nextHandle := state.nextHandle + 1 },
    state.nextHandle)

/-- Closes a handle. -/
def State.close (state : State) (id : Nat) : State :=
  { state with handles := state.handles.filter (·.1 != id) }

/-! ## Reading the index at a path -/

/-- The attributes of the node at a path. -/
def attrAt (index : Index) (path : Path) : Option Attr :=
  (locate index path).bind (attrOf index)

/-- The target of the link at a path. -/
def linkAt (index : Index) (path : Path) : Option Bytes :=
  (locate index path).bind (readlink index)

/-- The listing of the directory at a path. -/
def listAt (index : Index) (path : Path) : Option (List (Bytes × FileKind)) :=
  (locate index path).bind (readdir index)

/-- The sealed-file id of the file at a path. -/
def sealedAt (index : Index) (path : Path) : Option Digest :=
  (locate index path).bind (sealedOf index)

/-- The attributes the server reads at a path are those of the tree's node
there. -/
theorem attrAt_tree {index : Index} (valid : Format.Index.Valid index) (path : Path) :
    attrAt index path = (Tree.lookup index.tree path).map Mount.attr := by
  unfold attrAt
  cases found : locate index path with
  | none => simp [Format.Index.locate_none valid found]
  | some entry =>
    obtain ⟨node, here, shows⟩ := Format.Index.locate_some valid found
    simp [here, Format.Index.attrOf_shows shows]

/-- A path with attributes names a node of the tree. -/
theorem attrAt_isNode {index : Index} (valid : Format.Index.Valid index) {path : Path} {attr : Attr}
    (found : attrAt index path = some attr) : ∃ node, Tree.lookup index.tree path = some node := by
  rw [attrAt_tree valid] at found
  cases here : Tree.lookup index.tree path with
  | none => simp [here] at found
  | some node => exact ⟨node, rfl⟩

/-- The target the server reads at a path is the tree's link target there. -/
theorem linkAt_tree {index : Index} (valid : Format.Index.Valid index) (path : Path) :
    linkAt index path = (Tree.lookup index.tree path).bind Format.Index.targetOf := by
  unfold linkAt
  cases found : locate index path with
  | none => simp [Format.Index.locate_none valid found]
  | some entry =>
    obtain ⟨node, here, shows⟩ := Format.Index.locate_some valid found
    simp [here, Format.Index.readlink_shows shows]

/-- The listing the server reads at a path is the mount's listing of the
tree's directory there. -/
theorem listAt_tree {index : Index} (valid : Format.Index.Valid index) (path : Path) :
    listAt index path = (Tree.lookup index.tree path).bind Format.Index.listingOf := by
  unfold listAt
  cases found : locate index path with
  | none => simp [Format.Index.locate_none valid found]
  | some entry =>
    obtain ⟨node, here, shows⟩ := Format.Index.locate_some valid found
    simp [here, Format.Index.readdir_shows shows]

/-- The sealed-file id the server reads at a path is the one the index
records for the content of the tree's file there. -/
theorem sealedAt_tree {index : Index} (valid : Format.Index.Valid index) (path : Path) :
    sealedAt index path =
      (Tree.lookup index.tree path).bind fun node => (Format.Index.referenceOf node).map index.sealing := by
  unfold sealedAt
  cases found : locate index path with
  | none => simp [Format.Index.locate_none valid found]
  | some entry =>
    obtain ⟨node, here, shows⟩ := Format.Index.locate_some valid found
    simp [here, Format.Index.sealedOf_shows shows]

/-! ## Directory pages -/

/-- The inode number READDIR reports for every entry, and READDIRPLUS for
`.` and `..`: the kernel shows it to callers and looks nothing up by it. -/
def unknownIno : Nat := 0xFFFFFFFF

/-- One directory entry of a reply. -/
structure Dirent where
  /-- The inode number. -/
  ino : Nat
  /-- The offset of the entry after this one. -/
  next : Nat
  /-- The file type. -/
  kind : FileKind
  /-- The name. -/
  name : Bytes
  deriving DecidableEq, Repr

/-- The bytes a READDIR entry takes in the reply: a 24-byte header and the
name, padded to a multiple of 8. -/
def direntCost (name : Bytes) : Nat :=
  24 + (name.length + 7) / 8 * 8

/-- The bytes a READDIRPLUS entry takes: a 128-byte entry reply before the
READDIR entry. -/
def direntPlusCost (name : Bytes) : Nat :=
  128 + direntCost name

/-- The entries from the front of a list that fit a buffer, whole. -/
def fill (cost : Bytes → Nat) : Nat → List (Bytes × FileKind) → List (Bytes × FileKind)
  | _, [] => []
  | budget, item :: rest => if cost item.1 ≤ budget then item :: fill cost (budget - cost item.1) rest else []

/-- One reply's entries: those from position `offset` of the listing that
fit `size` bytes. -/
def page (cost : Bytes → Nat) (listing : List (Bytes × FileKind)) (offset size : Nat) :
    List (Bytes × FileKind) :=
  fill cost size (listing.drop offset)

/-- Entries as READDIR sends them; `next` is the offset after the first. -/
def dirents : Nat → List (Bytes × FileKind) → List Dirent
  | _, [] => []
  | next, (name, kind) :: rest => ⟨unknownIno, next, kind, name⟩ :: dirents (next + 1) rest

/-- What the kernel collects by reading from `offset` with buffers of the
given sizes, each read starting where the last reply ended. -/
def readAll (cost : Bytes → Nat) (listing : List (Bytes × FileKind)) : Nat → List Nat → List (Bytes × FileKind)
  | _, [] => []
  | offset, size :: sizes =>
    page cost listing offset size ++ readAll cost listing (offset + (page cost listing offset size).length) sizes

/-- What fits is a prefix of what was offered: nothing is skipped and
nothing reordered. -/
theorem fill_prefix (cost : Bytes → Nat) : ∀ (budget : Nat) (items : List (Bytes × FileKind)),
    ∃ rest, fill cost budget items ++ rest = items
  | _, [] => ⟨[], rfl⟩
  | budget, item :: rest => by
    simp only [fill]
    split
    · obtain ⟨more, same⟩ := fill_prefix cost (budget - cost item.1) rest
      exact ⟨more, by simp [same]⟩
    · exact ⟨item :: rest, rfl⟩

/-- A reply is the listing from the offset, cut where the buffer ends. -/
theorem page_prefix (cost : Bytes → Nat) (listing : List (Bytes × FileKind)) (offset size : Nat) :
    ∃ rest, page cost listing offset size ++ rest = listing.drop offset :=
  fill_prefix cost size _

/-- While entries remain and the buffer holds the next one, the reply is
not empty. A buffer of 280 bytes, or 408 for READDIRPLUS, holds any entry. -/
theorem page_progress (cost : Bytes → Nat) (listing : List (Bytes × FileKind)) (offset size : Nat)
    {item : Bytes × FileKind} (next : listing[offset]? = some item) (room : cost item.1 ≤ size) :
    page cost listing offset size ≠ [] := by
  obtain ⟨earlier, later, split, length⟩ := Format.Index.split_at next
  simp [page, split, List.drop_left' length, fill, room]

/-- Reading on from each reply's end returns the listing from the first
offset with nothing missing, repeated, or out of order: what was collected,
followed by what is still unread, is the listing from where reading
began. From offset 0 that is `.`, `..`, then the names in order. -/
theorem readAll_exact (cost : Bytes → Nat) (listing : List (Bytes × FileKind)) :
    ∀ (sizes : List Nat) (offset : Nat),
      readAll cost listing offset sizes ++ listing.drop (offset + (readAll cost listing offset sizes).length) =
        listing.drop offset
  | [], offset => by simp [readAll]
  | size :: sizes, offset => by
    obtain ⟨rest, same⟩ := page_prefix cost listing offset size
    have later := readAll_exact cost listing sizes (offset + (page cost listing offset size).length)
    have unread : listing.drop (offset + (page cost listing offset size).length) = rest := by
      rw [← List.drop_drop, ← same, List.drop_left' rfl]
    simp only [readAll, List.length_append, List.append_assoc, ← Nat.add_assoc]
    rw [later, unread, same]

/-! ## Requests and replies -/

/-- The requests that would change the filesystem. -/
inductive WriteOp where
  | setattr | mknod | mkdir | unlink | rmdir | symlink | rename | link | write | create | setxattr
  | removexattr | fallocate | copyFileRange
  deriving DecidableEq, Repr

/-- A request from the kernel. `ino` is the header's node id. -/
inductive Request where
  /-- LOOKUP of a name in a directory. -/
  | lookup (parent : Nat) (name : Bytes)
  /-- FORGET: the kernel dropped `count` lookups of a number. -/
  | forget (ino count : Nat)
  /-- GETATTR. -/
  | getattr (ino : Nat)
  /-- READLINK. -/
  | readlink (ino : Nat)
  /-- OPENDIR. -/
  | opendir (ino : Nat)
  /-- READDIR from an offset into a buffer of `size` bytes. -/
  | readdir (ino handle offset size : Nat)
  /-- READDIRPLUS from an offset into a buffer of `size` bytes. -/
  | readdirplus (ino handle offset size : Nat)
  /-- RELEASEDIR. -/
  | releasedir (ino handle : Nat)
  /-- OPEN; `writing` is whether the access mode includes writing. -/
  | openFile (ino : Nat) (writing : Bool)
  /-- READ of `size` bytes from `offset`. -/
  | read (ino handle offset size : Nat)
  /-- RELEASE. -/
  | release (ino handle : Nat)
  /-- STATFS. -/
  | statfs
  /-- Any request that would change the filesystem. -/
  | write (op : WriteOp) (ino : Nat)
  /-- Any other request. -/
  | other
  deriving DecidableEq, Repr

/-- What STATFS reports. -/
structure Statfs where
  /-- The block size. -/
  blockSize : Nat
  /-- Total, free, and available blocks: all the same number, 0. -/
  blocks : Nat
  /-- The number of files: the index's entry count. -/
  files : Nat
  /-- Free file slots: 0. -/
  filesFree : Nat
  /-- The longest name. -/
  nameMax : Nat
  deriving DecidableEq, Repr

/-- A reply to the kernel. -/
inductive Reply where
  /-- Nothing is sent: FORGET has no reply. -/
  | silent
  /-- A failure. -/
  | error (errno : Errno)
  /-- An entry: the node's number and attributes, generation 0, and the
  entry and attribute timeouts. -/
  | entry (ino : Nat) (attr : Attr) (valid : Timeout)
  /-- Attributes, with their timeout. -/
  | attr (ino : Nat) (attr : Attr) (valid : Timeout)
  /-- A link's target. -/
  | link (target : Bytes)
  /-- A handle. `backing` is the sealed file's descriptor when reads pass
  through to it. -/
  | opened (handle : Nat) (backing : Option Nat)
  /-- File bytes. -/
  | data (bytes : Bytes)
  /-- READDIR entries. -/
  | entries (list : List Dirent)
  /-- READDIRPLUS entries, each with the child's attributes, or without for
  an entry that was not looked up. -/
  | entriesPlus (list : List (Dirent × Option Attr)) (valid : Timeout)
  /-- STATFS. -/
  | statfs (report : Statfs)
  /-- Success with no body. -/
  | ok
  deriving DecidableEq, Repr

/-- READDIRPLUS entries: each child that the index holds is entered and
carries its number and attributes; `.` and `..` are not children, so they
carry `unknownIno` and no attributes. `next` is the offset after the first
entry. -/
def enterAll (index : Index) (path : Path) : State → Nat → List (Bytes × FileKind) →
    State × List (Dirent × Option Attr)
  | state, _, [] => (state, [])
  | state, next, (name, kind) :: rest =>
    match attrAt index (path ++ [name]) with
    | some attr =>
      ((enterAll index path (enter state (path ++ [name])).1 (next + 1) rest).1,
        (⟨(enter state (path ++ [name])).2, next, kind, name⟩, some attr) ::
          (enterAll index path (enter state (path ++ [name])).1 (next + 1) rest).2)
    | none =>
      ((enterAll index path state (next + 1) rest).1,
        (⟨unknownIno, next, kind, name⟩, none) :: (enterAll index path state (next + 1) rest).2)

/-- Handles one request. -/
def step (index : Index) (config : Config) (env : Env) (state : State) : Request → State × Reply
  | .lookup parent name =>
    match state.path parent with
    | none => (state, .error .stale)
    | some path =>
      match listAt index path with
      | none => (state, .error .notDirectory)
      | some _ =>
        match attrAt index (path ++ [name]) with
        | none => (state, .error .absent)
        | some attr =>
          ((enter state (path ++ [name])).1, .entry (enter state (path ++ [name])).2 attr (timeout config.mode))
  | .forget ino count =>
    ({ state with counts := fun other => if other = ino then state.counts ino - count else state.counts other },
      .silent)
  | .getattr ino =>
    match state.path ino with
    | none => (state, .error .stale)
    | some path =>
      match attrAt index path with
      | none => (state, .error .io)
      | some attr => (state, .attr ino attr (timeout config.mode))
  | .readlink ino =>
    match state.path ino with
    | none => (state, .error .stale)
    | some path =>
      match linkAt index path with
      | none => (state, .error .invalid)
      | some target => (state, .link target)
  | .opendir ino =>
    match state.path ino with
    | none => (state, .error .stale)
    | some path =>
      match listAt index path with
      | none => (state, .error .notDirectory)
      | some _ => ((state.allocate (.dir ino)).1, .opened (state.allocate (.dir ino)).2 none)
  | .readdir ino handle offset size =>
    match state.path ino with
    | none => (state, .error .stale)
    | some path =>
      if state.handles.lookup handle = some (.dir ino) then
        match listAt index path with
        | none => (state, .error .notDirectory)
        | some listing =>
          if page direntCost listing offset size = [] ∧ offset < listing.length then (state, .error .invalid)
          else (state, .entries (dirents (offset + 1) (page direntCost listing offset size)))
      else (state, .error .badHandle)
  | .readdirplus ino handle offset size =>
    match state.path ino with
    | none => (state, .error .stale)
    | some path =>
      if state.handles.lookup handle = some (.dir ino) then
        match listAt index path with
        | none => (state, .error .notDirectory)
        | some listing =>
          if page direntPlusCost listing offset size = [] ∧ offset < listing.length then (state, .error .invalid)
          else
            ((enterAll index path state (offset + 1) (page direntPlusCost listing offset size)).1,
              .entriesPlus (enterAll index path state (offset + 1) (page direntPlusCost listing offset size)).2
                (timeout config.mode))
      else (state, .error .badHandle)
  | .releasedir ino handle =>
    if state.handles.lookup handle = some (.dir ino) then (state.close handle, .ok) else (state, .error .badHandle)
  | .openFile ino writing =>
    match state.path ino with
    | none => (state, .error .stale)
    | some path =>
      if writing then (state, .error .readOnly)
      else
        match sealedAt index path with
        | none =>
          match listAt index path with
          | some _ => (state, .error .isDirectory)
          | none => (state, .error .loop)
        | some id =>
          match env.obtain config.lease id with
          | none => (state, .error .io)
          | some descriptor =>
            ((state.allocate (.file ino descriptor)).1,
              .opened (state.allocate (.file ino descriptor)).2 (if config.passthrough then some descriptor else none))
  | .read ino handle offset size =>
    match state.path ino with
    | none => (state, .error .stale)
    | some _ =>
      match state.handles.lookup handle with
      | some (.file owner descriptor) =>
        if owner = ino then (state, .data (Content.slice offset size (env.bytes descriptor)))
        else (state, .error .badHandle)
      | _ => (state, .error .badHandle)
  | .release ino handle =>
    match state.handles.lookup handle with
    | some (.file owner _) => if owner = ino then (state.close handle, .ok) else (state, .error .badHandle)
    | _ => (state, .error .badHandle)
  | .statfs =>
    (state, .statfs { blockSize := 4096, blocks := 0, files := index.table.length, filesFree := 0, nameMax := 255 })
  | .write _ _ => (state, .error .readOnly)
  | .other => (state, .error .notImplemented)

/-- Whether a request can give out no number and change no count: every
request but LOOKUP, FORGET, and READDIRPLUS. -/
def Request.quiet : Request → Bool
  | .lookup _ _ | .forget _ _ | .readdirplus _ _ _ _ => false
  | _ => true

/-- The inode number a request must hold to be served. FORGET, the two
releases, STATFS, and the refused requests are answered whatever number they
name. -/
def Request.node : Request → Option Nat
  | .lookup parent _ => some parent
  | .getattr ino | .readlink ino | .opendir ino | .readdir ino _ _ _ | .readdirplus ino _ _ _
  | .openFile ino _ | .read ino _ _ _ => some ino
  | _ => none

/-- How many lookups of a number a reply gives the kernel. -/
def Reply.issued (ino : Nat) : Reply → Nat
  | .entry given _ _ => if ino = given then 1 else 0
  | .entriesPlus list _ => (list.filter fun item => item.2.isSome && item.1.ino == ino).length
  | _ => 0

/-! ## The invariant -/

/-- What holds of every state the server reaches: the inode table is valid,
every counted number was given out, and every number given out belongs to a
node of the tree. -/
structure Inv (index : Index) (state : State) : Prop where
  /-- The inode table's own invariant. -/
  conn : Mount.Valid state.conn
  /-- A number with a count was given out. -/
  counted : ∀ ino, 0 < state.counts ino → ∃ path, (path, ino) ∈ state.conn.assigned
  /-- A number given out is its path's number, and the path names a node. -/
  assigned : ∀ path ino, (path, ino) ∈ state.conn.assigned →
    state.conn.ino path = some ino ∧ ∃ node, Tree.lookup index.tree path = some node

/-- A new connection satisfies the invariant. -/
theorem start_inv (index : Index) : Inv index State.start :=
  ⟨Mount.open_valid, fun ino positive => by simp [State.start] at positive,
    fun path ino member => by simp [State.start, Conn.open] at member⟩

/-- A recorded number is in the table. -/
theorem mem_of_assignedTo : ∀ {assigned : List (Path × Nat)} {path : Path} {ino : Nat},
    Mount.assignedTo path assigned = some ino → (path, ino) ∈ assigned
  | [], _, _, found => by simp [Mount.assignedTo] at found
  | (key, value) :: rest, path, ino, found => by
    simp only [Mount.assignedTo] at found
    split at found
    · next same =>
      simp only [Option.some.injEq] at found
      simp [same, found]
    · exact List.mem_cons_of_mem _ (mem_of_assignedTo found)

/-- After a lookup the table holds what it held and at most the looked-up
path with the number answered. -/
theorem mem_lookup {conn : Conn} {path other : Path} {ino : Nat}
    (member : (other, ino) ∈ (conn.lookup path).1.assigned) :
    (other, ino) ∈ conn.assigned ∨ (other = path ∧ ino = (conn.lookup path).2) := by
  cases known : conn.ino path with
  | some number =>
    simp only [Conn.lookup, known] at member ⊢
    exact .inl member
  | none =>
    simp only [Conn.lookup, known, List.mem_cons, Prod.mk.injEq] at member ⊢
    rcases member with new | old
    · exact .inr new
    · exact .inl old

/-- A lookup removes nothing from the table. -/
theorem lookup_mono {conn : Conn} (path : Path) {other : Path} {ino : Nat} (member : (other, ino) ∈ conn.assigned) :
    (other, ino) ∈ (conn.lookup path).1.assigned := by
  cases known : conn.ino path with
  | some number => simpa only [Conn.lookup, known] using member
  | none => simp [Conn.lookup, known, member]

/-- After a lookup of a path below the root, the table holds the path with
the number answered. -/
theorem lookup_mem (conn : Conn) {path : Path} (below : path ≠ []) :
    (path, (conn.lookup path).2) ∈ (conn.lookup path).1.assigned := by
  cases known : conn.ino path with
  | some number =>
    simp only [Conn.lookup, known]
    simp only [Conn.ino, below, ↓reduceIte] at known
    exact mem_of_assignedTo known
  | none => simp [Conn.lookup, known]

/-- Telling the kernel of a node of the tree keeps the invariant. -/
theorem enter_inv {index : Index} {state : State} {path : Path} (inv : Inv index state) (below : path ≠ [])
    (isNode : ∃ node, Tree.lookup index.tree path = some node) : Inv index (enter state path).1 := by
  refine ⟨Mount.lookup_valid inv.conn path, ?_, ?_⟩
  · intro ino positive
    by_cases same : ino = (state.conn.lookup path).2
    · exact ⟨path, same ▸ lookup_mem state.conn below⟩
    · simp only [enter, same, ↓reduceIte] at positive
      obtain ⟨other, member⟩ := inv.counted ino positive
      exact ⟨other, lookup_mono path member⟩
  · intro other ino member
    rcases mem_lookup member with old | ⟨samePath, sameIno⟩
    · exact ⟨Mount.lookup_stable path (inv.assigned other ino old).1, (inv.assigned other ino old).2⟩
    · subst samePath sameIno
      exact ⟨Mount.lookup_assigns state.conn other, isNode⟩

/-- A state with the same inode table and counts satisfies the invariant. -/
theorem Inv.same {index : Index} {state other : State} (inv : Inv index state) (conn : other.conn = state.conn)
    (counts : other.counts = state.counts) : Inv index other :=
  ⟨conn ▸ inv.conn, fun ino positive => conn ▸ inv.counted ino (counts ▸ positive),
    fun path ino member => by
      rw [conn] at member ⊢
      exact inv.assigned path ino member⟩

/-- A READDIRPLUS reply keeps the invariant. -/
theorem enterAll_inv {index : Index} (valid : Format.Index.Valid index) (path : Path) :
    ∀ (items : List (Bytes × FileKind)) (state : State) (next : Nat), Inv index state →
      Inv index (enterAll index path state next items).1
  | [], _, _, inv => inv
  | (name, kind) :: rest, state, next, inv => by
    simp only [enterAll]
    cases found : attrAt index (path ++ [name]) with
    | none => exact enterAll_inv valid path rest state (next + 1) inv
    | some attr =>
      exact enterAll_inv valid path rest _ (next + 1) (enter_inv inv (by simp) (attrAt_isNode valid found))

/-- A quiet request leaves the inode table and the counts as they were. -/
theorem quiet_counts (index : Index) (config : Config) (env : Env) (state : State) {request : Request}
    (quiet : request.quiet = true) :
    (step index config env state request).1.conn = state.conn ∧
      (step index config env state request).1.counts = state.counts := by
  cases request <;> simp only [Request.quiet, Bool.false_eq_true] at quiet <;> simp only [step] <;>
    (repeat' split) <;> first | exact ⟨rfl, rfl⟩ | exact ⟨trivial, trivial⟩ | simp [State.allocate] | simp [State.close]

/-- Every request keeps the invariant. With `start_inv`: on any state a
request sequence reaches, every number the kernel holds names a node of the
tree. -/
theorem step_inv {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env) {state : State}
    (inv : Inv index state) (request : Request) : Inv index (step index config env state request).1 := by
  cases quiet : request.quiet with
  | true =>
    obtain ⟨conn, counts⟩ := quiet_counts index config env state quiet
    exact inv.same conn counts
  | false =>
    cases request with
    | lookup parent name =>
      simp only [step]
      repeat' split
      all_goals first
        | exact inv
        | exact enter_inv inv (by simp) (attrAt_isNode valid (by assumption))
    | forget ino count =>
      refine ⟨inv.conn, fun other positive => inv.counted other ?_, inv.assigned⟩
      simp only [step] at positive
      split at positive
      · next same => subst same; omega
      · exact positive
    | readdirplus ino handle offset size =>
      simp only [step]
      repeat' split
      all_goals first
        | exact inv
        | exact enterAll_inv valid _ _ _ _ inv
    | _ => simp [Request.quiet] at quiet

/-- The path a number names is a node of the tree, and the number is that
path's number in the inode table. -/
theorem path_spec {index : Index} {state : State} {ino : Nat} {path : Path} (inv : Inv index state)
    (named : state.path ino = some path) :
    state.conn.ino path = some ino ∧ ∃ node, Tree.lookup index.tree path = some node := by
  unfold State.path at named
  split at named
  · next root =>
    simp only [Option.some.injEq] at named
    subst named root
    exact ⟨rfl, index.tree, rfl⟩
  · split at named
    · cases found : state.conn.assigned.find? (·.2 == ino) with
      | none => simp [found] at named
      | some pair =>
        simp only [found, Option.map_some, Option.some.injEq] at named
        have hit := List.find?_some found
        have member := List.mem_of_find?_eq_some found
        obtain ⟨other, number⟩ := pair
        simp only [beq_iff_eq] at hit
        subst hit named
        exact inv.assigned _ _ member
    · cases named

/-- A number the kernel holds names the path it was given out for. -/
theorem path_of_ino {index : Index} {state : State} {ino : Nat} {path : Path} (inv : Inv index state)
    (number : state.conn.ino path = some ino) (held : ino = Mount.rootIno ∨ 0 < state.counts ino) :
    state.path ino = some path := by
  by_cases root : ino = Mount.rootIno
  · subst root
    have same : path = [] := Mount.ino_distinct inv.conn number rfl
    simp [State.path, same]
  · have positive : 0 < state.counts ino := held.resolve_left root
    obtain ⟨other, member⟩ := inv.counted ino positive
    cases found : state.conn.assigned.find? (·.2 == ino) with
    | none =>
      have none := List.find?_eq_none.mp found _ member
      simp at none
    | some pair =>
      have hit := List.find?_some found
      have inTable := List.mem_of_find?_eq_some found
      obtain ⟨first, given⟩ := pair
      simp only [beq_iff_eq] at hit
      subst hit
      have same : first = path := Mount.ino_distinct inv.conn (inv.assigned _ _ inTable).1 number
      simp [State.path, root, positive, found, same]

/-- A number that was never given out names nothing. -/
theorem path_unknown {index : Index} {state : State} {ino : Nat} (inv : Inv index state)
    (notRoot : ino ≠ Mount.rootIno) (never : ∀ path, state.conn.ino path ≠ some ino) : state.path ino = none := by
  have zero : ¬0 < state.counts ino := fun positive =>
    let ⟨path, member⟩ := inv.counted ino positive
    never path (inv.assigned path ino member).1
  simp [State.path, notRoot, zero]

/-! ## Replies -/

/-- A request that needs a number the kernel does not hold is answered
`ESTALE` and changes nothing. With `path_unknown`: a request naming a number
the connection never gave out is refused. -/
theorem unknown_refused (index : Index) (config : Config) (env : Env) {state : State} {request : Request}
    {ino : Nat} (needs : request.node = some ino) (gone : state.path ino = none) :
    step index config env state request = (state, .error .stale) := by
  cases request <;> simp only [Request.node, Option.some.injEq, reduceCtorEq] at needs <;> subst needs <;>
    simp [step, gone]

/-- A write-class request is answered `EROFS` and changes nothing. -/
theorem write_refused (index : Index) (config : Config) (env : Env) (state : State) (op : WriteOp) (ino : Nat) :
    step index config env state (.write op ino) = (state, .error .readOnly) :=
  rfl

/-- LOOKUP of an existing name answers the number and attributes that
`Mount.stat` specifies for the path, and leaves the inode table as `stat`
leaves it. -/
theorem lookup_reply {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env)
    {state : State} {parent : Nat} {path : Path} {name : Bytes} {entries : List (Bytes × Node)} {node : Node}
    (named : state.path parent = some path) (directory : Tree.lookup index.tree path = some (.dir entries))
    (child : Tree.lookup index.tree (path ++ [name]) = some node) :
    step index config env state (.lookup parent name) =
        ((enter state (path ++ [name])).1,
          .entry (state.conn.lookup (path ++ [name])).2 (Mount.attr node) (timeout config.mode)) ∧
      Mount.stat state.conn index.tree (path ++ [name]) =
        some ((enter state (path ++ [name])).1.conn,
          { ino := (state.conn.lookup (path ++ [name])).2, attr := Mount.attr node }) := by
  simp [step, named, listAt_tree valid, attrAt_tree valid, directory, child, Format.Index.listingOf, enter,
    Mount.stat]

/-- LOOKUP of a name the directory does not have answers `ENOENT`. -/
theorem lookup_absent {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env)
    {state : State} {parent : Nat} {path : Path} {name : Bytes} {entries : List (Bytes × Node)}
    (named : state.path parent = some path) (directory : Tree.lookup index.tree path = some (.dir entries))
    (child : Tree.lookup index.tree (path ++ [name]) = none) :
    step index config env state (.lookup parent name) = (state, .error .absent) := by
  simp [step, named, listAt_tree valid, attrAt_tree valid, directory, child, Format.Index.listingOf]

/-- GETATTR answers the attributes of the tree's node. -/
theorem getattr_reply {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env)
    {state : State} {ino : Nat} {path : Path} {node : Node} (named : state.path ino = some path)
    (here : Tree.lookup index.tree path = some node) :
    step index config env state (.getattr ino) = (state, .attr ino (Mount.attr node) (timeout config.mode)) := by
  simp [step, named, attrAt_tree valid, here]

/-- READLINK answers the link's target. -/
theorem readlink_reply {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env)
    {state : State} {ino : Nat} {path : Path} {target : Bytes} (named : state.path ino = some path)
    (here : Tree.lookup index.tree path = some (.symlink target)) :
    step index config env state (.readlink ino) = (state, .link target) := by
  simp [step, named, linkAt_tree valid, here, Format.Index.targetOf]

/-- READDIR answers the page of the mount's listing at the offset, each
entry with the offset of the next, unless the buffer is too small for the
entry at the offset. -/
theorem readdir_reply {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env)
    {state : State} {ino handle offset size : Nat} {path : Path} {entries : List (Bytes × Node)}
    (named : state.path ino = some path) (opened : state.handles.lookup handle = some (.dir ino))
    (here : Tree.lookup index.tree path = some (.dir entries))
    (room : ¬(page direntCost (Mount.listing (.dir entries)) offset size = [] ∧
      offset < (Mount.listing (.dir entries)).length)) :
    step index config env state (.readdir ino handle offset size) =
      (state, .entries (dirents (offset + 1) (page direntCost (Mount.listing (.dir entries)) offset size))) := by
  simp only [step, named, opened, listAt_tree valid, here, Format.Index.listingOf, Option.bind_some,
    ↓reduceIte, room]

/-! ## Counts and numbers -/

/-- Telling the kernel of a node adds one to its number's count and changes
no other. -/
theorem lookup_counts (state : State) (path : Path) (ino : Nat) :
    (enter state path).1.counts ino = state.counts ino + if ino = (enter state path).2 then 1 else 0 := by
  by_cases same : ino = (state.conn.lookup path).2 <;> simp [enter, same]

/-- FORGET lowers the named number's count by what the kernel forgot and
changes no other. A count that reaches zero is a forgotten number. -/
theorem forget_counts (index : Index) (config : Config) (env : Env) (state : State) (ino count other : Nat) :
    (step index config env state (.forget ino count)).1.counts other =
      if other = ino then state.counts ino - count else state.counts other :=
  rfl

/-- A READDIRPLUS reply adds to each number's count the entries that name
it with attributes. -/
theorem enterAll_counts (index : Index) (path : Path) (ino : Nat) :
    ∀ (items : List (Bytes × FileKind)) (state : State) (next : Nat),
      (enterAll index path state next items).1.counts ino = state.counts ino +
        ((enterAll index path state next items).2.filter fun item => item.2.isSome && item.1.ino == ino).length
  | [], _, _ => rfl
  | (name, kind) :: rest, state, next => by
    simp only [enterAll]
    cases found : attrAt index (path ++ [name]) with
    | none => simpa using enterAll_counts index path ino rest state (next + 1)
    | some attr =>
      have later := enterAll_counts index path ino rest (enter state (path ++ [name])).1 (next + 1)
      have first := lookup_counts state (path ++ [name]) ino
      by_cases same : ino = (enter state (path ++ [name])).2
      · simp only [same, ↓reduceIte] at first later ⊢
        simp [later, first]
        omega
      · have other : ((enter state (path ++ [name])).2 == ino) = false := by
          simpa using fun equal => same equal.symm
        simp only [same, ↓reduceIte, Nat.add_zero] at first
        simp [later, first, other]

/-- Apart from FORGET, a request changes a count by exactly the lookups its
reply gives the kernel: the count of a number is the lookups the kernel was
given less the lookups it forgot. -/
theorem step_counts (index : Index) (config : Config) (env : Env) (state : State) (request : Request)
    (ino : Nat) (notForget : ∀ number count, request ≠ .forget number count) :
    (step index config env state request).1.counts ino =
      state.counts ino + (step index config env state request).2.issued ino := by
  cases request with
  | forget number count => exact absurd rfl (notForget number count)
  | lookup parent name =>
    simp only [step]
    repeat' split
    all_goals first
      | exact lookup_counts state _ ino
      | simp [Reply.issued]
  | readdirplus number handle offset size =>
    simp only [step]
    repeat' split
    all_goals first
      | exact enterAll_counts index _ ino _ state _
      | simp [Reply.issued]
  | _ =>
    simp only [step]
    repeat' split
    all_goals simp [Reply.issued, State.allocate, State.close]

/-- Telling the kernel of a node moves no number. -/
theorem enter_keeps (state : State) (path : Path) {other : Path} {ino : Nat}
    (number : state.conn.ino other = some ino) : (enter state path).1.conn.ino other = some ino :=
  Mount.lookup_stable path number

/-- A READDIRPLUS reply moves no number. -/
theorem enterAll_keeps (index : Index) (path : Path) {other : Path} {ino : Nat} :
    ∀ (items : List (Bytes × FileKind)) (state : State) (next : Nat), state.conn.ino other = some ino →
      (enterAll index path state next items).1.conn.ino other = some ino
  | [], _, _, number => number
  | (name, kind) :: rest, state, next, number => by
    simp only [enterAll]
    cases attrAt index (path ++ [name]) with
    | none => exact enterAll_keeps index path rest state (next + 1) number
    | some attr => exact enterAll_keeps index path rest _ (next + 1) (enter_keeps state _ number)

/-- A number, once given to a node, is that node's number after every
request: it is never taken back and never given to another node. -/
theorem number_kept (index : Index) (config : Config) (env : Env) (state : State) (request : Request)
    {path : Path} {ino : Nat} (number : state.conn.ino path = some ino) :
    (step index config env state request).1.conn.ino path = some ino := by
  cases quiet : request.quiet with
  | true => rw [(quiet_counts index config env state quiet).1]; exact number
  | false =>
    cases request with
    | lookup parent name =>
      simp only [step]
      repeat' split
      all_goals first
        | exact number
        | exact enter_keeps state _ number
    | forget other count => exact number
    | readdirplus other handle offset size =>
      simp only [step]
      repeat' split
      all_goals first
        | exact number
        | exact enterAll_keeps index _ _ state _ number
    | _ => simp [Request.quiet] at quiet

/-- Two nodes never share a number. -/
theorem numbers_distinct {index : Index} {state : State} (inv : Inv index state) {first second : Path} {ino : Nat}
    (one : state.conn.ino first = some ino) (two : state.conn.ino second = some ino) : first = second :=
  Mount.ino_distinct inv.conn one two

/-! ## File bytes -/

/-- A handle just opened is found under the number returned. -/
theorem allocate_lookup (state : State) (handle : Handle) :
    (state.allocate handle).1.handles.lookup (state.allocate handle).2 = some handle := by
  simp [State.allocate]

/-- OPEN of a file obtains the descriptor of the sealed file the index
records for the file's content, under the mount's lease, and opens a handle
on it. The reply names the descriptor as backing file exactly when
passthrough was negotiated. -/
theorem open_reply {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env)
    {state : State} {ino descriptor : Nat} {path : Path} {executable : Bool} {size : Nat} {content : ContentRef}
    (named : state.path ino = some path) (here : Tree.lookup index.tree path = some (.file executable size content))
    (obtained : env.obtain config.lease (index.sealing content) = some descriptor) :
    step index config env state (.openFile ino false) =
      ((state.allocate (.file ino descriptor)).1,
        .opened state.nextHandle (if config.passthrough then some descriptor else none)) := by
  simp [step, named, sealedAt_tree valid, here, Format.Index.referenceOf, obtained, State.allocate]

/-- READ on a file handle answers the requested range of what the handle's
descriptor reads, shorter where the file ends, and changes nothing. -/
theorem read_reply (index : Index) (config : Config) (env : Env) {state : State}
    {ino handle descriptor offset size : Nat} {path : Path} (named : state.path ino = some path)
    (opened : state.handles.lookup handle = some (.file ino descriptor)) :
    step index config env state (.read ino handle offset size) =
      (state, .data (Content.slice offset size (env.bytes descriptor))) := by
  simp [step, named, opened]

/-- A descriptor the cache returned for an id reads bytes whose sealed-file
id is that id. -/
theorem obtained_measures {env : Env} (sound : env.Sound) {lease descriptor : Nat} {id : Digest}
    (obtained : env.obtain lease id = some descriptor) : Format.Index.fileId (env.bytes descriptor) = id := by
  obtain ⟨file, present, good⟩ := sound.inv id descriptor (sound.sealed lease id descriptor obtained)
  simp [Env.bytes, present, good.2.2.2.2]

/-- READ returns exactly the file's bytes: when `bytes` are the file's
bytes, so that the index records their sealed-file id, the descriptor OPEN
obtained reads `bytes`. The one cryptographic assumption is that BLAKE3 has
no collisions. -/
theorem read_exact {env : Env} (sound : env.Sound)
    (blake3 : ∀ x y, Blake3.hash256 x = Blake3.hash256 y → x = y) {lease descriptor : Nat} {id : Digest}
    {bytes : Bytes} (recorded : Format.Index.fileId bytes = id)
    (obtained : env.obtain lease id = some descriptor) : env.bytes descriptor = bytes :=
  Format.Index.fileId_injective blake3 ((obtained_measures sound obtained).trans recorded.symm)

end Terrane.Fuse
