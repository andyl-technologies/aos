import Terrane.Format.Index.Read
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
  server waits. A file's bytes are never copied into the server's memory to
  be checked: the sealed file was verified when it was sealed and cannot
  change (`Host.Seal`).
* READ has two paths, and both return the same bytes (`delivered_exact`).
  With passthrough, the OPEN reply names the descriptor as the handle's
  backing file and the kernel reads it without calling the server. Without
  it, the kernel sends READ and the server answers the requested range from
  the same descriptor (`Env.read`). The server answers READ whenever it is
  asked, whatever was negotiated.
* STATFS reports a full, read-only filesystem.
* Every request that would change anything is answered `EROFS`. Any other
  request is answered `ENOSYS`.

Errors are `Errno`, which is `Wire.Errno`: one enumeration and one set of
Linux numbers for the gateway's outcomes and the server's replies.

## Passthrough

Passthrough is FUSE protocol 7.40, first in Linux 6.9. The server asks for
`FUSE_PASSTHROUGH` at INIT and states a `max_stack_depth` of at least 1; the
kernel grants it only when built with `CONFIG_FUSE_PASSTHROUGH`. For each
OPEN the server registers the sealed file's descriptor with the
`FUSE_DEV_IOC_BACKING_OPEN` ioctl on the FUSE device, which returns a backing
id; the OPEN reply carries that id with the `FOPEN_PASSTHROUGH` flag. RELEASE
ends the registration with `FUSE_DEV_IOC_BACKING_CLOSE`. Current kernels
allow the registering ioctl only to a process with `CAP_SYS_ADMIN` in the
initial user namespace, and refuse a backing file whose filesystem is
stacked deeper than `max_stack_depth` allows.

`Config.passthrough` is true only when all of that holds. A server on an
older kernel, without the capability, or whose registration is refused sets
it false and answers READ itself. That is the path every deployment must
have and the one the model's READ request is; passthrough only removes a
copy. A passthrough file's reads do not reach the server, so nothing the
server does per READ (accounting, readahead hints) may be relied on.

These kernel facts are stated from the kernel's interface as of 6.9 and are
not proved here. The VM test: mount with and without the capability, read
every file both ways, and compare the bytes with the tree's.

The theorems about `step` are in `Terrane.Fuse.Theorems`.
-/

namespace Terrane.Fuse

open Mount (Attr FileKind Conn)
open Format.Index (Index locate attrOf readlink readdir sealedOf)

/-! ## Errors -/

/-- The errors the server answers: the errno enumeration every Terrane
program shares. The server answers `absent` (no entry of that name), `io`
(the cache could not provide the sealed file), `badHandle` (the handle is
not open, or not of that kind for that inode), `notDirectory`, `isDirectory`
(OPEN of a directory), `invalid` (READLINK of something that is not a link,
or a READDIR buffer too small for one entry), `readOnly` (the request would
change the filesystem), `notImplemented`, `loop` (OPEN of a symbolic link),
and `stale` (the inode number is not one the kernel holds). -/
abbrev Errno := Wire.Errno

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
  /-- Whether OPEN replies name a backing file: the connection negotiated
  passthrough at INIT and the server may register backing files. -/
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

/-- What reading `size` bytes at `offset` from a descriptor returns: the
range of the file's bytes, shorter where the file ends. The server's READ
reply and the kernel's own read of a backing file are both this. -/
def Env.read (env : Env) (descriptor offset size : Nat) : Bytes :=
  Content.slice offset size (env.bytes descriptor)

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
        if owner = ino then (state, .data (env.read descriptor offset size))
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

/-- What a process reading an open file receives. `backing` is the backing
file the OPEN reply named. With one, the kernel reads the descriptor itself
and the server sees no request. Without one, the kernel sends READ and
returns the reply's data; an error reply delivers nothing. -/
def delivered (index : Index) (config : Config) (env : Env) (state : State) (ino handle offset size : Nat) :
    Option Nat → Option Bytes
  | some descriptor => some (env.read descriptor offset size)
  | none =>
    match (step index config env state (.read ino handle offset size)).2 with
    | .data bytes => some bytes
    | _ => none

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

end Terrane.Fuse
