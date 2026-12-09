import Terrane.Fuse.Theorems
import Terrane.Composefs

/-!
# Realizing a read-only exposure

A read-only exposure shows one view at one mount point. There are two ways
to serve it, and this module says which is used and why the choice cannot
be observed.

* The *image mount*: a composefs image over the sealed directory
  (`Composefs`). The kernel serves everything; no process of ours is on the
  read path. It needs every file of the tree that has bytes to be resident
  as a sealed file, a tree the image builder accepts, and a kernel with
  EROFS, overlayfs data-only layers, and fs-verity.
* The *FUSE mount*: `terrane-fuse` over the structural index (`Fuse`). It
  serves any tree and fetches a file when it is first opened.

`choose` takes the image mount exactly when all of its conditions hold, and
the FUSE mount otherwise. The choice is made per realization from the state
of the host; it is not part of the exposure's identity, is not recorded in
any commit or ref, and may differ between hosts and between two
realizations on one host.

## Why the choice cannot be observed

`treeSees` is what the tree itself says a reader finds at a path: the
node's portable attributes (`portable` of `Mount.attr`), a link's target,
and a file's bytes.
`fuseSees` is what the FUSE server answers from its index and the sealed
files. `imageSees` is what the kernel presents from the image: at each path
the attributes on that path's dump line, the payload as a link's target, and
for a file the bytes of the data-layer file its payload names, or no bytes
at all for an empty file. Both are equal to `treeSees` at every path, so
they are equal to each other. A path exists under one exactly when it
exists under the other, so every directory has the same names.

A directory read returns those names in the same order under both
(`same_order`): ascending byte order. For the FUSE mount this is proved: the
index keeps every run in that order and READDIR returns the run
(`fuse_names`, `tree_names_ascending`). For the image mount it is assumed
(`ImageOrder`): a directory read returns exactly the names that resolve, and
EROFS returns them in ascending byte order because it stores a directory
sorted and reads it in stored order. Where `.` and `..` appear is not
compared: the FUSE mount returns them first, and EROFS keeps them in order
among the other names.

Three things are not compared, because the two realizations do differ in
them and no caller may rely on them. Inode numbers: each realization
numbers nodes its own way. A directory's size: the FUSE mount reports 0 and
the image mount reports the size of the EROFS directory, which the builder
computes and the dump cannot set. Block counts: the FUSE mount reports the
size rounded up to 512-byte blocks and the image mount reports the sealed
file's allocation. `portable` is `Mount.Attr` without the last two.

## Symlink confinement on real mounts

In the pure model, `Surface.View.resolve` confines absolute symbolic links
and `..` components to the view's root directory. Linux VFS, however,
resolves an absolute symlink (such as `/bin/sh`) or excessive `..` relative
to the calling process's root directory, not the mount point. Both
realizations serve the exact same verbatim symlink targets (`same_view`);
any caller or sandbox that requires symlink confinement matching
`Surface.View.resolve` on a real FUSE or image mount MUST run inside a
`chroot` / `pivot_root` rooted at the mount point or resolve paths with
`openat2` and `RESOLVE_IN_ROOT` (Linux 5.6+) anchored at the mount's root
descriptor.

## Following a ref

A pinned exposure is realized once. A following exposure is realized again
for each commit its reader moves to (`Surface.Reader.observe`): the new tree
is prepared as a detached mount descriptor (via `fsopen` / `fsconfig` /
`fsmount` using `Mount.imageConfig` or `Mount.readOnlyConfig`), mounted
beneath the current mount, and then the current mount is detached
(`replace`). The mount point is never without a mount, and a reader
resolving a path sees the old tree or the new one. A file already open keeps
reading the tree it was opened in, and when the detached mount's last
reference drops, the kernel tears it down (sending `FUSE_DESTROY` to a
detached FUSE server so it drains handles and releases its host-cache
lease).

### Per-mountpoint serialization

An implementation MUST hold a per-mountpoint serialization lock across the
entire `mountBeneath` + `unmountTop` pair (and the check that the target
commit is newer than the currently installed one). Without serialization,
two concurrent ref advances (`old -> v1` and `old -> v2`) can interleave:
`v1` is mounted beneath `old`, `v2` is mounted beneath `old`, `v2`'s
unmount detaches `old` revealing `v2`, and then `v1`'s unmount detaches
`v2` revealing `v1` — a backwards transition. Serializing `replace` per
mount point preserves monotonic visibility and guarantees `replace_visible`
and `never_empty` under concurrent ref updates.

## Assumed of the kernel and the host

* An overlayfs mount of a composefs image with `verity=require` presents
  what `imageSees` says, and serves a file's bytes only from a data-layer
  file whose fs-verity digest is the one on the file's line. Checked against
  `mkcomposefs` and `composefs-info` 1.0.8: the image keeps each line's
  mode, link count, owner, time, payload, and digest, and a file's and a
  link's size; it replaces a directory's size.
* `mkcomposefs` is deterministic: one dump gives one image.
* `ImageOrder`: a directory read on the image mount returns the names that
  resolve there, in ascending byte order. The VM test: build an image from a
  tree whose names include bytes below and above `.`, non-ASCII bytes, and
  names that are prefixes of one another; read every directory with
  `getdents64` under both mounts; drop `.` and `..`; require the two name
  sequences to be equal and equal to the tree's.
* `move_mount` with `MOVE_MOUNT_BENEATH` (Linux 6.5) puts a detached mount
  (from `fsopen` / `fsconfig` / `fsmount`) under the top mount of a mount
  point in one step, and `umount2` with `MNT_DETACH` on the top mount
  reveals the one beneath in one step (`mountBeneath`, `unmountTop`),
  serialized per mount point as required above. Path resolution sees the top
  mount (`visible`).
* Symlink confinement on real mounts relies on the caller using `chroot` /
  `pivot_root` or `openat2(..., RESOLVE_IN_ROOT)` at the mount point.
* The sealed directory holds the sealed file with an id at
  `Composefs.payloadPath` of the id (`Faithful.layout`), and the sealed file
  of an empty file is empty (`Faithful.empty`).

## Theorems

* `choose_image`: the image mount is chosen only when an image exists.
* `fuse_sees`, `image_sees`, `same_view`, `same_names`: both realizations
  present the tree: the same names, kinds, sizes, modes, link counts, link
  targets, and file bytes at every path.
* `fuse_names`, `tree_names_ascending`, `same_order`: both realizations
  return a directory's names in ascending byte order, the image mount's
  under `ImageOrder`.
* `expose_view`, `choice_not_identity`: the view an exposure shows does not
  depend on the host or on how it is realized.
* `replace_visible`, `never_empty`: while a following exposure is replaced
  the mount point shows the old tree, then the new one, and at no step
  nothing.
* `pinned_fixed`: a pinned exposure is never realized again.
-/

namespace Terrane.Realize

open Mount (Attr FileKind)
open Format.Index (Index)

/-! ## The choice -/

/-- How an exposure is served. -/
inductive How where
  /-- A composefs image over the sealed directory. -/
  | image
  /-- The FUSE server over the structural index. -/
  | fuse
  deriving DecidableEq, Repr

/-- What the choice depends on. -/
structure Host where
  /-- Whether the kernel can make the image mount: EROFS, overlayfs with
  data-only layers and `verity=require`, and fs-verity on the cache's
  filesystem. -/
  imageSupported : Bool
  /-- Which sealed-file ids are resident. -/
  present : Digest → Bool
  /-- Each sealed file's raw fs-verity digest (must be 32 bytes for the
  image mount). -/
  verity : Digest → Bytes

/-- The image mount when the kernel supports it, every file with bytes is
resident with a 32-byte fs-verity digest, and the builder accepts the tree;
otherwise the FUSE mount. -/
def choose (host : Host) (sealing : ContentRef → Digest) (tree : Node) : How :=
  if host.imageSupported && Composefs.resident host.present sealing host.verity tree && Composefs.expressible tree
  then .image
  else .fuse

/-- The image mount is chosen only when the kernel supports it and the
tree's image exists. -/
theorem choose_image {host : Host} {sealing : ContentRef → Digest} {tree : Node}
    (chosen : choose host sealing tree = .image) :
    host.imageSupported = true ∧
      Composefs.image host.present sealing host.verity tree = some (Composefs.dump sealing host.verity tree) := by
  unfold choose at chosen
  split at chosen
  · next holds =>
    simp only [Bool.and_eq_true] at holds
    exact ⟨holds.1.1, by simp [Composefs.image, holds.1.2, holds.2]⟩
  · cases chosen

/-! ## What a reader sees -/

/-- The attributes both realizations report alike: all of `Mount.Attr` but
the block count, and the size only for a file or a link. -/
structure Portable where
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
  /-- A file's size or a link's target length; nothing for a directory. -/
  size : Option Nat
  /-- The time, in seconds. -/
  time : Nat
  deriving DecidableEq, Repr

/-- The portable part of a node's attributes. -/
def portable (attr : Attr) : Portable :=
  { kind := attr.kind, mode := attr.mode, uid := attr.uid, gid := attr.gid, nlink := attr.nlink,
    size := if attr.kind = .directory then none else some attr.size, time := attr.time }

/-- What a reader finds at one path. -/
structure Seen where
  /-- Kind, mode, link count, owner, time, and a file's or link's size. -/
  attr : Portable
  /-- A link's target. -/
  target : Option Bytes
  /-- A file's bytes, when they can be had. -/
  bytes : Option Bytes
  deriving DecidableEq, Repr

/-- What the tree says a reader finds at a path. `store` gives the bytes of
the sealed file with an id, when the host has or can fetch it. -/
def treeSees (sealing : ContentRef → Digest) (store : Digest → Option Bytes) (tree : Node) (path : Path) :
    Option Seen :=
  (Tree.lookup tree path).map fun node =>
    { attr := portable (Mount.attr node)
      target := Format.Index.targetOf node
      bytes := (Format.Index.referenceOf node).bind fun content => store (sealing content) }

/-- What the FUSE server presents at a path: attributes and target from the
index, empty bytes for a zero-size regular file (matching `Fuse.step .openFile`,
which allocates `.emptyFile` without invoking `env.obtain`), and bytes from the
sealed file whose id the index records for a non-empty regular file. -/
def fuseSees (index : Index) (store : Digest → Option Bytes) (path : Path) : Option Seen :=
  (Fuse.attrAt index path).map fun attr =>
    { attr := portable attr
      target := Fuse.linkAt index path
      bytes :=
        if attr.kind = .regular then
          if attr.size = 0 then some []
          else (Fuse.sealedAt index path).bind store
        else none }

/-- What the kernel presents at a path from an image built from the given
lines: the portable attributes on the path's line; for a link, the payload as its
target; for a file, the bytes of the data-layer file at the payload, and no
bytes for a file without one. `sealedDir` gives the bytes of the file at a
path relative to the sealed directory. -/
def imageSees (entries : List Composefs.Line) (sealedDir : Bytes → Option Bytes) (path : Path) : Option Seen :=
  (entries.find? fun entry => entry.path = path).map fun entry =>
    { attr := portable entry.attr
      target := if entry.attr.kind = .symlink then entry.payload else none
      bytes :=
        if entry.attr.kind = .regular then
          match entry.payload with
          | none => some []
          | some backing => sealedDir backing
        else none }

/-- What the equivalence assumes of the host. -/
structure Faithful (sealing : ContentRef → Digest) (store : Digest → Option Bytes)
    (sealedDir : Bytes → Option Bytes) (tree : Node) : Prop where
  /-- The sealed directory holds each sealed file at its payload path. -/
  layout : ∀ id, sealedDir (Composefs.payloadPath id) = store id
  /-- The sealed file of an empty file is empty. -/
  empty : ∀ path executable content, Tree.lookup tree path = some (.file executable 0 content) →
    store (sealing content) = some []

/-- Discharges `Faithful.empty` from `Tree.SizeConsistent`: a size-consistent
tree with a standard sealed-directory layout is automatically `Faithful`, with
no unverified empty-file assumption. -/
theorem Faithful.of_sizeConsistent {sealing : ContentRef → Digest} {store : Digest → Option Bytes}
    {sealedDir : Bytes → Option Bytes} {tree : Node}
    (layout : ∀ id, sealedDir (Composefs.payloadPath id) = store id)
    (consistent : Tree.SizeConsistent (fun ref => (store (sealing ref)).map List.length) tree) :
    Faithful sealing store sealedDir tree where
  layout := layout
  empty := fun path executable content found => by
    have ok := consistent.lookup found
    cases ok with
    | file _ _ _ hSize =>
      cases hStore : store (sealing content) with
      | none => simp [hStore] at hSize
      | some bytes =>
        rw [hStore] at hSize
        simp only [Option.map_some, Option.some.injEq] at hSize
        rw [List.eq_nil_of_length_eq_zero hSize]

/-- The FUSE mount presents the tree whenever every zero-size file in the tree
maps to `some []` in `store`. -/
theorem fuse_sees {index : Index} (valid : Format.Index.Valid index) (store : Digest → Option Bytes)
    (empty : ∀ path executable content,
      Tree.lookup index.tree path = some (.file executable 0 content) →
      store (index.sealing content) = some [])
    (path : Path) : fuseSees index store path = treeSees index.sealing store index.tree path := by
  unfold fuseSees treeSees
  rw [Fuse.attrAt_tree valid, Fuse.linkAt_tree valid, Fuse.sealedAt_tree valid]
  cases here : Tree.lookup index.tree path with
  | none => rfl
  | some node =>
    cases node with
    | file executable size content =>
      by_cases hZero : size = 0
      · subst hZero
        simp [Mount.attr, Format.Index.targetOf, Format.Index.referenceOf,
          empty path executable content here]
      · simp [Mount.attr, Format.Index.targetOf, Format.Index.referenceOf, hZero]
    | symlink target => simp [Mount.attr, Format.Index.targetOf, Format.Index.referenceOf]
    | dir entries => simp [Mount.attr, Format.Index.targetOf, Format.Index.referenceOf]

/-- The dump's line for a path is the line of the tree's node there. -/
theorem find_line (sealing : ContentRef → Digest) (verity : Digest → Bytes) {tree : Node}
    (canonical : Tree.Canonical tree) (path : Path) :
    ((Composefs.lines sealing verity tree).find? fun entry => entry.path = path) =
      (Tree.lookup tree path).map (fun node => Composefs.line sealing verity path node) := by
  cases here : Tree.lookup tree path with
  | none =>
    refine List.find?_eq_none.mpr fun entry member => ?_
    obtain ⟨item, inWalk, rfl⟩ := List.mem_map.mp member
    have found := (Composefs.walk_lookup canonical item.1 item.2).mp inWalk
    simp only [Composefs.line]
    intro matched
    rw [of_decide_eq_true matched, here] at found
    cases found
  | some node =>
    have inWalk := (Composefs.walk_lookup canonical path node).mpr here
    cases found : (Composefs.lines sealing verity tree).find? fun entry => entry.path = path with
    | none =>
      have absent := List.find?_eq_none.mp found _ (List.mem_map.mpr ⟨(path, node), inWalk, rfl⟩)
      simp [Composefs.line] at absent
    | some entry =>
      have matched := List.find?_some found
      obtain ⟨item, itemInWalk, rfl⟩ := List.mem_map.mp (List.mem_of_find?_eq_some found)
      simp only [Composefs.line] at matched
      have hit := of_decide_eq_true matched
      have other := (Composefs.walk_lookup canonical item.1 item.2).mp itemInWalk
      rw [hit, here] at other
      simp only [Option.some.injEq] at other
      simp [← other, ← hit]

/-- The image mount presents the tree. -/
theorem image_sees {sealing : ContentRef → Digest} {store : Digest → Option Bytes}
    {sealedDir : Bytes → Option Bytes} {tree : Node} (canonical : Tree.Canonical tree)
    (faithful : Faithful sealing store sealedDir tree) (verity : Digest → Bytes) (path : Path) :
    imageSees (Composefs.lines sealing verity tree) sealedDir path = treeSees sealing store tree path := by
  unfold imageSees treeSees
  rw [find_line sealing verity canonical path]
  cases here : Tree.lookup tree path with
  | none => rfl
  | some node =>
    cases node with
    | file executable size content =>
      by_cases none : size = 0
      · subst none
        simp [Composefs.line, Mount.attr, Format.Index.targetOf, Format.Index.referenceOf,
          faithful.empty path executable content here]
      · simp [Composefs.line, Mount.attr, Format.Index.targetOf, Format.Index.referenceOf, none,
          faithful.layout]
    | symlink target => simp [Composefs.line, Mount.attr, Format.Index.targetOf, Format.Index.referenceOf]
    | dir entries => simp [Composefs.line, Mount.attr, Format.Index.targetOf, Format.Index.referenceOf]

/-- Direct observational equivalence from the sealed-directory layout alone
(no `Faithful.empty` hypothesis needed, because both `fuseSees` and `imageSees`
serve `some []` for every zero-size regular file without touching `store`). -/
theorem same_view_of_layout {index : Index} (valid : Format.Index.Valid index)
    {store : Digest → Option Bytes} {sealedDir : Bytes → Option Bytes}
    (layout : ∀ id, sealedDir (Composefs.payloadPath id) = store id)
    (verity : Digest → Bytes) (path : Path) :
    fuseSees index store path = imageSees (Composefs.lines index.sealing verity index.tree) sealedDir path := by
  unfold fuseSees imageSees
  rw [Fuse.attrAt_tree valid, Fuse.linkAt_tree valid, Fuse.sealedAt_tree valid,
    find_line index.sealing verity valid.canonical path]
  cases Tree.lookup index.tree path with
  | none => rfl
  | some node =>
    cases node with
    | file executable size content =>
      by_cases hZero : size = 0
      · subst hZero
        simp [Composefs.line, Mount.attr, Format.Index.targetOf, Format.Index.referenceOf]
      · simp [Composefs.line, Mount.attr, Format.Index.targetOf, Format.Index.referenceOf, hZero, layout]
    | symlink target => simp [Composefs.line, Mount.attr, Format.Index.targetOf, Format.Index.referenceOf]
    | dir entries => simp [Composefs.line, Mount.attr, Format.Index.targetOf, Format.Index.referenceOf]

/-- Path existence agrees between FUSE and composefs from the sealed-directory
layout alone (no `Faithful.empty` hypothesis needed). -/
theorem same_names_of_layout {index : Index} (valid : Format.Index.Valid index)
    {store : Digest → Option Bytes} {sealedDir : Bytes → Option Bytes}
    (layout : ∀ id, sealedDir (Composefs.payloadPath id) = store id)
    (verity : Digest → Bytes) (path : Path) :
    (fuseSees index store path).isSome =
      (imageSees (Composefs.lines index.sealing verity index.tree) sealedDir path).isSome := by
  rw [same_view_of_layout valid layout]

/-- Observational equivalence: at every path the FUSE mount and the image
mount of one tree present the same kind, mode, link count, owner, and time,
the same size of a file or link, the same link target, and the same file
bytes. -/
theorem same_view {index : Index} (valid : Format.Index.Valid index) {store : Digest → Option Bytes}
    {sealedDir : Bytes → Option Bytes} (faithful : Faithful index.sealing store sealedDir index.tree)
    (verity : Digest → Bytes) (path : Path) :
    fuseSees index store path = imageSees (Composefs.lines index.sealing verity index.tree) sealedDir path :=
  same_view_of_layout valid faithful.layout verity path

/-- A path exists under one realization exactly when it exists under the
other, so every directory has the same names under both. -/
theorem same_names {index : Index} (valid : Format.Index.Valid index) {store : Digest → Option Bytes}
    {sealedDir : Bytes → Option Bytes} (faithful : Faithful index.sealing store sealedDir index.tree)
    (verity : Digest → Bytes) (path : Path) :
    (fuseSees index store path).isSome =
      (imageSees (Composefs.lines index.sealing verity index.tree) sealedDir path).isSome :=
  same_names_of_layout valid faithful.layout verity path

/-! ## Directory order -/

/-- The names of the tree's directory at a path, in stored order, or nothing
when no directory is there. -/
def treeNames (tree : Node) (path : Path) : Option (List Bytes) :=
  match Tree.lookup tree path with
  | some (.dir entries) => some (entries.map (·.1))
  | _ => none

/-- The names a full directory read returns from the FUSE server, after `.`
and `..`. -/
def fuseNames (index : Index) (path : Path) : Option (List Bytes) :=
  (Fuse.listAt index path).map fun listing => (listing.drop 2).map (·.1)

/-- The FUSE server returns a directory's names in the tree's order. -/
theorem fuse_names {index : Index} (valid : Format.Index.Valid index) (path : Path) :
    fuseNames index path = treeNames index.tree path := by
  unfold fuseNames treeNames
  rw [Fuse.listAt_tree valid]
  cases Tree.lookup index.tree path with
  | none => rfl
  | some node => cases node <;> simp [Format.Index.listingOf, Mount.listing]

/-- A canonical tree's directories hold their names in strictly ascending
byte order. -/
theorem tree_names_ascending {tree : Node} (canonical : Tree.Canonical tree) {path : Path} {names : List Bytes}
    (listed : treeNames tree path = some names) : names.Pairwise (· < ·) := by
  unfold treeNames at listed
  split at listed
  · next entries here =>
    cases listed
    exact List.pairwise_map.mpr (Tree.canonical_lookup canonical here).sorted
  · cases listed

/-- Two strictly ascending lists with the same members are the same list. -/
theorem ascending_unique {first second : List Bytes} (firstAscending : first.Pairwise (· < ·))
    (secondAscending : second.Pairwise (· < ·)) (same : ∀ name, name ∈ first ↔ name ∈ second) :
    first = second := by
  let tag : Bytes → Bytes × Node := fun name => (name, .symlink [])
  have sorted : ∀ {names : List Bytes}, names.Pairwise (· < ·) → Tree.Sorted (names.map tag) :=
    fun ascending => List.pairwise_map.mpr ascending
  have found : ∀ {names : List Bytes}, names.Pairwise (· < ·) → ∀ name,
      Tree.find name (names.map tag) = if name ∈ names then some (.symlink []) else none := by
    intro names ascending name
    by_cases member : name ∈ names
    · simp only [member, ↓reduceIte]
      exact Tree.find_of_mem (sorted ascending) (List.mem_map.mpr ⟨name, member, rfl⟩)
    · simp only [member, ↓reduceIte]
      refine Tree.find_eq_none fun item inList equal => ?_
      obtain ⟨other, otherIn, rfl⟩ := List.mem_map.mp inList
      exact member (equal ▸ otherIn)
  have equal : first.map tag = second.map tag :=
    Tree.canonical_unique (sorted firstAscending) (sorted secondAscending) (funext fun name => by
      simp only [Tree.denote, found firstAscending, found secondAscending, same name])
  have names : ∀ names : List Bytes, (names.map tag).map (·.1) = names := fun names => by
    simp [tag, Function.comp_def]
  rw [← names first, equal, names second]

/-- What is assumed of a directory read on the image mount. `imageNames`
gives the names `getdents64` returns at a path, without `.` and `..`, or
nothing when the path is not a directory. -/
structure ImageOrder (entries : List Composefs.Line) (sealedDir : Bytes → Option Bytes)
    (imageNames : Path → Option (List Bytes)) : Prop where
  /-- A read succeeds exactly at a directory. -/
  directories : ∀ path, (imageNames path).isSome = true ↔
    (imageSees entries sealedDir path).map (·.attr.kind) = some .directory
  /-- A read returns a name exactly when the name resolves there. -/
  complete : ∀ path names, imageNames path = some names →
    ∀ name, name ∈ names ↔ (imageSees entries sealedDir (path ++ [name])).isSome = true
  /-- EROFS directory order: names ascend strictly by bytes. -/
  ascending : ∀ path names, imageNames path = some names → names.Pairwise (· < ·)

/-- Directory ordering equivalence from the valid index and `ImageOrder` alone
(no `Faithful.empty` or sealed-directory layout hypothesis needed). -/
theorem same_order_of_layout {index : Index} (valid : Format.Index.Valid index)
    {sealedDir : Bytes → Option Bytes}
    (verity : Digest → Bytes) {imageNames : Path → Option (List Bytes)}
    (order : ImageOrder (Composefs.lines index.sealing verity index.tree) sealedDir imageNames) (path : Path) :
    fuseNames index path = imageNames path := by
  have kindOf : ∀ p, (imageSees (Composefs.lines index.sealing verity index.tree) sealedDir p).map (·.attr.kind) =
      (Tree.lookup index.tree p).map fun node => (Mount.attr node).kind := by
    intro p
    unfold imageSees
    rw [find_line index.sealing verity valid.canonical p]
    cases Tree.lookup index.tree p with
    | none => rfl
    | some node => rfl
  have isSomeOf : ∀ p, (imageSees (Composefs.lines index.sealing verity index.tree) sealedDir p).isSome =
      (Tree.lookup index.tree p).isSome := by
    intro p
    unfold imageSees
    rw [find_line index.sealing verity valid.canonical p]
    cases Tree.lookup index.tree p <;> rfl
  have kind := order.directories path
  rw [fuse_names valid]
  cases listed : imageNames path with
  | none =>
    rw [listed, kindOf] at kind
    unfold treeNames
    cases here : Tree.lookup index.tree path with
    | none => rfl
    | some node =>
      cases node with
      | dir entries => simp [here, Mount.attr] at kind
      | file executable size content => rfl
      | symlink target => rfl
  | some names =>
    rw [listed, kindOf] at kind
    have directory := kind.mp rfl
    cases here : Tree.lookup index.tree path with
    | none => simp [here] at directory
    | some node =>
      cases node with
      | file executable size content => simp [here, Mount.attr] at directory
      | symlink target => simp [here, Mount.attr] at directory
      | dir entries =>
        have canonical := Tree.canonical_lookup valid.canonical here
        have own : treeNames index.tree path = some (entries.map (·.1)) := by simp [treeNames, here]
        rw [own]
        congr 1
        refine ascending_unique (tree_names_ascending valid.canonical own) (order.ascending path names listed)
          fun name => ?_
        rw [order.complete path names listed name, isSomeOf, Tree.lookup_append, here]
        simp only [Option.bind_some, Tree.lookup, Tree.child]
        constructor
        · intro member
          obtain ⟨item, inEntries, rfl⟩ := List.mem_map.mp member
          rw [Tree.find_of_mem canonical.sorted inEntries]
          rfl
        · intro resolves
          cases found : Tree.find name entries with
          | none => simp [found] at resolves
          | some child => exact List.mem_map.mpr ⟨(name, child), Tree.mem_of_find found, rfl⟩

/-- A directory read returns the same names in the same order under both
realizations: the tree's names, ascending by bytes. -/
theorem same_order {index : Index} (valid : Format.Index.Valid index) {store : Digest → Option Bytes}
    {sealedDir : Bytes → Option Bytes} (_faithful : Faithful index.sealing store sealedDir index.tree)
    (verity : Digest → Bytes) {imageNames : Path → Option (List Bytes)}
    (order : ImageOrder (Composefs.lines index.sealing verity index.tree) sealedDir imageNames) (path : Path) :
    fuseNames index path = imageNames path :=
  same_order_of_layout valid verity order path

/-! ## Exposures -/

/-- A realized read-only exposure. -/
structure Exposure where
  /-- What is shown: a tree and a subdirectory of it. -/
  view : Surface.View
  /-- Whether the exposure is pinned or follows a ref. -/
  mode : Surface.ReaderMode
  /-- How it is served on this host now. -/
  how : How

/-- Realizes a view on a host, or nothing when the view's subdirectory is
not a directory. -/
def expose (host : Host) (sealing : ContentRef → Digest) (mode : Surface.ReaderMode) (view : Surface.View) :
    Option Exposure :=
  view.root.map fun root => { view := view, mode := mode, how := choose host sealing root }

/-- An exposure shows the view it was asked to show. -/
theorem expose_view {host : Host} {sealing : ContentRef → Digest} {mode : Surface.ReaderMode}
    {view : Surface.View} {exposure : Exposure} (made : expose host sealing mode view = some exposure) :
    exposure.view = view ∧ exposure.mode = mode := by
  unfold expose at made
  cases root : view.root with
  | none => simp [root] at made
  | some node =>
    simp only [root, Option.map_some, Option.some.injEq] at made
    subst made
    exact ⟨rfl, rfl⟩

/-- The choice never affects a view's identity: realized on any two hosts,
with any files resident, one view gives exposures of the same view in the
same mode. They can differ only in `how`. -/
theorem choice_not_identity {first second : Host} {sealing : ContentRef → Digest} {mode : Surface.ReaderMode}
    {view : Surface.View} {one two : Exposure} (madeOne : expose first sealing mode view = some one)
    (madeTwo : expose second sealing mode view = some two) : one.view = two.view ∧ one.mode = two.mode := by
  obtain ⟨viewOne, modeOne⟩ := expose_view madeOne
  obtain ⟨viewTwo, modeTwo⟩ := expose_view madeTwo
  exact ⟨viewOne.trans viewTwo.symm, modeOne.trans modeTwo.symm⟩

/-- An exposure after its ref moved to a commit with the given tree. A
following exposure is realized again for the new tree, with a fresh choice;
a pinned exposure is left as it is. -/
def advance (host : Host) (sealing : ContentRef → Digest) (exposure : Exposure) (tree : Node) : Option Exposure :=
  match exposure.mode with
  | .pinned => some exposure
  | .following => expose host sealing .following { exposure.view with tree := tree }

/-- A pinned exposure is never realized again. -/
theorem pinned_fixed (host : Host) (sealing : ContentRef → Digest) {exposure : Exposure} (tree : Node)
    (pinned : exposure.mode = .pinned) : advance host sealing exposure tree = some exposure := by
  simp [advance, pinned]

/-! ## Replacing a mount -/

/-- The mounts on one mount point, top first. Each is the tree it shows. -/
abbrev Stack := List Node

/-- What a reader resolving the mount point sees: the top mount. -/
def visible (stack : Stack) : Option Node :=
  stack.head?

/-- `move_mount` with `MOVE_MOUNT_BENEATH`: the new mount goes under the top
one. It needs a mount to go under; on an empty mount point the first mount
is an ordinary mount. -/
def mountBeneath (new : Node) : Stack → Stack
  | [] => [new]
  | top :: rest => top :: new :: rest

/-- `umount2` with `MNT_DETACH` on the top mount. -/
def unmountTop : Stack → Stack
  | [] => []
  | _ :: rest => rest

/-- The states a mount point passes through while its mount is replaced:
before, after the new tree is mounted beneath, and after the old mount is
detached. An empty mount point is only mounted on. -/
def replace (new : Node) (stack : Stack) : List Stack :=
  match stack with
  | [] => [[], [new]]
  | _ :: _ => [stack, mountBeneath new stack, unmountTop (mountBeneath new stack)]

/-- Replacing a mount shows the old tree until the last step and the new
tree after it. -/
theorem replace_visible {stack : Stack} {old : Node} (new : Node) (shown : visible stack = some old) :
    (replace new stack).map visible = [some old, some old, some new] := by
  cases stack with
  | nil => simp [visible] at shown
  | cons top rest =>
    simp only [visible, List.head?_cons, Option.some.injEq] at shown
    subst shown
    rfl

/-- At no step of a replacement is the mount point empty or showing
anything but the old tree or the new one. -/
theorem never_empty {stack : Stack} {old : Node} (new : Node) (shown : visible stack = some old) :
    ∀ state ∈ replace new stack, visible state = some old ∨ visible state = some new := by
  cases stack with
  | nil => simp [visible] at shown
  | cons top rest =>
    simp only [visible, List.head?_cons, Option.some.injEq] at shown
    subst shown
    intro state member
    simp only [replace, List.mem_cons, List.not_mem_nil, or_false] at member
    rcases member with rfl | rfl | rfl
    · exact .inl rfl
    · exact .inl rfl
    · exact .inr rfl

end Terrane.Realize
