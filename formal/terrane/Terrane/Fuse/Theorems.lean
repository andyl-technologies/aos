import Terrane.Fuse

/-!
# What the FUSE server guarantees

Theorems about `Fuse.step`, the request handling of `terrane-fuse`.

* `start_inv`, `step_inv`: every number given out names a node of the tree,
  handle ids are distinct, and the passthrough backing table is refcounted
  in lockstep with open passthrough handles on every reachable state.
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
* `open_empty_reply`, `read_empty_reply`: an empty file (`size = 0`) opens
  without calling `Env.obtain` and always reads `[]`.
* `open_reply`, `open_passthrough_first`, `open_passthrough_reuse`,
  `release_passthrough_keep`, `release_passthrough_close`: non-empty OPEN
  obtains the sealed file's descriptor, registers a backing file only on
  `0 -> 1`, reuses the existing backing id on concurrent opens, and closes
  the backing registration only on `1 -> 0`.
* `destroy_reply`: DESTROY drains all handles, closes all active backing
  registrations, and marks the connection destroyed (releasing its lease).
* `read_reply`, `read_exact`, `delivered_exact`: a read of an open file
  returns the requested range of the file's bytes on both paths, the kernel
  reading the registered backing file and the server answering READ.
-/

namespace Terrane.Fuse

open Mount (Attr FileKind Conn)
open Format.Index (Index locate attrOf readlink readdir sealedOf)

/-! ## Reading the index at a path -/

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

/-- Applying `config`'s presentation rule to `Mount.attr node` produces
`presentAttr config node` (`Mount.fuseAttr config.uid config.gid config.forWritableLower node`). -/
theorem applyConfigAttr_mountAttr (config : Config) (node : Node) :
    applyConfigAttr config (Mount.attr node) = presentAttr config node := by
  cases hW : config.forWritableLower
  · simp [applyConfigAttr, presentAttr, Mount.fuseAttr, hW]
  · cases node with
    | file exec size content =>
      cases exec <;> simp [applyConfigAttr, presentAttr, Mount.fuseAttr, Mount.attr, hW]
    | symlink target =>
      simp [applyConfigAttr, presentAttr, Mount.fuseAttr, Mount.attr, hW]
    | dir entries =>
      simp [applyConfigAttr, presentAttr, Mount.fuseAttr, Mount.attr, hW]

/-- The attributes `terrane-fuse` presents at a path under `config` are
`presentAttr config` of the tree's node there. -/
theorem attrAtFor_tree (config : Config) {index : Index} (valid : Format.Index.Valid index) (path : Path) :
    attrAtFor config index path = (Tree.lookup index.tree path).map (presentAttr config) := by
  unfold attrAtFor
  rw [attrAt_tree valid, Option.map_map]
  cases Tree.lookup index.tree path with
  | none => rfl
  | some node =>
    simp only [Option.map_some, Function.comp, applyConfigAttr_mountAttr]

/-- A path with presented attributes names a node of the tree. -/
theorem attrAtFor_isNode {config : Config} {index : Index} (valid : Format.Index.Valid index)
    {path : Path} {attr : Attr} (found : attrAtFor config index path = some attr) :
    ∃ node, Tree.lookup index.tree path = some node := by
  rw [attrAtFor_tree config valid] at found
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

/-! ## The invariant -/

/-- What holds of every state the server reaches: the inode table is valid,
every counted number was given out, every number given out belongs to a node
of the tree, handle ids are distinct and below `nextHandle`, and the
per-inode passthrough backing table is refcounted in exact lockstep with
open passthrough handles. -/
structure Inv (index : Index) (state : State) : Prop where
  /-- The inode table's own invariant. -/
  conn : Mount.Valid state.conn
  /-- A number with a count was given out. -/
  counted : ∀ ino, 0 < state.counts ino → ∃ path, (path, ino) ∈ state.conn.assigned
  /-- A number given out is its path's number, and the path names a node. -/
  assigned : ∀ path ino, (path, ino) ∈ state.conn.assigned →
    state.conn.ino path = some ino ∧ ∃ node, Tree.lookup index.tree path = some node
  /-- Open handle ids are distinct. -/
  handlesNodup : (state.handles.map (·.1)).Nodup
  /-- Every open handle id is strictly below `nextHandle`. -/
  handlesBelow : ∀ id handle, (id, handle) ∈ state.handles → id < state.nextHandle
  /-- At most one active passthrough backing registration per FUSE inode. -/
  backingsNodup : (state.backings.map (·.1)).Nodup
  /-- Every active backing id is strictly below `nextBackingId`. -/
  backingIdsBelow : ∀ ino b, (ino, b) ∈ state.backings → b.backingId < state.nextBackingId
  /-- Active backing ids are unique across inodes. -/
  backingIdsUnique : ∀ ino₁ b₁ ino₂ b₂, (ino₁, b₁) ∈ state.backings → (ino₂, b₂) ∈ state.backings →
    b₁.backingId = b₂.backingId → ino₁ = ino₂
  /-- Every active backing entry has a positive open count. -/
  backingPositive : ∀ ino b, (ino, b) ∈ state.backings → 0 < b.opens
  /-- For every inode, the active backing refcount equals the number of open
  passthrough file handles on that inode. -/
  backingCount : ∀ ino, ((state.backings.lookup ino).map (·.opens)).getD 0 = passthroughOpens state.handles ino

/-- A new connection satisfies the invariant. -/
theorem start_inv (index : Index) : Inv index State.start :=
  { conn := Mount.open_valid
    counted := fun _ positive => by simp [State.start] at positive
    assigned := fun _ _ member => by simp [State.start, Conn.open] at member
    handlesNodup := List.nodup_nil
    handlesBelow := fun _ _ member => by simp [State.start] at member
    backingsNodup := List.nodup_nil
    backingIdsBelow := fun _ _ member => by simp [State.start] at member
    backingIdsUnique := fun _ _ _ _ member => by simp [State.start] at member
    backingPositive := fun _ _ member => by simp [State.start] at member
    backingCount := fun _ => rfl }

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
    (isNode : ∃ node, Tree.lookup index.tree path = some node) : Inv index (enter state path).1 :=
  { conn := Mount.lookup_valid inv.conn path
    counted := by
      intro ino positive
      by_cases same : ino = (state.conn.lookup path).2
      · exact ⟨path, same ▸ lookup_mem state.conn below⟩
      · simp only [enter, same, ↓reduceIte] at positive
        obtain ⟨other, member⟩ := inv.counted ino positive
        exact ⟨other, lookup_mono path member⟩
    assigned := by
      intro other ino member
      rcases mem_lookup member with old | ⟨samePath, sameIno⟩
      · exact ⟨Mount.lookup_stable path (inv.assigned other ino old).1, (inv.assigned other ino old).2⟩
      · subst samePath sameIno
        exact ⟨Mount.lookup_assigns state.conn other, isNode⟩
    handlesNodup := inv.handlesNodup
    handlesBelow := inv.handlesBelow
    backingsNodup := inv.backingsNodup
    backingIdsBelow := inv.backingIdsBelow
    backingIdsUnique := inv.backingIdsUnique
    backingPositive := inv.backingPositive
    backingCount := inv.backingCount }

/-- A READDIRPLUS reply keeps the invariant. -/
theorem enterAll_inv (config : Config) {index : Index} (valid : Format.Index.Valid index) (path : Path) :
    ∀ (items : List (Bytes × FileKind)) (state : State) (next : Nat), Inv index state →
      Inv index (enterAll config index path state next items).1
  | [], _, _, inv => inv
  | (name, kind) :: rest, state, next, inv => by
    simp only [enterAll]
    cases found : attrAtFor config index (path ++ [name]) with
    | none => exact enterAll_inv config valid path rest state (next + 1) inv
    | some attr =>
      exact enterAll_inv config valid path rest _ (next + 1)
        (enter_inv inv (by simp) (attrAtFor_isNode valid found))

/-- A key absent from `map (·.1)` is not found by `lookup`. -/
theorem lookup_eq_none_of_not_mem {α β : Type} [BEq α] [LawfulBEq α] :
    ∀ {list : List (α × β)} {key : α}, key ∉ list.map (·.1) → list.lookup key = none
  | [], _, _ => rfl
  | (k, v) :: rest, key, absent => by
    simp only [List.map_cons, List.mem_cons, not_or] at absent
    have ne : (key == k) = false := beq_false_of_ne absent.1
    simp [List.lookup, ne, lookup_eq_none_of_not_mem absent.2]

/-- A key found by `lookup` is in the list. -/
theorem mem_of_lookup {α β : Type} [BEq α] [LawfulBEq α] :
    ∀ {list : List (α × β)} {key : α} {val : β}, list.lookup key = some val → (key, val) ∈ list
  | [], _, _, found => by simp [List.lookup] at found
  | (k, v) :: rest, key, val, found => by
    simp only [List.lookup] at found
    cases eq : (key == k)
    · simp only [eq] at found
      exact List.mem_cons_of_mem _ (mem_of_lookup found)
    · simp only [eq, Option.some.injEq] at found
      have same : key = k := beq_iff_eq.mp eq
      subst same found
      exact List.mem_cons_self

/-- `incBacking` preserves keys. -/
theorem map_fst_incBacking (ino : Nat) : ∀ list : List (Nat × Backing),
    (incBacking ino list).map (·.1) = list.map (·.1)
  | [] => rfl
  | (k, b) :: rest => by
    unfold incBacking
    split
    · rfl
    · simp [map_fst_incBacking ino rest]

/-- Every member of `incBacking ino list` comes from `list`, with `opens`
incremented by 1 for `ino` and unchanged otherwise. -/
theorem mem_incBacking {ino key : Nat} {val : Backing} : ∀ {list : List (Nat × Backing)},
    (key, val) ∈ incBacking ino list →
      (key, val) ∈ list ∨
        (key = ino ∧ ∃ prev, (ino, prev) ∈ list ∧ val = { prev with opens := prev.opens + 1 })
  | [], member => by simp [incBacking] at member
  | (k, b) :: rest, member => by
    unfold incBacking at member
    split at member
    · next same =>
      subst same
      rcases List.mem_cons.mp member with head | tail
      · simp only [Prod.mk.injEq] at head
        exact .inr ⟨head.1, b, List.mem_cons_self, head.2⟩
      · exact .inl (List.mem_cons_of_mem _ tail)
    · rcases List.mem_cons.mp member with head | tail
      · simp only [Prod.mk.injEq] at head
        exact .inl (head.1 ▸ head.2 ▸ List.mem_cons_self)
      · rcases mem_incBacking tail with inRest | ⟨same, prev, inRest, eq⟩
        · exact .inl (List.mem_cons_of_mem _ inRest)
        · exact .inr ⟨same, prev, List.mem_cons_of_mem _ inRest, eq⟩

/-- Looking up in `incBacking ino list` increments `opens` for `ino` and
leaves all other inodes unchanged. -/
theorem lookup_incBacking (ino other : Nat) : ∀ {list : List (Nat × Backing)},
    (incBacking ino list).lookup other =
      if other = ino then (list.lookup ino).map fun b => { b with opens := b.opens + 1 }
      else list.lookup other
  | [] => by simp [incBacking]
  | (k, b) :: rest => by
    unfold incBacking
    split
    · next same =>
      subst same
      by_cases hit : other = k
      · subst hit; simp [List.lookup]
      · have ne : (other == k) = false := beq_false_of_ne hit
        simp [List.lookup, hit, ne]
    · next diff =>
      by_cases hit : other = k
      · subst hit
        have ne : (other = ino) = False := eq_false diff
        simp [List.lookup, ne]
      · have ne : (other == k) = false := beq_false_of_ne hit
        have ih := lookup_incBacking ino other (list := rest)
        by_cases isIno : other = ino
        · subst isIno
          simp [List.lookup, ne, ih]
        · simp [List.lookup, ne, isIno, ih]

/-- Every member of `decBacking ino list` comes from `list`, with `opens`
decremented by 1 for `ino` when `1 < opens`. -/
theorem mem_decBacking {ino key : Nat} {val : Backing} : ∀ {list : List (Nat × Backing)},
    (key, val) ∈ decBacking ino list →
      (key, val) ∈ list ∨
        (key = ino ∧ ∃ prev, (ino, prev) ∈ list ∧ 1 < prev.opens ∧ val = { prev with opens := prev.opens - 1 })
  | [], member => by simp [decBacking] at member
  | (k, b) :: rest, member => by
    unfold decBacking at member
    split at member
    · next same =>
      subst same
      split at member
      · exact .inl (List.mem_cons_of_mem _ member)
      · next above =>
        rcases List.mem_cons.mp member with head | tail
        · simp only [Prod.mk.injEq] at head
          exact .inr ⟨head.1, b, List.mem_cons_self, by omega, head.2⟩
        · exact .inl (List.mem_cons_of_mem _ tail)
    · rcases List.mem_cons.mp member with head | tail
      · simp only [Prod.mk.injEq] at head
        exact .inl (head.1 ▸ head.2 ▸ List.mem_cons_self)
      · rcases mem_decBacking tail with inRest | ⟨same, prev, inRest, above, eq⟩
        · exact .inl (List.mem_cons_of_mem _ inRest)
        · exact .inr ⟨same, prev, List.mem_cons_of_mem _ inRest, above, eq⟩

/-- `decBacking` preserves uniqueness of inode keys. -/
theorem nodup_decBacking (ino : Nat) : ∀ {list : List (Nat × Backing)},
    (list.map (·.1)).Nodup → ((decBacking ino list).map (·.1)).Nodup
  | [], _ => List.nodup_nil
  | (k, b) :: rest, nodup => by
    simp only [List.map_cons, List.nodup_cons] at nodup
    unfold decBacking
    split
    · split
      · exact nodup.2
      · exact List.nodup_cons.mpr nodup
    · simp only [List.map_cons, List.nodup_cons]
      refine ⟨?_, nodup_decBacking ino nodup.2⟩
      intro mem
      obtain ⟨pair, inDec, eq⟩ := List.mem_map.mp mem
      rcases mem_decBacking inDec with inRest | ⟨same, prev, inRest, _, _⟩
      · exact nodup.1 (List.mem_map.mpr ⟨pair, inRest, eq⟩)
      · exact nodup.1 (List.mem_map.mpr ⟨(ino, prev), inRest, by simpa [same] using eq⟩)

/-- Looking up in `decBacking ino list` decrements or removes `ino` and
leaves all other inodes unchanged. -/
theorem lookup_decBacking (ino other : Nat) : ∀ {list : List (Nat × Backing)},
    (list.map (·.1)).Nodup →
      (decBacking ino list).lookup other =
        if other = ino then
          (list.lookup ino).bind fun b => if b.opens ≤ 1 then none else some { b with opens := b.opens - 1 }
        else list.lookup other
  | [], _ => by simp [decBacking]
  | (k, b) :: rest, nodup => by
    simp only [List.map_cons, List.nodup_cons] at nodup
    unfold decBacking
    split
    · next same =>
      subst same
      split
      · next drop =>
        by_cases hit : other = k
        · subst hit
          simp [List.lookup, drop, lookup_eq_none_of_not_mem nodup.1]
        · have ne : (other == k) = false := beq_false_of_ne hit
          simp [List.lookup, hit, ne]
      · next keep =>
        by_cases hit : other = k
        · subst hit
          simp [List.lookup, keep]
        · have ne : (other == k) = false := beq_false_of_ne hit
          simp [List.lookup, hit, ne]
    · next diff =>
      by_cases hit : other = k
      · subst hit
        simp [List.lookup, diff]
      · have ne : (other == k) = false := beq_false_of_ne hit
        have ih := lookup_decBacking ino other nodup.2
        by_cases isIno : other = ino
        · subst isIno
          simp [List.lookup, ne, ih]
        · simp [List.lookup, ne, isIno, ih]

/-- Contribution of one handle to `passthroughOpens` on `ino`. -/
def handleContribution (ino : Nat) : Handle → Nat
  | .file owner _ true => if owner = ino then 1 else 0
  | _ => 0

/-- Prepending a handle adds its contribution to `passthroughOpens`. -/
theorem passthroughOpens_cons (id : Nat) (handle : Handle) (handles : List (Nat × Handle)) (ino : Nat) :
    passthroughOpens ((id, handle) :: handles) ino =
      passthroughOpens handles ino + handleContribution ino handle := by
  unfold passthroughOpens handleContribution
  cases handle with
  | dir _ => simp
  | emptyFile _ => simp
  | file owner _ passthrough =>
    cases passthrough
    · simp
    · by_cases same : owner = ino
      · subst same; simp [Nat.add_comm]
      · have ne : (owner == ino) = false := beq_false_of_ne same
        simp [same, ne]

/-- Filtering out a handle not present in the list leaves `passthroughOpens`
unchanged. -/
theorem passthroughOpens_filter_absent {id : Nat} : ∀ {handles : List (Nat × Handle)} (ino : Nat),
    id ∉ handles.map (·.1) → passthroughOpens (handles.filter (·.1 != id)) ino = passthroughOpens handles ino
  | [], _, _ => rfl
  | (k, h) :: rest, ino, absent => by
    simp only [List.map_cons, List.mem_cons, not_or] at absent
    have ne : (k != id) = true := by simp [Ne.symm absent.1]
    simp only [List.filter_cons, ne, ↓reduceIte]
    rw [passthroughOpens_cons, passthroughOpens_cons, passthroughOpens_filter_absent ino absent.2]

/-- Closing a handle in a list with unique handle ids subtracts exactly that
handle's contribution from `passthroughOpens`. -/
theorem passthroughOpens_close {id : Nat} {handle : Handle} : ∀ {handles : List (Nat × Handle)} (ino : Nat),
    (handles.map (·.1)).Nodup → handles.lookup id = some handle →
      passthroughOpens handles ino =
        passthroughOpens (handles.filter (·.1 != id)) ino + handleContribution ino handle
  | [], _, _, found => by simp [List.lookup] at found
  | (k, h) :: rest, ino, nodup, found => by
    simp only [List.map_cons, List.nodup_cons] at nodup
    simp only [List.lookup] at found
    cases eq : (id == k)
    · simp only [eq] at found
      have ne : k ≠ id := fun same => by simp [same] at eq
      have keep : (k != id) = true := by simp [ne]
      simp only [List.filter_cons, keep, ↓reduceIte]
      rw [passthroughOpens_cons, passthroughOpens_cons, passthroughOpens_close ino nodup.2 found]
      omega
    · simp only [eq, Option.some.injEq] at found
      have same : id = k := beq_iff_eq.mp eq
      subst same found
      simp only [List.filter_cons, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
      rw [passthroughOpens_cons, passthroughOpens_filter_absent ino nodup.1]

/-- Filtering preserves uniqueness of handle ids. -/
theorem nodup_filter_handles (id : Nat) : ∀ {handles : List (Nat × Handle)},
    (handles.map (·.1)).Nodup → ((handles.filter (·.1 != id)).map (·.1)).Nodup
  | [], _ => List.nodup_nil
  | (k, h) :: rest, nodup => by
    simp only [List.map_cons, List.nodup_cons] at nodup
    by_cases same : k = id
    · subst same
      simp only [List.filter_cons, bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
      exact nodup_filter_handles k nodup.2
    · have keep : (k != id) = true := by simp [same]
      simp only [List.filter_cons, keep, ↓reduceIte, List.map_cons, List.nodup_cons]
      refine ⟨?_, nodup_filter_handles id nodup.2⟩
      intro mem
      obtain ⟨pair, inFilt, eq⟩ := List.mem_map.mp mem
      exact nodup.1 (List.mem_map.mpr ⟨pair, (List.mem_filter.mp inFilt).1, eq⟩)

/-- Allocating a non-passthrough handle preserves `Inv`. -/
theorem allocate_nonPassthrough_inv {index : Index} {state : State} (inv : Inv index state)
    {handle : Handle} (noPass : ∀ ino, handleContribution ino handle = 0) :
    Inv index (state.allocate handle).1 :=
  { conn := inv.conn
    counted := inv.counted
    assigned := inv.assigned
    handlesNodup := by
      simp only [State.allocate, List.map_cons, List.nodup_cons]
      refine ⟨?_, inv.handlesNodup⟩
      intro mem
      obtain ⟨pair, inH, eq⟩ := List.mem_map.mp mem
      have lt := inv.handlesBelow pair.1 pair.2 inH
      omega
    handlesBelow := by
      intro id h mem
      simp only [State.allocate, List.mem_cons, Prod.mk.injEq] at mem ⊢
      rcases mem with ⟨rfl, _⟩ | old
      · omega
      · have := inv.handlesBelow id h old; omega
    backingsNodup := inv.backingsNodup
    backingIdsBelow := inv.backingIdsBelow
    backingIdsUnique := inv.backingIdsUnique
    backingPositive := inv.backingPositive
    backingCount := by
      intro ino
      simp only [State.allocate, passthroughOpens_cons, noPass ino, Nat.add_zero]
      exact inv.backingCount ino }

/-- Closing a non-passthrough handle preserves `Inv`. -/
theorem close_nonPassthrough_inv {index : Index} {state : State} (inv : Inv index state)
    {id : Nat} {handle : Handle} (found : state.handles.lookup id = some handle)
    (noPass : ∀ ino, handleContribution ino handle = 0) :
    Inv index (state.close id) :=
  { conn := inv.conn
    counted := inv.counted
    assigned := inv.assigned
    handlesNodup := nodup_filter_handles id inv.handlesNodup
    handlesBelow := fun other h mem => inv.handlesBelow other h (List.mem_filter.mp mem).1
    backingsNodup := inv.backingsNodup
    backingIdsBelow := inv.backingIdsBelow
    backingIdsUnique := inv.backingIdsUnique
    backingPositive := inv.backingPositive
    backingCount := by
      intro ino
      have eq := passthroughOpens_close ino inv.handlesNodup found
      rw [noPass ino, Nat.add_zero] at eq
      simp only [State.close, ← eq]
      exact inv.backingCount ino }

/-- Acquiring a passthrough backing registration and allocating a passthrough
file handle preserves `Inv`. -/
theorem acquire_allocate_inv {index : Index} {state : State} (inv : Inv index state)
    (ino descriptor : Nat) :
    Inv index ((state.acquireBacking ino descriptor).1.allocate (.file ino descriptor true)).1 := by
  unfold State.acquireBacking
  cases existing : state.backings.lookup ino with
  | some backing =>
    refine
      { conn := inv.conn
        counted := inv.counted
        assigned := inv.assigned
        handlesNodup := by
          simp only [State.allocate, List.map_cons, List.nodup_cons]
          refine ⟨?_, inv.handlesNodup⟩
          intro mem
          obtain ⟨pair, inH, eq⟩ := List.mem_map.mp mem
          have lt := inv.handlesBelow pair.1 pair.2 inH
          omega
        handlesBelow := by
          intro id h mem
          simp only [State.allocate, List.mem_cons, Prod.mk.injEq] at mem ⊢
          rcases mem with ⟨rfl, _⟩ | old
          · omega
          · have := inv.handlesBelow id h old; omega
        backingsNodup := by
          simp only [State.allocate, map_fst_incBacking]
          exact inv.backingsNodup
        backingIdsBelow := by
          intro k b mem
          simp only [State.allocate] at mem ⊢
          rcases mem_incBacking mem with old | ⟨rfl, prev, inOld, rfl⟩
          · exact inv.backingIdsBelow k b old
          · exact inv.backingIdsBelow k prev inOld
        backingIdsUnique := by
          intro k₁ b₁ k₂ b₂ mem₁ mem₂ eqId
          simp only [State.allocate] at mem₁ mem₂
          have orig : ∀ k b, (k, b) ∈ incBacking ino state.backings →
              ∃ b₀, (k, b₀) ∈ state.backings ∧ b₀.backingId = b.backingId := by
            intro k b mem
            rcases mem_incBacking mem with old | ⟨rfl, prev, inOld, rfl⟩
            · exact ⟨b, old, rfl⟩
            · exact ⟨prev, inOld, rfl⟩
          obtain ⟨p₁, in₁, id₁⟩ := orig k₁ b₁ mem₁
          obtain ⟨p₂, in₂, id₂⟩ := orig k₂ b₂ mem₂
          exact inv.backingIdsUnique k₁ p₁ k₂ p₂ in₁ in₂ (by omega)
        backingPositive := by
          intro k b mem
          simp only [State.allocate] at mem
          rcases mem_incBacking mem with old | ⟨rfl, prev, _, rfl⟩
          · exact inv.backingPositive k b old
          · simp
        backingCount := by
          intro other
          simp only [State.allocate, lookup_incBacking, passthroughOpens_cons, handleContribution]
          by_cases same : other = ino
          · subst same
            have old := inv.backingCount other
            rw [existing] at old
            simp only [existing, Option.map_some, Option.getD_some, ↓reduceIte] at old ⊢
            omega
          · have old := inv.backingCount other
            have ne : (ino = other) = False := eq_false (Ne.symm same)
            simp [same, ne, old] }
  | none =>
    refine
      { conn := inv.conn
        counted := inv.counted
        assigned := inv.assigned
        handlesNodup := by
          simp only [State.allocate, List.map_cons, List.nodup_cons]
          refine ⟨?_, inv.handlesNodup⟩
          intro mem
          obtain ⟨pair, inH, eq⟩ := List.mem_map.mp mem
          have lt := inv.handlesBelow pair.1 pair.2 inH
          omega
        handlesBelow := by
          intro id h mem
          simp only [State.allocate, List.mem_cons, Prod.mk.injEq] at mem ⊢
          rcases mem with ⟨rfl, _⟩ | old
          · omega
          · have := inv.handlesBelow id h old; omega
        backingsNodup := by
          simp only [State.allocate, List.map_cons, List.nodup_cons]
          refine ⟨?_, inv.backingsNodup⟩
          intro mem
          obtain ⟨pair, inB, eq⟩ := List.mem_map.mp mem
          have absent : state.backings.lookup ino = none := existing
          have found : ∀ {l : List (Nat × Backing)}, l.lookup ino = none → ino ∉ l.map (·.1) := by
            intro l
            induction l with
            | nil => intro _; simp
            | cons hd tl ih =>
              intro h
              simp only [List.lookup] at h
              cases c : (ino == hd.1)
              · simp only [c] at h
                simp only [List.map_cons, List.mem_cons, not_or]
                exact ⟨fun same => by simp [same] at c, ih h⟩
              · simp [c] at h
          exact found absent (List.mem_map.mpr ⟨pair, inB, eq⟩)
        backingIdsBelow := by
          intro k b mem
          simp only [State.allocate, List.mem_cons, Prod.mk.injEq] at mem ⊢
          rcases mem with ⟨_, rfl⟩ | old
          · dsimp; omega
          · have := inv.backingIdsBelow k b old; omega
        backingIdsUnique := by
          intro k₁ b₁ k₂ b₂ mem₁ mem₂ eqId
          simp only [State.allocate, List.mem_cons, Prod.mk.injEq] at mem₁ mem₂
          rcases mem₁ with ⟨rfl, rfl⟩ | old₁ <;> rcases mem₂ with ⟨rfl, rfl⟩ | old₂
          · rfl
          · have := inv.backingIdsBelow k₂ b₂ old₂; simp at eqId; omega
          · have := inv.backingIdsBelow k₁ b₁ old₁; simp at eqId; omega
          · exact inv.backingIdsUnique k₁ b₁ k₂ b₂ old₁ old₂ eqId
        backingPositive := by
          intro k b mem
          simp only [State.allocate, List.mem_cons, Prod.mk.injEq] at mem
          rcases mem with ⟨_, rfl⟩ | old
          · simp
          · exact inv.backingPositive k b old
        backingCount := by
          intro other
          simp only [State.allocate, passthroughOpens_cons, handleContribution]
          by_cases same : other = ino
          · subst same
            have old := inv.backingCount other
            rw [existing] at old
            simp only [Option.map_none, Option.getD_none] at old
            simp [List.lookup, ← old]
          · have ne : (other == ino) = false := beq_false_of_ne same
            have ne2 : (ino = other) = False := eq_false (Ne.symm same)
            have old := inv.backingCount other
            simp [List.lookup, ne, ne2, old] }

/-- Closing a passthrough file handle and releasing its backing reference
preserves `Inv`. -/
theorem close_passthrough_inv {index : Index} {state : State} (inv : Inv index state)
    {id ino descriptor : Nat} (found : state.handles.lookup id = some (.file ino descriptor true)) :
    Inv index ((state.close id).releaseBacking ino) :=
  { conn := inv.conn
    counted := inv.counted
    assigned := inv.assigned
    handlesNodup := nodup_filter_handles id inv.handlesNodup
    handlesBelow := fun other h mem => inv.handlesBelow other h (List.mem_filter.mp mem).1
    backingsNodup := nodup_decBacking ino inv.backingsNodup
    backingIdsBelow := by
      intro k b mem
      rcases mem_decBacking mem with old | ⟨rfl, prev, inOld, _, rfl⟩
      · exact inv.backingIdsBelow k b old
      · exact inv.backingIdsBelow k prev inOld
    backingIdsUnique := by
      intro k₁ b₁ k₂ b₂ mem₁ mem₂ eqId
      have orig : ∀ k b, (k, b) ∈ decBacking ino state.backings →
          ∃ b₀, (k, b₀) ∈ state.backings ∧ b₀.backingId = b.backingId := by
        intro k b mem
        rcases mem_decBacking mem with old | ⟨rfl, prev, inOld, _, rfl⟩
        · exact ⟨b, old, rfl⟩
        · exact ⟨prev, inOld, rfl⟩
      obtain ⟨p₁, in₁, id₁⟩ := orig k₁ b₁ mem₁
      obtain ⟨p₂, in₂, id₂⟩ := orig k₂ b₂ mem₂
      exact inv.backingIdsUnique k₁ p₁ k₂ p₂ in₁ in₂ (by omega)
    backingPositive := by
      intro k b mem
      rcases mem_decBacking mem with old | ⟨rfl, prev, _, above, rfl⟩
      · exact inv.backingPositive k b old
      · simp; omega
    backingCount := by
      intro other
      simp only [State.releaseBacking, State.close, lookup_decBacking ino other inv.backingsNodup]
      have eq := passthroughOpens_close other inv.handlesNodup found
      by_cases same : other = ino
      · subst same
        simp only [handleContribution, ↓reduceIte] at eq ⊢
        have old := inv.backingCount other
        cases looked : state.backings.lookup other with
        | none =>
          rw [looked] at old
          simp only [Option.map_none, Option.getD_none] at old
          omega
        | some b =>
          rw [looked] at old
          simp only [Option.map_some, Option.getD_some] at old
          by_cases drop : b.opens ≤ 1
          · simp only [Option.bind_some, drop, ↓reduceIte, Option.map_none, Option.getD_none]
            omega
          · simp only [Option.bind_some, drop, ↓reduceIte, Option.map_some, Option.getD_some]
            omega
      · have ne : (ino = other) = False := eq_false (Ne.symm same)
        simp only [handleContribution, ne, ↓reduceIte, Nat.add_zero] at eq
        simp only [same, ↓reduceIte, ← eq]
        exact inv.backingCount other }

/-- `acquireBacking` leaves `conn` and `counts` unchanged. -/
theorem acquireBacking_conn_counts (state : State) (ino descriptor : Nat) :
    (state.acquireBacking ino descriptor).1.conn = state.conn ∧
      (state.acquireBacking ino descriptor).1.counts = state.counts := by
  unfold State.acquireBacking
  cases state.backings.lookup ino <;> exact ⟨rfl, rfl⟩

/-- A quiet request leaves the inode table and the counts as they were. -/
theorem quiet_counts (index : Index) (config : Config) (env : Env) (state : State) {request : Request}
    (quiet : request.quiet = true) :
    (step index config env state request).1.conn = state.conn ∧
      (step index config env state request).1.counts = state.counts := by
  cases request <;> simp only [Request.quiet, Bool.false_eq_true] at quiet <;>
    simp only [step, stepLive] <;>
    (repeat' split) <;> first
      | exact ⟨rfl, rfl⟩
      | exact ⟨trivial, trivial⟩
      | (simp [State.allocate]; done)
      | (simp [State.allocate, acquireBacking_conn_counts]; done)
      | (simp [State.close]; done)
      | (simp [State.close, State.releaseBacking]; done)

/-- Every request keeps the invariant. With `start_inv`: on any state a
request sequence reaches, every number the kernel holds names a node of the
tree, handle ids are distinct, and the passthrough backing table is
refcounted in exact lockstep with open passthrough handles. -/
theorem step_inv {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env) {state : State}
    (inv : Inv index state) (request : Request) : Inv index (step index config env state request).1 := by
  cases request with
  | forget ino count =>
    exact
      { conn := inv.conn
        counted := fun other positive => inv.counted other (by
          simp only [step] at positive
          split at positive
          · next same => subst same; omega
          · exact positive)
        assigned := inv.assigned
        handlesNodup := inv.handlesNodup
        handlesBelow := inv.handlesBelow
        backingsNodup := inv.backingsNodup
        backingIdsBelow := inv.backingIdsBelow
        backingIdsUnique := inv.backingIdsUnique
        backingPositive := inv.backingPositive
        backingCount := inv.backingCount }
  | destroy =>
    simp only [step]
    exact
      { conn := inv.conn
        counted := inv.counted
        assigned := inv.assigned
        handlesNodup := List.nodup_nil
        handlesBelow := fun _ _ mem => by simp at mem
        backingsNodup := List.nodup_nil
        backingIdsBelow := fun _ _ mem => by simp at mem
        backingIdsUnique := fun _ _ _ _ mem => by simp at mem
        backingPositive := fun _ _ mem => by simp at mem
        backingCount := fun _ => rfl }
  | lookup parent name =>
    simp only [step, stepLive]
    repeat' split
    all_goals first
      | exact inv
      | exact enter_inv inv (by simp) (attrAtFor_isNode valid (by assumption))
  | getattr ino =>
    simp only [step, stepLive]; (repeat' split) <;> exact inv
  | readlink ino =>
    simp only [step, stepLive]; (repeat' split) <;> exact inv
  | opendir ino =>
    simp only [step, stepLive]
    repeat' split
    all_goals first
      | exact inv
      | exact allocate_nonPassthrough_inv inv (fun _ => rfl)
  | readdir ino handle offset size =>
    simp only [step, stepLive]; (repeat' split) <;> exact inv
  | readdirplus ino handle offset size =>
    simp only [step, stepLive]
    repeat' split
    all_goals first
      | exact inv
      | exact enterAll_inv config valid _ _ _ _ inv
  | releasedir ino handle =>
    simp only [step, stepLive]
    split
    · exact inv
    · split
      · next opened => exact close_nonPassthrough_inv inv opened (fun _ => rfl)
      · exact inv
  | openFile ino writing =>
    simp only [step, stepLive]
    repeat' split
    all_goals first
      | exact inv
      | exact allocate_nonPassthrough_inv inv (fun _ => rfl)
      | exact acquire_allocate_inv inv ino _
  | read ino handle offset size =>
    simp only [step, stepLive]; (repeat' split) <;> exact inv
  | release ino handle =>
    simp only [step, stepLive]
    split
    · exact inv
    · cases opened : state.handles.lookup handle with
      | none => exact inv
      | some h =>
        cases h with
        | dir _ => exact inv
        | emptyFile owner =>
          dsimp only
          split
          · exact close_nonPassthrough_inv inv opened (fun _ => rfl)
          · exact inv
        | file owner descriptor passthrough =>
          dsimp only
          split
          · next same =>
            subst same
            cases passthrough
            · exact close_nonPassthrough_inv inv opened (fun _ => rfl)
            · exact close_passthrough_inv inv opened
          · exact inv
  | statfs => simp only [step, stepLive]; split <;> exact inv
  | write _ _ => simp only [step, stepLive]; split <;> exact inv
  | other => simp only [step, stepLive]; split <;> exact inv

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

/-- A request on a live connection that needs a number the kernel does not hold
is answered `ESTALE` and changes nothing. With `path_unknown`: a request naming
a number the connection never gave out is refused. -/
theorem unknown_refused (index : Index) (config : Config) (env : Env) {state : State} {request : Request}
    {ino : Nat} (alive : state.destroyed = false) (needs : request.node = some ino)
    (gone : state.path ino = none) :
    step index config env state request = (state, .error .stale) := by
  cases request <;> simp only [Request.node, Option.some.injEq, reduceCtorEq] at needs <;> subst needs <;>
    simp [step, alive, stepLive, gone]

/-- A write-class request on a live connection is answered `EROFS` and changes nothing. -/
theorem write_refused (index : Index) (config : Config) (env : Env) {state : State}
    (alive : state.destroyed = false) (op : WriteOp) (ino : Nat) :
    step index config env state (.write op ino) = (state, .error .readOnly) := by
  simp [step, alive, stepLive]

/-- LOOKUP of an existing name answers the number that `Mount.stat` specifies
for the path together with `presentAttr config node` (which equals `Mount.attr node`
when `config.forWritableLower = false`, and `Mount.fuseAttr config.uid config.gid true node`
when `config.forWritableLower = true`), and leaves the inode table as `stat`
leaves it. -/
theorem lookup_reply {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env)
    {state : State} (alive : state.destroyed = false)
    {parent : Nat} {path : Path} {name : Bytes} {entries : List (Bytes × Node)} {node : Node}
    (named : state.path parent = some path) (directory : Tree.lookup index.tree path = some (.dir entries))
    (child : Tree.lookup index.tree (path ++ [name]) = some node) :
    step index config env state (.lookup parent name) =
        ((enter state (path ++ [name])).1,
          .entry (state.conn.lookup (path ++ [name])).2 (presentAttr config node) (timeout config.mode)) ∧
      Mount.stat state.conn index.tree (path ++ [name]) =
        some ((enter state (path ++ [name])).1.conn,
          { ino := (state.conn.lookup (path ++ [name])).2, attr := Mount.attr node }) := by
  simp [step, alive, stepLive, named, listAt_tree valid, attrAtFor_tree config valid, directory, child,
    Format.Index.listingOf, enter, Mount.stat]

/-- LOOKUP of a name the directory does not have answers `ENOENT`. -/
theorem lookup_absent {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env)
    {state : State} (alive : state.destroyed = false)
    {parent : Nat} {path : Path} {name : Bytes} {entries : List (Bytes × Node)}
    (named : state.path parent = some path) (directory : Tree.lookup index.tree path = some (.dir entries))
    (child : Tree.lookup index.tree (path ++ [name]) = none) :
    step index config env state (.lookup parent name) = (state, .error .absent) := by
  simp [step, alive, stepLive, named, listAt_tree valid, attrAtFor_tree config valid, directory, child,
    Format.Index.listingOf]

/-- GETATTR answers `presentAttr config` of the tree's node. -/
theorem getattr_reply {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env)
    {state : State} (alive : state.destroyed = false)
    {ino : Nat} {path : Path} {node : Node} (named : state.path ino = some path)
    (here : Tree.lookup index.tree path = some node) :
    step index config env state (.getattr ino) =
      (state, .attr ino (presentAttr config node) (timeout config.mode)) := by
  simp [step, alive, stepLive, named, attrAtFor_tree config valid, here]

/-- Every `some attr` emitted by `enterAll config` equals `presentAttr config n`
for the corresponding tree node `n`. -/
theorem enterAll_attr_presentAttr (config : Config) {index : Index} (valid : Format.Index.Valid index)
    (path : Path) :
    ∀ (items : List (Bytes × FileKind)) (state : State) (next : Nat)
      (d : Dirent) (a : Attr),
      (d, some a) ∈ (enterAll config index path state next items).2 →
      ∃ n, a = presentAttr config n
  | [], _, _, _, _, hMem => by simp [enterAll] at hMem
  | (name, kind) :: rest, state, next, d, a, hMem => by
    simp only [enterAll] at hMem
    cases hFound : attrAtFor config index (path ++ [name]) with
    | none =>
      rw [hFound] at hMem
      simp only [List.mem_cons, Prod.mk.injEq, reduceCtorEq, and_false, false_or] at hMem
      exact enterAll_attr_presentAttr config valid path rest state (next + 1) d a hMem
    | some attr =>
      rw [hFound] at hMem
      simp only [List.mem_cons, Prod.mk.injEq, Option.some.injEq] at hMem
      rcases hMem with ⟨_, rfl⟩ | hTail
      · rw [attrAtFor_tree config valid] at hFound
        cases hTree : Tree.lookup index.tree (path ++ [name]) with
        | none => simp [hTree] at hFound
        | some n =>
          simp only [hTree, Option.map_some, Option.some.injEq] at hFound
          exact ⟨n, hFound.symm⟩
      · exact enterAll_attr_presentAttr config valid path rest _ (next + 1) d a hTail

/-- When `terrane-fuse` serves a read-only lower layer beneath a writable
overlayfs mount inside a `0 buildUid 1` user namespace (`uid := buildUid`,
`gid := buildGid`, `forWritableLower := true`), every `LOOKUP`, `GETATTR`, and
`READDIRPLUS` reply reports mapped host ownership `(buildUid, buildGid)`
satisfying `Mount.UsernsMap.canCopyUp` (preventing Linux 6.x `-EOVERFLOW` on
copy-up) together with owner-read/owner-write permission bits (`0o600`, plus
`0o700` on directories). -/
theorem writable_lower_can_copy_up {index : Index} (valid : Format.Index.Valid index)
    (mode : Surface.ReaderMode) (lease : Nat) (passthrough : Bool) (buildUid buildGid : Nat)
    (env : Env) {state : State} (alive : state.destroyed = false)
    {parent ino handle offset size : Nat}
    {parentPath path : Path} {name : Bytes}
    {entries : List (Bytes × Node)} {childNode node : Node}
    (namedParent : state.path parent = some parentPath)
    (directory : Tree.lookup index.tree parentPath = some (.dir entries))
    (child : Tree.lookup index.tree (parentPath ++ [name]) = some childNode)
    (named : state.path ino = some path)
    (here : Tree.lookup index.tree path = some node)
    (opened : state.handles.lookup handle = some (.dir parent))
    (room : ¬(page direntPlusCost (Mount.listing (.dir entries)) offset size = [] ∧
      offset < (Mount.listing (.dir entries)).length)) :
    let cfg : Config :=
      { mode := mode, lease := lease, passthrough := passthrough,
        uid := buildUid, gid := buildGid, forWritableLower := true }
    let m : Mount.UsernsMap := Mount.UsernsMap.mk 0 buildUid 0 buildGid
    (∃ nextState childIno childAttr to,
      step index cfg env state (.lookup parent name) = (nextState, .entry childIno childAttr to) ∧
        childAttr.uid = buildUid ∧ childAttr.gid = buildGid ∧
        m.canCopyUp childAttr.uid childAttr.gid = true ∧
        childAttr.mode &&& 0o600 = 0o600 ∧
        (∀ es, childNode = .dir es → childAttr.mode &&& 0o700 = 0o700)) ∧
    (∃ attr to,
      step index cfg env state (.getattr ino) = (state, .attr ino attr to) ∧
        attr.uid = buildUid ∧ attr.gid = buildGid ∧
        m.canCopyUp attr.uid attr.gid = true ∧
        attr.mode &&& 0o600 = 0o600 ∧
        (∀ es, node = .dir es → attr.mode &&& 0o700 = 0o700)) ∧
    (∃ nextState plusEntries to,
      step index cfg env state (.readdirplus parent handle offset size) =
          (nextState, .entriesPlus plusEntries to) ∧
        ∀ d a, (d, some a) ∈ plusEntries →
          a.uid = buildUid ∧ a.gid = buildGid ∧
            m.canCopyUp a.uid a.gid = true ∧
            a.mode &&& 0o600 = 0o600 ∧
            (a.kind = .directory → a.mode &&& 0o700 = 0o700)) := by
  let cfg : Config :=
    { mode := mode, lease := lease, passthrough := passthrough,
      uid := buildUid, gid := buildGid, forWritableLower := true }
  have hLookup := (lookup_reply valid cfg env alive namedParent directory child).1
  have hGetattr := getattr_reply valid cfg env alive named here
  have hChildOwn := Mount.fuseAttr_owner_writable buildUid buildGid childNode
  have hNodeOwn := Mount.fuseAttr_owner_writable buildUid buildGid node
  refine ⟨?_, ?_, ?_⟩
  · refine ⟨(enter state (parentPath ++ [name])).1, (state.conn.lookup (parentPath ++ [name])).2,
      presentAttr cfg childNode, timeout cfg.mode, hLookup, ?_, ?_, ?_, ?_, ?_⟩
    · exact hChildOwn.1
    · exact hChildOwn.2.1
    · simp only [presentAttr, cfg, hChildOwn.1, hChildOwn.2.1]
      exact Mount.userns_can_copy_up_mapped_owner buildUid buildGid
    · exact hChildOwn.2.2.1
    · exact hChildOwn.2.2.2
  · refine ⟨presentAttr cfg node, timeout cfg.mode, hGetattr, ?_, ?_, ?_, ?_, ?_⟩
    · exact hNodeOwn.1
    · exact hNodeOwn.2.1
    · simp only [presentAttr, cfg, hNodeOwn.1, hNodeOwn.2.1]
      exact Mount.userns_can_copy_up_mapped_owner buildUid buildGid
    · exact hNodeOwn.2.2.1
    · exact hNodeOwn.2.2.2
  · have hPlus : step index cfg env state (.readdirplus parent handle offset size) =
        ((enterAll cfg index parentPath state (offset + 1)
            (page direntPlusCost (Mount.listing (.dir entries)) offset size)).1,
          .entriesPlus (enterAll cfg index parentPath state (offset + 1)
            (page direntPlusCost (Mount.listing (.dir entries)) offset size)).2
            (timeout cfg.mode)) := by
      simp only [step, alive, Bool.false_eq_true, ↓reduceIte, stepLive, namedParent, opened,
        listAt_tree valid, directory, Format.Index.listingOf, Option.bind_some, room]
    refine ⟨_, _, _, hPlus, fun d a hMem => ?_⟩
    obtain ⟨n, rfl⟩ := enterAll_attr_presentAttr cfg valid parentPath _ state (offset + 1) d a hMem
    have hOwn := Mount.fuseAttr_owner_writable buildUid buildGid n
    refine ⟨hOwn.1, hOwn.2.1, ?_, hOwn.2.2.1, ?_⟩
    · simp only [presentAttr, cfg, hOwn.1, hOwn.2.1]
      exact Mount.userns_can_copy_up_mapped_owner buildUid buildGid
    · intro hKind
      cases n with
      | file exec _ _ => cases exec <;> simp [presentAttr, cfg, Mount.fuseAttr] at hKind
      | symlink _ => simp [presentAttr, cfg, Mount.fuseAttr] at hKind
      | dir es => exact hOwn.2.2.2 es rfl

/-- READLINK answers the link's target. -/
theorem readlink_reply {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env)
    {state : State} (alive : state.destroyed = false)
    {ino : Nat} {path : Path} {target : Bytes} (named : state.path ino = some path)
    (here : Tree.lookup index.tree path = some (.symlink target)) :
    step index config env state (.readlink ino) = (state, .link target) := by
  simp [step, alive, stepLive, named, linkAt_tree valid, here, Format.Index.targetOf]

/-- READDIR answers the page of the mount's listing at the offset, each
entry with the offset of the next, unless the buffer is too small for the
entry at the offset. -/
theorem readdir_reply {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env)
    {state : State} (alive : state.destroyed = false)
    {ino handle offset size : Nat} {path : Path} {entries : List (Bytes × Node)}
    (named : state.path ino = some path) (opened : state.handles.lookup handle = some (.dir ino))
    (here : Tree.lookup index.tree path = some (.dir entries))
    (room : ¬(page direntCost (Mount.listing (.dir entries)) offset size = [] ∧
      offset < (Mount.listing (.dir entries)).length)) :
    step index config env state (.readdir ino handle offset size) =
      (state, .entries (dirents (offset + 1) (page direntCost (Mount.listing (.dir entries)) offset size))) := by
  simp only [step, alive, Bool.false_eq_true, ↓reduceIte, stepLive, named, opened,
    listAt_tree valid, here, Format.Index.listingOf, Option.bind_some, room]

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
theorem enterAll_counts (config : Config) (index : Index) (path : Path) (ino : Nat) :
    ∀ (items : List (Bytes × FileKind)) (state : State) (next : Nat),
      (enterAll config index path state next items).1.counts ino = state.counts ino +
        ((enterAll config index path state next items).2.filter fun item => item.2.isSome && item.1.ino == ino).length
  | [], _, _ => rfl
  | (name, kind) :: rest, state, next => by
    simp only [enterAll]
    cases found : attrAtFor config index (path ++ [name]) with
    | none => simpa using enterAll_counts config index path ino rest state (next + 1)
    | some attr =>
      have later := enterAll_counts config index path ino rest (enter state (path ++ [name])).1 (next + 1)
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
    simp only [step, stepLive]
    repeat' split
    all_goals first
      | exact lookup_counts state _ ino
      | simp [Reply.issued]
  | readdirplus number handle offset size =>
    simp only [step, stepLive]
    repeat' split
    all_goals first
      | exact enterAll_counts config index _ ino _ state _
      | simp [Reply.issued]
  | _ =>
    simp only [step, stepLive]
    repeat' split
    all_goals first
      | (simp [Reply.issued]; done)
      | (simp [Reply.issued, State.allocate]; done)
      | (simp [Reply.issued, State.allocate, acquireBacking_conn_counts]; done)
      | (simp [Reply.issued, State.close]; done)
      | (simp [Reply.issued, State.close, State.releaseBacking]; done)

/-- Telling the kernel of a node moves no number. -/
theorem enter_keeps (state : State) (path : Path) {other : Path} {ino : Nat}
    (number : state.conn.ino other = some ino) : (enter state path).1.conn.ino other = some ino :=
  Mount.lookup_stable path number

/-- A READDIRPLUS reply moves no number. -/
theorem enterAll_keeps (config : Config) (index : Index) (path : Path) {other : Path} {ino : Nat} :
    ∀ (items : List (Bytes × FileKind)) (state : State) (next : Nat), state.conn.ino other = some ino →
      (enterAll config index path state next items).1.conn.ino other = some ino
  | [], _, _, number => number
  | (name, kind) :: rest, state, next, number => by
    simp only [enterAll]
    cases attrAtFor config index (path ++ [name]) with
    | none => exact enterAll_keeps config index path rest state (next + 1) number
    | some attr => exact enterAll_keeps config index path rest _ (next + 1) (enter_keeps state _ number)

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
      simp only [step, stepLive]
      repeat' split
      all_goals first
        | exact number
        | exact enter_keeps state _ number
    | forget other count => exact number
    | readdirplus other handle offset size =>
      simp only [step, stepLive]
      repeat' split
      all_goals first
        | exact number
        | exact enterAll_keeps config index _ _ state _ number
    | _ => simp [Request.quiet] at quiet

/-- Two nodes never share a number. -/
theorem numbers_distinct {index : Index} {state : State} (inv : Inv index state) {first second : Path} {ino : Nat}
    (one : state.conn.ino first = some ino) (two : state.conn.ino second = some ino) : first = second :=
  Mount.ino_distinct inv.conn one two

/-! ## File bytes, passthrough refcounting, and destroy -/

/-- A handle just opened is found under the number returned. -/
theorem allocate_lookup (state : State) (handle : Handle) :
    (state.allocate handle).1.handles.lookup (state.allocate handle).2 = some handle := by
  simp [State.allocate]

/-- Opening an empty file (`size = 0`) on a live connection allocates an
`emptyFile` handle with no backing registration and does not call `Env.obtain`. -/
theorem open_empty_reply {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env)
    {state : State} (alive : state.destroyed = false)
    {ino : Nat} {path : Path} {executable : Bool} {content : ContentRef}
    (named : state.path ino = some path) (here : Tree.lookup index.tree path = some (.file executable 0 content)) :
    step index config env state (.openFile ino false) =
      ((state.allocate (.emptyFile ino)).1, .opened state.nextHandle none) := by
  simp [step, alive, stepLive, named, attrAt_tree valid, sealedAt_tree valid, here, Mount.attr,
    Format.Index.referenceOf, State.allocate]

/-- Reading an empty-file handle on a live connection always returns `[]`,
matching `Content.slice offset size []`, and changes nothing. -/
theorem read_empty_reply (index : Index) (config : Config) (env : Env) {state : State}
    (alive : state.destroyed = false)
    {ino handle offset size : Nat} {path : Path} (named : state.path ino = some path)
    (opened : state.handles.lookup handle = some (.emptyFile ino)) :
    step index config env state (.read ino handle offset size) = (state, .data []) := by
  simp [step, alive, stepLive, named, opened]

/-- OPEN of a non-empty file obtains the descriptor of the sealed file the
index records for the file's content, under the mount's lease, and opens a
handle on it. When passthrough is enabled, it acquires a refcounted backing
registration (`0 -> 1` allocates a fresh backing id; `n -> n + 1` reuses the
existing one). -/
theorem open_reply {index : Index} (valid : Format.Index.Valid index) (config : Config) (env : Env)
    {state : State} (alive : state.destroyed = false)
    {ino descriptor : Nat} {path : Path} {executable : Bool} {size : Nat} {content : ContentRef}
    (named : state.path ino = some path) (here : Tree.lookup index.tree path = some (.file executable size content))
    (nonempty : size ≠ 0) (obtained : env.obtain config.lease (index.sealing content) = some descriptor) :
    step index config env state (.openFile ino false) =
      if config.passthrough then
        let effDesc := match state.backings.lookup ino with
          | some existing => existing.descriptor
          | none => descriptor
        let acquired := state.acquireBacking ino effDesc
        ((acquired.1.allocate (.file ino effDesc true)).1, .opened state.nextHandle (some acquired.2))
      else
        ((state.allocate (.file ino descriptor false)).1, .opened state.nextHandle none) := by
  cases pass : config.passthrough
  · simp [step, alive, stepLive, named, attrAt_tree valid, sealedAt_tree valid, here, Mount.attr,
      nonempty, Format.Index.referenceOf, obtained, pass, State.allocate]
  · cases hBack : state.backings.lookup ino <;>
      simp [step, alive, stepLive, named, attrAt_tree valid, sealedAt_tree valid, here, Mount.attr,
        nonempty, Format.Index.referenceOf, obtained, pass, hBack, State.allocate, State.acquireBacking]

/-- When passthrough is enabled and `state.backings.lookup ino` already holds a
registered backing descriptor, `openFile` reuses `existing.descriptor` and
`existing.backingId` without calling `env.obtain` at all (even if `env.obtain`
would fail). -/
theorem open_passthrough_reuses_without_obtain {index : Index} (valid : Format.Index.Valid index)
    (config : Config) (env : Env) {state : State} (alive : state.destroyed = false)
    (pass : config.passthrough = true)
    {ino : Nat} {existing : Backing} {path : Path} {executable : Bool} {size : Nat} {content : ContentRef}
    (named : state.path ino = some path)
    (here : Tree.lookup index.tree path = some (.file executable size content))
    (nonempty : size ≠ 0)
    (active : state.backings.lookup ino = some existing) :
    let acquired := state.acquireBacking ino existing.descriptor
    step index config env state (.openFile ino false) =
      ((acquired.1.allocate (.file ino existing.descriptor true)).1,
        .opened state.nextHandle (some existing.backingId)) := by
  simp [step, alive, stepLive, named, attrAt_tree valid, sealedAt_tree valid, here, Mount.attr,
    nonempty, Format.Index.referenceOf, pass, active, State.acquireBacking, State.allocate]

/-- First passthrough open on an inode (`0 -> 1`): registers a fresh backing
id (`state.nextBackingId`) with `opens = 1` and advances `nextBackingId`. -/
theorem open_passthrough_first (state : State) (ino descriptor : Nat)
    (fresh : state.backings.lookup ino = none) :
    state.acquireBacking ino descriptor =
      ({ state with
          backings := (ino, { descriptor := descriptor, backingId := state.nextBackingId, opens := 1 }) ::
            state.backings
          nextBackingId := state.nextBackingId + 1 },
        state.nextBackingId) := by
  simp [State.acquireBacking, fresh]

/-- Concurrent passthrough open on an already-backed inode (`n -> n + 1`):
reuses the existing `backingId` without advancing `nextBackingId` (no second
`FUSE_DEV_IOC_BACKING_OPEN`, avoiding Linux 6.9+ `-EBUSY`) and increments
`opens` by 1. -/
theorem open_passthrough_reuse {state : State} {ino descriptor : Nat} {backing : Backing}
    (active : state.backings.lookup ino = some backing) :
    (state.acquireBacking ino descriptor).2 = backing.backingId ∧
      (state.acquireBacking ino descriptor).1.nextBackingId = state.nextBackingId ∧
      (state.acquireBacking ino descriptor).1.backings.lookup ino =
        some { backing with opens := backing.opens + 1 } := by
  simp [State.acquireBacking, active, lookup_incBacking]

/-- Releasing one of several concurrent passthrough opens (`n + 2 -> n + 1`)
decrements `opens` and keeps the backing registration alive (no
`FUSE_DEV_IOC_BACKING_CLOSE`). -/
theorem release_passthrough_keep {index : Index} {state : State} (inv : Inv index state)
    (alive : state.destroyed = false)
    (config : Config) (env : Env) {ino handle descriptor : Nat} {backing : Backing}
    (opened : state.handles.lookup handle = some (.file ino descriptor true))
    (active : state.backings.lookup ino = some backing) (shared : 1 < backing.opens) :
    (step index config env state (.release ino handle)).1.backings.lookup ino =
      some { backing with opens := backing.opens - 1 } := by
  have notDrop : ¬(backing.opens ≤ 1) := by omega
  simp [step, alive, stepLive, opened, State.releaseBacking, State.close,
    lookup_decBacking ino ino inv.backingsNodup, active, notDrop]

/-- Releasing the last passthrough open on an inode (`1 -> 0`) removes the
backing registration (`FUSE_DEV_IOC_BACKING_CLOSE`). -/
theorem release_passthrough_close {index : Index} {state : State} (inv : Inv index state)
    (alive : state.destroyed = false)
    (config : Config) (env : Env) {ino handle descriptor : Nat} {backing : Backing}
    (opened : state.handles.lookup handle = some (.file ino descriptor true))
    (active : state.backings.lookup ino = some backing) (last : backing.opens = 1) :
    (step index config env state (.release ino handle)).1.backings.lookup ino = none := by
  simp [step, alive, stepLive, opened, State.releaseBacking, State.close,
    lookup_decBacking ino ino inv.backingsNodup, active, last]

/-- DESTROY (`FUSE_DESTROY`) drains all open handles, closes all active
passthrough backing registrations, marks the connection destroyed (releasing
the mount's host-cache lease), and replies `ok`. -/
theorem destroy_reply (index : Index) (config : Config) (env : Env) (state : State) :
    step index config env state .destroy =
      ({ state with handles := [], backings := [], destroyed := true }, .ok) :=
  rfl

/-- **Post-Destroy Rejection (`destroyed_rejects_requests`):**
Once `FUSE_DESTROY` has drained the connection (`state.destroyed = true`),
every request other than `.forget` and `.destroy` is rejected with `.error .io`
without mutating `state` (and in particular without invoking `env.obtain` on
the released host-cache lease). -/
theorem destroyed_rejects_requests (index : Index) (config : Config) (env : Env)
    {state : State} (hDest : state.destroyed = true) {request : Request}
    (notForget : ∀ ino count, request ≠ .forget ino count)
    (notDestroy : request ≠ .destroy) :
    step index config env state request = (state, .error .io) := by
  cases request with
  | forget ino count => exact absurd rfl (notForget ino count)
  | destroy => exact absurd rfl notDestroy
  | _ => simp [step, hDest]

/-- READ on a file handle answers the requested range of what the handle's
descriptor reads, shorter where the file ends, and changes nothing. -/
theorem read_reply (index : Index) (config : Config) (env : Env) {state : State}
    (alive : state.destroyed = false)
    {ino handle descriptor offset size : Nat} {passthrough : Bool} {path : Path}
    (named : state.path ino = some path)
    (opened : state.handles.lookup handle = some (.file ino descriptor passthrough)) :
    step index config env state (.read ino handle offset size) =
      (state, .data (Content.slice offset size (env.bytes descriptor))) := by
  simp [step, alive, stepLive, named, opened, Env.read]

/-- A descriptor the cache returned for an id reads bytes whose sealed-file
id is that id. -/
theorem obtained_measures {env : Env} (sound : env.Sound) {lease descriptor : Nat} {id : Digest}
    (obtained : env.obtain lease id = some descriptor) : Format.Index.fileId (env.bytes descriptor) = id := by
  obtain ⟨file, present, good⟩ := sound.inv id descriptor (sound.sealed lease id descriptor obtained)
  simp [Env.bytes, present, good.2.2.2.2]

/-- READ returns exactly the file's bytes whenever the opened sealed file's
preimage does not collide with `bytes`'s preimage under `Blake3.hash256`. -/
theorem read_exact_of_no_pair_collision {env : Env} (sound : env.Sound) {lease descriptor : Nat}
    {id : Digest} {bytes : Bytes} (recorded : Format.Index.fileId bytes = id)
    (obtained : env.obtain lease id = some descriptor)
    (noColl : ¬ Blake3.Collides Blake3.hash256
      (Ident.filePreimage (env.bytes descriptor)) (Ident.filePreimage bytes)) :
    env.bytes descriptor = bytes := by
  rcases Format.Index.fileId_eq_or_collides ((obtained_measures sound obtained).trans recorded.symm) with
    same | hColl
  · exact same
  · exact absurd hColl noColl

/-- A read of an open file delivers the requested range of the file's bytes
whether or not the OPEN reply named a backing id, whenever the opened sealed
file's preimage does not collide with `bytes`'s preimage under `Blake3.hash256`. -/
theorem delivered_exact_of_no_pair_collision (index : Index) (config : Config) {env : Env}
    (sound : env.Sound) {state : State} (alive : state.destroyed = false)
    {ino handle descriptor backingId : Nat}
    {passthrough : Bool} {path : Path} {id : Digest} {bytes : Bytes} (offset size : Nat)
    (recorded : Format.Index.fileId bytes = id)
    (obtained : env.obtain config.lease id = some descriptor)
    (named : state.path ino = some path)
    (opened : state.handles.lookup handle = some (.file ino descriptor passthrough))
    (backed : config.passthrough = true → state.backingDescriptor backingId = some descriptor)
    (noColl : ¬ Blake3.Collides Blake3.hash256
      (Ident.filePreimage (env.bytes descriptor)) (Ident.filePreimage bytes)) :
    delivered index config env state ino handle offset size
        (if config.passthrough then some backingId else none) =
      some (Content.slice offset size bytes) := by
  have same := read_exact_of_no_pair_collision sound recorded obtained noColl
  cases pass : config.passthrough
  · simp [delivered, read_reply index config env alive named opened, same]
  · simp [delivered, backed pass, Env.read, same]

/-- In READDIRPLUS, `.` and `..` are never children of a valid canonical
tree, so they carry `fuse_dirent.ino = unknownIno` and `none`
(`fuse_entry_out.nodeid = 0`) and do not change the connection state. -/
theorem enterAll_dot_dotDot (config : Config) {index : Index} (valid : Format.Index.Valid index) (path : Path)
    {name : Bytes} (dot : name = Surface.dot ∨ name = Surface.dotDot)
    (state : State) (next : Nat) (rest : List (Bytes × FileKind)) :
    enterAll config index path state next ((name, .directory) :: rest) =
      ((enterAll config index path state (next + 1) rest).1,
        (⟨unknownIno, next, .directory, name⟩, none) :: (enterAll config index path state (next + 1) rest).2) := by
  have absent : attrAtFor config index (path ++ [name]) = none := by
    rw [attrAtFor_tree config valid, Tree.lookup_append]
    cases here : Tree.lookup index.tree path with
    | none => rfl
    | some node =>
      have canon := Tree.canonical_lookup valid.canonical here
      cases node with
      | file _ _ _ => rfl
      | symlink _ => rfl
      | dir entries =>
        have invalid : validName name = false := by
          rcases dot with rfl | rfl <;> decide
        have notFound : Tree.find name entries = none :=
          Tree.find_eq_none fun entry member eq => by
            have ok := (canon.entry member).1
            rw [eq, invalid] at ok
            cases ok
        simp [Tree.lookup, Tree.child, notFound]
  simp [enterAll, absent]

/-- Opening an empty regular file (`attr.size = 0`) allocates `.emptyFile ino`
with no backing registration and without invoking `env.obtain`, and any
subsequent `.read` on that handle returns `.data []`. -/
theorem openFile_empty_reads_empty {index : Index} (valid : Format.Index.Valid index)
    (config : Config) (env : Env) {state : State} (alive : state.destroyed = false)
    {ino offset size : Nat} {path : Path}
    {executable : Bool} {content : ContentRef}
    (named : state.path ino = some path)
    (here : Tree.lookup index.tree path = some (.file executable 0 content)) :
    let opened := step index config env state (.openFile ino false)
    opened.1.handles.lookup state.nextHandle = some (.emptyFile ino) ∧
      opened.2 = .opened state.nextHandle none ∧
      step index config env opened.1 (.read ino state.nextHandle offset size) =
        (opened.1, .data []) := by
  have hOpen := open_empty_reply valid config env alive named here
  have hQuiet := quiet_counts index config env state (request := .openFile ino false) rfl
  have hPath : (step index config env state (.openFile ino false)).1.path ino = some path := by
    unfold State.path at named ⊢
    rw [hQuiet.1, hQuiet.2]
    exact named
  have hAlive' : (step index config env state (.openFile ino false)).1.destroyed = false := by
    rw [hOpen]; exact alive
  have hHandle : (step index config env state (.openFile ino false)).1.handles.lookup state.nextHandle =
      some (.emptyFile ino) := by
    rw [hOpen]
    exact allocate_lookup state (.emptyFile ino)
  refine ⟨hHandle, by rw [hOpen], ?_⟩
  exact read_empty_reply index config env hAlive' hPath hHandle

/-- Connects `Format.Index.ResidentSizeConsistent` directly to `Fuse.attrAt`:
for any valid, resident-size-consistent index, the `size` attribute reported by
`attrAt` on any regular file whose sealed bytes are present in `store` equals
that sealed file's byte length. -/
theorem attrAt_size_matches_store {index : Index} (valid : Format.Index.Valid index)
    {store : Digest → Option Bytes}
    (consistent : Format.Index.ResidentSizeConsistent store index)
    {path : Path} {attr : Attr} {executable : Bool} {size : Nat} {content : ContentRef}
    {bytes : Bytes}
    (here : Tree.lookup index.tree path = some (.file executable size content))
    (hasAttr : attrAt index path = some attr)
    (stored : store (index.sealing content) = some bytes) :
    attr.size = bytes.length := by
  have hAttrEq : attr = Mount.attr (.file executable size content) := by
    rw [attrAt_tree valid, here] at hasAttr
    exact (Option.some.inj hasAttr).symm
  rw [hAttrEq]
  exact Format.Index.Index.residentSizeConsistent_attr consistent here stored

/-- Under `Format.Index.ResidentSizeConsistent` against the sealed directory
(usable on lazy FUSE mounts without requiring empty or unfetched files to be
resident) and `Host.Seal.Inv Format.Index.fileId env.fs`, for any non-empty
regular file (`0 < attr.size`), `openFile` followed by:
* any `read` from offset `0` with `len ≥ attr.size` delivers the full file of
  exact length `attr.size`;
* any `read` from `offset ≥ attr.size` returns EOF (`[]`). -/
theorem read_bytes_length_matches_attr {index : Index} (valid : Format.Index.Valid index)
    (config : Config) {env : Env}
    (sealed : ∀ lease id file, env.obtain lease id = some file → env.fs.sealed id = some file)
    (inv : Host.Seal.Inv Format.Index.fileId env.fs)
    (consistent : Format.Index.ResidentSizeConsistent
      (fun id => (env.fs.sealed id).bind fun i => (env.fs.inode i).map (·.content)) index)
    {state : State} (alive : state.destroyed = false)
    {ino descriptor : Nat} {path : Path} {attr : Attr}
    {executable : Bool} {size : Nat} {content : ContentRef}
    (named : state.path ino = some path)
    (here : Tree.lookup index.tree path = some (.file executable size content))
    (hasAttr : attrAt index path = some attr)
    (pos : 0 < attr.size)
    (obtained : env.obtain config.lease (index.sealing content) = some descriptor)
    (hBack : ∀ b, state.backings.lookup ino = some b →
      env.fs.sealed (index.sealing content) = some b.descriptor) :
    let opened := step index config env state (.openFile ino false)
    ∃ bytes,
      bytes.length = attr.size ∧
      (∀ len, attr.size ≤ len →
        step index config env opened.1 (.read ino state.nextHandle 0 len) =
          (opened.1, .data bytes)) ∧
      (∀ offset len, attr.size ≤ offset →
        step index config env opened.1 (.read ino state.nextHandle offset len) =
          (opened.1, .data [])) := by
  have hAttrEq : attr = Mount.attr (.file executable size content) := by
    rw [attrAt_tree valid, here] at hasAttr
    exact (Option.some.inj hasAttr).symm
  have hSizeEq : attr.size = size := by rw [hAttrEq]; rfl
  have hNonzero : size ≠ 0 := by omega
  have hSealed : env.fs.sealed (index.sealing content) = some descriptor :=
    sealed config.lease (index.sealing content) descriptor obtained
  obtain ⟨f, hInode, _⟩ := inv (index.sealing content) descriptor hSealed
  have hStore : ((env.fs.sealed (index.sealing content)).bind fun i =>
      (env.fs.inode i).map (·.content)) = some f.content := by
    simp [hSealed, hInode]
  have hLenEq : attr.size = f.content.length :=
    attrAt_size_matches_store valid consistent here hasAttr hStore
  have hBytes : env.bytes descriptor = f.content := by
    simp [Env.bytes, hInode]
  have hOpen := open_reply valid config env alive named here hNonzero obtained
  have hQuiet := quiet_counts index config env state (request := .openFile ino false) rfl
  have hPath : (step index config env state (.openFile ino false)).1.path ino = some path := by
    unfold State.path at named ⊢
    rw [hQuiet.1, hQuiet.2]
    exact named
  have hAlive' : (step index config env state (.openFile ino false)).1.destroyed = false := by
    rw [hOpen]
    cases config.passthrough <;> simp [State.allocate, State.acquireBacking]
    · exact alive
    · cases state.backings.lookup ino <;> exact alive
  have hReadAt : ∀ offset len,
      step index config env (step index config env state (.openFile ino false)).1
        (.read ino state.nextHandle offset len) =
      ((step index config env state (.openFile ino false)).1,
        .data (Content.slice offset len f.content)) := by
    intro offset len
    rw [← hBytes]
    cases hPass : config.passthrough
    · have hHandle : (step index config env state (.openFile ino false)).1.handles.lookup state.nextHandle =
          some (.file ino descriptor false) := by
        rw [hOpen, hPass]
        exact allocate_lookup state (.file ino descriptor false)
      exact read_reply index config env hAlive' hPath hHandle
    · have hHandle : (step index config env state (.openFile ino false)).1.handles.lookup state.nextHandle =
          some (.file ino descriptor true) := by
        have hEffDesc : (match state.backings.lookup ino with
            | some existing => existing.descriptor
            | none => descriptor) = descriptor := by
          cases hB : state.backings.lookup ino with
          | none => rfl
          | some b =>
            have hbSealed := hBack b hB
            rw [hSealed] at hbSealed
            exact (Option.some.inj hbSealed).symm
        have hNext : (state.acquireBacking ino descriptor).1.nextHandle = state.nextHandle := by
          unfold State.acquireBacking
          cases state.backings.lookup ino <;> rfl
        rw [hOpen, hPass]
        simp only [↓reduceIte, hEffDesc, State.allocate, hNext, List.lookup, beq_self_eq_true]
      exact read_reply index config env hAlive' hPath hHandle
  refine ⟨f.content, hLenEq.symm, fun len hGe => ?_, fun offset len hOff => ?_⟩
  · rw [hReadAt 0 len]
    have hSlice : Content.slice 0 len f.content = f.content := by
      simp [Content.slice, List.take_of_length_le (by omega : f.content.length ≤ len)]
    rw [hSlice]
  · rw [hReadAt offset len]
    have hSlice : Content.slice offset len f.content = [] := by
      simp [Content.slice, List.drop_eq_nil_of_le (by omega : f.content.length ≤ offset)]
    rw [hSlice]

end Terrane.Fuse
