import Terrane.Format.TreeId

/-!
# Reading a tree back, and Merkle soundness

`load` reads a directory tree from an untrusted source of bodies, given its
root identifier. This module defines it, proves it returns exactly the tree
that was written or nothing, and proves from that the fact diff and merge
rest on: equal root identifiers mean equal directories.

## The procedure

Every body is hashed and compared with the identifier asked for, and decoded
strictly (`node`). A child node must be one level below its parent, and its
parent's item for it must be the child's own summary: its last name and its
count (`child`). A `dir` entry is read by reading the directory at its root
identifier (`assemble`). After the tree is assembled it must be canonical
and representable, and its `rootId` must be the identifier asked for
(`load`). That last test is the canonical-form check: it holds exactly when
every node read is the node a writer writes, so an implementation makes it
by checking the cut rule node by node as it reads, and never needs the whole
tree in memory.

The `fuel` arguments bound recursion and only make the functions total: a
node's level bounds the descent inside one directory, and `depth` of the
tree bounds the descent through directories.

## What an implementer must do

Never trust a fetched node: do what `load` does, whichever store, cache, or
peer answered. Compare subtrees by identifier and skip equal ones;
`rootId_injective` is why that is sound.

## Theorems

* `node_some`, `child_some`: what a successful fetch of a node, and of a
  child, establishes.
* `top_covers`: the root node written for a directory covers exactly its
  entries (`Covers` is the top-down reading of the levels).
* `dirItems_written`, `dirItems_sound`: one directory's entries are read
  back from its written nodes, and from no source as anything else.
* `rootId_injective`: Merkle soundness. Under collision-freedom, two
  representable directories with the same root identifier are equal.
* `load_written`: reading a tree back from its written nodes returns it.
* `load_exact`: whatever `load` returns is canonical and has the root
  identifier asked for.
* `load_sound`: under collision-freedom, loading a tree's root identifier
  from any source returns that tree or nothing.
-/

namespace Terrane.Format.Node

/-! ## What a root node covers -/

/-- `CoversWith hash W node items`: the node tree under `node` (with inner-node
summaries computed under `hash`) holds exactly `items`, in order, and every node
of it satisfies `W`. -/
inductive CoversWith (hash : Hash) (W : Stored → Prop) : Stored → List Item → Prop where
  /-- A leaf covers its own items. -/
  | leaf (items : List Item) : W (.leaf items) → CoversWith hash W (.leaf items) items
  /-- An inner node covers what its children cover, in order. Its items are
  its children's summaries under `hash`. -/
  | inner (level : Nat) (parts : List (Stored × List Item)) :
    W (.inner (level + 1) (parts.map fun p => summaryWith hash p.1)) →
    (∀ p ∈ parts, p.1.level = level) → (∀ p ∈ parts, CoversWith hash W p.1 p.2) →
    CoversWith hash W (.inner (level + 1) (parts.map fun p => summaryWith hash p.1))
      (parts.map (·.2)).flatten

/-- `Covers W node items`: `CoversWith Ident.id W node items`. -/
abbrev Covers (W : Stored → Prop) : Stored → List Item → Prop :=
  CoversWith Ident.id W

/-- The node at the top of a cover satisfies `W`. -/
theorem CoversWith.here {hash : Hash} {W : Stored → Prop} {node : Stored} {items : List Item}
    (covers : CoversWith hash W node items) : W node := by
  cases covers with
  | leaf _ ok => exact ok
  | inner _ _ ok _ _ => exact ok

/-- Concatenating group by group is concatenating the whole. -/
theorem flatten_groups {α β : Type} (f : α → List β) : ∀ (groups : List (List α)),
    (groups.map fun g => (g.map f).flatten).flatten = (groups.flatten.map f).flatten := by
  intro groups
  induction groups with
  | nil => rfl
  | cons g rest ih => simp [ih]

/-- If every node of a level covers its share of the items under `hash`, the
single node at the top of the stack covers all of them. -/
theorem stackWith_covers {hash : Hash} {W : Stored → Prop} : ∀ (fuel level : Nat)
    (groups : List (Stored × List Item)),
    (∀ g ∈ groups, g.1.level = level) → (∀ g ∈ groups, CoversWith hash W g.1 g.2) →
    (∀ l ∈ stackWith hash fuel level (groups.map (·.1)), ∀ node ∈ l, W node) →
    ∀ root, (stackWith hash fuel level (groups.map (·.1))).getLast? = some [root] →
      CoversWith hash W root (groups.map (·.2)).flatten := by
  have single : ∀ (groups : List (Stored × List Item)) (root : Stored),
      (∀ g ∈ groups, CoversWith hash W g.1 g.2) → groups.map (·.1) = [root] →
      CoversWith hash W root (groups.map (·.2)).flatten := by
    intro groups root covers only
    cases groups with
    | nil => cases only
    | cons g rest =>
      cases rest with
      | nil =>
        simp only [List.map_cons, List.map_nil, List.cons.injEq, and_true] at only
        simpa [← only] using covers g List.mem_cons_self
      | cons _ _ => cases only
  intro fuel
  induction fuel with
  | zero =>
    intro level groups _ covers _ root last
    simp only [stackWith, List.getLast?_singleton, Option.some.injEq] at last
    exact single groups root covers last
  | succ fuel ih =>
    intro level groups levelOk covers allW root last
    simp only [stackWith] at last allW
    split at last
    · simp only [List.getLast?_singleton, Option.some.injEq] at last
      exact single groups root covers last
    · next many =>
      simp only [many, ↓reduceIte] at allW
      let ends := fun p : Stored × List Item => profile.ends (level + 1) (summaryWith hash p.1).lastName
      let next : List (Stored × List Item) := (Prolly.cut profile.limit ends groups).map fun g =>
        (.inner (level + 1) (g.map fun p => summaryWith hash p.1), (g.map (·.2)).flatten)
      have nodes : aboveWith hash level (groups.map (·.1)) = next.map (·.1) := by
        simp only [aboveWith, next, List.map_map]
        rw [show (fun p : Stored × List Item => summaryWith hash p.1) =
            (summaryWith hash ∘ fun p => p.1) from rfl,
          Prolly.cut_map, List.map_map]
        rfl
      have items : (next.map (·.2)).flatten = (groups.map (·.2)).flatten := by
        simp only [next, List.map_map]
        rw [show ((fun p : Stored × List Item => p.2) ∘ fun g : List (Stored × List Item) =>
            (Stored.inner (level + 1) (g.map fun p => summaryWith hash p.1),
              (g.map (·.2)).flatten)) =
            (fun g => (g.map (·.2)).flatten) from rfl,
          flatten_groups, Prolly.cut_flatten]
      obtain ⟨tail, headEq⟩ := stackWith_head hash fuel (level + 1)
        (aboveWith hash level (groups.map (·.1)))
      rw [nodes] at headEq allW last
      have upper : ∀ g ∈ next, CoversWith hash W g.1 g.2 := by
        intro g member
        obtain ⟨group, inCut, rfl⟩ := List.mem_map.mp member
        refine .inner level group ?_ (fun p inGroup => levelOk p (mem_of_cut inCut inGroup))
          (fun p inGroup => covers p (mem_of_cut inCut inGroup))
        refine allW _ (List.mem_cons_of_mem _ ?_) _ (List.mem_map_of_mem (f := (·.1)) member)
        rw [headEq]
        exact List.mem_cons_self
      have upperLevel : ∀ g ∈ next, g.1.level = level + 1 := by
        intro g member
        obtain ⟨group, _, rfl⟩ := List.mem_map.mp member
        rfl
      rw [← items]
      refine ih (level + 1) next upperLevel upper
        (fun l member => allW l (List.mem_cons_of_mem _ member)) root ?_
      rw [headEq] at last ⊢
      simpa using last

/-- If every node of a level covers its share of the items, the single node
at the top of the stack covers all of them. -/
theorem stack_covers {W : Stored → Prop} : ∀ (fuel level : Nat)
    (groups : List (Stored × List Item)),
    (∀ g ∈ groups, g.1.level = level) → (∀ g ∈ groups, Covers W g.1 g.2) →
    (∀ l ∈ stack fuel level (groups.map (·.1)), ∀ node ∈ l, W node) →
    ∀ root, (stack fuel level (groups.map (·.1))).getLast? = some [root] →
      Covers W root (groups.map (·.2)).flatten :=
  stackWith_covers (hash := Ident.id)

/-- The root node of a directory under `hash` covers the directory's items,
with every node of every level satisfying `W`. -/
theorem topWith_covers {hash : Hash} {W : Stored → Prop} (items : List Item)
    (all : ∀ l ∈ levelsWith hash items, ∀ node ∈ l, W node) :
    CoversWith hash W (topWith hash items) items := by
  obtain ⟨tail, headEq⟩ := stackWith_head hash (profile.naturalLevels + items.length) 0 (leaves items)
  have leafW : ∀ node ∈ leaves items, W node := fun node member =>
    all (leaves items) (by simp only [levelsWith, headEq]; exact List.mem_cons_self) node member
  let groups : List (Stored × List Item) :=
    match items with
    | [] => [(.leaf [], [])]
    | first :: rest =>
      (Prolly.cut profile.limit (fun item : Item => profile.ends 0 item.1) (first :: rest)).map
        fun g => (.leaf g, g)
  have nodes : leaves items = groups.map (·.1) := by
    cases items <;> simp [leaves, groups, List.map_map, Function.comp_def]
  have whole : (groups.map (·.2)).flatten = items := by
    cases items with
    | nil => rfl
    | cons first rest =>
      simp only [groups, List.map_map]
      rw [show ((fun p : Stored × List Item => p.2) ∘ fun g : List Item => (Stored.leaf g, g)) = id
        from rfl, List.map_id, Prolly.cut_flatten]
  have isLeaf : ∀ g ∈ groups, g.1 = .leaf g.2 := by
    intro g member
    cases items with
    | nil =>
      simp only [groups, List.mem_singleton] at member
      rw [member]
    | cons first rest =>
      simp only [groups, List.mem_map] at member
      obtain ⟨group, _, rfl⟩ := member
      rfl
  have covered : ∀ g ∈ groups, CoversWith hash W g.1 g.2 := by
    intro g member
    have shape := isLeaf g member
    have ok := leafW g.1 (nodes ▸ List.mem_map_of_mem (f := (·.1)) member)
    rw [shape] at ok ⊢
    exact .leaf g.2 ok
  have result := stackWith_covers (hash := hash) (W := W)
    (profile.naturalLevels + items.length) 0 groups
    (fun g member => by rw [isLeaf g member]; rfl) covered
    (by rw [← nodes]; exact all) (topWith hash items) (by rw [← nodes]; exact levelsWith_top hash items)
  rwa [whole] at result

/-- The root node of a directory covers the directory's items, with every
node of every level satisfying `W`. -/
theorem top_covers {W : Stored → Prop} (items : List Item)
    (all : ∀ l ∈ levels items, ∀ node ∈ l, W node) : Covers W (top items) items :=
  topWith_covers (hash := Ident.id) items all

/-! ## Reading one directory -/

/-- Fetches a node under `hash`: the body must hash to the identifier asked for
and decode as exactly one node. -/
def nodeWith (hash : Hash) (fetch : Content.Fetch) (id : Digest) : Option Stored :=
  (Content.fetchVerified hash fetch .node id).bind decode

/-- Fetches a node (`nodeWith Ident.id`). -/
def node (fetch : Content.Fetch) (id : Digest) : Option Stored :=
  nodeWith Ident.id fetch id

/-- Reads the items beneath one child of a node at `level` under `hash`. -/
def childWith (hash : Hash) (fetch : Content.Fetch) (level : Nat)
    (beneath : Stored → Option (List Item)) (c : Child) : Option (List Item) :=
  (nodeWith hash fetch c.id).bind fun found =>
    if summaryWith hash found = c ∧ found.level + 1 = level then beneath found else none

/-- Reads the items beneath one child of a node at `level` (`childWith Ident.id`). -/
def child (fetch : Content.Fetch) (level : Nat) (beneath : Stored → Option (List Item))
    (c : Child) : Option (List Item) :=
  childWith Ident.id fetch level beneath c

/-- Whether key `k` lies strictly above optional lower bound `lo` and at or
below optional upper bound `hi` (half-open interval `(lo, hi]`). -/
def keyInBounds (lo hi : Option Bytes) (k : Bytes) : Bool :=
  (match lo with | none => true | some l => decide (l < k)) &&
  (match hi with | none => true | some h => decide (k ≤ h))

/-- Traverses the children of an inner node at `level` within key interval
`(lo, hi]`, passing consecutive strictly disjoint sub-intervals
`(lo, some c_0.lastName]`, `(some c_0.lastName, some c_1.lastName]`, ... to
each child. -/
def childrenBoundedWith (hash : Hash) (fetch : Content.Fetch) (level : Nat)
    (beneath : Option Bytes → Option Bytes → Stored → Option (List Item)) :
    Option Bytes → List Child → Option (List (List Item))
  | _, [] => some []
  | lo, c :: rest =>
    match childWith hash fetch level (beneath lo (some c.lastName)) c with
    | none => none
    | some xs =>
      match childrenBoundedWith hash fetch level beneath (some c.lastName) rest with
      | none => none
      | some xss => some (xs :: xss)

/-- The directory entries at or beneath a node under `hash` within strict key
interval `(lo, hi]`. On inner nodes, verifies every child's `lastName` lies in
`(lo, hi]` BEFORE recursing into any child, blocking cross-sibling shared-child
DAG bombs before descent. -/
def itemsAtBoundedWith (hash : Hash) (fetch : Content.Fetch) :
    Nat → Option Bytes → Option Bytes → Stored → Option (List Item)
  | _, lo, hi, .leaf items =>
    if items.all (fun item => keyInBounds lo hi item.1) then some items else none
  | 0, _, _, .inner _ _ => none
  | fuel + 1, lo, hi, .inner level children =>
    if children.all (fun c => keyInBounds lo hi c.lastName) then
      (childrenBoundedWith hash fetch level (itemsAtBoundedWith hash fetch fuel) lo children).map
        List.flatten
    else none

/-- The directory entries at or beneath a node under `hash`, in order, enforcing
disjoint child key intervals from the root `(none, none)` downward. `fuel` is
at least the node's level; each step down uses one. -/
def itemsAtWith (hash : Hash) (fetch : Content.Fetch) (fuel : Nat) (node : Stored) :
    Option (List Item) :=
  itemsAtBoundedWith hash fetch fuel none none node

/-- The directory entries at or beneath a node (`itemsAtWith Ident.id`). -/
def itemsAt (fetch : Content.Fetch) : Nat → Stored → Option (List Item) :=
  itemsAtWith Ident.id fetch

/-- The stored entries of the directory whose root node is `id` under `hash`. -/
def dirItemsWith (hash : Hash) (fetch : Content.Fetch) (id : Digest) : Option (List Item) :=
  (nodeWith hash fetch id).bind fun root => itemsAtWith hash fetch root.level root

/-- The stored entries of the directory whose root node is `id` (`dirItemsWith Ident.id`). -/
def dirItems (fetch : Content.Fetch) (id : Digest) : Option (List Item) :=
  dirItemsWith Ident.id fetch id

/-- A node that was fetched under `hash` hashes to the identifier asked for and
is valid. -/
theorem nodeWith_some {hash : Hash} {fetch : Content.Fetch} {id : Digest} {found : Stored}
    (h : nodeWith hash fetch id = some found) : idOfWith hash found = id ∧ layout.Valid found := by
  simp only [nodeWith, Option.bind_eq_some_iff] at h
  obtain ⟨body, verified, decoded⟩ := h
  have ⟨encoded, valid⟩ := encode_of_decode decoded
  exact ⟨by rw [idOfWith, encoded, (Content.fetchVerified_some verified).2], valid⟩

/-- A node that was fetched hashes to the identifier asked for and is valid. -/
theorem node_some {fetch : Content.Fetch} {id : Digest} {found : Stored}
    (h : node fetch id = some found) : idOf found = id ∧ layout.Valid found :=
  nodeWith_some h

/-- A child that was read under `hash` is the node its parent's item names, one
level down, and the item's last name and count are the child's own. -/
theorem childWith_some {hash : Hash} {fetch : Content.Fetch} {level : Nat}
    {beneath : Stored → Option (List Item)} {c : Child} {items : List Item}
    (h : childWith hash fetch level beneath c = some items) :
    ∃ found, nodeWith hash fetch c.id = some found ∧ c = summaryWith hash found ∧
      found.level + 1 = level ∧ beneath found = some items := by
  simp only [childWith, Option.bind_eq_some_iff] at h
  obtain ⟨found, fetched, checked⟩ := h
  split at checked
  · next ok => exact ⟨found, fetched, ok.1.symm, ok.2, checked⟩
  · cases checked

/-- A child that was read is the node its parent's item names, one level down. -/
theorem child_some {fetch : Content.Fetch} {level : Nat} {beneath : Stored → Option (List Item)}
    {c : Child} {items : List Item} (h : child fetch level beneath c = some items) :
    ∃ found, node fetch c.id = some found ∧ c = summary found ∧ found.level + 1 = level ∧
      beneath found = some items :=
  childWith_some h

/-- A source that holds a valid, pack-bounded node under its identifier returns it. -/
theorem nodeWith_of {hash : Hash} {fetch : Content.Fetch} {stored : Stored}
    (valid : layout.Valid stored) (fit : (encode stored).length ≤ Pack.maxDecompressed .node)
    (held : fetch (idOfWith hash stored) = some (encode stored)) :
    nodeWith hash fetch (idOfWith hash stored) = some stored := by
  simp [nodeWith, idOfWith, Content.fetchVerified_of (hash := hash) (kind := .node) held,
    decode_encode valid fit]

/-- A source that holds a valid, pack-bounded node under its identifier returns it. -/
theorem node_of {fetch : Content.Fetch} {stored : Stored} (valid : layout.Valid stored)
    (fit : (encode stored).length ≤ Pack.maxDecompressed .node)
    (held : fetch (idOf stored) = some (encode stored)) : node fetch (idOf stored) = some stored :=
  nodeWith_of valid fit held

/-- Under collision-freedom, whatever is fetched under a valid node's identifier
is that node. -/
theorem nodeWith_sound {hash : Hash} (free : CollisionFree hash) {fetch : Content.Fetch}
    {stored found : Stored} (valid : layout.Valid stored)
    (h : nodeWith hash fetch (idOfWith hash stored) = some found) : found = stored := by
  have ⟨same, validFound⟩ := nodeWith_some h
  exact layout.encode_injective validFound valid (free .node .node (encode found) (encode stored) same).2

private theorem traverse_unique {α β γ : Type} {g : α → γ} {f : γ → Option β} {h : α → β} :
    ∀ {xs : List α} {ys : List β}, traverse f (xs.map g) = some ys →
      (∀ x ∈ xs, ∀ y, f (g x) = some y → y = h x) →
      ys = xs.map h
  | [], ys, read, _ => by
    simp only [List.map_nil, traverse, Option.some.injEq] at read
    exact read.symm
  | x :: rest, ys, read, eq => by
    simp only [List.map_cons, traverse] at read
    cases hy : f (g x) with
    | none => simp [hy] at read
    | some y =>
      cases hzs : traverse f (rest.map g) with
      | none => simp [hy, hzs] at read
      | some zs =>
        simp only [hy, hzs, Option.some.injEq] at read
        subst read
        simp [eq x List.mem_cons_self y hy,
          traverse_unique hzs (fun a ha b hb => eq a (List.mem_cons_of_mem _ ha) b hb)]

private theorem bytes_lt_asym {a b : Bytes} (h : a < b) : ¬ (b < a) := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => cases h
    | cons _ _ => intro h'; cases h'
  | cons x xs ih =>
    cases b with
    | nil => cases h
    | cons y ys =>
      intro h'
      cases h with
      | rel hxy =>
        cases h' with
        | rel hyx => exact Nat.lt_asymm hxy hyx
        | cons _ => exact Nat.lt_irrefl _ hxy
      | cons hxs =>
        cases h' with
        | rel hyx => exact Nat.lt_irrefl _ hyx
        | cons hys => exact ih hxs hys

private theorem bytes_le_refl (a : Bytes) : a ≤ a := by
  intro h
  exact bytes_lt_asym h h

private theorem bytes_le_of_lt {a b : Bytes} (h : a < b) : a ≤ b :=
  bytes_lt_asym h

private theorem mem_le_last_of_pairwise :
    ∀ {xs : List Bytes} {x last : Bytes},
      xs.Pairwise (· < ·) → xs.getLast? = some last → x ∈ xs → x ≤ last
  | [], _, _, _, hLast, _ => by cases hLast
  | [a], x, last, _, hLast, hx => by
    simp only [List.getLast?_singleton, Option.some.injEq] at hLast
    simp only [List.mem_singleton] at hx
    subst hLast hx
    exact bytes_le_refl x
  | a :: b :: rest, x, last, hPw, hLast, hx => by
    have hLastRest : (b :: rest).getLast? = some last := by
      simpa using hLast
    obtain ⟨hHead, hTail⟩ := List.pairwise_cons.mp hPw
    rcases List.mem_cons.mp hx with rfl | hInRest
    · exact bytes_le_of_lt (hHead last (List.mem_of_getLast? hLastRest))
    · exact mem_le_last_of_pairwise hTail hLastRest hInRest

private theorem getLast?_append_right {α : Type} :
    ∀ (xs ys : List α), ys ≠ [] → (xs ++ ys).getLast? = ys.getLast?
  | [], _, _ => rfl
  | x :: xs, ys, hNe => by
    have hAppNe : xs ++ ys ≠ [] := by
      intro h; exact hNe (List.append_eq_nil_iff.mp h).2
    simp only [List.cons_append]
    cases hXs : xs ++ ys with
    | nil => exact absurd hXs hAppNe
    | cons hd tl =>
      rw [List.getLast?_cons_cons, ← hXs]
      exact getLast?_append_right xs ys hNe

private theorem getLast?_flatten_of_nonempty {α : Type} :
    ∀ {blocks : List (List α)} {lastBlock : List α},
      (∀ b ∈ blocks, b ≠ []) →
      blocks.getLast? = some lastBlock →
      blocks.flatten.getLast? = lastBlock.getLast?
  | [], _, _, hLast => by cases hLast
  | [b], lastBlock, _, hLast => by
    simp only [List.getLast?_singleton, Option.some.injEq] at hLast
    subst hLast
    simp
  | b1 :: b2 :: rest, lastBlock, hNe, hLast => by
    have hLastRest : (b2 :: rest).getLast? = some lastBlock := by simpa using hLast
    have hRestNe : (b2 :: rest).flatten ≠ [] := by
      have hb2Ne : b2 ≠ [] := hNe b2 (List.mem_cons_of_mem _ List.mem_cons_self)
      cases b2 with
      | nil => exact absurd rfl hb2Ne
      | cons _ _ => simp
    have hIh := getLast?_flatten_of_nonempty
      (fun b hb => hNe b (List.mem_cons_of_mem _ hb)) hLastRest
    simp only [List.flatten_cons] at hRestNe hIh ⊢
    rw [getLast?_append_right b1 (b2 ++ rest.flatten) hRestNe]
    exact hIh

private theorem CoversWith.count_eq {hash : Hash} {W : Stored → Prop} :
    ∀ {node : Stored} {items : List Item},
      CoversWith hash W node items → node.count = items.length
  | _, _, .leaf items _ => rfl
  | _, _, .inner level parts _ _ hCov => by
    simp only [Stored.count, List.map_map, List.length_flatten, Function.comp_def]
    congr 1
    refine List.map_congr_left fun p hp => ?_
    exact (hCov p hp).count_eq

private theorem CoversWith.lastName_eq {hash : Hash} {W : Stored → Prop}
    (hRep : ∀ stored, W stored → stored.Representable) :
    ∀ {node : Stored} {items : List Item},
      CoversWith hash W node items →
      items ≠ [] →
      (summaryWith hash node).lastName = Prolly.lastName (items.map Prod.fst)
  | _, _, .leaf items _, _ => rfl
  | _, _, .inner level parts hW _ hCov, _ => by
    have hInnerRep := hRep _ hW
    obtain ⟨_, _, hMapNe, _, _, hEachChild⟩ := hInnerRep
    have hPartsNe : parts ≠ [] := fun hNil => hMapNe (by simp [hNil])
    have hEachItemNe : ∀ p ∈ parts, p.2 ≠ [] := by
      intro p hp
      have hPos : 0 < (summaryWith hash p.1).count :=
        (hEachChild (summaryWith hash p.1) (List.mem_map.mpr ⟨p, hp, rfl⟩)).2.2.1
      have hCnt : p.1.count = p.2.length := (hCov p hp).count_eq
      intro hNil
      simp [summaryWith, hCnt, hNil] at hPos
    cases hLastP : parts.getLast? with
    | none => exact absurd (List.getLast?_eq_none_iff.mp hLastP) hPartsNe
    | some pLast =>
      have hpLastMem : pLast ∈ parts := List.mem_of_getLast? hLastP
      have hFlattenMap :
          ((parts.map Prod.snd).flatten.map Prod.fst) =
          (parts.map fun p => p.2.map Prod.fst).flatten := by
        simp [List.map_flatten, List.map_map, Function.comp_def]
      have hMapLast : (parts.map fun p => p.2.map Prod.fst).getLast? = some (pLast.2.map Prod.fst) := by
        rw [List.getLast?_map, hLastP]
        rfl
      have hBlocksNe : ∀ b ∈ parts.map (fun p => p.2.map Prod.fst), b ≠ [] := by
        intro b hb
        obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hb
        intro hNil
        exact hEachItemNe p hp (List.map_eq_nil_iff.mp hNil)
      have hFlatLast : ((parts.map Prod.snd).flatten.map Prod.fst).getLast? =
          (pLast.2.map Prod.fst).getLast? := by
        rw [hFlattenMap]
        exact getLast?_flatten_of_nonempty hBlocksNe hMapLast
      have hNamesLast :
          ((Stored.inner (level + 1) (parts.map fun p => summaryWith hash p.1)).names).getLast? =
          some (summaryWith hash pLast.1).lastName := by
        simp only [Stored.names, List.map_map]
        rw [List.getLast?_map, hLastP]
        rfl
      have hIh := CoversWith.lastName_eq hRep (hCov pLast hpLastMem) (hEachItemNe pLast hpLastMem)
      show Prolly.lastName (Stored.inner (level + 1) (parts.map fun p => summaryWith hash p.1)).names =
        Prolly.lastName ((parts.map Prod.snd).flatten.map Prod.fst)
      unfold Prolly.lastName
      rw [hNamesLast, hFlatLast]
      simpa [Prolly.lastName] using hIh

/-- A leaf's items are its own, whatever the fuel. -/
theorem itemsAtWith_leaf (hash : Hash) (fetch : Content.Fetch) (fuel : Nat) (items : List Item) :
    itemsAtWith hash fetch fuel (.leaf items) = some items := by
  have hAll : (items.all fun item => keyInBounds none none item.1) = true :=
    List.all_eq_true.mpr fun _ _ => rfl
  cases fuel <;> simp [itemsAtWith, itemsAtBoundedWith, hAll]

/-- A leaf's items are its own, whatever the fuel. -/
theorem itemsAt_leaf (fetch : Content.Fetch) (fuel : Nat) (items : List Item) :
    itemsAt fetch fuel (.leaf items) = some items :=
  itemsAtWith_leaf Ident.id fetch fuel items

private theorem keyInBounds_of_lo_hi {lo hi : Option Bytes} {k : Bytes}
    (hLo : ∀ l, lo = some l → l < k) (hHi : ∀ h, hi = some h → k ≤ h) :
    keyInBounds lo hi k = true := by
  unfold keyInBounds
  cases lo with
  | none =>
    cases hi with
    | none => rfl
    | some h => simp [hHi h rfl]
  | some l =>
    cases hi with
    | none => simp [hLo l rfl]
    | some h => simp [hLo l rfl, hHi h rfl]

private theorem lo_lt_of_keyInBounds {lo hi : Option Bytes} {k : Bytes}
    (h : keyInBounds lo hi k = true) : ∀ l, lo = some l → l < k := by
  intro l hEq
  subst hEq
  simp only [keyInBounds, Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.1

private theorem le_hi_of_keyInBounds {lo hi : Option Bytes} {k : Bytes}
    (h : keyInBounds lo hi k = true) : ∀ hVal, hi = some hVal → k ≤ hVal := by
  intro hVal hEq
  subst hEq
  simp only [keyInBounds, Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.2

/-- A source that holds every representable node of a sorted cover reads the
covered items within any enclosing key interval `(lo, hi]`. -/
theorem itemsAtBoundedWith_covers {hash : Hash} {W : Stored → Prop} {fetch : Content.Fetch}
    (hRep : ∀ stored, W stored → stored.Representable)
    (held : ∀ stored, W stored → nodeWith hash fetch (idOfWith hash stored) = some stored) :
    ∀ {stored : Stored} {items : List Item}, CoversWith hash W stored items →
      (items.map Prod.fst).Pairwise (· < ·) →
      ∀ (lo hi : Option Bytes),
        (∀ x ∈ items, keyInBounds lo hi x.1 = true) →
        itemsAtBoundedWith hash fetch stored.level lo hi stored = some items := by
  intro stored items covers
  induction covers with
  | leaf items _ =>
    intro _ lo hi hBounds
    have hAll : (items.all fun item => keyInBounds lo hi item.1) = true :=
      List.all_eq_true.mpr hBounds
    simp [itemsAtBoundedWith, Stored.level, hAll]
  | inner level parts hW levelOk covered ih =>
    intro hSorted lo hi hBounds
    have hInnerRep := hRep _ hW
    obtain ⟨_, _, _, _, _, hEachChild⟩ := hInnerRep
    have hEachItemNe : ∀ p ∈ parts, p.2 ≠ [] := by
      intro p hp
      have hPos : 0 < (summaryWith hash p.1).count :=
        (hEachChild (summaryWith hash p.1) (List.mem_map.mpr ⟨p, hp, rfl⟩)).2.2.1
      have hCnt : p.1.count = p.2.length := (covered p hp).count_eq
      intro hNil
      simp [summaryWith, hCnt, hNil] at hPos
    have hChildBounds :
        ((parts.map fun p => summaryWith hash p.1).all fun c => keyInBounds lo hi c.lastName) = true := by
      refine List.all_eq_true.mpr fun c hc => ?_
      obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hc
      have hpNe := hEachItemNe p hp
      have hLastEq := CoversWith.lastName_eq hRep (covered p hp) hpNe
      cases hLast : (p.2.map Prod.fst).getLast? with
      | none => exact absurd (List.map_eq_nil_iff.mp (List.getLast?_eq_none_iff.mp hLast)) hpNe
      | some lastK =>
        have hMemMap : lastK ∈ p.2.map Prod.fst := List.mem_of_getLast? hLast
        obtain ⟨x, hxInP, rfl⟩ := List.mem_map.mp hMemMap
        have hxInFlat : x ∈ (parts.map Prod.snd).flatten :=
          List.mem_flatten.mpr ⟨p.2, List.mem_map.mpr ⟨p, hp, rfl⟩, hxInP⟩
        have hEqK : (summaryWith hash p.1).lastName = x.1 := by
          rw [hLastEq]; simp [Prolly.lastName, hLast]
        rw [hEqK]
        exact hBounds x hxInFlat
    have hWalk :
        ∀ (ps : List (Stored × List Item)) (lo' : Option Bytes),
          (∀ p ∈ ps, p ∈ parts) →
          ((ps.map Prod.snd).flatten.map Prod.fst).Pairwise (· < ·) →
          (∀ x ∈ (ps.map Prod.snd).flatten, keyInBounds lo' hi x.1 = true) →
          childrenBoundedWith hash fetch (level + 1) (itemsAtBoundedWith hash fetch level) lo'
            (ps.map fun p => summaryWith hash p.1) = some (ps.map Prod.snd) := by
      intro ps
      induction ps with
      | nil => intro _ _ _ _; rfl
      | cons p rest ihPs =>
        intro lo' hSub hPwPs hBndPs
        have hpMem : p ∈ parts := hSub p List.mem_cons_self
        have hpNe : p.2 ≠ [] := hEachItemNe p hpMem
        have hPwSplit :
            ((p.2.map Prod.fst) ++ ((rest.map Prod.snd).flatten.map Prod.fst)).Pairwise (· < ·) := by
          simpa [List.map_cons, List.flatten_cons, List.map_append] using hPwPs
        obtain ⟨hPwP, hPwRest, hCross⟩ := List.pairwise_append.mp hPwSplit
        have hLastEq := CoversWith.lastName_eq hRep (covered p hpMem) hpNe
        cases hLast : (p.2.map Prod.fst).getLast? with
        | none => exact absurd (List.map_eq_nil_iff.mp (List.getLast?_eq_none_iff.mp hLast)) hpNe
        | some lastK =>
          have hLastNameP : (summaryWith hash p.1).lastName = lastK := by
            rw [hLastEq]; simp [Prolly.lastName, hLast]
          have hLastMemP : lastK ∈ p.2.map Prod.fst := List.mem_of_getLast? hLast
          have hBoundsP : ∀ x ∈ p.2, keyInBounds lo' (some (summaryWith hash p.1).lastName) x.1 = true := by
            intro x hx
            have hxInAll : x ∈ ((p :: rest).map Prod.snd).flatten :=
              List.mem_flatten.mpr ⟨p.2, List.mem_cons_self, hx⟩
            refine keyInBounds_of_lo_hi (lo_lt_of_keyInBounds (hBndPs x hxInAll)) ?_
            intro hVal hEq
            cases hEq
            rw [hLastNameP]
            exact mem_le_last_of_pairwise hPwP hLast (List.mem_map.mpr ⟨x, hx, rfl⟩)
          have hChildRead :
              childWith hash fetch (level + 1)
                (itemsAtBoundedWith hash fetch level lo' (some (summaryWith hash p.1).lastName))
                (summaryWith hash p.1) = some p.2 := by
            have fetched : nodeWith hash fetch (summaryWith hash p.1).id = some p.1 :=
              held p.1 (covered p hpMem).here
            have read := ih p hpMem hPwP lo' (some (summaryWith hash p.1).lastName) hBoundsP
            rw [levelOk p hpMem] at read
            simp [childWith, fetched, levelOk p hpMem, read]
          have hBoundsRest :
              ∀ x ∈ (rest.map Prod.snd).flatten,
                keyInBounds (some (summaryWith hash p.1).lastName) hi x.1 = true := by
            intro x hx
            have hxInAll : x ∈ ((p :: rest).map Prod.snd).flatten := by
              simp only [List.map_cons, List.flatten_cons, List.mem_append]
              exact Or.inr hx
            refine keyInBounds_of_lo_hi ?_ (le_hi_of_keyInBounds (hBndPs x hxInAll))
            intro l hEq
            cases hEq
            rw [hLastNameP]
            exact hCross lastK hLastMemP x.1 (List.mem_map.mpr ⟨x, hx, rfl⟩)
          have hRestRead := ihPs (some (summaryWith hash p.1).lastName)
            (fun q hq => hSub q (List.mem_cons_of_mem _ hq)) hPwRest hBoundsRest
          simp [childrenBoundedWith, hChildRead, hRestRead]
    simp only [itemsAtBoundedWith, Stored.level, hChildBounds, ↓reduceIte,
      hWalk parts lo (fun _ h => h) hSorted hBounds, Option.map_some]

/-- A source that holds every representable node of a sorted cover reads the
covered items. -/
theorem itemsAtWith_covers {hash : Hash} {W : Stored → Prop} {fetch : Content.Fetch}
    (hRep : ∀ stored, W stored → stored.Representable)
    (held : ∀ stored, W stored → nodeWith hash fetch (idOfWith hash stored) = some stored) :
    ∀ {stored : Stored} {items : List Item}, CoversWith hash W stored items →
      (items.map Prod.fst).Pairwise (· < ·) →
      itemsAtWith hash fetch stored.level stored = some items :=
  fun covers hSorted =>
    itemsAtBoundedWith_covers hRep held covers hSorted none none (fun _ _ => rfl)

/-- A source that holds every representable node of a sorted cover reads the
covered items. -/
theorem itemsAt_covers {W : Stored → Prop} {fetch : Content.Fetch}
    (hRep : ∀ stored, W stored → stored.Representable)
    (held : ∀ stored, W stored → node fetch (idOf stored) = some stored) :
    ∀ {stored : Stored} {items : List Item}, Covers W stored items →
      (items.map Prod.fst).Pairwise (· < ·) →
      itemsAt fetch stored.level stored = some items :=
  itemsAtWith_covers hRep held

private theorem childrenBoundedWith_unique {hash : Hash} {fetch : Content.Fetch} {level : Nat}
    {beneath : Option Bytes → Option Bytes → Stored → Option (List Item)} :
    ∀ {ps : List (Stored × List Item)} {lo : Option Bytes} {ys : List (List Item)},
      childrenBoundedWith hash fetch level beneath lo (ps.map fun p => summaryWith hash p.1) = some ys →
      (∀ p ∈ ps, ∀ lo' hi' got,
        childWith hash fetch level (beneath lo' hi') (summaryWith hash p.1) = some got → got = p.2) →
      ys = ps.map Prod.snd
  | [], _, ys, read, _ => by
    simp only [List.map_nil, childrenBoundedWith, Option.some.injEq] at read
    exact read.symm
  | p :: rest, lo, ys, read, eq => by
    simp only [List.map_cons, childrenBoundedWith] at read
    cases hy : childWith hash fetch level (beneath lo (some (summaryWith hash p.1).lastName))
        (summaryWith hash p.1) with
    | none => simp [hy] at read
    | some y =>
      cases hzs : childrenBoundedWith hash fetch level beneath
          (some (summaryWith hash p.1).lastName) (rest.map fun q => summaryWith hash q.1) with
      | none => simp [hy, hzs] at read
      | some zs =>
        simp only [hy, hzs, Option.some.injEq] at read
        subst read
        simp [eq p List.mem_cons_self _ _ y hy,
          childrenBoundedWith_unique hzs fun q hq => eq q (List.mem_cons_of_mem _ hq)]

/-- Under collision-freedom, reading beneath a covering node within any key
interval `(lo, hi]` from any source returns the covered items or nothing. -/
theorem itemsAtBoundedWith_sound {hash : Hash} (free : CollisionFree hash) {W : Stored → Prop}
    (valid : ∀ stored, W stored → layout.Valid stored) {fetch : Content.Fetch} :
    ∀ {stored : Stored} {items : List Item}, CoversWith hash W stored items →
      ∀ (fuel : Nat) (lo hi : Option Bytes) (found : List Item),
        itemsAtBoundedWith hash fetch fuel lo hi stored = some found → found = items := by
  intro stored items covers
  induction covers with
  | leaf items _ =>
    intro fuel lo hi found h
    simp only [itemsAtBoundedWith] at h
    split at h
    · exact (Option.some.inj h).symm
    · cases h
  | inner level parts _ _ covered ih =>
    intro fuel lo hi found h
    cases fuel with
    | zero => cases h
    | succ fuel =>
      simp only [itemsAtBoundedWith] at h
      split at h
      · simp only [Option.map_eq_some_iff] at h
        obtain ⟨lists, read, rfl⟩ := h
        have hLists : lists = parts.map Prod.snd := by
          refine childrenBoundedWith_unique read ?_
          intro p member lo' hi' got readChild
          obtain ⟨fetched, isNode, _, _, beneath⟩ := childWith_some readChild
          have same := nodeWith_sound free (valid p.1 (covered p member).here) isNode
          rw [same] at beneath
          exact ih p member fuel lo' hi' got beneath
        rw [hLists]
      · cases h

/-- Under collision-freedom, reading beneath a covering node from any source
returns the covered items or nothing. -/
theorem itemsAtWith_sound {hash : Hash} (free : CollisionFree hash) {W : Stored → Prop}
    (valid : ∀ stored, W stored → layout.Valid stored) {fetch : Content.Fetch} :
    ∀ {stored : Stored} {items : List Item}, CoversWith hash W stored items →
      ∀ (fuel : Nat) (found : List Item),
        itemsAtWith hash fetch fuel stored = some found → found = items :=
  fun covers fuel found h => itemsAtBoundedWith_sound free valid covers fuel none none found h

/-- A source that holds every node written for a directory's sorted items reads
them back from the root identifier. -/
theorem dirItemsWith_written {hash : Hash} {fetch : Content.Fetch} {items : List Item}
    (sorted : (items.map Prod.fst).Pairwise (· < ·))
    (valid : ∀ l ∈ levelsWith hash items, ∀ stored ∈ l, layout.Valid stored)
    (fit : ∀ l ∈ levelsWith hash items, ∀ stored ∈ l,
      (encode stored).length ≤ Pack.maxDecompressed .node)
    (held : ∀ l ∈ levelsWith hash items, ∀ stored ∈ l,
      fetch (idOfWith hash stored) = some (encode stored)) :
    dirItemsWith hash fetch (rootOfWith hash items) = some items := by
  let W (stored : Stored) : Prop :=
    layout.Valid stored ∧ (encode stored).length ≤ Pack.maxDecompressed .node ∧
      fetch (idOfWith hash stored) = some (encode stored)
  have covers : CoversWith hash W (topWith hash items) items :=
    topWith_covers items fun l member stored inLevel =>
      ⟨valid l member stored inLevel, fit l member stored inLevel, held l member stored inLevel⟩
  have fetchNode : ∀ stored, W stored → nodeWith hash fetch (idOfWith hash stored) = some stored :=
    fun stored ok => nodeWith_of ok.1 ok.2.1 ok.2.2
  simp [dirItemsWith, rootOfWith, fetchNode _ covers.here,
    itemsAtWith_covers (fun _ ok => representable_of ok.1) fetchNode covers sorted]

/-- A source that holds every node written for a directory's sorted items reads
them back from the root identifier. -/
theorem dirItems_written {fetch : Content.Fetch} {items : List Item}
    (sorted : (items.map Prod.fst).Pairwise (· < ·))
    (valid : ∀ l ∈ levels items, ∀ stored ∈ l, layout.Valid stored)
    (fit : ∀ l ∈ levels items, ∀ stored ∈ l, (encode stored).length ≤ Pack.maxDecompressed .node)
    (held : ∀ l ∈ levels items, ∀ stored ∈ l, fetch (idOf stored) = some (encode stored)) :
    dirItems fetch (rootOf items) = some items :=
  dirItemsWith_written sorted valid fit held

/-- Under collision-freedom, reading a directory's root identifier from any
source returns its items or nothing. -/
theorem dirItemsWith_sound {hash : Hash} (free : CollisionFree hash) {fetch : Content.Fetch}
    {items : List Item}
    (valid : ∀ l ∈ levelsWith hash items, ∀ stored ∈ l, layout.Valid stored) {found : List Item}
    (h : dirItemsWith hash fetch (rootOfWith hash items) = some found) : found = items := by
  have covers : CoversWith hash (fun stored => layout.Valid stored) (topWith hash items) items :=
    topWith_covers items valid
  simp only [dirItemsWith, Option.bind_eq_some_iff] at h
  obtain ⟨root, fetched, read⟩ := h
  have same := nodeWith_sound free covers.here fetched
  rw [same] at read
  exact itemsAtWith_sound free (fun _ ok => ok) covers _ _ read

/-! ## Reading a whole tree -/

mutual

/-- How many directories deep a tree goes: 0 for a file or link, 1 for a
directory of files. -/
def depth : Terrane.Node → Nat
  | .dir entries => depthEntries entries + 1
  | _ => 0

/-- The greatest depth among some entries. -/
def depthEntries : Tree.Entries → Nat
  | [] => 0
  | (_, child) :: rest => max (depth child) (depthEntries rest)

end

/-- An entry is no deeper than the entries it is among. -/
theorem depth_le : ∀ {entries : Tree.Entries} {e : Bytes × Terrane.Node}, e ∈ entries →
    depth e.2 ≤ depthEntries entries := by
  intro entries
  induction entries with
  | nil => intro e member; cases member
  | cons first rest ih =>
    intro e member
    obtain ⟨name, child⟩ := first
    simp only [depthEntries]
    rcases List.mem_cons.mp member with rfl | inRest
    · exact Nat.le_max_left _ _
    · exact Nat.le_trans (ih inRest) (Nat.le_max_right _ _)

/-- Turns a stored entry back into a node, reading a child directory with
`beneath`. -/
def entryNode (beneath : Digest → Option Tree.Entries) : Item → Option (Bytes × Terrane.Node)
  | (name, .file executable size content) => some (name, .file executable size content)
  | (name, .symlink target) => some (name, .symlink target)
  | (name, .dir root) => (beneath root).map fun entries => (name, .dir entries)

/-- Reads the entries of the directory whose root node is `id` under `hash`,
and of every directory beneath it. `fuel` bounds the directory depth. -/
def assembleWith (hash : Hash) (fetch : Content.Fetch) : Nat → Digest → Option Tree.Entries
  | 0, _ => none
  | fuel + 1, id =>
    (dirItemsWith hash fetch id).bind (traverse (entryNode (assembleWith hash fetch fuel)))

/-- Reads the entries of the directory whose root node is `id` (`assembleWith Ident.id`). -/
def assemble (fetch : Content.Fetch) : Nat → Digest → Option Tree.Entries :=
  assembleWith Ident.id fetch

/-- Reads the directory tree whose root node is `id` under `hash` from an
untrusted source. Every node is verified against its identifier and decoded
strictly; the result must be canonical and representable, and its root
identifier under `hash` must be `id`. -/
def loadWith (hash : Hash) (fetch : Digest → Option Bytes) (id : Digest) (fuel : Nat) :
    Option Terrane.Node :=
  (assembleWith hash fetch fuel id).bind fun entries =>
    if Tree.canonical (.dir entries) && representable (.dir entries) &&
        decide (rootIdWith hash (.dir entries) = id) then
      some (.dir entries)
    else none

/-- Reads the directory tree whose root node is `id` from an untrusted source
(`loadWith Ident.id`). -/
def load (fetch : Digest → Option Bytes) (id : Digest) (fuel : Nat) : Option Terrane.Node :=
  loadWith Ident.id fetch id fuel

/-- A source that holds every node written for a canonical tree whose nodes are
wire-valid assembles the tree from its root identifier. -/
theorem assembleWith_written {hash : Hash} {fetch : Content.Fetch} : ∀ (tree : Terrane.Node),
    Tree.Canonical tree →
    (∀ stored ∈ nodesOfWith hash tree, layout.Valid stored) →
    (∀ stored ∈ nodesOfWith hash tree, (encode stored).length ≤ Pack.maxDecompressed .node) →
    (∀ stored ∈ nodesOfWith hash tree, fetch (idOfWith hash stored) = some (encode stored)) →
    ∀ entries, tree = .dir entries → ∀ fuel, depth tree ≤ fuel →
      assembleWith hash fetch fuel (rootOfWith hash (itemsOfWith hash entries)) = some entries := by
  intro tree
  induction tree using Tree.Node.induct with
  | file => intro _ _ _ _ entries h; cases h
  | symlink => intro _ _ _ _ entries h; cases h
  | dir es ih =>
    intro canon validNodes fitNodes held entries h fuel enough
    cases h
    obtain ⟨fuel, rfl⟩ : ∃ f, fuel = f + 1 := ⟨fuel - 1, by simp only [depth] at enough; omega⟩
    simp only [depth] at enough
    have ownSorted : ((itemsOfWith hash es).map Prod.fst).Pairwise (· < ·) := by
      rw [itemsOfWith_eq_map, List.map_map]
      exact List.pairwise_map.mpr canon.sorted
    have ownValid : ∀ l ∈ levelsWith hash (itemsOfWith hash es), ∀ stored ∈ l,
        layout.Valid stored := fun l member stored inLevel =>
      validNodes stored (by
        simp only [nodesOfWith, List.mem_append]
        exact Or.inr (List.mem_flatten.mpr ⟨l, member, inLevel⟩))
    have ownFit : ∀ l ∈ levelsWith hash (itemsOfWith hash es), ∀ stored ∈ l,
        (encode stored).length ≤ Pack.maxDecompressed .node := fun l member stored inLevel =>
      fitNodes stored (by
        simp only [nodesOfWith, List.mem_append]
        exact Or.inr (List.mem_flatten.mpr ⟨l, member, inLevel⟩))
    have ownHeld : ∀ l ∈ levelsWith hash (itemsOfWith hash es), ∀ stored ∈ l,
        fetch (idOfWith hash stored) = some (encode stored) := fun l member stored inLevel =>
      held stored (by
        simp only [nodesOfWith, List.mem_append]
        exact Or.inr (List.mem_flatten.mpr ⟨l, member, inLevel⟩))
    have each : ∀ e ∈ es,
        entryNode (assembleWith hash fetch fuel) (e.1, entryOfWith hash e.2) = some (id e) := by
      intro e member
      obtain ⟨name, child⟩ := e
      cases child with
      | file => rfl
      | symlink => rfl
      | dir below =>
        have deep : depth (.dir below) ≤ depthEntries es := depth_le member
        have read := ih name (.dir below) member (canon.entry member).2
          (fun stored inChild => validNodes stored (by
            simp only [nodesOfWith, List.mem_append]
            exact Or.inl (mem_nodesOfEntriesWith.mpr ⟨_, member, inChild⟩)))
          (fun stored inChild => fitNodes stored (by
            simp only [nodesOfWith, List.mem_append]
            exact Or.inl (mem_nodesOfEntriesWith.mpr ⟨_, member, inChild⟩)))
          (fun stored inChild => held stored (by
            simp only [nodesOfWith, List.mem_append]
            exact Or.inl (mem_nodesOfEntriesWith.mpr ⟨_, member, inChild⟩)))
          below rfl fuel (by omega)
        simp [entryNode, entryOfWith, read]
    simp only [assembleWith, dirItemsWith_written ownSorted ownValid ownFit ownHeld, Option.bind_some]
    rw [itemsOfWith_eq_map, traverse_map each, List.map_id]

/-- A source that holds every node written for a canonical, representable tree
assembles the tree from its root identifier. -/
theorem assemble_written {fetch : Content.Fetch} : ∀ (tree : Terrane.Node),
    Tree.Canonical tree → representable tree = true →
    (∀ stored ∈ nodesOf tree, fetch (idOf stored) = some (encode stored)) →
    ∀ entries, tree = .dir entries → ∀ fuel, depth tree ≤ fuel →
      assemble fetch fuel (rootOf (itemsOf entries)) = some entries :=
  fun tree canon ok held entries h fuel enough =>
    assembleWith_written tree canon (nodesOf_valid_of canon ok) (nodesOf_fit_pack_limit canon ok)
      held entries h fuel enough

/-- Under collision-freedom, assembling a valid-node tree's root identifier
from any source returns its entries or nothing. -/
theorem assembleWith_sound {hash : Hash} (free : CollisionFree hash) {fetch : Content.Fetch} :
    ∀ (tree : Terrane.Node),
    (∀ stored ∈ nodesOfWith hash tree, layout.Valid stored) →
    ∀ entries, tree = .dir entries → ∀ fuel found,
      assembleWith hash fetch fuel (rootOfWith hash (itemsOfWith hash entries)) = some found →
        found = entries := by
  intro tree
  induction tree using Tree.Node.induct with
  | file => intro _ entries h; cases h
  | symlink => intro _ entries h; cases h
  | dir es ih =>
    intro validNodes entries h fuel found read
    cases h
    cases fuel with
    | zero => cases read
    | succ fuel =>
      simp only [assembleWith, Option.bind_eq_some_iff] at read
      obtain ⟨items, readItems, readEntries⟩ := read
      have ownValid : ∀ l ∈ levelsWith hash (itemsOfWith hash es), ∀ stored ∈ l,
          layout.Valid stored := fun l member stored inLevel =>
        validNodes stored (by
          simp only [nodesOfWith, List.mem_append]
          exact Or.inr (List.mem_flatten.mpr ⟨l, member, inLevel⟩))
      have same := dirItemsWith_sound free ownValid readItems
      rw [same, itemsOfWith_eq_map] at readEntries
      have hFound : found = es.map id := by
        refine traverse_unique (h := id) readEntries ?_
        intro e member got readEntry
        obtain ⟨name, child⟩ := e
        cases child with
        | file => exact (Option.some.inj readEntry).symm
        | symlink => exact (Option.some.inj readEntry).symm
        | dir below =>
          simp only [entryOfWith, entryNode, Option.map_eq_some_iff] at readEntry
          obtain ⟨entries, readBelow, rfl⟩ := readEntry
          have childValid : ∀ stored ∈ nodesOfWith hash (.dir below), layout.Valid stored :=
            fun stored inChild => validNodes stored (by
              simp only [nodesOfWith, List.mem_append]
              exact Or.inl (mem_nodesOfEntriesWith.mpr ⟨_, member, inChild⟩))
          simp [ih name (.dir below) member childValid below rfl fuel entries readBelow]
      simpa [List.map_id] using hFound

/-- A source that holds exactly the given nodes, each under its identifier under `hash`. -/
def sourceOfWith (hash : Hash) (nodes : List Stored) : Content.Fetch :=
  fun id => (nodes.find? fun stored => idOfWith hash stored == id).map encode

/-- A source that holds exactly the given nodes (`sourceOfWith Ident.id`). -/
def sourceOf (nodes : List Stored) : Content.Fetch :=
  sourceOfWith Ident.id nodes

/-- Under collision-freedom, `sourceOfWith hash` holds each of its nodes under its
identifier. -/
theorem sourceOfWith_holds {hash : Hash} (free : CollisionFree hash)
    {nodes : List Stored} {stored : Stored} (member : stored ∈ nodes) :
    sourceOfWith hash nodes (idOfWith hash stored) = some (encode stored) := by
  unfold sourceOfWith
  cases found : nodes.find? fun other => idOfWith hash other == idOfWith hash stored with
  | none =>
    have absent := List.find?_eq_none.mp found stored member
    simp at absent
  | some other =>
    have same : idOfWith hash other = idOfWith hash stored := by simpa using List.find?_some found
    simp [(free .node .node (encode other) (encode stored) same).2]

/-! ## The theorems an implementation relies on -/

/-- **Non-Vacuous Merkle Soundness (`rootIdWith_injective`):**
Under any collision-free hash (`CollisionFree hash`, inhabited by
`Store.plain_collisionFree`), two wire-valid canonical directories with the same
root identifier are equal at every depth. An implementation may therefore treat
equal identifiers as equal subtrees: diff and merge skip them without reading
them. -/
theorem rootIdWith_injective {hash : Hash} (free : CollisionFree hash) {a b : Tree.Entries}
    (canonA : Tree.Canonical (.dir a))
    (validA : ∀ stored ∈ nodesOfWith hash (.dir a), layout.Valid stored)
    (fitA : ∀ stored ∈ nodesOfWith hash (.dir a),
      (encode stored).length ≤ Pack.maxDecompressed .node)
    (validB : ∀ stored ∈ nodesOfWith hash (.dir b), layout.Valid stored)
    (same : rootIdWith hash (.dir a) = rootIdWith hash (.dir b)) : a = b := by
  let nodes := nodesOfWith hash (.dir a)
  have hHeld : ∀ stored ∈ nodes, sourceOfWith hash nodes (idOfWith hash stored) = some (encode stored) :=
    fun _ member => sourceOfWith_holds free member
  have read := assembleWith_written (hash := hash) (fetch := sourceOfWith hash nodes)
    (.dir a) canonA validA fitA hHeld a rfl _ (Nat.le_refl _)
  have shared : rootOfWith hash (itemsOfWith hash a) = rootOfWith hash (itemsOfWith hash b) := same
  rw [shared] at read
  exact assembleWith_sound free (.dir b) validB b rfl _ a read

/-- Non-vacuity witness: `rootIdWith_injective` is directly inhabited under
`Store.plain_collisionFree` on flat single-leaf directories (zero 32-byte hash
restriction required). -/
theorem rootIdWith_plain_witness :
    let d₁ : Tree.Entries := []
    let d₂ : Tree.Entries := [([0x61], .symlink [0x62])]
    (∀ stored ∈ nodesOfWith Store.plain (.dir d₁), layout.Valid stored) ∧
    (∀ stored ∈ nodesOfWith Store.plain (.dir d₂), layout.Valid stored) ∧
    rootIdWith Store.plain (.dir d₁) ≠ rootIdWith Store.plain (.dir d₂) := by
  have hNodes1 : nodesOfWith Store.plain (.dir []) = [.leaf []] := rfl
  have hNodes2 : nodesOfWith Store.plain (.dir [([0x61], .symlink [0x62])]) =
      [.leaf [([0x61], .symlink [0x62])]] := by
    have hCut : Prolly.cut profile.limit (fun item : Item => profile.ends 0 item.1)
        [([0x61], .symlink [0x62])] = [[([0x61], .symlink [0x62])]] := by
      simp only [Prolly.cut, Prolly.cutFrom, Prolly.closed, Prolly.residue, Prolly.lastNode]
      cases Prolly.cuts profile.limit (fun item : Item => profile.ends 0 item.1) []
          ([0x61], .symlink [0x62]) <;> rfl
    simp only [nodesOfWith, nodesOfEntriesWith, itemsOfWith, entryOfWith, levelsWith, leaves,
      hCut, List.nil_append, List.map_cons, List.map_nil]
    rfl
  have hCanon1 : Tree.Canonical (.dir []) :=
    (Tree.canonical_iff _).mp rfl
  have hValid1 : ∀ stored ∈ nodesOfWith Store.plain (.dir []), layout.Valid stored := by
    intro stored hMem
    rw [hNodes1, List.mem_singleton] at hMem
    subst hMem
    exact valid_of ⟨by simp [maxNodeItems], List.Pairwise.nil, fun _ h => nomatch h⟩
  have hFit1 : ∀ stored ∈ nodesOfWith Store.plain (.dir []),
      (encode stored).length ≤ Pack.maxDecompressed .node := by
    intro stored hMem
    rw [hNodes1, List.mem_singleton] at hMem
    subst hMem
    exact prolly_leaf_fits_pack_limit (by simp) (fun _ h => nomatch h)
  have hValid2 : ∀ stored ∈ nodesOfWith Store.plain (.dir [([0x61], .symlink [0x62])]),
      layout.Valid stored := by
    intro stored hMem
    rw [hNodes2, List.mem_singleton] at hMem
    subst hMem
    refine valid_of ⟨by simp [maxNodeItems], List.pairwise_singleton _ _, fun item h => ?_⟩
    simp only [List.mem_singleton] at h
    subst h
    exact ⟨by simp [Cbor.limit], by simp [Entry.Representable, maxSymlinkTarget]⟩
  refine ⟨hValid1, hValid2, fun hEq => ?_⟩
  have hSame := rootIdWith_injective Store.plain_collisionFree hCanon1 hValid1 hFit1 hValid2 hEq
  cases hSame

/-- Reading a tree back under `hash` from a source that holds its written nodes
returns the tree. -/
theorem loadWith_written {hash : Hash} {fetch : Digest → Option Bytes} {entries : Tree.Entries}
    (canon : Tree.Canonical (.dir entries)) (ok : representable (.dir entries) = true)
    (validNodes : ∀ stored ∈ nodesOfWith hash (.dir entries), layout.Valid stored)
    (fitNodes : ∀ stored ∈ nodesOfWith hash (.dir entries),
      (encode stored).length ≤ Pack.maxDecompressed .node)
    (holds : ∀ o ∈ writtenWith hash (.dir entries), fetch o.id = some o.body) {fuel : Nat}
    (enough : depth (.dir entries) ≤ fuel) :
    loadWith hash fetch (rootIdWith hash (.dir entries)) fuel = some (.dir entries) := by
  have read := assembleWith_written (hash := hash) (fetch := fetch) (.dir entries) canon validNodes
    fitNodes (fun stored member => holds (objectWith hash stored) (List.mem_map_of_mem member))
    entries rfl fuel enough
  have canonical := (Tree.canonical_iff _).mpr canon
  simp only [loadWith, rootIdWith, read, Option.bind_some, canonical, ok, Bool.and_self, decide_true,
    ↓reduceIte]

/-- Reading a tree back from a source that holds its written nodes returns
the tree. -/
theorem load_written {fetch : Digest → Option Bytes} {entries : Tree.Entries}
    (canon : Tree.Canonical (.dir entries)) (ok : representable (.dir entries) = true)
    (holds : ∀ o ∈ written (.dir entries), fetch o.id = some o.body) {fuel : Nat}
    (enough : depth (.dir entries) ≤ fuel) :
    load fetch (rootId (.dir entries)) fuel = some (.dir entries) :=
  loadWith_written canon ok (nodesOf_valid_of canon ok) (nodesOf_fit_pack_limit canon ok) holds enough

/-- **Cross-Sibling Shared-Child DAG-Bomb Defense
(`itemsAtWith_rejects_overlapping_sibling_child`):**
1. When an inner node `s1` is visited under lower bound `some lo` (the previous
   sibling's `lastName`), if ANY child `c ∈ s1.children` overlaps the previous
   sibling (`¬ (lo < c.lastName)`), `itemsAtBoundedWith` immediately returns
   `none` for EVERY `fetch` BEFORE fetching or recursing into `c` or any other
   child of `s1`.
2. Consequently, on any two-sibling level-2 root `.inner 2 [c0, c1]` where
   fetching `c1` yields an inner node containing a child `c` with
   `¬ (c0.lastName < c.lastName)`, `itemsAtWith` rejects the entire tree
   (`= none`) before ever descending into `c`! -/
theorem itemsAtWith_rejects_overlapping_sibling_child
    (hash : Hash) (fetch : Content.Fetch) (fuel level : Nat)
    (lo : Bytes) (hi : Option Bytes) (c : Child) (pre post : List Child)
    (hOverlap : ¬ (lo < c.lastName)) :
    itemsAtBoundedWith hash fetch (fuel + 1) (some lo) hi (.inner level (pre ++ c :: post)) = none ∧
    (∀ (c0 c1 : Child) (rest : List Child),
      c0.lastName = lo →
      nodeWith hash fetch c1.id = some (.inner 1 (pre ++ c :: post)) →
      itemsAtWith hash fetch (fuel + 2) (.inner 2 (c0 :: c1 :: rest)) = none) := by
  have hFalse : ((pre ++ c :: post).all fun ch => keyInBounds (some lo) hi ch.lastName) = false := by
    cases h : (pre ++ c :: post).all fun ch => keyInBounds (some lo) hi ch.lastName with
    | false => rfl
    | true =>
      have hc := List.all_eq_true.mp h c (List.mem_append_right _ List.mem_cons_self)
      exact absurd (lo_lt_of_keyInBounds hc lo rfl) hOverlap
  have hLocal :
      itemsAtBoundedWith hash fetch (fuel + 1) (some lo) hi (.inner level (pre ++ c :: post)) = none := by
    simp [itemsAtBoundedWith, hFalse]
  refine ⟨hLocal, ?_⟩
  intro c0 c1 rest hLoEq hFetchC1
  have hFalseHi :
      ((pre ++ c :: post).all fun ch => keyInBounds (some c0.lastName) (some c1.lastName) ch.lastName) = false := by
    rw [hLoEq]
    cases h : (pre ++ c :: post).all fun ch => keyInBounds (some lo) (some c1.lastName) ch.lastName with
    | false => rfl
    | true =>
      have hc := List.all_eq_true.mp h c (List.mem_append_right _ List.mem_cons_self)
      exact absurd (lo_lt_of_keyInBounds hc lo rfl) hOverlap
  have hC1None :
      childWith hash fetch 2
        (itemsAtBoundedWith hash fetch (fuel + 1) (some c0.lastName) (some c1.lastName)) c1 = none := by
    simp only [childWith, hFetchC1, Option.bind_some]
    split
    · simp [itemsAtBoundedWith, hFalseHi]
    · rfl
  simp only [itemsAtWith, itemsAtBoundedWith]
  split
  · simp [childrenBoundedWith, hC1None]
    cases childWith hash fetch 2 (itemsAtBoundedWith hash fetch (fuel + 1) none (some c0.lastName)) c0 <;> rfl
  · rfl

/-- Whatever `loadWith` returns is a canonical, representable directory whose
root identifier under `hash` is the identifier asked for. -/
theorem loadWith_exact {hash : Hash} {fetch : Digest → Option Bytes} {id : Digest} {fuel : Nat}
    {tree : Terrane.Node} (h : loadWith hash fetch id fuel = some tree) :
    Tree.Canonical tree ∧ representable tree = true ∧ rootIdWith hash tree = id := by
  simp only [loadWith, Option.bind_eq_some_iff] at h
  obtain ⟨entries, _, checked⟩ := h
  split at checked
  · next ok =>
    cases checked
    simp only [Bool.and_eq_true, decide_eq_true_eq] at ok
    exact ⟨(Tree.canonical_iff _).mp ok.1.1, ok.1.2, ok.2⟩
  · cases checked

/-- Whatever `load` returns is a canonical, representable directory whose
root identifier is the identifier asked for. -/
theorem load_exact {fetch : Digest → Option Bytes} {id : Digest} {fuel : Nat} {tree : Terrane.Node}
    (h : load fetch id fuel = some tree) :
    Tree.Canonical tree ∧ representable tree = true ∧ rootId tree = id :=
  loadWith_exact h

/-- Under collision-freedom, loading a tree's root identifier from any source,
honest or not, returns that tree or nothing. -/
theorem loadWith_sound {hash : Hash} (free : CollisionFree hash) {fetch : Digest → Option Bytes}
    {entries : Tree.Entries}
    (validNodes : ∀ stored ∈ nodesOfWith hash (.dir entries), layout.Valid stored)
    {fuel : Nat} {tree : Terrane.Node}
    (h : loadWith hash fetch (rootIdWith hash (.dir entries)) fuel = some tree) :
    tree = .dir entries := by
  simp only [loadWith, Option.bind_eq_some_iff] at h
  obtain ⟨found, read, checked⟩ := h
  split at checked
  · cases checked
    exact congrArg Terrane.Node.dir (assembleWith_sound free (.dir entries) validNodes entries rfl fuel found read)
  · cases checked

/-! ## Content-size verification on load -/

/-- The actual byte length of a file's content reference, obtained by reading
and verifying the content through `Content.read`. -/
def contentSizeOf (p : Chunker.Profile) (hash : Hash) (codec : Content.Codec)
    (fetch : Content.Fetch) (ref : ContentRef) : Option Nat :=
  (Content.read p hash codec fetch ref).map List.length

/-- Fast metadata-only content-size pre-check (strictly weaker than
`contentSizeOf`, since it does not fetch or verify chunk bodies):
* for an inline chunk, fetches and verifies the chunk hash and checks
  `b.length ≤ p.min`;
* for a chunked file, fetches and verifies the manifest object, decodes it,
  checks `m.shaped p` (chunk lengths sum to `m.size` and `p.min < m.size`), and
  returns `m.size` without fetching chunk bodies. -/
def manifestOrChunkSize (p : Chunker.Profile) (hash : Hash) (codec : Content.Codec)
    (fetch : Content.Fetch) : ContentRef → Option Nat
  | .inline id =>
    (Content.fetchVerified hash fetch .chunk id).bind fun b =>
      if b.length ≤ p.min then some b.length else none
  | .chunked id =>
    (Content.fetchVerified hash fetch .manifest id).bind fun b =>
      (codec.decode b).bind fun m =>
        if m.shaped p then some m.size else none

/-- Full content verification (`contentSizeOf`) implies the fast metadata
pre-check (`manifestOrChunkSize`) returns the exact same byte length. -/
theorem contentSizeOf_implies_manifestOrChunkSize (p : Chunker.Profile) (hash : Hash)
    (codec : Content.Codec) (fetch : Content.Fetch) {ref : ContentRef} {n : Nat}
    (h : contentSizeOf p hash codec fetch ref = some n) :
    manifestOrChunkSize p hash codec fetch ref = some n := by
  cases ref with
  | inline id =>
    simp only [contentSizeOf, Content.read, Option.map_eq_some_iff, Option.bind_eq_some_iff] at h
    obtain ⟨bytes, ⟨b, hFetch, hIf⟩, rfl⟩ := h
    split at hIf
    · next hLe =>
      cases hIf
      simp [manifestOrChunkSize, hFetch, hLe]
    · simp at hIf
  | chunked id =>
    simp only [contentSizeOf, Content.read, Option.map_eq_some_iff, Option.bind_eq_some_iff] at h
    obtain ⟨bytes, ⟨b, hFetch, m, hDec, chunks, hChunks, hIf⟩, rfl⟩ := h
    split at hIf
    · next hWf =>
      cases hIf
      have hShaped : m.shaped p = true := by
        simp only [Content.Manifest.wellFormed, Bool.and_eq_true] at hWf
        exact hWf.1.1
      have hEqSize : m.size = chunks.flatten.length := by
        have hMp := Content.wellFormed_mp hWf
        rw [hMp.1]
        simp [Content.Manifest.of]
      simp only [manifestOrChunkSize, hFetch, hDec, hShaped, Option.bind_some, ↓reduceIte,
        Option.some.injEq]
      exact hEqSize
    · simp at hIf

/-- `manifestOrChunkSize` rejects ANY unshaped manifest (`m.shaped p = false`,
such as a corrupt manifest claiming a non-zero size with an empty chunk list
`[]`, or any zero-length / out-of-bounds chunk). -/
theorem manifestOrChunkSize_rejects_unshaped (p : Chunker.Profile) (hash : Hash)
    (codec : Content.Codec) (fetch : Content.Fetch) {id : Digest} {b : Bytes}
    {m : Content.Manifest}
    (hDec : codec.decode b = some m)
    (hUnshaped : m.shaped p = false)
    (hFetch : Content.fetchVerified hash fetch .manifest id = some b) :
    manifestOrChunkSize p hash codec fetch (.chunked id) = none := by
  simp [manifestOrChunkSize, hFetch, hDec, hUnshaped]

/-- Any tree that is `SizeConsistent` under `manifestOrChunkSize` automatically
satisfies `Tree.RefKindConsistent p.min` (`.inline` iff `size ≤ p.min`,
`.chunked` iff `p.min < size`). -/
theorem sizeConsistent_manifestOrChunkSize_implies_refKindConsistent (p : Chunker.Profile)
    (hash : Hash) (codec : Content.Codec) (fetch : Content.Fetch) {tree : Terrane.Node}
    (ok : Tree.SizeConsistent (manifestOrChunkSize p hash codec fetch) tree) :
    Tree.RefKindConsistent p.min tree := by
  induction ok with
  | file executable size content hSize =>
    cases content with
    | inline id =>
      simp only [manifestOrChunkSize, Option.bind_eq_some_iff] at hSize
      obtain ⟨b, _, hIf⟩ := hSize
      split at hIf
      · next hLe =>
        cases hIf
        exact .fileInline executable b.length id hLe
      · simp at hIf
    | chunked id =>
      simp only [manifestOrChunkSize, Option.bind_eq_some_iff] at hSize
      obtain ⟨b, _, m, _, hIf⟩ := hSize
      split at hIf
      · next hShaped =>
        cases hIf
        have hLarge : p.min < m.size := by
          simp only [Content.Manifest.shaped, Bool.and_eq_true, decide_eq_true_eq] at hShaped
          exact hShaped.1.1.2
        exact .fileChunked executable m.size id hLarge
      · simp at hIf
  | symlink target => exact .symlink target
  | dir es _ ih => exact .dir es ih

/-- Any tree that is `SizeConsistent` under full `contentSizeOf` automatically
satisfies `Tree.RefKindConsistent p.min`. -/
theorem sizeConsistent_contentSizeOf_implies_refKindConsistent (p : Chunker.Profile)
    (hash : Hash) (codec : Content.Codec) (fetch : Content.Fetch) {tree : Terrane.Node}
    (ok : Tree.SizeConsistent (contentSizeOf p hash codec fetch) tree) :
    Tree.RefKindConsistent p.min tree := by
  have hFast : Tree.SizeConsistent (manifestOrChunkSize p hash codec fetch) tree := by
    induction ok with
    | file executable size content hSize =>
      exact .file executable size content (contentSizeOf_implies_manifestOrChunkSize p hash codec fetch hSize)
    | symlink target => exact .symlink target
    | dir es _ ih => exact .dir es ih
  exact sizeConsistent_manifestOrChunkSize_implies_refKindConsistent p hash codec fetch hFast

mutual

/-- Decides `Tree.SizeConsistent contentSize`: checks that every file node in
the tree reports the exact byte length returned by `contentSize`. -/
def verifySizes (contentSize : ContentRef → Option Nat) : Terrane.Node → Bool
  | .file _ size content => contentSize content == some size
  | .symlink _ => true
  | .dir es => verifySizesEntries contentSize es

/-- Decides `SizeConsistent` on every entry of a directory. -/
def verifySizesEntries (contentSize : ContentRef → Option Nat) : Tree.Entries → Bool
  | [] => true
  | (_, x) :: rest => verifySizes contentSize x && verifySizesEntries contentSize rest

end

/-- Loads a directory tree with `loadWith hash` and additionally requires every
file node's declared `size` to match `contentSize`. -/
def loadWithSizesWith (hash : Hash) (fetch : Digest → Option Bytes)
    (contentSize : ContentRef → Option Nat) (id : Digest) (fuel : Nat) : Option Terrane.Node :=
  (loadWith hash fetch id fuel).filter (verifySizes contentSize)

/-- Loads a directory tree with `load` and additionally requires every file
node's declared `size` to match `contentSize` (`loadWithSizesWith Ident.id`). -/
def loadWithSizes (fetch : Digest → Option Bytes) (contentSize : ContentRef → Option Nat)
    (id : Digest) (fuel : Nat) : Option Terrane.Node :=
  loadWithSizesWith Ident.id fetch contentSize id fuel

/-- `verifySizes` decides `Tree.SizeConsistent`. -/
theorem verifySizes_iff (contentSize : ContentRef → Option Nat) (tree : Terrane.Node) :
    verifySizes contentSize tree = true ↔ Tree.SizeConsistent contentSize tree := by
  induction tree using Tree.Node.induct with
  | file executable size content =>
    simp only [verifySizes, beq_iff_eq]
    constructor
    · intro h; exact .file executable size content h
    · intro h; cases h with | file _ _ _ ok => exact ok
  | symlink target =>
    simp [verifySizes, Tree.SizeConsistent.symlink]
  | dir es ih =>
    have entries : verifySizesEntries contentSize es = true ↔
        ∀ n x, (n, x) ∈ es → Tree.SizeConsistent contentSize x := by
      induction es with
      | nil => simp [verifySizesEntries]
      | cons head tail ihTail =>
        obtain ⟨n, x⟩ := head
        have hx := ih n x List.mem_cons_self
        have ht := ihTail fun m y hm => ih m y (List.mem_cons_of_mem _ hm)
        simp only [verifySizesEntries, Bool.and_eq_true, hx, ht]
        constructor
        · rintro ⟨okHead, okTail⟩ m y hm
          rcases List.mem_cons.mp hm with eq | inTail
          · cases eq; exact okHead
          · exact okTail m y inTail
        · intro all
          exact ⟨all n x List.mem_cons_self, fun m y hm => all m y (List.mem_cons_of_mem _ hm)⟩
    simp only [verifySizes, entries]
    constructor
    · intro all; exact .dir es all
    · intro ok; cases ok with | dir _ nodes => exact nodes

/-- Whatever `loadWithSizesWith` returns is canonical, representable, has root
identifier `id` under `hash`, and is `Tree.SizeConsistent contentSize`. -/
theorem loadWithSizesWith_exact {hash : Hash} {fetch : Digest → Option Bytes}
    {contentSize : ContentRef → Option Nat} {id : Digest} {fuel : Nat} {tree : Terrane.Node}
    (h : loadWithSizesWith hash fetch contentSize id fuel = some tree) :
    Tree.Canonical tree ∧ representable tree = true ∧ rootIdWith hash tree = id ∧
      Tree.SizeConsistent contentSize tree := by
  simp only [loadWithSizesWith, Option.filter_eq_some_iff] at h
  obtain ⟨loaded, verified⟩ := h
  obtain ⟨canon, rep, root⟩ := loadWith_exact loaded
  exact ⟨canon, rep, root, (verifySizes_iff contentSize tree).mp verified⟩

/-- Whatever `loadWithSizes` returns is canonical, representable, has root
identifier `id`, and is `Tree.SizeConsistent contentSize`. -/
theorem loadWithSizes_exact {fetch : Digest → Option Bytes}
    {contentSize : ContentRef → Option Nat} {id : Digest} {fuel : Nat} {tree : Terrane.Node}
    (h : loadWithSizes fetch contentSize id fuel = some tree) :
    Tree.Canonical tree ∧ representable tree = true ∧ rootId tree = id ∧
      Tree.SizeConsistent contentSize tree :=
  loadWithSizesWith_exact h

/-- Under collision-freedom, `loadWithSizesWith hash` on a valid-node tree's
root identifier returns that tree (verified to be `SizeConsistent`) or nothing. -/
theorem loadWithSizesWith_sound {hash : Hash} (free : CollisionFree hash)
    {fetch : Digest → Option Bytes} {contentSize : ContentRef → Option Nat}
    {entries : Tree.Entries}
    (validNodes : ∀ stored ∈ nodesOfWith hash (.dir entries), layout.Valid stored)
    {fuel : Nat} {tree : Terrane.Node}
    (h : loadWithSizesWith hash fetch contentSize (rootIdWith hash (.dir entries)) fuel = some tree) :
    tree = .dir entries ∧ Tree.SizeConsistent contentSize tree := by
  simp only [loadWithSizesWith, Option.filter_eq_some_iff] at h
  obtain ⟨loaded, verified⟩ := h
  exact ⟨loadWith_sound free validNodes loaded, (verifySizes_iff contentSize tree).mp verified⟩

/-- `loadWithSizes` rejects any tree containing a file whose declared `size`
disagrees with `contentSize content`. -/
theorem loadWithSizes_rejects_size_mismatch {fetch : Digest → Option Bytes}
    {contentSize : ContentRef → Option Nat} {id : Digest} {fuel : Nat} {tree : Terrane.Node}
    {path : Path} {executable : Bool} {size : Nat} {content : ContentRef}
    (found : Tree.lookup tree path = some (.file executable size content))
    (mismatch : contentSize content ≠ some size) :
    loadWithSizes fetch contentSize id fuel ≠ some tree := by
  intro h
  have ok := (loadWithSizes_exact h).2.2.2.lookup found
  cases ok with
  | file _ _ _ eq => exact mismatch eq

end Terrane.Format.Node
