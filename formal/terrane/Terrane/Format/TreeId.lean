import Terrane.Ident
import Terrane.Prolly
import Terrane.Content
import Terrane.Format.Node

/-!
# Writing a tree: the cut rule and the root identifier

`Terrane.Format.Node` fixes the bytes of one directory node. This module
fixes which nodes a directory is written as, and with that the directory's
root identifier: the value a commit records as its tree and a `dir` entry
holds for a child directory. Reading is in `Terrane.Format.TreeLoad`.

## The cut rule

The shape is `Prolly.build profile`, where `profile` has at most 1024 items
per node, natural cuts at levels 0 to 7, and

```text
boundary L name = u32le(first 4 bytes of BLAKE3-256("terrane-boundary-v1" ++ [0x00] ++ [L] ++ name)) < 2^32 / 64
```

so one name in 64 ends its node, at each level independently. `[L]` is the
level as one byte.

## Writing

`rootId` of a directory: replace each entry by its stored form (a child
directory by its own `rootId`, computed first), cut the entries into leaf
nodes, and stack inner levels until one node remains (`levels`). Each inner
item is its child's `summary`: the child's last name, its identifier, and
the number of entries beneath it. The root identifier is the last node's
identifier. The empty directory is one empty leaf.

`written` lists every node object of a tree, each after the objects it
names, the root last. File chunks and manifests are written by the content
store (`Format.Manifest.store`), not here.

A tree is `representable` when every number in it can be written: file sizes,
name lengths, and twice each directory's entry count are below 2^64, symlink
targets are at most `Format.Node.maxSymlinkTarget` (4095) bytes, and
identifiers are 32 bytes. Every tree an implementation can hold is.

## What an implementer must do

Compute the root identifier as `rootId` does. An edit rewrites only the
nodes whose items changed and their ancestors (`Prolly.cut_edit`); the
result must equal what `rootId` gives for the edited tree, because readers
recompute it.

## Theorems

* `levels_shape`: the nodes written are laid out as `Prolly.build` says.
* `levels_top`: the top level is one node, the root.
* `levels_bounded`, `written_bounded`: no node holds more than 1024 items.
* `levels_valid`, `levels_valid_of`: every node written for a representable
  tree is a valid node.
* `rootId_denote`: the root identifier is a function of what the directory
  contains.

That equal root identifiers mean equal directories (`rootId_injective`) is
proved in `Terrane.Format.TreeLoad`, by reading one tree's nodes back.
-/

namespace Terrane.Format.Node

/-! ## The shape -/

/-- The domain string of the cut rule's hash. -/
def boundaryDomain : Bytes := Ident.ascii "terrane-boundary-v1"

/-- The number four bytes denote, least significant first. -/
def u32le (bytes : Bytes) : Nat :=
  (bytes.take 4).foldr (fun b acc => b.toNat + 256 * acc) 0

/-- Whether a name is a natural cut at a level: the first four bytes of the
BLAKE3 digest of the domain, a zero byte, the level as one byte, and the
name, read as a little-endian number, are below 2^32 / 64. -/
def boundary (level : Nat) (name : Bytes) : Bool :=
  decide (u32le (Blake3.hash256 (boundaryDomain ++ 0x00 :: UInt8.ofNat level :: name)) < 67108864)

/-- The shape parameters of every directory: at most 1024 items per node,
natural cuts at levels 0 to 7, and `boundary`. -/
def profile : Prolly.Profile := ⟨1024, 8, boundary⟩

/-- A node's identifier under an arbitrary content-addressed `hash`. -/
def idOfWith (hash : Hash) (node : Stored) : Digest :=
  hash .node (encode node)

/-- A node's identifier (`idOfWith Ident.id`). -/
def idOf (node : Stored) : Digest :=
  idOfWith Ident.id node

/-- What a parent holds for a node under `hash`: its last name, its identifier,
and its count. -/
def summaryWith (hash : Hash) (node : Stored) : Child :=
  ⟨Prolly.lastName node.names, idOfWith hash node, node.count⟩

/-- What a parent holds for a node: its last name, its identifier, and its
count (`summaryWith Ident.id`). -/
def summary (node : Stored) : Child :=
  summaryWith Ident.id node

/-- The leaf nodes of a directory's items: one empty node for an empty
directory, otherwise the cut of the items at level 0. -/
def leaves (items : List Item) : List Stored :=
  match items with
  | [] => [.leaf []]
  | _ :: _ => (Prolly.cut profile.limit (fun item => profile.ends 0 item.1) items).map .leaf

/-- The nodes of the level above `level` under `hash`, given that level's
nodes: the cut of their summaries. -/
def aboveWith (hash : Hash) (level : Nat) (nodes : List Stored) : List Stored :=
  (Prolly.cut profile.limit (fun c : Child => profile.ends (level + 1) c.lastName)
    (nodes.map (summaryWith hash))).map (.inner (level + 1))

/-- The nodes of the level above `level`, given that level's nodes: the cut
of their summaries (`aboveWith Ident.id`). -/
def above (level : Nat) (nodes : List Stored) : List Stored :=
  aboveWith Ident.id level nodes

/-- Stacks levels on `nodes`, the nodes of `level`, until one has a single
node, hashing inner references with `hash`. `fuel` bounds the levels added. -/
def stackWith (hash : Hash) : Nat → Nat → List Stored → List (List Stored)
  | 0, _, nodes => [nodes]
  | fuel + 1, level, nodes =>
    if nodes.length ≤ 1 then [nodes]
    else nodes :: stackWith hash fuel (level + 1) (aboveWith hash level nodes)

/-- Stacks levels on `nodes`, the nodes of `level`, until one has a single
node (`stackWith Ident.id`). `fuel` bounds the levels added. -/
def stack : Nat → Nat → List Stored → List (List Stored) :=
  stackWith Ident.id

/-- Every node of one directory under `hash`, level by level: leaves first,
root last. -/
def levelsWith (hash : Hash) (items : List Item) : List (List Stored) :=
  stackWith hash (profile.naturalLevels + items.length) 0 (leaves items)

/-- Every node of one directory, level by level: leaves first, root last
(`levelsWith Ident.id`). -/
def levels (items : List Item) : List (List Stored) :=
  levelsWith Ident.id items

/-- The root node of a directory's items under `hash`. -/
def topWith (hash : Hash) (items : List Item) : Stored :=
  ((levelsWith hash items).getLast?.bind List.head?).getD (.leaf [])

/-- The root node of a directory's items (`topWith Ident.id`). -/
def top (items : List Item) : Stored :=
  topWith Ident.id items

/-- The root identifier of a directory's items under `hash`. -/
def rootOfWith (hash : Hash) (items : List Item) : Digest :=
  idOfWith hash (topWith hash items)

/-- The root identifier of a directory's items (`rootOfWith Ident.id`). -/
def rootOf (items : List Item) : Digest :=
  rootOfWith Ident.id items

/-- The item names of the leaves are the level-0 shape. -/
theorem leaves_names (items : List Item) :
    (leaves items).map Stored.names = Prolly.leaves profile (items.map (·.1)) := by
  cases items with
  | nil => rfl
  | cons first rest =>
    simp only [leaves, Prolly.leaves, List.map_cons, List.map_map]
    rw [← List.map_cons (f := fun item : Item => item.1), Prolly.cut_map]
    rfl

/-- The item names of the next level under `hash` are the next level of the shape. -/
theorem aboveWith_names (hash : Hash) (level : Nat) (nodes : List Stored) :
    (aboveWith hash level nodes).map Stored.names =
      Prolly.cut profile.limit (profile.ends (level + 1))
        ((nodes.map Stored.names).map Prolly.lastName) := by
  have summaries : (nodes.map Stored.names).map Prolly.lastName =
      (nodes.map (summaryWith hash)).map (·.lastName) := by
    simp [summaryWith]
  rw [summaries, Prolly.cut_map, aboveWith, List.map_map]
  rfl

/-- The item names of the next level are the next level of the shape. -/
theorem above_names (level : Nat) (nodes : List Stored) :
    (above level nodes).map Stored.names =
      Prolly.cut profile.limit (profile.ends (level + 1))
        ((nodes.map Stored.names).map Prolly.lastName) :=
  aboveWith_names Ident.id level nodes

/-- The item names of a stack under `hash` are the stacked shape. -/
theorem stackWith_names (hash : Hash) : ∀ (fuel level : Nat) (nodes : List Stored),
    (stackWith hash fuel level nodes).map (·.map Stored.names) =
      Prolly.stack profile fuel level (nodes.map Stored.names) := by
  intro fuel
  induction fuel with
  | zero => intro level nodes; rfl
  | succ fuel ih =>
    intro level nodes
    simp only [stackWith, Prolly.stack, List.length_map]
    split
    · rfl
    · simp only [List.map_cons, ih, aboveWith_names]

/-- The item names of a stack are the stacked shape. -/
theorem stack_names : ∀ (fuel level : Nat) (nodes : List Stored),
    (stack fuel level nodes).map (·.map Stored.names) =
      Prolly.stack profile fuel level (nodes.map Stored.names) :=
  stackWith_names Ident.id

/-- The nodes written for a directory under `hash` are laid out exactly as
`Prolly.build` lays out its names. -/
theorem levelsWith_shape (hash : Hash) (items : List Item) :
    (levelsWith hash items).map (·.map Stored.names) = Prolly.build profile (items.map (·.1)) := by
  simp only [levelsWith, Prolly.build, stackWith_names, leaves_names, List.length_map]

/-- The nodes written for a directory are laid out exactly as `Prolly.build`
lays out its names: same levels, same nodes, same items in each. -/
theorem levels_shape (items : List Item) :
    (levels items).map (·.map Stored.names) = Prolly.build profile (items.map (·.1)) :=
  levelsWith_shape Ident.id items

/-- The top level of a directory under `hash` is a single node, and it is `topWith`. -/
theorem levelsWith_top (hash : Hash) (items : List Item) :
    (levelsWith hash items).getLast? = some [topWith hash items] := by
  obtain ⟨root, last⟩ := Prolly.build_root profile (by decide) (items.map (·.1))
  rw [← levelsWith_shape hash, List.getLast?_map] at last
  cases found : (levelsWith hash items).getLast? with
  | none => simp [found] at last
  | some level =>
    simp only [found, Option.map_some, Option.some.injEq] at last
    cases level with
    | nil => cases last
    | cons node rest =>
      cases rest with
      | nil => simp [topWith, found]
      | cons _ _ => cases last

/-- The top level of a directory is a single node, and it is `top`. -/
theorem levels_top (items : List Item) : (levels items).getLast? = some [top items] :=
  levelsWith_top Ident.id items

/-- The bottom level of a stack under `hash` is the level it was built on. -/
theorem stackWith_head (hash : Hash) (fuel level : Nat) (nodes : List Stored) :
    ∃ rest, stackWith hash fuel level nodes = nodes :: rest := by
  cases fuel with
  | zero => exact ⟨[], rfl⟩
  | succ fuel =>
    simp only [stackWith]
    split
    · exact ⟨[], rfl⟩
    · exact ⟨_, rfl⟩

/-- The bottom level of a stack is the level it was built on. -/
theorem stack_head (fuel level : Nat) (nodes : List Stored) :
    ∃ rest, stack fuel level nodes = nodes :: rest :=
  stackWith_head Ident.id fuel level nodes

/-- A property that the first level has and that passes from each multi-node
level (`1 < nodes.length`) to the next under `hash` holds at every level of a
stack. -/
theorem stackWith_all_many (hash : Hash) (good : Nat → List Stored → Prop)
    (step : ∀ level nodes, 1 < nodes.length → good level nodes →
      good (level + 1) (aboveWith hash level nodes)) :
    ∀ (fuel level : Nat) (nodes : List Stored), good level nodes →
      ∀ l ∈ stackWith hash fuel level nodes, ∃ k, k ≤ level + fuel ∧ good k l := by
  intro fuel
  induction fuel with
  | zero =>
    intro level nodes first l member
    simp only [stackWith, List.mem_singleton] at member
    exact ⟨level, by omega, member ▸ first⟩
  | succ fuel ih =>
    intro level nodes first l member
    simp only [stackWith] at member
    split at member
    · simp only [List.mem_singleton] at member
      exact ⟨level, by omega, member ▸ first⟩
    · next hMany =>
      rcases List.mem_cons.mp member with rfl | later
      · exact ⟨level, by omega, first⟩
      · obtain ⟨k, bound, ok⟩ := ih (level + 1) _ (step level nodes (by omega) first) l later
        exact ⟨k, by omega, ok⟩

/-- A property that the first level has and that passes from each level to
the next under `hash` holds at every level of a stack. -/
theorem stackWith_all (hash : Hash) (good : Nat → List Stored → Prop)
    (step : ∀ level nodes, good level nodes → good (level + 1) (aboveWith hash level nodes)) :
    ∀ (fuel level : Nat) (nodes : List Stored), good level nodes →
      ∀ l ∈ stackWith hash fuel level nodes, ∃ k, k ≤ level + fuel ∧ good k l :=
  stackWith_all_many hash good fun level nodes _ => step level nodes

/-- A property that the first level has and that passes from each level to
the next holds at every level of a stack. -/
theorem stack_all (good : Nat → List Stored → Prop)
    (step : ∀ level nodes, good level nodes → good (level + 1) (above level nodes)) :
    ∀ (fuel level : Nat) (nodes : List Stored), good level nodes →
      ∀ l ∈ stack fuel level nodes, ∃ k, k ≤ level + fuel ∧ good k l :=
  stackWith_all Ident.id good step

/-- An item of a node of a cut is an item of the level. -/
theorem mem_of_cut {α : Type} {limit : Nat} {ends : α → Bool} {items group : List α} {x : α}
    (inCut : group ∈ Prolly.cut limit ends items) (member : x ∈ group) : x ∈ items := by
  rw [← Prolly.cut_flatten limit ends items]
  exact List.mem_flatten.mpr ⟨group, inCut, member⟩

/-- No node of any level of a directory under `hash` holds more than 1024 items. -/
theorem levelsWith_bounded (hash : Hash) (items : List Item) :
    ∀ l ∈ levelsWith hash items, ∀ node ∈ l, node.names.length ≤ 1024 := by
  intro l member
  have positive : 0 < profile.limit := by decide
  obtain ⟨_, _, ok⟩ := stackWith_all hash (fun _ nodes => ∀ node ∈ nodes, node.names.length ≤ 1024)
    (fun level nodes _ node inAbove => by
      simp only [aboveWith, List.mem_map] at inAbove
      obtain ⟨group, inCut, rfl⟩ := inAbove
      have short : group.length ≤ 1024 := Prolly.cut_bounded _ _ positive group inCut
      simpa [Stored.names] using short)
    _ 0 (leaves items)
    (fun node inLeaves => by
      cases items with
      | nil =>
        simp only [leaves, List.mem_singleton] at inLeaves
        simp [inLeaves, Stored.names]
      | cons first rest =>
        simp only [leaves, List.mem_map] at inLeaves
        obtain ⟨group, inCut, rfl⟩ := inLeaves
        have short : group.length ≤ 1024 := Prolly.cut_bounded _ _ positive group inCut
        simpa [Stored.names] using short)
    l member
  exact ok

/-- No node of any level of a directory holds more than 1024 items. -/
theorem levels_bounded (items : List Item) :
    ∀ l ∈ levels items, ∀ node ∈ l, node.names.length ≤ 1024 :=
  levelsWith_bounded Ident.id items

/-! ## Every written node is valid -/

/-- A node's last name satisfies what all of its names and the empty name
satisfy. -/
theorem lastName_of {P : Bytes → Prop} (empty : P []) {names : List Bytes}
    (all : ∀ n ∈ names, P n) : P (Prolly.lastName names) := by
  unfold Prolly.lastName
  cases last : names.getLast? with
  | none => exact empty
  | some n => exact all n (List.mem_of_getLast? last)

/-- One term of a sum is at most the sum. -/
theorem le_sum {α : Type} (f : α → Nat) : ∀ {xs : List α} {x : α}, x ∈ xs →
    f x ≤ (xs.map f).sum := by
  intro xs
  induction xs with
  | nil => intro x member; cases member
  | cons first rest ih =>
    intro x member
    simp only [List.map_cons, List.sum_cons]
    rcases List.mem_cons.mp member with rfl | inRest
    · omega
    · have := ih inRest
      omega

/-- Summing group by group is summing the whole. -/
theorem sum_groups {α : Type} (f : α → Nat) : ∀ (groups : List (List α)),
    (groups.map fun g => (g.map f).sum).sum = (groups.flatten.map f).sum := by
  intro groups
  induction groups with
  | nil => rfl
  | cons g rest ih => simp [ih, List.sum_append]

private theorem closed_quiet_limit {α : Type} {limit : Nat} {ends : α → Bool}
    (pending items : List α) (hPos : 0 < limit) (hPend : pending.length < limit)
    (quiet : ∀ x ∈ items, ends x = false) :
    limit * (Prolly.closed limit ends pending items).length +
      (Prolly.residue limit ends pending items).length = pending.length + items.length := by
  induction items generalizing pending with
  | nil => simp [Prolly.closed, Prolly.residue]
  | cons x rest ih =>
    have quietRest : ∀ y ∈ rest, ends y = false := fun y hy => quiet y (List.mem_cons_of_mem _ hy)
    have hX : ends x = false := quiet x List.mem_cons_self
    simp only [Prolly.closed, Prolly.residue, Prolly.cuts, hX, Bool.false_or]
    split
    · next hFull =>
      simp only [decide_eq_true_eq] at hFull
      have hEq : pending.length + 1 = limit := by omega
      have hIh := ih [] hPos quietRest
      simp only [List.length_nil, Nat.zero_add] at hIh
      simp only [List.length_cons, Nat.mul_succ]
      omega
    · next hRoom =>
      simp only [decide_eq_true_eq] at hRoom
      have hIh := ih (pending ++ [x]) (by simp; omega) quietRest
      simp only [List.length_append, List.length_singleton] at hIh
      simp only [List.length_cons]
      omega

private theorem cut_quiet_pow {α : Type} {limit k : Nat} {ends : α → Bool}
    (items : List α) (hPos : 0 < limit)
    (quiet : ∀ x ∈ items, ends x = false)
    (hLen : items.length ≤ limit ^ (k + 1)) :
    (Prolly.cut limit ends items).length ≤ limit ^ k := by
  have hEq := closed_quiet_limit (limit := limit) (ends := ends) [] items hPos hPos quiet
  simp only [List.length_nil, Nat.zero_add] at hEq
  rw [Nat.pow_succ'] at hLen
  unfold Prolly.cut Prolly.cutFrom
  rw [List.length_append]
  cases hRes : Prolly.residue limit ends [] items with
  | nil =>
    rw [hRes, List.length_nil, Nat.add_zero] at hEq
    simp only [Prolly.lastNode, List.length_nil, Nat.add_zero]
    exact Nat.le_of_mul_le_mul_left (by omega : limit * _ ≤ limit * limit ^ k) hPos
  | cons hd tl =>
    rw [hRes, List.length_cons] at hEq
    simp only [Prolly.lastNode, List.length_cons, List.length_nil]
    have hStrict : limit * (Prolly.closed limit ends [] items).length < limit * limit ^ k := by omega
    have hLt : (Prolly.closed limit ends [] items).length < limit ^ k :=
      Nat.lt_of_mul_lt_mul_left hStrict
    omega

private theorem pairwise_of_flatten {α : Type} {R : α → α → Prop} :
    ∀ {blocks : List (List α)}, blocks.flatten.Pairwise R → ∀ b ∈ blocks, b.Pairwise R
  | [], _, _, hb => nomatch hb
  | b :: rest, hFlat, x, hx => by
    simp only [List.flatten_cons, List.pairwise_append] at hFlat
    rcases List.mem_cons.mp hx with rfl | hInRest
    · exact hFlat.1
    · exact pairwise_of_flatten hFlat.2.1 x hInRest

private theorem pairwise_map_lastName :
    ∀ {blocks : List (List Bytes)},
      blocks.flatten.Pairwise (· < ·) →
      (∀ b ∈ blocks, b ≠ []) →
      (blocks.map Prolly.lastName).Pairwise (· < ·)
  | [], _, _ => List.Pairwise.nil
  | b :: rest, hFlat, hNe => by
    simp only [List.flatten_cons, List.pairwise_append] at hFlat
    have hbNe : b ≠ [] := hNe b List.mem_cons_self
    cases hLast : b.getLast? with
    | none => exact absurd (List.getLast?_eq_none_iff.mp hLast) hbNe
    | some lastB =>
      have hLastMem : lastB ∈ b := List.mem_of_getLast? hLast
      have hLastEq : Prolly.lastName b = lastB := by simp [Prolly.lastName, hLast]
      rw [List.map_cons, List.pairwise_cons]
      refine ⟨?_, pairwise_map_lastName hFlat.2.1 (fun x hx => hNe x (List.mem_cons_of_mem _ hx))⟩
      intro y hy
      obtain ⟨b', hb'Mem, rfl⟩ := List.mem_map.mp hy
      have hb'Ne : b' ≠ [] := hNe b' (List.mem_cons_of_mem _ hb'Mem)
      cases hLast' : b'.getLast? with
      | none => exact absurd (List.getLast?_eq_none_iff.mp hLast') hb'Ne
      | some lastB' =>
        have hLast'Eq : Prolly.lastName b' = lastB' := by simp [Prolly.lastName, hLast']
        have hInFlat : lastB' ∈ rest.flatten :=
          List.mem_flatten.mpr ⟨b', hb'Mem, List.mem_of_getLast? hLast'⟩
        rw [hLastEq, hLast'Eq]
        exact hFlat.2.2 lastB hLastMem lastB' hInFlat

private theorem sum_pos_of_nonempty {α : Type} (f : α → Nat) :
    ∀ {xs : List α}, xs ≠ [] → (∀ x ∈ xs, 0 < f x) → 0 < (xs.map f).sum
  | [], hNe, _ => absurd rfl hNe
  | x :: _, _, hPos => by
    simp only [List.map_cons, List.sum_cons]
    have := hPos x List.mem_cons_self
    omega

/-- Every node written under `hash` for sorted, representable items is valid,
when `hash` produces 32-byte digests and the directory has `2 * items.length < 2^64`.
Because forced 1024-ary cuts take over at level 8 (`profile.naturalLevels`),
every directory up to `2^63` entries terminates at level `≤ 14 ≤ maxProllyLevel`. -/
theorem levelsWith_valid {hash : Hash} (hLen : ∀ k b, (hash k b).bytes.length = 32)
    {items : List Item}
    (sorted : (items.map Prod.fst).Pairwise (· < ·))
    (each : ∀ item ∈ items, item.1.length < Cbor.limit ∧ item.2.Representable)
    (small : 2 * items.length < Cbor.limit) :
    ∀ l ∈ levelsWith hash items, ∀ node ∈ l, layout.Valid node := by
  have positive : 0 < profile.limit := by decide
  have limit : Cbor.limit = 18446744073709551616 := rfl
  have hCap7 : items.length ≤ 1024 ^ 7 := by
    have : (1024 : Nat) ^ 7 = 1180591620717411303424 := by decide
    omega
  let levelBound (k : Nat) : Nat := if k ≤ 7 then 1024 ^ 7 else 1024 ^ (14 - k)
  let good (k : Nat) (nodes : List Stored) : Prop :=
    k ≤ 14 ∧
    nodes.length ≤ levelBound k ∧
    (∀ node ∈ nodes, node.Representable ∧ ∀ n ∈ node.names, n.length < Cbor.limit) ∧
    (nodes.map Stored.count).sum ≤ items.length ∧
    (1 < nodes.length → ∀ node ∈ nodes, 0 < node.count ∧ node.names ≠ []) ∧
    ((nodes.map Stored.names).flatten).Pairwise (· < ·)
  have step : ∀ level nodes, 1 < nodes.length → good level nodes →
      good (level + 1) (aboveWith hash level nodes) := by
    intro level nodes hMany ⟨hLevLe, hNodesLen, nodesOk, total, hPosMany, hFlatSorted⟩
    have hNextLevLe : level + 1 ≤ 14 := by
      by_cases hEq14 : level = 14
      · subst hEq14
        have : levelBound 14 = 1 := by decide
        omega
      · omega
    have hAboveLen : (aboveWith hash level nodes).length ≤ levelBound (level + 1) := by
      unfold aboveWith
      rw [List.length_map]
      by_cases hNat : level + 1 ≤ 7
      · have hLe := Prolly.cut_length profile.limit
          (fun c : Child => profile.ends (level + 1) c.lastName) (nodes.map (summaryWith hash))
        rw [List.length_map] at hLe
        have hLb1 : levelBound level = 1024 ^ 7 := by simp [levelBound, show level ≤ 7 by omega]
        have hLb2 : levelBound (level + 1) = 1024 ^ 7 := by simp [levelBound, hNat]
        omega
      · have hQuiet : ∀ c ∈ nodes.map (summaryWith hash),
            profile.ends (level + 1) c.lastName = false := by
          intro c _
          have : ¬ (level + 1 < profile.naturalLevels) := by
            simp only [profile]; omega
          simp [Prolly.Profile.ends, this]
        have hPrevBound : (nodes.map (summaryWith hash)).length ≤ 1024 ^ ((14 - (level + 1)) + 1) := by
          rw [List.length_map]
          by_cases hEq7 : level = 7
          · subst hEq7
            have : levelBound 7 = 1024 ^ 7 := by decide
            omega
          · have hLb : levelBound level = 1024 ^ (14 - level) := by
              simp [levelBound, show ¬ level ≤ 7 by omega]
            have hExp : 14 - level = 14 - (level + 1) + 1 := by omega
            rw [hLb, hExp] at hNodesLen
            exact hNodesLen
        have hShrink := cut_quiet_pow (limit := 1024) (k := 14 - (level + 1))
          (nodes.map (summaryWith hash)) (by decide) hQuiet hPrevBound
        have hLb2 : levelBound (level + 1) = 1024 ^ (14 - (level + 1)) := by
          simp [levelBound, hNat]
        rw [hLb2]
        exact hShrink
    have hNodesPos := hPosMany hMany
    have hSummariesSorted : ((nodes.map (summaryWith hash)).map (·.lastName)).Pairwise (· < ·) := by
      have hMapEq : (nodes.map (summaryWith hash)).map (·.lastName) =
          (nodes.map Stored.names).map Prolly.lastName := by
        simp [summaryWith]
      rw [hMapEq]
      refine pairwise_map_lastName hFlatSorted fun bs hbs => ?_
      obtain ⟨node, hIn, rfl⟩ := List.mem_map.mp hbs
      exact (hNodesPos node hIn).2
    have child : ∀ group ∈ Prolly.cut profile.limit
        (fun c : Child => profile.ends (level + 1) c.lastName) (nodes.map (summaryWith hash)),
        ∀ c ∈ group, c.lastName.length < Cbor.limit ∧ c.id.bytes.length = 32 ∧
          0 < c.count ∧ c.count < Cbor.limit := by
      intro group inCut c member
      obtain ⟨node, inNodes, rfl⟩ := List.mem_map.mp (mem_of_cut inCut member)
      have counted := le_sum Stored.count inNodes
      exact ⟨lastName_of (P := fun n => n.length < Cbor.limit) (by simp [limit])
        (nodesOk node inNodes).2, hLen _ _, (hNodesPos node inNodes).1,
        by simp only [summaryWith]; omega⟩
    have hGroupsNamesSorted :
        (((Prolly.cut profile.limit (fun c : Child => profile.ends (level + 1) c.lastName)
            (nodes.map (summaryWith hash))).map (List.map (·.lastName))).flatten).Pairwise (· < ·) := by
      rw [← Prolly.cut_map, Prolly.cut_flatten]
      exact hSummariesSorted
    refine ⟨hNextLevLe, hAboveLen, ?_, ?_, ?_, ?_⟩
    · intro node inAbove
      simp only [aboveWith, List.mem_map] at inAbove
      obtain ⟨group, inCut, rfl⟩ := inAbove
      have short : group.length ≤ maxNodeItems := Prolly.cut_bounded _ _ positive group inCut
      have neGroup : group ≠ [] := Prolly.cut_nonempty _ _ _ group inCut
      have sortedGroup : (group.map (·.lastName)).Pairwise (· < ·) :=
        pairwise_of_flatten hGroupsNamesSorted _ (List.mem_map.mpr ⟨group, inCut, rfl⟩)
      have hLevMax : level + 1 ≤ maxProllyLevel := by simp only [maxProllyLevel]; omega
      refine ⟨⟨by omega, hLevMax, neGroup, short, sortedGroup, child group inCut⟩, ?_⟩
      intro n member
      simp only [Stored.names, List.mem_map] at member
      obtain ⟨c, inGroup, rfl⟩ := member
      exact (child group inCut c inGroup).1
    · have counts : (aboveWith hash level nodes).map Stored.count =
          (Prolly.cut profile.limit (fun c : Child => profile.ends (level + 1) c.lastName)
            (nodes.map (summaryWith hash))).map fun g => (g.map (·.count)).sum := by
        simp [aboveWith, Stored.count]
      rw [counts, sum_groups, Prolly.cut_flatten, List.map_map]
      exact total
    · intro _ node inAbove
      simp only [aboveWith, List.mem_map] at inAbove
      obtain ⟨group, inCut, rfl⟩ := inAbove
      have neGroup : group ≠ [] := Prolly.cut_nonempty _ _ _ group inCut
      refine ⟨?_, ?_⟩
      · simp only [Stored.count]
        exact sum_pos_of_nonempty (·.count) neGroup fun c hc => (child group inCut c hc).2.2.1
      · simp only [Stored.names]
        intro hNil
        exact neGroup (List.map_eq_nil_iff.mp hNil)
    · have hMapEq : (aboveWith hash level nodes).map Stored.names =
          (Prolly.cut profile.limit (fun c : Child => profile.ends (level + 1) c.lastName)
            (nodes.map (summaryWith hash))).map (List.map (·.lastName)) := by
        simp [aboveWith, Stored.names]
      rw [hMapEq]
      exact hGroupsNamesSorted
  have first : good 0 (leaves items) := by
    cases items with
    | nil =>
      refine ⟨by omega, by simp [leaves, levelBound], fun node member => ?_,
        by simp [leaves, Stored.count], fun h => by simp [leaves] at h, by simp [leaves, Stored.names]⟩
      simp only [leaves, List.mem_singleton] at member
      subst member
      exact ⟨⟨by simp [maxNodeItems], List.Pairwise.nil, fun item inItems => nomatch inItems⟩,
        fun n inNames => nomatch inNames⟩
    | cons head rest =>
      have hGroupsNamesSorted :
          (((Prolly.cut profile.limit (fun item : Item => profile.ends 0 item.1) (head :: rest)).map
            (List.map Prod.fst)).flatten).Pairwise (· < ·) := by
        rw [← Prolly.cut_map, Prolly.cut_flatten]
        exact sorted
      have hLeavesLen : (leaves (head :: rest)).length ≤ levelBound 0 := by
        simp only [leaves, List.length_map, levelBound, Nat.zero_le, ↓reduceIte]
        have := Prolly.cut_length profile.limit (fun item : Item => profile.ends 0 item.1) (head :: rest)
        omega
      refine ⟨by omega, hLeavesLen, ?_, ?_, ?_, ?_⟩
      · intro node member
        simp only [leaves, List.mem_map] at member
        obtain ⟨group, inCut, rfl⟩ := member
        have short : group.length ≤ maxNodeItems := Prolly.cut_bounded _ _ positive group inCut
        have sortedGroup : (group.map Prod.fst).Pairwise (· < ·) :=
          pairwise_of_flatten hGroupsNamesSorted _ (List.mem_map.mpr ⟨group, inCut, rfl⟩)
        refine ⟨⟨short, sortedGroup, fun item inGroup => each item (mem_of_cut inCut inGroup)⟩, ?_⟩
        intro n inNames
        simp only [Stored.names, List.mem_map] at inNames
        obtain ⟨item, inGroup, rfl⟩ := inNames
        exact (each item (mem_of_cut inCut inGroup)).1
      · have counts : (leaves (head :: rest)).map Stored.count =
            (Prolly.cut profile.limit (fun item : Item => profile.ends 0 item.1)
              (head :: rest)).map List.length := by
          simp [leaves, Stored.count]
        rw [counts, ← List.length_flatten, Prolly.cut_flatten]
        exact Nat.le_refl _
      · intro _ node member
        simp only [leaves, List.mem_map] at member
        obtain ⟨group, inCut, rfl⟩ := member
        have neGroup : group ≠ [] := Prolly.cut_nonempty _ _ _ group inCut
        refine ⟨?_, ?_⟩
        · simp only [Stored.count]
          cases group with
          | nil => exact absurd rfl neGroup
          | cons _ _ => simp
        · simp only [Stored.names]
          intro hNil
          exact neGroup (List.map_eq_nil_iff.mp hNil)
      · have hMapEq : (leaves (head :: rest)).map Stored.names =
            (Prolly.cut profile.limit (fun item : Item => profile.ends 0 item.1)
              (head :: rest)).map (List.map Prod.fst) := by
          simp [leaves, Stored.names]
        rw [hMapEq]
        exact hGroupsNamesSorted
  intro l member node inLevel
  obtain ⟨_, _, _, _, nodesOk, _⟩ := stackWith_all_many hash good step _ 0 (leaves items) first l member
  exact valid_of (nodesOk node inLevel).1

/-- Every node written for sorted, representable items is valid, when the
directory is small enough for its count to be below 2^63. -/
theorem levels_valid {items : List Item}
    (sorted : (items.map Prod.fst).Pairwise (· < ·))
    (each : ∀ item ∈ items, item.1.length < Cbor.limit ∧ item.2.Representable)
    (small : 2 * items.length < Cbor.limit) :
    ∀ l ∈ levels items, ∀ node ∈ l, layout.Valid node :=
  levelsWith_valid Ident.id_length sorted each small

/-! ## Whole trees -/

mutual

/-- The stored form of a node as an entry of its parent directory under `hash`.
A child directory is written first and held by its root identifier. -/
def entryOfWith (hash : Hash) : Terrane.Node → Entry
  | .file executable size content => .file executable size content
  | .symlink target => .symlink target
  | .dir entries => .dir (rootOfWith hash (itemsOfWith hash entries))

/-- The leaf items of a directory's entries under `hash`, in the same order. -/
def itemsOfWith (hash : Hash) : Tree.Entries → List Item
  | [] => []
  | (name, child) :: rest => (name, entryOfWith hash child) :: itemsOfWith hash rest

end

/-- The stored form of a node as an entry of its parent directory (`entryOfWith Ident.id`). -/
def entryOf (node : Terrane.Node) : Entry :=
  entryOfWith Ident.id node

/-- The leaf items of a directory's entries, in the same order (`itemsOfWith Ident.id`). -/
def itemsOf (entries : Tree.Entries) : List Item :=
  itemsOfWith Ident.id entries

/-- The root node identifier of a directory under `hash`. -/
def rootIdWith (hash : Hash) : Terrane.Node → Digest
  | .dir entries => rootOfWith hash (itemsOfWith hash entries)
  | _ => rootOfWith hash []

/-- The root node identifier of a directory. This is what a commit records
as its tree and what a `dir` entry holds. It is defined for directories; a
commit's tree is always one, and any other node is given the empty
directory's identifier (`rootIdWith Ident.id`). -/
def rootId (node : Terrane.Node) : Digest :=
  rootIdWith Ident.id node

mutual

/-- Every node object of a tree under `hash`: for a directory, the nodes of
each child directory in entry order, then its own levels from the leaves up. -/
def nodesOfWith (hash : Hash) : Terrane.Node → List Stored
  | .dir entries =>
    nodesOfEntriesWith hash entries ++ (levelsWith hash (itemsOfWith hash entries)).flatten
  | _ => []

/-- The node objects of every directory among some entries under `hash`. -/
def nodesOfEntriesWith (hash : Hash) : Tree.Entries → List Stored
  | [] => []
  | (_, child) :: rest => nodesOfWith hash child ++ nodesOfEntriesWith hash rest

end

/-- Every node object of a tree (`nodesOfWith Ident.id`). -/
def nodesOf (node : Terrane.Node) : List Stored :=
  nodesOfWith Ident.id node

/-- The node objects of every directory among some entries (`nodesOfEntriesWith Ident.id`). -/
def nodesOfEntries (entries : Tree.Entries) : List Stored :=
  nodesOfEntriesWith Ident.id entries

/-- A node as the object a store holds under `hash`: its encoding under its identifier. -/
def objectWith (hash : Hash) (stored : Stored) : Content.Object :=
  Content.Object.of hash .node (encode stored)

/-- A node as the object a store holds: its encoding under its identifier. -/
def object (stored : Stored) : Content.Object :=
  objectWith Ident.id stored

/-- The node objects written for a tree under `hash`. -/
def writtenWith (hash : Hash) (tree : Terrane.Node) : List Content.Object :=
  (nodesOfWith hash tree).map (objectWith hash)

/-- The node objects written for a tree, in an order in which each can be
written after everything it names. File chunks and manifests are written by
the content store, not here. -/
def written (tree : Terrane.Node) : List Content.Object :=
  writtenWith Ident.id tree

mutual

/-- Whether a tree can be stored: every size, length, and entry count is
small enough to be written, and every identifier is 32 bytes. Every tree an
implementation can hold passes. -/
def representable : Terrane.Node → Bool
  | .file _ size content =>
    decide (size < Cbor.limit) && decide ((contentId content).bytes.length = 32)
  | .symlink target => decide (target.length ≤ maxSymlinkTarget)
  | .dir entries => decide (2 * entries.length < Cbor.limit) && representableEntries entries

/-- Whether every entry has a name short enough to write and a representable
node. -/
def representableEntries : Tree.Entries → Bool
  | [] => true
  | (name, child) :: rest =>
    decide (name.length < Cbor.limit) && representable child && representableEntries rest

end

/-- A directory's items under `hash` are its entries with each node in stored form. -/
theorem itemsOfWith_eq_map (hash : Hash) (entries : Tree.Entries) :
    itemsOfWith hash entries = entries.map fun e => (e.1, entryOfWith hash e.2) := by
  induction entries with
  | nil => rfl
  | cons e rest ih =>
    obtain ⟨name, child⟩ := e
    simp [itemsOfWith, ih]

/-- A directory's items are its entries with each node in stored form. -/
theorem itemsOf_eq_map (entries : Tree.Entries) :
    itemsOf entries = entries.map fun e => (e.1, entryOf e.2) :=
  itemsOfWith_eq_map Ident.id entries

/-- A directory's nodes under `hash` include each child's. -/
theorem mem_nodesOfEntriesWith {hash : Hash} {stored : Stored} : ∀ {entries : Tree.Entries},
    stored ∈ nodesOfEntriesWith hash entries ↔ ∃ e ∈ entries, stored ∈ nodesOfWith hash e.2 := by
  intro entries
  induction entries with
  | nil => simp [nodesOfEntriesWith]
  | cons e rest ih =>
    obtain ⟨name, child⟩ := e
    simp [nodesOfEntriesWith, ih]

/-- A directory's nodes include each child's. -/
theorem mem_nodesOfEntries {stored : Stored} : ∀ {entries : Tree.Entries},
    stored ∈ nodesOfEntries entries ↔ ∃ e ∈ entries, stored ∈ nodesOf e.2 :=
  mem_nodesOfEntriesWith

/-- Each entry of a representable directory has a short name and a
representable node. -/
theorem representableEntries_iff : ∀ {entries : Tree.Entries},
    representableEntries entries = true ↔
      ∀ e ∈ entries, e.1.length < Cbor.limit ∧ representable e.2 = true := by
  intro entries
  induction entries with
  | nil => simp [representableEntries]
  | cons e rest ih =>
    obtain ⟨name, child⟩ := e
    simp [representableEntries, ih, and_assoc]

/-- The items of a representable directory under a 32-byte `hash` are
representable, and few enough. -/
theorem itemsOfWith_representable {hash : Hash} (hLen : ∀ k b, (hash k b).bytes.length = 32)
    {entries : Tree.Entries} (ok : representable (.dir entries) = true) :
    (∀ item ∈ itemsOfWith hash entries, item.1.length < Cbor.limit ∧ item.2.Representable) ∧
      2 * (itemsOfWith hash entries).length < Cbor.limit := by
  simp only [representable, Bool.and_eq_true, decide_eq_true_eq, representableEntries_iff] at ok
  rw [itemsOfWith_eq_map]
  refine ⟨?_, by simpa using ok.1⟩
  intro item member
  obtain ⟨e, inEntries, rfl⟩ := List.mem_map.mp member
  have ⟨nameSmall, nodeOk⟩ := ok.2 e inEntries
  refine ⟨nameSmall, ?_⟩
  obtain ⟨name, child⟩ := e
  cases child with
  | file executable size content =>
    simpa [representable, entryOfWith, Entry.Representable] using nodeOk
  | symlink target => simpa [representable, entryOfWith, Entry.Representable] using nodeOk
  | dir below => exact hLen _ _

/-- The items of a representable directory are representable, and few
enough. -/
theorem itemsOf_representable {entries : Tree.Entries}
    (ok : representable (.dir entries) = true) :
    (∀ item ∈ itemsOf entries, item.1.length < Cbor.limit ∧ item.2.Representable) ∧
      2 * (itemsOf entries).length < Cbor.limit :=
  itemsOfWith_representable Ident.id_length ok

/-- Every node written under a 32-byte `hash` for one canonical, representable
directory is valid. -/
theorem levelsWith_valid_of {hash : Hash} (hLen : ∀ k b, (hash k b).bytes.length = 32)
    {entries : Tree.Entries} (canon : Tree.Canonical (.dir entries))
    (ok : representable (.dir entries) = true) :
    ∀ l ∈ levelsWith hash (itemsOfWith hash entries), ∀ stored ∈ l, layout.Valid stored := by
  have hSorted : ((itemsOfWith hash entries).map Prod.fst).Pairwise (· < ·) := by
    rw [itemsOfWith_eq_map, List.map_map]
    exact List.pairwise_map.mpr canon.sorted
  exact levelsWith_valid hLen hSorted (itemsOfWith_representable hLen ok).1
    (itemsOfWith_representable hLen ok).2

/-- Every node written for one canonical, representable directory is valid. -/
theorem levels_valid_of {entries : Tree.Entries} (canon : Tree.Canonical (.dir entries))
    (ok : representable (.dir entries) = true) :
    ∀ l ∈ levels (itemsOf entries), ∀ stored ∈ l, layout.Valid stored :=
  levelsWith_valid_of Ident.id_length canon ok

/-- An entry of a representable directory is representable. -/
theorem representable_entry {entries : Tree.Entries} (ok : representable (.dir entries) = true)
    {e : Bytes × Terrane.Node} (member : e ∈ entries) : representable e.2 = true := by
  simp only [representable, Bool.and_eq_true, decide_eq_true_eq, representableEntries_iff] at ok
  exact (ok.2 e member).2

/-- Every node in `nodesOfWith hash tree` is wire-valid whenever `hash` produces
32-byte digests and `tree` is canonical and representable. -/
theorem nodesOfWith_valid_of {hash : Hash} (hLen : ∀ k b, (hash k b).bytes.length = 32) :
    ∀ (tree : Terrane.Node), Tree.Canonical tree → representable tree = true →
      ∀ stored ∈ nodesOfWith hash tree, layout.Valid stored := by
  intro tree
  induction tree using Tree.Node.induct with
  | file => intro _ _ stored h; cases h
  | symlink => intro _ _ stored h; cases h
  | dir es ih =>
    intro canon ok stored member
    simp only [nodesOfWith, List.mem_append, mem_nodesOfEntriesWith, List.mem_flatten] at member
    rcases member with ⟨e, inEntries, inChild⟩ | ⟨l, inLevels, inLevel⟩
    · exact ih e.1 e.2 inEntries (canon.entry inEntries).2 (representable_entry ok inEntries) stored inChild
    · exact levelsWith_valid_of hLen canon ok l inLevels stored inLevel

/-- Every node in `nodesOf tree` is wire-valid when `tree` is canonical and
representable. -/
theorem nodesOf_valid_of {tree : Terrane.Node} (canon : Tree.Canonical tree)
    (ok : representable tree = true) :
    ∀ stored ∈ nodesOf tree, layout.Valid stored :=
  nodesOfWith_valid_of Ident.id_length tree canon ok

/-- The root identifier is a function of what the directory contains: two
canonical directories that map the same names to the same entries have the
same root identifier, whatever sequence of edits produced each. -/
theorem rootId_denote {a b : Tree.Entries} (canonA : Tree.Canonical (.dir a))
    (canonB : Tree.Canonical (.dir b)) (same : Tree.denote a = Tree.denote b) :
    rootId (.dir a) = rootId (.dir b) := by
  rw [Tree.canonical_unique canonA.sorted canonB.sorted same]

/-- No node written for a tree holds more than 1024 items, and each object
is a node's encoding under its identifier. -/
theorem written_bounded : ∀ (tree : Terrane.Node), ∀ o ∈ written tree,
    ∃ stored, o = object stored ∧ stored.names.length ≤ 1024 := by
  have nodes : ∀ (tree : Terrane.Node), ∀ stored ∈ nodesOf tree, stored.names.length ≤ 1024 := by
    intro tree
    induction tree using Tree.Node.induct with
    | file => intro stored member; cases member
    | symlink => intro stored member; cases member
    | dir es ih =>
      intro stored member
      simp only [nodesOf, nodesOfWith, List.mem_append, mem_nodesOfEntriesWith, List.mem_flatten] at member
      rcases member with ⟨e, inEntries, inChild⟩ | ⟨l, inLevels, inLevel⟩
      · exact ih e.1 e.2 inEntries stored inChild
      · exact levels_bounded _ l inLevels stored inLevel
  intro tree o member
  obtain ⟨stored, inNodes, rfl⟩ := List.mem_map.mp member
  exact ⟨stored, rfl, nodes tree stored inNodes⟩

/-- Every node in every Prolly level built from items with `≤ 255`-byte names
and representable entries encodes within `Pack.maxDecompressed .node`. -/
theorem levels_fit_pack_limit {items : List Item}
    (each : ∀ item ∈ items, item.1.length ≤ 255 ∧ item.2.Representable) :
    ∀ l ∈ levels items, ∀ node ∈ l, (encode node).length ≤ Pack.maxDecompressed .node := by
  have positive : 0 < profile.limit := by decide
  let good (_ : Nat) (nodes : List Stored) : Prop :=
    ∀ node ∈ nodes, (encode node).length ≤ Pack.maxDecompressed .node ∧
      ∀ n ∈ node.names, n.length ≤ 255
  have step : ∀ level nodes, good level nodes → good (level + 1) (above level nodes) := by
    intro level nodes prev node inAbove
    simp only [above, aboveWith, List.mem_map] at inAbove
    obtain ⟨group, inCut, rfl⟩ := inAbove
    have short : group.length ≤ 1024 := Prolly.cut_bounded _ _ positive group inCut
    have eachChild : ∀ c ∈ group, c.lastName.length ≤ 255 ∧ c.id.bytes.length = 32 := by
      intro c member
      obtain ⟨childNode, inNodes, rfl⟩ := List.mem_map.mp (mem_of_cut inCut member)
      exact ⟨lastName_of (P := fun n => n.length ≤ 255) (by simp) (prev childNode inNodes).2,
        Ident.id_length _ _⟩
    refine ⟨prolly_inner_fits_pack_limit short eachChild, ?_⟩
    intro n hn
    simp only [Stored.names, List.mem_map] at hn
    obtain ⟨c, inGroup, rfl⟩ := hn
    exact (eachChild c inGroup).1
  have first : good 0 (leaves items) := by
    cases items with
    | nil =>
      intro node member
      simp only [leaves, List.mem_singleton] at member
      subst member
      exact ⟨prolly_leaf_fits_pack_limit (by simp) (fun _ h => nomatch h),
        fun _ h => nomatch h⟩
    | cons head rest =>
      intro node member
      simp only [leaves, List.mem_map] at member
      obtain ⟨group, inCut, rfl⟩ := member
      have short : group.length ≤ 1024 := Prolly.cut_bounded _ _ positive group inCut
      have eachItem : ∀ item ∈ group, item.1.length ≤ 255 ∧ item.2.Representable :=
        fun item inGroup => each item (mem_of_cut inCut inGroup)
      refine ⟨prolly_leaf_fits_pack_limit short eachItem, ?_⟩
      intro n hn
      simp only [Stored.names, List.mem_map] at hn
      obtain ⟨item, inGroup, rfl⟩ := hn
      exact (eachItem item inGroup).1
  intro l member node inLevel
  obtain ⟨_, _, ok⟩ := stack_all good step _ 0 (leaves items) first l member
  exact (ok node inLevel).1

/-- Every node object written for a canonical, representable tree encodes
within `Pack.maxDecompressed .node` (16 MiB). -/
theorem nodesOf_fit_pack_limit {tree : Terrane.Node} (canon : Tree.Canonical tree)
    (ok : representable tree = true) :
    ∀ node ∈ nodesOf tree, (encode node).length ≤ Pack.maxDecompressed .node := by
  induction tree using Tree.Node.induct with
  | file => intro node h; cases h
  | symlink => intro node h; cases h
  | dir es ih =>
    intro node member
    simp only [nodesOf, nodesOfWith, List.mem_append, mem_nodesOfEntriesWith, List.mem_flatten] at member
    rcases member with ⟨e, inEntries, inChild⟩ | ⟨l, inLevels, inLevel⟩
    · exact ih e.1 e.2 inEntries (canon.entry inEntries).2 (representable_entry ok inEntries) node inChild
    · refine levels_fit_pack_limit ?_ l inLevels node inLevel
      intro item inItems
      rw [itemsOfWith_eq_map] at inItems
      obtain ⟨e, inEntries, rfl⟩ := List.mem_map.mp inItems
      have hValidName : validName e.1 = true := (canon.entry inEntries).1
      have hNameLen : e.1.length ≤ 255 := by
        simp only [validName, Bool.and_eq_true, decide_eq_true_eq] at hValidName
        exact hValidName.1.1.1.1.2
      have hRep := (itemsOf_representable ok).1 (e.1, entryOf e.2)
        (by rw [itemsOf_eq_map]; exact List.mem_map.mpr ⟨e, inEntries, rfl⟩)
      exact ⟨hNameLen, hRep.2⟩

end Terrane.Format.Node
