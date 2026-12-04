import Terrane.Cache.Retention
import Terrane.Cache.Retention.Side
import Terrane.Cache.Actions

/-!
# Retention of the GitHub Actions cache

The entries of an Actions cache are its `(version, key)` pairs. Each is
forgotten freely with `Op.evict`.

`actionsCommit` is the whole job: read the side file, sweep the expired
entries, and publish the swept tree with the survivors' times in the side
file, as a commit without parents.

## Lookup across a retention commit

A lookup orders candidates by stamp, and an entry's stamp before the
retention commit came from history that the commit discards. `stampOf` is
the stamp a gateway gives a key: `Side.stamp` of the entry's path, from the
tree's side file and history. The retention commit writes each survivor's
stamp into the side file, where the gateway finds it afterwards.

So a lookup that hit before the commit, and whose entry was not expired,
returns the same key and archive after it (`actions_commit_lookup`). The
other candidates it was preferred to are either gone or have the stamps they
had. An entry saved after the retention commit has its own commit's time as
its stamp, never a carried one (`Side.stamp_added`); it wins against a
carried entry exactly when that time is later, by the same order `beats`.

## Theorems

* `actions_forgets`, `actions_complete`: the cache meets the conditions of
  `Terrane.Cache.Retention`, and the enumeration lists every entry.
* `actions_retain_twice`: a second sweep removes nothing.
* `side_ignored_actions`: the side file is nothing a cache client sees.
* `actions_commit_canonical`, `actions_commit_project`: the published tree
  is canonical and shows what the swept tree shows.
* `actions_commit_keeps`: every entry of the published tree is an entry of
  the tree before, with the same archive.
* `actions_commit_stamp`: every entry of the published tree has the stamp it
  had before.
* `actions_commit_lookup`: a lookup whose answer was not expired has the
  same answer after the retention commit.
* `newer_beats_carried`: an entry committed later than a carried entry's
  time is preferred to it.
-/

namespace Terrane.Cache.Retention

open Terrane.Tree (Canonical)

/-- An entry of the Actions cache: a version and a key. -/
abbrev ActionsEntry := Bytes × Bytes

/-- The entry's path in the tree. -/
def actionsPath (entry : ActionsEntry) : Path :=
  Actions.entryPath entry.1 entry.2

/-- The write that forgets an entry. -/
def actionsDelete (entry : ActionsEntry) : Actions.Op :=
  .evict entry.1 entry.2

/-- Whether a client sees the entry. -/
def actionsHolds (caches : Actions.Caches) (entry : ActionsEntry) : Bool :=
  (caches entry.1 entry.2).isSome

/-- Every entry of the tree: the keys of each top-level directory. -/
def actionsEntries (contents : Contents) (tree : Node) : List ActionsEntry :=
  (dirAt tree []).flatMap fun version =>
    (Actions.keys contents tree version.1).map fun key => (version.1, key)

/-- The Actions cache's deletes are free. -/
theorem actions_forgets (contents : Contents) :
    Forgets (Actions.surface contents) actionsDelete actionsHolds (fun _ => 0) where
  frame := by
    intro key other seen seen' stepped differ
    simp only [Actions.surface, actionsDelete, Actions.step] at stepped
    split at stepped
    · cases stepped
      have apart : ¬ (other.1 = key.1 ∧ other.2 = key.2) := fun same =>
        differ (Prod.ext same.1 same.2)
      simp [actionsHolds, apart]
    · cases stepped
  gone := by
    intro key seen seen' stepped
    simp only [Actions.surface, actionsDelete, Actions.step] at stepped
    split at stepped
    · cases stepped
      simp [actionsHolds]
    · cases stepped
  absent := by
    intro key seen missing
    simp only [actionsHolds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] at missing
    exact ⟨.notFound, by simp [Actions.surface, actionsDelete, Actions.step, missing]⟩
  pinned := by
    intro key later seen seen' error refusal held
    simp only [Actions.surface, actionsDelete, Actions.step] at refusal
    split at refusal <;> simp_all [actionsHolds]

/-- The enumeration lists every entry a client sees. -/
theorem actions_complete (contents : Contents) {tree : Node} (canon : Canonical tree)
    (key : ActionsEntry) (held : actionsHolds (Actions.project contents tree) key = true) :
    key ∈ actionsEntries contents tree := by
  obtain ⟨version, name⟩ := key
  have listed := (Actions.mem_keys canon version name).mpr held
  simp only [actionsHolds, Actions.project] at held
  split at held
  · simp only [fileAt, Actions.entryPath] at held
    cases names : Actions.keyPath name with
    | nil => exact absurd names (Actions.keyPath_ne_nil name)
    | cons first rest =>
      have below := lookup_below tree [] version (first :: rest)
      simp only [List.nil_append] at below
      rw [names, below] at held
      cases top : Tree.find version (dirAt tree []) with
      | none => simp [top, bytesOf] at held
      | some versionNode =>
        exact List.mem_flatMap.mpr ⟨(version, versionNode), Tree.mem_of_find top,
          List.mem_map.mpr ⟨name, listed, rfl⟩⟩
  · cases held

/-- The sweep of an Actions cache: the removed entries and the swept tree. -/
def actionsRetain (contents : Contents) (age now : Nat) (side : Side) (added : Path → Option Nat)
    (tree : Node) : List ActionsEntry × Node :=
  retain (Actions.apply contents) actionsDelete
    (fun key => expired age now side added (actionsPath key)) (actionsEntries contents tree) tree

/-- A second sweep of an Actions cache removes nothing. -/
theorem actions_retain_twice (contents : Contents) (age now : Nat) (side : Side)
    (added : Path → Option Nat) {tree : Node} (canon : Canonical tree) :
    actionsRetain contents age now side added
        (actionsRetain contents age now side added tree).2 =
      ([], (actionsRetain contents age now side added tree).2) :=
  retain_twice (Actions.lawful contents) (actions_forgets contents) _ canon
    (List.pairwise_of_forall fun _ _ => Nat.le_refl 0)
    (fun key held => actions_complete contents canon key held) _

/-- Nothing under `.terrane` is part of what a cache client sees: `.terrane`
is not a version. -/
theorem side_ignored_actions (contents : Contents) (tree : Node) (name : Bytes) (node : Node) :
    Actions.project contents (setEntry tree sideDir name node) = Actions.project contents tree := by
  funext version key
  simp only [Actions.project]
  split
  · next valid =>
    have other : version ≠ sideDir := by
      rintro rfl
      simp only [Bool.and_eq_true] at valid
      exact absurd valid.1 (by decide)
    cases names : Actions.keyPath key with
    | nil => exact absurd names (Actions.keyPath_ne_nil key)
    | cons first rest =>
      simp only [fileAt, Actions.entryPath, names, lookup_setEntry_below, other, false_and,
        ite_false]
  · rfl

/-! ## The retention commit -/

/-- The retention commit of an Actions cache: the removed entries and the
tree to publish as a commit without parents. `added` is history's answer for
each entry's written time. -/
def actionsCommit (contents : Contents) (age now : Nat) (added : Path → Option Nat) (tree : Node) :
    List ActionsEntry × Node :=
  let side := sideOf contents tree
  let swept := actionsRetain contents age now side added tree
  (swept.1,
    squashTree contents side added ((actionsEntries contents swept.2).map actionsPath) swept.2)

/-- The stamp a gateway gives a key of a version: the written time of the
entry's path, from the tree's side file and history. This is the `stamp`
that `Actions.lookup` takes. -/
def stampOf (contents : Contents) (tree : Node) (added : Path → Option Nat) (version : Bytes) :
    Bytes → Nat :=
  fun key => stamp (sideOf contents tree) added (Actions.entryPath version key)

/-- The published tree shows what the swept tree shows. -/
theorem actions_commit_project (contents : Contents) (age now : Nat) (added : Path → Option Nat)
    (tree : Node) :
    Actions.project contents (actionsCommit contents age now added tree).2 =
      Actions.project contents
        (actionsRetain contents age now (sideOf contents tree) added tree).2 := by
  simp only [actionsCommit, squashTree, setSide, side_ignored_actions]

/-- The published tree is canonical. -/
theorem actions_commit_canonical (contents : Contents) (age now : Nat) (added : Path → Option Nat)
    {tree : Node} (canon : Canonical tree) :
    Canonical (actionsCommit contents age now added tree).2 :=
  setSide_canonical
    (retain_wellFormed (Actions.lawful contents) actionsDelete _ _ canon) _

/-- Every entry of the published tree is an entry of the tree before, with
the same archive. -/
theorem actions_commit_keeps (contents : Contents) (age now : Nat) (added : Path → Option Nat)
    {tree : Node} (canon : Canonical tree) {version key : Bytes}
    (present : (Actions.project contents (actionsCommit contents age now added tree).2 version
      key).isSome = true) :
    Actions.project contents (actionsCommit contents age now added tree).2 version key =
      Actions.project contents tree version key := by
  rw [actions_commit_project] at present ⊢
  have shrinks := sweep_invariant (Actions.lawful contents) actionsDelete
    (fun seen : Actions.Caches => ∀ v k, (seen v k).isSome = true →
      seen v k = Actions.project contents tree v k)
    (by
      intro entry seen seen' stepped keep v k there
      simp only [Actions.surface, actionsDelete, Actions.step] at stepped
      split at stepped
      · cases stepped
        by_cases same : v = entry.1 ∧ k = entry.2
        · simp [same] at there
        · simp only [same, ite_false] at there ⊢
          exact keep v k there
      · cases stepped)
    ((actionsEntries contents tree).filter fun entry =>
      expired age now (sideOf contents tree) added (actionsPath entry))
    canon (fun _ _ _ => rfl)
  exact shrinks version key present

/-- An entry's path can be written on one line of the side file. -/
theorem cleanPath_entry {contents : Contents} {tree : Node} {version key : Bytes}
    (present : (Actions.project contents tree version key).isSome = true) :
    cleanPath (Actions.entryPath version key) = true := by
  have valid : validHash version = true := by
    simp only [Actions.project] at present
    split at present
    · next both => exact (Bool.and_eq_true _ _ ▸ both).1
    · cases present
  refine decide_eq_true ⟨List.cons_ne_nil _ _, fun name mem => ?_⟩
  rcases List.mem_cons.mp mem with rfl | inKey
  · refine ⟨fun slash => ?_, validHash_clean valid⟩
    simp only [validHash, Bool.and_eq_true, List.all_eq_true] at valid
    exact (isHex_clean (valid.2 _ slash)).1 rfl
  · exact Actions.keyPath_clean key name inKey

/-- Every entry of the published tree has the stamp it had before. `after` is
history's answer on the new ref, where the retention commit is the first
commit and so added nothing. -/
theorem actions_commit_stamp (contents : Contents) (age now : Nat) (added : Path → Option Nat)
    {tree : Node} (canon : Canonical tree) {after : Path → Option Nat} {version key : Bytes}
    (first : after (Actions.entryPath version key) = none)
    (present : (Actions.project contents (actionsCommit contents age now added tree).2 version
      key).isSome = true) :
    stampOf contents (actionsCommit contents age now added tree).2 after version key =
      stampOf contents tree added version key := by
  have swept : (Actions.project contents
      (actionsRetain contents age now (sideOf contents tree) added tree).2 version key).isSome =
        true := by
    rw [← actions_commit_project]
    exact present
  have canonSwept : Canonical (actionsRetain contents age now (sideOf contents tree) added tree).2 :=
    retain_wellFormed (Actions.lawful contents) actionsDelete _ _ canon
  have listed := actions_complete contents canonSwept (version, key) swept
  have survives : Actions.entryPath version key ∈
      ((actionsEntries contents
        (actionsRetain contents age now (sideOf contents tree) added tree).2).map
          actionsPath).filter cleanPath :=
    List.mem_filter.mpr ⟨List.mem_map.mpr ⟨(version, key), listed, rfl⟩, cleanPath_entry swept⟩
  simp only [stampOf, actionsCommit, sideOf_squashTree]
  exact squash_stamp _ added survives first

/-- A lookup is not disturbed by a retention commit. If it answered with an
entry that was not expired, it gives the same key and archive on the
published tree, with stamps read from the published side file. -/
theorem actions_commit_lookup (contents : Contents) (age now : Nat) (added : Path → Option Nat)
    {tree : Node} (canon : Canonical tree) {after : Path → Option Nat} {version : Bytes}
    (first : ∀ key, after (Actions.entryPath version key) = none)
    {key found archive : Bytes} {restoreKeys : List Bytes}
    (hit : Actions.lookup contents tree (stampOf contents tree added version) version key
      restoreKeys = some (found, archive))
    (young : expired age now (sideOf contents tree) added (Actions.entryPath version found) =
      false) :
    Actions.lookup contents (actionsCommit contents age now added tree).2
        (stampOf contents (actionsCommit contents age now added tree).2 after version) version key
        restoreKeys =
      some (found, archive) := by
  refine Actions.lookup_survives canon (actions_commit_canonical contents age now added canon)
    (fun other present => actions_commit_keeps contents age now added canon present)
    (fun other present => actions_commit_stamp contents age now added canon (first other) present)
    hit ?_
  have before : (Actions.project contents tree version found).isSome = true := by
    simp only [Actions.lookup, Option.bind_eq_some_iff, Option.map_eq_some_iff,
      Prod.mk.injEq] at hit
    obtain ⟨matched, _, stored, present, rfl, _⟩ := hit
    simp [present]
  rw [actions_commit_project]
  have kept := retain_keeps (Actions.lawful contents) (actions_forgets contents)
    (fun entry : ActionsEntry => expired age now (sideOf contents tree) added (actionsPath entry))
    (actionsEntries contents tree) canon (key := (version, found)) young
  exact kept.trans before

/-- An entry committed after a carried entry's time is preferred to it. Both
stamps are in one order: `fresh` was added by a commit at `time`, and `old`
has only its carried time. -/
theorem newer_beats_carried (contents : Contents) (tree : Node) {added : Path → Option Nat}
    {version fresh old : Bytes} {time : Nat}
    (new : added (Actions.entryPath version fresh) = some time)
    (carried : added (Actions.entryPath version old) = none)
    (later : timeOf true (sideOf contents tree) (Actions.entryPath version old) < time) :
    Actions.beats (stampOf contents tree added version) fresh old = true := by
  simp [Actions.beats, stampOf, stamp, new, carried, later]

end Terrane.Cache.Retention
