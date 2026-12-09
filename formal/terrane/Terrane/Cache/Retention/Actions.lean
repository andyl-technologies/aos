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

/-- An entry of the Actions cache: a version and a normalized key. -/
structure ActionsEntry where
  /-- The version hash. -/
  version : Bytes
  /-- The normalized (lowercase ASCII) key. -/
  key : Bytes
  /-- The key is already normalized. -/
  normalized : Actions.normalizeKey key = key

instance : DecidableEq ActionsEntry := fun a b =>
  if hv : a.version = b.version then
    if hk : a.key = b.key then
      isTrue (by cases a; cases b; simp only [ActionsEntry.mk.injEq]; exact ⟨hv, hk⟩)
    else isFalse fun h => hk (congrArg ActionsEntry.key h)
  else isFalse fun h => hv (congrArg ActionsEntry.version h)

/-- The entry's path in the tree. -/
def actionsPath (entry : ActionsEntry) : Path :=
  Actions.entryPath entry.version entry.key

/-- The write that forgets an entry. -/
def actionsDelete (entry : ActionsEntry) : Actions.Op :=
  .evict entry.version entry.key

/-- Whether a client sees the entry. -/
def actionsHolds (caches : Actions.Caches) (entry : ActionsEntry) : Bool :=
  (caches entry.version entry.key).isSome

/-- Every entry of the tree: the normalized keys of each top-level directory. -/
def actionsEntries (contents : Contents) (tree : Node) : List ActionsEntry :=
  (dirAt tree []).flatMap fun version =>
    (Actions.keys contents tree version.1).filterMap fun key =>
      if h : Actions.normalizeKey key = key then some ⟨version.1, key, h⟩ else none

/-- The Actions cache's deletes are free. -/
theorem actions_forgets (contents : Contents) :
    Forgets (Actions.surface contents) actionsDelete actionsHolds (fun _ => 0) where
  inv_step := fun _ _ _ _ _ => trivial
  frame := by
    intro key other seen seen' _ stepped differ
    simp only [Actions.surface, actionsDelete, Actions.step, key.normalized] at stepped
    split at stepped
    · cases stepped
      have apart : ¬ (other.version = key.version ∧ other.key = key.key) := fun same =>
        differ (by cases other; cases key; simp only [ActionsEntry.mk.injEq]; exact same)
      simp [actionsHolds, apart]
    · cases stepped
  gone := by
    intro key seen seen' _ stepped
    simp only [Actions.surface, actionsDelete, Actions.step, key.normalized] at stepped
    split at stepped
    · cases stepped
      simp [actionsHolds]
    · cases stepped
  absent := by
    intro key seen _ missing
    simp only [actionsHolds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] at missing
    exact ⟨.notFound, by simp [Actions.surface, actionsDelete, Actions.step, key.normalized, missing]⟩
  pinned := by
    intro key later seen seen' error _ refusal held
    simp only [Actions.surface, actionsDelete, Actions.step, key.normalized] at refusal
    split at refusal <;> simp_all [actionsHolds]

/-- The enumeration lists every entry a client sees. -/
theorem actions_complete (contents : Contents) {tree : Node} (canon : Canonical tree)
    (key : ActionsEntry) (held : actionsHolds (Actions.project contents tree) key = true) :
    key ∈ actionsEntries contents tree := by
  obtain ⟨version, name, norm⟩ := key
  have listed := (Actions.mem_keys canon version name).mpr held
  simp only [actionsHolds, Actions.project] at held
  split at held
  · simp only [fileAt, Actions.entryPath] at held
    cases names : Actions.keyPath (Actions.normalizeKey name) with
    | nil => exact absurd names (Actions.keyPath_ne_nil (Actions.normalizeKey name))
    | cons first rest =>
      have below := lookup_below tree [] version (first :: rest)
      simp only [List.nil_append] at below
      rw [names, below] at held
      cases top : Tree.find version (dirAt tree []) with
      | none => simp [top, bytesOf] at held
      | some versionNode =>
        refine List.mem_flatMap.mpr ⟨(version, versionNode), Tree.mem_of_find top, ?_⟩
        exact List.mem_filterMap.mpr ⟨name, listed, by simp [norm]⟩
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
  retain_twice (Actions.lawful contents) (actions_forgets contents) _ canon trivial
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
      exact absurd valid.1.1 (by decide)
    cases names : Actions.keyPath (Actions.normalizeKey key) with
    | nil => exact absurd names (Actions.keyPath_ne_nil (Actions.normalizeKey key))
    | cons first rest =>
      simp only [fileAt, Actions.entryPath, names, lookup_setEntry_below, other, false_and,
        ite_false]
  · rfl

/-! ## The retention commit -/

/-- The retention commit of an Actions cache: the removed entries and the
tree to publish as a commit without parents, or `none` if `.terrane/used` is
corrupt (failing closed so the cache is never wiped). `added` is history's
answer for each entry's written time. -/
def actionsCommit (contents : Contents) (age now : Nat) (added : Path → Option Nat) (tree : Node) :
    Option (List ActionsEntry × Node) :=
  (sideOf contents tree).map fun side =>
    let swept := actionsRetain contents age now side added tree
    (swept.1,
      squashTree contents side added ((actionsEntries contents swept.2).map actionsPath) swept.2)

/-- A corrupt `.terrane/used` aborts the Actions retention sweep. -/
theorem actions_corrupt_side_aborts_sweep (contents : Contents) (age now : Nat)
    (added : Path → Option Nat) {tree : Node} (corrupt : sideOf contents tree = none) :
    actionsCommit contents age now added tree = none := by
  simp [actionsCommit, corrupt]

/-- The stamp a gateway gives a key of a version: the written time of the
entry's path, from the tree's side file and history. Returns `none` (failing
closed) if `.terrane/used` is corrupt rather than silently falling back to an
empty side file with timestamp `0`. -/
def stampOf (contents : Contents) (tree : Node) (added : Path → Option Nat) (version : Bytes) :
    Option (Bytes → Nat) :=
  (sideOf contents tree).map fun side key => stamp side added (Actions.entryPath version key)

/-- A corrupt `.terrane/used` causes `stampOf` to fail closed with `none`. -/
theorem stampOf_corrupt_none (contents : Contents) (added : Path → Option Nat) (version : Bytes)
    {tree : Node} (corrupt : sideOf contents tree = none) :
    stampOf contents tree added version = none := by
  simp [stampOf, corrupt]

/-- The published tree shows what the swept tree shows. -/
theorem actions_commit_project {contents : Contents} {age now : Nat} {added : Path → Option Nat}
    {tree : Node} {side : Side} {removed : List ActionsEntry} {published : Node}
    (readable : sideOf contents tree = some side)
    (committed : actionsCommit contents age now added tree = some (removed, published)) :
    Actions.project contents published =
      Actions.project contents (actionsRetain contents age now side added tree).2 := by
  simp only [actionsCommit, readable, Option.map_some, Option.some.injEq, Prod.mk.injEq] at committed
  rw [← committed.2, squashTree, setSide, side_ignored_actions]

/-- The published tree is canonical. -/
theorem actions_commit_canonical {contents : Contents} {age now : Nat} {added : Path → Option Nat}
    {tree : Node} {removed : List ActionsEntry} {published : Node}
    (canon : Canonical tree)
    (committed : actionsCommit contents age now added tree = some (removed, published)) :
    Canonical published := by
  unfold actionsCommit at committed
  cases readable : sideOf contents tree with
  | none => simp [readable] at committed
  | some side =>
    simp only [readable, Option.map_some, Option.some.injEq, Prod.mk.injEq] at committed
    rw [← committed.2]
    exact setSide_canonical
      (retain_wellFormed (Actions.lawful contents) actionsDelete _ _ canon) _

/-- Every entry of the published tree is an entry of the tree before, with
the same archive. -/
theorem actions_commit_keeps {contents : Contents} {age now : Nat} {added : Path → Option Nat}
    {tree : Node} {removed : List ActionsEntry} {published : Node}
    (canon : Canonical tree)
    (committed : actionsCommit contents age now added tree = some (removed, published))
    {version key : Bytes}
    (present : (Actions.project contents published version key).isSome = true) :
    Actions.project contents published version key = Actions.project contents tree version key := by
  cases readable : sideOf contents tree with
  | none => simp [actionsCommit, readable] at committed
  | some side =>
    rw [actions_commit_project readable committed] at present ⊢
    have shrinks := sweep_invariant (Actions.lawful contents) actionsDelete
      (fun seen : Actions.Caches => ∀ v k, (seen v k).isSome = true →
        seen v k = Actions.project contents tree v k)
      (by
        intro entry seen seen' stepped keep v k there
        simp only [Actions.surface, actionsDelete, Actions.step, entry.normalized] at stepped
        split at stepped
        · cases stepped
          by_cases same : v = entry.version ∧ k = entry.key
          · simp [same] at there
          · simp only [same, ite_false] at there ⊢
            exact keep v k there
        · cases stepped)
      ((actionsEntries contents tree).filter fun entry =>
        expired age now side added (actionsPath entry))
      canon (fun _ _ _ => rfl)
    exact shrinks version key present

/-- An entry's path can be written on one line of the side file. -/
theorem cleanPath_entry {contents : Contents} {tree : Node} {version key : Bytes}
    (present : (Actions.project contents tree version key).isSome = true) :
    cleanPath (Actions.entryPath version key) = true := by
  have valid : validHash version = true := by
    simp only [Actions.project] at present
    split at present
    · next both => exact (Bool.and_eq_true _ _ ▸ (Bool.and_eq_true _ _ ▸ both).1).1
    · cases present
  refine decide_eq_true ⟨List.cons_ne_nil _ _, fun name mem => ?_⟩
  rcases List.mem_cons.mp mem with rfl | inKey
  · refine ⟨?_, fun slash => ?_, validHash_clean valid, fun nul => ?_, fun cr => ?_⟩
    · intro empty
      simp [validHash, empty] at valid
    · simp only [validHash, Bool.and_eq_true, List.all_eq_true] at valid
      exact (isHex_clean (valid.2 _ slash)).1 rfl
    · simp only [validHash, Bool.and_eq_true, List.all_eq_true] at valid
      have hHex := valid.2 _ nul
      revert hHex; decide
    · simp only [validHash, Bool.and_eq_true, List.all_eq_true] at valid
      have hHex := valid.2 _ cr
      revert hHex; decide
  · exact Actions.keyPath_clean (Actions.normalizeKey key) name inKey

/-- Every entry of the published tree has the stamp it had before. `after` is
history's answer on the new ref, where the retention commit is the first
commit and so added nothing. -/
theorem actions_commit_stamp {contents : Contents} {age now : Nat} {added : Path → Option Nat}
    {tree : Node} {side : Side} {removed : List ActionsEntry} {published : Node}
    (canon : Canonical tree) (readable : sideOf contents tree = some side)
    (addedBounded : ∀ p t, added p = some t → t < Cbor.limit)
    (committed : actionsCommit contents age now added tree = some (removed, published))
    {after : Path → Option Nat} {version key : Bytes}
    (first : after (Actions.entryPath version key) = none)
    (present : (Actions.project contents published version key).isSome = true) :
    ∃ sBefore sAfter,
      stampOf contents tree added version = some sBefore ∧
      stampOf contents published after version = some sAfter ∧
      sAfter key = sBefore key := by
  have swept : (Actions.project contents
      (actionsRetain contents age now side added tree).2 version key).isSome = true := by
    rw [← actions_commit_project readable committed]
    exact present
  have norm : Actions.normalizeKey key = key := by
    simp only [Actions.project] at swept
    split at swept
    · next h =>
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      exact h.2
    · cases swept
  have canonSwept : Canonical (actionsRetain contents age now side added tree).2 :=
    retain_wellFormed (Actions.lawful contents) actionsDelete _ _ canon
  have listed := actions_complete contents canonSwept ⟨version, key, norm⟩ swept
  have sideBounded : ∀ row ∈ side, row.time < Cbor.limit :=
    fun row hr => (sideOf_clean readable row hr).2.2
  have hStampLt : stamp side added (Actions.entryPath version key) < Cbor.limit := by
    unfold stamp
    cases hA : added (Actions.entryPath version key) with
    | some t => exact addedBounded _ t hA
    | none =>
      have hTime : ∀ (s : Side), (∀ r ∈ s, r.time < Cbor.limit) →
          timeOf true s (Actions.entryPath version key) < Cbor.limit := by
        intro s
        induction s with
        | nil => intro _; simp only [timeOf]; decide
        | cons r rs ih =>
          intro hB
          simp only [timeOf]
          split
          · exact Nat.max_lt.mpr ⟨hB r List.mem_cons_self, ih fun x hx => hB x (List.mem_cons_of_mem _ hx)⟩
          · exact ih fun x hx => hB x (List.mem_cons_of_mem _ hx)
      exact hTime side sideBounded
  have survives : Actions.entryPath version key ∈
      ((actionsEntries contents
        (actionsRetain contents age now side added tree).2).map
          actionsPath).filter (fun p => cleanPath p && decide (stamp side added p < Cbor.limit)) :=
    List.mem_filter.mpr ⟨List.mem_map.mpr ⟨⟨version, key, norm⟩, listed, rfl⟩,
      by simp [cleanPath_entry swept, hStampLt]⟩
  simp only [actionsCommit, readable, Option.map_some, Option.some.injEq,
    Prod.mk.injEq] at committed
  rw [← committed.2]
  refine ⟨fun k => stamp side added (Actions.entryPath version k),
    fun k => stamp (squash side added (((actionsEntries contents
      (actionsRetain contents age now side added tree).2).map actionsPath).filter
        (fun p => cleanPath p && decide (stamp side added p < Cbor.limit))))
      after (Actions.entryPath version k),
    by simp [stampOf, readable],
    by simp [stampOf, sideOf_squashTree _ _ _ _ _ sideBounded], ?_⟩
  exact squash_stamp side added survives first

/-- A lookup is not disturbed by a retention commit. If it answered with an
entry that was not expired, it gives the same key and archive on the
published tree, with stamps read from the published side file. -/
theorem actions_commit_lookup {contents : Contents} {age now : Nat} {added : Path → Option Nat}
    {tree : Node} {side : Side} {removed : List ActionsEntry} {published : Node}
    (canon : Canonical tree) (readable : sideOf contents tree = some side)
    (addedBounded : ∀ p t, added p = some t → t < Cbor.limit)
    (committed : actionsCommit contents age now added tree = some (removed, published))
    {after : Path → Option Nat} {version : Bytes}
    (first : ∀ key, after (Actions.entryPath version key) = none)
    {sBefore : Bytes → Nat}
    (hBefore : stampOf contents tree added version = some sBefore)
    {key found archive : Bytes} {restoreKeys : List Bytes}
    (hit : Actions.lookup contents tree sBefore version key restoreKeys = some (found, archive))
    (young : expired age now side added (Actions.entryPath version found) = false) :
    ∃ sAfter,
      stampOf contents published after version = some sAfter ∧
      Actions.lookup contents published sAfter version key restoreKeys = some (found, archive) := by
  have sideBounded : ∀ row ∈ side, row.time < Cbor.limit :=
    fun row hr => (sideOf_clean readable row hr).2.2
  have hPub : ∃ sAfter, stampOf contents published after version = some sAfter ∧
      ∀ other, (Actions.project contents published version other).isSome = true →
        sAfter other = sBefore other := by
    simp only [stampOf, readable, Option.map_some, Option.some.injEq] at hBefore
    subst hBefore
    simp only [actionsCommit, readable, Option.map_some, Option.some.injEq,
      Prod.mk.injEq] at committed
    refine ⟨fun k => stamp (squash side added (((actionsEntries contents
        (actionsRetain contents age now side added tree).2).map actionsPath).filter
          (fun p => cleanPath p && decide (stamp side added p < Cbor.limit))))
        after (Actions.entryPath version k), ?_, fun other present => ?_⟩
    · rw [← committed.2]
      simp [stampOf, sideOf_squashTree _ _ _ _ _ sideBounded]
    · have hComm' : actionsCommit contents age now added tree = some (removed, published) := by
        simp [actionsCommit, readable, committed.1, committed.2]
      obtain ⟨sB, sA, hsB, hsA, hEq⟩ :=
        actions_commit_stamp canon readable addedBounded hComm' (first other) present
      simp only [stampOf, readable, Option.map_some, Option.some.injEq] at hsB
      rw [← committed.2] at hsA
      simp only [stampOf, sideOf_squashTree _ _ _ _ _ sideBounded,
        Option.map_some, Option.some.injEq] at hsA
      rw [hsA, hsB]
      exact hEq
  obtain ⟨sAfter, hsAfter, hSameStamp⟩ := hPub
  refine ⟨sAfter, hsAfter, ?_⟩
  refine Actions.lookup_survives canon (actions_commit_canonical canon committed)
    (fun other present => actions_commit_keeps canon committed present)
    hSameStamp hit ?_
  have before : (Actions.project contents tree version found).isSome = true := by
    simp only [Actions.lookup, Option.bind_eq_some_iff, Option.map_eq_some_iff,
      Prod.mk.injEq] at hit
    obtain ⟨matched, _, stored, present, rfl, _⟩ := hit
    simp [present]
  have norm : Actions.normalizeKey found = found := by
    simp only [Actions.project] at before
    split at before
    · next h =>
      simp only [Bool.and_eq_true, decide_eq_true_eq] at h
      exact h.2
    · cases before
  rw [actions_commit_project readable committed]
  have kept := retain_keeps (Actions.lawful contents) (actions_forgets contents)
    (fun entry : ActionsEntry => expired age now side added (actionsPath entry))
    (actionsEntries contents tree) canon trivial (key := ⟨version, found, norm⟩) young
  exact kept.trans before

/-- An entry committed after a carried entry's time is preferred to it. Both
stamps are in one order: `fresh` was added by a commit at `time`, and `old`
has only its carried time. -/
theorem newer_beats_carried (contents : Contents) (tree : Node) {side : Side}
    (readable : sideOf contents tree = some side) {added : Path → Option Nat}
    {version fresh old : Bytes} {time : Nat} {s : Bytes → Nat}
    (hs : stampOf contents tree added version = some s)
    (new : added (Actions.entryPath version fresh) = some time)
    (carried : added (Actions.entryPath version old) = none)
    (later : timeOf true side (Actions.entryPath version old) < time) :
    Actions.beats s fresh old = true := by
  simp only [stampOf, readable, Option.map_some, Option.some.injEq] at hs
  subst hs
  simp [Actions.beats, stamp, new, carried, later]

end Terrane.Cache.Retention
