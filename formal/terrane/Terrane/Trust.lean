import Terrane.Base

/-!
# Trust selectors

A branch that many principals write to holds entries of mixed origin. A
trust selector lets a reader mount or check out the same commit and see only
the entries whose origin it accepts, without a second branch and without
copying anything. An entry that fails the selector is presented as absent:
it is not listed, a lookup of its name finds nothing, and no error names it.

Origin comes from the commit graph, never from the tree. Trees hold no
provenance. For each entry, blame gives its provenance (`Origin`): both its
introducing commit (the commit that first gave the entry its present value on
the walked path) and `carriedBy`, every merge commit that carried that value
across a parent disagreement towards the head (whether taking the value through
a second-or-later parent or keeping the first parent's value when a later
parent differed in value or blame provenance). Checking `carriedBy` is
essential: without it, an untrusted merge commit `U` with `parents = [T2, T1]`
or `[T1, T2]` (or an agreeing-parents revert-merge `[T1, U_rev]`) could
resurrect a deleted or patched file from an older trusted commit `T1` past `T2`
and pass a selector that checked only `introduced`
(`untrusted_rollback_rejected`, `History.blame_cut_set`).

For each commit the graph gives its signer key and its parents. A fold is a
commit with two or more parents; the first parent is the branch that was
folded into, and each later parent is work that was folded in. The
first-parent line of a commit is the commit, its first parent, that commit's
first parent, and so on: the successive heads of the branch.

There are three selectors.

* `any`: every entry passes.
* `introducedBy keys`: the entry's introducing commit AND every carrying merge
  in `carriedBy` are signed by one of the keys. This asks who wrote and
  carried it.
* `acceptedBy keys baseline`: the entry's introducing commit was folded in by
  one of the keys or committed by one of the keys directly on the baseline,
  AND every carrying merge `m ∈ carriedBy` was itself either signed by one of
  the keys or folded in by one of the keys. This asks who vouched for both
  the introduction and every merge that carried it forward.

Folded in means: some commit in the view's history, signed by one of the
keys, has the commit as one of its second-or-later parents or as an ancestor
of one. A fold accepts the whole history of the branch it folds in, including
the commit that branch was forked from and everything before it. That is
intended: the fork point was already on the target, and whoever signs a fold
signs for the tree it produces, all of which the folded branch carried.

Committed directly on the baseline means: the selector names a ref, the
introducing commit is on the first-parent line of that ref's head, and it is
signed by one of the keys. Without this, the ordinary commits a trusted key
makes on the main branch would be hidden, because no fold lies over them. A
commit that is on the baseline only because an untrusted branch was folded
through a later parent is not on the first-parent line, and a commit on the
line signed by another key does not pass; each needs a fold of its own. A
selector with no baseline counts folds only, which suits a branch that
receives all of its content through folds.

The selector applies to every entry by path; `Terrane.Trust.View` gives the
rule for directories, the filtered tree, and commit-signature verification.

The definitions are generic in the commit identifier and the key. `Admits`
is the specification; `admits` is the same test over a finite list of commits
with a bounded walk, which is what an implementation runs. `resolve` gives
the head commit of a ref and comes from the ref store.

An implementer must: compute the selector per entry from its full blame
provenance (`introduced` and `carriedBy`); never discard `carriedBy`; never
let one entry's result depend on another entry; treat a failing entry exactly
like a missing one in listings, lookups, and errors.

Theorems:

* `reaches_iff`, `onFirstLine_iff`, `admits_iff`: the bounded tests agree
  with the specification on a finite acyclic history.
* `acceptedBy_iff`: an entry passes `acceptedBy` exactly when its introducing
  commit was folded in or committed directly on the baseline and every
  carrying merge was signed or folded in by a trusted key.
* `acceptedBy_no_baseline`: without a baseline only folds count for the
  introducing commit.
* `admits_any`, `view_any`: `any` filters nothing.
* `admits_narrow`, `view_narrow`: a smaller key set only removes entries.
* `view_local`: an entry's presence depends only on its own value and its
  own provenance.
* `view_absent`: a failing entry is answered exactly like a missing one.
* `mem_viewItems`: a listing holds exactly the passing entries.
* `unfolded_invisible`: work that no key in the set has signed or folded in
  is invisible under `acceptedBy`.
* `folded_visible`: once a commit signed by a key in the set folds the work
  in, the entry is visible from that commit.
* `baseline_visible`: a trusted key's own commit on the baseline is visible.
* `untrusted_rollback_rejected`: an untrusted merge carrying an entry from an
  older trusted commit `T1` past `T2` is rejected by both `introducedBy` and
  `acceptedBy`.
* `Selector.Admits.stable`: an entry visible from a commit is visible from
  every descendant of it.
-/

namespace Terrane.Trust

/-- The commit graph as trust reads it. -/
structure History (Commit Key : Type) where
  /-- The key that signed a commit. -/
  signer : Commit → Key
  /-- A commit's parents in order. The first is the branch the commit was
  made on; each later one is work folded in. -/
  parents : Commit → List Commit

/-- The provenance of an entry as blame reports it: the commit that
introduced the entry's value, together with every merge commit that carried
that value across a parent disagreement towards the head (either through a
second-or-later parent, or keeping the first parent's value when a later parent
differed in value or blame provenance). -/
structure Origin (Commit : Type) where
  /-- The commit that introduced the value. -/
  introduced : Commit
  /-- The merge commits that carried the value across a parent disagreement
  towards the head, newest first. -/
  carriedBy : List Commit
  deriving DecidableEq, Repr

/-- Provenance of an entry with no carrying merges. -/
def Origin.direct {Commit : Type} (c : Commit) : Origin Commit :=
  ⟨c, []⟩

variable {Commit Key : Type}

/-- `Reaches h c a`: commit `a` is `c` or an ancestor of `c`. -/
inductive Reaches (h : History Commit Key) : Commit → Commit → Prop where
  /-- A commit reaches itself. -/
  | self (c : Commit) : Reaches h c c
  /-- A commit reaches whatever one of its parents reaches. -/
  | step {c p a : Commit} : p ∈ h.parents c → Reaches h p a → Reaches h c a

/-- Reaching is transitive. -/
theorem Reaches.trans {h : History Commit Key} {a b c : Commit} (first : Reaches h a b)
    (second : Reaches h b c) : Reaches h a c := by
  induction first with
  | self => exact second
  | step parent _ ih => exact .step parent (ih second)

/-- In an acyclic history, an ancestor has rank at most its descendant's. -/
theorem Reaches.rank_le {h : History Commit Key} {rank : Commit → Nat}
    (acyclic : ∀ c p, p ∈ h.parents c → rank p < rank c) {a b : Commit}
    (reach : Reaches h a b) : rank b ≤ rank a := by
  induction reach with
  | self => exact Nat.le_refl _
  | step parent _ ih =>
    have lower := acyclic _ _ parent
    omega

/-- A condition on the origin of an entry. -/
inductive Selector (Key : Type) where
  /-- Every entry passes. -/
  | any
  /-- The introducing commit and every carrying merge are signed by one of
  the keys. -/
  | introducedBy (keys : List Key)
  /-- A commit signed by one of the keys folded the introducing commit in (or
  one of the keys signed it directly on the first-parent line of `baseline`),
  and every carrying merge was itself signed by one of the keys or folded in
  by one of the keys. With no baseline only folds count for introduction. -/
  | acceptedBy (keys : List Key) (baseline : Option Path)
  deriving Repr

/-- `Folded h head keys holds c`: in the history of `head`, some commit signed by
one of `keys` whose own tree actually holds the entry (`holds fold = true`) has
`c` as one of its second-or-later parents or as an ancestor of one. Requiring
`holds fold = true` prevents a trusted fold of a cleaned-up branch from vouching
for entries that were deleted or reverted before the fold. -/
def Folded (h : History Commit Key) (head : Commit) (keys : List Key)
    (holds : Commit → Bool) (c : Commit) : Prop :=
  ∃ fold, Reaches h head fold ∧ h.signer fold ∈ keys ∧ holds fold = true ∧
    ∃ side, side ∈ (h.parents fold).drop 1 ∧ Reaches h side c

/-- `FirstLine h b c`: commit `c` is on the first-parent line of `b`. It is
`b`, or the first parent of a commit on the line. -/
inductive FirstLine (h : History Commit Key) : Commit → Commit → Prop where
  /-- A commit is on its own line. -/
  | self (c : Commit) : FirstLine h c c
  /-- The line continues through the first parent. -/
  | step {b p c : Commit} : (h.parents b).head? = some p → FirstLine h p c → FirstLine h b c

/-- `Direct h resolve keys baseline c`: the baseline ref has a head, `c` is
on that head's first-parent line, and one of `keys` signed `c`. -/
def Direct (h : History Commit Key) (resolve : Path → Option Commit) (keys : List Key)
    (baseline : Option Path) (c : Commit) : Prop :=
  ∃ b, baseline.bind resolve = some b ∧ FirstLine h b c ∧ h.signer c ∈ keys

/-- Whether a single introducing commit `c` is accepted by `keys` (with
optional `baseline`) in a view at `head` for an entry held by commits matching
`holds`: either folded in by `keys` at a fold commit that holds the entry, or
signed directly by `keys` on `baseline`'s first-parent line. -/
def Accepted (h : History Commit Key) (resolve : Path → Option Commit) (head : Commit)
    (keys : List Key) (baseline : Option Path) (holds : Commit → Bool) (c : Commit) : Prop :=
  Folded h head keys holds c ∨ Direct h resolve keys baseline c

/-- Whether a carrying merge commit `m` is accepted by `keys` in a view at
`head` for an entry held by commits matching `holds`: either a trusted key
folded `m` in at a fold commit that holds the entry, or a trusted key signed
`m` itself (for example, when `m` is the trusted fold commit). -/
def CarriedAccepted (h : History Commit Key) (head : Commit) (keys : List Key)
    (holds : Commit → Bool) (m : Commit) : Prop :=
  Folded h head keys holds m ∨ h.signer m ∈ keys

/-- Whether an entry with provenance `origin` (both its introducing commit
and every merge commit that carried it across a parent disagreement) passes the
selector in a view whose head is `head`, where `holds fold` reports whether
`fold`'s tree holds this entry's `(path, value)`. `resolve` gives the head
commit of each ref. -/
def Selector.Admits (h : History Commit Key) (resolve : Path → Option Commit) (head : Commit)
    (holds : Commit → Bool) : Selector Key → Origin Commit → Prop
  | .any, _ => True
  | .introducedBy keys, origin =>
    h.signer origin.introduced ∈ keys ∧ ∀ m ∈ origin.carriedBy, h.signer m ∈ keys
  | .acceptedBy keys baseline, origin =>
    Accepted h resolve head keys baseline holds origin.introduced ∧
      ∀ m ∈ origin.carriedBy, CarriedAccepted h head keys holds m

/-! ## The executable test -/

section Executable

variable [DecidableEq Commit]

/-- Whether `a` is `c` or an ancestor of `c`, walking at most `fuel`
generations. -/
def reaches (h : History Commit Key) : Nat → Commit → Commit → Bool
  | 0, c, a => decide (c = a)
  | fuel + 1, c, a => decide (c = a) || (h.parents c).any fun p => reaches h fuel p a

/-- Whether `c` is on the first-parent line of `b`, walking at most `fuel`
generations. -/
def onFirstLine (h : History Commit Key) : Nat → Commit → Commit → Bool
  | 0, b, c => decide (b = c)
  | fuel + 1, b, c =>
    decide (b = c) ||
      match (h.parents b).head? with
      | some p => onFirstLine h fuel p c
      | none => false

/-- Bounded check for `Folded`. -/
def folded [DecidableEq Key] (h : History Commit Key) (fuel : Nat) (commits : List Commit)
    (head : Commit) (keys : List Key) (holds : Commit → Bool) (c : Commit) : Bool :=
  commits.any fun fold =>
    reaches h fuel head fold && decide (h.signer fold ∈ keys) && holds fold &&
      ((h.parents fold).drop 1).any fun side => reaches h fuel side c

/-- Bounded check for `Direct`. -/
def direct [DecidableEq Key] (h : History Commit Key) (fuel : Nat)
    (resolve : Path → Option Commit) (keys : List Key) (baseline : Option Path)
    (c : Commit) : Bool :=
  match baseline.bind resolve with
  | some b => onFirstLine h fuel b c && decide (h.signer c ∈ keys)
  | none => false

/-- The selector test an implementation runs on an entry's provenance
`origin` (`introduced` and `carriedBy`) and tree-presence predicate `holds`.
`commits` lists the commits of the view's history and `fuel` bounds the length
of a parent chain. -/
def Selector.admits [DecidableEq Key] (h : History Commit Key) (fuel : Nat) (commits : List Commit)
    (resolve : Path → Option Commit) (head : Commit) (holds : Commit → Bool) :
    Selector Key → Origin Commit → Bool
  | .any, _ => true
  | .introducedBy keys, origin =>
    decide (h.signer origin.introduced ∈ keys) &&
      origin.carriedBy.all fun m => decide (h.signer m ∈ keys)
  | .acceptedBy keys baseline, origin =>
    (folded h fuel commits head keys holds origin.introduced ||
      direct h fuel resolve keys baseline origin.introduced) &&
      origin.carriedBy.all fun m =>
        folded h fuel commits head keys holds m || decide (h.signer m ∈ keys)

/-- The bounded walk finds exactly the ancestors. `rank` witnesses that the
graph has no cycle; a commit's generation number will do. -/
theorem reaches_iff {h : History Commit Key} (rank : Commit → Nat)
    (acyclic : ∀ c p, p ∈ h.parents c → rank p < rank c) {fuel : Nat} {c a : Commit}
    (enough : rank c ≤ fuel) : reaches h fuel c a = true ↔ Reaches h c a := by
  induction fuel generalizing c with
  | zero =>
    simp only [reaches, decide_eq_true_eq]
    constructor
    · rintro rfl
      exact .self _
    · intro reach
      cases reach with
      | self => rfl
      | step parent _ => have := acyclic _ _ parent; omega
  | succ fuel ih =>
    simp only [reaches, Bool.or_eq_true, decide_eq_true_eq, List.any_eq_true]
    constructor
    · rintro (rfl | ⟨p, parent, found⟩)
      · exact .self _
      · have := acyclic _ _ parent
        exact .step parent ((ih (by omega)).mp found)
    · intro reach
      cases reach with
      | self => exact .inl rfl
      | step parent rest =>
        have := acyclic _ _ parent
        exact .inr ⟨_, parent, (ih (by omega)).mpr rest⟩

/-- The bounded walk finds exactly the first-parent line. -/
theorem onFirstLine_iff {h : History Commit Key} (rank : Commit → Nat)
    (acyclic : ∀ c p, p ∈ h.parents c → rank p < rank c) {fuel : Nat} {b c : Commit}
    (enough : rank b ≤ fuel) : onFirstLine h fuel b c = true ↔ FirstLine h b c := by
  have isParent : ∀ {b p : Commit}, (h.parents b).head? = some p → p ∈ h.parents b := by
    intro b p first
    cases parents : h.parents b with
    | nil => simp [parents] at first
    | cons q rest => simp_all
  induction fuel generalizing b with
  | zero =>
    simp only [onFirstLine, decide_eq_true_eq]
    constructor
    · rintro rfl
      exact .self _
    · intro line
      cases line with
      | self => rfl
      | step first _ => have := acyclic _ _ (isParent first); omega
  | succ fuel ih =>
    simp only [onFirstLine, Bool.or_eq_true, decide_eq_true_eq]
    constructor
    · rintro (rfl | found)
      · exact .self _
      · cases first : (h.parents b).head? with
        | none => simp [first] at found
        | some p =>
          rw [first] at found
          have := acyclic _ _ (isParent first)
          exact .step first ((ih (by omega)).mp found)
    · intro line
      cases line with
      | self => exact .inl rfl
      | step first rest =>
        have := acyclic _ _ (isParent first)
        rw [first]
        exact .inr ((ih (by omega)).mpr rest)

/-- The bounded fold check agrees with `Folded`. -/
theorem folded_iff [DecidableEq Key] {h : History Commit Key} (rank : Commit → Nat)
    (acyclic : ∀ c p, p ∈ h.parents c → rank p < rank c) {fuel : Nat}
    (enough : ∀ c, rank c ≤ fuel) {commits : List Commit} {head : Commit}
    (listed : ∀ c, Reaches h head c → c ∈ commits) (keys : List Key) (holds : Commit → Bool)
    (c : Commit) :
    folded h fuel commits head keys holds c = true ↔ Folded h head keys holds c := by
  simp only [folded, Folded, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq,
    reaches_iff rank acyclic (enough _)]
  constructor
  · rintro ⟨fold, _, ⟨⟨inHistory, signed⟩, hHolds⟩, side⟩
    exact ⟨fold, inHistory, signed, hHolds, side⟩
  · rintro ⟨fold, inHistory, signed, hHolds, side⟩
    exact ⟨fold, listed fold inHistory, ⟨⟨inHistory, signed⟩, hHolds⟩, side⟩

/-- The bounded baseline check agrees with `Direct`. -/
theorem direct_iff [DecidableEq Key] {h : History Commit Key} (rank : Commit → Nat)
    (acyclic : ∀ c p, p ∈ h.parents c → rank p < rank c) {fuel : Nat}
    (enough : ∀ c, rank c ≤ fuel) (resolve : Path → Option Commit) (keys : List Key)
    (baseline : Option Path) (c : Commit) :
    direct h fuel resolve keys baseline c = true ↔ Direct h resolve keys baseline c := by
  unfold direct Direct
  cases baseline.bind resolve with
  | none => simp
  | some b => simp [onFirstLine_iff rank acyclic (enough b)]

/-- The executable test agrees with the specification when the walk has
enough fuel and `commits` lists every commit of the head's history. -/
theorem admits_iff [DecidableEq Key] {h : History Commit Key} (rank : Commit → Nat)
    (acyclic : ∀ c p, p ∈ h.parents c → rank p < rank c) {fuel : Nat}
    (enough : ∀ c, rank c ≤ fuel) {commits : List Commit} (resolve : Path → Option Commit)
    {head : Commit} (listed : ∀ c, Reaches h head c → c ∈ commits) (holds : Commit → Bool)
    (selector : Selector Key) (origin : Origin Commit) :
    selector.admits h fuel commits resolve head holds origin = true ↔
      selector.Admits h resolve head holds origin := by
  cases selector with
  | any => simp [Selector.admits, Selector.Admits]
  | introducedBy keys =>
    simp [Selector.admits, Selector.Admits]
  | acceptedBy keys baseline =>
    simp only [Selector.admits, Selector.Admits, Accepted, CarriedAccepted, Bool.and_eq_true,
      Bool.or_eq_true, List.all_eq_true, decide_eq_true_eq,
      folded_iff rank acyclic enough listed, direct_iff rank acyclic enough]

/-- `any` passes every entry. -/
theorem admits_any [DecidableEq Key] (h : History Commit Key) (fuel : Nat) (commits : List Commit)
    (resolve : Path → Option Commit) (head : Commit) (holds : Commit → Bool)
    (origin : Origin Commit) :
    Selector.any.admits h fuel commits resolve head holds origin = true := rfl

/-- Narrowing the key set only removes entries: what passes for a set of
keys passes for every larger set. -/
theorem admits_narrow [DecidableEq Key] (h : History Commit Key) (fuel : Nat)
    (commits : List Commit) (resolve : Path → Option Commit) (head : Commit)
    (holds : Commit → Bool) (origin : Origin Commit) (baseline : Option Path)
    {narrow wide : List Key} (subset : ∀ key, key ∈ narrow → key ∈ wide) :
    ((Selector.introducedBy narrow).admits h fuel commits resolve head holds origin = true →
        (Selector.introducedBy wide).admits h fuel commits resolve head holds origin = true) ∧
      ((Selector.acceptedBy narrow baseline).admits h fuel commits resolve head holds origin = true →
        (Selector.acceptedBy wide baseline).admits h fuel commits resolve head holds origin = true) := by
  have foldedMono : ∀ c,
      folded h fuel commits head narrow holds c = true →
        folded h fuel commits head wide holds c = true := by
    intro c
    simp only [folded, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq]
    rintro ⟨fold, isListed, ⟨⟨inHistory, signed⟩, hHolds⟩, side⟩
    exact ⟨fold, isListed, ⟨⟨inHistory, subset _ signed⟩, hHolds⟩, side⟩
  have directMono : ∀ c,
      direct h fuel resolve narrow baseline c = true →
        direct h fuel resolve wide baseline c = true := by
    intro c
    unfold direct
    cases baseline.bind resolve with
    | none => simp
    | some b =>
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      exact And.imp_right (subset _)
  constructor
  · simp only [Selector.admits, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq]
    rintro ⟨intro, carried⟩
    exact ⟨subset _ intro, fun m mem => subset _ (carried m mem)⟩
  · simp only [Selector.admits, Bool.and_eq_true, Bool.or_eq_true, List.all_eq_true,
      decide_eq_true_eq]
    rintro ⟨intro, carried⟩
    exact ⟨Or.imp (foldedMono _) (directMono _) intro,
      fun m mem => Or.imp (foldedMono m) (subset _) (carried m mem)⟩

end Executable

/-! ## Views -/

variable {Name Entry : Type}

/-- A directory seen through a selector. `passes` is the selector test on an
entry's provenance, `originOf` gives each name's blame provenance, and `dir`
is the unfiltered directory. A name whose entry fails is not there. -/
def view (passes : Origin Commit → Bool) (originOf : Name → Origin Commit)
    (dir : Name → Option Entry) : Name → Option Entry :=
  fun name => if passes (originOf name) then dir name else none

/-- A directory listing seen through a selector: the passing items, in the
order of the unfiltered listing. -/
def viewItems (passes : Origin Commit → Bool) (originOf : Name → Origin Commit)
    (items : List (Name × Entry)) : List (Name × Entry) :=
  items.filter fun item => passes (originOf item.1)

/-- A test that passes everything, as `any` does, shows the directory
unchanged. -/
theorem view_any (originOf : Name → Origin Commit) (dir : Name → Option Entry) :
    view (fun _ => true) originOf dir = dir := by
  funext name
  simp [view]

/-- A stricter test only removes entries: whatever the strict view shows, the
loose view shows with the same value. With `admits_narrow` this covers a
smaller key set. -/
theorem view_narrow {strict loose : Origin Commit → Bool}
    (weaker : ∀ o, strict o = true → loose o = true) (originOf : Name → Origin Commit)
    (dir : Name → Option Entry) {name : Name} {entry : Entry}
    (shown : view strict originOf dir name = some entry) :
    view loose originOf dir name = some entry := by
  unfold view at shown ⊢
  split at shown
  · next passed => simp [weaker _ passed, shown]
  · simp at shown

/-- What a view shows for a name depends only on that name's entry and that
name's provenance. Adding, removing, or changing any other entry, or the
origin of any other entry, changes nothing about this one. -/
theorem view_local (passes : Origin Commit → Bool) {originOf originOf' : Name → Origin Commit}
    {dir dir' : Name → Option Entry} {name : Name}
    (sameOrigin : originOf name = originOf' name) (sameEntry : dir name = dir' name) :
    view passes originOf dir name = view passes originOf' dir' name := by
  simp [view, sameOrigin, sameEntry]

/-- A failing entry is answered exactly as if the directory did not have the
name. -/
theorem view_absent (passes : Origin Commit → Bool) (originOf : Name → Origin Commit)
    (dir : Name → Option Entry) {name : Name} (fails : passes (originOf name) = false) :
    view passes originOf dir name = view passes originOf (fun _ => none) name := by
  simp [view, fails]

/-- A listing holds exactly the items whose provenance passes. -/
theorem mem_viewItems (passes : Origin Commit → Bool) (originOf : Name → Origin Commit)
    (items : List (Name × Entry)) (item : Name × Entry) :
    item ∈ viewItems passes originOf items ↔
      item ∈ items ∧ passes (originOf item.1) = true := by
  simp [viewItems]

/-! ## Untrusted work, the fold that accepts it, the baseline, and rollback rejection -/

variable {h : History Commit Key} {resolve : Path → Option Commit}

/-- The rule of `acceptedBy`, as one statement: an entry passes exactly when
its introducing commit is folded in by a trusted key at a fold commit that
actually holds the entry or signed directly on the baseline, and every carrying
merge is itself folded in at such a fold commit or signed by a trusted key. -/
theorem acceptedBy_iff (head : Commit) (holds : Commit → Bool) (origin : Origin Commit)
    (keys : List Key) (baseline : Option Path) :
    (Selector.acceptedBy keys baseline).Admits h resolve head holds origin ↔
      ((∃ fold, Reaches h head fold ∧ h.signer fold ∈ keys ∧ holds fold = true ∧
          ∃ side, side ∈ (h.parents fold).drop 1 ∧ Reaches h side origin.introduced) ∨
        ∃ b, baseline.bind resolve = some b ∧ FirstLine h b origin.introduced ∧
          h.signer origin.introduced ∈ keys) ∧
      ∀ m ∈ origin.carriedBy,
        (∃ fold, Reaches h head fold ∧ h.signer fold ∈ keys ∧ holds fold = true ∧
          ∃ side, side ∈ (h.parents fold).drop 1 ∧ Reaches h side m) ∨
        h.signer m ∈ keys :=
  Iff.rfl

/-- With no baseline, or a baseline ref that does not exist, only folds count
for the introducing commit (while carrying merges still pass when signed or
folded by a trusted key). -/
theorem acceptedBy_no_baseline (head : Commit) (holds : Commit → Bool) (origin : Origin Commit)
    (keys : List Key) {baseline : Option Path} (missing : baseline.bind resolve = none) :
    (Selector.acceptedBy keys baseline).Admits h resolve head holds origin ↔
      Folded h head keys holds origin.introduced ∧
        ∀ m ∈ origin.carriedBy, CarriedAccepted h head keys holds m := by
  simp [Selector.Admits, Accepted, Direct, missing]

/-- Work nobody trusted has signed or folded in is invisible. If no commit of
the view's history that has `origin.introduced` as itself or an ancestor is
signed by one of the keys, the entry fails `acceptedBy keys`, with any
baseline. This is a job's branch before review: every commit from the
introducing one up to the head is signed by the job's own key. -/
theorem unfolded_invisible {head : Commit} {holds : Commit → Bool} {origin : Origin Commit}
    {keys : List Key} (baseline : Option Path) (inHistory : Reaches h head origin.introduced)
    (unsigned : ∀ m, Reaches h head m → Reaches h m origin.introduced → h.signer m ∉ keys) :
    ¬ (Selector.acceptedBy keys baseline).Admits h resolve head holds origin := by
  rintro ⟨⟨fold, foldInHistory, signed, _, side, isSide, reach⟩ | ⟨_, -, -, signed⟩, -⟩
  · exact unsigned fold foldInHistory (.step (List.mem_of_mem_drop isSide) reach) signed
  · exact unsigned origin.introduced inHistory (.self _) signed

/-- A fold by a trusted key makes the work visible when the fold commit's tree
holds the entry (`holds fold = true`). `fold` is the commit a fold writes: its
first parent is the target's old head and `tip`, the folded branch's head, is a
later parent. Every entry introduced on that branch and present in `fold`'s tree
(whose carrying merges are `fold` itself or merges on the folded branch) passes
`acceptedBy keys` in a view at the fold commit. -/
theorem folded_visible {fold tip : Commit} {holds : Commit → Bool} {origin : Origin Commit}
    {keys : List Key} (baseline : Option Path) (isSide : tip ∈ (h.parents fold).drop 1)
    (signed : h.signer fold ∈ keys) (presentAtFold : holds fold = true)
    (onBranch : Reaches h tip origin.introduced)
    (carried : ∀ m ∈ origin.carriedBy, m = fold ∨ Reaches h tip m) :
    (Selector.acceptedBy keys baseline).Admits h resolve fold holds origin := by
  refine ⟨.inl ⟨fold, .self fold, signed, presentAtFold, tip, isSide, onBranch⟩, fun m mem => ?_⟩
  rcases carried m mem with rfl | onSide
  · exact .inr signed
  · exact .inl ⟨fold, .self fold, signed, presentAtFold, tip, isSide, onSide⟩

/-- A trusted key's own commit on the baseline is visible, with no fold over
it, in a view at any head, provided no untrusted merge carried it. -/
theorem baseline_visible {head b : Commit} {holds : Commit → Bool} {origin : Origin Commit}
    {keys : List Key} {ref : Path} (named : resolve ref = some b)
    (onLine : FirstLine h b origin.introduced) (signed : h.signer origin.introduced ∈ keys)
    (carried : ∀ m ∈ origin.carriedBy, h.signer m ∈ keys) :
    (Selector.acceptedBy keys (some ref)).Admits h resolve head holds origin :=
  ⟨.inr ⟨b, named, onLine, signed⟩, fun m mem => .inr (carried m mem)⟩

/-- In an acyclic history, a commit cannot be folded in by any commit in its
own history: any such fold would lie above a strict descendant of itself. -/
theorem not_folded_self {rank : Commit → Nat}
    (acyclic : ∀ c p, p ∈ h.parents c → rank p < rank c)
    (u : Commit) (keys : List Key) (holds : Commit → Bool) : ¬ Folded h u keys holds u := by
  rintro ⟨fold, uToFold, _, _, side, isSide, sideToU⟩
  have r1 := uToFold.rank_le acyclic
  have r2 := acyclic fold side (List.mem_of_mem_drop isSide)
  have r3 := sideToU.rank_le acyclic
  omega

/-- Any entry carried through a merge commit `m` that is neither signed by
`keys` nor folded in by `keys` at a fold commit holding the entry is rejected
by both `introducedBy` and `acceptedBy`. -/
theorem untrusted_carry_rejected {head m : Commit} {holds : Commit → Bool}
    {origin : Origin Commit} {keys : List Key} (baseline : Option Path)
    (carried : m ∈ origin.carriedBy) (untrusted : h.signer m ∉ keys)
    (notFolded : ¬ Folded h head keys holds m) :
    ¬ (Selector.introducedBy keys).Admits h resolve head holds origin ∧
      ¬ (Selector.acceptedBy keys baseline).Admits h resolve head holds origin := by
  constructor
  · rintro ⟨-, allCarried⟩
    exact untrusted (allCarried m carried)
  · rintro ⟨-, allCarried⟩
    rcases allCarried m carried with foldedM | signedM
    · exact notFolded foldedM
    · exact untrusted signedM

/-- Untrusted merge rollback is rejected by both `introducedBy` and
`acceptedBy`. -/
theorem untrusted_rollback_rejected {rank : Commit → Nat}
    (acyclic : ∀ c p, p ∈ h.parents c → rank p < rank c)
    {keys : List Key} (baseline : Option Path) (holds : Commit → Bool) {t1 t2 u : Commit}
    (_trusted1 : h.signer t1 ∈ keys) (_trusted2 : h.signer t2 ∈ keys)
    (_merges : h.parents u = [t2, t1]) (untrusted : h.signer u ∉ keys) :
    ¬ (Selector.introducedBy keys).Admits h resolve u holds ⟨t1, [u]⟩ ∧
      ¬ (Selector.acceptedBy keys baseline).Admits h resolve u holds ⟨t1, [u]⟩ :=
  untrusted_carry_rejected baseline List.mem_cons_self untrusted
    (not_folded_self acyclic u keys holds)

/-- A reverted/deleted entry from an ancestor `uBad` of a folded side branch
cannot be resurrected by a trusted fold `fold` whose tree does not hold that
entry (`holds fold = false`): even if every trusted commit reachable from `head`
lacks the entry (`∀ c, Reaches h head c → h.signer c ∈ keys → holds c = false`),
no `Folded` witness exists for `uBad`, so an untrusted commit `uBad` is rejected
under `acceptedBy` for every `resolve` and `baseline` (and any `carriedBy`). -/
theorem reverted_folded_commit_cannot_resurrect {head uBad : Commit} {holds : Commit → Bool}
    {keys : List Key} (baseline : Option Path) (carried : List Commit)
    (untrustedBad : h.signer uBad ∉ keys)
    (noTrustedHolds : ∀ c, Reaches h head c → h.signer c ∈ keys → holds c = false) :
    ¬ Folded h head keys holds uBad ∧
      ¬ (Selector.acceptedBy keys baseline).Admits h resolve head holds ⟨uBad, carried⟩ := by
  have notFolded : ¬ Folded h head keys holds uBad := by
    rintro ⟨fold, reachFold, signedFold, holdsFold, _⟩
    have hFalse := noTrustedHolds fold reachFold signedFold
    rw [hFalse] at holdsFold
    cases holdsFold
  refine ⟨notFolded, ?_⟩
  rintro ⟨foldedBad | ⟨_, _, _, signedBad⟩, -⟩
  · exact notFolded foldedBad
  · exact untrustedBad signedBad

/-- An entry that passes in a view at one commit passes in a view at every
descendant of that commit: later commits never revoke an acceptance. -/
theorem Selector.Admits.stable {selector : Selector Key} {head head' : Commit}
    {holds : Commit → Bool} {origin : Origin Commit} (later : Reaches h head' head)
    (passed : selector.Admits h resolve head holds origin) :
    selector.Admits h resolve head' holds origin := by
  cases selector with
  | any => trivial
  | introducedBy keys => exact passed
  | acceptedBy keys baseline =>
    refine ⟨?_, fun m mem => ?_⟩
    · rcases passed.1 with ⟨fold, inHistory, rest⟩ | direct
      · exact .inl ⟨fold, later.trans inHistory, rest⟩
      · exact .inr direct
    · rcases passed.2 m mem with ⟨fold, inHistory, rest⟩ | signed
      · exact .inl ⟨fold, later.trans inHistory, rest⟩
      · exact .inr signed

end Terrane.Trust
