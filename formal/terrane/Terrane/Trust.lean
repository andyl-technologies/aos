import Terrane.Base

/-!
# Trust selectors

A branch that many principals write to holds entries of mixed origin. A
trust selector lets a reader mount or check out the same commit and see only
the entries whose origin it accepts, without a second branch and without
copying anything. An entry that fails the selector is presented as absent:
it is not listed, a lookup of its name finds nothing, and no error names it.

Origin comes from the commit graph, never from the tree. Trees hold no
provenance. For each entry, blame gives its introducing commit: the commit
that first gave the entry its present value on the path the view's head
descends from. For each commit the graph gives its signer key and its
parents. A fold is a commit with two or more parents; the first parent is the
branch that was folded into, and each later parent is work that was folded
in. The first-parent line of a commit is the commit, its first parent, that
commit's first parent, and so on: the successive heads of the branch.

There are three selectors.

* `any`: every entry passes.
* `introducedBy keys`: the entry's introducing commit is signed by one of the
  keys. This asks who wrote it.
* `acceptedBy keys baseline`: the entry was folded in by one of the keys, or
  was committed by one of the keys directly on the baseline. This asks who
  vouched for it.

Folded in means: some commit in the view's history, signed by one of the
keys, has the introducing commit as one of its second-or-later parents or as
an ancestor of one. A fold accepts the whole history of the branch it folds
in, including the commit that branch was forked from and everything before
it. That is intended: the fork point was already on the target, and whoever
signs a fold signs for the tree it produces, all of which the folded branch
carried.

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
rule for directories and the filtered tree.

The definitions are generic in the commit identifier and the key. `Admits`
is the specification; `admits` is the same test over a finite list of commits
with a bounded walk, which is what an implementation runs. `resolve` gives
the head commit of a ref and comes from the ref store.

An implementer must: compute the selector per entry from the introducing
commit alone; never let one entry's result depend on another entry; treat a
failing entry exactly like a missing one in listings, lookups, and errors.

Theorems:

* `reaches_iff`, `onFirstLine_iff`, `admits_iff`: the bounded tests agree
  with the specification on a finite acyclic history.
* `acceptedBy_iff`: an entry passes `acceptedBy` exactly when it was folded
  in by a trusted key or committed by one directly on the baseline.
* `acceptedBy_no_baseline`: without a baseline only folds count.
* `admits_any`, `view_any`: `any` filters nothing.
* `admits_narrow`, `view_narrow`: a smaller key set only removes entries.
* `view_local`: an entry's presence depends only on its own value and its
  own introducing commit.
* `view_absent`: a failing entry is answered exactly like a missing one.
* `mem_viewItems`: a listing holds exactly the passing entries.
* `unfolded_invisible`: work that no key in the set has signed or folded in
  is invisible under `acceptedBy`.
* `folded_visible`: once a commit signed by a key in the set folds the work
  in, the entry is visible from that commit.
* `baseline_visible`: a trusted key's own commit on the baseline is visible.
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

/-- A condition on the origin of an entry. -/
inductive Selector (Key : Type) where
  /-- Every entry passes. -/
  | any
  /-- The introducing commit is signed by one of the keys. -/
  | introducedBy (keys : List Key)
  /-- A commit signed by one of the keys folded the introducing commit in, or
  one of the keys signed it directly on the first-parent line of the ref
  `baseline`. With no baseline only folds count. -/
  | acceptedBy (keys : List Key) (baseline : Option Path)
  deriving Repr

/-- `Folded h head keys c`: in the history of `head`, some commit signed by
one of `keys` has `c` as one of its second-or-later parents or as an ancestor
of one. -/
def Folded (h : History Commit Key) (head : Commit) (keys : List Key) (c : Commit) : Prop :=
  ∃ fold, Reaches h head fold ∧ h.signer fold ∈ keys ∧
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

/-- Whether an entry introduced by commit `c` passes the selector in a view
whose head is `head`. `resolve` gives the head commit of each ref. -/
def Selector.Admits (h : History Commit Key) (resolve : Path → Option Commit) (head : Commit) :
    Selector Key → Commit → Prop
  | .any, _ => True
  | .introducedBy keys, c => h.signer c ∈ keys
  | .acceptedBy keys baseline, c => Folded h head keys c ∨ Direct h resolve keys baseline c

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

/-- The selector test an implementation runs. `commits` lists the commits of
the view's history and `fuel` bounds the length of a parent chain. -/
def Selector.admits [DecidableEq Key] (h : History Commit Key) (fuel : Nat) (commits : List Commit)
    (resolve : Path → Option Commit) (head : Commit) : Selector Key → Commit → Bool
  | .any, _ => true
  | .introducedBy keys, c => decide (h.signer c ∈ keys)
  | .acceptedBy keys baseline, c =>
    (commits.any fun fold =>
      reaches h fuel head fold && decide (h.signer fold ∈ keys) &&
        ((h.parents fold).drop 1).any fun side => reaches h fuel side c) ||
      match baseline.bind resolve with
      | some b => onFirstLine h fuel b c && decide (h.signer c ∈ keys)
      | none => false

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

/-- The executable test agrees with the specification when the walk has
enough fuel and `commits` lists every commit of the head's history. -/
theorem admits_iff [DecidableEq Key] {h : History Commit Key} (rank : Commit → Nat)
    (acyclic : ∀ c p, p ∈ h.parents c → rank p < rank c) {fuel : Nat}
    (enough : ∀ c, rank c ≤ fuel) {commits : List Commit} (resolve : Path → Option Commit)
    {head : Commit} (listed : ∀ c, Reaches h head c → c ∈ commits) (selector : Selector Key)
    (c : Commit) :
    selector.admits h fuel commits resolve head c = true ↔ selector.Admits h resolve head c := by
  cases selector with
  | any => simp [Selector.admits, Selector.Admits]
  | introducedBy keys => simp [Selector.admits, Selector.Admits]
  | acceptedBy keys baseline =>
    simp only [Selector.admits, Selector.Admits, Bool.or_eq_true]
    refine or_congr ?_ ?_
    · simp only [Folded, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq,
        reaches_iff rank acyclic (enough _)]
      constructor
      · rintro ⟨fold, _, ⟨inHistory, signed⟩, side⟩
        exact ⟨fold, inHistory, signed, side⟩
      · rintro ⟨fold, inHistory, signed, side⟩
        exact ⟨fold, listed fold inHistory, ⟨inHistory, signed⟩, side⟩
    · unfold Direct
      cases baseline.bind resolve with
      | none => simp
      | some b => simp [onFirstLine_iff rank acyclic (enough b)]

/-- `any` passes every entry. -/
theorem admits_any [DecidableEq Key] (h : History Commit Key) (fuel : Nat) (commits : List Commit)
    (resolve : Path → Option Commit) (head c : Commit) :
    Selector.any.admits h fuel commits resolve head c = true := rfl

/-- Narrowing the key set only removes entries: what passes for a set of
keys passes for every larger set. -/
theorem admits_narrow [DecidableEq Key] (h : History Commit Key) (fuel : Nat)
    (commits : List Commit) (resolve : Path → Option Commit) (head c : Commit)
    (baseline : Option Path) {narrow wide : List Key}
    (subset : ∀ key, key ∈ narrow → key ∈ wide) :
    ((Selector.introducedBy narrow).admits h fuel commits resolve head c = true →
        (Selector.introducedBy wide).admits h fuel commits resolve head c = true) ∧
      ((Selector.acceptedBy narrow baseline).admits h fuel commits resolve head c = true →
        (Selector.acceptedBy wide baseline).admits h fuel commits resolve head c = true) := by
  simp only [Selector.admits, List.any_eq_true, Bool.and_eq_true, Bool.or_eq_true,
    decide_eq_true_eq]
  refine ⟨subset _, Or.imp ?_ ?_⟩
  · rintro ⟨fold, isListed, ⟨inHistory, signed⟩, side⟩
    exact ⟨fold, isListed, ⟨inHistory, subset _ signed⟩, side⟩
  · cases baseline.bind resolve with
    | none => simp
    | some b =>
      simp only [Bool.and_eq_true, decide_eq_true_eq]
      exact And.imp_right (subset _)

end Executable

/-! ## Views -/

variable {Name Entry : Type}

/-- A directory seen through a selector. `passes` is the selector test,
`introducer` gives each name's introducing commit, and `dir` is the
unfiltered directory. A name whose entry fails is not there. -/
def view (passes : Commit → Bool) (introducer : Name → Commit) (dir : Name → Option Entry) :
    Name → Option Entry :=
  fun name => if passes (introducer name) then dir name else none

/-- A directory listing seen through a selector: the passing items, in the
order of the unfiltered listing. -/
def viewItems (passes : Commit → Bool) (introducer : Name → Commit)
    (items : List (Name × Entry)) : List (Name × Entry) :=
  items.filter fun item => passes (introducer item.1)

/-- A test that passes everything, as `any` does, shows the directory
unchanged. -/
theorem view_any (introducer : Name → Commit) (dir : Name → Option Entry) :
    view (fun _ => true) introducer dir = dir := by
  funext name
  simp [view]

/-- A stricter test only removes entries: whatever the strict view shows, the
loose view shows with the same value. With `admits_narrow` this covers a
smaller key set. -/
theorem view_narrow {strict loose : Commit → Bool}
    (weaker : ∀ c, strict c = true → loose c = true) (introducer : Name → Commit)
    (dir : Name → Option Entry) {name : Name} {entry : Entry}
    (shown : view strict introducer dir name = some entry) :
    view loose introducer dir name = some entry := by
  unfold view at shown ⊢
  split at shown
  · next passed => simp [weaker _ passed, shown]
  · simp at shown

/-- What a view shows for a name depends only on that name's entry and that
name's introducing commit. Adding, removing, or changing any other entry, or
the origin of any other entry, changes nothing about this one. -/
theorem view_local (passes : Commit → Bool) {introducer introducer' : Name → Commit}
    {dir dir' : Name → Option Entry} {name : Name} (sameOrigin : introducer name = introducer' name)
    (sameEntry : dir name = dir' name) :
    view passes introducer dir name = view passes introducer' dir' name := by
  simp [view, sameOrigin, sameEntry]

/-- A failing entry is answered exactly as if the directory did not have the
name. -/
theorem view_absent (passes : Commit → Bool) (introducer : Name → Commit)
    (dir : Name → Option Entry) {name : Name} (fails : passes (introducer name) = false) :
    view passes introducer dir name = view passes introducer (fun _ => none) name := by
  simp [view, fails]

/-- A listing holds exactly the items whose introducing commit passes. -/
theorem mem_viewItems (passes : Commit → Bool) (introducer : Name → Commit)
    (items : List (Name × Entry)) (item : Name × Entry) :
    item ∈ viewItems passes introducer items ↔
      item ∈ items ∧ passes (introducer item.1) = true := by
  simp [viewItems]

/-! ## Untrusted work, the fold that accepts it, and the baseline -/

variable {h : History Commit Key} {resolve : Path → Option Commit}

/-- The rule of `acceptedBy`, as one statement: an entry passes exactly when
its introducing commit is reachable from a commit of the view's history that
one of the keys signed, through that commit's second-or-later parent, or was
signed by one of the keys on the first-parent line of the baseline. -/
theorem acceptedBy_iff (head c : Commit) (keys : List Key) (baseline : Option Path) :
    (Selector.acceptedBy keys baseline).Admits h resolve head c ↔
      (∃ fold, Reaches h head fold ∧ h.signer fold ∈ keys ∧
        ∃ side, side ∈ (h.parents fold).drop 1 ∧ Reaches h side c) ∨
      ∃ b, baseline.bind resolve = some b ∧ FirstLine h b c ∧ h.signer c ∈ keys :=
  Iff.rfl

/-- With no baseline, or a baseline ref that does not exist, only folds
count. -/
theorem acceptedBy_no_baseline (head c : Commit) (keys : List Key) {baseline : Option Path}
    (missing : baseline.bind resolve = none) :
    (Selector.acceptedBy keys baseline).Admits h resolve head c ↔ Folded h head keys c := by
  simp [Selector.Admits, Direct, missing]

/-- Work nobody trusted has signed or folded in is invisible. If no commit of
the view's history that has `c` as itself or an ancestor is signed by one of
the keys, an entry introduced by `c` fails `acceptedBy keys`, with any
baseline. This is a job's branch before review: every commit from the
introducing one up to the head is signed by the job's own key. -/
theorem unfolded_invisible {head c : Commit} {keys : List Key} (baseline : Option Path)
    (inHistory : Reaches h head c)
    (unsigned : ∀ m, Reaches h head m → Reaches h m c → h.signer m ∉ keys) :
    ¬ (Selector.acceptedBy keys baseline).Admits h resolve head c := by
  rintro (⟨fold, foldInHistory, signed, side, isSide, reach⟩ | ⟨_, -, -, signed⟩)
  · exact unsigned fold foldInHistory (.step (List.mem_of_mem_drop isSide) reach) signed
  · exact unsigned c inHistory (.self c) signed

/-- A fold by a trusted key makes the work visible. `fold` is the commit a
fold writes: its first parent is the target's old head and `tip`, the folded
branch's head, is a later parent. Every entry introduced on that branch
passes `acceptedBy keys` in a view at the fold commit. -/
theorem folded_visible {fold tip c : Commit} {keys : List Key} (baseline : Option Path)
    (isSide : tip ∈ (h.parents fold).drop 1) (signed : h.signer fold ∈ keys)
    (onBranch : Reaches h tip c) :
    (Selector.acceptedBy keys baseline).Admits h resolve fold c :=
  .inl ⟨fold, .self fold, signed, tip, isSide, onBranch⟩

/-- A trusted key's own commit on the baseline is visible, with no fold over
it, in a view at any head. -/
theorem baseline_visible {head b c : Commit} {keys : List Key} {ref : Path}
    (named : resolve ref = some b) (onLine : FirstLine h b c) (signed : h.signer c ∈ keys) :
    (Selector.acceptedBy keys (some ref)).Admits h resolve head c :=
  .inr ⟨b, named, onLine, signed⟩

/-- An entry that passes in a view at one commit passes in a view at every
descendant of that commit: later commits never revoke an acceptance. -/
theorem Selector.Admits.stable {selector : Selector Key} {head head' c : Commit}
    (later : Reaches h head' head) (passed : selector.Admits h resolve head c) :
    selector.Admits h resolve head' c := by
  cases selector with
  | any => trivial
  | introducedBy keys => exact passed
  | acceptedBy keys baseline =>
    rcases passed with ⟨fold, inHistory, rest⟩ | direct
    · exact .inl ⟨fold, later.trans inHistory, rest⟩
    · exact .inr direct

end Terrane.Trust
