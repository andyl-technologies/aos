import Terrane.Cache.Layout
import Terrane.History

/-!
# Retention

A cache only grows unless something forgets entries. Retention is a job that
computes a smaller tree from the cache's tree, its history, and its side
file, and publishes it. It holds no state of its own and needs no privilege
beyond `commit` on the cache's ref.

## Modules

* This module: the sweep, for any lawful surface, and when the storage of a
  removed entry can be reclaimed.
* `Terrane.Cache.Retention.Side`: the side file `.terrane/used`, the times
  it holds, and when an entry is expired.
* `Terrane.Cache.Retention.Oci`, `.Actions`: the legacy tree-based OCI and
  Actions retention commits (REAPI retention runs directly through
  `Terrane.Cache.Reapi.reapiRetentionPolicy` over `Terrane.Multimap.Retention`).

## The sweep

The job takes the surface's entries, keeps the expired ones, and issues the
surface's own delete for each in order (`retain`). A refused delete is
skipped. Nothing else changes the tree, so retention is bound by exactly the
rules that bind every other writer of the surface:

* a REAPI blob or action result is removed freely. A result whose output was
  removed is answered as a miss from then on;
* an OCI manifest is removed with its tags and reference list; an OCI blob
  is removed only when no manifest references it. Manifests are swept before
  blobs, so a blob whose last manifest expired goes in the same run;
* a GitHub Actions entry is removed freely.

## The retention commit

Removing an entry from the tree frees nothing by itself. The collector
frees a pack when no object in it is reachable from a root, and a commit
reaches its parents. A content reference is `Reclaimable` exactly when no
commit reachable from any root has a tree that holds it. The roots are every
head, tag, and job ref, and every replaced head the ref store still retains.

A commit that names the previous head as its parent therefore reclaims
nothing (`parent_keeps`): the previous tree is still reachable. So the
retention commit has no parents. The job publishes the swept tree as a first
commit and swaps the cache's ref to it; the ref's earlier history is no
longer reachable from it. The storage of a removed entry is reclaimable once
the swept tree holds no other entry with the same content, no other root's
history holds it, and the replaced head has left the ref's retained list
(`cut_reclaims`).

History was where each entry's written time came from. Before the swap the
job writes every surviving entry's written time and use mark into the side
file (`Side.squash`), and from then on those entries' times are read from
there. Expiry and the GitHub Actions lookup see the same times before and
after.

## Theorems

* `retain_wellFormed`: retention keeps every lawful surface's tree well
  formed.
* `retain_removed`: only expired candidates are removed.
* `sweep_invariant`: what every delete keeps true, a sweep keeps true.
* `retain_keeps`: an entry that is not expired is present afterwards exactly
  when it was present before.
* `retain_settled`, `retain_again`, `retain_twice`: after retention no
  expired entry can be deleted, so a second run removes nothing, on the
  swept tree or on any tree that shows the same state.
* `parent_keeps`, `cut_reclaims`: when storage is reclaimable.
-/

namespace Terrane.Cache.Retention

open Terrane.Tree (Canonical)

/-! ## The sweep -/

section Sweep

variable {Foreign Op Error Key : Type}

/-- Issues the delete of each key in order. A refused delete is skipped. The
answer is the keys whose delete was accepted and the tree afterwards. -/
def sweep (apply : Op → Node → Except Error Node) (delete : Key → Op) :
    List Key → Node → List Key × Node
  | [], tree => ([], tree)
  | key :: rest, tree =>
    match apply (delete key) tree with
    | .ok next => (key :: (sweep apply delete rest next).1, (sweep apply delete rest next).2)
    | .error _ => sweep apply delete rest tree

/-- Retention: sweep the expired candidates. The answer is the removed
entries and the tree to commit. -/
def retain (apply : Op → Node → Except Error Node) (delete : Key → Op) (expired : Key → Bool)
    (candidates : List Key) (tree : Node) : List Key × Node :=
  sweep apply delete (candidates.filter expired) tree

/-- What retention needs of a surface's deletes. `holds` says whether an
entry is present in what a client sees. `rank` orders the sweep: an entry is
swept no later than every entry of greater rank. `Inv` is an optional invariant
on the projected state preserved by every accepted delete (defaulting to
`True`; the OCI registry uses its soundness and index classification). -/
structure Forgets (surface : Surface Foreign Op Error) (delete : Key → Op)
    (holds : Foreign → Key → Bool) (rank : Key → Nat)
    (Inv : Foreign → Prop := fun _ => True) : Prop where
  /-- An accepted delete preserves the sweep invariant. -/
  inv_step : ∀ key seen seen', Inv seen → surface.step (delete key) seen = .ok seen' → Inv seen'
  /-- Deleting one entry leaves every other entry as present as it was. -/
  frame : ∀ key other seen seen', Inv seen → surface.step (delete key) seen = .ok seen' →
    other ≠ key → holds seen' other = holds seen other
  /-- A deleted entry is gone. -/
  gone : ∀ key seen seen', Inv seen → surface.step (delete key) seen = .ok seen' →
    holds seen' key = false
  /-- Deleting an entry that is not present is refused. -/
  absent : ∀ key seen, Inv seen → holds seen key = false →
    ∃ error, surface.step (delete key) seen = .error error
  /-- A present entry whose delete is refused stays refused when an entry of
  no lesser rank is deleted. -/
  pinned : ∀ key later seen seen' error, Inv seen → surface.step (delete key) seen = .error error →
    holds seen key = true → surface.step (delete later) seen = .ok seen' → rank key ≤ rank later →
    ∃ error', surface.step (delete key) seen' = .error error'

variable {surface : Surface Foreign Op Error} {delete : Key → Op} {holds : Foreign → Key → Bool}
  {rank : Key → Nat} {Inv : Foreign → Prop}

/-- A delete is refused by the tree exactly when the foreign rules refuse
it. -/
theorem refused_iff (lawful : Surface.Lawful surface) {tree : Node}
    (wellFormed : surface.WellFormed tree) (op : Op) :
    (∃ error, surface.apply op tree = .error error) ↔
      ∃ error, surface.step op (surface.project tree) = .error error := by
  have sim := lawful.simulates op tree wellFormed
  cases applied : surface.apply op tree with
  | ok next =>
    rw [applied] at sim
    constructor
    · rintro ⟨error, refused⟩
      cases refused
    · rintro ⟨error, refused⟩
      rw [refused] at sim
      cases sim
  | error refusal =>
    rw [applied] at sim
    exact ⟨fun _ => ⟨refusal, sim.symm⟩, fun _ => ⟨refusal, rfl⟩⟩

/-- A sweep keeps the tree well formed. -/
theorem sweep_wellFormed (lawful : Surface.Lawful surface) (delete : Key → Op) (keys : List Key)
    {tree : Node} (wellFormed : surface.WellFormed tree) :
    surface.WellFormed (sweep surface.apply delete keys tree).2 := by
  induction keys generalizing tree with
  | nil => exact wellFormed
  | cons key rest ih =>
    cases applied : surface.apply (delete key) tree with
    | ok next =>
      simp only [sweep, applied]
      exact ih (lawful.preserves _ _ _ wellFormed applied)
    | error refusal =>
      simp only [sweep, applied]
      exact ih wellFormed

/-- Whatever every accepted delete keeps true of what a client sees is still
true after a sweep. -/
theorem sweep_invariant (lawful : Surface.Lawful surface) (delete : Key → Op)
    (keep : Foreign → Prop)
    (stable : ∀ key seen seen', surface.step (delete key) seen = .ok seen' → keep seen → keep seen')
    (keys : List Key) {tree : Node} (wellFormed : surface.WellFormed tree)
    (start : keep (surface.project tree)) :
    keep (surface.project (sweep surface.apply delete keys tree).2) := by
  induction keys generalizing tree with
  | nil => exact start
  | cons key rest ih =>
    cases applied : surface.apply (delete key) tree with
    | ok next =>
      simp only [sweep, applied]
      have stepped := lawful.simulates (delete key) tree wellFormed
      rw [applied] at stepped
      exact ih (lawful.preserves _ _ _ wellFormed applied) (stable key _ _ stepped.symm start)
    | error refusal =>
      simp only [sweep, applied]
      exact ih wellFormed start

/-- A sweep removes only keys it was given. -/
theorem sweep_removed (apply : Op → Node → Except Error Node) (delete : Key → Op) (keys : List Key)
    (tree : Node) {key : Key} (removed : key ∈ (sweep apply delete keys tree).1) : key ∈ keys := by
  induction keys generalizing tree with
  | nil => cases removed
  | cons head rest ih =>
    cases applied : apply (delete head) tree with
    | ok next =>
      simp only [sweep, applied] at removed
      rcases List.mem_cons.mp removed with same | later
      · exact same ▸ List.mem_cons_self
      · exact List.mem_cons_of_mem _ (ih next later)
    | error refusal =>
      simp only [sweep, applied] at removed
      exact List.mem_cons_of_mem _ (ih tree removed)

/-- A sweep leaves every entry it was not given as present as it was. -/
theorem sweep_holds (lawful : Surface.Lawful surface) (forgets : Forgets surface delete holds rank Inv)
    (keys : List Key) {tree : Node} (wellFormed : surface.WellFormed tree)
    (inv : Inv (surface.project tree)) {other : Key} (untouched : other ∉ keys) :
    holds (surface.project (sweep surface.apply delete keys tree).2) other =
      holds (surface.project tree) other := by
  induction keys generalizing tree with
  | nil => rfl
  | cons key rest ih =>
    have differ : other ≠ key := fun same => untouched (same ▸ List.mem_cons_self)
    have notLater : other ∉ rest := fun mem => untouched (List.mem_cons_of_mem _ mem)
    cases applied : surface.apply (delete key) tree with
    | ok next =>
      simp only [sweep, applied]
      have stepped := step_of_apply lawful wellFormed applied
      rw [ih (lawful.preserves _ _ _ wellFormed applied) (forgets.inv_step key _ _ inv stepped) notLater]
      exact forgets.frame key other _ _ inv stepped differ
    | error refusal =>
      simp only [sweep, applied]
      exact ih wellFormed inv notLater

/-- A delete of this key would be refused by this tree. -/
def Refused (surface : Surface Foreign Op Error) (delete : Key → Op) (tree : Node) (key : Key) :
    Prop :=
  ∃ error, surface.apply (delete key) tree = .error error

/-- An entry that was just deleted cannot be deleted again. -/
theorem deleted_refused (lawful : Surface.Lawful surface)
    (forgets : Forgets surface delete holds rank Inv)
    {tree next : Node} (wellFormed : surface.WellFormed tree) (inv : Inv (surface.project tree))
    {key : Key} (applied : surface.apply (delete key) tree = .ok next) :
    Refused surface delete next key := by
  have stepped := step_of_apply lawful wellFormed applied
  have gone := forgets.gone key _ _ inv stepped
  exact (refused_iff lawful (lawful.preserves _ _ _ wellFormed applied) _).mpr
    (forgets.absent key _ (forgets.inv_step key _ _ inv stepped) gone)

/-- A refused delete stays refused when a later entry of the sweep is
deleted. -/
theorem refused_persists (lawful : Surface.Lawful surface)
    (forgets : Forgets surface delete holds rank Inv) {tree next : Node}
    (wellFormed : surface.WellFormed tree) (inv : Inv (surface.project tree)) {key later : Key}
    (refused : Refused surface delete tree key)
    (applied : surface.apply (delete later) tree = .ok next) (ordered : rank key ≤ rank later) :
    Refused surface delete next key := by
  have stepped := step_of_apply lawful wellFormed applied
  have wellFormedNext := lawful.preserves _ _ _ wellFormed applied
  have invNext := forgets.inv_step later _ _ inv stepped
  refine (refused_iff lawful wellFormedNext _).mpr ?_
  cases held : holds (surface.project tree) key with
  | true =>
    obtain ⟨error, refusal⟩ := (refused_iff lawful wellFormed _).mp refused
    exact forgets.pinned key later _ _ error inv refusal held stepped ordered
  | false =>
    have differ : key ≠ later := fun same => by
      obtain ⟨error, refusal⟩ := refused
      rw [same, applied] at refusal
      cases refusal
    refine forgets.absent key _ invNext ?_
    rw [forgets.frame later key _ _ inv stepped differ]
    exact held

/-- After a sweep in rank order, every delete it issued or skipped is
refused. `done` holds the keys already passed. -/
theorem sweep_refuses (lawful : Surface.Lawful surface)
    (forgets : Forgets surface delete holds rank Inv) :
    ∀ (keys : List Key) (tree : Node) (done : List Key), surface.WellFormed tree →
      Inv (surface.project tree) →
      keys.Pairwise (fun a b => rank a ≤ rank b) →
      (∀ key ∈ done, Refused surface delete tree key ∧ ∀ later ∈ keys, rank key ≤ rank later) →
      ∀ key, key ∈ done ∨ key ∈ keys →
        Refused surface delete (sweep surface.apply delete keys tree).2 key := by
  intro keys
  induction keys with
  | nil =>
    intro tree done _ _ _ passed key mem
    rcases mem with inDone | inKeys
    · exact (passed key inDone).1
    · cases inKeys
  | cons head rest ih =>
    intro tree done wellFormed inv sorted passed key mem
    obtain ⟨below, sortedRest⟩ := List.pairwise_cons.mp sorted
    have place : key ∈ head :: done ∨ key ∈ rest := by
      rcases mem with inDone | inKeys
      · exact .inl (List.mem_cons_of_mem _ inDone)
      · rcases List.mem_cons.mp inKeys with same | inRest
        · exact .inl (same ▸ List.mem_cons_self)
        · exact .inr inRest
    cases applied : surface.apply (delete head) tree with
    | error refusal =>
      simp only [sweep, applied]
      refine ih tree (head :: done) wellFormed inv sortedRest (fun other inDone => ?_) key place
      rcases List.mem_cons.mp inDone with same | old
      · rw [same]
        exact ⟨⟨refusal, applied⟩, below⟩
      · exact ⟨(passed other old).1, fun later inRest =>
          (passed other old).2 later (List.mem_cons_of_mem _ inRest)⟩
    | ok next =>
      simp only [sweep, applied]
      have stepped := step_of_apply lawful wellFormed applied
      refine ih next (head :: done) (lawful.preserves _ _ _ wellFormed applied)
        (forgets.inv_step head _ _ inv stepped) sortedRest
        (fun other inDone => ?_) key place
      rcases List.mem_cons.mp inDone with same | old
      · rw [same]
        exact ⟨deleted_refused lawful forgets wellFormed inv applied, below⟩
      · exact ⟨refused_persists lawful forgets wellFormed inv (passed other old).1 applied
            ((passed other old).2 head List.mem_cons_self),
          fun later inRest => (passed other old).2 later (List.mem_cons_of_mem _ inRest)⟩

/-- A sweep of deletes that are all refused changes nothing. -/
theorem sweep_noop (apply : Op → Node → Except Error Node) (delete : Key → Op) (keys : List Key)
    (tree : Node) (refused : ∀ key ∈ keys, ∃ error, apply (delete key) tree = .error error) :
    sweep apply delete keys tree = ([], tree) := by
  induction keys with
  | nil => rfl
  | cons key rest ih =>
    obtain ⟨error, refusal⟩ := refused key List.mem_cons_self
    simp only [sweep, refusal]
    exact ih fun other mem => refused other (List.mem_cons_of_mem _ mem)

/-- Retention keeps the tree well formed, for every lawful surface. -/
theorem retain_wellFormed (lawful : Surface.Lawful surface) (delete : Key → Op)
    (expired : Key → Bool) (candidates : List Key) {tree : Node}
    (wellFormed : surface.WellFormed tree) :
    surface.WellFormed (retain surface.apply delete expired candidates tree).2 :=
  sweep_wellFormed lawful delete _ wellFormed

/-- Retention removes only expired candidates. -/
theorem retain_removed (apply : Op → Node → Except Error Node) (delete : Key → Op)
    (expired : Key → Bool) (candidates : List Key) (tree : Node) {key : Key}
    (removed : key ∈ (retain apply delete expired candidates tree).1) :
    key ∈ candidates ∧ expired key = true :=
  List.mem_filter.mp (sweep_removed apply delete _ tree removed)

/-- Retention never removes an entry younger than the age: an entry that is
not expired is present afterwards exactly when it was present before. -/
theorem retain_keeps (lawful : Surface.Lawful surface)
    (forgets : Forgets surface delete holds rank Inv)
    (expired : Key → Bool) (candidates : List Key) {tree : Node}
    (wellFormed : surface.WellFormed tree) (inv : Inv (surface.project tree)) {key : Key}
    (young : expired key = false) :
    holds (surface.project (retain surface.apply delete expired candidates tree).2) key =
      holds (surface.project tree) key :=
  sweep_holds lawful forgets _ wellFormed inv fun mem => by
    rw [(List.mem_filter.mp mem).2] at young
    cases young

/-- After retention every expired entry's delete is refused by the foreign
rules: the entry is gone, or it is one retention had to keep. The candidates
list every entry the surface holds, in rank order. -/
theorem retain_settled (lawful : Surface.Lawful surface)
    (forgets : Forgets surface delete holds rank Inv)
    (expired : Key → Bool) {candidates : List Key} {tree : Node}
    (wellFormed : surface.WellFormed tree) (inv : Inv (surface.project tree))
    (sorted : candidates.Pairwise (fun a b => rank a ≤ rank b))
    (complete : ∀ key, holds (surface.project tree) key = true → key ∈ candidates) {key : Key}
    (late : expired key = true) :
    ∃ error, surface.step (delete key)
      (surface.project (retain surface.apply delete expired candidates tree).2) = .error error := by
  have wellFormedAfter := retain_wellFormed lawful delete expired candidates wellFormed
  have invAfter : Inv (surface.project (retain surface.apply delete expired candidates tree).2) :=
    sweep_invariant lawful delete Inv (fun k s s' stepped h => forgets.inv_step k s s' h stepped)
      _ wellFormed inv
  by_cases swept : key ∈ candidates.filter expired
  · exact (refused_iff lawful wellFormedAfter _).mp
      (sweep_refuses lawful forgets _ tree [] wellFormed inv (List.Pairwise.filter _ sorted)
        (fun _ inDone => nomatch inDone) key (.inr swept))
  · refine forgets.absent key _ invAfter ?_
    have same := sweep_holds lawful forgets (candidates.filter expired) wellFormed inv swept
    cases held : holds (surface.project tree) key with
    | false => exact same.trans held
    | true => exact absurd (List.mem_filter.mpr ⟨complete key held, late⟩) swept

/-- Retention again, on any tree that shows what the first run's result
shows, removes nothing and returns the tree it was given. The second run may
judge expiry differently, as long as it expires nothing the first run's rule
did not. This covers the tree the retention commit publishes, which differs
from the swept tree only in its side file. -/
theorem retain_again (lawful : Surface.Lawful surface)
    (forgets : Forgets surface delete holds rank Inv)
    (expired : Key → Bool) {candidates : List Key} {tree : Node}
    (wellFormed : surface.WellFormed tree) (inv : Inv (surface.project tree))
    (sorted : candidates.Pairwise (fun a b => rank a ≤ rank b))
    (complete : ∀ key, holds (surface.project tree) key = true → key ∈ candidates) {next : Node}
    (wellFormedNext : surface.WellFormed next)
    (same : surface.project next =
      surface.project (retain surface.apply delete expired candidates tree).2)
    (expiredNext : Key → Bool) (again : List Key)
    (agree : ∀ key ∈ again, expiredNext key = true → expired key = true) :
    retain surface.apply delete expiredNext again next = ([], next) := by
  refine sweep_noop _ _ _ _ fun key mem => ?_
  obtain ⟨listed, late⟩ := List.mem_filter.mp mem
  refine (refused_iff lawful wellFormedNext _).mpr ?_
  rw [same]
  exact retain_settled lawful forgets expired wellFormed inv sorted complete (agree key listed late)

/-- Running retention twice in a row changes nothing the second time. The
first run's candidates list every entry the surface holds, in rank order;
the second run may be given any candidates at all. With the same clock, side
file, and age it removes nothing and returns the tree it was given. -/
theorem retain_twice (lawful : Surface.Lawful surface)
    (forgets : Forgets surface delete holds rank Inv)
    (expired : Key → Bool) {candidates : List Key} {tree : Node}
    (wellFormed : surface.WellFormed tree) (inv : Inv (surface.project tree))
    (sorted : candidates.Pairwise (fun a b => rank a ≤ rank b))
    (complete : ∀ key, holds (surface.project tree) key = true → key ∈ candidates)
    (again : List Key) :
    retain surface.apply delete expired again
        (retain surface.apply delete expired candidates tree).2 =
      ([], (retain surface.apply delete expired candidates tree).2) :=
  retain_again lawful forgets expired wellFormed inv sorted complete
    (retain_wellFormed lawful delete expired candidates wellFormed) rfl expired again
    fun _ _ late => late

end Sweep

/-! ## Reclaiming storage -/

/-- A tree holds a content reference when some file in it has that content. -/
def Holds (tree : Node) (content : ContentRef) : Prop :=
  ∃ path executable size, Tree.lookup tree path = some (.file executable size content)

/-- The collector may free a content reference's storage: no commit that any
root reaches has a tree that holds it. `roots` are the commits of every
head, tag, and job ref, and every replaced head a ref still retains. -/
def Reclaimable (commits : History.Store Node) (roots : List Digest) (content : ContentRef) : Prop :=
  ∀ root ∈ roots, ∀ id commit, History.Reaches commits id root → commits id = some commit →
    ¬ Holds commit.tree content

/-- A retention commit that keeps the previous head as a parent reclaims
nothing: whatever the previous tree held is still reachable. -/
theorem parent_keeps {commits : History.Store Node} {roots : List Digest} {head previous : Digest}
    {commit before : History.Commit Node} {content : ContentRef} (rooted : head ∈ roots)
    (stored : commits head = some commit) (linked : previous ∈ commit.parents)
    (storedBefore : commits previous = some before) (held : Holds before.tree content) :
    ¬ Reclaimable commits roots content := fun free =>
  free head rooted previous before (.step ⟨commit, stored, linked⟩ (.self previous)) storedBefore
    held

/-- The precise condition for reclaiming. After the cache's ref is swapped
to a commit without parents, a content reference is reclaimable when that
commit's tree does not hold it and no other root's history does. The other
roots include the replaced head for as long as the ref retains it. -/
theorem cut_reclaims {commits : History.Store Node} {others : List Digest} {head : Digest}
    {commit : History.Commit Node} {content : ContentRef} (stored : commits head = some commit)
    (cut : commit.parents = []) (dropped : ¬ Holds commit.tree content)
    (elsewhere : Reclaimable commits others content) :
    Reclaimable commits (head :: others) content := by
  intro root rooted id found reaches storedFound
  rcases List.mem_cons.mp rooted with same | other
  · subst same
    cases reaches with
    | self =>
      rw [stored] at storedFound
      cases storedFound
      exact dropped
    | step parent _ =>
      obtain ⟨child, storedChild, listed⟩ := parent
      rw [stored] at storedChild
      cases storedChild
      rw [cut] at listed
      cases listed
  · exact elsewhere root other id found reaches storedFound

end Terrane.Cache.Retention
