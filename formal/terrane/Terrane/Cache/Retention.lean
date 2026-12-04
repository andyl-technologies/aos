import Terrane.Cache.Reapi
import Terrane.Cache.Oci
import Terrane.Cache.Actions
import Terrane.History

/-!
# Retention

A cache only grows unless something forgets entries. Retention is a job that
computes a smaller tree from the cache's tree and its history and commits
it. It holds no state of its own and needs no privilege beyond `commit` on
the cache's ref.

## Age

Every entry has a *last seen* time: the later of when it was last written
and when it was last recorded as used. Both are commit times. The written
time comes from history: it is the time of the commit that added the entry,
found by blame along the ref's first-parent history. The used time comes
from the side file `.terrane/used`. An entry is expired when its last seen
time is more than `age` before `now`, the time the retention commit will
carry.

## Recording use

A cache read does not write. A gateway may remember which entries it served
and, from time to time, commit one batch of marks: `recordUse` merges the
batch into `.terrane/used`, keeping the later time for each entry. This is
the only write a read ever causes. The file is text, one line per entry in
ascending path order: the time in decimal, a space, the entry's path with
`/` between components, and a line feed (`encodeMarks`).

Marks only lengthen an entry's life (`record_extends`). A batch that is
lost, because the gateway stopped before committing it, can therefore only
make an entry expire sooner than it would have (`lost_batch`). The cost is a
cache miss and a rebuild, never a wrong answer.

## Removal

The job takes the surface's entries (`reapiEntries`, `ociEntries`,
`actionsEntries`), keeps the expired ones, and issues the surface's own
delete for each in order (`retain`). A refused delete is skipped. Nothing
else changes the tree, so retention is bound by exactly the rules that bind
every other writer of the surface:

* a REAPI blob or action result is removed freely. A result whose output was
  removed is answered as a miss from then on;
* an OCI manifest is removed with its tags and reference list; an OCI blob
  is removed only when no manifest references it. Manifests are swept before
  blobs, so a blob whose last manifest expired goes in the same run;
* a GitHub Actions entry is removed freely.

## Reclaiming storage

Removing an entry from the tree frees nothing by itself. The collector
frees a pack when no object in it is reachable from a root, and a commit
reaches its parents. A content reference is `Reclaimable` exactly when no
commit reachable from any root has a tree that holds it. The roots are every
head, tag, and job ref, and every replaced head the ref store still retains.

So a retention commit that names the previous head as its parent reclaims
nothing (`parent_keeps`): the previous tree is still reachable. To release
storage the job publishes the retained tree as a commit with no parents and
swaps the cache's ref to it. The storage of a removed entry is then
reclaimable once the retained tree holds no other entry with the same
content, no other root's history holds it, and the replaced head has left
the ref's retained list (`cut_reclaims`).

A cut discards the history the written times came from. Before cutting, the
job writes each surviving entry's last seen time into `.terrane/used`
(`carry`); an entry of a commit without parents has written time 0, so its
last seen time is unchanged by the cut (`carry_seen`).

A cut also resets the positions the GitHub Actions lookup orders candidates
by. Every surviving entry then has the position of the one remaining commit,
so among survivors a restore key picks the lesser key until a newer entry is
written; a newer entry still wins over every survivor.

## Theorems

* `retain_wellFormed`: retention keeps every lawful surface's tree well
  formed.
* `retain_removed`: only expired candidates are removed.
* `retain_keeps`: an entry that is not expired is present afterwards exactly
  when it was present before.
* `retain_twice`: a second run on the result, with the same clock, marks,
  and age, removes nothing and leaves the tree as it is.
* `reapi_forgets`, `oci_forgets`, `actions_forgets`: the three surfaces meet
  the conditions those theorems need; `ociEntries_ranked` gives the order.
* `reapi_complete`, `oci_complete`, `actions_complete`: the enumerations list
  every entry a surface holds.
* `reapi_retain_twice`, `actions_retain_twice`, `oci_retain_twice`,
  `oci_retain_wellFormed`: the general theorems, stated for each cache.
* `usedAt_mark`, `record_extends`, `lost_batch`: marks merge by taking the
  later time, and fewer marks never keep an entry longer.
* `recordUse_reapi`, `recordUse_oci`, `recordUse_actions`: recording use
  changes nothing any surface shows.
* `parent_keeps`, `cut_reclaims`, `carry_seen`: when storage is reclaimable.
-/

namespace Terrane.Cache.Retention

open Terrane.Tree (Canonical)

/-! ## Marks and age -/

/-- Use marks: entry paths with the time each was last recorded as used. -/
abbrev Marks := List (Path × Nat)

/-- The time an entry was last recorded as used; 0 when it has no mark. A
path listed twice counts with its later time. -/
def usedAt : Marks → Path → Nat
  | [], _ => 0
  | (path, time) :: rest, entry =>
    if path = entry then max time (usedAt rest entry) else usedAt rest entry

/-- Adds one mark, keeping the list in ascending path order and the later
time when the path is already marked. -/
def mark (path : Path) (time : Nat) : Marks → Marks
  | [] => [(path, time)]
  | (other, old) :: rest =>
    if path < other then (path, time) :: (other, old) :: rest
    else if path = other then (other, max old time) :: rest
    else (other, old) :: mark path time rest

/-- Merges a batch of marks. -/
def record (marks batch : Marks) : Marks :=
  batch.foldl (fun merged entry => mark entry.1 entry.2 merged) marks

/-- When an entry was last seen: written or used, whichever is later. -/
def seen (writtenAt : Path → Nat) (marks : Marks) (entry : Path) : Nat :=
  max (writtenAt entry) (usedAt marks entry)

/-- Whether an entry was last seen more than `age` before `now`. -/
def expired (age now : Nat) (writtenAt : Path → Nat) (marks : Marks) (entry : Path) : Bool :=
  decide (seen writtenAt marks entry + age < now)

/-- A mark raises its own entry's time to at least the new time and changes
no other entry. -/
theorem usedAt_mark (path : Path) (time : Nat) (marks : Marks) (entry : Path) :
    usedAt (mark path time marks) entry =
      if entry = path then max (usedAt marks path) time else usedAt marks entry := by
  induction marks with
  | nil =>
    by_cases same : entry = path
    · simp [mark, usedAt, same]
    · simp [mark, usedAt, same, Ne.symm same]
  | cons head rest ih =>
    obtain ⟨other, old⟩ := head
    simp only [mark]
    split
    · by_cases same : entry = path
      · simp only [usedAt, same, ite_true]
        omega
      · simp [usedAt, same, Ne.symm same]
    · split
      · next eq =>
        subst eq
        by_cases same : entry = path
        · simp only [usedAt, same, ite_true]
          omega
        · simp [usedAt, same, Ne.symm same]
      · next differ =>
        by_cases same : entry = path
        · subst same
          simp [usedAt, Ne.symm differ, ih]
        · simp [usedAt, ih, same]

/-- Recording use only moves times forward. -/
theorem record_extends (marks batch : Marks) (entry : Path) :
    usedAt marks entry ≤ usedAt (record marks batch) entry := by
  unfold record
  induction batch generalizing marks with
  | nil => exact Nat.le_refl _
  | cons head rest ih =>
    refine Nat.le_trans ?_ (ih (mark head.1 head.2 marks))
    rw [usedAt_mark]
    split
    · next same =>
      rw [same]
      omega
    · exact Nat.le_refl _

/-- Losing a batch of marks never keeps an entry longer: whatever is expired
with the batch recorded is expired without it. A lost batch can only make an
entry expire sooner. -/
theorem lost_batch {age now : Nat} {writtenAt : Path → Nat} {marks : Marks} (batch : Marks)
    {entry : Path} (late : expired age now writtenAt (record marks batch) entry = true) :
    expired age now writtenAt marks entry = true := by
  have grows := record_extends marks batch entry
  have late' : seen writtenAt (record marks batch) entry + age < now := of_decide_eq_true late
  refine decide_eq_true ?_
  unfold seen at late' ⊢
  omega

/-! ## The side file -/

/-- `.terrane`, the directory of side files. -/
def sideDir : Bytes := [0x2E, 0x74, 0x65, 0x72, 0x72, 0x61, 0x6E, 0x65]

/-- `used`, the file of use marks. -/
def usedFile : Bytes := [0x75, 0x73, 0x65, 0x64]

/-- A number in decimal. -/
def decimal (n : Nat) : Bytes :=
  (Nat.toDigits 10 n).map fun digit => UInt8.ofNat digit.toNat

/-- A path as text: its components joined by `/`. -/
def pathText : Path → Bytes
  | [] => []
  | [last] => last
  | first :: rest => first ++ 0x2F :: pathText rest

/-- The bytes of `.terrane/used`: for each mark, the time in decimal, a
space, the path, and a line feed. -/
def encodeMarks : Marks → Bytes
  | [] => []
  | (path, time) :: rest => decimal time ++ 0x20 :: pathText path ++ 0x0A :: encodeMarks rest

/-- The tree with a batch of marks merged into `.terrane/used`. `marks` is
what the file held. -/
def recordUse (contents : Contents) (tree : Node) (marks batch : Marks) : Node :=
  setEntry tree sideDir usedFile (contents.file (encodeMarks (record marks batch)))

/-- Recording use keeps a tree canonical. -/
theorem recordUse_canonical {contents : Contents} {tree : Node} (canon : Canonical tree)
    (marks batch : Marks) : Canonical (recordUse contents tree marks batch) :=
  canonical_setEntry canon (by decide) (by decide) (.file _ _ _)

/-- Recording use changes nothing a REAPI client sees. -/
theorem recordUse_reapi (contents : Contents) (tree : Node) (marks batch : Marks) :
    Reapi.project contents (recordUse contents tree marks batch) = Reapi.project contents tree := by
  have cas : Reapi.casDir ≠ sideDir := by decide
  have ac : Reapi.acDir ≠ sideDir := by decide
  simp [Reapi.project, recordUse, fileAt_setEntry, cas, ac]

/-- Recording use changes nothing a registry client sees. -/
theorem recordUse_oci (contents : Contents) (tree : Node) (marks batch : Marks) :
    Oci.project contents (recordUse contents tree marks batch) = Oci.project contents tree := by
  have blobs : Oci.blobsDir ≠ sideDir := by decide
  have repos : Oci.reposDir ≠ sideDir := by decide
  simp [Oci.project, recordUse, fileAt, lookup_setEntry_below, blobs, repos]

/-- Recording use changes nothing an Actions cache client sees. -/
theorem recordUse_actions (contents : Contents) (tree : Node) (marks batch : Marks) :
    Actions.project contents (recordUse contents tree marks batch) =
      Actions.project contents tree := by
  funext version key
  simp only [Actions.project, recordUse, fileAt_setEntry]
  split
  · next valid =>
    have apart : version ≠ sideDir := fun same => by
      rw [same] at valid
      revert valid
      decide
    simp [apart]
  · rfl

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
swept no later than every entry of greater rank. -/
structure Forgets (surface : Surface Foreign Op Error) (delete : Key → Op)
    (holds : Foreign → Key → Bool) (rank : Key → Nat) : Prop where
  /-- Deleting one entry leaves every other entry as present as it was. -/
  frame : ∀ key other seen seen', surface.step (delete key) seen = .ok seen' → other ≠ key →
    holds seen' other = holds seen other
  /-- A deleted entry is gone. -/
  gone : ∀ key seen seen', surface.step (delete key) seen = .ok seen' → holds seen' key = false
  /-- Deleting an entry that is not present is refused. -/
  absent : ∀ key seen, holds seen key = false → ∃ error, surface.step (delete key) seen = .error error
  /-- A present entry whose delete is refused stays refused when an entry of
  no lesser rank is deleted. -/
  pinned : ∀ key later seen seen' error, surface.step (delete key) seen = .error error →
    holds seen key = true → surface.step (delete later) seen = .ok seen' → rank key ≤ rank later →
    ∃ error', surface.step (delete key) seen' = .error error'

variable {surface : Surface Foreign Op Error} {delete : Key → Op} {holds : Foreign → Key → Bool}
  {rank : Key → Nat}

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
theorem sweep_holds (lawful : Surface.Lawful surface) (forgets : Forgets surface delete holds rank)
    (keys : List Key) {tree : Node} (wellFormed : surface.WellFormed tree) {other : Key}
    (untouched : other ∉ keys) :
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
      rw [ih (lawful.preserves _ _ _ wellFormed applied) notLater]
      exact forgets.frame key other _ _ (step_of_apply lawful wellFormed applied) differ
    | error refusal =>
      simp only [sweep, applied]
      exact ih wellFormed notLater

/-- A delete of this key would be refused by this tree. -/
def Refused (surface : Surface Foreign Op Error) (delete : Key → Op) (tree : Node) (key : Key) :
    Prop :=
  ∃ error, surface.apply (delete key) tree = .error error

/-- An entry that was just deleted cannot be deleted again. -/
theorem deleted_refused (lawful : Surface.Lawful surface) (forgets : Forgets surface delete holds rank)
    {tree next : Node} (wellFormed : surface.WellFormed tree) {key : Key}
    (applied : surface.apply (delete key) tree = .ok next) : Refused surface delete next key := by
  have gone := forgets.gone key _ _ (step_of_apply lawful wellFormed applied)
  exact (refused_iff lawful (lawful.preserves _ _ _ wellFormed applied) _).mpr
    (forgets.absent key _ gone)

/-- A refused delete stays refused when a later entry of the sweep is
deleted. -/
theorem refused_persists (lawful : Surface.Lawful surface)
    (forgets : Forgets surface delete holds rank) {tree next : Node}
    (wellFormed : surface.WellFormed tree) {key later : Key}
    (refused : Refused surface delete tree key)
    (applied : surface.apply (delete later) tree = .ok next) (ordered : rank key ≤ rank later) :
    Refused surface delete next key := by
  have stepped := step_of_apply lawful wellFormed applied
  have wellFormedNext := lawful.preserves _ _ _ wellFormed applied
  refine (refused_iff lawful wellFormedNext _).mpr ?_
  cases held : holds (surface.project tree) key with
  | true =>
    obtain ⟨error, refusal⟩ := (refused_iff lawful wellFormed _).mp refused
    exact forgets.pinned key later _ _ error refusal held stepped ordered
  | false =>
    have differ : key ≠ later := fun same => by
      obtain ⟨error, refusal⟩ := refused
      rw [same, applied] at refusal
      cases refusal
    refine forgets.absent key _ ?_
    rw [forgets.frame later key _ _ stepped differ]
    exact held

/-- After a sweep in rank order, every delete it issued or skipped is
refused. `done` holds the keys already passed. -/
theorem sweep_refuses (lawful : Surface.Lawful surface) (forgets : Forgets surface delete holds rank) :
    ∀ (keys : List Key) (tree : Node) (done : List Key), surface.WellFormed tree →
      keys.Pairwise (fun a b => rank a ≤ rank b) →
      (∀ key ∈ done, Refused surface delete tree key ∧ ∀ later ∈ keys, rank key ≤ rank later) →
      ∀ key, key ∈ done ∨ key ∈ keys →
        Refused surface delete (sweep surface.apply delete keys tree).2 key := by
  intro keys
  induction keys with
  | nil =>
    intro tree done _ _ passed key mem
    rcases mem with inDone | inKeys
    · exact (passed key inDone).1
    · cases inKeys
  | cons head rest ih =>
    intro tree done wellFormed sorted passed key mem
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
      refine ih tree (head :: done) wellFormed sortedRest (fun other inDone => ?_) key place
      rcases List.mem_cons.mp inDone with same | old
      · rw [same]
        exact ⟨⟨refusal, applied⟩, below⟩
      · exact ⟨(passed other old).1, fun later inRest =>
          (passed other old).2 later (List.mem_cons_of_mem _ inRest)⟩
    | ok next =>
      simp only [sweep, applied]
      refine ih next (head :: done) (lawful.preserves _ _ _ wellFormed applied) sortedRest
        (fun other inDone => ?_) key place
      rcases List.mem_cons.mp inDone with same | old
      · rw [same]
        exact ⟨deleted_refused lawful forgets wellFormed applied, below⟩
      · exact ⟨refused_persists lawful forgets wellFormed (passed other old).1 applied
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
theorem retain_keeps (lawful : Surface.Lawful surface) (forgets : Forgets surface delete holds rank)
    (expired : Key → Bool) (candidates : List Key) {tree : Node}
    (wellFormed : surface.WellFormed tree) {key : Key} (young : expired key = false) :
    holds (surface.project (retain surface.apply delete expired candidates tree).2) key =
      holds (surface.project tree) key :=
  sweep_holds lawful forgets _ wellFormed fun mem => by
    rw [(List.mem_filter.mp mem).2] at young
    cases young

/-- Running retention twice in a row changes nothing the second time. The
first run's candidates list every entry the surface holds, in rank order;
the second run may be given any candidates at all. With the same clock,
marks, and age it removes nothing and returns the tree it was given. -/
theorem retain_twice (lawful : Surface.Lawful surface) (forgets : Forgets surface delete holds rank)
    (expired : Key → Bool) {candidates : List Key} {tree : Node}
    (wellFormed : surface.WellFormed tree)
    (sorted : candidates.Pairwise (fun a b => rank a ≤ rank b))
    (complete : ∀ key, holds (surface.project tree) key = true → key ∈ candidates)
    (again : List Key) :
    retain surface.apply delete expired again
        (retain surface.apply delete expired candidates tree).2 =
      ([], (retain surface.apply delete expired candidates tree).2) := by
  refine sweep_noop _ _ _ _ fun key mem => ?_
  have late := (List.mem_filter.mp mem).2
  by_cases swept : key ∈ candidates.filter expired
  · exact sweep_refuses lawful forgets _ tree [] wellFormed (List.Pairwise.filter _ sorted)
      (fun _ inDone => nomatch inDone) key (.inr swept)
  · have wellFormedAfter := retain_wellFormed lawful delete expired candidates wellFormed
    refine (refused_iff lawful wellFormedAfter _).mpr (forgets.absent key _ ?_)
    have same := sweep_holds lawful forgets (candidates.filter expired) wellFormed swept
    cases held : holds (surface.project tree) key with
    | false => exact same.trans held
    | true => exact absurd (List.mem_filter.mpr ⟨complete key held, late⟩) swept

end Sweep

/-! ## The REAPI cache -/

/-- An entry of the REAPI cache. -/
inductive ReapiEntry where
  /-- The blob `cas/<hash>`. -/
  | blob (hash : Bytes)
  /-- The action result `ac/<action>`. -/
  | result (action : Bytes)
  deriving DecidableEq, Repr

/-- The entry's path in the tree. Marks and written times are kept by it. -/
def ReapiEntry.path : ReapiEntry → Path
  | .blob hash => [Reapi.casDir, hash]
  | .result action => [Reapi.acDir, action]

/-- The write that forgets an entry. -/
def reapiDelete : ReapiEntry → Reapi.Op
  | .blob hash => .evictBlob hash
  | .result action => .evictResult action

/-- Whether a client sees the entry. -/
def reapiHolds (store : Reapi.Store) : ReapiEntry → Bool
  | .blob hash => (store.blob hash).isSome
  | .result action => (store.result action).isSome

/-- Every entry of the tree: the names in `cas/`, then the names in `ac/`. -/
def reapiEntries (tree : Node) : List ReapiEntry :=
  (dirAt tree [Reapi.casDir]).map (fun entry => .blob entry.1) ++
    (dirAt tree [Reapi.acDir]).map fun entry => .result entry.1

/-- The REAPI cache's deletes are free: none is refused while its entry is
present, and none disturbs another entry. -/
theorem reapi_forgets (contents : Contents) :
    Forgets (Reapi.surface contents) reapiDelete reapiHolds (fun _ => 0) where
  frame := by
    intro key other seen seen' stepped differ
    cases key <;> simp only [Reapi.surface, reapiDelete, Reapi.step] at stepped <;>
      split at stepped <;> cases stepped <;> cases other <;>
      simp only [reapiHolds, assign] <;> split <;> simp_all
  gone := by
    intro key seen seen' stepped
    cases key <;> simp only [Reapi.surface, reapiDelete, Reapi.step] at stepped <;>
      split at stepped <;> cases stepped <;> simp [reapiHolds, assign]
  absent := by
    intro key seen missing
    cases key <;> simp only [reapiHolds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none]
      at missing <;> exact ⟨.notFound, by simp [Reapi.surface, reapiDelete, Reapi.step, missing]⟩
  pinned := by
    intro key later seen seen' error refusal held
    cases key <;> simp only [Reapi.surface, reapiDelete, Reapi.step] at refusal <;>
      split at refusal <;> simp_all [reapiHolds]

/-- The enumeration lists every entry a client sees. -/
theorem reapi_complete (contents : Contents) (tree : Node) (key : ReapiEntry)
    (held : reapiHolds (Reapi.project contents tree) key = true) : key ∈ reapiEntries tree := by
  cases key with
  | blob hash =>
    simp only [reapiHolds, Reapi.project, fileAt] at held
    have located := find_dirAt tree [Reapi.casDir] hash
    simp only [List.cons_append, List.nil_append] at located
    rw [← located] at held
    cases entry : Tree.find hash (dirAt tree [Reapi.casDir]) with
    | none => simp [entry, bytesOf] at held
    | some node =>
      exact List.mem_append_left _ (List.mem_map.mpr ⟨(hash, node), Tree.mem_of_find entry, rfl⟩)
  | result action =>
    simp only [reapiHolds, Reapi.project, fileAt] at held
    have located := find_dirAt tree [Reapi.acDir] action
    simp only [List.cons_append, List.nil_append] at located
    rw [← located] at held
    cases entry : Tree.find action (dirAt tree [Reapi.acDir]) with
    | none => simp [entry, bytesOf] at held
    | some node =>
      exact List.mem_append_right _ (List.mem_map.mpr ⟨(action, node), Tree.mem_of_find entry, rfl⟩)

/-- Retention of a REAPI cache: the removed entries and the tree to commit. -/
def reapiRetain (contents : Contents) (age now : Nat) (writtenAt : Path → Nat) (marks : Marks)
    (tree : Node) : List ReapiEntry × Node :=
  retain (Reapi.apply contents) reapiDelete (fun key => expired age now writtenAt marks key.path)
    (reapiEntries tree) tree

/-- A second retention of a REAPI cache removes nothing. -/
theorem reapi_retain_twice (contents : Contents) (age now : Nat) (writtenAt : Path → Nat)
    (marks : Marks) {tree : Node} (wellFormed : Reapi.WellFormed contents tree) :
    reapiRetain contents age now writtenAt marks
        (reapiRetain contents age now writtenAt marks tree).2 =
      ([], (reapiRetain contents age now writtenAt marks tree).2) :=
  retain_twice (Reapi.lawful contents) (reapi_forgets contents) _ wellFormed
    (List.pairwise_of_forall fun _ _ => Nat.le_refl 0) (reapi_complete contents tree) _

/-! ## The GitHub Actions cache -/

/-- An entry of the Actions cache: a version and a key. -/
abbrev ActionsEntry := Bytes × Bytes

/-- The entry's path in the tree. -/
def actionsPath (entry : ActionsEntry) : Path :=
  [entry.1, entry.2]

/-- The write that forgets an entry. -/
def actionsDelete (entry : ActionsEntry) : Actions.Op :=
  .evict entry.1 entry.2

/-- Whether a client sees the entry. -/
def actionsHolds (caches : Actions.Caches) (entry : ActionsEntry) : Bool :=
  (caches entry.1 entry.2).isSome

/-- Every entry of the tree: each name one level below each top-level
directory. Names that are not cache entries are listed too; their delete is
refused and skipped. -/
def actionsEntries (tree : Node) : List ActionsEntry :=
  (dirAt tree []).flatMap fun version => (dirAt version.2 []).map fun entry => (version.1, entry.1)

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
theorem actions_complete (contents : Contents) (tree : Node) (key : ActionsEntry)
    (held : actionsHolds (Actions.project contents tree) key = true) :
    key ∈ actionsEntries tree := by
  obtain ⟨version, name⟩ := key
  simp only [actionsHolds, Actions.project] at held
  split at held
  · simp only [fileAt] at held
    have below := lookup_below tree [] version [name]
    simp only [List.nil_append] at below
    rw [below] at held
    cases top : Tree.find version (dirAt tree []) with
    | none => simp [top, bytesOf] at held
    | some versionNode =>
      have inner : Tree.lookup versionNode [name] = Tree.find name (dirAt versionNode []) :=
        (find_dirAt versionNode [] name).symm
      rw [top, Option.bind_some, inner] at held
      cases entry : Tree.find name (dirAt versionNode []) with
      | none => simp [entry, bytesOf] at held
      | some node =>
        exact List.mem_flatMap.mpr ⟨(version, versionNode), Tree.mem_of_find top,
          List.mem_map.mpr ⟨(name, node), Tree.mem_of_find entry, rfl⟩⟩
  · cases held

/-- Retention of an Actions cache. -/
def actionsRetain (contents : Contents) (age now : Nat) (writtenAt : Path → Nat) (marks : Marks)
    (tree : Node) : List ActionsEntry × Node :=
  retain (Actions.apply contents) actionsDelete
    (fun key => expired age now writtenAt marks (actionsPath key)) (actionsEntries tree) tree

/-- A second retention of an Actions cache removes nothing. -/
theorem actions_retain_twice (contents : Contents) (age now : Nat) (writtenAt : Path → Nat)
    (marks : Marks) {tree : Node} (canon : Canonical tree) :
    actionsRetain contents age now writtenAt marks
        (actionsRetain contents age now writtenAt marks tree).2 =
      ([], (actionsRetain contents age now writtenAt marks tree).2) :=
  retain_twice (Actions.lawful contents) (actions_forgets contents) _ canon
    (List.pairwise_of_forall fun _ _ => Nat.le_refl 0) (actions_complete contents tree) _

/-! ## The OCI registry -/

/-- An entry of the registry that ages. Tags and reference lists go with
their manifest. -/
inductive OciEntry where
  /-- The manifest `repos/<repo>/manifests/<digest>`. -/
  | manifest (repo digest : Bytes)
  /-- The blob `blobs/sha256/<hash>`. -/
  | blob (hash : Bytes)
  deriving DecidableEq, Repr

/-- The entry's path in the tree. -/
def OciEntry.path : OciEntry → Path
  | .manifest repo digest => [Oci.reposDir, repo, Oci.manifestsDir, digest]
  | .blob hash => [Oci.blobsDir, Oci.sha256Dir, hash]

/-- The write that deletes an entry. -/
def ociDelete : OciEntry → Oci.Op
  | .manifest repo digest => .deleteManifest repo digest
  | .blob hash => .deleteBlob hash

/-- Whether a client sees the entry. -/
def ociHolds (registry : Oci.Registry) : OciEntry → Bool
  | .manifest repo digest => (registry.manifest repo digest).isSome
  | .blob hash => (registry.blob hash).isSome

/-- Manifests are swept before blobs. -/
def ociRank : OciEntry → Nat
  | .manifest _ _ => 0
  | .blob _ => 1

/-- Every entry of the tree: the manifests of every repository, then the
blobs. -/
def ociEntries (tree : Node) : List OciEntry :=
  ((dirAt tree [Oci.reposDir]).flatMap fun repo =>
      (dirAt repo.2 [Oci.manifestsDir]).map fun entry => .manifest repo.1 entry.1) ++
    (Oci.blobEntries tree).map fun entry => .blob entry.1

/-- The enumeration is in sweep order. -/
theorem ociEntries_ranked (tree : Node) :
    (ociEntries tree).Pairwise fun a b => ociRank a ≤ ociRank b := by
  have manifests : ∀ key ∈ (dirAt tree [Oci.reposDir]).flatMap (fun repo =>
      (dirAt repo.2 [Oci.manifestsDir]).map fun entry => OciEntry.manifest repo.1 entry.1),
      ociRank key = 0 := by
    intro key mem
    obtain ⟨repo, _, inRepo⟩ := List.mem_flatMap.mp mem
    obtain ⟨entry, _, rfl⟩ := List.mem_map.mp inRepo
    rfl
  have blobs : ∀ key ∈ (Oci.blobEntries tree).map (fun entry => OciEntry.blob entry.1),
      ociRank key = 1 := by
    intro key mem
    obtain ⟨entry, _, rfl⟩ := List.mem_map.mp mem
    rfl
  refine List.pairwise_append.mpr ⟨?_, ?_, fun a inA b inB => ?_⟩
  · exact List.Pairwise.imp_of_mem (fun {a b} inA inB _ => by
      rw [manifests a inA, manifests b inB]
      exact Nat.le_refl _)
      (List.pairwise_of_forall (R := fun _ _ => True) fun _ _ => trivial)
  · exact List.Pairwise.imp_of_mem (fun {a b} inA inB _ => by
      rw [blobs a inA, blobs b inB]
      exact Nat.le_refl _)
      (List.pairwise_of_forall (R := fun _ _ => True) fun _ _ => trivial)
  · rw [manifests a inA, blobs b inB]
    omega

/-- The registry's deletes meet retention's conditions. A blob's delete is
refused while a manifest references it, and deleting other blobs does not
lift that. -/
theorem oci_forgets (contents : Contents) :
    Forgets (Oci.surface contents) ociDelete ociHolds ociRank where
  frame := by
    intro key other seen seen' stepped differ
    cases key with
    | manifest repo digest =>
      simp only [Oci.surface, ociDelete, Oci.step] at stepped
      split at stepped
      · split at stepped
        · cases stepped
          cases other with
          | manifest r d =>
            have apart : ¬ (r = repo ∧ d = digest) := fun same => differ (by rw [same.1, same.2])
            simp [ociHolds, apart]
          | blob hash => rfl
        · cases stepped
      · cases stepped
    | blob hash =>
      simp only [Oci.surface, ociDelete, Oci.step] at stepped
      split at stepped
      · split at stepped
        · cases stepped
        · cases stepped
          cases other with
          | manifest r d => rfl
          | blob other =>
            have apart : other ≠ hash := fun same => differ (by rw [same])
            simp [ociHolds, assign, apart]
      · cases stepped
  gone := by
    intro key seen seen' stepped
    cases key with
    | manifest repo digest =>
      simp only [Oci.surface, ociDelete, Oci.step] at stepped
      split at stepped
      · split at stepped
        · cases stepped
          simp [ociHolds]
        · cases stepped
      · cases stepped
    | blob hash =>
      simp only [Oci.surface, ociDelete, Oci.step] at stepped
      split at stepped
      · split at stepped
        · cases stepped
        · cases stepped
          simp [ociHolds, assign]
      · cases stepped
  absent := by
    intro key seen missing
    cases key with
    | manifest repo digest =>
      simp only [ociHolds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] at missing
      by_cases valid : validName repo = true
      · exact ⟨.manifestUnknown, by simp [Oci.surface, ociDelete, Oci.step, valid, missing]⟩
      · exact ⟨.nameInvalid, by simp [Oci.surface, ociDelete, Oci.step, valid]⟩
    | blob hash =>
      simp only [ociHolds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] at missing
      exact ⟨.blobUnknown, by simp [Oci.surface, ociDelete, Oci.step, missing]⟩
  pinned := by
    intro key later seen seen' error refusal held stepped ordered
    cases key with
    | manifest repo digest =>
      simp only [Oci.surface, ociDelete, Oci.step] at refusal ⊢
      split at refusal
      · simp only [ociHolds] at held
        split at refusal
        · cases refusal
        · next missing => simp [missing] at held
      · next invalid => exact ⟨.nameInvalid, by simp [invalid]⟩
    | blob hash =>
      cases later with
      | manifest r d => simp [ociRank] at ordered
      | blob other =>
        simp only [Oci.surface, ociDelete, Oci.step] at refusal stepped ⊢
        split at stepped
        · split at stepped
          · cases stepped
          · cases stepped
            split at refusal
            · split at refusal
              · next referenced =>
                simp only [assign]
                split
                · exact ⟨.denied, by simp [referenced]⟩
                · exact ⟨.blobUnknown, rfl⟩
              · cases refusal
            · next missing => simp [ociHolds, missing] at held
        · cases stepped

/-- The enumeration lists every entry a client sees. -/
theorem oci_complete (contents : Contents) (tree : Node) (key : OciEntry)
    (held : ociHolds (Oci.project contents tree) key = true) : key ∈ ociEntries tree := by
  cases key with
  | manifest repo digest =>
    simp only [ociHolds, Oci.project, fileAt] at held
    have below := lookup_below tree [Oci.reposDir] repo [Oci.manifestsDir, digest]
    simp only [List.cons_append, List.nil_append] at below
    rw [below] at held
    cases atRepo : Tree.find repo (dirAt tree [Oci.reposDir]) with
    | none => simp [atRepo, bytesOf] at held
    | some repoNode =>
      have inner : Tree.lookup repoNode [Oci.manifestsDir, digest] =
          Tree.find digest (dirAt repoNode [Oci.manifestsDir]) :=
        (find_dirAt repoNode [Oci.manifestsDir] digest).symm
      rw [atRepo, Option.bind_some, inner] at held
      cases entry : Tree.find digest (dirAt repoNode [Oci.manifestsDir]) with
      | none => simp [entry, bytesOf] at held
      | some node =>
        exact List.mem_append_left _ (List.mem_flatMap.mpr ⟨(repo, repoNode),
          Tree.mem_of_find atRepo, List.mem_map.mpr ⟨(digest, node), Tree.mem_of_find entry, rfl⟩⟩)
  | blob hash =>
    simp only [ociHolds, Oci.blob_eq] at held
    cases entry : Tree.find hash (Oci.blobEntries tree) with
    | none => simp [entry, bytesOf] at held
    | some node =>
      exact List.mem_append_right _ (List.mem_map.mpr ⟨(hash, node), Tree.mem_of_find entry, rfl⟩)

/-- Retention of a registry. -/
def ociRetain (contents : Contents) (age now : Nat) (writtenAt : Path → Nat) (marks : Marks)
    (tree : Node) : List OciEntry × Node :=
  retain (Oci.apply contents) ociDelete (fun key => expired age now writtenAt marks key.path)
    (ociEntries tree) tree

/-- A second retention of a registry removes nothing: a blob the first run
kept because a surviving manifest references it is kept again. -/
theorem oci_retain_twice (contents : Contents) (age now : Nat) (writtenAt : Path → Nat)
    (marks : Marks) {tree : Node} (wellFormed : Oci.WellFormed contents tree) :
    ociRetain contents age now writtenAt marks (ociRetain contents age now writtenAt marks tree).2 =
      ([], (ociRetain contents age now writtenAt marks tree).2) :=
  retain_twice (Oci.lawful contents) (oci_forgets contents) _ wellFormed (ociEntries_ranked tree)
    (oci_complete contents tree) _

/-- Retention of a registry keeps it well formed: every tag still names a
manifest and every manifest's blobs are still present. -/
theorem oci_retain_wellFormed (contents : Contents) (age now : Nat) (writtenAt : Path → Nat)
    (marks : Marks) {tree : Node} (wellFormed : Oci.WellFormed contents tree) :
    Oci.WellFormed contents (ociRetain contents age now writtenAt marks tree).2 :=
  retain_wellFormed (Oci.lawful contents) ociDelete _ _ wellFormed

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

/-- The marks a cut carries: each surviving entry with its last seen time. -/
def carry (writtenAt : Path → Nat) (marks : Marks) (survivors : List Path) : Marks :=
  survivors.map fun entry => (entry, seen writtenAt marks entry)

/-- The carried marks give an entry its last seen time. -/
theorem usedAt_carry (writtenAt : Path → Nat) (marks : Marks) (survivors : List Path) (entry : Path) :
    usedAt (carry writtenAt marks survivors) entry =
      if entry ∈ survivors then seen writtenAt marks entry else 0 := by
  induction survivors with
  | nil => rfl
  | cons head rest ih =>
    simp only [carry, List.map_cons, usedAt, List.mem_cons] at ih ⊢
    rw [ih]
    by_cases same : head = entry
    · subst same
      by_cases later : head ∈ rest <;> simp [later]
    · have differ : ¬ entry = head := fun eq => same eq.symm
      simp [same, differ]

/-- A cut does not change any surviving entry's last seen time. After it the
entry is part of a commit without parents, so its written time is 0, and its
carried mark is its former last seen time. -/
theorem carry_seen (writtenAt : Path → Nat) (marks : Marks) {survivors : List Path} {entry : Path}
    (survives : entry ∈ survivors) :
    seen (fun _ => 0) (carry writtenAt marks survivors) entry = seen writtenAt marks entry := by
  simp [seen, usedAt_carry, survives]

end Terrane.Cache.Retention
