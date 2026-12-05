import Hub.Base
import Hub.Sql.Guard

/-!
# Manifests and tags

The tag table of one registry (`oci_tags`), its history (`oci_tag_history`),
the manifest links of its repositories (`oci_repository_objects`), and the
release roots (`oci_release_roots`). A registry has many repositories, and a
blob row is shared by all of them: the same digest pushed to two
repositories is one row in `oci_blobs` with two links.

`Hub.Oci.Gc` treats tags and release roots as roots and proves nothing
reachable from one is deleted. This module specifies the writers that create
and remove those roots.

## Rules

* **A tag names a manifest linked in its own repository.** `setTag` and
  `publishTag` require the link.
* **Every change of a tag's digest writes one history row, in the same
  transaction.** Creating a tag, moving it, and deleting it each append a
  row holding the digest before and after. `Inv.history_current` says the
  newest history row of every tag name agrees with the tag table, so the
  history can be replayed to the current state and nothing changes a tag
  without leaving a row. Setting a tag to the digest it already has changes
  nothing and writes nothing.
* **Release and channel tags are immutable to manual writers.** `setTag` and
  `deleteTag` are refused on a tag of kind `release`. `publishTag` creates a
  release tag only where no tag exists. `release_tag_final` says no step of
  this module changes or removes one. (A retiring garbage-collection run
  drops them with the catalog; that is `Hub.Oci.Gc`.)
* **Deleting a manifest from a repository respects the whole registry.**
  `deleteManifest` removes one repository's link. It is refused while a tag
  or a release root *of that repository* names the digest. It stamps the
  shared blob row unreferenced only if no tag and no release root in *any*
  repository names the digest. `Inv.stamped_unrooted` is the consequence: a
  stamped digest has no root anywhere in the registry.

The last rule is where a check scoped to one repository goes wrong.
`LaxStep` is the protocol with a `deleteManifest` that stamps whenever its
own repository has no root for the digest, and `same_repository_check_stamps_tagged`
runs it: the digest is tagged in a second repository and stamped
unreferenced. Its grace is then already running while it is tagged, and
when the second repository's tag is removed later the older stamp stands
(`Hub.Oci.standalone_stamp_skips_grace` is that failure).

## What backs each guard

`link`, `setTag`, and `publishTag` add a root or a row, so they are
catalog-affecting in the sense of `Hub.Oci.Gc`: they compare the lock and
fence on the registry state row and advance the epoch. `deleteTag` and
`deleteManifest` only remove; they are quiet. Their one cross-row guard, "no
root anywhere names the digest", decides the stamp, and it is backed by
locking the digest's blob row first, which every writer that adds a root to
the digest also does.

The catalog step stamps a row that is inserted with no root
(`Hub.Oci.Gc`); `stamped` here records only the stamps these writers make.

## Theorems

* `find_filter_other`, `find_without`, `rooted_without`: lookups after the
  tags of one name are removed.
* `stampIfUnrooted_unrooted`: a stamp is only ever put on an unrooted
  digest.
* `recorded_noted_other`, `recorded_noted_same`: the newest history row of a
  name after a change to another name and to that name.
* `check_sound`, `check_complete`, `trace_reaches`: the decision accepts
  exactly the allowed steps and a replay takes only steps of the protocol.
* `guards_backed`: every guard is backed.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `stamped_has_no_root`: a stamped digest is named by no tag and no release
  root of any repository.
* `release_tag_final`: no step changes or removes a release tag.
* `move_writes_history`: a tag move appends the history row for it.
* `same_repository_check_stamps_tagged`: the counterexample.
* `registry_wide_check_spares_tagged`: the protocol on the same schedule.
-/

namespace Hub.Oci.Manifest

/-! ## State -/

/-- Who may change a tag. -/
inductive TagKind where
  /-- Written by a push or an administrator; may be moved and deleted. -/
  | manual
  /-- Written by a release or channel publication; immutable to manual
  writers. -/
  | release
  deriving DecidableEq, Repr

/-- One tag row. -/
structure Tag where
  /-- The repository. -/
  repo : Nat
  /-- The tag name. -/
  name : Nat
  /-- The manifest digest the tag names. -/
  digest : Nat
  /-- Who may change it. -/
  kind : TagKind
  deriving DecidableEq, Repr

/-- One history row: a tag's digest before and after one change. -/
structure Change where
  /-- The repository. -/
  repo : Nat
  /-- The tag name. -/
  name : Nat
  /-- The digest before, if the tag existed. -/
  before : Option Nat
  /-- The digest after, if the tag still exists. -/
  after : Option Nat
  deriving DecidableEq, Repr

/-- The tag tables of one registry. -/
structure State where
  /-- The manifest links: repository and digest. -/
  links : List (Nat × Nat)
  /-- The tags. At most one per repository and name. -/
  tags : List Tag
  /-- The tag history, newest first. -/
  history : List Change
  /-- The release roots: repository and digest. -/
  releaseRoots : List (Nat × Nat)
  /-- The digests whose shared blob row carries an unreferenced stamp. -/
  stamped : List Nat
  deriving DecidableEq, Repr

/-- A registry with no manifests. -/
def State.initial : State :=
  { links := [], tags := [], history := [], releaseRoots := [], stamped := [] }

/-- Whether a tag row is the tag `name` of `repo`. -/
def isTag (repo name : Nat) (t : Tag) : Bool :=
  t.repo == repo && t.name == name

/-- Whether a history row is about the tag `name` of `repo`. -/
def isChange (repo name : Nat) (c : Change) : Bool :=
  c.repo == repo && c.name == name

/-- The digest a tag names now, if the tag exists. -/
def current (tags : List Tag) (repo name : Nat) : Option Nat :=
  (tags.find? (isTag repo name)).map (·.digest)

/-- The digest the newest history row of a tag says it names. -/
def recorded (history : List Change) (repo name : Nat) : Option Nat :=
  match history.find? (isChange repo name) with
  | some c => c.after
  | none => none

/-- Whether any tag or release root, in any repository, names a digest. -/
def rooted (tags : List Tag) (releaseRoots : List (Nat × Nat)) (d : Nat) : Bool :=
  tags.any (fun t => t.digest == d) || releaseRoots.any (fun r => r.2 == d)

/-- Whether a tag or release root of one repository names a digest. -/
def rootedIn (tags : List Tag) (releaseRoots : List (Nat × Nat)) (repo d : Nat) : Bool :=
  tags.any (fun t => t.repo == repo && t.digest == d) || releaseRoots.contains (repo, d)

/-- The stamps after a digest may have lost its last root: it is stamped
unless a root anywhere still names it. A digest already stamped keeps the
stamp it has. -/
def stampIfUnrooted (tags : List Tag) (releaseRoots : List (Nat × Nat)) (stamped : List Nat) :
    Option Nat → List Nat
  | some d => if rooted tags releaseRoots d || stamped.contains d then stamped else d :: stamped
  | none => stamped

/-- One step of a pusher, an administrator, or a publication. -/
inductive Event where
  /-- A manifest is pushed by digest into a repository. -/
  | link (repo d : Nat)
  /-- A manual tag is created or moved. -/
  | setTag (repo name d : Nat)
  /-- A release or channel tag is created. -/
  | publishTag (repo name d : Nat)
  /-- A manual tag is deleted. -/
  | deleteTag (repo name : Nat)
  /-- A manifest is deleted from a repository. -/
  | deleteManifest (repo d : Nat)
  deriving DecidableEq, Repr

/-! ## Guards and effects -/

/-- Whether a step may happen.

* `link`: always.
* `setTag`: the manifest is linked in the repository, and the name is not a
  release tag.
* `publishTag`: the manifest is linked, and the name has no tag.
* `deleteTag`: the name has a tag, and it is not a release tag.
* `deleteManifest`: the manifest is linked, and no tag or release root of
  that repository names it. -/
def guard (s : State) : Event → Bool
  | .link _ _ => true
  | .setTag repo name d =>
    s.links.contains (repo, d) &&
      s.tags.all fun t => !(isTag repo name t && t.kind == .release)
  | .publishTag repo name d =>
    s.links.contains (repo, d) && s.tags.all fun t => !isTag repo name t
  | .deleteTag repo name =>
    s.tags.any (isTag repo name) &&
      s.tags.all fun t => !(isTag repo name t && t.kind == .release)
  | .deleteManifest repo d =>
    s.links.contains (repo, d) && !rootedIn s.tags s.releaseRoots repo d

/-- A step may happen when its guard holds. -/
def Allowed (s : State) (e : Event) : Prop :=
  guard s e = true

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  unfold Allowed; infer_instance

/-- The tags with the tag `name` of `repo` removed. -/
def without (tags : List Tag) (repo name : Nat) : List Tag :=
  tags.filter fun t => !isTag repo name t

/-- The history after a tag's digest goes from `before` to `after`: one new
row, or none when nothing changed. -/
def noted (history : List Change) (repo name : Nat) (before after : Option Nat) : List Change :=
  if before = after then history else ⟨repo, name, before, after⟩ :: history

/-- What a step does. A change of a tag's digest, its history row, and the
stamp of the digest it left are one transaction. -/
def apply (s : State) : Event → State
  | .link repo d => { s with links := (repo, d) :: s.links }
  | .setTag repo name d =>
    { s with
      tags := ⟨repo, name, d, .manual⟩ :: without s.tags repo name
      history := noted s.history repo name (current s.tags repo name) (some d)
      stamped :=
        stampIfUnrooted (⟨repo, name, d, .manual⟩ :: without s.tags repo name) s.releaseRoots
          (s.stamped.filter fun x => x != d)
          (if current s.tags repo name = some d then none else current s.tags repo name) }
  | .publishTag repo name d =>
    { s with
      tags := ⟨repo, name, d, .release⟩ :: s.tags
      history := noted s.history repo name (current s.tags repo name) (some d)
      releaseRoots := (repo, d) :: s.releaseRoots
      stamped := s.stamped.filter fun x => x != d }
  | .deleteTag repo name =>
    { s with
      tags := without s.tags repo name
      history := noted s.history repo name (current s.tags repo name) none
      stamped :=
        stampIfUnrooted (without s.tags repo name) s.releaseRoots s.stamped
          (current s.tags repo name) }
  | .deleteManifest repo d =>
    { s with
      links := s.links.filter fun l => l != (repo, d)
      stamped := stampIfUnrooted s.tags s.releaseRoots s.stamped (some d) }

/-- One step of the tag tables. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The manifest is not linked in the repository. -/
  | notLinked
  /-- The name is a release or channel tag, which manual writers may not
  change. -/
  | releaseTagImmutable
  /-- Publish: the name already has a tag. -/
  | tagExists
  /-- Delete: the name has no tag. -/
  | noSuchTag
  /-- Delete manifest: a tag or release root of the repository names it. -/
  | manifestRooted
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State) : Event → Refusal
  | .link _ _ => .notLinked
  | .setTag repo _ d => if s.links.contains (repo, d) then .releaseTagImmutable else .notLinked
  | .publishTag repo _ d => if s.links.contains (repo, d) then .tagExists else .notLinked
  | .deleteTag repo name =>
    if s.tags.any (isTag repo name) then .releaseTagImmutable else .noSuchTag
  | .deleteManifest repo d => if s.links.contains (repo, d) then .manifestRooted else .notLinked

/-- Decides whether a step is allowed, and says why not. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  if guard s e then .ok () else .error (reason s e)

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check s e = .ok ()) : Allowed s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (allowed : Allowed s e) : check s e = .ok () := by
  unfold Allowed at allowed
  simp [check, allowed]

/-- Replays steps from a state, recording for each whether it was accepted. A
refused step changes nothing and the replay continues. -/
def trace (s : State) : List Event → List (Except Refusal Unit) × State
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () => (.ok () :: (trace (apply s e) rest).1, (trace (apply s e) rest).2)
    | .error why => (.error why :: (trace s rest).1, (trace s rest).2)

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches : ∀ (events : List Event) (s : State), Star Step s (trace s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

open Hub.Sql in
/-- Every guard of every writer, with what backs it. Each writer also carries
the registry state row comparison of `Hub.Oci.guards`. -/
def guards : List GuardDecl :=
  [ ⟨"setTag", "the manifest is linked in the repository", .sharedGuardRow,
      "oci_registry_state.mutation_epoch: unlinking advances it"⟩,
    ⟨"setTag", "the name is not a release tag", .compareAndSwap,
      "oci_tags row upserted with WHERE kind = 'manual'"⟩,
    ⟨"publishTag", "the manifest is linked in the repository", .sharedGuardRow,
      "oci_registry_state.mutation_epoch"⟩,
    ⟨"publishTag", "the name has no tag", .uniqueKey, "oci_tags(repository_id, name)"⟩,
    ⟨"deleteTag", "the tag exists and is manual", .compareAndSwap, "oci_tags row deleted"⟩,
    ⟨"deleteTag", "no other root names the digest (for the stamp)", .lockedRow,
      "oci_blobs row of the digest, locked first here and by every writer that adds a root"⟩,
    ⟨"deleteManifest", "the manifest is linked", .compareAndSwap,
      "oci_repository_objects row deleted"⟩,
    ⟨"deleteManifest", "no root of the repository names it, and none anywhere for the stamp",
      .lockedRow,
      "oci_blobs row of the digest, locked first here and by every writer that adds a root"⟩ ]

/-- No guard of the tag writers is an unprotected snapshot read. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## The invariant -/

/-- What every reachable state of the tag tables satisfies. -/
structure Inv (s : State) : Prop where
  /-- A stamped digest is named by no tag and no release root of any
  repository. -/
  stamped_unrooted : ∀ d ∈ s.stamped, rooted s.tags s.releaseRoots d = false
  /-- The newest history row of every tag name agrees with the tag table. -/
  history_current : ∀ repo name, recorded s.history repo name = current s.tags repo name

/-- The empty tables satisfy the invariant. -/
theorem Inv.initial : Inv State.initial :=
  ⟨(by intro d h; cases h), fun _ _ => rfl⟩

/-- Removing the tags of one name leaves the lookup of another name
unchanged. -/
theorem find_filter_other (tags : List Tag) {repo name repo' name' : Nat}
    (other : ¬ (repo' = repo ∧ name' = name)) :
    (without tags repo name).find? (isTag repo' name') = tags.find? (isTag repo' name') := by
  induction tags with
  | nil => rfl
  | cons t rest ih =>
    unfold without at ih ⊢
    by_cases mine : isTag repo name t = true
    · have notTheirs : isTag repo' name' t = false := by
        simp only [isTag, Bool.and_eq_true, beq_iff_eq] at mine
        simp only [isTag, Bool.and_eq_false_iff, beq_eq_false_iff_ne]
        by_cases r : t.repo = repo'
        · exact .inr fun n => other ⟨r.symm.trans mine.1, n.symm.trans mine.2⟩
        · exact .inl r
      simp [List.filter, mine, List.find?, notTheirs, ih]
    · have mine' : isTag repo name t = false := by simpa using mine
      simp only [List.filter, mine', Bool.not_false, List.find?]
      cases isTag repo' name' t
      · exact ih
      · rfl

/-- After the tags of a name are removed, the name has no tag. -/
theorem find_without (tags : List Tag) (repo name : Nat) :
    (without tags repo name).find? (isTag repo name) = none := by
  simp [without, List.find?_eq_none]

/-- A digest with no root among some tags has none among fewer tags. -/
theorem rooted_without {tags : List Tag} {roots : List (Nat × Nat)} {d : Nat} (repo name : Nat)
    (h : rooted tags roots d = false) : rooted (without tags repo name) roots d = false := by
  simp only [rooted, Bool.or_eq_false_iff, List.any_eq_false] at h ⊢
  exact ⟨fun t ht => h.1 t (List.mem_filter.mp ht).1, h.2⟩

/-- The stamps after a digest may have lost its last root are all unrooted,
when the stamps before were. -/
theorem stampIfUnrooted_unrooted {tags : List Tag} {roots : List (Nat × Nat)}
    {stamped : List Nat} (old : ∀ x ∈ stamped, rooted tags roots x = false) (left : Option Nat) :
    ∀ x ∈ stampIfUnrooted tags roots stamped left, rooted tags roots x = false := by
  cases left with
  | none => exact old
  | some d =>
    intro x hx
    simp only [stampIfUnrooted] at hx
    split at hx
    · exact old x hx
    · next notRooted =>
      rcases List.mem_cons.mp hx with rfl | was
      · cases isRooted : rooted tags roots x with
        | false => rfl
        | true => simp [isRooted] at notRooted
      · exact old x was

/-- The history lookup of a name after a change to another name. -/
theorem recorded_noted_other (history : List Change) {repo name repo' name' : Nat}
    (before after : Option Nat) (other : ¬ (repo' = repo ∧ name' = name)) :
    recorded (noted history repo name before after) repo' name' = recorded history repo' name' := by
  unfold noted
  split
  · rfl
  · have skip : isChange repo' name' ⟨repo, name, before, after⟩ = false := by
      simp only [isChange, Bool.and_eq_false_iff, beq_eq_false_iff_ne]
      by_cases r : repo = repo'
      · exact .inr fun n => other ⟨r.symm, n.symm⟩
      · exact .inl r
    simp [recorded, List.find?, skip]

/-- The history lookup of a name after a change to it, given that the history
agreed with `before`. -/
theorem recorded_noted_same (history : List Change) (repo name : Nat) {before : Option Nat}
    (after : Option Nat) (agrees : recorded history repo name = before) :
    recorded (noted history repo name before after) repo name = after := by
  unfold noted
  split
  · next same => rw [agrees, same]
  · simp [recorded, List.find?, isChange]

variable {s : State}

/-- Every step preserves the invariant. -/
theorem Inv.step {t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | link repo d => exact ⟨inv.stamped_unrooted, inv.history_current⟩
  | setTag repo name d =>
    refine ⟨?_, ?_⟩
    · refine stampIfUnrooted_unrooted ?_ _
      intro x hx
      obtain ⟨was, ne⟩ := List.mem_filter.mp hx
      have old := rooted_without repo name (inv.stamped_unrooted x was)
      have ne' : ¬ d = x := fun eq => by simp [eq] at ne
      simp only [rooted, List.any_cons, Bool.or_eq_false_iff] at old ⊢
      exact ⟨⟨by simpa using ne', old.1⟩, old.2⟩
    · intro repo' name'
      by_cases same : repo' = repo ∧ name' = name
      · obtain ⟨rfl, rfl⟩ := same
        show recorded (noted s.history repo' name' _ _) repo' name' = _
        rw [recorded_noted_same _ _ _ _ (inv.history_current repo' name')]
        simp [apply, current, isTag]
      · show recorded (noted s.history repo name _ _) repo' name' =
          current (⟨repo, name, d, .manual⟩ :: without s.tags repo name) repo' name'
        rw [recorded_noted_other _ _ _ same, inv.history_current repo' name']
        have skip : isTag repo' name' ⟨repo, name, d, .manual⟩ = false := by
          simp only [isTag, Bool.and_eq_false_iff, beq_eq_false_iff_ne]
          by_cases r : repo = repo'
          · exact .inr fun n => same ⟨r.symm, n.symm⟩
          · exact .inl r
        simp [current, List.find?, skip, find_filter_other s.tags same]
  | publishTag repo name d =>
    simp only [Allowed, guard, Bool.and_eq_true, List.all_eq_true, Bool.not_eq_true'] at ok
    refine ⟨?_, ?_⟩
    · intro x hx
      obtain ⟨was, ne⟩ := List.mem_filter.mp hx
      have old := inv.stamped_unrooted x was
      have ne' : (d == x) = false := beq_eq_false_iff_ne.mpr fun eq => by simp [eq] at ne
      show rooted (⟨repo, name, d, .release⟩ :: s.tags) ((repo, d) :: s.releaseRoots) x = false
      simp only [rooted, List.any_cons, Bool.or_eq_false_iff] at old ⊢
      exact ⟨⟨ne', old.1⟩, ⟨ne', old.2⟩⟩
    · intro repo' name'
      by_cases same : repo' = repo ∧ name' = name
      · obtain ⟨rfl, rfl⟩ := same
        show recorded (noted s.history repo' name' _ _) repo' name' = _
        rw [recorded_noted_same _ _ _ _ (inv.history_current repo' name')]
        simp [apply, current, isTag]
      · show recorded (noted s.history repo name _ _) repo' name' =
          current (⟨repo, name, d, .release⟩ :: s.tags) repo' name'
        rw [recorded_noted_other _ _ _ same, inv.history_current repo' name']
        have skip : isTag repo' name' ⟨repo, name, d, .release⟩ = false := by
          simp only [isTag, Bool.and_eq_false_iff, beq_eq_false_iff_ne]
          by_cases r : repo = repo'
          · exact .inr fun n => same ⟨r.symm, n.symm⟩
          · exact .inl r
        simp [current, List.find?, skip]
  | deleteTag repo name =>
    refine ⟨?_, ?_⟩
    · exact stampIfUnrooted_unrooted
        (fun x hx => rooted_without repo name (inv.stamped_unrooted x hx)) _
    · intro repo' name'
      by_cases same : repo' = repo ∧ name' = name
      · obtain ⟨rfl, rfl⟩ := same
        show recorded (noted s.history repo' name' _ _) repo' name' = _
        rw [recorded_noted_same _ _ _ _ (inv.history_current repo' name')]
        simp [apply, current, find_without]
      · show recorded (noted s.history repo name _ _) repo' name' =
          current (without s.tags repo name) repo' name'
        rw [recorded_noted_other _ _ _ same, inv.history_current repo' name']
        simp [current, find_filter_other s.tags same]
  | deleteManifest repo d =>
    refine ⟨?_, inv.history_current⟩
    exact stampIfUnrooted_unrooted inv.stamped_unrooted (some d)

/-- The invariant holds in every state reachable from one that satisfies
it. -/
theorem Inv.reach {t : State} (run : Star Step s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => Inv.step i st) run inv

/-! ## Safety -/

/-- **A stamped digest has no root in any repository.** No tag and no
release root, of the repository that deleted the manifest or of any other,
names a digest whose blob row carries an unreferenced stamp. -/
theorem stamped_has_no_root (inv : Inv s) {d : Nat} (stamped : d ∈ s.stamped) :
    (∀ t ∈ s.tags, t.digest ≠ d) ∧ ∀ r ∈ s.releaseRoots, r.2 ≠ d := by
  have none := inv.stamped_unrooted d stamped
  simp only [rooted, Bool.or_eq_false_iff, List.any_eq_false, beq_iff_eq] at none
  exact none

/-- **Release tags are immutable here.** No step of a pusher, an
administrator, or a publication changes or removes a release tag. -/
theorem release_tag_final {t : State} (step : Step s t) {tag : Tag} (present : tag ∈ s.tags)
    (isRelease : tag.kind = .release) : tag ∈ t.tags := by
  obtain ⟨e, ok, rfl⟩ := step
  have kept : ∀ repo name,
      (s.tags.all fun t => !(isTag repo name t && t.kind == .release)) = true →
        tag ∈ without s.tags repo name := by
    intro repo name manual
    refine List.mem_filter.mpr ⟨present, ?_⟩
    have := List.all_eq_true.mp manual tag present
    simpa [isRelease] using this
  cases e with
  | link repo d => exact present
  | setTag repo name d =>
    simp only [Allowed, guard, Bool.and_eq_true] at ok
    exact List.mem_cons_of_mem _ (kept repo name ok.2)
  | publishTag repo name d => exact List.mem_cons_of_mem _ present
  | deleteTag repo name =>
    simp only [Allowed, guard, Bool.and_eq_true] at ok
    exact kept repo name ok.2
  | deleteManifest repo d => exact present

/-- **A tag move writes its history row in the same step.** After a manual
tag is set to a digest it did not have, the newest history row is that
change. -/
theorem move_writes_history {repo name d : Nat} (changed : current s.tags repo name ≠ some d) :
    (apply s (.setTag repo name d)).history =
      ⟨repo, name, current s.tags repo name, some d⟩ :: s.history := by
  simp [apply, noted, changed]

/-! ## A check scoped to one repository -/

/-- The extra step of a `deleteManifest` that looks only at its own
repository: it unlinks and stamps the shared blob row whenever that
repository has no root for the digest. -/
def LaxDelete (s t : State) : Prop :=
  ∃ repo d, guard s (.deleteManifest repo d) = true ∧
    t = { s with links := s.links.filter fun l => l != (repo, d), stamped := d :: s.stamped }

/-- The protocol plus the repository-scoped delete. -/
def LaxStep (s t : State) : Prop :=
  Step s t ∨ LaxDelete s t

/-- Digest 7 is pushed to repositories 1 and 2, and tagged in repository 2. -/
def shared : State :=
  (trace State.initial [.link 1 7, .link 2 7, .setTag 2 0 7]).2

/-- Repository 1 deletes its link with the repository-scoped check. -/
def laxDeleted : State :=
  { shared with links := shared.links.filter fun l => l != (1, 7), stamped := 7 :: shared.stamped }

/-- With a check scoped to the deleting repository, a digest that another
repository still tags is stamped unreferenced. -/
theorem same_repository_check_stamps_tagged :
    Star LaxStep State.initial laxDeleted ∧ 7 ∈ laxDeleted.stamped ∧
      current laxDeleted.tags 2 0 = some 7 := by
  refine ⟨?_, by decide, by decide⟩
  have first : Star LaxStep State.initial shared := by
    have run := trace_reaches [.link 1 7, .link 2 7, .setTag 2 0 7] State.initial
    exact Star.invariant (inv := fun t => Star LaxStep State.initial t)
      (fun _ _ reached step => .tail reached (.inl step)) run (.refl _)
  exact first.tail (.inr ⟨1, 7, by decide, rfl⟩)

/-- The protocol on the same schedule unlinks the manifest from repository 1
and stamps nothing, because repository 2 still tags the digest. -/
theorem registry_wide_check_spares_tagged :
    Allowed shared (.deleteManifest 1 7) ∧ (apply shared (.deleteManifest 1 7)).stamped = [] ∧
      (apply shared (.deleteManifest 1 7)).links = [(2, 7)] := by
  decide

end Hub.Oci.Manifest
