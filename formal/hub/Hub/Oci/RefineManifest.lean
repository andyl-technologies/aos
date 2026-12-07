import Hub.Oci.Wire
import Hub.Oci.Manifest

/-!
# Tags joined to the registry

`Hub.Oci.Manifest` specifies the tag tables of a registry on their own: who
may create, move, and delete a tag, and what history each change writes.
`Hub.Oci.Gc` specifies the registry those tags protect: a tag is a *root*,
and nothing reachable from a root is deleted. This module puts the two in one
state and proves they agree, so that "a tag keeps its manifest" is a theorem
about the tag table an administrator sees and not only about an abstract
root.

## The joined state

`State` is the shared registry with its write requests (`Hub.Oci.Wire`) and
the tag tables (`Hub.Oci.Manifest.State`), verbatim. A step is either

* `own e now`: a pusher, an administrator, or a publication takes step `e`
  of `Hub.Oci.Manifest` at its own clock reading `now`. Its transaction
  carries the registry statements `statements` lists, and commits only if the
  tag tables allow `e` *and* the registry allows every statement; or
* `wire x`: any other party takes a step of the registry. The tag tables
  follow it where the registry removes what they describe (`follow`).

## Which registry statements a tag writer carries

Tag roots are counted by digest: the registry holds the root
`(tag, 0, d)` exactly while some tag, in any repository, names `d`, and the
root `(release, 0, d)` exactly while some release root names `d`. So:

* `link`: no statement. The step requires the digest to be catalogued.
* `setTag` to a digest the tag does not have: `addRoot (tag, 0, d)`, and then
  `dropRoot (tag, 0, old)` if the tag had a digest and no tag names it any
  more. `addRoot` compares the lock and the fence and advances the epoch;
  `dropRoot` is quiet and stamps the old digest unreferenced if that was its
  last root of any kind.
* `setTag` to the digest the tag already has: no statement. Nothing changes,
  so nothing needs the lock. (`Hub.Oci.Manifest` writes no history row for
  it either.)
* `publishTag`: `addRoot (tag, 0, d)` and `addRoot (release, 0, d)`.
* `deleteTag`: `dropRoot (tag, 0, old)` if no remaining tag names the digest.
* `deleteManifest`: no statement. A link is not a root.

## What the registry does to the tag tables

* A **retiring apply** drops the catalog-owned roots of its candidates in its
  own transaction. The same transaction deletes the tags and release roots
  that name a candidate (`prune`). It writes no history row: the registry is
  being retired, and the tag history is itself one of the roots it drops.
  `retire_drops_tag_without_history` shows the consequence, and
  `Inv.step_unless_retire` that it is the only step with that effect.
* A **finalize** removes the rows that were deleted. The links to a removed
  row are removed with it. A link is not a root, so an untagged, linked
  manifest is collected after its grace like any other row; what must not
  happen is a link left pointing at nothing.

Every other step of another party leaves the tag tables alone, and may not
write a tag or release root (`foreign`): those rows belong to the tag
writers.

## Findings

* **The stamp.** `Hub.Oci.Manifest.State.stamped` marks a digest
  unreferenced when no tag and no release root names it. The registry's
  `unreferenced_since` (`Blob.since`) is the column garbage collection reads,
  and it is set only when no root of *any* kind remains: a lease, an upload
  session, or a publication also keeps a digest. In the joined machine the
  registry column is the stamp; `stamp_has_no_tag` shows it implies what
  `Hub.Oci.Manifest.stamped_has_no_root` promised.
* **Links.** `Hub.Oci.Manifest` lets any digest be linked and lets a tag be
  set on any linked digest. The registry adds a catalog-owned root only for
  a catalogued digest. The joined machine requires a link to name a
  catalogued digest and keeps that true (`Agree.linked`), so a tag writer is
  never refused for a missing target: `setTag_allowed`, `publishTag_allowed`.
* **A tag is unique by name.** The tag table has one row per repository and
  name. `Hub.Oci.Manifest` relies on it without stating it; here it is a
  field of `Agree`, and it is what makes "the digest the tag left" one
  digest.

## What backs each guard

The tag writers' own guards are those of `Hub.Oci.Manifest.guards`. The
registry statements bring the guards of `Hub.Oci.guards`: `addRoot` compares
the lock and the fence on the registry state row it updates; `dropRoot`
deletes the root row it names. "No remaining tag names the digest", which
decides whether the root is dropped, is read under the lock on the digest's
blob row that every writer adding a root to the digest also takes.

## Theorems

* `named_iff`, `mem_without`, `current_some`, `current_none`, `named_cons`,
  `named_split`, `named_kept`: reading the tag table.
* `mem_add`, `mem_drop`, `some_add`, `some_drop`: what `addRoot` and
  `dropRoot` do to the roots and the rows.
* `run_gc`, `run_ok`: a transaction of registry statements commits exactly
  when each statement is allowed in turn.
* `apply_own`, `refines`, `stutters`: every step is zero or more steps of
  the registry, and `link` and `deleteManifest` are none.
* `drop_agrees`, `drop_frame`: the conditional `dropRoot` leaves the tag
  roots equal to the digests the tags name.
* `Agrees.frame`, `Agrees.own`, `owned_root_same`, `follow_apply`,
  `follow_other`, `Agree.initial`, `Agree.own`, `Agree.wire`, `Agree.step`,
  `Good.step`, `Good.reach`: the tag tables and the registry agree in every
  reachable state.
The remaining theorems continue this module in `Hub.Oci.RefineManifestUse`
(same namespace):

* `tables_step`, `follow_keeps_tags`, `follow_cases`, `Inv.step_unless_retire`,
  `stamped_step`: which parts of `Hub.Oci.Manifest.Inv` hold of the joined
  machine.
* `retire_drops_tag_without_history`: a retiring apply removes a tag and
  leaves its history saying it exists.
* `stamp_has_no_tag`: a row the registry has stamped unreferenced is named
  by no tag and no release root of any repository.
* `tag_reaches`, `tagged_present`, `reachable_present`: a tag protects its
  manifest and everything reachable from it.
* `link_allowed`, `deleteManifest_allowed`, `drop_runs`, `deleteTag_allowed`,
  `setTag_allowed`, `publishTag_allowed`, `publishTag_checks_lock`: when the
  registry accepts what the tag tables allow.
* `can_delete_tag`: a tag that may be deleted can be deleted, whatever the
  registry is doing.
-/

namespace Hub.Oci.Refine.Manifest

open Hub.Oci.Manifest (Tag isTag current without)

/-- The tag tables of one registry. -/
abbrev Tables := Hub.Oci.Manifest.State

/-- One step of a tag writer. -/
abbrev Write := Hub.Oci.Manifest.Event

/-! ## Reading the tag table -/

/-- Whether some tag, in any repository, names a digest. -/
def named (tags : List Tag) (d : Nat) : Bool :=
  tags.any fun t => t.digest == d

/-- A digest is named when some tag names it. -/
theorem named_iff {tags : List Tag} {d : Nat} :
    named tags d = true ↔ ∃ t ∈ tags, t.digest = d := by
  simp [named]

/-- The tags left after one name is removed are the tags of other names. -/
theorem mem_without {tags : List Tag} {repo name : Nat} {t : Tag} :
    t ∈ without tags repo name ↔ t ∈ tags ∧ isTag repo name t = false := by
  simp [without, List.mem_filter]

/-- A name that has a digest has a tag row with it. -/
theorem current_some {tags : List Tag} {repo name o : Nat}
    (h : current tags repo name = some o) :
    ∃ t ∈ tags, isTag repo name t = true ∧ t.digest = o := by
  unfold current at h
  cases found : tags.find? (isTag repo name) with
  | none => simp [found] at h
  | some t =>
    simp only [found, Option.map_some, Option.some.injEq] at h
    exact ⟨t, List.mem_of_find?_eq_some found, List.find?_some found, h⟩

/-- A name that has no digest has no tag row. -/
theorem current_none {tags : List Tag} {repo name : Nat} (h : current tags repo name = none) :
    ∀ t ∈ tags, isTag repo name t = false := by
  unfold current at h
  cases found : tags.find? (isTag repo name) with
  | none =>
    intro t ht
    simpa using List.find?_eq_none.mp found t ht
  | some t => simp [found] at h

/-- The digests named by a tag list with one more tag. -/
theorem named_cons {a : Tag} {tags : List Tag} {x : Nat} :
    (∃ t ∈ a :: tags, t.digest = x) ↔ a.digest = x ∨ ∃ t ∈ tags, t.digest = x := by
  simp

/-- With one row per name, the digests the tags name are the digest of one
name together with the digests the other names have. -/
theorem named_split {tags : List Tag} {repo name o : Nat}
    (unique : ∀ t ∈ tags, ∀ u ∈ tags, t.repo = u.repo → t.name = u.name → t.digest = u.digest)
    (h : current tags repo name = some o) (x : Nat) :
    (∃ t ∈ tags, t.digest = x) ↔ x = o ∨ ∃ t ∈ without tags repo name, t.digest = x := by
  obtain ⟨row, present, mine, rfl⟩ := current_some h
  simp only [isTag, Bool.and_eq_true, beq_iff_eq] at mine
  constructor
  · rintro ⟨t, ht, rfl⟩
    cases theirs : isTag repo name t with
    | true =>
      simp only [isTag, Bool.and_eq_true, beq_iff_eq] at theirs
      exact .inl (unique t ht row present (theirs.1.trans mine.1.symm) (theirs.2.trans mine.2.symm))
    | false => exact .inr ⟨t, mem_without.mpr ⟨ht, theirs⟩, rfl⟩
  · rintro (rfl | ⟨t, ht, rfl⟩)
    · exact ⟨row, present, rfl⟩
    · exact ⟨t, (mem_without.mp ht).1, rfl⟩

/-- A name with no tag row contributes no digest. -/
theorem named_kept {tags : List Tag} {repo name : Nat} (h : current tags repo name = none)
    (x : Nat) :
    (∃ t ∈ tags, t.digest = x) ↔ ∃ t ∈ without tags repo name, t.digest = x := by
  constructor
  · rintro ⟨t, ht, rfl⟩
    exact ⟨t, mem_without.mpr ⟨ht, current_none h t ht⟩, rfl⟩
  · rintro ⟨t, ht, rfl⟩
    exact ⟨t, (mem_without.mp ht).1, rfl⟩

/-! ## The registry statements of a tag writer -/

/-- The statement that removes the tag root of a digest a tag just left, if
no tag in the table after the change names it. -/
def dropIfUnnamed (tags : List Tag) (o now : Nat) : List Oci.Event :=
  if named tags o then [] else [.dropRoot .tag 0 o now]

/-- The registry statements the transaction of a tag writer carries, in
order. `now` is the writer's clock reading, which stamps a digest that lost
its last root. -/
def statements (m : Tables) (now : Nat) : Write → List Oci.Event
  | .link _ _ => []
  | .setTag repo name d =>
    match current m.tags repo name with
    | some o =>
      if o = d then []
      else
        .addRoot .tag 0 d ::
          dropIfUnnamed (⟨repo, name, d, .manual⟩ :: without m.tags repo name) o now
    | none => [.addRoot .tag 0 d]
  | .publishTag _ _ d => [.addRoot .tag 0 d, .addRoot .release 0 d]
  | .deleteTag repo name =>
    match current m.tags repo name with
    | some o => dropIfUnnamed (without m.tags repo name) o now
    | none => []
  | .deleteManifest _ _ => []

/-- The statements as steps of the registry with its requests. -/
def emit (m : Tables) (now : Nat) (e : Write) : List Wire.Event :=
  (statements m now e).map .gc

/-- What a tag writer reads from the registry beyond its statements: a link
names a catalogued digest. -/
def extra (reg : Oci.State) : Write → Bool
  | .link _ d => (reg.blobs d).isSome
  | _ => true

/-- Whether each statement of a list is allowed in turn, and none is an
object write. -/
def Runs (reg : Oci.State) : List Oci.Event → Prop
  | [] => True
  | e :: rest => Oci.guard reg e = true ∧ Wire.direct e = true ∧ Runs (Oci.apply reg e) rest

/-- A transaction of registry statements that commits leaves the requests
in flight alone and the registry as the statements leave it, one after the
other. -/
theorem run_gc :
    ∀ (es : List Oci.Event) (w w' : Wire.State), Wire.run w (es.map .gc) = some w' →
      w'.flight = w.flight ∧ w'.reg = es.foldl Oci.apply w.reg ∧ Runs w.reg es
  | [], w, w', h => by
    simp only [List.map_nil, Wire.run, Option.some.injEq] at h
    subst h
    exact ⟨rfl, rfl, trivial⟩
  | e :: rest, w, w', h => by
    simp only [List.map_cons, Wire.run] at h
    split at h
    · next ok =>
      simp only [Wire.guard, Bool.and_eq_true] at ok
      obtain ⟨flight, reg, runs⟩ := run_gc rest _ w' h
      exact ⟨flight, reg, ok.1, ok.2, runs⟩
    · cases h

/-- A transaction whose statements are each allowed in turn commits. -/
theorem run_ok :
    ∀ (es : List Oci.Event) (w : Wire.State), Runs w.reg es →
      (Wire.run w (es.map .gc)).isSome = true
  | [], _, _ => rfl
  | e :: rest, w, ok => by
    have first : Wire.guard w (.gc e) = true := by simp [Wire.guard, ok.1, ok.2.1]
    simp only [List.map_cons, Wire.run, first, ite_true]
    exact run_ok rest (Wire.apply w (.gc e)) ok.2.2

/-! ## The joined machine -/

/-- The shared registry and the tag tables. -/
structure State where
  /-- The registry and its write requests in flight. -/
  wire : Wire.State
  /-- The links, tags, tag history, and release roots. -/
  tables : Tables

/-- An empty registry with no manifests. -/
def State.initial : State :=
  { wire := Wire.State.initial, tables := Hub.Oci.Manifest.State.initial }

/-- One step of the joined machine. -/
inductive Event where
  /-- A tag writer takes a step of `Hub.Oci.Manifest` at its own clock
  reading. -/
  | own (e : Write) (now : Nat)
  /-- Any other party takes a step of the registry. -/
  | wire (x : Wire.Event)
  deriving DecidableEq, Repr

/-- Whether a root kind is written by the tag writers. -/
def owned : RootKind → Bool
  | .tag | .release => true
  | _ => false

/-- Which registry steps another party may take: all but adding or removing
a tag root or a release root. Those rows belong to the tag writers. -/
def foreign : Wire.Event → Bool
  | .gc (.addRoot kind _ _) => !owned kind
  | .gc (.dropRoot kind _ _ _) => !owned kind
  | _ => true

/-- The tag tables after a retiring run takes its candidates: the tags and
release roots that name a candidate are deleted. No history row is
written. -/
def prune (candidates : List Nat) (m : Tables) : Tables :=
  { m with
    tags := m.tags.filter fun t => !candidates.contains t.digest
    releaseRoots := m.releaseRoots.filter fun r => !candidates.contains r.2 }

/-- How the tag tables follow one step of another party. A retiring apply
deletes the tags and release roots of its candidates; a finalize deletes the
links to rows it removed; nothing else touches the tables. `after` is the
registry after the step. -/
def follow (after : Wire.State) : Wire.Event → Tables → Tables
  | .gc (.apply r _), m =>
    match after.reg.runs r with
    | some run => if run.retire then prune run.candidates m else m
    | none => m
  | .gc (.finalize _), m =>
    { m with links := m.links.filter fun l => (after.reg.blobs l.2).isSome }
  | _, m => m

/-- Whether a step may happen.

* `own e now`: the tag tables allow `e`, a link names a catalogued digest,
  and the registry allows every statement of the transaction in turn.
* `wire x`: the registry allows `x`, and `x` writes no tag or release
  root. -/
def Allowed (s : State) : Event → Prop
  | .own e now =>
    Hub.Oci.Manifest.Allowed s.tables e ∧ extra s.wire.reg e = true ∧
      (Wire.run s.wire (emit s.tables now e)).isSome = true
  | .wire x => Wire.Allowed s.wire x ∧ foreign x = true

/-- Whether a step is allowed is decided by evaluating its guards. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> (simp only [Allowed]; infer_instance)

/-- What a step does. A tag writer's change to the tables and its registry
statements are one transaction. -/
def apply (s : State) : Event → State
  | .own e now =>
    match Wire.run s.wire (emit s.tables now e) with
    | some w => { wire := w, tables := Hub.Oci.Manifest.apply s.tables e }
    | none => s
  | .wire x => { wire := Wire.apply s.wire x, tables := follow (Wire.apply s.wire x) x s.tables }

/-- One step of the joined machine. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

variable {s : State}

/-- What an allowed step of a tag writer does: its statements commit, the
requests in flight are untouched, and the tables change as
`Hub.Oci.Manifest` says. -/
theorem apply_own {e : Write} {now : Nat} (ok : Allowed s (.own e now)) :
    ∃ w, Wire.run s.wire (emit s.tables now e) = some w ∧
      apply s (.own e now) = { wire := w, tables := Hub.Oci.Manifest.apply s.tables e } ∧
      w.flight = s.wire.flight ∧
      w.reg = (statements s.tables now e).foldl Oci.apply s.wire.reg := by
  obtain ⟨w, hw⟩ := Option.isSome_iff_exists.mp ok.2.2
  obtain ⟨flight, reg, _⟩ := run_gc _ _ _ hw
  exact ⟨w, hw, by simp only [apply, hw], flight, reg⟩

/-- **Every step is zero or more steps of the registry.** A tag writer's
step is the run of its statements; another party's step is itself. -/
theorem refines {t : State} (step : Step s t) : Star Wire.Step s.wire t.wire := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | own e now =>
    obtain ⟨w, hw, eq, _⟩ := apply_own ok
    rw [eq]
    exact Wire.run_reaches _ _ _ hw
  | wire x => exact .single ⟨x, ok.1, rfl⟩

/-- Linking a manifest and unlinking one carry no registry statement: the
registry is exactly as it was. -/
theorem stutters (now repo d : Nat) :
    (apply s (.own (.link repo d) now)).wire = s.wire ∧
      (apply s (.own (.deleteManifest repo d) now)).wire = s.wire :=
  ⟨rfl, rfl⟩

/-! ## What the statements do to the roots and the rows -/

/-- The roots after `addRoot`. -/
theorem mem_add {reg : Oci.State} {kind : RootKind} {source d : Nat} {root : Root} :
    root ∈ (Oci.apply reg (.addRoot kind source d)).roots ↔
      root = ⟨kind, source, d⟩ ∨ root ∈ reg.roots :=
  List.mem_cons

/-- The roots after `dropRoot`. -/
theorem mem_drop {reg : Oci.State} {kind : RootKind} {source d now : Nat} {root : Root} :
    root ∈ (Oci.apply reg (.dropRoot kind source d now)).roots ↔
      root ∈ reg.roots ∧ root ≠ ⟨kind, source, d⟩ := by
  show root ∈ reg.roots.filter _ ↔ _
  simp [List.mem_filter]

/-- `addRoot` neither inserts nor removes a row. -/
theorem some_add {reg : Oci.State} {kind : RootKind} {source d x : Nat} :
    ((Oci.apply reg (.addRoot kind source d)).blobs x).isSome = (reg.blobs x).isSome := by
  show ((reg.blobs x).map _).isSome = _
  simp

/-- `dropRoot` neither inserts nor removes a row. -/
theorem some_drop {reg : Oci.State} {kind : RootKind} {source d now x : Nat} :
    ((Oci.apply reg (.dropRoot kind source d now)).blobs x).isSome = (reg.blobs x).isSome := by
  show ((reg.blobs x).map _).isSome = _
  simp

/-- After the conditional `dropRoot`, the tag roots are exactly the digests
the tags name, given that before it they were those digests and the digest a
tag just left. -/
theorem drop_agrees {reg : Oci.State} {tags : List Tag} {o now : Nat}
    (h : ∀ x, (⟨.tag, 0, x⟩ : Root) ∈ reg.roots ↔ x = o ∨ ∃ t ∈ tags, t.digest = x) (x : Nat) :
    (⟨.tag, 0, x⟩ : Root) ∈ ((dropIfUnnamed tags o now).foldl Oci.apply reg).roots ↔
      ∃ t ∈ tags, t.digest = x := by
  unfold dropIfUnnamed
  split
  · next still =>
    rw [List.foldl_nil, h x]
    constructor
    · rintro (rfl | other)
      · exact named_iff.mp still
      · exact other
    · exact .inr
  · next gone =>
    rw [List.foldl_cons, List.foldl_nil, mem_drop, h x]
    constructor
    · rintro ⟨rfl | other, differs⟩
      · exact absurd rfl differs
      · exact other
    · intro other
      refine ⟨.inr other, ?_⟩
      intro same
      have : x = o := by simpa using same
      subst this
      exact gone (named_iff.mpr other)

/-- The conditional `dropRoot` leaves the release roots and the rows as they
were. -/
theorem drop_frame (reg : Oci.State) (tags : List Tag) (o now : Nat) :
    (∀ x, (⟨.release, 0, x⟩ : Root) ∈ ((dropIfUnnamed tags o now).foldl Oci.apply reg).roots ↔
        (⟨.release, 0, x⟩ : Root) ∈ reg.roots) ∧
      ∀ x, (((dropIfUnnamed tags o now).foldl Oci.apply reg).blobs x).isSome =
        (reg.blobs x).isSome := by
  unfold dropIfUnnamed
  split
  · exact ⟨fun _ => Iff.rfl, fun _ => rfl⟩
  · refine ⟨fun x => ?_, fun x => some_drop⟩
    rw [List.foldl_cons, List.foldl_nil, mem_drop]
    simp

/-! ## Agreement -/

/-- The tag tables and a registry agree. -/
structure Agrees (reg : Oci.State) (m : Tables) : Prop where
  /-- The registry holds the tag root of a digest exactly while some tag, in
  any repository, names it. -/
  tagRoot : ∀ d, (⟨.tag, 0, d⟩ : Root) ∈ reg.roots ↔ ∃ t ∈ m.tags, t.digest = d
  /-- The registry holds the release root of a digest exactly while some
  release root row names it. -/
  releaseRoot : ∀ d,
    (⟨.release, 0, d⟩ : Root) ∈ reg.roots ↔ ∃ r ∈ m.releaseRoots, r.2 = d
  /-- Every linked digest is catalogued. -/
  linked : ∀ l ∈ m.links, (reg.blobs l.2).isSome = true
  /-- A repository has one tag row per name: two rows of one name agree. -/
  unique : ∀ t ∈ m.tags, ∀ u ∈ m.tags, t.repo = u.repo → t.name = u.name → t.digest = u.digest

/-- The joined state agrees. -/
def Agree (s : State) : Prop :=
  Agrees s.wire.reg s.tables

/-- Agreement depends only on the tag and release roots and on which rows
exist. -/
theorem Agrees.frame {reg reg' : Oci.State} {m : Tables} (h : Agrees reg m)
    (tag : ∀ d, (⟨.tag, 0, d⟩ : Root) ∈ reg'.roots ↔ (⟨.tag, 0, d⟩ : Root) ∈ reg.roots)
    (release : ∀ d,
      (⟨.release, 0, d⟩ : Root) ∈ reg'.roots ↔ (⟨.release, 0, d⟩ : Root) ∈ reg.roots)
    (rows : ∀ x, (reg.blobs x).isSome = true → (reg'.blobs x).isSome = true) : Agrees reg' m :=
  ⟨fun d => (tag d).trans (h.tagRoot d), fun d => (release d).trans (h.releaseRoot d),
    fun l hl => rows l.2 (h.linked l hl), h.unique⟩

/-- A tag writer's step keeps the tables and the registry in agreement: the
statements it carries change the roots exactly as its change to the tags
requires. -/
theorem Agrees.own {reg : Oci.State} {m : Tables} (h : Agrees reg m) {e : Write} (now : Nat)
    (ok : Hub.Oci.Manifest.Allowed m e) (catalogued : extra reg e = true) :
    Agrees ((statements m now e).foldl Oci.apply reg) (Hub.Oci.Manifest.apply m e) := by
  cases e with
  | link repo d =>
    refine ⟨h.tagRoot, h.releaseRoot, ?_, h.unique⟩
    intro l hl
    rcases List.mem_cons.mp hl with rfl | old
    · exact catalogued
    · exact h.linked l old
  | deleteManifest repo d =>
    exact ⟨h.tagRoot, h.releaseRoot, fun l hl => h.linked l (List.mem_filter.mp hl).1, h.unique⟩
  | setTag repo name d =>
    -- One row per name survives: the new row replaces every row of its name.
    have unique : ∀ t ∈ (⟨repo, name, d, .manual⟩ : Tag) :: without m.tags repo name,
        ∀ u ∈ (⟨repo, name, d, .manual⟩ : Tag) :: without m.tags repo name,
        t.repo = u.repo → t.name = u.name → t.digest = u.digest := by
      intro t ht u hu sameRepo sameName
      rcases List.mem_cons.mp ht with rfl | told <;> rcases List.mem_cons.mp hu with rfl | uold
      · rfl
      · have := (mem_without.mp uold).2
        simp [isTag, ← sameRepo, ← sameName] at this
      · have := (mem_without.mp told).2
        simp [isTag, sameRepo, sameName] at this
      · exact h.unique t (mem_without.mp told).1 u (mem_without.mp uold).1 sameRepo sameName
    cases hcur : current m.tags repo name with
    | none =>
      have st : statements m now (.setTag repo name d) = [.addRoot .tag 0 d] := by
        simp only [statements, hcur]
      rw [st]
      refine ⟨?_, ?_, fun l hl => some_add.trans (h.linked l hl), unique⟩
      · intro x
        show (⟨.tag, 0, x⟩ : Root) ∈ (Oci.apply reg (.addRoot .tag 0 d)).roots ↔
          ∃ t ∈ (⟨repo, name, d, .manual⟩ : Tag) :: without m.tags repo name, t.digest = x
        rw [mem_add, named_cons, h.tagRoot x, named_kept hcur x]
        simp [eq_comm]
      · intro x
        show (⟨.release, 0, x⟩ : Root) ∈ (Oci.apply reg (.addRoot .tag 0 d)).roots ↔ _
        rw [mem_add]
        simp only [Root.mk.injEq, reduceCtorEq, false_and, false_or]
        exact h.releaseRoot x
    | some o =>
      by_cases same : o = d
      · subst same
        have st : statements m now (.setTag repo name o) = [] := by
          simp only [statements, hcur, ite_true]
        rw [st]
        refine ⟨?_, h.releaseRoot, h.linked, unique⟩
        intro x
        show (⟨.tag, 0, x⟩ : Root) ∈ reg.roots ↔
          ∃ t ∈ (⟨repo, name, o, .manual⟩ : Tag) :: without m.tags repo name, t.digest = x
        rw [named_cons, h.tagRoot x, named_split h.unique hcur x]
        simp [eq_comm]
      · have st : statements m now (.setTag repo name d) =
            .addRoot .tag 0 d ::
              dropIfUnnamed (⟨repo, name, d, .manual⟩ :: without m.tags repo name) o now := by
          simp only [statements, hcur, same, ite_false]
        rw [st, List.foldl_cons]
        obtain ⟨release, rows⟩ := drop_frame (Oci.apply reg (.addRoot .tag 0 d))
          (⟨repo, name, d, .manual⟩ :: without m.tags repo name) o now
        refine ⟨?_, ?_, ?_, unique⟩
        · refine drop_agrees ?_
          intro x
          rw [mem_add, named_cons, h.tagRoot x, named_split h.unique hcur x]
          simp only [Root.mk.injEq, true_and]
          constructor
          · rintro (rfl | rfl | other)
            · exact .inr (.inl rfl)
            · exact .inl rfl
            · exact .inr (.inr other)
          · rintro (rfl | rfl | other)
            · exact .inr (.inl rfl)
            · exact .inl rfl
            · exact .inr (.inr other)
        · intro x
          refine (release x).trans ?_
          rw [mem_add]
          simp only [Root.mk.injEq, reduceCtorEq, false_and, false_or]
          exact h.releaseRoot x
        · intro l hl
          rw [rows l.2]
          exact some_add.trans (h.linked l hl)
  | publishTag repo name d =>
    simp only [Hub.Oci.Manifest.Allowed, Hub.Oci.Manifest.guard, Bool.and_eq_true,
      List.all_eq_true, Bool.not_eq_true'] at ok
    refine ⟨?_, ?_, fun l hl => some_add.trans (some_add.trans (h.linked l hl)), ?_⟩
    · intro x
      show (⟨.tag, 0, x⟩ : Root) ∈
          (Oci.apply (Oci.apply reg (.addRoot .tag 0 d)) (.addRoot .release 0 d)).roots ↔
        ∃ t ∈ (⟨repo, name, d, .release⟩ : Tag) :: m.tags, t.digest = x
      rw [mem_add, mem_add, named_cons, h.tagRoot x]
      simp [eq_comm]
    · intro x
      show (⟨.release, 0, x⟩ : Root) ∈
          (Oci.apply (Oci.apply reg (.addRoot .tag 0 d)) (.addRoot .release 0 d)).roots ↔
        ∃ r ∈ (repo, d) :: m.releaseRoots, r.2 = x
      rw [mem_add, mem_add, h.releaseRoot x]
      simp [eq_comm]
    · intro t ht u hu sameRepo sameName
      rcases List.mem_cons.mp ht with rfl | told <;> rcases List.mem_cons.mp hu with rfl | uold
      · rfl
      · have := ok.2 u uold
        simp [isTag, ← sameRepo, ← sameName] at this
      · have := ok.2 t told
        simp [isTag, sameRepo, sameName] at this
      · exact h.unique t told u uold sameRepo sameName
  | deleteTag repo name =>
    have unique : ∀ t ∈ without m.tags repo name, ∀ u ∈ without m.tags repo name,
        t.repo = u.repo → t.name = u.name → t.digest = u.digest :=
      fun t ht u hu => h.unique t (mem_without.mp ht).1 u (mem_without.mp hu).1
    cases hcur : current m.tags repo name with
    | none =>
      have st : statements m now (.deleteTag repo name) = [] := by
        simp only [statements, hcur]
      rw [st]
      exact ⟨fun x => (h.tagRoot x).trans (named_kept hcur x), h.releaseRoot, h.linked, unique⟩
    | some o =>
      have st : statements m now (.deleteTag repo name) =
          dropIfUnnamed (without m.tags repo name) o now := by
        simp only [statements, hcur]
      rw [st]
      obtain ⟨release, rows⟩ := drop_frame reg (without m.tags repo name) o now
      refine ⟨?_, fun x => (release x).trans (h.releaseRoot x), ?_, unique⟩
      · exact drop_agrees fun x => (h.tagRoot x).trans (named_split h.unique hcur x)
      · intro l hl
        rw [rows l.2]
        exact h.linked l hl

/-- A step of another party that is not an apply leaves every tag root and
every release root as it was. -/
theorem owned_root_same {reg : Oci.State} {e : Oci.Event} (allowed : foreign (.gc e) = true)
    (notApply : ∀ r now, e ≠ .apply r now) {kind : RootKind} (mine : owned kind = true)
    (d : Nat) :
    (⟨kind, 0, d⟩ : Root) ∈ (Oci.apply reg e).roots ↔ (⟨kind, 0, d⟩ : Root) ∈ reg.roots := by
  constructor
  · intro after
    rcases root_added after with old | eq
    · exact old
    · subst eq
      simp [foreign, mine] at allowed
  · intro before
    rcases root_kept (e := e) before with kept | ⟨now, eq⟩ | ⟨r, now, _, eq, _⟩
    · exact kept
    · subst eq
      simp [foreign, mine] at allowed
    · exact absurd eq (notApply r now)

/-- What the tables do when another party applies a run. -/
theorem follow_apply {reg : Oci.State} {r now : Nat} {run : Run} (hr : reg.runs r = some run)
    (flight : List (Nat × Nat)) (m : Tables) :
    follow ⟨Oci.apply reg (.apply r now), flight⟩ (.gc (.apply r now)) m =
      if run.retire then prune run.candidates m else m := by
  simp [follow, apply_apply hr]

/-- A step of another party that is neither an apply nor a finalize leaves
the tables alone. -/
theorem follow_other {after : Wire.State} {e : Oci.Event} (m : Tables)
    (notApply : ∀ r now, e ≠ .apply r now) (notFinalize : ∀ r, e ≠ .finalize r) :
    follow after (.gc e) m = m := by
  cases e <;>
    first
    | rfl
    | exact absurd rfl (notApply _ _)
    | exact absurd rfl (notFinalize _)

/-- An empty registry and empty tables agree. -/
theorem Agree.initial : Agree State.initial :=
  ⟨(by intro d; simp [State.initial, Wire.State.initial, Oci.State.initial,
      Hub.Oci.Manifest.State.initial]),
    (by intro d; simp [State.initial, Wire.State.initial, Oci.State.initial,
      Hub.Oci.Manifest.State.initial]),
    (by intro l h; cases h), (by intro t h; cases h)⟩

/-- A tag writer's step preserves agreement. -/
theorem Agree.own (agree : Agree s) {e : Write} {now : Nat} (ok : Allowed s (.own e now)) :
    Agree (apply s (.own e now)) := by
  obtain ⟨w, _, eq, _, reg⟩ := apply_own ok
  rw [eq]
  show Agrees w.reg _
  rw [reg]
  exact Agrees.own agree now ok.1 ok.2.1

/-- A step of another party preserves agreement: it writes no tag or release
root, a retiring apply takes the tags of its candidates with their roots, and
a finalize takes the links of the rows it removes. -/
theorem Agree.wire (inv : Oci.Inv s.wire.reg) (agree : Agree s) {x : Wire.Event}
    (ok : Allowed s (.wire x)) : Agree (apply s (.wire x)) := by
  obtain ⟨okWire, allowed⟩ := ok
  cases x with
  | send d p => exact agree
  | lapse => exact agree
  | land =>
    show Agrees (Wire.apply s.wire .land).reg s.tables
    simp only [Wire.apply]
    split
    · next p d rest _ =>
      have frame : (Oci.apply s.wire.reg (Wire.landing s.wire.reg p d)).roots = s.wire.reg.roots ∧
          (Oci.apply s.wire.reg (Wire.landing s.wire.reg p d)).blobs = s.wire.reg.blobs := by
        unfold Wire.landing
        split
        · simp only [Oci.apply]
          split <;> exact ⟨rfl, rfl⟩
        · exact ⟨rfl, rfl⟩
      exact agree.frame (fun d => by rw [frame.1]) (fun d => by rw [frame.1])
        (fun x h => by rw [frame.2]; exact h)
    · exact agree
  | gc e =>
    simp only [Wire.Allowed, Wire.guard, Bool.and_eq_true] at okWire
    obtain ⟨okGc, _⟩ := okWire
    by_cases isApply : ∃ r now, e = .apply r now
    · obtain ⟨r, now, rfl⟩ := isApply
      obtain ⟨_, _, run, hr, _⟩ := guard_apply okGc
      show Agrees (Oci.apply s.wire.reg (.apply r now))
        (follow ⟨Oci.apply s.wire.reg (.apply r now), s.wire.flight⟩ (.gc (.apply r now)) s.tables)
      rw [follow_apply hr, apply_apply hr]
      cases retiring : run.retire with
      | false =>
        simp only [Bool.false_eq_true, ite_false]
        exact agree.frame (fun d => by simp) (fun d => by simp)
          (fun x h => by
            show ((s.wire.reg.blobs x).map _).isSome = true
            simpa using h)
      | true =>
        simp only [ite_true]
        refine ⟨?_, ?_, ?_, ?_⟩
        · intro d
          show (⟨.tag, 0, d⟩ : Root) ∈ s.wire.reg.roots.filter _ ↔
            ∃ t ∈ s.tables.tags.filter _, t.digest = d
          simp only [List.mem_filter, RootKind.catalogOwned, Bool.true_and,
            Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not, agree.tagRoot d]
          constructor
          · rintro ⟨⟨t, ht, rfl⟩, out⟩
            exact ⟨t, ⟨ht, out⟩, rfl⟩
          · rintro ⟨t, ⟨ht, out⟩, rfl⟩
            exact ⟨⟨t, ht, rfl⟩, out⟩
        · intro d
          show (⟨.release, 0, d⟩ : Root) ∈ s.wire.reg.roots.filter _ ↔
            ∃ r ∈ s.tables.releaseRoots.filter _, r.2 = d
          simp only [List.mem_filter, RootKind.catalogOwned, Bool.true_and,
            Bool.not_eq_true', List.contains_eq_mem, decide_eq_false_iff_not,
            agree.releaseRoot d]
          constructor
          · rintro ⟨⟨t, ht, rfl⟩, out⟩
            exact ⟨t, ⟨ht, out⟩, rfl⟩
          · rintro ⟨t, ⟨ht, out⟩, rfl⟩
            exact ⟨⟨t, ht, rfl⟩, out⟩
        · intro l hl
          show ((s.wire.reg.blobs l.2).map _).isSome = true
          simpa using agree.linked l hl
        · exact fun t ht u hu =>
            agree.unique t (List.mem_filter.mp ht).1 u (List.mem_filter.mp hu).1
    · have notApply : ∀ r now, e ≠ .apply r now := fun r now eq => isApply ⟨r, now, eq⟩
      by_cases isFinalize : ∃ r, e = .finalize r
      · obtain ⟨r, rfl⟩ := isFinalize
        obtain ⟨_, run, hr, _⟩ := guard_finalize okGc
        have roots : (Oci.apply s.wire.reg (.finalize r)).roots = s.wire.reg.roots := by
          rw [apply_finalize hr]
        exact ⟨fun d => by
            show (⟨.tag, 0, d⟩ : Root) ∈ (Oci.apply s.wire.reg (.finalize r)).roots ↔ _
            rw [roots]
            exact agree.tagRoot d,
          fun d => by
            show (⟨.release, 0, d⟩ : Root) ∈ (Oci.apply s.wire.reg (.finalize r)).roots ↔ _
            rw [roots]
            exact agree.releaseRoot d,
          fun l hl => (List.mem_filter.mp hl).2, agree.unique⟩
      · have notFinalize : ∀ r, e ≠ .finalize r := fun r eq => isFinalize ⟨r, eq⟩
        show Agrees (Oci.apply s.wire.reg e)
          (follow ⟨Oci.apply s.wire.reg e, s.wire.flight⟩ (.gc e) s.tables)
        rw [follow_other _ notApply notFinalize]
        refine agree.frame (owned_root_same allowed notApply rfl)
          (owned_root_same allowed notApply rfl) ?_
        intro x present
        obtain ⟨row, hb⟩ := Option.isSome_iff_exists.mp present
        rcases row_kept inv okGc hb with ⟨after, ha, _⟩ | ⟨⟨r, eq⟩, _⟩
        · simp [ha]
        · exact absurd eq (notFinalize r)

/-- Every step preserves agreement. -/
theorem Agree.step {t : State} (inv : Oci.Inv s.wire.reg) (agree : Agree s) (step : Step s t) :
    Agree t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | own e now => exact agree.own ok
  | wire x => exact agree.wire inv ok

/-- What holds of every reachable joined state: the registry invariant and
agreement. -/
def Good (s : State) : Prop :=
  Oci.Inv s.wire.reg ∧ Agree s

/-- Every step preserves the registry invariant and agreement. -/
theorem Good.step {t : State} (good : Good s) (step : Step s t) : Good t :=
  ⟨Wire.Inv.wire (refines step) good.1, good.2.step good.1 step⟩

/-- The registry invariant and agreement hold in every state reachable from
the empty registry with empty tables. -/
theorem Good.reach {t : State} (run : Star Step State.initial t) : Good t :=
  Star.invariant (inv := Good) (fun _ _ good step => good.step step) run
    ⟨Oci.Inv.initial, Agree.initial⟩

end Hub.Oci.Refine.Manifest
