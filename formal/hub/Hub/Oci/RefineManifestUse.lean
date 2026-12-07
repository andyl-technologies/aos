import Hub.Oci.RefineManifest

/-!
# The tag tables joined to the registry: what follows from agreement

`Hub.Oci.RefineManifest` defines the tag tables joined to the registry and
proves that the two agree in every reachable state. This module continues
it, in the same namespace, with what that agreement gives:

* which parts of the tag tables' own invariant (`Hub.Oci.Manifest.Inv`) hold
  of the joined machine, and the one that does not: a retiring apply removes
  a tag without writing a history row;
* what a tag protects: a tagged manifest and every child it names are
  `active` and present;
* when the registry accepts what the tag tables allow: deletes always, and
  tag writes whenever the registry is unlocked;
* the exit: a tag can always be deleted.

The findings these theorems record are described in the opening of
`Hub.Oci.RefineManifest`.

## Theorems

* `tables_step`, `follow_keeps_tags`, `follow_cases`,
  `Inv.step_unless_retire`, `stamped_step`,
  `retire_drops_tag_without_history`, `stamp_has_no_tag`, `tag_reaches`,
  `reachable_present`, `tagged_present`, `link_allowed`,
  `deleteManifest_allowed`, `drop_runs`, `deleteTag_allowed`,
  `setTag_allowed`, `publishTag_allowed`, `publishTag_checks_lock`,
  `can_delete_tag`.
-/

namespace Hub.Oci.Refine.Manifest

open Hub.Oci
open Hub.Oci.Manifest (Tag isTag current without)

variable {s : State}

/-! ## Which parts of the tag-table invariant hold -/

/-- A tag writer's step is a step of `Hub.Oci.Manifest` on the tables. -/
theorem tables_step {e : Write} {now : Nat} (ok : Allowed s (.own e now)) :
    Hub.Oci.Manifest.Step s.tables (apply s (.own e now)).tables := by
  obtain ⟨w, _, eq, _⟩ := apply_own ok
  rw [eq]
  exact ⟨e, ok.1, rfl⟩

/-- A step of another party that is not an apply leaves the tags, the
history, the release roots, and the stamps as they were. -/
theorem follow_keeps_tags (after : Wire.State) {x : Wire.Event} (m : Tables)
    (notApply : ∀ r now, x ≠ .gc (.apply r now)) :
    (follow after x m).tags = m.tags ∧ (follow after x m).history = m.history ∧
      (follow after x m).releaseRoots = m.releaseRoots ∧
      (follow after x m).stamped = m.stamped := by
  cases x with
  | gc e =>
    cases e <;>
      first
      | exact ⟨rfl, rfl, rfl, rfl⟩
      | exact absurd rfl (notApply _ _)
  | send d p => exact ⟨rfl, rfl, rfl, rfl⟩
  | land => exact ⟨rfl, rfl, rfl, rfl⟩
  | lapse => exact ⟨rfl, rfl, rfl, rfl⟩

/-- A step of another party leaves the tables alone, or deletes the tags and
release roots of some digests, or deletes some links. -/
theorem follow_cases (after : Wire.State) (x : Wire.Event) (m : Tables) :
    follow after x m = m ∨ (∃ candidates, follow after x m = prune candidates m) ∨
      ∃ keep, follow after x m = { m with links := m.links.filter keep } := by
  cases x with
  | gc e =>
    cases e <;>
      first
      | exact .inl rfl
      | exact .inr (.inr ⟨_, rfl⟩)
      | skip
    simp only [follow]
    split
    · split
      · exact .inr (.inl ⟨_, rfl⟩)
      · exact .inl rfl
    · exact .inl rfl
  | send d p => exact .inl rfl
  | land => exact .inl rfl
  | lapse => exact .inl rfl

/-- **The whole tag-table invariant survives every step but a retiring
apply.** Stamps stay unrooted and the newest history row of every tag name
agrees with the tag table, through every step of a tag writer and every step
of another party that is not the apply of a run. -/
theorem Inv.step_unless_retire {e : Event} (inv : Hub.Oci.Manifest.Inv s.tables)
    (ok : Allowed s e) (notApply : ∀ r now, e ≠ .wire (.gc (.apply r now))) :
    Hub.Oci.Manifest.Inv (apply s e).tables := by
  cases e with
  | own e now => exact inv.step (tables_step ok)
  | wire x =>
    obtain ⟨tags, history, release, stamped⟩ :=
      follow_keeps_tags (Wire.apply s.wire x) s.tables
        (fun r now eq => notApply r now (congrArg Event.wire eq))
    refine ⟨?_, ?_⟩
    · show ∀ d ∈ (follow _ x s.tables).stamped,
        Hub.Oci.Manifest.rooted (follow _ x s.tables).tags (follow _ x s.tables).releaseRoots d =
          false
      rw [tags, release, stamped]
      exact inv.stamped_unrooted
    · show ∀ repo name, Hub.Oci.Manifest.recorded (follow _ x s.tables).history repo name =
        current (follow _ x s.tables).tags repo name
      rw [tags, history]
      exact inv.history_current

/-- **A stamped digest stays unrooted through every step,** a retiring apply
included: no tag and no release root names a digest the tag writers stamped,
because a retiring apply only removes tags and release roots. -/
theorem stamped_step {t : State}
    (stamps : ∀ d ∈ s.tables.stamped,
      Hub.Oci.Manifest.rooted s.tables.tags s.tables.releaseRoots d = false)
    (history : ∀ repo name,
      Hub.Oci.Manifest.recorded s.tables.history repo name = current s.tables.tags repo name)
    (step : Step s t) :
    ∀ d ∈ t.tables.stamped,
      Hub.Oci.Manifest.rooted t.tables.tags t.tables.releaseRoots d = false := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | own e now =>
    exact (Hub.Oci.Manifest.Inv.step ⟨stamps, history⟩ (tables_step ok)).stamped_unrooted
  | wire x =>
    show ∀ d ∈ (follow _ x s.tables).stamped,
      Hub.Oci.Manifest.rooted (follow _ x s.tables).tags (follow _ x s.tables).releaseRoots d =
        false
    rcases follow_cases (Wire.apply s.wire x) x s.tables with same | ⟨c, pruned⟩ | ⟨keep, fewer⟩
    · rw [same]
      exact stamps
    · rw [pruned]
      intro d hd
      have old := stamps d hd
      simp only [Hub.Oci.Manifest.rooted, Bool.or_eq_false_iff, List.any_eq_false] at old ⊢
      exact ⟨fun t ht => old.1 t (List.mem_filter.mp ht).1,
        fun r hr => old.2 r (List.mem_filter.mp hr).1⟩
    · rw [fewer]
      exact stamps

/-- Digest 7 is pushed to repository 1 and tagged there. -/
def tagged : Tables :=
  (Hub.Oci.Manifest.trace Hub.Oci.Manifest.State.initial [.link 1 7, .setTag 1 0 7]).2

/-- **A retiring apply removes a tag and leaves its history saying it
exists.** After a retiring run takes digest 7, the tag table has no tag for
the name, and the newest history row of the name still says it names
digest 7. The retirement writes no history row: the history is one of the
roots it drops. -/
theorem retire_drops_tag_without_history :
    current (prune [7] tagged).tags 1 0 = none ∧
      Hub.Oci.Manifest.recorded (prune [7] tagged).history 1 0 = some 7 := by
  decide

/-! ## What a tag protects -/

/-- **A row the registry has stamped unreferenced has no tag and no release
root in any repository.** The registry stamps a row only when its last root
of any kind is gone, and every tag and every release root is a root. -/
theorem stamp_has_no_tag (inv : Oci.Inv s.wire.reg) (agree : Agree s) {d : Nat} {row : Blob}
    (hb : s.wire.reg.blobs d = some row) (stamped : row.since.isSome = true) :
    (∀ t ∈ s.tables.tags, t.digest ≠ d) ∧ ∀ r ∈ s.tables.releaseRoots, r.2 ≠ d := by
  have unrooted : rooted s.wire.reg.roots d = false := by
    cases isRooted : rooted s.wire.reg.roots d with
    | false => rfl
    | true =>
      rw [inv.grace.rooted_unstamped d row hb isRooted] at stamped
      cases stamped
  have none : ∀ root ∈ s.wire.reg.roots, root.digest ≠ d := by
    intro root hr eq
    rw [rooted_iff.mpr ⟨root, hr, eq⟩] at unrooted
    cases unrooted
  constructor
  · intro t ht eq
    exact none _ ((agree.tagRoot d).mpr ⟨t, ht, eq⟩) rfl
  · intro r hr eq
    exact none _ ((agree.releaseRoot d).mpr ⟨r, hr, eq⟩) rfl

/-- The manifest a tag names is reachable in the registry. -/
theorem tag_reaches (agree : Agree s) {t : Tag} (present : t ∈ s.tables.tags) :
    Reachable s.wire.reg t.digest :=
  .root (rooted_iff.mpr ⟨_, (agree.tagRoot t.digest).mpr ⟨t, present, rfl⟩, rfl⟩)

/-- **Nothing reachable is deleted,** in the joined machine: in every state
reached from the empty registry, a catalogued digest reachable from a root
is active and its object is on every placement the catalog records. -/
theorem reachable_present {t : State} (run : Star Step State.initial t) {d : Nat} {row : Blob}
    (reach : Reachable t.wire.reg d) (hb : t.wire.reg.blobs d = some row) :
    row.lifecycle = .active ∧ ∀ p ∈ row.placed, (t.wire.reg.store p d).isSome = true := by
  have inv := (Good.reach run).1
  have live := reachable_active inv reach row hb
  exact ⟨live, fun p hp => kept_present inv hb (by rw [live]; decide) hp⟩

/-- **A tag protects its manifest and everything the manifest names.** In
every reachable state, the manifest named by a tag of any repository is
active and present on every placement the catalog records, and so is every
digest that manifest names, whatever collection runs were planned, applied,
or finished before or after the tag was written. -/
theorem tagged_present {t : State} (run : Star Step State.initial t) {tag : Tag}
    (present : tag ∈ t.tables.tags) {manifest : Blob}
    (hb : t.wire.reg.blobs tag.digest = some manifest) :
    (manifest.lifecycle = .active ∧
        ∀ p ∈ manifest.placed, (t.wire.reg.store p tag.digest).isSome = true) ∧
      ∀ c ∈ manifest.children, ∃ child, t.wire.reg.blobs c = some child ∧
        child.lifecycle = .active ∧ ∀ p ∈ child.placed, (t.wire.reg.store p c).isSome = true := by
  obtain ⟨inv, agree⟩ := Good.reach run
  have reach := tag_reaches agree present
  refine ⟨reachable_present run reach hb, ?_⟩
  intro c hc
  obtain ⟨child, hchild, _⟩ := reachable_child_catalogued inv reach hb hc
  obtain ⟨live, stored⟩ := reachable_present run (.edge reach hb hc) hchild
  exact ⟨child, hchild, live, stored⟩

/-! ## When the registry accepts what the tag tables allow -/

/-- A link is accepted exactly when its digest is catalogued: it carries no
statement, so neither the lock nor the fence can refuse it. -/
theorem link_allowed (now repo d : Nat) :
    Allowed s (.own (.link repo d) now) ↔ (s.wire.reg.blobs d).isSome = true :=
  ⟨fun ok => ok.2.1, fun catalogued => ⟨rfl, catalogued, rfl⟩⟩

/-- Unlinking a manifest is never refused by the registry. -/
theorem deleteManifest_allowed {repo d : Nat}
    (ok : Hub.Oci.Manifest.Allowed s.tables (.deleteManifest repo d)) (now : Nat) :
    Allowed s (.own (.deleteManifest repo d) now) :=
  ⟨ok, rfl, rfl⟩

/-- The conditional `dropRoot` is allowed whenever the root it would remove
is there. -/
theorem drop_runs {reg : Oci.State} (tags : List Tag) {o : Nat} (now : Nat)
    (present : (⟨.tag, 0, o⟩ : Root) ∈ reg.roots) : Runs reg (dropIfUnnamed tags o now) := by
  unfold dropIfUnnamed
  split
  · trivial
  · exact ⟨by simpa [Oci.guard] using present, rfl, trivial⟩

/-- **Deleting a tag is never refused by the registry.** Its one statement
removes a root, which is quiet: no lock and no fence is compared, so a tag
can be deleted while a collection run is applying or a deletion holds the
fence. -/
theorem deleteTag_allowed (agree : Agree s) {repo name : Nat}
    (ok : Hub.Oci.Manifest.Allowed s.tables (.deleteTag repo name)) (now : Nat) :
    Allowed s (.own (.deleteTag repo name) now) := by
  refine ⟨ok, rfl, run_ok _ _ ?_⟩
  cases hcur : current s.tables.tags repo name with
  | none =>
    simp only [statements, hcur]
    trivial
  | some o =>
    simp only [statements, hcur]
    obtain ⟨t, present, _, rfl⟩ := current_some hcur
    exact drop_runs _ now ((agree.tagRoot t.digest).mpr ⟨t, present, rfl⟩)

/-- **Setting a tag is refused only for the lock or the fence.** When the
tag tables allow it and the registry is unlocked, every statement is
allowed: the target is catalogued because it is linked. -/
theorem setTag_allowed (agree : Agree s) {repo name d : Nat}
    (ok : Hub.Oci.Manifest.Allowed s.tables (.setTag repo name d))
    (free : s.wire.reg.unlocked = true) (now : Nat) :
    Allowed s (.own (.setTag repo name d) now) := by
  have isLinked : (repo, d) ∈ s.tables.links := by
    simp only [Hub.Oci.Manifest.Allowed, Hub.Oci.Manifest.guard, Bool.and_eq_true,
      List.contains_iff_mem] at ok
    exact ok.1
  have catalogued := agree.linked (repo, d) isLinked
  have add : Oci.guard s.wire.reg (.addRoot .tag 0 d) = true := by
    simp only [Oci.guard, free, Bool.true_and, Bool.or_eq_true]
    exact .inr catalogued
  refine ⟨ok, rfl, run_ok _ _ ?_⟩
  cases hcur : current s.tables.tags repo name with
  | none =>
    simp only [statements, hcur]
    exact ⟨add, rfl, trivial⟩
  | some o =>
    simp only [statements, hcur]
    split
    · trivial
    · obtain ⟨t, present, _, rfl⟩ := current_some hcur
      exact ⟨add, rfl,
        drop_runs _ now (mem_add.mpr (.inr ((agree.tagRoot t.digest).mpr ⟨t, present, rfl⟩)))⟩

/-- **Publishing a release tag is refused only for the lock or the fence.** -/
theorem publishTag_allowed (agree : Agree s) {repo name d : Nat}
    (ok : Hub.Oci.Manifest.Allowed s.tables (.publishTag repo name d))
    (free : s.wire.reg.unlocked = true) (now : Nat) :
    Allowed s (.own (.publishTag repo name d) now) := by
  have isLinked : (repo, d) ∈ s.tables.links := by
    simp only [Hub.Oci.Manifest.Allowed, Hub.Oci.Manifest.guard, Bool.and_eq_true,
      List.contains_iff_mem] at ok
    exact ok.1
  have catalogued := agree.linked (repo, d) isLinked
  refine ⟨ok, rfl, run_ok _ _ ⟨?_, rfl, ?_, rfl, trivial⟩⟩
  · simp only [Oci.guard, free, Bool.true_and, Bool.or_eq_true]
    exact .inr catalogued
  · have still : (Oci.apply s.wire.reg (.addRoot .tag 0 d)).unlocked = true := free
    simp only [Oci.guard, still, Bool.true_and, Bool.or_eq_true]
    exact .inr (some_add.trans catalogued)

/-- A publication commits only with the lock and the fence free: its
statements compare them on the registry state row. -/
theorem publishTag_checks_lock {repo name d now : Nat}
    (ok : Allowed s (.own (.publishTag repo name d) now)) :
    s.wire.reg.lock = none ∧ s.wire.reg.fence = none := by
  obtain ⟨w, hw⟩ := Option.isSome_iff_exists.mp ok.2.2
  obtain ⟨_, _, first, _⟩ := run_gc _ _ _ hw
  simp only [Oci.guard, Bool.and_eq_true, State.unlocked_iff] at first
  exact first.1

/-! ## Exits -/

/-- **A tag that may be deleted can be deleted,** whatever the registry is
doing: from any state in which the tables and the registry agree, a manual
tag is removed in one step, with no lock to wait for. -/
theorem can_delete_tag (agree : Agree s) {repo name : Nat}
    (ok : Hub.Oci.Manifest.Allowed s.tables (.deleteTag repo name)) (now : Nat) :
    CanReach Step (fun t => current t.tables.tags repo name = none) s := by
  have allowed := deleteTag_allowed agree ok now
  refine CanReach.after ⟨_, allowed, rfl⟩ (CanReach.now ?_)
  obtain ⟨w, _, eq, _⟩ := apply_own allowed
  rw [eq]
  show current (without s.tables.tags repo name) repo name = none
  simp [current, Hub.Oci.Manifest.find_without]

end Hub.Oci.Refine.Manifest
