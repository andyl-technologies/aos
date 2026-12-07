import Hub.Retention.Selector

/-!
# Selection is stable under re-indexing

A retention refresh evaluates a selector against a snapshot of the
registry's releases. Re-indexing a registry rewrites that table: rows come
back in a different order, with different incidental columns, and rows for
releases that are not yet verified or whose artifact snapshot is incomplete
come and go. None of that may change what a subscription retains. This
module proves it: a successful evaluation depends only on the set of
verified releases with complete snapshots, and on the channels.

## Design

* **Two snapshots have the same content** (`SameContent`) when their
  channels are equal and their usable releases (verified, with a complete
  snapshot) are the same collection in any order. Rows that are not usable
  are unconstrained.
* **A successful evaluation selects the same roots in both**
  (`evaluate_stable`). Roots are compared as a set: the order of root
  reasons carries no meaning, and the refresh stores them keyed by reason.
  `recent_releases` is stronger: it selects the same list in the same
  order.
* **Refusal is not covered, deliberately.** `semver` and `all_releases`
  refuse when a release they name has no complete snapshot. Whether such a
  row exists is exactly what differs between two snapshots with the same
  usable content, so one may refuse where the other succeeds. A refusal
  retains the previous refresh; it never selects a different set.
* **Exact tags need unique tags.** A `releases` term and a channel target
  name a release by tag. The registry stores at most one usable release
  per tag; with two, which one a tag names would depend on row order. The
  theorem takes uniqueness as a hypothesis, and `duplicate_tag_unstable`
  shows it is needed.

## What an implementer must do

Read releases and channels in one snapshot. Keep the unique constraint on
the tag of a verified release. Do not let any column other than those of
`Release` influence selection.

## Theorems

* `usable_mem_iff`: two snapshots with the same content have the same
  usable releases.
* `recent_usable_only`: `recent_releases` reads only usable releases.
* `recent_stable`: `recent_releases` selects the same list in both.
* `lookup_stable`: a tag names the same release in both.
* `evalTerm_stable`: one term selects the same roots in both.
* `evaluate_stable`: a selector selects the same roots in both.
* `duplicate_tag_unstable`: without unique tags, reordering changes what an
  exact tag selects.

Supporting lemmas:

* `pairwise_unique`: in a list with distinct keys, a key names one element.
* `collect_agree`: two collections whose functions agree give equal lists.
* `mapOk_ok`: a mapped success comes from a success.
* `requireUsable_collect`: a successful requirement returns its input, all
  usable.
* `candidate_usable`: a candidate is usable.
* `evalTerms_stable`: a list of terms selects the same roots in both.
-/

namespace Hub.Retention.Selector

/-- Two snapshots of a registry with the same channels and the same usable
releases, whose usable releases have distinct tags. -/
structure SameContent (first second : Registry) : Prop where
  /-- The channels are equal. -/
  channels : first.channels = second.channels
  /-- The usable releases are the same, in any order. -/
  releases : (first.releases.filter usable).Perm (second.releases.filter usable)
  /-- No two usable releases share a tag. -/
  uniqueTags : (first.releases.filter usable).Pairwise (fun a b => a.tag ≠ b.tag)

/-- Two snapshots with the same content have the same usable releases. -/
theorem usable_mem_iff {first second : Registry} (same : SameContent first second)
    (release : Release) :
    (release ∈ first.releases ∧ usable release = true) ↔
      (release ∈ second.releases ∧ usable release = true) := by
  have swap := same.releases.mem_iff (a := release)
  simpa [List.mem_filter] using swap

/-- In a list whose elements have distinct tags, a tag names one element. -/
theorem pairwise_unique {releases : List Release}
    (distinct : releases.Pairwise (fun a b => a.tag ≠ b.tag)) {a b : Release}
    (ha : a ∈ releases) (hb : b ∈ releases) (sameTag : a.tag = b.tag) : a = b := by
  induction releases with
  | nil => simp at ha
  | cons head rest ih =>
    rw [List.pairwise_cons] at distinct
    rcases List.mem_cons.mp ha with aHead | aRest
    · rcases List.mem_cons.mp hb with bHead | bRest
      · rw [aHead, bHead]
      · exact absurd (by rw [← aHead]; exact sameTag) (distinct.1 b bRest)
    · rcases List.mem_cons.mp hb with bHead | bRest
      · exact absurd (by rw [← bHead]; exact sameTag.symm) (distinct.1 a aRest)
      · exact ih distinct.2 aRest bRest

/-- A tag names the same release in both snapshots. -/
theorem lookup_stable {first second : Registry} (same : SameContent first second) {tag : Text}
    {a b : Release} (inFirst : lookup first tag = .ok a) (inSecond : lookup second tag = .ok b) :
    a = b := by
  have fa := lookup_spec inFirst
  have fb := lookup_spec inSecond
  have bFirst := (usable_mem_iff same b).mpr ⟨fb.1, fb.2.1⟩
  exact pairwise_unique same.uniqueTags (List.mem_filter.mpr ⟨fa.1, fa.2.1⟩)
    (List.mem_filter.mpr ⟨bFirst.1, bFirst.2⟩) (by rw [fa.2.2, fb.2.2])

/-- Two collections over the same inputs whose functions agree wherever both
succeed give equal lists. -/
theorem collect_agree {α β : Type} {f g : α → Except Refusal β} {values : List α}
    {left right : List β}
    (agree : ∀ a ∈ values, ∀ x y, f a = .ok x → g a = .ok y → x = y)
    (fromF : collect f values = .ok left) (fromG : collect g values = .ok right) :
    left = right := by
  induction values generalizing left right with
  | nil =>
    simp only [collect, Except.ok.injEq] at fromF fromG
    rw [← fromF, ← fromG]
  | cons a rest ih =>
    simp only [collect] at fromF fromG
    split at fromF
    · simp at fromF
    · rename_i x fa
      split at fromF
      · simp at fromF
      · rename_i xs restF
        split at fromG
        · simp at fromG
        · rename_i y ga
          split at fromG
          · simp at fromG
          · rename_i ys restG
            simp only [Except.ok.injEq] at fromF fromG
            rw [← fromF, ← fromG, agree a (by simp) x y fa ga,
              ih (fun other member => agree other (List.mem_cons_of_mem _ member)) restF restG]

/-- A mapped success comes from a success. -/
theorem mapOk_ok {α β : Type} {f : α → β} {result : Except Refusal α} {out : β}
    (mapped : mapOk f result = .ok out) : ∃ value, result = .ok value ∧ out = f value := by
  cases result with
  | error reason => simp [mapOk] at mapped
  | ok value =>
    simp only [mapOk, Except.ok.injEq] at mapped
    exact ⟨value, rfl, mapped.symm⟩

/-- A successful requirement returns its input, and every element is usable.
-/
theorem requireUsable_collect {releases out : List Release}
    (collected : collect requireUsable releases = .ok out) :
    out = releases ∧ ∀ release ∈ releases, usable release = true := by
  induction releases generalizing out with
  | nil =>
    simp only [collect, Except.ok.injEq] at collected
    exact ⟨collected.symm, by simp⟩
  | cons release rest ih =>
    simp only [collect] at collected
    split at collected
    · simp at collected
    · rename_i found required
      split at collected
      · simp at collected
      · rename_i others restOk
        simp only [Except.ok.injEq] at collected
        have head := requireUsable_spec required
        have tail := ih restOk
        refine ⟨by rw [← collected, head.1, tail.1], ?_⟩
        intro other member
        rcases List.mem_cons.mp member with isHead | later
        · rw [isHead]; exact head.2
        · exact tail.2 other later

/-- A candidate is a usable release. -/
theorem candidate_usable {includePrereleases : Bool} {release : Release} {c : Candidate}
    (isCandidate : candidate includePrereleases release = some c) : usable release = true := by
  simp only [candidate] at isCandidate
  split at isCandidate
  · rename_i holds
    simp only [Bool.and_eq_true] at holds
    exact holds.1.2
  · simp at isCandidate

/-- `recent_releases` reads only usable releases: other rows do not change
the selection. -/
theorem recent_usable_only (releases : List Release) (count : Nat) (includePrereleases : Bool) :
    recent releases count includePrereleases
      = recent (releases.filter usable) count includePrereleases := by
  have same : releases.filterMap (candidate includePrereleases)
      = (releases.filter usable).filterMap (candidate includePrereleases) := by
    induction releases with
    | nil => rfl
    | cons release rest ih =>
      cases holds : usable release with
      | true => simp [holds, List.filterMap_cons, ih]
      | false =>
        have none : candidate includePrereleases release = none := by
          cases isCandidate : candidate includePrereleases release with
          | none => rfl
          | some c => rw [candidate_usable isCandidate] at holds; simp at holds
        simp [holds, none, ih]
  simp only [recent, ranked, same]

/-- `recent_releases` selects the same list, in the same order, in both
snapshots. -/
theorem recent_stable {first second : Registry} (same : SameContent first second) (count : Nat)
    (includePrereleases : Bool) :
    recent first.releases count includePrereleases
      = recent second.releases count includePrereleases := by
  rw [recent_usable_only first.releases, recent_usable_only second.releases]
  exact recent_perm same.releases count includePrereleases

/-- One term selects the same roots in both snapshots. -/
theorem evalTerm_stable {first second : Registry} (same : SameContent first second) {term : Term}
    {a b : List Root} (inFirst : evalTerm first term = .ok a)
    (inSecond : evalTerm second term = .ok b) : ∀ root, root ∈ a ↔ root ∈ b := by
  have lookups : ∀ tags : List Text, ∀ x y, collect (lookup first) tags = .ok x →
      collect (lookup second) tags = .ok y → x = y :=
    fun tags x y fx fy => collect_agree (fun _ _ _ _ p q => lookup_stable same p q) fx fy
  cases term with
  | currentCatalog =>
    simp only [evalTerm, Except.ok.injEq] at inFirst inSecond
    rw [← inFirst, ← inSecond]; simp
  | channelTargets channels =>
    have sameFind : findChannel first = findChannel second := by
      funext name; simp only [findChannel, same.channels]
    have sameNamed : namedChannels first channels = namedChannels second channels := by
      cases channels <;> simp only [namedChannels, sameFind, same.channels]
    simp only [evalTerm, sameNamed] at inFirst inSecond
    split at inFirst
    · simp at inFirst
    · rename_i named isNamed
      rw [isNamed] at inSecond
      simp only at inSecond
      obtain ⟨x, fx, ax⟩ := mapOk_ok inFirst
      obtain ⟨y, fy, by'⟩ := mapOk_ok inSecond
      have equal : x = y := by
        refine collect_agree ?_ fx fy
        intro channel _ p q hp hq
        simp only [channelRoots] at hp hq
        obtain ⟨u, fu, pu⟩ := mapOk_ok hp
        obtain ⟨v, fv, qv⟩ := mapOk_ok hq
        rw [pu, qv, lookups channel.targets u v fu fv]
      rw [ax, by', equal]; simp
  | recentReleases count includePrereleases =>
    simp only [evalTerm, selectedReleases, selectRecent, recent_stable same] at inFirst inSecond
    rw [inFirst] at inSecond
    simp only [Except.ok.injEq] at inSecond
    rw [inSecond]; simp
  | releases tags =>
    simp only [evalTerm, selectedReleases] at inFirst inSecond
    obtain ⟨x, fx, ax⟩ := mapOk_ok inFirst
    obtain ⟨y, fy, by'⟩ := mapOk_ok inSecond
    rw [ax, by', lookups tags x y fx fy]; simp
  | semver requirement includePrereleases =>
    simp only [evalTerm, selectedReleases] at inFirst inSecond
    obtain ⟨x, fx, ax⟩ := mapOk_ok inFirst
    obtain ⟨y, fy, by'⟩ := mapOk_ok inSecond
    have hx := requireUsable_collect fx
    have hy := requireUsable_collect fy
    intro root
    rw [ax, by', hx.1, hy.1]
    simp only [List.mem_map, List.mem_filter]
    constructor
    · rintro ⟨release, ⟨member, named⟩, isRoot⟩
      have holds := hx.2 release (List.mem_filter.mpr ⟨member, named⟩)
      exact ⟨release, ⟨((usable_mem_iff same release).mp ⟨member, holds⟩).1, named⟩, isRoot⟩
    · rintro ⟨release, ⟨member, named⟩, isRoot⟩
      have holds := hy.2 release (List.mem_filter.mpr ⟨member, named⟩)
      exact ⟨release, ⟨((usable_mem_iff same release).mpr ⟨member, holds⟩).1, named⟩, isRoot⟩
  | allReleases =>
    simp only [evalTerm, selectedReleases] at inFirst inSecond
    obtain ⟨x, fx, ax⟩ := mapOk_ok inFirst
    obtain ⟨y, fy, by'⟩ := mapOk_ok inSecond
    have hx := requireUsable_collect fx
    have hy := requireUsable_collect fy
    intro root
    rw [ax, by', hx.1, hy.1]
    simp only [List.mem_map]
    constructor
    · rintro ⟨release, member, isRoot⟩
      exact ⟨release, ((usable_mem_iff same release).mp ⟨member, hx.2 release member⟩).1, isRoot⟩
    · rintro ⟨release, member, isRoot⟩
      exact ⟨release, ((usable_mem_iff same release).mpr ⟨member, hy.2 release member⟩).1, isRoot⟩

/-- A list of terms selects the same roots in both snapshots. -/
theorem evalTerms_stable {first second : Registry} (same : SameContent first second)
    {terms : List Term} {a b : List Root} (inFirst : evalTerms first terms = .ok a)
    (inSecond : evalTerms second terms = .ok b) : ∀ root, root ∈ a ↔ root ∈ b := by
  induction terms generalizing a b with
  | nil =>
    simp only [evalTerms, Except.ok.injEq] at inFirst inSecond
    rw [← inFirst, ← inSecond]; simp
  | cons term rest ih =>
    simp only [evalTerms] at inFirst inSecond
    split at inFirst
    · simp at inFirst
    · rename_i x fx
      split at inFirst
      · simp at inFirst
      · rename_i xs restF
        split at inSecond
        · simp at inSecond
        · rename_i y fy
          split at inSecond
          · simp at inSecond
          · rename_i ys restS
            simp only [Except.ok.injEq] at inFirst inSecond
            intro root
            rw [← inFirst, ← inSecond, List.mem_append, List.mem_append,
              evalTerm_stable same fx fy root, ih restF restS root]

/-- Selection is stable under re-indexing: when a selector evaluates in two
snapshots with the same channels and the same verified, complete releases,
it selects the same set of roots. The selection depends on nothing else. -/
theorem evaluate_stable {first second : Registry} (same : SameContent first second)
    {selector : Selector} {a b : List Root} (inFirst : evaluate first selector = .ok a)
    (inSecond : evaluate second selector = .ok b) : ∀ root, root ∈ a ↔ root ∈ b := by
  simp only [evaluate] at inFirst inSecond
  split at inFirst
  · simp at inFirst
  · rename_i nonEmpty
    simp only [nonEmpty, Bool.false_eq_true, ↓reduceIte] at inSecond
    exact evalTerms_stable same inFirst inSecond

/-- A release for the counterexample. -/
def tagged (id : Nat) : Release :=
  ⟨id, [118], ⟨.sha1, List.replicate 20 0⟩, 0, true, true⟩

/-- Without unique tags the selection is not stable: with two usable
releases under one tag, an exact-tag selector selects whichever row comes
first. -/
theorem duplicate_tag_unstable :
    (match evaluate ⟨[tagged 1, tagged 2], []⟩ [.releases [[118]]] with
      | .ok roots => some roots | .error _ => none) = some [.release 1] ∧
    (match evaluate ⟨[tagged 2, tagged 1], []⟩ [.releases [[118]]] with
      | .ok roots => some roots | .error _ => none) = some [.release 2] := by
  decide

end Hub.Retention.Selector
