import Hub.Retention.Stability

/-!
# The canonical selector document and its digest

A retention subscription stores its selector as one canonical document and
records the document's digest. Every refresh records the digest of the
selector it evaluated, and garbage collection accepts a refresh only if its
digest is the subscription's current one. That is sound only if the digest
identifies what is selected: two selectors with the same digest must select
the same roots from any registry. This module defines the canonical
document and proves that.

## Design

* **A selector on the wire has at most one term of each kind** (`Spec`):
  the catalog flag, one channel-target term, one recent-release term, one
  list of exact tags, one SemVer term, and the all-releases flag. Its
  meaning is the union of the terms it sets (`Spec.terms`).
* **Canonicalization** (`canonicalize`) sorts exact tags and channel names
  by their bytes and removes repeats, and replaces the SemVer requirement
  by its canonical form. Nothing else changes. It is idempotent.
* **The stored document is the canonical form.** A write is refused unless
  the supplied document is already canonical, so the stored bytes are a
  function of the canonical value.
* **The digest is SHA-256 of the document's canonical JSON text**: the
  object with its keys in byte order and no insignificant whitespace.
* **Canonicalization does not change the selection**
  (`canonicalize_preserves`): on any registry, if the selector as written
  evaluates, its canonical form evaluates and selects the same roots. So
  the document a user reads back retains what they asked for.
* **The digest determines the selection**
  (`same_document_same_selection`): two selectors with the same canonical
  document select the same roots from every registry snapshot. Combined
  with `evaluate_stable`, a refresh's digest and the registry's verified
  complete releases and channels determine its roots.

## Assumptions

SHA-256 does not collide on the documents in use. The JSON rendering of a
canonical document is proved injective in `Hub.Retention.DocumentInjective`,
so under that one assumption equal digests mean equal canonical documents,
which is the hypothesis of `same_document_same_selection`; the combined
statement is `same_digest_same_selection` there. The SemVer requirement was
parsed, so its versions are well formed.

## Theorems

* `canonicalize_idem`: canonicalizing twice is canonicalizing once.
* `canonical_terms`: the terms of the canonical form, kind by kind.
* `canonicalize_preserves`: canonicalization preserves evaluation and the
  selected roots.
* `same_document_same_selection`: selectors with the same canonical
  document select the same roots.
* `document_examples`: tag order and repeats do not change the document;
  a different count does.

Supporting lemmas:

* `strictText`: the byte order of text is strict.
* `related_refl`: a term evaluates like itself.
* `mem_sortUnique_text`: sorting and deduplicating keeps the same set.
* `sortUnique_text_nil`: only the empty list sorts to the empty list.
* `collect_subset`, `collect_same_set`: collecting over the same set of
  inputs succeeds alike and returns the same set.
* `evalTerms_pairs`: term lists related pair by pair evaluate alike.
* `pair_related`: each term and its canonical form evaluate alike.
-/

namespace Hub.Retention.Selector

/-- The byte order of text. -/
def cmpText : Text → Text → Ordering :=
  cmpList cmpNat

/-- The byte order of text is strict. -/
theorem strictText : StrictOrder cmpText :=
  strictNat.list

/-- A selector as written: at most one term of each kind. -/
structure Spec where
  /-- Retain the current catalog. -/
  currentCatalog : Bool
  /-- Retain the targets of all or of named channels. -/
  channelTargets : Option Channels
  /-- Retain the most recent releases: the count and whether prereleases
  count. -/
  recentReleases : Option (Nat × Bool)
  /-- Retain these exact tags. -/
  releaseTags : List Text
  /-- Retain releases matching a requirement, and whether prereleases
  match. -/
  semver : Option (Requirement.Requirement × Bool)
  /-- Retain every release. -/
  allReleases : Bool
  deriving DecidableEq, Repr

/-- Channel names in canonical order without repeats. -/
def canonicalChannels : Channels → Channels
  | .all => .all
  | .names names => .names (sortUnique cmpText names)

/-- The canonical form of a selector. -/
def canonicalize (spec : Spec) : Spec :=
  { spec with
    channelTargets := spec.channelTargets.map canonicalChannels
    releaseTags := sortUnique cmpText spec.releaseTags
    semver := spec.semver.map (fun term => (Requirement.canonical term.1, term.2)) }

/-- Each term a selector sets, beside the same term in canonical form. -/
def pairs (spec : Spec) : List (Term × Term) :=
  (if spec.currentCatalog then [(Term.currentCatalog, Term.currentCatalog)] else [])
    ++ (match spec.channelTargets with
      | some channels => [(.channelTargets channels, .channelTargets (canonicalChannels channels))]
      | none => [])
    ++ (match spec.recentReleases with
      | some (count, pre) => [(.recentReleases count pre, .recentReleases count pre)]
      | none => [])
    ++ (match spec.releaseTags with
      | [] => []
      | tag :: rest =>
        [(.releases (tag :: rest), .releases (sortUnique cmpText (tag :: rest)))])
    ++ (match spec.semver with
      | some (requirement, pre) =>
        [(.semver requirement pre, .semver (Requirement.canonical requirement) pre)]
      | none => [])
    ++ (if spec.allReleases then [(Term.allReleases, Term.allReleases)] else [])

/-- The union terms of a selector, in a fixed order. -/
def Spec.terms (spec : Spec) : Selector :=
  (pairs spec).map (·.1)

/-- Sorting and deduplicating text keeps exactly the same set. -/
theorem mem_sortUnique_text (value : Text) (values : List Text) :
    value ∈ sortUnique cmpText values ↔ value ∈ values := by
  constructor
  · exact sortUnique_sub value values
  · intro member
    obtain ⟨found, inside, equal⟩ := sortUnique_cover strictText.toTotalPreorder value values member
    rw [strictText.eq value found equal]
    exact inside

/-- A non-empty list does not sort to the empty list. -/
theorem sortUnique_text_nil {values : List Text} (empty : sortUnique cmpText values = []) :
    values = [] := by
  cases values with
  | nil => rfl
  | cons value rest =>
    have member := (mem_sortUnique_text value (value :: rest)).mpr (by simp)
    rw [empty] at member
    simp at member

/-- Canonicalizing twice is canonicalizing once. -/
theorem canonicalize_idem (spec : Spec) : canonicalize (canonicalize spec) = canonicalize spec := by
  obtain ⟨catalog, channels, recentTerm, tags, semverTerm, everything⟩ := spec
  simp only [canonicalize, sortUnique_idem strictText.toTotalPreorder, Option.map_map,
    Spec.mk.injEq, true_and, and_true]
  constructor
  · cases channels with
    | none => rfl
    | some named =>
      cases named with
      | all => rfl
      | names names =>
        simp [canonicalChannels, sortUnique_idem strictText.toTotalPreorder]
  · cases semverTerm with
    | none => rfl
    | some term => simp [Requirement.canonical_idem]

/-- The terms of the canonical form are the canonical side of each pair. -/
theorem canonical_terms (spec : Spec) : (canonicalize spec).terms = (pairs spec).map (·.2) := by
  obtain ⟨catalog, channels, recentTerm, tags, semverTerm, everything⟩ := spec
  have idem := sortUnique_idem strictText.toTotalPreorder tags
  cases tags with
  | nil =>
    rcases recentTerm with _ | ⟨count, pre⟩ <;> rcases semverTerm with _ | ⟨requirement, pre⟩ <;>
      cases catalog <;> cases channels <;> cases everything <;>
      simp [Spec.terms, pairs, canonicalize, sortUnique]
  | cons tag rest =>
    cases shape : sortUnique cmpText (tag :: rest) with
    | nil => exact absurd (sortUnique_text_nil shape) (by simp)
    | cons first others =>
      rw [shape] at idem
      rcases recentTerm with _ | ⟨count, pre⟩ <;> rcases semverTerm with _ | ⟨requirement, pre⟩ <;>
        cases catalog <;> cases channels <;> cases everything <;>
        simp [Spec.terms, pairs, canonicalize, shape, idem]

/-! ## Collecting over the same set -/

/-- Collecting over inputs drawn from a list that collects successfully
succeeds, and returns only results of that collection. -/
theorem collect_subset {α β : Type} {f : α → Except Refusal β} {large small : List α}
    {out : List β} (sub : ∀ a ∈ small, a ∈ large) (collected : collect f large = .ok out) :
    ∃ part, collect f small = .ok part ∧ ∀ b ∈ part, b ∈ out := by
  induction small with
  | nil => exact ⟨[], rfl, by simp⟩
  | cons a rest ih =>
    obtain ⟨b, inside, applied⟩ := collect_cover collected a (sub a (by simp))
    obtain ⟨part, restOk, within⟩ := ih (fun other member => sub other (List.mem_cons_of_mem _ member))
    refine ⟨b :: part, by simp [collect, applied, restOk], ?_⟩
    intro other member
    rcases List.mem_cons.mp member with isHead | later
    · rw [isHead]; exact inside
    · exact within other later

/-- Collecting over two lists with the same elements succeeds alike and
returns the same set of results. -/
theorem collect_same_set {α β : Type} {f : α → Except Refusal β} {first second : List α}
    {out : List β} (same : ∀ a, a ∈ first ↔ a ∈ second) (collected : collect f first = .ok out) :
    ∃ other, collect f second = .ok other ∧ ∀ b, b ∈ out ↔ b ∈ other := by
  obtain ⟨other, secondOk, within⟩ := collect_subset (fun a member => (same a).mpr member) collected
  obtain ⟨back, firstOk, cover⟩ := collect_subset (fun a member => (same a).mp member) secondOk
  rw [collected] at firstOk
  simp only [Except.ok.injEq] at firstOk
  exact ⟨other, secondOk, fun b => ⟨fun member => cover b (by rw [← firstOk]; exact member),
    within b⟩⟩

/-! ## Canonicalization preserves selection -/

/-- Two terms evaluate alike on a registry: if the first succeeds, the
second succeeds with the same set of roots. -/
def Related (registry : Registry) (pair : Term × Term) : Prop :=
  ∀ a, evalTerm registry pair.1 = .ok a →
    ∃ b, evalTerm registry pair.2 = .ok b ∧ ∀ root, root ∈ a ↔ root ∈ b

/-- Term lists related pair by pair evaluate alike. -/
theorem evalTerms_pairs {registry : Registry} {related : List (Term × Term)}
    (each : ∀ pair ∈ related, Related registry pair) {a : List Root}
    (evaluated : evalTerms registry (related.map (·.1)) = .ok a) :
    ∃ b, evalTerms registry (related.map (·.2)) = .ok b ∧ ∀ root, root ∈ a ↔ root ∈ b := by
  induction related generalizing a with
  | nil =>
    simp only [List.map_nil, evalTerms, Except.ok.injEq] at evaluated
    exact ⟨[], rfl, by rw [← evaluated]; simp⟩
  | cons pair rest ih =>
    simp only [List.map_cons, evalTerms] at evaluated
    split at evaluated
    · simp at evaluated
    · rename_i x headOk
      split at evaluated
      · simp at evaluated
      · rename_i xs restOk
        simp only [Except.ok.injEq] at evaluated
        obtain ⟨y, headSecond, headSame⟩ := each pair (by simp) x headOk
        obtain ⟨ys, restSecond, restSame⟩ :=
          ih (fun other member => each other (List.mem_cons_of_mem _ member)) restOk
        refine ⟨y ++ ys, by simp [evalTerms, headSecond, restSecond], ?_⟩
        intro root
        rw [← evaluated, List.mem_append, List.mem_append, headSame root, restSame root]

/-- A term is related to itself. -/
theorem related_refl (registry : Registry) (term : Term) : Related registry (term, term) :=
  fun a evaluated => ⟨a, evaluated, fun _ => Iff.rfl⟩

/-- Each term a selector sets and its canonical form evaluate alike. -/
theorem pair_related (registry : Registry) {spec : Spec}
    (wellFormed : ∀ term, spec.semver = some term → ∀ conjunction ∈ term.1,
      ∀ comparator ∈ conjunction, comparator.version.WF = true)
    {pair : Term × Term} (member : pair ∈ pairs spec) : Related registry pair := by
  simp only [pairs, List.mem_append] at member
  rcases member with ((((catalog | channel) | recentTerm) | tags) | semverTerm) | everything
  · split at catalog
    · simp only [List.mem_singleton] at catalog
      rw [catalog]; exact related_refl _ _
    · simp at catalog
  · split at channel
    · rename_i channels _
      simp only [List.mem_singleton] at channel
      rw [channel]
      cases channels with
      | all => exact related_refl _ _
      | names names =>
        intro a evaluated
        simp only [evalTerm, namedChannels] at evaluated
        split at evaluated
        · simp at evaluated
        · rename_i named namedOk
          obtain ⟨lists, listsOk, shape⟩ := mapOk_ok evaluated
          obtain ⟨namedSecond, secondOk, sameNamed⟩ := collect_same_set
            (fun name => (mem_sortUnique_text name names).symm) namedOk
          obtain ⟨listsSecond, listsSecondOk, sameLists⟩ := collect_same_set sameNamed listsOk
          refine ⟨listsSecond.flatten, by
            simp [canonicalChannels, evalTerm, namedChannels, secondOk, listsSecondOk, mapOk], ?_⟩
          intro root
          rw [shape, List.mem_flatten, List.mem_flatten]
          constructor
          · rintro ⟨list, inside, holds⟩
            exact ⟨list, (sameLists list).mp inside, holds⟩
          · rintro ⟨list, inside, holds⟩
            exact ⟨list, (sameLists list).mpr inside, holds⟩
    · simp at channel
  · split at recentTerm
    · simp only [List.mem_singleton] at recentTerm
      rw [recentTerm]; exact related_refl _ _
    · simp at recentTerm
  · split at tags
    · simp at tags
    · rename_i tag rest _
      simp only [List.mem_singleton] at tags
      rw [tags]
      intro a evaluated
      simp only [evalTerm, selectedReleases] at evaluated
      obtain ⟨found, foundOk, shape⟩ := mapOk_ok evaluated
      obtain ⟨foundSecond, secondOk, sameFound⟩ := collect_same_set
        (fun name => (mem_sortUnique_text name (tag :: rest)).symm) foundOk
      refine ⟨foundSecond.map (fun release => Root.release release.id), by
        simp [evalTerm, selectedReleases, secondOk, mapOk], ?_⟩
      intro root
      rw [shape, List.mem_map, List.mem_map]
      constructor
      · rintro ⟨release, inside, holds⟩
        exact ⟨release, (sameFound release).mp inside, holds⟩
      · rintro ⟨release, inside, holds⟩
        exact ⟨release, (sameFound release).mpr inside, holds⟩
  · split at semverTerm
    · rename_i requirement pre isSome
      simp only [List.mem_singleton] at semverTerm
      rw [semverTerm]
      have wf := wellFormed (requirement, pre) isSome
      have sameNamed : semverNamed (Requirement.canonical requirement) pre
          = semverNamed requirement pre := by
        funext release
        simp only [semverNamed]
        cases Semver.parseTag release.tag with
        | none => rfl
        | some version => exact Requirement.canonical_matches wf version pre
      intro a evaluated
      exact ⟨a, by simpa [evalTerm, selectedReleases, sameNamed] using evaluated, fun _ => Iff.rfl⟩
    · simp at semverTerm
  · split at everything
    · simp only [List.mem_singleton] at everything
      rw [everything]; exact related_refl _ _
    · simp at everything

/-- Canonicalization preserves the selection: on any registry, if the
selector as written evaluates, its canonical form evaluates and selects the
same set of roots. -/
theorem canonicalize_preserves (registry : Registry) {spec : Spec}
    (wellFormed : ∀ term, spec.semver = some term → ∀ conjunction ∈ term.1,
      ∀ comparator ∈ conjunction, comparator.version.WF = true)
    {a : List Root} (evaluated : evaluate registry spec.terms = .ok a) :
    ∃ b, evaluate registry (canonicalize spec).terms = .ok b ∧ ∀ root, root ∈ a ↔ root ∈ b := by
  simp only [evaluate, canonical_terms] at evaluated ⊢
  simp only [Spec.terms] at evaluated
  cases nonEmpty : ((pairs spec).map (·.1)).isEmpty with
  | true => simp [nonEmpty] at evaluated
  | false =>
    simp only [nonEmpty, Bool.false_eq_true, ↓reduceIte] at evaluated
    have alsoNonEmpty : ((pairs spec).map (·.2)).isEmpty = false := by
      cases shape : pairs spec with
      | nil => rw [shape] at nonEmpty; simp at nonEmpty
      | cons pair rest => simp
    simp only [alsoNonEmpty, Bool.false_eq_true, ↓reduceIte]
    exact evalTerms_pairs (fun pair member => pair_related registry wellFormed member) evaluated

/-- The digest determines the selection: two selectors with the same
canonical document select the same set of roots from every registry on
which both evaluate. -/
theorem same_document_same_selection (registry : Registry) {first second : Spec}
    (firstFormed : ∀ term, first.semver = some term → ∀ conjunction ∈ term.1,
      ∀ comparator ∈ conjunction, comparator.version.WF = true)
    (secondFormed : ∀ term, second.semver = some term → ∀ conjunction ∈ term.1,
      ∀ comparator ∈ conjunction, comparator.version.WF = true)
    (sameDocument : canonicalize first = canonicalize second) {a b : List Root}
    (inFirst : evaluate registry first.terms = .ok a)
    (inSecond : evaluate registry second.terms = .ok b) : ∀ root, root ∈ a ↔ root ∈ b := by
  obtain ⟨x, xOk, ax⟩ := canonicalize_preserves registry firstFormed inFirst
  obtain ⟨y, yOk, by'⟩ := canonicalize_preserves registry secondFormed inSecond
  rw [sameDocument, yOk] at xOk
  simp only [Except.ok.injEq] at xOk
  intro root
  rw [ax root, by' root, xOk]

/-- Tag order and repeats do not change the document; a different count
does; and a canonical document is its own canonical form. -/
theorem document_examples :
    canonicalize ⟨true, none, some (3, false), [[98], [97], [98]], none, false⟩
        = ⟨true, none, some (3, false), [[97], [98]], none, false⟩ ∧
      canonicalize ⟨true, none, some (3, false), [[97], [98]], none, false⟩
        = ⟨true, none, some (3, false), [[97], [98]], none, false⟩ ∧
      canonicalize ⟨true, none, some (4, false), [[97], [98]], none, false⟩
        ≠ canonicalize ⟨true, none, some (3, false), [[97], [98]], none, false⟩ ∧
      canonicalize ⟨false, some (.names [[99], [97], [99]]), none, [], none, false⟩
        = ⟨false, some (.names [[97], [99]]), none, [], none, false⟩ := by
  decide

end Hub.Retention.Selector
