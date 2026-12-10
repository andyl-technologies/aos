import Hub.Retention.Requirement

/-!
# Retention selectors

A retention subscription tells a cache which of a registry's artifacts to
keep. Its selector is a union of terms; each refresh evaluates the selector
against the registry's indexed releases and channels and stages one root
reason per selected source. This module is the evaluation: which releases a
term selects, in which order `recent_releases` ranks them, and when a refresh
must fail instead of producing roots.

```text
RetentionSelector
  current_catalog
  channel_targets { channels = all | names }
  recent_releases { count, include_prereleases = false }
  releases { exact tags }
  semver { requirement, include_prereleases = false }
  all_releases
```

## Design

* **A selector is a union.** A root is selected exactly when some term
  selects it (`evalTerms_mem`). Adding a term therefore never removes a root
  (`union_monotone`), and removing a term removes only the roots no other
  term selects. This is the selector-level form of "an object is live while
  at least one root reason reaches it".
* **Roots name only verified, complete releases.** A release root stands for
  the release's complete artifact snapshot. `recent_releases` ranks only
  releases that have one, so an unverified or half-indexed release is
  ineligible, not an error. The other release terms name releases
  explicitly (`releases`, `semver`, `all_releases`, channel targets): if one
  of those has no verified complete snapshot the whole refresh is refused
  and the previous successful refresh stays current. A refusal can never
  shrink the root set; silently skipping the release would.
* **`recent_releases` has one answer.** Eligible releases are ranked by

  ```text
  tagged_at DESC,
  SemVer precedence DESC,
  tag bytes ASC,
  verified tag OID bytes ASC,
  release id ASC
  ```

  and the first `count` are selected. The tag bytes are the tag as stored,
  including any build metadata; a tag that parses is already canonical
  SemVer. The OID bytes are one algorithm byte (`0x01` SHA-1, `0x02`
  SHA-256) followed by the raw digest of exactly 20 or 32 bytes. The release
  id is the positive database identity; comparing it as a number is
  comparing its unsigned big-endian 64-bit encoding. The five keys together
  identify a candidate, so the ranking is a strict total order and the
  selection does not depend on the order rows are read in
  (`recent_perm`).
* **Nothing but the release set matters.** `tagged_at` is the immutable
  timestamp of the verified tag. Re-index time, snapshot completion time,
  and the evaluating process's clock are not inputs, so re-running a refresh
  years later over the same releases selects the same roots. A release that
  is not eligible cannot change the selection (`recent_ignores_ineligible`).
* **Count is 1 through 100.** Anything else is refused; zero is not "keep
  nothing".

## What an implementer must do

Evaluate every term against one consistent snapshot of the registry's
releases and channels. Refuse the refresh on any `Refusal`; do not commit a
partial root set. Use exactly the ranking above, with unbounded numeric
comparison for SemVer precedence.

## Assumptions

Release tags are unique within a registry, and so are channel names. With
duplicates, a tag or name refers to the first match in the list supplied.

## Theorems

* `strictCandidate`: the ranking is a strict total order on candidates.
* `candidate_spec`: what makes a release eligible.
* `recent_perm`: the selection is the same for any ordering of the input.
* `recent_mem`: every selected release is an eligible release of the input.
* `recent_length`: at most `count` releases are selected.
* `recent_newest`: no unselected candidate ranks before a selected one.
* `recent_ignores_ineligible`: an ineligible release does not change the
  selection.
* `count_zero_invalid`, `count_over_invalid`, `selectRecent_ok`: counts 0 and
  101 are refused; counts 1 through 100 are accepted.
* `documented_oid_tie`, `documented_id_tie`: the documented tie-breaks.
* `selected_usable`: every release a term selects is a verified, complete
  release of the registry.
* `all_contains`: `all_releases` selects every release any other term does.
* `evalTerms_append`, `evalTerms_mem`: a union succeeds exactly when each
  part does, and selects exactly what some term selects.
* `union_monotone`, `union_part_succeeds`: adding terms never drops a root,
  and a part of a successful union succeeds.
* `release_root_usable`: a release root always names a verified, complete
  release.

Supporting lemmas:

* `oid_bytes_injective`: object ids with the same tie-break bytes are the
  same object id.
* `collect_spec`: every collected result comes from some input.
* `collect_cover`: every input has a collected result.
* `requireUsable_spec`: a required release is returned unchanged and is
  usable.
* `lookup_spec`: a looked-up release is a usable release of the registry with
  that tag.
-/

namespace Hub.Retention.Selector

open Semver

/-! ## Releases -/

/-- A Git object-id algorithm. -/
inductive OidAlgorithm where
  /-- SHA-1: 20 digest bytes, sort tag `0x01`. -/
  | sha1
  /-- SHA-256: 32 digest bytes, sort tag `0x02`. -/
  | sha256
  deriving DecidableEq, Repr

/-- The algorithm's byte in the tie-break encoding. -/
def OidAlgorithm.tag : OidAlgorithm → Nat
  | .sha1 => 1
  | .sha256 => 2

/-- The algorithm's digest length in bytes. -/
def OidAlgorithm.digestLength : OidAlgorithm → Nat
  | .sha1 => 20
  | .sha256 => 32

/-- A verified tag object id. -/
structure Oid where
  /-- The object-id algorithm. -/
  algorithm : OidAlgorithm
  /-- The raw digest bytes. -/
  digest : List Nat
  deriving DecidableEq, Repr

/-- An object id is valid when its digest has the algorithm's length and
every element is a byte. Any other object id is invalid, not ordered by
convention. -/
def Oid.valid (oid : Oid) : Bool :=
  oid.digest.length == oid.algorithm.digestLength
    && oid.digest.all (fun byte => decide (byte < 256))

/-- The tie-break bytes: the algorithm byte, then the raw digest. -/
def Oid.bytes (oid : Oid) : List Nat :=
  oid.algorithm.tag :: oid.digest

/-- One indexed release of a registry. -/
structure Release where
  /-- The stable database identity; zero is invalid. -/
  id : Nat
  /-- The immutable tag text. -/
  tag : Text
  /-- The verified tag object id. -/
  oid : Oid
  /-- The immutable verified tag timestamp, in Unix seconds. -/
  taggedAt : Int
  /-- Whether tag verification succeeded. -/
  verified : Bool
  /-- Whether the release owns a complete immutable artifact snapshot. -/
  complete : Bool
  deriving DecidableEq, Repr

/-- A release that a root may name: verified, with a complete snapshot. -/
def usable (release : Release) : Bool :=
  release.verified && release.complete

/-! ## Recent releases -/

/-- An eligible release with its parsed version: what the ranking compares. -/
structure Candidate where
  /-- The verified tag timestamp. -/
  taggedAt : Int
  /-- The tag's version, without build metadata. -/
  version : Semver.Version
  /-- The tag text as stored. -/
  tag : Text
  /-- The verified tag object id. -/
  oid : Oid
  /-- The release identity. -/
  id : Nat
  deriving DecidableEq, Repr

/-- The release a candidate stands for. -/
def Candidate.release (c : Candidate) : Release :=
  ⟨c.id, c.tag, c.oid, c.taggedAt, true, true⟩

/-- A release is a candidate when its id is positive, it is verified and
complete, its object id is valid, its tag is a SemVer version, and it is not
a prerelease unless prereleases are included. -/
def candidate (includePrereleases : Bool) (release : Release) : Option Candidate :=
  if release.id != 0 && usable release && release.oid.valid then
    match parseTag release.tag with
    | some version =>
      if includePrereleases || !version.isPrerelease then
        some ⟨release.taggedAt, version, release.tag, release.oid, release.id⟩
      else none
    | none => none
  else none

/-- The ranking: newest tag time first, then highest precedence, then tag
bytes, object-id bytes, and release id ascending. `.lt` means `a` ranks
before `b`. -/
def cmpCandidate (a b : Candidate) : Ordering :=
  (cmpInt b.taggedAt a.taggedAt).then
    ((precedence b.version a.version).then
      ((cmpList cmpNat a.tag b.tag).then
        ((cmpList cmpNat a.oid.bytes b.oid.bytes).then (cmpNat a.id b.id))))

/-- The candidates of a release list, best first. -/
def ranked (releases : List Release) (includePrereleases : Bool) : List Candidate :=
  sort cmpCandidate (releases.filterMap (candidate includePrereleases))

/-- The first `count` ranked releases. -/
def recent (releases : List Release) (count : Nat) (includePrereleases : Bool) : List Release :=
  ((ranked releases includePrereleases).take count).map Candidate.release

/-- Why a selector cannot be evaluated. -/
inductive Refusal where
  /-- A `recent_releases` count outside 1 through 100. -/
  | invalidCount
  /-- A named release has no verified complete artifact snapshot. -/
  | incompleteSnapshot
  /-- A named channel does not exist. -/
  | unknownChannel
  /-- The selector has no term. -/
  | emptySelector
  deriving DecidableEq, Repr

/-- Selects the most recent releases; the count must be 1 through 100. -/
def selectRecent (releases : List Release) (count : Nat) (includePrereleases : Bool) :
    Except Refusal (List Release) :=
  if decide (1 ≤ count) && decide (count ≤ 100) then .ok (recent releases count includePrereleases)
  else .error .invalidCount

/-- Object ids with the same tie-break bytes are the same object id. -/
theorem oid_bytes_injective {a b : Oid} (same : a.bytes = b.bytes) : a = b := by
  obtain ⟨algorithmA, digestA⟩ := a
  obtain ⟨algorithmB, digestB⟩ := b
  simp only [Oid.bytes, List.cons.injEq] at same
  cases algorithmA <;> cases algorithmB <;> simp_all [OidAlgorithm.tag]

/-- The ranking is a strict total order: two candidates tie only when they
are the same candidate. -/
theorem strictCandidate : StrictOrder cmpCandidate :=
  (strictInt.reverse.lexPair
    (precedence_strict.reverse.lexPair
      (strictNat.list.lexPair (strictNat.list.lexPair strictNat)))).pull
    (fun c : Candidate => (c.taggedAt, c.version, c.tag, c.oid.bytes, c.id))
    (fun a b same => by
      obtain ⟨_, _, _, oidA, _⟩ := a
      obtain ⟨_, _, _, oidB, _⟩ := b
      simp only [Prod.mk.injEq] at same
      have oids : oidA = oidB := oid_bytes_injective same.2.2.2.1
      simp [same, oids])

/-- What makes a release a candidate, and that the candidate stands for
exactly that release. -/
theorem candidate_spec {includePrereleases : Bool} {release : Release} {c : Candidate}
    (found : candidate includePrereleases release = some c) :
    c.release = release ∧ release.id ≠ 0 ∧ usable release = true ∧ release.oid.valid = true ∧
      parseTag release.tag = some c.version ∧
      (includePrereleases || !c.version.isPrerelease) = true := by
  simp only [candidate] at found
  split at found
  · rename_i admitted
    simp only [Bool.and_eq_true, bne_iff_ne, ne_eq] at admitted
    split at found
    · rename_i version parsed
      split at found
      · rename_i kept
        simp only [Option.some.injEq] at found
        rw [← found]
        obtain ⟨id, tag, oid, taggedAt, verified, complete⟩ := release
        simp only [usable, Bool.and_eq_true] at admitted
        refine ⟨?_, admitted.1.1, ?_, admitted.2, parsed, kept⟩
        · simp [Candidate.release, admitted.1.2.1, admitted.1.2.2]
        · simp [usable, admitted.1.2.1, admitted.1.2.2]
      · simp at found
    · simp at found
  · simp at found

/-- The selection depends only on which releases are supplied, not on their
order: any two listings of the same releases select the same list. -/
theorem recent_perm {first second : List Release} (perm : first.Perm second) (count : Nat)
    (includePrereleases : Bool) :
    recent first count includePrereleases = recent second count includePrereleases := by
  simp only [recent, ranked]
  rw [sort_perm strictCandidate (perm.filterMap (candidate includePrereleases))]

/-- Every selected release is an eligible release of the input. -/
theorem recent_mem {releases : List Release} {count : Nat} {includePrereleases : Bool}
    {release : Release} (selected : release ∈ recent releases count includePrereleases) :
    release ∈ releases ∧ ∃ c, candidate includePrereleases release = some c := by
  simp only [recent, ranked, List.mem_map] at selected
  obtain ⟨c, taken, same⟩ := selected
  have listed := (mem_sort _ _).mp (List.mem_of_mem_take taken)
  obtain ⟨source, inside, found⟩ := List.mem_filterMap.mp listed
  have back := (candidate_spec found).1
  rw [same] at back
  rw [back]
  exact ⟨inside, c, found⟩

/-- At most `count` releases are selected. -/
theorem recent_length (releases : List Release) (count : Nat) (includePrereleases : Bool) :
    (recent releases count includePrereleases).length ≤ count := by
  simp only [recent, List.length_map, List.length_take]
  exact Nat.min_le_left _ _

/-- No candidate left out ranks before a selected one. -/
theorem recent_newest {releases : List Release} {count : Nat} {includePrereleases : Bool}
    {kept dropped : Candidate} (isKept : kept ∈ (ranked releases includePrereleases).take count)
    (isDropped : dropped ∈ (ranked releases includePrereleases).drop count) :
    cmpCandidate kept dropped ≠ .gt := by
  have sorted : Sorted cmpCandidate (ranked releases includePrereleases) :=
    sort_sorted strictCandidate.toTotalPreorder _
  rw [← List.take_append_drop count (ranked releases includePrereleases)] at sorted
  exact (List.pairwise_append.mp sorted).2.2 kept isKept dropped isDropped

/-- A release that is not eligible does not change the selection. -/
theorem recent_ignores_ineligible {release : Release} {includePrereleases : Bool}
    (ineligible : candidate includePrereleases release = none) (releases : List Release)
    (count : Nat) :
    recent (release :: releases) count includePrereleases =
      recent releases count includePrereleases := by
  simp [recent, ranked, ineligible]

/-- A count of zero is refused. -/
theorem count_zero_invalid (releases : List Release) (includePrereleases : Bool) :
    selectRecent releases 0 includePrereleases = .error .invalidCount := rfl

/-- A count above 100 is refused. -/
theorem count_over_invalid (releases : List Release) {count : Nat} (over : 100 < count)
    (includePrereleases : Bool) :
    selectRecent releases count includePrereleases = .error .invalidCount := by
  have notLe : ¬ count ≤ 100 := by omega
  simp [selectRecent, notLe]

/-- A count from 1 through 100 is accepted. -/
theorem selectRecent_ok (releases : List Release) {count : Nat} (low : 1 ≤ count)
    (high : count ≤ 100) (includePrereleases : Bool) :
    selectRecent releases count includePrereleases =
      .ok (recent releases count includePrereleases) := by
  simp [selectRecent, low, high]

/-- A release tagged `1.0.0` at time 100 with the given object-id fill byte
and id. -/
def tieRelease (id fill : Nat) : Release :=
  ⟨id, text "1.0.0", ⟨.sha1, List.replicate 20 fill⟩, 100, true, true⟩

/-- With equal tag time, precedence, and tag, SHA-1 object id `01...01`
ranks before `02...02`, whatever the ids and input order. -/
theorem documented_oid_tie :
    recent [tieRelease 1 2, tieRelease 2 1] 2 false = [tieRelease 2 1, tieRelease 1 2] := by
  decide

/-- With an equal object id as well, release id 1 ranks before 2. -/
theorem documented_id_tie :
    recent [tieRelease 2 1, tieRelease 1 1] 2 false = [tieRelease 1 1, tieRelease 2 1] := by
  decide

/-! ## Selector terms -/

/-- Which channels a `channel_targets` term names. -/
inductive Channels where
  /-- Every channel of the registry. -/
  | all
  /-- The listed channels; each must exist. -/
  | names (names : List Text)
  deriving DecidableEq, Repr

/-- One term of a selector. -/
inductive Term where
  /-- Everything published at the registry's current indexed commit. -/
  | currentCatalog
  /-- The releases the named channels currently target. -/
  | channelTargets (channels : Channels)
  /-- The `count` most recent eligible releases. -/
  | recentReleases (count : Nat) (includePrereleases : Bool)
  /-- The releases with exactly these tags. -/
  | releases (tags : List Text)
  /-- The releases whose version satisfies the requirement. -/
  | semver (requirement : Requirement.Requirement) (includePrereleases : Bool)
  /-- Every release. -/
  | allReleases
  deriving DecidableEq, Repr

/-- A selector: the union of its terms. -/
abbrev Selector := List Term

/-- A channel and the release tags its partitions target. -/
structure Channel where
  /-- The channel name. -/
  name : Text
  /-- The tag each partition targets, in partition order. -/
  targets : List Text
  deriving DecidableEq, Repr

/-- What a refresh reads from the registry: one consistent snapshot of its
releases and channels. -/
structure Registry where
  /-- Every indexed release. -/
  releases : List Release
  /-- Every channel. -/
  channels : List Channel
  deriving Repr

/-- The source a root reason names. -/
inductive Root where
  /-- The current catalog at the indexed revision. -/
  | catalog
  /-- The complete snapshot of one release. -/
  | release (id : Nat)
  /-- A release reached as a target of a channel. -/
  | channel (name : Text) (id : Nat)
  deriving DecidableEq, Repr

/-- Applies a fallible function to each element, failing on the first
refusal. -/
def collect {α β : Type} (f : α → Except Refusal β) : List α → Except Refusal (List β)
  | [] => .ok []
  | a :: rest =>
    match f a with
    | .error reason => .error reason
    | .ok b =>
      match collect f rest with
      | .error reason => .error reason
      | .ok bs => .ok (b :: bs)

/-- Applies a function to a successful result. -/
def mapOk {α β : Type} (f : α → β) : Except Refusal α → Except Refusal β
  | .ok a => .ok (f a)
  | .error reason => .error reason

/-- A release that must have a verified complete snapshot. -/
def requireUsable (release : Release) : Except Refusal Release :=
  if usable release then .ok release else .error .incompleteSnapshot

/-- The verified complete release with a tag. -/
def lookup (registry : Registry) (tag : Text) : Except Refusal Release :=
  match registry.releases.find? (fun release => release.tag == tag && usable release) with
  | some release => .ok release
  | none => .error .incompleteSnapshot

/-- Whether a `semver` term names a release: its tag is a version that
matches. Tags that are not SemVer are never named. -/
def semverNamed (requirement : Requirement.Requirement) (includePrereleases : Bool)
    (release : Release) : Bool :=
  match parseTag release.tag with
  | some version => Requirement.matches requirement version includePrereleases
  | none => false

/-- The releases a term selects. The catalog and channel terms select no
release directly. -/
def selectedReleases (registry : Registry) : Term → Except Refusal (List Release)
  | .currentCatalog => .ok []
  | .channelTargets _ => .ok []
  | .recentReleases count includePrereleases =>
    selectRecent registry.releases count includePrereleases
  | .releases tags => collect (lookup registry) tags
  | .semver requirement includePrereleases =>
    collect requireUsable (registry.releases.filter (semverNamed requirement includePrereleases))
  | .allReleases => collect requireUsable registry.releases

/-- The roots of one channel: each partition's target release. -/
def channelRoots (registry : Registry) (channel : Channel) : Except Refusal (List Root) :=
  mapOk (fun releases => releases.map (fun release => Root.channel channel.name release.id))
    (collect (lookup registry) channel.targets)

/-- The channel with a name. -/
def findChannel (registry : Registry) (name : Text) : Except Refusal Channel :=
  match registry.channels.find? (fun channel => channel.name == name) with
  | some channel => .ok channel
  | none => .error .unknownChannel

/-- The channels a `channel_targets` term names. -/
def namedChannels (registry : Registry) : Channels → Except Refusal (List Channel)
  | .all => .ok registry.channels
  | .names names => collect (findChannel registry) names

/-- The roots one term selects. -/
def evalTerm (registry : Registry) : Term → Except Refusal (List Root)
  | .currentCatalog => .ok [.catalog]
  | .channelTargets channels =>
    match namedChannels registry channels with
    | .error reason => .error reason
    | .ok named => mapOk List.flatten (collect (channelRoots registry) named)
  | term =>
    mapOk (fun releases => releases.map (fun release => Root.release release.id))
      (selectedReleases registry term)

/-- The roots of a list of terms, in term order. -/
def evalTerms (registry : Registry) : List Term → Except Refusal (List Root)
  | [] => .ok []
  | term :: rest =>
    match evalTerm registry term with
    | .error reason => .error reason
    | .ok roots =>
      match evalTerms registry rest with
      | .error reason => .error reason
      | .ok more => .ok (roots ++ more)

/-- Evaluates a selector. A selector needs at least one term. -/
def evaluate (registry : Registry) (selector : Selector) : Except Refusal (List Root) :=
  if selector.isEmpty then .error .emptySelector else evalTerms registry selector

/-! ## What terms select -/

/-- Every collected result comes from some input. -/
theorem collect_spec {α β : Type} {f : α → Except Refusal β} {values : List α} {out : List β}
    (collected : collect f values = .ok out) : ∀ b ∈ out, ∃ a ∈ values, f a = .ok b := by
  induction values generalizing out with
  | nil =>
    simp only [collect, Except.ok.injEq] at collected
    rw [← collected]; simp
  | cons a rest ih =>
    simp only [collect] at collected
    split at collected
    · simp at collected
    · rename_i b first
      split at collected
      · simp at collected
      · rename_i bs others
        simp only [Except.ok.injEq] at collected
        rw [← collected]
        intro found member
        rcases List.mem_cons.mp member with same | member
        · exact ⟨a, by simp, by rw [same]; exact first⟩
        · obtain ⟨source, inside, applied⟩ := ih others found member
          exact ⟨source, List.mem_cons_of_mem _ inside, applied⟩

/-- Every input has a collected result. -/
theorem collect_cover {α β : Type} {f : α → Except Refusal β} {values : List α} {out : List β}
    (collected : collect f values = .ok out) : ∀ a ∈ values, ∃ b ∈ out, f a = .ok b := by
  induction values generalizing out with
  | nil => simp
  | cons a rest ih =>
    simp only [collect] at collected
    split at collected
    · simp at collected
    · rename_i b first
      split at collected
      · simp at collected
      · rename_i bs others
        simp only [Except.ok.injEq] at collected
        rw [← collected]
        intro source member
        rcases List.mem_cons.mp member with same | member
        · exact ⟨b, by simp, by rw [same]; exact first⟩
        · obtain ⟨found, inside, applied⟩ := ih others source member
          exact ⟨found, List.mem_cons_of_mem _ inside, applied⟩

/-- A required release is returned unchanged and is usable. -/
theorem requireUsable_spec {release found : Release}
    (required : requireUsable release = .ok found) : found = release ∧ usable release = true := by
  simp only [requireUsable] at required
  split at required
  · rename_i holds
    simp only [Except.ok.injEq] at required
    exact ⟨required.symm, holds⟩
  · simp at required

/-- A looked-up release is a usable release of the registry with that tag. -/
theorem lookup_spec {registry : Registry} {tag : Text} {found : Release}
    (looked : lookup registry tag = .ok found) :
    found ∈ registry.releases ∧ usable found = true ∧ found.tag = tag := by
  simp only [lookup] at looked
  split at looked
  · rename_i release located
    simp only [Except.ok.injEq] at looked
    have holds := List.find?_some located
    simp only [Bool.and_eq_true, beq_iff_eq] at holds
    rw [← looked]
    exact ⟨List.mem_of_find?_eq_some located, holds.2, holds.1⟩
  · simp at looked

/-- Every release a term selects is a verified, complete release of the
registry. -/
theorem selected_usable {registry : Registry} {term : Term} {releases : List Release}
    (selected : selectedReleases registry term = .ok releases) :
    ∀ release ∈ releases, release ∈ registry.releases ∧ usable release = true := by
  intro release member
  cases term with
  | currentCatalog =>
    simp only [selectedReleases, Except.ok.injEq] at selected
    rw [← selected] at member; simp at member
  | channelTargets _ =>
    simp only [selectedReleases, Except.ok.injEq] at selected
    rw [← selected] at member; simp at member
  | recentReleases count includePrereleases =>
    simp only [selectedReleases, selectRecent] at selected
    split at selected
    · simp only [Except.ok.injEq] at selected
      rw [← selected] at member
      obtain ⟨inside, c, found⟩ := recent_mem member
      exact ⟨inside, (candidate_spec found).2.2.1⟩
    · simp at selected
  | releases tags =>
    obtain ⟨tag, _, looked⟩ := collect_spec selected release member
    exact ⟨(lookup_spec looked).1, (lookup_spec looked).2.1⟩
  | semver requirement includePrereleases =>
    obtain ⟨source, inside, required⟩ := collect_spec selected release member
    have facts := requireUsable_spec required
    rw [facts.1]
    exact ⟨(List.mem_filter.mp inside).1, facts.2⟩
  | allReleases =>
    obtain ⟨source, inside, required⟩ := collect_spec selected release member
    have facts := requireUsable_spec required
    rw [facts.1]
    exact ⟨inside, facts.2⟩

/-- `all_releases` selects every release any other term selects. -/
theorem all_contains {registry : Registry} {term : Term} {everything releases : List Release}
    (all : selectedReleases registry .allReleases = .ok everything)
    (selected : selectedReleases registry term = .ok releases) :
    ∀ release ∈ releases, release ∈ everything := by
  intro release member
  have inside := (selected_usable selected release member).1
  obtain ⟨found, listed, required⟩ := collect_cover all release inside
  rw [← (requireUsable_spec required).1]
  exact listed

/-! ## The union -/

/-- A union succeeds exactly when both parts do, and its roots are theirs
together. -/
theorem evalTerms_append (registry : Registry) (first second : List Term) (roots : List Root) :
    evalTerms registry (first ++ second) = .ok roots ↔
      ∃ a b, evalTerms registry first = .ok a ∧ evalTerms registry second = .ok b ∧
        roots = a ++ b := by
  induction first generalizing roots with
  | nil => simp [evalTerms]
  | cons term rest ih =>
    simp only [List.cons_append, evalTerms]
    cases evalTerm registry term with
    | error reason => simp
    | ok head =>
      cases whole : evalTerms registry (rest ++ second) with
      | error reason =>
        simp only [reduceCtorEq, false_iff, not_exists, not_and]
        intro a b firstOk secondOk
        cases restOk : evalTerms registry rest with
        | error _ => rw [restOk] at firstOk; simp at firstOk
        | ok tail =>
          have joined := (ih (tail ++ b)).mpr ⟨tail, b, restOk, secondOk, rfl⟩
          rw [whole] at joined
          simp at joined
      | ok more =>
        obtain ⟨tail, b, restOk, secondOk, shape⟩ := (ih more).mp whole
        simp only [restOk, secondOk, Except.ok.injEq]
        constructor
        · intro built
          exact ⟨head ++ tail, b, rfl, rfl, by rw [← built, shape, List.append_assoc]⟩
        · rintro ⟨a, c, isA, isC, built⟩
          rw [built, ← isA, ← isC, shape, List.append_assoc]

/-- A root is selected by a union exactly when some term selects it. -/
theorem evalTerms_mem {registry : Registry} {terms : List Term} {roots : List Root}
    (evaluated : evalTerms registry terms = .ok roots) (root : Root) :
    root ∈ roots ↔ ∃ term ∈ terms, ∃ selected, evalTerm registry term = .ok selected ∧
      root ∈ selected := by
  induction terms generalizing roots with
  | nil =>
    simp only [evalTerms, Except.ok.injEq] at evaluated
    rw [← evaluated]; simp
  | cons term rest ih =>
    simp only [evalTerms] at evaluated
    split at evaluated
    · simp at evaluated
    · rename_i head first
      split at evaluated
      · simp at evaluated
      · rename_i more others
        simp only [Except.ok.injEq] at evaluated
        rw [← evaluated, List.mem_append, ih others]
        constructor
        · rintro (inHead | ⟨other, listed, selected, applied, inside⟩)
          · exact ⟨term, by simp, head, first, inHead⟩
          · exact ⟨other, List.mem_cons_of_mem _ listed, selected, applied, inside⟩
        · rintro ⟨other, listed, selected, applied, inside⟩
          rcases List.mem_cons.mp listed with same | listed
          · rw [same, first] at applied
            simp only [Except.ok.injEq] at applied
            exact .inl (by rw [applied]; exact inside)
          · exact .inr ⟨other, listed, selected, applied, inside⟩

/-- Adding terms to a selector never drops a root: everything the smaller
union selects, the larger one selects. -/
theorem union_monotone {registry : Registry} {terms added : List Term} {before after : List Root}
    (small : evalTerms registry terms = .ok before)
    (large : evalTerms registry (terms ++ added) = .ok after) : ∀ root ∈ before, root ∈ after := by
  obtain ⟨a, b, isA, _, shape⟩ := (evalTerms_append registry terms added after).mp large
  rw [small] at isA
  simp only [Except.ok.injEq] at isA
  intro root member
  rw [shape, ← isA]
  exact List.mem_append_left _ member

/-- Every part of a selector that evaluates also evaluates on its own. -/
theorem union_part_succeeds {registry : Registry} {terms added : List Term} {after : List Root}
    (large : evalTerms registry (terms ++ added) = .ok after) :
    ∃ before, evalTerms registry terms = .ok before := by
  obtain ⟨a, _, isA, _, _⟩ := (evalTerms_append registry terms added after).mp large
  exact ⟨a, isA⟩

/-- A release root always names a verified, complete release of the
registry. -/
theorem release_root_usable {registry : Registry} {terms : List Term} {roots : List Root}
    (evaluated : evalTerms registry terms = .ok roots) {id : Nat}
    (member : Root.release id ∈ roots) :
    ∃ release ∈ registry.releases, release.id = id ∧ usable release = true := by
  obtain ⟨term, _, selected, applied, inside⟩ := (evalTerms_mem evaluated (.release id)).mp member
  have viaReleases : ∀ releases, selectedReleases registry term = .ok releases →
      selected = releases.map (fun release => Root.release release.id) →
      ∃ release ∈ registry.releases, release.id = id ∧ usable release = true := by
    intro releases isSelected shape
    rw [shape] at inside
    obtain ⟨release, listed, same⟩ := List.mem_map.mp inside
    have facts := selected_usable isSelected release listed
    exact ⟨release, facts.1, by simpa using same, facts.2⟩
  have unwrap : ∀ {result : Except Refusal (List Release)},
      mapOk (fun releases => releases.map (fun release => Root.release release.id)) result =
        .ok selected →
      ∃ releases, result = .ok releases ∧
        selected = releases.map (fun release => Root.release release.id) := by
    intro result mapped
    cases result with
    | error _ => simp [mapOk] at mapped
    | ok releases =>
      simp only [mapOk, Except.ok.injEq] at mapped
      exact ⟨releases, rfl, mapped.symm⟩
  cases term with
  | currentCatalog =>
    simp only [evalTerm, Except.ok.injEq] at applied
    rw [← applied] at inside; simp at inside
  | channelTargets channels =>
    simp only [evalTerm] at applied
    split at applied
    · simp at applied
    · rename_i named _
      cases collected : collect (channelRoots registry) named with
      | error _ => rw [collected] at applied; simp [mapOk] at applied
      | ok groups =>
        rw [collected] at applied
        simp only [mapOk, Except.ok.injEq] at applied
        rw [← applied] at inside
        obtain ⟨group, listed, found⟩ := List.mem_flatten.mp inside
        obtain ⟨channel, _, built⟩ := collect_spec collected group listed
        simp only [channelRoots] at built
        cases looked : collect (lookup registry) channel.targets with
        | error _ => rw [looked] at built; simp [mapOk] at built
        | ok releases =>
          rw [looked] at built
          simp only [mapOk, Except.ok.injEq] at built
          rw [← built] at found
          simp at found
  | recentReleases count includePrereleases =>
    obtain ⟨releases, isSelected, shape⟩ := unwrap applied
    exact viaReleases releases isSelected shape
  | releases tags =>
    obtain ⟨releases, isSelected, shape⟩ := unwrap applied
    exact viaReleases releases isSelected shape
  | semver requirement includePrereleases =>
    obtain ⟨releases, isSelected, shape⟩ := unwrap applied
    exact viaReleases releases isSelected shape
  | allReleases =>
    obtain ⟨releases, isSelected, shape⟩ := unwrap applied
    exact viaReleases releases isSelected shape

end Hub.Retention.Selector
