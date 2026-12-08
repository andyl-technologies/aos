import Hub.Delivery.Class

/-!
# OCI namespaces: from a repository name to a registry

An instance OCI route owns a host root and serves `/v2/<name>/...` for many
registries. The repository name on the wire has to say which registry is
meant. Each registry may expose a namespace, its slug; the name
`<slug>/<repository>` belongs to that registry. This module is the
resolution rule and the rule for enabling a namespace, with the two
properties that keep names stable: a name resolves to at most one registry,
and enabling a namespace never changes where an existing repository
resolves.

## Design

* **The longest slug wins.** Among the enabled namespaces whose slug is a
  leading, segment-aligned, strict prefix of the name, the one with the
  most segments is chosen; the remaining segments are the repository inside
  that registry. `acme/infra/prod` therefore beats `acme/infra` for a name
  under both.
* **A bare slug names no repository.** A name equal to an enabled slug is
  refused, not handed to the default registry.
* **The default registry takes what no namespace claims.** A name without
  an enabled slug prefix is a repository of the route's default registry,
  if one is bound, under its full wire name. Without a default it is
  unknown.
* **No resolution by preference.** If a name resolves through a namespace
  while the route's default registry (a different registry) already holds a
  repository with that same wire name, the request is refused as ambiguous.
* **Slugs are valid repository names and unique.** A slug uses the name
  grammar of `Hub.Delivery.Class`, so it can never contain an operation
  word boundary the path grammar would misread, and no two enabled
  namespaces share a slug (`SlugsUnique`). No further names are reserved:
  `token` is only the path `v2/token`, which has no repository name.
* **Enabling a namespace is refused if it would capture a repository**
  (`enable`). For every wire name that currently names an existing
  repository, the new slug must not be a prefix of it unless a strictly
  longer slug already claims it. Enabling the same slug twice is refused.
  Reads and writes after the change then resolve every existing repository
  exactly as before (`enable_preserves`).

## What backs each guard

Enabling a namespace is one transaction that reads the enabled namespaces,
the default registry, and the repository names of every registry reachable
through the route, and inserts the namespace row. A unique index on the
enabled slug backs `SlugsUnique`. The repository-name read must be in the
same snapshot as the insert; a repository created concurrently under the
new prefix would otherwise be captured, so repository creation on the route
takes the same lock or re-resolves after commit.

## What an implementer must do

Resolve with `resolve` from one snapshot of the namespace table. Enable
with `enable`. Treat `ambiguous` as a refusal, never as "prefer the
namespace".

## Theorems

* `longest_spec`, `longest_some`: the chosen namespace is a candidate of
  maximal length, and a non-empty candidate list has one.
* `resolve_spec`: a namespaced resolution names an enabled namespace whose
  slug is a strict prefix of the name, the repository is the rest, and no
  matching slug is longer.
* `same_length_prefix`: two prefixes of one name with the same length are
  the same slug.
* `resolve_unique`: with unique slugs, every enabled namespace that matches
  the name at least as specifically as the chosen one is the chosen one, so
  a name resolves to at most one registry.
* `default_only_unclaimed`: the default registry answers only names no
  enabled slug prefixes.
* `enable_spec`: what an accepted enablement guarantees.
* `enable_preserves`: enabling a namespace does not change the resolution of
  any existing repository name.
* `enable_keeps_unique`: enabling keeps slugs unique.
* `namespace_examples`: each resolution outcome and each enablement
  refusal.
* `Weak.unchecked_enable_captures`: enabling without the capture check
  moves an existing repository to another registry.
-/

namespace Hub.Delivery.OciNamespace

open Hub.Retention (Text text)

/-- An enabled namespace. -/
structure Namespace where
  /-- The slug, as name components. -/
  slug : List Text
  /-- The registry it belongs to. -/
  registry : Nat
  deriving DecidableEq, Repr

/-- What an instance route resolves against. -/
structure Catalog where
  /-- The enabled namespaces. -/
  namespaces : List Namespace
  /-- The route's default registry, if bound. -/
  default : Option Nat
  /-- The wire names of the repositories the default registry holds. -/
  defaultRepositories : List (List Text)
  deriving DecidableEq, Repr

/-- The result of resolving a wire repository name. -/
inductive Resolution where
  /-- A repository of a namespaced registry. -/
  | namespaced (registry : Nat) (slug repository : List Text)
  /-- A repository of the default registry, under its full name. -/
  | defaulted (registry : Nat) (repository : List Text)
  /-- The name is exactly an enabled slug. -/
  | missingRepository
  /-- No namespace matches and no default registry is bound. -/
  | unknown
  /-- A namespace matches and the default registry holds the same name. -/
  | ambiguous
  deriving DecidableEq, Repr

/-- Whether a slug is a leading, strict, segment-aligned prefix of a name. -/
def claims (slug name : List Text) : Bool :=
  slug.isPrefixOf name && decide (slug.length < name.length)

/-- The namespaces whose slug claims the name. -/
def candidates (namespaces : List Namespace) (name : List Text) : List Namespace :=
  namespaces.filter (fun n => claims n.slug name)

/-- A candidate with the longest slug. -/
def longest : List Namespace → Option Namespace
  | [] => none
  | n :: rest =>
    match longest rest with
    | none => some n
    | some m => if n.slug.length < m.slug.length then some m else some n

/-- Resolves a wire repository name. -/
def resolve (catalog : Catalog) (name : List Text) : Resolution :=
  if catalog.namespaces.any (fun n => n.slug == name) then .missingRepository
  else
    match longest (candidates catalog.namespaces name) with
    | some n =>
      if catalog.default.isSome && catalog.default != some n.registry
          && catalog.defaultRepositories.contains name then .ambiguous
      else .namespaced n.registry n.slug (name.drop n.slug.length)
    | none =>
      match catalog.default with
      | some registry => .defaulted registry name
      | none => .unknown

/-- No two enabled namespaces share a slug. -/
def SlugsUnique (namespaces : List Namespace) : Prop :=
  ∀ a ∈ namespaces, ∀ b ∈ namespaces, a.slug = b.slug → a = b

/-- The chosen namespace is one of the candidates and none is longer. -/
theorem longest_spec : ∀ {list : List Namespace} {n : Namespace}, longest list = some n →
    n ∈ list ∧ ∀ m ∈ list, m.slug.length ≤ n.slug.length
  | [], _, chosen => by simp [longest] at chosen
  | head :: rest, n, chosen => by
    simp only [longest] at chosen
    cases tail : longest rest with
    | none =>
      rw [tail] at chosen
      simp only [Option.some.injEq] at chosen
      have empty : rest = [] := by
        cases rest with
        | nil => rfl
        | cons other more =>
          simp only [longest] at tail
          split at tail
          · simp at tail
          · split at tail <;> simp at tail
      rw [← chosen, empty]
      simp
    | some m =>
      rw [tail] at chosen
      have inner := longest_spec tail
      by_cases shorter : head.slug.length < m.slug.length
      · simp only [shorter, ↓reduceIte, Option.some.injEq] at chosen
        rw [← chosen]
        refine ⟨List.mem_cons_of_mem _ inner.1, ?_⟩
        intro other member
        rcases List.mem_cons.mp member with isHead | later
        · rw [isHead]; omega
        · exact inner.2 other later
      · simp only [shorter, ↓reduceIte, Option.some.injEq] at chosen
        rw [← chosen]
        refine ⟨by simp, ?_⟩
        intro other member
        rcases List.mem_cons.mp member with isHead | later
        · rw [isHead]; omega
        · have bound := inner.2 other later
          omega

/-- A list with a member has a longest element. -/
theorem longest_some : ∀ {list : List Namespace} {n : Namespace}, n ∈ list →
    ∃ m, longest list = some m
  | [], _, member => by simp at member
  | head :: rest, _, _ => by
    simp only [longest]
    cases longest rest with
    | none => exact ⟨head, rfl⟩
    | some m => by_cases shorter : head.slug.length < m.slug.length <;> simp [shorter]

/-- A namespaced resolution names an enabled namespace whose slug is a
strict prefix of the name; the repository is the rest of the name and is
not empty; and no enabled slug that claims the name is longer. -/
theorem resolve_spec {catalog : Catalog} {name slug repository : List Text} {registry : Nat}
    (resolved : resolve catalog name = .namespaced registry slug repository) :
    ⟨slug, registry⟩ ∈ catalog.namespaces ∧ name = slug ++ repository ∧ repository ≠ [] ∧
      ∀ m ∈ catalog.namespaces, claims m.slug name = true → m.slug.length ≤ slug.length := by
  simp only [resolve] at resolved
  split at resolved
  · simp at resolved
  · split at resolved
    · rename_i n chosen
      split at resolved
      · simp at resolved
      · simp only [Resolution.namespaced.injEq] at resolved
        have facts := longest_spec chosen
        have inside := List.mem_filter.mp facts.1
        have claim := inside.2
        simp only [claims, Bool.and_eq_true, decide_eq_true_eq] at claim
        have shape : name = n.slug ++ name.drop n.slug.length := by
          have isPrefix := List.isPrefixOf_iff_prefix.mp claim.1
          obtain ⟨rest, joined⟩ := isPrefix
          rw [← joined]; simp
        obtain ⟨sameRegistry, sameSlug, sameRepository⟩ := resolved
        refine ⟨by rw [← sameRegistry, ← sameSlug]; exact inside.1, ?_, ?_, ?_⟩
        · rw [← sameSlug, ← sameRepository]; exact shape
        · rw [← sameRepository]
          intro empty
          have short := congrArg List.length empty
          simp only [List.length_drop, List.length_nil] at short
          omega
        · intro m member claimed
          rw [← sameSlug]
          exact facts.2 m (List.mem_filter.mpr ⟨member, claimed⟩)
    · split at resolved <;> simp at resolved

/-- Two prefixes of one name with the same length are the same slug. -/
theorem same_length_prefix {a b name : List Text} (ha : a.isPrefixOf name = true)
    (hb : b.isPrefixOf name = true) (same : a.length = b.length) : a = b := by
  have pa := List.prefix_iff_eq_take.mp (List.isPrefixOf_iff_prefix.mp ha)
  have pb := List.prefix_iff_eq_take.mp (List.isPrefixOf_iff_prefix.mp hb)
  rw [pa, pb, same]

/-- A name resolves to at most one registry: with unique slugs, every enabled
namespace that claims the name with a slug at least as long as the chosen
one is the chosen namespace. -/
theorem resolve_unique {catalog : Catalog} (unique : SlugsUnique catalog.namespaces)
    {name slug repository : List Text} {registry : Nat}
    (resolved : resolve catalog name = .namespaced registry slug repository) {other : Namespace}
    (member : other ∈ catalog.namespaces) (claimed : claims other.slug name = true)
    (specific : slug.length ≤ other.slug.length) : other = ⟨slug, registry⟩ := by
  have facts := resolve_spec resolved
  have bound := facts.2.2.2 other member claimed
  have chosenPrefix : slug.isPrefixOf name = true := by
    rw [facts.2.1]
    exact List.isPrefixOf_iff_prefix.mpr (List.prefix_append _ _)
  simp only [claims, Bool.and_eq_true] at claimed
  exact unique other member ⟨slug, registry⟩ facts.1
    (same_length_prefix claimed.1 chosenPrefix (Nat.le_antisymm bound specific))

/-- The default registry answers only names that no enabled slug claims. -/
theorem default_only_unclaimed {catalog : Catalog} {name repository : List Text} {registry : Nat}
    (resolved : resolve catalog name = .defaulted registry repository) :
    catalog.default = some registry ∧ repository = name ∧
      ∀ m ∈ catalog.namespaces, claims m.slug name = false := by
  simp only [resolve] at resolved
  split at resolved
  · simp at resolved
  · split at resolved
    · split at resolved <;> simp at resolved
    · rename_i none
      split at resolved
      · rename_i bound isDefault
        simp only [Resolution.defaulted.injEq] at resolved
        refine ⟨by rw [isDefault, resolved.1], resolved.2.symm, ?_⟩
        intro m member
        cases claimed : claims m.slug name with
        | false => rfl
        | true =>
          have inside : m ∈ candidates catalog.namespaces name :=
            List.mem_filter.mpr ⟨member, claimed⟩
          obtain ⟨found, isSome⟩ := longest_some inside
          rw [isSome] at none
          simp at none
      · simp at resolved

/-! ## Enabling a namespace -/

/-- Why a namespace is not enabled. -/
inductive Refusal where
  /-- The slug is not a valid repository name. -/
  | invalidSlug
  /-- The slug is already enabled. -/
  | duplicateSlug
  /-- An existing repository name would resolve differently. -/
  | capturesRepository (name : List Text)
  deriving DecidableEq, Repr

/-- The length of the slug that currently claims a name, or zero. -/
def claimedLength (namespaces : List Namespace) (name : List Text) : Nat :=
  ((longest (candidates namespaces name)).map (·.slug.length)).getD 0

/-- Whether enabling a slug would change how an existing name resolves: the
slug is a prefix of the name and no strictly longer slug already claims
it. -/
def captures (namespaces : List Namespace) (slug name : List Text) : Bool :=
  slug.isPrefixOf name && decide (claimedLength namespaces name ≤ slug.length)

/-- Enables a namespace. `existing` holds every wire name that currently
names a repository through this route. -/
def enable (catalog : Catalog) (existing : List (List Text)) (added : Namespace) :
    Except Refusal Catalog :=
  if !Class.nameValid added.slug then .error .invalidSlug
  else if catalog.namespaces.any (fun n => n.slug == added.slug) then .error .duplicateSlug
  else
    match existing.find? (captures catalog.namespaces added.slug) with
    | some name => .error (.capturesRepository name)
    | none => .ok { catalog with namespaces := added :: catalog.namespaces }

/-- An accepted enablement adds exactly the namespace; its slug is a valid
name that was not enabled; and it captures no existing name. -/
theorem enable_spec {catalog after : Catalog} {existing : List (List Text)} {added : Namespace}
    (enabled : enable catalog existing added = .ok after) :
    after = { catalog with namespaces := added :: catalog.namespaces } ∧
      Class.nameValid added.slug = true ∧ (∀ n ∈ catalog.namespaces, n.slug ≠ added.slug) ∧
      ∀ name ∈ existing, captures catalog.namespaces added.slug name = false := by
  simp only [enable] at enabled
  split at enabled
  · simp at enabled
  · rename_i valid
    split at enabled
    · simp at enabled
    · rename_i fresh
      split at enabled
      · simp at enabled
      · rename_i none
        simp only [Except.ok.injEq] at enabled
        refine ⟨enabled.symm, by simpa using valid, ?_, ?_⟩
        · intro n member same
          exact fresh (List.any_eq_true.mpr ⟨n, member, by simp [same]⟩)
        · intro name member
          have missing := List.find?_eq_none.mp none name member
          simpa using missing

/-- Enabling a namespace does not change the resolution of any existing
repository name: it cannot capture a repository of another registry or of
the default registry. -/
theorem enable_preserves {catalog after : Catalog} {existing : List (List Text)}
    {added : Namespace} (enabled : enable catalog existing added = .ok after)
    {name : List Text} (member : name ∈ existing) : resolve after name = resolve catalog name := by
  obtain ⟨shape, valid, _, uncaptured⟩ := enable_spec enabled
  have free := uncaptured name member
  have nonEmpty : added.slug ≠ [] := by
    intro empty
    rw [empty] at valid
    simp [Class.nameValid] at valid
  have notSlug : (added.slug == name) = false := by
    cases same : added.slug == name with
    | false => rfl
    | true =>
      have equal : added.slug = name := by simpa using same
      have none : claimedLength catalog.namespaces name ≤ added.slug.length := by
        simp only [claimedLength]
        cases chosen : longest (candidates catalog.namespaces name) with
        | none => simp
        | some n =>
          have claim := (List.mem_filter.mp (longest_spec chosen).1).2
          simp only [claims, Bool.and_eq_true, decide_eq_true_eq] at claim
          simp only [Option.map_some, Option.getD_some]
          rw [equal]; omega
      have selfPrefix : name.isPrefixOf name = true :=
        List.isPrefixOf_iff_prefix.mpr (List.prefix_refl name)
      rw [equal] at none
      simp [captures, equal, selfPrefix] at free
      omega
  have sameLongest : longest (candidates (added :: catalog.namespaces) name)
      = longest (candidates catalog.namespaces name) := by
    cases claimed : claims added.slug name with
    | false => simp [candidates, claimed]
    | true =>
      have isPrefix : added.slug.isPrefixOf name = true := by
        simp only [claims, Bool.and_eq_true] at claimed
        exact claimed.1
      simp only [captures, isPrefix, Bool.true_and, decide_eq_false_iff_not, Nat.not_le] at free
      simp only [candidates, List.filter_cons, claimed, ↓reduceIte, longest]
      cases chosen : longest (List.filter (fun n => claims n.slug name) catalog.namespaces) with
      | none =>
        simp only [claimedLength, candidates, chosen, Option.map_none, Option.getD_none] at free
        have positive : 0 < added.slug.length := List.length_pos_iff.mpr nonEmpty
        omega
      | some n =>
        simp only [claimedLength, candidates, chosen, Option.map_some, Option.getD_some] at free
        simp [free]
  rw [shape]
  simp only [resolve, List.any_cons, notSlug, Bool.false_or, sameLongest]

/-- Enabling keeps slugs unique. -/
theorem enable_keeps_unique {catalog after : Catalog} {existing : List (List Text)}
    {added : Namespace} (unique : SlugsUnique catalog.namespaces)
    (enabled : enable catalog existing added = .ok after) : SlugsUnique after.namespaces := by
  obtain ⟨shape, _, fresh, _⟩ := enable_spec enabled
  rw [shape]
  intro a ha b hb same
  rcases List.mem_cons.mp ha with aNew | aOld
  · rcases List.mem_cons.mp hb with bNew | bOld
    · rw [aNew, bNew]
    · exact absurd (by rw [← aNew]; exact same.symm) (fresh b bOld)
  · rcases List.mem_cons.mp hb with bNew | bOld
    · exact absurd (by rw [← bNew]; exact same) (fresh a aOld)
    · exact unique a aOld b bOld same

/-! ## Examples -/

/-- A name from its components. -/
def nameOf (components : List String) : List Text :=
  components.map text

/-- Two nested namespaces and a default registry holding `tools/cli`. -/
def sampleCatalog : Catalog :=
  ⟨[⟨nameOf ["acme"], 1⟩, ⟨nameOf ["acme", "infra"], 2⟩], some 9, [nameOf ["tools", "cli"]]⟩

/-- The slug of an enablement refusal, or nothing when it is accepted. -/
def refusalOf (catalog : Catalog) (existing : List (List Text)) (added : Namespace) :
    Option Refusal :=
  match enable catalog existing added with
  | .ok _ => none
  | .error reason => some reason

/-- Each outcome: the longest slug wins; a shorter slug takes what the
longer does not claim; a bare slug names no repository; an unclaimed name
goes to the default registry; without a default it is unknown; and a
namespaced name the default registry also holds is ambiguous. Enabling is
refused for an invalid slug, an enabled slug, and a slug that would capture
an existing repository, and accepted under a longer existing claim. -/
theorem namespace_examples :
    resolve sampleCatalog (nameOf ["acme", "infra", "db"])
        = .namespaced 2 (nameOf ["acme", "infra"]) (nameOf ["db"]) ∧
      resolve sampleCatalog (nameOf ["acme", "web"])
        = .namespaced 1 (nameOf ["acme"]) (nameOf ["web"]) ∧
      resolve sampleCatalog (nameOf ["acme", "infra"]) = .missingRepository ∧
      resolve sampleCatalog (nameOf ["tools", "cli"]) = .defaulted 9 (nameOf ["tools", "cli"]) ∧
      resolve { sampleCatalog with default := none } (nameOf ["tools", "cli"]) = .unknown ∧
      resolve { sampleCatalog with defaultRepositories := [nameOf ["acme", "web"]] }
        (nameOf ["acme", "web"]) = .ambiguous ∧
      refusalOf sampleCatalog [] ⟨nameOf ["Acme"], 3⟩ = some .invalidSlug ∧
      refusalOf sampleCatalog [] ⟨nameOf ["acme"], 3⟩ = some .duplicateSlug ∧
      refusalOf sampleCatalog [nameOf ["tools", "cli"]] ⟨nameOf ["tools"], 3⟩
        = some (.capturesRepository (nameOf ["tools", "cli"])) ∧
      refusalOf sampleCatalog [nameOf ["acme", "infra", "db"]] ⟨nameOf ["acme", "infra", "db"], 3⟩
        = some (.capturesRepository (nameOf ["acme", "infra", "db"])) ∧
      refusalOf { sampleCatalog with namespaces := [⟨nameOf ["acme", "infra"], 2⟩] }
        [nameOf ["acme", "infra", "db"]] ⟨nameOf ["acme"], 1⟩ = none := by
  decide

namespace Weak

/-- Enabling without the capture check. -/
def enableUnchecked (catalog : Catalog) (added : Namespace) : Catalog :=
  { catalog with namespaces := added :: catalog.namespaces }

/-- Without the check, enabling `tools` for registry 3 moves the default
registry's existing repository `tools/cli` to registry 3: pulls of the same
reference now return another registry's content. -/
theorem unchecked_enable_captures :
    resolve sampleCatalog (nameOf ["tools", "cli"]) = .defaulted 9 (nameOf ["tools", "cli"]) ∧
      resolve (enableUnchecked { sampleCatalog with defaultRepositories := [] }
          ⟨nameOf ["tools"], 3⟩) (nameOf ["tools", "cli"])
        = .namespaced 3 (nameOf ["tools"]) (nameOf ["cli"]) := by
  decide

end Weak

end Hub.Delivery.OciNamespace
