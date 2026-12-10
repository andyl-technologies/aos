import Hub.Control.Method

/-!
# A method table as a whole: duplicates, pairs, counts, and manifests

`Hub.Control.Method` states the rules one row must satisfy. This module
states what a table of rows must satisfy together, and how an
implementation's own classification is compared with it.

## Duplicates and lookup

A table names each method once (`distinct`). `lookup` finds the row of a
service and a method name; in a table without duplicates it finds every row
(`lookup_of_mem`), so the table is a function from methods to classes.

## Pairs

A plan and its apply share a *pair identity*. `pairsOk` checks that no two
plans share one, no two applies share one, every plan has an apply of the
same pair in the same service with the same exposure and the matching name
(`PlanX` and `X`, or one of two named exceptions), and every apply has such
a plan. Together: every pair identity has exactly one plan and exactly one
apply (`plan_has_apply`, `apply_has_plan`).

## Comparing an implementation's manifest

An implementation states its own classification as a manifest of `Claim`s.
`compare` reports the methods the specification classifies and the manifest
does not (`missing`), the manifest rows that name no method of the
specification (`extra`), and the methods both name but describe differently
(`differs`). The refinements the specification adds (the admission kind and
the replay kind) are not part of a claim.

## Theorems

* `distinctOn_unique`: two rows of a list whose keys are distinct, with the
  same key, are one row.
* `named_iff`: a row is named by a service and a method exactly when it
  has them.
* `lookup_sound`, `lookup_of_mem`: looking a method up returns a row of the
  list with that service and name, and returns every row of a list without
  duplicates.
* `paired_spec`: a paired plan and apply share a service, an exposure, and
  a pair identity.
* `plan_unique`, `apply_unique`, `plan_has_apply`, `apply_has_plan`: every
  pair identity has exactly one plan and one apply, in one service, with
  one exposure.
* `mem_missing`, `mem_extra`, `conforms_classified`, `conforms_known`: what
  a manifest comparison reports, and what an empty report means.
-/

namespace Hub.Control.Method

/-! ## Lookup and duplicates -/

/-- Whether no two rows of a list share a key, among the rows that have
one. -/
def distinctOn {κ : Type} [DecidableEq κ] (key : Row → Option κ) : List Row → Bool
  | [] => true
  | r :: rest =>
    (match key r with
     | none => true
     | some k => rest.all fun other => decide (key other ≠ some k)) &&
      distinctOn key rest

/-- Whether no two rows are the same method. -/
def distinct (table : List Row) : Bool :=
  distinctOn Row.path table

/-- The row of a method, if the list has one. -/
def lookup (table : List Row) (service : Service) (method : String) : Option Row :=
  table.find? fun r => r.named service method

/-- Two rows of a list whose keys are distinct, with the same key, are one
row. -/
theorem distinctOn_unique {κ : Type} [DecidableEq κ] {key : Row → Option κ} {table : List Row}
    (ok : distinctOn key table = true) {a b : Row} (ha : a ∈ table) (hb : b ∈ table) {k : κ}
    (ka : key a = some k) (kb : key b = some k) : a = b := by
  induction table with
  | nil => cases ha
  | cons head rest ih =>
    simp only [distinctOn, Bool.and_eq_true] at ok
    obtain ⟨first, others⟩ := ok
    have apart : ∀ other ∈ rest, key head = some k → key other ≠ some k := by
      intro other member headKey
      rw [headKey] at first
      simpa using List.all_eq_true.mp first other member
    rcases List.mem_cons.mp ha with ha | ha <;> rcases List.mem_cons.mp hb with hb | hb
    · rw [ha, hb]
    · exact absurd kb (apart b hb (ha ▸ ka))
    · exact absurd ka (apart a ha (hb ▸ kb))
    · exact ih others ha hb

/-- A row that is named by a service and a method has them. -/
theorem named_iff {r : Row} {service : Service} {method : String} :
    r.named service method = true ↔ r.service = service ∧ r.method = method := by
  simp [Row.named]

/-- A looked-up row is a row of the list with that service and name. -/
theorem lookup_sound {table : List Row} {service : Service} {method : String} {r : Row}
    (found : lookup table service method = some r) :
    r ∈ table ∧ r.service = service ∧ r.method = method := by
  unfold lookup at found
  have holds := List.find?_some found
  exact ⟨List.mem_of_find?_eq_some found, named_iff.mp holds⟩

/-- **Every row is found.** In a list with no duplicate method, looking up a
row's service and name returns that row. -/
theorem lookup_of_mem {table : List Row} (ok : distinct table = true) {r : Row} (member : r ∈ table) :
    lookup table r.service r.method = some r := by
  cases found : lookup table r.service r.method with
  | none =>
    simp only [lookup, List.find?_eq_none] at found
    exact absurd (named_iff.mpr ⟨rfl, rfl⟩) (found r member)
  | some other =>
    obtain ⟨otherMember, service, method⟩ := lookup_sound found
    have same : other.path = some (r.service, r.method) := by simp [Row.path, service, method]
    rw [distinctOn_unique ok otherMember member same rfl]

/-! ## Pairs -/

/-- Whether a plan and an apply have matching names: `PlanX` and `X`, or one
of the two pairs whose apply keeps the word `Apply` to tell it from the
operation it starts. -/
def namesPaired (p a : Row) : Bool :=
  p.method == "Plan" ++ a.method ||
    (p.service == .container && p.method == "PlanContainerRegistryPurgeFence" &&
      a.method == "ApplyContainerRegistryPurgeFence") ||
    (p.service == .delivery && p.method == "PlanDeliveryDestination" &&
      a.method == "ApplyDeliveryDestination")

/-- Whether the first row is a plan and the second an apply of one pair
identity. -/
def samePair (p a : Row) : Bool :=
  match p.cls, a.cls with
  | .plan planned, .apply applied _ => planned == applied
  | _, _ => false

/-- Whether the first row is the plan of the second: one service, one
exposure, one pair identity, matching names. -/
def paired (p a : Row) : Bool :=
  p.service == a.service && p.exposure == a.exposure && samePair p a && namesPaired p a

/-- Whether every pair identity of a list has exactly one plan and one
apply, in one service with one exposure and matching names. -/
def pairsOk (table : List Row) : Bool :=
  distinctOn Row.planPair table && distinctOn Row.applyPair table &&
    table.all (fun p => p.planPair.isNone || table.any fun a => paired p a) &&
    table.all (fun a => a.applyPair.isNone || table.any fun p => paired p a)

/-- What `paired` establishes. -/
theorem paired_spec {p a : Row} (ok : paired p a = true) :
    p.service = a.service ∧ p.exposure = a.exposure ∧
      ∃ pair outcome, p.cls = .plan pair ∧ a.cls = .apply pair outcome := by
  simp only [paired, Bool.and_eq_true, beq_iff_eq] at ok
  refine ⟨ok.1.1.1, ok.1.1.2, ?_⟩
  have same := ok.1.2
  unfold samePair at same
  split at same
  · next planned applied outcome isPlan isApply =>
    exact ⟨planned, outcome, isPlan, by rw [isApply, beq_iff_eq.mp same]⟩
  · cases same

/-- No pair identity has two plans. -/
theorem plan_unique {table : List Row} (ok : pairsOk table = true) {p q : Row} (hp : p ∈ table)
    (hq : q ∈ table) {pair : String} (isPlan : p.cls = .plan pair) (alsoPlan : q.cls = .plan pair) :
    p = q := by
  simp only [pairsOk, Bool.and_eq_true] at ok
  exact distinctOn_unique (k := pair) ok.1.1.1 hp hq (by simp [Row.planPair, isPlan])
    (by simp [Row.planPair, alsoPlan])

/-- No pair identity has two applies. -/
theorem apply_unique {table : List Row} (ok : pairsOk table = true) {a b : Row} (ha : a ∈ table)
    (hb : b ∈ table) {pair : String} {first second : Outcome} (isApply : a.cls = .apply pair first)
    (alsoApply : b.cls = .apply pair second) : a = b := by
  simp only [pairsOk, Bool.and_eq_true] at ok
  exact distinctOn_unique (k := pair) ok.1.1.2 ha hb (by simp [Row.applyPair, isApply])
    (by simp [Row.applyPair, alsoApply])

/-- **Every plan has exactly one apply.** A plan's pair identity has an
apply in the same service with the same exposure, and no other apply. -/
theorem plan_has_apply {table : List Row} (ok : pairsOk table = true) {p : Row} (hp : p ∈ table)
    {pair : String} (isPlan : p.cls = .plan pair) :
    ∃ a ∈ table, (∃ outcome, a.cls = .apply pair outcome) ∧ a.service = p.service ∧
      a.exposure = p.exposure ∧
      ∀ b ∈ table, (∃ outcome, b.cls = .apply pair outcome) → b = a := by
  have parts := ok
  simp only [pairsOk, Bool.and_eq_true] at parts
  have each := List.all_eq_true.mp parts.1.2 p hp
  simp only [Row.planPair, isPlan, Option.isNone_some, Bool.false_or, List.any_eq_true] at each
  obtain ⟨a, ha, isPaired⟩ := each
  obtain ⟨service, exposure, planned, outcome, planClass, applyClass⟩ := paired_spec isPaired
  have same : planned = pair := by
    rw [isPlan] at planClass
    exact (Class.plan.inj planClass).symm
  subst same
  exact ⟨a, ha, ⟨outcome, applyClass⟩, service.symm, exposure.symm,
    fun b hb ⟨_, other⟩ => apply_unique ok hb ha other applyClass⟩

/-- **Every apply has exactly one plan.** An apply's pair identity has a
plan in the same service with the same exposure, and no other plan. -/
theorem apply_has_plan {table : List Row} (ok : pairsOk table = true) {a : Row} (ha : a ∈ table)
    {pair : String} {outcome : Outcome} (isApply : a.cls = .apply pair outcome) :
    ∃ p ∈ table, p.cls = .plan pair ∧ p.service = a.service ∧ p.exposure = a.exposure ∧
      ∀ q ∈ table, q.cls = .plan pair → q = p := by
  have parts := ok
  simp only [pairsOk, Bool.and_eq_true] at parts
  have each := List.all_eq_true.mp parts.2 a ha
  simp only [Row.applyPair, isApply, Option.isNone_some, Bool.false_or, List.any_eq_true] at each
  obtain ⟨p, hp, isPaired⟩ := each
  obtain ⟨service, exposure, planned, applied, planClass, applyClass⟩ := paired_spec isPaired
  have same : planned = pair := by
    rw [isApply] at applyClass
    exact (Class.apply.inj applyClass).1.symm
  subst same
  exact ⟨p, hp, planClass, service, exposure,
    fun q hq other => plan_unique ok hq hp other planClass⟩

/-! ## Counting -/

/-- How many rows of a list have a kind of class. -/
def count (table : List Row) (kind : Kind) : Nat :=
  (table.filter fun r => r.cls.kind == kind).length

/-- How many rows of a list have each kind of class, in the order of
`Kind.all`. -/
def counts (table : List Row) : List Nat :=
  Kind.all.map (count table)

/-! ## Comparing a manifest -/

/-- One row of an implementation's manifest: what it says about a method.
The service is a name, because a manifest may name a service the
specification does not have. -/
structure Claim where
  /-- The service's protobuf name. -/
  service : String
  /-- The method's protobuf name. -/
  method : String
  /-- Who may call it. -/
  exposure : Exposure
  /-- Whether it changes durable state. -/
  durable : Bool
  /-- Whether it starts or completes work outside its transaction. -/
  externalEffects : Bool
  /-- The kind of its class. -/
  kind : Kind
  /-- The pair identity, for a plan or an apply. -/
  pair : Option String
  /-- What it returns, for an apply. -/
  outcome : Option Outcome
  /-- Which event it is, for an append-only event. -/
  eventKind : Option EventKind
  deriving DecidableEq, Repr

/-- What a manifest that agrees with the specification says about a row. -/
def Row.claim (r : Row) : Claim :=
  { service := r.service.name
    method := r.method
    exposure := r.exposure
    durable := r.durable
    externalEffects := r.externalEffects
    kind := r.cls.kind
    pair :=
      match r.cls with
      | .plan pair => some pair
      | .apply pair _ => some pair
      | _ => none
    outcome :=
      match r.cls with
      | .apply _ outcome => some outcome
      | _ => none
    eventKind :=
      match r.cls with
      | .appendOnly kind => some kind
      | _ => none }

/-- Whether a claim is about a row's method. -/
def Claim.names (c : Claim) (r : Row) : Bool :=
  r.service.name == c.service && r.method == c.method

/-- The result of comparing a manifest with the specification. -/
structure Comparison where
  /-- Methods the specification classifies and the manifest does not. -/
  missing : List Row
  /-- Manifest rows that name no method of the specification. -/
  extra : List Claim
  /-- Methods both name, where the manifest's first row for the method says
  something else than the specification. -/
  differs : List (Row × Claim)

/-- Compares a manifest with the specification's table. `scope` is the part
of the table the question is about: `missing` and `differs` are reported for
its rows, and `extra` for every manifest row the whole table lacks. -/
def compare (table scope : List Row) (manifest : List Claim) : Comparison :=
  { missing := scope.filter fun r => !manifest.any fun c => c.names r
    extra := manifest.filter fun c => !table.any fun r => c.names r
    differs := scope.filterMap fun r =>
      (manifest.find? fun c => c.names r).bind fun c =>
        if r.claim = c then none else some (r, c) }

/-- Whether a comparison found nothing. -/
def Comparison.conforms (c : Comparison) : Bool :=
  c.missing.isEmpty && c.extra.isEmpty && c.differs.isEmpty

/-- A row is reported missing exactly when it is in scope and no manifest
row is about it. -/
theorem mem_missing {table scope : List Row} {manifest : List Claim} {r : Row} :
    r ∈ (compare table scope manifest).missing ↔
      r ∈ scope ∧ ∀ c ∈ manifest, c.names r = false := by
  simp [compare]

/-- A manifest row is reported extra exactly when no row of the table is the
method it names. -/
theorem mem_extra {table scope : List Row} {manifest : List Claim} {c : Claim} :
    c ∈ (compare table scope manifest).extra ↔
      c ∈ manifest ∧ ∀ r ∈ table, c.names r = false := by
  simp [compare]

/-- A manifest that conforms states every row of the table as the
specification does. -/
theorem conforms_classified {table : List Row} {manifest : List Claim}
    (ok : (compare table table manifest).conforms = true) {r : Row} (member : r ∈ table) :
    r.claim ∈ manifest := by
  simp only [Comparison.conforms, Bool.and_eq_true, List.isEmpty_iff] at ok
  obtain ⟨⟨noMissing, _⟩, noDiffers⟩ := ok
  cases found : manifest.find? fun c => c.names r with
  | none =>
    have absent : r ∈ (compare table table manifest).missing :=
      mem_missing.mpr ⟨member, fun c hc => by simpa using List.find?_eq_none.mp found c hc⟩
    rw [noMissing] at absent
    cases absent
  | some c =>
    by_cases agree : r.claim = c
    · rw [agree]
      exact List.mem_of_find?_eq_some found
    · have reported : (r, c) ∈ (compare table table manifest).differs := by
        simp only [compare, List.mem_filterMap]
        exact ⟨r, member, by simp [found, agree]⟩
      rw [noDiffers] at reported
      cases reported

/-- A manifest that conforms names only methods of the table. -/
theorem conforms_known {table : List Row} {manifest : List Claim}
    (ok : (compare table table manifest).conforms = true) {c : Claim} (member : c ∈ manifest) :
    ∃ r ∈ table, c.names r = true := by
  simp only [Comparison.conforms, Bool.and_eq_true, List.isEmpty_iff] at ok
  obtain ⟨⟨_, noExtra⟩, _⟩ := ok
  cases known : table.any fun r => c.names r with
  | true => simpa using known
  | false =>
    have reported : c ∈ (compare table table manifest).extra :=
      mem_extra.mpr ⟨member, by simpa using known⟩
    rw [noExtra] at reported
    cases reported

end Hub.Control.Method
