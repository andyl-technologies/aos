import Hub.Control.Revision

/-!
# Revisioned topology resources: what is proved

`Hub.Control.Revision` defines the generic revisioned resource. This module
states the invariant its steps keep and the properties each kind of resource
gets from it.

## Theorems

* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `head_is_published`: the head always names a published revision.
* `published_not_beyond_head`: every published revision is the head or older
  than it, so no revision is ever published without the head having moved
  to it.
* `publish_moves_head`: an accepted publish leaves the head on the revision,
  the revision published, the version incremented, and no observation.
* `rotation_coexists`: publishing a new revision leaves the previous head
  published.
* `observation_of_head`: a stored observation is of the current head.
* `effective_means_ready`: a resource that is effective is enabled and its
  current head was observed ready.
* `dependents_published`: every dependent references a published revision.
* `enabled_route_has_pin`: an enabled resource of a kind that needs a pin
  holds one, on a published revision.
* `referenced_not_removable`, `head_not_removable`: a referenced revision and
  the head can be neither revoked nor pruned.
* `prune_removes_only_unused`: a prune removes one revision, which is not a
  head and not referenced, and nothing else.
* `content_immutable`: a revision's content never changes while the revision
  exists.
* `url_owner_forever`: a URL reservation is permanent.
* `unreferenced_can_be_pruned`, `building_can_be_removed`,
  `dependent_can_detach`, `route_can_release_pin`, `staged_can_publish`:
  every revision and every dependent has an exit.
-/

namespace Hub.Control.Revision

variable {κ χ υ : Type} [DecidableEq κ] [DecidableEq υ]

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State κ χ υ) : Prop where
  /-- The head names a published revision. -/
  head_published : ∀ a h n, s.heads a = some h → h.revision = some n →
    s.revs (a, n) = some .published
  /-- A stored observation is of the current head. -/
  observed_head : ∀ a h o, s.heads a = some h → h.observed = some o →
    h.revision = some o.revision
  /-- Every dependent references a published revision. -/
  dep_published : ∀ d ∈ s.deps, s.revs (d.target, d.revision) = some .published
  /-- An enabled resource whose kind needs a pin holds one. -/
  enabled_pinned : ∀ a h, s.heads a = some h → h.enabled = true → h.needsPin = true →
    ∃ d ∈ s.deps, d.holder = a ∧ d.route = true
  /-- Every revision belongs to a resource and is below its next revision
  number. -/
  revs_lt : ∀ a n r, s.revs (a, n) = some r → ∃ h, s.heads a = some h ∧ n < h.next
  /-- Every published revision is the head or older than the head. -/
  published_le_head : ∀ a n h, s.heads a = some h → s.revs (a, n) = some .published →
    ∃ m, h.revision = some m ∧ n ≤ m
  /-- Every stored content belongs to a resource and is below its next
  revision number. -/
  contents_lt : ∀ a n c, s.contents (a, n) = some c → ∃ h, s.heads a = some h ∧ n < h.next

omit [DecidableEq κ] [DecidableEq υ] in
/-- The initial state satisfies the invariant. -/
theorem Inv.initial : Inv (State.initial : State κ χ υ) := by
  constructor <;> simp [State.initial]

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State κ χ υ} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  obtain ⟨i1, i2, i3, i4, i5, i6, i7⟩ := inv
  cases e with
  | define a pin =>
    simp only [Allowed] at allowed
    constructor <;> simp only [apply] <;> grind [Map.set]
  | stage a content =>
    cases hh : s.heads a with
    | none => simp [Allowed, hh] at allowed
    | some h => constructor <;> simp only [apply, hh] <;> grind [Map.set]
  | fail a n =>
    simp only [Allowed, State.stateOf] at allowed
    constructor <;> simp only [apply] <;> grind [Map.set]
  | publish a n expected =>
    cases hh : s.heads a with
    | none => simp [Allowed, hh] at allowed
    | some h =>
      simp only [Allowed, hh, State.stateOf, Head.before] at allowed
      constructor <;> simp only [apply, hh] <;> grind [Map.set]
  | observe a n ready =>
    cases hh : s.heads a with
    | none => simp [Allowed, State.headOf, hh] at allowed
    | some h =>
      simp only [Allowed, State.headOf, hh, Option.bind_some] at allowed
      constructor <;> simp only [apply, hh] <;> grind [Map.set]
  | enable a pin =>
    cases hh : s.heads a with
    | none => simp [Allowed, hh] at allowed
    | some h =>
      simp only [Allowed, hh, pinOk, State.stateOf] at allowed
      obtain ⟨off, ready, ok⟩ := allowed
      cases pin with
      | none =>
        have plain : h.needsPin = false := by cases hp : h.needsPin <;> simp_all
        constructor <;> simp only [apply, hh] <;> grind [Map.set]
      | some p =>
        obtain ⟨b, m⟩ := p
        have valid : s.revs (b, m) = some .published := by
          cases hp : h.needsPin
          · simp [hp] at ok
          · rw [hp] at ok
            exact of_decide_eq_true ok
        have held : (⟨a, b, m, true⟩ : Dependent κ) ∈ ⟨a, b, m, true⟩ :: s.deps :=
          List.mem_cons_self
        clear ok
        constructor <;> simp only [apply, hh] <;> grind [Map.set]
  | disable a =>
    cases hh : s.heads a with
    | none => simp [Allowed, hh] at allowed
    | some h =>
      simp only [Allowed, hh] at allowed
      constructor <;> simp only [apply, hh] <;> grind [Map.set]
  | attach holder b m =>
    simp only [Allowed, State.stateOf] at allowed
    constructor <;> simp only [apply] <;> grind
  | detach holder b m =>
    constructor <;> simp only [apply] <;> grind [List.mem_of_mem_erase]
  | revoke b m =>
    simp only [Allowed, State.stateOf, State.headOf, State.referenced] at allowed
    constructor <;> simp only [apply] <;> grind [Map.set]
  | prune b m =>
    simp only [Allowed, State.headOf, State.referenced] at allowed
    constructor <;> simp only [apply] <;> grind [Map.erase]
  | reserveUrl url a => exact ⟨i1, i2, i3, i4, i5, i6, i7⟩

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach {s t : State κ χ υ} (run : Star Step s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => i.step st) run inv

/-! ## Head and revisions agree -/

omit [DecidableEq κ] [DecidableEq υ] in
/-- The head always names a published revision: never one that is still
building, failed, revoked, or deleted. -/
theorem head_is_published {s : State κ χ υ} (inv : Inv s) {a : κ} {h : Head} {n : Nat}
    (found : s.heads a = some h) (isHead : h.revision = some n) :
    s.stateOf a n = some .published :=
  inv.head_published a h n found isHead

omit [DecidableEq κ] [DecidableEq υ] in
/-- Every published revision is the head or older than the head. A revision
is never marked published without the head having moved to it. -/
theorem published_not_beyond_head {s : State κ χ υ} (inv : Inv s) {a : κ} {h : Head} {n : Nat}
    (found : s.heads a = some h) (published : s.stateOf a n = some .published) :
    ∃ m, h.revision = some m ∧ n ≤ m :=
  inv.published_le_head a n h found published

/-- An accepted publish does all of its work: the head is on the revision,
at the next version, with no observation, and the revision is published. -/
theorem publish_moves_head {s : State κ χ υ} {a : κ} {n expected : Nat}
    (allowed : Allowed s (.publish a n expected)) :
    ∃ h, (apply s (.publish a n expected)).heads a = some h ∧ h.revision = some n ∧
      h.version = expected + 1 ∧ h.observed = none ∧
      (apply s (.publish a n expected)).stateOf a n = some .published := by
  cases hh : s.heads a with
  | none => simp [Allowed, hh] at allowed
  | some h =>
    simp only [Allowed, hh] at allowed
    simp [apply, hh, State.stateOf, allowed.1]

/-- Rotation overlaps: publishing a new revision leaves the previous head
published. Both are usable until the old one's dependents are gone. -/
theorem rotation_coexists {s : State κ χ υ} (inv : Inv s) {a : κ} {h : Head} {m n expected : Nat}
    (found : s.heads a = some h) (old : h.revision = some m)
    (allowed : Allowed s (.publish a n expected)) :
    (apply s (.publish a n expected)).stateOf a m = some .published ∧
      (apply s (.publish a n expected)).stateOf a n = some .published := by
  have was := inv.head_published a h m found old
  simp only [Allowed, found, Head.before, old, decide_eq_true_eq] at allowed
  have other : (a, m) ≠ (a, n) := by
    intro eq
    have := (Prod.mk.inj eq).2
    have := allowed.2.2
    omega
  simp [apply, found, State.stateOf, Map.set_other _ _ other, was]

/-! ## Desired and observed -/

omit [DecidableEq κ] [DecidableEq υ] in
/-- A stored observation is of the current head: no observation of an
earlier desired state survives a head move. -/
theorem observation_of_head {s : State κ χ υ} (inv : Inv s) {a : κ} {h : Head} {o : Observation}
    (found : s.heads a = some h) (seen : h.observed = some o) : h.revision = some o.revision :=
  inv.observed_head a h o found seen

omit [DecidableEq κ] [DecidableEq υ] in
/-- A resource that is effective is enabled, and the observation that says
it is ready is of its current head. -/
theorem effective_means_ready {s : State κ χ υ} {a : κ} (effective : s.effective a = true) :
    ∃ h n, s.heads a = some h ∧ h.enabled = true ∧ h.revision = some n ∧
      h.observed = some ⟨n, true⟩ := by
  simp only [State.effective] at effective
  cases hh : s.heads a with
  | none => simp [hh] at effective
  | some h =>
    simp only [hh, Bool.and_eq_true, Head.ready] at effective
    obtain ⟨on, ready⟩ := effective
    cases hr : h.revision with
    | none => simp [hr] at ready
    | some n =>
      cases ho : h.observed with
      | none => simp [hr, ho] at ready
      | some o =>
        simp only [hr, ho, Bool.and_eq_true, decide_eq_true_eq] at ready
        obtain ⟨rfl, isReady⟩ := ready
        refine ⟨h, o.revision, rfl, on, hr, ?_⟩
        rw [ho]
        cases o
        simp_all

/-! ## Dependents -/

omit [DecidableEq κ] [DecidableEq υ] in
/-- Every dependent references a revision that is published: not revoked,
not deleted, not still building. -/
theorem dependents_published {s : State κ χ υ} (inv : Inv s) {d : Dependent κ} (hd : d ∈ s.deps) :
    s.stateOf d.target d.revision = some .published :=
  inv.dep_published d hd

omit [DecidableEq κ] [DecidableEq υ] in
/-- An enabled resource of a kind that needs a pin holds one, and the grant
generation it pins is published. A route is never enabled with no grant
pin. -/
theorem enabled_route_has_pin {s : State κ χ υ} (inv : Inv s) {a : κ} {h : Head}
    (found : s.heads a = some h) (on : h.enabled = true) (kind : h.needsPin = true) :
    ∃ d ∈ s.deps, d.holder = a ∧ d.route = true ∧
      s.stateOf d.target d.revision = some .published := by
  obtain ⟨d, hd, holder, route⟩ := inv.enabled_pinned a h found on kind
  exact ⟨d, hd, holder, route, inv.dep_published d hd⟩

omit [DecidableEq υ] in
/-- A revision that a dependent references can be neither revoked nor
deleted. -/
theorem referenced_not_removable {s : State κ χ υ} {d : Dependent κ} (hd : d ∈ s.deps) :
    ¬ Allowed s (.revoke d.target d.revision) ∧ ¬ Allowed s (.prune d.target d.revision) := by
  have used : s.referenced d.target d.revision = true := by
    simp only [State.referenced, List.any_eq_true]
    exact ⟨d, hd, by simp⟩
  refine ⟨fun h => ?_, fun h => ?_⟩
  · have := h.2.2
    rw [used] at this
    cases this
  · have := h.2.2
    rw [used] at this
    cases this

omit [DecidableEq υ] in
/-- The head can be neither revoked nor deleted. -/
theorem head_not_removable {s : State κ χ υ} {a : κ} {h : Head} {n : Nat}
    (found : s.heads a = some h) (isHead : h.revision = some n) :
    ¬ Allowed s (.revoke a n) ∧ ¬ Allowed s (.prune a n) := by
  have head : s.headOf a = some n := by simp [State.headOf, found, isHead]
  exact ⟨fun h => h.2.1 head, fun h => h.2.1 head⟩

/-- A prune removes exactly one revision, and that revision is not a head
and not referenced. Every other revision, every head, and every dependent is
untouched. -/
theorem prune_removes_only_unused {s : State κ χ υ} {b : κ} {m : Nat}
    (allowed : Allowed s (.prune b m)) :
    s.headOf b ≠ some m ∧ (∀ d ∈ s.deps, ¬ (d.target = b ∧ d.revision = m)) ∧
      (∀ a n, (a, n) ≠ (b, m) → (apply s (.prune b m)).revs (a, n) = s.revs (a, n)) ∧
      (apply s (.prune b m)).heads = s.heads ∧ (apply s (.prune b m)).deps = s.deps := by
  obtain ⟨_, notHead, free⟩ := allowed
  refine ⟨notHead, ?_, ?_, rfl, rfl⟩
  · intro d hd both
    have used : s.referenced b m = true := by
      simp only [State.referenced, List.any_eq_true]
      exact ⟨d, hd, by simp [both.1, both.2]⟩
    rw [free] at used
    cases used
  · intro a n other
    simp [apply, Map.erase_other _ other]

/-- A revision's content never changes: after any step it is the same, or
the revision has been pruned. -/
theorem content_immutable {s t : State κ χ υ} (inv : Inv s) (step : Step s t) {a : κ} {n : Nat}
    {content : χ} (has : s.contents (a, n) = some content) :
    t.contents (a, n) = some content ∨ t.revs (a, n) = none := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | stage b c =>
    cases hh : s.heads b with
    | none => exact .inl (by simpa [apply, hh] using has)
    | some h =>
      obtain ⟨h', found, below⟩ := inv.contents_lt a n content has
      have other : (a, n) ≠ (b, h.next) := by
        intro eq
        obtain ⟨rfl, rfl⟩ := Prod.mk.inj eq
        rw [hh] at found
        cases found
        exact Nat.lt_irrefl _ below
      exact .inl (by simpa [apply, hh, Map.set_other _ _ other] using has)
  | prune b m =>
    by_cases same : (a, n) = (b, m)
    · exact .inr (by simp [apply, same])
    · exact .inl (by simpa [apply, Map.erase_other _ same] using has)
  | publish b m expected => simp only [apply]; cases s.heads b <;> exact .inl has
  | observe b m ready => simp only [apply]; cases s.heads b <;> exact .inl has
  | enable b pin => simp only [apply]; cases s.heads b <;> exact .inl has
  | disable b => simp only [apply]; cases s.heads b <;> exact .inl has
  | _ => exact .inl has

/-! ## URL reservations -/

/-- One step keeps a URL reservation. -/
theorem url_step {s t : State κ χ υ} (step : Step s t) {url : υ} {a : κ}
    (reserved : s.urls url = some a) : t.urls url = some a := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | reserveUrl url' b =>
    have other : url ≠ url' := fun eq => by rw [eq, allowed.1] at reserved; cases reserved
    simpa [apply, Map.set_other _ _ other] using reserved
  | stage b c => simp only [apply]; cases s.heads b <;> exact reserved
  | publish b m expected => simp only [apply]; cases s.heads b <;> exact reserved
  | observe b m ready => simp only [apply]; cases s.heads b <;> exact reserved
  | enable b pin => simp only [apply]; cases s.heads b <;> exact reserved
  | disable b => simp only [apply]; cases s.heads b <;> exact reserved
  | _ => exact reserved

/-- A URL reservation is permanent: once a URL belongs to a resource it
belongs to that resource in every later state. -/
theorem url_owner_forever {s t : State κ χ υ} (run : Star Step s t) {url : υ} {a : κ}
    (reserved : s.urls url = some a) : t.urls url = some a := by
  induction run with
  | refl => exact reserved
  | tail _ step ih => exact url_step step ih

/-! ## Every revision and dependent has an exit -/

/-- A revision that is not the head, not referenced, and not being built is
deleted in one step: superseded revisions do not accumulate. -/
theorem unreferenced_can_be_pruned {s : State κ χ υ} {b : κ} {m : Nat}
    (settled : settledRev s b m = true) (notHead : s.headOf b ≠ some m)
    (free : s.referenced b m = false) : CanReach Step (fun t => t.revs (b, m) = none) s :=
  CanReach.after ⟨.prune b m, ⟨settled, notHead, free⟩, rfl⟩ (CanReach.now (by simp [apply]))

/-- A revision left building can always be failed and then deleted: an
abandoned build does not stay forever. -/
theorem building_can_be_removed {s : State κ χ υ} (inv : Inv s) {a : κ} {n : Nat}
    (building : s.stateOf a n = some .building) :
    CanReach Step (fun t => t.revs (a, n) = none) s := by
  simp only [State.stateOf] at building
  have notHead : s.headOf a ≠ some n := by
    intro head
    simp only [State.headOf] at head
    cases hh : s.heads a with
    | none => simp [hh] at head
    | some h =>
      have := inv.head_published a h n hh (by simpa [hh] using head)
      rw [building] at this
      cases this
  have free : s.referenced a n = false := by
    cases used : s.referenced a n with
    | false => rfl
    | true =>
      simp only [State.referenced, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq] at used
      obtain ⟨d, hd, rfl, rfl⟩ := used
      have := inv.dep_published d hd
      rw [building] at this
      cases this
  refine CanReach.after ⟨.fail a n, building, rfl⟩
    (unreferenced_can_be_pruned ?_ notHead free)
  simp [settledRev, apply, State.stateOf]

/-- A dependent that is not a route's pin can always go away. -/
theorem dependent_can_detach {s : State κ χ υ} {holder target : κ} {revision : Nat}
    (held : ⟨holder, target, revision, false⟩ ∈ s.deps) :
    CanReach Step (fun t => t.deps = s.deps.erase ⟨holder, target, revision, false⟩) s :=
  CanReach.after ⟨.detach holder target revision, held, rfl⟩ (CanReach.now rfl)

/-- An enabled route can always be disabled, which releases every pin it
holds. -/
theorem route_can_release_pin {s : State κ χ υ} {a : κ} {h : Head} (found : s.heads a = some h)
    (on : h.enabled = true) :
    CanReach Step (fun t => ∀ d ∈ t.deps, ¬ (d.holder = a ∧ d.route = true)) s := by
  refine CanReach.after ⟨.disable a, by simp [Allowed, found, on], rfl⟩ (CanReach.now ?_)
  intro d hd
  simp only [apply, found, List.mem_filter] at hd
  have := hd.2
  grind

/-- A staged revision newer than the head can be published by whoever holds
the head's current version. -/
theorem staged_can_publish {s : State κ χ υ} {a : κ} {h : Head} {n : Nat}
    (found : s.heads a = some h) (building : s.stateOf a n = some .building)
    (newer : h.before n = true) :
    CanReach Step (fun t => t.headOf a = some n ∧ t.stateOf a n = some .published) s :=
  CanReach.after ⟨.publish a n h.version, by simp [Allowed, found, building, newer], rfl⟩
    (CanReach.now (by simp [apply, found, State.headOf, State.stateOf]))

end Hub.Control.Revision
