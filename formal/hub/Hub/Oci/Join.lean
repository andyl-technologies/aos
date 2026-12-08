import Hub.Oci.Wire

/-!
# Joining mechanisms on one registry

Each mechanism of the OCI registry (an upload session, the tag tables, the
ledger, an inventory build, the deletion operation, a repair plan) is joined
to the registry by a module `Hub.Oci.Refine*`: a machine whose state is the
shared registry (`Hub.Oci.Wire.State`) together with the mechanism's own
rows. Every such machine has the same two kinds of step:

* an **own** step: a transaction of the mechanism's own actor, which changes
  its rows and carries a list of registry statements, committed together;
* a **foreign** step: one registry statement of some other party, which the
  mechanism only observes. It may refuse to be an observer of a statement
  that writes a registry row it owns (its root, its claim, the fence).

`Machine` is that interface. It is what lets the mechanisms be composed
without looking inside them: `Hub.Oci.Registry` puts every mechanism on one
registry by requiring, of each transaction and its list of registry
statements, that every mechanism either *follows* (it observes each
statement in order) or *takes part*: some contiguous part of the list is the
statements of one of its own transactions, and it observes the statements
before and after. Two mechanisms can take part in one transaction that way:
the catalog insert of a push is the upload session's `finish` and the
ledger's `commit` at once. `Acts` is that disjunction and `Acts.star` says
either way the mechanism took steps of its own joined machine, so everything
proved of the joined machine holds in the composite.

## Theorems

* `follows_star`: observing a list of statements is a run of the joined
  machine.
* `Acts.star`: acting or following is a run of the joined machine.
* `run_append`: running two lists of statements in turn.
* `follows_wire`, `Acts.wire`: every mechanism that takes part ends on the
  registry the statements produce, so the mechanisms keep sharing one
  registry.
* `Acts.follow`, `Acts.whole`: the two simplest ways to take part.
* `All.invariant`, `All.wire`: the same for a list of instances of one
  mechanism (sessions, plans, builds).
* `Acts.invariant`: an invariant of the joined machine survives acting or
  following.
-/

namespace Hub.Oci

/-- A mechanism joined to the registry: its states, its steps, and the two
ways it takes part in a transaction. -/
structure Machine (σ : Type) where
  /-- The registry, and its requests in flight, as this mechanism holds it. -/
  wire : σ → Wire.State
  /-- One step of the joined machine. -/
  step : σ → σ → Prop
  /-- Observing one registry statement of another party. It relates no
  states when the mechanism cannot be an observer of the statement. -/
  follow : σ → Wire.Event → σ → Prop
  /-- An own transaction: the registry statements it carries and the state
  after it. -/
  own : σ → List Wire.Event → σ → Prop
  /-- Observing a statement is a step. -/
  follow_step : ∀ {a b : σ} {x : Wire.Event}, follow a x b → step a b
  /-- An own transaction is a step. -/
  own_step : ∀ {a b : σ} {xs : List Wire.Event}, own a xs b → step a b
  /-- An observed statement is allowed by the registry and is what changes
  it. -/
  follow_wire : ∀ {a b : σ} {x : Wire.Event}, follow a x b →
    Wire.Allowed (wire a) x ∧ wire b = Wire.apply (wire a) x
  /-- An own transaction's statements commit, and they are what changes the
  registry. -/
  own_wire : ∀ {a b : σ} {xs : List Wire.Event}, own a xs b → Wire.run (wire a) xs = some (wire b)
  /-- A step is zero or more steps of the registry. -/
  refines : ∀ {a b : σ}, step a b → Star Wire.Step (wire a) (wire b)

/-- Running two lists of statements in turn is running their
concatenation. -/
theorem Wire.run_append : ∀ (xs ys : List Wire.Event) (u v w : Wire.State),
    Wire.run u xs = some v → Wire.run v ys = some w → Wire.run u (xs ++ ys) = some w
  | [], _, u, v, w, first, second => by
    cases first
    exact second
  | x :: rest, ys, u, v, w, first, second => by
    simp only [Wire.run, List.cons_append] at first ⊢
    split at first
    · next ok =>
      simp only [ok, ite_true]
      exact Wire.run_append rest ys _ v w first second
    · cases first

namespace Machine

/-- Observing a list of statements in order. -/
def follows {σ : Type} (m : Machine σ) : List Wire.Event → σ → σ → Prop
  | [], a, b => b = a
  | x :: rest, a, b => ∃ c, m.follow a x c ∧ follows m rest c b

variable {σ : Type} (m : Machine σ)

/-- How a mechanism takes part in a transaction that carries the statements
`xs`: it observes all of them; or it observes some, runs an own transaction
that carries the next ones, and observes the rest. -/
def Acts (xs : List Wire.Event) (a b : σ) : Prop :=
  m.follows xs a b ∨
    ∃ before mine after a' b', xs = before ++ mine ++ after ∧ m.follows before a a' ∧
      m.own a' mine b' ∧ m.follows after b' b

/-- Observing a list of statements is a run of the joined machine. -/
theorem follows_star {σ : Type} (m : Machine σ) :
    ∀ (xs : List Wire.Event) (a b : σ), m.follows xs a b → Star m.step a b
  | [], a, b, done => by
    cases done
    exact .refl a
  | _ :: rest, _, b, ⟨c, first, more⟩ =>
    Star.head (m.follow_step first) (follows_star m rest c b more)

/-- Observed statements commit, and they are what changes the registry. -/
theorem follows_wire {σ : Type} (m : Machine σ) :
    ∀ (xs : List Wire.Event) (a b : σ), m.follows xs a b →
      Wire.run (m.wire a) xs = some (m.wire b)
  | [], a, b, done => by
    cases done
    rfl
  | x :: rest, a, b, ⟨c, first, more⟩ => by
    obtain ⟨ok, after⟩ := m.follow_wire first
    have guarded : Wire.guard (m.wire a) x = true := ok
    simp only [Wire.run, guarded, ite_true]
    rw [← after]
    exact follows_wire m rest c b more

/-- **Acting or following is a run of the joined machine.** -/
theorem Acts.star {xs : List Wire.Event} {a b : σ} (acts : m.Acts xs a b) : Star m.step a b := by
  rcases acts with followed | ⟨before, mine, after, a', b', _, first, own, last⟩
  · exact m.follows_star xs a b followed
  · exact ((m.follows_star before a a' first).tail (m.own_step own)).trans
      (m.follows_star after b' b last)

/-- **Every mechanism that takes part ends on the registry the statements
produce.** -/
theorem Acts.wire {xs : List Wire.Event} {a b : σ} (acts : m.Acts xs a b) :
    Wire.run (m.wire a) xs = some (m.wire b) := by
  rcases acts with followed | ⟨before, mine, after, a', b', rfl, first, own, last⟩
  · exact m.follows_wire xs a b followed
  · exact Wire.run_append _ _ _ _ _
      (Wire.run_append _ _ _ _ _ (m.follows_wire _ _ _ first) (m.own_wire own))
      (m.follows_wire _ _ _ last)

/-- A mechanism that observes every statement takes part. -/
theorem Acts.follow {xs : List Wire.Event} {a b : σ} (followed : m.follows xs a b) :
    m.Acts xs a b :=
  .inl followed

/-- A mechanism whose own transaction carries exactly the statements takes
part. -/
theorem Acts.whole {xs : List Wire.Event} {a b : σ} (own : m.own a xs b) : m.Acts xs a b :=
  .inr ⟨[], xs, [], a, b, by simp, rfl, own, rfl⟩

/-- An invariant of the joined machine that may rely on the registry
invariant survives acting or following, and so does the registry
invariant. -/
theorem Acts.invariant {good : σ → Prop}
    (keep : ∀ a b, Oci.Inv (m.wire a).reg → good a → m.step a b → good b)
    {xs : List Wire.Event} {a b : σ} (acts : m.Acts xs a b) (inv : Oci.Inv (m.wire a).reg)
    (init : good a) : Oci.Inv (m.wire b).reg ∧ good b :=
  Star.invariant (inv := fun u => Oci.Inv (m.wire u).reg ∧ good u)
    (fun u v h st => ⟨Wire.Inv.wire (m.refines st) h.1, keep u v h.1 h.2 st⟩)
    (Acts.star m acts) ⟨inv, init⟩

/-- Every instance in a list of instances of one mechanism takes part. -/
def All (xs : List Wire.Event) : List σ → List σ → Prop
  | [], bs => bs = []
  | a :: rest, bs => ∃ b more, bs = b :: more ∧ m.Acts xs a b ∧ All xs rest more

/-- An invariant of every instance survives a transaction. -/
theorem All.invariant {σ : Type} (m : Machine σ) {good : σ → Prop}
    (keep : ∀ a b, Oci.Inv (m.wire a).reg → good a → m.step a b → good b)
    {xs : List Wire.Event} :
    ∀ (as bs : List σ), m.All xs as bs → (∀ a ∈ as, Oci.Inv (m.wire a).reg ∧ good a) →
      ∀ b ∈ bs, good b
  | [], bs, all, _, b, hb => by
    cases all
    cases hb
  | a :: rest, _, ⟨b', more, rfl, acts, others⟩, init, b, hb => by
    rcases List.mem_cons.mp hb with rfl | later
    · exact (Acts.invariant m keep acts (init a List.mem_cons_self).1
        (init a List.mem_cons_self).2).2
    · exact All.invariant m keep rest more others
        (fun a' ha => init a' (List.mem_cons_of_mem _ ha)) b later

/-- Instances that shared one registry share the registry the statements
produce. -/
theorem All.wire {σ : Type} (m : Machine σ) {xs : List Wire.Event} {w w' : Wire.State}
    (ran : Wire.run w xs = some w') :
    ∀ (as bs : List σ), m.All xs as bs → (∀ a ∈ as, m.wire a = w) → ∀ b ∈ bs, m.wire b = w'
  | [], bs, all, _, b, hb => by
    cases all
    cases hb
  | a :: rest, _, ⟨b', more, rfl, acts, others⟩, init, b, hb => by
    rcases List.mem_cons.mp hb with rfl | later
    · have := Acts.wire m acts
      rw [init a List.mem_cons_self, ran] at this
      exact (Option.some.inj this).symm
    · exact All.wire m ran rest more others
        (fun a' ha => init a' (List.mem_cons_of_mem _ ha)) b later

end Machine

end Hub.Oci
