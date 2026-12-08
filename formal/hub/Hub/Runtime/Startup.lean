import Hub.Runtime.Topology

/-!
# Startup: configuration check and pairing

A native process opens its listener only after two checks, in this order.

1. **Configuration.** `Topology.start` on the build and the configured
   deployment. A mode whose required mechanisms are missing or too weak is
   refused before the database is opened.
2. **Pairing** (hybrid only). The native Hub calls the paired Worker's
   authenticated capability endpoint and compares the reply with what it
   needs (`pair`): the storage-work protocol version it will issue, every
   capability its configured features require, and, when it renders console
   pages, the identity of the console asset bundle those pages reference.
   An unreachable Worker, a missing capability, or a different bundle
   leaves the process not ready. It retries for a bounded time and then
   exits; it never serves on an assumption.

`pair` is the startup instance of the general rule in
`Hub.Lifecycle.Versions`: a capability the peer did not advertise is never
assumed (`negotiate`), and an operation is issued only at a version both
sides speak. `Hub.Runtime.Negotiation` proves that correspondence
(`pair_is_negotiation`) and covers per-plan negotiation and rolling
upgrades; this module covers only the readiness gate.

The check is made once per process start. A Worker redeployed afterwards is
caught by per-operation negotiation, not by this gate.

A crash at any point returns the process to the beginning; nothing here is
durable, so there is nothing to recover.

## Theorems

* `pair_ready_iff`: pairing succeeds exactly when the peer answered, speaks
  the protocol, advertises every needed capability, and serves the needed
  console bundle.
* `pair_missing_capability`, `pair_console_mismatch`, `pair_unreachable`:
  each failure refuses.
* `check_iff`: the executable check accepts exactly the allowed steps.
* `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `serving_admissible`: a serving process passed the configuration check.
* `serving_hybrid_paired`: a serving hybrid process verified a peer that
  meets its needs.
* `refused_stays_down`: a refused configuration never serves without a
  restart.
* `can_serve`: from any state, an admissible configuration with (in hybrid)
  a compatible Worker reaches serving.
-/

namespace Hub.Runtime.Startup

open Hub.Runtime.Topology

/-! ## Pairing -/

/-- A named capability of the Worker. -/
inductive Capability where
  /-- The closed storage-work operation set. -/
  | storageWork
  /-- Batched metadata inspection. -/
  | metadataBatch
  /-- Deletion bound to the provider's upload version. -/
  | gcIncarnation
  deriving DecidableEq, Repr

/-- What the Worker's authenticated capability reply says. -/
structure Peer where
  /-- The storage-work protocol versions it accepts. -/
  protocols : List Nat
  /-- The capabilities it advertises. -/
  capabilities : List Capability
  /-- The console asset bundle it serves, if any. -/
  consoleAsset : Option Nat
  deriving DecidableEq, Repr

/-- What this native process needs from its Worker. -/
structure Needs where
  /-- The storage-work protocol version it issues. -/
  protocol : Nat
  /-- The capabilities its configured features use. -/
  capabilities : List Capability
  /-- The console bundle its pages reference; `none` for a storage-only
  client that renders no pages. -/
  consoleAsset : Option Nat
  deriving DecidableEq, Repr

/-- Why pairing fails. -/
inductive PairRefusal where
  /-- No authenticated reply. -/
  | unreachable
  /-- The peer does not accept the protocol version. -/
  | protocol
  /-- The peer lacks a needed capability. -/
  | capability (missing : Capability)
  /-- The peer serves no console bundle, or a different one. -/
  | console
  deriving DecidableEq, Repr

/-- The readiness decision: `none` when the peer meets every need. -/
def pair (needs : Needs) : Option Peer → Option PairRefusal
  | none => some .unreachable
  | some peer =>
    if needs.protocol ∉ peer.protocols then some .protocol
    else
      match needs.capabilities.find? (· ∉ peer.capabilities) with
      | some missing => some (.capability missing)
      | none =>
        match needs.consoleAsset with
        | none => none
        | some bundle => if peer.consoleAsset = some bundle then none else some .console

/-- Pairing succeeds exactly when the peer answered, accepts the protocol,
advertises every needed capability, and serves the needed bundle. -/
theorem pair_ready_iff (needs : Needs) (peer : Option Peer) :
    pair needs peer = none ↔
      ∃ p, peer = some p ∧ needs.protocol ∈ p.protocols ∧
        (∀ c ∈ needs.capabilities, c ∈ p.capabilities) ∧
        (∀ bundle, needs.consoleAsset = some bundle → p.consoleAsset = some bundle) := by
  cases peer with
  | none => simp [pair]
  | some p =>
    simp only [pair, Option.some.injEq, exists_eq_left']
    by_cases speaks : needs.protocol ∈ p.protocols
    · simp only [speaks, not_true_eq_false, ite_false, true_and]
      cases found : needs.capabilities.find? (· ∉ p.capabilities) with
      | some missing =>
        have lacks := List.find?_some found
        have listed := List.mem_of_find?_eq_some found
        simp only [decide_eq_true_eq] at lacks
        simp only [reduceCtorEq, false_iff, not_and]
        exact fun all => absurd (all missing listed) lacks
      | none =>
        have all : ∀ c ∈ needs.capabilities, c ∈ p.capabilities := by
          intro c mem
          have := List.find?_eq_none.mp found c mem
          simpa using this
        cases wanted : needs.consoleAsset with
        | none => simpa using all
        | some bundle =>
          by_cases same : p.consoleAsset = some bundle
          · simpa [same] using all
          · simp [same]
    · simp [speaks]

/-- A missing capability is never assumed. -/
theorem pair_missing_capability {needs : Needs} {peer : Peer} {c : Capability}
    (needed : c ∈ needs.capabilities) (lacks : c ∉ peer.capabilities) :
    pair needs (some peer) ≠ none := by
  intro ready
  obtain ⟨p, same, _, all, _⟩ := (pair_ready_iff needs (some peer)).mp ready
  cases same
  exact lacks (all c needed)

/-- A different console bundle, or none, fails readiness. -/
theorem pair_console_mismatch {needs : Needs} {peer : Peer} {bundle : Nat}
    (wanted : needs.consoleAsset = some bundle) (differs : peer.consoleAsset ≠ some bundle) :
    pair needs (some peer) ≠ none := by
  intro ready
  obtain ⟨p, same, _, _, console⟩ := (pair_ready_iff needs (some peer)).mp ready
  cases same
  exact differs (console bundle wanted)

/-- No reply fails readiness. -/
theorem pair_unreachable (needs : Needs) : pair needs none = some .unreachable :=
  rfl

/-! ## The startup sequence -/

/-- Where a process is in its startup. -/
inductive Phase where
  /-- Started; nothing checked. -/
  | configured
  /-- The configuration passed. -/
  | checked
  /-- The database is open and migrated. -/
  | migrated
  /-- The paired Worker met the needs. -/
  | paired
  /-- The listener is open. -/
  | serving
  /-- The configuration was refused; the process exits. -/
  | refused
  deriving DecidableEq, Repr

/-- What a process is configured with. -/
structure Config where
  /-- How the binary implements each mechanism. -/
  build : Build
  /-- The configured deployment. -/
  deployment : Deployment
  /-- What it needs from a paired Worker. -/
  needs : Needs

/-- One process's volatile startup state. -/
structure State where
  /-- The phase. -/
  phase : Phase
  /-- The capability reply that passed pairing, if any. -/
  peer : Option Peer
  deriving DecidableEq, Repr

/-- A freshly started process. -/
def State.initial : State := ⟨.configured, none⟩

/-- One step of startup. -/
inductive Event where
  /-- Evaluate the admissibility rule. -/
  | check
  /-- Open the database and run migrations. -/
  | openDatabase
  /-- Ask the Worker for its capabilities; `none` is no reply. -/
  | pair (reply : Option Peer)
  /-- Open the listener. -/
  | listen
  /-- The process dies or is stopped, and starts again. -/
  | crash
  deriving DecidableEq, Repr

/-- When a step may happen. A hybrid process listens only once paired; any
other process listens once its database is open. -/
def Allowed (cfg : Config) (s : State) : Event → Prop
  | .check => s.phase = .configured
  | .openDatabase => s.phase = .checked
  | .pair _ => s.phase = .migrated ∧ cfg.deployment.mode = .hybrid
  | .listen =>
    (cfg.deployment.mode = .hybrid ∧ s.phase = .paired) ∨
      (cfg.deployment.mode ≠ .hybrid ∧ s.phase = .migrated)
  | .crash => True

/-- Whether a step is allowed is decided by its guard. -/
instance (cfg : Config) (s : State) (e : Event) : Decidable (Allowed cfg s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. A failed pairing leaves the process where it was, to
retry or to exit. -/
def apply (cfg : Config) (s : State) : Event → State
  | .check =>
    { s with phase := if start cfg.build cfg.deployment = none then .checked else .refused }
  | .openDatabase => { s with phase := .migrated }
  | .pair reply =>
    if pair cfg.needs reply = none then { phase := .paired, peer := reply } else s
  | .listen => { s with phase := .serving }
  | .crash => State.initial

/-- One step. -/
def Step (cfg : Config) (s t : State) : Prop :=
  ∃ e, Allowed cfg s e ∧ t = apply cfg s e

/-- Decides whether a step is allowed. -/
def check (cfg : Config) (s : State) (e : Event) : Bool :=
  decide (Allowed cfg s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff (cfg : Config) (s : State) (e : Event) :
    check cfg s e = true ↔ Allowed cfg s e := by
  simp [check]

/-- Whether the remembered reply meets the needs. -/
def Paired (cfg : Config) (s : State) : Prop :=
  ∃ p, s.peer = some p ∧ pair cfg.needs (some p) = none

/-- What holds in every reachable state. -/
structure Inv (cfg : Config) (s : State) : Prop where
  /-- Past the configuration check, the configuration is admissible. -/
  admitted : s.phase = .checked ∨ s.phase = .migrated ∨ s.phase = .paired ∨ s.phase = .serving →
    start cfg.build cfg.deployment = none
  /-- A paired process, and a serving hybrid process, holds a reply that
  meets its needs. -/
  paired : s.phase = .paired ∨ (s.phase = .serving ∧ cfg.deployment.mode = .hybrid) →
    Paired cfg s

/-- A fresh process satisfies the invariant. -/
theorem Inv.initial (cfg : Config) : Inv cfg State.initial :=
  ⟨by simp [State.initial], by simp [State.initial]⟩

/-- Every step keeps the invariant. -/
theorem Inv.step {cfg : Config} {s t : State} (inv : Inv cfg s) (step : Step cfg s t) :
    Inv cfg t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | check =>
    refine ⟨fun past => ?_, fun past => ?_⟩
    · by_cases ok : start cfg.build cfg.deployment = none
      · exact ok
      · simp [apply, ok] at past
    · by_cases ok : start cfg.build cfg.deployment = none <;> simp [apply, ok] at past
  | openDatabase =>
    have was : s.phase = .checked := allowed
    exact ⟨fun _ => inv.admitted (.inl was), fun past => by simp [apply] at past⟩
  | pair reply =>
    obtain ⟨was, _⟩ := allowed
    by_cases ready : pair cfg.needs reply = none
    · simp only [apply, ready, ite_true]
      refine ⟨fun _ => inv.admitted (.inr (.inl was)), fun _ => ?_⟩
      obtain ⟨p, rfl, _⟩ := (pair_ready_iff cfg.needs reply).mp ready
      exact ⟨p, rfl, ready⟩
    · simp only [apply, ready, ite_false]
      exact inv
  | listen =>
    refine ⟨fun _ => ?_, fun past => ?_⟩
    · rcases allowed with ⟨_, was⟩ | ⟨_, was⟩
      · exact inv.admitted (.inr (.inr (.inl was)))
      · exact inv.admitted (.inr (.inl was))
    · rcases allowed with ⟨_, was⟩ | ⟨other, _⟩
      · exact inv.paired (.inl was)
      · rcases past with wrong | ⟨_, hybrid⟩
        · simp [apply] at wrong
        · exact absurd hybrid other
  | crash => exact Inv.initial cfg

/-- The invariant holds in every state a process can reach. -/
theorem Inv.reach {cfg : Config} {s : State} (run : Star (Step cfg) State.initial s) :
    Inv cfg s :=
  Star.invariant (inv := Inv cfg) (fun _ _ inv step => Inv.step inv step) run (Inv.initial cfg)

/-- A serving process passed the configuration check: its deployment is
admissible for its build. -/
theorem serving_admissible {cfg : Config} {s : State} (run : Star (Step cfg) State.initial s)
    (serving : s.phase = .serving) : admissible cfg.build cfg.deployment = true :=
  (start_ok_iff _ _).mp ((Inv.reach run).admitted (.inr (.inr (.inr serving))))

/-- A serving hybrid process verified a Worker that accepts its protocol,
has every capability it needs, and serves its console bundle. -/
theorem serving_hybrid_paired {cfg : Config} {s : State}
    (run : Star (Step cfg) State.initial s) (serving : s.phase = .serving)
    (hybrid : cfg.deployment.mode = .hybrid) : Paired cfg s :=
  (Inv.reach run).paired (.inr ⟨serving, hybrid⟩)

/-- A refused configuration does not serve: the only step out of `refused`
is a restart, which runs the check again. -/
theorem refused_stays_down {cfg : Config} {s : State} (refused : s.phase = .refused)
    (e : Event) (allowed : Allowed cfg s e) : e = .crash := by
  cases e <;> simp_all [Allowed]

/-- From any state, a process whose configuration is admissible and, in
hybrid, whose Worker meets its needs reaches serving. Startup has no state
it cannot leave. -/
theorem can_serve {cfg : Config} (ok : start cfg.build cfg.deployment = none) (worker : Peer)
    (compatible : cfg.deployment.mode = .hybrid → pair cfg.needs (some worker) = none)
    (s : State) : CanReach (Step cfg) (fun t => t.phase = .serving) s := by
  refine .after ⟨.crash, trivial, rfl⟩ (.after ⟨.check, rfl, rfl⟩
    (.after ⟨.openDatabase, by simp [Allowed, apply, ok, State.initial], rfl⟩ ?_))
  by_cases hybrid : cfg.deployment.mode = .hybrid
  · refine .after ⟨.pair (some worker), ⟨rfl, hybrid⟩, rfl⟩
      (.after ⟨.listen, .inl ⟨hybrid, ?_⟩, rfl⟩ (.now rfl))
    simp [apply, compatible hybrid]
  · exact .after ⟨.listen, .inr ⟨hybrid, rfl⟩, rfl⟩ (.now rfl)

end Hub.Runtime.Startup
