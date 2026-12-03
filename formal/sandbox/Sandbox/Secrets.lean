import Sandbox.Lifecycle
import Sandbox.Relation

/-!
# Secrets

A sandbox's writable layer is copied byte for byte into snapshots, forks, and
exports. Credentials therefore never need to live in it: a spec names its
secrets by *reference*, and a value exists only in memory while the sandbox
runs.

* A reference is a host file or a value the client supplies with the start
  request. The spec, the sandbox directory, and the daemon never hold a
  value.
* At every start the daemon reads each file with the sandbox owner's
  credentials and hands the bytes to the unit, which presents them on a
  read-only, memory-backed filesystem. A sandbox receives only what its owner
  could read or its starter supplied (`start_readable`, `start_sourced`).
* A value exists only while the unit does: a stop, a reboot, or the payload's
  exit destroys it (`step_wf`).
* A fork by the same owner keeps the references, which are resolved again at
  the child's own start. A fork by anyone else keeps none (`fork_foreign`).
  No fork, snapshot, or export receives a value, because none of them takes
  the delivered values as an input.

What the model cannot promise: a process in the sandbox can read every secret
it was given and can write it into the layer or send it to any destination
the network rules allow. The daemon never does; the payload may.
-/

namespace Sandbox.Secrets

open Lifecycle

/-- Where a secret's value comes from. -/
inductive Source where
  /-- A host file, read again at every start. -/
  | file (path : Nat)
  /-- A value sent with each start request. -/
  | supplied
  deriving Repr, DecidableEq

/-- One secret in a spec: a name and a source, never a value. -/
structure Ref where
  name : Nat
  source : Source
  deriving Repr, DecidableEq

/-- The host files as a user's credentials see them. -/
structure World (σ : Type) where
  /-- Whether a user may read a path. -/
  may : Nat → Nat → Bool
  /-- A path's contents. -/
  files : Nat → σ

variable {σ : Type} {w : World σ} {owner : Nat} {supplied : Nat → Option σ}

/-- Resolves one reference at a start. -/
def resolve (w : World σ) (owner : Nat) (supplied : Nat → Option σ) (ref : Ref) :
    Option (Nat × σ) :=
  match ref.source with
  | .file path => if w.may owner path then some (ref.name, w.files path) else none
  | .supplied => (supplied ref.name).map fun value => (ref.name, value)

/-- Resolves every reference, or returns `none` when one cannot be resolved,
in which case the sandbox does not start. -/
def start (w : World σ) (owner : Nat) (supplied : Nat → Option σ) :
    List Ref → Option (List (Nat × σ))
  | [] => some []
  | ref :: refs =>
    match resolve w owner supplied ref, start w owner supplied refs with
    | some value, some values => some (value :: values)
    | _, _ => none

/-- What a fork's child keeps of its parent's references. -/
def forkRefs (peer owner : Nat) (refs : List Ref) : List Ref :=
  if peer = owner then refs else []

theorem resolve_spec {ref : Ref} {value : Nat × σ} (h : resolve w owner supplied ref = some value) :
    value.1 = ref.name ∧
      ((∃ path, ref.source = .file path ∧ w.may owner path = true ∧ value.2 = w.files path) ∨
        (ref.source = .supplied ∧ supplied ref.name = some value.2)) := by
  unfold resolve at h
  split at h
  · next path isFile =>
    split at h
    · next readable =>
      simp only [Option.some.injEq] at h
      subst h
      exact ⟨rfl, .inl ⟨path, isFile, readable, rfl⟩⟩
    · simp at h
  · next isSupplied =>
    simp only [Option.map_eq_some_iff] at h
    obtain ⟨given, found, rfl⟩ := h
    exact ⟨rfl, .inr ⟨isSupplied, found⟩⟩

theorem start_cons {ref : Ref} {refs : List Ref} {values : List (Nat × σ)}
    (h : start w owner supplied (ref :: refs) = some values) :
    ∃ value rest, resolve w owner supplied ref = some value ∧
      start w owner supplied refs = some rest ∧ values = value :: rest := by
  simp only [start] at h
  split at h
  · next value rest resolved started =>
    exact ⟨value, rest, resolved, started, (Option.some.inj h).symm⟩
  · simp at h

/-- A sandbox starts only if its owner may read every file its secrets name. -/
theorem start_readable :
    ∀ {refs : List Ref} {values : List (Nat × σ)}, start w owner supplied refs = some values →
      ∀ ref ∈ refs, ∀ path, ref.source = .file path → w.may owner path = true
  | [], _, _, _, mem, _, _ => by simp at mem
  | first :: rest, _, h, ref, mem, path, isFile => by
    obtain ⟨value, others, resolved, started, _⟩ := start_cons h
    rcases List.mem_cons.mp mem with rfl | mem
    · rcases (resolve_spec resolved).2 with ⟨path', isFile', readable, _⟩ | ⟨isSupplied, _⟩
      · rw [isFile, Source.file.injEq] at isFile'
        exact isFile' ▸ readable
      · rw [isFile] at isSupplied
        cases isSupplied
    · exact start_readable started ref mem path isFile

/-- Every delivered value is the contents of a file the owner may read, named
by the spec, or the value the starting client supplied under that name. -/
theorem start_sourced :
    ∀ {refs : List Ref} {values : List (Nat × σ)}, start w owner supplied refs = some values →
      ∀ value ∈ values, ∃ ref ∈ refs, ref.name = value.1 ∧
        ((∃ path, ref.source = .file path ∧ w.may owner path = true ∧ value.2 = w.files path) ∨
          supplied value.1 = some value.2)
  | [], values, h, value, mem => by
    simp only [start, Option.some.injEq] at h
    subst h
    simp at mem
  | first :: rest, values, h, value, mem => by
    obtain ⟨head, others, resolved, started, rfl⟩ := start_cons h
    rcases List.mem_cons.mp mem with rfl | mem
    · obtain ⟨named, origin⟩ := resolve_spec resolved
      refine ⟨first, List.mem_cons_self .., named.symm, ?_⟩
      rcases origin with fromFile | ⟨_, given⟩
      · exact .inl fromFile
      · exact .inr (named ▸ given)
    · obtain ⟨ref, inRest, named, origin⟩ := start_sourced started value mem
      exact ⟨ref, List.mem_cons_of_mem _ inRest, named, origin⟩

/-- A fork by another user keeps no secret reference. -/
theorem fork_foreign {peer : Nat} {refs : List Ref} (other : peer ≠ owner) :
    forkRefs peer owner refs = [] := by
  simp [forkRefs, other]

/-- A fork by the owner keeps the references. -/
theorem fork_same (refs : List Ref) : forkRefs owner owner refs = refs := by
  simp [forkRefs]

/-! ## Lifetime -/

/-- A sandbox's phase and the values delivered to it. -/
structure State (σ : Type) where
  phase : Phase
  delivered : List (Nat × σ)

/-- Something that changes the delivered values. -/
inductive Event (σ : Type) where
  /-- A start, with the values it resolved. -/
  | start (values : List (Nat × σ))
  | stop
  | freeze
  | thaw
  /-- PID 1 exits or the unit is killed. -/
  | exit
  /-- The host reboots. -/
  | boot

/-- The state after an event, or `none` when the daemon rejects it. -/
def step (st : State σ) : Event σ → Option (State σ)
  | .start values => (next st.phase .start).map fun phase => ⟨phase, values⟩
  | .stop => (next st.phase .stop).map fun phase => ⟨phase, []⟩
  | .freeze => (next st.phase .freeze).map fun phase => ⟨phase, st.delivered⟩
  | .thaw => (next st.phase .thaw).map fun phase => ⟨phase, st.delivered⟩
  | .exit => some ⟨Lifecycle.exit st.phase, []⟩
  | .boot => some ⟨boot st.phase, []⟩

/-- A value exists only while the sandbox has a unit. -/
theorem step_wf {st st' : State σ} {event : Event σ}
    (wf : active st.phase = false → st.delivered = []) (h : step st event = some st') :
    active st'.phase = false → st'.delivered = [] := by
  obtain ⟨phase, delivered⟩ := st
  cases event with
  | exit | boot =>
    simp only [step, Option.some.injEq] at h
    subst h
    exact fun _ => rfl
  | stop =>
    simp only [step, Option.map_eq_some_iff] at h
    obtain ⟨_, _, rfl⟩ := h
    exact fun _ => rfl
  | start values =>
    simp only [step, Option.map_eq_some_iff] at h
    obtain ⟨phase', accepted, rfl⟩ := h
    cases phase <;> simp_all [next, active] <;> subst accepted <;> simp
  | freeze =>
    simp only [step, Option.map_eq_some_iff] at h
    obtain ⟨phase', accepted, rfl⟩ := h
    cases phase <;> simp_all [next, active] <;> subst accepted <;> simp
  | thaw =>
    simp only [step, Option.map_eq_some_iff] at h
    obtain ⟨phase', accepted, rfl⟩ := h
    cases phase <;> simp_all [next, active] <;> subst accepted <;> simp

/-- One accepted secret-lifetime transition. -/
def StepRel (st st' : State σ) : Prop :=
  ∃ event : Event σ, step st event = some st'

/-- Across any sequence of starts, stops, freezes, thaws, exits, and reboots,
secret values exist only while the sandbox has a unit. -/
theorem star_wf {st st' : State σ} (reach : Star StepRel st st')
    (wf : active st.phase = false → st.delivered = []) :
    active st'.phase = false → st'.delivered = [] :=
  Star.invariant (fun _ _ i ⟨_, h⟩ => step_wf i h) reach wf

end Sandbox.Secrets
