import Sandbox.Lifecycle

/-!
# Commands in a sandbox

`aos-sbx-exec` runs a client's command inside a running sandbox. The design
decision is that it places the new process in the sandbox's systemd unit
before the command starts. A command is then an ordinary process of the
sandbox: the unit's resource limits bind it, a freeze stops it, and a stop
kills it. No command outlives the sandbox it ran in, and none runs outside
the unit where the limits would not apply.

* a command starts only in a running sandbox (`Lifecycle.exec_running`);
* a sandbox with a command has a unit (`sessions_active`); and
* a stop, a reboot, and therefore a removal leave no command behind
  (`stop_clears`, `boot_clears`).
-/

namespace Sandbox.Exec

open Lifecycle

/-- A sandbox's phase and the number of commands running in it. -/
structure State where
  phase : Phase
  sessions : Nat

/-- Something that changes the commands in a sandbox. -/
inductive Event where
  /-- The daemon performs an operation. -/
  | op (op : Op)
  /-- A command exits. -/
  | exit
  /-- The host reboots. -/
  | boot

/-- The state after an event, or `none` when the daemon rejects the operation
or no command is left to exit. A command exits only while the sandbox runs:
a frozen process does not run. -/
def step (st : State) : Event → Option State
  | .op op =>
    (next st.phase op).map fun phase =>
      { phase,
        sessions :=
          match op with
          | .exec => st.sessions + 1
          | .stop => 0
          | _ => st.sessions }
  | .exit =>
    match st.phase, st.sessions with
    | .running, n + 1 => some { st with sessions := n }
    | _, _ => none
  | .boot => some { phase := boot st.phase, sessions := 0 }

/-- A sandbox without a unit has no command. -/
def Wf (st : State) : Prop :=
  active st.phase = false → st.sessions = 0

/-- Every event keeps commands inside sandboxes that have a unit. -/
theorem step_wf {st st' : State} {event : Event} (wf : Wf st) (h : step st event = some st') :
    Wf st' := by
  obtain ⟨phase, sessions⟩ := st
  cases event with
  | op op =>
    simp only [step, Option.map_eq_some_iff] at h
    obtain ⟨phase', accepted, rfl⟩ := h
    cases phase <;> cases op <;> simp_all [next, Wf, active] <;> subst accepted <;> simp_all
  | exit =>
    simp only [step] at h
    split at h
    · simp only [Option.some.injEq] at h
      subst h
      simp [Wf, active]
    · simp at h
  | boot =>
    simp only [step, Option.some.injEq] at h
    subst h
    simp [Wf]

/-- A sandbox with a command has a unit, so the unit's limits bind the
command and a freeze stops it. -/
theorem sessions_active {st : State} (wf : Wf st) (running : 0 < st.sessions) :
    active st.phase = true := by
  cases h : active st.phase
  · have := wf h
    omega
  · rfl

/-- A stop leaves no command behind. -/
theorem stop_clears {st st' : State} (h : step st (.op .stop) = some st') : st'.sessions = 0 := by
  simp only [step, Option.map_eq_some_iff] at h
  obtain ⟨_, _, rfl⟩ := h
  rfl

/-- A reboot leaves no command behind. -/
theorem boot_clears {st st' : State} (h : step st .boot = some st') : st'.sessions = 0 := by
  simp only [step, Option.some.injEq] at h
  subst h
  rfl

end Sandbox.Exec
