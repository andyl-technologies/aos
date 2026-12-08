import Sandbox.Lifecycle
import Sandbox.Relation

/-!
# Commands in a sandbox

No host process ever enters a sandbox. `aos-sbx-init`, the sandbox's PID 1,
starts every command by forking, so each command inherits PID 1's namespaces,
cgroup, capability bounding set, and seccomp filters; there is no second copy
of the confinement profile to keep in step. `aos-sbx-exec` only hands PID 1 a
request over a socket the sandbox cannot reach, together with freshly made
pipe ends, and gives the client the other ends. The client copies its own
bytes; the daemon carries none and remembers no command.

* An attached command lives while its client holds the connection: a
  disconnect removes it (`step` on `drop`).
* A detached command keeps running and its output is captured up to a limit;
  the rest is counted and dropped (`capture_bounded`). At most `maxCmds`
  commands and records exist.
* Every command and record lives only while the sandbox has a unit
  (`cmds_active`): a stop, a reboot, or the payload's own exit leaves none
  behind (`stop_clears`, `boot_clears`, `exit_clears`).
* The host sends a sandbox only pipe ends it just made, and accepts exactly
  one kind of file descriptor from a sandbox, a pseudo-terminal master
  (`sandbox_fds_fresh`, `forward_pty`). The client's own terminal never
  reaches the sandbox.

Exit statuses and captured output are what the sandbox's PID 1 reports. A
payload that is root inside can falsify them; the host trusts none of it.
-/

namespace Sandbox.Exec

open Lifecycle

/-- One command, or the record of a finished detached one. -/
structure Cmd where
  id : Nat
  /-- Whether the command outlives its client. -/
  detached : Bool
  /-- The exit status PID 1 reported, once the command has ended. -/
  done : Option Nat
  /-- The capture limit, in bytes. -/
  limit : Nat
  /-- Bytes of output kept. -/
  captured : Nat
  /-- Bytes of output discarded once the limit was reached. -/
  dropped : Nat
  /-- Bytes of output the command wrote. -/
  written : Nat

/-- A sandbox's phase and its commands. -/
structure State where
  phase : Phase
  /-- The next command number. -/
  next : Nat
  cmds : List Cmd

/-- The most commands and records one sandbox holds. -/
def maxCmds : Nat := 32

/-- Something that changes the commands in a sandbox. -/
inductive Event where
  /-- The daemon performs an operation. -/
  | op (op : Op)
  /-- PID 1 starts a command. -/
  | spawn (detached : Bool) (limit : Nat)
  /-- An attached command's client disconnects. -/
  | drop (id : Nat)
  /-- A command writes output. -/
  | write (id bytes : Nat)
  /-- A command ends. -/
  | exit (id code : Nat)
  /-- PID 1 exits or the unit is killed. -/
  | unitExit
  /-- The host reboots. -/
  | boot

/-- Records `bytes` more output: keep what fits under the limit, count the
rest as dropped. -/
def Cmd.write (c : Cmd) (bytes : Nat) : Cmd :=
  let room := c.limit - c.captured
  let kept := if bytes ≤ room then bytes else room
  { c with captured := c.captured + kept, dropped := c.dropped + (bytes - kept),
           written := c.written + bytes }

/-- The state after an event, or `none` when it cannot happen. A frozen
command does not run, so it neither writes nor exits. -/
def step (st : State) : Event → Option State
  | .op op =>
    (Lifecycle.next st.phase op).map fun phase =>
      { st with phase := phase,
                cmds :=
                  match op with
                  | .stop => []
                  | _ => st.cmds }
  | .spawn detached limit =>
    if st.phase = .running ∧ st.cmds.length < maxCmds then
      some { st with next := st.next + 1,
                     cmds := ⟨st.next, detached, none, limit, 0, 0, 0⟩ :: st.cmds }
    else none
  | .drop id => some { st with cmds := st.cmds.filter fun c => c.detached || c.id != id }
  | .write id bytes =>
    if st.phase = .running then
      some { st with cmds := st.cmds.map fun c => if c.id = id then c.write bytes else c }
    else none
  | .exit id code =>
    if st.phase = .running then
      some { st with
        cmds := (st.cmds.filter fun c => c.detached || c.id != id).map fun c =>
          if c.id = id then { c with done := some code } else c }
    else none
  | .unitExit => some { st with phase := Lifecycle.exit st.phase, cmds := [] }
  | .boot => some { st with phase := boot st.phase, cmds := [] }

/-- A command's capture stays within its limit and accounts for every byte. -/
def Cmd.Wf (c : Cmd) : Prop :=
  c.captured ≤ c.limit ∧ c.captured + c.dropped = c.written

/-- The invariant of a sandbox's commands. -/
structure Wf (st : State) : Prop where
  /-- A sandbox without a unit has no command and no record. -/
  quiet : active st.phase = false → st.cmds = []
  /-- Command numbers are below the next one, and captures are in bounds. -/
  each : ∀ c ∈ st.cmds, c.id < st.next ∧ c.Wf
  /-- The number of commands and records is bounded. -/
  bounded : st.cmds.length ≤ maxCmds

theorem Cmd.write_wf {c : Cmd} (wf : c.Wf) (bytes : Nat) :
    (c.write bytes).Wf ∧ (c.write bytes).id = c.id := by
  unfold Cmd.Wf at wf ⊢
  unfold Cmd.write
  dsimp only
  split <;> omega

/-- Every event keeps the invariant. -/
theorem step_wf {st st' : State} {event : Event} (wf : Wf st) (h : step st event = some st') :
    Wf st' := by
  obtain ⟨phase, next, cmds⟩ := st
  obtain ⟨quiet, each, bounded⟩ := wf
  cases event with
  | op op =>
    simp only [step, Option.map_eq_some_iff] at h
    obtain ⟨phase', accepted, rfl⟩ := h
    refine ⟨?_, ?_, ?_⟩
    · intro inactive
      cases phase <;> cases op <;> simp_all [Lifecycle.next, active] <;> subst accepted <;>
        simp_all
    · cases op <;> simp_all
    · cases op <;> simp_all
  | spawn detached limit =>
    simp only [step] at h
    split at h
    · next guard =>
      simp only [Option.some.injEq] at h
      subst h
      refine ⟨fun inactive => by simp [guard.1, active] at inactive, ?_, ?_⟩
      · intro c mem
        rcases List.mem_cons.mp mem with rfl | mem
        · exact ⟨Nat.lt_succ_self _, by simp [Cmd.Wf]⟩
        · exact ⟨Nat.lt_succ_of_lt (each c mem).1, (each c mem).2⟩
      · simp only [List.length_cons]
        have := guard.2
        omega
    · simp at h
  | drop id =>
    simp only [step, Option.some.injEq] at h
    subst h
    refine ⟨fun inactive => ?_, ?_, ?_⟩
    · have empty : cmds = [] := quiet inactive
      subst empty
      rfl
    · exact fun c mem => each c (List.mem_filter.mp mem).1
    · exact Nat.le_trans (List.length_filter_le _ _) bounded
  | write id bytes =>
    simp only [step] at h
    split at h
    · next running =>
      simp only [Option.some.injEq] at h
      subst h
      refine ⟨fun inactive => by simp [running, active] at inactive, ?_, by simpa using bounded⟩
      intro c mem
      obtain ⟨c₀, mem₀, rfl⟩ := List.mem_map.mp mem
      split
      · have := Cmd.write_wf (each c₀ mem₀).2 bytes
        exact ⟨this.2 ▸ (each c₀ mem₀).1, this.1⟩
      · exact each c₀ mem₀
    · simp at h
  | exit id code =>
    simp only [step] at h
    split at h
    · next running =>
      simp only [Option.some.injEq] at h
      subst h
      refine ⟨fun inactive => by simp [running, active] at inactive, ?_, ?_⟩
      · intro c mem
        obtain ⟨c₀, mem₀, rfl⟩ := List.mem_map.mp mem
        have known := each c₀ (List.mem_filter.mp mem₀).1
        split
        · exact known
        · exact known
      · simp only [List.length_map]
        exact Nat.le_trans (List.length_filter_le _ _) bounded
    · simp at h
  | unitExit =>
    simp only [step, Option.some.injEq] at h
    subst h
    exact ⟨fun _ => rfl, by simp, by simp⟩
  | boot =>
    simp only [step, Option.some.injEq] at h
    subst h
    exact ⟨fun _ => rfl, by simp, by simp⟩

/-- A sandbox with a command or a job record has a unit, so the unit's limits
bind the command and a freeze stops it. -/
theorem cmds_active {st : State} (wf : Wf st) (some : st.cmds ≠ []) : active st.phase = true := by
  cases h : active st.phase
  · exact absurd (wf.quiet h) some
  · rfl

/-- Captured output never exceeds a command's limit, and kept plus dropped
bytes account for everything it wrote. -/
theorem capture_bounded {st : State} (wf : Wf st) :
    ∀ c ∈ st.cmds, c.captured ≤ c.limit ∧ c.captured + c.dropped = c.written :=
  fun c mem => (wf.each c mem).2

/-- A stop leaves no command and no record behind. -/
theorem stop_clears {st st' : State} (h : step st (.op .stop) = some st') : st'.cmds = [] := by
  simp only [step, Option.map_eq_some_iff] at h
  obtain ⟨_, _, rfl⟩ := h
  rfl

/-- A reboot leaves no command behind. -/
theorem boot_clears {st st' : State} (h : step st .boot = some st') : st'.cmds = [] := by
  simp only [step, Option.some.injEq] at h
  subst h
  rfl

/-- The payload's own exit leaves no command behind. -/
theorem exit_clears {st st' : State} (h : step st .unitExit = some st') : st'.cmds = [] := by
  simp only [step, Option.some.injEq] at h
  subst h
  rfl

/-- A new command starts only in a running sandbox. -/
theorem spawn_running {st st' : State} {detached : Bool} {limit : Nat}
    (h : step st (.spawn detached limit) = some st') : st.phase = .running := by
  simp only [step] at h
  split at h
  · next guard => exact guard.1
  · simp at h

/-! ## File descriptors across the boundary -/

/-- A kind of file descriptor. -/
inductive Kind where
  /-- An end of a pipe or socket pair the helper has just made. -/
  | pipeEnd
  /-- The master of a pseudo-terminal allocated inside the sandbox. -/
  | ptyMaster
  /-- The client's own standard input, output, or terminal. -/
  | clientStdio
  /-- Anything else. -/
  | other
  deriving Repr, DecidableEq

/-- What the helper sends PID 1 with a request: three fresh pipe ends, or
nothing when the command gets a terminal, which PID 1 allocates itself. -/
def toSandbox (tty : Bool) : List Kind :=
  if tty then [] else [.pipeEnd, .pipeEnd, .pipeEnd]

/-- What the helper passes on to the client of what PID 1 sent back. The
helper checks the descriptor is a kernel pseudo-terminal master before it
forwards it. -/
def forward (kind : Kind) : Option Kind :=
  if kind = .ptyMaster then some kind else none

/-- The sandbox receives only descriptors made for this command: never the
client's terminal, a directory, or any other host object. -/
theorem sandbox_fds_fresh (tty : Bool) : ∀ kind ∈ toSandbox tty, kind = .pipeEnd := by
  cases tty <;> simp [toSandbox]

/-- The only descriptor the host accepts from a sandbox is a pseudo-terminal
master. -/
theorem forward_pty {kind kind' : Kind} (h : forward kind = some kind') : kind' = .ptyMaster := by
  unfold forward at h
  split at h
  · next isPty => exact (Option.some.inj h) ▸ isPty
  · simp at h

/-! ## Empty state, detached persistence, freeze guard, and reachability -/

/-- A newly created stopped sandbox has no commands and satisfies `Wf`. -/
theorem wf_empty : Wf ⟨.stopped, 0, []⟩ :=
  ⟨fun _ => rfl, by simp, by simp [maxCmds]⟩

/-- Client disconnect (`drop`) never removes a detached job. -/
theorem drop_keeps_detached {st : State} {id : Nat} {c : Cmd}
    (mem : c ∈ st.cmds) (det : c.detached = true) :
    c ∈ (st.cmds.filter fun x => x.detached || x.id != id) :=
  List.mem_filter.mpr ⟨mem, by simp [det]⟩

/-- A frozen sandbox rejects both `write` and `exit`: frozen commands do not
run. -/
theorem frozen_rejects_write_exit {st : State} (frozen : st.phase = .frozen) (id n : Nat) :
    step st (.write id n) = none ∧ step st (.exit id n) = none := by
  simp [step, frozen]

/-- One accepted command-table transition. -/
def StepRel (st st' : State) : Prop :=
  ∃ event : Event, step st event = some st'

/-- Across any sequence of lifecycle ops, spawns, disconnects, writes, exits,
and reboots, the command invariant holds. -/
theorem star_wf {st st' : State} (reach : Star StepRel st st') (wf : Wf st) : Wf st' :=
  Star.invariant (fun _ _ i ⟨_, h⟩ => step_wf i h) reach wf

end Sandbox.Exec
