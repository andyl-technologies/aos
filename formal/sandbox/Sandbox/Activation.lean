import Sandbox.Relation

/-!
# Starting and stopping

A running sandbox needs six things on the host: the overlay root filesystem
with the workspace and caches, the network namespace with its filter chain,
the store staging directory with its mounts, the attachment staging directory
with its mounts, the listeners for published ports, and the systemd unit that
holds the processes. Starting raises them in that order and stopping lowers
them in the reverse order. The daemon can crash between any two steps, and
none of the six survives a reboot.

The design decisions the theorems depend on are:

* A part is raised only after the parts before it and lowered only after the
  parts after it (`Step.ready`). The unit is raised last, so a process never
  runs without its root filesystem, its network rules, its complete store, or
  its attachments (`unit_complete`). Published ports are bound just before
  the unit, so a port conflict fails the start before any process runs.
* Each helper is idempotent (`apply_idempotent`), so recovery reruns steps
  without knowing which of them finished.
* Recovery reads only what exists. A sandbox whose unit exists is running; any
  other leftover state is torn down (`recover`). Teardown works from every
  state a crash can leave (`stop_from_any`), so there is no start journal to
  replay.
* A start that fails at any step is torn down the same way and leaves a
  stopped sandbox; the retry is an ordinary start (`start_failed_stopped`).
-/

namespace Sandbox.Activation

/-- One host resource of a running sandbox. -/
inductive Part where
  /-- The mounted root filesystem, workspace, and cache layers. -/
  | rootfs
  /-- The network namespace, its interface, and its filter chain. -/
  | net
  /-- The store staging directory with every path of the closure mounted. -/
  | store
  /-- The attachment staging directory with every attachment mounted. -/
  | binds
  /-- The host listeners of the sandbox's published ports. -/
  | publish
  /-- The systemd unit holding the sandbox's processes, with its secrets. -/
  | unit
  deriving Repr, DecidableEq

/-- Which of a sandbox's host resources exist. -/
structure Runtime where
  rootfs : Bool
  net : Bool
  store : Bool
  binds : Bool
  publish : Bool
  unit : Bool
  deriving Repr, DecidableEq

/-- No resource exists: the sandbox is stopped. -/
def down : Runtime := ⟨false, false, false, false, false, false⟩

/-- Every resource exists: the sandbox is running or frozen. -/
def up : Runtime := ⟨true, true, true, true, true, true⟩

/-- One helper invocation. -/
inductive Step where
  /-- Create a part. -/
  | raise (part : Part)
  /-- Destroy a part. -/
  | lower (part : Part)
  deriving Repr, DecidableEq

/-- Whether a step may run: a part is raised after the parts before it and
lowered after the parts after it. -/
def Step.ready (r : Runtime) : Step → Bool
  | .raise .rootfs => true
  | .raise .net => r.rootfs
  | .raise .store => r.net
  | .raise .binds => r.store
  | .raise .publish => r.binds
  | .raise .unit => r.publish
  | .lower .unit => true
  | .lower .publish => !r.unit
  | .lower .binds => !r.publish
  | .lower .store => !r.binds
  | .lower .net => !r.store
  | .lower .rootfs => !r.net

/-- The resources after a step. -/
def Step.apply (r : Runtime) : Step → Runtime
  | .raise .rootfs => { r with rootfs := true }
  | .raise .net => { r with net := true }
  | .raise .store => { r with store := true }
  | .raise .binds => { r with binds := true }
  | .raise .publish => { r with publish := true }
  | .raise .unit => { r with unit := true }
  | .lower .rootfs => { r with rootfs := false }
  | .lower .net => { r with net := false }
  | .lower .store => { r with store := false }
  | .lower .binds => { r with binds := false }
  | .lower .publish => { r with publish := false }
  | .lower .unit => { r with unit := false }

/-- The steps of a start. -/
def startSteps : List Step :=
  [.raise .rootfs, .raise .net, .raise .store, .raise .binds, .raise .publish, .raise .unit]

/-- The steps of a stop, which are also the steps of recovery's teardown. -/
def stopSteps : List Step :=
  [.lower .unit, .lower .publish, .lower .binds, .lower .store, .lower .net, .lower .rootfs]

/-- Runs steps in order, or returns `none` at a step that is not ready. -/
def run (r : Runtime) : List Step → Option Runtime
  | [] => some r
  | s :: ss => if s.ready r then run (s.apply r) ss else none

/-- The existing parts form a prefix of the start order. -/
def Ordered (r : Runtime) : Prop :=
  (r.unit = true → r.publish = true) ∧ (r.publish = true → r.binds = true) ∧
    (r.binds = true → r.store = true) ∧ (r.store = true → r.net = true) ∧
    (r.net = true → r.rootfs = true)

/-- What the daemon makes of the resources it finds after a crash: a sandbox
with a unit is running, and anything less is torn down. -/
def recover (r : Runtime) : Runtime :=
  if r.unit then r else down

/-- Running a helper twice is the same as running it once. -/
theorem apply_idempotent (r : Runtime) (s : Step) : s.apply (s.apply r) = s.apply r := by
  cases s with
  | raise part => cases part <;> rfl
  | lower part => cases part <;> rfl

/-- A ready step keeps the parts in order. -/
theorem Ordered.step {r : Runtime} {s : Step} (ordered : Ordered r) (ready : s.ready r = true) :
    Ordered (s.apply r) := by
  obtain ⟨rootfs, net, store, binds, publish, unit⟩ := r
  cases s with
  | raise part => cases part <;> simp_all [Ordered, Step.ready, Step.apply]
  | lower part => cases part <;> simp_all [Ordered, Step.ready, Step.apply]

/-- Every state a run of ready steps ends in keeps the parts in order. -/
theorem run_ordered :
    ∀ {steps : List Step} {r r' : Runtime}, Ordered r → run r steps = some r' → Ordered r'
  | [], _, _, ordered, h => by
    simp only [run, Option.some.injEq] at h
    exact h ▸ ordered
  | s :: ss, r, _, ordered, h => by
    simp only [run] at h
    split at h
    · next ready => exact run_ordered (ordered.step ready) h
    · simp at h

/-- Every prefix of a run that completes also runs. -/
theorem run_take :
    ∀ {steps : List Step} {r r' : Runtime} (k : Nat), run r steps = some r' →
      ∃ r'', run r (steps.take k) = some r''
  | [], r, _, _, _ => ⟨r, by simp [run]⟩
  | _ :: _, r, _, 0, _ => ⟨r, by simp [run]⟩
  | s :: ss, r, _, k + 1, h => by
    simp only [run] at h
    split at h
    · next ready =>
      obtain ⟨r'', h''⟩ := run_take k h
      exact ⟨r'', by simp [List.take_succ_cons, run, ready, h'']⟩
    · simp at h

theorem down_ordered : Ordered down := by
  simp [Ordered, down]

/-- A completed start raises everything. -/
theorem start_complete : run down startSteps = some up := rfl

/-- A crash leaves the parts in order: every prefix of a start from a stopped
sandbox runs, and ends in order. -/
theorem start_prefix_ordered (k : Nat) :
    ∃ r, run down (startSteps.take k) = some r ∧ Ordered r := by
  obtain ⟨r, h⟩ := run_take k start_complete
  exact ⟨r, h, run_ordered down_ordered h⟩

/-- If the unit exists, so does everything it needs: no process runs without
its root filesystem, network rules, complete store, or attachments. -/
theorem unit_complete {r : Runtime} (ordered : Ordered r) (unit : r.unit = true) : r = up := by
  obtain ⟨rootfs, net, store, binds, publish, unit⟩ := r
  cases rootfs <;> cases net <;> cases store <;> cases binds <;> cases publish <;>
    simp_all [Ordered, up]

/-- Teardown runs from every ordered state and leaves nothing behind. -/
theorem stop_from_any {r : Runtime} (ordered : Ordered r) : run r stopSteps = some down := by
  obtain ⟨rootfs, net, store, binds, publish, unit⟩ := r
  cases rootfs <;> cases net <;> cases store <;> cases binds <;> cases publish <;> cases unit <;>
    simp_all [Ordered, run, stopSteps, Step.ready, Step.apply, down]

/-- A start that fails or crashes after any number of steps is torn down to a
stopped sandbox by the ordinary stop steps. -/
theorem start_failed_stopped {k : Nat} {r : Runtime}
    (h : run down (startSteps.take k) = some r) : run r stopSteps = some down :=
  stop_from_any (run_ordered down_ordered h)

/-- After recovery a sandbox is fully up or fully down. -/
theorem recover_settled {r : Runtime} (ordered : Ordered r) : recover r = up ∨ recover r = down := by
  unfold recover
  split
  · next unit => exact .inl (unit_complete ordered unit)
  · exact .inr rfl

/-- Recovery is idempotent: running it twice yields the same runtime state. -/
theorem recover_idempotent (r : Runtime) : recover (recover r) = recover r := by
  obtain ⟨rootfs, net, store, binds, publish, unit⟩ := r
  cases unit <;> rfl

/-- When the unit is absent, recovery agrees operationally with running
`stopSteps` from the crashed state. -/
theorem recover_eq_stop {r : Runtime} (ordered : Ordered r) (noUnit : r.unit = false) :
    run r stopSteps = some (recover r) := by
  simpa [recover, noUnit] using stop_from_any ordered

/-- A completed stop lowers everything from `up` to `down`. -/
theorem stop_complete : run up stopSteps = some down := rfl

/-- Crashing after any number of steps during teardown leaves the parts in
order. -/
theorem stop_prefix_ordered {r : Runtime} (ordered : Ordered r) (k : Nat) :
    ∃ r', run r (stopSteps.take k) = some r' ∧ Ordered r' := by
  obtain ⟨r', h⟩ := run_take k (stop_from_any ordered)
  exact ⟨r', h, run_ordered ordered h⟩

/-- One step of activation across crashes and recoveries: either a ready
helper step, or daemon recovery from the current runtime state. -/
inductive SystemStep : Runtime → Runtime → Prop where
  | act {r : Runtime} (s : Step) (ready : s.ready r = true) : SystemStep r (s.apply r)
  | recoverStep (r : Runtime) : SystemStep r (recover r)

/-- Every runtime state reachable from `down` by any sequence of ready
activation steps, crashes, and recoveries keeps the parts in order. -/
theorem system_ordered {r : Runtime} (reach : Star SystemStep down r) : Ordered r :=
  Star.invariant
    (fun s _ ord step => by
      cases step with
      | act st ready => exact ord.step ready
      | recoverStep =>
        rcases recover_settled ord with h | h
        · rw [h]; simp [Ordered, up]
        · rw [h]; exact down_ordered)
    reach down_ordered

/-- Raising the unit before its network exists violates `Ordered` (so the
start-order readiness check is necessary to ensure `unit_complete`). -/
theorem raise_unit_before_net_unsafe :
    let r : Runtime := ⟨true, false, false, false, false, false⟩
    Ordered r ∧ ¬ Ordered (Step.apply r (.raise .unit)) ∧
      Step.ready r (.raise .unit) = false := by
  simp [Ordered, Step.apply, Step.ready]

/-- Lowering the network while the unit is still running violates `Ordered`
(so the teardown-order readiness check is necessary). -/
theorem lower_net_before_unit_unsafe :
    Ordered up ∧ ¬ Ordered (Step.apply up (.lower .net)) ∧
      Step.ready up (.lower .net) = false := by
  simp [Ordered, up, Step.apply, Step.ready]

end Sandbox.Activation
