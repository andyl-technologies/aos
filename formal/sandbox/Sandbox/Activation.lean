/-!
# Starting and stopping

A running sandbox needs four things on the host, each made by one helper: the
overlay root filesystem, the network namespace, the store staging directory
with its mounts, and the systemd unit that holds the processes. Starting
raises them in that order and stopping lowers them in the reverse order. The
daemon can crash between any two steps, and none of the four survives a
reboot.

The design decisions the theorems depend on are:

* A part is raised only after the parts before it and lowered only after the
  parts after it (`Step.ready`). The unit is raised last, so a process never
  runs without its root filesystem, its network rules, or its complete store
  (`unit_complete`).
* Each helper is idempotent (`apply_idempotent`), so recovery reruns steps
  without knowing which of them finished.
* Recovery reads only what exists. A sandbox whose unit exists is running; any
  other leftover state is torn down (`recover`). Teardown works from every
  state a crash can leave (`stop_from_any`), so there is no start journal to
  replay.
-/

namespace Sandbox.Activation

/-- One host resource of a running sandbox. -/
inductive Part where
  /-- The mounted overlay root filesystem. -/
  | rootfs
  /-- The network namespace, its interface, and its filter rules. -/
  | net
  /-- The store staging directory with every path of the closure mounted. -/
  | store
  /-- The systemd unit holding the sandbox's processes. -/
  | unit
  deriving Repr, DecidableEq

/-- Which of a sandbox's host resources exist. -/
structure Runtime where
  rootfs : Bool
  net : Bool
  store : Bool
  unit : Bool
  deriving Repr, DecidableEq

/-- No resource exists: the sandbox is stopped. -/
def down : Runtime := ⟨false, false, false, false⟩

/-- Every resource exists: the sandbox is running or frozen. -/
def up : Runtime := ⟨true, true, true, true⟩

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
  | .raise .unit => r.store
  | .lower .unit => true
  | .lower .store => !r.unit
  | .lower .net => !r.store
  | .lower .rootfs => !r.net

/-- The resources after a step. -/
def Step.apply (r : Runtime) : Step → Runtime
  | .raise .rootfs => { r with rootfs := true }
  | .raise .net => { r with net := true }
  | .raise .store => { r with store := true }
  | .raise .unit => { r with unit := true }
  | .lower .rootfs => { r with rootfs := false }
  | .lower .net => { r with net := false }
  | .lower .store => { r with store := false }
  | .lower .unit => { r with unit := false }

/-- The steps of a start. -/
def startSteps : List Step :=
  [.raise .rootfs, .raise .net, .raise .store, .raise .unit]

/-- The steps of a stop, which are also the steps of recovery's teardown. -/
def stopSteps : List Step :=
  [.lower .unit, .lower .store, .lower .net, .lower .rootfs]

/-- Runs steps in order, or returns `none` at a step that is not ready. -/
def run (r : Runtime) : List Step → Option Runtime
  | [] => some r
  | s :: ss => if s.ready r then run (s.apply r) ss else none

/-- The existing parts form a prefix of the start order. -/
def Ordered (r : Runtime) : Prop :=
  (r.unit = true → r.store = true) ∧ (r.store = true → r.net = true) ∧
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
  obtain ⟨rootfs, net, store, unit⟩ := r
  cases s with
  | raise part => cases part <;> simp_all [Ordered, Step.ready, Step.apply]
  | lower part => cases part <;> simp_all [Ordered, Step.ready, Step.apply]

/-- Every state a run of ready steps passes through and ends in keeps the
parts in order, so a crash at any point leaves them in order. -/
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

/-- A crash leaves the parts in order: every prefix of a start from a stopped
sandbox runs, and ends in order. -/
theorem start_prefix_ordered (k : Nat) :
    ∃ r, run down (startSteps.take k) = some r ∧ Ordered r := by
  have ordered : Ordered down := by simp [Ordered, down]
  match k with
  | 0 => exact ⟨_, rfl, ordered⟩
  | 1 => exact ⟨_, rfl, run_ordered (steps := startSteps.take 1) ordered rfl⟩
  | 2 => exact ⟨_, rfl, run_ordered (steps := startSteps.take 2) ordered rfl⟩
  | 3 => exact ⟨_, rfl, run_ordered (steps := startSteps.take 3) ordered rfl⟩
  | n + 4 =>
    have whole : startSteps.take (n + 4) = startSteps :=
      List.take_of_length_le (by simp [startSteps])
    rw [whole]
    exact ⟨_, rfl, run_ordered (steps := startSteps) ordered rfl⟩

/-- A completed start raises everything. -/
theorem start_complete : run down startSteps = some up := rfl

/-- If the unit exists, so does everything it needs: no process runs without
its root filesystem, network rules, or complete store. -/
theorem unit_complete {r : Runtime} (ordered : Ordered r) (unit : r.unit = true) : r = up := by
  obtain ⟨rootfs, net, store, unit⟩ := r
  simp_all [Ordered, up]

/-- Teardown runs from every ordered state and leaves nothing behind. -/
theorem stop_from_any {r : Runtime} (ordered : Ordered r) : run r stopSteps = some down := by
  obtain ⟨rootfs, net, store, unit⟩ := r
  cases rootfs <;> cases net <;> cases store <;> cases unit <;>
    simp_all [Ordered, run, stopSteps, Step.ready, Step.apply, down]

/-- After recovery a sandbox is fully up or fully down. -/
theorem recover_settled {r : Runtime} (ordered : Ordered r) : recover r = up ∨ recover r = down := by
  unfold recover
  split
  · next unit => exact .inl (unit_complete ordered unit)
  · exact .inr rfl

end Sandbox.Activation
