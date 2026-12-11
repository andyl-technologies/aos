import Crucible.Core.Machine
import Crucible.Core.Trace
import Crucible.Workload.Env

/-!
# Generic workload specification interface (`Crucible.Workload.Spec`)

Packages a user-authored workload invariant model over a state type `σ`,
projected action type `ε`, and structured refusal type `ρ` into a single
`WorkloadSpec` record that bridges directly to:

* **Compile-time safety proofs**: `WorkloadSpec.inv_reach`,
  `WorkloadSpec.check_preserves_inv`, `WorkloadSpec.attempt_preserves_inv`, and
  `WorkloadSpec.replay_preserves_inv` guarantee that every state reached by
  replaying a stream of `WorldObs` events through the executable checker
  satisfies the user's inductive invariant `inv`.
* **Runtime break-on-violation diagnostics**: `describeRefusal` maps every
  machine refusal `ρ` to a structured `Violation` naming the `machine`,
  `invariant`, `failedGuard`, and stable `reason` tag emitted over
  `crucible.formal-oracle.v1`.

## Theorems

* `WorkloadSpec.inv_reach`: every state reachable from `init` satisfies `inv`.
* `WorkloadSpec.check_preserves_inv`: every `check`-accepted action preserves
  `inv`.
* `WorkloadSpec.attempt_preserves_inv`: `machine.attempt` preserves `inv` even
  when an action is refused.
* `WorkloadSpec.replay_preserves_inv`: replaying any list of `WorldObs` through
  `replayObs` preserves `inv`.
* `WorkloadSpec.replayStrict_preserves_inv`: whenever every projected action of
  a `WorldObs` trace passes `check`, the resulting state satisfies `inv`.
* `WorkloadSpec.stepObs_preserves_inv`: processing one `WorldObs` via `stepObs`
  preserves `inv` when accepted.
-/

namespace Crucible.Workload

open Crucible
open Crucible.Core.Trace

/-- Structured diagnostic describing one invariant violation reported to the
host debugger over `crucible.formal-oracle.v1`. -/
structure Violation where
  /-- Qualified name of the formal machine that rejected the step. -/
  machine : String
  /-- Name of the safety invariant protected by the failing guard. -/
  invariant : String
  /-- Guard predicate expression that evaluated to false. -/
  failedGuard : String
  /-- Stable machine-readable snake_case reason tag. -/
  reason : String
  deriving DecidableEq, Repr, BEq

/-- A complete, proven workload specification executable as a live
`crucible.formal-oracle.v1` oracle. -/
structure WorkloadSpec (σ ε ρ : Type) where
  /-- Short CLI/model name (for example `"spatial-pacing"`). -/
  modelName : String
  /-- Stable oracle identifier advertised in `hello` (`oracle_id`). -/
  oracleId : String
  /-- Stable specification digest advertised in `hello` (`oracle_digest`). -/
  oracleDigest : String
  /-- Trace channels that must be enabled for sound verification. -/
  requiredChannels : List ChannelRequirement
  /-- Trace channels optionally consumed when enabled. -/
  optionalChannels : List ChannelRequirement := []
  /-- Initial model state satisfying `inv`. -/
  init : σ
  /-- Pure projection from canonical `WorldObs` events into machine actions. -/
  project : WorldObs → List ε
  /-- Guarded deterministic state machine with a sound executable checker. -/
  machine : StepMachine σ ε ρ
  /-- Inductive safety invariant proved over `machine`. -/
  inv : σ → Prop
  /-- The initial state satisfies `inv`. -/
  inv_init : inv init
  /-- Every allowed step preserves `inv`. -/
  inv_step : ∀ s e, inv s → machine.Allowed s e → inv (machine.apply s e)
  /-- Maps each machine refusal to a structured break-on-violation diagnostic. -/
  describeRefusal : ρ → Violation

namespace WorkloadSpec

variable {σ ε ρ : Type}

/-- Every state reachable from `spec.init` via `spec.machine.step` satisfies
`spec.inv`. -/
theorem inv_reach (spec : WorkloadSpec σ ε ρ) {s : σ}
    (hreach : Star spec.machine.step spec.init s) : spec.inv s :=
  Star.invariant
    (fun _ _ hinv ⟨e, hall, hnext⟩ => hnext ▸ spec.inv_step _ e hinv hall)
    hreach
    spec.inv_init

/-- Any step accepted by `spec.machine.check` preserves `spec.inv`. -/
theorem check_preserves_inv (spec : WorkloadSpec σ ε ρ) {s : σ} {e : ε}
    (hinv : spec.inv s) (hok : spec.machine.check s e = .ok ()) :
    spec.inv (spec.machine.apply s e) :=
  spec.inv_step s e hinv (spec.machine.check_sound s e hok)

/-- Attempting a single action (mutating on acceptance, holding steady on
refusal) preserves `spec.inv`. -/
theorem attempt_preserves_inv (spec : WorkloadSpec σ ε ρ) {s : σ} {e : ε}
    (hinv : spec.inv s) : spec.inv (spec.machine.attempt s e).2 :=
  Star.invariant
    (fun _ _ hi ⟨a, hall, hnext⟩ => hnext ▸ spec.inv_step _ a hi hall)
    (spec.machine.attempt_reaches s e)
    hinv

/-- Replays a list of `WorldObs` events through `spec.project` and
`spec.machine.replay`, recording `none` for accepted projected actions and
`some refusal` for refused actions. -/
def replayObs (spec : WorkloadSpec σ ε ρ) (s : σ) (obs : List WorldObs) :
    List (Option ρ) × σ :=
  spec.machine.replay s (obs.flatMap spec.project)

/-- Replays a list of `WorldObs` events strictly, stopping at the first refused
projected action with its zero-based action index and refusal. -/
def replayObsStrict (spec : WorkloadSpec σ ε ρ) (s : σ) (obs : List WorldObs) :
    Except (Nat × ρ) σ :=
  spec.machine.replayStrict 0 s (obs.flatMap spec.project)

/-- Applies all projected actions of one `WorldObs` strictly. Returns `.error r`
at the first refusal without committing partial updates from that observation. -/
def stepObs (spec : WorkloadSpec σ ε ρ) (s : σ) (o : WorldObs) : Except ρ σ :=
  match spec.machine.replayStrict 0 s (spec.project o) with
  | .ok t => .ok t
  | .error (_, why) => .error why

/-- Replaying any list of `WorldObs` via `replayObs` preserves `spec.inv`. -/
theorem replay_preserves_inv (spec : WorkloadSpec σ ε ρ) {s : σ}
    (obs : List WorldObs) (hinv : spec.inv s) :
    spec.inv (spec.replayObs s obs).2 :=
  Star.invariant
    (fun _ _ hi ⟨a, hall, hnext⟩ => hnext ▸ spec.inv_step _ a hi hall)
    (spec.machine.replay_reaches s (obs.flatMap spec.project))
    hinv

/-- Whenever every projected action of a `WorldObs` trace passes `check` under
`replayObsStrict`, the resulting state satisfies `spec.inv`. -/
theorem replayStrict_preserves_inv (spec : WorkloadSpec σ ε ρ) {s t : σ}
    {obs : List WorldObs} (hinv : spec.inv s)
    (hok : spec.replayObsStrict s obs = .ok t) : spec.inv t :=
  Star.invariant
    (fun _ _ hi ⟨a, hall, hnext⟩ => hnext ▸ spec.inv_step _ a hi hall)
    (spec.machine.replayStrict_reaches hok)
    hinv

/-- Applying a single `WorldObs` via `stepObs` preserves `spec.inv` whenever
accepted. -/
theorem stepObs_preserves_inv (spec : WorkloadSpec σ ε ρ) {s t : σ}
    {o : WorldObs} (hinv : spec.inv s) (hok : spec.stepObs s o = .ok t) :
    spec.inv t := by
  unfold stepObs at hok
  cases h : spec.machine.replayStrict 0 s (spec.project o) with
  | error e =>
    rw [h] at hok
    cases hok
  | ok next =>
    rw [h] at hok
    cases hok
    exact Star.invariant
      (fun _ _ hi ⟨a, hall, hnext⟩ => hnext ▸ spec.inv_step _ a hi hall)
      (spec.machine.replayStrict_reaches h)
      hinv

end WorkloadSpec

end Crucible.Workload
