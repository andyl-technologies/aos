import Crucible.Core.Digest
import Crucible.Core.Machine
import Crucible.Core.Order
import Crucible.Core.Relation
import Crucible.Core.Rng
import Crucible.Core.Time
import Crucible.Core.Trace
import Crucible.NodeContract
import Crucible.Programs

/-!
# Crucible formal model

Lean 4 specification of Crucible's deterministic simulation core, universal
node contract (`WorldActivationBarrier`), trace coverage requirements, and
nine-program privilege and license boundaries.

## Module map

* `Crucible.Core.Relation` — reflexive-transitive closure (`Star`) and
  reachability (`CanReach`).
* `Crucible.Core.Machine` — reusable `StepMachine`, executable replay, and
  refinement/simulation combinators.
* `Crucible.Core.Time` — picosecond superdense coordinates, regular
  `QuantumGrid`, and fail-closed `TimingModel.verifyCeiling`.
* `Crucible.Core.Rng` — length-prefixed domain-separated `DecisionKey`,
  entity-insertion non-interference, legacy `splitmix64-v1` rejection, and the
  `noLengthPrefix` collision counterexample.
* `Crucible.Core.Order` — canonical cross-node `DeliveryKey` strict total order.
* `Crucible.Core.Digest` — domain-separated `ObjectKind` and `ContentTag`
  disjointness.
* `Crucible.Core.Trace` — 14 trace channels, 8 profiles, and fail-closed
  `validateCoverage`.
* `Crucible.NodeContract` — 6-part model of `WorldActivationBarrier` with
  ascending activation, descending rollback/shutdown, safety/reachability
  theorems, and the `skipReverseRollback` counterexample.
* `Crucible.Programs` — nine-program architectural table and boundary theorems.
-/
