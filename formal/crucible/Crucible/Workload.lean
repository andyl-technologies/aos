import Crucible.Workload.Env
import Crucible.Workload.Main
import Crucible.Workload.NetQueue
import Crucible.Workload.SpatialPacing
import Crucible.Workload.Spec
import Crucible.Workload.Storage

/-!
# Crucible Workload User SDK (`Crucible.Workload`)

Barrel module re-exporting the zero-dependency Lean 4 Workload SDK so user
Lake projects can write `import Crucible.Workload` to access:

* `Crucible.Workload.Env` — canonical `WorldObs` types and
  `crucible.formal-oracle.v1` JSON wire codecs.
* `Crucible.Workload.Spec` — `WorkloadSpec` interface, `Violation` metadata,
  and generic replay/invariant preservation theorems.
* `Crucible.Workload.NetQueue` — proven `TokenBucket`, `PriorityQueue`,
  `InFlightWindow`, and `HandoverState` networking primitives.
* `Crucible.Workload.Storage` — proven `DurableLog` crash-consistency and
  `fsync` durability primitives.
* `Crucible.Workload.Main` — drop-in `Crucible.Workload.serveMain` executable
  entry point for `serve` and `check-trace`.
* `Crucible.Workload.SpatialPacing` — pilot spatial-network pacing & QoS
  `WorkloadSpec`.
-/
