import Hub.Runtime.Topology
import Hub.Runtime.Startup
import Hub.Runtime.Ingress
import Hub.Runtime.Egress
import Hub.Runtime.EgressRules
import Hub.Runtime.WorkPlan
import Hub.Runtime.Result
import Hub.Runtime.Mutation
import Hub.Runtime.Loops
import Hub.Runtime.LoopRollout
import Hub.Runtime.Placement
import Hub.Runtime.Drain
import Hub.Runtime.DrainRules
import Hub.Runtime.DrainLiveness
import Hub.Runtime.EdgeCache
import Hub.Runtime.EdgePurge
import Hub.Runtime.KeyRotation
import Hub.Runtime.Negotiation
import Hub.Runtime.RollingDeploy
import Hub.Runtime.Restore
import Hub.Runtime.Counterexample
import Hub.Runtime.Liveness

/-!
# Runtime

How the Hub's processes are deployed and how they talk to each other.

| Module | Subject |
| --- | --- |
| `Topology` | Which coordination mechanisms a deployment may rely on across `native`, `replicated`, `workerOnly`, and `hybrid`. |
| `Startup`, `Negotiation`, `RollingDeploy` | What a process checks before it serves; protocol and capability negotiation with the Worker, including asymmetric N/N-1 rolling-deploy compatibility. |
| `KeyRotation` | Zero-downtime dual-key HMAC rotation for shared secrets across Hub boundaries. |
| `Ingress`, `Egress`, `EgressRules` | The signed envelope from the edge to the origin and the gateway for outbound requests, each with its nonce. |
| `WorkPlan`, `Result`, `Mutation` | Storage work across the boundary: what the executor validates, what native accepts back, and a mutation that happens once. |
| `Loops`, `LoopRollout` | Background loops and queue executions; a loop interrupted by shutdown, and a loop run by two binary versions at once. |
| `Placement`, `Drain`, `DrainRules`, `DrainLiveness` | Placement scan and replication; policy, controller-run drain, provider loss, repair, and the last verified copy. |
| `EdgeCache`, `EdgePurge` | The shared edge cache: what may be stored, the generation in the key, and targeted purges. |
| `Restore` | This area's records across a database restore. |
| `Counterexample`, `Liveness` | What each rule prevents, and that no protocol here can get stuck. |

Each module states its own mechanism, guards, assumptions, and theorems.
This file declares nothing.
-/
