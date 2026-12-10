import Reference.Authority
import Reference.Cache
import Reference.Control
import Reference.Coordination
import Reference.Iam
import Reference.Kernels
import Reference.Lifecycle
import Reference.Oci
import Reference.Programs
import Reference.Publish
import Reference.Runtime
import Reference.Sql
import Reference.Storage
import Reference.Upload

/-!
# `hub-model`

The executable reference model. `hub-model COMMAND INPUT` reads one JSON input
and prints the model's answer, computed by the same definitions the theorems
are about. An implementation of each part of the Hub must reproduce the
checked-in vectors of the commands that cover it; `Hub.Programs` says which
commands those are for each program.

Each `Reference` module documents its commands' inputs and outputs. The
library only translates JSON; it decides nothing itself.

| Reference module | Area | Model namespace |
| --- | --- | --- |
| `Reference.Sql` | Checked batches and isolation | `Hub.Sql` |
| `Reference.Storage` | Object store and the per-key guard | `Hub.Store`, `Hub.Effect` |
| `Reference.Coordination` | Lease, epoch, and job patterns | `Hub.Lease`, `Hub.Epoch`, `Hub.Job` |
| `Reference.Iam` | Authorization, ownership, credentials | `Hub.Iam` |
| `Reference.Kernels` | Retention selectors and delivery decisions | `Hub.Retention`, `Hub.Delivery` |
| `Reference.Lifecycle` | Schema upgrade, version skew, key rotation, restore | `Hub.Lifecycle` |
| `Reference.Authority` | Storage authority admission and execution leases | `Hub.Authority` |
| `Reference.Cache` | Binary cache tickets, inventory, roots, collection | `Hub.Cache` |
| `Reference.Oci` | OCI uploads, manifests, collection, registry deletion | `Hub.Oci` |
| `Reference.Upload` | Direct uploads | `Hub.Upload` |
| `Reference.Publish` | Publication, write authority, index, channels | `Hub.Publish` |
| `Reference.Control` | Plan and apply, operations, outbox, webhooks, quota | `Hub.Control` |
| `Reference.Runtime` | Deployment modes, ingress, storage work, placement | `Hub.Runtime` |
| `Reference.Programs` | The program table | `Hub.Programs` |
-/

open Reference

/-- Every command of `hub-model`. -/
def commands : List Command :=
  Sql.commands ++ Storage.commands ++ Coordination.commands ++ Iam.commands ++
    Kernels.commands ++ Lifecycle.commands ++ Authority.commands ++ Cache.commands ++
    Oci.commands ++ Upload.commands ++ Publish.commands ++ Control.commands ++
    Runtime.commands ++ Programs.commands

def main (args : List String) : IO UInt32 :=
  runMain "hub-model" commands args
