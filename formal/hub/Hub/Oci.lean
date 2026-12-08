import Hub.Oci.Action
import Hub.Oci.Catalog
import Hub.Oci.Collect
import Hub.Oci.CollectTrail
import Hub.Oci.Confirm
import Hub.Oci.Counterexample
import Hub.Oci.Footprint
import Hub.Oci.Frame
import Hub.Oci.Gc
import Hub.Oci.Invariant
import Hub.Oci.Inventory
import Hub.Oci.Join
import Hub.Oci.Liveness
import Hub.Oci.Manifest
import Hub.Oci.Parts
import Hub.Oci.Preserve
import Hub.Oci.Purge
import Hub.Oci.Quota
import Hub.Oci.RefineActions
import Hub.Oci.RefineActionsRow
import Hub.Oci.RefineInventory
import Hub.Oci.RefineManifest
import Hub.Oci.RefineManifestUse
import Hub.Oci.RefinePurge
import Hub.Oci.RefineQuota
import Hub.Oci.RefineRepair
import Hub.Oci.RefineUpload
import Hub.Oci.Registry
import Hub.Oci.Repair
import Hub.Oci.Rules
import Hub.Oci.Run
import Hub.Oci.RunCharge
import Hub.Oci.RunCollect
import Hub.Oci.RunCollectAll
import Hub.Oci.RunCollectExact
import Hub.Oci.RunConfirm
import Hub.Oci.RunDedup
import Hub.Oci.RunDeleteAll
import Hub.Oci.RunExitActions
import Hub.Oci.RunExitPurge
import Hub.Oci.RunExitRuns
import Hub.Oci.RunExitSession
import Hub.Oci.RunFence
import Hub.Oci.RunFinish
import Hub.Oci.RunFrame
import Hub.Oci.RunJobs
import Hub.Oci.RunLedger
import Hub.Oci.RunQuiesce
import Hub.Oci.RunQuiet
import Hub.Oci.RunRepairLeak
import Hub.Oci.RunRules
import Hub.Oci.RunTied
import Hub.Oci.Safety
import Hub.Oci.Upload
import Hub.Oci.Wire
import Hub.Oci.Writers

/-!
# The OCI registry

Every module of the OCI registry's model, in one import.

## Map

* **The registry.** `Catalog` (rows, roots, reachability), `Gc` (the
  collection protocol: lock, fence, grace, runs, delete actions),
  `Invariant`, `Preserve`, `Safety`, `Liveness`, `Writers`, `Footprint`
  (which step writes which column), `Collect` (collection of a row on any
  number of placements), `Counterexample` and `Rules` (the protocol with one
  rule dropped, as theorems and as replayable runs).
* **The mechanisms on their own.** `Upload`, `Manifest`, `Quota`,
  `Inventory`, `Purge`, `Repair`, `Action`.
* **The mechanisms joined to the registry.** `Wire` (the registry with its
  write requests in flight), then one module per mechanism, each proving
  that the mechanism's steps are steps of the registry and what the two
  agree on: `RefineUpload`, `RefineManifest`, `RefineQuota`,
  `RefineInventory`, `RefinePurge`, `RefineRepair`, `RefineActionsRow` and
  `RefineActions`.
* **One registry.** `Join` and `Parts` (what a mechanism provides to be
  composed), and `Registry`: every mechanism on one registry state with one
  mutation epoch, the composite invariant, and the headline theorem
  `Hub.Oci.Registry.reachable_present` with its companions.

* **The composite as a run.** `Run` (the executable composite: labelled
  transactions, creation of sessions, plans and jobs, the empty registry as
  the start), `RunTied` and `RunLedger` (every reservation belongs to one
  live session or one catalogued blob), `RunRules` (the composite with one
  rule dropped), `Frame` and `RunFrame` (which statements each mechanism
  observes, and that the executable composite computes it), `RunExitSession`,
  `RunExitPurge`, `RunExitRuns`, `RunExitActions` (every exit, from
  reachable composite states), `RunFence` (a deletion never strands a
  session or a run), `CollectTrail` and `RunCollect` (collection
  of a garbage row with its quota returned), `RunCollectAll` (the same from
  every reachable state), `RunDeleteAll` (deleting an empty registry from
  every reachable state), `RunDedup` (a second push of the same content
  finishes and is charged once).
* **What is exact about the composite.** `Confirm` and `RunConfirm` (a
  collection run finishes with every delete confirmed, when its plan is
  orderly, its targets are current, and its jobs have claims left),
  `RunJobs` (the run of every unfinished job holds the lock, so every job
  can end), `RunRepairLeak` and `RunCollectExact` (a garbage row's bytes are
  gone from every placement in every case, and use drops by exactly its
  size), `RunCharge` and `RunFinish` (a session's reservation records what
  it uploaded, so a finish is never refused over a size), `RunQuiet` and
  `RunQuiesce` (the deletion fence is taken only on a quiet registry, a
  registry can always be made quiet, and nothing is in progress after a
  committed deletion).

## Theorems

This module has no declarations of its own. Start from
`Hub.Oci.Registry.Good.reach`.
-/
