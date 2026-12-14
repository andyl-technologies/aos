import Hub.Oci.Action
import Hub.Oci.Catalog
import Hub.Oci.Collect
import Hub.Oci.CollectTrail
import Hub.Oci.Counterexample
import Hub.Oci.Footprint
import Hub.Oci.Gc
import Hub.Oci.Invariant
import Hub.Oci.Inventory
import Hub.Oci.Liveness
import Hub.Oci.Manifest
import Hub.Oci.Preserve
import Hub.Oci.Purge
import Hub.Oci.Quota
import Hub.Oci.Repair
import Hub.Oci.Rules
import Hub.Oci.Safety
import Hub.Oci.Upload
import Hub.Oci.Writers

/-!
# The OCI registry

Core OCI registry safety, liveness, quota, and collection specifications.

## Map

* **The registry.** `Catalog` (rows, roots, reachability), `Gc` (the
  collection protocol: lock, fence, grace, runs, delete actions),
  `Invariant`, `Preserve`, `Safety`, `Liveness`, `Writers`, `Footprint`
  (which step writes which column), `Collect` and `CollectTrail` (collection
  of a row on any number of placements), `Counterexample` and `Rules` (the
  protocol with one rule dropped, as theorems and as replayable runs).
* **The mechanisms.** `Upload`, `Manifest`, `Quota`, `Inventory`, `Purge`,
  `Repair`, `Action`.

## Theorems

This module has no declarations of its own. Start from
`Hub.Oci.reachable_present` and `Hub.Oci.applying_can_complete`.
-/
