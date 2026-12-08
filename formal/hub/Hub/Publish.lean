import Hub.Machine
import Hub.Publish.Authority
import Hub.Publish.Manifest
import Hub.Publish.Publication
import Hub.Publish.Invariant
import Hub.Publish.Liveness
import Hub.Publish.Counterexample
import Hub.Publish.HeadExit
import Hub.Publish.Index
import Hub.Publish.Snapshot
import Hub.Publish.Channel
import Hub.Publish.ChannelHistory
import Hub.Publish.Release
import Hub.Publish.History
import Hub.Publish.Staged
import Hub.Publish.Mirror
import Hub.Publish.PackAdmission
import Hub.Publish.LeaseShape
import Hub.Publish.SlotLease
import Hub.Publish.SessionLease
import Hub.Publish.SchedulerLease
import Hub.Publish.RecoveryJob
import Hub.Publish.PointerEffect
import Hub.Publish.Upkeep
import Hub.Publish.UpkeepInvariant
import Hub.Publish.UpkeepLiveness
import Hub.Publish.UpkeepCounterexample
import Hub.Publish.Restore
import Hub.Publish.RestoreInvariant
import Hub.Publish.RestoreCounterexample
import Hub.Publish.Rollout
import Hub.Publish.RolloutInvariant
import Hub.Publish.Registry
import Hub.Publish.RegistryShape
import Hub.Publish.RegistryInvariant
import Hub.Publish.RegistryCounterexample
import Hub.Publish.MirrorEffect
import Hub.Publish.RegistryLivenessSteps
import Hub.Publish.RegistryLivenessRecovery
import Hub.Publish.RegistryLiveness
import Hub.Publish.RegistryUpkeep
import Hub.Publish.RegistryUpkeepInvariant
import Hub.Publish.RegistryUpkeepStored
import Hub.Publish.RegistryUpkeepSafety
import Hub.Publish.RegistryUpkeepCounterexample
import Hub.Publish.RegistryRestore
import Hub.Publish.RegistryRestoreInvariant
import Hub.Publish.RegistryRestoreSafety
import Hub.Publish.RegistryRestoreCounterexample
import Hub.Publish.RegistryRollout
import Hub.Publish.RegistryRolloutInvariant
import Hub.Publish.Placements
import Hub.Publish.PlacementsInvariant
import Hub.Publish.PlacementsSafety
import Hub.Publish.PlacementsLiveness
import Hub.Publish.PlacementsCounterexample

/-!
# Registry publication

How a registry moves from one head to the next, and everything that rides on
that: who may write, what a publication declares, how readers find it, how
channels and releases follow it, and how it is cleaned up, restored, and
upgraded.

## One row at a time

* `Hub.Publish.Authority`: the surface write authority row, store floors, and
  write tickets.
* `Hub.Publish.Manifest`: the manifest session of one publication.
* `Hub.Publish.Publication`, `Invariant`, `Liveness`, `Counterexample`:
  publication rows, the pointer slot and epoch, watermarks, pointer writes,
  commit, expiry, and recovery; what always holds; the exit of every
  publication that is not the head; and why each rule is there.
* `Hub.Publish.HeadExit`: a successor can always be committed, so the head
  has an exit too.
* `Hub.Publish.Index`, `Snapshot`: the registry index and release artifact
  snapshots.
* `Hub.Publish.Channel`, `Release`, `Staged`, `Mirror`: the channel row, the
  release chain, the staged release, and the mirror import.
* `Hub.Publish.PackAdmission`: two-tier tenant-fair body and validation
  admission for registry Git pack uploads, queue caps, deadlines, and
  leak-free cancellation.

## The patterns the rows instantiate

* `Hub.Publish.LeaseShape`, `SlotLease`, `SessionLease`, `SchedulerLease`:
  the pointer slot, the manifest session epoch, and the mirror scheduler
  epoch are fenced leases (`Hub.Lease`).
* `Hub.Publish.RecoveryJob`: recovery of a failed publication is a durable
  job (`Hub.Job`).
* `Hub.Publish.PointerEffect`, `MirrorEffect`: a pointer write in transit,
  and a mirror import's write to its stage or final key, are effects behind
  the per-key guard (`Hub.Effect`).

## Bounded state

* `Hub.Publish.Upkeep`, `UpkeepInvariant`, `UpkeepLiveness`,
  `UpkeepCounterexample`: pruning of retired publications, the generation
  counter that keeps a pruned id from being reused, and the catch-up of a
  placement that does not serve the head.
* `Hub.Publish.History`, `ChannelHistory`: pruning of ledger rows, timestamp
  rows, and superseded channel attestations.
* `Hub.Publish.Placements`, `PlacementsInvariant`, `PlacementsSafety`,
  `PlacementsLiveness`, `PlacementsCounterexample`: attaching, draining, and
  removing a placement of a registry.

## Restore and rollout

* `Hub.Publish.Restore`, `RestoreInvariant`, `RestoreCounterexample`: the
  publication rows across a database restore (`Hub.Lifecycle.Restore`).
* `Hub.Publish.Rollout`, `RolloutInvariant`: publication format versions
  across a rolling deploy (`Hub.Lifecycle.Versions`).

## One registry

* `Hub.Publish.Registry`, `RegistryShape`, `RegistryInvariant`,
  `RegistryCounterexample`: the seven rows as one machine, its invariant, and
  the four properties the Hub promises about a registry.
* `Hub.Publish.RegistryLivenessSteps`, `RegistryLivenessRecovery`,
  `RegistryLiveness`: a registry can always publish again, directly or
  through a staged release.
* `Hub.Publish.RegistryUpkeep`, `RegistryUpkeepInvariant`,
  `RegistryUpkeepStored`, `RegistryUpkeepSafety`,
  `RegistryUpkeepCounterexample`: pruning in the registry, where a
  publication is pinned by the rows that name it.
* `Hub.Publish.RegistryRestore`, `RegistryRestoreInvariant`,
  `RegistryRestoreSafety`, `RegistryRestoreCounterexample`: the whole
  registry and the mirror import across a database restore.
* `Hub.Publish.RegistryRollout`, `RegistryRolloutInvariant`: format versions
  of every row across a rolling deploy.
-/
