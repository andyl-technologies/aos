import Hub.Base
import Hub.Cache
import Hub.Cache.Accounting
import Hub.Cache.Attempts
import Hub.Cache.Check
import Hub.Cache.Closure
import Hub.Cache.Collect
import Hub.Cache.Counterexample
import Hub.Cache.Created
import Hub.Cache.Deletion
import Hub.Cache.Drain
import Hub.Cache.Everywhere
import Hub.Cache.Invariant
import Hub.Cache.InvariantCollect
import Hub.Cache.InvariantUpload
import Hub.Cache.Inventory
import Hub.Cache.Leak
import Hub.Cache.Liveness
import Hub.Cache.Mark
import Hub.Cache.Objects
import Hub.Cache.Orphan
import Hub.Cache.Plan
import Hub.Cache.Protocol
import Hub.Cache.Quota
import Hub.Cache.Ready
import Hub.Cache.Reclaim
import Hub.Cache.Residual
import Hub.Cache.Roots
import Hub.Cache.Safety
import Hub.Cache.Sched
import Hub.Cache.Settle
import Hub.Cache.Stored
import Hub.Cache.Tickets
import Hub.Cache.Work
import Hub.Cache.Worked
import Hub.Clock
import Hub.Clock.Deployment
import Hub.Control
import Hub.Control.Audit
import Hub.Control.Canonical
import Hub.Control.Config
import Hub.Control.Counterexample
import Hub.Control.CounterexampleRetry
import Hub.Control.Operation
import Hub.Control.Outbox
import Hub.Control.OutboxInvariant
import Hub.Control.OutboxRetention
import Hub.Control.OutboxRetentionInvariant
import Hub.Control.Plan
import Hub.Control.PlanInvariant
import Hub.Control.Quota
import Hub.Control.Revision
import Hub.Control.RevisionInvariant
import Hub.Control.Subscription
import Hub.Control.SubscriptionInvariant
import Hub.Control.Version
import Hub.Control.VersionSet
import Hub.Control.Webhook
import Hub.Delivery
import Hub.Delivery.Access
import Hub.Delivery.Address
import Hub.Delivery.Class
import Hub.Delivery.Endpoint
import Hub.Delivery.EndpointIdentity
import Hub.Delivery.EntityTag
import Hub.Delivery.Failover
import Hub.Delivery.Headers
import Hub.Delivery.Http
import Hub.Delivery.HttpDate
import Hub.Delivery.Image
import Hub.Delivery.Ipv6Text
import Hub.Delivery.OciNamespace
import Hub.Delivery.Outbound
import Hub.Delivery.Placement
import Hub.Delivery.Redirect
import Hub.Delivery.Resolved
import Hub.Delivery.Response
import Hub.Delivery.Route
import Hub.Effect
import Hub.Effect.Accounting
import Hub.Effect.Counterexample
import Hub.Effect.Fair
import Hub.Effect.Guard
import Hub.Effect.Invariant
import Hub.Effect.Receipt
import Hub.Effect.Retirement
import Hub.Effect.System
import Hub.Effect.Transit
import Hub.Epoch
import Hub.Epoch.Invariant
import Hub.Epoch.Protocol
import Hub.Epoch.Sweep
import Hub.Fair
import Hub.Iam
import Hub.Iam.Artifacts
import Hub.Iam.Canonical
import Hub.Iam.Ceiling
import Hub.Iam.Claims
import Hub.Iam.Credentials
import Hub.Iam.Devices
import Hub.Iam.Ending
import Hub.Iam.Gate
import Hub.Iam.Identifiers
import Hub.Iam.Identity
import Hub.Iam.IdentityCore
import Hub.Iam.IdentityInvariant
import Hub.Iam.IdentityMemberships
import Hub.Iam.IdentitySafety
import Hub.Iam.IdentityUsable
import Hub.Iam.Joined
import Hub.Iam.JoinedCoupling
import Hub.Iam.JoinedDecisions
import Hub.Iam.JoinedExits
import Hub.Iam.JoinedMinting
import Hub.Iam.JoinedOwners
import Hub.Iam.JoinedPasskeys
import Hub.Iam.Kernel
import Hub.Iam.Lifetimes
import Hub.Iam.Linked
import Hub.Iam.Minting
import Hub.Iam.Owners
import Hub.Iam.Password
import Hub.Iam.Refresh
import Hub.Iam.Reparent
import Hub.Iam.Restore
import Hub.Iam.Reuse
import Hub.Iam.Sessions
import Hub.Iam.Signup
import Hub.Iam.Timing
import Hub.Job
import Hub.Job.Counterexample
import Hub.Job.Invariant
import Hub.Job.Liveness
import Hub.Job.Protocol
import Hub.Job.Scheduled
import Hub.Job.Timed
import Hub.Lease
import Hub.Lease.Acting
import Hub.Lease.Counterexample
import Hub.Lease.Invariant
import Hub.Lease.Protocol
import Hub.Lease.Timed
import Hub.Lifecycle
import Hub.Lifecycle.Backup
import Hub.Lifecycle.Fleet
import Hub.Lifecycle.Floor
import Hub.Lifecycle.Ledger
import Hub.Lifecycle.Prune
import Hub.Lifecycle.Reconcile
import Hub.Lifecycle.ReconcileInvariant
import Hub.Lifecycle.Registration
import Hub.Lifecycle.RegistrationInvariant
import Hub.Lifecycle.Restore
import Hub.Lifecycle.RestoreEpoch
import Hub.Lifecycle.RestoreInvariant
import Hub.Lifecycle.RestoreJob
import Hub.Lifecycle.RestoreLease
import Hub.Lifecycle.RestoreSystem
import Hub.Lifecycle.Schema
import Hub.Lifecycle.SchemaInvariant
import Hub.Lifecycle.Seal
import Hub.Lifecycle.SealInvariant
import Hub.Lifecycle.Trace
import Hub.Lifecycle.Versions
import Hub.Machine
import Hub.Oci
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
import Hub.Programs
import Hub.Publish
import Hub.Publish.Authority
import Hub.Publish.Channel
import Hub.Publish.ChannelHistory
import Hub.Publish.Counterexample
import Hub.Publish.HeadExit
import Hub.Publish.History
import Hub.Publish.Index
import Hub.Publish.Invariant
import Hub.Publish.LeaseShape
import Hub.Publish.Liveness
import Hub.Publish.Manifest
import Hub.Publish.Placements
import Hub.Publish.PlacementsCounterexample
import Hub.Publish.PlacementsInvariant
import Hub.Publish.PlacementsLiveness
import Hub.Publish.PlacementsSafety
import Hub.Publish.PointerEffect
import Hub.Publish.Publication
import Hub.Publish.RecoveryJob
import Hub.Publish.Registry
import Hub.Publish.RegistryCounterexample
import Hub.Publish.RegistryInvariant
import Hub.Publish.RegistryLiveness
import Hub.Publish.RegistryLivenessRecovery
import Hub.Publish.RegistryLivenessSteps
import Hub.Publish.RegistryShape
import Hub.Publish.RegistryUpkeep
import Hub.Publish.RegistryUpkeepCounterexample
import Hub.Publish.RegistryUpkeepInvariant
import Hub.Publish.RegistryUpkeepSafety
import Hub.Publish.RegistryUpkeepStored
import Hub.Publish.Release
import Hub.Publish.Restore
import Hub.Publish.RestoreCounterexample
import Hub.Publish.RestoreInvariant
import Hub.Publish.Rollout
import Hub.Publish.RolloutInvariant
import Hub.Publish.SessionLease
import Hub.Publish.SlotLease
import Hub.Publish.Snapshot
import Hub.Publish.Staged
import Hub.Publish.Upkeep
import Hub.Publish.UpkeepCounterexample
import Hub.Publish.UpkeepInvariant
import Hub.Publish.UpkeepLiveness
import Hub.Relation
import Hub.Retention
import Hub.Retention.Document
import Hub.Retention.DocumentInjective
import Hub.Retention.DocumentJson
import Hub.Retention.Order
import Hub.Retention.Requirement
import Hub.Retention.Selector
import Hub.Retention.Semver
import Hub.Retention.Stability
import Hub.Retention.Text
import Hub.Runtime
import Hub.Runtime.Counterexample
import Hub.Runtime.Drain
import Hub.Runtime.DrainLiveness
import Hub.Runtime.DrainRules
import Hub.Runtime.EdgeCache
import Hub.Runtime.EdgePurge
import Hub.Runtime.Egress
import Hub.Runtime.EgressRules
import Hub.Runtime.Ingress
import Hub.Runtime.KeyRotation
import Hub.Runtime.Liveness
import Hub.Runtime.LoopRollout
import Hub.Runtime.Loops
import Hub.Runtime.Mutation
import Hub.Runtime.Negotiation
import Hub.Runtime.Placement
import Hub.Runtime.Restore
import Hub.Runtime.Result
import Hub.Runtime.RollingDeploy
import Hub.Runtime.Startup
import Hub.Runtime.Topology
import Hub.Runtime.WorkPlan
import Hub.Sql
import Hub.Sql.Batch
import Hub.Sql.Guard
import Hub.Sql.Isolation
import Hub.Sql.LockOrder
import Hub.Sql.LockRows
import Hub.Sql.Locks
import Hub.Sql.Repeatable
import Hub.Sql.RowSet
import Hub.Sql.Rows
import Hub.Sql.WriteSkew
import Hub.Store
import Hub.Upload
import Hub.Upload.Cleanup
import Hub.Upload.Complete
import Hub.Upload.Counterexample
import Hub.Upload.Denial
import Hub.Upload.Fairness
import Hub.Upload.Invariant
import Hub.Upload.Journal
import Hub.Upload.Keys
import Hub.Upload.Lifecycle
import Hub.Upload.LifecycleInvariant
import Hub.Upload.LifecycleLiveness
import Hub.Upload.Liveness
import Hub.Upload.Local
import Hub.Upload.Native
import Hub.Upload.Reaper
import Hub.Upload.Reservation
import Hub.Upload.Restore
import Hub.Upload.RestoreGuard
import Hub.Upload.RestoreReconcile
import Hub.Upload.Runtimes
import Hub.Upload.Safety
import Hub.Upload.Session
import Hub.Upload.Staging
import Hub.Upload.Token
import Hub.Upload.TokenInvariant
import Hub.Upload.TokenLiveness
import Hub.Upload.TokenRefusal

/-!
# AOS Hub

AOS Hub hosts package registries, Nix binary caches, and OCI registries for
many organizations. It runs across three deployment topologies (`worker_only`,
`native_only`, and `hybrid`) sharing a database and object stores: the Hub
service (`aos-hub`), the edge Worker (`aos-hub-worker`), the database host
(`hub-db`), and clients (`aos-hub-client`). This library is the specification
of how those components coordinate, with machine-checked proofs of what the
coordination guarantees.

`docs/engineering/hub/formal-model.md` is the guide to this library, and
`docs/engineering/hub/formal-model-conformance/README.md` tracks conformance
against the implementation.

## What it is for

A Hub is meant to run for years: through releases, schema upgrades, key
rotations, restores from backup, and any number of crashes and retries,
without losing an object it was asked to keep and without accumulating state
it can never reclaim. Every protocol here is held to the same rules.

* **Every durable record has an exit.** From every reachable state some run
  reaches the record's terminal state, so no lock, lease, job, fence, or
  session can be stranded (`Hub.CanReach`; for example `Hub.Oci.applying_can_complete`,
  `Hub.Job.claimed_can_exit`, `Hub.Effect.fence_ends`).
* **A lease is checked in the step it protects.** A holder that lost its
  lease cannot commit, whatever its clock says (`Hub.Lease.fenced_out`).
* **An unknown outcome is settled, never assumed.** A provider request whose
  reply was lost fences its key until the guard settles it, and settlement is
  always possible (`Hub.Effect.settle_reads_truth`, `Hub.Effect.fence_ends`).
* **A transaction's guards are backed.** A guard is a compare-and-swap on a
  row the transaction writes, a unique key, or a row it locks first, so a
  proof about atomic steps holds under statement-snapshot isolation
  (`Hub.Sql.snapshot_invariant`).
* **There is no shared clock.** Every expiry is judged on the clock of the
  process that judges it. Fenced protocols are safe under any clocks; the
  few bounds the others need are named fields with stated inequalities.
* **A restored database gains no authority.** State outside the database
  fences what a backup would otherwise bring back
  (`Hub.Lifecycle.Restore.published_never_deleted`).
* **Zero-downtime secret rotation and rolling deploys.** Shared HMAC secrets
  rotate through an overlap window (`Hub.Runtime.KeyRotation`), and hybrid
  Worker-vs-Native rolling deploys converge without deadlocking on N/N-1
  console asset skew (`Hub.Runtime.RollingDeploy`).
* **A crash anywhere converges on retry**, without a second logical commit.

## How to read it

1. `Hub.Relation` and `Hub.Base`: transition systems, `Star`, `CanReach`, and
   the shared vocabulary.
2. The patterns every protocol is built from: `Hub.Sql` (checked batches and
   isolation), `Hub.Store` (an object-store placement), `Hub.Effect` (the
   per-key guard and unknown outcomes), `Hub.Clock`, `Hub.Lease`, `Hub.Epoch`,
   and `Hub.Job`.
3. The decisions that are pure functions, shared by every runtime:
   `Hub.Iam` (authorization and credentials), `Hub.Retention` (which releases
   root a cache), and `Hub.Delivery` (routes, read eligibility, and HTTP
   semantics).
4. The protocols: `Hub.Cache` (binary-cache tickets, inventory, roots, and
   collection), `Hub.Oci` (uploads, manifests, collection, and registry
   deletion), `Hub.Upload` (direct uploads), `Hub.Publish` (publication,
   write authority, the index, channels, and releases), `Hub.Control`
   (plan and apply, operations, revisions, the outbox, webhooks, and quota),
   and `Hub.Runtime` (deployment modes, ingress, storage work, key rotation,
   rolling deploys, background loops, placements, and the edge cache).
5. `Hub.Lifecycle`: what happens to one deployment over time: schema
   upgrades, version skew during a rollout, sealed-secret key rotation, and
   restore.
6. `Hub.Programs`: the programs of a deployment, the modules that specify
   each, and the Rust-replayed conformance vector commands.

## The guarantees, in brief

* **Nothing live is deleted.** A cache object reachable from an active root,
  or under an upload not yet inventoried, is never physically deleted
  (`Hub.Cache.rooted_object_kept`, `Hub.Cache.live_bytes_kept`,
  `Hub.Cache.ticketed_bytes_kept`). An OCI blob or manifest reachable from a
  tag, a release, or an upload in flight is never deleted
  (`Hub.Oci.reachable_present`).
* **Nothing partial is discoverable.** A publication is a registry's head
  only when every object and pointer is present on every required placement
  (`Hub.Publish.Publication.head_complete`), and a channel never moves below its floor
  (`Hub.Publish.Channel.floor_never_lowered`).
* **One writer.** One visible change to an object key at a time, each counted
  by an incarnation; a retry never repeats a provider effect
  (`Hub.Effect.dispatched_once`).
* **A reviewed change applies once, as reviewed.**
  (`Hub.Control.Plan.applied_at_most_once`, `Hub.Control.Plan.commit_is_what_was_reviewed`.)
* **A committed upload holds what was admitted.**
  (`Hub.Upload.committed_holds_admitted`.)
* **Only granted access.** A request is admitted only by a grant on an
  ancestor of its target whose role confers the permission
  (`Hub.Iam.allow_iff`), and no membership step creates authority beyond the
  actor's ceiling (`Hub.Iam.Joined.membership_step_no_new_authority`).
* **An upgrade never strands a database, a rotation never strands a secret,
  and a rolling deploy never deadlocks.**
  (`Hub.Lifecycle.Schema.upgrade_reachable`,
  `Hub.Lifecycle.Seal.nothing_undecryptable`,
  `Hub.Runtime.KeyRotation.zero_downtime_cutover`,
  `Hub.Runtime.RollingDeploy.worker_first_rollout_converges`,
  `Hub.Runtime.RollingDeploy.native_first_rollout_converges`.)

## Conformance vectors

`hub-model COMMAND INPUT` prints the model's answer to one JSON input,
computed by the definitions the theorems are about. `vectors/COMMAND.json`
holds that command's cases, each a name, an input, and the expected answer.
Every model command in `vectors/` is replayed by both `hub-model replay vectors`
and the Rust conformance test suites under `crates/hub/`.

## Building and checking

`nix-build -A checks.formal.hub` builds the library with warnings as errors,
runs the axiom audit, replays every vector, and compares `Hub.Programs` with
the files under `Hub/` and the files under `vectors/`.
-/
