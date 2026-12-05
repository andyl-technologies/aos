import Hub.Authority.Admission
import Hub.Authority.Exits
import Hub.Authority.Issuer
import Hub.Authority.Ledger
import Hub.Authority.Lifetime
import Hub.Authority.Reconcile
import Hub.Authority.Revocation
import Hub.Authority.Timing
import Hub.Authority.Verifier
import Hub.Base
import Hub.Cache
import Hub.Cache.Accounting
import Hub.Cache.Check
import Hub.Cache.Closure
import Hub.Cache.Counterexample
import Hub.Cache.Deletion
import Hub.Cache.Drain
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
import Hub.Cache.Reclaim
import Hub.Cache.Roots
import Hub.Cache.Safety
import Hub.Cache.Tickets
import Hub.Clock
import Hub.Control.Audit
import Hub.Control.Config
import Hub.Control.Counterexample
import Hub.Control.Cutover
import Hub.Control.Operation
import Hub.Control.Outbox
import Hub.Control.OutboxInvariant
import Hub.Control.Plan
import Hub.Control.PlanInvariant
import Hub.Control.Quota
import Hub.Control.Revision
import Hub.Control.RevisionInvariant
import Hub.Control.Version
import Hub.Control.Webhook
import Hub.Delivery.Access
import Hub.Delivery.Http
import Hub.Delivery.Placement
import Hub.Delivery.Response
import Hub.Delivery.Route
import Hub.Effect
import Hub.Effect.Counterexample
import Hub.Effect.Guard
import Hub.Effect.Invariant
import Hub.Effect.Receipt
import Hub.Effect.System
import Hub.Epoch
import Hub.Epoch.Invariant
import Hub.Epoch.Protocol
import Hub.Epoch.Sweep
import Hub.Iam.Artifacts
import Hub.Iam.Credentials
import Hub.Iam.Devices
import Hub.Iam.Gate
import Hub.Iam.Kernel
import Hub.Iam.Owners
import Hub.Iam.Refresh
import Hub.Iam.Replay
import Hub.Iam.Sessions
import Hub.Iam.Timing
import Hub.Job
import Hub.Job.Counterexample
import Hub.Job.Invariant
import Hub.Job.Liveness
import Hub.Job.Protocol
import Hub.Lease
import Hub.Lease.Acting
import Hub.Lease.Counterexample
import Hub.Lease.Invariant
import Hub.Lease.Protocol
import Hub.Lifecycle.Restore
import Hub.Lifecycle.RestoreInvariant
import Hub.Lifecycle.Schema
import Hub.Lifecycle.SchemaInvariant
import Hub.Lifecycle.Seal
import Hub.Lifecycle.SealInvariant
import Hub.Lifecycle.Trace
import Hub.Lifecycle.Versions
import Hub.Oci.Action
import Hub.Oci.Catalog
import Hub.Oci.Counterexample
import Hub.Oci.Gc
import Hub.Oci.Invariant
import Hub.Oci.Inventory
import Hub.Oci.Liveness
import Hub.Oci.Manifest
import Hub.Oci.Preserve
import Hub.Oci.Purge
import Hub.Oci.Quota
import Hub.Oci.Repair
import Hub.Oci.Safety
import Hub.Oci.Upload
import Hub.Oci.Writers
import Hub.Programs
import Hub.Publish.Authority
import Hub.Publish.Channel
import Hub.Publish.Counterexample
import Hub.Publish.Index
import Hub.Publish.Invariant
import Hub.Publish.Liveness
import Hub.Publish.Manifest
import Hub.Publish.Mirror
import Hub.Publish.Publication
import Hub.Publish.Release
import Hub.Publish.Run
import Hub.Publish.Snapshot
import Hub.Publish.Staged
import Hub.Relation
import Hub.Retention.Order
import Hub.Retention.Requirement
import Hub.Retention.Selector
import Hub.Retention.Semver
import Hub.Retention.Text
import Hub.Runtime.Counterexample
import Hub.Runtime.EdgeCache
import Hub.Runtime.Egress
import Hub.Runtime.Ingress
import Hub.Runtime.Liveness
import Hub.Runtime.Loops
import Hub.Runtime.Mutation
import Hub.Runtime.Placement
import Hub.Runtime.Result
import Hub.Runtime.Startup
import Hub.Runtime.Topology
import Hub.Runtime.WorkPlan
import Hub.Sql.Batch
import Hub.Sql.Guard
import Hub.Sql.Isolation
import Hub.Sql.Rows
import Hub.Sql.WriteSkew
import Hub.Store
import Hub.Upload.Cleanup
import Hub.Upload.Complete
import Hub.Upload.Counterexample
import Hub.Upload.Invariant
import Hub.Upload.Journal
import Hub.Upload.Liveness
import Hub.Upload.Local
import Hub.Upload.Native
import Hub.Upload.Reaper
import Hub.Upload.Reservation
import Hub.Upload.Safety
import Hub.Upload.Session
import Hub.Upload.Staging

/-!
# AOS Hub

AOS Hub hosts package registries, Nix binary caches, and OCI registries for
many organizations. It runs as several programs that share a database and
object stores and fail independently: service replicas, an edge Worker,
per-key object guards, a lease issuer, an authority ledger, background
controllers. This library is the specification of how those programs
coordinate, with machine-checked proofs of what the coordination guarantees.

It is the design the Hub is being brought into conformance with, not a
description of one release. It takes the documented design and the code and,
where both leave a hole, specifies the repair and proves it.
`docs/engineering/hub/formal-model.md` is the guide to this library, and
`docs/engineering/hub/formal-model-conformance/README.md` lists where the
implementation differs today.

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
  (guards, the ledger) fences what a backup would otherwise bring back
  (`Hub.Lifecycle.Restore.published_never_deleted`).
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
4. The protocols: `Hub.Authority` (physical storage authority and execution
   leases), `Hub.Cache` (binary-cache tickets, inventory, roots, and
   collection), `Hub.Oci` (uploads, manifests, collection, and registry
   deletion), `Hub.Upload` (direct uploads), `Hub.Publish` (publication,
   write authority, the index, channels, and releases), `Hub.Control`
   (plan and apply, operations, revisions, the outbox, webhooks, and quota),
   and `Hub.Runtime` (deployment modes, ingress, storage work, background
   loops, placements, and the edge cache).
5. `Hub.Lifecycle`: what happens to one deployment over time: schema
   upgrades, version skew during a rollout, sealed-secret key rotation, and
   restore.
6. `Hub.Programs`: the programs of a deployment, the modules that specify
   each, and what each must never hold.

Each protocol module follows one recipe. A `State`; an `Event` for each step
of each participant, including crashes, lost replies, and clock advance; a
guard saying when a step is allowed and a total function saying what it
does; an executable check proved equal to the guard, which the reference
executable replays; an invariant with one lemma per event, lifted to every
reachable state by `Star.invariant`; the exits; and, for each design choice,
a counterexample showing the run that the weaker rule admits.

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
  (`Hub.Effect.dispatched_once`). Execution leases of two admission epochs
  never overlap at a key (`Hub.Authority.Revocation.no_epoch_overlap`).
* **A reviewed change applies once, as reviewed.**
  (`Hub.Control.Plan.applied_at_most_once`, `Hub.Control.Plan.commit_is_what_was_reviewed`.)
* **A committed upload holds what was admitted.**
  (`Hub.Upload.committed_holds_admitted`.)
* **Only granted access.** A request is admitted only by a grant on an
  ancestor of its target whose role confers the permission
  (`Hub.Iam.allow_iff`).
* **An upgrade never strands a database, and a rotation never strands a
  secret.** (`Hub.Lifecycle.Schema.upgrade_reachable`,
  `Hub.Lifecycle.Seal.nothing_undecryptable`.)

## What is assumed

Platform behavior the proofs rely on is a definition, a field of a `Timing`
structure with stated inequalities, or a named hypothesis of the theorem that
needs it. It is never an axiom: building `HubAudit` fails if any declaration
depends on an axiom beyond Lean's standard three. The engineering page lists
every assumption with where the model relies on it; an implementation must
confirm each with a test against the real system. The two that matter most:

* a provider request either takes effect within a bounded time of dispatch or
  never (`Hub.Effect.Timing`); without that bound no settlement is sound
  (`Hub.Effect.unbounded_latency_overwrites`);
* statement-snapshot isolation re-validates a compare-and-swap, a unique key,
  and a row lock, and nothing else (`Hub.Sql.Isolation`).

## Limits

* Vectors, not proof, connect the model to the implementation, and only on
  the inputs they list.
* There is no single state machine over every module. Modules are joined
  where a property spans them; elsewhere they are separate machines with
  separately proved properties.
* Exits are reachability: a run to the terminal state exists from every
  reachable state. Nothing here promises a schedule.
* Hashes, signatures, and message authentication are parameters. The model
  proves what follows when they bind, not that they do.
* Performance and cost are not modelled.

## Conformance vectors

`hub-model COMMAND INPUT` prints the model's answer to one JSON input,
computed by the definitions the theorems are about. `vectors/COMMAND/` holds
checked-in pairs `NAME.input.json` and `NAME.expected.json`. To add one, write
the input, generate the expected file with `hub-model`, and review it before
committing: an answer that surprises is a defect in the model or the adapter.

## Building and checking

`nix-build -A checks.formal.hub` builds the library with warnings as errors,
runs the axiom audit, replays every vector, and compares `Hub.Programs` with
the files under `Hub/` and the directories under `vectors/`.

Change a definition and its theorems in the same commit as the design change
they describe. A new platform fact becomes a definition or a hypothesis,
never an axiom, and gets a row in the assumptions table. A new module or
command is added to `Hub.Programs`.
-/
