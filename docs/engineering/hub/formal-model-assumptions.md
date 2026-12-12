# Formal model: platform assumptions

The [Hub formal model](formal-model.md) takes these platform facts as given.
Each is a definition, a field of a `Timing` structure with a `Valid`
predicate, or a named hypothesis of the theorems that use it. None is an
axiom: `HubAudit` fails the build when any `Hub` declaration depends on
anything beyond Lean's standard three, keeping every assumption visible.

## SQL transactions

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| A transaction is all-or-nothing: an SQL error or a returned error rolls back every earlier statement, and constraint failures abort on every engine (SQLite, PostgreSQL, and `HubDb` Durable Objects). | `Hub.Sql.Batch.run` and `commit`. | Backend checked-batch tests across SQLite, PostgreSQL, and `HubDb`. |
| Under PostgreSQL `READ COMMITTED`, a statement's predicate on the row it updates is re-evaluated against the newest committed version while that row is locked; subqueries over unwrittten rows read from the statement snapshot. | `Txn.backed` vs. `Txn.observed` in `Hub.Sql.Isolation`. | PostgreSQL concurrency tests for CAS and write-skew schedules (`Hub.Sql.WriteSkew`). |
| A unique constraint is enforced against concurrent uncommitted inserts, and row locks are exclusive and released on commit, rollback, or disconnect. | `blocked` and `Event.abort` in `Hub.Sql.Isolation`; `Hub.Sql.Locks`. | Two-connection PostgreSQL lock and disconnect tests. |
| SQLite `BEGIN IMMEDIATE` and a Durable Object storage transaction execute one transaction at a time. | `Mode.serializable` in `Hub.Sql.Isolation`. | Engine documentation and concurrency tests. |
| The deadlock detector rolls back only a transaction on a cycle of waits, and uncommitted writes are invisible to other transactions. | `victim` and `rollback` in `Hub.Sql.Locks`; `Hub.Sql.LockOrder.ordered_no_cycle`. | Opposite-order deadlock test on PostgreSQL (`40P01`). |

## Object store and effects

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| A provider issues a fresh upload version for every PUT, preserves writer metadata, and provides read-after-write HEAD. | `Hub.Store.apply`, `Placement.Fresh`. | Provider tests per storage binding. |
| A conditional delete removes the object only if it is still the named upload incarnation. | Provider classes in `Hub.Store`. | Capability probe with negative version test against each provider. |
| Listing lag is bounded. | `Hub.Store.Listing`. | Provider documentation and write-then-list tests. |
| A provider request dispatched at guard time `t` takes effect by `t + providerTimeout + continuation` or never. | `Event.land` and `Timing.Valid` in `Hub.Effect.Guard`; inherited by `Hub.Upload` and `Hub.Publish.PointerEffect`. | Provider-enforced signed-request expiries and bounded executor pause. |
| Every writer of a managed key goes through that key's guard, and a guard's storage write is atomic. | `Hub.Effect.Guard`, `Hub.Effect.Invariant`, `Hub.Effect.System`. | Code review of all writers and Durable Object atomicity tests. |

## Clocks, leases, epochs, and jobs

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| Two replicas' readings of one instant differ by at most the deployment skew bound. | `Hub.Clock.Agree` (`Hub.Clock`, `Hub.Lease.Invariant`, `Hub.Lease.Acting`, `Hub.Lease.Timed`, `Hub.Job.Timed`, `Hub.Control.Webhook`, `Hub.Iam.Artifacts`). | Clock synchronization monitoring on every host. |
| An effect outside the database has a deadline on the holder's own clock. | `Hub.Clock.effect_lands_live`, `Hub.Lease.Acting.no_takeover_while_effect_lands`, `Hub.Control.Webhook.Posting.postTimeout`. | Client-side request timeouts tested against stalled peers. |
| A quiet mutation class that skips an epoch bump cannot invalidate a collector plan. | `Hub.Epoch.Sound` (`Hub.Epoch.Sweep.quiet_sound`, `Hub.Oci.Writers.quiet_harmless`). | Proof per quiet writer class. |
| Prerequisite edges between jobs are foreign keys, and fair runs keep polling/claiming/resolving enabled work. | `Hub.Job.Protocol`, `Hub.Fair.WeaklyFair` (`Hub.Lease.Timed`, `Hub.Job.Timed`, `Hub.Job.Scheduled`). | Schema review and supervisor/timer liveness monitoring. |
| Lease tokens never repeat on one lease. | `Hub.Lease.Protocol` (`counted_fresh` in `Hub.Lease.Invariant`). | Monotonic generation numbers as lease tokens. |

## Authorization and identity

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| Secrets are unguessable, token identifiers are never reissued, and bearer signatures are verified before the gate runs. | `Hub.Iam.Gate`, `Hub.Iam.Artifacts`, `Hub.Iam.Credentials`. | Review of identifier generation and JWT/HMAC signature verification. |
| The request gate decides from one consistent database snapshot. | `Hub.Iam.Gate.gate`. | Single-statement or snapshot-transaction gate queries tested under concurrent revocation. |
| Deleting a principal removes its memberships in the same transaction so every remaining owner row names a live user. | `Hub.Iam.Owners`, `Hub.Iam.Gate`. | Foreign-key cascades and principal deletion tests. |
| A replica's clock does not run backwards between nonce pruning readings. | `Hub.Iam.Artifacts.Nonce.Event.tick`. | Monotonic clock source for elapsed-time checks. |

## Retention and delivery kernels

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| Inventory, presence records, placement observations, and publication head are read in one consistent snapshot. | `Hub.Delivery.Placement.answer`. | Single read transaction per delivery decision. |
| One endpoint has no two routes with the same base path, and route/visibility updates CAS the surface version. | `Hub.Delivery.Route`, `Hub.Delivery.Access`. | Unique constraint on `(endpoint, base)` and versioned CAS updates. |
| Representation metadata handed to HTTP evaluation was verified at publication, and immutable representations carry strong ETags. | `Hub.Delivery.Http`, `Hub.Delivery.EntityTag`. | Publication verification and schema checks. |
| Release tags are unique among verified releases of a registry, channel names are unique, and bucket digests use SHA-256. | `Hub.Retention.Stability`, `Hub.Retention.Selector`, `Hub.Delivery.Route`. | Unique constraints and `route-match` / `retention-*` vector suites. |
| Endpoint hosts are converted to ASCII (IDNA) at the API boundary before origin parsing. | `Hub.Delivery.Endpoint`. | `endpoint-origin` conformance vectors. |

## Lifecycle

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| Migration locks are session-scoped, released scripts are immutable and replay-safe, and every script obeys the two-phase rule. | `Hub.Lifecycle.Schema`, `Hub.Lifecycle.SchemaInvariant`. | Killed-session tests, script replay tests, and `minimum_serving_generation` checks. |
| Sealing-key fingerprints do not collide, retired fingerprints are never reused, and sealing writes lock the rotation row. | `Hub.Lifecycle.Seal`, `Hub.Lifecycle.SealInvariant`. | Keyring verification tests (`aos-hub-model` and `aos-hub-native`). |
| Deployment incarnation and per-key guards live outside SQL, are never restored backwards, and fence stale writes during reconciliation. | `Hub.Lifecycle.Restore`, `Hub.Lifecycle.RestoreInvariant`, `Hub.Lifecycle.Reconcile`, `Hub.Lifecycle.ReconcileInvariant`, `Hub.Lifecycle.Floor`, `Hub.Lifecycle.Backup`. | Restore drills verifying post-restore quarantine and incarnation fencing (`restore_fencing.rs`). |
| Releases are totally ordered and numbered for version-skew checks. | `Hub.Lifecycle.Versions`. | Release numbering policy and version compatibility tests. |

## Binary cache, OCI, direct upload, and publication

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| Cache delete requests land only while their receipt is open; the Hub is the sole bucket writer and every upload gets a fresh version compared on conditional delete. | `Hub.Cache.Objects`, `Hub.Cache.Protocol`, `Hub.Cache.Safety`. | Provider conditional-delete tests and bucket policy review. |
| OCI canonical object digests are verified by the writer; late deletes are handled unconditionally without removing reachable objects. | `Hub.Oci.Catalog`, `Hub.Oci.Gc`, `Hub.Oci.Safety`, `Hub.Oci.Upload`. | Digest verification on canonical writes and OCI GC integration tests. |
| Direct-upload part requests against completed/aborted staging have no effect (or respect signed expiry bounds), and promotion tokens are unforgeable. | `Hub.Upload.Session`, `Hub.Upload.Staging`, `Hub.Upload.Complete`, `Hub.Upload.Safety`, `Hub.Upload.Reaper`. | Direct-upload lifecycle, quota, and reaper tests. |
| Publication stores enforce monotonic write-authority floors, pointer writes go through the per-key guard, and registry indexes verify signatures from the bytes read. | `Hub.Publish.Authority`, `Hub.Publish.Publication`, `Hub.Publish.PointerEffect`, `Hub.Publish.Index`, `Hub.Publish.Channel`. | Publication and indexer integration tests. |

## Control plane and runtime

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| SHA-256 and HMAC-SHA-256 are collision-free and unforgeable; canonical field encodings are injective. | `Hub.Control.Canonical`, `Hub.Control.PlanInvariant`, `Hub.Control.Webhook`, `Hub.Runtime.Ingress`, `Hub.Runtime.WorkPlan`, `Hub.Runtime.Egress`, `Hub.Runtime.KeyRotation`. | `webhook`, `ingress`, `work-plan`, and `key-rotation` Rust conformance suites. |
| Webhook identifiers are never reused, and plan retention exceeds the client retry window. | `Hub.Control.Webhook`, `Hub.Control.Plan`. | Identifier generation and plan retention configuration review. |
| Public edge caches only store responses stamped public by the origin for the active generation, and edge nonces are freshly generated per request. | `Hub.Runtime.EdgeCache`, `Hub.Runtime.EdgePurge`, `Hub.Runtime.Ingress`. | Origin cache-header tests and Worker ingress tests. |
| Dual-key HMAC rotation stages keys before cutover, and Worker capability replies authentically report `deployment_id`, protocol version, and `console_asset_version`. | `Hub.Runtime.KeyRotation`, `Hub.Runtime.RollingDeploy`. | `key-rotation` and `rolling-deploy` conformance suites. |

## Specification constants

Constants chosen for the specification that deployments should validate against
production SLOs:

| Constant | Value | Where |
| --- | --- | --- |
| Cross-replica clock skew bound | 5 s | `Hub.Clock.Skew.standard` |
| Provider timeout, continuation bound, settlement wait, receipt wait | 300 s, 300 s, 900 s, 900 s | `Hub.Effect.Timing.standard` |
| Lease stop-early margin and controller heartbeat | 30 s, 60 s | `Hub.Lease.Timing.controller` |
| Webhook job max claims and retention | 18, 7 days | `Hub.Job.Timing.webhook` |
| Identity pruning and nonce margin | 30 s | `Hub.Iam.Timing.standard` |
| Schema re-check interval | 30 s | `Hub.Lifecycle.Schema.Timing.standard` |
| Cache orphan grace and refresh lease | 7 days, 900 s | `Hub.Cache.Timing.standard` |
| OCI completion-claim heartbeat | 60 s | `Hub.Oci.Upload.Timing.standard` |
| Upload promotion permission lifetime and cleanup retry delay | 30 s, 3600 s | `Hub.Upload.Session.Timing.standard` |
| Publication preparing deadline | 24 hours | `Hub.Publish.Publication.Timing.standard` |
| Webhook posting margin, batch size, assumed skew | 10 s, 1, 5 s | `Hub.Control.Webhook.Posting.standard` |
| Plan retention and client retry window | 7 days, 1 day | `Hub.Control.Plan.Timing.standard` |
| Operation max claims and retention | 18, 7 days | `Hub.Control.Operation.Timing.operation` |
| Ingress and egress nonce skew margin | 5 s, 5 s | `Hub.Runtime.Ingress`, `Hub.Runtime.Egress` |
| Storage-work read attempts and per-process concurrency | 3, 4 | `Hub.Runtime.WorkPlan.Policy.standard` |
