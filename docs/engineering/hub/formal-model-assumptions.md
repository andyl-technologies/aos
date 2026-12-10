# Formal model: platform assumptions

The [Hub formal model](formal-model.md) takes these platform facts as given.
Each is a definition, a field of a `Timing` structure with a `Valid`
predicate, or a named hypothesis of the theorems that use it. None is an
axiom: the axiom audit fails the build when a declaration depends on anything
beyond Lean's standard three, so every assumption stays visible in a
theorem's statement.

An implementation must confirm each fact with a test against the real
system. The third column proposes how; the model fixes the first two. A
fact that concerns several areas is listed once, under the area that states
it.

## SQL transactions

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| A transaction is all-or-nothing: an SQL error or a returned error rolls back every earlier statement. A statement whose `WHERE` matches nothing changes nothing and is not an error. A constraint failure aborts the transaction on every engine, a Durable Object included. | `Hub.Sql.Batch.run` and `commit`; `Hub.Sql.Rows`; `Hub.Sql.RowSet`. | Backend tests on SQLite, PostgreSQL, MySQL, and the Durable Object that replay the `sql-batch` and `sql-set-batch` vectors. |
| Under statement-snapshot isolation, a statement's predicate on the row it updates is re-evaluated against the newest committed version while that row is locked; subqueries over rows it does not write are read from the snapshot and not re-evaluated. | `Txn.backed` is evaluated at commit and `Txn.observed` at begin in `Hub.Sql.Isolation`. | A PostgreSQL READ COMMITTED test with two connections replaying the `sql-isolation` schedules, the write-skew schedule included. |
| A unique constraint is enforced against concurrent uncommitted inserts. Two transactions that lock one row never overlap, and a lock is released on commit, rollback, or a dropped connection. | `blocked` and `Event.abort` in `Hub.Sql.Isolation`; `uniqueKey_at_most_one`, `step_abort_releases`. | The same two-connection test, with a killed connection. |
| SQLite `BEGIN IMMEDIATE` and a Durable Object storage transaction run one transaction at a time. | `Mode.serializable` in `Hub.Sql.Isolation`; `Engine.serial` in `Hub.Sql.Repeatable`. | Engine documentation and a concurrency test per engine. |
| A row lock is exclusive, is taken by the statement that names the row, and is held until the transaction ends; a statement that needs a held row waits, and neither fails nor reads the row. | `step` for `advance` and `held` in `Hub.Sql.Locks`. | A two-connection test per concurrent engine replaying the `sql-locks` vectors. |
| The deadlock detector rolls back only a transaction on a cycle of waits, and the victim has written nothing visible. A statement's writes before commit are on rows its transaction holds and are invisible to other transactions. | `victim` and `rollback` in `Hub.Sql.Locks`; writes are applied at commit there. | The `sql-locks/opposite-orders-deadlock` and `deadlock-victim-*` schedules against PostgreSQL (`40P01`) and MySQL (1213). |
| Under MySQL REPEATABLE READ a predicate on the row a statement writes, and a unique-key check, see the newest committed row. | `step` for `commit` in `Hub.Sql.Repeatable` evaluates `backed` on the current database. | A two-connection MySQL test replaying `sql-repeatable/cas-race-same-version-one-commits` and `unique-key-race-one-commits`. |
| A locking read (`FOR UPDATE`, `FOR SHARE`, and InnoDB's reads on behalf of `INSERT ... SELECT` and of subqueries in `UPDATE` and `DELETE`) sees the newest committed rows and waits for a conflicting lock. | `source` with `locking i = true` in `Hub.Sql.Repeatable`; the `lockingRead` field of `Portable`. | Engine documentation for the deployed version, and the `sql-repeatable/lock-first-*` schedules on MySQL. |
| A transaction's snapshot is taken no earlier than its first plain read or `START TRANSACTION WITH CONSISTENT SNAPSHOT`, and is never refreshed. | `Event.open` and `RConc.views` in `Hub.Sql.Repeatable`. | The same MySQL test, with the stale-snapshot schedule. |
| A set-valued statement's row filters are evaluated on the newest committed rows, which it locks. | `SetStatement.exec` in `Hub.Sql.RowSet`. | Backend tests replaying the `sql-set-batch` vectors, with a concurrent writer on PostgreSQL and MySQL. |

## Object store and effects

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| A provider issues a fresh upload version for every PUT, returns writer metadata unchanged, and HEAD is read-after-write. | `Hub.Store.apply`, `Placement.Fresh`. | Provider conformance tests per binding. |
| A conditional delete removes the object only if it is still the upload named. | The provider classes of `Hub.Store`; `deleteMode` in `Hub.Oci.Action`. | The capability probe with its negative case, run against each provider. |
| Listing lag is bounded. | The `lag` parameter of `Hub.Store.Listing`. | Provider documentation and a write-then-list test. |
| A request dispatched at guard time `t` takes effect by `t + providerTimeout + continuation` or never. This is the only assumption the per-key guard's safety uses. | The guard of `Event.land` and `Timing.Valid` in `Hub.Effect.Guard`; inherited by `Hub.Upload`, `Hub.Runtime.Mutation`, `pointer_guard_invariant` (`Hub.Publish.PointerEffect`), `mirror_guard_invariant` (`Hub.Publish.MirrorEffect`), and `key_fence_ends` (`Hub.Authority.Exits`). `unbounded_latency_overwrites` shows no wait is sound without it. | Per provider: a request expiry enforced provider-side (for example a signed-request expiry) and a qualified bound on executor pause. A provider that cannot be qualified stays unsettleable. |
| Every writer of a key goes through that key's one guard, and a guard's storage write is atomic. | Only guard-dispatched flights change `State.object` in `Hub.Effect`; each event is one step. | Review of every writer of managed keys, and a Durable Object test that a guard write is atomic with its dispatch mark. |
| The guard's clock measures elapsed time; it is never compared with another actor's clock. | Every time in `Hub.Effect.State` is read from `State.now`, and `advance` only adds; `run_now_monotone` in `Hub.Effect.Fair`. | A monotonic time source for the guard's storage turn, tested across restarts. |
| A caller's request sent at guard time `t` is delivered while the guard's clock reads at most `t + callLatency`, or never, and the receipt wait is longer than that bound. | `Transit.Timing.callLatency` and the guard of `Transit.Event.deliver`; `Timing.Valid.outlasts`; used by `Safe.step`, `Transit.dispatched_once`, and `retired_never_arrives` in `Hub.Effect.Retirement`. `unwaited_retire_repeats` shows the wait is necessary. | A deadline on every caller request, checked in front of the guard before the request reaches its storage, tested with a delayed and a duplicated request. |
| A caller whose record of an operation is terminal sends no request for it, and the record does not return to non-terminal except by a database restore. | The guard of `Transit.Event.send`; `StepKept` excludes `restoreSql` (`Hub.Effect.Transit`). In the model without transit: `Allowed (.begin ..)` requires `done id = false` (`Hub.Effect.Guard`). | Review of the caller's state machine: terminal states have no outgoing edge. |
| The guard's recovery loop runs and its clock advances. Liveness only. | The `WeaklyFair` hypotheses of `pending_settles` for `Fair.settle` and `Fair.tick` (`Hub.Effect.Fair`). | An alarm or schedule that re-enters every guard with a pending intent, and monitoring of the oldest pending intent's age. |
| One attempt has one outcome: a posting is a function of the recorded intent. | `posting` and the `oneOutcome` hypothesis of `post_comm` in `Hub.Effect.Accounting`. | The receipt stores the attempt and the amount; a replay returns the stored values. |
| The upstream charge-row write is a compare-and-swap on the row's attempt, or an insert under the operation's unique key. | `Hub.Effect.Accounting.post` is one atomic function. | Backend test with two concurrent appliers of an older and a newer posting. |

## Clocks, leases, epochs, and jobs

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| Two replicas' readings of one instant differ by at most a bound, and the deployment has one such bound. | `Hub.Clock.Agree` as a hypothesis of `liveForAll_not_expired` (`Hub.Clock`), `takeover_open_to_all` (`Hub.Lease.Invariant`), `no_takeover_while_acting` (`Hub.Lease.Acting`), and the window theorems of `Hub.Lease.Timed` and `Hub.Job.Timed`; `post_ends_before_reclaim` (`Hub.Control.Webhook`); the `near` hypothesis of the identity pruning theorems, discharged by `near_of_agree` (`Hub.Iam.Reuse`); `Nonce.Reading` in `Hub.Iam.Artifacts`. | Clock synchronization monitoring on every host that alarms below the bound, and a refusal to serve when the host's offset is unknown. |
| An effect outside the database has a deadline on the holder's own clock. | The `within` hypothesis of `effect_lands_live` (`Hub.Clock`) and `no_takeover_while_effect_lands` (`Hub.Lease.Acting`); `Posting.postTimeout` in `Hub.Control.Webhook`. | A client-side timeout on every such call, tested with a stalled peer. |
| A quiet mutation class, one that skips the epoch bump, cannot invalidate a plan. | `Hub.Epoch.Sound`, proved for each instance (`Sweep.quiet_sound`, `quiet_harmless` in `Hub.Oci.Writers`). | A proof per new quiet writer; there is no test that substitutes for it. |
| Prerequisite edges between jobs are foreign keys. | The guards of `submit` and `prune` in `Hub.Job`. | Schema review. |
| A run is weakly fair for the actions an exit needs: an action is not enabled forever without being taken. | `Hub.Fair.WeaklyFair`, a named hypothesis of every fair-run theorem: `Passes` and `Tries` for `reacquired_eventually` (`Hub.Lease.Timed`); `Passes`, `Claims`, `Resolves` for `finishes_eventually` (`Hub.Job.Timed`); also `Schedules` for `blocked_starts_eventually` and `blocked_finishes_eventually` (`Hub.Job.Scheduled`). | Every replica runs the acquisition attempt, the claim query, and the scheduler's pass on a timer for as long as it runs; alert on a loop that has not run within its period. |
| Time passes at the same rate for every actor; clocks differ only by a fixed offset within the bound. | The timed systems have one clock event, `elapse`, applied to every clock; `step_within` and `run_within` (`Hub.Lease.Timed`, `Hub.Job.Timed`) keep the bound. Drift is folded into the bound. | The synchronization bound covers accumulated drift between corrections. |
| A fresh lease token is always available. | `Supply`, a hypothesis of `reacquired_eventually` (`Hub.Lease.Timed`); proved for numbered tokens by `Supply.numbers`. Removable for safety too: `counted_fresh` (`Hub.Lease.Invariant`). | Use the next generation number as the token. |
| Work under one claim is bounded: a claim is completed, failed, reclaimed after expiry, or lapsed; no worker renews forever without an outcome. | Weak fairness of `Resolves` in `finishes_eventually` (`Hub.Job.Timed`); `beat_keeps` shows a heartbeat is not progress. | A deadline on the work done under one claim, per job kind. |
| Each prerequisite of a blocked job eventually finishes. | Hypothesis `prerequisites` of `blocked_starts_eventually` (`Hub.Job.Scheduled`), discharged per prerequisite by `finishes_eventually` or `blocked_finishes_eventually`. | Follows from the rows above for each prerequisite. |
| The deployment's skew bound is smaller than the margins that rely on it. | `Hub.Clock.Skew.Valid`, proved for the deployed constants by `Skew.standard_valid` and `Skew.standard_valid_placementScan` (`Hub.Clock.Deployment`). | Run the `clock-skew` check on the deployed configuration. |
| Lease tokens are never repeated on one lease. | Guard `unused` in `Hub.Lease.Allowed`; removable with numbered tokens (`counted_fresh`). | Generation number as token, or review of the token source. |
| A collector's plan is valid for the state it read. | The `sys.valid` guard on the plan event of `Hub.Epoch.Protocol` (an environment condition, not a database guard). | Review of each collector's planning query. |
| A receiver deduplicates by request identity. | Assumed by no theorem; `claim_keeps_request`, `heartbeat_keeps_request`, `fail_new_request` (`Hub.Job.Invariant`) state what the Hub sends. | Receiver-side obligation. |

## Authorization and identity

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| Secrets are unguessable and identifiers are never reissued. A nonce and its expiry are both under the request signature. A bearer's signature was verified before the gate runs. | The issue counters of `Hub.Iam.Identity` and `Hub.Iam.Gate`; `Hub.Iam.Identifiers` states the rule, and `reuse_admits_old_bearer` what a unique key alone admits; `Nonce` identifies a request by (nonce, expiry). | Review of identifier generation and of the signed fields. |
| A read-only snapshot is available to the request gate. | `Hub.Iam.Gate.gate` is a function of one state. | One statement, or one snapshot transaction, per gate decision, tested against a concurrent revocation. |
| A joint identity transaction (one step of each machine plus the statements that end dependent rows) commits atomically. | `Joined.apply` is `settle` after `commit` (`Hub.Iam.Joined`); `coupled` (`Hub.Iam.JoinedCoupling`). | One statement batch per identity write, with the cascade selected by owner or credential in the batch; a crash-injection test between the write and each cascade. |
| Deleting a principal deletes its memberships in the same transaction, so a human owner row is a live human owner. | `Owners.Event.deleteUser` and `deleteAccount` remove the rows (`Hub.Iam.Owners`); `Anchored.reach` (`Hub.Iam.IdentityMemberships`) proves it of the identity machine. | A schema or test check that no membership row names a missing principal after any deletion path. |
| The revocation log and the identifier counter live outside the database, the log is append-only, and a database restore rolls back neither. | `Restore.State.log` and `issued`; `restore` replaces `db` only (`Hub.Iam.Restore`). | The log is kept in the authority ledger or an object store with conditional appends; a restore drill that shows the epoch unchanged. |
| A replica reads the revocation epoch on a bounded interval. | Stated in prose in `Hub.Iam.Restore` and as the assumption of `Hub.Lifecycle.Restore`; `accepts` compares `applied` with the log's length. | A bound on the epoch read interval, with a refusal to serve when the read is older. |
| The password hash is a function of salt and password. A verified guess is the password only if the hash is collision-free for a fixed salt. Slowness is a deployment property. | Parameters `hash` and `policy` of `Hub.Iam.Password`; hypothesis `CollisionFree` of `verified_is_password`. | Argon2id with reviewed parameters; nothing to test for the state theorems. |
| A magic link reaches only the owner of the mailbox. | `recover` is always allowed (`recover_always_allowed`, `lockout_never_permanent` in `Hub.Iam.Password`; `owner_can_always_recover` in `Hub.Iam.Signup`). | Operational: mail delivery to the verified address only. |
| A claims codec decodes each version's own encoding, and the version field is under the signature. | `Codec.Valid` as a hypothesis of `read_minted_exact` (`Hub.Iam.Claims`). | A round-trip test per released version; a test that a JWT with an altered version fails signature verification. |
| A replica's clock does not run backwards between the readings it supplies. | `Claims.Replica.clock` with guards requiring each reading to be at least the last (`Hub.Iam.Claims`); `Nonce.Event.tick` adds a natural number (`Hub.Iam.Artifacts`). | A monotonic clock source for these comparisons. |
| A WebAuthn challenge is what the authenticator signs, and the signature and the reported counter were verified before the transaction. | `Passkey.Event.assert` carries the reported counter; `Joined.passkeyRule` ties it to the challenge row (`Hub.Iam.Joined`, `Hub.Iam.JoinedPasskeys`). | Review of the WebAuthn verification path. |
| A legitimate client presents its refresh credential again within a bounded time of a theft. | Hypothesis `detected` of `theft_window` (`Hub.Iam.Reuse`). Client behavior; not provable. | The client refreshes when its bearer expires, so the bound is one access-JWT lifetime. |
| Users and service accounts are distinguished, and only a user counts as an owner. | `Owners.Member.human`; `Identity.State.human`; `owners_agree` (`Hub.Iam.JoinedOwners`) proves the two classings equal. | A check that the owner-count predicate filters on principal kind. |

## Retention and delivery kernels

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| The inventory row, presence records, placement observations, and publication head are read in one consistent snapshot. | Inputs of `Hub.Delivery.Placement.answer`. | One read transaction per delivery decision. |
| The production Unicode normalizer is idempotent, introduces no character that matters to routing, and keeps scalar values scalar. | `Normalizer.Valid` in `Hub.Delivery.Normalize`, a hypothesis of the theorems of `Hub.Delivery.Target`; only the identity and Latin-1 instances are executable. | Property tests of the NFC implementation against the three conditions, plus the `target-decode` vectors. |
| One endpoint has no two routes with the same base path. | Hypothesis `Route.Distinct` of `select_unique`, `select_perm`, `matchRoute_none` in `Hub.Delivery.Route`; `matchRoute` refuses otherwise. | A unique key on (endpoint, base). |
| Each configuration transaction on a surface compares-and-swaps and bumps the surface row's version. | Each event of `Hub.Delivery.Access` is atomic; counterexample `Stale.stale_enable_breaks`. | One version column written by every route and visibility transaction, tested with a concurrent enable and narrowing. |
| An ingress assertion is set only by a verified trusted-ingress assertion for this route, and a principal marked authorized was authorized by IAM. | Fields of `Caller` in `Hub.Delivery.Access`. | Review of where the two fields are set. |
| Placement ids are unique within a surface. | `find` in `Hub.Delivery.Placement`; hypothesis of `plan_complete` and `no_failure_while_untried` in `Hub.Delivery.Failover`. | Primary key. |
| The representation metadata handed to the evaluator was verified at publication, and an immutable representation has a strong entity tag. | `Representation` and `Representation.valid` in `Hub.Delivery.Http`. | Publication verification; a schema check. |
| Release tags are unique among verified releases of a registry, and channel names are unique. | `SameContent` in `Hub.Retention.Stability`; counterexample `duplicate_tag_unstable`. | A unique constraint. |
| A release id is below 2^64, and every release offered to `recent_releases` has a tag time. | `Hub.Retention.Selector` header; ids are natural numbers. | Column types. |
| The selector digest function does not collide on the two canonical texts compared. | Hypothesis `noCollision` of `same_digest_same_selection` in `Hub.Retention.DocumentInjective`. | SHA-256. |
| A stored requirement is the requirement parser's output. | `Formed` in `Hub.Retention.DocumentInjective`; counterexample `unformed_requirements_collide`. | Parse on every write path. |
| The bucket digest is SHA-256 of the domain-separated partition key, with bytes below 256. | `bucket` and hypothesis of `bucket_lt` in `Hub.Delivery.Route`. | The `route-match` partition vectors. |
| An endpoint host is ASCII when it reaches the origin parser (IDNA conversion happens before). | `parse` in `Hub.Delivery.Endpoint`. | Convert at the API boundary; refuse non-ASCII. |
| A storage origin enforces the signed method, object, credential revision, expiry, and, for a confined grant, the boundary revision; its clock is at most a stated skew behind the Hub's. | `Grant.authorizes` and the `behind` hypothesis of `use_within_ttl_and_skew` in `Hub.Delivery.Redirect`. | Provider conformance tests of presigned URLs; clock monitoring. |
| An outbound connection is made to an address of the admitted DNS answer. | `admitAnswers` in `Hub.Delivery.Outbound`. | Connect to the resolved address that was checked, not a second resolution. |
| A placement's strong entity tag identifies its bytes, and the release signature covers the image roots. | `Hub.Delivery.Image` (`served_signed`). | Provider conformance; signature format review. |

## Lifecycle

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| The migration lock is session-scoped. A released migration script never changes. Every migration statement is replay-safe. | `Hub.Lifecycle.Schema.apply` on a crash; one shared `Catalogue`; `apply` on a statement. | A killed-session test per engine; a check that released scripts are byte-identical; each script run twice in its test. |
| Key fingerprints derived from key material do not collide, and a retired fingerprint is never announced again. | Keys are fingerprints in `Hub.Lifecycle.Seal`. | The fingerprint function's width; a retired list checked on announce. |
| The deployment authority and the per-key guards are durable, outside SQL, never restored backwards, and compare the incarnation in the same conditional write as the effect. | `Hub.Lifecycle.Restore.Authority` (and the authority of `Hub.Lifecycle.Reconcile`). | A restore drill in which the old deployment's writes are refused. |
| While a restored deployment is reconciling, nothing else writes the store. | `reconcile` reads the store atomically (`Hub.Lifecycle.Restore`, `Hub.Lifecycle.Reconcile`). | Follows from the fence; confirmed by the same drill. |
| Every script obeys the two-phase rule, and a transaction can lock and compare the single schema row at commit. | The `start` guard and the `commit` guard of `Hub.Lifecycle.Schema.Allowed`; `Catalogue.Valid` is a hypothesis only of the exits. | A per-script check of its declared `needs`; a test that a commit under a raised minimum is refused. |
| A replica has a monotonic clock for the re-check interval. | `Hub.Lifecycle.Schema.Timing`. | Use of a monotonic clock source. |
| Every writer of a sealed value, `join`, and `ack` lock the rotation row, and `verify` compares it. | The atomic `seal`, `join`, `ack`, `verify` events of `Hub.Lifecycle.Seal`. | Review of each sealing write path; a concurrent write-and-verify test. |
| Fresh credential identifiers are never ones already revoked; a credential's expiry is fixed at issue; publication checks the object exists. | `issue` and `publish` guards of `Hub.Lifecycle.Restore.Allowed`; `Credential` in `Hub.Lifecycle.Prune`. | Identifier width; schema review. |
| Releases are totally ordered and numbered, and a registry guard row serializes join and issue. | `Releases` and `Allowed` in `Hub.Lifecycle.Versions`. | Release numbering policy; the join and the issue write the same guard row. |
| A reserved ceiling, or the deployment incarnation, is durable outside SQL and never restored backwards, and the value passed as a floor is at least every value issued. | `ceiling` in `Hub.Lifecycle.Floor`; the floor guards of the `restore` steps of `Hub.Lifecycle.RestoreLease`, `Hub.Lifecycle.RestoreEpoch`, and the incarnation guard of `Hub.Lifecycle.RestoreJob`; `ceiling_is_floor`. | A restore drill from an old backup in which an earlier lease holder, collector, and worker are each refused. |
| Deletion job identities are not reused across incarnations. | The `plan` guard of `Hub.Lifecycle.Reconcile.Allowed`. | Job identifiers carry the minting incarnation. |
| Clocks of replicas and the registry differ by at most the skew bound. | `near` on every timed step of `Hub.Lifecycle.Registration`; `Timing.Valid`. | The deployment's clock discipline, as for the other skew rows. |
| A manifest signature that verifies was made by the holder of the named key, and digests do not collide. | `verify` in `Hub.Lifecycle.Backup` takes them as inputs. | The signature scheme and digest function chosen. |
| The retention catalogue is one record outside the database, written by compare-and-swap. | The atomic steps of `Catalogue` in `Hub.Lifecycle.Backup`. | Review of the catalogue's store and its conditional write. |
| A schema statement's effect can be tested for, and the test and the statement run in the session holding the migration lock; `CREATE TABLE IF NOT EXISTS` for the ledger table is replay-safe. | `execute`, `record`, and `createLedger` of `Hub.Lifecycle.Ledger`. | Each statement ships with its probe; a crash-injection test between execute and record per engine. |

## Storage authority

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| A clock reading is within its stated uncertainty of the true instant, and never behind the actor's durable clock floor. | `Reading.Qualified` and `Reading.admissible` in `Hub.Authority.Timing`. | Clock qualification of the issuer and of every guard executor. |
| A guard calls the provider at most `dispatchPause` after its lease expiry check. | The guard of `Hub.Authority.Revocation.Event.dispatch`. | No await between the check and the call, and a qualified bound on runtime pause. |
| The ledger and the issuer journal are never restored backwards, process one request at a time, and write atomically; the issuer's adapter replaces the journal only if it equals the expected one, durably, before a token is returned. | Only the database has a restore event (`Event.restore` in `Hub.Authority.Reconcile` and `Hub.Authority.Control`); `Issuer.guards`; the `command` then `release` order of `Hub.Authority.Revocation`. | They live outside the SQL database and its backups; a test that a stale `expected` is refused. |
| A ledger receipt is a signed fact: once the ledger recorded a mark, a holder of the receipt can show it, also after the ledger pruned it. | `Control.State.recorded` in `Hub.Authority.Control` (bookkeeping that only grows: `recorded_grows` in `Hub.Authority.System`); the issuer's guard under `Rules.ordered` reads it. | The issuer verifies the ledger's signature on the receipt carried by each control request; a test that an unsigned or altered mark is refused. |
| A watermark answer is bound to the nonce of the read that asked for it, and a reconciler's nonces do not survive its crash. | `Event.probe`, `Event.answer`, and `Event.reconcilerCrash` in `Hub.Authority.Control`; `consumed_watermark_refused`, `crash_voids_watermarks`. | The nonce is under the ledger's signature on the answer and is held only in the reconciler's memory; a replayed answer is refused in a test. |
| After an unclean stop, a recovery reading is qualified by an independent reviewer. | The guard of `recover` in `Hub.Authority.Continuation` requires a qualified reading. | A reviewed recovery plan and receipt with an independent clock observation. |
| A guard's floor for a key is durable for as long as the guard exists. | `Rules.durableFloor` in `Hub.Authority.System`; the `forget` event of `Hub.Authority.KeyGuard` is allowed only without it. | The floor is written in the guard's durable storage before any provider call; a restart test. |
| Whether a namespace (bucket or prefix) was used before is known when an issuer attaches. | The `used` argument of `attach` in `Hub.Authority.Continuation` and of `Issuer.install`. | An implementation needs a durable used flag per bucket or prefix in the ledger's reservations. |
| Leases are authentic, and canonical digests do not collide. | A guard checks only a lease the issuer returned (`Hub.Authority.Revocation`); decisions are compared as values (`Decision` in `Hub.Authority.Admission`). Ledger requests are deliberately not assumed authentic in `Hub.Authority.Reconcile`. | Signature verification against the issuer's published keys; a collision-resistant hash. |

## Binary cache

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| A cache delete request can land only while its receipt is open; after the signed delete capability's maximum age (900 s) plus the skew bound it cannot land. An upload can arrive only under an active ticket. | `close` in `Hub.Cache.Protocol` has no clock guard; `capability_dead_before_recovery` in `Hub.Cache.Objects`. | The closer waits the capability's maximum age plus the skew bound on its own clock; a provider test that an expired presigned request is refused. |
| The Hub is the only writer of a cache bucket, and a recorded provider answer is one the placement could give at that moment. | The store changes only by `upload` and `land` in `Hub.Cache.Protocol`; `store_frame` in `Hub.Cache.ReplicateInvariant`. | Bucket policy review. |
| An operator's write-off of a leaked cache location is made against an observation that the location is empty, taken inside the write-off's own fence: no active ticket on the key and no unfinished job for the location. | `writeOff` in `Hub.Cache.Protocol` is refused unless the store is empty at that location; `write_off_needs_leak` in `Hub.Cache.Accounting`. | The write-off path issues a HEAD against the placement in the transaction that holds that fence; a test that a location still holding bytes is refused. |
| The object store gives every upload a fresh version and compares it on a conditional delete. | `Identity`, `condDelete` in `Hub.Cache.Objects`; without it `etag_only_deletes_fresh_upload` (`Hub.Cache.Counterexample`). | A provider test that a delete conditional on a superseded version is refused; no backend falls back to tag and size. |
| A deployment's placements are a finite list fixed for the life of a cache. | The class `Placements` in `Hub.Cache.Objects`; adding or removing a placement is not a step. | Placement changes of a live cache go through a separate procedure, not modelled here. |
| A server-side copy gives the destination a fresh upload version and the source's tag; content is identified by tag and size. | `transfer` in `Hub.Cache.Replicate` is the pipeline's upload; `transferred_is_source` (`Hub.Cache.ReplicateInvariant`) concludes equal tag and size, not equal bytes. | A provider test of the copy operation's version and ETag behavior. |
| No client holds a capability to write under a copy's ticket. | A plain upload under a ticket with a copy row is refused in `Hub.Cache.Replicate`. | The copy path issues no presigned URL for its ticket. |
| A dispatched multipart create or complete request lands at most once and never after its signature expiry on the provider's clock; the Hub never re-sends either under another signature. | `createClose` / `completeClose` in `Hub.Cache.Multipart` are refused until the closer's reading is the expiry plus the skew bound. | A provider test that an expired signed create and complete are refused. Unconfirmed for the deployed providers. |
| The provider's listing of multipart sessions under a key is strongly consistent. | `abortConfirm`, `completed`, `leakSettle` in `Hub.Cache.Multipart` read "no session". | A provider conformance test. Unconfirmed for the deployed providers. |
| The provider stores a part only with the digest its URL was signed for, completes only with the exact part list named, and completion is atomic (object appears, session disappears). | `bindDigest` and `sessionRule` in `Hub.Cache.Multipart`; without them `unbound_digest_completes` and `unconsumed_completion_writes_twice` (`Hub.Cache.MultipartCounterexample`). | Provider tests of a part with a wrong digest and of a repeated completion. |
| The provider eventually accepts an abort of a multipart session. | The abort path of `upload_can_settle` (`Hub.Cache.MultipartLiveness`); `giveUp` is the path when it does not. | Monitoring of part-leak records that stay open. |

## OCI registry

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| A delete request, once recorded, may arrive at any later time, any number of times; no bound is assumed. | Recorded requests are never removed in `Hub.Oci.Catalog`; the provider delete is always allowed in `Hub.Oci.Gc`; `delete_spares_kept` (`Hub.Oci.Safety`), `delete_keeps_listing` (`Hub.Oci.Purge`). | Nothing to confirm: the model assumes the worst. A test that a late conditional delete spares a re-pushed object. |
| A write of a canonical object may land late and never removes an object; in the composite it lands only if it was sent, in the order sent, or is dropped at its deadline. | `latePut` in `Hub.Oci.Gc` (unconditional); the flight queue of `Hub.Oci.Wire` (`landed_from_flight`, `flight_can_drain`). No safety theorem depends on the order; the deletion and inventory exits use the deadline. | A provider request deadline enforced by the client, and a test that no request takes effect after it. |
| A request to the object store cannot take effect after its deadline. | The timeout step of `Hub.Oci.Upload` and the settle step of `Hub.Oci.Purge` only; no safety theorem of `Hub.Oci.Gc` uses it. | The same deadline test, per provider. |
| A fresh random lease token never repeats. | The token counter of `Hub.Oci.Inventory`; `superseded_refused`; counterexample `derived_token_seals_incomplete`. | Tokens drawn from a cryptographic generator per acquisition; a test that two acquisitions differ. |
| The digest of a canonical object is verified by its writer, so two writes of one digest store the same bytes. | Stated in `Hub.Oci.Upload` and `Hub.Oci.Gc`; not a hypothesis of any theorem (the model has digests, not bytes). | Digest verification on every canonical write. |
| A transaction that writes rows of two mechanisms commits them together. | `Acts` in `Hub.Oci.Join` and `Step` in `Hub.Oci.Registry`: the catalog insert with the ledger commit, and finalize with the uncharge. | One database batch per such transaction; a crash test between the two statements. |
| The database can select, inside the fence transaction, the registry's collection runs still planned and its unfinished repair plans. | `quiesced` in `Hub.Oci.Run`; `Reached.indexed` (`Hub.Oci.RunQuiet`). | The fence statement reads both tables under the row it writes. |
| A planner lists a manifest before what it names, and a worker takes actions in plan order. | A field of `Orderly` (`Hub.Oci.Confirm`); a hypothesis of `Reached.run_can_confirm` only, not of any safety theorem or of the give-up exit. | A planner test for the order. |
| A client finishing a manifest has pushed its children, and they are still catalogued on the session's placement. | A hypothesis of `finish_accepted`, necessary by `finish_requires` (`Hub.Oci.RunFinish`). | The finish returns the missing-child refusal otherwise. |

## Direct upload

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| A part request against a completed or aborted multipart upload has no effect; or, at a provider not qualified for that, a part request cannot land after its capability's expiry plus `partTimeout` plus the skew bound on the provider's clock, and the journal's clock is not ahead of the provider's. | `Setup.Safe` in `Hub.Upload.Lifecycle` (`qualified` or `waits`; refusal `clockAhead`), `Setup.Valid.safe` in `Hub.Upload.Whole`; `stage.isOpen` in `Hub.Upload.Complete`; the `qualified` flag in `Hub.Upload.Staging`. | Provider qualification recording that late parts are refused after Complete and after Abort; otherwise the journal waits. `unqualified_corrupts`, `unqualified_part_resurrects`, and `unqualified_part_corrupts` show what fails without either. |
| The promotion token's signature scheme is unforgeable: a token verifies only if the permit or reissue transaction signed it. | `Setup.unforgeable` in `Hub.Upload.Token`; `Setup.Valid.unforgeable` in `Hub.Upload.Whole`. | Not testable; the choice of scheme. `forgeable_promotes_unpermitted` and `forgeable_promotes_unsigned` show what fails without it. |
| The guard's storage for a final key (the `Hub.Effect` state, the reservation, the closure records, the recorded tokens) and the upload journal are not restored with the database. A restore returns the tables, the slot count included, and the callers' terminal marks. Closure records and journal tombstones outlive every backup that could be restored. | `Event.restore` in `Hub.Upload.Whole` changes the tables and calls `Hub.Effect`'s `restoreSql` only; `restore_keeps_guards` in `Hub.Upload.WholeSafety`. | The guard and journal live outside the SQL database and its backups; a restore drill in which a restored row adopts its commit. |
| In the standalone native runtime the per-key ledger rows are not rewound with the session rows by a restore (kept outside the restored set or replayed forward first). | `Hub.Upload.WholeNative`, stated in its opening comment; no theorem covers a runtime that rewinds it. | A restore drill of the native database. |
| A session's admission deadline is a function of its key and identifier, so a restore cannot change it. | `Setup.expiry` in `Hub.Upload.Whole`. | Derive the deadline from the identifier, or keep it with the journal. |
| A row transition and the cross-store evidence it reads are checked as one step; each such condition reads a fact that cannot become false. | `guards` in `Hub.Upload.Whole`, `Hub.Upload.RestoreReconcile`, `Hub.Upload.Lifecycle`, `Hub.Upload.Session`; `evidenceGuards` in `Hub.Upload.Complete`; `promoteGuards` in `Hub.Upload.Token`, each with its backing. | Review of each transaction against the listed backing. |
| The staging close and removal effects cannot land once the platform bound has passed; giving one up needs its request no longer in flight. | `closeGiveUp` and `cleanGiveUp` in `Hub.Upload.Complete` and `Hub.Upload.Lifecycle`; `createGiveUp` in `Hub.Upload.Lifecycle`. | The provider-side request expiry used for the per-key guard. |
| A sweep inspects the first `budget` sessions of its pass with `budget > 0`, and sessions have a fixed lifetime, so an arriving session expires no earlier than those already due. | Hypotheses of `every_due_session_inspected` and `arrival_sorts_last` in `Hub.Upload.Fairness`. | A fixed session lifetime in admission; the reaper's page size and pages per sweep are positive. |
| Two actors' clocks differ by less than the reaper's grace. | `Timing.Valid.grantBeforeReap` and the `Hub.Clock.Agree` hypothesis of `grant_dead_at_reap` in `Hub.Upload.Session`. | The deployment's clock discipline, as for the skew row. |

## Publication

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| A store can refuse a write stamped with an authority generation below a floor raised earlier, and floors only rise. | The `floor` field of the state in `Hub.Publish.Authority`. | A conditional write on a marker object, or a credential bound to the generation, tested per binding. |
| The previous publication's pointer bytes can be produced again. | `restoreDispatch` in `Hub.Publish.Publication`. | Retain pointer content for every publication a restore slot can name. |
| A store write lands only at the placement it was addressed to. | The `land` event of `Hub.Publish.Authority` carries the ticket's placement. | Per binding: credentials and endpoints are per placement. |
| A pointer write in transit either lands or is lost, and which one is established before another write to the same placement is sent. | `land`, `lose`, `settle` and the guard "no write in transit" on `dispatch` and `restoreDispatch` in `Hub.Publish.Publication`; proved to be the per-key guard by `pointer_simulates_guard` (`Hub.Publish.PointerEffect`). | The per-key guard and settlement of `Hub.Effect` on the placement's pointer key. |
| A placement's pointer set is written as one unit. | The per-placement pointer of `Hub.Publish.Publication`; sound because nothing mutable is served while a write is outstanding (`served_pointers_are_head`). | Serve mutable paths only from a placement whose watermark is at rest. |
| A manifest digest is collision resistant. | The manifest of `Hub.Publish.Manifest` is a list standing for its digest. | Choice of digest. |
| Signature verification is a function of the bytes read. | The candidate's verified flags in `Hub.Publish.Index`. | Verify from the bytes the build read, not from a cache. |
| SemVer precedence is a total preorder on releases. | Releases in `Hub.Publish.Channel` are natural-number ranks. | The order defined in `Hub.Retention.Semver`. |
| For a mirror store effect whose reply is lost, a read-back under the per-key guard tells whether it took place. | `lose` and `settle` of `Hub.Publish.Mirror`; `mirror_simulates_guard` (`Hub.Publish.MirrorEffect`). | As for the per-key guard. |
| A registry has at least one placement. | Hypothesis of `can_commit_successor` (`Hub.Publish.HeadExit`) and `can_publish` (`Hub.Publish.RegistryLiveness`). | Refuse to remove the last placement. |
| A copied object is recorded only after read-back; a catch-up pointer write lands or is lost, and which is established before the next. | `copyObject`, `catchLand`, `catchLose`, `catchSettle` of `Hub.Publish.Upkeep`. | Read back before recording; the per-key guard for the catch-up write. |
| The pin count lives on the publication row and is maintained in the transaction that writes or deletes the outside reference. | The pins of `Hub.Publish.Upkeep`; guard backing of its prune. | Schema and transaction review. |
| Every transaction that writes a reference to a publication locks that publication row first. | Guard backing of the prune of `Hub.Publish.RegistryUpkeep`. | Transaction review; a foreign key with a row lock. |
| A store refuses a write naming an incarnation other than the admitted one. | The `land` gate of `Hub.Publish.Restore` (`stale_write_refused`); it is the assumption of `Hub.Lifecycle.Restore`. | As for the lifecycle area's incarnation fence. |
| A backup is one consistent snapshot of the publication rows, and the reconciliation inventory pass is atomic. | `capture` and `reconcile` of `Hub.Publish.Restore` and `Hub.Publish.RegistryRestore`; justified by `no_landing_while_reconciling`. | Take the backup in one snapshot; run the pass in reconciling mode. |
| The receipts of a registry (confirmed writer and generation, index generation, channel floor, ledger generation, timestamp version) reach durable storage outside the database no later than the row. | `Seen` in `Hub.Publish.RegistryRestore`; the model takes receipt and row as one step. | Write the receipt before or with the commit, outside the database. |
| A presence or copy record is written after read-back from that placement's store, and removing a placement destroys its store. | `stored` in `Hub.Publish.Placements`. | Read back before recording. |
| A release's reader is the versioned parser of the lifecycle area with that release's closed schemas. | `Formats` in `Hub.Publish.Rollout` and `Hub.Publish.RegistryRollout`, over `Hub.Lifecycle.Versions`. | One parser per release, closed schemas. |

## Control plane

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| Composite foreign keys that include the state column are enforced, and inserting a dependent locks the referenced revision row. | The `lockedRow` and `sharedGuardRow` backings of attach, enable, revoke, and prune in `Hub.Control.Revision.guards`; invariant `dependents_published`. | Schema review per engine. |
| The hash is collision-free on byte strings and the keyed tag is collision-free on byte strings; the field encoders (UTF-8 for strings) are injective. | Hypothesis `collisionFree` of `digest_collisionFree` and `mac_collisionFree` and hypothesis `Fields.Injective` in `Hub.Control.Canonical`, which discharge the hypotheses of `commit_is_what_was_reviewed` (`Hub.Control.PlanInvariant`) and `retimed_replay_refused` (`Hub.Control.Webhook`). | Not testable; the choice of SHA-256 and HMAC-SHA-256. Cross-check the bytes against the `confirmation_bytes` and `signed_bytes` outputs of the `plan-apply` and `webhook` vectors. |
| Outbox sequence numbers are issued in commit order: every event commit and every subscription change locks one counter row. | The `event_sequence (next)` entries of `Hub.Control.Subscription.guards` (compare-and-swap and shared guard row); `receivers_stable`, `closed_misses_future` in `Hub.Control.SubscriptionInvariant`. Declared as a backing, not proved from a lock model. | A single counter row updated in the committing transaction; a concurrency test that a lower number never commits after a higher one. |
| A terminal delivery row is never reopened. | No step of `Hub.Control.OutboxRetention` reopens one; the prune guard reads the counter on the event row, so it does not rest on this. | Review of every writer of the delivery status. |
| Every durable handler commits through the outbox and records which method it was. | The call log of `Hub.Control.AuditComplete` (`calls_match_mutations`). | A method column on the outbox event, and a test per durable method that a commit without an event is impossible. |
| The request-field kinds of the method table are assigned by proto field name; that a handler compares the version, checks the lease, or keys by digest is not visible in a request shape. | `Hub.Control.Method.bound_carries`, `Hub.Control.MethodTable.table_checked`. | Handler review per method; the protocol modules state what the handler must do. |
| Webhook identifiers are never given to another webhook. | The `deleted` list of `Hub.Control.Webhook` (`deleted_forever`) and `Hub.Control.Subscription`. | An identifier reservation, or identifiers wide enough that reuse is excluded. |
| The plan retention exceeds the longest time a client retries a plan or apply request. | `Plan.Timing.Valid.retention_covers` (`Hub.Control.Plan`), `Timing.standard_valid`. | Client retry policy review against the retention setting. |

## Runtime

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| Signatures on the ingress envelope, the work plan, and egress requests are unforgeable. | The `signer` fields in `Hub.Runtime.Ingress`, `Hub.Runtime.WorkPlan`, and `Hub.Runtime.Egress`. | Not testable; the choice of signature scheme. |
| The origin stamps a response public only when it is the anonymous representation under the generation it carries, never changes a resource served as immutable, and a response an edge stores late is one the origin rendered as public for that resource under the generation it carries. | `Hub.Runtime.EdgeCache.Rendered`; the guard of `lateFill` in `Hub.Runtime.EdgePurge`. | Origin tests of the cache headers against the `edge-cache` and `edge-purge` vectors. |
| Only the Hub writes placement keys, and a guarded copy leaves only the bytes its intent names. | `Hub.Runtime.Placement`, `Hub.Runtime.Drain` (`copy`). | Bucket policy review; a copy test that corrupts the stream and expects the guard to refuse. |
| The edge never signs two envelopes with the same request identifier and expiry. | "Fresh request identifiers" in `Hub.Runtime.Ingress`; the nonce key. | A test of the edge's identifier source; review that it is not derived from client input. |
| A provider does not lose an object while its verification is fresh (the durability window), and does not lose a live object unless another in-service placement holds it with a row. | The guard of `lose` in `Hub.Runtime.Drain`. `Hub.Runtime.Placement` assumes providers lose nothing. | The provider's stated durability; a window chosen below it; scan cadence that re-verifies within the window. |
| Every edge has adopted an announced generation before the change commits, learned by acknowledgement or by waiting out the projection lifetime plus the skew bound. | The guard of `Event.change` in `Hub.Runtime.EdgeCache`. | An acknowledgement protocol test, or a bound on the projection lifetime with the skew margin. |
| The edge learns the deployment incarnation from the authority, not from the origin it forwards to; the incarnation counter is outside the restored database. | Assumptions of `Hub.Runtime.Restore`; inherited from `Hub.Lifecycle.Restore`. | A restore drill in which an envelope and a scan claim from before the restore are refused. |
| A build's declared evidence is true: each declared guard has the backing its statement really has, and the protected write really carries the token. | `Manifest` in `Hub.Runtime.Evidence`; `Manifest.surveyed` is data. | Generate the manifest from the build's protected transactions; review a mechanism change as a change to its evidence. |
| The Worker's capability reply is authentic, and an executor of a release implements exactly the versions the release accepts. | Assumptions of `Hub.Runtime.Negotiation`. | The capability endpoint is authenticated; a release test that replays `work-negotiate` and `work-plan` for each accepted version. |
| Clocks of origin replicas, of gateway replicas, and of native and executor differ by at most the skew bound. Used only for forgetting nonces and for liveness of plan validation; a skewed executor refuses, it never executes wrongly. | `Timing.skew` in `Hub.Runtime.Ingress` and `Hub.Runtime.Egress`; `Policy.skew` in `Hub.Runtime.WorkPlan`. | Time synchronization monitoring on every replica and on the Worker platform. |
| The queue delivers no message later than its retention after it was sent. | `QueueTiming.redelivery` in `Hub.Runtime.Loops` (hygiene only with record-first executions). | Set the queue's message retention explicitly in the deployment and check it against the row retention. |

## Constants

These constants were chosen for the specification and not found in the code
or the design pages. Each is a proposal to be qualified before it is relied
on. Constants the model mirrors from the code are in the `Timing` structures
beside these and are not listed.

| Constant | Value | Where |
| --- | --- | --- |
| Clock skew between replicas, the deployment's one bound | 5 s | `Hub.Clock.Skew.standard` |
| Provider timeout, continuation bound, settlement wait, receipt wait | 300 s, 300 s, 900 s, 900 s | `Hub.Effect.Timing.standard` |
| Caller request delivery bound, which must stay below the receipt wait | 300 s | `Timing.standard` in `Hub.Effect.Transit` |
| Lease margin (stop acting this long before expiry) and controller heartbeat | 30 s, 60 s | `Hub.Lease.Timing.controller` |
| Maximum claims per job, job retention | 18, 7 days | `Hub.Job.Timing.webhook` |
| Identity pruning and nonce margin, at least the skew bound | 30 s | `Hub.Iam.Timing.standard` |
| Password attempt limit and lockout period | 10, 900 s | `Policy.standard` in `Hub.Iam.Password` |
| Schema re-check interval | 30 s | `Hub.Lifecycle.Schema.Timing.standard` |
| Registration lifetime, heartbeat, stop-early margin, transaction deadline, wait before raising the minimum | 120 s, 30 s, 15 s, 30 s, 40 s | `Timing.standard` in `Hub.Lifecycle.Registration` |
| Authority dispatch pause, control request future allowance | 5 s, 5 s | `Hub.Authority.Timing.standard` |
| Cache orphan grace (time an uploader has to follow an archive with its narinfo), refresh lease | 7 days, 900 s | `Hub.Cache.Timing.standard` |
| OCI completion-claim heartbeat | 60 s | `Timing.standard` in `Hub.Oci.Upload` |
| OCI action backoff doubling to a cap, maximum claims, retention | 30 s to 3600 s, 24, 30 days | `Timing.action` in `Hub.Oci.Action` |
| Upload promotion permission lifetime, cleanup alarm retry delay | 30 s, 3600 s | `Timing.standard` in `Hub.Upload.Session` |
| Staging part timeout | 300 s | `Setup.standard` in `Hub.Upload.Lifecycle` |
| Publication deadline while preparing | 24 hours | `Hub.Publish.Publication.Timing.standard` |
| Mirror scheduler lease | 300 s | `Timing.standard` in `Hub.Publish.Mirror` |
| Webhook posting margin, batch size, assumed skew | 10 s, 1, 5 s | `Hub.Control.Webhook.Posting.standard` |
| Plan retention after it is terminal, client retry window | 7 days, 1 day | `Timing.standard` in `Hub.Control.Plan` |
| Operation maximum claims and retention | 18, 7 days | `Timing.operation` in `Hub.Control.Operation` |
| Outbox drain attempts before dead-lettering, retention of a resolved dead letter | 5, 30 days | `Timing.standard` in `Hub.Control.Outbox` and in `Hub.Control.OutboxRetention` |
| Audit record retention | 400 days | `Timing.standard` in `Hub.Control.Audit` |
| Ingress and egress nonce skew margin | 5 s, 5 s | `Timing.standard` in `Hub.Runtime.Ingress` and in `Hub.Runtime.Egress` |
| Queue redelivery bound, maximum claims per execution | 4 days, 18 | `Hub.Runtime.Loops.QueueTiming.standard` |
| Read attempts per plan, plans in flight per process | 3, 4 | `Policy.standard` in `Hub.Runtime.WorkPlan` |

Skew fields outside `Hub.Clock`, `Hub.Lease`, `Hub.Cache`, `Hub.Iam`, and
`Hub.Authority` carry the literal 5 and are equal to the deployment bound by
inspection, not by a theorem; see [Limits](formal-model.md#limits).
