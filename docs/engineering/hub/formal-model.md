# Formal model

The Lean project in `formal/hub/` is the specification of the Hub as a
distributed system. It is the target the implementation is being brought
into conformance with, so it looks forward: for each mechanism it takes the
best of the design pages and the code, and where both have a hole it
specifies the fix and proves that the fix closes it. It does not mirror
either one exactly. [Conformance of the implementation](formal-model-conformance/README.md)
lists every place the code differs today.

[`Hub.lean`](../../../formal/hub/Hub.lean) is the entry point to the library:
it states the guarantees in brief, what is assumed, and a reading order. This
page is the guide to it.

The model exists because the Hub has to run for years of releases, rolling
upgrades, key rotations, restores from backup, and crash and retry cycles
without breaking and without leaking. Most of the failures that end a
long-lived service are not wrong answers on the first day. They are a lock
nobody can release, a fence that never clears, a table that only grows, a
database an upgrade can no longer open, or a backup that brings a revoked
credential back. The model states the rules that exclude those failures and
proves each protocol obeys them.

The proofs are checked whenever the project builds. They are about the
model's definitions. The conformance vectors, not a proof, connect the model
to the Rust implementation: the model's executable prints the answer its
definitions give for each input, and each part of the Hub must reproduce the
vectors for the commands that cover it.

The library is 156 modules with 2,534 theorems (2,509 not counting rewrite
lemmas marked `@[simp]`). Its executable has 64 model commands plus
`programs`, and 775 checked-in vector pairs. The axiom audit covers 36,581
declarations.

The model uses only Lean's core library. It is built by the AOS
[`lean4`](../../../pkgs/toolchain/lean4.nix) package and has no Lake
dependencies, so building it never reaches the network.

## How the model is organized

The model has four layers and a table that ties them to programs.

- **Shared substrate.** Transition systems and their reachability
  (`Hub.Relation`); SQL checked batches and what holds under
  statement-snapshot isolation (`Hub.Sql`); one object-store placement
  (`Hub.Store`); effects whose outcome may be unknown (`Hub.Effect`); clocks
  with no shared time (`Hub.Clock`); and three patterns every protocol
  instantiates: the fenced lease (`Hub.Lease`), the epoch-fenced collector
  (`Hub.Epoch`), and the durable job (`Hub.Job`).
- **Pure kernels.** Decisions with no state, shared by the native server and
  the Worker: authorization (`Hub.Iam.Kernel`), retention selectors
  (`Hub.Retention`), and delivery (`Hub.Delivery`). `Hub.Iam` also holds the
  identity protocols built on its kernel.
- **Protocols.** Storage authority (`Hub.Authority`), the binary cache
  (`Hub.Cache`), the OCI registry (`Hub.Oci`), direct upload (`Hub.Upload`),
  publication (`Hub.Publish`), the control plane (`Hub.Control`), and the
  runtime boundary between native and Worker (`Hub.Runtime`).
- **Lifecycle.** What happens to all of the above across time: schema
  migration, version skew during a rolling deploy, key rotation, and backup
  and restore (`Hub.Lifecycle`).
- **The program table.** `Hub.Programs` names the nine programs of a Hub
  deployment and, for each, the modules that specify it, the vector commands
  it must reproduce, and the capabilities it must never hold.

| Program | Role | Must never |
| --- | --- | --- |
| `aos-hub` | The application service: authorization, publication, indexing, retention, collection, uploads, the control plane, and every database decision. Runs as the native server and, in a Worker-only deployment, in the Worker's execution shards. | Write a managed object key, sign an execution lease, or sign as a registry maintainer. |
| `aos-hub-worker` | Edge ingress and storage executor: proxies public requests, serves eligible cached and object responses, validates storage work plans, and returns bounded evidence to the service. | Commit to the database, write a managed object key, sign an execution lease, sign as a registry maintainer, or unseal a database secret. |
| `hub-db` | Runs checked batches and schema migration: the native SQL engine adapter, or the `HubDb` Durable Object in a Worker-only deployment. | Write a managed object key, sign an execution lease, sign as a registry maintainer, unseal a database secret, hold an object-store credential, or accept a public request. |
| `object-guard` | Serializes every visible change to one physical object key: intent, dispatch, receipt and incarnation, replay, and settlement of unknown outcomes. | Commit to the database, sign an execution lease, sign as a registry maintainer, unseal a database secret, or accept a public request. |
| `authority-ledger` | Records, outside the database, the published admission of each physical storage authority and the deployment incarnation. | Commit to the database, write a managed object key, sign an execution lease, sign as a registry maintainer, unseal a database secret, hold an object-store credential, or accept a public request. |
| `authority-issuer` | Signs short-lived execution leases for one storage authority while it is admitted, and retains the largest expiry and sequence it ever issued. | Commit to the database, write a managed object key, sign as a registry maintainer, unseal a database secret, hold an object-store credential, or accept a public request. |
| `upload-journal` | Retains one direct upload's grants, part reports, markers, and effect ledger, and deletes itself only when nothing is unresolved. | Commit to the database, write a managed object key, sign an execution lease, sign as a registry maintainer, unseal a database secret, or accept a public request. |
| `aos-hub-egress` | Makes outbound HTTP calls for a Worker deployment over validated, pinned addresses, and accepts each request nonce once across replicas. | Commit to the database, write a managed object key, sign an execution lease, sign as a registry maintainer, unseal a database secret, or hold an object-store credential. |
| `aos-hub-client` | The `aos hub` command line client and the browser console: plans and applies reviewed changes, signs in, and uploads parts with the capabilities it is granted. | Commit to the database, write a managed object key, sign an execution lease, unseal a database secret, hold an object-store credential, or accept a public request. |

The table's own theorems state the separation of duties: exactly one program,
the object guard, may make a visible change to a managed object key
(`one_visible_writer`); exactly one, the lease issuer, may sign execution
leases (`one_lease_signer`); only the service and the database host may
commit to the database (`sql_committers`); and no program of the Hub's own
deployment may sign as a registry maintainer (`no_registry_signer`), because
the Hub is a transport and an index and never a trust root. An
implementation conforms when each program reproduces every vector of the
commands listed for it. Module and command names in the table are strings,
so the build compares them with the tree: a module is assigned to a program
or to the shared list, and a command to a program, or the check fails.

There is no single state machine over every module. Each protocol module is
its own transition system over its own state, and a property that spans two
of them is proved only where a module composes them explicitly (for example
`Hub.Authority.Exits` with `Hub.Effect.System`, `Hub.Runtime.Mutation` with
`Hub.Effect`, and `Hub.Upload.Complete` with the final key's guard).
[Limits](#limits) lists the joins that are argued in prose and not proved.

Every protocol module follows one recipe.

1. **State and events.** A `State` structure and an `Event` type with one
   constructor per step of one actor. An event carries that actor's inputs,
   including its own clock reading where it uses one. Environment behavior
   (another process, a crash, a lost reply, a late arrival, time passing) is
   an ordinary event, so every theorem quantifies over every interleaving. A
   crash loses a process's volatile state and nothing else; a graceful
   shutdown is a crash.
2. **Allowed and apply.** `Allowed` is the guard of each event and `apply`
   its total effect. One database transaction is one atomic event. That is
   justified only when every guard is backed, so each module lists what backs
   each guard (`guards`) and proves none is an unprotected snapshot read
   (`guards_backed`).
3. **Check.** An executable `check` decides the guard and is proved to accept
   exactly the allowed events; `replay` or `trace` runs a list of events
   through it. The reference executable calls these and nothing else.
4. **Invariant.** A structure `Inv` with named fields, one preservation lemma
   per event, and `Inv.reach`: the invariant holds in every reachable state.
   The safety theorems are its corollaries.
5. **Exits.** `CanReach` theorems: from every reachable state some run of
   allowed steps reaches a terminal or retired state.
6. **Counterexamples.** For each design choice, the protocol with that rule
   dropped, or with the current code's weaker behavior, and a concrete run
   that reaches a bad state.

A pure kernel is a total function with theorems and no state.

To read the model, follow the order in `Hub.lean`: `Hub.Relation` and
`Hub.Base`; then the patterns (`Hub.Sql`, `Hub.Store`, `Hub.Effect`,
`Hub.Clock`, `Hub.Lease`, `Hub.Epoch`, `Hub.Job`), whose root modules carry
the design prose; then the kernels, the protocols, `Hub.Lifecycle`, and
`Hub.Programs`. After the patterns each area stands alone. Every
module opens with a comment that states its design, what backs each guard,
what it assumes, and a list of its theorems.

## The longevity rules

Every protocol is held to these ten rules. Each is stated with theorems that
establish it; [What is proved](formal-model-theorems.md) has the rest.

| Rule | Established by |
| --- | --- |
| **Every durable record has a reachable exit.** Each row, lock, fence, and session has a terminal or retired state that some run of allowed steps reaches from every reachable state. | `claimed_can_exit` (`Hub.Job.Liveness`): a claimed job whose owner died is reclaimed or lapses. `applying_can_complete` (`Hub.Oci.Liveness`): a collection run that holds the registry lock can always be finalized. `session_can_finish` (`Hub.Upload.Liveness`): every admitted upload session ends. |
| **Every lease is fenced in the step it protects, and it expires.** The token is compared in the transaction of the protected write. A lease that only gates admission is not exclusion. | `fenced_out` (`Hub.Lease.Invariant`): after a takeover no earlier token commits a write. `reacquirable` (`Hub.Lease.Invariant`): from any state the lease can be acquired. Counterexamples `admission_only_double_write` and `no_expiry_stuck` (`Hub.Lease.Counterexample`). |
| **An unknown outcome fences its key until it is settled, and it can always be settled.** Never by timeout or by observing absence alone: settlement needs a stated bound on late arrival and an observation that identifies the attempt. | `settle_sound` and `settle_reads_truth` (`Hub.Effect.Invariant`): after settlement nothing in flight can land, and settlement reads the truth. `fence_ends` (`Hub.Effect.Invariant`): the fence can always be cleared. Counterexamples `fence_expiry_overwrites` and `early_settle_deletes_successor` (`Hub.Effect.Counterexample`). |
| **Every transaction guard is backed, so it holds under statement-snapshot isolation.** A guard is a compare-and-swap on a row the transaction writes, a unique key, a locked row, or a shared guard row both parties write. An unbacked "no such row" check on another table is not safe on PostgreSQL READ COMMITTED. | `snapshot_invariant` and `guarded_serial` (`Hub.Sql.Isolation`): under the discipline, every atomic-step invariant holds after every statement-snapshot run. Counterexample `writeSkew_reached` (`Hub.Sql.WriteSkew`). Each protocol module's `guards_backed`. |
| **Retired state is prunable, and pruning never removes what a safety check needs.** | `prune_keeps_live` (`Hub.Job.Invariant`): a prune removes only terminal rows no other row needs. `Nonce.accepted_once` (`Hub.Iam.Artifacts`): no request is accepted twice with pruning at any time. `cited_not_prunable` (`Hub.Control.Audit`). Counterexample `pruned_releasing_loses_release` (`Hub.Publish.Staged`). |
| **Mixed versions fail closed.** During a rolling deploy old and new binaries, plans, and keys overlap; whatever a component does not understand is refused, and nothing else fails. | `commits_in_range` (`Hub.Lifecycle.SchemaInvariant`): every commit saw a schema its binary serves. `withdrawn_family_fails_closed` (`Hub.Lifecycle.Versions`). `rows_decryptable` (`Hub.Lifecycle.SealInvariant`): every sealed row stays decryptable by every serving replica through a rotation. |
| **Restored state cannot act with authority it lost.** | `writes_never_interleave` and `revoked_never_accepted` (`Hub.Lifecycle.RestoreInvariant`): once a newer deployment incarnation writes, no older one does, and a revoked credential is accepted by no deployment. `restored_image_cannot_reopen` (`Hub.Authority.Reconcile`). |
| **There is no shared clock.** Every `now` is one actor's own reading. Fenced safety assumes nothing about clocks; a named skew bound is used only where an effect cannot be fenced, and for liveness. | `fenced_out` (`Hub.Lease.Invariant`) and `older_never_follows_newer` (`Hub.Authority.Verifier`) have no clock hypothesis. `liveForAll_not_expired` (`Hub.Clock`) and `no_takeover_while_acting` (`Hub.Lease.Acting`) state exactly what the bound buys. |
| **Accounting is exact.** Quota, reservations, and reference counts are charged and released exactly once on every path, including crash and retry. | `conservation` and `release_once` (`Hub.Oci.Quota`). `conservation` and `released_once` (`Hub.Control.Quota`). `quota_settles_once` (`Hub.Upload.Session`). |
| **A crash anywhere converges on retry.** A crash between any two effects leaves a state from which retrying the same operation converges without a second logical commit. | `Batch.commit_idempotent` (`Hub.Sql.Batch`). `commit_retry_reads_result` (`Hub.Control.PlanInvariant`). `resend_is_replay` (`Hub.Runtime.Mutation`). `finish_applies_whole_script` (`Hub.Lifecycle.SchemaInvariant`). |

## Modules

Module names are relative to `formal/hub/`; `Hub.Sql.Batch` is
`Hub/Sql/Batch.lean`.

**Shared substrate**

| Module | Contents |
| --- | --- |
| `Hub.Relation` | Reflexive transitive closure of a step relation, its invariant principle, and `CanReach`. |
| `Hub.Base` | `Time` (seconds on one actor's clock), `Version`, and `Map`. |
| `Hub.Sql.Guard` | The vocabulary for what backs a guard: `Backing`, `GuardDecl`, `allBacked`. |
| `Hub.Sql.Batch` | The checked batch: statements with guards, all-or-nothing commit, the final-assertion form, replay idempotence. |
| `Hub.Sql.Isolation` | Concurrent transactions under serializable and statement-snapshot isolation, the atomic model, the refinement theorem, and the latch and compare-and-swap recipes. |
| `Hub.Sql.WriteSkew` | The collection apply against ticket begin write skew, its two repairs, and the unique-key insert race. |
| `Hub.Sql.Rows` | A concrete row database proved equal to the abstract models; the reference commands replay it. |
| `Hub.Store` | One object-store placement: objects with digest, ETag, and provider upload version; conditional delete in three provider classes; listing lag; the capability probe. |
| `Hub.Effect` | Root of the per-key mutation guard, with the module map. |
| `Hub.Effect.Guard` | The guard for one key: timing, state, events, guard, effect, check, replay. |
| `Hub.Effect.Invariant` | The guard's invariant, its safety corollaries, and its exits. |
| `Hub.Effect.Receipt` | Retries, receipt retirement, monotone counters, and what a database restore can and cannot do. |
| `Hub.Effect.Counterexample` | The guard with one rule dropped and a bad run for each. |
| `Hub.Effect.System` | One guard per key and the independence of keys. |
| `Hub.Clock` | The skew bound, agreeing readings, the expiry tests, and which results need the bound. |
| `Hub.Lease` | Root of the fenced lease: design, what backs each guard, theorem list. |
| `Hub.Lease.Protocol` | Lease timing, state, events, guard, effect, check, replay. |
| `Hub.Lease.Invariant` | The lease invariant, safety, exits, and numbered tokens. |
| `Hub.Lease.Acting` | The rule for effects the database cannot fence: when a holder may act, may start, and must renew. |
| `Hub.Lease.Counterexample` | Admission-only, no-expiry, and reused-token leases. |
| `Hub.Epoch` | Root of the epoch-fenced collector: design, the skip-the-bump rule, the fairness rule. |
| `Hub.Epoch.Protocol` | The collector over an abstract resource: capture, plan, apply, mutate. |
| `Hub.Epoch.Invariant` | Its invariant, the four race theorems, and its exit. |
| `Hub.Epoch.Sweep` | A concrete instance over stored and referenced objects, with its counterexample. |
| `Hub.Job` | Root of the durable job: state diagram, design decisions, what backs each guard. |
| `Hub.Job.Protocol` | Job timing, backoff, phases, row transitions, events, check, replay. |
| `Hub.Job.Invariant` | The job invariant and the safety, dependency, prune, and request-identity theorems. |
| `Hub.Job.Liveness` | Operator-free steps and the exits. |
| `Hub.Job.Counterexample` | Lax dependency release and the ownerless running row. |

**Authorization and identity**

| Module | Contents |
| --- | --- |
| `Hub.Iam.Kernel` | Scopes and their grammar, roles, the 36 permissions, the role table, `allow`, and the three-sided `authorize`. |
| `Hub.Iam.Replay` | Replay helpers shared by the area's protocols. |
| `Hub.Iam.Timing` | Identity lifetimes and the skew lemma. |
| `Hub.Iam.Owners` | Last-owner protection: organizations, memberships, the guard version, every owner-sensitive write. |
| `Hub.Iam.Gate` | The request gate as one consistent read over principals with incarnations, memberships, credentials, and organization lifecycle. |
| `Hub.Iam.Artifacts` | Single-use artifacts (magic link, invitation, OIDC flow, WebAuthn challenge) and nonces, with retention. |
| `Hub.Iam.Credentials` | Access tokens: rotation, overlap, expiry, retention. |
| `Hub.Iam.Refresh` | Refresh families: rotation, reuse detection, lifetimes, retention. |
| `Hub.Iam.Sessions` | Browser sessions: idle and absolute lifetimes, the sudo window, CSRF binding, retention. |
| `Hub.Iam.Devices` | Device grants and passkey signature counters. |

**Retention and delivery kernels**

| Module | Contents |
| --- | --- |
| `Hub.Retention.Order` | Three-way comparison laws, the constructions that preserve them, and two deterministic sorts. |
| `Hub.Retention.Text` | Text, splitting, joining, trimming, and their inverse lemmas. |
| `Hub.Retention.Semver` | SemVer 2.0.0 parsing, rendering, and precedence with unbounded numeric identifiers. |
| `Hub.Retention.Requirement` | The comparator-only requirement grammar: parse, canonical form, match. |
| `Hub.Retention.Selector` | `recent_releases` eligibility and ranking, selector terms as a union, refusals, roots. |
| `Hub.Delivery.Route` | Canonical paths, longest-prefix route matching, capability classes, hash-range buckets and partitions. |
| `Hub.Delivery.Access` | Route posture against surface visibility: the configuration protocol, request-time authorization, and the response privacy class. |
| `Hub.Delivery.Http` | `Range` parsing and resolution, RFC 9110 precondition precedence, and the evaluator. |
| `Hub.Delivery.Response` | Response metadata, cache policy, and origin failure classification. |
| `Hub.Delivery.Placement` | Request-relative read eligibility, the four policy orders, failover, and the answer that separates absence from failure. |

**Storage authority**

| Module | Contents |
| --- | --- |
| `Hub.Authority.Timing` | Lease lifetime, clock uncertainty, dispatch pause, request lifetime; qualified clock readings. |
| `Hub.Authority.Admission` | The SQL admission rows: decide, acknowledge, adopt, and when an authority is usable. |
| `Hub.Authority.Ledger` | The external ledger: publications, receipts, reservations, and the judgement of each request. |
| `Hub.Authority.Reconcile` | SQL rows, ledger, and backups as one system with restore and arbitrary message delivery. |
| `Hub.Authority.Issuer` | The lease issuer's journal: publication, denial, issue, cutoff, and install as pure transitions. |
| `Hub.Authority.Revocation` | Bounded revocation over a true instant: journal, leases, guard checks, dispatches. |
| `Hub.Authority.Verifier` | The per-key verifier floor and its composition with the per-key guard. |
| `Hub.Authority.Lifetime` | The life of an authority's journals: reserve, install, activate, rotate key, rebind address. |
| `Hub.Authority.Exits` | The authority's exits and its product with the per-key guards. |

**Binary cache**

| Module | Contents |
| --- | --- |
| `Hub.Cache` | Root of the area: design prose and imports. |
| `Hub.Cache.Objects` | Keys, locations, object identity, the store with conditional delete, presence, reachability from roots, what is collectable, and the cache timing constants. |
| `Hub.Cache.Roots` | Root reasons as their own protocol: subscriptions, leased refreshes, manual roots and leases. |
| `Hub.Cache.Tickets` | Write-ticket phases and row transitions, what a ticket protects, and when it is prunable. |
| `Hub.Cache.Inventory` | Inventory build attempts, staging, publication, and the orphan table a publication writes. |
| `Hub.Cache.Mark` | Mark generations and when a mark is valid. |
| `Hub.Cache.Plan` | Candidates, plans with their orphans and skipped candidates, apply claims, tombstones, the referrers-first order, and the set an apply may tombstone. |
| `Hub.Cache.Closure` | The marked set as a computed closure, proved valid, and ordering a plan's candidates referrers first. |
| `Hub.Cache.Deletion` | Deletion jobs as durable jobs, receipts, ordered job creation with prerequisite edges, leak records, and reclaimed and leaked bytes. |
| `Hub.Cache.Protocol` | The whole pipeline as one transition system, with the policy flags the counterexamples turn off. |
| `Hub.Cache.Check` | The refusals, the executable check, replay, and what backs each guard. |
| `Hub.Cache.Invariant` | The invariant's named fields. |
| `Hub.Cache.InvariantUpload` | Its preservation by ticket, upload, and scanner steps. |
| `Hub.Cache.InvariantCollect` | Its preservation by mark, apply, job, landing, and reap steps; `Inv.reach`. |
| `Hub.Cache.Safety` | The headline theorem and its corollaries. |
| `Hub.Cache.Accounting` | Races, the first sweep, failures, byte totals, and quota. |
| `Hub.Cache.Drain` | Steps without an operator, the scheduling invariant, and deletion draining with no operator step. |
| `Hub.Cache.Liveness` | The exits of upload, inventory, and deletion. |
| `Hub.Cache.Leak` | Leak records and what every quota charge stands for. |
| `Hub.Cache.Orphan` | The rule for archives no narinfo names, and its safety corollaries. |
| `Hub.Cache.Reclaim` | Collection can run with uploads in progress: mark, plan, and apply are reachable. |
| `Hub.Cache.Counterexample` | Seven weakened-policy runs and the refusals of the specification. |

**OCI registry**

| Module | Contents |
| --- | --- |
| `Hub.Oci.Catalog` | State of one registry: blobs with lifecycle, roots, actions, runs, write intents. |
| `Hub.Oci.Gc` | The registry protocol in which every party interleaves: push, roots, grace, plan, apply, dispatch, confirm, finalize, provider delete, repair, deletion fence. |
| `Hub.Oci.Invariant` | The registry invariant and its preservation by the push steps. |
| `Hub.Oci.Preserve` | Preservation by every other step, and `Inv.reach`. |
| `Hub.Oci.Safety` | The headline theorems: nothing reachable is deleted, and who wins each race. |
| `Hub.Oci.Liveness` | Exits for a planned run, an applying run, the lock, the fence, a claim, and a garbage row. |
| `Hub.Oci.Counterexample` | The unbacked lock check, the standalone grace stamp, and the applying run with no exit. |
| `Hub.Oci.Writers` | Every real writer mapped to a protocol step and classified as catalog-affecting or quiet. |
| `Hub.Oci.Upload` | One blob upload session: chunks, offset compare-and-swap, the renewable fenced completion claim, quota settlement. |
| `Hub.Oci.Quota` | The organization quota ledger: reservation phases, conservation, one charge per digest. |
| `Hub.Oci.Manifest` | Tags, tag history, release tags and roots, and repository manifest delete. |
| `Hub.Oci.Inventory` | One placement's inventory generation: leased build, epoch-equal append and seal, when it is usable. |
| `Hub.Oci.Purge` | Registry deletion: the fence, settled write intents, listings under the fence, commit. |
| `Hub.Oci.Repair` | The untracked-object repair plan. |
| `Hub.Oci.Action` | Placement actions as durable jobs, the delete mode per provider class, and the pull kernel. |

**Direct upload**

| Module | Contents |
| --- | --- |
| `Hub.Upload.Session` | Upload timing, the session row machine, accounting, and the current code's row machine for comparison. |
| `Hub.Upload.Reservation` | What the final key's guard proves about the bytes it holds. |
| `Hub.Upload.Complete` | The whole protocol around one final key: state, events, guard, effect, check. |
| `Hub.Upload.Local` | The per-session invariant. |
| `Hub.Upload.Invariant` | The global invariant and `Inv.reach`. |
| `Hub.Upload.Safety` | The headline safety theorems and replay refusals. |
| `Hub.Upload.Liveness` | Exits for every state and for the reservation. |
| `Hub.Upload.Cleanup` | The journal's cleanup alarm, as it is and as specified. |
| `Hub.Upload.Journal` | The upload journal: turn clock, effect ledger, parts, freeze and abort markers. |
| `Hub.Upload.Staging` | Part capabilities and the provider staging object, qualified and not. |
| `Hub.Upload.Reaper` | The two-phase reaper, its round-robin cursor, and cleanup as a durable job. |
| `Hub.Upload.Counterexample` | A finite model of the current shape and the runs that break it. |
| `Hub.Upload.Native` | The hybrid and standalone native runtimes as instances of the one protocol. |

**Publication**

| Module | Contents |
| --- | --- |
| `Hub.Publish.Run` | Replay helpers shared by the area. |
| `Hub.Publish.Authority` | The surface write authority row, store floors, and write tickets. |
| `Hub.Publish.Manifest` | The manifest session: epoch fence, chunk receipts, seal. |
| `Hub.Publish.Publication` | Publication rows, the pointer slot and epoch, watermarks with restore, pointer writes in transit, commit, expiry, recovery. |
| `Hub.Publish.Invariant` | The publication invariant and its safety theorems. |
| `Hub.Publish.Liveness` | Hub-only steps and the exit of every non-head publication. |
| `Hub.Publish.Counterexample` | The lapsing slot, abort without restore, ready before head, and no deadline. |
| `Hub.Publish.Index` | The registry index: verified install with a generation compare-and-swap and a roster floor. |
| `Hub.Publish.Snapshot` | Release artifact snapshots and the per-release pointer. |
| `Hub.Publish.Channel` | The channel row with its rollback floor and the single `advance`. |
| `Hub.Publish.Release` | Bundle stages, the channel advance ledger, and timestamp publications. |
| `Hub.Publish.Staged` | The staged release row, with freeze as the point of no return. |
| `Hub.Publish.Mirror` | The mirror import row, the fenced scheduler lease, abort and cleanup, and the unknown-outcome fence. |

**Control plane**

| Module | Contents |
| --- | --- |
| `Hub.Control.Version` | Resource versions as (incarnation, revision) tokens and permanent identity reservations. |
| `Hub.Control.Plan` | Plan, reserve, commit, expire, and prune over versioned resources. |
| `Hub.Control.PlanInvariant` | At-most-once, as-reviewed, and all-or-nothing theorems, retries, exits. |
| `Hub.Control.Operation` | Topology operations as durable jobs with fenced child actions, cancel, and retry. |
| `Hub.Control.Revision` | Head-plus-immutable-revisions resources: stage, publish, observe, enable, attach, revoke, prune, and URL reservations. |
| `Hub.Control.RevisionInvariant` | Publication, observation, dependency, and exit theorems. |
| `Hub.Control.Outbox` | A mutation's commit with its outbox event, materialization into audit and delivery rows, dead-lettering. |
| `Hub.Control.OutboxInvariant` | Exactly-once audit and fan-out, exits. |
| `Hub.Control.Webhook` | Backoff, the posting rule, signature verification, and deliveries as durable jobs. |
| `Hub.Control.Quota` | Meters, in-transaction charges, reservations, release, and reaping. |
| `Hub.Control.Config` | Change-sets and revert as an ordinary versioned change. |
| `Hub.Control.Cutover` | The cutover ledger's stage relation and accepted ledgers. |
| `Hub.Control.Audit` | Append-only audit rows with citations and retention-bounded pruning. |
| `Hub.Control.Counterexample` | Ten weakened variants, one per rule. |

**Runtime**

| Module | Contents |
| --- | --- |
| `Hub.Runtime.Topology` | Deployment modes, databases, the table of coordination mechanisms with their strength, and admissibility. |
| `Hub.Runtime.Startup` | Native startup: the admissibility check, the database, pairing with the Worker, listen. |
| `Hub.Runtime.Ingress` | The signed hybrid ingress envelope and the nonce for mutations. |
| `Hub.Runtime.Egress` | The egress gateway's nonce: admit before send, send at most once. |
| `Hub.Runtime.WorkPlan` | The storage work plan: closed operation set, executor validation, reply bound, retry rule. |
| `Hub.Runtime.Result` | Native's acceptance of a Worker's result against current fences. |
| `Hub.Runtime.Mutation` | A mutation across the boundary: the per-key guard composed with native's single commit. |
| `Hub.Runtime.Loops` | Background loop items and Worker queue executions as durable jobs. |
| `Hub.Runtime.Placement` | Placement scan, replication, repair, and drain. |
| `Hub.Runtime.EdgeCache` | The shared edge cache: classification, generation-keyed entries, announce, adopt, commit, outage. |
| `Hub.Runtime.Counterexample` | Ten counterexamples, one per rule. |
| `Hub.Runtime.Liveness` | Exits for storage work, executions, scans, drains, and staged generations. |

**Lifecycle**

| Module | Contents |
| --- | --- |
| `Hub.Lifecycle.Trace` | Checked runs shared by the four protocols. |
| `Hub.Lifecycle.Schema` | The schema row (lineage, generation, minimum serving generation, per-script ledger), admission, and the migration protocol. |
| `Hub.Lifecycle.SchemaInvariant` | Its invariant, safety, exits, and counterexamples. |
| `Hub.Lifecycle.Versions` | Version negotiation, closed-schema message reading, the required version member of a delete, and the rollout protocol. |
| `Hub.Lifecycle.Seal` | The rotation record, sealed rows, replicas with keyrings, membership and acknowledgement rows. |
| `Hub.Lifecycle.SealInvariant` | Its invariant, safety, exits, counterexamples, and first-use secrets. |
| `Hub.Lifecycle.Restore` | SQL images per deployment incarnation, the external authority, the object store, snapshots, and reconciliation. |
| `Hub.Lifecycle.RestoreInvariant` | Its invariant, safety, exits, and the unfenced and unreconciled counterexamples. |

**Programs, audit, and the reference executable**

| Module | Contents |
| --- | --- |
| `Hub` | The root: what the library is for, a reading order, the guarantees in brief, what is assumed, and the limits. |
| `Hub.Programs` | The table of the nine programs: for each, its role, the modules that specify it, the vector commands it must reproduce, and the capabilities it must never hold; the shared modules; and the theorems that the table is complete and that duties are separated. The build checks the table against the tree. |
| `HubAudit` | Fails the build when any `Hub` declaration, private helpers included, depends on an axiom other than Lean's standard three. |
| `Reference` | One JSON adapter per area. Translation only; it decides nothing and is not audited. |
| `Main` | `hub-model`, the executable reference model. |

## What is proved

[What is proved](formal-model-theorems.md) lists the theorems an
implementation relies on, by area: the headline safety theorems, the exits,
and the counterexamples. Each module's opening comment lists the rest.

## Assumptions

The model takes these platform facts as given. Each is a definition, a field
of a `Timing` structure with a `Valid` predicate, or a named hypothesis of
the theorems that use it. None is an axiom, so the audit keeps every
assumption visible in a theorem's statement. An implementation must confirm
each one with a test against the real system.

| Platform fact | Where the model relies on it | How an implementation confirms it |
| --- | --- | --- |
| A transaction is all-or-nothing: an SQL error or a returned error rolls back every earlier statement. A statement whose `WHERE` matches nothing changes nothing and is not an error. A constraint failure aborts the transaction on every engine, a Durable Object included. | `Hub.Sql.Batch.run` and `commit`; `Hub.Sql.Rows`. | Backend tests on SQLite, PostgreSQL, MySQL, and the Durable Object that replay the `sql-batch` vectors. |
| Under statement-snapshot isolation, a statement's predicate on the row it updates is re-evaluated against the newest committed version while that row is locked; subqueries over rows it does not write are read from the snapshot and not re-evaluated. | `Txn.backed` is evaluated at commit and `Txn.observed` at begin in `Hub.Sql.Isolation`. | A PostgreSQL READ COMMITTED test with two connections replaying the `sql-isolation` schedules, the write-skew schedule included. |
| A unique constraint is enforced against concurrent uncommitted inserts. Two transactions that lock one row never overlap, and a lock is released on commit, rollback, or a dropped connection. | `blocked` and `Event.abort` in `Hub.Sql.Isolation`; `uniqueKey_at_most_one`. | The same two-connection test, with a killed connection. |
| SQLite `BEGIN IMMEDIATE` and a Durable Object storage transaction run one transaction at a time. | `Mode.serializable`. | Engine documentation and a concurrency test per engine. |
| A provider issues a fresh upload version for every PUT, returns writer metadata unchanged, and HEAD is read-after-write. | `Hub.Store.apply`, `Placement.Fresh`. | Provider conformance tests per binding. |
| A conditional delete removes the object only if it is still the upload named. | The provider classes of `Hub.Store`; `Hub.Oci.Actions.deleteMode`. | The capability probe with its negative case, run against each provider. |
| Listing lag is bounded. | The `lag` parameter of `Hub.Store.Listing`. | Provider documentation and a write-then-list test. |
| A request dispatched at guard time `t` takes effect by `t + providerTimeout + continuation` or never. This is the only assumption the per-key guard's safety uses. | The guard of `Event.land` and `Timing.Valid.covers` in `Hub.Effect.Guard`; inherited by `Hub.Upload`, `Hub.Runtime.Mutation`, `Hub.Publish` settlement, and `Hub.Authority.Exits.key_fence_ends`. | Per provider: a request expiry enforced provider-side (for example a signed-request expiry) and a qualified bound on executor pause. A provider that cannot be qualified stays unsettleable. |
| Every writer of a key goes through that key's one guard, and a guard's storage write is atomic. | Only guard-dispatched flights change `State.object` in `Hub.Effect`; each event is one step. | Review of every writer of managed keys, and a Durable Object test that a guard write is atomic with its dispatch mark. |
| Two replicas' readings of one instant differ by at most a bound. | `Hub.Clock.Agree` as a hypothesis of `liveForAll_not_expired`, `Hub.Lease.no_takeover_while_acting`, and `takeover_open_to_all`; `Posting.skew`; the `near` hypothesis of the identity pruning theorems; `Hub.Iam.Nonce.Reading`. | Clock synchronization monitoring on every host that alarms below the bound, and a refusal to serve when the host's offset is unknown. |
| An effect outside the database has a deadline on the holder's own clock. | The `within` hypothesis of `effect_lands_live` and `no_takeover_while_effect_lands`; `Posting.postTimeout`. | A client-side timeout on every such call, tested with a stalled peer. |
| A quiet mutation class, one that skips the epoch bump, cannot invalidate a plan. | `Hub.Epoch.Sound`, proved for each instance (`Sweep.quiet_sound`, `Hub.Oci.Writers.quiet_harmless`). | A proof per new quiet writer; there is no test that substitutes for it. |
| Prerequisite edges between jobs are foreign keys. | The guards of `submit` and `prune` in `Hub.Job`. | Schema review. |
| Secrets are unguessable and identifiers are never reissued. A nonce and its expiry are both under the request signature. A bearer's signature was verified before the gate runs. | Counters in `Hub.Iam`; `Nonce` identifies a request by (nonce, expiry); `Gate.Request`. | Review of identifier generation and of the signed fields. |
| A read-only snapshot is available to the request gate. | `Hub.Iam.Gate.gate` is a function of one state. | One statement, or one snapshot transaction, per gate decision, tested against a concurrent revocation. |
| Request targets are percent-decoded once and NFC-normalized before matching; one endpoint has no two routes with the same base. | Input contract of `Hub.Delivery.Route.parsePath`; hypothesis `Route.Distinct`. | The route-match vectors plus the Rust parser's own decoding tests; a unique key on (endpoint, base). |
| The inventory row, presence records, placement observations, and publication head are read in one consistent snapshot. | Inputs of `Hub.Delivery.Placement.answer`. | One read transaction per delivery decision. |
| A clock reading is within its stated uncertainty of the true instant, and never behind the actor's durable clock floor. | `Reading.Qualified` and `Reading.admissible` in `Hub.Authority.Timing`. | Clock qualification of the issuer and of every guard executor. |
| A guard calls the provider at most `dispatchPause` after its lease expiry check. | The guard of `Hub.Authority.Revocation.Event.dispatch`. | No await between the check and the call, and a qualified bound on runtime pause. |
| The ledger and the issuer journal are never restored backwards, process one request at a time, and write atomically; the issuer's adapter replaces the journal only if it equals the expected one, durably, before a token is returned. | No restore event exists for them in `Hub.Authority`; `Issuer.guards`. | They live outside the SQL database and its backups; a test that a stale `expected` is refused. |
| A store can refuse a write stamped with an authority generation below a floor raised earlier, and floors only rise. | `Hub.Publish.Authority.State.floor`. | A conditional write on a marker object, or a credential bound to the generation, tested per binding. |
| The previous publication's pointer bytes can be produced again. | `restoreDispatch` in `Hub.Publish.Publication`. | Retain pointer content for every publication a restore slot can name. |
| A part request against a completed multipart upload has no effect. | `stage.isOpen` in `Hub.Upload.Complete`; the `qualified` flag in `Hub.Upload.Staging`. | Provider qualification; `unqualified_corrupts` shows what fails without it. |
| Composite foreign keys that include the state column are enforced. | The `stableFact` backing in `Hub.Control.Revision.guards`. | Schema review per engine. |
| The digest used for plan confirmation is collision-free on the bodies in play; the MAC is unforgeable; signatures on the ingress envelope, the work plan, and egress requests are unforgeable. | Hypothesis `collisionFree`; hypotheses of the `verify_*` theorems; the `signer` fields in `Hub.Runtime`. | Not testable; the choice of SHA-256 and HMAC. |
| The origin stamps a response public only when it is the anonymous representation under the generation it carries, and never changes a resource served as immutable. | `Hub.Runtime.EdgeCache.Rendered`. | Origin tests of the cache headers against the `edge-cache` vectors. |
| Only the Hub writes placement keys. | `Hub.Runtime.Placement`. | Bucket policy review. |
| The migration lock is session-scoped. A released migration script never changes. Every migration statement is replay-safe. | `Hub.Lifecycle.Schema.apply` on a crash; one shared `Catalogue`; `apply` on a statement. | A killed-session test per engine; a check that released scripts are byte-identical; each script run twice in its test. |
| Key fingerprints derived from key material do not collide, and a retired fingerprint is never announced again. | Keys are fingerprints in `Hub.Lifecycle.Seal`. | The fingerprint function's width; a retired list checked on announce. |
| The deployment authority and the per-key guards are durable, outside SQL, never restored backwards, and compare the incarnation in the same conditional write as the effect. | `Hub.Lifecycle.Restore.Authority`. | A restore drill in which the old deployment's writes are refused. |
| While a restored deployment is reconciling, nothing else writes the store. | `reconcile` reads the store atomically. | Follows from the fence; confirmed by the same drill. |
| A cache delete request can land only while its receipt is open; after the signed delete capability's maximum age (900 s) plus the skew bound it cannot land. An upload can arrive only under an active ticket. | `close` in `Hub.Cache.Protocol` has no clock guard; `capability_dead_before_recovery` in `Hub.Cache.Objects`. | The closer waits the capability's maximum age plus the skew bound on its own clock; a provider test that an expired presigned request is refused. |
| The Hub is the only writer of a cache bucket, and a recorded provider answer is one the placement could give at that moment. | `Store` changes only by `upload` and `land` in `Hub.Cache.Protocol`; `truthful`. | Bucket policy review. |
| An operator's write-off of a leaked cache location is made against an observation that the location is empty, taken inside the write-off's own fence: no active ticket on the key and no unfinished job for the location. | `writeOff` in `Hub.Cache.Protocol` is refused unless the store is empty at that location; `write_off_needs_leak` in `Hub.Cache.Accounting`. | The write-off path issues a HEAD against the placement in the transaction that holds that fence; a test that a location still holding bytes is refused. |

These constants were chosen for the specification and not found in the code
or the design pages. Each is a proposal to be qualified before it is relied
on.

| Constant | Value | Where |
| --- | --- | --- |
| Provider timeout, continuation bound, settlement wait, receipt wait | 300 s, 300 s, 900 s, 900 s | `Hub.Effect.Timing.standard` |
| Clock skew between replicas | 5 s | `Hub.Clock.Skew.standard`, `Hub.Lease.Timing` |
| Clock skew for identity pruning and nonces | 30 s | `Hub.Iam.Timing.standard` |
| Lease margin (stop acting this long before expiry) and controller heartbeat | 30 s, 60 s | `Hub.Lease.Timing.controller` |
| Maximum claims per job, job retention | 18, 7 days | `Hub.Job.Timing.webhook` |
| Authority dispatch pause, control request future allowance | 5 s, 5 s | `Hub.Authority.Timing.standard` |
| Cache orphan grace (time an uploader has to follow an archive with its narinfo) | 7 days | `Hub.Cache.Timing.standard` |
| OCI completion-claim heartbeat | 60 s | `Hub.Oci.Upload.Timing.standard` |
| OCI action backoff cap, maximum claims, retention | 3600 s, 24, 30 days | `Hub.Oci.Actions.Timing.action` |
| Publication deadline while preparing | 24 hours | `Hub.Publish.Publication.Timing.standard` |
| Schema re-check interval | 30 s | `Hub.Lifecycle.Schema.Timing.standard` |
| Webhook posting margin and batch size | 10 s, 1 | `Hub.Control.Webhook.Posting.standard` |
| Queue redelivery bound | 4 days | `Hub.Runtime.Loops.QueueTiming.standard` |

The model uses three skew values (5 s between replicas, 30 s for identity
state, and the 4 s implied by the authority's 2 s clock uncertainty). They
are not unified; `Timing.standard_skew_within_deployment` proves only that
the authority's is within the replica bound.

## Limits

- The theorems are about the model's definitions. The vectors, not a proof,
  connect them to the implementation, and only on the inputs they list.
- The JSON encodings are fixed by the `Reference` library's readers, which
  the vectors test and nothing proves.
- **The modules are separate machines.** These joins are stated in prose or
  by construction and are not proved:
  - `Hub.Iam.Owners` and `Hub.Iam.Gate` are two views of one membership
    table, proved separately. "Revoking a refresh family revokes its backing
    token" is stated in `Refresh`, not proved as a joint step with `Gate`.
  - In `Hub.Oci`, `Upload`, `Manifest`, `Inventory`, `Purge`, `Repair`, and
    `Actions` are not proved to refine the corresponding steps of `Gc`. The
    headline theorem is about `Gc` alone, and the quota ledger is joined to
    it only in prose.
  - `Hub.Publish` cites `Hub.Lease`, `Hub.Job`, and `Hub.Effect` as the
    patterns its slot, recovery steps, and settlement instantiate, and does
    not import them. That its rows are safe across a restore or a
    mixed-version deploy is argued, not proved.
  - `Hub.Runtime` cites `Hub.Lifecycle.Versions` and `Hub.Lifecycle.Restore`
    in prose. Its table of mechanism strengths is an input: the model proves
    consequences of a table, not that a build matches it.
  - In `Hub.Upload`, the guard's check that a promotion's session row is
    `promoting` is one atomic step that stands for a signed permission. The
    token's encoding and verification are not modelled, and the guard's
    database-restore step is excluded from the composite.
  - `Hub.Authority` does not model the order "reserve at the ledger, then
    write the issuer journal" of a control operation, or a ledger and issuer
    that diverge.
  - A restored lease row can grant a generation number already used. The
    lease must be floored on restore; `Hub.Lifecycle.Restore` does not carry
    lease rows.
- **No liveness under fairness.** Every exit is `CanReach`: some run reaches
  the goal. No theorem says how long an exit takes, that a fair scheduler
  takes it, or that a waiting transaction eventually proceeds. There is no
  real-time axis, so there is no theorem of the form "a crashed holder's
  lease is taken over within its lifetime plus the skew".
- **Cryptography and hashing are parameters.** Signatures, HMAC, SHA-256,
  Argon2, PKCE, the WebAuthn ceremony, canonical encodings, and sealed-row
  encryption are identifiers, booleans, or hypotheses. A digest is a number.
- **Performance is not modelled**, nor are rate limiting, admission queues,
  or back-pressure. Rate limiting fails open and no safety theorem depends on
  it; the hard backstops are the caps of `Hub.Control.Quota`.
- **SQL.** A transaction's locks are all taken at its begin, so the model
  admits schedules a real engine would serialize; that is the safe direction
  for safety theorems. Deadlock between lock orders is not modelled. MySQL's
  transaction-level snapshot was not analysed; the compare-and-advance recipe
  does not depend on it. Set-valued updates are covered by the abstract batch
  only.
- **Effects.** A caller's request in transit to the guard is not state, so
  the receipt wait is specified and no theorem exercises it. A database
  restore can make a retired operation run again; that is key-safe and
  at-least-once for accounting. Multipart sessions are left to
  `Hub.Upload`.
- **Identity.** Restore of identity state, rolling upgrades of the claims
  format, scope reparenting, the rank ceiling for membership management,
  passwords and sign-in policy, and audit records for identity steps are not
  modelled. `Scope.parse` has vectors and no round-trip theorem.
- **Delivery.** Percent-decoding and Unicode normalization of request
  targets, endpoint origin validation, header parsing other than `Range`,
  redirects, and signed image reads are outside the model.
- **Publication.** The head has no exit of its own: no theorem says a new
  publication can always be committed. Pruning of retired publications, the
  release ledger, and channel floors is described and not modelled. A
  non-required placement catching up is not modelled.
- **Control plane.** A plan changes one resource. Nothing proves every API
  method falls in a method class. Outbox row retention and subscription
  matching are not modelled.
- **Storage authority.** Nothing here is ever pruned, so no reclaim path is
  specified for ledger receipts, SQL revisions, or backups.
- **Lifecycle.** The schema re-check interval bounds when work begins, not
  how long a transaction runs; the commit guard is what is exact. Registration
  expiry is one event standing for eviction or expiry. Pruning of the
  revocation log is not modelled.
- **Binary cache.** The safety statements hold without these; what is open
  is reclamation:
  - No reachability theorem says every orphan archive is reclaimed. The
    orphan rule is specified and its safety is proved
    (`ticketed_orphan_kept`, `apply_jobs_condemned`), and
    `collection_can_apply` reaches an applied plan that lists recorded
    orphans past their grace; that such an apply creates the orphan's job,
    and that the job ends with the archive gone, are not proved.
  - Quota is proved as a per-location implication, not as the full equation.
    `charge_explained` says every charged location holds an object, has an
    unfinished deletion job, or has a leak record, which rules out a stranded
    charge. The converse, that every stored object outside an upload in
    progress is charged exactly its size, is not proved.
  - Deletion draining with no operator (`deletion_can_drain`) is proved
    through claim expiry: the run lets every claim lapse and ends with every
    job dead and a leak record for each. That a job with a live worker
    succeeds, so that deletion drains with the bytes gone, is not proved.
  - `unrooted_can_be_collected` covers one object with no live referrer,
    under stated hypotheses: an inventoried idle cache, destructive
    collection enabled, every subscription fresh, no coverage error at the
    marker's cutoff, and no upload on the object. It reaches the tombstone
    only. The general statement for an object with live unrooted referrers,
    the discharge of those hypotheses from reachability alone, and the
    deletion of the tombstoned object's bytes are not proved.
  - No theorem says every tombstone is reaped.
  - The model has two placements. Multipart uploads and replication between
    placements are not modelled.

## Conformance vectors

`hub-model COMMAND INPUT` reads one JSON input and prints the model's answer,
computed by the definitions the theorems are about.
`formal/hub/vectors/COMMAND/` holds inputs and the model's answers for that
command: `NAME.input.json` and `NAME.expected.json`.

The second column names the programs that must reproduce the command's
vectors, as `Hub.Programs` assigns them. `aos-hub-egress` has no command of
its own; its nonce rule is specified by `Hub.Runtime.Egress` and has no
vectors.

| Command | Part that must reproduce it | What a vector fixes | Vectors |
| --- | --- | --- | --- |
| `sql-batch` | `hub-db` | Whether a checked batch commits, the failing statement and reason, and the resulting rows. | 14 |
| `sql-isolation` | `hub-db` | The outcome of a schedule of begins, commits, and aborts under both isolation levels, and whether they agree. | 12 |
| `store` | `aos-hub-worker`, `object-guard` | Provider answers to requests, read-compare-delete, the capability probe, and listing. | 14 |
| `key-guard` | `object-guard` | Which guard events are accepted, each refusal, and the final guard and provider state per key. | 14 |
| `lease` | `aos-hub` | Acquire, renew, write, release, and crash outcomes, and the acting-rule answers. | 12 |
| `epoch` | `aos-hub` | Capture, plan, apply, and mutate outcomes over the sweep instance. | 12 |
| `job` | `aos-hub` | Submit, claim, heartbeat, complete, fail, lapse, abandon, cascade, and prune outcomes. | 14 |
| `iam-allow` | `aos-hub` | One authorization decision: `allow`, the justifying grant, `tokenAllows`, `authorize`. | 14 |
| `iam-owners` | `aos-hub` | Membership and organization lifecycle steps and the guard version. | 14 |
| `iam-gate` | `aos-hub` | Gate admit or deny with its reason, interleaved with writes. | 12 |
| `iam-credentials` | `aos-hub` | Artifacts, nonces, access tokens, refresh families, sessions, device grants, and passkeys, each with its clock reading. | 19 |
| `semver` | `aos-hub` | Tag parsing and precedence. | 13 |
| `retention-requirement` | `aos-hub` | Requirement parsing, canonical text, and matching. | 14 |
| `retention-select` | `aos-hub` | `recent_releases` selection and selector unions with their refusals. | 14 |
| `route-match` | `aos-hub`, `aos-hub-worker` | Route matching and classification, hash-range partitions, the access configuration protocol, and request-time authorization. | 14 |
| `placement-read` | `aos-hub`, `aos-hub-worker` | Placement order, the failover plan, and the answer. | 14 |
| `http-evaluate` | `aos-hub`, `aos-hub-worker` | The delivery decision, response metadata, and origin failure classification. | 14 |
| `http-range` | `aos-hub`, `aos-hub-worker` | `Range` parsing and resolution. | 14 |
| `authority-admission` | `aos-hub` | SQL admission, ledger verdicts, backup and restore, and `usable` after each step. | 12 |
| `authority-ledger` | `authority-ledger` | Publish, deny, and watermark verdicts, receipts, and reservations. | 11 |
| `authority-issuer` | `authority-issuer` | Install and each journal transition with its expected and next journal, the lease, and the cutoff. | 14 |
| `authority-lease` | `object-guard` | Lease validation and denial observation against a floor. | 12 |
| `cache-roots` | `aos-hub` | Subscriptions, refresh publish, fail, and reap, leases, and retirement grace. | 14 |
| `cache-tickets` | `aos-hub` | Ticket admission and its refusals, quota reserve and release, uncertain completion, and prune rules. | 12 |
| `cache-inventory` | `aos-hub` | Inventory build, takeover, publication, the stale scan, and the orphan table. | 13 |
| `cache-gc` | `aos-hub` | The first sweep, mark, plan, and apply with their races, grace, eligibility, candidate order, and the per-candidate skip. | 14 |
| `cache-deletion` | `aos-hub` | Deletion jobs with prerequisite edges and cascade, retries, leak records and their settlement, orphans, reap, and prune order. | 15 |
| `oci-upload` | `aos-hub` | One blob upload session: chunks, claim, finish, cleanup. | 12 |
| `oci-manifest` | `aos-hub` | Link, tag, publish, delete tag, and delete manifest. | 10 |
| `oci-inventory` | `aos-hub` | Inventory builders and object writers over one placement. | 8 |
| `oci-gc` | `aos-hub` | Every step of the registry protocol. | 14 |
| `oci-delete-registry` | `aos-hub` | Writers, the provider, and the deletion operation. | 10 |
| `oci-quota` | `aos-hub` | Open, reserve, commit, release, and uncharge against a limit. | 8 |
| `oci-repair` | `aos-hub` | One repair plan, its actions, and the writers it races. | 9 |
| `upload-session` | `aos-hub` | The session row machine, and three runs of the current machine. | 10 |
| `upload-journal` | `upload-journal` | The journal's ledger, parts, markers, and turn clock. | 9 |
| `upload-complete` | `aos-hub` | The whole protocol around one final key. | 14 |
| `upload-reaper` | `aos-hub` | Reaper claims, finalization, and the cursor. | 7 |
| `upload-cleanup` | `upload-journal` | The cleanup alarm's decision, as it is and as specified. | 8 |
| `write-authority` | `aos-hub` | The authority row, effective writer, floors, and landed writes. | 12 |
| `publication-manifest` | `aos-hub` | The manifest session row and issued epochs. | 10 |
| `publication` | `aos-hub` | Publication rows, the pointer slot, and per placement the watermark, pointer, in-transit effect, and whether it is servable. | 14 |
| `index` | `aos-hub` | Index installs and artifact snapshots. | 8 |
| `channel` | `aos-hub` | Channel advances against the floor. | 7 |
| `release-chain` | `aos-hub` | Bundle stages, ledger rows, and timestamp versions. | 7 |
| `staged-release` | `aos-hub` | The staged release row through freeze, release, and prune. | 9 |
| `mirror-import` | `aos-hub` | The import row, the scheduler lease, and store, catalogue, pin, and unknown flags. | 8 |
| `plan-apply` | `aos-hub`, `aos-hub-client` | Plan, reserve, commit, expire, and prune with the answer each returns. | 13 |
| `topology-operation` | `aos-hub` | Operations, child actions, cancel, and retry. | 11 |
| `revision` | `aos-hub` | Revisioned resources, dependents, and URL reservations. | 11 |
| `outbox` | `aos-hub` | Outbox events, audit rows, and delivery rows. | 9 |
| `webhook` | `aos-hub` | Backoff, the posting rule, signature verification, and deliveries. | 13 |
| `quota` | `aos-hub` | Charges, reservations, and usage against caps. | 9 |
| `deployment` | `aos-hub`, `aos-hub-worker` | Which deployment modes are admissible, the offending mechanisms, and pairing. | 15 |
| `ingress` | `aos-hub`, `aos-hub-worker` | Envelope acceptance, each refusal, and replay of a mutation. | 14 |
| `work-plan` | `aos-hub-worker` | Executor validation of a storage work plan, each refusal, the reply bound, and the retry rule. | 18 |
| `work-result` | `aos-hub` | Acceptance of a result against current fences, each refusal, and reissue. | 14 |
| `queue-job` | `aos-hub`, `aos-hub-worker` | Deliver, claim, finish, follow-ups, redelivery, takeover, and prune. | 12 |
| `placement-scan` | `aos-hub` | Scan, replicate, drain, refute, and retire. | 13 |
| `edge-cache` | `aos-hub-worker` | Classification, hit, bypass, generation change, and outage. | 12 |
| `schema-admit` | `aos-hub`, `hub-db` | The admission decision and plan, and a replay of the migration protocol. | 14 |
| `version-negotiate` | `aos-hub`, `aos-hub-worker`, `aos-hub-client` | Negotiation outcomes, closed-schema reads, delete requests, and a rollout schedule. | 12 |
| `seal-rotate` | `aos-hub` | Rotation events and the rows no replica can decrypt. | 13 |
| `restore` | `aos-hub`, `authority-ledger` | Capture, restore, reconcile, and every incarnation's image. | 12 |
| `programs` | the project check (`tests/formal`) | The program table, compared with the modules and vector directories in the tree. | 1 |

Each command's input and output format is documented above it in its
adapter: [`Reference/Sql.lean`](../../../formal/hub/Reference/Sql.lean),
[`Storage.lean`](../../../formal/hub/Reference/Storage.lean),
[`Coordination.lean`](../../../formal/hub/Reference/Coordination.lean),
[`Iam.lean`](../../../formal/hub/Reference/Iam.lean),
[`Kernels.lean`](../../../formal/hub/Reference/Kernels.lean),
[`Lifecycle.lean`](../../../formal/hub/Reference/Lifecycle.lean),
[`Authority.lean`](../../../formal/hub/Reference/Authority.lean),
[`Cache.lean`](../../../formal/hub/Reference/Cache.lean),
[`Oci.lean`](../../../formal/hub/Reference/Oci.lean),
[`Upload.lean`](../../../formal/hub/Reference/Upload.lean),
[`Publish.lean`](../../../formal/hub/Reference/Publish.lean),
[`Control.lean`](../../../formal/hub/Reference/Control.lean),
[`Runtime.lean`](../../../formal/hub/Reference/Runtime.lean), and
[`Programs.lean`](../../../formal/hub/Reference/Programs.lean). The
`Reference` library only translates JSON; every answer comes from a model
definition.

An implementation replays every vector for its part and must produce the same
output. Most commands replay a list of steps and print, for each step,
whether it was accepted or the reason it was refused, then the final state; a
refused step changes nothing and the replay continues. A refused step fixes
something the implementation must never do. Three kinds of value in the
outputs are stand-ins and are not to be compared: confirmation hashes and
keyed hashes (the model has no SHA-256 or HMAC), and identifiers the model
numbers from zero.

Some vectors replay the current code's behavior beside the specified one, so
the difference is visible: the `rules` field of `key-guard`,
`schema-admit`, `seal-rotate`, and `restore`, the `model` field of
`upload-session`, the `unique_token` field of `oci-inventory`, and
`authority-issuer/zero-dispatch-pause-is-current-code`. The implementation
conforms when it reproduces the specified behavior.

To add a vector, write the input by hand, name it for its scenario, generate
the expected file with `hub-model COMMAND`, and review it before committing:
an expected output that is surprising means the model or the adapter is
wrong. A command's vectors cover its accepted path, every refusal reason,
each crash, retry, and replay case, and the scenario of each counterexample.
They are examples; the theorems, not the vectors, cover all inputs.

## Building and checking

`nix-build -A checks.formal.hub` builds the project, which checks every
proof and treats every warning as an error (an unfinished `sorry` proof is
one). It then runs the axiom audit, replays every vector against
`hub-model`, and checks that `Hub.Programs` lists exactly the modules under
`Hub/` and the commands under `vectors/`.

The project is `formal/hub` with three default targets: the `Hub` library,
the `HubAudit` library whose elaboration is the audit, and the `hub-model`
executable. Lean comes from `pkgs.lean4`.

To iterate, build the Lean package once and run Lake in the project:

```sh
lean=$(nix-build -A pkgs.lean4 --no-out-link)
cd formal/hub
PATH="$lean/bin:$PATH" lake build
.lake/build/bin/hub-model lease vectors/lease/takeover-fences-old-holder.input.json
```

## Changing the model

Change a definition and its theorems in the same commit as the design change
they describe, and update this page, the theorem tables, and the conformance
pages. A new platform fact becomes a definition or a theorem hypothesis, never
an `axiom`, and gets a row in the assumptions table. A new module or command
must be added to `Hub.Programs`; the build fails when the table and the tree
disagree.
