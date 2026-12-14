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
page is the guide to it. [What is proved](formal-model-theorems/README.md)
lists the modules and theorems, one page per area.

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

The library is 400 modules with 6,577 theorems (6,531 not counting rewrite
lemmas marked `@[simp]`). Its executable has 132 model commands plus
`programs`, and 1,657 checked-in vectors. The axiom audit covers 74,302
declarations. `crates/hub/aos-hub-model/tests/formal_conformance_vectors.rs`
directly replays 180 kernel vectors across 16 suites against `aos-hub-model`
(with 35 explicitly accounted skips for runtime/service-layer vectors).

The model uses only Lean's core library. It is built by the AOS
[`lean4`](../../../pkgs/toolchain/lean4.nix) package and has no Lake
dependencies, so building it never reaches the network.

## How the model is organized

The model has four layers and a table that ties them to programs.

- **Shared substrate.** Transition systems and their reachability
  (`Hub.Relation`); the recipe every protocol shares (`Hub.Machine`); fair
  runs (`Hub.Fair`); SQL checked batches, row locks,
  and what holds under each isolation mode (`Hub.Sql`); one object-store
  placement (`Hub.Store`); effects whose outcome may be unknown
  (`Hub.Effect`); clocks with no shared time and the deployment's one skew
  bound (`Hub.Clock`); and three patterns every protocol instantiates: the
  fenced lease (`Hub.Lease`), the epoch-fenced collector (`Hub.Epoch`), and
  the durable job (`Hub.Job`).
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

Each area with more than one file has a root module (`Hub.Sql`, `Hub.Cache`,
`Hub.Oci`, `Hub.Publish`, `Hub.Iam`, `Hub.Upload`, `Hub.Control`,
`Hub.Runtime`, `Hub.Authority`, `Hub.Lifecycle`, `Hub.Delivery`,
`Hub.Retention`, `Hub.Effect`, `Hub.Lease`, `Hub.Epoch`, `Hub.Job`) that
declares nothing and whose opening comment is the area's module map. Start an
area there.

### Programs

| Program | Role | Must never | Modules | Commands |
| --- | --- | --- | --- | --- |
| `aos-hub` | The application service: authorization, publication, indexing, retention, garbage collection, uploads, the control plane, and every database decision. Runs as the native server and, in a Worker-only deployment, in the Worker's execution shards. | Write a managed object key, sign an execution lease, or sign as a registry maintainer. | 329 | 113 |
| `aos-hub-worker` | Edge ingress and storage executor: classifies and proxies public requests, serves eligible cached and object responses, validates storage work plans, and returns bounded evidence to the service. | Commit to the database, write a managed object key, sign an execution lease, sign as a registry maintainer, or unseal a database secret. | 30 | 12 |
| `hub-db` | Runs checked batches and schema migration: the native SQL engine adapter, or the `HubDb` Durable Object in a Worker-only deployment. | Write a managed object key, sign an execution lease, sign as a registry maintainer, unseal a database secret, hold an object-store credential, or accept a public request. | 12 | 8 |
| `object-guard` | Serializes every visible change to one physical object key: persists the intent, dispatches to the provider, records the receipt and incarnation, replays terminal receipts, and settles unknown outcomes. | Commit to the database, sign an execution lease, sign as a registry maintainer, unseal a database secret, or accept a public request. | 15 | 5 |
| `authority-ledger` | Records, outside the database, the published admission of each physical storage authority and the deployment incarnation, one immutable receipt per generation. | Commit to the database, write a managed object key, sign an execution lease, sign as a registry maintainer, unseal a database secret, hold an object-store credential, or accept a public request. | 5 | 2 |
| `authority-issuer` | Signs short-lived execution leases for one physical storage authority while it is admitted, and retains the largest expiry and sequence it ever issued. | Commit to the database, write a managed object key, sign as a registry maintainer, unseal a database secret, hold an object-store credential, or accept a public request. | 5 | 1 |
| `upload-journal` | Retains one direct upload's grants, part reports, freeze and abort markers, and effect ledger, and deletes itself only when nothing is unresolved. | Commit to the database, write a managed object key, sign an execution lease, sign as a registry maintainer, unseal a database secret, or accept a public request. | 3 | 2 |
| `aos-hub-egress` | Makes outbound HTTP calls for a Worker deployment over validated, pinned addresses, and accepts each request nonce once across replicas. | Commit to the database, write a managed object key, sign an execution lease, sign as a registry maintainer, unseal a database secret, or hold an object-store credential. | 2 | 1 |
| `aos-hub-client` | The `aos hub` command line client and the browser console: plans and applies reviewed changes, signs in, and uploads parts with the capabilities it is granted. | Commit to the database, write a managed object key, sign an execution lease, unseal a database secret, hold an object-store credential, or accept a public request. | 6 | 2 |

A further 37 modules are shared: the roots and the patterns every program
builds on. The table's own theorems state the separation of duties: exactly
one program, the object guard, may make a visible change to a managed object
key (`one_visible_writer`); exactly one, the lease issuer, may sign execution
leases (`one_lease_signer`); exactly one, the Hub service, may unseal
database secrets (`one_secret_unsealer`); only the service and the database host may
commit to the database (`sql_committers`); the only program that may sign as
a registry maintainer is the client, with its user's own keys, so no program
of the Hub's own deployment can (`no_registry_signer`); the Worker can
neither commit to the database, sign a lease, nor unseal a database secret
(`worker_decides_nothing`); and the ledger holds no database, managed-key,
provider-credential, or lease-signing capability (`ledger_isolated`). The
Hub is a transport and an index and never a trust root. An implementation
conforms when each program reproduces every vector of the commands listed
for it. Inside the model, `every_command_covered` proves every model command
is listed for some program. Module and command names in the table are
strings, so the build compares them with the tree: a module is assigned to a
program or to the shared list, and a command to a program, or the check
fails.

### The recipe of a protocol module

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
   that reaches a bad state. Where a module has a `Rules` or `Policy`
   structure, the weaker protocol is the same machine with one switch off,
   and the vectors replay both.

A pure kernel is a total function with theorems and no state.

To read the model, follow the order in `Hub.lean`: `Hub.Relation` and
`Hub.Base`; then the patterns (`Hub.Sql`, `Hub.Store`, `Hub.Effect`,
`Hub.Clock`, `Hub.Lease`, `Hub.Epoch`, `Hub.Job`), whose root modules carry
the design prose; then the kernels, the protocols, `Hub.Lifecycle`, and
`Hub.Programs`. After the patterns each area stands alone. Every
module opens with a comment that states its design, what backs each guard,
what it assumes, and a list of its theorems.

### Composite machines and refinement

There is no single state machine over every module. Within an area, the
model composes machines where a guarantee spans them, and proves each smaller
machine is a view of the larger one, so a theorem proved of a part holds of
the whole. Four areas have one composite machine. The others are joined by
the theorems named here, and [Limits](#limits) lists the joins that are still
argued in prose.

| Area | Composite | What is proved to refine or project |
| --- | --- | --- |
| Binary cache | `Hub.Cache.Protocol`: tickets, inventory, roots, mark, plan, apply, deletion, reap, and prune are events of one step relation. | Replication and multipart are layers over it: the pipeline state of a reachable layer state is reachable (`cache_reachable` in `Hub.Cache.ReplicateInvariant` and in `Hub.Cache.MultipartInvariant`), so every pipeline theorem carries over. Deletion jobs are `Hub.Job` rows (`job_step` in `Hub.Cache.Accounting`). |
| OCI registry | `Hub.Oci.Registry`: one registry with its write requests in flight and the rows of every mechanism; `Hub.Oci.Run` is the same machine made executable from the empty registry. | Each mechanism is joined to the registry in a `Refine` module (`Hub.Oci.RefineUpload`, `RefineManifest`, `RefineInventory`, `RefinePurge`, `RefineQuota`, `RefineRepair`, `RefineActions`), whose theorem `refines` says the joined machine refines the registry with requests in flight (`Hub.Oci.Wire`), which refines the collection protocol (`Hub.Oci.Gc`). The composite is assembled from the joined machines through `Hub.Oci.Join`, and its invariant is `Good.reach`. |
| Direct upload | `Hub.Upload.Whole`: any number of sessions and final keys, the per-key guard of `Hub.Effect`, staging uploads, the slot pool, signed tokens, backups, and restore. | The per-key guard and the staging lifecycle are projections by construction (`guard_refines`, `life_refines` in `Hub.Upload.WholeRefine`); the restore model is a projection by proof (`restore_refines` in `Hub.Upload.WholeRestore`). The native runtimes are sequences of its steps (`native_refines` in `Hub.Upload.WholeNative`). |
| Publication | `Hub.Publish.Registry`: write authority, manifest sessions, publications with slot and watermarks, the index, a channel, the release chain, and a staged release in one state. | A registry run is a run of its publication rows (`pub_star` in `Hub.Publish.RegistryLivenessSteps`). The pointer slot, manifest session, and mirror scheduler are proved instances of `Hub.Lease` (`slot_simulates`, `session_simulates`, `scheduler_simulates`), recovery of a failed publication of `Hub.Job` (`recovery_simulates_job`), and the pointer and mirror writes of the per-key guard (`pointer_simulates_guard`, `mirror_simulates_guard`). |
| Authorization and identity | `Hub.Iam.Joined`: the identity machine, refresh families, sessions, device grants, artifacts, access tokens, owners, and passkey counters. | `refines_identity`, `refines_owners`, `refines_refresh`, `refines_sessions`, `refines_devices`, `refines_artifacts`, `refines_tokens` (`Hub.Iam.Joined`), with the coupling invariant `coupled` (`Hub.Iam.JoinedCoupling`). |
| Storage authority | Two: `Hub.Authority.Control` (database rows, ledger, issuer, backups) and `Hub.Authority.KeyGuard` (the verifier floor with the per-key guard), joined by `Hub.Authority.System`. | `issuer_run` (`Hub.Authority.Control`), `effect_step` and `verifier_step` (`Hub.Authority.KeyGuard`), `control_run` and `key_run` (`Hub.Authority.System`). |
| Lifecycle | Two: `Hub.Lifecycle.Fleet` (schema and registration) and `Hub.Lifecycle.RestoreSystem` (data, a lease, an epoch-fenced resource, a job table). | Projection theorems `schema_reach`, `registration_reach` (`Hub.Lifecycle.Fleet`) and `data_reach`, `lease_reach`, `epoch_reach`, `jobs_reach` (`Hub.Lifecycle.RestoreSystem`). |

The SQL, effects, coordination, kernel, control-plane, and runtime areas have
no composite. Their machines are joined pairwise where a property needs it,
for example `runBatch_eq_run` (`Hub.Sql.Rows`), `System.fence_ends`
(`Hub.Effect.System`), `outbox_run_lifts` (`Hub.Control.AuditComplete`),
`guard_run` (`Hub.Runtime.Mutation`), and `pair_is_negotiation`
(`Hub.Runtime.Negotiation`).

### Fairness and timed bounds

Most exits are reachability: `CanReach` says some run reaches the goal and
promises no schedule. Three patterns go further.

- **Fair runs.** `Hub.Fair` defines a run (an infinite sequence of steps and
  stutters), weak fairness of an action (it is not enabled forever without
  being taken), and two proof rules, `Ranking.eventually` and
  `Pursuit.eventually`: given a measure that the helpful action decreases, the
  goal is reached on every run on which the named actions are weakly fair.
  `Ranking.canReach` shows the same record also yields the reachability exit,
  so a fairness theorem is never vacuous.
- **Fair exits.** An orphaned lease is acquired again when time passes and
  one replica keeps trying (`reacquired_eventually` in `Hub.Lease.Timed`). A
  job that has left the blocked phase reaches a terminal phase when time
  passes, one worker keeps claiming, and claims keep being resolved
  (`finishes_eventually` in `Hub.Job.Timed`); a blocked job starts when its
  prerequisites finish and the scheduler runs (`blocked_finishes_eventually`
  in `Hub.Job.Scheduled`). A pending intent at an object key is settled when
  the guard's recovery loop runs and its clock advances (`pending_settles`
  in `Hub.Effect.Fair`).
- **Timed bounds.** In the timed systems each actor has a clock and every
  clock advances together. A lease nobody renewed can be taken over by every
  actor `ttl + skew` seconds after the renewal and by none before
  `ttl - skew` (`takeover_by`, `takeover_not_before` in `Hub.Lease.Timed`).
  A job's next attempt can start no later than `lease + backoff + skew`
  after its claim (`next_attempt_by` in `Hub.Job.Timed`). A pending intent
  may be settled exactly from dispatch plus the settlement wait
  (`settle_refused_before`, `settle_allowed_after`, `settle_enabled_by` in
  `Hub.Effect.Fair`).

A timed bound says when an action becomes enabled. How soon the enabled
action is taken is the period of the implementation's timer, which weak
fairness stands for. The other areas instantiate these patterns and state
their own exits as reachability.

### One skew bound

A deployment has one bound on how far two replicas' readings of one instant
differ: `Hub.Clock.Skew.standard`, 5 seconds. `Hub.Clock.Deployment` states
the rule for every other constant. A constant that *assumes* agreement must
be at least the bound (a larger value is sound and slower); a constant that
*establishes* agreement must be at most it. `Skew.Valid` is the list of
inequalities the lease, job, and settlement timings need, proved for the
deployed constants by `Skew.standard_valid`, and the `clock-skew` command
reports each one a configuration violates.

- The identity margin of 30 seconds assumes more than the bound
  (`identity_assumes` in `Hub.Clock.Deployment`, `margin_covers_platform` in
  `Hub.Iam.Reuse`).
- The storage authority's 4 seconds, twice its 2 second clock uncertainty,
  establishes less (`authority_establishes` in `Hub.Clock.Deployment`,
  `Timing.standard_skew_within_deployment` in `Hub.Authority.Timing`).
- The cache timing and the claims rollout window take the bound by
  definition.

Fenced safety assumes nothing about clocks. The bound is used where an
effect cannot be fenced, for pruning, and for liveness.

### SQL: lock order and three isolation modes

One database transaction is one atomic event of a protocol. `Hub.Sql` says
when that is sound on each engine the Hub runs on.

- **Serializable.** One transaction at a time: SQLite and a Durable Object.
  Everything carries over.
- **Statement snapshot.** Each statement reads a snapshot taken when it
  starts: PostgreSQL READ COMMITTED. Every backing but an unprotected read
  carries over (`snapshot_invariant`, `guarded_serial` in
  `Hub.Sql.Isolation`).
- **Transaction snapshot.** Every plain read of a transaction comes from one
  snapshot, and locking reads see the newest committed rows: MySQL
  REPEATABLE READ. Compare-and-swap, unique keys, and a guard row both
  parties advance carry over with plain reads; a guard backed by a locked row
  carries over only when the guarded read is a locking read (`invariant`,
  `serial`, and the counterexample `lockFirst_stale_view` in
  `Hub.Sql.Repeatable`). `portable` is the check that a guard list holds on
  all three.

Row locks are taken statement by statement in `Hub.Sql.Locks`, which models
waiting, deadlock, and the detector. Transactions that take their locks in
one global order never deadlock (`ordered_no_cycle`), and a deadlock victim's
blind retry commits at most once (`retry_commits_once`). The Hub's order is
`hubRank` in `Hub.Sql.LockOrder`: the organization's usage row, then the
cache's or registry's state row, then the rows that state row guards, in key
order. The cache adopts the lock-first rule: a transaction whose guards read
another table locks the collection-state row in its first statement
(`lockFirst_exclusive`).

Each protocol module proves `guards_backed` for its own transactions. That
its transactions follow the lock order, and that its guards are portable to
the transaction snapshot, is proved for the cache's apply and ticket-begin
shapes only; see [Limits](#limits).

### Restore

A restore from backup is one event, never a sequence of per-table steps, and
state outside the database decides what a restored row may still do.

- `Hub.Lifecycle.RestoreSystem` installs a backup of the data, a lease, an
  epoch-fenced resource, and a job table in one step. The data comes back
  under a new deployment incarnation in reconciling mode. The lease
  generation and the epoch are raised to floors supplied from outside the
  database, and the job table is stamped with the new incarnation. A floor
  that is too low refuses the whole restore. `restore_fences_all` proves that
  no lease grant, collector capture, or job claim handed out before the
  restore is accepted after it. `Hub.Lifecycle.Floor` says where a floor
  comes from: a ceiling reserved outside SQL, or the incarnation in the high
  part of the value.
- Reconciliation is led by the state outside SQL, not by the restored rows
  (`served_is_published` in `Hub.Lifecycle.ReconcileInvariant`); the
  counterexample `sql_led_reconcile_revives_withdrawn` shows a reconcile led
  by the rows serving a publication withdrawn after the backup.
- The protocol areas restore the same way with their own fence. Publication
  restores a registry, mints an incarnation, and floors generations against
  receipts kept outside the database (`serving_invariant`,
  `seen_never_backward` in `Hub.Publish.RegistryRestoreSafety`). Direct
  upload restores the tables and leaves each key's guard, whose books only
  move forward (`book_moves` in `Hub.Upload.WholeTokens`). Identity keeps
  its revocation log outside the database and accepts nothing until the
  whole log is applied (`retired_never_accepted` in `Hub.Iam.Restore`). The
  runtime names the incarnation in the scan claim token and the ingress
  envelope (`restore_fences_earlier_claims` in `Hub.Runtime.Restore`). The
  storage authority refuses a database behind the ledger
  (`restored_image_cannot_reopen` in `Hub.Authority.Reconcile`), and the
  per-key guard charges a re-run once (`rerun_charged_once` in
  `Hub.Effect.Accounting`).

## The longevity rules

Every protocol is held to these ten rules. Each is stated with theorems that
establish it; [What is proved](formal-model-theorems/README.md) has the rest.

| Rule | Established by |
| --- | --- |
| **Every durable record has a reachable exit.** Each row, lock, fence, and session has a terminal or retired state that some run of allowed steps reaches from every reachable state. | `claimed_can_exit` (`Hub.Job.Liveness`): a claimed job whose owner died is reclaimed or lapses. `Reached.applying_run_can_complete` (`Hub.Oci.RunExitActions`): a collection run that holds the registry lock can always be finalized. `session_can_finish` (`Hub.Upload.WholeLiveness`): every upload session ends, restores included. `can_publish` (`Hub.Publish.RegistryLiveness`): a registry can always publish again. |
| **Every lease is fenced in the step it protects, and it expires.** The token is compared in the transaction of the protected write. A lease that only gates admission is not exclusion. | `fenced_out` (`Hub.Lease.Invariant`): after a takeover no earlier token commits a write. `reacquirable` (`Hub.Lease.Invariant`) and `takeover_by` (`Hub.Lease.Timed`): the lease can be acquired from any state, and within its lifetime plus the skew once nobody renews it. Counterexamples `admission_only_double_write` and `no_expiry_stuck` (`Hub.Lease.Counterexample`). |
| **An unknown outcome fences its key until it is settled, and it can always be settled.** Never by timeout or by observing absence alone: settlement needs a stated bound on late arrival and an observation that identifies the attempt. | `settle_sound` and `settle_reads_truth` (`Hub.Effect.Invariant`): after settlement nothing in flight can land, and settlement reads the truth. `fence_ends` (`Hub.Effect.Invariant`) and `pending_settles` (`Hub.Effect.Fair`): the fence can always be cleared, and is cleared on every fair run. Counterexamples `fence_expiry_overwrites` and `early_settle_deletes_successor` (`Hub.Effect.Counterexample`). |
| **Every transaction guard is backed, so it holds under snapshot isolation.** A guard is a compare-and-swap on a row the transaction writes, a unique key, a locked row, or a shared guard row both parties write. An unbacked "no such row" check on another table is not safe on PostgreSQL READ COMMITTED, and a locked-row guard needs a locking read on MySQL. | `snapshot_invariant` and `guarded_serial` (`Hub.Sql.Isolation`), `invariant` and `serial` (`Hub.Sql.Repeatable`): under the discipline, every atomic-step invariant holds after every snapshot run. Counterexamples `writeSkew_reached` (`Hub.Sql.WriteSkew`) and `lockFirst_stale_view` (`Hub.Sql.Repeatable`). Each protocol module's `guards_backed`. |
| **Retired state is prunable, and pruning never removes what a safety check needs.** | `prune_keeps_live` (`Hub.Job.Invariant`): a prune removes only terminal rows no other row needs. `Nonce.accepted_once` (`Hub.Iam.Artifacts`): no request is accepted twice with pruning at any time. `cited_not_prunable` (`Hub.Control.Audit`). `references_resolve` (`Hub.Publish.RegistryUpkeepSafety`): no reference names a pruned publication. `reclaim_reachable` (`Hub.Authority.ControlExits`). Counterexample `pruned_releasing_loses_release` (`Hub.Publish.Staged`). |
| **Mixed versions fail closed.** During a rolling deploy old and new binaries, plans, and keys overlap; whatever a component does not understand is refused, and nothing else fails. | `commits_in_range` (`Hub.Lifecycle.SchemaInvariant`): every commit saw a schema its binary serves. `start_excludes_only_stopped` (`Hub.Lifecycle.Fleet`): the minimum serving generation never passes a replica that can still commit. `withdrawn_family_fails_closed` (`Hub.Lifecycle.Versions`). `mixed_fleet_fails_closed` (`Hub.Iam.Claims`). `rows_decryptable` (`Hub.Lifecycle.SealInvariant`): every sealed row stays decryptable by every serving replica through a rotation. |
| **Restored state cannot act with authority it lost.** | `restore_fences_all` (`Hub.Lifecycle.RestoreSystem`): one restore fences every lease grant, capture, and claim handed out before it. `writes_never_interleave` and `revoked_never_accepted` (`Hub.Lifecycle.RestoreInvariant`). `restored_image_cannot_reopen` (`Hub.Authority.Reconcile`). `retired_never_accepted` (`Hub.Iam.Restore`). |
| **There is no shared clock.** Every `now` is one actor's own reading. Fenced safety assumes nothing about clocks; one named skew bound is used only where an effect cannot be fenced, and for liveness. | `fenced_out` (`Hub.Lease.Invariant`) and `older_never_follows_newer` (`Hub.Authority.Verifier`) have no clock hypothesis. `liveForAll_not_expired` (`Hub.Clock`) and `no_takeover_while_acting` (`Hub.Lease.Acting`) state exactly what the bound buys. `Skew.standard_valid` (`Hub.Clock.Deployment`). |
| **Accounting is exact.** Quota, reservations, and reference counts are charged and released exactly once on every path, including crash and retry. | `quota_exact` (`Hub.Cache.Residual`): the committed counter is exactly stored bytes, open leak records, deletions landed and not recorded, and uploads in progress. `quota_joined` (`Hub.Oci.Registry`). `conservation` and `released_once` (`Hub.Control.Quota`). `quota_settles_once` (`Hub.Upload.Session`). `rerun_charged_once` (`Hub.Effect.Accounting`). |
| **A crash anywhere converges on retry.** A crash between any two effects leaves a state from which retrying the same operation converges without a second logical commit. | `Batch.commit_idempotent` (`Hub.Sql.Batch`). `retry_commits_once` (`Hub.Sql.Locks`). `commit_retry_reads_result` (`Hub.Control.PlanInvariant`). `resend_is_replay` (`Hub.Runtime.Mutation`). `finish_applies_whole_script` (`Hub.Lifecycle.SchemaInvariant`). |

## Modules

Module names are relative to `formal/hub/`; `Hub.Sql.Batch` is
`Hub/Sql/Batch.lean`. The per-module tables are in
[What is proved](formal-model-theorems/README.md): each area page lists every
module of the area with what it specifies and its headline theorems. This
table is the map.

| Area | Modules | Theorems | Start from | Headline guarantees |
| --- | --- | --- | --- | --- |
| [SQL transactions and foundations](formal-model-theorems/sql.md) | 13 | 165 | `Hub.Relation`, then `Hub.Sql.Guard` | A transaction whose guards are all backed is one atomic step under statement-snapshot and transaction-snapshot isolation (`snapshot_invariant`, `serial`). One lock order rules out deadlock (`ordered_no_cycle`). A checked batch is all-or-nothing and idempotent under re-send (`Batch.commit_idempotent`). |
| [Object store and effects](formal-model-theorems/effects.md) | 11 | 153 | `Hub.Effect` | At most one request can still take effect at a key, and settlement reads the truth (`one_at_a_time`, `settle_reads_truth`). Every pending intent is settled on a fair run (`pending_settles`). An operation is dispatched at most once with requests delayed and duplicated (`Transit.dispatched_once`). |
| [Clocks, leases, epochs, and jobs](formal-model-theorems/coordination.md) | 20 | 239 | `Hub.Lease` | After a takeover no earlier token commits a write, whatever the clocks read (`fenced_out`). Every plan a collector applied was valid for the resource it was applied to (`applied_plans_valid`). A job that left the blocked phase finishes on every fair run (`finishes_eventually`). |
| [Authorization and identity](formal-model-theorems/iam.md) | 38 | 692 | `Hub.Iam` | Every organization has a live human owner and every admission is sound, of one membership table (`owned_and_sound`). A revocation ends every dependent row in the same transaction (`coupled`). No credential carries a permission its minter lacked (`credentials_within_minter`), and no membership step creates authority beyond the actor's ceiling (`membership_step_no_new_authority`). |
| [Retention and delivery kernels](formal-model-theorems/kernels.md) | 30 | 500+ | `Hub.Retention`, `Hub.Delivery` | Two origins holding the same verified representation give the same HTTP decision (`protocol_equivalent`). A response is served only from an eligible placement in the route's policy (`served_eligible`). Equal selector digests mean equal selections (`same_digest_same_selection`). |
| [Lifecycle](formal-model-theorems/lifecycle.md) | 22 | 358 | `Hub.Lifecycle` | One restore fences everything handed out before it (`restore_fences_all`). A restore neither loses nor revives a publication (`served_is_published`). The minimum serving generation never passes a replica that can still commit (`start_excludes_only_stopped`). |
| [Binary cache](formal-model-theorems/cache.md) | 34 | 500+ | `Hub.Cache` | Nothing live, and nothing an upload fences, is deleted (`rooted_object_kept`). Every served narinfo has its whole closure stored on that placement (`served_closure_present`). Every unrooted object is reclaimed, bytes included, and quota is exact (`unrooted_can_be_reclaimed`, `quota_exact`). |
| [OCI registry](formal-model-theorems/oci.md) | 20 | 300+ | `Hub.Oci` | Nothing reachable from a root is deleted (`reachable_present`). Every applying collection run has an exit (`applying_can_complete`). |
| [Direct upload](formal-model-theorems/upload.md) | 28 | 450+ | `Hub.Upload` | A committed session has its admitted bytes at its final key (`committed_holds_admitted`). One writer per final key. Every session can end with its slot returned and its staging gone or recorded as a leak. |
| [Publication](formal-model-theorems/publication.md) | 47 | 750+ | `Hub.Publish` | Everything a reader can discover about a registry is whole (`nothing_partial_discoverable`). A registry can always publish again (`can_publish`). A surface never has two writers (`land_only_at_observed`). |
| [Control plane](formal-model-theorems/control.md) | 21 | 350+ | `Hub.Control` | A reviewed plan takes effect at most once, as reviewed, over a set of resources (`applied_at_most_once`, `commit_is_what_was_reviewed`). A superseded controller cannot write (`reclaim_fences_children`). |
| [Runtime](formal-model-theorems/runtime.md) | 23 | 360+ | `Hub.Runtime` | A multi-process deployment is admissible only when every exclusion mechanism in play is fenced (`admissible_multi_fenced`). Shared HMAC secrets rotate with zero downtime (`zero_downtime_cutover`, `retired_never_verifies`), and asymmetric Worker-vs-Native rolling deploys converge without deadlock (`worker_first_rollout_converges`, `native_first_rollout_converges`). |
| [Programs](formal-model-theorems/README.md#programs) | 1 | 10 | `Hub.Programs` | Program-to-module and command-to-vector table completeness (`every_command_covered`, `every_program_specified`, `shared_apart`, `modules_distinct`). |

Beside the library, `HubAudit` fails the build when any `Hub` declaration,
private helpers included, depends on an axiom other than Lean's standard
three. `Reference` holds one JSON adapter per area; it translates only,
decides nothing, and is not audited. `Main` is `hub-model`, the executable
reference model.

## What is proved

[What is proved](formal-model-theorems/README.md) lists the theorems an
implementation relies on: the headline theorems across areas, and one page
per area with every module, its headline theorems, the exits, and the
counterexamples. Each module's opening comment lists the rest.

## Assumptions

The model takes platform facts as given. Each is a definition, a field of a
`Timing` structure with a `Valid` predicate, or a named hypothesis of the
theorems that use it. None is an axiom, so the audit keeps every assumption
visible in a theorem's statement. An implementation must confirm each one
with a test against the real system.

[Platform assumptions](formal-model-assumptions.md) lists every one by area,
with where the model relies on it and how an implementation confirms it, and
the constants the specification chose. These are the ones most theorems rest
on:

- A provider request dispatched at guard time `t` takes effect by
  `t + providerTimeout + continuation` or never (`Hub.Effect.Guard`). It is
  the only assumption the per-key guard's safety uses, and without it no
  settlement is sound (`unbounded_latency_overwrites`).
- Every writer of a managed key goes through that key's one guard, and only
  the Hub writes its buckets.
- A transaction is all-or-nothing. Snapshot isolation re-validates a
  compare-and-swap, a unique key, and a row lock, and nothing else; on MySQL
  a locked-row guard is read by a locking read (`Hub.Sql.Isolation`,
  `Hub.Sql.Repeatable`).
- Two replicas' readings of one instant differ by at most the deployment's
  skew bound (`Hub.Clock.Skew.standard`). Fenced safety does not use it.
- The state that fences a restore lives outside the database and is never
  restored backwards: the per-key guards, the authority ledger and issuer
  journal, the deployment incarnation, reserved ceilings, the revocation
  log, and a registry's receipts.
- For a fair exit, the named loop keeps running: an action is not enabled
  forever without being taken (`Hub.Fair`).
- Signatures are unforgeable and digests collision-free on the values in
  play.

## Limits

These are the things the model does not say today. Each area's theorems page
states what is proved; this list is what is open.

**Across the model**

- The theorems are about the model's definitions. The vectors, not a proof,
  connect them to the implementation, and only on the inputs they list.
- The JSON encodings are fixed by the `Reference` library's readers, which
  the vectors test and nothing proves.
- There is no single machine over every area. An area's composite is joined
  to another area's only where named in
  [Composite machines and refinement](#composite-machines-and-refinement).
- Fair and timed exits exist for the lease, the job, and the per-key guard.
  Every other exit is reachability: no theorem says a fair scheduler takes it
  or how long it takes, and none says a waiting transaction eventually
  proceeds.
- Cryptography and hashing are parameters. Signatures, HMAC, SHA-256, the
  password hash, PKCE, the WebAuthn ceremony, and sealed-row encryption are
  identifiers, booleans, or hypotheses. A digest is a number. The canonical
  bytes of a plan and of a webhook delivery are specified
  (`Hub.Control.Canonical`); other wire encodings are not.
- Performance is not modelled, nor are rate limiting, admission queues, or
  back-pressure. Rate limiting fails open and no safety theorem depends on
  it.
- Seven skew constants are the literal 5 with no theorem tying them to
  `Hub.Clock.Skew.standard`: in `Hub.Control.Webhook`, `Hub.Runtime.Egress`,
  `Hub.Runtime.Ingress`, `Hub.Runtime.Loops`, `Hub.Runtime.WorkPlan`,
  `Hub.Upload.Session`, and `Hub.Lifecycle.Registration`.
- No protocol area's restore module imports `Hub.Lifecycle.RestoreSystem`.
  Publication and the runtime are joined to the older fence machine
  `Hub.Lifecycle.Restore`; identity and direct upload agree with it by
  construction and prose. The cache, the OCI registry, and the control plane
  have no restore event.

**SQL**

- Per-protocol obligations are not discharged: no protocol module proves a
  `Discipline`, the lock order, or `portable` for its own transactions. Only
  the cache's apply and ticket-begin shapes are checked against the lock
  order and the transaction snapshot.
- `Hub.Sql.Isolation` takes a transaction's locks at its begin, which admits
  schedules a real engine would serialize; `Hub.Sql.Locks` takes them
  statement by statement, and the two are joined for lock-first transactions
  only (`lockFirst_serial`).
- Only exclusive row locks on named rows are modelled. Gap and next-key
  locks, shared locks, and table locks are not, so a deadlock through an
  InnoDB gap lock is outside `ordered_no_cycle`.
- No theorem says a particular lock waiter eventually proceeds.
- PostgreSQL REPEATABLE READ and SERIALIZABLE have no mode of their own.
  Set-valued filters are value, version, and key membership on one table.

**Object store and effects**

- Requests in transit to the guard are modelled for one key; the many-key
  system is not restated over them.
- The recovery loop has no time bound, only weak fairness.
- No exit theorem says every receipt can be retired, and no bound ties
  retirement to the oldest restorable backup. A restore can cause a second
  provider write; accounting stays exact.
- Conclusive provider rejections, version history on versioned buckets, and
  loss of an object by the provider are not modelled.

**Clocks, leases, epochs, and jobs**

- Clock drift as a rate is not modelled: clocks differ by a fixed offset
  within the bound.
- No theorem covers a whole dependency graph of jobs; the fair exit is per
  job, given that its prerequisites finish.
- The epoch collector has no fair exit: a collector can lose every race. The
  collection gate that would prevent it is a design note.
- The unfenced effect is a hypothesis of `Hub.Lease.Acting`, not a model.

**Authorization and identity**

- The membership ceiling (`Hub.Iam.Ceiling`) is not a guard of the identity
  machine, so "no membership step creates authority" is not proved of
  `Hub.Iam.Joined`.
- The password, sign-up, nonce, restore, and claims machines are not joined
  to the composite.
- Identity linking at sign-in, public registries that bypass authentication
  for reads, transfers of a scope between organizations, and device-poll
  rate limiting are not modelled.

**Retention and delivery kernels**

- Normalization is a parameter with a validity contract; full Unicode NFC
  tables and IDNA conversion of endpoint hosts are not in the model.
- DNS resolution and connection pinning are assumed: the model judges an
  answer, not the socket.
- The route and visibility configuration protocol is not joined to
  `Hub.Sql`, and selector roots are not joined to the cache's root lifetime.

**Lifecycle**

- Schema content is not modelled: a script is a count of statements.
- The joined schema and registration machine has no exit theorem of its own.
- `Hub.Lifecycle.RestoreSystem` holds one lease, one epoch-fenced resource,
  and one job table as representatives. Credentials are not in it. Rows of
  the protocol areas that are none of its classes must be classified by each
  area.
- Object bytes, partial listings, the order "store write then SQL commit",
  and cloning a deployment under a new identity are not modelled.
- Key-rotation membership rows have no timed expiry.

**Storage authority**

- `Hub.Authority.System` has one key; many keys appear only beside the
  issuer alone (`Hub.Authority.Exits`).
- The composite starts installed: reservation, installation, attach, and
  clock sessions (`Hub.Authority.Lifetime`, `Hub.Authority.Continuation`)
  and the issuer's receipt store (`Hub.Authority.Reclaim`) are separate
  machines.
- No theorem says `Hub.Authority.Control` refines `Hub.Authority.Reconcile`.
- Evidence validation of an admitted decision, the key-prefix scope of a
  lease, removal of a key's guard record, and mixed-version rollout of the
  lease format are not modelled.

**Binary cache**

- Repair of a whole store path is proved from a calm cache, and a calm cache
  is reachable from every reachable state, but the two are not joined into
  one statement (`closure_can_be_repaired`, `can_become_calm`).
- The replication and multipart layers are not composed with each other.
- The multipart completing path is proved from a ready row, not from a
  creating row.
- The pipeline's delete receipt closes with no clock guard; that a delete
  cannot land after its signature expired is a platform assumption.
- Adding or removing a placement of a running cache, a provider losing
  bytes, parallel fan-out of one key to several placements, and narinfo
  signatures are not modelled.

**OCI registry**

- The confirming exit `Reached.run_can_confirm` is conditional on an orderly
  plan and a staffed job table, and neither is proved of every reachable
  registry.
- Several exits keep hypotheses that are not composed away:
  `Reached.empty_registry_can_delete` assumes a retired, unlocked registry
  with no object, and `completing_session_can_finish` assumes the canonical
  object written.
- "Nothing in progress after deletion" does not cover inventory builds,
  which have no terminal phase.
- The job table's submit, release, cascade, and prune are not joined; tag
  history roots are not tied to the history table; there is one registry and
  no cross-registry mount.

**Direct upload**

- A native runtime whose restore rewinds the per-key ledger with the session
  rows is excluded by assumption.
- When a closure record or a journal tombstone may be deleted is not
  modelled; the model keeps both.
- The journal's ledger and turn clock, the cleanup alarm, and the reaper's
  schedule are separate models, not projections of `Hub.Upload.Whole`.
- Reclaiming a recorded leak is proved for the staging lifecycle alone.
- The token's wire encoding and byte arithmetic of quota are not modelled.

**Publication**

- The mirror import row and the snapshot rows are outside
  `Hub.Publish.Registry`. The upkeep, placements, and restore layers are
  each over the composite or over `Hub.Publish.Upkeep`, not over each other.
- Liveness of the ledger-advance path of a channel is not proved; `can_publish`
  advances the channel by the indexer's projection.
- On restore, the channel row version and the slot, session, and scheduler
  epochs are fenced by incarnation only, not floored, and the index roster
  floor is not raised by reconciliation.
- Reclaiming copied objects and the presence records of removed placements
  is not modelled. A stage row takes one revision.

**Control plane**

- The outbox, its retention, and subscription matching keep three separate
  states with one linking theorem; none is joined to webhook delivery or to
  the plan protocol.
- That the method table covers the API is by generation from the API
  manifest, not a theorem; whether a handler honors the fields its class
  requires is not modelled.
- Restore, mixed-version operation, and migration of control-plane tables
  are not modelled.
- Commit-ordered outbox sequence numbers are a declared guard backing, not
  proved from a lock model.

**Runtime**

- That a build's evidence manifest matches its code is not checked: the
  mechanism table is derived from a manifest, and the surveyed manifest is
  data.
- `Hub.Runtime.Placement` and `Hub.Runtime.Drain` are two models of
  placements and neither refines the other.
- `Hub.Runtime.Restore` covers scan claims, ingress nonces, and queue
  execution records. Work-plan rows, the egress nonce table, presence rows,
  and the edge generation across a restore are not modelled.
- Executor validation and native acceptance of one plan are not composed in
  one machine.
- Provider loss beyond the two assumptions of `Hub.Runtime.Drain` is not
  modelled.

## Conformance vectors

`hub-model COMMAND INPUT` reads one JSON input and prints the model's answer,
computed by the definitions the theorems are about.
`formal/hub/vectors/<area>.json` (where `<area>` is the command name listed in
the tables below, such as `sql-batch` or `store`) holds that command's cases.
Each case has a `name`, an `input`, and the `expected` answer.
`hub-model replay vectors` checks every case, and `hub-model record vectors`
rewrites the answers in one standard layout, so a recorded file changes only
where an answer changed.

The second column names the programs that must reproduce the command's
vectors, as `Hub.Programs` assigns them. Every one of the 15 model commands
under `formal/hub/vectors/` is replayed both by `hub-model replay vectors` and
by real Rust conformance tests under `crates/hub/` (`aos-hub-model`,
`aos-hub-db`, and `aos-hub-native`). Beside these 15 commands, `programs` has
one vector: the program table, which `tests/formal/default.nix` compares with
the modules under `Hub/` and the vector files under `vectors/`.

| Command | Programs | Vectors | Rust replay suite | What a vector fixes |
| --- | --- | --- | --- | --- |
| `semver` | `aos-hub`, `aos-hub-client` | 13 | `aos-hub-model` | Tag parsing and precedence (parse, compare, chain), including unbounded numeric identifiers. |
| `retention-requirement` | `aos-hub` | 14 | `aos-hub-model` | Requirement parsing, canonical text, matching, and each refused syntax. |
| `retention-select` | `aos-hub` | 14 | `aos-hub-model` | `recent_releases` selection with tie-breaks and count bound, plus selector unions. |
| `route-match` | `aos-hub`, `aos-hub-worker` | 14 | `aos-hub-model` | Route matching and classification, hash-range partitions, access configuration, and authorization. |
| `http-evaluate` | `aos-hub`, `aos-hub-worker` | 14 | `aos-hub-model` | Conditional/range delivery evaluation, response metadata, and origin failure/status classification. |
| `http-range` | `aos-hub`, `aos-hub-worker` | 14 | `aos-hub-model` | `Range` header parsing and resolution against complete length. |
| `http-headers` | `aos-hub`, `aos-hub-worker` | 14 | `aos-hub-model` | Condition lists, `If-Range`, HTTP dates, header classification, and `Connection` nomination. |
| `endpoint-origin` | `aos-hub` | 19 | `aos-hub-model` | Canonical origin text and identity input for DNS, IPv4, and IPv6 hosts, realm admission, and request validation. |
| `iam-allow` | `aos-hub` | 14 | `aos-hub-model` | Authorization kernel decision: `allow`, justifying grant, `tokenAllows`, `authorize`, and effective permissions. |
| `iam-scope` | `aos-hub` | 10 | `aos-hub-model` | Canonical scope parsing and grant/claim filtering on raw scope keys. |
| `webhook` | `aos-hub` | 15 | `aos-hub-model` | Backoff schedule, posting window, webhook signature verification, and delivery replay. |
| `ingress` | `aos-hub`, `aos-hub-worker`, `hub-db` | 14 | `aos-hub-db` | Signed hybrid ingress envelope validation, transport-header stripping, mutating nonce replay refusal, and expiry pruning. |
| `work-plan` | `aos-hub`, `aos-hub-worker`, `hub-db` | 18 | `aos-hub-db` | Signed storage-work plan HMAC, deployment, time, path, snapshot, credential, and result-cap validation. |
| `key-rotation` | `aos-hub`, `aos-hub-worker`, `hub-db` | 3 | `aos-hub-model`, `aos-hub-db` | Zero-downtime dual-key HMAC rotation across `JwtKeys`, `HybridIngressKey`, and `StorageWorkKey`. |
| `rolling-deploy` | `aos-hub`, `aos-hub-worker` | 6 | `aos-hub-native` | Asymmetric Worker-vs-Native N/N-1 `console_asset_version` tolerance while keeping deployment and storage-protocol checks fail-closed. |

Each command's input and output format is documented in its adapter:
[`Reference/Iam.lean`](../../../formal/hub/Reference/Iam.lean),
[`Reference/Kernels.lean`](../../../formal/hub/Reference/Kernels.lean),
[`Reference/Control.lean`](../../../formal/hub/Reference/Control.lean),
[`Reference/Runtime.lean`](../../../formal/hub/Reference/Runtime.lean), and
[`Reference/Programs.lean`](../../../formal/hub/Reference/Programs.lean).
The `Reference` library only translates JSON; every answer comes from a
model definition.

An implementation replays every vector for its part and must produce the same
output. Most commands replay a list of steps and print, for each step,
whether it was accepted or the reason it was refused, then the final state; a
refused step changes nothing and the replay continues. A refused step fixes
something the implementation must never do. Three kinds of value in the
outputs are stand-ins and are not to be compared: confirmation hashes and
keyed hashes (the model has no SHA-256 or HMAC), and identifiers the model
numbers from zero.

Some vectors replay a weaker rule, or the current code's behavior, beside the
specified one, so the difference is visible. Most do it through a `rules` or
`policy` input field whose switches default to the specification: for
example `key-guard`, `guard-transit`, `oci-gc`, `registry-oci`,
`authority-system`, `schema-admit`, `seal-rotate`, `restore`,
`restore-system`, `runtime-restore`, `placement-drain`, `egress`, and the
cache commands. Others use a field of their own: the `model` field of
`upload-session`, the `current` output of `upload-cleanup`, the `mode` field
of `effect-ledger`, and the `variant` field of `iam-joined`. A few are single
vectors: `authority-issuer/zero-dispatch-pause-is-current-code`,
`sql-locks/claim-first-write-skew`, and
`method-class/code-manifest-lacks-list-memberships`, whose input is the
code's classification fixture. The implementation conforms when it
reproduces the specified behavior.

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
.lake/build/bin/hub-model replay vectors
```

## Changing the model

Change a definition and its theorems in the same commit as the design change
they describe, and update this page, the area's theorems page, and the area's
conformance page. A new platform fact becomes a definition or a theorem
hypothesis, never an `axiom`, and gets a row in the assumptions table. A new
module goes in its area root's map, in the area's theorems page, and in
`Hub.Programs`; a new command goes in `Hub.Programs` and in the vector
table. The build fails when the program table and the tree disagree.
