# Formal model: what is proved

These pages list the theorems of the [Hub formal model](../formal-model.md)
that an implementation relies on. There is one page per area. Each page has
the area's module table (every module, what it specifies, and its headline
theorems), then its exits and its counterexamples. Each module's opening
comment in `formal/hub/Hub/` lists the rest, including the supporting
lemmas: the library has 6,445 theorems in 398 modules, and these pages name
the ones a reader should start from.

## How to read a page

Five kinds of statement recur.

- A **safety** theorem holds in every state the protocol can reach, under
  every interleaving of its actors, crashes, lost replies, and clock
  readings.
- An **exit** is a `CanReach` theorem: from every reachable state some run of
  allowed steps reaches the named goal. It rules out a stuck state. It does
  not promise that a scheduler takes that run. The exit tables mark these
  "Exit."
- A **fair** exit says the goal is reached on every run on which the named
  actions are weakly fair: an action is not enabled forever without being
  taken. The lease, the job, and the per-key guard have them. The exit
  tables mark these "Fair."
- A **timed** bound says by when an action becomes enabled on an actor's own
  clock, given the deployment's skew bound. The exit tables mark these
  "Timed."
- A **counterexample** defines the protocol with one rule dropped, or with
  the weaker behavior the rule replaces, and exhibits a concrete run that
  reaches a bad state. It is the reason the rule exists.

Where an area composes its machines into one, the page has a section
"Composition and refinement" between the modules and the exits. A refinement
theorem says every step of one machine is a step, a run, or a stutter of
another, so an invariant of the second holds of the first.

Every protocol module also proves that its executable `check` accepts exactly
the allowed steps (`check_sound` and `check_complete`, or `check_iff`), that a
replay takes only protocol steps (`replay_reaches`, `trace_reaches`, or
`run_reaches`), and that no guard is an unprotected snapshot read
(`guards_backed`). Those are not repeated in the tables.

Names are given as they appear in the named module. A module's declarations
are not always in the namespace its file name suggests: the module column
names the file, which is where to look.

## Pages

| Page | Area | Namespaces | Modules | Theorems |
| --- | --- | --- | --- | --- |
| [sql.md](sql.md) | SQL transactions and the transition-system foundations | `Hub.Relation`, `Hub.Machine`, `Hub.Base`, `Hub.Sql` | 12 | 145 |
| [effects.md](effects.md) | Object store and effects | `Hub.Store`, `Hub.Effect` | 11 | 153 |
| [coordination.md](coordination.md) | Clocks, leases, epochs, and jobs | `Hub.Fair`, `Hub.Clock`, `Hub.Lease`, `Hub.Epoch`, `Hub.Job` | 20 | 238 |
| [iam.md](iam.md) | Authorization and identity | `Hub.Iam` | 38 | 691 |
| [kernels.md](kernels.md) | Retention and delivery kernels | `Hub.Retention`, `Hub.Delivery` | 33 | 571 |
| [lifecycle.md](lifecycle.md) | Lifecycle | `Hub.Lifecycle` | 22 | 359 |
| [authority.md](authority.md) | Storage authority | `Hub.Authority` | 18 | 356 |
| [cache.md](cache.md) | Binary cache | `Hub.Cache` | 46 | 667 |
| [oci.md](oci.md) | OCI registry | `Hub.Oci` | 57 | 1,010 |
| [upload.md](upload.md) | Direct upload | `Hub.Upload` | 38 | 580 |
| [publication.md](publication.md) | Publication | `Hub.Publish` | 57 | 863 |
| [control.md](control.md) | Control plane | `Hub.Control` | 26 | 446 |
| [runtime.md](runtime.md) | Runtime | `Hub.Runtime` | 22 | 356 |
| [Programs](#programs) | The program table | `Hub.Programs` | 1 | 15 |

The counts are theorem declarations in the area's files, private lemmas
included.

## Headline theorems

These are the guarantees a reader should know before any one area. Each
area page has the rest.

### Nothing live is deleted

| Theorem | Module | Statement |
| --- | --- | --- |
| `rooted_object_kept`, `live_bytes_kept`, `ticketed_bytes_kept` | `Hub.Cache.Safety` | A cache object kept alive by an active root, or fenced by an upload not yet inventoried, is never physically deleted, under every interleaving of uploaders, root changes, scanners, collectors, and late delete requests. |
| `served_closure_present` | `Hub.Cache.Safety` | Every narinfo stored on a placement has the narinfo and archive of its whole closure stored on that placement. |
| `reachable_present` | `Hub.Oci.Registry` | In the composite registry, every blob reachable from a tag, a release, or an upload in flight is active and present on every placement its row names. |
| `Reached.reachable_present` | `Hub.Oci.Run` | The same, of every state reachable from the empty registry by the executable composite. |
| `live_object_has_verified_copy` | `Hub.Runtime.Drain` | Every live object has a verified copy physically present on a placement in service, through scans, repairs, drains, and provider loss within the stated assumptions. |

### Nothing partial is discoverable

| Theorem | Module | Statement |
| --- | --- | --- |
| `nothing_partial_discoverable` | `Hub.Publish.RegistryInvariant` | Everything a reader can discover about a registry is whole: servable pointers are the head's with no write in transit, the head is complete, a fresh index derives from the current head, and a released stage is committed and indexed. |
| `never_backward_run` | `Hub.Publish.RegistryInvariant` | Along any run, a registry's index head, index generation, roster floor, and channel floor never go backward. |
| `committed_has_object` | `Hub.Upload.WholeSafety` | A committed direct-upload session has its admitted bytes at its final key, for any number of sessions, keys, and database restores. |

### One writer

| Theorem | Module | Statement |
| --- | --- | --- |
| `fenced_out` | `Hub.Lease.Invariant` | After a takeover, no token granted before it commits a write, whatever any clock reads. |
| `one_at_a_time` | `Hub.Effect.Invariant` | At most one request can still take effect at an object key, and it belongs to the pending intent. |
| `Transit.dispatched_once` | `Hub.Effect.Retirement` | With caller requests delayed, duplicated, and delivered late, each operation is dispatched to the provider at most once in every run without a database restore. |
| `no_epoch_overlap` | `Hub.Authority.Revocation` | Every provider call under an older admission epoch precedes the admission of every later one. |
| `land_only_at_observed` | `Hub.Publish.Authority` | A store accepts a write only at the observed placement under the observed generation, so a surface never has two writers. |
| `one_writer` | `Hub.Upload.WholeSafety` | A final key has one writer at a time. |

### Decisions are exact

| Theorem | Module | Statement |
| --- | --- | --- |
| `allow_iff` | `Hub.Iam.Kernel` | A request is allowed exactly when a grant on an ancestor of its target confers the permission. |
| `coupled` | `Hub.Iam.JoinedCoupling` | In the joined identity machine, an identity row is usable exactly when its linked protocol row is in force, so a revocation ends every dependent row in the same transaction. |
| `credentials_within_minter` | `Hub.Iam.JoinedMinting` | No credential that exists carries a permission its minter lacked when it was minted. |
| `applied_at_most_once`, `commit_is_what_was_reviewed` | `Hub.Control.PlanInvariant` | A reviewed plan takes effect at most once, and what commits is what was reviewed. |
| `call_audit_exactly_once` | `Hub.Control.AuditComplete` | Every committed call of a mutating API method has exactly one audit record. |
| `protocol_equivalent` | `Hub.Delivery.Http` | Two origins holding the same verified representation give the same HTTP decision for every request. |

### A transaction is one step

| Theorem | Module | Statement |
| --- | --- | --- |
| `snapshot_invariant` | `Hub.Sql.Isolation` | Under the guard discipline, every invariant of the atomic model holds after every statement-snapshot run. |
| `invariant` | `Hub.Sql.Repeatable` | The same under the transaction snapshot, when every locked-row guard is read by a locking read. |
| `ordered_no_cycle` | `Hub.Sql.Locks` | Transactions that take their row locks in one global order never deadlock. |

### Every record has an exit

| Theorem | Module | Statement |
| --- | --- | --- |
| `fence_ends` | `Hub.Effect.Invariant` | Exit. From every state the pending intent at a key can be cleared by waiting and settling alone. |
| `pending_settles` | `Hub.Effect.Fair` | Fair. Every pending intent is settled on every run on which the guard's recovery loop and clock are weakly fair. |
| `claimed_can_exit` | `Hub.Job.Liveness` | Exit. A claimed job whose owner died is reclaimed or lapses. |
| `finishes_eventually` | `Hub.Job.Timed` | Fair. A job that has left the blocked phase reaches a terminal phase when time passes, one worker keeps claiming, and claims keep being resolved. |
| `takeover_by` | `Hub.Lease.Timed` | Timed. A lease nobody renewed can be acquired by every actor once its lifetime plus the skew bound has passed. |
| `unrooted_can_be_reclaimed` | `Hub.Cache.Collect` | Exit. From every reachable state a run collects every unrooted cache object, bytes included, on every placement. |
| `Reached.applying_run_can_complete` | `Hub.Oci.RunExitActions` | Exit. A collection run that holds the registry lock can always be finalized. |
| `session_can_finish` | `Hub.Upload.WholeLiveness` | Exit. Every direct-upload session can end with a terminal row, its slot returned, and its staging gone or recorded as a leak, restores included. |
| `can_publish` | `Hub.Publish.RegistryLiveness` | Exit. A registry whose authority row was not removed can always make a new publication the head, whatever was abandoned before. |
| `agreement_reachable` | `Hub.Authority.ControlExits` | Exit. A ledger and an issuer that diverged can always be brought back into agreement. |

### Time, upgrades, and restore

| Theorem | Module | Statement |
| --- | --- | --- |
| `Skew.standard_valid` | `Hub.Clock.Deployment` | The deployed lease, job, and settlement timings satisfy every inequality the one skew bound must meet. |
| `commits_in_range` | `Hub.Lifecycle.SchemaInvariant` | Every commit saw a schema row its binary serves. |
| `upgrade_reachable` | `Hub.Lifecycle.SchemaInvariant` | Exit. Whenever a live process runs a binary the database admits, some run brings the database to that binary's newest generation with the replica serving. |
| `rows_decryptable` | `Hub.Lifecycle.SealInvariant` | Every sealed row stays decryptable by every serving replica through a key rotation. |
| `restore_fences_all` | `Hub.Lifecycle.RestoreSystem` | After the one restore step, no lease grant, collector capture, or job claim handed out before it is accepted. |
| `served_is_published` | `Hub.Lifecycle.ReconcileInvariant` | In ordinary serving the admitted deployment serves exactly the publications the state outside the database records: a restore neither loses nor revives one. |
| `restored_image_cannot_reopen` | `Hub.Authority.Reconcile` | A restored database cannot act for a storage authority generation the ledger has passed. |
| `retired_never_accepted` | `Hub.Iam.Restore` | A credential, membership, or principal retired before a restore is never accepted after it. |

### Accounting is exact

| Theorem | Module | Statement |
| --- | --- | --- |
| `quota_exact` | `Hub.Cache.Residual` | The cache's committed quota counter is exactly stored bytes, open leak records, deletions landed and not yet recorded, and charges carried by uploads in progress. |
| `quota_joined` | `Hub.Oci.Registry` | Registry use is committed plus reserved bytes, and every catalogued blob has exactly one committed reservation carrying its size. |
| `conservation`, `released_once` | `Hub.Control.Quota` | Control-plane meters are conserved, and a reservation is released once. |
| `rerun_charged_once` | `Hub.Effect.Accounting` | An operation re-run after a database restore is charged once, the second run's amount. |

## Programs

`Hub.Programs` is the table that ties modules and commands to the nine
programs of a deployment. The [guide](../formal-model.md#programs) has the
table. The root module `Hub` (file `formal/hub/Hub.lean`) imports every
module and carries the overview; it declares nothing.

| Module | Specifies | Headline theorems |
| --- | --- | --- |
| `Hub.Programs` | The nine programs: for each, its role, the modules that specify it, the vector commands it must reproduce, and the capabilities it must never hold; the shared modules; and the lists of every module and command, which the build compares with the tree. | `one_visible_writer`: only the object guard may make a visible change to a managed object key. `one_lease_signer`: only the lease issuer may sign execution leases. `sql_committers`: only the service and the database host may commit to the database. `no_registry_signer`: only the client, with its user's keys, may sign as a registry maintainer. `worker_decides_nothing`: the Worker can neither commit to the database, sign a lease, nor unseal a database secret. `ledger_isolated`: the ledger holds no database, managed-key, provider-credential, or lease-signing capability. `every_command_covered`: every model command is reproduced by some program. `shared_apart`, `programs_distinct`, `modules_distinct`, `vectors_known`, `vectors_distinct`: the table lists nothing twice and nothing unknown. |

That every module under `Hub/` is assigned is not a theorem, because module
names are strings. The `programs` command prints the table and the project
check compares it with the files under `Hub/` and the directories under
`vectors/`.
