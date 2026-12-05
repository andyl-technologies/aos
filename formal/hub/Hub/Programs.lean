/-!
# The programs

AOS Hub is nine cooperating programs. This module is the table of them
(`programs`): for each, what it does, which modules of this model specify it,
which `hub-model` commands it must reproduce, and what it must never hold.

The split follows what each program is trusted with:

* The Hub service (`aos-hub`) makes every application decision: who may act,
  what is published, what is retained, and what may be deleted. It is the only
  program whose transactions change the database, and it reaches the database
  only through the database host. It never signs as a registry maintainer:
  the Hub is a transport and an index, never a trust root.
* The edge Worker (`aos-hub-worker`) terminates public requests and performs
  storage work beside the object store. What it returns to the service is
  evidence, never a decision, so it holds no way to commit to the database.
* The database host (the native SQL engine adapter, or the `HubDb` Durable
  Object) runs checked batches and schema migration. It performs no provider
  I/O.
* The object guard (one per physical key) is the only program that makes a
  visible change to a managed object. Every put, promotion, and delete of a
  key goes through its pending intent, receipt, and incarnation.
* The authority ledger records what was actually published for each physical
  storage authority and the deployment incarnation. It lives outside the
  database, so a restored database cannot rewrite it.
* The lease issuer (one per authority) is the only program that signs
  execution leases. Object executors hold verification material only.
* The upload journal (one per direct upload) retains grants, part reports, and
  the upload's effect ledger.
* The egress gateway makes outbound HTTP calls for a Worker deployment that
  needs pinned DNS answers, and accepts each request nonce once.
* The client (`aos hub` and the browser console) holds only the caller's own
  credentials and the narrow upload capabilities it is granted.

An implementation conforms when each program reproduces every checked-in
vector of the commands listed for it: given the input, the program's own code
computes the expected output.

Module and command names are strings, so the model cannot compare them with
its own source tree. Two things keep the table complete. Inside the model,
every command is assigned to a program and no name is listed twice. Outside
it, the `hub-model` command `programs` prints the table, with `modules` the
sorted `allModules` and `commands` the sorted `allCommands`; the project's
check compares the first with the files under `Hub/` and the second with the
directories under `vectors/`, and fails on any difference. A module is
therefore assigned to a program or to `shared`, or the check fails.

## Theorems

* `programs_distinct`, `modelCommands_distinct`, `allCommands_distinct`: no
  program name and no command name is listed twice.
* `vectors_known`, `vectors_distinct`: a program lists only known commands,
  each once.
* `every_command_covered`: every command is reproduced by some program.
* `every_program_specified`: every program names at least one module.
* `shared_apart`, `modules_distinct`: a shared module is listed by no program,
  and a program lists each module once.
* `one_visible_writer`: exactly one program may make a visible change to a
  managed object key, the object guard.
* `one_lease_signer`: exactly one program may sign execution leases, the
  lease issuer.
* `sql_committers`: only the Hub service and the database host may commit to
  the database.
* `no_registry_signer`: no program of the Hub's own deployment may sign as a
  registry maintainer; only the client can, with its user's own keys.
* `worker_decides_nothing`: the edge Worker can neither commit to the database
  nor sign a lease nor unseal a database secret.
* `ledger_isolated`: the authority ledger holds no database, provider, or
  signing capability, so nothing it is given can make it publish or delete.
-/

namespace Hub.Programs

/-- Something a program can be kept from holding. -/
inductive Capability where
  /-- Committing a transaction to the Hub's database. -/
  | commitSql
  /-- Making a visible change (put, promotion, delete) to a managed object key. -/
  | writeManagedKey
  /-- Signing an execution lease for a physical storage authority. -/
  | signExecutionLease
  /-- Signing a release, tag, or channel as a registry maintainer. -/
  | signAsMaintainer
  /-- Unsealing a secret stored in the database. -/
  | unsealSecret
  /-- Holding an object-store credential. -/
  | holdProviderCredential
  /-- Accepting a request from the public Internet. -/
  | acceptPublicRequest
  deriving DecidableEq, Repr

/-- One program of a Hub deployment. -/
structure Program where
  /-- The program's name. -/
  name : String
  /-- What it does. -/
  role : String
  /-- The model modules that specify it. -/
  modules : List String
  /-- The `hub-model` commands whose vectors it must reproduce. -/
  vectors : List String
  /-- The capabilities it must never hold. -/
  denied : List Capability
  deriving DecidableEq, Repr

/-- Every model command an implementation must reproduce, named after its
directory under `vectors/`. -/
def modelCommands : List String :=
  ["authority-admission", "authority-issuer", "authority-lease", "authority-ledger",
   "cache-deletion", "cache-gc", "cache-inventory", "cache-roots", "cache-tickets", "channel",
   "deployment", "edge-cache", "epoch", "http-evaluate", "http-range", "iam-allow",
   "iam-credentials", "iam-gate", "iam-owners", "index", "ingress", "job", "key-guard", "lease",
   "mirror-import", "oci-delete-registry", "oci-gc", "oci-inventory", "oci-manifest", "oci-quota",
   "oci-repair", "oci-upload", "outbox", "placement-read", "placement-scan", "plan-apply",
   "publication", "publication-manifest", "queue-job", "quota", "release-chain", "restore",
   "retention-requirement", "retention-select", "revision", "route-match", "schema-admit",
   "seal-rotate", "semver", "sql-batch", "sql-isolation", "staged-release", "store",
   "topology-operation", "upload-cleanup", "upload-complete", "upload-journal", "upload-reaper",
   "upload-session", "version-negotiate", "webhook", "work-plan", "work-result", "write-authority"]

/-- The command that prints this table. The project's check uses it; no
program has to reproduce it. -/
def tableCommand : String := "programs"

/-- Every command of `hub-model`. The project's check compares this, sorted,
with the directories under `vectors/`. -/
def allCommands : List String :=
  modelCommands ++ [tableCommand]

/-- The modules every program builds on: transition systems, shared
vocabulary, clocks, the lease, epoch, and job patterns, guard declarations,
and this table. -/
def shared : List String :=
  ["Hub.Base", "Hub.Clock", "Hub.Epoch", "Hub.Epoch.Invariant", "Hub.Epoch.Protocol",
   "Hub.Epoch.Sweep", "Hub.Job", "Hub.Job.Counterexample", "Hub.Job.Invariant", "Hub.Job.Liveness",
   "Hub.Job.Protocol", "Hub.Lease", "Hub.Lease.Acting", "Hub.Lease.Counterexample",
   "Hub.Lease.Invariant", "Hub.Lease.Protocol", "Hub.Programs", "Hub.Relation", "Hub.Sql.Guard"]

/-- The Hub service. -/
def service : Program where
  name := "aos-hub"
  role := "The application service: authorization, publication, indexing, retention, " ++
    "garbage collection, uploads, the control plane, and every database decision. Runs as " ++
    "the native server and, in a Worker-only deployment, in the Worker's execution shards."
  modules :=
    ["Hub.Authority.Admission", "Hub.Authority.Reconcile", "Hub.Authority.Timing", "Hub.Cache",
     "Hub.Cache.Accounting", "Hub.Cache.Check", "Hub.Cache.Closure", "Hub.Cache.Counterexample",
     "Hub.Cache.Deletion", "Hub.Cache.Drain", "Hub.Cache.Invariant", "Hub.Cache.InvariantCollect",
     "Hub.Cache.InvariantUpload", "Hub.Cache.Inventory", "Hub.Cache.Leak", "Hub.Cache.Liveness",
     "Hub.Cache.Mark", "Hub.Cache.Objects", "Hub.Cache.Orphan", "Hub.Cache.Plan",
     "Hub.Cache.Protocol", "Hub.Cache.Reclaim", "Hub.Cache.Roots", "Hub.Cache.Safety",
     "Hub.Cache.Tickets", "Hub.Control.Audit", "Hub.Control.Config", "Hub.Control.Counterexample",
     "Hub.Control.Cutover", "Hub.Control.Operation", "Hub.Control.Outbox",
     "Hub.Control.OutboxInvariant", "Hub.Control.Plan", "Hub.Control.PlanInvariant",
     "Hub.Control.Quota", "Hub.Control.Revision", "Hub.Control.RevisionInvariant",
     "Hub.Control.Version", "Hub.Control.Webhook", "Hub.Delivery.Access", "Hub.Delivery.Http",
     "Hub.Delivery.Placement", "Hub.Delivery.Response", "Hub.Delivery.Route", "Hub.Iam.Artifacts",
     "Hub.Iam.Credentials", "Hub.Iam.Devices", "Hub.Iam.Gate", "Hub.Iam.Kernel", "Hub.Iam.Owners",
     "Hub.Iam.Refresh", "Hub.Iam.Replay", "Hub.Iam.Sessions", "Hub.Iam.Timing",
     "Hub.Lifecycle.Restore", "Hub.Lifecycle.RestoreInvariant", "Hub.Lifecycle.Schema",
     "Hub.Lifecycle.SchemaInvariant", "Hub.Lifecycle.Seal", "Hub.Lifecycle.SealInvariant",
     "Hub.Lifecycle.Trace", "Hub.Lifecycle.Versions", "Hub.Oci.Action", "Hub.Oci.Catalog",
     "Hub.Oci.Counterexample", "Hub.Oci.Gc", "Hub.Oci.Invariant", "Hub.Oci.Inventory",
     "Hub.Oci.Liveness", "Hub.Oci.Manifest", "Hub.Oci.Preserve", "Hub.Oci.Purge", "Hub.Oci.Quota",
     "Hub.Oci.Repair", "Hub.Oci.Safety", "Hub.Oci.Upload", "Hub.Oci.Writers",
     "Hub.Publish.Authority", "Hub.Publish.Channel", "Hub.Publish.Counterexample",
     "Hub.Publish.Index", "Hub.Publish.Invariant", "Hub.Publish.Liveness", "Hub.Publish.Manifest",
     "Hub.Publish.Mirror", "Hub.Publish.Publication", "Hub.Publish.Release", "Hub.Publish.Run",
     "Hub.Publish.Snapshot", "Hub.Publish.Staged", "Hub.Retention.Order",
     "Hub.Retention.Requirement", "Hub.Retention.Selector", "Hub.Retention.Semver",
     "Hub.Retention.Text", "Hub.Runtime.Counterexample", "Hub.Runtime.Ingress",
     "Hub.Runtime.Liveness", "Hub.Runtime.Loops", "Hub.Runtime.Mutation", "Hub.Runtime.Placement",
     "Hub.Runtime.Result", "Hub.Runtime.Startup", "Hub.Runtime.Topology", "Hub.Upload.Complete",
     "Hub.Upload.Counterexample", "Hub.Upload.Invariant", "Hub.Upload.Liveness", "Hub.Upload.Local",
     "Hub.Upload.Native", "Hub.Upload.Reaper", "Hub.Upload.Safety", "Hub.Upload.Session"]
  vectors :=
    ["authority-admission", "cache-deletion", "cache-gc", "cache-inventory", "cache-roots",
     "cache-tickets", "channel", "deployment", "epoch", "http-evaluate", "http-range", "iam-allow",
     "iam-credentials", "iam-gate", "iam-owners", "index", "ingress", "job", "lease",
     "mirror-import", "oci-delete-registry", "oci-gc", "oci-inventory", "oci-manifest", "oci-quota",
     "oci-repair", "oci-upload", "outbox", "placement-read", "placement-scan", "plan-apply",
     "publication", "publication-manifest", "queue-job", "quota", "release-chain", "restore",
     "retention-requirement", "retention-select", "revision", "route-match", "schema-admit",
     "seal-rotate", "semver", "staged-release", "topology-operation", "upload-complete",
     "upload-reaper", "upload-session", "version-negotiate", "webhook", "work-result",
     "write-authority"]
  denied := [.writeManagedKey, .signExecutionLease, .signAsMaintainer]

/-- The edge Worker: public ingress and storage executor. -/
def worker : Program where
  name := "aos-hub-worker"
  role := "Edge ingress and storage executor: classifies and proxies public requests, " ++
    "serves eligible cached and object responses, validates storage work plans, and " ++
    "returns bounded evidence to the service."
  modules :=
    ["Hub.Delivery.Access", "Hub.Delivery.Http", "Hub.Delivery.Placement", "Hub.Delivery.Response",
     "Hub.Delivery.Route", "Hub.Lifecycle.Versions", "Hub.Runtime.EdgeCache", "Hub.Runtime.Ingress",
     "Hub.Runtime.Loops", "Hub.Runtime.Startup", "Hub.Runtime.Topology", "Hub.Runtime.WorkPlan",
     "Hub.Store"]
  vectors :=
    ["deployment", "edge-cache", "http-evaluate", "http-range", "ingress", "placement-read",
     "queue-job", "route-match", "store", "version-negotiate", "work-plan"]
  denied := [.commitSql, .writeManagedKey, .signExecutionLease, .signAsMaintainer, .unsealSecret]

/-- The database host. -/
def database : Program where
  name := "hub-db"
  role := "Runs checked batches and schema migration: the native SQL engine adapter, or " ++
    "the HubDb Durable Object in a Worker-only deployment."
  modules :=
    ["Hub.Lifecycle.Schema", "Hub.Lifecycle.SchemaInvariant", "Hub.Lifecycle.Trace", "Hub.Sql.Batch",
     "Hub.Sql.Isolation", "Hub.Sql.Rows", "Hub.Sql.WriteSkew"]
  vectors :=
    ["schema-admit", "sql-batch", "sql-isolation"]
  denied :=
    [.writeManagedKey, .signExecutionLease, .signAsMaintainer, .unsealSecret,
     .holdProviderCredential, .acceptPublicRequest]

/-- The per-key object guard. -/
def guard : Program where
  name := "object-guard"
  role := "Serializes every visible change to one physical object key: persists the " ++
    "intent, dispatches to the provider, records the receipt and incarnation, replays " ++
    "terminal receipts, and settles unknown outcomes."
  modules :=
    ["Hub.Authority.Timing", "Hub.Authority.Verifier", "Hub.Effect", "Hub.Effect.Counterexample",
     "Hub.Effect.Guard", "Hub.Effect.Invariant", "Hub.Effect.Receipt", "Hub.Effect.System",
     "Hub.Store", "Hub.Upload.Local", "Hub.Upload.Reservation"]
  vectors :=
    ["authority-lease", "key-guard", "store"]
  denied :=
    [.commitSql, .signExecutionLease, .signAsMaintainer, .unsealSecret, .acceptPublicRequest]

/-- The authority ledger. -/
def ledger : Program where
  name := "authority-ledger"
  role := "Records, outside the database, the published admission of each physical " ++
    "storage authority and the deployment incarnation, one immutable receipt per generation."
  modules :=
    ["Hub.Authority.Ledger", "Hub.Authority.Lifetime", "Hub.Lifecycle.Restore",
     "Hub.Lifecycle.RestoreInvariant", "Hub.Lifecycle.Trace"]
  vectors :=
    ["authority-ledger", "restore"]
  denied :=
    [.commitSql, .writeManagedKey, .signExecutionLease, .signAsMaintainer, .unsealSecret,
     .holdProviderCredential, .acceptPublicRequest]

/-- The per-authority lease issuer. -/
def issuer : Program where
  name := "authority-issuer"
  role := "Signs short-lived execution leases for one physical storage authority while " ++
    "it is admitted, and retains the largest expiry and sequence it ever issued."
  modules :=
    ["Hub.Authority.Exits", "Hub.Authority.Issuer", "Hub.Authority.Lifetime",
     "Hub.Authority.Revocation", "Hub.Authority.Timing"]
  vectors :=
    ["authority-issuer"]
  denied :=
    [.commitSql, .writeManagedKey, .signAsMaintainer, .unsealSecret, .holdProviderCredential,
     .acceptPublicRequest]

/-- The per-upload journal. -/
def journal : Program where
  name := "upload-journal"
  role := "Retains one direct upload's grants, part reports, freeze and abort markers, " ++
    "and effect ledger, and deletes itself only when nothing is unresolved."
  modules :=
    ["Hub.Upload.Cleanup", "Hub.Upload.Journal", "Hub.Upload.Staging"]
  vectors :=
    ["upload-cleanup", "upload-journal"]
  denied :=
    [.commitSql, .writeManagedKey, .signExecutionLease, .signAsMaintainer, .unsealSecret,
     .acceptPublicRequest]

/-- The egress gateway. -/
def egress : Program where
  name := "aos-hub-egress"
  role := "Makes outbound HTTP calls for a Worker deployment over validated, pinned " ++
    "addresses, and accepts each request nonce once across replicas."
  modules :=
    ["Hub.Runtime.Egress"]
  vectors :=
    []
  denied :=
    [.commitSql, .writeManagedKey, .signExecutionLease, .signAsMaintainer, .unsealSecret,
     .holdProviderCredential]

/-- The client. -/
def client : Program where
  name := "aos-hub-client"
  role := "The aos hub command line client and the browser console: plans and applies " ++
    "reviewed changes, signs in, and uploads parts with the capabilities it is granted."
  modules :=
    ["Hub.Control.Plan", "Hub.Control.Version", "Hub.Iam.Devices", "Hub.Iam.Refresh",
     "Hub.Lifecycle.Versions", "Hub.Upload.Staging"]
  vectors :=
    ["plan-apply", "version-negotiate"]
  denied :=
    [.commitSql, .writeManagedKey, .signExecutionLease, .unsealSecret, .holdProviderCredential,
     .acceptPublicRequest]

/-- The nine programs. -/
def programs : List Program :=
  [service, worker, database, guard, ledger, issuer, journal, egress, client]

/-- Every module of the model: the shared ones and each program's, without
repeats. The project's check compares this, sorted, with the files under
`Hub/`. -/
def allModules : List String :=
  (shared ++ programs.flatMap (·.modules)).eraseDups

/-- Whether a program may hold a capability. -/
def Program.mayHold (p : Program) (c : Capability) : Bool :=
  !p.denied.contains c

/-- The names of the programs that may hold a capability. -/
def holders (c : Capability) : List String :=
  (programs.filter (·.mayHold c)).map (·.name)

/-! ## The table is well formed -/

/-- No program name is listed twice. -/
theorem programs_distinct : (programs.map (·.name)).Nodup := by decide +kernel

/-- No model command is listed twice. -/
theorem modelCommands_distinct : modelCommands.Nodup := by decide +kernel

/-- No command of `hub-model` is listed twice. -/
theorem allCommands_distinct : allCommands.Nodup := by decide +kernel

/-- A program lists only known commands. -/
theorem vectors_known :
    programs.all (fun p => p.vectors.all (fun c => modelCommands.contains c)) = true := by
  decide +kernel

/-- A program lists each command once. -/
theorem vectors_distinct : programs.all (fun p => decide p.vectors.Nodup) = true := by
  decide +kernel

/-- Every model command is reproduced by some program. -/
theorem every_command_covered :
    modelCommands.all (fun c => programs.any (fun p => p.vectors.contains c)) = true := by
  decide +kernel

/-- Every program names at least one module. -/
theorem every_program_specified : programs.all (fun p => !p.modules.isEmpty) = true := by
  decide +kernel

/-- A shared module is listed by no program. -/
theorem shared_apart :
    programs.all (fun p => p.modules.all (fun m => !shared.contains m)) = true := by
  decide +kernel

/-- A program lists each module once. -/
theorem modules_distinct : programs.all (fun p => decide p.modules.Nodup) = true := by
  decide +kernel

/-! ## What each program is kept from -/

/-- Exactly one program may make a visible change to a managed object key. -/
theorem one_visible_writer : holders .writeManagedKey = ["object-guard"] := by decide +kernel

/-- Exactly one program may sign execution leases. -/
theorem one_lease_signer : holders .signExecutionLease = ["authority-issuer"] := by
  decide +kernel

/-- Only the Hub service and the database host may commit to the database. -/
theorem sql_committers : holders .commitSql = ["aos-hub", "hub-db"] := by decide +kernel

/-- No program of the Hub's own deployment may sign as a registry maintainer.
Only the client can, with its user's own keys, which the Hub never holds. -/
theorem no_registry_signer : holders .signAsMaintainer = ["aos-hub-client"] := by decide +kernel

/-- The edge Worker can neither commit to the database, nor sign a lease, nor
unseal a database secret. -/
theorem worker_decides_nothing :
    worker.mayHold .commitSql = false ∧ worker.mayHold .signExecutionLease = false ∧
      worker.mayHold .unsealSecret = false := by
  decide +kernel

/-- The authority ledger holds no database, provider, or signing capability. -/
theorem ledger_isolated :
    ledger.mayHold .commitSql = false ∧ ledger.mayHold .writeManagedKey = false ∧
      ledger.mayHold .holdProviderCredential = false ∧
      ledger.mayHold .signExecutionLease = false := by
  decide +kernel

end Hub.Programs
