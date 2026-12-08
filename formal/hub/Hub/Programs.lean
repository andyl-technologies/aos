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
files under `vectors/`, and fails on any difference. A module is
therefore assigned to a program or to `shared`, or the check fails.

## Theorems

* `programs_distinct`, `modelCommands_distinct`, `allCommands_distinct`: no
  program name and no command name is listed twice.
* `vectors_known`, `vectors_distinct`: a program lists only known commands,
  each once.
* `every_command_covered`: every command is reproduced by some program.
* `every_program_specified`: every program names at least one module and at
  least one vector command.
* `shared_distinct`, `shared_apart`, `modules_distinct`: no shared module is
  listed twice, no shared module is listed by a program, and a program lists
  each module once.
* `one_visible_writer`: exactly one program may make a visible change to a
  managed object key, the object guard.
* `one_lease_signer`: exactly one program may sign execution leases, the
  lease issuer.
* `one_secret_unsealer`: exactly one program may unseal database secrets,
  the Hub service.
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
file under `vectors/`. -/
def modelCommands : List String :=
  ["assessment", "authority-admission", "authority-issuer", "authority-lease", "authority-ledger",
   "authority-reclaim", "authority-session", "authority-system", "backup-verify", "cache-deletion",
   "cache-gc", "cache-inventory", "cache-multipart", "cache-replication", "cache-roots",
   "cache-tickets", "channel", "clock-skew", "deployment", "edge-cache", "edge-purge",
   "effect-ledger", "egress", "endpoint-origin", "epoch", "guard-transit", "http-evaluate",
   "http-headers", "http-range", "iam-allow", "iam-ceiling", "iam-claims", "iam-credentials",
   "iam-gate", "iam-identity", "iam-joined", "iam-mint", "iam-owners", "iam-password",
   "iam-reparent", "iam-restore", "iam-reuse", "iam-scope", "iam-signup", "image-read", "index",
   "ingress", "job", "job-timed", "key-guard", "lease", "lease-timed", "lifecycle-prune",
   "loop-rollout", "mechanism-evidence", "method-class", "mirror-import", "oci-delete-registry",
   "oci-gc", "oci-inventory", "oci-manifest", "oci-namespace", "oci-path", "oci-quota", "oci-repair",
   "oci-upload", "outbound-redirect", "outbox", "pack-admission", "placement-drain", "placement-probe",
   "placement-read", "placement-scan", "plan-apply", "publication", "publication-manifest",
   "publication-restore", "publication-rollout", "publication-upkeep", "queue-job", "quota",
   "redirect-grant", "registration-expiry", "registry", "registry-oci", "registry-placements",
   "registry-restore", "registry-rollout", "registry-upkeep", "release-chain", "release-history",
   "restore", "restore-coordination", "restore-reconcile", "restore-system", "retention-document",
   "retention-requirement", "retention-select", "revision", "route-match", "runtime-restore",
   "schema-admit", "schema-fleet", "schema-ledger", "seal-rotate", "semver", "sql-batch",
   "sql-isolation", "sql-locks", "sql-portable", "sql-repeatable", "sql-set-batch", "staged-release",
   "store", "target-decode", "topology-operation", "upload-cleanup", "upload-complete",
   "upload-cursor", "upload-journal", "upload-reaper", "upload-restore", "upload-session",
   "upload-staging", "upload-token", "upload-whole", "version-negotiate", "webhook",
   "work-negotiate", "work-plan", "work-result", "write-authority"]

/-- The command that prints this table. The project's check uses it; no
program has to reproduce it. -/
def tableCommand : String := "programs"

/-- Every command of `hub-model`. The project's check compares this, sorted,
with the files under `vectors/`. -/
def allCommands : List String :=
  modelCommands ++ [tableCommand]

/-- The modules every program builds on: transition systems, shared
vocabulary, clocks, the lease, epoch, and job patterns, guard declarations,
and this table. -/
def shared : List String :=
  ["Hub.Authority", "Hub.Base", "Hub.Cache", "Hub.Clock", "Hub.Clock.Deployment", "Hub.Control",
   "Hub.Delivery", "Hub.Epoch", "Hub.Epoch.Invariant", "Hub.Epoch.Protocol", "Hub.Epoch.Sweep",
   "Hub.Fair", "Hub.Iam", "Hub.Job", "Hub.Job.Counterexample", "Hub.Job.Invariant",
   "Hub.Job.Liveness", "Hub.Job.Protocol", "Hub.Job.Scheduled", "Hub.Job.Timed", "Hub.Lease",
   "Hub.Lease.Acting", "Hub.Lease.Counterexample", "Hub.Lease.Invariant", "Hub.Lease.Protocol",
   "Hub.Lease.Timed", "Hub.Lifecycle", "Hub.Machine", "Hub.Oci", "Hub.Programs", "Hub.Publish",
   "Hub.Relation", "Hub.Retention", "Hub.Runtime", "Hub.Sql", "Hub.Sql.Guard", "Hub.Upload"]

/-- The Hub service. -/
def service : Program where
  name := "aos-hub"
  role := "The application service: authorization, publication, indexing, retention, " ++
    "garbage collection, uploads, the control plane, and every database decision. Runs as " ++
    "the native server and, in a Worker-only deployment, in the Worker's execution shards."
  modules :=
    ["Hub.Authority.Admission", "Hub.Authority.Continuation", "Hub.Authority.Control",
     "Hub.Authority.ControlExits", "Hub.Authority.ControlInvariant", "Hub.Authority.KeyGuard",
     "Hub.Authority.Prune", "Hub.Authority.Reclaim", "Hub.Authority.Reconcile",
     "Hub.Authority.System", "Hub.Authority.Timing", "Hub.Cache.Accounting", "Hub.Cache.Attempts",
     "Hub.Cache.Check", "Hub.Cache.Closure", "Hub.Cache.Collect", "Hub.Cache.Counterexample",
     "Hub.Cache.Created", "Hub.Cache.Deletion", "Hub.Cache.Drain", "Hub.Cache.Everywhere",
     "Hub.Cache.Invariant", "Hub.Cache.InvariantCollect", "Hub.Cache.InvariantUpload",
     "Hub.Cache.Inventory", "Hub.Cache.Leak", "Hub.Cache.Liveness", "Hub.Cache.Mark",
     "Hub.Cache.Multipart", "Hub.Cache.MultipartAccounting", "Hub.Cache.MultipartCounterexample",
     "Hub.Cache.MultipartFrame", "Hub.Cache.MultipartInvariant", "Hub.Cache.MultipartLiveness",
     "Hub.Cache.MultipartRows", "Hub.Cache.Objects", "Hub.Cache.Orphan", "Hub.Cache.Plan",
     "Hub.Cache.Protocol", "Hub.Cache.Quota", "Hub.Cache.Ready", "Hub.Cache.Reclaim",
     "Hub.Cache.Replicate", "Hub.Cache.ReplicateClosure", "Hub.Cache.ReplicateCounterexample",
     "Hub.Cache.ReplicateInvariant", "Hub.Cache.ReplicateRepair", "Hub.Cache.Residual",
     "Hub.Cache.Roots", "Hub.Cache.Safety", "Hub.Cache.Sched", "Hub.Cache.Settle",
     "Hub.Cache.Stored", "Hub.Cache.Tickets", "Hub.Cache.Work", "Hub.Cache.Worked",
     "Hub.Control.Assessment", "Hub.Control.Audit", "Hub.Control.AuditComplete", "Hub.Control.Canonical", "Hub.Control.Config",
     "Hub.Control.Counterexample", "Hub.Control.CounterexampleRetry",
     "Hub.Control.Method", "Hub.Control.MethodManifest", "Hub.Control.MethodTable",
     "Hub.Control.Operation", "Hub.Control.Outbox", "Hub.Control.OutboxInvariant",
     "Hub.Control.OutboxRetention", "Hub.Control.OutboxRetentionInvariant", "Hub.Control.Plan",
     "Hub.Control.PlanInvariant", "Hub.Control.Quota", "Hub.Control.Revision",
     "Hub.Control.RevisionInvariant", "Hub.Control.Subscription",
     "Hub.Control.SubscriptionInvariant", "Hub.Control.Version", "Hub.Control.VersionSet",
     "Hub.Control.Webhook", "Hub.Delivery.Access", "Hub.Delivery.Address", "Hub.Delivery.Class",
     "Hub.Delivery.Endpoint", "Hub.Delivery.EndpointIdentity", "Hub.Delivery.EntityTag",
     "Hub.Delivery.Failover", "Hub.Delivery.Headers", "Hub.Delivery.Http", "Hub.Delivery.HttpDate",
     "Hub.Delivery.Image", "Hub.Delivery.Ipv6Text", "Hub.Delivery.Normalize",
     "Hub.Delivery.OciNamespace", "Hub.Delivery.Outbound", "Hub.Delivery.Placement",
     "Hub.Delivery.Redirect", "Hub.Delivery.Resolved", "Hub.Delivery.Response", "Hub.Delivery.Route",
     "Hub.Delivery.Target", "Hub.Delivery.Utf8", "Hub.Iam.Artifacts", "Hub.Iam.Canonical",
     "Hub.Iam.Ceiling", "Hub.Iam.Claims", "Hub.Iam.Credentials", "Hub.Iam.Devices", "Hub.Iam.Ending",
     "Hub.Iam.Gate", "Hub.Iam.Identifiers", "Hub.Iam.Identity", "Hub.Iam.IdentityCore",
     "Hub.Iam.IdentityInvariant", "Hub.Iam.IdentityMemberships", "Hub.Iam.IdentitySafety",
     "Hub.Iam.IdentityUsable", "Hub.Iam.Joined", "Hub.Iam.JoinedCoupling", "Hub.Iam.JoinedDecisions",
     "Hub.Iam.JoinedExits", "Hub.Iam.JoinedMinting", "Hub.Iam.JoinedOwners",
     "Hub.Iam.JoinedPasskeys", "Hub.Iam.Kernel", "Hub.Iam.Lifetimes", "Hub.Iam.Linked",
     "Hub.Iam.Minting", "Hub.Iam.Owners", "Hub.Iam.Password", "Hub.Iam.Refresh", "Hub.Iam.Reparent",
     "Hub.Iam.Restore", "Hub.Iam.Reuse", "Hub.Iam.Sessions", "Hub.Iam.Signup", "Hub.Iam.Timing",
     "Hub.Lifecycle.Backup", "Hub.Lifecycle.Fleet", "Hub.Lifecycle.Floor", "Hub.Lifecycle.Ledger",
     "Hub.Lifecycle.Prune", "Hub.Lifecycle.Reconcile", "Hub.Lifecycle.ReconcileInvariant",
     "Hub.Lifecycle.Registration", "Hub.Lifecycle.RegistrationInvariant", "Hub.Lifecycle.Restore",
     "Hub.Lifecycle.RestoreEpoch", "Hub.Lifecycle.RestoreInvariant", "Hub.Lifecycle.RestoreJob",
     "Hub.Lifecycle.RestoreLease", "Hub.Lifecycle.RestoreSystem", "Hub.Lifecycle.Schema",
     "Hub.Lifecycle.SchemaInvariant", "Hub.Lifecycle.Seal", "Hub.Lifecycle.SealInvariant",
     "Hub.Lifecycle.Trace", "Hub.Lifecycle.Versions", "Hub.Oci.Action", "Hub.Oci.Catalog",
     "Hub.Oci.Collect", "Hub.Oci.CollectTrail", "Hub.Oci.Confirm", "Hub.Oci.Counterexample",
     "Hub.Oci.Footprint", "Hub.Oci.Frame", "Hub.Oci.Gc", "Hub.Oci.Invariant", "Hub.Oci.Inventory",
     "Hub.Oci.Join", "Hub.Oci.Liveness", "Hub.Oci.Manifest", "Hub.Oci.Parts", "Hub.Oci.Preserve",
     "Hub.Oci.Purge", "Hub.Oci.Quota", "Hub.Oci.RefineActions", "Hub.Oci.RefineActionsRow",
     "Hub.Oci.RefineInventory", "Hub.Oci.RefineManifest", "Hub.Oci.RefineManifestUse",
     "Hub.Oci.RefinePurge", "Hub.Oci.RefineQuota", "Hub.Oci.RefineRepair", "Hub.Oci.RefineUpload",
     "Hub.Oci.Registry", "Hub.Oci.Repair", "Hub.Oci.Rules", "Hub.Oci.Run", "Hub.Oci.RunCharge",
     "Hub.Oci.RunCollect", "Hub.Oci.RunCollectAll", "Hub.Oci.RunCollectExact", "Hub.Oci.RunConfirm",
     "Hub.Oci.RunDedup", "Hub.Oci.RunDeleteAll", "Hub.Oci.RunExitActions", "Hub.Oci.RunExitPurge",
     "Hub.Oci.RunExitRuns", "Hub.Oci.RunExitSession", "Hub.Oci.RunFence", "Hub.Oci.RunFinish",
     "Hub.Oci.RunFrame", "Hub.Oci.RunJobs", "Hub.Oci.RunLedger", "Hub.Oci.RunQuiesce",
     "Hub.Oci.RunQuiet", "Hub.Oci.RunRepairLeak", "Hub.Oci.RunRules", "Hub.Oci.RunTied",
     "Hub.Oci.Safety", "Hub.Oci.Upload", "Hub.Oci.Wire", "Hub.Oci.Writers", "Hub.Publish.Authority",
     "Hub.Publish.Channel", "Hub.Publish.ChannelHistory", "Hub.Publish.Counterexample",
     "Hub.Publish.HeadExit", "Hub.Publish.History", "Hub.Publish.Index", "Hub.Publish.Invariant",
     "Hub.Publish.LeaseShape", "Hub.Publish.Liveness", "Hub.Publish.Manifest", "Hub.Publish.Mirror",
     "Hub.Publish.MirrorEffect", "Hub.Publish.PackAdmission", "Hub.Publish.Placements", "Hub.Publish.PlacementsCounterexample",
     "Hub.Publish.PlacementsInvariant", "Hub.Publish.PlacementsLiveness",
     "Hub.Publish.PlacementsSafety", "Hub.Publish.PointerEffect", "Hub.Publish.Publication",
     "Hub.Publish.RecoveryJob", "Hub.Publish.Registry", "Hub.Publish.RegistryCounterexample",
     "Hub.Publish.RegistryInvariant", "Hub.Publish.RegistryLiveness",
     "Hub.Publish.RegistryLivenessRecovery", "Hub.Publish.RegistryLivenessSteps",
     "Hub.Publish.RegistryRestore", "Hub.Publish.RegistryRestoreCounterexample",
     "Hub.Publish.RegistryRestoreInvariant", "Hub.Publish.RegistryRestoreSafety",
     "Hub.Publish.RegistryRollout", "Hub.Publish.RegistryRolloutInvariant",
     "Hub.Publish.RegistryShape", "Hub.Publish.RegistryUpkeep",
     "Hub.Publish.RegistryUpkeepCounterexample", "Hub.Publish.RegistryUpkeepInvariant",
     "Hub.Publish.RegistryUpkeepSafety", "Hub.Publish.RegistryUpkeepStored", "Hub.Publish.Release",
     "Hub.Publish.Restore", "Hub.Publish.RestoreCounterexample", "Hub.Publish.RestoreInvariant",
     "Hub.Publish.Rollout", "Hub.Publish.RolloutInvariant", "Hub.Publish.SchedulerLease",
     "Hub.Publish.SessionLease", "Hub.Publish.SlotLease", "Hub.Publish.Snapshot",
     "Hub.Publish.Staged", "Hub.Publish.Upkeep", "Hub.Publish.UpkeepCounterexample",
     "Hub.Publish.UpkeepInvariant", "Hub.Publish.UpkeepLiveness", "Hub.Retention.Document",
     "Hub.Retention.DocumentInjective", "Hub.Retention.DocumentJson", "Hub.Retention.Order",
     "Hub.Retention.Requirement", "Hub.Retention.Selector", "Hub.Retention.Semver",
     "Hub.Retention.Stability", "Hub.Retention.Text", "Hub.Runtime.Counterexample",
     "Hub.Runtime.Drain", "Hub.Runtime.DrainLiveness", "Hub.Runtime.DrainRules",
     "Hub.Runtime.EdgePurge", "Hub.Runtime.Evidence", "Hub.Runtime.Ingress", "Hub.Runtime.Liveness",
     "Hub.Runtime.LoopRollout", "Hub.Runtime.Loops", "Hub.Runtime.Mutation",
     "Hub.Runtime.Negotiation", "Hub.Runtime.Placement", "Hub.Runtime.Restore", "Hub.Runtime.Result",
     "Hub.Runtime.Startup", "Hub.Runtime.Topology", "Hub.Upload.Complete",
     "Hub.Upload.Counterexample", "Hub.Upload.Denial", "Hub.Upload.Fairness", "Hub.Upload.Invariant",
     "Hub.Upload.Keys", "Hub.Upload.Lifecycle", "Hub.Upload.LifecycleInvariant",
     "Hub.Upload.LifecycleLiveness", "Hub.Upload.Liveness", "Hub.Upload.Local", "Hub.Upload.Native",
     "Hub.Upload.Reaper", "Hub.Upload.Restore", "Hub.Upload.RestoreGuard",
     "Hub.Upload.RestoreReconcile", "Hub.Upload.Runtimes", "Hub.Upload.Safety", "Hub.Upload.Session",
     "Hub.Upload.Token", "Hub.Upload.TokenInvariant", "Hub.Upload.TokenLiveness",
     "Hub.Upload.TokenRefusal", "Hub.Upload.Whole", "Hub.Upload.WholeBook", "Hub.Upload.WholeDesk",
     "Hub.Upload.WholeInvariant", "Hub.Upload.WholeLiveness", "Hub.Upload.WholeNative",
     "Hub.Upload.WholeRefine", "Hub.Upload.WholeRestore", "Hub.Upload.WholeSafety",
     "Hub.Upload.WholeTokens"]
  vectors :=
    ["assessment", "authority-admission", "authority-reclaim", "authority-session", "authority-system",
     "backup-verify", "cache-deletion", "cache-gc", "cache-inventory", "cache-multipart",
     "cache-replication", "cache-roots", "cache-tickets", "channel", "clock-skew", "deployment",
     "edge-purge", "endpoint-origin", "epoch", "http-evaluate", "http-headers", "http-range",
     "iam-allow", "iam-ceiling", "iam-claims", "iam-credentials", "iam-gate", "iam-identity",
     "iam-joined", "iam-mint", "iam-owners", "iam-password", "iam-reparent", "iam-restore",
     "iam-reuse", "iam-scope", "iam-signup", "image-read", "index", "ingress", "job", "job-timed",
     "lease", "lease-timed", "lifecycle-prune", "loop-rollout", "mechanism-evidence", "method-class",
     "mirror-import", "oci-delete-registry", "oci-gc", "oci-inventory", "oci-manifest",
     "oci-namespace", "oci-path", "oci-quota", "oci-repair", "oci-upload", "outbound-redirect",
     "outbox", "pack-admission", "placement-drain", "placement-probe", "placement-read", "placement-scan",
     "plan-apply", "publication", "publication-manifest", "publication-restore",
     "publication-rollout", "publication-upkeep", "queue-job", "quota", "redirect-grant",
     "registration-expiry", "registry", "registry-oci", "registry-placements", "registry-restore",
     "registry-rollout", "registry-upkeep", "release-chain", "release-history", "restore",
     "restore-coordination", "restore-reconcile", "restore-system", "retention-document",
     "retention-requirement", "retention-select", "revision", "route-match", "runtime-restore",
     "schema-admit", "schema-fleet", "seal-rotate", "semver", "staged-release", "target-decode",
     "topology-operation", "upload-complete", "upload-cursor", "upload-reaper", "upload-restore",
     "upload-session", "upload-staging", "upload-token", "upload-whole", "version-negotiate",
     "webhook", "work-negotiate", "work-result", "write-authority"]
  denied := [.writeManagedKey, .signExecutionLease, .signAsMaintainer]

/-- The edge Worker: public ingress and storage executor. -/
def worker : Program where
  name := "aos-hub-worker"
  role := "Edge ingress and storage executor: classifies and proxies public requests, " ++
    "serves eligible cached and object responses, validates storage work plans, and " ++
    "returns bounded evidence to the service."
  modules :=
    ["Hub.Delivery.Access", "Hub.Delivery.Address", "Hub.Delivery.Class", "Hub.Delivery.Endpoint",
     "Hub.Delivery.EndpointIdentity", "Hub.Delivery.EntityTag", "Hub.Delivery.Failover",
     "Hub.Delivery.Headers", "Hub.Delivery.Http", "Hub.Delivery.HttpDate", "Hub.Delivery.Image",
     "Hub.Delivery.Ipv6Text", "Hub.Delivery.Normalize", "Hub.Delivery.OciNamespace",
     "Hub.Delivery.Outbound", "Hub.Delivery.Placement", "Hub.Delivery.Redirect",
     "Hub.Delivery.Resolved", "Hub.Delivery.Response", "Hub.Delivery.Route", "Hub.Delivery.Target",
     "Hub.Delivery.Utf8", "Hub.Lifecycle.Versions", "Hub.Runtime.EdgeCache", "Hub.Runtime.Ingress",
     "Hub.Runtime.Loops", "Hub.Runtime.Startup", "Hub.Runtime.Topology", "Hub.Runtime.WorkPlan",
     "Hub.Store"]
  vectors :=
    ["deployment", "edge-cache", "http-evaluate", "http-headers", "http-range", "ingress",
     "placement-read", "queue-job", "route-match", "store", "version-negotiate", "work-plan"]
  denied := [.commitSql, .writeManagedKey, .signExecutionLease, .signAsMaintainer, .unsealSecret]

/-- The database host. -/
def database : Program where
  name := "hub-db"
  role := "Runs checked batches and schema migration: the native SQL engine adapter, or " ++
    "the HubDb Durable Object in a Worker-only deployment."
  modules :=
    ["Hub.Lifecycle.Schema", "Hub.Lifecycle.SchemaInvariant", "Hub.Lifecycle.Trace", "Hub.Sql.Batch",
     "Hub.Sql.Isolation", "Hub.Sql.LockOrder", "Hub.Sql.LockRows", "Hub.Sql.Locks",
     "Hub.Sql.Repeatable", "Hub.Sql.RowSet", "Hub.Sql.Rows", "Hub.Sql.WriteSkew"]
  vectors :=
    ["schema-admit", "schema-ledger", "sql-batch", "sql-isolation", "sql-locks", "sql-portable",
     "sql-repeatable", "sql-set-batch"]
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
    ["Hub.Authority.Timing", "Hub.Authority.Verifier", "Hub.Effect", "Hub.Effect.Accounting",
     "Hub.Effect.Counterexample", "Hub.Effect.Fair", "Hub.Effect.Guard", "Hub.Effect.Invariant",
     "Hub.Effect.Receipt", "Hub.Effect.Retirement", "Hub.Effect.System", "Hub.Effect.Transit",
     "Hub.Store", "Hub.Upload.Local", "Hub.Upload.Reservation"]
  vectors :=
    ["authority-lease", "effect-ledger", "guard-transit", "key-guard", "store"]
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
    ["Hub.Runtime.Egress", "Hub.Runtime.EgressRules"]
  vectors :=
    ["egress"]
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

/-- Every program names at least one module and at least one vector command. -/
theorem every_program_specified :
    programs.all (fun p => !p.modules.isEmpty && !p.vectors.isEmpty) = true := by
  decide +kernel

/-- No shared module is listed twice. -/
theorem shared_distinct : shared.Nodup := by decide +kernel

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

/-- Exactly one program may unseal database secrets. -/
theorem one_secret_unsealer : holders .unsealSecret = ["aos-hub"] := by decide +kernel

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
