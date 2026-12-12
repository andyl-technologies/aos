/-!
# The programs

AOS Hub runs across three deployment topologies (`worker_only`, `native_only`,
and `hybrid`), composed from four programs:

* The Hub service (`aos-hub`) makes every application decision: authorization,
  publication, indexing, retention, garbage collection, direct uploads, and the
  control plane. It runs as the native server and, in a `worker_only`
  deployment, in the Worker's execution shards.
* The edge Worker (`aos-hub-worker`) terminates public requests, serves
  cached and object responses, validates signed storage-work plans, and
  returns bounded evidence to the service.
* The database host (`hub-db`) runs checked batches and schema migration
  (PostgreSQL, SQLite, or the `HubDb` Durable Object in `worker_only`).
* The client (`aos-hub-client`: `aos hub` CLI and browser console) holds only
  the caller's credentials and narrow upload capabilities.

This module maps every surviving `Hub/**/*.lean` module and every Rust-replayed
`hub-model` vector command to the programs that implement them. Outside the
model, `tests/formal/default.nix` compares `allModules` against `find Hub` and
`allCommands` against `vectors/*.json`, failing on any mismatch.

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
-/

namespace Hub.Programs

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
  deriving DecidableEq, Repr

/-- Every model command an implementation must reproduce, named after its
file under `vectors/`. Every command listed here is replayed against real Rust
code under `crates/hub/`. -/
def modelCommands : List String :=
  ["endpoint-origin", "http-evaluate", "http-headers", "http-range", "iam-allow", "iam-ceiling",
   "iam-mint", "iam-scope", "ingress", "key-rotation", "oci-path", "retention-document",
   "retention-requirement", "retention-select", "rolling-deploy", "route-match", "semver",
   "webhook", "work-plan"]

/-- The command that prints this table. The project's check uses it; no
program has to reproduce it. -/
def tableCommand : String := "programs"

/-- Every command of `hub-model`. The project's check compares this, sorted,
with the files under `vectors/`. -/
def allCommands : List String :=
  modelCommands ++ [tableCommand]

/-- The modules every program builds on: transition systems, shared
vocabulary, clocks, the lease, epoch, and job patterns, area roots,
and this table. -/
def shared : List String :=
  ["Hub.Base", "Hub.Cache", "Hub.Clock", "Hub.Control", "Hub.Delivery", "Hub.Epoch",
   "Hub.Epoch.Invariant", "Hub.Epoch.Protocol", "Hub.Epoch.Sweep", "Hub.Fair", "Hub.Iam",
   "Hub.Job", "Hub.Job.Invariant", "Hub.Job.Liveness", "Hub.Job.Protocol", "Hub.Job.Scheduled",
   "Hub.Job.Timed", "Hub.Lease", "Hub.Lease.Acting", "Hub.Lease.Invariant", "Hub.Lease.Protocol",
   "Hub.Lease.Timed", "Hub.Lifecycle", "Hub.Machine", "Hub.Oci", "Hub.Programs", "Hub.Publish",
   "Hub.Relation", "Hub.Retention", "Hub.Runtime", "Hub.Sql", "Hub.Sql.Guard", "Hub.Upload"]

/-- The Hub service. -/
def service : Program where
  name := "aos-hub"
  role := "The application service: authorization, publication, indexing, retention, " ++
    "garbage collection, direct uploads, the control plane, and every database decision. " ++
    "Runs as the native server (native_only and hybrid) and in Worker execution shards (worker_only)."
  modules :=
    ["Hub.Cache.Closure", "Hub.Cache.Deletion", "Hub.Cache.Invariant",
     "Hub.Cache.InvariantCollect", "Hub.Cache.InvariantUpload", "Hub.Cache.Inventory",
     "Hub.Cache.Mark", "Hub.Cache.Objects", "Hub.Cache.Plan", "Hub.Cache.Protocol",
     "Hub.Cache.Roots", "Hub.Cache.Safety", "Hub.Cache.Tickets", "Hub.Control.Canonical",
     "Hub.Control.Operation", "Hub.Control.Plan", "Hub.Control.PlanInvariant",
     "Hub.Control.Version", "Hub.Control.VersionSet", "Hub.Control.Webhook", "Hub.Delivery.Access",
     "Hub.Delivery.Address", "Hub.Delivery.Class", "Hub.Delivery.Endpoint",
     "Hub.Delivery.EndpointIdentity", "Hub.Delivery.EntityTag", "Hub.Delivery.Headers",
     "Hub.Delivery.Http", "Hub.Delivery.HttpDate", "Hub.Delivery.Ipv6Text",
     "Hub.Delivery.Placement", "Hub.Delivery.Response", "Hub.Delivery.Route", "Hub.Effect",
     "Hub.Effect.Guard", "Hub.Effect.Invariant", "Hub.Effect.Receipt", "Hub.Effect.System",
     "Hub.Iam.Artifacts", "Hub.Iam.Canonical", "Hub.Iam.Ceiling", "Hub.Iam.Credentials",
     "Hub.Iam.Gate", "Hub.Iam.Kernel", "Hub.Iam.Minting", "Hub.Iam.Owners", "Hub.Iam.Refresh",
     "Hub.Iam.Sessions", "Hub.Iam.Timing", "Hub.Lifecycle.Backup", "Hub.Lifecycle.Floor",
     "Hub.Lifecycle.Reconcile", "Hub.Lifecycle.ReconcileInvariant", "Hub.Lifecycle.Restore",
     "Hub.Lifecycle.RestoreInvariant", "Hub.Lifecycle.Schema", "Hub.Lifecycle.SchemaInvariant",
     "Hub.Lifecycle.Seal", "Hub.Lifecycle.SealInvariant", "Hub.Lifecycle.Trace",
     "Hub.Lifecycle.Versions", "Hub.Oci.Catalog", "Hub.Oci.Gc", "Hub.Oci.Invariant",
     "Hub.Oci.Liveness", "Hub.Oci.Manifest", "Hub.Oci.Preserve", "Hub.Oci.Safety",
     "Hub.Oci.Upload", "Hub.Oci.Writers", "Hub.Publish.Authority", "Hub.Publish.Channel",
     "Hub.Publish.HeadExit", "Hub.Publish.Index", "Hub.Publish.Invariant", "Hub.Publish.Liveness",
     "Hub.Publish.Manifest", "Hub.Publish.PointerEffect", "Hub.Publish.Publication",
     "Hub.Publish.Release", "Hub.Publish.Snapshot", "Hub.Publish.Staged", "Hub.Retention.Document",
     "Hub.Retention.DocumentJson", "Hub.Retention.Order", "Hub.Retention.Requirement",
     "Hub.Retention.Selector", "Hub.Retention.Semver", "Hub.Retention.Stability",
     "Hub.Retention.Text", "Hub.Runtime.EdgeCache", "Hub.Runtime.EdgePurge", "Hub.Runtime.Egress",
     "Hub.Runtime.Ingress", "Hub.Runtime.KeyRotation", "Hub.Runtime.Placement",
     "Hub.Runtime.Result", "Hub.Runtime.RollingDeploy", "Hub.Runtime.Startup",
     "Hub.Runtime.Topology", "Hub.Runtime.WorkPlan", "Hub.Store", "Hub.Upload.Cleanup",
     "Hub.Upload.Complete", "Hub.Upload.Invariant", "Hub.Upload.Liveness", "Hub.Upload.Local",
     "Hub.Upload.Reaper", "Hub.Upload.Reservation", "Hub.Upload.Safety", "Hub.Upload.Session",
     "Hub.Upload.Staging"]
  vectors :=
    ["endpoint-origin", "http-evaluate", "http-headers", "http-range", "iam-allow", "iam-ceiling",
     "iam-mint", "iam-scope", "ingress", "key-rotation", "oci-path", "retention-document",
     "retention-requirement", "retention-select", "rolling-deploy", "route-match", "semver",
     "webhook", "work-plan"]

/-- The edge Worker: public ingress and storage executor. -/
def worker : Program where
  name := "aos-hub-worker"
  role := "Edge ingress and storage executor: classifies and proxies public requests, " ++
    "serves eligible cached and object responses, validates storage work plans, and " ++
    "returns bounded evidence to the service."
  modules :=
    ["Hub.Delivery.Access", "Hub.Delivery.Address", "Hub.Delivery.Class", "Hub.Delivery.Endpoint",
     "Hub.Delivery.EndpointIdentity", "Hub.Delivery.EntityTag", "Hub.Delivery.Headers",
     "Hub.Delivery.Http", "Hub.Delivery.HttpDate", "Hub.Delivery.Ipv6Text",
     "Hub.Delivery.Placement", "Hub.Delivery.Response", "Hub.Delivery.Route",
     "Hub.Lifecycle.Versions", "Hub.Runtime.EdgeCache", "Hub.Runtime.EdgePurge",
     "Hub.Runtime.Egress", "Hub.Runtime.Ingress", "Hub.Runtime.KeyRotation",
     "Hub.Runtime.RollingDeploy", "Hub.Runtime.Startup", "Hub.Runtime.Topology",
     "Hub.Runtime.WorkPlan", "Hub.Store"]
  vectors :=
    ["http-evaluate", "http-headers", "http-range", "ingress", "key-rotation", "oci-path",
     "rolling-deploy", "route-match", "work-plan"]

/-- The database host. -/
def database : Program where
  name := "hub-db"
  role := "Runs checked batches and schema migration: PostgreSQL or SQLite in native " ++
    "and hybrid deployments, or the HubDb Durable Object in a worker_only deployment."
  modules :=
    ["Hub.Lifecycle.Schema", "Hub.Lifecycle.SchemaInvariant", "Hub.Lifecycle.Trace",
     "Hub.Sql.Batch", "Hub.Sql.Isolation", "Hub.Sql.LockOrder", "Hub.Sql.Locks", "Hub.Sql.WriteSkew"]
  vectors :=
    ["ingress", "key-rotation", "work-plan"]

/-- The client. -/
def client : Program where
  name := "aos-hub-client"
  role := "The aos hub command line client and the browser console: plans and applies " ++
    "reviewed changes, signs in, and uploads parts with the capabilities it is granted."
  modules :=
    ["Hub.Control.Plan", "Hub.Control.Version", "Hub.Iam.Refresh", "Hub.Lifecycle.Versions",
     "Hub.Upload.Staging"]
  vectors :=
    ["semver"]

/-- The four programs of a Hub deployment. -/
def programs : List Program :=
  [service, worker, database, client]

/-- Every module of the model: the shared ones and each program's, without
repeats. The project's check compares this, sorted, with the files under
`Hub/`. -/
def allModules : List String :=
  (shared ++ programs.flatMap (·.modules)).eraseDups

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

end Hub.Programs
