import Hub.Base

/-!
# Deployment modes and the mechanisms each may use

The Hub runs in four shapes. Each has one authoritative SQL database, and
they differ in how many processes can act on it at once.

| Mode | Processes | Database |
| --- | --- | --- |
| `native` | one native process | SQLite file |
| `replicated` | several identical native processes, no leader | PostgreSQL (or MySQL) |
| `workerOnly` | many Worker isolates | one `HubDb` Durable Object, strictly serial |
| `hybrid` | Worker ingress and executors, several native processes | PostgreSQL |

In every mode exactly one database is authoritative. In hybrid only the
native Hub commits to it; a Worker returns evidence (`Hub.Runtime.Result`).

## The admissibility rule

The Hub coordinates work with a fixed set of mechanisms (`Mechanism`): leases,
claims, guards, nonce stores, and a few in-memory conveniences. Each has a
`Role`:

* `exclusion`: correctness depends on it. Two actors both passing it is a bug.
* `optimization`: losing it, or having one copy per process, costs repeated
  work and nothing else.

and, in a given build on a given database, a `Strength`:

* `fenced`: durable, and compared in the same atomic step as the write it
  protects (`Hub.Lease`, `Hub.Job`, `Hub.Effect`, a unique key).
* `admissionOnly`: durable, but checked only when work starts.
* `processLocal`: memory or local files of one process.
* `missing`: not implemented or not configured.

The rule (`offenders`, `admissible`):

1. A mechanism that is in play and whose role is exclusion must not be
   missing, in any mode.
2. In a mode where more than one process can act, it must be `fenced`.
3. An optimization may have any strength.
4. The database must be one the mode supports, and local files (the local
   object store, the local image-snapshot directory) are only for `native`.

Startup evaluates the rule on its configuration before it opens a listener
and refuses to serve when it fails, naming the offending mechanisms
(`start`). The classification is total over `Mechanism` by pattern matching
and `Mechanism.all_complete` lists every constructor, so adding a mechanism
does not compile until it is classified.

`Build.specified` is the classification this specification requires.
`Build.reported` is the classification of the implementation as surveyed when
this specification was written; the theorems below show which modes it may run in
today and name what must change for the others.

A strength here is a classification, stated as data. `Hub.Runtime.Evidence`
derives it from what a build declares about each mechanism (whether its
state is durable, what backs its guards, and whether the protected write
carries the token), and proves that both tables in this module are what
that derivation produces.

## Why the rule is enough

`World` is the general shape of a deployment: one durable store, and any
number of processes each with private memory that can hold anything, be
lost at any time, and influence only which requests the process chooses to
make. A fenced mechanism is a decision `Shared.admit` on the durable store
alone. `durable_serial` proves that the durable store then moves exactly as
it would with a single process submitting the same accepted requests in the
same order; `exclusion_transfers` concludes that every property of the
store proved for one process holds for any number, whatever the processes
remember. The durable fence decides, regardless of how many replicas run.

`LocalLease` is the opposite case: a lease kept in each process's memory.
With one process it is exclusive (`single_process_exclusive`); with two,
each holds its own and both are inside (`two_replicas_both_inside`).

## What backs the rule

The rule is evaluated on configuration, in one process, before any
transaction. It reads no database row.

## Theorems

* `Mechanism.all_complete`: the mechanism list names every mechanism.
* `offenders_nil_iff`: a mode has no offender exactly when every in-play
  exclusion mechanism is present, and fenced where several processes act.
* `start_ok_iff`: startup proceeds exactly when the deployment is admissible.
* `admissible_multi_fenced`: in an admissible deployment with several
  processes, every in-play exclusion mechanism is fenced.
* `specified_admits`: the specified build is admissible in all four modes.
* `specified_refuses_shared_local_files`, `specified_refuses_hybrid_sqlite`:
  a shape the mode does not support is refused.
* `reported_native_admissible`: the reported build may run as one native
  process.
* `reported_replicated_postgres_offenders`,
  `reported_replicated_mysql_offenders`, `reported_hybrid_offenders`,
  `reported_worker_only_offenders`: what the reported build must fix before
  each multi-process mode is admissible.
* `durable_serial`: with a fenced mechanism, the durable store of N processes
  moves as one process's would.
* `exclusion_transfers`: a property every accepted request preserves holds
  for any number of processes and any private memory.
* `private_memory_irrelevant`: a step that only changes private memory
  changes nothing durable.
* `single_process_exclusive`: an in-memory lease is exclusive in one process.
* `two_replicas_both_inside`: two replicas each hold their own in-memory
  lease at once.
-/

namespace Hub.Runtime.Topology

/-! ## Modes -/

/-- A deployment mode. -/
inductive Mode where
  /-- One native process. -/
  | native
  /-- Several identical native processes sharing one database. -/
  | replicated
  /-- Worker isolates in front of one serial `HubDb` Durable Object. -/
  | workerOnly
  /-- Worker ingress and storage executors in front of native processes. -/
  | hybrid
  deriving DecidableEq, Repr

/-- The authoritative SQL database. -/
inductive Database where
  /-- A SQLite file owned by one process. -/
  | sqlite
  /-- PostgreSQL. -/
  | postgres
  /-- MySQL. -/
  | mysql
  /-- The `HubDb` Durable Object. -/
  | durableObject
  deriving DecidableEq, Repr

/-- A configured deployment. -/
structure Deployment where
  /-- The mode. -/
  mode : Mode
  /-- The database. -/
  database : Database
  /-- Whether it stores objects or image snapshots on a local filesystem. -/
  localFiles : Bool
  deriving DecidableEq, Repr

/-- Whether more than one process can act at once. Worker isolates count:
they serialize SQL through one object, but each has its own memory. -/
def Mode.multi : Mode → Bool
  | .native => false
  | .replicated | .workerOnly | .hybrid => true

/-- Whether a mode supports a database. -/
def Mode.supports : Mode → Database → Bool
  | .native, .sqlite => true
  | .replicated, .postgres | .replicated, .mysql => true
  | .workerOnly, .durableObject => true
  | .hybrid, .postgres => true
  | _, _ => false

/-! ## Mechanisms -/

/-- A coordination mechanism of the Hub. -/
inductive Mechanism where
  /-- The lease that serializes publication to one registry. -/
  | publishLease
  /-- The lease a controller holds on one reconcile target. -/
  | controllerLease
  /-- The claim on one placement scan operation. -/
  | scanClaim
  /-- The claim on one durable background job. -/
  | jobClaim
  /-- The execution record that deduplicates a queue delivery. -/
  | queueExecution
  /-- The per-key guard on object-store mutations. -/
  | keyGuard
  /-- The store that accepts a mutating ingress envelope once. -/
  | ingressNonce
  /-- The store that admits an egress request once. -/
  | egressNonce
  /-- The lock that serializes writes and deletes of one local file. -/
  | localDeleteLock
  /-- The mutex over the local image-snapshot lifecycle. -/
  | snapshotMutex
  /-- The request rate limiter. -/
  | rateLimiter
  /-- The gate that runs one pack verification at a time. -/
  | packValidationGate
  /-- The upload reaper's round-robin cursor. -/
  | reaperCursor
  /-- The provider-inventory loop's continuation between passes. -/
  | inventoryContinuation
  deriving DecidableEq, Repr

/-- Every mechanism. -/
def Mechanism.all : List Mechanism :=
  [.publishLease, .controllerLease, .scanClaim, .jobClaim, .queueExecution, .keyGuard,
   .ingressNonce, .egressNonce, .localDeleteLock, .snapshotMutex, .rateLimiter,
   .packValidationGate, .reaperCursor, .inventoryContinuation]

/-- The list names every mechanism. -/
theorem Mechanism.all_complete (m : Mechanism) : m ∈ Mechanism.all := by
  cases m <;> decide

/-- What a mechanism is for. -/
inductive Role where
  /-- Correctness depends on at most one actor passing it. -/
  | exclusion
  /-- Losing it repeats work and breaks nothing. -/
  | optimization
  deriving DecidableEq, Repr

/-- The role of each mechanism. The rate limiter is best effort by design;
the pack gate bounds memory; a lost cursor or continuation restarts a pass
whose items are each claimed and fenced on their own. -/
def Mechanism.role : Mechanism → Role
  | .publishLease | .controllerLease | .scanClaim | .jobClaim | .queueExecution | .keyGuard
  | .ingressNonce | .egressNonce | .localDeleteLock | .snapshotMutex => .exclusion
  | .rateLimiter | .packValidationGate | .reaperCursor | .inventoryContinuation => .optimization

/-- How a build implements a mechanism. -/
inductive Strength where
  /-- Durable, and compared in the same atomic step as the protected write. -/
  | fenced
  /-- Durable, but checked only when the work starts. -/
  | admissionOnly
  /-- Held in one process's memory or local files. -/
  | processLocal
  /-- Not implemented or not configured. -/
  | missing
  deriving DecidableEq, Repr

/-- How a build implements each mechanism on each database. -/
abbrev Build := Database → Mechanism → Strength

/-- Whether a mechanism is used by a deployment. The local-file mechanisms
exist only with local files; the ingress envelope only in hybrid; queue
executions only where the Worker runs logical jobs; the egress gateway only
beside native processes. -/
def inPlay (d : Deployment) : Mechanism → Bool
  | .localDeleteLock | .snapshotMutex => d.localFiles
  | .ingressNonce => decide (d.mode = .hybrid)
  | .queueExecution => decide (d.mode = .workerOnly)
  | .egressNonce => decide (d.mode ≠ .workerOnly)
  | _ => true

/-- Whether a strength satisfies the rule for a role in a mode. -/
def meets (multi : Bool) (role : Role) (strength : Strength) : Bool :=
  match role with
  | .optimization => true
  | .exclusion => if multi then decide (strength = .fenced) else decide (strength ≠ .missing)

/-- The mechanisms that break the rule in a deployment. -/
def offenders (b : Build) (d : Deployment) : List Mechanism :=
  Mechanism.all.filter fun m =>
    inPlay d m && !meets d.mode.multi m.role (b d.database m)

/-- A problem with the shape of a deployment, independent of the build. -/
inductive ShapeProblem where
  /-- The mode does not support the database. -/
  | unsupportedDatabase
  /-- Local files in a mode with several processes. -/
  | sharedLocalFiles
  deriving DecidableEq, Repr

/-- The shape problems of a deployment. -/
def shapeProblems (d : Deployment) : List ShapeProblem :=
  (if d.mode.supports d.database then [] else [.unsupportedDatabase]) ++
    (if d.localFiles && d.mode.multi then [.sharedLocalFiles] else [])

/-- Whether a build may serve a deployment. -/
def admissible (b : Build) (d : Deployment) : Bool :=
  (shapeProblems d).isEmpty && (offenders b d).isEmpty

/-- Why startup refuses a configuration. -/
structure Refusal where
  /-- The shape problems. -/
  shape : List ShapeProblem
  /-- The mechanisms that break the rule. -/
  mechanisms : List Mechanism
  deriving DecidableEq, Repr

/-- The configuration check startup runs before opening a listener: `none`
to proceed, or the reasons to refuse. -/
def start (b : Build) (d : Deployment) : Option Refusal :=
  if admissible b d then none else some ⟨shapeProblems d, offenders b d⟩

/-- A mode has no offender exactly when every in-play exclusion mechanism is
present, and fenced where several processes act. -/
theorem offenders_nil_iff (b : Build) (d : Deployment) :
    offenders b d = [] ↔
      ∀ m, inPlay d m = true → meets d.mode.multi m.role (b d.database m) = true := by
  simp only [offenders, List.filter_eq_nil_iff, Bool.and_eq_true, Bool.not_eq_true',
    not_and, Bool.not_eq_false]
  exact ⟨fun h m => h m (Mechanism.all_complete m), fun h m _ => h m⟩

/-- Startup proceeds exactly when the deployment is admissible. -/
theorem start_ok_iff (b : Build) (d : Deployment) :
    start b d = none ↔ admissible b d = true := by
  unfold start
  split <;> simp [*]

/-- In an admissible deployment with several processes, every exclusion
mechanism in play is durable and fenced. -/
theorem admissible_multi_fenced {b : Build} {d : Deployment} (ok : admissible b d = true)
    (multi : d.mode.multi = true) {m : Mechanism} (used : inPlay d m = true)
    (exclusive : m.role = .exclusion) : b d.database m = .fenced := by
  simp only [admissible, Bool.and_eq_true, List.isEmpty_iff] at ok
  have good := (offenders_nil_iff b d).mp ok.2 m used
  simpa [meets, multi, exclusive] using good

/-! ## The two classifications -/

/-- The classification this specification requires. Exclusion mechanisms are
fenced on every shared database; on SQLite, which one process owns, the
publish lease may stay in memory. The local-file mechanisms are in memory
everywhere, which is why local files are confined to `native`. -/
def Build.specified : Build := fun database m =>
  match m.role, m, database with
  | .optimization, _, _ => .processLocal
  | .exclusion, .localDeleteLock, _ | .exclusion, .snapshotMutex, _ => .processLocal
  | .exclusion, .publishLease, .sqlite => .processLocal
  | .exclusion, _, _ => .fenced

/-- The classification of the implementation as surveyed when this
specification was written. The publish lease is a database lease only on PostgreSQL,
and there it gates admission only; a queue execution is claimed in three
statements and its token is compared only at completion; no store remembers
ingress envelopes. -/
def Build.reported : Build := fun database m =>
  match m, database with
  | .publishLease, .postgres | .publishLease, .durableObject => .admissionOnly
  | .publishLease, _ => .processLocal
  | .queueExecution, _ => .admissionOnly
  | .ingressNonce, _ => .missing
  | m, database => Build.specified database m

/-- One native process on SQLite with local files. -/
def Deployment.native : Deployment := ⟨.native, .sqlite, true⟩

/-- Native replicas on PostgreSQL. -/
def Deployment.replicated : Deployment := ⟨.replicated, .postgres, false⟩

/-- Native replicas on MySQL. -/
def Deployment.replicatedMysql : Deployment := ⟨.replicated, .mysql, false⟩

/-- Worker only. -/
def Deployment.workerOnly : Deployment := ⟨.workerOnly, .durableObject, false⟩

/-- Hybrid. -/
def Deployment.hybrid : Deployment := ⟨.hybrid, .postgres, false⟩

/-- The specified build is admissible in every supported shape. -/
theorem specified_admits :
    admissible .specified .native = true ∧ admissible .specified .replicated = true ∧
      admissible .specified .replicatedMysql = true ∧
      admissible .specified .workerOnly = true ∧ admissible .specified .hybrid = true := by
  decide

/-- Replicas cannot share local files, whatever the build: each would hold
its own lock and its own files. -/
theorem specified_refuses_shared_local_files :
    start .specified ⟨.replicated, .postgres, true⟩ =
      some ⟨[.sharedLocalFiles], [.localDeleteLock, .snapshotMutex]⟩ := by
  decide

/-- Hybrid on SQLite is refused at configuration time: the mode does not
support the database, and a SQLite build keeps the publish lease in memory. -/
theorem specified_refuses_hybrid_sqlite :
    start .specified ⟨.hybrid, .sqlite, false⟩ = some ⟨[.unsupportedDatabase], [.publishLease]⟩ := by
  decide

/-- The reported build may run as one native process: every mechanism it
keeps in memory is then exclusive. -/
theorem reported_native_admissible : admissible .reported .native = true := by
  decide

/-- On PostgreSQL replicas the reported build's publish lease gates
admission only. -/
theorem reported_replicated_postgres_offenders :
    offenders .reported .replicated = [.publishLease] := by
  decide

/-- On MySQL replicas the reported build's publish lease is process-local. -/
theorem reported_replicated_mysql_offenders :
    offenders .reported .replicatedMysql = [.publishLease] ∧
      Build.reported .mysql .publishLease = .processLocal := by
  decide

/-- In hybrid the reported build lacks a fenced publish lease and has no
ingress nonce store. -/
theorem reported_hybrid_offenders :
    offenders .reported .hybrid = [.publishLease, .ingressNonce] := by
  decide

/-- Worker-only: the publish lease and the queue execution claim are not
fenced. -/
theorem reported_worker_only_offenders :
    offenders .reported .workerOnly = [.publishLease, .queueExecution] := by
  decide

/-! ## Why a durable fence is enough for any number of processes -/

/-- A durable-and-fenced mechanism: one atomic decision on the shared store.
`admit d r` is the store after request `r` is accepted in state `d`, or
`none` when the request is refused and nothing changes. -/
structure Shared (δ ρ : Type) where
  /-- The decision and its effect, as one step on the durable store. -/
  admit : δ → ρ → Option δ

/-- A deployment: the durable store and each process's private memory. -/
structure World (π δ μ : Type) where
  /-- The shared durable store. -/
  durable : δ
  /-- What each process holds in memory. -/
  memory : π → μ

/-- What a process can do. -/
inductive Act (π ρ μ : Type) where
  /-- Submit a request to the store and remember anything afterwards. -/
  | request (process : π) (request : ρ) (remember : μ)
  /-- Change private memory: a cache update, a crash, a restart. -/
  | scribble (process : π) (remember : μ)

variable {π δ ρ μ : Type}

/-- The world after an act. A refused request changes nothing durable. -/
def World.apply [DecidableEq π] (f : Shared δ ρ) (w : World π δ μ) :
    Act π ρ μ → World π δ μ
  | .request p r m =>
    { durable := (f.admit w.durable r).getD w.durable
      memory := fun q => if q = p then m else w.memory q }
  | .scribble p m => { w with memory := fun q => if q = p then m else w.memory q }

/-- One step of a deployment: any process does anything. -/
def World.Step [DecidableEq π] (f : Shared δ ρ) (w w' : World π δ μ) : Prop :=
  ∃ a, w' = w.apply f a

/-- One step of a single process with no memory: a request is accepted. -/
def Serial (f : Shared δ ρ) (d d' : δ) : Prop :=
  ∃ r, f.admit d r = some d'

/-- A step that only changes private memory changes nothing durable. -/
theorem private_memory_irrelevant [DecidableEq π] (f : Shared δ ρ) (w : World π δ μ) (p : π)
    (m : μ) : (w.apply f (.scribble p m)).durable = w.durable :=
  rfl

/-- The durable store of a deployment with any number of processes moves as
the store of one process would: every change is one accepted request. -/
theorem durable_serial [DecidableEq π] {f : Shared δ ρ} {w w' : World π δ μ}
    (run : Star (World.Step f) w w') : Star (Serial f) w.durable w'.durable := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    obtain ⟨a, rfl⟩ := step
    cases a with
    | request p r m =>
      simp only [World.apply]
      cases decided : f.admit _ r with
      | none => exact ih
      | some d => exact .tail ih ⟨r, decided⟩
    | scribble p m => exact ih

/-- A property that every accepted request preserves holds in every state a
deployment can reach, for any number of processes, whatever they remember
and whenever they crash. This is the sense in which an exclusion property
proved for one process holds for N. -/
theorem exclusion_transfers [DecidableEq π] {f : Shared δ ρ} {good : δ → Prop}
    (keeps : ∀ d r d', good d → f.admit d r = some d' → good d') {w w' : World π δ μ}
    (run : Star (World.Step f) w w') (init : good w.durable) : good w'.durable :=
  Star.invariant (inv := good) (fun d d' held step => by
    obtain ⟨r, accepted⟩ := step
    exact keeps d r d' held accepted) (durable_serial run) init

/-! ## A lease held in memory -/

namespace LocalLease

/-- A lease implemented as a flag in each process's own memory, and the
processes currently inside the section it protects. -/
structure State (π : Type) where
  /-- Whether each process's own lease table says the lease is held. -/
  held : π → Bool
  /-- The processes inside the protected section. -/
  inside : List π

/-- The state before anyone enters. -/
def State.initial : State π := ⟨fun _ => false, []⟩

/-- A process enters or leaves. -/
inductive Event (π : Type) where
  /-- Take the lease and enter. -/
  | enter (process : π)
  /-- Leave and drop the lease. -/
  | leave (process : π)

/-- A process may enter when its own table says the lease is free, and leave
when its own table says it holds it. -/
def Allowed (s : State π) : Event π → Prop
  | .enter p => s.held p = false
  | .leave p => s.held p = true

/-- Whether a step is allowed is decided by reading one flag. -/
instance (s : State π) (e : Event π) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- The state after a step. -/
def apply [DecidableEq π] (s : State π) : Event π → State π
  | .enter p => ⟨fun q => if q = p then true else s.held q, p :: s.inside⟩
  | .leave p => ⟨fun q => if q = p then false else s.held q, s.inside.filter (· ≠ p)⟩

/-- One step. -/
def Step [DecidableEq π] (s t : State π) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- With one process, the in-memory lease is exclusive: at most one is ever
inside. -/
theorem single_process_exclusive {s : State Unit} (run : Star Step State.initial s) :
    s.inside.length ≤ 1 := by
  have inv : s.inside = if s.held () then [()] else [] := by
    refine Star.invariant
      (inv := fun v : State Unit => v.inside = if v.held () then [()] else []) ?_ run rfl
    rintro v _ held ⟨e, allowed, rfl⟩
    cases e with
    | enter p =>
      have free : v.held () = false := allowed
      simp [apply, held, free]
    | leave p =>
      have taken : v.held () = true := allowed
      simp [apply, held, taken]
  rw [inv]
  split <;> simp

/-- With two replicas, each takes the lease in its own memory and both are
inside at once. -/
theorem two_replicas_both_inside :
    ∃ s : State Bool, Star Step State.initial s ∧ s.inside = [true, false] :=
  ⟨apply (apply State.initial (.enter false)) (.enter true),
    .tail (.single ⟨.enter false, by decide, rfl⟩) ⟨.enter true, by decide, rfl⟩, rfl⟩

end LocalLease

end Hub.Runtime.Topology
