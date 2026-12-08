import Hub.Runtime.Startup
import Hub.Runtime.Ingress
import Hub.Runtime.Egress
import Hub.Runtime.Mutation
import Hub.Runtime.Loops
import Hub.Runtime.Placement

/-!
# What a build must show for a mechanism to count as fenced

`Hub.Runtime.Topology` decides whether a deployment may serve from a table
that gives every coordination mechanism a strength. A table that somebody
fills in by hand can say `fenced` about a lease that is only read when work
starts. This module removes the free table: a build presents **evidence**
for each mechanism, the strength is a function of that evidence
(`classify`), and the admissibility rule is evaluated on the derived
classification (`Build.derived`). A build cannot be classed as fenced
without declaring, guard by guard, what holds the mechanism's decision true
until commit.

## The evidence

For each mechanism on each database a build presents (`Evidence`):

* whether the mechanism is `present` at all;
* whether its state is `durable`: rows of the authoritative database, not
  memory or local files of one process;
* the `guards` of the transaction that performs the write the mechanism
  protects, each declared with what backs it (`Hub.Sql.GuardDecl`);
* whether that write `carriesToken`: the token, claim number, or key the
  mechanism issued is compared in the statement that commits the protected
  write, and not only when the work started.

`classify` reads the evidence in that order:

| Evidence | Strength |
| --- | --- |
| not present | `missing` |
| present, not durable | `processLocal` |
| durable, at least one guard, every guard backed, write carries the token | `fenced` |
| durable, anything else | `admissionOnly` |

A mechanism with a guard declared `observed` (a snapshot read that nothing
holds), with no declared guard, or whose protected write does not carry the
token is therefore at most `admissionOnly`, and `Topology.admissible`
refuses it in every mode where several processes act.

## The two manifests

`Manifest.specified` is the evidence this specification requires. Its guard
lists are the `guards` definitions of the modules that specify each
mechanism (`Ingress.guards`, `Egress.guards`, `Mutation.guards`,
`Loops.guards`, `Placement.guards`) and the lease and job guards of
`Hub.Lease` and `Hub.Job`, so the classification is tied to the same
declarations those modules prove backed. `derived_specified` proves the
derived classification is exactly `Topology.Build.specified`.

`Manifest.surveyed` is the evidence the current implementation presents, as
read in its code. It differs in three places, which are its offenders:

* the publish lease is a database row only on PostgreSQL and in the Durable
  Object. There the acquiring statement compares the row, but no statement
  that commits a publication reads the lease row or carries its holder, so
  the fact "this publication still holds the lease" is `observed`;
* a queue execution is claimed by three separate statements and its token
  is compared only by the completing statement, after the effect;
* no store remembers ingress envelopes.

`derived_surveyed` proves its classification is exactly
`Topology.Build.reported`, so every theorem about the reported build is a
theorem about this evidence.

## What an implementer must do

Generate the manifest from the build: one `GuardDecl` per `WHERE` predicate
of each protected transaction, with the backing that statement really has.
Startup evaluates `Topology.start (Build.derived manifest)` and refuses to
serve otherwise. Review of a change to a mechanism is review of its
evidence.

## What backs the rule

The rule reads configuration compiled into the binary. It reads no database
row and runs before the listener opens.

## Theorems

* `classify_fenced_iff`: a mechanism is classed as fenced exactly when it is
  present, durable, has a guard, every guard is backed, and its write
  carries the token.
* `observed_not_fenced`, `tokenless_not_fenced`, `unguarded_not_fenced`:
  each missing piece of evidence keeps a mechanism from being fenced.
* `derived_admissible_backed`: in an admissible deployment with several
  processes, every exclusion mechanism in play presents durable, fully
  backed, token-carrying evidence.
* `derived_start_refuses`: a deployment with several processes in which an
  exclusion mechanism in play has an unbacked guard is refused at startup.
* `serving_backed`: a serving process whose build is derived from a manifest
  presents such evidence for every exclusion mechanism in play.
* `specified_guards_backed`: every guard the specified manifest declares is
  backed.
* `derived_specified`: the specified manifest classifies as the specified
  build.
* `derived_surveyed`: the surveyed manifest classifies as the reported
  build.
* `surveyed_unbacked`: the guards of the surveyed manifest that nothing
  backs.
* `surveyed_offenders`: which mechanisms keep the surveyed implementation
  out of each mode with several processes.
* `surveyed_native_admissible`: the surveyed implementation may run as one
  native process.
* `specified_admissible`: the specified manifest is admissible in every
  supported shape.
* `dropping_token_refused`: the specified manifest with the token removed
  from one protected write is refused in hybrid mode.
-/

namespace Hub.Runtime.Evidence

open Hub.Runtime.Topology
open Hub.Sql (GuardDecl allBacked unbacked)

/-! ## Evidence and classification -/

/-- What a build shows about one mechanism on one database. -/
structure Evidence where
  /-- Whether the mechanism is implemented and configured. -/
  present : Bool
  /-- Whether its state is rows of the authoritative database. -/
  durable : Bool
  /-- The guards of the transaction that commits the protected write. -/
  guards : List GuardDecl
  /-- Whether the protected write compares the mechanism's token in the
  statement that commits it. -/
  carriesToken : Bool
  deriving DecidableEq, Repr

/-- The strength the evidence supports. -/
def classify (e : Evidence) : Strength :=
  if !e.present then .missing
  else if !e.durable then .processLocal
  else if !e.guards.isEmpty && allBacked e.guards && e.carriesToken then .fenced
  else .admissionOnly

/-- The evidence a build presents, by database and mechanism. -/
abbrev Manifest := Database → Mechanism → Evidence

/-- The classification a manifest supports. This is the only way a build
obtains a strength table. -/
def Build.derived (manifest : Manifest) : Build :=
  fun database m => classify (manifest database m)

/-- A mechanism is classed as fenced exactly when it is present, durable,
has at least one declared guard, every guard is backed, and its protected
write carries the token. -/
theorem classify_fenced_iff (e : Evidence) :
    classify e = .fenced ↔
      e.present = true ∧ e.durable = true ∧ e.guards ≠ [] ∧ allBacked e.guards = true ∧
        e.carriesToken = true := by
  obtain ⟨present, durable, guards, token⟩ := e
  cases present <;> cases durable <;> cases token <;> cases guards <;>
    cases backed : allBacked _ <;> simp_all [classify]

/-- A mechanism with a guard that nothing backs is not fenced. -/
theorem observed_not_fenced {e : Evidence} {g : GuardDecl} (declared : g ∈ e.guards)
    (loose : g.backing = .observed) : classify e ≠ .fenced := by
  intro fenced
  have backed := ((classify_fenced_iff e).mp fenced).2.2.2.1
  exact (Hub.Sql.allBacked_iff e.guards).mp backed g declared loose

/-- A mechanism whose protected write does not carry the token is not
fenced, whatever its guards. -/
theorem tokenless_not_fenced {e : Evidence} (admission : e.carriesToken = false) :
    classify e ≠ .fenced := by
  intro fenced
  have carries := ((classify_fenced_iff e).mp fenced).2.2.2.2
  rw [admission] at carries
  cases carries

/-- A mechanism that declares no guard is not fenced. -/
theorem unguarded_not_fenced {e : Evidence} (none : e.guards = []) : classify e ≠ .fenced :=
  fun fenced => ((classify_fenced_iff e).mp fenced).2.2.1 none

/-! ## Admissibility over the derived classification -/

/-- In an admissible deployment with several processes, every exclusion
mechanism in play presents durable evidence whose guards are all backed and
whose protected write carries the token. -/
theorem derived_admissible_backed {manifest : Manifest} {d : Deployment}
    (ok : admissible (Build.derived manifest) d = true) (multi : d.mode.multi = true)
    {m : Mechanism} (used : inPlay d m = true) (exclusive : m.role = .exclusion) :
    (manifest d.database m).present = true ∧ (manifest d.database m).durable = true ∧
      (manifest d.database m).guards ≠ [] ∧
      (∀ g ∈ (manifest d.database m).guards, g.backing ≠ .observed) ∧
      (manifest d.database m).carriesToken = true := by
  have fenced : classify (manifest d.database m) = .fenced :=
    admissible_multi_fenced ok multi used exclusive
  obtain ⟨present, durable, some_, backed, token⟩ := (classify_fenced_iff _).mp fenced
  exact ⟨present, durable, some_, (Hub.Sql.allBacked_iff _).mp backed, token⟩

/-- A deployment with several processes in which an exclusion mechanism in
play has a guard that nothing backs is refused at startup. -/
theorem derived_start_refuses {manifest : Manifest} {d : Deployment}
    (multi : d.mode.multi = true) {m : Mechanism} (used : inPlay d m = true)
    (exclusive : m.role = .exclusion) {g : GuardDecl}
    (declared : g ∈ (manifest d.database m).guards) (loose : g.backing = .observed) :
    start (Build.derived manifest) d ≠ none := by
  intro proceeds
  have ok := (start_ok_iff _ _).mp proceeds
  exact (derived_admissible_backed ok multi used exclusive).2.2.2.1 g declared loose

/-- A serving process whose build is derived from a manifest presents, for
every exclusion mechanism in play in a mode with several processes, durable
evidence with every guard backed and the token in the protected write. -/
theorem serving_backed {manifest : Manifest} {cfg : Startup.Config}
    (derived : cfg.build = Build.derived manifest) {s : Startup.State}
    (run : Star (Startup.Step cfg) Startup.State.initial s) (serving : s.phase = .serving)
    (multi : cfg.deployment.mode.multi = true) {m : Mechanism}
    (used : inPlay cfg.deployment m = true) (exclusive : m.role = .exclusion) :
    (manifest cfg.deployment.database m).durable = true ∧
      (∀ g ∈ (manifest cfg.deployment.database m).guards, g.backing ≠ .observed) ∧
      (manifest cfg.deployment.database m).carriesToken = true := by
  have ok := Startup.serving_admissible run serving
  rw [derived] at ok
  have all := derived_admissible_backed ok multi used exclusive
  exact ⟨all.2.1, all.2.2.2.1, all.2.2.2.2⟩

/-! ## The specified manifest -/

/-- The guards of a fenced lease (`Hub.Lease`): the acquisition compares
the lease row it updates, and the protected write compares the holder's
token in the same checked batch. -/
def leaseGuards (row : String) : List GuardDecl :=
  [{ transition := "acquire", guard := "the lease is free or expired at the generation read",
     backing := .compareAndSwap, row := row },
   { transition := "write", guard := "the writer's token is the current holder's",
     backing := .compareAndSwap, row := row }]

/-- The guards of a durable job claim (`Hub.Job`): every owner step compares
the claim number on the row it writes. -/
def jobGuards : List GuardDecl :=
  [{ transition := "claim", guard := "the job is claimable and has claims left",
     backing := .compareAndSwap, row := "job.claims" },
   { transition := "complete", guard := "the claim number is the row's current claim",
     backing := .compareAndSwap, row := "job.claims" }]

/-- Evidence of a mechanism held in one process: present, and nothing
more. -/
def Evidence.local : Evidence :=
  { present := true, durable := false, guards := [], carriesToken := false }

/-- Evidence of a fenced mechanism with the given guards. -/
def Evidence.fencedBy (guards : List GuardDecl) : Evidence :=
  { present := true, durable := true, guards := guards, carriesToken := true }

/-- The evidence of each exclusion mechanism that the specification fences,
taken from the module that specifies it. -/
def specifiedGuards : Mechanism → List GuardDecl
  | .publishLease => leaseGuards "publish_leases"
  | .controllerLease => leaseGuards "controller_leases"
  | .scanClaim => Placement.guards
  | .jobClaim => jobGuards
  | .queueExecution => Loops.guards
  | .keyGuard => Mutation.guards
  | .ingressNonce => Ingress.guards
  | .egressNonce => Egress.guards
  | _ => []

/-- The evidence this specification requires. Optimizations and the
local-file mechanisms live in one process; the publish lease may stay in
memory on SQLite, which one process owns; every other exclusion mechanism
is fenced by the guards of the module that specifies it. -/
def Manifest.specified : Manifest := fun database m =>
  match m.role, m, database with
  | .optimization, _, _ => .local
  | .exclusion, .localDeleteLock, _ | .exclusion, .snapshotMutex, _ => .local
  | .exclusion, .publishLease, .sqlite => .local
  | .exclusion, m, _ => .fencedBy (specifiedGuards m)

/-- Every guard the specified manifest declares is backed. -/
theorem specified_guards_backed (database : Database) (m : Mechanism) :
    allBacked (Manifest.specified database m).guards = true := by
  cases database <;> cases m <;> decide

/-- The specified manifest classifies as the specified build: the table
`Topology.Build.specified` is what this evidence supports, mechanism by
mechanism and database by database. -/
theorem derived_specified : Build.derived .specified = Topology.Build.specified := by
  funext database m
  cases database <;> cases m <;> decide

/-- The specified manifest is admissible in every supported shape. -/
theorem specified_admissible :
    admissible (Build.derived .specified) .native = true ∧
      admissible (Build.derived .specified) .replicated = true ∧
      admissible (Build.derived .specified) .replicatedMysql = true ∧
      admissible (Build.derived .specified) .workerOnly = true ∧
      admissible (Build.derived .specified) .hybrid = true := by
  rw [derived_specified]
  exact specified_admits

/-! ## The surveyed manifest -/

/-- The publish lease as surveyed on a shared database: the acquiring
statement compares the lease row, and nothing in the transaction that
commits a publication reads it. -/
def surveyedPublishLease : Evidence :=
  { present := true, durable := true
    guards :=
      [{ transition := "acquire", guard := "the lease is free, expired, or already this holder's",
         backing := .compareAndSwap, row := "publish_leases" },
       { transition := "commit publication", guard := "this publication still holds the lease",
         backing := .observed, row := "publish_leases" }]
    carriesToken := false }

/-- The queue execution claim as surveyed: the row is created and claimed by
three separate statements, and the token is compared only by the completing
statement, after the effect. -/
def surveyedQueueExecution : Evidence :=
  { present := true, durable := true
    guards :=
      [{ transition := "claim", guard := "no live claim exists for the job",
         backing := .observed, row := "worker_jobs" },
       { transition := "complete", guard := "the lease token is the row's",
         backing := .compareAndSwap, row := "worker_jobs.lease_token" }]
    carriesToken := false }

/-- A mechanism that is not implemented. -/
def Evidence.absent : Evidence :=
  { present := false, durable := false, guards := [], carriesToken := false }

/-- The evidence the surveyed implementation presents. -/
def Manifest.surveyed : Manifest := fun database m =>
  match m, database with
  | .publishLease, .postgres | .publishLease, .durableObject => surveyedPublishLease
  | .publishLease, _ => .local
  | .queueExecution, _ => surveyedQueueExecution
  | .ingressNonce, _ => .absent
  | m, database => Manifest.specified database m

/-- The surveyed manifest classifies as the reported build. -/
theorem derived_surveyed : Build.derived .surveyed = Topology.Build.reported := by
  funext database m
  cases database <;> cases m <;> decide

/-- The guards of the surveyed implementation that nothing backs: the
publication commit's reliance on the lease, and the queue claim's check
that no live claim exists. -/
theorem surveyed_unbacked :
    (unbacked (Manifest.surveyed .postgres .publishLease).guards).map (·.guard) =
        ["this publication still holds the lease"] ∧
      (unbacked (Manifest.surveyed .durableObject .queueExecution).guards).map (·.guard) =
        ["no live claim exists for the job"] := by
  decide

/-- Which mechanisms keep the surveyed implementation out of each mode with
several processes. -/
theorem surveyed_offenders :
    offenders (Build.derived .surveyed) .replicated = [.publishLease] ∧
      offenders (Build.derived .surveyed) .replicatedMysql = [.publishLease] ∧
      offenders (Build.derived .surveyed) .hybrid = [.publishLease, .ingressNonce] ∧
      offenders (Build.derived .surveyed) .workerOnly = [.publishLease, .queueExecution] := by
  rw [derived_surveyed]
  decide

/-- The surveyed implementation may run as one native process. -/
theorem surveyed_native_admissible : admissible (Build.derived .surveyed) .native = true := by
  rw [derived_surveyed]
  exact reported_native_admissible

/-! ## Evidence cannot be waved through -/

/-- The specified manifest with the token removed from the protected write
of one mechanism on one database. -/
def Manifest.withoutToken (manifest : Manifest) (database : Database) (m : Mechanism) :
    Manifest :=
  fun db mech =>
    if db = database ∧ mech = m then { manifest db mech with carriesToken := false }
    else manifest db mech

/-- Removing the token from the key guard's protected write, with every
guard still declared and backed, makes hybrid mode inadmissible: startup
names the key guard. -/
theorem dropping_token_refused :
    start (Build.derived (Manifest.specified.withoutToken .postgres .keyGuard)) .hybrid =
      some ⟨[], [.keyGuard]⟩ := by
  decide

end Hub.Runtime.Evidence
