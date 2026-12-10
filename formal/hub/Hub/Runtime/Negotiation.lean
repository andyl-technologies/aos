import Hub.Lifecycle.Versions
import Hub.Runtime.Startup
import Hub.Runtime.WorkPlan

/-!
# Storage work is version negotiation

`Hub.Lifecycle.Versions` states the general rule for two separately deployed
components: an operation is issued only at a version both sides speak and
only when the peer advertises every capability the operation needs; a
receiver reads a message only under the message's own version; and a
rollout changes one component at a time without stranding a plan in flight.
`Hub.Runtime.Startup` and `Hub.Runtime.WorkPlan` specify the native Hub's
readiness gate and the storage executor's validation. This module proves
that those two are instances of the general rule, so that the rollout
guarantees of the lifecycle model hold of storage work plans.

## The correspondence

There are two protocol families between a native Hub and its Worker
(`Family`): the storage-work protocol, whose versions are protocol numbers,
and the console assets, whose "version" is the identity of the asset bundle.
A Worker's capability reply (`Startup.Peer`) is an advertisement
(`peerAdvert`): one storage-work version per protocol it accepts, the
console bundle it serves, and its named capabilities. A native Hub
advertises the protocol versions it can issue and the bundle its pages
reference (`nativeAdvert`).

* **Readiness is negotiation.** `Startup.pair` succeeds exactly when
  `Versions.negotiate` agrees the storage-work protocol with every
  configured capability, and agrees the console bundle when the process
  renders pages (`pair_is_negotiation`). A capability the Worker did not
  advertise is reported by both and is never assumed
  (`missing_capability_not_ready`).
* **Each plan is negotiated.** A native Hub issues an operation only at
  `issue native peer operation`: the highest storage-work version in the
  intersection of what it speaks and what its paired executor accepts, and
  only if the executor advertises the capabilities that operation needs
  (`capabilitiesOf`). Metadata batching and version-conditioned deletion are
  capabilities of their own: without them those operations are not issued,
  and every other operation is unaffected (`batch_needs_capability`,
  `delete_needs_capability`, `other_operations_unaffected`).
* **A plan is executed under its own version.** The executor's version check
  is `Versions.parse` with one closed schema per version it implements
  (`validate_is_parse`). It accepts a plan only under the version the plan
  carries, and only until the plan's expiry on the executor's clock
  (`executes_own_version`, `expired_not_executed`). There is no fallback to
  another version.
* **Across a rollout.** Take any schedule `Versions.Step` admits, with the
  executors of release `n` implementing exactly the versions that release
  accepts. Every plan delivered to an executor is one whose version that
  executor implements, so it is never refused for its version and never
  executed under another (`rollout_plan_understood`,
  `rollout_never_misread`). A plan in flight stays readable by every
  registered executor until it expires (`rollout_inflight_readable`).

The readiness gate runs once per process start. An executor redeployed
afterwards is not caught by it; it is caught, fail-closed, by the executor's
own check (`redeployed_executor_refuses`) and by the registration rule of
the lifecycle model, which keeps a version in use from being withdrawn while
a plan at that version is in flight.

## What an implementer must do

Compute the version of every plan with `issue` from the executor's current
advertisement, never from a constant. Register each executor release before
it serves and read the registrations in the transaction that issues a plan,
as `Hub.Lifecycle.Versions` describes. Treat `metadataBatch` and
`gcIncarnation` as required for the operations that need them, not as
optional optimizations.

## What backs each guard

Negotiation reads the peer's authenticated capability reply and no database
row. The rollout guards are those of `Hub.Lifecycle.Versions`: registration
rows read under the registry's guard row.

## Assumptions

* The capability reply is authentic: it is what the paired Worker serves.
* An executor of a release implements exactly the versions the release
  accepts (`rel.accepts`); this is what a release is.

## Theorems

* `mem_versionsOf_work`, `mem_versionsOf_console`: what a version list
  contains.
* `firstFailure_mem`: a reported failure is one of the checks.
* `mem_peerAdvert_work`, `mem_peerAdvert_console`, `mem_nativeAdvert_work`,
  `mem_nativeAdvert_console`: what the advertisements contain.
* `pair_is_negotiation`: readiness succeeds exactly when negotiation agrees
  the protocol with every capability, and the console bundle if needed.
* `missing_capability_not_ready`: a needed capability the Worker lacks fails
  both negotiation and readiness.
* `console_mismatch_not_ready`: a different console bundle shares no version
  of the console family and fails readiness.
* `issue_in_intersection`: an issued version is spoken by the native Hub and
  accepted by the executor, which has every capability the operation needs.
* `issue_complete`: when a common version exists and the executor is
  capable, the operation is issued, at a version at least that high.
* `issue_needs_capability`: an operation whose capability the executor lacks
  is not issued at any version.
* `batch_needs_capability`, `delete_needs_capability`: the two instances.
* `other_operations_unaffected`: an operation that needs only the base
  capability is issued whether or not the executor has the others.
* `validate_is_parse`: a plan the executor accepts is read by
  `Versions.parse` under exactly its own version.
* `executes_own_version`: a plan is executed only under the version it
  carries, by an executor that implements it, before its expiry.
* `expired_not_executed`: an expired plan is not executed under any version.
* `unsupported_version_refused`: a plan at a version the executor does not
  implement is not executed.
* `refused_version_unimplemented`: a plan refused for its version carries a
  version the executor does not implement.
* `rollout_plan_understood`: in every reachable rollout state, a delivered
  plan is not refused for its version.
* `rollout_never_misread`: and it is executed under its own version or not
  at all.
* `rollout_inflight_readable`: every plan in flight carries a version every
  registered executor implements.
* `redeployed_executor_refuses`: a plan for an executor that no longer
  implements its version is refused, not reinterpreted.
* `stale_pairing_issues_nothing`: negotiation against the redeployed
  executor's advertisement issues nothing.
-/

namespace Hub.Runtime.Negotiation

open Hub.Lifecycle.Versions (Advert Outcome negotiate negotiate_agreed negotiate_complete)
open Hub.Runtime.Startup (Capability Peer Needs pair pair_ready_iff)

/-! ## The advertisements -/

/-- The protocol families between a native Hub and its Worker. -/
inductive Family where
  /-- The storage-work protocol. Its versions are protocol numbers. -/
  | storageWork
  /-- The console assets. Its one version is the bundle's identity. -/
  | console
  deriving DecidableEq, Repr

/-- The versions an advertisement lists for a set of storage-work protocol
numbers and an optional console bundle. -/
def versionsOf (protocols : List Nat) (console : Option Nat) : List (Family × Nat) :=
  protocols.map (fun v => (Family.storageWork, v)) ++
    match console with
    | some bundle => [(Family.console, bundle)]
    | none => []

/-- A Worker's capability reply as an advertisement. -/
def peerAdvert (peer : Peer) : Advert Family Capability :=
  { versions := versionsOf peer.protocols peer.consoleAsset, capabilities := peer.capabilities }

/-- What a native Hub advertises: the storage-work versions it can issue and
the console bundle its pages reference. It is the issuer, so its own
capabilities are not consulted. -/
def nativeAdvert (protocols : List Nat) (console : Option Nat) : Advert Family Capability :=
  { versions := versionsOf protocols console, capabilities := [] }

/-- A storage-work version is listed exactly when it is one of the protocol
numbers. -/
theorem mem_versionsOf_work {protocols : List Nat} {console : Option Nat} {v : Nat} :
    (Family.storageWork, v) ∈ versionsOf protocols console ↔ v ∈ protocols := by
  cases console <;> simp [versionsOf]

/-- A console version is listed exactly when it is the bundle. -/
theorem mem_versionsOf_console {protocols : List Nat} {console : Option Nat} {b : Nat} :
    (Family.console, b) ∈ versionsOf protocols console ↔ console = some b := by
  cases console <;> simp [versionsOf, eq_comm]

/-- A Worker advertises a storage-work version exactly when it accepts that
protocol. -/
theorem mem_peerAdvert_work {peer : Peer} {v : Nat} :
    (Family.storageWork, v) ∈ (peerAdvert peer).versions ↔ v ∈ peer.protocols :=
  mem_versionsOf_work

/-- A Worker advertises a console version exactly when it serves that
bundle. -/
theorem mem_peerAdvert_console {peer : Peer} {b : Nat} :
    (Family.console, b) ∈ (peerAdvert peer).versions ↔ peer.consoleAsset = some b :=
  mem_versionsOf_console

/-- A native Hub advertises a storage-work version exactly when it can issue
it. -/
theorem mem_nativeAdvert_work {protocols : List Nat} {console : Option Nat} {v : Nat} :
    (Family.storageWork, v) ∈ (nativeAdvert protocols console).versions ↔ v ∈ protocols :=
  mem_versionsOf_work

/-- A native Hub advertises a console version exactly when its pages
reference that bundle. -/
theorem mem_nativeAdvert_console {protocols : List Nat} {console : Option Nat} {b : Nat} :
    (Family.console, b) ∈ (nativeAdvert protocols console).versions ↔ console = some b :=
  mem_versionsOf_console

/-! ## Readiness is negotiation -/

/-- The readiness question for the storage-work protocol: the family, and
every capability the process's configured features use. -/
def readinessOperation (needs : Needs) : Hub.Lifecycle.Versions.Operation Family Capability :=
  { family := .storageWork, needs := needs.capabilities }

/-- The readiness question for the console assets. -/
def consoleOperation : Hub.Lifecycle.Versions.Operation Family Capability :=
  { family := .console, needs := [] }

/-- What the process advertises at startup: the one protocol version it
issues and the bundle it references. -/
def startupAdvert (needs : Needs) : Advert Family Capability :=
  nativeAdvert [needs.protocol] needs.consoleAsset

/-- **The readiness gate is an instance of negotiation.** Pairing succeeds
exactly when negotiation agrees the storage-work protocol at the version the
process issues, with every capability it needs, and, when the process
renders pages, agrees the console family at the bundle they reference. -/
theorem pair_is_negotiation (needs : Needs) (peer : Peer) :
    pair needs (some peer) = none ↔
      negotiate (startupAdvert needs) (peerAdvert peer) (readinessOperation needs) =
          .agreed needs.protocol ∧
        ∀ bundle, needs.consoleAsset = some bundle →
          negotiate (startupAdvert needs) (peerAdvert peer) consoleOperation =
            .agreed bundle := by
  rw [pair_ready_iff]
  constructor
  · rintro ⟨p, same, speaks, capable, console⟩
    cases same
    constructor
    · obtain ⟨u, agreed, _⟩ :=
        negotiate_complete (issuer := startupAdvert needs) (peer := peerAdvert peer)
          (op := readinessOperation needs) (v := needs.protocol)
          (mem_nativeAdvert_work.mpr (List.mem_singleton.mpr rfl))
          (mem_peerAdvert_work.mpr speaks) capable
      have mine := (negotiate_agreed agreed).1
      have : u = needs.protocol := List.mem_singleton.mp (mem_nativeAdvert_work.mp mine)
      rw [agreed, this]
    · intro bundle wanted
      obtain ⟨u, agreed, _⟩ :=
        negotiate_complete (issuer := startupAdvert needs) (peer := peerAdvert peer)
          (op := consoleOperation) (v := bundle) (mem_nativeAdvert_console.mpr wanted)
          (mem_peerAdvert_console.mpr (console bundle wanted)) (fun _ h => nomatch h)
      have mine := mem_nativeAdvert_console.mp (negotiate_agreed agreed).1
      have : u = bundle := Option.some.inj (mine.symm.trans wanted)
      rw [agreed, this]
  · rintro ⟨work, console⟩
    have facts := negotiate_agreed work
    refine ⟨peer, rfl, mem_peerAdvert_work.mp facts.2.1, facts.2.2, fun bundle wanted => ?_⟩
    exact mem_peerAdvert_console.mp (negotiate_agreed (console bundle wanted)).2.1

/-- A capability the process needs and the Worker did not advertise fails
negotiation at every version and fails readiness: it is never assumed. -/
theorem missing_capability_not_ready {needs : Needs} {peer : Peer} {c : Capability}
    (needed : c ∈ needs.capabilities) (lacks : c ∉ peer.capabilities) :
    (∀ v, negotiate (startupAdvert needs) (peerAdvert peer) (readinessOperation needs) ≠
        .agreed v) ∧
      pair needs (some peer) ≠ none := by
  have closed : ∀ v, negotiate (startupAdvert needs) (peerAdvert peer)
      (readinessOperation needs) ≠ .agreed v :=
    fun v agreed => lacks ((negotiate_agreed agreed).2.2 c needed)
  exact ⟨closed, fun ready => closed _ ((pair_is_negotiation needs peer).mp ready).1⟩

/-- A Worker that serves a different console bundle, or none, shares no
version of the console family with the process, and readiness fails. -/
theorem console_mismatch_not_ready {needs : Needs} {peer : Peer} {bundle : Nat}
    (wanted : needs.consoleAsset = some bundle) (differs : peer.consoleAsset ≠ some bundle) :
    (∀ v, negotiate (startupAdvert needs) (peerAdvert peer) consoleOperation ≠ .agreed v) ∧
      pair needs (some peer) ≠ none := by
  have closed : ∀ v, negotiate (startupAdvert needs) (peerAdvert peer) consoleOperation ≠
      .agreed v := by
    intro v agreed
    have facts := negotiate_agreed agreed
    have mine := mem_nativeAdvert_console.mp facts.1
    have theirs := mem_peerAdvert_console.mp facts.2.1
    exact differs (theirs.trans (mine.symm.trans wanted))
  exact ⟨closed, fun ready => closed _ (((pair_is_negotiation needs peer).mp ready).2 _ wanted)⟩

/-! ## Each plan is negotiated -/

/-- The capabilities an executor must advertise before an operation is
issued to it. Every operation needs the closed operation set; batched
metadata inspection and version-conditioned deletion each need their own. -/
def capabilitiesOf : WorkPlan.Operation → List Capability
  | .inspectMetadataObjects => [.storageWork, .metadataBatch]
  | .deleteIfMatches => [.storageWork, .gcIncarnation]
  | _ => [.storageWork]

/-- A storage work operation as an operation of the storage-work family. -/
def workOperation (op : WorkPlan.Operation) :
    Hub.Lifecycle.Versions.Operation Family Capability :=
  { family := .storageWork, needs := capabilitiesOf op }

/-- The native Hub's decision for one plan: the version to issue it at, or
why it is not issued. `native` is the protocol versions this native Hub can
issue. -/
def issue (native : List Nat) (peer : Peer) (op : WorkPlan.Operation) : Outcome Capability :=
  negotiate (nativeAdvert native none) (peerAdvert peer) (workOperation op)

/-- **A native Hub issues only inside the intersection.** An issued version
is one the native Hub speaks and its paired executor accepts, and the
executor advertises every capability the operation needs. -/
theorem issue_in_intersection {native : List Nat} {peer : Peer} {op : WorkPlan.Operation}
    {v : Nat} (issued : issue native peer op = .agreed v) :
    v ∈ native ∧ v ∈ peer.protocols ∧ ∀ c ∈ capabilitiesOf op, c ∈ peer.capabilities := by
  have facts := negotiate_agreed issued
  exact ⟨mem_nativeAdvert_work.mp facts.1, mem_peerAdvert_work.mp facts.2.1, facts.2.2⟩

/-- When both sides share a version and the executor has the capabilities,
the operation is issued, at a version at least that high: negotiation does
not refuse work it could do. -/
theorem issue_complete {native : List Nat} {peer : Peer} {op : WorkPlan.Operation} {v : Nat}
    (mine : v ∈ native) (theirs : v ∈ peer.protocols)
    (capable : ∀ c ∈ capabilitiesOf op, c ∈ peer.capabilities) :
    ∃ u, issue native peer op = .agreed u ∧ v ≤ u :=
  negotiate_complete (issuer := nativeAdvert native none) (peer := peerAdvert peer)
    (op := workOperation op) (mem_nativeAdvert_work.mpr mine) (mem_peerAdvert_work.mpr theirs)
    capable

/-- An operation whose capability the executor did not advertise is not
issued at any version. -/
theorem issue_needs_capability {native : List Nat} {peer : Peer} {op : WorkPlan.Operation}
    {c : Capability} (needed : c ∈ capabilitiesOf op) (lacks : c ∉ peer.capabilities) (v : Nat) :
    issue native peer op ≠ .agreed v :=
  fun issued => lacks ((issue_in_intersection issued).2.2 c needed)

/-- Without the metadata-batching capability, batched metadata inspection is
not issued. -/
theorem batch_needs_capability {native : List Nat} {peer : Peer}
    (lacks : Capability.metadataBatch ∉ peer.capabilities) (v : Nat) :
    issue native peer .inspectMetadataObjects ≠ .agreed v :=
  issue_needs_capability (by simp [capabilitiesOf]) lacks v

/-- Without the versioned-delete capability, no delete is issued: an
executor that cannot bind a delete to the reviewed upload is never asked to
delete. -/
theorem delete_needs_capability {native : List Nat} {peer : Peer}
    (lacks : Capability.gcIncarnation ∉ peer.capabilities) (v : Nat) :
    issue native peer .deleteIfMatches ≠ .agreed v :=
  issue_needs_capability (by simp [capabilitiesOf]) lacks v

/-- An operation that needs only the base capability is decided the same
whatever else the executor advertises: a missing capability withdraws the
operations that need it and no others. -/
theorem other_operations_unaffected {native : List Nat} {peer : Peer} {v : Nat}
    (mine : v ∈ native) (theirs : v ∈ peer.protocols)
    (base : Capability.storageWork ∈ peer.capabilities) :
    ∃ u, issue native peer .head = .agreed u ∧ v ≤ u :=
  issue_complete mine theirs (by
    intro c listed
    have : c = .storageWork := by simpa [capabilitiesOf] using listed
    exact this ▸ base)

/-! ## A plan is executed under its own version -/

variable {ι : Type} [DecidableEq ι]

/-- The version an executor executes a plan under at its clock reading:
the plan's own, if the plan is accepted, and none otherwise. -/
def executes (ex : WorkPlan.Executor ι) (clock : Nat) (plan : WorkPlan.Plan ι) : Option Nat :=
  match WorkPlan.validate ex clock plan with
  | .ok _ => some plan.version
  | .error _ => none

/-- An executor's version schemas, in the lifecycle model's terms: one
closed schema for each storage-work version it implements, and none for any
other. The members of a plan are checked by `WorkPlan.validate`; here only
the version is at issue. -/
def schemas (ex : WorkPlan.Executor ι) (_family : Family) (version : Nat) :
    Option (Hub.Lifecycle.Versions.Schema Unit) :=
  if version ∈ ex.versions then some ⟨[], []⟩ else none

/-- A plan as a versioned message. -/
def message (plan : WorkPlan.Plan ι) : Hub.Lifecycle.Versions.Message Family Unit :=
  { family := .storageWork, version := plan.version, members := [] }

/-- The executor's version check is the lifecycle model's `parse`: an
accepted plan is read under exactly the version it carries. -/
theorem validate_is_parse {ex : WorkPlan.Executor ι} {clock : Nat} {plan : WorkPlan.Plan ι}
    {acc : WorkPlan.Access ι} (accepted : WorkPlan.validate ex clock plan = .ok acc) :
    Hub.Lifecycle.Versions.parse (schemas ex) (message plan) = .accepted plan.version := by
  have implemented := (WorkPlan.validate_sound accepted).version
  simp [Hub.Lifecycle.Versions.parse, schemas, message, implemented]

/-- **A plan is interpreted under the version it was issued with, until its
expiry.** If an executor executes a plan under a version, that version is
the plan's own, the executor implements it, and the plan has not expired by
the executor's clock. -/
theorem executes_own_version {ex : WorkPlan.Executor ι} {clock : Nat} {plan : WorkPlan.Plan ι}
    {v : Nat} (ran : executes ex clock plan = some v) :
    v = plan.version ∧ v ∈ ex.versions ∧ clock < plan.expires := by
  unfold executes at ran
  split at ran
  · next acc accepted =>
    have sound := WorkPlan.validate_sound accepted
    cases ran
    exact ⟨rfl, sound.version, sound.live⟩
  · cases ran

/-- An expired plan is not executed under any version. -/
theorem expired_not_executed {ex : WorkPlan.Executor ι} {clock : Nat} {plan : WorkPlan.Plan ι}
    (past : plan.expires ≤ clock) : executes ex clock plan = none := by
  cases ran : executes ex clock plan with
  | none => rfl
  | some v => exact absurd (executes_own_version ran).2.2 (Nat.not_lt.mpr past)

/-- A plan at a version the executor does not implement is not executed. -/
theorem unsupported_version_refused {ex : WorkPlan.Executor ι} {clock : Nat}
    {plan : WorkPlan.Plan ι} (unknown : plan.version ∉ ex.versions) :
    executes ex clock plan = none := by
  cases ran : executes ex clock plan with
  | none => rfl
  | some v =>
    have facts := executes_own_version ran
    exact absurd (facts.1 ▸ facts.2.1) unknown

/-- A refusal reason names a check that failed. -/
theorem firstFailure_mem {cs : List (Bool × WorkPlan.Refusal)} {why : WorkPlan.Refusal}
    (failed : WorkPlan.firstFailure cs = some why) : (false, why) ∈ cs := by
  induction cs with
  | nil => cases failed
  | cons c rest ih =>
    obtain ⟨ok, reason⟩ := c
    cases ok with
    | true => exact List.mem_cons_of_mem _ (ih (by simpa [WorkPlan.firstFailure] using failed))
    | false =>
      have : reason = why := by simpa [WorkPlan.firstFailure] using failed
      rw [this]
      exact List.mem_cons_self

/-- A plan refused for its version carries a version the executor does not
implement. -/
theorem refused_version_unimplemented {ex : WorkPlan.Executor ι} {clock : Nat}
    {plan : WorkPlan.Plan ι}
    (refused : WorkPlan.validate ex clock plan = .error .unsupportedVersion) :
    plan.version ∉ ex.versions := by
  unfold WorkPlan.validate at refused
  split at refused
  · cases refused
  · next why failed =>
    have same : why = .unsupportedVersion := Except.error.inj refused
    subst same
    have listed := firstFailure_mem failed
    simpa [WorkPlan.checks] using listed

/-! ## Across a rollout -/

open Hub.Lifecycle.Versions (Releases)

/-- **No plan is refused for its version across a rollout.** In every state
a rollout schedule of the lifecycle model can reach, a plan delivered to an
executor of some release carries a version that executor implements. -/
theorem rollout_plan_understood {rel : Releases} {s : Hub.Lifecycle.Versions.State}
    (reach : Star (Hub.Lifecycle.Versions.Step rel) Hub.Lifecycle.Versions.State.initial s)
    {release : Nat} {plan : WorkPlan.Plan ι} (delivered : (release, plan.version) ∈ s.delivered)
    {ex : WorkPlan.Executor ι} (implements : ex.versions = rel.accepts release) (clock : Nat) :
    WorkPlan.validate ex clock plan ≠ .error .unsupportedVersion := by
  intro refused
  have unknown := refused_version_unimplemented refused
  rw [implements] at unknown
  exact unknown (Hub.Lifecycle.Versions.delivery_understood reach delivered)

/-- **No storage work plan is executed under a protocol version other than
its own, across any rollout schedule the lifecycle model admits.** A plan
delivered to an executor of a registered release is executed under the
version it was issued with, or not at all, and never because its version
was unknown to the executor. -/
theorem rollout_never_misread {rel : Releases} {s : Hub.Lifecycle.Versions.State}
    (reach : Star (Hub.Lifecycle.Versions.Step rel) Hub.Lifecycle.Versions.State.initial s)
    {release : Nat} {plan : WorkPlan.Plan ι} (delivered : (release, plan.version) ∈ s.delivered)
    {ex : WorkPlan.Executor ι} (implements : ex.versions = rel.accepts release) (clock : Nat) :
    (∀ v, executes ex clock plan = some v → v = plan.version) ∧
      plan.version ∈ ex.versions ∧
      WorkPlan.validate ex clock plan ≠ .error .unsupportedVersion :=
  ⟨fun _ ran => (executes_own_version ran).1,
    implements ▸ Hub.Lifecycle.Versions.delivery_understood reach delivered,
    rollout_plan_understood reach delivered implements clock⟩

omit [DecidableEq ι] in
/-- Every plan in flight carries a version that every registered executor
implements: a rollout step never leaves an issued plan unreadable before it
expires. -/
theorem rollout_inflight_readable {rel : Releases} {s : Hub.Lifecycle.Versions.State}
    (reach : Star (Hub.Lifecycle.Versions.Step rel) Hub.Lifecycle.Versions.State.initial s)
    {plan : WorkPlan.Plan ι} (inflight : plan.version ∈ s.inflight) {release : Nat}
    (registered : release ∈ s.registered) {ex : WorkPlan.Executor ι}
    (implements : ex.versions = rel.accepts release) : plan.version ∈ ex.versions :=
  implements ▸ Hub.Lifecycle.Versions.inflight_understood reach inflight registered

/-! ## A Worker redeployed after pairing -/

/-- An executor that implements only version 2, with one binding snapshot. -/
def redeployed : WorkPlan.Executor Nat :=
  { audience := 1, deployment := 1, issuers := [7], versions := [2], parsers := [1],
    snapshots := [⟨3, 1, 1, [9], [⟨.read, 5, 1⟩], false⟩], policy := .standard }

/-- A version 1 plan, valid in every other respect for that executor. -/
def oldPlan : WorkPlan.Plan Nat :=
  { version := 1, planId := 1, operationId := 1, signer := 7, audience := 1, deployment := 1,
    issued := 100, expires := 130, placement := 2, placementVersion := 1, binding := 3,
    bindingVersion := 1, snapshot := 1, credentials := [⟨.read, 5, 1⟩], root := [9],
    operation := .head, selector := [.name 4], parser := 1, cursor := 0,
    limits := ⟨1, 1024, 1024⟩, review := none }

/-- **Pairing once is not a licence.** A plan at the version agreed at
startup, sent to an executor that was since redeployed without that
version, is refused for its version and executed under none. The same plan
at version 2 is accepted: only the version differs. -/
theorem redeployed_executor_refuses :
    WorkPlan.validate redeployed 100 oldPlan = .error .unsupportedVersion ∧
      executes redeployed 100 oldPlan = none ∧
      executes redeployed 100 { oldPlan with version := 2 } = some 2 := by
  have first : WorkPlan.firstFailure (WorkPlan.checks redeployed 100 oldPlan) =
      some .unsupportedVersion := by decide
  exact ⟨by simp only [WorkPlan.validate, first], by decide, by decide⟩

/-- Negotiating against the redeployed executor's advertisement issues
nothing at the old version: a native Hub that renegotiates per plan stops
issuing instead of being refused. -/
theorem stale_pairing_issues_nothing :
    issue [1] ⟨[2], [.storageWork], none⟩ .head = .noCommonVersion ∧
      issue [1, 2] ⟨[2], [.storageWork], none⟩ .head = .agreed 2 := by
  decide

end Hub.Runtime.Negotiation
