import Hub.Store

/-!
# Storage work plans: what a Worker will execute

In hybrid mode the native Hub never opens a bucket for bulk bytes. It asks a
Worker to do bounded work beside the storage and return a compact result.
The request is a **storage work plan**: a closed, versioned, signed body
that names exactly what may be touched. This module is the Worker's side:
what a plan contains, when the executor accepts it, what storage it may then
open, and how much it may send back. The native side, which decides whether
the result may change anything, is `Hub.Runtime.Result`.

## The plan

`Plan` carries the fields that fence it:

* identity: protocol `version`, `planId`, and `operationId` (the native
  operation the plan belongs to, stable across reissues, and the idempotency
  key of a mutation);
* authentication: the `signer` (the native service key that made the
  signature), the `audience` and `deployment` it is addressed to, and
  `issued` and `expires`;
* the resource fences of the domain model: `placement` and its resource
  version, `binding` and its resource version, the binding `snapshot`
  revision, and the credential references by purpose and generation;
* the selection: the frozen placement prefix `root`, the `operation` (one of
  the closed set), the `selector` relative to the prefix, the parser schema
  version, and the page `cursor`;
* `limits`, and for a destructive operation the `review`: the provider
  condition naming the reviewed object, its size, and the durable claim.

## Executor validation

`validate` accepts a plan only if every check passes, and reports the first
that fails:

1. the signature is by a trusted native key;
2. the protocol version is one the executor implements;
3. the plan is addressed to this executor and this deployment;
4. by the executor's own clock it has not expired, was not issued more than
   `skew` seconds in the future, and lives no longer than `maxLifetime`;
5. the executor holds a binding snapshot with the plan's binding, resource
   version, and revision that has not been withdrawn;
6. that snapshot's prefix is the plan's `root`;
7. every credential the plan names is one the snapshot admits, at the same
   generation, and the plan names one for each purpose the operation needs;
8. the selector is canonical: at least one segment, and no parent, current,
   empty, or encoded-separator segment;
9. the parser schema version is one the executor implements;
10. the requested result size is within the operation's cap;
11. a destructive operation carries its review.

The operation set is closed by construction: `Operation` is an enumeration,
and a wire name that is not in it is refused before anything else
(`validateNamed`).

On success the executor may open exactly `access plan`: the plan's
placement and binding at the plan's snapshot revision, the key obtained by
joining the selector to the frozen prefix, with the plan's credentials. No
field of the access is chosen by the executor.

## Bounded transfer

Every operation has a cap on the bytes it may return to the native Hub
(`Operation.resultCap`), independent of the size of the object it reads. An
operation whose projection would exceed the plan's limit returns a typed
`tooLarge` reply with no payload (`reply`). It never falls back to
returning the source. A copy streams between placements and returns a
receipt.

## Retries

A read or inspection may be retried against the same plan a bounded number
of times after a transient failure. A mutation is sent once
(`mayRetry`). A lost reply to a mutation is resolved by asking again under
the same operation identifier, which the per-key guard answers from its
receipt (`Hub.Runtime.Mutation`), never by a blind resend under a new one.
An expired plan is never extended by the executor: native reissues from
current state (`Hub.Runtime.Result`).

## Destructive operations

A delete is conditional on the reviewed object. The executor issues only
`deleteIfMatch` requests carrying the plan's condition (`deleteRequests`),
however many times it tries. A mismatch is reported; it is never turned
into an unconditional delete.

## Assumptions

* Unforgeable signatures: a plan's `signer` is the key that signed it.
* Bounded skew between the native clock and the executor clock, for
  liveness only: a plan from a clock too far ahead or behind is refused,
  never executed wrongly.

## Theorems

* `Operation.all_complete`, `Operation.ofName_name`: the closed set and its
  wire names.
* `Operation.resultCap_bounded`: every operation's result cap is at most
  `maxResultBytes`.
* `Policy.standard_valid`: the deployed constants satisfy the inequalities.
* `validate_ok_iff`: a plan is accepted exactly when no check fails.
* `validate_sound`: what an accepted plan guarantees.
* `validate_access`: an accepted plan opens exactly `access plan`.
* `access_as_issued`: the access names the plan's placement, binding,
  snapshot revision, and credentials.
* `key_under_prefix`: the key the executor opens lies under the frozen
  prefix.
* `key_exact`: for an accepted plan the key is the prefix followed by
  exactly the selector's names.
* `traversal_refused`: a selector with a non-canonical segment is refused.
* `expired_refused`: a plan that has expired by the executor's clock is
  refused.
* `unsigned_refused`: a plan not signed by a trusted native key is refused.
* `withdrawn_snapshot_refused`: a plan naming a snapshot the executor does
  not hold, or has withdrawn, is refused.
* `destructive_reviewed`: an accepted destructive plan carries its review.
* `validateNamed_unknown`: an operation outside the closed set is refused.
* `reply_bounded`, `transfer_bounded`: the bytes returned to native never
  exceed the plan's limit, the operation's cap, or `maxResultBytes`,
  whatever the size of the source.
* `mutation_never_resent`, `retry_bounded`: a mutation is not retried; a
  read is retried a bounded number of times.
* `delete_spares_other`: however often the executor retries, a delete whose
  condition does not hold removes nothing.
* `delete_removes_reviewed`: a delete whose condition holds removes the
  reviewed object.
-/

namespace Hub.Runtime.WorkPlan

open Hub.Store (Condition)

/-! ## The closed operation set -/

/-- A storage work operation of protocol version 1. -/
inductive Operation where
  /-- Read one object's provider metadata. -/
  | head
  /-- Enumerate a placement prefix in bounded pages. -/
  | listPage
  /-- Fetch and verify selected registry objects. -/
  | inspectRegistry
  /-- Read up to 32 admitted metadata paths. -/
  | inspectMetadataObjects
  /-- Parse admitted OCI descriptors and manifests. -/
  | inspectOci
  /-- Parse narinfo and closure metadata. -/
  | inspectCache
  /-- Derive search rows from a signed documentation archive. -/
  | inspectDocumentation
  /-- Return one signed documentation document. -/
  | inspectDocumentationContent
  /-- Apply an admitted predicate and projection to one object. -/
  | filterObject
  /-- Hash an object and check its identity. -/
  | verifyObject
  /-- Stream an object from one placement to another. -/
  | copyObject
  /-- Write one small native-authored metadata document. -/
  | putMetadata
  /-- Delete an object if it is the reviewed one. -/
  | deleteIfMatches
  deriving DecidableEq, Repr

/-- Every operation. -/
def Operation.all : List Operation :=
  [.head, .listPage, .inspectRegistry, .inspectMetadataObjects, .inspectOci, .inspectCache,
   .inspectDocumentation, .inspectDocumentationContent, .filterObject, .verifyObject,
   .copyObject, .putMetadata, .deleteIfMatches]

/-- The list names every operation. -/
theorem Operation.all_complete (op : Operation) : op ∈ Operation.all := by
  cases op <;> decide

/-- The wire name of an operation. -/
def Operation.name : Operation → String
  | .head => "head"
  | .listPage => "list_page"
  | .inspectRegistry => "inspect_registry"
  | .inspectMetadataObjects => "inspect_metadata_objects"
  | .inspectOci => "inspect_oci"
  | .inspectCache => "inspect_cache"
  | .inspectDocumentation => "inspect_documentation"
  | .inspectDocumentationContent => "inspect_documentation_content"
  | .filterObject => "filter_object"
  | .verifyObject => "verify_object"
  | .copyObject => "copy_object"
  | .putMetadata => "put_metadata"
  | .deleteIfMatches => "delete_if_matches"

/-- The operation a wire name denotes, if it is in the closed set. -/
def Operation.ofName (name : String) : Option Operation :=
  Operation.all.find? fun op => op.name == name

/-- Every operation is found by its own wire name. -/
theorem Operation.ofName_name (op : Operation) : Operation.ofName op.name = some op := by
  cases op <;> decide

/-- Whether an operation changes what a key holds. -/
def Operation.mutates : Operation → Bool
  | .copyObject | .putMetadata | .deleteIfMatches => true
  | _ => false

/-- Whether an operation removes an object. -/
def Operation.destructive : Operation → Bool
  | .deleteIfMatches => true
  | _ => false

/-- The most bytes any operation may return to the native Hub: one signed
documentation document of at most 12 MiB in base64 plus a 1 KiB envelope. -/
def maxResultBytes : Nat := (12 * 1024 * 1024 + 2) / 3 * 4 + 1024

/-- The most bytes an operation may return to the native Hub. Every
operation but the documentation-content read is capped at 256 KiB. -/
def Operation.resultCap : Operation → Nat
  | .inspectDocumentationContent => maxResultBytes
  | _ => 256 * 1024

/-- No operation's cap exceeds the largest. -/
theorem Operation.resultCap_bounded (op : Operation) : op.resultCap ≤ maxResultBytes := by
  cases op <;> decide

/-- What a credential is for. -/
inductive Purpose where
  /-- Reading objects. -/
  | read
  /-- Writing objects. -/
  | write
  /-- Deleting objects. -/
  | delete
  deriving DecidableEq, Repr

/-- The credential purposes an operation needs. -/
def Operation.needs : Operation → List Purpose
  | .copyObject => [.read, .write]
  | .putMetadata => [.write]
  | .deleteIfMatches => [.delete]
  | _ => [.read]

/-! ## The plan -/

variable {ι : Type}

/-- A reference to a credential: never the secret. -/
structure Credential (ι : Type) where
  /-- What it is for. -/
  purpose : Purpose
  /-- Which stored secret. -/
  reference : ι
  /-- Its generation. -/
  generation : Nat
  deriving DecidableEq, Repr

/-- One segment of an object selector as it appears on the wire. -/
inductive Segment (ι : Type) where
  /-- An ordinary name. -/
  | name (value : ι)
  /-- `..`. -/
  | parent
  /-- `.`. -/
  | current
  /-- An empty segment, as in `a//b`. -/
  | empty
  /-- A segment containing an encoded separator. -/
  | encoded
  deriving DecidableEq, Repr

/-- The name a canonical segment carries. -/
def Segment.name? : Segment ι → Option ι
  | .name value => some value
  | _ => none

/-- The segment a wire string denotes. An empty string, `.`, `..`, and a
string containing an encoded separator or a backslash are not names. -/
def Segment.ofWire (text : String) : Segment String :=
  if text = "" then .empty
  else if text = "." then .current
  else if text = ".." then .parent
  else if (text.splitOn "%2f").length > 1 || (text.splitOn "%2F").length > 1 ||
      (text.splitOn "%5c").length > 1 || (text.splitOn "%5C").length > 1 ||
      (text.splitOn "\\").length > 1 || (text.splitOn "/").length > 1 then .encoded
  else .name text

/-- The limits a plan asks the executor to observe. -/
structure Limits where
  /-- The most objects to open. -/
  objects : Nat
  /-- The most source bytes to read. -/
  sourceBytes : Nat
  /-- The most bytes to return to native. -/
  resultBytes : Nat
  deriving DecidableEq, Repr

/-- What a destructive operation was reviewed against. -/
structure Review where
  /-- The provider condition naming the reviewed object. -/
  condition : Condition
  /-- The reviewed size. -/
  size : Nat
  /-- The durable claim that authorizes the deletion. -/
  claim : Nat
  deriving DecidableEq, Repr

/-- A storage work plan, version 1. -/
structure Plan (ι : Type) where
  /-- The protocol version. -/
  version : Nat
  /-- This plan's identifier. A reissue has a new one. -/
  planId : Nat
  /-- The native operation, stable across reissues: the idempotency key of
  a mutation. -/
  operationId : Nat
  /-- The key that signed the plan. -/
  signer : ι
  /-- The executor the plan is addressed to. -/
  audience : ι
  /-- The deployment the plan belongs to. -/
  deployment : ι
  /-- The native clock at issue. -/
  issued : Nat
  /-- When the plan stops being valid. -/
  expires : Nat
  /-- The placement to use. -/
  placement : ι
  /-- The placement's resource version at issue. -/
  placementVersion : Nat
  /-- The binding to use. -/
  binding : ι
  /-- The binding's resource version at issue. -/
  bindingVersion : Nat
  /-- The binding snapshot revision the executor must hold. -/
  snapshot : Nat
  /-- The credentials to use, by purpose and generation. -/
  credentials : List (Credential ι)
  /-- The frozen placement prefix. -/
  root : List ι
  /-- The operation. -/
  operation : Operation
  /-- The object selector, relative to the prefix. -/
  selector : List (Segment ι)
  /-- The parser schema version. -/
  parser : Nat
  /-- The page cursor. -/
  cursor : Nat
  /-- The limits. -/
  limits : Limits
  /-- The review, for a destructive operation. -/
  review : Option Review
  deriving DecidableEq, Repr

/-! ## The executor -/

/-- A binding snapshot the executor holds: the nonsecret description of
where a binding's objects live and which credentials may open them. -/
structure Snapshot (ι : Type) where
  /-- The binding. -/
  binding : ι
  /-- The binding's resource version. -/
  bindingVersion : Nat
  /-- The snapshot revision. -/
  revision : Nat
  /-- The prefix. -/
  root : List ι
  /-- The credentials it admits. -/
  credentials : List (Credential ι)
  /-- Whether native has withdrawn it. -/
  withdrawn : Bool
  deriving DecidableEq, Repr

/-- The time and retry constants of the protocol. -/
structure Policy where
  /-- The longest a plan may live. -/
  maxLifetime : Nat
  /-- The tolerance for a plan issued in the executor's future. -/
  skew : Nat
  /-- How many plans one native process keeps in flight. -/
  maxInFlight : Nat
  /-- How many times one read plan is attempted. -/
  readAttempts : Nat
  deriving DecidableEq, Repr

/-- The inequalities the protocol rests on. -/
structure Policy.Valid (p : Policy) : Prop where
  /-- A plan outlives the skew, so a fresh plan is accepted by an executor
  whose clock is ahead. -/
  usable : p.skew < p.maxLifetime
  /-- Work can be issued. -/
  flight_pos : 0 < p.maxInFlight
  /-- A read is attempted at least once. -/
  attempts_pos : 0 < p.readAttempts

/-- The deployed constants: 30 second plans, 5 seconds of skew, four plans
in flight per process, three attempts per read. -/
def Policy.standard : Policy :=
  { maxLifetime := 30, skew := 5, maxInFlight := 4, readAttempts := 3 }

/-- The deployed constants satisfy the inequalities. -/
theorem Policy.standard_valid : Policy.standard.Valid :=
  ⟨by decide, by decide, by decide⟩

/-- A storage executor. -/
structure Executor (ι : Type) where
  /-- Its own identity. -/
  audience : ι
  /-- The deployment it serves. -/
  deployment : ι
  /-- The native service keys it trusts. -/
  issuers : List ι
  /-- The protocol versions it implements. -/
  versions : List Nat
  /-- The parser schema versions it implements. -/
  parsers : List Nat
  /-- The binding snapshots it holds. -/
  snapshots : List (Snapshot ι)
  /-- The time constants. -/
  policy : Policy

/-- The storage an accepted plan lets the executor open. -/
structure Access (ι : Type) where
  /-- The placement. -/
  placement : ι
  /-- The binding. -/
  binding : ι
  /-- The snapshot revision that describes the binding. -/
  snapshot : Nat
  /-- The full object key or prefix. -/
  key : List ι
  /-- The credentials used. -/
  credentials : List (Credential ι)
  deriving DecidableEq, Repr

/-- The access a plan describes: the selector's names joined to the frozen
prefix. Every field comes from the plan. -/
def access (plan : Plan ι) : Access ι :=
  { placement := plan.placement, binding := plan.binding, snapshot := plan.snapshot
    key := plan.root ++ plan.selector.filterMap Segment.name?
    credentials := plan.credentials }

/-- Why the executor refuses a plan. -/
inductive Refusal where
  /-- The operation name is not in the closed set. -/
  | unsupportedOperation
  /-- The signature is not by a trusted native key. -/
  | unauthenticated
  /-- The protocol version is not implemented. -/
  | unsupportedVersion
  /-- The plan is addressed to another executor or deployment. -/
  | wrongAudience
  /-- The plan has expired by the executor's clock. -/
  | expired
  /-- The plan was issued further in the future than the skew allows. -/
  | notYetValid
  /-- The plan lives longer than the permitted lifetime. -/
  | tooLong
  /-- No live snapshot has the plan's binding, version, and revision. -/
  | unknownSnapshot
  /-- The snapshot's prefix is not the plan's. -/
  | prefixMismatch
  /-- A credential is not admitted by the snapshot, or one is missing. -/
  | unknownCredential
  /-- The selector is empty or not canonical. -/
  | badSelector
  /-- The parser schema version is not implemented. -/
  | unsupportedParser
  /-- The requested result size exceeds the operation's cap. -/
  | limitTooHigh
  /-- A destructive operation carries no review. -/
  | missingReview
  deriving DecidableEq, Repr

section Validate

variable [DecidableEq ι]

/-- The live snapshot a plan names, if the executor holds it. -/
def matching (ex : Executor ι) (plan : Plan ι) : Option (Snapshot ι) :=
  ex.snapshots.find? fun sn =>
    decide (sn.binding = plan.binding) && decide (sn.bindingVersion = plan.bindingVersion) &&
      decide (sn.revision = plan.snapshot) && !sn.withdrawn

/-- Whether a selector is canonical. -/
def canonical (selector : List (Segment ι)) : Bool :=
  !selector.isEmpty && selector.all fun segment => segment.name?.isSome

/-- Whether the snapshot's prefix is the plan's. -/
def rooted (ex : Executor ι) (plan : Plan ι) : Bool :=
  match matching ex plan with
  | some sn => decide (sn.root = plan.root)
  | none => false

/-- Whether the plan's credentials are all admitted by the snapshot and
cover every purpose the operation needs. -/
def credentialed (ex : Executor ι) (plan : Plan ι) : Bool :=
  match matching ex plan with
  | some sn =>
    plan.credentials.all (fun c => decide (c ∈ sn.credentials)) &&
      plan.operation.needs.all fun purpose =>
        plan.credentials.any fun c => decide (c.purpose = purpose)
  | none => false

/-- The checks, in the order the executor makes them, each with the reason
reported when it fails. -/
def checks (ex : Executor ι) (clock : Nat) (plan : Plan ι) : List (Bool × Refusal) :=
  [(decide (plan.signer ∈ ex.issuers), .unauthenticated),
   (decide (plan.version ∈ ex.versions), .unsupportedVersion),
   (decide (plan.audience = ex.audience ∧ plan.deployment = ex.deployment), .wrongAudience),
   (decide (clock < plan.expires), .expired),
   (decide (plan.issued ≤ clock + ex.policy.skew), .notYetValid),
   (decide (plan.expires ≤ plan.issued + ex.policy.maxLifetime), .tooLong),
   ((matching ex plan).isSome, .unknownSnapshot),
   (rooted ex plan, .prefixMismatch),
   (credentialed ex plan, .unknownCredential),
   (canonical plan.selector, .badSelector),
   (decide (plan.parser ∈ ex.parsers), .unsupportedParser),
   (decide (plan.limits.resultBytes ≤ plan.operation.resultCap), .limitTooHigh),
   (!plan.operation.destructive || plan.review.isSome, .missingReview)]

/-- The first failing check's reason. -/
def firstFailure : List (Bool × Refusal) → Option Refusal
  | [] => none
  | (ok, why) :: rest => if ok then firstFailure rest else some why

/-- The executor's decision on a plan at its own clock reading: the access
to open, or the first reason to refuse. -/
def validate (ex : Executor ι) (clock : Nat) (plan : Plan ι) : Except Refusal (Access ι) :=
  match firstFailure (checks ex clock plan) with
  | none => .ok (access plan)
  | some why => .error why

/-- The decision on a plan whose operation arrives as a wire name. A name
outside the closed set is refused before any other check. -/
def validateNamed (ex : Executor ι) (clock : Nat) (name : String) (plan : Operation → Plan ι) :
    Except Refusal (Access ι) :=
  match Operation.ofName name with
  | some op => validate ex clock (plan op)
  | none => .error .unsupportedOperation

/-- No check fails exactly when every check passes. -/
theorem firstFailure_none (cs : List (Bool × Refusal)) :
    firstFailure cs = none ↔ ∀ c ∈ cs, c.1 = true := by
  induction cs with
  | nil => simp [firstFailure]
  | cons c rest ih =>
    obtain ⟨ok, why⟩ := c
    cases ok <;> simp [firstFailure, ih]

/-- A plan is accepted exactly when no check fails. -/
theorem validate_ok_iff (ex : Executor ι) (clock : Nat) (plan : Plan ι) :
    (∃ acc, validate ex clock plan = .ok acc) ↔ ∀ c ∈ checks ex clock plan, c.1 = true := by
  rw [← firstFailure_none]
  unfold validate
  cases firstFailure (checks ex clock plan) <;> simp

/-- An accepted plan opens exactly the access it describes. -/
theorem validate_access {ex : Executor ι} {clock : Nat} {plan : Plan ι} {acc : Access ι}
    (accepted : validate ex clock plan = .ok acc) : acc = access plan := by
  unfold validate at accepted
  split at accepted
  · exact (Except.ok.inj accepted).symm
  · cases accepted

/-- What an accepted plan guarantees. -/
structure Sound (ex : Executor ι) (clock : Nat) (plan : Plan ι) : Prop where
  /-- It was signed by a trusted native key. -/
  authentic : plan.signer ∈ ex.issuers
  /-- Its protocol version is implemented. -/
  version : plan.version ∈ ex.versions
  /-- It is addressed to this executor and deployment. -/
  addressed : plan.audience = ex.audience ∧ plan.deployment = ex.deployment
  /-- It has not expired by the executor's clock. -/
  live : clock < plan.expires
  /-- It was not issued too far in the future. -/
  notEarly : plan.issued ≤ clock + ex.policy.skew
  /-- It lives no longer than permitted. -/
  short : plan.expires ≤ plan.issued + ex.policy.maxLifetime
  /-- The executor holds the live snapshot it names, with its prefix and
  its credentials. -/
  snapshot : ∃ sn ∈ ex.snapshots, sn.binding = plan.binding ∧
    sn.bindingVersion = plan.bindingVersion ∧ sn.revision = plan.snapshot ∧
    sn.withdrawn = false ∧ sn.root = plan.root ∧ ∀ c ∈ plan.credentials, c ∈ sn.credentials
  /-- Its selector is canonical. -/
  canonical : canonical plan.selector = true
  /-- Its parser schema version is implemented. -/
  parser : plan.parser ∈ ex.parsers
  /-- Its result limit is within the operation's cap. -/
  bounded : plan.limits.resultBytes ≤ plan.operation.resultCap
  /-- A destructive operation carries its review. -/
  reviewed : plan.operation.destructive = true → plan.review.isSome = true

/-- What an accepted plan guarantees. -/
theorem validate_sound {ex : Executor ι} {clock : Nat} {plan : Plan ι} {acc : Access ι}
    (accepted : validate ex clock plan = .ok acc) : Sound ex clock plan := by
  have all := (validate_ok_iff ex clock plan).mp ⟨acc, accepted⟩
  simp only [checks, List.mem_cons, List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq,
    decide_eq_true_eq, Bool.or_eq_true, Bool.not_eq_true'] at all
  obtain ⟨authentic, version, addressed, live, notEarly, short, known, root, creds, canon,
    parser, bounded, reviewed⟩ := all
  obtain ⟨sn, found⟩ := Option.isSome_iff_exists.mp known
  have listed := List.mem_of_find?_eq_some found
  have test := List.find?_some found
  simp only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at test
  obtain ⟨⟨⟨binding, bindingVersion⟩, revision⟩, liveSnapshot⟩ := test
  simp only [rooted, found, decide_eq_true_eq] at root
  simp only [credentialed, found, Bool.and_eq_true, List.all_eq_true, decide_eq_true_eq] at creds
  refine ⟨authentic, version, addressed, live, notEarly, short,
    ⟨sn, listed, binding, bindingVersion, revision, liveSnapshot, root, creds.1⟩, canon,
    parser, bounded, fun destructive => ?_⟩
  rcases reviewed with safe | has
  · rw [destructive] at safe
    cases safe
  · exact has

omit [DecidableEq ι] in
/-- The access names the plan's placement, binding, snapshot revision, and
credentials. An executor cannot substitute a healthier placement, a newer
credential, or the current writer. -/
theorem access_as_issued (plan : Plan ι) :
    (access plan).placement = plan.placement ∧ (access plan).binding = plan.binding ∧
      (access plan).snapshot = plan.snapshot ∧ (access plan).credentials = plan.credentials :=
  ⟨rfl, rfl, rfl, rfl⟩

omit [DecidableEq ι] in
/-- The key the executor opens lies under the frozen prefix. -/
theorem key_under_prefix (plan : Plan ι) : plan.root <+: (access plan).key :=
  List.prefix_append _ _

omit [DecidableEq ι] in
/-- A canonical selector loses nothing when its names are taken. -/
theorem canonical_names {selector : List (Segment ι)} (canon : canonical selector = true) :
    (selector.filterMap Segment.name?).map Segment.name = selector := by
  simp only [canonical, Bool.and_eq_true, List.all_eq_true] at canon
  have named := canon.2
  clear canon
  induction selector with
  | nil => rfl
  | cons segment rest ih =>
    have here := named segment List.mem_cons_self
    cases segment <;> simp_all [Segment.name?]

/-- For an accepted plan the key is the frozen prefix followed by exactly
the selector's names: nothing is dropped, added, or reinterpreted. -/
theorem key_exact {ex : Executor ι} {clock : Nat} {plan : Plan ι} {acc : Access ι}
    (accepted : validate ex clock plan = .ok acc) :
    ∃ names, acc.key = plan.root ++ names ∧ names.map Segment.name = plan.selector := by
  rw [validate_access accepted]
  exact ⟨_, rfl, canonical_names (validate_sound accepted).canonical⟩

/-- A selector with a parent, current, empty, or encoded-separator segment
is refused. -/
theorem traversal_refused (ex : Executor ι) (clock : Nat) {plan : Plan ι} {segment : Segment ι}
    (listed : segment ∈ plan.selector) (odd : segment.name? = none) (acc : Access ι) :
    validate ex clock plan ≠ .ok acc := by
  intro accepted
  have canon := (validate_sound accepted).canonical
  simp only [canonical, Bool.and_eq_true, List.all_eq_true] at canon
  have named := canon.2 segment listed
  rw [odd] at named
  cases named

/-- A plan that has expired by the executor's own clock is refused. The
executor never extends a plan. -/
theorem expired_refused (ex : Executor ι) {clock : Nat} {plan : Plan ι}
    (past : plan.expires ≤ clock) (acc : Access ι) : validate ex clock plan ≠ .ok acc := by
  intro accepted
  have := (validate_sound accepted).live
  omega

/-- A plan not signed by a trusted native key is refused: neither a browser
session nor a public token can call the executor. -/
theorem unsigned_refused (ex : Executor ι) (clock : Nat) {plan : Plan ι}
    (foreign : plan.signer ∉ ex.issuers) (acc : Access ι) : validate ex clock plan ≠ .ok acc :=
  fun accepted => foreign (validate_sound accepted).authentic

/-- A plan naming a snapshot the executor does not hold live is refused. -/
theorem withdrawn_snapshot_refused (ex : Executor ι) (clock : Nat) {plan : Plan ι}
    (gone : ∀ sn ∈ ex.snapshots, sn.binding = plan.binding →
      sn.bindingVersion = plan.bindingVersion → sn.revision = plan.snapshot →
      sn.withdrawn = true)
    (acc : Access ι) : validate ex clock plan ≠ .ok acc := by
  intro accepted
  obtain ⟨sn, listed, binding, bindingVersion, revision, live, _⟩ :=
    (validate_sound accepted).snapshot
  have := gone sn listed binding bindingVersion revision
  rw [live] at this
  cases this

/-- An accepted destructive plan carries the reviewed identity, the provider
condition, and the claim. -/
theorem destructive_reviewed {ex : Executor ι} {clock : Nat} {plan : Plan ι} {acc : Access ι}
    (accepted : validate ex clock plan = .ok acc) (destructive : plan.operation.destructive = true) :
    ∃ review, plan.review = some review :=
  Option.isSome_iff_exists.mp ((validate_sound accepted).reviewed destructive)

/-- An operation outside the closed set is refused whatever else the plan
says. -/
theorem validateNamed_unknown (ex : Executor ι) (clock : Nat) {name : String}
    (unknown : Operation.ofName name = none) (plan : Operation → Plan ι) :
    validateNamed ex clock name plan = .error .unsupportedOperation := by
  simp [validateNamed, unknown]

end Validate

/-! ## Bounded transfer -/

/-- What the executor sends back to the native Hub. -/
inductive Reply where
  /-- A result of this many bytes. -/
  | result (bytes : Nat)
  /-- The projection would exceed the limit; nothing is returned. -/
  | tooLarge
  deriving DecidableEq, Repr

/-- The payload bytes a reply carries to the native Hub. -/
def Reply.bytes : Reply → Nat
  | .result bytes => bytes
  | .tooLarge => 0

/-- The executor's reply when the operation's projection is `produced`
bytes: the result if it fits the plan's limit, otherwise a typed refusal.
The size of the source object does not enter. -/
def reply (plan : Plan ι) (produced : Nat) : Reply :=
  if produced ≤ plan.limits.resultBytes then .result produced else .tooLarge

/-- A reply never carries more than the plan's limit. -/
theorem reply_bounded (plan : Plan ι) (produced : Nat) :
    (reply plan produced).bytes ≤ plan.limits.resultBytes := by
  unfold reply
  split
  · assumption
  · exact Nat.zero_le _

/-- No bulk bytes pass through the native Hub: for an accepted plan, the
bytes returned are at most the operation's cap and at most
`maxResultBytes`, whatever the source object's size and whatever the
operation's projection produced. -/
theorem transfer_bounded [DecidableEq ι] {ex : Executor ι} {clock : Nat} {plan : Plan ι}
    {acc : Access ι} (accepted : validate ex clock plan = .ok acc) (produced : Nat) :
    (reply plan produced).bytes ≤ plan.operation.resultCap ∧
      (reply plan produced).bytes ≤ maxResultBytes := by
  have fits := Nat.le_trans (reply_bounded plan produced) (validate_sound accepted).bounded
  exact ⟨fits, Nat.le_trans fits (Operation.resultCap_bounded _)⟩

/-! ## Retries -/

/-- Whether native may send the same plan again after attempt number
`attempt` (counting from one) ended in a failure that is `transient` or
not. -/
def mayRetry (p : Policy) (op : Operation) (transient : Bool) (attempt : Nat) : Bool :=
  !op.mutates && transient && decide (attempt < p.readAttempts)

/-- A mutation is sent once: a lost reply may follow a committed effect. -/
theorem mutation_never_resent (p : Policy) {op : Operation} (mutates : op.mutates = true)
    (transient : Bool) (attempt : Nat) : mayRetry p op transient attempt = false := by
  simp [mayRetry, mutates]

/-- A read is attempted at most `readAttempts` times. -/
theorem retry_bounded (p : Policy) (op : Operation) (transient : Bool) {attempt : Nat}
    (last : p.readAttempts ≤ attempt) : mayRetry p op transient attempt = false := by
  simp [mayRetry, Nat.not_lt.mpr last]

/-! ## Destructive execution -/

section Delete

variable {κ : Type} [DecidableEq κ]

/-- The provider requests the executor sends for a delete it attempts
`attempts` times: only ever the conditional delete naming the reviewed
object. -/
def deleteRequests (key : κ) (review : Review) (attempts : Nat) : List (Hub.Store.Request κ) :=
  List.replicate attempts (.deleteIfMatch key review.condition)

/-- However often the executor tries, a delete whose condition does not
hold of the stored object removes nothing. A mismatch stays a mismatch. -/
theorem delete_spares_other {p : Hub.Store.Placement κ} {key : κ} {o : Hub.Store.Object}
    {review : Review} (present : p.objects key = some o)
    (differs : review.condition.holds o = false) (attempts : Nat) :
    Hub.Store.run .conditional p (deleteRequests key review attempts) = p := by
  induction attempts with
  | zero => rfl
  | succ n ih =>
    simp only [deleteRequests, List.replicate_succ, Hub.Store.run,
      Hub.Store.conditional_delete_exact present differs]
    exact ih

/-- A delete whose condition holds removes the reviewed object. -/
theorem delete_removes_reviewed {p : Hub.Store.Placement κ} {key : κ} {o : Hub.Store.Object}
    {review : Review} (present : p.objects key = some o)
    (same : review.condition.holds o = true) :
    (Hub.Store.run .conditional p (deleteRequests key review 1)).objects key = none := by
  simp [deleteRequests, Hub.Store.run, Hub.Store.apply, present, same,
    Hub.Store.Placement.remove]

end Delete

end Hub.Runtime.WorkPlan
