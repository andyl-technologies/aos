import Hub.Delivery.Route
import Hub.Delivery.Response

/-!
# Effective read eligibility and placement failover

A surface can be stored on several placements. An operator's wish that a
placement serve reads is not proof that it can answer a particular request.
This module is the request-relative decision both runtimes make after a
route has been matched and the request authorized: which placements may be
asked for this object, in which order, what happens when one fails, and what
the client is told when none can answer.

## Design

* **Eligibility is proven per request** (`eligible`). A placement may answer
  only if all of these hold:
  - it is selected for reads and observed `ready` or `degraded`;
  - it is observed `complete`;
  - it is not an archive;
  - if it is a shard, the object is immutable and its bucket lies in the
    shard's own range;
  - an exact presence record says the object's bytes are there; and
  - for a mutable registry path, it is a complete placement whose
    publication watermark equals the publication head the request
    snapshotted at route resolution.
  Unknown is never "probably": a missing presence record, an unknown
  completeness, or an unknown watermark makes the placement ineligible.
* **The route's policy fixes membership and order** (`order`). A pinned
  route names one placement. `ordered_failover` uses its stored order.
  `local_then_remote` gives a remote request only remote members, and gives
  a local request local members first and remote members only if the policy
  revision allows the fallback. `hash_partition` uses the replica group of
  the range containing the object's bucket, then the complete fallbacks.
  A placement outside the policy is never consulted.
* **Absence and failure are different answers.** Whether the object exists
  is decided from the surface's authoritative inventory, before any origin
  is opened. An object that is not in the inventory is `notFound` (404). An
  object that *is* in the inventory but has no eligible placement, or whose
  eligible placements all fail, is a `failure` (502), never a 404: a client
  or shared cache would remember a 404 as "this object does not exist"
  (`known_never_not_found`). A route advertised as the complete surface
  therefore never passes off a partial copy as the whole.
* **Failover is bounded by the typed failure contract** (`run`). Eligible
  placements are tried in order. A failure that
  `Http.classifyOriginFailure` marks retryable moves to the next placement.
  Any other failure ends the request with a sanitized 502 and tries nothing
  else, so a credential or authorization failure can never fall through to
  a different placement. A failure after the response started aborts it;
  the Hub never continues a response from a second origin.
* **A mutable read stays on one publication.** The publication head is an
  input of the request, read once. Every placement tried must carry exactly
  that head, so a retry never re-resolves to a newer head, and no placement
  that lags or leads is consulted. Mutable paths are never read from
  shards.
* **No clock is involved.** Eligibility compares recorded facts, never
  timestamps, so its safety does not depend on any process's clock.

## What an implementer must do

Read the placement inventory, the object's inventory row and presence
records, and (for a mutable path) the publication head in one consistent
snapshot. Build the plan with `plan`, try it with `run`, and map the answer
with `Answer.status`. Do not probe a placement that has no presence record.

## Assumptions

Placement ids are unique within a surface; with duplicates an id refers to
the first match. The presence record and watermark supplied for a placement
describe the requested object and registry.

## Theorems

* `eligible_spec`: everything an eligible placement satisfies.
* `unknown_presence_ineligible`, `unknown_watermark_ineligible`,
  `archive_ineligible`, `shard_outside_range_ineligible`,
  `shard_mutable_ineligible`, `unobserved_ineligible`: each missing proof
  makes a placement ineligible.
* `plan_spec`: every planned placement is an eligible member of the policy.
* `run_spec`: the placement that answers is planned, opened without failure,
  and preceded only by retryable failures.
* `served_eligible`: a served or started response comes from an eligible
  placement of the policy.
* `not_found_iff`, `known_never_not_found`: 404 is answered exactly for an
  object absent from the inventory.
* `no_eligible_fails`: a known object with no eligible placement is a
  failure.
* `terminal_stops`, `abort_stops`: a non-retryable failure and a started
  response end the request without trying another placement.
* `retry_continues`: a retryable failure moves to the next placement.
* `remote_only_remote`, `local_without_fallback`: the access-class rules of
  `local_then_remote`.
* `hash_order_spec`: a hash-partition candidate is a replica of the range
  containing the bucket, or a fallback.
* `validHash_covers`: a valid hash policy without fallbacks has a replica
  group for every bucket.
* `status_examples`: the status of each answer.

Supporting lemmas:

* `find_spec`: a placement found by id is one of the placements and has that
  id.
* `run_started`: a served or aborted response names a planned placement.
* `membersOf_spec`: a listed member belongs to the policy and has the
  requested class.
-/

namespace Hub.Delivery.Placement

open Route (Range)

/-! ## Placements and requests -/

/-- What a placement is intended to hold. -/
inductive Kind where
  /-- The whole surface. -/
  | complete
  /-- Only objects whose bucket lies in its range. -/
  | shard
  /-- A retention or recovery copy, excluded from ordinary reads. -/
  | archive
  deriving DecidableEq, Repr

/-- The observed state of a placement. -/
inductive Condition where
  /-- Being set up. -/
  | provisioning
  /-- Receiving its initial copy. -/
  | syncing
  /-- Healthy. -/
  | ready
  /-- Impaired but answering. -/
  | degraded
  /-- Not answering. -/
  | offline
  deriving DecidableEq, Repr

/-- The observed completeness of a placement. -/
inductive Completeness where
  /-- Everything its kind promises is present. -/
  | complete
  /-- Known to be missing objects. -/
  | incomplete
  /-- Not yet established. -/
  | unknown
  deriving DecidableEq, Repr

/-- What the presence record says about the requested object on one
placement. -/
inductive Presence where
  /-- An exact record with matching hash and size. -/
  | present
  /-- A record that the object is missing or tombstoned. -/
  | absent
  /-- No record. -/
  | unknown
  deriving DecidableEq, Repr

/-- One placement, with the facts recorded about the requested object. -/
structure Placement where
  /-- The placement's identity. -/
  id : Nat
  /-- Its intended coverage. -/
  kind : Kind
  /-- Whether it is selected to serve reads. -/
  readEnabled : Bool
  /-- Its observed state. -/
  condition : Condition
  /-- Its observed completeness. -/
  completeness : Completeness
  /-- A shard's bucket range. -/
  range : Option Range
  /-- The presence record for the requested object. -/
  presence : Presence
  /-- The registry publication this placement is known to carry, if any. -/
  watermark : Option Nat
  deriving DecidableEq, Repr

/-- How a request reached the Hub, for `local_then_remote`. -/
inductive AccessClass where
  /-- Through an endpoint whose verified boundary the policy names. -/
  | nearby
  /-- Any other way. -/
  | remote
  deriving DecidableEq, Repr

/-- What a request asks of the placements. -/
structure Request where
  /-- Whether the object is active in the surface's authoritative inventory. -/
  known : Bool
  /-- The `hash_range_v1` bucket of an immutable object's stored partition
  key. -/
  bucket : Option Nat
  /-- For a mutable registry path, the publication head snapshotted at route
  resolution; none for an immutable object. -/
  head : Option Nat
  /-- The request's access class. -/
  access : AccessClass
  deriving DecidableEq, Repr

/-- Selected for reads, observed answering, observed complete, and not an
archive. -/
def usable (p : Placement) : Bool :=
  p.readEnabled && (p.condition == .ready || p.condition == .degraded)
    && p.completeness == .complete && p.kind != .archive

/-- A shard may hold only an immutable object whose bucket is in its range;
other kinds are not restricted by range. -/
def inRange (p : Placement) (request : Request) : Bool :=
  match p.kind with
  | .shard =>
    match p.range, request.bucket, request.head with
    | some range, some key, none => range.contains key
    | _, _, _ => false
  | _ => true

/-- For a mutable path, a complete placement carrying exactly the request's
publication head. -/
def carriesHead (p : Placement) (request : Request) : Bool :=
  match request.head with
  | none => true
  | some head => p.kind == .complete && p.watermark == some head

/-- Whether a placement may answer the request. -/
def eligible (p : Placement) (request : Request) : Bool :=
  usable p && inRange p request && p.presence == .present && carriesHead p request

/-! ## Policies -/

/-- A member of a `local_then_remote` policy. -/
structure Member where
  /-- The placement. -/
  placement : Nat
  /-- The access class it serves. -/
  access : AccessClass
  deriving DecidableEq, Repr

/-- A range of a `hash_partition` policy and its ordered replicas. -/
structure Group where
  /-- The bucket range. -/
  range : Range
  /-- The placements holding the range, in order. -/
  replicas : List Nat
  deriving DecidableEq, Repr

/-- How a route selects among placements. -/
inductive Policy where
  /-- One placement, as a direct route pins. -/
  | pinned (placement : Nat)
  /-- Placements in stored order. -/
  | orderedFailover (members : List Nat)
  /-- Members filtered by the request's access class, in stored order. -/
  | localThenRemote (members : List Member) (allowRemoteFallback : Bool)
  /-- The replica group of the bucket's range, then complete fallbacks. -/
  | hashPartition (groups : List Group) (fallbacks : List Nat)
  deriving DecidableEq, Repr

/-- The members of a class, in stored order. -/
def membersOf (members : List Member) (access : AccessClass) : List Nat :=
  (members.filter (·.access == access)).map (·.placement)

/-- The replicas of the first group whose range contains the bucket. -/
def replicasFor (groups : List Group) : Option Nat → List Nat
  | none => []
  | some key =>
    match groups.find? (·.range.contains key) with
    | some group => group.replicas
    | none => []

/-- The placements a policy offers a request, in failover order. -/
def order (policy : Policy) (request : Request) : List Nat :=
  match policy with
  | .pinned placement => [placement]
  | .orderedFailover members => members
  | .localThenRemote members allowRemoteFallback =>
    match request.access with
    | .remote => membersOf members .remote
    | .nearby =>
      membersOf members .nearby ++ (if allowRemoteFallback then membersOf members .remote else [])
  | .hashPartition groups fallbacks => replicasFor groups request.bucket ++ fallbacks

/-- The placement with an id. -/
def find (placements : List Placement) (id : Nat) : Option Placement :=
  placements.find? (·.id == id)

/-- The eligible placements of the policy, in failover order. -/
def plan (policy : Policy) (request : Request) (placements : List Placement) : List Placement :=
  ((order policy request).filterMap (find placements)).filter (eligible · request)

/-! ## Answers -/

/-- Why a known object could not be served. -/
inductive FailureReason where
  /-- No placement of the policy is eligible for this request. -/
  | noEligiblePlacement
  /-- Every eligible placement failed retryably. -/
  | exhausted
  /-- An origin failed in a way that must not be retried elsewhere. -/
  | originRefused
  deriving DecidableEq, Repr

/-- The outcome of one read. -/
inductive Answer where
  /-- This placement's origin opened; the HTTP evaluator decides the
  response. -/
  | serve (placement : Nat)
  /-- This placement's response started and then failed; it is aborted. -/
  | aborted (placement : Nat)
  /-- The object is not in the surface. -/
  | notFound
  /-- The object is in the surface but cannot be served now. -/
  | failure (reason : FailureReason)
  deriving DecidableEq, Repr

/-- The status an answer fixes by itself: 404 for absence, 502 for failure.
A served response's status comes from the HTTP evaluator. -/
def Answer.status : Answer → Option Nat
  | .serve _ => none
  | .aborted _ => none
  | .notFound => some 404
  | .failure _ => some 502

/-- Tries planned placements in order. `outcome` gives each placement's
origin failure, or none if its origin opened and verified. -/
def run (outcome : Nat → Option Http.OriginFailure) : List Placement → Answer
  | [] => .failure .exhausted
  | p :: rest =>
    match outcome p.id with
    | none => .serve p.id
    | some failure =>
      match Http.classifyOriginFailure failure with
      | .retryAnotherPlacement => run outcome rest
      | .sanitizedBadGateway => .failure .originRefused
      | .abortStartedResponse => .aborted p.id

/-- Answers one read. -/
def answer (policy : Policy) (request : Request) (placements : List Placement)
    (outcome : Nat → Option Http.OriginFailure) : Answer :=
  if !request.known then .notFound
  else
    match plan policy request placements with
    | [] => .failure .noEligiblePlacement
    | planned => run outcome planned

/-! ## Eligibility -/

/-- Everything an eligible placement satisfies. -/
theorem eligible_spec {p : Placement} {request : Request} (holds : eligible p request = true) :
    p.readEnabled = true ∧ (p.condition = .ready ∨ p.condition = .degraded) ∧
      p.completeness = .complete ∧ p.kind ≠ .archive ∧ p.presence = .present ∧
      (p.kind = .shard → request.head = none ∧
        ∃ range key, p.range = some range ∧ request.bucket = some key ∧
          range.contains key = true) ∧
      (∀ head, request.head = some head → p.kind = .complete ∧ p.watermark = some head) := by
  simp only [eligible, usable, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, bne_iff_ne,
    ne_eq] at holds
  obtain ⟨⟨⟨⟨⟨⟨enabled, observed⟩, complete⟩, notArchive⟩, ranged⟩, present⟩, carried⟩ := holds
  refine ⟨enabled, observed, complete, notArchive, present, ?_, ?_⟩
  · intro isShard
    simp only [inRange, isShard] at ranged
    split at ranged
    · rename_i range key rangeIs bucketIs headIs
      exact ⟨headIs, range, key, rangeIs, bucketIs, ranged⟩
    · simp at ranged
  · intro head headIs
    simpa [carriesHead, headIs] using carried

/-- A placement without an exact presence record for the object, or with a
record of absence, is ineligible. -/
theorem unknown_presence_ineligible {p : Placement} (request : Request)
    (unproven : p.presence ≠ .present) : eligible p request = false := by
  cases holds : eligible p request with
  | false => rfl
  | true => exact absurd (eligible_spec holds).2.2.2.2.1 unproven

/-- For a mutable path, a placement whose watermark is unknown or is not
exactly the request's publication head is ineligible. -/
theorem unknown_watermark_ineligible {p : Placement} {request : Request} {head : Nat}
    (mutablePath : request.head = some head) (differs : p.watermark ≠ some head) :
    eligible p request = false := by
  cases holds : eligible p request with
  | false => rfl
  | true => exact absurd ((eligible_spec holds).2.2.2.2.2.2 head mutablePath).2 differs

/-- An archive never serves. -/
theorem archive_ineligible {p : Placement} (request : Request) (isArchive : p.kind = .archive) :
    eligible p request = false := by
  cases holds : eligible p request with
  | false => rfl
  | true => exact absurd isArchive (eligible_spec holds).2.2.2.1

/-- A shard is never eligible for a bucket outside its range. -/
theorem shard_outside_range_ineligible {p : Placement} {request : Request} {range : Range}
    {key : Nat} (isShard : p.kind = .shard) (rangeIs : p.range = some range)
    (bucketIs : request.bucket = some key) (outside : range.contains key = false) :
    eligible p request = false := by
  cases holds : eligible p request with
  | false => rfl
  | true =>
    obtain ⟨_, found, foundKey, isRange, isBucket, inside⟩ :=
      (eligible_spec holds).2.2.2.2.2.1 isShard
    rw [rangeIs] at isRange
    rw [bucketIs] at isBucket
    simp only [Option.some.injEq] at isRange isBucket
    rw [← isRange, ← isBucket, outside] at inside
    simp at inside

/-- A shard is never eligible for a mutable path. -/
theorem shard_mutable_ineligible {p : Placement} {request : Request} {head : Nat}
    (isShard : p.kind = .shard) (mutablePath : request.head = some head) :
    eligible p request = false := by
  cases holds : eligible p request with
  | false => rfl
  | true =>
    have noHead := ((eligible_spec holds).2.2.2.2.2.1 isShard).1
    rw [mutablePath] at noHead
    simp at noHead

/-- A placement that is not selected for reads, not observed answering, or
not observed complete is ineligible, whatever else is recorded. -/
theorem unobserved_ineligible {p : Placement} (request : Request)
    (lacking : p.readEnabled = false ∨ (p.condition ≠ .ready ∧ p.condition ≠ .degraded) ∨
      p.completeness ≠ .complete) : eligible p request = false := by
  cases holds : eligible p request with
  | false => rfl
  | true =>
    have facts := eligible_spec holds
    rcases lacking with off | ⟨notReady, notDegraded⟩ | partialCopy
    · rw [facts.1] at off; simp at off
    · rcases facts.2.1 with ready | degraded
      · exact absurd ready notReady
      · exact absurd degraded notDegraded
    · exact absurd facts.2.2.1 partialCopy

/-- A placement found by id is one of the placements and has that id. -/
theorem find_spec {placements : List Placement} {id : Nat} {p : Placement}
    (found : find placements id = some p) : p ∈ placements ∧ p.id = id := by
  have holds := List.find?_some found
  exact ⟨List.mem_of_find?_eq_some found, by simpa using holds⟩

/-- Every planned placement is one of the surface's placements, a member of
the policy for this request, and eligible. -/
theorem plan_spec {policy : Policy} {request : Request} {placements : List Placement}
    {p : Placement} (planned : p ∈ plan policy request placements) :
    p ∈ placements ∧ p.id ∈ order policy request ∧ eligible p request = true := by
  simp only [plan, List.mem_filter, List.mem_filterMap] at planned
  obtain ⟨⟨id, listed, found⟩, holds⟩ := planned
  have facts := find_spec found
  exact ⟨facts.1, by rw [facts.2]; exact listed, holds⟩

/-! ## Failover -/

/-- A retryable failure moves to the next placement. -/
theorem retry_continues {outcome : Nat → Option Http.OriginFailure} {p : Placement}
    {failure : Http.OriginFailure} (rest : List Placement) (failed : outcome p.id = some failure)
    (retryable : Http.classifyOriginFailure failure = .retryAnotherPlacement) :
    run outcome (p :: rest) = run outcome rest := by
  simp [run, failed, retryable]

/-- A failure that is not retryable ends the request: no other placement is
tried. -/
theorem terminal_stops {outcome : Nat → Option Http.OriginFailure} {p : Placement}
    {failure : Http.OriginFailure} (rest : List Placement) (failed : outcome p.id = some failure)
    (terminal : Http.classifyOriginFailure failure = .sanitizedBadGateway) :
    run outcome (p :: rest) = .failure .originRefused := by
  simp [run, failed, terminal]

/-- A failure after the response started aborts it: no other placement is
tried. -/
theorem abort_stops {outcome : Nat → Option Http.OriginFailure} {p : Placement}
    (rest : List Placement) (failed : outcome p.id = some .afterResponseStarted) :
    run outcome (p :: rest) = .aborted p.id := by
  simp [run, failed, Http.classifyOriginFailure]

/-- The placement that answers is in the plan, its origin opened without a
failure, and every placement before it failed retryably. -/
theorem run_spec {outcome : Nat → Option Http.OriginFailure} {planned : List Placement}
    {id : Nat} (served : run outcome planned = .serve id) :
    ∃ before p after, planned = before ++ p :: after ∧ p.id = id ∧ outcome id = none ∧
      ∀ earlier ∈ before, ∃ failure, outcome earlier.id = some failure ∧
        Http.classifyOriginFailure failure = .retryAnotherPlacement := by
  induction planned with
  | nil => simp [run] at served
  | cons p rest ih =>
    simp only [run] at served
    split at served
    · rename_i opened
      simp only [Answer.serve.injEq] at served
      exact ⟨[], p, rest, rfl, served, by rw [← served]; exact opened, by simp⟩
    · rename_i failure failed
      split at served
      · rename_i retryable
        obtain ⟨before, found, after, shape, same, opened, earlier⟩ := ih served
        refine ⟨p :: before, found, after, by rw [shape]; rfl, same, opened, ?_⟩
        intro other member
        rcases List.mem_cons.mp member with isHead | inside
        · rw [isHead]; exact ⟨failure, failed, retryable⟩
        · exact earlier other inside
      · simp at served
      · simp at served

/-- A served or aborted response names a planned placement. -/
theorem run_started {outcome : Nat → Option Http.OriginFailure} {planned : List Placement}
    {id : Nat} (started : run outcome planned = .serve id ∨ run outcome planned = .aborted id) :
    ∃ p ∈ planned, p.id = id := by
  induction planned with
  | nil => simp [run] at started
  | cons p rest ih =>
    simp only [run] at started
    split at started
    · simp only [Answer.serve.injEq, reduceCtorEq, or_false] at started
      exact ⟨p, by simp, started⟩
    · split at started
      · obtain ⟨found, member, same⟩ := ih started
        exact ⟨found, List.mem_cons_of_mem _ member, same⟩
      · simp at started
      · simp only [reduceCtorEq, Answer.aborted.injEq, false_or] at started
        exact ⟨p, by simp, started⟩

/-- A response is only ever served, or started, from an eligible placement
of the route's policy. -/
theorem served_eligible {policy : Policy} {request : Request} {placements : List Placement}
    {outcome : Nat → Option Http.OriginFailure} {id : Nat}
    (started : answer policy request placements outcome = .serve id ∨
      answer policy request placements outcome = .aborted id) :
    request.known = true ∧ id ∈ order policy request ∧
      ∃ p ∈ placements, p.id = id ∧ eligible p request = true := by
  simp only [answer] at started
  split at started
  · simp at started
  · rename_i isKnown
    split at started
    · simp at started
    · obtain ⟨p, member, same⟩ := run_started started
      have facts := plan_spec member
      exact ⟨by simpa using isKnown, by rw [← same]; exact facts.2.1, p, facts.1, same, facts.2.2⟩

/-- 404 is answered exactly when the object is absent from the surface's
inventory. -/
theorem not_found_iff (policy : Policy) (request : Request) (placements : List Placement)
    (outcome : Nat → Option Http.OriginFailure) :
    answer policy request placements outcome = .notFound ↔ request.known = false := by
  simp only [answer]
  constructor
  · intro isNotFound
    split at isNotFound
    · rename_i unknown; simpa using unknown
    · split at isNotFound
      · simp at isNotFound
      · rename_i planned _
        exfalso
        generalize plan policy request placements = candidates at isNotFound
        induction candidates with
        | nil => simp [run] at isNotFound
        | cons p rest ih =>
          simp only [run] at isNotFound
          split at isNotFound
          · simp at isNotFound
          · split at isNotFound
            · exact ih isNotFound
            · simp at isNotFound
            · simp at isNotFound
  · intro unknown
    simp [unknown]

/-- An object that is in the surface is never answered with 404: it is
served, or the request fails. A complete endpoint does not report a missing
copy as a missing object. -/
theorem known_never_not_found {policy : Policy} {request : Request}
    (placements : List Placement) (outcome : Nat → Option Http.OriginFailure)
    (isKnown : request.known = true) :
    answer policy request placements outcome ≠ .notFound := by
  intro isNotFound
  rw [(not_found_iff policy request placements outcome).mp isNotFound] at isKnown
  simp at isKnown

/-- A known object with no eligible placement is a failure, before any
origin is opened. -/
theorem no_eligible_fails {policy : Policy} {request : Request} {placements : List Placement}
    (outcome : Nat → Option Http.OriginFailure) (isKnown : request.known = true)
    (none : plan policy request placements = []) :
    answer policy request placements outcome = .failure .noEligiblePlacement := by
  simp [answer, isKnown, none]

/-! ## Policy order -/

/-- A listed member belongs to the policy and has the requested class. -/
theorem membersOf_spec {members : List Member} {access : AccessClass} {id : Nat}
    (listed : id ∈ membersOf members access) :
    ∃ member ∈ members, member.placement = id ∧ member.access = access := by
  simp only [membersOf, List.mem_map, List.mem_filter, beq_iff_eq] at listed
  obtain ⟨member, ⟨inside, isClass⟩, same⟩ := listed
  exact ⟨member, inside, same, isClass⟩

/-- A remote request is offered only remote members. -/
theorem remote_only_remote {members : List Member} {allowRemoteFallback : Bool}
    {request : Request} {id : Nat} (isRemote : request.access = .remote)
    (listed : id ∈ order (.localThenRemote members allowRemoteFallback) request) :
    ∃ member ∈ members, member.placement = id ∧ member.access = .remote := by
  simp only [order, isRemote] at listed
  exact membersOf_spec listed

/-- Without the fallback flag a local request is offered only local
members. -/
theorem local_without_fallback {members : List Member} {request : Request} {id : Nat}
    (isLocal : request.access = .nearby)
    (listed : id ∈ order (.localThenRemote members false) request) :
    ∃ member ∈ members, member.placement = id ∧ member.access = .nearby := by
  simp only [order, isLocal, Bool.false_eq_true, ↓reduceIte, List.append_nil] at listed
  exact membersOf_spec listed

/-- A hash-partition candidate is a replica of a group whose range contains
the object's bucket, or a fallback. -/
theorem hash_order_spec {groups : List Group} {fallbacks : List Nat} {request : Request}
    {id : Nat} (listed : id ∈ order (.hashPartition groups fallbacks) request) :
    id ∈ fallbacks ∨ ∃ group ∈ groups, ∃ key, request.bucket = some key ∧
      group.range.contains key = true ∧ id ∈ group.replicas := by
  simp only [order, List.mem_append] at listed
  rcases listed with replica | fallback
  · cases shape : request.bucket with
    | none => rw [shape] at replica; simp [replicasFor] at replica
    | some key =>
      rw [shape] at replica
      simp only [replicasFor] at replica
      split at replica
      · rename_i group found
        exact .inr ⟨group, List.mem_of_find?_eq_some found, key, rfl,
          List.find?_some (p := fun candidate : Group => candidate.range.contains key) found,
          replica⟩
      · simp at replica
  · exact .inl fallback

/-- A hash policy is valid when its ranges partition the bucket space, or
are pairwise disjoint and backed by at least one complete fallback. -/
def validHash (groups : List Group) (fallbacks : List Nat) : Bool :=
  Route.isPartition (groups.map (·.range)) && groups.all (fun group => !group.replicas.isEmpty)
    || (!fallbacks.isEmpty && Route.chainDisjoint (groups.map (·.range)))

/-- A valid hash policy without fallbacks has a non-empty replica group for
every bucket. -/
theorem validHash_covers {groups : List Group} (valid : validHash groups [] = true) {key : Nat}
    (within : key < Route.buckets) :
    ∃ group ∈ groups, group.range.contains key = true ∧ group.replicas ≠ [] := by
  simp only [validHash, List.isEmpty_nil, Bool.not_true, Bool.false_and, Bool.or_false,
    Bool.and_eq_true] at valid
  obtain ⟨range, member, holds⟩ := (Route.isPartition_sound valid.1).covers key within
  obtain ⟨group, inside, same⟩ := List.mem_map.mp member
  refine ⟨group, inside, by rw [same]; exact holds, ?_⟩
  have nonEmpty := List.all_eq_true.mp valid.2 group inside
  intro empty
  rw [empty] at nonEmpty
  simp at nonEmpty

/-- Absence is 404, failure is 502, and a served response has no status of
its own here. -/
theorem status_examples :
    Answer.notFound.status = some 404 ∧
      (Answer.failure .noEligiblePlacement).status = some 502 ∧
      (Answer.failure .exhausted).status = some 502 ∧
      (Answer.failure .originRefused).status = some 502 ∧
      (Answer.serve 1).status = none := by
  decide

end Hub.Delivery.Placement
