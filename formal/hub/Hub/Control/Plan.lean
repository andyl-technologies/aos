import Hub.Control.VersionSet

/-!
# Plan and apply: state and steps

Every durable management mutation is reviewed before it happens. A client
asks for a *plan*, shows the person the plan's effects and its confirmation
hash, and then asks the Hub to *apply* that plan. This module specifies the
plan table and the steps on it. `Hub.Control.PlanInvariant` proves that a
reviewed plan takes effect at most once, exactly as reviewed, or not at all.

## The plan row

```text
            plan (request key)
              |
              v
           planned --reserve(apply key)--> reserved(key) --commit--> applied(key, result)
              |                                |
              +------------expire--------------+----> expired
           applied | expired --prune (after retention)--> removed
```

A plan binds, immutably:

* the **actor** and the actor's **incarnation** at planning time, so a plan
  made by a deleted and recreated principal cannot be applied by its
  namesake;
* the **change set**: one or more typed writes, each with the resource
  version it expects (`Hub.Control.Version.Event`), on distinct resources
  (`Hub.Control.Version.AllowedAll`). A plan over one resource is a set of
  one;
* an **expiry** on the planner's clock;
* a **confirmation hash**, the digest of the canonical bytes of all of the
  above. The reviewer is shown this hash and apply must present it.

## Design decisions

**The request key is looked up before anything else is read.** A plan
request carries an idempotency key. The planning transaction first looks the
key up. If it names a stored plan for the same actor and the same change,
that plan is returned and nothing else is read or written, whatever has
since happened to the resource: an exact retry gets the original plan even
after the plan was applied and the resource it names was changed or deleted
(`plan_retry_returns_original`). A key that names a plan for a different
request is refused. Only a new key reads the resources, and then every
write of the set must be valid against its resource's current version, so a
plan is never born stale.

**Apply carries no intent.** The apply request is a plan id, the
confirmation hash, and an apply idempotency key. The change set is loaded
from the stored plan and executed as stored. Nothing is recomputed from current
state, so apply cannot do something the reviewer did not see
(`Hub.Control.Plan.store_changes_only_as_planned`).

**Reserving is a compare-and-swap.** `reserve` moves `planned` to
`reserved(key)`. A second apply key is refused from then on. The same key may
reserve again, which is how a client that crashed after reserving resumes.

**The commit is one transaction, for every kind of plan.** `commit` moves
`reserved(key)` to `applied(key, result)` by compare-and-swap and, in the
same checked batch, performs every write of the change set against its
expected version and appends the effect record, which stands for the audit record and the outbox
event of the mutation (`Hub.Control.Outbox`). All of it commits or none of
it does: one resource of the set that has moved refuses the whole commit
(`Hub.Control.Version.stale_member_refuses_all`), and of two plans from the
same versions that share a resource only the first to commit applies
(`Hub.Control.Plan.racing_plans_one_winner`). Two processes that reserved with the same key and race to commit
are serialized by the status comparison: one commits, the other's batch
affects no row and does nothing. There is no state in which the change has
happened and the plan does not say so
(`Hub.Control.Plan.open_plan_has_no_effect`). `Hub.Control.Counterexample`
shows what the split form does.

**A repeated commit reads the recorded result.** `commit` with the key that
applied the plan is accepted, changes nothing, and answers with the stored
result (`commit_retry_reads_result`). It needs the plan id, the hash, and the
planning actor, but not a live permission and not an unexpired plan: the
reply only repeats what that caller already did.

**Permission is checked fresh.** `reserve` and the first `commit` require the
actor to be the planning actor, at the planning incarnation, and permitted
now. A permission that was lost after planning stops the apply.

**Plans expire, and expiry is recorded.** `reserve` and the first `commit`
require the caller's clock to be before the plan's expiry. A reaper whose
clock has passed the expiry marks an unapplied plan `expired`, which is
terminal: a plan abandoned after `reserve` does not stay reserved forever.
Clocks only decide *whether* a plan is still applied near its deadline, never
*how often*: every safety theorem holds for arbitrary clock readings.

**Terminal plans are pruned.** An applied or expired plan is deleted after a
retention period, together with its request key. Plan ids come from a
sequence and are never reused, so the effect records of a pruned plan still
name it uniquely. The retention must exceed the longest time a client may
retry a plan or apply request.

## What backs each guard

`guards` lists them. The request key and the plan id are unique keys. The
plan's status, hash, actor, and expiry are predicates on the plan row that
`reserve`, `commit`, `expire`, and `prune` update or delete. The actor's
incarnation and permission are read from the principal row, which the commit
locks first. The resource version is the compare-and-swap of the change
itself.

## Theorems

* `Timing.standard_valid`: the deployed constants satisfy the inequalities.
* `check_sound`, `check_complete`, `trace_reaches`: the decision accepts
  exactly the allowed steps and a replay takes only steps of the protocol.
* `transcript_state`: the answered replay reaches the same state as the
  plain one.
* `guards_backed`: every guard is backed.
* `plan_retry_no_effect`, `commit_retry_no_effect`: a repeated plan request
  or a repeated commit changes nothing.
-/

namespace Hub.Control.Plan

open Hub.Control

/-! ## Timing -/

/-- The plan constants. Times are seconds on the clock of whichever actor
uses them. -/
structure Timing where
  /-- How long after planning a plan may still be applied. -/
  ttl : Nat
  /-- How long a terminal plan is kept before it may be pruned. -/
  retention : Nat
  /-- The longest a client keeps retrying one request. -/
  retryWindow : Nat
  deriving DecidableEq, Repr

/-- The inequalities the protocol rests on. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- A plan can be applied for some positive time. -/
  ttl_pos : 0 < tm.ttl
  /-- A terminal plan outlives every retry of its requests, so a retry finds
  the plan and its recorded result. -/
  retention_covers : tm.retryWindow < tm.retention

/-- The deployed constants: a plan may be applied for 15 minutes, and a
terminal plan is kept 7 days, far longer than the day a client may retry. -/
def Timing.standard : Timing :=
  { ttl := 900, retention := 7 * 86400, retryWindow := 86400 }

/-- The deployed constants satisfy the inequalities. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide, by decide⟩

/-! ## State -/

/-- What a plan binds. Immutable once stored. -/
structure Body (κ ν α : Type) where
  /-- The principal that planned. -/
  actor : α
  /-- That principal's incarnation at planning time. -/
  incarnation : Nat
  /-- The reviewed writes, each with the resource version it expects, on
  distinct resources. -/
  changes : List (Version.Event κ ν)
  /-- When the plan stops being applicable, on the planner's clock. -/
  expires : Nat
  deriving DecidableEq

/-- Where a plan is in its life. -/
inductive Status (ι : Type) where
  /-- Stored and reviewed, not yet claimed by an apply. -/
  | planned
  /-- Claimed by the apply request with this idempotency key. -/
  | reserved (key : ι)
  /-- Applied by this key, with the recorded result: for each write of the
  set, in order, the resource's version after it, or none after a delete.
  Terminal. -/
  | applied (key : ι) (result : List (Option Version.Token))
  /-- Recorded as expired without having been applied. Terminal. -/
  | expired
  deriving DecidableEq, Repr

/-- Whether a status is terminal. -/
def Status.terminal {ι : Type} : Status ι → Bool
  | .applied _ _ => true
  | .expired => true
  | _ => false

/-- Whether a plan was applied by this key. -/
def Status.appliedBy {ι : Type} [DecidableEq ι] (key : ι) : Status ι → Bool
  | .applied k _ => decide (k = key)
  | _ => false

/-- The recorded result of an applied plan. -/
def Status.result {ι : Type} : Status ι → Option (List (Option Version.Token))
  | .applied _ r => some r
  | _ => none

/-- One plan row. -/
structure Plan (κ ν α ι : Type) where
  /-- What the plan binds. -/
  body : Body κ ν α
  /-- The idempotency key of the plan request that created it. -/
  requestKey : ι
  /-- Where the plan is in its life. -/
  status : Status ι
  /-- When the plan became terminal, on the clock of the actor that made it
  so. -/
  finished : Option Nat

/-- A principal as the plan protocol sees it. -/
structure Actor where
  /-- Which incarnation of the principal is current. A deleted and recreated
  principal has a new one. -/
  incarnation : Nat
  /-- Whether the principal currently holds the permission the mutation
  needs. -/
  permitted : Bool
  deriving DecidableEq, Repr

/-- The record of one applied plan: the committed change together with its
audit record and outbox event, which are written in the same transaction and
carry the same fields. -/
structure Effect (κ ν α ι : Type) where
  /-- The plan that was applied. -/
  plan : Nat
  /-- The apply idempotency key that applied it. -/
  key : ι
  /-- What was applied. -/
  body : Body κ ν α
  /-- The recorded result, one version per write. -/
  result : List (Option Version.Token)

/-- The control plane's plan state. -/
structure State (κ ν α ι : Type) where
  /-- The resources plans change. -/
  store : Version.State κ ν
  /-- The plan rows, by plan id. -/
  plans : Map Nat (Plan κ ν α ι)
  /-- The next plan id. Ids are never reused. -/
  next : Nat
  /-- Plan-request idempotency keys, each naming the plan it created. -/
  requests : Map ι Nat
  /-- Every plan body ever stored, by plan id, kept after the plan is
  pruned. Proof bookkeeping, not stored. -/
  issued : Map Nat (Body κ ν α)
  /-- Every applied change, newest first. Append-only: this is the audit
  record and outbox event of each mutation. -/
  effects : List (Effect κ ν α ι)
  /-- The principals. -/
  actors : α → Actor

/-- No resources, no plans, and every principal at incarnation zero with the
given permissions. -/
def State.initial {κ ν α ι : Type} (permitted : α → Bool) : State κ ν α ι :=
  { store := Version.State.initial, plans := Map.empty, next := 0, requests := Map.empty,
    issued := Map.empty, effects := [], actors := fun a => ⟨0, permitted a⟩ }

/-- One step of a client, a reaper, or the environment. Clock readings are
the actor's own. -/
inductive Event (κ ν α ι : Type) where
  /-- A plan request with its idempotency key. A new key stores a plan; a
  repeated key with the same actor and change returns the stored plan. -/
  | plan (key : ι) (actor : α) (changes : List (Version.Event κ ν)) (now : Nat)
  /-- An apply request claims the plan for its idempotency key. -/
  | reserve (plan : Nat) (key : ι) (confirm : Nat) (actor : α) (now : Nat)
  /-- The apply transaction: the change, the plan's `applied` status and
  result, and the effect record, all at once. A repeat by the same key reads
  the recorded result. -/
  | commit (plan : Nat) (key : ι) (confirm : Nat) (actor : α) (now : Nat)
  /-- A reaper records an unapplied plan as expired. -/
  | expire (plan : Nat) (now : Nat)
  /-- A reaper deletes a terminal plan after its retention. -/
  | prune (plan : Nat) (now : Nat)
  /-- A principal is deleted and recreated: a new incarnation. -/
  | retire (actor : α)
  /-- A principal gains or loses the permission. -/
  | permit (actor : α) (allowed : Bool)
  /-- A client or server process stops. Nothing durable changes. -/
  | crash

variable {κ ν α ι : Type} [DecidableEq κ] [DecidableEq ν] [DecidableEq α] [DecidableEq ι]

/-! ## Guards -/

/-- The stored plan a plan request with a used key refers to, when it is the
same request: same actor, same change. -/
def original (s : State κ ν α ι) (key : ι) (actor : α) (changes : List (Version.Event κ ν)) :
    Option Nat :=
  match s.requests key with
  | none => none
  | some pid =>
    match s.plans pid with
    | none => none
    | some p => if p.body.actor = actor ∧ p.body.changes = changes then some pid else none

/-- The caller presents the plan's hash and is the planning actor. -/
def Presented (digest : Body κ ν α → Nat) (p : Plan κ ν α ι) (confirm : Nat) (actor : α) : Prop :=
  confirm = digest p.body ∧ actor = p.body.actor

/-- The planning actor is still the same incarnation, still permitted, and
the plan has not expired by the caller's clock. -/
def Fresh (s : State κ ν α ι) (p : Plan κ ν α ι) (now : Nat) : Prop :=
  (s.actors p.body.actor).incarnation = p.body.incarnation ∧
    (s.actors p.body.actor).permitted = true ∧ now < p.body.expires

/-- Whether a plan may be deleted at a reading: it is terminal and its
retention has passed. -/
def prunable (tm : Timing) (now : Nat) (p : Plan κ ν α ι) : Bool :=
  p.status.terminal &&
    match p.finished with
    | some done => decide (done + tm.retention ≤ now)
    | none => false

/-- When a step may happen.

* `plan`, new key: the actor is permitted and the change set is separate and
  every write is valid against its resource's current version. Repeated key:
  the stored plan is for the same actor and change set.
* `reserve`: the hash and actor match, the actor is fresh, and the plan is
  `planned`, or already `reserved` by this same key.
* `commit`: the hash and actor match, and either the plan is `reserved` by
  this key, the actor is fresh, and every write of the set is valid against
  its resource's current version; or the plan was already applied by this key.
* `expire`: the plan is not terminal and its expiry has passed by the
  reaper's clock.
* `prune`: the plan is terminal and past its retention.
* `retire`, `permit`, `crash`: always. -/
def Allowed (tm : Timing) (digest : Body κ ν α → Nat) (s : State κ ν α ι) :
    Event κ ν α ι → Prop
  | .plan key actor changes _ =>
    (s.requests key = none ∧ (s.actors actor).permitted = true ∧
        Version.AllowedAll s.store changes) ∨
      (original s key actor changes).isSome = true
  | .reserve pid key confirm actor now =>
    match s.plans pid with
    | none => False
    | some p =>
      Presented digest p confirm actor ∧ Fresh s p now ∧
        (p.status = .planned ∨ p.status = .reserved key)
  | .commit pid key confirm actor now =>
    match s.plans pid with
    | none => False
    | some p =>
      Presented digest p confirm actor ∧
        ((p.status = .reserved key ∧ Fresh s p now ∧ Version.AllowedAll s.store p.body.changes) ∨
          p.status.appliedBy key = true)
  | .expire pid now =>
    match s.plans pid with
    | none => False
    | some p => p.status.terminal = false ∧ p.body.expires ≤ now
  | .prune pid now =>
    match s.plans pid with
    | none => False
    | some p => prunable tm now p = true
  | .retire _ => True
  | .permit _ _ => True
  | .crash => True

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (tm : Timing) (digest : Body κ ν α → Nat) (s : State κ ν α ι) (e : Event κ ν α ι) :
    Decidable (Allowed tm digest s e) := by
  cases e <;> simp only [Allowed, Presented, Fresh] <;> first
    | infer_instance
    | (split <;> infer_instance)

/-! ## Effects -/

/-- The state after a new plan is stored under the next plan id. -/
def store (tm : Timing) (s : State κ ν α ι) (key : ι) (actor : α)
    (changes : List (Version.Event κ ν)) (now : Nat) : State κ ν α ι :=
  let body : Body κ ν α :=
    { actor := actor, incarnation := (s.actors actor).incarnation, changes := changes,
      expires := now + tm.ttl }
  { s with
    plans := s.plans.set s.next
      { body := body, requestKey := key, status := .planned, finished := none }
    next := s.next + 1
    requests := s.requests.set key s.next
    issued := s.issued.set s.next body }

/-- The state after the apply transaction commits a reserved plan: every
write of the change set, the status, and the effect record together. -/
def settle (s : State κ ν α ι) (pid : Nat) (p : Plan κ ν α ι) (key : ι) (now : Nat) :
    State κ ν α ι :=
  { s with
    store := Version.applyAll s.store p.body.changes
    plans := s.plans.set pid
      { p with status := .applied key (Version.outcomes p.body.changes), finished := some now }
    effects := ⟨pid, key, p.body, Version.outcomes p.body.changes⟩ :: s.effects }

/-- What a step does. A repeated plan request and a repeated commit change
nothing. -/
def apply (tm : Timing) (s : State κ ν α ι) : Event κ ν α ι → State κ ν α ι
  | .plan key actor changes now =>
    match s.requests key with
    | none => store tm s key actor changes now
    | some _ => s
  | .reserve pid key _ _ _ =>
    match s.plans pid with
    | none => s
    | some p => { s with plans := s.plans.set pid { p with status := .reserved key } }
  | .commit pid key _ _ now =>
    match s.plans pid with
    | none => s
    | some p => if p.status = .reserved key then settle s pid p key now else s
  | .expire pid now =>
    match s.plans pid with
    | none => s
    | some p =>
      { s with plans := s.plans.set pid { p with status := .expired, finished := some now } }
  | .prune pid _ =>
    match s.plans pid with
    | none => s
    | some p => { s with plans := s.plans.erase pid, requests := s.requests.erase p.requestKey }
  | .retire actor =>
    { s with
      actors := fun a =>
        if a = actor then ⟨(s.actors a).incarnation + 1, (s.actors a).permitted⟩
        else s.actors a }
  | .permit actor allowed =>
    { s with
      actors := fun a => if a = actor then ⟨(s.actors a).incarnation, allowed⟩ else s.actors a }
  | .crash => s

/-- One step of the system: any actor takes any step it is allowed. -/
def Step (tm : Timing) (digest : Body κ ν α → Nat) (s t : State κ ν α ι) : Prop :=
  ∃ e, Allowed tm digest s e ∧ t = apply tm s e

/-- What a plan request is answered with: the id of the plan it created or
the stored plan it repeated. -/
def planAnswer (s : State κ ν α ι) (key : ι) (actor : α) (changes : List (Version.Event κ ν)) :
    Nat :=
  (original s key actor changes).getD s.next

/-- What a commit is answered with after it is accepted: the plan's recorded
result. -/
def commitAnswer (tm : Timing) (s : State κ ν α ι) (e : Event κ ν α ι) :
    Option (List (Option Version.Token)) :=
  match e with
  | .commit pid _ _ _ _ => ((apply tm s e).plans pid).bind (·.status.result)
  | _ => none

omit [DecidableEq ν] in
/-- A plan request whose key was used changes nothing. -/
theorem plan_retry_no_effect (tm : Timing) (s : State κ ν α ι) {key : ι} {pid : Nat}
    (used : s.requests key = some pid) (actor : α) (changes : List (Version.Event κ ν))
    (now : Nat) : apply tm s (.plan key actor changes now) = s := by
  simp [apply, used]

omit [DecidableEq ν] in
/-- A commit on a plan that is not reserved by its key changes nothing. In
particular a repeated commit, after the plan was applied, has no second
effect. -/
theorem commit_retry_no_effect (tm : Timing) (s : State κ ν α ι) {pid : Nat}
    {p : Plan κ ν α ι} (found : s.plans pid = some p) {key : ι}
    (settled : p.status ≠ .reserved key) (confirm : Nat) (actor : α) (now : Nat) :
    apply tm s (.commit pid key confirm actor now) = s := by
  simp [apply, found, settled]

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Plan: the idempotency key names a plan for a different request. -/
  | keyReused
  /-- Plan: the actor lacks the permission. -/
  | notPermitted
  /-- Plan: the change set names one resource twice or allocates one stable
  identity twice. -/
  | overlapping
  /-- Plan or commit: a write of the set is not valid against its resource's
  current version; the reason is that of the first such write. -/
  | stale (why : Version.Refusal)
  /-- No plan has this id. -/
  | noSuchPlan
  /-- Reserve or commit: the confirmation hash is not the plan's. -/
  | hashMismatch
  /-- Reserve or commit: the caller is not the planning actor. -/
  | wrongActor
  /-- Reserve or commit: the planning actor was deleted and recreated. -/
  | actorReplaced
  /-- Reserve or commit: the planning actor no longer holds the
  permission. -/
  | permissionLost
  /-- Reserve or commit: the plan's expiry has passed by the caller's
  clock. -/
  | planExpired
  /-- Reserve or commit: the plan is claimed or applied by another key. -/
  | reservedByOther
  /-- Reserve: the plan was already applied by this key; commit reads the
  result. -/
  | alreadyApplied
  /-- Commit: the plan has not been reserved. -/
  | notReserved
  /-- Expire: the plan is terminal. -/
  | alreadyTerminal
  /-- Expire: the plan's expiry has not passed by the reaper's clock. -/
  | notExpired
  /-- Prune: the plan is not terminal. -/
  | notTerminal
  /-- Prune: the plan's retention has not passed by the reaper's clock. -/
  | retained
  deriving DecidableEq, Repr

/-- The reason the freshness test fails, if it does. -/
def staleness (s : State κ ν α ι) (p : Plan κ ν α ι) (now : Nat) : Option Refusal :=
  if (s.actors p.body.actor).incarnation ≠ p.body.incarnation then some .actorReplaced
  else if (s.actors p.body.actor).permitted = false then some .permissionLost
  else if p.body.expires ≤ now then some .planExpired
  else none

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (digest : Body κ ν α → Nat) (s : State κ ν α ι) : Event κ ν α ι → Refusal
  | .plan key actor changes _ =>
    if s.requests key ≠ none then .keyReused
    else if (s.actors actor).permitted = false then .notPermitted
    else if Version.separate changes = false then .overlapping
    else .stale (Version.firstReason s.store changes)
  | .reserve pid key confirm actor now =>
    match s.plans pid with
    | none => .noSuchPlan
    | some p =>
      if confirm ≠ digest p.body then .hashMismatch
      else if actor ≠ p.body.actor then .wrongActor
      else
        match p.status with
        | .expired => .planExpired
        | .applied k _ => if k = key then .alreadyApplied else .reservedByOther
        | .reserved k => if k = key then (staleness s p now).getD .planExpired else .reservedByOther
        | .planned => (staleness s p now).getD .planExpired
  | .commit pid key confirm actor now =>
    match s.plans pid with
    | none => .noSuchPlan
    | some p =>
      if confirm ≠ digest p.body then .hashMismatch
      else if actor ≠ p.body.actor then .wrongActor
      else
        match p.status with
        | .expired => .planExpired
        | .planned => .notReserved
        | .applied _ _ => .reservedByOther
        | .reserved k =>
          if k ≠ key then .reservedByOther
          else (staleness s p now).getD (.stale (Version.firstReason s.store p.body.changes))
  | .expire pid _ =>
    match s.plans pid with
    | none => .noSuchPlan
    | some p => if p.status.terminal then .alreadyTerminal else .notExpired
  | .prune pid _ =>
    match s.plans pid with
    | none => .noSuchPlan
    | some p => if p.status.terminal then .retained else .notTerminal
  | .retire _ => .noSuchPlan
  | .permit _ _ => .noSuchPlan
  | .crash => .noSuchPlan

/-- Decides whether a step is allowed, and says why not. -/
def check (tm : Timing) (digest : Body κ ν α → Nat) (s : State κ ν α ι) (e : Event κ ν α ι) :
    Except Refusal Unit :=
  if Allowed tm digest s e then .ok () else .error (reason digest s e)

variable {tm : Timing} {digest : Body κ ν α → Nat}

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State κ ν α ι} {e : Event κ ν α ι}
    (accepted : check tm digest s e = .ok ()) : Allowed tm digest s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State κ ν α ι} {e : Event κ ν α ι}
    (allowed : Allowed tm digest s e) : check tm digest s e = .ok () := by
  simp [check, allowed]

/-- Replays steps, recording for each whether it was accepted. A refused step
changes nothing and the replay continues. -/
def trace (tm : Timing) (digest : Body κ ν α → Nat) (s : State κ ν α ι) :
    List (Event κ ν α ι) → List (Except Refusal Unit) × State κ ν α ι
  | [] => ([], s)
  | e :: rest =>
    match check tm digest s e with
    | .ok () =>
      (.ok () :: (trace tm digest (apply tm s e) rest).1, (trace tm digest (apply tm s e) rest).2)
    | .error why => (.error why :: (trace tm digest s rest).1, (trace tm digest s rest).2)

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches :
    ∀ (events : List (Event κ ν α ι)) (s : State κ ν α ι),
      Star (Step tm digest) s (trace tm digest s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

/-- What an accepted step is answered with. -/
inductive Answer where
  /-- Nothing beyond acceptance. -/
  | done
  /-- A plan request: the id of the plan created or repeated. -/
  | plan (id : Nat)
  /-- A commit: the plan's recorded result, for each write the resource's
  version after it or none after a delete. -/
  | result (versions : List (Option Version.Token))

/-- The answer to an accepted step taken from a state. -/
def answer (tm : Timing) (s : State κ ν α ι) : Event κ ν α ι → Answer
  | .plan key actor changes _ => .plan (planAnswer s key actor changes)
  | .commit pid key confirm actor now =>
    match commitAnswer tm s (.commit pid key confirm actor now) with
    | some result => .result result
    | none => .done
  | _ => .done

/-- Replays steps like `trace`, recording the answer of each accepted
step. -/
def transcript (tm : Timing) (digest : Body κ ν α → Nat) (s : State κ ν α ι) :
    List (Event κ ν α ι) → List (Except Refusal Answer) × State κ ν α ι
  | [] => ([], s)
  | e :: rest =>
    match check tm digest s e with
    | .ok () =>
      (.ok (answer tm s e) :: (transcript tm digest (apply tm s e) rest).1,
        (transcript tm digest (apply tm s e) rest).2)
    | .error why =>
      (.error why :: (transcript tm digest s rest).1, (transcript tm digest s rest).2)

/-- A transcript reaches the same state as the trace of the same steps. -/
theorem transcript_state :
    ∀ (events : List (Event κ ν α ι)) (s : State κ ν α ι),
      (transcript tm digest s events).2 = (trace tm digest s events).2
  | [], _ => rfl
  | e :: rest, s => by
    simp only [transcript, trace]
    split <;> simp [transcript_state rest]

/-! ## What backs each guard -/

open Hub.Sql in
/-- The guards of the plan transactions. -/
def guards : List GuardDecl :=
  [ { transition := "plan", guard := "the request key is unused",
      backing := .uniqueKey, row := "topology_plans (actor, plan_kind, request_idempotency_key)" },
    { transition := "plan", guard := "the actor is permitted",
      backing := .lockedRow, row := "principal row, locked by the planning transaction" },
    { transition := "plan", guard := "every write is valid against its resource's current version",
      backing := .lockedRow, row := "each resource row, locked by the planning transaction" },
    { transition := "reserve", guard := "the plan is planned, or reserved by this key",
      backing := .compareAndSwap, row := "topology_plans.apply_idempotency_key" },
    { transition := "reserve", guard := "the hash, actor, and expiry match",
      backing := .compareAndSwap, row := "topology_plans (immutable columns of the row written)" },
    { transition := "reserve", guard := "the actor incarnation is current and permitted",
      backing := .lockedRow, row := "principal row" },
    { transition := "commit", guard := "the plan is reserved by this key and unapplied",
      backing := .compareAndSwap, row := "topology_plans (apply_idempotency_key, applied_at)" },
    { transition := "commit", guard := "the hash, actor, and expiry match",
      backing := .compareAndSwap, row := "topology_plans (immutable columns of the row written)" },
    { transition := "commit", guard := "the actor incarnation is current and permitted",
      backing := .lockedRow, row := "principal row" },
    { transition := "commit", guard := "every resource of the set is at its expected version",
      backing := .compareAndSwap, row := "each resource (incarnation, revision), one checked batch" },
    { transition := "expire", guard := "the plan is not terminal and past its expiry",
      backing := .compareAndSwap, row := "topology_plans (applied_at, expired_at, expires_at)" },
    { transition := "prune", guard := "the plan is terminal and past its retention",
      backing := .compareAndSwap, row := "topology_plans (row deleted)" } ]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

end Hub.Control.Plan
