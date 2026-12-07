import Hub.Runtime.Ingress
import Hub.Runtime.Egress
import Hub.Runtime.WorkPlan
import Hub.Runtime.Result
import Hub.Runtime.Loops
import Hub.Runtime.Placement
import Hub.Runtime.EdgeCache

/-!
# Why each rule of the runtime protocols is needed

Each section takes one protocol of this area, drops one rule (or substitutes
the weaker behavior an implementation might have), and exhibits a concrete
run that reaches the failure the rule prevents. Where it helps, the same
run is checked against the specified protocol, which refuses the step that
does the damage.

| Rule dropped | Failure |
| --- | --- |
| The ingress nonce | A captured mutating envelope is accepted twice. |
| Forgetting egress nonces only past the skew bound | Two gateway replicas both call the upstream. |
| The executor never retries a delete unconditionally | A replacement object is deleted. |
| Native compares fences before committing a result | A result for a placement that has since changed is committed. |
| The effect commits with the fenced completion | A job taken over after its claim expired runs its effect twice. |
| A queue record exists before any message | A late redelivery after the prune runs the job again. |
| Follow-ups are inserted by the parent's completion | A follow-up outlives a retention that covers the redelivery bound. |
| Copies go through the per-key guard | A complete placement holds the wrong bytes. |
| The cache key carries the generation | A page made private is served from the cache. |
| A change commits only after every edge adopted | An edge still on the old generation serves the old page. |

The counterexample for a lease kept in each process's memory is
`Hub.Runtime.Topology.LocalLease.two_replicas_both_inside`.

## Theorems

* `ingress_without_nonce_replays`: without the nonce, the same mutating
  envelope passes twice; with it, the second is refused as `replayed`.
* `eager_gateway_sends_twice`: a gateway that deletes rows expired on its
  own clock sends one request upstream twice; the specified pruning keeps
  the row and refuses the second admission.
* `unconditional_retry_deletes_replacement`: an executor that follows a
  conditional mismatch with an unconditional delete removes an object
  nobody reviewed.
* `unfenced_result_commits_stale`: a native that does not compare fences
  commits a result issued before a placement change; the specified check
  refuses it as `stale`.
* `completion_only_fence_runs_twice`: a job whose effect is not in the
  fenced completing transaction runs it twice when taken over.
* `CreateOnDelivery.runs_star`: a list of allowed events is a run.
* `early_prune_reruns`: a consumer that creates its record on delivery runs
  a pruned job again on a late redelivery.
* `chain_outlives_retention`: with follow-ups enqueued before completion, a
  follow-up that completed is run again although its record was kept longer
  than the redelivery bound.
* `RawCopy.completed_reached`: the protocol reaches a complete placement,
  accepting every step.
* `raw_copy_corrupts_complete`: an unguarded copy leaves a complete
  placement holding bytes that are not the live object's.
* `generationless_key_serves_stale`: a lookup that ignores the generation
  serves a page after it was made private.
* `commit_before_adopt_serves_stale`: a change committed before an edge
  adopted the generation is not seen by that edge.
-/

namespace Hub.Runtime.Counterexample

/-! ## Ingress without a nonce -/

namespace IngressReplay

open Hub.Runtime.Ingress

/-- An origin that trusts edge key 1 of deployment 9. -/
def cfg : Config Nat := ⟨[1], 9, Timing.standard⟩

/-- A `POST` forwarded by the edge at its reading 0 with request
identifier 77. -/
def post : Arrival Nat :=
  forward ⟨1, 9⟩ Timing.standard 0 77 ⟨10, .post, 20, 30, 40, [], none⟩

/-- **Without a nonce store, a captured mutating envelope is replayable for
its whole lifetime.** The envelope is valid for the request at reading 2
and again at reading 4, so an origin that only validates it accepts both.
The specified origin accepts the first and refuses the second as a
replay. -/
theorem ingress_without_nonce_replays :
    (∃ e, post.envelope = some e ∧ Valid cfg 2 post e ∧ Valid cfg 4 post e) ∧
      Allowed cfg State.initial (.arrive 2 post) ∧
      ¬ Allowed cfg (apply cfg State.initial (.arrive 2 post)) (.arrive 4 post) ∧
      reason cfg (apply cfg State.initial (.arrive 2 post)) (.arrive 4 post) = .replayed := by
  refine ⟨⟨_, rfl, by decide, by decide⟩, by decide, by decide, by decide⟩

end IngressReplay

/-! ## A gateway that forgets nonces too early -/

namespace EagerGateway

open Hub.Runtime.Egress

/-- The gateway when the slowest replica's clock reads 100. -/
def start : State := ⟨⟨100, [], []⟩, [], []⟩

/-- The pruning that deletes every row whose expiry is not after the
pruning replica's own clock. -/
def eagerPrune (s : State) (clock : Nat) : State :=
  { s with nonces := Hub.Iam.Nonce.eagerPrune s.nonces clock }

/-- The gateway after a replica reading 100 admitted and sent the request
with nonce 1, which expires at 103. -/
def sentOnce : State :=
  apply Timing.standard (apply Timing.standard start (.admit 1 103 100)) (.send 1 103)

/-- **Deleting rows that are expired on one replica's clock reopens them on
another.** A second replica reads 105, within the 5 second bound, and
deletes the row because 103 has passed for it. The first replica, still
reading 101, admits the same request again and sends it: two upstream
calls for one nonce. Under the specified rule the row survives a prune at
105 (103 is not yet 5 seconds past), and the second admission is refused. -/
theorem eager_gateway_sends_twice :
    Allowed Timing.standard (eagerPrune sentOnce 105) (.admit 1 103 101) ∧
      (apply Timing.standard (apply Timing.standard (eagerPrune sentOnce 105) (.admit 1 103 101))
        (.send 1 103)).sent = [(1, 103), (1, 103)] ∧
      ¬ Allowed Timing.standard (apply Timing.standard sentOnce (.prune 105)) (.admit 1 103 101) := by
  decide

end EagerGateway

/-! ## An executor that retries a delete unconditionally -/

namespace UnconditionalRetry

open Hub.Store

/-- Key 0 after the reviewed upload was replaced by an identical upload. -/
def replaced : Placement Nat :=
  (Hub.Store.apply .conditional (reviewedPlacement ⟨7, 3⟩) (.put 0 ⟨7, 3⟩ 1)).2

/-- The review of the first upload. -/
def review : Hub.Runtime.WorkPlan.Review :=
  ⟨(Object.ofUpload ⟨7, 3⟩ 0 0 0).condition, 3, 1⟩

/-- **A mismatch must stay a mismatch.** The conditional delete is refused
because the key holds a later upload. An executor that then "retries"
without the condition removes that upload, which nobody reviewed. The
specified executor's requests leave it in place however often it tries. -/
theorem unconditional_retry_deletes_replacement :
    (Hub.Store.apply .conditional replaced (.deleteIfMatch 0 review.condition)).1 =
        .preconditionFailed ∧
      (Hub.Store.run .conditional replaced [.deleteIfMatch 0 review.condition, .delete 0]).objects 0 =
        none ∧
      (Hub.Store.run .conditional replaced
        (Hub.Runtime.WorkPlan.deleteRequests 0 review 3)).objects 0 = replaced.objects 0 := by
  decide

end UnconditionalRetry

/-! ## A native that does not compare fences -/

namespace UnfencedResult

open Hub.Runtime.Result

/-- The fences at the start: placement 1 at version 1, binding 2 at
version 1. -/
def fence : Fence Nat := ⟨1, 1, 2, 1, 1, 1, 1⟩

/-- Work over two targets, after a plan was issued at reading 0 and the
placement's resource version then advanced. -/
def moved : State Nat Nat Nat :=
  apply Config.standard
    (apply Config.standard (State.initial [10, 11] fence) (.issue 0)) (.change .placement)

/-- The result of the plan issued before the change. -/
def late : Result Nat Nat Nat :=
  { planId := 0, placement := 1, placementVersion := 1, binding := 2, bindingVersion := 1,
    snapshot := 1, start := 0, items := [(10, 5), (11, 6)], next := 2, bytes := 100 }

/-- Acceptance without the comparison of the plan's fences to the current
ones. -/
def AcceptsLoose (s : State Nat Nat Nat) (clock : Nat) (r : Result Nat Nat Nat)
    (i : Issued Nat) : Prop :=
  Echoes i r ∧ i.cursor = s.cursor ∧ clock < i.expires ∧ WellFormed s r

/-- The weaker acceptance is decided by comparisons. -/
instance (s : State Nat Nat Nat) (clock : Nat) (r : Result Nat Nat Nat) (i : Issued Nat) :
    Decidable (AcceptsLoose s clock r i) := by
  unfold AcceptsLoose Echoes WellFormed; infer_instance

/-- **Worker-side validation does not protect current state.** The result
is authentic, answers the outstanding plan, and is well formed, so a native
that does not compare fences commits an inventory of a placement
configuration that no longer exists. The specified check refuses it as
stale. -/
theorem unfenced_result_commits_stale :
    (∃ i, moved.issued = some i ∧ AcceptsLoose moved 1 late i ∧ i.fence ≠ moved.current) ∧
      ¬ Allowed Config.standard moved (.deliver 1 late) ∧
      reason moved (.deliver 1 late) = .stale := by
  refine ⟨⟨_, rfl, by decide, by decide⟩, by decide, by decide⟩

end UnfencedResult

/-! ## A fence compared only at completion -/

namespace CompletionOnlyFence

/-- A job whose claim is fenced at completion while its effect runs
before, outside the completing transaction. -/
structure State where
  /-- The claim number. -/
  claims : Nat
  /-- When the current claim expires, if claimed. -/
  expires : Option Nat
  /-- Whether the job is recorded complete. -/
  done : Bool
  /-- How many times the effect has run. -/
  effects : Nat
  deriving DecidableEq, Repr

/-- One step. -/
inductive Event where
  /-- Claim the job, if free or expired by the claimer's clock. -/
  | claim (now : Nat)
  /-- Run the effect. Nothing compares the claim. -/
  | work
  /-- Record completion, naming the claim number. -/
  | complete (claim : Nat)

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .claim now => s.done = false ∧ ∀ e, s.expires = some e → e ≤ now
  | .work => True
  | .complete claim => s.done = false ∧ s.claims = claim ∧ s.expires.isSome = true

/-- Whether a step is allowed is decidable. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e with
  | claim now =>
    unfold Allowed
    cases s.expires <;> infer_instance
  | work => unfold Allowed; infer_instance
  | complete claim => unfold Allowed; infer_instance

/-- What a step does, with a 900 second claim. -/
def apply (s : State) : Event → State
  | .claim now => { s with claims := s.claims + 1, expires := some (now + 900) }
  | .work => { s with effects := s.effects + 1 }
  | .complete _ => { s with done := true, expires := none }

/-- One step. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- **A fence at completion does not fence the effect.** The first consumer
claims at 0 and is slow. At 900 the claim has expired; a redelivery claims
and runs the effect. The first consumer then runs it too. Its completion
is refused, correctly, and too late: the effect ran twice. Committing the
effect inside the fenced completion (`Hub.Runtime.Loops`) leaves nothing
for the superseded consumer to do. -/
theorem completion_only_fence_runs_twice :
    ∃ s, Star Step ⟨0, none, false, 0⟩ s ∧ s.effects = 2 ∧ s.done = true ∧
      ¬ Allowed (apply (apply (apply ⟨0, none, false, 0⟩ (.claim 0)) (.claim 900)) .work)
        (.complete 1) :=
  ⟨⟨2, none, true, 2⟩,
    .tail (.tail (.tail (.tail (.single ⟨.claim 0, by decide, rfl⟩) ⟨.claim 900, by decide, rfl⟩)
      ⟨.work, trivial, rfl⟩) ⟨.work, trivial, rfl⟩) ⟨.complete 2, by decide, rfl⟩,
    rfl, rfl, by decide⟩

end CompletionOnlyFence

/-! ## A consumer that creates its record on delivery -/

namespace CreateOnDelivery

/-- A queue whose consumer inserts the execution record when a message
arrives, and whose jobs enqueue their follow-up before completing. Jobs are
numbered by their depth in a chain: job `n` enqueues job `n + 1`. -/
structure State where
  /-- The time. -/
  now : Nat
  /-- Messages in the queue: job and when it was sent. -/
  messages : List (Nat × Nat)
  /-- Completed records: job and when it finished. -/
  records : List (Nat × Nat)
  /-- Every run of a job's effect, newest first. -/
  effects : List Nat
  deriving DecidableEq, Repr

/-- One step. -/
inductive Event where
  /-- Time passes. -/
  | tick (elapsed : Nat)
  /-- The queue delivers a message for a job. If the job has no completed
  record, the consumer runs it and enqueues its follow-up. -/
  | deliver (job : Nat)
  /-- A consumer that ran the job records it complete. -/
  | complete (job : Nat)
  /-- The record of a job is pruned. -/
  | prune (job : Nat)

/-- The platform bound and the retention. -/
structure Timing where
  /-- The longest after a send that a message may be delivered. -/
  redelivery : Nat
  /-- How long a completed record is kept. -/
  retention : Nat

/-- When a step may happen. A message is deliverable within the redelivery
bound of its send; a record is prunable after its retention. -/
def Allowed (tm : Timing) (s : State) : Event → Prop
  | .tick _ => True
  | .deliver job => ∃ m ∈ s.messages, m.1 = job ∧ s.now ≤ m.2 + tm.redelivery
  | .complete job => job ∈ s.effects
  | .prune job => ∃ r ∈ s.records, r.1 = job ∧ r.2 + tm.retention ≤ s.now

/-- Whether a step is allowed is decidable. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (s : State) : Event → State
  | .tick elapsed => { s with now := s.now + elapsed }
  | .deliver job =>
    if s.records.any (fun r => r.1 == job) then s
    else { s with effects := job :: s.effects, messages := (job + 1, s.now) :: s.messages }
  | .complete job => { s with records := (job, s.now) :: s.records }
  | .prune job => { s with records := s.records.filter fun r => r.1 != job }

/-- One step. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply s e

/-- The states a list of events leads through, when each is allowed. -/
def runs (tm : Timing) (s : State) : List Event → Option State
  | [] => some s
  | e :: rest => if Allowed tm s e then runs tm (apply s e) rest else none

/-- A run that `runs` accepts is a run of the system. -/
theorem runs_star {tm : Timing} :
    ∀ (events : List Event) (s t : State), runs tm s events = some t → Star (Step tm) s t
  | [], s, t, done => by
    simp only [runs, Option.some.injEq] at done
    exact done ▸ .refl s
  | e :: rest, s, t, done => by
    simp only [runs] at done
    split at done
    · next allowed => exact Star.head ⟨e, allowed, rfl⟩ (runs_star rest _ t done)
    · cases done

/-- One message for job 0, sent at time 0. -/
def start : State := ⟨0, [(0, 0)], [], []⟩

/-- The run in which a record is pruned before the redelivery bound. -/
def earlyPrune : List Event :=
  [.deliver 0, .complete 0, .tick 50, .prune 0, .tick 10, .deliver 0]

/-- The run in which a stalled parent re-enqueues a completed follow-up. -/
def chain : List Event :=
  [.deliver 0, .deliver 1, .complete 1, .tick 100, .deliver 0, .tick 20, .prune 1, .tick 80,
   .deliver 1]

/-- **Pruning before the redelivery bound re-runs a job.** With a 100 second
bound and a 50 second retention: job 0 runs and completes at 0, its record
is pruned at 50, and the queue redelivers its message at 60. The consumer
finds no record and runs the job again. -/
theorem early_prune_reruns :
    ∃ s, Star (Step ⟨100, 50⟩) start s ∧ s.effects = [0, 0] :=
  ⟨earlyPrune.foldl apply start, runs_star earlyPrune start _ (by decide), by decide⟩

/-- **A retention that covers the redelivery bound is still not enough for
chains.** With a 100 second bound and a 120 second retention: job 0 runs at
0 and enqueues job 1, then stalls without completing. Job 1 runs and
completes at 0. At 100 the queue redelivers job 0, which enqueues job 1
again. Job 1's record is pruned at 120, on schedule. At 200 the second
message for job 1 is delivered, within its own bound, and job 1 runs again
although it completed 200 seconds earlier. Each level of a chain adds one
redelivery bound; no fixed retention covers a chain of unknown depth. The
specified consumer inserts follow-ups in the parent's completing
transaction and never creates a record from a message. -/
theorem chain_outlives_retention :
    ∃ s, Star (Step ⟨100, 120⟩) start s ∧ s.effects = [1, 0, 1, 0] ∧ s.records = [] :=
  ⟨chain.foldl apply start, runs_star chain start _ (by decide), by decide, by decide⟩

end CreateOnDelivery

/-! ## A copy that bypasses the per-key guard -/

namespace RawCopy

open Hub.Runtime.Placement

/-- The scan timing. -/
abbrev tm : Hub.Job.Timing := Hub.Job.Timing.placementScan

/-- The protocol with an unguarded PUT added: any bytes under any key of
any placement. -/
def LooseStep (s t : State Nat Nat Nat) : Prop :=
  Step tm s t ∨ ∃ p k b, t = { s with store := write s.store p k (some b) }

/-- The steps that upload object 5 (bytes `⟨7, 3⟩`) to placement 0, admit
it, and scan the placement to complete. -/
def toComplete : List (Event Nat Nat Nat) :=
  [.upload 0 5 ⟨7, 3⟩, .admit 5 ⟨7, 3⟩, .scan (.submit (0, 1) () []), .scan (.claim (0, 1) 1 0),
   .observe 0 1 1 5 ⟨7, 3⟩, .markComplete 0 1 1]

/-- Placement 0 complete with object 5. -/
def completed : State Nat Nat Nat :=
  (Placement.run tm (State.initial [0]) toComplete).2

/-- The protocol reaches the completed state, and accepted every step on
the way. -/
theorem completed_reached :
    Star (Step tm) (State.initial [0]) completed ∧
      (Placement.run tm (State.initial [0]) toComplete).1 = [none, none, none, none, none, none] :=
  ⟨run_reaches tm toComplete _, by decide⟩

/-- **An unguarded copy can corrupt a complete placement.** After the scan
verified object 5 and marked placement 0 complete, a late raw PUT from a
replication pass that read a damaged or superseded source lands under the
same key. The placement is still marked complete, its presence row still
names the catalogued bytes, and the provider holds something else. A
guarded copy can only write the catalogued bytes
(`Hub.Runtime.Placement.copy_keeps_content`). -/
theorem raw_copy_corrupts_complete :
    ∃ s, Star LooseStep (State.initial [0]) s ∧ s.status 0 = .complete ∧
      (5, ⟨7, 3⟩) ∈ s.live ∧ s.store 0 5 ≠ some ⟨7, 3⟩ := by
  refine ⟨{ completed with store := write completed.store 0 5 (some ⟨8, 3⟩) }, ?_, ?_, ?_, ?_⟩
  · refine .tail ?_ (.inr ⟨0, 5, ⟨8, 3⟩, rfl⟩)
    have lift : ∀ {a b : State Nat Nat Nat}, Star (Step tm) a b → Star LooseStep a b := by
      intro a b run
      induction run with
      | refl => exact .refl _
      | tail _ step ih => exact .tail ih (.inl step)
    exact lift completed_reached.1
  · decide
  · decide
  · decide

end RawCopy

/-! ## A cache that ignores the generation -/

namespace StaleCache

open Hub.Runtime.EdgeCache

/-- The page `/pkg` on authority 1. -/
def page : Resource Nat := ⟨1, 2, 0, 0⟩

/-- An anonymous `GET` of the page. -/
def get : Request Nat := ⟨page, .get, .publicPage, false, false⟩

/-- The origin's public response under generation `generation`. -/
def response (generation : Nat) : Response Nat := ⟨42, generation, .publicFor 60, false, false⟩

/-- One edge; the origin publishes the page under generation 1, and the
edge has cached it at reading 0. -/
def cached : State Nat Nat :=
  [.announce, .adopt 0, .change page (some ⟨42, false⟩), .fill get (response 1) 0].foldl apply
    (State.initial [0])

/-- The page made private by the specified procedure: announce, adopt,
commit. -/
def restricted : State Nat Nat :=
  [.announce, .adopt 0, .change page none].foldl apply cached

/-- A lookup that finds entries by resource alone. -/
def lookupLoose (tm : Timing) (s : State Nat Nat) (r : Request Nat) (now : Nat) :
    Option (Entry Nat) :=
  s.entries.find? fun x => decide (x.request.resource = r.resource) && servable tm s now x

/-- **Without the generation in the key, a page made private is served for
the rest of its freshness.** Ten seconds after the change committed, a
lookup by resource alone still returns the public entry. The specified
lookup returns nothing, because the edge now looks under generation 2 and
the entry was stored under generation 1. -/
theorem generationless_key_serves_stale :
    restricted.site page = none ∧
      (lookupLoose Timing.standard restricted get 10).isSome = true ∧
      lookup Timing.standard restricted 0 get 10 = none := by
  decide

/-- The page made private by an origin that commits without waiting for
the edge to adopt the new generation. -/
def hasty : State Nat Nat :=
  apply (apply cached .announce) (.change page none)

/-- **A change committed before the edges adopted is not seen by them.**
The edge still looks under generation 1 and finds the public entry, though
the origin has committed the page private under generation 2. The
specified `change` is refused until the edge has adopted. -/
theorem commit_before_adopt_serves_stale :
    hasty.site page = none ∧ (lookup Timing.standard hasty 0 get 10).isSome = true ∧
      ¬ Allowed (apply cached .announce) (.change page none) ∧
      reason (apply cached .announce) (.change page none) = .edgeBehind := by
  decide

end StaleCache

end Hub.Runtime.Counterexample
