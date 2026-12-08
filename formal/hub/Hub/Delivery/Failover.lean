import Hub.Delivery.Placement

/-!
# What the failover planner opens

`Hub.Delivery.Placement` decides which placements may answer a request and
in which order. This module is about what a request actually does with that
plan: which origins it opens, when it may stop, and what it may conclude
from the placements it did not reach. It also specifies the one case the
inventory cannot decide, a path with no inventory record, where absence has
to be learned from the origins themselves.

## Design

* **The opened origins are a prefix of the plan** (`tried`). The request
  opens the first planned placement; it opens the next only after a
  retryable failure of the previous one. So every origin opened belongs to
  an eligible placement of the route's policy, and nothing is opened for an
  object that is not in the surface.
* **"Exhausted" means every eligible placement was opened and failed
  retryably** (`exhausted_tried_all`). The request never gives up, and
  never reports a missing object, while an eligible placement of the policy
  has not been tried. With unique placement ids the plan contains every
  eligible member of the policy (`plan_complete`), so "the plan" and "the
  eligible placements" are the same set.
* **Complete fallbacks of a hash policy come last.** They follow the
  replica group in the plan, so one is opened only when every eligible
  replica before it failed retryably, or when no replica is eligible:
  absence there, or a declared transient failure (`later_only_after_retry`).
* **A path without an inventory record is probed** (`probe`). Some paths
  are served from storage without a per-object record. For those the Hub
  cannot know beforehand whether the object exists. The candidates are the
  policy members that would be eligible but for the presence record
  (`probeCandidates`). Each is opened in order:
  - a copy that is there is served;
  - "missing" moves to the next candidate;
  - a retryable failure moves to the next candidate and is remembered;
  - any other failure ends the request.
  The answer is `404` only if **every** candidate was opened and every one
  said "missing". If any candidate failed, the object may exist there, and
  the answer is a failure: an outage is never reported as absence.
* **Today's order is one fixed policy.** The read path the Hub runs today
  does not consult the route's policy. It orders every placement of the
  surface by `(read_order, name, id)` and admits only complete placements
  (`todayPlan`). That is exactly the specified plan of an `ordered_failover`
  policy whose members are all placements in that order, on a surface
  without shards (`today_is_ordered_failover`). It differs from the
  specified order whenever the route names anything else: a pinned route is
  read from placements it does not name, a remote request reaches a
  local-only member, and a shard is never read
  (`today_ignores_pin`, `today_ignores_access_class`,
  `today_never_reads_shards`). The specified order is `Placement.order`;
  `todayPlan` is recorded so the difference is stated, not as an
  alternative to implement.
* **Tracked and untracked paths never mix.** A path that has an inventory
  record uses `Placement.answer`, where a missing copy on an eligible
  placement is a presence mismatch and a `502`, not a `404`.

## What an implementer must do

Use `Placement.answer` whenever the surface has an inventory row for the
path, and `probe` only for path classes declared untracked. Do not turn a
miss on a tracked path into `404`. Do not stop probing at the first miss.

## Assumptions

Placement ids are unique within a surface (needed only for
`plan_complete`).

## Theorems

* `tried_planned`: every origin opened belongs to a planned placement.
* `opened_eligible`: every origin opened belongs to an eligible placement
  of the route's policy; an ineligible placement is never tried.
* `unknown_opens_nothing`: an object absent from the surface opens no
  origin.
* `exhausted_tried_all`: the request reports exhaustion only after every
  planned placement was opened and failed retryably.
* `plan_complete`: with unique ids, every eligible member of the policy is
  planned.
* `no_failure_while_untried`: with unique ids, a request never ends in
  exhaustion or `404` while an eligible member of the policy is untried.
* `later_only_after_retry`: a placement is opened only after every planned
  placement before it failed retryably.
* `probe_not_found_all_missing`: an untracked read answers `404` only after
  every candidate was opened and reported the object missing.
* `probe_failure_not_absence`: if a candidate failed and none served, the
  answer is not `404`.
* `probe_served_candidate`: an untracked read is served only from a
  candidate.
* `probeCandidates_spec`: a candidate is a usable member of the policy that
  satisfies every eligibility condition other than presence.
* `today_eligible`: every placement of today's plan is eligible.
* `today_is_ordered_failover`: today's plan is the specified plan of the
  `ordered_failover` policy over all placements in today's order, less the
  shards.
* `today_agrees_without_shards`: on a surface without shards the two are
  equal.
* `today_ignores_pin`, `today_ignores_access_class`,
  `today_never_reads_shards`: three routes on which today's plan differs
  from the specified one.
* `failover_examples`: the tracked and untracked answers side by side.
* `Weak.first_miss_is_absence`: stopping at the first miss reports a stored
  object as absent.

Supporting lemmas:

* `find_of_unique`: with unique ids, a placement is found by its id.
* `filterMap_find_ids`: looking up the ids of found placements returns the
  placements.
* `probeRun_not_found`, `probeRun_served`: the two answers of a probe run,
  for any starting failure flag.
-/

namespace Hub.Delivery.Placement

/-! ## What a tracked read opens -/

/-- The placements whose origins a run opens, in order. -/
def tried (outcome : Nat → Option Http.OriginFailure) : List Placement → List Nat
  | [] => []
  | p :: rest =>
    match outcome p.id with
    | none => [p.id]
    | some failure =>
      match Http.classifyOriginFailure failure with
      | .retryAnotherPlacement => p.id :: tried outcome rest
      | _ => [p.id]

/-- The origins one read opens. -/
def opened (policy : Policy) (request : Request) (placements : List Placement)
    (outcome : Nat → Option Http.OriginFailure) : List Nat :=
  if !request.known then [] else tried outcome (plan policy request placements)

/-- Every origin opened belongs to a planned placement. -/
theorem tried_planned {outcome : Nat → Option Http.OriginFailure} {planned : List Placement}
    {id : Nat} (member : id ∈ tried outcome planned) : ∃ p ∈ planned, p.id = id := by
  induction planned with
  | nil => simp [tried] at member
  | cons p rest ih =>
    simp only [tried] at member
    split at member
    · simp only [List.mem_singleton] at member
      exact ⟨p, by simp, member.symm⟩
    · split at member
      · rcases List.mem_cons.mp member with isHead | later
        · exact ⟨p, by simp, isHead.symm⟩
        · obtain ⟨q, inside, same⟩ := ih later
          exact ⟨q, List.mem_cons_of_mem _ inside, same⟩
      · simp only [List.mem_singleton] at member
        exact ⟨p, by simp, member.symm⟩

/-- The planner never tries an ineligible placement: every origin a read
opens belongs to a placement of the surface that is a member of the route's
policy for this request and eligible for it. -/
theorem opened_eligible {policy : Policy} {request : Request} {placements : List Placement}
    {outcome : Nat → Option Http.OriginFailure} {id : Nat}
    (member : id ∈ opened policy request placements outcome) :
    id ∈ order policy request ∧ ∃ p ∈ placements, p.id = id ∧ eligible p request = true := by
  simp only [opened] at member
  split at member
  · simp at member
  · obtain ⟨p, planned, same⟩ := tried_planned member
    have facts := plan_spec planned
    exact ⟨by rw [← same]; exact facts.2.1, p, facts.1, same, facts.2.2⟩

/-- An object that is not in the surface opens no origin. -/
theorem unknown_opens_nothing (policy : Policy) {request : Request}
    (placements : List Placement) (outcome : Nat → Option Http.OriginFailure)
    (unknown : request.known = false) : opened policy request placements outcome = [] := by
  simp [opened, unknown]

/-- A run reports exhaustion only after every planned placement was opened
and failed retryably. -/
theorem exhausted_tried_all {outcome : Nat → Option Http.OriginFailure}
    {planned : List Placement} (exhausted : run outcome planned = .failure .exhausted) :
    tried outcome planned = planned.map (·.id) ∧
      ∀ p ∈ planned, ∃ failure, outcome p.id = some failure ∧
        Http.classifyOriginFailure failure = .retryAnotherPlacement := by
  induction planned with
  | nil => simp [tried]
  | cons p rest ih =>
    simp only [run] at exhausted
    split at exhausted
    · simp at exhausted
    · rename_i failure failed
      split at exhausted
      · rename_i retryable
        obtain ⟨all, each⟩ := ih exhausted
        refine ⟨by simp [tried, failed, retryable, all], ?_⟩
        intro q member
        rcases List.mem_cons.mp member with isHead | later
        · rw [isHead]; exact ⟨failure, failed, retryable⟩
        · exact each q later
      · simp at exhausted
      · simp at exhausted

/-- With unique ids, a placement of the surface is the one found by its id.
-/
theorem find_of_unique {placements : List Placement}
    (unique : placements.Pairwise (fun a b => a.id ≠ b.id)) {p : Placement}
    (member : p ∈ placements) : find placements p.id = some p := by
  induction placements with
  | nil => simp at member
  | cons head rest ih =>
    rw [List.pairwise_cons] at unique
    rcases List.mem_cons.mp member with isHead | later
    · rw [isHead]; simp [find]
    · have differs : head.id ≠ p.id := unique.1 p later
      have found := ih unique.2 later
      simp only [find] at found ⊢
      simp [differs, found]

/-- With unique ids, every eligible member of the policy is planned. -/
theorem plan_complete {policy : Policy} {request : Request} {placements : List Placement}
    (unique : placements.Pairwise (fun a b => a.id ≠ b.id)) {p : Placement}
    (member : p ∈ placements) (listed : p.id ∈ order policy request)
    (holds : eligible p request = true) : p ∈ plan policy request placements := by
  simp only [plan, List.mem_filter, List.mem_filterMap]
  exact ⟨⟨p.id, listed, find_of_unique unique member⟩, holds⟩

/-- With unique ids, a read never ends in exhaustion while an eligible
member of the policy is untried, and it never answers `404` for an object
of the surface at all: if the answer is exhaustion, every eligible member
was opened. -/
theorem no_failure_while_untried {policy : Policy} {request : Request}
    {placements : List Placement} {outcome : Nat → Option Http.OriginFailure}
    (unique : placements.Pairwise (fun a b => a.id ≠ b.id))
    (ended : answer policy request placements outcome = .failure .exhausted) {p : Placement}
    (member : p ∈ placements) (listed : p.id ∈ order policy request)
    (holds : eligible p request = true) : p.id ∈ opened policy request placements outcome := by
  have planned := plan_complete unique member listed holds
  simp only [answer] at ended
  split at ended
  · simp at ended
  · rename_i isKnown
    split at ended
    · simp at ended
    · rename_i shape _
      have all := (exhausted_tried_all ended).1
      simp only [opened, isKnown, Bool.false_eq_true, ↓reduceIte]
      rw [all]
      exact List.mem_map.mpr ⟨p, planned, rfl⟩

/-- A placement is opened only after every planned placement before it
failed retryably. In a hash policy the complete fallbacks follow the
replica group, so a fallback is consulted only after each eligible replica
failed retryably or when none is eligible. -/
theorem later_only_after_retry {outcome : Nat → Option Http.OriginFailure}
    {before after : List Placement} {p : Placement}
    (nodup : p.id ∉ before.map (·.id))
    (reached : p.id ∈ tried outcome (before ++ p :: after)) :
    ∀ earlier ∈ before, ∃ failure, outcome earlier.id = some failure ∧
      Http.classifyOriginFailure failure = .retryAnotherPlacement := by
  induction before with
  | nil => simp
  | cons head rest ih =>
    simp only [List.map_cons, List.mem_cons, not_or] at nodup
    simp only [List.cons_append, tried] at reached
    split at reached
    · simp only [List.mem_singleton] at reached
      exact absurd reached nodup.1
    · rename_i failure failed
      split at reached
      · rename_i retryable
        rcases List.mem_cons.mp reached with isHead | later
        · exact absurd isHead nodup.1
        · intro earlier member
          rcases List.mem_cons.mp member with first | inside
          · rw [first]; exact ⟨failure, failed, retryable⟩
          · exact ih nodup.2 later earlier inside
      · simp only [List.mem_singleton] at reached
        exact absurd reached nodup.1

/-! ## Untracked paths -/

/-- What a placement's origin says about an untracked path. -/
inductive Probe where
  /-- The object is there and its response opened. -/
  | found
  /-- The origin answered that the object is missing. -/
  | missing
  /-- The origin failed. -/
  | failed (failure : Http.OriginFailure)
  deriving DecidableEq, Repr

/-- The policy members that may be probed: every eligibility condition
other than the presence record, which an untracked path does not have. -/
def probeCandidates (policy : Policy) (request : Request) (placements : List Placement) :
    List Placement :=
  ((order policy request).filterMap (find placements)).filter
    (fun p => usable p && inRange p request && carriesHead p request)

/-- Probes candidates in order. `sawFailure` records that an earlier
candidate failed retryably. -/
def probeRun (probe : Nat → Probe) : List Placement → Bool → Answer
  | [], sawFailure => if sawFailure then .failure .exhausted else .notFound
  | p :: rest, sawFailure =>
    match probe p.id with
    | .found => .serve p.id
    | .missing => probeRun probe rest sawFailure
    | .failed failure =>
      match Http.classifyOriginFailure failure with
      | .retryAnotherPlacement => probeRun probe rest true
      | .sanitizedBadGateway => .failure .originRefused
      | .abortStartedResponse => .aborted p.id

/-- Answers a read of an untracked path. -/
def probe (policy : Policy) (request : Request) (placements : List Placement)
    (origin : Nat → Probe) : Answer :=
  match probeCandidates policy request placements with
  | [] => .failure .noEligiblePlacement
  | candidates => probeRun origin candidates false

/-- A candidate is a placement of the surface, a member of the policy, and
satisfies every eligibility condition other than presence. -/
theorem probeCandidates_spec {policy : Policy} {request : Request}
    {placements : List Placement} {p : Placement}
    (member : p ∈ probeCandidates policy request placements) :
    p ∈ placements ∧ p.id ∈ order policy request ∧ usable p = true ∧ inRange p request = true ∧
      carriesHead p request = true := by
  simp only [probeCandidates, List.mem_filter, List.mem_filterMap, Bool.and_eq_true] at member
  obtain ⟨⟨id, listed, found⟩, holds⟩ := member
  have facts := find_spec found
  exact ⟨facts.1, by rw [facts.2]; exact listed, holds.1.1, holds.1.2, holds.2⟩

/-- A probe run answers `404` only if no earlier candidate failed and every
remaining candidate reported the object missing. -/
theorem probeRun_not_found {origin : Nat → Probe} {candidates : List Placement}
    {sawFailure : Bool} (absent : probeRun origin candidates sawFailure = .notFound) :
    sawFailure = false ∧ ∀ p ∈ candidates, origin p.id = .missing := by
  induction candidates generalizing sawFailure with
  | nil =>
    simp only [probeRun] at absent
    split at absent
    · simp at absent
    · rename_i clean
      exact ⟨by simpa using clean, by simp⟩
  | cons p rest ih =>
    simp only [probeRun] at absent
    split at absent
    · simp at absent
    · rename_i missed
      obtain ⟨clean, each⟩ := ih absent
      refine ⟨clean, ?_⟩
      intro q member
      rcases List.mem_cons.mp member with isHead | later
      · rw [isHead]; exact missed
      · exact each q later
    · split at absent
      · have impossible := (ih absent).1
        simp at impossible
      · simp at absent
      · simp at absent

/-- An untracked read answers `404` only after every candidate was opened
and reported the object missing: absence is never concluded while a
candidate is untried. -/
theorem probe_not_found_all_missing {policy : Policy} {request : Request}
    {placements : List Placement} {origin : Nat → Probe}
    (absent : probe policy request placements origin = .notFound) :
    ∀ p ∈ probeCandidates policy request placements, origin p.id = .missing := by
  simp only [probe] at absent
  split at absent
  · simp at absent
  · exact (probeRun_not_found absent).2

/-- If any candidate failed, the answer is not `404`: an outage is never
reported as absence. -/
theorem probe_failure_not_absence {policy : Policy} {request : Request}
    {placements : List Placement} {origin : Nat → Probe} {p : Placement}
    {failure : Http.OriginFailure} (member : p ∈ probeCandidates policy request placements)
    (failed : origin p.id = .failed failure) :
    probe policy request placements origin ≠ .notFound := by
  intro absent
  have missed := probe_not_found_all_missing absent p member
  rw [failed] at missed
  simp at missed

/-- A probe run serves only from a candidate that reported the object
there. -/
theorem probeRun_served {origin : Nat → Probe} {candidates : List Placement} {sawFailure : Bool}
    {id : Nat} (served : probeRun origin candidates sawFailure = .serve id) :
    (∃ p ∈ candidates, p.id = id) ∧ origin id = .found := by
  induction candidates generalizing sawFailure with
  | nil => simp only [probeRun] at served; split at served <;> simp at served
  | cons p rest ih =>
    simp only [probeRun] at served
    split at served
    · rename_i found
      simp only [Answer.serve.injEq] at served
      exact ⟨⟨p, by simp, served⟩, by rw [← served]; exact found⟩
    · obtain ⟨⟨q, member, same⟩, found⟩ := ih served
      exact ⟨⟨q, List.mem_cons_of_mem _ member, same⟩, found⟩
    · split at served
      · obtain ⟨⟨q, member, same⟩, found⟩ := ih served
        exact ⟨⟨q, List.mem_cons_of_mem _ member, same⟩, found⟩
      · simp at served
      · simp at served

/-- An untracked read is served only from a candidate: a usable member of
the policy, in range, carrying the request's publication head. -/
theorem probe_served_candidate {policy : Policy} {request : Request}
    {placements : List Placement} {origin : Nat → Probe} {id : Nat}
    (served : probe policy request placements origin = .serve id) :
    origin id = .found ∧ ∃ p ∈ probeCandidates policy request placements, p.id = id := by
  simp only [probe] at served
  split at served
  · simp at served
  · have facts := probeRun_served served
    exact ⟨facts.2, facts.1⟩

/-! ## Today's order -/

/-- A placement with the two columns today's read path sorts by before the
id. -/
structure Ranked where
  /-- The placement. -/
  placement : Placement
  /-- The operator-assigned read order. -/
  readOrder : Nat
  /-- The placement's name, as bytes. -/
  name : List Nat
  deriving DecidableEq, Repr

/-- Today's sort key: read order, then name bytes, then id. -/
def cmpRanked (a b : Ranked) : Ordering :=
  (Hub.Retention.cmpNat a.readOrder b.readOrder).then
    ((Hub.Retention.cmpList Hub.Retention.cmpNat a.name b.name).then
      (Hub.Retention.cmpNat a.placement.id b.placement.id))

/-- Today's order, as data: every placement of the surface, sorted. -/
def todayOrder (ranked : List Ranked) : List Placement :=
  (Hub.Retention.sort cmpRanked ranked).map (·.placement)

/-- Today's plan: the complete, eligible placements in today's order. The
route's policy is not an input. -/
def todayPlan (request : Request) (ranked : List Ranked) : List Placement :=
  (todayOrder ranked).filter (fun p => p.kind == .complete && eligible p request)

/-- Every placement of today's plan is a placement of the surface, complete,
and eligible: today's order also never tries an ineligible placement. -/
theorem today_eligible {request : Request} {ranked : List Ranked} {p : Placement}
    (member : p ∈ todayPlan request ranked) :
    p ∈ ranked.map (·.placement) ∧ p.kind = .complete ∧ eligible p request = true := by
  simp only [todayPlan, todayOrder, List.mem_filter, List.mem_map, Bool.and_eq_true,
    beq_iff_eq] at member
  obtain ⟨⟨row, sorted, same⟩, complete, holds⟩ := member
  exact ⟨List.mem_map.mpr ⟨row, (Hub.Retention.mem_sort row ranked).mp sorted, same⟩,
    complete, holds⟩

/-- Looking up the ids of placements that are found by their ids returns the
placements. -/
theorem filterMap_find_ids {placements : List Placement} :
    ∀ {listed : List Placement}, (∀ p ∈ listed, find placements p.id = some p) →
      (listed.map (·.id)).filterMap (find placements) = listed
  | [], _ => rfl
  | p :: rest, found => by
    simp only [List.map_cons, List.filterMap_cons, found p (by simp)]
    rw [filterMap_find_ids (fun q member => found q (List.mem_cons_of_mem _ member))]

/-- Today's plan is the specified plan of one policy: `ordered_failover`
over every placement in today's order, with shards removed. -/
theorem today_is_ordered_failover (request : Request) {ranked : List Ranked}
    (unique : (ranked.map (·.placement)).Pairwise (fun a b => a.id ≠ b.id)) :
    todayPlan request ranked
      = (plan (.orderedFailover ((todayOrder ranked).map (·.id))) request
          (ranked.map (·.placement))).filter (·.kind == .complete) := by
  have found : ∀ p ∈ todayOrder ranked, find (ranked.map (·.placement)) p.id = some p := by
    intro p member
    simp only [todayOrder, List.mem_map] at member
    obtain ⟨row, sorted, same⟩ := member
    exact find_of_unique unique
      (List.mem_map.mpr ⟨row, (Hub.Retention.mem_sort row ranked).mp sorted, same⟩)
  simp only [todayPlan, plan, order, filterMap_find_ids found, List.filter_filter]

/-- On a surface without shards today's plan is exactly the specified plan
of that `ordered_failover` policy. -/
theorem today_agrees_without_shards (request : Request) {ranked : List Ranked}
    (unique : (ranked.map (·.placement)).Pairwise (fun a b => a.id ≠ b.id))
    (noShards : ∀ row ∈ ranked, row.placement.kind ≠ .shard) :
    todayPlan request ranked
      = plan (.orderedFailover ((todayOrder ranked).map (·.id))) request
          (ranked.map (·.placement)) := by
  rw [today_is_ordered_failover request unique]
  apply List.filter_eq_self.mpr
  intro p member
  have facts := plan_spec member
  obtain ⟨row, inside, same⟩ := List.mem_map.mp facts.1
  have notShard : p.kind ≠ .shard := by rw [← same]; exact noShards row inside
  have notArchive := (eligible_spec facts.2.2).2.2.2.1
  cases kind : p.kind with
  | complete => rfl
  | shard => exact absurd kind notShard
  | archive => exact absurd kind notArchive

/-! ## Examples -/

/-- A complete, ready placement with the given presence. -/
def sample (id : Nat) (presence : Presence) : Placement :=
  ⟨id, .complete, true, .ready, .complete, none, presence, none⟩

/-- A request for a known immutable object. -/
def sampleRequest : Request :=
  ⟨true, none, none, .remote⟩

/-- Tracked and untracked answers. A tracked object whose first copy times
out is served from the second. A tracked object whose copies all report a
presence mismatch is a failure, not `404`. An untracked path that every
candidate reports missing is `404`; one that the first candidate cannot
answer and the second reports missing is a failure; one the second
candidate holds is served from it. -/
theorem failover_examples :
    answer (.orderedFailover [1, 2]) sampleRequest [sample 1 .present, sample 2 .present]
        (fun id => if id = 1 then some .timeoutBeforeHeaders else none) = .serve 2 ∧
      opened (.orderedFailover [1, 2]) sampleRequest [sample 1 .present, sample 2 .present]
        (fun id => if id = 1 then some .timeoutBeforeHeaders else none) = [1, 2] ∧
      answer (.orderedFailover [1, 2]) sampleRequest [sample 1 .present, sample 2 .present]
        (fun _ => some .exactPresenceMismatch) = .failure .exhausted ∧
      opened (.orderedFailover [1, 2]) sampleRequest [sample 1 .present, sample 2 .unknown]
        (fun _ => none) = [1] ∧
      probe (.orderedFailover [1, 2]) sampleRequest [sample 1 .unknown, sample 2 .unknown]
        (fun _ => .missing) = .notFound ∧
      probe (.orderedFailover [1, 2]) sampleRequest [sample 1 .unknown, sample 2 .unknown]
        (fun id => if id = 1 then .failed (.status 503) else .missing) = .failure .exhausted ∧
      probe (.orderedFailover [1, 2]) sampleRequest [sample 1 .unknown, sample 2 .unknown]
        (fun id => if id = 1 then .missing else .found) = .serve 2 := by
  decide

/-- Two complete placements, the second ranked first by read order. -/
def rankedPair : List Ranked :=
  [⟨sample 1 .present, 20, [97]⟩, ⟨sample 2 .present, 10, [98]⟩]

/-- A route pinned to placement 1 is specified to read only placement 1;
today's plan reads placement 2 first. -/
theorem today_ignores_pin :
    (plan (.pinned 1) sampleRequest (rankedPair.map (·.placement))).map (·.id) = [1] ∧
      (todayPlan sampleRequest rankedPair).map (·.id) = [2, 1] := by
  decide

/-- A remote request to a `local_then_remote` policy whose only remote
member is placement 1 is specified to reach placement 1 alone; today's plan
also reaches the local-only placement 2. -/
theorem today_ignores_access_class :
    (plan (.localThenRemote [⟨2, .nearby⟩, ⟨1, .remote⟩] false) sampleRequest
        (rankedPair.map (·.placement))).map (·.id) = [1] ∧
      (todayPlan sampleRequest rankedPair).map (·.id) = [2, 1] := by
  decide

/-- An immutable object held only by the shard of its bucket is specified
to be read from that shard under a hash policy; today's plan has no
candidate at all. -/
theorem today_never_reads_shards :
    (plan (.hashPartition [⟨⟨0, 65536⟩, [5]⟩] []) ⟨true, some 7, none, .remote⟩
        [⟨5, .shard, true, .ready, .complete, some ⟨0, 65536⟩, .present, none⟩]).map (·.id) = [5] ∧
      todayPlan ⟨true, some 7, none, .remote⟩
        [⟨⟨5, .shard, true, .ready, .complete, some ⟨0, 65536⟩, .present, none⟩, 0, []⟩] = [] := by
  decide

namespace Weak

/-- A probe that concludes absence from the first miss. -/
def firstMiss (origin : Nat → Probe) : List Placement → Answer
  | [] => .notFound
  | p :: _ =>
    match origin p.id with
    | .found => .serve p.id
    | _ => .notFound

/-- Stopping at the first miss answers `404` for an object the second
placement holds; the specified probe serves it. -/
theorem first_miss_is_absence :
    firstMiss (fun id => if id = 1 then .missing else .found)
        [sample 1 .unknown, sample 2 .unknown] = .notFound ∧
      probe (.orderedFailover [1, 2]) sampleRequest [sample 1 .unknown, sample 2 .unknown]
        (fun id => if id = 1 then .missing else .found) = .serve 2 := by
  decide

end Weak

end Hub.Delivery.Placement
