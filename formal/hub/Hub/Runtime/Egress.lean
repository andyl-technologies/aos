import Hub.Iam.Artifacts
import Hub.Sql.Guard

/-!
# The egress gateway nonce

Outbound requests that must leave from a hardened network position (webhook
deliveries, mirror fetches, provider probes) go through an egress gateway.
The Hub signs each request with a timestamp and a nonce; the gateway
verifies the signature, admits the nonce, and only then calls the upstream.
The gateway may be replicated, so admission must hold across replicas and
across restarts.

## The protocol

1. **Verify.** The signature covers the timestamp, the nonce, the target,
   the method, and the body hash. The request expires `window` seconds after
   its timestamp.
2. **Admit.** One statement inserts the nonce and its expiry into a
   strongly consistent table shared by every gateway replica, and must add
   one row. A replica admits only a request that is unexpired by its own
   clock and whose expiry is not further ahead than the window plus the
   skew bound.
3. **Send.** Only after the insert committed does the replica call the
   upstream. A replica that dies between the insert and the call sends
   nothing; the nonce stays consumed and the caller retries under a new
   nonce. The effect is at most once, by design not exactly once.
4. **Forget.** A row is deleted only once it is expired by more than the
   skew bound on the deleting replica's clock.

The table, the admission rule, and the forgetting rule are `Hub.Iam.Nonce`;
this module adds the upstream call and proves the property the gateway
exists for.

## Why the forgetting rule matters here

A gateway that deletes every row whose expiry is not after *its own* clock
before each insert lets a replica with a slower clock admit the same
request again: `Hub.Iam.Nonce.eager_prune_admits_replay` is that run, and
`Hub.Runtime.Counterexample.eager_gateway_sends_twice` carries it through
to two upstream calls. A file-backed table private to one replica is a
process-local mechanism and is admissible only for a single gateway
(`Hub.Runtime.Topology`). `Hub.Runtime.EgressRules` makes the margin a
switch, so that the specified and the eager gateway can be replayed side by
side.

## What backs each guard

* *Admit*: the nonce's absence is backed by the table's primary key
  (`guards`). The time comparisons use the admitting replica's reading.
* *Send*: no database guard. It follows a committed admit in the same
  process and is lost with the process.

## Assumptions

* Bounded skew between gateway replicas (`Timing.skew`), needed only for
  forgetting rows.
* Unforgeable signatures: only the Hub can produce a request for a nonce.

## Theorems

* `Timing.standard_valid`: the deployed constants satisfy the inequality.
* `check_iff`, `run_reaches`: the executable check accepts exactly the
  allowed steps, and a replay takes only steps of the protocol.
* `nonce_run`: the gateway's table is a run of `Hub.Iam.Nonce`.
* `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `upstream_once`: no request reaches the upstream twice, across replicas,
  restarts, and pruning.
* `sent_was_admitted`: every upstream call followed a committed admission.
* `readmission_refused`: a request that was admitted is never admitted
  again, whether or not its row was pruned.
* `crash_sends_nothing`: a crash sends nothing and frees no nonce.
* `rows_can_be_forgotten`: the table can always be emptied.
-/

namespace Hub.Runtime.Egress

open Hub.Iam

/-! ## Timing -/

/-- The gateway's time constants, in seconds. -/
structure Timing where
  /-- How long a signed request is valid after its timestamp. -/
  window : Nat
  /-- The assumed bound on clock disagreement between gateway replicas and
  the Hub. -/
  skew : Nat
  deriving DecidableEq, Repr

/-- The inequality the protocol rests on. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- A request outlives the skew, so a replica whose clock is ahead still
  admits a fresh request. -/
  usable : tm.skew < tm.window

/-- The deployed constants: a 60 second window and 5 seconds of skew. -/
def Timing.standard : Timing := { window := 60, skew := 5 }

/-- The deployed constants satisfy the inequality. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide⟩

/-- The nonce table's constants. Only these two fields are read by
`Hub.Iam.Nonce`. -/
def Timing.nonce (tm : Timing) : Hub.Iam.Timing :=
  { Hub.Iam.Timing.standard with skew := tm.skew, nonceWindow := tm.window + tm.skew }

/-! ## State and steps -/

/-- The gateway. A request is identified by its nonce and its expiry, both
under the signature. -/
structure State where
  /-- The shared nonce table. Durable. -/
  nonces : Nonce.State
  /-- Requests admitted by a live replica and not yet sent. Volatile. -/
  ready : List (Nat × Nat)
  /-- Every request that reached the upstream, newest first. Bookkeeping. -/
  sent : List (Nat × Nat)

/-- The gateway before any request. -/
def State.initial : State := ⟨Nonce.State.initial, [], []⟩

/-- One step. -/
inductive Event where
  /-- A replica admits a verified request, by its own clock. -/
  | admit (nonce expires clock : Nat)
  /-- The admitting replica calls the upstream. -/
  | send (nonce expires : Nat)
  /-- Replicas die or restart: what was admitted and not sent is dropped. -/
  | crash
  /-- A replica deletes rows expired by more than the skew bound. -/
  | prune (clock : Nat)
  /-- Time passes. -/
  | tick (elapsed : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (tm : Timing) (s : State) : Event → Prop
  | .admit nonce expires clock => Nonce.Allowed tm.nonce s.nonces (.accept nonce expires clock)
  | .send nonce expires => (nonce, expires) ∈ s.ready
  | .crash => True
  | .prune clock => Nonce.Allowed tm.nonce s.nonces (.prune clock)
  | .tick _ => True

/-- Whether a step is allowed is decidable. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .admit nonce expires clock =>
    { s with
      nonces := Nonce.apply tm.nonce s.nonces (.accept nonce expires clock)
      ready := (nonce, expires) :: s.ready }
  | .send nonce expires =>
    { s with
      ready := s.ready.filter (· ≠ (nonce, expires))
      sent := (nonce, expires) :: s.sent }
  | .crash => { s with ready := [] }
  | .prune clock => { s with nonces := Nonce.apply tm.nonce s.nonces (.prune clock) }
  | .tick elapsed => { s with nonces := Nonce.apply tm.nonce s.nonces (.tick elapsed) }

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-- The guards of the admitting transaction. -/
def guards : List Hub.Sql.GuardDecl :=
  [{ transition := "admit", guard := "the nonce was not admitted before",
     backing := .uniqueKey, row := "egress_request_nonces.nonce" }]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Admit: the nonce table refused, for its own reason. -/
  | nonce (why : Nonce.Refusal)
  /-- Send: the request was not admitted by a live replica. -/
  | notAdmitted
  deriving DecidableEq, Repr

/-- The reason a refused step is refused. -/
def reason (tm : Timing) (s : State) : Event → Refusal
  | .admit nonce expires clock => .nonce (Nonce.reason tm.nonce s.nonces (.accept nonce expires clock))
  | .prune clock => .nonce (Nonce.reason tm.nonce s.nonces (.prune clock))
  | _ => .notAdmitted

/-- Decides a step, naming a reason when it refuses. -/
def check (tm : Timing) (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed tm s e then .ok () else .error (reason tm s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {tm : Timing} {s : State} {e : Event} :
    check tm s e = .ok () ↔ Allowed tm s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run (tm : Timing) (s : State) (events : List Event) : List (Option Refusal) × State :=
  Hub.Iam.replay (check tm) (apply tm) s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (tm : Timing) (s : State) (events : List Event) :
    Star (Step tm) s (run tm s events).2 :=
  Hub.Iam.replay_reaches (fun _ _ => check_iff.mp) s events

/-! ## The invariant -/

variable {tm : Timing}

/-- Every step of the gateway is a step of the nonce table, or leaves it
alone. -/
theorem nonce_step {s t : State} (step : Step tm s t) :
    Star (Nonce.Step tm.nonce) s.nonces t.nonces := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | admit nonce expires clock => exact .single ⟨.accept nonce expires clock, allowed, rfl⟩
  | send nonce expires => exact .refl _
  | crash => exact .refl _
  | prune clock => exact .single ⟨.prune clock, allowed, rfl⟩
  | tick elapsed => exact .single ⟨.tick elapsed, trivial, rfl⟩

/-- The gateway's table is a run of `Hub.Iam.Nonce`. -/
theorem nonce_run {s t : State} (run : Star (Step tm) s t) :
    Star (Nonce.Step tm.nonce) s.nonces t.nonces := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact ih.trans (nonce_step step)

/-- What holds in every reachable state. -/
structure Inv (tm : Timing) (s : State) : Prop where
  /-- The nonce table satisfies its own invariant. -/
  nonces : Nonce.Inv tm.nonce s.nonces
  /-- No request reached the upstream twice. -/
  once : s.sent.Nodup
  /-- A request that was sent is no longer waiting to be sent. -/
  apart : ∀ r ∈ s.sent, r ∉ s.ready
  /-- No request waits to be sent twice. -/
  readyOnce : s.ready.Nodup
  /-- Every request waiting to be sent was admitted. -/
  readyAdmitted : ∀ r ∈ s.ready, r ∈ s.nonces.accepted
  /-- Every request sent was admitted. -/
  sentAdmitted : ∀ r ∈ s.sent, r ∈ s.nonces.accepted

/-- The gateway before any request satisfies the invariant. -/
theorem Inv.initial : Inv tm State.initial :=
  ⟨Nonce.Inv.initial, List.nodup_nil, by simp [State.initial], List.nodup_nil,
    by simp [State.initial], by simp [State.initial]⟩

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State} (inv : Inv tm s) (step : Step tm s t) : Inv tm t := by
  have table := inv.nonces.reach (nonce_step step)
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | admit nonce expires clock =>
    have fresh : (nonce, expires) ∉ s.nonces.accepted := fun was =>
      Nonce.replay_refused inv.nonces was clock allowed
    refine ⟨table, inv.once, fun r was waiting => ?_,
      List.nodup_cons.mpr ⟨fun waiting => fresh (inv.readyAdmitted _ waiting), inv.readyOnce⟩,
      fun r waiting => ?_, fun r was => List.mem_cons_of_mem _ (inv.sentAdmitted r was)⟩
    · rcases List.mem_cons.mp waiting with rfl | earlier
      · exact fresh (inv.sentAdmitted _ was)
      · exact inv.apart r was earlier
    · rcases List.mem_cons.mp waiting with rfl | earlier
      · exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (inv.readyAdmitted r earlier)
  | send nonce expires =>
    have waiting : (nonce, expires) ∈ s.ready := allowed
    refine ⟨table, List.nodup_cons.mpr ⟨fun was => inv.apart _ was waiting, inv.once⟩,
      fun r was still => ?_, inv.readyOnce.filter _,
      fun r still => inv.readyAdmitted r (List.mem_filter.mp still).1, fun r was => ?_⟩
    · have kept := List.mem_filter.mp still
      rcases List.mem_cons.mp was with rfl | earlier
      · simp at kept
      · exact inv.apart r earlier kept.1
    · rcases List.mem_cons.mp was with rfl | earlier
      · exact inv.readyAdmitted _ waiting
      · exact inv.sentAdmitted r earlier
  | crash =>
    exact ⟨table, inv.once, fun _ _ => List.not_mem_nil, List.nodup_nil,
      fun _ waiting => absurd waiting List.not_mem_nil, inv.sentAdmitted⟩
  | prune clock =>
    exact ⟨table, inv.once, inv.apart, inv.readyOnce,
      fun r waiting => by simpa [apply, Nonce.apply] using inv.readyAdmitted r waiting,
      fun r was => by simpa [apply, Nonce.apply] using inv.sentAdmitted r was⟩
  | tick elapsed =>
    exact ⟨table, inv.once, inv.apart, inv.readyOnce,
      fun r waiting => by simpa [apply, Nonce.apply] using inv.readyAdmitted r waiting,
      fun r was => by simpa [apply, Nonce.apply] using inv.sentAdmitted r was⟩

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {s : State} (run : Star (Step tm) State.initial s) : Inv tm s :=
  Star.invariant (inv := Inv tm) (fun _ _ inv step => Inv.step inv step) run Inv.initial

/-! ## Safety -/

/-- No request reaches the upstream twice: for each nonce there is at most
one upstream effect, across gateway replicas, restarts, and pruning,
provided replica clocks stay within the skew bound. -/
theorem upstream_once {s : State} (run : Star (Step tm) State.initial s) : s.sent.Nodup :=
  (Inv.reach run).once

/-- Every upstream call followed a committed admission of its nonce. -/
theorem sent_was_admitted {s : State} (run : Star (Step tm) State.initial s) {r : Nat × Nat}
    (was : r ∈ s.sent) : r ∈ s.nonces.accepted :=
  (Inv.reach run).sentAdmitted r was

/-- A request that was admitted is never admitted again, on any replica and
at any reading. Reclaiming expired rows does not reopen it: a row is deleted
only once every replica within the skew bound already refuses the request
as expired. -/
theorem readmission_refused {s : State} (run : Star (Step tm) State.initial s)
    {nonce expires : Nat} (was : (nonce, expires) ∈ s.nonces.accepted) (clock : Nat) :
    ¬ Allowed tm s (.admit nonce expires clock) :=
  Nonce.replay_refused (Inv.reach run).nonces was clock

/-- A crash sends nothing and frees no nonce: what was admitted stays
admitted. -/
theorem crash_sends_nothing (s : State) :
    (apply tm s .crash).sent = s.sent ∧ (apply tm s .crash).nonces = s.nonces :=
  ⟨rfl, rfl⟩

/-- The table does not grow without bound: from any reachable state, time
passing and one prune empty it. -/
theorem rows_can_be_forgotten {s : State} (run : Star (Step tm) State.initial s) :
    CanReach (Step tm) (fun t => t.nonces.rows = []) s := by
  have inv := (Inv.reach run).nonces
  let wait := 2 * tm.nonce.skew + tm.nonce.nonceWindow + 1
  refine .after ⟨.tick wait, trivial, rfl⟩
    (.after ⟨.prune (s.nonces.now + wait), ⟨Nat.le_refl _, Nat.le_add_right _ _⟩, rfl⟩ (.now ?_))
  simp only [apply, Nonce.apply, List.filter_eq_nil_iff, Nonce.forgettable,
    Bool.not_eq_true', decide_eq_false_iff_not, Decidable.not_not]
  intro row mem
  have := inv.bounded row mem
  omega

end Hub.Runtime.Egress
