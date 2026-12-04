import Hub.Clock
import Hub.Iam.Artifacts
import Hub.Sql.Guard

/-!
# The hybrid ingress envelope

In hybrid mode the Worker is the first hop for every public request, and the
native Hub is the origin behind it. The origin must know, for each request
it executes, the public authority the client addressed and the client's
address, and it must know that the request really passed through the Worker.
The Worker says so with a signed, short-lived **envelope**; the origin
validates it before any host-bound logic (routing, cookies, CSRF, redirects,
absolute URLs) runs.

## The protocol

**At the edge** (`forward`). The Worker discards every forwarding and
transport-evidence header the client supplied, including any envelope the
client attached. It then signs an envelope naming its own deployment, the
public authority, the method, the path and query, the hash of the request
body, the client address the platform verified, a fresh request identifier,
the time of issue, and an expiry `lifetime` seconds later.

**At the origin** (`Valid`, `Allowed`). The origin accepts a request only if
it carries an envelope such that

* the signature verifies under a trusted edge key (`signer ∈ trusted`; a
  rotation keeps the old and the new key trusted together);
* the envelope names the edge deployment this origin is paired with;
* the method, the path and query, and the body hash it names are those of
  the request actually received;
* by the origin's own clock it has not expired, it was not issued more than
  `skew` seconds in the future, and it does not live longer than `lifetime`.

The origin then takes the public authority and the client address **from the
envelope** (`context`). Nothing the client sent and nothing about the
upstream connection is used for either.

**Single acceptance of mutations.** A request whose method is not safe is
accepted once. The origin inserts the envelope's request identifier and
expiry into a nonce table in the same transaction that admits the request,
and refuses an identifier that is already there. The table and its pruning
rule are `Hub.Iam.Nonce`, with a window of `lifetime + skew`: a row is
forgotten only once it has expired by more than the skew bound on the
pruning replica's clock, so no replica that still considers the envelope
live can be shown it again. Safe requests (`GET`, `HEAD`, `OPTIONS`) write no
row and may be replayed until the envelope expires: they change nothing, and
a row per read would put a database write on every page view.

## What backs each guard

* The nonce's absence is backed by the primary key of the nonce table: the
  admitting statement is an insert that must add one row (`guards`).
* Everything else in `Valid` is computed from the request and the origin's
  configuration; no row is read.

## Assumptions

* **Unforgeable signatures.** An envelope's `signer` is the key that made
  its signature. A party without a trusted key cannot produce an envelope
  whose signer is trusted.
* **Fresh request identifiers.** The edge never signs two envelopes with the
  same identifier and expiry.
* **Bounded skew** between the clocks of origin replicas (`Timing.skew`),
  needed only for forgetting nonces, as in `Hub.Iam.Nonce`.

## Theorems

* `Timing.standard_valid`: the deployed constants satisfy the inequalities.
* `check_iff`: the executable check accepts exactly the allowed steps.
* `run_reaches`: a replay takes only steps of the protocol.
* `direct_refused`: a request with no envelope never passes.
* `forged_refused`: an envelope not signed by a trusted edge key never
  passes, whatever it claims.
* `bound_to_request`: an accepted request has exactly the method, path and
  query, and body its envelope names.
* `cross_use_refused`: an envelope signed for one request cannot authorize a
  request that differs in method, path and query, or body.
* `context_signed`, `claims_ignored`: the authority and client address the
  origin uses are the signed ones; client-supplied headers change nothing.
* `accepted_window`: an accepted envelope was issued no more than `skew`
  seconds ahead of the origin's clock and less than `lifetime` seconds
  behind it.
* `expired_everywhere_refused`: an envelope expired by the skew bound on one
  clock is refused by every replica whose clock agrees with it.
* `forward_strips`: what the edge forwards does not depend on any header the
  client supplied.
* `forward_accepted`: the origin accepts what its edge forwards, at any
  reading in the envelope's window.
* `nonce_run`, `Inv.reach`: the nonce table of the ingress is a run of
  `Hub.Iam.Nonce`.
* `mutation_once`: no mutating envelope is accepted twice.
* `replayed_mutation_refused`: an accepted mutating envelope is refused
  whenever it is presented again, on any replica, before or after pruning.
* `safe_replay_tolerated`: whether a safe request passes does not depend on
  what was accepted before.
* `nonces_can_be_forgotten`: the nonce table can always be emptied.
-/

namespace Hub.Runtime.Ingress

open Hub.Clock

/-! ## Timing -/

/-- The envelope's time constants, in seconds. -/
structure Timing where
  /-- How long an envelope is valid after issue. -/
  lifetime : Nat
  /-- The assumed bound on clock disagreement between the edge and an origin
  replica, and between origin replicas. -/
  skew : Nat
  deriving DecidableEq, Repr

/-- The inequalities the protocol rests on. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- An envelope outlives the skew, so an origin whose clock is ahead of
  the edge's still accepts a fresh envelope. -/
  usable : tm.skew < tm.lifetime

/-- The deployed constants: a 30 second envelope and 5 seconds of skew. -/
def Timing.standard : Timing := { lifetime := 30, skew := 5 }

/-- The deployed constants satisfy the inequality. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide⟩

/-- The nonce table's constants: the skew bound, and a window of the
envelope lifetime plus the skew. Only these two fields of the identity
timing are read by `Hub.Iam.Nonce`. -/
def Timing.nonce (tm : Timing) : Hub.Iam.Timing :=
  { Hub.Iam.Timing.standard with skew := tm.skew, nonceWindow := tm.lifetime + tm.skew }

/-! ## Requests and envelopes -/

/-- An HTTP method. -/
inductive Method where
  /-- `GET`. -/
  | get
  /-- `HEAD`. -/
  | head
  /-- `OPTIONS`. -/
  | options
  /-- `POST`. -/
  | post
  /-- `PUT`. -/
  | put
  /-- `PATCH`. -/
  | patch
  /-- `DELETE`. -/
  | delete
  deriving DecidableEq, Repr

/-- Whether a method is safe: it asks for no change of state. -/
def Method.safe : Method → Bool
  | .get | .head | .options => true
  | _ => false

variable {ι : Type}

/-- What an envelope is signed for. -/
structure Target (ι : Type) where
  /-- The public authority the client addressed. -/
  authority : ι
  /-- The method. -/
  method : Method
  /-- The path and query. -/
  path : ι
  /-- The hash of the request body. -/
  body : ι
  deriving DecidableEq, Repr

/-- A signed envelope. -/
structure Envelope (ι : Type) where
  /-- The key that made the signature. -/
  signer : ι
  /-- The edge deployment that issued it. -/
  deployment : ι
  /-- The request it was signed for. -/
  target : Target ι
  /-- The client address the edge platform verified. -/
  client : ι
  /-- The edge's fresh request identifier: the nonce. -/
  requestId : Nat
  /-- The edge's clock at issue. -/
  issued : Nat
  /-- When it stops being valid. -/
  expires : Nat
  deriving DecidableEq, Repr

/-- A request as the origin receives it. -/
structure Arrival (ι : Type) where
  /-- The method received. -/
  method : Method
  /-- The path and query received. -/
  path : ι
  /-- The hash of the body received. -/
  body : ι
  /-- The envelope header, if present. -/
  envelope : Option (Envelope ι)
  /-- Forwarding and transport headers other than the envelope: `Host`,
  `Forwarded`, `X-Forwarded-*`, and the like. Never evidence. -/
  claims : List ι
  deriving DecidableEq, Repr

/-- The origin's ingress configuration. -/
structure Config (ι : Type) where
  /-- The edge keys it trusts. -/
  trusted : List ι
  /-- The edge deployment it is paired with. -/
  deployment : ι
  /-- The time constants. -/
  timing : Timing

/-- The public request context the origin's host-bound logic runs with. -/
structure Context (ι : Type) where
  /-- The public authority. -/
  authority : ι
  /-- The client address. -/
  client : ι
  /-- The request identifier, for tracing. -/
  requestId : Nat
  deriving DecidableEq, Repr

/-- The context an envelope establishes. It is read from the envelope alone. -/
def context (e : Envelope ι) : Context ι :=
  ⟨e.target.authority, e.client, e.requestId⟩

/-- Whether an envelope is valid for an arrival at an origin clock reading. -/
def Valid [DecidableEq ι] (cfg : Config ι) (clock : Nat) (a : Arrival ι) (e : Envelope ι) : Prop :=
  e.signer ∈ cfg.trusted ∧ e.deployment = cfg.deployment ∧
    e.target.method = a.method ∧ e.target.path = a.path ∧ e.target.body = a.body ∧
    clock < e.expires ∧ e.issued ≤ clock + cfg.timing.skew ∧
    e.expires ≤ e.issued + cfg.timing.lifetime

/-- Validity is decided by comparisons. -/
instance [DecidableEq ι] (cfg : Config ι) (clock : Nat) (a : Arrival ι) (e : Envelope ι) :
    Decidable (Valid cfg clock a e) := by
  unfold Valid; infer_instance

/-! ## The origin -/

/-- The origin's ingress state. -/
structure State (ι : Type) where
  /-- The nonce table. -/
  nonces : Hub.Iam.Nonce.State
  /-- Every mutating envelope accepted so far, newest first. Bookkeeping. -/
  handled : List (Envelope ι)

/-- The state with nothing accepted. -/
def State.initial : State ι := ⟨Hub.Iam.Nonce.State.initial, []⟩

/-- One step. -/
inductive Event (ι : Type) where
  /-- A replica receives a request, at its own clock reading. -/
  | arrive (clock : Nat) (arrival : Arrival ι)
  /-- A replica deletes nonces expired by more than the skew bound. -/
  | prune (clock : Nat)
  /-- Time passes. -/
  | tick (elapsed : Nat)

/-- The nonce step that admits a mutating envelope. -/
def admitNonce (clock : Nat) (e : Envelope ι) : Hub.Iam.Nonce.Event :=
  .accept e.requestId e.expires clock

/-- When an arrival with a given envelope header passes. -/
def Passes [DecidableEq ι] (cfg : Config ι) (s : State ι) (clock : Nat) (a : Arrival ι) :
    Option (Envelope ι) → Prop
  | none => False
  | some e =>
    Valid cfg clock a e ∧
      (a.method.safe = false →
        Hub.Iam.Nonce.Allowed cfg.timing.nonce s.nonces (admitNonce clock e))

/-- Whether an arrival passes is decidable. -/
instance [DecidableEq ι] (cfg : Config ι) (s : State ι) (clock : Nat) (a : Arrival ι)
    (header : Option (Envelope ι)) : Decidable (Passes cfg s clock a header) := by
  cases header <;> unfold Passes <;> infer_instance

/-- When a step may happen. The absence of the nonce is backed by the nonce
table's primary key. -/
def Allowed [DecidableEq ι] (cfg : Config ι) (s : State ι) : Event ι → Prop
  | .arrive clock a => Passes cfg s clock a a.envelope
  | .prune clock => Hub.Iam.Nonce.Allowed cfg.timing.nonce s.nonces (.prune clock)
  | .tick _ => True

/-- Whether a step is allowed is decidable. -/
instance [DecidableEq ι] (cfg : Config ι) (s : State ι) (e : Event ι) :
    Decidable (Allowed cfg s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. A safe request leaves no trace. -/
def apply (cfg : Config ι) (s : State ι) : Event ι → State ι
  | .arrive clock a =>
    match a.envelope with
    | some e =>
      if a.method.safe then s
      else
        { nonces := Hub.Iam.Nonce.apply cfg.timing.nonce s.nonces (admitNonce clock e)
          handled := e :: s.handled }
    | none => s
  | .prune clock => { s with nonces := Hub.Iam.Nonce.apply cfg.timing.nonce s.nonces (.prune clock) }
  | .tick elapsed =>
    { s with nonces := Hub.Iam.Nonce.apply cfg.timing.nonce s.nonces (.tick elapsed) }

/-- One step of the system. -/
def Step [DecidableEq ι] (cfg : Config ι) (s t : State ι) : Prop :=
  ∃ e, Allowed cfg s e ∧ t = apply cfg s e

/-- The guards of the admitting transaction. -/
def guards : List Hub.Sql.GuardDecl :=
  [{ transition := "arrive", guard := "the request identifier was not accepted before",
     backing := .uniqueKey, row := "ingress_nonces.nonce" }]

/-- Every guard is backed. -/
theorem guards_backed : Hub.Sql.allBacked guards = true := by
  decide

/-! ## Deciding steps -/

/-- Why a request is refused. -/
inductive Refusal where
  /-- No envelope: the request did not come through the edge. -/
  | missing
  /-- The signature is not by a trusted edge key. -/
  | untrusted
  /-- The envelope names another edge deployment. -/
  | wrongDeployment
  /-- The envelope was signed for a different method, path, or body. -/
  | otherRequest
  /-- The envelope has expired by this replica's clock. -/
  | expired
  /-- The envelope was issued further in the future than the skew bound. -/
  | notYetValid
  /-- The envelope lives longer than the permitted lifetime. -/
  | tooLong
  /-- The request identifier was accepted before. -/
  | replayed
  /-- The clock reading is outside the assumed skew bound: the run is
  outside what the model covers. -/
  | clockOutOfBounds
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason [DecidableEq ι] (cfg : Config ι) (s : State ι) : Event ι → Refusal
  | .arrive clock a =>
    match a.envelope with
    | none => .missing
    | some e =>
      Hub.Iam.firstFailure
        (match Hub.Iam.Nonce.reason cfg.timing.nonce s.nonces (admitNonce clock e) with
          | .clockOutOfBounds => .clockOutOfBounds
          | _ => .replayed)
        [(decide (e.signer ∈ cfg.trusted), .untrusted),
         (decide (e.deployment = cfg.deployment), .wrongDeployment),
         (decide (e.target.method = a.method ∧ e.target.path = a.path ∧ e.target.body = a.body),
           .otherRequest),
         (decide (clock < e.expires), .expired),
         (decide (e.issued ≤ clock + cfg.timing.skew), .notYetValid),
         (decide (e.expires ≤ e.issued + cfg.timing.lifetime), .tooLong)]
  | .prune _ => .clockOutOfBounds
  | .tick _ => .clockOutOfBounds

/-- Decides a step, naming a reason when it refuses. -/
def check [DecidableEq ι] (cfg : Config ι) (s : State ι) (e : Event ι) : Except Refusal Unit :=
  if Allowed cfg s e then .ok () else .error (reason cfg s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff [DecidableEq ι] {cfg : Config ι} {s : State ι} {e : Event ι} :
    check cfg s e = .ok () ↔ Allowed cfg s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run [DecidableEq ι] (cfg : Config ι) (s : State ι) (events : List (Event ι)) :
    List (Option Refusal) × State ι :=
  Hub.Iam.replay (check cfg) (apply cfg) s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches [DecidableEq ι] (cfg : Config ι) (s : State ι) (events : List (Event ι)) :
    Star (Step cfg) s (run cfg s events).2 :=
  Hub.Iam.replay_reaches (fun _ _ => check_iff.mp) s events

/-! ## What an envelope authorizes -/

section Binding

variable [DecidableEq ι] {cfg : Config ι} {s : State ι}

/-- A request with no envelope never passes: a direct request to the origin
cannot claim to have come through the edge. -/
theorem direct_refused (clock : Nat) {a : Arrival ι} (bare : a.envelope = none) :
    ¬ Allowed cfg s (.arrive clock a) := by
  simp [Allowed, bare, Passes]

/-- An envelope whose signature is not by a trusted edge key never passes,
whatever it names. -/
theorem forged_refused (clock : Nat) {a : Arrival ι} {e : Envelope ι}
    (carried : a.envelope = some e) (foreign : e.signer ∉ cfg.trusted) :
    ¬ Allowed cfg s (.arrive clock a) := by
  intro allowed
  simp only [Allowed, carried, Passes] at allowed
  exact foreign allowed.1.1

/-- An accepted request has exactly the method, path and query, and body its
envelope names, and the envelope names this origin's edge deployment. -/
theorem bound_to_request {clock : Nat} {a : Arrival ι}
    (allowed : Allowed cfg s (.arrive clock a)) :
    ∃ e, a.envelope = some e ∧ e.signer ∈ cfg.trusted ∧ e.deployment = cfg.deployment ∧
      e.target = ⟨e.target.authority, a.method, a.path, a.body⟩ := by
  cases carried : a.envelope with
  | none => exact absurd allowed (direct_refused clock carried)
  | some e =>
    simp only [Allowed, carried, Passes] at allowed
    obtain ⟨⟨signed, deployed, method, path, body, _⟩, _⟩ := allowed
    refine ⟨e, rfl, signed, deployed, ?_⟩
    rw [← method, ← path, ← body]

/-- An envelope signed for one request cannot authorize another: a request
that differs from the signed target in method, path and query, or body is
refused. -/
theorem cross_use_refused (clock : Nat) {a : Arrival ι} {e : Envelope ι}
    (carried : a.envelope = some e)
    (differs : e.target.method ≠ a.method ∨ e.target.path ≠ a.path ∨ e.target.body ≠ a.body) :
    ¬ Allowed cfg s (.arrive clock a) := by
  intro allowed
  simp only [Allowed, carried, Passes] at allowed
  obtain ⟨⟨_, _, method, path, body, _⟩, _⟩ := allowed
  rcases differs with wrong | wrong | wrong
  · exact wrong method
  · exact wrong path
  · exact wrong body

omit [DecidableEq ι] in
/-- The authority and the client address the origin uses are the ones under
the signature. -/
theorem context_signed (e : Envelope ι) :
    (context e).authority = e.target.authority ∧ (context e).client = e.client :=
  ⟨rfl, rfl⟩

/-- Client-supplied forwarding headers are not evidence: two arrivals that
differ only in them get the same verdict. -/
theorem claims_ignored (clock : Nat) (a : Arrival ι) (claims : List ι) :
    Allowed cfg s (.arrive clock { a with claims := claims }) ↔ Allowed cfg s (.arrive clock a) := by
  cases carried : a.envelope <;> simp [Allowed, carried, Passes, Valid]

/-- An accepted envelope was issued no more than `skew` seconds ahead of the
origin's clock and less than `lifetime` seconds behind it. Expiry is judged
on the origin's own clock, with the skew bound as the only allowance. -/
theorem accepted_window {clock : Nat} {a : Arrival ι} {e : Envelope ι}
    (carried : a.envelope = some e) (allowed : Allowed cfg s (.arrive clock a)) :
    e.issued ≤ clock + cfg.timing.skew ∧ clock < e.issued + cfg.timing.lifetime := by
  simp only [Allowed, carried, Passes] at allowed
  obtain ⟨⟨_, _, _, _, _, live, issued, bounded⟩, _⟩ := allowed
  exact ⟨issued, by omega⟩

/-- An envelope that has expired by the skew bound on one clock is refused
by every replica whose clock agrees with it. -/
theorem expired_everywhere_refused {reference clock : Nat} {a : Arrival ι} {e : Envelope ι}
    (carried : a.envelope = some e)
    (past : expiredForAll ⟨cfg.timing.skew⟩ reference e.expires = true)
    (agree : Agree ⟨cfg.timing.skew⟩ reference clock) : ¬ Allowed cfg s (.arrive clock a) := by
  intro allowed
  simp only [Allowed, carried, Passes] at allowed
  have live := allowed.1.2.2.2.2.2.1
  have gone := expiredForAll_expired past agree
  simp only [expired, decide_eq_true_eq] at gone
  omega

end Binding

/-! ## The edge -/

/-- A public request as the edge receives it. -/
structure Public (ι : Type) where
  /-- The authority the client addressed. -/
  authority : ι
  /-- The method. -/
  method : Method
  /-- The path and query. -/
  path : ι
  /-- The hash of the body. -/
  body : ι
  /-- The client address the platform reports. -/
  client : ι
  /-- Forwarding and transport headers the client supplied. -/
  claims : List ι
  /-- An envelope header the client supplied. -/
  smuggled : Option (Envelope ι)

/-- The edge's signing identity. -/
structure Edge (ι : Type) where
  /-- Its signing key. -/
  key : ι
  /-- Its deployment identity. -/
  deployment : ι

/-- What the edge sends to the origin: the request with every client-supplied
forwarding header removed and a freshly signed envelope. -/
def forward (edge : Edge ι) (tm : Timing) (now requestId : Nat) (p : Public ι) : Arrival ι :=
  { method := p.method, path := p.path, body := p.body, claims := []
    envelope := some
      { signer := edge.key, deployment := edge.deployment
        target := ⟨p.authority, p.method, p.path, p.body⟩, client := p.client
        requestId := requestId, issued := now, expires := now + tm.lifetime } }

/-- What the edge forwards does not depend on any forwarding header or
envelope the client supplied. -/
theorem forward_strips (edge : Edge ι) (tm : Timing) (now requestId : Nat) (p : Public ι)
    (claims : List ι) (smuggled : Option (Envelope ι)) :
    forward edge tm now requestId { p with claims := claims, smuggled := smuggled } =
      forward edge tm now requestId p :=
  rfl

/-- The origin accepts the envelope its edge signs, at every reading from
`skew` seconds before the edge's reading to just short of the lifetime
after it. With a valid timing that window contains every agreeing clock at
the moment of issue. -/
theorem forward_accepted [DecidableEq ι] {cfg : Config ι} {edge : Edge ι}
    (trusted : edge.key ∈ cfg.trusted) (paired : edge.deployment = cfg.deployment)
    {now clock : Nat} (requestId : Nat) (p : Public ι) (notEarly : now ≤ clock + cfg.timing.skew)
    (notLate : clock < now + cfg.timing.lifetime) :
    ∃ e, (forward edge cfg.timing now requestId p).envelope = some e ∧
      Valid cfg clock (forward edge cfg.timing now requestId p) e ∧
      (context e).authority = p.authority ∧ (context e).client = p.client :=
  ⟨_, rfl, ⟨trusted, paired, rfl, rfl, rfl, notLate, notEarly, Nat.le_refl _⟩, rfl, rfl⟩

/-! ## Single acceptance -/

section Once

variable [DecidableEq ι] {cfg : Config ι}

/-- The identity the nonce table keeps for an envelope. -/
def Envelope.nonce (e : Envelope ι) : Nat × Nat :=
  (e.requestId, e.expires)

/-- Every step of the ingress is a step of the nonce table, or leaves it
alone. -/
theorem nonce_step {s t : State ι} (step : Step cfg s t) :
    Star (Hub.Iam.Nonce.Step cfg.timing.nonce) s.nonces t.nonces := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | arrive clock a =>
    cases carried : a.envelope with
    | none => simp only [apply, carried]; exact .refl _
    | some env =>
      simp only [Allowed, carried, Passes] at allowed
      cases safe : a.method.safe with
      | true => simp only [apply, carried, safe, ite_true]; exact .refl _
      | false =>
        simp only [apply, carried, safe]
        exact .single ⟨_, allowed.2 safe, rfl⟩
  | prune clock => exact .single ⟨.prune clock, allowed, rfl⟩
  | tick elapsed => exact .single ⟨.tick elapsed, trivial, rfl⟩

/-- The nonce table of the ingress is a run of `Hub.Iam.Nonce`. -/
theorem nonce_run {s t : State ι} (run : Star (Step cfg) s t) :
    Star (Hub.Iam.Nonce.Step cfg.timing.nonce) s.nonces t.nonces := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih => exact ih.trans (nonce_step step)

/-- What holds in every reachable state. -/
structure Inv (cfg : Config ι) (s : State ι) : Prop where
  /-- The nonce table satisfies its own invariant. -/
  nonces : Hub.Iam.Nonce.Inv cfg.timing.nonce s.nonces
  /-- The accepted mutating envelopes are exactly the accepted nonces. -/
  recorded : s.handled.map Envelope.nonce = s.nonces.accepted

omit [DecidableEq ι] in
/-- The empty state satisfies the invariant. -/
theorem Inv.initial : Inv cfg (State.initial : State ι) :=
  ⟨Hub.Iam.Nonce.Inv.initial, rfl⟩

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State ι} (inv : Inv cfg s) (step : Step cfg s t) : Inv cfg t := by
  refine ⟨inv.nonces.reach (nonce_step step), ?_⟩
  obtain ⟨e, _, rfl⟩ := step
  cases e with
  | arrive clock a =>
    cases carried : a.envelope with
    | none => simpa only [apply, carried] using inv.recorded
    | some env =>
      cases safe : a.method.safe with
      | true => simpa only [apply, carried, safe, ite_true] using inv.recorded
      | false =>
        simp [apply, carried, safe, admitNonce, Hub.Iam.Nonce.apply, inv.recorded,
          Envelope.nonce]
  | prune clock => simpa [apply, Hub.Iam.Nonce.apply] using inv.recorded
  | tick elapsed => simpa [apply, Hub.Iam.Nonce.apply] using inv.recorded

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {s : State ι} (run : Star (Step cfg) State.initial s) : Inv cfg s :=
  Star.invariant (inv := Inv cfg) (fun _ _ inv step => Inv.step inv step) run Inv.initial

/-- No mutating envelope is accepted twice: across replicas, restarts, and
pruning, the accepted mutating envelopes have pairwise different nonce
identities. -/
theorem mutation_once {s : State ι} (run : Star (Step cfg) State.initial s) :
    (s.handled.map Envelope.nonce).Nodup := by
  rw [(Inv.reach run).recorded]
  exact (Inv.reach run).nonces.once

/-- An accepted mutating envelope is refused whenever it is presented again,
on any replica and at any clock reading, whether or not its row has been
pruned. -/
theorem replayed_mutation_refused {s : State ι} (run : Star (Step cfg) State.initial s)
    {e : Envelope ι} (was : e ∈ s.handled) (clock : Nat) {a : Arrival ι}
    (carried : a.envelope = some e) (unsafe_ : a.method.safe = false) :
    ¬ Allowed cfg s (.arrive clock a) := by
  intro allowed
  simp only [Allowed, carried, Passes] at allowed
  have inv := Inv.reach run
  have listed : (e.requestId, e.expires) ∈ s.nonces.accepted := by
    rw [← inv.recorded]
    exact List.mem_map_of_mem (f := Envelope.nonce) was
  exact Hub.Iam.Nonce.replay_refused inv.nonces listed clock (allowed.2 unsafe_)

/-- A safe request passes or not regardless of what was accepted before:
reads may be replayed until the envelope expires. -/
theorem safe_replay_tolerated (s t : State ι) (clock : Nat) {a : Arrival ι}
    (safe : a.method.safe = true) :
    Allowed cfg s (.arrive clock a) ↔ Allowed cfg t (.arrive clock a) := by
  cases carried : a.envelope <;> simp [Allowed, carried, Passes, safe]

/-- The nonce table does not grow without bound: from any reachable state,
time passing and one prune empty it. -/
theorem nonces_can_be_forgotten {s : State ι} (run : Star (Step cfg) State.initial s) :
    CanReach (Step cfg) (fun t => t.nonces.rows = []) s := by
  have inv := (Inv.reach run).nonces
  let wait := 2 * cfg.timing.nonce.skew + cfg.timing.nonce.nonceWindow + 1
  refine .after ⟨.tick wait, trivial, rfl⟩
    (.after ⟨.prune (s.nonces.now + wait), ⟨Nat.le_refl _, Nat.le_add_right _ _⟩, rfl⟩ (.now ?_))
  simp only [apply, Hub.Iam.Nonce.apply, List.filter_eq_nil_iff, Hub.Iam.Nonce.forgettable,
    Bool.not_eq_true', decide_eq_false_iff_not, Decidable.not_not]
  intro row mem
  have := inv.bounded row mem
  omega

end Once

end Hub.Runtime.Ingress
