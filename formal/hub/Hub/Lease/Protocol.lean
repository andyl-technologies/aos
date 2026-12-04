import Hub.Clock

/-!
# The fenced lease: state and steps

The lease row, the resource it protects, the steps an actor may take, and the
decision procedure the reference executable runs. `Hub.Lease` explains the
design and what backs each guard; this module is its definition.

* `Timing` holds the constants and `Timing.Valid` the inequalities between
  them. `Timing.controller` and `Timing.placementScan` are what is deployed.
* `State` is the lease row (`holder`, `generation`), the protected
  `resource`, each actor's volatile `memory` of the claim it was granted, and
  two histories (`grants`, `log`) that exist so the theorems can speak about
  every acquisition and every committed write. An implementation stores the
  first three.
* `Event` is one step of one actor, carrying that actor's own clock reading
  where it uses one. `Allowed` says when the step may happen and `apply` what
  it does. `Step` is any allowed step.
* `check` decides `Allowed` and names the reason for a refusal. `replay`
  stops at the first refusal; `trace` records each step's outcome and carries
  on, a refused step changing nothing.

## Theorems

* `Timing.controller_valid`, `Timing.placementScan_valid`: the deployed
  constants satisfy the inequalities.
* `unused_iff`: a token is unused when no grant carries it.
* `holds_iff`: an actor holds the lease when the token it remembers is the
  current holder's.
* `check_sound`, `check_complete`: the decision accepts exactly the allowed
  steps.
* `replayFrom_reaches`, `replay_reaches`, `trace_reaches`: a replay takes
  only steps of the protocol.
-/

namespace Hub.Lease

open Hub.Clock

/-! ## Timing -/

/-- A lease's time constants, in seconds of the holder's clock. -/
structure Timing where
  /-- How long an acquisition or renewal lasts. -/
  ttl : Nat
  /-- How often the holder renews. -/
  heartbeat : Nat
  /-- How long before its remembered expiry the holder stops acting. -/
  margin : Nat
  /-- The assumed bound on clock disagreement between replicas. -/
  skew : Nat
  deriving DecidableEq, Repr

/-- The inequalities the acting rule rests on. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- The holder renews at some positive interval. -/
  heartbeat_pos : 0 < tm.heartbeat
  /-- Stopping `margin` early covers the clock disagreement. -/
  skew_covered : tm.skew ≤ tm.margin
  /-- A holder that misses one heartbeat still renews before the margin. -/
  renew_in_time : 2 * tm.heartbeat + tm.margin ≤ tm.ttl

/-- The controller lease: 300 seconds, renewed every 60, stop 30 seconds
early, 5 seconds of skew. -/
def Timing.controller : Timing :=
  { ttl := 300, heartbeat := 60, margin := 30, skew := 5 }

/-- The placement scan lease: 600 seconds with a 60 second heartbeat. -/
def Timing.placementScan : Timing :=
  { ttl := 600, heartbeat := 60, margin := 30, skew := 5 }

/-- The constants used where a lease has no reason to differ. -/
def Timing.standard : Timing := Timing.controller

/-- The controller lease's constants satisfy the inequalities. -/
theorem Timing.controller_valid : Timing.controller.Valid :=
  ⟨by decide, by decide, by decide⟩

/-- The placement scan lease's constants satisfy the inequalities. -/
theorem Timing.placementScan_valid : Timing.placementScan.Valid :=
  ⟨by decide, by decide, by decide⟩

/-- The skew bound a timing assumes, as `Hub.Clock` states it. -/
def Timing.bound (tm : Timing) : Skew := ⟨tm.skew⟩

/-! ## State -/

/-- A claim on the lease: the durable holder record, and equally what an
actor remembers of its own acquisition. -/
structure Claim (τ : Type) where
  /-- The token granted by the acquisition. -/
  token : τ
  /-- When the claim runs out, on the clock of the actor that set it. -/
  expires : Nat
  deriving DecidableEq, Repr

/-- The record of one acquisition. Proof bookkeeping: an implementation
stores only the current token and generation. -/
structure Grant (α τ : Type) where
  /-- The actor that acquired. -/
  actor : α
  /-- The token it presented. -/
  token : τ
  /-- The generation the acquisition produced. -/
  generation : Nat
  deriving DecidableEq, Repr

/-- The record of one committed write to the protected resource. Proof
bookkeeping: it lets the theorems speak about every write that ever
committed. -/
structure Commit (α τ ρ : Type) where
  /-- The actor that wrote. -/
  actor : α
  /-- The token the write carried. -/
  token : τ
  /-- The lease generation at the moment the write committed. -/
  generation : Nat
  /-- The value written. -/
  value : ρ
  deriving DecidableEq, Repr

/-- The lease row, the resource it protects, each actor's memory, and the
history the theorems speak about. -/
structure State (α τ ρ : Type) where
  /-- The current holder, if the lease is held. Durable. -/
  holder : Option (Claim τ)
  /-- The number of acquisitions so far. Durable. -/
  generation : Nat
  /-- The protected resource. Durable. -/
  resource : ρ
  /-- Every acquisition, newest first. Bookkeeping. -/
  grants : List (Grant α τ)
  /-- What each actor remembers holding. Volatile: lost in a crash. -/
  memory : Map α (Claim τ)
  /-- Every committed write, newest first. Bookkeeping. -/
  log : List (Commit α τ ρ)

/-- One step of one actor. Clock readings are the actor's own. -/
inductive Event (α τ ρ : Type) where
  /-- The actor takes the lease, presenting a token and its clock reading. -/
  | acquire (actor : α) (now : Nat) (token : τ)
  /-- The holder extends the lease from its clock reading. -/
  | renew (actor : α) (now : Nat)
  /-- The actor writes the protected resource with the token it remembers.
  `now` is the reading on which it decided to write; the fenced design does
  not consult it. -/
  | write (actor : α) (now : Nat) (value : ρ)
  /-- The holder gives the lease up. -/
  | release (actor : α)
  /-- The actor's process dies or is stopped: it forgets what it held. -/
  | crash (actor : α)

variable {α τ ρ : Type} {tm : Timing}

/-! ## Guards -/

/-- Whether the lease can be taken at a reading: it is free, or its expiry is
not after the reading. -/
def lapsed (now : Nat) : Option (Claim τ) → Bool
  | some h => decide (h.expires ≤ now)
  | none => true

/-- Whether a token has never been granted on this lease. -/
def unused [DecidableEq τ] (grants : List (Grant α τ)) (t : τ) : Bool :=
  grants.all fun g => decide (g.token ≠ t)

/-- Whether the token an actor remembers is the current holder's token. This
is the comparison every write, renewal, and release makes in its own
transaction. -/
def holds [DecidableEq τ] (s : State α τ ρ) (a : α) : Bool :=
  match s.memory a with
  | some c =>
    match s.holder with
    | some h => decide (h.token = c.token)
    | none => false
  | none => false

/-- A token is unused when no grant carries it. -/
theorem unused_iff [DecidableEq τ] {grants : List (Grant α τ)} {t : τ} :
    unused grants t = true ↔ ∀ g ∈ grants, g.token ≠ t := by
  simp [unused]

/-- An actor holds the lease when it remembers a claim whose token is the
current holder's. -/
theorem holds_iff [DecidableEq τ] {s : State α τ ρ} {a : α} :
    holds s a = true ↔
      ∃ c h, s.memory a = some c ∧ s.holder = some h ∧ h.token = c.token := by
  cases hm : s.memory a <;> cases hh : s.holder <;> simp [holds, hm, hh]

/-- When a step may happen.

* `acquire`: the lease is free or expired by the acquirer's reading, and the
  token is unused. Backed by a compare-and-swap on the lease row's generation.
* `renew`, `write`, `release`: the actor's token is the current token. Backed
  by `WHERE token = :mine` on the lease row in the same transaction.
* `crash`: always. -/
def Allowed [DecidableEq τ] (s : State α τ ρ) : Event α τ ρ → Prop
  | .acquire _ now t => lapsed now s.holder = true ∧ unused s.grants t = true
  | .renew a _ => holds s a = true
  | .write a _ _ => holds s a = true
  | .release a => holds s a = true
  | .crash _ => True

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance [DecidableEq τ] (s : State α τ ρ) (e : Event α τ ρ) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. An acquisition or renewal lasts `ttl` seconds from the
actor's reading. A write records the token it carried and the generation it
committed under. A crash clears the actor's memory and nothing else. -/
def apply [DecidableEq α] (tm : Timing) (s : State α τ ρ) : Event α τ ρ → State α τ ρ
  | .acquire a now t =>
    { s with
      holder := some ⟨t, now + tm.ttl⟩
      generation := s.generation + 1
      grants := ⟨a, t, s.generation + 1⟩ :: s.grants
      memory := s.memory.set a ⟨t, now + tm.ttl⟩ }
  | .renew a now =>
    match s.memory a with
    | some c =>
      { s with
        holder := some ⟨c.token, now + tm.ttl⟩
        memory := s.memory.set a ⟨c.token, now + tm.ttl⟩ }
    | none => s
  | .write a _ v =>
    match s.memory a with
    | some c => { s with resource := v, log := ⟨a, c.token, s.generation, v⟩ :: s.log }
    | none => s
  | .release a => { s with holder := none, memory := s.memory.erase a }
  | .crash a => { s with memory := s.memory.erase a }

/-- One step of the system: any actor takes any step it is allowed. -/
def Step [DecidableEq α] [DecidableEq τ] (tm : Timing) (s t : State α τ ρ) : Prop :=
  ∃ e, Allowed s e ∧ t = apply tm s e

/-- The lease before anyone has held it. -/
def State.initial (resource : ρ) : State α τ ρ :=
  { holder := none, generation := 0, resource := resource, grants := [],
    memory := Map.empty, log := [] }

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Acquire: the lease is held and has not expired by the acquirer's clock. -/
  | held
  /-- Acquire: the token was granted on this lease before. -/
  | tokenReused
  /-- Renew, write, or release: the actor remembers no claim. -/
  | notHolding
  /-- Renew, write, or release: the actor's token is not the current token.
  The lease was taken over or released. -/
  | superseded
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (s : State α τ ρ) : Event α τ ρ → Refusal
  | .acquire _ now _ => if lapsed now s.holder then .tokenReused else .held
  | .renew a _ => if (s.memory a).isSome then .superseded else .notHolding
  | .write a _ _ => if (s.memory a).isSome then .superseded else .notHolding
  | .release a => if (s.memory a).isSome then .superseded else .notHolding
  | .crash _ => .notHolding

/-- Decides whether a step is allowed, and says why not. -/
def check [DecidableEq τ] (s : State α τ ρ) (e : Event α τ ρ) : Except Refusal Unit :=
  if Allowed s e then .ok () else .error (reason s e)

/-- A step the check accepts is allowed. -/
theorem check_sound [DecidableEq τ] {s : State α τ ρ} {e : Event α τ ρ}
    (accepted : check s e = .ok ()) :
    Allowed s e := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete [DecidableEq τ] {s : State α τ ρ} {e : Event α τ ρ} (allowed : Allowed s e) :
    check s e = .ok () := by
  simp [check, allowed]

/-- Replays steps from a state, stopping at the first refusal with its
position and reason. -/
def replayFrom [DecidableEq α] [DecidableEq τ] (tm : Timing) (index : Nat) (s : State α τ ρ) :
    List (Event α τ ρ) → Except (Nat × Refusal) (State α τ ρ)
  | [] => .ok s
  | e :: rest =>
    match check s e with
    | .ok () => replayFrom tm (index + 1) (apply tm s e) rest
    | .error why => .error (index, why)

/-- Replays steps from a state, stopping at the first refusal. -/
def replay [DecidableEq α] [DecidableEq τ] (tm : Timing) (s : State α τ ρ)
    (events : List (Event α τ ρ)) :
    Except (Nat × Refusal) (State α τ ρ) :=
  replayFrom tm 0 s events

/-- Replays steps from a state, recording for each whether it was accepted. A
refused step changes nothing and the replay continues. -/
def trace [DecidableEq α] [DecidableEq τ] (tm : Timing) (s : State α τ ρ) :
    List (Event α τ ρ) → List (Except Refusal Unit) × State α τ ρ
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () => (.ok () :: (trace tm (apply tm s e) rest).1, (trace tm (apply tm s e) rest).2)
    | .error why => (.error why :: (trace tm s rest).1, (trace tm s rest).2)

/-- A replay that finishes took only steps of the protocol. -/
theorem replayFrom_reaches [DecidableEq α] [DecidableEq τ] :
    ∀ (events : List (Event α τ ρ)) (index : Nat) (s t : State α τ ρ),
      replayFrom tm index s events = .ok t → Star (Step tm) s t
  | [], _, s, t, done => by
    simp only [replayFrom, Except.ok.injEq] at done
    exact done ▸ .refl s
  | e :: rest, index, s, t, done => by
    simp only [replayFrom] at done
    split at done
    · next accepted =>
      exact Star.head ⟨e, check_sound accepted, rfl⟩ (replayFrom_reaches rest _ _ t done)
    · cases done

/-- A replay that finishes took only steps of the protocol, so every theorem
about reachable states holds of its result. -/
theorem replay_reaches [DecidableEq α] [DecidableEq τ] {events : List (Event α τ ρ)}
    {s t : State α τ ρ}
    (done : replay tm s events = .ok t) : Star (Step tm) s t :=
  replayFrom_reaches events 0 s t done

/-- A trace takes only steps of the protocol. -/
theorem trace_reaches [DecidableEq α] [DecidableEq τ] :
    ∀ (events : List (Event α τ ρ)) (s : State α τ ρ), Star (Step tm) s (trace tm s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [trace]
    split
    · next accepted => exact Star.head ⟨e, check_sound accepted, rfl⟩ (trace_reaches rest _)
    · exact trace_reaches rest s

end Hub.Lease
