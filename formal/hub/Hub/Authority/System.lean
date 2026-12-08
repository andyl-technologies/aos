import Hub.Authority.ControlInvariant
import Hub.Authority.KeyGuard

/-!
# The authority and one key, end to end

This module joins the two composites of the area: the control side
(`Hub.Authority.Control`: database, ledger, issuer, leases, time) and one
object key's guard (`Hub.Authority.KeyGuard`: verifier floor and mutation
guard). It is the system the `authority-system` vectors replay, and it is
where the properties that need both sides are proved.

**How the two sides meet.** In exactly two steps.

* `begin`: the key's guard is shown a lease. The control side requires that
  the issuer returned that lease and that it is timely at the guard's
  qualified reading (`Revocation.Event.check`); the key side requires that
  the floor validates it and the mutation guard allows the operation
  (`KeyGuard.Event.begin`). The guard remembers the check.
* `dispatch`: the key's guard calls the provider for the pending intent. The
  control side requires that this is within the dispatch pause of the
  remembered check (`Revocation.Event.dispatch`); the key side is the
  mutation guard's own dispatch.

Every other step moves one side only: `control e` is any step of the control
composite (other guards' checks and dispatches included), and `key e` is any
other step of this key's guard.

**What is proved of the whole.** Each side's theorems hold of the system
because its runs project to runs of each side (`control_run`, `key_run`).
The joint statements are:

* `key_dispatch_before_cutoff`: this key's guard calls the provider only
  strictly before the issuer journal's cutoff;
* `key_epochs_recorded`, `key_mutations_recorded`: every epoch the key's
  floor admitted work under, and every epoch whose request took effect at the
  key, is a generation the ledger recorded;
* `key_mutations_never_interleave`: at the key, epochs' visible mutations
  never interleave, whatever the control side does.

**Rules.** `Rules` carries the control side's rules and whether the key's
floor is durable. The vectors switch one rule off at a time and show the
strict rule refusing the same step.

## Theorems

* `check_iff`: the executable check accepts exactly the allowed steps.
* `step_sound`: an accepted step is a step of the system.
* `control_step`, `control_run`: the system's runs are runs of the control composite.
* `key_step`, `key_run`: the system's runs are runs of the key's guard.
* `recorded_grows`: no step of the control composite removes a mark from the ledger's bookkeeping.
* `Inv.init`, `Inv.step`, `Inv.reach`: the joint invariant holds in every reachable state.
* `begin_needs_issued_lease`: the key begins work only under a lease the issuer returned.
* `key_dispatch_before_cutoff`: the key's guard dispatches only before the cutoff.
* `key_epochs_recorded`: every epoch the key admitted work under was recorded by the ledger.
* `key_mutations_recorded`: every epoch whose request took effect at the key was
  recorded by the ledger.
* `key_mutations_never_interleave`: epochs' visible mutations never interleave at the key.
* `both_ok`: the joint check accepts exactly when each side does.
-/

namespace Hub.Authority.System

open Hub.Authority.Issuer
open Hub.Authority.Verifier (Cohort NonIncreasing)

/-! ## State and rules -/

/-- Which rules the system follows. The specification is `Rules.strict`. -/
structure Rules where
  /-- The control side's rules. -/
  control : Control.Rules
  /-- The key's verifier floor survives a restart. -/
  durableFloor : Bool
  deriving DecidableEq, Repr

/-- The specified rules. -/
def Rules.strict : Rules :=
  ⟨.strict, true⟩

/-- The control side, one key's guard, and the lease check the guard made for
its pending intent. -/
structure State where
  /-- Database, ledger, issuer, leases, and time. -/
  control : Control.State
  /-- The key's verifier floor and mutation guard. -/
  key : KeyGuard.State
  /-- Guard, volatile: the lease check made when the pending intent began. -/
  check : Option Revocation.Check

/-- A freshly installed authority and a key nobody has written. -/
def State.init : State :=
  ⟨.init, .init, none⟩

/-- One step of one actor. -/
inductive Event where
  /-- Any step of the control composite. -/
  | control (e : Control.Event)
  /-- The key's guard validates a lease and persists the intent. -/
  | begin (expected : Cohort) (l : Lease) (r : Reading) (id : Hub.Effect.OpId)
      (kind : Hub.Effect.Kind)
  /-- The key's guard calls the provider for the pending intent. -/
  | dispatch
  /-- Any other step of the key's guard. -/
  | key (e : KeyGuard.Event)

/-- Whether a key step moves the key's side only. A begin and a dispatch also
move the control side and are their own steps. -/
def separate : KeyGuard.Event → Bool
  | .begin _ _ _ _ _ => false
  | .guard .dispatch => false
  | _ => true

/-- When a step may happen. -/
def Allowed (cfg : Hub.Effect.Timing) (tm : Timing) (rules : Rules) (s : State) : Event → Prop
  | .control e => Control.Allowed tm rules.control s.control e
  | .begin expected l r id kind =>
    Control.Allowed tm rules.control s.control (.issuer (.check l r)) ∧
      KeyGuard.Allowed cfg tm rules.durableFloor s.key (.begin expected l r id kind)
  | .dispatch =>
    ∃ c, s.check = some c ∧ Control.Allowed tm rules.control s.control (.issuer (.dispatch c)) ∧
      KeyGuard.Allowed cfg tm rules.durableFloor s.key (.guard .dispatch)
  | .key e => separate e = true ∧ KeyGuard.Allowed cfg tm rules.durableFloor s.key e

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .control e => { s with control := Control.apply tm s.control e }
  | .begin expected l r id kind =>
    { control := Control.apply tm s.control (.issuer (.check l r)),
      key := KeyGuard.apply s.key (.begin expected l r id kind),
      check := some ⟨l.generation, l.notAfter, s.control.issuer.instant⟩ }
  | .dispatch =>
    match s.check with
    | some c =>
      { s with control := Control.apply tm s.control (.issuer (.dispatch c)),
               key := KeyGuard.apply s.key (.guard .dispatch) }
    | none => s
  | .key e => { s with key := KeyGuard.apply s.key e }

/-- One step of the system. -/
def Step (cfg : Hub.Effect.Timing) (tm : Timing) (rules : Rules) (s t : State) : Prop :=
  ∃ e, Allowed cfg tm rules s e ∧ t = apply tm s e

/-! ## The executable check -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The control side refused. -/
  | control (why : Control.Refusal)
  /-- The key's guard refused. -/
  | key (why : KeyGuard.Refusal)
  /-- Dispatch: the guard holds no lease check for a pending intent. -/
  | noCheck
  /-- A begin or a dispatch was sent as a step of the key alone. -/
  | joint
  deriving DecidableEq, Repr

/-- A control verdict as a verdict of the system. -/
def liftControl : Except Control.Refusal Unit → Except Refusal Unit
  | .ok () => .ok ()
  | .error why => .error (.control why)

/-- A key verdict as a verdict of the system. -/
def liftKey : Except KeyGuard.Refusal Unit → Except Refusal Unit
  | .ok () => .ok ()
  | .error why => .error (.key why)

/-- Both sides must accept; the control side is asked first. -/
def both (control : Except Control.Refusal Unit) (key : Except KeyGuard.Refusal Unit) :
    Except Refusal Unit :=
  match liftControl control with
  | .ok () => liftKey key
  | .error why => .error why

/-- Both sides accept exactly when each does. -/
theorem both_ok (control : Except Control.Refusal Unit) (key : Except KeyGuard.Refusal Unit) :
    both control key = .ok () ↔ control = .ok () ∧ key = .ok () := by
  cases control <;> cases key <;> simp [both, liftControl, liftKey]

/-- Decides whether a step may happen, and says why not. -/
def check (cfg : Hub.Effect.Timing) (tm : Timing) (rules : Rules) (s : State) :
    Event → Except Refusal Unit
  | .control e => liftControl (Control.check tm rules.control s.control e)
  | .begin expected l r id kind =>
    both (Control.check tm rules.control s.control (.issuer (.check l r)))
      (KeyGuard.check cfg tm rules.durableFloor s.key (.begin expected l r id kind))
  | .dispatch =>
    match s.check with
    | none => .error .noCheck
    | some c =>
      both (Control.check tm rules.control s.control (.issuer (.dispatch c)))
        (KeyGuard.check cfg tm rules.durableFloor s.key (.guard .dispatch))
  | .key e =>
    if separate e then liftKey (KeyGuard.check cfg tm rules.durableFloor s.key e)
    else .error .joint

/-- The check accepts exactly the allowed steps. -/
theorem check_iff (cfg : Hub.Effect.Timing) (tm : Timing) (rules : Rules) (s : State) (e : Event) :
    check cfg tm rules s e = .ok () ↔ Allowed cfg tm rules s e := by
  cases e with
  | control e =>
    simp only [check, Allowed, ← Control.check_iff]
    cases Control.check tm rules.control s.control e <;> simp [liftControl]
  | «begin» expected l r id kind =>
    simp only [check, Allowed, both_ok, Control.check_iff, KeyGuard.check_iff]
  | dispatch =>
    simp only [check, Allowed]
    cases s.check with
    | none => simp
    | some c => simp [both_ok, Control.check_iff, KeyGuard.check_iff]
  | key e =>
    simp only [check, Allowed, ← KeyGuard.check_iff]
    cases separate e <;> cases KeyGuard.check cfg tm rules.durableFloor s.key e <;> simp [liftKey]

/-- The reason a step is refused, if it is. -/
def refusal (cfg : Hub.Effect.Timing) (tm : Timing) (rules : Rules) (s : State) (e : Event) :
    Option Refusal :=
  match check cfg tm rules s e with
  | .ok () => none
  | .error why => some why

/-- Runs one step: the state after it, or the refusal. -/
def step (cfg : Hub.Effect.Timing) (tm : Timing) (rules : Rules) (s : State) (e : Event) :
    Except Refusal State :=
  match check cfg tm rules s e with
  | .ok () => .ok (apply tm s e)
  | .error why => .error why

/-- An accepted step is a step of the system. -/
theorem step_sound (cfg : Hub.Effect.Timing) (tm : Timing) (rules : Rules) (s : State) (e : Event)
    (t : State) (accepted : step cfg tm rules s e = .ok t) : Step cfg tm rules s t := by
  simp only [step] at accepted
  split at accepted
  · next ok =>
    simp only [Except.ok.injEq] at accepted
    exact ⟨e, (check_iff cfg tm rules s e).mp ok, accepted.symm⟩
  · cases accepted

/-! ## Projections -/

/-- Every step of the system leaves the control side alone or is one step of
`Hub.Authority.Control`. -/
theorem control_step {cfg : Hub.Effect.Timing} {tm : Timing} {rules : Rules} {s t : State}
    (h : Step cfg tm rules s t) :
    t.control = s.control ∨ Control.Step tm rules.control s.control t.control := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | control e => exact .inr ⟨e, allowed, rfl⟩
  | «begin» expected l r id kind => exact .inr ⟨_, allowed.1, rfl⟩
  | dispatch =>
    obtain ⟨c, held, controlAllowed, _⟩ := allowed
    simp only [apply, held]
    exact .inr ⟨_, controlAllowed, rfl⟩
  | key e => exact .inl rfl

/-- A run of the system is a run of the control composite: every theorem of
`Hub.Authority.ControlInvariant` holds of the system. -/
theorem control_run {cfg : Hub.Effect.Timing} {tm : Timing} {rules : Rules} {s t : State}
    (run : Star (Step cfg tm rules) s t) :
    Star (Control.Step tm rules.control) s.control t.control := by
  induction run with
  | refl => exact .refl _
  | tail _ h ih =>
    rcases control_step h with same | moved
    · rw [same]; exact ih
    · exact .tail ih moved

/-- Every step of the system leaves the key alone or is one step of
`Hub.Authority.KeyGuard`. -/
theorem key_step {cfg : Hub.Effect.Timing} {tm : Timing} {rules : Rules} {s t : State}
    (h : Step cfg tm rules s t) :
    t.key = s.key ∨ KeyGuard.Step cfg tm rules.durableFloor s.key t.key := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | control e => exact .inl rfl
  | «begin» expected l r id kind => exact .inr ⟨_, allowed.2, rfl⟩
  | dispatch =>
    obtain ⟨c, held, _, keyAllowed⟩ := allowed
    simp only [apply, held]
    exact .inr ⟨_, keyAllowed, rfl⟩
  | key e => exact .inr ⟨e, allowed.2, rfl⟩

/-- A run of the system is a run of the key's guard: every theorem of
`Hub.Authority.KeyGuard` holds of the system. -/
theorem key_run {cfg : Hub.Effect.Timing} {tm : Timing} {rules : Rules} {s t : State}
    (run : Star (Step cfg tm rules) s t) :
    Star (KeyGuard.Step cfg tm rules.durableFloor) s.key t.key := by
  induction run with
  | refl => exact .refl _
  | tail _ h ih =>
    rcases key_step h with same | moved
    · rw [same]; exact ih
    · exact .tail ih moved

/-- No step of the control composite removes a mark from the bookkeeping of
what the ledger recorded. -/
theorem recorded_grows {tm : Timing} {rules : Control.Rules} {s t : Control.State}
    (h : Control.Step tm rules s t) {m : Mark} (member : m ∈ s.recorded) : m ∈ t.recorded := by
  obtain ⟨e, _, rfl⟩ := h
  have ledgerCase : ∀ req, m ∈ (Control.recordLedger s req).recorded := by
    intro req
    rcases Control.recordLedger_cases s req with same | ⟨_, written⟩
    · rw [same]; exact member
    · rw [written]; exact List.mem_cons_of_mem _ member
  cases e with
  | publish p => exact ledgerCase _
  | deny p remote => exact ledgerCase _
  | answer nonce =>
    simp only [Control.apply]
    split <;> exact member
  | restore index =>
    simp only [Control.apply]
    split <;> exact member
  | _ => exact member

/-! ## The joint invariant -/

/-- What holds of the two sides together under the specified rules. -/
structure Inv (s : State) : Prop where
  /-- The control side's invariant. -/
  control : Control.Inv s.control
  /-- Every epoch the key admitted work under is a generation the ledger
  recorded. -/
  epochs : ∀ g ∈ s.key.verifier.history, ∃ m ∈ s.control.recorded, m.generation = g

/-- The joint invariant holds initially. -/
theorem Inv.init : Inv State.init :=
  ⟨Control.Inv.init, fun _ m => nomatch m⟩

/-- Every step under the specified rules preserves the joint invariant. -/
theorem Inv.step {cfg : Hub.Effect.Timing} {tm : Timing} {s t : State} (inv : Inv s)
    (h : Step cfg tm .strict s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | control e =>
    have moved : Control.Step tm .strict s.control (Control.apply tm s.control e) := ⟨e, allowed, rfl⟩
    refine ⟨inv.control.step moved, fun g member => ?_⟩
    obtain ⟨m, recorded, same⟩ := inv.epochs g member
    exact ⟨m, recorded_grows moved recorded, same⟩
  | «begin» expected l r id kind =>
    have moved : Control.Step tm .strict s.control
        (Control.apply tm s.control (.issuer (.check l r))) := ⟨_, allowed.1, rfl⟩
    refine ⟨inv.control.step moved, fun g member => ?_⟩
    rcases List.mem_cons.mp member with rfl | old
    · exact ⟨⟨l.generation, l.decision⟩,
        inv.control.tokens l (List.mem_append_right _ allowed.1.1.1), rfl⟩
    · exact inv.epochs g old
  | dispatch =>
    obtain ⟨c, held, controlAllowed, _⟩ := allowed
    simp only [apply, held]
    exact ⟨inv.control.step ⟨_, controlAllowed, rfl⟩, inv.epochs⟩
  | key e =>
    refine ⟨inv.control, ?_⟩
    cases e with
    | «begin» expected l r id kind => exact absurd allowed.1 (by simp [separate])
    | guard e => exact inv.epochs
    | observeDenial m r => exact inv.epochs
    | forget => exact inv.epochs

/-- The joint invariant holds in every state reachable under the specified
rules. -/
theorem Inv.reach {cfg : Hub.Effect.Timing} {tm : Timing} {s : State}
    (run : Star (Step cfg tm .strict) State.init s) : Inv s :=
  Star.invariant (inv := Inv) (fun _ _ kept h => Inv.step kept h) run Inv.init

/-! ## What holds of the whole -/

/-- The key begins work only under a lease the issuer returned, found timely
at a qualified reading of the guard's clock. -/
theorem begin_needs_issued_lease {cfg : Hub.Effect.Timing} {tm : Timing} {rules : Rules}
    {s : State} {expected : Cohort} {l : Lease} {r : Reading} {id : Hub.Effect.OpId}
    {kind : Hub.Effect.Kind} (allowed : Allowed cfg tm rules s (.begin expected l r id kind)) :
    l ∈ s.control.issuer.issued ∧ r.Qualified s.control.issuer.instant ∧ l.timely r = true :=
  allowed.1.1

/-- The key's guard calls the provider only strictly before the issuer
journal's cutoff. Revocation is bounded at this key, whatever the database,
the ledger, and the other keys do. -/
theorem key_dispatch_before_cutoff {cfg : Hub.Effect.Timing} {tm : Timing} {s : State}
    (run : Star (Step cfg tm .strict) State.init s) (allowed : Allowed cfg tm .strict s .dispatch) :
    s.control.issuer.instant < cutoff tm s.control.issuer.journal := by
  obtain ⟨c, _, controlAllowed, _⟩ := allowed
  exact Control.bounded_revocation (control_run run) controlAllowed

/-- Every epoch the key admitted work under is a generation the ledger
recorded: a key never acts for a decision that exists only in the database
or only at the issuer. -/
theorem key_epochs_recorded {cfg : Hub.Effect.Timing} {tm : Timing} {s : State}
    (run : Star (Step cfg tm .strict) State.init s) {g : Nat} (member : g ∈ s.key.verifier.history) :
    ∃ m ∈ s.control.recorded, m.generation = g :=
  (Inv.reach run).epochs g member

/-- Every epoch whose request took effect at the key is a generation the
ledger recorded. -/
theorem key_mutations_recorded {cfg : Hub.Effect.Timing} (valid : cfg.Valid) {tm : Timing}
    {s : State} (run : Star (Step cfg tm .strict) State.init s) {g : Nat}
    (member : g ∈ s.key.mutations) : ∃ m ∈ s.control.recorded, m.generation = g :=
  key_epochs_recorded run (KeyGuard.mutation_under_validated_epoch valid (key_run run) member)

/-- Two epochs' visible mutations never interleave at the key, whatever the
control side does. -/
theorem key_mutations_never_interleave {cfg : Hub.Effect.Timing} (valid : cfg.Valid) {tm : Timing}
    {s : State} (run : Star (Step cfg tm .strict) State.init s) : NonIncreasing s.key.mutations :=
  KeyGuard.mutations_never_interleave valid (key_run run)

end Hub.Authority.System
