import Hub.Iam.Kernel
import Hub.Iam.Replay
import Hub.Iam.Timing

/-!
# Device grants and passkey counters

The device authorization a CLI login goes through, and the signature counter
of a passkey.

## Device grants

A CLI starts a device authorization naming the scope and permissions it
wants. A signed-in user approves or denies it. The CLI's next poll collects
the login.

* **Approval clamps.** Approving records the requested permissions filtered
  by what the approver's own grants allow at the requested scope. The CLI
  never receives a permission it did not ask for or one the approver does
  not hold (`approve_clamps`). The clamp is computed from the approver's
  grants as read by the same transaction that writes the approval.
* **Delivery is once.** A poll that finds the grant approved and unexpired
  marks it delivered in the step that creates the login. The guard is the
  compare-and-swap `UPDATE ... SET delivered_at = ? WHERE delivered_at IS
  NULL`, so of two concurrent polls one collects and the other is refused
  (`delivered_once`).
* **A lost reply burns the grant.** If the reply to the collecting poll is
  lost, the grant is delivered and no later poll returns it. The user starts
  the login again. This is deliberate: re-delivering would hand a second
  copy of a login to whoever holds the device code.
* **Denial is final** (`denied_never_delivers`).
* **An approval can be withdrawn until it is collected.** `deny` applies to
  a pending grant and to an approved one that no poll has collected yet. The
  user who approved by mistake, and the transaction that deletes the
  approving user, both end the grant this way; a grant that has been
  delivered is a login and is ended by revoking that login.

## Passkey counters

A WebAuthn authenticator signs a counter that it increments on every use.
The Hub stores the last counter it accepted and accepts an assertion only if
its counter is greater, updating the stored value **in the same statement**:
`UPDATE ... SET sign_count = ? WHERE id = ? AND sign_count < ?`. An
authenticator that always reports zero has no counter; it is accepted while
the stored value is zero.

The stored counter therefore never decreases (`counter_monotone`). A cloned
authenticator shares its original's counter at the moment of cloning, so
whichever of the two is used second reports a counter no greater than one
already accepted, and is refused (`clone_detected`). Checking the counter in
one statement and writing it unconditionally in another loses updates: two
replicas can both accept against the same stored value and the later write
can lower it (`unconditional_update_hides_clone`).

## Theorems

Device grants:

* `Device.check_iff`: the executable check accepts exactly the allowed steps.
* `Device.run_reaches`: a replay takes only steps of the protocol.
* `Device.Phase.isApproved_iff`: a phase is an approval exactly when it
  carries permissions.
* `Device.Inv.initial`, `Device.Inv.rewrite`, `Device.Inv.step`,
  `Device.Inv.reach`: the invariant holds in every reachable state.
* `Device.delivered_once`: no device grant delivers two logins.
* `Device.approve_clamps`: an approved grant carries only permissions that
  were requested and that the approver's grants allow.
* `Device.poll_before_expiry`: a delivery is of an approved, unexpired grant.
* `Device.denied_step`, `Device.denied_never_delivers`: a denied grant is
  never delivered.
* `Device.device_can_be_removed`: every device grant can be pruned.

Passkey counters:

* `Passkey.check_iff`: the executable check accepts exactly the allowed steps.
* `Passkey.run_reaches`: a replay takes only steps of the protocol.
* `Passkey.counter_step`, `Passkey.counter_monotone`: a stored counter never
  decreases and its credential never disappears.
* `Passkey.clone_detected`: once a positive counter is accepted, no assertion
  with that counter or a smaller one is accepted again.
* `Passkey.unconditional_update_hides_clone`: with a separate check and an
  unconditional write, the original and a clone are both accepted and the
  stored counter goes backwards.
-/

namespace Hub.Iam.Device

/-! ## Device grants -/

/-- Where a device authorization is in its life. -/
inductive Phase where
  /-- Waiting for a user to approve or deny. -/
  | pending
  /-- Approved with these permissions; waiting for the CLI to collect. -/
  | approved (perms : List Permission)
  /-- Collected by the CLI. -/
  | delivered
  /-- Denied by the user. -/
  | denied
  deriving DecidableEq, Repr

/-- One device authorization row. -/
structure Grant where
  /-- The permissions the CLI asked for. -/
  requested : List Permission
  /-- When the authorization expires. -/
  expires : Nat
  /-- Where it is in its life. -/
  phase : Phase
  deriving DecidableEq, Repr

/-- The device authorization table and the record of deliveries. -/
structure State where
  /-- The rows, by device code. -/
  devices : Map Nat Grant
  /-- The last device code issued. -/
  issued : Nat
  /-- The codes whose login has been delivered, newest first. -/
  deliveries : List Nat

/-- The state with no device authorizations. -/
def State.initial : State := { devices := Map.empty, issued := 0, deliveries := [] }

/-- The permissions an approval records: those requested that the approver's
grants allow at the requested scope. -/
def clamp (grants : List Iam.Grant) (ctx : Context) (requested : List Permission) :
    List Permission :=
  requested.filter fun permission => allow grants permission ctx

/-- One step. -/
inductive Event where
  /-- A CLI starts an authorization. -/
  | start (requested : List Permission) (clock : Nat)
  /-- A signed-in user approves, with the user's grants and the context of
  the requested scope as read by the approving transaction. -/
  | approve (code : Nat) (grants : List Iam.Grant) (ctx : Context) (clock : Nat)
  /-- A signed-in user denies a pending authorization, or an approval is
  withdrawn before the CLI collects it. -/
  | deny (code : Nat)
  /-- The CLI polls and collects an approved login. -/
  | poll (code : Nat) (clock : Nat)
  /-- Delete a finished or expired row. -/
  | prune (code : Nat) (clock : Nat)
  deriving DecidableEq, Repr

/-- Whether a phase is an approval. -/
def Phase.isApproved : Phase → Bool
  | .approved _ => true
  | _ => false

/-- A phase is an approval exactly when it carries permissions. -/
theorem Phase.isApproved_iff (phase : Phase) :
    phase.isApproved = true ↔ ∃ perms, phase = .approved perms := by
  cases phase <;> simp [Phase.isApproved]

/-- When a step may happen. -/
def Allowed (tm : Timing) (s : State) : Event → Prop
  | .start _ _ => True
  | .approve code _ _ clock =>
    match s.devices code with
    | some grant => grant.phase = .pending ∧ clock < grant.expires
    | none => False
  | .deny code =>
    match s.devices code with
    | some grant => grant.phase = .pending ∨ grant.phase.isApproved = true
    | none => False
  | .poll code clock =>
    match s.devices code with
    | some grant => (∃ perms, grant.phase = .approved perms) ∧ clock < grant.expires
    | none => False
  | .prune code clock =>
    match s.devices code with
    | some grant =>
      grant.phase = .delivered ∨ grant.phase = .denied ∨ grant.expires + tm.skew < clock
    | none => False

/-- What a step does. -/
def apply (tm : Timing) (s : State) : Event → State
  | .start requested clock =>
    { s with
      devices := s.devices.set (s.issued + 1) ⟨requested, clock + tm.deviceCode, .pending⟩
      issued := s.issued + 1 }
  | .approve code grants ctx _ =>
    match s.devices code with
    | some grant =>
      { s with
        devices := s.devices.set code
          { grant with phase := .approved (clamp grants ctx grant.requested) } }
    | none => s
  | .deny code =>
    match s.devices code with
    | some grant => { s with devices := s.devices.set code { grant with phase := .denied } }
    | none => s
  | .poll code _ =>
    match s.devices code with
    | some grant =>
      { s with
        devices := s.devices.set code { grant with phase := .delivered }
        deliveries := code :: s.deliveries }
    | none => s
  | .prune code _ => { s with devices := s.devices.erase code }

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply tm s e

/-- Why a step is refused. -/
inductive Refusal where
  /-- No authorization has this code. -/
  | unknown
  /-- The authorization has expired by this replica's clock. -/
  | expired
  /-- Approve: the authorization is no longer pending. Deny: it was already
  denied or delivered. -/
  | notPending
  /-- Poll: the authorization is still waiting for the user. -/
  | pending
  /-- Poll: the user denied the authorization. -/
  | denied
  /-- Poll: the login was already collected. -/
  | alreadyDelivered
  /-- Prune: the authorization may still be completed. -/
  | stillLive
  deriving DecidableEq, Repr

/-- Whether a step is allowed can be computed. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  cases e with
  | poll code clock =>
    simp only [Allowed]
    split
    · next grant _ =>
      exact decidable_of_iff (grant.phase.isApproved = true ∧ clock < grant.expires)
        (and_congr_left fun _ => Phase.isApproved_iff grant.phase)
    · infer_instance
  | _ => simp only [Allowed] <;> first | infer_instance | (split <;> infer_instance)

/-- The reason reported when a step is refused. -/
def reason (s : State) : Event → Refusal
  | .start _ _ => .unknown
  | .approve code _ _ _ =>
    match s.devices code with
    | none => .unknown
    | some grant => firstFailure .expired [(decide (grant.phase = .pending), .notPending)]
  | .deny code =>
    match s.devices code with
    | none => .unknown
    | some _ => .notPending
  | .poll code _ =>
    match s.devices code with
    | none => .unknown
    | some grant =>
      match grant.phase with
      | .pending => .pending
      | .denied => .denied
      | .delivered => .alreadyDelivered
      | .approved _ => .expired
  | .prune code _ =>
    match s.devices code with
    | none => .unknown
    | some _ => .stillLive

/-- Decides a step, naming a reason when it refuses. -/
def check (tm : Timing) (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed tm s e then .ok () else .error (reason s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {tm : Timing} {s : State} {e : Event} :
    check tm s e = .ok () ↔ Allowed tm s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run (tm : Timing) (s : State) (events : List Event) : List (Option Refusal) × State :=
  replay (check tm) (apply tm) s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (tm : Timing) (s : State) (events : List Event) :
    Star (Step tm) s (run tm s events).2 :=
  replay_reaches (fun _ _ => check_iff.mp) s events

variable {tm : Timing}

/-- What every reachable state satisfies. -/
structure Inv (s : State) : Prop where
  /-- Every row's code has been issued. -/
  rowsIssued : ∀ code grant, s.devices code = some grant → code ≤ s.issued
  /-- Every delivered code has been issued, and its row, if it exists, is
  marked delivered. -/
  delivered : ∀ code ∈ s.deliveries,
    code ≤ s.issued ∧ ∀ grant, s.devices code = some grant → grant.phase = .delivered
  /-- No code delivered twice. -/
  once : s.deliveries.Nodup

/-- The empty state satisfies the invariant. -/
theorem Inv.initial : Inv State.initial :=
  ⟨by simp [State.initial], by simp [State.initial], by simp [State.initial]⟩

/-- Rewriting the row of a code that has not been delivered preserves the
invariant. -/
theorem Inv.rewrite {s : State} (inv : Inv s) {code : Nat} {old new : Grant}
    (found : s.devices code = some old) (undelivered : old.phase ≠ .delivered) :
    Inv { s with devices := s.devices.set code new } := by
  refine ⟨fun other grant held => ?_, fun other mem => ⟨(inv.delivered other mem).1,
    fun grant held => ?_⟩, inv.once⟩
  · by_cases here : other = code
    · rw [here]
      exact inv.rowsIssued code old found
    · simp only [Map.set_other _ _ here] at held
      exact inv.rowsIssued other grant held
  · by_cases here : other = code
    · exact absurd ((inv.delivered other mem).2 old (here ▸ found)) undelivered
    · simp only [Map.set_other _ _ here] at held
      exact (inv.delivered other mem).2 grant held

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | start requested clock =>
    refine ⟨fun code grant held => ?_, fun code mem => ?_, inv.once⟩
    · by_cases here : code = s.issued + 1
      · exact Nat.le_of_eq here
      · simp only [apply, Map.set_other _ _ here] at held
        exact Nat.le_succ_of_le (inv.rowsIssued code grant held)
    · have bound := (inv.delivered code mem).1
      have other : code ≠ s.issued + 1 := by omega
      refine ⟨Nat.le_succ_of_le bound, fun grant held => ?_⟩
      simp only [apply, Map.set_other _ _ other] at held
      exact (inv.delivered code mem).2 grant held
  | approve code grants ctx clock =>
    cases found : s.devices code with
    | none => simp [Allowed, found] at allowed
    | some old =>
      simp only [Allowed, found] at allowed
      simp only [apply, found]
      exact inv.rewrite found (by rw [allowed.1]; simp)
  | deny code =>
    cases found : s.devices code with
    | none => simp [Allowed, found] at allowed
    | some old =>
      simp only [Allowed, found] at allowed
      simp only [apply, found]
      refine inv.rewrite found fun delivered => ?_
      rw [delivered] at allowed
      simp [Phase.isApproved] at allowed
  | poll code clock =>
    cases found : s.devices code with
    | none => simp [Allowed, found] at allowed
    | some old =>
      simp only [Allowed, found] at allowed
      obtain ⟨⟨perms, approved⟩, _⟩ := allowed
      simp only [apply, found]
      refine ⟨fun other grant held => ?_, fun other mem => ?_, ?_⟩
      · by_cases here : other = code
        · rw [here]
          exact inv.rowsIssued code old found
        · simp only [Map.set_other _ _ here] at held
          exact inv.rowsIssued other grant held
      · rcases List.mem_cons.mp mem with rfl | earlier
        · refine ⟨inv.rowsIssued _ old found, fun grant held => ?_⟩
          simp only [Map.set_same, Option.some.injEq] at held
          rw [← held]
        · refine ⟨(inv.delivered other earlier).1, fun grant held => ?_⟩
          by_cases here : other = code
          · simp only [here, Map.set_same, Option.some.injEq] at held
            rw [← held]
          · simp only [Map.set_other _ _ here] at held
            exact (inv.delivered other earlier).2 grant held
      · refine List.nodup_cons.mpr ⟨fun again => ?_, inv.once⟩
        have := (inv.delivered code again).2 old found
        rw [approved] at this
        contradiction
  | prune code clock =>
    refine ⟨fun other grant held => ?_, fun other mem => ⟨(inv.delivered other mem).1,
      fun grant held => ?_⟩, inv.once⟩
    · by_cases here : other = code
      · simp [apply, here] at held
      · simp only [apply, Map.erase_other _ here] at held
        exact inv.rowsIssued other grant held
    · by_cases here : other = code
      · simp [apply, here] at held
      · simp only [apply, Map.erase_other _ here] at held
        exact (inv.delivered other mem).2 grant held

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (inv : Inv s) (run : Star (Step tm) s t) : Inv t :=
  Star.invariant (inv := Inv) (step := Step tm) (fun _ _ held step => Inv.step held step) run inv

/-- No device grant delivers two logins, however many replicas are polled
and in whatever order. -/
theorem delivered_once {s : State} (run : Star (Step tm) State.initial s) :
    s.deliveries.Nodup :=
  (Inv.initial.reach run).once

/-- An approved grant carries only permissions that were requested and that
the approver's grants allow at the requested scope. -/
theorem approve_clamps {s : State} {code clock : Nat} {grants : List Iam.Grant} {ctx : Context}
    {grant : Grant} (found : s.devices code = some grant) :
    ∃ perms, (apply tm s (.approve code grants ctx clock)).devices code =
        some { grant with phase := .approved perms } ∧
      ∀ permission ∈ perms,
        permission ∈ grant.requested ∧ allow grants permission ctx = true := by
  refine ⟨clamp grants ctx grant.requested, by simp [apply, found], fun permission mem => ?_⟩
  simpa [clamp] using mem

/-- A delivery is of an approved grant, before its expiry on the polled
replica's clock. -/
theorem poll_before_expiry {s : State} {code clock : Nat}
    (allowed : Allowed tm s (.poll code clock)) :
    ∃ grant perms, s.devices code = some grant ∧ grant.phase = .approved perms ∧
      clock < grant.expires := by
  cases found : s.devices code with
  | none => simp [Allowed, found] at allowed
  | some grant =>
    simp only [Allowed, found] at allowed
    obtain ⟨⟨perms, approved⟩, unexpired⟩ := allowed
    exact ⟨grant, perms, rfl, approved, unexpired⟩

/-- The code has been issued and, if its row exists, is denied. -/
def Denied (s : State) (code : Nat) : Prop :=
  code ≤ s.issued ∧ ∀ grant, s.devices code = some grant → grant.phase = .denied

/-- A denied authorization stays denied across any allowed step. -/
theorem denied_step {s : State} {e : Event} {code : Nat} (allowed : Allowed tm s e)
    (denied : Denied s code) : Denied (apply tm s e) code := by
  obtain ⟨issued, is⟩ := denied
  have fresh : code ≠ s.issued + 1 := by omega
  have rewritten : ∀ (target : Nat) (old new : Grant), s.devices target = some old →
      old.phase ≠ .denied →
      Denied { s with devices := s.devices.set target new } code := by
    intro target old new found differs
    refine ⟨issued, fun grant held => ?_⟩
    by_cases here : code = target
    · exact absurd (is old (here ▸ found)) differs
    · simp only [Map.set_other _ _ here] at held
      exact is grant held
  cases e with
  | start requested clock =>
    refine ⟨Nat.le_succ_of_le issued, fun grant held => ?_⟩
    simp only [apply, Map.set_other _ _ fresh] at held
    exact is grant held
  | approve target grants ctx clock =>
    cases found : s.devices target with
    | none => simp [Allowed, found] at allowed
    | some old =>
      simp only [Allowed, found] at allowed
      simp only [apply, found]
      exact rewritten target old _ found (by rw [allowed.1]; simp)
  | deny target =>
    cases found : s.devices target with
    | none => simp [Allowed, found] at allowed
    | some old =>
      simp only [Allowed, found] at allowed
      simp only [apply, found]
      refine rewritten target old _ found fun denied => ?_
      rw [denied] at allowed
      simp [Phase.isApproved] at allowed
  | poll target clock =>
    cases found : s.devices target with
    | none => simp [Allowed, found] at allowed
    | some old =>
      simp only [Allowed, found] at allowed
      obtain ⟨⟨perms, approved⟩, _⟩ := allowed
      simp only [apply, found]
      exact rewritten target old _ found (by rw [approved]; simp)
  | prune target clock =>
    refine ⟨issued, fun grant held => ?_⟩
    by_cases here : code = target
    · simp [apply, here] at held
    · simp only [apply, Map.erase_other _ here] at held
      exact is grant held

/-- A denied authorization is never delivered: after any run, a poll for it
is refused. -/
theorem denied_never_delivers {s t : State} {code : Nat} (run : Star (Step tm) s t)
    (denied : Denied s code) (clock : Nat) : ¬ Allowed tm t (.poll code clock) := by
  have still : Denied t code := by
    induction run with
    | refl => exact denied
    | tail _ step ih =>
      obtain ⟨e, allowed, rfl⟩ := step
      exact denied_step allowed ih
  intro allowed
  obtain ⟨grant, perms, found, approved, _⟩ := poll_before_expiry allowed
  have := still.2 grant found
  rw [approved] at this
  contradiction

/-- Every device authorization can be pruned: some clock reading is past its
expiry by more than the skew bound. -/
theorem device_can_be_removed {s : State} {code : Nat} {grant : Grant}
    (found : s.devices code = some grant) :
    CanReach (Step tm) (fun t => t.devices code = none) s :=
  .after ⟨.prune code (grant.expires + tm.skew + 1), by simp [Allowed, found], rfl⟩
    (.now (by simp [apply]))

end Hub.Iam.Device

namespace Hub.Iam.Passkey

/-! ## Passkey counters -/

/-- The last signature counter accepted for each passkey. -/
structure State where
  /-- The stored counters, by credential. -/
  counters : Map Nat Nat

/-- The state with no passkeys. -/
def State.initial : State := { counters := Map.empty }

/-- One step. -/
inductive Event where
  /-- Register a passkey with its initial counter. -/
  | register (credential counter : Nat)
  /-- Accept an assertion that reports `counter`. -/
  | assert (credential counter : Nat)
  deriving DecidableEq, Repr

/-- Whether an assertion's counter is acceptable against the stored one: it
is greater, or the authenticator has no counter and both are zero. -/
def advances (stored counter : Nat) : Bool :=
  decide (stored < counter) || (decide (stored = 0) && decide (counter = 0))

/-- When a step may happen. The comparison of an assertion is the predicate
of the statement that writes the new counter. -/
def Allowed (s : State) : Event → Prop
  | .register credential _ => s.counters credential = none
  | .assert credential counter =>
    match s.counters credential with
    | some stored => advances stored counter = true
    | none => False

/-- What a step does. -/
def apply (s : State) : Event → State
  | .register credential counter => { counters := s.counters.set credential counter }
  | .assert credential counter => { counters := s.counters.set credential counter }

/-- One step of the system. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-- Why a step is refused. -/
inductive Refusal where
  /-- Register: the credential is already registered. -/
  | alreadyRegistered
  /-- Assert: the credential is not registered. -/
  | unknown
  /-- Assert: the counter did not advance; the authenticator may be cloned. -/
  | counterRegressed
  deriving DecidableEq, Repr

/-- Whether a step is allowed can be computed. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> simp only [Allowed] <;> first | infer_instance | (split <;> infer_instance)

/-- The reason reported when a step is refused. -/
def reason (s : State) : Event → Refusal
  | .register _ _ => .alreadyRegistered
  | .assert credential _ => if (s.counters credential).isSome then .counterRegressed else .unknown

/-- Decides a step, naming a reason when it refuses. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed s e then .ok () else .error (reason s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {s : State} {e : Event} : check s e = .ok () ↔ Allowed s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run (s : State) (events : List Event) : List (Option Refusal) × State :=
  replay check apply s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (s : State) (events : List Event) : Star Step s (run s events).2 :=
  replay_reaches (fun _ _ => check_iff.mp) s events

/-- A stored counter never decreases in a step, and its credential stays
registered. -/
theorem counter_step {s t : State} (step : Step s t) {credential stored : Nat}
    (found : s.counters credential = some stored) :
    ∃ later, t.counters credential = some later ∧ stored ≤ later := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | register target counter =>
    have other : credential ≠ target := fun same => by
      simp only [Allowed] at allowed
      rw [same, allowed] at found
      contradiction
    exact ⟨stored, by simp [apply, Map.set_other _ _ other, found], Nat.le_refl _⟩
  | assert target counter =>
    by_cases here : credential = target
    · refine ⟨counter, by simp [apply, here], ?_⟩
      simp only [Allowed, ← here, found, advances, Bool.or_eq_true, Bool.and_eq_true,
        decide_eq_true_eq] at allowed
      omega
    · exact ⟨stored, by simp [apply, Map.set_other _ _ here, found], Nat.le_refl _⟩

/-- A stored counter never decreases across any run. -/
theorem counter_monotone {s t : State} (run : Star Step s t) {credential stored : Nat}
    (found : s.counters credential = some stored) :
    ∃ later, t.counters credential = some later ∧ stored ≤ later := by
  induction run with
  | refl => exact ⟨stored, found, Nat.le_refl _⟩
  | tail _ step ih =>
    obtain ⟨middle, held, le⟩ := ih
    obtain ⟨later, final, more⟩ := counter_step step held
    exact ⟨later, final, Nat.le_trans le more⟩

/-- A cloned authenticator is detected. Once an assertion with a positive
counter has been accepted, no assertion with that counter or a smaller one is
accepted again, in any later state. An original and its clone count up from
the same value, so whichever is used second, at a count the other has already
reached, is refused. -/
theorem clone_detected {s t : State} (run : Star Step s t) {credential accepted : Nat}
    (found : s.counters credential = some accepted) (positive : 0 < accepted) {counter : Nat}
    (behind : counter ≤ accepted) : ¬ Allowed t (.assert credential counter) := by
  obtain ⟨later, held, le⟩ := counter_monotone run found
  simp only [Allowed, held, advances, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]
  omega

/-- The stored counter is 5. The original authenticator asserts 7 and a
clone asserts 6. Two replicas each compare against the 5 they read and both
accept; unconditional writes in the order 7, 6 leave 6 stored: the clone was
accepted and the counter went backwards. With the comparison in the writing
statement, the clone's assertion is refused once 7 is stored. -/
theorem unconditional_update_hides_clone :
    advances 5 7 = true ∧ advances 5 6 = true ∧
      ((apply (apply ⟨Map.empty.set 1 5⟩ (.assert 1 7)) (.assert 1 6)).counters 1 = some 6) ∧
      ¬ Allowed (apply ⟨Map.empty.set 1 5⟩ (.assert 1 7)) (.assert 1 6) := by
  decide

end Hub.Iam.Passkey
