import Crucible.Core.Machine

/-!
# Session lifecycle, read-only observers, debug leases, and GDB filter (`Crucible.Control`)

Formal model of the control-plane session and debugger security boundaries in
`crates/crucible/crucible-session/src/session/commands.rs`,
`crates/crucible/crucible-control-server/src/debug_holders.rs`, and
`crates/crucible/crucible-control-server/src/debug_relay.rs`:

1. **Total `SessionLifecycle` transition table (`lifecycle_transition`)**:
   exact 4-state (`loaded`, `running`, `paused`, `stopped`) total transition
   function over all 21 `SessionCommandKind` commands matching `commands.rs`.
2. **Read-only observer non-interference**:
   read-only sessions/observers may execute only read-only inspection commands
   (`query`, `guestIntrospection`) and never mutate lifecycle or canonical state.
3. **Multi-holder `DebugController` lease exclusivity** (`debug_holders.rs`):
   one principal may register multiple independent holder IDs under one active
   `DebugControllerLease`, releasing the lease only when the final holder
   disconnects; at most one lease/client may control a session at any time.
4. **`ReadOnlyGdbFilter` strict allowlist** (`debug_relay.rs`):
   canonical read-only GDB RSP relays admit only explicitly allowlisted
   read-only packets (`?`, `g`, `p`, `m`, `x`, `H`, `T`, safe `q`,
   `QStartNoAckMode`, `Z0`/`z0`/`Z1`/`z1`, `vCont?`/`vMustReplyEmpty`/`vStopped`)
   and fail closed on every mutating or unrecognized packet.

## Theorems

* `can_reach_stopped_from_any`: from every `SessionLifecycle` state, `stopped`
  is reachable in at most one step.
* `observer_cannot_mutate_state`: under production rules, no read-only observer
  command ever alters `lifecycle` or `canonicalStateVersion`.
* `at_most_one_lease_holder`: in every reachable state, at most one active
  `DebugControllerLease` controls the session (`activeLeases.length ≤ 1`).
* `mutating_gdb_packet_rejected`: any GDB RSP packet outside `isReadOnlyGdbPacket`
  is rejected fail-closed by `machine.check`.
* `Inv.reach`, `can_reach_paused_and_leased`: safety invariant preservation and
  reachability.
* `allowSecondLease_breaks_exclusivity`: weakened-rules counterexample showing
  that admitting a second concurrent debug lease breaks exclusivity and violates
  `Inv`.
* `allowMutatingGdbPacket_corrupts_readonly`: weakened-rules counterexample
  showing that forwarding a mutating GDB packet (`M...`) corrupts read-only
  execution and violates `Inv`.
-/

namespace Crucible.Control

open Crucible

/-! ## Part 1: Total `SessionLifecycle` transition table -/

/-- Exact 4-state session lifecycle matching `LifecycleStateKind`. -/
inductive SessionLifecycle where
  | loaded
  | running
  | paused
  | stopped
  deriving DecidableEq, Repr

/-- Exact 21 session command kinds matching `SessionCommandKind`. -/
inductive SessionCommandKind where
  | start
  | continueRun
  | pause
  | stepQuantum
  | stepEvent
  | stepAssertion
  | stepTimer
  | stepDuration
  | setBreakpoint
  | removeBreakpoint
  | createSavepoint
  | fork
  | query
  | stop
  | exhaustBudget
  | attachGdb
  | debugGoto
  | debugReverseStep
  | debugReverseContinue
  | debugForkNonCanonical
  | guestIntrospection
  deriving DecidableEq, Repr

/-- Pure lifecycle-model decision for one `(state, command)` pair. -/
inductive LifecycleTransition where
  | accepted (to : SessionLifecycle)
  | rejected
  deriving DecidableEq, Repr

/-- Evaluates the exact total lifecycle transition table matching
`crucible_session::session::commands::lifecycle_transition`. -/
def lifecycle_transition (state : SessionLifecycle) (command : SessionCommandKind) :
    LifecycleTransition :=
  match state, command with
  | .loaded, .start => .accepted .paused
  | .loaded, .setBreakpoint | .loaded, .removeBreakpoint | .loaded, .query => .accepted .loaded
  | .loaded, .stop | .loaded, .exhaustBudget => .accepted .stopped
  | .loaded, _ => .rejected
  | .running, .stepQuantum | .running, .stepEvent | .running, .stepAssertion
  | .running, .stepTimer | .running, .stepDuration | .running, .guestIntrospection
  | .running, .setBreakpoint | .running, .removeBreakpoint
  | .running, .createSavepoint | .running, .query => .accepted .running
  | .running, .pause | .running, .fork | .running, .attachGdb | .running, .debugGoto
  | .running, .debugReverseStep | .running, .debugReverseContinue
  | .running, .debugForkNonCanonical => .accepted .paused
  | .running, .stop | .running, .exhaustBudget => .accepted .stopped
  | .running, .start | .running, .continueRun => .rejected
  | .paused, .continueRun | .paused, .stepQuantum | .paused, .stepEvent
  | .paused, .stepAssertion | .paused, .stepTimer | .paused, .stepDuration => .accepted .running
  | .paused, .pause | .paused, .fork | .paused, .setBreakpoint | .paused, .removeBreakpoint
  | .paused, .createSavepoint | .paused, .query | .paused, .attachGdb
  | .paused, .debugGoto | .paused, .debugReverseStep | .paused, .debugReverseContinue
  | .paused, .debugForkNonCanonical | .paused, .guestIntrospection => .accepted .paused
  | .paused, .stop | .paused, .exhaustBudget => .accepted .stopped
  | .paused, .start => .rejected
  | .stopped, .fork | .stopped, .query => .accepted .stopped
  | .stopped, _ => .rejected

/-- True for commands that are strictly read-only observer queries. -/
def isReadOnlyCommand : SessionCommandKind → Bool
  | .query | .guestIntrospection => true
  | _ => false

/-- True for commands that leave `canonicalStateVersion` unmodified. -/
def commandMutatesCanonical : SessionCommandKind → Bool
  | .query | .guestIntrospection => false
  | _ => true

/-- Single-step relation induced by `lifecycle_transition`. -/
def LifecycleStep (a b : SessionLifecycle) : Prop :=
  ∃ cmd, lifecycle_transition a cmd = .accepted b

/-- From every `SessionLifecycle` state, `.stopped` is reachable via
`lifecycle_transition`. -/
theorem can_reach_stopped_from_any (st : SessionLifecycle) :
    CanReach LifecycleStep (· = .stopped) st := by
  cases st with
  | loaded =>
    exact CanReach.after ⟨.stop, rfl⟩ (CanReach.now rfl)
  | running =>
    exact CanReach.after ⟨.stop, rfl⟩ (CanReach.now rfl)
  | paused =>
    exact CanReach.after ⟨.stop, rfl⟩ (CanReach.now rfl)
  | stopped =>
    exact CanReach.now rfl

/-! ## Part 2: Strict `ReadOnlyGdbFilter` allowlist -/

/-- True when `needle` occurs as a contiguous substring of `haystack`. -/
def containsSubstr (haystack needle : String) : Bool :=
  (haystack.splitOn needle).length > 1

/-- Exact `ReadOnlyGdbFilter` packet allowlist matching
`crucible_control_server::debug_relay::read_only_gdb_command`. -/
def isReadOnlyGdbPacket (payload : String) : Bool :=
  match payload.toList with
  | [] => true
  | c :: _ =>
    match c with
    | '?' | 'g' | 'p' | 'm' | 'x' | 'H' | 'T' => true
    | 'q' => !payload.startsWith "qRcmd," && !containsSubstr payload ":write:"
    | 'Q' => payload == "QStartNoAckMode"
    | 'Z' | 'z' =>
      payload.startsWith "Z0," || payload.startsWith "z0," ||
        payload.startsWith "Z1," || payload.startsWith "z1,"
    | 'v' =>
      payload == "vCont?" || payload == "vMustReplyEmpty" || payload == "vStopped"
    | _ => false

/-! ## Part 3: Multi-holder `DebugController` leases & unified control `StepMachine` -/

/-- Exclusive debug controller lease belonging to one client and generation. -/
structure DebugLease where
  clientId : Nat
  generation : Nat
  holders : List Nat
  deriving DecidableEq, Repr

/-- Policy knobs for the control-plane security model. -/
structure Rules where
  /-- Enforce at most one active `DebugLease` per session. -/
  enforceLeaseExclusivity : Bool := true
  /-- Enforce `ReadOnlyGdbFilter` allowlist on read-only GDB relays. -/
  enforceReadOnlyGdbFilter : Bool := true
  /-- Restrict read-only observers strictly to non-mutating commands. -/
  enforceObserverReadOnly : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set allowing a second concurrent debug controller lease. -/
def allowSecondLease : Rules := { enforceLeaseExclusivity := false }

/-- Weakened rule set bypassing the read-only GDB packet filter. -/
def allowMutatingGdbPacket : Rules := { enforceReadOnlyGdbFilter := false }

/-- Combined control-plane session and debug-relay state. -/
structure State where
  lifecycle : SessionLifecycle
  canonicalStateVersion : Nat
  activeLeases : List DebugLease
  releasedHolders : List Nat
  forwardedReadOnlyPackets : Nat
  readOnlyGdbViolations : Nat
  observerMutationViolations : Nat
  deriving DecidableEq, Repr

/-- Initial loaded session with no active debug leases. -/
def State.init (lifecycle : SessionLifecycle := .loaded) : State where
  lifecycle := lifecycle
  canonicalStateVersion := 0
  activeLeases := []
  releasedHolders := []
  forwardedReadOnlyPackets := 0
  readOnlyGdbViolations := 0
  observerMutationViolations := 0

/-- Control-plane events. -/
inductive Event where
  /-- Apply a session lifecycle command (`readOnly := true` denotes an observer). -/
  | sessionCommand (cmd : SessionCommandKind) (readOnly : Bool)
  /-- Acquire or attach a holder ID to a debug controller lease `(clientId, generation)`. -/
  | registerDebugHolder (clientId generation holderId : Nat)
  /-- Release one holder ID from the active debug controller lease. -/
  | releaseDebugHolder (clientId generation holderId : Nat)
  /-- Submit one decoded GDB RSP payload through the read-only debug relay filter. -/
  | relayReadOnlyGdb (payload : String)
  deriving DecidableEq, Repr

/-- Structured fail-closed refusals for control-plane transitions. -/
inductive Refusal where
  | lifecycleCommandRejected
  | readOnlyObserverForbidden
  | releasedHolderReused
  | leaseHeldByAnotherClient
  | unknownLeaseOrHolder
  | mutatingGdbPacketRejected
  deriving DecidableEq, Repr, BEq

/-- Removes `holderId` from a holder list. -/
def removeHolder (holderId : Nat) (hs : List Nat) : List Nat :=
  hs.filter (· != holderId)

/-- Checks whether an active lease list contains a matching `(clientId, generation)` lease. -/
def hasSameLease (leases : List DebugLease) (clientId generation : Nat) : Bool :=
  leases.any (fun l => l.clientId == clientId && l.generation == generation)

/-- Checks whether `(clientId, generation, holderId)` is currently registered. -/
def hasActiveHolder (leases : List DebugLease) (clientId generation holderId : Nat) : Bool :=
  leases.any (fun l =>
    l.clientId == clientId && l.generation == generation && l.holders.contains holderId)

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .sessionCommand cmd readOnly =>
    (match lifecycle_transition s.lifecycle cmd with
     | .accepted _ => True
     | .rejected => False) ∧
      (readOnly = false ∨ rules.enforceObserverReadOnly = false ∨ isReadOnlyCommand cmd = true)
  | .registerDebugHolder clientId generation _holderId =>
    s.releasedHolders.contains _holderId = false ∧
      (s.activeLeases = [] ∨
        hasSameLease s.activeLeases clientId generation = true ∨
        rules.enforceLeaseExclusivity = false)
  | .releaseDebugHolder clientId generation holderId =>
    hasActiveHolder s.activeLeases clientId generation holderId = true
  | .relayReadOnlyGdb payload =>
    rules.enforceReadOnlyGdbFilter = false ∨ isReadOnlyGdbPacket payload = true

/-- Executable guard check matching `AllowedWith`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .sessionCommand cmd readOnly =>
    match lifecycle_transition s.lifecycle cmd with
    | .rejected => .error .lifecycleCommandRejected
    | .accepted _ =>
      if readOnly && rules.enforceObserverReadOnly && !isReadOnlyCommand cmd then
        .error .readOnlyObserverForbidden
      else .ok ()
  | .registerDebugHolder clientId generation holderId =>
    if s.releasedHolders.contains holderId then
      .error .releasedHolderReused
    else if s.activeLeases.isEmpty || hasSameLease s.activeLeases clientId generation ||
            !rules.enforceLeaseExclusivity then
      .ok ()
    else
      .error .leaseHeldByAnotherClient
  | .releaseDebugHolder clientId generation holderId =>
    if hasActiveHolder s.activeLeases clientId generation holderId then .ok ()
    else .error .unknownLeaseOrHolder
  | .relayReadOnlyGdb payload =>
    if !rules.enforceReadOnlyGdbFilter || isReadOnlyGdbPacket payload then .ok ()
    else .error .mutatingGdbPacketRejected

/-- Adds a holder to an existing matching lease, or appends a new lease. -/
def registerLeaseInList (leases : List DebugLease) (clientId generation holderId : Nat) :
    List DebugLease :=
  match leases with
  | [] => [{ clientId, generation, holders := [holderId] }]
  | l :: rest =>
    if l.clientId == clientId && l.generation == generation then
      let hs := if l.holders.contains holderId then l.holders else holderId :: l.holders
      { l with holders := hs } :: rest
    else
      l :: registerLeaseInList rest clientId generation holderId

/-- Releases a holder from its matching lease, removing the lease when its last
holder disconnects. -/
def releaseLeaseInList (leases : List DebugLease) (clientId generation holderId : Nat) :
    List DebugLease :=
  match leases with
  | [] => []
  | l :: rest =>
    if l.clientId == clientId && l.generation == generation then
      let remaining := removeHolder holderId l.holders
      if remaining.isEmpty then rest else { l with holders := remaining } :: rest
    else
      l :: releaseLeaseInList rest clientId generation holderId

/-- Pure state transition for an accepted control-plane event. -/
def apply (s : State) : Event → State
  | .sessionCommand cmd readOnly =>
    match lifecycle_transition s.lifecycle cmd with
    | .rejected => s
    | .accepted nextState =>
      let mutates := commandMutatesCanonical cmd || nextState != s.lifecycle
      { s with
        lifecycle := nextState
        canonicalStateVersion :=
          s.canonicalStateVersion + (if commandMutatesCanonical cmd then 1 else 0)
        observerMutationViolations :=
          s.observerMutationViolations + (if readOnly && mutates then 1 else 0) }
  | .registerDebugHolder clientId generation holderId =>
    { s with
      activeLeases := registerLeaseInList s.activeLeases clientId generation holderId }
  | .releaseDebugHolder clientId generation holderId =>
    { s with
      activeLeases := releaseLeaseInList s.activeLeases clientId generation holderId
      releasedHolders :=
        if s.releasedHolders.contains holderId then s.releasedHolders
        else holderId :: s.releasedHolders }
  | .relayReadOnlyGdb payload =>
    { s with
      forwardedReadOnlyPackets := s.forwardedReadOnlyPackets + 1
      readOnlyGdbViolations :=
        s.readOnlyGdbViolations + (if isReadOnlyGdbPacket payload then 0 else 1) }

/-- Soundness of `checkWith` with respect to `AllowedWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event) :
    (checkWith rules s e = .ok ()) ↔ AllowedWith rules s e := by
  cases e with
  | sessionCommand cmd readOnly =>
    simp only [checkWith, AllowedWith]
    cases htr : lifecycle_transition s.lifecycle cmd with
    | rejected => simp
    | accepted nextSt =>
      cases readOnly <;> cases rules.enforceObserverReadOnly <;> cases isReadOnlyCommand cmd <;> simp
  | registerDebugHolder clientId generation holderId =>
    simp only [checkWith, AllowedWith]
    cases hrel : s.releasedHolders.contains holderId
    · cases hls : s.activeLeases with
      | nil => simp
      | cons l rest =>
        cases hsame : hasSameLease (l :: rest) clientId generation <;>
          cases hex : rules.enforceLeaseExclusivity <;> simp
    · simp
  | releaseDebugHolder clientId generation holderId =>
    simp only [checkWith, AllowedWith]
    cases hasActiveHolder s.activeLeases clientId generation holderId <;> simp
  | relayReadOnlyGdb payload =>
    simp only [checkWith, AllowedWith]
    cases rules.enforceReadOnlyGdbFilter <;> cases isReadOnlyGdbPacket payload <;> simp

/-- Parameterized control-plane `StepMachine`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := apply
  check := checkWith rules
  check_sound := fun s e h => (checkWith_sound rules s e).mp h

/-- Production control-plane `StepMachine`. -/
def machine : StepMachine State Event Refusal := machineWith {}

/-! ## Part 4: Safety invariants and core theorems -/

/-- Helper: releasing a holder never increases the number of active leases. -/
private theorem releaseLeaseInList_length_le (leases : List DebugLease) (c g h : Nat) :
    (releaseLeaseInList leases c g h).length ≤ leases.length := by
  induction leases with
  | nil => simp [releaseLeaseInList]
  | cons l rest ih =>
    unfold releaseLeaseInList
    by_cases hmatch : (l.clientId == c && l.generation == g) = true
    · simp only [hmatch, ↓reduceIte]
      cases (removeHolder h l.holders).isEmpty <;> simp
    · have hf : (l.clientId == c && l.generation == g) = false := by
        cases h0 : (l.clientId == c && l.generation == g) <;> simp_all
      simp only [hf, Bool.false_eq_true, ↓reduceIte, List.length_cons]
      omega

/-- Helper: registering a holder on a matching lease in a singleton list keeps length 1. -/
private theorem registerLeaseInList_singleton_same (l : DebugLease) (c g h : Nat)
    (hsame : hasSameLease [l] c g = true) :
    (registerLeaseInList [l] c g h).length = 1 := by
  simp only [hasSameLease, List.any_cons, List.any_nil, Bool.or_false] at hsame
  simp [registerLeaseInList, hsame]

/-- Global control-plane safety invariant:
1. At most one active `DebugControllerLease` controls the session (`activeLeases.length ≤ 1`).
2. Zero read-only GDB packet violations have occurred.
3. Zero read-only observer mutation violations have occurred. -/
structure Inv (s : State) : Prop where
  atMostOneLease : s.activeLeases.length ≤ 1
  noReadOnlyGdbViolations : s.readOnlyGdbViolations = 0
  noObserverMutations : s.observerMutationViolations = 0

/-- `State.init` satisfies `Inv`. -/
theorem Inv.init (lc : SessionLifecycle) : Inv (State.init lc) where
  atMostOneLease := by simp [State.init]
  noReadOnlyGdbViolations := rfl
  noObserverMutations := rfl

/-- Read-only commands never change `lifecycle` when accepted by `lifecycle_transition`. -/
theorem readOnlyCommand_preserves_lifecycle (st nextSt : SessionLifecycle) (cmd : SessionCommandKind)
    (hro : isReadOnlyCommand cmd = true)
    (hacc : lifecycle_transition st cmd = .accepted nextSt) :
    nextSt = st ∧ commandMutatesCanonical cmd = false := by
  cases cmd <;> simp [isReadOnlyCommand] at hro
  · cases st <;> simp [lifecycle_transition] at hacc <;> exact ⟨hacc.symm, rfl⟩
  · cases st <;> simp [lifecycle_transition] at hacc <;> exact ⟨hacc.symm, rfl⟩

/-- Every production control-plane step preserves `Inv`. -/
theorem Inv.step {s s' : State} {e : Event}
    (hinv : Inv s) (hallow : machine.Allowed s e) (heq : s' = machine.apply s e) : Inv s' := by
  dsimp only [machine, machineWith] at heq
  subst heq
  cases e with
  | sessionCommand cmd readOnly =>
    simp only [machine, machineWith, AllowedWith] at hallow
    rcases hallow with ⟨htr, hro⟩
    cases h : lifecycle_transition s.lifecycle cmd with
    | rejected => simp [h] at htr
    | accepted nextSt =>
      simp only [apply, h]
      cases readOnly with
      | false =>
        simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
        exact
          { atMostOneLease := hinv.atMostOneLease
            noReadOnlyGdbViolations := hinv.noReadOnlyGdbViolations
            noObserverMutations := hinv.noObserverMutations }
      | true =>
        simp only [Bool.true_eq_false, false_or] at hro
        rcases readOnlyCommand_preserves_lifecycle s.lifecycle nextSt cmd hro h with ⟨heq, hnomut⟩
        subst heq
        simp only [hnomut, bne_self_eq_false, Bool.or_false, Bool.and_false,
          Bool.false_eq_true, ↓reduceIte, Nat.add_zero]
        exact
          { atMostOneLease := hinv.atMostOneLease
            noReadOnlyGdbViolations := hinv.noReadOnlyGdbViolations
            noObserverMutations := hinv.noObserverMutations }
  | registerDebugHolder clientId generation holderId =>
    simp only [machine, machineWith, AllowedWith, Bool.true_eq_false, or_false] at hallow
    rcases hallow with ⟨_, hls⟩
    have hlen : (registerLeaseInList s.activeLeases clientId generation holderId).length ≤ 1 := by
      rcases hls with hempty | hsame
      · simp [hempty, registerLeaseInList]
      · cases hcur : s.activeLeases with
        | nil => simp [registerLeaseInList]
        | cons l rest =>
          have hbound := hinv.atMostOneLease
          rw [hcur] at hbound hsame
          cases rest with
          | nil =>
            rw [registerLeaseInList_singleton_same l clientId generation holderId hsame]
            exact Nat.le_refl 1
          | cons _ _ =>
            simp at hbound
    exact
      { atMostOneLease := hlen
        noReadOnlyGdbViolations := hinv.noReadOnlyGdbViolations
        noObserverMutations := hinv.noObserverMutations }
  | releaseDebugHolder clientId generation holderId =>
    have hle := releaseLeaseInList_length_le s.activeLeases clientId generation holderId
    have hbound := hinv.atMostOneLease
    exact
      { atMostOneLease := Nat.le_trans hle hbound
        noReadOnlyGdbViolations := hinv.noReadOnlyGdbViolations
        noObserverMutations := hinv.noObserverMutations }
  | relayReadOnlyGdb payload =>
    simp only [machine, machineWith, AllowedWith, Bool.true_eq_false, false_or] at hallow
    simp only [apply, hallow, ↓reduceIte, Nat.add_zero]
    exact
      { atMostOneLease := hinv.atMostOneLease
        noReadOnlyGdbViolations := hinv.noReadOnlyGdbViolations
        noObserverMutations := hinv.noObserverMutations }

/-- Every reachable control-plane state under production rules satisfies `Inv`. -/
theorem Inv.reach {lc : SessionLifecycle} {s : State}
    (h : Star machine.step (State.init lc) s) : Inv s :=
  Star.invariant (fun _ _ hinv ⟨_, hallow, heq⟩ => Inv.step hinv hallow heq) h (Inv.init lc)

/-- Read-only observer non-interference: any accepted read-only observer command
under production rules leaves `lifecycle` and `canonicalStateVersion` identical. -/
theorem observer_cannot_mutate_state {s s' : State} {cmd : SessionCommandKind}
    (hallow : machine.Allowed s (.sessionCommand cmd true))
    (heq : s' = machine.apply s (.sessionCommand cmd true)) :
    s'.lifecycle = s.lifecycle ∧ s'.canonicalStateVersion = s.canonicalStateVersion := by
  subst heq
  simp only [machine, machineWith, AllowedWith, Bool.true_eq_false, false_or] at hallow
  rcases hallow with ⟨htr, hro⟩
  cases h : lifecycle_transition s.lifecycle cmd with
  | rejected => simp [h] at htr
  | accepted nextSt =>
    rcases readOnlyCommand_preserves_lifecycle s.lifecycle nextSt cmd hro h with ⟨heq, hnomut⟩
    subst heq
    simp [machine, machineWith, apply, h, hnomut]

/-- Multi-holder debug lease exclusivity: in every reachable state, at most one
active `DebugControllerLease` controls the session. -/
theorem at_most_one_lease_holder {lc : SessionLifecycle} {s : State}
    (h : Star machine.step (State.init lc) s) :
    s.activeLeases.length ≤ 1 :=
  (Inv.reach h).atMostOneLease

/-- Any GDB RSP packet outside the strict read-only allowlist is rejected
fail-closed by `ReadOnlyGdbFilter`. -/
theorem mutating_gdb_packet_rejected (s : State) (payload : String)
    (hmut : isReadOnlyGdbPacket payload = false) :
    machine.check s (.relayReadOnlyGdb payload) = .error .mutatingGdbPacketRejected := by
  simp [machine, machineWith, checkWith, hmut]

/-! ## Part 5: Reachability (`CanReach`) -/

/-- From `State.init .loaded`, a session can start to `paused`, attach two holders
under one exclusive lease, forward a read-only GDB packet, and stop cleanly. -/
theorem can_reach_paused_leased_and_stopped :
    CanReach machine.step
      (fun s => s.lifecycle = .stopped ∧ s.activeLeases.length = 1 ∧ s.forwardedReadOnlyPackets = 1)
      (State.init .loaded) := by
  let s0 := State.init .loaded
  have h1 : machine.step s0 (apply s0 (.sessionCommand .start false)) :=
    ⟨.sessionCommand .start false, ⟨trivial, Or.inl rfl⟩, rfl⟩
  let s1 := apply s0 (.sessionCommand .start false)
  have h2 : machine.step s1 (apply s1 (.registerDebugHolder 1 1 10)) :=
    ⟨.registerDebugHolder 1 1 10, ⟨rfl, Or.inl rfl⟩, rfl⟩
  let s2 := apply s1 (.registerDebugHolder 1 1 10)
  have h3 : machine.step s2 (apply s2 (.registerDebugHolder 1 1 11)) :=
    ⟨.registerDebugHolder 1 1 11, ⟨rfl, Or.inr (Or.inl rfl)⟩, rfl⟩
  let s3 := apply s2 (.registerDebugHolder 1 1 11)
  have h4 : machine.step s3 (apply s3 (.relayReadOnlyGdb "g")) :=
    ⟨.relayReadOnlyGdb "g", Or.inr rfl, rfl⟩
  let s4 := apply s3 (.relayReadOnlyGdb "g")
  have h5 : machine.step s4 (apply s4 (.sessionCommand .stop false)) :=
    ⟨.sessionCommand .stop false, ⟨trivial, Or.inl rfl⟩, rfl⟩
  exact CanReach.after h1 (CanReach.after h2 (CanReach.after h3
    (CanReach.after h4 (CanReach.after h5 (CanReach.now ⟨rfl, rfl, rfl⟩)))))

/-! ## Part 6: Weakened-rule counterexamples -/

/-- Under `allowSecondLease`, two distinct clients can hold concurrent debug
controller leases on the same session, breaking exclusivity and violating `Inv`. -/
theorem allowSecondLease_breaks_exclusivity :
    ∃ s, Star (machineWith allowSecondLease).step (State.init .paused) s ∧
      s.activeLeases.length > 1 ∧ ¬ Inv s := by
  let m := machineWith allowSecondLease
  let s0 := State.init .paused
  have h1 : m.step s0 (apply s0 (.registerDebugHolder 1 1 10)) :=
    ⟨.registerDebugHolder 1 1 10, ⟨rfl, Or.inl rfl⟩, rfl⟩
  let s1 := apply s0 (.registerDebugHolder 1 1 10)
  have h2 : m.step s1 (apply s1 (.registerDebugHolder 2 1 20)) :=
    ⟨.registerDebugHolder 2 1 20, ⟨rfl, Or.inr (Or.inr rfl)⟩, rfl⟩
  let s2 := apply s1 (.registerDebugHolder 2 1 20)
  refine ⟨s2, Star.head h1 (Star.single h2), by decide, ?_⟩
  intro hinv
  have hle := hinv.atMostOneLease
  simp [s2, s1, s0, apply, registerLeaseInList, State.init] at hle

/-- Under `allowMutatingGdbPacket`, forwarding a guest-memory write packet
(`"M1000,4:deadbeef"`) succeeds on a read-only relay and violates `Inv`. -/
theorem allowMutatingGdbPacket_corrupts_readonly :
    ∃ s, Star (machineWith allowMutatingGdbPacket).step (State.init .paused) s ∧
      s.readOnlyGdbViolations > 0 ∧ ¬ Inv s := by
  let m := machineWith allowMutatingGdbPacket
  let s0 := State.init .paused
  have h1 : m.step s0 (apply s0 (.relayReadOnlyGdb "M1000,4:deadbeef")) :=
    ⟨.relayReadOnlyGdb "M1000,4:deadbeef", Or.inl rfl, rfl⟩
  let s1 := apply s0 (.relayReadOnlyGdb "M1000,4:deadbeef")
  refine ⟨s1, Star.single h1, by decide, ?_⟩
  intro hinv
  have hz := hinv.noReadOnlyGdbViolations
  exact Nat.one_ne_zero hz

end Crucible.Control
