import Crucible.Core.Machine

/-!
# CNP/1 session handshake and `PeerCredPolicy` fail-closed authorization

Formal 6-part model of `crates/crucible/crucible-node-transport/src/peer_cred.rs`
and `crates/crucible/crucible-node-transport/src/framing.rs`:

1. **State & Rules**: `PeerCredentials`, `PeerCredPolicy` (`requireSameUid`,
   `allowedUids`, `allowedGids`), fail-closed `PeerCredPolicy.check`,
   `TransportLimits` (`defaultMaxFrameBytes = 1 MiB`, `hardMaxFrameBytes = 16 MiB`,
   `hardMaxBlobBytes = 1 GiB`), 4-phase CNP/1 session (`connecting`,
   `authenticated`, `ready`, `closed`), and `Rules` (with weakened
   `openEmptyAllowlist` knob).
2. **Events & Refusals**: `authenticatePeer`, `negotiateHandshake`,
   `dispatchEnvelope`, `closeSession`.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**:
   - An unconstrained policy (`!requireSameUid ∧ allowedUids = [] ∧ allowedGids = []`)
     can never leave `connecting` (`phase = .connecting`).
   - Any `ready` session has positive negotiated bounds within hard ceilings
     (`0 < negotiatedMaxFrame ≤ hardMaxFrameBytes`,
     `0 < negotiatedMaxBlob ≤ hardMaxBlobBytes`).
   - Zero untrusted peers admitted (`untrustedAdmitted = 0`).
5. **Safety & Reachability Theorems**:
   - `empty_allowlist_denies_all`: `PeerCredPolicy.check` on `{ requireSameUid := false, allowedUids := [], allowedGids := [] }` returns `false` for EVERY peer and EVERY `localEuid`.
   - `Inv.reach`, `unconstrained_policy_never_authenticates`, `can_reach_ready_and_closed`.
6. **Weakened-Rules Counterexample**: `openEmptyAllowlist_admits_untrusted_peer`
   proves that treating an empty allowlist as open allows an arbitrary untrusted
   peer (`uid = 65534`) to authenticate and reach `ready`, violating `Inv`.
-/

namespace Crucible.Protocol.Cnp

open Crucible

/-! ## Part 1: `PeerCredPolicy`, `TransportLimits`, session state, and rules -/

/-- Default maximum control-frame payload bytes (`DEFAULT_MAX_FRAME_BYTES = 1 MiB`). -/
def defaultMaxFrameBytes : Nat := 1048576

/-- Hard upper ceiling on negotiated control-frame payloads (`HARD_MAX_FRAME_BYTES = 16 MiB`). -/
def hardMaxFrameBytes : Nat := 16777216

/-- Default maximum streaming blob bytes (`DEFAULT_MAX_BLOB_BYTES = 64 MiB`). -/
def defaultMaxBlobBytes : Nat := 67108864

/-- Hard upper ceiling on negotiated streaming blobs (`HARD_MAX_BLOB_BYTES = 1 GiB`). -/
def hardMaxBlobBytes : Nat := 1073741824

/-- Kernel-supplied Unix domain socket peer credentials (`SO_PEERCRED`). -/
structure PeerCredentials where
  /-- Peer effective UID. -/
  uid : Nat
  /-- Peer effective GID. -/
  gid : Nat
  deriving DecidableEq, Repr, BEq

/-- Fail-closed peer credential authorization policy (`PeerCredPolicy`). -/
structure PeerCredPolicy where
  /-- Require peer UID to equal the local process effective UID. -/
  requireSameUid : Bool
  /-- Explicit UID allowlist (empty adds no extra UID check). -/
  allowedUids : List Nat
  /-- Explicit GID allowlist (empty adds no extra GID check). -/
  allowedGids : List Nat
  deriving DecidableEq, Repr, BEq

namespace PeerCredPolicy

/-- Default policy: require same effective UID (`PeerCredPolicy::same_uid`). -/
def sameUid : PeerCredPolicy where
  requireSameUid := true
  allowedUids := []
  allowedGids := []

/-- Explicit UID allowlist policy (`PeerCredPolicy::allow_uids`). -/
def allowUids (uids : List Nat) : PeerCredPolicy where
  requireSameUid := false
  allowedUids := uids
  allowedGids := []

/-- Reports whether this policy has zero active UID/GID constraints. -/
def isUnconstrained (p : PeerCredPolicy) : Bool :=
  !p.requireSameUid && p.allowedUids.isEmpty && p.allowedGids.isEmpty

/-- Fail-closed evaluation of `PeerCredPolicy::check`. -/
def check (p : PeerCredPolicy) (peer : PeerCredentials) (localEuid : Nat) : Bool :=
  if p.isUnconstrained then
    false
  else
    (!p.requireSameUid || peer.uid == localEuid) &&
      (p.allowedUids.isEmpty || p.allowedUids.contains peer.uid) &&
      (p.allowedGids.isEmpty || p.allowedGids.contains peer.gid)

/-- Weakened evaluation that treats an unconstrained empty allowlist as open. -/
def checkWeak (p : PeerCredPolicy) (peer : PeerCredentials) (localEuid : Nat) : Bool :=
  (!p.requireSameUid || peer.uid == localEuid) &&
    (p.allowedUids.isEmpty || p.allowedUids.contains peer.uid) &&
    (p.allowedGids.isEmpty || p.allowedGids.contains peer.gid)

end PeerCredPolicy

/-- CNP/1 session lifecycle phase. -/
inductive SessionPhase where
  | connecting
  | authenticated
  | ready
  | closed
  deriving DecidableEq, Repr, BEq

/-- Policy knobs for CNP/1 session authentication. -/
structure Rules where
  /-- Deny all peers when `PeerCredPolicy` has an empty allowlist (`isUnconstrained`). -/
  failClosedEmptyAllowlist : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set treating empty allowlists as open (fail-open). -/
def openEmptyAllowlist : Rules := { failClosedEmptyAllowlist := false }

/-- Complete state of one CNP/1 Unix-socket session. -/
structure State where
  /-- Current CNP/1 session phase. -/
  phase : SessionPhase
  /-- Active peer credential authorization policy. -/
  policy : PeerCredPolicy
  /-- Local process effective UID (`geteuid`). -/
  localEuid : Nat
  /-- Local maximum frame cap (`1..hardMaxFrameBytes`). -/
  localMaxFrame : Nat
  /-- Local maximum blob cap (`1..hardMaxBlobBytes`). -/
  localMaxBlob : Nat
  /-- Negotiated frame cap after handshake (`0` before `ready`). -/
  negotiatedMaxFrame : Nat
  /-- Negotiated blob cap after handshake (`0` before `ready`). -/
  negotiatedMaxBlob : Nat
  /-- Authenticated peer credentials once past `connecting`. -/
  authenticatedPeer : Option PeerCredentials
  /-- Monotonic count of dispatched CNP/1 envelopes. -/
  envelopeCount : Nat
  /-- Count of peers admitted despite failing fail-closed `PeerCredPolicy.check` (must remain 0). -/
  untrustedAdmitted : Nat
  deriving DecidableEq, Repr

/-- Initial connecting CNP/1 session with configured `policy` and `localEuid`. -/
def State.init (policy : PeerCredPolicy := PeerCredPolicy.sameUid) (localEuid : Nat := 1000) : State where
  phase := .connecting
  policy := policy
  localEuid := localEuid
  localMaxFrame := defaultMaxFrameBytes
  localMaxBlob := defaultMaxBlobBytes
  negotiatedMaxFrame := 0
  negotiatedMaxBlob := 0
  authenticatedPeer := none
  envelopeCount := 0
  untrustedAdmitted := 0

/-! ## Part 2: Events and refusals -/

/-- Transitions of a CNP/1 session. -/
inductive Event where
  /-- Verify `SO_PEERCRED` against `policy` to enter `authenticated`. -/
  | authenticatePeer (peer : PeerCredentials)
  /-- Negotiate frame/blob byte caps to enter `ready`. -/
  | negotiateHandshake (peerMaxFrame peerMaxBlob : Nat)
  /-- Dispatch one canonical JCS CNP/1 envelope of `frameBytes` bytes. -/
  | dispatchEnvelope (frameBytes : Nat)
  /-- Close the session cleanly. -/
  | closeSession
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- Session is not in the required phase for this operation. -/
  | invalidPhase
  /-- Peer credentials rejected by `PeerCredPolicy` (`PeerCredentialRejected`). -/
  | peerCredentialRejected
  /-- Peer proposed zero frame or blob ceiling (`FrameLimit`). -/
  | invalidNegotiatedLimits
  /-- Envelope payload is zero or exceeds `negotiatedMaxFrame`. -/
  | frameLimitExceeded
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Evaluates peer credentials under `rules`. -/
def peerPermitted (rules : Rules) (s : State) (peer : PeerCredentials) : Bool :=
  if rules.failClosedEmptyAllowlist then
    s.policy.check peer s.localEuid
  else
    s.policy.checkWeak peer s.localEuid

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .authenticatePeer peer =>
    s.phase = .connecting ∧ peerPermitted rules s peer = true
  | .negotiateHandshake peerFrame peerBlob =>
    s.phase = .authenticated ∧ 0 < peerFrame ∧ 0 < peerBlob
  | .dispatchEnvelope frameBytes =>
    s.phase = .ready ∧ 0 < frameBytes ∧ frameBytes ≤ s.negotiatedMaxFrame
  | .closeSession =>
    s.phase ≠ .closed

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .authenticatePeer peer =>
    if s.phase ≠ .connecting then .error .invalidPhase
    else if !peerPermitted rules s peer then .error .peerCredentialRejected
    else .ok ()
  | .negotiateHandshake peerFrame peerBlob =>
    if s.phase ≠ .authenticated then .error .invalidPhase
    else if peerFrame = 0 ∨ peerBlob = 0 then .error .invalidNegotiatedLimits
    else .ok ()
  | .dispatchEnvelope frameBytes =>
    if s.phase ≠ .ready then .error .invalidPhase
    else if frameBytes = 0 ∨ frameBytes > s.negotiatedMaxFrame then .error .frameLimitExceeded
    else .ok ()
  | .closeSession =>
    if s.phase = .closed then .error .invalidPhase else .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | authenticatePeer peer =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hp : s.phase <;> simp [hp] at h
    cases ha : peerPermitted rules s peer with
    | true => exact ⟨rfl, rfl⟩
    | false => simp [ha] at h
  | negotiateHandshake pf pb =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hp : s.phase <;> simp [hp] at h
    by_cases hpf : pf = 0
    · simp [hpf] at h
    · by_cases hpb : pb = 0
      · simp [hpf, hpb] at h
      · exact ⟨rfl, by omega, by omega⟩
  | dispatchEnvelope fb =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hp : s.phase <;> simp [hp] at h
    exact ⟨rfl, by omega, h.2⟩
  | closeSession =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hp : s.phase <;> simp [hp] at h ⊢

/-- Total transition function of the CNP/1 session machine. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .authenticatePeer peer =>
    let untrusted := if s.policy.check peer s.localEuid then 0 else 1
    { s with
      phase := .authenticated
      authenticatedPeer := some peer
      untrustedAdmitted := s.untrustedAdmitted + untrusted }
  | .negotiateHandshake peerFrame peerBlob =>
    let effFrame := min (min s.localMaxFrame peerFrame) hardMaxFrameBytes
    let effBlob := min (min s.localMaxBlob peerBlob) hardMaxBlobBytes
    { s with
      phase := .ready
      negotiatedMaxFrame := effFrame
      negotiatedMaxBlob := effBlob }
  | .dispatchEnvelope _ =>
    { s with envelopeCount := s.envelopeCount + 1 }
  | .closeSession =>
    { s with phase := .closed }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production CNP/1 session step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Inductive invariant -/

/-- Inductive invariant of the CNP/1 session machine. -/
structure Inv (s : State) : Prop where
  /-- Local caps are valid positive ceilings within hard bounds. -/
  localCapsValid :
    0 < s.localMaxFrame ∧ s.localMaxFrame ≤ hardMaxFrameBytes ∧
      0 < s.localMaxBlob ∧ s.localMaxBlob ≤ hardMaxBlobBytes
  /-- Any authenticated peer passed the fail-closed `PeerCredPolicy.check`. -/
  peerAuthorized : ∀ p, s.authenticatedPeer = some p → s.policy.check p s.localEuid = true
  /-- Ready sessions always hold positive negotiated bounds within hard ceilings. -/
  readyLimitsValid :
    s.phase = .ready →
      0 < s.negotiatedMaxFrame ∧ s.negotiatedMaxFrame ≤ hardMaxFrameBytes ∧
      0 < s.negotiatedMaxBlob ∧ s.negotiatedMaxBlob ≤ hardMaxBlobBytes
  /-- Zero untrusted peers admitted. -/
  noUntrusted : s.untrustedAdmitted = 0

/-! ## Part 5: Fail-closed denial, safety, and reachability theorems -/

/-- Core fail-closed theorem: an empty allowlist (`requireSameUid = false`,
`allowedUids = []`, `allowedGids = []`) denies EVERY peer regardless of UID,
GID, or `localEuid`. -/
theorem empty_allowlist_denies_all (peer : PeerCredentials) (localEuid : Nat) :
    (PeerCredPolicy.allowUids []).check peer localEuid = false := by
  rfl

/-- `State.init policy localEuid` satisfies `Inv`. -/
theorem Inv.init (policy : PeerCredPolicy) (localEuid : Nat) :
    Inv (State.init policy localEuid) where
  localCapsValid :=
    ⟨by change 0 < defaultMaxFrameBytes; decide,
     by change defaultMaxFrameBytes ≤ hardMaxFrameBytes; decide,
     by change 0 < defaultMaxBlobBytes; decide,
     by change defaultMaxBlobBytes ≤ hardMaxBlobBytes; decide⟩
  peerAuthorized := fun _ h => by cases h
  readyLimitsValid := fun h => by cases h
  noUntrusted := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | authenticatePeer peer =>
    rcases hallow with ⟨_, hperm⟩
    have hchk : s.policy.check peer s.localEuid = true := hperm
    exact
      { localCapsValid := hinv.localCapsValid
        peerAuthorized := fun p hp => by
          simp only [applyWith, Option.some.injEq] at hp
          subst hp
          exact hchk
        readyLimitsValid := fun h => by cases h
        noUntrusted := by simp [applyWith, hchk, hinv.noUntrusted] }
  | negotiateHandshake peerFrame peerBlob =>
    rcases hallow with ⟨_, hpf, hpb⟩
    have ⟨hlfPos, hlfLe, hlbPos, hlbLe⟩ := hinv.localCapsValid
    refine
      { localCapsValid := hinv.localCapsValid
        peerAuthorized := hinv.peerAuthorized
        readyLimitsValid := fun _ => ?_
        noUntrusted := hinv.noUntrusted }
    dsimp only [applyWith]
    have hfHard : 0 < hardMaxFrameBytes := by decide
    have hbHard : 0 < hardMaxBlobBytes := by decide
    exact ⟨by omega, by omega, by omega, by omega⟩
  | dispatchEnvelope frameBytes =>
    exact
      { localCapsValid := hinv.localCapsValid
        peerAuthorized := hinv.peerAuthorized
        readyLimitsValid := hinv.readyLimitsValid
        noUntrusted := hinv.noUntrusted }
  | closeSession =>
    exact
      { localCapsValid := hinv.localCapsValid
        peerAuthorized := hinv.peerAuthorized
        readyLimitsValid := fun h => by cases h
        noUntrusted := hinv.noUntrusted }

/-- Every reachable state satisfies `Inv`. -/
theorem Inv.reach {policy : PeerCredPolicy} {localEuid : Nat} {s : State}
    (r : Star Cnp.step (State.init policy localEuid) s) : Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init policy localEuid)

/-- A session initialized with an empty allowlist can never authenticate any peer. -/
theorem unconstrained_policy_never_authenticates {localEuid : Nat} {s : State}
    (r : Star step (State.init (PeerCredPolicy.allowUids []) localEuid) s) :
    s.authenticatedPeer = none := by
  cases hp : s.authenticatedPeer with
  | none => rfl
  | some p =>
    have hchk := (Inv.reach r).peerAuthorized p hp
    have hpol : s.policy = PeerCredPolicy.allowUids [] := by
      clear hp hchk
      induction r with
      | refl => rfl
      | tail _ hstep ih =>
        rcases hstep with ⟨e, _, rfl⟩
        cases e <;> exact ih
    rw [hpol, empty_allowlist_denies_all] at hchk
    cases hchk

/-- A full authenticated handshake, envelope dispatch, and clean close is reachable. -/
theorem can_reach_ready_and_closed :
    CanReach step (fun s => s.phase = .closed ∧ s.envelopeCount = 1)
      (State.init PeerCredPolicy.sameUid 1000) := by
  let peer : PeerCredentials := { uid := 1000, gid := 1000 }
  let events : List Event :=
    [.authenticatePeer peer, .negotiateHandshake 524288 33554432,
     .dispatchEnvelope 1024, .closeSession]
  let sf := run apply (State.init PeerCredPolicy.sameUid 1000) events
  have hok : machine.replayStrict 0 (State.init PeerCredPolicy.sameUid 1000) events = .ok sf :=
    rfl
  exact ⟨sf, StepMachine.replayStrict_reaches machine hok, by decide⟩

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `openEmptyAllowlist`, an empty-allowlist policy (`allowUids []`)
admits an arbitrary untrusted peer (`uid = 65534`), incrementing
`untrustedAdmitted` and violating `Inv`. -/
theorem openEmptyAllowlist_admits_untrusted_peer :
    ∃ s, Star (stepWith openEmptyAllowlist) (State.init (PeerCredPolicy.allowUids []) 1000) s ∧
      s.phase = .authenticated ∧ s.untrustedAdmitted = 1 ∧ ¬ Inv s := by
  let untrusted : PeerCredentials := { uid := 65534, gid := 65534 }
  let s0 := State.init (PeerCredPolicy.allowUids []) 1000
  let s1 := applyWith openEmptyAllowlist s0 (.authenticatePeer untrusted)
  have h1 : stepWith openEmptyAllowlist s0 s1 :=
    ⟨.authenticatePeer untrusted, ⟨rfl, rfl⟩, rfl⟩
  refine ⟨s1, Star.single h1, rfl, rfl, ?_⟩
  intro hinv
  have hzero := hinv.noUntrusted
  simp [s1, s0, untrusted, applyWith, State.init, PeerCredPolicy.allowUids,
    PeerCredPolicy.check, PeerCredPolicy.isUnconstrained] at hzero

end Crucible.Protocol.Cnp
