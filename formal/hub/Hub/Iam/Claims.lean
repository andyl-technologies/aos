import Hub.Clock
import Hub.Iam.Replay
import Hub.Iam.Timing
import Hub.Sql.Guard

/-!
# Upgrading the claims format

An access JWT is minted by one replica and read by another, possibly minutes
later and possibly running a different release. The claims inside it have a
format, and the format changes: scopes went from paths to stable identities,
and will change again. This module specifies how a fleet moves from one
format to the next without any replica reading a JWT in a format it was not
written in, and without the move itself refusing a JWT that is still valid.

## The protocol

**A JWT names its format.** The claims carry a format version, under the
signature. A version's encoding never changes once released: a version number
means one codec for ever.

**A replica reads only versions it knows, each with that version's codec.**
A replica holds a set of accepted versions. It decodes a JWT with the codec
of the version *the JWT names*, and only if that version is in its set.
Anything else is refused (`read`). It never decodes with "its own" format.

**One fleet-wide setting says which version is minted.** Every replica mints
in that version, and the fleet registry records, per version, the latest
expiry of any JWT minted in it.

**A rolling upgrade is three separate changes.**

1. *Learn.* Deploy a release that accepts the new version as well as the old,
   replica by replica. Nothing mints it yet.
2. *Switch.* Once every serving replica accepts the new version, change the
   minting setting (`setMinting`). The guard is exactly that condition.
3. *Forget.* A replica may drop a version when it is not the one being minted
   and every JWT ever minted in it expired more than the skew bound ago by
   the replica's own clock (`forget`). Until then the release keeps the old
   codec.

**A replica starts serving only when it can read everything outstanding.**
`start` requires the replica to accept the version being minted and every
version that still has a JWT not yet expired by more than the skew bound.

## Design decisions

**Mixed fleets fail closed.** A replica that does not know a JWT's version
refuses it. It does not guess, fall back, or try each codec in turn
(`mixed_fleet_fails_closed`). A reader that ignores the version field and
decodes with its own format turns one principal's claims into different
claims (`blind_reader_misreads`).

**The switch waits for the fleet.** Fail-closed is safe and is still an
outage: minting a version some serving replica does not accept means that
replica refuses every fresh JWT (`early_switch_refuses_fresh`). With the
guard, a JWT is readable by every serving replica at the moment it is minted
(`fresh_jwt_read_everywhere`).

**Forgetting waits for expiry.** Dropping the old version the moment the
switch is made refuses every client still holding a JWT minted a minute
before (`early_forget_drops_valid_jwt`). With the guard, a serving replica
reads every JWT that is unexpired by its own clock, correctly, at every point
of the rollout (`valid_jwt_stays_readable`); the rollout is invisible to
clients. The skew margin makes the forgotten JWTs expired on every other
replica's clock as well (`forgotten_expired_everywhere`), so no replica is
still vouching for a JWT that another has stopped reading.

**Replacing the accepted version is not an upgrade.** A release that accepts
only the new version, deployed over one that accepts only the old, refuses
every outstanding JWT on the replicas that have it and every new one on the
replicas that do not (`replacing_release_drops_tokens`). Each release in a
rolling upgrade accepts both.

**The unhealthy rollout is still safe.** Nothing above is needed for safety.
If an operator forces a release out early, loses the registry, or runs
clocks outside the bound, replicas refuse what they cannot read
(`mixed_fleet_fails_closed`) and never read it wrongly
(`read_minted_exact`). Those two theorems have no hypothesis about the
fleet's state.

## What backs each guard

* `setMinting`, `start`, `forget`: the fleet registry
  (`Hub.Lifecycle.Versions`) records what each serving replica accepts, the
  version being minted, and the latest expiry minted per version. Each of the
  three compares and advances the registry's version, so a replica cannot
  start serving, and a version cannot be dropped, between another's check and
  its write.
* `mint`: reads the minting setting and raises that version's latest expiry
  in the registry in the minting statement. The model keeps every minted JWT
  (`State.minted`); only the largest expiry per version is ever consulted.

## Assumptions

* `Codec.Valid`: decoding a version's encoding of some claims gives those
  claims back. Different versions may decode the same bytes differently;
  nothing is assumed across versions.
* The version field is under the JWT's signature, so the version a replica
  reads is the version the JWT was minted in.
* A replica's clock does not run backwards (each reading it supplies is at
  least its last). `forgotten_expired_everywhere` additionally takes two
  clocks agreeing within the window's skew bound, which the deployed window
  takes from `Hub.Clock.Skew.standard`.

## Theorems

* `guards_backed`: every guard is backed.
* `Window.standard_matches`: the deployed window is the access-JWT lifetime
  and the platform skew bound.
* `check_iff`, `run_reaches`: the executable check decides the guard, and a
  replay takes only steps of the protocol.
* `read_minted_exact`: a replica that reads a minted JWT obtains exactly the
  claims it was minted with, in every state and for every replica.
* `mixed_fleet_fails_closed`: a replica that does not accept a JWT's version
  refuses it.
* `read_needs_version`: a JWT that is read names a version the replica
  accepts.
* `Inv.initial`, `Inv.step`, `Inv.reach`: every serving replica accepts the
  version being minted.
* `fresh_jwt_read_everywhere`: a JWT minted now is read correctly by every
  serving replica.
* `Kept.initial`, `Kept.step`, `Healthy.reach`: every serving replica accepts
  the version of every JWT that is not expired by more than the skew bound on
  its clock.
* `covers_mem`, `lapsed_later`: what the coverage check says of one JWT, and
  that a lapsed JWT stays lapsed.
* `valid_jwt_stays_readable`: in a healthy rollout a serving replica reads,
  correctly, every JWT that is unexpired by its own clock.
* `forgotten_expired_everywhere`: a JWT whose version a serving replica has
  dropped is expired on every clock within the skew bound of that replica's.
* `switch_when_fleet_ready`: the switch is allowed as soon as every serving
  replica accepts the new version.
* `learn_always_allowed`: a replica can always be taught a version.
* `le_sum`: a member of a list is at most the list's sum.
* `old_version_can_be_forgotten`: after the switch there is a clock reading
  from which a replica may drop the old version; no format is kept for ever.
* `doubled_valid`: the example codec is a valid one.
* `blind_reader_misreads`: a reader that ignores the version field reads
  different claims than were minted.
* `early_switch_refuses_fresh`: switching before the fleet is ready makes a
  serving replica refuse a fresh JWT.
* `early_forget_drops_valid_jwt`: dropping a version before its JWTs expire
  refuses a valid JWT; the guard refuses the drop until they have.
* `replacing_release_drops_tokens`: a release that replaces the accepted
  version refuses JWTs the overlapping release reads.
-/

namespace Hub.Iam.Claims

/-! ## Codecs -/

/-- The encodings of every claims format version. Claims and encoded bytes
are both numbers here; only the round trip matters. -/
structure Codec where
  /-- The bytes of some claims in a version. -/
  encode : Nat → Nat → Nat
  /-- The claims some bytes denote in a version, if any. -/
  decode : Nat → Nat → Option Nat

/-- What a codec must satisfy: each version decodes its own encoding. -/
def Codec.Valid (codec : Codec) : Prop :=
  ∀ version claims, codec.decode version (codec.encode version claims) = some claims

/-- A JWT as it travels: the version it names and its encoded claims. -/
structure Jwt where
  /-- The format version the JWT names. -/
  version : Nat
  /-- The encoded claims. -/
  payload : Nat
  deriving DecidableEq, Repr

/-- A JWT as it was minted. -/
structure Minted where
  /-- The version it was minted in. -/
  version : Nat
  /-- The claims it was minted with. -/
  claims : Nat
  /-- The reading at which it expires: a verifier accepts it while its own
  clock reads less. -/
  expires : Nat
  deriving DecidableEq, Repr

/-- The wire form of a minted JWT. -/
def wire (codec : Codec) (minted : Minted) : Jwt :=
  { version := minted.version, payload := codec.encode minted.version minted.claims }

/-- The two durations the protocol depends on, in seconds. -/
structure Window where
  /-- How long a JWT is valid after it is minted. -/
  lifetime : Nat
  /-- The bound on the disagreement between two replicas' clocks. -/
  skew : Nat
  deriving DecidableEq, Repr

/-- The deployed window. -/
def Window.standard : Window :=
  { lifetime := Timing.standard.accessJwt, skew := Clock.Skew.standard.bound }

/-- The deployed window is one hour and five seconds. -/
theorem Window.standard_matches : Window.standard = ⟨3600, 5⟩ := by
  decide

/-! ## State -/

/-- One replica. -/
structure Replica where
  /-- The replica's identifier. -/
  id : Nat
  /-- The format versions its release accepts. -/
  accepts : List Nat
  /-- Whether it serves requests. -/
  serving : Bool
  /-- The last reading of its clock that it supplied. -/
  clock : Nat
  deriving DecidableEq, Repr

/-- The fleet. -/
structure State where
  /-- The replicas. -/
  replicas : List Replica
  /-- The version every replica mints. -/
  minting : Nat
  /-- Every JWT minted so far, newest first. -/
  minted : List Minted
  deriving DecidableEq, Repr

/-- A fleet of one serving replica on the given version. -/
def State.initial (version : Nat) : State :=
  { replicas := [⟨0, [version], true, 0⟩], minting := version, minted := [] }

/-- What a replica makes of a JWT: the claims, decoded with the codec of the
version the JWT names, if the replica accepts that version; otherwise a
refusal. -/
def read (codec : Codec) (replica : Replica) (jwt : Jwt) : Option Nat :=
  if replica.accepts.contains jwt.version then codec.decode jwt.version jwt.payload else none

/-- Whether a JWT is expired by more than the skew bound at a clock reading:
no replica whose clock is within the bound still accepts it. -/
def lapsed (w : Window) (clock : Nat) (minted : Minted) : Bool :=
  decide (minted.expires + w.skew < clock)

/-- Whether a replica accepting `accepts` can read every JWT that has not
lapsed at `clock`. -/
def covers (w : Window) (s : State) (accepts : List Nat) (clock : Nat) : Bool :=
  s.minted.all fun minted => accepts.contains minted.version || lapsed w clock minted

/-- One step. -/
inductive Event where
  /-- Add a replica, not yet serving, running a release that accepts the
  given versions. -/
  | join (id : Nat) (accepts : List Nat)
  /-- A replica's release is replaced by one that also accepts `version`. -/
  | learn (id version : Nat)
  /-- A replica's release is replaced by one that no longer accepts
  `version`, at a reading of the replica's clock. -/
  | forget (id version clock : Nat)
  /-- A replica starts serving, at a reading of its clock. -/
  | start (id clock : Nat)
  /-- A replica stops serving. -/
  | stop (id : Nat)
  /-- The fleet starts minting `version`. -/
  | setMinting (version : Nat)
  /-- A serving replica mints a JWT, at a reading of its clock. -/
  | mint (claims clock : Nat)
  deriving DecidableEq, Repr

/-- The accepted versions without one. -/
def without (version : Nat) (accepts : List Nat) : List Nat :=
  accepts.filter fun known => decide (known ≠ version)

/-- When a step may happen. -/
def Allowed (w : Window) (s : State) : Event → Prop
  | .join id _ => ∀ replica ∈ s.replicas, replica.id ≠ id
  | .learn id _ => ∃ replica ∈ s.replicas, replica.id = id
  | .forget id version clock =>
    (∃ replica ∈ s.replicas, replica.id = id) ∧ version ≠ s.minting ∧
      ∀ replica ∈ s.replicas, replica.id = id →
        replica.clock ≤ clock ∧ covers w s (without version replica.accepts) clock = true
  | .start id clock =>
    (∃ replica ∈ s.replicas, replica.id = id) ∧
      ∀ replica ∈ s.replicas, replica.id = id →
        s.minting ∈ replica.accepts ∧ replica.clock ≤ clock ∧
          covers w s replica.accepts clock = true
  | .stop id => ∃ replica ∈ s.replicas, replica.id = id
  | .setMinting version =>
    ∀ replica ∈ s.replicas, replica.serving = true → version ∈ replica.accepts
  | .mint _ _ => ∃ replica ∈ s.replicas, replica.serving = true

/-- The fleet after the replica with the given identifier is changed. -/
def change (s : State) (id : Nat) (update : Replica → Replica) : State :=
  { s with replicas := s.replicas.map fun replica => if replica.id = id then update replica else replica }

/-- What a step does. -/
def apply (w : Window) (s : State) : Event → State
  | .join id accepts => { s with replicas := s.replicas ++ [⟨id, accepts, false, 0⟩] }
  | .learn id version =>
    change s id fun replica => { replica with accepts := version :: replica.accepts }
  | .forget id version clock =>
    change s id fun replica =>
      { replica with accepts := without version replica.accepts, clock := clock }
  | .start id clock => change s id fun replica => { replica with serving := true, clock := clock }
  | .stop id => change s id fun replica => { replica with serving := false }
  | .setMinting version => { s with minting := version }
  | .mint claims clock => { s with minted := ⟨s.minting, claims, clock + w.lifetime⟩ :: s.minted }

/-- One step of the system. -/
def Step (w : Window) (s t : State) : Prop :=
  ∃ e, Allowed w s e ∧ t = apply w s e

/-- The guards of the transitions and what backs each. -/
def guards : List Sql.GuardDecl :=
  [{ transition := "setMinting", guard := "every serving replica accepts the version",
     backing := .sharedGuardRow, row := "the fleet registry's version" },
   { transition := "start",
     guard := "the replica accepts the version being minted and every version not yet lapsed",
     backing := .sharedGuardRow, row := "the fleet registry's version" },
   { transition := "forget",
     guard := "the version is not being minted and every JWT minted in it has lapsed",
     backing := .sharedGuardRow, row := "the fleet registry's version" },
   { transition := "join", guard := "the replica identifier is new",
     backing := .uniqueKey, row := "the fleet registry's replica key" },
   { transition := "mint", guard := "the version is the fleet's minting version",
     backing := .sharedGuardRow, row := "the fleet registry's version" }]

/-- Every guard is backed. -/
theorem guards_backed : Sql.allBacked guards = true := by
  decide

/-- Why a step is refused. -/
inductive Refusal where
  /-- Join: the replica identifier is in use. -/
  | replicaExists
  /-- No replica has this identifier. -/
  | noSuchReplica
  /-- Forget: the version is the one being minted. -/
  | stillMinted
  /-- Forget or start: the reading is behind the replica's last one. -/
  | clockBehind
  /-- Forget or start: a JWT that has not lapsed is in a version the replica
  would not accept. -/
  | outstanding
  /-- Start: the replica does not accept the version being minted. -/
  | notReady
  /-- Set minting: some serving replica does not accept the version. -/
  | fleetNotReady
  /-- Mint: no replica is serving. -/
  | noServingReplica
  deriving DecidableEq, Repr

/-- Whether a step is allowed can be computed. -/
instance (w : Window) (s : State) (e : Event) : Decidable (Allowed w s e) := by
  cases e <;> simp only [Allowed] <;> infer_instance

/-- The replicas with the given identifier. -/
def named (s : State) (id : Nat) : List Replica :=
  s.replicas.filter fun replica => decide (replica.id = id)

/-- The reason reported when a step is refused. -/
def reason (s : State) : Event → Refusal
  | .join _ _ => .replicaExists
  | .learn _ _ => .noSuchReplica
  | .forget id version clock =>
    firstFailure .outstanding
      [(!(named s id).isEmpty, .noSuchReplica), (decide (version ≠ s.minting), .stillMinted),
       ((named s id).all fun replica => decide (replica.clock ≤ clock), .clockBehind)]
  | .start id clock =>
    firstFailure .outstanding
      [(!(named s id).isEmpty, .noSuchReplica),
       ((named s id).all fun replica => replica.accepts.contains s.minting, .notReady),
       ((named s id).all fun replica => decide (replica.clock ≤ clock), .clockBehind)]
  | .stop _ => .noSuchReplica
  | .setMinting _ => .fleetNotReady
  | .mint _ _ => .noServingReplica

/-- Decides a step, naming a reason when it refuses. -/
def check (w : Window) (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed w s e then .ok () else .error (reason s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {w : Window} {s : State} {e : Event} :
    check w s e = .ok () ↔ Allowed w s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run (w : Window) (s : State) (events : List Event) : List (Option Refusal) × State :=
  replay (check w) (apply w) s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (w : Window) (s : State) (events : List Event) :
    Star (Step w) s (run w s events).2 :=
  replay_reaches (fun _ _ => check_iff.mp) s events

/-! ## No JWT is read in another format -/

/-- A replica that reads a minted JWT obtains exactly the claims it was minted
with. This holds for every replica, whatever versions it accepts, in every
state of every fleet: the only way to obtain claims is through the codec of
the version the JWT names. -/
theorem read_minted_exact {codec : Codec} (valid : codec.Valid) (replica : Replica)
    (minted : Minted) {claims : Nat} (got : read codec replica (wire codec minted) = some claims) :
    claims = minted.claims := by
  unfold read at got
  split at got
  · simp only [wire] at got
    rw [valid] at got
    exact (Option.some.inj got).symm
  · contradiction

/-- A replica that does not accept a JWT's version refuses it. -/
theorem mixed_fleet_fails_closed (codec : Codec) {replica : Replica} {jwt : Jwt}
    (unknown : jwt.version ∉ replica.accepts) : read codec replica jwt = none := by
  simp [read, unknown]

/-- A JWT that a replica reads names a version the replica accepts. -/
theorem read_needs_version {codec : Codec} {replica : Replica} {jwt : Jwt} {claims : Nat}
    (got : read codec replica jwt = some claims) : jwt.version ∈ replica.accepts := by
  unfold read at got
  split at got
  · next known => simpa using known
  · contradiction

/-! ## The fleet is always ready for what it mints -/

variable {w : Window}

/-- Every serving replica accepts the version being minted. -/
def Inv (s : State) : Prop :=
  ∀ replica ∈ s.replicas, replica.serving = true → s.minting ∈ replica.accepts

/-- A one-replica fleet satisfies the invariant. -/
theorem Inv.initial (version : Nat) : Inv (State.initial version) := by
  intro replica mem _
  simp only [State.initial, List.mem_singleton] at mem
  rw [mem]
  simp [State.initial]

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step w s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | join id accepts =>
    intro replica mem serving
    simp only [apply, List.mem_append, List.mem_singleton] at mem
    rcases mem with old | new
    · exact inv replica old serving
    · rw [new] at serving
      cases serving
  | learn id version =>
    intro replica mem serving
    simp only [apply, change, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    by_cases hit : old.id = id
    · simp only [hit, ite_true] at serving ⊢
      exact List.mem_cons_of_mem _ (inv old held serving)
    · simp only [hit, ite_false] at serving ⊢
      exact inv old held serving
  | forget id version clock =>
    intro replica mem serving
    simp only [apply, change, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    by_cases hit : old.id = id
    · simp only [hit, ite_true] at serving ⊢
      exact List.mem_filter.mpr
        ⟨inv old held serving, by simpa using fun same => allowed.2.1 same.symm⟩
    · simp only [hit, ite_false] at serving ⊢
      exact inv old held serving
  | start id clock =>
    intro replica mem serving
    simp only [apply, change, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    by_cases hit : old.id = id
    · simp only [hit, ite_true]
      exact (allowed.2 old held hit).1
    · simp only [hit, ite_false] at serving ⊢
      exact inv old held serving
  | stop id =>
    intro replica mem serving
    simp only [apply, change, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    by_cases hit : old.id = id
    · simp [hit] at serving
    · simp only [hit, ite_false] at serving ⊢
      exact inv old held serving
  | setMinting version => exact fun replica mem serving => allowed replica mem serving
  | mint claims clock => exact inv

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (inv : Inv s) (run : Star (Step w) s t) : Inv t :=
  Star.invariant (inv := Inv) (step := Step w) (fun _ _ held step => Inv.step held step) run inv

/-- A JWT minted now is read, correctly, by every serving replica: an upgrade
in progress refuses no fresh JWT anywhere. -/
theorem fresh_jwt_read_everywhere {codec : Codec} (valid : codec.Valid) {s : State} (inv : Inv s)
    (claims expires : Nat) {replica : Replica} (mem : replica ∈ s.replicas)
    (serving : replica.serving = true) :
    read codec replica (wire codec ⟨s.minting, claims, expires⟩) = some claims := by
  have known := inv replica mem serving
  simp [read, wire, known, valid s.minting claims]

/-! ## No valid JWT becomes unreadable -/

/-- Every serving replica accepts the version of every JWT that has not lapsed
at the replica's last clock reading. -/
def Kept (w : Window) (s : State) : Prop :=
  ∀ replica ∈ s.replicas, replica.serving = true →
    ∀ minted ∈ s.minted, minted.version ∈ replica.accepts ∨ lapsed w replica.clock minted = true

/-- A new fleet has minted nothing. -/
theorem Kept.initial (w : Window) (version : Nat) : Kept w (State.initial version) := by
  intro replica _ _ minted mem
  simp [State.initial] at mem

/-- What `covers` says of one JWT. -/
theorem covers_mem {s : State} {accepts : List Nat} {clock : Nat}
    (covered : covers w s accepts clock = true) {minted : Minted} (mem : minted ∈ s.minted) :
    minted.version ∈ accepts ∨ lapsed w clock minted = true := by
  have one := List.all_eq_true.mp covered minted mem
  simpa using one

/-- A JWT that has lapsed at one reading has lapsed at every later one. -/
theorem lapsed_later {clock later : Nat} {minted : Minted} (was : lapsed w clock minted = true)
    (after : clock ≤ later) : lapsed w later minted = true := by
  simp only [lapsed, decide_eq_true_eq] at was ⊢
  omega

/-- Every step keeps every unlapsed JWT readable by every serving replica. -/
theorem Kept.step {s t : State} (inv : Inv s) (kept : Kept w s) (step : Step w s t) :
    Kept w t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | join id accepts =>
    intro replica mem serving
    simp only [apply, List.mem_append, List.mem_singleton] at mem
    rcases mem with old | new
    · exact kept replica old serving
    · rw [new] at serving
      cases serving
  | learn id version =>
    intro replica mem serving minted issued
    simp only [apply, change, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    by_cases hit : old.id = id
    · simp only [hit, ite_true] at serving ⊢
      exact (kept old held serving minted issued).imp (List.mem_cons_of_mem _) fun gone => gone
    · simp only [hit, ite_false] at serving ⊢
      exact kept old held serving minted issued
  | forget id version clock =>
    intro replica mem serving minted issued
    simp only [apply, change, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    by_cases hit : old.id = id
    · simp only [hit, ite_true] at serving ⊢
      exact covers_mem (allowed.2.2 old held hit).2 issued
    · simp only [hit, ite_false] at serving ⊢
      exact kept old held serving minted issued
  | start id clock =>
    intro replica mem serving minted issued
    simp only [apply, change, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    by_cases hit : old.id = id
    · simp only [hit, ite_true]
      exact covers_mem (allowed.2 old held hit).2.2 issued
    · simp only [hit, ite_false] at serving ⊢
      exact kept old held serving minted issued
  | stop id =>
    intro replica mem serving
    simp only [apply, change, List.mem_map] at mem
    obtain ⟨old, held, rfl⟩ := mem
    by_cases hit : old.id = id
    · simp [hit] at serving
    · simp only [hit, ite_false] at serving ⊢
      exact kept old held serving
  | setMinting version => exact kept
  | mint claims clock =>
    intro replica mem serving minted issued
    simp only [apply, List.mem_cons] at issued
    rcases issued with rfl | old
    · exact .inl (inv replica mem serving)
    · exact kept replica mem serving minted old

/-- Both invariants hold in every state reachable from one where they do. -/
theorem Healthy.reach {s t : State} (inv : Inv s) (kept : Kept w s) (run : Star (Step w) s t) :
    Inv t ∧ Kept w t :=
  Star.invariant (inv := fun state => Inv state ∧ Kept w state) (step := Step w)
    (fun _ _ held step => ⟨Inv.step held.1 step, Kept.step held.1 held.2 step⟩) run ⟨inv, kept⟩

/-- In a healthy rollout a serving replica reads, correctly, every JWT that is
unexpired by its own clock, at every point: learning, switching, and
forgetting refuse no valid JWT. `now` is any reading of the replica's clock at
or after its last recorded one. -/
theorem valid_jwt_stays_readable {codec : Codec} (valid : codec.Valid) {s : State}
    (kept : Kept w s) {replica : Replica} (mem : replica ∈ s.replicas)
    (serving : replica.serving = true) {minted : Minted} (issued : minted ∈ s.minted)
    {now : Nat} (later : replica.clock ≤ now) (unexpired : now < minted.expires) :
    read codec replica (wire codec minted) = some minted.claims := by
  rcases kept replica mem serving minted issued with known | gone
  · simp [read, wire, known, valid minted.version minted.claims]
  · simp only [lapsed, decide_eq_true_eq] at gone
    omega

/-- A JWT whose version a serving replica does not accept is expired on every
clock within the skew bound of that replica's: no other replica still accepts
a JWT this one has stopped reading. -/
theorem forgotten_expired_everywhere {s : State} (kept : Kept w s) {replica : Replica}
    (mem : replica ∈ s.replicas) (serving : replica.serving = true) {minted : Minted}
    (issued : minted ∈ s.minted) (dropped : minted.version ∉ replica.accepts) {other : Nat}
    (agree : Clock.Agree ⟨w.skew⟩ replica.clock other) : minted.expires < other := by
  rcases kept replica mem serving minted issued with known | gone
  · exact absurd known dropped
  · simp only [lapsed, decide_eq_true_eq] at gone
    have ⟨ahead, _⟩ := agree
    simp only at ahead
    omega

/-! ## The rollout can always proceed -/

/-- The switch is allowed as soon as every serving replica accepts the new
version; nothing else can hold it back. -/
theorem switch_when_fleet_ready {s : State} {version : Nat}
    (ready : ∀ replica ∈ s.replicas, replica.serving = true → version ∈ replica.accepts) :
    Allowed w s (.setMinting version) :=
  ready

/-- A replica can always be taught a version, and then accepts it. -/
theorem learn_always_allowed {s : State} {replica : Replica} (mem : replica ∈ s.replicas)
    (version : Nat) :
    Allowed w s (.learn replica.id version) ∧
      ∀ changed ∈ (apply w s (.learn replica.id version)).replicas, changed.id = replica.id →
        version ∈ changed.accepts := by
  refine ⟨⟨replica, mem, rfl⟩, fun changed held named => ?_⟩
  simp only [apply, change, List.mem_map] at held
  obtain ⟨old, _, rfl⟩ := held
  by_cases hit : old.id = replica.id
  · simp [hit]
  · simp only [hit, ite_false] at named

/-- A member of a list of numbers is at most the list's sum. -/
theorem le_sum {values : List Nat} {value : Nat} (mem : value ∈ values) : value ≤ values.sum := by
  induction values with
  | nil => cases mem
  | cons first rest ih =>
    simp only [List.sum_cons]
    rcases List.mem_cons.mp mem with rfl | later
    · omega
    · have := ih later
      omega

/-- After the switch there is a clock reading from which a replica may drop
the old version: once every JWT has lapsed, nothing holds the old format in
place. -/
theorem old_version_can_be_forgotten {s : State} {replica : Replica} (mem : replica ∈ s.replicas)
    {old : Nat} (retired : old ≠ s.minting) :
    ∃ clock, Allowed w s (.forget replica.id old clock) := by
  refine ⟨(s.replicas.map (·.clock)).sum + (s.minted.map (·.expires)).sum + w.skew + 1,
    ⟨replica, mem, rfl⟩, retired, fun other held _ => ⟨?_, ?_⟩⟩
  · have := le_sum (List.mem_map_of_mem (f := (·.clock)) held)
    omega
  · refine List.all_eq_true.mpr fun minted issued => ?_
    have := le_sum (List.mem_map_of_mem (f := (·.expires)) issued)
    simp only [lapsed, Bool.or_eq_true, decide_eq_true_eq]
    exact .inr (by omega)

/-! ## What goes wrong otherwise -/

/-- Two formats that decode the same bytes differently: version 2 writes the
claims doubled and reads the bytes halved; every other version writes and
reads the claims as they are. -/
def doubled : Codec :=
  { encode := fun version claims => if version = 2 then claims * 2 else claims
    decode := fun version bytes => if version = 2 then some (bytes / 2) else some bytes }

/-- The example codec decodes each version's own encoding. -/
theorem doubled_valid : doubled.Valid := by
  intro version claims
  by_cases two : version = 2 <;> simp [doubled, two]

/-- A reader that decodes with its own format whatever the JWT names. -/
def readBlind (codec : Codec) (own : Nat) (jwt : Jwt) : Option Nat :=
  codec.decode own jwt.payload

/-- A JWT minted in version 1 with claims 7 is read by a version-blind reader
on version 2 as claims 3: another principal's authority. The specified reader
on a replica that accepts only version 2 refuses it, and one that accepts
both reads 7. -/
theorem blind_reader_misreads :
    readBlind doubled 2 (wire doubled ⟨1, 7, 0⟩) = some 3 ∧
      read doubled ⟨0, [2], true, 0⟩ (wire doubled ⟨1, 7, 0⟩) = none ∧
      read doubled ⟨0, [2, 1], true, 0⟩ (wire doubled ⟨1, 7, 0⟩) = some 7 := by
  decide

/-- Two serving replicas on version 1; replica 1 has learned version 2 and
replica 0 has not. -/
def halfUpgraded : State :=
  (run Window.standard (State.initial 1) [.join 1 [1], .start 1 0, .learn 1 2]).2

/-- Switching while one serving replica does not accept the new version is
refused by the guard. Without the guard, that replica would refuse a JWT
minted a moment later; once it has learned the version the switch is allowed
and the fresh JWT is read everywhere. -/
theorem early_switch_refuses_fresh :
    (run Window.standard halfUpgraded [.setMinting 2]).1 = [some .fleetNotReady] ∧
      read doubled ⟨0, [1], true, 0⟩ (wire doubled ⟨2, 7, 0⟩) = none ∧
      (run Window.standard halfUpgraded [.learn 0 2, .setMinting 2]).1 = [none, none] := by
  decide

/-- One replica has learned version 2, minted a version-1 JWT at reading 100
(valid until 3700), and switched to minting version 2. -/
def switched : State :=
  (run Window.standard (State.initial 1) [.learn 0 2, .mint 7 100, .setMinting 2]).2

/-- Dropping version 1 at reading 200 is refused: the JWT minted at 100 is
valid for another 3500 seconds, and a replica without version 1 refuses it.
At 3705 the JWT has expired but not by more than the skew bound, and the drop
is still refused; at 3706 it is allowed. -/
theorem early_forget_drops_valid_jwt :
    (run Window.standard switched [.forget 0 1 200]).1 = [some .outstanding] ∧
      read doubled ⟨0, [2], true, 200⟩ (wire doubled ⟨1, 7, 3700⟩) = none ∧
      (run Window.standard switched [.forget 0 1 3705]).1 = [some .outstanding] ∧
      (run Window.standard switched [.forget 0 1 3706]).1 = [none] := by
  decide

/-- A release that accepts only version 2, deployed over one that accepted
only version 1, refuses a JWT its neighbor minted in version 1, and the
neighbor refuses what it mints. A release that accepts both reads both. -/
theorem replacing_release_drops_tokens :
    read doubled ⟨1, [2], true, 0⟩ (wire doubled ⟨1, 7, 0⟩) = none ∧
      read doubled ⟨0, [1], true, 0⟩ (wire doubled ⟨2, 7, 0⟩) = none ∧
      read doubled ⟨1, [2, 1], true, 0⟩ (wire doubled ⟨1, 7, 0⟩) = some 7 ∧
      read doubled ⟨1, [2, 1], true, 0⟩ (wire doubled ⟨2, 7, 0⟩) = some 7 := by
  decide

end Hub.Iam.Claims
