import Hub.Iam.Replay
import Hub.Iam.Timing

/-!
# Browser sessions

The credential of a signed-in browser: its lifetimes, the sudo window that
destructive operations need, and the CSRF token bound to it.

## The protocol

A session row records its user, the CSRF token bound to it, when it was
created, when it was last seen, and when its user last authenticated.

* **Lifetimes.** A session is live on a replica's clock while it was seen
  within `sessionIdle` and created within `sessionAbsolute`. Use slides the
  idle window and nothing moves the creation time, so no amount of activity
  keeps a session past its absolute lifetime (`session_dies`).
* **Sudo.** Destructive operations need a session whose user authenticated
  within `sudoWindow`. Re-authentication opens the window; nothing else does
  (`sudo_recent`, `destructive_needs_sudo`).
* **CSRF.** A request that changes state must carry the CSRF token of the
  session it rides on. A token taken from any other session is refused
  (`write_needs_csrf`). The token is a function of the session secret, so it
  needs no row of its own and dies with the session.
* **Backing.** `touch` and `reauthenticate` are single-row updates whose
  predicate repeats the liveness comparison, so a session that a concurrent
  logout deleted is not resurrected. `logout` is a delete by key.
* **Retention.** A session row may be deleted once it is past either
  lifetime by more than the skew bound; no replica within the bound would
  still accept it (`prunable_dead`).

## Theorems

* `check_iff`: the executable check accepts exactly the allowed steps.
* `run_reaches`: a replay takes only steps of the protocol.
* `live_within_absolute`, `live_within_idle`: a live session
  is inside both lifetimes.
* `fixed_step`, `fixed_run`: a session's user, CSRF token, and
  creation time never change.
* `session_dies`: no session is live at or after its absolute
  lifetime, whatever happened to it in between.
* `sudo_recent`: a sudo-capable session is live and authenticated
  within the sudo window.
* `destructive_needs_sudo`, `write_needs_csrf`,
  `admit_needs_live`: what each kind of request needs.
* `login_live`, `reauthenticate_opens_sudo`: a new session is
  live and sudo-capable, and re-authentication reopens the window.
* `prunable_dead`: a prunable session is dead on every clock within
  the skew bound.
* `session_can_be_removed`: every session can be logged out.
-/

namespace Hub.Iam.Session

/-! ## Sessions -/

/-- One browser session row. -/
structure Session where
  /-- The user the session belongs to. -/
  user : Nat
  /-- The CSRF token bound to the session. -/
  csrf : Nat
  /-- When the user signed in. -/
  created : Nat
  /-- When the session was last used. -/
  lastSeen : Nat
  /-- When the user last authenticated: at sign-in or re-authentication. -/
  authenticated : Nat
  deriving DecidableEq, Repr

/-- The session table. -/
structure State where
  /-- The rows, by session identifier. -/
  sessions : Map Nat Session
  /-- The last session identifier issued. -/
  issued : Nat

/-- The state with no sessions. -/
def State.initial : State := { sessions := Map.empty, issued := 0 }

/-- Whether a session is valid on a replica's clock. -/
def live (tm : Timing) (session : Session) (clock : Nat) : Bool :=
  decide (clock < session.lastSeen + tm.sessionIdle) &&
    decide (clock < session.created + tm.sessionAbsolute)

/-- Whether a session may perform destructive operations on a replica's
clock. -/
def sudo (tm : Timing) (session : Session) (clock : Nat) : Bool :=
  live tm session clock && decide (clock < session.authenticated + tm.sudoWindow)

/-- Whether a session's row may be deleted on a replica's clock. -/
def prunable (tm : Timing) (session : Session) (clock : Nat) : Bool :=
  decide (session.lastSeen + tm.sessionIdle + tm.skew < clock) ||
    decide (session.created + tm.sessionAbsolute + tm.skew < clock)

/-- What a request needs from its session. -/
inductive Need where
  /-- A request that changes nothing. -/
  | read
  /-- A request that changes state. -/
  | write
  /-- A destructive operation. -/
  | destructive
  deriving DecidableEq, Repr

/-- Whether a session admits a request presenting `csrf`. -/
def admit (tm : Timing) (session : Session) (csrf : Nat) (need : Need) (clock : Nat) : Bool :=
  live tm session clock && (decide (need = .read) || decide (csrf = session.csrf)) &&
    (decide (need ≠ .destructive) || sudo tm session clock)

/-- One step of one replica. -/
inductive Event where
  /-- Create a session at sign-in. -/
  | login (user csrf : Nat) (clock : Nat)
  /-- Record that a live session was used. -/
  | touch (id : Nat) (clock : Nat)
  /-- Record that the user of a live session authenticated again. -/
  | reauthenticate (id : Nat) (clock : Nat)
  /-- Delete a session at logout or revocation. -/
  | logout (id : Nat)
  /-- Delete a dead session's row. -/
  | prune (id : Nat) (clock : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (tm : Timing) (s : State) : Event → Prop
  | .login _ _ _ => True
  | .touch id clock =>
    match s.sessions id with
    | some session => live tm session clock = true
    | none => False
  | .reauthenticate id clock =>
    match s.sessions id with
    | some session => live tm session clock = true
    | none => False
  | .logout id => (s.sessions id).isSome = true
  | .prune id clock =>
    match s.sessions id with
    | some session => prunable tm session clock = true
    | none => False

/-- What a step does. A slow replica never moves `lastSeen` backwards. -/
def apply (s : State) : Event → State
  | .login user csrf clock =>
    { sessions := s.sessions.set (s.issued + 1) ⟨user, csrf, clock, clock, clock⟩
      issued := s.issued + 1 }
  | .touch id clock =>
    match s.sessions id with
    | some session =>
      { s with sessions := s.sessions.set id { session with lastSeen := max session.lastSeen clock } }
    | none => s
  | .reauthenticate id clock =>
    match s.sessions id with
    | some session =>
      { s with
        sessions := s.sessions.set id
          { session with lastSeen := max session.lastSeen clock, authenticated := clock } }
    | none => s
  | .logout id => { s with sessions := s.sessions.erase id }
  | .prune id _ => { s with sessions := s.sessions.erase id }

/-- One step of the system. -/
def Step (tm : Timing) (s t : State) : Prop :=
  ∃ e, Allowed tm s e ∧ t = apply s e

/-- Why a step is refused. -/
inductive Refusal where
  /-- No session has this identifier. -/
  | unknown
  /-- The session is past a lifetime on this replica's clock. -/
  | expired
  /-- Prune: some replica may still accept the session. -/
  | stillLive
  deriving DecidableEq, Repr

/-- Whether a step is allowed can be computed. -/
instance (tm : Timing) (s : State) (e : Event) : Decidable (Allowed tm s e) := by
  cases e <;> simp only [Allowed] <;> first | infer_instance | (split <;> infer_instance)

/-- The reason reported when a step is refused. -/
def reason (s : State) : Event → Refusal
  | .login _ _ _ => .unknown
  | .logout _ => .unknown
  | .touch id _ => if (s.sessions id).isSome then .expired else .unknown
  | .reauthenticate id _ => if (s.sessions id).isSome then .expired else .unknown
  | .prune id _ => if (s.sessions id).isSome then .stillLive else .unknown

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
  replay (check tm) apply s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (tm : Timing) (s : State) (events : List Event) :
    Star (Step tm) s (run tm s events).2 :=
  replay_reaches (fun _ _ => check_iff.mp) s events

variable {tm : Timing}

/-- A live session is inside its absolute lifetime. -/
theorem live_within_absolute {session : Session} {clock : Nat}
    (alive : live tm session clock = true) : clock < session.created + tm.sessionAbsolute := by
  simp only [live, Bool.and_eq_true, decide_eq_true_eq] at alive
  exact alive.2

/-- A live session was used within the idle lifetime. -/
theorem live_within_idle {session : Session} {clock : Nat}
    (alive : live tm session clock = true) : clock < session.lastSeen + tm.sessionIdle := by
  simp only [live, Bool.and_eq_true, decide_eq_true_eq] at alive
  exact alive.1

/-- The session with this identifier has been issued and, if its row exists,
has the given user, CSRF token, and creation time. -/
def Fixed (s : State) (id user csrf created : Nat) : Prop :=
  id ≤ s.issued ∧
    ∀ session, s.sessions id = some session →
      session.user = user ∧ session.csrf = csrf ∧ session.created = created

/-- No step changes a session's user, CSRF token, or creation time, and no
step gives its identifier to another session. -/
theorem fixed_step {s : State} {e : Event} {id user csrf created : Nat}
    (fixed : Fixed s id user csrf created) : Fixed (apply s e) id user csrf created := by
  obtain ⟨issued, same⟩ := fixed
  have other : id ≠ s.issued + 1 := by omega
  cases e with
  | login owner token clock =>
    refine ⟨Nat.le_succ_of_le issued, fun session found => ?_⟩
    simp only [apply, Map.set_other _ _ other] at found
    exact same session found
  | touch target clock =>
    cases held : s.sessions target with
    | none => simpa [apply, held] using ⟨issued, same⟩
    | some old =>
      refine ⟨by simpa [apply, held] using issued, fun session found => ?_⟩
      by_cases here : id = target
      · simp only [apply, held, here, Map.set_same, Option.some.injEq] at found
        rw [← found]
        exact same old (here ▸ held)
      · simp only [apply, held, Map.set_other _ _ here] at found
        exact same session found
  | reauthenticate target clock =>
    cases held : s.sessions target with
    | none => simpa [apply, held] using ⟨issued, same⟩
    | some old =>
      refine ⟨by simpa [apply, held] using issued, fun session found => ?_⟩
      by_cases here : id = target
      · simp only [apply, held, here, Map.set_same, Option.some.injEq] at found
        rw [← found]
        exact same old (here ▸ held)
      · simp only [apply, held, Map.set_other _ _ here] at found
        exact same session found
  | logout target =>
    refine ⟨issued, fun session found => ?_⟩
    by_cases here : id = target
    · simp [apply, here] at found
    · simp only [apply, Map.erase_other _ here] at found
      exact same session found
  | prune target clock =>
    refine ⟨issued, fun session found => ?_⟩
    by_cases here : id = target
    · simp [apply, here] at found
    · simp only [apply, Map.erase_other _ here] at found
      exact same session found

/-- A session's user, CSRF token, and creation time are fixed across any run. -/
theorem fixed_run {s t : State} {id user csrf created : Nat} (run : Star (Step tm) s t)
    (fixed : Fixed s id user csrf created) : Fixed t id user csrf created := by
  induction run with
  | refl => exact fixed
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    exact fixed_step ih

/-- No session is live at or after its absolute lifetime: however often it
was used or re-authenticated since, on whatever replicas, a session created
at `created` is dead on any clock that reads `created + sessionAbsolute` or
later. -/
theorem session_dies {s t : State} {id : Nat} {session : Session} (run : Star (Step tm) s t)
    (found : s.sessions id = some session) (issued : id ≤ s.issued) {later : Session}
    (still : t.sessions id = some later) {clock : Nat}
    (late : session.created + tm.sessionAbsolute ≤ clock) : live tm later clock = false := by
  have fixed : Fixed s id session.user session.csrf session.created :=
    ⟨issued, fun other held => by rw [found] at held; cases held; exact ⟨rfl, rfl, rfl⟩⟩
  have same := ((fixed_run run fixed).2 later still).2.2
  simp only [live, Bool.and_eq_false_iff, decide_eq_false_iff_not]
  exact .inr (by omega)

/-- A sudo-capable session is live and its user authenticated within the sudo
window. -/
theorem sudo_recent {session : Session} {clock : Nat} (elevated : sudo tm session clock = true) :
    live tm session clock = true ∧ clock < session.authenticated + tm.sudoWindow := by
  simpa [sudo] using elevated

/-- A destructive operation is admitted only on a sudo-capable session. -/
theorem destructive_needs_sudo {session : Session} {csrf clock : Nat}
    (admitted : admit tm session csrf .destructive clock = true) :
    sudo tm session clock = true := by
  simp only [admit, Bool.and_eq_true, Bool.or_eq_true] at admitted
  rcases admitted.2 with other | elevated
  · simp at other
  · exact elevated

/-- A request that changes state is admitted only with the CSRF token of the
session it rides on. -/
theorem write_needs_csrf {session : Session} {csrf clock : Nat} {need : Need}
    (changes : need ≠ .read) (admitted : admit tm session csrf need clock = true) :
    csrf = session.csrf := by
  simp only [admit, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at admitted
  rcases admitted.1.2 with reads | same
  · exact absurd reads changes
  · exact same

/-- Every admitted request rides on a live session. -/
theorem admit_needs_live {session : Session} {csrf clock : Nat} {need : Need}
    (admitted : admit tm session csrf need clock = true) : live tm session clock = true := by
  simp only [admit, Bool.and_eq_true] at admitted
  exact admitted.1.1

/-- A new session is live and sudo-capable at the moment of sign-in. -/
theorem login_live (valid : tm.Valid) (sudoPositive : 0 < tm.sudoWindow) (user csrf clock : Nat) :
    sudo tm ⟨user, csrf, clock, clock, clock⟩ clock = true := by
  have idle := valid.session_pos
  have absolute := valid.session_idle
  simp only [sudo, live, Bool.and_eq_true, decide_eq_true_eq]
  omega

/-- Re-authenticating a live session makes it sudo-capable at that moment. -/
theorem reauthenticate_opens_sudo (sudoPositive : 0 < tm.sudoWindow) {session : Session}
    {clock : Nat} (alive : live tm session clock = true) :
    sudo tm { session with lastSeen := max session.lastSeen clock, authenticated := clock }
      clock = true := by
  simp only [live, Bool.and_eq_true, decide_eq_true_eq] at alive
  simp only [sudo, live, Bool.and_eq_true, decide_eq_true_eq]
  omega

/-- A prunable session is dead on every clock within the skew bound of the
pruning replica's, so pruning never removes a session some replica would
still accept. -/
theorem prunable_dead {session : Session} {clock other : Nat}
    (prune : prunable tm session clock = true) (near : clock ≤ other + tm.skew) :
    live tm session other = false := by
  simp only [prunable, Bool.or_eq_true, decide_eq_true_eq] at prune
  simp only [live, Bool.and_eq_false_iff, decide_eq_false_iff_not]
  omega

/-- Every session can be removed by logging it out. -/
theorem session_can_be_removed {s : State} {id : Nat} {session : Session}
    (found : s.sessions id = some session) :
    CanReach (Step tm) (fun t => t.sessions id = none) s :=
  .after ⟨.logout id, by simp [Allowed, found], rfl⟩ (.now (by simp [apply]))

end Hub.Iam.Session
