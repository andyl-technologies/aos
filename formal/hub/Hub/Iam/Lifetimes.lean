import Hub.Iam.JoinedDecisions

/-!
# Lifetimes hold on every clock within the skew bound

A session or an access token is accepted by whichever replica receives the
request, on that replica's clock. `Hub.Iam.Timing` assumes no two clocks
differ by more than `skew`. This module states what that buys as invariants
of the session and access-token machines and carries them to the joined
machine.

**Sessions.** Every session row has `created ≤ lastSeen ≤ created +
sessionAbsolute` (`Hub.Iam.Session.Inv`): a use is recorded only while the
session is live on the recording replica's clock, so however often a session
is used, its idle deadline never moves past its absolute deadline by more
than the idle window, and its creation time never changes. Consequently a
replica that accepts a session does so before `created + sessionAbsolute` on
its own clock, which is before `created + sessionAbsolute + skew` on any
other clock, including the clock of the replica that created it
(`session_never_outlives`).

**Access tokens.** A token row's expiry and stored permissions never change,
and its identifier is never given to another row
(`Hub.Iam.Tokens.stamped_run`). A replica accepts a token only before its
expiry on its own clock, so no replica accepts it once any clock within the
skew bound reads `expires + skew` (`never_accepted_after_expiry`).

The joined machine takes only runs of the two machines' steps, so the
invariants hold of it, and its two joint admissions inherit the bounds:
`session_refused_after_lifetime` and `bearer_refused_after_expiry` refuse in
every later state, whatever happened in between.

## What an implementer must do

* Record a use of a session only in the statement that checks it is live.
* Never rewrite a session's creation time or an access token's expiry.
* Budget `skew` on top of each lifetime when reasoning about how long a
  stolen session or token can be used; nothing shorter is guaranteed.

## Theorems

* `Session.Inv.initial`, `Session.Inv.step`, `Session.Inv.reach`: the session
  invariant.
* `Session.session_never_outlives`: an accepted session is within its
  absolute and idle lifetimes on every clock within the skew bound.
* `Tokens.Inv.initial`, `Tokens.Inv.step`, `Tokens.Inv.reach`: token
  identifiers are within the counter.
* `Tokens.stamped_step`, `Tokens.stamped_run`: a token's expiry and stored
  permissions never change.
* `Tokens.never_accepted_after_expiry`: no replica accepts a token once a
  clock within the skew bound reads its expiry plus the bound.
* `Joined.sessions_inv`, `Joined.tokens_inv`: both invariants hold along
  every joint run.
* `Joined.admitted_session_within_lifetime`,
  `Joined.session_refused_after_lifetime`: the bounds on joint session
  admissions.
* `Joined.admitted_bearer_before_expiry`,
  `Joined.bearer_refused_after_expiry`: the bounds on joint bearer
  admissions.
-/

namespace Hub.Iam.Session

variable {tm : Timing}

/-- What every reachable state of the session machine satisfies. -/
structure Inv (tm : Timing) (s : State) : Prop where
  /-- Every row's identifier has been issued. -/
  issued : ∀ id session, s.sessions id = some session → id ≤ s.issued
  /-- A session was last used no earlier than it was created. -/
  ordered : ∀ id session, s.sessions id = some session → session.created ≤ session.lastSeen
  /-- A session was last used within its absolute lifetime. -/
  bounded : ∀ id session, s.sessions id = some session →
    session.lastSeen ≤ session.created + tm.sessionAbsolute

/-- The empty state satisfies the invariant. -/
theorem Inv.initial : Inv tm State.initial :=
  ⟨fun _ _ found => by simp [State.initial] at found,
   fun _ _ found => by simp [State.initial] at found,
   fun _ _ found => by simp [State.initial] at found⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv tm s) (step : Step tm s t) : Inv tm t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | login user csrf clock =>
    refine ⟨fun id session found => ?_, fun id session found => ?_, fun id session found => ?_⟩ <;>
      simp only [apply] at found ⊢ <;> by_cases here : id = s.issued + 1
    · omega
    · rw [Map.set_other _ _ here] at found
      exact Nat.le_succ_of_le (inv.issued id session found)
    · subst here
      rw [Map.set_same] at found
      cases found
      exact Nat.le_refl _
    · rw [Map.set_other _ _ here] at found
      exact inv.ordered id session found
    · subst here
      rw [Map.set_same] at found
      cases found
      exact Nat.le_add_right _ _
    · rw [Map.set_other _ _ here] at found
      exact inv.bounded id session found
  | touch target clock =>
    cases held : s.sessions target with
    | none => simpa [apply, held] using inv
    | some row =>
      have alive : live tm row clock = true := by simpa [Allowed, held] using allowed
      simp only [live, Bool.and_eq_true, decide_eq_true_eq] at alive
      have order := inv.ordered target row held
      have bound := inv.bounded target row held
      refine ⟨fun id session found => ?_, fun id session found => ?_, fun id session found => ?_⟩ <;>
        simp only [apply, held] at found ⊢ <;> by_cases here : id = target
      · exact here ▸ inv.issued target row held
      · rw [Map.set_other _ _ here] at found
        exact inv.issued id session found
      · subst here
        rw [Map.set_same] at found
        cases found
        simp only
        omega
      · rw [Map.set_other _ _ here] at found
        exact inv.ordered id session found
      · subst here
        rw [Map.set_same] at found
        cases found
        simp only
        omega
      · rw [Map.set_other _ _ here] at found
        exact inv.bounded id session found
  | reauthenticate target clock =>
    cases held : s.sessions target with
    | none => simpa [apply, held] using inv
    | some row =>
      have alive : live tm row clock = true := by simpa [Allowed, held] using allowed
      simp only [live, Bool.and_eq_true, decide_eq_true_eq] at alive
      have order := inv.ordered target row held
      have bound := inv.bounded target row held
      refine ⟨fun id session found => ?_, fun id session found => ?_, fun id session found => ?_⟩ <;>
        simp only [apply, held] at found ⊢ <;> by_cases here : id = target
      · exact here ▸ inv.issued target row held
      · rw [Map.set_other _ _ here] at found
        exact inv.issued id session found
      · subst here
        rw [Map.set_same] at found
        cases found
        simp only
        omega
      · rw [Map.set_other _ _ here] at found
        exact inv.ordered id session found
      · subst here
        rw [Map.set_same] at found
        cases found
        simp only
        omega
      · rw [Map.set_other _ _ here] at found
        exact inv.bounded id session found
  | logout target =>
    refine ⟨fun id session found => ?_, fun id session found => ?_, fun id session found => ?_⟩ <;>
      simp only [apply] at found ⊢ <;> by_cases here : id = target
    all_goals first
      | (subst here; rw [Map.erase_same] at found; contradiction)
      | (rw [Map.erase_other _ here] at found
         first
           | exact inv.issued id session found
           | exact inv.ordered id session found
           | exact inv.bounded id session found)
  | prune target clock =>
    refine ⟨fun id session found => ?_, fun id session found => ?_, fun id session found => ?_⟩ <;>
      simp only [apply] at found ⊢ <;> by_cases here : id = target
    all_goals first
      | (subst here; rw [Map.erase_same] at found; contradiction)
      | (rw [Map.erase_other _ here] at found
         first
           | exact inv.issued id session found
           | exact inv.ordered id session found
           | exact inv.bounded id session found)

/-- The invariant holds along every run. -/
theorem Inv.reach {s t : State} (inv : Inv tm s) (run : Star (Step tm) s t) : Inv tm t :=
  Star.invariant (fun _ _ held step => held.step step) run inv

/-- A session never outlives its lifetimes. Take a session as some state
holds it and the same session in any later state. If a replica accepts it on
its clock, then every clock within the skew bound of that replica's, the
creating replica's among them, reads less than the original creation time
plus the absolute lifetime plus the bound, and less than the last recorded
use plus the idle lifetime plus the bound; and that last use is itself within
the absolute lifetime. -/
theorem session_never_outlives {s t : State} (inv : Inv tm s) (run : Star (Step tm) s t) {id : Nat}
    {session later : Session} (found : s.sessions id = some session)
    (still : t.sessions id = some later) {clock now : Nat} (accepted : live tm later clock = true)
    (near : now ≤ clock + tm.skew) :
    now < session.created + tm.sessionAbsolute + tm.skew ∧
      now < later.lastSeen + tm.sessionIdle + tm.skew ∧
      later.lastSeen ≤ session.created + tm.sessionAbsolute := by
  have fixed : Fixed s id session.user session.csrf session.created :=
    ⟨inv.issued id session found, fun other held => by
      rw [found] at held
      cases held
      exact ⟨rfl, rfl, rfl⟩⟩
  have same := ((fixed_run run fixed).2 later still).2.2
  have bound := (inv.reach run).bounded id later still
  simp only [live, Bool.and_eq_true, decide_eq_true_eq] at accepted
  omega

end Hub.Iam.Session

namespace Hub.Iam.Tokens

variable {tm : Timing}

/-- What every reachable state of the access-token machine satisfies: every
row's identifier has been issued. -/
def Inv (s : State) : Prop :=
  ∀ id token, s.tokens id = some token → id ≤ s.issued

/-- The token with this identifier has been issued and, if its row exists,
has the given expiry and stored permissions. -/
def Stamped (s : State) (id expires : Nat) (perms : List Permission) : Prop :=
  id ≤ s.issued ∧ ∀ token, s.tokens id = some token → token.expires = expires ∧ token.perms = perms

/-- No step changes a token's expiry or stored permissions, and no step
gives its identifier to another token. -/
theorem stamped_step {s : State} (e : Event) {id expires : Nat} {perms : List Permission}
    (stamped : Stamped s id expires perms) : Stamped (apply tm s e) id expires perms := by
  obtain ⟨issued, same⟩ := stamped
  cases e with
  | issue stored clock =>
    refine ⟨Nat.le_succ_of_le issued, fun token found => ?_⟩
    simp only [apply] at found
    rw [Map.set_other _ _ (by omega)] at found
    exact same token found
  | rotate target clock =>
    simp only [apply]
    cases held : s.tokens target with
    | none => exact ⟨issued, same⟩
    | some row =>
      refine ⟨Nat.le_succ_of_le issued, fun token found => ?_⟩
      simp only at found
      rw [Map.set_other _ _ (by omega)] at found
      by_cases here : id = target
      · subst here
        rw [Map.set_same] at found
        cases found
        exact same row held
      · rw [Map.set_other _ _ here] at found
        exact same token found
  | retire target =>
    simp only [apply]
    cases held : s.tokens target with
    | none => exact ⟨issued, same⟩
    | some row =>
      refine ⟨issued, fun token found => ?_⟩
      simp only at found
      by_cases here : id = target
      · subst here
        rw [Map.set_same] at found
        cases found
        exact same row held
      · rw [Map.set_other _ _ here] at found
        exact same token found
  | prune target clock =>
    refine ⟨issued, fun token found => ?_⟩
    simp only [apply] at found
    by_cases here : id = target
    · subst here
      rw [Map.erase_same] at found
      contradiction
    · rw [Map.erase_other _ here] at found
      exact same token found

/-- A token's expiry and stored permissions are the same along every run. -/
theorem stamped_run {s t : State} (run : Star (Step tm) s t) {id expires : Nat}
    {perms : List Permission} (stamped : Stamped s id expires perms) :
    Stamped t id expires perms := by
  induction run with
  | refl => exact stamped
  | tail _ step ih =>
    obtain ⟨e, _, rfl⟩ := step
    exact stamped_step e ih

/-- The empty state satisfies the invariant. -/
theorem Inv.initial : Inv State.initial :=
  fun _ _ found => by simp [State.initial] at found

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, _, rfl⟩ := step
  intro id token found
  cases held : s.tokens id with
  | some row =>
    have stamped : Stamped s id row.expires row.perms :=
      ⟨inv id row held, fun other again => by
        rw [held] at again
        cases again
        exact ⟨rfl, rfl⟩⟩
    exact (stamped_step (tm := tm) e stamped).1
  | none =>
    cases e with
    | issue stored clock =>
      simp only [apply] at found ⊢
      by_cases here : id = s.issued + 1
      · omega
      · rw [Map.set_other _ _ here, held] at found
        contradiction
    | rotate target clock =>
      simp only [apply] at found ⊢
      cases other : s.tokens target with
      | none => simp [other, held] at found
      | some row =>
        simp only [other] at found ⊢
        by_cases here : id = s.issued + 1
        · omega
        · rw [Map.set_other _ _ here] at found
          by_cases same : id = target
          · rw [same, other] at held
            contradiction
          · rw [Map.set_other _ _ same, held] at found
            contradiction
    | retire target =>
      simp only [apply] at found
      cases other : s.tokens target with
      | none => simp [other, held] at found
      | some row =>
        simp only [other] at found
        by_cases same : id = target
        · rw [same, other] at held
          contradiction
        · rw [Map.set_other _ _ same, held] at found
          contradiction
    | prune target clock =>
      simp only [apply] at found
      by_cases same : id = target
      · subst same
        rw [Map.erase_same] at found
        contradiction
      · rw [Map.erase_other _ same, held] at found
        contradiction

/-- The invariant holds along every run. -/
theorem Inv.reach {s t : State} (inv : Inv s) (run : Star (Step tm) s t) : Inv t :=
  Star.invariant (fun _ _ held step => held.step step) run inv

/-- A token is never accepted after its expiry plus the skew bound. Take a
token as some state holds it and the same token in any later state, rotated
or not. Once a clock reads the original expiry plus the bound, no replica
whose clock is within the bound of it accepts the token. -/
theorem never_accepted_after_expiry {s t : State} (inv : Inv s) (run : Star (Step tm) s t)
    {id : Nat} {token later : AccessToken} (found : s.tokens id = some token)
    (still : t.tokens id = some later) {clock now : Nat} (late : token.expires + tm.skew ≤ now)
    (near : now ≤ clock + tm.skew) : live tm later clock = false := by
  have stamped : Stamped s id token.expires token.perms :=
    ⟨inv id token found, fun other held => by
      rw [found] at held
      cases held
      exact ⟨rfl, rfl⟩⟩
  have same := ((stamped_run run stamped).2 later still).1
  cases alive : live tm later clock with
  | false => rfl
  | true =>
    have := live_before_expiry alive
    omega

end Hub.Iam.Tokens

namespace Hub.Iam.Joined

variable {tm : Timing}

/-- The session machine's invariant holds along every joint run. -/
theorem sessions_inv {j : State} (run : Star (Step tm) State.initial j) :
    Session.Inv tm j.sessions :=
  refines_sessions.invariant (fun _ _ held step => held.step step) run Session.Inv.initial

/-- The access-token machine's invariant holds along every joint run. -/
theorem tokens_inv {j : State} (run : Star (Step tm) State.initial j) : Tokens.Inv j.tokens :=
  refines_tokens.invariant (inv := Tokens.Inv) (fun _ _ held step => held.step step) run
    Tokens.Inv.initial

/-- A joint session admission is within the session's lifetimes on every
clock within the skew bound of the deciding replica's. -/
theorem admitted_session_within_lifetime {j : State} (run : Star (Step tm) State.initial j)
    {cid mid clock now : Nat} {ask : Identity.Ask}
    (admitted : admitSession tm j cid mid clock ask = true) (near : now ≤ clock + tm.skew) :
    ∃ row, j.sessions.sessions mid = some row ∧
      now < row.created + tm.sessionAbsolute + tm.skew ∧
      now < row.lastSeen + tm.sessionIdle + tm.skew ∧
      row.lastSeen ≤ row.created + tm.sessionAbsolute := by
  obtain ⟨_, ⟨row, found, alive⟩, _⟩ := admitSession_sound admitted
  exact ⟨row, found, Session.session_never_outlives (sessions_inv run) (.refl _) found found alive near⟩

/-- A browser session is refused in every later state once a clock within
the skew bound of the deciding replica's reads its creation time plus the
absolute lifetime plus the bound. -/
theorem session_refused_after_lifetime {j k : State} (reached : Star (Step tm) State.initial j)
    (run : Star (Step tm) j k) {mid : Nat} {row : Session.Session}
    (found : j.sessions.sessions mid = some row) {clock now : Nat}
    (late : row.created + tm.sessionAbsolute + tm.skew ≤ now) (near : now ≤ clock + tm.skew)
    (cid : Nat) (ask : Identity.Ask) : admitSession tm k cid mid clock ask = false := by
  cases admitted : admitSession tm k cid mid clock ask with
  | false => rfl
  | true =>
    obtain ⟨_, ⟨later, still, alive⟩, _⟩ := admitSession_sound admitted
    have := (Session.session_never_outlives (sessions_inv reached) (refines_sessions.star run)
      found still alive near).1
    omega

/-- A joint bearer admission is before the access token's expiry on every
clock within the skew bound of the deciding replica's. -/
theorem admitted_bearer_before_expiry {j : State} {cid mid clock now : Nat} {ask : Identity.Ask}
    (admitted : admitBearer tm j cid mid clock ask = true) (near : now ≤ clock + tm.skew) :
    ∃ token, j.tokens.tokens mid = some token ∧ now < token.expires + tm.skew := by
  obtain ⟨_, ⟨token, found, alive⟩, _⟩ := admitBearer_sound admitted
  have := Tokens.live_before_expiry alive
  exact ⟨token, found, by omega⟩

/-- An access token is refused in every later state once a clock within the
skew bound of the deciding replica's reads its expiry plus the bound. -/
theorem bearer_refused_after_expiry {j k : State} (reached : Star (Step tm) State.initial j)
    (run : Star (Step tm) j k) {mid : Nat} {token : Tokens.AccessToken}
    (found : j.tokens.tokens mid = some token) {clock now : Nat}
    (late : token.expires + tm.skew ≤ now) (near : now ≤ clock + tm.skew)
    (cid : Nat) (ask : Identity.Ask) : admitBearer tm k cid mid clock ask = false := by
  cases admitted : admitBearer tm k cid mid clock ask with
  | false => rfl
  | true =>
    obtain ⟨_, ⟨later, still, alive⟩, _⟩ := admitBearer_sound admitted
    rw [Tokens.never_accepted_after_expiry (tokens_inv reached) (refines_tokens.star run) found
      still late near] at alive
    contradiction

end Hub.Iam.Joined
