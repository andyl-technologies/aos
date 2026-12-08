import Hub.Iam.Joined

/-!
# The joined machine: what needs two machines

The theorems of `Hub.Iam.Joined` that follow from the rules about which steps
travel together, and the two decisions that ask two machines.

**A decision that needs two machines asks both.** A session request is
admitted when the identity machine admits it and the browser session is
within its lifetimes (`admitSession`); a bearer of an access token when the
identity machine admits it and the token is live in its rotation lifecycle
(`admitBearer`).

`replayed_credential_ends_access` is the theorem that needs both the refresh
machine, which alone can detect reuse, and the identity machine, which alone
has the gate: after a consumed refresh credential is presented, in every
later joint state the identity machine admits nothing through that family or
its credential.

## Theorems

* `reuse_revokes_family`: a transaction that presents a consumed refresh
  credential revokes the linked identity family.
* `replayed_credential_ends_access`: after it, nothing is admitted through
  that family or its backing credential, in any later joint state.
* `delivery_needs_live_grant`: a device grant is delivered only while its
  linked grant is approved and unexpired.
* `consumption_needs_live_artifact`: an artifact is consumed only while its
  linked artifact is pending, unexpired, and bound as presented.
* `org_write_is_fenced`: revoking a membership at an organization carries the
  owner machine's step, which its guard allowed.
* `admitSession_sound`, `admitBearer_sound`: what a joint admission implies
  in each machine.
* `refresh_reuse_flow`: a login, a rotation, and a replay run to completion;
  the replay ends access.
-/

namespace Hub.Iam.Joined

variable {tm : Timing}

/-! ## What needs two machines -/

/-- A transaction that presents a consumed refresh credential revokes the
linked identity family in the same transaction. -/
theorem reuse_revokes_family {j : State} {e : Event} (allowed : Allowed tm j e)
    {family generation clock : Nat} (presented : e.refresh = some (.present family generation clock))
    {row : Refresh.Family} (found : j.refresh.families family = some row)
    (reuse : Refresh.outcome tm row generation clock = .reuse) :
    ∃ cid, (cid, family) ∈ j.familyLinks ∧ e.identity = some (.revokeFamily cid) := by
  have families := allowed.rules.1
  simp only [familyRule, presented, found, reuse, ite_true, Bool.and_eq_true, List.any_eq_true,
    decide_eq_true_eq] at families
  obtain ⟨_, ⟨cid, mid⟩, mem, named, revokes⟩ := families
  simp only at named revokes
  exact ⟨cid, named ▸ mem, revokes⟩

/-- After a consumed refresh credential is presented, nothing is admitted
through that family or through the credential that backed it, in any later
joint state: the replayed credential ends the login everywhere, at once and
for good. -/
theorem replayed_credential_ends_access {j : State} (reached : Star (Step tm) State.initial j)
    {e : Event} (allowed : Allowed tm j e) {family generation clock : Nat}
    (presented : e.refresh = some (.present family generation clock)) {row : Refresh.Family}
    (found : j.refresh.families family = some row)
    (reuse : Refresh.outcome tm row generation clock = .reuse) :
    ∃ cid backing, (cid, family) ∈ j.familyLinks ∧
      Identity.familyOf j.identity cid = some backing ∧
      ∀ t, Star (Step tm) (apply tm j e) t → ∀ ask : Identity.Ask,
        (ask.credential = .refreshed cid ∨
          Identity.backing t.identity ask.credential = some backing.token) →
        Identity.admits t.identity ask = false := by
  obtain ⟨cid, link, revokes⟩ := reuse_revokes_family allowed presented found reuse
  have guard := allowed.identity
  rw [revokes] at guard
  cases held : Identity.familyOf j.identity cid with
  | none => simp [partAllowed, Identity.Allowed, held] at guard
  | some backing =>
    refine ⟨cid, backing, link, held, fun t later ask through => ?_⟩
    have projected := refines_identity.star later
    simp only [apply_identity, revokes, partApply] at projected
    exact Identity.family_revocation_final (identity_inv reached) (identity_bounded reached) held
      projected ask through

/-- A device grant is delivered in the identity machine only with a poll of
the linked grant, which is approved and unexpired on the polling replica's
clock. -/
theorem delivery_needs_live_grant {j : State} {e : Event} (allowed : Allowed tm j e)
    {code : Nat} {scope : Scope} {perms : List Permission}
    (delivers : e.identity = some (.deliverDevice code scope perms)) :
    ∃ mid clock grant, (code, mid) ∈ j.deviceLinks ∧ e.device = some (.poll mid clock) ∧
      j.devices.devices mid = some grant ∧ (∃ granted, grant.phase = .approved granted) ∧
      clock < grant.expires := by
  have devices := allowed.rules.2.2.1
  have guard := allowed.device
  simp only [deviceRule, delivers] at devices
  cases part : e.device with
  | none => simp [part] at devices
  | some step =>
    cases step with
    | poll mid clock =>
      simp only [part, Bool.and_eq_true, List.contains_eq_mem, decide_eq_true_eq] at devices
      simp only [part, partAllowed, Device.Allowed] at guard
      cases grantFound : j.devices.devices mid with
      | none => simp [grantFound] at guard
      | some grant =>
        simp only [grantFound] at guard
        exact ⟨mid, clock, grant, devices.1, rfl, grantFound,
          (Device.Phase.isApproved_iff _).mp ((Device.Phase.isApproved_iff _).mpr guard.1), guard.2⟩
    | start requested clock => simp [part] at devices
    | approve mid grants ctx clock => simp [part] at devices
    | deny mid => simp [part] at devices
    | prune mid clock => simp [part] at devices

/-- An artifact is consumed in the identity machine only with a consumption of
the linked artifact, which is pending, bound as presented, and unexpired. -/
theorem consumption_needs_live_artifact {j : State} {e : Event} (allowed : Allowed tm j e)
    {key : Nat} (consumes : e.identity = some (.consumeArtifact key)) :
    ∃ mid binding clock row, (key, mid) ∈ j.artifactLinks ∧
      e.artifact = some (.consume mid binding clock) ∧ j.artifacts.rows mid = some row ∧
      row.status = .pending ∧ row.binding = binding ∧ clock < row.expires := by
  have artifacts := allowed.rules.2.2.2.1
  have guard := allowed.artifact
  simp only [artifactRule, consumes] at artifacts
  cases part : e.artifact with
  | none => simp [part] at artifacts
  | some step =>
    cases step with
    | consume mid binding clock =>
      simp only [part, List.contains_eq_mem, decide_eq_true_eq] at artifacts
      simp only [part, partAllowed, Artifacts.Allowed] at guard
      cases rowFound : j.artifacts.rows mid with
      | none => simp [rowFound] at guard
      | some row =>
        simp only [rowFound] at guard
        exact ⟨mid, binding, clock, row, artifacts, rfl, rowFound, guard.1, guard.2.1, guard.2.2⟩
    | issue kind binding clock => simp [part] at artifacts
    | cancel mid => simp [part] at artifacts
    | prune mid clock => simp [part] at artifacts

/-- Revoking a membership at an organization in the identity machine carries
the owner machine's revocation for the same organization and principal, and
that machine's guard, which compares the guard version, allowed it. -/
theorem org_write_is_fenced {j : State} {e : Event} (allowed : Allowed tm j e)
    {principal org : Nat} (revokes : e.identity = some (.revoke principal (Identity.orgScope org))) :
    ∃ human expected, e.owners = some (.revoke org principal human expected) ∧
      Owners.Allowed j.owners (.revoke org principal human expected) := by
  have fenced := allowed.rules.2.2.2.2.2.1
  have guard := allowed.owners
  cases part : e.owners with
  | none => simp [ownersRule, part, revokes, owed, Identity.orgScope] at fenced
  | some step =>
    cases step with
    | revoke other member human expected =>
      simp only [ownersRule, part, revokes, owed, Identity.orgScope, Option.map_some, unguarded,
        decide_eq_true_eq, Option.some.injEq, Owners.Event.revoke.injEq] at fenced
      obtain ⟨rfl, rfl, _, _⟩ := fenced
      rw [part] at guard
      exact ⟨human, expected, rfl, guard⟩
    | loginMapping at_ user role =>
      simp only [ownersRule, part, revokes] at fenced
      split at fenced <;> simp [Identity.orgScope] at fenced
    | _ => simp [ownersRule, part, revokes, owed, Identity.orgScope, unguarded] at fenced

/-! ## Decisions that ask two machines -/

/-- Whether a request on a browser session is admitted: the identity session
is linked to a browser session within its lifetimes on the deciding replica's
clock, and the identity machine admits the request. -/
def admitSession (tm : Timing) (j : State) (cid mid clock : Nat) (ask : Identity.Ask) : Bool :=
  j.sessionLinks.contains (cid, mid) &&
    (match j.sessions.sessions mid with
      | some row => Session.live tm row clock
      | none => false) &&
    Identity.admits j.identity { ask with credential := .session cid }

/-- A joint session admission is within the browser session's lifetimes and
is an admission of the identity machine. -/
theorem admitSession_sound {j : State} {cid mid clock : Nat} {ask : Identity.Ask}
    (admitted : admitSession tm j cid mid clock ask = true) :
    (cid, mid) ∈ j.sessionLinks ∧ (∃ row, j.sessions.sessions mid = some row ∧
      Session.live tm row clock = true) ∧
      Identity.admits j.identity { ask with credential := .session cid } = true := by
  simp only [admitSession, Bool.and_eq_true, List.contains_eq_mem, decide_eq_true_eq] at admitted
  obtain ⟨⟨link, live⟩, identity⟩ := admitted
  cases found : j.sessions.sessions mid with
  | none => simp [found] at live
  | some row =>
    simp only [found] at live
    exact ⟨link, ⟨row, rfl, live⟩, identity⟩

/-- Whether a request on a bearer of an access token is admitted: the
credential is linked to an access token that is live in its rotation
lifecycle on the deciding replica's clock, and the identity machine admits
the request. -/
def admitBearer (tm : Timing) (j : State) (cid mid clock : Nat) (ask : Identity.Ask) : Bool :=
  j.tokenLinks.contains (cid, mid) &&
    (match j.tokens.tokens mid with
      | some token => Tokens.live tm token clock
      | none => false) &&
    Identity.admits j.identity { ask with credential := .bearer cid }

/-- A joint bearer admission is of a live access token and is an admission of
the identity machine. -/
theorem admitBearer_sound {j : State} {cid mid clock : Nat} {ask : Identity.Ask}
    (admitted : admitBearer tm j cid mid clock ask = true) :
    (cid, mid) ∈ j.tokenLinks ∧ (∃ token, j.tokens.tokens mid = some token ∧
      Tokens.live tm token clock = true) ∧
      Identity.admits j.identity { ask with credential := .bearer cid } = true := by
  simp only [admitBearer, Bool.and_eq_true, List.contains_eq_mem, decide_eq_true_eq] at admitted
  obtain ⟨⟨link, live⟩, identity⟩ := admitted
  cases found : j.tokens.tokens mid with
  | none => simp [found] at live
  | some token =>
    simp only [found] at live
    exact ⟨link, ⟨token, rfl, live⟩, identity⟩

/-! ## A run -/

/-- A user creates an organization (owner machine in step), issues a
credential with an access token, and starts a refresh family on it. -/
def signedIn : List Event :=
  [{ identity := some (.createPrincipal 7 true) },
   { identity := some (.createOrg 1 7), owners := some (.createOrg 1 7) },
   { identity := some (.issueToken 7 7 (Identity.orgScope 1) [.read]),
     token := some (.issue [.read] 0) },
   { identity := some (.startFamily 1), refresh := some (.start 0) }]

/-- A read at the organization through identity family 2. -/
def readAsk : Identity.Ask :=
  { credential := .refreshed 2, claims := ⟨some (Identity.orgScope 1), [.read]⟩, expires := 100,
    clock := 0, permission := .read, target := Identity.orgScope 1 }

/-- The sign-in commits; the first rotation commits and the family is still
admitted; presenting generation 0 again without the identity revocation is
refused as unsynchronized; with it, the transaction commits and the family
and the bearer of its credential are refused from then on. Starting a family
in the identity machine alone is refused. -/
theorem refresh_reuse_flow :
    (run Timing.standard State.initial signedIn).1 = [none, none, none, none] ∧
      (run Timing.standard State.initial
        (signedIn ++ [{ refresh := some (.present 1 0 10) }])).1.getLast? = some none ∧
      Identity.admits (run Timing.standard State.initial
        (signedIn ++ [{ refresh := some (.present 1 0 10) }])).2.identity readAsk = true ∧
      (run Timing.standard State.initial
        (signedIn ++ [{ refresh := some (.present 1 0 10) },
          { refresh := some (.present 1 0 20) }])).1.getLast? = some (some .unsynchronized) ∧
      (run Timing.standard State.initial
        (signedIn ++ [{ refresh := some (.present 1 0 10) },
          { refresh := some (.present 1 0 20), identity := some (.revokeFamily 2) }])).1.getLast? =
        some none ∧
      Identity.admits (run Timing.standard State.initial
        (signedIn ++ [{ refresh := some (.present 1 0 10) },
          { refresh := some (.present 1 0 20), identity := some (.revokeFamily 2) }])).2.identity
        readAsk = false ∧
      Identity.admits (run Timing.standard State.initial
        (signedIn ++ [{ refresh := some (.present 1 0 10) },
          { refresh := some (.present 1 0 20), identity := some (.revokeFamily 2) }])).2.identity
        { readAsk with credential := .bearer 1 } = false ∧
      (run Timing.standard State.initial
        (signedIn ++ [{ identity := some (.startFamily 1) }])).1.getLast? =
        some (some .unsynchronized) := by
  decide

end Hub.Iam.Joined
