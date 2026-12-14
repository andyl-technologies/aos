import Hub.Iam.JoinedDecisions

/-!
# Linked rows agree

`Hub.Iam.Joined` keeps five kinds of row twice: once in the identity
machine, once in the protocol that owns the row's lifecycle, with a link
between the two. This module proves that in every reachable joint state the
two copies agree (`Coupled`, `coupled`):

| Identity machine | Protocol | Agreement |
|---|---|---|
| a family is usable: unrevoked, its credential unrevoked, the credential's owner current | the refresh family exists and is not revoked | each holds exactly when the other does |
| a session is usable: it exists, its credential is unrevoked, the owner current | the browser session exists | likewise |
| a device grant is open | the device grant is pending, or approved and not collected | likewise |
| an artifact is open | the artifact is pending | likewise |
| a credential is usable | the access token exists and is not retired | likewise |

So the refresh machine never rotates a family the gate refuses
(`refused_family_never_rotates`), no browser session outlives its
credential or its user (`session_backed`), no device grant can be collected
after its approver is deleted (`collectable_grant_open`), and no access token
is in its rotation lifecycle after its credential is revoked
(`standing_token_usable`). In the other direction, nothing the gate still
honors has lost its protocol row, so an identity row cannot be left
admitting requests that its protocol can no longer expire or rotate.

## Why it holds

Two mechanisms, one for each side that can end a row.

* **The identity machine ends rows in bulk, and the transaction ends their
  protocol rows.** `Hub.Iam.Joined.settle` ends, by the protocol's own step,
  every protocol row whose identity row is not usable after the identity
  step. Revoking a credential therefore revokes the refresh families and
  ends the sessions it backs and retires its access token; deleting a
  principal does so for every credential the principal owns, withdraws the
  device grants it approved, and cancels the artifacts issued to it; purging
  an organization does so for every credential bound inside it.
* **A protocol ends a row only with the identity machine.**
  `Hub.Iam.Joined.carried` refuses a transaction in which a linked protocol
  row stops standing while its identity row stays usable.

Neither would be enough if an identity row could become usable again, since
its protocol row would then be dead. It cannot
(`Hub.Iam.Identity.familyUsable_step` and its siblings).

## What an implementer must do

* A statement batch that revokes a credential, deletes a principal, or
  purges an organization also revokes, ends, withdraws, cancels, and retires
  the dependent rows, selecting them by owner or by credential in the batch
  itself.
* A statement batch that ends a protocol row (reuse detection, expiry,
  logout, collection, consumption, retirement) also ends the identity row:
  `revokeFamily`, `logout`, `deliverDevice` or `cancelDevice`,
  `consumeArtifact` or `dropArtifact`, `revokeToken`.

## The product without the agreement

`uncoupled_rotates_refused_family` runs the product of the machines with
only the rules about which rows are created and used together
(`Hub.Iam.Joined.paired`) and no cascade. A credential is revoked in the
identity machine; the refresh machine, knowing nothing of it, rotates the
family and mints a bearer the gate refuses. In the joined machine the same
revocation revokes the refresh family in the same transaction and the
presentation mints nothing.

## Theorems

* `linked_cases`: a transaction links one new pair of rows or none.
* `identity_sound`: the identity machine's invariants hold along every joint
  run.
* `Coupled.initial`, `Coupled.step`, `coupled`: linked rows agree in every
  reachable joint state.
* `family_agrees`, `session_agrees`, `device_agrees`, `artifact_agrees`,
  `token_agrees`: the agreement for one link of each kind.
* `refused_family_never_rotates`: a family whose identity row is not usable
  mints nothing.
* `session_backed`: a browser session that exists is backed by an unrevoked
  credential of its user's current incarnation.
* `identity_attached`: approved device grants and artifacts name current
  incarnations along every joint run.
* `admitted_family_stands`, `admitted_session_exists`,
  `admitted_bearer_stands`: what the gate admits still has its protocol row.
* `collectable_grant_open`: a device grant that can still be collected is
  open in the identity machine, and its recorded approver is live.
* `pending_artifact_open`: a pending artifact is open in the identity
  machine and names a live principal.
* `standing_token_usable`: an access token that is not retired has an
  unrevoked credential of a current incarnation.
* `uncoupled_rotates_refused_family`: the product without the agreement
  rotates a family the gate refuses; the joined machine does not.
* `deletion_ends_every_row`: deleting a principal ends, in that transaction,
  the principal's access token, refresh family, and browser session.
-/

namespace Hub.Iam.Joined

variable {tm : Timing}

/-! ## The identity machine's invariants along joint runs -/

/-- What the agreement uses of the identity machine: its invariant, the
bounds on family and session rows, and that no credential records an
incarnation that was never issued. -/
structure Sound (s : Identity.State) : Prop where
  /-- The identity machine's invariant. -/
  inv : Identity.Inv s
  /-- Families and their credentials are within the identifier counter. -/
  families : Identity.Bounded s
  /-- Sessions and their credentials are within the identifier counter. -/
  sessions : Identity.SessionsBounded s
  /-- Credentials record issued incarnations. -/
  fresh : Identity.Fresh s.core

/-- A new instance satisfies them. -/
theorem Sound.initial : Sound Identity.State.initial :=
  ⟨Identity.Inv.initial, Identity.Bounded.initial, Identity.SessionsBounded.initial,
    by simp [Identity.Fresh, Identity.State.initial, Gate.State.initial]⟩

/-- Every step of the identity machine preserves them. -/
theorem Sound.step {s t : Identity.State} (sound : Sound s) (step : Identity.Step tm s t) :
    Sound t := by
  refine ⟨sound.inv.step step, sound.families.step sound.inv.issued step, ?_,
    sound.fresh.step sound.inv step⟩
  obtain ⟨e, _, rfl⟩ := step
  exact sound.sessions.step e

/-- The identity machine's invariants hold along every joint run. -/
theorem identity_sound {j : State} (run : Star (Step tm) State.initial j) : Sound j.identity :=
  refines_identity.invariant (inv := Sound) (fun _ _ held step => held.step step) run
    Sound.initial

/-- Approved device grants and artifacts name current incarnations along
every joint run. -/
theorem identity_attached {j : State} (run : Star (Step tm) State.initial j) :
    Identity.Attached j.identity :=
  (refines_identity.invariant (inv := fun s => Identity.Inv s ∧ Identity.Attached s)
    (fun _ _ held step => ⟨held.1.step step, held.2.step held.1 step⟩) run
    ⟨Identity.Inv.initial, Identity.Attached.initial⟩).2

/-! ## One new link at most -/

/-- A transaction links one new pair of rows, when the identity step creates
a row and the protocol starts one, or none. -/
theorem linked_cases (created : Option Nat) (starts : Bool) (next : Nat)
    (links : List (Nat × Nat)) :
    linked created starts next links = links ∨
      ∃ id, created = some id ∧ starts = true ∧
        linked created starts next links = (id, next) :: links := by
  cases created with
  | none => exact .inl rfl
  | some id =>
    cases starts with
    | false => exact .inl rfl
    | true => exact .inr ⟨id, rfl, rfl, rfl⟩

/-- The identity counter never decreases. -/
theorem issued_le (tm : Timing) (s : Identity.State) (part : Option Identity.Event) :
    s.issued ≤ (partApply (Identity.apply tm) s part).issued := by
  cases part with
  | none => exact Nat.le_refl _
  | some ev => exact Nat.le_add_right _ _

/-- A family row an identity step creates carries an identifier the step
issued. -/
theorem newFamily_bound {s : Identity.State} {part : Option Identity.Event} {id : Nat}
    (created : newFamily s part = some id) :
    s.issued < id ∧ id ≤ (partApply (Identity.apply tm) s part).issued := by
  cases part with
  | none => simp [newFamily] at created
  | some ev =>
    cases ev with
    | startFamily token =>
      simp only [newFamily, Option.some.injEq] at created
      subst created
      simp [partApply, Identity.apply, Identity.minted]
    | deliverDevice code scope perms =>
      simp only [newFamily] at created
      split at created
      · simp only [Option.some.injEq] at created
        subst created
        simp [partApply, Identity.apply, Identity.minted]
      · contradiction
    | _ => simp [newFamily] at created

/-- A session row an identity step creates carries an identifier the step
issued. -/
theorem newSession_bound {s : Identity.State} {part : Option Identity.Event} {id : Nat}
    (created : newSession s part = some id) :
    s.issued < id ∧ id ≤ (partApply (Identity.apply tm) s part).issued := by
  cases part with
  | none => simp [newSession] at created
  | some ev =>
    cases ev with
    | login user =>
      simp only [newSession, Option.some.injEq] at created
      subst created
      simp [partApply, Identity.apply, Identity.minted]
    | consumeArtifact key =>
      simp only [newSession] at created
      split at created
      · next found =>
        simp only [Option.some.injEq] at created
        subst created
        simp [partApply, Identity.apply, Identity.minted, found]
      · contradiction
    | _ => simp [newSession] at created

/-- An identity row usable after an optional step and issued before it was
usable before it, given that for every step of the machine. -/
theorem stays_part {s : Identity.State} {part : Option Identity.Event}
    {usable : Identity.State → Nat → Bool}
    (each : ∀ ev, Identity.Allowed tm s ev → ∀ id,
      usable (Identity.apply tm s ev) id = true → usable s id = true ∨ s.issued < id)
    (ok : partAllowed (Identity.Allowed tm s) part) (id : Nat) (issued : id ≤ s.issued)
    (after : usable (partApply (Identity.apply tm) s part) id = true) : usable s id = true := by
  cases part with
  | none => exact after
  | some ev =>
    rcases each ev ok id after with before | newer
    · exact before
    · omega

/-! ## The agreement -/

/-- Linked rows agree, for each of the five kinds of link. -/
structure Coupled (j : State) : Prop where
  /-- An identity family is usable exactly when its refresh family stands. -/
  families : Linked.Kept (Identity.familyUsable j.identity) Refresh.standing j.refresh
    j.familyLinks j.identity.issued j.refresh.opened
  /-- An identity session is usable exactly when its browser session exists. -/
  sessions : Linked.Kept (Identity.sessionUsable j.identity) Session.standing j.sessions
    j.sessionLinks j.identity.issued j.sessions.issued
  /-- A device grant is open in the identity machine exactly when it can
  still be approved or collected. -/
  devices : Linked.Kept (Identity.deviceOpen j.identity) Device.standing j.devices
    j.deviceLinks j.identity.issued j.devices.issued
  /-- An artifact is open in the identity machine exactly when it is
  pending. -/
  artifacts : Linked.Kept (Identity.artifactOpen j.identity) Artifacts.standing j.artifacts
    j.artifactLinks j.identity.issued j.artifacts.issued
  /-- A credential is usable exactly when its access token is not retired. -/
  tokens : Linked.Kept (Identity.tokenUsable j.identity.core) Tokens.standing j.tokens
    j.tokenLinks j.identity.issued j.tokens.issued

/-- A new instance has no links. -/
theorem Coupled.initial : Coupled State.initial :=
  ⟨Linked.Kept.empty _ _ _ _ _, Linked.Kept.empty _ _ _ _ _, Linked.Kept.empty _ _ _ _ _,
    Linked.Kept.empty _ _ _ _ _, Linked.Kept.empty _ _ _ _ _⟩

/-- Ending rows of the refresh machine issues no family identifier. -/
theorem settle_opened (tm : Timing) (p : Refresh.State) (targets : List Nat) :
    (Linked.settle (Refresh.finish tm) p targets).opened = p.opened :=
  Linked.settle_keeps (keeps := fun q => q.opened = p.opened)
    (fun q id held => (Refresh.finish_opened tm q id).trans held) rfl targets

/-- Ending sessions issues no session identifier. -/
theorem settle_sessions (p : Session.State) (targets : List Nat) :
    (Linked.settle Session.finish p targets).issued = p.issued :=
  Linked.settle_keeps (keeps := fun q => q.issued = p.issued)
    (fun q id held => (Session.finish_issued q id).trans held) rfl targets

/-- Ending device grants issues no device code. -/
theorem settle_devices (tm : Timing) (p : Device.State) (targets : List Nat) :
    (Linked.settle (Device.finish tm) p targets).issued = p.issued :=
  Linked.settle_keeps (keeps := fun q => q.issued = p.issued)
    (fun q id held => (Device.finish_issued tm q id).trans held) rfl targets

/-- Ending artifacts issues no key. -/
theorem settle_artifacts (tm : Timing) (p : Artifacts.State) (targets : List Nat) :
    (Linked.settle (Artifacts.finish tm) p targets).issued = p.issued :=
  Linked.settle_keeps (keeps := fun q => q.issued = p.issued)
    (fun q id held => (Artifacts.finish_issued tm q id).trans held) rfl targets

/-- Ending access tokens issues no identifier. -/
theorem settle_tokens (tm : Timing) (p : Tokens.State) (targets : List Nat) :
    (Linked.settle (Tokens.finish tm) p targets).issued = p.issued :=
  Linked.settle_keeps (keeps := fun q => q.issued = p.issued)
    (fun q id held => (Tokens.finish_issued tm q id).trans held) rfl targets

/-- The guard that protocol-side endings are carried, kind by kind. -/
theorem Allowed.carries {j : State} {e : Event} (allowed : Allowed tm j e) :
    Linked.carried Refresh.standing j.refresh (commit tm j e).refresh
        (Identity.familyUsable (commit tm j e).identity) j.familyLinks = true ∧
      Linked.carried Session.standing j.sessions (commit tm j e).sessions
        (Identity.sessionUsable (commit tm j e).identity) j.sessionLinks = true ∧
      Linked.carried Device.standing j.devices (commit tm j e).devices
        (Identity.deviceOpen (commit tm j e).identity) j.deviceLinks = true ∧
      Linked.carried Artifacts.standing j.artifacts (commit tm j e).artifacts
        (Identity.artifactOpen (commit tm j e).identity) j.artifactLinks = true ∧
      Linked.carried Tokens.standing j.tokens (commit tm j e).tokens
        (Identity.tokenUsable (commit tm j e).identity.core) j.tokenLinks = true := by
  have all := allowed.rules.2.2.2.2.2.2.1
  simp only [carried, Bool.and_eq_true] at all
  exact ⟨all.1.1.1.1, all.1.1.1.2, all.1.1.2, all.1.2, all.2⟩

/-- Every joint transaction preserves the agreement. -/
theorem Coupled.step {j : State} (coupled : Coupled j) (sound : Sound j.identity) {e : Event}
    (allowed : Allowed tm j e) : Coupled (apply tm j e) := by
  obtain ⟨families, sessions, devices, artifacts, tokens⟩ := allowed.carries
  have issuedLe := issued_le tm j.identity e.identity
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · have kept := Linked.Kept.step (Refresh.ends tm) (p' := (commit tm j e).refresh)
      (links' := (commit tm j e).familyLinks) (issued' := (commit tm j e).identity.issued)
      (counter' := (commit tm j e).refresh.opened) coupled.families ?_ issuedLe ?_
      (stays_part (usable := Identity.familyUsable)
        (fun ev ok id => Identity.familyUsable_step sound.inv sound.families sound.fresh ok)
        allowed.identity) families
    · rw [← settle_opened tm] at kept
      exact kept
    · rcases linked_cases (newFamily j.identity e.identity) _ (j.refresh.opened + 1)
        j.familyLinks with same | ⟨id, created, starts, grew⟩
      · exact .inl same
      · obtain ⟨above, below⟩ := newFamily_bound (tm := tm) created
        refine .inr ⟨id, grew, above, below, ?_⟩
        cases part : e.refresh with
        | none => simp [part] at starts
        | some ev =>
          cases ev with
          | start clock =>
            simp only [commit, part, partApply]
            exact ⟨Refresh.standing_new tm _ clock, by simp [Refresh.apply]⟩
          | present family generation clock => simp [part] at starts
          | revoke family => simp [part] at starts
          | prune family clock => simp [part] at starts
    · cases part : e.refresh with
      | none => simp [commit, part, partApply]
      | some ev => simpa [commit, part, partApply] using Refresh.counter_step tm j.refresh ev
  · have kept := Linked.Kept.step Session.ends (p' := (commit tm j e).sessions)
      (links' := (commit tm j e).sessionLinks) (issued' := (commit tm j e).identity.issued)
      (counter' := (commit tm j e).sessions.issued) coupled.sessions ?_ issuedLe ?_
      (stays_part (usable := Identity.sessionUsable)
        (fun ev _ id => Identity.sessionUsable_step sound.sessions sound.fresh)
        allowed.identity) sessions
    · rw [← settle_sessions] at kept
      exact kept
    · rcases linked_cases (newSession j.identity e.identity) _ (j.sessions.issued + 1)
        j.sessionLinks with same | ⟨id, created, starts, grew⟩
      · exact .inl same
      · obtain ⟨above, below⟩ := newSession_bound (tm := tm) created
        refine .inr ⟨id, grew, above, below, ?_⟩
        cases part : e.session with
        | none => simp [part] at starts
        | some ev =>
          cases ev with
          | login user csrf clock =>
            simp only [commit, part, partApply]
            exact ⟨Session.standing_new _ user csrf clock, by simp [Session.apply]⟩
          | touch id clock => simp [part] at starts
          | reauthenticate id clock => simp [part] at starts
          | logout id => simp [part] at starts
          | prune id clock => simp [part] at starts
    · cases part : e.session with
      | none => simp [commit, part, partApply]
      | some ev => simpa [commit, part, partApply] using Session.counter_step j.sessions ev
  · have kept := Linked.Kept.step (Device.ends tm) (p' := (commit tm j e).devices)
      (links' := (commit tm j e).deviceLinks) (issued' := (commit tm j e).identity.issued)
      (counter' := (commit tm j e).devices.issued) coupled.devices ?_ issuedLe ?_
      (stays_part (usable := Identity.deviceOpen)
        (fun ev _ id => Identity.deviceOpen_step) allowed.identity) devices
    · rw [← settle_devices tm] at kept
      exact kept
    · rcases linked_cases _ _ (j.devices.issued + 1) j.deviceLinks with
        same | ⟨id, created, starts, grew⟩
      · exact .inl same
      · refine .inr ⟨id, grew, ?_⟩
        have bound : j.identity.issued < id ∧ id ≤ (commit tm j e).identity.issued := by
          cases ident : e.identity with
          | none => simp [ident] at created
          | some ev =>
            cases ev <;> simp only [ident, reduceCtorEq, Option.some.injEq] at created
            subst created
            simp [commit, ident, partApply, Identity.apply, Identity.minted]
        refine ⟨bound.1, bound.2, ?_⟩
        cases part : e.device with
        | none => simp [part] at starts
        | some ev =>
          cases ev with
          | start requested clock =>
            simp only [commit, part, partApply]
            exact ⟨Device.standing_new tm _ requested clock, by simp [Device.apply]⟩
          | approve code grants ctx clock => simp [part] at starts
          | deny code => simp [part] at starts
          | poll code clock => simp [part] at starts
          | prune code clock => simp [part] at starts
    · cases part : e.device with
      | none => simp [commit, part, partApply]
      | some ev => simpa [commit, part, partApply] using Device.counter_step tm j.devices ev
  · have kept := Linked.Kept.step (Artifacts.ends tm) (p' := (commit tm j e).artifacts)
      (links' := (commit tm j e).artifactLinks) (issued' := (commit tm j e).identity.issued)
      (counter' := (commit tm j e).artifacts.issued) coupled.artifacts ?_ issuedLe ?_
      (stays_part (usable := Identity.artifactOpen)
        (fun ev _ id => Identity.artifactOpen_step) allowed.identity) artifacts
    · rw [← settle_artifacts tm] at kept
      exact kept
    · rcases linked_cases _ _ (j.artifacts.issued + 1) j.artifactLinks with
        same | ⟨id, created, starts, grew⟩
      · exact .inl same
      · refine .inr ⟨id, grew, ?_⟩
        have bound : j.identity.issued < id ∧ id ≤ (commit tm j e).identity.issued := by
          cases ident : e.identity with
          | none => simp [ident] at created
          | some ev =>
            cases ev <;> simp only [ident, reduceCtorEq, Option.some.injEq] at created
            subst created
            simp [commit, ident, partApply, Identity.apply, Identity.minted]
        refine ⟨bound.1, bound.2, ?_⟩
        cases part : e.artifact with
        | none => simp [part] at starts
        | some ev =>
          cases ev with
          | issue kind binding clock =>
            simp only [commit, part, partApply]
            exact ⟨Artifacts.standing_new tm _ kind binding clock, by simp [Artifacts.apply]⟩
          | consume key binding clock => simp [part] at starts
          | cancel key => simp [part] at starts
          | prune key clock => simp [part] at starts
    · cases part : e.artifact with
      | none => simp [commit, part, partApply]
      | some ev => simpa [commit, part, partApply] using Artifacts.counter_step tm j.artifacts ev
  · have kept := Linked.Kept.step (Tokens.ends tm) (p' := (commit tm j e).tokens)
      (links' := (commit tm j e).tokenLinks) (issued' := (commit tm j e).identity.issued)
      (counter' := (commit tm j e).tokens.issued) coupled.tokens ?_ issuedLe ?_
      (stays_part (usable := fun s => Identity.tokenUsable s.core)
        (fun ev _ id => Identity.tokenUsable_step sound.fresh) allowed.identity) tokens
    · rw [← settle_tokens tm] at kept
      exact kept
    · rcases linked_cases _ _ (j.tokens.issued + 1) j.tokenLinks with
        same | ⟨id, created, starts, grew⟩
      · exact .inl same
      · refine .inr ⟨id, grew, ?_⟩
        have bound : j.identity.issued < id ∧ id ≤ (commit tm j e).identity.issued := by
          cases ident : e.identity with
          | none => simp [ident] at created
          | some ev =>
            cases ev <;> simp only [ident, reduceCtorEq, Option.some.injEq] at created
            subst created
            simp [commit, ident, partApply, Identity.apply, Identity.minted]
        refine ⟨bound.1, bound.2, ?_⟩
        have guard := allowed.token
        cases part : e.token with
        | none => simp [part] at starts
        | some ev =>
          cases ev with
          | issue perms clock =>
            simp only [commit, part, partApply]
            exact ⟨Tokens.standing_new tm _ perms clock, by simp [Tokens.apply]⟩
          | rotate target clock =>
            simp only [part, partAllowed, Tokens.Allowed] at guard
            cases found : j.tokens.tokens target with
            | none => simp [found] at guard
            | some token =>
              simp only [commit, part, partApply]
              exact ⟨Tokens.standing_successor tm found clock, by simp [Tokens.apply, found]⟩
          | retire target => simp [part] at starts
          | prune target clock => simp [part] at starts
    · cases part : e.token with
      | none => simp [commit, part, partApply]
      | some ev => simpa [commit, part, partApply] using Tokens.counter_step tm j.tokens ev

/-- Linked rows agree in every reachable joint state. -/
theorem coupled {j : State} (run : Star (Step tm) State.initial j) : Coupled j := by
  induction run with
  | refl => exact Coupled.initial
  | tail earlier step ih =>
    obtain ⟨e, allowed, rfl⟩ := step
    exact ih.step (identity_sound earlier) allowed

/-! ## What the agreement says of each kind of row -/

/-- An identity family is usable exactly when its refresh family exists and
is not revoked. -/
theorem family_agrees {j : State} (run : Star (Step tm) State.initial j) {cid mid : Nat}
    (link : (cid, mid) ∈ j.familyLinks) :
    Identity.familyUsable j.identity cid = Refresh.standing j.refresh mid :=
  (coupled run).families.agree _ link

/-- An identity session is usable exactly when its browser session exists. -/
theorem session_agrees {j : State} (run : Star (Step tm) State.initial j) {cid mid : Nat}
    (link : (cid, mid) ∈ j.sessionLinks) :
    Identity.sessionUsable j.identity cid = Session.standing j.sessions mid :=
  (coupled run).sessions.agree _ link

/-- A device grant is open in the identity machine exactly when it is pending
or approved and not collected. -/
theorem device_agrees {j : State} (run : Star (Step tm) State.initial j) {cid mid : Nat}
    (link : (cid, mid) ∈ j.deviceLinks) :
    Identity.deviceOpen j.identity cid = Device.standing j.devices mid :=
  (coupled run).devices.agree _ link

/-- An artifact is open in the identity machine exactly when it is pending. -/
theorem artifact_agrees {j : State} (run : Star (Step tm) State.initial j) {cid mid : Nat}
    (link : (cid, mid) ∈ j.artifactLinks) :
    Identity.artifactOpen j.identity cid = Artifacts.standing j.artifacts mid :=
  (coupled run).artifacts.agree _ link

/-- A credential is usable exactly when its access token exists and is not
retired. -/
theorem token_agrees {j : State} (run : Star (Step tm) State.initial j) {cid mid : Nat}
    (link : (cid, mid) ∈ j.tokenLinks) :
    Identity.tokenUsable j.identity.core cid = Tokens.standing j.tokens mid :=
  (coupled run).tokens.agree _ link

/-- The refresh machine never rotates a family the gate refuses: when the
identity family is revoked, or its credential is revoked or pruned, or the
credential's owner is deleted, no presentation of any generation, on any
clock, mints a bearer. -/
theorem refused_family_never_rotates {j : State} (run : Star (Step tm) State.initial j)
    {cid mid : Nat} (link : (cid, mid) ∈ j.familyLinks)
    (refused : Identity.familyUsable j.identity cid = false) {row : Refresh.Family}
    (found : j.refresh.families mid = some row) (generation clock : Nat) :
    Refresh.outcome tm row generation clock = .invalid := by
  have fallen := family_agrees run link
  rw [refused] at fallen
  simp only [Refresh.standing, found] at fallen
  exact Refresh.outcome_revoked (by simpa using fallen.symm) generation clock

/-- A bearer minted by a rotation is admitted only while the refresh family
it came from exists and is not revoked. -/
theorem admitted_family_stands {j : State} (run : Star (Step tm) State.initial j)
    {cid mid : Nat} (link : (cid, mid) ∈ j.familyLinks) {ask : Identity.Ask}
    (through : ask.credential = .refreshed cid) (admitted : Identity.admits j.identity ask = true) :
    ∃ row, j.refresh.families mid = some row ∧ row.revoked = false := by
  have usable := Identity.admits_usable admitted
  simp only [through] at usable
  have stands := family_agrees run link
  rw [usable] at stands
  cases found : j.refresh.families mid with
  | none => simp [Refresh.standing, found] at stands
  | some row => exact ⟨row, rfl, by simpa [Refresh.standing, found] using stands.symm⟩

/-- A browser session that exists is backed, in the identity machine, by a
session row whose credential is unrevoked and owned by the incarnation it was
issued to. No browser session outlives its credential or its user. -/
theorem session_backed {j : State} (run : Star (Step tm) State.initial j) {cid mid : Nat}
    (link : (cid, mid) ∈ j.sessionLinks) {row : Session.Session}
    (found : j.sessions.sessions mid = some row) :
    ∃ session ∈ j.identity.sessions, session.id = cid ∧
      ∃ token ∈ j.identity.core.tokens, token.id = session.token ∧ token.revoked = false ∧
        j.identity.core.principals token.owner = some token.incarnation := by
  have usable := session_agrees run link
  simp only [Session.standing, found, Option.isSome_some] at usable
  obtain ⟨session, held, named, backed⟩ := Identity.sessionUsable_iff.mp usable
  exact ⟨session, held, named, Identity.tokenUsable_iff.mp backed⟩

/-- A session request is admitted only while its browser session exists. -/
theorem admitted_session_exists {j : State} (run : Star (Step tm) State.initial j)
    {cid mid : Nat} (link : (cid, mid) ∈ j.sessionLinks) {ask : Identity.Ask}
    (through : ask.credential = .session cid) (admitted : Identity.admits j.identity ask = true) :
    (j.sessions.sessions mid).isSome = true := by
  have usable := Identity.admits_usable admitted
  simp only [through] at usable
  have stands := session_agrees run link
  rw [usable] at stands
  exact stands.symm

/-- A device grant that can still be approved or collected is open in the
identity machine, and whoever the identity machine records as its approver is
a live principal in the incarnation that approved. Once the identity machine
has dropped the grant, because it was delivered or cancelled or its approver
was deleted, no poll collects it. -/
theorem collectable_grant_open {j : State} (run : Star (Step tm) State.initial j)
    {cid mid : Nat} (link : (cid, mid) ∈ j.deviceLinks) {grant : Device.Grant}
    (found : j.devices.devices mid = some grant)
    (collectable : grant.phase = .pending ∨ ∃ perms, grant.phase = .approved perms) :
    ∃ row ∈ j.identity.devices, row.code = cid ∧
      ∀ approver incarnation, row.approver = some (approver, incarnation) →
        j.identity.core.principals approver = some incarnation := by
  have open_ := device_agrees run link
  have stands : Device.standing j.devices mid = true := by
    simp only [Device.standing, found, Bool.or_eq_true, decide_eq_true_eq]
    exact collectable.imp id (Device.Phase.isApproved_iff _).mpr
  rw [stands] at open_
  simp only [Identity.deviceOpen, List.any_eq_true, decide_eq_true_eq] at open_
  obtain ⟨row, held, named⟩ := open_
  exact ⟨row, held, named, (identity_attached run).devices row held⟩

/-- A pending artifact is open in the identity machine and names a live
principal in the incarnation it was issued to. Once the identity machine has
dropped it, because it was consumed or cancelled or the principal it names
was deleted, it cannot be consumed. -/
theorem pending_artifact_open {j : State} (run : Star (Step tm) State.initial j)
    {cid mid : Nat} (link : (cid, mid) ∈ j.artifactLinks) {row : Artifacts.Artifact}
    (found : j.artifacts.rows mid = some row) (pending : row.status = .pending) :
    ∃ artifact ∈ j.identity.artifacts, artifact.key = cid ∧
      j.identity.core.principals artifact.principal = some artifact.incarnation := by
  have open_ := artifact_agrees run link
  have stands : Artifacts.standing j.artifacts mid = true := by
    simp [Artifacts.standing, found, pending]
  rw [stands] at open_
  simp only [Identity.artifactOpen, List.any_eq_true, decide_eq_true_eq] at open_
  obtain ⟨artifact, held, named⟩ := open_
  exact ⟨artifact, held, named, (identity_attached run).artifacts artifact held⟩

/-- An access token that is not retired has a credential row that is
unrevoked and owned by the incarnation it was issued to. -/
theorem standing_token_usable {j : State} (run : Star (Step tm) State.initial j)
    {cid mid : Nat} (link : (cid, mid) ∈ j.tokenLinks) {token : Tokens.AccessToken}
    (found : j.tokens.tokens mid = some token) (active : token.phase ≠ .retired) :
    ∃ row ∈ j.identity.core.tokens, row.id = cid ∧ row.revoked = false ∧
      j.identity.core.principals row.owner = some row.incarnation := by
  have usable := token_agrees run link
  have stands : Tokens.standing j.tokens mid = true := by
    simp [Tokens.standing, found, active]
  rw [stands] at usable
  exact Identity.tokenUsable_iff.mp usable

/-- A bearer of a credential is admitted only while the credential's access
token exists and is not retired. -/
theorem admitted_bearer_stands {j : State} (run : Star (Step tm) State.initial j)
    {cid mid : Nat} (link : (cid, mid) ∈ j.tokenLinks) {ask : Identity.Ask}
    (through : ask.credential = .bearer cid) (admitted : Identity.admits j.identity ask = true) :
    ∃ token, j.tokens.tokens mid = some token ∧ token.phase ≠ .retired := by
  have usable := Identity.admits_usable admitted
  simp only [through] at usable
  have stands := token_agrees run link
  rw [usable] at stands
  cases found : j.tokens.tokens mid with
  | none => simp [Tokens.standing, found] at stands
  | some token => exact ⟨token, rfl, by simpa [Tokens.standing, found] using stands.symm⟩

/-! ## The product without the agreement -/

/-- When the product of the machines with the pairing rules only allows a
transaction: there is no requirement that a protocol end a row together with
the identity machine. -/
def uncoupledAllowed (tm : Timing) (j : State) (e : Event) : Prop :=
  partAllowed (Identity.Allowed tm j.identity) e.identity ∧
    partAllowed (Refresh.Allowed tm j.refresh) e.refresh ∧
    partAllowed (Session.Allowed tm j.sessions) e.session ∧
    partAllowed (Device.Allowed tm j.devices) e.device ∧
    partAllowed (Artifacts.Allowed tm j.artifacts) e.artifact ∧
    partAllowed (Tokens.Allowed tm j.tokens) e.token ∧
    partAllowed (Owners.Allowed j.owners) e.owners ∧
    partAllowed (Passkey.Allowed j.passkeys) e.passkey ∧
    partAllowed (Artifacts.Allowed tm j.challenges) e.challenge ∧ paired tm j e = true

/-- Whether the product allows a transaction can be computed. -/
instance (tm : Timing) (j : State) (e : Event) : Decidable (uncoupledAllowed tm j e) := by
  unfold uncoupledAllowed
  infer_instance

/-- One transaction of the product: each machine takes its own step and
nothing more. A refused transaction changes nothing. -/
def uncoupledStep (tm : Timing) (j : State) (e : Event) : State :=
  if uncoupledAllowed tm j e then commit tm j e else j

/-- A sign-in, then the revocation of the login's credential in the identity
machine, then a presentation of the family's current refresh credential. -/
def revokedThenPresented : List Event :=
  signedIn ++ [{ identity := some (.revokeToken 1) }, { refresh := some (.present 1 0 10) }]

/-- Without the agreement, the refresh machine rotates a family the gate
already refuses: after the credential is revoked the gate admits nothing
through the family, yet the presentation is a rotation and mints a bearer
(generation 0 of refresh family 1). In the joined machine every transaction
commits, the revocation revokes the refresh family with the credential, and
the presentation mints nothing. -/
theorem uncoupled_rotates_refused_family :
    Identity.admits
        (revokedThenPresented.foldl (uncoupledStep Timing.standard) State.initial).identity
        readAsk = false ∧
      (revokedThenPresented.foldl (uncoupledStep Timing.standard) State.initial).refresh.minted =
        [(1, 0)] ∧
      (run Timing.standard State.initial revokedThenPresented).1 =
        [none, none, none, none, none, none] ∧
      Identity.admits (run Timing.standard State.initial revokedThenPresented).2.identity
        readAsk = false ∧
      (run Timing.standard State.initial revokedThenPresented).2.refresh.minted = [] := by
  decide

/-! ## A deletion -/

/-- User 8 joins organization 1 as a developer, is issued an access token
(credential 1), starts a refresh family on it (family 2), signs in to the
browser (credential 3, session 4), and is then deleted. -/
def joinedThenDeleted : List Event :=
  [{ identity := some (.createPrincipal 7 true) },
   { identity := some (.createOrg 1 7), owners := some (.createOrg 1 7) },
   { identity := some (.createPrincipal 8 true) },
   { identity := some (.grant 8 (Identity.orgScope 1) .developer),
     owners := some (.setRole 1 8 true .developer 1),
     actor := some 7 },
   { identity := some (.issueToken 8 8 (Identity.orgScope 1) [.read]),
     token := some (.issue [.read] 0) },
   { identity := some (.startFamily 1), refresh := some (.start 0) },
   { identity := some (.login 8), session := some (.login 8 5 0) },
   { identity := some (.deletePrincipal 8), owners := some (.deleteUser 8) }]

/-- Deleting a principal ends every row that depended on it in the deleting
transaction. Before the deletion the access token, the refresh family, and
the browser session all stand; the one transaction that deletes the user
commits, and after it the token is retired, the family is revoked, and the
session is gone. -/
theorem deletion_ends_every_row :
    (run Timing.standard State.initial joinedThenDeleted).1 =
        [none, none, none, none, none, none, none, none] ∧
      Tokens.standing (run Timing.standard State.initial joinedThenDeleted.dropLast).2.tokens 1 =
        true ∧
      Refresh.standing (run Timing.standard State.initial joinedThenDeleted.dropLast).2.refresh 1 =
        true ∧
      Session.standing (run Timing.standard State.initial joinedThenDeleted.dropLast).2.sessions 1 =
        true ∧
      Tokens.standing (run Timing.standard State.initial joinedThenDeleted).2.tokens 1 = false ∧
      Refresh.standing (run Timing.standard State.initial joinedThenDeleted).2.refresh 1 = false ∧
      Session.standing (run Timing.standard State.initial joinedThenDeleted).2.sessions 1 = false := by
  decide

end Hub.Iam.Joined
