import Hub.Iam.JoinedDecisions

/-!
# Every credential was minted within its minter

`Hub.Iam.Minting` states who may mint a credential: the minter controls the
owner's credentials, holds every stored permission at the credential's
scope, and so does the owner. `Hub.Iam.Identity.issueToken` names its minter
and has that rule as its guard (`Hub.Iam.Identity.mintable`), evaluated on the
memberships the minting transaction reads. This module proves the
consequence over every run of the joined machine: **no credential that exists
carries a permission its minter lacked when it was minted**
(`credentials_within_minter`).

There are three ways a credential comes to exist.

* **Issued by a principal** (`issueToken`). The guard is the rule.
* **Delivered to a device** (`deliverDevice`). The minter is the user who
  approved. `Hub.Iam.Joined.delivers` requires every delivered permission to
  have been approved and to be held by the approver, at the delivered scope,
  in the delivering transaction.
* **Created by a sign-in** (`login`, or consuming a sign-in link). The
  credential is bound to the instance and stores every permission. It is not
  a grant of anything: it stands for its owner, and the gate allows through
  it exactly what the owner's memberships allow at each use
  (`Hub.Iam.authorize_within_grants`). The theorem names this case
  separately (`Minted`) rather than pretend a user holds every permission.

A credential's scope and stored permissions never change after it is
minted, so the property is about the row as it stands.

## The fence

The rule is only as good as the read it is evaluated on. The service checks
the minter's and the owner's authority when the mint is planned and again
when it is applied, and then inserts the row; the inserting statement
re-checks the owner's incarnation and the scope's organization, and nothing
else (`aos-hub-db/src/db/queries/identity/tokens_mutations.rs`, `create_token`).
A membership revoked between the check and the insert is not seen.
`stale_check_mints_beyond_minter` is that interleaving: an owner of the
instance, checked while it held `publish`, is removed, and the insert that
follows mints a publishing credential for a service account. The service
account still publishes, so the gate admits the credential; the removed
principal has obtained a publishing credential after losing all authority.

The specification makes the mint one transaction: the insert compares the
guard version of the organization the scope belongs to (the instance's own
guard row for a scope outside every organization) with the version the
check read, and every membership write beneath that organization advances
it. `Hub.Iam.Identity.guards` records this as the backing of the guard.

## What an implementer must do

* Evaluate the minting rule and insert the credential in one statement
  batch that compares the guard version read by the check; on a mismatch,
  re-read and re-check.
* Advance that guard version in every membership write, at any scope of the
  organization, not only writes at the organization's own scope.
* Deliver a device grant only for permissions that were approved and that
  the approver still holds at the delivered scope.

## Theorems

* `issue_within_minter`: an allowed `issueToken` stores only permissions the
  minter and the owner hold at the scope, and the minter controls the
  owner's credentials.
* `shape_applyCore`, `shape_fold`, `coreEvents_shape`: a credential row keeps
  its scope and stored permissions, and where new rows come from.
* `credentials_within_minter`: every credential in every reachable joint
  state is a sign-in credential or was minted within its minter.
* `delivery_within_approval`: a delivered device credential stores only
  approved permissions.
* `stale_check_mints_beyond_minter`: checking in one transaction and
  inserting in a later one mints beyond the minter; the specified step is
  refused.
-/

namespace Hub.Iam.Joined

variable {tm : Timing}

open Identity (CoreEvent applyCore coreEvents)

/-- An allowed `issueToken` stores only permissions that its minter and its
owner hold at the credential's scope, in the state the transaction reads, and
the minter controls the owner's credentials there. -/
theorem issue_within_minter {s : Identity.State} {minter owner : Nat} {scope : Scope}
    {perms : List Permission} (allowed : Identity.Allowed tm s (.issueToken minter owner scope perms)) :
    ∃ ctx, Gate.contextOf s.core scope = some ctx ∧
      Minting.controls (Gate.grantsOf s.core minter (Identity.incarnationOf s minter))
        (Identity.whom s minter owner) ctx = true ∧
      (∀ permission ∈ perms,
        allow (Gate.grantsOf s.core minter (Identity.incarnationOf s minter)) permission ctx = true) ∧
      ∀ permission ∈ perms,
        allow (Gate.grantsOf s.core owner (Identity.incarnationOf s owner)) permission ctx = true := by
  have may := allowed.2
  simp only [Identity.mintable] at may
  cases loaded : Gate.contextOf s.core scope with
  | none => simp [loaded] at may
  | some ctx =>
    simp only [loaded, Bool.and_eq_true] at may
    exact ⟨ctx, rfl, Minting.mayMint_iff.mp may.2⟩

/-! ## Rows keep their shape -/

/-- A credential row after a core step has the scope and stored permissions
of a row before it, or is the row the step issued. -/
theorem shape_applyCore {core : Gate.State} {ce : CoreEvent} {token : Gate.Token}
    (mem : token ∈ (applyCore tm core ce).tokens) :
    (∃ old ∈ core.tokens, old.scope = token.scope ∧ old.perms = token.perms) ∨
      ∃ id owner, ce = .gate (.issueToken id owner token.scope token.perms) := by
  cases ce with
  | move scope parent =>
    simp only [applyCore, (Reparent.move_fields core scope parent).2.2.2.1] at mem
    exact .inl ⟨token, mem, rfl, rfl⟩
  | gate g =>
    cases g with
    | issueToken id owner scope perms =>
      simp only [applyCore, Gate.apply, List.mem_append, List.mem_singleton] at mem
      rcases mem with old | new
      · exact .inl ⟨token, old, rfl, rfl⟩
      · exact .inr ⟨id, owner, by rw [new]⟩
    | revokeToken id =>
      simp only [applyCore, Gate.apply, List.mem_map] at mem
      obtain ⟨old, held, rfl⟩ := mem
      exact .inl ⟨old, held, by split <;> exact ⟨rfl, rfl⟩⟩
    | pruneToken id => exact .inl ⟨token, (List.mem_filter.mp mem).1, rfl, rfl⟩
    | purgeOrg org clock => exact .inl ⟨token, (List.mem_filter.mp mem).1, rfl, rfl⟩
    | addScope scope parent =>
      simp only [applyCore, Gate.apply] at mem
      split at mem <;> exact .inl ⟨token, mem, rfl, rfl⟩
    | createPrincipal id => exact .inl ⟨token, mem, rfl, rfl⟩
    | deletePrincipal id => exact .inl ⟨token, mem, rfl, rfl⟩
    | grant principal scope role => exact .inl ⟨token, mem, rfl, rfl⟩
    | revoke principal scope => exact .inl ⟨token, mem, rfl, rfl⟩
    | createOrg org scope => exact .inl ⟨token, mem, rfl, rfl⟩
    | softDeleteOrg org clock => exact .inl ⟨token, mem, rfl, rfl⟩
    | restoreOrg org => exact .inl ⟨token, mem, rfl, rfl⟩

/-- After a list of core steps, every credential row has the scope and stored
permissions of a row before them, or was issued by one of them. -/
theorem shape_fold {core : Gate.State} {events : List CoreEvent} {token : Gate.Token}
    (mem : token ∈ (events.foldl (applyCore tm) core).tokens) :
    (∃ old ∈ core.tokens, old.scope = token.scope ∧ old.perms = token.perms) ∨
      ∃ id owner, CoreEvent.gate (.issueToken id owner token.scope token.perms) ∈ events := by
  induction events generalizing core with
  | nil => exact .inl ⟨token, mem, rfl, rfl⟩
  | cons first rest ih =>
    rcases ih mem with ⟨mid, held, scope, perms⟩ | ⟨id, owner, later⟩
    · rcases shape_applyCore held with ⟨old, before, scope_, perms_⟩ | ⟨id, owner, issued⟩
      · exact .inl ⟨old, before, scope_.trans scope, perms_.trans perms⟩
      · exact .inr ⟨id, owner, by rw [← scope, ← perms, issued]; exact List.mem_cons_self⟩
    · exact .inr ⟨id, owner, List.mem_cons_of_mem _ later⟩

/-- A transaction issues a credential row in one of three ways: a sign-in,
whose credential is bound to the instance and stores every permission; an
`issueToken`; or the delivery of a device grant. -/
theorem coreEvents_shape {s : Identity.State} {e : Identity.Event} {id owner : Nat} {scope : Scope}
    {perms : List Permission}
    (mem : CoreEvent.gate (.issueToken id owner scope perms) ∈ coreEvents s e) :
    (scope = .instance ∧ perms = Permission.all) ∨
      (∃ minter, e = .issueToken minter owner scope perms) ∨
      ∃ code, e = .deliverDevice code scope perms := by
  cases e with
  | issueToken minter holder at_ stored =>
    simp only [coreEvents, List.mem_singleton, CoreEvent.gate.injEq, Gate.Event.issueToken.injEq]
      at mem
    obtain ⟨_, rfl, rfl, rfl⟩ := mem
    exact .inr (.inl ⟨minter, rfl⟩)
  | login user =>
    simp only [coreEvents, List.mem_singleton, CoreEvent.gate.injEq, Gate.Event.issueToken.injEq]
      at mem
    exact .inl ⟨mem.2.2.1, mem.2.2.2⟩
  | deliverDevice code at_ stored =>
    simp only [coreEvents] at mem
    split at mem
    · simp only [List.mem_singleton, CoreEvent.gate.injEq, Gate.Event.issueToken.injEq] at mem
      obtain ⟨_, _, rfl, rfl⟩ := mem
      exact .inr (.inr ⟨code, rfl⟩)
    · simp at mem
  | consumeArtifact key =>
    simp only [coreEvents] at mem
    repeat' split at mem
    all_goals first
      | (simp only [List.mem_singleton, CoreEvent.gate.injEq, Gate.Event.issueToken.injEq] at mem
         exact .inl ⟨mem.2.2.1, mem.2.2.2⟩)
      | simp at mem
  | revokeFamily family =>
    simp only [coreEvents, Identity.revoking] at mem
    repeat' split at mem
    all_goals simp at mem
  | logout session =>
    simp only [coreEvents, Identity.revoking] at mem
    repeat' split at mem
    all_goals simp at mem
  | _ => simp [coreEvents] at mem

/-! ## The property -/

/-- How a credential row came to store what it stores: it is a sign-in
credential, bound to the instance and storing every permission, which
confers only what its owner holds at each use; or some principal held every
permission it stores, at its scope, in a reachable state of the identity
machine, the state in which it was minted. -/
def Minted (tm : Timing) (token : Gate.Token) : Prop :=
  (token.scope = .instance ∧ token.perms = Permission.all) ∨
    ∃ (s : Identity.State) (minter : Nat) (ctx : Context),
      Star (Identity.Step tm) Identity.State.initial s ∧
        Gate.contextOf s.core token.scope = some ctx ∧
        ∀ permission ∈ token.perms,
          allow (Gate.grantsOf s.core minter (Identity.incarnationOf s minter)) permission ctx = true

/-- Every credential that exists in a reachable joint state is a sign-in
credential or was minted within its minter: no reachable credential carries a
permission its minter lacked at mint time. -/
theorem credentials_within_minter {j : State} (run : Star (Step tm) State.initial j) :
    ∀ token ∈ j.identity.core.tokens, Minted tm token := by
  induction run with
  | refl => simp [State.initial, Identity.State.initial, Gate.State.initial]
  | tail earlier step ih =>
    rename_i before after
    obtain ⟨e, allowed, rfl⟩ := step
    intro token mem
    have reached := refines_identity.star earlier
    cases part : e.identity with
    | none =>
      simp only [apply_identity, part, partApply] at mem
      exact ih token mem
    | some ev =>
      simp only [apply_identity, part, partApply] at mem
      have guard := allowed.identity
      rw [part] at guard
      rcases shape_fold mem with ⟨old, held, scope, perms⟩ | ⟨id, owner, issued⟩
      · rcases ih old held with signIn | ⟨s, minter, ctx, path, loaded, within⟩
        · exact .inl ⟨scope ▸ signIn.1, perms ▸ signIn.2⟩
        · exact .inr ⟨s, minter, ctx, path, scope ▸ loaded, perms ▸ within⟩
      · rcases coreEvents_shape issued with signIn | ⟨minter, rfl⟩ | ⟨code, rfl⟩
        · exact .inl signIn
        · obtain ⟨ctx, loaded, _, within, _⟩ := issue_within_minter (tm := tm) guard
          exact .inr ⟨before.identity, minter, ctx, reached, loaded, within⟩
        · have rule := allowed.rules.2.2.1
          simp only [deviceRule, part] at rule
          cases polled : e.device with
          | none => simp [polled] at rule
          | some step =>
            cases step with
            | poll mid clock =>
              simp only [polled, Bool.and_eq_true, delivers] at rule
              have held := rule.2.2
              split at held
              · next approver _ _ =>
                simp only [holds] at held
                cases loaded : Gate.contextOf before.identity.core token.scope with
                | none => simp [loaded] at held
                | some ctx =>
                  simp only [loaded, List.all_eq_true] at held
                  exact .inr ⟨before.identity, approver, ctx, reached, loaded, held⟩
              · contradiction
            | start requested clock => simp [polled] at rule
            | approve target grants ctx clock => simp [polled] at rule
            | deny target => simp [polled] at rule
            | prune target clock => simp [polled] at rule

/-- A delivered device credential stores only permissions the linked grant
was approved with. -/
theorem delivery_within_approval {j : State} {e : Event} (allowed : Allowed tm j e) {code : Nat}
    {scope : Scope} {perms : List Permission}
    (delivers_ : e.identity = some (.deliverDevice code scope perms)) :
    ∃ mid clock grant granted, e.device = some (.poll mid clock) ∧
      j.devices.devices mid = some grant ∧ grant.phase = .approved granted ∧
      ∀ permission ∈ perms, permission ∈ granted := by
  have rule := allowed.rules.2.2.1
  simp only [deviceRule, delivers_] at rule
  cases polled : e.device with
  | none => simp [polled] at rule
  | some step =>
    cases step with
    | poll mid clock =>
      simp only [polled, Bool.and_eq_true, delivers] at rule
      have approved := rule.2.1
      cases found : j.devices.devices mid with
      | none => simp [found] at approved
      | some grant =>
        simp only [found] at approved
        cases phase : grant.phase with
        | approved granted =>
          simp only [phase, List.all_eq_true, List.contains_eq_mem, decide_eq_true_eq] at approved
          exact ⟨mid, clock, grant, granted, rfl, found, phase, approved⟩
        | pending => simp [phase] at approved
        | delivered => simp [phase] at approved
        | denied => simp [phase] at approved
    | start requested clock => simp [polled] at rule
    | approve target grants ctx clock => simp [polled] at rule
    | deny target => simp [polled] at rule
    | prune target clock => simp [polled] at rule

/-! ## The check and the insert must be one transaction -/

/-- User 9 owns the instance; service account 8 is a maintainer of it. -/
def staffed : Identity.State :=
  (Identity.run Timing.standard Identity.State.initial
    [.createPrincipal 9 true, .createPrincipal 8 false, .grant 9 .instance .owner,
     .grant 8 .instance .maintainer]).2

/-- The same instance after user 9's membership is revoked. -/
def offboarded : Identity.State :=
  Identity.apply Timing.standard staffed (.revoke 9 .instance)

/-- The mint user 9 asks for: a publishing credential for service account 8. -/
def robotMint : Identity.Event :=
  .issueToken 9 8 .instance [.publish]

/-- A publish request on a bearer of the credential that mint creates. -/
def robotPublish : Identity.Ask :=
  { credential := .bearer 1, claims := ⟨some .instance, [.publish]⟩, expires := 100, clock := 0,
    permission := .publish, target := .instance }

/-- The rule holds when it is checked, while user 9 owns the instance. User
9 is then removed. An insert that relies on the earlier check creates the
credential, and the gate admits a publish through it, because the service
account still publishes: the removed user holds a publishing credential. The
specified step evaluates the rule in the inserting transaction and is
refused. -/
theorem stale_check_mints_beyond_minter :
    Identity.mintable staffed 9 8 .instance [.publish] = true ∧
      Identity.admits (Identity.apply Timing.standard offboarded robotMint) robotPublish = true ∧
      (Identity.run Timing.standard offboarded [robotMint]).1 = [some .mintRefused] := by
  decide

end Hub.Iam.Joined
