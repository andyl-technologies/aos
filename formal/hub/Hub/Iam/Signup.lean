import Hub.Iam.Replay
import Hub.Sql.Guard

/-!
# Sign-up and sign-in policy

Three instance-level rules decide who may start using a Hub and how they
prove who they are:

* the **sign-up policy**: on an invite-only instance, only someone who already
  belongs to an organization or holds an invitation may create one;
* the **per-owner cap**: nobody owns more than a fixed number of
  organizations;
* **captured domains**: an organization that has proved control of an email
  domain decides how addresses in that domain sign in, and may require its
  identity provider.

## The protocol

**The cap is a counter row.** Each user has one row holding the number of
organizations the user owns. Every transaction that makes a user an owner
(creating an organization, granting ownership) increments that row with the
cap in the statement's own predicate, and every transaction that ends an
ownership (revoking it, purging the organization) decrements it. The counter
therefore equals the number of ownerships at every moment (`counter_exact`)
and never passes the cap (`owned_within_cap`).

Counting the ownership rows and then inserting is not a guard: the count
reads rows the transaction does not write, so two creations that both count
`cap - 1` both commit (`count_then_insert_exceeds_cap`).

**Invite-only is checked in the creating transaction.** The predicate reads
the policy row, the caller's memberships, and the caller's invitations. The
policy row is locked for the transaction; a membership or an invitation that
is withdrawn concurrently is covered by the membership guard version of its
organization (`Hub.Iam.Owners`).

**A domain is captured by one organization.** The capture table has a unique
key on the domain. An address in a captured domain may always use the
capturing organization's identity provider. If the capture enforces it,
passwords are refused for that domain, and a magic link is refused for
everyone except an owner of the capturing organization.

## Design decisions

**Enforcement keeps a way back in.** An identity provider can break: a
certificate expires, a tenant is deleted. If enforcement then refused every
other method to every address, nobody could sign in to repair it. An owner of
the capturing organization can therefore always sign in by magic link
(`owner_can_always_recover`); the exemption is tied to the capturing
organization, so owning some unrelated organization does not bypass another
organization's enforcement (`unrelated_owner_not_exempt`). An operator can
release a capture, which reopens local sign-in for the domain
(`enforcement_has_exit`).

**The cap counts ownerships, however they arise.** Counting only creations
would let one user come to own any number of organizations by having them
created by others and handed over.

## What backs each guard

* `createOrg`, `addOwner`: `UPDATE owner_counts SET owned = owned + 1 WHERE
  user = ? AND owned < cap`, expecting one row; the organization key and the
  ownership pair are unique keys.
* `removeOwner`, `purgeOrg`: the ownership rows are deleted by key and each
  deleted row decrements its user's counter in the same transaction.
* `capture`: the unique key on the domain.
* `createOrg` under invite-only: the policy row is locked; the membership and
  invitation rows are protected by their organization's guard version.

## Theorems

* `Limits.standard_valid`: the deployed cap admits a first organization.
* `guards_backed`: every guard is backed.
* `check_iff`, `run_reaches`: the executable check decides the guard, and a
  replay takes only steps of the protocol.
* `owned_remove`: removing one ownership pair lowers its user's count by one
  and nobody else's.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the invariant.
* `counter_exact`: each user's counter row equals the number of organizations
  the user owns.
* `owned_within_cap`: nobody owns more organizations than the cap.
* `invite_only_admits_known`: on an invite-only instance, whoever created an
  organization was a member or held an invitation.
* `captured_once`: a domain is captured by at most one organization.
* `enforced_refuses_password`: an enforcing capture refuses passwords for its
  domain.
* `sso_only_capturing_org`: an address signs in through an identity provider
  only if that provider's organization captured its domain.
* `owner_can_always_recover`: an owner of the capturing organization can
  always use a magic link.
* `uncaptured_signs_in_locally`: an address in no captured domain may use a
  password or a magic link.
* `unrelated_owner_not_exempt`: owning another organization does not bypass
  an enforcing capture.
* `enforcement_has_exit`: from every state, local sign-in for a domain can be
  reopened.
* `cap_has_exit`: a user at the cap can get below it.
* `count_then_insert_exceeds_cap`: counting ownership rows before inserting
  lets two concurrent creations pass the cap.
* `owned_remove_absent`, `purge_filter`: removing an absent ownership changes
  no count, and purging an organization lowers each owner's count by what it
  removes.
* `Inv.own`: adding an ownership with its counter increment keeps the
  invariant.
-/

namespace Hub.Iam.Signup

/-! ## Policy -/

/-- Who may create an organization. -/
inductive Policy where
  /-- Any authenticated user. -/
  | open
  /-- Only a member of some organization or a holder of an invitation. -/
  | inviteOnly
  deriving DecidableEq, Repr

/-- The instance limits. -/
structure Limits where
  /-- The most organizations one user may own. -/
  cap : Nat
  deriving DecidableEq, Repr

/-- What the protocol needs of the limits. -/
structure Limits.Valid (limits : Limits) : Prop where
  /-- A user can own a first organization. -/
  cap_pos : 0 < limits.cap

/-- The deployed limits: fifty organizations per owner. -/
def Limits.standard : Limits := { cap := 50 }

/-- The deployed cap admits a first organization. -/
theorem Limits.standard_valid : Limits.standard.Valid :=
  ⟨by decide⟩

/-- The guards of the transitions and what backs each. -/
def guards : List Sql.GuardDecl :=
  [{ transition := "createOrg", guard := "the organization identifier is free",
     backing := .uniqueKey, row := "orgs.id" },
   { transition := "createOrg", guard := "the caller owns fewer organizations than the cap",
     backing := .compareAndSwap, row := "owner_counts.owned" },
   { transition := "createOrg", guard := "the instance is open, or the caller is known",
     backing := .lockedRow, row := "instance_config.signup_policy" },
   { transition := "createOrg", guard := "the caller's membership or invitation still exists",
     backing := .sharedGuardRow, row := "the guard version of the inviting organization" },
   { transition := "addOwner", guard := "the user is not already an owner",
     backing := .uniqueKey, row := "the ownership pair" },
   { transition := "addOwner", guard := "the user owns fewer organizations than the cap",
     backing := .compareAndSwap, row := "owner_counts.owned" },
   { transition := "removeOwner", guard := "the ownership exists",
     backing := .compareAndSwap, row := "the ownership row, deleted by key" },
   { transition := "capture", guard := "the domain is not captured",
     backing := .uniqueKey, row := "captured_domains.domain" }]

/-- Every guard is backed. -/
theorem guards_backed : Sql.allBacked guards = true := by
  decide

/-! ## State -/

/-- A domain captured by an organization. -/
structure Capture where
  /-- The email domain. -/
  domain : Nat
  /-- The organization that proved control of it. -/
  org : Nat
  /-- Whether addresses in the domain must use the organization's identity
  provider. -/
  enforce : Bool
  deriving DecidableEq, Repr

/-- The instance's sign-up state. -/
structure State where
  /-- The sign-up policy. -/
  policy : Policy
  /-- The organizations that exist. -/
  orgs : List Nat
  /-- Who owns what, as (user, organization). -/
  owns : List (Nat × Nat)
  /-- The counter row of each user. -/
  counter : Nat → Nat
  /-- The users who belong to some organization. -/
  members : List Nat
  /-- The users who hold a live invitation. -/
  invited : List Nat
  /-- The captured domains. -/
  captures : List Capture

/-- A new instance: invite-only, with nothing in it. -/
def State.initial : State :=
  { policy := .inviteOnly, orgs := [], owns := [], counter := fun _ => 0, members := [],
    invited := [], captures := [] }

/-- The number of organizations a user owns, counted from the ownerships. -/
def owned (s : State) (user : Nat) : Nat :=
  (s.owns.filter fun pair => decide (pair.1 = user)).length

/-- Whether a user may create an organization under the sign-up policy. -/
def admitted (s : State) (user : Nat) : Bool :=
  decide (s.policy = .open) || s.members.contains user || s.invited.contains user

/-- One step. -/
inductive Event where
  /-- An operator sets the sign-up policy. -/
  | setPolicy (policy : Policy)
  /-- A user is invited to some organization. -/
  | invite (user : Nat)
  /-- A user creates an organization and becomes its owner. -/
  | createOrg (org user : Nat)
  /-- A user is made an owner of an organization. -/
  | addOwner (org user : Nat)
  /-- A user stops being an owner of an organization. Whether the
  organization keeps an owner is decided by `Hub.Iam.Owners`. -/
  | removeOwner (org user : Nat)
  /-- An organization is purged. -/
  | purgeOrg (org : Nat)
  /-- An organization captures a domain it has verified. -/
  | capture (domain org : Nat) (enforce : Bool)
  /-- A capture is released, by its organization or by an operator. -/
  | release (domain : Nat)
  deriving DecidableEq, Repr

variable (limits : Limits)

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .setPolicy _ => True
  | .invite _ => True
  | .createOrg org user =>
    org ∉ s.orgs ∧ admitted s user = true ∧ s.counter user < limits.cap
  | .addOwner org user => org ∈ s.orgs ∧ (user, org) ∉ s.owns ∧ s.counter user < limits.cap
  | .removeOwner org user => (user, org) ∈ s.owns
  | .purgeOrg org => org ∈ s.orgs
  | .capture domain org _ => org ∈ s.orgs ∧ ∀ c ∈ s.captures, c.domain ≠ domain
  | .release domain => ∃ c ∈ s.captures, c.domain = domain

/-- The counter rows after one user's row changes. -/
def bump (counter : Nat → Nat) (user : Nat) (value : Nat) : Nat → Nat :=
  fun other => if other = user then value else counter other

/-- What a step does. -/
def apply (s : State) : Event → State
  | .setPolicy policy => { s with policy := policy }
  | .invite user => { s with invited := user :: s.invited }
  | .createOrg org user =>
    { s with
      orgs := s.orgs ++ [org], owns := s.owns ++ [(user, org)],
      counter := bump s.counter user (s.counter user + 1), members := user :: s.members }
  | .addOwner org user =>
    { s with
      owns := s.owns ++ [(user, org)], counter := bump s.counter user (s.counter user + 1),
      members := user :: s.members }
  | .removeOwner org user =>
    { s with
      owns := s.owns.filter fun pair => decide (pair ≠ (user, org))
      counter := bump s.counter user (s.counter user - 1) }
  | .purgeOrg org =>
    { s with
      orgs := s.orgs.filter fun id => decide (id ≠ org)
      owns := s.owns.filter fun pair => decide (pair.2 ≠ org)
      counter := fun user => if (user, org) ∈ s.owns then s.counter user - 1 else s.counter user
      captures := s.captures.filter fun c => decide (c.org ≠ org) }
  | .capture domain org enforce => { s with captures := s.captures ++ [⟨domain, org, enforce⟩] }
  | .release domain => { s with captures := s.captures.filter fun c => decide (c.domain ≠ domain) }

/-- One step of the system. -/
def Step (s t : State) : Prop :=
  ∃ e, Allowed limits s e ∧ t = apply s e

/-- Why a step is refused. -/
inductive Refusal where
  /-- Create: the organization identifier is taken. -/
  | orgExists
  /-- No such organization. -/
  | noSuchOrg
  /-- Create: the instance is invite-only and the caller is neither a member
  nor invited. -/
  | inviteOnly
  /-- The user already owns as many organizations as the cap allows. -/
  | ownerCap
  /-- Add owner: the user is already an owner. -/
  | alreadyOwner
  /-- Remove owner: the user is not an owner. -/
  | notOwner
  /-- Capture: the domain is captured already. -/
  | domainCaptured
  /-- Release: the domain is not captured. -/
  | notCaptured
  deriving DecidableEq, Repr

/-- Whether a step is allowed can be computed. -/
instance (s : State) (e : Event) : Decidable (Allowed limits s e) := by
  cases e <;> simp only [Allowed] <;> infer_instance

/-- The reason reported when a step is refused. -/
def reason (s : State) : Event → Refusal
  | .setPolicy _ => .noSuchOrg
  | .invite _ => .noSuchOrg
  | .createOrg org user =>
    firstFailure .ownerCap [(!s.orgs.contains org, .orgExists), (admitted s user, .inviteOnly)]
  | .addOwner org user =>
    firstFailure .ownerCap
      [(s.orgs.contains org, .noSuchOrg), (!s.owns.contains (user, org), .alreadyOwner)]
  | .removeOwner _ _ => .notOwner
  | .purgeOrg _ => .noSuchOrg
  | .capture _ org _ => firstFailure .domainCaptured [(s.orgs.contains org, .noSuchOrg)]
  | .release _ => .notCaptured

/-- Decides a step, naming a reason when it refuses. -/
def check (s : State) (e : Event) : Except Refusal Unit :=
  if Allowed limits s e then .ok () else .error (reason s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {s : State} {e : Event} : check limits s e = .ok () ↔ Allowed limits s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps from a state; a refused step changes nothing. -/
def run (s : State) (events : List Event) : List (Option Refusal) × State :=
  replay (check limits) apply s events

/-- A replay takes only steps of the protocol. -/
theorem run_reaches (s : State) (events : List Event) :
    Star (Step limits) s (run limits s events).2 :=
  replay_reaches (fun _ _ => (check_iff limits).mp) s events

variable {limits}

/-! ## The counter is exact -/

/-- Removing one ownership pair from a list without repeats lowers the count
of its user by one and leaves every other user's count alone. -/
theorem owned_remove {owns : List (Nat × Nat)} (nodup : owns.Nodup) {pair : Nat × Nat}
    (mem : pair ∈ owns) (user : Nat) :
    ((owns.filter fun other => decide (other ≠ pair)).filter fun other =>
        decide (other.1 = user)).length + (if pair.1 = user then 1 else 0) =
      (owns.filter fun other => decide (other.1 = user)).length := by
  induction owns with
  | nil => simp at mem
  | cons first rest ih =>
    have ⟨fresh, restNodup⟩ := List.nodup_cons.mp nodup
    by_cases here : first = pair
    · subst here
      have same : (rest.filter fun other => decide (other ≠ first)) = rest :=
        List.filter_eq_self.mpr fun other within => by
          simp only [decide_eq_true_eq]
          exact fun equal => fresh (equal ▸ within)
      rw [List.filter_cons_of_neg (by simp), same]
      by_cases mine : first.1 = user
      · rw [List.filter_cons_of_pos (by simpa using mine)]
        simp only [mine, ite_true, List.length_cons]
      · rw [List.filter_cons_of_neg (by simpa using mine)]
        simp only [mine, ite_false, Nat.add_zero]
    · have later : pair ∈ rest := by
        rcases List.mem_cons.mp mem with equal | later
        · exact absurd equal.symm here
        · exact later
      have step := ih restNodup later
      rw [List.filter_cons_of_pos (by simpa using here)]
      by_cases mine : first.1 = user
      · rw [List.filter_cons_of_pos (by simpa using mine),
          List.filter_cons_of_pos (by simpa using mine)]
        simp only [List.length_cons]
        omega
      · rw [List.filter_cons_of_neg (by simpa using mine),
          List.filter_cons_of_neg (by simpa using mine)]
        exact step

/-- Removing a pair that is not there changes no count. -/
theorem owned_remove_absent {owns : List (Nat × Nat)} {pair : Nat × Nat} (absent : pair ∉ owns) :
    (owns.filter fun other => decide (other ≠ pair)) = owns :=
  List.filter_eq_self.mpr fun other within => by
    simp only [decide_eq_true_eq]
    exact fun equal => absent (equal ▸ within)

/-- For one user, dropping every ownership of an organization is dropping the
one pair of that user and that organization. -/
theorem purge_filter (owns : List (Nat × Nat)) (org user : Nat) :
    ((owns.filter fun pair => decide (pair.2 ≠ org)).filter fun pair => decide (pair.1 = user)) =
      ((owns.filter fun pair => decide (pair ≠ (user, org))).filter fun pair =>
        decide (pair.1 = user)) := by
  simp only [List.filter_filter]
  apply List.filter_congr
  intro pair _
  obtain ⟨holder, held⟩ := pair
  by_cases mine : holder = user <;> simp [mine]

/-- What every reachable state satisfies. -/
structure Inv (limits : Limits) (s : State) : Prop where
  /-- No ownership is recorded twice. -/
  nodup : s.owns.Nodup
  /-- Every ownership is of an organization that exists. -/
  existing : ∀ pair ∈ s.owns, pair.2 ∈ s.orgs
  /-- Each counter row equals the number of organizations its user owns. -/
  counted : ∀ user, s.counter user = owned s user
  /-- No counter passes the cap. -/
  capped : ∀ user, s.counter user ≤ limits.cap
  /-- A domain is captured at most once. -/
  capturedOnce : ∀ a ∈ s.captures, ∀ b ∈ s.captures, a.domain = b.domain → a = b

/-- A new instance satisfies the invariant. -/
theorem Inv.initial : Inv limits State.initial :=
  ⟨by simp [State.initial], by simp [State.initial], by simp [State.initial, owned],
    by simp [State.initial], by simp [State.initial]⟩

/-- Adding a new ownership pair keeps the counters exact and within the cap. -/
theorem Inv.own {s : State} (inv : Inv limits s) {org user : Nat} (fresh : (user, org) ∉ s.owns)
    (room : s.counter user < limits.cap) (orgs : List Nat) (members : List Nat)
    (existing : ∀ pair ∈ s.owns ++ [(user, org)], pair.2 ∈ orgs) :
    Inv limits { s with
      orgs := orgs, owns := s.owns ++ [(user, org)],
      counter := bump s.counter user (s.counter user + 1), members := members } := by
  refine ⟨?_, existing, ?_, ?_, inv.capturedOnce⟩
  · exact List.nodup_append.mpr ⟨inv.nodup, by simp, by
      intro a ha b hb same
      simp only [List.mem_singleton] at hb
      exact fresh (hb ▸ same ▸ ha)⟩
  · intro other
    have before := inv.counted other
    simp only [owned] at before
    simp only [owned, bump, List.filter_append, List.length_append]
    by_cases mine : other = user
    · subst mine
      simp [before]
    · have differs : ¬ user = other := fun equal => mine equal.symm
      simp [mine, differs, before]
  · intro other
    by_cases mine : other = user
    · simp only [bump, mine, ite_true]
      omega
    · simpa [bump, mine] using inv.capped other

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv limits s) (step : Step limits s t) : Inv limits t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | setPolicy policy => exact ⟨inv.nodup, inv.existing, inv.counted, inv.capped, inv.capturedOnce⟩
  | invite user => exact ⟨inv.nodup, inv.existing, inv.counted, inv.capped, inv.capturedOnce⟩
  | createOrg org user =>
    obtain ⟨free, _, room⟩ := allowed
    have fresh : (user, org) ∉ s.owns := fun held => free (inv.existing _ held)
    refine inv.own fresh room _ _ fun pair mem => ?_
    rcases List.mem_append.mp mem with old | new
    · exact List.mem_append_left _ (inv.existing pair old)
    · simp only [List.mem_singleton] at new
      simp [new]
  | addOwner org user =>
    obtain ⟨exists_, fresh, room⟩ := allowed
    refine inv.own fresh room _ _ fun pair mem => ?_
    rcases List.mem_append.mp mem with old | new
    · exact inv.existing pair old
    · simp only [List.mem_singleton] at new
      simpa [new] using exists_
  | removeOwner org user =>
    simp only [Allowed] at allowed
    refine ⟨inv.nodup.filter _, fun pair mem => inv.existing pair (List.mem_filter.mp mem).1,
      ?_, ?_, inv.capturedOnce⟩
    · intro other
      have removed := owned_remove inv.nodup allowed other
      have before := inv.counted other
      simp only [owned] at before
      by_cases mine : other = user
      · subst mine
        simp only [ite_true] at removed
        simp only [owned, apply, bump, ite_true]
        omega
      · have differs : ¬ user = other := fun equal => mine equal.symm
        simp only [differs, ite_false, Nat.add_zero] at removed
        simp only [owned, apply, bump, mine, ite_false]
        omega
    · intro other
      have capped := inv.capped other
      by_cases mine : other = user
      · subst mine
        simp only [apply, bump, ite_true]
        omega
      · simpa [apply, bump, mine] using capped
  | purgeOrg org =>
    refine ⟨inv.nodup.filter _, ?_, ?_, ?_, ?_⟩
    · intro pair mem
      have ⟨old, kept⟩ := List.mem_filter.mp mem
      exact List.mem_filter.mpr ⟨inv.existing pair old, kept⟩
    · intro other
      have before := inv.counted other
      simp only [owned] at before
      simp only [owned, apply, purge_filter]
      by_cases held : (other, org) ∈ s.owns
      · have removed := owned_remove inv.nodup held other
        simp only [ite_true] at removed
        simp only [held, ite_true]
        omega
      · simp only [held, ite_false, owned_remove_absent held]
        exact before
    · intro other
      have capped := inv.capped other
      simp only [apply]
      split <;> omega
    · intro a ha b hb same
      exact inv.capturedOnce a (List.mem_filter.mp ha).1 b (List.mem_filter.mp hb).1 same
  | capture domain org enforce =>
    obtain ⟨_, free⟩ := allowed
    refine ⟨inv.nodup, inv.existing, inv.counted, inv.capped, ?_⟩
    intro a ha b hb same
    simp only [apply, List.mem_append, List.mem_singleton] at ha hb
    rcases ha with ha | rfl <;> rcases hb with hb | rfl
    · exact inv.capturedOnce a ha b hb same
    · exact absurd same (free a ha)
    · exact absurd same.symm (free b hb)
    · rfl
  | release domain =>
    refine ⟨inv.nodup, inv.existing, inv.counted, inv.capped, ?_⟩
    intro a ha b hb same
    exact inv.capturedOnce a (List.mem_filter.mp ha).1 b (List.mem_filter.mp hb).1 same

/-- The invariant holds in every state reachable from one that satisfies it. -/
theorem Inv.reach {s t : State} (inv : Inv limits s) (run : Star (Step limits) s t) :
    Inv limits t :=
  Star.invariant (inv := Inv limits) (step := Step limits)
    (fun _ _ held step => Inv.step held step) run inv

/-- Each user's counter row equals the number of organizations the user owns:
every ownership is counted once when it begins and released once when it
ends, on every path. -/
theorem counter_exact {t : State} (run : Star (Step limits) State.initial t) (user : Nat) :
    t.counter user = owned t user :=
  (Inv.reach Inv.initial run).counted user

/-- Nobody owns more organizations than the cap. -/
theorem owned_within_cap {t : State} (run : Star (Step limits) State.initial t) (user : Nat) :
    owned t user ≤ limits.cap := by
  have inv := Inv.reach (limits := limits) Inv.initial run
  rw [← inv.counted user]
  exact inv.capped user

/-- On an invite-only instance, whoever creates an organization already
belongs to one or holds an invitation. -/
theorem invite_only_admits_known {s : State} {org user : Nat}
    (allowed : Allowed limits s (.createOrg org user)) (closed : s.policy = .inviteOnly) :
    user ∈ s.members ∨ user ∈ s.invited := by
  have known := allowed.2.1
  simpa [admitted, closed] using known

/-! ## Captured domains -/

/-- A way to prove who one is. -/
inductive Method where
  /-- A password (`Hub.Iam.Password`). -/
  | password
  /-- A magic link sent to the address. -/
  | magicLink
  /-- The identity provider of an organization. -/
  | sso (org : Nat)
  deriving DecidableEq, Repr

/-- The capture of a domain, if any. -/
def captureOf (s : State) (domain : Nat) : Option Capture :=
  s.captures.find? fun c => decide (c.domain = domain)

/-- Whether a user whose address is in `domain` may sign in by `method`. -/
def mayUse (s : State) (user domain : Nat) : Method → Bool
  | .password => (captureOf s domain).all fun c => !c.enforce
  | .magicLink => (captureOf s domain).all fun c => !c.enforce || s.owns.contains (user, c.org)
  | .sso org => (captureOf s domain).any fun c => decide (c.org = org)

/-- A domain is captured by at most one organization. -/
theorem captured_once {t : State} (run : Star (Step limits) State.initial t) {a b : Capture}
    (first : a ∈ t.captures) (second : b ∈ t.captures) (same : a.domain = b.domain) : a = b :=
  (Inv.reach (limits := limits) Inv.initial run).capturedOnce a first b second same

/-- An enforcing capture refuses passwords for every address in its domain. -/
theorem enforced_refuses_password {s : State} {domain : Nat} {c : Capture}
    (captured : captureOf s domain = some c) (enforced : c.enforce = true) (user : Nat) :
    mayUse s user domain .password = false := by
  simp [mayUse, captured, enforced]

/-- An address signs in through an identity provider only if that provider's
organization captured the address's domain. -/
theorem sso_only_capturing_org {s : State} {user domain org : Nat}
    (may : mayUse s user domain (.sso org) = true) :
    ∃ c ∈ s.captures, c.domain = domain ∧ c.org = org := by
  cases captured : captureOf s domain with
  | none => simp [mayUse, captured] at may
  | some c =>
    simp only [mayUse, captured, Option.any_some, decide_eq_true_eq] at may
    exact ⟨c, List.mem_of_find?_eq_some captured, by simpa using List.find?_some captured, may⟩

/-- An owner of the capturing organization can always use a magic link,
enforced or not: the people who can repair a broken identity provider are
never locked out by it. -/
theorem owner_can_always_recover {s : State} {user domain : Nat} {c : Capture}
    (captured : captureOf s domain = some c) (owner : (user, c.org) ∈ s.owns) :
    mayUse s user domain .magicLink = true := by
  simp [mayUse, captured, owner]

/-- An address in no captured domain may use a password or a magic link. -/
theorem uncaptured_signs_in_locally {s : State} {domain : Nat} (free : captureOf s domain = none)
    (user : Nat) :
    mayUse s user domain .password = true ∧ mayUse s user domain .magicLink = true := by
  simp [mayUse, free]

/-- Owning some other organization does not bypass an enforcing capture: user
7 owns organization 2, organization 1 has captured and enforces domain 9, and
user 7's magic link for an address in that domain is refused. -/
theorem unrelated_owner_not_exempt :
    let s : State :=
      { State.initial with
        orgs := [1, 2], owns := [(7, 2)], captures := [⟨9, 1, true⟩] }
    mayUse s 7 9 .magicLink = false ∧ mayUse s 7 9 (.sso 1) = true := by
  decide

/-- Enforcement always has an exit: from every state, releasing the capture
reopens password and magic-link sign-in for the domain. -/
theorem enforcement_has_exit (s : State) (user domain : Nat) :
    CanReach (Step limits)
      (fun t => mayUse t user domain .password = true ∧ mayUse t user domain .magicLink = true) s := by
  cases captured : captureOf s domain with
  | none => exact .now (uncaptured_signs_in_locally captured user)
  | some c =>
    have mem := List.mem_of_find?_eq_some captured
    have named : c.domain = domain := by simpa using List.find?_some captured
    refine .after ⟨.release domain, ⟨c, mem, named⟩, rfl⟩ (.now ?_)
    apply uncaptured_signs_in_locally
    simp [captureOf, apply, List.find?_eq_none]

/-- A user at the cap is not stuck there: giving up one ownership brings the
counter below the cap. -/
theorem cap_has_exit {s : State} (inv : Inv limits s) {org user : Nat}
    (owner : (user, org) ∈ s.owns) :
    CanReach (Step limits) (fun t => t.counter user < limits.cap) s := by
  refine .after ⟨.removeOwner org user, owner, rfl⟩ (.now ?_)
  have positive : 0 < s.counter user := by
    rw [inv.counted user]
    exact List.length_pos_of_mem (List.mem_filter.mpr ⟨owner, by simp⟩)
  have capped := inv.capped user
  simp only [apply, bump, ite_true]
  omega

/-! ## Why the cap is a counter row -/

/-- Creating an organization after counting ownership rows: the request
counted `seen` rows at some earlier time, was let through because that was
below the cap, and inserted. -/
def countThenInsert (limits : Limits) (s : State) (org user seen : Nat) : Option State :=
  if seen < limits.cap then
    some { s with orgs := s.orgs ++ [org], owns := s.owns ++ [(user, org)] }
  else none

/-- With a cap of one, two creations by one user that both counted zero
ownerships both commit, and the user owns two organizations. With the counter
row the second is refused. -/
theorem count_then_insert_exceeds_cap :
    let one : Limits := { cap := 1 }
    let open_ : State := { State.initial with policy := .open }
    ((countThenInsert one open_ 1 7 0).bind fun a => countThenInsert one a 2 7 0).map
        (fun t => owned t 7) = some 2 ∧
      (run one open_ [.createOrg 1 7, .createOrg 2 7]).1 = [none, some .ownerCap] := by
  decide

end Hub.Iam.Signup
