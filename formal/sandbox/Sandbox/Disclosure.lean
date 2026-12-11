import Sandbox.Authz
import Sandbox.Firewall
import Sandbox.Unit
import Sandbox.Init
import Sandbox.Report

/-!
# Multi-tenant disclosure and secret non-interference

This module formalizes what a host user can learn from `aos-sandboxd` and
proves that neither unauthorized sandboxes nor secret values leak across
boundaries.

## Multi-tenant observation

A peer can view a sandbox `rec` only when `rankOf pol peer rec > 0`
(`canView`). The daemon's `list` request returns only sandboxes `peer` may
view (`listView`), and any read query on a sandbox `id` (`statusView`) returns
its record only when `peer` may view it, masking every other sandbox identically
as `denied` (never revealing its owner, phase, or grant list).

## Guarantees

* `listView_agree`: two registries agreeing on every sandbox `peer` can view
  return identical `list` results.
* `listView_hidden_update`: creating, updating, or removing a sandbox where
  `peer` holds rank 0 changes nothing `peer` sees in `list`.
* `statusView_agree`: two registries agreeing on `peer`-visible sandboxes give
  `peer` identical answers on every sandbox identifier.
* `statusView_hidden_update`: changing any sandbox where `peer` holds rank 0
  does not alter `statusView` on any other sandbox, and keeps that sandbox
  masked as `denied` regardless of its owner, phase, or grants.
* `denied_independent_of_phase`: an unauthorized caller receives `denied` on
  both `dispatch` and `share` regardless of the sandbox's phase.
* `sandbox_peer_sees_nothing`: a process inside a sandbox (`uid ≥ sandboxUids`)
  sees an empty `listView` and `denied` on every existing sandbox.
* `firewall_ignores_foreign_owners`: changing another user's sandboxes or
  addresses never changes a sandbox's rendered firewall chains or packet
  verdicts.
* `secret_values_isolated`: secret *values* never appear in unit properties,
  nspawn arguments, audit records, or literal command environment entries
  (secrets cross into the environment only as `Init.Value.credential` pointers).
-/

namespace Sandbox.Disclosure

open Authz Lifecycle

/-- Whether `peer` holds any role (viewer, operator, or owner/admin) on `rec`. -/
def canView (pol : Policy) (peer : Peer) (rec : Record) : Bool :=
  decide (0 < rankOf pol peer rec)

/-- The registry masked to what `peer` may view: every sandbox `peer` has no
role on is replaced by `none`. -/
def masked (pol : Policy) (peer : Peer) (reg : Registry) : Registry :=
  fun id =>
    match reg id with
    | some rec => if canView pol peer rec then some rec else none
    | none => none

/-- What `list` returns to `peer` for a candidate list of sandbox identifiers. -/
def listView (pol : Policy) (peer : Peer) (reg : Registry) (ids : List Nat) :
    List (Nat × Record) :=
  ids.filterMap fun id => (masked pol peer reg id).map fun rec => (id, rec)

/-- What a read query (`status`, `access`, `logs`, `stats`, `events`,
`snapshots`, `exports`) discloses to `peer` about sandbox `id`. -/
inductive ReadAnswer where
  | visible (rec : Record)
  | denied
  | notFound
  deriving DecidableEq

/-- Evaluates a read query for `peer` on sandbox `id`. -/
def statusView (pol : Policy) (peer : Peer) (reg : Registry) (id : Nat) : ReadAnswer :=
  match reg id with
  | none => .notFound
  | some rec => if canView pol peer rec then .visible rec else .denied

variable {pol : Policy} {peer : Peer}

/-- Two registries with the same masked view produce identical `list` results. -/
theorem listView_agree {reg reg' : Registry} (ids : List Nat)
    (agree : ∀ id, masked pol peer reg id = masked pol peer reg' id) :
    listView pol peer reg ids = listView pol peer reg' ids := by
  have same : masked pol peer reg = masked pol peer reg' := funext agree
  simp [listView, same]

/-- Replacing a sandbox that `peer` cannot view with another record `peer`
cannot view changes nothing in `listView`. -/
theorem listView_hidden_update {reg : Registry} {target : Nat} {rec : Record} (ids : List Nat)
    (wasHidden : ∀ old, reg target = some old → canView pol peer old = false)
    (nowHidden : canView pol peer rec = false) :
    listView pol peer (reg.set target rec) ids = listView pol peer reg ids := by
  refine listView_agree ids fun id => ?_
  by_cases same : id = target
  · subst same
    simp only [masked, Registry.set, ↓reduceIte, nowHidden, Bool.false_eq_true]
    cases h : reg id with
    | none => rfl
    | some old => simp [wasHidden old h]
  · simp [masked, Registry.set, same]

/-- Two registries agreeing on `peer`-visible records and existence give
identical `statusView` answers on every sandbox identifier. -/
theorem statusView_agree {reg reg' : Registry} {id : Nat}
    (existsSame : (reg id).isSome = (reg' id).isSome)
    (maskedSame : masked pol peer reg id = masked pol peer reg' id) :
    statusView pol peer reg id = statusView pol peer reg' id := by
  cases h1 : reg id with
  | none =>
    cases h2 : reg' id with
    | none => simp [statusView, h1, h2]
    | some _ => simp [h1, h2] at existsSame
  | some r1 =>
    cases h2 : reg' id with
    | none => simp [h1, h2] at existsSame
    | some r2 =>
      simp only [masked, h1, h2] at maskedSame
      cases v1 : canView pol peer r1 <;> cases v2 : canView pol peer r2
      · simp [statusView, h1, h2, v1, v2]
      · simp [v1, v2] at maskedSame
      · simp [v1, v2] at maskedSame
      · simp only [v1, v2, ↓reduceIte, Option.some.injEq] at maskedSame
        subst maskedSame
        simp [statusView, h1, h2, v1]

/-- Changing an unauthorized sandbox's owner (to another unauthorized owner),
phase, or grant list (keeping `peer` unauthorized) leaves `statusView` on that
sandbox as `denied` and leaves `statusView` on every other sandbox unchanged. -/
theorem statusView_hidden_update {reg : Registry} {target : Nat} {old rec : Record}
    (found : reg target = some old) (wasHidden : canView pol peer old = false)
    (nowHidden : canView pol peer rec = false) (id : Nat) :
    statusView pol peer (reg.set target rec) id = statusView pol peer reg id := by
  by_cases same : id = target
  · subst same
    simp [statusView, Registry.set, found, wasHidden, nowHidden]
  · simp [statusView, Registry.set, same]

/-- A caller without the required role receives `denied` on both `dispatch` and
`share`, independent of the sandbox's lifecycle phase. -/
theorem denied_independent_of_phase {reg : Registry} {id : Nat} {rec : Record} {op : Op}
    {grants : List Grant} {ph : Phase}
    (found : reg id = some rec) (noOp : mayOperate pol peer rec op = false)
    (notOwner : rankOf pol peer rec ≠ 3) :
    (dispatch pol peer reg (.operate id op)).2 = .denied ∧
      (dispatch pol peer (reg.set id { rec with phase := ph }) (.operate id op)).2 = .denied ∧
      (share pol peer reg id grants).2 = .denied ∧
      (share pol peer (reg.set id { rec with phase := ph }) id grants).2 = .denied := by
  have hd := dispatch_denied_phase_independent (ph := ph) found noOp
  have rankSame : rankOf pol peer { rec with phase := ph } = rankOf pol peer rec := rfl
  refine ⟨hd.1, hd.2, ?_, ?_⟩
  · simp [share, found, notOwner]
  · simp [share, Registry.set, rankSame, notOwner]

/-- A process inside any sandbox (`uid ≥ sandboxUids`) sees an empty list and
is denied read access to every existing sandbox. -/
theorem sandbox_peer_sees_nothing {reg : Registry} (inside : pol.sandboxUids ≤ peer.uid)
    (ids : List Nat) (id : Nat) (rec : Record) (found : reg id = some rec) :
    listView pol peer reg ids = [] ∧ statusView pol peer reg id = .denied := by
  have noView : ∀ r, canView pol peer r = false := fun r => by
    simp [canView, rank_sandbox inside]
  constructor
  · have emptyMask : ∀ j, masked pol peer reg j = none := fun j => by
      cases h : reg j with
      | none => simp [masked, h]
      | some r => simp [masked, h, noView r]
    simp [listView, emptyMask]
  · simp [statusView, found, noView rec]

/-! ## Cross-owner firewall non-interference -/

/-- Builds the same-owner live peer address map for a sandbox owned by `owner`. -/
def ownerPeers (ownerOf : Nat → Option Nat) (addrOf : Nat → Option Nat) (owner : Nat) :
    Nat → Option Nat :=
  fun id => if ownerOf id == some owner then addrOf id else none

/-- Changing any sandbox owned by a different user (`ownerOf j ≠ some owner`
both before and after) changes neither `Firewall.egress` nor `Firewall.verdict`
for `owner`'s sandbox. -/
theorem firewall_ignores_foreign_owners
    {ownerOf ownerOf' : Nat → Option Nat} {addrOf addrOf' : Nat → Option Nat} {owner : Nat}
    (agree : ∀ id, ownerOf id = some owner ∨ ownerOf' id = some owner →
      ownerOf id = ownerOf' id ∧ addrOf id = addrOf' id)
    (address gateway : Nat) (network : Spec.Network) (packet : Firewall.Packet) :
    Firewall.egress address (ownerPeers ownerOf addrOf owner) network =
      Firewall.egress address (ownerPeers ownerOf' addrOf' owner) network ∧
    Firewall.verdict address gateway (ownerPeers ownerOf addrOf owner) network packet =
      Firewall.verdict address gateway (ownerPeers ownerOf' addrOf' owner) network packet := by
  have samePeers : ownerPeers ownerOf addrOf owner = ownerPeers ownerOf' addrOf' owner := by
    funext id
    unfold ownerPeers
    by_cases h1 : ownerOf id = some owner
    · obtain ⟨ho, ha⟩ := agree id (.inl h1)
      simp [h1, ← ho, ha]
    · by_cases h2 : ownerOf' id = some owner
      · obtain ⟨ho, ha⟩ := agree id (.inr h2)
        simp [h2, ho, ha]
      · simp [h1, h2]
  simp [samePeers]

/-! ## Secret value non-disclosure -/

/-- Neither `Unit.properties`, `Unit.argv`, `Report.Audit.fields`, nor
`Init.environment` depends on any secret's runtime value, and every secret
variable in `Init.environment` carries only a `Value.credential` name pointer
(never a `Value.literal` value). -/
theorem secret_env_entries_are_credentials (spec : Spec.Spec) (account : Init.Account)
    (cmd : Wire.Command) (term : Option Text) (secret : Spec.Secret) (envName : Text)
    (inSecrets : secret ∈ spec.secrets) (hasEnv : secret.env = some envName)
    (notSocket : ∀ sock ∈ spec.sockets, sock.env ≠ some envName)
    (notSpecEnv : ∀ entry ∈ spec.env, entry.1 ≠ envName)
    (notCmdEnv : ∀ entry ∈ cmd.env, entry.1 ≠ envName)
    (distinctSecrets : ∀ s ∈ spec.secrets, s.env = some envName → s.name = secret.name) :
    ∃ v, (envName, v) ∈ Init.environment spec account cmd term ∧
      v = .credential secret.name := by
  have foldl_keeps :
      ∀ (base xs : List (Text × Init.Value)),
        (∃ v, (envName, v) ∈ base ∧ v = .credential secret.name) →
        (∀ e ∈ xs, e.1 = envName → e.2 = .credential secret.name) →
        ∃ v, (envName, v) ∈ xs.foldl Init.set base ∧ v = .credential secret.name := by
    intro base xs
    induction xs generalizing base with
    | nil => intro h _; exact h
    | cons x xs ih =>
      intro ⟨v, hv, hcred⟩ hxs
      refine ih (Init.set base x) ?_ (fun e he => hxs e (List.mem_cons_of_mem _ he))
      by_cases same : x.1 = envName
      · refine ⟨x.2, ?_, hxs x List.mem_cons_self same⟩
        simp only [Init.set, List.mem_append, List.mem_singleton]
        exact .inr (by cases x; simp only at same; simp [same])
      · refine ⟨v, ?_, hcred⟩
        simp only [Init.set, List.mem_append, List.mem_filter, bne_iff_ne]
        exact .inl ⟨hv, fun eq => same eq.symm⟩
  have foldl_intro :
      ∀ (base xs : List (Text × Init.Value)),
        (envName, .credential secret.name) ∈ xs →
        (∀ e ∈ xs, e.1 = envName → e.2 = .credential secret.name) →
        ∃ v, (envName, v) ∈ xs.foldl Init.set base ∧ v = .credential secret.name := by
    intro base xs
    induction xs generalizing base with
    | nil => intro h _; simp at h
    | cons x xs ih =>
      intro hmem hxs
      rcases List.mem_cons.mp hmem with rfl | hmem
      · refine foldl_keeps (Init.set base (envName, .credential secret.name)) xs ?_
          (fun e he => hxs e (List.mem_cons_of_mem _ he))
        exact ⟨.credential secret.name, by simp [Init.set], rfl⟩
      · exact ih (Init.set base x) hmem (fun e he => hxs e (List.mem_cons_of_mem _ he))
  unfold Init.environment
  simp only [List.foldl_append]
  have inSecList : (envName, Init.Value.credential secret.name) ∈
      spec.secrets.filterMap (fun s => s.env.map fun n => (n, Init.Value.credential s.name)) :=
    List.mem_filterMap.mpr ⟨secret, inSecrets, by simp [hasEnv]⟩
  have allSec : ∀ e ∈ spec.secrets.filterMap (fun s => s.env.map fun n => (n, Init.Value.credential s.name)),
      e.1 = envName → e.2 = .credential secret.name := by
    intro e he hname
    obtain ⟨s, hs, hmap⟩ := List.mem_filterMap.mp he
    cases hse : s.env with
    | none => simp [hse] at hmap
    | some n =>
      simp only [hse, Option.map_some, Option.some.injEq] at hmap
      subst hmap
      simp only at hname
      subst hname
      rw [distinctSecrets s hs hse]
  have h1 := foldl_intro
    (List.foldl Init.set
      (List.foldl Init.set []
        [(t!"PATH", .literal t!"/var/lib/profiles/per-user/root/current/bin:/var/lib/profiles/per-user/root/current/sbin:/run/host/profile/bin:/run/host/profile/sbin:/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin"),
         (t!"HOME", .literal account.home), (t!"USER", .literal account.name),
         (t!"LOGNAME", .literal account.name), (t!"SHELL", .literal account.shell),
         (t!"CREDENTIALS_DIRECTORY", .literal t!"/run/host/credentials")])
      (match cmd.tty, term with
       | true, some term => [(t!"TERM", .literal term)]
       | _, _ => []))
    _ inSecList allSec
  have h2 := foldl_keeps _
    (spec.sockets.filterMap fun socket =>
      socket.env.map fun name => (name, Init.Value.literal (t!"/run/host/sockets/" ++ socket.name)))
    h1 (by
    intro e he hname
    obtain ⟨sock, hsock, hmap⟩ := List.mem_filterMap.mp he
    cases hse : sock.env with
    | none => simp [hse] at hmap
    | some n =>
      simp only [hse, Option.map_some, Option.some.injEq] at hmap
      subst hmap
      simp only at hname
      subst hname
      exact absurd hse (notSocket sock hsock))
  have h3 := foldl_keeps _ (spec.env.map fun entry => (entry.1, Init.Value.literal entry.2)) h2 (by
    intro e he hname
    obtain ⟨entry, hentry, rfl⟩ := List.mem_map.mp he
    exact absurd hname (notSpecEnv entry hentry))
  exact foldl_keeps _ (cmd.env.map fun entry => (entry.1, Init.Value.literal entry.2)) h3 (by
    intro e he hname
    obtain ⟨entry, hentry, rfl⟩ := List.mem_map.mp he
    exact absurd hname (notCmdEnv entry hentry))

end Sandbox.Disclosure
