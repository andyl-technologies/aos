import Hub.Iam.JoinedCoupling
import Hub.Iam.JoinedPasskeys

/-!
# Every row of the joined machine can be ended and removed

A safety proof that never lets a row go would be satisfied by a system that
keeps every credential forever. This module proves the other half for the
joined machine: from every reachable state, every credential, refresh
family, session, device grant, and artifact can be brought to a state where
neither side accepts it, and its protocol row can then be deleted. (The
challenge table's exit is `Hub.Iam.Joined.challenge_can_be_removed`.)

The path is the same for every kind, and it is the only order the joined
machine allows:

1. **The identity machine ends the row** in a transaction of its own:
   `revokeToken`, `revokeFamily`, `logout`, `cancelDevice`, `dropArtifact`.
   The transaction's cascade ends the linked protocol row
   (`Hub.Iam.Joined.settle`), so after it neither side accepts the row. For a
   session the cascade deletes the browser session outright.
2. **The protocol prunes its row** in a transaction of its own, on a clock
   past the row's deadline by more than the skew bound. The joined machine
   allows a protocol to remove a linked row only when it no longer stands,
   which step 1 established.

The opposite order is refused: a protocol-only transaction that would end a
row whose identity row is still usable fails `Hub.Iam.Joined.carried`. So
nothing is pruned while the gate would still admit it.

Every state on these paths is a reachable state of the joined machine, so
the coupling invariant holds in it (`exits_stay_coupled`): ending and
pruning never leave a row accepted by one side only.

The identity machine's own rows go the same way. A session, a device grant,
or an artifact is deleted from the identity machine by the step that ends
it. A credential row and a family row stay, revoked, until
`pruneToken` or `pruneFamily` removes them (`credential_row_can_be_pruned`,
`family_row_can_be_pruned`).

## What an implementer must do

* End a row through the identity transaction, and let that transaction end
  the dependent protocol rows; do not end protocol rows first.
* Run each protocol's pruning job on its own clock with the skew margin; it
  needs no identity lock once the row no longer stands.
* Prune revoked credential and family rows of the identity tables as well;
  nothing else removes them.

## Theorems

* `Identity.revokeToken_ends`, `Identity.revokeFamily_ends`,
  `Identity.logout_ends`, `Identity.cancelDevice_ends`,
  `Identity.dropArtifact_ends`: the identity step that ends a row leaves it
  unusable.
* `Refresh.standing_prune`, `Refresh.absent_finish`, and the same two for
  `Device`, `Artifacts`, and `Tokens`: pruning one row leaves the others in
  force, and ending a row does not bring back one that is gone.
* `only_identity`, `carried_keeps`, `carried_same`: when a transaction of
  one machine is allowed.
* `refresh_row_can_be_pruned`, `device_row_can_be_pruned`,
  `artifact_row_can_be_pruned`, `token_row_can_be_pruned`: a protocol row
  that no longer stands can be deleted by its protocol alone.
* `family_exit`, `session_exit`, `device_exit`, `artifact_exit`,
  `credential_exit`: from every reachable state, a linked pair of rows can
  reach the state where the identity row is unusable and the protocol row is
  gone.
* `credential_row_can_be_pruned`, `family_row_can_be_pruned`: the identity
  machine's revoked rows can be deleted.
* `exits_stay_coupled`: every state on these paths satisfies the coupling
  invariant.
-/

namespace Hub.Iam

namespace Identity

variable {tm : Timing}

/-- Revoking a credential leaves it unusable. -/
theorem revokeToken_ends (tm : Timing) (s : State) (id : Nat) :
    tokenUsable (apply tm s (.revokeToken id)).core id = false := by
  rw [Bool.eq_false_iff]
  intro usable
  obtain ⟨token, mem, named, live, _⟩ := tokenUsable_iff.mp usable
  change token ∈ s.core.tokens.map _ at mem
  obtain ⟨old, _, rfl⟩ := List.mem_map.mp mem
  by_cases here : old.id = id <;> simp [here] at named live

/-- Revoking a family leaves it unusable. -/
theorem revokeFamily_ends (tm : Timing) (s : State) (family : Nat) :
    familyUsable (apply tm s (.revokeFamily family)) family = false := by
  rw [Bool.eq_false_iff]
  intro usable
  obtain ⟨row, mem, named, live, _⟩ := familyUsable_iff.mp usable
  change row ∈ revokeWhere _ s.families at mem
  obtain ⟨old, _, rfl⟩ := List.mem_map.mp mem
  by_cases here : old.id = family <;> simp [here] at named live

/-- Logging a session out leaves it unusable. -/
theorem logout_ends (tm : Timing) (s : State) (session : Nat) :
    sessionUsable (apply tm s (.logout session)) session = false := by
  rw [Bool.eq_false_iff]
  intro usable
  obtain ⟨row, mem, named, _⟩ := sessionUsable_iff.mp usable
  change row ∈ s.sessions.filter _ at mem
  simp only [List.mem_filter, decide_eq_true_eq] at mem
  exact mem.2 named

/-- Cancelling a device grant closes it. -/
theorem cancelDevice_ends (tm : Timing) (s : State) (code : Nat) :
    deviceOpen (apply tm s (.cancelDevice code)) code = false := by
  rw [Bool.eq_false_iff]
  intro open_
  simp only [deviceOpen, List.any_eq_true, decide_eq_true_eq] at open_
  obtain ⟨row, mem, named⟩ := open_
  change row ∈ s.devices.filter _ at mem
  simp only [List.mem_filter, decide_eq_true_eq] at mem
  exact mem.2 named

/-- Dropping an artifact closes it. -/
theorem dropArtifact_ends (tm : Timing) (s : State) (key : Nat) :
    artifactOpen (apply tm s (.dropArtifact key)) key = false := by
  rw [Bool.eq_false_iff]
  intro open_
  simp only [artifactOpen, List.any_eq_true, decide_eq_true_eq] at open_
  obtain ⟨row, mem, named⟩ := open_
  change row ∈ s.artifacts.filter _ at mem
  simp only [List.mem_filter, decide_eq_true_eq] at mem
  exact mem.2 named

end Identity

namespace Refresh

/-- Pruning one family leaves every other family as it stood. -/
theorem standing_prune (tm : Timing) (s : State) {id mid : Nat} (other : id ≠ mid) (clock : Nat) :
    standing (apply tm s (.prune mid clock)) id = standing s id := by
  simp [standing, apply, Map.erase_other _ other]

/-- Ending a family does not bring back a row that is gone. -/
theorem absent_finish (tm : Timing) {s : State} {mid : Nat} (gone : s.families mid = none)
    (id : Nat) : (finish tm s id).families mid = none := by
  unfold finish
  split
  · simp only [apply]
    cases held : s.families id with
    | none => exact gone
    | some row =>
      by_cases here : mid = id
      · rw [here, held] at gone
        contradiction
      · simpa [Map.set_other _ _ here] using gone
  · exact gone

end Refresh

namespace Device

/-- Pruning one device grant leaves every other device grant as it stood. -/
theorem standing_prune (tm : Timing) (s : State) {id mid : Nat} (other : id ≠ mid) (clock : Nat) :
    standing (apply tm s (.prune mid clock)) id = standing s id := by
  simp [standing, apply, Map.erase_other _ other]

/-- Ending a device grant does not bring back a row that is gone. -/
theorem absent_finish (tm : Timing) {s : State} {mid : Nat} (gone : s.devices mid = none)
    (id : Nat) : (finish tm s id).devices mid = none := by
  unfold finish
  split
  · simp only [apply]
    cases held : s.devices id with
    | none => exact gone
    | some row =>
      by_cases here : mid = id
      · rw [here, held] at gone
        contradiction
      · simpa [Map.set_other _ _ here] using gone
  · exact gone

end Device

namespace Artifacts

/-- Pruning one artifact leaves every other artifact as it stood. -/
theorem standing_prune (tm : Timing) (s : State) {id mid : Nat} (other : id ≠ mid) (clock : Nat) :
    standing (apply tm s (.prune mid clock)) id = standing s id := by
  simp [standing, apply, Map.erase_other _ other]

/-- Ending an artifact does not bring back a row that is gone. -/
theorem absent_finish (tm : Timing) {s : State} {mid : Nat} (gone : s.rows mid = none)
    (id : Nat) : (finish tm s id).rows mid = none := by
  unfold finish
  split
  · simp only [apply]
    cases held : s.rows id with
    | none => exact gone
    | some row =>
      by_cases here : mid = id
      · rw [here, held] at gone
        contradiction
      · simpa [Map.set_other _ _ here] using gone
  · exact gone

end Artifacts

namespace Tokens

/-- Pruning one access token leaves every other access token as it stood. -/
theorem standing_prune (tm : Timing) (s : State) {id mid : Nat} (other : id ≠ mid) (clock : Nat) :
    standing (apply tm s (.prune mid clock)) id = standing s id := by
  simp [standing, apply, Map.erase_other _ other]

/-- Ending an access token does not bring back a row that is gone. -/
theorem absent_finish (tm : Timing) {s : State} {mid : Nat} (gone : s.tokens mid = none)
    (id : Nat) : (finish tm s id).tokens mid = none := by
  unfold finish
  split
  · simp only [apply]
    cases held : s.tokens id with
    | none => exact gone
    | some row =>
      by_cases here : mid = id
      · rw [here, held] at gone
        contradiction
      · simpa [Map.set_other _ _ here] using gone
  · exact gone

end Tokens

namespace Joined

variable {tm : Timing}

/-! ## Transactions of one machine -/

/-- A transaction that takes only an identity step is allowed when the
identity machine allows the step and no rule requires another machine to
move with it. -/
theorem only_identity {j : State} {ev : Identity.Event}
    (ok : Identity.Allowed tm j.identity ev)
    (alone : paired tm j { identity := some ev } = true) :
    Allowed tm j { identity := some ev } :=
  { identity := ok, refresh := trivial, session := trivial, device := trivial,
    artifact := trivial, token := trivial, owners := trivial, passkey := trivial,
    challenge := trivial,
    synchronized := by
      have idle : carried tm j { identity := some ev } = true := carried_idle rfl rfl rfl rfl rfl
      simp [sync, idle, alone] }

/-- A protocol step that leaves standing every row that stood ends no linked
row. -/
theorem carried_keeps {π : Type} {standing : π → Nat → Bool} {before after : π}
    (keeps : ∀ id, standing before id = true → standing after id = true) (usable : Nat → Bool)
    (links : List (Nat × Nat)) : Linked.carried standing before after usable links = true :=
  Linked.carried_iff.mpr fun link _ stood _ => keeps link.2 stood

/-- A protocol whose state a transaction leaves alone ends no linked row. -/
theorem carried_same {π : Type} (standing : π → Nat → Bool) (p : π) (usable : Nat → Bool)
    (links : List (Nat × Nat)) : Linked.carried standing p p usable links = true :=
  carried_keeps (fun _ stood => stood) _ _

/-! ## Protocol rows that no longer stand can be deleted -/

/-- A refresh family that no longer stands can be deleted by the refresh machine alone, on a
clock past its deadline by more than the skew bound. The identity machine is
untouched. -/
theorem refresh_row_can_be_pruned {j : State} {mid : Nat}
    (dead : Refresh.standing j.refresh mid = false) :
    CanReach (Step tm) (fun t => t.refresh.families mid = none ∧ t.identity = j.identity) j := by
  cases found : j.refresh.families mid with
  | none => exact .now ⟨found, rfl⟩
  | some row =>
    let clock := row.born + tm.refreshAbsolute + tm.skew + 1
    let e : Event := { refresh := some (.prune mid clock) }
    have keeps : ∀ id, Refresh.standing j.refresh id = true →
        Refresh.standing (Refresh.apply tm j.refresh (.prune mid clock)) id = true := by
      intro id stood
      have other : id ≠ mid := fun same => by
        rw [same, dead] at stood
        contradiction
      rw [Refresh.standing_prune tm _ other]
      exact stood
    have guard : Refresh.Allowed tm j.refresh (.prune mid clock) := by
      simp only [Refresh.Allowed, found, clock]
      omega
    have travels : carried tm j e = true := by
      simp only [carried, Bool.and_eq_true]
      exact ⟨⟨⟨⟨carried_keeps keeps _ _, carried_same _ _ _ _⟩, carried_same _ _ _ _⟩,
        carried_same _ _ _ _⟩, carried_same _ _ _ _⟩
    have allowed : Allowed tm j e :=
      { identity := trivial, refresh := guard, session := trivial, device := trivial,
        artifact := trivial, token := trivial, owners := trivial, passkey := trivial,
        challenge := trivial,
        synchronized := by
          simp [sync, travels, paired, familyRule, sessionRule, deviceRule, artifactRule,
            tokenRule, ownersRule, owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession,
            e] }
    refine .after ⟨e, allowed, rfl⟩ (.now ⟨?_, rfl⟩)
    have erased : (Refresh.apply tm j.refresh (.prune mid clock)).families mid = none := by
      simp [Refresh.apply]
    exact Linked.settle_keeps (finish := Refresh.finish tm)
      (keeps := fun p : Refresh.State => p.families mid = none)
      (fun p id gone => Refresh.absent_finish tm gone id) erased _

/-- A device grant that no longer stands can be deleted by the device-grant machine alone, on a
clock past its deadline by more than the skew bound. The identity machine is
untouched. -/
theorem device_row_can_be_pruned {j : State} {mid : Nat}
    (dead : Device.standing j.devices mid = false) :
    CanReach (Step tm) (fun t => t.devices.devices mid = none ∧ t.identity = j.identity) j := by
  cases found : j.devices.devices mid with
  | none => exact .now ⟨found, rfl⟩
  | some row =>
    let clock := row.expires + tm.skew + 1
    let e : Event := { device := some (.prune mid clock) }
    have keeps : ∀ id, Device.standing j.devices id = true →
        Device.standing (Device.apply tm j.devices (.prune mid clock)) id = true := by
      intro id stood
      have other : id ≠ mid := fun same => by
        rw [same, dead] at stood
        contradiction
      rw [Device.standing_prune tm _ other]
      exact stood
    have guard : Device.Allowed tm j.devices (.prune mid clock) := by
      simp only [Device.Allowed, found, clock]
      omega
    have travels : carried tm j e = true := by
      simp only [carried, Bool.and_eq_true]
      exact ⟨⟨⟨⟨carried_same _ _ _ _, carried_same _ _ _ _⟩, carried_keeps keeps _ _⟩,
        carried_same _ _ _ _⟩, carried_same _ _ _ _⟩
    have allowed : Allowed tm j e :=
      { identity := trivial, refresh := trivial, session := trivial, device := guard,
        artifact := trivial, token := trivial, owners := trivial, passkey := trivial,
        challenge := trivial,
        synchronized := by
          simp [sync, travels, paired, familyRule, sessionRule, deviceRule, artifactRule,
            tokenRule, ownersRule, owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession,
            e] }
    refine .after ⟨e, allowed, rfl⟩ (.now ⟨?_, rfl⟩)
    have erased : (Device.apply tm j.devices (.prune mid clock)).devices mid = none := by
      simp [Device.apply]
    exact Linked.settle_keeps (finish := Device.finish tm)
      (keeps := fun p : Device.State => p.devices mid = none)
      (fun p id gone => Device.absent_finish tm gone id) erased _

/-- An artifact that no longer stands can be deleted by the artifact machine alone, on a
clock past its deadline by more than the skew bound. The identity machine is
untouched. -/
theorem artifact_row_can_be_pruned {j : State} {mid : Nat}
    (dead : Artifacts.standing j.artifacts mid = false) :
    CanReach (Step tm) (fun t => t.artifacts.rows mid = none ∧ t.identity = j.identity) j := by
  cases found : j.artifacts.rows mid with
  | none => exact .now ⟨found, rfl⟩
  | some row =>
    let clock := row.expires + tm.skew + 1
    let e : Event := { artifact := some (.prune mid clock) }
    have keeps : ∀ id, Artifacts.standing j.artifacts id = true →
        Artifacts.standing (Artifacts.apply tm j.artifacts (.prune mid clock)) id = true := by
      intro id stood
      have other : id ≠ mid := fun same => by
        rw [same, dead] at stood
        contradiction
      rw [Artifacts.standing_prune tm _ other]
      exact stood
    have guard : Artifacts.Allowed tm j.artifacts (.prune mid clock) := by
      simp only [Artifacts.Allowed, found, clock]
      omega
    have travels : carried tm j e = true := by
      simp only [carried, Bool.and_eq_true]
      exact ⟨⟨⟨⟨carried_same _ _ _ _, carried_same _ _ _ _⟩, carried_same _ _ _ _⟩,
        carried_keeps keeps _ _⟩, carried_same _ _ _ _⟩
    have allowed : Allowed tm j e :=
      { identity := trivial, refresh := trivial, session := trivial, device := trivial,
        artifact := guard, token := trivial, owners := trivial, passkey := trivial,
        challenge := trivial,
        synchronized := by
          simp [sync, travels, paired, familyRule, sessionRule, deviceRule, artifactRule,
            tokenRule, ownersRule, owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession,
            e] }
    refine .after ⟨e, allowed, rfl⟩ (.now ⟨?_, rfl⟩)
    have erased : (Artifacts.apply tm j.artifacts (.prune mid clock)).rows mid = none := by
      simp [Artifacts.apply]
    exact Linked.settle_keeps (finish := Artifacts.finish tm)
      (keeps := fun p : Artifacts.State => p.rows mid = none)
      (fun p id gone => Artifacts.absent_finish tm gone id) erased _

/-- An access token that no longer stands can be deleted by the access-token machine alone, on a
clock past its deadline by more than the skew bound. The identity machine is
untouched. -/
theorem token_row_can_be_pruned {j : State} {mid : Nat}
    (dead : Tokens.standing j.tokens mid = false) :
    CanReach (Step tm) (fun t => t.tokens.tokens mid = none ∧ t.identity = j.identity) j := by
  cases found : j.tokens.tokens mid with
  | none => exact .now ⟨found, rfl⟩
  | some row =>
    let clock := row.expires + tm.skew + 1
    let e : Event := { token := some (.prune mid clock) }
    have keeps : ∀ id, Tokens.standing j.tokens id = true →
        Tokens.standing (Tokens.apply tm j.tokens (.prune mid clock)) id = true := by
      intro id stood
      have other : id ≠ mid := fun same => by
        rw [same, dead] at stood
        contradiction
      rw [Tokens.standing_prune tm _ other]
      exact stood
    have guard : Tokens.Allowed tm j.tokens (.prune mid clock) := by
      simp only [Tokens.Allowed, found, Tokens.prunable, clock]
      cases row.phase <;> simp <;> omega
    have travels : carried tm j e = true := by
      simp only [carried, Bool.and_eq_true]
      exact ⟨⟨⟨⟨carried_same _ _ _ _, carried_same _ _ _ _⟩, carried_same _ _ _ _⟩,
        carried_same _ _ _ _⟩, carried_keeps keeps _ _⟩
    have allowed : Allowed tm j e :=
      { identity := trivial, refresh := trivial, session := trivial, device := trivial,
        artifact := trivial, token := guard, owners := trivial, passkey := trivial,
        challenge := trivial,
        synchronized := by
          simp [sync, travels, paired, familyRule, sessionRule, deviceRule, artifactRule,
            tokenRule, ownersRule, owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession,
            e] }
    refine .after ⟨e, allowed, rfl⟩ (.now ⟨?_, rfl⟩)
    have erased : (Tokens.apply tm j.tokens (.prune mid clock)).tokens mid = none := by
      simp [Tokens.apply]
    exact Linked.settle_keeps (finish := Tokens.finish tm)
      (keeps := fun p : Tokens.State => p.tokens mid = none)
      (fun p id gone => Tokens.absent_finish tm gone id) erased _

/-! ## Ending a linked pair -/

/-- Every state reached from a reachable state satisfies the coupling
invariant: ending and pruning never leave a row accepted by one side only. -/
theorem exits_stay_coupled {j k : State} (reached : Star (Step tm) State.initial j)
    (run : Star (Step tm) j k) : Coupled k :=
  coupled (reached.trans run)

/-- A refresh family can always be ended and removed.
From every reachable state, a linked family can reach the state where the identity
machine no longer honours it and the refresh family row is gone. -/
theorem family_exit {j : State} (run : Star (Step tm) State.initial j) {cid mid : Nat}
    (link : (cid, mid) ∈ j.familyLinks) :
    CanReach (Step tm)
      (fun t => Identity.familyUsable t.identity cid = false ∧ t.refresh.families mid = none) j := by
  have pruned : ∀ {k : State}, Star (Step tm) State.initial k → (cid, mid) ∈ k.familyLinks →
      Identity.familyUsable k.identity cid = false →
      CanReach (Step tm)
        (fun t => Identity.familyUsable t.identity cid = false ∧ t.refresh.families mid = none) k := by
    intro k reached held unusable
    have dead : Refresh.standing k.refresh mid = false := by
      rw [← family_agrees reached held]
      exact unusable
    obtain ⟨t, path, gone, same⟩ := refresh_row_can_be_pruned (tm := tm) dead
    exact ⟨t, path, by rw [same]; exact unusable, gone⟩
  cases usable : Identity.familyUsable j.identity cid with
  | false => exact pruned run link usable
  | true =>
    have ok : Identity.Allowed tm j.identity (.revokeFamily cid) := by
      obtain ⟨row, mem, named, _⟩ := Identity.familyUsable_iff.mp usable
      exact List.find?_isSome.mpr ⟨row, mem, by simp [named]⟩
    have allowed : Allowed tm j { identity := some (.revokeFamily cid) } :=
      only_identity ok (by
        simp [paired, familyRule, sessionRule, deviceRule, artifactRule, tokenRule, ownersRule,
          owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession])
    have step : Step tm j (apply tm j { identity := some (.revokeFamily cid) }) := ⟨_, allowed, rfl⟩
    have kept : (cid, mid) ∈ (apply tm j { identity := some (.revokeFamily cid) }).familyLinks := link
    exact .after step (pruned (run.tail step) kept (Identity.revokeFamily_ends tm j.identity cid))

/-- A session can always be ended, and ending it removes it.
From every reachable state, a linked session can reach the state where the identity
machine no longer honours it and the browser session row is gone. -/
theorem session_exit {j : State} (run : Star (Step tm) State.initial j) {cid mid : Nat}
    (link : (cid, mid) ∈ j.sessionLinks) :
    CanReach (Step tm)
      (fun t => Identity.sessionUsable t.identity cid = false ∧ t.sessions.sessions mid = none) j := by
  have pruned : ∀ {k : State}, Star (Step tm) State.initial k → (cid, mid) ∈ k.sessionLinks →
      Identity.sessionUsable k.identity cid = false →
      CanReach (Step tm)
        (fun t => Identity.sessionUsable t.identity cid = false ∧ t.sessions.sessions mid = none) k := by
    intro k reached held unusable
    have dead : Session.standing k.sessions mid = false := by
      rw [← session_agrees reached held]
      exact unusable
    refine .now ⟨unusable, ?_⟩
    simpa [Session.standing] using dead
  cases usable : Identity.sessionUsable j.identity cid with
  | false => exact pruned run link usable
  | true =>
    have ok : Identity.Allowed tm j.identity (.logout cid) := by
      obtain ⟨row, mem, named, _⟩ := Identity.sessionUsable_iff.mp usable
      exact List.find?_isSome.mpr ⟨row, mem, by simp [named]⟩
    have allowed : Allowed tm j { identity := some (.logout cid) } :=
      only_identity ok (by
        simp [paired, familyRule, sessionRule, deviceRule, artifactRule, tokenRule, ownersRule,
          owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession])
    have step : Step tm j (apply tm j { identity := some (.logout cid) }) := ⟨_, allowed, rfl⟩
    have kept : (cid, mid) ∈ (apply tm j { identity := some (.logout cid) }).sessionLinks := link
    exact .after step (pruned (run.tail step) kept (Identity.logout_ends tm j.identity cid))

/-- A device grant can always be ended and removed.
From every reachable state, a linked device grant can reach the state where the identity
machine no longer honours it and the device-grant row is gone. -/
theorem device_exit {j : State} (run : Star (Step tm) State.initial j) {cid mid : Nat}
    (link : (cid, mid) ∈ j.deviceLinks) :
    CanReach (Step tm)
      (fun t => Identity.deviceOpen t.identity cid = false ∧ t.devices.devices mid = none) j := by
  have pruned : ∀ {k : State}, Star (Step tm) State.initial k → (cid, mid) ∈ k.deviceLinks →
      Identity.deviceOpen k.identity cid = false →
      CanReach (Step tm)
        (fun t => Identity.deviceOpen t.identity cid = false ∧ t.devices.devices mid = none) k := by
    intro k reached held unusable
    have dead : Device.standing k.devices mid = false := by
      rw [← device_agrees reached held]
      exact unusable
    obtain ⟨t, path, gone, same⟩ := device_row_can_be_pruned (tm := tm) dead
    exact ⟨t, path, by rw [same]; exact unusable, gone⟩
  cases usable : Identity.deviceOpen j.identity cid with
  | false => exact pruned run link usable
  | true =>
    have ok : Identity.Allowed tm j.identity (.cancelDevice cid) := by
      simp only [Identity.deviceOpen, List.any_eq_true, decide_eq_true_eq] at usable
      obtain ⟨row, mem, named⟩ := usable
      exact List.find?_isSome.mpr ⟨row, mem, by simp [named]⟩
    have allowed : Allowed tm j { identity := some (.cancelDevice cid) } :=
      only_identity ok (by
        simp [paired, familyRule, sessionRule, deviceRule, artifactRule, tokenRule, ownersRule,
          owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession])
    have step : Step tm j (apply tm j { identity := some (.cancelDevice cid) }) := ⟨_, allowed, rfl⟩
    have kept : (cid, mid) ∈ (apply tm j { identity := some (.cancelDevice cid) }).deviceLinks := link
    exact .after step (pruned (run.tail step) kept (Identity.cancelDevice_ends tm j.identity cid))

/-- An artifact can always be ended and removed.
From every reachable state, a linked artifact can reach the state where the identity
machine no longer honours it and the artifact row is gone. -/
theorem artifact_exit {j : State} (run : Star (Step tm) State.initial j) {cid mid : Nat}
    (link : (cid, mid) ∈ j.artifactLinks) :
    CanReach (Step tm)
      (fun t => Identity.artifactOpen t.identity cid = false ∧ t.artifacts.rows mid = none) j := by
  have pruned : ∀ {k : State}, Star (Step tm) State.initial k → (cid, mid) ∈ k.artifactLinks →
      Identity.artifactOpen k.identity cid = false →
      CanReach (Step tm)
        (fun t => Identity.artifactOpen t.identity cid = false ∧ t.artifacts.rows mid = none) k := by
    intro k reached held unusable
    have dead : Artifacts.standing k.artifacts mid = false := by
      rw [← artifact_agrees reached held]
      exact unusable
    obtain ⟨t, path, gone, same⟩ := artifact_row_can_be_pruned (tm := tm) dead
    exact ⟨t, path, by rw [same]; exact unusable, gone⟩
  cases usable : Identity.artifactOpen j.identity cid with
  | false => exact pruned run link usable
  | true =>
    have ok : Identity.Allowed tm j.identity (.dropArtifact cid) := by
      simp only [Identity.artifactOpen, List.any_eq_true, decide_eq_true_eq] at usable
      obtain ⟨row, mem, named⟩ := usable
      exact List.find?_isSome.mpr ⟨row, mem, by simp [named]⟩
    have allowed : Allowed tm j { identity := some (.dropArtifact cid) } :=
      only_identity ok (by
        simp [paired, familyRule, sessionRule, deviceRule, artifactRule, tokenRule, ownersRule,
          owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession])
    have step : Step tm j (apply tm j { identity := some (.dropArtifact cid) }) := ⟨_, allowed, rfl⟩
    have kept : (cid, mid) ∈ (apply tm j { identity := some (.dropArtifact cid) }).artifactLinks := link
    exact .after step (pruned (run.tail step) kept (Identity.dropArtifact_ends tm j.identity cid))

/-- A credential can always be ended and its access token removed.
From every reachable state, a linked credential can reach the state where the identity
machine no longer honours it and the access-token row is gone. -/
theorem credential_exit {j : State} (run : Star (Step tm) State.initial j) {cid mid : Nat}
    (link : (cid, mid) ∈ j.tokenLinks) :
    CanReach (Step tm)
      (fun t => Identity.tokenUsable t.identity.core cid = false ∧ t.tokens.tokens mid = none) j := by
  have pruned : ∀ {k : State}, Star (Step tm) State.initial k → (cid, mid) ∈ k.tokenLinks →
      Identity.tokenUsable k.identity.core cid = false →
      CanReach (Step tm)
        (fun t => Identity.tokenUsable t.identity.core cid = false ∧ t.tokens.tokens mid = none) k := by
    intro k reached held unusable
    have dead : Tokens.standing k.tokens mid = false := by
      rw [← token_agrees reached held]
      exact unusable
    obtain ⟨t, path, gone, same⟩ := token_row_can_be_pruned (tm := tm) dead
    exact ⟨t, path, by rw [same]; exact unusable, gone⟩
  cases usable : Identity.tokenUsable j.identity.core cid with
  | false => exact pruned run link usable
  | true =>
    have ok : Identity.Allowed tm j.identity (.revokeToken cid) := by
      obtain ⟨token, mem, named, _⟩ := Identity.tokenUsable_iff.mp usable
      exact ⟨token, mem, named⟩
    have allowed : Allowed tm j { identity := some (.revokeToken cid) } :=
      only_identity ok (by
        simp [paired, familyRule, sessionRule, deviceRule, artifactRule, tokenRule, ownersRule,
          owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession])
    have step : Step tm j (apply tm j { identity := some (.revokeToken cid) }) := ⟨_, allowed, rfl⟩
    have kept : (cid, mid) ∈ (apply tm j { identity := some (.revokeToken cid) }).tokenLinks := link
    exact .after step (pruned (run.tail step) kept (Identity.revokeToken_ends tm j.identity cid))

/-! ## The identity machine's revoked rows -/

/-- A credential row can be deleted from the identity machine: revoked if it
is not already, then pruned. -/
theorem credential_row_can_be_pruned (j : State) {id : Nat}
    (held : ∃ token ∈ j.identity.core.tokens, token.id = id) :
    CanReach (Step tm) (fun t => ∀ token ∈ t.identity.core.tokens, token.id ≠ id) j := by
  have revoke : Allowed tm j { identity := some (.revokeToken id) } :=
    only_identity held (by
      simp [paired, familyRule, sessionRule, deviceRule, artifactRule, tokenRule, ownersRule,
        owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession])
  refine .after ⟨_, revoke, rfl⟩ ?_
  have tokens : (apply tm j { identity := some (.revokeToken id) }).identity.core.tokens =
      j.identity.core.tokens.map fun token =>
        if token.id = id then { token with revoked := true } else token := rfl
  have ok : Identity.Allowed tm (apply tm j { identity := some (.revokeToken id) }).identity
      (.pruneToken id) := by
    obtain ⟨token, mem, named⟩ := held
    refine ⟨⟨{ token with revoked := true }, ?_, named⟩, fun row within same => .inl ?_⟩
    · rw [tokens]
      exact List.mem_map.mpr ⟨token, mem, by simp [named]⟩
    · rw [tokens] at within
      obtain ⟨old, _, rfl⟩ := List.mem_map.mp within
      by_cases here : old.id = id <;> simp [here] at same ⊢
  have prune := only_identity (tm := tm) ok (by
    simp [paired, familyRule, sessionRule, deviceRule, artifactRule, tokenRule, ownersRule,
      owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession])
  refine .after ⟨_, prune, rfl⟩ (.now fun token mem => ?_)
  change token ∈ List.filter _ _ at mem
  simpa using (List.mem_filter.mp mem).2

/-- A family row can be deleted from the identity machine: revoked if it is
not already, then pruned. -/
theorem family_row_can_be_pruned (j : State) {family : Nat}
    (held : (Identity.familyOf j.identity family).isSome = true) :
    CanReach (Step tm) (fun t => Identity.familyOf t.identity family = none) j := by
  have revoke : Allowed tm j { identity := some (.revokeFamily family) } :=
    only_identity held (by
      simp [paired, familyRule, sessionRule, deviceRule, artifactRule, tokenRule, ownersRule,
        owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession])
  refine .after ⟨_, revoke, rfl⟩ ?_
  have families : (apply tm j { identity := some (.revokeFamily family) }).identity.families =
      j.identity.families.map fun row =>
        if decide (row.id = family) then { row with revoked := true } else row := rfl
  have ok : Identity.Allowed tm (apply tm j { identity := some (.revokeFamily family) }).identity
      (.pruneFamily family) := by
    obtain ⟨row, mem, named⟩ := List.find?_isSome.mp held
    refine ⟨List.find?_isSome.mpr ⟨{ row with revoked := true }, ?_, named⟩, fun other within same => ?_⟩
    · rw [families]
      exact List.mem_map.mpr ⟨row, mem, by simp [named]⟩
    · rw [families] at within
      obtain ⟨old, _, rfl⟩ := List.mem_map.mp within
      by_cases here : old.id = family <;> simp [here] at same ⊢
  have prune := only_identity (tm := tm) ok (by
    simp [paired, familyRule, sessionRule, deviceRule, artifactRule, tokenRule, ownersRule,
      owed, passkeyRule, ceilingRule, consumesChallenge, newFamily, newSession])
  refine .after ⟨_, prune, rfl⟩ (.now ?_)
  change List.find? _ (List.filter _ _) = none
  simp [List.find?_eq_none]

end Joined

end Hub.Iam
