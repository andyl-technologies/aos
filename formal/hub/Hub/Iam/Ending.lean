import Hub.Iam.Linked
import Hub.Iam.Refresh
import Hub.Iam.Sessions
import Hub.Iam.Devices
import Hub.Iam.Artifacts
import Hub.Iam.Credentials

/-!
# Which rows stand, and how each protocol ends one

For each identity protocol this module says when a row is still in force
(`standing`) and names the protocol's own step that ends it (`finish`).
`Hub.Iam.Joined` uses the pair to end, in the transaction that revokes a
credential or deletes a principal, every protocol row that depended on it.

| Protocol | A row stands while | It is ended by |
|---|---|---|
| Refresh families | it exists and is not revoked | `revoke` |
| Browser sessions | it exists | `logout` |
| Device grants | it is pending, or approved and not collected | `deny` |
| Single-use artifacts | it is pending | `cancel` |
| Access tokens | it exists and is not retired | `retire` |

Whether a row has *expired* is not part of standing: expiry is a comparison
against one replica's clock and is checked where a row is used. A row that
stands and has expired is ended by its protocol's prune step, like any other.

`finish` takes the ending step when the protocol allows it and otherwise
changes nothing, so it is always a step of the protocol or no step
(`finish_run`). It never issues an identifier (`finish_opened`,
`finish_issued`) and never creates a row.

## Theorems

For each of `Refresh`, `Session`, `Device`, `Artifacts`, `Tokens`:

* `ends`: ending a row leaves it not standing and changes no other row's
  standing.
* `finish_run`: ending a row is a run of the protocol.
* `finish_opened` / `finish_issued`: ending a row issues no identifier.
* `standing_new`: the row a creating step makes stands.
* `counter_step`: no step lowers the identifier counter.
-/

namespace Hub.Iam

namespace Refresh

/-- Whether a family is in force: it exists and is not revoked. -/
def standing (s : State) (id : Nat) : Bool :=
  match s.families id with
  | some row => !row.revoked
  | none => false

/-- The state after a family is revoked, if it exists. -/
def finish (tm : Timing) (s : State) (id : Nat) : State :=
  if (s.families id).isSome then apply tm s (.revoke id) else s

/-- Revoking a family ends it and affects no other family. -/
theorem ends (tm : Timing) : Linked.Ends standing (finish tm) := by
  refine ⟨fun s id => ?_, fun s id other differs => ?_⟩
  · unfold finish
    cases found : s.families id with
    | none => simp [standing, found]
    | some row => simp [standing, apply, found]
  · unfold finish
    cases found : s.families id with
    | none => simp
    | some row => simp [standing, apply, found, Map.set_other _ _ differs]

/-- Revoking a family is a run of the refresh machine. -/
theorem finish_run (tm : Timing) (s : State) (id : Nat) : Star (Step tm) s (finish tm s id) := by
  unfold finish
  split
  · next found => exact .single ⟨.revoke id, found, rfl⟩
  · exact .refl s

/-- Revoking a family issues no identifier. -/
theorem finish_opened (tm : Timing) (s : State) (id : Nat) :
    (finish tm s id).opened = s.opened := by
  unfold finish
  cases found : s.families id with
  | none => simp
  | some row => simp [apply, found]

/-- A family just started stands. -/
theorem standing_new (tm : Timing) (s : State) (clock : Nat) :
    standing (apply tm s (.start clock)) (s.opened + 1) = true := by
  simp [standing, apply]

/-- No step lowers the family counter. -/
theorem counter_step (tm : Timing) (s : State) (e : Event) : s.opened ≤ (apply tm s e).opened := by
  cases e with
  | start clock => simp [apply]
  | present family generation clock =>
    simp only [apply]
    split
    · split <;> exact Nat.le_refl _
    · exact Nat.le_refl _
  | revoke family =>
    simp only [apply]
    split <;> exact Nat.le_refl _
  | prune family clock => exact Nat.le_refl _

end Refresh

namespace Session

/-- Whether a session is in force: its row exists. -/
def standing (s : State) (id : Nat) : Bool :=
  (s.sessions id).isSome

/-- The state after a session is ended, if it exists. -/
def finish (s : State) (id : Nat) : State :=
  if (s.sessions id).isSome then apply s (.logout id) else s

/-- Ending a session removes it and affects no other session. -/
theorem ends : Linked.Ends standing finish := by
  refine ⟨fun s id => ?_, fun s id other differs => ?_⟩
  · unfold finish
    cases found : s.sessions id with
    | none => simp [standing, found]
    | some row => simp [standing, apply]
  · unfold finish
    cases found : s.sessions id with
    | none => simp
    | some row => simp [standing, apply, Map.erase_other _ differs]

/-- Ending a session is a run of the session machine. -/
theorem finish_run (tm : Timing) (s : State) (id : Nat) : Star (Step tm) s (finish s id) := by
  unfold finish
  split
  · next found => exact .single ⟨.logout id, found, rfl⟩
  · exact .refl s

/-- Ending a session issues no identifier. -/
theorem finish_issued (s : State) (id : Nat) : (finish s id).issued = s.issued := by
  unfold finish
  split <;> rfl

/-- A session just created stands. -/
theorem standing_new (s : State) (user csrf clock : Nat) :
    standing (apply s (.login user csrf clock)) (s.issued + 1) = true := by
  simp [standing, apply]

/-- No step lowers the session counter. -/
theorem counter_step (s : State) (e : Event) : s.issued ≤ (apply s e).issued := by
  cases e with
  | login user csrf clock => simp [apply]
  | touch id clock =>
    simp only [apply]
    split <;> exact Nat.le_refl _
  | reauthenticate id clock =>
    simp only [apply]
    split <;> exact Nat.le_refl _
  | logout id => exact Nat.le_refl _
  | prune id clock => exact Nat.le_refl _

end Session

namespace Device

/-- Whether a device grant is in force: it is pending, or approved and not
yet collected. -/
def standing (s : State) (id : Nat) : Bool :=
  match s.devices id with
  | some grant => decide (grant.phase = .pending) || grant.phase.isApproved
  | none => false

/-- The state after a device grant is denied or its approval withdrawn, if it
is still in force. -/
def finish (tm : Timing) (s : State) (id : Nat) : State :=
  if Allowed tm s (.deny id) then apply tm s (.deny id) else s

/-- Denying a grant ends it and affects no other grant. -/
theorem ends (tm : Timing) : Linked.Ends standing (finish tm) := by
  refine ⟨fun s id => ?_, fun s id other differs => ?_⟩
  · unfold finish
    cases found : s.devices id with
    | none => simp [standing, Allowed, found]
    | some grant =>
      by_cases open_ : grant.phase = .pending ∨ grant.phase.isApproved = true
      · have allowed : Allowed tm s (.deny id) := by
          simp only [Allowed, found]
          exact open_
        simp only [allowed, ↓reduceIte]
        simp [standing, apply, found, Phase.isApproved]
      · have refused : ¬ Allowed tm s (.deny id) := by
          simp only [Allowed, found]
          exact open_
        simp only [refused, ↓reduceIte]
        simpa [standing, found] using open_
  · unfold finish
    split
    · cases found : s.devices id with
      | none => simp [apply, found]
      | some grant => simp [standing, apply, found, Map.set_other _ _ differs]
    · rfl

/-- Denying a grant is a run of the device-grant machine. -/
theorem finish_run (tm : Timing) (s : State) (id : Nat) : Star (Step tm) s (finish tm s id) := by
  unfold finish
  split
  · next allowed => exact .single ⟨.deny id, allowed, rfl⟩
  · exact .refl s

/-- Denying a grant issues no device code. -/
theorem finish_issued (tm : Timing) (s : State) (id : Nat) :
    (finish tm s id).issued = s.issued := by
  unfold finish
  split
  · simp only [apply]
    split <;> rfl
  · rfl

/-- A device grant just started stands. -/
theorem standing_new (tm : Timing) (s : State) (requested : List Permission) (clock : Nat) :
    standing (apply tm s (.start requested clock)) (s.issued + 1) = true := by
  simp [standing, apply]

/-- No step lowers the device-code counter. -/
theorem counter_step (tm : Timing) (s : State) (e : Event) : s.issued ≤ (apply tm s e).issued := by
  cases e with
  | start requested clock => simp [apply]
  | approve code grants ctx clock =>
    simp only [apply]
    split <;> exact Nat.le_refl _
  | deny code =>
    simp only [apply]
    split <;> exact Nat.le_refl _
  | poll code clock =>
    simp only [apply]
    split <;> exact Nat.le_refl _
  | prune code clock => exact Nat.le_refl _

end Device

namespace Artifacts

/-- Whether an artifact is in force: it is pending. -/
def standing (s : State) (id : Nat) : Bool :=
  match s.rows id with
  | some row => decide (row.status = .pending)
  | none => false

/-- The state after an artifact is cancelled, if it is pending. -/
def finish (tm : Timing) (s : State) (id : Nat) : State :=
  if Allowed tm s (.cancel id) then apply tm s (.cancel id) else s

/-- Cancelling an artifact ends it and affects no other artifact. -/
theorem ends (tm : Timing) : Linked.Ends standing (finish tm) := by
  refine ⟨fun s id => ?_, fun s id other differs => ?_⟩
  · unfold finish
    cases found : s.rows id with
    | none => simp [standing, Allowed, found]
    | some row =>
      by_cases pending : row.status = .pending
      · simp [standing, Allowed, apply, found, pending]
      · simp [standing, Allowed, found, pending]
  · unfold finish
    split
    · cases found : s.rows id with
      | none => simp [apply, found]
      | some row => simp [standing, apply, found, Map.set_other _ _ differs]
    · rfl

/-- Cancelling an artifact is a run of the artifact machine. -/
theorem finish_run (tm : Timing) (s : State) (id : Nat) : Star (Step tm) s (finish tm s id) := by
  unfold finish
  split
  · next allowed => exact .single ⟨.cancel id, allowed, rfl⟩
  · exact .refl s

/-- Cancelling an artifact issues no key. -/
theorem finish_issued (tm : Timing) (s : State) (id : Nat) :
    (finish tm s id).issued = s.issued := by
  unfold finish
  split
  · simp only [apply]
    split <;> rfl
  · rfl

/-- An artifact just issued stands. -/
theorem standing_new (tm : Timing) (s : State) (kind : Kind) (binding clock : Nat) :
    standing (apply tm s (.issue kind binding clock)) (s.issued + 1) = true := by
  simp [standing, apply]

/-- No step lowers the artifact-key counter. -/
theorem counter_step (tm : Timing) (s : State) (e : Event) : s.issued ≤ (apply tm s e).issued := by
  cases e with
  | issue kind binding clock => simp [apply]
  | consume key binding clock =>
    simp only [apply]
    split <;> exact Nat.le_refl _
  | cancel key =>
    simp only [apply]
    split <;> exact Nat.le_refl _
  | prune key clock => exact Nat.le_refl _

end Artifacts

namespace Tokens

/-- Whether an access token is in force: it exists and is not retired. -/
def standing (s : State) (id : Nat) : Bool :=
  match s.tokens id with
  | some token => decide (token.phase ≠ .retired)
  | none => false

/-- The state after an access token is retired, if it exists. -/
def finish (tm : Timing) (s : State) (id : Nat) : State :=
  if (s.tokens id).isSome then apply tm s (.retire id) else s

/-- Retiring a token ends it and affects no other token. -/
theorem ends (tm : Timing) : Linked.Ends standing (finish tm) := by
  refine ⟨fun s id => ?_, fun s id other differs => ?_⟩
  · unfold finish
    cases found : s.tokens id with
    | none => simp [standing, found]
    | some token => simp [standing, apply, found]
  · unfold finish
    cases found : s.tokens id with
    | none => simp
    | some token => simp [standing, apply, found, Map.set_other _ _ differs]

/-- Retiring a token is a run of the access-token machine. -/
theorem finish_run (tm : Timing) (s : State) (id : Nat) : Star (Step tm) s (finish tm s id) := by
  unfold finish
  split
  · next found => exact .single ⟨.retire id, found, rfl⟩
  · exact .refl s

/-- Retiring a token issues no identifier. -/
theorem finish_issued (tm : Timing) (s : State) (id : Nat) :
    (finish tm s id).issued = s.issued := by
  unfold finish
  cases found : s.tokens id with
  | none => simp
  | some token => simp [apply, found]

/-- A token just issued stands. -/
theorem standing_new (tm : Timing) (s : State) (perms : List Permission) (clock : Nat) :
    standing (apply tm s (.issue perms clock)) (s.issued + 1) = true := by
  simp [standing, apply]

/-- The successor a rotation issues stands. -/
theorem standing_successor (tm : Timing) {s : State} {id : Nat} {token : AccessToken}
    (found : s.tokens id = some token) (clock : Nat) :
    standing (apply tm s (.rotate id clock)) (s.issued + 1) = true := by
  simp [standing, apply, found]

/-- No step lowers the token counter. -/
theorem counter_step (tm : Timing) (s : State) (e : Event) : s.issued ≤ (apply tm s e).issued := by
  cases e with
  | issue perms clock => simp [apply]
  | rotate id clock =>
    simp only [apply]
    split
    · exact Nat.le_succ _
    · exact Nat.le_refl _
  | retire id =>
    simp only [apply]
    split <;> exact Nat.le_refl _
  | prune id clock => exact Nat.le_refl _

end Tokens

end Hub.Iam
