import Hub.Machine

/-!
# Zero-downtime dual-key rotation

Symmetric HMAC secrets shared across Hub boundaries (`JwtKeys`,
`HybridIngressKey`, and `StorageWorkKey`) rotate without downtime through an
overlap window:

1. **Stage / cutover (`rotate next`).** A fresh key `next` (never previously
   used or retired) becomes `active`, while the former `active` key moves into
   `previous`. Every newly signed token or envelope is signed with `active`;
   verification accepts either `active` or `previous`.
2. **Retire (`retire`).** Once every in-flight token signed with `previous`
   has expired and every peer has cut over, `previous` is cleared and appended
   to `retired`. From that point forward, `previous` is permanently refused.

## Theorems

* `active_always_verifies`: the key used for signing always verifies.
* `rotate_preserves_inflight`: rotating to a fresh key keeps tokens signed by
  the pre-rotation active key valid during the overlap window while immediately
  signing new tokens with the new key.
* `retire_rejects_previous`: retiring the overlap key permanently rejects
  tokens signed by it while keeping the active key valid.
* `Inv.step`, `Inv.reach`: active and overlap keys are always distinct and
  never overlap with the retired set.
* `retired_never_verifies`: in every reachable state, no retired key verifies.
* `zero_downtime_cutover`: a complete `rotate` followed by `retire` leaves
  `next` active, clears `previous`, and records the old key as retired.
-/

namespace Hub.Runtime.KeyRotation

/-- State of one dual-key HMAC keyring across rotations. -/
structure Keyring where
  /-- Key currently used to sign new tokens or envelopes. -/
  active : String
  /-- Optional previous key accepted only for verification during overlap. -/
  previous : Option String := none
  /-- Keys that have completed retirement and must never verify again. -/
  retired : List String := []
  deriving DecidableEq, Repr

/-- Keyring invariant: active and previous keys are distinct and never retired. -/
structure Inv (kr : Keyring) : Prop where
  /-- The active key has never been retired. -/
  activeFresh : kr.active ∉ kr.retired
  /-- If an overlap key is present, it differs from `active` and is not retired. -/
  previousFresh : ∀ p, kr.previous = some p → p ≠ kr.active ∧ p ∉ kr.retired

/-- Initial single-key keyring. -/
def Keyring.initial (initialKey : String) : Keyring :=
  { active := initialKey, previous := none, retired := [] }

/-- Initial keyring satisfies the invariant. -/
theorem Inv.initial (k : String) : Inv (Keyring.initial k) where
  activeFresh := by simp [Keyring.initial]
  previousFresh := by simp [Keyring.initial]

/-- Key used for outbound signing: always the active key. -/
def sign (kr : Keyring) : String :=
  kr.active

/-- Whether a token signed with `signer` is accepted by `kr`. -/
def verify (kr : Keyring) (signer : String) : Bool :=
  decide (signer = kr.active) || decide (kr.previous = some signer)

/-- Rotation steps. -/
inductive Event where
  /-- Promote a fresh key to `active` and retain the old `active` as `previous`. -/
  | rotate (next : String)
  /-- Drop `previous` from verification and record it as permanently retired. -/
  | retire
  deriving DecidableEq, Repr

/-- Refusal reasons for invalid rotation steps. -/
inductive Refusal where
  /-- An overlap key is already active; retire it before starting another rotation. -/
  | overlapInProgress
  /-- The candidate key is already active or was previously retired. -/
  | keyReused
  /-- There is no previous key to retire. -/
  | noPreviousKey
  deriving DecidableEq, Repr

/-- Decides whether a rotation event is allowed on `kr`. -/
def check (kr : Keyring) : Event → Except Refusal Unit
  | .rotate next =>
    if kr.previous.isSome then .error .overlapInProgress
    else if next = kr.active || next ∈ kr.retired then .error .keyReused
    else .ok ()
  | .retire =>
    if kr.previous.isSome then .ok () else .error .noPreviousKey

/-- Applies an allowed rotation event. -/
def apply (kr : Keyring) : Event → Keyring
  | .rotate next =>
    { active := next, previous := some kr.active, retired := kr.retired }
  | .retire =>
    match kr.previous with
    | some prev => { active := kr.active, previous := none, retired := prev :: kr.retired }
    | none => kr

/-- One transition of the dual-key rotation machine. -/
def Step (kr kr' : Keyring) : Prop :=
  ∃ e, check kr e = .ok () ∧ kr' = apply kr e

/-- The active signing key always verifies. -/
theorem active_always_verifies (kr : Keyring) : verify kr (sign kr) = true := by
  simp [verify, sign]

/-- Rotating to a fresh key preserves verification of both in-flight tokens
signed under the old active key and new tokens signed under `next`. -/
theorem rotate_preserves_inflight {kr : Keyring} {next : String}
    (_ok : check kr (.rotate next) = .ok ()) :
    let kr' := apply kr (.rotate next)
    sign kr' = next ∧ verify kr' kr.active = true ∧ verify kr' next = true := by
  simp [apply, sign, verify]

/-- Retiring the overlap key rejects tokens signed under it while keeping the
active key valid. -/
theorem retire_rejects_previous {kr : Keyring} (inv : Inv kr) {prev : String}
    (hasPrev : kr.previous = some prev) :
    let kr' := apply kr .retire
    verify kr' prev = false ∧ verify kr' kr.active = true := by
  have ne : prev ≠ kr.active := (inv.previousFresh prev hasPrev).1
  simp [apply, hasPrev, verify, ne]

/-- Every allowed step preserves the keyring invariant. -/
theorem Inv.step {kr kr' : Keyring} (inv : Inv kr) (step : Step kr kr') : Inv kr' := by
  rcases step with ⟨e, ok, rfl⟩
  cases e with
  | rotate next =>
    simp only [check] at ok
    split at ok
    · cases ok
    · rename_i noPrev
      split at ok
      · cases ok
      · rename_i fresh
        simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at fresh
        exact
          { activeFresh := fresh.2
            previousFresh := fun p hp => by
              simp only [apply, Option.some.injEq] at hp
              subst hp
              exact ⟨Ne.symm fresh.1, inv.activeFresh⟩ }
  | retire =>
    simp only [check] at ok
    cases hprev : kr.previous with
    | none => simp [hprev] at ok
    | some prev =>
      have ⟨ne, _⟩ := inv.previousFresh prev hprev
      exact
        { activeFresh := by
            simp only [apply, hprev, List.mem_cons, not_or]
            exact ⟨Ne.symm ne, inv.activeFresh⟩
          previousFresh := by simp [apply, hprev] }

/-- Every reachable keyring satisfies `Inv`. -/
theorem Inv.reach {initial kr : Keyring} (h0 : Inv initial) (run : Star Step initial kr) : Inv kr :=
  Star.invariant (inv := Inv) (fun _ _ inv step => inv.step step) run h0

/-- In every invariant keyring, a retired key is never accepted. -/
theorem retired_never_verifies {kr : Keyring} (inv : Inv kr) {k : String}
    (ret : k ∈ kr.retired) : verify kr k = false := by
  have neActive : k ≠ kr.active := fun h => inv.activeFresh (h ▸ ret)
  have nePrev : kr.previous ≠ some k := fun h => (inv.previousFresh k h).2 ret
  simp [verify, neActive, nePrev]

/-- A full `rotate` followed by `retire` moves signing to `next`, clears the
overlap slot, and records the previous key as retired. -/
theorem zero_downtime_cutover {kr : Keyring} {next : String}
    (_ok : check kr (.rotate next) = .ok ()) :
    let mid := apply kr (.rotate next)
    let done := apply mid .retire
    check mid .retire = .ok () ∧
      done.active = next ∧ done.previous = none ∧ kr.active ∈ done.retired := by
  simp [check, apply]

end Hub.Runtime.KeyRotation
