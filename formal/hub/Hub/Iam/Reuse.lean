import Hub.Clock
import Hub.Iam.Timing
import Hub.Iam.Refresh

/-!
# How long a replayed refresh credential lasts

`Hub.Iam.Refresh` proves that a copied refresh credential is good for one
use: the second presentation of a generation, by whichever holder comes
second, revokes the family, and a revoked family never mints again. This
module says how long access can last after that, in seconds, on clocks that
are not shared.

## The two verifiers

**A gate that reads the credential's row.** Revoking a family revokes its
backing credential in the same step (`Hub.Iam.IdentitySafety`), and the gate
refuses a revoked credential. The bearer already minted is dead in the state
the revocation commits. No clock is involved (`live_gate_window_is_zero`).

**A verifier that checks only signature and expiry.** A verifier with no
database (a cached decision, an edge worker between refreshes of its view)
accepts a bearer until the bearer expires by the verifier's own clock. The
bearer was minted before the revocation, because a revoked family mints
nothing (`Hub.Iam.Refresh.revoked_never_mints`), and it carries an expiry one
access-JWT lifetime after the minting replica's reading. So it is accepted
for at most one access-JWT lifetime after the revocation, plus the
disagreement between the clocks involved (`bearer_dies_within_lifetime`):

```text
on the revoking replica's clock, every acceptance happens before
    revokedAt + accessJwt + 2 * skew
```

One skew term is the minting replica's clock against the revoker's at the
revocation; the other is the verifier's against the revoker's at the
acceptance. Both are needed: `window_is_tight` gives readings within the
bound that reach the last second of the window.

## The whole theft

If the thief rotates first, it holds the login until the legitimate holder
presents its now-consumed credential. That is client behavior and cannot be
proved: `theft_window` takes it as the hypothesis `detected`, a bound on how
long after the theft the legitimate holder next refreshes, measured on the
revoking replica's clock. A client refreshes when its bearer expires, so the
deployed value of that bound is one access-JWT lifetime. The thief's access
then ends within `detectWithin + accessJwt + 2 * skew` of the theft through a
signature-only verifier, and within `detectWithin` through the gate.

## Which skew bound is authoritative

`Hub.Clock.Skew.standard` (5 seconds) is the platform assumption: the bound a
deployment must keep between its replicas' clocks, by time synchronization
that alarms and stops serving when it cannot. It is the only statement about
clocks that the deployment owes the model.

`Hub.Iam.Timing.skew` (30 seconds) is not a second assumption. It is the
*margin* the identity protocols add before treating something as dead
everywhere: a nonce is forgotten, and a row pruned, only when it is expired
by more than the margin. A margin is sound whenever it is at least the
platform bound (`near_of_agree`), and `margin_covers_platform` proves the
deployed margin is. It is larger on purpose: forgetting a nonce early admits
a replay, forgetting it late costs a row, so the margin is set well above
the bound rather than at it. The window in this module is stated with the
platform bound, because it is a statement about real disagreement between
clocks, not about when to prune.

## Theorems

* `margin_covers_platform`: the identity margin is at least the platform
  skew bound.
* `near_of_agree`: readings that agree within a bound no larger than the
  margin satisfy the hypothesis the identity pruning theorems take.
* `dead_everywhere_of_agree`: `Timing.dead_everywhere` restated over
  `Hub.Clock.Agree` with the platform bound.
* `bearer_dies_within_lifetime`: after a family is revoked, a bearer minted
  from it is accepted by a signature-only verifier for less than one
  access-JWT lifetime plus twice the skew bound, on the revoker's clock.
* `standard_window`: with the deployed values that is 3610 seconds.
* `window_is_tight`: readings within the bound reach the last second of the
  window, so neither skew term can be dropped.
* `live_gate_window_is_zero`: a gate that reads the family honors no bearer
  after the revocation, on any clock.
* `theft_window`: given a bound on when the legitimate holder next refreshes,
  the thief's access through a signature-only verifier ends within that
  bound plus the window.
-/

namespace Hub.Iam.Reuse

open Hub.Clock (Skew Agree)

/-! ## The margin and the platform bound -/

/-- The deployed identity margin is at least the platform's skew bound. -/
theorem margin_covers_platform : Skew.standard.bound ≤ Timing.standard.skew := by
  decide

/-- Two readings of one instant that agree within a bound no larger than the
identity margin are within the margin of each other. This is the `near`
hypothesis of the identity pruning theorems. -/
theorem near_of_agree {k : Skew} {tm : Timing} {clock other : Nat} (agree : Agree k clock other)
    (covered : k.bound ≤ tm.skew) : clock ≤ other + tm.skew := by
  have ⟨ahead, _⟩ := agree
  omega

/-- A deadline that one replica sees passed by more than the identity margin
has passed for every replica whose clock agrees with it within the platform
bound. -/
theorem dead_everywhere_of_agree {k : Skew} {tm : Timing} {deadline clock other : Nat}
    (passed : deadline + tm.skew < clock) (agree : Agree k clock other)
    (covered : k.bound ≤ tm.skew) : deadline < other :=
  Timing.dead_everywhere passed (near_of_agree agree covered)

/-! ## The window -/

/-- Whether a verifier that checks only signature and expiry accepts a bearer:
its own clock reads less than the bearer's expiry. -/
def signatureOnly (tm : Timing) (mintedAt verifierNow : Nat) : Bool :=
  decide (verifierNow < mintedAt + tm.accessJwt)

/-- The reading of the revoking replica's clock by which every bearer of a
family revoked at `revokedAt` has stopped being accepted anywhere. -/
def windowEnd (k : Skew) (tm : Timing) (revokedAt : Nat) : Nat :=
  revokedAt + tm.accessJwt + 2 * k.bound

/-- After a family is revoked, a signature-only verifier accepts a bearer
minted from it for less than one access-JWT lifetime plus twice the skew
bound, measured on the revoking replica's clock.

The readings are:
* `mintedAt`: the minting replica's clock when it minted the bearer, which
  expires at `mintedAt + accessJwt`;
* `minterAtRevoke` and `revokedAt`: the minting replica's and the revoking
  replica's clocks at the instant of the revocation;
* `verifierNow` and `revokerNow`: the verifier's and the revoking replica's
  clocks at the instant the bearer is accepted.

`before` says the bearer was minted no later than the revocation, which
holds because a revoked family mints nothing and a clock does not run
backwards. -/
theorem bearer_dies_within_lifetime {k : Skew} {tm : Timing}
    {mintedAt minterAtRevoke revokedAt verifierNow revokerNow : Nat}
    (before : mintedAt ≤ minterAtRevoke) (atRevoke : Agree k minterAtRevoke revokedAt)
    (atUse : Agree k verifierNow revokerNow)
    (accepted : signatureOnly tm mintedAt verifierNow = true) :
    revokerNow < windowEnd k tm revokedAt := by
  have ⟨_, _⟩ := atRevoke
  have ⟨_, _⟩ := atUse
  simp only [signatureOnly, decide_eq_true_eq] at accepted
  simp only [windowEnd]
  omega

/-- With the deployed lifetime and the platform bound, the window is 3610
seconds: one hour and ten seconds. -/
theorem standard_window {mintedAt minterAtRevoke revokedAt verifierNow revokerNow : Nat}
    (before : mintedAt ≤ minterAtRevoke)
    (atRevoke : Agree Skew.standard minterAtRevoke revokedAt)
    (atUse : Agree Skew.standard verifierNow revokerNow)
    (accepted : signatureOnly Timing.standard mintedAt verifierNow = true) :
    revokerNow < revokedAt + 3610 :=
  bearer_dies_within_lifetime (tm := Timing.standard) before atRevoke atUse accepted

/-- The window cannot be narrowed: with the deployed values there are
readings within the platform bound in which a bearer minted at the instant
of the revocation is accepted 3609 seconds later on the revoker's clock. The
minting replica's clock is five seconds ahead of the revoker's at the
revocation and the verifier's is five seconds behind it at the acceptance. -/
theorem window_is_tight :
    ∃ mintedAt minterAtRevoke revokedAt verifierNow revokerNow : Nat,
      mintedAt ≤ minterAtRevoke ∧ Agree Skew.standard minterAtRevoke revokedAt ∧
        Agree Skew.standard verifierNow revokerNow ∧
        signatureOnly Timing.standard mintedAt verifierNow = true ∧
        revokerNow = revokedAt + 3609 :=
  ⟨1005, 1005, 1000, 4604, 4609, by decide, by decide, by decide, by decide, by decide⟩

/-- A gate that reads the family honors no bearer of a revoked family, however
recently it was minted and whatever the gate's clock reads. -/
theorem live_gate_window_is_zero {tm : Timing} {s : Refresh.State} {family : Nat}
    (revoked : Refresh.Revoked s family) (mintedAt clock : Nat) :
    Refresh.honored tm s family mintedAt clock = false :=
  Refresh.revoked_not_honored revoked mintedAt clock

/-- The whole theft, for a thief that rotates first. On the revoking replica's
clock: the theft happens at `stolenAt`; the legitimate holder's next refresh,
which revokes the family, happens at `revokedAt`, no more than `detectWithin`
later (the hypothesis `detected`, which is client behavior); and every
acceptance of a bearer the thief minted, by a signature-only verifier,
happens before the end of the window of a revocation at
`stolenAt + detectWithin`. -/
theorem theft_window {k : Skew} {tm : Timing} {detectWithin stolenAt : Nat}
    {mintedAt minterAtRevoke revokedAt verifierNow revokerNow : Nat}
    (detected : revokedAt ≤ stolenAt + detectWithin) (before : mintedAt ≤ minterAtRevoke)
    (atRevoke : Agree k minterAtRevoke revokedAt) (atUse : Agree k verifierNow revokerNow)
    (accepted : signatureOnly tm mintedAt verifierNow = true) :
    revokerNow < windowEnd k tm (stolenAt + detectWithin) := by
  have window := bearer_dies_within_lifetime before atRevoke atUse accepted
  simp only [windowEnd] at window ⊢
  omega

end Hub.Iam.Reuse
