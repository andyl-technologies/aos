import Hub.Base

/-!
# Identity lifetimes

Every lifetime the identity protocols use, in seconds, and the inequalities
between them that the protocols rely on. `Timing.standard` holds the deployed
values.

There is no shared clock. Each lifetime is compared against the wall clock of
the replica that makes the comparison. `skew` is the one assumption about
clocks: at any instant, no two replicas' clocks differ by more than `skew`
seconds. Safety of consumption, rotation, and revocation does not use it.
Only two things do: a nonce may be forgotten only once it is expired by more
than `skew`, and a row is pruned as dead only once it is dead by more than
`skew`, so that no replica can still consider it live.

## Theorems

* `Timing.standard_valid`: the deployed values satisfy the inequalities.
* `Timing.dead_everywhere`: a deadline passed by more than the skew bound on
  one replica's clock has passed on every replica's clock.
-/

namespace Hub.Iam

/-- The identity lifetimes, in seconds. -/
structure Timing where
  /-- The most two replicas' clocks differ at one instant. -/
  skew : Nat
  /-- Lifetime of an access JWT minted for the CLI or a machine. -/
  accessJwt : Nat
  /-- Lifetime of an access JWT minted for the browser console from a session. -/
  browserJwt : Nat
  /-- How long a rotated access token stays valid beside its replacement. -/
  tokenOverlap : Nat
  /-- Lifetime of the access token that backs a CLI login. -/
  loginToken : Nat
  /-- A refresh family dies when unused for this long. -/
  refreshIdle : Nat
  /-- A refresh family dies this long after it was created. -/
  refreshAbsolute : Nat
  /-- A session dies when unused for this long. -/
  sessionIdle : Nat
  /-- A session dies this long after sign-in. -/
  sessionAbsolute : Nat
  /-- How long after re-authentication a session may perform destructive
  operations. -/
  sudoWindow : Nat
  /-- Lifetime of a device authorization. -/
  deviceCode : Nat
  /-- The least time between two polls of one device authorization. -/
  pollInterval : Nat
  /-- Lifetime of a magic link. -/
  magicLink : Nat
  /-- Default lifetime of an invitation. -/
  invitation : Nat
  /-- The longest lifetime an invitation may be given. -/
  invitationMax : Nat
  /-- Lifetime of the state of one OIDC sign-in. -/
  oidcFlow : Nat
  /-- Lifetime of a WebAuthn challenge. -/
  webauthnChallenge : Nat
  /-- The longest a signed request's nonce stays acceptable after the request
  was signed. -/
  nonceWindow : Nat
  /-- How long a soft-deleted organization can be restored before it may be
  purged. -/
  orgGrace : Nat
  deriving Repr

/-- The inequalities the protocols rely on. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- A session cannot idle past its absolute lifetime. -/
  session_idle : tm.sessionIdle ≤ tm.sessionAbsolute
  /-- The sudo window ends before an unused session does. -/
  sudo_short : tm.sudoWindow ≤ tm.sessionIdle
  /-- A new session is live. -/
  session_pos : 0 < tm.sessionIdle
  /-- A refresh family cannot idle past its absolute lifetime. -/
  refresh_idle : tm.refreshIdle ≤ tm.refreshAbsolute
  /-- A new refresh family is live. -/
  refresh_pos : 0 < tm.refreshIdle
  /-- A login can be refreshed at least once before its family idles out. -/
  jwt_refreshable : tm.accessJwt < tm.refreshIdle
  /-- The browser's bearer is no longer-lived than the CLI's. -/
  browser_short : tm.browserJwt ≤ tm.accessJwt
  /-- A bearer minted from a token just before it was rotated stays usable
  for its whole lifetime. -/
  overlap_covers_jwt : tm.accessJwt ≤ tm.tokenOverlap
  /-- The rotation overlap is shorter than a token's life: rotation retires
  the old secret sooner than expiry would. -/
  overlap_short : tm.tokenOverlap < tm.loginToken
  /-- A family does not outlive the token that backs it. -/
  family_within_token : tm.refreshAbsolute ≤ tm.loginToken
  /-- A device authorization can be polled more than once. -/
  poll_short : tm.pollInterval < tm.deviceCode
  /-- A default invitation is within the permitted maximum. -/
  invitation_bounded : tm.invitation ≤ tm.invitationMax
  /-- A nonce stays acceptable on every replica for some time. -/
  nonce_usable : tm.skew < tm.nonceWindow
  /-- Every single-use artifact outlives the skew bound, so a replica other
  than its issuer can consume it. -/
  artifacts_usable : tm.skew < tm.magicLink ∧ tm.skew < tm.deviceCode ∧ tm.skew < tm.oidcFlow ∧
    tm.skew < tm.webauthnChallenge ∧ tm.skew < tm.invitation
  /-- A soft-deleted organization can be restored for some time. -/
  grace_pos : 0 < tm.orgGrace

/-- The deployed lifetimes: one-hour CLI bearers and five-minute browser
bearers; a one-hour rotation overlap; 90-day login tokens; refresh families
idle for 30 days and absolute for 90; sessions idle for 7 days and absolute
for 30 with a 15-minute sudo window; 15-minute device codes polled every 5
seconds; 15-minute magic links; 7-day invitations (30 at most); 10-minute
OIDC state; 5-minute WebAuthn challenges; 35-second nonces; a 30-day
organization grace window; and clocks within 30 seconds of each other. -/
def Timing.standard : Timing :=
  { skew := 30
    accessJwt := 3600
    browserJwt := 300
    tokenOverlap := 3600
    loginToken := 90 * 86400
    refreshIdle := 30 * 86400
    refreshAbsolute := 90 * 86400
    sessionIdle := 7 * 86400
    sessionAbsolute := 30 * 86400
    sudoWindow := 900
    deviceCode := 900
    pollInterval := 5
    magicLink := 900
    invitation := 7 * 86400
    invitationMax := 30 * 86400
    oidcFlow := 600
    webauthnChallenge := 300
    nonceWindow := 35
    orgGrace := 30 * 86400 }

/-- The deployed lifetimes satisfy the inequalities. -/
theorem Timing.standard_valid : Timing.standard.Valid := by
  constructor <;> decide

/-- A deadline that one replica sees passed by more than the skew bound has
passed for every replica: any clock within `skew` of the first is at or past
the deadline. -/
theorem Timing.dead_everywhere {tm : Timing} {deadline clock other : Nat}
    (passed : deadline + tm.skew < clock) (near : clock ≤ other + tm.skew) :
    deadline < other := by
  omega

end Hub.Iam
