import Hub.Iam.JoinedCoupling
import Hub.Iam.Minting
import Reference.Iam.Identity

/-!
# Reference commands: the joined identity machine and credential minting

`iam-joined` replays joint transactions of `Hub.Iam.Joined`; `iam-mint`
decides one minting under `Hub.Iam.Minting`. Scopes, roles, permissions, and
the steps of the identity and owner machines are written as in
`Reference.Iam.Core` and `Reference.Iam.Identity`.
-/

open Lean Hub Hub.Iam

namespace Reference.Iam

/-! ## `iam-joined`

```text
input:  {"steps": [TRANSACTION | QUESTION, ...], "variant": "uncoupled"}
TRANSACTION: {"identity": STEP of iam-identity,
              "owners": STEP of iam-owners,
              "refresh": {"op": "start", "clock": N}
                       | {"op": "present", "family": N, "generation": N, "clock": N}
                       | {"op": "revoke", "family": N}
                       | {"op": "prune", "family": N, "clock": N},
              "session": {"op": "login", "user": N, "csrf": N, "clock": N}
                       | {"op": "touch" | "reauthenticate" | "prune", "id": N, "clock": N}
                       | {"op": "logout", "id": N},
              "device": {"op": "start", "requested": [P, ...], "clock": N}
                      | {"op": "approve", "code": N, "grants": [{"scope": S, "role": R}, ...],
                         "target": S, "ancestors": [S, ...], "clock": N}
                      | {"op": "deny", "code": N}
                      | {"op": "poll" | "prune", "code": N, "clock": N},
              "artifact": {"op": "issue", "kind": K, "binding": N, "clock": N}
                        | {"op": "consume", "key": N, "binding": N, "clock": N}
                        | {"op": "cancel", "key": N}
                        | {"op": "prune", "key": N, "clock": N},
              "token": {"op": "issue", "perms": [P, ...], "clock": N}
                     | {"op": "rotate" | "prune", "id": N, "clock": N}
                     | {"op": "retire", "id": N},
              "passkey": {"op": "register" | "assert", "credential": N, "counter": N},
              "challenge": a step as for "artifact",
              "registrant": N,
              "forgets": N}
QUESTION: {"op": "admit", ...}                      as in iam-identity
        | {"op": "admitSession", "identitySession": N, "session": N, "now": N, ...}
        | {"op": "admitBearer", "credential": N, "token": N, "now": N, ...}
output: {"steps": [RESULT | {"decision": ...} | {"admitted": B}, ...],
         "issued": N,
         "credentials": [{"id": N, "owner": N, ...}, ...],
         "memberships": [{"principal": N, ...}, ...],
         "families": [{"id": N, "token": N, "revoked": B}, ...],
         "sessions": [{"id": N, "user": N, "incarnation": N, "token": N}, ...],
         "refresh": [{"id": N, ...}, ...],
         "minted": [[N, N], ...],
         "browserSessions": [{"id": N, ...}, ...],
         "deviceGrants": [{"code": N, ...}, ...],
         "artifactRows": [{"key": N, ...}, ...],
         "accessTokens": [{"id": N, ...}, ...],
         "orgs": [{"id": N, ...}, ...],
         "challenges": [{"key": N, ...}, ...],
         "passkeys": [{"credential": N, "user": N, "incarnation": N, "counter": N}, ...],
         "links": {"families": [[N, N], ...], "sessions": [[N, N], ...],
                   "devices": [[N, N], ...], "artifacts": [[N, N], ...],
                   "tokens": [[N, N], ...]}}
```

Every part of a transaction is optional. A refused transaction names the
first machine that refuses, or `unsynchronized` when a step that must travel
with another is missing or a protocol would end a row the identity machine
still honours. `minted` lists the bearers the refresh machine minted, as
family and generation; `orgs` is the owner machine's table as in
`iam-owners`; the other tables are printed as in `iam-gate` and
`iam-credentials`. `registrant` is the user a passkey is registered to and
`forgets` removes a passkey from its user.

With `"variant": "uncoupled"` the transactions are replayed on the product
of the machines with the pairing rules only
(`Hub.Iam.Joined.uncoupledStep`): no cascade from the identity machine, and
protocols may end rows alone. It exists to show what the agreement rules
out. The two joint questions take the remaining fields of
an `admit` question except `credential`; `now` is the deciding replica's
clock for the lifetime check. Each link is the identity machine's identifier
followed by the protocol's own. -/

namespace Joined

open Hub.Iam.Joined

def part {ε : Type} (j : Json) (key : String) (parse : Json → Except String ε) :
    Except String (Option ε) :=
  match (j.getObjVal? key).toOption with
  | some body => (parse body).map some
  | none => pure none

def refreshOf (j : Json) : Except String Refresh.Event := do
  match ← field String j "op" with
  | "start" => pure (.start (nat j "clock"))
  | "present" => pure (.present (nat j "family") (nat j "generation") (nat j "clock"))
  | "revoke" => pure (.revoke (nat j "family"))
  | "prune" => pure (.prune (nat j "family") (nat j "clock"))
  | other => throw s!"refresh: unknown op: {other}"

def sessionOf (j : Json) : Except String Session.Event := do
  match ← field String j "op" with
  | "login" => pure (.login (nat j "user") (nat j "csrf") (nat j "clock"))
  | "touch" => pure (.touch (nat j "id") (nat j "clock"))
  | "reauthenticate" => pure (.reauthenticate (nat j "id") (nat j "clock"))
  | "logout" => pure (.logout (nat j "id"))
  | "prune" => pure (.prune (nat j "id") (nat j "clock"))
  | other => throw s!"session: unknown op: {other}"

def deviceOf (j : Json) : Except String Device.Event := do
  match ← field String j "op" with
  | "start" => pure (.start (permissionsOf j "requested") (nat j "clock"))
  | "approve" =>
    match ← contextOf j with
    | some ctx => pure (.approve (nat j "code") (grantsOf j "grants") ctx (nat j "clock"))
    | none => throw "device: malformed context"
  | "deny" => pure (.deny (nat j "code"))
  | "poll" => pure (.poll (nat j "code") (nat j "clock"))
  | "prune" => pure (.prune (nat j "code") (nat j "clock"))
  | other => throw s!"device: unknown op: {other}"

def artifactOf (j : Json) : Except String Artifacts.Event := do
  match ← field String j "op" with
  | "issue" => pure (.issue (← Credentials.kindOf j) (nat j "binding") (nat j "clock"))
  | "consume" => pure (.consume (nat j "key") (nat j "binding") (nat j "clock"))
  | "cancel" => pure (.cancel (nat j "key"))
  | "prune" => pure (.prune (nat j "key") (nat j "clock"))
  | other => throw s!"artifact: unknown op: {other}"

def tokenOf (j : Json) : Except String Tokens.Event := do
  match ← field String j "op" with
  | "issue" => pure (.issue (permissionsOf j "perms") (nat j "clock"))
  | "rotate" => pure (.rotate (nat j "id") (nat j "clock"))
  | "retire" => pure (.retire (nat j "id"))
  | "prune" => pure (.prune (nat j "id") (nat j "clock"))
  | other => throw s!"token: unknown op: {other}"

def passkeyOf (j : Json) : Except String Passkey.Event := do
  match ← field String j "op" with
  | "register" => pure (.register (nat j "credential") (nat j "counter"))
  | "assert" => pure (.assert (nat j "credential") (nat j "counter"))
  | other => throw s!"passkey: unknown op: {other}"

def eventOf (j : Json) : Except String Event := do
  pure
    { identity := ← part j "identity" Identity.eventOf
      refresh := ← part j "refresh" refreshOf
      session := ← part j "session" sessionOf
      device := ← part j "device" deviceOf
      artifact := ← part j "artifact" artifactOf
      token := ← part j "token" tokenOf
      owners := ← part j "owners" Owners.eventOf
      passkey := ← part j "passkey" passkeyOf
      challenge := ← part j "challenge" artifactOf
      registrant := fieldOpt Nat j "registrant"
      forgets := fieldOpt Nat j "forgets" }

/-- The fields of an `admit` question with the credential supplied by the
joint question. -/
def askWith (j : Json) (credential : Hub.Iam.Identity.Credential) :
    Except String Hub.Iam.Identity.Ask := do
  let claims := (j.getObjVal? "claims").toOption.getD Json.null
  pure
    { credential := credential
      claims := ⟨(fieldOpt String claims "scope").bind Scope.parse, permissionsOf claims "perms"⟩
      expires := nat j "expires"
      clock := nat j "clock"
      permission := ← permissionOf j "permission"
      target := ← scopeOf j "target" }

def step (uncoupled : Bool) (acc : List Json × State) (j : Json) :
    Except String (List Json × State) := do
  let s := acc.2
  match fieldOpt String j "op" with
  | some "admit" =>
    pure (Gate.decisionJson (Hub.Iam.Identity.admit s.identity (← Identity.askOf j)) :: acc.1, s)
  | some "admitSession" =>
    let cid := nat j "identitySession"
    let admitted := admitSession Timing.standard s cid (nat j "session") (nat j "now")
      (← askWith j (.session cid))
    pure (Json.mkObj [("admitted", admitted)] :: acc.1, s)
  | some "admitBearer" =>
    let cid := nat j "credential"
    let admitted := admitBearer Timing.standard s cid (nat j "token") (nat j "now")
      (← askWith j (.bearer cid))
    pure (Json.mkObj [("admitted", admitted)] :: acc.1, s)
  | some other => throw s!"unknown op: {other}"
  | none =>
    let e ← eventOf j
    if uncoupled then
      let accepted := decide (uncoupledAllowed Timing.standard s e)
      pure (Json.mkObj [("accepted", accepted)] :: acc.1, uncoupledStep Timing.standard s e)
    else
      let (verdict, next) := attempt (check Timing.standard) (apply Timing.standard) s e
      pure (verdictJson verdict :: acc.1, next)

def linksJson (links : List (Nat × Nat)) : Json :=
  listJson (fun link : Nat × Nat => Json.arr #[link.1, link.2]) links.reverse

def run (j : Json) : Except String Json := do
  let uncoupled := fieldOpt String j "variant" == some "uncoupled"
  let (printed, s) ← (items j "steps").foldlM (step uncoupled) ([], State.initial)
  pure (Json.mkObj
    [("steps", Json.arr printed.reverse.toArray),
     ("issued", s.identity.issued),
     ("credentials", listJson Gate.tokenJson s.identity.core.tokens),
     ("memberships", listJson Gate.membershipJson s.identity.core.memberships),
     ("families", listJson
       (fun row : Hub.Iam.Identity.Family =>
         Json.mkObj [("id", row.id), ("token", row.token), ("revoked", row.revoked)])
       s.identity.families),
     ("sessions", listJson
       (fun row : Hub.Iam.Identity.Session =>
         Json.mkObj [("id", row.id), ("user", row.user), ("incarnation", row.incarnation),
           ("token", row.token)])
       s.identity.sessions),
     ("refresh", Credentials.rowsJson s.refresh.opened s.refresh.families Credentials.familyJson),
     ("minted", linksJson s.refresh.minted.reverse),
     ("browserSessions",
       Credentials.rowsJson s.sessions.issued s.sessions.sessions Credentials.sessionJson),
     ("deviceGrants",
       Credentials.rowsJson s.devices.issued s.devices.devices Credentials.deviceJson),
     ("artifactRows",
       Credentials.rowsJson s.artifacts.issued s.artifacts.rows Credentials.artifactJson),
     ("accessTokens", Credentials.rowsJson s.tokens.issued s.tokens.tokens Credentials.tokenJson),
     ("orgs", listJson Owners.orgJson s.owners.orgs),
     ("challenges",
       Credentials.rowsJson s.challenges.issued s.challenges.rows Credentials.artifactJson),
     ("passkeys", listJson
       (fun row : Nat × Nat × Nat =>
         Json.mkObj [("credential", row.1), ("user", row.2.1), ("incarnation", row.2.2),
           ("counter", (s.passkeys.counters row.1).getD 0)])
       s.passkeyOwners.reverse),
     ("links", Json.mkObj
       [("families", linksJson s.familyLinks), ("sessions", linksJson s.sessionLinks),
        ("devices", linksJson s.deviceLinks), ("artifacts", linksJson s.artifactLinks),
        ("tokens", linksJson s.tokenLinks)])])

end Joined

/-! ## `iam-mint`

```text
input:  {"minter": [{"scope": S, "role": R}, ...],
         "owner": [{"scope": S, "role": R}, ...],
         "whom": "self" | "serviceAccount" | "otherUser",
         "target": S, "ancestors": [S, ...],
         "perms": [P, ...]}
output: {"context": "ok", "controls": B,
         "beyondMinter": [P, ...], "beyondOwner": [P, ...],
         "mayMint": B, "ownerOnlyRule": B}
      | {"context": "malformed"}
```

`minter` and `owner` are the two principals' memberships; `target` and
`ancestors` are the credential's scope and its closure. `beyondMinter` and
`beyondOwner` list the requested permissions each lacks there. `ownerOnlyRule`
is the answer of the weaker rule that does not check the minter. -/

namespace Mint

open Hub.Iam.Minting

def run (j : Json) : Except String Json := do
  let whom ← match ← field String j "whom" with
    | "self" => pure Owner.self
    | "serviceAccount" => pure Owner.serviceAccount
    | "otherUser" => pure Owner.otherUser
    | other => throw s!"unknown owner: {other}"
  match ← contextOf j with
  | none => pure (Json.mkObj [("context", "malformed")])
  | some ctx =>
    let minter := grantsOf j "minter"
    let owner := grantsOf j "owner"
    let perms := permissionsOf j "perms"
    pure (Json.mkObj
      [("context", "ok"),
       ("controls", controls minter whom ctx),
       ("beyondMinter", permissionsJson (perms.filter fun p => !allow minter p ctx)),
       ("beyondOwner", permissionsJson (perms.filter fun p => !allow owner p ctx)),
       ("mayMint", mayMint minter owner whom ctx perms),
       ("ownerOnlyRule", mayMintOwnerOnly minter owner whom ctx perms)])

end Mint

/-- The commands of this module. -/
def joinedCommands : List Reference.Command :=
  [("iam-joined", Joined.run), ("iam-mint", Mint.run)]

end Reference.Iam
