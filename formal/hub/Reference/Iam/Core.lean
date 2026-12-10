import Hub.Iam.Kernel
import Hub.Iam.Owners
import Hub.Iam.Gate
import Hub.Iam.Artifacts
import Hub.Iam.Credentials
import Hub.Iam.Refresh
import Hub.Iam.Sessions
import Hub.Iam.Devices
import Reference.Json
import Reference.Run

/-!
# Reference commands: tenancy, authorization, credentials

`iam-allow`, `iam-owners`, `iam-gate`, and `iam-credentials`. Each parses its
input, calls the definitions of `Hub.Iam`, and prints what they return.

Scopes are written as their canonical keys (`instance`, or a kind, a colon,
and 32 lowercase hexadecimal digits). Roles and permissions are written as
their wire names. Every clock value is a number of seconds read from the
clock of the replica taking the step; every lifetime is `Timing.standard`.

A replayed step prints `{"accepted": true}` or
`{"accepted": false, "reason": R}`; a refused step changes nothing and the
replay continues.
-/

open Lean Hub Hub.Iam

namespace Reference.Iam

/-! ## Shared readers and writers -/

/-- The constructor name of a value, without its namespace. -/
def ctor {α : Type} [Repr α] (value : α) : String :=
  ((reprStr value).splitOn ".").getLastD ""

/-- A required scope field. -/
def scopeOf (j : Json) (key : String) : Except String Scope := do
  let text ← field String j key
  match Scope.parse text with
  | some scope => pure scope
  | none => throw s!"{key}: not a canonical scope: {text}"

/-- A required role field. -/
def roleOf (j : Json) (key : String) : Except String Role := do
  let text ← field String j key
  match Role.parse text with
  | some role => pure role
  | none => throw s!"{key}: unknown role: {text}"

/-- A required permission field. -/
def permissionOf (j : Json) (key : String) : Except String Permission := do
  let text ← field String j key
  match Permission.parse text with
  | some permission => pure permission
  | none => throw s!"{key}: unknown permission: {text}"

/-- A list of permission names; names the kernel does not know are ignored. -/
def permissionsOf (j : Json) (key : String) : List Permission :=
  (fieldOr (List String) j key []).filterMap Permission.parse

/-- A list of `{"scope": S, "role": R}`; entries whose scope or role does not
parse confer nothing and are dropped. -/
def grantsOf (j : Json) (key : String) : List Grant :=
  (items j key).filterMap fun entry => do
    let scope ← (fieldOpt String entry "scope").bind Scope.parse
    let role ← (fieldOpt String entry "role").bind Role.parse
    pure (scope, role)

/-- The context for `target` and `ancestors`, or `none` when an ancestor is
not canonical or the closure is not well formed. -/
def contextOf (j : Json) : Except String (Option Context) := do
  let target ← scopeOf j "target"
  let closure := (fieldOr (List String) j "ancestors" []).mapM Scope.parse
  pure (closure.bind (Context.make target))

def permissionsJson (permissions : List Permission) : Json :=
  listJson (fun permission => Json.str permission.name) permissions

def grantJson (grant : Grant) : Json :=
  Json.mkObj [("scope", grant.1.name), ("role", grant.2.name)]

/-- The verdict of one replayed step, with any extra fields. -/
def verdictJson {ρ : Type} [Repr ρ] (verdict : Option ρ) (extra : List (String × Json) := []) :
    Json :=
  match verdict with
  | none => Json.mkObj (("accepted", true) :: extra)
  | some why => Json.mkObj [("accepted", false), ("reason", ctor why)]

/-- The identifiers `1 .. count`. -/
def upTo (count : Nat) : List Nat :=
  (List.range count).map (· + 1)

/-! ## `iam-allow`

```text
input:  {"grants": [{"scope": S, "role": R}, ...],
         "permission": P,
         "target": S, "ancestors": [S, ...],
         "token": {"scope": S, "perms": [P, ...], "stored": [P, ...]}}
output: {"context": "ok",
         "allow": B, "justification": {"scope": S, "role": R} | null,
         "tokenAllows": B, "authorize": B, "effective": [P, ...]}
      | {"context": "malformed"}
```

`grants` are the principal's memberships. `ancestors` is the target's closure:
the target first, the instance last. `token` is optional: `scope` and `perms`
are the bearer's claims and `stored` the permissions of the credential it was
minted from (the claimed permissions when absent). Without `token` the last
three output fields are omitted. `effective` lists every permission the
credential confers on the target. A closure that is not well formed prints
`malformed`; the caller denies. -/

namespace Allow

def run (j : Json) : Except String Json := do
  let grants := grantsOf j "grants"
  let permission ← permissionOf j "permission"
  match ← contextOf j with
  | none => pure (Json.mkObj [("context", "malformed")])
  | some ctx =>
    let decision :=
      [("context", Json.str "ok"),
       ("allow", toJson (allow grants permission ctx)),
       ("justification", optJson grantJson (justification grants permission ctx))]
    match (j.getObjVal? "token").toOption with
    | none => pure (Json.mkObj decision)
    | some token =>
      let perms := permissionsOf token "perms"
      let claims : Claims := ⟨(fieldOpt String token "scope").bind Scope.parse, perms⟩
      let stored :=
        if (token.getObjVal? "stored").toOption.isSome then permissionsOf token "stored" else perms
      pure (Json.mkObj (decision ++
        [("tokenAllows", toJson (tokenAllows claims permission ctx)),
         ("authorize", toJson (authorize grants stored claims permission ctx)),
         ("effective", permissionsJson (effective grants stored claims ctx))]))

end Allow

/-! ## `iam-owners`

```text
input:  {"steps": [STEP, ...]}
STEP:   {"op": "createOrg", "org": N, "founder": N}
      | {"op": "setRole", "org": N, "principal": N, "human": B, "role": R, "expected": N}
      | {"op": "revoke", "org": N, "principal": N, "human": B, "expected": N}
      | {"op": "transfer", "org": N, "source": N, "recipient": N, "expected": N}
      | {"op": "deleteUser", "user": N}
      | {"op": "deleteAccount", "account": N}
      | {"op": "loginMapping", "org": N, "user": N, "role": R}
      | {"op": "softDelete" | "restore", "org": N, "expected": N}
      | {"op": "purge", "org": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": R}, ...],
         "stamp": N,
         "orgs": [{"id": N, "phase": "active" | "deleted", "guard": N,
                   "owners": [N, ...],
                   "members": [{"principal": N, "human": B, "role": R}, ...]}, ...]}
```

`human` defaults to true. `expected` is the guard the writer read; every
accepted step sets the guard of each organization it writes to the new
`stamp`. `owners` are the organization's human owners. -/

namespace Owners

open Hub.Iam.Owners

def eventOf (j : Json) : Except String Event := do
  let human := fieldOr Bool j "human" true
  match ← field String j "op" with
  | "createOrg" => pure (.createOrg (nat j "org") (nat j "founder"))
  | "setRole" =>
    pure (.setRole (nat j "org") (nat j "principal") human (← roleOf j "role") (nat j "expected"))
  | "revoke" => pure (.revoke (nat j "org") (nat j "principal") human (nat j "expected"))
  | "transfer" =>
    pure (.transfer (nat j "org") (nat j "source") (nat j "recipient") (nat j "expected"))
  | "deleteUser" => pure (.deleteUser (nat j "user"))
  | "deleteAccount" => pure (.deleteAccount (nat j "account"))
  | "loginMapping" => pure (.loginMapping (nat j "org") (nat j "user") (← roleOf j "role"))
  | "softDelete" => pure (.softDelete (nat j "org") (nat j "expected"))
  | "restore" => pure (.restore (nat j "org") (nat j "expected"))
  | "purge" => pure (.purge (nat j "org"))
  | other => throw s!"unknown op: {other}"

def memberJson (m : Member) : Json :=
  Json.mkObj [("principal", m.principal), ("human", m.human), ("role", m.role.name)]

def orgJson (org : Org) : Json :=
  Json.mkObj
    [("id", org.id), ("phase", ctor org.phase), ("guard", org.guard),
     ("owners", toJson ((org.members.filter Member.isOwner).map (·.principal))),
     ("members", listJson memberJson org.members)]

def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM eventOf
  let (verdicts, final) := Hub.Iam.Owners.run State.initial events
  pure (Json.mkObj
    [("steps", listJson (fun verdict => verdictJson verdict) verdicts),
     ("stamp", final.stamp),
     ("orgs", listJson orgJson final.orgs)])

end Owners

/-! ## `iam-gate`

```text
input:  {"steps": [STEP, ...]}
STEP:   {"op": "createPrincipal" | "deletePrincipal", "id": N}
      | {"op": "grant", "principal": N, "scope": S, "role": R}
      | {"op": "revoke", "principal": N, "scope": S}
      | {"op": "issueToken", "id": N, "owner": N, "scope": S, "perms": [P, ...]}
      | {"op": "revokeToken" | "pruneToken", "id": N}
      | {"op": "createOrg", "org": N, "scope": S}
      | {"op": "addScope", "scope": S, "parent": S}
      | {"op": "softDeleteOrg", "org": N, "clock": N}
      | {"op": "restoreOrg", "org": N}
      | {"op": "purgeOrg", "org": N, "clock": N}
      | {"op": "gate", "token": N, "claims": {"scope": S, "perms": [P, ...]},
         "expires": N, "clock": N, "permission": P, "target": S}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": R}
                   | {"decision": "admit", "grant": {"scope": S, "role": R}}
                   | {"decision": "deny", "reason": D}, ...],
         "principals": [{"id": N, "incarnation": N}, ...],
         "memberships": [{"principal": N, "incarnation": N, "scope": S, "role": R}, ...],
         "tokens": [{"id": N, "owner": N, "incarnation": N, "scope": S,
                     "perms": [P, ...], "revoked": B}, ...],
         "orgs": [{"id": N, "status": "active"}
                  | {"id": N, "status": "deleted", "purgeAfter": N}, ...]}
```

The replay starts with only the instance scope. A `gate` step decides one
request from the state at that point and changes nothing. `claims` are the
bearer's own; a claim scope that is not canonical is treated as absent.
`principals` and `orgs` list those that exist at the end, among the
identifiers the steps name. -/

namespace Gate

open Hub.Iam.Gate

def eventOf (j : Json) : Except String Event := do
  match ← field String j "op" with
  | "createPrincipal" => pure (.createPrincipal (nat j "id"))
  | "deletePrincipal" => pure (.deletePrincipal (nat j "id"))
  | "grant" => pure (.grant (nat j "principal") (← scopeOf j "scope") (← roleOf j "role"))
  | "revoke" => pure (.revoke (nat j "principal") (← scopeOf j "scope"))
  | "issueToken" =>
    pure (.issueToken (nat j "id") (nat j "owner") (← scopeOf j "scope") (permissionsOf j "perms"))
  | "revokeToken" => pure (.revokeToken (nat j "id"))
  | "pruneToken" => pure (.pruneToken (nat j "id"))
  | "createOrg" => pure (.createOrg (nat j "org") (← scopeOf j "scope"))
  | "addScope" => pure (.addScope (← scopeOf j "scope") (← scopeOf j "parent"))
  | "softDeleteOrg" => pure (.softDeleteOrg (nat j "org") (nat j "clock"))
  | "restoreOrg" => pure (.restoreOrg (nat j "org"))
  | "purgeOrg" => pure (.purgeOrg (nat j "org") (nat j "clock"))
  | other => throw s!"unknown op: {other}"

def requestOf (j : Json) : Except String Request := do
  let claims := (j.getObjVal? "claims").toOption.getD Json.null
  pure
    { token := nat j "token"
      claims := ⟨(fieldOpt String claims "scope").bind Scope.parse, permissionsOf claims "perms"⟩
      expires := nat j "expires"
      clock := nat j "clock"
      permission := ← permissionOf j "permission"
      target := ← scopeOf j "target" }

def decisionJson : Except Denial Grant → Json
  | .ok grant => Json.mkObj [("decision", "admit"), ("grant", grantJson grant)]
  | .error why => Json.mkObj [("decision", "deny"), ("reason", ctor why)]

/-- One step: a gate decision, which changes nothing, or a write. -/
def step (acc : List Json × State) (j : Json) : Except String (List Json × State) := do
  let (printed, s) := acc
  if (← field String j "op") = "gate" then
    pure (decisionJson (gate s (← requestOf j)) :: printed, s)
  else
    let (verdict, next) := attempt check (apply Timing.standard) s (← eventOf j)
    pure (verdictJson verdict :: printed, next)

def membershipJson (m : Membership) : Json :=
  Json.mkObj
    [("principal", m.principal), ("incarnation", m.incarnation), ("scope", m.scope.name),
     ("role", m.role.name)]

def tokenJson (token : Token) : Json :=
  Json.mkObj
    [("id", token.id), ("owner", token.owner), ("incarnation", token.incarnation),
     ("scope", token.scope.name), ("perms", permissionsJson token.perms),
     ("revoked", token.revoked)]

def orgJson (id : Nat) : OrgStatus → Json
  | .active => Json.mkObj [("id", id), ("status", "active")]
  | .deleted after => Json.mkObj [("id", id), ("status", "deleted"), ("purgeAfter", after)]

/-- The distinct numbers the steps give under any of `keys`. -/
def named (steps : List Json) (keys : List String) : List Nat :=
  (steps.flatMap fun j => keys.filterMap fun key => fieldOpt Nat j key).eraseDups

def run (j : Json) : Except String Json := do
  let steps := items j "steps"
  let (printed, final) ← steps.foldlM step ([], State.initial)
  let principals := (named steps ["id", "principal", "owner"]).filterMap fun id =>
    (final.principals id).map fun incarnation =>
      Json.mkObj [("id", id), ("incarnation", incarnation)]
  let orgs := (named steps ["org"]).filterMap fun id => (final.orgs id).map (orgJson id)
  pure (Json.mkObj
    [("steps", Json.arr printed.reverse.toArray),
     ("principals", Json.arr principals.toArray),
     ("memberships", listJson membershipJson final.memberships),
     ("tokens", listJson tokenJson final.tokens),
     ("orgs", Json.arr orgs.toArray)])

end Gate

/-! ## `iam-credentials`

```text
input:  {"now": N, "steps": [STEP, ...]}
STEP:   artifacts
        {"op": "issue", "kind": K, "binding": N, "clock": N}
      | {"op": "consume", "key": N, "binding": N, "clock": N}
      | {"op": "cancel", "key": N}
      | {"op": "pruneArtifact", "key": N, "clock": N}
        nonces
      | {"op": "acceptNonce", "nonce": N, "expires": N, "clock": N}
      | {"op": "pruneNonces", "clock": N}
      | {"op": "tick", "elapsed": N}
        access tokens
      | {"op": "issueToken", "perms": [P, ...], "clock": N}
      | {"op": "rotateToken" | "pruneToken", "id": N, "clock": N}
      | {"op": "retireToken", "id": N}
      | {"op": "tokenLive", "id": N, "clock": N}
        refresh families
      | {"op": "startFamily", "clock": N}
      | {"op": "present", "family": N, "generation": N, "clock": N}
      | {"op": "revokeFamily", "family": N}
      | {"op": "pruneFamily", "family": N, "clock": N}
        sessions
      | {"op": "login", "user": N, "csrf": N, "clock": N}
      | {"op": "touch" | "reauthenticate" | "pruneSession", "id": N, "clock": N}
      | {"op": "logout", "id": N}
      | {"op": "request", "id": N, "csrf": N, "need": "read" | "write" | "destructive",
         "clock": N}
        device grants
      | {"op": "startDevice", "requested": [P, ...], "clock": N}
      | {"op": "approve", "code": N, "grants": [{"scope": S, "role": R}, ...],
         "target": S, "ancestors": [S, ...], "clock": N}
      | {"op": "deny", "code": N}
      | {"op": "poll" | "pruneDevice", "code": N, "clock": N}
        passkeys
      | {"op": "register" | "assert", "credential": N, "counter": N}
K:      "magicLink" | "invitation" | "oidcFlow" | "webauthnChallenge"
output: {"steps": [RESULT, ...],
         "artifacts": [{"key": N, "kind": K, "binding": N, "expires": N,
                        "status": "pending" | "consumed" | "cancelled"}, ...],
         "effects": [N, ...],
         "nonces": [{"nonce": N, "expires": N}, ...],
         "acceptedNonces": [{"nonce": N, "expires": N}, ...],
         "tokens": [{"id": N, "perms": [P, ...], "expires": N,
                     "phase": "active" | "rotated" | "retired", "rotatedAt": N | null}, ...],
         "families": [{"id": N, "born": N, "lastUsed": N, "head": N, "revoked": B}, ...],
         "minted": [{"family": N, "generation": N}, ...],
         "sessions": [{"id": N, "user": N, "csrf": N, "created": N, "lastSeen": N,
                       "authenticated": N}, ...],
         "devices": [{"code": N, "requested": [P, ...], "expires": N,
                      "phase": "pending" | "approved" | "delivered" | "denied",
                      "perms": [P, ...] | null}, ...],
         "deliveries": [N, ...],
         "passkeys": [{"credential": N, "counter": N}, ...]}
RESULT: {"accepted": true} | {"accepted": false, "reason": R}
      | {"accepted": true, "key": N}                issue, issueToken, startFamily,
                                                    login, startDevice: the new identifier
      | {"accepted": true, "successor": N}          rotateToken
      | {"accepted": true, "outcome": "rotated" | "reuse" | "invalid"}     present
      | {"live": B}                                 tokenLive
      | {"admitted": B}                             request
```

`now` is the reading of the slowest replica's clock when the replay starts;
it matters only to the nonce steps. `tokenLive` and `request` are questions:
they change nothing. A `request` for a session that does not exist is not
admitted. -/

namespace Credentials

open Hub.Iam.Artifacts (Kind)

/-- The state of every credential protocol, and the passkeys registered so
far. -/
structure World where
  artifacts : Artifacts.State
  nonces : Nonce.State
  tokens : Tokens.State
  refresh : Refresh.State
  sessions : Session.State
  devices : Device.State
  passkeys : Passkey.State
  credentials : List Nat

def kindOf (j : Json) : Except String Kind := do
  match ← field String j "kind" with
  | "magicLink" => pure .magicLink
  | "invitation" => pure .invitation
  | "oidcFlow" => pure .oidcFlow
  | "webauthnChallenge" => pure .webauthnChallenge
  | other => throw s!"unknown kind: {other}"

def needOf (j : Json) : Except String Session.Need := do
  match ← field String j "need" with
  | "read" => pure .read
  | "write" => pure .write
  | "destructive" => pure .destructive
  | other => throw s!"unknown need: {other}"

/-- The extra field naming a new identifier, when the step was accepted. -/
def minted {ρ : Type} (verdict : Option ρ) (name : String) (id : Nat) : List (String × Json) :=
  if verdict.isNone then [(name, id)] else []

/-- One step of whichever protocol the operation belongs to. -/
def step (tm : Timing) (w : World) (j : Json) : Except String (Json × World) := do
  let clock := nat j "clock"
  match ← field String j "op" with
  | "issue" =>
    let (verdict, next) := attempt (Artifacts.check tm) (Artifacts.apply tm) w.artifacts
      (.issue (← kindOf j) (nat j "binding") clock)
    pure (verdictJson verdict (minted verdict "key" next.issued), { w with artifacts := next })
  | "consume" =>
    let (verdict, next) := attempt (Artifacts.check tm) (Artifacts.apply tm) w.artifacts
      (.consume (nat j "key") (nat j "binding") clock)
    pure (verdictJson verdict, { w with artifacts := next })
  | "cancel" =>
    let (verdict, next) := attempt (Artifacts.check tm) (Artifacts.apply tm) w.artifacts
      (.cancel (nat j "key"))
    pure (verdictJson verdict, { w with artifacts := next })
  | "pruneArtifact" =>
    let (verdict, next) := attempt (Artifacts.check tm) (Artifacts.apply tm) w.artifacts
      (.prune (nat j "key") clock)
    pure (verdictJson verdict, { w with artifacts := next })
  | "acceptNonce" =>
    let (verdict, next) := attempt (Nonce.check tm) (Nonce.apply tm) w.nonces
      (.accept (nat j "nonce") (nat j "expires") clock)
    pure (verdictJson verdict, { w with nonces := next })
  | "pruneNonces" =>
    let (verdict, next) := attempt (Nonce.check tm) (Nonce.apply tm) w.nonces (.prune clock)
    pure (verdictJson verdict, { w with nonces := next })
  | "tick" =>
    let (verdict, next) := attempt (Nonce.check tm) (Nonce.apply tm) w.nonces
      (.tick (nat j "elapsed"))
    pure (verdictJson verdict, { w with nonces := next })
  | "issueToken" =>
    let (verdict, next) := attempt (Tokens.check tm) (Tokens.apply tm) w.tokens
      (.issue (permissionsOf j "perms") clock)
    pure (verdictJson verdict (minted verdict "key" next.issued), { w with tokens := next })
  | "rotateToken" =>
    let (verdict, next) := attempt (Tokens.check tm) (Tokens.apply tm) w.tokens
      (.rotate (nat j "id") clock)
    pure (verdictJson verdict (minted verdict "successor" next.issued), { w with tokens := next })
  | "retireToken" =>
    let (verdict, next) := attempt (Tokens.check tm) (Tokens.apply tm) w.tokens
      (.retire (nat j "id"))
    pure (verdictJson verdict, { w with tokens := next })
  | "pruneToken" =>
    let (verdict, next) := attempt (Tokens.check tm) (Tokens.apply tm) w.tokens
      (.prune (nat j "id") clock)
    pure (verdictJson verdict, { w with tokens := next })
  | "tokenLive" =>
    let live := ((w.tokens.tokens (nat j "id")).map fun token => Tokens.live tm token clock).getD false
    pure (Json.mkObj [("live", live)], w)
  | "startFamily" =>
    let (verdict, next) := attempt (Refresh.check tm) (Refresh.apply tm) w.refresh (.start clock)
    pure (verdictJson verdict (minted verdict "key" next.opened), { w with refresh := next })
  | "present" =>
    let family := nat j "family"
    let generation := nat j "generation"
    let (verdict, next) := attempt (Refresh.check tm) (Refresh.apply tm) w.refresh
      (.present family generation clock)
    let outcome := (w.refresh.families family).map fun row =>
      ("outcome", Json.str (ctor (Refresh.outcome tm row generation clock)))
    pure (verdictJson verdict outcome.toList, { w with refresh := next })
  | "revokeFamily" =>
    let (verdict, next) := attempt (Refresh.check tm) (Refresh.apply tm) w.refresh
      (.revoke (nat j "family"))
    pure (verdictJson verdict, { w with refresh := next })
  | "pruneFamily" =>
    let (verdict, next) := attempt (Refresh.check tm) (Refresh.apply tm) w.refresh
      (.prune (nat j "family") clock)
    pure (verdictJson verdict, { w with refresh := next })
  | "login" =>
    let (verdict, next) := attempt (Session.check tm) Session.apply w.sessions
      (.login (nat j "user") (nat j "csrf") clock)
    pure (verdictJson verdict (minted verdict "key" next.issued), { w with sessions := next })
  | "touch" =>
    let (verdict, next) := attempt (Session.check tm) Session.apply w.sessions
      (.touch (nat j "id") clock)
    pure (verdictJson verdict, { w with sessions := next })
  | "reauthenticate" =>
    let (verdict, next) := attempt (Session.check tm) Session.apply w.sessions
      (.reauthenticate (nat j "id") clock)
    pure (verdictJson verdict, { w with sessions := next })
  | "logout" =>
    let (verdict, next) := attempt (Session.check tm) Session.apply w.sessions
      (.logout (nat j "id"))
    pure (verdictJson verdict, { w with sessions := next })
  | "pruneSession" =>
    let (verdict, next) := attempt (Session.check tm) Session.apply w.sessions
      (.prune (nat j "id") clock)
    pure (verdictJson verdict, { w with sessions := next })
  | "request" =>
    let need ← needOf j
    let admitted := ((w.sessions.sessions (nat j "id")).map fun session =>
      Session.admit tm session (nat j "csrf") need clock).getD false
    pure (Json.mkObj [("admitted", admitted)], w)
  | "startDevice" =>
    let (verdict, next) := attempt (Device.check tm) (Device.apply tm) w.devices
      (.start (permissionsOf j "requested") clock)
    pure (verdictJson verdict (minted verdict "key" next.issued), { w with devices := next })
  | "approve" =>
    match ← contextOf j with
    | none => throw "approve: malformed context"
    | some ctx =>
      let (verdict, next) := attempt (Device.check tm) (Device.apply tm) w.devices
        (.approve (nat j "code") (grantsOf j "grants") ctx clock)
      pure (verdictJson verdict, { w with devices := next })
  | "deny" =>
    let (verdict, next) := attempt (Device.check tm) (Device.apply tm) w.devices
      (.deny (nat j "code"))
    pure (verdictJson verdict, { w with devices := next })
  | "poll" =>
    let (verdict, next) := attempt (Device.check tm) (Device.apply tm) w.devices
      (.poll (nat j "code") clock)
    pure (verdictJson verdict, { w with devices := next })
  | "pruneDevice" =>
    let (verdict, next) := attempt (Device.check tm) (Device.apply tm) w.devices
      (.prune (nat j "code") clock)
    pure (verdictJson verdict, { w with devices := next })
  | "register" =>
    let credential := nat j "credential"
    let (verdict, next) := attempt Passkey.check Passkey.apply w.passkeys
      (.register credential (nat j "counter"))
    pure (verdictJson verdict,
      { w with passkeys := next, credentials := (w.credentials ++ [credential]).eraseDups })
  | "assert" =>
    let (verdict, next) := attempt Passkey.check Passkey.apply w.passkeys
      (.assert (nat j "credential") (nat j "counter"))
    pure (verdictJson verdict, { w with passkeys := next })
  | other => throw s!"unknown op: {other}"

def artifactJson (key : Nat) (row : Artifacts.Artifact) : Json :=
  Json.mkObj
    [("key", key), ("kind", ctor row.kind), ("binding", row.binding), ("expires", row.expires),
     ("status", ctor row.status)]

def nonceJson (row : Nat × Nat) : Json :=
  Json.mkObj [("nonce", row.1), ("expires", row.2)]

def tokenJson (id : Nat) (token : Tokens.AccessToken) : Json :=
  let (phase, rotatedAt) : String × Json :=
    match token.phase with
    | .active => ("active", Json.null)
    | .rotated time => ("rotated", time)
    | .retired => ("retired", Json.null)
  Json.mkObj
    [("id", id), ("perms", permissionsJson token.perms), ("expires", token.expires),
     ("phase", phase), ("rotatedAt", rotatedAt)]

def familyJson (id : Nat) (row : Refresh.Family) : Json :=
  Json.mkObj
    [("id", id), ("born", row.born), ("lastUsed", row.lastUsed), ("head", row.head),
     ("revoked", row.revoked)]

def sessionJson (id : Nat) (row : Session.Session) : Json :=
  Json.mkObj
    [("id", id), ("user", row.user), ("csrf", row.csrf), ("created", row.created),
     ("lastSeen", row.lastSeen), ("authenticated", row.authenticated)]

def deviceJson (code : Nat) (row : Device.Grant) : Json :=
  let (phase, perms) : String × Json :=
    match row.phase with
    | .pending => ("pending", Json.null)
    | .approved granted => ("approved", permissionsJson granted)
    | .delivered => ("delivered", Json.null)
    | .denied => ("denied", Json.null)
  Json.mkObj
    [("code", code), ("requested", permissionsJson row.requested), ("expires", row.expires),
     ("phase", phase), ("perms", perms)]

/-- The rows of a table keyed `1 .. count` that still exist. -/
def rowsJson {ν : Type} (count : Nat) (table : Map Nat ν) (render : Nat → ν → Json) : Json :=
  Json.arr ((upTo count).filterMap fun id => (table id).map (render id)).toArray

def run (j : Json) : Except String Json := do
  let start : World :=
    { artifacts := Artifacts.State.initial
      nonces := { Nonce.State.initial with now := nat j "now" }
      tokens := Tokens.State.initial
      refresh := Refresh.State.initial
      sessions := Session.State.initial
      devices := Device.State.initial
      passkeys := Passkey.State.initial
      credentials := [] }
  let (printed, w) ← (items j "steps").foldlM
    (fun (acc : List Json × World) step => do
      let (out, next) ← Credentials.step Timing.standard acc.2 step
      pure (out :: acc.1, next))
    ([], start)
  pure (Json.mkObj
    [("steps", Json.arr printed.reverse.toArray),
     ("artifacts", rowsJson w.artifacts.issued w.artifacts.rows artifactJson),
     ("effects", toJson w.artifacts.effects),
     ("nonces", listJson nonceJson w.nonces.rows),
     ("acceptedNonces", listJson nonceJson w.nonces.accepted),
     ("tokens", rowsJson w.tokens.issued w.tokens.tokens tokenJson),
     ("families", rowsJson w.refresh.opened w.refresh.families familyJson),
     ("minted", listJson
       (fun m : Nat × Nat => Json.mkObj [("family", m.1), ("generation", m.2)]) w.refresh.minted),
     ("sessions", rowsJson w.sessions.issued w.sessions.sessions sessionJson),
     ("devices", rowsJson w.devices.issued w.devices.devices deviceJson),
     ("deliveries", toJson w.devices.deliveries),
     ("passkeys", Json.arr (w.credentials.filterMap fun credential =>
       (w.passkeys.counters credential).map fun counter =>
         Json.mkObj [("credential", credential), ("counter", counter)]).toArray)])

end Credentials

/-- The commands of this module. -/
def coreCommands : List Reference.Command :=
  [("iam-allow", Allow.run), ("iam-owners", Owners.run), ("iam-gate", Gate.run),
   ("iam-credentials", Credentials.run)]

end Reference.Iam
