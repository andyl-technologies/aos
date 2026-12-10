import Hub.Iam.IdentitySafety
import Reference.Iam.Core

/-!
# Reference command: the identity machine

`iam-identity` replays transactions of `Hub.Iam.Identity` and asks its
admission function. Scopes, roles, permissions, and step verdicts are written
as in `Reference.Iam.Core`.
-/

open Lean Hub Hub.Iam

namespace Reference.Iam

/-! ## `iam-identity`

```text
input:  {"steps": [STEP, ...]}
STEP:   {"op": "createPrincipal", "id": N, "human": B}
      | {"op": "deletePrincipal", "id": N}
      | {"op": "createOrg", "org": N, "founder": N}
      | {"op": "grant", "principal": N, "scope": S, "role": R}
      | {"op": "revoke", "principal": N, "scope": S}
      | {"op": "softDeleteOrg" | "purgeOrg", "org": N, "clock": N}
      | {"op": "restoreOrg", "org": N}
      | {"op": "addScope" | "moveScope", "scope": S, "parent": S}
      | {"op": "issueToken", "minter": N, "owner": N, "scope": S, "perms": [P, ...]}
      | {"op": "revokeToken" | "pruneToken", "id": N}
      | {"op": "startFamily", "token": N}
      | {"op": "revokeFamily" | "pruneFamily", "family": N}
      | {"op": "login", "user": N}
      | {"op": "logout", "session": N}
      | {"op": "startDevice"}
      | {"op": "approveDevice", "code": N, "approver": N}
      | {"op": "deliverDevice", "code": N, "scope": S, "perms": [P, ...]}
      | {"op": "cancelDevice", "code": N}
      | {"op": "issueArtifact", "principal": N, "invite": {"scope": S, "role": R}}
      | {"op": "consumeArtifact" | "dropArtifact", "key": N}
      | {"op": "admit", "credential": {"bearer": N} | {"refreshed": N} | {"session": N},
         "claims": {"scope": S, "perms": [P, ...]}, "expires": N, "clock": N,
         "permission": P, "target": S}
output: {"steps": [{"accepted": true, "issued": N} | {"accepted": false, "reason": R}
                   | {"decision": "admit", "grant": {"scope": S, "role": R}}
                   | {"decision": "deny", "reason": D}, ...],
         "issued": N,
         "principals": [{"id": N, "incarnation": N, "human": B}, ...],
         "memberships": [{"principal": N, "incarnation": N, "scope": S, "role": R}, ...],
         "tokens": [{"id": N, "owner": N, "incarnation": N, "scope": S,
                     "perms": [P, ...], "revoked": B}, ...],
         "orgs": [{"id": N, "status": "active"}
                  | {"id": N, "status": "deleted", "purgeAfter": N}, ...],
         "families": [{"id": N, "token": N, "revoked": B}, ...],
         "sessions": [{"id": N, "user": N, "incarnation": N, "token": N}, ...],
         "devices": [{"code": N, "approver": {"principal": N, "incarnation": N} | null}, ...],
         "artifacts": [{"key": N, "principal": N, "incarnation": N,
                        "invite": {"scope": S, "role": R} | null}, ...],
         "audit": [{"seq": N, "op": OP}, ...]}
```

An organization's scope is `org:` followed by its number in 32 hexadecimal
digits. Identifiers are drawn from one counter: an accepted step prints its
value afterwards as `issued`. A step that draws one identifier used it for
the row it created; a step that draws two (`login`, `deliverDevice`,
consuming a sign-in link) used the first for the credential and the second
for the session or family. `issueArtifact` without `invite` issues a sign-in
link. `admit` is a question and changes nothing. `principals` and `orgs` list
those that exist at the end among the identifiers the steps name. `audit` is
oldest first and names each recorded transaction by its operation. A refusal
that comes from `Hub.Iam.Gate` or `Hub.Iam.Reparent` prints that module's
reason. -/

namespace Identity

open Hub.Iam.Identity

def eventOf (j : Json) : Except String Event := do
  match ← field String j "op" with
  | "createPrincipal" => pure (.createPrincipal (nat j "id") (flag j "human"))
  | "deletePrincipal" => pure (.deletePrincipal (nat j "id"))
  | "createOrg" => pure (.createOrg (nat j "org") (nat j "founder"))
  | "grant" => pure (.grant (nat j "principal") (← scopeOf j "scope") (← roleOf j "role"))
  | "revoke" => pure (.revoke (nat j "principal") (← scopeOf j "scope"))
  | "softDeleteOrg" => pure (.softDeleteOrg (nat j "org") (nat j "clock"))
  | "restoreOrg" => pure (.restoreOrg (nat j "org"))
  | "purgeOrg" => pure (.purgeOrg (nat j "org") (nat j "clock"))
  | "addScope" => pure (.addScope (← scopeOf j "scope") (← scopeOf j "parent"))
  | "moveScope" => pure (.moveScope (← scopeOf j "scope") (← scopeOf j "parent"))
  | "issueToken" =>
    pure (.issueToken (← field Nat j "minter") (nat j "owner") (← scopeOf j "scope")
      (permissionsOf j "perms"))
  | "revokeToken" => pure (.revokeToken (nat j "id"))
  | "pruneToken" => pure (.pruneToken (nat j "id"))
  | "startFamily" => pure (.startFamily (nat j "token"))
  | "revokeFamily" => pure (.revokeFamily (nat j "family"))
  | "pruneFamily" => pure (.pruneFamily (nat j "family"))
  | "login" => pure (.login (nat j "user"))
  | "logout" => pure (.logout (nat j "session"))
  | "startDevice" => pure .startDevice
  | "approveDevice" => pure (.approveDevice (nat j "code") (nat j "approver"))
  | "deliverDevice" =>
    pure (.deliverDevice (nat j "code") (← scopeOf j "scope") (permissionsOf j "perms"))
  | "cancelDevice" => pure (.cancelDevice (nat j "code"))
  | "issueArtifact" =>
    match (j.getObjVal? "invite").toOption with
    | some invite =>
      pure (.issueArtifact (nat j "principal")
        (some (← scopeOf invite "scope", ← roleOf invite "role")))
    | none => pure (.issueArtifact (nat j "principal") none)
  | "consumeArtifact" => pure (.consumeArtifact (nat j "key"))
  | "dropArtifact" => pure (.dropArtifact (nat j "key"))
  | other => throw s!"unknown op: {other}"

def credentialOf (j : Json) : Except String Credential := do
  let c ← field Json j "credential"
  match fieldOpt Nat c "bearer", fieldOpt Nat c "refreshed", fieldOpt Nat c "session" with
  | some token, _, _ => pure (.bearer token)
  | _, some family, _ => pure (.refreshed family)
  | _, _, some id => pure (.session id)
  | _, _, _ => throw "credential: expected bearer, refreshed, or session"

def askOf (j : Json) : Except String Ask := do
  let claims := (j.getObjVal? "claims").toOption.getD Json.null
  pure
    { credential := ← credentialOf j
      claims := ⟨(fieldOpt String claims "scope").bind Scope.parse, permissionsOf claims "perms"⟩
      expires := nat j "expires"
      clock := nat j "clock"
      permission := ← permissionOf j "permission"
      target := ← scopeOf j "target" }

/-- The reason of a refusal, taking the inner reason of one that comes from
the gate's machine or from a move. -/
def reasonName : Refusal → String
  | .gate why => ctor why
  | .move why => ctor why
  | other => ctor other

/-- The operation name of a recorded transaction. -/
def opName (e : Event) : String :=
  let qualified := String.ofList ((reprStr e).toList.takeWhile fun c => c.isAlphanum || c == '.')
  (qualified.splitOn ".").getLastD ""

def step (acc : List Json × State) (j : Json) : Except String (List Json × State) := do
  if (← field String j "op") = "admit" then
    pure (Gate.decisionJson (admit acc.2 (← askOf j)) :: acc.1, acc.2)
  else
    let (verdict, next) := attempt (check Timing.standard) (apply Timing.standard) acc.2 (← eventOf j)
    let printed := match verdict with
      | none => Json.mkObj [("accepted", true), ("issued", next.issued)]
      | some why => Json.mkObj [("accepted", false), ("reason", reasonName why)]
    pure (printed :: acc.1, next)

def inviteJson (invite : Scope × Role) : Json :=
  Json.mkObj [("scope", invite.1.name), ("role", invite.2.name)]

def run (j : Json) : Except String Json := do
  let steps := items j "steps"
  let (printed, s) ← steps.foldlM step ([], State.initial)
  let principals := (Gate.named steps ["id", "principal", "owner", "founder", "user", "approver"]).filterMap
    fun id => (s.core.principals id).map fun incarnation =>
      Json.mkObj [("id", id), ("incarnation", incarnation), ("human", s.human id)]
  let orgs := (Gate.named steps ["org"]).filterMap fun id => (s.core.orgs id).map (Gate.orgJson id)
  pure (Json.mkObj
    [("steps", Json.arr printed.reverse.toArray),
     ("issued", s.issued),
     ("principals", Json.arr principals.toArray),
     ("memberships", listJson Gate.membershipJson s.core.memberships),
     ("tokens", listJson Gate.tokenJson s.core.tokens),
     ("orgs", Json.arr orgs.toArray),
     ("families", listJson
       (fun row : Family => Json.mkObj [("id", row.id), ("token", row.token), ("revoked", row.revoked)])
       s.families),
     ("sessions", listJson
       (fun row : Session =>
         Json.mkObj [("id", row.id), ("user", row.user), ("incarnation", row.incarnation),
           ("token", row.token)])
       s.sessions),
     ("devices", listJson
       (fun row : Device =>
         Json.mkObj [("code", row.code),
           ("approver", optJson
             (fun by_ : Nat × Nat => Json.mkObj [("principal", by_.1), ("incarnation", by_.2)])
             row.approver)])
       s.devices),
     ("artifacts", listJson
       (fun row : Artifact =>
         Json.mkObj [("key", row.key), ("principal", row.principal),
           ("incarnation", row.incarnation), ("invite", optJson inviteJson row.invite)])
       s.artifacts),
     ("audit", listJson
       (fun record : Record => Json.mkObj [("seq", record.seq), ("op", opName record.event)])
       s.audit.reverse)])

end Identity

/-- The commands of this module. -/
def identityCommands : List Reference.Command :=
  [("iam-identity", Identity.run)]

end Reference.Iam
