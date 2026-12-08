import Hub.Iam.Canonical
import Hub.Iam.Ceiling
import Hub.Iam.Reparent
import Hub.Iam.Password
import Hub.Iam.Signup
import Hub.Iam.Claims
import Hub.Iam.Restore
import Hub.Iam.Reuse
import Reference.Iam.Core

/-!
# Reference commands: scope keys, membership ceiling, moves, sign-in policy, upgrades, restore

`iam-scope`, `iam-ceiling`, `iam-reparent`, `iam-password`, `iam-signup`,
`iam-claims`, `iam-restore`, and `iam-reuse`. Each parses its input, calls the
definitions of `Hub.Iam`, and prints what they return.

Scopes, roles, permissions, and step verdicts are written as in
`Reference.Iam.Core`.
-/

open Lean Hub Hub.Iam

namespace Reference.Iam

/-! ## `iam-scope`

```text
input:  {"keys": [K, ...],
         "check": {"grants": [{"scope": K, "role": R}, ...],
                   "claim": K, "perms": [P, ...], "stored": [P, ...],
                   "permission": P, "target": S, "ancestors": [S, ...]}}
output: {"keys": [{"key": K, "scope": S | null}, ...],
         "check": {"context": "ok", "grantsRead": [{"scope": S, "role": R}, ...],
                   "allow": B, "tokenAllows": B, "authorize": B}
                | {"context": "malformed"}}
```

Each key is read with `Scope.parse`; `scope` is the canonical name of what it
parsed to, which is the key itself, or `null`. `check` is optional: its
`grants` are membership rows read with `grantsOfKeys` (a row whose key is not
canonical is dropped) and its `claim` is a bearer's scope key read with
`Claims.ofKey`. -/

namespace Scopes

def run (j : Json) : Except String Json := do
  let keys := fieldOr (List String) j "keys" []
  let rows := keys.map fun (key : String) =>
    Json.mkObj
      [("key", Json.str key),
       ("scope", optJson (fun scope : Scope => Json.str scope.name) (Scope.parse key))]
  let decided ← match (j.getObjVal? "check").toOption with
    | none => pure []
    | some c => do
      let permission ← permissionOf c "permission"
      match ← contextOf c with
      | none => pure [("check", Json.mkObj [("context", "malformed")])]
      | some ctx =>
        let stored := (items c "grants").filterMap fun entry => do
          let key ← fieldOpt String entry "scope"
          let role ← (fieldOpt String entry "role").bind Role.parse
          pure (key, role)
        let grants := grantsOfKeys stored
        let claims := Claims.ofKey (fieldOr String c "claim" "") (permissionsOf c "perms")
        pure [("check", Json.mkObj
          [("context", "ok"), ("grantsRead", listJson grantJson grants),
           ("allow", allow grants permission ctx),
           ("tokenAllows", tokenAllows claims permission ctx),
           ("authorize", authorize grants (permissionsOf c "stored") claims permission ctx)])]
  pure (Json.mkObj (("keys", Json.arr rows.toArray) :: decided))

end Scopes

/-! ## `iam-ceiling`

```text
input:  {"scopes": [{"scope": S, "ancestors": [S, ...]}, ...],
         "memberships": [{"principal": N, "scope": S, "role": R}, ...],
         "steps": [{"op": "set", "actor": N, "principal": N, "scope": S, "role": R}
                   | {"op": "remove", "actor": N, "principal": N, "scope": S}, ...]}
output: {"steps": [RESULT, ...],
         "memberships": [{"principal": N, "scope": S, "role": R}, ...]}
```

`scopes` gives each scope's ancestor closure, the scope itself first; a scope
not listed has only itself. `memberships` is the table the replay starts
from. -/

namespace Ceiling

open Hub.Iam.Ceiling

def treeOf (j : Json) : Scope → List Scope :=
  let rows := (items j "scopes").filterMap fun entry => do
    let scope ← (fieldOpt String entry "scope").bind Scope.parse
    let closure ← (fieldOr (List String) entry "ancestors" []).mapM Scope.parse
    pure (scope, closure)
  fun scope => (rows.lookup scope).getD [scope]

def membershipOf (j : Json) : Except String Membership := do
  pure ⟨nat j "principal", ← scopeOf j "scope", ← roleOf j "role"⟩

def eventOf (j : Json) : Except String Event := do
  match ← field String j "op" with
  | "set" =>
    pure (.set (nat j "actor") (nat j "principal") (← scopeOf j "scope") (← roleOf j "role"))
  | "remove" => pure (.remove (nat j "actor") (nat j "principal") (← scopeOf j "scope"))
  | other => throw s!"unknown op: {other}"

def membershipJson (m : Membership) : Json :=
  Json.mkObj [("principal", m.principal), ("scope", m.scope.name), ("role", m.role.name)]

def run (j : Json) : Except String Json := do
  let start ← (items j "memberships").mapM membershipOf
  let events ← (items j "steps").mapM eventOf
  let (verdicts, final) := Hub.Iam.Ceiling.run (treeOf j) start events
  pure (Json.mkObj
    [("steps", listJson (fun verdict => verdictJson verdict) verdicts),
     ("memberships", listJson membershipJson final)])

end Ceiling

/-! ## `iam-reparent`

```text
input:  {"steps": [STEP, ...]}
STEP:   any step of `iam-gate`
      | {"op": "move", "scope": S, "parent": S}
output: {"steps": [RESULT, ...],
         "scopes": [{"scope": S, "ancestors": [S, ...], "org": N | null}, ...],
         "memberships": [{"principal": N, "incarnation": N, "scope": S, "role": R}, ...]}
```

Steps and `gate` questions are those of `iam-gate`; `move` is
`Hub.Iam.Reparent.move`, decided by `Hub.Iam.Reparent.check`. -/

namespace Reparent

open Hub.Iam.Gate (State ScopeRow)

def step (acc : List Json × State) (j : Json) : Except String (List Json × State) := do
  if (← field String j "op") = "move" then
    let scope ← scopeOf j "scope"
    let parent ← scopeOf j "parent"
    match Hub.Iam.Reparent.check acc.2 scope parent with
    | .ok _ => pure (verdictJson (none : Option Hub.Iam.Reparent.Refusal) :: acc.1,
        Hub.Iam.Reparent.move acc.2 scope parent)
    | .error why => pure (verdictJson (some why) :: acc.1, acc.2)
  else Gate.step acc j

def rowJson (row : ScopeRow) : Json :=
  Json.mkObj
    [("scope", row.scope.name),
     ("ancestors", listJson (fun scope : Scope => Json.str scope.name) row.ancestors),
     ("org", optJson (fun org : Nat => (org : Json)) row.org)]

def run (j : Json) : Except String Json := do
  let (printed, final) ← (items j "steps").foldlM step ([], State.initial)
  pure (Json.mkObj
    [("steps", Json.arr printed.reverse.toArray),
     ("scopes", listJson rowJson final.scopes),
     ("memberships", listJson Gate.membershipJson final.memberships)])

end Reparent

/-! ## `iam-password`

```text
input:  {"limit": N, "lockout": N, "steps": [STEP, ...]}
STEP:   {"op": "reset", "password": N}
      | {"op": "change", "session": N, "old": N, "new": N}
      | {"op": "reserve", "clock": N}
      | {"op": "finish", "ticket": N, "guess": N}
      | {"op": "recover"}
      | {"op": "expire", "clock": N}
      | {"op": "signOut", "session": N}
output: {"steps": [RESULT, ...],
         "account": {"salt": N, "digest": N, "generation": N, "failures": N,
                     "lastAttempt": N, "tickets": [N, ...], "sessions": [N, ...],
                     "reserved": N, "evaluated": N, "resets": N}}
```

`limit` and `lockout` default to `Policy.standard`. A password is a number.
The reference hash is `salt * 1000 + password`; the model's theorems hold for
any hash, and an implementation replays these vectors with this one. A
ticket is the password generation it was reserved against. -/

namespace Password

open Hub.Iam.Password

def hash (salt password : Nat) : Nat :=
  salt * 1000 + password

def eventOf (j : Json) : Except String Event := do
  match ← field String j "op" with
  | "reset" => pure (.reset (nat j "password"))
  | "change" => pure (.change (nat j "session") (nat j "old") (nat j "new"))
  | "reserve" => pure (.reserve (nat j "clock"))
  | "finish" => pure (.finish (nat j "ticket") (nat j "guess"))
  | "recover" => pure .recover
  | "expire" => pure (.expire (nat j "clock"))
  | "signOut" => pure (.signOut (nat j "session"))
  | other => throw s!"unknown op: {other}"

def run (j : Json) : Except String Json := do
  let policy : Policy :=
    { limit := fieldOr Nat j "limit" Policy.standard.limit
      lockout := fieldOr Nat j "lockout" Policy.standard.lockout }
  let events ← (items j "steps").mapM eventOf
  let (verdicts, s) := Hub.Iam.Password.run hash policy State.initial events
  pure (Json.mkObj
    [("steps", listJson (fun verdict => verdictJson verdict) verdicts),
     ("account", Json.mkObj
       [("salt", s.salt), ("digest", s.digest), ("generation", s.generation),
        ("failures", s.failures), ("lastAttempt", s.lastAttempt), ("tickets", toJson s.tickets),
        ("sessions", toJson s.sessions), ("reserved", s.reserved), ("evaluated", s.evaluated),
        ("resets", s.resets)])])

end Password

/-! ## `iam-signup`

```text
input:  {"cap": N, "steps": [STEP, ...]}
STEP:   {"op": "setPolicy", "policy": "open" | "inviteOnly"}
      | {"op": "invite", "user": N}
      | {"op": "createOrg" | "addOwner" | "removeOwner", "org": N, "user": N}
      | {"op": "purgeOrg", "org": N}
      | {"op": "capture", "domain": N, "org": N, "enforce": B}
      | {"op": "release", "domain": N}
      | {"op": "mayUse", "user": N, "domain": N,
         "method": "password" | "magicLink" | "sso", "org": N}
output: {"steps": [RESULT | {"may": B}, ...],
         "policy": "open" | "inviteOnly", "orgs": [N, ...],
         "owns": [{"user": N, "org": N}, ...],
         "counters": [{"user": N, "owned": N}, ...],
         "captures": [{"domain": N, "org": N, "enforce": B}, ...]}
```

`cap` defaults to `Limits.standard`. `mayUse` is a question and changes
nothing; `org` is read only for `sso`. `counters` lists the counter rows of
the users the steps name. -/

namespace Signup

open Hub.Iam.Signup

def eventOf (j : Json) : Except String Event := do
  match ← field String j "op" with
  | "setPolicy" =>
    match ← field String j "policy" with
    | "open" => pure (.setPolicy .open)
    | "inviteOnly" => pure (.setPolicy .inviteOnly)
    | other => throw s!"unknown policy: {other}"
  | "invite" => pure (.invite (nat j "user"))
  | "createOrg" => pure (.createOrg (nat j "org") (nat j "user"))
  | "addOwner" => pure (.addOwner (nat j "org") (nat j "user"))
  | "removeOwner" => pure (.removeOwner (nat j "org") (nat j "user"))
  | "purgeOrg" => pure (.purgeOrg (nat j "org"))
  | "capture" => pure (.capture (nat j "domain") (nat j "org") (flag j "enforce"))
  | "release" => pure (.release (nat j "domain"))
  | other => throw s!"unknown op: {other}"

def methodOf (j : Json) : Except String Method := do
  match ← field String j "method" with
  | "password" => pure .password
  | "magicLink" => pure .magicLink
  | "sso" => pure (.sso (nat j "org"))
  | other => throw s!"unknown method: {other}"

def step (limits : Limits) (acc : List Json × State) (j : Json) :
    Except String (List Json × State) := do
  if (← field String j "op") = "mayUse" then
    let may := mayUse acc.2 (nat j "user") (nat j "domain") (← methodOf j)
    pure (Json.mkObj [("may", may)] :: acc.1, acc.2)
  else
    let (verdict, next) := attempt (check limits) apply acc.2 (← eventOf j)
    pure (verdictJson verdict :: acc.1, next)

def run (j : Json) : Except String Json := do
  let limits : Limits := { cap := fieldOr Nat j "cap" Limits.standard.cap }
  let steps := items j "steps"
  let (printed, s) ← steps.foldlM (step limits) ([], State.initial)
  let users := Gate.named steps ["user"]
  pure (Json.mkObj
    [("steps", Json.arr printed.reverse.toArray),
     ("policy", ctor s.policy),
     ("orgs", toJson s.orgs),
     ("owns", listJson
       (fun pair : Nat × Nat => Json.mkObj [("user", pair.1), ("org", pair.2)]) s.owns),
     ("counters", listJson
       (fun user : Nat => Json.mkObj [("user", user), ("owned", s.counter user)]) users),
     ("captures", listJson
       (fun c : Capture => Json.mkObj [("domain", c.domain), ("org", c.org), ("enforce", c.enforce)])
       s.captures)])

end Signup

/-! ## `iam-claims`

```text
input:  {"version": N, "lifetime": N, "skew": N, "steps": [STEP, ...]}
STEP:   {"op": "join", "id": N, "accepts": [N, ...]}
      | {"op": "learn", "id": N, "version": N}
      | {"op": "forget", "id": N, "version": N, "clock": N}
      | {"op": "start", "id": N, "clock": N}
      | {"op": "stop", "id": N}
      | {"op": "setMinting", "version": N}
      | {"op": "mint", "claims": N, "clock": N}
      | {"op": "read", "replica": N, "version": N, "claims": N}
output: {"steps": [RESULT | {"read": N | null}, ...],
         "minting": N,
         "replicas": [{"id": N, "accepts": [N, ...], "serving": B, "clock": N}, ...],
         "minted": [{"version": N, "claims": N, "expires": N}, ...]}
```

The replay starts with replica 0 serving and accepting `version` (default 1),
which is also the version minted. `lifetime` and `skew` default to
`Window.standard`. `clock` is a reading of the acting replica's clock; a JWT
minted at `clock` expires at `clock + lifetime`. `read` asks what the named
replica makes of a JWT minted in `version` with `claims`: the claims, or
`null` when it refuses or no such replica exists. It changes nothing. The
reference codec is `Hub.Iam.Claims.doubled`: version 2 writes the claims
doubled, every other version writes them as they are. -/

namespace Formats

open Hub.Iam.Claims

def eventOf (j : Json) : Except String Event := do
  match ← field String j "op" with
  | "join" => pure (.join (nat j "id") (fieldOr (List Nat) j "accepts" []))
  | "learn" => pure (.learn (nat j "id") (nat j "version"))
  | "forget" => pure (.forget (nat j "id") (nat j "version") (nat j "clock"))
  | "start" => pure (.start (nat j "id") (nat j "clock"))
  | "stop" => pure (.stop (nat j "id"))
  | "setMinting" => pure (.setMinting (nat j "version"))
  | "mint" => pure (.mint (nat j "claims") (nat j "clock"))
  | other => throw s!"unknown op: {other}"

def step (w : Window) (acc : List Json × State) (j : Json) :
    Except String (List Json × State) := do
  if (← field String j "op") = "read" then
    let replica := acc.2.replicas.find? fun row => decide (row.id = nat j "replica")
    let got := replica.bind fun row =>
      read doubled row (wire doubled ⟨nat j "version", nat j "claims", 0⟩)
    pure (Json.mkObj [("read", optJson (fun claims : Nat => (claims : Json)) got)] :: acc.1, acc.2)
  else
    let (verdict, next) := attempt (check w) (apply w) acc.2 (← eventOf j)
    pure (verdictJson verdict :: acc.1, next)

def run (j : Json) : Except String Json := do
  let w : Window :=
    { lifetime := fieldOr Nat j "lifetime" Window.standard.lifetime
      skew := fieldOr Nat j "skew" Window.standard.skew }
  let (printed, s) ← (items j "steps").foldlM (step w)
    ([], State.initial (fieldOr Nat j "version" 1))
  pure (Json.mkObj
    [("steps", Json.arr printed.reverse.toArray),
     ("minting", s.minting),
     ("replicas", listJson
       (fun row : Replica =>
         Json.mkObj [("id", row.id), ("accepts", toJson row.accepts), ("serving", row.serving),
           ("clock", row.clock)])
       s.replicas),
     ("minted", listJson
       (fun m : Minted =>
         Json.mkObj [("version", m.version), ("claims", m.claims), ("expires", m.expires)])
       s.minted)])

end Formats

/-! ## `iam-restore`

```text
input:  {"steps": [STEP, ...]}
STEP:   {"op": "createPrincipal"}
      | {"op": "create", "kind": "credential" | "membership", "owner": N}
      | {"op": "retire" | "logOnly", "id": N}
      | {"op": "sync"} | {"op": "snapshot"}
      | {"op": "restore", "index": N}
      | {"op": "signIn" | "signOut", "session": N}
      | {"op": "accepts", "id": N}
output: {"steps": [RESULT | {"accepts": B}, ...],
         "rows": [{"id": N, "kind": K, "owner": N}, ...],
         "applied": N, "epoch": N, "issued": N, "transient": [N, ...],
         "log": [N, ...], "snapshots": N}
```

Identifiers are issued in order from 1. `accepts` asks whether a credential
is accepted and changes nothing. `restore` installs the backup at `index`,
newest first. `epoch` is the length of the revocation log; `log` is newest
first. -/

namespace Restore

open Hub.Iam.Restore

def eventOf (j : Json) : Except String Event := do
  match ← field String j "op" with
  | "createPrincipal" => pure .createPrincipal
  | "create" =>
    let kind ← match ← field String j "kind" with
      | "credential" => pure Kind.credential
      | "membership" => pure Kind.membership
      | "principal" => pure Kind.principal
      | other => throw s!"unknown kind: {other}"
    pure (.create kind (nat j "owner"))
  | "retire" => pure (.retire (nat j "id"))
  | "logOnly" => pure (.logOnly (nat j "id"))
  | "sync" => pure .sync
  | "snapshot" => pure .snapshot
  | "restore" => pure (.restore (nat j "index"))
  | "signIn" => pure (.signIn (nat j "session"))
  | "signOut" => pure (.signOut (nat j "session"))
  | other => throw s!"unknown op: {other}"

def step (acc : List Json × State) (j : Json) : Except String (List Json × State) := do
  if (← field String j "op") = "accepts" then
    pure (Json.mkObj [("accepts", accepts acc.2 (nat j "id"))] :: acc.1, acc.2)
  else
    let (verdict, next) := attempt check apply acc.2 (← eventOf j)
    pure (verdictJson verdict :: acc.1, next)

def run (j : Json) : Except String Json := do
  let (printed, s) ← (items j "steps").foldlM step ([], State.initial)
  pure (Json.mkObj
    [("steps", Json.arr printed.reverse.toArray),
     ("rows", listJson
       (fun row : Row => Json.mkObj [("id", row.id), ("kind", ctor row.kind), ("owner", row.owner)])
       s.db.rows),
     ("applied", s.db.applied), ("epoch", s.log.length), ("issued", s.issued),
     ("transient", toJson s.db.transient), ("log", toJson s.log),
     ("snapshots", s.snapshots.length)])

end Restore

/-! ## `iam-reuse`

```text
input:  {"skew": N, "mintedAt": N, "minterAtRevoke": N, "revokedAt": N,
         "verifierNow": N, "revokerNow": N}
output: {"mintedBeforeRevocation": B, "agreeAtRevocation": B, "agreeAtUse": B,
         "accepted": B, "windowEnd": N, "withinWindow": B}
```

One bearer of a revoked family, as five clock readings (see
`Hub.Iam.Reuse.bearer_dies_within_lifetime`). `skew` defaults to
`Hub.Clock.Skew.standard`; the lifetime is `Timing.standard.accessJwt`.
`accepted` is the signature-only verifier's answer. When the first three
answers are true, `accepted` implies `withinWindow`. -/

namespace Reuse

open Hub.Iam.Reuse Hub.Clock

def run (j : Json) : Except String Json := do
  let k : Skew := ⟨fieldOr Nat j "skew" Skew.standard.bound⟩
  let finish := windowEnd k Timing.standard (nat j "revokedAt")
  pure (Json.mkObj
    [("mintedBeforeRevocation", decide (nat j "mintedAt" ≤ nat j "minterAtRevoke")),
     ("agreeAtRevocation", decide (Agree k (nat j "minterAtRevoke") (nat j "revokedAt"))),
     ("agreeAtUse", decide (Agree k (nat j "verifierNow") (nat j "revokerNow"))),
     ("accepted", signatureOnly Timing.standard (nat j "mintedAt") (nat j "verifierNow")),
     ("windowEnd", finish),
     ("withinWindow", decide (nat j "revokerNow" < finish))])

end Reuse

/-- The commands of this module. -/
def policyCommands : List Reference.Command :=
  [("iam-scope", Scopes.run), ("iam-ceiling", Ceiling.run), ("iam-reparent", Reparent.run),
   ("iam-password", Password.run), ("iam-signup", Signup.run), ("iam-claims", Formats.run),
   ("iam-restore", Restore.run), ("iam-reuse", Reuse.run)]

end Reference.Iam
