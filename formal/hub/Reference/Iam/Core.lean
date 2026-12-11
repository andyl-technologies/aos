import Hub.Iam.Kernel
import Reference.Json
import Reference.Run

/-!
# Reference commands: authorization kernel

Exports `iam-allow` and shared JSON helpers for `Hub.Iam`.
-/

open Lean Hub Hub.Iam

namespace Reference.Iam

/-! ## Shared readers and writers -/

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

/-! ## `iam-allow` -/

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

/-- The commands of this module. -/
def coreCommands : List Reference.Command :=
  [("iam-allow", Allow.run)]

end Reference.Iam
