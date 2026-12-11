import Hub.Iam.Canonical
import Hub.Iam.Ceiling
import Hub.Iam.Minting
import Reference.Iam.Core

/-!
# Reference commands: canonical scope keys, membership ceilings, and minting

Exports `iam-scope`, `iam-ceiling`, and `iam-mint` for Rust conformance replay
against `Hub.Iam.Canonical`, `Hub.Iam.Ceiling`, and `Hub.Iam.Minting`.
-/

open Lean Hub Hub.Iam

namespace Reference.Iam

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

def ctor {α : Type} [Repr α] (value : α) : String :=
  ((reprStr value).splitOn ".").getLastD ""

def verdictJson {ρ : Type} [Repr ρ] (verdict : Option ρ) : Json :=
  match verdict with
  | none => Json.mkObj [("accepted", true)]
  | some why => Json.mkObj [("accepted", false), ("reason", ctor why)]

def run (j : Json) : Except String Json := do
  let start ← (items j "memberships").mapM membershipOf
  let events ← (items j "steps").mapM eventOf
  let (verdicts, final) := Hub.Iam.Ceiling.run (treeOf j) start events
  pure (Json.mkObj
    [("steps", listJson (fun verdict => verdictJson verdict) verdicts),
     ("memberships", listJson membershipJson final)])

end Ceiling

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
def policyCommands : List Reference.Command :=
  [("iam-scope", Scopes.run), ("iam-ceiling", Ceiling.run), ("iam-mint", Mint.run)]

end Reference.Iam
