import Lean

/-!
# The `#audit_hub_axioms` command

Defined apart from its use because Lean runs a command only from an imported
module.
-/

open Lean Elab Command

/-- Lean's standard axioms, which classical proofs use. -/
def standardAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

/-- Whether a declaration belongs to the `Hub` library: by its name, its
unmangled private name, or the `Hub.*` module that defines it. -/
def isHubDecl (env : Environment) (name : Name) : Bool :=
  let fromHubModule :=
    match env.getModuleIdxFor? name with
    | some idx =>
      match env.allImportedModuleNames[idx.toNat]? with
      | some modName => (`Hub).isPrefixOf modName
      | none => false
    | none => false
  (`Hub).isPrefixOf name || (`Hub).isPrefixOf (privateToUserName name) || fromHubModule

/-- Fails unless every `Hub` declaration depends only on `standardAxioms`. -/
elab "#audit_hub_axioms" : command => do
  let env ← getEnv
  let mut audited : Nat := 0
  for (name, _) in env.constants.toList do
    if isHubDecl env name then
      audited := audited + 1
      for ax in (← collectAxioms name) do
        unless standardAxioms.contains ax do
          throwError "{name} depends on the nonstandard axiom {ax}"
  if audited == 0 then
    throwError "the axiom audit found no Hub declarations"
  logInfo m!"audited {audited} Hub declarations"
