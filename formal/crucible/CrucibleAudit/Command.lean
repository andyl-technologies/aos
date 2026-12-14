import Lean

/-!
# The `#audit_crucible_axioms` command

Defined apart from its use because Lean runs a command only from an imported
module.
-/

open Lean Elab Command

/-- Lean's standard axioms, which classical proofs use. -/
def standardAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

/-- Whether a declaration belongs to the `Crucible` library: by its name, its
unmangled private name, or the `Crucible.*` module that defines it. -/
def isCrucibleDecl (env : Environment) (name : Name) : Bool :=
  let fromCrucibleModule :=
    match env.getModuleIdxFor? name with
    | some idx =>
      match env.allImportedModuleNames[idx.toNat]? with
      | some modName => (`Crucible).isPrefixOf modName
      | none => false
    | none => false
  (`Crucible).isPrefixOf name || (`Crucible).isPrefixOf (privateToUserName name) ||
    fromCrucibleModule

/-- Fails unless every `Crucible` declaration depends only on `standardAxioms`. -/
elab "#audit_crucible_axioms" : command => do
  let env ← getEnv
  let mut audited : Nat := 0
  for (name, _) in env.constants.toList do
    if isCrucibleDecl env name then
      audited := audited + 1
      for ax in (← collectAxioms name) do
        unless standardAxioms.contains ax do
          throwError "{name} depends on the nonstandard axiom {ax}"
  if audited == 0 then
    throwError "the axiom audit found no Crucible declarations"
  logInfo m!"audited {audited} Crucible declarations"
