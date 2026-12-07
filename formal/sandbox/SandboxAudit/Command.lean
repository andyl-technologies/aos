import Lean

/-!
# The `#audit_sandbox_axioms` command

Defined apart from its use because Lean runs a command only from an imported
module.
-/

open Lean Elab Command

/-- Lean's standard axioms, which classical proofs use. -/
def standardAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

/-- Whether a declaration belongs to the `Sandbox` library, including any
private helper mangled under `_private`. -/
def isSandboxDecl (name : Name) : Bool :=
  (`Sandbox).isPrefixOf name || (`Sandbox).isPrefixOf (privateToUserName name)

/-- Fails unless every `Sandbox` declaration depends only on `standardAxioms`. -/
elab "#audit_sandbox_axioms" : command => do
  let env ← getEnv
  let mut audited : Nat := 0
  for (name, _) in env.constants.toList do
    if isSandboxDecl name then
      audited := audited + 1
      for ax in (← collectAxioms name) do
        unless standardAxioms.contains ax do
          throwError "{name} depends on the nonstandard axiom {ax}"
  if audited == 0 then
    throwError "the axiom audit found no Sandbox declarations"
  logInfo m!"audited {audited} Sandbox declarations"
