import Lean.Data.Json

/-!
# JSON for the reference executable

The small readers and writers every command uses. A command parses its input
with these, calls the model's own definitions, and prints the answer. Nothing
here decides anything.
-/

open Lean

namespace Reference

/-- A field that may be absent. -/
def fieldOpt (τ : Type) [FromJson τ] (j : Json) (key : String) : Option τ :=
  (j.getObjValAs? τ key).toOption

/-- A field with a default. -/
def fieldOr (τ : Type) [FromJson τ] (j : Json) (key : String) (default : τ) : τ :=
  (fieldOpt τ j key).getD default

/-- A required field. -/
def field (τ : Type) [FromJson τ] (j : Json) (key : String) : Except String τ :=
  j.getObjValAs? τ key

/-- A list field; absent means empty. -/
def items (j : Json) (key : String) : List Json :=
  fieldOr (List Json) j key []

/-- A natural-number field; absent means zero. -/
def nat (j : Json) (key : String) : Nat :=
  fieldOr Nat j key 0

/-- A boolean field; absent means false. -/
def flag (j : Json) (key : String) : Bool :=
  fieldOr Bool j key false

/-- An optional value as JSON, with `null` for none. -/
def optJson {τ : Type} (render : τ → Json) : Option τ → Json
  | some value => render value
  | none => Json.null

/-- A list as a JSON array. -/
def listJson {τ : Type} (render : τ → Json) (values : List τ) : Json :=
  Json.arr (values.map render).toArray

/-- The answer of a step that the model refused, with the reason. -/
def refused (index : Nat) (reason : String) : Json :=
  Json.mkObj [("step", index), ("error", "refused"), ("reason", reason)]

end Reference
