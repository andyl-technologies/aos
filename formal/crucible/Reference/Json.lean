import Lean.Data.Json

/-!
# JSON helpers for `crucible-model`

Thin readers and writers shared by every `Reference` module. This module makes
no domain decisions; every verdict comes from the `Crucible.*` definitions.
-/

open Lean

namespace Reference

/-- Reads an optional typed field from a JSON object. -/
def fieldOpt (τ : Type) [FromJson τ] (j : Json) (key : String) : Option τ :=
  (j.getObjValAs? τ key).toOption

/-- Reads a typed field with a fallback default. -/
def fieldOr (τ : Type) [FromJson τ] (j : Json) (key : String) (default : τ) : τ :=
  (fieldOpt τ j key).getD default

/-- Reads a required typed field from a JSON object. -/
def field (τ : Type) [FromJson τ] (j : Json) (key : String) : Except String τ :=
  j.getObjValAs? τ key

/-- Reads a list field, defaulting to empty when absent. -/
def items (j : Json) (key : String) : List Json :=
  fieldOr (List Json) j key []

/-- Reads a natural-number field, defaulting to zero when absent. -/
def nat (j : Json) (key : String) : Nat :=
  fieldOr Nat j key 0

/-- Reads a boolean field, defaulting to false when absent. -/
def flag (j : Json) (key : String) : Bool :=
  fieldOr Bool j key false

/-- Encodes an `Option` as JSON, using `null` for `none`. -/
def optJson {τ : Type} (render : τ → Json) : Option τ → Json
  | some value => render value
  | none => Json.null

/-- Encodes a `List` as a JSON array using O(n) array construction. -/
def listJson {τ : Type} (render : τ → Json) (values : List τ) : Json :=
  Json.arr (values.foldl (fun acc v => acc.push (render v)) #[])

end Reference
