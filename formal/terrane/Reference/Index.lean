import Lean.Data.Json
import Terrane

/-!
# Reference commands: Index

Placeholder until the area's commands are written.
-/

open Lean

namespace Reference.Index

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) := []

end Reference.Index
