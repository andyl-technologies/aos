import Lean.Data.Json
import Terrane

/-!
# Reference commands: Packs

Placeholder until the area's commands are written.
-/

open Lean

namespace Reference.Packs

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) := []

end Reference.Packs
