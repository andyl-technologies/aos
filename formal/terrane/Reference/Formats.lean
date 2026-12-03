import Lean.Data.Json
import Terrane

/-!
# Reference commands: Formats

Placeholder until the area's commands are written.
-/

open Lean

namespace Reference.Formats

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) := []

end Reference.Formats
