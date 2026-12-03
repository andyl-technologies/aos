import Lean.Data.Json
import Terrane

/-!
# Reference commands: Caches

Placeholder until the area's commands are written.
-/

open Lean

namespace Reference.Caches

/-- The `terrane-model` commands of this area: name and JSON function. -/
def commands : List (String × (Json → Except String Json)) := []

end Reference.Caches
