import Crucible.Programs
import Reference.Json
import Reference.Run

/-!
# The program table as a command

`programs` prints `Crucible.Programs`: every program with its modules, commands,
and denied capabilities, plus the sorted lists of every module and every
command. The Nix formal check compares those two lists against the files under
`Crucible/` and `vectors/`.
-/

open Lean Crucible.Programs

namespace Reference.Programs

/-- Wire name of a capability in the program table. -/
def capabilityName : Capability → String
  | .linkGplQemu => "linkGplQemu"
  | .readHostClockInCore => "readHostClockInCore"
  | .mutateCanonicalState => "mutateCanonicalState"
  | .holdRunAuthority => "holdRunAuthority"
  | .writeCommittedObject => "writeCommittedObject"
  | .exceedPublishedCeiling => "exceedPublishedCeiling"

/-- Renders a list of strings as a JSON array. -/
def names (values : List String) : Json :=
  listJson Json.str values

/-- Renders a list of strings sorted ascending as a JSON array. -/
def sortedNames (values : List String) : Json :=
  Json.arr ((values.toArray.qsort (· < ·)).map Json.str)

/-- Renders one `Program` entry as a JSON object. -/
def programJson (p : Program) : Json :=
  Json.mkObj
    [("name", Json.str p.name),
     ("role", Json.str p.role),
     ("modules", names p.modules),
     ("vectors", names p.vectors),
     ("denied", names (p.denied.map capabilityName))]

/-- Prints the full program table. Input is ignored. -/
def run (_ : Json) : Except String Json :=
  pure <| Json.mkObj
    [("programs", listJson programJson programs),
     ("shared", names shared),
     ("modules", sortedNames allModules),
     ("commands", sortedNames allCommands)]

/-- Commands exported by `Reference.Programs`. -/
def commands : List Reference.Command :=
  [("programs", run)]

end Reference.Programs
