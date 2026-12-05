import Hub.Programs
import Reference.Json
import Reference.Run

/-!
# The program table as a command

`programs` prints `Hub.Programs`: every program with its modules, commands,
and denied capabilities, plus the sorted lists of every module and every
command. The project's check compares those two lists with the files under
`Hub/` and the directories under `vectors/`.

```text
input:  {}
output: {"programs": [{"name", "role", "modules", "vectors", "denied"}],
         "shared": [module], "modules": [module], "commands": [command]}
```
-/

open Lean Hub.Programs

namespace Reference.Programs

/-- A capability's name in the table. -/
def capabilityName : Capability → String
  | .commitSql => "commitSql"
  | .writeManagedKey => "writeManagedKey"
  | .signExecutionLease => "signExecutionLease"
  | .signAsMaintainer => "signAsMaintainer"
  | .unsealSecret => "unsealSecret"
  | .holdProviderCredential => "holdProviderCredential"
  | .acceptPublicRequest => "acceptPublicRequest"

/-- A list of names as a JSON array. -/
def names (values : List String) : Json :=
  listJson Json.str values

/-- A list of names, sorted, as a JSON array. -/
def sortedNames (values : List String) : Json :=
  Json.arr ((values.toArray.qsort (· < ·)).map Json.str)

/-- One program as an object. -/
def programJson (p : Program) : Json :=
  Json.mkObj
    [("name", Json.str p.name), ("role", Json.str p.role), ("modules", names p.modules),
     ("vectors", names p.vectors), ("denied", names (p.denied.map capabilityName))]

/-- Prints the table. The input is ignored. -/
def run (_ : Json) : Except String Json :=
  pure <| Json.mkObj
    [("programs", listJson programJson programs), ("shared", names shared),
     ("modules", sortedNames allModules), ("commands", sortedNames allCommands)]

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command := [("programs", run)]

end Reference.Programs
