import Reference.Json

/-!
# Running a command table

`hub-model COMMAND INPUT` reads one JSON input and prints the model's answer.
Every `Reference` module exports a table of commands; this is the one driver
that runs a table.
-/

open Lean

namespace Reference

/-- A named command: JSON in, JSON out, or a message for malformed input. -/
abbrev Command := String × (Json → Except String Json)

/-- Runs `COMMAND INPUT` against a table, printing the answer. Exit status 2
reports a usage error or malformed input. -/
def runMain (program : String) (commands : List Command) (args : List String) : IO UInt32 := do
  let usage : IO UInt32 := do
    IO.eprintln s!"usage: {program} COMMAND INPUT\ncommands: {" ".intercalate (commands.map (·.1))}"
    return 2
  match args with
  | [name, path] =>
    match commands.lookup name with
    | none => usage
    | some run =>
      let text ← IO.FS.readFile path
      match Json.parse text >>= run with
      | .error message =>
        IO.eprintln s!"{program}: {path}: {message}"
        return 2
      | .ok output =>
        IO.println output.pretty
        return 0
  | _ => usage

end Reference
