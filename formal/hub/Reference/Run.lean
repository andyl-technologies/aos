import Reference.Json

/-!
# Running a command table

`hub-model` is driven by a table of commands. Every `Reference` module exports
one; this module runs a table in three ways.

```text
hub-model COMMAND INPUT      print the model's answer for one JSON input
hub-model replay DIRECTORY   check every vector file in a directory
hub-model record DIRECTORY   rewrite every vector file with the model's answers
```

## Vector files

A directory of vectors holds one file per command, named `COMMAND.json`. The
file is an array of cases. Each case names itself, gives the input, and gives
the answer an implementation must reproduce.

```json
[{"name": "second-claim-refused",
  "input": {"steps": [{"op": "claim", "worker": 1}, {"op": "claim", "worker": 2}]},
  "expected": {"steps": [{"accepted": true}, {"accepted": false, "reason": "claimed"}]}}]
```

`replay` compares answers as JSON values, so layout and member order do not
matter to it. `record` writes the one layout `Layout.render` defines, so a recorded
file changes only where an answer changed.
-/

open Lean

namespace Reference

/-- A named command: JSON in, JSON out, or a message for malformed input. -/
abbrev Command := String × (Json → Except String Json)

/-! ## Layout -/

namespace Layout

/-- The widest line `render` writes when it has a choice. -/
def lineWidth : Nat := 100

/-- Nesting deeper than this is written on one line. No vector comes close. -/
def renderDepth : Nat := 64

/-- A value on one line, object members in key order. -/
def flat : Nat → Json → String
  | depth + 1, .arr items =>
    "[" ++ ", ".intercalate (items.toList.map (flat depth)) ++ "]"
  | depth + 1, .obj members =>
    let member := fun (key : String) (value : Json) =>
      Json.renderString key ++ ": " ++ flat depth value
    "{" ++ ", ".intercalate (members.foldl (fun all key value => all ++ [member key value]) []) ++ "}"
  | _, value => value.compress

/-- Spaces to the given column. -/
def pad (column : Nat) : String :=
  String.ofList (List.replicate column ' ')

/-- Packs items onto lines. An item that fits on the current line joins it;
one that does not, or that spans lines itself, starts a new line. -/
def packItems (indent : Nat) (rendered : List String) : String :=
  let step := fun (state : String × Nat × Bool) (item : String) =>
    let (text, column, first) := state
    let spansLines := item.contains '\n'
    let fits := !spansLines && column + 2 + item.length ≤ lineWidth
    if first then (text ++ item, if spansLines then lineWidth else column + item.length, false)
    else if fits then (text ++ ", " ++ item, column + 2 + item.length, false)
    else
      (text ++ ",\n" ++ pad indent ++ item,
        if spansLines then lineWidth else indent + item.length, false)
  (rendered.foldl step ("", indent, true)).1

/-- Writes a value starting at `column`, with continuation lines indented to
`indent`. A value that fits on the rest of the line stays on it; otherwise an
array packs its items and an object packs its members, in key order. -/
def renderAt : Nat → Nat → Nat → Json → String
  | 0, _, _, value => flat 0 value
  | depth + 1, indent, column, value =>
    let oneLine := flat (depth + 1) value
    if column + oneLine.length ≤ lineWidth then oneLine
    else
      match value with
      | .arr items =>
        let rendered := items.toList.map (renderAt depth (indent + 1) (indent + 1))
        "[" ++ packItems (indent + 1) rendered ++ "]"
      | .obj members =>
        let member := fun (key : String) (value : Json) =>
          let label := Json.renderString key ++ ": "
          label ++ renderAt depth (indent + 1) (indent + 1 + label.length) value
        let rendered := members.foldl (fun all key value => all ++ [member key value]) []
        "{" ++ packItems (indent + 1) rendered ++ "}"
      | _ => oneLine

/-- The layout of an answer and of a vector file's values. -/
def render (value : Json) : String :=
  renderAt renderDepth 0 0 value

end Layout

/-! ## Vector files -/

namespace Vectors

/-- One case of a vector file. -/
structure Case where
  name : String
  input : Json
  expected : Json

/-- Reads the cases of a vector file. When `requireExpected` is true, every case
object must carry an `"expected"` member. -/
def readCases (text : String) (requireExpected : Bool := true) : Except String (List Case) := do
  let cases ← Json.parse text >>= Json.getArr?
  cases.toList.mapM fun entry => do
    let name ← entry.getObjValAs? String "name"
    let input ← entry.getObjVal? "input"
    let expected ←
      if requireExpected then
        entry.getObjVal? "expected"
      else
        pure ((entry.getObjVal? "expected").toOption.getD .null)
    return { name, input, expected }

/-- Writes a case with its members in reading order. -/
def renderCase (case : Case) : String :=
  let member := fun (label : String) (value : Json) =>
    let head := Json.renderString label ++ ": "
    head ++ Layout.renderAt Layout.renderDepth 2 (2 + head.length) value
  "{" ++ member "name" (.str case.name) ++ ",\n  " ++ member "input" case.input ++ ",\n  " ++
    member "expected" case.expected ++ "}"

/-- Writes a vector file. -/
def renderCases (cases : List Case) : String :=
  "[" ++ ",\n ".intercalate (cases.map renderCase) ++ "]\n"

/-- Two answers are the same JSON value. -/
def sameAnswer (left right : Json) : Bool :=
  left.compress == right.compress

/-- The command a vector file belongs to, taken from its file name. -/
def fileCommand (path : System.FilePath) : Option String :=
  if path.extension == some "json" then path.fileStem else none

/-- The vector files of a directory, in name order. -/
def vectorFiles (directory : System.FilePath) : IO (List (String × System.FilePath)) := do
  let entries ← directory.readDir
  let named := entries.toList.filterMap fun entry =>
    (fileCommand entry.path).map fun command => (command, entry.path)
  return named.mergeSort fun left right => left.1 ≤ right.1

/-- Checks every case of every vector file. Prints one line per failure and a
count, and fails when a case differs, a file is empty or repeats a case name,
the command table repeats a command name, a file names no command, or a command
has no file. -/
def replay (commands : List Command) (directory : System.FilePath) : IO UInt32 := do
  let files ← vectorFiles directory
  let mut failures := 0
  let mut checked := 0

  let mut seenCommands : List String := []
  for (command, _) in commands do
    if seenCommands.contains command then
      IO.eprintln s!"{directory}: duplicate command named {command}"
      failures := failures + 1
    else
      seenCommands := command :: seenCommands

  for (command, path) in files do
    match commands.lookup command with
    | none =>
      IO.eprintln s!"{path}: no command named {command}"
      failures := failures + 1
    | some run =>
      match readCases (← IO.FS.readFile path) (requireExpected := true) with
      | .error message =>
        IO.eprintln s!"{path}: {message}"
        failures := failures + 1
      | .ok cases =>
        if cases.isEmpty then
          IO.eprintln s!"{path}: vector file has no cases"
          failures := failures + 1
        let mut seenCases : List String := []
        for case in cases do
          if seenCases.contains case.name then
            IO.eprintln s!"{command}/{case.name}: duplicate case name"
            failures := failures + 1
          else
            seenCases := case.name :: seenCases
          checked := checked + 1
          match run case.input with
          | .ok answer =>
            unless sameAnswer answer case.expected do
              IO.eprintln s!"{command}/{case.name}: answer differs"
              failures := failures + 1
          | .error message =>
            IO.eprintln s!"{command}/{case.name}: {message}"
            failures := failures + 1

  for (command, _) in commands do
    unless files.any (·.1 == command) do
      IO.eprintln s!"{directory}: no vector file for {command}"
      failures := failures + 1

  IO.println s!"replayed {checked} vectors in {files.length} files, {failures} failures"
  return if failures == 0 then 0 else 1

/-- Rewrites every vector file with the model's answers in the standard
layout. A case whose input the model rejects stops the run. -/
def record (commands : List Command) (directory : System.FilePath) : IO UInt32 := do
  for (command, path) in ← vectorFiles directory do
    let some run := commands.lookup command
      | IO.eprintln s!"{path}: no command named {command}"; return 2
    match readCases (← IO.FS.readFile path) (requireExpected := false) with
    | .error message => IO.eprintln s!"{path}: {message}"; return 2
    | .ok cases =>
      let mut recorded := []
      for case in cases do
        match run case.input with
        | .ok answer => recorded := recorded ++ [{ case with expected := answer }]
        | .error message => IO.eprintln s!"{command}/{case.name}: {message}"; return 2
      IO.FS.writeFile path (renderCases recorded)
  return 0

end Vectors

/-- Runs `hub-model` against a table. Exit status 2 reports a usage error or
malformed input; status 1 reports a vector that does not replay. -/
def runMain (program : String) (commands : List Command) (args : List String) : IO UInt32 := do
  let usage : IO UInt32 := do
    IO.eprintln s!"usage: {program} COMMAND INPUT\n       {program} replay DIRECTORY\n       \
      {program} record DIRECTORY\ncommands: {" ".intercalate (commands.map (·.1))}"
    return 2
  match args with
  | ["replay", directory] => Vectors.replay commands directory
  | ["record", directory] => Vectors.record commands directory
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
        IO.println (Layout.render output)
        return 0
  | _ => usage

end Reference
