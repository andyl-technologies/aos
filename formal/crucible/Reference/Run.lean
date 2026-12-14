import Reference.Json
import Reference.Protocol

/-!
# Running the `crucible-model` command table

`crucible-model` operates in five modes:

```text
crucible-model COMMAND INPUT                               print the model's answer for one JSON input
crucible-model replay DIRECTORY                            check every vector file in a directory
crucible-model record DIRECTORY                            rewrite every vector file with the model's answers
crucible-model check-trace [--framing MODE] MODEL          verify a trace stream on stdin
crucible-model serve [--framing MODE] MODEL                run the crucible.formal-oracle.v1 oracle on stdin/stdout
```

Vector files follow the single-process layout used across AOS formal models:
one file per command (`COMMAND.json`) containing an array of
`{"name", "input", "expected"}` cases. All list accumulations use `Array.push`
for O(n) scaling on large vector suites.
-/

open Lean

namespace Reference

/-- A named vector command: JSON in, JSON out, or a message for malformed input. -/
abbrev Command := String × (Json → Except String Json)

/-! ## Layout -/

namespace Layout

/-- Target line width when laying out JSON values. -/
def lineWidth : Nat := 100

/-- Nesting depth beyond which values are printed flat. -/
def renderDepth : Nat := 64

/-- Renders a JSON value on one line, with object members in key order. -/
def flat : Nat → Json → String
  | depth + 1, .arr items =>
    "[" ++ ", ".intercalate (items.toList.map (flat depth)) ++ "]"
  | depth + 1, .obj members =>
    let pairs := members.foldl
      (fun (acc : Array String) (key : String) (value : Json) =>
        acc.push (Json.renderString key ++ ": " ++ flat depth value))
      #[]
    "{" ++ ", ".intercalate pairs.toList ++ "}"
  | _, value => value.compress

/-- Spaces to the given column. -/
def pad (column : Nat) : String :=
  String.ofList (List.replicate column ' ')

/-- Packs rendered items onto lines within `lineWidth`. -/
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

/-- Renders a JSON value at `column`, indenting continuation lines to `indent`. -/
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
        let rendered := members.foldl
          (fun (acc : Array String) (key : String) (value : Json) =>
            let label := Json.renderString key ++ ": "
            acc.push (label ++ renderAt depth (indent + 1) (indent + 1 + label.length) value))
          #[]
        "{" ++ packItems (indent + 1) rendered.toList ++ "}"
      | _ => oneLine

/-- Renders a JSON value in canonical human-readable layout. -/
def render (value : Json) : String :=
  renderAt renderDepth 0 0 value

end Layout

/-! ## Vector files -/

namespace Vectors

/-- One case inside a vector file. -/
structure Case where
  name : String
  input : Json
  expected : Json

/-- Parses a vector file into its list of cases. -/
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

/-- Renders one case with members in reading order. -/
def renderCase (case : Case) : String :=
  let member := fun (label : String) (value : Json) =>
    let head := Json.renderString label ++ ": "
    head ++ Layout.renderAt Layout.renderDepth 2 (2 + head.length) value
  "{" ++ member "name" (.str case.name) ++ ",\n  " ++ member "input" case.input ++ ",\n  " ++
    member "expected" case.expected ++ "}"

/-- Renders an entire vector file. -/
def renderCases (cases : List Case) : String :=
  "[" ++ ",\n ".intercalate (cases.map renderCase) ++ "]\n"

/-- Structural JSON equality independent of whitespace and member layout. -/
def sameAnswer (left right : Json) : Bool :=
  left.compress == right.compress

/-- Derives the command name from a `.json` vector file path. -/
def fileCommand (path : System.FilePath) : Option String :=
  if path.extension == some "json" then path.fileStem else none

/-- Lists every vector file in `directory`, sorted by command name. -/
def vectorFiles (directory : System.FilePath) : IO (List (String × System.FilePath)) := do
  let entries ← directory.readDir
  let named := entries.toList.filterMap fun entry =>
    (fileCommand entry.path).map fun command => (command, entry.path)
  return named.mergeSort fun left right => left.1 ≤ right.1

/-- Checks every case of every vector file in `directory`. -/
def replay (commands : List Command) (directory : System.FilePath) : IO UInt32 := do
  let files ← vectorFiles directory
  let mut failures := 0
  let mut checked := 0

  let mut seenCommands : Array String := #[]
  for (command, _) in commands do
    if seenCommands.contains command then
      IO.eprintln s!"{directory}: duplicate command named {command}"
      failures := failures + 1
    else
      seenCommands := seenCommands.push command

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
        let mut seenCases : Array String := #[]
        for case in cases do
          if seenCases.contains case.name then
            IO.eprintln s!"{command}/{case.name}: duplicate case name"
            failures := failures + 1
          else
            seenCases := seenCases.push case.name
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

/-- Rewrites every vector file with the model's computed answers. -/
def record (commands : List Command) (directory : System.FilePath) : IO UInt32 := do
  for (command, path) in ← vectorFiles directory do
    let some run := commands.lookup command
      | IO.eprintln s!"{path}: no command named {command}"; return 2
    match readCases (← IO.FS.readFile path) (requireExpected := false) with
    | .error message => IO.eprintln s!"{path}: {message}"; return 2
    | .ok cases =>
      let mut recorded : Array Case := #[]
      for case in cases do
        match run case.input with
        | .ok answer => recorded := recorded.push { case with expected := answer }
        | .error message => IO.eprintln s!"{command}/{case.name}: {message}"; return 2
      IO.FS.writeFile path (renderCases recorded.toList)
  return 0

end Vectors

private def findOracle (oracles : List Protocol.OracleModel) (name : String) :
    Option Protocol.OracleModel :=
  oracles.find? (·.name == name)

/-- Top-level CLI dispatcher for `crucible-model`. -/
def runMain (program : String) (commands : List Command)
    (oracles : List Protocol.OracleModel) (args : List String) : IO UInt32 := do
  let usage : IO UInt32 := do
    let cmdNames := " ".intercalate (commands.map (·.1))
    let oracleNames := " ".intercalate (oracles.map (·.name))
    IO.eprintln
      s!"usage: {program} COMMAND INPUT\n       {program} replay DIRECTORY\n       \
        {program} record DIRECTORY\n       \
        {program} diff-run [--verify-every-quantum | --verify-checkpoints | --bisect] <TAPE_FILE | ->\n       \
        {program} diff-campaign <MANIFEST_OR_DIR | ->\n       \
        {program} check-trace [--framing ndjson|length-prefixed] MODEL\n       \
        {program} serve [--framing ndjson|length-prefixed] MODEL\n\
        commands: {cmdNames}\noracle models: {oracleNames}"
    return 2
  match args with
  | ["--help"] | ["-h"] | ["help"] =>
    let cmdNames := " ".intercalate (commands.map (·.1))
    let oracleNames := " ".intercalate (oracles.map (·.name))
    IO.println
      s!"usage: {program} COMMAND INPUT\n       {program} replay DIRECTORY\n       \
        {program} record DIRECTORY\n       \
        {program} diff-run [--verify-every-quantum | --verify-checkpoints | --bisect] <TAPE_FILE | ->\n       \
        {program} diff-campaign <MANIFEST_OR_DIR | ->\n       \
        {program} check-trace [--framing ndjson|length-prefixed] MODEL\n       \
        {program} serve [--framing ndjson|length-prefixed] MODEL\n\
        commands: {cmdNames}\noracle models: {oracleNames}"
    return 0
  | ["replay", directory] => Vectors.replay commands directory
  | ["record", directory] => Vectors.record commands directory
  | ["serve", modelName] =>
    match findOracle oracles modelName with
    | some m => Protocol.serve m .ndjson
    | none => usage
  | ["serve", "--framing", framingName, modelName] =>
    match Protocol.Framing.parse? framingName, findOracle oracles modelName with
    | some f, some m => Protocol.serve m f
    | _, _ => usage
  | ["check-trace", modelName] =>
    match findOracle oracles modelName with
    | some m => Protocol.checkTrace m .ndjson
    | none => usage
  | ["check-trace", "--framing", framingName, modelName] =>
    match Protocol.Framing.parse? framingName, findOracle oracles modelName with
    | some f, some m => Protocol.checkTrace m f
    | _, _ => usage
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
