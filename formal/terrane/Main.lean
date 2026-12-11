import Reference.Encoding
import Reference.Content
import Reference.Tree
import Reference.History
import Reference.Storage
import Reference.Security
import Reference.Host
import Reference.Surface
import Reference.Formats
import Reference.Wire
import Reference.Cli
import Reference.Protocols
import Reference.Packs
import Reference.Caches
import Reference.Index
import Reference.Catalog

/-!
# `terrane-model`

The executable reference model. `terrane-model COMMAND INPUT` reads one JSON
input and prints the model's answer, computed by the same definitions the
theorems are about. An implementation of each program must reproduce the
checked-in vectors of the commands that cover it. `Terrane.lean` lists the
commands by program; each `Reference` module documents its commands' inputs
and outputs. The `Reference` library only translates JSON; it decides nothing
itself.
-/

open Lean

def commands : List (String × (Json → Except String Json)) :=
  Reference.Encoding.commands ++ Reference.Content.commands ++ Reference.Tree.commands ++ Reference.History.commands ++
  Reference.Storage.commands ++ Reference.Security.commands ++ Reference.Host.commands ++
  Reference.Surface.commands ++ Reference.Formats.commands ++ Reference.Wire.commands ++
  Reference.Cli.commands ++ Reference.Protocols.commands ++ Reference.Packs.commands ++
  Reference.Caches.commands ++ Reference.Index.commands ++ Reference.Catalog.commands

def usage : IO UInt32 := do
  IO.eprintln s!"usage: terrane-model COMMAND INPUT\ncommands: {" ".intercalate (commands.map (·.1))}"
  return 2

def main (args : List String) : IO UInt32 := do
  match args with
  | [name, path] =>
    match commands.lookup name with
    | none => usage
    | some run =>
      let text ← IO.FS.readFile path
      match Json.parse text >>= run with
      | .error message =>
        IO.eprintln s!"terrane-model: {path}: {message}"
        return 2
      | .ok output =>
        IO.println output.pretty
        return 0
  | _ => usage
