import Reference.Coordination
import Reference.Json
import Reference.Run

/-!
# Reference commands: helpers shared by the control-plane commands

The control-plane commands (`Reference.Control`) each replay a list of steps
from the model's initial state through the model's own `trace` and print,
for every step, whether the model accepted it and the reason if not,
followed by a projection of the final state named after the tables and
columns the implementation stores. A refused step changes nothing and the
replay continues, so one vector can show a stale or superseded actor being
refused and the work carrying on.

Keys, actors, workers, resources, webhooks, and values are strings. Plan,
operation, event, and charge identities are numbers. Every clock reading is
the reading of the actor taking the step, given in the step as `now`; the
commands keep no clock.

State that the model keeps as a function is printed for the keys the input
names. Nothing in these modules decides anything: every verdict, reason, and
answer is computed by a definition in `Hub.Control`.

This module holds the JSON helpers the command modules share, and the byte
helpers of the commands that print canonical bytes: a string is its UTF-8
bytes, and bytes are printed in lowercase hexadecimal.
-/

open Lean

namespace Reference.Control

/-- A list-of-numbers field; absent means empty. -/
def nats (j : Json) (key : String) : List Nat :=
  fieldOr (List Nat) j key []

/-- A list of numbers as a JSON array. -/
def natsJson (values : List Nat) : Json :=
  listJson (fun (n : Nat) => (n : Json)) values

/-- The UTF-8 bytes of a string. -/
def bytesOf (s : String) : List Nat :=
  s.toUTF8.toList.map (·.toNat)

/-- One hexadecimal digit. -/
def hexDigit (n : Nat) : Char :=
  "0123456789abcdef".toList.getD n '0'

/-- Bytes in lowercase hexadecimal, two digits each. -/
def hex (bytes : List Nat) : String :=
  String.ofList (bytes.flatMap fun b => [hexDigit (b / 16 % 16), hexDigit (b % 16)])

/-- The value of one hexadecimal digit. -/
def unhexDigit (c : Char) : Option Nat :=
  if c.isDigit then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else none

/-- Bytes from hexadecimal digits, two per byte. -/
def unhexDigits : List Char → Option (List Nat)
  | [] => some []
  | high :: low :: rest => do
    let h ← unhexDigit high
    let l ← unhexDigit low
    let tail ← unhexDigits rest
    return (h * 16 + l) :: tail
  | [_] => none

/-- Bytes from a hexadecimal string. -/
def unhex (s : String) : Except String (List Nat) :=
  match unhexDigits s.toList with
  | some bytes => .ok bytes
  | none => .error s!"not hexadecimal bytes: {s}"

/-- Bytes as one number, different for different byte strings. The plan model
compares confirmation digests as numbers; the commands hand it this number,
so its comparison is a comparison of the canonical bytes and no hash is
computed. -/
def bytesNat (bytes : List Nat) : Nat :=
  bytes.foldl (fun acc b => acc * 256 + b) 1

end Reference.Control
