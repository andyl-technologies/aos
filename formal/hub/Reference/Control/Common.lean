import Hub.Job
import Reference.Json
import Reference.Run

/-!
# Reference commands: helpers shared by the control-plane commands
-/

open Lean

namespace Reference.Control

/-- A verdict as JSON. -/
def outcomeJson {ε : Type} (name : ε → String) : Except ε Unit → Json
  | .ok () => Json.mkObj [("accepted", Json.bool true)]
  | .error why => Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (name why))]

/-- A list of strings as a JSON array. -/
def stringsJson (values : List String) : Json :=
  listJson Json.str values

/-- A list-of-strings field; absent means empty. -/
def strings (j : Json) (key : String) : List String :=
  fieldOr (List String) j key []

/-- Job refusal name for webhook delivery jobs. -/
def jobRefusalName : Hub.Job.Refusal → String
  | .duplicateJob => "duplicateJob"
  | .unknownPrerequisite => "unknownPrerequisite"
  | .noSuchJob => "noSuchJob"
  | .notBlocked => "notBlocked"
  | .prerequisitePending => "prerequisitePending"
  | .prerequisiteDead => "prerequisiteDead"
  | .prerequisitesAlive => "prerequisitesAlive"
  | .notClaimable => "notClaimable"
  | .notDue => "notDue"
  | .stillClaimed => "stillClaimed"
  | .claimsExhausted => "claimsExhausted"
  | .superseded => "superseded"
  | .notClaimed => "notClaimed"
  | .reclaimable => "reclaimable"
  | .alreadyTerminal => "alreadyTerminal"
  | .notTerminal => "notTerminal"
  | .retained => "retained"
  | .stillReferenced => "stillReferenced"

/-- Job death reason name for webhook delivery jobs. -/
def jobDeathName : Hub.Job.Death → String
  | .exhausted => "exhausted"
  | .abandoned => "abandoned"
  | .upstream => "upstream"

/-- Parses webhook job timing overrides. -/
def parseJobTiming (j : Json) : Hub.Job.Timing :=
  let t := fieldOr Json j "timing" Json.null
  { lease := fieldOr Nat t "lease" Hub.Job.Timing.webhook.lease
    backoffBase := fieldOr Nat t "backoffBase" Hub.Job.Timing.webhook.backoffBase
    backoffCap := fieldOr Nat t "backoffCap" Hub.Job.Timing.webhook.backoffCap
    maxAttempts := fieldOr Nat t "maxAttempts" Hub.Job.Timing.webhook.maxAttempts
    maxClaims := fieldOr Nat t "maxClaims" Hub.Job.Timing.webhook.maxClaims
    retention := fieldOr Nat t "retention" Hub.Job.Timing.webhook.retention }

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
