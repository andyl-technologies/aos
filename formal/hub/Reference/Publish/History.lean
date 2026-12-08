import Hub.Publish.History
import Hub.Publish.ChannelHistory
import Reference.Json
import Reference.Run

/-!
# Reference commands: release history

`release-history` replays the stored release chain of
`Hub.Publish.History` and the forgetting channel of
`Hub.Publish.ChannelHistory`: the chain and channel steps of `release-chain`
and `channel`, plus the retention steps that delete ledger rows, timestamp
rows, and superseded attestations. A refused step changes nothing and the
replay continues.

Bundles, publications, releases, generations, and versions are natural
numbers.
-/

open Lean

namespace Reference.Publish.History

open Hub.Publish

/-- The last component of a constructor's printed name: the reason as the
model names it. -/
def shortName (full : String) : String :=
  (full.splitOn ".").getLast?.getD full

/-- A step's outcome with the reason shortened to the constructor's name. -/
def verdictJson {ε : Type} [Repr ε] : Except ε Unit → Json
  | .ok () => Json.mkObj [("accepted", Json.bool true)]
  | .error why =>
    Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (shortName (reprStr why)))]

/-- A list of numbers as JSON. -/
def natsJson (values : List Nat) : Json := listJson (fun (n : Nat) => (n : Json)) values

/-- A list of numbers under a key of an object; empty when absent. -/
def nats (j : Json) (key : String) : List Nat :=
  (items j key).filterMap fun x => (fromJson? x : Except String Nat).toOption

/-! ## `release-history`

```text
input:  {"pins": {"ledger": [N, ...], "timestamps": [N, ...]},
         "steps": [STEP, ...], "channel": [CSTEP, ...]}
STEP:   {"op": "admit", "bundle": N, "publication": N}
      | {"op": "stage" | "qualify" | "promote", "bundle": N}
      | {"op": "advance", "prior": N, "bundle": N}
      | {"op": "timestamp", "version": N, "publication": N}
      | {"op": "commitPublication" | "failPublication", "publication": N}
      | {"op": "pruneLedger", "generation": N}
      | {"op": "pruneTimestamp", "version": N}
CSTEP:  {"op": "attest", "release": N}
      | {"op": "advance", "source": "projection" | "ledger", "expected": N, "target": N}
      | {"op": "deactivate", "expected": N}
      | {"op": "forget", "release": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "ledger_generation": N, "timestamp_version": N,
         "release_bundles": [{"bundle": N, "stage": S}, ...],
         "release_channel_advances":
           [{"prior_generation": N, "new_generation": N, "bundle": N}, ...],
         "release_timestamp_publications": [{"timestamp_version": N, "publication": N}, ...],
         "publications": [{"publication": N, "state": S}, ...],
         "channel": {
           "steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
           "channels": {"frontier": N | null, "floor": N, "resource_version": N},
           "attested": [N, ...]}}
```

`steps` replays the stored chain from a registry with no release; every
publication starts `preparing`. `pins` names the ledger generations and
timestamp versions that may not be pruned; both default to none.
`ledger_generation` and `timestamp_version` are the counters; the ledger and
timestamp rows printed are the rows still retained, oldest first. Reasons are
the constructors of `Hub.Publish.History.Refusal`.

`channel` replays the forgetting channel from a channel that was never
advanced, independently of `steps`. `attested` lists the retained
attestations, oldest first. Reasons are the constructors of
`Hub.Publish.ChannelHistory.Refusal`. -/

/-- One chain or retention step of the input. -/
def parseStep (j : Json) : Except String History.Event := do
  let op ← field String j "op"
  match op with
  | "admit" => return .chain (.admit (nat j "bundle") (nat j "publication"))
  | "stage" => return .chain (.stage (nat j "bundle"))
  | "qualify" => return .chain (.qualify (nat j "bundle"))
  | "promote" => return .chain (.promote (nat j "bundle"))
  | "advance" => return .chain (.advance (nat j "prior") (nat j "bundle"))
  | "timestamp" => return .chain (.timestamp (nat j "version") (nat j "publication"))
  | "commitPublication" => return .chain (.commitPublication (nat j "publication"))
  | "failPublication" => return .chain (.failPublication (nat j "publication"))
  | "pruneLedger" => return .pruneLedger (nat j "generation")
  | "pruneTimestamp" => return .pruneTimestamp (nat j "version")
  | other => throw s!"unknown release-history step: {other}"

/-- One channel or retention step of the input. -/
def parseChannelStep (j : Json) : Except String ChannelHistory.Event := do
  let op ← field String j "op"
  match op with
  | "attest" => return .channel (.attest (nat j "release"))
  | "advance" =>
    let source ← match fieldOr String j "source" "projection" with
      | "projection" => pure Channel.Source.projection
      | "ledger" => pure Channel.Source.ledger
      | other => throw s!"unknown channel source: {other}"
    return .channel (.advance source (nat j "expected") (nat j "target"))
  | "deactivate" => return .channel (.deactivate (nat j "expected"))
  | "forget" => return .forget (nat j "release")
  | other => throw s!"unknown release-history channel step: {other}"

/-- The bundle a step names, if it names one. -/
def bundleOf : History.Event → Option Nat
  | .chain (.admit b _) | .chain (.stage b) | .chain (.qualify b) | .chain (.promote b)
  | .chain (.advance _ b) => some b
  | _ => none

/-- The publication a step names, if it names one. -/
def publicationOf : History.Event → Option Nat
  | .chain (.admit _ p) | .chain (.timestamp _ p) | .chain (.commitPublication p)
  | .chain (.failPublication p) => some p
  | _ => none

/-- The name of a bundle stage. -/
def stageName : Release.Stage → String
  | .admitted => "admitted"
  | .staged => "staged"
  | .qualified => "qualified"
  | .promoted => "promoted"

/-- The name of a publication state. -/
def pubName : Release.PubState → String
  | .preparing => "preparing"
  | .committed => "committed"
  | .failed => "failed"

/-- Replays the stored release chain and the forgetting channel. -/
def run (j : Json) : Except String Json := do
  let pinsJson := (j.getObjVal? "pins").toOption.getD Json.null
  let pins : History.Pins := ⟨nats pinsJson "ledger", nats pinsJson "timestamps"⟩
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := History.trace pins History.Stored.initial events
  let bundles := (events.filterMap bundleOf).eraseDups.filterMap fun b =>
    (final.stage b).map fun stage => Json.mkObj [("bundle", b), ("stage", stageName stage)]
  let publications := (events.filterMap publicationOf).eraseDups.map fun (p : Nat) =>
    Json.mkObj [("publication", p), ("state", pubName (final.publication p))]
  let channelEvents ← (items j "channel").mapM parseChannelStep
  let (channelOutcomes, channel) := ChannelHistory.trace Channel.State.initial channelEvents
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("ledger_generation", final.generation),
     ("timestamp_version", final.version),
     ("release_bundles", Json.arr bundles.toArray),
     ("release_channel_advances", listJson (fun (a : Release.Advance) => Json.mkObj
       [("prior_generation", a.prior), ("new_generation", a.next), ("bundle", a.bundle)])
       final.ledger.reverse),
     ("release_timestamp_publications", listJson (fun (t : Release.Timestamp) => Json.mkObj
       [("timestamp_version", t.version), ("publication", t.publication)])
       final.timestamps.reverse),
     ("publications", Json.arr publications.toArray),
     ("channel", Json.mkObj
       [("steps", listJson verdictJson channelOutcomes),
        ("channels", Json.mkObj
          [("frontier", optJson (fun (n : Nat) => (n : Json)) channel.frontier),
           ("floor", channel.floor), ("resource_version", channel.version)]),
        ("attested", natsJson channel.attested.reverse)])]

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command := [("release-history", run)]

end Reference.Publish.History
