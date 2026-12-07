import Hub.Publish.Authority
import Hub.Publish.Manifest
import Hub.Publish.Counterexample
import Hub.Publish.Index
import Hub.Publish.Snapshot
import Hub.Publish.Channel
import Hub.Publish.Release
import Hub.Publish.Staged
import Hub.Publish.Mirror
import Reference.Json
import Reference.Run

/-!
# Reference commands: publication

`write-authority`, `publication-manifest`, `publication`, `index`, `channel`,
`release-chain`, `staged-release`, and `mirror-import`. Each command replays
a list of steps from an initial
state through the model's own `trace` and prints, for every step, whether the
model accepted it and the reason if not, then a projection of the final state
named after the Hub's tables and columns. A refused step changes nothing and
the replay continues, so one vector can show a stale caller being refused and
the work carrying on.

Placements, publications, objects, bundles, releases, tokens, and generations
are natural numbers. Every clock reading is the reading of the actor taking
the step, given in the step as `now`; the commands keep no clock of their
own. A crash is not a step: a caller that crashes simply takes no further
step, and whoever continues sends the next one.
-/

open Lean

namespace Reference.Publish

/-- The last component of a constructor's printed name: the reason as the
model names it. -/
def shortName (full : String) : String :=
  (full.splitOn ".").getLast?.getD full

/-- A step's outcome with the reason shortened to the constructor's name. -/
def verdictJson {ε : Type} [Repr ε] : Except ε Unit → Json
  | .ok () => Json.mkObj [("accepted", Json.bool true)]
  | .error why =>
    Json.mkObj [("accepted", Json.bool false), ("reason", Json.str (shortName (reprStr why)))]

/-- An optional number as JSON. -/
def optNat : Option Nat → Json := optJson fun (n : Nat) => (n : Json)

/-- A list of numbers as JSON. -/
def natsJson (values : List Nat) : Json := listJson (fun (n : Nat) => (n : Json)) values

/-! ## `write-authority`

```text
input:  {"placements": [N, ...], "writer": WRITER, "steps": [STEP, ...]}
WRITER: {"placement": N, "spec": N, "binding": N}
STEP:   {"op": "request", "generation": N, "candidate": WRITER}
      | {"op": "fence", "placement": N, "generation": N}
      | {"op": "recordFence" | "confirm" | "fail" | "retry" | "cancel" | "remove",
         "generation": N}
      | {"op": "openTicket", "placement": N}
      | {"op": "closeTicket"}
      | {"op": "land", "placement": N, "generation": N}
      | {"op": "degrade" | "repair" | "respec", "placement": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "surface_write_authorities": {
           "desired": WRITER, "desired_generation": N,
           "observed": WRITER | null, "observed_generation": N,
           "reconciliation_state": "pending" | "ready" | "failed",
           "fenced_generation": N, "writes_in_flight": N, "removed": B},
         "effective_writer": N | null,
         "placements": [{"placement": N, "floor": N, "healthy": B, "spec": N}, ...],
         "landed": [{"placement": N, "generation": N}, ...]}
```

The replay starts from `Hub.Publish.Authority.State.initial`: the writer is
requested at generation 1 and nothing is observed. `effective_writer` is the
derived write eligibility. `landed` lists every write a store accepted,
oldest first. Reasons are the constructors of
`Hub.Publish.Authority.Refusal`. -/

namespace Authority

open Hub.Publish.Authority

/-- A writer tuple of the input. -/
def parseWriter (j : Json) : Writer :=
  { placement := nat j "placement", spec := nat j "spec", binding := nat j "binding" }

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "request" =>
    return .request (nat j "generation") (parseWriter (fieldOr Json j "candidate" Json.null))
  | "fence" => return .fence (nat j "placement") (nat j "generation")
  | "recordFence" => return .recordFence (nat j "generation")
  | "confirm" => return .confirm (nat j "generation")
  | "fail" => return .fail (nat j "generation")
  | "retry" => return .retry (nat j "generation")
  | "cancel" => return .cancel (nat j "generation")
  | "remove" => return .remove (nat j "generation")
  | "openTicket" => return .openTicket (nat j "placement")
  | "closeTicket" => return .closeTicket
  | "land" => return .land (nat j "placement") (nat j "generation")
  | "degrade" => return .degrade (nat j "placement")
  | "repair" => return .repair (nat j "placement")
  | "respec" => return .respec (nat j "placement")
  | other => throw s!"unknown write-authority step: {other}"

/-- A writer tuple as JSON. -/
def writerJson (w : Writer) : Json :=
  Json.mkObj [("placement", w.placement), ("spec", w.spec), ("binding", w.binding)]

/-- The name of a reconciliation state. -/
def reconName : Recon → String
  | .pending => "pending"
  | .ready => "ready"
  | .failed => "failed"

/-- Replays write-authority steps. -/
def run (j : Json) : Except String Json := do
  let placements := fieldOr (List Nat) j "placements" []
  let events ← (items j "steps").mapM parseStep
  let start := State.initial placements (parseWriter (fieldOr Json j "writer" Json.null))
  let (outcomes, final) := trace start events
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("surface_write_authorities", Json.mkObj
       [("desired", writerJson final.desired),
        ("desired_generation", final.desiredGen),
        ("observed", optJson writerJson final.observed),
        ("observed_generation", final.observedGen),
        ("reconciliation_state", reconName final.recon),
        ("fenced_generation", final.fencedGen),
        ("writes_in_flight", final.inflight),
        ("removed", Json.bool final.removed)]),
     ("effective_writer", optNat (effective final)),
     ("placements", listJson (fun (p : Nat) => Json.mkObj
       [("placement", p), ("floor", final.floor p), ("healthy", Json.bool (final.healthy p)),
        ("spec", final.spec p)]) final.placements),
     ("landed", listJson (fun (t : Ticket) => Json.mkObj
       [("placement", t.placement), ("generation", t.generation)]) final.landed.reverse)]

end Authority

/-! ## `publication-manifest`

```text
input:  {"timing": {"ttl": N}, "steps": [STEP, ...]}
STEP:   {"op": "begin", "now": N, "manifest": [N, ...]}
      | {"op": "append", "token": N, "index": N, "digest": N, "now": N}
      | {"op": "seal", "token": N, "required": [N, ...]}
      | {"op": "drop"}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "registry_publication_manifest_sessions":
           {"manifest": [N, ...], "state": "accepting" | "sealed", "lease_token": N,
            "lease_expires_at": N, "next_chunk_index": N, "chunks": [N, ...],
            "required_placements": [N, ...]} | null,
         "epochs_issued": N}
```

The session is that of one publication generation; `manifest` is the list of
chunk digests the manifest digest commits to. `timing` defaults to the
fifteen-minute lease. The token a caller must present is the `lease_token`
printed after its `begin`. Reasons are the constructors of
`Hub.Publish.Manifest.Refusal`. -/

namespace Manifest

open Hub.Publish.Manifest

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "begin" => return .begin (nat j "now") (fieldOr (List Nat) j "manifest" [])
  | "append" => return .append (nat j "token") (nat j "index") (nat j "digest") (nat j "now")
  | "seal" => return .seal (nat j "token") (fieldOr (List Nat) j "required" [])
  | "drop" => return .drop
  | other => throw s!"unknown publication-manifest step: {other}"

/-- A session row as JSON. -/
def sessionJson (x : Session) : Json :=
  Json.mkObj
    [("manifest", natsJson x.manifest),
     ("state", match x.phase with | .accepting => "accepting" | .sealed => "sealed"),
     ("lease_token", x.epoch),
     ("lease_expires_at", x.expires),
     ("next_chunk_index", x.receipts.length),
     ("chunks", natsJson x.receipts),
     ("required_placements", natsJson x.required)]

/-- Replays manifest session steps. -/
def run (j : Json) : Except String Json := do
  let t := fieldOr Json j "timing" Json.null
  let tm : Timing := { ttl := fieldOr Nat t "ttl" Timing.standard.ttl }
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace tm State.initial events
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("registry_publication_manifest_sessions", optJson sessionJson final.session),
     ("epochs_issued", final.epochs)]

end Manifest

/-! ## `publication`

```text
input:  {"placements": [N, ...], "timing": {"prepareTtl": N, "pointerTtl": N},
         "steps": [STEP, ...]}
STEP:   {"op": "create", "id": N, "parent": N | null, "required": [N, ...], "now": N}
      | {"op": "declare", "id": N, "object": N}
      | {"op": "present", "id": N, "placement": N, "object": N}
      | {"op": "openPointers", "id": N, "now": N}
      | {"op": "renew", "id": N, "token": N, "now": N}
      | {"op": "beginAdvance" | "dispatch" | "finalize", "id": N, "token": N, "placement": N}
      | {"op": "land" | "lose" | "settle", "placement": N}
      | {"op": "commit" | "abort", "id": N, "token": N}
      | {"op": "expire", "id": N, "now": N}
      | {"op": "restoreDispatch" | "restoreFinish", "id": N, "placement": N}
      | {"op": "release" | "retire", "id": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "registry_publication_state": {
           "current_publication_id": N | null, "pointer_publication_id": N | null,
           "pointer_epoch": N, "pointer_expires_at": N},
         "registry_publications": [
           {"publication_id": N, "state": S, "parent_publication_id": N | null,
            "objects": [N, ...], "required_placements": [N, ...],
            "present": [{"placement": N, "object": N}, ...], "deadline": N}, ...],
         "registry_placement_publication_watermarks": [
           {"placement_id": N, "mutable_publication_id": N | null,
            "pending_publication_id": N | null, "restore_publication_id": N | null,
            "store_pointer": N | null,
            "effect": {"value": N | null, "status": "flying" | "landed" | "lost"} | null,
            "servable": B}, ...]}
```

The replay starts from a registry with no publication. `timing` defaults to
`Hub.Publish.Publication.Timing.standard`. The token a publisher must present
is the `pointer_epoch` printed after its `openPointers`. A crash is the
absence of further steps by the crashed caller; `expire`, `restoreDispatch`,
`restoreFinish`, `release`, and `retire` are the recovery job's steps.
`registry_publications` lists every publication a step named, in order of
first mention. `store_pointer` is the publication whose pointers are
physically in the placement's store; `servable` says whether a Hub reader is
served mutable paths from the placement. Reasons are the constructors of
`Hub.Publish.Publication.Refusal`. -/

namespace Publication

open Hub.Publish.Publication

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  let id := nat j "id"
  let token := nat j "token"
  let p := nat j "placement"
  match op with
  | "create" =>
    return .create id (fieldOpt Nat j "parent") (fieldOr (List Nat) j "required" []) (nat j "now")
  | "declare" => return .declare id (nat j "object")
  | "present" => return .present id p (nat j "object")
  | "openPointers" => return .openPointers id (nat j "now")
  | "renew" => return .renew id token (nat j "now")
  | "beginAdvance" => return .beginAdvance id token p
  | "dispatch" => return .dispatch id token p
  | "land" => return .land p
  | "lose" => return .lose p
  | "settle" => return .settle p
  | "finalize" => return .finalize id token p
  | "commit" => return .commit id token
  | "abort" => return .abort id token
  | "expire" => return .expire id (nat j "now")
  | "restoreDispatch" => return .restoreDispatch id p
  | "restoreFinish" => return .restoreFinish id p
  | "release" => return .release id
  | "retire" => return .retire id
  | other => throw s!"unknown publication step: {other}"

/-- The publication a step names, if it names one. -/
def idOf : Event → Option Nat
  | .create id _ _ _ | .declare id _ | .present id _ _ | .openPointers id _ | .renew id _ _
  | .beginAdvance id _ _ | .dispatch id _ _ | .finalize id _ _ | .commit id _ | .abort id _
  | .expire id _ | .restoreDispatch id _ | .restoreFinish id _ | .release id | .retire id =>
    some id
  | .land _ | .lose _ | .settle _ => none

/-- The name of a publication state. -/
def phaseName : Phase → String
  | .preparing => "preparing"
  | .writingPointers => "writing_pointers"
  | .ready => "ready"
  | .failed => "failed"
  | .retired => "retired"

/-- A pointer write in transit as JSON. -/
def opJson (o : Op) : Json :=
  Json.mkObj
    [("value", optNat o.value),
     ("status", match o.status with | .flying => "flying" | .landed => "landed" | .lost => "lost")]

/-- Replays publication steps. -/
def run (j : Json) : Except String Json := do
  let placements := fieldOr (List Nat) j "placements" []
  let t := fieldOr Json j "timing" Json.null
  let tm : Timing :=
    { prepareTtl := fieldOr Nat t "prepareTtl" Timing.standard.prepareTtl
      pointerTtl := fieldOr Nat t "pointerTtl" Timing.standard.pointerTtl }
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace tm (State.initial placements) events
  let ids := (events.filterMap idOf).eraseDups
  let publications := ids.filterMap fun id =>
    (final.phase id).map fun phase =>
      let pub := final.pubs id
      Json.mkObj
        [("publication_id", id),
         ("state", phaseName phase),
         ("parent_publication_id", optNat pub.parent),
         ("objects", natsJson pub.objects.reverse),
         ("required_placements", natsJson pub.required),
         ("present", listJson (fun (po : Nat × Nat) =>
           Json.mkObj [("placement", po.1), ("object", po.2)]) pub.present.reverse),
         ("deadline", pub.deadline)]
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("registry_publication_state", Json.mkObj
       [("current_publication_id", optNat final.head),
        ("pointer_publication_id", optNat final.slot),
        ("pointer_epoch", final.epoch),
        ("pointer_expires_at", final.slotExpires)]),
     ("registry_publications", Json.arr publications.toArray),
     ("registry_placement_publication_watermarks", listJson (fun (p : Nat) => Json.mkObj
       [("placement_id", p),
        ("mutable_publication_id", optNat (final.wm p).mutable),
        ("pending_publication_id", optNat (final.wm p).pending),
        ("restore_publication_id", optNat (final.wm p).restore),
        ("store_pointer", optNat (final.pointer p)),
        ("effect", optJson opJson (final.op p)),
        ("servable", Json.bool (decide (servable final p)))]) placements)]

end Publication

/-! ## `index`

```text
input:  {"steps": [STEP, ...], "snapshots": [SNAP, ...]}
STEP:   {"op": "install", "base": N, "candidate": CANDIDATE}
      | {"op": "markFailed", "base": N}
      | {"op": "markStale"} | {"op": "publicationBegins"}
      | {"op": "publicationEnds", "committed": B}
CANDIDATE: {"source": N, "content": N, "roster": N, "rosterChained": B, "tagsVerified": B}
SNAP:   {"op": "begin", "id": N, "release": N}
      | {"op": "complete" | "fail" | "prune", "id": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "registry_index": {"generation": N, "content_digest": N | null,
           "indexed_publication": N, "roster_floor": N, "state": S,
           "current_publication": N, "publication_in_progress": B},
         "snapshot_steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "release_artifact_snapshots": [{"snapshot_id": N, "release_id": N, "state": S}, ...],
         "release_artifact_snapshot_heads": [{"release_id": N, "snapshot_id": N | null}, ...]}
```

`steps` replays the index row of `Hub.Publish.Index` from a registry that was
never indexed; `base` is the generation the builder read. `snapshots` replays
the release artifact snapshots of `Hub.Publish.Snapshot` independently. The
two outputs list every snapshot and every release a snapshot step named.
Reasons are the constructors of `Hub.Publish.Index.Refusal` and
`Hub.Publish.Snapshot.Refusal`. -/

namespace Index

open Hub.Publish

/-- One index step of the input. -/
def parseStep (j : Json) : Except String Index.Event := do
  let op ← field String j "op"
  match op with
  | "install" =>
    let c := fieldOr Json j "candidate" Json.null
    return .install (nat j "base")
      { source := nat c "source", content := nat c "content", roster := nat c "roster",
        rosterChained := flag c "rosterChained", tagsVerified := flag c "tagsVerified" }
  | "markFailed" => return .markFailed (nat j "base")
  | "markStale" => return .markStale
  | "publicationBegins" => return .publicationBegins
  | "publicationEnds" => return .publicationEnds (flag j "committed")
  | other => throw s!"unknown index step: {other}"

/-- One snapshot step of the input. -/
def parseSnapshot (j : Json) : Except String Snapshot.Event := do
  let op ← field String j "op"
  match op with
  | "begin" => return .begin (nat j "id") (nat j "release")
  | "complete" => return .complete (nat j "id")
  | "fail" => return .fail (nat j "id")
  | "prune" => return .prune (nat j "id")
  | other => throw s!"unknown snapshot step: {other}"

/-- The snapshot a snapshot step names. -/
def snapshotOf : Snapshot.Event → Nat
  | .begin id _ | .complete id | .fail id | .prune id => id

/-- The name of an index state. -/
def statusName : Index.Status → String
  | .empty => "empty"
  | .fresh => "fresh"
  | .pending => "pending"
  | .stale => "stale"
  | .failed => "failed"

/-- The name of a snapshot state. -/
def snapshotName : Snapshot.Phase → String
  | .building => "building"
  | .complete => "complete"
  | .failed => "failed"

/-- Replays index steps and snapshot steps. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := Index.trace Index.State.initial events
  let snapEvents ← (items j "snapshots").mapM parseSnapshot
  let (snapOutcomes, snaps) := Snapshot.trace Snapshot.State.initial snapEvents
  let ids := (snapEvents.map snapshotOf).eraseDups
  let releases := (snapEvents.filterMap fun
    | .begin _ release => some release
    | _ => none).eraseDups
  let rows := ids.filterMap fun id =>
    (snaps.phase id).map fun phase =>
      Json.mkObj [("snapshot_id", id), ("release_id", snaps.releaseOf id),
        ("state", snapshotName phase)]
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("registry_index", Json.mkObj
       [("generation", final.generation),
        ("content_digest", optNat final.content),
        ("indexed_publication", final.source),
        ("roster_floor", final.rosterFloor),
        ("state", statusName final.status),
        ("current_publication", final.head),
        ("publication_in_progress", Json.bool final.busy)]),
     ("snapshot_steps", listJson verdictJson snapOutcomes),
     ("release_artifact_snapshots", Json.arr rows.toArray),
     ("release_artifact_snapshot_heads", listJson (fun (r : Nat) => Json.mkObj
       [("release_id", r), ("snapshot_id", optNat (snaps.pointer r))]) releases)]

end Index

/-! ## `channel`

```text
input:  {"steps": [STEP, ...]}
STEP:   {"op": "attest", "release": N}
      | {"op": "advance", "source": "projection" | "ledger", "expected": N, "target": N}
      | {"op": "deactivate", "expected": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "channels": {"frontier": N | null, "floor": N, "resource_version": N},
         "attested": [N, ...]}
```

One channel of `Hub.Publish.Channel`, from a channel that was never advanced.
Releases are numbers in SemVer precedence order. `expected` is the
`resource_version` the producer read. `attested` lists the releases the
verified index attests, oldest first. Reasons are the constructors of
`Hub.Publish.Channel.Refusal`. -/

namespace Channel

open Hub.Publish.Channel

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "attest" => return .attest (nat j "release")
  | "advance" =>
    let source ← match fieldOr String j "source" "projection" with
      | "projection" => pure Source.projection
      | "ledger" => pure Source.ledger
      | other => throw s!"unknown channel source: {other}"
    return .advance source (nat j "expected") (nat j "target")
  | "deactivate" => return .deactivate (nat j "expected")
  | other => throw s!"unknown channel step: {other}"

/-- Replays channel steps. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace State.initial events
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("channels", Json.mkObj
       [("frontier", optNat final.frontier), ("floor", final.floor),
        ("resource_version", final.version)]),
     ("attested", natsJson final.attested.reverse)]

end Channel

/-! ## `release-chain`

```text
input:  {"steps": [STEP, ...]}
STEP:   {"op": "admit", "bundle": N, "publication": N}
      | {"op": "stage" | "qualify" | "promote", "bundle": N}
      | {"op": "advance", "prior": N, "bundle": N}
      | {"op": "timestamp", "version": N, "publication": N}
      | {"op": "commitPublication" | "failPublication", "publication": N}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "release_bundles": [{"bundle": N, "stage": S}, ...],
         "release_channel_advances":
           [{"prior_generation": N, "new_generation": N, "bundle": N}, ...],
         "release_timestamp_publications": [{"timestamp_version": N, "publication": N}, ...],
         "publications": [{"publication": N, "state": S}, ...]}
```

The chain of `Hub.Publish.Release` for one registry and one channel, from a
registry with no release; every publication starts `preparing`. The ledger
and the timestamps are listed oldest first. `release_bundles` and
`publications` list what the steps named. Reasons are the constructors of
`Hub.Publish.Release.Refusal`. -/

namespace Release

open Hub.Publish.Release

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "admit" => return .admit (nat j "bundle") (nat j "publication")
  | "stage" => return .stage (nat j "bundle")
  | "qualify" => return .qualify (nat j "bundle")
  | "promote" => return .promote (nat j "bundle")
  | "advance" => return .advance (nat j "prior") (nat j "bundle")
  | "timestamp" => return .timestamp (nat j "version") (nat j "publication")
  | "commitPublication" => return .commitPublication (nat j "publication")
  | "failPublication" => return .failPublication (nat j "publication")
  | other => throw s!"unknown release-chain step: {other}"

/-- The bundle a step names, if it names one. -/
def bundleOf : Event → Option Nat
  | .admit b _ | .stage b | .qualify b | .promote b | .advance _ b => some b
  | _ => none

/-- The publication a step names, if it names one. -/
def publicationOf : Event → Option Nat
  | .admit _ p | .timestamp _ p | .commitPublication p | .failPublication p => some p
  | _ => none

/-- The name of a bundle stage. -/
def stageName : Stage → String
  | .admitted => "admitted"
  | .staged => "staged"
  | .qualified => "qualified"
  | .promoted => "promoted"

/-- The name of a publication state. -/
def pubName : PubState → String
  | .preparing => "preparing"
  | .committed => "committed"
  | .failed => "failed"

/-- Replays release chain steps. -/
def run (j : Json) : Except String Json := do
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace State.initial events
  let bundles := (events.filterMap bundleOf).eraseDups.filterMap fun b =>
    (final.stage b).map fun stage => Json.mkObj [("bundle", b), ("stage", stageName stage)]
  let publications := (events.filterMap publicationOf).eraseDups.map fun (p : Nat) =>
    Json.mkObj [("publication", p), ("state", pubName (final.publication p))]
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("release_bundles", Json.arr bundles.toArray),
     ("release_channel_advances", listJson (fun (a : Advance) => Json.mkObj
       [("prior_generation", a.prior), ("new_generation", a.next), ("bundle", a.bundle)])
       final.ledger.reverse),
     ("release_timestamp_publications", listJson (fun (t : Timestamp) => Json.mkObj
       [("timestamp_version", t.version), ("publication", t.publication)])
       final.timestamps.reverse),
     ("publications", Json.arr publications.toArray)]

end Release

/-! ## `staged-release`

```text
input:  {"timing": {"retention": N}, "steps": [STEP, ...]}
STEP:   {"op": "edit" | "discard" | "freeze" | "complete" | "prune", "now": N}
      | {"op": "failPublication" | "writePointers" | "commit" | "index"}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "staged_releases": {
           "state": "draft" | "releasing" | "released" | "discarded" | null,
           "publication_state": "preparing" | "writing_pointers" | "ready" | "failed",
           "indexed": B, "updated_at": N}}
```

One stage of `Hub.Publish.Staged`, from a new draft with a preparing
publication. `timing` defaults to the seven-day retention. `state` is null
once the row was pruned. `writePointers`, `commit`, and `complete` are the
steps of finalize, which any replica may retry; `index` is the indexer
picking the release up. Reasons are the constructors of
`Hub.Publish.Staged.Refusal`. -/

namespace Staged

open Hub.Publish.Staged

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  match op with
  | "edit" => return .edit (nat j "now")
  | "failPublication" => return .failPublication
  | "discard" => return .discard (nat j "now")
  | "freeze" => return .freeze (nat j "now")
  | "writePointers" => return .writePointers
  | "commit" => return .commit
  | "index" => return .index
  | "complete" => return .complete (nat j "now")
  | "prune" => return .prune (nat j "now")
  | other => throw s!"unknown staged-release step: {other}"

/-- The name of a stage state. -/
def phaseName : Phase → String
  | .draft => "draft"
  | .releasing => "releasing"
  | .released => "released"
  | .discarded => "discarded"

/-- The name of a publication's progress. -/
def progressName : Progress → String
  | .preparing => "preparing"
  | .writingPointers => "writing_pointers"
  | .ready => "ready"
  | .failed => "failed"

/-- Replays staged release steps. -/
def run (j : Json) : Except String Json := do
  let t := fieldOr Json j "timing" Json.null
  let tm : Timing := { retention := fieldOr Nat t "retention" Timing.standard.retention }
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace tm State.initial events
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("staged_releases", Json.mkObj
       [("state", optJson (fun (phase : Phase) => Json.str (phaseName phase)) final.phase),
        ("publication_state", progressName final.publication),
        ("indexed", Json.bool final.indexed),
        ("updated_at", final.updated)])]

end Staged

/-! ## `mirror-import`

```text
input:  {"timing": {"ttl": N}, "steps": [STEP, ...]}
STEP:   {"op": "acquire", "now": N}
      | {"op": "admit" | "stage" | "publish" | "commit" | "retire" | "abort" | "cleanup"
               | "finishAbort", "token": N}
      | {"op": "lose", "took": B}
      | {"op": "settle" | "bumpAuthority" | "repin" | "deleteRegistry"}
output: {"steps": [{"accepted": true} | {"accepted": false, "reason": S}, ...],
         "mirror_import_objects": {"state": S} | null,
         "mirror_scheduler_leases": {"epoch": N, "expires_at": N},
         "pins_current": B, "stage_object": B, "final_object": B, "catalogued": B,
         "unknown_outcome": B, "registry_deleted": B}
```

One object's import of `Hub.Publish.Mirror`, from a mirror with no import
under way. `timing` defaults to the 300 second scheduler lease. The token a
scheduler must present is the `epoch` printed after its `acquire`. `lose`
says the reply to the row's next store effect was lost and whether the
effect took place. Reasons are the constructors of
`Hub.Publish.Mirror.Refusal`. -/

namespace Mirror

open Hub.Publish.Mirror

/-- One step of the input. -/
def parseStep (j : Json) : Except String Event := do
  let op ← field String j "op"
  let token := nat j "token"
  match op with
  | "acquire" => return .acquire (nat j "now")
  | "admit" => return .admit token
  | "stage" => return .stage token
  | "publish" => return .publish token
  | "commit" => return .commit token
  | "retire" => return .retire token
  | "abort" => return .abort token
  | "cleanup" => return .cleanup token
  | "finishAbort" => return .finishAbort token
  | "lose" => return .lose (flag j "took")
  | "settle" => return .settle
  | "bumpAuthority" => return .bumpAuthority
  | "repin" => return .repin
  | "deleteRegistry" => return .deleteRegistry
  | other => throw s!"unknown mirror-import step: {other}"

/-- The name of an import row's state. -/
def phaseName : Phase → String
  | .admitted => "admitted"
  | .stagedVerified => "staged_verified"
  | .published => "published"
  | .committed => "committed"
  | .aborting => "aborting"

/-- Replays mirror import steps. -/
def run (j : Json) : Except String Json := do
  let t := fieldOr Json j "timing" Json.null
  let tm : Timing := { ttl := fieldOr Nat t "ttl" Timing.standard.ttl }
  let events ← (items j "steps").mapM parseStep
  let (outcomes, final) := trace tm State.initial events
  return Json.mkObj
    [("steps", listJson verdictJson outcomes),
     ("mirror_import_objects",
       optJson (fun (phase : Phase) => Json.mkObj [("state", phaseName phase)]) final.row),
     ("mirror_scheduler_leases", Json.mkObj
       [("epoch", final.epoch), ("expires_at", final.expires)]),
     ("pins_current", Json.bool final.pinned),
     ("stage_object", Json.bool final.staged),
     ("final_object", Json.bool final.final),
     ("catalogued", Json.bool final.catalogued),
     ("unknown_outcome", Json.bool final.unknown),
     ("registry_deleted", Json.bool final.deleted)]

end Mirror

/-- The commands of the rows taken one at a time. `Reference.Publish` adds the
commands of the layers and of the whole registry. -/
def coreCommands : List Reference.Command :=
  [("write-authority", Authority.run),
   ("publication-manifest", Manifest.run),
   ("publication", Publication.run),
   ("index", Index.run),
   ("channel", Channel.run),
   ("release-chain", Release.run),
   ("staged-release", Staged.run),
   ("mirror-import", Mirror.run)]

end Reference.Publish
