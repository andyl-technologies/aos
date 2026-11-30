import Lean.Data.Json
import Std.Data.HashMap
import Sandbox

/-!
# `sandbox-model`

The executable reference model. `sandbox-model COMMAND INPUT` reads one JSON
input and prints the model's answer, computed by the same definitions the
theorems are about. Each command covers one part of the runtime, which must
reproduce the checked-in vectors for that command:

| Command | Runtime part | Model definitions |
| --- | --- | --- |
| `update` | `aos-sbx-store` | `Store.closure?`, `Store.procedure` |
| `requests` | `aos-sandboxd` | `Observe.step`, `Observe.grant` |
| `profile` | `aos-sandboxd` | `Confine.render`, `Alloc` |
| `network` | `aos-sbx-net` | `Net.render`, `Net.verdict` |
| `netsteps` | `aos-sbx-net` | `Net.Step.apply` |
| `ports` | `aos-sandboxd` | `Net.mayPublish`, `Net.publish` |
| `activation` | `aos-sandboxd` | `Activation.run`, `Activation.recover` |
| `attach` | `aos-sbx-bind` | `Attach.reconcile` |
| `commands` | `aos-sbx-init` | `Exec.step` |
| `quota` | `aos-sandboxd` | `Limits.admit` |

Each command's namespace below documents its input and output. This file
only translates JSON; it decides nothing itself.
-/

open Lean Sandbox

/-! ## Shared translation -/

def phaseName : Lifecycle.Phase → String
  | .stopped => "stopped"
  | .running => "running"
  | .frozen => "frozen"
  | .removed => "removed"

/-- A lifecycle operation by name. A fork reads its child from `child`. -/
def parseOp (name : String) (j : Json) : Except String Lifecycle.Op := do
  match name with
  | "start" => pure .start
  | "stop" => pure .stop
  | "freeze" => pure .freeze
  | "thaw" => pure .thaw
  | "exec" => pure .exec
  | "snapshot" => pure .snapshot
  | "fork" => return .fork (← j.getObjValAs? Nat "child")
  | "restore" => pure .restore
  | "update" => pure .update
  | "view" => pure .view
  | "attach" => pure .attach
  | "detach" => pure .detach
  | "export" => pure .export
  | "configure" => pure .configure
  | "cacheClear" => pure .cacheClear
  | "dial" => pure .dial
  | "job" => pure .job
  | "remove" => pure .remove
  | other => throw s!"unknown operation {other}"

/-- A field that may be absent. -/
def fieldOpt (τ : Type) [FromJson τ] (j : Json) (key : String) : Option τ :=
  (j.getObjValAs? τ key).toOption

/-- Folds `step` over a list, reporting the index of the first failure. -/
def foldIndexed {σ ε : Type} (step : σ → ε → Option σ) (state : σ) (events : List ε) :
    Except Nat σ :=
  go state 0 events
where
  go (state : σ) (index : Nat) : List ε → Except Nat σ
    | [] => .ok state
    | event :: rest =>
      match step state event with
      | none => .error index
      | some state' => go state' (index + 1) rest

def refusedAt (index : Nat) : Json :=
  Json.mkObj [("error", Json.str "refused"), ("step", toJson index)]

/-! ## `update`: the store helper

```text
input:  {"graph": [{"path": P, "refs": [P, ...]}, ...],
         "roots": [P, ...], "mounted": [P, ...], "desired": [P, ...]}
output: {"target": [P, ...],
         "actions": [{"op": "addRoot" | "mount" | "unmount" | "dropRoot", "path": P}, ...]}
     or {"error": "closure" | "plan"}
```

A path missing from `graph` has no references. -/

namespace Update

open Store

/-- One store path and its references. -/
structure Entry where
  path : String
  refs : List String

/-- One update request. -/
structure Input where
  graph : List Entry
  roots : List String
  mounted : List String
  desired : List String

def parseEntry (j : Json) : Except String Entry := do
  return { path := ← j.getObjValAs? String "path", refs := ← j.getObjValAs? (List String) "refs" }

def parseInput (j : Json) : Except String Input := do
  let graph ← j.getObjValAs? (List Json) "graph"
  return {
    graph := ← graph.mapM parseEntry
    roots := ← j.getObjValAs? (List String) "roots"
    mounted := ← j.getObjValAs? (List String) "mounted"
    desired := ← j.getObjValAs? (List String) "desired"
  }

/-- The reference graph the input describes. -/
def Input.toGraph (input : Input) : Graph String :=
  let refs : Std.HashMap String (List String) :=
    input.graph.foldl (fun refs entry => refs.insert entry.path entry.refs) {}
  { refs := fun p => refs.getD p [] }

/-- More expansion rounds than the input names paths. Those paths form a
closed store containing the desired roots, so `closure?_complete` shows the
closure always finishes. -/
def Input.fuel (input : Input) : Nat :=
  input.graph.foldl (fun n entry => n + 1 + entry.refs.length) (input.desired.length + 1)

def actionJson : Action String → Json
  | .addRoot r => Json.mkObj [("op", Json.str "addRoot"), ("path", Json.str r)]
  | .mount p => Json.mkObj [("op", Json.str "mount"), ("path", Json.str p)]
  | .unmount p => Json.mkObj [("op", Json.str "unmount"), ("path", Json.str p)]
  | .dropRoot r => Json.mkObj [("op", Json.str "dropRoot"), ("path", Json.str r)]

def run (j : Json) : Except String Json := do
  let input ← parseInput j
  let g := input.toGraph
  match closure? g input.desired input.fuel with
  | none => return Json.mkObj [("error", Json.str "closure")]
  | some target =>
    match procedure g input.roots input.mounted input.desired target with
    | none => return Json.mkObj [("error", Json.str "plan")]
    | some acts =>
      return Json.mkObj
        [("target", toJson target), ("actions", Json.arr (acts.map actionJson).toArray)]

end Update

/-! ## `requests`: the daemon

A sequence of requests against a host with no sandboxes.

```text
input:  {"policy": {"users": GID, "admins": GID, "sandboxUids": UID}, "capacity": N,
         "requests": [{"uid": UID, "groups": [GID, ...], "do": NAME, "id": ID, ...}, ...]}
output: {"responses": [RESPONSE, ...], "audit": N,
         "sandboxes": [{"id": ID, "owner": UID, "phase": PHASE, "slot": N | null,
                        "access": [GRANT, ...]}, ...]}
```

`do` is `create`, `share` (with `"grants": [GRANT, ...]`), or a lifecycle
operation (`fork` with `"child": ID`). A `GRANT` is
`{"user": UID, "role": ROLE}` or `{"group": GID, "role": ROLE}` with `ROLE`
`viewer` or `operator`. `"audit": false` on a request makes the audit journal
unavailable for it. `audit` in the output counts the audit records. -/

namespace Requests

open Authz

def responseName : Response → String
  | .ok => "ok"
  | .denied => "denied"
  | .notFound => "notFound"
  | .conflict => "conflict"
  | .rejected => "rejected"
  | .exhausted => "exhausted"
  | .unavailable => "unavailable"

def parseGrant (j : Json) : Except String Grant := do
  let share ← match (← j.getObjValAs? String "role") with
    | "viewer" => pure Share.viewer
    | "operator" => pure Share.operator
    | other => throw s!"unknown role {other}"
  match fieldOpt Nat j "user" with
  | some uid => return ⟨.user uid, share⟩
  | none => return ⟨.group (← j.getObjValAs? Nat "group"), share⟩

def grantJson (grant : Grant) : Json :=
  let role := Json.str (match grant.share with | .viewer => "viewer" | .operator => "operator")
  match grant.subject with
  | .user uid => Json.mkObj [("user", toJson uid), ("role", role)]
  | .group gid => Json.mkObj [("group", toJson gid), ("role", role)]

/-- The daemon's state, the responses so far, and every identifier named. -/
structure Trace where
  state : Observe.State
  responses : Array String
  ids : List Nat

def handle (pol : Policy) (capacity : Nat) (trace : Trace) (j : Json) : Except String Trace := do
  let peer : Peer := ⟨← j.getObjValAs? Nat "uid", ← j.getObjValAs? (List Nat) "groups"⟩
  let available := (fieldOpt Bool j "audit").getD true
  let id ← j.getObjValAs? Nat "id"
  let name ← j.getObjValAs? String "do"

  if name == "share" then
    let grants ← (← j.getObjValAs? (List Json) "grants").mapM parseGrant
    let result := Observe.grant pol available peer trace.state id grants
    return ⟨result.1, trace.responses.push (responseName result.2), id :: trace.ids⟩

  let cmd ← if name == "create" then pure (Command.create id)
    else Command.operate id <$> parseOp name j
  let result := Observe.step pol capacity available peer trace.state cmd
  return ⟨result.1, trace.responses.push (responseName result.2), cmd.touches ++ trace.ids⟩

def sandboxJson (capacity : Nat) (state : Observe.State) (id : Nat) : Option Json :=
  (state.sys.registry id).map fun rec =>
    let slot := (List.range capacity).find? fun s => state.sys.slots s == some id
    Json.mkObj [("id", toJson id), ("owner", toJson rec.owner),
      ("phase", Json.str (phaseName rec.phase)), ("slot", toJson slot),
      ("access", Json.arr (rec.access.map grantJson).toArray)]

def run (j : Json) : Except String Json := do
  let policy ← j.getObjVal? "policy"
  let pol : Policy := ⟨← policy.getObjValAs? Nat "users", ← policy.getObjValAs? Nat "admins",
    ← policy.getObjValAs? Nat "sandboxUids"⟩
  let capacity ← j.getObjValAs? Nat "capacity"
  let requests ← j.getObjValAs? (List Json) "requests"

  let empty : Trace := ⟨⟨⟨fun _ => none, fun _ => none⟩, []⟩, #[], []⟩
  let trace ← requests.foldlM (handle pol capacity) empty

  let ids := (trace.ids.eraseDups.toArray.qsort (· < ·)).toList
  return Json.mkObj [("responses", toJson trace.responses),
    ("audit", toJson (Observe.audit trace.state.journal).length),
    ("sandboxes", Json.arr (ids.filterMap (sandboxJson capacity trace.state)).toArray)]

end Requests

/-! ## `profile`: confinement arguments and host identities

```text
input:  {"uidBase": N, "projectBase": N, "netBase": N, "slot": N, "id": ID,
         "grants": ["fuse", ...]}
output: {"args": [ARG, ...], "uidFirst": N, "uidLast": N, "projectId": N,
         "address": N, "gateway": N}
```

An `ARG` is a name, or `{"privateUsers": UID}` or `{"hostNetns": ID}`. -/

namespace Profile

open Confine

def parseGrant : String → Except String Grant
  | "fuse" => pure .fuse
  | other => throw s!"unknown grant {other}"

def argJson : Arg → Json
  | .settingsOff => Json.str "settingsOff"
  | .keepUnit => Json.str "keepUnit"
  | .privateUsers base => Json.mkObj [("privateUsers", toJson base)]
  | .noNewPrivileges => Json.str "noNewPrivileges"
  | .dropCapabilities => Json.str "dropCapabilities"
  | .denySyscalls => Json.str "denySyscalls"
  | .restrictFamilies => Json.str "restrictFamilies"
  | .devicesClosed => Json.str "devicesClosed"
  | .hostNetns id => Json.mkObj [("hostNetns", toJson id)]
  | .initFromStore => Json.str "initFromStore"
  | .allowFuse => Json.str "allowFuse"

def run (j : Json) : Except String Json := do
  let uidBase ← j.getObjValAs? Nat "uidBase"
  let projectBase ← j.getObjValAs? Nat "projectBase"
  let netBase ← j.getObjValAs? Nat "netBase"
  let slot ← j.getObjValAs? Nat "slot"
  let id ← j.getObjValAs? Nat "id"
  let grants ← (← j.getObjValAs? (List String) "grants").mapM parseGrant

  return Json.mkObj [("args", Json.arr ((render uidBase slot id grants).map argJson).toArray),
    ("uidFirst", toJson (Alloc.hostUid uidBase slot 0)),
    ("uidLast", toJson (Alloc.hostUid uidBase slot (Alloc.uidSpan - 1))),
    ("projectId", toJson (Alloc.projectId projectBase slot)),
    ("address", toJson (Alloc.address netBase slot)),
    ("gateway", toJson (Alloc.gateway netBase))]

end Profile

/-! ## `network`: one sandbox's chain and its verdicts

```text
input:  {"address": N, "sameOwner": [ID, ...], "spec": {"dns": BOOL, "allow": [RULE, ...]},
         "installed": BOOL, "packets": [{"source": N, DEST, "port": N}, ...]}
output: {"chain": [RULE, ...], "verdicts": [BOOL, ...]}
```

A `DEST` is `"to": "resolver"`, `"to": "peer", "id": ID`, or
`"to": "external", "address": N`. A `RULE` is a `DEST` with an optional
`"port"`. `sameOwner` lists the sandboxes that exist with this sandbox's
owner. `installed` defaults to true; when false the sandbox has no chain. -/

namespace Network

open Net

def parseDest (j : Json) : Except String Dest := do
  match (← j.getObjValAs? String "to") with
  | "resolver" => pure .resolver
  | "peer" => return .peer (← j.getObjValAs? Nat "id")
  | "external" => return .external (← j.getObjValAs? Nat "address")
  | other => throw s!"unknown destination {other}"

def parseRule (j : Json) : Except String Rule := do
  return ⟨← parseDest j, fieldOpt Nat j "port"⟩

def ruleJson (rule : Rule) : Json :=
  let dest := match rule.dest with
    | .resolver => [("to", Json.str "resolver")]
    | .peer id => [("to", Json.str "peer"), ("id", toJson id)]
    | .external address => [("to", Json.str "external"), ("address", toJson address)]
  Json.mkObj (dest ++ match rule.port with
    | some port => [("port", toJson port)]
    | none => [])

def rulesJson (rules : List Rule) : Json :=
  Json.arr (rules.map ruleJson).toArray

def parseRules (j : Json) (key : String) : Except String (List Rule) := do
  (← j.getObjValAs? (List Json) key).mapM parseRule

def run (j : Json) : Except String Json := do
  let address ← j.getObjValAs? Nat "address"
  let sameOwner ← j.getObjValAs? (List Nat) "sameOwner"
  let spec ← j.getObjVal? "spec"
  let installed := (fieldOpt Bool j "installed").getD true
  let packets ← j.getObjValAs? (List Json) "packets"

  let chain := render (fun id => sameOwner.contains id)
    ⟨← spec.getObjValAs? Bool "dns", ← parseRules spec "allow", []⟩
  let filter : Filter := ⟨fun _ => address, fun _ => if installed then some chain else none⟩

  let verdicts ← packets.mapM fun packet => do
    return verdict filter ⟨0, ← packet.getObjValAs? Nat "source", ← parseDest packet,
      ← packet.getObjValAs? Nat "port"⟩
  return Json.mkObj [("chain", rulesJson chain), ("verdicts", toJson verdicts)]

end Network

/-! ## `netsteps`: installing and removing a chain

```text
input:  {"host": HOST, "steps": [{"step": NAME, "rules": [RULE, ...]}, ...]}
output: {"host": HOST} or {"error": "refused", "step": INDEX}
HOST:   {"chain": [RULE, ...] | null, "link": BOOL, "flows": BOOL, "spec": [RULE, ...]}
```

`NAME` is one change (`install`, `createLink`, `traffic`, `deleteLink`,
`clearFlows`, `removeChain`, `writeSpec`) or one of the helper's sequences
(`up`, `down`, `widen`, `narrow`). `rules` is read for `install`,
`writeSpec`, `up`, `widen`, and `narrow`. -/

namespace NetSteps

open Net

def parseSteps (j : Json) : Except String (List Step) := do
  match (← j.getObjValAs? String "step") with
  | "install" => return [.install (← Network.parseRules j "rules")]
  | "writeSpec" => return [.writeSpec (← Network.parseRules j "rules")]
  | "createLink" => pure [.createLink]
  | "traffic" => pure [.traffic]
  | "deleteLink" => pure [.deleteLink]
  | "clearFlows" => pure [.clearFlows]
  | "removeChain" => pure [.removeChain]
  | "up" => return up (← Network.parseRules j "rules")
  | "down" => pure down
  | "widen" => return widen (← Network.parseRules j "rules")
  | "narrow" => return narrow (← Network.parseRules j "rules")
  | other => throw s!"unknown step {other}"

def hostJson (h : Host) : Json :=
  let chain := match h.chain with
    | some rules => Network.rulesJson rules
    | none => Json.null
  Json.mkObj [("chain", chain), ("link", toJson h.link), ("flows", toJson h.flows),
    ("spec", Network.rulesJson h.spec)]

def run (j : Json) : Except String Json := do
  let host ← j.getObjVal? "host"
  let chain ← match host.getObjVal? "chain" with
    | .ok (.arr _) => some <$> Network.parseRules host "chain"
    | _ => pure none
  let start : Host := ⟨chain, ← host.getObjValAs? Bool "link", ← host.getObjValAs? Bool "flows",
    ← Network.parseRules host "spec"⟩
  let steps ← (← j.getObjValAs? (List Json) "steps").mapM parseSteps

  match foldIndexed Net.run start steps with
  | .error index => return refusedAt index
  | .ok h => return Json.mkObj [("host", hostJson h)]

end NetSteps

/-! ## `ports`: published host endpoints

```text
input:  {"requests": [{"do": "publish", "admin": BOOL, "id": ID, "loopback": BOOL,
                       "address": N, "port": N} | {"do": "unpublish", "id": ID}, ...]}
output: {"results": ["ok" | "denied" | "conflict", ...],
         "published": [{"id": ID, "loopback": BOOL, "address": N, "port": N}, ...]}
``` -/

namespace Ports

open Net

def handle (state : Published × Array String) (j : Json) :
    Except String (Published × Array String) := do
  let (published, results) := state
  let id ← j.getObjValAs? Nat "id"
  match (← j.getObjValAs? String "do") with
  | "unpublish" => return (unpublish published id, results.push "ok")
  | "publish" =>
    let endpoint : Endpoint := ⟨← j.getObjValAs? Bool "loopback", ← j.getObjValAs? Nat "address",
      ← j.getObjValAs? Nat "port"⟩
    if mayPublish (← j.getObjValAs? Bool "admin") endpoint then
      match publish published endpoint id with
      | some published' => return (published', results.push "ok")
      | none => return (published, results.push "conflict")
    else return (published, results.push "denied")
  | other => throw s!"unknown request {other}"

def run (j : Json) : Except String Json := do
  let (published, results) ← (← j.getObjValAs? (List Json) "requests").foldlM handle ([], #[])
  let entries := published.map fun (endpoint, id) =>
    Json.mkObj [("id", toJson id), ("loopback", toJson endpoint.loopback),
      ("address", toJson endpoint.address), ("port", toJson endpoint.port)]
  return Json.mkObj [("results", toJson results), ("published", Json.arr entries.toArray)]

end Ports

/-! ## `activation`: start, stop, and recovery order

```text
input:  {"runtime": RUNTIME, "steps": [{"step": "raise" | "lower", "part": PART}
                                      | {"step": "start" | "stop"}, ...]}
output: {"runtime": RUNTIME, "recovered": RUNTIME} or {"error": "refused", "step": INDEX}
RUNTIME: {"rootfs": BOOL, "net": BOOL, "store": BOOL, "binds": BOOL, "publish": BOOL,
          "unit": BOOL}
```

`start` and `stop` are the daemon's whole sequences. `recovered` is what the
daemon makes of the final runtime after a crash. -/

namespace Activation

open Sandbox.Activation

def parsePart : String → Except String Part
  | "rootfs" => pure .rootfs
  | "net" => pure .net
  | "store" => pure .store
  | "binds" => pure .binds
  | "publish" => pure .publish
  | "unit" => pure .unit
  | other => throw s!"unknown part {other}"

def parseSteps (j : Json) : Except String (List Step) := do
  match (← j.getObjValAs? String "step") with
  | "start" => pure startSteps
  | "stop" => pure stopSteps
  | "raise" => return [.raise (← parsePart (← j.getObjValAs? String "part"))]
  | "lower" => return [.lower (← parsePart (← j.getObjValAs? String "part"))]
  | other => throw s!"unknown step {other}"

def runtimeJson (r : Runtime) : Json :=
  Json.mkObj [("rootfs", toJson r.rootfs), ("net", toJson r.net), ("store", toJson r.store),
    ("binds", toJson r.binds), ("publish", toJson r.publish), ("unit", toJson r.unit)]

def run (j : Json) : Except String Json := do
  let r ← j.getObjVal? "runtime"
  let start : Runtime := ⟨← r.getObjValAs? Bool "rootfs", ← r.getObjValAs? Bool "net",
    ← r.getObjValAs? Bool "store", ← r.getObjValAs? Bool "binds", ← r.getObjValAs? Bool "publish",
    ← r.getObjValAs? Bool "unit"⟩
  let steps ← (← j.getObjValAs? (List Json) "steps").mapM parseSteps

  match foldIndexed Sandbox.Activation.run start steps with
  | .error index => return refusedAt index
  | .ok final =>
    return Json.mkObj [("runtime", runtimeJson final), ("recovered", runtimeJson (recover final))]

end Activation

/-! ## `attach`: reconciling one attachment

```text
input:  {"want": MOUNT | null, "stack": [MOUNT, ...]}
output: {"steps": [{"step": "mount" | "beneath", "object": N, "access": ACCESS}
                   | {"step": "pop"}, ...],
         "visible": MOUNT | null}
MOUNT:  {"object": N, "access": "read" | "write"}
```

`stack` is what is mounted on the name now, top first. `visible` is what a
lookup sees after the steps. -/

namespace Attach

open Sandbox.Attach

def parseMounted (j : Json) : Except String Mounted := do
  let access ← match (← j.getObjValAs? String "access") with
    | "read" => pure Access.read
    | "write" => pure Access.write
    | other => throw s!"unknown access {other}"
  return ⟨← j.getObjValAs? Nat "object", access⟩

def mountedFields (mounted : Mounted) : List (String × Json) :=
  [("object", toJson mounted.object),
   ("access", Json.str (match mounted.access with | .read => "read" | .write => "write"))]

def stepJson : Step → Json
  | .mount mounted => Json.mkObj (("step", Json.str "mount") :: mountedFields mounted)
  | .beneath mounted => Json.mkObj (("step", Json.str "beneath") :: mountedFields mounted)
  | .pop => Json.mkObj [("step", Json.str "pop")]

def run (j : Json) : Except String Json := do
  let want ← match j.getObjVal? "want" with
    | .ok (.obj fields) => some <$> parseMounted (.obj fields)
    | _ => pure none
  let stack ← (← j.getObjValAs? (List Json) "stack").mapM parseMounted

  let steps := reconcile want stack
  let seen := match Sandbox.Attach.run stack steps with
    | some final => (visible final).map fun mounted => Json.mkObj (mountedFields mounted)
    | none => none
  return Json.mkObj [("steps", Json.arr (steps.map stepJson).toArray),
    ("visible", seen.getD Json.null)]

end Attach

/-! ## `commands`: commands and detached jobs in one sandbox

A sequence of events against a stopped sandbox with no commands.

```text
input:  {"events": [{"event": "op", "op": NAME} | {"event": "spawn", "detached": BOOL, "limit": N}
                    | {"event": "drop", "id": N} | {"event": "write", "id": N, "bytes": N}
                    | {"event": "exit", "id": N, "code": N} | {"event": "unitExit"}
                    | {"event": "boot"}, ...]}
output: {"phase": PHASE, "next": N,
         "commands": [{"id": N, "detached": BOOL, "done": N | null, "limit": N,
                       "captured": N, "dropped": N, "written": N}, ...]}
     or {"error": "refused", "step": INDEX}
``` -/

namespace Commands

open Exec

def parseEvent (j : Json) : Except String Event := do
  match (← j.getObjValAs? String "event") with
  | "op" => return .op (← parseOp (← j.getObjValAs? String "op") j)
  | "spawn" => return .spawn (← j.getObjValAs? Bool "detached") (← j.getObjValAs? Nat "limit")
  | "drop" => return .drop (← j.getObjValAs? Nat "id")
  | "write" => return .write (← j.getObjValAs? Nat "id") (← j.getObjValAs? Nat "bytes")
  | "exit" => return .exit (← j.getObjValAs? Nat "id") (← j.getObjValAs? Nat "code")
  | "unitExit" => pure .unitExit
  | "boot" => pure .boot
  | other => throw s!"unknown event {other}"

def cmdJson (c : Cmd) : Json :=
  Json.mkObj [("id", toJson c.id), ("detached", toJson c.detached), ("done", toJson c.done),
    ("limit", toJson c.limit), ("captured", toJson c.captured), ("dropped", toJson c.dropped),
    ("written", toJson c.written)]

def run (j : Json) : Except String Json := do
  let events ← (← j.getObjValAs? (List Json) "events").mapM parseEvent
  match foldIndexed step ⟨.stopped, 0, []⟩ events with
  | .error index => return refusedAt index
  | .ok st =>
    return Json.mkObj [("phase", Json.str (phaseName st.phase)), ("next", toJson st.next),
      ("commands", Json.arr (st.cmds.map cmdJson).toArray)]

end Commands

/-! ## `quota`: disk quota admission

```text
input:  {"capacity": N, "requests": [{"do": "admit", "id": ID, "quota": N}
                                    | {"do": "remove", "id": ID}, ...]}
output: {"results": ["ok" | "full", ...], "total": N,
         "quotas": [{"id": ID, "quota": N}, ...]}
``` -/

namespace Quota

open Limits

def handle (capacity : Nat) (state : Quotas × Array String) (j : Json) :
    Except String (Quotas × Array String) := do
  let (quotas, results) := state
  let id ← j.getObjValAs? Nat "id"
  match (← j.getObjValAs? String "do") with
  | "remove" => return (remove quotas id, results.push "ok")
  | "admit" =>
    match admit capacity quotas id (← j.getObjValAs? Nat "quota") with
    | some quotas' => return (quotas', results.push "ok")
    | none => return (quotas, results.push "full")
  | other => throw s!"unknown request {other}"

def run (j : Json) : Except String Json := do
  let capacity ← j.getObjValAs? Nat "capacity"
  let (quotas, results) ← (← j.getObjValAs? (List Json) "requests").foldlM (handle capacity) ([], #[])
  let entries := quotas.map fun (id, quota) =>
    Json.mkObj [("id", toJson id), ("quota", toJson quota)]
  return Json.mkObj [("results", toJson results), ("total", toJson (total quotas)),
    ("quotas", Json.arr entries.toArray)]

end Quota

/-! ## Entry point -/

def commands : List (String × (Json → Except String Json)) :=
  [("update", Update.run), ("requests", Requests.run), ("profile", Profile.run),
   ("network", Network.run), ("netsteps", NetSteps.run), ("ports", Ports.run),
   ("activation", Activation.run), ("attach", Attach.run), ("commands", Commands.run),
   ("quota", Quota.run)]

def usage : IO UInt32 := do
  IO.eprintln s!"usage: sandbox-model COMMAND INPUT\ncommands: {" ".intercalate (commands.map (·.1))}"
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
        IO.eprintln s!"sandbox-model: {path}: {message}"
        return 2
      | .ok output =>
        IO.println output.pretty
        return 0
  | _ => usage
