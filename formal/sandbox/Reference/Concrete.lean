import Reference.Schema

/-!
# Reference commands over the concrete model

Each command reads one JSON input and answers with the definitions an
implementation must reproduce exactly: spec validation and policy, the unit's
properties and arguments, firewall text and verdicts, the command line, the
daemon's procedures, framing, PID 1's replies, the Nix proxy's table, tree
copying, names and places, admission, command environments, value parsing,
and audit records. Each namespace documents its input and output.
-/

open Lean Sandbox

namespace Reference

/-! ## `spec`: validation and policy

```text
input:  {"spec": SPEC, "policy": POLICY, "home": PATH, "admin": BOOL}
output: {"problems": [{"problem": NAME, "subject": TEXT}, ...],
         "policyValid": BOOL, "refusals": [{"refusal": NAME, "subject": TEXT}, ...]}
```

`policy`, `home`, and `admin` are optional; without a policy the output has
only `problems`. -/

namespace SpecCheck

def run (j : Json) : Except String Json := do
  let spec ← parseSpec (← j.getObjVal? "spec")
  let problems := Json.arr (spec.problems.map fun p => coded "problem" p.code).toArray
  match j.getObjVal? "policy" with
  | .error _ => return Json.mkObj [("problems", problems)]
  | .ok policy =>
    let pol ← parsePolicy policy
    let home := (textOpt j "home").getD t!"/nonexistent"
    let refusals := HostPolicy.refusals pol home (fieldOr Bool j "admin" false) spec
    return Json.mkObj [("problems", problems), ("policyValid", toJson pol.valid),
      ("refusals", Json.arr (refusals.map fun r => coded "refusal" r.code).toArray)]

end SpecCheck

/-! ## `unit`: the sandbox unit

```text
input:  {"spec": SPEC, "id": ID, "slot": N, "uidBase": N, "init": STORE-PATH}
output: {"unit": NAME, "properties": [[NAME, VALUE], ...], "argv": [ARG, ...]}
```

`argv` is what follows `systemd-nspawn` in `ExecStart`. -/

namespace UnitRender

def run (j : Json) : Except String Json := do
  let spec ← parseSpec (← j.getObjVal? "spec")
  let host : Unit.Host := ⟨← j.getObjValAs? Nat "id", ← j.getObjValAs? Nat "slot",
    ← j.getObjValAs? Nat "uidBase", ← textField j "init"⟩
  let properties := (Unit.properties host spec).map fun (name, value) => textsJson [name, value]
  return Json.mkObj [("unit", textJson (Layout.unit host.id)),
    ("properties", Json.arr properties.toArray), ("argv", textsJson (Unit.argv host spec))]

end UnitRender

/-! ## `firewall`: chains, their text, and verdicts

```text
input:  {"id": ID, "address": ADDRESS, "gateway": ADDRESS, "subnet": RANGE,
         "peers": [{"id": ID, "address": ADDRESS}, ...], "network": NETWORK,
         "packets": [{"source": ADDRESS, "dest": ADDRESS, "transport": "tcp" | "udp" | "other",
                      "port": N, "route": "host" | "external" | {"sandbox": ID},
                      "established": BOOL}, ...]}
output: {"install": [LINE, ...], "remove": [LINE, ...], "verdicts": ["accept" | "drop", ...]}
```

`peers` lists the live sandboxes with this sandbox's owner. `install` and
`remove` are the scripts `aos-sbx-net` feeds to `nft -f -`. -/

namespace FirewallRender

open Firewall

def parsePacket (j : Json) : Except String Packet := do
  let transport ← match (← j.getObjValAs? String "transport") with
    | "tcp" => pure Transport.tcp
    | "udp" => pure Transport.udp
    | "other" => pure Transport.other
    | other => throw s!"unknown transport {other}"
  let route ← match j.getObjVal? "route" with
    | .ok (.str "host") => pure Route.host
    | .ok (.str "external") => pure Route.external
    | .ok target => Route.sandbox <$> target.getObjValAs? Nat "sandbox"
    | .error message => throw message
  return ⟨← parseAddress j "source", ← parseAddress j "dest", transport,
    fieldOr Nat j "port" 0, route, fieldOr Bool j "established" false⟩

def run (j : Json) : Except String Json := do
  let id ← j.getObjValAs? Nat "id"
  let address ← parseAddress j "address"
  let gateway ← parseAddress j "gateway"
  let subnet ← parseRange (← j.getObjValAs? String "subnet")
  let network ← parseNetwork (← j.getObjVal? "network")
  let peerList ← (items j "peers").mapM fun peer => do
    return (← peer.getObjValAs? Nat "id", ← parseAddress peer "address")
  let peers (target : Nat) : Option Nat := peerList.lookup target
  let packets ← (items j "packets").mapM parsePacket

  let forward := egress address peers network
  let host := hostIn address gateway network
  let verdicts := packets.map fun packet =>
    Json.str (str (verdict address gateway peers network packet).print)
  return Json.mkObj [("install", textsJson (install subnet id forward host)),
    ("remove", textsJson (remove subnet id)), ("verdicts", Json.arr verdicts.toArray)]

end FirewallRender

/-! ## `cli`: the command line

```text
input:  {"argv": [TEXT, ...]}
output: {"words": [TEXT, ...], "sends": VERB, "args": [TEXT, ...],
         "flags": [{"name": TEXT, "value": TEXT | null}, ...], "rest": [TEXT, ...]}
     or {"error": NAME, "about": [TEXT, ...]}
```

`argv` is the command line without the program name. -/

namespace CliParse

def run (j : Json) : Except String Json := do
  match Cli.parse (textItems j "argv") with
  | .error error =>
    return Json.mkObj [("error", textJson error.code.1), ("about", textsJson error.code.2)]
  | .ok invocation =>
    let flags := invocation.flags.map fun (name, value) =>
      Json.mkObj [("name", textJson name), ("value", (value.map textJson).getD Json.null)]
    return Json.mkObj [("words", textsJson invocation.command.words),
      ("sends", textJson invocation.command.sends), ("args", textsJson invocation.args),
      ("flags", Json.arr flags.toArray), ("rest", textsJson invocation.rest)]

end CliParse

/-! ## `values`: what the command line accepts for a kind

```text
input:  {"kind": KIND, "cwd": PATH, "inputs": [TEXT, ...]}
output: {"results": [PARSED | null, ...]}
```

`KIND` is `number`, `name`, `size`, `range`, `rule`, `publish`, `grant`,
`secret`, or `path` (which uses `cwd`). A rejected input gives `null`. -/

namespace Values

def ruleJson (rule : Cli.RuleArg) : Json :=
  let target := match rule.target with
    | .internet => [("to", Json.str "internet")]
    | .cidr range => [("to", Json.str "cidr"), ("range", textJson range.print)]
    | .sandbox name => [("to", Json.str "sandbox"), ("name", textJson name)]
  let proto := match rule.proto with
    | some .tcp => [("proto", Json.str "tcp")]
    | some .udp => [("proto", Json.str "udp")]
    | none => []
  Json.mkObj (target ++ (match rule.port with
    | some port => [("port", toJson port)]
    | none => []) ++ proto)

def parseOne (kind : String) (cwd : Text) (input : Text) : Except String (Option Json) :=
  match kind with
  | "number" => pure ((Text.number? input).map toJson)
  | "name" => pure (if Text.validName input then some (textJson input) else none)
  | "size" => pure ((Cli.size? input).map toJson)
  | "range" => pure ((Addr.Cidr.parse? input).map fun range => textJson range.print)
  | "rule" => pure ((Cli.rule? input).map ruleJson)
  | "publish" =>
    pure ((Cli.publish? input).map fun publish =>
      Json.mkObj [("hostAddress", textJson (Addr.dotted publish.hostAddress)),
        ("hostPort", toJson publish.hostPort), ("sandboxPort", toJson publish.sandboxPort)])
  | "grant" =>
    pure ((Cli.grant? input).map fun grant =>
      Json.mkObj [(if grant.group then "group" else "user", textJson grant.name),
        ("role", Json.str (match grant.share with | .viewer => "viewer" | .operator => "operator"))])
  | "secret" =>
    pure ((Cli.secret? input).map fun (name, source) =>
      Json.mkObj (("name", textJson name) ::
        match source with
        | .stdin => [("from", Json.str "stdin")]
        | .env name => [("from", Json.str "env"), ("variable", textJson name)]
        | .file path => [("from", Json.str "file"), ("path", textJson path)]))
  | "path" => pure ((Cli.canonical cwd input).map textJson)
  | other => throw s!"unknown kind {other}"

def run (j : Json) : Except String Json := do
  let kind ← j.getObjValAs? String "kind"
  let cwd := (textOpt j "cwd").getD t!"/"
  let results ← (textItems j "inputs").mapM fun input => do
    return ((← parseOne kind cwd input).getD Json.null)
  return Json.mkObj [("results", Json.arr results.toArray)]

end Values

/-! ## `procedure`: what the daemon does for a request

```text
input:  {"do": VERB | "recovery", "sandbox": ID, "name": NAME, "active": BOOL, "fresh": ID,
         "seed": BOOL}
output: {"effects": [TEXT, ...]}
```

`active` says whether the sandbox has a unit; `fresh` is the identifier a
create or fork was given. An effect is printed as its name and arguments; a
helper call is printed as its command line. -/

namespace Procedure

open Daemon

def checkName : Check → String
  | .authorize => "authorize"
  | .spec => "spec"
  | .policy => "policy"
  | .admission => "admission"
  | .unattached => "unattached"
  | .references => "references"
  | .nameFree => "nameFree"

def unitsName : Units → String
  | .sandbox => "sandbox"
  | .proxy => "proxy"
  | .sockets => "sockets"
  | .publish => "publish"

def effectText : Effect → String
  | .lockHost => "lock host"
  | .lock id => s!"lock {id}"
  | .check check => s!"check {checkName check}"
  | .audit => "audit"
  | .write .nextId => "write next-id"
  | .write (.record id) => s!"write record {id}"
  | .write (.spec id) => s!"write spec {id}"
  | .write (.access id) => s!"write access {id}"
  | .call call => "call " ++ " ".intercalate (call.argv.map str)
  | .stage id => s!"stage {id}"
  | .unstage id => s!"unstage {id}"
  | .resolvConf id => s!"resolv-conf {id}"
  | .start units id => s!"start {unitsName units} {id}"
  | .stop units id => s!"stop {unitsName units} {id}"
  | .freeze id => s!"freeze {id}"
  | .thaw id => s!"thaw {id}"
  | .reply => "reply"

/-- A spec that stands in where a procedure does not depend on it. -/
def anySpec : Spec.Spec :=
  { version := 1, name := t!"x", base := t!"/nix/store/x", store := .closure, roots := [],
    limits := ⟨0, 0, 0, 0⟩, fuse := false, network := ⟨false, [], []⟩, attachments := [],
    secrets := [], sockets := [], caches := [], user := 0, group := 0, workdir := t!"/work",
    env := [] }

def anyCommand : Wire.Command :=
  ⟨[], [], none, none, none, false, false, 0⟩

def request (verb : String) (id fresh : Nat) (name : Text) (seed : Bool) :
    Except String Wire.Request :=
  match verb with
  | "list" => pure .list
  | "limits" => pure .limits
  | "create" => pure (.create anySpec [] seed)
  | "fork" => pure (.fork id name fresh)
  | "start" => pure (.start id [])
  | "stop" => pure (.stop id)
  | "freeze" => pure (.freeze id)
  | "thaw" => pure (.thaw id)
  | "remove" => pure (.remove id)
  | "status" => pure (.status id)
  | "access" => pure (.access id)
  | "logs" => pure (.logs id)
  | "stats" => pure (.stats id)
  | "wait" => pure (.wait id)
  | "events" => pure (.events id)
  | "snapshots" => pure (.snapshots id)
  | "exports" => pure (.exports id)
  | "exec" => pure (.exec id anyCommand)
  | "job" => pure (.job id 0 .list)
  | "dial" => pure (.dial id 0)
  | "snapshot" => pure (.snapshot id name)
  | "restore" => pure (.restore id name)
  | "snapshot-delete" => pure (.snapshotDelete id name)
  | "roots" => pure (.roots id [] [])
  | "attach" => pure (.attach id ⟨name, .host t!"/x", false, false⟩ false)
  | "detach" => pure (.detach id name)
  | "export" => pure (.export id name [])
  | "export-delete" => pure (.exportDelete id name)
  | "export-view" => pure (.exportView id name)
  | "configure" => pure (.configure id anySpec)
  | "allow" => pure (.allow id ⟨.internet, none, none⟩)
  | "deny" => pure (.deny id ⟨.internet, none, none⟩)
  | "share" => pure (.share id [])
  | "cache-clear" => pure (.cacheClear id)
  | "repair" => pure (.repair id)
  | other => throw s!"unknown verb {other}"

def run (j : Json) : Except String Json := do
  let verb ← j.getObjValAs? String "do"
  let id := fieldOr Nat j "sandbox" 0
  let active := fieldOr Bool j "active" false
  let effects ←
    if verb == "recovery" then pure (recovery id active)
    else do
      let request ← request verb id (fieldOr Nat j "fresh" 0) ((textOpt j "name").getD t!"x")
        (fieldOr Bool j "seed" false)
      pure (procedure ⟨active, fieldOr Nat j "fresh" 0⟩ request)
  return Json.mkObj [("effects", toJson (effects.map effectText))]

end Procedure

/-! ## `frame` and `reply`: the two byte formats

```text
frame input:  {"bytes": [N, ...]}
frame output: {"payload": [N, ...], "rest": [N, ...]} or {"state": "incomplete" | "tooLarge"}
              or, with {"encode": [N, ...]}, {"bytes": [N, ...]}

reply input:  {"bytes": [N, ...]}
reply output: {"reply": {"started": N} | {"exited": N} | {"signaled": N} | {"failed": N} | null,
               "exit": N}
```

`exit` is the CLI's exit status if these bytes were the last thing PID 1
sent. -/

namespace Frames

def frame (j : Json) : Except String Json := do
  match fieldOpt (List Nat) j "encode" with
  | some payload => return Json.mkObj [("bytes", toJson (Wire.encode payload))]
  | none =>
    match Wire.decode (← j.getObjValAs? (List Nat) "bytes") with
    | .frame payload rest => return Json.mkObj [("payload", toJson payload), ("rest", toJson rest)]
    | .incomplete => return Json.mkObj [("state", Json.str "incomplete")]
    | .tooLarge => return Json.mkObj [("state", Json.str "tooLarge")]

def reply (j : Json) : Except String Json := do
  let decoded := Init.Reply.decode (← j.getObjValAs? (List Nat) "bytes")
  let shown := match decoded with
    | some (.started job) => Json.mkObj [("started", toJson job)]
    | some (.exited code) => Json.mkObj [("exited", toJson code)]
    | some (.signaled signal) => Json.mkObj [("signaled", toJson signal)]
    | some (.failed reason) => Json.mkObj [("failed", toJson reason)]
    | none => Json.null
  return Json.mkObj [("reply", shown), ("exit", toJson (Init.exitStatus decoded))]

end Frames

/-! ## `proxy`: the Nix proxy's table

```text
input:  {"ops": [N, ...]}
output: {"classes": ["query" | "realize" | "settings" | "refuse", ...]}
``` -/

namespace ProxyTable

def run (j : Json) : Except String Json := do
  let classes := (← j.getObjValAs? (List Nat) "ops").map fun op =>
    match NixProxy.classify op with
    | .query => "query"
    | .realize => "realize"
    | .settings => "settings"
    | .refuse => "refuse"
  return Json.mkObj [("classes", toJson classes)]

end ProxyTable

/-! ## `tree`: what an export keeps

```text
input:  {"nodes": [{"kind": "directory" | "file" | "symlink" | "device" | "fifo" | "socket",
                    "mode": N}, ...],
         "names": [TEXT, ...]}
output: {"copied": [{"kind": KIND, "mode": N} | null, ...], "names": [BOOL, ...]}
```

Modes are numbers: `0o755` is 493. `names` says which entry names a seed
accepts. -/

namespace TreeCopy

open Tree

def parseNode (j : Json) : Except String Node := do
  match (← j.getObjValAs? String "kind") with
  | "directory" => pure .directory
  | "file" => return .file (← j.getObjValAs? Nat "mode")
  | "symlink" => pure .symlink
  | "device" => pure .device
  | "fifo" => pure .fifo
  | "socket" => pure .socket
  | other => throw s!"unknown kind {other}"

def copiedJson : Option Copied → Json
  | some (.directory mode) => Json.mkObj [("kind", Json.str "directory"), ("mode", toJson mode)]
  | some (.file mode) => Json.mkObj [("kind", Json.str "file"), ("mode", toJson mode)]
  | some .symlink => Json.mkObj [("kind", Json.str "symlink")]
  | none => Json.null

def run (j : Json) : Except String Json := do
  let nodes ← (items j "nodes").mapM parseNode
  return Json.mkObj [("copied", Json.arr (nodes.map fun node => copiedJson (exportNode node)).toArray),
    ("names", toJson ((textItems j "names").map validEntry))]

end TreeCopy

/-! ## `layout`: names and places

```text
input:  {"id": ID, "owner": UID, "name": NAME, "index": N}
output: an object with every path, unit, and interface name for that sandbox
```

`name` stands for a snapshot, export, secret, and socket name alike. -/

namespace Places

open Layout

def run (j : Json) : Except String Json := do
  let id ← j.getObjValAs? Nat "id"
  let name := (textOpt j "name").getD t!"name"
  let index := fieldOr Nat j "index" 0
  return Json.mkObj [
    ("sandboxDir", textJson (sandboxDir id)),
    ("lock", textJson (Item.path id .lock)),
    ("record", textJson (Item.path id .record)),
    ("spec", textJson (Item.path id .spec)),
    ("access", textJson (Item.path id .access)),
    ("upper", textJson (Item.path id .upper)),
    ("overlayWork", textJson (Item.path id .overlayWork)),
    ("work", textJson (Item.path id .work)),
    ("gcroots", textJson (Item.path id .gcroots)),
    ("snapshot", textJson (Item.path id (.snapshot name))),
    ("export", textJson (Item.path id (.exported name))),
    ("cache", textJson (Item.path id (.cache index))),
    ("runDir", textJson (runDir id)),
    ("root", textJson (Runtime.path id .root)),
    ("store", textJson (Runtime.path id .store)),
    ("mnt", textJson (Runtime.path id .mnt)),
    ("execSocket", textJson (Runtime.path id .execSocket)),
    ("nixSocket", textJson (Runtime.path id .nixSocket)),
    ("secret", textJson (Runtime.path id (.secret name))),
    ("socket", textJson (Runtime.path id (.socket name))),
    ("resolvConf", textJson (Runtime.path id .resolvConf)),
    ("netns", textJson (netns id)),
    ("view", textJson (view (fieldOr Nat j "owner" 0) id name)),
    ("unit", textJson (unit id)),
    ("publishUnit", textJson (publishUnit id index)),
    ("socketUnit", textJson (socketUnit id name)),
    ("proxyUnit", textJson (proxyUnit id)),
    ("interface", textJson (interface id)),
    ("egressChain", textJson (Firewall.egressChain id)),
    ("hostChain", textJson (Firewall.hostChain id))]

end Places

/-! ## `admit`: admission of a new sandbox

```text
input:  {"policy": POLICY, "existing": [{"owner": UID, "disk": BYTES}, ...],
         "requests": [{"owner": UID, "disk": BYTES}, ...]}
output: {"admitted": [BOOL, ...], "identities": [{"slot": N, "uidFirst": N, "uidLast": N,
                                                  "project": N, "address": ADDRESS}, ...],
         "gateway": ADDRESS}
```

Each request is decided against `existing` plus the requests admitted before
it. `identities` lists what each slot of the policy derives. -/

namespace Admission

def parseExisting (j : Json) : Except String Daemon.Existing := do
  return ⟨← j.getObjValAs? Nat "owner", ← j.getObjValAs? Nat "disk"⟩

def run (j : Json) : Except String Json := do
  let pol ← parsePolicy (← j.getObjVal? "policy")
  let existing ← (items j "existing").mapM parseExisting
  let requests ← (items j "requests").mapM parseExisting
  let (_, admitted) := requests.foldl (fun (state : List Daemon.Existing × Array Bool) request =>
    if Daemon.admit pol state.1 request.owner request.disk then
      (request :: state.1, state.2.push true)
    else (state.1, state.2.push false)) (existing, #[])
  let identities := (List.range pol.capacity).map fun slot =>
    Json.mkObj [("slot", toJson slot),
      ("uidFirst", toJson (Alloc.hostUid pol.uidBase slot 0)),
      ("uidLast", toJson (Alloc.hostUid pol.uidBase slot (Alloc.uidSpan - 1))),
      ("project", toJson (Alloc.projectId pol.projectBase slot)),
      ("address", textJson (Addr.dotted (pol.address slot)))]
  return Json.mkObj [("admitted", toJson admitted), ("identities", Json.arr identities.toArray),
    ("gateway", textJson (Addr.dotted pol.gateway))]

end Admission

/-! ## `environment`: a command's environment

```text
input:  {"spec": SPEC, "account": {"name": TEXT, "home": PATH, "shell": PATH},
         "env": [{"name": VAR, "value": TEXT}, ...], "tty": BOOL, "term": TEXT,
         "user": N, "group": N, "workdir": PATH}
output: {"env": [{"name": VAR, "value": TEXT} | {"name": VAR, "credential": NAME}, ...],
         "user": N, "group": N, "workdir": PATH}
``` -/

namespace Environment

def run (j : Json) : Except String Json := do
  let spec ← parseSpec (← j.getObjVal? "spec")
  let account ← j.getObjVal? "account"
  let command : Wire.Command :=
    ⟨[], ← (items j "env").mapM parseEnv, fieldOpt Nat j "user", fieldOpt Nat j "group",
      textOpt j "workdir", fieldOr Bool j "tty" false, false, 0⟩
  let env := Init.environment spec
    ⟨← textField account "name", ← textField account "home", ← textField account "shell"⟩
    command (textOpt j "term")
  let entries := env.map fun (name, value) =>
    Json.mkObj [("name", textJson name),
      match value with
      | .literal literal => ("value", textJson literal)
      | .credential secret => ("credential", textJson secret)]
  let (user, group) := Init.identity spec command
  return Json.mkObj [("env", Json.arr entries.toArray), ("user", toJson user),
    ("group", toJson group), ("workdir", textJson (Init.workdir spec command))]

end Environment

/-! ## `audit`: an audit record's journal fields

```text
input:  {"verb": VERB, "sandbox": ID, "peerUid": UID, "peerPid": PID, "result": RESULT,
         "created": ID, "detail": TEXT}
output: {"fields": [[NAME, VALUE], ...], "exit": N}
```

`sandbox`, `created`, and `detail` are optional. `exit` is the CLI's exit
status for the result. -/

namespace AuditRecord

def parseResult : String → Except String Wire.Result
  | "ok" => pure (.decided .ok)
  | "denied" => pure (.decided .denied)
  | "notFound" => pure (.decided .notFound)
  | "conflict" => pure (.decided .conflict)
  | "rejected" => pure (.decided .rejected)
  | "exhausted" => pure (.decided .exhausted)
  | "unavailable" => pure (.decided .unavailable)
  | "invalid" => pure .invalid
  | "refused" => pure .refused
  | "failed" => pure .failed
  | other => throw s!"unknown result {other}"

def run (j : Json) : Except String Json := do
  let result ← parseResult (← j.getObjValAs? String "result")
  let audit : Report.Audit :=
    ⟨← textField j "verb", fieldOpt Nat j "sandbox", ← j.getObjValAs? Nat "peerUid",
      ← j.getObjValAs? Nat "peerPid", result, fieldOpt Nat j "created", textOpt j "detail"⟩
  return Json.mkObj [
    ("fields", Json.arr (audit.fields.map fun (name, value) => textsJson [name, value]).toArray),
    ("exit", toJson result.exitCode)]

end AuditRecord

end Reference
