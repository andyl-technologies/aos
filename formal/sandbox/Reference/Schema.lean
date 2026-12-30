import Reference.Json

/-!
# The JSON schemas

The readers here are the schemas of the two JSON files an administrator or
the daemon writes, and of the same objects on the wire.

## A spec: `spec.json`, and `spec` in a request

```text
{"version": 1,                         required
 "name": NAME,                         required
 "base": STORE-PATH,                   required
 "store": "closure" | "open",          default "closure"
 "roots": [STORE-PATH, ...],           default []
 "limits": {"memory": BYTES, "cpu": PERCENT, "tasks": N, "disk": BYTES},   required
 "fuse": BOOL,                         default false
 "network": {"dns": BOOL,              default false
             "allow": [ALLOW, ...],    default []
             "publish": [{"hostAddress": ADDRESS, "hostPort": N, "sandboxPort": N}, ...]},
 "attachments": [{"name": NAME, "host": PATH, "write": BOOL}
                 | {"name": NAME, "export": {"sandbox": ID, "name": NAME}}, ...],
 "secrets": [{"name": NAME, "file": PATH, "env": VAR} | {"name": NAME, "env": VAR}, ...],
 "sockets": [{"name": NAME, "path": PATH, "env": VAR}, ...],
 "caches": [{"path": PATH, "seed": PATH}, ...],
 "user": N, "group": N,                default 0
 "workdir": PATH,                      default "/work"
 "env": [{"name": VAR, "value": TEXT}, ...]}

ALLOW: {"to": "internet"} | {"to": "cidr", "range": RANGE} | {"to": "sandbox", "sandbox": ID}
       each with optional "port": N and "proto": "tcp" | "udp"
```

A secret without `file` is supplied with each start. `env` and `seed` are
optional wherever they appear. `ADDRESS` is a dotted quad and `RANGE` is
`ADDRESS/BITS`.

## The host policy: `/etc/aos/sandbox/policy.json`

Every field of `HostPolicy.HostPolicy` by name, all required. `subnet` and
each of `destinations` is a `RANGE`. A root is a path, or `"~"` for the
owner's home directory.

A reader ignores a field it does not know.
-/

open Lean Sandbox

namespace Reference

def parseAddress (j : Json) (key : String) : Except String Nat := do
  let raw ← j.getObjValAs? String key
  match Addr.dotted? (text raw) with
  | some address => pure address
  | none => throw s!"{key}: not an address: {raw}"

def parseRange (raw : String) : Except String Addr.Cidr :=
  match Addr.Cidr.parse? (text raw) with
  | some range => pure range
  | none => throw s!"not an address range: {raw}"

def parseAllow (j : Json) : Except String Spec.Allow := do
  let target ← match (← j.getObjValAs? String "to") with
    | "internet" => pure Spec.Target.internet
    | "cidr" => Spec.Target.cidr <$> (parseRange (← j.getObjValAs? String "range"))
    | "sandbox" => Spec.Target.sandbox <$> j.getObjValAs? Nat "sandbox"
    | other => throw s!"unknown target {other}"
  let proto ← match fieldOpt String j "proto" with
    | none => pure none
    | some "tcp" => pure (some Spec.Proto.tcp)
    | some "udp" => pure (some Spec.Proto.udp)
    | some other => throw s!"unknown protocol {other}"
  return ⟨target, fieldOpt Nat j "port", proto⟩

def parsePublish (j : Json) : Except String Spec.Publish := do
  return ⟨← parseAddress j "hostAddress", ← j.getObjValAs? Nat "hostPort",
    ← j.getObjValAs? Nat "sandboxPort"⟩

def parseNetwork (j : Json) : Except String Spec.Network := do
  return ⟨fieldOr Bool j "dns" false, ← (items j "allow").mapM parseAllow,
    ← (items j "publish").mapM parsePublish, textItems j "hostAllowlist",
    fieldOr Bool j "proxyOnly" false⟩

def parseAttachment (j : Json) : Except String Spec.Attachment := do
  let name ← textField j "name"
  let noexec := fieldOr Bool j "noexec" false
  let write := fieldOr Bool j "write" false
  match j.getObjVal? "export" with
  | .ok exported =>
    return ⟨name, .export (← exported.getObjValAs? Nat "sandbox") (← textField exported "name"),
      write, noexec⟩
  | .error _ =>
    match j.getObjVal? "terrane" with
    | .ok _ =>
      let ref ← textField j "terrane"
      let domain := (textOpt j "domain").getD t!"public"
      let subpath := (textOpt j "subpath").getD []
      let follow := fieldOr Bool j "follow" false
      return ⟨name, .terrane ref domain subpath follow, write, noexec⟩
    | .error _ => return ⟨name, .host (← textField j "host"), write, noexec⟩

def parseSecret (j : Json) : Except String Spec.Secret := do
  let source := match textOpt j "file" with
    | some path => Spec.SecretSource.file path
    | none => .supplied
  return ⟨← textField j "name", source, textOpt j "env"⟩

def parseSocket (j : Json) : Except String Spec.Socket := do
  return ⟨← textField j "name", ← textField j "path", textOpt j "env"⟩

def parseCache (j : Json) : Except String Spec.Cache := do
  return ⟨← textField j "path", textOpt j "seed"⟩

def parseEnv (j : Json) : Except String (Text × Text) := do
  return (← textField j "name", ← textField j "value")

def parseSpec (j : Json) : Except String Spec.Spec := do
  let limits ← j.getObjVal? "limits"
  let network ← match j.getObjVal? "network" with
    | .ok network => parseNetwork network
    | .error _ => pure ⟨false, [], [], [], false⟩
  let initMode ← match fieldOpt String j "initMode" with
    | none | some "systemd" => pure Spec.InitMode.systemd
    | some "ephemeral" => pure Spec.InitMode.ephemeral
    | some other => throw s!"unknown initMode {other}"
  let (nestingMaxDepth, nestingBuildBroker, nestingParent) :=
    match j.getObjVal? "nesting" with
    | .ok nj =>
      (fieldOr Nat nj "maxDepth" 0,
       fieldOr Bool nj "buildBroker" false,
       fieldOpt Nat nj "parent")
    | .error _ => (0, false, none)
  return {
    version := ← j.getObjValAs? Nat "version"
    name := ← textField j "name"
    base := ← textField j "base"
    roots := textItems j "roots"
    limits := ⟨← limits.getObjValAs? Nat "memory", ← limits.getObjValAs? Nat "cpu",
      ← limits.getObjValAs? Nat "tasks", ← limits.getObjValAs? Nat "disk"⟩
    fuse := fieldOr Bool j "fuse" false
    kvm := fieldOr Bool j "kvm" false
    network
    attachments := ← (items j "attachments").mapM parseAttachment
    secrets := ← (items j "secrets").mapM parseSecret
    sockets := ← (items j "sockets").mapM parseSocket
    caches := ← (items j "caches").mapM parseCache
    user := fieldOr Nat j "user" 0
    group := fieldOr Nat j "group" 0
    workdir := (textOpt j "workdir").getD t!"/work"
    env := ← (items j "env").mapM parseEnv
    initMode
    nestingMaxDepth
    nestingBuildBroker
    nestingParent
  }

def parseRoots (j : Json) (key : String) : List HostPolicy.Root :=
  (textItems j key).map fun root => if root = t!"~" then .home else .path root

def parsePolicy (j : Json) : Except String HostPolicy.HostPolicy := do
  return {
    users := ← j.getObjValAs? Nat "users"
    admins := ← j.getObjValAs? Nat "admins"
    uidBase := ← j.getObjValAs? Nat "uidBase"
    projectBase := ← j.getObjValAs? Nat "projectBase"
    subnet := ← parseRange (← j.getObjValAs? String "subnet")
    capacity := ← j.getObjValAs? Nat "capacity"
    pool := ← j.getObjValAs? Nat "pool"
    maxPerUser := ← j.getObjValAs? Nat "maxPerUser"
    maxDisk := ← j.getObjValAs? Nat "maxDisk"
    maxMemory := ← j.getObjValAs? Nat "maxMemory"
    maxCpu := ← j.getObjValAs? Nat "maxCpu"
    maxTasks := ← j.getObjValAs? Nat "maxTasks"
    bases := textItems j "bases"
    attachRoots := parseRoots j "attachRoots"
    secretRoots := parseRoots j "secretRoots"
    socketRoots := parseRoots j "socketRoots"
    destinations := ← (fieldOr (List String) j "destinations" []).mapM parseRange
    internet := ← j.getObjValAs? Bool "internet"
    publishLow := ← j.getObjValAs? Nat "publishLow"
    publishHigh := ← j.getObjValAs? Nat "publishHigh"
    init := ← textField j "init"
    terraneEnabled := match j.getObjVal? "terrane" with
      | .ok t => fieldOr Bool t "enabled" false
      | .error _ => false
    terraneDomains := match j.getObjVal? "terrane" with
      | .ok t => textItems t "domains"
      | .error _ => []
    terraneStore := match j.getObjVal? "terrane" with
      | .ok t => (textOpt t "store").getD []
      | .error _ => []
    terraneIpcDir := match j.getObjVal? "terrane" with
      | .ok t => (textOpt t "ipcDir").getD t!"/run/terrane"
      | .error _ => t!"/run/terrane"
    terraneIssuers := match j.getObjVal? "terrane" with
      | .ok t => textItems t "issuers"
      | .error _ => []
    hostRegistry := textOpt j "hostRegistry"
    allowKvm := fieldOr Bool j "allowKvm" false
    rootExemptFromMaxPerUser := fieldOr Bool j "rootExemptFromMaxPerUser" false
  }

end Reference
