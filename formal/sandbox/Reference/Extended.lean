import Lean.Data.Json
import Sandbox
import Reference.Json
import Reference.Schema

/-!
# Reference commands for extended model coverage

JSON translation for `programs`, `confine`, `disclosure`, `ids`, `report`,
`exports`, `layers`, `secrets`, `caches`, and `proxy-session`. Each command
computes its answer directly from proved `Sandbox.*` definitions.
-/

namespace Reference

open Lean Sandbox

/-! ## `programs`: the program, module, and vector-command table -/

namespace ProgramsCmd

open Programs

def identityJson : Identity → Json
  | .caller => Json.str "caller"
  | .root => Json.str "root"
  | .system user => Json.mkObj [("system", Json.str user)]
  | .payload => Json.str "payload"

def capabilityName : Capability → String
  | .hostRoot => "hostRoot"
  | .nftablesWrite => "nftablesWrite"
  | .storeMount => "storeMount"
  | .bindMount => "bindMount"
  | .rootfsWrite => "rootfsWrite"
  | .secretRead => "secretRead"
  | .auditWrite => "auditWrite"
  | .unitControl => "unitControl"
  | .nixDaemon => "nixDaemon"
  | .network => "network"

def programJson (p : Program) : Json :=
  Json.mkObj [
    ("name", Json.str p.name),
    ("role", Json.str p.role),
    ("identity", identityJson p.identity),
    ("modules", toJson p.modules),
    ("vectors", toJson p.vectors),
    ("denied", toJson (p.denied.map capabilityName))
  ]

def sortedStrings (xs : List String) : List String :=
  (xs.toArray.qsort (· < ·)).toList

def run (_j : Json) : Except String Json :=
  return Json.mkObj [
    ("programs", Json.arr (programs.map programJson).toArray),
    ("shared", toJson (sortedStrings shared)),
    ("modules", toJson (sortedStrings allModules)),
    ("commands", toJson (sortedStrings allCommands))
  ]

end ProgramsCmd

/-! ## `confine`: confinement profile and PID 1 hardening sequence -/

namespace ConfineCmd

open Confine

def ruleName : InitRule → String
  | .foreignAbi => "foreignAbi"
  | .netfilterSocket => "netfilterSocket"
  | .terminalInject => "terminalInject"
  | .cloneNamespace => "cloneNamespace"

def parseEvent (s : String) : Except String Event :=
  match s with
  | "harden" => pure .harden
  | "spawn" => pure .spawn
  | other => throw s!"unknown confine event {other}"

def run (j : Json) : Except String Json := do
  let mode ← j.getObjValAs? String "mode"
  match mode with
  | "profile" =>
    let pairJson := fun (k, v) => textsJson [k, v]
    return Json.mkObj [
      ("keptCaps", textsJson keptCaps),
      ("droppedCaps", textsJson droppedCaps),
      ("forbiddenCaps", textsJson forbiddenCaps),
      ("deniedSyscalls", textsJson deniedSyscalls),
      ("families", textsJson families),
      ("initRules", toJson (initRules.map ruleName)),
      ("devices", textsJson devices),
      ("hostSysctls", Json.arr (hostSysctls.map pairJson).toArray),
      ("guestSysctls", Json.arr (guestSysctls.map pairJson).toArray)
    ]
  | "init" =>
    let events ← (← j.getObjValAs? (List String) "events").mapM parseEvent
    let rec loop (st : Init) (idx : Nat) : List Event → Json
      | [] => Json.mkObj [("hardened", toJson st.hardened), ("spawned", toJson st.spawned)]
      | e :: es =>
        match Confine.step st e with
        | some st' => loop st' (idx + 1) es
        | none => Json.mkObj [("error", Json.str "refused"), ("step", toJson idx)]
    return loop ⟨false, 0⟩ 0 events
  | other => throw s!"unknown confine mode {other}"

end ConfineCmd

/-! ## `ids`: sequential identifier allocation -/

namespace IdsCmd

def run (j : Json) : Except String Json := do
  let start ← j.getObjValAs? Nat "start"
  let count ← j.getObjValAs? Nat "count"
  let rec loop (cur : Nat) : Nat → Array (Option Nat) → Nat × Array (Option Nat)
    | 0, acc => (cur, acc)
    | n + 1, acc =>
      match Ids.take cur with
      | some (id, next) => loop next n (acc.push (some id))
      | none => loop cur n (acc.push none)
  let (finalNext, taken) := loop start count #[]
  let takenJson := taken.map fun
    | some id => toJson id
    | none => Json.null
  return Json.mkObj [
    ("maxId", toJson Layout.maxId),
    ("taken", Json.arr takenJson),
    ("next", toJson finalNext)
  ]

end IdsCmd

/-! ## `report`: phase derivation, diskFull, journal matches, control frames, PTY check -/

namespace ReportCmd

def parseUnitState : String → Except String Report.UnitState
  | "absent" => pure .absent
  | "running" => pure .running
  | "frozen" => pure .frozen
  | other => throw s!"unknown unit state {other}"

def phaseName : Lifecycle.Phase → String
  | .stopped => "stopped"
  | .running => "running"
  | .frozen => "frozen"
  | .removed => "removed"

def run (j : Json) : Except String Json := do
  let kind ← j.getObjValAs? String "kind"
  match kind with
  | "phase" =>
    let cases ← j.getObjValAs? (List Json) "cases"
    let results ← cases.mapM fun c => do
      let dir ← c.getObjValAs? Bool "directory"
      let unit ← parseUnitState (← c.getObjValAs? String "unit")
      let ph := Report.phase dir unit
      return Json.mkObj [
        ("phase", Json.str (phaseName ph)),
        ("active", toJson (Lifecycle.active ph))
      ]
    return Json.mkObj [("results", Json.arr results.toArray)]
  | "matches" =>
    let id ← j.getObjValAs? Nat "id"
    let pairJson := fun (k, v) => textsJson [k, v]
    return Json.mkObj [
      ("trusted", Json.arr (Report.trustedMatch.map pairJson).toArray),
      ("console", pairJson (Report.consoleMatch id))
    ]
  | "control" =>
    let sig ← j.getObjValAs? Nat "signal"
    return Json.mkObj [
      ("bytes", toJson (Init.Control.signal sig).encode),
      ("allowed", toJson (Init.allowedSignals.contains sig))
    ]
  | "pty" =>
    let cases ← j.getObjValAs? (List Json) "cases"
    let results ← cases.mapM fun c => do
      let d : Init.Descriptor := ⟨
        ← c.getObjValAs? Bool "character",
        ← c.getObjValAs? Nat "major",
        ← c.getObjValAs? Nat "minor",
        ← c.getObjValAs? Nat "magic"
      ⟩
      return toJson (Init.acceptPty d)
    return Json.mkObj [("accepted", Json.arr results.toArray)]
  | other => throw s!"unknown report kind {other}"

end ReportCmd

/-! ## `disclosure`: multi-tenant list/status views and owner-filtered peer maps -/

namespace DisclosureCmd

open Authz Disclosure

def parsePhase : String → Except String Lifecycle.Phase
  | "stopped" => pure .stopped
  | "running" => pure .running
  | "frozen" => pure .frozen
  | "removed" => pure .removed
  | other => throw s!"unknown phase {other}"

def phaseName : Lifecycle.Phase → String
  | .stopped => "stopped"
  | .running => "running"
  | .frozen => "frozen"
  | .removed => "removed"

def parseShare : String → Except String Share
  | "viewer" => pure .viewer
  | "operator" => pure .operator
  | other => throw s!"unknown share {other}"

def parseGrant (j : Json) : Except String Grant := do
  let share ← parseShare (← j.getObjValAs? String "role")
  match fieldOpt Nat j "user", fieldOpt Nat j "group" with
  | some uid, none => return ⟨.user uid, share⟩
  | none, some gid => return ⟨.group gid, share⟩
  | _, _ => throw "grant needs user or group"

def run (j : Json) : Except String Json := do
  let polObj ← j.getObjVal? "policy"
  let pol : Policy := ⟨
    ← polObj.getObjValAs? Nat "users",
    ← polObj.getObjValAs? Nat "admins",
    ← polObj.getObjValAs? Nat "sandboxUids"
  ⟩
  let peerObj ← j.getObjVal? "peer"
  let peer : Peer := ⟨← peerObj.getObjValAs? Nat "uid", ← peerObj.getObjValAs? (List Nat) "groups"⟩
  let rows ← (← j.getObjValAs? (List Json) "sandboxes").mapM fun s => do
    let id ← s.getObjValAs? Nat "id"
    let owner ← s.getObjValAs? Nat "owner"
    let ph ← parsePhase (← s.getObjValAs? String "phase")
    let grants ← (items s "access").mapM parseGrant
    let addr := fieldOpt Nat s "address"
    return (id, (⟨owner, ph, grants⟩ : Record), addr)
  let reg : Registry := fun id => (rows.find? fun r => r.1 == id).map fun r => r.2.1
  let ids ← j.getObjValAs? (List Nat) "queryIds"
  let listed := (listView pol peer reg ids).map fun (id, rec) =>
    Json.mkObj [("id", toJson id), ("owner", toJson rec.owner), ("phase", Json.str (phaseName rec.phase))]
  let statuses := ids.map fun id =>
    match statusView pol peer reg id with
    | .visible rec =>
      Json.mkObj [("id", toJson id), ("status", Json.str "visible"),
        ("owner", toJson rec.owner), ("phase", Json.str (phaseName rec.phase))]
    | .denied => Json.mkObj [("id", toJson id), ("status", Json.str "denied")]
    | .notFound => Json.mkObj [("id", toJson id), ("status", Json.str "notFound")]
  let ownerOf : Nat → Option Nat := fun id => (rows.find? fun r => r.1 == id).map fun r => r.2.1.owner
  let addrOf : Nat → Option Nat := fun id => (rows.find? fun r => r.1 == id).bind fun r => r.2.2
  let peers := ids.filterMap fun id =>
    (ownerPeers ownerOf addrOf peer.uid id).map fun a =>
      Json.mkObj [("id", toJson id), ("address", toJson a)]
  return Json.mkObj [
    ("list", Json.arr listed.toArray),
    ("status", Json.arr statuses.toArray),
    ("ownerPeers", Json.arr peers.toArray)
  ]

end DisclosureCmd

/-! ## `exports`: export publication, attachment, retraction, and removal invariants -/

namespace ExportsCmd

open Exports

def parseOp (j : Json) : Except String (Op String) := do
  match (← j.getObjValAs? String "do") with
  | "publish" =>
    return .publish (← j.getObjValAs? Nat "id") (← j.getObjValAs? Nat "name") (← j.getObjValAs? String "tree")
  | "retract" => return .retract (← j.getObjValAs? Nat "id") (← j.getObjValAs? Nat "name")
  | "attach" =>
    return .attach (← j.getObjValAs? Nat "consumer") ⟨← j.getObjValAs? Nat "exporter", ← j.getObjValAs? Nat "name"⟩
  | "detach" =>
    return .detach (← j.getObjValAs? Nat "consumer") ⟨← j.getObjValAs? Nat "exporter", ← j.getObjValAs? Nat "name"⟩
  | "remove" => return .remove (← j.getObjValAs? Nat "id")
  | other => throw s!"unknown export op {other}"

def run (j : Json) : Except String Json := do
  let ownersList ← (← j.getObjValAs? (List Json) "owners").mapM fun o => do
    return (← o.getObjValAs? Nat "id", ← o.getObjValAs? Nat "owner")
  let init : World String := {
    owner := fun id => (ownersList.find? fun e => e.1 == id).map (·.2)
    exports := fun _ _ => none
    attached := []
  }
  let ops ← (← j.getObjValAs? (List Json) "ops").mapM parseOp
  let rec loop (w : World String) (results : Array String) : List (Op String) → World String × Array String
    | [] => (w, results)
    | op :: rest =>
      match Exports.step w op with
      | some w' => loop w' (results.push "ok") rest
      | none => loop w (results.push "rejected") rest
  let (finalW, results) := loop init #[] ops
  let attachedJson := finalW.attached.map fun (consumer, ref) =>
    Json.mkObj [("consumer", toJson consumer), ("exporter", toJson ref.exporter), ("name", toJson ref.name)]
  return Json.mkObj [
    ("results", toJson results),
    ("attached", Json.arr attachedJson.toArray)
  ]

end ExportsCmd

/-! ## `layers`: writable layers, snapshots, restores, forks, and root pinning -/

namespace LayersCmd

open Layers

def parseOp (j : Json) : Except String (Op String String) := do
  match (← j.getObjValAs? String "do") with
  | "write" => return .write (← j.getObjValAs? String "upper")
  | "setRoots" => return .setRoots (← j.getObjValAs? (List String) "roots")
  | "snapshot" => return .snapshot (← j.getObjValAs? Nat "name")
  | "restore" => return .restore (← j.getObjValAs? Nat "name")
  | "discard" => return .discard (← j.getObjValAs? Nat "name")
  | other => throw s!"unknown layers op {other}"

def run (j : Json) : Except String Json := do
  let base ← j.getObjValAs? String "base"
  let seeded ← j.getObjValAs? String "seeded"
  let ops ← (← j.getObjValAs? (List Json) "ops").mapM parseOp
  let snapNames ← j.getObjValAs? (List Nat) "checkSnapshots"
  let init := Layers.create base seeded
  let rec loop (b : Box String String) (results : Array String) : List (Op String String) → Box String String × Array String
    | [] => (b, results)
    | op :: rest =>
      match Layers.step b op with
      | some b' => loop b' (results.push "ok") rest
      | none => loop b (results.push "rejected") rest
  let (finalB, results) := loop init #[] ops
  let forked := Layers.fork finalB
  let liveSnaps := snapNames.filter fun n => (finalB.snapshots n).isSome
  return Json.mkObj [
    ("results", toJson results),
    ("base", Json.str finalB.base),
    ("upper", Json.str finalB.image.upper),
    ("roots", toJson finalB.image.roots),
    ("snapshots", toJson liveSnaps),
    ("forkUpper", Json.str forked.image.upper),
    ("forkRoots", toJson forked.image.roots)
  ]

end LayersCmd

/-! ## `secrets`: secret resolution, foreign-fork stripping, and lifetime clearing -/

namespace SecretsCmd

open Secrets

def parseRef (j : Json) : Except String Ref := do
  let name ← j.getObjValAs? Nat "name"
  match (← j.getObjValAs? String "source") with
  | "file" => return ⟨name, .file (← j.getObjValAs? Nat "path")⟩
  | "supplied" => return ⟨name, .supplied⟩
  | other => throw s!"unknown secret source {other}"

def phaseName : Lifecycle.Phase → String
  | .stopped => "stopped"
  | .running => "running"
  | .frozen => "frozen"
  | .removed => "removed"

def run (j : Json) : Except String Json := do
  let owner ← j.getObjValAs? Nat "owner"
  let forkPeer ← j.getObjValAs? Nat "forkPeer"
  let refs ← (← j.getObjValAs? (List Json) "refs").mapM parseRef
  let filesList ← (← j.getObjValAs? (List Json) "files").mapM fun f => do
    return (← f.getObjValAs? Nat "path", ← f.getObjValAs? (List Nat) "readers",
      ← f.getObjValAs? String "value")
  let suppliedList ← (← j.getObjValAs? (List Json) "supplied").mapM fun s => do
    return (← s.getObjValAs? Nat "name", ← s.getObjValAs? String "value")
  let world : World String := {
    may := fun u path =>
      match filesList.find? fun f => f.1 == path with
      | some (_, readers, _) => readers.contains u
      | none => false
    files := fun path =>
      match filesList.find? fun f => f.1 == path with
      | some (_, _, val) => val
      | none => ""
  }
  let suppliedFn : Nat → Option String := fun n => (suppliedList.find? fun s => s.1 == n).map (·.2)
  let resolved := Secrets.start world owner suppliedFn refs
  let resolvedJson := match resolved with
    | none => Json.null
    | some vals => Json.arr (vals.map fun (n, v) => Json.mkObj [("name", toJson n), ("value", Json.str v)]).toArray
  let forkedNames := (Secrets.forkRefs forkPeer owner refs).map (·.name)
  let events ← j.getObjValAs? (List String) "events"
  let initVals := resolved.getD []
  let rec runEvents (st : Secrets.State String) (idx : Nat) : List String → Json
    | [] =>
      Json.mkObj [
        ("phase", Json.str (phaseName st.phase)),
        ("deliveredCount", toJson st.delivered.length)
      ]
    | ev :: rest =>
      let event? : Option (Secrets.Event String) :=
        match ev with
        | "start" => some (.start initVals)
        | "stop" => some .stop
        | "freeze" => some .freeze
        | "thaw" => some .thaw
        | "exit" => some .exit
        | "boot" => some .boot
        | _ => none
      match event?.bind (Secrets.step st) with
      | some st' => runEvents st' (idx + 1) rest
      | none => Json.mkObj [("error", Json.str "refused"), ("step", toJson idx)]
  return Json.mkObj [
    ("resolved", resolvedJson),
    ("forkedRefNames", toJson forkedNames),
    ("lifetime", runEvents ⟨.stopped, []⟩ 0 events)
  ]

end SecretsCmd

/-! ## `caches`: multi-sandbox isolated cache pool over shared seeds -/

namespace CachesCmd

open Caches

def writerJson : Option Writer → Json
  | none => Json.null
  | some (.host uid) => Json.mkObj [("host", toJson uid)]
  | some (.sandbox id) => Json.mkObj [("sandbox", toJson id)]

def run (j : Json) : Except String Json := do
  let seedEntries ← (← j.getObjValAs? (List Json) "seedEntries").mapM fun s => do
    return (← s.getObjValAs? Nat "seed", ← s.getObjValAs? Nat "key", ← s.getObjValAs? Nat "hostUid")
  let seedMap ← (← j.getObjValAs? (List Json) "sandboxes").mapM fun s => do
    return (← s.getObjValAs? Nat "id", fieldOpt Nat s "seed")
  let initPool : Pool := {
    seeds := fun sid key =>
      (seedEntries.find? fun e => e.1 == sid && e.2.1 == key).map fun e => .host e.2.2
    seedOf := fun id => (seedMap.find? fun s => s.1 == id).bind (·.2)
    priv := fun _ _ => none
  }
  let ops ← j.getObjValAs? (List Json) "ops"
  let finalPool ← ops.foldlM (fun pool op => do
    match (← op.getObjValAs? String "do") with
    | "write" => return pool.write (← op.getObjValAs? Nat "id") (← op.getObjValAs? Nat "key")
    | "clear" => return pool.clear (← op.getObjValAs? Nat "id")
    | other => throw s!"unknown caches op {other}") initPool
  let queries ← (← j.getObjValAs? (List Json) "queries").mapM fun q => do
    let id ← q.getObjValAs? Nat "id"
    let key ← q.getObjValAs? Nat "key"
    return Json.mkObj [("id", toJson id), ("key", toJson key), ("writer", writerJson (finalPool.view id key))]
  return Json.mkObj [("views", Json.arr queries.toArray)]

end CachesCmd

/-! ## `nesting`: hierarchical nested sandbox attenuation checks

```text
input:  {"parentSpec": SPEC,
         "parentNesting": {"maxDepth": N, "maxChildren": N, "diskPool": BYTES},
         "parentDomain": DOMAIN,
         "activeChildren": N,
         "usedDisk": BYTES,
         "childSpec": SPEC,
         "childNesting": {"maxDepth": N, "maxChildren": N, "diskPool": BYTES},
         "childDomain": DOMAIN}
output: {"childAttenuated": BOOL,
         "domainAllowed": BOOL,
         "childHostAuthorityFree": BOOL,
         "networkAttenuated": BOOL}
```
-/

namespace NestingCmd

open Nesting

def parseNestingPolicy (j : Json) : Except String NestingPolicy := do
  return {
    maxDepth := ← j.getObjValAs? Nat "maxDepth"
    maxChildren := ← j.getObjValAs? Nat "maxChildren"
    diskPool := ← j.getObjValAs? Nat "diskPool"
    buildBroker := fieldOr Bool j "buildBroker" false
  }

def run (j : Json) : Except String Json := do
  let parentSpec ← parseSpec (← j.getObjVal? "parentSpec")
  let parentNesting ← parseNestingPolicy (← j.getObjVal? "parentNesting")
  let parentDomain ← j.getObjValAs? String "parentDomain"
  let activeChildren ← j.getObjValAs? Nat "activeChildren"
  let usedDisk ← j.getObjValAs? Nat "usedDisk"
  let childSpec ← parseSpec (← j.getObjVal? "childSpec")
  let childNesting ← parseNestingPolicy (← j.getObjVal? "childNesting")
  let childDomain ← j.getObjValAs? String "childDomain"
  return Json.mkObj [
    ("childAttenuated", toJson (childAttenuated parentSpec parentNesting parentDomain
      activeChildren usedDisk childSpec childNesting childDomain)),
    ("domainAllowed", toJson (domainAllowed parentDomain childDomain)),
    ("childHostAuthorityFree", toJson (childHostAuthorityFree childSpec)),
    ("networkAttenuated", toJson (networkAttenuated parentSpec.network childSpec.network))
  ]

end NestingCmd

/-! ## `net-proxy`: shared host network proxy policy checks (`Sandbox.NetProxy`) -/

namespace NetProxyCmd

open NetProxy

def parseHostPattern (j : Json) : Except String HostPattern := do
  match (← j.getObjValAs? String "kind") with
  | "exact" => return .exact (← j.getObjValAs? String "value")
  | "wildcard" => return .wildcard (← j.getObjValAs? String "value")
  | other => throw s!"unknown hostPattern kind {other}"

def parseIpAddr (j : Json) : Except String IpAddr := do
  match (← j.getObjValAs? String "family") with
  | "v4" =>
    match Addr.dotted? (← j.getObjValAs? String "addr").toList with
    | some a => return .v4 a
    | none => throw "invalid IPv4 address"
  | "v4mapped" =>
    match Addr.dotted? (← j.getObjValAs? String "addr").toList with
    | some a => return mkIpv4Mapped a
    | none => throw "invalid IPv4-mapped address"
  | "v6" =>
    let segs ← j.getObjValAs? (List Nat) "segments"
    match segs with
    | [s0, s1, s2, s3, s4, s5, s6, s7] => return .v6 s0 s1 s2 s3 s4 s5 s6 s7
    | _ => throw "v6 segments must have length 8"
  | other => throw s!"unknown ip family {other}"

def parseScheme (s : String) : Except String Scheme :=
  match s with
  | "https" => return .https
  | "http" => return .http
  | other => throw s!"unknown scheme {other}"

def parseMode (j : Json) : Except String FetchEgressMode := do
  match (← j.getObjValAs? String "kind") with
  | "cacheOnly" => return .cacheOnly
  | "mirrorByHash" => return .mirrorByHash
  | "attenuatedNetwork" =>
    return .attenuatedNetwork (← j.getObjValAs? Bool "allowTaintedExplicitCidr")
  | other => throw s!"unknown fetch mode {other}"

def netJson (net : Spec.Network) : Json :=
  Json.mkObj [
    ("dns", toJson net.dns),
    ("allowCount", toJson net.allow.length),
    ("publishCount", toJson net.publish.length),
    ("hasInternet", toJson (net.allow.any fun r => match r.target with | .internet => true | _ => false)),
    ("hasCidr", toJson (net.allow.any fun r => match r.target with | .cidr _ => true | _ => false))
  ]

def run (j : Json) : Except String Json := do
  match (← j.getObjValAs? String "op") with
  | "soMark" =>
    let id ← j.getObjValAs? Nat "sandboxId"
    let rawMark ← j.getObjValAs? Nat "rawMark"
    let enc := encodeSoMark? id
    return Json.mkObj [
      ("encoded", match enc with | none => Json.null | some m => toJson m),
      ("decodedEncoded", match enc.bind decodeSoMark? with | none => Json.null | some d => toJson d),
      ("decodedRaw", match decodeSoMark? rawMark with | none => Json.null | some d => toJson d)
    ]
  | "hostPatterns" =>
    let parent ← (← j.getObjValAs? (List Json) "parent").mapM parseHostPattern
    let child ← (← j.getObjValAs? (List Json) "child").mapM parseHostPattern
    let hosts ← j.getObjValAs? (List String) "hosts"
    let hostMatches := hosts.map fun h =>
      Json.mkObj [
        ("host", toJson h),
        ("parentMatches", toJson (parent.any (·.matches h))),
        ("childMatches", toJson (child.any (·.matches h)))
      ]
    return Json.mkObj [
      ("attenuated", toJson (hostPatternsAttenuated parent child)),
      ("matches", Json.arr hostMatches.toArray)
    ]
  | "ipCheck" =>
    let net ← parseNetwork (← j.getObjVal? "network")
    let domain ← j.getObjValAs? String "domain"
    let allowV6 ← j.getObjValAs? Bool "allowIpv6"
    let cases ← (← j.getObjValAs? (List Json) "cases").mapM fun c => do
      let ip ← parseIpAddr (← c.getObjVal? "ip")
      let port ← c.getObjValAs? Nat "port"
      return Json.mkObj [
        ("allowed", toJson (authorizeResolvedAddr net domain ip port allowV6))
      ]
    return Json.mkObj [("results", Json.arr cases.toArray)]
  | "attenuate" =>
    let parentNet ← parseNetwork (← j.getObjVal? "parentNetwork")
    let allowNet ← j.getObjValAs? Bool "allowNet"
    let isEligible ← j.getObjValAs? Bool "isEligible"
    let domain ← j.getObjValAs? String "domain"
    let out := attenuateProxyNetwork parentNet allowNet isEligible domain
    return Json.mkObj [
      ("network", netJson out),
      ("refinesParent", toJson (Nesting.networkAttenuated parentNet out))
    ]
  | "connect" =>
    let net ← parseNetwork (← j.getObjVal? "network")
    let hosts ← (← j.getObjValAs? (List Json) "hosts").mapM parseHostPattern
    let pol : ConnectPolicy := {
      connectAllowed := ← j.getObjValAs? Bool "connectAllowed"
      requireSniMatch := ← j.getObjValAs? Bool "requireSniMatch"
      hosts := hosts
      network := net
      domain := ← j.getObjValAs? String "domain"
      allowTaintedExplicitCidr := ← j.getObjValAs? Bool "allowTaintedExplicitCidr"
    }
    let host ← j.getObjValAs? String "host"
    let port ← j.getObjValAs? Nat "port"
    let isIp ← j.getObjValAs? Bool "isIpLiteral"
    let sni := fieldOpt String j "observedSni"
    return Json.mkObj [
      ("authorized", toJson (authorizeConnect pol host port isIp sni))
    ]
  | "fetch" =>
    let mode ← parseMode (← j.getObjVal? "mode")
    let allowFetch ← j.getObjValAs? Bool "allowFetchNet"
    let net ← parseNetwork (← j.getObjVal? "network")
    let domain ← j.getObjValAs? String "domain"
    let isIp ← j.getObjValAs? Bool "isIpLiteral"
    let url ← j.getObjValAs? String "guestUrl"
    let fromS ← parseScheme (← j.getObjValAs? String "fromScheme")
    let toS ← parseScheme (← j.getObjValAs? String "toScheme")
    let allowHttp ← j.getObjValAs? Bool "allowHttp"
    return Json.mkObj [
      ("urlAuthorized", toJson (authorizeArbitraryUrl mode allowFetch net domain isIp)),
      ("redirectAllowed", toJson (redirectSchemeAllowed fromS toS allowHttp)),
      ("singleflightRoute", toJson (singleflightRoute mode url))
    ]
  | other => throw s!"unknown net-proxy op {other}"

end NetProxyCmd

end Reference
