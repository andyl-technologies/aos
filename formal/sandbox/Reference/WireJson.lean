import Reference.Schema

/-!
# Requests as JSON

`parseRequest` is the schema of a request frame's payload: the object
`Wire` describes, field by field. Fields with a default may be absent.

```text
{"version": 1, "do": VERB, ...}

create           "spec": SPEC, "grants": [GRANT, ...] (default []), "seed": BOOL (default false)
fork             "sandbox": ID, "name": NAME
start            "sandbox": ID, "secrets": {NAME: BASE64, ...} (default {})
exec             "sandbox": ID, "argv": [TEXT, ...], "env": [{"name": VAR, "value": TEXT}, ...],
                 "user": N, "group": N, "workdir": PATH (each optional),
                 "tty": BOOL, "detach": BOOL (default false), "limit": BYTES (default Init.defaultLimit)
job              "sandbox": ID, "job": N, "action": "list" | "logs" | "wait" | {"kill": SIGNAL}
dial             "sandbox": ID, "port": N
snapshot, restore, snapshot-delete, detach, export-delete, export-view
                 "sandbox": ID, "name": NAME
export           "sandbox": ID, "name": NAME, "subpath": PATH (default "")
roots            "sandbox": ID, "add": [STORE-PATH, ...], "remove": [STORE-PATH, ...] (default [])
attach           "sandbox": ID, "attachment": ATTACHMENT, "replace": BOOL (default false)
configure        "sandbox": ID, "spec": SPEC
allow, deny      "sandbox": ID, "rule": ALLOW
share            "sandbox": ID, "grants": [GRANT, ...]
every other verb "sandbox": ID, except `list` and `limits`, which have no fields

GRANT: {"user": UID, "role": "viewer" | "operator"} | {"group": GID, "role": ...}
```

`SPEC`, `ATTACHMENT`, and `ALLOW` are as in `Reference.Schema`. The CLI
resolves user and group names to numbers before it sends a grant.

## Replies

```text
{"version": 1, "result": RESULT}
  with "invalid":  "problems": [{"problem": NAME, "subject": TEXT}, ...]
  with "refused":  "refusals": [{"refusal": NAME, "subject": TEXT}, ...]
  with "failed":   "step": TEXT, "message": TEXT
  with "ok":       create, fork: "sandbox": ID
                   list:         "sandboxes": [{"id", "name", "owner", "phase", "slot", "busy"}, ...]
                   status:       the fields of `Report.Status`, by name
                   limits:       the policy's ceilings, by `HostPolicy` field name
                   access:       "owner": UID, "grants": [GRANT, ...]
                   snapshots, exports: "names": [NAME, ...]
                   exec with detach: "job": N
                   wait:         "exited": N | "signaled": N
```

A phase is `stopped`, `running`, `frozen`, or `removed`.

## The `request` command

```text
input:  a request object
output: {"verb": VERB, "decision": "global" | "create" | "share" | OPERATION, "sandbox": ID}
     or {"result": "invalid"}
```

`decision` is what authorizes the request (`Wire.Request.kind`); `sandbox` is
absent for `global` and `create`. A payload that is not a request gets the
reply `invalid` and is audited with the verb `invalid`.
-/

open Lean Sandbox

namespace Reference.WireJson

def parseGrant (j : Json) : Except String Authz.Grant := do
  let share ← match (← j.getObjValAs? String "role") with
    | "viewer" => pure Authz.Share.viewer
    | "operator" => pure Authz.Share.operator
    | other => throw s!"unknown role {other}"
  match fieldOpt Nat j "user", fieldOpt Nat j "group" with
  | some uid, none => return ⟨.user uid, share⟩
  | none, some gid => return ⟨.group gid, share⟩
  | _, _ => throw "a grant names exactly one of user and group"

def parseAction (j : Json) : Except String Wire.JobAction :=
  match j with
  | .str "list" => pure .list
  | .str "logs" => pure .logs
  | .str "wait" => pure .wait
  | other => Wire.JobAction.kill <$> other.getObjValAs? Nat "kill"

def validExecEnvName (name : Text) : Bool :=
  !name.isEmpty &&
    decide (name.length ≤ 128) &&
    name.all fun c => c != '=' && c.toNat ≥ 32 && c.toNat != 127

def validExecEnvValue (value : Text) : Bool :=
  decide ((String.ofList value).utf8ByteSize ≤ 4096) &&
    value.all fun c => c.toNat != 0

def parseCommand (j : Json) : Except String Wire.Command := do
  let env ← (items j "env").mapM parseEnv
  if env.length > Spec.maxEnv then
    throw "too many environment entries"
  for (name, value) in env do
    if !validExecEnvName name then
      throw "invalid environment variable name"
    if !validExecEnvValue value then
      throw "invalid environment variable value"
  return {
    argv := textItems j "argv"
    env
    user := fieldOpt Nat j "user"
    group := fieldOpt Nat j "group"
    workdir := textOpt j "workdir"
    tty := fieldOr Bool j "tty" false
    detach := fieldOr Bool j "detach" false
    limit := fieldOr Nat j "limit" Init.defaultLimit
  }

/-- The names of the secrets a start supplies. -/
def suppliedNames (j : Json) : List Text :=
  match j.getObjVal? "secrets" with
  | .ok (.obj fields) => fields.toList.map fun (name, _) => text name
  | _ => []

def parseRequest (j : Json) : Except String Wire.Request := do
  if (← j.getObjValAs? Nat "version") != 1 then throw "unknown version"
  let verb ← j.getObjValAs? String "do"
  let id : Except String Nat := j.getObjValAs? Nat "sandbox"
  let name : Except String Text := textField j "name"
  match verb with
  | "list" => pure .list
  | "limits" => pure .limits
  | "create" =>
    return .create (← parseSpec (← j.getObjVal? "spec")) (← (items j "grants").mapM parseGrant)
      (fieldOr Bool j "seed" false)
  -- The child's identifier is the daemon's to choose (`Ids.take`).
  | "fork" => return .fork (← id) (← name) 0
  | "start" => return .start (← id) (suppliedNames j)
  | "stop" => .stop <$> id
  | "freeze" => .freeze <$> id
  | "thaw" => .thaw <$> id
  | "remove" => .remove <$> id
  | "status" => .status <$> id
  | "access" => .access <$> id
  | "logs" => .logs <$> id
  | "stats" => .stats <$> id
  | "wait" => .wait <$> id
  | "events" => .events <$> id
  | "snapshots" => .snapshots <$> id
  | "exports" => .exports <$> id
  | "sessions" => .sessions <$> id
  | "exec" => return .exec (← id) (← parseCommand j)
  | "job" => return .job (← id) (← j.getObjValAs? Nat "job") (← parseAction (← j.getObjVal? "action"))
  | "dial" => return .dial (← id) (← j.getObjValAs? Nat "port")
  | "snapshot" => return .snapshot (← id) (← name)
  | "snapshot-publish" => return .snapshotPublish (← id) (← name)
  | "restore" =>
    match textOpt j "name" with
    | some n => return .restore (← id) n
    | none =>
      match j.getObjVal? "from_terrane" with
      | .ok ft => return .restore (← id) (← textField ft "ref")
      | .error _ => throw "missing restore name or from_terrane"
  | "snapshot-delete" => return .snapshotDelete (← id) (← name)
  | "roots" => return .roots (← id) (textItems j "add") (textItems j "remove")
  | "attach" =>
    return .attach (← id) (← parseAttachment (← j.getObjVal? "attachment"))
      (fieldOr Bool j "replace" false)
  | "detach" => return .detach (← id) (← name)
  | "export" => return .export (← id) (← name) ((textOpt j "subpath").getD [])
  | "export-delete" => return .exportDelete (← id) (← name)
  | "export-view" => return .exportView (← id) (← name)
  | "configure" => return .configure (← id) (← parseSpec (← j.getObjVal? "spec"))
  | "allow" => return .allow (← id) (← parseAllow (← j.getObjVal? "rule"))
  | "deny" => return .deny (← id) (← parseAllow (← j.getObjVal? "rule"))
  | "share" => return .share (← id) (← (items j "grants").mapM parseGrant)
  | "cache-clear" => .cacheClear <$> id
  | "repair" => .repair <$> id
  | "config-sync" => .configSync <$> id
  | other => throw s!"unknown verb {other}"

def opName : Lifecycle.Op → String
  | .start => "start"
  | .stop => "stop"
  | .freeze => "freeze"
  | .thaw => "thaw"
  | .exec => "exec"
  | .snapshot => "snapshot"
  | .fork _ => "fork"
  | .restore => "restore"
  | .update => "update"
  | .view => "view"
  | .attach => "attach"
  | .detach => "detach"
  | .export => "export"
  | .configure => "configure"
  | .cacheClear => "cacheClear"
  | .dial => "dial"
  | .job => "job"
  | .prune => "prune"
  | .rules => "rules"
  | .remove => "remove"

def run (j : Json) : Except String Json :=
  match parseRequest j with
  -- Why a request is malformed is not part of the protocol: the reply is
  -- `invalid` whatever the reason.
  | .error _ => pure (Json.mkObj [("result", Json.str "invalid")])
  | .ok request =>
    let verb := ("verb", textJson request.verb)
    pure <| Json.mkObj <| match request.kind with
      | .global => [verb, ("decision", Json.str "global")]
      | .create => [verb, ("decision", Json.str "create")]
      | .share id => [verb, ("decision", Json.str "share"), ("sandbox", toJson id)]
      | .operate id op => [verb, ("decision", Json.str (opName op)), ("sandbox", toJson id)]

end Reference.WireJson
