import Sandbox.Spec
import Sandbox.Authz

/-!
# The daemon protocol

`aos-sandbox` talks to `aos-sandboxd` over the Unix stream socket
`Layout.daemonSocket`. A connection carries one request and one reply.

## Framing

A message is a four-byte big-endian length followed by that many bytes of
UTF-8 JSON (`encode`). The daemon reads one frame, and closes the connection
without replying if the length exceeds `maxFrame` (`decode`). It never reads
past the frame before it has authorized the request.

## Requests

A request is a JSON object: `"version": 1`, `"do"` holding `Request.verb`,
and the fields below. A sandbox is always named by its identifier in
`"sandbox"`; the CLI resolves a name to an identifier with `list` first
(`Cli`). The daemon takes the client's identity from `SO_PEERCRED` and from
nothing in the request.

| `do` | Fields | Operation |
| --- | --- | --- |
| `list` | | |
| `limits` | | |
| `create` | `spec`, `grants`, `seed` | create |
| `fork` | `sandbox`, `name` | fork |
| `start` | `sandbox`, `secrets` (name to base64 value) | start |
| `stop`, `freeze`, `thaw`, `remove` | `sandbox` | the same |
| `status`, `access`, `logs`, `stats`, `wait`, `snapshots`, `exports`, `sessions`, `events` | `sandbox` | view |
| `exec` | `sandbox`, `argv`, `env`, `user`, `group`, `workdir`, `tty`, `detach`, `limit` | exec |
| `job` | `sandbox`, `job`, `action` | job |
| `dial` | `sandbox`, `port` | dial |
| `snapshot` | `sandbox`, `name` | snapshot |
| `restore` | `sandbox`, `name` | restore |
| `snapshot-delete` | `sandbox`, `name` | prune |
| `roots` | `sandbox`, `add`, `remove` | update |
| `attach` | `sandbox`, `attachment`, `replace` | attach |
| `detach` | `sandbox`, `name` | detach |
| `export` | `sandbox`, `name`, `subpath` | export |
| `export-delete` | `sandbox`, `name` | prune |
| `export-view` | `sandbox`, `name` | view |
| `configure` | `sandbox`, `spec` | configure |
| `config-sync` | `sandbox`, `config_modules`, `clear` | update |
| `allow`, `deny` | `sandbox`, `rule` | rules |
| `share` | `sandbox`, `grants` | (owner only) |
| `cache-clear` | `sandbox` | cacheClear |
| `repair` | `sandbox` | stop |

`Request.kind` is this table. Every request that names a sandbox is decided
by `Authz.dispatch` on its operation, so the role it needs is
`Authz.required` of that operation and nothing else.

A `create` with `"seed": true` is followed, after the reply, by the workspace
seed as a Terrane pack stream on the same connection, which the daemon hands to
`aos-sbx-tree` unread.

## Replies

A reply is one frame: `"result"` holding `Result.name`, and for some results
more: `"problems"` (`Spec.Problem` names) with `invalid`, `"refusals"`
(`HostPolicy.Refusal` names) with `refused`, and `"step"` and `"message"`
with `failed`. A successful `exec`, `dial`, `logs`, or `export-view` is
followed by file descriptors passed with `SCM_RIGHTS` on the connection.

Every JSON object carries `"version": 1`. Fields are only ever added; a
reader ignores a field it does not know.
-/

namespace Sandbox.Wire

open Spec

/-! ## Framing -/

/-- The largest frame, in bytes: enough for a full set of secret values. -/
def maxFrame : Nat := 2097152

/-- A length as four big-endian bytes. -/
def header (length : Nat) : List Nat :=
  [length / 16777216 % 256, length / 65536 % 256, length / 256 % 256, length % 256]

/-- A message on the wire. -/
def encode (payload : List Nat) : List Nat :=
  header payload.length ++ payload

/-- What the receiver makes of the bytes it has so far. -/
inductive Decoded where
  /-- One whole message, and the bytes after it. -/
  | frame (payload rest : List Nat)
  /-- More bytes are needed. -/
  | incomplete
  /-- The length is over the limit: close the connection. -/
  | tooLarge
  deriving Repr, DecidableEq

/-- Reads one message. -/
def decode : List Nat → Decoded
  | a :: b :: c :: d :: rest =>
    let length := a * 16777216 + b * 65536 + c * 256 + d
    if maxFrame < length then .tooLarge
    else if rest.length < length then .incomplete
    else .frame (rest.take length) (rest.drop length)
  | _ => .incomplete

/-- A message within the limit is read back exactly, leaving what follows. -/
theorem decode_encode (payload rest : List Nat) (fits : payload.length ≤ maxFrame) :
    decode (encode payload ++ rest) = .frame payload rest := by
  have length : payload.length / 16777216 % 256 * 16777216 + payload.length / 65536 % 256 * 65536 +
      payload.length / 256 % 256 * 256 + payload.length % 256 = payload.length := by
    simp only [maxFrame] at fits
    omega
  simp only [encode, header, List.cons_append, List.nil_append, decode, length]
  have within : ¬maxFrame < payload.length := by omega
  simp [within]

/-- The receiver never accepts a message over the limit. -/
theorem decode_bounded {bytes payload rest : List Nat} (h : decode bytes = .frame payload rest) :
    payload.length ≤ maxFrame := by
  unfold decode at h
  split at h
  · simp only at h
    split at h
    · simp at h
    · split at h
      · simp at h
      · simp only [Decoded.frame.injEq] at h
        rw [← h.1, List.length_take]
        omega
  · simp at h

/-- Every byte in a frame header is a valid octet (`< 256`). -/
theorem header_bytes_lt (length : Nat) : ∀ b ∈ header length, b < 256 := by
  intro b mem
  simp only [header, List.mem_cons, List.not_mem_nil, or_false] at mem
  rcases mem with rfl | rfl | rfl | rfl <;> omega

/-- Frame encoding is injective on payloads within `maxFrame`. -/
theorem encode_injective {a b : List Nat} (ha : a.length ≤ maxFrame) (hb : b.length ≤ maxFrame)
    (same : encode a = encode b) : a = b := by
  have h1 := decode_encode a [] ha
  have h2 := decode_encode b [] hb
  rw [List.append_nil] at h1 h2
  rw [same, h2] at h1
  exact (Decoded.frame.inj h1).1.symm

/-! ## Requests -/

/-- A command to run in a sandbox. -/
structure Command where
  argv : List Text
  /-- Variables added to the spec's environment. -/
  env : List (Text × Text)
  /-- The user and group to run as; the spec's when absent. -/
  user : Option Nat
  group : Option Nat
  workdir : Option Text
  /-- Whether to allocate a pseudo-terminal. -/
  tty : Bool
  /-- Whether the command outlives the client. -/
  detach : Bool
  /-- The capture limit of a detached command, in bytes. -/
  limit : Nat

/-- What to do with a detached command. -/
inductive JobAction where
  | list
  | logs
  | wait
  | kill (signal : Nat)
  deriving Repr, DecidableEq

/-- A request. -/
inductive Request where
  | list
  | limits
  | create (spec : Spec) (grants : List Authz.Grant) (seed : Bool)
  | fork (id : Nat) (name : Text) (child : Nat)
  | start (id : Nat) (supplied : List Text)
  | stop (id : Nat)
  | freeze (id : Nat)
  | thaw (id : Nat)
  | remove (id : Nat)
  | status (id : Nat)
  | access (id : Nat)
  | logs (id : Nat)
  | stats (id : Nat)
  | wait (id : Nat)
  | events (id : Nat)
  | snapshots (id : Nat)
  | exports (id : Nat)
  | sessions (id : Nat)
  | exec (id : Nat) (command : Command)
  | job (id : Nat) (job : Nat) (action : JobAction)
  | dial (id : Nat) (port : Nat)
  | snapshot (id : Nat) (name : Text)
  | snapshotPublish (id : Nat) (name : Text)
  | restore (id : Nat) (name : Text)
  | snapshotDelete (id : Nat) (name : Text)
  | roots (id : Nat) (add remove : List Text)
  | attach (id : Nat) (attachment : Attachment) (replace : Bool)
  | detach (id : Nat) (name : Text)
  | export (id : Nat) (name : Text) (subpath : Text)
  | exportDelete (id : Nat) (name : Text)
  | exportView (id : Nat) (name : Text)
  | configure (id : Nat) (spec : Spec)
  | allow (id : Nat) (rule : Allow)
  | deny (id : Nat) (rule : Allow)
  | share (id : Nat) (grants : List Authz.Grant)
  | cacheClear (id : Nat)
  | repair (id : Nat)
  | configSync (id : Nat)

/-- The value of a request's `do` field. -/
def Request.verb : Request → Text
  | .list => t!"list"
  | .limits => t!"limits"
  | .create .. => t!"create"
  | .fork .. => t!"fork"
  | .start .. => t!"start"
  | .stop _ => t!"stop"
  | .freeze _ => t!"freeze"
  | .thaw _ => t!"thaw"
  | .remove _ => t!"remove"
  | .status _ => t!"status"
  | .access _ => t!"access"
  | .logs _ => t!"logs"
  | .stats _ => t!"stats"
  | .wait _ => t!"wait"
  | .events _ => t!"events"
  | .snapshots _ => t!"snapshots"
  | .exports _ => t!"exports"
  | .sessions _ => t!"sessions"
  | .exec .. => t!"exec"
  | .job .. => t!"job"
  | .dial .. => t!"dial"
  | .snapshot .. => t!"snapshot"
  | .snapshotPublish .. => t!"snapshot-publish"
  | .restore .. => t!"restore"
  | .snapshotDelete .. => t!"snapshot-delete"
  | .roots .. => t!"roots"
  | .attach .. => t!"attach"
  | .detach .. => t!"detach"
  | .export .. => t!"export"
  | .exportDelete .. => t!"export-delete"
  | .exportView .. => t!"export-view"
  | .configure .. => t!"configure"
  | .allow .. => t!"allow"
  | .deny .. => t!"deny"
  | .share .. => t!"share"
  | .cacheClear _ => t!"cache-clear"
  | .repair _ => t!"repair"
  | .configSync _ => t!"config-sync"

/-- Every verb. -/
def verbs : List Text :=
  [t!"list", t!"limits", t!"create", t!"fork", t!"start", t!"stop", t!"freeze", t!"thaw",
   t!"remove", t!"status", t!"access", t!"logs", t!"stats", t!"wait", t!"events", t!"snapshots",
   t!"exports", t!"sessions", t!"exec", t!"job", t!"dial", t!"snapshot", t!"snapshot-publish",
   t!"restore", t!"snapshot-delete",
   t!"roots", t!"attach", t!"detach", t!"export", t!"export-delete", t!"export-view",
   t!"configure", t!"allow", t!"deny", t!"share", t!"cache-clear", t!"repair", t!"config-sync"]

/-- How the daemon decides a request. -/
inductive Kind where
  /-- Answered for any host user in the users or admins group, from what
  that user may view. -/
  | global
  /-- Creates a sandbox with a new identifier. -/
  | create
  /-- An operation on one sandbox, decided by `Authz.dispatch`. -/
  | operate (id : Nat) (op : Lifecycle.Op)
  /-- A change of grants, decided by `Authz.share`. -/
  | share (id : Nat)

/-- The decision each request goes through. -/
def Request.kind : Request → Kind
  | .list | .limits => .global
  | .create .. => .create
  | .fork id _ child => .operate id (.fork child)
  | .start id _ => .operate id .start
  | .stop id | .repair id => .operate id .stop
  | .freeze id => .operate id .freeze
  | .thaw id => .operate id .thaw
  | .remove id => .operate id .remove
  | .status id | .access id | .logs id | .stats id | .wait id | .events id | .snapshots id
  | .exports id | .sessions id | .exportView id _ => .operate id .view
  | .exec id _ => .operate id .exec
  | .job id _ _ => .operate id .job
  | .dial id _ => .operate id .dial
  | .snapshot id _ => .operate id .snapshot
  | .snapshotPublish id _ => .operate id .export
  | .restore id _ => .operate id .restore
  | .snapshotDelete id _ | .exportDelete id _ => .operate id .prune
  | .roots id _ _ | .configSync id => .operate id .update
  | .attach id _ _ => .operate id .attach
  | .detach id _ => .operate id .detach
  | .export id _ _ => .operate id .export
  | .configure id _ => .operate id .configure
  | .allow id _ | .deny id _ => .operate id .rules
  | .share id _ => .share id
  | .cacheClear id => .operate id .cacheClear

/-- The verbs are distinct, so `do` identifies the request's shape. -/
theorem verbs_distinct : verbs.Nodup := by decide

/-- Every request's verb is a known verb. -/
theorem verb_known (request : Request) : request.verb ∈ verbs := by
  cases request <;> simp [Request.verb, verbs]

/-- Every verb in `verbs` corresponds to at least one `Request` constructor. -/
theorem verbs_surjective (v : Text) (mem : v ∈ verbs) : ∃ r : Request, r.verb = v := by
  let emptySpec : Spec :=
    { version := 1, name := [], base := [], roots := [],
      limits := ⟨0, 0, 0, 0⟩, fuse := false, network := ⟨false, [], [], [], false⟩,
      attachments := [], secrets := [], sockets := [], caches := [],
      user := 0, group := 0, workdir := [], env := [] }
  let emptyCmd : Command := ⟨[], [], none, none, none, false, false, 0⟩
  let emptyAtt : Attachment := ⟨[], .host [], false, false⟩
  let emptyAllow : Allow := ⟨.internet, none, none⟩
  simp only [verbs, List.mem_cons, List.not_mem_nil, or_false] at mem
  rcases mem with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact ⟨.list, rfl⟩
  · exact ⟨.limits, rfl⟩
  · exact ⟨.create emptySpec [] false, rfl⟩
  · exact ⟨.fork 0 [] 1, rfl⟩
  · exact ⟨.start 0 [], rfl⟩
  · exact ⟨.stop 0, rfl⟩
  · exact ⟨.freeze 0, rfl⟩
  · exact ⟨.thaw 0, rfl⟩
  · exact ⟨.remove 0, rfl⟩
  · exact ⟨.status 0, rfl⟩
  · exact ⟨.access 0, rfl⟩
  · exact ⟨.logs 0, rfl⟩
  · exact ⟨.stats 0, rfl⟩
  · exact ⟨.wait 0, rfl⟩
  · exact ⟨.events 0, rfl⟩
  · exact ⟨.snapshots 0, rfl⟩
  · exact ⟨.exports 0, rfl⟩
  · exact ⟨.sessions 0, rfl⟩
  · exact ⟨.exec 0 emptyCmd, rfl⟩
  · exact ⟨.job 0 0 .list, rfl⟩
  · exact ⟨.dial 0 0, rfl⟩
  · exact ⟨.snapshot 0 [], rfl⟩
  · exact ⟨.snapshotPublish 0 [], rfl⟩
  · exact ⟨.restore 0 [], rfl⟩
  · exact ⟨.snapshotDelete 0 [], rfl⟩
  · exact ⟨.roots 0 [] [], rfl⟩
  · exact ⟨.attach 0 emptyAtt false, rfl⟩
  · exact ⟨.detach 0 [], rfl⟩
  · exact ⟨.export 0 [] [], rfl⟩
  · exact ⟨.exportDelete 0 [], rfl⟩
  · exact ⟨.exportView 0 [], rfl⟩
  · exact ⟨.configure 0 emptySpec, rfl⟩
  · exact ⟨.allow 0 emptyAllow, rfl⟩
  · exact ⟨.deny 0 emptyAllow, rfl⟩
  · exact ⟨.share 0 [], rfl⟩
  · exact ⟨.cacheClear 0, rfl⟩
  · exact ⟨.repair 0, rfl⟩
  · exact ⟨.configSync 0, rfl⟩

/-- A request that only reads needs no more than the viewer's role. -/
theorem read_requests (id : Nat) (name : Text) :
    ∀ request ∈ [Request.status id, .access id, .logs id, .stats id, .wait id, .events id,
        .snapshots id, .exports id, .sessions id, .exportView id name],
      request.kind matches .operate _ .view := by
  intro request mem
  simp only [List.mem_cons, List.not_mem_nil, or_false] at mem
  rcases mem with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> rfl

/-! ## Results -/

/-- The outcome in a reply. -/
inductive Result where
  /-- The daemon's decision (`Authz.Response`). -/
  | decided (response : Authz.Response)
  /-- The request or a spec in it is malformed (`Spec.problems`). -/
  | invalid
  /-- The spec is outside the host policy (`HostPolicy.refusals`). -/
  | refused
  /-- A helper failed; the sandbox was returned to `stopped`. -/
  | failed
  deriving DecidableEq

/-- The value of a reply's `result` field. -/
def Result.name : Result → Text
  | .decided .ok => t!"ok"
  | .decided .denied => t!"denied"
  | .decided .notFound => t!"notFound"
  | .decided .conflict => t!"conflict"
  | .decided .rejected => t!"rejected"
  | .decided .exhausted => t!"exhausted"
  | .decided .unavailable => t!"unavailable"
  | .invalid => t!"invalid"
  | .refused => t!"refused"
  | .failed => t!"failed"

/-- The CLI's exit status for a result. A command line the CLI itself rejects
exits 2; `exec` exits with the command's own status, or 125 for any result
here but `ok`, or 255 if the sandbox stopped first. -/
def Result.exitCode : Result → Nat
  | .decided .ok => 0
  | .failed => 1
  | .decided .denied => 3
  | .decided .notFound => 4
  | .decided .conflict => 5
  | .decided .rejected => 6
  | .decided .exhausted => 7
  | .decided .unavailable => 8
  | .invalid => 9
  | .refused => 10

/-- Only success exits 0, and each failure has its own status. -/
theorem exitCode_injective {a b : Result} (same : a.exitCode = b.exitCode) : a = b := by
  rcases a with ra | _ | _ | _ <;> rcases b with rb | _ | _ | _ <;>
    first
    | rfl
    | (cases ra <;> cases rb <;> simp_all [Result.exitCode])
    | (cases ra <;> simp_all [Result.exitCode])
    | (cases rb <;> simp_all [Result.exitCode])
    | simp_all [Result.exitCode]

end Sandbox.Wire
