import Terrane.Refs
import Terrane.Cbor

/-!
# Outcomes

Every answer the gateway gives is one of a closed set of outcomes. This
module maps each outcome to its HTTP status, to the small CBOR body that
accompanies a failure, to the errno a mount returns when the same thing
happens under a filesystem call, and to what the client should do next. It
also holds `Errno`, the one enumeration of errnos for every Terrane program:
the ones outcomes map to, and `EIO`, `EBADF`, `ENOTDIR`, `EISDIR`, `ENOSYS`,
and `ELOOP`, which only a filesystem server returns.

```text
outcome               status  body                      errno
ok                    200     the route's own body      0
created               201     the route's own body      0
pending               202     none                      0
partialContent        206     the bytes of the range    0
notModified           304     none                      0
redirect              307     none; Location header     0
absent                404     [5]                       2    ENOENT
conflict              412     [6, [] | [bytes record]]  116  ESTALE
preconditionRequired  428     [7]                       22   EINVAL
invalid               400     [8]                       22   EINVAL
tooLarge              413     [9]                       27   EFBIG
unavailable           503     [10, uint seconds]        11   EAGAIN
readOnly              405     [11]                      30   EROFS
quota                 507     [12]                      122  EDQUOT
notServed             421     [13, text home address]   95   EOPNOTSUPP
```

`pending` answers a pack PUT whose pack exists under a tombstone too old
to remove: the upload is accepted and the pack is not resolvable, so the
client asks `has` again before it relies on any member. The first item of a
failure body is the outcome's `code`. `unavailable` also
sends `Retry-After` with the same number of seconds. `conflict` carries the
ref's current record, or the empty array when the name has none.

There is no outcome for a request the caller is not allowed to make. The
gateway's internal finding `refused` is answered as `absent`: the same
status, the same body, the same errno (`refused_as_absent`). A caller
cannot tell a name it may not see from a name that does not exist.

What to do next is `advice`. Only `unavailable` permits retrying the same
logical request (method, URL, and body), and never when the request was a ref
write: a ref write that was not answered `ok` or `created` may or may not have
been applied, so the client reads the ref again and concludes with
`Refs.conclude`. When retrying after `503 unavailable`, the client MUST re-sign
the request with a fresh `(timestamp, nonce)` in `Terrane-Proof` and MUST NOT
replay the exact same proof header.

An implementer must: send exactly these statuses and bodies; never add a
"forbidden" or "unauthorized" answer; in a client, follow `advice` and
nothing more eager.

Theorems:

* `status_eq_iff`: the status identifies the kind of outcome, so the map
  from outcomes to statuses loses nothing a client needs.
* `status_range`: every status is an HTTP status.
* `Errno.code_injective`, `Errno.code_pos`: one number per errno, never 0.
* `body_none_iff`, `errno_zero_iff`: exactly the successes have no failure
  body and errno 0.
* `refused_as_absent`: a refused request and an absent object are answered
  alike.
* `retry_iff`: exactly when an outcome may be retried unchanged.
* `reread_iff`: exactly when the client must read the ref again.
* `transient_marked`: every outcome that can change on its own is marked
  for retry or re-read, and no other is.
* `ref_write_never_blind`: no outcome of a ref write is marked for retry
  unchanged.
-/

namespace Terrane.Wire

open Terrane.Cbor (Value)

/-- What the gateway answers. -/
inductive Outcome where
  /-- The request was served. -/
  | ok
  /-- The request stored something that was not there. -/
  | created
  /-- The upload was accepted but what it holds is not resolvable now. -/
  | pending
  /-- The requested byte range of a pack follows. -/
  | partialContent
  /-- The ref record still has the `seq` the caller named in
  `If-None-Match`. -/
  | notModified
  /-- The bytes are at this URL. -/
  | redirect (location : Bytes)
  /-- The thing asked about does not exist, as far as this caller may
  know. -/
  | absent
  /-- The ref does not hold the record the write expected; `current` is what
  it holds. -/
  | conflict (current : Option Refs.Record)
  /-- A ref write stated no condition, or two. -/
  | preconditionRequired
  /-- The request is malformed, or its content failed a check. -/
  | invalid
  /-- The body is larger than the gateway accepts. -/
  | tooLarge
  /-- The gateway or its store cannot answer now. -/
  | unavailable (retryAfter : Nat)
  /-- The store is open read-only. -/
  | readOnly
  /-- The write would exceed the store's quota. -/
  | quota
  /-- This server does not serve the route; `home` is the gateway that
  does. -/
  | notServed (home : Bytes)
  deriving DecidableEq, Repr

/-- The HTTP status of an outcome. -/
def Outcome.status : Outcome → Nat
  | .ok => 200
  | .created => 201
  | .pending => 202
  | .partialContent => 206
  | .notModified => 304
  | .redirect _ => 307
  | .absent => 404
  | .conflict _ => 412
  | .preconditionRequired => 428
  | .invalid => 400
  | .tooLarge => 413
  | .unavailable _ => 503
  | .readOnly => 405
  | .quota => 507
  | .notServed _ => 421

/-- The number of an outcome: the first item of a failure body. -/
def Outcome.code : Outcome → Nat
  | .ok => 0
  | .created => 1
  | .partialContent => 2
  | .notModified => 3
  | .redirect _ => 4
  | .absent => 5
  | .conflict _ => 6
  | .preconditionRequired => 7
  | .invalid => 8
  | .tooLarge => 9
  | .unavailable _ => 10
  | .readOnly => 11
  | .quota => 12
  | .notServed _ => 13
  | .pending => 14

/-- Whether an outcome is a success: the caller got what it asked for or
was told where it is. -/
def Outcome.success : Outcome → Bool
  | .ok | .created | .pending | .partialContent | .notModified | .redirect _ => true
  | _ => false

/-- The body of a failure, or `none` for a success, whose body belongs to
the route. `encodeRecord` writes a ref record. -/
def Outcome.body (encodeRecord : Refs.Record → Bytes) : Outcome → Option Value
  | .ok | .created | .pending | .partialContent | .notModified | .redirect _ => none
  | .conflict none => some (.array [.uint 6, .array []])
  | .conflict (some record) => some (.array [.uint 6, .array [.bytes (encodeRecord record)]])
  | .unavailable seconds => some (.array [.uint 10, .uint seconds])
  | .notServed home => some (.array [.uint 13, .text home])
  | .absent => some (.array [.uint 5])
  | .preconditionRequired => some (.array [.uint 7])
  | .invalid => some (.array [.uint 8])
  | .tooLarge => some (.array [.uint 9])
  | .readOnly => some (.array [.uint 11])
  | .quota => some (.array [.uint 12])

/-- The seconds an outcome's `Retry-After` header states, if it sends
one. -/
def Outcome.retryAfter : Outcome → Option Nat
  | .unavailable seconds => some seconds
  | _ => none

/-- The URL an outcome's `Location` header states, if it sends one. -/
def Outcome.location : Outcome → Option Bytes
  | .redirect location => some location
  | _ => none

/-- Every errno a Terrane program returns from a filesystem call, with its
Linux number. The gateway's outcomes use some of them (`Outcome.error`); the
FUSE server uses the rest. There is one enumeration so that one condition
has one number everywhere. -/
inductive Errno where
  /-- `ENOENT`: no such entry, or none the caller may see. -/
  | absent
  /-- `EIO`: the bytes could not be provided. -/
  | io
  /-- `EBADF`: the handle is not open, or not of the kind the call needs. -/
  | badHandle
  /-- `EAGAIN`: the store cannot answer now; the call may be made again. -/
  | again
  /-- `ENOTDIR`: a directory operation on something else. -/
  | notDirectory
  /-- `EISDIR`: a file operation on a directory. -/
  | isDirectory
  /-- `EINVAL`: the request is malformed. -/
  | invalid
  /-- `EFBIG`: the content is larger than the store accepts. -/
  | tooLarge
  /-- `EROFS`: the filesystem or the store is read-only. -/
  | readOnly
  /-- `ENOSYS`: the request is not handled. -/
  | notImplemented
  /-- `ELOOP`: a symbolic link where none may be followed. -/
  | loop
  /-- `EOPNOTSUPP`: this server does not serve the operation. -/
  | notSupported
  /-- `ESTALE`: what the caller holds is no longer current. -/
  | stale
  /-- `EDQUOT`: the write would exceed the quota. -/
  | quota
  deriving DecidableEq, Repr

/-- The errno's number on Linux. -/
def Errno.code : Errno → Nat
  | .absent => 2
  | .io => 5
  | .badHandle => 9
  | .again => 11
  | .notDirectory => 20
  | .isDirectory => 21
  | .invalid => 22
  | .tooLarge => 27
  | .readOnly => 30
  | .notImplemented => 38
  | .loop => 40
  | .notSupported => 95
  | .stale => 116
  | .quota => 122

/-- The errno's name. -/
def Errno.name : Errno → String
  | .absent => "ENOENT"
  | .io => "EIO"
  | .badHandle => "EBADF"
  | .again => "EAGAIN"
  | .notDirectory => "ENOTDIR"
  | .isDirectory => "EISDIR"
  | .invalid => "EINVAL"
  | .tooLarge => "EFBIG"
  | .readOnly => "EROFS"
  | .notImplemented => "ENOSYS"
  | .loop => "ELOOP"
  | .notSupported => "EOPNOTSUPP"
  | .stale => "ESTALE"
  | .quota => "EDQUOT"

/-- Different errnos have different numbers. -/
theorem Errno.code_injective {a b : Errno} (same : a.code = b.code) : a = b := by
  cases a <;> cases b <;> first | rfl | exact absurd same (by decide)

/-- No errno has the number 0, which means success. -/
theorem Errno.code_pos (errno : Errno) : 0 < errno.code := by
  cases errno <;> decide

/-- The errno a mount returns when a filesystem call meets this outcome, or
`none` when the call succeeds. -/
def Outcome.error : Outcome → Option Errno
  | .ok | .created | .pending | .partialContent | .notModified | .redirect _ => none
  | .absent => some .absent
  | .conflict _ => some .stale
  | .preconditionRequired | .invalid => some .invalid
  | .tooLarge => some .tooLarge
  | .unavailable _ => some .again
  | .readOnly => some .readOnly
  | .quota => some .quota
  | .notServed _ => some .notSupported

/-- The number a mount returns when a filesystem call meets this outcome; 0
when the call succeeds. -/
def Outcome.errno (outcome : Outcome) : Nat :=
  match outcome.error with
  | some errno => errno.code
  | none => 0

/-- Two outcomes have the same status exactly when they are the same kind
of outcome. A client can dispatch on the status alone. -/
theorem status_eq_iff (a b : Outcome) : a.status = b.status ↔ a.code = b.code := by
  cases a <;> cases b <;> simp [Outcome.status, Outcome.code]

/-- Every outcome has a status, and it is an HTTP status. -/
theorem status_range (outcome : Outcome) : 200 ≤ outcome.status ∧ outcome.status < 600 := by
  cases outcome <;> simp [Outcome.status]

/-- Exactly the successes carry no failure body. -/
theorem body_none_iff (encodeRecord : Refs.Record → Bytes) (outcome : Outcome) :
    outcome.body encodeRecord = none ↔ outcome.success = true := by
  cases outcome with
  | conflict current => cases current <;> simp [Outcome.body, Outcome.success]
  | _ => simp [Outcome.body, Outcome.success]

/-- Exactly the successes give errno 0. -/
theorem errno_zero_iff (outcome : Outcome) : outcome.errno = 0 ↔ outcome.success = true := by
  cases outcome <;> simp [Outcome.errno, Outcome.error, Errno.code, Outcome.success]

/-! ## Refusal -/

/-- What a handler concluded, before it is put on the wire. -/
inductive Finding where
  /-- The caller is not allowed to make the request, or presented no valid
  token, or the request is a replay. -/
  | refused
  /-- The request was allowed, with this result. -/
  | found (outcome : Outcome)
  deriving DecidableEq, Repr

/-- The outcome sent for a finding. A refusal is sent as `absent`. -/
def Finding.outcome : Finding → Outcome
  | .refused => .absent
  | .found outcome => outcome

/-- An unauthorized request and an absent object are answered alike: the
same status, the same body, and the same errno under a mount. Nothing on the
wire tells them apart. -/
theorem refused_as_absent (encodeRecord : Refs.Record → Bytes) :
    Finding.refused.outcome.status = (Finding.found .absent).outcome.status ∧
      Finding.refused.outcome.body encodeRecord =
        (Finding.found .absent).outcome.body encodeRecord ∧
      Finding.refused.outcome.errno = (Finding.found .absent).outcome.errno :=
  ⟨rfl, rfl, rfl⟩

/-! ## What the client does next -/

/-- What a client does after an outcome. -/
inductive Advice where
  /-- Nothing: the request was served. -/
  | done
  /-- Ask `has` again before relying on what was uploaded. -/
  | recheck
  /-- Fetch the bytes from this URL. -/
  | follow (location : Bytes)
  /-- Stop: the same request would get the same answer. -/
  | stop
  /-- Send the same logical request (method, URL, and body) again after this
  many seconds. Because every accepted proof nonce is single-use and
  timestamps expire after `skew`, retrying after `503 unavailable` MUST
  re-sign the request with a fresh `(timestamp, nonce)` in `Terrane-Proof`
  (never replaying the exact same proof header). -/
  | retry (after : Nat)
  /-- Read the ref again, then decide with `Refs.conclude` whether the write
  was applied, lost, or must be rebuilt on the new record. -/
  | reread
  /-- Send the request to this gateway instead. -/
  | elsewhere (home : Bytes)
  deriving DecidableEq, Repr

/-- Whether an outcome can change without the client changing the request:
the store may come back, and a ref may move again. -/
def Outcome.transient : Outcome → Bool
  | .unavailable _ | .conflict _ => true
  | _ => false

/-- What a client does after an outcome. `refWrite` says the request was a
ref PUT. -/
def advice (refWrite : Bool) : Outcome → Advice
  | .ok | .created | .partialContent | .notModified => .done
  | .pending => .recheck
  | .redirect location => .follow location
  | .conflict _ => .reread
  | .unavailable seconds => if refWrite then .reread else .retry seconds
  | .notServed home => .elsewhere home
  | .absent | .preconditionRequired | .invalid | .tooLarge | .readOnly | .quota => .stop

/-- A logical request may be retried (re-signed with a fresh `(timestamp,
nonce)` in `Terrane-Proof`) exactly when it was not a ref write and the
answer was `unavailable`. -/
theorem retry_iff (refWrite : Bool) (outcome : Outcome) (seconds : Nat) :
    advice refWrite outcome = .retry seconds ↔
      outcome = .unavailable seconds ∧ refWrite = false := by
  cases outcome <;> cases refWrite <;> simp [advice]

/-- The client must read the ref again exactly after a conflict, and after
`unavailable` when the request was a ref write. -/
theorem reread_iff (refWrite : Bool) (outcome : Outcome) :
    advice refWrite outcome = .reread ↔
      (∃ current, outcome = .conflict current) ∨
        (refWrite = true ∧ ∃ seconds, outcome = .unavailable seconds) := by
  cases outcome <;> cases refWrite <;> simp [advice]

/-- Every outcome that can change on its own is marked for retry or
re-read, and no other outcome is. -/
theorem transient_marked (refWrite : Bool) (outcome : Outcome) :
    outcome.transient = true ↔
      advice refWrite outcome = .reread ∨ ∃ seconds, advice refWrite outcome = .retry seconds := by
  cases outcome <;> cases refWrite <;> simp [advice, Outcome.transient]

/-- No outcome of a ref write is marked safe to send again unchanged. After
anything but success the client reads the ref again or stops. -/
theorem ref_write_never_blind (outcome : Outcome) (seconds : Nat) :
    advice true outcome ≠ .retry seconds := by
  cases outcome <;> simp [advice]

end Terrane.Wire
