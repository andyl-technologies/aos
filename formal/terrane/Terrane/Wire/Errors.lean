import Terrane.Base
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
conflict              412     [6]                       116  ESTALE
preconditionRequired  428     [7]                       22   EINVAL
invalid               400     [8]                       22   EINVAL
tooLarge              413     [9]                       27   EFBIG
unavailable           503     [10, uint seconds]        11   EAGAIN
readOnly              405     [11]                      30   EROFS
quota                 507     [12]                      122  EDQUOT
notServed             421     [13, text home address]   95   EOPNOTSUPP
```

`pending` answers a pack PUT whose `(pack, nonce)` collides with an existing
tombstone: the upload is not resolvable, so the client asks `has` again before
relying on any member. `conflict` (HTTP 412) answers a duplicate WAL sequence
number or create-if-absent (`If-None-Match: *`) collision. The first item of
every failure body is the outcome's `code`. `unavailable` also sends
`Retry-After` with the same number of seconds.

There is no outcome for a request the caller is not allowed to make. The
gateway's internal finding `refused` is answered as `absent`: the same
status, the same body, the same errno (`refused_as_absent`). A caller
cannot tell a resource it may not see from one that does not exist.

What to do next is `advice`. Only `unavailable` permits retrying the same
logical request (method, URL, and body), and never when the request was a
WAL append: an unanswered WAL append may or may not have landed at `seq`, so
the client inspects its WAL inbox (`reread`) before reusing or advancing `seq`.
When retrying after `503 unavailable`, the client MUST re-sign the request with
a fresh `(timestamp, nonce)` in `Terrane-Proof` and MUST NOT replay the exact
same proof header.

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
* `reread_iff`: exactly when the client must re-read its WAL inbox / catalog.
* `transient_marked`: every outcome that can change on its own is marked
  for retry or re-read, and no other is.
* `write_never_blind`: no outcome of a WAL append is marked for blind retry.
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
  /-- The resource still has the entity tag the caller named in
  `If-None-Match`. -/
  | notModified
  /-- The bytes are at this URL. -/
  | redirect (location : Bytes)
  /-- The thing asked about does not exist, as far as this caller may
  know. -/
  | absent
  /-- Duplicate WAL sequence number or create-if-absent (`If-None-Match: *`)
  collision. -/
  | conflict
  /-- A conditional write omitted a required precondition header. -/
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
  | .conflict => 412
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
  | .conflict => 6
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
the route. -/
def Outcome.body : Outcome → Option Value
  | .ok | .created | .pending | .partialContent | .notModified | .redirect _ => none
  | .absent => some (.array [.uint 5])
  | .conflict => some (.array [.uint 6])
  | .preconditionRequired => some (.array [.uint 7])
  | .invalid => some (.array [.uint 8])
  | .tooLarge => some (.array [.uint 9])
  | .unavailable seconds => some (.array [.uint 10, .uint seconds])
  | .readOnly => some (.array [.uint 11])
  | .quota => some (.array [.uint 12])
  | .notServed home => some (.array [.uint 13, .text home])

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
  | .conflict => some .stale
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
theorem body_none_iff (outcome : Outcome) :
    outcome.body = none ↔ outcome.success = true := by
  cases outcome <;> simp [Outcome.body, Outcome.success]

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
theorem refused_as_absent :
    Finding.refused.outcome.status = (Finding.found .absent).outcome.status ∧
      Finding.refused.outcome.body = (Finding.found .absent).outcome.body ∧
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
  many seconds, re-signed with a fresh `(timestamp, nonce)` in `Terrane-Proof`. -/
  | retry (after : Nat)
  /-- Inspect the writer's WAL inbox / catalog state before advancing `seq`
  and re-submitting. -/
  | reread
  /-- Send the request to this gateway instead. -/
  | elsewhere (home : Bytes)
  deriving DecidableEq, Repr

/-- Whether an outcome can change without the client changing the request:
the store may come back, or a conflicting WAL sequence must be inspected. -/
def Outcome.transient : Outcome → Bool
  | .unavailable _ | .conflict => true
  | _ => false

/-- What a client does after an outcome. `walWrite` says the request was a
WAL append (`POST /v1/<domain>/wal/<writer>`). -/
def advice (walWrite : Bool) : Outcome → Advice
  | .ok | .created | .partialContent | .notModified => .done
  | .pending => .recheck
  | .redirect location => .follow location
  | .conflict => .reread
  | .unavailable seconds => if walWrite then .reread else .retry seconds
  | .notServed home => .elsewhere home
  | .absent | .preconditionRequired | .invalid | .tooLarge | .readOnly | .quota => .stop

/-- A logical request may be retried (re-signed with a fresh `(timestamp,
nonce)` in `Terrane-Proof`) exactly when it was not a WAL write and the
answer was `unavailable`. -/
theorem retry_iff (walWrite : Bool) (outcome : Outcome) (seconds : Nat) :
    advice walWrite outcome = .retry seconds ↔
      outcome = .unavailable seconds ∧ walWrite = false := by
  cases outcome <;> cases walWrite <;> simp [advice]

/-- The client must re-read its WAL inbox / catalog state exactly after a
conflict, or after `unavailable` when the request was a WAL append. -/
theorem reread_iff (walWrite : Bool) (outcome : Outcome) :
    advice walWrite outcome = .reread ↔
      outcome = .conflict ∨ (walWrite = true ∧ ∃ seconds, outcome = .unavailable seconds) := by
  cases outcome <;> cases walWrite <;> simp [advice]

/-- Every outcome that can change on its own is marked for retry or
re-read, and no other is. -/
theorem transient_marked (walWrite : Bool) (outcome : Outcome) :
    outcome.transient = true ↔
      advice walWrite outcome = .reread ∨ ∃ seconds, advice walWrite outcome = .retry seconds := by
  cases outcome <;> cases walWrite <;> simp [advice, Outcome.transient]

/-- No outcome of a WAL append is marked safe to send again blindly. After
anything but success the client re-reads its WAL inbox or stops. -/
theorem write_never_blind (outcome : Outcome) (seconds : Nat) :
    advice true outcome ≠ .retry seconds := by
  cases outcome <;> simp [advice]

end Terrane.Wire
