import Hub.Retention.Text

/-!
# The HTTP delivery evaluator

Once a request has been authorized and the object's verified representation
is known, one pure function decides the HTTP outcome: which status, whether a
body is sent, which bytes, and how the response may be cached. The native
server and the Worker both call it, and so does every route of a surface, so
a client sees the same protocol behavior whichever route or placement
answered.

## Design

* **The evaluator sees only verified metadata.** Its inputs are the method,
  the parsed preconditions, the parsed range, and the representation the Hub
  verified at publication (length, entity tag, last-modified time,
  mutability). Nothing an origin says at request time is an input. Two
  placements that hold the same verified representation therefore answer
  identically (`protocol_equivalent`).
* **Precondition precedence follows RFC 9110 section 13.2.2.** `If-Match` is
  evaluated first and, when present, `If-Unmodified-Since` is ignored.
  `If-None-Match` is evaluated next and, when present, `If-Modified-Since`
  is ignored. `If-Match` uses strong comparison; `If-None-Match` uses weak
  comparison. A date precondition is skipped when the representation has no
  last-modified time. Only after every precondition passes is the range
  considered.
* **`If-Range` requires an exact validator.** An entity tag must match
  strongly. A date must *equal* the representation's last-modified time, and
  that time must be marked strong for `If-Range`. A client holding bytes of
  a representation with a later date than the current one holds different
  content, so "not modified since" is not enough: a partial response would
  splice two representations (`stale_date_serves_full`). When `If-Range`
  does not match, the range is ignored and the full representation is
  served.
* **`HEAD` is `GET` without the body.** It evaluates the same preconditions,
  ignores `Range` and `If-Range`, and never sends bytes.
* **One byte range.** A range is resolved against the complete length. The
  result is a non-empty interval inside the representation or "unsatisfiable"
  carrying the complete length, which becomes status 416 with
  `Content-Range: bytes */length`.
* **An absent object.** After exact lookup proved the object does not exist,
  `If-Match` still fails with 412 (nothing matches), and every other request
  gets 404.

The response's headers, its cache policy, and the handling of origin
failures are derived from the decision in `Hub.Delivery.Response`.

## What an implementer must do

Parse header values with the shared parsers, build `Preconditions` (an empty
entity-tag list is invalid), and call `evaluate` or `evaluateAbsent`.

## Theorems

* `resolve_within`: a resolved range is non-empty and inside the
  representation.
* `resolve_unsatisfiable`, `resolve_empty`: an unsatisfiable range reports
  the complete length, and no range of an empty representation is
  satisfiable.
* `parseRange_ordered`: a parsed closed range is not reversed.
* `parseRange_examples`: accepted and refused `Range` values.
* `partial_within`: a 206 decision is a `GET` of a non-empty interval inside
  the representation.
* `unsatisfiable_reports_length`: a 416 decision carries the representation's
  complete length.
* `failed_precondition`: a failed precondition yields 412.
* `body_requires_preconditions`: bytes are sent only for a `GET` of an
  existing representation whose preconditions all passed.
* `ifMatch_overrides`, `ifNoneMatch_overrides`: the date preconditions are
  ignored when their entity-tag counterparts are present.
* `head_ignores_range`, `head_no_body`, `head_matches_get`: `HEAD` ignores
  ranges, sends no body, and reports the status a `GET` without a range
  would.
* `absent_decision`: an absent object yields 412 exactly when `If-Match` is
  present, and 404 otherwise.
* `ifRange_mismatch_full`: a range guarded by a non-matching `If-Range` is
  ignored.
* `stale_date_serves_full`: an `If-Range` date later than the
  representation's does not authorize a partial response.
* `protocol_equivalent`: two origins holding the same verified
  representation produce the same response.
-/

namespace Hub.Delivery.Http

open Hub.Retention (Text text trim isOws splitFirst)

/-! ## Requests and representations -/

/-- A delivery method. -/
inductive Method where
  /-- Retrieve metadata and, unless a decision suppresses it, the body. -/
  | get
  /-- Retrieve the same metadata without a body. -/
  | head
  deriving DecidableEq, Repr

/-- An HTTP entity tag. -/
structure EntityTag where
  /-- Whether the tag is a weak validator. -/
  weak : Bool
  /-- The opaque bytes between the quotes. -/
  value : Text
  deriving DecidableEq, Repr

/-- Strong comparison: both tags strong and identical. -/
def strongEq (a b : EntityTag) : Bool :=
  !a.weak && !b.weak && a.value == b.value

/-- Weak comparison: identical opaque values. -/
def weakEq (a b : EntityTag) : Bool :=
  a.value == b.value

/-- The value of `If-Match` or `If-None-Match`. -/
inductive TagCondition where
  /-- `*`: any current representation. -/
  | any
  /-- A list of entity tags. -/
  | tags (members : List EntityTag)
  deriving DecidableEq, Repr

/-- Whether the condition matches the current tag under strong comparison.
Nothing matches an absent representation. -/
def TagCondition.matchesStrongly (condition : TagCondition) : Option EntityTag → Bool
  | none => false
  | some current =>
    match condition with
    | .any => true
    | .tags members => members.any (fun candidate => strongEq candidate current)

/-- Whether the condition matches the current tag under weak comparison. -/
def TagCondition.matchesWeakly (condition : TagCondition) : Option EntityTag → Bool
  | none => false
  | some current =>
    match condition with
    | .any => true
    | .tags members => members.any (fun candidate => weakEq candidate current)

/-- A verified last-modified time. -/
structure LastModified where
  /-- Unix seconds. -/
  timestamp : Int
  /-- Whether publication metadata proves the representation cannot change
  twice within this second, which makes the date usable in `If-Range`. -/
  strongForIfRange : Bool
  deriving DecidableEq, Repr

/-- Whether content can change after publication. -/
inductive Mutability where
  /-- The path's content never changes. -/
  | immutable
  /-- The path is a pointer or index that can change. -/
  | mutablePointer
  deriving DecidableEq, Repr

/-- The metadata the Hub verified for one object. -/
structure Representation where
  /-- The complete length in bytes. -/
  completeLength : Nat
  /-- The verified entity tag. -/
  etag : EntityTag
  /-- The verified last-modified time, if known. -/
  lastModified : Option LastModified
  /-- Whether the content can change. -/
  mutability : Mutability
  deriving DecidableEq, Repr

/-- Immutable content must have a strong entity tag, so a range can never be
resumed against a weak validator. -/
def Representation.valid (representation : Representation) : Bool :=
  representation.mutability != .immutable || !representation.etag.weak

/-- The value of `If-Range`. -/
inductive IfRange where
  /-- An entity tag. -/
  | tag (validator : EntityTag)
  /-- An HTTP date, in Unix seconds. -/
  | date (timestamp : Int)
  deriving DecidableEq, Repr

/-- Whether an `If-Range` validator identifies the current representation
exactly. -/
def IfRange.matches (condition : IfRange) (representation : Representation) : Bool :=
  match condition with
  | .tag validator => strongEq validator representation.etag
  | .date timestamp =>
    match representation.lastModified with
    | some modified => modified.strongForIfRange && modified.timestamp == timestamp
    | none => false

/-- The parsed preconditions of one request. -/
structure Preconditions where
  /-- `If-Match`. -/
  ifMatch : Option TagCondition
  /-- `If-Unmodified-Since`, in Unix seconds. -/
  ifUnmodifiedSince : Option Int
  /-- `If-None-Match`. -/
  ifNoneMatch : Option TagCondition
  /-- `If-Modified-Since`, in Unix seconds. -/
  ifModifiedSince : Option Int
  /-- `If-Range`. -/
  ifRange : Option IfRange
  deriving DecidableEq, Repr

/-- An entity-tag condition must name at least one tag. -/
def Preconditions.valid (preconditions : Preconditions) : Bool :=
  preconditions.ifMatch != some (.tags []) && preconditions.ifNoneMatch != some (.tags [])

/-! ## Byte ranges -/

/-- One requested byte range. -/
inductive RangeSpec where
  /-- `first-last`, inclusive. -/
  | closed (first last : Nat)
  /-- `first-`: every byte from `first` on. -/
  | startingAt (first : Nat)
  /-- `-length`: at most the final `length` bytes. -/
  | suffix (length : Nat)
  deriving DecidableEq, Repr

/-- A resolved inclusive byte interval. -/
structure ByteRange where
  /-- The first byte. -/
  first : Nat
  /-- The last byte. -/
  last : Nat
  deriving DecidableEq, Repr

/-- The number of bytes in the interval. -/
def ByteRange.length (range : ByteRange) : Nat :=
  range.last - range.first + 1

/-- A range applied to a complete length. -/
inductive Resolution where
  /-- Serve this interval. -/
  | satisfied (range : ByteRange)
  /-- No byte of the representation is selected. -/
  | unsatisfiable (completeLength : Nat)
  deriving DecidableEq, Repr

/-- Resolves a range against the representation's complete length. -/
def resolve (spec : RangeSpec) (completeLength : Nat) : Resolution :=
  if completeLength = 0 then .unsatisfiable completeLength
  else
    match spec with
    | .closed first last =>
      if first ≤ last ∧ first < completeLength then
        .satisfied ⟨first, min last (completeLength - 1)⟩
      else .unsatisfiable completeLength
    | .startingAt first =>
      if first < completeLength then .satisfied ⟨first, completeLength - 1⟩
      else .unsatisfiable completeLength
    | .suffix length =>
      if 0 < length then .satisfied ⟨completeLength - length, completeLength - 1⟩
      else .unsatisfiable completeLength

/-- Why a `Range` value is refused. -/
inductive RangeError where
  /-- The unit is not `bytes`, or there is no `=`. -/
  | unsupportedUnit
  /-- Nothing follows the unit, or both ends are missing. -/
  | empty
  /-- More than one range. -/
  | multipleRanges
  /-- A space or tab inside the range. -/
  | internalWhitespace
  /-- No `-`. -/
  | missingDash
  /-- An end is not a decimal number below 2^64. -/
  | invalidNumber
  /-- The first byte is after the last. -/
  | reversed
  deriving DecidableEq, Repr

/-- ASCII lower case. -/
def lower (c : Nat) : Nat :=
  if 65 ≤ c ∧ c ≤ 90 then c + 32 else c

/-- A non-empty decimal number below 2^64. -/
def parseNumber (digits : Text) : Option Nat :=
  if digits.isEmpty || !digits.all (fun c => decide (48 ≤ c) && decide (c ≤ 57)) then none
  else
    let number := digits.foldl (fun total c => total * 10 + (c - 48)) 0
    if number < 2 ^ 64 then some number else none

/-- The two ends of a single range. -/
def parseEnds (first last : Text) : Except RangeError RangeSpec :=
  match first.isEmpty, last.isEmpty with
  | true, true => .error .empty
  | true, false =>
    match parseNumber last with
    | some length => .ok (.suffix length)
    | none => .error .invalidNumber
  | false, true =>
    match parseNumber first with
    | some start => .ok (.startingAt start)
    | none => .error .invalidNumber
  | false, false =>
    match parseNumber first, parseNumber last with
    | some start, some stop => if stop < start then .error .reversed else .ok (.closed start stop)
    | _, _ => .error .invalidNumber

/-- Parses one `Range` field value holding a single byte range. -/
def parseRange (value : Text) : Except RangeError RangeSpec :=
  match splitFirst 61 (trim value) with
  | (_, none) => .error .unsupportedUnit
  | (unit, some spec) =>
    if unit.map lower != text "bytes" then .error .unsupportedUnit
    else if spec.isEmpty then .error .empty
    else if spec.contains 44 then .error .multipleRanges
    else if spec.any isOws then .error .internalWhitespace
    else
      match splitFirst 45 spec with
      | (_, none) => .error .missingDash
      | (first, some last) =>
        if last.contains 45 then .error .invalidNumber else parseEnds first last

/-- A resolved range is non-empty and lies inside the representation. -/
theorem resolve_within {spec : RangeSpec} {completeLength : Nat} {range : ByteRange}
    (resolved : resolve spec completeLength = .satisfied range) :
    range.first ≤ range.last ∧ range.last < completeLength := by
  simp only [resolve] at resolved
  split at resolved
  · simp at resolved
  · cases spec with
    | closed first last =>
      simp only at resolved
      split at resolved
      · simp only [Resolution.satisfied.injEq] at resolved
        rw [← resolved]
        simp only [Nat.min_def]
        split <;> omega
      · simp at resolved
    | startingAt first =>
      simp only at resolved
      split at resolved
      · simp only [Resolution.satisfied.injEq] at resolved
        rw [← resolved]
        simp only
        omega
      · simp at resolved
    | suffix length =>
      simp only at resolved
      split at resolved
      · simp only [Resolution.satisfied.injEq] at resolved
        rw [← resolved]
        simp only
        omega
      · simp at resolved

/-- An unsatisfiable range reports the complete length it was resolved
against. -/
theorem resolve_unsatisfiable {spec : RangeSpec} {completeLength reported : Nat}
    (resolved : resolve spec completeLength = .unsatisfiable reported) :
    reported = completeLength := by
  simp only [resolve] at resolved
  split at resolved
  · simp only [Resolution.unsatisfiable.injEq] at resolved
    exact resolved.symm
  · cases spec <;> simp only at resolved <;> split at resolved <;> simp_all

/-- No range of an empty representation is satisfiable. -/
theorem resolve_empty (spec : RangeSpec) : resolve spec 0 = .unsatisfiable 0 := by
  simp [resolve]

/-- A parsed closed range is never reversed. -/
theorem parseRange_ordered {value : Text} {first last : Nat}
    (parsed : parseRange value = .ok (.closed first last)) : first ≤ last := by
  simp only [parseRange] at parsed
  split at parsed
  · simp at parsed
  · split at parsed
    · simp at parsed
    · split at parsed
      · simp at parsed
      · split at parsed
        · simp at parsed
        · split at parsed
          · simp at parsed
          · split at parsed
            · simp at parsed
            · split at parsed
              · simp at parsed
              · simp only [parseEnds] at parsed
                split at parsed
                · simp at parsed
                · split at parsed <;> simp at parsed
                · split at parsed <;> simp at parsed
                · split at parsed
                  · split at parsed
                    · simp at parsed
                    · simp only [Except.ok.injEq, RangeSpec.closed.injEq] at parsed
                      omega
                  · simp at parsed

/-- The outcome of parsing, for stating examples. -/
def rangeOutcome (value : Text) : Option RangeSpec × Option RangeError :=
  match parseRange value with
  | .ok spec => (some spec, none)
  | .error reason => (none, some reason)

/-- Accepted and refused `Range` values. -/
theorem parseRange_examples :
    rangeOutcome (text "bytes=0-99") = (some (.closed 0 99), none) ∧
      rangeOutcome (text " BYTES=5- ") = (some (.startingAt 5), none) ∧
      rangeOutcome (text "bytes=-500") = (some (.suffix 500), none) ∧
      rangeOutcome (text "bytes=-0") = (some (.suffix 0), none) ∧
      rangeOutcome (text "items=0-1") = (none, some .unsupportedUnit) ∧
      rangeOutcome (text "bytes") = (none, some .unsupportedUnit) ∧
      rangeOutcome (text "bytes=") = (none, some .empty) ∧
      rangeOutcome (text "bytes=-") = (none, some .empty) ∧
      rangeOutcome (text "bytes=0-1,5-6") = (none, some .multipleRanges) ∧
      rangeOutcome (text "bytes=0 -1") = (none, some .internalWhitespace) ∧
      rangeOutcome (text "bytes=5") = (none, some .missingDash) ∧
      rangeOutcome (text "bytes=1-2-3") = (none, some .invalidNumber) ∧
      rangeOutcome (text "bytes=a-2") = (none, some .invalidNumber) ∧
      rangeOutcome (text "bytes=18446744073709551616-") = (none, some .invalidNumber) ∧
      rangeOutcome (text "bytes=9-3") = (none, some .reversed) := by
  decide

/-! ## The decision -/

/-- The protocol decision for one request. -/
inductive Decision where
  /-- Status 200 with the complete representation (no body for `HEAD`). -/
  | serveFull (method : Method)
  /-- Status 206 with one interval. -/
  | servePartial (range : ByteRange)
  /-- Status 304. -/
  | notModified
  /-- Status 412. -/
  | preconditionFailed
  /-- Status 416, advertising the complete length. -/
  | rangeNotSatisfiable (completeLength : Nat)
  /-- Status 404. -/
  | notFound
  deriving DecidableEq, Repr

/-- The decision's HTTP status. -/
def Decision.status : Decision → Nat
  | .serveFull _ => 200
  | .servePartial _ => 206
  | .notModified => 304
  | .preconditionFailed => 412
  | .rangeNotSatisfiable _ => 416
  | .notFound => 404

/-- Whether body bytes are sent. -/
def Decision.sendsBody : Decision → Bool
  | .serveFull .get => true
  | .servePartial _ => true
  | _ => false

/-- The representation's last-modified time, if it exists and has one. -/
def modifiedAt (representation : Option Representation) : Option Int :=
  representation.bind (fun r => r.lastModified.map (·.timestamp))

/-- Whether the request fails with 412: `If-Match` does not match, or,
without `If-Match`, the representation changed after `If-Unmodified-Since`. -/
def failsPrecondition (preconditions : Preconditions) (representation : Option Representation) :
    Bool :=
  match preconditions.ifMatch with
  | some condition => !condition.matchesStrongly (representation.map (·.etag))
  | none =>
    match preconditions.ifUnmodifiedSince, modifiedAt representation with
    | some since, some modified => decide (since < modified)
    | _, _ => false

/-- Whether the request is answered with 304: `If-None-Match` matches, or,
without `If-None-Match`, the representation has not changed since
`If-Modified-Since`. -/
def unchanged (preconditions : Preconditions) (representation : Option Representation) : Bool :=
  match preconditions.ifNoneMatch with
  | some condition => condition.matchesWeakly (representation.map (·.etag))
  | none =>
    match preconditions.ifModifiedSince, modifiedAt representation with
    | some since, some modified => decide (modified ≤ since)
    | _, _ => false

/-- Whether an `If-Range` validator is present and does not identify the
current representation. -/
def rangeGuardFails (preconditions : Preconditions) (representation : Representation) : Bool :=
  match preconditions.ifRange with
  | some condition => !condition.matches representation
  | none => false

/-- Evaluates a request against the representation, if one exists. -/
def evaluateRequest (method : Method) (preconditions : Preconditions) (range : Option RangeSpec)
    (representation : Option Representation) : Decision :=
  if failsPrecondition preconditions representation then .preconditionFailed
  else if unchanged preconditions representation then .notModified
  else
    match representation with
    | none => .notFound
    | some current =>
      match method, range with
      | .head, _ => .serveFull .head
      | .get, none => .serveFull .get
      | .get, some spec =>
        if rangeGuardFails preconditions current then .serveFull .get
        else
          match resolve spec current.completeLength with
          | .satisfied interval => .servePartial interval
          | .unsatisfiable completeLength => .rangeNotSatisfiable completeLength

/-- Evaluates a request for a verified representation. -/
def evaluate (method : Method) (preconditions : Preconditions) (range : Option RangeSpec)
    (representation : Representation) : Decision :=
  evaluateRequest method preconditions range (some representation)

/-- Evaluates a request after exact lookup proved the object absent. -/
def evaluateAbsent (method : Method) (preconditions : Preconditions) (range : Option RangeSpec) :
    Decision :=
  evaluateRequest method preconditions range none

/-- A 206 decision is a `GET` of a non-empty interval inside the
representation. -/
theorem partial_within {method : Method} {preconditions : Preconditions}
    {range : Option RangeSpec} {representation : Option Representation} {interval : ByteRange}
    (decided : evaluateRequest method preconditions range representation = .servePartial interval) :
    method = .get ∧ ∃ current, representation = some current ∧ interval.first ≤ interval.last ∧
      interval.last < current.completeLength := by
  cases representation with
  | none =>
    simp only [evaluateRequest] at decided
    split at decided
    · simp at decided
    · split at decided <;> simp at decided
  | some current =>
    cases method with
    | head =>
      simp only [evaluateRequest] at decided
      split at decided
      · simp at decided
      · split at decided <;> simp at decided
    | get =>
      cases range with
      | none =>
        simp only [evaluateRequest] at decided
        split at decided
        · simp at decided
        · split at decided <;> simp at decided
      | some spec =>
        simp only [evaluateRequest] at decided
        split at decided
        · simp at decided
        · split at decided
          · simp at decided
          · split at decided
            · simp at decided
            · split at decided
              · rename_i resolved
                simp only [Decision.servePartial.injEq] at decided
                rw [← decided]
                exact ⟨rfl, current, rfl, resolve_within resolved⟩
              · simp at decided

/-- A 416 decision carries the representation's complete length. -/
theorem unsatisfiable_reports_length {method : Method} {preconditions : Preconditions}
    {range : Option RangeSpec} {representation : Option Representation} {reported : Nat}
    (decided : evaluateRequest method preconditions range representation =
      .rangeNotSatisfiable reported) :
    ∃ current, representation = some current ∧ reported = current.completeLength := by
  cases representation with
  | none =>
    simp only [evaluateRequest] at decided
    split at decided
    · simp at decided
    · split at decided <;> simp at decided
  | some current =>
    cases method with
    | head =>
      simp only [evaluateRequest] at decided
      split at decided
      · simp at decided
      · split at decided <;> simp at decided
    | get =>
      cases range with
      | none =>
        simp only [evaluateRequest] at decided
        split at decided
        · simp at decided
        · split at decided <;> simp at decided
      | some spec =>
        simp only [evaluateRequest] at decided
        split at decided
        · simp at decided
        · split at decided
          · simp at decided
          · split at decided
            · simp at decided
            · split at decided
              · simp at decided
              · rename_i resolved
                simp only [Decision.rangeNotSatisfiable.injEq] at decided
                rw [← decided]
                exact ⟨current, rfl, resolve_unsatisfiable resolved⟩

/-- A failed precondition yields 412 and nothing else. -/
theorem failed_precondition {preconditions : Preconditions}
    {representation : Option Representation}
    (fails : failsPrecondition preconditions representation = true) (method : Method)
    (range : Option RangeSpec) :
    evaluateRequest method preconditions range representation = .preconditionFailed := by
  simp [evaluateRequest, fails]

/-- Bytes are sent only for a `GET` of an existing representation whose
preconditions all passed. -/
theorem body_requires_preconditions {method : Method} {preconditions : Preconditions}
    {range : Option RangeSpec} {representation : Option Representation}
    (sends : (evaluateRequest method preconditions range representation).sendsBody = true) :
    method = .get ∧ representation.isSome = true ∧
      failsPrecondition preconditions representation = false ∧
      unchanged preconditions representation = false := by
  simp only [evaluateRequest] at sends
  split at sends
  · simp [Decision.sendsBody] at sends
  · rename_i passes
    split at sends
    · simp [Decision.sendsBody] at sends
    · rename_i changed
      cases representation with
      | none => simp [Decision.sendsBody] at sends
      | some current =>
        cases method with
        | head => simp [Decision.sendsBody] at sends
        | get => exact ⟨rfl, rfl, by simpa using passes, by simpa using changed⟩

/-- With `If-Match` present, `If-Unmodified-Since` has no effect. -/
theorem ifMatch_overrides (method : Method) (preconditions : Preconditions)
    (range : Option RangeSpec) (representation : Option Representation) (other : Option Int)
    (present : preconditions.ifMatch.isSome = true) :
    evaluateRequest method { preconditions with ifUnmodifiedSince := other } range representation =
      evaluateRequest method preconditions range representation := by
  obtain ⟨ifMatch, ifUnmodifiedSince, ifNoneMatch, ifModifiedSince, ifRange⟩ := preconditions
  cases ifMatch with
  | none => simp at present
  | some condition => rfl

/-- With `If-None-Match` present, `If-Modified-Since` has no effect. -/
theorem ifNoneMatch_overrides (method : Method) (preconditions : Preconditions)
    (range : Option RangeSpec) (representation : Option Representation) (other : Option Int)
    (present : preconditions.ifNoneMatch.isSome = true) :
    evaluateRequest method { preconditions with ifModifiedSince := other } range representation =
      evaluateRequest method preconditions range representation := by
  obtain ⟨ifMatch, ifUnmodifiedSince, ifNoneMatch, ifModifiedSince, ifRange⟩ := preconditions
  cases ifNoneMatch with
  | none => simp at present
  | some condition => rfl

/-- `HEAD` ignores `Range`. -/
theorem head_ignores_range (preconditions : Preconditions) (range : Option RangeSpec)
    (representation : Option Representation) :
    evaluateRequest .head preconditions range representation =
      evaluateRequest .head preconditions none representation := by
  simp only [evaluateRequest]

/-- `HEAD` never sends a body. -/
theorem head_no_body (preconditions : Preconditions) (range : Option RangeSpec)
    (representation : Option Representation) :
    (evaluateRequest .head preconditions range representation).sendsBody = false := by
  simp only [evaluateRequest]
  split
  · rfl
  · split
    · rfl
    · cases representation <;> rfl

/-- `HEAD` reports the status a `GET` without a range would. -/
theorem head_matches_get (preconditions : Preconditions) (range : Option RangeSpec)
    (representation : Option Representation) :
    (evaluateRequest .head preconditions range representation).status =
      (evaluateRequest .get preconditions none representation).status := by
  simp only [evaluateRequest]
  split
  · rfl
  · split
    · rfl
    · cases representation <;> rfl

/-- An absent object yields 412 when `If-Match` is present and 404
otherwise; it is never "not modified". -/
theorem absent_decision (method : Method) (preconditions : Preconditions)
    (range : Option RangeSpec) :
    evaluateAbsent method preconditions range =
      if preconditions.ifMatch.isSome then .preconditionFailed else .notFound := by
  obtain ⟨ifMatch, ifUnmodifiedSince, ifNoneMatch, ifModifiedSince, ifRange⟩ := preconditions
  cases ifMatch <;> cases ifNoneMatch <;> cases ifUnmodifiedSince <;> cases ifModifiedSince <;>
    simp [evaluateAbsent, evaluateRequest, failsPrecondition, unchanged, modifiedAt,
      TagCondition.matchesStrongly, TagCondition.matchesWeakly]

/-- A range guarded by an `If-Range` that does not identify the current
representation is ignored: the full representation is served. -/
theorem ifRange_mismatch_full {preconditions : Preconditions} {current : Representation}
    (passes : failsPrecondition preconditions (some current) = false)
    (changed : unchanged preconditions (some current) = false)
    (mismatch : rangeGuardFails preconditions current = true) (spec : RangeSpec) :
    evaluate .get preconditions (some spec) current = .serveFull .get := by
  simp [evaluate, evaluateRequest, passes, changed, mismatch]

/-- An `If-Range` date later than the representation's last-modified time
does not authorize a partial response: the client's bytes belong to a
different representation, so the full one is served. -/
theorem stale_date_serves_full :
    evaluate .get ⟨none, none, none, none, some (.date 200)⟩ (some (.closed 0 9))
      ⟨100, ⟨false, [97]⟩, some ⟨150, true⟩, .mutablePointer⟩ = .serveFull .get ∧
    evaluate .get ⟨none, none, none, none, some (.date 150)⟩ (some (.closed 0 9))
      ⟨100, ⟨false, [97]⟩, some ⟨150, true⟩, .mutablePointer⟩ = .servePartial ⟨0, 9⟩ := by
  decide

/-! ## Protocol equivalence -/

/-- A placement able to answer: its identity and the verified representation
it holds. -/
structure Origin where
  /-- The placement's identity. -/
  placement : Nat
  /-- The representation verified for the object on this placement. -/
  representation : Representation
  deriving DecidableEq, Repr

/-- The decision for a request answered from an origin. -/
def respond (origin : Origin) (method : Method) (preconditions : Preconditions)
    (range : Option RangeSpec) : Decision :=
  evaluate method preconditions range origin.representation

/-- Two origins holding the same verified representation produce the same
decision for every request: which placement answered is not observable in
the protocol outcome. -/
theorem protocol_equivalent {a b : Origin} (same : a.representation = b.representation)
    (method : Method) (preconditions : Preconditions) (range : Option RangeSpec) :
    respond a method preconditions range = respond b method preconditions range := by
  simp [respond, same]

end Hub.Delivery.Http
