import Hub.Delivery.Access
import Hub.Delivery.Http

/-!
# Response metadata, cache policy, and origin failures

`Hub.Delivery.Http` decides the outcome of a request. This module derives
what surrounds that outcome: the headers a response may carry, whether a
shared cache may store it, and what the Hub does when the origin it selected
fails.

## Design

* **Headers are derived, never forwarded.** `metadata` computes
  `Accept-Ranges`, `Content-Range`, `Content-Length`, `ETag`,
  `Last-Modified`, and `Cache-Control` from the decision and the verified
  representation. No origin header is an input.
* **Shared caching is the exception.** A response is cacheable by shared
  caches only when it carries a representation's validators (200, 206, or
  304) and its privacy class is shared; `Access.privacy` makes that class
  shared only for an uncredentialed request on an anonymous route of a
  public surface. An immutable object is then cacheable for a year and a
  mutable pointer for a minute with revalidation.
* **A terminal response is never stored.** 404, 412, 416, and every failure
  carry `no-store` (`private, no-store` when confidential). A transient
  failure or a not-found therefore cannot be remembered by a cache as the
  object's absence.
* **Origin statuses are never forwarded.** The Hub computed the outcome
  itself, so the only acceptable origin answers are 200 for a full read and
  206 for a ranged read; either one for the other request is treated as
  corruption. Connection failures, timeouts, 404, 429, 502, 503, 504,
  presence mismatches, and corruption may try another placement before the
  response starts. Every other status, including an origin's 401 or 403,
  becomes a sanitized 502 and is not retried, so a fallback cannot broaden
  access. A failure after the response started aborts it.

## What an implementer must do

Emit exactly the fields of `metadata`. Never copy `Cache-Control`, `ETag`,
`Content-Length`, or a status from an origin response. Classify every origin
failure with `classifyOriginFailure` and every origin status with
`classifyOriginStatus` before sending anything to the client.

## Theorems

* `partial_length`: a 206 response's length is the interval's length and at
  most the complete length.
* `confidential_never_shared`, `terminal_never_shared`: a confidential
  response, and any response without a representation, is never
  shared-cacheable.
* `authenticated_route_never_shared`, `restricted_surface_never_shared`: no
  response on a non-anonymous route or a non-public surface is
  shared-cacheable.
* `retry_before_start_only`: another placement is tried only before the
  response starts.
* `auth_failure_never_retries`: an origin 401 or 403 is never retried.
* `origin_status_accept_iff`: an origin status is accepted only when it is
  exactly the expected one.
* `failure_client_status`: every origin failure ends as a generic 502 or an
  aborted response.
-/

namespace Hub.Delivery.Http

/-! ## Response metadata and cache policy -/

/-- The cache policy of a response. -/
inductive CacheControl where
  /-- `public, max-age=31536000, immutable`. -/
  | publicImmutable
  /-- `public, max-age=60, must-revalidate`. -/
  | publicMutable
  /-- `private, no-store`. -/
  | privateNoStore
  /-- `no-store`. -/
  | noStore
  deriving DecidableEq, Repr

/-- The `Cache-Control` field value. -/
def CacheControl.header : CacheControl → String
  | .publicImmutable => "public, max-age=31536000, immutable"
  | .publicMutable => "public, max-age=60, must-revalidate"
  | .privateNoStore => "private, no-store"
  | .noStore => "no-store"

/-- Whether a shared cache may store the response. -/
def CacheControl.sharedCacheable : CacheControl → Bool
  | .publicImmutable => true
  | .publicMutable => true
  | _ => false

/-- The cache policy of a response that carries a representation. -/
def representationCache (privacy : Access.Privacy) (mutability : Mutability) : CacheControl :=
  match privacy, mutability with
  | .confidential, _ => .privateNoStore
  | .shared, .immutable => .publicImmutable
  | .shared, .mutablePointer => .publicMutable

/-- The cache policy of a response without a representation. -/
def terminalCache : Access.Privacy → CacheControl
  | .confidential => .privateNoStore
  | .shared => .noStore

/-- A `Content-Range` value. -/
inductive ContentRange where
  /-- `bytes first-last/complete`. -/
  | satisfied (first last completeLength : Nat)
  /-- `bytes */complete`. -/
  | unsatisfied (completeLength : Nat)
  deriving DecidableEq, Repr

/-- The only content and cache fields a response may carry. -/
structure Metadata where
  /-- Whether to emit `Accept-Ranges: bytes`. -/
  acceptRanges : Bool
  /-- `Content-Range`, when required. -/
  contentRange : Option ContentRange
  /-- `Content-Length` of the selected representation or interval. -/
  contentLength : Option Nat
  /-- `ETag`. -/
  etag : Option EntityTag
  /-- `Last-Modified`, in Unix seconds. -/
  lastModified : Option Int
  /-- `Cache-Control`. -/
  cacheControl : CacheControl
  deriving DecidableEq, Repr

/-- The metadata of a response without a representation. -/
def terminalMetadata (privacy : Access.Privacy) : Metadata :=
  ⟨false, none, none, none, none, terminalCache privacy⟩

/-- The metadata of a response that carries a representation's validators. -/
def representationMetadata (privacy : Access.Privacy) (current : Representation) : Metadata :=
  ⟨true, none, none, some current.etag, current.lastModified.map (·.timestamp),
    representationCache privacy current.mutability⟩

/-- Derives the response metadata from the decision, the privacy class, and
the verified representation. -/
def metadata (privacy : Access.Privacy) (decision : Decision)
    (representation : Option Representation) : Metadata :=
  match decision, representation with
  | .serveFull _, some current =>
    { representationMetadata privacy current with contentLength := some current.completeLength }
  | .servePartial interval, some current =>
    { representationMetadata privacy current with
      contentLength := some interval.length
      contentRange := some (.satisfied interval.first interval.last current.completeLength) }
  | .notModified, some current => representationMetadata privacy current
  | .rangeNotSatisfiable completeLength, _ =>
    { terminalMetadata privacy with
      acceptRanges := true
      contentRange := some (.unsatisfied completeLength) }
  | _, _ => terminalMetadata privacy

/-- A 206 response's length is the interval's length, and is at most the
complete length. -/
theorem partial_length {method : Method} {preconditions : Preconditions} {spec : RangeSpec}
    {current : Representation} {interval : ByteRange} (privacy : Access.Privacy)
    (decided : evaluate method preconditions (some spec) current = .servePartial interval) :
    (metadata privacy (.servePartial interval) (some current)).contentLength =
        some interval.length ∧
      interval.length ≤ current.completeLength := by
  obtain ⟨_, found, same, ordered, within⟩ := partial_within decided
  simp only [Option.some.injEq] at same
  rw [← same] at within
  refine ⟨rfl, ?_⟩
  simp only [ByteRange.length]
  omega

/-- A confidential response is never shared-cacheable, whatever the
decision. -/
theorem confidential_never_shared (decision : Decision)
    (representation : Option Representation) :
    (metadata .confidential decision representation).cacheControl.sharedCacheable = false := by
  cases decision <;> cases representation <;>
    simp [metadata, terminalMetadata, representationMetadata, representationCache, terminalCache,
      CacheControl.sharedCacheable]

/-- A response without a representation (404, 412, 416) is never
shared-cacheable, so it cannot be cached as the object's absence. -/
theorem terminal_never_shared (privacy : Access.Privacy) {decision : Decision}
    (representation : Option Representation)
    (terminal : decision = .notFound ∨ decision = .preconditionFailed ∨
      ∃ completeLength, decision = .rangeNotSatisfiable completeLength) :
    (metadata privacy decision representation).cacheControl.sharedCacheable = false := by
  rcases terminal with same | same | ⟨completeLength, same⟩ <;> rw [same] <;>
    cases privacy <;> cases representation <;>
    simp [metadata, terminalMetadata, terminalCache, CacheControl.sharedCacheable]

/-- No response on a route that is not anonymous is shared-cacheable. -/
theorem authenticated_route_never_shared (visibility : Access.Visibility)
    {posture : Access.Posture} (caller : Access.Caller) (restricted : posture ≠ .anonymous)
    (decision : Decision) (representation : Option Representation) :
    (metadata (Access.privacy visibility posture caller) decision
      representation).cacheControl.sharedCacheable = false := by
  rw [Access.authenticated_route_confidential visibility caller restricted]
  exact confidential_never_shared decision representation

/-- No response from a surface that is not public is shared-cacheable. -/
theorem restricted_surface_never_shared {visibility : Access.Visibility}
    (posture : Access.Posture) (caller : Access.Caller)
    (restricted : visibility ≠ .publicSurface) (decision : Decision)
    (representation : Option Representation) :
    (metadata (Access.privacy visibility posture caller) decision
      representation).cacheControl.sharedCacheable = false := by
  rw [Access.restricted_surface_confidential posture caller restricted]
  exact confidential_never_shared decision representation

/-! ## Origin failures -/

/-- A failure observed while opening or streaming one selected origin. -/
inductive OriginFailure where
  /-- The connection failed before response headers. -/
  | connectBeforeHeaders
  /-- The request timed out before response headers. -/
  | timeoutBeforeHeaders
  /-- The origin answered with this status. -/
  | status (code : Nat)
  /-- The object is recorded present but the origin does not have it. -/
  | exactPresenceMismatch
  /-- Bytes or metadata failed verification. -/
  | verifiedCorruption
  /-- A failure after response headers or body bytes were sent. -/
  | afterResponseStarted
  deriving DecidableEq, Repr

/-- What to do about an origin failure. -/
inductive Disposition where
  /-- Try another eligible placement; a generic 502 if none is left. -/
  | retryAnotherPlacement
  /-- Return a generic 502 with no origin detail. -/
  | sanitizedBadGateway
  /-- Abort the response already started; never continue from another
  origin. -/
  | abortStartedResponse
  deriving DecidableEq, Repr

/-- Classifies an origin failure. -/
def classifyOriginFailure : OriginFailure → Disposition
  | .connectBeforeHeaders => .retryAnotherPlacement
  | .timeoutBeforeHeaders => .retryAnotherPlacement
  | .exactPresenceMismatch => .retryAnotherPlacement
  | .verifiedCorruption => .retryAnotherPlacement
  | .afterResponseStarted => .abortStartedResponse
  | .status code =>
    if code = 404 ∨ code = 429 ∨ code = 502 ∨ code = 503 ∨ code = 504 then .retryAnotherPlacement
    else .sanitizedBadGateway

/-- The client status a disposition ends in when no placement is left, or
none when a started response is aborted. -/
def Disposition.clientStatus : Disposition → Option Nat
  | .retryAnotherPlacement => some 502
  | .sanitizedBadGateway => some 502
  | .abortStartedResponse => none

/-- The body the Hub asked the origin for. -/
inductive BodyExpectation where
  /-- The complete representation: status 200 expected. -/
  | full
  /-- One interval: status 206 expected. -/
  | interval
  deriving DecidableEq, Repr

/-- The interpretation of an origin status. -/
inductive StatusDisposition where
  /-- Accept a complete body. -/
  | acceptFull
  /-- Accept one interval, subject to independent verification. -/
  | acceptPartial
  /-- Treat as a failure. -/
  | failure (disposition : Disposition)
  deriving DecidableEq, Repr

/-- Classifies an origin status before any client response starts. -/
def classifyOriginStatus (code : Nat) (expected : BodyExpectation) : StatusDisposition :=
  if code = 200 then
    match expected with
    | .full => .acceptFull
    | .interval => .failure .retryAnotherPlacement
  else if code = 206 then
    match expected with
    | .interval => .acceptPartial
    | .full => .failure .retryAnotherPlacement
  else .failure (classifyOriginFailure (.status code))

/-- Another placement is tried only for a failure before the response
started. -/
theorem retry_before_start_only {failure : OriginFailure}
    (retry : classifyOriginFailure failure = .retryAnotherPlacement) :
    failure ≠ .afterResponseStarted := by
  intro same
  rw [same] at retry
  simp [classifyOriginFailure] at retry

/-- An origin authentication or authorization failure never tries another
placement, so a fallback cannot broaden access. -/
theorem auth_failure_never_retries :
    classifyOriginFailure (.status 401) = .sanitizedBadGateway ∧
      classifyOriginFailure (.status 403) = .sanitizedBadGateway := by
  decide

/-- An origin status is accepted only when it is exactly the one expected:
200 for a full read, 206 for a ranged read. -/
theorem origin_status_accept_iff (code : Nat) (expected : BodyExpectation) :
    (classifyOriginStatus code expected = .acceptFull ↔ code = 200 ∧ expected = .full) ∧
      (classifyOriginStatus code expected = .acceptPartial ↔
        code = 206 ∧ expected = .interval) := by
  simp only [classifyOriginStatus]
  by_cases full : code = 200
  · cases expected <;> simp [full]
  · by_cases ranged : code = 206
    · cases expected <;> simp [ranged]
    · simp [full, ranged]

/-- Every origin failure ends as a generic 502 or an aborted response; no
origin status reaches the client. -/
theorem failure_client_status (failure : OriginFailure) :
    (classifyOriginFailure failure).clientStatus = some 502 ∨
      failure = .afterResponseStarted := by
  cases failure with
  | status code =>
    simp only [classifyOriginFailure]
    split <;> simp [Disposition.clientStatus]
  | afterResponseStarted => exact .inr rfl
  | _ => exact .inl rfl

end Hub.Delivery.Http
