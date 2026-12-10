import Hub.Delivery.Http

/-!
# Header classification at the origin boundary

A proxied read crosses two boundaries. The client's request headers must
not reach the storage origin, and the origin's response headers must not
reach the client, except for a short list whose values the Hub re-derives.
This module is the two classification tables as data, the functions that
apply them, and the derivation of the only headers an origin read carries.

## Design

* **Allowlists, not blocklists.** A client request header is either parsed
  into a shared type (`Range` and the five conditional headers) or
  stripped. An origin response header is either a candidate to verify
  against the object's verified metadata (seven fields) or stripped. A
  header nobody listed is stripped, so a new header is safe by default.
* **Stripped headers carry a reason**, checked in a fixed order: an invalid
  field name; a hop-by-hop field, including any field the message's own
  `Connection` header nominates; a credential; a forwarded-identity or
  redirect field; and finally "not on the list". The `Connection` check
  comes before the allowlist, so an origin cannot have `Content-Length`
  forwarded unverified by nominating it, and cannot have it trusted either.
* **Names are compared without case.** Classification depends on the name
  only through its lower-case form.
* **"Verify" is not "forward".** An origin's `ETag`, `Content-Length`,
  `Content-Range`, `Content-Type`, `Last-Modified`, `Accept-Ranges`, and
  `Cache-Control` are compared with the verified representation; what the
  client receives is the value derived in `Hub.Delivery.Response`.
* **The origin request is derived, not copied** (`deriveOriginRequest`). It
  carries the range the Hub resolved, the client's conditions re-rendered
  from their parsed form, and a reference to the placement's own
  credential. `If-Range` is sent only with a range. A decision that ends at
  the Hub (304, 404, 412, 416) opens no origin read.

## What an implementer must do

Classify every header with these functions and act only on the
disposition. Never copy a client header to an origin request or an origin
header to a client response. Parse the message's `Connection` header with
`parseConnection` first; a malformed `Connection` header fails the message.

## Theorems

* `client_parse_spec`: a client header is parsed only if its name is a
  valid token, is not hop-by-hop or nominated by `Connection`, and is on
  the conditional and range list.
* `credential_never_forwarded`: `Authorization`, `Proxy-Authorization`,
  `Cookie`, and `Cookie2` are never parsed for forwarding, in any case.
* `hop_by_hop_never_forwarded`: a standard or nominated hop-by-hop field is
  never parsed for forwarding.
* `forwarded_identity_never_forwarded`: forwarding and proxy identity
  fields, including every `X-Forwarded-` and `CF-` field, are never parsed
  for forwarding.
* `origin_verify_spec`: an origin header is a verification candidate only
  if its name is a valid token, is not hop-by-hop or nominated, and is one
  of the seven metadata fields.
* `set_cookie_never_reaches_client`: `Set-Cookie` and `Set-Cookie2` are
  never candidates.
* `origin_credentials_never_reach_client`: authentication challenges and
  credentials from the origin are never candidates.
* `origin_location_never_reaches_client`: `Location` and
  `Content-Location` are never candidates.
* `transport_evidence_never_reaches_client`: forwarding, proxy, provider
  request-id, and Hub-internal evidence fields are never candidates.
* `nominated_never_verified`: a field nominated by the origin's
  `Connection` header is never a candidate, even `Content-Length`.
* `terminal_opens_no_origin`: a decision that ends at the Hub derives no
  origin request.
* `derived_headers_closed`: a derived origin request carries exactly one
  placement credential reference, last, and `If-Range` only with a range.
* `classification_examples`: each disposition and strip reason.
* `connection_examples`: parsing `Connection`.

Supporting lemmas:

* `lookupName_mem`: a successful lookup returns a listed pair.
* `clientNames_clean`, `originNames_clean`, `origin_candidate_clean`: the
  allowlists contain no credential, forwarding, cookie, redirect, or
  evidence name.
* `conditionHeaders_kind`: a condition header is not a range, an
  `If-Range`, or a credential reference.
-/

namespace Hub.Delivery.Http

open Hub.Retention (Text text splitOn trim)

/-! ## Names -/

/-- A character of an HTTP token. -/
def isTchar (c : Nat) : Bool :=
  (decide (48 ≤ c) && decide (c ≤ 57)) || (decide (65 ≤ c) && decide (c ≤ 90))
    || (decide (97 ≤ c) && decide (c ≤ 122))
    || [33, 35, 36, 37, 38, 39, 42, 43, 45, 46, 94, 95, 96, 124, 126].contains c

/-- A valid field name: a non-empty token. -/
def isToken (name : Text) : Bool :=
  !name.isEmpty && name.all isTchar

/-- The lower-case form of a field name. -/
def lowerName (name : Text) : Text :=
  name.map lower

/-- The standard hop-by-hop fields. -/
def hopByHop : List Text :=
  [text "connection", text "keep-alive", text "proxy-connection", text "te", text "trailer",
    text "transfer-encoding", text "upgrade"]

/-- Fields that carry the client's credentials. -/
def clientCredentials : List Text :=
  [text "authorization", text "proxy-authorization", text "cookie", text "cookie2"]

/-- Whether a lower-case name asserts a forwarded network position, proxy
path, or external identity. -/
def isForwardedIdentity (name : Text) : Bool :=
  name == text "forwarded" || name == text "via" || name == text "x-real-ip"
    || name == text "true-client-ip" || (text "x-forwarded-").isPrefixOf name
    || (text "cf-").isPrefixOf name

/-- Fields that carry an origin's authentication challenge or credential. -/
def originCredentials : List Text :=
  [text "authorization", text "proxy-authorization", text "www-authenticate",
    text "proxy-authenticate", text "authentication-info", text "proxy-authentication-info"]

/-- Fields by which an origin would set client state. -/
def cookieSetters : List Text :=
  [text "set-cookie", text "set-cookie2"]

/-- Fields by which an origin would send the client elsewhere. -/
def locationFields : List Text :=
  [text "location", text "content-location"]

/-- Whether a lower-case name is evidence of the transport or of the
backend behind the Hub: forwarding and proxy fields, storage-provider
request identifiers, and the Hub's own ingress and egress evidence. -/
def isTransportEvidence (name : Text) : Bool :=
  isForwardedIdentity name || name == text "server" || (text "x-aos-").isPrefixOf name
    || (text "x-amz-").isPrefixOf name || (text "x-goog-").isPrefixOf name
    || (text "x-ms-").isPrefixOf name

/-- The value paired with a name. -/
def lookupName {α : Type} (name : Text) : List (Text × α) → Option α
  | [] => none
  | (candidate, value) :: rest => if candidate = name then some value else lookupName name rest

/-- A successful lookup returns a listed pair. -/
theorem lookupName_mem {α : Type} {name : Text} {value : α} :
    ∀ {table : List (Text × α)}, lookupName name table = some value → (name, value) ∈ table
  | [], found => by simp [lookupName] at found
  | (candidate, other) :: rest, found => by
    simp only [lookupName] at found
    split at found
    · rename_i same
      simp only [Option.some.injEq] at found
      rw [same, found]; simp
    · exact List.mem_cons_of_mem _ (lookupName_mem found)

/-! ## `Connection` -/

/-- Why a `Connection` header is refused. -/
inductive ConnectionError where
  /-- A value begins or ends with a comma or contains two in a row. -/
  | emptyOption
  /-- An option is not a token. -/
  | invalidOption
  deriving DecidableEq, Repr

/-- Adds the options of one field value to those collected so far. -/
def addOptions (collected : List Text) : List Text → Except ConnectionError (List Text)
  | [] => .ok collected
  | member :: rest =>
    if (trim member).isEmpty then .error .emptyOption
    else if !isToken (trim member) then .error .invalidOption
    else if collected.contains (lowerName (trim member)) then addOptions collected rest
    else addOptions (collected ++ [lowerName (trim member)]) rest

/-- Parses every `Connection` field value of a message into lower-case
option names without repeats. -/
def parseConnection (values : List Text) : Except ConnectionError (List Text) :=
  values.foldl (fun collected value =>
    match collected with
    | .error reason => .error reason
    | .ok options => addOptions options (splitOn 44 value)) (.ok [])

/-! ## Client request headers -/

/-- A client request field the Hub parses. -/
inductive ClientField where
  /-- `Range`. -/
  | range
  /-- `If-Match`. -/
  | ifMatch
  /-- `If-Unmodified-Since`. -/
  | ifUnmodifiedSince
  /-- `If-None-Match`. -/
  | ifNoneMatch
  /-- `If-Modified-Since`. -/
  | ifModifiedSince
  /-- `If-Range`. -/
  | ifRange
  deriving DecidableEq, Repr

/-- Why a client request field is dropped at the origin boundary. -/
inductive ClientStrip where
  /-- A standard or nominated hop-by-hop field. -/
  | hopByHop
  /-- A client credential. -/
  | clientCredential
  /-- A forwarded network, proxy, or identity assertion. -/
  | forwardedIdentity
  /-- The name is not a token. -/
  | invalidName
  /-- The field is not on the list. -/
  | notAllowlisted
  deriving DecidableEq, Repr

/-- What happens to a client request field. -/
inductive ClientDisposition where
  /-- Parse into the shared type; the origin gets the canonical rendering. -/
  | parse (field : ClientField)
  /-- Drop the field. -/
  | strip (reason : ClientStrip)
  deriving DecidableEq, Repr

/-- The client request fields the Hub parses. -/
def clientAllow : List (Text × ClientField) :=
  [(text "range", .range), (text "if-match", .ifMatch),
    (text "if-unmodified-since", .ifUnmodifiedSince), (text "if-none-match", .ifNoneMatch),
    (text "if-modified-since", .ifModifiedSince), (text "if-range", .ifRange)]

/-- Classifies a client request header. `options` are the parsed options of
the request's `Connection` header. -/
def classifyClient (name : Text) (options : List Text) : ClientDisposition :=
  if !isToken name then .strip .invalidName
  else if options.contains (lowerName name) || hopByHop.contains (lowerName name) then
    .strip .hopByHop
  else if clientCredentials.contains (lowerName name) then .strip .clientCredential
  else if isForwardedIdentity (lowerName name) then .strip .forwardedIdentity
  else
    match lookupName (lowerName name) clientAllow with
    | some field => .parse field
    | none => .strip .notAllowlisted

/-! ## Origin response headers -/

/-- An origin response field the Hub checks against verified metadata. -/
inductive OriginField where
  /-- `Accept-Ranges`. -/
  | acceptRanges
  /-- `Content-Range`. -/
  | contentRange
  /-- `Content-Length`. -/
  | contentLength
  /-- `Content-Type`. -/
  | contentType
  /-- `ETag`. -/
  | etag
  /-- `Last-Modified`. -/
  | lastModified
  /-- `Cache-Control`. -/
  | cacheControl
  deriving DecidableEq, Repr

/-- Why an origin response field does not reach the client. -/
inductive OriginStrip where
  /-- A standard or nominated hop-by-hop field. -/
  | hopByHop
  /-- An origin authentication challenge or credential. -/
  | originAuthentication
  /-- An attempt to set client state. -/
  | setCookie
  /-- An attempt to redirect the client to an origin location. -/
  | location
  /-- The name is not a token. -/
  | invalidName
  /-- The field is not on the list. -/
  | notAllowlisted
  deriving DecidableEq, Repr

/-- What happens to an origin response field. -/
inductive OriginDisposition where
  /-- Compare with verified metadata; the client gets the derived value. -/
  | verify (field : OriginField)
  /-- Drop the field. -/
  | strip (reason : OriginStrip)
  deriving DecidableEq, Repr

/-- The origin response fields the Hub verifies. -/
def originAllow : List (Text × OriginField) :=
  [(text "accept-ranges", .acceptRanges), (text "content-range", .contentRange),
    (text "content-length", .contentLength), (text "content-type", .contentType),
    (text "etag", .etag), (text "last-modified", .lastModified),
    (text "cache-control", .cacheControl)]

/-- Classifies an origin response header. `options` are the parsed options
of the response's `Connection` header. -/
def classifyOrigin (name : Text) (options : List Text) : OriginDisposition :=
  if !isToken name then .strip .invalidName
  else if options.contains (lowerName name) || hopByHop.contains (lowerName name) then
    .strip .hopByHop
  else if originCredentials.contains (lowerName name) then .strip .originAuthentication
  else if cookieSetters.contains (lowerName name) then .strip .setCookie
  else if locationFields.contains (lowerName name) then .strip .location
  else
    match lookupName (lowerName name) originAllow with
    | some field => .verify field
    | none => .strip .notAllowlisted

/-! ## What is never forwarded to an origin -/

/-- A client header is parsed only if its name is a valid token, is neither
a standard hop-by-hop field nor nominated by `Connection`, is not a
credential or forwarded identity, and is on the conditional and range list.
-/
theorem client_parse_spec {name : Text} {options : List Text} {field : ClientField}
    (parsed : classifyClient name options = .parse field) :
    isToken name = true ∧ lowerName name ∉ options ∧ lowerName name ∉ hopByHop ∧
      lowerName name ∉ clientCredentials ∧ isForwardedIdentity (lowerName name) = false ∧
      (lowerName name, field) ∈ clientAllow := by
  simp only [classifyClient] at parsed
  split at parsed
  · simp at parsed
  · rename_i token
    split at parsed
    · simp at parsed
    · rename_i hop
      split at parsed
      · simp at parsed
      · rename_i credential
        split at parsed
        · simp at parsed
        · rename_i forwarded
          split at parsed
          · rename_i found located
            simp only [ClientDisposition.parse.injEq] at parsed
            simp only [Bool.or_eq_true, List.contains_iff_mem, not_or] at hop
            refine ⟨by simpa using token, hop.1, hop.2, by simpa using credential,
              by simpa using forwarded, ?_⟩
            rw [← parsed]
            exact lookupName_mem located
          · simp at parsed

/-- The names on the client list: none is a credential, a forwarded
identity, or a hop-by-hop field. -/
theorem clientNames_clean :
    clientAllow.all (fun entry => !clientCredentials.contains entry.1
      && !isForwardedIdentity entry.1 && !hopByHop.contains entry.1) = true := by
  decide

/-- `Authorization`, `Proxy-Authorization`, `Cookie`, and `Cookie2`, in any
case and whatever `Connection` says, are never parsed for forwarding: a
client credential does not reach a storage origin. -/
theorem credential_never_forwarded {name : Text} (options : List Text) (field : ClientField)
    (credential : lowerName name ∈ clientCredentials) :
    classifyClient name options ≠ .parse field :=
  fun parsed => (client_parse_spec parsed).2.2.2.1 credential

/-- A standard hop-by-hop field, or one nominated by the request's
`Connection` header, is never parsed for forwarding. -/
theorem hop_by_hop_never_forwarded {name : Text} {options : List Text} (field : ClientField)
    (hop : lowerName name ∈ hopByHop ∨ lowerName name ∈ options) :
    classifyClient name options ≠ .parse field := by
  intro parsed
  have facts := client_parse_spec parsed
  rcases hop with standard | nominated
  · exact facts.2.2.1 standard
  · exact facts.2.1 nominated

/-- `Forwarded`, `Via`, `X-Real-IP`, `True-Client-IP`, and every
`X-Forwarded-` and `CF-` field are never parsed for forwarding: a client
cannot assert its network position or identity to an origin through the
Hub. -/
theorem forwarded_identity_never_forwarded {name : Text} (options : List Text)
    (field : ClientField) (forwarded : isForwardedIdentity (lowerName name) = true) :
    classifyClient name options ≠ .parse field := by
  intro parsed
  have clean := (client_parse_spec parsed).2.2.2.2.1
  rw [forwarded] at clean
  simp at clean

/-! ## What never reaches a client -/

/-- An origin header is a verification candidate only if its name is a
valid token, is neither a standard hop-by-hop field nor nominated by the
response's `Connection` header, and is one of the seven metadata fields. -/
theorem origin_verify_spec {name : Text} {options : List Text} {field : OriginField}
    (verified : classifyOrigin name options = .verify field) :
    isToken name = true ∧ lowerName name ∉ options ∧ lowerName name ∉ hopByHop ∧
      (lowerName name, field) ∈ originAllow := by
  simp only [classifyOrigin] at verified
  split at verified
  · simp at verified
  · rename_i token
    split at verified
    · simp at verified
    · rename_i hop
      split at verified
      · simp at verified
      · split at verified
        · simp at verified
        · split at verified
          · simp at verified
          · split at verified
            · rename_i found located
              simp only [OriginDisposition.verify.injEq] at verified
              simp only [Bool.or_eq_true, List.contains_iff_mem, not_or] at hop
              refine ⟨by simpa using token, hop.1, hop.2, ?_⟩
              rw [← verified]
              exact lookupName_mem located
            · simp at verified

/-- The names on the origin list: none is a cookie setter, a credential or
challenge, a redirect, or transport evidence. -/
theorem originNames_clean :
    originAllow.all (fun entry => !cookieSetters.contains entry.1
      && !originCredentials.contains entry.1 && !locationFields.contains entry.1
      && !isTransportEvidence entry.1) = true := by
  decide

/-- What the origin list excludes, for a name that is a candidate. -/
theorem origin_candidate_clean {name : Text} {options : List Text} {field : OriginField}
    (verified : classifyOrigin name options = .verify field) :
    lowerName name ∉ cookieSetters ∧ lowerName name ∉ originCredentials ∧
      lowerName name ∉ locationFields ∧ isTransportEvidence (lowerName name) = false := by
  have listed := (origin_verify_spec verified).2.2.2
  have clean := List.all_eq_true.mp originNames_clean (lowerName name, field) listed
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at clean
  exact ⟨by simpa using clean.1.1.1, by simpa using clean.1.1.2, by simpa using clean.1.2,
    clean.2⟩

/-- `Set-Cookie` and `Set-Cookie2` from an origin are never candidates: an
origin cannot set state in the client through the Hub. -/
theorem set_cookie_never_reaches_client {name : Text} (options : List Text) (field : OriginField)
    (cookie : lowerName name ∈ cookieSetters) : classifyOrigin name options ≠ .verify field :=
  fun verified => (origin_candidate_clean verified).1 cookie

/-- An origin's authentication challenge or credential is never a candidate.
-/
theorem origin_credentials_never_reach_client {name : Text} (options : List Text)
    (field : OriginField) (credential : lowerName name ∈ originCredentials) :
    classifyOrigin name options ≠ .verify field :=
  fun verified => (origin_candidate_clean verified).2.1 credential

/-- `Location` and `Content-Location` from an origin are never candidates:
the client is never sent to an origin address. -/
theorem origin_location_never_reaches_client {name : Text} (options : List Text)
    (field : OriginField) (redirect : lowerName name ∈ locationFields) :
    classifyOrigin name options ≠ .verify field :=
  fun verified => (origin_candidate_clean verified).2.2.1 redirect

/-- Forwarding and proxy fields, storage-provider request identifiers, the
`Server` field, and the Hub's own ingress and egress evidence are never
candidates: nothing about the path behind the Hub reaches a client. -/
theorem transport_evidence_never_reaches_client {name : Text} (options : List Text)
    (field : OriginField) (evidence : isTransportEvidence (lowerName name) = true) :
    classifyOrigin name options ≠ .verify field := by
  intro verified
  have clean := (origin_candidate_clean verified).2.2.2
  rw [evidence] at clean
  simp at clean

/-- A field the origin's `Connection` header nominates is never a
candidate, even one of the seven metadata fields. -/
theorem nominated_never_verified {name : Text} {options : List Text} (field : OriginField)
    (nominated : lowerName name ∈ options) : classifyOrigin name options ≠ .verify field :=
  fun verified => (origin_verify_spec verified).2.1 nominated

/-! ## The derived origin request -/

/-- A header of the origin request the Hub builds. There is no constructor
for a client credential, a cookie, or a forwarded field. -/
inductive OriginRequestHeader where
  /-- The exact range the Hub resolved. -/
  | range (interval : ByteRange)
  /-- The client's `If-Match`, re-rendered. -/
  | ifMatch (condition : TagCondition)
  /-- The client's `If-Unmodified-Since`, re-rendered. -/
  | ifUnmodifiedSince (timestamp : Int)
  /-- The client's `If-None-Match`, re-rendered. -/
  | ifNoneMatch (condition : TagCondition)
  /-- The client's `If-Modified-Since`, re-rendered. -/
  | ifModifiedSince (timestamp : Int)
  /-- The client's `If-Range`, re-rendered. -/
  | ifRange (condition : IfRange)
  /-- A reference to the selected placement's own credential. -/
  | placementAuthorization (placement : Nat)
  deriving DecidableEq, Repr

/-- The headers of an optional value. -/
def optionalHeader {α : Type} (build : α → OriginRequestHeader) : Option α →
    List OriginRequestHeader
  | some value => [build value]
  | none => []

/-- The conditional headers the origin re-evaluates, in a fixed order. -/
def conditionHeaders (preconditions : Preconditions) : List OriginRequestHeader :=
  optionalHeader .ifMatch preconditions.ifMatch
    ++ optionalHeader .ifUnmodifiedSince preconditions.ifUnmodifiedSince
    ++ optionalHeader .ifNoneMatch preconditions.ifNoneMatch
    ++ optionalHeader .ifModifiedSince preconditions.ifModifiedSince

/-- The method and headers of the origin read for a decision, or nothing
when the decision ends at the Hub. -/
def deriveOriginRequest (decision : Decision) (preconditions : Preconditions) (placement : Nat) :
    Option (Method × List OriginRequestHeader) :=
  match decision with
  | .serveFull method =>
    some (method, conditionHeaders preconditions ++ [.placementAuthorization placement])
  | .servePartial interval =>
    some (.get, .range interval :: conditionHeaders preconditions
      ++ optionalHeader .ifRange preconditions.ifRange ++ [.placementAuthorization placement])
  | .notModified => none
  | .preconditionFailed => none
  | .rangeNotSatisfiable _ => none
  | .notFound => none

/-- A decision that ends at the Hub (304, 404, 412, 416) derives no origin
request: no origin is opened for it. -/
theorem terminal_opens_no_origin {decision : Decision} (preconditions : Preconditions)
    (placement : Nat) (terminal : decision.status ≠ 200 ∧ decision.status ≠ 206) :
    deriveOriginRequest decision preconditions placement = none := by
  cases decision <;> simp [Decision.status] at terminal <;> rfl

/-- A condition header is never a range, an `If-Range`, or a credential
reference. -/
theorem conditionHeaders_kind {preconditions : Preconditions} {header : OriginRequestHeader}
    (member : header ∈ conditionHeaders preconditions) :
    (∀ interval, header ≠ .range interval) ∧ (∀ condition, header ≠ .ifRange condition) ∧
      ∀ placement, header ≠ .placementAuthorization placement := by
  obtain ⟨ifMatch, ifUnmodifiedSince, ifNoneMatch, ifModifiedSince, ifRange⟩ := preconditions
  cases ifMatch <;> cases ifUnmodifiedSince <;> cases ifNoneMatch <;> cases ifModifiedSince <;>
    simp [conditionHeaders, optionalHeader] at member <;>
    (try rcases member with rfl | rfl | rfl | rfl) <;> (try rcases member with rfl | rfl | rfl) <;>
    (try rcases member with rfl | rfl) <;> (try subst member) <;> simp

/-- A derived origin request ends with the selected placement's credential
reference and carries no other; and it carries `If-Range` only together with
a range. -/
theorem derived_headers_closed {decision : Decision} {preconditions : Preconditions}
    {placement : Nat} {method : Method} {headers : List OriginRequestHeader}
    (derived : deriveOriginRequest decision preconditions placement = some (method, headers)) :
    (∃ front, headers = front ++ [.placementAuthorization placement] ∧
      ∀ header ∈ front, ∀ other, header ≠ .placementAuthorization other) ∧
      ((∃ condition, OriginRequestHeader.ifRange condition ∈ headers) →
        ∃ interval, OriginRequestHeader.range interval ∈ headers) := by
  cases decision with
  | serveFull served =>
    simp only [deriveOriginRequest, Option.some.injEq, Prod.mk.injEq] at derived
    rw [← derived.2]
    refine ⟨⟨conditionHeaders preconditions, rfl, fun header member other =>
      (conditionHeaders_kind member).2.2 other⟩, ?_⟩
    rintro ⟨condition, member⟩
    simp only [List.mem_append, List.mem_singleton, reduceCtorEq, or_false] at member
    exact absurd rfl ((conditionHeaders_kind member).2.1 condition)
  | servePartial interval =>
    simp only [deriveOriginRequest, Option.some.injEq, Prod.mk.injEq] at derived
    rw [← derived.2]
    refine ⟨⟨.range interval :: conditionHeaders preconditions
      ++ optionalHeader .ifRange preconditions.ifRange, by simp, ?_⟩,
      fun _ => ⟨interval, by simp⟩⟩
    intro header member other
    simp only [List.cons_append, List.mem_cons, List.mem_append] at member
    rcases member with isRange | inConditions | inIfRange
    · rw [isRange]; simp
    · exact (conditionHeaders_kind inConditions).2.2 other
    · cases guard : preconditions.ifRange with
      | none => rw [guard] at inIfRange; simp [optionalHeader] at inIfRange
      | some condition =>
        rw [guard] at inIfRange
        simp only [optionalHeader, List.mem_singleton] at inIfRange
        rw [inIfRange]; simp
  | notModified => simp [deriveOriginRequest] at derived
  | preconditionFailed => simp [deriveOriginRequest] at derived
  | rangeNotSatisfiable length => simp [deriveOriginRequest] at derived
  | notFound => simp [deriveOriginRequest] at derived

/-! ## Examples -/

/-- Each client and origin disposition. Names are matched without case; a
`Connection`-nominated field is hop-by-hop even when it is on a list. -/
theorem classification_examples :
    classifyClient (text "Range") [] = .parse .range ∧
      classifyClient (text "IF-NONE-MATCH") [] = .parse .ifNoneMatch ∧
      classifyClient (text "Authorization") [] = .strip .clientCredential ∧
      classifyClient (text "cookie") [] = .strip .clientCredential ∧
      classifyClient (text "Transfer-Encoding") [] = .strip .hopByHop ∧
      classifyClient (text "Range") [text "range"] = .strip .hopByHop ∧
      classifyClient (text "X-Forwarded-For") [] = .strip .forwardedIdentity ∧
      classifyClient (text "CF-Connecting-IP") [] = .strip .forwardedIdentity ∧
      classifyClient (text "X-AOS-Delivery-Attestation") [] = .strip .notAllowlisted ∧
      classifyClient (text "bad name") [] = .strip .invalidName ∧
      classifyClient (text "Accept") [] = .strip .notAllowlisted ∧
      classifyOrigin (text "ETag") [] = .verify .etag ∧
      classifyOrigin (text "Content-Length") [] = .verify .contentLength ∧
      classifyOrigin (text "Content-Length") [text "content-length"] = .strip .hopByHop ∧
      classifyOrigin (text "Set-Cookie") [] = .strip .setCookie ∧
      classifyOrigin (text "WWW-Authenticate") [] = .strip .originAuthentication ∧
      classifyOrigin (text "Location") [] = .strip .location ∧
      classifyOrigin (text "x-amz-request-id") [] = .strip .notAllowlisted ∧
      classifyOrigin (text "Keep-Alive") [] = .strip .hopByHop ∧
      classifyOrigin [] [] = .strip .invalidName := by
  decide

/-- The options of a literal `Connection` value, or the refusal. -/
def connectionOf (literals : List String) : Option (List Text) × Option ConnectionError :=
  match parseConnection (literals.map text) with
  | .ok options => (some options, none)
  | .error reason => (none, some reason)

/-- `Connection` parsing: options are trimmed, lower-cased, and listed
once; an empty member and a member that is not a token are refused. -/
theorem connection_examples :
    connectionOf ["Keep-Alive, X-Custom", "close ,keep-alive"]
        = (some [text "keep-alive", text "x-custom", text "close"], none) ∧
      connectionOf [] = (some [], none) ∧
      connectionOf ["close,"] = (none, some .emptyOption) ∧
      connectionOf ["a,,b"] = (none, some .emptyOption) ∧
      connectionOf ["bad name"] = (none, some .invalidOption) := by
  decide

end Hub.Delivery.Http
