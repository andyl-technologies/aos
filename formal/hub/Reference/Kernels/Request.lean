import Hub.Delivery.EndpointIdentity
import Hub.Delivery.EntityTag
import Hub.Delivery.Headers
import Reference.Kernels.Core

/-!
# Reference commands for the request path: origins and headers

Two commands that turn request text into the typed values the decision
kernels take: `endpoint-origin` and `http-headers`. As in the rest of the
adapter, this file translates JSON and decides nothing.
-/

open Lean

namespace Reference.Kernels

open Hub.Retention (Text text)

/-- Lower-case hexadecimal text of bytes. -/
def hexOf (bytes : List Nat) : String :=
  bytes.foldl (fun out b =>
    (out.push (Nat.digitChar (b / 16 % 16))).push (Nat.digitChar (b % 16))) ""

/-! ## `endpoint-origin`: endpoint origins

```text
input:  {"op": "parse", "url": S, "fingerprint": HEX,
         "realm": {"boundary": N | null, "cleartext_acknowledged": B,
                   "protected_transport": B, "anonymous_machine_only": B}}
output: {"canonical": S, "scheme": "http" | "https", "host_kind": "dns" | "ipv4" | "ipv6",
         "host": S, "port": N, "identity_input": HEX, "admission": "admitted" | A}
      | {"error": E}

input:  {"op": "validate", "endpoint": S, "listener": "http" | "https", "authority": S,
         "tls": {"sni": S} | {"ip_san": S} | null}
output: {"valid": true} | {"error": E}
```

`fingerprint` is the 32-byte network boundary fingerprint and is required
only for `identity_input`; `realm` is required only for `admission`. `E` is
the snake-case name of an `OriginError`. `A` is `invalid_origin`,
`non_global_literal`, `cleartext_not_acknowledged`, or
`cleartext_unprotected`. -/

namespace Endpoint

open Hub.Delivery.Endpoint

def errorName : OriginError → String
  | .invalidUrl => "invalid_url"
  | .unsupportedScheme => "unsupported_scheme"
  | .missingHost => "missing_host"
  | .invalidPort => "invalid_port"
  | .userInfo => "user_info"
  | .nonOriginComponents => "non_origin_components"
  | .trailingDot => "trailing_dot"
  | .invalidDnsName => "invalid_dns_name"
  | .invalidIpv4 => "invalid_ipv4"
  | .invalidIpv6 => "invalid_ipv6"
  | .ipv6ZoneId => "ipv6_zone_id"
  | .ipv4MappedIpv6 => "ipv4_mapped_ipv6"
  | .originMismatch => "origin_mismatch"
  | .missingTlsIdentity => "missing_tls_identity"
  | .unexpectedTlsIdentity => "unexpected_tls_identity"
  | .sniMismatch => "sni_mismatch"
  | .ipSanMismatch => "ip_san_mismatch"

def schemeName : Scheme → String
  | .http => "http"
  | .https => "https"

def parseSchemeName : String → Except String Scheme
  | "http" => pure .http
  | "https" => pure .https
  | other => throw s!"unknown scheme {other}"

def hostKind : Host → String
  | .dns _ => "dns"
  | .ipv4 _ => "ipv4"
  | .ipv6 _ => "ipv6"

def admissionName : Except AdmitError Unit → String
  | .ok () => "admitted"
  | .error .invalidOrigin => "invalid_origin"
  | .error .nonGlobalLiteral => "non_global_literal"
  | .error .cleartextNotAcknowledged => "cleartext_not_acknowledged"
  | .error .cleartextUnprotected => "cleartext_unprotected"

def run (j : Json) : Except String Json := do
  match ← field String j "op" with
  | "parse" =>
    match parse (← textField j "url") with
    | .error reason => return errorJson (errorName reason)
    | .ok origin =>
      let identity ← match fieldOpt String j "fingerprint" with
        | some hex => do
          pure [("identity_input", Json.str (hexOf (identityInput origin (← hexBytes hex))))]
        | none => pure []
      let admission := match nullable j "realm" with
        | some realm =>
          let posture : Posture := {
            realm := match fieldOpt Nat realm "boundary" with
              | some id => .boundary id
              | none => .publicInternet
            cleartextAcknowledged := flag realm "cleartext_acknowledged"
            protectedTransport := flag realm "protected_transport"
            anonymousMachineOnly := flag realm "anonymous_machine_only" }
          [("admission", Json.str (admissionName (admit origin posture)))]
        | none => []
      return Json.mkObj ([("canonical", textJson (render origin)),
        ("scheme", Json.str (schemeName origin.scheme)), ("host_kind", Json.str (hostKind origin.host)),
        ("host", textJson (renderHost origin.host)), ("port", toJson origin.port)]
        ++ identity ++ admission)
  | "validate" =>
    match parse (← textField j "endpoint") with
    | .error reason => return errorJson (errorName reason)
    | .ok endpoint =>
      let tls ← match nullable j "tls" with
        | none => pure none
        | some evidence =>
          match fieldOpt String evidence "sni", fieldOpt String evidence "ip_san" with
          | some name, _ => pure (some (TlsIdentity.dnsSni (text name)))
          | none, some address =>
            match parseHost ((text address).contains 58) (text address) with
            | .ok host => pure (some (TlsIdentity.ipSan host))
            | .error _ => throw "ip_san is not an address"
          | none, none => throw "tls needs sni or ip_san"
      match validateRequest endpoint (← parseSchemeName (← field String j "listener"))
          (← textField j "authority") tls with
      | .ok () => return Json.mkObj [("valid", true)]
      | .error reason => return errorJson (errorName reason)
  | other => throw s!"unknown op {other}"

end Endpoint

/-! ## `http-headers`: header parsing and classification

```text
input:  {"op": "condition", "value": S}
output: {"condition": "*" | [{"weak": B, "opaque": S}, ...], "canonical": S} | {"error": E}

input:  {"op": "if_range", "value": S, "now": I}
output: {"etag": {"weak": B, "opaque": S}} | {"date": I} | {"error": "invalid_tag" | "invalid_date"}

input:  {"op": "date", "value": S, "now": I}
output: {"timestamp": I, "canonical": S} | {"error": D}

input:  {"op": "classify", "direction": "client_request" | "origin_response",
         "connection": [S, ...], "names": [S, ...]}
output: {"dispositions": [{"name": S, "parse" | "verify": F} | {"name": S, "strip": R}, ...]}
      | {"error": "empty_connection_option" | "invalid_connection_option"}
```

`E` is `empty`, `empty_member`, `invalid_tag`, or `invalid_separator`. `D`
is `invalid_syntax`, `invalid_calendar`, `weekday_mismatch`, or
`out_of_range`. `now` is the receiver's clock in Unix seconds, used only
for the two-digit year of the obsolete date form. `connection` holds the
message's `Connection` field values. `F` is the canonical lower-case field
name; `R` is `hop_by_hop`, `client_credential`, `forwarded_identity`,
`origin_authentication`, `set_cookie`, `location`, `invalid_name`, or
`not_allowlisted`. -/

namespace Headers

open Hub.Delivery.Http
open Hub.Delivery

def conditionErrorName : ConditionError → String
  | .empty => "empty"
  | .emptyMember => "empty_member"
  | .invalidTag => "invalid_tag"
  | .invalidSeparator => "invalid_separator"

def dateErrorName : HttpDate.DateError → String
  | .invalidSyntax => "invalid_syntax"
  | .invalidCalendar => "invalid_calendar"
  | .weekdayMismatch => "weekday_mismatch"
  | .outOfRange => "out_of_range"

def clientFieldName : ClientField → String
  | .range => "range"
  | .ifMatch => "if-match"
  | .ifUnmodifiedSince => "if-unmodified-since"
  | .ifNoneMatch => "if-none-match"
  | .ifModifiedSince => "if-modified-since"
  | .ifRange => "if-range"

def clientStripName : ClientStrip → String
  | .hopByHop => "hop_by_hop"
  | .clientCredential => "client_credential"
  | .forwardedIdentity => "forwarded_identity"
  | .invalidName => "invalid_name"
  | .notAllowlisted => "not_allowlisted"

def originFieldName : OriginField → String
  | .acceptRanges => "accept-ranges"
  | .contentRange => "content-range"
  | .contentLength => "content-length"
  | .contentType => "content-type"
  | .etag => "etag"
  | .lastModified => "last-modified"
  | .cacheControl => "cache-control"

def originStripName : OriginStrip → String
  | .hopByHop => "hop_by_hop"
  | .originAuthentication => "origin_authentication"
  | .setCookie => "set_cookie"
  | .location => "location"
  | .invalidName => "invalid_name"
  | .notAllowlisted => "not_allowlisted"

def run (j : Json) : Except String Json := do
  match ← field String j "op" with
  | "condition" =>
    match Hub.Delivery.Http.parseCondition (← textField j "value") with
    | .error reason => return errorJson (conditionErrorName reason)
    | .ok condition =>
      let shown := match condition with
        | .any => Json.str "*"
        | .tags tags => listJson Kernels.Http.tagJson tags
      return Json.mkObj [("condition", shown), ("canonical", textJson (renderCondition condition))]
  | "if_range" =>
    match Hub.Delivery.Http.parseIfRange (← textField j "value") (fieldOr Int j "now" 0) with
    | .error .invalidTag => return errorJson "invalid_tag"
    | .error .invalidDate => return errorJson "invalid_date"
    | .ok (.tag tag) => return Json.mkObj [("etag", Kernels.Http.tagJson tag)]
    | .ok (.date timestamp) => return Json.mkObj [("date", toJson timestamp)]
  | "date" =>
    match HttpDate.parseHttpDate (← textField j "value") (fieldOr Int j "now" 0) with
    | .error reason => return errorJson (dateErrorName reason)
    | .ok timestamp =>
      return Json.mkObj [("timestamp", toJson timestamp),
        ("canonical", textJson (HttpDate.renderHttpDate timestamp))]
  | "classify" =>
    match parseConnection ((fieldOr (List String) j "connection" []).map text) with
    | .error .emptyOption => return errorJson "empty_connection_option"
    | .error .invalidOption => return errorJson "invalid_connection_option"
    | .ok options =>
      let names := fieldOr (List String) j "names" []
      let rows ← match ← field String j "direction" with
        | "client_request" => pure (names.map (fun name =>
            match classifyClient (text name) options with
            | .parse parsed => Json.mkObj [("name", name), ("parse", clientFieldName parsed)]
            | .strip reason => Json.mkObj [("name", name), ("strip", clientStripName reason)]))
        | "origin_response" => pure (names.map (fun name =>
            match classifyOrigin (text name) options with
            | .verify checked => Json.mkObj [("name", name), ("verify", originFieldName checked)]
            | .strip reason => Json.mkObj [("name", name), ("strip", originStripName reason)]))
        | other => throw s!"unknown direction {other}"
      return Json.mkObj [("dispositions", Json.arr rows.toArray)]
  | other => throw s!"unknown op {other}"

end Headers

/-- The commands of this module. -/
def requestCommands : List Reference.Command :=
  [("endpoint-origin", Endpoint.run), ("http-headers", Headers.run)]

end Reference.Kernels
