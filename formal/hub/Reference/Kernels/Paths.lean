import Hub.Delivery.Redirect
import Hub.Delivery.Outbound
import Hub.Delivery.Image
import Hub.Delivery.Class
import Hub.Delivery.Failover
import Hub.Retention.DocumentJson
import Hub.Delivery.OciNamespace
import Reference.Kernels.Request

/-!
# Reference commands for delivery paths beyond the proxied read

Seven commands: `redirect-grant`, `outbound-redirect`, `image-read`,
`oci-path`, `oci-namespace`, `placement-probe`, and `retention-document`. As in the rest of
the adapter, this file translates JSON and decides nothing.
-/

open Lean

namespace Reference.Kernels

open Hub.Retention (Text text)

/-- A path given as text with `/` between segments; the empty string is the
empty path. -/
def segmentsOf (value : String) : List Text :=
  if value.isEmpty then [] else Hub.Retention.splitOn 47 (text value)

/-! ## `redirect-grant`: Hub-authorized redirects

```text
input:  {"ttl": N, "request": REQUEST, "policy": POLICY, "placements": [PLACEMENT, ...],
         "presign": [{"placement": N, "signed": N} | {"placement": N, "result": "transient" | "refused"}, ...],
         "use": USE}
output: {"outcome": "redirect", "status": 307, "cache_control": S, "grant": GRANT, "use_honored": B}
      | {"outcome": "final", "status": N, "cache_control": S}
      | {"outcome": "refused", "reason": R, "status": N, "cache_control": S}
      | {"outcome": "failure", "reason": F, "status": 502, "cache_control": S}
```

`REQUEST` is `{"https", "visibility", "posture", "caller",
"origin_enforces_boundary", "boundary_verified", "boundary_revision",
"method", "preconditions", "range", "representation", "object", "read",
"now"}` with the member shapes of `route-match`, `http-evaluate`, and
`placement-read`; `object` is the origin path. `POLICY` and `PLACEMENT` are
those of `placement-read`. A placement missing from `presign` is
`transient`. `GRANT` is `{"method", "object", "placement", "capability",
"boundary", "issued_at", "expires_at"}`. `USE`, optional, is a request
presented to the origin: `{"method", "object", "placement", "capability",
"boundary", "now"}`. `R` is `cleartext`, `pairing_not_allowed`,
`boundary_unverified`, `unauthenticated`, or `forbidden`; `F` is a failure
reason of `placement-read`. `ttl` defaults to 300. -/

namespace Redirect

open Hub.Delivery
open Hub.Delivery.Redirect

def parseMethod : String → Except String Hub.Delivery.Http.Method
  | "GET" => pure .get
  | "HEAD" => pure .head
  | other => throw s!"unknown method {other}"

def methodName : Hub.Delivery.Http.Method → String
  | .get => "GET"
  | .head => "HEAD"

def refusalName : Refusal → String
  | .cleartext => "cleartext"
  | .pairingNotAllowed => "pairing_not_allowed"
  | .boundaryUnverified => "boundary_unverified"
  | .unauthenticated => "unauthenticated"
  | .forbidden => "forbidden"

def parseRead (j : Json) : Except String Hub.Delivery.Placement.Request := do
  return {
    known := flag j "known"
    bucket := fieldOpt Nat j "bucket"
    head := fieldOpt Nat j "head"
    access := ← Placement.parseAccess (fieldOr String j "access" "remote") }

def parseRequest (j : Json) : Except String Request := do
  return {
    https := flag j "https"
    visibility := ← Route.parseVisibility (← field String j "visibility")
    posture := ← Route.parsePosture (← field Json j "posture")
    caller := Route.parseCaller (← field Json j "caller")
    originEnforcesBoundary := flag j "origin_enforces_boundary"
    boundaryVerified := flag j "boundary_verified"
    boundaryRevision := nat j "boundary_revision"
    method := ← parseMethod (← field String j "method")
    preconditions := ← Http.parsePreconditions (← field Json j "preconditions")
    range := ← Http.parseOptional Http.parseSpec j "range"
    representation := ← Http.parseOptional Http.parseRepresentation j "representation"
    object := segmentsOf (← field String j "object")
    read := ← parseRead (← field Json j "read")
    now := nat j "now" }

def grantJson (grant : Grant) : Json :=
  Json.mkObj [("method", methodName grant.method),
    ("object", textJson (Hub.Retention.join [47] grant.object)),
    ("placement", grant.placement), ("capability", grant.capability),
    ("boundary", optJson (fun (n : Nat) => toJson n) grant.boundary),
    ("issued_at", grant.issuedAt), ("expires_at", grant.expiresAt)]

def run (j : Json) : Except String Json := do
  let ttl := fieldOr Nat j "ttl" 300
  let request ← parseRequest (← field Json j "request")
  let policy ← Placement.parsePolicy (← field Json j "policy")
  let placements ← (items j "placements").mapM Placement.parsePlacement
  let presigned ← (items j "presign").mapM (fun entry => do
    let result ← match fieldOpt Nat entry "signed", fieldOpt String entry "result" with
      | some capability, _ => pure (Presign.signed capability)
      | none, some "refused" => pure Presign.refused
      | none, some "transient" => pure Presign.transient
      | none, _ => throw "presign needs signed or result"
    return (nat entry "placement", result))
  let outcome := issue ⟨ttl, 300⟩ policy placements
    (fun id => (List.lookup id presigned).getD .transient) request
  let common := [("status", toJson outcome.response.1),
    ("cache_control", Json.str outcome.response.2.1.header)]
  match outcome with
  | .refused reason =>
    return Json.mkObj ([("outcome", Json.str "refused"), ("reason", Json.str (refusalName reason))]
      ++ common)
  | .final _ => return Json.mkObj ([("outcome", Json.str "final")] ++ common)
  | .failure reason =>
    return Json.mkObj ([("outcome", Json.str "failure"),
      ("reason", Json.str (Placement.reasonName reason))] ++ common)
  | .redirect grant =>
    let honored ← match nullable j "use" with
      | none => pure []
      | some use => do
        let presented : Use := {
          method := ← parseMethod (← field String use "method")
          object := segmentsOf (← field String use "object")
          placement := nat use "placement"
          capability := nat use "capability"
          boundary := fieldOpt Nat use "boundary"
          now := nat use "now" }
        pure [("use_honored", Json.bool (grant.authorizes presented))]
    return Json.mkObj ([("outcome", Json.str "redirect")] ++ common
      ++ [("grant", grantJson grant)] ++ honored)

end Redirect

/-! ## `outbound-redirect`: following redirects

```text
input:  {"request": {"mutating": B, "authorization": B}, "url": URL,
         "responses": [{"status": N, "location": URL | null}, ...]}
output: {"requested": [S, ...], "result": "answered", "status": N, "url": S}
      | {"requested": [S, ...], "result": "refused", "reason": R}
      | {"requested": [S, ...], "result": "pending"}
      | {"error": E}
```

`URL` is `{"origin": S, "credentials": B, "fragment": B, "path": N}`:
`origin` is parsed as an endpoint origin, and `path` is an opaque label for
the path and query. `requested` lists the URLs actually requested, oldest
first, as `origin#path`. `R` is `not_https`, `credentials`, `fragment`,
`non_global_literal`, `too_many_redirects`, `mutating_redirect`,
`authenticated_cross_origin`, or `missing_location`. `E` is an origin error
of `endpoint-origin` for a URL whose origin does not parse. -/

namespace Outbound

open Hub.Delivery.Outbound

def refusalName : Refusal → String
  | .notHttps => "not_https"
  | .credentials => "credentials"
  | .fragment => "fragment"
  | .nonGlobalLiteral => "non_global_literal"
  | .nonGlobalAnswer => "non_global_answer"
  | .tooManyRedirects => "too_many_redirects"
  | .mutatingRedirect => "mutating_redirect"
  | .authenticatedCrossOrigin => "authenticated_cross_origin"
  | .missingLocation => "missing_location"

/-- A URL, or the name of the reason its origin does not parse. -/
def parseUrl (j : Json) : Except String (Except String Url) := do
  match Hub.Delivery.Endpoint.parse (← textField j "origin") with
  | .error reason => return .error (Endpoint.errorName reason)
  | .ok origin =>
    return .ok ⟨origin.scheme, origin.host, origin.port, flag j "credentials", flag j "fragment",
      nat j "path"⟩

def urlText (url : Url) : String :=
  ofText (Hub.Delivery.Endpoint.render ⟨url.scheme, url.host, url.port⟩) ++ s!"#{url.path}"

/-- The responses, or the first origin error among their locations. -/
def parseResponses : List Json → Except String (Except String (List Response))
  | [] => pure (.ok [])
  | j :: rest => do
    let location ← match nullable j "location" with
      | none => pure (Except.ok none)
      | some target => do
        match ← parseUrl target with
        | .error reason => pure (.error reason)
        | .ok url => pure (.ok (some url))
    match location, ← parseResponses rest with
    | .error reason, _ => return .error reason
    | _, .error reason => return .error reason
    | .ok target, .ok others => return .ok (⟨nat j "status", target⟩ :: others)

def run (j : Json) : Except String Json := do
  let requestJson ← field Json j "request"
  let request : Request := ⟨flag requestJson "mutating", flag requestJson "authorization"⟩
  match ← parseUrl (← field Json j "url"), ← parseResponses (items j "responses") with
  | .error reason, _ => return errorJson reason
  | _, .error reason => return errorJson reason
  | .ok url, .ok responses =>
    let final := Hub.Delivery.Outbound.run .standard request url responses
    let requested := ("requested", toJson (final.visited.reverse.map urlText))
    match final.result with
    | none => return Json.mkObj [requested, ("result", "pending")]
    | some (.answered status source) =>
      return Json.mkObj [requested, ("result", "answered"), ("status", status),
        ("url", urlText source)]
    | some (.refused reason) =>
      return Json.mkObj [requested, ("result", "refused"), ("reason", refusalName reason)]

end Outbound

/-! ## `image-read`: signed image reads

```text
input:  {"path": S, "index_fresh": B,
         "releases": [{"id": N, "verified": B, "published": B}, ...],
         "images": [{"digest": S, "release": N, "contract": S, "disk": OBJECT, "info": OBJECT}, ...],
         "origins": [{"placement": N, "hash": N, "size": N}, ...]}
output: {"answer": "serve", "placement": N, "hash": N, "size": N}
      | {"answer": "not_found", "status": 404} | {"answer": "failure", "status": 502}
```

`path` is surface-relative. `OBJECT` is `{"filename": S, "root": {"hash": N,
"size": N} | null, "copies": [{"placement": N, "servable": B, "observed":
{"hash": N, "size": N} | null}, ...]}`. `origins` is what each placement
returns now; a placement not listed returns nothing. -/

namespace Image

open Hub.Delivery.Image

def parseRoot (j : Json) : Root :=
  ⟨nat j "hash", nat j "size"⟩

def parseObject (j : Json) : Except String Object := do
  let copies := (items j "copies").map (fun copy =>
    Copy.mk (nat copy "placement") (flag copy "servable") ((nullable copy "observed").map parseRoot))
  return ⟨← textField j "filename", (nullable j "root").map parseRoot, copies⟩

def run (j : Json) : Except String Json := do
  let releases := (items j "releases").map (fun release =>
    Release.mk (nat release "id") (flag release "verified") (flag release "published"))
  let images ← (items j "images").mapM (fun image => do
    return Image.mk (← textField image "digest") (nat image "release")
      (← parseObject (← field Json image "disk")) (← textField image "contract")
      (← parseObject (← field Json image "info")))
  let origins := (items j "origins").map (fun origin => (nat origin "placement", parseRoot origin))
  match read ⟨flag j "index_fresh", releases, images⟩ (fun id => List.lookup id origins)
      (segmentsOf (← field String j "path")) with
  | .notFound => return Json.mkObj [("answer", "not_found"), ("status", (404 : Nat))]
  | .failure => return Json.mkObj [("answer", "failure"), ("status", (502 : Nat))]
  | .serve placement root =>
    return Json.mkObj [("answer", "serve"), ("placement", placement), ("hash", root.hash),
      ("size", root.size)]

end Image

/-! ## `oci-path`: the OCI capability class

```text
input:  {"path": S, "surface": "registry" | "binary_cache", "method": M,
         "route": {"serves_oci": B, "root_path": B, "registry": B, "mode": "proxy" | "redirect" | "direct"}}
output: {"class": C}
      | {"class": "oci", "route": "admitted" | A, "operation": O, "name": S, "digest": S,
         "reference": S, "session": S, "action": "pull" | "push" | "probe" | "exchange" | null}
      | {"class": "oci", "route": "admitted" | A, "error": E}
```

`path` is surface-relative. `C` is `oci`, `nix_cache`, `git`, or `web`.
`route` and `method` are optional. `A` is `unsupported`, `misconfigured`,
or `not_proxied`. `O` is `ping`, `token`, `tags`, `referrers`,
`start_upload`, `upload`, `blob`, or `manifest`. `action` is `null` when
the method is not allowed on the operation. `E` is `invalid_name`,
`invalid_digest`, `invalid_reference`, or `unknown`. -/

namespace Oci

open Hub.Delivery
open Hub.Delivery.Class

def parseMethod : String → Except String Method
  | "GET" => pure .get
  | "HEAD" => pure .head
  | "POST" => pure .post
  | "PUT" => pure .put
  | "PATCH" => pure .patch
  | "DELETE" => pure .delete
  | other => throw s!"unknown method {other}"

def errorName : OciError → String
  | .notOci => "not_oci"
  | .invalidName => "invalid_name"
  | .invalidDigest => "invalid_digest"
  | .invalidReference => "invalid_reference"
  | .unknown => "unknown"

def nameJson (name : List Text) : Json :=
  textJson (Hub.Retention.join [47] name)

def operationFields : Operation → List (String × Json)
  | .ping => [("operation", "ping")]
  | .token => [("operation", "token")]
  | .tags name => [("operation", "tags"), ("name", nameJson name)]
  | .referrers name digest =>
    [("operation", "referrers"), ("name", nameJson name), ("digest", textJson digest)]
  | .startUpload name => [("operation", "start_upload"), ("name", nameJson name)]
  | .upload name session =>
    [("operation", "upload"), ("name", nameJson name), ("session", textJson session)]
  | .blob name digest =>
    [("operation", "blob"), ("name", nameJson name), ("digest", textJson digest)]
  | .manifest name reference =>
    [("operation", "manifest"), ("name", nameJson name), ("reference", textJson reference)]

def actionName : Action → String
  | .pull => "pull"
  | .push => "push"
  | .probe => "probe"
  | .exchange => "exchange"

def run (j : Json) : Except String Json := do
  let surface ← match fieldOr String j "surface" "registry" with
    | "registry" => pure Hub.Delivery.Route.SurfaceKind.registry
    | "binary_cache" => pure Hub.Delivery.Route.SurfaceKind.binaryCache
    | other => throw s!"unknown surface {other}"
  let relative := segmentsOf (← field String j "path")
  match classify surface relative with
  | .oci =>
    let route ← match nullable j "route" with
      | none => pure []
      | some spec => do
        let mode ← Route.parseMode (fieldOr String spec "mode" "proxy")
        let verdict := match admit ⟨flag spec "serves_oci", flag spec "root_path",
            flag spec "registry", mode⟩ with
          | .ok () => "admitted"
          | .error .unsupported => "unsupported"
          | .error .misconfigured => "misconfigured"
          | .error .notProxied => "not_proxied"
        pure [("route", Json.str verdict)]
    match parseOci relative with
    | .error reason =>
      return Json.mkObj ([("class", Json.str "oci")] ++ route
        ++ [("error", Json.str (errorName reason))])
    | .ok operation =>
      let allowed ← match fieldOpt String j "method" with
        | none => pure []
        | some name => do
          pure [("action", optJson (fun a => Json.str (actionName a))
            (action operation (← parseMethod name)))]
      return Json.mkObj ([("class", Json.str "oci")] ++ route ++ operationFields operation
        ++ allowed)
  | other => return Json.mkObj [("class", Target.className other)]

end Oci

/-! ## `oci-namespace`: repository names to registries

```text
input:  {"namespaces": [{"slug": S, "registry": N}, ...], "default_registry": N | null,
         "default_repositories": [S, ...], "name": S}
output: {"resolution": "namespaced", "registry": N, "slug": S, "repository": S}
      | {"resolution": "default", "registry": N, "repository": S}
      | {"resolution": "missing_repository" | "unknown" | "ambiguous"}

input:  {"namespaces": [...], "default_registry": N | null, "default_repositories": [S, ...],
         "existing": [S, ...], "enable": {"slug": S, "registry": N}}
output: {"enabled": true, "slugs": [S, ...]}
      | {"error": "invalid_slug" | "duplicate_slug"} | {"error": "captures_repository", "name": S}
```

Names and slugs are written with `/` between components. `existing` holds
the wire names that currently name a repository through the route. -/

namespace Namespace

open Hub.Delivery.OciNamespace

def parseCatalog (j : Json) : Catalog :=
  ⟨(items j "namespaces").map (fun entry =>
      ⟨segmentsOf (fieldOr String entry "slug" ""), nat entry "registry"⟩),
    fieldOpt Nat j "default_registry",
    (fieldOr (List String) j "default_repositories" []).map segmentsOf⟩

def run (j : Json) : Except String Json := do
  let catalog := parseCatalog j
  match nullable j "enable" with
  | some added =>
    let existing := (fieldOr (List String) j "existing" []).map segmentsOf
    match enable catalog existing ⟨segmentsOf (← field String added "slug"), nat added "registry"⟩ with
    | .ok after =>
      return Json.mkObj [("enabled", true),
        ("slugs", listJson (fun n => Oci.nameJson n.slug) after.namespaces)]
    | .error .invalidSlug => return errorJson "invalid_slug"
    | .error .duplicateSlug => return errorJson "duplicate_slug"
    | .error (.capturesRepository name) =>
      return Json.mkObj [("error", "captures_repository"), ("name", Oci.nameJson name)]
  | none =>
    match resolve catalog (segmentsOf (← field String j "name")) with
    | .namespaced registry slug repository =>
      return Json.mkObj [("resolution", "namespaced"), ("registry", registry),
        ("slug", Oci.nameJson slug), ("repository", Oci.nameJson repository)]
    | .defaulted registry repository =>
      return Json.mkObj [("resolution", "default"), ("registry", registry),
        ("repository", Oci.nameJson repository)]
    | .missingRepository => return Json.mkObj [("resolution", "missing_repository")]
    | .unknown => return Json.mkObj [("resolution", "unknown")]
    | .ambiguous => return Json.mkObj [("resolution", "ambiguous")]

end Namespace

/-! ## `placement-probe`: reads of paths without an inventory record

```text
input:  {"request": REQUEST, "policy": POLICY, "placements": [PLACEMENT, ...],
         "origins": [{"placement": N, "found": true} | {"placement": N, "failure": FAILURE}, ...]}
output: {"candidates": [N, ...], "answer": "serve" | "aborted", "placement": N, "status": null}
      | {"candidates": [N, ...], "answer": "not_found", "status": 404}
      | {"candidates": [N, ...], "answer": "failure", "reason": F, "status": 502}
```

The shapes are those of `placement-read`. A placement missing from
`origins` reports the object missing. -/

namespace Probe

open Hub.Delivery.Placement

def run (j : Json) : Except String Json := do
  let request ← Redirect.parseRead (← field Json j "request")
  let policy ← Placement.parsePolicy (← field Json j "policy")
  let placements ← (items j "placements").mapM Placement.parsePlacement
  let origins ← (items j "origins").mapM (fun origin => do
    let result ← match nullable origin "failure" with
      | some failure => do pure (Probe.failed (← Http.parseFailure failure))
      | none => pure (if flag origin "found" then Probe.found else Probe.missing)
    return (nat origin "placement", result))
  let result := probe policy request placements
    (fun id => (List.lookup id origins).getD .missing)
  let detail := match result with
    | .serve id => [("answer", Json.str "serve"), ("placement", toJson id)]
    | .aborted id => [("answer", Json.str "aborted"), ("placement", toJson id)]
    | .notFound => [("answer", Json.str "not_found")]
    | .failure reason =>
      [("answer", Json.str "failure"), ("reason", Json.str (Placement.reasonName reason))]
  return Json.mkObj ([("candidates",
      toJson ((probeCandidates policy request placements).map (·.id)))] ++ detail
    ++ [("status", optJson (fun (n : Nat) => toJson n) result.status)])

end Probe

/-! ## `retention-document`: the canonical selector document

```text
input:  {"selector": SELECTOR}
output: {"document": SELECTOR, "canonical": B, "canonical_json": S}
      | {"error": "invalid_requirement"}
```

`SELECTOR` is the selector of `retention-select`. `document` is its
canonical form: exact tags and channel names in byte order without repeats
and the requirement in canonical spelling, with every member present.
`canonical` says whether the input was already canonical. `canonical_json`
is the exact canonical JSON text of the document, with lower-camel-case
member names and default members omitted; the selector digest is SHA-256
of its UTF-8 encoding. -/

namespace Document

open Hub.Retention.Selector

/-- The selector as written, or none when its requirement does not parse. -/
def parseSpec (j : Json) : Except String (Option Spec) := do
  let channels := (nullable j "channel_targets").map (fun spec =>
    if flag spec "all" then Channels.all
    else Channels.names ((fieldOr (List String) spec "names" []).map text))
  let recentTerm := (nullable j "recent_releases").map (fun spec =>
    (nat spec "count", flag spec "include_prereleases"))
  let build (semverTerm : Option (Hub.Retention.Requirement.Requirement × Bool)) : Spec :=
    ⟨flag j "current_catalog", channels, recentTerm,
      (fieldOr (List String) j "release_tags" []).map text, semverTerm, flag j "all_releases"⟩
  match nullable j "semver" with
  | none => return some (build none)
  | some spec =>
    match Hub.Retention.Requirement.parseRaw (← textField spec "requirement") with
    | .error _ => return none
    | .ok requirement => return some (build (some (requirement, flag spec "include_prereleases")))

def specJson (spec : Spec) : Json :=
  Json.mkObj [("all_releases", spec.allReleases),
    ("channel_targets", optJson (fun channels => match channels with
      | Channels.all => Json.mkObj [("all", true), ("names", Json.arr #[])]
      | Channels.names names => Json.mkObj [("all", false), ("names", listJson textJson names)])
      spec.channelTargets),
    ("current_catalog", spec.currentCatalog),
    ("recent_releases", optJson (fun (term : Nat × Bool) =>
      Json.mkObj [("count", term.1), ("include_prereleases", term.2)]) spec.recentReleases),
    ("release_tags", listJson textJson spec.releaseTags),
    ("semver", optJson (fun (term : Hub.Retention.Requirement.Requirement × Bool) =>
      Json.mkObj [("include_prereleases", term.2),
        ("requirement", textJson (Hub.Retention.Requirement.render term.1))]) spec.semver)]

def run (j : Json) : Except String Json := do
  match ← parseSpec (← field Json j "selector") with
  | none => return errorJson "invalid_requirement"
  | some spec =>
    return Json.mkObj [("document", specJson (canonicalize spec)),
      ("canonical", decide (canonicalize spec = spec)),
      ("canonical_json", textJson (canonicalText spec))]

end Document

/-- The commands of this module. -/
def pathCommands : List Reference.Command :=
  [("redirect-grant", Redirect.run), ("outbound-redirect", Outbound.run),
    ("image-read", Image.run), ("oci-path", Oci.run), ("oci-namespace", Namespace.run),
    ("placement-probe", Probe.run),
    ("retention-document", Document.run)]

end Reference.Kernels
