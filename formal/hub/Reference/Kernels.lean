import Hub.Retention.Selector
import Hub.Delivery.Placement
import Reference.Json
import Reference.Run

/-!
# Reference commands for the retention and delivery kernels

Each command reads one JSON input and answers with the definitions of
`Hub.Retention` and `Hub.Delivery`. The shapes follow the arguments and
results of the Rust functions that replay these vectors, so a conformance
test deserializes the input, calls its function, and compares the output.
This file only translates JSON; it decides nothing itself.

Text crosses the boundary as JSON strings and is handed to the model as
Unicode scalar values. Digests are lowercase hexadecimal strings.
-/

open Lean

namespace Reference.Kernels

open Hub.Retention (Text text)

/-! ## Shared translation -/

/-- A string from model text. -/
def ofText (value : Text) : String :=
  value.foldl (fun out c => out.push (Char.ofNat c)) ""

/-- Model text as a JSON string. -/
def textJson (value : Text) : Json :=
  Json.str (ofText value)

/-- A required string field as model text. -/
def textField (j : Json) (key : String) : Except String Text :=
  return text (← field String j key)

/-- A field that may be absent or `null`. -/
def nullable (j : Json) (key : String) : Option Json :=
  match j.getObjVal? key with
  | .ok .null => none
  | .ok value => some value
  | .error _ => none

/-- One hexadecimal digit. -/
def hexDigit (c : Char) : Except String Nat :=
  if '0' ≤ c ∧ c ≤ '9' then pure (c.toNat - 48)
  else if 'a' ≤ c ∧ c ≤ 'f' then pure (c.toNat - 87)
  else if 'A' ≤ c ∧ c ≤ 'F' then pure (c.toNat - 55)
  else throw s!"invalid hexadecimal digit {c}"

/-- Bytes from a hexadecimal string. -/
def hexBytes (value : String) : Except String (List Nat) :=
  go value.toList
where
  /-- Decodes two digits at a time. -/
  go : List Char → Except String (List Nat)
    | [] => pure []
    | [_] => throw "odd number of hexadecimal digits"
    | high :: low :: rest => do
      let h ← hexDigit high
      let l ← hexDigit low
      return (h * 16 + l) :: (← go rest)

/-- An error answer. -/
def errorJson (reason : String) : Json :=
  Json.mkObj [("error", reason)]

/-- An ordering by name. -/
def orderingName : Ordering → String
  | .lt => "less"
  | .eq => "equal"
  | .gt => "greater"

/-! ## `semver`: versions and precedence

```text
input:  {"op": "parse", "value": S}
output: {"canonical": S, "version": S, "is_prerelease": B} | {"error": "invalid"}

input:  {"op": "compare", "left": S, "right": S}
output: {"ordering": "less" | "equal" | "greater"} | {"error": "invalid"}

input:  {"op": "chain", "values": [S, ...]}
output: {"orderings": [O, ...]} | {"error": "invalid"}
```

`value` is a release tag, parsed as `CanonicalSemver::parse` does: build
metadata is validated and ignored. `canonical` is the accepted text;
`version` is its spelling without build metadata. `chain` compares each
value with the next. -/

namespace Semver

open Hub.Retention.Semver

/-- The orderings of adjacent versions. -/
def adjacent : List Version → List Ordering
  | v :: w :: rest => precedence v w :: adjacent (w :: rest)
  | _ => []

def run (j : Json) : Except String Json := do
  match ← field String j "op" with
  | "parse" =>
    let value ← textField j "value"
    match parseTag value with
    | none => return errorJson "invalid"
    | some v =>
      return Json.mkObj [("canonical", textJson value), ("version", textJson (render v)),
        ("is_prerelease", v.isPrerelease)]
  | "compare" =>
    match parseTag (← textField j "left"), parseTag (← textField j "right") with
    | some left, some right =>
      return Json.mkObj [("ordering", orderingName (precedence left right))]
    | _, _ => return errorJson "invalid"
  | "chain" =>
    let values ← field (List String) j "values"
    match (values.map (fun value => parseTag (text value))).mapM id with
    | none => return errorJson "invalid"
    | some versions =>
      return Json.mkObj [("orderings", listJson (fun o => Json.str (orderingName o))
        (adjacent versions))]
  | other => throw s!"unknown op {other}"

end Semver

/-! ## `retention-requirement`: the requirement grammar

```text
input:  {"expression": S,
         "candidates": [{"version": S, "include_prereleases": B}, ...]}
output: {"canonical": S,
         "conjunctions": [[{"operator": S, "version": S}, ...], ...],
         "matches": [B, ...]}
      | {"error": REASON}
```

`REASON` is `invalid_whitespace`, `empty_expression`, `empty_conjunction`,
`empty_comparator`, `missing_operator`, `operator_whitespace`,
`build_metadata`, `invalid_version`, or `invalid_candidate` when a candidate
is not a SemVer tag. `matches` answers each candidate in order. -/

namespace Requirement

open Hub.Retention.Requirement

def reasonName : ParseError → String
  | .invalidWhitespace => "invalid_whitespace"
  | .emptyExpression => "empty_expression"
  | .emptyConjunction => "empty_conjunction"
  | .emptyComparator => "empty_comparator"
  | .missingOperator => "missing_operator"
  | .operatorWhitespace => "operator_whitespace"
  | .buildMetadata => "build_metadata"
  | .invalidVersion => "invalid_version"

def comparatorJson (c : Comparator) : Json :=
  Json.mkObj [("operator", textJson c.op.text),
    ("version", textJson (Hub.Retention.Semver.render c.version))]

def run (j : Json) : Except String Json := do
  match parse (← textField j "expression") with
  | .error reason => return errorJson (reasonName reason)
  | .ok requirement =>
    let candidates ← (items j "candidates").mapM (fun candidate => do
      let version ← textField candidate "version"
      return (Hub.Retention.Semver.parseTag version, flag candidate "include_prereleases"))
    match candidates.mapM (fun (version, prereleases) => version.map (·, prereleases)) with
    | none => return errorJson "invalid_candidate"
    | some parsed =>
      return Json.mkObj [("canonical", textJson (render requirement)),
        ("conjunctions", listJson (listJson comparatorJson) requirement),
        ("matches", listJson (fun (version, prereleases) =>
          Json.bool («matches» requirement version prereleases)) parsed)]

end Requirement

/-! ## `retention-select`: recent releases and selector unions

```text
RELEASE = {"release_id": N, "tag": S,
           "verified_tag_oid": {"algorithm": "sha1" | "sha256", "digest": HEX},
           "tagged_at": I, "verified": B, "complete_artifact_snapshot": B}

input:  {"releases": [RELEASE, ...], "count": N, "include_prereleases": B}
output: {"selected": [N, ...]} | {"error": "invalid_count"}

input:  {"registry": {"releases": [RELEASE, ...],
                      "channels": [{"name": S, "targets": [S, ...]}, ...]},
         "selector": {"current_catalog": B,
                      "all_releases": B,
                      "release_tags": [S, ...],
                      "semver": {"requirement": S, "include_prereleases": B} | null,
                      "recent_releases": {"count": N, "include_prereleases": B} | null,
                      "channel_targets": {"all": B, "names": [S, ...]} | null}}
output: {"roots": [{"kind": "catalog"}
                 | {"kind": "release", "release_id": N}
                 | {"kind": "channel", "channel": S, "release_id": N}, ...]}
      | {"error": "invalid_count" | "incomplete_snapshot" | "unknown_channel"
                | "empty_selector" | "invalid_requirement"}
```

The first form is `select_recent_releases`; `selected` lists release ids in
rank order. The second form evaluates a subscription's selector; terms are
evaluated in the order catalog, all releases, exact tags, SemVer, recent
releases, channel targets. -/

namespace Select

open Hub.Retention.Selector

def parseRelease (j : Json) : Except String Release := do
  let oid ← field Json j "verified_tag_oid"
  let algorithm ← match ← field String oid "algorithm" with
    | "sha1" => pure OidAlgorithm.sha1
    | "sha256" => pure OidAlgorithm.sha256
    | other => throw s!"unknown algorithm {other}"
  return {
    id := nat j "release_id"
    tag := ← textField j "tag"
    oid := ⟨algorithm, ← hexBytes (← field String oid "digest")⟩
    taggedAt := ← field Int j "tagged_at"
    verified := flag j "verified"
    complete := flag j "complete_artifact_snapshot" }

def refusalName : Refusal → String
  | .invalidCount => "invalid_count"
  | .incompleteSnapshot => "incomplete_snapshot"
  | .unknownChannel => "unknown_channel"
  | .emptySelector => "empty_selector"

def rootJson : Root → Json
  | .catalog => Json.mkObj [("kind", "catalog")]
  | .release id => Json.mkObj [("kind", "release"), ("release_id", id)]
  | .channel name id =>
    Json.mkObj [("kind", "channel"), ("channel", textJson name), ("release_id", id)]

/-- The selector's terms, or none when its requirement does not parse. -/
def parseSelector (j : Json) : Except String (Option Selector) := do
  let catalog := if flag j "current_catalog" then [Term.currentCatalog] else []
  let all := if flag j "all_releases" then [Term.allReleases] else []
  let tags := (fieldOr (List String) j "release_tags" []).map text
  let exact := if tags.isEmpty then [] else [Term.releases tags]
  let recent := match nullable j "recent_releases" with
    | some spec => [Term.recentReleases (nat spec "count") (flag spec "include_prereleases")]
    | none => []
  let channels := match nullable j "channel_targets" with
    | some spec =>
      if flag spec "all" then [Term.channelTargets .all]
      else [Term.channelTargets (.names ((fieldOr (List String) spec "names" []).map text))]
    | none => []
  match nullable j "semver" with
  | none => return some (catalog ++ all ++ exact ++ recent ++ channels)
  | some spec =>
    match Hub.Retention.Requirement.parse (← textField spec "requirement") with
    | .error _ => return none
    | .ok requirement =>
      return some (catalog ++ all ++ exact
        ++ [Term.semver requirement (flag spec "include_prereleases")] ++ recent ++ channels)

def run (j : Json) : Except String Json := do
  match nullable j "selector" with
  | none =>
    let releases ← (items j "releases").mapM parseRelease
    match selectRecent releases (nat j "count") (flag j "include_prereleases") with
    | .error reason => return errorJson (refusalName reason)
    | .ok selected => return Json.mkObj [("selected", listJson (fun r => toJson r.id) selected)]
  | some selectorJson =>
    let registryJson ← field Json j "registry"
    let releases ← (items registryJson "releases").mapM parseRelease
    let channels ← (items registryJson "channels").mapM (fun channel => do
      return Channel.mk (← textField channel "name")
        ((fieldOr (List String) channel "targets" []).map text))
    match ← parseSelector selectorJson with
    | none => return errorJson "invalid_requirement"
    | some selector =>
      match evaluate ⟨releases, channels⟩ selector with
      | .error reason => return errorJson (refusalName reason)
      | .ok roots => return Json.mkObj [("roots", listJson rootJson roots)]

end Select

/-! ## `route-match`: paths, routes, capabilities, ranges, and route access

```text
input:  {"op": "match", "target": S, "surface": "registry" | "binary_cache",
         "routes": [{"id": N, "base_path": S}, ...]}
output: {"route": N, "base_path": S, "relative_path": S, "capability": C}
      | {"route": null}
      | {"error": PATH_ERROR}
      | {"error": "invalid_base_path", "route": N, "reason": PATH_ERROR}
      | {"error": "duplicate_base_path", "base_path": S}

input:  {"op": "partition", "ranges": [{"start": N, "end": N}, ...],
         "selector_digest": HEX}
output: {"bucket": N, "is_partition": B, "selected": {"start": N, "end": N} | null}

input:  {"op": "access", "visibility": V,
         "routes": [ROUTE, ...], "events": [EVENT, ...]}
output: {"visibility": V, "routes": [ROUTE, ...]}
      | {"step": N, "error": "refused", "reason": R}

input:  {"op": "authorize", "visibility": V, "posture": P,
         "caller": {"principal": null | B, "attested": B}}
output: {"verdict": "serve" | "unauthenticated" | "forbidden",
         "privacy": "public" | "private"}
```

`C` is `git`, `nix_cache`, or `web`. `PATH_ERROR` is `not_absolute`,
`query_in_base_path`, `fragment`, `unsafe_literal`, `trailing_slash`,
`empty_segment`, `dot_segment`, or `reserved_control_namespace`. `target` is
the decoded, normalized request target. `relative_path` has no leading
slash.

`V` is `public`, `internal`, or `private`. `P` is `public`, `hub_auth`,
`{"external_provider": {"scoped": B}}`, or `{"private_network": {"scoped":
B}}`. `ROUTE` is `{"id": N, "posture": P, "mode": "proxy" | "redirect" |
"direct", "origin_enforces_boundary": B, "enabled": B}`. `EVENT` is
`{"add_route": ROUTE}`, `{"enable": N}`, `{"disable": N}`,
`{"set_access": {"id": N, "posture": P}}`, `{"set_visibility": V}`,
`{"lock_down": V}`, or `{"remove_route": N}`. `R` is `duplicate_route`,
`unknown_route`, `pairing_not_allowed`, or `audience_too_broad`. -/

namespace Route

open Hub.Delivery.Route
open Hub.Delivery

def pathErrorName : PathError → String
  | .notAbsolute => "not_absolute"
  | .queryInBasePath => "query_in_base_path"
  | .fragment => "fragment"
  | .unsafeLiteral => "unsafe_literal"
  | .trailingSlash => "trailing_slash"
  | .emptySegment => "empty_segment"
  | .dotSegment => "dot_segment"
  | .reservedControlNamespace => "reserved_control_namespace"

def capabilityName : Capability → String
  | .git => "git"
  | .nixCache => "nix_cache"
  | .web => "web"

def parseRange (j : Json) : Range :=
  ⟨nat j "start", nat j "end"⟩

def rangeJson (range : Range) : Json :=
  Json.mkObj [("start", range.start), ("end", range.stop)]

/-- Parses each route's base, stopping at the first invalid one. -/
def parseRoutes :
    List Json → Except String (Except (Nat × PathError) (List Hub.Delivery.Route.Route))
  | [] => pure (.ok [])
  | j :: rest => do
    let id := nat j "id"
    match parseBase (← textField j "base_path") with
    | .error reason => return .error (id, reason)
    | .ok base =>
      match ← parseRoutes rest with
      | .error failure => return .error failure
      | .ok routes => return .ok (⟨id, base⟩ :: routes)

def runMatch (j : Json) : Except String Json := do
  let surface ← match ← field String j "surface" with
    | "registry" => pure SurfaceKind.registry
    | "binary_cache" => pure SurfaceKind.binaryCache
    | other => throw s!"unknown surface {other}"
  match parseTarget (← textField j "target") with
  | .error reason => return errorJson (pathErrorName reason)
  | .ok path =>
    match ← parseRoutes (items j "routes") with
    | .error (id, reason) =>
      return Json.mkObj [("error", "invalid_base_path"), ("route", id),
        ("reason", pathErrorName reason)]
    | .ok routes =>
      match matchRoute path routes with
      | .error (.duplicateBasePath base) =>
        return Json.mkObj [("error", "duplicate_base_path"),
          ("base_path", textJson (renderPath base))]
      | .ok none => return Json.mkObj [("route", Json.null)]
      | .ok (some found) =>
        return Json.mkObj [("route", found.route.id),
          ("base_path", textJson (renderPath found.route.base)),
          ("relative_path", textJson (Hub.Retention.join [47] found.relative)),
          ("capability", capabilityName (classify surface found.relative))]

def runPartition (j : Json) : Except String Json := do
  let ranges := (items j "ranges").map parseRange
  let digest ← hexBytes (← field String j "selector_digest")
  match bucket digest with
  | none => throw "selector digest needs at least two bytes"
  | some key =>
    return Json.mkObj [("bucket", key), ("is_partition", isPartition ranges),
      ("selected", optJson rangeJson (selectRange ranges key))]

def parseVisibility : String → Except String Access.Visibility
  | "public" => pure .publicSurface
  | "internal" => pure .internalSurface
  | "private" => pure .privateSurface
  | other => throw s!"unknown visibility {other}"

def visibilityName : Access.Visibility → String
  | .publicSurface => "public"
  | .internalSurface => "internal"
  | .privateSurface => "private"

def parsePosture (j : Json) : Except String Access.Posture :=
  match j with
  | .str "public" => pure .anonymous
  | .str "hub_auth" => pure .hubAuth
  | other =>
    match nullable other "external_provider", nullable other "private_network" with
    | some spec, _ => pure (.externalProvider (flag spec "scoped"))
    | none, some spec => pure (.privateNetwork (flag spec "scoped"))
    | none, none => throw "unknown posture"

def postureJson : Access.Posture → Json
  | .anonymous => "public"
  | .hubAuth => "hub_auth"
  | .externalProvider scopedFlag =>
    Json.mkObj [("external_provider", Json.mkObj [("scoped", scopedFlag)])]
  | .privateNetwork scopedFlag =>
    Json.mkObj [("private_network", Json.mkObj [("scoped", scopedFlag)])]

def parseMode : String → Except String Access.Mode
  | "proxy" => pure .proxy
  | "redirect" => pure .redirect
  | "direct" => pure .direct
  | other => throw s!"unknown mode {other}"

def modeName : Access.Mode → String
  | .proxy => "proxy"
  | .redirect => "redirect"
  | .direct => "direct"

def parseAccessRoute (j : Json) : Except String Access.Route := do
  return {
    id := nat j "id"
    posture := ← parsePosture (← field Json j "posture")
    mode := ← parseMode (← field String j "mode")
    originEnforcesBoundary := flag j "origin_enforces_boundary"
    enabled := flag j "enabled" }

def accessRouteJson (route : Access.Route) : Json :=
  Json.mkObj [("id", route.id), ("posture", postureJson route.posture),
    ("mode", modeName route.mode),
    ("origin_enforces_boundary", route.originEnforcesBoundary), ("enabled", route.enabled)]

def parseEvent (j : Json) : Except String Access.Event := do
  if let some route := nullable j "add_route" then
    return .addRoute (← parseAccessRoute route)
  if let some id := fieldOpt Nat j "enable" then return .enable id
  if let some id := fieldOpt Nat j "disable" then return .disable id
  if let some spec := nullable j "set_access" then
    return .setAccess (nat spec "id") (← parsePosture (← field Json spec "posture"))
  if let some name := fieldOpt String j "set_visibility" then
    return .setVisibility (← parseVisibility name)
  if let some name := fieldOpt String j "lock_down" then
    return .lockDown (← parseVisibility name)
  if let some id := fieldOpt Nat j "remove_route" then return .removeRoute id
  throw "unknown event"

def accessRefusalName : Access.Refusal → String
  | .duplicateRoute => "duplicate_route"
  | .unknownRoute => "unknown_route"
  | .pairingNotAllowed => "pairing_not_allowed"
  | .audienceTooBroad => "audience_too_broad"

def runAccess (j : Json) : Except String Json := do
  let visibility ← parseVisibility (← field String j "visibility")
  let routes ← (items j "routes").mapM parseAccessRoute
  let events ← (items j "events").mapM parseEvent
  match Access.replay ⟨visibility, routes⟩ events with
  | .error (index, reason) => return refused index (accessRefusalName reason)
  | .ok state =>
    return Json.mkObj [("visibility", visibilityName state.visibility),
      ("routes", listJson accessRouteJson state.routes)]

def parseCaller (j : Json) : Access.Caller :=
  ⟨fieldOpt Bool j "principal", flag j "attested"⟩

def privacyName : Access.Privacy → String
  | .shared => "public"
  | .confidential => "private"

def runAuthorize (j : Json) : Except String Json := do
  let visibility ← parseVisibility (← field String j "visibility")
  let posture ← parsePosture (← field Json j "posture")
  let caller := parseCaller (← field Json j "caller")
  let verdict := match Access.authorize visibility posture caller with
    | .serve => "serve"
    | .unauthenticated => "unauthenticated"
    | .forbidden => "forbidden"
  return Json.mkObj [("verdict", verdict),
    ("privacy", privacyName (Access.privacy visibility posture caller))]

def run (j : Json) : Except String Json := do
  match ← field String j "op" with
  | "match" => runMatch j
  | "partition" => runPartition j
  | "access" => runAccess j
  | "authorize" => runAuthorize j
  | other => throw s!"unknown op {other}"

end Route

/-! ## `http-evaluate`: the conditional and range evaluator

```text
ETAG = {"weak": B, "opaque": S}
COND = "*" | [ETAG, ...]

input:  {"method": "GET" | "HEAD",
         "preconditions": {"if_match": COND | null,
                           "if_unmodified_since": I | null,
                           "if_none_match": COND | null,
                           "if_modified_since": I | null,
                           "if_range": {"etag": ETAG} | {"date": I} | null},
         "range": {"closed": {"start": N, "end": N}} | {"from": {"start": N}}
                | {"suffix": {"length": N}} | null,
         "representation": {"complete_length": N, "etag": ETAG,
                            "last_modified": {"timestamp": I,
                                              "strong_for_if_range": B} | null,
                            "mutability": "immutable" | "mutable"} | null,
         "privacy": "public" | "private"}
output: {"decision": D, "status": N, "sends_body": B,
         "range": {"start": N, "end": N},          (serve_partial only)
         "complete_length": N,                      (range_not_satisfiable only)
         "metadata": {"accept_ranges": B,
                      "content_range": S | null,
                      "content_length": N | null,
                      "etag": ETAG | null,
                      "last_modified": I | null,
                      "cache_control": S}}
      | {"error": "weak_immutable_etag" | "empty_entity_tag_list"}

input:  {"op": "origin_failure", "failure": F}
output: {"disposition": "retry_another_placement" | "sanitized_bad_gateway"
                      | "abort_started_response",
         "client_status": N | null}

input:  {"op": "origin_status", "status": N, "expected": "full" | "partial"}
output: {"disposition": "accept_full" | "accept_partial" | (as above)}
```

`D` is `serve_full`, `serve_partial`, `not_modified`, `precondition_failed`,
`range_not_satisfiable`, or `not_found`. A `null` representation is
`evaluate_absent_request`; otherwise the input is
`evaluate_verified_representation`. `F` is `connect_before_headers`,
`timeout_before_headers`, `exact_presence_mismatch`, `verified_corruption`,
`after_response_started`, or `{"status": N}`. -/

namespace Http

open Hub.Delivery.Http
open Hub.Delivery

def parseTag (j : Json) : Except String EntityTag := do
  return ⟨flag j "weak", ← textField j "opaque"⟩

def tagJson (tag : EntityTag) : Json :=
  Json.mkObj [("weak", tag.weak), ("opaque", textJson tag.value)]

def parseCondition (j : Json) : Except String TagCondition :=
  match j with
  | .str "*" => pure .any
  | .arr tags => return .tags (← tags.toList.mapM parseTag)
  | _ => throw "an entity-tag condition is \"*\" or a list"

def parseOptional {τ : Type} (parse : Json → Except String τ) (j : Json) (key : String) :
    Except String (Option τ) :=
  match nullable j key with
  | none => pure none
  | some value => return some (← parse value)

def parseIfRange (j : Json) : Except String IfRange :=
  match nullable j "etag", fieldOpt Int j "date" with
  | some tag, _ => return .tag (← parseTag tag)
  | none, some date => pure (.date date)
  | none, none => throw "if_range needs etag or date"

def parsePreconditions (j : Json) : Except String Preconditions := do
  return {
    ifMatch := ← parseOptional parseCondition j "if_match"
    ifUnmodifiedSince := fieldOpt Int j "if_unmodified_since"
    ifNoneMatch := ← parseOptional parseCondition j "if_none_match"
    ifModifiedSince := fieldOpt Int j "if_modified_since"
    ifRange := ← parseOptional parseIfRange j "if_range" }

def parseSpec (j : Json) : Except String RangeSpec :=
  match nullable j "closed", nullable j "from", nullable j "suffix" with
  | some spec, _, _ => pure (.closed (nat spec "start") (nat spec "end"))
  | none, some spec, _ => pure (.startingAt (nat spec "start"))
  | none, none, some spec => pure (.suffix (nat spec "length"))
  | none, none, none => throw "range needs closed, from, or suffix"

def parseRepresentation (j : Json) : Except String Representation := do
  let modified := (nullable j "last_modified").bind (fun spec =>
    (fieldOpt Int spec "timestamp").map (fun timestamp =>
      LastModified.mk timestamp (flag spec "strong_for_if_range")))
  let mutability ← match ← field String j "mutability" with
    | "immutable" => pure Mutability.immutable
    | "mutable" => pure Mutability.mutablePointer
    | other => throw s!"unknown mutability {other}"
  return ⟨nat j "complete_length", ← parseTag (← field Json j "etag"), modified, mutability⟩

def decisionName : Decision → String
  | .serveFull _ => "serve_full"
  | .servePartial _ => "serve_partial"
  | .notModified => "not_modified"
  | .preconditionFailed => "precondition_failed"
  | .rangeNotSatisfiable _ => "range_not_satisfiable"
  | .notFound => "not_found"

def contentRangeText : ContentRange → String
  | .satisfied first last completeLength => s!"bytes {first}-{last}/{completeLength}"
  | .unsatisfied completeLength => s!"bytes */{completeLength}"

def metadataJson (m : Metadata) : Json :=
  Json.mkObj [("accept_ranges", m.acceptRanges),
    ("content_range", optJson (fun value => Json.str (contentRangeText value)) m.contentRange),
    ("content_length", optJson (fun (n : Nat) => toJson n) m.contentLength),
    ("etag", optJson tagJson m.etag),
    ("last_modified", optJson (fun (i : Int) => toJson i) m.lastModified),
    ("cache_control", m.cacheControl.header)]

def dispositionName : Disposition → String
  | .retryAnotherPlacement => "retry_another_placement"
  | .sanitizedBadGateway => "sanitized_bad_gateway"
  | .abortStartedResponse => "abort_started_response"

def parseFailure (j : Json) : Except String OriginFailure :=
  match j with
  | .str "connect_before_headers" => pure .connectBeforeHeaders
  | .str "timeout_before_headers" => pure .timeoutBeforeHeaders
  | .str "exact_presence_mismatch" => pure .exactPresenceMismatch
  | .str "verified_corruption" => pure .verifiedCorruption
  | .str "after_response_started" => pure .afterResponseStarted
  | other =>
    match fieldOpt Nat other "status" with
    | some code => pure (.status code)
    | none => throw "unknown origin failure"

def runEvaluate (j : Json) : Except String Json := do
  let method ← match ← field String j "method" with
    | "GET" => pure Method.get
    | "HEAD" => pure Method.head
    | other => throw s!"unknown method {other}"
  let preconditions ← parsePreconditions (← field Json j "preconditions")
  let range ← parseOptional parseSpec j "range"
  let representation ← parseOptional parseRepresentation j "representation"
  let privacy ← match ← field String j "privacy" with
    | "public" => pure Access.Privacy.shared
    | "private" => pure Access.Privacy.confidential
    | other => throw s!"unknown privacy {other}"
  if !preconditions.valid then return errorJson "empty_entity_tag_list"
  if representation.any (fun current => !current.valid) then
    return errorJson "weak_immutable_etag"
  let decision := match representation with
    | some current => evaluate method preconditions range current
    | none => evaluateAbsent method preconditions range
  let detail := match decision with
    | .servePartial interval =>
      [("range", Json.mkObj [("start", interval.first), ("end", interval.last)])]
    | .rangeNotSatisfiable completeLength => [("complete_length", toJson completeLength)]
    | _ => []
  return Json.mkObj ([("decision", Json.str (decisionName decision)),
    ("status", toJson decision.status), ("sends_body", Json.bool decision.sendsBody)] ++ detail
    ++ [("metadata", metadataJson (metadata privacy decision representation))])

def run (j : Json) : Except String Json := do
  match fieldOpt String j "op" with
  | none => runEvaluate j
  | some "origin_failure" =>
    let disposition := classifyOriginFailure (← parseFailure (← field Json j "failure"))
    return Json.mkObj [("disposition", dispositionName disposition),
      ("client_status", optJson (fun (n : Nat) => toJson n) disposition.clientStatus)]
  | some "origin_status" =>
    let expected ← match ← field String j "expected" with
      | "full" => pure BodyExpectation.full
      | "partial" => pure BodyExpectation.interval
      | other => throw s!"unknown expectation {other}"
    let name := match classifyOriginStatus (nat j "status") expected with
      | .acceptFull => "accept_full"
      | .acceptPartial => "accept_partial"
      | .failure disposition => dispositionName disposition
    return Json.mkObj [("disposition", name)]
  | some other => throw s!"unknown op {other}"

end Http

/-! ## `http-range`: one byte range against a complete length

```text
input:  {"range": S, "complete_length": N}
output: {"parsed": SPEC, "resolution": "partial",
         "start": N, "end": N, "length": N}
      | {"parsed": SPEC, "resolution": "unsatisfiable", "complete_length": N}
      | {"error": "unsupported_unit" | "empty" | "multiple_ranges"
                | "internal_whitespace" | "missing_dash" | "invalid_number"
                | "reversed"}
```

`range` is a `Range` field value, parsed as `SingleByteRange::parse` and
resolved as `SingleByteRange::resolve`. `SPEC` is the parsed range in the
shape `http-evaluate` reads. -/

namespace Range

open Hub.Delivery.Http

def errorName : RangeError → String
  | .unsupportedUnit => "unsupported_unit"
  | .empty => "empty"
  | .multipleRanges => "multiple_ranges"
  | .internalWhitespace => "internal_whitespace"
  | .missingDash => "missing_dash"
  | .invalidNumber => "invalid_number"
  | .reversed => "reversed"

def specJson : RangeSpec → Json
  | .closed first last =>
    Json.mkObj [("closed", Json.mkObj [("start", first), ("end", last)])]
  | .startingAt first => Json.mkObj [("from", Json.mkObj [("start", first)])]
  | .suffix length => Json.mkObj [("suffix", Json.mkObj [("length", length)])]

def run (j : Json) : Except String Json := do
  match parseRange (← textField j "range") with
  | .error reason => return errorJson (errorName reason)
  | .ok spec =>
    match resolve spec (nat j "complete_length") with
    | .satisfied interval =>
      return Json.mkObj [("parsed", specJson spec), ("resolution", "partial"),
        ("start", interval.first), ("end", interval.last), ("length", interval.length)]
    | .unsatisfiable completeLength =>
      return Json.mkObj [("parsed", specJson spec), ("resolution", "unsatisfiable"),
        ("complete_length", completeLength)]

end Range

/-! ## `placement-read`: eligibility, failover order, and the answer

```text
RANGE     = {"start": N, "end": N}
PLACEMENT = {"id": N, "kind": "complete" | "shard" | "archive",
             "read_enabled": B,
             "state": "provisioning" | "syncing" | "ready" | "degraded" | "offline",
             "completeness": "complete" | "partial" | "unknown",
             "range": RANGE | null,
             "presence": "present" | "absent" | "unknown",
             "watermark": N | null}
POLICY    = {"kind": "pinned", "placement": N}
          | {"kind": "ordered_failover", "members": [N, ...]}
          | {"kind": "local_then_remote",
             "members": [{"placement": N, "access": "local" | "remote"}, ...],
             "allow_remote_fallback": B}
          | {"kind": "hash_partition",
             "groups": [{"range": RANGE, "replicas": [N, ...]}, ...],
             "fallbacks": [N, ...]}

input:  {"request": {"known": B, "bucket": N | null, "head": N | null,
                     "access": "local" | "remote"},
         "policy": POLICY,
         "placements": [PLACEMENT, ...],
         "outcomes": [{"placement": N, "failure": F}, ...]}
output: {"order": [N, ...], "plan": [N, ...],
         "answer": "serve" | "aborted" | "not_found" | "failure",
         "placement": N,                       (serve and aborted only)
         "reason": "no_eligible_placement" | "exhausted" | "origin_refused",
                                               (failure only)
         "status": N | null}
```

`outcomes` lists the origin failure of each placement that fails when
opened; a placement not listed opens and verifies. `F` is as in
`http-evaluate`. `order` is the policy's candidates for the request, `plan`
the eligible ones in failover order. -/

namespace Placement

open Hub.Delivery.Placement
open Hub.Delivery

def parseKind : String → Except String Kind
  | "complete" => pure .complete
  | "shard" => pure .shard
  | "archive" => pure .archive
  | other => throw s!"unknown kind {other}"

def parseCondition : String → Except String Condition
  | "provisioning" => pure .provisioning
  | "syncing" => pure .syncing
  | "ready" => pure .ready
  | "degraded" => pure .degraded
  | "offline" => pure .offline
  | other => throw s!"unknown state {other}"

def parseCompleteness : String → Except String Completeness
  | "complete" => pure .complete
  | "partial" => pure .incomplete
  | "unknown" => pure .unknown
  | other => throw s!"unknown completeness {other}"

def parsePresence : String → Except String Presence
  | "present" => pure .present
  | "absent" => pure .absent
  | "unknown" => pure .unknown
  | other => throw s!"unknown presence {other}"

def parseAccess : String → Except String AccessClass
  | "local" => pure .nearby
  | "remote" => pure .remote
  | other => throw s!"unknown access class {other}"

def parsePlacement (j : Json) : Except String Hub.Delivery.Placement.Placement := do
  return {
    id := nat j "id"
    kind := ← parseKind (← field String j "kind")
    readEnabled := flag j "read_enabled"
    condition := ← parseCondition (← field String j "state")
    completeness := ← parseCompleteness (← field String j "completeness")
    range := (nullable j "range").map Route.parseRange
    presence := ← parsePresence (← field String j "presence")
    watermark := fieldOpt Nat j "watermark" }

def parsePolicy (j : Json) : Except String Policy := do
  match ← field String j "kind" with
  | "pinned" => return .pinned (nat j "placement")
  | "ordered_failover" => return .orderedFailover (fieldOr (List Nat) j "members" [])
  | "local_then_remote" =>
    let members ← (items j "members").mapM (fun member => do
      return Member.mk (nat member "placement") (← parseAccess (← field String member "access")))
    return .localThenRemote members (flag j "allow_remote_fallback")
  | "hash_partition" =>
    let groups ← (items j "groups").mapM (fun group => do
      return Group.mk (Route.parseRange (← field Json group "range"))
        (fieldOr (List Nat) group "replicas" []))
    return .hashPartition groups (fieldOr (List Nat) j "fallbacks" [])
  | other => throw s!"unknown policy {other}"

def reasonName : FailureReason → String
  | .noEligiblePlacement => "no_eligible_placement"
  | .exhausted => "exhausted"
  | .originRefused => "origin_refused"

def run (j : Json) : Except String Json := do
  let requestJson ← field Json j "request"
  let request : Request := {
    known := flag requestJson "known"
    bucket := fieldOpt Nat requestJson "bucket"
    head := fieldOpt Nat requestJson "head"
    access := ← parseAccess (fieldOr String requestJson "access" "remote") }
  let policy ← parsePolicy (← field Json j "policy")
  let placements ← (items j "placements").mapM parsePlacement
  let failures ← (items j "outcomes").mapM (fun outcome => do
    return (nat outcome "placement", ← Http.parseFailure (← field Json outcome "failure")))
  let result := answer policy request placements (fun id => List.lookup id failures)
  let detail := match result with
    | .serve id => [("answer", Json.str "serve"), ("placement", toJson id)]
    | .aborted id => [("answer", Json.str "aborted"), ("placement", toJson id)]
    | .notFound => [("answer", Json.str "not_found")]
    | .failure reason => [("answer", Json.str "failure"), ("reason", Json.str (reasonName reason))]
  return Json.mkObj ([("order", toJson (order policy request)),
    ("plan", toJson ((plan policy request placements).map (·.id)))] ++ detail
    ++ [("status", optJson (fun (n : Nat) => toJson n) result.status)])

end Placement

/-- The commands this module adds to `hub-model`. -/
def commands : List Reference.Command :=
  [("semver", Semver.run), ("retention-requirement", Requirement.run),
    ("retention-select", Select.run), ("route-match", Route.run),
    ("placement-read", Placement.run), ("http-evaluate", Http.run), ("http-range", Range.run)]

end Reference.Kernels
