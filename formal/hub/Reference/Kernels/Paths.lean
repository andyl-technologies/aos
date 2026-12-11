import Hub.Delivery.Class
import Hub.Retention.DocumentJson
import Reference.Kernels.Request

/-!
# Reference commands for OCI path classification and canonical retention documents

Exports `oci-path` and `retention-document` for Rust conformance replay against
`Hub.Delivery.Class` and `Hub.Retention.DocumentJson`.
-/

open Lean

namespace Reference.Kernels

open Hub.Retention (Text text)

/-- A path given as text with `/` between segments; the empty string is the
empty path. -/
def segmentsOf (value : String) : List Text :=
  if value.isEmpty then [] else Hub.Retention.splitOn 47 (text value)

/-! ## `oci-path`: the OCI capability class -/

namespace Oci

open Hub.Delivery
open Hub.Delivery.Class

def className : Class.Class → String
  | .oci => "oci"
  | .nixCache => "nix_cache"
  | .git => "git"
  | .web => "web"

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
  | other => return Json.mkObj [("class", className other)]

end Oci

/-! ## `retention-document`: the canonical selector document -/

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
  [("oci-path", Oci.run), ("retention-document", Document.run)]

end Reference.Kernels
