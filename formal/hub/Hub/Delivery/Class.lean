import Hub.Delivery.Route
import Hub.Delivery.Access

/-!
# Capability classes, with OCI distribution

A route's surface-relative path belongs to exactly one capability class:
OCI distribution, Nix binary cache, Git and registry machine data, or web.
The class decides which endpoint capability and which access rule apply, so
a path in two classes, or a class that depends on the order of checks, is a
way to read data through the wrong door. `Hub.Delivery.Route.classify`
covers three classes; this module adds the OCI class and the image paths,
gives each machine class its own grammar, and proves the grammars disjoint.

## Design

* **`v2` is the OCI namespace on every route.** A path whose first segment
  is `v2` is an OCI path whether or not the route serves OCI. A route that
  does not serve OCI answers it with the registry "unsupported" error; it
  never falls through to web or cache content. An object named `v2/...` in
  a cache or registry is therefore not reachable, on any route.
* **A route serves OCI only as a root-path, Hub-proxied registry route**
  (`admit`). Redirect and direct delivery do not apply to OCI.
* **The OCI path grammar** (`parseOci`) is the distribution API: the version
  check, the token endpoint, tag lists, referrers, blobs, blob uploads, and
  manifests. The repository name is every segment between `v2` and the
  operation, so the grammar is read from the end. The catalog endpoint is
  not served. Names, tags, digests, and upload identifiers have closed
  character sets; a path that fits no rule is refused, not guessed.
* **Each operation has a method table** (`allows`) and an action
  (`action`): a method the table does not list is refused before
  authorization, and only `GET` and `HEAD` are ever a pull.
* **Image paths are registry machine data.** `images` with anything below it
  is in the Git class on a registry, beside releases and channels: image
  bytes are release artifacts and use the release audience.
* **Trailing slashes.** The upload-start path is written `blobs/uploads/` on
  the wire. The OCI branch removes that one trailing slash before the path
  reaches this grammar; no other trailing slash is accepted.

## What an implementer must do

Classify with `classify` after the route match and before authorization.
Use `parseOci` for OCI paths and refuse on any error. Do not add a path
shape to one class without checking `machine_grammars_disjoint` still
holds.

## Theorems

* `machine_grammars_disjoint`: no path fits two of the OCI, Nix cache, and
  registry machine grammars.
* `class_unique`: a path is in a class exactly when `classify` returns it,
  so no path is in two classes.
* `order_free`: checking the grammars in the opposite order gives the same
  class.
* `extends_route_classify`: off the OCI and image paths, the class is the
  three-class answer of `Route.classify`.
* `cache_never_git_or_images`: a binary cache has no Git class.
* `oci_never_other`: a path under `v2` is never served as cache, Git, or
  web content.
* `admit_spec`: an OCI request is admitted only on a root-path, proxied
  registry route that serves OCI.
* `parseOci_under_v2`: only paths under `v2` parse.
* `pull_is_safe_method`: an allowed pull is a `GET` or `HEAD`.
* `mutation_is_push`: every other allowed method is a push or the token
  exchange.
* `oci_examples`, `oci_refusals`: each operation and each refusal.
* `class_examples`: representative paths of every class.
-/

namespace Hub.Delivery.Class

open Hub.Retention (Text text join)
open Hub.Delivery.Route (Path SurfaceKind isNixCachePath isRegistryGitPath)

/-! ## Classes -/

/-- The capability class of a request. -/
inductive Class where
  /-- OCI distribution. -/
  | oci
  /-- Nix binary-cache protocol data. -/
  | nixCache
  /-- Git, release, channel, and image machine data of a registry. -/
  | git
  /-- Human-facing content. -/
  | web
  deriving DecidableEq, Repr

/-- The OCI grammar: the first segment is `v2`. -/
def isOciPath : Path → Bool
  | [] => false
  | first :: _ => first == text "v2"

/-- Image paths: `images` with anything below it. -/
def isImagePath : Path → Bool
  | first :: _ :: _ => first == text "images"
  | _ => false

/-- The registry machine grammar: the Git, release, and channel paths, and
image paths. -/
def isRegistryMachinePath (relative : Path) : Bool :=
  isRegistryGitPath relative || isImagePath relative

/-- Classifies a surface-relative path. -/
def classify (surface : SurfaceKind) (relative : Path) : Class :=
  if isOciPath relative then .oci
  else if isNixCachePath relative then .nixCache
  else if surface == .registry && isRegistryMachinePath relative then .git
  else .web

/-- Membership of a path in a class, stated per class without reference to
any order of checks. -/
def inClass (surface : SurfaceKind) (relative : Path) : Class → Bool
  | .oci => isOciPath relative
  | .nixCache => isNixCachePath relative
  | .git => surface == .registry && isRegistryMachinePath relative
  | .web => !isOciPath relative && !isNixCachePath relative
      && !(surface == .registry && isRegistryMachinePath relative)

/-- No path fits two of the three machine grammars. -/
theorem machine_grammars_disjoint (relative : Path) :
    (isOciPath relative && isNixCachePath relative) = false ∧
      (isOciPath relative && isRegistryMachinePath relative) = false ∧
      (isNixCachePath relative && isRegistryMachinePath relative) = false := by
  cases relative with
  | nil => simp [isOciPath, isNixCachePath, isRegistryMachinePath, isRegistryGitPath, isImagePath]
  | cons first rest =>
    cases rest with
    | nil =>
      by_cases oci : first = text "v2"
      · rw [oci]; decide
      · by_cases a : first = text "nix-cache-info"
        · rw [a]; decide
        · by_cases b : first = text "query-paths"
          · rw [b]; decide
          · by_cases c : first = text "nar"
            · rw [c]; decide
            · by_cases head : first = text "HEAD"
              · rw [head]; decide
              · by_cases info : first = text "info"
                · rw [info]; decide
                · by_cases objects : first = text "objects"
                  · rw [objects]; decide
                  · by_cases releases : first = text "releases"
                    · rw [releases]; decide
                    · by_cases channels : first = text "channels"
                      · rw [channels]; decide
                      · simp [isOciPath, isNixCachePath, isRegistryMachinePath, isRegistryGitPath,
                          isImagePath, oci, a, b, c, head, info, objects, releases, channels]
    | cons second more =>
      by_cases oci : first = text "v2"
      · rw [oci]
        simp only [isOciPath, isNixCachePath, isRegistryMachinePath, isRegistryGitPath,
          isImagePath]
        decide
      · by_cases nar : first = text "nar"
        · rw [nar]
          simp only [isOciPath, isNixCachePath, isRegistryMachinePath, isRegistryGitPath,
            isImagePath]
          decide
        · simp [isOciPath, isNixCachePath, oci, nar]

/-- A path is in a class exactly when `classify` returns that class. In
particular no path is in two classes and every path is in one. -/
theorem class_unique (surface : SurfaceKind) (relative : Path) (c : Class) :
    inClass surface relative c = true ↔ classify surface relative = c := by
  have disjoint := machine_grammars_disjoint relative
  cases oci : isOciPath relative <;> cases nix : isNixCachePath relative <;>
    cases machine : isRegistryMachinePath relative <;> cases surface <;>
    cases c <;> simp_all [inClass, classify]

/-- The class does not depend on the order in which the grammars are
checked: registry machine paths first, then Nix cache, then OCI gives the
same answer. -/
theorem order_free (surface : SurfaceKind) (relative : Path) :
    (if surface == .registry && isRegistryMachinePath relative then Class.git
      else if isNixCachePath relative then .nixCache
      else if isOciPath relative then .oci else .web) = classify surface relative := by
  have disjoint := machine_grammars_disjoint relative
  cases oci : isOciPath relative <;> cases nix : isNixCachePath relative <;>
    cases machine : isRegistryMachinePath relative <;> cases surface <;>
    simp_all [classify]

/-- The three-class answer as a class. -/
def ofCapability : Route.Capability → Class
  | .git => .git
  | .nixCache => .nixCache
  | .web => .web

/-- Off the OCI and image paths the class is the answer of the three-class
classifier. -/
theorem extends_route_classify (surface : SurfaceKind) {relative : Path}
    (notOci : isOciPath relative = false) (notImage : isImagePath relative = false) :
    classify surface relative = ofCapability (Route.classify surface relative) := by
  simp only [classify, Route.classify, notOci, isRegistryMachinePath, notImage, Bool.or_false]
  cases isNixCachePath relative <;> cases surface <;> cases isRegistryGitPath relative <;>
    simp [ofCapability]

/-- A binary cache has no Git class: Git, release, and image paths on a
cache are web paths. -/
theorem cache_never_git_or_images (relative : Path) : classify .binaryCache relative ≠ .git := by
  simp only [classify]
  split
  · simp
  · split <;> simp

/-- A path under `v2` is in the OCI class on every surface: it is never
served as cache, Git, or web content. -/
theorem oci_never_other (surface : SurfaceKind) {relative : Path}
    (oci : isOciPath relative = true) : classify surface relative = .oci := by
  simp [classify, oci]

/-! ## Route admission for OCI -/

/-- What an OCI request needs to know about its matched route. -/
structure OciRoute where
  /-- Whether the route has the OCI capability. -/
  servesOci : Bool
  /-- Whether the route's base path is the root. -/
  rootPath : Bool
  /-- Whether the route targets a registry. -/
  registry : Bool
  /-- The route's delivery mode. -/
  mode : Access.Mode
  deriving DecidableEq, Repr

/-- Why an OCI request is refused at the route. -/
inductive RouteRefusal where
  /-- The route does not serve OCI: registry error `UNSUPPORTED`, status
  404. -/
  | unsupported
  /-- The route is not a root-path registry route: status 503. -/
  | misconfigured
  /-- The route does not deliver through the Hub: status 421. -/
  | notProxied
  deriving DecidableEq, Repr

/-- Decides whether a route may answer an OCI request. -/
def admit (route : OciRoute) : Except RouteRefusal Unit :=
  if !route.servesOci then .error .unsupported
  else if !(route.rootPath && route.registry) then .error .misconfigured
  else if route.mode != .proxy then .error .notProxied
  else .ok ()

/-- An OCI request is admitted only on a root-path, Hub-proxied registry
route that serves OCI. -/
theorem admit_spec {route : OciRoute} (admitted : admit route = .ok ()) :
    route.servesOci = true ∧ route.rootPath = true ∧ route.registry = true ∧
      route.mode = .proxy := by
  obtain ⟨servesOci, rootPath, registry, mode⟩ := route
  cases servesOci <;> cases rootPath <;> cases registry <;> cases mode <;>
    simp [admit] at admitted ⊢

/-! ## The OCI path grammar -/

/-- An OCI distribution operation. -/
inductive Operation where
  /-- `v2`: the version check. -/
  | ping
  /-- `v2/token`: the token exchange. -/
  | token
  /-- `<name>/tags/list`. -/
  | tags (name : List Text)
  /-- `<name>/referrers/<digest>`. -/
  | referrers (name : List Text) (digest : Text)
  /-- `<name>/blobs/uploads/`: start an upload. -/
  | startUpload (name : List Text)
  /-- `<name>/blobs/uploads/<id>`: one upload session. -/
  | upload (name : List Text) (session : Text)
  /-- `<name>/blobs/<digest>`. -/
  | blob (name : List Text) (digest : Text)
  /-- `<name>/manifests/<reference>`: by tag or digest. -/
  | manifest (name : List Text) (reference : Text)
  deriving DecidableEq, Repr

/-- Why an OCI path is refused. -/
inductive OciError where
  /-- The path is not under `v2`. -/
  | notOci
  /-- The repository name is empty or has a character outside the name
  grammar. -/
  | invalidName
  /-- A digest is not `sha256:` and 64 lower-case hexadecimal digits. -/
  | invalidDigest
  /-- A tag or upload identifier is malformed. -/
  | invalidReference
  /-- The path fits no operation. -/
  | unknown
  deriving DecidableEq, Repr

/-- A lower-case letter or a digit. -/
def isLowerAlnum (c : Nat) : Bool :=
  (decide (48 ≤ c) && decide (c ≤ 57)) || (decide (97 ≤ c) && decide (c ≤ 122))

/-- A letter or a digit. -/
def isAlnum (c : Nat) : Bool :=
  isLowerAlnum c || (decide (65 ≤ c) && decide (c ≤ 90))

/-- A lower-case hexadecimal digit. -/
def isLowerHex (c : Nat) : Bool :=
  (decide (48 ≤ c) && decide (c ≤ 57)) || (decide (97 ≤ c) && decide (c ≤ 102))

/-- One component of a repository name: lower-case letters and digits, with
`.`, `_`, and `-` only between them. -/
def componentValid (component : Text) : Bool :=
  match component with
  | [] => false
  | first :: rest =>
    isLowerAlnum first
      && (first :: rest).all (fun c => isLowerAlnum c || c == 46 || c == 95 || c == 45)
      && ((first :: rest).getLast?.map isLowerAlnum).getD false

/-- A repository name: one or more valid components, at most 255 characters
with its separators. -/
def nameValid (name : List Text) : Bool :=
  !name.isEmpty && name.all componentValid && decide ((join [47] name).length ≤ 255)

/-- A digest: `sha256:` and 64 lower-case hexadecimal digits. -/
def digestValid (digest : Text) : Bool :=
  (text "sha256:").isPrefixOf digest && decide (digest.length = 71)
    && (digest.drop 7).all isLowerHex

/-- A tag: a letter, digit, or underscore, then up to 127 of those and `.`
and `-`. -/
def tagValid (tag : Text) : Bool :=
  match tag with
  | [] => false
  | first :: rest =>
    (isAlnum first || first == 95) && decide (rest.length ≤ 127)
      && rest.all (fun c => isAlnum c || c == 95 || c == 46 || c == 45)

/-- An upload identifier: 1 to 128 letters, digits, and hyphens. -/
def sessionValid (session : Text) : Bool :=
  !session.isEmpty && decide (session.length ≤ 128) && session.all (fun c => isAlnum c || c == 45)

/-- Checks the name of an operation. -/
def named (name : List Text) (operation : Operation) : Except OciError Operation :=
  if nameValid name then .ok operation else .error .invalidName

/-- Reads the operation from the reversed segments after `v2`. -/
def parseReversed : List Text → Except OciError Operation
  | [] => .ok .ping
  | [single] => if single = text "token" then .ok .token else .error .unknown
  | last :: before :: earlier =>
    if last = text "list" ∧ before = text "tags" then named earlier.reverse (.tags earlier.reverse)
    else if before = text "referrers" then
      if digestValid last then named earlier.reverse (.referrers earlier.reverse last)
      else .error .invalidDigest
    else if last = text "uploads" ∧ before = text "blobs" then
      named earlier.reverse (.startUpload earlier.reverse)
    else if before = text "uploads" ∧ earlier.head? = some (text "blobs") then
      if sessionValid last then named earlier.tail.reverse (.upload earlier.tail.reverse last)
      else .error .invalidReference
    else if before = text "blobs" then
      if digestValid last then named earlier.reverse (.blob earlier.reverse last)
      else .error .invalidDigest
    else if before = text "manifests" then
      if digestValid last || tagValid last then
        named earlier.reverse (.manifest earlier.reverse last)
      else .error .invalidReference
    else .error .unknown

/-- Parses a surface-relative path as an OCI operation. -/
def parseOci : Path → Except OciError Operation
  | [] => .error .notOci
  | first :: rest => if first = text "v2" then parseReversed rest.reverse else .error .notOci

/-- Only paths under `v2` parse as OCI operations. -/
theorem parseOci_under_v2 {relative : Path} {operation : Operation}
    (parsed : parseOci relative = .ok operation) : isOciPath relative = true := by
  cases relative with
  | nil => simp [parseOci] at parsed
  | cons first rest =>
    simp only [parseOci] at parsed
    split at parsed
    · rename_i isV2
      simp [isOciPath, isV2]
    · simp at parsed

/-! ## Methods -/

/-- An HTTP method of the distribution API. -/
inductive Method where
  /-- `GET`. -/
  | get
  /-- `HEAD`. -/
  | head
  /-- `POST`. -/
  | post
  /-- `PUT`. -/
  | put
  /-- `PATCH`. -/
  | patch
  /-- `DELETE`. -/
  | delete
  deriving DecidableEq, Repr

/-- What an allowed request does, for authorization. -/
inductive Action where
  /-- Reads repository content. -/
  | pull
  /-- Changes repository content. -/
  | push
  /-- The version check: no repository. -/
  | probe
  /-- The token exchange: authenticates, reads nothing. -/
  | exchange
  deriving DecidableEq, Repr

/-- The action of a method on an operation, or nothing when the method is
not allowed there (status 405). -/
def action : Operation → Method → Option Action
  | .ping, .get => some .probe
  | .ping, .head => some .probe
  | .token, .get => some .exchange
  | .token, .post => some .exchange
  | .tags _, .get => some .pull
  | .tags _, .head => some .pull
  | .referrers _ _, .get => some .pull
  | .referrers _ _, .head => some .pull
  | .blob _ _, .get => some .pull
  | .blob _ _, .head => some .pull
  | .manifest _ _, .get => some .pull
  | .manifest _ _, .head => some .pull
  | .manifest _ _, .put => some .push
  | .manifest _ _, .delete => some .push
  | .startUpload _, .post => some .push
  | .upload _ _, .get => some .push
  | .upload _ _, .head => some .push
  | .upload _ _, .patch => some .push
  | .upload _ _, .put => some .push
  | .upload _ _, .delete => some .push
  | _, _ => none

/-- Whether a method is allowed on an operation. -/
def allows (operation : Operation) (method : Method) : Bool :=
  (action operation method).isSome

/-- An allowed pull is a `GET` or a `HEAD`: a pull permission never changes
a repository. -/
theorem pull_is_safe_method {operation : Operation} {method : Method}
    (pull : action operation method = some .pull) : method = .get ∨ method = .head := by
  cases operation <;> cases method <;> simp [action] at pull ⊢

/-- Every allowed `PUT`, `PATCH`, and `DELETE`, and every allowed `POST`
other than the token exchange, is a push: a mutation always needs the push
permission. -/
theorem mutation_is_push {operation : Operation} {method : Method} {result : Action}
    (allowed : action operation method = some result)
    (mutating : method ≠ .get ∧ method ≠ .head) : result = .push ∨ result = .exchange := by
  cases operation <;> cases method <;> simp [action] at allowed mutating ⊢ <;>
    simp [← allowed]

/-! ## Examples -/

/-- A digest for examples: `sha256:` and 64 copies of `a`. -/
def sampleDigest : Text :=
  text "sha256:" ++ List.replicate 64 97

/-- The operation of a path, or nothing. -/
def operationAt (relative : Path) : Option Operation :=
  match parseOci relative with
  | .ok operation => some operation
  | .error _ => none

/-- The operation of a path given as segments, or nothing. -/
def operationOf (segments : List String) : Option Operation :=
  operationAt (segments.map text)

/-- The refusal of a path given as segments, or nothing. -/
def refusalOf (segments : List String) : Option OciError :=
  match parseOci (segments.map text) with
  | .ok _ => none
  | .error reason => some reason

/-- Each operation, including a name of several components and a name whose
components look like operation words. -/
theorem oci_examples :
    operationOf ["v2"] = some .ping ∧ operationOf ["v2", "token"] = some .token ∧
      operationOf ["v2", "org", "app", "tags", "list"] = some (.tags [text "org", text "app"]) ∧
      operationOf ["v2", "app", "manifests", "v1.2"] = some (.manifest [text "app"] (text "v1.2")) ∧
      operationOf ["v2", "app", "blobs", "uploads"] = some (.startUpload [text "app"]) ∧
      operationOf ["v2", "app", "blobs", "uploads", "ab-12"]
        = some (.upload [text "app"] (text "ab-12")) ∧
      operationOf ["v2", "blobs", "manifests", "latest"]
        = some (.manifest [text "blobs"] (text "latest")) ∧
      operationAt [text "v2", text "app", text "blobs", sampleDigest]
        = some (.blob [text "app"] sampleDigest) ∧
      operationAt [text "v2", text "app", text "referrers", sampleDigest]
        = some (.referrers [text "app"] sampleDigest) := by
  decide

/-- Each refusal: a path outside `v2`, the catalog endpoint, an operation
without a name, an upper-case name, a short digest, a tag that begins with
a dot, and an upload identifier with a dot. -/
theorem oci_refusals :
    refusalOf ["nar", "x"] = some .notOci ∧ refusalOf [] = some .notOci ∧
      refusalOf ["v2", "_catalog"] = some .unknown ∧
      refusalOf ["v2", "tags", "list"] = some .invalidName ∧
      refusalOf ["v2", "App", "tags", "list"] = some .invalidName ∧
      refusalOf ["v2", "app", "blobs", "sha256:abc"] = some .invalidDigest ∧
      refusalOf ["v2", "app", "manifests", ".hidden"] = some .invalidReference ∧
      refusalOf ["v2", "app", "blobs", "uploads", "a.b"] = some .invalidReference ∧
      refusalOf ["v2", "app", "other", "x"] = some .unknown := by
  decide

/-- Representative paths of every class. -/
theorem class_examples :
    classify .registry [text "v2"] = .oci ∧
      classify .binaryCache [text "v2", text "app", text "tags", text "list"] = .oci ∧
      classify .registry [text "nar", text "x.nar.xz"] = .nixCache ∧
      classify .registry [text "objects", text "ab", text "cd"] = .git ∧
      classify .registry [text "images", text "sha256", text "ab", text "disk.raw"] = .git ∧
      classify .binaryCache [text "images", text "sha256", text "ab", text "disk.raw"] = .web ∧
      classify .registry [text "images"] = .web ∧
      classify .registry [text "v2x"] = .web ∧ classify .registry [] = .web := by
  decide

end Hub.Delivery.Class
