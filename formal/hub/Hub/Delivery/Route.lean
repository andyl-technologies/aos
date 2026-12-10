import Hub.Retention.Order
import Hub.Retention.Text

/-!
# Route matching, capabilities, and hash ranges

A request reaches a surface through a route: an endpoint plus a base path.
Before any authorization or storage decision, the native server and the
Worker must agree on three things about the request path: which route it
belongs to, which capability of the surface it asks for, and (for a
partitioned surface) which shard owns the object. This module defines all
three as total functions.

## Design

* **A canonical path is a list of segments.** `parsePath` accepts exactly one
  spelling of each path: a leading slash, no trailing slash except for the
  root, no empty segment, no `.` or `..` segment, no backslash or control
  character. Accepted text is the rendering of its segments
  (`parsePath_render`), so two different texts never name the same path.
  Percent-decoding and Unicode normalization happen before this function and
  are not modelled; its input is the decoded, normalized text.
* **A route base cannot claim a control namespace.** `parseBase` also refuses
  a base under `_assets`, `login`, `logout`, an `aos.hub.v1.` service name,
  or containing a `-` segment, and refuses a query or fragment.
* **Longest prefix on a segment boundary.** A base matches a path when its
  segments are a prefix of the path's segments, so `/a/b` never matches
  `/a/bc`. Among matching bases the longest wins. One endpoint cannot hold
  two routes with the same base; `matchRoute` refuses such a candidate set
  instead of picking one. With distinct bases the winner is unique
  (`select_unique`) and does not depend on the order the routes are listed
  in (`select_perm`). This uniqueness is backed by the unique key on
  `(endpoint, base path)`.
* **Capability comes from the surface-relative path alone.** Nix cache paths
  are recognized first and mean the same on a registry and on a binary
  cache; Git paths exist only on a registry; everything else is the web
  capability.
* **`hash_range_v1` buckets.** The selector digest of an object's stored
  partition key gives a bucket in `[0, 65536)`: its first two bytes, big
  endian. A shard owns a half-open range `[start, stop)` of buckets. A set
  of ranges is a partition when every range is non-empty and within the
  bucket space, distinct ranges do not overlap, and every bucket is in some
  range. `isPartition` decides it; a partition assigns each bucket to
  exactly one range (`partition_selects_one`).

## What an implementer must do

Run `parseTarget` on the decoded, normalized request target, then
`matchRoute` over every route of the endpoint, then `classify` on the
relative path. Treat `duplicateBasePath` as a server-side invariant
violation and fail the request. Compute the bucket from the stored partition
key, never from the request path.

## Theorems

* `parsePath_render`: accepted text is the rendering of its segments.
* `parsePath_segments`: an accepted path has no empty or dot segment.
* `select_mem`: the selected route is a candidate whose base matches.
* `select_longest`: no matching candidate has a longer base.
* `select_none_iff`: nothing is selected exactly when no base matches.
* `firstDuplicate_none_iff`: the duplicate scan passes exactly for distinct
  bases.
* `select_unique`: with distinct bases every other matching candidate is
  strictly shorter.
* `select_perm`: with distinct bases the selection is independent of
  candidate order.
* `matchRoute_relative`: the matched base followed by the relative path is
  the request path.
* `matchRoute_none`: a path under no route matches nothing.
* `cache_never_git`: a binary cache never classifies a path as Git.
* `nix_surface_independent`: a Nix cache path classifies the same on both
  surface kinds.
* `classify_examples`: representative machine paths.
* `bucket_lt`: a bucket is below 65536.
* `documented_buckets`: the documented selector digests give the documented
  buckets.
* `selectRange_contains`: a selected range contains the bucket.
* `chain_spec`, `isPartition_sound`: the decision procedure establishes the
  partition property.
* `partition_selects_one`: a partition selects exactly one range for every
  bucket.
* `gap_not_partition`, `overlap_not_partition`: a gap or an overlap is
  rejected.

Supporting lemmas:

* `segmentError_none`: segments that pass the check are non-empty and not dot
  segments.
* `firstDuplicate_spec`: the duplicate scan passes exactly when no base was
  already seen and the bases are distinct.
* `distinct_same_base`: among distinct bases, two candidates with the same
  base are the same candidate.
* `under_same_length`: two bases of equal length that both match a path are
  the same base.
* `pairwise_either`: ranges in ascending order without overlap are pairwise
  disjoint in either order.
-/

namespace Hub.Delivery.Route

open Hub.Retention (Text text splitOn splitFirst join join_splitOn splitOn_ne_nil)

/-! ## Canonical paths -/

/-- A canonical path: its segments. The root path has none. -/
abbrev Path := List Text

/-- Why a path is refused. -/
inductive PathError where
  /-- The path does not begin with `/`. -/
  | notAbsolute
  /-- A route base contains a query. -/
  | queryInBasePath
  /-- The target contains a fragment. -/
  | fragment
  /-- A backslash or control character occurs literally. -/
  | unsafeLiteral
  /-- A path other than the root ends with `/`. -/
  | trailingSlash
  /-- The path contains `//`. -/
  | emptySegment
  /-- The path contains a `.` or `..` segment. -/
  | dotSegment
  /-- A route base overlaps a Hub control namespace. -/
  | reservedControlNamespace
  deriving DecidableEq, Repr

/-- A backslash or an ASCII control character. -/
def isUnsafe (c : Nat) : Bool :=
  c == 92 || decide (c < 32) || c == 127

/-- The first segment that is empty or a dot segment, as an error. -/
def segmentError : List Text → Option PathError
  | [] => none
  | segment :: rest =>
    if segment.isEmpty then some .emptySegment
    else if segment == [46] || segment == [46, 46] then some .dotSegment
    else segmentError rest

/-- Parses decoded, normalized path text into its segments. -/
def parsePath (raw : Text) : Except PathError Path :=
  match raw with
  | [] => .error .notAbsolute
  | c :: rest =>
    if c ≠ 47 then .error .notAbsolute
    else if rest.getLast? = some 47 then .error .trailingSlash
    else if raw.any isUnsafe then .error .unsafeLiteral
    else if rest.isEmpty then .ok []
    else
      match segmentError (splitOn 47 rest) with
      | some reason => .error reason
      | none => .ok (splitOn 47 rest)

/-- Parses a request target: a fragment is refused, a query is dropped, and
the rest is a path. -/
def parseTarget (raw : Text) : Except PathError Path :=
  if raw.contains 35 then .error .fragment else parsePath (splitFirst 63 raw).1

/-- The text of a path. -/
def renderPath (path : Path) : Text :=
  47 :: join [47] path

/-- Whether a path lies in a namespace the Hub's own control plane serves. -/
def isReserved : Path → Bool
  | [] => false
  | first :: rest =>
    first == text "_assets" || first == text "login" || first == text "logout"
      || (text "aos.hub.v1.").isPrefixOf first || first == [45] || rest.any (· == [45])

/-- Parses a stored or operator-supplied route base. -/
def parseBase (raw : Text) : Except PathError Path :=
  if raw.contains 63 then .error .queryInBasePath
  else if raw.contains 35 then .error .fragment
  else
    match parsePath raw with
    | .error reason => .error reason
    | .ok path => if isReserved path then .error .reservedControlNamespace else .ok path

/-- Accepted text is exactly the rendering of its segments: a path has one
spelling. -/
theorem parsePath_render {raw : Text} {path : Path} (parsed : parsePath raw = .ok path) :
    renderPath path = raw := by
  cases raw with
  | nil => simp [parsePath] at parsed
  | cons c rest =>
    simp only [parsePath] at parsed
    split at parsed
    · simp at parsed
    · rename_i slash
      have isSlash : c = 47 := Decidable.of_not_not slash
      split at parsed
      · simp at parsed
      · split at parsed
        · simp at parsed
        · split at parsed
          · rename_i empty
            simp only [Except.ok.injEq] at parsed
            rw [← parsed, List.isEmpty_iff.mp empty, isSlash]; rfl
          · split at parsed
            · simp at parsed
            · simp only [Except.ok.injEq] at parsed
              rw [← parsed, renderPath, join_splitOn, isSlash]

/-- Segments that pass the check are non-empty and not dot segments. -/
theorem segmentError_none {segments : List Text} (clean : segmentError segments = none) :
    ∀ segment ∈ segments, segment ≠ [] ∧ segment ≠ [46] ∧ segment ≠ [46, 46] := by
  induction segments with
  | nil => simp
  | cons segment rest ih =>
    simp only [segmentError] at clean
    split at clean
    · simp at clean
    · rename_i nonEmpty
      split at clean
      · simp at clean
      · rename_i notDot
        simp only [Bool.or_eq_true, beq_iff_eq, not_or] at notDot
        intro found member
        rcases List.mem_cons.mp member with same | member
        · rw [same]
          exact ⟨fun empty => nonEmpty (by simp [empty]), notDot.1, notDot.2⟩
        · exact ih clean found member

/-- An accepted path has no empty segment and no dot segment. -/
theorem parsePath_segments {raw : Text} {path : Path} (parsed : parsePath raw = .ok path) :
    ∀ segment ∈ path, segment ≠ [] ∧ segment ≠ [46] ∧ segment ≠ [46, 46] := by
  cases raw with
  | nil => simp [parsePath] at parsed
  | cons c rest =>
    simp only [parsePath] at parsed
    split at parsed
    · simp at parsed
    · split at parsed
      · simp at parsed
      · split at parsed
        · simp at parsed
        · split at parsed
          · simp only [Except.ok.injEq] at parsed
            rw [← parsed]; simp
          · split at parsed
            · simp at parsed
            · rename_i clean
              simp only [Except.ok.injEq] at parsed
              rw [← parsed]
              exact segmentError_none clean

/-! ## Longest-prefix matching -/

/-- One route of an endpoint. -/
structure Route where
  /-- The route's identity. -/
  id : Nat
  /-- The route's canonical base path. -/
  base : Path
  deriving DecidableEq, Repr

/-- A selected route and the request path relative to its base. -/
structure Match where
  /-- The matched route. -/
  route : Route
  /-- The request path below the base. -/
  relative : Path
  deriving DecidableEq, Repr

/-- Why a candidate set cannot be matched against. -/
inductive MatchError where
  /-- Two candidates claim the same base path. -/
  | duplicateBasePath (base : Path)
  deriving DecidableEq, Repr

/-- Whether a base matches a path: its segments are a prefix of the path's. -/
def under (base path : Path) : Bool :=
  base.isPrefixOf path

/-- The matching candidate with the longest base. -/
def select (path : Path) : List Route → Option Route
  | [] => none
  | route :: rest =>
    match select path rest with
    | none => if under route.base path then some route else none
    | some best =>
      if under route.base path && decide (best.base.length ≤ route.base.length) then some route
      else some best

/-- The first base, in candidate order, that an earlier candidate already
claimed. -/
def firstDuplicate (seen : List Path) : List Route → Option Path
  | [] => none
  | route :: rest =>
    if seen.contains route.base then some route.base
    else firstDuplicate (route.base :: seen) rest

/-- Candidates with pairwise different bases. -/
def Distinct (routes : List Route) : Prop :=
  routes.Pairwise (fun a b => a.base ≠ b.base)

/-- Matches a request path against the routes of its endpoint. -/
def matchRoute (path : Path) (routes : List Route) : Except MatchError (Option Match) :=
  match firstDuplicate [] routes with
  | some base => .error (.duplicateBasePath base)
  | none =>
    .ok ((select path routes).map (fun route => ⟨route, path.drop route.base.length⟩))

/-- The selected route is a candidate whose base matches. -/
theorem select_mem {path : Path} {routes : List Route} {route : Route}
    (selected : select path routes = some route) :
    route ∈ routes ∧ under route.base path = true := by
  induction routes generalizing route with
  | nil => simp [select] at selected
  | cons head rest ih =>
    simp only [select] at selected
    split at selected
    · split at selected
      · rename_i isUnder
        simp only [Option.some.injEq] at selected
        rw [← selected]; exact ⟨by simp, isUnder⟩
      · simp at selected
    · rename_i best found
      split at selected
      · rename_i wins
        simp only [Bool.and_eq_true] at wins
        simp only [Option.some.injEq] at selected
        rw [← selected]; exact ⟨by simp, wins.1⟩
      · simp only [Option.some.injEq] at selected
        rw [← selected]
        exact ⟨List.mem_cons_of_mem _ (ih found).1, (ih found).2⟩

/-- Nothing is selected exactly when no candidate's base matches. -/
theorem select_none_iff (path : Path) (routes : List Route) :
    select path routes = none ↔ ∀ route ∈ routes, under route.base path = false := by
  induction routes with
  | nil => simp [select]
  | cons head rest ih =>
    simp only [select]
    split
    · rename_i none
      have tail := ih.mp none
      split
      · rename_i isUnder
        simp only [reduceCtorEq, false_iff]
        intro all
        rw [all head (by simp)] at isUnder
        simp at isUnder
      · rename_i notUnder
        simp only [true_iff]
        intro route member
        rcases List.mem_cons.mp member with same | member
        · rw [same]; simpa using notUnder
        · exact tail route member
    · rename_i best found
      have inside := select_mem found
      have notAll : ¬ ∀ route ∈ head :: rest, under route.base path = false := by
        intro all
        rw [all best (List.mem_cons_of_mem _ inside.1)] at inside
        simp at inside
      split
      · exact ⟨fun impossible => by simp at impossible, fun all => absurd all notAll⟩
      · exact ⟨fun impossible => by simp at impossible, fun all => absurd all notAll⟩

/-- No matching candidate has a longer base than the selected one. -/
theorem select_longest {path : Path} {routes : List Route} {route : Route}
    (selected : select path routes = some route) :
    ∀ other ∈ routes, under other.base path = true → other.base.length ≤ route.base.length := by
  induction routes generalizing route with
  | nil => simp [select] at selected
  | cons head rest ih =>
    simp only [select] at selected
    split at selected
    · rename_i none
      have tail := (select_none_iff path rest).mp none
      split at selected
      · simp only [Option.some.injEq] at selected
        intro other member isUnder
        rcases List.mem_cons.mp member with same | member
        · rw [same, selected]; exact Nat.le_refl _
        · rw [tail other member] at isUnder; simp at isUnder
      · simp at selected
    · rename_i best found
      have tail := ih found
      split at selected
      · rename_i wins
        simp only [Bool.and_eq_true, decide_eq_true_eq] at wins
        simp only [Option.some.injEq] at selected
        intro other member isUnder
        rcases List.mem_cons.mp member with same | member
        · rw [same, selected]; exact Nat.le_refl _
        · rw [← selected]
          exact Nat.le_trans (tail other member isUnder) wins.2
      · rename_i loses
        simp only [Bool.and_eq_true, decide_eq_true_eq, not_and, Nat.not_le] at loses
        simp only [Option.some.injEq] at selected
        intro other member isUnder
        rcases List.mem_cons.mp member with same | member
        · rw [same, ← selected]
          rw [same] at isUnder
          exact Nat.le_of_lt (loses isUnder)
        · rw [← selected]; exact tail other member isUnder

/-- The duplicate scan passes exactly when no base was already seen and the
bases are distinct. -/
theorem firstDuplicate_spec (seen : List Path) (routes : List Route) :
    firstDuplicate seen routes = none ↔
      (∀ route ∈ routes, route.base ∉ seen) ∧ Distinct routes := by
  induction routes generalizing seen with
  | nil => simp [firstDuplicate, Distinct]
  | cons head rest ih =>
    simp only [firstDuplicate]
    split
    · rename_i isSeen
      simp only [reduceCtorEq, false_iff]
      intro claim
      exact claim.1 head (by simp) (by simpa using isSeen)
    · rename_i notSeen
      have fresh : head.base ∉ seen := by simpa using notSeen
      rw [ih (head.base :: seen)]
      simp only [Distinct, List.pairwise_cons, List.mem_cons, not_or]
      constructor
      · rintro ⟨unseen, distinct⟩
        refine ⟨?_, fun other member same => (unseen other member).1 same.symm, distinct⟩
        intro route member
        rcases member with same | member
        · rw [same]; exact fresh
        · exact (unseen route member).2
      · rintro ⟨unseen, differs, distinct⟩
        refine ⟨fun route member => ⟨fun same => differs route member same.symm, ?_⟩, distinct⟩
        exact unseen route (.inr member)

/-- The duplicate scan passes exactly when the bases are pairwise distinct. -/
theorem firstDuplicate_none_iff (routes : List Route) :
    firstDuplicate [] routes = none ↔ Distinct routes := by
  rw [firstDuplicate_spec]
  simp

/-- Among distinct bases, two candidates with the same base are the same
candidate. -/
theorem distinct_same_base {routes : List Route} (distinct : Distinct routes) {a b : Route}
    (ha : a ∈ routes) (hb : b ∈ routes) (same : a.base = b.base) : a = b := by
  induction routes with
  | nil => simp at ha
  | cons head rest ih =>
    simp only [Distinct, List.pairwise_cons] at distinct
    rcases List.mem_cons.mp ha with isA | inA <;> rcases List.mem_cons.mp hb with isB | inB
    · rw [isA, isB]
    · rw [isA] at same; exact absurd same (distinct.1 b inB)
    · rw [isB] at same; exact absurd same.symm (distinct.1 a inA)
    · exact ih distinct.2 inA inB

/-- Two bases of equal length that both match a path are the same base. -/
theorem under_same_length {path a b : Path} (ha : under a path = true) (hb : under b path = true)
    (same : a.length = b.length) : a = b := by
  simp only [under, List.isPrefixOf_iff_prefix] at ha hb
  exact (List.prefix_of_prefix_length_le ha hb (Nat.le_of_eq same)).eq_of_length same

/-- With distinct bases every other matching candidate has a strictly
shorter base: the longest match is unique. -/
theorem select_unique {path : Path} {routes : List Route} {route other : Route}
    (distinct : Distinct routes) (selected : select path routes = some route)
    (member : other ∈ routes) (isUnder : under other.base path = true) (differs : other ≠ route) :
    other.base.length < route.base.length := by
  have atMost := select_longest selected other member isUnder
  have inside := select_mem selected
  rcases Nat.lt_or_eq_of_le atMost with shorter | same
  · exact shorter
  · have bases := under_same_length isUnder inside.2 same
    exact absurd (distinct_same_base distinct member inside.1 bases) differs

/-- With distinct bases the selected route does not depend on the order the
candidates are listed in. -/
theorem select_perm {path : Path} {first second : List Route} (distinct : Distinct first)
    (perm : first.Perm second) : select path first = select path second := by
  cases a : select path first with
  | none =>
    have none := (select_none_iff path first).mp a
    exact ((select_none_iff path second).mpr
      (fun route member => none route (perm.mem_iff.mpr member))).symm
  | some chosen =>
    cases b : select path second with
    | none =>
      have none := (select_none_iff path second).mp b
      have inside := select_mem a
      rw [none chosen (perm.mem_iff.mp inside.1)] at inside
      simp at inside
    | some other =>
      have inA := select_mem a
      have inB := select_mem b
      have le₁ := select_longest a other (perm.mem_iff.mpr inB.1) inB.2
      have le₂ := select_longest b chosen (perm.mem_iff.mp inA.1) inA.2
      have bases := under_same_length inA.2 inB.2 (Nat.le_antisymm le₂ le₁)
      rw [distinct_same_base distinct inA.1 (perm.mem_iff.mpr inB.1) bases]

/-- The matched base followed by the relative path is the request path, and
the matched route is a candidate. -/
theorem matchRoute_relative {path : Path} {routes : List Route} {found : Match}
    (matched : matchRoute path routes = .ok (some found)) :
    found.route ∈ routes ∧ found.route.base ++ found.relative = path := by
  simp only [matchRoute] at matched
  split at matched
  · simp at matched
  · simp only [Except.ok.injEq, Option.map_eq_some_iff] at matched
    obtain ⟨route, selected, built⟩ := matched
    have inside := select_mem selected
    have isPrefix := List.isPrefixOf_iff_prefix.mp inside.2
    rw [← built]
    exact ⟨inside.1, (List.prefix_iff_eq_append.mp isPrefix)⟩

/-- A path under no route matches nothing. -/
theorem matchRoute_none {path : Path} {routes : List Route} (distinct : Distinct routes)
    (outside : ∀ route ∈ routes, under route.base path = false) :
    matchRoute path routes = .ok none := by
  simp [matchRoute, (firstDuplicate_none_iff routes).mpr distinct,
    (select_none_iff path routes).mpr outside]

/-! ## Capabilities -/

/-- The kind of surface a route serves. -/
inductive SurfaceKind where
  /-- A package registry: Git, Nix cache, and web views. -/
  | registry
  /-- A standalone Nix binary cache: Nix cache and web views. -/
  | binaryCache
  deriving DecidableEq, Repr

/-- The capability a request asks for. -/
inductive Capability where
  /-- Dumb-HTTP Git and registry release and channel machine data. -/
  | git
  /-- Nix binary-cache protocol data. -/
  | nixCache
  /-- Human-facing browse and search content. -/
  | web
  deriving DecidableEq, Repr

/-- Nix cache machine paths: `nix-cache-info`, `query-paths`, a top-level
`<hash>.narinfo`, and `nar` with anything below it. -/
def isNixCachePath : Path → Bool
  | [] => false
  | [single] =>
    single == text "nix-cache-info" || single == text "query-paths" || single == text "nar"
      || ((text ".narinfo").isSuffixOf single && single != text ".narinfo")
  | first :: _ :: _ => first == text "nar"

/-- Registry Git machine paths: `HEAD`; `info`, `objects`, `releases`, and
`channels` with anything below them; and paths below `tuf` and
`publication-receipts`. -/
def isRegistryGitPath : Path → Bool
  | [] => false
  | [single] =>
    single == text "HEAD" || single == text "info" || single == text "objects"
      || single == text "releases" || single == text "channels"
  | first :: _ :: _ =>
    first == text "info" || first == text "objects" || first == text "releases"
      || first == text "channels" || first == text "tuf" || first == text "publication-receipts"

/-- Classifies a surface-relative path. -/
def classify (surface : SurfaceKind) (relative : Path) : Capability :=
  if isNixCachePath relative then .nixCache
  else if surface == .registry && isRegistryGitPath relative then .git
  else .web

/-- A binary cache never serves a Git capability. -/
theorem cache_never_git (relative : Path) : classify .binaryCache relative ≠ .git := by
  simp only [classify]
  split <;> simp

/-- A Nix cache path is a Nix cache path on either kind of surface. -/
theorem nix_surface_independent (relative : Path) :
    classify .registry relative = .nixCache ↔ classify .binaryCache relative = .nixCache := by
  simp only [classify]
  split
  · simp
  · split <;> simp

/-- Representative classifications on a registry and on a binary cache. -/
theorem classify_examples :
    classify .registry [text "nix-cache-info"] = .nixCache ∧
      classify .registry [text "abc.narinfo"] = .nixCache ∧
      classify .registry [text ".narinfo"] = .web ∧
      classify .registry [text "nar", text "x.nar.xz"] = .nixCache ∧
      classify .registry [text "HEAD"] = .git ∧
      classify .registry [text "HEAD", text "x"] = .web ∧
      classify .registry [text "objects", text "ab", text "cd"] = .git ∧
      classify .registry [text "tuf"] = .web ∧
      classify .registry [text "tuf", text "root.json"] = .git ∧
      classify .binaryCache [text "objects", text "ab"] = .web ∧
      classify .registry [] = .web := by
  decide

/-! ## Hash ranges -/

/-- The number of buckets. -/
def buckets : Nat := 65536

/-- The `hash_range_v1` bucket of a selector digest: its first two bytes as
one big-endian number. -/
def bucket : List Nat → Option Nat
  | high :: low :: _ => some (high * 256 + low)
  | _ => none

/-- A half-open range of buckets `[start, stop)`. -/
structure Range where
  /-- The first bucket in the range. -/
  start : Nat
  /-- One past the last bucket in the range. -/
  stop : Nat
  deriving DecidableEq, Repr

/-- Whether a bucket is in the range. -/
def Range.contains (range : Range) (key : Nat) : Bool :=
  decide (range.start ≤ key) && decide (key < range.stop)

/-- The first range that contains a bucket. -/
def selectRange (ranges : List Range) (key : Nat) : Option Range :=
  ranges.find? (·.contains key)

/-- Ranges that partition the bucket space: each non-empty and within the
space, distinct ranges disjoint, and every bucket covered. -/
structure Partition (ranges : List Range) : Prop where
  /-- Every range is non-empty and ends within the bucket space. -/
  valid : ∀ range ∈ ranges, range.start < range.stop ∧ range.stop ≤ buckets
  /-- Two different ranges share no bucket. -/
  disjoint : ∀ a ∈ ranges, ∀ b ∈ ranges, a ≠ b → a.stop ≤ b.start ∨ b.stop ≤ a.start
  /-- Every bucket is in some range. -/
  covers : ∀ key, key < buckets → ∃ range ∈ ranges, range.contains key = true

/-- Whether ranges sorted by start tile the space from `from` to the end
with no gap and no overlap. -/
def chain (start : Nat) : List Range → Bool
  | [] => start == buckets
  | range :: rest =>
    range.start == start && decide (start < range.stop) && decide (range.stop ≤ buckets)
      && chain range.stop rest

/-- Orders ranges by their first bucket. -/
def cmpRange (a b : Range) : Ordering :=
  Retention.cmpNat a.start b.start

/-- Decides whether ranges partition the bucket space. -/
def isPartition (ranges : List Range) : Bool :=
  chain 0 (Retention.sort cmpRange ranges)

/-- Whether ranges are valid and pairwise disjoint, without requiring that
they cover the bucket space. -/
def chainDisjoint : List Range → Bool
  | [] => true
  | range :: rest =>
    decide (range.start < range.stop) && decide (range.stop ≤ buckets)
      && rest.all (fun other =>
        decide (range.stop ≤ other.start) || decide (other.stop ≤ range.start))
      && chainDisjoint rest

/-- A bucket computed from bytes is below 65536. -/
theorem bucket_lt {digest : List Nat} {key : Nat} (bytes : ∀ byte ∈ digest, byte < 256)
    (computed : bucket digest = some key) : key < buckets := by
  cases digest with
  | nil => simp [bucket] at computed
  | cons high rest =>
    cases rest with
    | nil => simp [bucket] at computed
    | cons low _ =>
      simp only [bucket, Option.some.injEq] at computed
      have h := bytes high (by simp)
      have l := bytes low (by simp)
      simp only [buckets]
      omega

/-- The documented selector digests begin `c8 4d`, `52 66`, and `5d e6`, and
give buckets 51277, 21094, and 24038. -/
theorem documented_buckets :
    bucket [0xc8, 0x4d, 0xf9] = some 51277 ∧ bucket [0x52, 0x66, 0x77] = some 21094 ∧
      bucket [0x5d, 0xe6, 0xf7] = some 24038 := by
  decide

/-- A selected range contains the bucket: a shard is never chosen for a key
outside its range. -/
theorem selectRange_contains {ranges : List Range} {key : Nat} {range : Range}
    (selected : selectRange ranges key = some range) :
    range ∈ ranges ∧ range.contains key = true :=
  ⟨List.mem_of_find?_eq_some selected,
    List.find?_some (p := fun candidate : Range => candidate.contains key) selected⟩

/-- A list that passes `chain` tiles the space from `start`. -/
theorem chain_spec {start : Nat} {ranges : List Range} (holds : chain start ranges = true) :
    (∀ range ∈ ranges, start ≤ range.start ∧ range.start < range.stop ∧ range.stop ≤ buckets) ∧
      ranges.Pairwise (fun a b => a.stop ≤ b.start) ∧
      ∀ key, start ≤ key → key < buckets → ∃ range ∈ ranges, range.contains key = true := by
  induction ranges generalizing start with
  | nil =>
    simp only [chain, beq_iff_eq] at holds
    refine ⟨by simp, by simp, ?_⟩
    intro key low high
    omega
  | cons range rest ih =>
    simp only [chain, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at holds
    obtain ⟨⟨⟨starts, nonEmpty⟩, within⟩, tail⟩ := holds
    obtain ⟨bounds, ordered, covered⟩ := ih tail
    refine ⟨?_, ?_, ?_⟩
    · intro found member
      rcases List.mem_cons.mp member with same | member
      · rw [same]; omega
      · have facts := bounds found member
        omega
    · simp only [List.pairwise_cons]
      exact ⟨fun other member => (bounds other member).1, ordered⟩
    · intro key low high
      by_cases inside : key < range.stop
      · exact ⟨range, by simp, by simp [Range.contains, inside]; omega⟩
      · obtain ⟨found, member, holds⟩ := covered key (by omega) high
        exact ⟨found, List.mem_cons_of_mem _ member, holds⟩

/-- Ranges in ascending order without overlap are pairwise disjoint in either
order. -/
theorem pairwise_either {ranges : List Range}
    (ordered : ranges.Pairwise (fun a b => a.stop ≤ b.start)) :
    ∀ a ∈ ranges, ∀ b ∈ ranges, a ≠ b → a.stop ≤ b.start ∨ b.stop ≤ a.start := by
  induction ranges with
  | nil => simp
  | cons head rest ih =>
    simp only [List.pairwise_cons] at ordered
    intro a ha b hb differs
    rcases List.mem_cons.mp ha with isA | inA <;> rcases List.mem_cons.mp hb with isB | inB
    · rw [isA, isB] at differs; exact absurd rfl differs
    · rw [isA]; exact .inl (ordered.1 b inB)
    · rw [isB]; exact .inr (ordered.1 a inA)
    · exact ih ordered.2 a inA b inB differs

/-- Ranges accepted by `isPartition` partition the bucket space. -/
theorem isPartition_sound {ranges : List Range} (accepted : isPartition ranges = true) :
    Partition ranges := by
  obtain ⟨bounds, ordered, covered⟩ := chain_spec accepted
  have same : ∀ range, range ∈ Retention.sort cmpRange ranges ↔ range ∈ ranges :=
    fun range => Retention.mem_sort range ranges
  refine ⟨?_, ?_, ?_⟩
  · intro range member
    have facts := bounds range ((same range).mpr member)
    exact ⟨facts.2.1, facts.2.2⟩
  · intro a ha b hb differs
    exact pairwise_either ordered a ((same a).mpr ha) b ((same b).mpr hb) differs
  · intro key high
    obtain ⟨range, member, holds⟩ := covered key (Nat.zero_le _) high
    exact ⟨range, (same range).mp member, holds⟩

/-- A partition selects exactly one range for every bucket: some range
contains the bucket, and it is the only one that does. -/
theorem partition_selects_one {ranges : List Range} (partition : Partition ranges) {key : Nat}
    (within : key < buckets) :
    ∃ range, selectRange ranges key = some range ∧ range ∈ ranges ∧
      range.contains key = true ∧ ∀ other ∈ ranges, other.contains key = true → other = range := by
  obtain ⟨holder, member, holds⟩ := partition.covers key within
  cases selected : selectRange ranges key with
  | none =>
    have none := List.find?_eq_none.mp selected holder member
    rw [holds] at none
    simp at none
  | some range =>
    have facts := selectRange_contains selected
    refine ⟨range, rfl, facts.1, facts.2, ?_⟩
    intro other otherMember otherHolds
    apply Decidable.byContradiction
    intro differs
    have apart := partition.disjoint other otherMember range facts.1 differs
    simp only [Range.contains, Bool.and_eq_true, decide_eq_true_eq] at otherHolds
    have rangeHolds := facts.2
    simp only [Range.contains, Bool.and_eq_true, decide_eq_true_eq] at rangeHolds
    omega

/-- Ranges that leave buckets uncovered are not a partition. -/
theorem gap_not_partition : isPartition [⟨0, 32768⟩, ⟨40000, 65536⟩] = false := by
  decide

/-- Ranges that overlap are not a partition. -/
theorem overlap_not_partition : isPartition [⟨0, 40000⟩, ⟨32768, 65536⟩] = false := by
  decide

end Hub.Delivery.Route
