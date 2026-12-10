import Hub.Delivery.Response
import Hub.Delivery.Failover

/-!
# Four rules where a simpler rule is tempting

Each section states a rule of the request path beside the simpler rule an
implementation is likely to write, and settles which is right with a
theorem or a counterexample. They are collected here because each crosses
two modules.

## The four rules

* **`If-Range` with a date compares for equality.** RFC 9110 section
  13.1.5 makes a date in `If-Range` match only when it is exactly the
  representation's `Last-Modified` and that date is a strong validator.
  The tempting rule, borrowed from `If-Unmodified-Since`, is "not modified
  since". It is wrong: a client holding bytes of an older representation
  whose date is later than the current one (a rollback, or a clock set
  back) would be sent a range of the new bytes to splice onto the old.
  `later_date_splices` is that case; the specified evaluator sends the
  whole representation.
* **Shared cacheability follows the route, not only the surface.** The
  tempting rule is "public surface and no `Authorization` header". It is
  wrong: a request admitted by an external identity provider or a private
  network carries no `Authorization` header, so its response would be
  marked public and a shared cache in front of the gated endpoint would
  hand it to callers who never passed the gate. `visibility_only_shares`
  is that case. The specified rule shares only on an anonymous route.
* **A posture that cannot serve is refused when configured.** Request
  authorization alone is safe: on a route whose posture the surface's
  visibility does not admit, nothing is served without an authorized
  principal (`inadmissible_route_serves_principals_only`). But such a route
  can never serve the callers its posture names, so accepting it creates an
  endpoint that looks configured and answers `401` to everyone it was made
  for (`inadmissible_route_dead_for_attested`). The configuration check is
  the specified behavior; the request check stays as the backstop.
* **Absence is decided by the inventory, or by every candidate.** For a
  path with an inventory record, a missing copy is a failure, never `404`
  (`tracked_miss_is_failure`). For a path without one, `404` needs every
  candidate to report the object missing (`untracked_absence_needs_all`).
  The tempting rule, "the origin said `404`", reports an object as absent
  while a placement that holds it has not been asked.

## Theorems

* `later_date_splices`: the "not modified since" rule honors a range the
  exact rule refuses.
* `visibility_only_shares`: the surface-only rule marks a gated response
  shared; the specified rule does not.
* `inadmissible_route_serves_principals_only`: request authorization never
  serves an inadmissible route without an authorized principal.
* `inadmissible_route_dead_for_attested`: such a route serves no caller that
  holds only the route's own proof.
* `tracked_miss_is_failure`: a known object whose copies all miss is a
  failure.
* `untracked_absence_needs_all`: an untracked `404` means every candidate
  reported the object missing.
-/

namespace Hub.Delivery.Resolved

open Hub.Delivery

/-! ## `If-Range` dates -/

/-- The tempting rule: a date matches when the representation was not
modified after it. -/
def notModifiedSince (date : Int) (current : Http.Representation) : Bool :=
  match current.lastModified with
  | some modified => decide (modified.timestamp ≤ date)
  | none => false

/-- The current representation: modified at second 100, strongly dated. -/
def current : Http.Representation :=
  ⟨10, ⟨false, [97]⟩, some ⟨100, true⟩, .immutable⟩

/-- A client holds part of an earlier representation dated 200 and asks for
the rest. The tempting rule matches, because 100 is not after 200, and would
send bytes of a different representation. The specified evaluator sees that
the dates differ and sends the whole current representation. -/
theorem later_date_splices :
    notModifiedSince 200 current = true ∧
      Http.evaluateRequest .get ⟨none, none, none, none, some (.date 200)⟩
        (some (.closed 5 9)) (some current) = .serveFull .get ∧
      Http.evaluateRequest .get ⟨none, none, none, none, some (.date 100)⟩
        (some (.closed 5 9)) (some current) = .servePartial ⟨5, 9⟩ := by
  decide

/-! ## Shared cacheability -/

/-- The tempting rule: shared when the surface is public and the request
carried no `Authorization` header. -/
def visibilityOnlyShared (visibility : Access.Visibility) (hasAuthorizationHeader : Bool) : Bool :=
  visibility == .publicSurface && !hasAuthorizationHeader

/-- A request admitted through an external identity provider carries no
`Authorization` header. The tempting rule marks its response shared; the
specified rule keeps every response on a gated route out of shared caches.
-/
theorem visibility_only_shares :
    visibilityOnlyShared .publicSurface false = true ∧
      Access.privacy .publicSurface (.externalProvider false) ⟨none, true⟩ = .confidential ∧
      (Http.representationCache
        (Access.privacy .publicSurface (.externalProvider false) ⟨none, true⟩)
        .immutable).sharedCacheable = false := by
  decide

/-! ## Postures that cannot serve -/

/-- Request authorization alone is safe: on a route whose posture the
surface's visibility does not admit, only an authorized principal is
served. -/
theorem inadmissible_route_serves_principals_only {visibility : Access.Visibility}
    {posture : Access.Posture} {caller : Access.Caller}
    (inadmissible : Access.admits visibility posture = false)
    (served : Access.authorize visibility posture caller = .serve) :
    caller.principal = some true :=
  Access.inadmissible_needs_principal inadmissible served

/-- Such a route is dead for the callers its posture names: a caller with
the route's proof and no Hub principal is never served. The route would
answer `401` to everyone it was configured for, which is why it is refused
at configuration. -/
theorem inadmissible_route_dead_for_attested {visibility : Access.Visibility}
    {posture : Access.Posture} (inadmissible : Access.admits visibility posture = false)
    (attested : Bool) :
    Access.authorize visibility posture ⟨none, attested⟩ ≠ .serve := by
  intro served
  have principal := Access.inadmissible_needs_principal inadmissible served
  simp at principal

/-! ## Absence and failure -/

/-- A known object whose every eligible copy reports a miss is a failure,
not `404`: the inventory says the object exists. -/
theorem tracked_miss_is_failure {policy : Placement.Policy} {request : Placement.Request}
    (placements : List Placement.Placement) (isKnown : request.known = true) :
    Placement.answer policy request placements (fun _ => some (.status 404)) ≠ .notFound :=
  Placement.known_never_not_found placements _ isKnown

/-- For a path without an inventory record, `404` means every candidate was
asked and reported the object missing. -/
theorem untracked_absence_needs_all {policy : Placement.Policy} {request : Placement.Request}
    {placements : List Placement.Placement} {origin : Nat → Placement.Probe}
    (absent : Placement.probe policy request placements origin = .notFound) :
    ∀ p ∈ Placement.probeCandidates policy request placements, origin p.id = .missing :=
  Placement.probe_not_found_all_missing absent

end Hub.Delivery.Resolved
