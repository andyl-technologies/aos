import Hub.Base

/-!
# Route access posture and surface visibility

Every route has an explicit access posture: anonymous, authenticated by the
Hub, authenticated by a declared external provider, or restricted to a
declared private network. Every surface has a visibility: public, internal,
or private. The rule that ties them together is that a route's audience is
never broader than its surface's visibility, so a private surface is never
served anonymously, however hard its URL is to guess.

This module specifies the rule in two places, because each covers a case the
other cannot.

* **At configuration time** (`Allowed`, `apply`): adding or enabling a
  route, changing a route's access policy, and changing a surface's
  visibility are admitted only if every enabled route stays within the
  surface's visibility (`admits`). This is the only protection a *direct*
  route has: its requests reach a CDN or gateway and never pass through the
  Hub, so nothing can be checked per request.
* **At request time** (`authorize`): a Hub-served request is checked against
  both the route's posture and the surface's current visibility. This holds
  with no assumption about how the stored configuration was produced, so a
  row written by an older version, restored from a backup, or edited by hand
  cannot widen access (`anonymous_only_public`,
  `inadmissible_needs_principal`).

## Design

* **Narrowing visibility fails closed, two ways.** `setVisibility` is
  refused while an enabled route would be too broad for the new visibility;
  the operator sees which routes block it. `lockDown` is always admitted: in
  one transaction it sets the visibility and disables every route the new
  visibility does not admit. Neither leaves a state in which a narrower
  surface still has a broader enabled route, and neither silently keeps
  serving (`narrowing_refused`, `Inv.step`). `lockDown` is the exit when a
  surface must be made private immediately (`canReach_visibility`).
* **What backs each guard.** Every transition here is one database
  transaction on one surface. `addRoute`, `enable`, and `setAccess` read the
  surface's visibility; `setVisibility` and `lockDown` read the surface's
  routes. Each of the five must compare-and-swap the surface row's resource
  version and increment it, so a route change and a visibility change on the
  same surface cannot both commit from the same snapshot. A check of "no
  enabled public route exists" that does not write the surface row is not
  enough under statement-snapshot isolation: `Stale.stale_enable_breaks`
  shows the interleaving that defeats it. The fresh-id guard of `addRoute`
  is backed by the route table's unique key.
* **Delivery mode pairs with posture** (`pairing`). Hub authentication
  cannot be claimed by a direct route, which never reaches the Hub. An
  external provider cannot protect a redirect, whose presigned URL is a
  bearer capability. A private-network redirect is allowed only when the
  presigned origin itself enforces the same boundary.
* **Shared caching is the narrowest class.** A response may be marked
  cacheable by shared caches only when the surface is public, the route is
  anonymous, and the request carried no credential or ingress assertion
  (`privacy`). Everything else is confidential.

## What an implementer must do

Run `check` inside the transaction that applies each event, with the surface
row version as the compare-and-swap guard. Call `authorize` for every
Hub-served request with the visibility read for that request, and derive the
response's cache class from `privacy`, never from the object alone.

## Theorems

* `check_iff`: the executable check accepts exactly the allowed events.
* `Inv.init`, `Inv.step`, `Inv.reach`: every enabled route is admitted by its
  surface's visibility and uses an allowed mode, in every reachable state.
* `no_anonymous_route_unless_public`: on a surface that is not public no
  enabled route is anonymous.
* `private_route_scoped`: every enabled route of a private surface is Hub
  authenticated or explicitly restricted.
* `narrowing_refused`: a visibility change is refused while an enabled route
  would be too broad.
* `lockDown_allowed`, `canReach_visibility`: any visibility can always be
  reached in one step.
* `canReach_removed`: every route can always be removed.
* `anonymous_only_public`: an anonymous request is served only on an
  anonymous route of a public surface.
* `private_needs_proof`: a private surface is served only to an authorized
  principal or through a scoped, attested route.
* `inadmissible_needs_principal`: a route its surface does not admit serves
  only an authorized principal.
* `authenticated_route_confidential`, `restricted_surface_confidential`,
  `credentialed_confidential`: a response on a non-anonymous route, a
  non-public surface, or a credentialed request is never shared-cacheable.
* `route_gate_alone_leaks`: checking only the route's posture would serve a
  private surface anonymously.
* `stale_enable_breaks` (in `Stale`): enabling a route against a visibility read
  earlier, without the shared version guard, reaches a private surface with
  an enabled anonymous route.

Supporting lemmas:

* `allWith_iff`: what `allWith` means: every route with the id satisfies the
  condition.
* `allEnabled_iff`: what `allEnabled` means: every enabled route satisfies
  the condition.
-/

namespace Hub.Delivery.Access

/-! ## Vocabulary -/

/-- Who may read a surface. -/
inductive Visibility where
  /-- Anyone, without credentials. -/
  | publicSurface
  /-- Authenticated members of the owning organization. -/
  | internalSurface
  /-- Only principals explicitly granted read. -/
  | privateSurface
  deriving DecidableEq, Repr

/-- A route's access posture. -/
inductive Posture where
  /-- Anonymous reads are permitted. -/
  | anonymous
  /-- The Hub authenticates the client. -/
  | hubAuth
  /-- A declared external provider authenticates the client. `restricted` says
  the provider's audience is restricted to this surface's readers. -/
  | externalProvider (restricted : Bool)
  /-- A declared private network restricts who can connect. `restricted` says the
  network's audience is restricted to this surface's readers. -/
  | privateNetwork (restricted : Bool)
  deriving DecidableEq, Repr

/-- How a route delivers. -/
inductive Mode where
  /-- The Hub terminates the request and streams from the origin. -/
  | proxy
  /-- The Hub authorizes and returns a short-lived presigned origin URL. -/
  | redirect
  /-- The client reaches a CDN, gateway, or origin without the Hub. -/
  | direct
  deriving DecidableEq, Repr

/-- Whether a surface of this visibility may have an enabled route of this
posture. -/
def admits : Visibility → Posture → Bool
  | .publicSurface, _ => true
  | .internalSurface, .anonymous => false
  | .internalSurface, _ => true
  | .privateSurface, .anonymous => false
  | .privateSurface, .hubAuth => true
  | .privateSurface, .externalProvider restricted => restricted
  | .privateSurface, .privateNetwork restricted => restricted

/-- Whether a posture may be combined with a delivery mode.
`originEnforcesBoundary` says a presigned origin independently enforces the
route's network boundary. -/
def pairing (posture : Posture) (mode : Mode) (originEnforcesBoundary : Bool) : Bool :=
  match posture, mode with
  | .anonymous, _ => true
  | .hubAuth, .direct => false
  | .hubAuth, _ => true
  | .externalProvider _, .redirect => false
  | .externalProvider _, _ => true
  | .privateNetwork _, .redirect => originEnforcesBoundary
  | .privateNetwork _, _ => true

/-! ## Configuration protocol -/

/-- One route of the surface. -/
structure Route where
  /-- The route's identity. -/
  id : Nat
  /-- The route's access posture. -/
  posture : Posture
  /-- The route's delivery mode. -/
  mode : Mode
  /-- Whether a presigned origin enforces the route's network boundary. -/
  originEnforcesBoundary : Bool
  /-- Whether the route serves requests. -/
  enabled : Bool
  deriving DecidableEq, Repr

/-- One surface and its routes. -/
structure State where
  /-- The surface's visibility. -/
  visibility : Visibility
  /-- The surface's routes. -/
  routes : List Route
  deriving DecidableEq, Repr

/-- One configuration transaction on the surface. -/
inductive Event where
  /-- Create a route, enabled or not. -/
  | addRoute (route : Route)
  /-- Enable a route. -/
  | enable (id : Nat)
  /-- Disable a route. -/
  | disable (id : Nat)
  /-- Change a route's access posture. -/
  | setAccess (id : Nat) (posture : Posture)
  /-- Change the surface's visibility, leaving routes as they are. -/
  | setVisibility (visibility : Visibility)
  /-- Change the surface's visibility and disable every route the new
  visibility does not admit. -/
  | lockDown (visibility : Visibility)
  /-- Delete a route. -/
  | removeRoute (id : Nat)
  deriving DecidableEq, Repr

/-- Why an event is refused. -/
inductive Refusal where
  /-- A route with this id already exists. -/
  | duplicateRoute
  /-- No route has this id. -/
  | unknownRoute
  /-- The posture cannot be combined with the delivery mode. -/
  | pairingNotAllowed
  /-- An enabled route would have an audience broader than the surface's
  visibility. -/
  | audienceTooBroad
  deriving DecidableEq, Repr

/-- Whether a route with this id exists. -/
def known (s : State) (id : Nat) : Bool :=
  s.routes.any (·.id == id)

/-- Whether every route with this id satisfies a condition. -/
def allWith (s : State) (id : Nat) (condition : Route → Bool) : Bool :=
  s.routes.all (fun route => route.id != id || condition route)

/-- Whether every enabled route satisfies a condition. -/
def allEnabled (routes : List Route) (condition : Route → Bool) : Bool :=
  routes.all (fun route => !route.enabled || condition route)

/-- The guard of each event. Conditions over routes are stated with
`allWith` and `allEnabled`; `allWith_iff` and `allEnabled_iff` give their
meaning. -/
def Allowed (s : State) : Event → Prop
  | .addRoute route =>
    known s route.id = false ∧
      pairing route.posture route.mode route.originEnforcesBoundary = true ∧
      (!route.enabled || admits s.visibility route.posture) = true
  | .enable id =>
    known s id = true ∧ allWith s id (fun route => admits s.visibility route.posture) = true
  | .disable id => known s id = true
  | .setAccess id posture =>
    known s id = true ∧
      allWith s id (fun route => pairing posture route.mode route.originEnforcesBoundary) = true ∧
      allWith s id (fun route => !route.enabled || admits s.visibility posture) = true
  | .setVisibility visibility =>
    allEnabled s.routes (fun route => admits visibility route.posture) = true
  | .lockDown _ => True
  | .removeRoute id => known s id = true

/-- Applies a change to every route with an id. -/
def modify (id : Nat) (change : Route → Route) (routes : List Route) : List Route :=
  routes.map (fun route => if route.id = id then change route else route)

/-- The state after an event. -/
def apply (s : State) : Event → State
  | .addRoute route => { s with routes := s.routes ++ [route] }
  | .enable id =>
    { s with routes := modify id (fun route => { route with enabled := true }) s.routes }
  | .disable id =>
    { s with routes := modify id (fun route => { route with enabled := false }) s.routes }
  | .setAccess id posture =>
    { s with routes := modify id (fun route => { route with posture := posture }) s.routes }
  | .setVisibility visibility => { s with visibility := visibility }
  | .lockDown visibility =>
    { visibility := visibility
      routes := s.routes.map (fun route =>
        if admits visibility route.posture then route else { route with enabled := false }) }
  | .removeRoute id => { s with routes := s.routes.filter (fun route => route.id != id) }

/-- One admitted transaction. -/
def Step (s t : State) : Prop :=
  ∃ event, Allowed s event ∧ t = apply s event

/-- The executable guard. -/
def check (s : State) : Event → Except Refusal Unit
  | .addRoute route =>
    if known s route.id then .error .duplicateRoute
    else if !pairing route.posture route.mode route.originEnforcesBoundary then
      .error .pairingNotAllowed
    else if !(!route.enabled || admits s.visibility route.posture) then .error .audienceTooBroad
    else .ok ()
  | .enable id =>
    if !known s id then .error .unknownRoute
    else if !allWith s id (fun route => admits s.visibility route.posture) then
      .error .audienceTooBroad
    else .ok ()
  | .disable id => if known s id then .ok () else .error .unknownRoute
  | .setAccess id posture =>
    if !known s id then .error .unknownRoute
    else if !allWith s id (fun route => pairing posture route.mode route.originEnforcesBoundary)
    then .error .pairingNotAllowed
    else if !allWith s id (fun route => !route.enabled || admits s.visibility posture) then
      .error .audienceTooBroad
    else .ok ()
  | .setVisibility visibility =>
    if allEnabled s.routes (fun route => admits visibility route.posture) then .ok ()
    else .error .audienceTooBroad
  | .lockDown _ => .ok ()
  | .removeRoute id => if known s id then .ok () else .error .unknownRoute

/-- Applies events in order, stopping at the first refusal with its index. -/
def replay (s : State) (events : List Event) : Except (Nat × Refusal) State :=
  go s 0 events
where
  /-- The replay loop, counting steps. -/
  go (s : State) (index : Nat) : List Event → Except (Nat × Refusal) State
    | [] => .ok s
    | event :: rest =>
      match check s event with
      | .error reason => .error (index, reason)
      | .ok () => go (apply s event) (index + 1) rest

/-- What `allWith` means: every route with the id satisfies the condition. -/
theorem allWith_iff (s : State) (id : Nat) (condition : Route → Bool) :
    allWith s id condition = true ↔ ∀ route ∈ s.routes, route.id = id → condition route = true := by
  simp only [allWith, List.all_eq_true, Bool.or_eq_true, bne_iff_ne, ne_eq]
  constructor
  · intro holds route member same
    rcases holds route member with differs | holds
    · exact absurd same differs
    · exact holds
  · intro holds route member
    by_cases same : route.id = id
    · exact .inr (holds route member same)
    · exact .inl same

/-- What `allEnabled` means: every enabled route satisfies the condition. -/
theorem allEnabled_iff (routes : List Route) (condition : Route → Bool) :
    allEnabled routes condition = true ↔
      ∀ route ∈ routes, route.enabled = true → condition route = true := by
  simp only [allEnabled, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true']
  constructor
  · intro holds route member on
    rcases holds route member with off | holds
    · rw [on] at off; simp at off
    · exact holds
  · intro holds route member
    by_cases on : route.enabled = true
    · exact .inr (holds route member on)
    · exact .inl (by simpa using on)

/-- The executable guard accepts exactly the allowed events. -/
theorem check_iff (s : State) (event : Event) : check s event = .ok () ↔ Allowed s event := by
  cases event with
  | addRoute route =>
    simp only [check, Allowed]
    cases known s route.id <;>
      cases pairing route.posture route.mode route.originEnforcesBoundary <;>
      cases (!route.enabled || admits s.visibility route.posture) <;> simp
  | enable id =>
    simp only [check, Allowed]
    cases known s id <;>
      cases allWith s id (fun route => admits s.visibility route.posture) <;> simp
  | disable id =>
    simp only [check, Allowed]
    cases known s id <;> simp
  | setAccess id posture =>
    simp only [check, Allowed]
    cases known s id <;>
      cases allWith s id (fun route => pairing posture route.mode route.originEnforcesBoundary) <;>
      cases allWith s id (fun route => !route.enabled || admits s.visibility posture) <;> simp
  | setVisibility visibility =>
    simp only [check, Allowed]
    cases allEnabled s.routes (fun route => admits visibility route.posture) <;> simp
  | lockDown _ => simp [check, Allowed]
  | removeRoute id =>
    simp only [check, Allowed]
    cases known s id <;> simp

/-! ## Invariant -/

/-- What holds of every reachable configuration. -/
structure Inv (s : State) : Prop where
  /-- Every enabled route's posture is admitted by the surface's visibility. -/
  admitted : ∀ route ∈ s.routes, route.enabled = true → admits s.visibility route.posture = true
  /-- Every route's posture is allowed with its delivery mode. -/
  paired : ∀ route ∈ s.routes,
    pairing route.posture route.mode route.originEnforcesBoundary = true

/-- A surface with no routes satisfies the invariant at any visibility. -/
theorem Inv.init (visibility : Visibility) : Inv ⟨visibility, []⟩ :=
  ⟨by simp, by simp⟩

/-- Every admitted transaction preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨event, allowed, rfl⟩ := step
  cases event with
  | addRoute route =>
    obtain ⟨_, paired, within⟩ := allowed
    constructor
    · intro found member on
      rcases List.mem_append.mp member with old | new
      · exact inv.admitted found old on
      · rw [List.mem_singleton.mp new] at on ⊢
        have fits : admits s.visibility route.posture = true := by simpa [on] using within
        exact fits
    · intro found member
      rcases List.mem_append.mp member with old | new
      · exact inv.paired found old
      · rw [List.mem_singleton.mp new]; exact paired
  | enable id =>
    obtain ⟨_, guarded⟩ := allowed
    have within := (allWith_iff s id _).mp guarded
    constructor
    · intro found member on
      obtain ⟨source, inside, built⟩ := List.mem_map.mp member
      by_cases same : source.id = id
      · simp only [same, ↓reduceIte] at built
        rw [← built]
        exact within source inside same
      · simp only [same, ↓reduceIte] at built
        rw [← built] at on ⊢
        exact inv.admitted source inside on
    · intro found member
      obtain ⟨source, inside, built⟩ := List.mem_map.mp member
      by_cases same : source.id = id
      · simp only [same, ↓reduceIte] at built
        rw [← built]; exact inv.paired source inside
      · simp only [same, ↓reduceIte] at built
        rw [← built]; exact inv.paired source inside
  | disable id =>
    constructor
    · intro found member on
      obtain ⟨source, inside, built⟩ := List.mem_map.mp member
      by_cases same : source.id = id
      · simp only [same, ↓reduceIte] at built
        rw [← built] at on
        simp at on
      · simp only [same, ↓reduceIte] at built
        rw [← built] at on ⊢
        exact inv.admitted source inside on
    · intro found member
      obtain ⟨source, inside, built⟩ := List.mem_map.mp member
      by_cases same : source.id = id
      · simp only [same, ↓reduceIte] at built
        rw [← built]; exact inv.paired source inside
      · simp only [same, ↓reduceIte] at built
        rw [← built]; exact inv.paired source inside
  | setAccess id posture =>
    obtain ⟨_, pairedGuard, withinGuard⟩ := allowed
    have paired := (allWith_iff s id _).mp pairedGuard
    have within := (allWith_iff s id _).mp withinGuard
    constructor
    · intro found member on
      obtain ⟨source, inside, built⟩ := List.mem_map.mp member
      by_cases same : source.id = id
      · simp only [same, ↓reduceIte] at built
        rw [← built] at on ⊢
        have isOn : source.enabled = true := on
        have fits : admits s.visibility posture = true := by
          simpa [isOn] using within source inside same
        exact fits
      · simp only [same, ↓reduceIte] at built
        rw [← built] at on ⊢
        exact inv.admitted source inside on
    · intro found member
      obtain ⟨source, inside, built⟩ := List.mem_map.mp member
      by_cases same : source.id = id
      · simp only [same, ↓reduceIte] at built
        rw [← built]; exact paired source inside same
      · simp only [same, ↓reduceIte] at built
        rw [← built]; exact inv.paired source inside
  | setVisibility visibility =>
    exact ⟨(allEnabled_iff s.routes _).mp allowed, inv.paired⟩
  | lockDown visibility =>
    constructor
    · intro found member on
      obtain ⟨source, inside, built⟩ := List.mem_map.mp member
      by_cases fits : admits visibility source.posture = true
      · simp only [fits, ↓reduceIte] at built
        rw [← built]; exact fits
      · simp only [fits] at built
        rw [← built] at on
        simp at on
    · intro found member
      obtain ⟨source, inside, built⟩ := List.mem_map.mp member
      by_cases fits : admits visibility source.posture = true
      · simp only [fits, ↓reduceIte] at built
        rw [← built]; exact inv.paired source inside
      · simp only [fits] at built
        rw [← built]; exact inv.paired source inside
  | removeRoute id =>
    constructor
    · intro found member on
      exact inv.admitted found (List.mem_filter.mp member).1 on
    · intro found member
      exact inv.paired found (List.mem_filter.mp member).1

/-- The invariant holds in every state reachable from a surface without
routes. -/
theorem Inv.reach {visibility : Visibility} {s : State}
    (reach : Star Step ⟨visibility, []⟩ s) : Inv s :=
  Star.invariant (fun _ _ inv step => inv.step step) reach (Inv.init visibility)

/-- On a surface that is not public no enabled route is anonymous. -/
theorem no_anonymous_route_unless_public {s : State} (inv : Inv s)
    (restricted : s.visibility ≠ .publicSurface) :
    ∀ route ∈ s.routes, route.enabled = true → route.posture ≠ .anonymous := by
  intro route member on anonymous
  have fits := inv.admitted route member on
  rw [anonymous] at fits
  cases shape : s.visibility <;> rw [shape] at fits <;> simp_all [admits]

/-- Every enabled route of a private surface is Hub authenticated or
explicitly scoped to the surface's readers. -/
theorem private_route_scoped {s : State} (inv : Inv s)
    (isPrivate : s.visibility = .privateSurface) :
    ∀ route ∈ s.routes, route.enabled = true →
      route.posture = .hubAuth ∨ route.posture = .externalProvider true ∨
        route.posture = .privateNetwork true := by
  intro route member on
  have fits := inv.admitted route member on
  rw [isPrivate] at fits
  cases shape : route.posture <;> rw [shape] at fits <;> simp_all [admits]

/-- A visibility change is refused while an enabled route would be too
broad for the new visibility. -/
theorem narrowing_refused {s : State} {route : Route} {visibility : Visibility}
    (member : route ∈ s.routes) (on : route.enabled = true)
    (broad : admits visibility route.posture = false) :
    ¬ Allowed s (.setVisibility visibility) := by
  intro allowed
  rw [(allEnabled_iff s.routes _).mp allowed route member on] at broad
  simp at broad

/-- `lockDown` is never refused. -/
theorem lockDown_allowed (s : State) (visibility : Visibility) : Allowed s (.lockDown visibility) :=
  trivial

/-- From any state any visibility can be reached: a surface can always be
made private. -/
theorem canReach_visibility (s : State) (visibility : Visibility) :
    CanReach Step (fun t => t.visibility = visibility) s :=
  CanReach.after ⟨.lockDown visibility, trivial, rfl⟩ (CanReach.now rfl)

/-- From any state any route can be removed. -/
theorem canReach_removed (s : State) (id : Nat) :
    CanReach Step (fun t => ∀ route ∈ t.routes, route.id ≠ id) s := by
  by_cases isKnown : known s id = true
  · refine CanReach.after ⟨.removeRoute id, isKnown, rfl⟩ (CanReach.now ?_)
    intro route member
    have kept := (List.mem_filter.mp member).2
    simpa using kept
  · refine CanReach.now ?_
    intro route member same
    apply isKnown
    simp only [known, List.any_eq_true, beq_iff_eq]
    exact ⟨route, member, same⟩

/-! ## Request-time authorization -/

/-- What a request proves about its sender. -/
structure Caller where
  /-- The Hub principal, if the request authenticated one, and whether that
  principal is authorized to read the surface. -/
  principal : Option Bool
  /-- Whether a verified trusted-ingress assertion for this route accompanies
  the request. Client-supplied headers never set this. -/
  attested : Bool
  deriving DecidableEq, Repr

/-- The outcome of authorizing one request. -/
inductive Verdict where
  /-- Continue to placement selection. -/
  | serve
  /-- No acceptable credential: status 401. -/
  | unauthenticated
  /-- An authenticated principal without read access: status 403. -/
  | forbidden
  deriving DecidableEq, Repr

/-- Whether the request satisfies the route's posture. -/
def routeGate (posture : Posture) (caller : Caller) : Bool :=
  match posture with
  | .anonymous => true
  | .hubAuth => caller.principal.isSome
  | .externalProvider _ => caller.attested || caller.principal.isSome
  | .privateNetwork _ => caller.attested || caller.principal.isSome

/-- Whether an ingress assertion on this route proves membership of the
surface's audience. -/
def attestationCovers (visibility : Visibility) : Posture → Bool
  | .externalProvider restricted => admits visibility (.externalProvider restricted)
  | .privateNetwork restricted => admits visibility (.privateNetwork restricted)
  | _ => false

/-- Whether the request may read a surface of this visibility. -/
def surfaceGate (visibility : Visibility) (posture : Posture) (caller : Caller) : Bool :=
  visibility == .publicSurface || caller.principal == some true
    || (caller.attested && attestationCovers visibility posture)

/-- Authorizes one Hub-served request against the route's posture and the
surface's current visibility. -/
def authorize (visibility : Visibility) (posture : Posture) (caller : Caller) : Verdict :=
  if !routeGate posture caller then .unauthenticated
  else if surfaceGate visibility posture caller then .serve
  else if caller.principal.isSome then .forbidden
  else .unauthenticated

/-- Whether a response may be stored by shared caches. -/
inductive Privacy where
  /-- Anonymous public data. -/
  | shared
  /-- The response depends on who asked. -/
  | confidential
  deriving DecidableEq, Repr

/-- The cache class of a response: shared only for an uncredentialed request
on an anonymous route of a public surface. -/
def privacy (visibility : Visibility) (posture : Posture) (caller : Caller) : Privacy :=
  if visibility == .publicSurface && posture == .anonymous && caller.principal.isNone
      && !caller.attested then .shared
  else .confidential

/-- An anonymous request is served only on an anonymous route of a public
surface, whatever configuration is stored. -/
theorem anonymous_only_public {visibility : Visibility} {posture : Posture}
    (served : authorize visibility posture ⟨none, false⟩ = .serve) :
    visibility = .publicSurface ∧ posture = .anonymous := by
  cases visibility <;> cases posture <;>
    simp [authorize, routeGate, surfaceGate, attestationCovers] at served ⊢

/-- A private surface is served only to an authorized principal or through
an attested route scoped to the surface's readers. -/
theorem private_needs_proof {posture : Posture} {caller : Caller}
    (served : authorize .privateSurface posture caller = .serve) :
    caller.principal = some true ∨
      (caller.attested = true ∧
        (posture = .externalProvider true ∨ posture = .privateNetwork true)) := by
  obtain ⟨principal, attested⟩ := caller
  rcases principal with _ | (_ | _) <;> cases attested <;>
    rcases posture with _ | _ | (_ | _) | (_ | _) <;>
    simp_all [authorize, routeGate, surfaceGate, attestationCovers, admits]

/-- A route its surface does not admit serves only an authorized principal:
a stored configuration that violates the admission rule cannot widen
access. -/
theorem inadmissible_needs_principal {visibility : Visibility} {posture : Posture}
    {caller : Caller} (inadmissible : admits visibility posture = false)
    (served : authorize visibility posture caller = .serve) : caller.principal = some true := by
  obtain ⟨principal, attested⟩ := caller
  cases visibility <;> cases posture <;> cases attested <;> cases principal <;>
    simp_all [authorize, routeGate, surfaceGate, attestationCovers, admits]

/-- A response on a route that is not anonymous is never shared-cacheable. -/
theorem authenticated_route_confidential (visibility : Visibility) {posture : Posture}
    (caller : Caller) (restricted : posture ≠ .anonymous) :
    privacy visibility posture caller = .confidential := by
  cases posture <;> simp_all [privacy]

/-- A response from a surface that is not public is never shared-cacheable. -/
theorem restricted_surface_confidential {visibility : Visibility} (posture : Posture)
    (caller : Caller) (restricted : visibility ≠ .publicSurface) :
    privacy visibility posture caller = .confidential := by
  cases visibility <;> simp_all [privacy]

/-- A response to a request that carried a credential or an ingress
assertion is never shared-cacheable. -/
theorem credentialed_confidential (visibility : Visibility) (posture : Posture) {caller : Caller}
    (credentialed : caller.principal.isSome = true ∨ caller.attested = true) :
    privacy visibility posture caller = .confidential := by
  obtain ⟨principal, attested⟩ := caller
  cases principal <;> cases attested <;> simp_all [privacy]

/-- Why the surface is checked as well as the route: the route's posture
alone admits an anonymous request on an anonymous route, whatever the
surface's visibility. -/
theorem route_gate_alone_leaks :
    routeGate .anonymous ⟨none, false⟩ = true ∧
      authorize .privateSurface .anonymous ⟨none, false⟩ = .unauthenticated := by
  decide

/-! ## Why the visibility read must be guarded -/

namespace Stale

/-- The weaker protocol: a route is enabled in two steps, a read of the
surface's visibility and a later write that trusts it. -/
structure State where
  /-- The surface and its routes. -/
  core : Access.State
  /-- Enable requests in flight: the route and the visibility each read. -/
  reads : List (Nat × Visibility)
  deriving DecidableEq, Repr

/-- One step of the weaker protocol. -/
inductive Event where
  /-- An enable request reads the surface's visibility. -/
  | read (id : Nat)
  /-- The request enables the route if the visibility it read admits it,
  without checking that the surface row is unchanged. -/
  | commit (id : Nat) (seen : Visibility)
  /-- Another transaction changes the visibility under the ordinary guard. -/
  | setVisibility (visibility : Visibility)
  deriving DecidableEq, Repr

/-- The guard of each weak step. -/
def allowed (s : State) : Event → Bool
  | .read id => known s.core id
  | .commit id seen =>
    s.reads.contains (id, seen) && allWith s.core id (fun route => admits seen route.posture)
  | .setVisibility visibility =>
    allEnabled s.core.routes (fun route => admits visibility route.posture)

/-- The state after a weak step. -/
def apply (s : State) : Event → State
  | .read id => { s with reads := (id, s.core.visibility) :: s.reads }
  | .commit id _ => { s with core := Access.apply s.core (.enable id) }
  | .setVisibility visibility => { s with core := Access.apply s.core (.setVisibility visibility) }

/-- One weak step. -/
def Step (s t : State) : Prop :=
  ∃ event, allowed s event = true ∧ t = apply s event

/-- A public surface with one disabled anonymous route. -/
def start : State :=
  ⟨⟨.publicSurface, [⟨1, .anonymous, .proxy, false, false⟩]⟩, []⟩

/-- Without the shared version guard, an enable that read "public" commits
after the surface became private: the private surface has an enabled
anonymous route. -/
theorem stale_enable_breaks :
    ∃ t, Star Step start t ∧ t.core.visibility = .privateSurface ∧
      ∃ route ∈ t.core.routes, route.enabled = true ∧ route.posture = .anonymous := by
  refine ⟨apply (apply (apply start (.read 1)) (.setVisibility .privateSurface))
    (.commit 1 .publicSurface), ?_, by decide, by decide⟩
  exact Star.tail (Star.tail (Star.single ⟨.read 1, by decide, rfl⟩)
    ⟨.setVisibility .privateSurface, by decide, rfl⟩) ⟨.commit 1 .publicSurface, by decide, rfl⟩

end Stale

end Hub.Delivery.Access
