import Hub.Base

/-!
# The shared edge cache

The Worker may answer some public requests from a shared cache without
calling the native origin. A shared cache is a place where one visitor's
response can be handed to another, so the rule for what enters it and what
leaves it is a security boundary. This module specifies that rule and
proves the headline: **an authenticated or private response never enters
the shared cache; a privacy change takes effect at the edge the moment it
commits; and an origin outage never exposes anything the origin had not
already made public and marked for origin-independent delivery.**

## Classification

Whether a response may be stored is a pure function of the request and the
response (`bypass`, `storable`). It is stored only if none of these holds:

* the method is not `GET` or `HEAD`;
* the route is not a public page or public object route (control APIs,
  identity ceremonies, administrative routes, and private object delivery
  never use the shared cache);
* the request carries an `Authorization` header;
* the request carries a session cookie;
* the response sets a cookie;
* the response is not explicitly marked public by the origin (`private`,
  `no-store`, and an unmarked response all bypass). The edge never turns an
  uncacheable origin response into a public one.

The same request-side test guards lookups (`lookup`): a request that would
bypass the cache on the way in never reads from it.

## The key and the generation

An entry is found by the full resource (public authority, path, query, and
content encoding) and a **generation**:

* The origin keeps a publication generation. Every change to what is
  publicly visible (a visibility or authorization change, a publication, a
  route change) is committed under a new generation.
* The origin stamps every cacheable response with the generation it was
  rendered under, and the edge stores the entry under that stamp.
* Each edge holds a view of the generation and looks entries up under it.
* A change is made in two steps. The origin first **announces** the next
  generation; edges **adopt** it. Only when every edge has adopted it does
  the change **commit** (`Event.change`). An edge that has adopted the new
  generation finds no entry under it until the origin renders one, so in
  the interval it asks the origin.

The origin learns that every edge has adopted from acknowledgements, or by
ceasing to hand out the old generation and waiting out the bounded lifetime
of the edges' signed projections plus the skew bound. Either way the commit
guard is the fact itself, and the second way is where a clock assumption
enters; it is listed below.

Responses whose identity and access class are both immutable
(content-addressed public objects) are stored without a generation
dependence: the origin never changes or restricts such a resource
(`Event.change` refuses), so their entries stay correct.

## Freshness and outages

An entry marked `public, max-age=n` is served for at most `min n cap`
seconds after it was stored, by the edge's clock (`fresh`). Freshness bounds
the staleness of anything the generation does not carry. While the origin
is unreachable the edge serves an entry only if, in addition, the origin
marked it for origin-independent delivery (`servable`). It never serves an
expired entry, and it never authorizes anything new.

A cache is an optimization: `purge` empties it at any time and nothing
else changes. Targeted purges sent on a publication commit or a route
change, and what happens when one is lost or late, are in
`Hub.Runtime.EdgePurge`.

## What backs each guard

`change` is one origin transaction: a compare-and-swap of the generation
row from the effective to the announced value, with the record that every
edge acknowledged the announced generation locked in the same transaction.
The edge's steps touch only the cache and the edge's own view.

## Assumptions

* **Honest stamping.** The origin marks a response public only if it is the
  anonymous public representation of the resource under the generation it
  stamps (`Rendered`).
* **Edges adopt before commit.** Discharged by acknowledgement, or by
  projection expiry under a bounded skew.
* **Immutable means immutable.** The origin never changes a resource it has
  served as immutable.

## Theorems

* `Timing.standard_valid`: the deployed cap is positive.
* `storable_iff`: a response is storable exactly when the request is an
  anonymous safe read of a public route and the response is marked public
  and sets no cookie.
* `not_storable`: failing any of those conditions makes a response not
  storable.
* `authorization_bypasses`, `session_bypasses`, `write_bypasses`,
  `private_route_bypasses`, `set_cookie_bypasses`, `unmarked_bypasses`:
  each condition alone forces a bypass.
* `check_iff`, `run_reaches`: the executable check accepts exactly the
  allowed steps; a replay takes only steps of the protocol.
* `Inv.step`, `Inv.reach`: the invariant holds in every reachable state.
* `never_stores_private`: every entry came from an anonymous request and a
  response marked public that set no cookie.
* `bypass_never_hits`: a request that bypasses the cache is never answered
  from it.
* `lookup_some`: a hit is an entry of the cache that answers the request
  and is servable.
* `hit_is_current`: a cache hit serves exactly what the origin currently
  publishes for that authority, path, query, and encoding.
* `restricted_never_served`: once a change that makes a resource private
  has committed, no edge serves it from the cache.
* `hit_is_fresh`: a hit is immutable or younger than the freshness cap.
* `outage_serves_only_independent`: while the origin is down, only entries
  marked for origin-independent delivery are served.
* `purge_harmless`: emptying the cache changes nothing else.
-/

namespace Hub.Runtime.EdgeCache

/-! ## Requests and responses -/

/-- The freshness cap. -/
structure Timing where
  /-- The longest an entry with a `max-age` is served, in seconds. -/
  cap : Nat
  deriving DecidableEq, Repr

/-- The cap is positive. -/
structure Timing.Valid (tm : Timing) : Prop where
  /-- Entries are served for some time. -/
  cap_pos : 0 < tm.cap

/-- The deployed cap: 60 seconds. -/
def Timing.standard : Timing := ⟨60⟩

/-- The deployed cap is positive. -/
theorem Timing.standard_valid : Timing.standard.Valid :=
  ⟨by decide⟩

/-- A request method, as far as caching goes. -/
inductive Method where
  /-- `GET`. -/
  | get
  /-- `HEAD`. -/
  | head
  /-- Anything else. -/
  | write
  deriving DecidableEq, Repr

/-- The class of the route a request matched. -/
inductive Route where
  /-- An anonymous public page. -/
  | publicPage
  /-- Public object delivery. -/
  | publicObject
  /-- Private object delivery under a delivery grant. -/
  | privateObject
  /-- A control API. -/
  | control
  /-- An identity ceremony: sign-in, device approval, token exchange. -/
  | ceremony
  /-- An administrative route. -/
  | admin
  deriving DecidableEq, Repr

/-- Whether a route class may use the shared cache at all. -/
def Route.shared : Route → Bool
  | .publicPage | .publicObject => true
  | _ => false

variable {ι ε : Type}

/-- What an entry is keyed by, besides the generation. -/
structure Resource (ι : Type) where
  /-- The public authority. -/
  authority : ι
  /-- The full path. -/
  path : ι
  /-- The query. -/
  query : ι
  /-- The content encoding and the other negotiated variants. -/
  encoding : ι
  deriving DecidableEq, Repr

/-- A request at the edge. -/
structure Request (ι : Type) where
  /-- The resource asked for. -/
  resource : Resource ι
  /-- The method. -/
  method : Method
  /-- The class of the matched route. -/
  route : Route
  /-- Whether an `Authorization` header is present. -/
  authorization : Bool
  /-- Whether a session cookie is present. -/
  sessionCookie : Bool
  deriving DecidableEq, Repr

/-- The origin's cache directive. -/
inductive Directive where
  /-- `public, max-age=n`. -/
  | publicFor (maxAge : Nat)
  /-- `public, immutable`: identity and access class never change. -/
  | publicImmutable
  /-- `private`. -/
  | private_
  /-- `no-store`. -/
  | noStore
  /-- No directive. -/
  | unmarked
  deriving DecidableEq, Repr

/-- Whether a directive explicitly allows shared caching. -/
def Directive.shared : Directive → Bool
  | .publicFor maxAge => decide (0 < maxAge)
  | .publicImmutable => true
  | _ => false

/-- Whether a directive is `public, immutable`. -/
def Directive.immutable : Directive → Bool
  | .publicImmutable => true
  | _ => false

/-- An origin response. -/
structure Response (ι : Type) where
  /-- The identity of the body. -/
  content : ι
  /-- The publication generation the origin rendered it under. -/
  generation : Nat
  /-- The cache directive. -/
  directive : Directive
  /-- Whether the response sets a cookie. -/
  setCookie : Bool
  /-- Whether the origin allows it to be served while the origin is
  unreachable. -/
  originIndependent : Bool
  deriving DecidableEq, Repr

/-- Why a request or response bypasses the shared cache. -/
inductive Bypass where
  /-- The method is not `GET` or `HEAD`. -/
  | writeMethod
  /-- The route is not a shared public route. -/
  | privateRoute
  /-- The request carries `Authorization`. -/
  | authorization
  /-- The request carries a session cookie. -/
  | sessionCookie
  /-- The response sets a cookie. -/
  | setCookie
  /-- The response is not marked public. -/
  | notPublic
  deriving DecidableEq, Repr

/-- Why a request bypasses the cache, judged from the request alone. -/
def requestBypass (r : Request ι) : Option Bypass :=
  if r.method = .write then some .writeMethod
  else if r.route.shared = false then some .privateRoute
  else if r.authorization then some .authorization
  else if r.sessionCookie then some .sessionCookie
  else none

/-- Why a response bypasses the cache, judged from the response alone. -/
def responseBypass (resp : Response ι) : Option Bypass :=
  if resp.setCookie then some .setCookie
  else if resp.directive.shared = false then some .notPublic
  else none

/-- The classification: the first reason to bypass, or `none` to store. -/
def bypass (r : Request ι) (resp : Response ι) : Option Bypass :=
  match requestBypass r with
  | some why => some why
  | none => responseBypass resp

/-- Whether a response may be stored. -/
def storable (r : Request ι) (resp : Response ι) : Bool :=
  (bypass r resp).isNone

/-- A response is storable exactly when the request is an anonymous safe
read of a shared public route and the response is marked public and sets no
cookie. -/
theorem storable_iff (r : Request ι) (resp : Response ι) :
    storable r resp = true ↔
      r.method ≠ .write ∧ r.route.shared = true ∧ r.authorization = false ∧
        r.sessionCookie = false ∧ resp.setCookie = false ∧ resp.directive.shared = true := by
  unfold storable bypass requestBypass responseBypass
  by_cases m : r.method = .write <;> cases hr : r.route.shared <;> cases ha : r.authorization <;>
    cases hs : r.sessionCookie <;> cases hc : resp.setCookie <;>
    cases hd : resp.directive.shared <;> simp [m]

/-- A response is not storable when the conditions of `storable_iff` fail. -/
theorem not_storable {r : Request ι} {resp : Response ι}
    (fails : ¬ (r.method ≠ .write ∧ r.route.shared = true ∧ r.authorization = false ∧
      r.sessionCookie = false ∧ resp.setCookie = false ∧ resp.directive.shared = true)) :
    storable r resp = false := by
  cases decided : storable r resp with
  | false => rfl
  | true => exact absurd ((storable_iff r resp).mp decided) fails

/-- A request with `Authorization` bypasses the cache whatever the response
says. -/
theorem authorization_bypasses {r : Request ι} (present : r.authorization = true)
    (resp : Response ι) : storable r resp = false :=
  not_storable (fun h => by simp [present] at h)

/-- A request with a session cookie bypasses the cache. -/
theorem session_bypasses {r : Request ι} (present : r.sessionCookie = true)
    (resp : Response ι) : storable r resp = false :=
  not_storable (fun h => by simp [present] at h)

/-- A write method bypasses the cache. -/
theorem write_bypasses {r : Request ι} (writes : r.method = .write) (resp : Response ι) :
    storable r resp = false :=
  not_storable (fun h => h.1 writes)

/-- A private, control, ceremony, or administrative route bypasses the
cache. -/
theorem private_route_bypasses {r : Request ι} (closed : r.route.shared = false)
    (resp : Response ι) : storable r resp = false :=
  not_storable (fun h => by simp [closed] at h)

/-- A response that sets a cookie bypasses the cache. -/
theorem set_cookie_bypasses (r : Request ι) {resp : Response ι} (sets : resp.setCookie = true) :
    storable r resp = false :=
  not_storable (fun h => by simp [sets] at h)

/-- A response marked `private` or `no-store`, or not marked at all,
bypasses the cache. -/
theorem unmarked_bypasses (r : Request ι) {resp : Response ι}
    (closed : resp.directive.shared = false) : storable r resp = false :=
  not_storable (fun h => by simp [closed] at h)

/-! ## The cache and the origin -/

/-- A cache entry: the response, the request that produced it, and when the
edge stored it. -/
structure Entry (ι : Type) where
  /-- The request that produced it. -/
  request : Request ι
  /-- The stored response. -/
  response : Response ι
  /-- The edge's clock when it was stored. -/
  stored : Nat
  deriving DecidableEq, Repr

/-- What the origin currently publishes for a resource: the body, and
whether its identity and access class are immutable. -/
structure Published (ι : Type) where
  /-- The identity of the public body. -/
  content : ι
  /-- Whether the origin serves it as immutable. -/
  immutable : Bool
  deriving DecidableEq, Repr

/-- The origin's public state, the edges' views, and the cache. -/
structure State (ι ε : Type) where
  /-- What the origin publishes anonymously for each resource; `none` is
  private or absent. -/
  site : Resource ι → Option (Published ι)
  /-- The generation the origin's current public state is committed under. -/
  effective : Nat
  /-- The newest generation the origin has announced to the edges. -/
  announced : Nat
  /-- The edges. -/
  edges : List ε
  /-- The generation each edge looks entries up under. -/
  view : ε → Nat
  /-- The shared cache. -/
  entries : List (Entry ι)
  /-- Whether the origin is reachable. -/
  originUp : Bool

/-- An origin that publishes nothing, with an empty cache. -/
def State.initial (edges : List ε) : State ι ε :=
  { site := fun _ => none, effective := 0, announced := 0, edges := edges, view := fun _ => 0,
    entries := [], originUp := true }

/-- One step. -/
inductive Event (ι ε : Type) where
  /-- The origin announces the next generation. -/
  | announce
  /-- An edge adopts the announced generation. -/
  | adopt (edge : ε)
  /-- The origin commits a change to what one resource publishes. -/
  | change (resource : Resource ι) (to : Option (Published ι))
  /-- An edge stores an origin response, at its clock reading. -/
  | fill (request : Request ι) (response : Response ι) (now : Nat)
  /-- The cache is emptied. -/
  | purge
  /-- The origin becomes unreachable. -/
  | originDown
  /-- The origin becomes reachable. -/
  | originUp

/-- The honest-stamping assumption: a response is the origin's public
representation of the resource under the generation it carries. A response
stamped with an older generation says nothing about the present, unless it
is immutable. -/
def Rendered [DecidableEq ι] (s : State ι ε) (r : Request ι) (resp : Response ι) : Prop :=
  resp.generation ≤ s.effective ∧
    (resp.directive.immutable = true ∨ resp.generation = s.effective →
      s.site r.resource = some ⟨resp.content, resp.directive.immutable⟩)

/-- Honest stamping is decidable for a given state. -/
instance [DecidableEq ι] (s : State ι ε) (r : Request ι) (resp : Response ι) :
    Decidable (Rendered s r resp) := by
  unfold Rendered; infer_instance

/-- When a step may happen. -/
def Allowed [DecidableEq ι] [DecidableEq ε] (s : State ι ε) : Event ι ε → Prop
  | .announce => s.announced = s.effective
  | .adopt e => e ∈ s.edges
  | .change r _ =>
    s.effective < s.announced ∧ (∀ e ∈ s.edges, s.view e = s.announced) ∧
      ∀ p, s.site r = some p → p.immutable = false
  | .fill r resp _ => s.originUp = true ∧ storable r resp = true ∧ Rendered s r resp
  | .purge => True
  | .originDown => True
  | .originUp => True

/-- Whether a step is allowed is decidable. -/
instance [DecidableEq ι] [DecidableEq ε] (s : State ι ε) (e : Event ι ε) :
    Decidable (Allowed s e) := by
  cases e with
  | change r to =>
    unfold Allowed
    cases s.site r <;> infer_instance
  | _ => unfold Allowed; infer_instance

/-- What a step does. -/
def apply [DecidableEq ι] [DecidableEq ε] (s : State ι ε) : Event ι ε → State ι ε
  | .announce => { s with announced := s.announced + 1 }
  | .adopt e => { s with view := fun f => if f = e then s.announced else s.view f }
  | .change r to =>
    { s with site := fun q => if q = r then to else s.site q, effective := s.announced }
  | .fill r resp now => { s with entries := ⟨r, resp, now⟩ :: s.entries }
  | .purge => { s with entries := [] }
  | .originDown => { s with originUp := false }
  | .originUp => { s with originUp := true }

/-- One step of the system. -/
def Step [DecidableEq ι] [DecidableEq ε] (s t : State ι ε) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-! ## Lookup -/

/-- Whether an entry is within its freshness. -/
def fresh (tm : Timing) (now : Nat) (x : Entry ι) : Bool :=
  match x.response.directive with
  | .publicFor maxAge => decide (now < x.stored + min maxAge tm.cap)
  | .publicImmutable => true
  | _ => false

/-- Whether an entry may be served now: it is fresh, and while the origin
is unreachable it is also marked for origin-independent delivery. -/
def servable (tm : Timing) (s : State ι ε) (now : Nat) (x : Entry ι) : Bool :=
  fresh tm now x && (s.originUp || x.response.originIndependent)

/-- Whether an entry answers a request at an edge: the same resource, and
either immutable or stored under the generation the edge looks up. -/
def answers [DecidableEq ι] (s : State ι ε) (e : ε) (r : Request ι) (x : Entry ι) : Bool :=
  decide (x.request.resource = r.resource) &&
    (x.response.directive.immutable || decide (x.response.generation = s.view e))

/-- The entry an edge serves for a request at its clock reading, if any. A
request that bypasses the cache is never answered from it. -/
def lookup [DecidableEq ι] (tm : Timing) (s : State ι ε) (e : ε) (r : Request ι) (now : Nat) :
    Option (Entry ι) :=
  if (requestBypass r).isNone then
    s.entries.find? fun x => answers s e r x && servable tm s now x
  else none

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- Announce: a generation is already announced and not committed. -/
  | changePending
  /-- Adopt: not an edge. -/
  | unknownEdge
  /-- Change: no generation has been announced for it. -/
  | notAnnounced
  /-- Change: an edge has not adopted the announced generation. -/
  | edgeBehind
  /-- Change: the resource is published as immutable. -/
  | immutableResource
  /-- Fill: the origin is unreachable. -/
  | originDown
  /-- Fill: the classification says bypass, for this reason. -/
  | bypass (why : Bypass)
  /-- Fill: the response is not the origin's public representation under
  the generation it carries. Outside what the model covers. -/
  | notRendered
  deriving DecidableEq, Repr

/-- The reason a refused step is refused. -/
def reason [DecidableEq ι] [DecidableEq ε] (s : State ι ε) : Event ι ε → Refusal
  | .announce => .changePending
  | .adopt _ => .unknownEdge
  | .change _ _ =>
    if s.announced ≤ s.effective then .notAnnounced
    else if s.edges.all (fun e => decide (s.view e = s.announced)) then .immutableResource
    else .edgeBehind
  | .fill r resp _ =>
    if s.originUp = false then .originDown
    else
      match bypass r resp with
      | some why => .bypass why
      | none => .notRendered
  | _ => .changePending

/-- Decides a step, naming a reason when it refuses. -/
def check [DecidableEq ι] [DecidableEq ε] (s : State ι ε) (e : Event ι ε) : Except Refusal Unit :=
  if Allowed s e then .ok () else .error (reason s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff [DecidableEq ι] [DecidableEq ε] {s : State ι ε} {e : Event ι ε} :
    check s e = .ok () ↔ Allowed s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps, recording for each whether it was accepted. A refused
step changes nothing and the replay continues. -/
def run [DecidableEq ι] [DecidableEq ε] (s : State ι ε) :
    List (Event ι ε) → List (Option Refusal) × State ι ε
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () => (none :: (run (apply s e) rest).1, (run (apply s e) rest).2)
    | .error why => (some why :: (run s rest).1, (run s rest).2)

/-- A replay takes only steps of the protocol. -/
theorem run_reaches [DecidableEq ι] [DecidableEq ε] :
    ∀ (events : List (Event ι ε)) (s : State ι ε), Star Step s (run s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [run]
    split
    · next accepted => exact Star.head ⟨e, check_iff.mp accepted, rfl⟩ (run_reaches rest _)
    · exact run_reaches rest s

/-! ## The invariant -/

section Invariant

variable [DecidableEq ι] [DecidableEq ε]

/-- What holds in every reachable state. -/
structure Inv (s : State ι ε) : Prop where
  /-- Every entry passed the classification. -/
  classified : ∀ x ∈ s.entries, storable x.request x.response = true
  /-- No entry is stamped with a generation the origin has not committed. -/
  notAhead : ∀ x ∈ s.entries, x.response.generation ≤ s.effective
  /-- An entry that is immutable, or stamped with the effective generation,
  is what the origin publishes now. -/
  current : ∀ x ∈ s.entries,
    x.response.directive.immutable = true ∨ x.response.generation = s.effective →
    s.site x.request.resource = some ⟨x.response.content, x.response.directive.immutable⟩
  /-- The announced generation is not behind the effective one. -/
  ordered : s.effective ≤ s.announced
  /-- No edge looks up under a generation older than the effective one. -/
  views : ∀ e ∈ s.edges, s.effective ≤ s.view e

omit [DecidableEq ι] [DecidableEq ε] in
/-- The initial state satisfies the invariant. -/
theorem Inv.initial (edges : List ε) : Inv (State.initial edges : State ι ε) :=
  ⟨fun _ h => absurd h List.not_mem_nil, fun _ h => absurd h List.not_mem_nil,
    fun _ h => absurd h List.not_mem_nil, Nat.le_refl _, fun _ _ => Nat.le_refl _⟩

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State ι ε} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | announce =>
    exact ⟨inv.classified, inv.notAhead, inv.current, Nat.le_succ_of_le inv.ordered, inv.views⟩
  | adopt e =>
    refine ⟨inv.classified, inv.notAhead, inv.current, inv.ordered, fun f hf => ?_⟩
    simp only [apply]
    split
    · exact inv.ordered
    · exact inv.views f hf
  | change r to =>
    obtain ⟨pending, adopted, mutable⟩ := allowed
    refine ⟨inv.classified, fun x hx => Nat.le_trans (inv.notAhead x hx) (Nat.le_of_lt pending),
      fun x hx which => ?_, Nat.le_refl _, fun e he => Nat.le_of_eq (adopted e he).symm⟩
    have old := inv.notAhead x hx
    have fixed : x.response.directive.immutable = true := by
      rcases which with yes | stamped
      · exact yes
      · have : x.response.generation = s.announced := stamped
        omega
    have was := inv.current x hx (.inl fixed)
    simp only [apply]
    split
    · next same =>
      have := mutable _ (same ▸ was)
      rw [fixed] at this
      cases this
    · exact was
  | fill r resp now =>
    obtain ⟨_, passes, stamped, honest⟩ := allowed
    refine ⟨fun x hx => ?_, fun x hx => ?_, fun x hx which => ?_, inv.ordered, inv.views⟩
    · rcases List.mem_cons.mp hx with rfl | old
      · exact passes
      · exact inv.classified x old
    · rcases List.mem_cons.mp hx with rfl | old
      · exact stamped
      · exact inv.notAhead x old
    · rcases List.mem_cons.mp hx with rfl | old
      · exact honest which
      · exact inv.current x old which
  | purge =>
    exact ⟨fun _ h => absurd h List.not_mem_nil, fun _ h => absurd h List.not_mem_nil,
      fun _ h => absurd h List.not_mem_nil, inv.ordered, inv.views⟩
  | originDown => exact ⟨inv.classified, inv.notAhead, inv.current, inv.ordered, inv.views⟩
  | originUp => exact ⟨inv.classified, inv.notAhead, inv.current, inv.ordered, inv.views⟩

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {edges : List ε} {s : State ι ε} (run : Star Step (State.initial edges) s) :
    Inv s :=
  Star.invariant (inv := Inv) (fun _ _ inv step => Inv.step inv step) run (Inv.initial edges)

/-! ## Safety -/

omit [DecidableEq ι] [DecidableEq ε] in
/-- **No authenticated or private response is ever stored.** Every entry
came from a `GET` or `HEAD` on a shared public route with no
`Authorization` and no session cookie, and holds a response that set no
cookie and was explicitly marked public. -/
theorem never_stores_private {s : State ι ε} (inv : Inv s) {x : Entry ι} (held : x ∈ s.entries) :
    x.request.method ≠ .write ∧ x.request.route.shared = true ∧
      x.request.authorization = false ∧ x.request.sessionCookie = false ∧
      x.response.setCookie = false ∧ x.response.directive.shared = true :=
  (storable_iff _ _).mp (inv.classified x held)

omit [DecidableEq ε] in
/-- A request that bypasses the cache on the way in is never answered from
it: an authenticated request is not served another visitor's entry. -/
theorem bypass_never_hits (tm : Timing) (s : State ι ε) (e : ε) {r : Request ι} {why : Bypass}
    (bypasses : requestBypass r = some why) (now : Nat) : lookup tm s e r now = none := by
  simp [lookup, bypasses]

omit [DecidableEq ε] in
/-- What a hit is: an entry in the cache that answers the request and is
servable. -/
theorem lookup_some {tm : Timing} {s : State ι ε} {e : ε} {r : Request ι} {now : Nat}
    {x : Entry ι} (hit : lookup tm s e r now = some x) :
    x ∈ s.entries ∧ answers s e r x = true ∧ servable tm s now x = true := by
  unfold lookup at hit
  split at hit
  · have test := List.find?_some hit
    simp only [Bool.and_eq_true] at test
    exact ⟨List.mem_of_find?_eq_some hit, test.1, test.2⟩
  · cases hit

omit [DecidableEq ε] in
/-- **A hit is what the origin publishes now.** Whatever an edge serves from
the cache for a request is exactly the origin's current anonymous public
representation of that authority, path, query, and encoding. In particular
no entry stored before a visibility change is served after it commits. -/
theorem hit_is_current {tm : Timing} {s : State ι ε} (inv : Inv s) {e : ε} (edge : e ∈ s.edges)
    {r : Request ι} {now : Nat} {x : Entry ι} (hit : lookup tm s e r now = some x) :
    s.site r.resource = some ⟨x.response.content, x.response.directive.immutable⟩ := by
  obtain ⟨held, matches_, _⟩ := lookup_some hit
  simp only [answers, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at matches_
  obtain ⟨same, which⟩ := matches_
  rw [← same]
  refine inv.current x held (which.imp id fun stamped => ?_)
  have := inv.notAhead x held
  have := inv.views e edge
  omega

omit [DecidableEq ε] in
/-- **A privacy change takes effect when it commits.** If the origin
publishes nothing for a resource (it was made private, or removed), no
edge serves it from the cache, at any clock reading, whatever was stored
before. -/
theorem restricted_never_served (tm : Timing) {s : State ι ε} (inv : Inv s) {e : ε}
    (edge : e ∈ s.edges) {r : Request ι} (hidden : s.site r.resource = none) (now : Nat) :
    lookup tm s e r now = none := by
  cases hit : lookup tm s e r now with
  | none => rfl
  | some x =>
    have := hit_is_current inv edge hit
    rw [hidden] at this
    cases this

omit [DecidableEq ε] in
/-- A hit is immutable or younger than the freshness cap: anything the
generation does not carry is stale for at most `cap` seconds. -/
theorem hit_is_fresh {tm : Timing} {s : State ι ε} {e : ε} {r : Request ι} {now : Nat}
    {x : Entry ι} (hit : lookup tm s e r now = some x) :
    x.response.directive.immutable = true ∨ now < x.stored + tm.cap := by
  obtain ⟨_, _, can⟩ := lookup_some hit
  simp only [servable, Bool.and_eq_true, fresh] at can
  cases directive : x.response.directive with
  | publicFor maxAge =>
    have young := can.1
    simp only [directive, decide_eq_true_eq] at young
    exact .inr (by omega)
  | publicImmutable => exact .inl rfl
  | private_ => simp [directive] at can
  | noStore => simp [directive] at can
  | unmarked => simp [directive] at can

omit [DecidableEq ε] in
/-- **An outage exposes nothing new.** While the origin is unreachable, an
edge serves only entries the origin marked for origin-independent delivery;
together with `hit_is_current` and `never_stores_private`, only content
that was public, anonymous, and still current. -/
theorem outage_serves_only_independent {tm : Timing} {s : State ι ε} (down : s.originUp = false)
    {e : ε} {r : Request ι} {now : Nat} {x : Entry ι} (hit : lookup tm s e r now = some x) :
    x.response.originIndependent = true := by
  obtain ⟨_, _, can⟩ := lookup_some hit
  simp only [servable, down, Bool.false_or, Bool.and_eq_true] at can
  exact can.2

/-- Emptying the cache changes nothing else: the cache holds no authority. -/
theorem purge_harmless (s : State ι ε) :
    (apply s .purge).site = s.site ∧ (apply s .purge).effective = s.effective ∧
      (apply s .purge).view = s.view :=
  ⟨rfl, rfl, rfl⟩

end Invariant

end Hub.Runtime.EdgeCache
