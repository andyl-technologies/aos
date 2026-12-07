import Hub.Runtime.EdgeCache

/-!
# Targeted purge of the edge cache

`Hub.Runtime.EdgeCache` keys every entry by the origin's publication
generation, and commits a change to what is publicly visible only after
every edge has adopted the next generation. That makes a visibility change
exact, and it makes every such change a miss for the whole cache. This
module adds the second, cheaper mechanism the edge needs, and proves which
of the two carries privacy.

## Two kinds of change

* A **restricting change**: a resource becomes private or is removed, an
  authorization rule changes, a route stops being public. It goes through
  the generation: announce, adopt, commit (`Event.cache (.change ..)`),
  exactly as in `Hub.Runtime.EdgeCache`. The origin also sends a targeted
  purge for the resource, so the dead entry is reclaimed at once.
* A **content update**: a publication commits new public content for a
  resource that was public and stays public, or a public route is pointed
  at another public target (`Event.update`). It commits immediately, under
  the current generation, with no announcement, and the origin sends a
  targeted purge for the resource.

A purge is a message to the cache. It can be delivered late
(`Event.deliver` at any later time) or never (`Event.lose`). A response the
origin rendered before an update can also reach the cache after the purge
did (`Event.lateFill`). The cache therefore can hold, for a resource whose
content was updated, an entry with content that is no longer current.

## What is proved

**Privacy does not depend on purges.** Whatever purges are delivered, late,
or lost, a cache hit serves content that the origin published anonymously
for that same resource under the generation that is still in effect
(`hit_was_public`), and a resource the origin does not publish is never
served from the cache (`restricted_never_served`). No step in those proofs
is a purge: `lose_changes_no_entry` and `deliver_only_removes` show a purge
can only take entries away.

**A lost or late purge costs freshness, with a bound.** A hit whose content
is not the current one is a non-immutable entry younger than the freshness
cap, holding content that was public for that resource in the current
generation (`stale_hit_bounded`). A delivered purge ends the staleness at
once: the next lookup for the resource misses (`delivered_purge_misses`).

**Purge alone is not a privacy mechanism.** `purge_only_hide_serves_private`
is the design that makes a resource private without a new generation and
relies on the purge: the purge is lost and the page is served.

## What an implementer must do

Classify every commit that changes a public response as restricting or as
a content update, conservatively: when in doubt it is restricting. Send the
targeted purge after the commit, from an outbox row written in the
committing transaction, and retry it; correctness does not wait for it.
Never implement "make private" as "purge".

## What backs each guard

`update` is one origin transaction that compares and swaps the resource's
publication row (the resource is public and mutable) and inserts the purge
outbox row. `change` is as in `Hub.Runtime.EdgeCache`. The cache's steps
touch only the cache.

## Assumptions

Those of `Hub.Runtime.EdgeCache`: honest stamping, adoption before commit,
and immutable resources never change. In addition, a response stored late
(`lateFill`) is one the origin rendered as public for that resource under
the generation it carries.

## Theorems

* `check_iff`, `run_reaches`: the executable check accepts exactly the
  allowed steps; a replay takes only steps of the protocol.
* `Inv.initial`, `Inv.shrink`, `Inv.step`, `Inv.reach`: the invariant, which
  removing entries keeps.
* `never_stores_private`: every entry came from an anonymous request and a
  response marked public that set no cookie.
* `hit_was_public`: a hit serves content the origin published anonymously
  for that resource under the generation in effect.
* `restricted_never_served`: a resource the origin does not publish is
  never served from the cache, whatever happened to its purge.
* `stale_hit_bounded`: a hit that is not current is younger than the
  freshness cap and was public for that resource in this generation.
* `lose_changes_no_entry`: losing a purge changes nothing in the cache or
  at the origin.
* `deliver_only_removes`: delivering a purge only removes entries.
* `delivered_purge_misses`: after a purge is delivered, a lookup for the
  resource misses.
* `purges_can_drain`: the purge queue can always be emptied.
* `purge_only_hide_serves_private`: hiding a resource by purge alone serves
  it when the purge is lost; the generation refuses it.
-/

namespace Hub.Runtime.EdgePurge

open Hub.Runtime.EdgeCache
  (Resource Request Response Entry Published Timing storable lookup lookup_some answers)

variable {ι ε : Type}

/-! ## State and steps -/

/-- The edge cache, the purge messages in transit, and what was public. -/
structure State (ι ε : Type) where
  /-- The origin's public state, the edges' views, and the cache. -/
  cache : EdgeCache.State ι ε
  /-- For each resource, the contents the origin has published anonymously
  for it under the generation in effect. Bookkeeping: it lets a theorem say
  what a stale entry can hold. -/
  era : Resource ι → List ι
  /-- The purge messages sent and not yet delivered or lost. -/
  purges : List (Resource ι)

/-- An origin that publishes nothing, with an empty cache. -/
def State.initial (edges : List ε) : State ι ε :=
  { cache := EdgeCache.State.initial edges, era := fun _ => [], purges := [] }

/-- One step. -/
inductive Event (ι ε : Type) where
  /-- A step of `Hub.Runtime.EdgeCache`. Its `change` is a restricting
  change, committed under a new generation. -/
  | cache (event : EdgeCache.Event ι ε)
  /-- The origin commits new public content for a resource that stays
  public: a publication, or a public route pointed at another public
  target. -/
  | update (resource : Resource ι) (content : ι)
  /-- An edge stores a response the origin rendered earlier under the
  generation it carries. -/
  | lateFill (request : Request ι) (response : Response ι) (now : Nat)
  /-- A targeted purge arrives: every entry of the resource is dropped. -/
  | deliver (resource : Resource ι)
  /-- A targeted purge is lost. -/
  | lose (resource : Resource ι)

/-- The contents public for each resource right after a generation commits:
what the origin publishes for it, and nothing older. -/
def eraOf (site : Resource ι → Option (Published ι)) (r : Resource ι) : List ι :=
  match site r with
  | some p => [p.content]
  | none => []

section Steps

variable [DecidableEq ι] [DecidableEq ε]

/-- When a step may happen. -/
def Allowed (s : State ι ε) : Event ι ε → Prop
  | .cache e => EdgeCache.Allowed s.cache e
  | .update r _ => ∃ p, s.cache.site r = some p ∧ p.immutable = false
  | .lateFill request response _ =>
    storable request response = true ∧ response.generation ≤ s.cache.effective ∧
      response.directive.immutable = false ∧
      (response.generation = s.cache.effective → response.content ∈ s.era request.resource)
  | .deliver r => r ∈ s.purges
  | .lose r => r ∈ s.purges

/-- Whether a step is allowed is decidable. -/
instance (s : State ι ε) (e : Event ι ε) : Decidable (Allowed s e) := by
  cases e with
  | update r c =>
    show Decidable (∃ p, s.cache.site r = some p ∧ p.immutable = false)
    generalize s.cache.site r = published
    cases published with
    | none => exact isFalse (by rintro ⟨_, h, _⟩; cases h)
    | some p =>
      exact decidable_of_iff (p.immutable = false)
        ⟨fun h => ⟨p, rfl, h⟩, by rintro ⟨_, same, h⟩; cases same; exact h⟩
  | _ => unfold Allowed; infer_instance

/-- What a step does. A committed change starts a new generation: the
resource's purge is sent and the record of what was public starts again
from what the origin publishes now. -/
def apply (s : State ι ε) : Event ι ε → State ι ε
  | .cache (.change r to) =>
    { cache := EdgeCache.apply s.cache (.change r to)
      era := eraOf (EdgeCache.apply s.cache (.change r to)).site
      purges := r :: s.purges }
  | .cache e => { s with cache := EdgeCache.apply s.cache e }
  | .update r content =>
    { cache := { s.cache with site := fun q => if q = r then some ⟨content, false⟩ else s.cache.site q }
      era := fun q => if q = r then content :: s.era r else s.era q
      purges := r :: s.purges }
  | .lateFill request response now =>
    { s with cache := { s.cache with entries := ⟨request, response, now⟩ :: s.cache.entries } }
  | .deliver r =>
    { s with
      cache := { s.cache with entries := s.cache.entries.filter fun x => x.request.resource ≠ r }
      purges := s.purges.erase r }
  | .lose r => { s with purges := s.purges.erase r }

/-- One step of the system. -/
def Step (s t : State ι ε) : Prop :=
  ∃ e, Allowed s e ∧ t = apply s e

/-! ## Deciding steps -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The edge cache refused, for its own reason. -/
  | cache (why : EdgeCache.Refusal)
  /-- Update: the resource is not public, or is published as immutable. A
  restricting change or a first publication goes through the generation. -/
  | notMutablePublic
  /-- Late fill: the classification says bypass. -/
  | bypass
  /-- Late fill: the response is immutable, or was not public for the
  resource under the generation it carries. Outside what the model covers. -/
  | notRendered
  /-- Deliver or lose: no purge for the resource is in transit. -/
  | noSuchPurge
  deriving DecidableEq, Repr

/-- The reason a refused step is refused. -/
def reason (s : State ι ε) : Event ι ε → Refusal
  | .cache e => .cache (EdgeCache.reason s.cache e)
  | .update _ _ => .notMutablePublic
  | .lateFill request response _ => if storable request response then .notRendered else .bypass
  | .deliver _ => .noSuchPurge
  | .lose _ => .noSuchPurge

/-- Decides a step, naming a reason when it refuses. -/
def check (s : State ι ε) (e : Event ι ε) : Except Refusal Unit :=
  if Allowed s e then .ok () else .error (reason s e)

/-- The check accepts exactly the allowed steps. -/
theorem check_iff {s : State ι ε} {e : Event ι ε} : check s e = .ok () ↔ Allowed s e := by
  unfold check
  split <;> simp [*]

/-- Replays steps, recording for each whether it was accepted. A refused
step changes nothing and the replay continues. -/
def run (s : State ι ε) : List (Event ι ε) → List (Option Refusal) × State ι ε
  | [] => ([], s)
  | e :: rest =>
    match check s e with
    | .ok () => (none :: (run (apply s e) rest).1, (run (apply s e) rest).2)
    | .error why => (some why :: (run s rest).1, (run s rest).2)

/-- A replay takes only steps of the protocol. -/
theorem run_reaches : ∀ (events : List (Event ι ε)) (s : State ι ε), Star Step s (run s events).2
  | [], s => .refl s
  | e :: rest, s => by
    simp only [run]
    split
    · next accepted => exact Star.head ⟨e, check_iff.mp accepted, rfl⟩ (run_reaches rest _)
    · exact run_reaches rest s

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State ι ε) : Prop where
  /-- Every entry passed the classification. -/
  classified : ∀ x ∈ s.cache.entries, storable x.request x.response = true
  /-- No entry is stamped with a generation the origin has not committed. -/
  notAhead : ∀ x ∈ s.cache.entries, x.response.generation ≤ s.cache.effective
  /-- An entry that is immutable is what the origin publishes now; an entry
  stamped with the effective generation holds content that was public for
  its resource under that generation. -/
  live : ∀ x ∈ s.cache.entries,
    x.response.directive.immutable = true ∨ x.response.generation = s.cache.effective →
    (x.response.directive.immutable = true ∧
        s.cache.site x.request.resource = some ⟨x.response.content, true⟩) ∨
      (x.response.directive.immutable = false ∧ x.response.content ∈ s.era x.request.resource)
  /-- Content was public under this generation only for a resource the
  origin still publishes. -/
  eraPublic : ∀ r c, c ∈ s.era r → ∃ p, s.cache.site r = some p
  /-- What the origin publishes now was public under this generation. -/
  siteEra : ∀ r p, s.cache.site r = some p → p.content ∈ s.era r
  /-- The announced generation is not behind the effective one. -/
  ordered : s.cache.effective ≤ s.cache.announced
  /-- No edge looks up under a generation older than the effective one. -/
  views : ∀ e ∈ s.cache.edges, s.cache.effective ≤ s.cache.view e

omit [DecidableEq ι] [DecidableEq ε] in
/-- The initial state satisfies the invariant. -/
theorem Inv.initial (edges : List ε) : Inv (State.initial edges : State ι ε) :=
  ⟨(fun _ h => nomatch h), (fun _ h => nomatch h), (fun _ h => nomatch h),
    (fun _ _ h => nomatch h), (fun _ _ h => nomatch h), Nat.le_refl _, fun _ _ => Nat.le_refl _⟩

omit [DecidableEq ι] [DecidableEq ε] in
/-- A step that leaves the origin's state and the edges' views alone, and
keeps or removes entries, keeps the invariant. -/
theorem Inv.shrink {s : State ι ε} (inv : Inv s) {entries : List (Entry ι)}
    (sub : ∀ x ∈ entries, x ∈ s.cache.entries) (purges : List (Resource ι))
    (originUp : Bool) :
    Inv { s with cache := { s.cache with entries := entries, originUp := originUp },
                 purges := purges } :=
  ⟨fun x h => inv.classified x (sub x h), fun x h => inv.notAhead x (sub x h),
    fun x h => inv.live x (sub x h), inv.eraPublic, inv.siteEra, inv.ordered, inv.views⟩

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State ι ε} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | cache e =>
    cases e with
    | announce =>
      exact ⟨inv.classified, inv.notAhead, inv.live, inv.eraPublic, inv.siteEra,
        Nat.le_succ_of_le inv.ordered, inv.views⟩
    | adopt e =>
      refine ⟨inv.classified, inv.notAhead, inv.live, inv.eraPublic, inv.siteEra, inv.ordered,
        fun f hf => ?_⟩
      simp only [apply, EdgeCache.apply]
      split
      · exact inv.ordered
      · exact inv.views f hf
    | change r to =>
      obtain ⟨pending, adopted, mutable⟩ := allowed
      refine ⟨inv.classified,
        fun x hx => Nat.le_trans (inv.notAhead x hx) (Nat.le_of_lt pending),
        fun x hx which => ?_, fun q c h => ?_, fun q p h => ?_, Nat.le_refl _,
        fun e he => Nat.le_of_eq (adopted e he).symm⟩
      · have old := inv.notAhead x hx
        have fixed : x.response.directive.immutable = true := by
          rcases which with yes | stamped
          · exact yes
          · have : x.response.generation = s.cache.announced := stamped
            omega
        rcases inv.live x hx (.inl fixed) with ⟨_, was⟩ | ⟨loose, _⟩
        · refine .inl ⟨fixed, ?_⟩
          simp only [apply, EdgeCache.apply]
          split
          · next same =>
            have := mutable _ (same ▸ was)
            cases this
          · exact was
        · rw [fixed] at loose
          cases loose
      · simp only [apply, eraOf] at h
        split at h
        · next p found => exact ⟨p, found⟩
        · cases h
      · simp only [apply, eraOf]
        have found : (EdgeCache.apply s.cache (.change r to)).site q = some p := h
        simp [found]
    | fill r resp now =>
      obtain ⟨_, passes, stamped, honest⟩ := allowed
      refine ⟨fun x hx => ?_, fun x hx => ?_, fun x hx which => ?_, inv.eraPublic, inv.siteEra,
        inv.ordered, inv.views⟩
      · rcases List.mem_cons.mp hx with rfl | old
        · exact passes
        · exact inv.classified x old
      · rcases List.mem_cons.mp hx with rfl | old
        · exact stamped
        · exact inv.notAhead x old
      · rcases List.mem_cons.mp hx with rfl | old
        · have published := honest which
          cases fixed : resp.directive.immutable with
          | true =>
            rw [fixed] at published
            exact .inl ⟨rfl, published⟩
          | false => exact .inr ⟨rfl, inv.siteEra _ _ published⟩
        · exact inv.live x old which
    | purge => exact inv.shrink (entries := []) (fun _ h => nomatch h) s.purges s.cache.originUp
    | originDown => exact inv.shrink (fun _ h => h) s.purges false
    | originUp => exact inv.shrink (fun _ h => h) s.purges true
  | update r content =>
    obtain ⟨p, found, mutable⟩ := allowed
    refine ⟨inv.classified, inv.notAhead, fun x hx which => ?_, fun q c h => ?_, fun q p' h => ?_,
      inv.ordered, inv.views⟩
    · rcases inv.live x hx which with ⟨fixed, was⟩ | ⟨loose, was⟩
      · refine .inl ⟨fixed, ?_⟩
        simp only [apply]
        split
        · next same =>
          rw [same, found] at was
          have := congrArg (fun o => o.map (·.immutable)) was
          simp [mutable] at this
        · exact was
      · refine .inr ⟨loose, ?_⟩
        simp only [apply]
        split
        · next same => exact List.mem_cons_of_mem _ (same ▸ was)
        · exact was
    · simp only [apply] at h ⊢
      by_cases same : q = r
      · simp [same]
      · simp only [same, ite_false] at h ⊢
        exact inv.eraPublic q c h
    · simp only [apply] at h ⊢
      by_cases same : q = r
      · simp only [same, ite_true, Option.some.injEq] at h ⊢
        rw [← h]
        exact List.mem_cons_self
      · simp only [same, ite_false] at h ⊢
        exact inv.siteEra q p' h
  | lateFill request response now =>
    obtain ⟨passes, stamped, loose, honest⟩ := allowed
    refine ⟨fun x hx => ?_, fun x hx => ?_, fun x hx which => ?_, inv.eraPublic, inv.siteEra,
      inv.ordered, inv.views⟩
    · rcases List.mem_cons.mp hx with rfl | old
      · exact passes
      · exact inv.classified x old
    · rcases List.mem_cons.mp hx with rfl | old
      · exact stamped
      · exact inv.notAhead x old
    · rcases List.mem_cons.mp hx with rfl | old
      · rcases which with fixed | current
        · have : response.directive.immutable = true := fixed
          rw [loose] at this
          cases this
        · exact .inr ⟨loose, honest current⟩
      · exact inv.live x old which
  | deliver r =>
    exact inv.shrink (fun x h => (List.mem_filter.mp h).1) (s.purges.erase r) s.cache.originUp
  | lose r => exact inv.shrink (fun _ h => h) (s.purges.erase r) s.cache.originUp

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {edges : List ε} {s : State ι ε} (run : Star Step (State.initial edges) s) :
    Inv s :=
  Star.invariant (inv := Inv) (fun _ _ inv step => Inv.step inv step) run (Inv.initial edges)

/-! ## Privacy does not depend on purges -/

omit [DecidableEq ι] [DecidableEq ε] in
/-- Every entry came from an anonymous safe read of a shared public route
and holds a response that set no cookie and was marked public. -/
theorem never_stores_private {s : State ι ε} (inv : Inv s) {x : Entry ι}
    (held : x ∈ s.cache.entries) :
    x.request.method ≠ .write ∧ x.request.route.shared = true ∧
      x.request.authorization = false ∧ x.request.sessionCookie = false ∧
      x.response.setCookie = false ∧ x.response.directive.shared = true :=
  (EdgeCache.storable_iff _ _).mp (inv.classified x held)

omit [DecidableEq ε] in
/-- **A hit was public.** Whatever purges were delivered, delayed, or lost,
what an edge serves from the cache for a request is either the origin's
current immutable object for that resource, or content the origin published
anonymously for that same resource under the generation still in effect. -/
theorem hit_was_public {tm : Timing} {s : State ι ε} (inv : Inv s) {e : ε}
    (edge : e ∈ s.cache.edges) {r : Request ι} {now : Nat} {x : Entry ι}
    (hit : lookup tm s.cache e r now = some x) :
    (x.response.directive.immutable = true ∧
        s.cache.site r.resource = some ⟨x.response.content, true⟩) ∨
      (x.response.directive.immutable = false ∧ x.response.content ∈ s.era r.resource) := by
  obtain ⟨held, matches_, _⟩ := lookup_some hit
  simp only [answers, Bool.and_eq_true, Bool.or_eq_true, decide_eq_true_eq] at matches_
  obtain ⟨same, which⟩ := matches_
  rw [← same]
  refine inv.live x held (which.imp id fun stamped => ?_)
  have := inv.notAhead x held
  have := inv.views e edge
  omega

omit [DecidableEq ε] in
/-- **A resource the origin does not publish is never served from the
cache**, at any clock reading, whether its purge arrived, is still in
transit, or was lost. -/
theorem restricted_never_served (tm : Timing) {s : State ι ε} (inv : Inv s) {e : ε}
    (edge : e ∈ s.cache.edges) {r : Request ι} (hidden : s.cache.site r.resource = none)
    (now : Nat) : lookup tm s.cache e r now = none := by
  cases hit : lookup tm s.cache e r now with
  | none => rfl
  | some x =>
    rcases hit_was_public inv edge hit with ⟨_, published⟩ | ⟨_, was⟩
    · rw [hidden] at published
      cases published
    · obtain ⟨p, published⟩ := inv.eraPublic _ _ was
      rw [hidden] at published
      cases published

/-! ## What a purge buys -/

omit [DecidableEq ε] in
/-- **A lost or late purge costs bounded freshness.** A hit whose content is
not what the origin publishes now is a non-immutable entry younger than the
freshness cap, and its content was public for that resource under the
generation in effect. -/
theorem stale_hit_bounded {tm : Timing} {s : State ι ε} (inv : Inv s) {e : ε}
    (edge : e ∈ s.cache.edges) {r : Request ι} {now : Nat} {x : Entry ι}
    (hit : lookup tm s.cache e r now = some x)
    (stale : ∀ p, s.cache.site r.resource = some p → p.content ≠ x.response.content) :
    x.response.directive.immutable = false ∧ now < x.stored + tm.cap ∧
      x.response.content ∈ s.era r.resource := by
  rcases hit_was_public inv edge hit with ⟨_, published⟩ | ⟨loose, was⟩
  · exact absurd rfl (stale _ published)
  · rcases EdgeCache.hit_is_fresh hit with fixed | young
    · rw [loose] at fixed
      cases fixed
    · exact ⟨loose, young, was⟩

/-- Losing a purge changes nothing in the cache or at the origin. -/
theorem lose_changes_no_entry (s : State ι ε) (r : Resource ι) :
    (apply s (.lose r)).cache = s.cache ∧ (apply s (.lose r)).era = s.era :=
  ⟨rfl, rfl⟩

/-- Delivering a purge only removes entries: it stores nothing and changes
nothing at the origin or at the edges. -/
theorem deliver_only_removes (s : State ι ε) (r : Resource ι) :
    (∀ x ∈ (apply s (.deliver r)).cache.entries, x ∈ s.cache.entries) ∧
      (apply s (.deliver r)).cache.site = s.cache.site ∧
      (apply s (.deliver r)).cache.view = s.cache.view :=
  ⟨fun _ h => (List.mem_filter.mp h).1, rfl, rfl⟩

/-- **A delivered purge ends the staleness at once.** Right after a purge
for a resource is delivered, a lookup for that resource misses at every
edge, so the next response is the origin's. -/
theorem delivered_purge_misses (tm : Timing) (s : State ι ε) (e : ε) {r : Request ι}
    (now : Nat) : lookup tm (apply s (.deliver r.resource)).cache e r now = none := by
  cases hit : lookup tm (apply s (.deliver r.resource)).cache e r now with
  | none => rfl
  | some x =>
    obtain ⟨held, matches_, _⟩ := lookup_some hit
    simp only [answers, Bool.and_eq_true, decide_eq_true_eq] at matches_
    have kept := (List.mem_filter.mp held).2
    simp [matches_.1] at kept

/-- The purge queue does not grow without bound: from any state every purge
in transit can be delivered. -/
theorem purges_can_drain :
    ∀ (n : Nat) (s : State ι ε), s.purges.length ≤ n →
      CanReach Step (fun t => t.purges = [] ∧ t.cache.site = s.cache.site) s := by
  intro n
  induction n with
  | zero =>
    intro s short
    exact .now ⟨List.eq_nil_of_length_eq_zero (Nat.le_zero.mp short), rfl⟩
  | succ n ih =>
    intro s short
    cases queue : s.purges with
    | nil => exact .now ⟨queue, rfl⟩
    | cons r rest =>
      have waiting : r ∈ s.purges := by rw [queue]; exact List.mem_cons_self
      have shorter : (apply s (.deliver r)).purges.length ≤ n := by
        simp only [apply, queue, List.erase_cons_head]
        rw [queue] at short
        exact Nat.le_of_succ_le_succ short
      obtain ⟨t, reached, empty, same⟩ := ih (apply s (.deliver r)) shorter
      exact ⟨t, Star.head ⟨.deliver r, waiting, rfl⟩ reached, empty, same⟩

end Steps

/-! ## Why not purge alone -/

/-- The design that hides a resource by purge alone: the origin stops
publishing it under the same generation and sends a purge. It is not a step
of the protocol. -/
def hideByPurge [DecidableEq ι] (s : State ι ε) (r : Resource ι) : State ι ε :=
  { s with
    cache := { s.cache with site := fun q => if q = r then none else s.cache.site q }
    purges := r :: s.purges }

namespace PurgeOnly

/-- A public page. -/
def page : Resource Nat := ⟨1, 2, 0, 0⟩

/-- An anonymous read of the page. -/
def read : Request Nat := ⟨page, .get, .publicPage, false, false⟩

/-- The origin's response for the page: content 7, cacheable for a minute. -/
def rendered : Response Nat := ⟨7, 1, .publicFor 60, false, false⟩

/-- One edge has cached the page under generation 1. -/
def cached : State Nat Nat :=
  (run (State.initial [0])
    [.cache .announce, .cache (.adopt 0), .cache (.change page (some ⟨7, false⟩)),
     .cache (.fill read rendered 100)]).2

/-- **Purge is not a privacy mechanism.** The page is made private by purge
alone and the purge is lost: the edge still serves it, ten seconds later,
although the origin publishes nothing for it. Made private through the
generation instead, the same lookup misses with the purge equally lost. -/
theorem purge_only_hide_serves_private :
    let lost := apply (hideByPurge cached page) (.lose page)
    let fenced := (run cached
      [.cache .announce, .cache (.adopt 0), .cache (.change page none), .lose page]).2
    lost.cache.site page = none ∧
      (lookup Timing.standard lost.cache 0 read 110).map (·.response.content) = some 7 ∧
      fenced.cache.site page = none ∧
      lookup Timing.standard fenced.cache 0 read 110 = none := by
  decide

end PurgeOnly

end Hub.Runtime.EdgePurge
