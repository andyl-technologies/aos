import Hub.Delivery.Placement

/-!
# Hub-authorized redirect

In redirect mode the Hub authenticates and authorizes a request and then,
in place of streaming the bytes, answers `307` with a short-lived presigned
URL of the storage origin. That URL is a bearer capability: whoever holds it
can use it until it expires. This module specifies what the capability
grants, when the Hub may issue one, and what the Hub answers when it does
not.

## Design

* **A grant names one method, one object, one placement, one credential
  revision, and an expiry** (`Grant`). The origin honors a presented
  capability only for exactly those (`Grant.authorizes`); the signature
  covers all of them. A `HEAD` request is granted `HEAD`, never `GET`.
* **The lifetime is bounded and short.** `Timing.ttl` is at most 300
  seconds. Expiry is judged by the origin's clock, not the Hub's, so the
  real lifetime is the TTL plus the skew between the two
  (`use_within_ttl_and_skew`); no safety property depends on the clocks
  agreeing, only the length of the exposure does.
* **Every check of proxy mode runs before signing** (`issue`), in this
  order:
  1. the endpoint is HTTPS;
  2. the route's access posture may be paired with redirect at all: never
     an external identity provider, and a private-network route only when
     the presigned origin itself enforces the same boundary revision;
  3. for a private-network route, that boundary revision is currently
     observed verified;
  4. the request is authorized against the route posture and the surface's
     current visibility (`Access.authorize`);
  5. the request's preconditions and range are evaluated against the
     verified representation, and a `304`, `404`, `412`, or `416` is
     answered by the Hub itself with no capability; and
  6. a placement is chosen from the request's eligible placements, exactly
     as for a proxied read: exact presence, publication watermark, and
     observed condition all hold for the placement whose URL is signed.
* **Failover happens before the answer, never after.** A transient presign
  failure moves to the next eligible placement. A refusal ends the request
  with a sanitized failure. Once a capability has been returned it is never
  replaced.
* **A private-network grant is confined.** It records the boundary revision
  the origin enforces, and the origin honors it only for a request arriving
  inside that boundary. Authenticating the first request to the Hub does
  not confine a bearer URL; the origin's own enforcement does.
* **The redirect response is never stored or leaked by reference**: it is
  `private, no-store` with a no-referrer policy (`redirect_never_shared`).

## What backs each guard

Issuance writes no durable state, so there is no transaction to back. Every
input of `issue` is read in the one snapshot the request already took for
route resolution and placement selection. A configuration change after the
snapshot can outlive a grant by at most the TTL; that exposure is the
stated cost of redirect mode and the reason the TTL is capped.

## What an implementer must do

Call `issue` with the request's snapshot. Sign exactly the fields of the
returned grant with the selected placement's presign credential. Do not
rewrite the client's `Range` or conditional headers into the URL; the
origin re-evaluates the client's own headers against the same metadata.
Never write a presigned URL into configuration, a setup snippet, or a log.

## Assumptions

The origin verifies the signature and enforces the signed method, object,
credential revision, and expiry (`Grant.authorizes` is the origin's check).
For a confined grant the origin enforces the named boundary revision. The
origin's clock and the Hub's differ by at most a stated skew; this bounds
exposure and is not needed for any other theorem.

## Theorems

* `grant_exact`: a use the origin honors has the grant's method, object,
  placement, and credential revision, and arrives before the expiry.
* `grant_one_object`: a grant authorizes no other object and no other
  method.
* `grant_expires`: at or after the expiry nothing is honored.
* `use_within_ttl_and_skew`: every honored use of an issued grant happens
  within the TTL plus the clock skew of issuance.
* `issued_bounds`: an issued grant is for the request's own method and
  object and expires exactly one TTL after issuance, at most 300 seconds.
* `issued_authorized`: a grant is issued only over HTTPS, for an allowed
  posture pairing, to an authorized request.
* `private_needs_authorization`: on a private surface a grant is issued
  only to an authorized principal, or through an attested private-network
  route whose boundary the origin enforces and which is observed verified.
* `issued_after_preconditions`: a grant is issued only for a known object
  whose preconditions passed, and never for a `304`, `404`, `412`, or `416`.
* `issued_eligible`: the signed placement is an eligible member of the
  route's policy and its presign succeeded.
* `confined_use`: a use of a grant issued on a private-network route arrives
  inside the boundary the route pins.
* `first_success_wins`, `presign_refusal_stops`: the failover rule.
* `redirect_never_shared`: the response that carries a capability is never
  shared-cacheable.
* `standard_valid`: the standard timing is valid.
* `Weak.get_for_head`: a capability signed for `GET` on a `HEAD` request
  lets its holder fetch the body.
* `Weak.unchecked_signs_absent_copy`: signing for the pinned placement
  without the presence check hands out a URL for a copy that is not there.
* `Weak.unconfined_leaves_boundary`: a private-network grant without origin
  enforcement is honored outside the boundary.

Supporting lemmas:

* `sign_spec`: what a successful placement search returns.
* `issue_spec`: everything that held when a grant was issued.
-/

namespace Hub.Delivery.Redirect

open Hub.Retention (Text)

/-! ## Grants -/

/-- The lifetime of a capability. -/
structure Timing where
  /-- Seconds a capability is valid for. -/
  ttl : Nat
  /-- The largest lifetime any configuration may choose. -/
  maxTtl : Nat
  deriving DecidableEq, Repr

/-- A usable timing: a positive TTL within the cap, and a cap of at most 300
seconds. -/
structure Timing.Valid (timing : Timing) : Prop where
  /-- A capability lives for some time. -/
  positive : 0 < timing.ttl
  /-- The TTL is within the cap. -/
  bounded : timing.ttl ≤ timing.maxTtl
  /-- The cap is at most 300 seconds. -/
  capped : timing.maxTtl ≤ 300

/-- The standard timing: 300 seconds. -/
def Timing.standard : Timing := ⟨300, 300⟩

/-- The standard timing is valid. -/
theorem standard_valid : Timing.standard.Valid :=
  ⟨by decide, by decide, by decide⟩

/-- What a presigned URL grants. -/
structure Grant where
  /-- The one method. -/
  method : Http.Method
  /-- The one object, as canonical path segments at the origin. -/
  object : List Text
  /-- The placement whose origin the URL names. -/
  placement : Nat
  /-- The revision of the placement's presign credential. -/
  capability : Nat
  /-- The boundary revision the origin enforces, for a private-network
  route. -/
  boundary : Option Nat
  /-- The Hub's clock at issuance. -/
  issuedAt : Nat
  /-- The instant, on the origin's clock, from which the URL is dead. -/
  expiresAt : Nat
  deriving DecidableEq, Repr

/-- A request presented to the origin with a capability. -/
structure Use where
  /-- The method of the request. -/
  method : Http.Method
  /-- The object requested. -/
  object : List Text
  /-- The placement whose origin received it. -/
  placement : Nat
  /-- The credential revision the signature was made with. -/
  capability : Nat
  /-- The boundary the request arrived inside, if any. -/
  boundary : Option Nat
  /-- The origin's clock. -/
  now : Nat
  deriving DecidableEq, Repr

/-- The origin's check: the same method, object, placement, and credential
revision; inside the enforced boundary, if one is named; and before the
expiry. -/
def Grant.authorizes (grant : Grant) (use : Use) : Bool :=
  grant.method == use.method && grant.object == use.object && grant.placement == use.placement
    && grant.capability == use.capability
    && (grant.boundary.isNone || grant.boundary == use.boundary)
    && decide (use.now < grant.expiresAt)

/-- A use the origin honors has the grant's method, object, placement, and
credential revision, and arrives before the expiry. -/
theorem grant_exact {grant : Grant} {use : Use} (honored : grant.authorizes use = true) :
    use.method = grant.method ∧ use.object = grant.object ∧ use.placement = grant.placement ∧
      use.capability = grant.capability ∧ use.now < grant.expiresAt := by
  simp only [Grant.authorizes, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at honored
  exact ⟨honored.1.1.1.1.1.symm, honored.1.1.1.1.2.symm, honored.1.1.1.2.symm,
    honored.1.1.2.symm, honored.2⟩

/-- A grant authorizes exactly one object and one method: a use that
differs in either is refused. -/
theorem grant_one_object {grant : Grant} {use : Use}
    (differs : use.object ≠ grant.object ∨ use.method ≠ grant.method) :
    grant.authorizes use = false := by
  cases honored : grant.authorizes use with
  | false => rfl
  | true =>
    have facts := grant_exact honored
    rcases differs with object | method
    · exact absurd facts.2.1 object
    · exact absurd facts.1 method

/-- At or after the expiry nothing is honored. -/
theorem grant_expires {grant : Grant} {use : Use} (late : grant.expiresAt ≤ use.now) :
    grant.authorizes use = false := by
  cases honored : grant.authorizes use with
  | false => rfl
  | true => have facts := grant_exact honored; omega

/-! ## Issuance -/

/-- Why no capability is issued and the request is refused. -/
inductive Refusal where
  /-- The endpoint is not HTTPS. -/
  | cleartext
  /-- The route's posture cannot be paired with redirect. -/
  | pairingNotAllowed
  /-- The private-network boundary revision is not observed verified. -/
  | boundaryUnverified
  /-- The request did not authenticate as the route requires. -/
  | unauthenticated
  /-- The authenticated principal may not read the surface. -/
  | forbidden
  deriving DecidableEq, Repr

/-- The result of asking one placement to presign. -/
inductive Presign where
  /-- A URL signed with this credential revision. -/
  | signed (capability : Nat)
  /-- A failure that may be retried on another placement. -/
  | transient
  /-- A failure that must not be retried elsewhere. -/
  | refused
  deriving DecidableEq, Repr

/-- One request on a redirect route, with the snapshot it resolved. -/
structure Request where
  /-- Whether the endpoint is HTTPS. -/
  https : Bool
  /-- The surface's current visibility. -/
  visibility : Access.Visibility
  /-- The route's access posture. -/
  posture : Access.Posture
  /-- What the request proved about its caller. -/
  caller : Access.Caller
  /-- Whether the presigned origin itself enforces the route's boundary
  revision for the capability's lifetime. -/
  originEnforcesBoundary : Bool
  /-- Whether that boundary revision is currently observed verified. -/
  boundaryVerified : Bool
  /-- The boundary revision the route pins. -/
  boundaryRevision : Nat
  /-- The request method. -/
  method : Http.Method
  /-- The parsed preconditions. -/
  preconditions : Http.Preconditions
  /-- The parsed range. -/
  range : Option Http.RangeSpec
  /-- The verified representation, or none when the object is absent from
  the surface. -/
  representation : Option Http.Representation
  /-- The object's canonical path at the origin. -/
  object : List Text
  /-- What the placement planner needs. -/
  read : Placement.Request
  /-- The Hub's clock. -/
  now : Nat

/-- The Hub's answer on a redirect route. -/
inductive Outcome where
  /-- No capability; the request is refused. -/
  | refused (reason : Refusal)
  /-- No capability; the Hub answers `304`, `404`, `412`, or `416` itself. -/
  | final (decision : Http.Decision)
  /-- `307` with a capability. -/
  | redirect (grant : Grant)
  /-- No capability; a known object cannot be served now. -/
  | failure (reason : Placement.FailureReason)
  deriving DecidableEq, Repr

/-- Whether a posture is a private-network posture. -/
def isPrivateNetwork : Access.Posture → Bool
  | .privateNetwork _ => true
  | _ => false

/-- Asks planned placements in order: the first that signs wins, a transient
failure moves on, and a refusal stops. -/
def sign (presign : Nat → Presign) : List Placement.Placement →
    Except Placement.FailureReason (Nat × Nat)
  | [] => .error .exhausted
  | p :: rest =>
    match presign p.id with
    | .signed capability => .ok (p.id, capability)
    | .transient => sign presign rest
    | .refused => .error .originRefused

/-- The method a decision reads the origin with. -/
def grantedMethod : Http.Decision → Http.Method
  | .serveFull method => method
  | _ => .get

/-- Decides one request on a redirect route. -/
def issue (timing : Timing) (policy : Placement.Policy) (placements : List Placement.Placement)
    (presign : Nat → Presign) (request : Request) : Outcome :=
  if !request.https then .refused .cleartext
  else if !Access.pairing request.posture .redirect request.originEnforcesBoundary then
    .refused .pairingNotAllowed
  else if isPrivateNetwork request.posture && !request.boundaryVerified then
    .refused .boundaryUnverified
  else
    match Access.authorize request.visibility request.posture request.caller with
    | .unauthenticated => .refused .unauthenticated
    | .forbidden => .refused .forbidden
    | .serve =>
      let decision := Http.evaluateRequest request.method request.preconditions request.range
        request.representation
      if !decision.sendsBody && decision != .serveFull .head then .final decision
      else
        match Placement.plan policy request.read placements with
        | [] => .failure .noEligiblePlacement
        | planned =>
          match sign presign planned with
          | .error reason => .failure reason
          | .ok (placement, capability) =>
            .redirect ⟨grantedMethod decision, request.object, placement, capability,
              if isPrivateNetwork request.posture then some request.boundaryRevision else none,
              request.now, request.now + timing.ttl⟩

/-- The status, cache policy, and referrer policy of an answer. A served
decision's own metadata comes from `Http.metadata`. -/
def Outcome.response : Outcome → Nat × Http.CacheControl × Bool
  | .refused .cleartext => (421, .privateNoStore, true)
  | .refused .pairingNotAllowed => (421, .privateNoStore, true)
  | .refused .boundaryUnverified => (503, .privateNoStore, true)
  | .refused .unauthenticated => (401, .privateNoStore, true)
  | .refused .forbidden => (403, .privateNoStore, true)
  | .final decision => (decision.status, .privateNoStore, true)
  | .redirect _ => (307, .privateNoStore, true)
  | .failure _ => (502, .privateNoStore, true)

/-! ## What issuance guarantees -/

/-- A successful search returns a planned placement whose presign succeeded
with the returned credential revision. -/
theorem sign_spec {presign : Nat → Presign} {planned : List Placement.Placement}
    {placement capability : Nat} (signed : sign presign planned = .ok (placement, capability)) :
    (∃ p ∈ planned, p.id = placement) ∧ presign placement = .signed capability := by
  induction planned with
  | nil => simp [sign] at signed
  | cons p rest ih =>
    simp only [sign] at signed
    split at signed
    · rename_i found result
      simp only [Except.ok.injEq, Prod.mk.injEq] at signed
      rw [← signed.1, ← signed.2]
      exact ⟨⟨p, by simp, rfl⟩, result⟩
    · obtain ⟨⟨q, member, same⟩, result⟩ := ih signed
      exact ⟨⟨q, List.mem_cons_of_mem _ member, same⟩, result⟩
    · simp at signed

/-- Everything that held when a grant was issued. -/
theorem issue_spec {timing : Timing} {policy : Placement.Policy}
    {placements : List Placement.Placement} {presign : Nat → Presign} {request : Request}
    {grant : Grant} (issued : issue timing policy placements presign request = .redirect grant) :
    request.https = true ∧
      Access.pairing request.posture .redirect request.originEnforcesBoundary = true ∧
      (isPrivateNetwork request.posture = true → request.boundaryVerified = true) ∧
      Access.authorize request.visibility request.posture request.caller = .serve ∧
      (∃ decision, decision = Http.evaluateRequest request.method request.preconditions
          request.range request.representation ∧
        (decision.sendsBody = true ∨ decision = .serveFull .head) ∧
        grant.method = grantedMethod decision) ∧
      grant.object = request.object ∧ grant.issuedAt = request.now ∧
      grant.expiresAt = request.now + timing.ttl ∧
      grant.boundary = (if isPrivateNetwork request.posture then some request.boundaryRevision
        else none) ∧
      (∃ p ∈ Placement.plan policy request.read placements, p.id = grant.placement) ∧
      presign grant.placement = .signed grant.capability := by
  simp only [issue] at issued
  split at issued
  · simp at issued
  · rename_i secure
    split at issued
    · simp at issued
    · rename_i paired
      split at issued
      · simp at issued
      · rename_i verified
        split at issued
        · simp at issued
        · simp at issued
        · rename_i authorized
          split at issued
          · simp at issued
          · rename_i body
            split at issued
            · simp at issued
            · split at issued
              · simp at issued
              · rename_i placement capability signed
                simp only [Outcome.redirect.injEq] at issued
                have found := sign_spec signed
                rw [← issued]
                refine ⟨by simpa using secure, by simpa using paired, ?_, authorized,
                  ⟨_, rfl, ?_, rfl⟩, rfl, rfl, rfl, rfl, found.1, found.2⟩
                · intro isPrivate
                  simpa [isPrivate] using verified
                · simp only [Bool.and_eq_true, Bool.not_eq_true', bne_iff_ne, ne_eq,
                    not_and, Decidable.not_not] at body
                  cases sends : (Http.evaluateRequest request.method request.preconditions
                    request.range request.representation).sendsBody with
                  | true => exact .inl rfl
                  | false => exact .inr (body sends)

/-- An issued grant is for the request's own object, is signed for the
method the request reads with, and expires exactly one TTL after issuance:
at most 300 seconds. -/
theorem issued_bounds {timing : Timing} (valid : timing.Valid) {policy : Placement.Policy}
    {placements : List Placement.Placement} {presign : Nat → Presign} {request : Request}
    {grant : Grant} (issued : issue timing policy placements presign request = .redirect grant) :
    grant.object = request.object ∧ grant.expiresAt = grant.issuedAt + timing.ttl ∧
      grant.expiresAt ≤ grant.issuedAt + 300 ∧ (request.method = .head → grant.method = .head) := by
  have facts := issue_spec issued
  obtain ⟨_, _, _, _, ⟨decision, evaluated, body, method⟩, object, issuedAt, expiresAt, _⟩ := facts
  have bounded := valid.bounded
  have capped := valid.capped
  refine ⟨object, by rw [expiresAt, issuedAt], by rw [expiresAt, issuedAt]; omega, ?_⟩
  intro isHead
  rcases body with sends | head
  · rw [evaluated, isHead, Http.head_no_body] at sends
    simp at sends
  · rw [method, head]; rfl

/-- Every honored use of an issued grant happens within the TTL plus the
clock skew of issuance: if the origin's clock is at most `skew` behind the
Hub's, the Hub's clock at the use is below issuance plus TTL plus skew. -/
theorem use_within_ttl_and_skew {timing : Timing} {policy : Placement.Policy}
    {placements : List Placement.Placement} {presign : Nat → Presign} {request : Request}
    {grant : Grant} {use : Use} {skew hubNow : Nat}
    (issued : issue timing policy placements presign request = .redirect grant)
    (honored : grant.authorizes use = true) (behind : hubNow ≤ use.now + skew) :
    hubNow < grant.issuedAt + timing.ttl + skew := by
  have expiry := (issue_spec issued).2.2.2.2.2.2.2.1
  have issuedAt := (issue_spec issued).2.2.2.2.2.2.1
  have live := (grant_exact honored).2.2.2.2
  omega

/-- A grant is issued only over HTTPS, for a posture that may be paired
with redirect, to a request authorized against the route posture and the
surface's current visibility. -/
theorem issued_authorized {timing : Timing} {policy : Placement.Policy}
    {placements : List Placement.Placement} {presign : Nat → Presign} {request : Request}
    {grant : Grant} (issued : issue timing policy placements presign request = .redirect grant) :
    request.https = true ∧
      Access.pairing request.posture .redirect request.originEnforcesBoundary = true ∧
      Access.authorize request.visibility request.posture request.caller = .serve :=
  ⟨(issue_spec issued).1, (issue_spec issued).2.1, (issue_spec issued).2.2.2.1⟩

/-- On a private surface a grant is issued only to an authorized principal,
or through an attested private-network route whose boundary the origin
itself enforces and which is observed verified. An anonymous request never
obtains a capability for a private surface. -/
theorem private_needs_authorization {timing : Timing} {policy : Placement.Policy}
    {placements : List Placement.Placement} {presign : Nat → Presign} {request : Request}
    {grant : Grant} (issued : issue timing policy placements presign request = .redirect grant)
    (isPrivate : request.visibility = .privateSurface) :
    request.caller.principal = some true ∨
      (request.caller.attested = true ∧ request.posture = .privateNetwork true ∧
        request.originEnforcesBoundary = true ∧ request.boundaryVerified = true) := by
  have facts := issue_spec issued
  have served := facts.2.2.2.1
  rw [isPrivate] at served
  rcases Access.private_needs_proof served with principal | ⟨attested, external | network⟩
  · exact .inl principal
  · have paired := facts.2.1
    rw [external] at paired
    simp [Access.pairing] at paired
  · have paired := facts.2.1
    rw [network] at paired
    refine .inr ⟨attested, network, by simpa [Access.pairing] using paired, ?_⟩
    exact facts.2.2.1 (by rw [network]; rfl)

/-- A grant is issued only for an object that is in the surface and whose
preconditions passed: the Hub answered `304`, `404`, `412`, and `416` itself
and handed out no capability for them. -/
theorem issued_after_preconditions {timing : Timing} {policy : Placement.Policy}
    {placements : List Placement.Placement} {presign : Nat → Presign} {request : Request}
    {grant : Grant} (issued : issue timing policy placements presign request = .redirect grant) :
    request.representation.isSome = true ∧
      Http.failsPrecondition request.preconditions request.representation = false ∧
      Http.unchanged request.preconditions request.representation = false := by
  obtain ⟨decision, evaluated, body, _⟩ := (issue_spec issued).2.2.2.2.1
  rcases body with sends | head
  · rw [evaluated] at sends
    have facts := Http.body_requires_preconditions sends
    exact ⟨facts.2.1, facts.2.2.1, facts.2.2.2⟩
  · rw [evaluated] at head
    simp only [Http.evaluateRequest] at head
    split at head
    · simp at head
    · rename_i passes
      split at head
      · simp at head
      · rename_i changed
        cases shape : request.representation with
        | none => rw [shape] at head; simp at head
        | some current =>
          rw [shape] at passes changed
          exact ⟨rfl, by simpa using passes, by simpa using changed⟩

/-- The signed placement is one of the surface's placements, a member of
the route's policy for this request, eligible for it (exact presence,
publication watermark, observed condition), and its presign succeeded. -/
theorem issued_eligible {timing : Timing} {policy : Placement.Policy}
    {placements : List Placement.Placement} {presign : Nat → Presign} {request : Request}
    {grant : Grant} (issued : issue timing policy placements presign request = .redirect grant) :
    (∃ p ∈ placements, p.id = grant.placement ∧ p.id ∈ Placement.order policy request.read ∧
      Placement.eligible p request.read = true) ∧
      presign grant.placement = .signed grant.capability := by
  have facts := issue_spec issued
  obtain ⟨p, planned, same⟩ := facts.2.2.2.2.2.2.2.2.2.1
  have spec := Placement.plan_spec planned
  exact ⟨⟨p, spec.1, same, spec.2.1, spec.2.2⟩, facts.2.2.2.2.2.2.2.2.2.2⟩

/-- A use of a grant issued on a private-network route arrives inside the
boundary revision the route pins: the bearer URL does not work from
outside. -/
theorem confined_use {timing : Timing} {policy : Placement.Policy}
    {placements : List Placement.Placement} {presign : Nat → Presign} {request : Request}
    {grant : Grant} {use : Use}
    (issued : issue timing policy placements presign request = .redirect grant)
    (isPrivate : isPrivateNetwork request.posture = true)
    (honored : grant.authorizes use = true) : use.boundary = some request.boundaryRevision := by
  have boundary := (issue_spec issued).2.2.2.2.2.2.2.2.1
  rw [isPrivate] at boundary
  simp only [↓reduceIte] at boundary
  simp only [Grant.authorizes, boundary, Option.isNone_some, Bool.false_or, Bool.and_eq_true,
    beq_iff_eq] at honored
  exact honored.1.2.symm

/-- The first placement whose presign succeeds is the one signed for. -/
theorem first_success_wins {presign : Nat → Presign} {p : Placement.Placement} {capability : Nat}
    (rest : List Placement.Placement) (signed : presign p.id = .signed capability) :
    sign presign (p :: rest) = .ok (p.id, capability) := by
  simp [sign, signed]

/-- A presign refusal ends the request: no other placement is asked. -/
theorem presign_refusal_stops {presign : Nat → Presign} {p : Placement.Placement}
    (rest : List Placement.Placement) (refused : presign p.id = .refused) :
    sign presign (p :: rest) = .error .originRefused := by
  simp [sign, refused]

/-- No answer on a redirect route is shared-cacheable, and every answer
carries a no-referrer policy; the answer that carries a capability is `307`.
-/
theorem redirect_never_shared (outcome : Outcome) :
    outcome.response.2.1.sharedCacheable = false ∧ outcome.response.2.2 = true ∧
      (∀ grant, outcome = .redirect grant → outcome.response.1 = 307) := by
  cases outcome with
  | refused reason => cases reason <;> simp [Outcome.response, Http.CacheControl.sharedCacheable]
  | final decision => simp [Outcome.response, Http.CacheControl.sharedCacheable]
  | redirect grant => simp [Outcome.response, Http.CacheControl.sharedCacheable]
  | failure reason => simp [Outcome.response, Http.CacheControl.sharedCacheable]

/-! ## Counterexamples -/

namespace Weak

/-- A capability signed for `GET` in answer to a `HEAD` request, as an
implementation with one signing routine does. Its holder can fetch the body
the request never asked for; the exact grant refuses that use. -/
theorem get_for_head :
    (Grant.mk .get [] 1 1 none 0 300).authorizes ⟨.get, [], 1, 1, none, 10⟩ = true ∧
      (Grant.mk .head [] 1 1 none 0 300).authorizes ⟨.get, [], 1, 1, none, 10⟩ = false := by
  decide

/-- A placement that is selected for reads and healthy but has no presence
record for the object. -/
def lagging : Placement.Placement :=
  ⟨7, .complete, true, .ready, .complete, none, .unknown, none⟩

/-- Signing for the route's pinned placement without the eligibility check.
-/
def issueUnchecked (pinned : Nat) (presign : Nat → Presign) (request : Request) : Option Grant :=
  match presign pinned with
  | .signed capability =>
    some ⟨request.method, request.object, pinned, capability, none, request.now, request.now + 300⟩
  | _ => none

/-- A request for a known object, authorized, over HTTPS. -/
def request : Request :=
  ⟨true, .publicSurface, .hubAuth, ⟨some true, false⟩, false, false, 0, .get,
    ⟨none, none, none, none, none⟩, none, some ⟨10, ⟨false, [97]⟩, none, .immutable⟩, [],
    ⟨true, none, none, .remote⟩, 100⟩

/-- Without the presence check a URL is signed for a placement that does not
hold the object: the origin answers `404` for an object that exists. The
specified issuance signs nothing and reports a failure. -/
theorem unchecked_signs_absent_copy :
    (issueUnchecked 7 (fun _ => .signed 1) request).map (·.placement) = some 7 ∧
      Placement.eligible lagging request.read = false ∧
      issue .standard (.pinned 7) [lagging] (fun _ => .signed 1) request
        = .failure .noEligiblePlacement := by
  decide

/-- A grant for a private-network route that names no boundary is honored
for a request from outside every boundary; the confined grant refuses it.
-/
theorem unconfined_leaves_boundary :
    (Grant.mk .get [] 1 1 none 0 300).authorizes ⟨.get, [], 1, 1, none, 10⟩ = true ∧
      (Grant.mk .get [] 1 1 (some 4) 0 300).authorizes ⟨.get, [], 1, 1, none, 10⟩ = false ∧
      (Grant.mk .get [] 1 1 (some 4) 0 300).authorizes ⟨.get, [], 1, 1, some 4, 10⟩ = true := by
  decide

end Weak

end Hub.Delivery.Redirect
