import Hub.Delivery.Endpoint

/-!
# Outbound requests and redirect following

The Hub makes requests of its own: to storage origins, identity providers,
webhook receivers, and upstream registries. A target URL can come from a
tenant, and a response can redirect anywhere. Without rules, that is how a
caller makes the Hub read an internal address, replay a write somewhere
else, or hand its credential to another host. This module is the rule for
which URLs may be requested and the small machine that follows redirects.

## Design

* **Every URL requested is admitted first** (`admitUrl`): HTTPS, no
  credentials in the authority, no fragment, and a host that is a DNS name
  or a globally routable literal address. This is checked for the first URL
  and again for every redirect target. A DNS name is checked again when it
  is resolved (`admitAnswers`): if any address in the answer is not global,
  the whole answer is refused, so a name cannot mix one good address with
  one internal one.
* **Redirects are bounded.** At most `maxRedirects` (5) are followed; the
  next one is refused, not returned.
* **A mutating request never follows a redirect.** A request whose method
  is not `GET` or `HEAD`, or that carries a body, stops at the first
  redirect with a refusal. A write is sent to the URL the Hub chose and
  nowhere else.
* **An authenticated request never leaves its origin.** When the request
  carries an `Authorization` value, a redirect to a different scheme, host,
  or port is refused, so the credential is only ever sent to the origin it
  was meant for.
* **Only redirects are followed.** Statuses 301, 302, 303, 307, and 308
  with a `Location` are redirects. Any other status, including other 3xx
  codes, is the answer. A redirect without a `Location` is refused.
* **The machine records what it sent.** `State.visited` is the list of URLs
  actually requested, newest first. The theorems are statements about that
  list, so they hold for every sequence of responses an adversarial server
  can produce.

## What an implementer must do

Disable the HTTP client's own redirect handling and drive requests with
`step`. Build each request from a closed method and header set. Resolve
names at connect time and apply `admitAnswers` to the full answer.

## Assumptions

The connection is made to an address from the admitted answer (the client
pins the validated addresses). Where the platform cannot pin (a Worker's
fetch), `admitUrl` still holds for every hop and the peer address is not
covered; an egress gateway restores it.

## Theorems

* `Inv.start`, `Inv.step`, `Inv.run`: the invariant below holds after any
  sequence of responses.
* `hops_bounded`: at most `maxRedirects + 1` requests are sent.
* `no_mutating_redirect`: a mutating request is sent to at most one URL.
* `no_authenticated_cross_origin`: every URL an authenticated request is
  sent to has the origin of the first.
* `every_hop_admitted`: every URL requested is HTTPS, without credentials
  or fragment, and not a non-global literal.
* `admitUrl_spec`: what an admitted URL satisfies.
* `admitAnswers_spec`: an admitted DNS answer is non-empty and all global.
* `finished_stays`: once a result is recorded, further responses change
  nothing.
* `standard_examples`: a followed redirect, the sixth redirect refused, a
  redirect to a private address refused, and a non-redirect 3xx returned.
* `Weak.replays_write`: without the mutating rule a `POST` is sent to the
  redirect target.
* `Weak.leaks_credential`: without the origin rule the credential is sent
  to another origin.
* `Weak.unbounded`: without the bound a redirect loop is followed as long as
  the server likes.
-/

namespace Hub.Delivery.Outbound

open Endpoint (Scheme Host)

/-! ## URLs -/

/-- An outbound target, as parsed. -/
structure Url where
  /-- The scheme. -/
  scheme : Scheme
  /-- The host. -/
  host : Host
  /-- The effective port. -/
  port : Nat
  /-- Whether the authority carries a user name or password. -/
  hasCredentials : Bool
  /-- Whether the URL has a fragment. -/
  hasFragment : Bool
  /-- The path and query, opaque here. -/
  path : Nat
  deriving DecidableEq, Repr

/-- The origin of a URL: scheme, host, and port. -/
def Url.origin (url : Url) : Scheme × Host × Nat :=
  (url.scheme, url.host, url.port)

/-- Why a request is not sent or a redirect is not followed. -/
inductive Refusal where
  /-- The URL is not HTTPS. -/
  | notHttps
  /-- The authority carries credentials. -/
  | credentials
  /-- The URL has a fragment. -/
  | fragment
  /-- The host is a literal address that is not globally routable. -/
  | nonGlobalLiteral
  /-- A DNS answer was empty or contained a non-global address. -/
  | nonGlobalAnswer
  /-- More redirects than the bound. -/
  | tooManyRedirects
  /-- A redirect of a request that is not a bodiless `GET` or `HEAD`. -/
  | mutatingRedirect
  /-- A redirect of an authenticated request to another origin. -/
  | authenticatedCrossOrigin
  /-- A redirect status without a `Location`. -/
  | missingLocation
  deriving DecidableEq, Repr

/-- Decides whether a URL may be requested. -/
def admitUrl (url : Url) : Except Refusal Unit :=
  if url.scheme ≠ .https then .error .notHttps
  else if url.hasCredentials then .error .credentials
  else if url.hasFragment then .error .fragment
  else if !url.host.isGlobal then .error .nonGlobalLiteral
  else .ok ()

/-- Decides whether a DNS answer may be connected to: it is not empty and
every address in it is global. -/
def admitAnswers (addresses : List Host) : Except Refusal Unit :=
  if addresses.isEmpty || !addresses.all Host.isGlobal then .error .nonGlobalAnswer else .ok ()

/-- An admitted URL is HTTPS, carries no credentials and no fragment, and
its host is a DNS name or a globally routable literal. -/
theorem admitUrl_spec {url : Url} (admitted : admitUrl url = .ok ()) :
    url.scheme = .https ∧ url.hasCredentials = false ∧ url.hasFragment = false ∧
      url.host.isGlobal = true := by
  simp only [admitUrl] at admitted
  split at admitted
  · simp at admitted
  · rename_i secure
    split at admitted
    · simp at admitted
    · rename_i bare
      split at admitted
      · simp at admitted
      · rename_i whole
        split at admitted
        · simp at admitted
        · rename_i global
          exact ⟨Decidable.of_not_not secure, by simpa using bare, by simpa using whole,
            by simpa using global⟩

/-- An admitted DNS answer is non-empty and every address in it is global:
one internal address poisons the whole answer. -/
theorem admitAnswers_spec {addresses : List Host} (admitted : admitAnswers addresses = .ok ()) :
    addresses ≠ [] ∧ ∀ address ∈ addresses, address.isGlobal = true := by
  simp only [admitAnswers] at admitted
  split at admitted
  · simp at admitted
  · rename_i passes
    simp only [Bool.or_eq_true, List.isEmpty_iff, Bool.not_eq_true', not_or,
      Bool.not_eq_false] at passes
    exact ⟨passes.1, List.all_eq_true.mp passes.2⟩

/-! ## The redirect machine -/

/-- The rules in force. The standard rules enable all of them; the
counterexamples drop one each. -/
structure Rules where
  /-- The number of redirects that may be followed. -/
  maxRedirects : Nat
  /-- Whether the bound is enforced. -/
  boundHops : Bool
  /-- Whether a mutating request refuses to redirect. -/
  refuseMutating : Bool
  /-- Whether an authenticated request refuses to change origin. -/
  pinAuthenticatedOrigin : Bool
  deriving DecidableEq, Repr

/-- The rules the Hub runs: five redirects, every rule on. -/
def Rules.standard : Rules := ⟨5, true, true, true⟩

/-- What the Hub is sending. -/
structure Request where
  /-- Whether the method is neither `GET` nor `HEAD`, or the request has a
  body. -/
  mutating : Bool
  /-- Whether the request carries an `Authorization` value. -/
  authorization : Bool
  deriving DecidableEq, Repr

/-- One response from the server. -/
structure Response where
  /-- The status. -/
  status : Nat
  /-- The `Location` target, if present and parseable. -/
  location : Option Url
  deriving DecidableEq, Repr

/-- How a fetch ended. -/
inductive Result where
  /-- The server's answer, from this URL. -/
  | answered (status : Nat) (url : Url)
  /-- The fetch was refused. -/
  | refused (reason : Refusal)
  deriving DecidableEq, Repr

/-- The machine's state. -/
structure State where
  /-- The URLs requested so far, newest first. -/
  visited : List Url
  /-- The result, once there is one. -/
  result : Option Result
  deriving DecidableEq, Repr

/-- The statuses that are redirects. -/
def isRedirect (status : Nat) : Bool :=
  status == 301 || status == 302 || status == 303 || status == 307 || status == 308

/-- The state after deciding whether to send the first request. -/
def start (url : Url) : State :=
  match admitUrl url with
  | .ok () => ⟨[url], none⟩
  | .error reason => ⟨[], some (.refused reason)⟩

/-- Handles one response to the newest request. -/
def step (rules : Rules) (request : Request) (s : State) (response : Response) : State :=
  match s.result, s.visited with
  | some _, _ => s
  | none, [] => s
  | none, current :: earlier =>
    if !isRedirect response.status then
      { s with result := some (.answered response.status current) }
    else
      match response.location with
      | none => { s with result := some (.refused .missingLocation) }
      | some next =>
        if rules.refuseMutating && request.mutating then
          { s with result := some (.refused .mutatingRedirect) }
        else if rules.boundHops && decide (rules.maxRedirects ≤ earlier.length) then
          { s with result := some (.refused .tooManyRedirects) }
        else
          match admitUrl next with
          | .error reason => { s with result := some (.refused reason) }
          | .ok () =>
            if rules.pinAuthenticatedOrigin && request.authorization
                && next.origin != current.origin then
              { s with result := some (.refused .authenticatedCrossOrigin) }
            else ⟨next :: current :: earlier, none⟩

/-- Runs a fetch against a sequence of responses. -/
def run (rules : Rules) (request : Request) (url : Url) (responses : List Response) : State :=
  responses.foldl (step rules request) (start url)

/-! ## The invariant -/

/-- What holds of the requests sent under the standard rules. -/
structure Inv (request : Request) (s : State) : Prop where
  /-- At most the bound plus one requests were sent. -/
  bounded : s.visited.length ≤ Rules.standard.maxRedirects + 1
  /-- Every URL requested was admitted. -/
  admitted : ∀ url ∈ s.visited, admitUrl url = .ok ()
  /-- A mutating request was sent to at most one URL. -/
  mutating : request.mutating = true → s.visited.length ≤ 1
  /-- An authenticated request was only sent to one origin. -/
  pinned : request.authorization = true → ∀ a ∈ s.visited, ∀ b ∈ s.visited, a.origin = b.origin

/-- The invariant holds before any response. -/
theorem Inv.start (request : Request) (url : Url) : Inv request (start url) := by
  simp only [Outbound.start]
  split
  · rename_i admitted
    refine ⟨by simp [Rules.standard], ?_, by simp, ?_⟩
    · intro other member
      simp only [List.mem_singleton] at member
      rw [member]; exact admitted
    · intro _ a ha b hb
      simp only [List.mem_singleton] at ha hb
      rw [ha, hb]
  · exact ⟨by simp, by simp, by simp, by simp⟩

/-- Every response preserves the invariant. -/
theorem Inv.step {request : Request} {s : State} (inv : Inv request s) (response : Response) :
    Inv request (step .standard request s response) := by
  obtain ⟨visited, result⟩ := s
  cases result with
  | some finished => simpa [Outbound.step] using inv
  | none =>
    cases visited with
    | nil => simpa [Outbound.step] using inv
    | cons current earlier =>
      have kept : ∀ outcome : Option Result, Inv request ⟨current :: earlier, outcome⟩ :=
        fun _ => ⟨inv.bounded, inv.admitted, inv.mutating, inv.pinned⟩
      simp only [Outbound.step]
      split
      · exact kept _
      · split
        · exact kept _
        · rename_i next _
          split
          · exact kept _
          · rename_i mayRedirect
            split
            · exact kept _
            · rename_i within
              split
              · exact kept _
              · rename_i nextAdmitted
                split
                · exact kept _
                · rename_i sameOrigin
                  simp [Rules.standard] at mayRedirect within sameOrigin
                  refine ⟨?_, ?_, ?_, ?_⟩
                  · have few : earlier.length < 5 := Nat.lt_of_not_le (of_decide_eq_false within)
                    simp only [List.length_cons, Rules.standard]; omega
                  · intro url member
                    rcases List.mem_cons.mp member with isNext | older
                    · rw [isNext]; exact nextAdmitted
                    · exact inv.admitted url older
                  · intro isMutating
                    rw [isMutating] at mayRedirect
                    simp at mayRedirect
                  · intro authenticated a ha b hb
                    have toCurrent : next.origin = current.origin := sameOrigin authenticated
                    have old := inv.pinned authenticated
                    have viaCurrent : ∀ url ∈ next :: current :: earlier,
                        url.origin = current.origin := by
                      intro url member
                      rcases List.mem_cons.mp member with isNext | older
                      · rw [isNext]; exact toCurrent
                      · exact old url older current (by simp)
                    rw [viaCurrent a ha, viaCurrent b hb]

/-- The invariant holds after any sequence of responses. -/
theorem Inv.run (request : Request) (url : Url) (responses : List Response) :
    Inv request (run .standard request url responses) := by
  have general : ∀ (s : State), Inv request s →
      Inv request (responses.foldl (Outbound.step .standard request) s) := by
    induction responses with
    | nil => intro s inv; exact inv
    | cons response rest ih => intro s inv; exact ih _ (inv.step response)
  exact general _ (Inv.start request url)

/-- Whatever the server answers, at most `maxRedirects + 1` requests are
sent: at most five redirects are followed. -/
theorem hops_bounded (request : Request) (url : Url) (responses : List Response) :
    (run .standard request url responses).visited.length ≤ 6 :=
  (Inv.run request url responses).bounded

/-- A request that is not a bodiless `GET` or `HEAD` is sent to at most one
URL: a write is never replayed to a redirect target. -/
theorem no_mutating_redirect {request : Request} (url : Url) (responses : List Response)
    (isMutating : request.mutating = true) :
    (run .standard request url responses).visited.length ≤ 1 :=
  (Inv.run request url responses).mutating isMutating

/-- Every URL an authenticated request is sent to has the same scheme, host,
and port: the credential never reaches another origin. -/
theorem no_authenticated_cross_origin {request : Request} (url : Url)
    (responses : List Response) (authenticated : request.authorization = true) :
    ∀ a ∈ (run .standard request url responses).visited,
      ∀ b ∈ (run .standard request url responses).visited, a.origin = b.origin :=
  (Inv.run request url responses).pinned authenticated

/-- Every URL requested, the first and every redirect target, is HTTPS,
carries no credentials or fragment, and is not a non-global literal
address. -/
theorem every_hop_admitted (request : Request) (url : Url) (responses : List Response) :
    ∀ sent ∈ (run .standard request url responses).visited,
      sent.scheme = .https ∧ sent.hasCredentials = false ∧ sent.hasFragment = false ∧
        sent.host.isGlobal = true :=
  fun sent member => admitUrl_spec ((Inv.run request url responses).admitted sent member)

/-- Once a result is recorded, later responses change nothing. -/
theorem finished_stays (rules : Rules) (request : Request) {s : State} {result : Result}
    (finished : s.result = some result) (response : Response) :
    step rules request s response = s := by
  obtain ⟨visited, current⟩ := s
  simp only at finished
  rw [finished]
  simp [step]

/-! ## Examples and counterexamples -/

/-- A public HTTPS URL on a host, with a path label. -/
def site (host path : Nat) : Url :=
  ⟨.https, .ipv4 [203, 0, 114, host], 443, false, false, path⟩

/-- A URL on a private address. -/
def internal : Url :=
  ⟨.https, .ipv4 [169, 254, 169, 254], 443, false, false, 0⟩

/-- A redirect to a URL. -/
def redirectTo (url : Url) : Response :=
  ⟨307, some url⟩

/-- Under the standard rules: a redirect is followed and the answer comes
from the target; the sixth redirect is refused; a redirect to a link-local
address is refused before any request is sent to it; a `304` is an answer,
not a redirect; and a first URL with credentials is never requested. -/
theorem standard_examples :
    (run .standard ⟨false, false⟩ (site 1 0) [redirectTo (site 2 0), ⟨200, none⟩]).result
        = some (.answered 200 (site 2 0)) ∧
      (run .standard ⟨false, false⟩ (site 1 0) (List.replicate 6 (redirectTo (site 1 0)))).result
        = some (.refused .tooManyRedirects) ∧
      run .standard ⟨false, false⟩ (site 1 0) [redirectTo internal]
        = ⟨[site 1 0], some (.refused .nonGlobalLiteral)⟩ ∧
      (run .standard ⟨false, false⟩ (site 1 0) [⟨304, none⟩]).result
        = some (.answered 304 (site 1 0)) ∧
      run .standard ⟨false, false⟩ { site 1 0 with hasCredentials := true } [⟨200, none⟩]
        = ⟨[], some (.refused .credentials)⟩ ∧
      (run .standard ⟨true, false⟩ (site 1 0) [redirectTo (site 2 0)]).result
        = some (.refused .mutatingRedirect) ∧
      (run .standard ⟨false, true⟩ (site 1 0) [redirectTo (site 2 0)]).result
        = some (.refused .authenticatedCrossOrigin) ∧
      (run .standard ⟨false, true⟩ (site 1 0) [redirectTo (site 1 9), ⟨200, none⟩]).result
        = some (.answered 200 (site 1 9)) := by
  decide

namespace Weak

/-- Without the mutating rule a `POST` that is redirected is sent again, to
the host the server chose. -/
theorem replays_write :
    (run ⟨5, true, false, true⟩ ⟨true, false⟩ (site 1 0) [redirectTo (site 2 0)]).visited
      = [site 2 0, site 1 0] := by
  decide

/-- Without the origin rule an authenticated request follows a redirect to
another origin, carrying its credential there. -/
theorem leaks_credential :
    (run ⟨5, true, true, false⟩ ⟨false, true⟩ (site 1 0) [redirectTo (site 2 0)]).visited
      = [site 2 0, site 1 0] ∧ (site 2 0).origin ≠ (site 1 0).origin := by
  decide

/-- Without the bound, twenty redirects are twenty-one requests. -/
theorem unbounded :
    (run ⟨5, false, true, true⟩ ⟨false, false⟩ (site 1 0)
      (List.replicate 20 (redirectTo (site 1 0)))).visited.length = 21 := by
  decide

end Weak

end Hub.Delivery.Outbound
