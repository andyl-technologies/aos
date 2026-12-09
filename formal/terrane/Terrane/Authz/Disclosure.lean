import Terrane.Authz

/-!
# What a token discloses

`Terrane.Domains` says what a caller with a set of readable domains is told,
and `Terrane.Authz` says what a token allows. This module joins them: the
gateway takes the readable set from the token (`Token.readable`) and writes a
ref only when the token allows the write and the reference check passes on
the store as that token sees it (`writeRef`).

Two consequences follow. A token learns nothing about a domain it holds no
read grant in: no answer to any query changes when such a domain changes, and
this includes whether a ref write is accepted. And a ref a token writes in
domain D names only objects held by D or by `public`, so no token, whatever
it may read, can make a tree in one domain depend on another private domain.

An implementer must: compute the readable domains from the verified token
before answering anything; run the reference check of a ref write against
those domains only; refuse the write when either the token or the check
refuses, with the same answer.

Theorems:

* `observe_agree`: stores that agree on a token's readable domains answer
  every query of that token alike.
* `observe_no_grant`, `observe_unreadable`: whatever a domain the token has
  no read grant in holds, no answer changes.
* `observe_attenuated`: a domain hidden from a token is hidden from every
  token cut from it.
* `writeRef_authorized`: a ref is written only for an allowed write verb
  (`.commit` or `.tag`) in a readable domain.
* `writeRef_readOnly_refused`, `writeRef_fork_refused`: `.read` and `.fork`
  verbs are unconditionally refused by `writeRef`.
* `writeRef_closed`: every object of the written commit is held by the ref's
  domain or by `public`.
* `writeRef_step`, `writeRef_sound`: a write is a step of the domain model
  and keeps the reference rule.
* `writeRef_unreadable`, `writeRef_unreadable_update`: no write happens in a
  domain the token cannot read, and updating any unreadable domain never
  changes whether a ref write is accepted.
-/

namespace Terrane.Authz

open Terrane.Domains

variable {children : Digest → List Digest} {scheme : Scheme} {issuers : List Key} {now : Nat}
  {epochs : Domain → Path → Nat}

/-- What the gateway tells the holder of a token: the observation of a
caller whose readable domains are the token's. -/
def Token.observe (children : Digest → List Digest) (fuel : Nat) (token : Token) (s : Store)
    (query : Query) : Answer :=
  Domains.observe children fuel token.readable s query

/-- Stores that agree on every domain a token can read give that token the
same answer to every query. -/
theorem observe_agree (fuel : Nat) (token : Token) {s t : Store}
    (agree : ∀ d, d ∈ token.readable → s d = t d) (query : Query) :
    token.observe children fuel s query = token.observe children fuel t query :=
  Domains.observe_agree fuel agree query

/-- Whatever a domain the token cannot read holds, no answer to the token
changes. -/
theorem observe_unreadable (fuel : Nat) (token : Token) (s : Store) {d : Domain}
    (hidden : d ∉ token.readable) (shelf : Shelf) (query : Query) :
    token.observe children fuel (s.update d shelf) query = token.observe children fuel s query :=
  Domains.observe_hidden fuel s hidden shelf query

/-- A token reveals nothing about a domain none of its grants names: replace
everything that domain holds and every answer stays the same. -/
theorem observe_no_grant (fuel : Nat) (token : Token) (s : Store) {d : Domain}
    (unnamed : ∀ grant, grant ∈ token.root.grants → grant.domain ≠ d) (shelf : Shelf)
    (query : Query) :
    token.observe children fuel (s.update d shelf) query = token.observe children fuel s query :=
  observe_unreadable fuel token s (readable_no_grant unnamed) shelf query

/-- A domain hidden from a token stays hidden from every token cut from it. -/
theorem observe_attenuated (fuel : Nat) (token : Token) (block : Block) (signature : Signature)
    (s : Store) {d : Domain} (hidden : d ∉ token.readable) (shelf : Shelf) (query : Query) :
    (token.append block signature).observe children fuel (s.update d shelf) query =
      (token.append block signature).observe children fuel s query :=
  observe_unreadable fuel _ s (fun readable => hidden (readable_append readable)) shelf query

/-- A ref write through the gateway. `verb` is `commit` for a branch or job
ref and `tag` for a tag. The write happens when the token allows the request
and the reference check passes on what the token can read; otherwise nothing
changes and the answer is `none`. Compare-and-swap of the ref's record is a
further condition, specified with refs. -/
def writeRef (scheme : Scheme) (issuers : List Key) (now : Nat) (epochs : Domain → Path → Nat)
    (children : Digest → List Digest) (fuel : Nat) (token : Token) (possession : Signature)
    (s : Store) (d : Domain) (name : Path) (verb : Verb) (commit : Digest) : Option Store :=
  if (verb = .commit ∨ verb = .tag) ∧
      authorize scheme issuers now epochs token ⟨d, some name, verb⟩ possession = true ∧
      token.observe children fuel s (.publish d commit) = .accepted true then
    some (s.setRef d name commit)
  else none

variable {fuel : Nat} {token : Token} {possession : Signature} {s t : Store} {d : Domain}
  {name : Path} {verb : Verb} {commit : Digest}

/-- What a successful write did and why it was allowed. -/
theorem writeRef_some
    (wrote : writeRef scheme issuers now epochs children fuel token possession s d name verb
      commit = some t) :
    (verb = .commit ∨ verb = .tag) ∧
      authorize scheme issuers now epochs token ⟨d, some name, verb⟩ possession = true ∧
      token.observe children fuel s (.publish d commit) = .accepted true ∧
      t = s.setRef d name commit := by
  unfold writeRef at wrote
  split at wrote
  · next passed => exact ⟨passed.1, passed.2.1, passed.2.2, (Option.some.inj wrote).symm⟩
  · cases wrote

/-- A ref is written only for an allowed write verb (`.commit` or `.tag`), in
a domain the token can read. -/
theorem writeRef_authorized
    (wrote : writeRef scheme issuers now epochs children fuel token possession s d name verb
      commit = some t) :
    (verb = .commit ∨ verb = .tag) ∧
      authorize scheme issuers now epochs token ⟨d, some name, verb⟩ possession = true ∧
      d ∈ token.readable := by
  obtain ⟨hVerb, allowed, accepted, -⟩ := writeRef_some wrote
  refine ⟨hVerb, allowed, Classical.byContradiction fun hidden => ?_⟩
  rw [Token.observe, Domains.publish_unreadable fuel s hidden commit] at accepted
  simp at accepted

/-- A `.read` request can never mutate a ref through `writeRef`. -/
theorem writeRef_readOnly_refused :
    writeRef scheme issuers now epochs children fuel token possession s d name .read commit =
      none := by
  simp [writeRef]

/-- A `.fork` request can never mutate a ref through `writeRef`. -/
theorem writeRef_fork_refused :
    writeRef scheme issuers now epochs children fuel token possession s d name .fork commit =
      none := by
  simp [writeRef]

/-- Every object of a commit written to a ref of domain `d` is held by `d`
or by `public`, before the write and after it. A token that reads several
private domains still cannot write a tree that spans two of them. -/
theorem writeRef_closed
    (wrote : writeRef scheme issuers now epochs children fuel token possession s d name verb
      commit = some t)
    {x : Digest} (reach : Reach children commit x) :
    ((s d).holds x = true ∨ (s .public).holds x = true) ∧
      ((t d).holds x = true ∨ (t .public).holds x = true) := by
  obtain ⟨-, -, accepted, rfl⟩ := writeRef_some wrote
  have seen := Domains.publish_resolved fuel s accepted reach
  simp only [Store.visible, Bool.or_eq_true] at seen
  exact ⟨seen, by simpa [setRef_holds] using seen⟩

/-- A write through the gateway is a step of the domain model. -/
theorem writeRef_step
    (wrote : writeRef scheme issuers now epochs children fuel token possession s d name verb
      commit = some t) :
    Step children s t := by
  obtain ⟨-, -, accepted, rfl⟩ := writeRef_some wrote
  exact Domains.publish_step fuel s name accepted

/-- A write through the gateway keeps the reference rule, so with
`Domains.public_closed` a public tree is complete within `public` whatever
tokens wrote the store. -/
theorem writeRef_sound
    (wrote : writeRef scheme issuers now epochs children fuel token possession s d name verb
      commit = some t)
    (sound : Sound children s) : Sound children t :=
  (writeRef_step wrote).sound sound

/-- No write happens in a domain the token cannot read. -/
theorem writeRef_unreadable (hidden : d ∉ token.readable) :
    writeRef scheme issuers now epochs children fuel token possession s d name verb commit =
      none := by
  simp [writeRef, Token.observe, Domains.publish_unreadable fuel s hidden commit]

/-- Non-interference for ref writes: updating an unreadable domain `d'` (and
even replacing `epochs` on unreadable domains) never changes whether `writeRef`
accepts or refuses a ref write. -/
theorem writeRef_unreadable_update {d' : Domain} (hidden : d' ∉ token.readable) (shelf : Shelf)
    {epochs' : Domain → Path → Nat} (hEpAgree : ∀ r ∈ token.readable, epochs' r = epochs r) :
    (writeRef scheme issuers now epochs' children fuel token possession (s.update d' shelf)
        d name verb commit).isSome =
      (writeRef scheme issuers now epochs children fuel token possession s
        d name verb commit).isSome := by
  by_cases hRead : d ∈ token.readable
  · have hObs : token.observe children fuel (s.update d' shelf) (.publish d commit) =
        token.observe children fuel s (.publish d commit) :=
      observe_unreadable fuel token s hidden shelf (.publish d commit)
    have hCav : ∀ c : Caveat, c.holds now epochs' ⟨d, some name, verb⟩ =
        c.holds now epochs ⟨d, some name, verb⟩ := by
      intro c
      cases c <;> simp [Caveat.holds, hEpAgree d hRead]
    have hAuth : authorize scheme issuers now epochs' token ⟨d, some name, verb⟩ possession =
        authorize scheme issuers now epochs token ⟨d, some name, verb⟩ possession := by
      simp [authorize, Scope.permits, hCav]
    simp only [writeRef, hObs, hAuth]
    split <;> rfl
  · rw [writeRef_unreadable hRead, writeRef_unreadable hRead]

end Terrane.Authz
