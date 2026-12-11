import Terrane.Authz

/-!
# What a token discloses

`Terrane.Domains` says what a caller with a set of readable domains is told,
and `Terrane.Authz` says what a token allows. This module joins them: the
gateway takes the readable set from the token (`Token.readable`) and appends a
WAL catalog root only when the token allows the write on `wal/<writerId>` and
the reference check passes on the store as that token sees it (`appendWal`).

Two consequences follow. A token learns nothing about a domain it holds no
read grant in: no answer to any catalog query changes when such a domain
changes, and this includes whether a WAL append is accepted. And a WAL root a
token appends in domain D names only objects held by D or by `public`, so no
token, whatever it may read, can make a catalog entry in one domain depend on
another private domain.

Theorems:

* `observe_agree`: stores that agree on a token's readable domains answer
  every catalog query of that token alike.
* `observe_no_grant`, `observe_unreadable`: whatever a domain the token has
  no read grant in holds, no answer changes.
* `observe_attenuated`: a domain hidden from a token is hidden from every
  token cut from it.
* `appendWal_authorized`: a WAL root is appended only for an allowed write
  verb (`.commit` or `.tag`) on `wal/<writerId>` in a readable domain.
* `appendWal_readOnly_refused`, `appendWal_fork_refused`: `.read` and `.fork`
  verbs are unconditionally refused by `appendWal`.
* `appendWal_closed`: every object reachable from an appended WAL root is
  held by its domain or by `public`.
* `appendWal_step`, `appendWal_sound`: an accepted WAL append is a step of
  the domain model and preserves `Domains.Sound`.
* `appendWal_unreadable`, `appendWal_unreadable_update`: no WAL append
  happens in a domain the token cannot read, and updating any unreadable
  domain never changes whether a WAL append is accepted.
-/

namespace Terrane.Authz

open Terrane.Domains

variable {children : Digest → List Digest} {scheme : Scheme} {issuers : List Key} {now : Nat}

/-- What the gateway tells the holder of a token: the observation of a
caller whose readable domains are the token's. -/
def Token.observe (children : Digest → List Digest) (fuel : Nat) (token : Token) (s : Store)
    (query : Query) : Answer :=
  Domains.observe children fuel token.readable s query

/-- Stores that agree on every domain a token can read give that token the
same answer to every catalog query. -/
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

/-- A WAL catalog append through the gateway for writer `writerId` in domain
`d`. The append happens when `verb` is a write verb (`.commit` or `.tag`),
`authorize` permits `⟨d, some (walRefPath writerId), verb⟩`, and the target's
closure resolves in the domains the token can read; otherwise nothing changes
and the answer is `none`. -/
def appendWal (scheme : Scheme) (issuers : List Key) (now : Nat)
    (children : Digest → List Digest) (fuel : Nat) (token : Token) (possession : Signature)
    (s : Store) (d : Domain) (writerId : Bytes) (verb : Verb) (root : CatalogRoot) : Option Store :=
  if (verb = .commit ∨ verb = .tag) ∧
      authorize scheme issuers now token ⟨d, some (walRefPath writerId), verb⟩ possession = true ∧
      token.observe children fuel s (.publish d root.target) = .accepted true then
    some (s.appendWal d root)
  else none

variable {fuel : Nat} {token : Token} {possession : Signature} {s t : Store} {d : Domain}
  {writerId : Bytes} {verb : Verb} {root : CatalogRoot}

/-- What a successful WAL append did and why it was allowed. -/
theorem appendWal_some
    (wrote : appendWal scheme issuers now children fuel token possession s d writerId verb
      root = some t) :
    (verb = .commit ∨ verb = .tag) ∧
      authorize scheme issuers now token ⟨d, some (walRefPath writerId), verb⟩ possession = true ∧
      token.observe children fuel s (.publish d root.target) = .accepted true ∧
      t = s.appendWal d root := by
  unfold appendWal at wrote
  split at wrote
  · next passed => exact ⟨passed.1, passed.2.1, passed.2.2, (Option.some.inj wrote).symm⟩
  · cases wrote

/-- A WAL root is appended only for an allowed write verb (`.commit` or `.tag`),
in a domain the token can read. -/
theorem appendWal_authorized
    (wrote : appendWal scheme issuers now children fuel token possession s d writerId verb
      root = some t) :
    (verb = .commit ∨ verb = .tag) ∧
      authorize scheme issuers now token ⟨d, some (walRefPath writerId), verb⟩ possession = true ∧
      d ∈ token.readable := by
  obtain ⟨hVerb, allowed, accepted, -⟩ := appendWal_some wrote
  refine ⟨hVerb, allowed, Classical.byContradiction fun hidden => ?_⟩
  rw [Token.observe, Domains.publish_unreadable fuel s hidden root.target] at accepted
  simp at accepted

/-- A `.read` request can never append a WAL root through `appendWal`. -/
theorem appendWal_readOnly_refused :
    appendWal scheme issuers now children fuel token possession s d writerId .read root =
      none := by
  simp [appendWal]

/-- A `.fork` request can never append a WAL root through `appendWal`. -/
theorem appendWal_fork_refused :
    appendWal scheme issuers now children fuel token possession s d writerId .fork root =
      none := by
  simp [appendWal]

/-- Every object reachable from a WAL root appended in domain `d` is held by
`d` or by `public`, before the append and after it. A token that reads several
private domains still cannot publish an entry spanning two of them. -/
theorem appendWal_closed
    (wrote : appendWal scheme issuers now children fuel token possession s d writerId verb
      root = some t)
    {x : Digest} (reach : Reach children root.target x) :
    ((s d).holds x = true ∨ (s .public).holds x = true) ∧
      ((t d).holds x = true ∨ (t .public).holds x = true) := by
  obtain ⟨-, -, accepted, rfl⟩ := appendWal_some wrote
  have seen := Domains.publish_resolved fuel s accepted reach
  simp only [Store.visible, Bool.or_eq_true] at seen
  exact ⟨seen, by simpa [appendWal_holds] using seen⟩

/-- A WAL append through the gateway is a step of the domain model. -/
theorem appendWal_step
    (wrote : appendWal scheme issuers now children fuel token possession s d writerId verb
      root = some t) :
    Step children s t := by
  obtain ⟨-, -, accepted, rfl⟩ := appendWal_some wrote
  exact Domains.publish_step fuel s root accepted

/-- A WAL append through the gateway preserves the reference rule, so with
`Domains.public_closed` a public catalog tree is complete within `public`
whatever tokens wrote the store. -/
theorem appendWal_sound
    (wrote : appendWal scheme issuers now children fuel token possession s d writerId verb
      root = some t)
    (sound : Sound children s) : Sound children t :=
  (appendWal_step wrote).sound sound

/-- No WAL append happens in a domain the token cannot read. -/
theorem appendWal_unreadable (hidden : d ∉ token.readable) :
    appendWal scheme issuers now children fuel token possession s d writerId verb root =
      none := by
  simp [appendWal, Token.observe, Domains.publish_unreadable fuel s hidden root.target]

/-- Non-interference for WAL appends: updating an unreadable domain `d'` never
changes whether `appendWal` accepts or refuses a write. -/
theorem appendWal_unreadable_update {d' : Domain} (hidden : d' ∉ token.readable) (shelf : Shelf) :
    (appendWal scheme issuers now children fuel token possession (s.update d' shelf)
        d writerId verb root).isSome =
      (appendWal scheme issuers now children fuel token possession s
        d writerId verb root).isSome := by
  have hObs : token.observe children fuel (s.update d' shelf) (.publish d root.target) =
      token.observe children fuel s (.publish d root.target) :=
    observe_unreadable fuel token s hidden shelf (.publish d root.target)
  simp only [appendWal, hObs]
  split <;> rfl

end Terrane.Authz
