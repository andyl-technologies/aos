import Terrane.Domains

/-!
# Authorization

The gateway decides every request from a token the caller presents and four
facts of its own: the configured issuer keys, the clock, the epoch of each
ref, and the request. It keeps no session and looks nothing else up.

A token is a chain of signed blocks. The first, the authority block, is
signed by an issuer key and states a subject, grants, an expiry, and the
public key of its holder. Each later block is signed by the holder of the
block before it and names the next holder. Whoever holds a token can extend
it for someone else without asking the issuer. A block states its own grants
and caveats, and a request must satisfy every block, so a new block can only
narrow what the token allows: nothing a block says is checked against the
blocks before it, because nothing it says can add to them.

A request is signed with the private key of the last holder, over the last
block's signature and the request. A token alone is therefore not enough to
act: one copied from a log or read out of a commit authorizes nothing.
Commits are signed with the same key and record only the token's identifier
and subject.

A grant is a domain, a ref-name pattern, and verbs. The verbs are `read`,
`fork`, `commit`, `tag`, and `admin`. `commit` and `fork` each imply `read`
(writing or forking a branch exposes its content), and `admin` implies every
verb. A fork is two requests: `fork` on the source ref and `commit` on the
new ref. A request with no ref asks for the domain's objects: reading packs
and indexes with `read`, uploading packs with `commit`. Objects are not
divided by ref. Whoever may read one ref of a domain may fetch any object of
that domain by identifier; content is separated by domain, never by ref.

A pattern is a list of components, each a literal name or `*` (exactly one
component), optionally ending in `**` (any number of further components,
none included). A caveat is `before time`, `ref pattern`, or
`epoch ref n`. The epoch caveat holds only while the named ref, in the
request's domain, has epoch `n`; an administrator who raises a ref's epoch
cuts off every token fenced on the old value at once.

The decision is `authorize`. It allows a request exactly when the chain
verifies, the possession signature verifies, the clock is before the expiry,
every block has a grant covering the request, and every caveat holds
(`authorize_iff`). A refused read is answered exactly like a read of a ref
that does not exist, so a caller cannot probe for names it may not see.

The signature scheme and the canonical encoding are parameters (`Scheme`).
What each signature covers is fixed here by `Preimage`. No theorem assumes
anything about the scheme except `authorize_issued`, which states
unforgeability and an injective encoding as hypotheses.

An implementer must: verify the whole chain before reading any grant; verify
the possession signature against the last holder key on every request; apply
every block's grants and caveats, never only the last block's; answer a
refused read as absent; treat the request encoding as covering everything
the gateway acts on. Freshness of a signed request (a nonce or a signed
time) belongs to that encoding and is not modeled here.

Theorems:

* `Verb.implies_refl`, `Verb.implies_trans`, `mem_closure`,
  `permits_closure`: implication is a preorder and `closure` is its closure.
* `commit_implies_read`, `fork_implies_read`, `admin_implies_all`,
  `fork_never_commits`, `Scope.permits_weaker`: the verb rules.
* `exact_covers`, `everything_covers`, `covers_subtree`: what patterns cover.
* `Scope.permits_meet`: a meet allows exactly what both sides allow.
* `chainOk_iff`: a chain verifies exactly when every block is signed by the
  holder before it.
* `authorize_iff`: the decision, spelled out.
* `authorize_append`, `attenuation_monotone`: appending a block never widens
  what a token allows.
* `unverified_refused`, `broken_link_refused`: a token whose chain fails
  anywhere authorizes nothing.
* `possession_required`: without the last holder's signature a request is
  refused, whatever the token.
* `refused_by_block`, `expired_refused`, `epoch_bump_refuses`: one failing
  block, a passed expiry, or a raised epoch refuses the request.
* `authorize_issued`: under unforgeability, an allowed request rests on an
  authority block an issuer really signed.
* `job_cannot_advance_baseline`, `job_reads_baseline`,
  `job_commits_branch`, `job_expired`: the CI job token.
* `refused_as_absent`, `readRef_agree`: a refused read is an absent ref, and
  reads reveal nothing about refs the token does not cover.
* `Token.id_append`, `Token.id_inj`: the identifier names the authority
  block and survives attenuation.
-/

namespace Terrane.Authz

open Terrane.Domains (Domain)

/-- A public key, as the bytes the signature scheme defines. -/
abbrev Key := Bytes

/-- A signature, as the bytes the signature scheme defines. -/
abbrev Signature := Bytes

/-! ## Verbs -/

/-- What a grant lets its holder do to a ref. -/
inductive Verb where
  /-- Read the ref and the content it names. -/
  | read
  /-- Create a new ref at the commit this ref names. -/
  | fork
  /-- Create, advance, or delete the ref. -/
  | commit
  /-- Create the ref once, as a tag. -/
  | tag
  /-- Everything, including raising the ref's epoch. -/
  | admin
  deriving DecidableEq, Repr

/-- Whether holding `held` is enough for a request that needs `wanted`. -/
def Verb.implies : Verb → Verb → Bool
  | .admin, _ => true
  | .commit, .read => true
  | .fork, .read => true
  | held, wanted => decide (held = wanted)

/-- Every verb. -/
def Verb.all : List Verb := [.read, .fork, .commit, .tag, .admin]

/-- Whether a grant's verbs are enough for a request that needs `wanted`. -/
def permits (verbs : List Verb) (wanted : Verb) : Bool :=
  verbs.any fun held => held.implies wanted

/-- The verbs a list of verbs is enough for. -/
def closure (verbs : List Verb) : List Verb :=
  Verb.all.filter (permits verbs)

/-- Every verb implies itself. -/
theorem Verb.implies_refl (verb : Verb) : verb.implies verb = true := by
  cases verb <;> rfl

/-- Implication composes. -/
theorem Verb.implies_trans {a b c : Verb} (first : a.implies b = true)
    (second : b.implies c = true) : a.implies c = true := by
  cases a <;> cases b <;> cases c <;> first | rfl | exact absurd first (by decide) |
    exact absurd second (by decide)

/-- `commit` implies `read`. -/
theorem commit_implies_read : Verb.commit.implies .read = true := rfl

/-- `fork` implies `read`. -/
theorem fork_implies_read : Verb.fork.implies .read = true := rfl

/-- `admin` implies every verb. -/
theorem admin_implies_all (verb : Verb) : Verb.admin.implies verb = true := rfl

/-- The closure holds exactly the verbs some listed verb implies. -/
theorem mem_closure (verbs : List Verb) (verb : Verb) :
    verb ∈ closure verbs ↔ ∃ held, held ∈ verbs ∧ held.implies verb = true := by
  have listed : verb ∈ Verb.all := by cases verb <;> simp [Verb.all]
  simp [closure, permits, listed]

/-- Closing twice adds nothing: the closure permits exactly what the verbs
permit. -/
theorem permits_closure (verbs : List Verb) (verb : Verb) :
    permits (closure verbs) verb = permits verbs verb := by
  rw [Bool.eq_iff_iff]
  simp only [permits, List.any_eq_true, mem_closure]
  constructor
  · rintro ⟨mid, ⟨held, isHeld, first⟩, second⟩
    exact ⟨held, isHeld, Verb.implies_trans first second⟩
  · rintro ⟨held, isHeld, enough⟩
    exact ⟨verb, ⟨held, isHeld, enough⟩, verb.implies_refl⟩

/-- Verbs that are enough for a request are enough for any request the
requested verb implies. -/
theorem permits_weaker {verbs : List Verb} {wanted weaker : Verb}
    (enough : permits verbs wanted = true) (implied : wanted.implies weaker = true) :
    permits verbs weaker = true := by
  simp only [permits, List.any_eq_true] at enough ⊢
  obtain ⟨held, isHeld, first⟩ := enough
  exact ⟨held, isHeld, Verb.implies_trans first implied⟩

/-! ## Patterns -/

/-- One component of a pattern. -/
inductive Segment where
  /-- Exactly this component. -/
  | literal (name : Bytes)
  /-- Any one component, written `*`. -/
  | any
  deriving DecidableEq, Repr

/-- A ref-name pattern. -/
structure Pattern where
  /-- The leading components, matched one for one. -/
  segments : List Segment
  /-- Whether the pattern ends in `**` and so covers every name that
  continues past `segments`. -/
  rest : Bool
  deriving DecidableEq, Repr

/-- Whether a segment accepts a component. -/
def Segment.admits : Segment → Bytes → Bool
  | .literal name, component => decide (component = name)
  | .any, _ => true

/-- Whether segments, followed by `**` when `rest` is set, cover a name. -/
def coversFrom (rest : Bool) : List Segment → Path → Bool
  | [], name => rest || name.isEmpty
  | _ :: _, [] => false
  | segment :: segments, component :: name =>
    segment.admits component && coversFrom rest segments name

/-- Whether a pattern covers a ref name. The matcher is total: every pattern
and every name give an answer. -/
def Pattern.covers (pattern : Pattern) (name : Path) : Bool :=
  coversFrom pattern.rest pattern.segments name

/-- The pattern that covers one name. -/
def Pattern.exact (name : Path) : Pattern :=
  ⟨name.map .literal, false⟩

/-- The pattern `**`, which covers every name. -/
def Pattern.everything : Pattern := ⟨[], true⟩

/-- The components of a `/`-separated text. There is always at least one,
and a component is empty where two separators meet or the text is empty. -/
def components : Bytes → List Bytes
  | [] => [[]]
  | byte :: rest =>
    if byte = 0x2F then [] :: components rest
    else
      match components rest with
      | [] => [[byte]]
      | head :: tail => (byte :: head) :: tail

/-- One component of a pattern's text: `*`, or a valid name taken literally.
`**` is not a segment. -/
def parseSegment (component : Bytes) : Option Segment :=
  if component = [0x2A] then some .any
  else if component = [0x2A, 0x2A] then none
  else if validName component then some (.literal component)
  else none

/-- A pattern from its components. `**` is accepted in the final position
only. -/
def parseSegments : List Bytes → Option Pattern
  | [] => none
  | [component] =>
    if component = [0x2A, 0x2A] then some ⟨[], true⟩
    else (parseSegment component).map fun segment => ⟨[segment], false⟩
  | component :: more =>
    match parseSegment component, parseSegments more with
    | some segment, some pattern => some { pattern with segments := segment :: pattern.segments }
    | _, _ => none

/-- A pattern from its text, such as `heads/pr/*` or `heads/**`, or `none`
when the text is not a pattern. -/
def Pattern.parse (text : Bytes) : Option Pattern :=
  parseSegments (components text)

/-- An exact pattern covers its own name and no other. -/
theorem exact_covers (name other : Path) :
    (Pattern.exact name).covers other = decide (other = name) := by
  simp only [Pattern.exact, Pattern.covers]
  induction name generalizing other with
  | nil => cases other <;> simp [coversFrom]
  | cons head tail ih => cases other <;> simp [coversFrom, Segment.admits, ih]

/-- `**` covers every name. -/
theorem everything_covers (name : Path) : Pattern.everything.covers name = true := rfl

/-- A pattern ending in `**` that covers a name covers everything under it. -/
theorem covers_subtree {pattern : Pattern} (isOpen : pattern.rest = true) {name : Path}
    (covered : pattern.covers name = true) (more : Path) :
    pattern.covers (name ++ more) = true := by
  obtain ⟨segments, rest⟩ := pattern
  simp only [Pattern.covers] at isOpen covered ⊢
  subst isOpen
  induction segments generalizing name with
  | nil => simp [coversFrom]
  | cons segment segments ih =>
    cases name with
    | nil => simp [coversFrom] at covered
    | cons component name =>
      simp only [coversFrom, Bool.and_eq_true, List.cons_append] at covered ⊢
      exact ⟨covered.1, ih covered.2⟩

/-! ## Grants, caveats, requests -/

/-- Permission to use some verbs on the refs of one domain that a pattern
covers. -/
structure Grant where
  /-- The domain the refs live in. -/
  domain : Domain
  /-- The ref names the grant covers. -/
  pattern : Pattern
  /-- The verbs granted. -/
  verbs : List Verb
  deriving DecidableEq, Repr

/-- A condition a block adds to every request made with the token. -/
inductive Caveat where
  /-- The clock is earlier than `time`. -/
  | before (time : Nat)
  /-- The request's ref, when it has one, is covered by the pattern. -/
  | ref (pattern : Pattern)
  /-- The ref `name`, in the request's domain, has exactly the epoch `value`. -/
  | epoch (name : Path) (value : Nat)
  deriving DecidableEq, Repr

/-- One thing a caller asks to do. An operation that touches two refs, such
as a fork, is two requests, and both must be allowed. -/
structure Request where
  /-- The domain the request is about. -/
  domain : Domain
  /-- The ref the request is about, or `none` when it is about the domain's
  objects (packs, indexes, `has`, presigned URLs). -/
  ref : Option Path
  /-- What the request needs. -/
  verb : Verb
  deriving DecidableEq, Repr

/-- Whether a pattern covers a request's ref. A request for a domain's
objects names no ref and is covered by every pattern. -/
def refCovered (pattern : Pattern) : Option Path → Bool
  | none => true
  | some name => pattern.covers name

/-- Whether a grant covers a request: the same domain, verbs that are
enough, and a pattern that covers the ref. -/
def Grant.covers (grant : Grant) (request : Request) : Bool :=
  decide (grant.domain = request.domain) && permits grant.verbs request.verb &&
    refCovered grant.pattern request.ref

/-- Whether a caveat holds for a request, given the clock and the epoch of
every ref. -/
def Caveat.holds (now : Nat) (epochs : Domain → Path → Nat) (request : Request) : Caveat → Bool
  | .before time => decide (now < time)
  | .ref pattern => refCovered pattern request.ref
  | .epoch name value => decide (epochs request.domain name = value)

/-- A grant whose verbs are only `fork` and `read` covers no `commit`
request: being allowed to fork a ref never lets its holder advance it. -/
theorem fork_never_commits (grant : Grant)
    (only : ∀ verb, verb ∈ grant.verbs → verb = .fork ∨ verb = .read) (domain : Domain)
    (ref : Option Path) : grant.covers ⟨domain, ref, .commit⟩ = false := by
  have none : permits grant.verbs .commit = false := by
    simp only [permits, List.any_eq_false]
    intro held isHeld
    rcases only held isHeld with rfl | rfl <;> simp [Verb.implies]
  simp [Grant.covers, none]

/-! ## Blocks and tokens -/

/-- The authority block: the first block of a token. -/
structure RootBlock where
  /-- Who the token was issued to, as text for logs and commit records. It
  takes no part in the decision. -/
  subject : Bytes
  /-- What the token allows at most. -/
  grants : List Grant
  /-- The token is valid while the clock is earlier than this. -/
  expiry : Nat
  /-- The public key of the token's first holder. -/
  holder : Key
  deriving DecidableEq, Repr

/-- An attenuation block. -/
structure Block where
  /-- What the token allows from this block on. A request must be covered by
  one of these and by a grant of every other block. -/
  grants : List Grant
  /-- Further conditions on every request. -/
  caveats : List Caveat
  /-- The public key of the holder the token is handed to. -/
  holder : Key
  deriving DecidableEq, Repr

/-- An attenuation block with its signature. -/
structure Link where
  /-- The block. -/
  block : Block
  /-- The signature of the previous block's holder over this block. -/
  signature : Signature
  deriving DecidableEq, Repr

/-- A token. -/
structure Token where
  /-- The authority block. -/
  root : RootBlock
  /-- An issuer's signature over the authority block. -/
  signature : Signature
  /-- The attenuation blocks, oldest first. -/
  links : List Link
  deriving DecidableEq, Repr

/-- What a signature covers. Each signature after the first covers the
signature before it, so a block cannot be moved to another token and a
request cannot be moved to another chain. -/
inductive Preimage where
  /-- The authority block, signed by an issuer. -/
  | root (block : RootBlock)
  /-- An attenuation block and the signature of the block before it, signed
  by that block's holder. -/
  | block (previous : Signature) (block : Block)
  /-- A request and the signature of the token's last block, signed by the
  last holder. -/
  | request (previous : Signature) (request : Request)
  deriving DecidableEq, Repr

/-- The signature scheme and the canonical encoding, both supplied from
outside this module. -/
structure Scheme where
  /-- Whether `signature` is a signature of `message` under `key`. -/
  verify : Key → Bytes → Signature → Bool
  /-- The bytes that are signed for a preimage. -/
  encode : Preimage → Bytes

/-- The token with one more block. Its signature must be made by the present
holder for the result to verify. -/
def Token.append (token : Token) (block : Block) (signature : Signature) : Token :=
  { token with links := token.links ++ [⟨block, signature⟩] }

/-- The token's identifier: the digest of the authority block. It is what a
commit records. -/
def Token.id (hash : Hash) (scheme : Scheme) (token : Token) : Digest :=
  hash .token (scheme.encode (.root token.root))

/-! ## Scope: what a token allows -/

/-- What a token allows, apart from its signatures: a request must be
covered by a grant of every layer and satisfy every caveat. -/
structure Scope where
  /-- One list of grants per block. -/
  layers : List (List Grant)
  /-- The caveats of every block. -/
  caveats : List Caveat

/-- The meet of two scopes: the requests both allow. -/
def Scope.meet (a b : Scope) : Scope :=
  ⟨a.layers ++ b.layers, a.caveats ++ b.caveats⟩

/-- Whether a scope allows a request at a given time and ref epochs. -/
def Scope.permits (now : Nat) (epochs : Domain → Path → Nat) (scope : Scope)
    (request : Request) : Bool :=
  (scope.layers.all fun grants => grants.any fun grant => grant.covers request) &&
    scope.caveats.all fun caveat => caveat.holds now epochs request

/-- The scope of the authority block. Its expiry is a `before` caveat. -/
def RootBlock.scope (block : RootBlock) : Scope :=
  ⟨[block.grants], [.before block.expiry]⟩

/-- The scope of an attenuation block. -/
def Block.scope (block : Block) : Scope :=
  ⟨[block.grants], block.caveats⟩

/-- The scope of a token: the meet of the scopes of all its blocks. -/
def Token.scope (token : Token) : Scope :=
  token.links.foldl (fun scope link => scope.meet link.block.scope) token.root.scope

variable {now : Nat} {epochs : Domain → Path → Nat}

/-- A meet allows exactly the requests both sides allow. -/
theorem Scope.permits_meet (a b : Scope) (request : Request) :
    (a.meet b).permits now epochs request =
      (a.permits now epochs request && b.permits now epochs request) := by
  simp only [Scope.permits, Scope.meet, List.all_append]
  generalize (a.layers.all _) = p
  generalize (b.layers.all _) = q
  generalize (a.caveats.all _) = r
  generalize (b.caveats.all _) = t
  cases p <;> cases q <;> cases r <;> cases t <;> rfl

/-- A scope that allows a request allows the same request with any verb the
requested verb implies. In particular what may be committed or forked may be
read. -/
theorem Scope.permits_weaker {scope : Scope} {domain : Domain} {ref : Option Path}
    {wanted weaker : Verb} (implied : wanted.implies weaker = true)
    (allowed : scope.permits now epochs ⟨domain, ref, wanted⟩ = true) :
    scope.permits now epochs ⟨domain, ref, weaker⟩ = true := by
  simp only [Scope.permits, Bool.and_eq_true, List.all_eq_true, List.any_eq_true, Grant.covers,
    decide_eq_true_eq] at allowed ⊢
  refine ⟨fun grants layer => ?_, fun caveat listed => ?_⟩
  · obtain ⟨grant, isGrant, ⟨sameDomain, enough⟩, covered⟩ := allowed.1 grants layer
    exact ⟨grant, isGrant, ⟨sameDomain, Authz.permits_weaker enough implied⟩, covered⟩
  · have held := allowed.2 caveat listed
    cases caveat <;> exact held

/-- What the authority block allows: a covering grant, before the expiry. -/
theorem RootBlock.scope_permits (block : RootBlock) (request : Request) :
    block.scope.permits now epochs request =
      ((block.grants.any fun grant => grant.covers request) && decide (now < block.expiry)) := by
  simp [RootBlock.scope, Scope.permits, Caveat.holds]

/-- What an attenuation block allows: a covering grant and every caveat. -/
theorem Block.scope_permits (block : Block) (request : Request) :
    block.scope.permits now epochs request =
      ((block.grants.any fun grant => grant.covers request) &&
        block.caveats.all fun caveat => caveat.holds now epochs request) := by
  simp [Block.scope, Scope.permits]

/-- A token's scope allows a request exactly when every block's scope does. -/
theorem Token.scope_permits (token : Token) (request : Request) :
    token.scope.permits now epochs request =
      (token.root.scope.permits now epochs request &&
        token.links.all fun link => link.block.scope.permits now epochs request) := by
  unfold Token.scope
  generalize token.root.scope = init
  induction token.links generalizing init with
  | nil => simp
  | cons link rest ih => simp [ih, Scope.permits_meet, Bool.and_assoc]

/-- Appending a block meets the token's scope with the block's. -/
theorem Token.scope_append (token : Token) (block : Block) (signature : Signature) :
    (token.append block signature).scope = token.scope.meet block.scope := by
  simp [Token.scope, Token.append, List.foldl_append]

/-! ## Chain verification -/

/-- The holder key and the signature a chain ends with, starting from a
holder and the signature that named it. -/
def chainEnd (holder : Key) (previous : Signature) : List Link → Key × Signature
  | [] => (holder, previous)
  | link :: rest => chainEnd link.block.holder link.signature rest

/-- Whether every block of a chain is signed by the holder before it, over
the block and the signature before it. -/
def chainOk (scheme : Scheme) (holder : Key) (previous : Signature) : List Link → Bool
  | [] => true
  | link :: rest =>
    scheme.verify holder (scheme.encode (.block previous link.block)) link.signature &&
      chainOk scheme link.block.holder link.signature rest

/-- The key that must sign the token's requests and its next block. -/
def Token.holder (token : Token) : Key :=
  (chainEnd token.root.holder token.signature token.links).1

/-- The signature of the token's last block. -/
def Token.lastSignature (token : Token) : Signature :=
  (chainEnd token.root.holder token.signature token.links).2

/-- Whether the token's chain verifies: an issuer key signed the authority
block and every later block is signed by the holder before it. -/
def Token.verified (scheme : Scheme) (issuers : List Key) (token : Token) : Bool :=
  (issuers.any fun key => scheme.verify key (scheme.encode (.root token.root)) token.signature) &&
    chainOk scheme token.root.holder token.signature token.links

variable {scheme : Scheme} {issuers : List Key}

/-- A chain verifies exactly when each block, wherever it sits, is signed by
the holder the blocks before it end with. -/
theorem chainOk_iff (holder : Key) (previous : Signature) (links : List Link) :
    chainOk scheme holder previous links = true ↔
      ∀ pre link post, links = pre ++ link :: post →
        scheme.verify (chainEnd holder previous pre).1
          (scheme.encode (.block (chainEnd holder previous pre).2 link.block))
          link.signature = true := by
  induction links generalizing holder previous with
  | nil => simp [chainOk]
  | cons first rest ih =>
    simp only [chainOk, Bool.and_eq_true, ih]
    constructor
    · rintro ⟨head, tail⟩ pre link post split
      cases pre with
      | nil =>
        obtain ⟨rfl, -⟩ := List.cons.inj split
        exact head
      | cons _ pre =>
        obtain ⟨rfl, restSplit⟩ := List.cons.inj split
        exact tail pre link post restSplit
    · intro all
      exact ⟨all [] first rest rfl, fun pre link post split =>
        all (first :: pre) link post (by simp [split])⟩

/-- Where a chain with one more block ends. -/
theorem chainEnd_append (holder : Key) (previous : Signature) (links : List Link) (link : Link) :
    chainEnd holder previous (links ++ [link]) = (link.block.holder, link.signature) := by
  induction links generalizing holder previous with
  | nil => rfl
  | cons first rest ih => simp [chainEnd, ih]

/-- A chain with one more block verifies exactly when the chain does and the
new block is signed by the chain's last holder. -/
theorem chainOk_append (holder : Key) (previous : Signature) (links : List Link) (link : Link) :
    chainOk scheme holder previous (links ++ [link]) =
      (chainOk scheme holder previous links &&
        scheme.verify (chainEnd holder previous links).1
          (scheme.encode (.block (chainEnd holder previous links).2 link.block))
          link.signature) := by
  induction links generalizing holder previous with
  | nil => simp [chainOk, chainEnd]
  | cons first rest ih => simp [chainOk, chainEnd, ih, Bool.and_assoc]

/-! ## The decision -/

/-- Whether the gateway allows a request. `possession` is the signature the
caller made over the request. The answer is a function of these arguments
alone. -/
def authorize (scheme : Scheme) (issuers : List Key) (now : Nat) (epochs : Domain → Path → Nat)
    (token : Token) (request : Request) (possession : Signature) : Bool :=
  token.verified scheme issuers &&
    scheme.verify token.holder (scheme.encode (.request token.lastSignature request)) possession &&
    token.scope.permits now epochs request

/-- Everything that must be true of an allowed request. -/
structure Justified (scheme : Scheme) (issuers : List Key) (now : Nat)
    (epochs : Domain → Path → Nat) (token : Token) (request : Request)
    (possession : Signature) : Prop where
  /-- A configured issuer key signed the authority block. -/
  issued : ∃ key, key ∈ issuers ∧
    scheme.verify key (scheme.encode (.root token.root)) token.signature = true
  /-- Every block's holder signed the next block. -/
  chained : ∀ pre link post, token.links = pre ++ link :: post →
    scheme.verify (chainEnd token.root.holder token.signature pre).1
      (scheme.encode (.block (chainEnd token.root.holder token.signature pre).2 link.block))
      link.signature = true
  /-- The last holder signed the request. -/
  possessed :
    scheme.verify token.holder (scheme.encode (.request token.lastSignature request))
      possession = true
  /-- The token has not expired. -/
  live : now < token.root.expiry
  /-- A grant of the authority block covers the request. -/
  granted : ∃ grant, grant ∈ token.root.grants ∧ grant.covers request = true
  /-- Every attenuation block has a grant that covers the request, and all of
  its caveats hold. -/
  narrowed : ∀ link, link ∈ token.links →
    (∃ grant, grant ∈ link.block.grants ∧ grant.covers request = true) ∧
      ∀ caveat, caveat ∈ link.block.caveats → caveat.holds now epochs request = true

/-- The decision, spelled out: a request is allowed exactly when it is
`Justified`. -/
theorem authorize_iff (token : Token) (request : Request) (possession : Signature) :
    authorize scheme issuers now epochs token request possession = true ↔
      Justified scheme issuers now epochs token request possession := by
  simp only [authorize, Token.verified, Token.scope_permits, RootBlock.scope_permits,
    Block.scope_permits, Bool.and_eq_true, chainOk_iff, List.any_eq_true, List.all_eq_true,
    decide_eq_true_eq]
  constructor
  · rintro ⟨⟨⟨issued, chained⟩, possessed⟩, ⟨granted, live⟩, narrowed⟩
    exact ⟨issued, chained, possessed, live, granted, narrowed⟩
  · rintro ⟨issued, chained, possessed, live, granted, narrowed⟩
    exact ⟨⟨⟨issued, chained⟩, possessed⟩, ⟨granted, live⟩, narrowed⟩

/-- The decision for a token with one more block: the token's own chain and
scope, the new block's signature by the present holder, the possession
signature by the new holder, and the new block's scope. -/
theorem authorize_append (token : Token) (block : Block) (signature : Signature)
    (request : Request) (possession : Signature) :
    authorize scheme issuers now epochs (token.append block signature) request possession =
      (token.verified scheme issuers &&
        scheme.verify token.holder (scheme.encode (.block token.lastSignature block)) signature &&
        scheme.verify block.holder (scheme.encode (.request signature request)) possession &&
        (token.scope.permits now epochs request && block.scope.permits now epochs request)) := by
  simp only [authorize, Token.scope_append, Scope.permits_meet]
  simp [Token.verified, Token.holder, Token.lastSignature, Token.append, chainOk_append,
    chainEnd_append, Bool.and_assoc]

/-- Attenuation is monotone. Whatever a token with one more block allows, the
token itself verifies and allows; its holder, signing the same request, is
allowed too. No block widens a token. -/
theorem attenuation_monotone {token : Token} {block : Block} {signature : Signature}
    {request : Request} {possession : Signature}
    (allowed : authorize scheme issuers now epochs (token.append block signature) request
      possession = true) :
    token.verified scheme issuers = true ∧ token.scope.permits now epochs request = true ∧
      ∀ own, scheme.verify token.holder (scheme.encode (.request token.lastSignature request))
          own = true →
        authorize scheme issuers now epochs token request own = true := by
  simp only [authorize_append, Bool.and_eq_true] at allowed
  obtain ⟨⟨⟨verified, -⟩, -⟩, permitted, -⟩ := allowed
  exact ⟨verified, permitted, fun own signed => by simp [authorize, verified, permitted, signed]⟩

/-- A token whose chain does not verify authorizes nothing. -/
theorem unverified_refused {token : Token} (broken : token.verified scheme issuers = false)
    (request : Request) (possession : Signature) :
    authorize scheme issuers now epochs token request possession = false := by
  simp [authorize, broken]

/-- One bad signature anywhere in the chain refuses every request. -/
theorem broken_link_refused {token : Token} {pre post : List Link} {link : Link}
    (split : token.links = pre ++ link :: post)
    (bad : scheme.verify (chainEnd token.root.holder token.signature pre).1
      (scheme.encode (.block (chainEnd token.root.holder token.signature pre).2 link.block))
      link.signature = false)
    (request : Request) (possession : Signature) :
    authorize scheme issuers now epochs token request possession = false := by
  apply Bool.eq_false_iff.mpr
  intro allowed
  have signed := ((authorize_iff token request possession).mp allowed).chained pre link post split
  simp [bad] at signed

/-- Without a valid signature by the last holder key, the request is refused
whatever the token says. -/
theorem possession_required {token : Token} {request : Request} {possession : Signature}
    (unsigned : scheme.verify token.holder
      (scheme.encode (.request token.lastSignature request)) possession = false) :
    authorize scheme issuers now epochs token request possession = false := by
  simp [authorize, unsigned]

/-- A request that no grant of some block covers is refused, whatever the
other blocks grant. -/
theorem refused_by_block {token : Token} {link : Link} (member : link ∈ token.links)
    {request : Request}
    (uncovered : ∀ grant, grant ∈ link.block.grants → grant.covers request = false)
    (possession : Signature) :
    authorize scheme issuers now epochs token request possession = false := by
  apply Bool.eq_false_iff.mpr
  intro allowed
  obtain ⟨⟨grant, isGrant, covered⟩, -⟩ :=
    ((authorize_iff token request possession).mp allowed).narrowed link member
  simp [uncovered grant isGrant] at covered

/-- A token past its expiry authorizes nothing. -/
theorem expired_refused {token : Token} (late : token.root.expiry ≤ now) (request : Request)
    (possession : Signature) :
    authorize scheme issuers now epochs token request possession = false := by
  apply Bool.eq_false_iff.mpr
  intro allowed
  have := ((authorize_iff token request possession).mp allowed).live
  omega

/-- Raising a ref's epoch cuts off its fenced tokens. A token with an
`epoch name n` caveat is refused every request in a domain where the ref's
epoch is no longer `n`. Epochs never go down, so the refusal is permanent. -/
theorem epoch_bump_refuses {token : Token} {link : Link} (member : link ∈ token.links)
    {name : Path} {value : Nat} (fenced : Caveat.epoch name value ∈ link.block.caveats)
    {request : Request} (bumped : epochs request.domain name ≠ value) (possession : Signature) :
    authorize scheme issuers now epochs token request possession = false := by
  apply Bool.eq_false_iff.mpr
  intro allowed
  have held :=
    (((authorize_iff token request possession).mp allowed).narrowed link member).2 _ fenced
  simp [Caveat.holds, bumped] at held

/-- Under unforgeability an allowed request rests on an authority block an
issuer really signed. `issued` is the set of authority blocks the issuers
have signed; the hypothesis says a signature that verifies under an issuer
key exists only for those, and the encoding tells preimages apart. -/
theorem authorize_issued {issued : RootBlock → Prop}
    (injective : ∀ a b, scheme.encode a = scheme.encode b → a = b)
    (unforgeable : ∀ key, key ∈ issuers → ∀ message signature,
      scheme.verify key message signature = true →
        ∃ block, issued block ∧ message = scheme.encode (.root block))
    {token : Token} {request : Request} {possession : Signature}
    (allowed : authorize scheme issuers now epochs token request possession = true) :
    issued token.root := by
  obtain ⟨key, isIssuer, signed⟩ := ((authorize_iff token request possession).mp allowed).issued
  obtain ⟨block, wasIssued, same⟩ := unforgeable key isIssuer _ _ signed
  cases injective _ _ same
  exact wasIssued

/-! ## The job token -/

/-- The block a CI job's token ends with: fork the baseline, commit to the
job's own branch, until a deadline. For the baseline `heads/main` and the
branch `heads/pr/N` this is the token a pull-request job runs with. -/
def jobBlock (domain : Domain) (baseline branch : Path) (deadline : Nat) (holder : Key) :
    Block where
  grants := [⟨domain, .exact baseline, [.fork]⟩, ⟨domain, .exact branch, [.commit]⟩]
  caveats := [.before deadline]
  holder := holder

/-- What the job block's scope allows on a ref. -/
theorem jobBlock_permits (domain : Domain) (baseline branch : Path) (deadline : Nat) (holder : Key)
    (name : Path) (verb : Verb) :
    (jobBlock domain baseline branch deadline holder).scope.permits now epochs
        ⟨domain, some name, verb⟩ =
      ((Verb.fork.implies verb && decide (name = baseline) ||
        Verb.commit.implies verb && decide (name = branch)) && decide (now < deadline)) := by
  simp [jobBlock, Block.scope_permits, Grant.covers, permits, refCovered, exact_covers,
    Caveat.holds]

/-- The job cannot advance the baseline. A request on the baseline that needs
anything `fork` does not imply (commit, tag, admin) is refused, whatever the
token the job block was appended to. -/
theorem job_cannot_advance_baseline (token : Token) {domain : Domain} {baseline branch : Path}
    (distinct : baseline ≠ branch) (deadline : Nat) (holder : Key) (signature : Signature)
    {verb : Verb} (beyond : Verb.fork.implies verb = false) (possession : Signature) :
    authorize scheme issuers now epochs
      (token.append (jobBlock domain baseline branch deadline holder) signature)
      ⟨domain, some baseline, verb⟩ possession = false := by
  simp [authorize_append, jobBlock_permits, beyond, distinct]

/-- The job can read the baseline: when the token it was cut from verifies
and may read the baseline, the job block is signed by that token's holder,
the request is signed by the job's key, and the deadline has not passed. -/
theorem job_reads_baseline {token : Token} {domain : Domain} {baseline : Path} (branch : Path)
    {deadline : Nat} {holder : Key} {signature possession : Signature}
    (verified : token.verified scheme issuers = true)
    (permitted : token.scope.permits now epochs ⟨domain, some baseline, .read⟩ = true)
    (cut : scheme.verify token.holder (scheme.encode
      (.block token.lastSignature (jobBlock domain baseline branch deadline holder)))
      signature = true)
    (signed : scheme.verify holder
      (scheme.encode (.request signature ⟨domain, some baseline, .read⟩)) possession = true)
    (early : now < deadline) :
    authorize scheme issuers now epochs
      (token.append (jobBlock domain baseline branch deadline holder) signature)
      ⟨domain, some baseline, .read⟩ possession = true := by
  rw [authorize_append, jobBlock_permits, verified, permitted, cut]
  simpa [jobBlock, Verb.implies, early] using signed

/-- The job can commit to its own branch, under the same conditions. -/
theorem job_commits_branch {token : Token} {domain : Domain} (baseline : Path) {branch : Path}
    {deadline : Nat} {holder : Key} {signature possession : Signature}
    (verified : token.verified scheme issuers = true)
    (permitted : token.scope.permits now epochs ⟨domain, some branch, .commit⟩ = true)
    (cut : scheme.verify token.holder (scheme.encode
      (.block token.lastSignature (jobBlock domain baseline branch deadline holder)))
      signature = true)
    (signed : scheme.verify holder
      (scheme.encode (.request signature ⟨domain, some branch, .commit⟩)) possession = true)
    (early : now < deadline) :
    authorize scheme issuers now epochs
      (token.append (jobBlock domain baseline branch deadline holder) signature)
      ⟨domain, some branch, .commit⟩ possession = true := by
  rw [authorize_append, jobBlock_permits, verified, permitted, cut]
  simpa [jobBlock, Verb.implies, early] using signed

/-- After the deadline the job token authorizes nothing at all. -/
theorem job_expired (token : Token) (domain : Domain) (baseline branch : Path) {deadline : Nat}
    (holder : Key) (signature : Signature) (late : deadline ≤ now) (request : Request)
    (possession : Signature) :
    authorize scheme issuers now epochs
      (token.append (jobBlock domain baseline branch deadline holder) signature)
      request possession = false := by
  have late' : ¬ now < deadline := by omega
  simp [authorize_append, jobBlock, Block.scope_permits, Caveat.holds, late']

/-! ## Refusals look like absence -/

variable {Value : Type}

/-- The gateway's answer to a read of a ref: the ref's value when the read
is allowed and the ref exists, and otherwise `none`. There is one negative
answer, not two. -/
def readRef (scheme : Scheme) (issuers : List Key) (now : Nat) (epochs : Domain → Path → Nat)
    (refs : Domain → Path → Option Value) (token : Token) (domain : Domain) (name : Path)
    (possession : Signature) : Option Value :=
  if authorize scheme issuers now epochs token ⟨domain, some name, .read⟩ possession then
    refs domain name
  else none

/-- A refused read gets the answer the same read would get from a store in
which the name does not exist. -/
theorem refused_as_absent {token : Token} {domain : Domain} {name : Path}
    {possession : Signature}
    (refused : authorize scheme issuers now epochs token ⟨domain, some name, .read⟩ possession =
      false)
    (refs : Domain → Path → Option Value) :
    readRef scheme issuers now epochs refs token domain name possession =
      readRef scheme issuers now epochs (fun _ _ => none) token domain name possession := by
  simp [readRef, refused]

/-- Reads reveal nothing about refs the token may not read: two stores that
agree on every ref the token may read give the same answer to every read. -/
theorem readRef_agree {token : Token} {possession : Signature}
    {refs refs' : Domain → Path → Option Value}
    (agree : ∀ domain name,
      authorize scheme issuers now epochs token ⟨domain, some name, .read⟩ possession = true →
        refs domain name = refs' domain name)
    (domain : Domain) (name : Path) :
    readRef scheme issuers now epochs refs token domain name possession =
      readRef scheme issuers now epochs refs' token domain name possession := by
  unfold readRef
  split
  · next allowed => exact agree domain name allowed
  · rfl

/-! ## Token identifiers -/

/-- Attenuation keeps the identifier: every token cut from one authority
block is recorded under the same identifier. -/
theorem Token.id_append (hash : Hash) (token : Token) (block : Block) (signature : Signature) :
    (token.append block signature).id hash scheme = token.id hash scheme := rfl

/-- Tokens with the same identifier have the same authority block, given a
collision-free hash and an encoding that tells preimages apart. -/
theorem Token.id_inj {hash : Hash} (collisionFree : CollisionFree hash)
    (injective : ∀ a b, scheme.encode a = scheme.encode b → a = b) {a b : Token}
    (same : a.id hash scheme = b.id hash scheme) : a.root = b.root := by
  have encoded := (collisionFree _ _ _ _ same).2
  exact Preimage.root.inj (injective _ _ encoded)

end Terrane.Authz
