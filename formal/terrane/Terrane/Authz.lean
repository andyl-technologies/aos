import Terrane.Domains
import Terrane.Authz.Pattern

/-!
# Authorization

The gateway decides every request from a token the caller presents and three
facts of its own: the configured issuer keys, the clock, and the request. It
keeps no session and looks nothing else up.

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
`fork`, `commit`, `tag`, and `admin`. `commit`, `fork`, and `tag` each imply
`read`: a write succeeds or fails according to what the domain holds, so
whoever may write already learns what a reader learns. `admin` implies
every verb. A fork is two requests: `fork` on the source ref and `commit` on the
new ref. A request with no ref asks for the domain's objects: reading packs
and indexes with `read`, uploading packs with `commit`. Objects are not
divided by ref. Whoever may read one ref of a domain may fetch any object of
that domain by identifier; content is separated by domain, never by ref.

Patterns are defined in `Terrane.Authz.Pattern`: literal components, `*` for
exactly one component, and a final `**` for any number more. A caveat is
`before time`, `ref pattern`, or `provenance requiredLabels`. Revocation of
compromised tokens is performed exclusively via `RecallTarget.tokenId` in
`Terrane.Provenance.Recall` rather than mutable per-ref epochs.

The decision is `authorize`. It allows a request exactly when the chain
verifies, the possession signature verifies, the clock is before the expiry,
every block has a grant covering the request, and every caveat holds
(`authorize_iff`). A refused read is answered exactly like a read of a ref
that does not exist, so a caller cannot probe for names it may not see.

The signature scheme and the canonical encoding are parameters (`Scheme`).
What each signature covers is fixed here by `Preimage`. No theorem assumes
anything about the scheme except `authorize_issued` and `Token.id_inj`,
which state unforgeability and an encoding that is injective on the
preimages it can write as hypotheses. `Terrane.Format.Token` supplies the
encoding and proves that hypothesis.

An implementer must: verify the whole chain before reading any grant; verify
the possession signature against the last holder key on every request; apply
every block's grants and caveats, never only the last block's; answer a
refused read as absent; treat the request encoding as covering everything
the gateway acts on. Freshness of a signed request (its timestamp and nonce)
is checked by the gateway before this decision and is specified with the
wire protocol, not here.

The domains a token can read (`Token.readable`) are a function of its grants
alone: the domains in which every block has a grant that permits `read`.
The gateway computes every existence answer from exactly these domains
(`Terrane.Authz.Disclosure`).

Theorems:

* `Verb.implies_refl`, `Verb.implies_trans`, `mem_closure`,
  `permits_closure`: implication is a preorder and `closure` is its closure.
* `commit_implies_read`, `fork_implies_read`, `Verb.implies_read`,
  `admin_implies_all`,
  `fork_never_commits`, `Scope.permits_weaker`: the verb rules.
* `Token.mem_readable`, `authorized_readable`, `unreadable_refused`,
  `readable_no_grant`, `readable_append`: the readable domains are exactly
  those with a read grant in every block, every allowed read is in one, and
  attenuation never adds one.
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
* `refused_by_block`, `expired_refused`: one failing block or a passed expiry
  refuses the request.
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
  /-- Everything, including administrative provenance recalls and promotions. -/
  | admin
  deriving DecidableEq, Repr

/-- Whether holding `held` is enough for a request that needs `wanted`. -/
def Verb.implies : Verb → Verb → Bool
  | .admin, _ => true
  | .commit, .read => true
  | .fork, .read => true
  | .tag, .read => true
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

/-- Every verb implies `read`: whoever may change a ref may see it. -/
theorem Verb.implies_read (verb : Verb) : verb.implies .read = true := by
  cases verb <;> rfl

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
  /-- Read-selector provenance restriction: narrows permitted provenance read
  selectors by requiring every `(key, value)` label listed here. -/
  | provenance (requiredLabels : List (Bytes × Bytes))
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

/-- Canonical ref namespace component `"wal"` (`"wal"` in ASCII) used when
authorizing writer WAL appends so `Grant.pattern` and `Caveat.ref` apply
strictly to `["wal", writerId]` instead of bypassing pattern checks via `ref = none`. -/
def walRefSpace : Bytes :=
  [0x77, 0x61, 0x6C]

/-- Whether a ref pattern is scoped to the WAL writer namespace (`wal/...`).
WAL-scoped grants and caveats authorize only WAL inbox operations (`ref = some
["wal", writerId]`) and NEVER cover domain-wide main-store object operations
(`ref = none`, such as `PUT /v1/<domain>/packs/<id>` or main-store pack reads). -/
def Pattern.isWalScoped (p : Pattern) : Bool :=
  match p.segments with
  | .literal s :: _ => decide (s = walRefSpace)
  | _ => false

/-- Whether a pattern covers a request's ref. A request for a domain's main-store
objects (`ref = none`) is covered by every non-WAL pattern, and NEVER by a
WAL-scoped pattern (`wal/...`). -/
def refCovered (pattern : Pattern) : Option Path → Bool
  | none => !pattern.isWalScoped
  | some name => pattern.covers name

/-- Whether a grant covers a request: the same domain, verbs that are
enough, and a pattern that covers the ref. -/
def Grant.covers (grant : Grant) (request : Request) : Bool :=
  decide (grant.domain = request.domain) && permits grant.verbs request.verb &&
    refCovered grant.pattern request.ref

/-- Whether a caveat holds for a request, given the clock. Provenance caveats
narrow read selectors in `Terrane.Provenance` and do not depend on the storage
request verb. -/
def Caveat.holds (now : Nat) (request : Request) : Caveat → Bool
  | .before time => decide (now < time)
  | .ref pattern => refCovered pattern request.ref
  | .provenance _ => true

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
  /-- Optional canonical immutable issuer-signed claims `(key, value)` carried
  exclusively in the root authority block (e.g., `writer_id`, origin tier).
  Attenuation blocks can never add or alter root claims. -/
  claims : List (Bytes × Bytes) := []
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

/-- Whether a scope allows a request at a given time. -/
def Scope.permits (now : Nat) (scope : Scope) (request : Request) : Bool :=
  (scope.layers.all fun grants => grants.any fun grant => grant.covers request) &&
    scope.caveats.all fun caveat => caveat.holds now request

/-- The scope of the authority block. Its expiry is a `before` caveat. -/
def RootBlock.scope (block : RootBlock) : Scope :=
  ⟨[block.grants], [.before block.expiry]⟩

/-- The scope of an attenuation block. -/
def Block.scope (block : Block) : Scope :=
  ⟨[block.grants], block.caveats⟩

/-- The scope of a token: the meet of the scopes of all its blocks. -/
def Token.scope (token : Token) : Scope :=
  token.links.foldl (fun scope link => scope.meet link.block.scope) token.root.scope

variable {now : Nat}

/-- A meet allows exactly the requests both sides allow. -/
theorem Scope.permits_meet (a b : Scope) (request : Request) :
    (a.meet b).permits now request =
      (a.permits now request && b.permits now request) := by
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
    (allowed : scope.permits now ⟨domain, ref, wanted⟩ = true) :
    scope.permits now ⟨domain, ref, weaker⟩ = true := by
  simp only [Scope.permits, Bool.and_eq_true, List.all_eq_true, List.any_eq_true, Grant.covers,
    decide_eq_true_eq] at allowed ⊢
  refine ⟨fun grants layer => ?_, fun caveat listed => ?_⟩
  · obtain ⟨grant, isGrant, ⟨sameDomain, enough⟩, covered⟩ := allowed.1 grants layer
    exact ⟨grant, isGrant, ⟨sameDomain, Authz.permits_weaker enough implied⟩, covered⟩
  · have held := allowed.2 caveat listed
    cases caveat <;> exact held

/-- What the authority block allows: a covering grant, before the expiry. -/
theorem RootBlock.scope_permits (block : RootBlock) (request : Request) :
    block.scope.permits now request =
      ((block.grants.any fun grant => grant.covers request) && decide (now < block.expiry)) := by
  simp [RootBlock.scope, Scope.permits, Caveat.holds]

/-- What an attenuation block allows: a covering grant and every caveat. -/
theorem Block.scope_permits (block : Block) (request : Request) :
    block.scope.permits now request =
      ((block.grants.any fun grant => grant.covers request) &&
        block.caveats.all fun caveat => caveat.holds now request) := by
  simp [Block.scope, Scope.permits]

/-- A token's scope allows a request exactly when every block's scope does. -/
theorem Token.scope_permits (token : Token) (request : Request) :
    token.scope.permits now request =
      (token.root.scope.permits now request &&
        token.links.all fun link => link.block.scope.permits now request) := by
  unfold Token.scope
  generalize token.root.scope = init
  induction token.links generalizing init with
  | nil => simp
  | cons link rest ih => simp [ih, Scope.permits_meet, Bool.and_assoc]

/-- Appending a block meets the token's scope with the block's. -/
theorem Token.scope_append (token : Token) (block : Block) (signature : Signature) :
    (token.append block signature).scope = token.scope.meet block.scope := by
  simp [Token.scope, Token.append, List.foldl_append]

/-- The grants of each block of a token, authority block first. -/
theorem Token.scope_layers (token : Token) :
    token.scope.layers = token.root.grants :: token.links.map fun link => link.block.grants := by
  have general : ∀ (links : List Link) (init : Scope),
      (links.foldl (fun scope link => scope.meet link.block.scope) init).layers =
        init.layers ++ links.map fun link => link.block.grants := by
    intro links
    induction links with
    | nil => simp
    | cons link rest ih =>
      intro init
      rw [List.foldl_cons, ih]
      simp [Scope.meet, Block.scope]
  simp [Token.scope, general, RootBlock.scope]

/-- The domains a token can read: those in which every block has a grant
that permits `read`, on any ref pattern. Each is listed once. Caveats and
the clock play no part, so the list is fixed for the life of the token. The
gateway answers `has`, pack, index, presign, and ref queries from these
domains only. -/
def Token.readable (token : Token) : List Domain :=
  ((token.root.grants.map fun grant => grant.domain).filter fun domain =>
    token.scope.layers.all fun grants =>
      grants.any fun grant => grant.covers ⟨domain, none, .read⟩).eraseDups

/-- A domain is readable exactly when every block has a grant that covers a
`read` of the domain's objects. -/
theorem Token.mem_readable (token : Token) (domain : Domain) :
    domain ∈ token.readable ↔
      (token.scope.layers.all fun grants =>
        grants.any fun grant => grant.covers ⟨domain, none, .read⟩) = true := by
  simp only [Token.readable, List.mem_eraseDups, List.mem_filter, List.mem_map]
  refine ⟨fun found => found.2, fun every => ⟨?_, every⟩⟩
  rw [Token.scope_layers] at every
  simp only [List.all_cons, Bool.and_eq_true, List.any_eq_true, Grant.covers,
    decide_eq_true_eq] at every
  obtain ⟨grant, isGrant, ⟨sameDomain, -⟩, -⟩ := every.1
  exact ⟨grant, isGrant, sameDomain⟩

/-- A domain no grant of the authority block names is not readable. -/
theorem readable_no_grant {token : Token} {domain : Domain}
    (unnamed : ∀ grant, grant ∈ token.root.grants → grant.domain ≠ domain) :
    domain ∉ token.readable := by
  simp only [Token.readable, List.mem_eraseDups, List.mem_filter, List.mem_map]
  rintro ⟨⟨grant, isGrant, sameDomain⟩, -⟩
  exact unnamed grant isGrant sameDomain

/-- Attenuation never makes a domain readable. -/
theorem readable_append {token : Token} {block : Block} {signature : Signature}
    {domain : Domain} (readable : domain ∈ (token.append block signature).readable) :
    domain ∈ token.readable := by
  rw [Token.mem_readable] at readable ⊢
  rw [Token.scope_append] at readable
  simp only [Scope.meet, List.all_append, Bool.and_eq_true] at readable
  exact readable.1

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
def authorize (scheme : Scheme) (issuers : List Key) (now : Nat)
    (token : Token) (request : Request) (possession : Signature) : Bool :=
  token.verified scheme issuers &&
    scheme.verify token.holder (scheme.encode (.request token.lastSignature request)) possession &&
    token.scope.permits now request

/-- Everything that must be true of an allowed request. -/
structure Justified (scheme : Scheme) (issuers : List Key) (now : Nat)
    (token : Token) (request : Request) (possession : Signature) : Prop where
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
      ∀ caveat, caveat ∈ link.block.caveats → caveat.holds now request = true

/-- The decision, spelled out: a request is allowed exactly when it is
`Justified`. -/
theorem authorize_iff (token : Token) (request : Request) (possession : Signature) :
    authorize scheme issuers now token request possession = true ↔
      Justified scheme issuers now token request possession := by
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
    authorize scheme issuers now (token.append block signature) request possession =
      (token.verified scheme issuers &&
        scheme.verify token.holder (scheme.encode (.block token.lastSignature block)) signature &&
        scheme.verify block.holder (scheme.encode (.request signature request)) possession &&
        (token.scope.permits now request && block.scope.permits now request)) := by
  simp only [authorize, Token.scope_append, Scope.permits_meet]
  simp [Token.verified, Token.holder, Token.lastSignature, Token.append, chainOk_append,
    chainEnd_append, Bool.and_assoc]

/-- Attenuation is monotone. Whatever a token with one more block allows, the
token itself verifies and allows; its holder, signing the same request, is
allowed too. No block widens a token. -/
theorem attenuation_monotone {token : Token} {block : Block} {signature : Signature}
    {request : Request} {possession : Signature}
    (allowed : authorize scheme issuers now (token.append block signature) request
      possession = true) :
    token.verified scheme issuers = true ∧ token.scope.permits now request = true ∧
      ∀ own, scheme.verify token.holder (scheme.encode (.request token.lastSignature request))
          own = true →
        authorize scheme issuers now token request own = true := by
  simp only [authorize_append, Bool.and_eq_true] at allowed
  obtain ⟨⟨⟨verified, -⟩, -⟩, permitted, -⟩ := allowed
  exact ⟨verified, permitted, fun own signed => by simp [authorize, verified, permitted, signed]⟩

/-- A token whose chain does not verify authorizes nothing. -/
theorem unverified_refused {token : Token} (broken : token.verified scheme issuers = false)
    (request : Request) (possession : Signature) :
    authorize scheme issuers now token request possession = false := by
  simp [authorize, broken]

/-- One bad signature anywhere in the chain refuses every request. -/
theorem broken_link_refused {token : Token} {pre post : List Link} {link : Link}
    (split : token.links = pre ++ link :: post)
    (bad : scheme.verify (chainEnd token.root.holder token.signature pre).1
      (scheme.encode (.block (chainEnd token.root.holder token.signature pre).2 link.block))
      link.signature = false)
    (request : Request) (possession : Signature) :
    authorize scheme issuers now token request possession = false := by
  apply Bool.eq_false_iff.mpr
  intro allowed
  have signed := ((authorize_iff token request possession).mp allowed).chained pre link post split
  simp [bad] at signed

/-- Without a valid signature by the last holder key, the request is refused
whatever the token says. -/
theorem possession_required {token : Token} {request : Request} {possession : Signature}
    (unsigned : scheme.verify token.holder
      (scheme.encode (.request token.lastSignature request)) possession = false) :
    authorize scheme issuers now token request possession = false := by
  simp [authorize, unsigned]

/-- A request that no grant of some block covers is refused, whatever the
other blocks grant. -/
theorem refused_by_block {token : Token} {link : Link} (member : link ∈ token.links)
    {request : Request}
    (uncovered : ∀ grant, grant ∈ link.block.grants → grant.covers request = false)
    (possession : Signature) :
    authorize scheme issuers now token request possession = false := by
  apply Bool.eq_false_iff.mpr
  intro allowed
  obtain ⟨⟨grant, isGrant, covered⟩, -⟩ :=
    ((authorize_iff token request possession).mp allowed).narrowed link member
  simp [uncovered grant isGrant] at covered

/-- A token past its expiry authorizes nothing. -/
theorem expired_refused {token : Token} (late : token.root.expiry ≤ now) (request : Request)
    (possession : Signature) :
    authorize scheme issuers now token request possession = false := by
  apply Bool.eq_false_iff.mpr
  intro allowed
  have := ((authorize_iff token request possession).mp allowed).live
  omega

/-- Under unforgeability an allowed request rests on an authority block an
issuer really signed. `issued` is the set of authority blocks the issuers
have signed; the hypothesis says a signature that verifies under an issuer
key exists only for those. `formed` says which preimages the encoding can
write (an encoding with bounded lengths cannot write every value); the
encoding must tell those apart, the issuers sign only such blocks, and the
token presented is one, as every token decoded from bytes is. -/
theorem authorize_issued {issued : RootBlock → Prop} {formed : Preimage → Prop}
    (injective : ∀ a b, formed a → formed b → scheme.encode a = scheme.encode b → a = b)
    (unforgeable : ∀ key, key ∈ issuers → ∀ message signature,
      scheme.verify key message signature = true →
        ∃ block, issued block ∧ formed (.root block) ∧ message = scheme.encode (.root block))
    {token : Token} (wellFormed : formed (.root token.root)) {request : Request}
    {possession : Signature}
    (allowed : authorize scheme issuers now token request possession = true) :
    issued token.root := by
  obtain ⟨key, isIssuer, signed⟩ := ((authorize_iff token request possession).mp allowed).issued
  obtain ⟨block, wasIssued, blockFormed, same⟩ := unforgeable key isIssuer _ _ signed
  cases injective _ _ wellFormed blockFormed same
  exact wasIssued

/-- Whether a ref path lies in the WAL writer namespace (`wal/...`). -/
def isWalPath : Path → Bool
  | s :: _ => decide (s = walRefSpace)
  | [] => false

/-- Whether an optional request ref lies in the WAL writer namespace (`wal/...`). -/
def isWalRef : Option Path → Bool
  | none => false
  | some path => isWalPath path

/-- A pattern covering any non-WAL request ref (`none`, or a path not starting
with `"wal"`) cannot be WAL-scoped, so it also covers `ref = none`. -/
theorem refCovered_nonWal_implies_none {pattern : Pattern} {ref : Option Path}
    (nonWal : isWalRef ref = false) (cov : refCovered pattern ref = true) :
    refCovered pattern none = true := by
  cases ref with
  | none => exact cov
  | some path =>
    simp only [refCovered, Pattern.covers] at cov ⊢
    cases hSegs : pattern.segments with
    | nil => simp [Pattern.isWalScoped, hSegs]
    | cons seg rest =>
      cases seg with
      | any => simp [Pattern.isWalScoped, hSegs]
      | literal s =>
        rw [hSegs] at cov
        cases path with
        | nil => simp [coversFrom] at cov
        | cons first tail =>
          simp only [coversFrom, Segment.admits, Bool.and_eq_true, decide_eq_true_eq] at cov
          simp only [isWalRef, isWalPath, decide_eq_false_iff_not] at nonWal
          have hNe : s ≠ walRefSpace := fun h => nonWal (cov.1.trans h)
          simp [Pattern.isWalScoped, hSegs, hNe]

/-- Every allowed non-WAL request (`ref = none` or a ref outside `wal/...`) is
in a readable domain. -/
theorem authorized_readable {token : Token} {domain : Domain} {ref : Option Path} {verb : Verb}
    {possession : Signature}
    (nonWal : isWalRef ref = false)
    (allowed : authorize scheme issuers now token ⟨domain, ref, verb⟩ possession = true) :
    domain ∈ token.readable := by
  simp only [authorize, Bool.and_eq_true] at allowed
  have weaker := Scope.permits_weaker verb.implies_read allowed.2
  rw [Token.mem_readable]
  simp only [Scope.permits, Bool.and_eq_true, List.all_eq_true, List.any_eq_true, Grant.covers,
    decide_eq_true_eq] at weaker ⊢
  intro grants layer
  obtain ⟨grant, isGrant, front, hCov⟩ := weaker.1 grants layer
  exact ⟨grant, isGrant, front, refCovered_nonWal_implies_none nonWal hCov⟩

/-- In a domain the token cannot read, every non-WAL request is refused. -/
theorem unreadable_refused {token : Token} {domain : Domain} (hidden : domain ∉ token.readable)
    (ref : Option Path) (nonWal : isWalRef ref = false) (verb : Verb) (possession : Signature) :
    authorize scheme issuers now token ⟨domain, ref, verb⟩ possession = false := by
  apply Bool.eq_false_iff.mpr
  exact fun allowed => hidden (authorized_readable nonWal allowed)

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
    (jobBlock domain baseline branch deadline holder).scope.permits now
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
    authorize scheme issuers now
      (token.append (jobBlock domain baseline branch deadline holder) signature)
      ⟨domain, some baseline, verb⟩ possession = false := by
  simp [authorize_append, jobBlock_permits, beyond, distinct]

/-- The job can read the baseline: when the token it was cut from verifies
and may read the baseline, the job block is signed by that token's holder,
the request is signed by the job's key, and the deadline has not passed. -/
theorem job_reads_baseline {token : Token} {domain : Domain} {baseline : Path} (branch : Path)
    {deadline : Nat} {holder : Key} {signature possession : Signature}
    (verified : token.verified scheme issuers = true)
    (permitted : token.scope.permits now ⟨domain, some baseline, .read⟩ = true)
    (cut : scheme.verify token.holder (scheme.encode
      (.block token.lastSignature (jobBlock domain baseline branch deadline holder)))
      signature = true)
    (signed : scheme.verify holder
      (scheme.encode (.request signature ⟨domain, some baseline, .read⟩)) possession = true)
    (early : now < deadline) :
    authorize scheme issuers now
      (token.append (jobBlock domain baseline branch deadline holder) signature)
      ⟨domain, some baseline, .read⟩ possession = true := by
  rw [authorize_append, jobBlock_permits, verified, permitted, cut]
  simpa [jobBlock, Verb.implies, early] using signed

/-- The job can commit to its own branch, under the same conditions. -/
theorem job_commits_branch {token : Token} {domain : Domain} (baseline : Path) {branch : Path}
    {deadline : Nat} {holder : Key} {signature possession : Signature}
    (verified : token.verified scheme issuers = true)
    (permitted : token.scope.permits now ⟨domain, some branch, .commit⟩ = true)
    (cut : scheme.verify token.holder (scheme.encode
      (.block token.lastSignature (jobBlock domain baseline branch deadline holder)))
      signature = true)
    (signed : scheme.verify holder
      (scheme.encode (.request signature ⟨domain, some branch, .commit⟩)) possession = true)
    (early : now < deadline) :
    authorize scheme issuers now
      (token.append (jobBlock domain baseline branch deadline holder) signature)
      ⟨domain, some branch, .commit⟩ possession = true := by
  rw [authorize_append, jobBlock_permits, verified, permitted, cut]
  simpa [jobBlock, Verb.implies, early] using signed

/-- After the deadline the job token authorizes nothing at all. -/
theorem job_expired (token : Token) (domain : Domain) (baseline branch : Path) {deadline : Nat}
    (holder : Key) (signature : Signature) (late : deadline ≤ now) (request : Request)
    (possession : Signature) :
    authorize scheme issuers now
      (token.append (jobBlock domain baseline branch deadline holder) signature)
      request possession = false := by
  have late' : ¬ now < deadline := by omega
  simp [authorize_append, jobBlock, Block.scope_permits, Caveat.holds, late']

/-! ## Refusals look like absence -/

variable {Value : Type}

/-- The gateway's answer to a read of a ref: the ref's value when the read
is allowed and the ref exists, and otherwise `none`. There is one negative
answer, not two. -/
def readRef (scheme : Scheme) (issuers : List Key) (now : Nat)
    (refs : Domain → Path → Option Value) (token : Token) (domain : Domain) (name : Path)
    (possession : Signature) : Option Value :=
  if authorize scheme issuers now token ⟨domain, some name, .read⟩ possession then
    refs domain name
  else none

/-- A refused read gets the answer the same read would get from a store in
which the name does not exist. -/
theorem refused_as_absent {token : Token} {domain : Domain} {name : Path}
    {possession : Signature}
    (refused : authorize scheme issuers now token ⟨domain, some name, .read⟩ possession =
      false)
    (refs : Domain → Path → Option Value) :
    readRef scheme issuers now refs token domain name possession =
      readRef scheme issuers now (fun _ _ => none) token domain name possession := by
  simp [readRef, refused]

/-- Reads reveal nothing about refs the token may not read: two stores that
agree on every ref the token may read give the same answer to every read. -/
theorem readRef_agree {token : Token} {possession : Signature}
    {refs refs' : Domain → Path → Option Value}
    (agree : ∀ domain name,
      authorize scheme issuers now token ⟨domain, some name, .read⟩ possession = true →
        refs domain name = refs' domain name)
    (domain : Domain) (name : Path) :
    readRef scheme issuers now refs token domain name possession =
      readRef scheme issuers now refs' token domain name possession := by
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
collision-free hash and an encoding that tells apart the preimages it can
write (`formed`), of which both authority blocks are. -/
theorem Token.id_inj {hash : Hash} (collisionFree : CollisionFree hash)
    {formed : Preimage → Prop}
    (injective : ∀ a b, formed a → formed b → scheme.encode a = scheme.encode b → a = b)
    {a b : Token} (formedA : formed (.root a.root)) (formedB : formed (.root b.root))
    (same : a.id hash scheme = b.id hash scheme) : a.root = b.root := by
  have encoded := (collisionFree _ _ _ _ same).2
  exact Preimage.root.inj (injective _ _ formedA formedB encoded)

/-! ## Provenance caveats and writer Proof-of-Possession binding -/

/-- Whether a single caveat permits a read selector carrying `selectorLabels`.
Only `.provenance` caveats restrict provenance selectors; all other caveats
leave selector labels unconstrained. -/
def Caveat.permitsSelector (selectorLabels : List (Bytes × Bytes)) : Caveat → Bool
  | .provenance required => required.all fun kv => decide (kv ∈ selectorLabels)
  | _ => true

/-- Whether every `Caveat.provenance` in a token's attenuation chain permits a
read selector carrying `selectorLabels`. -/
def Token.permitsSelector (token : Token) (selectorLabels : List (Bytes × Bytes)) : Bool :=
  token.links.all fun link =>
    link.block.caveats.all fun caveat => caveat.permitsSelector selectorLabels

/-- Appending an attenuation block never widens the provenance read selectors
a token permits. -/
theorem provenance_attenuation_monotone (token : Token) (block : Block) (signature : Signature)
    (selectorLabels : List (Bytes × Bytes))
    (allowed : (token.append block signature).permitsSelector selectorLabels = true) :
    token.permitsSelector selectorLabels = true := by
  simp only [Token.permitsSelector, Token.append, List.all_append, Bool.and_eq_true] at allowed
  exact allowed.1

/-- Adding a `Caveat.provenance` requires every label in `required` to be
present in `selectorLabels`. -/
theorem provenance_caveat_enforced {token : Token} {link : Link} (member : link ∈ token.links)
    {required selectorLabels : List (Bytes × Bytes)}
    (caveatMem : Caveat.provenance required ∈ link.block.caveats)
    (allowed : token.permitsSelector selectorLabels = true) :
    ∀ kv ∈ required, kv ∈ selectorLabels := by
  simp only [Token.permitsSelector, List.all_eq_true] at allowed
  have hc := allowed link member (.provenance required) caveatMem
  simpa [Caveat.permitsSelector] using hc

/-- Canonical claim key `"writer_id"` (`"writer_id"` in ASCII) binding a
writer token's issuer-signed authority block to its WAL writer inbox. -/
def writerIdClaimKey : Bytes :=
  [0x77, 0x72, 0x69, 0x74, 0x65, 0x72, 0x5F, 0x69, 0x64]

/-- A WAL-scoped grant (`wal/...`) never covers a domain-wide main-store object
request (`ref = none`), and a WAL-scoped `.ref` caveat never holds for `ref = none`. -/
theorem wal_grant_never_covers_main_store {pattern : Pattern}
    (wal : pattern.isWalScoped = true) (domain : Domain) (verbs : List Verb)
    (verb : Verb) (now : Nat) :
    (Grant.mk domain pattern verbs).covers ⟨domain, none, verb⟩ = false ∧
      Caveat.holds now ⟨domain, none, verb⟩ (.ref pattern) = false := by
  simp [Grant.covers, Caveat.holds, refCovered, wal]

/-- A token whose root grants are all WAL-scoped (`wal/...`) never passes
`authorize` for any main-store object request (`ref = none`, such as
`PUT /v1/<domain>/packs/<id>` or `GET /v1/<domain>/packs/<id>`). -/
theorem wal_token_cannot_authorize_main_store {scheme : Scheme} {issuers : List Key}
    {now : Nat} {token : Token}
    (allWal : ∀ g ∈ token.root.grants, g.pattern.isWalScoped = true)
    (domain : Domain) (verb : Verb) (possession : Signature) :
    authorize scheme issuers now token ⟨domain, none, verb⟩ possession = false := by
  have hAny : token.root.grants.any (fun g => g.covers ⟨domain, none, verb⟩) = false := by
    rw [List.any_eq_false]
    intro g hg
    simp [Grant.covers, refCovered, allWal g hg]
  have hRoot : token.root.scope.permits now ⟨domain, none, verb⟩ = false := by
    simp [RootBlock.scope, Scope.permits, hAny]
  have hTok : token.scope.permits now ⟨domain, none, verb⟩ = false := by
    have hAux : ∀ (links : List Link) (acc : Scope),
        acc.permits now ⟨domain, none, verb⟩ = false →
        (links.foldl (fun s l => s.meet l.block.scope) acc).permits now
          ⟨domain, none, verb⟩ = false := by
      intro links
      induction links with
      | nil => intro acc hAcc; exact hAcc
      | cons l ls ih =>
        intro acc hAcc
        simp only [List.foldl_cons]
        exact ih _ (by simp [Scope.permits_meet, hAcc])
    exact hAux token.links token.root.scope hRoot
  simp [authorize, hTok]

/-- The ref path `["wal", writerId]` authorized for a writer's WAL inbox. -/
def walRefPath (writerId : Bytes) : Path :=
  [walRefSpace, writerId]

/-- WAL-enabled job token block: authorizes appending to the writer's own WAL
inbox `wal/<writerId>`, forking the `baseline` ref, and committing to the job's
own `branch` ref until `deadline`. It grants NO permission to commit to
`baseline` or to any non-ref catalog namespace (`catalog/<ns>`). -/
def walJobBlock (domain : Domain) (writerId : Bytes) (baseline branch : Path)
    (deadline : Nat) (holder : Key) : Block where
  grants := [
    ⟨domain, .exact (walRefPath writerId), [.commit]⟩,
    ⟨domain, .exact baseline, [.fork]⟩,
    ⟨domain, .exact branch, [.commit]⟩
  ]
  caveats := [.before deadline]
  holder := holder

/-- What `walJobBlock`'s scope allows on a named ref path. -/
theorem walJobBlock_permits (domain : Domain) (writerId : Bytes) (baseline branch : Path)
    (deadline : Nat) (holder : Key) (name : Path) (verb : Verb) :
    (walJobBlock domain writerId baseline branch deadline holder).scope.permits now
        ⟨domain, some name, verb⟩ =
      ((Verb.commit.implies verb && decide (name = walRefPath writerId) ||
        Verb.fork.implies verb && decide (name = baseline) ||
        Verb.commit.implies verb && decide (name = branch)) && decide (now < deadline)) := by
  simp [walJobBlock, Block.scope_permits, Grant.covers, permits, refCovered, exact_covers,
    Caveat.holds, Bool.or_assoc]

/-- Proof-of-Possession binding tuple for a WAL writer token: binds the
token's active holder public key, target domain, writer identifier, and
expected root expiry together. -/
structure WriterBinding where
  /-- Public key of the token's final holder (must sign WAL segments). -/
  holder : Key
  /-- Domain the writer is authorized to append WAL segments under. -/
  domain : Domain
  /-- Writer inbox identifier under `<domain>/wal/<writerId>/`. -/
  writerId : Bytes
  /-- Expected root expiry bound in the issuer-signed authority block. -/
  expiry : Nat
  deriving DecidableEq, Repr

/-- Whether a writer identifier is a valid non-wildcard UTF-8 protocol name
(forbidding `*` and `**` pattern metacharacters as well as `/` and control bytes).
Reuses `Terrane.validWriterName`. -/
abbrev validWriterId : Bytes → Bool := Terrane.validWriterName

/-- Whether `token` authorizes a writer to append to `(binding.domain,
binding.writerId)` at server-observed object creation time `serverCreatedAt`:
1. `binding.writerId` is a valid non-wildcard UTF-8 protocol name;
2. the token chain verifies from configured `issuers`;
3. the final holder key equals `binding.holder`;
4. `serverCreatedAt < token.root.expiry` and `token.root.expiry = binding.expiry`
   (validated against `serverCreatedAt` rather than reader pull-time `now`, so
   short-lived writer tokens do not brick uncompacted WALs when compaction is paused);
5. the issuer-signed root block carries `(writerIdClaimKey, binding.writerId)`;
6. every block grants `commit` on `some (walRefPath binding.writerId)` in
   `binding.domain`, enforcing `Grant.pattern` and `Caveat.ref`! -/
def Token.authorizesWriter (scheme : Scheme) (issuers : List Key) (serverCreatedAt : Nat)
    (token : Token) (binding : WriterBinding) : Bool :=
  validWriterId binding.writerId &&
    token.verified scheme issuers &&
    token.scope.permits serverCreatedAt
      ⟨binding.domain, some (walRefPath binding.writerId), .commit⟩ &&
    decide (token.holder = binding.holder) &&
    decide (token.root.expiry = binding.expiry) &&
    decide ((writerIdClaimKey, binding.writerId) ∈ token.root.claims)

/-- Full Proof-of-Possession writer binding check including an explicit PoP
signature over `⟨binding.domain, some (walRefPath binding.writerId), .commit⟩`. -/
def Token.bindsWriter (scheme : Scheme) (issuers : List Key) (serverCreatedAt : Nat)
    (token : Token) (binding : WriterBinding) (possession : Signature) : Bool :=
  validWriterId binding.writerId &&
    authorize scheme issuers serverCreatedAt token
      ⟨binding.domain, some (walRefPath binding.writerId), .commit⟩ possession &&
    decide (token.holder = binding.holder) &&
    decide (token.root.expiry = binding.expiry) &&
    decide ((writerIdClaimKey, binding.writerId) ∈ token.root.claims)

/-- Unpacks `Token.authorizesWriter` into its individual cryptographic and
scope guarantees. -/
theorem authorizesWriter_spec {scheme : Scheme} {issuers : List Key} {serverCreatedAt : Nat}
    {token : Token} {binding : WriterBinding}
    (auth : token.authorizesWriter scheme issuers serverCreatedAt binding = true) :
    validWriterId binding.writerId = true ∧
      token.verified scheme issuers = true ∧
      token.scope.permits serverCreatedAt
        ⟨binding.domain, some (walRefPath binding.writerId), .commit⟩ = true ∧
      token.holder = binding.holder ∧
      token.root.expiry = binding.expiry ∧
      serverCreatedAt < binding.expiry ∧
      (writerIdClaimKey, binding.writerId) ∈ token.root.claims := by
  simp only [Token.authorizesWriter, Bool.and_eq_true, decide_eq_true_eq] at auth
  obtain ⟨⟨⟨⟨⟨hWid, hVer⟩, hPerm⟩, hHolder⟩, hExp⟩, hClaim⟩ := auth
  have hLive : serverCreatedAt < token.root.expiry := by
    rw [Token.scope_permits, RootBlock.scope_permits] at hPerm
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hPerm
    exact hPerm.1.2
  exact ⟨hWid, hVer, hPerm, hHolder, hExp, hExp ▸ hLive, hClaim⟩

/-- A valid writer binding implies `authorize` on `some (walRefPath writerId)`,
valid non-wildcard writerId, exact holder match, `serverCreatedAt < expiry`,
and the issuer-signed root `writer_id` claim. -/
theorem bindsWriter_spec {scheme : Scheme} {issuers : List Key} {serverCreatedAt : Nat}
    {token : Token} {binding : WriterBinding} {possession : Signature}
    (bound : token.bindsWriter scheme issuers serverCreatedAt binding possession = true) :
    validWriterId binding.writerId = true ∧
      authorize scheme issuers serverCreatedAt token
        ⟨binding.domain, some (walRefPath binding.writerId), .commit⟩ possession = true ∧
      token.holder = binding.holder ∧
      token.root.expiry = binding.expiry ∧
      serverCreatedAt < binding.expiry ∧
      (writerIdClaimKey, binding.writerId) ∈ token.root.claims := by
  simp only [Token.bindsWriter, Bool.and_eq_true, decide_eq_true_eq] at bound
  obtain ⟨⟨⟨⟨hWid, auth⟩, hHolder⟩, hExp⟩, hClaim⟩ := bound
  have hLive :=
    ((authorize_iff token ⟨binding.domain, some (walRefPath binding.writerId), .commit⟩
      possession).mp auth).live
  exact ⟨hWid, auth, hHolder, hExp, hExp ▸ hLive, hClaim⟩

/-- Catalog read authorization combining standard token authorization (`authorize`)
with mandatory `Caveat.provenance` enforcement over `selectorLabels`. -/
def authorizeCatalog (scheme : Scheme) (issuers : List Key) (now : Nat)
    (token : Token) (request : Request)
    (selectorLabels : List (Bytes × Bytes)) (possession : Signature) : Bool :=
  authorize scheme issuers now token request possession &&
    token.permitsSelector selectorLabels

/-- Attenuation is monotone for `authorizeCatalog`: appending a block never
widens either the storage/ref permissions or the permitted provenance selectors. -/
theorem authorizeCatalog_monotone {scheme : Scheme} {issuers : List Key} {now : Nat}
    {token : Token} {block : Block} {signature : Signature}
    {request : Request} {selectorLabels : List (Bytes × Bytes)} {possession : Signature}
    (allowed : authorizeCatalog scheme issuers now (token.append block signature)
      request selectorLabels possession = true) :
    token.verified scheme issuers = true ∧
      token.scope.permits now request = true ∧
      token.permitsSelector selectorLabels = true := by
  simp only [authorizeCatalog, Bool.and_eq_true] at allowed
  have hMono := attenuation_monotone allowed.1
  have hProv := provenance_attenuation_monotone token block signature selectorLabels allowed.2
  exact ⟨hMono.1, hMono.2.1, hProv⟩

/-- Attenuation cannot spoof or alter a writer token's root `claims` (such as
`writer_id` or expiry): appending blocks preserves `token.root.claims`. -/
theorem root_claims_immutable (token : Token) (block : Block) (signature : Signature) :
    (token.append block signature).root.claims = token.root.claims := rfl

/-- Canonical ASCII byte constant `"refs"`. -/
def refsSpace : Bytes := [0x72, 0x65, 0x66, 0x73]

/-- Canonical ASCII byte constant `"catalog"`. -/
def catalogSpace : Bytes := [0x63, 0x61, 0x74, 0x61, 0x6C, 0x6F, 0x67]

/-- Canonical ASCII byte constant `"heads"`. -/
def headsSpace : Bytes := [0x68, 0x65, 0x61, 0x64, 0x73]

/-- Canonical ASCII byte constant `"tags"`. -/
def tagsSpace : Bytes := [0x74, 0x61, 0x67, 0x73]

/-- Canonical ASCII byte constant `"jobs"`. -/
def jobsSpace : Bytes := [0x6A, 0x6F, 0x62, 0x73]

/-- Canonical authorization path for reading `(ns, key)` from the catalog
(aligned with `Wal.authorizesEntry`):
- For `ns = "refs"`: splits `key` via `SlashPath.split`, requires a non-empty
  `validUtf8Name` tail under `heads`, `tags`, or `jobs`, and returns
  `some (first :: rest)` (failing closed `none` if malformed!).
- For any other non-empty namespace `ns`: returns `some ["catalog", ns]`
  (failing closed `none` if `ns` is empty). -/
def catalogReadPath (ns key : Bytes) : Option Path :=
  if ns == refsSpace then
    match SlashPath.split key with
    | first :: rest =>
      if !rest.isEmpty && rest.all validUtf8Name &&
         (first == headsSpace || first == tagsSpace || first == jobsSpace) then
        some (first :: rest)
      else
        none
    | [] => none
  else if ns.isEmpty then
    none
  else
    some [catalogSpace, ns]

/-- `catalogReadPath` NEVER returns a WAL-scoped path (`wal/...`), so catalog
read authorization is always strictly disjoint from WAL-inbox authorization. -/
theorem catalogReadPath_not_wal {ns key : Bytes} {p : Path}
    (h : catalogReadPath ns key = some p) :
    isWalRef (some p) = false := by
  unfold catalogReadPath at h
  split at h
  · split at h
    · rename_i first rest
      split at h
      · rename_i hCond
        cases h
        simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at hCond
        rcases hCond.2 with (rfl | rfl) | rfl <;>
          simp [isWalRef, isWalPath, walRefSpace, headsSpace, tagsSpace, jobsSpace]
      · cases h
    · cases h
  · split at h
    · cases h
    · cases h
      simp [isWalRef, isWalPath, walRefSpace, catalogSpace]

end Terrane.Authz
