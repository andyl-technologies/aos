import Terrane.Authz
import Terrane.Cbor
import Terrane.Ident
import Terrane.Sha256

/-!
# Tokens and signed requests on the wire

`Terrane.Authz` says what a token is and when a request is allowed. This
module fixes the bytes: how a token is written, what exactly each signature
is made over, how a request carries its token and its possession signature,
and how the gateway refuses a request it has already seen.

## Token bytes

A token is one canonical CBOR value (`Terrane.Cbor`), built from arrays:

```text
token    [root, bytes signature, [link, ...]]
root     [text subject, [grant, ...], uint expiry, bytes holder]
link     [block, bytes signature]
block    [[grant, ...], [caveat, ...], bytes holder]
grant    [domain, pattern, [verb, ...]]
domain   uint 0 (public) | text name (private)
pattern  [[segment, ...], uint 0 | uint 1]      1 when the pattern ends in **
segment  text name (literal) | uint 0 (*)
verb     uint: 0 read, 1 fork, 2 commit, 3 tag, 4 admin
caveat   [uint 0, uint time] | [uint 1, pattern] | [uint 2, [text, ...], uint epoch]
```

A holder key is 32 bytes and a signature is 64 bytes (Ed25519 in the
implementation; the algorithm itself is a parameter of the model). `decode`
accepts bytes exactly when they are the encoding of a well-formed token, so
a token has one byte string.

## What is signed

Every signature is made over a domain string, one zero byte, and a canonical
CBOR value (`Message.bytes`):

```text
terrane-token-root-v1     root
terrane-token-block-v1    [bytes previous signature, block]
terrane-request-v1        [bytes previous signature, request, text method,
                           text target, bytes body hash, uint timestamp,
                           bytes nonce]
request                   [domain, uint 0 | [text, ...], verb]
```

The previous signature chains each block to the one before it and each
request to the token's last block. `request` is what `Authz` decides on: the
domain, the ref (0 when the request is about the domain's objects), and the
verb. The rest is the HTTP request the signature is bound to (`Envelope`):
the method, the request target (path and query exactly as sent), the SHA-256
of the body, the timestamp, and a 16-byte nonce. The gateway rebuilds the
envelope from the request it received, so a signature moved to another
method, URL, body, time, or nonce does not verify (`request_bound`).

Different well-formed messages have different bytes (`Message.bytes_injective`),
which is the property `Authz.authorize_issued` and `Authz.Token.id_inj` ask
of the encoding. Those two theorems assume it for every preimage; no
encoding with 64-bit lengths can give that for values too large to write, so
they are restated here for well-formed tokens (`issued_of_authorize`,
`tokenId_injective`).

## Headers

```text
Authorization: Terrane <base64url(token bytes)>
Terrane-Proof: <base64url(CBOR [uint timestamp, bytes nonce, bytes signature])>
```

Base64url is the URL-safe alphabet without padding (`Base64`). The decoder
refuses padding, characters outside the alphabet, and trailing bits that are
not zero.

## Freshness

The timestamp is in seconds. The gateway refuses a request whose timestamp
is more than `skew` (300 s) from its own clock, and a nonce it has accepted
within that window (`Replay`). An entry is dropped once its timestamp is
more than `skew` in the past: from then on the timestamp check alone refuses
the request, so the gateway never stores a nonce for more than twice the
skew bound. A nonce is recorded only for a request that was allowed, so a
caller without a valid signature cannot fill the table or burn a nonce.

## What an implementer must do

* Encode with `encode`; decode strictly and refuse wrong key and signature
  sizes. Sign and verify over `Message.bytes`, never over the token's own
  bytes.
* Build the `Envelope` from the request as received, before any
  normalization of the target.
* Check freshness and the nonce with `Replay.accepts` before acting, and
  call `Replay.record` only after `Authz.authorize` allowed the request.

Theorems:

* `collect_map`, `domain_roundtrip`, `verb_roundtrip`, `segment_roundtrip`,
  `pattern_roundtrip`, `path_roundtrip`, `grant_roundtrip`,
  `caveat_roundtrip`, `root_roundtrip`, `block_roundtrip`, `link_roundtrip`,
  `token_roundtrip`, `request_roundtrip`: each value is read back as what
  was written.
* `decode_encode`, `decode_eq_some_iff`: `decode` accepts exactly the
  encodings of well-formed tokens.
* `Message.domain_no_zero`, `Message.bytes_injective`: well-formed messages
  with the same bytes are the same message.
* `encode_injective`: the scheme's encoding tells well-formed preimages
  apart.
* `request_bound`: a possession signature's bytes determine the envelope.
* `issued_of_authorize`, `tokenId_injective`: the two `Authz` theorems that
  need the encoding, for well-formed tokens.
* `Base64.value_symbol`, `Base64.decode_encode`: base64url is read back.
* `parseAuthorization_authorization`, `Proof.parse_header`: the two headers
  are read back.
* `Replay.Step.keeps`, `Replay.replay_refused`: a request accepted once is
  refused ever after.
* `Replay.stale_refused`, `Replay.early_refused`: a timestamp outside the
  window is refused.
* `Replay.prune_accepts`: dropping expired entries changes no answer.
* `Replay.memory_bounded`: an entry is kept at most twice the skew bound.
-/

namespace Terrane.Format.Token

open Terrane.Authz
open Terrane.Cbor (Value)
open Terrane.Domains (Domain)
open Terrane.Ident (ascii)

/-! ## Values -/

/-- Reads every item of an array with `one`; `none` if any item is refused. -/
def collect {α : Type} (one : Value → Option α) : List Value → Option (List α)
  | [] => some []
  | item :: rest =>
    match one item, collect one rest with
    | some first, some others => some (first :: others)
    | _, _ => none

/-- Items written with `write` are read back by a reader that inverts it. -/
theorem collect_map {α : Type} {write : α → Value} {one : Value → Option α}
    (inverse : ∀ a, one (write a) = some a) (items : List α) :
    collect one (items.map write) = some items := by
  induction items with
  | nil => rfl
  | cons first rest ih => simp [collect, inverse, ih]

/-- A domain: 0 for `public`, the name as text for a private domain. -/
def domainValue : Domain → Value
  | .public => .uint 0
  | .private name => .text name

/-- Reads a domain. -/
def domainOf : Value → Option Domain
  | .uint 0 => some .public
  | .text name => some (.private name)
  | _ => none

/-- The number of a verb. -/
def verbValue : Verb → Value
  | .read => .uint 0
  | .fork => .uint 1
  | .commit => .uint 2
  | .tag => .uint 3
  | .admin => .uint 4

/-- Reads a verb. -/
def verbOf : Value → Option Verb
  | .uint 0 => some .read
  | .uint 1 => some .fork
  | .uint 2 => some .commit
  | .uint 3 => some .tag
  | .uint 4 => some .admin
  | _ => none

/-- A pattern segment: the literal name as text, or 0 for `*`. -/
def segmentValue : Segment → Value
  | .literal name => .text name
  | .any => .uint 0

/-- Reads a pattern segment. -/
def segmentOf : Value → Option Segment
  | .text name => some (.literal name)
  | .uint 0 => some .any
  | _ => none

/-- A pattern: its segments, then 1 if it ends in `**` and 0 if not. -/
def patternValue (pattern : Pattern) : Value :=
  .array [.array (pattern.segments.map segmentValue), .uint (if pattern.rest then 1 else 0)]

/-- Reads a pattern. -/
def patternOf : Value → Option Pattern
  | .array [.array segments, .uint flag] =>
    match collect segmentOf segments, flag with
    | some segments, 0 => some ⟨segments, false⟩
    | some segments, 1 => some ⟨segments, true⟩
    | _, _ => none
  | _ => none

/-- A ref name: its components as text. -/
def pathValue (path : Path) : Value :=
  .array (path.map .text)

/-- Reads one text item. -/
def textOf : Value → Option Bytes
  | .text content => some content
  | _ => none

/-- Reads a ref name. -/
def pathOf : Value → Option Path
  | .array components => collect textOf components
  | _ => none

/-- A grant: domain, pattern, verbs. -/
def grantValue (grant : Grant) : Value :=
  .array [domainValue grant.domain, patternValue grant.pattern, .array (grant.verbs.map verbValue)]

/-- Reads a grant. -/
def grantOf : Value → Option Grant
  | .array [domain, pattern, .array verbs] =>
    match domainOf domain, patternOf pattern, collect verbOf verbs with
    | some domain, some pattern, some verbs => some ⟨domain, pattern, verbs⟩
    | _, _, _ => none
  | _ => none

/-- A caveat: a number for its kind, then its fields. -/
def caveatValue : Caveat → Value
  | .before time => .array [.uint 0, .uint time]
  | .ref pattern => .array [.uint 1, patternValue pattern]
  | .epoch name value => .array [.uint 2, pathValue name, .uint value]

/-- Reads a caveat. -/
def caveatOf : Value → Option Caveat
  | .array [.uint 0, .uint time] => some (.before time)
  | .array [.uint 1, pattern] => (patternOf pattern).map .ref
  | .array [.uint 2, name, .uint value] => (pathOf name).map fun name => .epoch name value
  | _ => none

/-- The authority block: subject, grants, expiry, holder key. -/
def rootValue (block : RootBlock) : Value :=
  .array [.text block.subject, .array (block.grants.map grantValue), .uint block.expiry,
    .bytes block.holder]

/-- Reads an authority block. -/
def rootOf : Value → Option RootBlock
  | .array [.text subject, .array grants, .uint expiry, .bytes holder] =>
    (collect grantOf grants).map fun grants => ⟨subject, grants, expiry, holder⟩
  | _ => none

/-- An attenuation block: grants, caveats, holder key. -/
def blockValue (block : Block) : Value :=
  .array [.array (block.grants.map grantValue), .array (block.caveats.map caveatValue),
    .bytes block.holder]

/-- Reads an attenuation block. -/
def blockOf : Value → Option Block
  | .array [.array grants, .array caveats, .bytes holder] =>
    match collect grantOf grants, collect caveatOf caveats with
    | some grants, some caveats => some ⟨grants, caveats, holder⟩
    | _, _ => none
  | _ => none

/-- A block with its signature. -/
def linkValue (link : Link) : Value :=
  .array [blockValue link.block, .bytes link.signature]

/-- Reads a block with its signature. -/
def linkOf : Value → Option Link
  | .array [block, .bytes signature] => (blockOf block).map fun block => ⟨block, signature⟩
  | _ => none

/-- A token: authority block, its signature, the attenuation blocks. -/
def tokenValue (token : Token) : Value :=
  .array [rootValue token.root, .bytes token.signature, .array (token.links.map linkValue)]

/-- Reads a token. -/
def tokenOf : Value → Option Token
  | .array [root, .bytes signature, .array links] =>
    match rootOf root, collect linkOf links with
    | some root, some links => some ⟨root, signature, links⟩
    | _, _ => none
  | _ => none

/-- What a request asks: domain, ref (0 when it names none), verb. -/
def requestValue (request : Request) : Value :=
  .array [domainValue request.domain,
    match request.ref with
    | none => .uint 0
    | some name => pathValue name,
    verbValue request.verb]

/-- Reads what a request asks. -/
def requestOf : Value → Option Request
  | .array [domain, .uint 0, verb] =>
    match domainOf domain, verbOf verb with
    | some domain, some verb => some ⟨domain, none, verb⟩
    | _, _ => none
  | .array [domain, name, verb] =>
    match domainOf domain, pathOf name, verbOf verb with
    | some domain, some name, some verb => some ⟨domain, some name, verb⟩
    | _, _, _ => none
  | _ => none

/-- A domain is read back. -/
theorem domain_roundtrip (domain : Domain) : domainOf (domainValue domain) = some domain := by
  cases domain <;> rfl

/-- A verb is read back. -/
theorem verb_roundtrip (verb : Verb) : verbOf (verbValue verb) = some verb := by
  cases verb <;> rfl

/-- A segment is read back. -/
theorem segment_roundtrip (segment : Segment) :
    segmentOf (segmentValue segment) = some segment := by
  cases segment <;> rfl

/-- A pattern is read back. -/
theorem pattern_roundtrip (pattern : Pattern) :
    patternOf (patternValue pattern) = some pattern := by
  obtain ⟨segments, rest⟩ := pattern
  cases rest <;> simp [patternValue, patternOf, collect_map segment_roundtrip]

/-- A ref name is read back. -/
theorem path_roundtrip (path : Path) : pathOf (pathValue path) = some path := by
  have text : ∀ content : Bytes, textOf (.text content) = some content := fun _ => rfl
  simp [pathValue, pathOf, collect_map text]

/-- A grant is read back. -/
theorem grant_roundtrip (grant : Grant) : grantOf (grantValue grant) = some grant := by
  simp [grantValue, grantOf, domain_roundtrip, pattern_roundtrip, collect_map verb_roundtrip]

/-- A caveat is read back. -/
theorem caveat_roundtrip (caveat : Caveat) : caveatOf (caveatValue caveat) = some caveat := by
  cases caveat <;> simp [caveatValue, caveatOf, pattern_roundtrip, path_roundtrip]

/-- An authority block is read back. -/
theorem root_roundtrip (block : RootBlock) : rootOf (rootValue block) = some block := by
  simp [rootValue, rootOf, collect_map grant_roundtrip]

/-- An attenuation block is read back. -/
theorem block_roundtrip (block : Block) : blockOf (blockValue block) = some block := by
  simp [blockValue, blockOf, collect_map grant_roundtrip, collect_map caveat_roundtrip]

/-- A signed block is read back. -/
theorem link_roundtrip (link : Link) : linkOf (linkValue link) = some link := by
  simp [linkValue, linkOf, block_roundtrip]

/-- A token is read back. -/
theorem token_roundtrip (token : Token) : tokenOf (tokenValue token) = some token := by
  simp [tokenValue, tokenOf, root_roundtrip, collect_map link_roundtrip]

/-- What a request asks is read back. -/
theorem request_roundtrip (request : Request) :
    requestOf (requestValue request) = some request := by
  obtain ⟨domain, ref, verb⟩ := request
  cases ref with
  | none => simp [requestValue, requestOf, domain_roundtrip, verb_roundtrip]
  | some name =>
    have read := path_roundtrip name
    simp only [requestValue, pathValue] at read ⊢
    simp [requestOf, domain_roundtrip, verb_roundtrip, read]

/-! ## Token bytes -/

/-- The length of a public key, in bytes. -/
def keySize : Nat := 32

/-- The length of a signature, in bytes. -/
def signatureSize : Nat := 64

/-- Whether every holder key and every signature of a token has the size the
signature algorithm fixes. -/
def sized (token : Token) : Bool :=
  token.root.holder.length == keySize && token.signature.length == signatureSize &&
    token.links.all fun link =>
      link.block.holder.length == keySize && link.signature.length == signatureSize

/-- Whether a token can be written: its value is well-formed CBOR and its
keys and signatures have the right sizes. -/
def wellFormed (token : Token) : Bool :=
  (tokenValue token).wellFormed && sized token

/-- The bytes of a token. -/
def encode (token : Token) : Bytes :=
  Cbor.encode (tokenValue token)

/-- The token some bytes denote. The last test states strictness: the bytes
must be the encoding of the token read from them. A reader that decodes CBOR
strictly and matches the shapes above exactly performs the same test. -/
def decode (bytes : Bytes) : Option Token :=
  match (Cbor.decode bytes).bind tokenOf with
  | some token => if wellFormed token && encode token == bytes then some token else none
  | none => none

/-- A well-formed token is read back from its bytes. -/
theorem decode_encode {token : Token} (wf : wellFormed token = true) :
    decode (encode token) = some token := by
  have valueWf : (tokenValue token).wellFormed = true := by
    simp only [wellFormed, Bool.and_eq_true] at wf
    exact wf.1
  simp [decode, encode, Cbor.decode_encode _ valueWf, token_roundtrip, wf]

/-- `decode` accepts exactly the encodings of well-formed tokens: a token has
one byte string, and nothing else is read as a token. -/
theorem decode_eq_some_iff (bytes : Bytes) (token : Token) :
    decode bytes = some token ↔ wellFormed token = true ∧ encode token = bytes := by
  constructor
  · intro read
    unfold decode at read
    split at read
    · split at read
      · next checked =>
        cases read
        simpa using checked
      · cases read
    · cases read
  · rintro ⟨wf, rfl⟩
    exact decode_encode wf

/-! ## Signed messages -/

/-- The HTTP request a possession signature is bound to. -/
structure Envelope where
  /-- The method, in ASCII capitals: `GET`, `PUT`, `POST`. -/
  method : Bytes
  /-- The request target as sent: the path, and `?` and the query when there
  is one. -/
  target : Bytes
  /-- The SHA-256 of the request body; of the empty string when there is no
  body. -/
  bodyHash : Bytes
  /-- The time the request was signed, in seconds. -/
  timestamp : Nat
  /-- Sixteen bytes the signer never uses twice. -/
  nonce : Bytes
  deriving DecidableEq, Repr

/-- Everything that is ever signed. -/
inductive Message where
  /-- An authority block, signed by an issuer. -/
  | root (block : RootBlock)
  /-- An attenuation block and the signature before it. -/
  | block (previous : Signature) (block : Block)
  /-- A request, the token's last signature, and the HTTP request it is
  bound to. -/
  | request (previous : Signature) (request : Request) (envelope : Envelope)

/-- The domain string of a message. No two kinds share one, and none is used
for any other purpose. -/
def Message.domain : Message → Bytes
  | .root _ => ascii "terrane-token-root-v1"
  | .block _ _ => ascii "terrane-token-block-v1"
  | .request _ _ _ => ascii "terrane-request-v1"

/-- The signed fields of a message. -/
def Message.value : Message → Value
  | .root signed => rootValue signed
  | .block previous signed => .array [.bytes previous, blockValue signed]
  | .request previous asked envelope =>
    .array [.bytes previous, requestValue asked, .text envelope.method, .text envelope.target,
      .bytes envelope.bodyHash, .uint envelope.timestamp, .bytes envelope.nonce]

/-- The bytes a signature is made over: the domain string, a zero byte, and
the canonical encoding of the signed fields. -/
def Message.bytes (message : Message) : Bytes :=
  message.domain ++ 0x00 :: Cbor.encode message.value

/-- Whether a message can be written. -/
def Message.wellFormed (message : Message) : Bool :=
  message.value.wellFormed

/-- No domain string holds a zero byte. -/
theorem Message.domain_no_zero (message : Message) : (0 : UInt8) ∉ message.domain := by
  cases message <;> simp only [Message.domain] <;> decide

/-- Well-formed messages with the same bytes are the same message. A
signature therefore speaks for one block or one request and nothing else. -/
theorem Message.bytes_injective {a b : Message} (wa : a.wellFormed = true)
    (wb : b.wellFormed = true) (same : a.bytes = b.bytes) : a = b := by
  obtain ⟨label, encoded⟩ :=
    Ident.zero_terminated_injective a.domain_no_zero b.domain_no_zero same
  have value := Cbor.encode_injective wa wb encoded
  rcases a with x | ⟨p, x⟩ | ⟨p, x, e⟩ <;> rcases b with y | ⟨q, y⟩ | ⟨q, y, f⟩ <;>
    simp only [Message.domain] at label <;> first
    | exact absurd label (by decide)
    | skip
  · have read := congrArg rootOf value
    simp only [Message.value, root_roundtrip, Option.some.injEq] at read
    rw [read]
  · simp only [Message.value, Value.array.injEq, List.cons.injEq, Value.bytes.injEq] at value
    have read := congrArg blockOf value.2.1
    simp only [block_roundtrip, Option.some.injEq] at read
    rw [value.1, read]
  · simp only [Message.value, Value.array.injEq, List.cons.injEq, Value.bytes.injEq,
      Value.text.injEq, Value.uint.injEq] at value
    obtain ⟨previous, asked, method, target, hash, time, nonce, -⟩ := value
    have read := congrArg requestOf asked
    simp only [request_roundtrip, Option.some.injEq] at read
    obtain ⟨_, _, _, _, _⟩ := e
    obtain ⟨_, _, _, _, _⟩ := f
    simp only at method target hash time nonce
    rw [previous, read, method, target, hash, time, nonce]

/-- The message a preimage of `Authz` stands for, for a request received in
`envelope`. -/
def Message.of (envelope : Envelope) : Preimage → Message
  | .root signed => .root signed
  | .block previous signed => .block previous signed
  | .request previous asked => .request previous asked envelope

/-- The concrete scheme for one received request: the signature algorithm
`verify`, and the bytes of each preimage. The gateway builds it from the
request's own envelope. -/
def scheme (verify : Key → Bytes → Signature → Bool) (envelope : Envelope) : Scheme where
  verify := verify
  encode preimage := (Message.of envelope preimage).bytes

/-- Whether a preimage can be written. -/
def preimageWellFormed (envelope : Envelope) (preimage : Preimage) : Bool :=
  (Message.of envelope preimage).wellFormed

/-- The scheme's encoding tells well-formed preimages apart. -/
theorem encode_injective (verify : Key → Bytes → Signature → Bool) (envelope : Envelope)
    {a b : Preimage} (wa : preimageWellFormed envelope a = true)
    (wb : preimageWellFormed envelope b = true)
    (same : (scheme verify envelope).encode a = (scheme verify envelope).encode b) : a = b := by
  have message := Message.bytes_injective wa wb same
  cases a <;> cases b <;> simp_all [Message.of]

/-- The bytes of a possession signature determine the HTTP request: a
signature made for one method, target, body, timestamp, or nonce verifies
for no other, and neither for another token or another thing asked. -/
theorem request_bound {verify verify' : Key → Bytes → Signature → Bool} {e f : Envelope}
    {p q : Signature} {x y : Request}
    (wa : preimageWellFormed e (.request p x) = true)
    (wb : preimageWellFormed f (.request q y) = true)
    (same : (scheme verify e).encode (.request p x) = (scheme verify' f).encode (.request q y)) :
    e = f ∧ p = q ∧ x = y := by
  have message := Message.bytes_injective wa wb same
  simp only [Message.of, Message.request.injEq] at message
  exact ⟨message.2.2, message.1, message.2.1⟩

variable {verify : Key → Bytes → Signature → Bool} {envelope : Envelope}

/-- Under unforgeability an allowed request rests on an authority block an
issuer really signed. `issued` is the set of authority blocks the issuers
have signed, all of them well-formed; the hypothesis says a signature that
verifies under an issuer key exists only for those. This is
`Authz.authorize_issued` with the encoding's injectivity proved. -/
theorem issued_of_authorize {issued : RootBlock → Prop} {issuers : List Key} {now : Nat}
    {epochs : Domain → Path → Nat}
    (unforgeable : ∀ key, key ∈ issuers → ∀ message signature,
      verify key message signature = true →
        ∃ block, issued block ∧ (rootValue block).wellFormed = true ∧
          message = (Message.root block).bytes)
    {token : Token} (wf : (rootValue token.root).wellFormed = true) {request : Request}
    {possession : Signature}
    (allowed : authorize (scheme verify envelope) issuers now epochs token request possession =
      true) :
    issued token.root := by
  obtain ⟨key, isIssuer, signed⟩ := ((authorize_iff token request possession).mp allowed).issued
  obtain ⟨block, wasIssued, blockWf, same⟩ := unforgeable key isIssuer _ _ signed
  have message := Message.bytes_injective (a := .root token.root) (b := .root block) wf blockWf same
  rw [Message.root.inj message]
  exact wasIssued

/-- Tokens with the same identifier have the same authority block, given a
collision-free hash. This is `Authz.Token.id_inj` with the encoding's
injectivity proved. The identifier does not depend on the envelope. -/
theorem tokenId_injective {hash : Hash} (collisionFree : CollisionFree hash)
    {verify' : Key → Bytes → Signature → Bool} {envelope' : Envelope} {a b : Token}
    (wa : (rootValue a.root).wellFormed = true) (wb : (rootValue b.root).wellFormed = true)
    (same : a.id hash (scheme verify envelope) = b.id hash (scheme verify' envelope')) :
    a.root = b.root := by
  have encoded := (collisionFree _ _ _ _ same).2
  exact Message.root.inj
    (Message.bytes_injective (a := .root a.root) (b := .root b.root) wa wb encoded)

/-! ## Base64url -/

namespace Base64

/-- The character of a six-bit number: `A`-`Z`, `a`-`z`, `0`-`9`, `-`, `_`. -/
def symbol (n : Nat) : UInt8 :=
  UInt8.ofNat
    (if n < 26 then 65 + n else if n < 52 then 71 + n else if n < 62 then n - 4
      else if n = 62 then 45 else 95)

/-- The six-bit number of a character, or `none` outside the alphabet. -/
def value (c : UInt8) : Option Nat :=
  if 65 ≤ c.toNat ∧ c.toNat ≤ 90 then some (c.toNat - 65)
  else if 97 ≤ c.toNat ∧ c.toNat ≤ 122 then some (c.toNat - 71)
  else if 48 ≤ c.toNat ∧ c.toNat ≤ 57 then some (c.toNat + 4)
  else if c.toNat = 45 then some 62
  else if c.toNat = 95 then some 63
  else none

/-- Bytes as base64url without padding. Three bytes give four characters; a
final group of two bytes gives three and of one byte gives two, with the
unused low bits zero. -/
def encode : Bytes → Bytes
  | a :: b :: c :: rest =>
    symbol (a.toNat / 4) :: symbol (a.toNat % 4 * 16 + b.toNat / 16) ::
      symbol (b.toNat % 16 * 4 + c.toNat / 64) :: symbol (c.toNat % 64) :: encode rest
  | [a, b] =>
    [symbol (a.toNat / 4), symbol (a.toNat % 4 * 16 + b.toNat / 16), symbol (b.toNat % 16 * 4)]
  | [a] => [symbol (a.toNat / 4), symbol (a.toNat % 4 * 16)]
  | [] => []

/-- The bytes a base64url text denotes. Refuses a character outside the
alphabet (padding included), a final group of one character, and unused bits
that are not zero. -/
def decode : Bytes → Option Bytes
  | w :: x :: y :: z :: rest =>
    match value w, value x, value y, value z, decode rest with
    | some p, some q, some r, some s, some bytes =>
      some (UInt8.ofNat (p * 4 + q / 16) :: UInt8.ofNat (q % 16 * 16 + r / 4) ::
        UInt8.ofNat (r % 4 * 64 + s) :: bytes)
    | _, _, _, _, _ => none
  | [w, x, y] =>
    match value w, value x, value y with
    | some p, some q, some r =>
      if r % 4 = 0 then some [UInt8.ofNat (p * 4 + q / 16), UInt8.ofNat (q % 16 * 16 + r / 4)]
      else none
    | _, _, _ => none
  | [w, x] =>
    match value w, value x with
    | some p, some q => if q % 16 = 0 then some [UInt8.ofNat (p * 4 + q / 16)] else none
    | _, _ => none
  | [_] => none
  | [] => some []

/-- A character is read back as its number. -/
theorem value_symbol : ∀ n, n < 64 → value (symbol n) = some n := by
  decide

/-- Base64url text is read back as the bytes it was made from. -/
theorem decode_encode : ∀ bytes : Bytes, decode (encode bytes) = some bytes
  | a :: b :: c :: rest => by
    have ha := a.toNat_lt
    have hb := b.toNat_lt
    have hc := c.toNat_lt
    have first : a.toNat / 4 * 4 + (a.toNat % 4 * 16 + b.toNat / 16) / 16 = a.toNat := by omega
    have second : (a.toNat % 4 * 16 + b.toNat / 16) % 16 * 16 +
        (b.toNat % 16 * 4 + c.toNat / 64) / 4 = b.toNat := by omega
    have third : (b.toNat % 16 * 4 + c.toNat / 64) % 4 * 64 + c.toNat % 64 = c.toNat := by omega
    simp only [encode, decode, value_symbol (a.toNat / 4) (by omega),
      value_symbol (a.toNat % 4 * 16 + b.toNat / 16) (by omega),
      value_symbol (b.toNat % 16 * 4 + c.toNat / 64) (by omega),
      value_symbol (c.toNat % 64) (by omega), decode_encode rest, first, second, third,
      UInt8.ofNat_toNat]
  | [a, b] => by
    have ha := a.toNat_lt
    have hb := b.toNat_lt
    have first : a.toNat / 4 * 4 + (a.toNat % 4 * 16 + b.toNat / 16) / 16 = a.toNat := by omega
    have second : (a.toNat % 4 * 16 + b.toNat / 16) % 16 * 16 + b.toNat % 16 * 4 / 4 = b.toNat := by
      omega
    have clear : b.toNat % 16 * 4 % 4 = 0 := by omega
    simp only [encode, decode, value_symbol (a.toNat / 4) (by omega),
      value_symbol (a.toNat % 4 * 16 + b.toNat / 16) (by omega),
      value_symbol (b.toNat % 16 * 4) (by omega), first, second, clear, UInt8.ofNat_toNat,
      ↓reduceIte]
  | [a] => by
    have ha := a.toNat_lt
    have first : a.toNat / 4 * 4 + a.toNat % 4 * 16 / 16 = a.toNat := by omega
    have clear : a.toNat % 4 * 16 % 16 = 0 := by omega
    simp only [encode, decode, value_symbol (a.toNat / 4) (by omega),
      value_symbol (a.toNat % 4 * 16) (by omega), first, clear, UInt8.ofNat_toNat, ↓reduceIte]
  | [] => rfl

end Base64

/-! ## Headers -/

/-- The name of the header that carries the token. -/
def authorizationName : Bytes := ascii "Authorization"

/-- What the `Authorization` value begins with: the scheme name and one
space. -/
def authorizationScheme : Bytes := ascii "Terrane "

/-- The `Authorization` header value for a token. -/
def authorization (token : Token) : Bytes :=
  authorizationScheme ++ Base64.encode (encode token)

/-- The token an `Authorization` value carries, or `none` when the value is
not this scheme or does not hold a well-formed token. -/
def parseAuthorization (value : Bytes) : Option Token :=
  if value.take 8 = authorizationScheme then (Base64.decode (value.drop 8)).bind decode else none

/-- A well-formed token is read back from its header. -/
theorem parseAuthorization_authorization {token : Token} (wf : wellFormed token = true) :
    parseAuthorization (authorization token) = some token := by
  have length : authorizationScheme.length = 8 := by decide
  unfold parseAuthorization authorization
  rw [List.take_left' length, List.drop_left' length]
  simp [Base64.decode_encode, decode_encode wf]

/-- The name of the header that carries the request's proof of possession. -/
def proofName : Bytes := ascii "Terrane-Proof"

/-- The length of a nonce, in bytes. -/
def nonceSize : Nat := 16

/-- What a signed request carries beside its token. -/
structure Proof where
  /-- The time the request was signed, in seconds. -/
  timestamp : Nat
  /-- Sixteen bytes the signer never uses twice. -/
  nonce : Bytes
  /-- The last holder's signature over `Message.request`. -/
  signature : Signature
  deriving DecidableEq, Repr

/-- The fields of a proof as a value. -/
def Proof.value (proof : Proof) : Value :=
  .array [.uint proof.timestamp, .bytes proof.nonce, .bytes proof.signature]

/-- Whether a proof can be written: a timestamp below 2^64, a 16-byte nonce,
a 64-byte signature. -/
def Proof.wellFormed (proof : Proof) : Bool :=
  decide (proof.timestamp < Cbor.limit) && proof.nonce.length == nonceSize &&
    proof.signature.length == signatureSize

/-- The `Terrane-Proof` header value. -/
def Proof.header (proof : Proof) : Bytes :=
  Base64.encode (Cbor.encode proof.value)

/-- The proof a `Terrane-Proof` value carries, or `none` when it is not one
or its nonce or signature has the wrong size. -/
def Proof.parse (value : Bytes) : Option Proof :=
  match (Base64.decode value).bind Cbor.decode with
  | some (.array [.uint timestamp, .bytes nonce, .bytes signature]) =>
    if Proof.wellFormed ⟨timestamp, nonce, signature⟩ then some ⟨timestamp, nonce, signature⟩
    else none
  | _ => none

/-- A well-formed proof is read back from its header. -/
theorem Proof.parse_header {proof : Proof} (wf : proof.wellFormed = true) :
    Proof.parse proof.header = some proof := by
  have valueWf : proof.value.wellFormed = true := by
    simp only [Proof.wellFormed, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq, nonceSize,
      signatureSize] at wf
    have three : 3 < Cbor.limit := by decide
    have nonce : 16 < Cbor.limit := by decide
    have signature : 64 < Cbor.limit := by decide
    simp [Proof.value, Cbor.Value.wellFormed, Cbor.wellFormedItems, wf.1.1, wf.1.2, wf.2, three,
      nonce, signature]
  simp only [Proof.parse, Proof.header, Base64.decode_encode, Option.bind_some,
    Cbor.decode_encode _ valueWf]
  simp only [Proof.value]
  simp [wf]

/-- The envelope of a received request: its method, its target, the hash of
its body, and the timestamp and nonce of its proof. -/
def Envelope.of (method target body : Bytes) (proof : Proof) : Envelope where
  method := method
  target := target
  bodyHash := Sha256.hash body
  timestamp := proof.timestamp
  nonce := proof.nonce

/-! ## Freshness -/

/-- The clock-skew bound, in seconds. -/
def skew : Nat := 300

/-- Whether a timestamp is within the skew bound of the gateway's clock. -/
def fresh (now timestamp : Nat) : Bool :=
  decide (now ≤ timestamp + skew) && decide (timestamp ≤ now + skew)

/-- The gateway's replay state: the nonce and timestamp of each request it
has accepted and may still see again. -/
structure Replay where
  /-- The accepted requests still remembered. -/
  seen : List (Bytes × Nat)

namespace Replay

/-- The state of a gateway that has accepted nothing. -/
def empty : Replay := ⟨[]⟩

/-- The state without the entries whose timestamp is more than the skew
bound in the past. -/
def prune (state : Replay) (now : Nat) : Replay :=
  ⟨state.seen.filter fun entry => decide (now ≤ entry.2 + skew)⟩

/-- Whether a request with this timestamp and nonce may be acted on: the
timestamp is fresh and the nonce is not among the remembered ones. -/
def accepts (state : Replay) (now timestamp : Nat) (nonce : Bytes) : Bool :=
  fresh now timestamp && !(state.prune now).seen.any fun entry => entry.1 == nonce

/-- The state after a request was accepted. -/
def record (state : Replay) (now timestamp : Nat) (nonce : Bytes) : Replay :=
  ⟨(nonce, timestamp) :: (state.prune now).seen⟩

/-- What can happen to the replay state and the clock: the clock moves
forward, a request is accepted, or expired entries are dropped. -/
inductive Step : Replay × Nat → Replay × Nat → Prop where
  /-- The clock moves forward. It never moves back. -/
  | tick {state : Replay} {now later : Nat} : now ≤ later → Step (state, now) (state, later)
  /-- A request is accepted and recorded. -/
  | accept {state : Replay} {now timestamp : Nat} {nonce : Bytes} :
    state.accepts now timestamp nonce = true →
      Step (state, now) (state.record now timestamp nonce, now)
  /-- Expired entries are dropped. -/
  | forget {state : Replay} {now : Nat} : Step (state, now) (state.prune now, now)

/-- A request older than the window is refused. -/
theorem stale_refused (state : Replay) {now timestamp : Nat} (old : timestamp + skew < now)
    (nonce : Bytes) : state.accepts now timestamp nonce = false := by
  have late : ¬ now ≤ timestamp + skew := by omega
  simp [accepts, fresh, late]

/-- A request dated further ahead than the window is refused. -/
theorem early_refused (state : Replay) {now timestamp : Nat} (ahead : now + skew < timestamp)
    (nonce : Bytes) : state.accepts now timestamp nonce = false := by
  have early : ¬ timestamp ≤ now + skew := by omega
  simp [accepts, fresh, early]

/-- Dropping expired entries changes no answer, so the gateway may forget
them at any time. -/
theorem prune_accepts (state : Replay) (now timestamp : Nat) (nonce : Bytes) :
    (state.prune now).accepts now timestamp nonce = state.accepts now timestamp nonce := by
  simp [accepts, prune, List.filter_filter]

/-- Every step keeps this true of an accepted request: its entry is still
remembered, or its timestamp has left the window. -/
theorem Step.keeps {nonce : Bytes} {timestamp : Nat} : ∀ {before after : Replay × Nat},
    Step before after →
    ((nonce, timestamp) ∈ before.1.seen ∨ timestamp + skew < before.2) →
      ((nonce, timestamp) ∈ after.1.seen ∨ timestamp + skew < after.2)
  | _, _, .tick forward, inv => inv.imp id fun old => by simp only at old ⊢; omega
  | _, _, @Step.accept state now _ _ _, inv => by
    rcases inv with held | old
    · by_cases live : now ≤ timestamp + skew
      · exact .inl (by simp [record, prune, held, live])
      · exact .inr (by simp only; omega)
    · exact .inr old
  | _, _, @Step.forget state now, inv => by
    rcases inv with held | old
    · by_cases live : now ≤ timestamp + skew
      · exact .inl (by simp [prune, held, live])
      · exact .inr (by simp only; omega)
    · exact .inr old

/-- A request accepted once is refused if presented again, however many
other requests are accepted and however much is forgotten in between. While
its entry is remembered the nonce refuses it; once the entry is dropped the
timestamp does. -/
theorem replay_refused {state after : Replay} {now later timestamp : Nat} {nonce : Bytes}
    (run : Star Step (state.record now timestamp nonce, now) (after, later)) :
    after.accepts later timestamp nonce = false := by
  have kept : (nonce, timestamp) ∈ after.seen ∨ timestamp + skew < later := by
    exact Star.invariant
      (inv := fun pair => (nonce, timestamp) ∈ pair.1.seen ∨ timestamp + skew < pair.2)
      (fun _ _ inv step => step.keeps inv) run (.inl (by simp [record]))
  rcases kept with held | old
  · by_cases live : later ≤ timestamp + skew
    · have found : ((after.prune later).seen.any fun entry => entry.1 == nonce) = true := by
        simp only [prune, List.any_eq_true, List.mem_filter, decide_eq_true_eq]
        exact ⟨(nonce, timestamp), ⟨held, live⟩, by simp⟩
      simp [accepts, found]
    · exact stale_refused after (by omega) nonce
  · exact stale_refused after old nonce

/-- No entry is remembered for longer than twice the skew bound: an entry
accepted when the clock read `arrived` is gone from the pruned state once
the clock is past `arrived + 2 * skew`. -/
theorem memory_bounded {state other : Replay} {arrived now timestamp : Nat} {nonce : Bytes}
    (accepted : state.accepts arrived timestamp nonce = true)
    (kept : (nonce, timestamp) ∈ (other.prune now).seen) : now ≤ arrived + 2 * skew := by
  simp only [accepts, fresh, Bool.and_eq_true, decide_eq_true_eq] at accepted
  simp only [prune, List.mem_filter, decide_eq_true_eq] at kept
  have := accepted.1.2
  have := kept.2
  omega

end Replay

end Terrane.Format.Token
