import Terrane.Authz
import Terrane.Cbor
import Terrane.Format.Layout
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
       | [text subject, [grant, ...], uint expiry, bytes holder, claims]  (only when claims ≠ [])
claims   [[text key, text value], ...]           strictly ascending by key
link     [block, bytes signature]
block    [[grant, ...], [caveat, ...], bytes holder]
grant    [domain, pattern, [verb, ...]]
domain   uint 0 (public) | text name (private)
pattern  [[segment, ...], uint 0 | uint 1]      1 when the pattern ends in **
segment  text name (literal) | uint 0 (*)
verb     uint: 0 read, 1 fork, 2 commit, 3 tag, 4 admin
caveat   [uint 0, uint time]
       | [uint 1, pattern]
       | [uint 3, [[text qualifiedKey, text value], ...]]  non-empty, strictly sorted by (k, v)
         (tag 2 is permanently reserved and rejected on decode)
```

A holder key is 32 bytes and a signature is 64 bytes. Every CBOR major type 3
text string obeys RFC 8949 UTF-8: `subject`, `method`, and `target` satisfy
`validUtf8`, and private domain names, literal pattern segments, and ref path
components (in request preimages) satisfy `validUtf8Name`.
`decode` accepts bytes exactly when they are the canonical encoding of a
well-formed token (`wellFormed`), so a token has one byte string.

## Wire DoS bounds

Before verifying signatures, gateways and verifiers enforce concrete resource
limits (`withinLimits`):

* `maxTokenBytes := 16384`: maximum encoded byte length of a token (16 KiB).
* `maxLinks := 16`: maximum number of attenuation links in a chain.
* `maxGrantsPerBlock := 64`: maximum number of grants in any block.
* `maxCaveatsPerBlock := 64`: maximum number of caveats in any attenuation block.
* `maxPatternSegments := 64`: maximum number of segments in any ref pattern.

## Strict Ed25519 verification

The signature algorithm is a parameter of the model, but production
implementations MUST instantiate it with strict RFC 8032 Ed25519 verification
(`verify_strict`):

* Public keys are strictly 32 bytes (`keySize`) and signatures are strictly
  64 bytes (`signatureSize`).
* Small-order public key points `A` and small-order signature points `R` MUST
  be rejected.
* Non-canonical compressed point encodings and non-canonical scalars MUST be
  rejected, including any signature scalar `S ≥ L` (where `L` is the Ed25519
  subgroup order).

Relaxed or cofactored Ed25519 verifiers permit malleable signatures and
small-order collisions that violate unforgeability and request binding.

## What is signed and token identifiers

Every signature is made over a domain string, one zero byte, and a canonical
CBOR value (`Message.bytes`):

```text
terrane-token-root-v1     root
terrane-token-block-v1    [bytes previous signature, block]
terrane-request-v1        [bytes previous signature, request, text method,
                           text target, bytes body hash, uint timestamp,
                           bytes nonce (, bytes selectorHash)?]
request                   [domain, uint 0 | [text, ...], verb]
```

**`Token.id` double domain-prefixing.** `Authz.Token.id` hashes
`scheme.encode (.root token.root)` under `Ident.id .token`. Because
`Ident.id .token` prepends `"terrane-token-v1\0"` and
`Message.root` prepends `"terrane-token-root-v1\0"`, the canonical token
identifier is deliberately double-prefixed:

```text
Token.id = BLAKE3("terrane-token-v1\0" ++ "terrane-token-root-v1\0" ++ CBOR(root))
```

Implementations MUST reproduce both prefixes in that exact order so token
identifiers in commits, WAL entries, catalog variants, and audit trails match
byte for byte.

The previous signature chains each block to the one before it and each
request to the token's last block. `request` is what `Authz` decides on: the
domain, the ref (0 when the request is about the domain's objects), and the
verb. The rest is the HTTP request the signature is bound to (`Envelope`):
the method, the request target (path and query exactly as sent), the SHA-256
of the body, the timestamp, a 16-byte nonce, and—when a catalog request
carries a non-empty `Terrane-Selector` header (`selectorBytes`)—an optional
8th element holding `BLAKE3(selectorBytes)` (`Envelope.selectorHash`, omitted
when empty so non-selector requests preserve the 7-element encoding). The
gateway rebuilds the envelope from the request it received, so a signature moved to another
method, URL, body, time, or nonce does not verify (`request_bound`).

Different well-formed messages have different bytes (`Message.bytes_injective`),
which is the property `Authz.authorize_issued` and `Authz.Token.id_inj` ask
of the encoding: injectivity on the preimages it can write. `encode_injective`
proves it, and `issued_of_authorize` and `tokenId_injective` are those two
theorems for this encoding.

## Headers

```text
Authorization: Terrane <base64url(token bytes)>
Terrane-Proof: <base64url(CBOR [uint timestamp, bytes nonce, bytes signature])>
```

Base64url is the URL-safe alphabet without padding (`Base64`). The decoder
refuses padding, characters outside the alphabet, and trailing bits that are
not zero.

## Freshness and replay hardening

The timestamp is in seconds. The gateway refuses a request whose timestamp
is more than `skew` (300 s) from its own clock, and a nonce it has accepted
within that window (`Replay`). An entry is dropped once its timestamp is
more than `skew` in the past: from then on the timestamp check alone refuses
the request, so the gateway never stores a nonce for more than twice the
skew bound. A nonce is recorded only for a request that was allowed, so a
caller without a valid signature cannot fill the table or burn a nonce.

In fixed-width implementations (such as `u64` Unix timestamps):

* Compute freshness without addition overflow using
  `now.abs_diff(timestamp) <= skew`, which is mathematically equivalent to
  `fresh` (`fresh_iff_abs_diff`) without overflowing near `u64::MAX`.
* Track a monotonic high-water clock `max_seen_now := max(max_seen_now, now)`
  for `Replay` pruning and freshness checks (consistent with `Replay.Step.tick`
  requiring `now ≤ later`): if the host wall clock steps backward (e.g., via
  NTP adjustment), pruning with `max_seen_now` prevents prematurely evicting
  still-valid nonces or reopening already-closed windows.

## What an implementer must do

* Encode with `encode`; decode strictly and refuse wrong key and signature
  sizes, invalid UTF-8 on text fields, and tokens exceeding `withinLimits`.
  Verify every signature with strict RFC 8032 Ed25519 (`verify_strict`) over
  `Message.bytes`, never over the token's own bytes.
* Compute `Token.id` with double domain-prefixing
  (`BLAKE3("terrane-token-v1\0" ++ "terrane-token-root-v1\0" ++ CBOR(root))`).
* Build the `Envelope` from the request as received, before any
  normalization of the target.
* Check freshness (`now.abs_diff(timestamp) <= skew`) and the nonce with
  `Replay.accepts` against a monotonic high-water clock (`max_seen_now`)
  before acting, and call `Replay.record` only after `Authz.authorize`
  allowed the request.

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
* `issued_of_authorize`, `tokenId_injective`: `Authz.authorize_issued` and
  `Authz.Token.id_inj` instantiated with this encoding.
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

/-- Items written with `write` are read back by a reader that inverts it on
each item in the list. -/
theorem collect_map {α : Type} {write : α → Value} {one : Value → Option α}
    {items : List α} (inverse : ∀ a ∈ items, one (write a) = some a) :
    collect one (items.map write) = some items := by
  induction items with
  | nil => rfl
  | cons first rest ih =>
    simp [collect, inverse first List.mem_cons_self,
      ih fun a mem => inverse a (List.mem_cons_of_mem _ mem)]

/-- Canonical disclosure-domain validity (`Domains.Domain.valid`): `.public`, or
a private domain of `1..63` `[a-z0-9.-]` bytes distinct from `"public"` and
satisfying `validUtf8Name`. -/
abbrev domainValid : Domain → Bool := Domain.valid

/-- Whether a pattern segment is valid: a literal segment is a valid UTF-8
protocol name (`validUtf8Name`) and is neither `*` (`[0x2A]`) nor `**`
(`[0x2A, 0x2A]`), matching `Authz.Segment.wellFormed`. -/
def segmentValid : Segment → Bool
  | .literal name => validUtf8Name name && decide (name ≠ [0x2A]) && decide (name ≠ [0x2A, 0x2A])
  | .any => true

/-- Whether a pattern is wire-valid: every segment passes `segmentValid` and the
pattern is not empty (`⟨[], false⟩`), matching `Authz.Pattern.wellFormed` plus
strict UTF-8 protocol-name validation on literals. -/
def patternValid (pattern : Pattern) : Bool :=
  pattern.segments.all segmentValid && (pattern.rest || !pattern.segments.isEmpty)

/-- Every wire-valid pattern segment satisfies `Authz.Segment.wellFormed`. -/
theorem segmentValid_iff_wellFormed_utf8 (s : Segment) :
    segmentValid s = true ↔
      s.wellFormed = true ∧ (∀ name, s = .literal name → validUtf8Name name = true) := by
  cases s with
  | any => simp [segmentValid, Authz.Segment.wellFormed]
  | literal name =>
    simp only [segmentValid, Authz.Segment.wellFormed, Bool.and_eq_true, decide_eq_true_eq,
      Authz.Segment.literal.injEq, forall_eq']
    constructor
    · rintro ⟨⟨hUtf8, hNe1⟩, hNe2⟩
      exact ⟨⟨⟨validName_of_validUtf8Name hUtf8, hNe1⟩, hNe2⟩, hUtf8⟩
    · rintro ⟨⟨⟨_, hNe1⟩, hNe2⟩, hUtf8⟩
      exact ⟨⟨hUtf8, hNe1⟩, hNe2⟩

/-- `patternValid` aligns strictly with `Authz.Pattern.wellFormed` (rejecting
empty `⟨[], false⟩` and wildcard literals `*` / `**`), additionally enforcing
`validUtf8Name` on every literal segment. -/
theorem patternValid_iff_wellFormed_utf8 (pattern : Pattern) :
    patternValid pattern = true ↔
      pattern.wellFormed = true ∧
        (∀ name, Authz.Segment.literal name ∈ pattern.segments → validUtf8Name name = true) := by
  simp only [patternValid, Authz.Pattern.wellFormed, Bool.and_eq_true, List.all_eq_true]
  constructor
  · rintro ⟨hSegs, hNonEmpty⟩
    refine ⟨⟨fun s hs => ((segmentValid_iff_wellFormed_utf8 s).mp (hSegs s hs)).1, hNonEmpty⟩,
      fun name hMem => ((segmentValid_iff_wellFormed_utf8 _).mp (hSegs _ hMem)).2 name rfl⟩
  · rintro ⟨⟨hWf, hNonEmpty⟩, hUtf8⟩
    refine ⟨fun s hs => ?_, hNonEmpty⟩
    refine (segmentValid_iff_wellFormed_utf8 s).mpr ⟨hWf s hs, ?_⟩
    intro name hEq
    subst hEq
    exact hUtf8 name hs

/-- Every wire-valid pattern is well-formed under `Authz.Pattern.wellFormed`. -/
theorem patternValid_implies_wellFormed {pattern : Pattern} (h : patternValid pattern = true) :
    pattern.wellFormed = true :=
  ((patternValid_iff_wellFormed_utf8 pattern).mp h).1

/-- The empty pattern `⟨[], false⟩` is rejected by `patternValid`. -/
theorem patternValid_empty_false : patternValid ⟨[], false⟩ = false := rfl

/-- Wildcard literals `*` and `**` are rejected by `patternValid`. -/
theorem patternValid_wildcard_literal_false (rest : Bool) :
    patternValid ⟨[.literal [0x2A]], rest⟩ = false ∧
      patternValid ⟨[.literal [0x2A, 0x2A]], rest⟩ = false := by
  decide +revert

/-- Whether every component of a ref path is a valid UTF-8 protocol name. -/
def pathValid (path : Path) : Bool :=
  path.all validUtf8Name

/-- Whether a grant's domain and pattern are valid. -/
def grantValid (grant : Grant) : Bool :=
  domainValid grant.domain && patternValid grant.pattern

/-- Whether a list of `(key, value)` root claims is strictly sorted by key (so
no duplicate keys exist and wire representation is unique). -/
def claimsSorted : List (Bytes × Bytes) → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest => decide (a.1 < b.1) && claimsSorted (b :: rest)

/-- Whether a list of `(qualifiedKey, value)` provenance caveat requirements is
strictly sorted lexicographically by `(k, v)`, allowing multi-valued label
requirements while keeping canonical uniqueness. -/
def provenanceSorted : List (Bytes × Bytes) → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest =>
    (decide (a.1 < b.1) || (decide (a.1 = b.1) && decide (a.2 < b.2))) &&
      provenanceSorted (b :: rest)

/-- Qualified prefix for origin provenance labels (`origin.<name>`). -/
def originKeyPrefix : Bytes := ascii "origin."

/-- Qualified prefix for endorsed provenance labels (`endorsed.<name>`). -/
def endorsedKeyPrefix : Bytes := ascii "endorsed."

/-- Whether a `Caveat.provenance` qualified key is strictly scoped to
`"origin.<validUtf8Name>"` or `"endorsed.<validUtf8Name>"`. Forbids `"local.*"`
(host-local labels cannot be constrained in portable token caveats) and
unscoped keys. -/
def provenanceKeyValid (k : Bytes) : Bool :=
  (k.take originKeyPrefix.length == originKeyPrefix &&
    validUtf8Name (k.drop originKeyPrefix.length)) ||
  (k.take endorsedKeyPrefix.length == endorsedKeyPrefix &&
    validUtf8Name (k.drop endorsedKeyPrefix.length))

/-- Local labels (`"local.*"`) are never valid `Caveat.provenance` keys. -/
theorem provenanceKeyValid_local_false (rest : Bytes) :
    provenanceKeyValid (ascii "local." ++ rest) = false := by
  have h1 : ((ascii "local." ++ rest).take originKeyPrefix.length == originKeyPrefix) = false := by
    refine beq_false_of_ne fun heq => ?_
    have h0 := congrArg List.head? heq
    simp [originKeyPrefix, ascii] at h0
  have h2 : ((ascii "local." ++ rest).take endorsedKeyPrefix.length == endorsedKeyPrefix) = false := by
    refine beq_false_of_ne fun heq => ?_
    have h0 := congrArg List.head? heq
    simp [endorsedKeyPrefix, ascii] at h0
  simp [provenanceKeyValid, h1, h2]

/-- Whether a list of canonical root claims is valid: strictly sorted unique
keys, valid UTF-8 protocol name keys, and `0x00`-free valid UTF-8 values. -/
def claimsValid (claims : List (Bytes × Bytes)) : Bool :=
  claimsSorted claims &&
    claims.all fun kv => validUtf8Name kv.1 && validUtf8 kv.2 && !kv.2.contains 0x00

/-- Whether a `Caveat.provenance` label list is valid: non-empty, strictly
sorted by `(k, v)`, valid qualified keys, and `0x00`-free valid UTF-8 values. -/
def provenanceLabelsValid (labels : List (Bytes × Bytes)) : Bool :=
  !labels.isEmpty && provenanceSorted labels &&
    labels.all fun kv => provenanceKeyValid kv.1 && validUtf8 kv.2 && !kv.2.contains 0x00

/-- Whether a caveat's pattern or provenance labels are valid. -/
def caveatValid : Caveat → Bool
  | .before _ => true
  | .ref pattern => patternValid pattern
  | .provenance labels => provenanceLabelsValid labels

/-- Whether an authority block's text fields and claims are valid: its subject
is valid UTF-8 (`validUtf8`), every grant is valid, and its optional claims
are canonical and valid UTF-8. -/
def rootValid (block : RootBlock) : Bool :=
  validUtf8 block.subject && block.grants.all grantValid && claimsValid block.claims

/-- Whether an attenuation block's grants and caveats are valid. -/
def blockValid (block : Block) : Bool :=
  block.grants.all grantValid && block.caveats.all caveatValid

/-- Whether a token's text fields are valid: its authority block and every
attenuation block. -/
def tokenValid (token : Token) : Bool :=
  rootValid token.root && token.links.all fun link => blockValid link.block

/-- Whether a request's domain and optional ref path are valid. -/
def requestValid (request : Request) : Bool :=
  domainValid request.domain &&
    match request.ref with
    | none => true
    | some name => pathValid name

/-- A domain: 0 for `public`, the name as text for a private domain. -/
def domainValue : Domain → Value
  | .public => .uint 0
  | .private name => .text name

/-- Reads a domain. Refuses private domain names that fail `Domain.valid`. -/
def domainOf : Value → Option Domain
  | .uint 0 => some .public
  | .text name => if (Domain.private name).valid then some (.private name) else none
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

/-- Reads a pattern segment. Refuses literal segments that fail `segmentValid`
(non-UTF-8 protocol names or wildcard literals `"*"` / `"**"`). -/
def segmentOf : Value → Option Segment
  | .text name => if segmentValid (.literal name) then some (.literal name) else none
  | .uint 0 => some .any
  | _ => none

/-- A pattern: its segments, then 1 if it ends in `**` and 0 if not. -/
def patternValue (pattern : Pattern) : Value :=
  .array [.array (pattern.segments.map segmentValue), .uint (if pattern.rest then 1 else 0)]

/-- Reads a pattern, enforcing `patternValid` (non-empty unless `rest = true`,
and every segment valid). -/
def patternOf : Value → Option Pattern
  | .array [.array segments, .uint flag] =>
    match collect segmentOf segments, flag with
    | some segments, 0 =>
      let pat : Pattern := ⟨segments, false⟩
      if patternValid pat then some pat else none
    | some segments, 1 =>
      let pat : Pattern := ⟨segments, true⟩
      if patternValid pat then some pat else none
    | _, _ => none
  | _ => none

/-- A ref name: its components as text. -/
def pathValue (path : Path) : Value :=
  .array (path.map .text)

/-- Reads one path component. Refuses components that are not valid UTF-8
protocol names (`validUtf8Name`). -/
def textOf : Value → Option Bytes
  | .text content => if validUtf8Name content then some content else none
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

/-- Encodes a canonical claim list as an array of `[text key, text value]`
pairs. -/
def claimsValue (claims : List (Bytes × Bytes)) : Value :=
  .array (claims.map fun kv => .array [.text kv.1, .text kv.2])

/-- Reads one `[text key, text value]` pair, refusing invalid UTF-8 keys/values
or `0x00` bytes in values. -/
def claimPairOf : Value → Option (Bytes × Bytes)
  | .array [.text k, .text v] =>
    if validUtf8Name k && validUtf8 v && !v.contains 0x00 then some (k, v) else none
  | _ => none

/-- Reads a canonical claim list, requiring strict key ordering and valid
UTF-8 keys/values. -/
def claimsOf : Value → Option (List (Bytes × Bytes))
  | .array items =>
    match collect claimPairOf items with
    | some claims => if claimsSorted claims then some claims else none
    | none => none
  | _ => none

/-- Reads one `[text qualifiedKey, text value]` pair for `Caveat.provenance`,
refusing `0x00` bytes in values. -/
def provenancePairOf : Value → Option (Bytes × Bytes)
  | .array [.text k, .text v] =>
    if provenanceKeyValid k && validUtf8 v && !v.contains 0x00 then some (k, v) else none
  | _ => none

/-- Reads a `Caveat.provenance` label list, requiring non-emptiness, strict
`(k, v)` ordering, and valid qualified UTF-8 keys/values. -/
def provenanceLabelsOf : Value → Option (List (Bytes × Bytes))
  | .array items =>
    match collect provenancePairOf items with
    | some labels =>
      if !labels.isEmpty && provenanceSorted labels then some labels else none
    | none => none
  | _ => none

/-- A caveat: a number for its kind, then its fields. Tag `2` (retired
`Caveat.epoch`) is permanently reserved and never emitted or decoded. -/
def caveatValue : Caveat → Value
  | .before time => .array [.uint 0, .uint time]
  | .ref pattern => .array [.uint 1, patternValue pattern]
  | .provenance labels => .array [.uint 3, claimsValue labels]

/-- Reads a caveat. CBOR tag `2` (retired `Caveat.epoch`) is explicitly
reserved and rejected (`none`). -/
def caveatOf : Value → Option Caveat
  | .array [.uint 0, .uint time] => some (.before time)
  | .array [.uint 1, pattern] => (patternOf pattern).map .ref
  | .array (.uint 2 :: _) => none
  | .array [.uint 3, labels] => (provenanceLabelsOf labels).map .provenance
  | _ => none

/-- Retired CBOR caveat tag `2` is permanently reserved and unconditionally
rejected on decode for every payload shape. -/
theorem caveatOf_tag2_reserved (rest : List Value) :
    caveatOf (.array (.uint 2 :: rest)) = none :=
  rfl

/-- The authority block: subject, grants, expiry, holder key, and an optional
5th element carrying non-empty canonical claims. When `claims = []`, emits the
exact 4-element array for backwards compatibility with all v1 tokens. -/
def rootValue (block : RootBlock) : Value :=
  if block.claims.isEmpty then
    .array [.text block.subject, .array (block.grants.map grantValue), .uint block.expiry,
      .bytes block.holder]
  else
    .array [.text block.subject, .array (block.grants.map grantValue), .uint block.expiry,
      .bytes block.holder, claimsValue block.claims]

/-- Reads an authority block. Refuses a subject that is not valid UTF-8, and
refuses an empty 5th element so canonical encoding stays injective. -/
def rootOf : Value → Option RootBlock
  | .array [.text subject, .array grants, .uint expiry, .bytes holder] =>
    if validUtf8 subject then
      (collect grantOf grants).map fun grants => ⟨subject, grants, expiry, holder, []⟩
    else none
  | .array [.text subject, .array grants, .uint expiry, .bytes holder, claims] =>
    if validUtf8 subject then
      match collect grantOf grants, claimsOf claims with
      | some grants, some cs =>
        if cs.isEmpty then none else some ⟨subject, grants, expiry, holder, cs⟩
      | _, _ => none
    else none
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

/-- A valid domain is read back. -/
theorem domain_roundtrip {domain : Domain} (valid : domainValid domain = true) :
    domainOf (domainValue domain) = some domain := by
  cases domain with
  | «public» => rfl
  | «private» name => simp [domainValue, domainOf, domainValid] at valid ⊢; exact valid

/-- A verb is read back. -/
theorem verb_roundtrip (verb : Verb) : verbOf (verbValue verb) = some verb := by
  cases verb <;> rfl

/-- A valid segment is read back. -/
theorem segment_roundtrip {segment : Segment} (valid : segmentValid segment = true) :
    segmentOf (segmentValue segment) = some segment := by
  cases segment with
  | any => rfl
  | literal name =>
    simp [segmentValue, segmentOf, valid]

/-- A valid pattern is read back. -/
theorem pattern_roundtrip {pattern : Pattern} (valid : patternValid pattern = true) :
    patternOf (patternValue pattern) = some pattern := by
  obtain ⟨segments, rest⟩ := pattern
  have hSegs : ∀ s ∈ segments, segmentValid s = true := by
    simp only [patternValid, Bool.and_eq_true, List.all_eq_true] at valid
    exact valid.1
  have read := collect_map fun s mem => segment_roundtrip (hSegs s mem)
  cases rest <;> simp [patternValue, patternOf, read, valid]

/-- A valid ref name is read back. -/
theorem path_roundtrip {path : Path} (valid : pathValid path = true) :
    pathOf (pathValue path) = some path := by
  simp only [pathValid, List.all_eq_true] at valid
  have read : collect textOf (path.map Value.text) = some path :=
    collect_map fun c mem => by simp [textOf, valid c mem]
  simp [pathValue, pathOf, read]

/-- A valid grant is read back. -/
theorem grant_roundtrip {grant : Grant} (valid : grantValid grant = true) :
    grantOf (grantValue grant) = some grant := by
  simp only [grantValid, Bool.and_eq_true] at valid
  have verbs : collect verbOf (grant.verbs.map verbValue) = some grant.verbs :=
    collect_map fun v _ => verb_roundtrip v
  simp [grantValue, grantOf, domain_roundtrip valid.1, pattern_roundtrip valid.2, verbs]

/-- Valid canonical claims are read back. -/
theorem claims_roundtrip {claims : List (Bytes × Bytes)} (valid : claimsValid claims = true) :
    claimsOf (claimsValue claims) = some claims := by
  simp only [claimsValid, Bool.and_eq_true, List.all_eq_true] at valid
  have pairs : collect claimPairOf (claims.map fun kv => Value.array [.text kv.1, .text kv.2]) =
      some claims :=
    collect_map fun kv mem => by
      have h := valid.2 kv mem
      simp only [claimPairOf, h.1.1, h.1.2, h.2, Bool.and_self, ↓reduceIte]
  simp [claimsValue, claimsOf, pairs, valid.1]

/-- Valid provenance caveat labels are read back. -/
theorem provenanceLabels_roundtrip {labels : List (Bytes × Bytes)}
    (valid : provenanceLabelsValid labels = true) :
    provenanceLabelsOf (claimsValue labels) = some labels := by
  simp only [provenanceLabelsValid, Bool.and_eq_true, List.all_eq_true] at valid
  have pairs : collect provenancePairOf (labels.map fun kv => Value.array [.text kv.1, .text kv.2]) =
      some labels :=
    collect_map fun kv mem => by
      have h := valid.2 kv mem
      simp only [provenancePairOf, h.1.1, h.1.2, h.2, Bool.and_self, ↓reduceIte]
  simp [claimsValue, provenanceLabelsOf, pairs, valid.1.1, valid.1.2]

/-- A valid caveat is read back. -/
theorem caveat_roundtrip {caveat : Caveat} (valid : caveatValid caveat = true) :
    caveatOf (caveatValue caveat) = some caveat := by
  cases caveat with
  | before _ => rfl
  | ref pattern => simp [caveatValue, caveatOf, pattern_roundtrip valid]
  | provenance labels => simp [caveatValue, caveatOf, provenanceLabels_roundtrip valid]

/-- A valid authority block is read back. -/
theorem root_roundtrip {block : RootBlock} (valid : rootValid block = true) :
    rootOf (rootValue block) = some block := by
  obtain ⟨subject, grants, expiry, holder, claims⟩ := block
  simp only [rootValid, Bool.and_eq_true, List.all_eq_true] at valid
  have hGrants := collect_map fun g mem => grant_roundtrip (valid.1.2 g mem)
  cases claims with
  | nil =>
    simp [rootValue, rootOf, valid.1.1, hGrants]
  | cons hd tl =>
    have hClaims := claims_roundtrip valid.2
    simp [rootValue, rootOf, valid.1.1, hGrants, hClaims]

/-- A valid attenuation block is read back. -/
theorem block_roundtrip {block : Block} (valid : blockValid block = true) :
    blockOf (blockValue block) = some block := by
  simp only [blockValid, Bool.and_eq_true, List.all_eq_true] at valid
  have grants := collect_map fun g mem => grant_roundtrip (valid.1 g mem)
  have caveats := collect_map fun c mem => caveat_roundtrip (valid.2 c mem)
  simp [blockValue, blockOf, grants, caveats]

/-- A valid signed block is read back. -/
theorem link_roundtrip {link : Link} (valid : blockValid link.block = true) :
    linkOf (linkValue link) = some link := by
  simp [linkValue, linkOf, block_roundtrip valid]

/-- A valid token is read back. -/
theorem token_roundtrip {token : Token} (valid : tokenValid token = true) :
    tokenOf (tokenValue token) = some token := by
  simp only [tokenValid, Bool.and_eq_true, List.all_eq_true] at valid
  have links := collect_map fun l mem => link_roundtrip (valid.2 l mem)
  simp [tokenValue, tokenOf, root_roundtrip valid.1, links]

/-- What a valid request asks is read back. -/
theorem request_roundtrip {request : Request} (valid : requestValid request = true) :
    requestOf (requestValue request) = some request := by
  obtain ⟨domain, ref, verb⟩ := request
  simp only [requestValid, Bool.and_eq_true] at valid
  cases ref with
  | none => simp [requestValue, requestOf, domain_roundtrip valid.1, verb_roundtrip]
  | some name =>
    have read := path_roundtrip valid.2
    simp only [requestValue, pathValue] at read ⊢
    simp [requestOf, domain_roundtrip valid.1, verb_roundtrip, read]

/-! ## Token bytes and wire DoS bounds -/

/-- The length of an Ed25519 public key, in bytes. -/
def keySize : Nat := 32

/-- The length of an Ed25519 signature, in bytes. -/
def signatureSize : Nat := 64

/-- Maximum encoded byte length of a token on the wire (16 KiB). -/
def maxTokenBytes : Nat := 16384

/-- Maximum number of attenuation links in a token chain. -/
def maxLinks : Nat := 16

/-- Maximum number of grants in a single block (authority or attenuation). -/
def maxGrantsPerBlock : Nat := 64

/-- Maximum number of caveats in a single attenuation block. -/
def maxCaveatsPerBlock : Nat := 64

/-- Maximum number of segments in any ref pattern. -/
def maxPatternSegments : Nat := 64

/-- Maximum number of claims in a root authority block or provenance caveat. -/
def maxClaims : Nat := 64

/-- Whether a pattern respects the segment-count bound (`maxPatternSegments`). -/
def patternWithinLimits (pattern : Pattern) : Bool :=
  decide (pattern.segments.length ≤ maxPatternSegments)

/-- Whether a caveat respects the pattern segment and claim bounds. -/
def caveatWithinLimits : Caveat → Bool
  | .before _ => true
  | .ref pattern => patternWithinLimits pattern
  | .provenance labels => decide (labels.length ≤ maxClaims)

/-- Whether a token and its encoded byte length stay within the wire DoS
bounds: total bytes at most `maxTokenBytes`, chain length at most `maxLinks`,
grants per block at most `maxGrantsPerBlock`, caveats per block at most
`maxCaveatsPerBlock`, pattern segments at most `maxPatternSegments`, and
root claims at most `maxClaims`. -/
def withinLimits (token : Token) (encodedLen : Nat) : Bool :=
  decide (encodedLen ≤ maxTokenBytes) &&
    decide (token.links.length ≤ maxLinks) &&
    decide (token.root.grants.length ≤ maxGrantsPerBlock) &&
    decide (token.root.claims.length ≤ maxClaims) &&
    (token.root.grants.all fun grant => patternWithinLimits grant.pattern) &&
    (token.links.all fun link =>
      decide (link.block.grants.length ≤ maxGrantsPerBlock) &&
      decide (link.block.caveats.length ≤ maxCaveatsPerBlock) &&
      (link.block.grants.all fun grant => patternWithinLimits grant.pattern) &&
      (link.block.caveats.all caveatWithinLimits))

/-- Whether every holder key and every signature of a token has the size
Ed25519 fixes. -/
def sized (token : Token) : Bool :=
  token.root.holder.length == keySize && token.signature.length == signatureSize &&
    token.links.all fun link =>
      link.block.holder.length == keySize && link.signature.length == signatureSize

/-- Whether a token can be written: its value is well-formed CBOR, its keys
and signatures have the right sizes, and every text field obeys RFC 8949
UTF-8 / `validUtf8Name`. -/
def wellFormed (token : Token) : Bool :=
  (tokenValue token).wellFormed && sized token && tokenValid token

/-- The bytes of a token. -/
def encode (token : Token) : Bytes :=
  Cbor.encode (tokenValue token)

/-- The token some bytes denote. Rejects inputs exceeding `maxTokenBytes` before
decoding CBOR, enforces `withinLimits` alongside `wellFormed`, and requires
strict canonical re-encoding. -/
def decode (bytes : Bytes) : Option Token :=
  if bytes.length > maxTokenBytes then none
  else
    match (Cbor.decode bytes).bind tokenOf with
    | some token =>
      if wellFormed token && withinLimits token bytes.length && encode token == bytes then
        some token
      else none
    | none => none

/-- A well-formed token within wire DoS limits is read back from its bytes. -/
theorem decode_encode {token : Token} (wf : wellFormed token = true)
    (lim : withinLimits token (encode token).length = true) :
    decode (encode token) = some token := by
  have parts : (tokenValue token).wellFormed = true ∧ tokenValid token = true := by
    simp only [wellFormed, Bool.and_eq_true] at wf
    exact ⟨wf.1.1, wf.2⟩
  have hLen : (encode token).length ≤ maxTokenBytes := by
    simp only [withinLimits, Bool.and_eq_true, decide_eq_true_eq] at lim
    exact lim.1.1.1.1.1
  have hNotGt : ¬ (encode token).length > maxTokenBytes := by omega
  have hEnc : Cbor.decode (encode token) = some (tokenValue token) :=
    Cbor.decode_encode _ parts.1
  simp [decode, hNotGt, hEnc, token_roundtrip parts.2, wf, lim]

/-- `decode` accepts exactly the encodings of well-formed, limit-respecting
tokens: a token has one byte string, and nothing else is read as a token. -/
theorem decode_eq_some_iff (bytes : Bytes) (token : Token) :
    decode bytes = some token ↔
      wellFormed token = true ∧ withinLimits token bytes.length = true ∧ encode token = bytes := by
  constructor
  · intro read
    unfold decode at read
    split at read
    · cases read
    · split at read
      · split at read
        · next checked =>
          cases read
          simp only [Bool.and_eq_true, beq_iff_eq] at checked
          exact ⟨checked.1.1, checked.1.2, checked.2⟩
        · cases read
      · cases read
  · rintro ⟨wf, lim, rfl⟩
    exact decode_encode wf lim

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
  /-- Optional BLAKE3-256 digest of the canonical CBOR `Provenance.Selector`
  bytes (`[]` when the request uses the default selector, preserving the
  7-element CBOR array; 32 bytes when an explicit selector is supplied,
  encoded as an 8th array element). -/
  selectorHash : Bytes := []
  deriving DecidableEq, Repr

/-- Whether an envelope's CBOR text fields (`method` and `target`) are valid
UTF-8. -/
def Envelope.valid (envelope : Envelope) : Bool :=
  validUtf8 envelope.method && validUtf8 envelope.target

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
    let base : List Value :=
      [.bytes previous, requestValue asked, .text envelope.method, .text envelope.target,
       .bytes envelope.bodyHash, .uint envelope.timestamp, .bytes envelope.nonce]
    .array (if envelope.selectorHash.isEmpty then base else base ++ [.bytes envelope.selectorHash])

/-- The bytes a signature is made over: the domain string, a zero byte, and
the canonical encoding of the signed fields. -/
def Message.bytes (message : Message) : Bytes :=
  message.domain ++ 0x00 :: Cbor.encode message.value

/-- Whether every CBOR text field of a message obeys RFC 8949 UTF-8 and
protocol name rules (`validUtf8` / `validUtf8Name`). -/
def Message.valid : Message → Bool
  | .root signed => rootValid signed
  | .block _ signed => blockValid signed
  | .request _ asked envelope => requestValid asked && envelope.valid

/-- Whether a message can be written: its CBOR value is well-formed and every
text field is valid UTF-8 / `validUtf8Name`. -/
def Message.wellFormed (message : Message) : Bool :=
  message.value.wellFormed && message.valid

/-- No domain string holds a zero byte. -/
theorem Message.domain_no_zero (message : Message) : (0 : UInt8) ∉ message.domain := by
  cases message <;> simp only [Message.domain] <;> decide

/-- Well-formed messages with the same bytes are the same message. A
signature therefore speaks for one block or one request and nothing else. -/
theorem Message.bytes_injective {a b : Message} (wa : a.wellFormed = true)
    (wb : b.wellFormed = true) (same : a.bytes = b.bytes) : a = b := by
  simp only [Message.wellFormed, Bool.and_eq_true] at wa wb
  obtain ⟨label, encoded⟩ :=
    Ident.zero_terminated_injective a.domain_no_zero b.domain_no_zero same
  have value := Cbor.encode_injective wa.1 wb.1 encoded
  rcases a with x | ⟨p, x⟩ | ⟨p, x, e⟩ <;> rcases b with y | ⟨q, y⟩ | ⟨q, y, f⟩ <;>
    simp only [Message.domain] at label <;> first
    | exact absurd label (by decide)
    | skip
  · have read := congrArg rootOf value
    simp only [Message.value, root_roundtrip wa.2, root_roundtrip wb.2, Option.some.injEq] at read
    rw [read]
  · simp only [Message.value, Value.array.injEq, List.cons.injEq, Value.bytes.injEq] at value
    have read := congrArg blockOf value.2.1
    simp only [block_roundtrip wa.2, block_roundtrip wb.2, Option.some.injEq] at read
    rw [value.1, read]
  · simp only [Message.valid, Bool.and_eq_true] at wa wb
    simp only [Message.value] at value
    cases he : e.selectorHash.isEmpty <;> cases hf : f.selectorHash.isEmpty <;>
      simp only [he, hf, Bool.false_eq_true, ↓reduceIte,
        List.cons_append, List.nil_append, Value.array.injEq, List.cons.injEq,
        Value.bytes.injEq, Value.text.injEq, Value.uint.injEq] at value
    · obtain ⟨previous, asked, method, target, hash, time, nonce, selH, -⟩ := value
      have read := congrArg requestOf asked
      simp only [request_roundtrip wa.2.1, request_roundtrip wb.2.1, Option.some.injEq] at read
      obtain ⟨_, _, _, _, _, _⟩ := e
      obtain ⟨_, _, _, _, _, _⟩ := f
      simp only at method target hash time nonce selH
      rw [previous, read, method, target, hash, time, nonce, selH]
    · simp at value
    · simp at value
    · obtain ⟨previous, asked, method, target, hash, time, nonce, -⟩ := value
      have read := congrArg requestOf asked
      simp only [request_roundtrip wa.2.1, request_roundtrip wb.2.1, Option.some.injEq] at read
      have heNil : e.selectorHash = [] := List.isEmpty_iff.mp he
      have hfNil : f.selectorHash = [] := List.isEmpty_iff.mp hf
      obtain ⟨_, _, _, _, _, _⟩ := e
      obtain ⟨_, _, _, _, _, _⟩ := f
      simp only at method target hash time nonce heNil hfNil
      rw [previous, read, method, target, hash, time, nonce, heNil, hfNil]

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
`Authz.authorize_issued` for the concrete encoding. -/
theorem issued_of_authorize {issued : RootBlock → Prop} {issuers : List Key} {now : Nat}
    (unforgeable : ∀ key, key ∈ issuers → ∀ message signature,
      verify key message signature = true →
        ∃ block, issued block ∧ (Message.root block).wellFormed = true ∧
          message = (Message.root block).bytes)
    {token : Token} (wf : (Message.root token.root).wellFormed = true) {request : Request}
    {possession : Signature}
    (allowed : authorize (scheme verify envelope) issuers now token request possession =
      true) :
    issued token.root :=
  authorize_issued (formed := fun preimage => preimageWellFormed envelope preimage = true)
    (fun _ _ wa wb same => encode_injective verify envelope wa wb same) unforgeable wf allowed

/-- Tokens with the same identifier have the same authority block, given a
collision-free hash. This is `Authz.Token.id_inj` for the concrete encoding.
With `Ident.id`, the identifier hashes
`"terrane-token-v1\0" ++ "terrane-token-root-v1\0" ++ CBOR(root)` (double
domain-prefixing) and does not depend on the envelope or the signature
algorithm. -/
theorem tokenId_injective {hash : Hash} (collisionFree : CollisionFree hash)
    {verify' : Key → Bytes → Signature → Bool} {envelope' : Envelope} {a b : Token}
    (wa : (Message.root a.root).wellFormed = true) (wb : (Message.root b.root).wellFormed = true)
    (same : a.id hash (scheme verify envelope) = b.id hash (scheme verify' envelope')) :
    a.root = b.root :=
  Token.id_inj (scheme := scheme verify envelope) collisionFree
    (formed := fun preimage => preimageWellFormed envelope preimage = true)
    (fun _ _ wa wb same => encode_injective verify envelope wa wb same) wa wb same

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

/-- Exact encoded character length of unpadded base64url. -/
theorem encode_length : ∀ bytes : Bytes, (encode bytes).length = (bytes.length * 4 + 2) / 3
  | _ :: _ :: _ :: rest => by
    have ih := encode_length rest
    simp only [encode, List.length_cons, ih]
    omega
  | [_, _] => by simp [encode]
  | [_] => by simp [encode]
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

/-- A well-formed, limit-respecting token is read back from its header. -/
theorem parseAuthorization_authorization {token : Token} (wf : wellFormed token = true)
    (lim : withinLimits token (encode token).length = true) :
    parseAuthorization (authorization token) = some token := by
  have length : authorizationScheme.length = 8 := by decide
  unfold parseAuthorization authorization
  rw [List.take_left' length, List.drop_left' length]
  simp [Base64.decode_encode, decode_encode wf lim]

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
    simp [Proof.value, Cbor.Value.wellFormed, Cbor.wellFormedItems, Cbor.depthItems,
      Cbor.Value.depth, Cbor.maxCborDepth, wf.1.1, wf.1.2, wf.2, three, nonce, signature]
  simp only [Proof.parse, Proof.header, Base64.decode_encode, Option.bind_some,
    Cbor.decode_encode _ valueWf]
  simp only [Proof.value]
  simp [wf]

/-- The HTTP header name carrying an explicit canonical CBOR
`Provenance.Selector` (unpadded base64url). -/
def selectorHeaderName : Bytes :=
  Ident.ascii "Terrane-Selector"

/-- Maximum allowed byte length of a decoded canonical CBOR `Terrane-Selector`
payload (4 KiB), preventing oversized CBOR allocations before decoding. -/
def maxSelectorBytes : Nat := 4096

/-- Maximum allowed character length of an unpadded base64url `Terrane-Selector`
HTTP header value (`ceil(4096 * 4 / 3) = 5462`), enforced BEFORE invoking
base64 decoding so servers can reject oversized headers in O(1) without
allocating decode buffers. -/
def maxSelectorHeaderChars : Nat := 5462

/-- Encodes canonical CBOR `Provenance.Selector` bytes into the unpadded
base64url `Terrane-Selector` HTTP header value. -/
def selectorHeader (selectorCborBytes : Bytes) : Bytes :=
  Base64.encode selectorCborBytes

/-- Decodes a `Terrane-Selector` HTTP header value (unpadded base64url,
rejecting empty headers, headers exceeding `maxSelectorHeaderChars` before
base64 decoding, padding, non-canonical trailing bits, and decoded payloads
outside `1..maxSelectorBytes`). -/
def parseSelectorHeader (headerVal : Bytes) : Option Bytes :=
  if headerVal.isEmpty || maxSelectorHeaderChars < headerVal.length then none
  else
    (Base64.decode headerVal).bind fun bs =>
      if !bs.isEmpty && bs.length ≤ maxSelectorBytes then some bs else none

/-- An empty `Terrane-Selector:` header value is rejected rather than silently
falling back to a default selector. -/
theorem parseSelectorHeader_empty : parseSelectorHeader [] = none := rfl

/-- Every non-empty canonical CBOR selector payload within `maxSelectorBytes`
round-trips exactly through `selectorHeader` and `parseSelectorHeader`. -/
theorem parseSelectorHeader_selectorHeader {bs : Bytes} (hPos : 0 < bs.length)
    (hLen : bs.length ≤ maxSelectorBytes) :
    parseSelectorHeader (selectorHeader bs) = some bs := by
  have hEncLen : (Base64.encode bs).length = (bs.length * 4 + 2) / 3 := Base64.encode_length bs
  have hEncPos : (Base64.encode bs).isEmpty = false := by
    have hGt : 0 < (Base64.encode bs).length := by rw [hEncLen]; omega
    cases hE : Base64.encode bs with
    | nil => rw [hE] at hGt; simp at hGt
    | cons _ _ => rfl
  have hEncBound : ¬ (maxSelectorHeaderChars < (Base64.encode bs).length) := by
    rw [hEncLen]; unfold maxSelectorHeaderChars maxSelectorBytes at *; omega
  have hBsNe : bs ≠ [] := List.ne_nil_of_length_pos hPos
  simp [parseSelectorHeader, selectorHeader, hEncPos, hEncBound, Base64.decode_encode,
    hBsNe, hLen]

/-- Every decoded `Terrane-Selector` header payload is non-empty, within
`maxSelectorBytes`, and came from a header value within `maxSelectorHeaderChars`. -/
theorem parseSelectorHeader_within_limit {headerVal bs : Bytes}
    (h : parseSelectorHeader headerVal = some bs) :
    0 < headerVal.length ∧ headerVal.length ≤ maxSelectorHeaderChars ∧
      0 < bs.length ∧ bs.length ≤ maxSelectorBytes := by
  unfold parseSelectorHeader at h
  split at h
  · cases h
  · rename_i hHdr
    simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hHdr
    rw [Option.bind_eq_some_iff] at h
    obtain ⟨raw, _, hIf⟩ := h
    split at hIf
    · rename_i hOk
      cases hIf
      simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq] at hOk
      have hHdrPos : 0 < headerVal.length := by
        cases headerVal with
        | nil => simp at hHdr
        | cons _ _ => simp
      have hBsPos : 0 < bs.length := by
        cases bs with
        | nil => simp at hOk
        | cons _ _ => simp
      exact ⟨hHdrPos, Nat.not_lt.mp hHdr.2, hBsPos, hOk.2⟩
    · cases hIf

/-! ## Token Bundle File Format (`--token FILE`, `Exposure.tokenFile`) -/

/-- A token bundle stored on disk (mode `0600`) pairing a canonical encoded
`Authz.Token` with its 32-byte Ed25519 holder private seed. -/
structure TokenBundle where
  /-- The authorization token carried in the bundle. -/
  token : Token
  /-- The 32-byte Ed25519 holder private seed matching `token.holder`. -/
  secretKey : Bytes
  deriving DecidableEq, Repr

/-- Whether a `TokenBundle` is wire-valid: the token is well-formed and within
`withinLimits`, and `secretKey` is 32 bytes. -/
def TokenBundle.wellFormed (b : TokenBundle) : Bool :=
  Format.Token.wellFormed b.token && withinLimits b.token (encode b.token).length &&
    (b.secretKey.length == keySize)

/-- Canonical CBOR `Format.Layout` for on-disk token bundle files:
`[token_cbor_bytes, holder_privkey_32B]`. -/
def tokenBundleLayout : Format.Layout TokenBundle where
  toValue b := .array [.bytes (encode b.token), .bytes b.secretKey]
  fromValue
    | .array [.bytes tokBytes, .bytes sk] =>
      if sk.length = keySize then
        (decode tokBytes).map fun tok => ⟨tok, sk⟩
      else none
    | _ => none

/-- `tokenBundleLayout` is exact: every accepted CBOR value re-encodes identically. -/
theorem tokenBundleLayout_exact : tokenBundleLayout.Exact := by
  intro v b h
  unfold tokenBundleLayout at h ⊢
  dsimp only at h ⊢
  split at h
  · rename_i tokBytes sk
    split at h
    · simp only [Option.map_eq_some_iff] at h
      obtain ⟨tok, hDec, rfl⟩ := h
      have hEnc := (decode_eq_some_iff tokBytes tok).mp hDec
      simp [hEnc.2.2]
    · cases h
  · cases h

/-- A `TokenBundle` is valid for `tokenBundleLayout` iff `b.wellFormed = true`. -/
theorem tokenBundleLayout_valid_iff (b : TokenBundle) :
    tokenBundleLayout.Valid b ↔ b.wellFormed = true := by
  cases b with
  | mk tok sk =>
    simp only [Format.Layout.Valid, TokenBundle.wellFormed, Bool.and_eq_true, beq_iff_eq]
    constructor
    · rintro ⟨_, hFrom⟩
      unfold tokenBundleLayout at hFrom
      dsimp only at hFrom
      split at hFrom
      · rename_i hSk
        simp only [Option.map_eq_some_iff] at hFrom
        obtain ⟨tok', hDec, hEq⟩ := hFrom
        cases hEq
        have hRes := (decode_eq_some_iff _ tok).mp hDec
        exact ⟨⟨hRes.1, hRes.2.1⟩, hSk⟩
      · cases hFrom
    · rintro ⟨⟨hTokWf, hTokLim⟩, hSk⟩
      have hTwo : (2 : Nat) < Cbor.limit := by decide
      have hKeyLim : keySize < Cbor.limit := by decide
      have hEncLen : (encode tok).length < Cbor.limit := by
        simp only [withinLimits, Bool.and_eq_true, decide_eq_true_eq] at hTokLim
        have hMax : maxTokenBytes < Cbor.limit := by decide
        omega
      refine ⟨?_, ?_⟩
      · simp [tokenBundleLayout, Cbor.Value.wellFormed, Cbor.wellFormedItems, Cbor.depthItems,
          Cbor.Value.depth, Cbor.maxCborDepth, hTwo, hEncLen, hSk, hKeyLim]
      · simp only [tokenBundleLayout, hSk, ↓reduceIte, Option.map_eq_some_iff]
        exact ⟨tok, decode_encode hTokWf hTokLim, rfl⟩

/-- Canonical CBOR bytes of a `TokenBundle`. -/
def encodeTokenBundle (b : TokenBundle) : Bytes :=
  tokenBundleLayout.encode b

/-- Strict decoder for on-disk `TokenBundle` files. -/
def decodeTokenBundle (bs : Bytes) : Option TokenBundle :=
  tokenBundleLayout.decode bs

/-- `decodeTokenBundle` accepts exactly the encodings of well-formed bundles. -/
theorem decodeTokenBundle_eq_some_iff (bs : Bytes) (b : TokenBundle) :
    decodeTokenBundle bs = some b ↔ b.wellFormed = true ∧ encodeTokenBundle b = bs := by
  rw [← tokenBundleLayout_valid_iff]
  exact Format.Layout.decode_eq_some_iff tokenBundleLayout_exact bs b

/-- The envelope of a received request: its method, its target, the hash of
its body, the timestamp and nonce of its proof, and the optional BLAKE3 digest
of any explicit canonical CBOR `Provenance.Selector` bytes. -/
def Envelope.of (method target body : Bytes) (proof : Proof) (selectorBytes : Bytes := []) :
    Envelope where
  method := method
  target := target
  bodyHash := Sha256.hash body
  timestamp := proof.timestamp
  nonce := proof.nonce
  selectorHash := if selectorBytes.isEmpty then [] else Blake3.hash256 selectorBytes

/-- **Selector Signature Binding (`envelope_binds_selector`):**
Two well-formed request signatures with identical preimage bytes MUST carry the
same `selectorBytes` (unless they exhibit a concrete BLAKE3-256 collision
`s₁ ≠ s₂ ∧ Blake3.hash256 s₁ = Blake3.hash256 s₂`). A MitM therefore cannot
strip, inject, or modify `selectorBytes` without invalidating
`Terrane-Proof`. -/
theorem envelope_binds_selector {verify verify' : Key → Bytes → Signature → Bool}
    {m₁ t₁ b₁ s₁ m₂ t₂ b₂ s₂ : Bytes} {pr₁ pr₂ : Proof}
    {p q : Signature} {x y : Request}
    (wa : preimageWellFormed (Envelope.of m₁ t₁ b₁ pr₁ s₁) (.request p x) = true)
    (wb : preimageWellFormed (Envelope.of m₂ t₂ b₂ pr₂ s₂) (.request q y) = true)
    (same : (scheme verify (Envelope.of m₁ t₁ b₁ pr₁ s₁)).encode (.request p x) =
      (scheme verify' (Envelope.of m₂ t₂ b₂ pr₂ s₂)).encode (.request q y)) :
    s₁ = s₂ ∨ (s₁ ≠ s₂ ∧ Blake3.hash256 s₁ = Blake3.hash256 s₂) := by
  have hEnv := (request_bound wa wb same).1
  have hSel : (Envelope.of m₁ t₁ b₁ pr₁ s₁).selectorHash =
      (Envelope.of m₂ t₂ b₂ pr₂ s₂).selectorHash :=
    congrArg Envelope.selectorHash hEnv
  simp only [Envelope.of] at hSel
  cases hs₁ : s₁.isEmpty <;> cases hs₂ : s₂.isEmpty <;>
    simp only [hs₁, hs₂, Bool.false_eq_true, ↓reduceIte] at hSel
  · by_cases hEq : s₁ = s₂
    · exact .inl hEq
    · exact .inr ⟨hEq, hSel⟩
  · have hLen : (Blake3.hash256 s₁).length = 0 := congrArg List.length hSel
    have h32 := Blake3.hash256_length s₁
    omega
  · have hLen : (Blake3.hash256 s₂).length = 0 := (congrArg List.length hSel).symm
    have h32 := Blake3.hash256_length s₂
    omega
  · exact .inl ((List.isEmpty_iff.mp hs₁).trans (List.isEmpty_iff.mp hs₂).symm)

/-! ## Freshness -/

/-- The clock-skew bound, in seconds. -/
def skew : Nat := 300

/-- Whether a timestamp is within the skew bound of the gateway's clock.
Fixed-width (`u64`) implementations MUST evaluate this without addition
overflow via `now.abs_diff(timestamp) <= skew` (`fresh_iff_abs_diff`). -/
def fresh (now timestamp : Nat) : Bool :=
  decide (now ≤ timestamp + skew) && decide (timestamp ≤ now + skew)

/-- `fresh` is equivalent to the overflow-free absolute difference test
`now.abs_diff(timestamp) ≤ skew`. -/
theorem fresh_iff_abs_diff (now timestamp : Nat) :
    fresh now timestamp = true ↔
      (if now ≤ timestamp then timestamp - now else now - timestamp) ≤ skew := by
  simp only [fresh, Bool.and_eq_true, decide_eq_true_eq]
  split <;> omega

/-- The gateway's replay state: the nonce and timestamp of each request it
has accepted and may still see again. Implementations MUST drive `prune`,
`accepts`, and `record` with a monotonic high-water clock
(`max_seen_now := max(max_seen_now, now)`) so backward wall-clock steps
cannot violate `Step.tick` (`now ≤ later`) or evict unexpired nonces early. -/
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
