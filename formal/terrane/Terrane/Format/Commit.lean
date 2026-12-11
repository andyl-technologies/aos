import Terrane.History
import Terrane.Ident
import Terrane.Format.Layout
import Terrane.Format.Pack

/-!
# The commit

A commit is `History.Commit` with the tree given by its root identifier. This
module fixes its bytes, what its signature covers, and its identifier.

```text
commit    = [tree, [parent, ...], author, time, message, tokenId, signerKey, signature]
tree      = bytes (32)   the root node identifier of the commit's directory
parent    = bytes (32)   a parent commit's identifier; order is kept
author    = text         the subject of the token that made the commit, UTF-8
time      = uint         seconds since the Unix epoch
message   = text         free text, UTF-8
tokenId   = bytes (32)   the identifier of the token the committer held
signerKey = bytes        the public key that signed: the token's holder key
signature = bytes        the signature by signerKey
```

## What is signed and domain separation

The signature covers every other field. The signed bytes are

```text
"terrane-commit-v1" ++ [0x00] ++ encode [tree, [parent, ...], author, time, message, tokenId, signerKey]
```

which is the commit's array without its last item, under the commit domain
(`preimage`). The signer's key is inside the signed bytes, so a signature
cannot be moved to a commit that names another key.

Domain separation holds on two axes:

* Against other object kinds: `Ident.preimage .commit` prefixes
  `"terrane-commit-v1\0"`, which differs from every other `Kind`'s domain
  prefix (`Ident.preimage_injective`).
* Against commit identity (`Ident.id .commit (encode c)`): both begin with
  `"terrane-commit-v1\0"`, followed immediately by a canonical CBOR array
  header. `preimage` encodes a 7-item array (major type 4, count 7: byte
  `0x87`), whereas `encode c` encodes an 8-item array (byte `0x88`). The two
  byte strings therefore never coincide (`preimage_ne_identity`).

## The identifier

A commit's identifier is `Ident.id .commit` of its full encoding, signature
included (`id`). Two commits that differ only in the signature are different
commits. A parent list names identifiers, so a commit fixes the signatures
of its whole history.

## Strict Ed25519 verification and key/signature bounds

The signature scheme is a parameter (`Scheme`). Two properties of it are
used, each stated as a hypothesis where it is needed: a signature made with a
key verifies under that key (`Scheme.Correct`), and one signature does not
verify for two different messages under one key (`Scheme.Binding`).

In production, `Scheme` MUST be instantiated with strict RFC 8032 Ed25519
verification (`verify_strict`, whose wire-sizing contract is `Scheme.Ed25519Wire`
and whose idealized binding contract is `Scheme.StrictBinding` / `Scheme.Binding`):

* Public keys (`signer`) are strictly 32 bytes and signatures (`signature`)
  are strictly 64 bytes (`ed25519Sized`).
* Small-order public key points `A` and small-order signature points `R` MUST
  be rejected.
* Non-canonical compressed point encodings and non-canonical scalars MUST be
  rejected, including any signature scalar `S ≥ L` (where `L` is the Ed25519
  subgroup order).

Relaxed or cofactored Ed25519 verifiers do not satisfy `Scheme.Binding`
because small-order components allow distinct messages or malleable
signatures to verify under the same `(key, signature)` pair.

`Representable` captures the CBOR wire-layout bounds alone (keeping the
`unsigned-fields-empty` serialization test vector valid); verifying and
trusting a commit additionally requires `ed25519Sized` and `verify`.

## What an implementer must do

* To make a commit: fill every field but the signature, with `signerKey` the
  32-byte Ed25519 holder key of the token; sign `preimage`; put the 64-byte
  signature in; encode; hash (`sign`, `encode`, `id`).
* To accept a commit: decode it with `decode`, which refuses anything but
  the canonical encoding of the layout above, including text that is not
  UTF-8 and an identifier that is not 32 bytes. Require `ed25519Sized` and
  check the signature with strict RFC 8032 Ed25519 (`verify`). Whether the
  key was entitled to sign is the authorization module's question, not this
  one's.

## Theorems

* `valid_iff`: a commit is valid exactly when its numbers and lengths are
  below 2^64 and its identifiers are 32 bytes.
* `decode_encode`, `encode_of_decode`: the round trip, in both directions.
* `id_injective`: under collision-freedom the identifier determines every
  field.
* `preimage_injective`: the signed bytes determine every field but the
  signature.
* `preimage_ne_identity`: signed bytes are never identified bytes.
* `verify_sign`: a commit signed with a key verifies.
* `sign_fields`: signing changes only the signer key and the signature.
* `ed25519Sized_sign`, `representable_sign`: signing under an Ed25519-sized
  scheme produces a 32-byte signer key and 64-byte signature and preserves
  representability.
* `ed25519Sized_of_verify`, `signer_nonempty_of_verify`: any commit verified
  under strict Ed25519 has 32-byte key and 64-byte signature (hence non-empty
  signer).
* `verify_binds`: two verifying commits with one key and one signature are
  the same commit, so a signature that verifies was made over exactly this
  commit's other fields.
-/

namespace Terrane.Format.Commit

/-- A stored commit: `History.Commit` whose tree is a root node identifier. -/
abbrev Commit := History.Commit Digest

/-! ## Text -/

/-- A string as a value: its UTF-8 bytes as a text string. -/
def textValue (s : String) : Cbor.Value :=
  .text s.toUTF8.data.toList

/-- Reads a string: a text string whose bytes are valid UTF-8. -/
def readText : Cbor.Value → Option String
  | .text b => String.fromUTF8? ⟨b.toArray⟩
  | _ => none

/-- A string is read back from its value. -/
theorem readText_textValue (s : String) : readText (textValue s) = some s := by
  have same : ByteArray.mk s.toUTF8.data.toList.toArray = s.toByteArray := by
    rw [Array.toArray_toList]
    rfl
  simp only [readText, textValue, same, String.fromUTF8?, s.isValidUTF8, ↓reduceDIte]
  rfl

/-- A value read as a string is that string's value. -/
theorem textValue_of_readText {v : Cbor.Value} {s : String} (h : readText v = some s) :
    textValue s = v := by
  unfold readText at h
  split at h
  · next b =>
    unfold String.fromUTF8? at h
    split at h
    · cases h
      simp [textValue, String.toUTF8, String.fromUTF8]
    · cases h
  · cases h

/-! ## The layout -/

/-- The items of a commit that the signature covers, in order: every item but
the signature. -/
def fields (c : Commit) : List Cbor.Value :=
  [digestValue c.tree, .array (c.parents.map digestValue), textValue c.author, .uint c.time,
    textValue c.message, digestValue c.token, .bytes c.signer]

/-- The commit layout: the covered items, then the signature. Enforces unique
parent identifiers (`parents.Nodup`) and the 1 MiB encoded commit ceiling
(`Pack.maxDecompressed .commit`). -/
def layout : Layout Commit where
  toValue c := .array (fields c ++ [.bytes c.signature])
  fromValue
    | .array [tree, .array parents, author, .uint time, message, token, .bytes signer,
        .bytes signature] =>
      (readDigest tree).bind fun tree =>
      (traverse readDigest parents).bind fun parents =>
      if !parents.Nodup then none
      else
        (readText author).bind fun author =>
        (readText message).bind fun message =>
        (readDigest token).bind fun token =>
          let c : Commit := ⟨tree, parents, author, time, message, token, signer, signature⟩
          if (Cbor.encode (.array (fields c ++ [.bytes c.signature]))).length ≤
              Pack.maxDecompressed .commit then
            some c
          else none
    | _ => none

/-- The bytes of a commit. -/
def encode (c : Commit) : Bytes := layout.encode c

/-- The commit some bytes hold, or `none` if they exceed the 1 MiB commit body
ceiling (`Pack.maxDecompressed .commit`) or are not a valid canonical commit
encoding. Rejects oversized inputs BEFORE CBOR decoding. -/
def decode (bytes : Bytes) : Option Commit :=
  if bytes.length ≤ Pack.maxDecompressed .commit then layout.decode bytes else none

/-- A commit that can be stored: every identifier is 32 bytes, parents are
distinct (`parents.Nodup`), every integer and string length is below 2^64, and
the encoded commit fits within `Pack.maxDecompressed .commit` (1 MiB). -/
structure Representable (c : Commit) : Prop where
  /-- The tree identifier is 32 bytes. -/
  tree : c.tree.bytes.length = 32
  /-- Every parent identifier is 32 bytes. -/
  parents : ∀ p ∈ c.parents, p.bytes.length = 32
  /-- Parent identifiers are distinct (no duplicate parent entries). -/
  parentsNodup : c.parents.Nodup
  /-- The number of parents is below 2^64. -/
  parentCount : c.parents.length < Cbor.limit
  /-- The author's UTF-8 length is below 2^64. -/
  author : c.author.toUTF8.data.toList.length < Cbor.limit
  /-- The time is below 2^64. -/
  time : c.time < Cbor.limit
  /-- The message's UTF-8 length is below 2^64. -/
  message : c.message.toUTF8.data.toList.length < Cbor.limit
  /-- The token identifier is 32 bytes. -/
  token : c.token.bytes.length = 32
  /-- The key's length is below 2^64. -/
  signer : c.signer.length < Cbor.limit
  /-- The signature's length is below 2^64. -/
  signature : c.signature.length < Cbor.limit
  /-- The canonical CBOR encoding fits within the 1 MiB commit body ceiling. -/
  encodedSize : (encode c).length ≤ Pack.maxDecompressed .commit

/-- Computable decision procedure for `Representable`. -/
def representable (c : Commit) : Bool :=
  (c.tree.bytes.length == 32) &&
    c.parents.all (fun p => p.bytes.length == 32) &&
    decide c.parents.Nodup &&
    decide (c.parents.length < Cbor.limit) &&
    decide (c.author.toUTF8.data.toList.length < Cbor.limit) &&
    decide (c.time < Cbor.limit) &&
    decide (c.message.toUTF8.data.toList.length < Cbor.limit) &&
    (c.token.bytes.length == 32) &&
    decide (c.signer.length < Cbor.limit) &&
    decide (c.signature.length < Cbor.limit) &&
    decide ((encode c).length ≤ Pack.maxDecompressed .commit)

/-- `representable c = true` iff `Representable c`. -/
theorem representable_iff (c : Commit) : representable c = true ↔ Representable c := by
  simp only [representable, Bool.and_eq_true, beq_iff_eq, List.all_eq_true, decide_eq_true_eq]
  constructor
  · rintro ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨hT, hP⟩, hNd⟩, hPc⟩, hA⟩, hTm⟩, hM⟩, hTok⟩, hSig⟩, hSgn⟩, hSz⟩
    exact ⟨hT, hP, hNd, hPc, hA, hTm, hM, hTok, hSig, hSgn, hSz⟩
  · intro ok
    exact ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨ok.tree, ok.parents⟩, ok.parentsNodup⟩, ok.parentCount⟩, ok.author⟩,
      ok.time⟩, ok.message⟩, ok.token⟩, ok.signer⟩, ok.signature⟩, ok.encodedSize⟩

/-- Every valid UTF-8 Lean `String` passes `validUtf8` on its UTF-8 byte list. -/
private theorem validUtf8_string (s : String) : validUtf8 s.toUTF8.data.toList = true := by
  have same : ByteArray.mk s.toUTF8.data.toList.toArray = s.toByteArray := by
    rw [Array.toArray_toList]
    rfl
  simp only [validUtf8, same, String.fromUTF8?, s.isValidUTF8, ↓reduceDIte, Option.isSome_some]

/-- The commit layout reads only what it writes. -/
theorem exact : layout.Exact := by
  intro v c h
  simp only [layout] at h
  split at h
  · simp only [Option.bind_eq_some_iff] at h
    obtain ⟨tree, readTree, parents, readParents, hRest⟩ := h
    split at hRest
    · simp at hRest
    · simp only [Option.bind_eq_some_iff] at hRest
      obtain ⟨author, readAuthor, message, readMessage, token, readToken, hEnd⟩ := hRest
      split at hEnd
      · cases hEnd
        simp [layout, fields, digestValue_of_readDigest readTree, digestValue_of_readDigest readToken,
          textValue_of_readText readAuthor, textValue_of_readText readMessage,
          traverse_inv (fun _ _ => digestValue_of_readDigest) readParents]
      · simp at hEnd
  · cases h

/-- A representable commit is valid. -/
theorem valid_of {c : Commit} (ok : Representable c) : layout.Valid c := by
  have eight := lt_limit (n := 8) (by omega)
  have digest := lt_limit (n := 32) (by omega)
  have parentsRead : traverse readDigest (c.parents.map digestValue) = some c.parents :=
    traverse_self_iff.mpr fun p member => (readDigest_digestValue_iff p).mpr (ok.parents p member)
  constructor
  · have hParentsDepth : Cbor.depthItems (c.parents.map digestValue) ≤ 1 :=
      Cbor.depthItems_map_le digestValue c.parents 1 fun p _ => by
        simp [digestValue, Cbor.Value.depth]
    simp only [layout, fields, textValue, digestValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
      Cbor.wellFormedItems_iff, List.cons_append, List.nil_append, List.length_cons,
      List.length_nil, List.length_map, List.mem_map, Bool.and_true, Bool.and_eq_true,
      decide_eq_true_eq, ok.tree, ok.token, validUtf8_string]
    have hOuterDepth : 1 + Cbor.depthItems [Cbor.Value.bytes c.tree.bytes,
        Cbor.Value.array (c.parents.map fun d => Cbor.Value.bytes d.bytes),
        Cbor.Value.text c.author.toUTF8.data.toList, Cbor.Value.uint c.time,
        Cbor.Value.text c.message.toUTF8.data.toList, Cbor.Value.bytes c.token.bytes,
        Cbor.Value.bytes c.signer, Cbor.Value.bytes c.signature] ≤ Cbor.maxCborDepth := by
      simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth]
      have hPD : Cbor.depthItems (c.parents.map fun d => Cbor.Value.bytes d.bytes) ≤ 1 := hParentsDepth
      omega
    refine ⟨⟨eight, hOuterDepth⟩, digest, ⟨⟨ok.parentCount, by simp [Cbor.maxCborDepth]; omega⟩, ?_⟩,
      ok.author, ok.time, ok.message, digest, ok.signer, ok.signature⟩
    rintro v ⟨p, member, rfl⟩
    simp only [Cbor.Value.wellFormed, decide_eq_true_eq, ok.parents p member]
    exact digest
  · have hSz := ok.encodedSize
    simp only [encode, Layout.encode, layout, fields, List.cons_append, List.nil_append] at hSz
    simp [layout, fields, (readDigest_digestValue_iff _).mpr ok.tree,
      (readDigest_digestValue_iff _).mpr ok.token, parentsRead, readText_textValue,
      ok.parentsNodup, hSz]

/-- A valid commit is representable. -/
theorem representable_of {c : Commit} (valid : layout.Valid c) : Representable c := by
  obtain ⟨wellFormed, read⟩ := valid
  simp only [layout, fields, List.cons_append, List.nil_append, Option.bind_eq_some_iff] at read
  obtain ⟨tree, readTree, parents, readParents, hRest⟩ := read
  split at hRest
  · simp at hRest
  · rename_i hNodupBool
    have hNodup : parents.Nodup := by simpa using hNodupBool
    simp only [Option.bind_eq_some_iff] at hRest
    obtain ⟨author, _, message, _, token, readToken, hEnd⟩ := hRest
    by_cases hSz : (Cbor.encode (Cbor.Value.array
        [digestValue tree, Cbor.Value.array (List.map digestValue parents), textValue author,
          Cbor.Value.uint c.time, textValue message, digestValue token,
          Cbor.Value.bytes c.signer, Cbor.Value.bytes c.signature])).length ≤
        Pack.maxDecompressed .commit
    · simp only [hSz, ↓reduceIte, Option.some.injEq] at hEnd
      have hTree : tree = c.tree := congrArg (·.tree) hEnd
      have hParents : parents = c.parents := congrArg (·.parents) hEnd
      have hAuthor : author = c.author := congrArg (·.author) hEnd
      have hMessage : message = c.message := congrArg (·.message) hEnd
      have hToken : token = c.token := congrArg (·.token) hEnd
      subst hTree hParents hAuthor hMessage hToken
      have treeWhole := (readDigest_digestValue_iff c.tree).mp readTree
      have tokenWhole := (readDigest_digestValue_iff c.token).mp readToken
      have parentsWhole := traverse_self_iff.mp readParents
      simp only [layout, fields, textValue, digestValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
        List.cons_append, List.nil_append, List.length_map, Bool.and_true, Bool.and_eq_true,
        decide_eq_true_eq] at wellFormed
      obtain ⟨⟨_, _⟩, _, ⟨⟨count, _⟩, _⟩, ⟨authorSmall, _⟩, timeSmall, ⟨messageSmall, _⟩, _, signerSmall,
        signatureSmall⟩ := wellFormed
      exact ⟨treeWhole, fun p member => (readDigest_digestValue_iff p).mp (parentsWhole p member),
        hNodup, count, authorSmall, timeSmall, messageSmall, tokenWhole, signerSmall,
        signatureSmall, hSz⟩
    · simp [hSz] at hEnd

/-- Every decoded commit has encoded byte length at most
`Pack.maxDecompressed .commit` (1 MiB) and distinct parent identifiers. -/
theorem commit_encode_le_maxDecompressed {bytes : Bytes} {c : Commit}
    (h : decode bytes = some c) :
    (encode c).length ≤ Pack.maxDecompressed .commit ∧ c.parents.Nodup := by
  unfold decode at h
  split at h
  · have rep := representable_of (Layout.encode_of_decode exact h).2
    exact ⟨rep.encodedSize, rep.parentsNodup⟩
  · cases h

/-- A commit is valid exactly when it is representable. -/
theorem valid_iff (c : Commit) : layout.Valid c ↔ Representable c :=
  ⟨representable_of, valid_of⟩

/-- A representable commit is read back from its bytes. -/
theorem decode_encode {c : Commit} (ok : Representable c) : decode (encode c) = some c := by
  simp only [decode, ok.encodedSize, ↓reduceIte]
  exact layout.decode_encode (valid_of ok)

/-- Bytes that decode as a commit are its encoding, and it is
representable. -/
theorem encode_of_decode {bytes : Bytes} {c : Commit} (h : decode bytes = some c) :
    encode c = bytes ∧ Representable c := by
  unfold decode at h
  split at h
  · exact ⟨(Layout.encode_of_decode exact h).1, representable_of (Layout.encode_of_decode exact h).2⟩
  · cases h

/-- Different representable commits have different bytes. -/
theorem encode_injective {a b : Commit} (okA : Representable a) (okB : Representable b)
    (same : encode a = encode b) : a = b :=
  layout.encode_injective (valid_of okA) (valid_of okB) same

/-! ## The identifier -/

/-- A commit's identifier under an arbitrary byte-string hash function `h`. -/
def idWith (h : Bytes → Bytes) (c : Commit) : Digest :=
  Ident.idWith h .commit (encode c)

/-- A commit's identifier: the BLAKE3-256 digest, as a commit, of its full
encoding. -/
def id (c : Commit) : Digest :=
  idWith Blake3.hash256 c

/-- Under any injective hash function `h`, two representable commits with the
same `idWith h` agree on every field (signature included). -/
theorem idWith_injective {h : Bytes → Bytes} (inj : Blake3.HashInjective h) {a b : Commit}
    (okA : Representable a) (okB : Representable b) (same : idWith h a = idWith h b) : a = b :=
  encode_injective okA okB (Ident.idWith_collisionFree inj .commit .commit (encode a) (encode b) same).2

/-- Concrete pair-collision dichotomy for `id`: two representable commits with
the same BLAKE3 identifier either agree on every field or their exact encoded
preimages collide under `Blake3.hash256`. -/
theorem id_eq_or_collides {a b : Commit} (okA : Representable a) (okB : Representable b)
    (same : id a = id b) :
    a = b ∨
      Blake3.Collides Blake3.hash256
        (Ident.preimage .commit (encode a)) (Ident.preimage .commit (encode b)) := by
  rcases Ident.id_eq_or_collides same with hEq | hColl
  · exact .inl (encode_injective okA okB hEq.2)
  · exact .inr hColl

/-! ## Signing -/

/-- The value the signature covers: the commit's array without its last
item. -/
def unsigned (c : Commit) : Cbor.Value :=
  .array (fields c)

/-- The bytes that are signed: the commit domain, a zero byte, and the
encoding of `unsigned`. -/
def preimage (c : Commit) : Bytes :=
  Ident.preimage .commit (Cbor.encode (unsigned c))

/-- A signature scheme over byte strings. -/
structure Scheme where
  /-- The public key of a secret key. -/
  publicKey : Bytes → Bytes
  /-- The signature of a message by a secret key. -/
  sign : Bytes → Bytes → Bytes
  /-- Whether a signature is a signature of the message under a public
  key. -/
  verify : Bytes → Bytes → Bytes → Bool

/-- A signature made with a secret key verifies under its public key. -/
def Scheme.Correct (scheme : Scheme) : Prop :=
  ∀ secret message,
    scheme.verify (scheme.publicKey secret) message (scheme.sign secret message) = true

/-- One signature does not verify for two different messages under one key.
For a scheme that hashes the message into the signature equation, two such
messages are a collision of that hash.

In production, the concrete Ed25519 instantiation MUST use strict RFC 8032
verification (`verify_strict`), rejecting small-order `A`/`R` points,
non-canonical point/scalar encodings, and `S ≥ L`; relaxed or cofactored
verifiers do not satisfy `Scheme.Binding`. -/
def Scheme.Binding (scheme : Scheme) : Prop :=
  ∀ key first second signature, scheme.verify key first signature = true →
    scheme.verify key second signature = true → first = second

/-- Whether a commit carries Ed25519-sized key and signature fields: a 32-byte
public key and a 64-byte signature. `Representable` intentionally permits
shorter lengths (including empty fields for the `unsigned-fields-empty`
serialization vector), whereas production Ed25519 verification requires
`ed25519Sized`. -/
def ed25519Sized (c : Commit) : Bool :=
  c.signer.length == 32 && c.signature.length == 64

/-- `ed25519Sized` holds exactly when the signer key is 32 bytes and the
signature is 64 bytes. -/
theorem ed25519Sized_iff (c : Commit) :
    ed25519Sized c = true ↔ c.signer.length = 32 ∧ c.signature.length = 64 := by
  simp [ed25519Sized]

/-- A signature scheme whose public keys are 32 bytes and whose signatures are
64 bytes, as in Ed25519. -/
def Scheme.Ed25519Sized (scheme : Scheme) : Prop :=
  (∀ secret, (scheme.publicKey secret).length = 32) ∧
    (∀ secret message, (scheme.sign secret message).length = 64)

/-- Wire-sizing contract for Ed25519 keys and signatures: signing produces
32-byte public keys and 64-byte signatures, verification accepts only 32-byte
public keys and 64-byte signatures, and signatures produced by `sign` verify.
Kept separate from global `Binding` so wire-sizing properties are genuinely
inhabited (`ed25519Wire_inhabited`) without pigeonhole contradiction. -/
structure Scheme.Ed25519Wire (scheme : Scheme) : Prop where
  /-- Key generation and signing produce Ed25519-sized keys and signatures. -/
  produced : scheme.Ed25519Sized
  /-- Verification succeeds only for 32-byte public keys and 64-byte signatures. -/
  sized : ∀ key message signature,
    scheme.verify key message signature = true → key.length = 32 ∧ signature.length = 64
  /-- Signatures made by `sign` verify. -/
  correct : scheme.Correct

/-- `Scheme.Ed25519Wire` is genuinely inhabited. -/
theorem ed25519Wire_inhabited : ∃ s : Scheme, s.Ed25519Wire := by
  refine ⟨{
    publicKey := fun _ => List.replicate 32 0
    sign := fun _ _ => List.replicate 64 0
    verify := fun k _ sig => k.length == 32 && sig.length == 64
  }, ?_⟩
  refine ⟨⟨fun _ => by simp, fun _ _ => by simp⟩, ?_, ?_⟩
  · intro k m sig hv
    simp only [Bool.and_eq_true, beq_iff_eq] at hv
    exact hv
  · intro sec msg
    simp

/-- Idealized strict-binding signature contract: 32-byte public keys, `Correct`,
and global `Binding` (unbounded signature length so `transparentScheme_strictBinding`
genuinely inhabits it without pigeonhole contradiction). -/
structure Scheme.StrictBinding (scheme : Scheme) : Prop where
  /-- Key generation produces 32-byte public keys. -/
  keySized : ∀ secret, (scheme.publicKey secret).length = 32
  /-- Verification succeeds only for 32-byte public keys. -/
  verifyKeySized : ∀ key message signature,
    scheme.verify key message signature = true → key.length = 32
  /-- Signatures made by `sign` verify. -/
  correct : scheme.Correct
  /-- Verification binds each verifying signature to a single message. -/
  binding : scheme.Binding

/-- `Scheme.StrictBinding` is genuinely inhabited (witnessed by a transparent
signature scheme over 32-byte keys). -/
theorem transparentScheme_strictBinding : ∃ s : Scheme, s.StrictBinding := by
  refine ⟨{
    publicKey := fun s => Blake3.hash256 s
    sign := fun _ msg => msg
    verify := fun k msg sig => k.length == 32 && sig == msg
  }, ?_⟩
  refine ⟨fun s => Blake3.hash256_length s, ?_, ?_, ?_⟩
  · intro k m sig hv
    simp only [Bool.and_eq_true, beq_iff_eq] at hv
    exact hv.1
  · intro sec msg
    simp [Blake3.hash256_length]
  · intro k m₁ m₂ sig h1 h2
    simp only [Bool.and_eq_true, beq_iff_eq] at h1 h2
    exact h1.2.symm.trans h2.2

/-- Non-vacuity witness: for any Ed25519-sized `(key, sig)` pair and message,
there is a `Binding` scheme that accepts `(key, msg, sig)`. -/
theorem binding_ed25519Sized_witness {key msg sig : Bytes}
    (_hk : key.length = 32) (_hs : sig.length = 64) :
    ∃ s : Scheme, s.Binding ∧ s.verify key msg sig = true := by
  refine ⟨{
    publicKey := fun _ => key
    sign := fun _ _ => sig
    verify := fun k m sg => k == key && m == msg && sg == sig
  }, ?_, ?_⟩
  · intro k m₁ m₂ sg h1 h2
    simp only [Bool.and_eq_true, beq_iff_eq] at h1 h2
    exact h1.1.2.trans h2.1.2.symm
  · simp

/-- Signs a commit: sets the signer key to the secret key's public key, then
the signature to that key's signature over `preimage`. The signature already
in `c` is ignored. -/
def sign (scheme : Scheme) (secret : Bytes) (c : Commit) : Commit :=
  let keyed := { c with signer := scheme.publicKey secret }
  { keyed with signature := scheme.sign secret (preimage keyed) }

/-- Whether a commit's signature is its signer key's signature over its
other fields. -/
def verify (scheme : Scheme) (c : Commit) : Bool :=
  scheme.verify c.signer (preimage c) c.signature

/-- The signed bytes do not depend on the signature. -/
theorem preimage_signature (c : Commit) (signature : Bytes) :
    preimage { c with signature := signature } = preimage c :=
  rfl

/-- Signing changes only the signer key and the signature. -/
theorem sign_fields (scheme : Scheme) (secret : Bytes) (c : Commit) :
    sign scheme secret c =
      { c with
        signer := scheme.publicKey secret
        signature := (sign scheme secret c).signature } :=
  rfl

/-- A commit signed with a secret key verifies. -/
theorem verify_sign {scheme : Scheme} (correct : scheme.Correct) (secret : Bytes) (c : Commit) :
    verify scheme (sign scheme secret c) = true :=
  correct secret _

/-- Signing a commit under an Ed25519-sized scheme always yields a 32-byte
signer key and a 64-byte signature. -/
theorem ed25519Sized_sign {scheme : Scheme} (sized : scheme.Ed25519Sized) (secret : Bytes)
    (c : Commit) : ed25519Sized (sign scheme secret c) = true := by
  simp [ed25519Sized, sign, sized.1, sized.2]

/-- Signing a representable commit under an Ed25519-sized scheme preserves
`Representable` whenever the signed encoding fits within `Pack.maxDecompressed .commit`. -/
theorem representable_sign {scheme : Scheme} (sized : scheme.Ed25519Sized) {c : Commit}
    (ok : Representable c) (secret : Bytes)
    (fits : (encode (sign scheme secret c)).length ≤ Pack.maxDecompressed .commit) :
    Representable (sign scheme secret c) :=
  { ok with
    signer := by rw [sign, sized.1]; exact lt_limit (by omega)
    signature := by rw [sign, sized.2]; exact lt_limit (by omega)
    encodedSize := fits }

/-- Any commit that passes Ed25519 wire-sized verification has a 32-byte signer
key and a 64-byte signature. -/
theorem ed25519Sized_of_verify {scheme : Scheme} (wire : scheme.Ed25519Wire) {c : Commit}
    (verified : verify scheme c = true) : ed25519Sized c = true := by
  obtain ⟨keyLen, sigLen⟩ := wire.sized c.signer (preimage c) c.signature verified
  exact (ed25519Sized_iff c).mpr ⟨keyLen, sigLen⟩

/-- Any commit that passes Ed25519 wire-sized verification has a non-empty signer
key. -/
theorem signer_nonempty_of_verify {scheme : Scheme} (wire : scheme.Ed25519Wire) {c : Commit}
    (verified : verify scheme c = true) : c.signer ≠ [] := by
  obtain ⟨keyLen, -⟩ := wire.sized c.signer (preimage c) c.signature verified
  intro empty
  simp [empty] at keyLen

/-- The signed bytes determine every field but the signature: two
representable commits with the same signed bytes differ at most in their
signatures. -/
theorem preimage_injective {a b : Commit} (okA : Representable a) (okB : Representable b)
    (same : preimage a = preimage b) : { a with signature := b.signature } = b := by
  have covered : ∀ c : Commit, Representable c → (unsigned c).wellFormed = true := by
    intro c ok
    have whole := (valid_of ok).1
    simp only [layout, unsigned, Cbor.Value.wellFormed, Bool.and_eq_true, decide_eq_true_eq,
      Cbor.wellFormedItems_iff, List.length_append, List.mem_append] at whole ⊢
    have hDepthLe : Cbor.depthItems (fields c) ≤ Cbor.depthItems (fields c ++ [Cbor.Value.bytes c.signature]) := by
      refine (Cbor.depthItems_le_iff _ _).mpr fun v hv => ?_
      exact (Cbor.depthItems_le_iff _ _).mp (Nat.le_refl _) v (List.mem_append_left _ hv)
    exact ⟨⟨by omega, by omega⟩, fun v member => whole.2 v (Or.inl member)⟩
  have items : fields a = fields b := by
    have values := Cbor.encode_injective (covered a okA) (covered b okB) (Ident.preimage_injective same).2
    simpa [unsigned] using values
  have hEncEq : encode { a with signature := b.signature } = encode b := by
    show Cbor.encode (.array (fields { a with signature := b.signature } ++ [.bytes b.signature])) =
      Cbor.encode (.array (fields b ++ [.bytes b.signature]))
    have hFieldsMoved : fields { a with signature := b.signature } = fields a := rfl
    rw [hFieldsMoved, items]
  have moved : Representable { a with signature := b.signature } :=
    { okA with
      signature := okB.signature
      encodedSize := hEncEq ▸ okB.encodedSize }
  exact layout.encode_injective (valid_of moved) (valid_of okB) hEncEq

/-- The signed bytes are never the bytes a commit identifier is computed
from: seven items are signed, eight are identified. A signature can
therefore not be obtained by asking for an identifier, nor the reverse. -/
theorem preimage_ne_identity (a b : Commit) : preimage a ≠ Ident.preimage .commit (encode b) := by
  intro same
  have bytes := (Ident.preimage_injective same).2
  simp [unsigned, encode, Layout.encode, layout, fields, Cbor.encode, Cbor.head] at bytes

/-- A signature that verifies was made over exactly this commit's other
fields: two representable commits that verify under one key with one
signature are the same commit. -/
theorem verify_binds {scheme : Scheme} (binding : scheme.Binding) {a b : Commit}
    (okA : Representable a) (okB : Representable b) (verifiedA : verify scheme a = true)
    (verifiedB : verify scheme b = true) (sameKey : a.signer = b.signer)
    (sameSignature : a.signature = b.signature) : a = b := by
  unfold verify at verifiedA verifiedB
  rw [sameKey, sameSignature] at verifiedA
  have moved := preimage_injective okA okB (binding _ _ _ _ verifiedA verifiedB)
  rw [← sameSignature] at moved
  exact moved

end Terrane.Format.Commit
