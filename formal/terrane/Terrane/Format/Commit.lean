import Terrane.History
import Terrane.Ident
import Terrane.Format.Layout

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

## What is signed

The signature covers every other field. The signed bytes are

```text
"terrane-commit-v1" ++ [0x00] ++ encode [tree, [parent, ...], author, time, message, tokenId, signerKey]
```

which is the commit's array without its last item, under the commit domain
(`preimage`). The signer's key is inside the signed bytes, so a signature
cannot be moved to a commit that names another key. The signed array has
seven items and a commit has eight, so the signed bytes are never the bytes
a commit identifier is computed from (`preimage_ne_identity`).

## The identifier

A commit's identifier is `Ident.id .commit` of its full encoding, signature
included (`id`). Two commits that differ only in the signature are different
commits. A parent list names identifiers, so a commit fixes the signatures
of its whole history.

## What an implementer must do

* To make a commit: fill every field but the signature, with `signerKey` the
  holder key of the token; sign `preimage`; put the signature in; encode;
  hash (`sign`, `encode`, `id`).
* To accept a commit: decode it with `decode`, which refuses anything but
  the canonical encoding of the layout above, including text that is not
  UTF-8 and an identifier that is not 32 bytes. Check the signature with
  `verify`. Whether the key was entitled to sign is the authorization
  module's question, not this one's.

The signature scheme is a parameter (`Scheme`). Two properties of it are
used, each stated as a hypothesis where it is needed: a signature made with a
key verifies under that key (`Scheme.Correct`), and one signature does not
verify for two different messages under one key (`Scheme.Binding`).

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

/-- The commit layout: the covered items, then the signature. -/
def layout : Layout Commit where
  toValue c := .array (fields c ++ [.bytes c.signature])
  fromValue
    | .array [tree, .array parents, author, .uint time, message, token, .bytes signer,
        .bytes signature] =>
      (readDigest tree).bind fun tree =>
      (traverse readDigest parents).bind fun parents =>
      (readText author).bind fun author =>
      (readText message).bind fun message =>
      (readDigest token).map fun token =>
      ⟨tree, parents, author, time, message, token, signer, signature⟩
    | _ => none

/-- The bytes of a commit. -/
def encode (c : Commit) : Bytes := layout.encode c

/-- The commit some bytes hold, or `none` if they are not exactly one. -/
def decode (bytes : Bytes) : Option Commit := layout.decode bytes

/-- A commit that can be stored: every identifier is 32 bytes, and the time,
the number of parents, and the length of every string are below 2^64. -/
structure Representable (c : Commit) : Prop where
  /-- The tree identifier is 32 bytes. -/
  tree : c.tree.bytes.length = 32
  /-- Every parent identifier is 32 bytes. -/
  parents : ∀ p ∈ c.parents, p.bytes.length = 32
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

/-- The commit layout reads only what it writes. -/
theorem exact : layout.Exact := by
  intro v c h
  simp only [layout] at h
  split at h
  · simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
    obtain ⟨tree, readTree, parents, readParents, author, readAuthor, message, readMessage,
      token, readToken, rfl⟩ := h
    simp [layout, fields, digestValue_of_readDigest readTree, digestValue_of_readDigest readToken,
      textValue_of_readText readAuthor, textValue_of_readText readMessage,
      traverse_inv (fun _ _ => digestValue_of_readDigest) readParents]
  · cases h

/-- A representable commit is valid. -/
theorem valid_of {c : Commit} (ok : Representable c) : layout.Valid c := by
  have eight := lt_limit (n := 8) (by omega)
  have digest := lt_limit (n := 32) (by omega)
  have parentsRead : traverse readDigest (c.parents.map digestValue) = some c.parents :=
    traverse_self_iff.mpr fun p member => (readDigest_digestValue_iff p).mpr (ok.parents p member)
  constructor
  · simp only [layout, fields, textValue, digestValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
      Cbor.wellFormedItems_iff, List.cons_append, List.nil_append, List.length_cons,
      List.length_nil, List.length_map, List.mem_map, Bool.and_true, Bool.and_eq_true,
      decide_eq_true_eq, ok.tree, ok.token]
    refine ⟨eight, digest, ⟨ok.parentCount, ?_⟩, ok.author, ok.time, ok.message, digest,
      ok.signer, ok.signature⟩
    rintro v ⟨p, member, rfl⟩
    simp only [Cbor.Value.wellFormed, decide_eq_true_eq, ok.parents p member]
    exact digest
  · simp [layout, fields, (readDigest_digestValue_iff _).mpr ok.tree,
      (readDigest_digestValue_iff _).mpr ok.token, parentsRead, readText_textValue]

/-- A valid commit is representable. -/
theorem representable_of {c : Commit} (valid : layout.Valid c) : Representable c := by
  obtain ⟨wellFormed, read⟩ := valid
  simp only [layout, fields, List.cons_append, List.nil_append, Option.bind_eq_some_iff,
    Option.map_eq_some_iff] at read
  obtain ⟨tree, readTree, parents, readParents, author, _, message, _, token, readToken, same⟩ :=
    read
  have treeWhole := (readDigest_digestValue_iff c.tree).mp
    (by rw [readTree, ← same])
  have tokenWhole := (readDigest_digestValue_iff c.token).mp
    (by rw [readToken, ← same])
  have parentsWhole := traverse_self_iff.mp
    (show traverse readDigest (c.parents.map digestValue) = some c.parents by
      rw [readParents, ← same])
  simp only [layout, fields, textValue, digestValue, Cbor.Value.wellFormed, Cbor.wellFormedItems,
    List.cons_append, List.nil_append, List.length_map, Bool.and_true, Bool.and_eq_true,
    decide_eq_true_eq] at wellFormed
  obtain ⟨_, _, ⟨count, _⟩, authorSmall, timeSmall, messageSmall, _, signerSmall,
    signatureSmall⟩ := wellFormed
  exact ⟨treeWhole, fun p member => (readDigest_digestValue_iff p).mp (parentsWhole p member),
    count, authorSmall, timeSmall, messageSmall, tokenWhole, signerSmall, signatureSmall⟩

/-- A commit is valid exactly when it is representable. -/
theorem valid_iff (c : Commit) : layout.Valid c ↔ Representable c :=
  ⟨representable_of, valid_of⟩

/-- A representable commit is read back from its bytes. -/
theorem decode_encode {c : Commit} (ok : Representable c) : decode (encode c) = some c :=
  layout.decode_encode (valid_of ok)

/-- Bytes that decode as a commit are its encoding, and it is
representable. -/
theorem encode_of_decode {bytes : Bytes} {c : Commit} (h : decode bytes = some c) :
    encode c = bytes ∧ Representable c :=
  ⟨(Layout.encode_of_decode exact h).1, representable_of (Layout.encode_of_decode exact h).2⟩

/-- Different representable commits have different bytes. -/
theorem encode_injective {a b : Commit} (okA : Representable a) (okB : Representable b)
    (same : encode a = encode b) : a = b :=
  layout.encode_injective (valid_of okA) (valid_of okB) same

/-! ## The identifier -/

/-- A commit's identifier: the digest, as a commit, of its full encoding. -/
def id (c : Commit) : Digest :=
  Ident.id .commit (encode c)

/-- Under collision-freedom the identifier determines every field of the
commit, the signature included. -/
theorem id_injective (free : CollisionFree Ident.id) {a b : Commit} (okA : Representable a)
    (okB : Representable b) (same : id a = id b) : a = b :=
  encode_injective okA okB (free _ _ _ _ same).2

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
messages are a collision of that hash. -/
def Scheme.Binding (scheme : Scheme) : Prop :=
  ∀ key first second signature, scheme.verify key first signature = true →
    scheme.verify key second signature = true → first = second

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

/-- The signed bytes determine every field but the signature: two
representable commits with the same signed bytes differ at most in their
signatures. -/
theorem preimage_injective {a b : Commit} (okA : Representable a) (okB : Representable b)
    (same : preimage a = preimage b) : { a with signature := b.signature } = b := by
  have moved : Representable { a with signature := b.signature } :=
    { okA with signature := okB.signature }
  have covered : ∀ c : Commit, Representable c → (unsigned c).wellFormed = true := by
    intro c ok
    have whole := (valid_of ok).1
    simp only [layout, unsigned, Cbor.Value.wellFormed, Bool.and_eq_true, decide_eq_true_eq,
      Cbor.wellFormedItems_iff, List.length_append, List.mem_append] at whole ⊢
    exact ⟨by omega, fun v member => whole.2 v (Or.inl member)⟩
  have items : fields a = fields b := by
    have values := Cbor.encode_injective (covered a okA) (covered b okB) (Ident.preimage_injective same).2
    simpa [unsigned] using values
  apply layout.encode_injective (valid_of moved) (valid_of okB)
  show Cbor.encode (.array (fields { a with signature := b.signature } ++ [.bytes b.signature])) =
    Cbor.encode (.array (fields b ++ [.bytes b.signature]))
  rw [← items]
  rfl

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
