import Crucible.Core.Rng
import Crucible.Crypto.Blake3

/-!
# Concrete bit-identical `DecisionRng` and `DecisionStream`

Executable cryptographic implementation of `keyed-blake3-v2` matching
`crates/crucible/crucible-determinism/src/lib.rs` byte-for-byte:

```text
world_key        = BLAKE3.derive_key("crucible decision-rng keyed-blake3-v2 world-key", u64le(root))
stream_key       = BLAKE3.keyed_hash(world_key,  lp("stream")  || lp(domain) || lp(name))
counter draw n   = BLAKE3.keyed_hash(stream_key, lp("counter") || u64le(n))[0..8]
event draw (e,i) = BLAKE3.keyed_hash(stream_key, lp("event")   || lp(e) || u64le(i))[0..8]
lp(x)            = u64le(len(x)) || x;  draws are read little-endian
```

Connects the abstract domain-separation specification in `Crucible.Core.Rng`
(`DecisionKey`) to the exact pure-Lean `Crucible.Crypto.Blake3` execution.

## Theorems

* `worldKey_size`, `streamKey_size`: derived keys are always 32 bytes.
* `drawAt_deterministic`: equal streams and positions yield identical draws.
* `forkInDomain_seed_eq_streamSeedInDomain`,
  `eventInDomain_seed_eq_streamSeedInDomain`: counter and event streams in the
  same `(domain, name)` share the exact stream seed.
* `advanceBy_nextU64_eq_drawAt`: O(1) cursor advancement matches position-based
  addressing.
* `counter_and_event_preimages_disjoint`: counter draw preimages and event draw
  preimages are strictly disjoint for every event payload and draw position.
* `drawForKey_matches_stream`: concrete evaluation of `DecisionKey` matches
  `forkInDomain` / `eventInDomain` + `drawAt`.
-/

namespace Crucible.Core.RngExec

open Crucible.Core.Rng
open Crucible.Crypto.Blake3 (Blake3Digest deriveKey keyedHash deriveKey_size keyedHash_size byteAt)

/-! ## Framing labels and little-endian helpers -/

/-- Length-prefixed label separating stream keys from draw hashes (`"stream"`). -/
def STREAM_KEY_LABEL : ByteArray := "stream".toUTF8

/-- Length-prefixed label for counter-addressed draws (`"counter"`). -/
def COUNTER_DRAW_LABEL : ByteArray := "counter".toUTF8

/-- Length-prefixed label for event-addressed draws (`"event"`). -/
def EVENT_DRAW_LABEL : ByteArray := "event".toUTF8

/-- Encodes a `UInt64` in little-endian byte order (8 bytes). -/
def u64LE (v : UInt64) : ByteArray :=
  ByteArray.mk #[
    (v &&& 0xFF).toUInt8,
    ((v >>> 8) &&& 0xFF).toUInt8,
    ((v >>> 16) &&& 0xFF).toUInt8,
    ((v >>> 24) &&& 0xFF).toUInt8,
    ((v >>> 32) &&& 0xFF).toUInt8,
    ((v >>> 40) &&& 0xFF).toUInt8,
    ((v >>> 48) &&& 0xFF).toUInt8,
    ((v >>> 56) &&& 0xFF).toUInt8
  ]

/-- Encodes `u64le(bs.size) || bs`. -/
def lengthPrefixed (bs : ByteArray) : ByteArray :=
  u64LE bs.size.toUInt64 ++ bs

/-- Appends `u64le(bs.size) || bs` to `acc`. -/
def appendLengthPrefixed (acc bs : ByteArray) : ByteArray :=
  acc ++ lengthPrefixed bs

/-- Reads the low 8 bytes of a 32-byte digest as a little-endian `UInt64`,
matching `low_u64` in `crucible-determinism/src/lib.rs`. -/
def lowU64 (d : Blake3Digest) : UInt64 :=
  (byteAt d.bytes 0).toUInt64
    ||| ((byteAt d.bytes 1).toUInt64 <<< 8)
    ||| ((byteAt d.bytes 2).toUInt64 <<< 16)
    ||| ((byteAt d.bytes 3).toUInt64 <<< 24)
    ||| ((byteAt d.bytes 4).toUInt64 <<< 32)
    ||| ((byteAt d.bytes 5).toUInt64 <<< 40)
    ||| ((byteAt d.bytes 6).toUInt64 <<< 48)
    ||| ((byteAt d.bytes 7).toUInt64 <<< 56)

/-! ## `DecisionRng` and `DecisionStream` -/

/-- Seeded root RNG holding the scenario root seed and derived 32-byte world key. -/
structure DecisionRng where
  seed : UInt64
  worldKey : Blake3Digest
  deriving BEq, DecidableEq, Repr

/-- Named deterministic stream forked from a `DecisionRng`. -/
structure DecisionStream where
  streamKey : Blake3Digest
  event : Option ByteArray
  draws : UInt64
  deriving BEq, DecidableEq

namespace DecisionStream

/-- Returns the 64-bit stream identifier (`low_u64(stream_key)`). -/
def seed (s : DecisionStream) : UInt64 :=
  lowU64 s.streamKey

/-- Builds the exact keyed-BLAKE3 preimage for a draw at `position`. -/
def drawPreimage (s : DecisionStream) (position : UInt64) : ByteArray :=
  match s.event with
  | none =>
    lengthPrefixed COUNTER_DRAW_LABEL ++ u64LE position
  | some ev =>
    lengthPrefixed EVENT_DRAW_LABEL ++ lengthPrefixed ev ++ u64LE position

/-- Returns the deterministic `UInt64` draw at `position` without moving `draws`. -/
def drawAt (s : DecisionStream) (position : UInt64) : UInt64 :=
  lowU64 (keyedHash s.streamKey.bytes (s.drawPreimage position))

/-- Advances the stream cursor by `delta` (wrapping `UInt64` addition). -/
def advanceBy (s : DecisionStream) (delta : UInt64) : DecisionStream :=
  { s with draws := s.draws + delta }

/-- Draws the next deterministic `UInt64` and returns `(value, nextStream)`. -/
def nextU64 (s : DecisionStream) : UInt64 × DecisionStream :=
  (s.drawAt s.draws, { s with draws := s.draws + 1 })

end DecisionStream

namespace DecisionRng

/-- Builds a `DecisionRng` from a 64-bit scenario root seed. -/
def new (seed : UInt64) : DecisionRng :=
  { seed
    worldKey := deriveKey DECISION_RNG_WORLD_KEY_CONTEXT (u64LE seed) }

/-- Returns the scenario root seed. -/
def rootSeed (rng : DecisionRng) : UInt64 :=
  rng.seed

/-- Builds the exact stream-key preimage `lp("stream") || lp(domain) || lp(name)`. -/
def streamKeyPreimage (streamDomain entityName : String) : ByteArray :=
  lengthPrefixed STREAM_KEY_LABEL
    ++ lengthPrefixed streamDomain.toUTF8
    ++ lengthPrefixed entityName.toUTF8

/-- Derives the 32-byte `stream_key` for `(streamDomain, entityName)`. -/
def streamKey (rng : DecisionRng) (streamDomain entityName : String) : Blake3Digest :=
  keyedHash rng.worldKey.bytes (streamKeyPreimage streamDomain entityName)

/-- Returns the 64-bit stream identifier inside `streamDomain`. -/
def streamSeedInDomain (rng : DecisionRng) (streamDomain entityName : String) : UInt64 :=
  lowU64 (rng.streamKey streamDomain entityName)

/-- Returns the 64-bit stream identifier in the default name-hash domain. -/
def streamSeed (rng : DecisionRng) (entityName : String) : UInt64 :=
  rng.streamSeedInDomain DECISION_RNG_NAME_HASH_DOMAIN entityName

/-- Forks an ordinal-addressed stream inside `streamDomain`. -/
def forkInDomain (rng : DecisionRng) (streamDomain entityName : String) : DecisionStream :=
  { streamKey := rng.streamKey streamDomain entityName
    event := none
    draws := 0 }

/-- Forks an ordinal-addressed stream in the default name-hash domain. -/
def fork (rng : DecisionRng) (entityName : String) : DecisionStream :=
  rng.forkInDomain DECISION_RNG_NAME_HASH_DOMAIN entityName

/-- Forks an ordinal-addressed node-scoped stream. -/
def forkForNode (rng : DecisionRng) (nodeName : String) : DecisionStream :=
  rng.forkInDomain DECISION_RNG_NODE_STREAM_DOMAIN nodeName

/-- Forks an ordinal-addressed link-scoped stream. -/
def forkForLink (rng : DecisionRng) (linkName : String) : DecisionStream :=
  rng.forkInDomain DECISION_RNG_LINK_STREAM_DOMAIN linkName

/-- Opens an event-addressed stream for `(streamDomain, entityName, event)`. -/
def eventInDomain
    (rng : DecisionRng)
    (streamDomain entityName : String)
    (event : ByteArray) : DecisionStream :=
  { streamKey := rng.streamKey streamDomain entityName
    event := some event
    draws := 0 }

end DecisionRng

/-- Evaluates a `Crucible.Core.Rng.DecisionKey` using concrete `keyed-blake3-v2`. -/
def drawForKey (k : DecisionKey) : UInt64 :=
  let rng := DecisionRng.new (UInt64.ofNat k.rootSeed)
  let stream :=
    match k.event with
    | none => rng.forkInDomain k.domain k.name
    | some ev => rng.eventInDomain k.domain k.name (ByteArray.mk ev.toArray)
  stream.drawAt (UInt64.ofNat k.pos)

/-! ## Refinement and determinism theorems -/

/-- Every derived `worldKey` has exact length 32 bytes. -/
theorem worldKey_size (seed : UInt64) : (DecisionRng.new seed).worldKey.bytes.size = 32 :=
  deriveKey_size _ _

/-- Every derived `streamKey` has exact length 32 bytes. -/
theorem streamKey_size (rng : DecisionRng) (dom name : String) :
    (rng.streamKey dom name).bytes.size = 32 :=
  keyedHash_size _ _

/-- `DecisionStream.drawAt` is a pure deterministic function of `(stream, pos)`. -/
theorem drawAt_deterministic (s₁ s₂ : DecisionStream) (p₁ p₂ : UInt64)
    (hs : s₁ = s₂) (hp : p₁ = p₂) :
    s₁.drawAt p₁ = s₂.drawAt p₂ := by
  subst hs; subst hp; rfl

/-- Counter streams report the exact `streamSeedInDomain` identifier. -/
theorem forkInDomain_seed_eq_streamSeedInDomain (rng : DecisionRng) (dom name : String) :
    (rng.forkInDomain dom name).seed = rng.streamSeedInDomain dom name := rfl

/-- Event streams report the exact `streamSeedInDomain` identifier. -/
theorem eventInDomain_seed_eq_streamSeedInDomain (rng : DecisionRng) (dom name : String)
    (ev : ByteArray) :
    (rng.eventInDomain dom name ev).seed = rng.streamSeedInDomain dom name := rfl

/-- Advancing a stream by `delta` and taking `nextU64` equals `drawAt (draws + delta)`. -/
theorem advanceBy_nextU64_eq_drawAt (s : DecisionStream) (delta : UInt64) :
    (s.advanceBy delta).nextU64.1 = s.drawAt (s.draws + delta) := rfl

private theorem byteAt_u64LE_append_zero (v : UInt64) (tail : ByteArray) :
    byteAt (u64LE v ++ tail) 0 = (v &&& 0xFF).toUInt8 := by
  have h0 : 0 < (u64LE v).size := by change 0 < 8; omega
  have h1 : 0 < (u64LE v ++ tail).size := by
    rw [ByteArray.size_append]
    omega
  unfold byteAt
  simp only [h1, ↓reduceDIte]
  rw [ByteArray.getElem_append_left h0]
  rfl

/-- Counter-addressed and event-addressed draw preimages are always distinct
(even for empty events and identical positions), because byte 0 encodes the
length of `"counter"` (`7`) vs `"event"` (`5`). -/
theorem counter_and_event_preimages_disjoint
    (k₁ k₂ : Blake3Digest) (d₁ d₂ p₁ p₂ : UInt64) (ev : ByteArray) :
    (DecisionStream.mk k₁ none d₁).drawPreimage p₁ ≠
      (DecisionStream.mk k₂ (some ev) d₂).drawPreimage p₂ := by
  intro heq
  have hbyte :
      byteAt ((DecisionStream.mk k₁ none d₁).drawPreimage p₁) 0 =
        byteAt ((DecisionStream.mk k₂ (some ev) d₂).drawPreimage p₂) 0 :=
    congrArg (fun bs => byteAt bs 0) heq
  have hleft : byteAt ((DecisionStream.mk k₁ none d₁).drawPreimage p₁) 0 = 7 := by
    change byteAt (u64LE COUNTER_DRAW_LABEL.size.toUInt64 ++ COUNTER_DRAW_LABEL ++ u64LE p₁) 0 = 7
    rw [ByteArray.append_assoc, byteAt_u64LE_append_zero]
    decide
  have hright : byteAt ((DecisionStream.mk k₂ (some ev) d₂).drawPreimage p₂) 0 = 5 := by
    change byteAt
      (u64LE EVENT_DRAW_LABEL.size.toUInt64 ++ EVENT_DRAW_LABEL ++ lengthPrefixed ev ++ u64LE p₂) 0 = 5
    rw [ByteArray.append_assoc, ByteArray.append_assoc, byteAt_u64LE_append_zero]
    decide
  rw [hleft, hright] at hbyte
  exact absurd hbyte (by decide)

/-- Concrete `drawForKey` refines `DecisionRng.forkInDomain` for counter draws. -/
theorem drawForKey_counter (rootSeed pos : UInt64) (domain name : String) :
    drawForKey { rootSeed := rootSeed.toNat, domain, name, event := none, pos := pos.toNat } =
      ((DecisionRng.new rootSeed).forkInDomain domain name).drawAt pos := by
  simp [drawForKey]

/-- Concrete `drawForKey` refines `DecisionRng.eventInDomain` for event draws. -/
theorem drawForKey_event (rootSeed pos : UInt64) (domain name : String) (ev : List UInt8) :
    drawForKey { rootSeed := rootSeed.toNat, domain, name, event := some ev, pos := pos.toNat } =
      ((DecisionRng.new rootSeed).eventInDomain domain name (ByteArray.mk ev.toArray)).drawAt pos := by
  simp [drawForKey]

end Crucible.Core.RngExec
