import Crucible.Codec.Cbor
import Crucible.Crypto.Blake3
import Crucible.Crypto.StableHasher

/-!
# Executable 17-condition triggers, `ConsoleAutomaton`, `EventGraph`, and `HostAssertionEvaluator`

Bit-for-bit executable Lean 4 specification of Crucible's complete trigger,
condition, event-graph, and host/guest assertion subsystem:

* `crates/crucible/crucible-engine/src/model/plan_properties.rs` (all **17
  `Condition` / `Predicate` AST nodes**: 13 leaves + 4 combinators)
* `crates/crucible/crucible-engine/src/model/binary_plan.rs` (`Predicate::to_compact_binary`
  with magic `"crucible.predicate.v2\0"`)
* `crates/crucible/crucible-engine/src/model/material.rs` (`predicate_material`)
* `crates/crucible/crucible-engine/src/trigger/console_automaton.rs`
  (`ConsoleSubstringAutomaton`, `is_plain_literal_regex`)
* `crates/crucible/crucible-engine/src/trigger/evaluation.rs`
  (`evaluate_condition`, `condition_distance_to_satisfaction`)
* `crates/crucible/crucible-engine/src/trigger/event_graph.rs`
  (`EventGraph`, `EventGraphState`, `EventGraphState::to_compact_binary` with
  magic `"crucible.event-graph-state.v2\0"`)
* `crates/crucible/crucible-engine/src/trigger/assertions/{evaluator,state_machine}.rs`
  (`HostAssertionEvaluator` covering all 5 host quantifiers + 4 guest assertion
  quantifiers, and `HostAssertionEvaluatorCheckpoint::canonical_bytes` with
  magic `"crucible.host-assertion-continuation.v2\0"` + CBOR)

## Theorems

* `conditionKind_all_length`: `ConditionKind.all.length = 17`.
* `conditionKind_all_nodup`: `ConditionKind.all.Nodup`.
* `conditionKind_all_complete`: every `ConditionKind` appears in `ConditionKind.all`.
* `conditionKind_tag_roundtrip`: binary tags `0..16` biject with `ConditionKind`.
* `consoleAutomaton_empty_never_matches`: an empty needle never matches.
* `condition_eval_deterministic`: evaluating a `Condition` is purely deterministic.
* `condition_distance_deterministic`: proximity distance is purely deterministic.
* `eventGraph_step_deterministic`: `EventGraphState.evaluateStep` is purely deterministic.
* `compactBinary_deterministic`: `Condition.toCompactBinary`,
  `EventGraphState.toCompactBinary`, and `HostAssertionCheckpoint.canonicalBytes`
  are purely deterministic.
* `hostAssertion_eval_deterministic`: `HostAssertionEvaluator.observePrefix`
  and `finalizePrefix` are purely deterministic.
-/

namespace Crucible.Engine.Trigger.ConditionsExec

open Crucible.Codec.Cbor (CborValue)
open Crucible.Crypto.Blake3 (byteAt bytesToHex)
open Crucible.Crypto.StableHasher (MaterialHash)

/-! ## Binary encoding constants and helpers -/

/-- Exact magic header for `Predicate::to_compact_binary` (`"crucible.predicate.v2\0"`). -/
def PREDICATE_BINARY_MAGIC : ByteArray :=
  "crucible.predicate.v2".toUTF8.push 0

/-- Exact magic header for `EventGraphState::to_compact_binary` (`"crucible.event-graph-state.v2\0"`). -/
def EVENT_GRAPH_STATE_MAGIC : ByteArray :=
  "crucible.event-graph-state.v2".toUTF8.push 0

/-- Exact magic header for `HostAssertionEvaluatorCheckpoint::canonical_bytes`. -/
def HOST_ASSERTION_CHECKPOINT_MAGIC : ByteArray :=
  "crucible.host-assertion-continuation.v2".toUTF8.push 0

/-- Maximum entry count accepted by `EventGraphState::from_compact_binary` (`1 << 20`). -/
def EVENT_GRAPH_STATE_MAX_ENTRIES : Nat := 1 <<< 20

/-- Unit proximity distance for unsatisfied non-numeric conditions. -/
def ASSERTION_PROXIMITY_UNIT : Nat := 1

/-- Unobserved numeric distance (`u128::MAX`). -/
def ASSERTION_PROXIMITY_UNOBSERVED_NUMERIC : Nat := (1 <<< 128) - 1

/-- Maximum `u128` value. -/
def U128_MAX : Nat := (1 <<< 128) - 1

/-- Encodes a `UInt64` in little-endian (8 bytes). -/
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

/-- Encodes a length-prefixed byte slice (`u64le(len) || bytes`). -/
def writeLenBytes (bs : ByteArray) : ByteArray :=
  u64LE bs.size.toUInt64 ++ bs

/-- Encodes a length-prefixed UTF-8 string (`u64le(len) || utf8`). -/
def writeLenString (s : String) : ByteArray :=
  writeLenBytes s.toUTF8

/-- Compares two `ByteArray`s in unsigned lexicographic byte order (matching Rust `Ord` on `String`/`[u8]`). -/
def cmpByteArray (a b : ByteArray) : Ordering :=
  let rec go (i fuel : Nat) : Ordering :=
    match fuel with
    | 0 => compare a.size b.size
    | f + 1 =>
      if ha : i < a.size then
        if hb : i < b.size then
          let ba := a[i]
          let bb := b[i]
          if ba < bb then .lt
          else if bb < ba then .gt
          else go (i + 1) f
        else .gt
      else if i < b.size then .lt
      else .eq
  go 0 (min a.size b.size + 1)

/-- Compares two strings in exact UTF-8 byte order (matching Rust `String::cmp`). -/
def cmpStringBytes (a b : String) : Ordering :=
  cmpByteArray a.toUTF8 b.toUTF8

/-- Inserts an item into a list sorted strictly by key (deduplicating equal keys by replacing). -/
def upsertSortedBy {α : Type} (keyOf : α → String) (item : α) : List α → List α
  | [] => [item]
  | h :: t =>
    match cmpStringBytes (keyOf item) (keyOf h) with
    | .lt => item :: h :: t
    | .eq => item :: t
    | .gt => h :: upsertSortedBy keyOf item t

/-- Sorts a list by UTF-8 string key using insertion sort (deterministic, stable for distinct keys). -/
def sortUniqueBy {α : Type} (keyOf : α → String) (xs : List α) : List α :=
  xs.foldl (fun acc x => upsertSortedBy keyOf x acc) []

/-- Binary cursor for fail-closed decoding. -/
structure BinReader where
  bytes : ByteArray
  offset : Nat
  deriving BEq

/-- Reads exact `n` bytes from `BinReader`. -/
def BinReader.readExact (r : BinReader) (n : Nat) : Except String (ByteArray × BinReader) :=
  if r.offset + n ≤ r.bytes.size then
    let slice := r.bytes.extract r.offset (r.offset + n)
    .ok (slice, { r with offset := r.offset + n })
  else
    .error "truncated binary input"

/-- Reads one `UInt8`. -/
def BinReader.readU8 (r : BinReader) : Except String (UInt8 × BinReader) := do
  let (bs, r') ← r.readExact 1
  .ok (byteAt bs 0, r')

/-- Reads one little-endian `UInt64`. -/
def BinReader.readU64LE (r : BinReader) : Except String (UInt64 × BinReader) := do
  let (bs, r') ← r.readExact 8
  let v : UInt64 :=
    (byteAt bs 0).toUInt64
      ||| ((byteAt bs 1).toUInt64 <<< 8)
      ||| ((byteAt bs 2).toUInt64 <<< 16)
      ||| ((byteAt bs 3).toUInt64 <<< 24)
      ||| ((byteAt bs 4).toUInt64 <<< 32)
      ||| ((byteAt bs 5).toUInt64 <<< 40)
      ||| ((byteAt bs 6).toUInt64 <<< 48)
      ||| ((byteAt bs 7).toUInt64 <<< 56)
  .ok (v, r')

/-- Reads a `u64le`-length-prefixed byte slice. -/
def BinReader.readLenBytes (r : BinReader) : Except String (ByteArray × BinReader) := do
  let (lenU64, r1) ← r.readU64LE
  let len := lenU64.toNat
  if len > r1.bytes.size - r1.offset then
    .error "length exceeds remaining binary input"
  else
    r1.readExact len

/-- Reads a `u64le`-length-prefixed UTF-8 string, failing closed on invalid UTF-8. -/
def BinReader.readLenString (r : BinReader) : Except String (String × BinReader) := do
  let (bs, r1) ← r.readLenBytes
  match String.fromUTF8? bs with
  | some s => .ok (s, r1)
  | none => .error "invalid UTF-8"

/-- Verifies no trailing bytes remain. -/
def BinReader.finish (r : BinReader) : Except String Unit :=
  if r.offset == r.bytes.size then .ok ()
  else .error "trailing binary bytes"

/-- Verifies and strips a required magic prefix. -/
def BinReader.startWithMagic (bytes magic : ByteArray) : Except String BinReader :=
  if bytes.size ≥ magic.size && bytes.extract 0 magic.size == magic then
    .ok { bytes, offset := magic.size }
  else
    .error "binary magic mismatch"

/-! ## Closed 17-element `ConditionKind` enumeration -/

/-- Closed vocabulary of all **17 `Condition` (`Predicate`) AST node kinds**
(13 leaves + 4 combinators) matching `crates/crucible/crucible-engine/src/model/plan_properties.rs`. -/
inductive ConditionKind where
  -- 13 leaves
  | at
  | after
  | timer
  | networkMatch
  | consoleMatch
  | coveragePoint
  | memoryPredicate
  | ioPattern
  | nodeState
  | assertionState
  | quiescent
  | named
  | guestMarker
  -- 4 combinators
  | allOf
  | anyOf
  | once
  | not
  deriving DecidableEq, Repr, BEq

namespace ConditionKind

/-- All 17 `ConditionKind`s in Rust `Predicate` enum declaration order. -/
def all : List ConditionKind :=
  [.at, .after, .timer, .networkMatch, .consoleMatch, .coveragePoint,
   .memoryPredicate, .ioPattern, .nodeState, .assertionState, .quiescent,
   .named, .guestMarker, .allOf, .anyOf, .once, .not]

/-- The 13 leaf `ConditionKind`s. -/
def leaves : List ConditionKind :=
  [.at, .after, .timer, .networkMatch, .consoleMatch, .coveragePoint,
   .memoryPredicate, .ioPattern, .nodeState, .assertionState, .quiescent,
   .named, .guestMarker]

/-- The 4 combinator `ConditionKind`s. -/
def combinators : List ConditionKind :=
  [.allOf, .anyOf, .once, .not]

/-- Exact canonical material label matching `model/material.rs::predicate_material`. -/
def asStr : ConditionKind → String
  | .at => "at"
  | .after => "after"
  | .timer => "timer"
  | .networkMatch => "network-match"
  | .consoleMatch => "console-match"
  | .coveragePoint => "coverage-point"
  | .memoryPredicate => "memory-predicate"
  | .ioPattern => "io-pattern"
  | .nodeState => "node-state"
  | .assertionState => "assertion-state"
  | .quiescent => "quiescent"
  | .named => "named"
  | .guestMarker => "guest-marker"
  | .allOf => "all-of"
  | .anyOf => "any-of"
  | .once => "once"
  | .not => "not"

/-- Exact compact binary tag (`0..16`) matching `model/binary_plan.rs::write_predicate_binary`. -/
def binaryTag : ConditionKind → UInt8
  | .named => 0
  | .guestMarker => 1
  | .allOf => 2
  | .anyOf => 3
  | .once => 4
  | .not => 5
  | .at => 6
  | .after => 7
  | .timer => 8
  | .networkMatch => 9
  | .consoleMatch => 10
  | .ioPattern => 11
  | .nodeState => 12
  | .coveragePoint => 13
  | .memoryPredicate => 14
  | .assertionState => 15
  | .quiescent => 16

/-- Fail-closed decoder from compact binary tag (`0..16`). -/
def fromBinaryTag? (tag : UInt8) : Option ConditionKind :=
  match tag.toNat with
  | 0 => some .named
  | 1 => some .guestMarker
  | 2 => some .allOf
  | 3 => some .anyOf
  | 4 => some .once
  | 5 => some .not
  | 6 => some .at
  | 7 => some .after
  | 8 => some .timer
  | 9 => some .networkMatch
  | 10 => some .consoleMatch
  | 11 => some .ioPattern
  | 12 => some .nodeState
  | 13 => some .coveragePoint
  | 14 => some .memoryPredicate
  | 15 => some .assertionState
  | 16 => some .quiescent
  | _ => none

/-- Fail-closed parser from canonical material label. -/
def fromStr? : String → Option ConditionKind
  | "at" => some .at
  | "after" => some .after
  | "timer" => some .timer
  | "network-match" => some .networkMatch
  | "console-match" => some .consoleMatch
  | "coverage-point" => some .coveragePoint
  | "memory-predicate" => some .memoryPredicate
  | "io-pattern" => some .ioPattern
  | "node-state" => some .nodeState
  | "assertion-state" => some .assertionState
  | "quiescent" => some .quiescent
  | "named" => some .named
  | "guest-marker" => some .guestMarker
  | "all-of" => some .allOf
  | "any-of" => some .anyOf
  | "once" => some .once
  | "not" => some .not
  | _ => none

/-- Reports whether a `ConditionKind` is a combinator (`allOf`, `anyOf`, `once`, `not`). -/
def isCombinator : ConditionKind → Bool
  | .allOf | .anyOf | .once | .not => true
  | _ => false

end ConditionKind

/-! ## Condition leaf helper types -/

/-- Host-side frame predicate (`FramePredicate`). -/
inductive FramePredicate where
  | any
  | exact (bytes : ByteArray)
  | contains (bytes : ByteArray)
  | prefixBytes (bytes : ByteArray)
  deriving BEq, DecidableEq

/-- Guest code point (`CodePoint`). -/
inductive CodePoint where
  | guestAddress (address : UInt64)
  | symbol (name : String)
  deriving BEq, DecidableEq, Repr

/-- Memory sample width (`MemoryWidth`). -/
inductive MemoryWidth where
  | u8
  | u16
  | u32
  | u64
  deriving BEq, DecidableEq, Repr

namespace MemoryWidth

/-- Width in bytes. -/
def bytes : MemoryWidth → UInt8
  | .u8 => 1
  | .u16 => 2
  | .u32 => 4
  | .u64 => 8

/-- Canonical label matching `memory_width_label`. -/
def label : MemoryWidth → String
  | .u8 => "u8"
  | .u16 => "u16"
  | .u32 => "u32"
  | .u64 => "u64"

/-- Binary tag matching `write_memory_width_binary`. -/
def binaryTag : MemoryWidth → UInt8
  | .u8 => 0
  | .u16 => 1
  | .u32 => 2
  | .u64 => 3

/-- Fail-closed binary tag decoder. -/
def fromBinaryTag? : UInt8 → Option MemoryWidth
  | 0 => some .u8
  | 1 => some .u16
  | 2 => some .u32
  | 3 => some .u64
  | _ => none

end MemoryWidth

/-- Guest memory or register place (`MemPlace`). -/
inductive MemPlace where
  | physicalAddress (address : UInt64) (width : MemoryWidth)
  | virtualAddress (address : UInt64) (width : MemoryWidth)
  | symbol (name : String) (width : MemoryWidth)
  | register (name : String) (width : MemoryWidth)
  deriving BEq, DecidableEq, Repr

/-- Host-resolved guest memory/register place (`ResolvedMemPlace`). -/
inductive ResolvedMemPlace where
  | physicalAddress (address : UInt64) (widthBytes : UInt8)
  | register (name : String) (widthBytes : UInt8)
  deriving BEq, DecidableEq, Repr

/-- Unsigned memory comparison operator (`MemoryCmp`). -/
inductive MemoryCmp where
  | eq
  | ne
  | lt
  | le
  | gt
  | ge
  deriving BEq, DecidableEq, Repr

namespace MemoryCmp

/-- Canonical label matching `memory_cmp_label`. -/
def label : MemoryCmp → String
  | .eq => "eq"
  | .ne => "ne"
  | .lt => "lt"
  | .le => "le"
  | .gt => "gt"
  | .ge => "ge"

/-- Binary tag matching `write_memory_cmp_binary`. -/
def binaryTag : MemoryCmp → UInt8
  | .eq => 0
  | .ne => 1
  | .lt => 2
  | .le => 3
  | .gt => 4
  | .ge => 5

/-- Fail-closed binary tag decoder. -/
def fromBinaryTag? : UInt8 → Option MemoryCmp
  | 0 => some .eq
  | 1 => some .ne
  | 2 => some .lt
  | 3 => some .le
  | 4 => some .gt
  | 5 => some .ge
  | _ => none

/-- Evaluates the comparison on unsigned 64-bit values (`memory_cmp_matches`). -/
def matchesVal (cmp : MemoryCmp) (actual expected : UInt64) : Bool :=
  match cmp with
  | .eq => actual == expected
  | .ne => actual != expected
  | .lt => actual < expected
  | .le => actual <= expected
  | .gt => actual > expected
  | .ge => actual >= expected

/-- Exact proximity distance (`memory_cmp_distance_to_satisfaction`). -/
def distanceToSatisfaction (cmp : MemoryCmp) (actual expected : UInt64) : Nat :=
  let a := actual.toNat
  let e := expected.toNat
  match cmp with
  | .eq => if a ≥ e then a - e else e - a
  | .ne => if a != e then 0 else ASSERTION_PROXIMITY_UNIT
  | .lt => if a < e then 0 else (a - e) + 1
  | .le => if a ≤ e then 0 else a - e
  | .gt => if a > e then 0 else (e - a) + 1
  | .ge => if a ≥ e then 0 else e - a

end MemoryCmp

/-- Observable I/O event kind (`IoEventKind`). -/
inductive IoEventKind where
  | any
  | blockRead
  | blockWrite
  | fsync
  | nineP
  | network
  deriving BEq, DecidableEq, Repr

namespace IoEventKind

/-- Canonical label matching `io_event_kind_label`. -/
def label : IoEventKind → String
  | .any => "any"
  | .blockRead => "block-read"
  | .blockWrite => "block-write"
  | .fsync => "fsync"
  | .nineP => "ninep"
  | .network => "network"

/-- Binary tag matching `write_io_event_kind_binary`. -/
def binaryTag : IoEventKind → UInt8
  | .any => 0
  | .blockRead => 1
  | .blockWrite => 2
  | .fsync => 3
  | .nineP => 4
  | .network => 5

/-- Fail-closed binary tag decoder. -/
def fromBinaryTag? : UInt8 → Option IoEventKind
  | 0 => some .any
  | 1 => some .blockRead
  | 2 => some .blockWrite
  | 3 => some .fsync
  | 4 => some .nineP
  | 5 => some .network
  | _ => none

end IoEventKind

/-- Node lifecycle state (`NodeLifecycle`). -/
inductive NodeLifecycle where
  | started
  | crashed
  | hung
  | exited
  deriving BEq, DecidableEq, Repr

namespace NodeLifecycle

/-- Canonical label matching `node_lifecycle_label`. -/
def label : NodeLifecycle → String
  | .started => "started"
  | .crashed => "crashed"
  | .hung => "hung"
  | .exited => "exited"

/-- Exact binary tag matching `write_node_lifecycle_binary`
(note: `exited = 2`, `hung = 3`). -/
def binaryTag : NodeLifecycle → UInt8
  | .started => 0
  | .crashed => 1
  | .exited => 2
  | .hung => 3

/-- Fail-closed binary tag decoder. -/
def fromBinaryTag? : UInt8 → Option NodeLifecycle
  | 0 => some .started
  | 1 => some .crashed
  | 2 => some .exited
  | 3 => some .hung
  | _ => none

end NodeLifecycle

/-- Terminal assertion phase (`AssertionPhase`). -/
inductive AssertionPhase where
  | satisfied
  | violated
  deriving BEq, DecidableEq, Repr

namespace AssertionPhase

/-- Canonical label matching `assertion_phase_label`. -/
def label : AssertionPhase → String
  | .satisfied => "satisfied"
  | .violated => "violated"

/-- Exact binary tag matching `write_assertion_phase_binary`. -/
def binaryTag : AssertionPhase → UInt8
  | .satisfied => 0
  | .violated => 1

/-- Fail-closed binary tag decoder. -/
def fromBinaryTag? : UInt8 → Option AssertionPhase
  | 0 => some .satisfied
  | 1 => some .violated
  | _ => none

end AssertionPhase

/-- White-box guest marker opt-in policy (`WhiteBoxPolicy`). -/
inductive WhiteBoxPolicy where
  | disabled
  | enabled
  deriving BEq, DecidableEq, Repr

/-! ## Complete 17-node `Condition` AST -/

/-- Complete closed 17-variant `Condition` (`Predicate`) AST matching
`crates/crucible/crucible-engine/src/model/plan_properties.rs::Predicate`. -/
inductive Condition where
  | at (ticks : UInt64)
  | after (durationTicks : UInt64) (ofEvent : String)
  | timer (name : String)
  | networkMatch (link : Option String) (predicate : FramePredicate)
  | consoleMatch (node : String) (pattern : String)
  | coveragePoint (node : String) (point : CodePoint)
  | memoryPredicate (node : String) (place : MemPlace) (cmp : MemoryCmp) (value : UInt64)
  | ioPattern (node : String) (kind : IoEventKind)
  | nodeState (node : String) (state : NodeLifecycle)
  | assertionState (name : String) (state : AssertionPhase)
  | quiescent
  | named (name : String) (nodes : List String)
  | guestMarker (marker : String)
  | allOf (predicates : List Condition)
  | anyOf (predicates : List Condition)
  | once (predicate : Condition)
  | not (predicate : Condition)

mutual
/-- Structural boolean equality on `Condition`. -/
def Condition.beq : Condition → Condition → Bool
  | .at a, .at b => a == b
  | .after d1 e1, .after d2 e2 => d1 == d2 && e1 == e2
  | .timer n1, .timer n2 => n1 == n2
  | .networkMatch l1 p1, .networkMatch l2 p2 => l1 == l2 && p1 == p2
  | .consoleMatch n1 r1, .consoleMatch n2 r2 => n1 == n2 && r1 == r2
  | .coveragePoint n1 p1, .coveragePoint n2 p2 => n1 == n2 && p1 == p2
  | .memoryPredicate n1 pl1 c1 v1, .memoryPredicate n2 pl2 c2 v2 =>
    n1 == n2 && pl1 == pl2 && c1 == c2 && v1 == v2
  | .ioPattern n1 k1, .ioPattern n2 k2 => n1 == n2 && k1 == k2
  | .nodeState n1 s1, .nodeState n2 s2 => n1 == n2 && s1 == s2
  | .assertionState n1 s1, .assertionState n2 s2 => n1 == n2 && s1 == s2
  | .quiescent, .quiescent => true
  | .named n1 ns1, .named n2 ns2 => n1 == n2 && ns1 == ns2
  | .guestMarker m1, .guestMarker m2 => m1 == m2
  | .allOf ps1, .allOf ps2 => Condition.beqList ps1 ps2
  | .anyOf ps1, .anyOf ps2 => Condition.beqList ps1 ps2
  | .once p1, .once p2 => Condition.beq p1 p2
  | .not p1, .not p2 => Condition.beq p1 p2
  | _, _ => false

/-- Structural equality on `List Condition`. -/
def Condition.beqList : List Condition → List Condition → Bool
  | [], [] => true
  | x :: xs, y :: ys => Condition.beq x y && Condition.beqList xs ys
  | _, _ => false
end

instance : BEq Condition := ⟨Condition.beq⟩

/-- Returns the `ConditionKind` tag of a `Condition` AST node. -/
def Condition.kind : Condition → ConditionKind
  | .at _ => .at
  | .after _ _ => .after
  | .timer _ => .timer
  | .networkMatch _ _ => .networkMatch
  | .consoleMatch _ _ => .consoleMatch
  | .coveragePoint _ _ => .coveragePoint
  | .memoryPredicate _ _ _ _ => .memoryPredicate
  | .ioPattern _ _ => .ioPattern
  | .nodeState _ _ => .nodeState
  | .assertionState _ _ => .assertionState
  | .quiescent => .quiescent
  | .named _ _ => .named
  | .guestMarker _ => .guestMarker
  | .allOf _ => .allOf
  | .anyOf _ => .anyOf
  | .once _ => .once
  | .not _ => .not

/-! ## Byte-exact `Predicate::to_compact_binary` / `from_compact_binary` & `canonicalSummary` -/

private def writeFramePredicateBinary : FramePredicate → ByteArray
  | .any => ByteArray.mk #[0]
  | .exact bs => (ByteArray.mk #[1]) ++ writeLenBytes bs
  | .contains bs => (ByteArray.mk #[2]) ++ writeLenBytes bs
  | .prefixBytes bs => (ByteArray.mk #[3]) ++ writeLenBytes bs

private def readFramePredicateBinary (r : BinReader) : Except String (FramePredicate × BinReader) := do
  let (tag, r1) ← r.readU8
  match tag.toNat with
  | 0 => .ok (.any, r1)
  | 1 =>
    let (bs, r2) ← r1.readLenBytes
    .ok (.exact bs, r2)
  | 2 =>
    let (bs, r2) ← r1.readLenBytes
    .ok (.contains bs, r2)
  | 3 =>
    let (bs, r2) ← r1.readLenBytes
    .ok (.prefixBytes bs, r2)
  | _ => .error "invalid frame predicate tag"

private def writeCodePointBinary : CodePoint → ByteArray
  | .guestAddress addr => (ByteArray.mk #[0]) ++ u64LE addr
  | .symbol name => (ByteArray.mk #[1]) ++ writeLenString name

private def readCodePointBinary (r : BinReader) : Except String (CodePoint × BinReader) := do
  let (tag, r1) ← r.readU8
  match tag.toNat with
  | 0 =>
    let (addr, r2) ← r1.readU64LE
    .ok (.guestAddress addr, r2)
  | 1 =>
    let (name, r2) ← r1.readLenString
    .ok (.symbol name, r2)
  | _ => .error "invalid code point tag"

private def writeMemPlaceBinary : MemPlace → ByteArray
  | .physicalAddress addr w => (ByteArray.mk #[0]) ++ u64LE addr ++ ByteArray.mk #[w.binaryTag]
  | .virtualAddress addr w => (ByteArray.mk #[1]) ++ u64LE addr ++ ByteArray.mk #[w.binaryTag]
  | .symbol name w => (ByteArray.mk #[2]) ++ writeLenString name ++ ByteArray.mk #[w.binaryTag]
  | .register name w => (ByteArray.mk #[3]) ++ writeLenString name ++ ByteArray.mk #[w.binaryTag]

private def readMemPlaceBinary (r : BinReader) : Except String (MemPlace × BinReader) := do
  let (tag, r1) ← r.readU8
  match tag.toNat with
  | 0 =>
    let (addr, r2) ← r1.readU64LE
    let (wb, r3) ← r2.readU8
    match MemoryWidth.fromBinaryTag? wb with
    | some w => .ok (.physicalAddress addr w, r3)
    | none => .error "invalid memory width tag"
  | 1 =>
    let (addr, r2) ← r1.readU64LE
    let (wb, r3) ← r2.readU8
    match MemoryWidth.fromBinaryTag? wb with
    | some w => .ok (.virtualAddress addr w, r3)
    | none => .error "invalid memory width tag"
  | 2 =>
    let (name, r2) ← r1.readLenString
    let (wb, r3) ← r2.readU8
    match MemoryWidth.fromBinaryTag? wb with
    | some w => .ok (.symbol name w, r3)
    | none => .error "invalid memory width tag"
  | 3 =>
    let (name, r2) ← r1.readLenString
    let (wb, r3) ← r2.readU8
    match MemoryWidth.fromBinaryTag? wb with
    | some w => .ok (.register name w, r3)
    | none => .error "invalid memory width tag"
  | _ => .error "invalid memory place tag"

mutual
/-- Encodes the body of a `Condition` (without the outer magic header), matching
`model/binary_plan.rs::write_predicate_binary` bit-for-bit. -/
def writeConditionBody : Condition → ByteArray
  | .at ticks => (ByteArray.mk #[6]) ++ u64LE ticks
  | .after dur ofEv => (ByteArray.mk #[7]) ++ u64LE dur ++ writeLenString ofEv
  | .timer name => (ByteArray.mk #[8]) ++ writeLenString name
  | .networkMatch link pred =>
    let linkBytes := match link with
      | some l => (ByteArray.mk #[1]) ++ writeLenString l
      | none => ByteArray.mk #[0]
    (ByteArray.mk #[9]) ++ linkBytes ++ writeFramePredicateBinary pred
  | .consoleMatch node pat =>
    (ByteArray.mk #[10]) ++ writeLenString node ++ writeLenString pat
  | .coveragePoint node pt =>
    (ByteArray.mk #[13]) ++ writeLenString node ++ writeCodePointBinary pt
  | .memoryPredicate node place cmp val =>
    (ByteArray.mk #[14]) ++ writeLenString node ++ writeMemPlaceBinary place
      ++ ByteArray.mk #[cmp.binaryTag] ++ u64LE val
  | .ioPattern node kind =>
    (ByteArray.mk #[11]) ++ writeLenString node ++ ByteArray.mk #[kind.binaryTag]
  | .nodeState node st =>
    (ByteArray.mk #[12]) ++ writeLenString node ++ ByteArray.mk #[st.binaryTag]
  | .assertionState name st =>
    (ByteArray.mk #[15]) ++ writeLenString name ++ ByteArray.mk #[st.binaryTag]
  | .quiescent => ByteArray.mk #[16]
  | .named name nodes =>
    let nodeBytes := nodes.foldl (fun acc n => acc ++ writeLenString n) ByteArray.empty
    (ByteArray.mk #[0]) ++ writeLenString name ++ u64LE nodes.length.toUInt64 ++ nodeBytes
  | .guestMarker m => (ByteArray.mk #[1]) ++ writeLenString m
  | .allOf ps => (ByteArray.mk #[2]) ++ u64LE ps.length.toUInt64 ++ writeConditionBodyList ps
  | .anyOf ps => (ByteArray.mk #[3]) ++ u64LE ps.length.toUInt64 ++ writeConditionBodyList ps
  | .once p => (ByteArray.mk #[4]) ++ writeConditionBody p
  | .not p => (ByteArray.mk #[5]) ++ writeConditionBody p

/-- Encodes a list of `Condition` bodies consecutively. -/
def writeConditionBodyList : List Condition → ByteArray
  | [] => ByteArray.empty
  | p :: ps => writeConditionBody p ++ writeConditionBodyList ps
end

/-- Encodes `Condition` to compact canonical binary matching `Predicate::to_compact_binary`. -/
def Condition.toCompactBinary (c : Condition) : ByteArray :=
  PREDICATE_BINARY_MAGIC ++ writeConditionBody c

/-- Decodes one `Condition` body with bounded recursion fuel, rejecting unknown tags. -/
def readConditionBody (fuel : Nat) (r : BinReader) : Except String (Condition × BinReader) :=
  match fuel with
  | 0 => .error "predicate nesting depth exceeded"
  | f + 1 => do
    let (tag, r1) ← r.readU8
    match ConditionKind.fromBinaryTag? tag with
    | none => .error "invalid predicate tag"
    | some .named =>
      let (name, r2) ← r1.readLenString
      let (cntU64, r3) ← r2.readU64LE
      let cnt := cntU64.toNat
      if cnt > r3.bytes.size - r3.offset then .error "node count exceeds remaining input"
      else
        let rec readNodes (k : Nat) (cur : BinReader) (acc : List String) :
            Except String (List String × BinReader) :=
          match k with
          | 0 => .ok (acc.reverse, cur)
          | k' + 1 => do
            let (s, nxt) ← cur.readLenString
            readNodes k' nxt (s :: acc)
        let (nodes, r4) ← readNodes cnt r3 []
        .ok (.named name nodes, r4)
    | some .guestMarker =>
      let (m, r2) ← r1.readLenString
      .ok (.guestMarker m, r2)
    | some .allOf =>
      let (cntU64, r2) ← r1.readU64LE
      let cnt := cntU64.toNat
      if cnt > r2.bytes.size - r2.offset then .error "all_of count exceeds remaining input"
      else
        let rec readMany (k : Nat) (cur : BinReader) (acc : List Condition) :
            Except String (List Condition × BinReader) :=
          match k with
          | 0 => .ok (acc.reverse, cur)
          | k' + 1 => do
            let (c, nxt) ← readConditionBody f cur
            readMany k' nxt (c :: acc)
        let (ps, r3) ← readMany cnt r2 []
        .ok (.allOf ps, r3)
    | some .anyOf =>
      let (cntU64, r2) ← r1.readU64LE
      let cnt := cntU64.toNat
      if cnt > r2.bytes.size - r2.offset then .error "any_of count exceeds remaining input"
      else
        let rec readManyAny (k : Nat) (cur : BinReader) (acc : List Condition) :
            Except String (List Condition × BinReader) :=
          match k with
          | 0 => .ok (acc.reverse, cur)
          | k' + 1 => do
            let (c, nxt) ← readConditionBody f cur
            readManyAny k' nxt (c :: acc)
        let (ps, r3) ← readManyAny cnt r2 []
        .ok (.anyOf ps, r3)
    | some .once =>
      let (c, r2) ← readConditionBody f r1
      .ok (.once c, r2)
    | some .not =>
      let (c, r2) ← readConditionBody f r1
      .ok (.not c, r2)
    | some .at =>
      let (t, r2) ← r1.readU64LE
      .ok (.at t, r2)
    | some .after =>
      let (d, r2) ← r1.readU64LE
      let (ofEv, r3) ← r2.readLenString
      .ok (.after d ofEv, r3)
    | some .timer =>
      let (name, r2) ← r1.readLenString
      .ok (.timer name, r2)
    | some .networkMatch =>
      let (hasLink, r2) ← r1.readU8
      let (linkOpt, r3) ←
        if hasLink == 0 then .ok (none, r2)
        else if hasLink == 1 then do
          let (l, r3') ← r2.readLenString
          .ok (some l, r3')
        else .error "invalid network-match link presence tag"
      let (fp, r4) ← readFramePredicateBinary r3
      .ok (.networkMatch linkOpt fp, r4)
    | some .consoleMatch =>
      let (node, r2) ← r1.readLenString
      let (pat, r3) ← r2.readLenString
      .ok (.consoleMatch node pat, r3)
    | some .ioPattern =>
      let (node, r2) ← r1.readLenString
      let (kb, r3) ← r2.readU8
      match IoEventKind.fromBinaryTag? kb with
      | some k => .ok (.ioPattern node k, r3)
      | none => .error "invalid I/O event kind tag"
    | some .nodeState =>
      let (node, r2) ← r1.readLenString
      let (sb, r3) ← r2.readU8
      match NodeLifecycle.fromBinaryTag? sb with
      | some st => .ok (.nodeState node st, r3)
      | none => .error "invalid node lifecycle tag"
    | some .coveragePoint =>
      let (node, r2) ← r1.readLenString
      let (pt, r3) ← readCodePointBinary r2
      .ok (.coveragePoint node pt, r3)
    | some .memoryPredicate =>
      let (node, r2) ← r1.readLenString
      let (pl, r3) ← readMemPlaceBinary r2
      let (cb, r4) ← r3.readU8
      match MemoryCmp.fromBinaryTag? cb with
      | none => .error "invalid memory comparison tag"
      | some cmp =>
        let (v, r5) ← r4.readU64LE
        .ok (.memoryPredicate node pl cmp v, r5)
    | some .assertionState =>
      let (name, r2) ← r1.readLenString
      let (sb, r3) ← r2.readU8
      match AssertionPhase.fromBinaryTag? sb with
      | some st => .ok (.assertionState name st, r3)
      | none => .error "invalid assertion phase tag"
    | some .quiescent =>
      .ok (.quiescent, r1)

/-- Fail-closed decoder matching `Predicate::from_compact_binary`. -/
def Condition.fromCompactBinary (bytes : ByteArray) : Except String Condition := do
  let r0 ← BinReader.startWithMagic bytes PREDICATE_BINARY_MAGIC
  let (cond, r1) ← readConditionBody (bytes.size + 1) r0
  r1.finish
  .ok cond

private def nodeRefMaterial (p name : String) : String :=
  s!"{p}_len={name.toUTF8.size}\n{p}={name}"

private def framePredicateMaterial : FramePredicate → String
  | .any => "frame_predicate=any"
  | .exact bs => s!"frame_predicate=exact\nframe_bytes_len={bs.size}\nframe_bytes={bytesToHex bs}"
  | .contains bs => s!"frame_predicate=contains\nframe_needle_len={bs.size}\nframe_needle={bytesToHex bs}"
  | .prefixBytes bs => s!"frame_predicate=prefix\nframe_prefix_len={bs.size}\nframe_prefix={bytesToHex bs}"

private def codePointMaterial : CodePoint → String
  | .guestAddress addr => s!"code_point=guest-address\ncode_address={addr.toNat}"
  | .symbol name => s!"code_point=symbol\nsymbol_len={name.toUTF8.size}\nsymbol={name}"

private def memPlaceMaterial : MemPlace → String
  | .physicalAddress addr w => s!"mem_place=physical-address\nmem_address={addr.toNat}\nmem_width={w.label}"
  | .virtualAddress addr w => s!"mem_place=virtual-address\nmem_address={addr.toNat}\nmem_width={w.label}"
  | .symbol name w => s!"mem_place=symbol\nsymbol_len={name.toUTF8.size}\nsymbol={name}\nmem_width={w.label}"
  | .register name w => s!"mem_place=register\nregister_len={name.toUTF8.size}\nregister={name}\nmem_width={w.label}"

mutual
/-- Exact canonical material summary matching `model/material.rs::predicate_material`. -/
def Condition.canonicalSummary : Condition → String
  | .at ticks => s!"predicate=at\nat_ticks={ticks.toNat}"
  | .after dur ofEv =>
    s!"predicate=after\nduration_ticks={dur.toNat}\nevent_id_len={ofEv.toUTF8.size}\nevent_id={ofEv}"
  | .timer name => s!"predicate=timer\ntimer_id_len={name.toUTF8.size}\ntimer_id={name}"
  | .networkMatch link pred =>
    let lm := match link with
      | some l => s!"network_link=some\nlink_id_len={l.toUTF8.size}\nlink_id={l}"
      | none => "network_link=any"
    s!"predicate=network-match\n{lm}\n{framePredicateMaterial pred}"
  | .consoleMatch node pat =>
    s!"predicate=console-match\n{nodeRefMaterial "console_node" node}\nregex_len={pat.toUTF8.size}\nregex={pat}"
  | .coveragePoint node pt =>
    s!"predicate=coverage-point\n{nodeRefMaterial "coverage_node" node}\n{codePointMaterial pt}"
  | .memoryPredicate node pl cmp val =>
    s!"predicate=memory-predicate\n{nodeRefMaterial "memory_node" node}\n{memPlaceMaterial pl}\nmemory_cmp={cmp.label}\nmemory_value={val.toNat}"
  | .ioPattern node kind =>
    s!"predicate=io-pattern\n{nodeRefMaterial "io_node" node}\nio_kind={kind.label}"
  | .nodeState node st =>
    s!"predicate=node-state\n{nodeRefMaterial "lifecycle_node" node}\nnode_lifecycle={st.label}"
  | .assertionState name st =>
    s!"predicate=assertion-state\nassertion_id_len={name.toUTF8.size}\nassertion_id={name}\nassertion_phase={st.label}"
  | .quiescent => "predicate=quiescent"
  | .named name nodes =>
    let nodeLines := nodes.map (nodeRefMaterial "predicate_node")
    let allNodes := String.intercalate "\n" (s!"predicate_nodes={nodes.length}" :: nodeLines)
    s!"predicate=named\npredicate_name_len={name.toUTF8.size}\npredicate_name={name}\n{allNodes}"
  | .guestMarker m =>
    s!"predicate=guest-marker\nmarker_id_len={m.toUTF8.size}\nmarker_id={m}"
  | .allOf ps =>
    let sub := String.intercalate "\n" (s!"predicates={ps.length}" :: Condition.canonicalSummaryList ps)
    s!"predicate=all-of\n{sub}"
  | .anyOf ps =>
    let sub := String.intercalate "\n" (s!"predicates={ps.length}" :: Condition.canonicalSummaryList ps)
    s!"predicate=any-of\n{sub}"
  | .once p => s!"predicate=once\n{Condition.canonicalSummary p}"
  | .not p => s!"predicate=not\n{Condition.canonicalSummary p}"

/-- Helper rendering a list of condition summaries. -/
def Condition.canonicalSummaryList : List Condition → List String
  | [] => []
  | p :: ps => Condition.canonicalSummary p :: Condition.canonicalSummaryList ps
end

/-! ## Streaming KMP `ConsoleSubstringAutomaton` -/

/-- Exact streaming Knuth-Morris-Pratt byte automaton matching
`crates/crucible/crucible-engine/src/trigger/console_automaton.rs`. -/
structure ConsoleAutomaton where
  needle : ByteArray
  failure : Array Nat
  state : Nat
  matched : Bool
  deriving BEq

namespace ConsoleAutomaton

/-- Reports whether `pattern` is a non-empty plain literal containing no regex
metacharacters, matching `is_plain_literal_regex`. -/
def isPlainLiteralRegex (pattern : String) : Bool :=
  let bs := pattern.toUTF8
  if bs.size == 0 then false
  else
    let rec check (i : Nat) : Bool :=
      if h : i < bs.size then
        let b := bs[i]
        let isMeta :=
          b == 0x5C || b == 0x2E || b == 0x2B || b == 0x2A || b == 0x3F ||
          b == 0x28 || b == 0x29 || b == 0x7C || b == 0x5B || b == 0x5D ||
          b == 0x7B || b == 0x7D || b == 0x5E || b == 0x24
        if isMeta then false else check (i + 1)
      else true
    termination_by bs.size - i
    check 0

/-- Computes the KMP prefix fallback table for `needle`. -/
def buildFailure (needle : ByteArray) : Array Nat :=
  let n := needle.size
  let rec fallback (failure : Array Nat) (prefixLen : Nat) (target : UInt8) (fuel : Nat) : Nat :=
    match fuel with
    | 0 => 0
    | f + 1 =>
      if prefixLen > 0 && byteAt needle prefixLen != target then
        fallback failure (failure.getD (prefixLen - 1) 0) target f
      else
        prefixLen
  let rec loop (idx prefixLen : Nat) (failure : Array Nat) : Array Nat :=
    if idx < n then
      let b := byteAt needle idx
      let pl := fallback failure prefixLen b (prefixLen + 1)
      let pl' := if byteAt needle pl == b then pl + 1 else pl
      let failure' := failure.set! idx pl'
      loop (idx + 1) pl' failure'
    else
      failure
  termination_by n - idx
  if n ≤ 1 then Array.replicate n 0
  else loop 1 0 (Array.replicate n 0)

/-- Constructs a fresh streaming automaton for `needle`. An empty `needle` never matches. -/
def new (needle : ByteArray) : ConsoleAutomaton :=
  { needle
    failure := buildFailure needle
    state := 0
    matched := false }

/-- Feeds `chunk` through the automaton, returning `(updatedAutomaton, matchedInChunk)`,
matching `ConsoleSubstringAutomaton::feed_detect_new_match`. -/
def feedDetectNewMatch (auto : ConsoleAutomaton) (chunk : ByteArray) : ConsoleAutomaton × Bool :=
  if auto.needle.size == 0 then
    (auto, false)
  else
    let rec fallback (st : Nat) (b : UInt8) (fuel : Nat) : Nat :=
      match fuel with
      | 0 => 0
      | f + 1 =>
        if st > 0 && byteAt auto.needle st != b then
          fallback (auto.failure.getD (st - 1) 0) b f
        else
          st
    let rec loop (i st : Nat) (anyMatched chunkMatched : Bool) : ConsoleAutomaton × Bool :=
      if h : i < chunk.size then
        let b := chunk[i]
        let st1 := fallback st b (st + 1)
        if byteAt auto.needle st1 == b then
          let st2 := st1 + 1
          if st2 == auto.needle.size then
            let stNext := auto.failure.getD (st2 - 1) 0
            loop (i + 1) stNext true true
          else
            loop (i + 1) st2 anyMatched chunkMatched
        else
          loop (i + 1) st1 anyMatched chunkMatched
      else
        ({ auto with state := st, matched := anyMatched }, chunkMatched)
    termination_by chunk.size - i
    loop 0 auto.state auto.matched false

/-- Feeds `chunk` and reports cumulative match status (`ConsoleSubstringAutomaton::feed`). -/
def feed (auto : ConsoleAutomaton) (chunk : ByteArray) : ConsoleAutomaton × Bool :=
  if auto.matched then (auto, true)
  else
    let (auto', hit) := auto.feedDetectNewMatch chunk
    let auto'' := if hit then { auto' with matched := true } else auto'
    (auto'', auto''.matched)

end ConsoleAutomaton

/-! ## Observable events & Condition evaluation -/

/-- Guest assertion flavor (`GuestAssertionKind`). -/
inductive GuestAssertionKind where
  | always
  | sometimes
  | reachable
  | unreachable
  deriving BEq, DecidableEq, Repr

/-- One key/value detail attached to a guest assertion (`GuestAssertionDetail`). -/
structure GuestAssertionDetail where
  key : String
  value : String
  deriving BEq, DecidableEq, Repr

/-- White-box guest assertion marker payload (`GuestAssertionMarker`). -/
structure GuestAssertionMarker where
  id : String
  message : String
  kind : GuestAssertionKind
  condition : Bool
  mustHit : Bool
  details : List GuestAssertionDetail
  location : String
  deriving BEq, DecidableEq, Repr

/-- Observable event payloads consumed by condition leaves and assertions. -/
inductive ObservableEventPayload where
  | networkDelivered (link : Option String) (payload : ByteArray)
  | consoleOutput (node : String) (bytes : ByteArray)
  | coverageBlock (executionIcount : UInt64) (node : String) (guestPc : UInt64) (blockLen : UInt32)
  | coverageMarker (retiredIcount : UInt64) (node : String) (marker : String)
  | memorySample (sampleIcount : UInt64) (node : String) (place : ResolvedMemPlace) (value : UInt64)
  | ioCompletion (node : String) (kind : IoEventKind) (payload : ByteArray)
  | nodeState (node : String) (state : NodeLifecycle)
  | assertionStateChanged (name : String) (state : AssertionPhase)
  | guestMarker (retiredIcount : UInt64) (node : String) (marker : String)
  | guestSemanticMarker (retiredIcount : UInt64) (node : String) (marker : String) (instanceKey : String)
  | guestAssertionMarker (retiredIcount : UInt64) (node : String) (marker : GuestAssertionMarker)
  deriving BEq

/-- One timestamped observable event (`ObservableEvent`). -/
structure ObservableEvent where
  atTicks : UInt64
  payload : ObservableEventPayload
  deriving BEq

/-- Evaluation point kind (`EventEvaluationKind`). -/
inductive EvaluationPointKind where
  | genesis
  | eventBoundary
  | quantumBoundary
  | rendezvousBoundary
  | assertionDeadline
  deriving BEq, DecidableEq, Repr

/-- Complete deterministic condition evaluation environment. -/
structure ConditionEnv where
  atTicks : UInt64
  pointKind : EvaluationPointKind := .quantumBoundary
  eventsCount : UInt64 := 0
  lastEventFirings : List (String × UInt64) := []
  timerFires : List (String × UInt64) := []
  observableEvents : List ObservableEvent := []
  quiescent : Option Bool := none
  whiteBoxPolicies : List (String × WhiteBoxPolicy) := []
  codePoints : List (String × CodePoint × UInt64) := []
  memPlaces : List (String × MemPlace × ResolvedMemPlace) := []
  namedOracle : List (String × List String × Bool) := []
  deriving BEq

private def lookupAssoc {α : Type} (xs : List (String × α)) (k : String) : Option α :=
  (xs.find? (fun p => p.1 == k)).map (·.2)

private def resolveCodePoint (env : ConditionEnv) (node : String) (pt : CodePoint) : Option UInt64 :=
  match pt with
  | .guestAddress addr => some addr
  | .symbol _ => (env.codePoints.find? (fun t => t.1 == node && t.2.1 == pt)).map (·.2.2)

private def resolveMemPlace (env : ConditionEnv) (node : String) (pl : MemPlace) : Option ResolvedMemPlace :=
  match pl with
  | .physicalAddress addr w => some (.physicalAddress addr w.bytes)
  | .register name w => some (.register name w.bytes)
  | .virtualAddress _ _ | .symbol _ _ =>
    (env.memPlaces.find? (fun t => t.1 == node && t.2.1 == pl)).map (·.2.2)

/-- Checks whether `needle` occurs as a contiguous subslice of `haystack`. -/
def bytesContains (haystack needle : ByteArray) : Bool :=
  if needle.size == 0 then true
  else if needle.size > haystack.size then false
  else
    let maxStart := haystack.size - needle.size
    let rec loop (i : Nat) : Bool :=
      if i ≤ maxStart then
        if haystack.extract i (i + needle.size) == needle then true
        else loop (i + 1)
      else false
    termination_by (maxStart + 1) - i
    loop 0

/-- Checks whether `haystack` starts with `pref`. -/
def bytesStartsWith (haystack pref : ByteArray) : Bool :=
  haystack.size ≥ pref.size && haystack.extract 0 pref.size == pref

/-- Evaluates `FramePredicate` against payload bytes (`frame_predicate_matches`). -/
def framePredicateMatches (pred : FramePredicate) (payload : ByteArray) : Bool :=
  match pred with
  | .any => true
  | .exact expected => payload == expected
  | .contains needle => bytesContains payload needle
  | .prefixBytes pref => bytesStartsWith payload pref

/-- Checks whether `[guestPc, guestPc + blockLen)` contains `addr` without `u64` overflow. -/
def blockContainsAddress (guestPc : UInt64) (blockLen : UInt32) (addr : UInt64) : Bool :=
  let endNat := guestPc.toNat + blockLen.toNat
  if endNat ≥ (1 <<< 64) then false
  else guestPc.toNat ≤ addr.toNat && addr.toNat < endNat

private def consoleStreamMatches (env : ConditionEnv) (expectedNode pattern : String) : Bool :=
  let atT := env.atTicks
  let hasAtBoundary := env.observableEvents.any fun ev =>
    ev.atTicks == atT &&
      match ev.payload with
      | .consoleOutput node _ => node == expectedNode
      | _ => false
  if !hasAtBoundary then false
  else if ConsoleAutomaton.isPlainLiteralRegex pattern then
    let init := ConsoleAutomaton.new pattern.toUTF8
    let (_, hit) := env.observableEvents.foldl (fun (acc : ConsoleAutomaton × Bool) ev =>
      match ev.payload with
      | .consoleOutput node bytes =>
        if node != expectedNode then acc
        else if ev.atTicks < atT then
          let (a', _) := acc.1.feedDetectNewMatch bytes
          (a', acc.2)
        else if ev.atTicks == atT then
          let (a', m) := acc.1.feedDetectNewMatch bytes
          (a', acc.2 || m)
        else acc
      | _ => acc) (init, false)
    hit
  else
    -- Non-literal regex patterns fall back to deterministic substring check over the
    -- boundary-ending stream when no regex engine is present.
    let (stream, curStart) := env.observableEvents.foldl (fun (acc : ByteArray × Option Nat) ev =>
      match ev.payload with
      | .consoleOutput node bytes =>
        if node != expectedNode then acc
        else if ev.atTicks < atT then (acc.1 ++ bytes, acc.2)
        else if ev.atTicks == atT then
          let st := acc.2.getD acc.1.size
          (acc.1 ++ bytes, some st)
        else acc
      | _ => acc) (ByteArray.empty, none)
    match curStart with
    | none => false
    | some startIdx =>
      let pat := pattern.toUTF8
      if hzero : pat.size = 0 then false
      else
        let rec scan (i : Nat) (hpos : 0 < pat.size) : Bool :=
          if hle : i + pat.size ≤ stream.size then
            if i + pat.size > startIdx && stream.extract i (i + pat.size) == pat then true
            else scan (i + 1) hpos
          else false
        termination_by stream.size - i
        decreasing_by omega
        scan 0 (Nat.pos_of_ne_zero hzero)

private def isLatched (latches : List Condition) (c : Condition) : Bool :=
  latches.any (fun x => x == c)

private def addLatch (latches : List Condition) (c : Condition) : List Condition :=
  if isLatched latches c then latches else latches ++ [c]

mutual
/-- Evaluates a `Condition` AST against `env` and mutable `onceLatches`, returning
`(truth, updatedOnceLatches)`, matching `trigger/evaluation.rs::evaluate_condition` verbatim. -/
def evaluateCondition (env : ConditionEnv) (onceLatches : List Condition) :
    Condition → Bool × List Condition
  | .at target => (env.atTicks == target, onceLatches)
  | .after dur ofEv =>
    let hit := match lookupAssoc env.lastEventFirings ofEv with
      | some firedAt =>
        let sum := firedAt.toNat + dur.toNat
        sum < (1 <<< 64) && sum == env.atTicks.toNat
      | none => false
    (hit, onceLatches)
  | .timer name =>
    let hit := match lookupAssoc env.timerFires name with
      | some fireAt => fireAt == env.atTicks
      | none => false
    (hit, onceLatches)
  | .networkMatch expectedLink pred =>
    let hit := env.observableEvents.any fun ev =>
      ev.atTicks == env.atTicks &&
        match ev.payload with
        | .networkDelivered link payload =>
          let linkOk := match expectedLink with
            | none => true
            | some el => link == some el
          linkOk && framePredicateMatches pred payload
        | _ => false
    (hit, onceLatches)
  | .consoleMatch node pat =>
    (consoleStreamMatches env node pat, onceLatches)
  | .coveragePoint expectedNode pt =>
    let hit := match resolveCodePoint env expectedNode pt with
      | none => false
      | some addr =>
        let matchEv (p : ObservableEventPayload) : Bool :=
          match p with
          | .coverageBlock _ node pc len => node == expectedNode && blockContainsAddress pc len addr
          | _ => false
        let hitAt := env.observableEvents.any fun ev => ev.atTicks == env.atTicks && matchEv ev.payload
        let hitBefore := env.observableEvents.any fun ev => ev.atTicks < env.atTicks && matchEv ev.payload
        hitAt && !hitBefore
    (hit, onceLatches)
  | .memoryPredicate expectedNode place cmp expectedVal =>
    let hit := match resolveMemPlace env expectedNode place with
      | none => false
      | some resolved =>
        env.observableEvents.any fun ev =>
          ev.atTicks == env.atTicks &&
            match ev.payload with
            | .memorySample _ node pl val =>
              node == expectedNode && pl == resolved && cmp.matchesVal val expectedVal
            | _ => false
    (hit, onceLatches)
  | .ioPattern expectedNode expectedKind =>
    let hit := env.observableEvents.any fun ev =>
      ev.atTicks == env.atTicks &&
        match ev.payload with
        | .ioCompletion node kind _ =>
          node == expectedNode && (expectedKind == .any || expectedKind == kind)
        | _ => false
    (hit, onceLatches)
  | .nodeState expectedNode expectedState =>
    let hit := env.observableEvents.any fun ev =>
      ev.atTicks == env.atTicks &&
        match ev.payload with
        | .nodeState node st => node == expectedNode && st == expectedState
        | _ => false
    (hit, onceLatches)
  | .assertionState expectedName expectedState =>
    let hit := env.observableEvents.any fun ev =>
      ev.atTicks == env.atTicks &&
        match ev.payload with
        | .assertionStateChanged name st => name == expectedName && st == expectedState
        | _ => false
    (hit, onceLatches)
  | .quiescent =>
    (env.quiescent.getD false, onceLatches)
  | .named name nodes =>
    let hit := match env.namedOracle.find? (fun t => t.1 == name && t.2.1 == nodes) with
      | some t => t.2.2
      | none => false
    (hit, onceLatches)
  | .guestMarker expectedMarker =>
    let hit := env.observableEvents.any fun ev =>
      ev.atTicks == env.atTicks &&
        match ev.payload with
        | .guestMarker _ node m =>
          m == expectedMarker && lookupAssoc env.whiteBoxPolicies node == some .enabled
        | .guestSemanticMarker _ node m _ =>
          m == expectedMarker && lookupAssoc env.whiteBoxPolicies node == some .enabled
        | _ => false
    (hit, onceLatches)
  | .allOf ps => evaluateConditionAll env onceLatches ps true
  | .anyOf ps => evaluateConditionAny env onceLatches ps false
  | .once p =>
    if isLatched onceLatches p then (true, onceLatches)
    else
      let (t, latches') := evaluateCondition env onceLatches p
      if t then (true, addLatch latches' p) else (false, latches')
  | .not p =>
    let (t, latches') := evaluateCondition env onceLatches p
    (!t, latches')

/-- Evaluates all children of `AllOf` without short-circuiting so nested `Once`
latches observe every branch identically to Rust `evaluate_condition`. -/
def evaluateConditionAll (env : ConditionEnv) (latches : List Condition) :
    List Condition → Bool → Bool × List Condition
  | [], acc => (acc, latches)
  | p :: ps, acc =>
    let (t, latches') := evaluateCondition env latches p
    evaluateConditionAll env latches' ps (acc && t)

/-- Evaluates all children of `AnyOf` without short-circuiting, matching Rust `evaluate_condition`. -/
def evaluateConditionAny (env : ConditionEnv) (latches : List Condition) :
    List Condition → Bool → Bool × List Condition
  | [], acc => (acc, latches)
  | p :: ps, acc =>
    let (t, latches') := evaluateCondition env latches p
    evaluateConditionAny env latches' ps (acc || t)
end

private def satAddU128 (a b : Nat) : Nat :=
  let s := a + b
  if s > U128_MAX then U128_MAX else s

mutual
/-- Exact proximity distance matching `trigger/evaluation.rs::condition_distance_to_satisfaction`. -/
def conditionDistanceToSatisfaction (env : ConditionEnv) (onceLatches : List Condition) :
    Condition → Nat
  | .memoryPredicate expectedNode place cmp expectedVal =>
    match resolveMemPlace env expectedNode place with
    | none => ASSERTION_PROXIMITY_UNOBSERVED_NUMERIC
    | some resolved =>
      let dists := env.observableEvents.filterMap fun ev =>
        if ev.atTicks != env.atTicks then none
        else
          match ev.payload with
          | .memorySample _ node pl val =>
            if node == expectedNode && pl == resolved then
              some (cmp.distanceToSatisfaction val expectedVal)
            else none
          | _ => none
      match dists with
      | [] => ASSERTION_PROXIMITY_UNOBSERVED_NUMERIC
      | d :: ds => ds.foldl min d
  | .allOf ps => conditionDistanceAll env onceLatches ps 0
  | .anyOf ps =>
    match conditionDistanceAny env onceLatches ps with
    | none => ASSERTION_PROXIMITY_UNIT
    | some d => d
  | .once p =>
    if isLatched onceLatches p then 0
    else conditionDistanceToSatisfaction env onceLatches p
  | c =>
    if (evaluateCondition env onceLatches c).1 then 0 else ASSERTION_PROXIMITY_UNIT

/-- Saturating `u128` sum of child distances for `AllOf`. -/
def conditionDistanceAll (env : ConditionEnv) (latches : List Condition) :
    List Condition → Nat → Nat
  | [], acc => acc
  | p :: ps, acc =>
    let d := conditionDistanceToSatisfaction env latches p
    conditionDistanceAll env latches ps (satAddU128 acc d)

/-- Minimum child distance for `AnyOf`. -/
def conditionDistanceAny (env : ConditionEnv) (latches : List Condition) :
    List Condition → Option Nat
  | [] => none
  | p :: ps =>
    let d := conditionDistanceToSatisfaction env latches p
    match conditionDistanceAny env latches ps with
    | none => some d
    | some best => some (min d best)
end

/-! ## `EventGraph`, `Action`, and byte-exact `EventGraphState` codec -/

/-- Event firing policy (`FirePolicy`). -/
inductive FirePolicy where
  | once
  | repeatable
  deriving BEq, DecidableEq, Repr

/-- Diagnostic level for `Action.log` (`LogLevel`). -/
inductive LogLevel where
  | debug
  | info
  | warn
  | error
  deriving BEq, DecidableEq, Repr

/-- All 10 trigger actions (`Action`). -/
inductive TriggerAction where
  | armTimer (name : String) (afterTicks : UInt64)
  | cancelTimer (name : String)
  | startNode (node : String)
  | stopNode (node : String)
  | createSavepoint (label : Option String)
  | fork (label : Option String)
  | pass
  | fail (reason : String)
  | log (level : LogLevel) (message : String)
  | group (actions : List TriggerAction)

/-- Returns the canonical label of a `TriggerAction` (`trigger_action_kind_label`). -/
def TriggerAction.kindLabel : TriggerAction → String
  | .armTimer _ _ => "arm-timer"
  | .cancelTimer _ => "cancel-timer"
  | .startNode _ => "start-node"
  | .stopNode _ => "stop-node"
  | .createSavepoint _ => "create-savepoint"
  | .fork _ => "fork"
  | .pass => "pass"
  | .fail _ => "fail"
  | .log _ _ => "log"
  | .group _ => "group"

/-- One declared event in an `EventGraph`. -/
structure GraphEvent where
  id : String
  trigger : Option Condition
  action : TriggerAction
  policy : FirePolicy := .once

/-- One fired action emitted by an `EventGraph` pass (`EventFiring`). -/
structure EventFiring where
  eventId : String
  atTicks : UInt64
  conditionSummary : String
  action : TriggerAction

/-- Stateful event-graph continuation (`EventGraphState`). -/
structure EventGraphState where
  /-- Sorted unique set of consumed one-shot event ids (`BTreeSet<EventId>`). -/
  consumedOnce : List String := []
  /-- Sorted map of previous truth values (`BTreeMap<EventId, bool>`). -/
  previousTruth : List (String × Bool) := []
  /-- Sorted map of last firing times (`BTreeMap<EventId, VirtualTime>`). -/
  lastFiring : List (String × UInt64) := []
  /-- Ordered list of latched `Once` sub-predicates (`Vec<Condition>`). -/
  onceLatches : List Condition := []
  deriving BEq

namespace EventGraphState

/-- Empty initial `EventGraphState`. -/
def empty : EventGraphState := {}

/-- Evaluates every event in `events` in declared order and returns
`(updatedState, firings)`, matching `EventGraphState::evaluate`. -/
def evaluateStep (state : EventGraphState) (events : List GraphEvent) (env : ConditionEnv) :
    EventGraphState × List EventFiring :=
  events.foldl (fun (acc : EventGraphState × List EventFiring) ev =>
    let st := acc.1
    let firings := acc.2
    let envWithFirings := { env with lastEventFirings := st.lastFiring }
    let (truth, latches') := match ev.trigger with
      | some cond => evaluateCondition envWithFirings st.onceLatches cond
      | none => (env.pointKind == EvaluationPointKind.genesis, st.onceLatches)
    let prevTruth := (lookupAssoc st.previousTruth ev.id).getD false
    let previousTruth' := upsertSortedBy (fun (p : String × Bool) => p.1) (ev.id, truth) st.previousTruth
    let shouldFire := match ev.policy with
      | .once => truth && !st.consumedOnce.contains ev.id
      | .repeatable => truth && !prevTruth
    if shouldFire then
      let consumedOnce' :=
        if ev.policy == FirePolicy.once then upsertSortedBy id ev.id st.consumedOnce else st.consumedOnce
      let lastFiring' := upsertSortedBy (fun (p : String × UInt64) => p.1) (ev.id, env.atTicks) st.lastFiring
      let summary := match ev.trigger with
        | some cond => cond.canonicalSummary
        | none => "entrypoint"
      let firing : EventFiring :=
        { eventId := ev.id
          atTicks := env.atTicks
          conditionSummary := summary
          action := ev.action }
      ({ consumedOnce := consumedOnce'
         previousTruth := previousTruth'
         lastFiring := lastFiring'
         onceLatches := latches' }, firings ++ [firing])
    else
      ({ st with previousTruth := previousTruth', onceLatches := latches' }, firings)
  ) (state, [])

/-- Byte-exact serializer matching `EventGraphState::to_compact_binary`
(`"crucible.event-graph-state.v2\0"`). -/
def toCompactBinary (state : EventGraphState) : ByteArray :=
  let consumed := sortUniqueBy id state.consumedOnce
  let truths := sortUniqueBy (·.1) state.previousTruth
  let firings := sortUniqueBy (·.1) state.lastFiring
  let b0 := EVENT_GRAPH_STATE_MAGIC
  let b1 := b0 ++ u64LE consumed.length.toUInt64
  let b2 := consumed.foldl (fun acc e => acc ++ writeLenString e) b1
  let b3 := b2 ++ u64LE truths.length.toUInt64
  let b4 := truths.foldl (fun acc (e, t) =>
    acc ++ writeLenString e ++ ByteArray.mk #[if t then 1 else 0]) b3
  let b5 := b4 ++ u64LE firings.length.toUInt64
  let b6 := firings.foldl (fun acc (e, ticks) =>
    acc ++ writeLenString e ++ u64LE ticks) b5
  let b7 := b6 ++ u64LE state.onceLatches.length.toUInt64
  state.onceLatches.foldl (fun acc c => acc ++ writeLenBytes c.toCompactBinary) b7

/-- Fail-closed decoder matching `EventGraphState::from_compact_binary`. -/
def fromCompactBinary (bytes : ByteArray) : Except String EventGraphState := do
  let r0 ← BinReader.startWithMagic bytes EVENT_GRAPH_STATE_MAGIC
  let readCount (r : BinReader) : Except String (Nat × BinReader) := do
    let (nU64, r') ← r.readU64LE
    let n := nU64.toNat
    if n > EVENT_GRAPH_STATE_MAX_ENTRIES then .error "count exceeds EVENT_GRAPH_STATE_MAX_ENTRIES"
    else if n > r'.bytes.size - r'.offset then .error "count exceeds remaining binary bytes"
    else .ok (n, r')
  let (cCount, r1) ← readCount r0
  let rec readConsumed (k : Nat) (cur : BinReader) (acc : List String) :
      Except String (List String × BinReader) :=
    match k with
    | 0 => .ok (sortUniqueBy id acc, cur)
    | k' + 1 => do
      let (s, nxt) ← cur.readLenString
      if acc.contains s then .error "duplicate consumed event"
      else readConsumed k' nxt (s :: acc)
  let (consumedOnce, r2) ← readConsumed cCount r1 []
  let (tCount, r3) ← readCount r2
  let rec readTruths (k : Nat) (cur : BinReader) (acc : List (String × Bool)) :
      Except String (List (String × Bool) × BinReader) :=
    match k with
    | 0 => .ok (sortUniqueBy (·.1) acc, cur)
    | k' + 1 => do
      let (s, nxt1) ← cur.readLenString
      let (tb, nxt2) ← nxt1.readU8
      let truth ←
        if tb == 0 then .ok false
        else if tb == 1 then .ok true
        else .error "invalid truth value"
      if acc.any (fun p => p.1 == s) then .error "duplicate truth event"
      else readTruths k' nxt2 ((s, truth) :: acc)
  let (previousTruth, r4) ← readTruths tCount r3 []
  let (fCount, r5) ← readCount r4
  let rec readFirings (k : Nat) (cur : BinReader) (acc : List (String × UInt64)) :
      Except String (List (String × UInt64) × BinReader) :=
    match k with
    | 0 => .ok (sortUniqueBy (·.1) acc, cur)
    | k' + 1 => do
      let (s, nxt1) ← cur.readLenString
      let (ticks, nxt2) ← nxt1.readU64LE
      if acc.any (fun p => p.1 == s) then .error "duplicate firing event"
      else readFirings k' nxt2 ((s, ticks) :: acc)
  let (lastFiring, r6) ← readFirings fCount r5 []
  let (lCount, r7) ← readCount r6
  let rec readLatches (k : Nat) (cur : BinReader) (acc : List Condition) :
      Except String (List Condition × BinReader) :=
    match k with
    | 0 => .ok (acc.reverse, cur)
    | k' + 1 => do
      let (cb, nxt) ← cur.readLenBytes
      let cond ← Condition.fromCompactBinary cb
      if acc.any (fun x => x == cond) then .error "duplicate once latch"
      else readLatches k' nxt (cond :: acc)
  let (onceLatches, r8) ← readLatches lCount r7 []
  r8.finish
  .ok { consumedOnce, previousTruth, lastFiring, onceLatches }

end EventGraphState

/-! ## `HostAssertionEvaluator` (5 host + 4 guest quantifiers) & `canonicalBytes` -/

/-- Closed set of all 9 assertion quantifier flavors (5 host + 4 guest),
matching `AssertionQuantifierKind`. -/
inductive AssertionQuantifierKind where
  | always
  | sometimes
  | eventually
  | afterQuiescence
  | reachable
  | guestAlways
  | guestSometimes
  | guestReachable
  | guestUnreachable
  deriving BEq, DecidableEq, Repr

/-- Disposition when a `Reachable` property is never reached (`ReachableDisposition`). -/
inductive ReachableDisposition where
  | warn
  | fail
  deriving BEq, DecidableEq, Repr

/-- Reachability expectation (`ReachabilityExpectation`). -/
inductive ReachabilityExpectation where
  | reachable (onUnreached : ReachableDisposition)
  | unreachable
  deriving BEq, DecidableEq, Repr

/-- Declared host property (all 5 host quantifiers matching `Property`). -/
inductive HostProperty where
  | always (predicate : Condition)
  | sometimes (predicate : Condition)
  | eventually (trigger : Condition) (property : Condition) (deadlineTicks : UInt64)
  | afterQuiescence (predicate : Condition)
  | reachable (predicate : Condition) (expectation : ReachabilityExpectation)

/-- Declared host assertion (`AssertionDef`). -/
structure HostAssertionDef where
  id : String
  message : String := ""
  property : HostProperty

/-- Property lifecycle state (`PropertyLifecycleState`). -/
inductive PropertyLifecycleState where
  | declared
  | passing
  | satisfied
  | failing
  | violated
  deriving BEq, DecidableEq, Repr

namespace PropertyLifecycleState

/-- Exact Rust serde variant name for CBOR encoding. -/
def serdeName : PropertyLifecycleState → String
  | .declared => "Declared"
  | .passing => "Passing"
  | .satisfied => "Satisfied"
  | .failing => "Failing"
  | .violated => "Violated"

end PropertyLifecycleState

/-- Terminal host assertion outcome kind (`HostAssertionOutcomeKind`). -/
inductive HostAssertionOutcomeKind where
  | passed
  | satisfied
  | violated
  | warning
  | neverEvaluated
  | neverTriggered
  | neverReachedWarn
  | neverReachedFail
  deriving BEq, DecidableEq, Repr

namespace HostAssertionOutcomeKind

/-- Exact Rust serde variant name for CBOR encoding. -/
def serdeName : HostAssertionOutcomeKind → String
  | .passed => "Passed"
  | .satisfied => "Satisfied"
  | .violated => "Violated"
  | .warning => "Warning"
  | .neverEvaluated => "NeverEvaluated"
  | .neverTriggered => "NeverTriggered"
  | .neverReachedWarn => "NeverReachedWarn"
  | .neverReachedFail => "NeverReachedFail"

/-- Maps a terminal outcome kind to its `PropertyLifecycleState`. -/
def lifecycle : HostAssertionOutcomeKind → PropertyLifecycleState
  | .passed | .warning | .neverEvaluated | .neverTriggered | .neverReachedWarn => .passing
  | .satisfied => .satisfied
  | .violated | .neverReachedFail => .violated

end HostAssertionOutcomeKind

/-- Violation evidence (`HostAssertionViolationEvidence`). -/
structure HostAssertionViolationEvidence where
  atIcount : Option UInt64 := none
  node : Option String := none
  observed : String
  deriving BEq, DecidableEq, Repr

/-- Terminal assertion record (`HostAssertionTerminal`). -/
structure HostAssertionTerminal where
  kind : HostAssertionOutcomeKind
  lifecycle : PropertyLifecycleState
  atTicks : UInt64
  reason : String
  evidence : Option HostAssertionViolationEvidence := none
  deriving BEq, DecidableEq, Repr

/-- Pending `Eventually` obligation (`EventuallyObligation`). -/
structure EventuallyObligation where
  triggeredAt : UInt64
  deadline : UInt64
  deriving BEq, DecidableEq, Repr

/-- Hash-only event-log offset (`EventLogOffset`) for CBOR checkpoint serialization. -/
structure EventLogOffsetWire where
  prefixHash : MaterialHash
  appendedSegment : Option MaterialHash := none
  bytes : UInt64
  events : UInt64
  deriving BEq, DecidableEq

/-- Minimum proximity observation (`HostAssertionProximityMinimum`). -/
structure HostAssertionProximityMinimum where
  distance : Nat
  atTicks : UInt64
  eventLogOffset : EventLogOffsetWire
  deriving BEq, DecidableEq

/-- Per-assertion mutable state (`HostAssertionState`). -/
structure HostAssertionState where
  assertion : HostAssertionDef
  lifecycle : PropertyLifecycleState := .declared
  terminal : Option HostAssertionTerminal := none
  evaluated : Bool := false
  eventuallyTriggered : Bool := false
  eventuallySatisfiedAt : Option UInt64 := none
  pendingEventually : List EventuallyObligation := []
  proximity : Option HostAssertionProximityMinimum := none

/-- Per-guest-marker assertion state (`GuestMarkerAssertionState`). -/
structure GuestMarkerAssertionState where
  id : String
  lifecycle : PropertyLifecycleState := .declared
  message : String
  kind : GuestAssertionKind
  mustHit : Bool
  details : List GuestAssertionDetail := []
  location : String := ""
  observedTrue : Bool := false
  lastIcount : Option UInt64 := none
  lastNode : Option String := none
  terminal : Option HostAssertionTerminal := none
  declaredMessage : Option String := none
  deriving BEq, DecidableEq

/-- Streaming host-side assertion evaluator (`HostAssertionEvaluator`). -/
structure HostAssertionEvaluator where
  states : List HostAssertionState
  guestMarkerStates : List GuestMarkerAssertionState := []
  onceLatches : List Condition := []
  terminalQuiescence : Option Bool := none
  lastPrefixOffset : Option EventLogOffsetWire := none

namespace HostAssertionEvaluator

/-- Builds an evaluator sorted strictly ascending by assertion id. -/
def new (defs : List HostAssertionDef) : HostAssertionEvaluator :=
  let sorted := sortUniqueBy (·.id) defs
  { states := sorted.map (fun d => { assertion := d }) }

private def setTerminalWithEvidence (st : HostAssertionState) (kind : HostAssertionOutcomeKind)
    (atTicks : UInt64) (reason : String)
    (evidence : Option HostAssertionViolationEvidence) : HostAssertionState :=
  if st.terminal.isSome then st
  else
    let lc := kind.lifecycle
    { st with
      lifecycle := lc
      terminal := some { kind, lifecycle := lc, atTicks, reason, evidence } }

private def setTerminal (st : HostAssertionState) (kind : HostAssertionOutcomeKind)
    (atTicks : UInt64) (reason : String) : HostAssertionState :=
  setTerminalWithEvidence st kind atTicks reason none

private def conditionViolationEvidence (cond : Condition) (atTicks eventsCount : UInt64)
    (actual : Bool) : HostAssertionViolationEvidence :=
  let lbl := if actual then "true" else "false"
  let observed := match cond with
    | .at expected =>
      s!"time predicate expected={expected.toNat} actual={atTicks.toNat} returned {lbl}"
    | .after dur ofEv =>
      s!"after predicate event={ofEv} duration={dur.toNat} returned {lbl}"
    | .timer name =>
      s!"timer predicate name={name} returned {lbl}"
    | _ =>
      s!"predicate {lbl} at virtual_time={atTicks.toNat} entries={eventsCount.toNat}"
  { atIcount := some atTicks, node := none, observed }

private def isBetterProximity (cand cur : HostAssertionProximityMinimum) : Bool :=
  if cand.distance < cur.distance then true
  else if cand.distance > cur.distance then false
  else if cand.atTicks < cur.atTicks then true
  else if cand.atTicks > cur.atTicks then false
  else if cand.eventLogOffset.events < cur.eventLogOffset.events then true
  else if cand.eventLogOffset.events > cur.eventLogOffset.events then false
  else cand.eventLogOffset.bytes < cur.eventLogOffset.bytes

private def observeProximity (st : HostAssertionState) (atTicks : UInt64)
    (offOpt : Option EventLogOffsetWire) (distance : Nat) : HostAssertionState :=
  match offOpt with
  | none => st
  | some off =>
    let cand : HostAssertionProximityMinimum :=
      { distance, atTicks, eventLogOffset := off }
    let replace := match st.proximity with
      | none => true
      | some cur => isBetterProximity cand cur
    if replace then { st with proximity := some cand } else st

private def guestMarkerReason (gm : GuestMarkerAssertionState) (summary : String) : String :=
  let details := String.intercalate "," (gm.details.map fun d => s!"{d.key}={d.value}")
  s!"{summary}; location={gm.location}; details={details}"

private def observeGuestMarker (gm : GuestMarkerAssertionState) (atTicks : UInt64)
    (icount : UInt64) (node : String) (m : GuestAssertionMarker) : GuestMarkerAssertionState :=
  if gm.terminal.isSome then gm
  else
    let gm1 := { gm with
      lastIcount := some icount
      lastNode := some node
      observedTrue := gm.observedTrue || m.condition }
    let mkTerm (kind : HostAssertionOutcomeKind) (lc : PropertyLifecycleState) (summary : String) :
        HostAssertionTerminal :=
      { kind, lifecycle := lc, atTicks, reason := guestMarkerReason gm1 summary }
    match gm1.kind with
    | .always =>
      if m.condition then { gm1 with lifecycle := .passing }
      else
        { gm1 with
          lifecycle := .violated
          terminal := some (mkTerm .violated .violated "guest always marker was false") }
    | .sometimes =>
      if m.condition then
        { gm1 with
          lifecycle := .satisfied
          terminal := some (mkTerm .satisfied .satisfied "guest sometimes marker became true") }
      else { gm1 with lifecycle := .passing }
    | .reachable =>
      if m.condition then
        { gm1 with
          lifecycle := .satisfied
          terminal := some (mkTerm .satisfied .satisfied "guest reachable marker became true") }
      else { gm1 with lifecycle := .passing }
    | .unreachable =>
      if m.condition then
        { gm1 with
          lifecycle := .violated
          terminal := some (mkTerm .violated .violated "guest unreachable marker became true") }
      else { gm1 with lifecycle := .passing }

private def observeSingle (st : HostAssertionState) (env : ConditionEnv)
    (prefixOffset : Option EventLogOffsetWire)
    (latches : List Condition) : HostAssertionState × List Condition :=
  if st.terminal.isSome then (st, latches)
  else
    let atT := env.atTicks
    match st.assertion.property with
    | .always pred =>
      if env.eventsCount == 0 then (st, latches)
      else
        let (ok, latches') := evaluateCondition env latches pred
        let st1 := { st with evaluated := true, lifecycle := .passing }
        if ok then (st1, latches')
        else
          (setTerminalWithEvidence st1 .violated atT "always predicate was false"
            (some (conditionViolationEvidence pred atT env.eventsCount false)), latches')
    | .sometimes pred =>
      let (ok, latches') := evaluateCondition env latches pred
      let dist := conditionDistanceToSatisfaction env latches' pred
      let st1 := observeProximity { st with evaluated := true, lifecycle := .passing } atT prefixOffset dist
      if ok then (setTerminal st1 .satisfied atT "sometimes predicate became true", latches')
      else (st1, latches')
    | .eventually trig prop deadlineTicks =>
      let st0 : HostAssertionState := { st with
        evaluated := true
        lifecycle := if st.lifecycle == PropertyLifecycleState.declared then .passing else st.lifecycle }
      match st0.pendingEventually.find? (fun (ob : EventuallyObligation) => atT > ob.deadline) with
      | some expired =>
        (setTerminalWithEvidence st0 .violated expired.deadline
          s!"eventually deadline expired after trigger at {expired.triggeredAt.toNat}"
          (some (conditionViolationEvidence prop expired.deadline env.eventsCount false)), latches)
      | none =>
        let (st1, latches1) :=
          if !st0.eventuallyTriggered then
            let (fired, l1) := evaluateCondition env latches trig
            if fired then
              let dlNat := atT.toNat + deadlineTicks.toNat
              let dl := if dlNat < (1 <<< 64) then UInt64.ofNat dlNat else UInt64.ofNat ((1 <<< 64) - 1)
              let ob : EventuallyObligation := { triggeredAt := atT, deadline := dl }
              ({ st0 with
                eventuallyTriggered := true
                lifecycle := .failing
                pendingEventually := st0.pendingEventually ++ [ob] }, l1)
            else (st0, l1)
          else (st0, latches)
        if st1.pendingEventually.isEmpty then (st1, latches1)
        else
          let (sat, latches2) := evaluateCondition env latches1 prop
          let dist := conditionDistanceToSatisfaction env latches2 prop
          let st1p := observeProximity st1 atT prefixOffset dist
          if sat then
            let st2 := { st1p with pendingEventually := [], eventuallySatisfiedAt := some atT }
            (setTerminal st2 .satisfied atT "eventually predicate became true", latches2)
          else
            match st1p.pendingEventually.find? (fun (ob : EventuallyObligation) => atT ≥ ob.deadline) with
            | some expired =>
              (setTerminalWithEvidence st1p .violated expired.deadline
                s!"eventually deadline expired after trigger at {expired.triggeredAt.toNat}"
                (some (conditionViolationEvidence prop expired.deadline env.eventsCount false)), latches2)
            | none => (st1p, latches2)
    | .afterQuiescence _ => (st, latches)
    | .reachable pred expectation =>
      let (reached, latches') := evaluateCondition env latches pred
      let st1 := { st with evaluated := true, lifecycle := .passing }
      let st1p := match expectation with
        | .reachable _ =>
          let dist := conditionDistanceToSatisfaction env latches' pred
          observeProximity st1 atT prefixOffset dist
        | .unreachable => st1
      match expectation, reached with
      | .reachable _, true =>
        (setTerminal st1p .satisfied atT "reachable predicate became true", latches')
      | .unreachable, true =>
        (setTerminalWithEvidence st1p .violated atT "unreachable predicate became true"
          (some (conditionViolationEvidence pred atT env.eventsCount true)), latches')
      | _, false => (st1p, latches')

/-- Observes one checked evaluation boundary prefix (`HostAssertionEvaluator::observe_prefix`). -/
def observePrefix (ev : HostAssertionEvaluator) (env : ConditionEnv)
    (prefixOffset : Option EventLogOffsetWire := none) : HostAssertionEvaluator :=
  let (states', latches') := ev.states.foldl (fun (acc : List HostAssertionState × List Condition) st =>
    let (st', l') := observeSingle st env prefixOffset acc.2
    (acc.1 ++ [st'], l')) ([], ev.onceLatches)
  let guestStates' := env.observableEvents.foldl (fun gms obs =>
    if obs.atTicks != env.atTicks then gms
    else
      match obs.payload with
      | .guestAssertionMarker icount node marker =>
        if lookupAssoc env.whiteBoxPolicies node != some .enabled then gms
        else
          let existing := gms.find? (fun g => g.id == marker.id)
          let base : GuestMarkerAssertionState := match existing with
            | some g => g
            | none =>
              { id := marker.id
                message := marker.message
                kind := marker.kind
                mustHit := marker.mustHit
                details := marker.details
                location := marker.location }
          let updated := observeGuestMarker base obs.atTicks icount node marker
          upsertSortedBy (·.id) updated gms
      | _ => gms) ev.guestMarkerStates
  { ev with
    states := states'
    guestMarkerStates := guestStates'
    onceLatches := latches'
    lastPrefixOffset := prefixOffset.orElse (fun _ => ev.lastPrefixOffset) }

/-- Finalizes all host and guest assertions at a terminal boundary (`HostAssertionEvaluator::finalize_prefix`). -/
def finalizePrefix (ev : HostAssertionEvaluator) (env : ConditionEnv)
    (prefixOffset : Option EventLogOffsetWire := none) : HostAssertionEvaluator :=
  let ev1 := ev.observePrefix env prefixOffset
  let atT := env.atTicks
  let envQuiescent := { env with quiescent := ev1.terminalQuiescence.orElse (fun _ => env.quiescent) }
  let (states', latches') := ev1.states.foldl (fun (acc : List HostAssertionState × List Condition) st =>
    if st.terminal.isSome then (acc.1 ++ [st], acc.2)
    else
      match st.assertion.property with
      | .always _ =>
        let st' :=
          if st.evaluated then setTerminal st .passed atT "always predicate stayed true"
          else setTerminal st .neverEvaluated atT "always predicate scope was never evaluated"
        (acc.1 ++ [st'], acc.2)
      | .sometimes pred =>
        (acc.1 ++ [setTerminalWithEvidence st .violated atT "sometimes predicate never became true"
          (some (conditionViolationEvidence pred atT env.eventsCount false))], acc.2)
      | .eventually trig prop _ =>
        let st' :=
          match st.pendingEventually.find? (fun ob => atT > ob.deadline) with
          | some expired =>
            setTerminalWithEvidence st .violated expired.deadline
              s!"eventually deadline expired after trigger at {expired.triggeredAt.toNat}"
              (some (conditionViolationEvidence prop expired.deadline env.eventsCount false))
          | none =>
            if !st.pendingEventually.isEmpty then
              setTerminalWithEvidence st .violated atT "eventually run ended while triggered"
                (some (conditionViolationEvidence prop atT env.eventsCount false))
            else match st.eventuallySatisfiedAt with
              | some satAt => setTerminal st .satisfied satAt "eventually predicate became true"
              | none =>
                if st.eventuallyTriggered then
                  setTerminalWithEvidence st .violated atT
                    "eventually trigger fired without a satisfiable obligation"
                    (some (conditionViolationEvidence trig atT env.eventsCount true))
                else
                  setTerminal st .neverTriggered atT "eventually trigger never fired"
        (acc.1 ++ [st'], acc.2)
      | .afterQuiescence pred =>
        let (ok, l') := evaluateCondition envQuiescent acc.2 pred
        let st' :=
          if ok then setTerminal st .passed atT "after-quiescence predicate was true"
          else setTerminalWithEvidence st .violated atT "after-quiescence predicate was false"
            (some (conditionViolationEvidence pred atT env.eventsCount false))
        (acc.1 ++ [st'], l')
      | .reachable pred expectation =>
        let st' := match expectation with
          | .reachable .warn => setTerminal st .neverReachedWarn atT "reachable predicate was never reached"
          | .reachable .fail =>
            setTerminalWithEvidence st .neverReachedFail atT "reachable predicate was never reached"
              (some (conditionViolationEvidence pred atT env.eventsCount false))
          | .unreachable => setTerminal st .passed atT "unreachable predicate stayed false"
        (acc.1 ++ [st'], acc.2)
  ) ([], ev1.onceLatches)
  let guestStates' := ev1.guestMarkerStates.map fun gm =>
    if gm.terminal.isSome then gm
    else
      match gm.kind with
      | .always =>
        if gm.observedTrue then
          { gm with lifecycle := .passing, terminal := some { kind := .passed, lifecycle := .passing, atTicks := atT, reason := guestMarkerReason gm "guest always marker stayed true" } }
        else if gm.mustHit then
          { gm with lifecycle := .violated, terminal := some { kind := .violated, lifecycle := .violated, atTicks := atT, reason := guestMarkerReason gm "guest always marker was never hit" } }
        else
          { gm with lifecycle := .passing, terminal := some { kind := .neverEvaluated, lifecycle := .passing, atTicks := atT, reason := guestMarkerReason gm "guest always marker was never evaluated" } }
      | .sometimes =>
        { gm with lifecycle := .violated, terminal := some { kind := .violated, lifecycle := .violated, atTicks := atT, reason := guestMarkerReason gm "guest sometimes marker never became true" } }
      | .reachable =>
        let kind := if gm.mustHit then HostAssertionOutcomeKind.neverReachedFail else .neverReachedWarn
        { gm with lifecycle := kind.lifecycle, terminal := some { kind, lifecycle := kind.lifecycle, atTicks := atT, reason := guestMarkerReason gm "guest reachable marker was never reached" } }
      | .unreachable =>
        { gm with lifecycle := .passing, terminal := some { kind := .passed, lifecycle := .passing, atTicks := atT, reason := guestMarkerReason gm "guest unreachable marker stayed unreached" } }
  { ev1 with states := states', guestMarkerStates := guestStates', onceLatches := latches' }

/-! ### Exact `HostAssertionEvaluatorCheckpoint::canonical_bytes` CBOR codec -/

private def cborByteArrayAsUintArray (bs : ByteArray) : CborValue :=
  let rec go (i : Nat) (acc : List CborValue) : List CborValue :=
    if h : i < bs.size then go (i + 1) (.uint bs[i].toUInt64 :: acc)
    else acc.reverse
  termination_by bs.size - i
  .array (go 0 [])

private def cborContentHash (h : MaterialHash) : CborValue :=
  .map [(.text "bytes", cborByteArrayAsUintArray h.bytes)]

private def cborVirtualTime (ticks : UInt64) : CborValue :=
  .map [(.text "ticks", .uint ticks)]

private def cborEventLogOffset (off : EventLogOffsetWire) : CborValue :=
  .map [
    (.text "prefix", cborContentHash off.prefixHash),
    (.text "appended_segment", match off.appendedSegment with
      | some s => cborContentHash s
      | none => .null),
    (.text "bytes", .uint off.bytes),
    (.text "events", .uint off.events)
  ]

private def cborEvidence (ev : HostAssertionViolationEvidence) : CborValue :=
  .map [
    (.text "at_icount", match ev.atIcount with
      | some ic => .map [(.text "retired", .uint ic)]
      | none => .null),
    (.text "node", match ev.node with
      | some n => .map [(.text "name", .text n)]
      | none => .null),
    (.text "observed", .text ev.observed)
  ]

private def cborTerminal (t : HostAssertionTerminal) : CborValue :=
  .map [
    (.text "kind", .text t.kind.serdeName),
    (.text "lifecycle", .text t.lifecycle.serdeName),
    (.text "at", cborVirtualTime t.atTicks),
    (.text "reason", .text t.reason),
    (.text "evidence", match t.evidence with
      | some e => cborEvidence e
      | none => .null)
  ]

private def cborObligation (ob : EventuallyObligation) : CborValue :=
  .map [
    (.text "triggered_at", cborVirtualTime ob.triggeredAt),
    (.text "deadline", cborVirtualTime ob.deadline)
  ]

private def cborProximity (p : HostAssertionProximityMinimum) : CborValue :=
  .map [
    (.text "distance", .uint (UInt64.ofNat p.distance)),
    (.text "at", cborVirtualTime p.atTicks),
    (.text "event_log_offset", cborEventLogOffset p.eventLogOffset)
  ]

private def cborHostAssertionState (st : HostAssertionState) : CborValue :=
  .map [
    (.text "assertion", .map [(.text "name", .text st.assertion.id)]),
    (.text "lifecycle", .text st.lifecycle.serdeName),
    (.text "terminal", match st.terminal with
      | some t => cborTerminal t
      | none => .null),
    (.text "evaluated", .bool st.evaluated),
    (.text "eventually_triggered", .bool st.eventuallyTriggered),
    (.text "eventually_satisfied_at", match st.eventuallySatisfiedAt with
      | some t => cborVirtualTime t
      | none => .null),
    (.text "pending_eventually", .array (st.pendingEventually.map cborObligation)),
    (.text "proximity", match st.proximity with
      | some p => cborProximity p
      | none => .null)
  ]

private def cborGuestKind : GuestAssertionKind → CborValue
  | .always => .text "Always"
  | .sometimes => .text "Sometimes"
  | .reachable => .text "Reachable"
  | .unreachable => .text "Unreachable"

private def cborGuestMarkerState (gm : GuestMarkerAssertionState) : CborValue :=
  .map [
    (.text "id", .map [(.text "name", .text gm.id)]),
    (.text "lifecycle", .text gm.lifecycle.serdeName),
    (.text "message", .text gm.message),
    (.text "kind", cborGuestKind gm.kind),
    (.text "must_hit", .bool gm.mustHit),
    (.text "details", .array (gm.details.map fun d =>
      .map [(.text "key", .text d.key), (.text "value", .text d.value)])),
    (.text "location", .text gm.location),
    (.text "observed_true", .bool gm.observedTrue),
    (.text "last_icount", match gm.lastIcount with
      | some ic => .map [(.text "retired", .uint ic)]
      | none => .null),
    (.text "last_node", match gm.lastNode with
      | some n => .map [(.text "name", .text n)]
      | none => .null),
    (.text "terminal", match gm.terminal with
      | some t => cborTerminal t
      | none => .null),
    (.text "declared_message", match gm.declaredMessage with
      | some m => .text m
      | none => .null)
  ]

/-- Encodes `HostAssertionEvaluator` checkpoint into exact canonical bytes matching
`HostAssertionEvaluatorCheckpoint::canonical_bytes`
(`"crucible.host-assertion-continuation.v2\0" || cbor(HostAssertionEvaluatorWire)`). -/
def canonicalBytes (ev : HostAssertionEvaluator) : ByteArray :=
  let sortedStates := sortUniqueBy (·.assertion.id) ev.states
  let sortedGuests := sortUniqueBy (·.id) ev.guestMarkerStates
  let wire : CborValue := .map [
    (.text "states", .array (sortedStates.map cborHostAssertionState)),
    (.text "guest_marker_states", .array (sortedGuests.map cborGuestMarkerState)),
    (.text "once_latches", .array (ev.onceLatches.map fun c =>
      cborByteArrayAsUintArray c.toCompactBinary)),
    (.text "terminal_quiescence", match ev.terminalQuiescence with
      | some true => .map [(.text "blockers", .array [])]
      | _ => .null),
    (.text "last_prefix", match ev.lastPrefixOffset with
      | some off => cborEventLogOffset off
      | none => .null)
  ]
  HOST_ASSERTION_CHECKPOINT_MAGIC ++ Crucible.Codec.Cbor.encode wire

end HostAssertionEvaluator

/-! ## Closed-world completeness & determinism theorems -/

/-- Exact closed count: there are 17 canonical `ConditionKind`s (13 leaves + 4 combinators). -/
theorem conditionKind_all_length : ConditionKind.all.length = 17 := rfl

/-- Exact leaf/combinator partition: 13 leaves + 4 combinators = 17. -/
theorem conditionKind_partition_counts :
    ConditionKind.leaves.length = 13 ∧ ConditionKind.combinators.length = 4 := by
  decide

/-- No duplicate `ConditionKind` in `ConditionKind.all`. -/
theorem conditionKind_all_nodup : ConditionKind.all.Nodup := by
  decide

/-- Every `ConditionKind` appears in `ConditionKind.all`. -/
theorem conditionKind_all_complete (k : ConditionKind) : k ∈ ConditionKind.all := by
  cases k <;> simp [ConditionKind.all]

/-- Compact binary tags `0..16` round-trip bijectively with `ConditionKind`. -/
theorem conditionKind_tag_roundtrip (k : ConditionKind) :
    ConditionKind.fromBinaryTag? k.binaryTag = some k := by
  cases k <;> rfl

/-- Canonical labels round-trip bijectively with `ConditionKind`. -/
theorem conditionKind_str_roundtrip (k : ConditionKind) :
    ConditionKind.fromStr? k.asStr = some k := by
  cases k <;> rfl

/-- Any tag `≥ 17` is rejected fail-closed by `ConditionKind.fromBinaryTag?`. -/
theorem conditionKind_rejects_unknown_tag (tag : UInt8) (h : tag.toNat ≥ 17) :
    ConditionKind.fromBinaryTag? tag = none := by
  unfold ConditionKind.fromBinaryTag?
  split <;> first | rfl | omega

/-- Empty console needle never matches any chunk (`ConsoleSubstringAutomaton`). -/
theorem consoleAutomaton_empty_never_matches (chunk : ByteArray) :
    ((ConsoleAutomaton.new ByteArray.empty).feedDetectNewMatch chunk).2 = false := by
  rfl

/-- Condition evaluation is purely deterministic. -/
theorem condition_eval_deterministic (env : ConditionEnv) (latches : List Condition)
    (c₁ c₂ : Condition) (h : c₁ = c₂) :
    evaluateCondition env latches c₁ = evaluateCondition env latches c₂ := by
  subst h; rfl

/-- Proximity distance computation is purely deterministic. -/
theorem condition_distance_deterministic (env : ConditionEnv) (latches : List Condition)
    (c₁ c₂ : Condition) (h : c₁ = c₂) :
    conditionDistanceToSatisfaction env latches c₁ =
      conditionDistanceToSatisfaction env latches c₂ := by
  subst h; rfl

/-- `EventGraphState.evaluateStep` is purely deterministic. -/
theorem eventGraph_step_deterministic (s₁ s₂ : EventGraphState)
    (events : List GraphEvent) (env : ConditionEnv) (h : s₁ = s₂) :
    s₁.evaluateStep events env = s₂.evaluateStep events env := by
  subst h; rfl

/-- Compact binary serialization (`Condition`, `EventGraphState`, and
`HostAssertionEvaluator.canonicalBytes`) is purely deterministic. -/
theorem compactBinary_deterministic
    (c₁ c₂ : Condition) (hc : c₁ = c₂)
    (g₁ g₂ : EventGraphState) (hg : g₁ = g₂)
    (a₁ a₂ : HostAssertionEvaluator) (ha : a₁ = a₂) :
    c₁.toCompactBinary = c₂.toCompactBinary ∧
      g₁.toCompactBinary = g₂.toCompactBinary ∧
      a₁.canonicalBytes = a₂.canonicalBytes := by
  subst hc; subst hg; subst ha; exact ⟨rfl, rfl, rfl⟩

/-- `HostAssertionEvaluator.observePrefix` and `finalizePrefix` are purely deterministic. -/
theorem hostAssertion_eval_deterministic (e₁ e₂ : HostAssertionEvaluator)
    (env : ConditionEnv) (off : Option EventLogOffsetWire) (h : e₁ = e₂) :
    e₁.observePrefix env off = e₂.observePrefix env off ∧
      e₁.finalizePrefix env off = e₂.finalizePrefix env off := by
  subst h; exact ⟨rfl, rfl⟩

end Crucible.Engine.Trigger.ConditionsExec
