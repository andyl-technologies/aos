import Terrane.Base

/-!
# BLAKE3

Every identifier in Terrane is a BLAKE3 digest, and the chunker's gear table
is BLAKE3 extended output. This module is the function itself, in its unkeyed
hash mode, written so that it runs: the reference executable hashes with
exactly these definitions.

## What an implementer must do

Use any conforming BLAKE3 implementation in its default (unkeyed) mode.
`hash input n` is the first `n` bytes of the extended output; `hash256` is
the ordinary 32-byte digest. The definitions below are the algorithm, for
anyone who has to write one:

* Words are 32 bits, little-endian in the input and in the output. All
  additions are modulo 2^32.
* `compress` mixes an 8-word chaining value and a 16-word block with a 64-bit
  counter, a block length, and flag bits, in 7 rounds of the quarter-round
  `g`, permuting the block's words between rounds.
* The input is cut into 1024-byte chunks; only the last may be shorter, and
  the empty input is one empty chunk. A chunk is cut into 64-byte blocks, the
  last zero-padded, and compressed block by block starting from `iv`. The
  counter is the chunk's index. The first block carries `chunkStart`, the
  last `chunkEnd`.
* Chunks are the leaves of a binary tree. A parent compresses its two
  children's chaining values as one block, from `iv`, with counter 0 and the
  `parent` flag. The left subtree of a node over `n` chunks holds the largest
  power of two that is less than `n`. `mergeUp` builds this shape one chunk
  at a time with a stack that never holds more than one subtree of each
  size.
* The root is the last compression: the only chunk's final block, or the top
  parent. It is not reduced to a chaining value. Output block `c` is that
  compression repeated with the `root` flag and counter `c`, all 16 words;
  the output is the blocks in order, cut to the requested length.

Internally the input is a byte array and the state an array of words, so the
compiled function hashes megabytes in well under a second. The interface is
`Bytes`.

## Theorems

* `hash_length`: the output has exactly the requested length.
* `hash256_length`: a digest is 32 bytes.
* `hash_take`: a shorter output is a prefix of a longer one.
* `hash256_eq_take`: the digest is the first 32 bytes of any longer output.
-/

namespace Terrane.Blake3

/-! ## The compression function -/

/-- The initial chaining value: the first 32 bits of the fractional parts of
the square roots of the first eight primes. -/
def iv : Array UInt32 :=
  #[0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]

/-- Flag: the first block of a chunk. -/
def chunkStart : UInt32 := 1

/-- Flag: the last block of a chunk. -/
def chunkEnd : UInt32 := 2

/-- Flag: a compression of two child chaining values. -/
def parent : UInt32 := 4

/-- Flag: a compression that produces output. -/
def root : UInt32 := 8

/-- Where each block word comes from after one permutation: new word `i` is
old word `permutation[i]`. -/
def permutation : Array Nat := #[2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

/-- A word rotated right by `n` bits, for `0 < n < 32`. -/
def rotr (x n : UInt32) : UInt32 := (x >>> n) ||| (x <<< (32 - n))

/-- The quarter-round: mixes state words `a`, `b`, `c`, `d` with block words
`x` and `y`. -/
def g (state : Array UInt32) (a b c d : Nat) (x y : UInt32) : Array UInt32 :=
  let va := state[a]! + state[b]! + x
  let vd := rotr (state[d]! ^^^ va) 16
  let vc := state[c]! + vd
  let vb := rotr (state[b]! ^^^ vc) 12

  let va := va + vb + y
  let vd := rotr (vd ^^^ va) 8
  let vc := vc + vd
  let vb := rotr (vb ^^^ vc) 7

  (((state.set! a va).set! b vb).set! c vc).set! d vd

/-- One round: the quarter-round down the four columns of the 4 by 4 state,
then down its four diagonals. -/
def round (state block : Array UInt32) : Array UInt32 :=
  let state := g state 0 4 8 12 block[0]! block[1]!
  let state := g state 1 5 9 13 block[2]! block[3]!
  let state := g state 2 6 10 14 block[4]! block[5]!
  let state := g state 3 7 11 15 block[6]! block[7]!

  let state := g state 0 5 10 15 block[8]! block[9]!
  let state := g state 1 6 11 12 block[10]! block[11]!
  let state := g state 2 7 8 13 block[12]! block[13]!
  g state 3 4 9 14 block[14]! block[15]!

/-- `count` rounds, permuting the block's words after each. -/
def rounds : Nat → Array UInt32 → Array UInt32 → Array UInt32
  | 0, state, _ => state
  | count + 1, state, block => rounds count (round state block) (permutation.map (block[·]!))

/-- The compression function. `cv` is 8 words and `block` 16; the result is
16 words. The first 8 are the new chaining value; all 16 are used only for
output. -/
def compress (cv block : Array UInt32) (counter : UInt64) (blockLen flags : UInt32) :
    Array UInt32 :=
  let start := cv ++ iv.extract 0 4 ++ #[counter.toUInt32, (counter >>> 32).toUInt32, blockLen, flags]
  let state := rounds 7 start block
  (Array.range 16).map fun i =>
    if i < 8 then state[i]! ^^^ state[i + 8]! else state[i]! ^^^ cv[i - 8]!

/-- A compression not yet performed. Keeping the inputs rather than the
result lets the last one be run either for a chaining value or, with the
`root` flag, for output. -/
structure Output where
  /-- The chaining value going in. -/
  cv : Array UInt32
  /-- The 16 block words. -/
  block : Array UInt32
  /-- The chunk index; 0 for a parent. -/
  counter : UInt64
  /-- The number of input bytes in the block. -/
  blockLen : UInt32
  /-- The flags, without `root`. -/
  flags : UInt32

/-- The chaining value this compression passes up the tree. -/
def Output.chainingValue (out : Output) : Array UInt32 :=
  (compress out.cv out.block out.counter out.blockLen out.flags).extract 0 8

/-! ## Chunks -/

/-- The 16 little-endian words of the block at `offset`, of which `length`
bytes are input and the rest zero. -/
def blockWords (data : ByteArray) (offset length : Nat) : Array UInt32 :=
  let byte (i : Nat) : UInt32 := if i < length then (data.get! (offset + i)).toUInt32 else 0
  (Array.range 16).map fun w =>
    byte (4 * w) ||| (byte (4 * w + 1) <<< 8) ||| (byte (4 * w + 2) <<< 16) ||| (byte (4 * w + 3) <<< 24)

/-- The chunk of `length` bytes (at most 1024) at `offset`, as its final
compression. Every block before the last is compressed into the chaining
value; the last, which is empty only for the empty input, is left pending. -/
def chunk (data : ByteArray) (offset length : Nat) (index : UInt64) : Output :=
  let blocks := max 1 ((length + 63) / 64)
  let startFlag (i : Nat) : UInt32 := if i = 0 then chunkStart else 0

  let cv := (List.range (blocks - 1)).foldl
    (fun cv i => (compress cv (blockWords data (offset + 64 * i) 64) index 64 (startFlag i)).extract 0 8)
    iv

  let last := blocks - 1
  let lastLen := length - 64 * last
  { cv, block := blockWords data (offset + 64 * last) lastLen, counter := index,
    blockLen := lastLen.toUInt32, flags := startFlag last ||| chunkEnd }

/-! ## The tree -/

/-- The parent of two subtrees, as its pending compression. -/
def parentOutput (left right : Array UInt32) : Output :=
  { cv := iv, block := left ++ right, counter := 0, blockLen := 64, flags := parent }

/-- Adds a finished chunk's chaining value to the stack of finished subtrees
(most recent first). `total` is the number of chunks finished, this one
included. For each factor of two in `total`, two subtrees of equal size are
complete, and are replaced by their parent. More input is known to follow,
so none of these parents is the root. -/
def mergeUp : List (Array UInt32) → Array UInt32 → Nat → List (Array UInt32)
  | [], cv, _ => [cv]
  | left :: below, cv, total =>
    if total % 2 = 0 then mergeUp below (parentOutput left cv).chainingValue (total / 2)
    else cv :: left :: below

/-- The root compression of the whole input. Every chunk but the last is
finished and merged into the stack; the last chunk is then joined to the
stacked subtrees from the most recent outward. -/
def rootOutput (data : ByteArray) : Output :=
  let chunks := max 1 ((data.size + 1023) / 1024)

  let stack := (List.range (chunks - 1)).foldl
    (fun stack i => mergeUp stack (chunk data (1024 * i) 1024 i.toUInt64).chainingValue (i + 1))
    []

  let last := chunks - 1
  let lastChunk := chunk data (1024 * last) (data.size - 1024 * last) last.toUInt64
  stack.foldl (fun right left => parentOutput left right.chainingValue) lastChunk

/-! ## Output -/

/-- A word as four little-endian bytes. -/
def wordBytes (w : UInt32) : Bytes :=
  [w.toUInt8, (w >>> 8).toUInt8, (w >>> 16).toUInt8, (w >>> 24).toUInt8]

/-- The 64 output bytes of block `counter`. -/
def Output.block64 (out : Output) (counter : Nat) : Bytes :=
  let state := compress out.cv out.block counter.toUInt64 out.blockLen (out.flags ||| root)
  wordBytes state[0]! ++ wordBytes state[1]! ++ wordBytes state[2]! ++ wordBytes state[3]! ++
    wordBytes state[4]! ++ wordBytes state[5]! ++ wordBytes state[6]! ++ wordBytes state[7]! ++
    wordBytes state[8]! ++ wordBytes state[9]! ++ wordBytes state[10]! ++ wordBytes state[11]! ++
    wordBytes state[12]! ++ wordBytes state[13]! ++ wordBytes state[14]! ++ wordBytes state[15]!

/-- The first `blocks` output blocks, in order. -/
def Output.stream (out : Output) (blocks : Nat) : Bytes :=
  (List.range blocks).flatMap out.block64

/-- BLAKE3 of `input`, as `outLen` bytes of extended output. -/
def hash (input : Bytes) (outLen : Nat) : Bytes :=
  ((rootOutput ⟨input.toArray⟩).stream ((outLen + 63) / 64)).take outLen

/-- The 32-byte BLAKE3 digest of `input`. -/
def hash256 (input : Bytes) : Bytes :=
  hash input 32

/-! ## Theorems -/

/-- An output block is 64 bytes. -/
theorem Output.block64_length (out : Output) (counter : Nat) : (out.block64 counter).length = 64 := by
  simp [Output.block64, wordBytes]

/-- A stream of whole blocks has 64 bytes per block. -/
theorem Output.stream_length (out : Output) (blocks : Nat) :
    (out.stream blocks).length = 64 * blocks := by
  unfold Output.stream
  induction blocks with
  | zero => simp
  | succ n ih =>
    rw [List.range_succ, List.flatMap_append, List.length_append, ih]
    simp [Output.block64_length]
    omega

/-- A longer stream begins with every shorter one. -/
theorem Output.stream_prefix (out : Output) (a b : Nat) :
    out.stream (a + b) = out.stream a ++ (List.range b).flatMap (fun i => out.block64 (a + i)) := by
  simp [Output.stream, List.range_add, List.flatMap_append, List.flatMap_map]

/-- The output has exactly the requested length, whatever the input. -/
theorem hash_length (input : Bytes) (outLen : Nat) : (hash input outLen).length = outLen := by
  simp only [hash, List.length_take, Output.stream_length]
  omega

/-- A digest is 32 bytes. -/
theorem hash256_length (input : Bytes) : (hash256 input).length = 32 :=
  hash_length input 32

/-- A shorter output is a prefix of a longer one, so a reader of the extended
output may ask for it in pieces or all at once. -/
theorem hash_take (input : Bytes) {short long : Nat} (le : short ≤ long) :
    hash input short = (hash input long).take short := by
  have split : (long + 63) / 64 = (short + 63) / 64 + ((long + 63) / 64 - (short + 63) / 64) := by
    omega
  have covered : short ≤ ((rootOutput ⟨input.toArray⟩).stream ((short + 63) / 64)).length := by
    rw [Output.stream_length]
    omega
  simp only [hash]
  rw [List.take_take, Nat.min_eq_left le, split, Output.stream_prefix,
    List.take_append_of_le_length covered]

/-- The digest is the first 32 bytes of any longer output. -/
theorem hash256_eq_take (input : Bytes) {outLen : Nat} (le : 32 ≤ outLen) :
    hash256 input = (hash input outLen).take 32 :=
  hash_take input le

/-- An explicit collision pair for hash function `h`: two concrete distinct byte
strings `x` and `y` with `h x = h y`. Because `x` and `y` are named explicitly
(never existentially quantified), `Collides hash256 x y` is a concrete property
of the exact preimages in scope rather than a pigeonhole tautology. -/
def Collides (h : Bytes → Bytes) (x y : Bytes) : Prop :=
  x ≠ y ∧ h x = h y

instance (h : Bytes → Bytes) (x y : Bytes) : Decidable (Collides h x y) :=
  inferInstanceAs (Decidable (x ≠ y ∧ h x = h y))

/-- Two concrete preimages drawn from the finite lists `S₁` and `S₂` collide
under `h`. Because `S₁` and `S₂` are finite lists of actual hashed preimages,
`CollidesIn Blake3.hash256 S₁ S₂` is decidable and provably `False` on
non-colliding concrete inputs (never a pigeonhole tautology). -/
def CollidesIn (h : Bytes → Bytes) (S₁ S₂ : List Bytes) : Prop :=
  ∃ x ∈ S₁, ∃ y ∈ S₂, Collides h x y

instance (h : Bytes → Bytes) (S₁ S₂ : List Bytes) : Decidable (CollidesIn h S₁ S₂) :=
  inferInstanceAs (Decidable (∃ x ∈ S₁, ∃ y ∈ S₂, Collides h x y))

/-- Monotonicity of `CollidesIn` under list inclusion. -/
theorem CollidesIn.mono {h : Bytes → Bytes} {S₁ S₁' S₂ S₂' : List Bytes}
    (h1 : ∀ x ∈ S₁, x ∈ S₁') (h2 : ∀ y ∈ S₂, y ∈ S₂')
    (hc : CollidesIn h S₁ S₂) : CollidesIn h S₁' S₂' := by
  obtain ⟨x, hx, y, hy, hxy⟩ := hc
  exact ⟨x, h1 x hx, y, h2 y hy, hxy⟩

/-- Symmetry of `CollidesIn` (swapping the two finite preimage sets). -/
theorem CollidesIn.symm {h : Bytes → Bytes} {S₁ S₂ : List Bytes}
    (hc : CollidesIn h S₁ S₂) : CollidesIn h S₂ S₁ := by
  obtain ⟨x, hx, y, hy, hNe, hEq⟩ := hc
  exact ⟨y, hy, x, hx, Ne.symm hNe, hEq.symm⟩

/-- An empty left preimage list cannot contain a collision. -/
theorem collidesIn_nil_left (h : Bytes → Bytes) (S₂ : List Bytes) :
    ¬ CollidesIn h [] S₂ := by
  rintro ⟨_, hx, _⟩
  cases hx

/-- An empty right preimage list cannot contain a collision. -/
theorem collidesIn_nil_right (h : Bytes → Bytes) (S₁ : List Bytes) :
    ¬ CollidesIn h S₁ [] := by
  rintro ⟨_, _, _, hy, _⟩
  cases hy

/-- Idealized collision-resistance hypothesis for an abstract byte-string hash
function `h`: distinct inputs produce distinct digests. Satisfied by
unbounded-output models (`hashInjective_id`, `selfDelimitingHash_injective`) so
every structural theorem parameterized over `HashInjective h` is genuinely
non-vacuous. -/
def HashInjective (h : Bytes → Bytes) : Prop :=
  Function.Injective h

/-- Any injective hash function produces no collisions on any finite preimage sets. -/
theorem not_collidesIn_of_hashInjective {h : Bytes → Bytes} (inj : HashInjective h)
    (S₁ S₂ : List Bytes) : ¬ CollidesIn h S₁ S₂ := by
  rintro ⟨_, _, _, _, hNe, hEq⟩
  exact hNe (inj hEq)

/-- The identity function inhabits `HashInjective`. -/
theorem hashInjective_id : HashInjective id :=
  fun _ _ h => h

private def escapeByte (c : UInt8) : Bytes :=
  if c == 0 then [1, 1] else if c == 1 then [1, 2] else [c]

private def escapeBytes (b : Bytes) : Bytes :=
  b.flatMap escapeByte

private theorem escapeByte_no_zero (c : UInt8) : (0 : UInt8) ∉ escapeByte c := by
  unfold escapeByte
  by_cases h0 : c = 0
  · subst h0; decide
  · have h0b : (c == 0) = false := beq_false_of_ne h0
    simp only [h0b, Bool.false_eq_true, ↓reduceIte]
    by_cases h1 : c = 1
    · subst h1; decide
    · have h1b : (c == 1) = false := beq_false_of_ne h1
      simp only [h1b, Bool.false_eq_true, ↓reduceIte, List.mem_singleton]
      exact Ne.symm h0

private theorem escapeBytes_no_zero : ∀ b : Bytes, (0 : UInt8) ∉ escapeBytes b
  | [] => by simp [escapeBytes]
  | c :: rest => by
    simp only [escapeBytes, List.flatMap_cons, List.mem_append, not_or]
    exact ⟨escapeByte_no_zero c, escapeBytes_no_zero rest⟩

private theorem zero_split : ∀ {p q x y : Bytes}, (0 : UInt8) ∉ p → (0 : UInt8) ∉ q →
    p ++ 0 :: x = q ++ 0 :: y → p = q ∧ x = y
  | [], [], _, _, _, _, same => by simpa using same
  | [], b :: q, _, _, _, hq, same => by
    simp only [List.nil_append, List.cons_append, List.cons.injEq] at same
    exact absurd (same.1 ▸ List.mem_cons_self) hq
  | a :: p, [], _, _, hp, _, same => by
    simp only [List.nil_append, List.cons_append, List.cons.injEq] at same
    exact absurd (same.1 ▸ List.mem_cons_self) hp
  | a :: p, b :: q, _, _, hp, hq, same => by
    simp only [List.cons_append, List.cons.injEq] at same
    have tail := zero_split (fun mem => hp (List.mem_cons_of_mem a mem))
      (fun mem => hq (List.mem_cons_of_mem b mem)) same.2
    exact ⟨by rw [same.1, tail.1], tail.2⟩

private theorem escapeBytes_injective : ∀ {a c : Bytes}, escapeBytes a = escapeBytes c → a = c
  | [], [], _ => rfl
  | [], y :: ys, h => by
    simp only [escapeBytes, List.flatMap_nil, List.flatMap_cons, escapeByte] at h
    split at h
    · cases h
    · split at h <;> cases h
  | x :: xs, [], h => by
    simp only [escapeBytes, List.flatMap_nil, List.flatMap_cons, escapeByte] at h
    split at h
    · cases h
    · split at h <;> cases h
  | x :: xs, y :: ys, h => by
    simp only [escapeBytes, List.flatMap_cons, escapeByte] at h
    by_cases hx0 : x = 0 <;> by_cases hy0 : y = 0
    · subst hx0; subst hy0
      simp only [beq_self_eq_true, ↓reduceIte, List.cons_append, List.nil_append,
        List.cons.injEq, true_and] at h
      exact congrArg _ (escapeBytes_injective h)
    · subst hx0
      have hy0b : (y == 0) = false := beq_false_of_ne hy0
      simp only [beq_self_eq_true, hy0b, Bool.false_eq_true, ↓reduceIte] at h
      by_cases hy1 : y = 1
      · subst hy1; simp at h
      · have hy1b : (y == 1) = false := beq_false_of_ne hy1
        simp only [hy1b, Bool.false_eq_true, ↓reduceIte, List.cons_append, List.nil_append,
          List.cons.injEq] at h
        exact absurd h.1.symm hy1
    · subst hy0
      have hx0b : (x == 0) = false := beq_false_of_ne hx0
      simp only [beq_self_eq_true, hx0b, Bool.false_eq_true, ↓reduceIte] at h
      by_cases hx1 : x = 1
      · subst hx1; simp at h
      · have hx1b : (x == 1) = false := beq_false_of_ne hx1
        simp only [hx1b, Bool.false_eq_true, ↓reduceIte, List.cons_append, List.nil_append,
          List.cons.injEq] at h
        exact absurd h.1 hx1
    · have hx0b : (x == 0) = false := beq_false_of_ne hx0
      have hy0b : (y == 0) = false := beq_false_of_ne hy0
      simp only [hx0b, hy0b, Bool.false_eq_true, ↓reduceIte] at h
      by_cases hx1 : x = 1 <;> by_cases hy1 : y = 1
      · subst hx1; subst hy1
        simp only [beq_self_eq_true, ↓reduceIte, List.cons_append, List.nil_append,
          List.cons.injEq, true_and] at h
        exact congrArg _ (escapeBytes_injective h)
      · subst hx1
        have hy1b : (y == 1) = false := beq_false_of_ne hy1
        simp only [beq_self_eq_true, hy1b, Bool.false_eq_true, ↓reduceIte, List.cons_append,
          List.nil_append, List.cons.injEq] at h
        exact absurd h.1.symm hy1
      · subst hy1
        have hx1b : (x == 1) = false := beq_false_of_ne hx1
        simp only [beq_self_eq_true, hx1b, Bool.false_eq_true, ↓reduceIte, List.cons_append,
          List.nil_append, List.cons.injEq] at h
        exact absurd h.1 hx1
      · have hx1b : (x == 1) = false := beq_false_of_ne hx1
        have hy1b : (y == 1) = false := beq_false_of_ne hy1
        simp only [hx1b, hy1b, Bool.false_eq_true, ↓reduceIte, List.cons_append,
          List.nil_append, List.cons.injEq] at h
        rw [h.1, escapeBytes_injective h.2]

/-- A concrete injective, prefix-free byte-string hash function used to inhabit
abstract Merkle-tree soundness hypotheses (`HashInjective` + prefix-free
concatenation splitting). -/
def selfDelimitingHash (b : Bytes) : Bytes :=
  escapeBytes b ++ [0]

/-- `selfDelimitingHash` is injective (`HashInjective`). -/
theorem selfDelimitingHash_injective : HashInjective selfDelimitingHash := by
  intro a c h
  unfold selfDelimitingHash at h
  have hEsc := List.append_cancel_right h
  exact escapeBytes_injective hEsc

/-- `selfDelimitingHash` is prefix-free: concatenating a `selfDelimitingHash`
digest with arbitrary trailing bytes uniquely determines both pieces. -/
theorem selfDelimitingHash_prefixFree (a b c d : Bytes)
    (h : selfDelimitingHash a ++ b = selfDelimitingHash c ++ d) :
    selfDelimitingHash a = selfDelimitingHash c ∧ b = d := by
  unfold selfDelimitingHash at h ⊢
  simp only [List.append_assoc, List.cons_append, List.nil_append] at h
  obtain ⟨hEsc, hTail⟩ := zero_split (escapeBytes_no_zero a) (escapeBytes_no_zero c) h
  exact ⟨congrArg (· ++ [0]) hEsc, hTail⟩

/- A proof never needs to run the hash. Keeping it opaque to the elaborator
stops a definitional-equality check from trying. -/
attribute [irreducible] hash

end Terrane.Blake3
