/-!
# Domain-separated decision RNG

Crucible derives every intended nondeterministic choice from a single keyed
`keyed-blake3-v2` derivation (`crates/crucible/crucible-determinism/src/lib.rs`).
Each draw is a pure function of `(rootSeed, domain, name, event?, pos)` with
length-prefixed framing (`lp(x) = len(x) :: x`).

Because draws are addressed rather than sequentially chained across entities:

1. Distinct `(rootSeed, domain, name, event?, pos)` tuples map to distinct
   preimages (`key_injective`), so counter draws never collide with event draws
   and domain/name boundaries are unambiguous.
2. Adding, removing, or reordering unrelated entities or advancing another
   stream never changes the draw value of an existing stream
   (`entity_insertion_noninterference`).
3. Legacy `splitmix64-v1` artifacts are refused fail-closed
   (`legacy_splitmix64_rejected`).
4. Weakening the rule set to omit length prefixes (`noLengthPrefix`) produces a
   concrete collision between `("a", "bc")` and `("ab", "c")`
   (`noLengthPrefix_collides`).
-/

namespace Crucible.Core.Rng

/-- The current keyed decision RNG derivation algorithm. -/
def DECISION_RNG_ALGORITHM : String := "keyed-blake3-v2"

/-- The superseded sequential derivation, recognized only to refuse it. -/
def DECISION_RNG_LEGACY_ALGORITHM : String := "splitmix64-v1"

/-- BLAKE3 key-derivation context for world keys. -/
def DECISION_RNG_WORLD_KEY_CONTEXT : String :=
  "crucible decision-rng keyed-blake3-v2 world-key"

/-- Default domain for streams named without an explicit domain. -/
def DECISION_RNG_NAME_HASH_DOMAIN : String := "crucible.decision-rng.name-hash.v1"

/-- Domain for node-scoped decision streams. -/
def DECISION_RNG_NODE_STREAM_DOMAIN : String := "crucible.decision-rng.node-stream.v1"

/-- Domain for link-scoped decision streams. -/
def DECISION_RNG_LINK_STREAM_DOMAIN : String := "crucible.decision-rng.link-stream.v1"

/-! ## Algorithm admission -/

/-- Refusal reasons for RNG algorithm admission. -/
inductive AlgorithmError where
  /-- The superseded sequential `splitmix64-v1` algorithm is permanently refused. -/
  | legacyAlgorithmRejected (alg : String)
  /-- Any unrecognized algorithm identifier is refused fail-closed. -/
  | unsupportedAlgorithm (alg : String)
  deriving DecidableEq, Repr, BEq

/-- Admits only `DECISION_RNG_ALGORITHM` (`keyed-blake3-v2`). -/
def admitAlgorithm (alg : String) : Except AlgorithmError Unit :=
  if alg = DECISION_RNG_ALGORITHM then
    .ok ()
  else if alg = DECISION_RNG_LEGACY_ALGORITHM then
    .error (.legacyAlgorithmRejected alg)
  else
    .error (.unsupportedAlgorithm alg)

/-- Legacy `splitmix64-v1` is unconditionally rejected. -/
theorem legacy_splitmix64_rejected :
    admitAlgorithm DECISION_RNG_LEGACY_ALGORITHM =
      .error (.legacyAlgorithmRejected DECISION_RNG_LEGACY_ALGORITHM) := rfl

/-- Only `keyed-blake3-v2` is admitted. -/
theorem admitAlgorithm_ok_iff (alg : String) :
    admitAlgorithm alg = .ok () ↔ alg = DECISION_RNG_ALGORITHM := by
  unfold admitAlgorithm
  split
  · rename_i h
    simp [h]
  · rename_i h
    split <;> simp [h]

/-! ## Length-prefixed domain-separated keys -/

/-- Encodes a string as its sequence of Unicode scalar values. -/
def encodeStr (s : String) : List Nat :=
  s.toList.map Char.toNat

/-- Encodes a byte sequence as natural numbers. -/
def encodeBytes (bs : List UInt8) : List Nat :=
  bs.map UInt8.toNat

/-- Length-prefixed frame `len(xs) :: xs`. -/
def lp (xs : List Nat) : List Nat :=
  xs.length :: xs

private theorem char_toNat_injective {x y : Char} (h : x.toNat = y.toNat) : x = y := by
  cases x with
  | mk vx hx =>
    cases y with
    | mk vy hy =>
      cases vx with
      | ofBitVec bvx =>
        cases vy with
        | ofBitVec bvy =>
          have hbv : bvx = bvy := BitVec.eq_of_toNat_eq h
          subst hbv
          rfl

private theorem list_char_toNat_injective : ∀ {l₁ l₂ : List Char},
    l₁.map Char.toNat = l₂.map Char.toNat → l₁ = l₂
  | [], [], _ => rfl
  | x :: xs, y :: ys, h => by
    simp only [List.map_cons, List.cons.injEq] at h
    rw [char_toNat_injective h.1, list_char_toNat_injective h.2]

/-- `encodeStr` is injective on strings. -/
theorem encodeStr_injective {a b : String} (h : encodeStr a = encodeStr b) : a = b := by
  have hlist : a.toList = b.toList := list_char_toNat_injective h
  have h1 : String.ofList a.toList = a := String.ofList_toList
  have h2 : String.ofList b.toList = b := String.ofList_toList
  rw [← h1, ← h2, hlist]

private theorem uint8_toNat_injective {x y : UInt8} (h : x.toNat = y.toNat) : x = y := by
  cases x with
  | ofBitVec bvx =>
    cases y with
    | ofBitVec bvy =>
      have hbv : bvx = bvy := BitVec.eq_of_toNat_eq h
      subst hbv
      rfl

/-- `encodeBytes` is injective on byte lists. -/
theorem encodeBytes_injective {a b : List UInt8} (h : encodeBytes a = encodeBytes b) : a = b := by
  unfold encodeBytes at h
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => rfl
    | cons _ _ => cases h
  | cons x xs ih =>
    cases b with
    | nil => cases h
    | cons y ys =>
      simp only [List.map_cons, List.cons.injEq] at h
      rw [uint8_toNat_injective h.1, ih h.2]

/-- Length-prefixed concatenation is uniquely decodable: matching `lp a ++ b`
against `lp c ++ d` forces `a = c` and `b = d`. -/
theorem lp_append_injective {a b c d : List Nat} (h : lp a ++ b = lp c ++ d) :
    a = c ∧ b = d := by
  unfold lp at h
  simp only [List.cons_append, List.cons.injEq] at h
  exact List.append_inj h.2 h.1

/-- Complete address of one deterministic draw from a `DecisionStream`. -/
structure DecisionKey where
  /-- Scenario root seed. -/
  rootSeed : Nat
  /-- Stable stream domain string. -/
  domain : String
  /-- Entity or stream name inside `domain`. -/
  name : String
  /-- `none` for ordinal-addressed counter draws; `some bytes` for event draws. -/
  event : Option (List UInt8)
  /-- Draw ordinal or role index within the event. -/
  pos : Nat
  deriving DecidableEq, Repr

/-- Encodes the stream-key preimage `(rootSeed, domain, name)` with length
prefixes. -/
def encodeStreamKey (rootSeed : Nat) (domain name : String) : List Nat :=
  [rootSeed] ++ lp (encodeStr "stream") ++ lp (encodeStr domain) ++ lp (encodeStr name)

/-- Encodes the complete preimage of a `DecisionKey` with unambiguous
length-prefixed domain separation. -/
def encodeKey (k : DecisionKey) : List Nat :=
  encodeStreamKey k.rootSeed k.domain k.name ++
    (match k.event with
      | none => lp (encodeStr "counter")
      | some ev => lp (encodeStr "event") ++ lp (encodeBytes ev)) ++
    [k.pos]

private theorem counter_ne_event : encodeStr "counter" ≠ encodeStr "event" := by
  decide

/-- Distinct `DecisionKey` values always produce distinct encoded preimages. -/
theorem key_injective {k₁ k₂ : DecisionKey} (h : encodeKey k₁ = encodeKey k₂) : k₁ = k₂ := by
  unfold encodeKey encodeStreamKey at h
  simp only [List.append_assoc, List.cons_append, List.nil_append, List.cons.injEq] at h
  rcases h with ⟨hroot, hrest⟩
  have ⟨_, h1⟩ := lp_append_injective hrest
  have ⟨hdomEnc, h2⟩ := lp_append_injective h1
  have ⟨hnameEnc, h3⟩ := lp_append_injective h2
  have hdom : k₁.domain = k₂.domain := encodeStr_injective hdomEnc
  have hname : k₁.name = k₂.name := encodeStr_injective hnameEnc
  cases hev1 : k₁.event <;> cases hev2 : k₂.event <;> rw [hev1, hev2] at h3
  · have ⟨_, hpos⟩ := lp_append_injective h3
    simp only [List.cons.injEq, and_true] at hpos
    cases k₁; cases k₂
    simp only at hroot hdom hname hev1 hev2 hpos
    subst hroot; subst hdom; subst hname; subst hev1; subst hev2; subst hpos; rfl
  · simp only [List.append_assoc] at h3
    have ⟨hbad, _⟩ := lp_append_injective h3
    exact absurd hbad counter_ne_event
  · simp only [List.append_assoc] at h3
    have ⟨hbad, _⟩ := lp_append_injective h3
    exact absurd hbad.symm counter_ne_event
  · simp only [List.append_assoc] at h3
    have ⟨_, h4⟩ := lp_append_injective h3
    have ⟨hevEnc, hpos⟩ := lp_append_injective h4
    have hev : _ = _ := encodeBytes_injective hevEnc
    simp only [List.cons.injEq, and_true] at hpos
    cases k₁; cases k₂
    simp only at hroot hdom hname hev1 hev2 hev hpos
    subst hroot; subst hdom; subst hname; subst hev1; subst hev2; subst hev; subst hpos; rfl

/-! ## Entity-insertion non-interference -/

/-- A world's decision-stream registry parameterized by a root seed and the
list of registered entity names. Draws depend only on `DecisionKey`, never on
the set or order of other entities in the world. -/
structure DecisionWorld where
  /-- Scenario root seed. -/
  rootSeed : Nat
  /-- Registered entities in the scenario (may grow or reorder). -/
  entities : List String
  deriving DecidableEq, Repr

/-- Registers a new entity in the world. -/
def DecisionWorld.registerEntity (w : DecisionWorld) (entity : String) : DecisionWorld :=
  { w with entities := entity :: w.entities }

/-- Evaluates a draw at `(domain, name, event, pos)` under any abstract PRF
`prf : List Nat → Nat`. -/
def DecisionWorld.draw (w : DecisionWorld) (prf : List Nat → Nat)
    (domain name : String) (event : Option (List UInt8)) (pos : Nat) : Nat :=
  prf (encodeKey { rootSeed := w.rootSeed, domain, name, event, pos })

/-- Inserting a new entity into the world never alters any draw of an existing
stream at any position or event. -/
theorem entity_insertion_noninterference (w : DecisionWorld) (prf : List Nat → Nat)
    (extraEntity domain name : String) (event : Option (List UInt8)) (pos : Nat) :
    (w.registerEntity extraEntity).draw prf domain name event pos =
      w.draw prf domain name event pos := rfl

/-- Reordering or replacing the world's entity roster never alters any draw
as long as the root seed is preserved. -/
theorem entity_roster_noninterference (rootSeed : Nat) (e₁ e₂ : List String)
    (prf : List Nat → Nat) (domain name : String) (event : Option (List UInt8)) (pos : Nat) :
    (DecisionWorld.mk rootSeed e₁).draw prf domain name event pos =
      (DecisionWorld.mk rootSeed e₂).draw prf domain name event pos := rfl

/-! ## Weakened rules counterexample -/

/-- Policy knobs for stream-key encoding, used to prove why length-prefix
framing is necessary. -/
structure Rules where
  /-- Whether domain and name components are length-prefixed. -/
  useLengthPrefix : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set omitting length prefixes. -/
def noLengthPrefix : Rules := { useLengthPrefix := false }

/-- Encodes `(rootSeed, domain, name)` under a given `Rules` policy. -/
def encodeStreamWith (rules : Rules) (rootSeed : Nat) (domain name : String) : List Nat :=
  if rules.useLengthPrefix then
    encodeStreamKey rootSeed domain name
  else
    [rootSeed] ++ encodeStr "stream" ++ encodeStr domain ++ encodeStr name

/-- Counterexample: omitting length prefixes allows `("a", "bc")` and
`("ab", "c")` to collide to the exact same preimage. -/
theorem noLengthPrefix_collides (rootSeed : Nat) :
    encodeStreamWith noLengthPrefix rootSeed "a" "bc" =
      encodeStreamWith noLengthPrefix rootSeed "ab" "c" := by
  simp [encodeStreamWith, noLengthPrefix, encodeStr]

/-- Under the default length-prefixed rules, `("a", "bc")` and `("ab", "c")`
are strictly separated. -/
theorem default_rules_separate_a_bc (rootSeed : Nat) :
    encodeStreamWith {} rootSeed "a" "bc" ≠ encodeStreamWith {} rootSeed "ab" "c" := by
  simp [encodeStreamWith, encodeStreamKey, lp, encodeStr]

end Crucible.Core.Rng
