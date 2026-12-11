import Terrane.Cache.Layout
import Terrane.Wal.Segment
import Terrane.Wire

/-!
# GitHub Actions cache keys (`ns = "actions"`)

A GitHub Actions cache key is 1 to 512 arbitrary bytes containing no comma
(`,`, `0x2C`), matched case-insensitively across ASCII `A`–`Z` (`normalizeKey`).

In the unified L1 Prolly multimap (`ns = "actions"`), each entry is stored
directly under a single flat key:

```text
<64-hex-version>/<escNul(normalizeKey key)>
```

Because multimap primary keys are `0x00`-delimited (`entries\0<ns>\0<key>\0<vid>`)
and HTTP wire lookup routes (`GET /v1/<domain>/catalog/actions/<key>`) require
non-empty slash-separated path segments (`Wire.validCatalogKey`), `escNul`
escapes NUL (`0x00 -> "%00"`), `%` (`0x25 -> "%25"`), and `/` (`0x2F -> "%2F"`):

* `escNul_no_zero`: escaped keys never contain `0x00`.
* `escNul_no_slash`: escaped keys never contain `/` (`0x2F`).
* `escNul_append`: `escNul` is a monoid homomorphism (`escNul (a ++ b) = escNul a ++ escNul b`).
* `escNul_injective`: distinct byte sequences have distinct escaped forms.
* `escNul_prefix_iff`: prefix matching on normalized keys is **exact** on
  escaped keys (`a <+: b ↔ escNul a <+: escNul b`), enabling native L1 Prolly
  prefix range scans (`Multimap.prefixScan`) for `restore-keys`!
* `actionsKey_validCatalogKey`: every valid `actionsKey version key` passes
  `Wire.validCatalogKey` (even when `key` starts/ends with `/` or contains `//`).
* `actionsKey_within_budget`: for every valid `version` (64 B) and `key`
  (≤ 512 B), `(version ++ "/" ++ escNul (normalizeKey key)).length ≤ 1601 ≤
  Wal.Budget.standard.maxKeyBytes` (2048 B).
-/

namespace Terrane.Cache.Actions

/-! ## NUL, `%`, and `/` escaping (`0x00 -> "%00"`, `'%' -> "%25"`, `'/' -> "%2F"`) -/

/-- Escapes a single byte for `0x00`-delimited multimap keys and HTTP catalog
URL paths: `0x00 -> "%00"`, `0x25 ('%') -> "%25"`, `0x2F ('/') -> "%2F"`,
every other byte unchanged. -/
def escNulByte (b : UInt8) : Bytes :=
  if b = 0x00 then [0x25, 0x30, 0x30]
  else if b = 0x25 then [0x25, 0x32, 0x35]
  else if b = 0x2F then [0x25, 0x32, 0x46]
  else [b]

/-- Escapes `0x00`, `%`, and `/` across a byte sequence. -/
def escNul (bs : Bytes) : Bytes :=
  bs.flatMap escNulByte

/-- Decoder state for `unescNul`. -/
inductive UnescState where
  | plain
  | pct
  | pct0
  | pct2

/-- Structurally recursive decoder for `escNul`. -/
def unescNulFrom : UnescState → Bytes → Option Bytes
  | .plain, [] => some []
  | .plain, b :: rest =>
    if b = 0x00 ∨ b = 0x2F then none
    else if b = 0x25 then unescNulFrom .pct rest
    else (unescNulFrom .plain rest).map (b :: ·)
  | .pct, 0x30 :: rest => unescNulFrom .pct0 rest
  | .pct, 0x32 :: rest => unescNulFrom .pct2 rest
  | .pct, _ => none
  | .pct0, 0x30 :: rest => (unescNulFrom .plain rest).map (0x00 :: ·)
  | .pct0, _ => none
  | .pct2, 0x35 :: rest => (unescNulFrom .plain rest).map (0x25 :: ·)
  | .pct2, 0x46 :: rest => (unescNulFrom .plain rest).map (0x2F :: ·)
  | .pct2, _ => none

/-- Decodes `escNul`-escaped bytes, failing closed (`none`) on any raw `0x00`,
raw `/`, truncated escape, or unknown `%XX` sequence. -/
def unescNul (bs : Bytes) : Option Bytes :=
  unescNulFrom .plain bs

/-- `escNul` never produces a NUL (`0x00`) byte. -/
theorem escNul_no_zero (bs : Bytes) : (0 : UInt8) ∉ escNul bs := by
  intro hMem
  obtain ⟨b, _, hIn⟩ := List.mem_flatMap.mp hMem
  unfold escNulByte at hIn
  split at hIn
  · simp only [List.mem_cons, List.not_mem_nil, or_false] at hIn
    rcases hIn with h | h | h <;> cases h
  · split at hIn
    · simp only [List.mem_cons, List.not_mem_nil, or_false] at hIn
      rcases hIn with h | h | h <;> cases h
    · split at hIn
      · simp only [List.mem_cons, List.not_mem_nil, or_false] at hIn
        rcases hIn with h | h | h <;> cases h
      · rename_i hNe0 _ _
        simp only [List.mem_singleton] at hIn
        exact hNe0 hIn.symm

/-- `escNul` never produces a slash (`0x2F`) byte. -/
theorem escNul_no_slash (bs : Bytes) : (0x2F : UInt8) ∉ escNul bs := by
  intro hMem
  obtain ⟨b, _, hIn⟩ := List.mem_flatMap.mp hMem
  unfold escNulByte at hIn
  split at hIn
  · simp only [List.mem_cons, List.not_mem_nil, or_false] at hIn
    rcases hIn with h | h | h <;> cases h
  · split at hIn
    · simp only [List.mem_cons, List.not_mem_nil, or_false] at hIn
      rcases hIn with h | h | h <;> cases h
    · split at hIn
      · simp only [List.mem_cons, List.not_mem_nil, or_false] at hIn
        rcases hIn with h | h | h <;> cases h
      · rename_i _ _ hNe2F
        simp only [List.mem_singleton] at hIn
        exact hNe2F hIn.symm

/-- `escNul` distributes over list concatenation. -/
theorem escNul_append (a b : Bytes) : escNul (a ++ b) = escNul a ++ escNul b := by
  simp [escNul, List.flatMap_append]

private theorem unescNul_escNulByte (b : UInt8) (rest : Bytes) :
    unescNul (escNulByte b ++ rest) = (unescNul rest).map (b :: ·) := by
  unfold escNulByte unescNul
  by_cases h0 : b = 0x00
  · subst h0; rfl
  · by_cases h25 : b = 0x25
    · subst h25; rfl
    · by_cases h2F : b = 0x2F
      · subst h2F; rfl
      · simp [unescNulFrom, h0, h25, h2F]

/-- `unescNul` is a left inverse of `escNul`. -/
theorem unescNul_escNul (bs : Bytes) : unescNul (escNul bs) = some bs := by
  induction bs with
  | nil => rfl
  | cons b rest ih =>
    unfold escNul at ih ⊢
    rw [List.flatMap_cons, unescNul_escNulByte, ih]
    rfl

/-- `escNul` is injective. -/
theorem escNul_injective {a b : Bytes} (same : escNul a = escNul b) : a = b := by
  have h := unescNul_escNul a
  rw [same, unescNul_escNul] at h
  exact (Option.some.inj h).symm

/-- `escNul` preserves and reflects prefixes (`a <+: b ↔ escNul a <+: escNul b`),
so L1 Prolly prefix range scans over `escNul`-encoded keys match raw prefixes
with zero false positives and zero false negatives! -/
theorem escNul_prefix_iff (a b : Bytes) : a <+: b ↔ escNul a <+: escNul b := by
  constructor
  · rintro ⟨tail, rfl⟩
    exact ⟨escNul tail, (escNul_append a tail).symm⟩
  · intro hPre
    induction a generalizing b with
    | nil => exact List.nil_prefix
    | cons x xs ih =>
      cases b with
      | nil =>
        obtain ⟨t, ht⟩ := hPre
        unfold escNul at ht
        simp only [List.flatMap_cons, List.flatMap_nil] at ht
        have hLen := congrArg List.length ht
        have hPos : 0 < (escNulByte x).length := by
          unfold escNulByte
          split
          · decide
          · split
            · decide
            · split <;> simp
        simp only [List.length_append, List.length_nil] at hLen
        omega
      | cons y ys =>
        obtain ⟨t, ht⟩ := hPre
        simp only [escNul, List.flatMap_cons, List.append_assoc] at ht
        have hHead : x = y := by
          unfold escNulByte at ht
          by_cases hx0 : x = 0x00
          · subst hx0
            simp only [↓reduceIte, List.cons_append, List.nil_append] at ht
            by_cases hy0 : y = 0x00
            · exact hy0.symm
            · by_cases hy25 : y = 0x25
              · subst hy25; simp [hy0] at ht
              · by_cases hy2F : y = 0x2F
                · subst hy2F; simp [hy0] at ht
                · simp only [hy0, hy25, hy2F, ↓reduceIte, List.cons_append, List.nil_append,
                    List.cons.injEq] at ht
                  exact absurd ht.1.symm hy25
          · by_cases hx25 : x = 0x25
            · subst hx25
              simp only [hx0, ↓reduceIte, List.cons_append, List.nil_append] at ht
              by_cases hy0 : y = 0x00
              · subst hy0; simp at ht
              · by_cases hy25 : y = 0x25
                · exact hy25.symm
                · by_cases hy2F : y = 0x2F
                  · subst hy2F; simp [hy0] at ht
                  · simp only [hy0, hy25, hy2F, ↓reduceIte, List.cons_append, List.nil_append,
                      List.cons.injEq] at ht
                    exact absurd ht.1.symm hy25
            · by_cases hx2F : x = 0x2F
              · subst hx2F
                simp only [hx0, hx25, ↓reduceIte, List.cons_append, List.nil_append] at ht
                by_cases hy0 : y = 0x00
                · subst hy0; simp at ht
                · by_cases hy25 : y = 0x25
                  · subst hy25; simp at ht
                  · by_cases hy2F : y = 0x2F
                    · exact hy2F.symm
                    · simp only [hy0, hy25, hy2F, ↓reduceIte, List.cons_append, List.nil_append,
                        List.cons.injEq] at ht
                      exact absurd ht.1.symm hy25
              · simp only [hx0, hx25, hx2F, ↓reduceIte, List.cons_append, List.nil_append] at ht
                by_cases hy0 : y = 0x00
                · subst hy0; simp only [↓reduceIte, List.cons_append, List.nil_append,
                    List.cons.injEq] at ht
                  exact absurd ht.1 hx25
                · by_cases hy25 : y = 0x25
                  · subst hy25; simp only [hy0, ↓reduceIte, List.cons_append, List.nil_append,
                      List.cons.injEq] at ht
                    exact absurd ht.1 hx25
                  · by_cases hy2F : y = 0x2F
                    · subst hy2F; simp only [hy0, hy25, ↓reduceIte, List.cons_append,
                        List.nil_append, List.cons.injEq] at ht
                      exact absurd ht.1 hx25
                    · simp only [hy0, hy25, hy2F, ↓reduceIte, List.cons_append, List.nil_append,
                        List.cons.injEq] at ht
                      exact ht.1
        subst hHead
        have hTailEq : escNul xs ++ t = escNul ys := by
          simpa [escNul, List.append_assoc] using List.append_cancel_left ht
        obtain ⟨rest, hRest⟩ := ih ys ⟨t, hTailEq⟩
        exact ⟨rest, by simp [hRest]⟩

/-- `escNul` expands each byte by at most 3x. -/
theorem escNul_length (bs : Bytes) : (escNul bs).length ≤ 3 * bs.length := by
  induction bs with
  | nil => exact Nat.le_refl 0
  | cons b rest ih =>
    have hOne : (escNulByte b).length ≤ 3 := by
      unfold escNulByte
      split
      · decide
      · split
        · decide
        · split <;> simp
    simp only [escNul, List.flatMap_cons, List.length_append, List.length_cons] at ih ⊢
    omega

/-! ## Normalization and key validity -/

/-- Lowercases an ASCII uppercase byte (`A`-`Z` → `a`-`z`), leaving every
other byte unchanged. -/
def lowerAscii (b : UInt8) : UInt8 :=
  if 0x41 ≤ b && b ≤ 0x5A then b + 0x20 else b

/-- Normalizes a cache key or restore key for case-insensitive matching by
lowercasing ASCII `A`-`Z` to `a`-`z`. -/
def normalizeKey (key : Bytes) : Bytes :=
  key.map lowerAscii

/-- Lowercasing ASCII twice changes nothing after the first pass. -/
theorem lowerAscii_idempotent (b : UInt8) : lowerAscii (lowerAscii b) = lowerAscii b := by
  unfold lowerAscii
  by_cases h : (0x41 ≤ b && b ≤ 0x5A) = true
  · simp only [h, ↓reduceIte]
    have h1 : 0x41 ≤ b.toNat := (Bool.and_eq_true _ _ ▸ h).1 |> of_decide_eq_true
    have h2 : b.toNat ≤ 0x5A := (Bool.and_eq_true _ _ ▸ h).2 |> of_decide_eq_true
    have hsum : (b + 0x20).toNat = b.toNat + 0x20 := by
      simp [UInt8.toNat_add]
      omega
    have hnot : (0x41 ≤ b + 0x20 && b + 0x20 ≤ 0x5A) = false := by
      have hgt : ¬ (b + 0x20 ≤ 0x5A) := by
        rw [UInt8.le_iff_toNat_le, hsum]
        have : (0x5A : UInt8).toNat = 0x5A := rfl
        omega
      simp [hgt]
    simp [hnot]
  · simp [h]

/-- Lowercasing never creates or removes a comma (`0x2C`). -/
theorem lowerAscii_eq_comma (b : UInt8) : (lowerAscii b = 0x2C) ↔ (b = 0x2C) := by
  unfold lowerAscii
  by_cases h : (0x41 ≤ b && b ≤ 0x5A) = true
  · simp only [h, ↓reduceIte]
    have h1 : 0x41 ≤ b.toNat := (Bool.and_eq_true _ _ ▸ h).1 |> of_decide_eq_true
    have h2 : b.toNat ≤ 0x5A := (Bool.and_eq_true _ _ ▸ h).2 |> of_decide_eq_true
    have hsum : (b + 0x20).toNat = b.toNat + 0x20 := by
      simp [UInt8.toNat_add]
      omega
    constructor <;> intro eq <;> have hval := congrArg UInt8.toNat eq <;> simp [hsum] at hval <;> omega
  · simp [h]

/-- `normalizeKey` is idempotent. -/
theorem normalizeKey_idempotent (key : Bytes) : normalizeKey (normalizeKey key) = normalizeKey key := by
  simp [normalizeKey, List.map_map, Function.comp_def, lowerAscii_idempotent]

/-- `normalizeKey` preserves byte length. -/
theorem normalizeKey_length (key : Bytes) : (normalizeKey key).length = key.length := by
  simp [normalizeKey]

/-- A key the service accepts: 1 to 512 bytes, containing no comma (`,`,
`0x2C`), per GitHub Actions Cache rules. -/
def validKey (key : Bytes) : Bool :=
  decide (0 < key.length) && decide (key.length ≤ 512) && !key.contains 0x2C

/-- Normalization preserves key validity. -/
theorem validKey_normalizeKey (key : Bytes) : validKey (normalizeKey key) = validKey key := by
  have noComma : (0x2C ∈ normalizeKey key) ↔ (0x2C ∈ key) := by
    simp only [normalizeKey, List.mem_map]
    constructor
    · rintro ⟨b, mem, eq⟩
      rw [(lowerAscii_eq_comma b).mp eq] at mem
      exact mem
    · intro mem
      exact ⟨0x2C, mem, by decide⟩
  simp [validKey, normalizeKey_length, noComma]

/-! ## Flat multimap keys (`<version>/<escNul(normalizeKey key)>`) -/

/-- Encodes `(version, key)` as a flat `ns = "actions"` multimap key:
`version ++ "/" ++ escNul (normalizeKey key)`. -/
def actionsKey (version key : Bytes) : Bytes :=
  version ++ [0x2F] ++ escNul (normalizeKey key)

/-- Prefix for native `Multimap.prefixScan` matching restore-key `stem` under
`version`: `version ++ "/" ++ escNul (normalizeKey stem)`. -/
def actionsRestorePrefix (version stem : Bytes) : Bytes :=
  version ++ [0x2F] ++ escNul (normalizeKey stem)

/-- Decodes an `ns = "actions"` multimap key back into `(version, normKey)`,
failing closed (`none`) on invalid version, missing `/`, or corrupt escape. -/
def decodeActionsKey (raw : Bytes) : Option (Bytes × Bytes) :=
  if raw.length ≥ 65 && raw[64]? == some 0x2F then
    let version := raw.take 64
    let rest := raw.drop 65
    if validHash version then
      (unescNul rest).bind fun key =>
        if validKey key && decide (normalizeKey key = key) then some (version, key) else none
    else none
  else none

/-- Every valid `(version, key)` round-trips through `actionsKey` / `decodeActionsKey`
to `(version, normalizeKey key)`. -/
theorem decodeActionsKey_actionsKey {version key : Bytes}
    (hv : validHash version = true) (hk : validKey key = true) :
    decodeActionsKey (actionsKey version key) = some (version, normalizeKey key) := by
  have hVLen : version.length = 64 := by
    unfold validHash at hv
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hv
    exact hv.1
  have hKeyEq : actionsKey version key = version ++ 0x2F :: escNul (normalizeKey key) := by
    simp [actionsKey, List.append_assoc]
  have hGe : (version ++ 0x2F :: escNul (normalizeKey key)).length ≥ 65 := by
    simp only [List.length_append, List.length_cons, hVLen]; omega
  have hAt64 : (version ++ 0x2F :: escNul (normalizeKey key))[64]? = some 0x2F := by
    rw [List.getElem?_append_right (by omega)]
    simp [hVLen]
  have hTake : (version ++ 0x2F :: escNul (normalizeKey key)).take 64 = version := by
    rw [← hVLen, List.take_left]
  have hDrop : (version ++ 0x2F :: escNul (normalizeKey key)).drop 65 = escNul (normalizeKey key) := by
    have h1 : version ++ 0x2F :: escNul (normalizeKey key) =
        (version ++ [0x2F]) ++ escNul (normalizeKey key) := by simp [List.append_assoc]
    rw [h1]
    have hLen65 : (version ++ [0x2F]).length = 65 := by simp [hVLen]
    rw [← hLen65, List.drop_left]
  rw [hKeyEq, decodeActionsKey]
  simp only [hGe, decide_true, hAt64, beq_self_eq_true, Bool.and_self, ↓reduceIte,
    hTake, hDrop, hv, unescNul_escNul, Option.bind_some, validKey_normalizeKey, hk,
    normalizeKey_idempotent]

/-- Distinct valid `(version, normalizeKey key)` pairs have distinct `actionsKey`s. -/
theorem actionsKey_injective {v₁ k₁ v₂ k₂ : Bytes}
    (hv₁ : validHash v₁ = true) (hk₁ : validKey k₁ = true)
    (hv₂ : validHash v₂ = true) (hk₂ : validKey k₂ = true)
    (same : actionsKey v₁ k₁ = actionsKey v₂ k₂) :
    v₁ = v₂ ∧ normalizeKey k₁ = normalizeKey k₂ := by
  have h := decodeActionsKey_actionsKey hv₁ hk₁
  rw [same, decodeActionsKey_actionsKey hv₂ hk₂] at h
  exact Prod.mk.inj (Option.some.inj h.symm)

/-- Every valid `actionsKey` contains no NUL (`0x00`) byte. -/
theorem actionsKey_no_zero {version key : Bytes} (hv : validHash version = true) :
    (0x00 : UInt8) ∉ actionsKey version key := by
  intro hMem
  simp only [actionsKey, List.mem_append, List.mem_singleton] at hMem
  rcases hMem with (hInV | hSlash) | hInK
  · unfold validHash at hv
    simp only [Bool.and_eq_true, List.all_eq_true] at hv
    exact (isHex_clean (hv.2 0x00 hInV)).2.1 rfl
  · cases hSlash
  · exact escNul_no_zero (normalizeKey key) hInK

/-- **Actions Key Budget Guarantee (`actionsKey_within_budget`):**
For every valid `version` (64 B) and valid `key` (≤ 512 B),
`(version ++ [0x2F] ++ escNul (normalizeKey key)).length ≤ Wal.Budget.standard.maxKeyBytes`
(`64 + 1 + 3 * 512 = 1601 ≤ 2048`). -/
theorem actionsKey_within_budget {version k : Bytes}
    (hv : validHash version = true) (hk : validKey k = true) :
    (version ++ [0x2F] ++ escNul (normalizeKey k)).length ≤ Wal.Budget.standard.maxKeyBytes := by
  have hVLen : version.length = 64 := by
    unfold validHash at hv
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hv
    exact hv.1
  have hKLen : k.length ≤ 512 := by
    unfold validKey at hk
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hk
    exact hk.1.2
  have hEsc := escNul_length (normalizeKey k)
  rw [normalizeKey_length] at hEsc
  simp only [List.length_append, List.length_singleton, hVLen, Wal.Budget.standard]
  omega

/-- **Wire Catalog Key Compatibility (`actionsKey_validCatalogKey`):**
Because `escNul` escapes `/` (`0x2F -> "%2F"`), every valid Actions key
(including keys like `"/foo"`, `"foo/"`, or `"a//b"`) splits into exactly two
non-empty slash-free segments `[version, escNul (normalizeKey key)]` and passes
`Wire.validCatalogKey` (`GET /v1/<domain>/catalog/actions/<key>`). -/
theorem actionsKey_validCatalogKey {version key : Bytes}
    (hv : validHash version = true) (hk : validKey key = true) :
    Wire.validCatalogKey (actionsKey version key) = true := by
  have hVNoSlash : (0x2F : UInt8) ∉ version := by
    intro hIn
    unfold validHash at hv
    simp only [Bool.and_eq_true, List.all_eq_true] at hv
    exact (isHex_clean (hv.2 0x2F hIn)).1 rfl
  have hVNe : version ≠ [] := by
    intro hNil
    unfold validHash at hv
    simp [hNil] at hv
  have hKNe : escNul (normalizeKey key) ≠ [] := by
    intro hNil
    unfold validKey at hk
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hk
    cases hNorm : normalizeKey key with
    | nil =>
      have hLen := normalizeKey_length key
      rw [hNorm] at hLen
      simp at hLen
      omega
    | cons b rest =>
      rw [hNorm] at hNil
      unfold escNul at hNil
      simp only [List.flatMap_cons, List.append_eq_nil_iff] at hNil
      unfold escNulByte at hNil
      split at hNil
      · cases hNil.1
      · split at hNil
        · cases hNil.1
        · split at hNil <;> cases hNil.1
  have hSplit : SlashPath.split (actionsKey version key) =
      [version, escNul (normalizeKey key)] := by
    have hJoin : actionsKey version key =
        SlashPath.join [version, escNul (normalizeKey key)] := by
      simp [actionsKey, SlashPath.join, List.append_assoc]
    rw [hJoin]
    exact SlashPath.split_join (by simp) (fun c hc => by
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hc
      rcases hc with rfl | rfl
      · exact hVNoSlash
      · exact escNul_no_slash (normalizeKey key))
  have hNoZero : (actionsKey version key).contains 0x00 = false := by
    cases hC : (actionsKey version key).contains 0x00 with
    | false => rfl
    | true => exact absurd (List.contains_iff_mem.mp hC) (actionsKey_no_zero hv)
  have hAkNe : (actionsKey version key).isEmpty = false := by
    cases hV : version with
    | nil => exact absurd hV hVNe
    | cons _ _ => simp [actionsKey]
  unfold Wire.validCatalogKey
  rw [hAkNe, hNoZero, hSplit]
  have hVEmpty : version.isEmpty = false := by
    cases version with
    | nil => exact absurd rfl hVNe
    | cons _ _ => rfl
  have hKEmpty : (escNul (normalizeKey key)).isEmpty = false := by
    cases hE : escNul (normalizeKey key) with
    | nil => exact absurd hE hKNe
    | cons _ _ => rfl
  simp [hVEmpty, hKEmpty]

end Terrane.Cache.Actions
