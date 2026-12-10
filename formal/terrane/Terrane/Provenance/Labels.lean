import Terrane.Authz
import Terrane.Format.Commit
import Terrane.Format.Token
import Terrane.Wal.Segment
import Terrane.Multimap.Core

/-!
# Disjoint Trust Scopes and Cryptographically Digest-Bound Endorsements

Authenticated label routing separates labels into three **disjoint Biscuit-style
trust scopes** (`TrustScope`):

1. `origin.*` (`TrustScope.origin`): derived **exclusively** from issuer-signed
   root authority claims (`Authz.RootBlock.claims`) of a cryptographically
   validated `Wal.PulledSegment` (`Wal.validateSegment` — never from an
   unauthenticated boolean flag or writer-supplied metadata!).
2. `endorsed.*` (`TrustScope.endorsed`): derived from strict Ed25519-signed
   positive endorsement rules (`Endorsement`) bound to immutable
   `(domain, ns, key, contentId, closureDigest)` with optional `expiresAt`,
   supporting optional $t$-of-$n$ quorum endorsement over distinct authorized
   endorser keys (`QuorumPolicy`).
3. `local.*` (`TrustScope.localPolicy`): reader-local policy labels asserted
   only by the evaluating reader.

## Theorems

* `trust_scopes_disjoint`: labels in different trust scopes are structurally
  and textually disjoint (`origin.* ≠ endorsed.* ≠ local.*`).
* `origin_only_from_issuer_root`: under unforgeability of issuer signatures,
  every `.origin` label emitted by `effectiveLabels` comes EXCLUSIVELY from an
  authority block an issuer actually signed (no writer, attenuation block, or
  endorser can forge an `origin.*` label).
* `endorsementPreimage_injective` & `endorsement_digest_bound`: under
  `Format.Commit.Scheme.Binding`, a signature minted for `(domain₁, ns₁, key₁,
  contentId₁)` CANNOT verify for any different `contentId₂ ≠ contentId₁` or
  different domain!
* `quorum_requires_distinct_signers`: a $t$-of-$n$ quorum rule emits an
  `.endorsed` label only when at least `threshold` distinct authorized endorser
  keys have valid, unexpired Ed25519 signatures over the exact `DigestTarget`.
-/

namespace Terrane.Provenance

open Terrane.Domains (Domain)
open Terrane.Ident (ascii)

/-- Disjoint Biscuit-style trust scopes for provenance labels. -/
inductive TrustScope where
  /-- Derived exclusively from issuer-signed root token claims + verified
  WAL segment signature. -/
  | origin
  /-- Derived from signed positive endorsement rules bound to immutable digests. -/
  | endorsed
  /-- Supplied locally by the reader's own policy context. -/
  | localPolicy
  deriving DecidableEq, Repr

/-- A scoped provenance label `(scope, key, value)`. -/
structure ScopedLabel where
  scope : TrustScope
  key : Bytes
  value : Bytes
  deriving DecidableEq, Repr

/-- Canonical textual namespace prefix for each trust scope. -/
def TrustScope.prefixBytes : TrustScope → Bytes
  | .origin => ascii "origin."
  | .endorsed => ascii "endorsed."
  | .localPolicy => ascii "local."

/-- Renders a scoped label's qualified name `<scope>.<key>`. -/
def ScopedLabel.qualifiedKey (l : ScopedLabel) : Bytes :=
  l.scope.prefixBytes ++ l.key

/-- Distinct trust scopes have disjoint qualified key prefixes (no endorsement
or local label can spoof an `origin.*` label name). -/
theorem trust_scopes_disjoint {a b : ScopedLabel} (diff : a.scope ≠ b.scope) :
    a ≠ b ∧ a.qualifiedKey ≠ b.qualifiedKey := by
  constructor
  · intro h; rw [h] at diff; exact diff rfl
  · intro hSame
    unfold ScopedLabel.qualifiedKey at hSame
    cases ha : a.scope <;> cases hb : b.scope <;>
      simp only [ha, hb, TrustScope.prefixBytes, ascii] at diff hSame
    all_goals first | exact diff rfl | (cases hSame)

/-- Derives `origin.*` labels strictly from the issuer-signed root claims of a
cryptographically validated `Wal.PulledSegment` (`Wal.validateSegment`)
containing `entry` in `(expectedCatalogId, domain)`. Never trusts an
unauthenticated boolean flag! -/
def deriveOriginLabels (sigScheme : Format.Commit.Scheme) (authScheme : Authz.Scheme)
    (issuers : List Authz.Key) (budget : Wal.Budget) (expectedCatalogId : Bytes) (domain : Domain)
    (epochs : Domain → Path → Nat) (ps : Wal.PulledSegment) (entry : Wal.WalEntry) :
    List ScopedLabel :=
  if Wal.validateSegment sigScheme authScheme issuers budget expectedCatalogId domain epochs ps &&
     decide (entry ∈ ps.segment.entries) then
    ps.segment.header.token.root.claims.map fun kv => ⟨.origin, kv.1, kv.2⟩
  else []

/-- Immutable target bound by a positive endorsement (zero-copy promotion).
Structurally requires `catalogId` (16B from `STORE`), `domain`, and
`contentId : Digest`, preventing cross-store replay, cross-domain replay, and
endorsements over bare mutable `(ns, key)`. -/
structure DigestTarget where
  catalogId : Bytes
  domain : Domain
  ns : Bytes
  key : Bytes
  contentId : Digest
  closureDigest : Option Digest := none
  deriving DecidableEq, Repr

/-- Domain separation tag for endorsement signatures. -/
def endorsementDomain : Bytes := ascii "terrane-endorsement-v1"

/-- One signed positive endorsement asserting `endorsed.<labelKey> = labelValue`
for an exact immutable `DigestTarget` with optional expiry `expiresAt`. -/
structure Endorsement where
  target : DigestTarget
  labelKey : Bytes
  labelValue : Bytes
  expiresAt : Option Nat := none
  endorser : Bytes
  signature : Bytes
  deriving DecidableEq, Repr

/-- Canonical CBOR encoding of an endorsement's signed payload. -/
def endorsementValue (e : Endorsement) : Cbor.Value :=
  .array [
    .bytes e.target.catalogId,
    Format.Token.domainValue e.target.domain,
    .bytes e.target.ns,
    .bytes e.target.key,
    .bytes e.target.contentId.bytes,
    match e.target.closureDigest with
    | none => .uint 0
    | some d => .bytes d.bytes,
    .bytes e.labelKey,
    .bytes e.labelValue,
    match e.expiresAt with
    | none => .uint 0
    | some exp => .array [.uint 1, .uint exp],
    .bytes e.endorser
  ]

/-- Domain-separated preimage signed by `e.endorser`. -/
def endorsementPreimage (e : Endorsement) : Bytes :=
  endorsementDomain ++ 0x00 :: Cbor.encode (endorsementValue e)

theorem endorsementDomain_no_zero : (0 : UInt8) ∉ endorsementDomain := by decide

/-- Well-formedness of an endorsement's signed payload (for CBOR `< Cbor.limit`
injectivity, 16B `catalogId`, valid UTF-8 `0x00`-free labels, 32B digests, and
strict Ed25519 sizing). -/
def Endorsement.wellFormed (e : Endorsement) : Bool :=
  (endorsementValue e).wellFormed &&
    (e.target.catalogId.length == Wal.catalogIdBytes) &&
    Format.Token.domainValid e.target.domain &&
    Wal.validCatalogNamespace e.target.ns &&
    validUtf8Name e.labelKey &&
    validUtf8 e.labelValue &&
    !e.labelKey.contains 0x00 &&
    !e.labelValue.contains 0x00 &&
    (e.target.contentId.bytes.length == 32) &&
    (match e.target.closureDigest with | none => true | some d => d.bytes.length == 32) &&
    (e.endorser.length == 32) &&
    (e.signature.length == 64)

/-- Two well-formed endorsements with the same `endorsementPreimage` agree on
their exact `DigestTarget`, `labelKey`, `labelValue`, `expiresAt`, and
`endorser`! -/
theorem endorsementPreimage_injective {a b : Endorsement}
    (wa : a.wellFormed = true) (wb : b.wellFormed = true)
    (same : endorsementPreimage a = endorsementPreimage b) :
    a.target = b.target ∧ a.labelKey = b.labelKey ∧ a.labelValue = b.labelValue ∧
      a.expiresAt = b.expiresAt ∧ a.endorser = b.endorser := by
  simp only [Endorsement.wellFormed, Bool.and_eq_true] at wa wb
  obtain ⟨_, enc⟩ :=
    Ident.zero_terminated_injective endorsementDomain_no_zero endorsementDomain_no_zero same
  have hVal := Cbor.encode_injective wa.1.1.1.1.1.1.1.1.1.1.1 wb.1.1.1.1.1.1.1.1.1.1.1 enc
  unfold endorsementValue at hVal
  simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.bytes.injEq] at hVal
  obtain ⟨hStore, hDom, hNs, hKey, hCid, hClos, hLk, hLv, hExp, hEnd, _⟩ := hVal
  have hDomEq : a.target.domain = b.target.domain := by
    have h := congrArg Format.Token.domainOf hDom
    rw [Format.Token.domain_roundtrip wa.1.1.1.1.1.1.1.1.1.2,
      Format.Token.domain_roundtrip wb.1.1.1.1.1.1.1.1.1.2] at h
    exact Option.some.inj h
  have hCidEq : a.target.contentId = b.target.contentId := by
    cases ha : a.target.contentId; cases hb : b.target.contentId
    rw [ha, hb] at hCid; exact congrArg Digest.mk hCid
  have hClosEq : a.target.closureDigest = b.target.closureDigest := by
    cases ha : a.target.closureDigest <;> cases hb : b.target.closureDigest <;>
      simp [ha, hb] at hClos
    · rfl
    · case some.some da db =>
      cases da; cases db; simp only at hClos; exact congrArg (Option.some ∘ Digest.mk) hClos
  have hExpEq : a.expiresAt = b.expiresAt := by
    cases ha : a.expiresAt <;> cases hb : b.expiresAt <;> simp [ha, hb] at hExp
    · rfl
    · exact congrArg Option.some hExp
  have hTarget : a.target = b.target := by
    cases ha : a.target; cases hb : b.target
    rw [ha, hb] at hStore hDomEq hNs hKey hCidEq hClosEq
    simp only at hStore hDomEq hNs hKey hCidEq hClosEq
    subst hStore; subst hDomEq; subst hNs; subst hKey; subst hCidEq; subst hClosEq; rfl
  exact ⟨hTarget, hLk, hLv, hExpEq, hEnd⟩

/-- Optional $t$-of-$n$ quorum endorsement policy for promoting a label
`(labelKey, labelValue)` onto matching immutable targets. -/
structure QuorumPolicy where
  labelKey : Bytes
  labelValue : Bytes
  authorizedEndorsers : List Bytes
  threshold : Nat
  deriving DecidableEq, Repr

/-- Deduplicates a list of byte strings while preserving first occurrence. -/
def dedupBytes : List Bytes → List Bytes
  | [] => []
  | x :: xs => x :: (dedupBytes xs).filter (· != x)

private theorem mem_dedupBytes {x : Bytes} {xs : List Bytes} :
    x ∈ dedupBytes xs ↔ x ∈ xs := by
  induction xs with
  | nil => simp [dedupBytes]
  | cons hd tl ih =>
    simp only [dedupBytes, List.mem_cons, List.mem_filter, bne_iff_ne, ih]
    constructor
    · rintro (rfl | ⟨h, _⟩); exact .inl rfl; exact .inr h
    · rintro (rfl | h)
      · exact .inl rfl
      · by_cases hEq : x = hd
        · exact .inl hEq
        · exact .inr ⟨h, hEq⟩

theorem nodup_dedupBytes : ∀ (xs : List Bytes), (dedupBytes xs).Nodup
  | [] => List.nodup_nil
  | hd :: tl => by
    simp only [dedupBytes]
    refine List.nodup_cons.mpr ⟨?_, (nodup_dedupBytes tl).filter _⟩
    simp

/-- Whether an endorsement is live at time `now`. -/
def Endorsement.liveAt (now : Nat) (e : Endorsement) : Bool :=
  match e.expiresAt with
  | none => true
  | some exp => decide (now < exp)

/-- Valid distinct endorser keys that signed `target` for `(policy.labelKey,
policy.labelValue)` under `sigScheme` at time `now` (enforcing strict Ed25519
sizing and `Endorsement.wellFormed`). -/
def validSignersFor (sigScheme : Format.Commit.Scheme) (now : Nat) (policy : QuorumPolicy)
    (target : DigestTarget) (endorsements : List Endorsement) : List Bytes :=
  dedupBytes <|
    (endorsements.filter fun e =>
      e.wellFormed &&
      e.liveAt now &&
      decide (e.target = target) &&
      decide (e.labelKey = policy.labelKey) &&
      decide (e.labelValue = policy.labelValue) &&
      decide (e.endorser ∈ policy.authorizedEndorsers) &&
      sigScheme.verify e.endorser (endorsementPreimage e) e.signature).map Endorsement.endorser

/-- Evaluates positive endorsement policies against a candidate immutable
`target` at time `now`, emitting `.endorsed` labels strictly when the
$t$-of-$n$ quorum threshold (`0 < threshold ≤ distinctValidSigners.length`) is
met. -/
def deriveEndorsedLabels (sigScheme : Format.Commit.Scheme) (now : Nat)
    (policies : List QuorumPolicy) (target : DigestTarget) (endorsements : List Endorsement) :
    List ScopedLabel :=
  policies.filterMap fun p =>
    if 0 < p.threshold && p.threshold ≤ (validSignersFor sigScheme now p target endorsements).length then
      some ⟨.endorsed, p.labelKey, p.labelValue⟩
    else none

/-- Effective scoped label set for one entry inside a pulled WAL segment,
combining the three strictly disjoint trust scopes (`origin.*` derived from
cryptographic `Wal.validateSegment`, `endorsed.*` from digest-bound quorum
endorsements derived strictly from `(domain, entry, closureDigest)`, and
`local.*` from reader policy). -/
def effectiveLabels (sigScheme : Format.Commit.Scheme) (authScheme : Authz.Scheme)
    (issuers : List Authz.Key) (budget : Wal.Budget) (expectedCatalogId : Bytes) (domain : Domain)
    (epochs : Domain → Path → Nat) (now : Nat)
    (policies : List QuorumPolicy) (localLabels : List (Bytes × Bytes))
    (ps : Wal.PulledSegment) (entry : Wal.WalEntry)
    (closureDigest : Option Digest) (endorsements : List Endorsement) : List ScopedLabel :=
  let target : DigestTarget := ⟨expectedCatalogId, domain, entry.ns, entry.key, entry.contentId, closureDigest⟩
  deriveOriginLabels sigScheme authScheme issuers budget expectedCatalogId domain epochs ps entry ++
    deriveEndorsedLabels sigScheme now policies target endorsements ++
    localLabels.map fun kv => ⟨.localPolicy, kv.1, kv.2⟩

/-- **Cryptographic Origin Unforgeability / Non-Spoofing:**
Under issuer unforgeability (`unforgeable`) and encoding injectivity (`formed`),
every `.origin` label in `effectiveLabels` comes EXCLUSIVELY from an authority
block that an issuer actually signed (`issued ps.segment.header.token.root`)
AND a segment validated by `Wal.validateSegment`! Neither endorsements, nor
local labels, nor attenuation links can ever inject an `.origin` label. -/
theorem origin_only_from_issuer_root
    {sigScheme : Format.Commit.Scheme} {authScheme : Authz.Scheme} {issuers : List Authz.Key}
    {issued : Authz.RootBlock → Prop} {formed : Authz.Preimage → Prop}
    (injective : ∀ a b, formed a → formed b → authScheme.encode a = authScheme.encode b → a = b)
    (unforgeable : ∀ key ∈ issuers, ∀ message signature,
      authScheme.verify key message signature = true →
        ∃ block, issued block ∧ formed (.root block) ∧ message = authScheme.encode (.root block))
    {budget : Wal.Budget} {expectedCatalogId : Bytes} {domain : Domain}
    {epochs : Domain → Path → Nat} {now : Nat}
    {policies : List QuorumPolicy} {localLabels : List (Bytes × Bytes)}
    {ps : Wal.PulledSegment} {entry : Wal.WalEntry}
    (rootFormed : formed (.root ps.segment.header.token.root))
    {closureDigest : Option Digest} {endorsements : List Endorsement} {k v : Bytes}
    (mem : ScopedLabel.mk .origin k v ∈
      effectiveLabels sigScheme authScheme issuers budget expectedCatalogId domain epochs now policies
        localLabels ps entry closureDigest endorsements) :
    issued ps.segment.header.token.root ∧
      Wal.validateSegment sigScheme authScheme issuers budget expectedCatalogId domain epochs ps = true ∧
      entry ∈ ps.segment.entries ∧
      (k, v) ∈ ps.segment.header.token.root.claims := by
  simp only [effectiveLabels, List.mem_append, List.mem_map] at mem
  rcases mem with (hOrig | hEnd) | ⟨kv, _, hLoc⟩
  · unfold deriveOriginLabels at hOrig
    split at hOrig
    · rename_i hCond
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hCond
      obtain ⟨kv, hkv, hEq⟩ := List.mem_map.mp hOrig
      cases hEq
      have hVal := hCond.1
      simp only [Wal.validateSegment, Bool.and_eq_true] at hVal
      have hAuth := hVal.1.2
      have hVer := (Authz.authorizesWriter_spec hAuth).2.2.1
      simp only [Authz.Token.verified, Bool.and_eq_true, List.any_eq_true] at hVer
      obtain ⟨key, hKey, hSig⟩ := hVer.1
      obtain ⟨block, hIssued, hFormed, hEnc⟩ := unforgeable key hKey _ _ hSig
      have hRootEq : ps.segment.header.token.root = block :=
        Authz.Preimage.root.inj (injective _ _ rootFormed hFormed hEnc)
      exact ⟨hRootEq ▸ hIssued, hCond.1, hCond.2, hkv⟩
    · cases hOrig
  · simp only [deriveEndorsedLabels, List.mem_filterMap] at hEnd
    obtain ⟨p, _, hp⟩ := hEnd
    split at hp <;> cases hp
  · cases hLoc

/-- **Cryptographic Digest Binding of Endorsements:**
Under `Format.Commit.Scheme.Binding`, a signature created by `endorser` over a
well-formed endorsement `e₁` targeting `(domain₁, ns₁, key₁, contentId₁)`
CANNOT verify for ANY well-formed endorsement `e₂` with a different
`contentId₂ ≠ contentId₁` (or different `domain`, `ns`, `key`, or `closureDigest`). -/
theorem endorsement_digest_bound {sigScheme : Format.Commit.Scheme}
    (binding : sigScheme.Binding) {e₁ e₂ : Endorsement}
    (w₁ : e₁.wellFormed = true) (w₂ : e₂.wellFormed = true)
    (v₁ : sigScheme.verify e₁.endorser (endorsementPreimage e₁) e₁.signature = true)
    (v₂ : sigScheme.verify e₁.endorser (endorsementPreimage e₂) e₁.signature = true) :
    e₁.target = e₂.target ∧ e₁.labelKey = e₂.labelKey ∧ e₁.labelValue = e₂.labelValue ∧
      e₁.expiresAt = e₂.expiresAt := by
  have hPre := binding e₁.endorser _ _ e₁.signature v₁ v₂
  have hInj := endorsementPreimage_injective w₁ w₂ hPre
  exact ⟨hInj.1, hInj.2.1, hInj.2.2.1, hInj.2.2.2.1⟩

/-- **Quorum Endorsement Soundness:** If `deriveEndorsedLabels` emits
`⟨.endorsed, k, v⟩`, then there is a policy `p` with `0 < p.threshold` and a
duplicate-free list of at least `p.threshold` distinct authorized endorser keys
that each validly signed `target` for `(k, v)` with unexpired, well-formed
endorsements. -/
theorem quorum_requires_distinct_signers {sigScheme : Format.Commit.Scheme} {now : Nat}
    {policies : List QuorumPolicy} {target : DigestTarget} {endorsements : List Endorsement}
    {k v : Bytes}
    (emitted : ScopedLabel.mk .endorsed k v ∈
      deriveEndorsedLabels sigScheme now policies target endorsements) :
    ∃ p ∈ policies, p.labelKey = k ∧ p.labelValue = v ∧ 0 < p.threshold ∧
      let signers := validSignersFor sigScheme now p target endorsements
      signers.Nodup ∧ p.threshold ≤ signers.length ∧
        ∀ key ∈ signers, key ∈ p.authorizedEndorsers ∧
          ∃ e ∈ endorsements, e.endorser = key ∧ e.wellFormed = true ∧ e.liveAt now = true ∧
            e.target = target ∧ e.labelKey = k ∧ e.labelValue = v ∧
            sigScheme.verify e.endorser (endorsementPreimage e) e.signature = true := by
  simp only [deriveEndorsedLabels, List.mem_filterMap] at emitted
  obtain ⟨p, hpMem, hpEmit⟩ := emitted
  split at hpEmit
  · rename_i hCond
    cases hpEmit
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hCond
    refine ⟨p, hpMem, rfl, rfl, hCond.1, nodup_dedupBytes _, hCond.2, ?_⟩
    intro key hKey
    have hIn := mem_dedupBytes.mp hKey
    simp only [List.mem_map, List.mem_filter, Bool.and_eq_true, decide_eq_true_eq] at hIn
    obtain ⟨e, ⟨heMem, ⟨⟨⟨⟨⟨⟨hWf, hLive⟩, hT⟩, hK⟩, hV⟩, hAuth⟩, hSig⟩⟩, rfl⟩ := hIn
    exact ⟨hAuth, e, heMem, rfl, hWf, hLive, hT, hK, hV, hSig⟩
  · cases hpEmit

/-! ## Concrete `Format.Layout` Wire Codec for `Endorsement` -/

private theorem domainValue_of_domainOf {v : Cbor.Value} {d : Domain}
    (h : Format.Token.domainOf v = some d) : Format.Token.domainValue d = v := by
  unfold Format.Token.domainOf at h
  split at h
  · cases h; rfl
  · split at h
    · cases h; rfl
    · cases h
  · cases h

private def optDigestValue : Option Digest → Cbor.Value
  | none => .uint 0
  | some d => .bytes d.bytes

private def readOptDigest : Cbor.Value → Option (Option Digest)
  | .uint 0 => some none
  | .bytes bs => if bs.length == 32 then some (some ⟨bs⟩) else none
  | _ => none

private theorem readOptDigest_exact {v : Cbor.Value} {d : Option Digest}
    (h : readOptDigest v = some d) : optDigestValue d = v := by
  cases v with
  | uint n =>
    cases n with
    | zero => simp [readOptDigest] at h; cases h; rfl
    | succ _ => simp [readOptDigest] at h
  | bytes bs =>
    simp only [readOptDigest] at h
    split at h
    · cases h; rfl
    · cases h
  | _ => simp [readOptDigest] at h

private def optNatValue : Option Nat → Cbor.Value
  | none => .uint 0
  | some t => .array [.uint 1, .uint t]

private def readOptNat : Cbor.Value → Option (Option Nat)
  | .uint 0 => some none
  | .array [.uint 1, .uint n] => some (some n)
  | _ => none

private theorem readOptNat_exact {v : Cbor.Value} {n : Option Nat}
    (h : readOptNat v = some n) : optNatValue n = v := by
  unfold readOptNat at h
  split at h
  · cases h; rfl
  · cases h; rfl
  · cases h

/-- Concrete canonical CBOR `Format.Layout` for a signed `Endorsement`
(`[endorsementValue, signature]`). -/
def endorsementLayout : Format.Layout Endorsement where
  toValue e := .array [endorsementValue e, .bytes e.signature]
  fromValue
    | .array [.array [.bytes sid, domV, .bytes ns, .bytes key, cidV, closV, .bytes lk, .bytes lv,
        expV, .bytes endorser], .bytes sig] =>
      if sid.length == Wal.catalogIdBytes then
        match Format.Token.domainOf domV, Format.readDigest cidV,
            readOptDigest closV, readOptNat expV with
        | some dom, some cid, some clos, some exp =>
          if Wal.validCatalogNamespace ns && validUtf8Name lk && validUtf8 lv &&
              !lk.contains 0x00 && !lv.contains 0x00 &&
              (endorser.length == 32) && (sig.length == 64) then
            some ⟨⟨sid, dom, ns, key, cid, clos⟩, lk, lv, exp, endorser, sig⟩
          else none
        | _, _, _, _ => none
      else none
    | _ => none

theorem endorsementLayout_exact : endorsementLayout.Exact := by
  intro v e h
  simp only [endorsementLayout] at h ⊢
  split at h
  · rename_i sid domV ns key cidV closV lk lv expV endorser sig
    split at h
    · split at h
      · rename_i dom cid clos exp hDom hCid hClos hExp
        split at h
        · cases h
          have hDomEq := domainValue_of_domainOf hDom
          have hCidEq : Cbor.Value.bytes cid.bytes = cidV := Format.digestValue_of_readDigest hCid
          have hClosEq := readOptDigest_exact hClos
          have hExpEq := readOptNat_exact hExp
          unfold endorsementValue
          rw [hDomEq, hCidEq]
          change Cbor.Value.array [.array [.bytes sid, domV, .bytes ns, .bytes key, cidV,
              optDigestValue clos, .bytes lk, .bytes lv, optNatValue exp, .bytes endorser],
              .bytes sig] = _
          rw [hClosEq, hExpEq]
        · cases h
      · cases h
    · cases h
  · cases h

/-- Encodes a signed `Endorsement` to canonical CBOR bytes. -/
def encodeEndorsement (e : Endorsement) : Bytes := endorsementLayout.encode e

/-- Decodes a signed `Endorsement` from canonical CBOR bytes. -/
def decodeEndorsement (bs : Bytes) : Option Endorsement := endorsementLayout.decode bs

theorem decodeEndorsement_eq_some_iff {bs : Bytes} {e : Endorsement} :
    decodeEndorsement bs = some e ↔ endorsementLayout.Valid e ∧ encodeEndorsement e = bs :=
  Format.Layout.decode_eq_some_iff endorsementLayout_exact bs e

end Terrane.Provenance
