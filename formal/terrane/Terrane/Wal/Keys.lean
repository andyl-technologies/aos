import Terrane.Format.Keys

/-!
# Writer-scoped WAL keys

Every writer appends exclusively under its own prefix `<domain>/wal/<writer_id>/`:

```text
<domain>/wal/<writer>/<20-digit-seq>.wal                  immutable WAL segment (at most one per seq)
<domain>/wal/<writer>/packs/<aa>/<id>-<nonce>.pack        writer-scoped delta pack
<domain>/wal/<writer>/packs/<aa>/<id>-<nonce>.idx         writer-scoped delta pack index
<domain>/wal/<writer>/PROBE/<nonce>                       prefix-scoped startup probe
```

Using `<20-digit-seq>.wal` without a commit hash suffix ensures that
create-if-absent (`If-None-Match: *` / `ifGenerationMatch=0`) enforces
**at-most-one segment per `(writer, seq)`** at the object store, preventing
writer self-forking / equivocation on faithful stores.

Every key rendered for writer `w` starts with `Format.Keys.walPrefix domain w`.
Even on coarse-RW object stores, confining a writer's credentials to
`<domain>/wal/<writer>/` prevents it from touching main L1 packs, L1 manifests,
compaction leases, GC keys, or any other writer's WAL inbox.

## Theorems

* `parse_eq_some_iff`, `parse_render`, `render_injective`: canonical key
  grammar bijectivity.
* `render_under_writerPrefix`: every valid key for `(domain, writer)` lies
  strictly under `walPrefix domain writer`.
* `writer_inboxes_disjoint`: if a valid `WalKey` matches `walPrefix d₁ w₁`,
  then `d₁ = k.domain ∧ w₁ = k.writer` (true prefix disjointness!).
* `segment_seq_order`: WAL segment keys for one writer sort lexicographically in
  numeric `seq` order.
* `disjoint_from_main_store`: no valid `WalKey` collides with any main-store
  `Format.Keys.Key`.
-/

namespace Terrane.Wal

open Terrane.Domains (Domain)
open Terrane.Format.Keys

/-- Suffix for a writer-scoped WAL segment file: `.wal`. -/
def segmentSuffix : Bytes := walSuffix

/-- A key inside a writer's WAL inbox `<domain>/wal/<writer>/`. -/
inductive WalKey where
  /-- `<domain>/wal/<writer>/<20-digit-seq>.wal` (anti-forking: at most one
  segment per `(writer, seq)` under create-if-absent). -/
  | segment (domain : Domain) (writer : Bytes) (seq : Nat)
  /-- `<domain>/wal/<writer>/packs/<aa>/<id>-<nonce>.pack`. -/
  | deltaPack (domain : Domain) (writer : Bytes) (id : Digest) (nonce : Bytes)
  /-- `<domain>/wal/<writer>/packs/<aa>/<id>-<nonce>.idx`. -/
  | deltaIndex (domain : Domain) (writer : Bytes) (id : Digest) (nonce : Bytes)
  /-- `<domain>/wal/<writer>/PROBE/<nonce>`. -/
  | probe (domain : Domain) (writer : Bytes) (nonce : Bytes)
  deriving DecidableEq, Repr

/-- The disclosure domain owning a WAL key. -/
def WalKey.domain : WalKey → Domain
  | .segment d _ _ | .deltaPack d _ _ _ | .deltaIndex d _ _ _ | .probe d _ _ => d

/-- The writer identifier owning a WAL key. -/
def WalKey.writer : WalKey → Bytes
  | .segment _ w _ | .deltaPack _ w _ _ | .deltaIndex _ w _ _ | .probe _ w _ => w

/-- Whether a writer name is a valid non-wildcard UTF-8 protocol name
(forbidding `*` and `**` pattern metacharacters). Reuses `Terrane.validWriterName`. -/
abbrev validWriterName : Bytes → Bool := Terrane.validWriterName

theorem validWriterName_utf8 {w : Bytes} (h : validWriterName w = true) :
    validUtf8Name w = true :=
  Terrane.validWriterName_utf8 h

/-- Whether a catalog namespace is a valid non-wildcard UTF-8 protocol name
(`validUtf8Name`, neither `"*"` nor `"**"`, and not the reserved `"_manifest"`
HTTP endpoint segment). Enforced across WAL entry decoding/budgeting, multimap
`RecordKey.valid`, and catalog authorization so every
`catalogRefPath ns = ["catalog", ns]` satisfies `Format.Token.pathValid` and
`Format.Token.requestValid`, every namespace is `0x00`-free, and
`GET /v1/<domain>/catalog/_manifest` can never collide with `/catalog/<ns>`. -/
def validCatalogNamespace (ns : Bytes) : Bool :=
  validUtf8Name ns && ns != [0x2A] && ns != [0x2A, 0x2A] && ns != Ident.ascii "_manifest"

theorem validCatalogNamespace_utf8 {ns : Bytes} (h : validCatalogNamespace ns = true) :
    validUtf8Name ns = true := by
  simp only [validCatalogNamespace, Bool.and_eq_true] at h
  exact h.1.1.1

theorem validCatalogNamespace_no_nul {ns : Bytes} (h : validCatalogNamespace ns = true) :
    ns.contains 0x00 = false := by
  have hName : validName ns = true := validName_of_validUtf8Name (validCatalogNamespace_utf8 h)
  simp only [validName, Bool.and_eq_true, Bool.not_eq_true'] at hName
  exact hName.1.1.2

/-- Whether a WAL key is well-formed and writable. Segment sequences are
1-indexed (`1 ≤ seq < seqLimit`) so watermark `0` uniquely denotes an empty
history. -/
def WalKey.valid : WalKey → Bool
  | .segment d w seq =>
    domainValid d && validWriterName w && decide (0 < seq) && decide (seq < seqLimit)
  | .deltaPack d w id nonce | .deltaIndex d w id nonce =>
    domainValid d && validWriterName w && id.bytes.length == 32 && nonce.length == nonceBytes
  | .probe d w nonce =>
    domainValid d && validWriterName w && nonce.length == nonceBytes

/-- Storage key class: WAL segments and delta packs/indexes are strictly
immutable (create-if-absent, never overwritten or deleted by writers); `probe`
is outside the key classes. -/
def WalKey.keyClass : WalKey → Option Store.KeyClass
  | .segment _ _ _ | .deltaPack _ _ _ _ | .deltaIndex _ _ _ _ => some .immutable
  | .probe _ _ _ => none

/-- Relative path components under `<domain>/wal/<writer>/`. -/
def WalKey.relParts : WalKey → List Bytes
  | .segment _ _ seq => [seqText seq ++ segmentSuffix]
  | .deltaPack _ _ id nonce => [packsPart, fan id, packStem id nonce ++ packSuffix]
  | .deltaIndex _ _ id nonce => [packsPart, fan id, packStem id nonce ++ indexSuffix]
  | .probe _ _ nonce => [probePart, hexNonce nonce]

/-- Full slash-separated components of a WAL key. -/
def WalKey.parts (k : WalKey) : List Bytes :=
  domainParts k.domain ++ [walPart, k.writer] ++ k.relParts

/-- Renders a WAL key to its object-store key bytes. -/
def WalKey.render (k : WalKey) : Bytes :=
  SlashPath.join k.parts

/-- Parses a 20-digit WAL segment stem `<20-digit-seq>`. -/
def parseSegmentSeq (stem : Bytes) : Option Nat :=
  if stem.length == seqWidth then number stem else none

private def stripSuffix (text suffix : Bytes) : Option Bytes :=
  if text.length ≥ suffix.length && text.drop (text.length - suffix.length) == suffix then
    some (text.take (text.length - suffix.length))
  else none

private theorem stripSuffix_append (stem suffix : Bytes) :
    stripSuffix (stem ++ suffix) suffix = some stem := by
  unfold stripSuffix
  simp

/-- Candidate parser on slash-split components. -/
def candidate (parts : List Bytes) : Option WalKey :=
  match domain? parts with
  | some (d, tag :: w :: rest) =>
    if tag == walPart then
      match rest with
      | [file] =>
        match stripSuffix file segmentSuffix >>= parseSegmentSeq with
        | some seq => some (.segment d w seq)
        | none => none
      | [dir, aa, file] =>
        if dir == packsPart then
          match stripSuffix file packSuffix >>= parsePackStem with
          | some (id, nonce) => if aa == fan id then some (.deltaPack d w id nonce) else none
          | none =>
            match stripSuffix file indexSuffix >>= parsePackStem with
            | some (id, nonce) => if aa == fan id then some (.deltaIndex d w id nonce) else none
            | none => none
        else none
      | [dir, hexN] =>
        if dir == probePart then
          (Ident.hexDecode hexN).map fun nonce => .probe d w nonce
        else none
      | _ => none
    else none
  | _ => none

/-- Strict canonical parser for WAL keys. -/
def parse (text : Bytes) : Option WalKey :=
  (candidate (SlashPath.split text)).filter fun k => k.valid && (k.render == text)

private theorem parseSegmentSeq_seqText {seq : Nat} (small : seq < seqLimit) :
    parseSegmentSeq (seqText seq) = some seq := by
  have hLen : (seqText seq).length = seqWidth := digits_length seqWidth seq
  have hNum : number (seqText seq) = some seq :=
    number_digits (Nat.lt_trans small seqLimit_lt_pow)
  simp [parseSegmentSeq, hLen, hNum]

private theorem relParts_ne_nil (k : WalKey) : k.relParts ≠ [] := by
  cases k <;> simp [WalKey.relParts]

private theorem parts_ne_nil (k : WalKey) : k.parts ≠ [] := by
  simp only [WalKey.parts]
  intro h
  have := List.append_eq_nil_iff.mp h
  exact relParts_ne_nil k this.2

private theorem parts_noSlash {k : WalKey} (valid : k.valid = true) : NoSlash k.parts := by
  have short : ∀ id : Digest, (0x2F : UInt8) ∉ fan id := fun id mem =>
    hexEncode_no_slash id.bytes (List.mem_of_mem_take mem)
  have file : ∀ (id : Digest) (nonce suf : Bytes), (0x2F : UInt8) ∉ suf →
      (0x2F : UInt8) ∉ packStem id nonce ++ suf := fun id nonce suf clean mem => by
    rcases List.mem_append.mp mem with front | back
    · exact packStem_no_slash id nonce front
    · exact clean back
  cases k with
  | segment d w seq =>
    simp only [WalKey.valid, Bool.and_eq_true] at valid
    have hNo : (0x2F : UInt8) ∉ seqText seq ++ segmentSuffix := by
      intro mem
      rcases List.mem_append.mp mem with front | back
      · exact digits_no_slash seqWidth seq front
      · exact absurd back (by decide)
    exact ((domainParts_noSlash valid.1.1.1).append
      (.cons (by decide) (.cons (validUtf8Name_no_slash (validWriterName_utf8 valid.1.1.2)) .nil))).append
      (.cons hNo .nil)
  | deltaPack d w id nonce =>
    simp only [WalKey.valid, Bool.and_eq_true] at valid
    exact ((domainParts_noSlash valid.1.1.1).append
      (.cons (by decide) (.cons (validUtf8Name_no_slash (validWriterName_utf8 valid.1.1.2)) .nil))).append
      (.cons (by decide) (.cons (short id) (.cons (file id nonce _ (by decide)) .nil)))
  | deltaIndex d w id nonce =>
    simp only [WalKey.valid, Bool.and_eq_true] at valid
    exact ((domainParts_noSlash valid.1.1.1).append
      (.cons (by decide) (.cons (validUtf8Name_no_slash (validWriterName_utf8 valid.1.1.2)) .nil))).append
      (.cons (by decide) (.cons (short id) (.cons (file id nonce _ (by decide)) .nil)))
  | probe d w nonce =>
    simp only [WalKey.valid, Bool.and_eq_true] at valid
    exact ((domainParts_noSlash valid.1.1).append
      (.cons (by decide) (.cons (validUtf8Name_no_slash (validWriterName_utf8 valid.1.2)) .nil))).append
      (.cons (by decide) (.cons (hexEncode_no_slash nonce) .nil))

private theorem candidate_parts {k : WalKey} (valid : k.valid = true) :
    candidate k.parts = some k := by
  have hDom : ∀ (d : Domain) (rest : List Bytes),
      domain? (domainParts d ++ rest) = some (d, rest) :=
    fun d rest => domain?_parts d rest
  cases k with
  | segment d w seq =>
    simp only [WalKey.valid, Bool.and_eq_true, decide_eq_true_eq] at valid
    simp only [WalKey.parts, WalKey.domain, WalKey.writer, WalKey.relParts, List.append_assoc]
    unfold candidate
    rw [hDom d _]
    simp [stripSuffix_append, parseSegmentSeq_seqText valid.2]
  | deltaPack d w id nonce =>
    simp only [WalKey.valid, Bool.and_eq_true, beq_iff_eq] at valid
    simp only [WalKey.parts, WalKey.domain, WalKey.writer, WalKey.relParts, List.append_assoc]
    unfold candidate
    rw [hDom d _]
    simp [stripSuffix_append, parsePackStem_packStem valid.1.2 nonce]
  | deltaIndex d w id nonce =>
    simp only [WalKey.valid, Bool.and_eq_true, beq_iff_eq] at valid
    simp only [WalKey.parts, WalKey.domain, WalKey.writer, WalKey.relParts, List.append_assoc]
    unfold candidate
    rw [hDom d _]
    have hNotPack : stripSuffix (packStem id nonce ++ indexSuffix) packSuffix = none := by
      unfold stripSuffix
      have hLen : (packStem id nonce).length = packStemLength := packStem_length valid.1.2 valid.2
      have hDrop : ¬ (packStem id nonce ++ indexSuffix).drop
          ((packStem id nonce ++ indexSuffix).length - packSuffix.length) = packSuffix := by
        intro eq
        have hEnd := congrArg List.getLast? eq
        have hLast : (packStem id nonce ++ indexSuffix).getLast? = some 0x78 := by
          simp [indexSuffix, Ident.ascii]
        have hSub : (packStem id nonce ++ indexSuffix).length - packSuffix.length <
            (packStem id nonce ++ indexSuffix).length := by
          simp only [List.length_append, hLen, packStemLength, nonceBytes, indexSuffix, packSuffix,
            Ident.ascii]
          decide
        have hDropLast : ((packStem id nonce ++ indexSuffix).drop
            ((packStem id nonce ++ indexSuffix).length - packSuffix.length)).getLast? =
            (packStem id nonce ++ indexSuffix).getLast? := by
          rw [List.getLast?_drop, ite_eq_right_iff]
          intro hle
          omega
        rw [hDropLast, hLast] at hEnd
        exact absurd hEnd (by decide)
      simp only [List.length_append, ge_iff_le, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq]
      split
      · rename_i hCond
        exact absurd hCond.2 (by simpa [List.length_append] using hDrop)
      · rfl
    simp [hNotPack, stripSuffix_append, parsePackStem_packStem valid.1.2 nonce]
  | probe d w nonce =>
    simp only [WalKey.valid, Bool.and_eq_true, beq_iff_eq] at valid
    simp only [WalKey.parts, WalKey.domain, WalKey.writer, WalKey.relParts, List.append_assoc]
    unfold candidate
    rw [hDom d _]
    simp [hexNonce, Ident.hexDecode_hexEncode]

/-- `parse` accepts exactly the renderings of valid WAL keys. -/
theorem parse_eq_some_iff (text : Bytes) (k : WalKey) :
    parse text = some k ↔ k.valid = true ∧ k.render = text := by
  constructor
  · intro parsed
    unfold parse at parsed
    cases read : candidate (SlashPath.split text) with
    | none => simp [read] at parsed
    | some found =>
      simp only [read, Option.filter] at parsed
      split at parsed
      · rename_i ok
        cases parsed
        simpa using ok
      · cases parsed
  · rintro ⟨valid, rfl⟩
    have hSplit : SlashPath.split k.render = k.parts :=
      SlashPath.split_join (parts_ne_nil k) (parts_noSlash valid)
    simp [parse, hSplit, candidate_parts valid, Option.filter, valid]

/-- A valid WAL key parses back from its rendered text. -/
theorem parse_render {k : WalKey} (valid : k.valid = true) : parse k.render = some k :=
  (parse_eq_some_iff _ _).mpr ⟨valid, rfl⟩

/-- Different valid WAL keys render to different byte keys. -/
theorem render_injective {a b : WalKey} (va : a.valid = true) (vb : b.valid = true)
    (same : a.render = b.render) : a = b := by
  have h := parse_render va
  rw [same, parse_render vb] at h
  exact (Option.some.inj h).symm

private theorem join_append_nonempty (a b : List Bytes) (ha : a ≠ []) (hb : b ≠ []) :
    SlashPath.join (a ++ b) = SlashPath.join a ++ [0x2F] ++ SlashPath.join b := by
  induction a with
  | nil => exact absurd rfl ha
  | cons x xs ih =>
    cases xs with
    | nil =>
      cases b with
      | nil => exact absurd rfl hb
      | cons y ys => simp [SlashPath.join]
    | cons x' xs' =>
      have hRest := ih (by simp)
      simp only [List.cons_append, SlashPath.join] at hRest ⊢
      rw [hRest]
      simp [List.append_assoc]

/-- Every WAL key renders strictly under its writer's prefix
`<domain>/wal/<writer>/`. -/
theorem render_under_writerPrefix (k : WalKey) :
    Store.bytesPrefix (walPrefix k.domain k.writer) k.render = true := by
  have hPreNe : domainParts k.domain ++ [walPart, k.writer] ≠ [] := by
    cases k.domain <;> simp [domainParts]
  have hRender : k.render = walPrefix k.domain k.writer ++ SlashPath.join k.relParts := by
    unfold WalKey.render WalKey.parts walPrefix
    rw [join_append_nonempty _ _ hPreNe (relParts_ne_nil k)]
  rw [hRender]
  exact Store.bytesPrefix_append _ _

/-- **True Prefix Disjointness of Writer Inboxes:** If a valid `WalKey` `k`
lies under writer prefix `walPrefix d₁ w₁`, then `d₁ = k.domain` and
`w₁ = k.writer`. Thus a writer confined to `<domain>/wal/<writer>/` can NEVER
match or mutate any key belonging to another domain or another writer. -/
theorem writer_inboxes_disjoint {d₁ : Domain} {w₁ : Bytes} {k : WalKey}
    (vd₁ : domainValid d₁ = true) (vw₁ : validUtf8Name w₁ = true)
    (vk : k.valid = true)
    (matched : Store.bytesPrefix (walPrefix d₁ w₁) k.render = true) :
    d₁ = k.domain ∧ w₁ = k.writer := by
  obtain ⟨rest₁, hEq₁⟩ := (Store.bytesPrefix_iff _ _).mp matched
  have hPreNe : domainParts k.domain ++ [walPart, k.writer] ≠ [] := by
    cases k.domain <;> simp [domainParts]
  have hEq₂ : k.render = walPrefix k.domain k.writer ++ SlashPath.join k.relParts := by
    unfold WalKey.render WalKey.parts walPrefix
    rw [join_append_nonempty _ _ hPreNe (relParts_ne_nil k)]
  have hDomK : domainValid k.domain = true := by
    cases k <;> simp only [WalKey.valid, Bool.and_eq_true] at vk <;> simp_all [WalKey.domain]
  have hWriK : validUtf8Name k.writer = true := by
    cases k <;> simp only [WalKey.valid, Bool.and_eq_true] at vk
    · exact validWriterName_utf8 vk.1.1.2
    · exact validWriterName_utf8 vk.1.1.2
    · exact validWriterName_utf8 vk.1.1.2
    · exact validWriterName_utf8 vk.1.2
  have hSame : walPrefix d₁ w₁ ++ rest₁ = walPrefix k.domain k.writer ++ SlashPath.join k.relParts :=
    hEq₁.symm.trans hEq₂
  have ⟨hd, hw, _⟩ := walPrefix_disjoint vd₁ hDomK vw₁ hWriK hSame
  exact ⟨hd, hw⟩

/-- WAL segment keys for one writer sort lexicographically in numeric `seq`
order. -/
theorem segment_seq_order {d : Domain} {w : Bytes} {s₁ s₂ : Nat}
    (hs₁ : s₁ < seqLimit) (hs₂ : s₂ < seqLimit) (lt : s₁ < s₂) :
    (WalKey.segment d w s₁).render < (WalKey.segment d w s₂).render := by
  have hPreNe : domainParts d ++ [walPart, w] ≠ [] := by
    cases d <;> simp [domainParts]
  have hEq : ∀ s, (WalKey.segment d w s).render =
      walPrefix d w ++ (seqText s ++ segmentSuffix) := by
    intro s
    unfold WalKey.render WalKey.parts WalKey.domain WalKey.writer WalKey.relParts walPrefix
    rw [join_append_nonempty _ _ hPreNe (by simp)]
    simp [SlashPath.join]
  rw [hEq, hEq]
  refine append_lt_append _ ?_
  refine append_lt_of_lt _ _ ((digits_length _ _).trans (digits_length _ _).symm) ?_
  exact (seq_order hs₁ hs₂).mpr lt

/-- No valid `WalKey` collides with any main-store `Format.Keys.Key`: the
`wal` subdirectory under `<domain>/` is disjoint from `STORE`, `PROBE`, `gc/`,
and `<domain>/packs/`. -/
theorem disjoint_from_main_store {wk : WalKey} {mk : Format.Keys.Key}
    (vw : wk.valid = true) (vm : mk.valid = true) :
    wk.render ≠ Format.Keys.render mk := by
  intro same
  have hSplitW : SlashPath.split wk.render = wk.parts :=
    SlashPath.split_join (parts_ne_nil wk) (parts_noSlash vw)
  have hSplitM : SlashPath.split (Format.Keys.render mk) = mk.parts :=
    Format.Keys.split_render vm
  have hParts : wk.parts = mk.parts := by rw [← hSplitW, same, hSplitM]
  unfold WalKey.parts at hParts
  rw [List.append_assoc] at hParts
  cases mk with
  | store =>
    simp only [Format.Keys.Key.parts] at hParts
    cases hD : wk.domain <;> simp [hD, domainParts] at hParts <;> exact absurd hParts.1 (by decide)
  | probe _ =>
    simp only [Format.Keys.Key.parts] at hParts
    cases hD : wk.domain <;> simp [hD, domainParts] at hParts <;> exact absurd hParts.1 (by decide)
  | lease =>
    simp only [Format.Keys.Key.parts] at hParts
    cases hD : wk.domain <;> simp [hD, domainParts] at hParts <;> exact absurd hParts.1 (by decide)
  | tombstone _ _ _ =>
    simp only [Format.Keys.Key.parts] at hParts
    cases hD : wk.domain <;> simp [hD, domainParts] at hParts <;> exact absurd hParts.1 (by decide)
  | walTombstone _ _ _ _ =>
    simp only [Format.Keys.Key.parts] at hParts
    cases hD : wk.domain <;> simp [hD, domainParts] at hParts <;> exact absurd hParts.1 (by decide)
  | metaTombstone _ _ =>
    simp only [Format.Keys.Key.parts] at hParts
    cases hD : wk.domain <;> simp [hD, domainParts] at hParts <;> exact absurd hParts.1 (by decide)
  | walQuarantine _ _ _ =>
    simp only [Format.Keys.Key.parts] at hParts
    cases hD : wk.domain <;> simp [hD, domainParts] at hParts <;> exact absurd hParts.1 (by decide)
  | pack d _ _ =>
    simp only [Format.Keys.Key.parts] at hParts
    have ⟨_, hTail⟩ := domainParts_append_inj hParts
    exact absurd (List.cons.inj hTail).1 (by decide)
  | index d _ _ =>
    simp only [Format.Keys.Key.parts] at hParts
    have ⟨_, hTail⟩ := domainParts_append_inj hParts
    exact absurd (List.cons.inj hTail).1 (by decide)

/-- No valid `WalKey` collides with any valid `Format.Keys.CatalogKey`:
`<domain>/wal/` is disjoint from `<domain>/{manifests,catalog,provenance,leases}/`. -/
theorem disjoint_from_catalog_key {wk : WalKey} {ck : Format.Keys.CatalogKey}
    (vw : wk.valid = true) (vc : ck.valid = true) :
    wk.render ≠ ck.render := by
  intro same
  have hSplitW : SlashPath.split wk.render = wk.parts :=
    SlashPath.split_join (parts_ne_nil wk) (parts_noSlash vw)
  have hSplitC : SlashPath.split ck.render = ck.parts :=
    Format.Keys.CatalogKey.split_render vc
  have hParts : wk.parts = ck.parts := by rw [← hSplitW, same, hSplitC]
  unfold WalKey.parts Format.Keys.CatalogKey.parts at hParts
  rw [List.append_assoc] at hParts
  cases ck with
  | globalRecall _ =>
    simp only [Format.Keys.CatalogKey.domain?, Format.Keys.CatalogKey.relParts] at hParts
    cases hD : wk.domain <;> simp [hD, domainParts] at hParts <;> exact absurd hParts.1 (by decide)
  | manifest _ _ _ | manifestLatest _ | hotcache _ _ | hotcacheShard _ _
  | packDir _ _ | snapshot _ _ _ | timestamp _ | endorsement _ _ _
  | «recall» _ _ | compactLease _ =>
    simp only [Format.Keys.CatalogKey.domain?, Format.Keys.CatalogKey.relParts] at hParts
    have ⟨_, hTail⟩ := domainParts_append_inj hParts
    exact absurd (List.cons.inj hTail).1 (by decide)

end Terrane.Wal
