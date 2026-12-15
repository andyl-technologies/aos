import Terrane.Format.Keys

/-!
# Listing keys by prefix

A program finds keys with LIST by prefix. This module names the prefixes
Terrane lists by and proves what each listing returns, so that a listing
never needs filtering afterwards and never leaks a key of another domain.
The key grammar is `Terrane.Format.Keys`; the definitions here live in the
same namespace.

```text
public/  |  private/<name>/        everything one domain owns (domainPrefix)
<domain>/packs/                    every pack and index       (packsPrefix)
gc/trash/                          every main-store tombstone (trashPrefix)
gc/trash-wal/                      every WAL delta tombstone  (walTrashPrefix)
gc/trash-meta/                     every metadata tombstone   (metaTrashPrefix)
gc/quarantine-wal/                 every WAL quarantine       (walQuarantinePrefix)
```

A prefix always ends in `/`, so it matches whole components only:
`private/a/` is not a prefix of any key of the domain `private/ab`. A
gateway that serves one domain lists and signs URLs under that domain's
prefix only. The collector's keys lie under `gc/`, outside every domain's
prefix, so listing or copying a domain never returns the collector's state.

## Theorems

* `listed_iff`: a key lies under a component prefix exactly when its
  components begin with that prefix's components.
* `list_domain`: a domain's prefix holds exactly that domain's packs and
  indexes.
* `list_packs`, `list_trash`, `list_walTrash`, `list_metaTrash`,
  `list_walQuarantine`: what each collector listing returns.
* `list_domain_catalog`, `list_manifests`, `list_hotcache`, `list_shards`,
  `list_packDir`, `list_snapshots`, `list_endorsements`, `list_leases`: what
  each catalog and provenance listing returns.
* `catalog_prefixes_disjoint_format_key`, `format_prefixes_disjoint_catalog_key`,
  `domain_prefix_union`: prefix disjointness and unified `<domain>/` partition.
-/

namespace Terrane.Format.Keys

open Terrane.Domains (Domain)

/-! ## Prefixes -/

/-- The text every key under the given leading components begins with: the
components joined with `/`, then one more `/`. -/
def listPrefix (front : List Bytes) : Bytes :=
  SlashPath.join front ++ [0x2F]

/-- The prefix of everything a domain owns: `public/` or `private/<name>/`. -/
def domainPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d)

/-- The prefix a collector lists to find every pack and index of a domain. -/
def packsPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d ++ [packsPart])

/-- The prefix a collector lists to find every tombstone: `gc/trash/`. -/
def trashPrefix : Bytes :=
  listPrefix [gcPart, trashPart]

/-- Joining two non-empty component lists puts one `/` between them. -/
theorem join_append : ∀ {front back : List Bytes}, front ≠ [] → back ≠ [] →
    SlashPath.join (front ++ back) = SlashPath.join front ++ 0x2F :: SlashPath.join back
  | [], _, ne, _ => absurd rfl ne
  | [_], [], _, ne => absurd rfl ne
  | [_], _ :: _, _, _ => rfl
  | first :: second :: rest, back, _, ne => by
    have tail := join_append (front := second :: rest) (List.cons_ne_nil _ _) ne
    simp only [List.cons_append] at tail ⊢
    simp only [SlashPath.join, tail, List.append_assoc, List.cons_append]

/-- Text that begins with slash-free components and a `/` splits into those
components and the split of the rest. -/
theorem split_join_append : ∀ {front : List Bytes} (tail : Bytes), front ≠ [] → NoSlash front →
    SlashPath.split (SlashPath.join front ++ 0x2F :: tail) = front ++ SlashPath.split tail
  | [], _, ne, _ => absurd rfl ne
  | [only], tail, _, clean => by
    simpa [SlashPath.join] using SlashPath.split_append tail (clean only List.mem_cons_self)
  | first :: second :: rest, tail, _, clean => by
    have inner := split_join_append (front := second :: rest) tail (List.cons_ne_nil _ _)
      fun c mem => clean c (List.mem_cons_of_mem _ mem)
    simp only [SlashPath.join, List.append_assoc, List.cons_append]
    rw [SlashPath.split_append _ (clean first List.mem_cons_self), inner]
    rfl

/-- A valid key's text begins with a component prefix exactly when its
components begin with the prefix's components and go on. A LIST by such a
prefix therefore returns the keys below those components and no others; in
particular `private/a/` never matches a key of `private/ab`. -/
theorem listed_iff {front : List Bytes} {key : Key} (valid : key.valid = true)
    (nonempty : front ≠ []) (clean : NoSlash front) :
    listPrefix front <+: render key ↔ ∃ back, back ≠ [] ∧ key.parts = front ++ back := by
  constructor
  · rintro ⟨tail, same⟩
    have split := congrArg SlashPath.split same
    rw [split_render valid, listPrefix, List.append_assoc, List.singleton_append,
      split_join_append tail nonempty clean] at split
    exact ⟨SlashPath.split tail, SlashPath.split_ne_nil tail, split.symm⟩
  · rintro ⟨back, more, parts⟩
    refine ⟨SlashPath.join back, ?_⟩
    rw [render, parts, join_append nonempty more, listPrefix, List.append_assoc,
      List.singleton_append]

/-- The keys whose components begin with a domain's path, and what follows
the path in each. -/
theorem split_domain {key : Key} {d : Domain} {tail : List Bytes}
    (parts : key.parts = domainParts d ++ tail) :
    (∃ id nonce, key = .pack d id nonce ∧
        tail = [packsPart, fan id, packStem id nonce ++ packSuffix]) ∨
      (∃ id nonce, key = .index d id nonce ∧
        tail = [packsPart, fan id, packStem id nonce ++ indexSuffix]) := by
  have outside : ∀ {first : Bytes} {rest : List Bytes}, first ≠ publicPart → first ≠ privatePart →
      first :: rest ≠ domainParts d ++ tail := fun notPublic notPrivate same =>
    (domainParts_head same).elim notPublic notPrivate
  cases key with
  | store => exact absurd parts (outside (by decide) (by decide))
  | probe nonce => exact absurd parts (outside (by decide) (by decide))
  | lease => exact absurd parts (outside (by decide) (by decide))
  | tombstone d' id nonce => exact absurd parts (outside (by decide) (by decide))
  | walTombstone d' writer id nonce => exact absurd parts (outside (by decide) (by decide))
  | metaTombstone d' id => exact absurd parts (outside (by decide) (by decide))
  | walQuarantine d' writer seq => exact absurd parts (outside (by decide) (by decide))
  | pack d' id nonce =>
    obtain ⟨rfl, rfl⟩ := domainParts_append_inj parts
    exact .inl ⟨id, nonce, rfl, rfl⟩
  | index d' id nonce =>
    obtain ⟨rfl, rfl⟩ := domainParts_append_inj parts
    exact .inr ⟨id, nonce, rfl, rfl⟩

/-- Listing with a domain's prefix returns that domain's packs and indexes,
and no key of any other domain or of the collector. -/
theorem list_domain {key : Key} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) : domainPrefix d <+: render key ↔ key.domain? = some d := by
  rw [domainPrefix, listed_iff valid (domainParts_ne_nil d) (domainParts_noSlash named)]
  constructor
  · rintro ⟨back, -, parts⟩
    rcases split_domain parts with ⟨_, _, rfl, -⟩ | ⟨_, _, rfl, -⟩ <;> rfl
  · intro owner
    cases key <;> simp only [Key.domain?, Option.some.injEq, reduceCtorEq] at owner <;> subst owner
    all_goals exact ⟨_, List.cons_ne_nil _ _, rfl⟩

/-- Listing with a domain's packs prefix returns exactly that domain's packs
and indexes. -/
theorem list_packs {key : Key} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) :
    packsPrefix d <+: render key ↔ ∃ id nonce, key = .pack d id nonce ∨ key = .index d id nonce := by
  have clean : NoSlash (domainParts d ++ [packsPart]) :=
    (domainParts_noSlash named).append (.cons (by decide) .nil)
  rw [packsPrefix, listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    rcases split_domain parts with ⟨id, nonce, rfl, -⟩ | ⟨id, nonce, rfl, -⟩
    · exact ⟨id, nonce, .inl rfl⟩
    · exact ⟨id, nonce, .inr rfl⟩
  · rintro ⟨id, nonce, rfl | rfl⟩
    · exact ⟨[fan id, packStem id nonce ++ packSuffix], List.cons_ne_nil _ _, by simp [Key.parts]⟩
    · exact ⟨[fan id, packStem id nonce ++ indexSuffix], List.cons_ne_nil _ _, by simp [Key.parts]⟩

/-- Listing with `gc/trash/` returns exactly the tombstones. -/
theorem list_trash {key : Key} (valid : key.valid = true) :
    trashPrefix <+: render key ↔ ∃ d id nonce, key = .tombstone d id nonce := by
  have clean : NoSlash [gcPart, trashPart] := .cons (by decide) (.cons (by decide) .nil)
  rw [trashPrefix, listed_iff valid (List.cons_ne_nil _ _) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    have notPublic : gcPart ≠ publicPart := by decide
    have notPrivate : gcPart ≠ privatePart := by decide
    have inDomain : ∀ (d : Domain) (rest : List Bytes),
        domainParts d ++ rest ≠ [gcPart, trashPart] ++ back := by
      intro d rest same
      exact (domainParts_head same.symm).elim notPublic notPrivate
    cases key with
    | store => exact absurd (List.cons.inj parts).1 (by decide)
    | probe nonce => exact absurd (List.cons.inj parts).1 (by decide)
    | lease => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | tombstone d id nonce => exact ⟨d, id, nonce, rfl⟩
    | walTombstone _ _ _ _ => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | metaTombstone _ _ => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | walQuarantine _ _ _ => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | pack d id nonce => exact absurd parts (inDomain d _)
    | index d id nonce => exact absurd parts (inDomain d _)
  · rintro ⟨d, id, nonce, rfl⟩
    exact ⟨domainParts d ++ [packStem id nonce], by simp, rfl⟩

/-- `gc/trash-wal/`: prefix for crashed-writer WAL delta-pack tombstones,
strictly disjoint from main-store `gc/trash/`. -/
def walTrashPrefix : Bytes :=
  listPrefix [gcPart, trashWalPart]

/-- Listing with `gc/trash-wal/` returns exactly the WAL delta-pack tombstones
and never collides with main-store `gc/trash/` tombstones. -/
theorem list_walTrash {key : Key} (valid : key.valid = true) :
    walTrashPrefix <+: render key ↔ ∃ d writer id nonce, key = .walTombstone d writer id nonce := by
  have clean : NoSlash [gcPart, trashWalPart] := .cons (by decide) (.cons (by decide) .nil)
  rw [walTrashPrefix, listed_iff valid (List.cons_ne_nil _ _) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    have notPublic : gcPart ≠ publicPart := by decide
    have notPrivate : gcPart ≠ privatePart := by decide
    have inDomain : ∀ (d : Domain) (rest : List Bytes),
        domainParts d ++ rest ≠ [gcPart, trashWalPart] ++ back := by
      intro d rest same
      exact (domainParts_head same.symm).elim notPublic notPrivate
    cases key with
    | store => exact absurd (List.cons.inj parts).1 (by decide)
    | probe nonce => exact absurd (List.cons.inj parts).1 (by decide)
    | lease => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | tombstone _ _ _ => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | walTombstone d writer id nonce => exact ⟨d, writer, id, nonce, rfl⟩
    | metaTombstone _ _ => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | walQuarantine _ _ _ => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | pack d id nonce => exact absurd parts (inDomain d _)
    | index d id nonce => exact absurd parts (inDomain d _)
  · rintro ⟨d, writer, id, nonce, rfl⟩
    exact ⟨domainParts d ++ [writer, packStem id nonce], by simp, rfl⟩

/-- `gc/trash-meta/`: prefix for two-phase catalog metadata tombstones
(`hotcache`, `shards`, `pack-dir`). -/
def metaTrashPrefix : Bytes :=
  listPrefix [gcPart, trashMetaPart]

/-- Listing with `gc/trash-meta/` returns exactly the catalog metadata
tombstones. -/
theorem list_metaTrash {key : Key} (valid : key.valid = true) :
    metaTrashPrefix <+: render key ↔ ∃ d id, key = .metaTombstone d id := by
  have clean : NoSlash [gcPart, trashMetaPart] := .cons (by decide) (.cons (by decide) .nil)
  rw [metaTrashPrefix, listed_iff valid (List.cons_ne_nil _ _) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    have notPublic : gcPart ≠ publicPart := by decide
    have notPrivate : gcPart ≠ privatePart := by decide
    have inDomain : ∀ (d : Domain) (rest : List Bytes),
        domainParts d ++ rest ≠ [gcPart, trashMetaPart] ++ back := by
      intro d rest same
      exact (domainParts_head same.symm).elim notPublic notPrivate
    cases key with
    | store => exact absurd (List.cons.inj parts).1 (by decide)
    | probe nonce => exact absurd (List.cons.inj parts).1 (by decide)
    | lease => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | tombstone _ _ _ => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | walTombstone _ _ _ _ => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | metaTombstone d id => exact ⟨d, id, rfl⟩
    | walQuarantine _ _ _ => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | pack d id nonce => exact absurd parts (inDomain d _)
    | index d id nonce => exact absurd parts (inDomain d _)
  · rintro ⟨d, id, rfl⟩
    exact ⟨domainParts d ++ [hexId id], by simp, rfl⟩

/-- `gc/quarantine-wal/`: prefix for quarantined stuck/corrupt WAL segment
markers. -/
def walQuarantinePrefix : Bytes :=
  listPrefix [gcPart, quarantineWalPart]

/-- Listing with `gc/quarantine-wal/` returns exactly the WAL quarantine
markers. -/
theorem list_walQuarantine {key : Key} (valid : key.valid = true) :
    walQuarantinePrefix <+: render key ↔ ∃ d writer seq, key = .walQuarantine d writer seq := by
  have clean : NoSlash [gcPart, quarantineWalPart] := .cons (by decide) (.cons (by decide) .nil)
  rw [walQuarantinePrefix, listed_iff valid (List.cons_ne_nil _ _) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    have notPublic : gcPart ≠ publicPart := by decide
    have notPrivate : gcPart ≠ privatePart := by decide
    have inDomain : ∀ (d : Domain) (rest : List Bytes),
        domainParts d ++ rest ≠ [gcPart, quarantineWalPart] ++ back := by
      intro d rest same
      exact (domainParts_head same.symm).elim notPublic notPrivate
    cases key with
    | store => exact absurd (List.cons.inj parts).1 (by decide)
    | probe nonce => exact absurd (List.cons.inj parts).1 (by decide)
    | lease => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | tombstone _ _ _ => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | walTombstone _ _ _ _ => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | metaTombstone _ _ => exact absurd (List.cons.inj (List.cons.inj parts).2).1 (by decide)
    | walQuarantine d writer seq => exact ⟨d, writer, seq, rfl⟩
    | pack d id nonce => exact absurd parts (inDomain d _)
    | index d id nonce => exact absurd parts (inDomain d _)
  · rintro ⟨d, writer, seq, rfl⟩
    exact ⟨domainParts d ++ [writer, seqText seq], by simp, rfl⟩

/-! ## Catalog, Provenance & Per-Domain Lease Listing Prefixes -/

/-- `<domain>/catalog/hotcache/`: every bundled Hotcache of a domain. -/
def hotcachePrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d ++ [catalogPart, hotcachePart])

/-- `<domain>/catalog/shards/`: every external multimap shard of a domain. -/
def shardsPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d ++ [catalogPart, shardsPart])

/-- `<domain>/catalog/pack-dir/`: every consolidated pack-dir node of a domain. -/
def packDirPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d ++ [catalogPart, packDirPart])

/-- `<domain>/provenance/snapshots/`: every signed Snapshot of a domain. -/
def snapshotsPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d ++ [provenancePart, snapshotsPart])

/-- `<domain>/provenance/endorsements/<target64>/`: every signed Endorsement
targeting `target` in domain `d`. -/
def endorsementsPrefix (d : Domain) (target : Digest) : Bytes :=
  listPrefix (domainParts d ++ [provenancePart, endorsementsPart, hexId target])

/-- `<domain>/provenance/recalls/`: every recall / revocation record in domain `d`. -/
def recallsPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d ++ [provenancePart, recallsPart])

/-- `provenance/recalls/`: every store-wide global recall / revocation record. -/
def globalRecallsPrefix : Bytes :=
  listPrefix [provenancePart, recallsPart]

/-- `<domain>/leases/`: every per-domain maintenance lease of a domain. -/
def leasesPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d ++ [leasesPart])

private theorem catalogKey_domain_parts_inj {key : CatalogKey} {d : Domain} {rest : List Bytes}
    (h : key.parts = domainParts d ++ rest) :
    key.domain? = some d ∧ key.relParts = rest := by
  unfold CatalogKey.parts at h
  cases hDom : key.domain? with
  | none =>
    cases key <;> simp only [CatalogKey.domain?] at hDom <;> try cases hDom
    simp only [CatalogKey.domain?, CatalogKey.relParts] at h
    exact False.elim ((domainParts_head h).elim (by decide) (by decide))
  | some d' =>
    rw [hDom] at h
    obtain ⟨rfl, hRel⟩ := domainParts_append_inj h
    exact ⟨rfl, hRel⟩

/-- A valid `CatalogKey`'s text begins with a component prefix iff its
components begin with that prefix's components and continue. -/
theorem CatalogKey.listed_iff {front : List Bytes} {key : CatalogKey} (valid : key.valid = true)
    (nonempty : front ≠ []) (clean : NoSlash front) :
    listPrefix front <+: key.render ↔ ∃ back, back ≠ [] ∧ key.parts = front ++ back := by
  constructor
  · rintro ⟨tail, same⟩
    have split := congrArg SlashPath.split same
    rw [CatalogKey.split_render valid, listPrefix, List.append_assoc, List.singleton_append,
      split_join_append tail nonempty clean] at split
    exact ⟨SlashPath.split tail, SlashPath.split_ne_nil tail, split.symm⟩
  · rintro ⟨back, more, parts⟩
    refine ⟨SlashPath.join back, ?_⟩
    rw [CatalogKey.render, parts, join_append nonempty more, listPrefix, List.append_assoc,
      List.singleton_append]

/-- Listing with a domain's prefix returns exactly that domain's `CatalogKey`s
and no `CatalogKey` of any other domain or store-wide `globalRecall`. -/
theorem list_domain_catalog {key : CatalogKey} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) :
    domainPrefix d <+: key.render ↔ key.domain? = some d := by
  rw [domainPrefix, CatalogKey.listed_iff valid (domainParts_ne_nil d) (domainParts_noSlash named)]
  constructor
  · rintro ⟨back, -, parts⟩
    exact (catalogKey_domain_parts_inj parts).1
  · intro owner
    exact ⟨key.relParts, CatalogKey.relParts_ne_nil key, by simp [CatalogKey.parts, owner]⟩

/-- Listing with `<domain>/manifests/` returns exactly that domain's numbered
manifests and `_latest` hint. -/
theorem list_manifests {key : CatalogKey} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) :
    manifestsPrefix d <+: key.render ↔
      (∃ epoch seq, key = .manifest d epoch seq) ∨ key = .manifestLatest d := by
  have hPre : manifestsPrefix d = listPrefix (domainParts d ++ [manifestsPart]) := rfl
  have clean : NoSlash (domainParts d ++ [manifestsPart]) :=
    (domainParts_noSlash named).append (.cons (by decide) .nil)
  rw [hPre, CatalogKey.listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    obtain ⟨hd, hRel⟩ := catalogKey_domain_parts_inj parts
    cases key <;> simp only [CatalogKey.domain?, Option.some.injEq] at hd <;>
      try cases hd
    all_goals simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
    · exact .inl ⟨_, _, rfl⟩
    · exact .inr rfl
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
  · rintro (⟨epoch, seq, rfl⟩ | rfl)
    · exact ⟨[seqText epoch ++ [0x2D] ++ seqText seq ++ manifestSuffix], by simp,
        by simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts]⟩
    · exact ⟨[latestPart], by simp,
        by simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts]⟩

/-- Listing with `<domain>/catalog/hotcache/` returns exactly that domain's Hotcaches. -/
theorem list_hotcache {key : CatalogKey} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) :
    hotcachePrefix d <+: key.render ↔ ∃ dig, key = .hotcache d dig := by
  have clean : NoSlash (domainParts d ++ [catalogPart, hotcachePart]) :=
    (domainParts_noSlash named).append (.cons (by decide) (.cons (by decide) .nil))
  rw [hotcachePrefix, CatalogKey.listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    obtain ⟨hd, hRel⟩ := catalogKey_domain_parts_inj parts
    cases key <;> simp only [CatalogKey.domain?, Option.some.injEq] at hd <;>
      try cases hd
    all_goals simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact ⟨_, rfl⟩
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
  · rintro ⟨dig, rfl⟩
    exact ⟨[hexId dig ++ cborSuffix], by simp,
      by simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts]⟩

/-- Listing with `<domain>/catalog/shards/` returns exactly that domain's external shards. -/
theorem list_shards {key : CatalogKey} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) :
    shardsPrefix d <+: key.render ↔ ∃ nid, key = .hotcacheShard d nid := by
  have clean : NoSlash (domainParts d ++ [catalogPart, shardsPart]) :=
    (domainParts_noSlash named).append (.cons (by decide) (.cons (by decide) .nil))
  rw [shardsPrefix, CatalogKey.listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    obtain ⟨hd, hRel⟩ := catalogKey_domain_parts_inj parts
    cases key <;> simp only [CatalogKey.domain?, Option.some.injEq] at hd <;>
      try cases hd
    all_goals simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact ⟨_, rfl⟩
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
  · rintro ⟨nid, rfl⟩
    exact ⟨[hexId nid ++ cborSuffix], by simp,
      by simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts]⟩

/-- Listing with `<domain>/catalog/pack-dir/` returns exactly that domain's pack-dir nodes. -/
theorem list_packDir {key : CatalogKey} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) :
    packDirPrefix d <+: key.render ↔ ∃ nid, key = .packDir d nid := by
  have clean : NoSlash (domainParts d ++ [catalogPart, packDirPart]) :=
    (domainParts_noSlash named).append (.cons (by decide) (.cons (by decide) .nil))
  rw [packDirPrefix, CatalogKey.listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    obtain ⟨hd, hRel⟩ := catalogKey_domain_parts_inj parts
    cases key <;> simp only [CatalogKey.domain?, Option.some.injEq] at hd <;>
      try cases hd
    all_goals simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact ⟨_, rfl⟩
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
  · rintro ⟨nid, rfl⟩
    exact ⟨[hexId nid ++ cborSuffix], by simp,
      by simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts]⟩

/-- Listing with `<domain>/provenance/snapshots/` returns exactly that domain's Snapshots. -/
theorem list_snapshots {key : CatalogKey} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) :
    snapshotsPrefix d <+: key.render ↔ ∃ epoch seq, key = .snapshot d epoch seq := by
  have clean : NoSlash (domainParts d ++ [provenancePart, snapshotsPart]) :=
    (domainParts_noSlash named).append (.cons (by decide) (.cons (by decide) .nil))
  rw [snapshotsPrefix, CatalogKey.listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    obtain ⟨hd, hRel⟩ := catalogKey_domain_parts_inj parts
    cases key <;> simp only [CatalogKey.domain?, Option.some.injEq] at hd <;>
      try cases hd
    all_goals simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact ⟨_, _, rfl⟩
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.1 (by decide)
  · rintro ⟨epoch, seq, rfl⟩
    exact ⟨[seqText epoch ++ [0x2D] ++ seqText seq ++ cborSuffix], by simp,
      by simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts]⟩

/-- Listing with `<domain>/provenance/endorsements/<target64>/` returns exactly
the endorsements targeting `target` in domain `d`. -/
theorem list_endorsements {key : CatalogKey} {d : Domain} {target : Digest}
    (valid : key.valid = true) (named : domainValid d = true) (htLen : target.bytes.length = 32) :
    endorsementsPrefix d target <+: key.render ↔ ∃ id, key = .endorsement d target id := by
  have clean : NoSlash (domainParts d ++ [provenancePart, endorsementsPart, hexId target]) :=
    (domainParts_noSlash named).append
      (.cons (by decide) (.cons (by decide) (.cons (hexEncode_no_slash target.bytes) .nil)))
  rw [endorsementsPrefix, CatalogKey.listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    obtain ⟨hd, hRel⟩ := catalogKey_domain_parts_inj parts
    cases key <;> simp only [CatalogKey.domain?, Option.some.injEq] at hd <;>
      try cases hd
    all_goals simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · rename_i t' id
      have htEq : t' = target := by
        have hDec := congrArg Ident.hexDecode hRel.2.2.1
        simp only [hexId, Ident.hexDecode_hexEncode, Option.some.injEq] at hDec
        cases t'; cases target; exact congrArg Digest.mk hDec
      subst htEq
      exact ⟨id, rfl⟩
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.1 (by decide)
  · rintro ⟨id, rfl⟩
    exact ⟨[hexId id ++ cborSuffix], by simp,
      by simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts]⟩

/-- Listing with `<domain>/provenance/recalls/` returns exactly that domain's Recalls. -/
theorem list_recalls {key : CatalogKey} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) :
    recallsPrefix d <+: key.render ↔ ∃ id, key = .recall d id := by
  have clean : NoSlash (domainParts d ++ [provenancePart, recallsPart]) :=
    (domainParts_noSlash named).append (.cons (by decide) (.cons (by decide) .nil))
  rw [recallsPrefix, CatalogKey.listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    obtain ⟨hd, hRel⟩ := catalogKey_domain_parts_inj parts
    cases key <;> simp only [CatalogKey.domain?, Option.some.injEq] at hd <;>
      try cases hd
    all_goals simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact ⟨_, rfl⟩
    · exact absurd hRel.1 (by decide)
  · rintro ⟨id, rfl⟩
    exact ⟨[hexId id ++ cborSuffix], by simp,
      by simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts]⟩

/-- Listing with `provenance/recalls/` returns exactly store-wide `globalRecall` keys. -/
theorem list_globalRecalls {key : CatalogKey} (valid : key.valid = true) :
    globalRecallsPrefix <+: key.render ↔ ∃ id, key = .globalRecall id := by
  have clean : NoSlash [provenancePart, recallsPart] :=
    .cons (by decide) (.cons (by decide) .nil)
  rw [globalRecallsPrefix, CatalogKey.listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    cases key with
    | globalRecall id => exact ⟨id, rfl⟩
    | manifest d _ _ | manifestLatest d | hotcache d _ | hotcacheShard d _
    | packDir d _ | snapshot d _ | timestamp d | endorsement d _ _
    | «recall» d _ | compactLease d =>
      exfalso
      simp only [CatalogKey.parts, CatalogKey.domain?] at parts
      exact (domainParts_head parts.symm).elim (by decide) (by decide)
  · rintro ⟨id, rfl⟩
    exact ⟨[hexId id ++ cborSuffix], by simp,
      by simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts]⟩

/-- Listing with `<domain>/leases/` returns exactly `<domain>/leases/compact`. -/
theorem list_leases {key : CatalogKey} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) :
    leasesPrefix d <+: key.render ↔ key = .compactLease d := by
  have clean : NoSlash (domainParts d ++ [leasesPart]) :=
    (domainParts_noSlash named).append (.cons (by decide) .nil)
  rw [leasesPrefix, CatalogKey.listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    obtain ⟨hd, hRel⟩ := catalogKey_domain_parts_inj parts
    cases key <;> simp only [CatalogKey.domain?, Option.some.injEq] at hd <;>
      try cases hd
    all_goals simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · rfl
  · rintro rfl
    exact ⟨[compactPart], by simp,
      by simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts]⟩

/-- None of the catalog, provenance, endorsement, recall, global-recall, or
per-domain lease prefixes ever match any main-store `Format.Keys.Key`. -/
theorem catalog_prefixes_disjoint_format_key {k : Key} {d : Domain} {target : Digest}
    (valid : k.valid = true) (named : domainValid d = true) :
    ¬ (manifestsPrefix d <+: render k) ∧
    ¬ (hotcachePrefix d <+: render k) ∧
    ¬ (shardsPrefix d <+: render k) ∧
    ¬ (packDirPrefix d <+: render k) ∧
    ¬ (snapshotsPrefix d <+: render k) ∧
    ¬ (endorsementsPrefix d target <+: render k) ∧
    ¬ (recallsPrefix d <+: render k) ∧
    ¬ (globalRecallsPrefix <+: render k) ∧
    ¬ (leasesPrefix d <+: render k) := by
  have check : ∀ (sub : Bytes) (rest : List Bytes),
      sub ≠ packsPart → (0x2F : UInt8) ∉ sub → NoSlash rest →
      ¬ (listPrefix (domainParts d ++ sub :: rest) <+: render k) := by
    intro sub rest hP hNs hRest hPref
    have clean : NoSlash (domainParts d ++ sub :: rest) :=
      (domainParts_noSlash named).append (.cons hNs hRest)
    obtain ⟨back, -, parts⟩ := (listed_iff valid (by simp) clean).mp hPref
    rw [List.append_assoc] at parts
    rcases split_domain parts with ⟨_, _, _, tail⟩ | ⟨_, _, _, tail⟩
    · exact hP (List.cons.inj tail).1
    · exact hP (List.cons.inj tail).1
  have checkGlobal : ¬ (globalRecallsPrefix <+: render k) := by
    intro hPref
    have clean : NoSlash [provenancePart, recallsPart] := .cons (by decide) (.cons (by decide) .nil)
    obtain ⟨back, -, parts⟩ := (listed_iff valid (by simp) clean).mp hPref
    cases k with
    | store | probe _ | lease | tombstone _ _ _ | walTombstone _ _ _ _
    | metaTombstone _ _ | walQuarantine _ _ _ =>
      simp only [Key.parts, List.cons_append, List.nil_append, List.cons.injEq] at parts
      exact absurd parts.1 (by decide)
    | pack dom _ _ | index dom _ _ =>
      cases dom <;> simp only [Key.parts, domainParts, List.cons_append, List.nil_append,
        List.cons.injEq] at parts <;> exact absurd parts.1 (by decide)
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, checkGlobal, ?_⟩
  · exact check manifestsPart [] (by decide) (by decide) .nil
  · exact check catalogPart [hotcachePart] (by decide) (by decide) (.cons (by decide) .nil)
  · exact check catalogPart [shardsPart] (by decide) (by decide) (.cons (by decide) .nil)
  · exact check catalogPart [packDirPart] (by decide) (by decide) (.cons (by decide) .nil)
  · exact check provenancePart [snapshotsPart] (by decide) (by decide) (.cons (by decide) .nil)
  · exact check provenancePart [endorsementsPart, hexId target] (by decide) (by decide)
      (.cons (by decide) (.cons (hexEncode_no_slash target.bytes) .nil))
  · exact check provenancePart [recallsPart] (by decide) (by decide) (.cons (by decide) .nil)
  · exact check leasesPart [] (by decide) (by decide) .nil

/-- Reverse prefix-disjointness direction: none of the main-store listing
prefixes (`packsPrefix`, `trashPrefix`, `walTrashPrefix`, `metaTrashPrefix`,
`walQuarantinePrefix`) ever match any valid `CatalogKey`. -/
theorem format_prefixes_disjoint_catalog_key {ck : CatalogKey} {d : Domain}
    (valid : ck.valid = true) (named : domainValid d = true) :
    ¬ (packsPrefix d <+: ck.render) ∧
    ¬ (trashPrefix <+: ck.render) ∧
    ¬ (walTrashPrefix <+: ck.render) ∧
    ¬ (metaTrashPrefix <+: ck.render) ∧
    ¬ (walQuarantinePrefix <+: ck.render) := by
  have checkDom : ∀ (sub : Bytes) (rest : List Bytes),
      sub ≠ manifestsPart → sub ≠ catalogPart → sub ≠ provenancePart → sub ≠ leasesPart →
      (0x2F : UInt8) ∉ sub → NoSlash rest →
      ¬ (listPrefix (domainParts d ++ sub :: rest) <+: ck.render) := by
    intro sub rest hM hC hP hL hNs hRest hPref
    have clean : NoSlash (domainParts d ++ sub :: rest) :=
      (domainParts_noSlash named).append (.cons hNs hRest)
    obtain ⟨back, -, parts⟩ := (CatalogKey.listed_iff valid (by simp) clean).mp hPref
    rw [List.append_assoc] at parts
    obtain ⟨hd, hRel⟩ := catalogKey_domain_parts_inj parts
    cases ck <;> simp only [CatalogKey.domain?, Option.some.injEq] at hd <;>
      try cases hd
    all_goals simp only [CatalogKey.relParts, List.cons_append, List.cons.injEq] at hRel
    · exact hM hRel.1.symm
    · exact hM hRel.1.symm
    · exact hC hRel.1.symm
    · exact hC hRel.1.symm
    · exact hC hRel.1.symm
    · exact hP hRel.1.symm
    · exact hP hRel.1.symm
    · exact hP hRel.1.symm
    · exact hP hRel.1.symm
    · exact hL hRel.1.symm
  have checkGc : ∀ (sub : Bytes), (0x2F : UInt8) ∉ sub →
      ¬ (listPrefix [gcPart, sub] <+: ck.render) := by
    intro sub hNs hPref
    have clean : NoSlash [gcPart, sub] := .cons (by decide) (.cons hNs .nil)
    obtain ⟨back, -, parts⟩ := (CatalogKey.listed_iff valid (by simp) clean).mp hPref
    cases ck with
    | globalRecall _ =>
      simp [CatalogKey.parts, CatalogKey.domain?, CatalogKey.relParts] at parts
      exact absurd parts.1 (by decide)
    | manifest _ _ _ | manifestLatest _ | hotcache _ _ | hotcacheShard _ _
    | packDir _ _ | snapshot _ _ | timestamp _ | endorsement _ _ _
    | «recall» _ _ | compactLease _ =>
      simp only [CatalogKey.parts, CatalogKey.domain?] at parts
      exact (domainParts_head parts.symm).elim (by decide) (by decide)
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · exact checkDom packsPart [] (by decide) (by decide) (by decide) (by decide) (by decide) .nil
  · exact checkGc trashPart (by decide)
  · exact checkGc trashWalPart (by decide)
  · exact checkGc trashMetaPart (by decide)
  · exact checkGc quarantineWalPart (by decide)

/-- Unified `<domain>/` partition across `Format.Keys.Key` and `CatalogKey`:
a valid key in either family lies under `domainPrefix d` iff it belongs to
domain `d` (either a main-store `pack`/`index` or a domain-scoped `CatalogKey`
under `manifests/`/`catalog/`/`provenance/`/`leases/`). -/
theorem domain_prefix_union {d : Domain} (named : domainValid d = true) :
    (∀ k : Key, k.valid = true → (domainPrefix d <+: render k ↔ k.domain? = some d)) ∧
    (∀ ck : CatalogKey, ck.valid = true → (domainPrefix d <+: ck.render ↔ ck.domain? = some d)) :=
  ⟨fun _ vk => list_domain vk named, fun _ vck => list_domain_catalog vck named⟩

end Terrane.Format.Keys
