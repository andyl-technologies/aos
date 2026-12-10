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
<domain>/refs/                     every ref of a domain      (refsPrefix)
<domain>/packs/                    every pack and index       (packsPrefix)
<domain>/logs/<ref>/               a ref's log entries        (logsPrefix; filter out `/` in remainder)
gc/trash/                          every tombstone            (trashPrefix)
```

A prefix always ends in `/`, so it matches whole components only:
`private/a/` is not a prefix of any key of the domain `private/ab`. A
gateway that serves one domain lists and signs URLs under that domain's
prefix only. The collector's keys lie under `gc/`, outside every domain's
prefix, so listing or copying a domain never returns the collector's state.

Because ref names can nest (for example `heads/a` and `heads/a/b`), an
unfiltered LIST by `logsPrefix d name` returns log entries of `name` and of
any ref whose path extends `name` (`list_logs_unfiltered`). Restricting the
listing to keys whose remainder after `logsPrefix d name` contains no `/`
(using S3 `delimiter = "/"` or client-side filtering) yields exactly the log
entries of `name` (`list_logs`).

## Theorems

* `listed_iff`: a key lies under a component prefix exactly when its
  components begin with that prefix's components.
* `list_domain`: a domain's prefix holds exactly that domain's packs,
  indexes, refs, and logs.
* `list_refs`, `list_packs`, `list_trash`: what each collector listing
  returns.
* `list_logs`, `list_logs_unfiltered`: filtering `<domain>/logs/<ref>/` by
  no `/` in the remainder returns exactly that ref's log entries and avoids
  prefix collisions between `heads/a` and `heads/a/b`.
* `log_order`: the log keys of one ref sort as text in the order of their
  sequence numbers, so a LIST returns them oldest first.
-/

namespace Terrane.Format.Keys

open Terrane.Domains (Domain)

/-! ## Prefixes -/

/-- The text every key under the given leading components begins with: the
components joined with `/`, then one more `/`. -/
def listPrefix (front : List Bytes) : Bytes :=
  Refs.join front ++ [0x2F]

/-- The prefix of everything a domain owns: `public/` or `private/<name>/`. -/
def domainPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d)

/-- The prefix a collector lists to find every ref of a domain. -/
def refsPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d ++ [refsPart])

/-- The prefix a collector lists to find every pack and index of a domain. -/
def packsPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d ++ [packsPart])

/-- The prefix a caller lists to find the log entries of one ref:
`<domain>/logs/<ref>/`. Because ref names can nest (e.g., `heads/a` and
`heads/a/b`), callers MUST pass delimiter `/` or filter out keys whose
remainder after this prefix contains `/`. -/
def logsPrefix (d : Domain) (name : Refs.Name) : Bytes :=
  listPrefix (domainParts d ++ logsPart :: nameParts name)

/-- The prefix a collector lists to find every tombstone: `gc/trash/`. -/
def trashPrefix : Bytes :=
  listPrefix [gcPart, trashPart]

/-- Joining two non-empty component lists puts one `/` between them. -/
theorem join_append : ∀ {front back : List Bytes}, front ≠ [] → back ≠ [] →
    Refs.join (front ++ back) = Refs.join front ++ 0x2F :: Refs.join back
  | [], _, ne, _ => absurd rfl ne
  | [_], [], _, ne => absurd rfl ne
  | [_], _ :: _, _, _ => rfl
  | first :: second :: rest, back, _, ne => by
    have tail := join_append (front := second :: rest) (List.cons_ne_nil _ _) ne
    simp only [List.cons_append] at tail ⊢
    simp only [Refs.join, tail, List.append_assoc, List.cons_append]

/-- Text that begins with slash-free components and a `/` splits into those
components and the split of the rest. -/
theorem split_join_append : ∀ {front : List Bytes} (tail : Bytes), front ≠ [] → NoSlash front →
    Refs.split (Refs.join front ++ 0x2F :: tail) = front ++ Refs.split tail
  | [], _, ne, _ => absurd rfl ne
  | [only], tail, _, clean => by
    simpa [Refs.join] using Refs.split_append tail (clean only List.mem_cons_self)
  | first :: second :: rest, tail, _, clean => by
    have inner := split_join_append (front := second :: rest) tail (List.cons_ne_nil _ _)
      fun c mem => clean c (List.mem_cons_of_mem _ mem)
    simp only [Refs.join, List.append_assoc, List.cons_append]
    rw [Refs.split_append _ (clean first List.mem_cons_self), inner]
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
    have split := congrArg Refs.split same
    rw [split_render valid, listPrefix, List.append_assoc, List.singleton_append,
      split_join_append tail nonempty clean] at split
    exact ⟨Refs.split tail, Refs.split_ne_nil tail, split.symm⟩
  · rintro ⟨back, more, parts⟩
    refine ⟨Refs.join back, ?_⟩
    rw [render, parts, join_append nonempty more, listPrefix, List.append_assoc,
      List.singleton_append]

/-- The keys whose components begin with a domain's path, and what follows
the path in each. -/
theorem split_domain {key : Key} {d : Domain} {tail : List Bytes}
    (parts : key.parts = domainParts d ++ tail) :
    (∃ id nonce, key = .pack d id nonce ∧
        tail = [packsPart, fan id, packStem id nonce ++ packSuffix]) ∨
      (∃ id nonce, key = .index d id nonce ∧
        tail = [packsPart, fan id, packStem id nonce ++ indexSuffix]) ∨
      (∃ name, key = .ref d name ∧ tail = refsPart :: nameParts name) ∨
      (∃ name seq, key = .log d name seq ∧
        tail = logsPart :: (nameParts name ++ [seqText seq])) := by
  have outside : ∀ {first : Bytes} {rest : List Bytes}, first ≠ publicPart → first ≠ privatePart →
      first :: rest ≠ domainParts d ++ tail := fun notPublic notPrivate same =>
    (domainParts_head same).elim notPublic notPrivate
  cases key with
  | store => exact absurd parts (outside (by decide) (by decide))
  | probe nonce => exact absurd parts (outside (by decide) (by decide))
  | lease => exact absurd parts (outside (by decide) (by decide))
  | tombstone d' id nonce => exact absurd parts (outside (by decide) (by decide))
  | walTombstone d' writer id nonce => exact absurd parts (outside (by decide) (by decide))
  | pack d' id nonce =>
    obtain ⟨rfl, rfl⟩ := domainParts_append_inj parts
    exact .inl ⟨id, nonce, rfl, rfl⟩
  | index d' id nonce =>
    obtain ⟨rfl, rfl⟩ := domainParts_append_inj parts
    exact .inr (.inl ⟨id, nonce, rfl, rfl⟩)
  | ref d' name =>
    obtain ⟨rfl, rfl⟩ := domainParts_append_inj parts
    exact .inr (.inr (.inl ⟨name, rfl, rfl⟩))
  | log d' name seq =>
    obtain ⟨rfl, rfl⟩ := domainParts_append_inj parts
    exact .inr (.inr (.inr ⟨name, seq, rfl, rfl⟩))

/-- Listing with a domain's prefix returns that domain's packs, indexes,
refs, and log entries, and no key of any other domain or of the collector. -/
theorem list_domain {key : Key} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) : domainPrefix d <+: render key ↔ key.domain? = some d := by
  rw [domainPrefix, listed_iff valid (domainParts_ne_nil d) (domainParts_noSlash named)]
  constructor
  · rintro ⟨back, -, parts⟩
    rcases split_domain parts with
      ⟨_, _, rfl, -⟩ | ⟨_, _, rfl, -⟩ | ⟨_, rfl, -⟩ | ⟨_, _, rfl, -⟩ <;> rfl
  · intro owner
    cases key <;> simp only [Key.domain?, Option.some.injEq, reduceCtorEq] at owner <;> subst owner
    all_goals exact ⟨_, List.cons_ne_nil _ _, rfl⟩

/-- Listing with a domain's refs prefix returns exactly that domain's refs. -/
theorem list_refs {key : Key} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) : refsPrefix d <+: render key ↔ ∃ name, key = .ref d name := by
  have clean : NoSlash (domainParts d ++ [refsPart]) :=
    (domainParts_noSlash named).append (.cons (by decide) .nil)
  rw [refsPrefix, listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    rcases split_domain parts with
      ⟨_, _, -, tail⟩ | ⟨_, _, -, tail⟩ | ⟨name, rfl, -⟩ | ⟨_, _, -, tail⟩
    · exact absurd (List.cons.inj tail).1 (by decide)
    · exact absurd (List.cons.inj tail).1 (by decide)
    · exact ⟨name, rfl⟩
    · exact absurd (List.cons.inj tail).1 (by decide)
  · rintro ⟨name, rfl⟩
    exact ⟨nameParts name, List.cons_ne_nil _ _, by simp [Key.parts]⟩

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
    rcases split_domain parts with
      ⟨id, nonce, rfl, -⟩ | ⟨id, nonce, rfl, -⟩ | ⟨_, -, tail⟩ | ⟨_, _, -, tail⟩
    · exact ⟨id, nonce, .inl rfl⟩
    · exact ⟨id, nonce, .inr rfl⟩
    · exact absurd (List.cons.inj tail).1 (by decide)
    · exact absurd (List.cons.inj tail).1 (by decide)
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
    | pack d id nonce => exact absurd parts (inDomain d _)
    | index d id nonce => exact absurd parts (inDomain d _)
    | ref d name => exact absurd parts (inDomain d _)
    | log d name seq => exact absurd parts (inDomain d _)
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
    | pack d id nonce => exact absurd parts (inDomain d _)
    | index d id nonce => exact absurd parts (inDomain d _)
    | ref d name => exact absurd parts (inDomain d _)
    | log d name seq => exact absurd parts (inDomain d _)
  · rintro ⟨d, writer, id, nonce, rfl⟩
    exact ⟨domainParts d ++ [writer, packStem id nonce], by simp, rfl⟩

/-- Without filtering out `/` in the remainder, `logsPrefix d name` matches
the log entries of `name` and of every ref whose path extends `name` (such
as `heads/a/b` under `heads/a`). -/
theorem list_logs_unfiltered {key : Key} {d : Domain} {name : Refs.Name}
    (valid : key.valid = true) (named : domainValid d = true) (refOk : name.valid = true) :
    logsPrefix d name <+: render key ↔
      ∃ name' seq, key = .log d name' seq ∧ name'.space = name.space ∧ name.path <+: name'.path := by
  have clean : NoSlash (domainParts d ++ logsPart :: nameParts name) :=
    (domainParts_noSlash named).append (.cons (by decide) (nameParts_noSlash refOk))
  rw [logsPrefix, listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, nonempty, parts⟩
    rw [List.append_assoc] at parts
    rcases split_domain parts with
      ⟨_, _, -, tail⟩ | ⟨_, _, -, tail⟩ | ⟨_, -, tail⟩ | ⟨name', seq, rfl, tail⟩
    · exact absurd (List.cons.inj tail).1 (by decide)
    · exact absurd (List.cons.inj tail).1 (by decide)
    · exact absurd (List.cons.inj tail).1 (by decide)
    · simp only [List.cons_append, List.cons.injEq] at tail
      have body := tail.2
      simp only [nameParts, List.cons_append, List.cons.injEq] at body
      have spaceEq : name'.space = name.space := by
        have parsed := congrArg Refs.Space.parse body.1.symm
        simpa [Refs.Space.parse_text] using parsed
      have pathPref : name.path <+: name'.path := by
        cases hback : back.reverse with
        | nil =>
          have : back = [] := List.reverse_eq_nil_iff.mp hback
          exact absurd this nonempty
        | cons last initRev =>
          have hsplit : back = initRev.reverse ++ [last] := by
            simpa using congrArg List.reverse hback
          have eq : name'.path ++ [seqText seq] = (name.path ++ initRev.reverse) ++ [last] := by
            simpa [hsplit, List.append_assoc] using body.2.symm
          have leftEq := (List.append_inj_left' eq (by simp)).symm
          exact ⟨initRev.reverse, leftEq⟩
      exact ⟨name', seq, rfl, spaceEq, pathPref⟩
  · rintro ⟨name', seq, rfl, spaceEq, ⟨extra, pathEq⟩⟩
    refine ⟨extra ++ [seqText seq], by simp, ?_⟩
    simp [Key.parts, nameParts, spaceEq, ← pathEq, List.append_assoc]

/-- Listing with `logsPrefix d name` and restricting to keys whose remainder
after the prefix holds no `/` (as S3 LIST with `delimiter = "/"` or
client-side filtering does) returns exactly the log entries of `name`,
avoiding prefix collisions between nested ref names such as `heads/a` and
`heads/a/b`. -/
theorem list_logs {key : Key} {d : Domain} {name : Refs.Name}
    (valid : key.valid = true) (named : domainValid d = true) (refOk : name.valid = true) :
    (∃ tail, render key = logsPrefix d name ++ tail ∧ (0x2F : UInt8) ∉ tail) ↔
      ∃ seq, key = .log d name seq := by
  have clean : NoSlash (domainParts d ++ logsPart :: nameParts name) :=
    (domainParts_noSlash named).append (.cons (by decide) (nameParts_noSlash refOk))
  constructor
  · rintro ⟨tail, eq, noSlash⟩
    have split := congrArg Refs.split eq
    rw [split_render valid, logsPrefix, listPrefix, List.append_assoc, List.singleton_append,
      split_join_append tail (by simp) clean, Refs.split_of_no_slash noSlash,
      List.append_assoc] at split
    rcases split_domain split with
      ⟨_, _, -, rest⟩ | ⟨_, _, -, rest⟩ | ⟨_, -, rest⟩ | ⟨name', seq, rfl, rest⟩
    · exact absurd (List.cons.inj rest).1 (by decide)
    · exact absurd (List.cons.inj rest).1 (by decide)
    · exact absurd (List.cons.inj rest).1 (by decide)
    · simp only [List.cons_append, List.cons.injEq] at rest
      have eqParts := List.append_inj_left' rest.2 (by simp)
      simp only [nameParts, List.cons.injEq] at eqParts
      have spaceEq : name'.space = name.space := by
        have parsed := congrArg Refs.Space.parse eqParts.1.symm
        simpa [Refs.Space.parse_text] using parsed
      cases name
      cases name'
      simp only at spaceEq eqParts
      subst spaceEq
      cases eqParts.2
      exact ⟨seq, rfl⟩
  · rintro ⟨seq, rfl⟩
    refine ⟨seqText seq, ?_, digits_no_slash _ _⟩
    have joined := join_append (front := domainParts d ++ logsPart :: nameParts name)
      (back := [seqText seq]) (by simp) (List.cons_ne_nil _ _)
    simp only [render, Key.parts, logsPrefix, listPrefix]
    simpa [Refs.join, List.append_assoc] using joined

/-- The log keys of one ref sort as text in the order of their sequence
numbers. -/
theorem log_order (d : Domain) (name : Refs.Name) {a b : Nat} (ha : a < seqLimit)
    (hb : b < seqLimit) : render (.log d name a) < render (.log d name b) ↔ a < b := by
  have shape : ∀ seq, render (.log d name seq) =
      (Refs.join (domainParts d ++ logsPart :: nameParts name) ++ [0x2F]) ++ seqText seq := by
    intro seq
    have joined := join_append (front := domainParts d ++ logsPart :: nameParts name)
      (back := [seqText seq]) (by simp) (List.cons_ne_nil _ _)
    simp only [render, Key.parts]
    simpa [Refs.join, List.append_assoc] using joined
  refine order_iff (form := fun seq => render (.log d name seq)) (bound := seqLimit) ?_ ha hb
  intro a b ha hb lt
  simp only [shape]
  exact append_lt_append _ ((seq_order ha hb).mpr lt)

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

/-- `<domain>/leases/`: every per-domain maintenance lease of a domain. -/
def leasesPrefix (d : Domain) : Bytes :=
  listPrefix (domainParts d ++ [leasesPart])

/-- A valid `CatalogKey`'s text begins with a component prefix iff its
components begin with that prefix's components and continue. -/
theorem CatalogKey.listed_iff {front : List Bytes} {key : CatalogKey} (valid : key.valid = true)
    (nonempty : front ≠ []) (clean : NoSlash front) :
    listPrefix front <+: key.render ↔ ∃ back, back ≠ [] ∧ key.parts = front ++ back := by
  constructor
  · rintro ⟨tail, same⟩
    have split := congrArg Refs.split same
    rw [CatalogKey.split_render valid, listPrefix, List.append_assoc, List.singleton_append,
      split_join_append tail nonempty clean] at split
    exact ⟨Refs.split tail, Refs.split_ne_nil tail, split.symm⟩
  · rintro ⟨back, more, parts⟩
    refine ⟨Refs.join back, ?_⟩
    rw [CatalogKey.render, parts, join_append nonempty more, listPrefix, List.append_assoc,
      List.singleton_append]

/-- Listing with a domain's prefix returns exactly that domain's `CatalogKey`s
and no `CatalogKey` of any other domain. -/
theorem list_domain_catalog {key : CatalogKey} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) :
    domainPrefix d <+: key.render ↔ key.domain = d := by
  rw [domainPrefix, CatalogKey.listed_iff valid (domainParts_ne_nil d) (domainParts_noSlash named)]
  constructor
  · rintro ⟨back, -, parts⟩
    exact (domainParts_append_inj parts).1
  · intro owner
    subst owner
    exact ⟨key.relParts, CatalogKey.relParts_ne_nil key, rfl⟩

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
    obtain ⟨hd, hRel⟩ := domainParts_append_inj parts
    cases key <;> simp only [CatalogKey.domain] at hd <;> subst hd <;>
      simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
    · exact .inl ⟨_, _, rfl⟩
    · exact .inr rfl
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
  · rintro (⟨epoch, seq, rfl⟩ | rfl)
    · exact ⟨[seqText epoch ++ [0x2D] ++ seqText seq ++ manifestSuffix], by simp,
        by simp [CatalogKey.parts, CatalogKey.domain, CatalogKey.relParts]⟩
    · exact ⟨[latestPart], by simp,
        by simp [CatalogKey.parts, CatalogKey.domain, CatalogKey.relParts]⟩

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
    obtain ⟨hd, hRel⟩ := domainParts_append_inj parts
    cases key <;> simp only [CatalogKey.domain] at hd <;> subst hd <;>
      simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact ⟨_, rfl⟩
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
  · rintro ⟨dig, rfl⟩
    exact ⟨[hexId dig ++ cborSuffix], by simp,
      by simp [CatalogKey.parts, CatalogKey.domain, CatalogKey.relParts]⟩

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
    obtain ⟨hd, hRel⟩ := domainParts_append_inj parts
    cases key <;> simp only [CatalogKey.domain] at hd <;> subst hd <;>
      simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact ⟨_, rfl⟩
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
  · rintro ⟨nid, rfl⟩
    exact ⟨[hexId nid ++ cborSuffix], by simp,
      by simp [CatalogKey.parts, CatalogKey.domain, CatalogKey.relParts]⟩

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
    obtain ⟨hd, hRel⟩ := domainParts_append_inj parts
    cases key <;> simp only [CatalogKey.domain] at hd <;> subst hd <;>
      simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact ⟨_, rfl⟩
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
  · rintro ⟨nid, rfl⟩
    exact ⟨[hexId nid ++ cborSuffix], by simp,
      by simp [CatalogKey.parts, CatalogKey.domain, CatalogKey.relParts]⟩

/-- Listing with `<domain>/provenance/snapshots/` returns exactly that domain's Snapshots. -/
theorem list_snapshots {key : CatalogKey} {d : Domain} (valid : key.valid = true)
    (named : domainValid d = true) :
    snapshotsPrefix d <+: key.render ↔ ∃ seq, key = .snapshot d seq := by
  have clean : NoSlash (domainParts d ++ [provenancePart, snapshotsPart]) :=
    (domainParts_noSlash named).append (.cons (by decide) (.cons (by decide) .nil))
  rw [snapshotsPrefix, CatalogKey.listed_iff valid (by simp) clean]
  constructor
  · rintro ⟨back, -, parts⟩
    rw [List.append_assoc] at parts
    obtain ⟨hd, hRel⟩ := domainParts_append_inj parts
    cases key <;> simp only [CatalogKey.domain] at hd <;> subst hd <;>
      simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact absurd hRel.1 (by decide)
    · exact ⟨_, rfl⟩
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.2.1 (by decide)
    · exact absurd hRel.1 (by decide)
  · rintro ⟨seq, rfl⟩
    exact ⟨[seqText seq ++ cborSuffix], by simp,
      by simp [CatalogKey.parts, CatalogKey.domain, CatalogKey.relParts]⟩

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
    obtain ⟨hd, hRel⟩ := domainParts_append_inj parts
    cases key <;> simp only [CatalogKey.domain] at hd <;> subst hd <;>
      simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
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
    · exact absurd hRel.1 (by decide)
  · rintro ⟨id, rfl⟩
    exact ⟨[hexId id ++ cborSuffix], by simp,
      by simp [CatalogKey.parts, CatalogKey.domain, CatalogKey.relParts]⟩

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
    obtain ⟨hd, hRel⟩ := domainParts_append_inj parts
    cases key <;> simp only [CatalogKey.domain] at hd <;> subst hd <;>
      simp only [CatalogKey.relParts, List.cons_append, List.nil_append, List.cons.injEq] at hRel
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
      by simp [CatalogKey.parts, CatalogKey.domain, CatalogKey.relParts]⟩

/-- None of the catalog, provenance, endorsement, or per-domain lease prefixes
ever match any main-store `Format.Keys.Key`. -/
theorem catalog_prefixes_disjoint_format_key {k : Key} {d : Domain} {target : Digest}
    (valid : k.valid = true) (named : domainValid d = true) :
    ¬ (manifestsPrefix d <+: render k) ∧
    ¬ (hotcachePrefix d <+: render k) ∧
    ¬ (shardsPrefix d <+: render k) ∧
    ¬ (packDirPrefix d <+: render k) ∧
    ¬ (snapshotsPrefix d <+: render k) ∧
    ¬ (endorsementsPrefix d target <+: render k) ∧
    ¬ (leasesPrefix d <+: render k) := by
  have check : ∀ (sub : Bytes) (rest : List Bytes),
      sub ≠ packsPart → sub ≠ refsPart → sub ≠ logsPart → (0x2F : UInt8) ∉ sub → NoSlash rest →
      ¬ (listPrefix (domainParts d ++ sub :: rest) <+: render k) := by
    intro sub rest hP hR hL hNs hRest hPref
    have clean : NoSlash (domainParts d ++ sub :: rest) :=
      (domainParts_noSlash named).append (.cons hNs hRest)
    obtain ⟨back, -, parts⟩ := (listed_iff valid (by simp) clean).mp hPref
    rw [List.append_assoc] at parts
    rcases split_domain parts with
      ⟨_, _, _, tail⟩ | ⟨_, _, _, tail⟩ | ⟨_, _, tail⟩ | ⟨_, _, _, tail⟩
    · exact hP (List.cons.inj tail).1
    · exact hP (List.cons.inj tail).1
    · exact hR (List.cons.inj tail).1
    · exact hL (List.cons.inj tail).1
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · exact check manifestsPart [] (by decide) (by decide) (by decide) (by decide) .nil
  · exact check catalogPart [hotcachePart] (by decide) (by decide) (by decide) (by decide) (.cons (by decide) .nil)
  · exact check catalogPart [shardsPart] (by decide) (by decide) (by decide) (by decide) (.cons (by decide) .nil)
  · exact check catalogPart [packDirPart] (by decide) (by decide) (by decide) (by decide) (.cons (by decide) .nil)
  · exact check provenancePart [snapshotsPart] (by decide) (by decide) (by decide) (by decide) (.cons (by decide) .nil)
  · exact check provenancePart [endorsementsPart, hexId target] (by decide) (by decide) (by decide) (by decide)
      (.cons (by decide) (.cons (hexEncode_no_slash target.bytes) .nil))
  · exact check leasesPart [] (by decide) (by decide) (by decide) (by decide) .nil

/-- Reverse prefix-disjointness direction: none of the main-store listing
prefixes (`packsPrefix`, `refsPrefix`, `logsPrefix`, `trashPrefix`,
`walTrashPrefix`) ever match any valid `CatalogKey`. -/
theorem format_prefixes_disjoint_catalog_key {ck : CatalogKey} {d : Domain} {name : Refs.Name}
    (valid : ck.valid = true) (named : domainValid d = true) (refOk : name.valid = true) :
    ¬ (packsPrefix d <+: ck.render) ∧
    ¬ (refsPrefix d <+: ck.render) ∧
    ¬ (logsPrefix d name <+: ck.render) ∧
    ¬ (trashPrefix <+: ck.render) ∧
    ¬ (walTrashPrefix <+: ck.render) := by
  have checkDom : ∀ (sub : Bytes) (rest : List Bytes),
      sub ≠ manifestsPart → sub ≠ catalogPart → sub ≠ provenancePart → sub ≠ leasesPart →
      (0x2F : UInt8) ∉ sub → NoSlash rest →
      ¬ (listPrefix (domainParts d ++ sub :: rest) <+: ck.render) := by
    intro sub rest hM hC hP hL hNs hRest hPref
    have clean : NoSlash (domainParts d ++ sub :: rest) :=
      (domainParts_noSlash named).append (.cons hNs hRest)
    obtain ⟨back, -, parts⟩ := (CatalogKey.listed_iff valid (by simp) clean).mp hPref
    rw [List.append_assoc] at parts
    obtain ⟨_, hRel⟩ := domainParts_append_inj parts
    cases ck <;> simp only [CatalogKey.relParts, List.cons_append, List.cons.injEq] at hRel
    · exact hM hRel.1.symm
    · exact hM hRel.1.symm
    · exact hC hRel.1.symm
    · exact hC hRel.1.symm
    · exact hC hRel.1.symm
    · exact hP hRel.1.symm
    · exact hP hRel.1.symm
    · exact hP hRel.1.symm
    · exact hL hRel.1.symm
  have checkGc : ∀ (sub : Bytes), (0x2F : UInt8) ∉ sub →
      ¬ (listPrefix [gcPart, sub] <+: ck.render) := by
    intro sub hNs hPref
    have clean : NoSlash [gcPart, sub] := .cons (by decide) (.cons hNs .nil)
    obtain ⟨back, -, parts⟩ := (CatalogKey.listed_iff valid (by simp) clean).mp hPref
    exact (domainParts_head parts.symm).elim (by decide) (by decide)
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · exact checkDom packsPart [] (by decide) (by decide) (by decide) (by decide) (by decide) .nil
  · exact checkDom refsPart [] (by decide) (by decide) (by decide) (by decide) (by decide) .nil
  · exact checkDom logsPart (nameParts name) (by decide) (by decide) (by decide) (by decide)
      (by decide) (nameParts_noSlash refOk)
  · exact checkGc trashPart (by decide)
  · exact checkGc trashWalPart (by decide)

/-- Unified `<domain>/` partition across `Format.Keys.Key` and `CatalogKey`:
a valid key in either family lies under `domainPrefix d` iff it belongs to
domain `d` (either a main-store `pack`/`index`/`ref`/`log` or a `CatalogKey`
under `manifests/`/`catalog/`/`provenance/`/`leases/`). -/
theorem domain_prefix_union {d : Domain} (named : domainValid d = true) :
    (∀ k : Key, k.valid = true → (domainPrefix d <+: render k ↔ k.domain? = some d)) ∧
    (∀ ck : CatalogKey, ck.valid = true → (domainPrefix d <+: ck.render ↔ ck.domain = d)) :=
  ⟨fun _ vk => list_domain vk named, fun _ vck => list_domain_catalog vck named⟩

end Terrane.Format.Keys
