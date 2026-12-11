import Terrane.Base
import Terrane.Ident
import Terrane.Format.Layout
import Terrane.Provenance.Router
import Terrane.Multimap.Retention

/-!
# Refs (`ns = "refs"`)

A ref is a named pointer (`heads/<path>`, `tags/<path>`, or `jobs/<path>`)
stored as entries in the unified WAL + L1 labeled-multimap catalog under
namespace `ns = "refs"` (`refsNamespace`).

Instead of mutable per-ref compare-and-swap records, writers append immutable
`RefOp` entries into their own WAL inbox `<domain>/wal/<writer>/`:

* `RefOp.advance commitId parents`: asserts `commitId` as a head of the ref,
  recording its direct parent commit digests (`parents`) so DAG dominance can
  be decided without cross-writer locking.
* `RefOp.delete supersedes`: deletes/suppresses every commit digest listed in
  `supersedes` from the ref's active heads.

## Resolution over `ns = "refs"`

* **Active heads (`activeHeads`):** Over all admitted, non-recalled `RefBinding`
  variants for a ref, `activeHeads` computes the DAG antichain: it drops any
  `.advance c _` where `c` is either:
  1. listed in an admitted `.delete supersedes` entry, or
  2. a strict ancestor of another admitted `.advance c' parents` (either
     directly in `parents` or in `ancestorsOf c'`, with `c' ≠ c`).
* **Branches (`resolveBranch`):** Runs deterministic `Provenance.select` over
  the `activeHeads` variants for `name`, selecting the primary head according
  to the reader's `Provenance.Selector` and `FreshnessMode`. When concurrent
  writers produce multiple active heads, appending a single merge commit whose
  parents cover the active heads collapses `activeHeads` back to `[merge]`
  (`merge_collapses_heads`). A single sequential writer maintains at most one
  active head without any cross-writer CAS (`single_writer_linear`).
* **Tags (`resolveTag`):** Authoritative first-wins resolution over non-recalled
  admitted `.advance` variants in the highest matching selector tier (earliest
  `(attestedAt, variantId.bytes)`), so a later write never overwrites an
  established tag.

## Canonical CBOR format (`refOpLayout`)

```text
refOp = [uint 0, bytes(32) commitId, [bytes(32) parent, ...]]   -- advance
      | [uint 1, [bytes(32) target, ...]]                       -- delete
```

## Theorems

* `Space.parse_text`, `Space.text_of_parse`, `Space.no_slash`: ref spaces.
* `Name.parse_render`, `Name.render_parse`, `Name.render_injective`: valid ref
  names have unique canonical text forms.
* `refOpLayout_exact`, `refOpLayout_valid_iff`, `decodeRefOp_eq_some_iff`,
  `decodeRefOp_encodeRefOp`, `encodeRefOp_injective`: exact canonical CBOR
  serialization of `RefOp`.
* `delete_suppresses_superseded`: an admitted `.delete supersedes` entry
  removes every superseded commit from `activeHeads`.
* `merge_collapses_heads`: appending a merge commit whose `parents` cover all
  prior admitted commits (or all current `activeHeads` under transitive
  ancestry) collapses `activeHeads` to `[merge]`.
* `single_writer_linear`: sequential single-writer advances maintain
  `activeHeads.length ≤ 1` without cross-writer CAS.
-/

namespace Terrane.Refs

open Terrane.Cbor (Value)
open Terrane.Provenance (Variant RecallSet RouterEnv Snapshot Timestamp Selector isRecalled)

/-! ## Names -/

/-- The three kinds of ref. -/
inductive Space where
  /-- Branches: `heads/...`. -/
  | heads
  /-- Tags: `tags/...`. Authoritative first-wins immutable names. -/
  | tags
  /-- Tree-job progress: `jobs/...`. -/
  | jobs
  deriving DecidableEq, Repr

/-- A ref name: its kind, then the path components below it. -/
structure Name where
  /-- Which kind of ref. -/
  space : Space
  /-- The components after the first. A valid name has at least one, and
  each is a valid UTF-8 protocol name (`validUtf8Name`). -/
  path : List Bytes
  deriving DecidableEq, Repr

/-- Whether a name is well-formed. Every operation refuses a name that is
not. -/
def Name.valid (name : Name) : Bool :=
  !name.path.isEmpty && name.path.all validUtf8Name

/-- The first component of a kind, in ASCII: `heads`, `tags`, `jobs`. -/
def Space.text : Space → Bytes
  | .heads => [0x68, 0x65, 0x61, 0x64, 0x73]
  | .tags => [0x74, 0x61, 0x67, 0x73]
  | .jobs => [0x6A, 0x6F, 0x62, 0x73]

/-- The kind a first component names. -/
def Space.parse (text : Bytes) : Option Space :=
  if text = Space.heads.text then some .heads
  else if text = Space.tags.text then some .tags
  else if text = Space.jobs.text then some .jobs
  else none

/-- The text form of a name, as used in catalog keys (`ns = "refs"`) and CLI
arguments. -/
def Name.render (name : Name) : Bytes :=
  SlashPath.join (name.space.text :: name.path)

/-- Parses the text form of a name. Answers only for a valid name. -/
def Name.parse (text : Bytes) : Option Name :=
  match SlashPath.split text with
  | first :: path =>
    (Space.parse first).bind fun space =>
      if (Name.mk space path).valid then some ⟨space, path⟩ else none
  | [] => none

/-- The ref-name validator: whether text is the text form of a valid name. -/
def validRefName (text : Bytes) : Bool :=
  (Name.parse text).isSome

theorem Space.parse_text (space : Space) : Space.parse space.text = some space := by
  cases space <;> decide

theorem Space.text_of_parse {text : Bytes} {space : Space} (parsed : Space.parse text = some space) :
    space.text = text := by
  unfold Space.parse at parsed
  split at parsed
  · next eq => cases parsed; exact eq.symm
  · split at parsed
    · next eq => cases parsed; exact eq.symm
    · split at parsed
      · next eq => cases parsed; exact eq.symm
      · cases parsed

theorem Space.no_slash (space : Space) : 0x2F ∉ space.text := by
  cases space <;> decide

/-- Parsing the text of a valid name gives the name back, so different valid
names have different texts. -/
theorem Name.parse_render {name : Name} (valid : name.valid = true) :
    Name.parse name.render = some name := by
  have free : ∀ c ∈ name.space.text :: name.path, 0x2F ∉ c := by
    intro c mem
    rcases List.mem_cons.mp mem with rfl | inPath
    · exact name.space.no_slash
    · simp only [Name.valid, Bool.and_eq_true, List.all_eq_true] at valid
      exact validUtf8Name_no_slash (valid.2 c inPath)
  simp [Name.parse, Name.render, SlashPath.split_join (List.cons_ne_nil _ _) free,
    Space.parse_text, valid]

/-- Whatever parses is valid and is rendered back to the same text, so a
name has exactly one text form. -/
theorem Name.render_parse {text : Bytes} {name : Name} (parsed : Name.parse text = some name) :
    name.valid = true ∧ name.render = text := by
  unfold Name.parse at parsed
  split at parsed
  · next first path parts =>
    cases kind : Space.parse first with
    | none => simp [kind] at parsed
    | some space =>
      simp only [kind, Option.bind_some] at parsed
      split at parsed
      · next valid =>
        cases parsed
        refine ⟨valid, ?_⟩
        rw [Name.render, Space.text_of_parse kind, ← parts, SlashPath.join_split]
      · exact nomatch parsed
  · exact nomatch parsed

/-- Different valid ref names render to different byte strings. -/
theorem Name.render_injective {a b : Name} (va : a.valid = true) (vb : b.valid = true)
    (same : a.render = b.render) : a = b := by
  have h := Name.parse_render va
  rw [same, Name.parse_render vb] at h
  exact (Option.some.inj h).symm

/-! ## Unified WAL / Multimap Refs (`ns = "refs"`) -/

/-- Catalog namespace for Git/tree refs in the unified WAL + L1 multimap. -/
def refsNamespace : Bytes :=
  Ident.ascii "refs"

/-- Domain-separation tag for canonical ref operation metadata. -/
def refOpMetaDomain : Bytes :=
  Ident.ascii "terrane-ref-op-v1"

/-- An immutable WAL ref operation stored as `ns = "refs"` entry metadata. -/
inductive RefOp where
  /-- Advance the ref to `commitId`, declaring direct parent commits `parents`. -/
  | advance (commitId : Digest) (parents : List Digest)
  /-- Delete/suppress every commit digest in `supersedes` from active heads. -/
  | delete (supersedes : List Digest)
  deriving DecidableEq, Repr

/-- Whether a `RefOp` is well-formed and representable in canonical CBOR:
every digest is 32 bytes and list lengths are below `Cbor.limit`. -/
def RefOp.wellFormed : RefOp → Bool
  | .advance cid parents =>
    (cid.bytes.length == 32) &&
      decide (parents.length < Cbor.limit) &&
      parents.all fun p => p.bytes.length == 32
  | .delete supersedes =>
    decide (supersedes.length < Cbor.limit) &&
      supersedes.all fun p => p.bytes.length == 32

private def readDigestList : List Value → Option (List Digest)
  | [] => some []
  | v :: rest =>
    (Format.readDigest v).bind fun d =>
      (readDigestList rest).map (d :: ·)

private theorem readDigestList_map_exact : ∀ {vs : List Value} {ds : List Digest},
    readDigestList vs = some ds → ds.map Format.digestValue = vs
  | [], _, h => by cases h; rfl
  | v :: rest, ds, h => by
    simp only [readDigestList, Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
    obtain ⟨d, hd, tail, hTail, rfl⟩ := h
    simp [Format.digestValue_of_readDigest hd, readDigestList_map_exact hTail]

private theorem readDigestList_digestValue : ∀ {ds : List Digest},
    (∀ d ∈ ds, d.bytes.length = 32) →
    readDigestList (ds.map Format.digestValue) = some ds
  | [], _ => rfl
  | d :: rest, h => by
    have hd : d.bytes.length = 32 := h d List.mem_cons_self
    have hRest : ∀ x ∈ rest, x.bytes.length = 32 := fun x hx => h x (List.mem_cons_of_mem _ hx)
    simp [readDigestList, (Format.readDigest_digestValue_iff d).mpr hd,
      readDigestList_digestValue hRest]

private theorem wellFormedItems_digestValue : ∀ {ds : List Digest},
    (∀ d ∈ ds, d.bytes.length = 32) →
    Cbor.wellFormedItems (ds.map Format.digestValue) = true
  | [], _ => rfl
  | d :: rest, h => by
    have hd : d.bytes.length = 32 := h d List.mem_cons_self
    have hRest : ∀ x ∈ rest, x.bytes.length = 32 := fun x hx => h x (List.mem_cons_of_mem _ hx)
    simp [Cbor.wellFormedItems, Format.digestValue_wellFormed hd, wellFormedItems_digestValue hRest]

private theorem digestLengths_of_readDigestList : ∀ {ds : List Digest},
    readDigestList (ds.map Format.digestValue) = some ds →
    ∀ x ∈ ds, x.bytes.length = 32
  | [], _, _, hMem => nomatch hMem
  | d :: rest, h, x, hMem => by
    simp only [List.map_cons, readDigestList, Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
    obtain ⟨d', hd', tail, hTail, hCons⟩ := h
    cases hCons
    rcases List.mem_cons.mp hMem with rfl | hInRest
    · exact (Format.readDigest_digestValue_iff x).mp hd'
    · exact digestLengths_of_readDigestList hTail x hInRest

/-- Canonical CBOR layout for `RefOp`:
* `[0, commitId, [parent, ...]]` for `.advance`
* `[1, [target, ...]]` for `.delete` -/
def refOpLayout : Format.Layout RefOp where
  toValue
    | .advance cid parents =>
      .array [.uint 0, Format.digestValue cid, .array (parents.map Format.digestValue)]
    | .delete supersedes =>
      .array [.uint 1, .array (supersedes.map Format.digestValue)]
  fromValue
    | .array [.uint 0, cidV, .array parentVs] =>
      (Format.readDigest cidV).bind fun cid =>
        (readDigestList parentVs).map fun parents => .advance cid parents
    | .array [.uint 1, .array supVs] =>
      (readDigestList supVs).map fun sups => .delete sups
    | _ => none

/-- `refOpLayout` accepts ONLY values produced by its own encoder. -/
theorem refOpLayout_exact : refOpLayout.Exact := by
  intro v op read
  simp only [refOpLayout] at read ⊢
  split at read
  · simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff] at read
    obtain ⟨cid, hCid, parents, hParents, rfl⟩ := read
    simp [Format.digestValue_of_readDigest hCid, readDigestList_map_exact hParents]
  · simp only [Option.map_eq_some_iff] at read
    obtain ⟨sups, hSups, rfl⟩ := read
    simp [readDigestList_map_exact hSups]
  · cases read

/-- A `RefOp` is valid for `refOpLayout` iff it is `wellFormed`. -/
theorem refOpLayout_valid_iff (op : RefOp) :
    refOpLayout.Valid op ↔ op.wellFormed = true := by
  cases op with
  | advance cid parents =>
    simp only [RefOp.wellFormed, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq, List.all_eq_true]
    constructor
    · rintro ⟨canonical, back⟩
      simp only [refOpLayout, Cbor.Value.wellFormed, Cbor.wellFormedItems, Bool.and_eq_true,
        decide_eq_true_eq, List.length_map] at canonical
      simp only [refOpLayout, Option.bind_eq_some_iff, Option.map_eq_some_iff] at back
      obtain ⟨cid', hCid, parents', hParents, hEq⟩ := back
      cases hEq
      have hCidLen : cid.bytes.length = 32 := (Format.readDigest_digestValue_iff cid).mp hCid
      have hParLens := digestLengths_of_readDigestList hParents
      exact ⟨⟨hCidLen, canonical.2.2.2.1.1.1⟩, hParLens⟩
    · rintro ⟨⟨hCidLen, hParLt⟩, hParLens⟩
      have hParDepth : Cbor.depthItems (parents.map Format.digestValue) ≤ 1 :=
        Cbor.depthItems_map_le Format.digestValue parents 1 fun _ _ => by
          simp [Format.digestValue, Cbor.Value.depth]
      constructor
      · simp only [refOpLayout, Cbor.Value.wellFormed, Cbor.wellFormedItems, Bool.and_eq_true,
          decide_eq_true_eq, List.length_cons, List.length_nil, List.length_map]
        exact ⟨⟨Format.lt_limit (by decide), by simp only [Cbor.depthItems, Format.digestValue, Cbor.Value.depth, Cbor.maxCborDepth]; omega⟩,
          Format.lt_limit (by decide),
          by simpa [Cbor.Value.wellFormed] using Format.digestValue_wellFormed hCidLen,
          ⟨⟨hParLt, by simp [Cbor.maxCborDepth]; omega⟩, wellFormedItems_digestValue hParLens⟩, trivial⟩
      · simp [refOpLayout, (Format.readDigest_digestValue_iff cid).mpr hCidLen,
          readDigestList_digestValue hParLens]
  | delete supersedes =>
    simp only [RefOp.wellFormed, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq, List.all_eq_true]
    constructor
    · rintro ⟨canonical, back⟩
      simp only [refOpLayout, Cbor.Value.wellFormed, Cbor.wellFormedItems, Bool.and_eq_true,
        decide_eq_true_eq, List.length_map] at canonical
      simp only [refOpLayout, Option.map_eq_some_iff] at back
      obtain ⟨sups', hSups, hEq⟩ := back
      cases hEq
      exact ⟨canonical.2.2.1.1.1, digestLengths_of_readDigestList hSups⟩
    · rintro ⟨hSupLt, hSupLens⟩
      have hSupDepth : Cbor.depthItems (supersedes.map Format.digestValue) ≤ 1 :=
        Cbor.depthItems_map_le Format.digestValue supersedes 1 fun _ _ => by
          simp [Format.digestValue, Cbor.Value.depth]
      constructor
      · simp only [refOpLayout, Cbor.Value.wellFormed, Cbor.wellFormedItems, Bool.and_eq_true,
          decide_eq_true_eq, List.length_cons, List.length_nil, List.length_map]
        exact ⟨⟨Format.lt_limit (by decide), by simp only [Cbor.depthItems, Cbor.Value.depth, Cbor.maxCborDepth]; omega⟩,
          Format.lt_limit (by decide),
          ⟨⟨hSupLt, by simp [Cbor.maxCborDepth]; omega⟩, wellFormedItems_digestValue hSupLens⟩, trivial⟩
      · simp [refOpLayout, readDigestList_digestValue hSupLens]

/-- Encodes a `RefOp` to canonical CBOR bytes. -/
def encodeRefOp (op : RefOp) : Bytes :=
  refOpLayout.encode op

/-- Decodes a `RefOp` from canonical CBOR bytes. -/
def decodeRefOp (bytes : Bytes) : Option RefOp :=
  refOpLayout.decode bytes

/-- `decodeRefOp` accepts exactly the canonical CBOR encodings of well-formed
ref operations. -/
theorem decodeRefOp_eq_some_iff (bytes : Bytes) (op : RefOp) :
    decodeRefOp bytes = some op ↔ op.wellFormed = true ∧ encodeRefOp op = bytes := by
  rw [← refOpLayout_valid_iff]
  exact Format.Layout.decode_eq_some_iff refOpLayout_exact bytes op

/-- Every well-formed `RefOp` round-trips through `encodeRefOp` and `decodeRefOp`. -/
theorem decodeRefOp_encodeRefOp {op : RefOp} (wf : op.wellFormed = true) :
    decodeRefOp (encodeRefOp op) = some op :=
  (decodeRefOp_eq_some_iff _ op).mpr ⟨wf, rfl⟩

/-- Distinct well-formed `RefOp` values have distinct canonical CBOR encodings. -/
theorem encodeRefOp_injective {a b : RefOp} (ha : a.wellFormed = true) (hb : b.wellFormed = true)
    (same : encodeRefOp a = encodeRefOp b) : a = b :=
  refOpLayout.encode_injective ((refOpLayout_valid_iff a).mpr ha)
    ((refOpLayout_valid_iff b).mpr hb) same

/-! ## Multi-Head Ref Bindings, Active Heads, and Resolution -/

/-- One admitted ref binding carried in `ns = "refs"`. -/
structure RefBinding where
  /-- The ref name (`heads/...`, `tags/...`, or `jobs/...`). -/
  name : Name
  /-- The decoded ref operation (`advance` or `delete`). -/
  op : RefOp
  /-- The underlying provenance-labeled catalog variant. -/
  variant : Variant
  deriving DecidableEq, Repr

/-- Whether commit `c` is suppressed by an admitted `.delete supersedes` entry. -/
def isSupersededByDelete (admitted : List RefBinding) (c : Digest) : Bool :=
  admitted.any fun d =>
    match d.op with
    | .delete sups => sups.contains c
    | .advance _ _ => false

/-- Whether commit `c` is strictly dominated by another admitted `.advance c' _`
according to the authenticated commit DAG `ancestorsOf` (`c' ≠ c` and
`c ∈ ancestorsOf c'`). Never trusts unverified writer-supplied `parents`
metadata, preventing synthetic 2-cycle erasure attacks. -/
def isStrictAncestorOfAdmitted (ancestorsOf : Digest → List Digest)
    (admitted : List RefBinding) (c : Digest) : Bool :=
  admitted.any fun other =>
    match other.op with
    | .advance c' _ => c' != c && (ancestorsOf c').contains c
    | .delete _ => false

/-- Deduplicates active head bindings by target commit digest, keeping the
preferred variant (by `Provenance.variantBetter`) when multiple bindings
advance the same commit. -/
def dedupActiveHeads : List RefBinding → List RefBinding
  | [] => []
  | b :: rest =>
    let tail := dedupActiveHeads rest
    match b.op with
    | .delete _ => tail
    | .advance c _ =>
      match tail.find? fun x => match x.op with | .advance c' _ => c' == c | .delete _ => false with
      | none => b :: tail
      | some existing =>
        if Provenance.variantBetter b.variant existing.variant then
          b :: tail.filter fun x => match x.op with | .advance c' _ => c' != c | .delete _ => true
        else tail

/-- Computes the deduplicated active-head DAG antichain over admitted,
non-recalled live bindings: keeps one binding per active commit `c` that is
neither listed in an admitted live `.delete supersedes` nor strictly dominated
in the authenticated commit DAG `ancestorsOf` by another admitted live advance. -/
def activeHeads (ancestorsOf : Digest → List Digest) (recalls : RecallSet)
    (bindings : List RefBinding) : List RefBinding :=
  let admitted := bindings.filter fun b => !isRecalled recalls b.variant && b.variant.kind == .live
  dedupActiveHeads <| admitted.filter fun b =>
    match b.op with
    | .advance c _ =>
      !isSupersededByDelete admitted c &&
        !isStrictAncestorOfAdmitted ancestorsOf admitted c
    | .delete _ => false

private theorem mem_dedupActiveHeads_subset {xs : List RefBinding} {b : RefBinding}
    (h : b ∈ dedupActiveHeads xs) : b ∈ xs := by
  induction xs with
  | nil => simp [dedupActiveHeads] at h
  | cons x rest ih =>
    unfold dedupActiveHeads at h
    cases hOp : x.op with
    | delete _ =>
      simp only [hOp] at h
      exact List.mem_cons_of_mem _ (ih h)
    | advance c _ =>
      simp only [hOp] at h
      split at h
      · rcases List.mem_cons.mp h with rfl | hT
        · exact List.mem_cons_self
        · exact List.mem_cons_of_mem _ (ih hT)
      · split at h
        · rcases List.mem_cons.mp h with rfl | hT
          · exact List.mem_cons_self
          · exact List.mem_cons_of_mem _ (ih (List.mem_filter.mp hT).1)
        · exact List.mem_cons_of_mem _ (ih h)

/-- **Delete Suppresses Superseded Commits (`delete_suppresses_superseded`):**
If a non-recalled `.delete supersedes` binding is present in `bindings` with
`c ∈ supersedes`, then NO `.advance c _` binding appears in `activeHeads`. -/
theorem delete_suppresses_superseded (ancestorsOf : Digest → List Digest) (recalls : RecallSet)
    {bindings : List RefBinding} {del b : RefBinding} {sups : List Digest}
    {c : Digest} {parents : List Digest}
    (hDelIn : del ∈ bindings)
    (hDelNotRec : isRecalled recalls del.variant = false)
    (hDelLive : del.variant.kind = .live)
    (hDelOp : del.op = .delete sups)
    (hSupMem : c ∈ sups)
    (hAdvOp : b.op = .advance c parents) :
    b ∉ activeHeads ancestorsOf recalls bindings := by
  intro hMem
  unfold activeHeads at hMem
  have hSub := mem_dedupActiveHeads_subset hMem
  have hFilt := (List.mem_filter.mp hSub).2
  rw [hAdvOp] at hFilt
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at hFilt
  have hDelAdm : del ∈ bindings.filter (fun x => !isRecalled recalls x.variant && x.variant.kind == .live) :=
    List.mem_filter.mpr ⟨hDelIn, by simp [hDelNotRec, hDelLive]⟩
  have hSupTrue : isSupersededByDelete
      (bindings.filter fun x => !isRecalled recalls x.variant && x.variant.kind == .live) c = true := by
    unfold isSupersededByDelete
    refine List.any_eq_true.mpr ⟨del, hDelAdm, ?_⟩
    simp [hDelOp, hSupMem]
  rw [hSupTrue] at hFilt
  cases hFilt.1

/-- **Merge Collapses Active Heads (`merge_collapses_heads`):**
Appending a non-recalled live merge commit `m` (`m.op = .advance mergeCommit parents`)
that is not deleted, is not dominated in the authenticated commit DAG
`ancestorsOf` by any earlier admitted commit, and covers every prior admitted
advance via `ancestorsOf mergeCommit` collapses `activeHeads` back to `[m]`! -/
theorem merge_collapses_heads (ancestorsOf : Digest → List Digest) (recalls : RecallSet)
    {bindings : List RefBinding} {m : RefBinding} {mergeCommit : Digest} {parents : List Digest}
    (hMOp : m.op = .advance mergeCommit parents)
    (hMNotRec : isRecalled recalls m.variant = false)
    (hMLive : m.variant.kind = .live)
    (hNotDel : ∀ d ∈ bindings, isRecalled recalls d.variant = false →
      ∀ sups, d.op = .delete sups → mergeCommit ∉ sups)
    (hFresh : ∀ b ∈ bindings, isRecalled recalls b.variant = false →
      ∀ c p, b.op = .advance c p → mergeCommit ∉ ancestorsOf c)
    (hCovers : ∀ b ∈ bindings, isRecalled recalls b.variant = false →
      ∀ c p, b.op = .advance c p → c ≠ mergeCommit ∧ c ∈ ancestorsOf mergeCommit) :
    activeHeads ancestorsOf recalls (m :: bindings) = [m] := by
  unfold activeHeads
  have hAdm : (m :: bindings).filter (fun x => !isRecalled recalls x.variant && x.variant.kind == .live) =
      m :: bindings.filter (fun x => !isRecalled recalls x.variant && x.variant.kind == .live) := by
    simp [hMNotRec, hMLive]
  rw [hAdm]
  let adm := m :: bindings.filter (fun x => !isRecalled recalls x.variant && x.variant.kind == .live)
  have hKeepM :
      (!isSupersededByDelete adm mergeCommit &&
        !isStrictAncestorOfAdmitted ancestorsOf adm mergeCommit) = true := by
    have hDelF : isSupersededByDelete adm mergeCommit = false := by
      unfold isSupersededByDelete
      rw [List.any_eq_false]
      intro d hd
      rcases List.mem_cons.mp hd with rfl | hdTail
      · simp [hMOp]
      · obtain ⟨hdIn, hdCond⟩ := List.mem_filter.mp hdTail
        simp only [Bool.and_eq_true, Bool.not_eq_true'] at hdCond
        cases hOp : d.op with
        | advance _ _ => simp
        | delete sups =>
          simpa [List.contains_eq_mem] using hNotDel d hdIn hdCond.1 sups hOp
    have hAncF : isStrictAncestorOfAdmitted ancestorsOf adm mergeCommit = false := by
      unfold isStrictAncestorOfAdmitted
      rw [List.any_eq_false]
      intro o ho
      rcases List.mem_cons.mp ho with rfl | hoTail
      · simp [hMOp]
      · obtain ⟨hoIn, hoCond⟩ := List.mem_filter.mp hoTail
        simp only [Bool.and_eq_true, Bool.not_eq_true'] at hoCond
        cases hOp : o.op with
        | delete _ => simp
        | advance c p =>
          have hNotA := hFresh o hoIn hoCond.1 c p hOp
          simp [hNotA]
    simp [hDelF, hAncF]
  have hDropTail :
      (bindings.filter (fun x => !isRecalled recalls x.variant && x.variant.kind == .live)).filter (fun b =>
        match b.op with
        | .advance c _ =>
          !isSupersededByDelete adm c && !isStrictAncestorOfAdmitted ancestorsOf adm c
        | .delete _ => false) = [] := by
    rw [List.filter_eq_nil_iff]
    intro b hb
    obtain ⟨hbIn, hbCond⟩ := List.mem_filter.mp hb
    simp only [Bool.and_eq_true, Bool.not_eq_true'] at hbCond
    cases hOp : b.op with
    | delete _ => simp
    | advance c p =>
      have ⟨hNe, hCov⟩ := hCovers b hbIn hbCond.1 c p hOp
      have hAncT : isStrictAncestorOfAdmitted ancestorsOf adm c = true := by
        unfold isStrictAncestorOfAdmitted
        refine List.any_eq_true.mpr ⟨m, List.mem_cons_self, ?_⟩
        simp only [hMOp, Bool.and_eq_true, bne_iff_ne, List.contains_eq_mem, decide_eq_true_eq]
        exact ⟨hNe.symm, hCov⟩
      simp [hAncT]
  have hFiltered : ((m :: bindings.filter (fun x => !isRecalled recalls x.variant && x.variant.kind == .live)).filter (fun b =>
      match b.op with
      | .advance c _ =>
        !isSupersededByDelete adm c && !isStrictAncestorOfAdmitted ancestorsOf adm c
      | .delete _ => false)) = [m] := by
    rw [List.filter_cons, hMOp]
    simp [hKeepM, hDropTail]
  change dedupActiveHeads ((m :: bindings.filter (fun x => !isRecalled recalls x.variant && x.variant.kind == .live)).filter (fun b =>
      match b.op with
      | .advance c _ =>
        !isSupersededByDelete adm c && !isStrictAncestorOfAdmitted ancestorsOf adm c
      | .delete _ => false)) = [m]
  rw [hFiltered]
  simp [dedupActiveHeads, hMOp]

/-- **Single-Writer Linearity (`single_writer_linear`):**
In a single-writer sequential history (newest live binding first, no deletes, every
advance strictly descending in the authenticated commit DAG `ancestorsOf` from
all earlier advances), `activeHeads` has length `≤ 1` without cross-writer CAS. -/
theorem single_writer_linear (ancestorsOf : Digest → List Digest) (recalls : RecallSet)
    {bindings : List RefBinding}
    (hChain : ∀ m rest, bindings = m :: rest →
      ∃ c parents,
        m.op = .advance c parents ∧
        isRecalled recalls m.variant = false ∧
        m.variant.kind = .live ∧
        (∀ b ∈ rest, ∀ c' p', b.op = .advance c' p' →
          c' ≠ c ∧ c ∉ ancestorsOf c' ∧ c' ∈ ancestorsOf c) ∧
        (∀ b ∈ rest, ∀ sups, b.op = .delete sups → c ∉ sups)) :
    (activeHeads ancestorsOf recalls bindings).length ≤ 1 := by
  cases bindings with
  | nil => simp [activeHeads, dedupActiveHeads]
  | cons m rest =>
    obtain ⟨c, parents, hMOp, hNotRec, hLive, hDesc, hNoDel⟩ := hChain m rest rfl
    have hEq := merge_collapses_heads ancestorsOf recalls hMOp hNotRec hLive
      (fun d hd _ sups hDel => hNoDel d hd sups hDel)
      (fun b hb _ c' p' hAdv => (hDesc b hb c' p' hAdv).2.1)
      (fun b hb _ c' p' hAdv => ⟨(hDesc b hb c' p' hAdv).1, (hDesc b hb c' p' hAdv).2.2⟩)
    rw [hEq]
    simp

/-! ## Tier-Scoped Branch & Tag Resolution (Authenticated `snap.recalls`) -/

private def resolveBranchFromTiers (requiredLocal : List Provenance.ScopedLabel)
    (recalls : RecallSet) (ancestorsOf : Digest → List Digest)
    (allKeyVariants : List Variant) (named : List RefBinding) (tiers : List Provenance.Tier) :
    Option Variant :=
  Provenance.selectTiered (fun tier =>
    let tierBindings := named.filter fun b => b.variant.satisfiesTier requiredLocal tier
    let tierRaw := allKeyVariants.filter fun v => v.satisfiesTier requiredLocal tier
    let tierTombs := Provenance.activeTierTombstones requiredLocal recalls tier allKeyVariants
    -- Filter out pre-tombstone bindings (both `.advance` history and `.delete`
    -- ops superseded by an active tier tombstone) BEFORE computing `activeHeads`
    -- so pre-tombstone descendants or deletes cannot kill post-tombstone branch
    -- re-creation or rollback at an ancestor commit.
    let liveBindings := tierBindings.filter fun b =>
      !(tierTombs.any fun tomb => Multimap.Retention.tombstoneSupersedes tomb b.variant)
    let heads := (activeHeads ancestorsOf recalls liveBindings).filter fun h =>
      !(tierTombs.any fun tomb => Provenance.variantBetter tomb h.variant)
    match Provenance.pickBestVariant (heads.map (·.variant)) with
    | some winner => .selected winner
    | none =>
      let hadDelete := liveBindings.any fun b =>
        match b.op with
        | .delete _ => !isRecalled recalls b.variant && b.variant.kind == .live
        | .advance _ _ => false
      let hadRecalled :=
        tierBindings.any (fun b =>
          match b.op with
          | .advance _ _ => isRecalled recalls b.variant
          | .delete _ => false) ||
        tierRaw.any (isRecalled recalls)
      Provenance.classifyEmptyTier (hadDelete || !tierTombs.isEmpty) hadRecalled) tiers

/-- Authoritative tier-scoped primary-head branch resolution over `ns = "refs"`
(supporting mutable `.heads` and `.jobs` branches while `.tags` remain
immutable first-wins under `resolveTagWithVariants`) with unfiltered
`allVariants` so raw `EntryKind.tombstone` WAL entries (with `metadata = []`,
needing no dummy `RefOp`) and scrubbed recalled variants are honored natively
per tier, enforcing both compacted `snap.recalls` and immediate uncompacted
`extraRecalls`. -/
def resolveBranchWithVariants (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (ancestorsOf : Digest → List Digest) (allVariants : List Variant)
    (bindings : List RefBinding) (sel : Selector) (name : Name)
    (extraRecalls : RecallSet := ⟨[]⟩) : Option Variant :=
  if !name.valid || !(name.space == .heads || name.space == .jobs) then none
  else if !Provenance.freshnessPolicyAllowed env.minFreshness sel.freshness then none
  else if !Provenance.checkFreshness env.sigScheme env.snapshotKeys env.tsKeys
      env.catalogId env.domain sel.freshness sel.localFloorSeq env.now snap ts then none
  else
    let keyVars := allVariants.filter fun v => v.ns == refsNamespace && v.key == name.render
    let named := bindings.filter fun b =>
      b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render
    resolveBranchFromTiers sel.requiredLocal (Provenance.effectiveRecalls snap extraRecalls)
      ancestorsOf keyVars named (Provenance.sortTiersDesc sel.tiers)

/-- Authoritative tier-scoped primary-head branch resolution over `ns = "refs"`.
Delegates to `resolveBranchWithVariants` with `allVariants := bindings.map (·.variant)`. -/
def resolveBranch (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (ancestorsOf : Digest → List Digest) (bindings : List RefBinding)
    (sel : Selector) (name : Name) (extraRecalls : RecallSet := ⟨[]⟩) : Option Variant :=
  resolveBranchWithVariants env snap ts ancestorsOf (bindings.map (·.variant)) bindings sel name
    extraRecalls

/-- **Untrusted Writer Cannot Suppress Trusted Branch (With Raw Variants)
(`untrusted_writer_cannot_suppress_trusted_branch_withVariants`):**
Appending arbitrary raw variants `untrustedVars` (including raw
`EntryKind.tombstone` or recalled variants) and bindings `untrusted` that do
NOT satisfy any tier in `sel.tiers` leaves `resolveBranchWithVariants`
bit-for-bit identical! -/
theorem untrusted_writer_cannot_suppress_trusted_branch_withVariants
    (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (ancestorsOf : Digest → List Digest) (sel : Selector) (name : Name)
    {trustedVars untrustedVars : List Variant} {trusted untrusted : List RefBinding}
    (hUntrustedVars : ∀ v ∈ untrustedVars, ∀ t ∈ Provenance.sortTiersDesc sel.tiers,
      v.satisfiesTier sel.requiredLocal t = false)
    (hUntrusted : ∀ b ∈ untrusted, ∀ t ∈ Provenance.sortTiersDesc sel.tiers,
      b.variant.satisfiesTier sel.requiredLocal t = false) :
    resolveBranchWithVariants env snap ts ancestorsOf
      (trustedVars ++ untrustedVars) (trusted ++ untrusted) sel name =
      resolveBranchWithVariants env snap ts ancestorsOf trustedVars trusted sel name := by
  unfold resolveBranchWithVariants
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · suffices ∀ tiers,
            (∀ v ∈ untrustedVars, ∀ t ∈ tiers, v.satisfiesTier sel.requiredLocal t = false) →
            (∀ b ∈ untrusted, ∀ t ∈ tiers, b.variant.satisfiesTier sel.requiredLocal t = false) →
            resolveBranchFromTiers sel.requiredLocal (Provenance.effectiveRecalls snap ⟨[]⟩) ancestorsOf
              ((trustedVars ++ untrustedVars).filter fun v =>
                v.ns == refsNamespace && v.key == name.render)
              ((trusted ++ untrusted).filter fun b =>
                b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render) tiers =
            resolveBranchFromTiers sel.requiredLocal (Provenance.effectiveRecalls snap ⟨[]⟩) ancestorsOf
              (trustedVars.filter fun v =>
                v.ns == refsNamespace && v.key == name.render)
              (trusted.filter fun b =>
                b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render) tiers by
          exact this (Provenance.sortTiersDesc sel.tiers) hUntrustedVars hUntrusted
        intro tiers hUV hU
        unfold resolveBranchFromTiers
        apply Provenance.selectTiered_order_independent
        intro tier hTier
        have hDropB :
            ((untrusted.filter fun b =>
              b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
              fun b => b.variant.satisfiesTier sel.requiredLocal tier) = [] := by
          apply List.filter_eq_nil_iff.mpr
          intro b hb
          have hIn : b ∈ untrusted := (List.mem_filter.mp hb).1
          simp [hU b hIn tier hTier]
        have hDropV :
            ((untrustedVars.filter fun v => v.ns == refsNamespace && v.key == name.render).filter
              fun v => v.satisfiesTier sel.requiredLocal tier) = [] := by
          apply List.filter_eq_nil_iff.mpr
          intro v hv
          have hIn : v ∈ untrustedVars := (List.mem_filter.mp hv).1
          simp [hUV v hIn tier hTier]
        have hTierEq :
            (((trusted ++ untrusted).filter fun b =>
              b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
              fun b => b.variant.satisfiesTier sel.requiredLocal tier) =
            ((trusted.filter fun b =>
              b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
              fun b => b.variant.satisfiesTier sel.requiredLocal tier) := by
          rw [List.filter_append, List.filter_append, hDropB, List.append_nil]
        have hRawEq :
            (((trustedVars ++ untrustedVars).filter fun v =>
              v.ns == refsNamespace && v.key == name.render).filter
              fun v => v.satisfiesTier sel.requiredLocal tier) =
            ((trustedVars.filter fun v =>
              v.ns == refsNamespace && v.key == name.render).filter
              fun v => v.satisfiesTier sel.requiredLocal tier) := by
          rw [List.filter_append, List.filter_append, hDropV, List.append_nil]
        simp only [Provenance.activeTierTombstones, hTierEq, hRawEq]

/-- **Untrusted Writer Cannot Suppress Trusted Branch (`untrusted_writer_cannot_suppress_trusted_branch`):**
Appending arbitrary bindings `untrusted` (including `.delete` or forged `.advance`
ops) whose variants do NOT satisfy ANY tier in `sel.tiers` leaves `resolveBranch`
bit-for-bit identical! -/
theorem untrusted_writer_cannot_suppress_trusted_branch
    (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (ancestorsOf : Digest → List Digest) (sel : Selector) (name : Name)
    {trusted untrusted : List RefBinding}
    (hUntrusted : ∀ b ∈ untrusted, ∀ t ∈ Provenance.sortTiersDesc sel.tiers,
      b.variant.satisfiesTier sel.requiredLocal t = false) :
    resolveBranch env snap ts ancestorsOf (trusted ++ untrusted) sel name =
      resolveBranch env snap ts ancestorsOf trusted sel name := by
  unfold resolveBranch resolveBranchWithVariants
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · suffices ∀ tiers, (∀ b ∈ untrusted, ∀ t ∈ tiers,
            b.variant.satisfiesTier sel.requiredLocal t = false) →
            resolveBranchFromTiers sel.requiredLocal (Provenance.effectiveRecalls snap ⟨[]⟩) ancestorsOf
              (((trusted ++ untrusted).map (·.variant)).filter fun v =>
                v.ns == refsNamespace && v.key == name.render)
              ((trusted ++ untrusted).filter fun b =>
                b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render) tiers =
            resolveBranchFromTiers sel.requiredLocal (Provenance.effectiveRecalls snap ⟨[]⟩) ancestorsOf
              ((trusted.map (·.variant)).filter fun v =>
                v.ns == refsNamespace && v.key == name.render)
              (trusted.filter fun b =>
                b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render) tiers by
          exact this (Provenance.sortTiersDesc sel.tiers) hUntrusted
        intro tiers hU
        unfold resolveBranchFromTiers
        apply Provenance.selectTiered_order_independent
        intro tier hTier
        have hDrop :
            (untrusted.filter fun b =>
              b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
              (fun b => b.variant.satisfiesTier sel.requiredLocal tier) = [] := by
          rw [List.filter_eq_nil_iff]
          intro b hb
          have hbIn := (List.mem_filter.mp hb).1
          simp [hU b hbIn tier hTier]
        have hDropRaw :
            ((untrusted.map (·.variant)).filter fun v =>
              v.ns == refsNamespace && v.key == name.render).filter
              (fun v => v.satisfiesTier sel.requiredLocal tier) = [] := by
          rw [List.filter_eq_nil_iff]
          intro v hv
          obtain ⟨b, hbIn, rfl⟩ := List.mem_map.mp (List.mem_filter.mp hv).1
          simp [hU b hbIn tier hTier]
        have hTierEq :
            (((trusted ++ untrusted).filter fun b =>
              b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
              fun b => b.variant.satisfiesTier sel.requiredLocal tier) =
            ((trusted.filter fun b =>
              b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
              fun b => b.variant.satisfiesTier sel.requiredLocal tier) := by
          rw [List.filter_append, List.filter_append, hDrop, List.append_nil]
        have hRawEq :
            ((((trusted ++ untrusted).map (·.variant)).filter fun v =>
              v.ns == refsNamespace && v.key == name.render).filter
              fun v => v.satisfiesTier sel.requiredLocal tier) =
            (((trusted.map (·.variant)).filter fun v =>
              v.ns == refsNamespace && v.key == name.render).filter
              fun v => v.satisfiesTier sel.requiredLocal tier) := by
          rw [List.map_append, List.filter_append, List.filter_append, hDropRaw, List.append_nil]
        simp only [Provenance.activeTierTombstones, hTierEq, hRawEq]

/-- **Branch Recall Barrier (`resolveBranch_respects_recall_barrier`):**
If the highest-priority tier `tier` has `allowFallbackOnRecall = false`, no
surviving active heads in `tier`, and at least one recalled `.advance` binding
matching `tier`, then `resolveBranch` fails closed (`none`) and NEVER falls
back to lower-priority tiers! -/
theorem resolveBranch_respects_recall_barrier
    (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (ancestorsOf : Digest → List Digest) (bindings : List RefBinding)
    (sel : Selector) (name : Name) (tier : Provenance.Tier) (rest : List Provenance.Tier)
    (hSort : Provenance.sortTiersDesc sel.tiers = tier :: rest)
    (hNoFallback : tier.allowFallbackOnRecall = false)
    (hNoHeads :
      let tierBindings := (bindings.filter fun b =>
        b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
        fun b => b.variant.satisfiesTier sel.requiredLocal tier
      let tierTombs := Provenance.activeTierTombstones sel.requiredLocal snap.recalls tier
        ((bindings.map RefBinding.variant).filter fun v => v.ns == refsNamespace && v.key == name.render)
      activeHeads ancestorsOf snap.recalls
        (tierBindings.filter fun b =>
          !(tierTombs.any fun tomb => Multimap.Retention.tombstoneSupersedes tomb b.variant)) = [])
    (hHadRec : ((bindings.filter fun b =>
        b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
        fun b => b.variant.satisfiesTier sel.requiredLocal tier).any
        (fun b => match b.op with | .advance _ _ => isRecalled snap.recalls b.variant | .delete _ => false) = true) :
    resolveBranch env snap ts ancestorsOf bindings sel name = none := by
  have hEff : Provenance.effectiveRecalls snap ⟨[]⟩ = snap.recalls := by
    cases h : snap.recalls; simp [Provenance.effectiveRecalls, h]
  unfold resolveBranch resolveBranchWithVariants
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · rw [hSort, hEff]
        unfold resolveBranchFromTiers
        dsimp only at hNoHeads
        simp only [Provenance.selectTiered, Provenance.classifyEmptyTier,
          hNoHeads, List.filter_nil, List.map_nil, Provenance.pickBestVariant, hHadRec, Bool.true_or, ↓reduceIte]
        split <;> (split at * <;> simp_all)

/-- **Branch Deletion Blocks Lower-Tier Fallback (`resolveBranch_delete_blocks_lower_tier_fallback`):**
When the highest-priority tier `tier` has an admitted non-recalled `.delete`
binding (not superseded by a newer tombstone) that cleared all of its active
heads (`activeHeads ... = []`), `resolveBranch` fails closed (`none`) and NEVER
falls back to lower-priority tiers — even when `tier.allowFallbackOnMiss = true`
and `tier.allowFallbackOnRecall = true`! -/
theorem resolveBranch_delete_blocks_lower_tier_fallback
    (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (ancestorsOf : Digest → List Digest) (bindings : List RefBinding)
    (sel : Selector) (name : Name) (tier : Provenance.Tier) (rest : List Provenance.Tier)
    (hSort : Provenance.sortTiersDesc sel.tiers = tier :: rest)
    (hNoHeads :
      let tierBindings := (bindings.filter fun b =>
        b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
        fun b => b.variant.satisfiesTier sel.requiredLocal tier
      let tierTombs := Provenance.activeTierTombstones sel.requiredLocal snap.recalls tier
        ((bindings.map RefBinding.variant).filter fun v => v.ns == refsNamespace && v.key == name.render)
      activeHeads ancestorsOf snap.recalls
        (tierBindings.filter fun b =>
          !(tierTombs.any fun tomb => Multimap.Retention.tombstoneSupersedes tomb b.variant)) = [])
    (hHadDel :
      let tierBindings := (bindings.filter fun b =>
        b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
        fun b => b.variant.satisfiesTier sel.requiredLocal tier
      let tierTombs := Provenance.activeTierTombstones sel.requiredLocal snap.recalls tier
        ((bindings.map RefBinding.variant).filter fun v => v.ns == refsNamespace && v.key == name.render)
      (tierBindings.filter fun b =>
        !(tierTombs.any fun tomb => Multimap.Retention.tombstoneSupersedes tomb b.variant)).any
        (fun b => match b.op with
          | .delete _ => !isRecalled snap.recalls b.variant && b.variant.kind == .live
          | .advance _ _ => false) = true) :
    resolveBranch env snap ts ancestorsOf bindings sel name = none := by
  have hEff : Provenance.effectiveRecalls snap ⟨[]⟩ = snap.recalls := by
    cases h : snap.recalls; simp [Provenance.effectiveRecalls, h]
  unfold resolveBranch resolveBranchWithVariants
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · rw [hSort, hEff]
        unfold resolveBranchFromTiers
        apply Provenance.selectTiered_blocked
        dsimp only at hNoHeads hHadDel
        simp only [Provenance.classifyEmptyTier,
          hNoHeads, List.filter_nil, List.map_nil, Provenance.pickBestVariant, hHadDel, Bool.true_or, ↓reduceIte]

/-- **First-Class `EntryKind.tombstone` Suppresses Older Branch Heads & Blocks
Lower-Tier Fallback (`resolveBranchWithVariants_tombstone_blocks_fallback`):**
When the highest-priority tier `tier` contains a raw non-recalled `.tombstone`
variant `tomb ∈ allVariants` (even with `metadata = []` and no `RefOp`!) that
beats every surviving active head in `tier` under `Provenance.variantBetter`,
`resolveBranchWithVariants` fails closed (`none`) — suppressing older live heads
AND refusing to fall back to any lower tier in `rest`! -/
theorem resolveBranchWithVariants_tombstone_blocks_fallback
    (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (ancestorsOf : Digest → List Digest) (allVariants : List Variant)
    (bindings : List RefBinding) (sel : Selector) (name : Name)
    (tier : Provenance.Tier) (rest : List Provenance.Tier) {tomb : Variant}
    (hSort : Provenance.sortTiersDesc sel.tiers = tier :: rest)
    (hTombMem : tomb ∈ allVariants)
    (hTombNs : tomb.ns = refsNamespace)
    (hTombKey : tomb.key = name.render)
    (hTombTier : tomb.satisfiesTier sel.requiredLocal tier = true)
    (hTombKind : tomb.kind = .tombstone)
    (hTombNotRec : isRecalled snap.recalls tomb = false)
    (hBeatsAll :
      let tierBindings := (bindings.filter fun b =>
        b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
        fun b => b.variant.satisfiesTier sel.requiredLocal tier
      let tierTombs := Provenance.activeTierTombstones sel.requiredLocal snap.recalls tier
        (allVariants.filter fun v => v.ns == refsNamespace && v.key == name.render)
      ∀ h ∈ activeHeads ancestorsOf snap.recalls
        (tierBindings.filter fun b =>
          !(tierTombs.any fun t => Multimap.Retention.tombstoneSupersedes t b.variant)),
        Provenance.variantBetter tomb h.variant = true) :
    resolveBranchWithVariants env snap ts ancestorsOf allVariants bindings sel name = none := by
  have hEff : Provenance.effectiveRecalls snap ⟨[]⟩ = snap.recalls := by
    cases h : snap.recalls; simp [Provenance.effectiveRecalls, h]
  unfold resolveBranchWithVariants
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · rw [hSort, hEff]
        unfold resolveBranchFromTiers
        apply Provenance.selectTiered_blocked
        dsimp only at hBeatsAll
        let keyVars := allVariants.filter fun v => v.ns == refsNamespace && v.key == name.render
        let tierTombs := Provenance.activeTierTombstones sel.requiredLocal snap.recalls tier keyVars
        let tierBindings := (bindings.filter fun b =>
          b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
          fun b => b.variant.satisfiesTier sel.requiredLocal tier
        let liveBindings := tierBindings.filter fun b =>
          !(tierTombs.any fun t => Multimap.Retention.tombstoneSupersedes t b.variant)
        have hTombIn : tomb ∈ tierTombs :=
          List.mem_filter.mpr ⟨List.mem_filter.mpr
            ⟨List.mem_filter.mpr ⟨hTombMem, by simp [hTombNs, hTombKey]⟩, hTombTier⟩,
            by simp [hTombKind, hTombNotRec]⟩
        have hHeadsNil : ((activeHeads ancestorsOf snap.recalls liveBindings).filter fun h =>
            !(tierTombs.any fun t => Provenance.variantBetter t h.variant)) = [] := by
          rw [List.filter_eq_nil_iff]
          intro h hh
          have hAny : (tierTombs.any fun t => Provenance.variantBetter t h.variant) = true :=
            List.any_eq_true.mpr ⟨tomb, hTombIn, hBeatsAll h hh⟩
          rw [hAny]
          decide
        have hNonEmp : tierTombs.isEmpty = false := by
          cases hF : tierTombs with
          | nil => rw [hF] at hTombIn; cases hTombIn
          | cons _ _ => rfl
        change (match Provenance.pickBestVariant
            (((activeHeads ancestorsOf snap.recalls liveBindings).filter fun h =>
              !(tierTombs.any fun t => Provenance.variantBetter t h.variant)).map (·.variant)) with
          | some w => Provenance.TierOutcome.selected w
          | none => Provenance.classifyEmptyTier (_ || !tierTombs.isEmpty) _) = .blocked
        simp only [hHeadsNil, List.map_nil, Provenance.pickBestVariant, hNonEmp, Bool.not_false,
          Bool.or_true, Provenance.classifyEmptyTier, ↓reduceIte]

/-- Corollary of `resolveBranchWithVariants_tombstone_blocks_fallback` for `resolveBranch`. -/
theorem resolveBranch_tombstone_blocks_fallback
    (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (ancestorsOf : Digest → List Digest) (bindings : List RefBinding)
    (sel : Selector) (name : Name) (tier : Provenance.Tier) (rest : List Provenance.Tier)
    {tomb : RefBinding}
    (hSort : Provenance.sortTiersDesc sel.tiers = tier :: rest)
    (hTombMem : tomb ∈ bindings)
    (hTombNs : tomb.variant.ns = refsNamespace)
    (hTombKey : tomb.variant.key = name.render)
    (hTombTier : tomb.variant.satisfiesTier sel.requiredLocal tier = true)
    (hTombKind : tomb.variant.kind = .tombstone)
    (hTombNotRec : isRecalled snap.recalls tomb.variant = false)
    (hBeatsAll :
      let tierBindings := (bindings.filter fun b =>
        b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
        fun b => b.variant.satisfiesTier sel.requiredLocal tier
      let tierTombs := Provenance.activeTierTombstones sel.requiredLocal snap.recalls tier
        ((bindings.map RefBinding.variant).filter fun v => v.ns == refsNamespace && v.key == name.render)
      ∀ h ∈ activeHeads ancestorsOf snap.recalls
        (tierBindings.filter fun b =>
          !(tierTombs.any fun t => Multimap.Retention.tombstoneSupersedes t b.variant)),
        Provenance.variantBetter tomb.variant h.variant = true) :
    resolveBranch env snap ts ancestorsOf bindings sel name = none :=
  resolveBranchWithVariants_tombstone_blocks_fallback env snap ts ancestorsOf
    (bindings.map RefBinding.variant) bindings sel name tier rest hSort
    (List.mem_map.mpr ⟨tomb, hTombMem, rfl⟩) hTombNs hTombKey hTombTier hTombKind
    hTombNotRec hBeatsAll

/-- **Post-Tombstone Branch Re-Creation at an Ancestor Survives
(`post_tombstone_recreate_at_ancestor_survives`):**
When a tier tombstone `tomb ∈ allVariants` supersedes earlier branch bindings
`preTomb` (including descendants `cNew` of `cAnc` and earlier `.delete [cAnc]`
ops), filtering `tierBindings` by `tombstoneSupersedes` BEFORE `activeHeads`
ensures that re-creating the branch at ancestor `cAnc` via `bRecreate` resolves
to `some bRecreate.variant` rather than being suppressed by pre-tombstone DAG
descendants or pre-tombstone deletes! -/
theorem post_tombstone_recreate_at_ancestor_survives
    (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (ancestorsOf : Digest → List Digest)
    (sel : Selector) (name : Name) (tier : Provenance.Tier) (rest : List Provenance.Tier)
    (extraRecalls : RecallSet := ⟨[]⟩)
    {tomb : Variant} {bRecreate : RefBinding} {preTomb : List RefBinding}
    {cAnc : Digest} {parents : List Digest}
    (hValid : name.valid = true)
    (hSpace : name.space = .heads ∨ name.space = .jobs)
    (hPol : Provenance.freshnessPolicyAllowed env.minFreshness sel.freshness = true)
    (hFresh : Provenance.checkFreshness env.sigScheme env.snapshotKeys env.tsKeys
      env.catalogId env.domain sel.freshness sel.localFloorSeq env.now snap ts = true)
    (hSort : Provenance.sortTiersDesc sel.tiers = tier :: rest)
    (hTombNs : tomb.ns = refsNamespace) (hTombKey : tomb.key = name.render)
    (hTombTier : tomb.satisfiesTier sel.requiredLocal tier = true)
    (hTombKind : tomb.kind = .tombstone)
    (hTombNotRec : isRecalled (Provenance.effectiveRecalls snap extraRecalls) tomb = false)
    (hPreSup : ∀ b ∈ preTomb, Multimap.Retention.tombstoneSupersedes tomb b.variant = true)
    (hRecName : bRecreate.name = name)
    (hRecNs : bRecreate.variant.ns = refsNamespace)
    (hRecKey : bRecreate.variant.key = name.render)
    (hRecTier : bRecreate.variant.satisfiesTier sel.requiredLocal tier = true)
    (hRecKind : bRecreate.variant.kind = .live)
    (hRecOp : bRecreate.op = .advance cAnc parents)
    (hRecNotRec : isRecalled (Provenance.effectiveRecalls snap extraRecalls) bRecreate.variant = false)
    (hRecNotSup : Multimap.Retention.tombstoneSupersedes tomb bRecreate.variant = false)
    (hRecBeatsTomb : Provenance.variantBetter tomb bRecreate.variant = false) :
    resolveBranchWithVariants env snap ts ancestorsOf
      (tomb :: bRecreate.variant :: preTomb.map RefBinding.variant)
      (bRecreate :: preTomb) sel name extraRecalls = some bRecreate.variant := by
  have hSpaceB : (name.space == .heads || name.space == .jobs) = true := by
    rcases hSpace with h | h <;> simp [h]
  unfold resolveBranchWithVariants
  simp only [hValid, hSpaceB, hPol, hFresh, Bool.not_true, Bool.false_or, Bool.false_eq_true,
    ↓reduceIte, hSort]
  unfold resolveBranchFromTiers
  apply Provenance.selectTiered_selected
  let effRec := Provenance.effectiveRecalls snap extraRecalls
  let keyVars := (tomb :: bRecreate.variant :: preTomb.map RefBinding.variant).filter fun v =>
    v.ns == refsNamespace && v.key == name.render
  let tierTombs := Provenance.activeTierTombstones sel.requiredLocal effRec tier keyVars
  have hTombIn : tomb ∈ tierTombs :=
    List.mem_filter.mpr ⟨List.mem_filter.mpr
      ⟨List.mem_filter.mpr ⟨List.mem_cons_self, by simp [hTombNs, hTombKey]⟩, hTombTier⟩,
      by simp [effRec, hTombKind, hTombNotRec]⟩
  have hOnlyTomb : ∀ t ∈ tierTombs, t = tomb := by
    intro t ht
    have ht1 := List.mem_filter.mp ht
    have ht2 := List.mem_filter.mp ht1.1
    have ht3 := List.mem_filter.mp ht2.1
    have htKind : t.kind = .tombstone :=
      beq_iff_eq.mp ((Bool.and_eq_true _ _).mp ht1.2).1
    rcases List.mem_cons.mp ht3.1 with rfl | hRest
    · rfl
    · rcases List.mem_cons.mp hRest with rfl | hInPre
      · rw [hRecKind] at htKind; cases htKind
      · obtain ⟨b, hbIn, rfl⟩ := List.mem_map.mp hInPre
        have hSup := hPreSup b hbIn
        unfold Multimap.Retention.tombstoneSupersedes at hSup
        simp [htKind] at hSup
  have hPreFiltered :
      (((preTomb.filter fun b =>
          b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
          fun b => b.variant.satisfiesTier sel.requiredLocal tier).filter fun b =>
          !(tierTombs.any fun t => Multimap.Retention.tombstoneSupersedes t b.variant)) = [] := by
    rw [List.filter_eq_nil_iff]
    intro b hb
    have hbPre : b ∈ preTomb := (List.mem_filter.mp (List.mem_filter.mp hb).1).1
    have hAny : (tierTombs.any fun t => Multimap.Retention.tombstoneSupersedes t b.variant) = true :=
      List.any_eq_true.mpr ⟨tomb, hTombIn, hPreSup b hbPre⟩
    simp [hAny]
  have hRecNotSupAll : (tierTombs.any fun t => Multimap.Retention.tombstoneSupersedes t bRecreate.variant) = false := by
    rw [List.any_eq_false]
    intro t ht
    rw [hOnlyTomb t ht, hRecNotSup]
    decide
  have hRecNotBeatenAll : (tierTombs.any fun t => Provenance.variantBetter t bRecreate.variant) = false := by
    rw [List.any_eq_false]
    intro t ht
    rw [hOnlyTomb t ht, hRecBeatsTomb]
    decide
  have hLiveEq :
      ((((bRecreate :: preTomb).filter fun b =>
          b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
          fun b => b.variant.satisfiesTier sel.requiredLocal tier).filter fun b =>
          !(tierTombs.any fun t => Multimap.Retention.tombstoneSupersedes t b.variant)) = [bRecreate] := by
    simp only [List.filter_cons, hRecName, hRecNs, hRecKey, hRecTier, beq_self_eq_true,
      Bool.and_self, ↓reduceIte, hRecNotSupAll, Bool.not_false, hPreFiltered]
  have hHeadsEq :
      ((activeHeads ancestorsOf effRec [bRecreate]).filter fun h =>
        !(tierTombs.any fun t => Provenance.variantBetter t h.variant)) = [bRecreate] := by
    simp [activeHeads, isSupersededByDelete, isStrictAncestorOfAdmitted, dedupActiveHeads,
      effRec, hRecNotRec, hRecKind, hRecOp, hRecNotBeatenAll]
  change (match Provenance.pickBestVariant
      (((activeHeads ancestorsOf effRec
        ((((bRecreate :: preTomb).filter fun b =>
          b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render).filter
          fun b => b.variant.satisfiesTier sel.requiredLocal tier).filter fun b =>
          !(tierTombs.any fun t => Multimap.Retention.tombstoneSupersedes t b.variant))).filter fun h =>
        !(tierTombs.any fun t => Provenance.variantBetter t h.variant)).map (·.variant)) with
    | some w => Provenance.TierOutcome.selected w
    | none => _) = .selected bRecreate.variant
  rw [hLiveEq, hHeadsEq]
  rfl

/-- **Immediate Uncompacted Recall Enforcement (Branches):**
No variant recalled in `extraRecalls` can ever be returned by
`resolveBranchWithVariants` — even before compaction folds `extraRecalls` into
`snap.recalls`. -/
theorem resolveBranchWithVariants_hides_extraRecalls
    (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (ancestorsOf : Digest → List Digest) (allVariants : List Variant)
    (bindings : List RefBinding) (sel : Selector) (name : Name)
    (extraRecalls : RecallSet) {v : Variant}
    (hRec : isRecalled extraRecalls v = true) :
    resolveBranchWithVariants env snap ts ancestorsOf allVariants bindings sel name extraRecalls ≠ some v := by
  intro hSome
  unfold resolveBranchWithVariants at hSome
  split at hSome; · cases hSome
  split at hSome; · cases hSome
  split at hSome; · cases hSome
  unfold resolveBranchFromTiers at hSome
  obtain ⟨tier, _, hEval⟩ := Provenance.selectTiered_some hSome
  dsimp only at hEval
  cases hPick : Provenance.pickBestVariant _ with
  | none =>
    rw [hPick] at hEval
    exact Provenance.classifyEmptyTier_ne_selected _ _ _ hEval
  | some w =>
    rw [hPick] at hEval
    cases hEval
    have hwMem := Provenance.pickBestVariant_mem hPick
    obtain ⟨b, hbHead, rfl⟩ := List.mem_map.mp hwMem
    have hbActive := (List.mem_filter.mp hbHead).1
    unfold activeHeads at hbActive
    have hbFilt := (List.mem_filter.mp (mem_dedupActiveHeads_subset hbActive)).1
    have hbNotRec := (List.mem_filter.mp hbFilt).2
    simp only [Bool.and_eq_true, Bool.not_eq_true', Provenance.isRecalled_effectiveRecalls_iff,
      hRec, Bool.or_true] at hbNotRec
    cases hbNotRec.1

/-- Earliest-wins ordering for immutable tag bindings: smaller `attestedAt`,
breaking ties by lexicographically smaller `variantId.bytes`. -/
def tagEarlier (a b : Variant) : Bool :=
  decide (a.attestedAt < b.attestedAt) ||
    ((a.attestedAt == b.attestedAt) && decide (a.variantId.bytes < b.variantId.bytes))

/-- Picks the earliest variant under `tagEarlier` (first-wins immutability). -/
def pickEarliestVariant : List Variant → Option Variant
  | [] => none
  | v :: rest =>
    match pickEarliestVariant rest with
    | none => some v
    | some best => if tagEarlier v best then some v else some best

private theorem bytes_lt_asymm {a b : Bytes} (ab : a < b) : ¬ (b < a) :=
  fun ba => List.lt_irrefl a (List.lt_trans ab ba)

private theorem bytes_lt_trichotomy (a b : Bytes) : a < b ∨ a = b ∨ b < a := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => exact .inr (.inl rfl)
    | cons _ _ => exact .inl (by simp)
  | cons x xs ih =>
    cases b with
    | nil => exact .inr (.inr (by simp))
    | cons y ys =>
      rcases Nat.lt_trichotomy x.toNat y.toNat with hLt | hEq | hGt
      · exact .inl (List.Lex.rel hLt)
      · have hXY : x = y := UInt8.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hEq)
        subst hXY
        rcases ih ys with hL | rfl | hR
        · exact .inl (List.Lex.cons hL)
        · exact .inr (.inl rfl)
        · exact .inr (.inr (List.Lex.cons hR))
      · exact .inr (.inr (List.Lex.rel hGt))

private theorem tagEarlier_asymm {a b : Variant} (h : tagEarlier a b = true) :
    tagEarlier b a = false := by
  simp only [tagEarlier, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
  simp only [tagEarlier, Bool.or_eq_false_iff, Bool.and_eq_false_iff, decide_eq_false_iff_not,
    beq_eq_false_iff_ne]
  rcases h with hLt | ⟨hEq, hBytes⟩
  · exact ⟨by omega, .inl (by omega)⟩
  · refine ⟨by omega, .inr ?_⟩
    exact bytes_lt_asymm hBytes

private theorem tagEarlier_total {a b : Variant}
    (hNe : a.attestedAt ≠ b.attestedAt ∨ a.variantId.bytes ≠ b.variantId.bytes) :
    tagEarlier a b = true ∨ tagEarlier b a = true := by
  simp only [tagEarlier, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq]
  rcases Nat.lt_trichotomy a.attestedAt b.attestedAt with hLt | hEq | hGt
  · exact .inl (.inl hLt)
  · rcases hNe with hTime | hId
    · exact absurd hEq hTime
    · rcases bytes_lt_trichotomy a.variantId.bytes b.variantId.bytes with hBLt | hBEq | hBGt
      · exact .inl (.inr ⟨hEq, hBLt⟩)
      · exact absurd hBEq hId
      · exact .inr (.inr ⟨hEq.symm, hBGt⟩)
  · exact .inr (.inl hGt)

private theorem tagEarlier_trans {a b c : Variant}
    (hab : tagEarlier a b = true) (hbc : tagEarlier b c = true) :
    tagEarlier a c = true := by
  simp only [tagEarlier, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hab hbc ⊢
  rcases hab with h1 | ⟨e1, b1⟩ <;> rcases hbc with h2 | ⟨e2, b2⟩
  · exact .inl (Nat.lt_trans h1 h2)
  · exact .inl (e2 ▸ h1)
  · exact .inl (e1 ▸ h2)
  · exact .inr ⟨e1.trans e2, List.lt_trans b1 b2⟩

private theorem pickEarliestVariant_eq_none_iff (vs : List Variant) :
    pickEarliestVariant vs = none ↔ vs = [] := by
  cases vs with
  | nil => simp [pickEarliestVariant]
  | cons a as =>
    simp only [pickEarliestVariant, reduceCtorEq, iff_false]
    cases pickEarliestVariant as with
    | none => intro h; cases h
    | some b => by_cases h : tagEarlier a b <;> simp [h]

theorem pickEarliestVariant_mem {vs : List Variant} {w : Variant}
    (h : pickEarliestVariant vs = some w) : w ∈ vs := by
  induction vs generalizing w with
  | nil => cases h
  | cons v rest ih =>
    unfold pickEarliestVariant at h
    cases hRest : pickEarliestVariant rest with
    | none => rw [hRest] at h; cases h; exact List.mem_cons_self
    | some b =>
      rw [hRest] at h
      cases hE : tagEarlier v b with
      | true =>
        simp only [hE, ↓reduceIte, Option.some.injEq] at h
        subst h; exact List.mem_cons_self
      | false =>
        simp only [hE, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at h
        subst h; exact List.mem_cons_of_mem _ (ih hRest)

private theorem pickEarliestVariant_min {vs : List Variant} {w x : Variant}
    (h : pickEarliestVariant vs = some w) (hx : x ∈ vs)
    (hNe : x.attestedAt ≠ w.attestedAt ∨ x.variantId.bytes ≠ w.variantId.bytes) :
    tagEarlier w x = true := by
  induction vs generalizing w with
  | nil => cases hx
  | cons v rest ih =>
    unfold pickEarliestVariant at h
    cases hRest : pickEarliestVariant rest with
    | none =>
      rw [hRest] at h; cases h
      have hNil := (pickEarliestVariant_eq_none_iff rest).mp hRest
      subst hNil
      cases List.mem_singleton.mp hx
      rcases hNe with hT | hI <;> exact absurd rfl (by assumption)
    | some b =>
      rw [hRest] at h
      cases hE : tagEarlier v b with
      | true =>
        simp only [hE, ↓reduceIte, Option.some.injEq] at h
        subst h
        rcases List.mem_cons.mp hx with rfl | hxRest
        · rcases hNe with hT | hI <;> exact absurd rfl (by assumption)
        · by_cases hEqB : x.attestedAt = b.attestedAt ∧ x.variantId.bytes = b.variantId.bytes
          · simp only [tagEarlier, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hE ⊢
            rcases hE with hLt | ⟨hT, hB⟩
            · exact .inl (hEqB.1 ▸ hLt)
            · exact .inr ⟨hT.trans hEqB.1.symm, hEqB.2 ▸ hB⟩
          · have hNeB : x.attestedAt ≠ b.attestedAt ∨ x.variantId.bytes ≠ b.variantId.bytes := by
              by_cases hT : x.attestedAt = b.attestedAt
              · exact .inr fun hI => hEqB ⟨hT, hI⟩
              · exact .inl hT
            exact tagEarlier_trans hE (ih hRest hxRest hNeB)
      | false =>
        simp only [hE, Bool.false_eq_true, ↓reduceIte, Option.some.injEq] at h
        subst h
        rcases List.mem_cons.mp hx with rfl | hxRest
        · rcases tagEarlier_total hNe with hVB | hBV
          · rw [hE] at hVB; cases hVB
          · exact hBV
        · exact ih hRest hxRest hNe

/-- **Order Independence of Earliest-Tag Selection (`pickEarliestVariant_order_independent`):**
Any two lists `xs ys : List Variant` containing the exact same set of variants
(with distinct `(attestedAt, variantId.bytes)` keys for distinct variants) yield
the EXACT same `pickEarliestVariant` result regardless of arrival/compaction order! -/
theorem pickEarliestVariant_order_independent {xs ys : List Variant}
    (hSame : ∀ v, v ∈ xs ↔ v ∈ ys)
    (hKeyInj : ∀ a ∈ xs, ∀ b ∈ xs,
      a.attestedAt = b.attestedAt → a.variantId.bytes = b.variantId.bytes → a = b) :
    pickEarliestVariant xs = pickEarliestVariant ys := by
  cases hx : pickEarliestVariant xs with
  | none =>
    have hXNil := (pickEarliestVariant_eq_none_iff xs).mp hx
    have hYNil : ys = [] := by
      cases ys with
      | nil => rfl
      | cons y _ =>
        have hIn := (hSame y).mpr List.mem_cons_self
        rw [hXNil] at hIn; cases hIn
    rw [hYNil]; rfl
  | some wx =>
    cases hy : pickEarliestVariant ys with
    | none =>
      have hYNil := (pickEarliestVariant_eq_none_iff ys).mp hy
      have hIn := (hSame wx).mp (pickEarliestVariant_mem hx)
      rw [hYNil] at hIn; cases hIn
    | some wy =>
      congr 1
      have hWxInX : wx ∈ xs := pickEarliestVariant_mem hx
      have hWyInY : wy ∈ ys := pickEarliestVariant_mem hy
      have hWxInY : wx ∈ ys := (hSame wx).mp hWxInX
      have hWyInX : wy ∈ xs := (hSame wy).mpr hWyInY
      by_cases hKeyEq : wx.attestedAt = wy.attestedAt ∧ wx.variantId.bytes = wy.variantId.bytes
      · exact hKeyInj wx hWxInX wy hWyInX hKeyEq.1 hKeyEq.2
      · have hNe : wy.attestedAt ≠ wx.attestedAt ∨ wy.variantId.bytes ≠ wx.variantId.bytes := by
          by_cases hT : wy.attestedAt = wx.attestedAt
          · exact .inr fun hI => hKeyEq ⟨hT.symm, hI.symm⟩
          · exact .inl hT
        have h1 : tagEarlier wx wy = true := pickEarliestVariant_min hx hWyInX hNe
        have hNe' : wx.attestedAt ≠ wy.attestedAt ∨ wx.variantId.bytes ≠ wy.variantId.bytes :=
          hNe.elim (fun h => .inl h.symm) (fun h => .inr h.symm)
        have h2 : tagEarlier wy wx = true := pickEarliestVariant_min hy hWxInY hNe'
        rw [tagEarlier_asymm h1] at h2
        cases h2

/-- **Backdated Tag Cannot Hijack (`backdated_tag_cannot_hijack`):**
Because `Wal.effectiveAttestedAt` clamps every entry symmetrically into
`[serverCreatedAt - Wal.maxAttestSkew, serverCreatedAt]`, any established tag
written at `t₁` strictly beats an adversarial tag written later at
`t₂ > t₁ + Wal.maxAttestSkew` — even if the attacker sets `e₂.attestedAt = 0`! -/
theorem backdated_tag_cannot_hijack (e₁ e₂ : Wal.WalEntry) {t₁ t₂ : Nat}
    (hLater : t₁ + Wal.maxAttestSkew < t₂)
    (v₁ v₂ : Variant)
    (hV1 : v₁.attestedAt = Wal.effectiveAttestedAt e₁ t₁)
    (hV2 : v₂.attestedAt = Wal.effectiveAttestedAt e₂ t₂) :
    tagEarlier v₁ v₂ = true ∧ tagEarlier v₂ v₁ = false := by
  have h1 := Wal.effectiveAttestedAt_le_serverCreatedAt e₁ t₁
  have h2 := Wal.effectiveAttestedAt_lower_bound e₂ t₂
  have hLt : v₁.attestedAt < v₂.attestedAt := by omega
  have hEar : tagEarlier v₁ v₂ = true := by
    simp [tagEarlier, hLt]
  exact ⟨hEar, tagEarlier_asymm hEar⟩

private def resolveTagFromTiers (requiredLocal : List Provenance.ScopedLabel) (recalls : RecallSet)
    (allKeyVariants : List Variant) (candidates : List Variant) (tiers : List Provenance.Tier) :
    Option Variant :=
  Provenance.selectTiered (fun tier =>
    let matching := candidates.filter fun v => v.satisfiesTier requiredLocal tier
    let tierRaw := allKeyVariants.filter fun v => v.satisfiesTier requiredLocal tier
    let tierTombs := Provenance.activeTierTombstones requiredLocal recalls tier allKeyVariants
    let nonRecalled := (matching.filter fun v => !isRecalled recalls v).filter fun v =>
      !(tierTombs.any fun tomb => Provenance.variantBetter tomb v)
    match pickEarliestVariant nonRecalled with
    | some winner => .selected winner
    | none =>
      let hadRecalled := matching.any (isRecalled recalls) || tierRaw.any (isRecalled recalls)
      Provenance.classifyEmptyTier (!tierTombs.isEmpty) hadRecalled) tiers

/-- Authoritative first-wins tag resolution (`name.space = .tags`) over
`ns = "refs"` with unfiltered `allVariants` so raw `EntryKind.tombstone` WAL
entries (with `metadata = []`, needing no dummy `RefOp`) and scrubbed recalled
variants suppress beaten tags and block lower-tier fallback natively per tier,
enforcing both compacted `snap.recalls` and immediate uncompacted `extraRecalls`. -/
def resolveTagWithVariants (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (allVariants : List Variant) (bindings : List RefBinding)
    (sel : Selector) (name : Name) (extraRecalls : RecallSet := ⟨[]⟩) : Option Variant :=
  if name.space != .tags || !name.valid then none
  else if !Provenance.freshnessPolicyAllowed env.minFreshness sel.freshness then none
  else if !Provenance.checkFreshness env.sigScheme env.snapshotKeys env.tsKeys
      env.catalogId env.domain sel.freshness sel.localFloorSeq env.now snap ts then none
  else
    let keyVars := allVariants.filter fun v => v.ns == refsNamespace && v.key == name.render
    let candidates := bindings.filterMap fun b =>
      if b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render &&
          b.variant.kind == .live then
        match b.op with
        | .advance _ _ => some b.variant
        | .delete _ => none
      else none
    resolveTagFromTiers sel.requiredLocal (Provenance.effectiveRecalls snap extraRecalls)
      keyVars candidates (Provenance.sortTiersDesc sel.tiers)

/-- Authoritative first-wins tag resolution (`name.space = .tags`) over
`ns = "refs"`. Delegates to `resolveTagWithVariants` with
`allVariants := bindings.map (·.variant)`. -/
def resolveTag (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (bindings : List RefBinding) (sel : Selector) (name : Name)
    (extraRecalls : RecallSet := ⟨[]⟩) : Option Variant :=
  resolveTagWithVariants env snap ts (bindings.map (·.variant)) bindings sel name extraRecalls

/-- **Untrusted Writer Cannot Suppress Trusted Tag (With Raw Variants)
(`untrusted_writer_cannot_suppress_trusted_tag_withVariants`):**
Appending arbitrary raw variants `untrustedVars` (including raw
`EntryKind.tombstone` or recalled variants) and bindings `untrusted` that do
NOT satisfy any tier in `sel.tiers` leaves `resolveTagWithVariants`
bit-for-bit identical! -/
theorem untrusted_writer_cannot_suppress_trusted_tag_withVariants
    (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (sel : Selector) (name : Name)
    {trustedVars untrustedVars : List Variant} {trusted untrusted : List RefBinding}
    (hUntrustedVars : ∀ v ∈ untrustedVars, ∀ t ∈ Provenance.sortTiersDesc sel.tiers,
      v.satisfiesTier sel.requiredLocal t = false)
    (hUntrusted : ∀ b ∈ untrusted, ∀ t ∈ Provenance.sortTiersDesc sel.tiers,
      b.variant.satisfiesTier sel.requiredLocal t = false) :
    resolveTagWithVariants env snap ts
      (trustedVars ++ untrustedVars) (trusted ++ untrusted) sel name =
      resolveTagWithVariants env snap ts trustedVars trusted sel name := by
  unfold resolveTagWithVariants
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · let extract : RefBinding → Option Variant := fun b =>
          if b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render &&
              b.variant.kind == .live then
            match b.op with
            | .advance _ _ => some b.variant
            | .delete _ => none
          else none
        suffices ∀ tiers,
            (∀ v ∈ untrustedVars, ∀ t ∈ tiers, v.satisfiesTier sel.requiredLocal t = false) →
            (∀ b ∈ untrusted, ∀ t ∈ tiers, b.variant.satisfiesTier sel.requiredLocal t = false) →
            resolveTagFromTiers sel.requiredLocal (Provenance.effectiveRecalls snap ⟨[]⟩)
              ((trustedVars ++ untrustedVars).filter fun v =>
                v.ns == refsNamespace && v.key == name.render)
              ((trusted ++ untrusted).filterMap extract) tiers =
            resolveTagFromTiers sel.requiredLocal (Provenance.effectiveRecalls snap ⟨[]⟩)
              (trustedVars.filter fun v =>
                v.ns == refsNamespace && v.key == name.render)
              (trusted.filterMap extract) tiers by
          exact this (Provenance.sortTiersDesc sel.tiers) hUntrustedVars hUntrusted
        intro tiers hUV hU
        unfold resolveTagFromTiers
        apply Provenance.selectTiered_order_independent
        intro tier hTier
        have hDropC :
            ((untrusted.filterMap extract).filter
              fun v => v.satisfiesTier sel.requiredLocal tier) = [] := by
          apply List.filter_eq_nil_iff.mpr
          intro v hv
          obtain ⟨b, hb, hEx⟩ := List.mem_filterMap.mp hv
          dsimp only [extract] at hEx
          split at hEx
          · cases hOp : b.op with
            | delete _ => rw [hOp] at hEx; cases hEx
            | advance _ _ =>
              rw [hOp] at hEx
              cases hEx
              simp [hU b hb tier hTier]
          · cases hEx
        have hDropV :
            ((untrustedVars.filter fun v => v.ns == refsNamespace && v.key == name.render).filter
              fun v => v.satisfiesTier sel.requiredLocal tier) = [] := by
          apply List.filter_eq_nil_iff.mpr
          intro v hv
          have hIn : v ∈ untrustedVars := (List.mem_filter.mp hv).1
          simp [hUV v hIn tier hTier]
        have hCandEq :
            (((trusted ++ untrusted).filterMap extract).filter
              fun v => v.satisfiesTier sel.requiredLocal tier) =
            ((trusted.filterMap extract).filter
              fun v => v.satisfiesTier sel.requiredLocal tier) := by
          rw [List.filterMap_append, List.filter_append, hDropC, List.append_nil]
        have hRawEq :
            (((trustedVars ++ untrustedVars).filter fun v =>
              v.ns == refsNamespace && v.key == name.render).filter
              fun v => v.satisfiesTier sel.requiredLocal tier) =
            ((trustedVars.filter fun v =>
              v.ns == refsNamespace && v.key == name.render).filter
              fun v => v.satisfiesTier sel.requiredLocal tier) := by
          rw [List.filter_append, List.filter_append, hDropV, List.append_nil]
        simp only [Provenance.activeTierTombstones, hCandEq, hRawEq]

/-- **First-Class `EntryKind.tombstone` Suppresses Older Tags & Blocks
Lower-Tier Fallback (`resolveTagWithVariants_tombstone_blocks_fallback`):**
When the highest-priority tier `tier` contains a raw non-recalled `.tombstone`
variant `tomb ∈ allVariants` for `(refsNamespace, name.render)` that beats every
non-recalled live candidate tag in `tier` under `Provenance.variantBetter`
(including when `tier` has no live tag), `resolveTagWithVariants` fails closed
(`none`) — suppressing older live tags AND refusing to fall back to any lower
tier in `rest` regardless of `allowFallbackOnMiss` / `allowFallbackOnRecall`! -/
theorem resolveTagWithVariants_tombstone_blocks_fallback
    (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (allVariants : List Variant) (bindings : List RefBinding)
    (sel : Selector) (name : Name) (tier : Provenance.Tier) (rest : List Provenance.Tier)
    {tomb : Variant}
    (hSort : Provenance.sortTiersDesc sel.tiers = tier :: rest)
    (hTombMem : tomb ∈ allVariants)
    (hTombNs : tomb.ns = refsNamespace)
    (hTombKey : tomb.key = name.render)
    (hTombTier : tomb.satisfiesTier sel.requiredLocal tier = true)
    (hTombKind : tomb.kind = .tombstone)
    (hTombNotRec : isRecalled snap.recalls tomb = false)
    (hBeatsAll : ∀ b ∈ bindings, b.name = name → b.variant.ns = refsNamespace →
      b.variant.key = name.render → b.variant.kind = .live →
      b.variant.satisfiesTier sel.requiredLocal tier = true →
      isRecalled snap.recalls b.variant = false →
      Provenance.variantBetter tomb b.variant = true) :
    resolveTagWithVariants env snap ts allVariants bindings sel name = none := by
  have hEff : Provenance.effectiveRecalls snap ⟨[]⟩ = snap.recalls := by
    cases h : snap.recalls; simp [Provenance.effectiveRecalls, h]
  unfold resolveTagWithVariants
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · rw [hSort, hEff]
        unfold resolveTagFromTiers
        apply Provenance.selectTiered_blocked
        simp only [Provenance.activeTierTombstones, Provenance.classifyEmptyTier]
        let keyVars := allVariants.filter fun v => v.ns == refsNamespace && v.key == name.render
        let tierTombs := (keyVars.filter fun v => v.satisfiesTier sel.requiredLocal tier).filter
          fun v => v.kind == .tombstone && !isRecalled snap.recalls v
        have hTombIn : tomb ∈ tierTombs :=
          List.mem_filter.mpr ⟨List.mem_filter.mpr
            ⟨List.mem_filter.mpr ⟨hTombMem, by simp [hTombNs, hTombKey]⟩, hTombTier⟩,
            by simp [hTombKind, hTombNotRec]⟩
        have hNonEmp : tierTombs.isEmpty = false := by
          cases hF : tierTombs with
          | nil => rw [hF] at hTombIn; cases hTombIn
          | cons _ _ => rfl
        have hCandNil : ((((bindings.filterMap fun b =>
            if b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render &&
                b.variant.kind == .live then
              match b.op with
              | .advance _ _ => some b.variant
              | .delete _ => none
            else none).filter fun v => v.satisfiesTier sel.requiredLocal tier).filter
            fun v => !isRecalled snap.recalls v).filter fun v =>
            !(tierTombs.any fun t => Provenance.variantBetter t v)) = [] := by
          rw [List.filter_eq_nil_iff]
          intro v hv
          obtain ⟨hvMatch, hvNotRec⟩ := List.mem_filter.mp hv
          obtain ⟨hvCand, hvTier⟩ := List.mem_filter.mp hvMatch
          obtain ⟨b, hbMem, hbMap⟩ := List.mem_filterMap.mp hvCand
          split at hbMap
          · rename_i hCond
            simp only [Bool.and_eq_true, beq_iff_eq] at hCond
            cases hOp : b.op with
            | delete _ => rw [hOp] at hbMap; cases hbMap
            | advance _ _ =>
              rw [hOp] at hbMap; cases hbMap
              have hvNR : isRecalled snap.recalls b.variant = false := by simpa using hvNotRec
              have hAny : tierTombs.any (fun t => Provenance.variantBetter t b.variant) = true :=
                List.any_eq_true.mpr ⟨tomb, hTombIn,
                  hBeatsAll b hbMem hCond.1.1.1 hCond.1.1.2 hCond.1.2 hCond.2 hvTier hvNR⟩
              rw [hAny]
              decide
          · cases hbMap
        change (match pickEarliestVariant _ with
          | some winner => Provenance.TierOutcome.selected winner
          | none => if !tierTombs.isEmpty then .blocked else _) = .blocked
        rw [hCandNil, hNonEmp]
        rfl

/-- Corollary of `resolveTagWithVariants_tombstone_blocks_fallback` for `resolveTag`. -/
theorem resolveTag_tombstone_blocks_fallback
    (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (bindings : List RefBinding) (sel : Selector) (name : Name)
    (tier : Provenance.Tier) (rest : List Provenance.Tier) {tomb : RefBinding}
    (hSort : Provenance.sortTiersDesc sel.tiers = tier :: rest)
    (hTombMem : tomb ∈ bindings)
    (hTombNs : tomb.variant.ns = refsNamespace)
    (hTombKey : tomb.variant.key = name.render)
    (hTombTier : tomb.variant.satisfiesTier sel.requiredLocal tier = true)
    (hTombKind : tomb.variant.kind = .tombstone)
    (hTombNotRec : isRecalled snap.recalls tomb.variant = false)
    (hBeatsAll : ∀ b ∈ bindings, b.name = name → b.variant.ns = refsNamespace →
      b.variant.key = name.render → b.variant.kind = .live →
      b.variant.satisfiesTier sel.requiredLocal tier = true →
      isRecalled snap.recalls b.variant = false →
      Provenance.variantBetter tomb.variant b.variant = true) :
    resolveTag env snap ts bindings sel name = none :=
  resolveTagWithVariants_tombstone_blocks_fallback env snap ts
    (bindings.map RefBinding.variant) bindings sel name tier rest hSort
    (List.mem_map.mpr ⟨tomb, hTombMem, rfl⟩) hTombNs hTombKey hTombTier hTombKind
    hTombNotRec hBeatsAll

/-- **Immediate Uncompacted Recall Enforcement (Tags):**
No variant recalled in `extraRecalls` can ever be returned by
`resolveTagWithVariants` — even before compaction folds `extraRecalls` into
`snap.recalls`. -/
theorem resolveTagWithVariants_hides_extraRecalls
    (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (allVariants : List Variant) (bindings : List RefBinding)
    (sel : Selector) (name : Name) (extraRecalls : RecallSet) {v : Variant}
    (hRec : isRecalled extraRecalls v = true) :
    resolveTagWithVariants env snap ts allVariants bindings sel name extraRecalls ≠ some v := by
  intro hSome
  unfold resolveTagWithVariants at hSome
  split at hSome; · cases hSome
  split at hSome; · cases hSome
  split at hSome; · cases hSome
  unfold resolveTagFromTiers at hSome
  obtain ⟨tier, _, hEval⟩ := Provenance.selectTiered_some hSome
  dsimp only at hEval
  cases hPick : pickEarliestVariant _ with
  | none =>
    rw [hPick] at hEval
    exact Provenance.classifyEmptyTier_ne_selected _ _ _ hEval
  | some w =>
    rw [hPick] at hEval
    cases hEval
    have hwMem := pickEarliestVariant_mem hPick
    have hwNotRec := (List.mem_filter.mp (List.mem_filter.mp hwMem).1).2
    simp only [Bool.not_eq_true', Provenance.isRecalled_effectiveRecalls_iff, hRec, Bool.or_true] at hwNotRec
    cases hwNotRec

end Terrane.Refs
