import Terrane.Base
import Terrane.Ident
import Terrane.Format.Layout
import Terrane.Provenance.Router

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
      exact ⟨⟨hCidLen, canonical.2.2.2.1.1⟩, hParLens⟩
    · rintro ⟨⟨hCidLen, hParLt⟩, hParLens⟩
      constructor
      · simp only [refOpLayout, Cbor.Value.wellFormed, Cbor.wellFormedItems, Bool.and_eq_true,
          decide_eq_true_eq, List.length_cons, List.length_nil, List.length_map]
        exact ⟨Format.lt_limit (by decide), Format.lt_limit (by decide),
          by simpa [Cbor.Value.wellFormed] using Format.digestValue_wellFormed hCidLen,
          ⟨hParLt, wellFormedItems_digestValue hParLens⟩, trivial⟩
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
      exact ⟨canonical.2.2.1.1, digestLengths_of_readDigestList hSups⟩
    · rintro ⟨hSupLt, hSupLens⟩
      constructor
      · simp only [refOpLayout, Cbor.Value.wellFormed, Cbor.wellFormedItems, Bool.and_eq_true,
          decide_eq_true_eq, List.length_cons, List.length_nil, List.length_map]
        exact ⟨Format.lt_limit (by decide), Format.lt_limit (by decide),
          ⟨hSupLt, wellFormedItems_digestValue hSupLens⟩, trivial⟩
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

/-- Whether commit `c` is strictly dominated by another admitted `.advance c' parents`
(either `c ∈ parents` or `c ∈ ancestorsOf c'` with `c' ≠ c`). -/
def isStrictAncestorOfAdmitted (ancestorsOf : Digest → List Digest)
    (admitted : List RefBinding) (c : Digest) : Bool :=
  admitted.any fun other =>
    match other.op with
    | .advance c' parents => c' != c && (parents.contains c || (ancestorsOf c').contains c)
    | .delete _ => false

/-- Computes the active-head DAG antichain over admitted, non-recalled bindings:
keeps every admitted `.advance c _` that is neither listed in an admitted
`.delete supersedes` nor strictly dominated by another admitted advance. -/
def activeHeads (ancestorsOf : Digest → List Digest) (recalls : RecallSet)
    (bindings : List RefBinding) : List RefBinding :=
  let admitted := bindings.filter fun b => !isRecalled recalls b.variant
  admitted.filter fun b =>
    match b.op with
    | .advance c _ =>
      !isSupersededByDelete admitted c &&
        !isStrictAncestorOfAdmitted ancestorsOf admitted c
    | .delete _ => false

/-- **Delete Suppresses Superseded Commits (`delete_suppresses_superseded`):**
If a non-recalled `.delete supersedes` binding is present in `bindings` with
`c ∈ supersedes`, then NO `.advance c _` binding appears in `activeHeads`. -/
theorem delete_suppresses_superseded (ancestorsOf : Digest → List Digest) (recalls : RecallSet)
    {bindings : List RefBinding} {del b : RefBinding} {sups : List Digest}
    {c : Digest} {parents : List Digest}
    (hDelIn : del ∈ bindings)
    (hDelNotRec : isRecalled recalls del.variant = false)
    (hDelOp : del.op = .delete sups)
    (hSupMem : c ∈ sups)
    (hAdvOp : b.op = .advance c parents) :
    b ∉ activeHeads ancestorsOf recalls bindings := by
  intro hMem
  unfold activeHeads at hMem
  have hFilt := (List.mem_filter.mp hMem).2
  rw [hAdvOp] at hFilt
  simp only [Bool.and_eq_true, Bool.not_eq_true'] at hFilt
  have hDelAdm : del ∈ bindings.filter (fun x => !isRecalled recalls x.variant) :=
    List.mem_filter.mpr ⟨hDelIn, by simp [hDelNotRec]⟩
  have hSupTrue : isSupersededByDelete
      (bindings.filter fun x => !isRecalled recalls x.variant) c = true := by
    unfold isSupersededByDelete
    refine List.any_eq_true.mpr ⟨del, hDelAdm, ?_⟩
    simp [hDelOp, hSupMem]
  rw [hSupTrue] at hFilt
  cases hFilt.1

/-- **Merge Collapses Active Heads (`merge_collapses_heads`):**
Appending a non-recalled merge commit `m` (`m.op = .advance mergeCommit parents`)
that is not deleted, is not dominated by any earlier admitted commit, and covers
every prior admitted advance (directly in `parents` or transitively via
`ancestorsOf mergeCommit`, with `c ≠ mergeCommit`) collapses `activeHeads` back
to `[m]`! -/
theorem merge_collapses_heads (ancestorsOf : Digest → List Digest) (recalls : RecallSet)
    {bindings : List RefBinding} {m : RefBinding} {mergeCommit : Digest} {parents : List Digest}
    (hMOp : m.op = .advance mergeCommit parents)
    (hMNotRec : isRecalled recalls m.variant = false)
    (hNotDel : ∀ d ∈ bindings, isRecalled recalls d.variant = false →
      ∀ sups, d.op = .delete sups → mergeCommit ∉ sups)
    (hFresh : ∀ b ∈ bindings, isRecalled recalls b.variant = false →
      ∀ c p, b.op = .advance c p →
        mergeCommit ∉ p ∧ mergeCommit ∉ ancestorsOf c)
    (hCovers : ∀ b ∈ bindings, isRecalled recalls b.variant = false →
      ∀ c p, b.op = .advance c p →
        c ≠ mergeCommit ∧ (c ∈ parents ∨ c ∈ ancestorsOf mergeCommit)) :
    activeHeads ancestorsOf recalls (m :: bindings) = [m] := by
  unfold activeHeads
  have hAdm : (m :: bindings).filter (fun x => !isRecalled recalls x.variant) =
      m :: bindings.filter (fun x => !isRecalled recalls x.variant) := by
    simp [hMNotRec]
  rw [hAdm]
  let adm := m :: bindings.filter (fun x => !isRecalled recalls x.variant)
  have hKeepM :
      (!isSupersededByDelete adm mergeCommit &&
        !isStrictAncestorOfAdmitted ancestorsOf adm mergeCommit) = true := by
    have hDelF : isSupersededByDelete adm mergeCommit = false := by
      unfold isSupersededByDelete
      rw [List.any_eq_false]
      intro d hd
      rcases List.mem_cons.mp hd with rfl | hdTail
      · simp [hMOp]
      · obtain ⟨hdIn, hdNotRec⟩ := List.mem_filter.mp hdTail
        simp only [Bool.not_eq_true'] at hdNotRec
        cases hOp : d.op with
        | advance _ _ => simp
        | delete sups =>
          simpa [List.contains_eq_mem] using hNotDel d hdIn hdNotRec sups hOp
    have hAncF : isStrictAncestorOfAdmitted ancestorsOf adm mergeCommit = false := by
      unfold isStrictAncestorOfAdmitted
      rw [List.any_eq_false]
      intro o ho
      rcases List.mem_cons.mp ho with rfl | hoTail
      · simp [hMOp]
      · obtain ⟨hoIn, hoNotRec⟩ := List.mem_filter.mp hoTail
        simp only [Bool.not_eq_true'] at hoNotRec
        cases hOp : o.op with
        | delete _ => simp
        | advance c p =>
          have ⟨hNotP, hNotA⟩ := hFresh o hoIn hoNotRec c p hOp
          simp [hNotP, hNotA]
    simp [hDelF, hAncF]
  have hDropTail :
      (bindings.filter (fun x => !isRecalled recalls x.variant)).filter (fun b =>
        match b.op with
        | .advance c _ =>
          !isSupersededByDelete adm c && !isStrictAncestorOfAdmitted ancestorsOf adm c
        | .delete _ => false) = [] := by
    rw [List.filter_eq_nil_iff]
    intro b hb
    obtain ⟨hbIn, hbNotRec⟩ := List.mem_filter.mp hb
    simp only [Bool.not_eq_true'] at hbNotRec
    cases hOp : b.op with
    | delete _ => simp
    | advance c p =>
      have ⟨hNe, hCov⟩ := hCovers b hbIn hbNotRec c p hOp
      have hAncT : isStrictAncestorOfAdmitted ancestorsOf adm c = true := by
        unfold isStrictAncestorOfAdmitted
        refine List.any_eq_true.mpr ⟨m, List.mem_cons_self, ?_⟩
        simp only [hMOp, Bool.and_eq_true, bne_iff_ne, Bool.or_eq_true, List.contains_eq_mem,
          decide_eq_true_eq]
        exact ⟨hNe.symm, hCov⟩
      simp [hAncT]
  change ((m :: bindings.filter (fun x => !isRecalled recalls x.variant)).filter (fun b =>
    match b.op with
    | .advance c _ =>
      !isSupersededByDelete adm c && !isStrictAncestorOfAdmitted ancestorsOf adm c
    | .delete _ => false)) = [m]
  rw [List.filter_cons, hMOp]
  simp [hKeepM, hDropTail]

/-- **Single-Writer Linearity (`single_writer_linear`):**
In a single-writer sequential history (newest binding first, no deletes, every
advance strictly descending from all earlier advances in the chain),
`activeHeads` has length `≤ 1` without any cross-writer compare-and-swap! -/
theorem single_writer_linear (ancestorsOf : Digest → List Digest) (recalls : RecallSet)
    {bindings : List RefBinding}
    (hChain : ∀ m rest, bindings = m :: rest →
      ∃ c parents,
        m.op = .advance c parents ∧
        isRecalled recalls m.variant = false ∧
        (∀ b ∈ rest, ∀ c' p', b.op = .advance c' p' →
          c' ≠ c ∧ c ∉ p' ∧ c ∉ ancestorsOf c' ∧ (c' ∈ parents ∨ c' ∈ ancestorsOf c)) ∧
        (∀ b ∈ rest, ∀ sups, b.op = .delete sups → c ∉ sups)) :
    (activeHeads ancestorsOf recalls bindings).length ≤ 1 := by
  cases bindings with
  | nil => simp [activeHeads]
  | cons m rest =>
    obtain ⟨c, parents, hMOp, hNotRec, hDesc, hNoDel⟩ := hChain m rest rfl
    have hEq := merge_collapses_heads ancestorsOf recalls hMOp hNotRec
      (fun d hd _ sups hDel => hNoDel d hd sups hDel)
      (fun b hb _ c' p' hAdv => ⟨(hDesc b hb c' p' hAdv).2.1, (hDesc b hb c' p' hAdv).2.2.1⟩)
      (fun b hb _ c' p' hAdv => ⟨(hDesc b hb c' p' hAdv).1, (hDesc b hb c' p' hAdv).2.2.2⟩)
    rw [hEq]
    simp

/-- Deterministic primary-head branch resolution over `ns = "refs"`: computes
the `activeHeads` DAG antichain for `name` and selects the primary head using
`Provenance.select`. -/
def resolveBranch (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (recalls : RecallSet) (ancestorsOf : Digest → List Digest)
    (bindings : List RefBinding) (sel : Selector) (name : Name) : Option Variant :=
  let matching := bindings.filter fun b => b.name == name
  let heads := activeHeads ancestorsOf recalls matching
  Provenance.select env snap ts (heads.map (·.variant)) sel refsNamespace name.render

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

private def resolveTagFromTiers (requiredLocal : List Provenance.ScopedLabel) (recalls : RecallSet)
    (candidates : List Variant) : List Provenance.Tier → Option Variant
  | [] => none
  | tier :: rest =>
    let matching := candidates.filter fun v => v.satisfiesTier requiredLocal tier
    let nonRecalled := matching.filter fun v => !isRecalled recalls v
    match pickEarliestVariant nonRecalled with
    | some winner => some winner
    | none =>
      let hadRecalled := matching.any fun v => isRecalled recalls v
      if hadRecalled then
        if tier.allowFallbackOnRecall then resolveTagFromTiers requiredLocal recalls candidates rest
        else none
      else
        if tier.allowFallbackOnMiss then resolveTagFromTiers requiredLocal recalls candidates rest
        else none

/-- Authoritative first-wins tag resolution (`name.space = .tags`) over
`ns = "refs"`: checks freshness, filters to non-recalled `.advance` variants
for `name`, and selects the earliest attested variant in the highest matching
selector tier (so later writes never overwrite an established tag). -/
def resolveTag (env : RouterEnv) (snap : Snapshot) (ts : Option Timestamp)
    (recalls : RecallSet) (bindings : List RefBinding) (sel : Selector) (name : Name) :
    Option Variant :=
  if name.space != .tags || !name.valid then none
  else if !Provenance.freshnessPolicyAllowed env.minFreshness sel.freshness then none
  else if !Provenance.checkFreshness env.sigScheme env.snapshotKeys env.tsKeys
      env.catalogId env.domain sel.freshness sel.localFloorSeq env.now snap ts then none
  else
    let candidates := bindings.filterMap fun b =>
      if b.name == name && b.variant.ns == refsNamespace && b.variant.key == name.render then
        match b.op with
        | .advance _ _ => some b.variant
        | .delete _ => none
      else none
    resolveTagFromTiers sel.requiredLocal recalls candidates (Provenance.sortTiersDesc sel.tiers)

end Terrane.Refs
