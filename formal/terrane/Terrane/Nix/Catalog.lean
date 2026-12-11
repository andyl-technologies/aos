import Terrane.Cache.Layout
import Terrane.Format.Node
import Terrane.Mount
import Terrane.Nar
import Terrane.Sha256
import Terrane.Tree
import Terrane.Nix.Narinfo
import Terrane.Provenance.Router
import Terrane.Realize

/-!
# Nix Multi-Realization Catalog, WAL/L1 Binding & Virtual `/nix/store` Projection

Non-bit-identical Nix realizations for the same input-addressed store path
`/nix/store/<hash>-<name>` coexist inside the labeled multimap under namespace
`"nix"` (`key := storePath.hash`). To prevent **input-addressed mix-and-match**,
**same-hash/different-name mismatches**, and **cross-tier fallback** across
transitive dependencies while **preserving multi-realization coexistence**, every
Nix catalog binding records **full-StorePath content-pinned references**
`refs : List (StorePath × Digest)` pairing each referenced `StorePath` (both
hash AND name) with the exact `narHash` it was built against.

## Well-Formed Pre-Filtering, Metadata Digest Binding & Pinned Coexistence

1. `BindingValid cfg b` validates:
   * `b.storePath.valid`, `b.variant.ns = "nix"`, `b.variant.key = b.storePath.hash`,
     `b.variant.contentId = b.narHash`,
   * `b.variant.metadata = nixBindingMetadataDigest b.storePath b.narinfo b.refs`
     (cryptographically binding `narinfo` and `refs` into the multimap variant
     so duplicate variants cannot disagree on `narinfo` or `refs`!),
   * every `(refPath, _)` in `b.refs` has `refPath.valid = true`, AND
   * `Narinfo.read cfg.storeDir b.narinfo` succeeds with `facts.path = b.storePath`,
     `facts.narSize = b.narSize`, and `b.refs` covering every full `StorePath`
     in `facts.references` (preventing same-hash/different-name substitution!).
2. When resolving a content-pinned transitive edge `(refPath, refNar)`,
   `selectBinding` filters admitted candidates to `b.storePath = refPath ∧
   b.narHash = refNar` **before** calling `Provenance.select`, preserving
   multi-realization coexistence while failing closed on any conflict or
   unadmitted/recalled pin.
3. `authorizedCanonicalizeClosure` composes `Authz.authorize`,
   `selectorAdmittedByToken`, `freshnessPolicyAllowed`, full `Manifest` ↔
   `Snapshot` ↔ `l1` binding, `collectValidatedWalEntries`, and
   `Multimap.overlayAttributed` end-to-end with `canonicalizeClosure`.

## Virtual `/nix/store` Tree Projection & Non-Vacuous HTTP Equivalence

`buildCacheTree` projects a canonicalized closure into a read-only virtual
`Node` tree with `narinfo/<hash>` and `store/<base>` (no mutable tree surface).
`buildCacheTree_wellFormed` proves `WellFormed cfg c tree` even when
`cfg.allowDangling = false`. `http_virtual_store_equiv` proves that for every
`(h, b)` in the closure and every subpath `sub : Path`, `Realize.treeSees` on
the projected virtual `/nix/store` tree returns the EXACT same node attributes,
symlink targets, and file bytes as the parsed NAR subtree `Nar.store c.write lit`
whose `Nar.serialize c.read` reproduces the exact HTTP NAR archive byte-for-byte!
-/

namespace Terrane.Nix.Catalog

open Terrane.Ident (ascii)
open Terrane.Provenance

/-! ## Cache Configuration, Narinfo Admission & Virtual `/nix/store` Projection -/

/-- A Nix binary cache's settings. -/
structure Config where
  /-- The store directory its store paths live in (`StorePath.defaultStoreDir`
  for stock Nix). -/
  storeDir : Bytes
  /-- The priority it advertises; a client prefers a lower number. -/
  priority : Nat
  /-- Whether a narinfo may refer to a store path the cache does not hold.
  When false the cache is closed under references. -/
  allowDangling : Bool
  /-- Maximum number of conflicting staged narinfo fingerprints permitted per
  `(storePathHash, narHash)` key before new conflicting uploads are refused
  with `.stagingFull`. -/
  maxStagedPerKey : Nat := 4
  /-- Maximum total number of staged narinfo entries queued across all keys
  before new uploads are refused with `.stagingFull`. -/
  maxStagedInfos : Nat := 1024
  /-- Maximum total number of staged NAR archives queued across all keys
  before new uploads are refused with `.stagingFull`. -/
  maxStagedNars : Nat := 1024

/-- The content store used to project NAR subtrees for virtual `/nix/store`
mounts (`Terrane.Cache.Contents.round`). -/
abbrev Content := Terrane.Cache.Contents

/-- The directory of store paths in a projected virtual `/nix/store` tree. -/
def storeName : Bytes := ascii "store"

/-- The directory of narinfo files in a projected virtual `/nix/store` tree. -/
def infoName : Bytes := ascii "narinfo"

/-- Path to a projected narinfo entry under `narinfo/`. -/
def narinfoPath (hash : Bytes) : Path := [infoName, hash]

/-- Path to a projected store entry under `store/`. -/
def storePath (base : Bytes) : Path := [storeName, base]

/-- The entries of a top-level directory in a projected tree. -/
def dirAt (name : Bytes) (tree : Node) : Tree.Entries :=
  match Tree.child tree name with
  | some (.dir entries) => entries
  | _ => []

/-- The entries of `store/` in a projected tree. -/
def storeEntries (tree : Node) : Tree.Entries := dirAt storeName tree

/-- The entries of `narinfo/` in a projected tree. -/
def infoEntries (tree : Node) : Tree.Entries := dirAt infoName tree

/-- Replaces `narinfo/` and `store/` in a projected virtual tree. -/
def rebuild (tree : Node) (infos store : Tree.Entries) : Node :=
  match tree with
  | .dir root => .dir (Tree.insert infoName (.dir infos) (Tree.insert storeName (.dir store) root))
  | other => other

/-- The `nix-cache-info` response body. -/
def cacheInfo (cfg : Config) : Bytes :=
  ascii "StoreDir: " ++ cfg.storeDir ++ ascii "\nWantMassQuery: 1\nPriority: " ++
    Mount.decimal cfg.priority ++ [0x0A]

/-- Whether a projected virtual tree holds a narinfo for `hash`. -/
def holds (tree : Node) (hash : Bytes) : Bool :=
  (Tree.find hash (infoEntries tree)).isSome

/-- Reads a projected narinfo file at `narinfo/<hash>`. -/
def stored (c : Content) (tree : Node) (hash : Bytes) : Option Bytes :=
  match Tree.lookup tree (narinfoPath hash) with
  | some (.file _ _ content) => c.read content
  | _ => none

/-- Reads and checks a projected narinfo for `hash`. -/
def record (cfg : Config) (c : Content) (tree : Node) (hash : Bytes) :
    Option (Narinfo × Narinfo.Facts) :=
  match stored c tree hash with
  | some text => (Narinfo.read cfg.storeDir text).toOption
  | none => none

/-- Serializes the projected store path subtree `store/<base>` back to a NAR. -/
def archive (c : Content) (tree : Node) (base : Bytes) : Option Bytes :=
  match Tree.find base (storeEntries tree) with
  | some node => Nar.serialize c.read node
  | none => none

/-- What a Nix binary cache serves for one store path. -/
structure Entry where
  /-- The served narinfo text. -/
  narinfo : Bytes
  /-- The uncompressed NAR archive. -/
  nar : Bytes
  deriving DecidableEq, Repr

/-- What a projected virtual tree serves for a hash part. -/
def entry (cfg : Config) (c : Content) (tree : Node) (hash : Bytes) : Option Entry :=
  match record cfg c tree hash with
  | some (info, facts) =>
    match archive c tree facts.path.base with
    | some nar => some ⟨Narinfo.serve info, nar⟩
    | none => none
  | none => none

/-- Projected `GET <hash>.narinfo`. -/
def getNarinfo (c : Content) (tree : Node) (hash : Bytes) : Option Bytes :=
  (stored c tree hash).bind fun text => (Narinfo.parse text).map Narinfo.serve

/-- Projected `GET nar/<narhash>.nar`. -/
def getNar (cfg : Config) (c : Content) (tree : Node) (narHash : Bytes) : Option Bytes :=
  (infoEntries tree).findSome? fun item =>
    match record cfg c tree item.1 with
    | some (_, facts) => if facts.narHash = narHash then archive c tree facts.path.base else none
    | none => none

/-- Why a Nix upload or delete request is refused. -/
inductive Error where
  /-- The narinfo fails its check. -/
  | narinfo (problem : Narinfo.Problem)
  /-- A compressed archive body failed to decompress. -/
  | badCompression
  /-- The archive is not a canonical NAR. -/
  | notCanonical
  /-- The archive's SHA-256 is not the one named. -/
  | hashMismatch
  /-- The archive's length is not the narinfo's `NarSize`. -/
  | sizeMismatch
  /-- A narinfo was uploaded under a hash part that is not its own. -/
  | wrongName
  /-- A reference, given by base name, has no narinfo in the cache. -/
  | missingReference (base : Bytes)
  /-- The store path to delete is not in the cache. -/
  | absent
  /-- Another store path refers to the one to delete. -/
  | referenced
  /-- A signature to add is empty, holds a newline, or has no `:`. -/
  | badSignature
  /-- A signature to add is already one of the narinfo's. -/
  | signaturePresent
  /-- Staging capacity was reached — either the per-`(storePathHash, narHash)`
  cap (`Config.maxStagedPerKey`) or the global cap (`Config.maxStagedInfos` /
  `Config.maxStagedNars`). -/
  | stagingFull
  /-- The uploaded binding or content digest is permanently quarantined by an
  active recall entry (`Provenance.RecallEntry`). -/
  | recalled
  deriving DecidableEq, Repr

/-- Pure admission checks on a `(narinfo, nar)` pair: narinfo syntax/semantics,
canonical NAR form, well-formed `Sig:` lines, SHA-256 `NarHash`, and `NarSize`. -/
def admit (cfg : Config) (text nar : Bytes) : Except Error (Narinfo × Narinfo.Facts × Nar.Lit) :=
  match Narinfo.read cfg.storeDir text, Nar.parse nar with
  | .error problem, _ => .error (.narinfo problem)
  | .ok _, none => .error .notCanonical
  | .ok (info, facts), some lit =>
    if !(Narinfo.values Narinfo.keySig info.lines).all Narinfo.validSignature then .error .badSignature
    else if Base32.encode (Sha256.hash nar) ≠ facts.narHash then .error .hashMismatch
    else if nar.length ≠ facts.narSize then .error .sizeMismatch
    else .ok (info, facts, lit)

/-- The first reference, other than the path itself, not present under `present`;
`none` when dangling references are allowed. -/
def missing (cfg : Config) (present : Bytes → Bool) (facts : Narinfo.Facts) : Option Bytes :=
  if cfg.allowDangling then none
  else
    (facts.references.find? fun reference =>
      reference.hash ≠ facts.path.hash && !present reference.hash).map (·.base)

/-- Projection helper adding one store path (`narinfo/<hash>` and `store/<base>`)
into a read-only virtual `/nix/store` tree. -/
def written (c : Content) (tree : Node) (facts : Narinfo.Facts) (text : Bytes) (lit : Nar.Lit) : Node :=
  rebuild tree (Tree.insert facts.path.hash (.file false text.length (c.write text)) (infoEntries tree))
    (Tree.insert facts.path.base (Nar.store c.write lit) (storeEntries tree))

/-- Well-formedness of a projected virtual `/nix/store` tree. -/
structure WellFormed (cfg : Config) (c : Content) (tree : Node) : Prop where
  /-- The root is a directory. -/
  root : ∃ entries, tree = .dir entries
  /-- The whole tree is canonical. -/
  canonical : Tree.Canonical tree
  /-- Every narinfo entry reads and checks as the narinfo of its own hash part,
  and its store path serializes to an archive with the narinfo's hash and size. -/
  bound : ∀ hash, holds tree hash = true → ∃ info facts nar,
    record cfg c tree hash = some (info, facts) ∧ facts.path.hash = hash ∧
    archive c tree facts.path.base = some nar ∧ Base32.encode (Sha256.hash nar) = facts.narHash ∧
    nar.length = facts.narSize
  /-- Unless dangling references are allowed, every reference is present. -/
  closed : cfg.allowDangling = false → ∀ hash info facts, record cfg c tree hash = some (info, facts) →
    ∀ reference ∈ facts.references, holds tree reference.hash = true
  /-- Every store entry is the store path of some narinfo. -/
  listed : ∀ base, (Tree.find base (storeEntries tree)).isSome = true → ∃ hash info facts,
    record cfg c tree hash = some (info, facts) ∧ facts.path.base = base

theorem lookup_dirAt (name key : Bytes) (tree : Node) :
    Tree.lookup tree [name, key] = Tree.find key (dirAt name tree) := by
  simp only [Tree.lookup, dirAt]
  cases found : Tree.child tree name with
  | none => rfl
  | some node =>
    cases node with
    | dir entries =>
      simp only [Tree.child]
      cases Tree.find key entries <;> rfl
    | file _ _ _ => rfl
    | symlink _ => rfl

theorem stored_find (c : Content) (tree : Node) (hash : Bytes) :
    stored c tree hash =
      match Tree.find hash (infoEntries tree) with
      | some (.file _ _ content) => c.read content
      | _ => none := by
  simp only [stored, narinfoPath, lookup_dirAt, infoEntries]

theorem infoEntries_rebuild (root infos store : Tree.Entries) :
    infoEntries (rebuild (.dir root) infos store) = infos := by
  simp [infoEntries, dirAt, rebuild, Tree.child, Tree.find_insert]

theorem storeEntries_rebuild (root infos store : Tree.Entries) :
    storeEntries (rebuild (.dir root) infos store) = store := by
  have differ : storeName ≠ infoName := by decide
  simp [storeEntries, dirAt, rebuild, Tree.child, Tree.find_insert, differ]

theorem dirAt_canonical (name : Bytes) {tree : Node} (canonical : Tree.Canonical tree) :
    Tree.Canonical (.dir (dirAt name tree)) := by
  have empty : Tree.Canonical (.dir []) :=
    .dir [] List.Pairwise.nil (fun _ _ listed => nomatch listed) (fun _ _ listed => nomatch listed)
  unfold dirAt
  cases tree with
  | dir root =>
    simp only [Tree.child]
    cases found : Tree.find name root with
    | none => exact empty
    | some node =>
      cases node with
      | dir entries => exact canonical.find found
      | file _ _ _ => exact empty
      | symlink _ => exact empty
  | file _ _ _ => exact empty
  | symlink _ => exact empty

theorem rebuild_canonical {root infos store : Tree.Entries} (canonical : Tree.Canonical (.dir root))
    (canonInfos : Tree.Canonical (.dir infos)) (canonStore : Tree.Canonical (.dir store)) :
    Tree.Canonical (rebuild (.dir root) infos store) :=
  Tree.canonical_insert (Tree.canonical_insert canonical (by decide) canonStore) (by decide) canonInfos

theorem empty_wellFormed (cfg : Config) (c : Content) : WellFormed cfg c (.dir []) where
  root := ⟨[], rfl⟩
  canonical := .dir [] List.Pairwise.nil (fun _ _ listed => nomatch listed) (fun _ _ listed => nomatch listed)
  bound := fun _ present => by simp [holds, infoEntries, dirAt, Tree.child, Tree.find] at present
  closed := fun _ _ _ _ read => by
    simp [record, stored_find, infoEntries, dirAt, Tree.child, Tree.find] at read
  listed := fun _ present => by simp [storeEntries, dirAt, Tree.child, Tree.find] at present

theorem record_holds {cfg : Config} {c : Content} {tree : Node} {hash : Bytes}
    {found : Narinfo × Narinfo.Facts} (read : record cfg c tree hash = some found) :
    holds tree hash = true := by
  simp only [record, stored_find] at read
  simp only [holds]
  cases located : Tree.find hash (infoEntries tree) with
  | none => simp [located] at read
  | some _ => rfl

theorem record_read {cfg : Config} {c : Content} {tree : Node} {hash : Bytes}
    {info : Narinfo} {facts : Narinfo.Facts} (read : record cfg c tree hash = some (info, facts)) :
    ∃ text, stored c tree hash = some text ∧ Narinfo.read cfg.storeDir text = .ok (info, facts) := by
  simp only [record] at read
  split at read
  · next text found =>
    refine ⟨text, found, ?_⟩
    cases checked : Narinfo.read cfg.storeDir text with
    | error _ => simp [checked, Except.toOption] at read
    | ok _ => simpa [checked, Except.toOption] using read
  · simp at read

theorem entry_of_record {cfg : Config} {c : Content} {tree : Node}
    (wf : WellFormed cfg c tree) {hash : Bytes} {info : Narinfo} {facts : Narinfo.Facts}
    (read : record cfg c tree hash = some (info, facts)) :
    ∃ nar, entry cfg c tree hash = some ⟨Narinfo.serve info, nar⟩ ∧ facts.path.hash = hash ∧
      archive c tree facts.path.base = some nar ∧ Base32.encode (Sha256.hash nar) = facts.narHash ∧
      nar.length = facts.narSize := by
  obtain ⟨info', facts', nar, read', named, packed, hashed, sized⟩ := wf.bound hash (record_holds read)
  rw [read] at read'
  simp only [Option.some.injEq, Prod.mk.injEq] at read'
  obtain ⟨rfl, rfl⟩ := read'
  exact ⟨nar, by simp [entry, read, packed], named, packed, hashed, sized⟩

theorem base_differs {cfg : Config} {c : Content} {tree : Node}
    (wf : WellFormed cfg c tree) {hash other : Bytes} {info' : Narinfo}
    {facts facts' : Narinfo.Facts} (read : record cfg c tree other = some (info', facts'))
    (isValid : facts.path.valid = true) (named : facts.path.hash = hash) (differ : other ≠ hash) :
    facts'.path.base ≠ facts.path.base := by
  obtain ⟨_, _, named', _⟩ := entry_of_record wf read
  obtain ⟨_, _, checked⟩ := record_read read
  intro same
  have equal := StorePath.base_injective (Narinfo.read_valid checked).2 isValid same
  exact differ (by rw [← named', equal, named])

theorem admit_ok {cfg : Config} {text nar : Bytes} {info : Narinfo} {facts : Narinfo.Facts}
    {lit : Nar.Lit} (admitted : admit cfg text nar = .ok (info, facts, lit)) :
    Narinfo.read cfg.storeDir text = .ok (info, facts) ∧ Nar.parse nar = some lit ∧
      Base32.encode (Sha256.hash nar) = facts.narHash ∧ nar.length = facts.narSize := by
  unfold admit at admitted
  split at admitted
  · simp at admitted
  · simp at admitted
  · next info' facts' lit' checked parsed =>
    split at admitted
    · simp at admitted
    · split at admitted
      · simp at admitted
      · next hashed =>
        split at admitted
        · simp at admitted
        · next sized =>
          simp only [Except.ok.injEq, Prod.mk.injEq] at admitted
          obtain ⟨rfl, rfl, rfl⟩ := admitted
          exact ⟨checked, parsed, Classical.not_not.mp hashed, Classical.not_not.mp sized⟩

theorem admit_validSignatures {cfg : Config} {text nar : Bytes} {info : Narinfo}
    {facts : Narinfo.Facts} {lit : Nar.Lit} (admitted : admit cfg text nar = .ok (info, facts, lit)) :
    (Narinfo.values Narinfo.keySig info.lines).all Narinfo.validSignature = true := by
  unfold admit at admitted
  split at admitted
  · simp at admitted
  · simp at admitted
  · split at admitted
    · simp at admitted
    · next hValid =>
      split at admitted
      · simp at admitted
      · split at admitted
        · simp at admitted
        · simp only [Except.ok.injEq, Prod.mk.injEq] at admitted
          obtain ⟨rfl, _, _⟩ := admitted
          simpa using hValid

theorem missing_none {cfg : Config} {present : Bytes → Bool} {facts : Narinfo.Facts}
    (strict : cfg.allowDangling = false) (complete : missing cfg present facts = none) :
    ∀ reference ∈ facts.references, reference.hash = facts.path.hash ∨ present reference.hash = true := by
  intro reference listed
  simp only [missing, strict, Bool.false_eq_true, ↓reduceIte, Option.map_eq_none_iff,
    List.find?_eq_none] at complete
  have known := complete reference listed
  simp only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true', not_and, Bool.not_eq_false] at known
  exact Classical.or_iff_not_imp_left.mpr known

theorem written_record {cfg : Config} {c : Content} {tree : Node} {text : Bytes}
    {info : Narinfo} {facts : Narinfo.Facts} {lit : Nar.Lit} (wf : WellFormed cfg c tree)
    (checked : Narinfo.read cfg.storeDir text = .ok (info, facts)) (hash : Bytes) :
    record cfg c (written c tree facts text lit) hash =
      if hash = facts.path.hash then some (info, facts) else record cfg c tree hash := by
  obtain ⟨root, rfl⟩ := wf.root
  by_cases same : hash = facts.path.hash <;>
    simp [record, stored_find, written, infoEntries_rebuild, Tree.find_insert, same, c.round text, checked,
      Except.toOption]

theorem written_archive {cfg : Config} {c : Content} {tree : Node} {text nar : Bytes}
    {facts : Narinfo.Facts} {lit : Nar.Lit} (wf : WellFormed cfg c tree)
    (parsed : Nar.parse nar = some lit) (base : Bytes) :
    archive c (written c tree facts text lit) base =
      if base = facts.path.base then some nar else archive c tree base := by
  obtain ⟨root, rfl⟩ := wf.root
  by_cases same : base = facts.path.base <;>
    simp [archive, written, storeEntries_rebuild, Tree.find_insert, same, Nar.serialize_store c.round parsed]

theorem written_holds {cfg : Config} {c : Content} {tree : Node} {text : Bytes}
    {facts : Narinfo.Facts} {lit : Nar.Lit} (wf : WellFormed cfg c tree) (hash : Bytes) :
    holds (written c tree facts text lit) hash = (decide (hash = facts.path.hash) || holds tree hash) := by
  obtain ⟨root, rfl⟩ := wf.root
  by_cases same : hash = facts.path.hash <;>
    simp [holds, written, infoEntries_rebuild, Tree.find_insert, same]

theorem written_entry {cfg : Config} {c : Content} {tree : Node} {text nar : Bytes}
    {info : Narinfo} {facts : Narinfo.Facts} {lit : Nar.Lit} (wf : WellFormed cfg c tree)
    (admitted : admit cfg text nar = .ok (info, facts, lit)) (hash : Bytes) :
    entry cfg c (written c tree facts text lit) hash =
      if hash = facts.path.hash then some ⟨Narinfo.serve info, nar⟩ else entry cfg c tree hash := by
  obtain ⟨checked, parsed, _, _⟩ := admit_ok admitted
  simp only [entry, written_record wf checked, written_archive wf parsed]
  by_cases same : hash = facts.path.hash
  · simp [same]
  · simp only [same, ↓reduceIte]
    cases read : record cfg c tree hash with
    | none => rfl
    | some found =>
      obtain ⟨_, facts'⟩ := found
      simp [base_differs wf read (Narinfo.read_valid checked).2 rfl same]

theorem written_wellFormed {cfg : Config} {c : Content} {tree : Node} {text nar : Bytes}
    {info : Narinfo} {facts : Narinfo.Facts} {lit : Nar.Lit} (wf : WellFormed cfg c tree)
    (admitted : admit cfg text nar = .ok (info, facts, lit)) (fresh : holds tree facts.path.hash = false)
    (complete : missing cfg (holds tree) facts = none) :
    WellFormed cfg c (written c tree facts text lit) := by
  obtain ⟨checked, parsed, hashed, sized⟩ := admit_ok admitted
  have isValid := (Narinfo.read_valid checked).2
  have record' := written_record (lit := lit) wf checked
  have archive' := written_archive (facts := facts) (text := text) wf parsed
  have holds' := written_holds (facts := facts) (text := text) (lit := lit) wf
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · obtain ⟨root, rfl⟩ := wf.root
    exact ⟨_, rfl⟩
  · have unpacked : Tree.Canonical (Nar.store c.write lit) :=
      ((Nar.expressible_iff _).mp (Nar.store_expressible c.write parsed)).1
    have infos := dirAt_canonical infoName wf.canonical
    have store := dirAt_canonical storeName wf.canonical
    obtain ⟨root, rfl⟩ := wf.root
    exact rebuild_canonical wf.canonical
      (Tree.canonical_insert infos (StorePath.hash_validName isValid) (.file _ _ _))
      (Tree.canonical_insert store (StorePath.base_validName isValid) unpacked)
  · intro hash present
    by_cases same : hash = facts.path.hash
    · exact ⟨info, facts, nar, by simp [record', same], same.symm, by simp [archive'], hashed, sized⟩
    · rw [holds'] at present
      obtain ⟨info', facts', nar', read, named, packed, rest⟩ := wf.bound hash (by simpa [same] using present)
      exact ⟨info', facts', nar', by simp [record', same, read], named,
        by simp [archive', base_differs wf read isValid rfl same, packed], rest⟩
  · intro strict hash info' facts' read reference listed
    rw [holds']
    rw [record'] at read
    by_cases same : hash = facts.path.hash
    · simp only [same, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at read
      obtain ⟨rfl, rfl⟩ := read
      rcases missing_none strict complete reference listed with self | present
      · simp [self]
      · simp [present]
    · simp only [same, ↓reduceIte] at read
      simp [wf.closed strict hash info' facts' read reference listed]
  · intro base present
    obtain ⟨root, rfl⟩ := wf.root
    rw [written, storeEntries_rebuild, Tree.find_insert] at present
    by_cases same : base = facts.path.base
    · exact ⟨facts.path.hash, info, facts, by simp [record'], same.symm⟩
    · obtain ⟨hash, info', facts', read, named⟩ := wf.listed base (by simpa [same] using present)
      have other : hash ≠ facts.path.hash := fun equal => by
        simp [← equal, record_holds read] at fresh
      exact ⟨hash, info', facts', by simp [record', other, read], named⟩

theorem getNarinfo_entry {cfg : Config} {c : Content} {tree : Node}
    (wf : WellFormed cfg c tree) (hash : Bytes) :
    getNarinfo c tree hash = (entry cfg c tree hash).map (·.narinfo) := by
  cases read : record cfg c tree hash with
  | some found =>
    obtain ⟨info, facts⟩ := found
    obtain ⟨_, onDisk, checked⟩ := record_read read
    obtain ⟨_, served, _⟩ := entry_of_record wf read
    simp [getNarinfo, onDisk, (Narinfo.read_valid checked).1, served]
  | none =>
    have absent : holds tree hash = false := by
      cases present : holds tree hash with
      | false => rfl
      | true =>
        obtain ⟨_, _, _, read', _⟩ := wf.bound hash present
        simp [read] at read'
    have unread : stored c tree hash = none := by
      simp only [holds, Option.isSome_eq_false_iff, Option.isNone_iff_eq_none] at absent
      simp [stored_find, absent]
    simp [getNarinfo, unread, entry, read]

theorem getNar_some {cfg : Config} {c : Content} {tree : Node}
    (wf : WellFormed cfg c tree) {hash : Bytes} {info : Narinfo} {facts : Narinfo.Facts}
    (read : record cfg c tree hash = some (info, facts)) :
    (getNar cfg c tree facts.narHash).isSome = true := by
  have present := record_holds read
  simp only [holds, Option.isSome_iff_exists] at present
  obtain ⟨node, located⟩ := present
  obtain ⟨_, _, _, packed, _⟩ := entry_of_record wf read
  exact List.findSome?_isSome_iff.mpr ⟨(hash, node), Tree.mem_of_find located, by simp [read, packed]⟩

theorem store_lists {cfg : Config} {c : Content} {tree : Node}
    (wf : WellFormed cfg c tree) (base : Bytes) :
    (Tree.find base (storeEntries tree)).isSome = true ↔
      ∃ hash info facts, record cfg c tree hash = some (info, facts) ∧ facts.path.base = base := by
  refine ⟨wf.listed base, ?_⟩
  rintro ⟨hash, info, facts, read, rfl⟩
  obtain ⟨_, _, _, packed, _⟩ := entry_of_record wf read
  simp only [archive] at packed
  cases found : Tree.find facts.path.base (storeEntries tree) with
  | none => simp [found] at packed
  | some _ => rfl

/-! ## Nix Multimap Namespace & Domain-Separated Digests -/

/-- Multimap namespace for Nix realizations. -/
def nixNamespace : Bytes := ascii "nix"

/-- Domain separation tag for Nix NAR catalog `contentId` digests. -/
def narContentDomain : Bytes := ascii "terrane-nar-v1"

/-- Domain-separated BLAKE3 digest for a Nix NAR payload used as the catalog
`contentId` (preventing cross-object digest collisions with `Ident.id` /
`Ident.fileId` / `RecallTarget.contentDigest`, while keeping protocol-level
SHA-256 `NarHash` inside `.narinfo` unchanged). -/
def narContentId (nar : Bytes) : Digest :=
  ⟨Blake3.hash256 (narContentDomain ++ 0x00 :: nar)⟩

/-- Domain separation tag binding `(storePath, narinfo, refs)` into
`Variant.metadata`. -/
def nixBindingMetaDomain : Bytes := ascii "terrane-nix-binding-meta-v1"

theorem nixBindingMetaDomain_no_zero : (0 : UInt8) ∉ nixBindingMetaDomain := by decide

/-- Canonical CBOR value committed by `nixBindingMetadataDigest`. -/
def nixBindingMetadataValue (storePath : StorePath) (narinfo : Bytes)
    (refs : List (StorePath × Digest)) : Cbor.Value :=
  .array [
    .bytes storePath.hash,
    .bytes storePath.name,
    .bytes narinfo,
    .array (refs.map fun r => .array [.bytes r.1.hash, .bytes r.1.name, .bytes r.2.bytes])
  ]

/-- Domain-separated preimage committed by `nixBindingMetadataDigest`. -/
def nixBindingMetadataPreimage (storePath : StorePath) (narinfo : Bytes)
    (refs : List (StorePath × Digest)) : Bytes :=
  nixBindingMetaDomain ++ 0x00 :: Cbor.encode (nixBindingMetadataValue storePath narinfo refs)

/-- Canonical CBOR digest binding `(storePath, narinfo, refs)` under an
arbitrary byte-string hash function `h`. -/
def nixBindingMetadataDigestWith (h : Bytes → Bytes) (storePath : StorePath) (narinfo : Bytes)
    (refs : List (StorePath × Digest)) : Bytes :=
  h (nixBindingMetadataPreimage storePath narinfo refs)

/-- Canonical CBOR digest binding `(storePath, narinfo, refs)` into a variant's
`metadata` field so identical variants cannot carry differing `narinfo` or
`refs`. -/
def nixBindingMetadataDigest (storePath : StorePath) (narinfo : Bytes)
    (refs : List (StorePath × Digest)) : Bytes :=
  nixBindingMetadataDigestWith Blake3.hash256 storePath narinfo refs

private theorem map_nixRef_inj : ∀ {xs ys : List (StorePath × Digest)},
    xs.map (fun r => Cbor.Value.array [.bytes r.1.hash, .bytes r.1.name, .bytes r.2.bytes]) =
      ys.map (fun r => Cbor.Value.array [.bytes r.1.hash, .bytes r.1.name, .bytes r.2.bytes]) →
    xs = ys
  | [], [], _ => rfl
  | _ :: _, [], h => by cases h
  | [], _ :: _, h => by cases h
  | (⟨h₁, n₁⟩, ⟨d₁⟩) :: xs, (⟨h₂, n₂⟩, ⟨d₂⟩) :: ys, h => by
    simp only [List.map_cons, List.cons.injEq, Cbor.Value.array.injEq, Cbor.Value.bytes.injEq] at h
    obtain ⟨⟨rfl, rfl, rfl, _⟩, hRest⟩ := h
    rw [map_nixRef_inj hRest]

/-- Under any injective hash function `h`, two CBOR-well-formed
`(storePath, narinfo, refs)` triples producing the same
`nixBindingMetadataDigestWith h` are identical. -/
theorem nixBindingMetadataDigestWith_injective {h : Bytes → Bytes} (inj : Blake3.HashInjective h)
    {sp₁ sp₂ : StorePath} {ni₁ ni₂ : Bytes} {refs₁ refs₂ : List (StorePath × Digest)}
    (wf₁ : (nixBindingMetadataValue sp₁ ni₁ refs₁).wellFormed = true)
    (wf₂ : (nixBindingMetadataValue sp₂ ni₂ refs₂).wellFormed = true)
    (same : nixBindingMetadataDigestWith h sp₁ ni₁ refs₁ =
      nixBindingMetadataDigestWith h sp₂ ni₂ refs₂) :
    sp₁ = sp₂ ∧ ni₁ = ni₂ ∧ refs₁ = refs₂ := by
  have hPre := inj same
  obtain ⟨_, hEnc⟩ :=
    Ident.zero_terminated_injective nixBindingMetaDomain_no_zero nixBindingMetaDomain_no_zero hPre
  have hVal := Cbor.encode_injective wf₁ wf₂ hEnc
  unfold nixBindingMetadataValue at hVal
  simp only [Cbor.Value.array.injEq, List.cons.injEq, Cbor.Value.bytes.injEq] at hVal
  obtain ⟨hH, hN, hNi, hRefs, _⟩ := hVal
  cases sp₁; cases sp₂
  simp only at hH hN
  subst hH; subst hN; subst hNi
  exact ⟨rfl, rfl, map_nixRef_inj hRefs⟩

/-- Concrete pair-collision dichotomy for `nixBindingMetadataDigest`: equal
digests imply identical `(storePath, narinfo, refs)` unless the two exact
`nixBindingMetadataPreimage`s collide under `Blake3.hash256`. -/
theorem nixBindingMetadataDigest_eq_or_collides
    {sp₁ sp₂ : StorePath} {ni₁ ni₂ : Bytes} {refs₁ refs₂ : List (StorePath × Digest)}
    (wf₁ : (nixBindingMetadataValue sp₁ ni₁ refs₁).wellFormed = true)
    (wf₂ : (nixBindingMetadataValue sp₂ ni₂ refs₂).wellFormed = true)
    (same : nixBindingMetadataDigest sp₁ ni₁ refs₁ = nixBindingMetadataDigest sp₂ ni₂ refs₂) :
    (sp₁ = sp₂ ∧ ni₁ = ni₂ ∧ refs₁ = refs₂) ∨
      Blake3.Collides Blake3.hash256
        (nixBindingMetadataPreimage sp₁ ni₁ refs₁)
        (nixBindingMetadataPreimage sp₂ ni₂ refs₂) := by
  by_cases hPre : nixBindingMetadataPreimage sp₁ ni₁ refs₁ = nixBindingMetadataPreimage sp₂ ni₂ refs₂
  · exact .inl (nixBindingMetadataDigestWith_injective Blake3.hashInjective_id wf₁ wf₂ hPre)
  · exact .inr ⟨hPre, same⟩

/-- One content-pinned Nix realization binding stored in the labeled multimap. -/
structure NixBinding where
  /-- Validated Nix store path (`<32-char-hash>-<name>`). -/
  storePath : StorePath
  /-- Content digest of the NAR archive (`TRNPACK` `ContentRef`). -/
  narHash : Digest
  /-- Uncompressed NAR size in bytes. -/
  narSize : Nat
  /-- Content-pinned transitive references `(refStorePath, refNarHash)` pinning
  both full `StorePath` (hash + name) and exact `narHash`. -/
  refs : List (StorePath × Digest)
  /-- Raw `.narinfo` bytes associated with this realization. -/
  narinfo : Bytes
  /-- Underlying provenance variant in the labeled multimap. -/
  variant : Variant
  deriving DecidableEq, Repr

/-- Persistent Nix realization payload stored as a `TRNPACK` chunk/manifest via
`Format.Manifest.store`, holding the full `(storePath, narinfo, refs, narContentRef)`
so cold-started readers (`terraned` / `terrane-edge`) fetch both `.narinfo`/`refs`
AND the NAR bytes directly from `TRNPACK` packs. -/
structure NixBindingPayload where
  /-- Validated Nix store path (`<32-char-hash>-<name>`). -/
  storePath : StorePath
  /-- Raw `.narinfo` bytes for this realization. -/
  narinfo : Bytes
  /-- Content-pinned transitive references `(refStorePath, refNarHash)`. -/
  refs : List (StorePath × Digest)
  /-- `TRNPACK` `ContentRef` (inline chunk or chunked manifest) of the NAR bytes. -/
  narContentRef : ContentRef
  deriving DecidableEq, Repr

private def nixRefValue (r : StorePath × Digest) : Cbor.Value :=
  .array [.bytes r.1.hash, .bytes r.1.name, Format.digestValue r.2]

private def readNixRef : Cbor.Value → Option (StorePath × Digest)
  | .array [.bytes h, .bytes n, dV] =>
    (Format.readDigest dV).map fun d => (⟨h, n⟩, d)
  | _ => none

private theorem readNixRef_exact : ∀ v r, readNixRef v = some r → nixRefValue r = v := by
  intro v r h
  unfold readNixRef at h
  split at h
  · simp only [Option.map_eq_some_iff] at h
    obtain ⟨d, hD, rfl⟩ := h
    simp [nixRefValue, Format.digestValue_of_readDigest hD]
  · cases h

private def readNixRefs : List Cbor.Value → Option (List (StorePath × Digest))
  | [] => some []
  | v :: rest =>
    (readNixRef v).bind fun r =>
      (readNixRefs rest).map (r :: ·)

private theorem readNixRefs_exact :
    ∀ {vs : List Cbor.Value} {rs : List (StorePath × Digest)},
      readNixRefs vs = some rs → rs.map nixRefValue = vs
  | [], [], _ => rfl
  | [], _ :: _, h => by cases h
  | v :: vs, rs, h => by
    simp only [readNixRefs, Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
    obtain ⟨r, hR, tail, hTail, rfl⟩ := h
    simp [readNixRef_exact v r hR, readNixRefs_exact hTail]

/-- Canonical CBOR `Format.Layout` for `NixBindingPayload`:
`[storePath.hash, storePath.name, narinfo, refs, contentValue narContentRef]`. -/
def nixBindingPayloadLayout : Format.Layout NixBindingPayload where
  toValue p := .array [
    .bytes p.storePath.hash,
    .bytes p.storePath.name,
    .bytes p.narinfo,
    .array (p.refs.map nixRefValue),
    Format.Node.contentValue p.narContentRef
  ]
  fromValue
    | .array [.bytes h, .bytes n, .bytes ni, .array refVs, narV] =>
      (readNixRefs refVs).bind fun refs =>
        (Format.Node.readContent narV).map fun narRef =>
          ⟨⟨h, n⟩, ni, refs, narRef⟩
    | _ => none

/-- `nixBindingPayloadLayout` is exact. -/
theorem nixBindingPayloadLayout_exact : nixBindingPayloadLayout.Exact := by
  intro v p h
  unfold nixBindingPayloadLayout at h
  dsimp only at h
  split at h
  · rename_i sh sn ni refVs narV
    simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
    obtain ⟨refs, hRefs, narRef, hNar, rfl⟩ := h
    simp [nixBindingPayloadLayout, readNixRefs_exact hRefs,
      Format.Node.contentValue_of_readContent narV narRef hNar]
  · cases h

/-- Compact WAL/multimap `metadata` record for a `ns = "nix"` realization,
carrying BOTH `TRNPACK` `ContentRef`s (`payloadContentRef` for the serialized
`NixBindingPayload` containing `.narinfo` + `refs`, and `narContentRef` for
the NAR archive) AND the 32-byte `nixBindingMetadataDigest` binding! -/
structure NixBindingWalMeta where
  /-- `TRNPACK` `ContentRef` of the `nixBindingPayloadLayout`-encoded payload. -/
  payloadContentRef : ContentRef
  /-- `TRNPACK` `ContentRef` of the NAR archive bytes. -/
  narContentRef : ContentRef
  /-- 32-byte `nixBindingMetadataDigest storePath narinfo refs`. -/
  metadataDigest : Bytes
  deriving DecidableEq, Repr

/-- Canonical CBOR `Format.Layout` for `NixBindingWalMeta`:
`[contentValue payloadContentRef, contentValue narContentRef, bytes metadataDigest(32B)]`. -/
def nixBindingWalMetaLayout : Format.Layout NixBindingWalMeta where
  toValue wm := .array [
    Format.Node.contentValue wm.payloadContentRef,
    Format.Node.contentValue wm.narContentRef,
    .bytes wm.metadataDigest
  ]
  fromValue
    | .array [pV, nV, .bytes md] =>
      if md.length == 32 then
        (Format.Node.readContent pV).bind fun pRef =>
          (Format.Node.readContent nV).map fun nRef =>
            ⟨pRef, nRef, md⟩
      else none
    | _ => none

/-- `nixBindingWalMetaLayout` is exact. -/
theorem nixBindingWalMetaLayout_exact : nixBindingWalMetaLayout.Exact := by
  intro v wm h
  unfold nixBindingWalMetaLayout at h
  dsimp only at h
  split at h
  · rename_i pV nV md
    split at h
    · simp only [Option.bind_eq_some_iff, Option.map_eq_some_iff] at h
      obtain ⟨pRef, hP, nRef, hN, rfl⟩ := h
      simp [nixBindingWalMetaLayout,
        Format.Node.contentValue_of_readContent pV pRef hP,
        Format.Node.contentValue_of_readContent nV nRef hN]
    · cases h
  · cases h

/-- Extracts the 32-byte `nixBindingMetadataDigest` from `Variant.metadata`:
reads `wm.metadataDigest` when encoded with `nixBindingWalMetaLayout`, and
falls back to raw `metaBytes` for legacy digest-only test fixtures. -/
def metadataDigestOf (metaBytes : Bytes) : Bytes :=
  match nixBindingWalMetaLayout.decode metaBytes with
  | some wm => wm.metadataDigest
  | none => metaBytes

/-- On any valid `NixBindingWalMeta`, `metadataDigestOf` recovers the exact
committed `wm.metadataDigest`. -/
theorem metadataDigestOf_encode_nixBindingWalMeta {wm : NixBindingWalMeta}
    (hVal : nixBindingWalMetaLayout.Valid wm) :
    metadataDigestOf (nixBindingWalMetaLayout.encode wm) = wm.metadataDigest := by
  simp [metadataDigestOf, nixBindingWalMetaLayout.decode_encode hVal]

/-- Well-formedness check run BEFORE tier selection: checks store-path validity,
variant/namespace/key/contentId/metadata-digest consistency (supporting both
`nixBindingWalMetaLayout` and raw `nixBindingMetadataDigest`), CBOR
well-formedness of `nixBindingMetadataValue`, valid `refs` store paths with
32-byte `narHash`es, and `.narinfo` agreement (covering every full `StorePath`
in `facts.references`). -/
def BindingValid (cfg : Config) (b : NixBinding) : Bool :=
  b.storePath.valid &&
    (b.variant.ns == nixNamespace) &&
    (b.variant.kind == .live) &&
    (b.variant.key == b.storePath.hash) &&
    (b.variant.contentId == b.narHash) &&
    (nixBindingMetadataValue b.storePath b.narinfo b.refs).wellFormed &&
    (metadataDigestOf b.variant.metadata == nixBindingMetadataDigest b.storePath b.narinfo b.refs) &&
    (b.refs.all fun r => r.1.valid && (r.2.bytes.length == 32)) &&
    match Narinfo.read cfg.storeDir b.narinfo with
    | .error _ => false
    | .ok (_, facts) =>
      (facts.path == b.storePath) &&
        (facts.narSize == b.narSize) &&
        facts.references.all fun ref => b.refs.any fun r => r.1 == ref

/-- Failure modes when canonicalizing a Nix DAG closure (all fail closed). -/
inductive ClosureError where
  /-- A root or transitive reference had no admitted non-recalled variant under `sel`. -/
  | missing (storeHash : Bytes)
  /-- An admitted variant exists for `storeHash`, but NOT with the pinned `(StorePath, narHash)`. -/
  | pinMismatch (storeHash : Bytes) (expected actual : Digest)
  /-- Diamond conflict: two edges pinned `storeHash` to different `StorePath`s or `narHash`es. -/
  | conflict (storeHash : Bytes) (first second : Digest)
  /-- Closure walk exceeded fuel budget. -/
  | fuelExhausted
  /-- Authorization, manifest/snapshot binding, or WAL chain verification failed. -/
  | unauthorized
  deriving DecidableEq, Repr

/-- A canonicalized Nix closure mapping each reachable store-path hash to one
unique `NixBinding`. -/
abbrev CanonicalClosure := List (Bytes × NixBinding)

/-- Looks up a store-path hash inside a `CanonicalClosure`. -/
def closureLookup (closure : CanonicalClosure) (storeHash : Bytes) : Option NixBinding :=
  (closure.find? fun p => p.1 == storeHash).map Prod.snd

/-- Picks the best `NixBinding` using the exact same deterministic tie-breaking
order (`Provenance.variantBetter`) as `Provenance.pickBestVariant`. -/
def pickBestNixBinding : List NixBinding → Option NixBinding
  | [] => none
  | hd :: tl =>
    some (tl.foldl (fun best cand =>
      if Provenance.variantBetter cand.variant best.variant then cand else best) hd)

private theorem foldl_pickNixBinding_mem (init : NixBinding) (bs : List NixBinding) :
    bs.foldl (fun best cand =>
      if Provenance.variantBetter cand.variant best.variant then cand else best) init ∈ init :: bs := by
  induction bs generalizing init with
  | nil => exact List.mem_cons_self
  | cons hd tl ih =>
    simp only [List.foldl_cons]
    split
    · exact List.mem_cons_of_mem _ (ih hd)
    · rcases List.mem_cons.mp (ih init) with hEq | h
      · rw [hEq]; exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ h)

private theorem pickBestNixBinding_mem {bs : List NixBinding} {win : NixBinding}
    (h : pickBestNixBinding bs = some win) : win ∈ bs := by
  cases bs with
  | nil => cases h
  | cons hd tl =>
    simp only [pickBestNixBinding, Option.some.injEq] at h
    rw [← h]
    exact foldl_pickNixBinding_mem hd tl

/-- Walks tiers in descending priority order:
- First picks the best admitted (valid, pin-matching, non-recalled) binding in
  `tier`.
- If none exists in `tier`:
  1. Checks `hasLiveValidUnpinned` FIRST (`validAll` — valid bindings for
     `storeHash` BEFORE `pinned?` filtering — has a live non-recalled binding in
     `tier`): if so, unconditionally blocks fallback (`false`) so a live
     higher-tier release can NEVER be downgraded to a lower tier even if an
     unrelated old binding in `tier` is later recalled (`recall_monotone_blocks_tier2_downgrade`).
  2. Otherwise, checks `anyRecalled` over unfiltered `allKeyVariants` (covering
     scrubbed, unparseable, and unpinned recalled records) → enforces
     `tier.allowFallbackOnRecall`.
  3. Otherwise (tier miss or only corrupt/unparseable non-recalled records,
     aligned with `Cache.Reapi`), falls back via `tier.allowFallbackOnMiss`. -/
def selectBindingFromTiers (requiredLocal : List ScopedLabel) (recalls : RecallSet)
    (allKeyVariants : List Variant) (validAll valid : List NixBinding)
    (tiers : List Tier) : Option NixBinding :=
  Provenance.selectTiered (fun tier =>
    let tierRaw := allKeyVariants.filter (Variant.satisfiesTier requiredLocal tier)
    let tierTombs := Provenance.activeTierTombstones requiredLocal recalls tier allKeyVariants
    let tierValid := valid.filter fun b => Variant.satisfiesTier requiredLocal tier b.variant
    let tierAdmitted := tierValid.filter fun b => !isRecalled recalls b.variant
    match pickBestNixBinding tierAdmitted with
    | some win =>
      if tierTombs.any fun t => Provenance.variantBetter t win.variant then .blocked
      else .selected win
    | none =>
      let anyRecalled := tierRaw.any (isRecalled recalls)
      let hasLiveValidUnpinned :=
        validAll.any fun b =>
          Variant.satisfiesTier requiredLocal tier b.variant && !isRecalled recalls b.variant
      Provenance.classifyEmptyTier (!tierTombs.isEmpty || hasLiveValidUnpinned) anyRecalled) tiers

private theorem selectBindingFromTiers_spec {req : List ScopedLabel} {recalls : RecallSet}
    {allKeyVariants : List Variant} {validAll valid : List NixBinding} {tiers : List Tier}
    {b : NixBinding}
    (h : selectBindingFromTiers req recalls allKeyVariants validAll valid tiers = some b) :
    b ∈ valid ∧ isRecalled recalls b.variant = false ∧
      ∃ tier ∈ tiers, Variant.satisfiesTier req tier b.variant = true := by
  unfold selectBindingFromTiers at h
  obtain ⟨tier, htIn, hEval⟩ := Provenance.selectTiered_some h
  dsimp only at hEval
  cases hPick : pickBestNixBinding
      ((valid.filter fun b => Variant.satisfiesTier req tier b.variant).filter
        fun b => !isRecalled recalls b.variant) with
  | some win =>
    rw [hPick] at hEval
    dsimp only at hEval
    split at hEval
    · cases hEval
    · cases hEval
      have hMem := pickBestNixBinding_mem hPick
      obtain ⟨hInTier, hNotRec⟩ := List.mem_filter.mp hMem
      obtain ⟨hInValid, hSat⟩ := List.mem_filter.mp hInTier
      simp only [Bool.not_eq_true'] at hNotRec
      exact ⟨hInValid, hNotRec, tier, htIn, hSat⟩
  | none =>
    rw [hPick] at hEval
    exact absurd hEval (Provenance.classifyEmptyTier_ne_selected _ _ _)

/-- **First-Class Tombstones Suppress Older Nix Bindings & Block Lower-Tier Fallback
(`nix_tombstone_suppresses_live_and_blocks_fallback`):**
When the highest-priority tier `tier` contains a non-recalled `.tombstone`
`t ∈ allKeyVariants` that beats every admitted live binding in `tier` under
`Provenance.variantBetter` (or when `tier` has no admitted live bindings),
`selectBindingFromTiers` returns `none` fail-closed — suppressing older live
bindings AND blocking fallback to every lower tier in `rest` regardless of
`allowFallbackOnMiss` / `allowFallbackOnRecall`! -/
theorem nix_tombstone_suppresses_live_and_blocks_fallback
    (req : List ScopedLabel) (recalls : RecallSet)
    (allKeyVariants : List Variant) (validAll valid : List NixBinding)
    (tier : Tier) (rest : List Tier)
    {t : Variant} (htIn : t ∈ allKeyVariants) (htKind : t.kind = .tombstone)
    (htNotRec : isRecalled recalls t = false)
    (htSat : Variant.satisfiesTier req tier t = true)
    (htBeats : ∀ b ∈ valid, Variant.satisfiesTier req tier b.variant = true →
      isRecalled recalls b.variant = false → Provenance.variantBetter t b.variant = true) :
    selectBindingFromTiers req recalls allKeyVariants validAll valid (tier :: rest) = none := by
  unfold selectBindingFromTiers
  apply Provenance.selectTiered_blocked
  simp only [Provenance.activeTierTombstones, Provenance.classifyEmptyTier]
  have htInTombs : t ∈ (allKeyVariants.filter (Variant.satisfiesTier req tier)).filter
      (fun v => v.kind == .tombstone && !isRecalled recalls v) :=
    List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨htIn, htSat⟩, by simp [htKind, htNotRec]⟩
  cases hPick : pickBestNixBinding
      ((valid.filter fun b => Variant.satisfiesTier req tier b.variant).filter
        fun b => !isRecalled recalls b.variant) with
  | some win =>
    have hMem := pickBestNixBinding_mem hPick
    obtain ⟨hInTier, hNotRec⟩ := List.mem_filter.mp hMem
    obtain ⟨hInValid, hSat⟩ := List.mem_filter.mp hInTier
    simp only [Bool.not_eq_true'] at hNotRec
    have hAny : ((allKeyVariants.filter (Variant.satisfiesTier req tier)).filter
        (fun v => v.kind == .tombstone && !isRecalled recalls v)).any
        (fun x => Provenance.variantBetter x win.variant) = true :=
      List.any_eq_true.mpr ⟨t, htInTombs, htBeats win hInValid hSat hNotRec⟩
    simp only [hAny, ↓reduceIte]
  | none =>
    have hNonEmp : (!((allKeyVariants.filter (Variant.satisfiesTier req tier)).filter
        (fun v => v.kind == .tombstone && !isRecalled recalls v)).isEmpty) = true := by
      cases hL : ((allKeyVariants.filter (Variant.satisfiesTier req tier)).filter
          (fun v => v.kind == .tombstone && !isRecalled recalls v)) with
      | nil => rw [hL] at htInTombs; cases htInTombs
      | cons _ _ => rfl
    simp only [hNonEmp, Bool.true_or, ↓reduceIte]

/-- Selects a valid Nix binding for `storeHash` (matching `pinned?` when
provided) while enforcing `freshnessPolicyAllowed`, `checkFreshness`, recall
barriers over unfiltered `allVariants` (under `effectiveRecalls snap extraRecalls`,
combining compacted `snap.recalls` with immediate uncompacted `extraRecalls`),
and live higher-tier barriers over `validAll` (before `pinned?` filtering). -/
def selectBindingWithVariants (cfg : Config) (env : RouterEnv) (snap : Snapshot)
    (ts : Option Timestamp) (allVariants : List Variant) (bindings : List NixBinding)
    (sel : Selector) (storeHash : Bytes) (pinned? : Option (StorePath × Digest))
    (extraRecalls : RecallSet := ⟨[]⟩) :
    Option NixBinding :=
  if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    none
  else if !checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
      sel.freshness sel.localFloorSeq env.now snap ts then
    none
  else
    let allKeyVariants := allVariants.filter fun v => v.ns == nixNamespace && v.key == storeHash
    let validAll := bindings.filter fun b =>
      BindingValid cfg b && (b.storePath.hash == storeHash)
    let valid := validAll.filter fun b =>
      match pinned? with
      | none => true
      | some (expPath, expNar) => (b.storePath == expPath) && (b.narHash == expNar)
    selectBindingFromTiers sel.requiredLocal (effectiveRecalls snap extraRecalls) allKeyVariants
      validAll valid (sortTiersDesc sel.tiers)

/-- Selects a valid Nix binding for `storeHash`, evaluating recall and live
higher-tier barriers over all unfiltered `bindings.map NixBinding.variant` before
`BindingValid` or `pinned?` filtering. -/
def selectBinding (cfg : Config) (env : RouterEnv) (snap : Snapshot)
    (ts : Option Timestamp) (bindings : List NixBinding) (sel : Selector)
    (storeHash : Bytes) (pinned? : Option (StorePath × Digest))
    (extraRecalls : RecallSet := ⟨[]⟩) : Option NixBinding :=
  selectBindingWithVariants cfg env snap ts (bindings.map NixBinding.variant) bindings sel
    storeHash pinned? extraRecalls

/-- Every binding returned by `selectBindingWithVariants` is in `bindings`,
satisfies `BindingValid cfg`, matches `storeHash` (and exact `(expPath, expNar)`
if pinned), is non-recalled under `effectiveRecalls snap extraRecalls`, and
satisfies a permitted tier in `sel.tiers`. -/
theorem selectBindingWithVariants_spec {cfg : Config} {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {allVariants : List Variant} {bindings : List NixBinding}
    {sel : Selector} {storeHash : Bytes} {pinned? : Option (StorePath × Digest)}
    {extraRecalls : RecallSet} {b : NixBinding}
    (picked : selectBindingWithVariants cfg env snap ts allVariants bindings sel storeHash
      pinned? extraRecalls = some b) :
    b ∈ bindings ∧
      BindingValid cfg b = true ∧
      b.storePath.hash = storeHash ∧
      (∀ expPath expNar, pinned? = some (expPath, expNar) →
        b.storePath = expPath ∧ b.narHash = expNar) ∧
      isRecalled (effectiveRecalls snap extraRecalls) b.variant = false ∧
      ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true := by
  unfold selectBindingWithVariants at picked
  split at picked; · cases picked
  split at picked; · cases picked
  dsimp only at picked
  obtain ⟨hInValid, hNotRec, t, htMem, htSat⟩ := selectBindingFromTiers_spec picked
  obtain ⟨hInAll, hPinFilt⟩ := List.mem_filter.mp hInValid
  obtain ⟨hbMem, hAllFilt⟩ := List.mem_filter.mp hInAll
  simp only [Bool.and_eq_true, beq_iff_eq] at hAllFilt
  have hPin : ∀ expPath expNar, pinned? = some (expPath, expNar) →
      b.storePath = expPath ∧ b.narHash = expNar := by
    intro expPath expNar hEq
    rw [hEq] at hPinFilt
    simp only [Bool.and_eq_true, beq_iff_eq] at hPinFilt
    exact hPinFilt
  exact ⟨hbMem, hAllFilt.1, hAllFilt.2, hPin, hNotRec, t, mem_sortTiersDesc.mp htMem, htSat⟩

/-- Every binding returned by `selectBinding` is in `bindings`, satisfies
`BindingValid cfg`, matches `storeHash` (and exact `(expPath, expNar)` if
pinned), and is non-recalled and admitted by `sel`. -/
theorem selectBinding_spec {cfg : Config} {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {bindings : List NixBinding} {sel : Selector}
    {storeHash : Bytes} {pinned? : Option (StorePath × Digest)} {b : NixBinding}
    (picked : selectBinding cfg env snap ts bindings sel storeHash pinned? = some b) :
    b ∈ bindings ∧
      BindingValid cfg b = true ∧
      b.storePath.hash = storeHash ∧
      (∀ expPath expNar, pinned? = some (expPath, expNar) →
        b.storePath = expPath ∧ b.narHash = expNar) ∧
      isRecalled snap.recalls b.variant = false ∧
      ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true := by
  have h := selectBindingWithVariants_spec (extraRecalls := ⟨[]⟩) picked
  have hEff : effectiveRecalls snap ⟨[]⟩ = snap.recalls := by
    cases hR : snap.recalls; simp [effectiveRecalls, hR]
  rw [hEff] at h
  exact h

/-- **Immediate Uncompacted Recall Enforcement (Nix Binding):**
No binding whose variant is recalled in `extraRecalls` can ever be returned by
`selectBindingWithVariants`, even before compaction folds `extraRecalls` into
`snap.recalls`. -/
theorem selectBindingWithVariants_hides_extraRecalls {cfg : Config} {env : RouterEnv}
    {snap : Snapshot} {ts : Option Timestamp} {allVariants : List Variant}
    {bindings : List NixBinding} {sel : Selector} {storeHash : Bytes}
    {pinned? : Option (StorePath × Digest)} {extraRecalls : RecallSet} {b : NixBinding}
    (hRec : isRecalled extraRecalls b.variant = true)
    (picked : selectBindingWithVariants cfg env snap ts allVariants bindings sel storeHash
      pinned? extraRecalls = some b) : False := by
  have hNotRec := (selectBindingWithVariants_spec picked).2.2.2.2.1
  have hExtraFalse := (isRecalled_effectiveRecalls_false hNotRec).2
  rw [hRec] at hExtraFalse
  cases hExtraFalse

private theorem effectiveRecalls_empty (snap : Snapshot) :
    effectiveRecalls snap ⟨[]⟩ = snap.recalls := by
  cases h : snap.recalls
  simp [effectiveRecalls, h]

/-- **Scrubbed Recalled Variant Blocks Fallback (`allowFallbackOnRecall = false`):**
If an unfiltered Tier-1 variant `v ∈ allVariants` for `(nixNamespace, storeHash)`
is recalled in `snap.recalls`, and Tier 1 has `allowFallbackOnRecall = false`
with no surviving valid non-recalled Tier-1 binding (e.g., because `v`'s payload
was scrubbed so `decodeNix = none`), `selectBindingWithVariants` returns `none`
EVEN IF `allowFallbackOnMiss = true` and lower tiers have live valid bindings! -/
theorem scrubbed_recalled_variant_blocks_fallback {cfg : Config} {env : RouterEnv}
    {snap : Snapshot} {ts : Option Timestamp} {allVariants : List Variant}
    {bindings : List NixBinding} {sel : Selector} {storeHash : Bytes}
    {pinned? : Option (StorePath × Digest)} {primary : Tier} {rest : List Tier}
    (hTiers : sortTiersDesc sel.tiers = primary :: rest)
    (hBarrier : primary.allowFallbackOnRecall = false)
    (hScrubbed : ∃ v ∈ allVariants, v.ns = nixNamespace ∧ v.key = storeHash ∧
      Variant.satisfiesTier sel.requiredLocal primary v = true ∧
      isRecalled snap.recalls v = true)
    (hNoSurvivor : ∀ b ∈ bindings, BindingValid cfg b = true → b.storePath.hash = storeHash →
      Variant.satisfiesTier sel.requiredLocal primary b.variant = true →
      isRecalled snap.recalls b.variant = true) :
    selectBindingWithVariants cfg env snap ts allVariants bindings sel storeHash pinned? = none := by
  unfold selectBindingWithVariants
  split; · rfl
  split; · rfl
  dsimp only
  rw [hTiers, effectiveRecalls_empty]
  unfold selectBindingFromTiers
  simp only [Provenance.selectTiered, Provenance.classifyEmptyTier]
  have hAdmNil : ((((bindings.filter fun b => BindingValid cfg b && (b.storePath.hash == storeHash)).filter
      fun b => match pinned? with | none => true | some (expPath, expNar) => (b.storePath == expPath) && (b.narHash == expNar)).filter
      fun b => Variant.satisfiesTier sel.requiredLocal primary b.variant).filter
      fun b => !isRecalled snap.recalls b.variant) = [] := by
    apply List.filter_eq_nil_iff.mpr
    intro b hb
    obtain ⟨hInV, hSat⟩ := List.mem_filter.mp hb
    obtain ⟨hInAll, _⟩ := List.mem_filter.mp hInV
    obtain ⟨hbMem, hFilt⟩ := List.mem_filter.mp hInAll
    simp only [Bool.and_eq_true, beq_iff_eq] at hFilt
    have hRec := hNoSurvivor b hbMem hFilt.1 hFilt.2 hSat
    simp [hRec]
  have hAnyRec : (((allVariants.filter fun v => v.ns == nixNamespace && v.key == storeHash).filter
      (Variant.satisfiesTier sel.requiredLocal primary)).any (isRecalled snap.recalls)) = true := by
    obtain ⟨v, hvMem, hvNs, hvKey, hvSat, hvRec⟩ := hScrubbed
    exact List.any_eq_true.mpr ⟨v, List.mem_filter.mpr
      ⟨List.mem_filter.mpr ⟨hvMem, by simp [hvNs, hvKey]⟩, hvSat⟩, hvRec⟩
  simp only [hAdmNil, pickBestNixBinding, hAnyRec, ↓reduceIte]
  cases hBlk : (!(Provenance.activeTierTombstones sel.requiredLocal snap.recalls primary
        (allVariants.filter fun v => v.ns == nixNamespace && v.key == storeHash)).isEmpty ||
      (bindings.filter fun b => BindingValid cfg b && (b.storePath.hash == storeHash)).any
        fun b => Variant.satisfiesTier sel.requiredLocal primary b.variant && !isRecalled snap.recalls b.variant) <;>
    simp [hBarrier]

/-- **Pinned Edge Cannot Bypass Recall Barrier:**
Even when resolving a pinned transitive edge `pinned? = some (expPath, expNar)`
matching a lower-priority Tier-2 binding, if Tier 1 (`allowFallbackOnRecall = false`)
had a recalled variant for `storeHash` (even with a DIFFERENT `(StorePath, narHash)`
than `(expPath, expNar)`!) and no surviving valid pin-matching Tier-1 binding,
`selectBinding` returns `none`! -/
theorem pinned_edge_cannot_bypass_recall_barrier {cfg : Config} {env : RouterEnv}
    {snap : Snapshot} {ts : Option Timestamp} {bindings : List NixBinding}
    {sel : Selector} {storeHash : Bytes} {expPath : StorePath} {expNar : Digest}
    {primary : Tier} {rest : List Tier}
    (hTiers : sortTiersDesc sel.tiers = primary :: rest)
    (hBarrier : primary.allowFallbackOnRecall = false)
    (hRecalled : ∃ b ∈ bindings, b.variant.ns = nixNamespace ∧ b.variant.key = storeHash ∧
      Variant.satisfiesTier sel.requiredLocal primary b.variant = true ∧
      isRecalled snap.recalls b.variant = true)
    (hNoPinnedSurvivor : ∀ b ∈ bindings, BindingValid cfg b = true → b.storePath = expPath →
      b.narHash = expNar → Variant.satisfiesTier sel.requiredLocal primary b.variant = true →
      isRecalled snap.recalls b.variant = true) :
    selectBinding cfg env snap ts bindings sel storeHash (some (expPath, expNar)) = none := by
  unfold selectBinding selectBindingWithVariants
  split; · rfl
  split; · rfl
  dsimp only
  rw [hTiers, effectiveRecalls_empty]
  unfold selectBindingFromTiers
  simp only [Provenance.selectTiered, Provenance.classifyEmptyTier]
  have hAdmNil : ((((bindings.filter fun b => BindingValid cfg b && (b.storePath.hash == storeHash)).filter
      fun b => (b.storePath == expPath) && (b.narHash == expNar)).filter
      fun b => Variant.satisfiesTier sel.requiredLocal primary b.variant).filter
      fun b => !isRecalled snap.recalls b.variant) = [] := by
    apply List.filter_eq_nil_iff.mpr
    intro b hb
    obtain ⟨hInV, hSat⟩ := List.mem_filter.mp hb
    obtain ⟨hInAll, hPin⟩ := List.mem_filter.mp hInV
    obtain ⟨hbMem, hAll⟩ := List.mem_filter.mp hInAll
    simp only [Bool.and_eq_true, beq_iff_eq] at hAll hPin
    have hRec := hNoPinnedSurvivor b hbMem hAll.1 hPin.1 hPin.2 hSat
    simp [hRec]
  have hAnyRec : ((((bindings.map NixBinding.variant).filter
      fun v => v.ns == nixNamespace && v.key == storeHash).filter
      (Variant.satisfiesTier sel.requiredLocal primary)).any (isRecalled snap.recalls)) = true := by
    obtain ⟨b, hbMem, hbNs, hbKey, hbSat, hbRec⟩ := hRecalled
    exact List.any_eq_true.mpr ⟨b.variant, List.mem_filter.mpr
      ⟨List.mem_filter.mpr ⟨List.mem_map.mpr ⟨b, hbMem, rfl⟩, by simp [hbNs, hbKey]⟩, hbSat⟩, hbRec⟩
  simp only [hAdmNil, pickBestNixBinding, hAnyRec, ↓reduceIte]
  cases hBlk : (!(Provenance.activeTierTombstones sel.requiredLocal snap.recalls primary
        ((bindings.map NixBinding.variant).filter fun v => v.ns == nixNamespace && v.key == storeHash)).isEmpty ||
      (bindings.filter fun b => BindingValid cfg b && (b.storePath.hash == storeHash)).any
        fun b => Variant.satisfiesTier sel.requiredLocal primary b.variant && !isRecalled snap.recalls b.variant) <;>
    simp [hBarrier]

/-- **Recall Monotonicity (Live Tier-1 Pin Barrier Cannot Be Weakened by Unrelated Recalls, P0-3):**
Even when `primary.allowFallbackOnRecall = true` AND `primary.allowFallbackOnMiss = true`,
and even if an unrelated Tier-1 variant for `storeHash` is recalled, if Tier 1 holds
a live valid non-recalled binding `bLive` for `storeHash` and no valid non-recalled
Tier-1 binding matches the requested pin `(expPath, expNar)`, `selectBindingWithVariants`
unconditionally returns `none` (refusing to downgrade to Tier 2)! -/
theorem recall_monotone_blocks_tier2_downgrade {cfg : Config} {env : RouterEnv}
    {snap : Snapshot} {ts : Option Timestamp} {allVariants : List Variant}
    {bindings : List NixBinding} {sel : Selector} {storeHash : Bytes}
    {expPath : StorePath} {expNar : Digest} {primary : Tier} {rest : List Tier}
    {bLive : NixBinding}
    (hTiers : sortTiersDesc sel.tiers = primary :: rest)
    (hLiveMem : bLive ∈ bindings)
    (hLiveValid : BindingValid cfg bLive = true)
    (hLiveHash : bLive.storePath.hash = storeHash)
    (hLiveSat : Variant.satisfiesTier sel.requiredLocal primary bLive.variant = true)
    (hLiveNotRec : isRecalled snap.recalls bLive.variant = false)
    (hNoPinnedSurvivor : ∀ b ∈ bindings, BindingValid cfg b = true → b.storePath = expPath →
      b.narHash = expNar → Variant.satisfiesTier sel.requiredLocal primary b.variant = true →
      isRecalled snap.recalls b.variant = true) :
    selectBindingWithVariants cfg env snap ts allVariants bindings sel storeHash
      (some (expPath, expNar)) = none := by
  unfold selectBindingWithVariants
  split; · rfl
  split; · rfl
  dsimp only
  rw [hTiers, effectiveRecalls_empty]
  unfold selectBindingFromTiers
  apply Provenance.selectTiered_blocked
  simp only [Provenance.classifyEmptyTier]
  have hAdmNil : ((((bindings.filter fun b => BindingValid cfg b && (b.storePath.hash == storeHash)).filter
      fun b => (b.storePath == expPath) && (b.narHash == expNar)).filter
      fun b => Variant.satisfiesTier sel.requiredLocal primary b.variant).filter
      fun b => !isRecalled snap.recalls b.variant) = [] := by
    apply List.filter_eq_nil_iff.mpr
    intro b hb
    obtain ⟨hInV, hSat⟩ := List.mem_filter.mp hb
    obtain ⟨hInAll, hPin⟩ := List.mem_filter.mp hInV
    obtain ⟨hbMem, hAll⟩ := List.mem_filter.mp hInAll
    simp only [Bool.and_eq_true, beq_iff_eq] at hAll hPin
    have hRec := hNoPinnedSurvivor b hbMem hAll.1 hPin.1 hPin.2 hSat
    simp [hRec]
  have hHasLive : ((bindings.filter fun b => BindingValid cfg b && (b.storePath.hash == storeHash)).any
      fun b => Variant.satisfiesTier sel.requiredLocal primary b.variant &&
        !isRecalled snap.recalls b.variant) = true :=
    List.any_eq_true.mpr ⟨bLive, List.mem_filter.mpr ⟨hLiveMem, by simp [hLiveValid, hLiveHash]⟩,
      by simp [hLiveSat, hLiveNotRec]⟩
  simp only [hAdmNil, pickBestNixBinding, hHasLive, Bool.or_true, ↓reduceIte]

/-- Worklist item during fixpoint closure canonicalization:
`(storeHash, pinned (StorePath × Digest)?)`. Roots carry `none`; transitive
references carry `some (refPath, refNarHash)`. -/
abbrev WorkItem := Bytes × Option (StorePath × Digest)

/-- Iterative fixpoint worker for `canonicalizeClosure`. -/
def canonicalizeLoop (resolve : Bytes → Option (StorePath × Digest) → Option NixBinding) :
    Nat → CanonicalClosure → List WorkItem → Except ClosureError CanonicalClosure
  | _, closure, [] => .ok closure
  | 0, _, _ :: _ => .error .fuelExhausted
  | fuel + 1, closure, (h, pinned?) :: queue =>
    match closureLookup closure h with
    | some existing =>
      match pinned? with
      | none => canonicalizeLoop resolve fuel closure queue
      | some (expPath, expNar) =>
        if (existing.storePath == expPath) && (existing.narHash == expNar) then
          canonicalizeLoop resolve fuel closure queue
        else
          .error (.conflict h existing.narHash expNar)
    | none =>
      match resolve h pinned? with
      | some b =>
        match pinned? with
        | some (expPath, expNar) =>
          if (b.storePath == expPath) && (b.narHash == expNar) then
            let nextQueue := queue ++ b.refs.map fun r => (r.1.hash, some (r.1, r.2))
            canonicalizeLoop resolve fuel ((h, b) :: closure) nextQueue
          else
            .error (.pinMismatch h expNar b.narHash)
        | none =>
          let nextQueue := queue ++ b.refs.map fun r => (r.1.hash, some (r.1, r.2))
          canonicalizeLoop resolve fuel ((h, b) :: closure) nextQueue
      | none =>
        match pinned? with
        | none => .error (.missing h)
        | some (_, expNar) =>
          match resolve h none with
          | some actual => .error (.pinMismatch h expNar actual.narHash)
          | none => .error (.missing h)

/-- Fixpoint closure canonicalization with explicit unfiltered `allVariants` (used
by `authorizedCanonicalizeClosure` so recalled records whose payload failed
`decodeNix` still trigger `allowFallbackOnRecall`), enforcing
`freshnessPolicyAllowed` and `checkFreshness` upfront even when `roots = []`! -/
def canonicalizeClosureWithVariants (cfg : Config) (env : RouterEnv) (snap : Snapshot)
    (ts : Option Timestamp) (allVariants : List Variant) (bindings : List NixBinding)
    (sel : Selector) (fuel : Nat) (roots : List Bytes)
    (extraRecalls : RecallSet := ⟨[]⟩) : Except ClosureError CanonicalClosure :=
  if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    .error .unauthorized
  else if !checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
      sel.freshness sel.localFloorSeq env.now snap ts then
    .error .unauthorized
  else
    canonicalizeLoop
      (fun h p => selectBindingWithVariants cfg env snap ts allVariants bindings sel h p extraRecalls)
      fuel [] (roots.map fun r => (r, none))

/-- Fixpoint closure canonicalization for a set of root store-path hashes under
a single provenance `Selector` and cache config `cfg`, checking freshness upfront
even when `roots = []`. -/
def canonicalizeClosure (cfg : Config) (env : RouterEnv) (snap : Snapshot)
    (ts : Option Timestamp) (bindings : List NixBinding) (sel : Selector)
    (fuel : Nat) (roots : List Bytes)
    (extraRecalls : RecallSet := ⟨[]⟩) : Except ClosureError CanonicalClosure :=
  canonicalizeClosureWithVariants cfg env snap ts (bindings.map NixBinding.variant)
    bindings sel fuel roots extraRecalls

/-- **End-to-End Authorized Nix Closure Canonicalization:**
Composes full token wire well-formedness (`Format.Token.wellFormed` +
`withinLimits`), `Authz.authorize` on `some ["catalog", "nix"]` (never
`ref = none`), `selectorAdmittedByToken`, `freshnessPolicyAllowed`, direct
store-bound `checkFreshness` (enforced BEFORE walking `roots` so `roots = []`
can NEVER bypass freshness!), full `Manifest` ↔ `Snapshot` ↔ `l1` binding
(including `catalogId` equality) against canonical `Multimap.multimapRoot l1`,
`collectValidatedWalEntries`, `Multimap.overlayAttributed`, and
`variantOfRecord` (with per-record `localLabels`) with
`canonicalizeClosureWithVariants` (enforcing immediate uncompacted
`extraRecalls` alongside `snap.recalls`)! Passes ALL unfiltered overlaid
`Variant`s so scrubbed recalled Tier-1 records still trigger
`allowFallbackOnRecall = false`! -/
def authorizedCanonicalizeClosure (hash : Hash) (cfg : Config) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest)
    (l1 : Multimap.Multimap)
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest)
    (decodeNix : Multimap.Record → Variant → Option NixBinding)
    (sel : Selector) (fuel : Nat) (roots : List Bytes)
    (reloadedAfterGap : Bool := false)
    (extraRecalls : RecallSet := ⟨[]⟩) :
    Except ClosureError CanonicalClosure :=
  if !Format.Token.wellFormed token ||
     !Format.Token.withinLimits token (Format.Token.encode token).length then
    .error .unauthorized
  else if !Authz.authorize env.authScheme env.issuers env.now token
        ⟨env.domain, some (catalogRefPath nixNamespace), .read⟩ possession then
    .error .unauthorized
  else if !selectorAdmittedByToken token sel then
    .error .unauthorized
  else if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    .error .unauthorized
  else if !checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts then
    .error .unauthorized
  else if !manifest.wellFormed ||
          manifest.catalogId != env.catalogId ||
          manifest.domain != env.domain ||
          snap.catalogId != env.catalogId ||
          snap.domain != env.domain ||
          snap.manifestSeq != manifest.seq ||
          snap.catalogRoot != manifest.treeRoot ||
          snap.recallRoot != manifest.recallRoot ||
          snap.manifestHash != Multimap.manifestHash manifest ||
          Multimap.multimapRoot l1 != manifest.treeRoot ||
          !Multimap.isCanonical l1 ||
          !Multimap.isValid l1 then
    .error .unauthorized
  else
    match collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
        budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
    | none => .error .unauthorized
    | some l0Entries =>
      let overlaid := Multimap.overlayAttributed hash env.authScheme l1 l0Entries
      let allVariants := overlaid.map (variantOfRecord env policies localLabels endorsements closureOf)
      let bindings := overlaid.filterMap fun r =>
        let v := variantOfRecord env policies localLabels endorsements closureOf r
        match decodeNix r v with
        | some b => if b.variant == v then some b else none
        | none => none
      canonicalizeClosureWithVariants cfg env snap ts allVariants bindings sel fuel roots
        extraRecalls

/-! ## Loop Invariants, Termination & Formal Guarantees -/

/-- No duplicate store-path hashes exist in `closure`. -/
def UniquePaths (closure : CanonicalClosure) : Prop :=
  (closure.map Prod.fst).Nodup

/-- Every entry `(h, b)` in `closure` was resolved by `resolve h pinned? = some b`. -/
def AllResolved (resolve : Bytes → Option (StorePath × Digest) → Option NixBinding)
    (closure : CanonicalClosure) : Prop :=
  ∀ h b, (h, b) ∈ closure → ∃ pinned?, resolve h pinned? = some b

/-- Every content-pinned edge `(rPath, rNar)` of every binding in `closure` is
either already satisfied in `closure` with exact `(storePath = rPath, narHash = rNar)`,
OR still pending in `queue` with `(rPath.hash, some (rPath, rNar))`. -/
def EdgesCovered (closure : CanonicalClosure) (queue : List WorkItem) : Prop :=
  ∀ h b, (h, b) ∈ closure → ∀ rPath rNar, (rPath, rNar) ∈ b.refs →
    (∃ rb, (rPath.hash, rb) ∈ closure ∧ rb.storePath = rPath ∧ rb.narHash = rNar) ∨
      (rPath.hash, some (rPath, rNar)) ∈ queue

private theorem closureLookup_none_iff {closure : CanonicalClosure} {h : Bytes} :
    closureLookup closure h = none ↔ h ∉ closure.map Prod.fst := by
  unfold closureLookup
  induction closure with
  | nil => simp
  | cons p rest ih =>
    simp only [List.find?_cons, List.map_cons, List.mem_cons, not_or]
    by_cases hEq : p.1 = h
    · simp [hEq]
    · have hB : (p.1 == h) = false := beq_false_of_ne hEq
      simp only [hB]
      rw [ih]
      constructor
      · intro hNot; exact ⟨fun hSame => hEq hSame.symm, hNot⟩
      · intro hAnd; exact hAnd.2

private theorem closureLookup_some_mem {closure : CanonicalClosure} {h : Bytes} {b : NixBinding}
    (found : closureLookup closure h = some b) : (h, b) ∈ closure := by
  unfold closureLookup at found
  cases hf : closure.find? (fun p => p.1 == h) with
  | none => rw [hf] at found; cases found
  | some p =>
    rw [hf] at found
    cases found
    have hMem := List.mem_of_find?_eq_some hf
    have hPred := List.find?_some hf
    simp only [beq_iff_eq] at hPred
    cases p; simp only at hPred; subst hPred; exact hMem

private theorem canonicalizeLoop_inv
    {resolve : Bytes → Option (StorePath × Digest) → Option NixBinding} :
    ∀ (fuel : Nat) (closure : CanonicalClosure) (queue : List WorkItem) (out : CanonicalClosure),
      UniquePaths closure →
      AllResolved resolve closure →
      EdgesCovered closure queue →
      (∀ h b, (h, b) ∈ closure → ∀ h' b', (h', b') ∈ closure → h = h' → b = b') →
      canonicalizeLoop resolve fuel closure queue = .ok out →
      UniquePaths out ∧ AllResolved resolve out ∧ EdgesCovered out [] ∧
        (∀ p ∈ closure, p ∈ out) ∧
        (∀ item ∈ queue, ∃ b, (item.1, b) ∈ out ∧
          ∀ expPath expNar, item.2 = some (expPath, expNar) →
            b.storePath = expPath ∧ b.narHash = expNar)
  | _, closure, [], out, hU, hR, hE, _, hOk => by
    simp only [canonicalizeLoop, Except.ok.injEq] at hOk
    subst hOk
    exact ⟨hU, hR, hE, fun _ hp => hp, fun _ h => by cases h⟩
  | 0, _, _ :: _, _, _, _, _, _, hOk => by cases hOk
  | fuel + 1, closure, (h, pinned?) :: queue, out, hU, hR, hE, hFunc, hOk => by
    unfold canonicalizeLoop at hOk
    cases hLook : closureLookup closure h with
    | some existing =>
      rw [hLook] at hOk
      have hExMem : (h, existing) ∈ closure := closureLookup_some_mem hLook
      cases pinned? with
      | none =>
        have hE' : EdgesCovered closure queue := by
          intro x bx hxb rPath rNar hRef
          rcases hE x bx hxb rPath rNar hRef with hIn | hQ
          · exact .inl hIn
          · rcases List.mem_cons.mp hQ with hHead | hTail
            · cases hHead
            · exact .inr hTail
        have ⟨u, r, e, sub, qCov⟩ := canonicalizeLoop_inv fuel closure queue out hU hR hE' hFunc hOk
        refine ⟨u, r, e, sub, fun item hItem => ?_⟩
        rcases List.mem_cons.mp hItem with rfl | hTl
        · exact ⟨existing, sub _ hExMem, fun _ _ hN => by cases hN⟩
        · exact qCov item hTl
      | some exp =>
        obtain ⟨expPath, expNar⟩ := exp
        dsimp only at hOk
        split at hOk
        · rename_i hMatch
          simp only [Bool.and_eq_true, beq_iff_eq] at hMatch
          have hE' : EdgesCovered closure queue := by
            intro x bx hxb rPath rNar hRef
            rcases hE x bx hxb rPath rNar hRef with hIn | hQ
            · exact .inl hIn
            · rcases List.mem_cons.mp hQ with hHead | hTail
              · cases hHead
                exact .inl ⟨existing, hExMem, hMatch.1, hMatch.2⟩
              · exact .inr hTail
          have ⟨u, r, e, sub, qCov⟩ := canonicalizeLoop_inv fuel closure queue out hU hR hE' hFunc hOk
          refine ⟨u, r, e, sub, fun item hItem => ?_⟩
          rcases List.mem_cons.mp hItem with rfl | hTl
          · exact ⟨existing, sub _ hExMem, fun ep en hEq => by cases hEq; exact hMatch⟩
          · exact qCov item hTl
        · cases hOk
    | none =>
      rw [hLook] at hOk
      have hNotIn : h ∉ closure.map Prod.fst := closureLookup_none_iff.mp hLook
      cases hRes : resolve h pinned? with
      | none =>
        rw [hRes] at hOk
        cases pinned? with
        | none => cases hOk
        | some exp =>
          dsimp only at hOk
          cases hRes2 : resolve h none with
          | none => rw [hRes2] at hOk; cases hOk
          | some _ => rw [hRes2] at hOk; cases hOk
      | some b =>
        rw [hRes] at hOk
        have stepOk : ∀ (hPin : ∀ ep en, pinned? = some (ep, en) → b.storePath = ep ∧ b.narHash = en)
            (hRec : canonicalizeLoop resolve fuel ((h, b) :: closure)
              (queue ++ b.refs.map fun r => (r.1.hash, some (r.1, r.2))) = .ok out),
            UniquePaths out ∧ AllResolved resolve out ∧ EdgesCovered out [] ∧
              (∀ p ∈ closure, p ∈ out) ∧
              (∀ item ∈ (h, pinned?) :: queue, ∃ bx, (item.1, bx) ∈ out ∧
                ∀ ep en, item.2 = some (ep, en) → bx.storePath = ep ∧ bx.narHash = en) := by
          intro hPin hRec
          have hU' : UniquePaths ((h, b) :: closure) :=
            List.nodup_cons.mpr ⟨hNotIn, hU⟩
          have hR' : AllResolved resolve ((h, b) :: closure) := by
            intro x bx hxb
            rcases List.mem_cons.mp hxb with hEq | hOld
            · cases hEq; exact ⟨pinned?, hRes⟩
            · exact hR x bx hOld
          have hFunc' : ∀ x bx, (x, bx) ∈ (h, b) :: closure →
              ∀ y by_, (y, by_) ∈ (h, b) :: closure → x = y → bx = by_ := by
            intro x bx hx y by_ hy hxy
            rcases List.mem_cons.mp hx with h1 | h1 <;> rcases List.mem_cons.mp hy with h2 | h2
            · cases h1; cases h2; rfl
            · cases h1
              exact absurd (hxy ▸ List.mem_map.mpr ⟨(y, by_), h2, rfl⟩) hNotIn
            · cases h2
              exact absurd (hxy.symm ▸ List.mem_map.mpr ⟨(x, bx), h1, rfl⟩) hNotIn
            · exact hFunc x bx h1 y by_ h2 hxy
          have hE' : EdgesCovered ((h, b) :: closure)
              (queue ++ b.refs.map fun r => (r.1.hash, some (r.1, r.2))) := by
            intro x bx hxb rPath rNar hRef
            rcases List.mem_cons.mp hxb with hEq | hOld
            · cases hEq
              exact .inr (List.mem_append_right _ (List.mem_map.mpr ⟨(rPath, rNar), hRef, rfl⟩))
            · rcases hE x bx hOld rPath rNar hRef with ⟨rb, hrb, hP, hNar⟩ | hQ
              · exact .inl ⟨rb, List.mem_cons_of_mem _ hrb, hP, hNar⟩
              · rcases List.mem_cons.mp hQ with hHead | hTail
                · cases hHead
                  have hB := hPin rPath rNar rfl
                  exact .inl ⟨b, List.mem_cons_self, hB.1, hB.2⟩
                · exact .inr (List.mem_append_left _ hTail)
          have ⟨u, r, e, sub, qCov⟩ := canonicalizeLoop_inv fuel ((h, b) :: closure)
            (queue ++ b.refs.map fun r => (r.1.hash, some (r.1, r.2))) out hU' hR' hE' hFunc' hRec
          refine ⟨u, r, e, fun p hp => sub p (List.mem_cons_of_mem _ hp), fun item hItem => ?_⟩
          rcases List.mem_cons.mp hItem with rfl | hTl
          · exact ⟨b, sub (h, b) List.mem_cons_self, hPin⟩
          · exact qCov item (List.mem_append_left _ hTl)
        cases pinned? with
        | none =>
          exact stepOk (fun _ _ hN => by cases hN) hOk
        | some exp =>
          obtain ⟨expPath, expNar⟩ := exp
          dsimp only at hOk
          split at hOk
          · rename_i hEq
            simp only [Bool.and_eq_true, beq_iff_eq] at hEq
            exact stepOk (fun ep en hSome => by cases hSome; exact hEq) hOk
          · cases hOk

private theorem canonicalizeClosureWithVariants_ok_inv {cfg : Config} {env : RouterEnv}
    {snap : Snapshot} {ts : Option Timestamp} {allVariants : List Variant}
    {bindings : List NixBinding} {sel : Selector} {fuel : Nat} {roots : List Bytes}
    {extraRecalls : RecallSet} {closure : CanonicalClosure}
    (ok : canonicalizeClosureWithVariants cfg env snap ts allVariants bindings sel fuel roots
      extraRecalls = .ok closure) :
    freshnessPolicyAllowed env.minFreshness sel.freshness = true ∧
      checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      canonicalizeLoop
        (fun h p => selectBindingWithVariants cfg env snap ts allVariants bindings sel h p extraRecalls)
        fuel [] (roots.map fun r => (r, none)) = .ok closure := by
  unfold canonicalizeClosureWithVariants at ok
  split at ok; · cases ok
  rename_i hPol
  split at ok; · cases ok
  rename_i hFresh
  simp only [Bool.not_eq_true', Bool.not_eq_false] at hPol hFresh
  exact ⟨hPol, hFresh, ok⟩

/-- **Unique Realization per Store Path:** In any canonicalized closure, every
reachable store-path hash maps to at most one `NixBinding` / `(StorePath, narHash)`. -/
theorem canonicalize_unique_narHash {cfg : Config} {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {bindings : List NixBinding} {sel : Selector}
    {fuel : Nat} {roots : List Bytes} {closure : CanonicalClosure}
    (ok : canonicalizeClosure cfg env snap ts bindings sel fuel roots = .ok closure)
    {h : Bytes} {b₁ b₂ : NixBinding}
    (m₁ : (h, b₁) ∈ closure) (m₂ : (h, b₂) ∈ closure) :
    b₁ = b₂ ∧ b₁.narHash = b₂.narHash := by
  have hLoop := (canonicalizeClosureWithVariants_ok_inv ok).2.2
  have hU : UniquePaths closure :=
    (canonicalizeLoop_inv fuel [] (roots.map fun r => (r, none)) closure
      List.nodup_nil (fun _ _ h => by cases h) (fun _ _ h => by cases h) (fun _ _ h => by cases h) hLoop).1
  have hEq : b₁ = b₂ := by
    clear ok hLoop
    revert m₁ m₂ hU
    induction closure with
    | nil => intro m₁ _ _; cases m₁
    | cons p rest ih =>
      intro m₁ m₂ hU
      simp only [UniquePaths, List.map_cons, List.nodup_cons] at hU
      rcases List.mem_cons.mp m₁ with h1 | h1 <;> rcases List.mem_cons.mp m₂ with h2 | h2
      · rw [← h1] at h2; cases h2; rfl
      · subst h1
        exact absurd (List.mem_map.mpr ⟨(h, b₂), h2, rfl⟩) hU.1
      · subst h2
        exact absurd (List.mem_map.mpr ⟨(h, b₁), h1, rfl⟩) hU.1
      · exact ih h1 h2 hU.2
  exact ⟨hEq, congrArg NixBinding.narHash hEq⟩

/-- **Closure Provenance Admission & Validity (With Explicit Unfiltered Variants):** -/
theorem canonicalizeWithVariants_all_admitted {cfg : Config} {env : RouterEnv}
    {snap : Snapshot} {ts : Option Timestamp} {allVariants : List Variant}
    {bindings : List NixBinding} {sel : Selector}
    {fuel : Nat} {roots : List Bytes} {extraRecalls : RecallSet} {closure : CanonicalClosure}
    (ok : canonicalizeClosureWithVariants cfg env snap ts allVariants bindings sel fuel roots
      extraRecalls = .ok closure)
    {h : Bytes} {b : NixBinding} (mem : (h, b) ∈ closure) :
    BindingValid cfg b = true ∧
      b.storePath.hash = h ∧
      isRecalled (effectiveRecalls snap extraRecalls) b.variant = false ∧
      ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true := by
  have hLoop := (canonicalizeClosureWithVariants_ok_inv ok).2.2
  have ⟨_, hR, _, _, _⟩ := canonicalizeLoop_inv fuel [] (roots.map fun r => (r, none)) closure
    List.nodup_nil (fun _ _ h => by cases h) (fun _ _ h => by cases h) (fun _ _ h => by cases h) hLoop
  obtain ⟨pinned?, hSel⟩ := hR h b mem
  obtain ⟨_, hVal, hHash, _, hNotRec, hTier⟩ := selectBindingWithVariants_spec hSel
  exact ⟨hVal, hHash, hNotRec, hTier⟩

/-- **Closure Provenance Admission & Validity:** Every binding in a
canonicalized closure is `BindingValid cfg`, was admitted under `sel`, and is
NOT recalled in `snap.recalls`. -/
theorem canonicalize_all_admitted {cfg : Config} {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {bindings : List NixBinding} {sel : Selector}
    {fuel : Nat} {roots : List Bytes} {closure : CanonicalClosure}
    (ok : canonicalizeClosure cfg env snap ts bindings sel fuel roots = .ok closure)
    {h : Bytes} {b : NixBinding} (mem : (h, b) ∈ closure) :
    BindingValid cfg b = true ∧
      b.storePath.hash = h ∧
      isRecalled snap.recalls b.variant = false ∧
      ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true := by
  have h := canonicalizeWithVariants_all_admitted (extraRecalls := ⟨[]⟩) ok mem
  have hEff : effectiveRecalls snap ⟨[]⟩ = snap.recalls := by
    cases hR : snap.recalls; simp [effectiveRecalls, hR]
  rw [hEff] at h
  exact h

/-- **Content-Pinned Transitive Closure (With Explicit Unfiltered Variants):** -/
theorem canonicalizeWithVariants_content_pinned {cfg : Config} {env : RouterEnv}
    {snap : Snapshot} {ts : Option Timestamp} {allVariants : List Variant}
    {bindings : List NixBinding} {sel : Selector}
    {fuel : Nat} {roots : List Bytes} {extraRecalls : RecallSet} {closure : CanonicalClosure}
    (ok : canonicalizeClosureWithVariants cfg env snap ts allVariants bindings sel fuel roots
      extraRecalls = .ok closure) :
    (∀ r ∈ roots, ∃ b, (r, b) ∈ closure) ∧
      (∀ h b, (h, b) ∈ closure → ∀ rPath rNar, (rPath, rNar) ∈ b.refs →
        ∃ rb, (rPath.hash, rb) ∈ closure ∧ rb.storePath = rPath ∧ rb.narHash = rNar) := by
  have hLoop := (canonicalizeClosureWithVariants_ok_inv ok).2.2
  have ⟨_, _, hE, _, hQ⟩ := canonicalizeLoop_inv fuel [] (roots.map fun r => (r, none)) closure
    List.nodup_nil (fun _ _ h => by cases h) (fun _ _ h => by cases h) (fun _ _ h => by cases h) hLoop
  constructor
  · intro r hr
    obtain ⟨b, hb, _⟩ := hQ (r, none) (List.mem_map.mpr ⟨r, hr, rfl⟩)
    exact ⟨b, hb⟩
  · intro h b hb rPath rNar hRef
    rcases hE h b hb rPath rNar hRef with hIn | hEmpty
    · exact hIn
    · cases hEmpty

/-- **Content-Pinned Transitive Closure (Full `StorePath` + `narHash`):**
Every root AND every content-pinned transitive reference `(rPath, rNar)` of
every binding in a canonicalized closure is present in the closure with exact
`storePath = rPath` AND `narHash = rNar`. -/
theorem canonicalize_content_pinned {cfg : Config} {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {bindings : List NixBinding} {sel : Selector}
    {fuel : Nat} {roots : List Bytes} {closure : CanonicalClosure}
    (ok : canonicalizeClosure cfg env snap ts bindings sel fuel roots = .ok closure) :
    (∀ r ∈ roots, ∃ b, (r, b) ∈ closure) ∧
      (∀ h b, (h, b) ∈ closure → ∀ rPath rNar, (rPath, rNar) ∈ b.refs →
        ∃ rb, (rPath.hash, rb) ∈ closure ∧ rb.storePath = rPath ∧ rb.narHash = rNar) :=
  canonicalizeWithVariants_content_pinned ok

/-- **Multi-Hop Diamond Conflict Rejection (Hash-Name OR NAR-Hash Conflict):**
If two paths inside any candidate closure pin the same store-path hash to
conflicting `StorePath`s OR conflicting `narHash`es, `canonicalizeClosure`
ALWAYS fails closed! -/
theorem canonicalize_rejects_diamond_conflict {cfg : Config} {env : RouterEnv}
    {snap : Snapshot} {ts : Option Timestamp} {bindings : List NixBinding}
    {sel : Selector} {fuel : Nat} {roots : List Bytes}
    {h₁ h₂ : Bytes} {b₁ b₂ : NixBinding} {p₁ p₂ : StorePath} {nar₁ nar₂ : Digest}
    (sameHash : p₁.hash = p₂.hash)
    (diff : p₁ ≠ p₂ ∨ nar₁ ≠ nar₂)
    (edge₁ : (p₁, nar₁) ∈ b₁.refs) (edge₂ : (p₂, nar₂) ∈ b₂.refs)
    (closure : CanonicalClosure)
    (ok : canonicalizeClosure cfg env snap ts bindings sel fuel roots = .ok closure)
    (in₁ : (h₁, b₁) ∈ closure) (in₂ : (h₂, b₂) ∈ closure) : False := by
  have hPin := (canonicalize_content_pinned ok).2
  obtain ⟨rc₁, hrc₁, hP₁, hNar₁⟩ := hPin h₁ b₁ in₁ p₁ nar₁ edge₁
  obtain ⟨rc₂, hrc₂, hP₂, hNar₂⟩ := hPin h₂ b₂ in₂ p₂ nar₂ edge₂
  rw [← sameHash] at hrc₂
  have hSame := (canonicalize_unique_narHash ok hrc₁ hrc₂).1
  subst hSame
  rcases diff with hDiffP | hDiffN
  · exact hDiffP (hP₁.symm.trans hP₂)
  · exact hDiffN (hNar₁.symm.trans hNar₂)

/-- **Multi-Hop Unadmitted-Pin Rejection:** If any binding in a canonicalized
closure pins `(rPath, rNar)` for which NO admitted valid binding with
`storePath = rPath ∧ narHash = rNar` exists under `sel`, `canonicalizeClosure`
ALWAYS fails closed. -/
theorem canonicalize_rejects_unadmitted_pin {cfg : Config} {env : RouterEnv}
    {snap : Snapshot} {ts : Option Timestamp} {bindings : List NixBinding}
    {sel : Selector} {fuel : Nat} {roots : List Bytes}
    {h : Bytes} {b : NixBinding} {rPath : StorePath} {rNar : Digest}
    (edge : (rPath, rNar) ∈ b.refs)
    (noAdmitted : ∀ rb ∈ bindings, BindingValid cfg rb = true → rb.storePath = rPath →
      rb.narHash = rNar → isRecalled snap.recalls rb.variant = false →
      ∀ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier rb.variant = false)
    (closure : CanonicalClosure)
    (ok : canonicalizeClosure cfg env snap ts bindings sel fuel roots = .ok closure)
    (inClosure : (h, b) ∈ closure) : False := by
  have hLoop := (canonicalizeClosureWithVariants_ok_inv ok).2.2
  have ⟨_, hR, _, _, _⟩ := canonicalizeLoop_inv fuel [] (roots.map fun r => (r, none)) closure
    List.nodup_nil (fun _ _ h => by cases h) (fun _ _ h => by cases h) (fun _ _ h => by cases h) hLoop
  obtain ⟨rb, hrb, hP, hNar⟩ := (canonicalize_content_pinned ok).2 h b inClosure rPath rNar edge
  obtain ⟨pinned?, hSel⟩ := hR rPath.hash rb hrb
  obtain ⟨hMem, hVal, _, _, hNotRec, tier, hTier, hMatch⟩ := selectBindingWithVariants_spec hSel
  rw [effectiveRecalls_empty] at hNotRec
  have hFalse := noAdmitted rb hMem hVal hP hNar hNotRec tier hTier
  rw [hFalse] at hMatch; cases hMatch

/-- **No `roots = []` Freshness Bypass in `canonicalizeClosure`:** Even when
`roots = []`, an invalid or stale snapshot/timestamp or disallowed freshness
policy ALWAYS fails closed with `.error .unauthorized`! -/
theorem canonicalize_checks_freshness_empty_roots {cfg : Config} {env : RouterEnv}
    {snap : Snapshot} {ts : Option Timestamp} {bindings : List NixBinding}
    {sel : Selector} {fuel : Nat}
    (stale : freshnessPolicyAllowed env.minFreshness sel.freshness = false ∨
      checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = false) :
    canonicalizeClosure cfg env snap ts bindings sel fuel [] = .error .unauthorized := by
  unfold canonicalizeClosure canonicalizeClosureWithVariants
  rcases stale with hPol | hFresh
  · simp [hPol]
  · split; · rfl
    simp [hFresh]

/-- **No `roots = []` Freshness Bypass:** Even when `roots = []`, an invalid or
stale snapshot/timestamp (`checkFreshness = false`) ALWAYS fails closed with
`.error .unauthorized`! -/
theorem authorizedCanonicalizeClosure_checks_freshness {hash : Hash} {cfg : Config}
    {env : RouterEnv} {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {l1 : Multimap.Multimap} {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement}
    {closureOf : Multimap.Record → Option Digest}
    {decodeNix : Multimap.Record → Variant → Option NixBinding}
    {sel : Selector} {fuel : Nat} {roots : List Bytes} {reloadedAfterGap : Bool}
    (stale : checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
      sel.freshness sel.localFloorSeq env.now snap ts = false) :
    authorizedCanonicalizeClosure hash cfg env token possession manifest l1 budget
      pulledByWriter snap ts policies localLabels endorsements closureOf decodeNix sel fuel roots
      reloadedAfterGap = .error .unauthorized := by
  unfold authorizedCanonicalizeClosure
  split; · rfl
  split; · rfl
  split; · rfl
  split; · rfl
  simp [stale]

/-- **End-to-End Authorized Nix Closure Soundness:**
Any closure returned by `authorizedCanonicalizeClosure` satisfies full token
wire well-formedness, `some ["catalog", "nix"]` authorization,
`Caveat.provenance` admission, freshness policy AND direct store-bound
`checkFreshness` (even for `roots = []`), canonical `Manifest` ↔ `Snapshot` ↔
`Multimap.multimapRoot l1` binding (including `catalogId`), unique realizations,
full `StorePath` + `narHash` content pinning, and non-recalled admission for
every entry! -/
theorem authorizedCanonicalizeClosure_sound {hash : Hash} {cfg : Config} {env : RouterEnv}
    {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest}
    {l1 : Multimap.Multimap}
    {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement}
    {closureOf : Multimap.Record → Option Digest}
    {decodeNix : Multimap.Record → Variant → Option NixBinding}
    {sel : Selector} {fuel : Nat} {roots : List Bytes} {closure : CanonicalClosure}
    {reloadedAfterGap : Bool} {extraRecalls : RecallSet}
    (ok : authorizedCanonicalizeClosure hash cfg env token possession manifest l1 budget
      pulledByWriter snap ts policies localLabels endorsements closureOf decodeNix sel fuel roots
      reloadedAfterGap extraRecalls = .ok closure) :
    Format.Token.wellFormed token = true ∧
      Format.Token.withinLimits token (Format.Token.encode token).length = true ∧
      Authz.authorize env.authScheme env.issuers env.now token
        ⟨env.domain, some (catalogRefPath nixNamespace), .read⟩ possession = true ∧
      selectorAdmittedByToken token sel = true ∧
      freshnessPolicyAllowed env.minFreshness sel.freshness = true ∧
      checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts = true ∧
      manifest.wellFormed = true ∧
      manifest.catalogId = env.catalogId ∧
      snap.catalogId = env.catalogId ∧
      snap.manifestHash = Multimap.manifestHash manifest ∧
      Multimap.multimapRoot l1 = manifest.treeRoot ∧
      Multimap.isCanonical l1 = true ∧
      Multimap.isValid l1 = true ∧
      (∀ h b, (h, b) ∈ closure →
        BindingValid cfg b = true ∧
          isRecalled (effectiveRecalls snap extraRecalls) b.variant = false ∧
          ∃ tier ∈ sel.tiers, Variant.satisfiesTier sel.requiredLocal tier b.variant = true) ∧
      (∀ h b, (h, b) ∈ closure → ∀ rPath rNar, (rPath, rNar) ∈ b.refs →
        ∃ rb, (rPath.hash, rb) ∈ closure ∧ rb.storePath = rPath ∧ rb.narHash = rNar) := by
  unfold authorizedCanonicalizeClosure at ok
  split at ok; · cases ok
  rename_i hTokWf
  split at ok; · cases ok
  rename_i hAuth
  split at ok; · cases ok
  rename_i hAdm
  split at ok; · cases ok
  rename_i hPol
  split at ok; · cases ok
  rename_i hFresh
  split at ok; · cases ok
  rename_i hBind
  cases hWal : collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
      budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
  | none => rw [hWal] at ok; cases ok
  | some l0Entries =>
    rw [hWal] at ok
    dsimp only at ok
    simp only [Bool.not_eq_true', Bool.or_eq_true, bne_iff_ne, not_or,
      Bool.not_eq_false, Decidable.not_not] at hTokWf hAuth hAdm hPol hFresh hBind
    refine ⟨hTokWf.1, hTokWf.2, hAuth, hAdm, hPol, hFresh,
      hBind.1.1.1.1.1.1.1.1.1.1.1, hBind.1.1.1.1.1.1.1.1.1.1.2,
      hBind.1.1.1.1.1.1.1.1.2, hBind.1.1.1.2, hBind.1.1.2,
      hBind.1.2, hBind.2, ?_, ?_⟩
    · intro h b hb
      have hA := canonicalizeWithVariants_all_admitted ok hb
      exact ⟨hA.1, hA.2.2.1, hA.2.2.2⟩
    · exact (canonicalizeWithVariants_content_pinned ok).2

/-- **Immediate Uncompacted Recall Enforcement (Authorized Nix Closure):**
No binding whose variant is recalled in `extraRecalls` can appear in any closure
returned by `authorizedCanonicalizeClosure` — even before compaction folds
`extraRecalls` into `snap.recalls`. -/
theorem authorizedCanonicalizeClosure_hides_extraRecalls {hash : Hash} {cfg : Config}
    {env : RouterEnv} {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {l1 : Multimap.Multimap} {budget : Wal.Budget}
    {pulledByWriter : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement} {closureOf : Multimap.Record → Option Digest}
    {decodeNix : Multimap.Record → Variant → Option NixBinding}
    {sel : Selector} {fuel : Nat} {roots : List Bytes} {closure : CanonicalClosure}
    {reloadedAfterGap : Bool} {extraRecalls : RecallSet}
    (ok : authorizedCanonicalizeClosure hash cfg env token possession manifest l1 budget
      pulledByWriter snap ts policies localLabels endorsements closureOf decodeNix sel fuel roots
      reloadedAfterGap extraRecalls = .ok closure)
    {h : Bytes} {b : NixBinding} (mem : (h, b) ∈ closure) :
    isRecalled extraRecalls b.variant = false := by
  have hNotRec := ((authorizedCanonicalizeClosure_sound ok).2.2.2.2.2.2.2.2.2.2.2.2.2.1 h b mem).2.1
  exact (isRecalled_effectiveRecalls_false hNotRec).2

/-! ## Explicit Termination / Fuel Bound (Even Under Reference Cycles) -/

/-- Sum of `b.refs.length` over bindings whose `storePath.hash` has not yet been
added to `closure`. -/
def remainingEdgeBudget (bindings : List NixBinding) (closure : CanonicalClosure) : Nat :=
  (bindings.filter fun b => !(closure.map Prod.fst).contains b.storePath.hash).foldl
    (fun acc b => acc + b.refs.length) 0

private theorem foldl_add_shift (xs : List NixBinding) (init : Nat) :
    xs.foldl (fun acc b => acc + b.refs.length) init =
      init + xs.foldl (fun acc b => acc + b.refs.length) 0 := by
  induction xs generalizing init with
  | nil => simp
  | cons x rest ih =>
    simp only [List.foldl_cons]
    rw [ih (init + x.refs.length), ih (0 + x.refs.length)]
    omega

private theorem remainingEdgeBudget_mono (xs : List NixBinding) (h : Bytes) (seen : List Bytes) :
    (xs.filter fun y => !(h :: seen).contains y.storePath.hash).foldl
        (fun acc y => acc + y.refs.length) 0 ≤
      (xs.filter fun y => !seen.contains y.storePath.hash).foldl
        (fun acc y => acc + y.refs.length) 0 := by
  induction xs with
  | nil => simp
  | cons z zs ih =>
    rw [List.filter_cons, List.filter_cons]
    have hHead : (h :: seen).contains z.storePath.hash =
        ((z.storePath.hash == h) || seen.contains z.storePath.hash) := by
      cases hEq : (z.storePath.hash == h) <;> simp_all
    rw [hHead]
    cases hz1 : seen.contains z.storePath.hash <;>
      cases hz2 : (z.storePath.hash == h) <;>
      simp only [Bool.or_true, Bool.or_false,
        Bool.not_true, Bool.not_false, Bool.false_eq_true, ite_true, ite_false,
        List.foldl_cons, Nat.zero_add]
    · rw [foldl_add_shift _ z.refs.length, foldl_add_shift _ z.refs.length]; omega
    · rw [foldl_add_shift _ z.refs.length]; omega
    · exact ih
    · exact ih

private theorem remainingEdgeBudget_add_le {bindings : List NixBinding}
    {closure : CanonicalClosure} {h : Bytes} {b : NixBinding}
    (hbMem : b ∈ bindings) (hbHash : b.storePath.hash = h)
    (hNotIn : h ∉ closure.map Prod.fst) :
    remainingEdgeBudget bindings ((h, b) :: closure) + b.refs.length ≤
      remainingEdgeBudget bindings closure := by
  unfold remainingEdgeBudget
  have hNotC : (closure.map Prod.fst).contains h = false := by
    cases hc : (closure.map Prod.fst).contains h with
    | false => rfl
    | true => exact absurd (List.contains_iff_mem.mp hc) hNotIn
  have hStep : ∀ (xs : List NixBinding), b ∈ xs →
      (xs.filter fun y => !(h :: closure.map Prod.fst).contains y.storePath.hash).foldl
          (fun acc y => acc + y.refs.length) 0 + b.refs.length ≤
        (xs.filter fun y => !(closure.map Prod.fst).contains y.storePath.hash).foldl
          (fun acc y => acc + y.refs.length) 0 := by
    intro xs
    induction xs with
    | nil => intro hm; cases hm
    | cons x rest ih =>
      intro hm
      rw [List.filter_cons, List.filter_cons]
      have hHead : (h :: closure.map Prod.fst).contains x.storePath.hash =
          ((x.storePath.hash == h) || (closure.map Prod.fst).contains x.storePath.hash) := by
        cases hEq : (x.storePath.hash == h) <;> simp_all
      rw [hHead]
      rcases List.mem_cons.mp hm with rfl | hbRest
      · simp only [hbHash, beq_self_eq_true, Bool.true_or, Bool.not_true,
          hNotC, Bool.not_false, Bool.false_eq_true, ite_true, ite_false,
          List.foldl_cons, Nat.zero_add]
        rw [foldl_add_shift _ b.refs.length]
        have hM := remainingEdgeBudget_mono rest h (closure.map Prod.fst)
        omega
      · have ih' := ih hbRest
        cases hx1 : (closure.map Prod.fst).contains x.storePath.hash <;>
          cases hx2 : (x.storePath.hash == h) <;>
          simp only [Bool.or_true, Bool.or_false,
            Bool.not_true, Bool.not_false, Bool.false_eq_true, ite_true, ite_false,
            List.foldl_cons, Nat.zero_add]
        · rw [foldl_add_shift _ x.refs.length, foldl_add_shift _ x.refs.length]; omega
        · rw [foldl_add_shift _ x.refs.length]; omega
        · exact ih'
        · exact ih'
  simpa only [List.map_cons] using hStep bindings hbMem

/-- **Explicit Termination & Fuel Bound:** For any finite candidate set `bindings`,
whenever `fuel ≥ roots.length + totalEdges(bindings)`, `canonicalizeClosure`
NEVER returns `.error .fuelExhausted` (even in the presence of reference cycles!). -/
theorem canonicalizeLoop_terminates {bindings : List NixBinding}
    {resolve : Bytes → Option (StorePath × Digest) → Option NixBinding}
    (hResolveIn : ∀ h p b, resolve h p = some b → b ∈ bindings ∧ b.storePath.hash = h) :
    ∀ (fuel : Nat) (closure : CanonicalClosure) (queue : List WorkItem),
      queue.length + remainingEdgeBudget bindings closure ≤ fuel →
      canonicalizeLoop resolve fuel closure queue ≠ .error .fuelExhausted
  | _, _, [], _ => by simp [canonicalizeLoop]
  | 0, _, _ :: _, hFuel => by simp at hFuel
  | fuel + 1, closure, (h, pinned?) :: queue, hFuel => by
    unfold canonicalizeLoop
    cases hLook : closureLookup closure h with
    | some existing =>
      cases pinned? with
      | none =>
        exact canonicalizeLoop_terminates hResolveIn fuel closure queue (by simp at hFuel; omega)
      | some exp =>
        dsimp only
        split
        · exact canonicalizeLoop_terminates hResolveIn fuel closure queue (by simp at hFuel; omega)
        · simp
    | none =>
      have hNotIn : h ∉ closure.map Prod.fst := closureLookup_none_iff.mp hLook
      cases hRes : resolve h pinned? with
      | none =>
        cases pinned? with
        | none => simp
        | some _ => dsimp only; cases resolve h none <;> simp
      | some b =>
        obtain ⟨hbMem, hbHash⟩ := hResolveIn h pinned? b hRes
        have hDrop := remainingEdgeBudget_add_le hbMem hbHash hNotIn
        have hNextFuel : (queue ++ b.refs.map fun r => (r.1.hash, some (r.1, r.2))).length +
            remainingEdgeBudget bindings ((h, b) :: closure) ≤ fuel := by
          simp only [List.length_append, List.length_map]
          simp only [List.length_cons] at hFuel
          omega
        cases pinned? with
        | none =>
          exact canonicalizeLoop_terminates hResolveIn fuel ((h, b) :: closure)
            (queue ++ b.refs.map fun r => (r.1.hash, some (r.1, r.2))) hNextFuel
        | some exp =>
          dsimp only
          split
          · exact canonicalizeLoop_terminates hResolveIn fuel ((h, b) :: closure)
              (queue ++ b.refs.map fun r => (r.1.hash, some (r.1, r.2))) hNextFuel
          · simp

/-- Total edge count across all bindings in `bindings`. -/
def totalEdges (bindings : List NixBinding) : Nat :=
  bindings.foldl (fun acc b => acc + b.refs.length) 0

/-- **Closure Canonicalization Terminates Within Explicit Fuel Bound:**
`fuel ≥ roots.length + totalEdges bindings` guarantees `canonicalizeClosure`
never exhausts fuel (even on arbitrary reference graphs with cycles). -/
theorem canonicalize_terminates {cfg : Config} {env : RouterEnv} {snap : Snapshot}
    {ts : Option Timestamp} {bindings : List NixBinding} {sel : Selector}
    {roots : List Bytes} {fuel : Nat}
    (enough : roots.length + totalEdges bindings ≤ fuel) :
    canonicalizeClosure cfg env snap ts bindings sel fuel roots ≠ .error .fuelExhausted := by
  unfold canonicalizeClosure canonicalizeClosureWithVariants
  split; · simp
  split; · simp
  apply canonicalizeLoop_terminates (bindings := bindings)
  · intro h p b hSel
    obtain ⟨hm, _, hh, _⟩ := selectBindingWithVariants_spec hSel
    exact ⟨hm, hh⟩
  · have hRem : remainingEdgeBudget bindings [] = totalEdges bindings := by
      unfold remainingEdgeBudget totalEdges
      congr 1
      clear enough
      induction bindings with
      | nil => rfl
      | cons _ _ ih => rw [List.filter_cons]; exact congrArg (List.cons _) ih
    rw [List.length_map, hRem]
    exact enough

/-! ## Real `Terrane.Nix.Catalog` Projection & Non-Vacuous Virtual `/nix/store` Equivalence -/

/-- Projects a canonicalized closure into a genuine `Terrane.Nix.Catalog` `Node`
tree (`narinfo/<hash>` + `store/<base>`) by folding `written` over the
closure. Verifies BOTH domain-separated `narContentId nar == b.narHash`
(closing cross-object BLAKE3 collision and BLAKE3 vs SHA-256 mismatch between
`b.narHash` and `b.narinfo`) AND `admit`!
Returns `none` if any NAR payload is missing, mismatches `b.narHash`, or fails
`admit`. -/
def buildCacheTree (cfg : Config) (c : Content)
    (narPayload : Digest → Option Bytes) : CanonicalClosure → Option Node
  | [] => some (.dir [])
  | (h, b) :: rest =>
    match buildCacheTree cfg c narPayload rest with
    | none => none
    | some tree =>
      match narPayload b.narHash with
      | none => none
      | some nar =>
        if narContentId nar == b.narHash then
          match admit cfg b.narinfo nar with
          | .error _ => none
          | .ok (_, facts, lit) =>
            if facts.path.hash == h then
              some (written c tree facts b.narinfo lit)
            else none
        else none

private def looseConfig (cfg : Config) : Config :=
  { cfg with allowDangling := true }

private theorem admit_loose (cfg : Config) (text nar : Bytes) :
    admit (looseConfig cfg) text nar = admit cfg text nar := rfl

private theorem record_loose (cfg : Config) (c : Content) (tree : Node) (hash : Bytes) :
    record (looseConfig cfg) c tree hash = record cfg c tree hash := rfl

private theorem lookup_append (tree : Node) (p₁ p₂ : Path) :
    Tree.lookup tree (p₁ ++ p₂) = (Tree.lookup tree p₁).bind fun n => Tree.lookup n p₂ := by
  induction p₁ generalizing tree with
  | nil => simp [Tree.lookup]
  | cons name rest ih =>
    simp only [List.cons_append, Tree.lookup]
    cases Tree.child tree name with
    | none => rfl
    | some next => exact ih next

private theorem written_store_node {cfg : Config} {c : Content} {tree : Node}
    (wf : WellFormed cfg c tree) (facts : Narinfo.Facts) (text : Bytes) (lit : Nar.Lit)
    (base : Bytes) :
    Tree.lookup (written c tree facts text lit) [storeName, base] =
      if base = facts.path.base then some (Nar.store c.write lit)
      else Tree.lookup tree [storeName, base] := by
  obtain ⟨root, rfl⟩ := wf.root
  simp only [lookup_dirAt]
  change Tree.find base (storeEntries (written c (.dir root) facts text lit)) =
    if base = facts.path.base then some (Nar.store c.write lit)
    else Tree.find base (storeEntries (.dir root))
  by_cases hEq : base = facts.path.base <;>
    simp [written, storeEntries_rebuild, Tree.find_insert, hEq]

private theorem buildCacheTree_loose_wf {cfg : Config} {c : Content}
    {narPayload : Digest → Option Bytes} :
    ∀ (closure : CanonicalClosure) (tree : Node),
      UniquePaths closure →
      buildCacheTree cfg c narPayload closure = some tree →
      WellFormed (looseConfig cfg) c tree ∧
        (∀ h, holds tree h = true ↔ ∃ b, (h, b) ∈ closure) ∧
        (∀ h b, (h, b) ∈ closure →
          ∃ info facts lit nar,
            narPayload b.narHash = some nar ∧
            narContentId nar = b.narHash ∧
            Narinfo.read cfg.storeDir b.narinfo = .ok (info, facts) ∧
            Nar.parse nar = some lit ∧
            Nar.serialize c.read (Nar.store c.write lit) = some nar ∧
            Tree.lookup tree [storeName, facts.path.base] = some (Nar.store c.write lit) ∧
            record cfg c tree h = some (info, facts) ∧
            entry cfg c tree h = some ⟨Narinfo.serve info, nar⟩ ∧
            archive c tree facts.path.base = some nar ∧
            Base32.encode (Sha256.hash nar) = facts.narHash ∧
            nar.length = facts.narSize)
  | [], tree, _, hBuild => by
    simp only [buildCacheTree, Option.some.injEq] at hBuild
    subst hBuild
    refine ⟨empty_wellFormed (looseConfig cfg) c, ?_, fun _ _ h => by cases h⟩
    intro h
    simp [holds, infoEntries, dirAt, Tree.child, Tree.find]
  | (h, b) :: rest, tree, hU, hBuild => by
    simp only [UniquePaths, List.map_cons, List.nodup_cons] at hU
    unfold buildCacheTree at hBuild
    cases hPrev : buildCacheTree cfg c narPayload rest with
    | none => simp [hPrev] at hBuild
    | some prev =>
      simp only [hPrev] at hBuild
      cases hNar : narPayload b.narHash with
      | none => simp [hNar] at hBuild
      | some nar =>
        simp only [hNar] at hBuild
        split at hBuild
        · rename_i hB3
          simp only [beq_iff_eq] at hB3
          cases hAdm : admit cfg b.narinfo nar with
          | error _ => simp [hAdm] at hBuild
          | ok triple =>
            obtain ⟨info, facts, lit⟩ := triple
            simp only [hAdm] at hBuild
            split at hBuild
            · rename_i hHashEq
              simp only [beq_iff_eq] at hHashEq
              simp only [Option.some.injEq] at hBuild
              subst hBuild
              have ⟨wfPrev, hHoldsPrev, hEntriesPrev⟩ :=
                buildCacheTree_loose_wf rest prev hU.2 hPrev
              have hAdmLoose : admit (looseConfig cfg) b.narinfo nar = .ok (info, facts, lit) := by
                simpa [admit_loose] using hAdm
              have hFresh : holds prev facts.path.hash = false := by
                cases hH : holds prev facts.path.hash with
                | false => rfl
                | true =>
                  obtain ⟨b', hb'⟩ := (hHoldsPrev facts.path.hash).mp hH
                  rw [hHashEq] at hb'
                  exact absurd (List.mem_map.mpr ⟨(h, b'), hb', rfl⟩) hU.1
              have hMissingNone : missing (looseConfig cfg) (holds prev) facts = none := by
                simp [missing, looseConfig]
              have wfNow : WellFormed (looseConfig cfg) c (written c prev facts b.narinfo lit) :=
                written_wellFormed wfPrev hAdmLoose hFresh hMissingNone
              have hAdmParts := admit_ok hAdmLoose
              refine ⟨wfNow, ?_, ?_⟩
              · intro x
                rw [written_holds wfPrev, Bool.or_eq_true, decide_eq_true_eq, hHoldsPrev x, hHashEq]
                constructor
                · rintro (rfl | ⟨bx, hbx⟩)
                  · exact ⟨b, List.mem_cons_self⟩
                  · exact ⟨bx, List.mem_cons_of_mem _ hbx⟩
                · rintro ⟨bx, hbx⟩
                  rcases List.mem_cons.mp hbx with hEq | hOld
                  · cases hEq; exact .inl rfl
                  · exact .inr ⟨bx, hOld⟩
              · intro x bx hxb
                rcases List.mem_cons.mp hxb with hEq | hOld
                · cases hEq
                  have hRec := written_record (lit := lit) wfPrev hAdmParts.1 h
                  have hEnt := written_entry wfPrev hAdmLoose h
                  have hArc := written_archive (facts := facts) (text := b.narinfo) wfPrev hAdmParts.2.1 facts.path.base
                  have hNode := written_store_node wfPrev facts b.narinfo lit facts.path.base
                  simp only [hHashEq, ↓reduceIte] at hRec hEnt
                  simp only [↓reduceIte] at hArc hNode
                  refine ⟨info, facts, lit, nar, hNar, hB3, hAdmParts.1, hAdmParts.2.1,
                    Nar.serialize_store c.round hAdmParts.2.1, hNode, ?_, ?_, hArc,
                    hAdmParts.2.2.1, hAdmParts.2.2.2⟩
                  · simpa [record_loose] using hRec
                  · simpa [entry, record_loose] using hEnt
                · have hNe : x ≠ h := fun hSame =>
                    hU.1 (hSame ▸ List.mem_map.mpr ⟨(x, bx), hOld, rfl⟩)
                  obtain ⟨info', facts', lit', nar', hNar', hB3', hRead', hParse', hSer', hNode',
                    hRec', hEnt', hArc', hSha', hLen'⟩ := hEntriesPrev x bx hOld
                  have hRecNew := written_record (lit := lit) wfPrev hAdmParts.1 x
                  have hEntNew := written_entry wfPrev hAdmLoose x
                  have hBaseNe : facts'.path.base ≠ facts.path.base := by
                    exact base_differs wfPrev (by simpa [record_loose] using hRec')
                      (Narinfo.read_valid hAdmParts.1).2 rfl (by rw [hHashEq]; exact hNe)
                  have hArcNew := written_archive (facts := facts) (text := b.narinfo) wfPrev hAdmParts.2.1 facts'.path.base
                  have hNodeNew := written_store_node wfPrev facts b.narinfo lit facts'.path.base
                  simp only [hHashEq, hNe, ↓reduceIte] at hRecNew hEntNew
                  simp only [hBaseNe, ↓reduceIte] at hArcNew hNodeNew
                  refine ⟨info', facts', lit', nar', hNar', hB3', hRead', hParse', hSer',
                    by rw [hNodeNew]; exact hNode', ?_, ?_,
                    by rw [hArcNew]; exact hArc', hSha', hLen'⟩
                  · simpa [record_loose, hRec'] using hRecNew
                  · rw [← hEnt']; simpa [entry, record_loose] using hEntNew
            · cases hBuild
        · cases hBuild

/-- **Genuine `Terrane.Nix.Catalog.WellFormed` Projection (Including Strict Closed
Reference Checking `cfg.allowDangling = false`!):**
Projecting a canonicalized closure via `buildCacheTree` yields a `Node` tree
satisfying `Terrane.Nix.Catalog.WellFormed cfg c tree` — discharging `wf.closed`
directly from `canonicalize_content_pinned` and `BindingValid`! -/
theorem buildCacheTree_wellFormed {cfg : Config} {c : Content}
    {env : RouterEnv} {snap : Snapshot} {ts : Option Timestamp}
    {bindings : List NixBinding} {sel : Selector} {fuel : Nat} {roots : List Bytes}
    {closure : CanonicalClosure} {narPayload : Digest → Option Bytes} {tree : Node}
    (ok : canonicalizeClosure cfg env snap ts bindings sel fuel roots = .ok closure)
    (built : buildCacheTree cfg c narPayload closure = some tree) :
    WellFormed cfg c tree ∧
      (∀ h, holds tree h = true ↔ ∃ b, (h, b) ∈ closure) := by
  have okLoop : canonicalizeLoop
      (selectBindingWithVariants cfg env snap ts (bindings.map NixBinding.variant) bindings sel)
      fuel [] (roots.map fun r => (r, none)) = .ok closure := by
    unfold canonicalizeClosure canonicalizeClosureWithVariants at ok
    split at ok; · cases ok
    split at ok; · cases ok
    exact ok
  have ⟨hU, _, _, _, _⟩ := canonicalizeLoop_inv fuel [] (roots.map fun r => (r, none)) closure
    List.nodup_nil (fun _ _ h => by cases h) (fun _ _ h => by cases h) (fun _ _ h => by cases h) okLoop
  have ⟨wfLoose, hHolds, hEntries⟩ := buildCacheTree_loose_wf closure tree hU built
  refine ⟨⟨wfLoose.root, wfLoose.canonical, wfLoose.bound, ?_, wfLoose.listed⟩, hHolds⟩
  intro _strict h info facts hRec ref hRefMem
  have hPresent : holds tree h = true := record_holds (cfg := looseConfig cfg) hRec
  obtain ⟨b, hbMem⟩ := (hHolds h).mp hPresent
  have hVal := (canonicalize_all_admitted ok hbMem).1
  obtain ⟨info', facts', _, _, _, _, hReadB, _, _, _, hRec', _⟩ := hEntries h b hbMem
  rw [hRec] at hRec'
  cases hRec'
  unfold BindingValid at hVal
  rw [hReadB] at hVal
  simp only [Bool.and_eq_true, List.all_eq_true, List.any_eq_true, beq_iff_eq] at hVal
  obtain ⟨⟨rPath, rNar⟩, hRefInB, hEqPath⟩ := hVal.2.2 ref hRefMem
  obtain ⟨rb, hrbMem, _, _⟩ := (canonicalize_content_pinned ok).2 h b hbMem rPath rNar hRefInB
  rw [← hEqPath]
  exact (hHolds rPath.hash).mpr ⟨rb, hrbMem⟩

/-- **Non-Vacuous HTTP Binary Cache vs. Virtual `/nix/store` Tree Equivalence:**
Given a canonicalized closure projected via `buildCacheTree` into a well-formed
`Terrane.Nix.Catalog` `tree`, and ANY host `(sealing, store)` faithful to the
content store (`∀ ref, store (sealing ref) = c.read ref`):
1. HTTP `GET <hash>.narinfo` (`getNarinfo`) equals `(entry cfg c tree hash).map (·.narinfo)`.
2. For EVERY `(h, b) ∈ closure`, there exist `(info, facts, lit, nar)` such that:
   * `Narinfo.read cfg.storeDir b.narinfo = .ok (info, facts)` with `facts.path = b.storePath`
     (preserving `Sig:` and `References:` via `Narinfo.serve info`),
   * HTTP `entry` serves `⟨Narinfo.serve info, nar⟩` and `archive` /
     `getNar` serve `nar` (with `Nar.parse nar = some lit` and
     `Nar.serialize c.read (Nar.store c.write lit) = some nar`),
   * `Tree.lookup tree [storeName, b.storePath.base] = some (Nar.store c.write lit)`, AND
   * For **EVERY subpath `sub : Path`**, the virtual `/nix/store` tree view
     `Realize.treeSees sealing store tree ([storeName, b.storePath.base] ++ sub)`
     is **byte-for-byte identical** (attributes, symlink targets, and file bytes)
     to `Realize.treeSees sealing store (Nar.store c.write lit) sub`, reading file
     bytes through the EXACT same `c.read` that `Nar.serialize` uses for HTTP!
3. The mounted `store/` directory contains EXACTLY the store paths in `closure`. -/
theorem http_virtual_store_equiv {cfg : Config} {c : Content}
    {env : RouterEnv} {snap : Snapshot} {ts : Option Timestamp}
    {bindings : List NixBinding} {sel : Selector} {fuel : Nat} {roots : List Bytes}
    {closure : CanonicalClosure} {narPayload : Digest → Option Bytes} {tree : Node}
    (ok : canonicalizeClosure cfg env snap ts bindings sel fuel roots = .ok closure)
    (built : buildCacheTree cfg c narPayload closure = some tree)
    (sealing : ContentRef → Digest) (store : Digest → Option Bytes)
    (hFaithful : ∀ ref, store (sealing ref) = c.read ref) :
    (∀ h, getNarinfo c tree h = (entry cfg c tree h).map (·.narinfo)) ∧
    (∀ h b, (h, b) ∈ closure →
      ∃ (info : Narinfo) (facts : Narinfo.Facts) (lit : Nar.Lit) (nar : Bytes),
        narPayload b.narHash = some nar ∧
        narContentId nar = b.narHash ∧
        Narinfo.read cfg.storeDir b.narinfo = .ok (info, facts) ∧
        facts.path = b.storePath ∧
        Nar.parse nar = some lit ∧
        Nar.serialize c.read (Nar.store c.write lit) = some nar ∧
        entry cfg c tree h = some ⟨Narinfo.serve info, nar⟩ ∧
        archive c tree b.storePath.base = some nar ∧
        (getNar cfg c tree facts.narHash).isSome = true ∧
        Tree.lookup tree [storeName, b.storePath.base] = some (Nar.store c.write lit) ∧
        (∀ sub : Path,
          Realize.treeSees sealing store tree ([storeName, b.storePath.base] ++ sub) =
            Realize.treeSees sealing store (Nar.store c.write lit) sub) ∧
        (∀ sub : Path, ∀ exec sz ref,
          Tree.lookup (Nar.store c.write lit) sub = some (.file exec sz ref) →
          (Realize.treeSees sealing store tree ([storeName, b.storePath.base] ++ sub)).bind
            Realize.Seen.bytes = c.read ref)) ∧
    (∀ base : Bytes,
      (Realize.treeSees sealing store tree [storeName, base]).isSome = true ↔
        ∃ h info facts, record cfg c tree h = some (info, facts) ∧ facts.path.base = base) := by
  have okLoop : canonicalizeLoop
      (selectBindingWithVariants cfg env snap ts (bindings.map NixBinding.variant) bindings sel)
      fuel [] (roots.map fun r => (r, none)) = .ok closure := by
    unfold canonicalizeClosure canonicalizeClosureWithVariants at ok
    split at ok; · cases ok
    split at ok; · cases ok
    exact ok
  have ⟨hU, _, _, _, _⟩ := canonicalizeLoop_inv fuel [] (roots.map fun r => (r, none)) closure
    List.nodup_nil (fun _ _ h => by cases h) (fun _ _ h => by cases h) (fun _ _ h => by cases h) okLoop
  have ⟨wf, _⟩ := buildCacheTree_wellFormed ok built
  have ⟨_, _, hEntries⟩ := buildCacheTree_loose_wf closure tree hU built
  refine ⟨fun h => getNarinfo_entry wf h, ?_, ?_⟩
  · intro h b hb
    have hVal := (canonicalize_all_admitted ok hb).1
    obtain ⟨info, facts, lit, nar, hNar, hB3, hRead, hParse, hSer, hNode, hRec, hEnt, hArc, _, _⟩ :=
      hEntries h b hb
    have hPathEq : facts.path = b.storePath := by
      unfold BindingValid at hVal
      rw [hRead] at hVal
      simp only [Bool.and_eq_true, beq_iff_eq] at hVal
      exact hVal.2.1.1
    have hNodeB : Tree.lookup tree [storeName, b.storePath.base] = some (Nar.store c.write lit) := by
      rw [← hPathEq]; exact hNode
    have hArcB : archive c tree b.storePath.base = some nar := by
      rw [← hPathEq]; exact hArc
    have hSub : ∀ sub : Path,
        Realize.treeSees sealing store tree ([storeName, b.storePath.base] ++ sub) =
          Realize.treeSees sealing store (Nar.store c.write lit) sub := by
      intro sub
      simp only [Realize.treeSees, lookup_append, hNodeB, Option.bind_some]
    refine ⟨info, facts, lit, nar, hNar, hB3, hRead, hPathEq, hParse, hSer, hEnt, hArcB,
      getNar_some wf hRec, hNodeB, hSub, ?_⟩
    intro sub exec sz ref hFile
    rw [hSub sub]
    simp [Realize.treeSees, hFile, Format.Index.referenceOf, hFaithful]
  · intro base
    simp only [Realize.treeSees, Option.isSome_map, lookup_dirAt]
    exact store_lists wf base

/-- **Multi-Realization Pinned Coexistence:** If an older valid binding `bOld`
(with `bOld.storePath` and `bOld.narHash`) is admitted by `sel` and NOT
recalled, then even when a newer rebuild `bNew` (`bNew.narHash ≠ bOld.narHash`)
coexists in `bindings` under the same store-path hash, resolving a pinned edge
`(h, some (bOld.storePath, bOld.narHash))` still succeeds and selects a valid
admitted binding with exact `(bOld.storePath, bOld.narHash)`! -/
theorem canonicalize_pinned_coexistence {cfg : Config} {env : RouterEnv}
    {snap : Snapshot} {ts : Option Timestamp} {bindings : List NixBinding}
    {sel : Selector} {h : Bytes} {bOld : NixBinding}
    (hMem : bOld ∈ bindings)
    (hVal : BindingValid cfg bOld = true)
    (hHash : bOld.storePath.hash = h)
    (hPol : freshnessPolicyAllowed env.minFreshness sel.freshness = true)
    (hFresh : checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
      sel.freshness sel.localFloorSeq env.now snap ts = true)
    (hNotRec : isRecalled snap.recalls bOld.variant = false)
    (tier : Tier) (hTier : tier ∈ sel.tiers)
    (hMatch : Variant.satisfiesTier sel.requiredLocal tier bOld.variant = true)
    (hNoHigherBlocking : ∀ t ∈ sel.tiers, t ≠ tier →
      t.allowFallbackOnMiss = true ∧
      ∀ b ∈ bindings, b.variant.ns = nixNamespace → b.variant.key = h →
        Variant.satisfiesTier sel.requiredLocal t b.variant = false)
    (hNoTombstone : ∀ b ∈ bindings, b.variant.kind = .live) :
    ∃ b, selectBinding cfg env snap ts bindings sel h (some (bOld.storePath, bOld.narHash)) = some b ∧
      b.storePath = bOld.storePath ∧ b.narHash = bOld.narHash := by
  let validAll := bindings.filter fun b =>
    BindingValid cfg b && (b.storePath.hash == h)
  let valid := validAll.filter fun b =>
    (b.storePath == bOld.storePath) && (b.narHash == bOld.narHash)
  let keyVars := (bindings.map NixBinding.variant).filter fun v =>
    v.ns == nixNamespace && v.key == h
  have hNoTombsInKey : ∀ v ∈ keyVars, v.kind = .live := by
    intro v hv
    obtain ⟨hvMap, _⟩ := List.mem_filter.mp hv
    obtain ⟨b, hbMem, rfl⟩ := List.mem_map.mp hvMap
    exact hNoTombstone b hbMem
  have hInValid : bOld ∈ valid := by
    refine List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨hMem, ?_⟩, by simp⟩
    simp [hVal, hHash]
  cases hSel : selectBinding cfg env snap ts bindings sel h (some (bOld.storePath, bOld.narHash)) with
  | some b =>
    have hP := (selectBinding_spec hSel).2.2.2.1 bOld.storePath bOld.narHash rfl
    exact ⟨b, rfl, hP.1, hP.2⟩
  | none =>
    exfalso
    unfold selectBinding selectBindingWithVariants at hSel
    simp only [hPol, hFresh, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hSel
    have hTierTombsEmpty : ∀ t : Tier,
        ((keyVars.filter (Variant.satisfiesTier sel.requiredLocal t)).filter
          fun v => v.kind == .tombstone && !isRecalled snap.recalls v) = [] := by
      intro t
      cases hF : ((keyVars.filter (Variant.satisfiesTier sel.requiredLocal t)).filter
          fun v => v.kind == .tombstone && !isRecalled snap.recalls v) with
      | nil => rfl
      | cons v _ =>
        have hvIn : v ∈ ((keyVars.filter (Variant.satisfiesTier sel.requiredLocal t)).filter
            fun v => v.kind == .tombstone && !isRecalled snap.recalls v) := by
          rw [hF]; exact List.mem_cons_self
        obtain ⟨hvSat, hvCond⟩ := List.mem_filter.mp hvIn
        obtain ⟨hvKey, _⟩ := List.mem_filter.mp hvSat
        have hLive := hNoTombsInKey v hvKey
        simp [hLive] at hvCond
    have hTierPick : pickBestNixBinding
        ((valid.filter fun b => Variant.satisfiesTier sel.requiredLocal tier b.variant).filter
          fun b => !isRecalled snap.recalls b.variant) ≠ none := by
      have hCand : bOld ∈
          (valid.filter fun b => Variant.satisfiesTier sel.requiredLocal tier b.variant).filter
            fun b => !isRecalled snap.recalls b.variant :=
        List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨hInValid, hMatch⟩, by simp [hNotRec]⟩
      cases hF : (valid.filter fun b => Variant.satisfiesTier sel.requiredLocal tier b.variant).filter
          fun b => !isRecalled snap.recalls b.variant with
      | nil => rw [hF] at hCand; cases hCand
      | cons _ _ => simp [pickBestNixBinding]
    have hNotNone : ∀ (ts : List Tier), (∀ t ∈ ts, t ∈ sel.tiers) → tier ∈ ts →
        selectBindingFromTiers sel.requiredLocal snap.recalls keyVars validAll valid ts ≠ none := by
      intro ts
      induction ts with
      | nil => intro _ hIn; cases hIn
      | cons t rest ih =>
        intro hSub hIn
        unfold selectBindingFromTiers
        simp only [Provenance.selectTiered, Provenance.activeTierTombstones,
          Provenance.classifyEmptyTier, hTierTombsEmpty t]
        cases hBest : pickBestNixBinding
            ((valid.filter fun b => Variant.satisfiesTier sel.requiredLocal t b.variant).filter
              fun b => !isRecalled snap.recalls b.variant) with
        | some win => simp
        | none =>
          rcases List.mem_cons.mp hIn with rfl | hInRest
          · exact absurd hBest hTierPick
          · by_cases hEq : t = tier
            · subst hEq; exact absurd hBest hTierPick
            · have ⟨hMiss, hNoMatch⟩ := hNoHigherBlocking t (hSub t List.mem_cons_self) hEq
              have hRawEmpty : keyVars.filter (Variant.satisfiesTier sel.requiredLocal t) = [] := by
                cases hR : keyVars.filter (Variant.satisfiesTier sel.requiredLocal t) with
                | nil => rfl
                | cons v _ =>
                  have hvIn : v ∈ keyVars.filter (Variant.satisfiesTier sel.requiredLocal t) := by
                    rw [hR]; exact List.mem_cons_self
                  obtain ⟨hvKey, hvSat⟩ := List.mem_filter.mp hvIn
                  obtain ⟨hvMap, hvNK⟩ := List.mem_filter.mp hvKey
                  obtain ⟨b, hbMem, rfl⟩ := List.mem_map.mp hvMap
                  simp only [Bool.and_eq_true, beq_iff_eq] at hvNK
                  rw [hNoMatch b hbMem hvNK.1 hvNK.2] at hvSat
                  cases hvSat
              have hNoLive : (validAll.any fun b =>
                  Variant.satisfiesTier sel.requiredLocal t b.variant &&
                    !isRecalled snap.recalls b.variant) = false := by
                apply List.any_eq_false.mpr
                intro b hbInAll
                obtain ⟨hbMem, hbFilt⟩ := List.mem_filter.mp hbInAll
                simp only [BindingValid, Bool.and_eq_true, beq_iff_eq] at hbFilt
                have hNs : b.variant.ns = nixNamespace := hbFilt.1.1.1.1.1.1.1.1.2
                have hKey : b.variant.key = h := hbFilt.1.1.1.1.1.1.2.trans hbFilt.2
                simp [hNoMatch b hbMem hNs hKey]
              simp only [hRawEmpty, List.any_nil, List.isEmpty_nil,
                Bool.not_true, Bool.false_or, Bool.false_eq_true, hNoLive, ↓reduceIte, hMiss]
              exact ih (fun x hx => hSub x (List.mem_cons_of_mem _ hx)) hInRest
    rw [effectiveRecalls_empty] at hSel
    exact hNotNone (sortTiersDesc sel.tiers) (fun t ht => mem_sortTiersDesc.mp ht)
      (mem_sortTiersDesc.mpr hTier) hSel

/-! ## Hotcache-Accelerated Authorized Nix Closure Canonicalization & Equivalence -/

private def decodeNixRecord (env : RouterEnv) (policies : List QuorumPolicy)
    (localLabels : Multimap.Record → List (Bytes × Bytes)) (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest)
    (decodeNix : Multimap.Record → Variant → Option NixBinding)
    (r : Multimap.Record) : Option NixBinding :=
  let v := variantOfRecord env policies localLabels endorsements closureOf r
  match decodeNix r v with
  | some b => if b.variant == v then some b else none
  | none => none

private def canonicalizeLoopFallible
    (resolve : Bytes → Option (StorePath × Digest) → Except ClosureError (Option NixBinding)) :
    Nat → CanonicalClosure → List WorkItem → Except ClosureError CanonicalClosure
  | _, closure, [] => .ok closure
  | 0, _, _ :: _ => .error .fuelExhausted
  | fuel + 1, closure, (h, pinned?) :: queue =>
    match closureLookup closure h with
    | some existing =>
      match pinned? with
      | none => canonicalizeLoopFallible resolve fuel closure queue
      | some (expPath, expNar) =>
        if (existing.storePath == expPath) && (existing.narHash == expNar) then
          canonicalizeLoopFallible resolve fuel closure queue
        else
          .error (.conflict h existing.narHash expNar)
    | none =>
      match resolve h pinned? with
      | .error err => .error err
      | .ok (some b) =>
        match pinned? with
        | some (expPath, expNar) =>
          if (b.storePath == expPath) && (b.narHash == expNar) then
            let nextQueue := queue ++ b.refs.map fun r => (r.1.hash, some (r.1, r.2))
            canonicalizeLoopFallible resolve fuel ((h, b) :: closure) nextQueue
          else
            .error (.pinMismatch h expNar b.narHash)
        | none =>
          let nextQueue := queue ++ b.refs.map fun r => (r.1.hash, some (r.1, r.2))
          canonicalizeLoopFallible resolve fuel ((h, b) :: closure) nextQueue
      | .ok none =>
        match pinned? with
        | none => .error (.missing h)
        | some (_, expNar) =>
          match resolve h none with
          | .error err => .error err
          | .ok (some actual) => .error (.pinMismatch h expNar actual.narHash)
          | .ok none => .error (.missing h)

/-- **Hotcache-Accelerated End-to-End Authorized Nix Closure Canonicalization:**
Verifies token, `Authz.authorize`, `Caveat.provenance`, freshness,
`Manifest` ↔ `Snapshot`, and `hotcacheDigest hc == manifest.hotcacheHash`
(plus `hc.root`, `bloomBits`), then walks the closure lazily using
`Multimap.hotcacheLookup` per `storeHash` overlaid ONLY with matching L0 WAL
entries. Fails closed with `.error .unauthorized` on any forged Hotcache or
missing/tampered shard! -/
def hotcacheAuthorizedCanonicalizeClosure (hash : Hash) (cfg : Config) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest)
    (hc : Multimap.Hotcache)
    (fetchShard : Digest → Option (List Multimap.Record))
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest)
    (decodeNix : Multimap.Record → Variant → Option NixBinding)
    (sel : Selector) (fuel : Nat) (roots : List Bytes)
    (reloadedAfterGap : Bool := false)
    (extraRecalls : RecallSet := ⟨[]⟩) :
    Except ClosureError CanonicalClosure :=
  if !Format.Token.wellFormed token ||
     !Format.Token.withinLimits token (Format.Token.encode token).length then
    .error .unauthorized
  else if !Authz.authorize env.authScheme env.issuers env.now token
        ⟨env.domain, some (catalogRefPath nixNamespace), .read⟩ possession then
    .error .unauthorized
  else if !selectorAdmittedByToken token sel then
    .error .unauthorized
  else if !freshnessPolicyAllowed env.minFreshness sel.freshness then
    .error .unauthorized
  else if !checkFreshness env.sigScheme env.snapshotKeys env.tsKeys env.catalogId env.domain
        sel.freshness sel.localFloorSeq env.now snap ts then
    .error .unauthorized
  else if !manifest.wellFormed ||
          manifest.catalogId != env.catalogId ||
          manifest.domain != env.domain ||
          snap.catalogId != env.catalogId ||
          snap.domain != env.domain ||
          snap.manifestSeq != manifest.seq ||
          snap.catalogRoot != manifest.treeRoot ||
          snap.recallRoot != manifest.recallRoot ||
          snap.manifestHash != Multimap.manifestHash manifest ||
          hc.root != manifest.treeRoot ||
          Multimap.hotcacheDigest hc != manifest.hotcacheHash ||
          !Multimap.hotcacheWellFormed hc ||
          hc.bloomBits == 0 ||
          hc.bloom.length != hc.bloomBits then
    .error .unauthorized
  else
    match collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
        budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
    | none => .error .unauthorized
    | some l0Entries =>
      let resolveLazy (storeHash : Bytes) (pinned? : Option (StorePath × Digest)) :
          Except ClosureError (Option NixBinding) :=
        match Multimap.hotcacheLookup manifest hc fetchShard nixNamespace storeHash with
        | none => .error .unauthorized
        | some l1KeyRecs =>
          let l0KeyRecs := Multimap.normalize
            ((l0Entries.filter fun ae => ae.entry.ns == nixNamespace && ae.entry.key == storeHash).map
              (Multimap.recordOfAttributed hash env.authScheme))
          let keyRecs := Multimap.merge l1KeyRecs l0KeyRecs
          let keyVariants := keyRecs.map
            (variantOfRecord env policies localLabels endorsements closureOf)
          let keyBindings := keyRecs.filterMap
            (decodeNixRecord env policies localLabels endorsements closureOf decodeNix)
          .ok (selectBindingWithVariants cfg env snap ts keyVariants keyBindings sel storeHash
            pinned? extraRecalls)
      canonicalizeLoopFallible resolveLazy fuel [] (roots.map fun r => (r, none))

/-- **Forged Hotcache Fail-Closed (Nix Closure):** If `hotcacheDigest hc ≠
manifest.hotcacheHash`, `hotcacheAuthorizedCanonicalizeClosure` ALWAYS fails
closed with `.error .unauthorized` (even when `roots = []`). -/
theorem hotcacheAuthorizedCanonicalizeClosure_forged_rejected
    (hash : Hash) (cfg : Config) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest) (hc : Multimap.Hotcache)
    (fetchShard : Digest → Option (List Multimap.Record))
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement) (closureOf : Multimap.Record → Option Digest)
    (decodeNix : Multimap.Record → Variant → Option NixBinding)
    (sel : Selector) (fuel : Nat) (roots : List Bytes) (reloadedAfterGap : Bool := false)
    (forged : Multimap.hotcacheDigest hc ≠ manifest.hotcacheHash) :
    hotcacheAuthorizedCanonicalizeClosure hash cfg env token possession manifest hc fetchShard
      budget pulledByWriter snap ts policies localLabels endorsements closureOf decodeNix
      sel fuel roots reloadedAfterGap = .error .unauthorized := by
  have hBne : (Multimap.hotcacheDigest hc != manifest.hotcacheHash) = true := bne_iff_ne.mpr forged
  unfold hotcacheAuthorizedCanonicalizeClosure
  repeat (first | rfl | (split <;> first | rfl | simp [hBne]))

private theorem filter_map_variantOfRecord_nix (env : RouterEnv) (policies : List QuorumPolicy)
    (localLabels : Multimap.Record → List (Bytes × Bytes)) (endorsements : List Endorsement)
    (closureOf : Multimap.Record → Option Digest) (rs : List Multimap.Record) (ns key : Bytes) :
    (rs.map (variantOfRecord env policies localLabels endorsements closureOf)).filter
      (fun v => v.ns == ns && v.key == key) =
      (Multimap.lookup rs ns key).map
        (variantOfRecord env policies localLabels endorsements closureOf) := by
  induction rs with
  | nil => rfl
  | cons r rest ih =>
    unfold Multimap.lookup at ih ⊢
    simp only [List.map_cons, List.filter_cons, variantOfRecord]
    by_cases hMatch : (r.rkey.ns == ns && r.rkey.key == key) = true
    · simp only [hMatch, ite_true, List.map_cons]
      exact congrArg _ ih
    · have hF : (r.rkey.ns == ns && r.rkey.key == key) = false := Bool.eq_false_iff.mpr hMatch
      simp [hF, ih]

private theorem lookup_idempotent_nix (rs : List Multimap.Record) (ns key : Bytes) :
    Multimap.lookup (Multimap.lookup rs ns key) ns key = Multimap.lookup rs ns key := by
  induction rs with
  | nil => rfl
  | cons r rest ih =>
    unfold Multimap.lookup at ih ⊢
    simp only [List.filter_cons]
    by_cases hMatch : (r.rkey.ns == ns && r.rkey.key == key) = true
    · simp only [hMatch, ite_true, List.filter_cons]
      exact congrArg _ ih
    · have hF : (r.rkey.ns == ns && r.rkey.key == key) = false := Bool.eq_false_iff.mpr hMatch
      simp [hF, ih]

private theorem filter_filterMap_lookup {α : Type} (rs : List Multimap.Record)
    (ns key : Bytes) (f : Multimap.Record → Option α) (pred : α → Bool)
    (hBound : ∀ r a, f r = some a → pred a = true → r.rkey.ns = ns ∧ r.rkey.key = key) :
    (rs.filterMap f).filter pred = ((Multimap.lookup rs ns key).filterMap f).filter pred := by
  induction rs with
  | nil => rfl
  | cons r rest ih =>
    unfold Multimap.lookup at ih ⊢
    simp only [List.filterMap_cons, List.filter_cons]
    cases hf : f r with
    | none =>
      by_cases hm : (r.rkey.ns == ns && r.rkey.key == key) = true
      · simp [hm, hf, ih]
      · have hF : (r.rkey.ns == ns && r.rkey.key == key) = false := Bool.eq_false_iff.mpr hm
        simp [hF, ih]
    | some a =>
      cases hp : pred a with
      | true =>
        have ⟨hNs, hKey⟩ := hBound r a hf hp
        simp [hNs, hKey, hf, hp, ih]
      | false =>
        by_cases hm : (r.rkey.ns == ns && r.rkey.key == key) = true
        · simp [hm, hf, hp, ih]
        · have hF : (r.rkey.ns == ns && r.rkey.key == key) = false := Bool.eq_false_iff.mpr hm
          simp [hF, hp, ih]

private theorem canonicalizeLoopFallible_eq_of_ok
    {resolveF : Bytes → Option (StorePath × Digest) → Except ClosureError (Option NixBinding)}
    {resolve : Bytes → Option (StorePath × Digest) → Option NixBinding}
    (hAgree : ∀ h p, resolveF h p = .ok (resolve h p)) :
    ∀ (fuel : Nat) (closure : CanonicalClosure) (queue : List WorkItem),
      canonicalizeLoopFallible resolveF fuel closure queue =
        canonicalizeLoop resolve fuel closure queue
  | fuel, _, [] => by cases fuel <;> rfl
  | 0, _, _ :: _ => rfl
  | fuel + 1, closure, (h, pinned?) :: queue => by
    unfold canonicalizeLoopFallible canonicalizeLoop
    cases closureLookup closure h with
    | some existing =>
      cases pinned? with
      | none => exact canonicalizeLoopFallible_eq_of_ok hAgree fuel closure queue
      | some exp =>
        dsimp only
        split
        · exact canonicalizeLoopFallible_eq_of_ok hAgree fuel closure queue
        · rfl
    | none =>
      rw [hAgree h pinned?]
      cases resolve h pinned? with
      | some b =>
        cases pinned? with
        | some exp =>
          dsimp only
          split
          · exact canonicalizeLoopFallible_eq_of_ok hAgree fuel ((h, b) :: closure) _
          · rfl
        | none => exact canonicalizeLoopFallible_eq_of_ok hAgree fuel ((h, b) :: closure) _
      | none =>
        cases pinned? with
        | none => rfl
        | some exp =>
          dsimp only
          rw [hAgree h none]
          cases resolve h none <;> rfl

/-- **End-to-End Hotcache Fast-Path Observational Equivalence (Nix Closure):**
Whenever `(hc, externalShards) = buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize`,
`manifest.treeRoot = multimapRoot l1`, `hotcacheLayout.Valid hc`,
`manifest.hotcacheHash = hotcacheDigest hc`, `isCanonical l1`, `isValid l1`,
`0 < bloomBits`, and `fetchShard` faithfully serves `externalShards`,
`hotcacheAuthorizedCanonicalizeClosure` returns the EXACT same
`Except ClosureError CanonicalClosure` as `authorizedCanonicalizeClosure`! -/
theorem hotcacheAuthorizedCanonicalizeClosure_equiv
    (hash : Hash) (cfg : Config) (env : RouterEnv)
    (token : Authz.Token) (possession : Authz.Signature)
    (manifest : Multimap.Manifest) (l1 : Multimap.Multimap)
    (hc : Multimap.Hotcache) (externalShards : List (Digest × List Multimap.Record))
    (bloomBits shardSize : Nat)
    (fetchShard : Digest → Option (List Multimap.Record))
    (budget : Wal.Budget)
    (pulledByWriter : List (Bytes × List Wal.ListedWalObject))
    (snap : Snapshot) (ts : Option Timestamp)
    (policies : List QuorumPolicy) (localLabels : Multimap.Record → List (Bytes × Bytes))
    (endorsements : List Endorsement) (closureOf : Multimap.Record → Option Digest)
    (decodeNix : Multimap.Record → Variant → Option NixBinding)
    (sel : Selector) (fuel : Nat) (roots : List Bytes) (reloadedAfterGap : Bool := false)
    (hBuilt : Multimap.buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize =
      (hc, externalShards))
    (hRoot : Multimap.multimapRoot l1 = manifest.treeRoot)
    (hHcValid : Multimap.hotcacheLayout.Valid hc)
    (hHcHash : Multimap.hotcacheDigest hc = manifest.hotcacheHash)
    (hCan : Multimap.isCanonical l1 = true)
    (hVal : Multimap.isValid l1 = true)
    (hPos : 0 < bloomBits)
    (hStore : ∀ p ∈ externalShards, fetchShard p.1 = some p.2) :
    hotcacheAuthorizedCanonicalizeClosure hash cfg env token possession manifest hc fetchShard
      budget pulledByWriter snap ts policies localLabels endorsements closureOf decodeNix
      sel fuel roots reloadedAfterGap =
    authorizedCanonicalizeClosure hash cfg env token possession manifest l1
      budget pulledByWriter snap ts policies localLabels endorsements closureOf decodeNix
      sel fuel roots reloadedAfterGap := by
  have hHcEq : hc = (Multimap.buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize).1 := by
    rw [hBuilt]
  have hShEq : externalShards =
      (Multimap.buildHotcacheWithShards manifest.treeRoot l1 bloomBits shardSize).2 := by
    rw [hBuilt]
  have hHcRoot : hc.root = manifest.treeRoot := by
    rw [hHcEq]; rfl
  have hHcBits : hc.bloomBits = bloomBits := by
    rw [hHcEq]; rfl
  have hHcLen : hc.bloom.length = hc.bloomBits := by
    rw [hHcEq]; exact Multimap.buildBloom_length bloomBits l1
  have hBitsNe0 : (hc.bloomBits == 0) = false := by
    rw [hHcBits]; exact beq_false_of_ne (by omega)
  have hHcWf : Multimap.hotcacheWellFormed hc = true :=
    (Multimap.hotcacheWellFormed_iff hc).mpr ⟨hHcValid, by
      rw [hHcEq]
      exact Multimap.buildHotcacheWithShards_shardsOrdered manifest.treeRoot hCan hVal bloomBits shardSize⟩
  have hRootBne : (Multimap.multimapRoot l1 != manifest.treeRoot) = false := by simp [hRoot]
  have hHcBne : (Multimap.hotcacheDigest hc != manifest.hotcacheHash) = false := by simp [hHcHash]
  have hHcRootBne : (hc.root != manifest.treeRoot) = false := by simp [hHcRoot]
  have hHcLenBne : (hc.bloom.length != hc.bloomBits) = false := by simp [hHcLen]
  have hCanL1 : Multimap.Canonical l1 := Multimap.isCanonical_iff.mp hCan
  unfold hotcacheAuthorizedCanonicalizeClosure authorizedCanonicalizeClosure
  simp only [hRootBne, hHcBne, hHcRootBne, hHcWf, hBitsNe0, hHcLenBne, hCan, hVal,
    Bool.not_true, Bool.or_false]
  split
  · rfl
  · split
    · rfl
    · split
      · rfl
      · split
        · rfl
        · rename_i hPolOk
          split
          · rfl
          · rename_i hFreshOk
            split
            · rfl
            · cases hWal : collectValidatedWalEntries env.sigScheme env.authScheme env.issuers
                  budget env.catalogId env.domain manifest pulledByWriter reloadedAfterGap with
              | none => rfl
              | some l0Entries =>
                dsimp only [canonicalizeClosureWithVariants]
                simp only [hPolOk, hFreshOk, Bool.false_eq_true, ite_false]
                refine canonicalizeLoopFallible_eq_of_ok (fun storeHash pinned? => ?_) fuel [] _
                have hLook : Multimap.hotcacheLookup manifest hc fetchShard nixNamespace storeHash =
                    some (Multimap.lookup l1 nixNamespace storeHash) := by
                  rw [hHcEq]
                  exact Multimap.hotcache_lookup_equiv manifest l1 hCan hVal hRoot hPos shardSize
                    (hHcEq ▸ hHcValid) (hHcEq ▸ hHcHash) (hShEq ▸ hStore) nixNamespace storeHash
                rw [hLook]
                dsimp only
                rw [← Multimap.lookup_overlayAttributed_eq hash env.authScheme hCanL1 l0Entries
                  nixNamespace storeHash]
                congr 1
                unfold selectBindingWithVariants
                simp only [hPolOk, hFreshOk, Bool.false_eq_true, ite_false]
                have hVarEq :
                    ((Multimap.lookup (Multimap.overlayAttributed hash env.authScheme l1 l0Entries)
                      nixNamespace storeHash).map
                      (variantOfRecord env policies localLabels endorsements closureOf)).filter
                      (fun v => v.ns == nixNamespace && v.key == storeHash) =
                    ((Multimap.overlayAttributed hash env.authScheme l1 l0Entries).map
                      (variantOfRecord env policies localLabels endorsements closureOf)).filter
                      (fun v => v.ns == nixNamespace && v.key == storeHash) := by
                  rw [filter_map_variantOfRecord_nix, filter_map_variantOfRecord_nix,
                    lookup_idempotent_nix]
                have hFiltAllEq :
                    ((Multimap.overlayAttributed hash env.authScheme l1 l0Entries).filterMap
                      (decodeNixRecord env policies localLabels endorsements closureOf decodeNix)).filter
                      (fun b => BindingValid cfg b && (b.storePath.hash == storeHash)) =
                    ((Multimap.lookup (Multimap.overlayAttributed hash env.authScheme l1 l0Entries)
                      nixNamespace storeHash).filterMap
                      (decodeNixRecord env policies localLabels endorsements closureOf decodeNix)).filter
                      (fun b => BindingValid cfg b && (b.storePath.hash == storeHash)) := by
                  refine filter_filterMap_lookup _ nixNamespace storeHash _ _ fun r b hDec hPred => ?_
                  unfold decodeNixRecord at hDec
                  dsimp only at hDec
                  cases hDN : decodeNix r (variantOfRecord env policies localLabels endorsements closureOf r) with
                  | none => rw [hDN] at hDec; cases hDec
                  | some b' =>
                    rw [hDN] at hDec
                    dsimp only at hDec
                    split at hDec
                    · rename_i hVarEq'
                      cases hDec
                      simp only [beq_iff_eq] at hVarEq'
                      simp only [BindingValid, Bool.and_eq_true, beq_iff_eq] at hPred
                      have hNs : b.variant.ns = nixNamespace := hPred.1.1.1.1.1.1.1.1.2
                      have hKey : b.variant.key = b.storePath.hash := hPred.1.1.1.1.1.1.2
                      have hHashEq : b.storePath.hash = storeHash := hPred.2
                      rw [hVarEq'] at hNs hKey
                      simp only [variantOfRecord] at hNs hKey
                      exact ⟨hNs, hKey.trans hHashEq⟩
                    · cases hDec
                rw [hVarEq, ← hFiltAllEq]
                rfl

/-- **Single Bad Writer Cannot DoS Nix Closure Selection (Arbitrary List Position):**
Inserting an unrelated bad writer `(badWriter, badObjs)` at ANY position
`left ++ [(badWriter, badObjs)] ++ right` leaves
`authorizedCanonicalizeClosure` completely unchanged when `badWriter` produces
`.corruptChain` (for any `reloaded : Bool`) or `.gapDetected` (after L1 reload
`reloaded = true`). -/
theorem single_bad_writer_cannot_dos_nix_catalog {hash : Hash} {cfg : Config}
    {env : RouterEnv} {token : Authz.Token} {possession : Authz.Signature}
    {manifest : Multimap.Manifest} {l1 : Multimap.Multimap}
    {budget : Wal.Budget} {left right : List (Bytes × List Wal.ListedWalObject)}
    {snap : Snapshot} {ts : Option Timestamp}
    {policies : List QuorumPolicy} {localLabels : Multimap.Record → List (Bytes × Bytes)}
    {endorsements : List Endorsement} {closureOf : Multimap.Record → Option Digest}
    {decodeNix : Multimap.Record → Variant → Option NixBinding}
    {sel : Selector} {fuel : Nat} {roots : List Bytes}
    {badWriter : Bytes} {badObjs : List Wal.ListedWalObject}
    (hFreshWriter : badWriter ∉ (left ++ right).map Prod.fst) :
    (∀ seq reason,
      Wal.scanWriterSlots badWriter (manifest.watermarkOf badWriter)
        (Wal.pullWriterSlots env.sigScheme env.authScheme env.issuers budget env.catalogId env.domain
          badWriter badObjs) = .corruptChain badWriter seq reason →
      ∀ reloaded : Bool,
        authorizedCanonicalizeClosure hash cfg env token possession manifest l1 budget
          (left ++ (badWriter, badObjs) :: right) snap ts policies localLabels endorsements
          closureOf decodeNix sel fuel roots reloaded =
        authorizedCanonicalizeClosure hash cfg env token possession manifest l1 budget
          (left ++ right) snap ts policies localLabels endorsements
          closureOf decodeNix sel fuel roots reloaded) ∧
    (∀ expected,
      Wal.scanWriterSlots badWriter (manifest.watermarkOf badWriter)
        (Wal.pullWriterSlots env.sigScheme env.authScheme env.issuers budget env.catalogId env.domain
          badWriter badObjs) = .gapDetected badWriter expected →
      authorizedCanonicalizeClosure hash cfg env token possession manifest l1 budget
        (left ++ (badWriter, badObjs) :: right) snap ts policies localLabels endorsements
        closureOf decodeNix sel fuel roots true =
      authorizedCanonicalizeClosure hash cfg env token possession manifest l1 budget
        (left ++ right) snap ts policies localLabels endorsements
        closureOf decodeNix sel fuel roots true) := by
  constructor
  · intro seq reason hCorrupt reloaded
    unfold authorizedCanonicalizeClosure
    rw [collectValidatedWalEntries_insert_bad env.sigScheme env.authScheme env.issuers budget
      env.catalogId env.domain manifest reloaded left right badWriter badObjs
      hFreshWriter (.inl ⟨seq, reason, hCorrupt⟩)]
  · intro expected hGap
    unfold authorizedCanonicalizeClosure
    rw [collectValidatedWalEntries_insert_bad env.sigScheme env.authScheme env.issuers budget
      env.catalogId env.domain manifest true left right badWriter badObjs
      hFreshWriter (.inr ⟨rfl, expected, hGap⟩)]

end Terrane.Nix.Catalog
