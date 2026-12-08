import Terrane.Cache.Layout
import Terrane.Mount
import Terrane.Nar
import Terrane.Sha256
import Terrane.Surface
import Terrane.Tree
import Terrane.Nix.Narinfo

/-!
# The Nix binary-cache surface

`terraned` serves one tree as a Nix binary cache, over the HTTP protocol
stock Nix clients speak. The tree is also the store itself:

```text
store/<hash>-<name>     the store path, an ordinary subtree
narinfo/<hash>          a file: the narinfo text exactly as uploaded
```

Mounting the tree's `store/` directory at the store directory gives a
working Nix store, and serving the same tree over HTTP gives the cache.
Nothing is stored twice and no archive is kept: `GET nar/<narhash>.nar`
serializes the subtree on demand (`Nar.serialize`). Because an archive has
one canonical form, the bytes served are the bytes uploaded.

The surface keeps no state beside the tree. `project` computes what a client
sees; `apply` turns a write into a new tree, which the gateway commits with
one compare-and-swap of the surface's ref. The HTTP requests, and the
staging of uploads that arrive in two parts, are in `Terrane.Nix.Serve`.

## Writes

`Op.put` adds a store path from its narinfo text and its archive. It writes
`narinfo/<hash>` and `store/<base name>` together. It refuses when the
narinfo fails its check (`Narinfo.check`), the archive is not canonical
(`Nar.parse`), its hash or length differs from the narinfo's, or (unless the
cache allows dangling references) a reference other than the path itself
has no narinfo in the cache. A store path's contents are immutable: a `put`
for a hash part the cache already holds succeeds and changes nothing.

`Op.delete` removes both entries. It refuses while another path refers to
the one deleted, unless dangling references are allowed.

`Op.addSignature` appends one `Sig` line to a stored narinfo, so a path can
gain a signature without ever being absent. It refuses when the path is
absent, when the line is malformed (`Narinfo.validSignature`), and when the
narinfo already has that signature. It changes no signed field, no archive,
and no other path. The cache never verifies a signature (see
`Terrane.Nix.Narinfo`).

A reference is present when the cache has a narinfo for its hash part. That
is the question a client asks, and Nix identifies a store path by its hash
part.

## Well-formed trees

`WellFormed` is the commit rule. The tree is canonical. Every
`narinfo/<hash>` reads and checks as a narinfo for that hash part; its
`store/` entry exists and serializes to an archive with the narinfo's
`NarHash` and `NarSize`; every `store/` entry has its narinfo; and, unless
dangling references are allowed, every reference of every narinfo is
present. The empty directory is a well-formed cache (`empty_wellFormed`),
and the first `put` creates `store/` and `narinfo/`.

## Assumptions

* The content store returns the bytes it stored. This is part of the shared
  `Terrane.Cache.Contents` (its field `round`), not a hypothesis here.
* `put_getNar` alone assumes SHA-256 has no collision between the archive
  uploaded and one the cache already serves.

## Theorems

* `lawful`: the surface is `Lawful`: writes keep the tree well formed, and a
  client sees exactly what the cache's own rules (`step`) say.
* `WellFormed.canonical` (a field), `WellFormed.sortedInfos`,
  `WellFormed.sortedStore`: a well-formed cache tree is canonical as a
  whole, so it has one root identifier and commits like any other tree. An
  uploaded archive contributes a canonical subtree because `Nar.parse`
  accepts only canonical archives.
* `put_refuses`: an upload whose archive is not canonical, or does not hash
  to the narinfo's `NarHash`, is refused.
* `put_get`: after an accepted upload of a new path, the cache serves the
  served narinfo and the uploaded archive, byte for byte.
* `getNar_verifies`: whatever `GET nar/<narhash>.nar` returns hashes to that
  NAR hash and has the `NarSize` of a narinfo that names it, so a stock
  client's verification passes. `getNar_some`: every NAR hash a narinfo
  names is served. `put_getNar`: after an upload it is the uploaded archive.
* `references_present`, `delete_referenced`: the references of a present
  path are present, and a path something else refers to cannot be deleted.
* `addSignature_get`, `addSignature_facts`: an added signature is the last
  line of the served narinfo; the archive, the facts, and every other path
  are unchanged.
* `getNarinfo_entry`: `GET <hash>.narinfo` is one tree lookup at
  `narinfo/<hash>`, and agrees with `project`.
* `store_lists`: the `store/` directory lists exactly the paths that have
  narinfos.

The lemmas named `written_*`, `removed_*`, and `resigned_*` state what a
put, a delete, and an added signature change and what they leave alone; the
theorems above are built from them.
-/

namespace Terrane.Nix.Cache

open Ident (ascii)

/-! ## Configuration and layout -/

/-- A cache's settings. -/
structure Config where
  /-- The store directory its store paths live in. `StorePath.defaultStoreDir`
  for a stock Nix. -/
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

/-- The content store the surface reads and writes file bytes through: the
type every cache surface takes. It returns what it stored
(`Terrane.Cache.Contents.round`). -/
abbrev Content := Terrane.Cache.Contents

/-- The directory of store paths, by base name. -/
def storeName : Bytes := ascii "store"

/-- The directory of narinfo files, by hash part. -/
def infoName : Bytes := ascii "narinfo"

/-- The entries of the directory under a name at the tree's root, or none
when there is no such directory. -/
def dirAt (name : Bytes) (tree : Node) : Tree.Entries :=
  match Tree.child tree name with
  | some (.dir entries) => entries
  | _ => []

/-- The entries of `store/`. -/
def storeEntries (tree : Node) : Tree.Entries := dirAt storeName tree

/-- The entries of `narinfo/`. -/
def infoEntries (tree : Node) : Tree.Entries := dirAt infoName tree

/-- The tree with `narinfo/` and `store/` replaced. Anything else at the
root is kept. -/
def rebuild (tree : Node) (infos store : Tree.Entries) : Node :=
  match tree with
  | .dir root => .dir (Tree.insert infoName (.dir infos) (Tree.insert storeName (.dir store) root))
  | other => other

/-- The `nix-cache-info` text. -/
def cacheInfo (cfg : Config) : Bytes :=
  ascii "StoreDir: " ++ cfg.storeDir ++ ascii "\nWantMassQuery: 1\nPriority: " ++
    Mount.decimal cfg.priority ++ [0x0A]

/-! ## Reading the tree -/

/-- Whether the cache holds a narinfo for a hash part. -/
def holds (tree : Node) (hash : Bytes) : Bool :=
  (Tree.find hash (infoEntries tree)).isSome

/-- The uploaded narinfo text for a hash part: one tree lookup at
`narinfo/<hash>` and one read of that file. -/
def stored (c : Content) (tree : Node) (hash : Bytes) : Option Bytes :=
  match Tree.lookup tree [infoName, hash] with
  | some (.file _ _ content) => c.read content
  | _ => none

/-- The narinfo for a hash part, read and checked. -/
def record (cfg : Config) (c : Content) (tree : Node) (hash : Bytes) : Option (Narinfo × Narinfo.Facts) :=
  match stored c tree hash with
  | some text => (Narinfo.read cfg.storeDir text).toOption
  | none => none

/-- The archive of the store path with a base name, serialized from its
subtree. -/
def archive (c : Content) (tree : Node) (base : Bytes) : Option Bytes :=
  match Tree.find base (storeEntries tree) with
  | some node => Nar.serialize c.read node
  | none => none

/-- What the cache serves for one store path. -/
structure Entry where
  /-- The served narinfo text. -/
  narinfo : Bytes
  /-- The archive. -/
  nar : Bytes

/-- What is served for a store path after a signature is added: the `Sig`
line appended to the narinfo, and the same archive. -/
def Entry.signed (served : Entry) (signature : Bytes) : Entry :=
  ⟨served.narinfo ++ Narinfo.render [(Narinfo.keySig, signature)], served.nar⟩

/-- What a client sees of a cache. -/
structure Foreign where
  /-- The `nix-cache-info` text. -/
  info : Bytes
  /-- What is served for each hash part. -/
  paths : Bytes → Option Entry

/-- What the tree serves for a hash part. -/
def entry (cfg : Config) (c : Content) (tree : Node) (hash : Bytes) : Option Entry :=
  match record cfg c tree hash with
  | some (info, facts) =>
    match archive c tree facts.path.base with
    | some nar => some ⟨Narinfo.serve info, nar⟩
    | none => none
  | none => none

/-- The cache a client sees. -/
def project (cfg : Config) (c : Content) (tree : Node) : Foreign :=
  ⟨cacheInfo cfg, entry cfg c tree⟩

/-- `GET <hash>.narinfo`: the stored text, served. -/
def getNarinfo (c : Content) (tree : Node) (hash : Bytes) : Option Bytes :=
  (stored c tree hash).bind fun text => (Narinfo.parse text).map Narinfo.serve

/-- `GET nar/<narhash>.nar`: the archive of the first store path, in order
of hash part, whose narinfo names that NAR hash. -/
def getNar (cfg : Config) (c : Content) (tree : Node) (narHash : Bytes) : Option Bytes :=
  (infoEntries tree).findSome? fun item =>
    match record cfg c tree item.1 with
    | some (_, facts) => if facts.narHash = narHash then archive c tree facts.path.base else none
    | none => none

/-! ## Writes -/

/-- A write through the surface. -/
inductive Op where
  /-- Adds a store path: its narinfo text and its archive. -/
  | put (narinfo : Bytes) (nar : Bytes)
  /-- Removes the store path with a hash part. -/
  | delete (hash : Bytes)
  /-- Appends one `Sig` line, given by its value, to the narinfo of a hash
  part. -/
  | addSignature (hash : Bytes) (signature : Bytes)

/-- Why a request is refused. -/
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
  deriving DecidableEq, Repr

/-- The checks on an upload that need no cache: the narinfo, the archive's
form, signature line syntax (`Narinfo.validSignature`), archive hash, and
archive length, in that order. -/
def admit (cfg : Config) (text nar : Bytes) : Except Error (Narinfo × Narinfo.Facts × Nar.Lit) :=
  match Narinfo.read cfg.storeDir text, Nar.parse nar with
  | .error problem, _ => .error (.narinfo problem)
  | .ok _, none => .error .notCanonical
  | .ok (info, facts), some lit =>
    if !(Narinfo.values Narinfo.keySig info.lines).all Narinfo.validSignature then .error .badSignature
    else if Base32.encode (Sha256.hash nar) ≠ facts.narHash then .error .hashMismatch
    else if nar.length ≠ facts.narSize then .error .sizeMismatch
    else .ok (info, facts, lit)

/-- The first reference, other than the path itself, that is not present;
none when dangling references are allowed. -/
def missing (cfg : Config) (present : Bytes → Bool) (facts : Narinfo.Facts) : Option Bytes :=
  if cfg.allowDangling then none
  else
    (facts.references.find? fun reference =>
      reference.hash ≠ facts.path.hash && !present reference.hash).map (·.base)

/-- The tree with one store path added: its narinfo file and its unpacked
archive. -/
def written (c : Content) (tree : Node) (facts : Narinfo.Facts) (text : Bytes) (lit : Nar.Lit) : Node :=
  rebuild tree (Tree.insert facts.path.hash (.file false text.length (c.write text)) (infoEntries tree))
    (Tree.insert facts.path.base (Nar.store c.write lit) (storeEntries tree))

/-- The tree with one store path removed: its narinfo file and its
subtree. -/
def removed (tree : Node) (hash base : Bytes) : Node :=
  rebuild tree (Tree.erase hash (infoEntries tree)) (Tree.erase base (storeEntries tree))

/-- The tree with the narinfo file of one hash part replaced by a new text.
`store/` is untouched. -/
def resigned (c : Content) (tree : Node) (hash text : Bytes) : Node :=
  rebuild tree (Tree.insert hash (.file false text.length (c.write text)) (infoEntries tree)) (storeEntries tree)

/-- Whether the narinfo of `other` refers to the store path `hash`. -/
def refersTo (cfg : Config) (c : Content) (tree : Node) (hash other : Bytes) : Bool :=
  match record cfg c tree other with
  | some (_, facts) => facts.references.any fun reference => reference.hash = hash
  | none => false

/-- Whether another store path refers to this one. -/
def referenced (cfg : Config) (c : Content) (tree : Node) (hash : Bytes) : Bool :=
  (infoEntries tree).any fun item => item.1 ≠ hash && refersTo cfg c tree hash item.1

/-- What a write does to the tree. -/
def apply (cfg : Config) (c : Content) : Op → Node → Except Error Node
  | .put text nar, tree =>
    match admit cfg text nar with
    | .error refusal => .error refusal
    | .ok (_, facts, lit) =>
      if holds tree facts.path.hash then .ok tree
      else
        match missing cfg (holds tree) facts with
        | some base => .error (.missingReference base)
        | none => .ok (written c tree facts text lit)
  | .delete hash, tree =>
    match record cfg c tree hash with
    | none => .error .absent
    | some (_, facts) =>
      if !cfg.allowDangling && referenced cfg c tree hash then .error .referenced
      else .ok (removed tree hash facts.path.base)
  | .addSignature hash signature, tree =>
    match record cfg c tree hash with
    | none => .error .absent
    | some (info, _) =>
      if !Narinfo.validSignature signature then .error .badSignature
      else if signature ∈ Narinfo.values Narinfo.keySig info.lines then .error .signaturePresent
      else .ok (resigned c tree hash (Narinfo.addSignature info signature).text)

/-- The signatures of a served narinfo. -/
def signatures (text : Bytes) : List Bytes :=
  match Narinfo.parse text with
  | some info => Narinfo.values Narinfo.keySig info.lines
  | none => []

/-- The hash parts a served narinfo refers to. -/
def references (cfg : Config) (text : Bytes) : List Bytes :=
  match Narinfo.read cfg.storeDir text with
  | .ok (_, facts) => facts.references.map (·.hash)
  | .error _ => []

open Classical in
/-- The cache's own rule, on what a client sees and nothing else. A `put`
that passes `admit` adds the path with its served narinfo and its archive,
unless the path is there already or a reference is missing. A `delete`
removes a path that is there and that no other path refers to. An
`addSignature` appends a `Sig` line to the served narinfo of a path that is
there, and leaves its archive and every other path alone. -/
noncomputable def step (cfg : Config) : Op → Foreign → Except Error Foreign
  | .put text nar, seen =>
    match admit cfg text nar with
    | .error refusal => .error refusal
    | .ok (info, facts, _) =>
      if (seen.paths facts.path.hash).isSome then .ok seen
      else
        match missing cfg (fun hash => (seen.paths hash).isSome) facts with
        | some base => .error (.missingReference base)
        | none =>
          .ok { seen with paths := fun hash =>
            if hash = facts.path.hash then some ⟨Narinfo.serve info, nar⟩ else seen.paths hash }
  | .delete hash, seen =>
    match seen.paths hash with
    | none => .error .absent
    | some _ =>
      if cfg.allowDangling = false ∧ ∃ other served, other ≠ hash ∧ seen.paths other = some served ∧
          hash ∈ references cfg served.narinfo then .error .referenced
      else .ok { seen with paths := fun other => if other = hash then none else seen.paths other }
  | .addSignature hash signature, seen =>
    match seen.paths hash with
    | none => .error .absent
    | some served =>
      if !Narinfo.validSignature signature then .error .badSignature
      else if signature ∈ signatures served.narinfo then .error .signaturePresent
      else
        .ok { seen with paths := fun other =>
          if other = hash then some (served.signed signature) else seen.paths other }

/-- The commit rule: the trees the cache can present. -/
structure WellFormed (cfg : Config) (c : Content) (tree : Node) : Prop where
  /-- The root is a directory. -/
  root : ∃ entries, tree = .dir entries
  /-- The whole tree is canonical, so it has one encoding and one root
  identifier and can be committed like any other tree. -/
  canonical : Tree.Canonical tree
  /-- Every narinfo entry reads and checks as the narinfo of its own hash
  part, and its store path is there and serializes to an archive with the
  narinfo's hash and size. -/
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

/-- The binary-cache surface over a tree. -/
noncomputable def surface (cfg : Config) (c : Content) : Surface Foreign Op Error where
  project := project cfg c
  apply := apply cfg c
  WellFormed := WellFormed cfg c
  step := step cfg

variable {cfg : Config} {c : Content} {tree : Node}

/-! ## Lookups -/

/-- A lookup two levels down is a lookup in the directory at the root. -/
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
    | file executable size content => rfl
    | symlink target => rfl

/-- The stored text is the file found in `narinfo/`. -/
theorem stored_find (c : Content) (tree : Node) (hash : Bytes) :
    stored c tree hash =
      match Tree.find hash (infoEntries tree) with
      | some (.file _ _ content) => c.read content
      | _ => none := by
  simp only [stored, lookup_dirAt, infoEntries]

/-- A rebuilt tree has the `narinfo/` it was given. -/
theorem infoEntries_rebuild (root infos store : Tree.Entries) :
    infoEntries (rebuild (.dir root) infos store) = infos := by
  simp [infoEntries, dirAt, rebuild, Tree.child, Tree.find_insert]

/-- A rebuilt tree has the `store/` it was given. -/
theorem storeEntries_rebuild (root infos store : Tree.Entries) :
    storeEntries (rebuild (.dir root) infos store) = store := by
  have differ : storeName ≠ infoName := by decide
  simp [storeEntries, dirAt, rebuild, Tree.child, Tree.find_insert, differ]

/-- The directory under a name at the root of a canonical tree is
canonical. -/
theorem dirAt_canonical (name : Bytes) (canonical : Tree.Canonical tree) :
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
      | file executable size content => exact empty
      | symlink target => exact empty
  | file executable size content => exact empty
  | symlink target => exact empty

/-- Rebuilding a canonical tree with canonical directories gives a canonical
tree. -/
theorem rebuild_canonical {root infos store : Tree.Entries} (canonical : Tree.Canonical (.dir root))
    (canonInfos : Tree.Canonical (.dir infos)) (canonStore : Tree.Canonical (.dir store)) :
    Tree.Canonical (rebuild (.dir root) infos store) :=
  Tree.canonical_insert (Tree.canonical_insert canonical (by decide) canonStore) (by decide) canonInfos

/-- `narinfo/` is in canonical order. -/
theorem WellFormed.sortedInfos (wf : WellFormed cfg c tree) : Tree.Sorted (infoEntries tree) :=
  (dirAt_canonical infoName wf.canonical).sorted

/-- `store/` is in canonical order. -/
theorem WellFormed.sortedStore (wf : WellFormed cfg c tree) : Tree.Sorted (storeEntries tree) :=
  (dirAt_canonical storeName wf.canonical).sorted

/-- The empty cache is well formed. -/
theorem empty_wellFormed (cfg : Config) (c : Content) : WellFormed cfg c (.dir []) where
  root := ⟨[], rfl⟩
  canonical := .dir [] List.Pairwise.nil (fun _ _ listed => nomatch listed) (fun _ _ listed => nomatch listed)
  bound := fun hash present => by simp [holds, infoEntries, dirAt, Tree.child, Tree.find] at present
  closed := fun _ hash info facts read => by
    simp [record, stored_find, infoEntries, dirAt, Tree.child, Tree.find] at read
  listed := fun base present => by simp [storeEntries, dirAt, Tree.child, Tree.find] at present

/-- A hash part with a record has a narinfo entry. -/
theorem record_holds {hash : Bytes} {found : Narinfo × Narinfo.Facts}
    (read : record cfg c tree hash = some found) : holds tree hash = true := by
  simp only [record, stored_find] at read
  simp only [holds]
  cases located : Tree.find hash (infoEntries tree) with
  | none => simp [located] at read
  | some node => rfl

/-- A record is the reading of the stored text. -/
theorem record_read {hash : Bytes} {info : Narinfo} {facts : Narinfo.Facts}
    (read : record cfg c tree hash = some (info, facts)) :
    ∃ text, stored c tree hash = some text ∧ Narinfo.read cfg.storeDir text = .ok (info, facts) := by
  simp only [record] at read
  split at read
  · next text found =>
    refine ⟨text, found, ?_⟩
    cases checked : Narinfo.read cfg.storeDir text with
    | error problem => simp [checked, Except.toOption] at read
    | ok pair => simpa [checked, Except.toOption] using read
  · simp at read

/-- What the tree serves for a hash part with a record. -/
theorem entry_of_record (wf : WellFormed cfg c tree) {hash : Bytes} {info : Narinfo}
    {facts : Narinfo.Facts} (read : record cfg c tree hash = some (info, facts)) :
    ∃ nar, entry cfg c tree hash = some ⟨Narinfo.serve info, nar⟩ ∧ facts.path.hash = hash ∧
      archive c tree facts.path.base = some nar ∧ Base32.encode (Sha256.hash nar) = facts.narHash ∧
      nar.length = facts.narSize := by
  obtain ⟨info', facts', nar, read', named, packed, hashed, sized⟩ := wf.bound hash (record_holds read)
  rw [read] at read'
  simp only [Option.some.injEq, Prod.mk.injEq] at read'
  obtain ⟨rfl, rfl⟩ := read'
  exact ⟨nar, by simp [entry, read, packed], named, packed, hashed, sized⟩

/-- What is served came from a record and its archive. -/
theorem entry_some {hash : Bytes} {served : Entry} (found : entry cfg c tree hash = some served) :
    ∃ info facts nar, record cfg c tree hash = some (info, facts) ∧
      archive c tree facts.path.base = some nar ∧ served = ⟨Narinfo.serve info, nar⟩ := by
  simp only [entry] at found
  split at found
  · next info facts read =>
    split at found
    · next nar packed => exact ⟨info, facts, nar, read, packed, (Option.some.inj found).symm⟩
    · simp at found
  · simp at found

/-- A client sees a path exactly when the tree holds its narinfo. -/
theorem holds_eq_entry (wf : WellFormed cfg c tree) (hash : Bytes) :
    holds tree hash = (entry cfg c tree hash).isSome := by
  cases present : holds tree hash with
  | true =>
    obtain ⟨info, facts, nar, read, _, packed, _⟩ := wf.bound hash present
    simp [entry, read, packed]
  | false =>
    cases read : record cfg c tree hash with
    | none => simp [entry, read]
    | some found => simp [record_holds read] at present

/-- Records of different hash parts have different base names. -/
theorem base_differs (wf : WellFormed cfg c tree) {hash other : Bytes} {info' : Narinfo}
    {facts facts' : Narinfo.Facts} (read : record cfg c tree other = some (info', facts'))
    (isValid : facts.path.valid = true) (named : facts.path.hash = hash) (differ : other ≠ hash) :
    facts'.path.base ≠ facts.path.base := by
  obtain ⟨_, _, named', _⟩ := entry_of_record wf read
  obtain ⟨text, _, checked⟩ := record_read read
  intro same
  have equal := StorePath.base_injective (Narinfo.read_valid checked).2 isValid same
  exact differ (by rw [← named', equal, named])

/-- The references the served narinfo names are the record's. -/
theorem references_serve {hash : Bytes} {info : Narinfo} {facts : Narinfo.Facts}
    (read : record cfg c tree hash = some (info, facts)) :
    references cfg (Narinfo.serve info) = facts.references.map (·.hash) := by
  obtain ⟨text, _, checked⟩ := record_read read
  simp [references, Narinfo.read_serve checked]

/-! ## The frame of a put -/

/-- What `admit` accepting means. -/
theorem admit_ok {text nar : Bytes} {info : Narinfo} {facts : Narinfo.Facts} {lit : Nar.Lit}
    (admitted : admit cfg text nar = .ok (info, facts, lit)) :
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

/-- Every narinfo accepted by `admit` carries only well-formed `Sig:` lines
(`Narinfo.validSignature`), matching `Op.addSignature` and `Serve.handle`. -/
theorem admit_validSignatures {text nar : Bytes} {info : Narinfo} {facts : Narinfo.Facts}
    {lit : Nar.Lit} (admitted : admit cfg text nar = .ok (info, facts, lit)) :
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

/-- Direct surface `Op.put` (`admit`) rejects any narinfo carrying a malformed
`Sig:` line with `.error .badSignature`. -/
theorem admit_rejects_badSignature {text nar : Bytes} {info : Narinfo} {facts : Narinfo.Facts}
    {lit : Nar.Lit} {sig : Bytes}
    (checked : Narinfo.read cfg.storeDir text = .ok (info, facts))
    (parsed : Nar.parse nar = some lit)
    (hasSig : sig ∈ Narinfo.values Narinfo.keySig info.lines)
    (badSig : Narinfo.validSignature sig = false) :
    admit cfg text nar = .error .badSignature := by
  have hNotAll : (Narinfo.values Narinfo.keySig info.lines).all Narinfo.validSignature = false := by
    cases hAll : (Narinfo.values Narinfo.keySig info.lines).all Narinfo.validSignature with
    | false => rfl
    | true =>
      have hOk := List.all_eq_true.mp hAll sig hasSig
      rw [badSig] at hOk
      cases hOk
  simp [admit, checked, parsed, hNotAll]

/-- With dangling references forbidden, no missing reference means every
reference is the path itself or present. -/
theorem missing_none {present : Bytes → Bool} {facts : Narinfo.Facts} (strict : cfg.allowDangling = false)
    (complete : missing cfg present facts = none) :
    ∀ reference ∈ facts.references, reference.hash = facts.path.hash ∨ present reference.hash = true := by
  intro reference listed
  simp only [missing, strict, Bool.false_eq_true, ↓reduceIte, Option.map_eq_none_iff,
    List.find?_eq_none] at complete
  have known := complete reference listed
  simp only [Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true', not_and, Bool.not_eq_false] at known
  exact Classical.or_iff_not_imp_left.mpr known

section Put

variable {text nar : Bytes} {info : Narinfo} {facts : Narinfo.Facts} {lit : Nar.Lit}

/-- The narinfo of every hash part after a put. -/
theorem written_record (wf : WellFormed cfg c tree)
    (checked : Narinfo.read cfg.storeDir text = .ok (info, facts)) (hash : Bytes) :
    record cfg c (written c tree facts text lit) hash =
      if hash = facts.path.hash then some (info, facts) else record cfg c tree hash := by
  obtain ⟨root, rfl⟩ := wf.root
  by_cases same : hash = facts.path.hash <;>
    simp [record, stored_find, written, infoEntries_rebuild, Tree.find_insert, same, c.round text, checked,
      Except.toOption]

/-- The archive of every base name after a put. -/
theorem written_archive (wf : WellFormed cfg c tree) (parsed : Nar.parse nar = some lit)
    (base : Bytes) :
    archive c (written c tree facts text lit) base =
      if base = facts.path.base then some nar else archive c tree base := by
  obtain ⟨root, rfl⟩ := wf.root
  by_cases same : base = facts.path.base <;>
    simp [archive, written, storeEntries_rebuild, Tree.find_insert, same, Nar.serialize_store c.round parsed]

/-- The narinfo entries after a put. -/
theorem written_holds (wf : WellFormed cfg c tree) (hash : Bytes) :
    holds (written c tree facts text lit) hash = (decide (hash = facts.path.hash) || holds tree hash) := by
  obtain ⟨root, rfl⟩ := wf.root
  by_cases same : hash = facts.path.hash <;>
    simp [holds, written, infoEntries_rebuild, Tree.find_insert, same]

/-- What is served after a put: the new path's narinfo and archive, and
every other path as before. -/
theorem written_entry (wf : WellFormed cfg c tree)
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
      obtain ⟨info', facts'⟩ := found
      simp [base_differs wf read (Narinfo.read_valid checked).2 rfl same]

/-- A put of a new path whose references are present keeps the tree well
formed. -/
theorem written_wellFormed (wf : WellFormed cfg c tree)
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

end Put

/-! ## The frame of a delete -/

section Delete

variable {hash : Bytes} {info : Narinfo} {facts : Narinfo.Facts}

/-- The narinfo of every hash part after a delete. -/
theorem removed_record (wf : WellFormed cfg c tree) (base other : Bytes) :
    record cfg c (removed tree hash base) other =
      if other = hash then none else record cfg c tree other := by
  obtain ⟨root, rfl⟩ := wf.root
  by_cases same : other = hash <;>
    simp [record, stored_find, removed, infoEntries_rebuild, Tree.find_erase, same]

/-- The archive of every base name after a delete. -/
theorem removed_archive (wf : WellFormed cfg c tree) (base other : Bytes) :
    archive c (removed tree hash base) other = if other = base then none else archive c tree other := by
  obtain ⟨root, rfl⟩ := wf.root
  by_cases same : other = base <;>
    simp [archive, removed, storeEntries_rebuild, Tree.find_erase, same]

/-- The narinfo entries after a delete. -/
theorem removed_holds (wf : WellFormed cfg c tree) (base other : Bytes) :
    holds (removed tree hash base) other = (!decide (other = hash) && holds tree other) := by
  obtain ⟨root, rfl⟩ := wf.root
  by_cases same : other = hash <;>
    simp [holds, removed, infoEntries_rebuild, Tree.find_erase, same]

/-- What is served after a delete: nothing for the path, and every other
path as before. -/
theorem removed_entry (wf : WellFormed cfg c tree) (read : record cfg c tree hash = some (info, facts))
    (other : Bytes) :
    entry cfg c (removed tree hash facts.path.base) other =
      if other = hash then none else entry cfg c tree other := by
  obtain ⟨text, _, checked⟩ := record_read read
  obtain ⟨_, _, named, _⟩ := entry_of_record wf read
  simp only [entry, removed_record wf, removed_archive wf]
  by_cases same : other = hash
  · simp [same]
  · simp only [same, ↓reduceIte]
    cases read' : record cfg c tree other with
    | none => rfl
    | some found =>
      obtain ⟨info', facts'⟩ := found
      simp [base_differs wf read' (Narinfo.read_valid checked).2 named same]

/-- The tree's reference scan answers the question the cache's rule asks. -/
theorem referenced_iff (wf : WellFormed cfg c tree) (hash : Bytes) :
    referenced cfg c tree hash = true ↔ ∃ other served, other ≠ hash ∧
      entry cfg c tree other = some served ∧ hash ∈ references cfg served.narinfo := by
  simp only [referenced, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq]
  constructor
  · rintro ⟨item, listed, differ, refers⟩
    have present : holds tree item.1 = true := by
      simp [holds, Tree.find_of_mem wf.sortedInfos (x := item.2) listed]
    obtain ⟨info, facts, nar, read, _, packed, _⟩ := wf.bound item.1 present
    refine ⟨item.1, ⟨Narinfo.serve info, nar⟩, differ, by simp [entry, read, packed], ?_⟩
    rw [references_serve read]
    simp only [refersTo, read, List.any_eq_true, decide_eq_true_eq] at refers
    obtain ⟨reference, inReferences, isHash⟩ := refers
    exact List.mem_map.mpr ⟨reference, inReferences, isHash⟩
  · rintro ⟨other, served, differ, found, refers⟩
    obtain ⟨info, facts, nar, read, _, rfl⟩ := entry_some found
    rw [references_serve read] at refers
    obtain ⟨reference, inReferences, isHash⟩ := List.mem_map.mp refers
    have present := record_holds read
    simp only [holds, Option.isSome_iff_exists] at present
    obtain ⟨node, located⟩ := present
    refine ⟨(other, node), Tree.mem_of_find located, differ, ?_⟩
    simp only [refersTo, read, List.any_eq_true, decide_eq_true_eq]
    exact ⟨reference, inReferences, isHash⟩

/-- A delete of a path nothing else refers to keeps the tree well formed. -/
theorem removed_wellFormed (wf : WellFormed cfg c tree) (read : record cfg c tree hash = some (info, facts))
    (free : cfg.allowDangling = false → referenced cfg c tree hash = false) :
    WellFormed cfg c (removed tree hash facts.path.base) := by
  obtain ⟨text, _, checked⟩ := record_read read
  obtain ⟨_, _, named, _⟩ := entry_of_record wf read
  have isValid := (Narinfo.read_valid checked).2
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · obtain ⟨root, rfl⟩ := wf.root
    exact ⟨_, rfl⟩
  · have infos := dirAt_canonical infoName wf.canonical
    have store := dirAt_canonical storeName wf.canonical
    obtain ⟨root, rfl⟩ := wf.root
    exact rebuild_canonical wf.canonical (Tree.canonical_erase _ infos) (Tree.canonical_erase _ store)
  · intro other present
    rw [removed_holds wf] at present
    simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_false_iff_not] at present
    obtain ⟨info', facts', nar', read', named', packed, rest⟩ := wf.bound other present.2
    exact ⟨info', facts', nar', by simp [removed_record wf, present.1, read'], named',
      by simp [removed_archive wf, base_differs wf read' isValid named present.1, packed], rest⟩
  · intro strict other info' facts' read' reference listed
    rw [removed_record wf] at read'
    by_cases same : other = hash
    · simp [same] at read'
    · simp only [same, ↓reduceIte] at read'
      rw [removed_holds wf]
      have present := wf.closed strict other info' facts' read' reference listed
      have differ : reference.hash ≠ hash := by
        intro isHash
        have refers : referenced cfg c tree hash = true := by
          have located := record_holds read'
          simp only [holds, Option.isSome_iff_exists] at located
          obtain ⟨node, found⟩ := located
          simp only [referenced, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq]
          refine ⟨(other, node), Tree.mem_of_find found, same, ?_⟩
          simp only [refersTo, read', List.any_eq_true, decide_eq_true_eq]
          exact ⟨reference, listed, isHash⟩
        simp [free strict] at refers
      simp [differ, present]
  · intro base present
    obtain ⟨root, rfl⟩ := wf.root
    rw [removed, storeEntries_rebuild, Tree.find_erase] at present
    by_cases same : base = facts.path.base
    · simp [same] at present
    · obtain ⟨other, info', facts', read', named'⟩ := wf.listed base (by simpa [same] using present)
      have differ : other ≠ hash := by
        intro equal
        rw [equal, read] at read'
        simp only [Option.some.injEq, Prod.mk.injEq] at read'
        exact same (by rw [← named', ← read'.2])
      exact ⟨other, info', facts', by simp [removed_record wf, differ, read'], named'⟩

end Delete

/-! ## The frame of an added signature -/

section Sign

variable {hash signature : Bytes} {info : Narinfo} {facts : Narinfo.Facts}

/-- The signatures of a served narinfo are those of the stored one. -/
theorem signatures_serve {text : Bytes} (parsed : Narinfo.parse text = some info) :
    signatures (Narinfo.serve info) = Narinfo.values Narinfo.keySig info.lines := by
  simp [signatures, Narinfo.parse_serve parsed, Narinfo.signatures_rewrite]

/-- The narinfo of every hash part after a signature is added: the same
facts, and the narinfo with the new line. -/
theorem resigned_record (wf : WellFormed cfg c tree)
    (read : record cfg c tree hash = some (info, facts)) (oneLine : Narinfo.CleanValue signature)
    (other : Bytes) :
    record cfg c (resigned c tree hash (Narinfo.addSignature info signature).text) other =
      if other = hash then some (Narinfo.addSignature info signature, facts)
      else record cfg c tree other := by
  obtain ⟨text, _, checked⟩ := record_read read
  have added := Narinfo.read_addSignature checked oneLine
  obtain ⟨root, rfl⟩ := wf.root
  by_cases same : other = hash <;>
    simp [record, stored_find, resigned, infoEntries_rebuild, Tree.find_insert, same, c.round _, added,
      Except.toOption]

/-- Adding a signature changes no archive. -/
theorem resigned_archive (wf : WellFormed cfg c tree) (text base : Bytes) :
    archive c (resigned c tree hash text) base = archive c tree base := by
  obtain ⟨root, rfl⟩ := wf.root
  simp [archive, resigned, storeEntries_rebuild]

/-- What is served after a signature is added: the same archive, the served
narinfo with the new `Sig` line appended, and every other path as before. -/
theorem resigned_entry (wf : WellFormed cfg c tree)
    (read : record cfg c tree hash = some (info, facts)) (oneLine : Narinfo.CleanValue signature)
    {nar : Bytes} (packed : archive c tree facts.path.base = some nar) (other : Bytes) :
    entry cfg c (resigned c tree hash (Narinfo.addSignature info signature).text) other =
      if other = hash then
        some ⟨Narinfo.serve info ++ Narinfo.render [(Narinfo.keySig, signature)], nar⟩
      else entry cfg c tree other := by
  simp only [entry, resigned_record wf read oneLine, resigned_archive wf]
  by_cases same : other = hash
  · simp [same, packed, Narinfo.serve_addSignature]
  · simp [same]

/-- Adding a signature keeps the tree well formed. -/
theorem resigned_wellFormed (wf : WellFormed cfg c tree)
    (read : record cfg c tree hash = some (info, facts)) (oneLine : Narinfo.CleanValue signature) :
    WellFormed cfg c (resigned c tree hash (Narinfo.addSignature info signature).text) := by
  obtain ⟨text, _, checked⟩ := record_read read
  obtain ⟨nar, _, named, packed, hashed, sized⟩ := entry_of_record wf read
  have isValid := (Narinfo.read_valid checked).2
  have record' := resigned_record wf read oneLine
  have present : ∀ other, holds tree other = true →
      holds (resigned c tree hash (Narinfo.addSignature info signature).text) other = true := by
    intro other held
    obtain ⟨root, rfl⟩ := wf.root
    by_cases same : other = hash <;>
      simp_all [holds, resigned, infoEntries_rebuild, Tree.find_insert]
  have absent : ∀ other, other ≠ hash →
      holds (resigned c tree hash (Narinfo.addSignature info signature).text) other = true →
      holds tree other = true := by
    intro other differ held
    obtain ⟨root, rfl⟩ := wf.root
    simpa [holds, resigned, infoEntries_rebuild, Tree.find_insert, differ] using held
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · obtain ⟨root, rfl⟩ := wf.root
    exact ⟨_, rfl⟩
  · have infos := dirAt_canonical infoName wf.canonical
    have store := dirAt_canonical storeName wf.canonical
    obtain ⟨root, rfl⟩ := wf.root
    exact rebuild_canonical wf.canonical
      (Tree.canonical_insert infos (named ▸ StorePath.hash_validName isValid) (.file _ _ _)) store
  · intro other held
    by_cases same : other = hash
    · exact ⟨Narinfo.addSignature info signature, facts, nar, by simp [record', same], named.trans same.symm,
        by rw [resigned_archive wf]; exact packed, hashed, sized⟩
    · obtain ⟨info', facts', nar', read', rest⟩ := wf.bound other (absent other same held)
      exact ⟨info', facts', nar', by simp [record', same, read'], by rw [resigned_archive wf]; exact rest⟩
  · intro strict other info' facts' read' reference listed
    rw [record'] at read'
    by_cases same : other = hash
    · simp only [same, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at read'
      exact present _ (wf.closed strict hash info facts read reference (read'.2 ▸ listed))
    · simp only [same, ↓reduceIte] at read'
      exact present _ (wf.closed strict other info' facts' read' reference listed)
  · intro base held
    obtain ⟨other, info', facts', read', named'⟩ := wf.listed base (by
      obtain ⟨root, rfl⟩ := wf.root
      simpa [resigned, storeEntries_rebuild] using held)
    by_cases same : other = hash
    · rw [same, read] at read'
      simp only [Option.some.injEq, Prod.mk.injEq] at read'
      exact ⟨hash, Narinfo.addSignature info signature, facts, by simp [record'], read'.2 ▸ named'⟩
    · exact ⟨other, info', facts', by simp [record', same, read'], named'⟩

end Sign

/-! ## The surface is lawful -/

/-- A write keeps the tree well formed. -/
theorem apply_wellFormed (wf : WellFormed cfg c tree) {op : Op} {tree' : Node}
    (applied : apply cfg c op tree = .ok tree') : WellFormed cfg c tree' := by
  cases op with
  | put text nar =>
    simp only [apply] at applied
    split at applied
    · simp at applied
    · next info facts lit admitted =>
      split at applied
      · simp only [Except.ok.injEq] at applied
        exact applied ▸ wf
      · next fresh =>
        split at applied
        · simp at applied
        · next complete =>
          simp only [Except.ok.injEq] at applied
          exact applied ▸ written_wellFormed wf admitted (by simpa using fresh) complete
  | delete hash =>
    simp only [apply] at applied
    split at applied
    · simp at applied
    · next info facts read =>
      split at applied
      · simp at applied
      · next free =>
        simp only [Except.ok.injEq] at applied
        refine applied ▸ removed_wellFormed wf read fun strict => ?_
        simpa [strict] using free
  | addSignature hash signature =>
    simp only [apply] at applied
    split at applied
    · simp at applied
    · next info facts read =>
      split at applied
      · simp at applied
      · next valid =>
        split at applied
        · simp at applied
        · simp only [Except.ok.injEq] at applied
          exact applied ▸ resigned_wellFormed wf read
            (Narinfo.validSignature_oneLine (by simpa using valid))

/-- A client sees after a write exactly what the cache's own rule says. -/
theorem apply_simulates (wf : WellFormed cfg c tree) (op : Op) :
    (apply cfg c op tree).map (project cfg c) = step cfg op (project cfg c tree) := by
  cases op with
  | put text nar =>
    simp only [apply, step, project]
    cases admitted : admit cfg text nar with
    | error refusal => rfl
    | ok found =>
      obtain ⟨info, facts, lit⟩ := found
      simp only [← holds_eq_entry wf]
      by_cases here : holds tree facts.path.hash = true
      · simp [here, Except.map, project]
      · simp only [here, Bool.false_eq_true, ↓reduceIte]
        cases complete : missing cfg (holds tree) facts with
        | some base => rfl
        | none =>
          simp only [Except.map, project, Except.ok.injEq, Foreign.mk.injEq, true_and]
          exact funext fun hash => written_entry wf admitted hash
  | delete hash =>
    simp only [apply, step, project]
    cases read : record cfg c tree hash with
    | none => simp [entry, read, Except.map]
    | some found =>
      obtain ⟨info, facts⟩ := found
      obtain ⟨nar, served, _⟩ := entry_of_record wf read
      have after : ∀ other, entry cfg c (removed tree hash facts.path.base) other =
          if other = hash then none else entry cfg c tree other := removed_entry wf read
      have scan : (cfg.allowDangling = false ∧ ∃ other served, other ≠ hash ∧
          entry cfg c tree other = some served ∧ hash ∈ references cfg served.narinfo) ↔
          (!cfg.allowDangling && referenced cfg c tree hash) = true := by
        rw [← referenced_iff wf hash]
        cases cfg.allowDangling <;> simp
      simp only [served, scan]
      by_cases refers : (!cfg.allowDangling && referenced cfg c tree hash) = true
      · simp [refers, Except.map]
      · simp only [refers, Bool.false_eq_true, ↓reduceIte, Except.map, project]
        rw [funext after]

  | addSignature hash signature =>
    simp only [apply, step, project]
    cases read : record cfg c tree hash with
    | none => simp [entry, read, Except.map]
    | some found =>
      obtain ⟨info, facts⟩ := found
      obtain ⟨nar, served, _, packed, _⟩ := entry_of_record wf read
      obtain ⟨text, _, checked⟩ := record_read read
      simp only [served, signatures_serve (Narinfo.read_valid checked).1]
      by_cases valid : Narinfo.validSignature signature = true
      · by_cases present : signature ∈ Narinfo.values Narinfo.keySig info.lines
        · simp [valid, present, Except.map]
        · simp only [valid, present, Bool.not_true, Bool.false_eq_true, ↓reduceIte, Except.map, project,
            Entry.signed]
          rw [funext (resigned_entry wf read (Narinfo.validSignature_oneLine valid) packed)]
      · simp [valid, Except.map]

/-- The surface is lawful. -/
theorem lawful (cfg : Config) (c : Content) : Surface.Lawful (surface cfg c) where
  preserves := fun _ _ _ wf applied => apply_wellFormed wf applied
  simulates := fun op _ wf => apply_simulates wf op

/-! ## What clients rely on -/

/-- An upload whose archive is not canonical, or whose bytes do not hash to
the narinfo's `NarHash`, is refused. A refusal carries no tree: nothing
changes. -/
theorem put_refuses {text nar : Bytes} {info : Narinfo} {facts : Narinfo.Facts} (tree : Node)
    (checked : Narinfo.read cfg.storeDir text = .ok (info, facts))
    (bad : Nar.parse nar = none ∨ Base32.encode (Sha256.hash nar) ≠ facts.narHash) :
    ∃ refusal, apply cfg c (.put text nar) tree = .error refusal := by
  cases admitted : admit cfg text nar with
  | error refusal => exact ⟨refusal, by simp [apply, admitted]⟩
  | ok found =>
    obtain ⟨info', facts', lit⟩ := found
    obtain ⟨checked', parsed, hashed, _⟩ := admit_ok admitted
    rw [checked] at checked'
    simp only [Except.ok.injEq, Prod.mk.injEq] at checked'
    rcases bad with notCanonical | mismatch
    · simp [notCanonical] at parsed
    · exact absurd (checked'.2 ▸ hashed) mismatch

/-- An accepted upload of a path the cache did not hold wrote that path. -/
theorem put_written {text nar : Bytes} {info : Narinfo} {facts : Narinfo.Facts} {lit : Nar.Lit}
    {tree' : Node} (admitted : admit cfg text nar = .ok (info, facts, lit))
    (fresh : holds tree facts.path.hash = false) (applied : apply cfg c (.put text nar) tree = .ok tree') :
    tree' = written c tree facts text lit := by
  simp only [apply, admitted, fresh, Bool.false_eq_true, ↓reduceIte] at applied
  split at applied
  · simp at applied
  · exact (Except.ok.inj applied).symm

/-- Put then get: after an accepted upload of a path the cache did not
hold, the cache serves that path's served narinfo and the uploaded archive,
byte for byte. -/
theorem put_get (wf : WellFormed cfg c tree) {text nar : Bytes} {info : Narinfo}
    {facts : Narinfo.Facts} {lit : Nar.Lit} {tree' : Node}
    (admitted : admit cfg text nar = .ok (info, facts, lit)) (fresh : holds tree facts.path.hash = false)
    (applied : apply cfg c (.put text nar) tree = .ok tree') :
    entry cfg c tree' facts.path.hash = some ⟨Narinfo.serve info, nar⟩ := by
  rw [put_written admitted fresh applied, written_entry wf admitted]
  simp

/-- What `GET nar/<narhash>.nar` returns hashes to that NAR hash, and some
narinfo of the cache names that hash with the returned length as its
`NarSize`. A stock client checks exactly these two things. -/
theorem getNar_verifies (wf : WellFormed cfg c tree) {narHash nar : Bytes}
    (got : getNar cfg c tree narHash = some nar) :
    Base32.encode (Sha256.hash nar) = narHash ∧ ∃ hash info facts,
      record cfg c tree hash = some (info, facts) ∧ facts.narHash = narHash ∧
      facts.narSize = nar.length := by
  obtain ⟨item, _, chosen⟩ := List.exists_of_findSome?_eq_some got
  split at chosen
  · next info facts read =>
    split at chosen
    · next named =>
      obtain ⟨nar', _, _, packed, hashed, sized⟩ := entry_of_record wf read
      rw [packed] at chosen
      have same : nar' = nar := Option.some.inj chosen
      subst same
      exact ⟨hashed.trans named, item.1, info, facts, read, named, sized.symm⟩
    · simp at chosen
  · simp at chosen

/-- A NAR hash that some narinfo of the cache names is served. -/
theorem getNar_some (wf : WellFormed cfg c tree) {hash : Bytes} {info : Narinfo} {facts : Narinfo.Facts}
    (read : record cfg c tree hash = some (info, facts)) :
    (getNar cfg c tree facts.narHash).isSome = true := by
  have present := record_holds read
  simp only [holds, Option.isSome_iff_exists] at present
  obtain ⟨node, located⟩ := present
  obtain ⟨nar, _, _, packed, _⟩ := entry_of_record wf read
  exact List.findSome?_isSome_iff.mpr ⟨(hash, node), Tree.mem_of_find located, by simp [read, packed]⟩

/-- After an accepted upload, `GET nar/<narhash>.nar` returns the uploaded
archive, when SHA-256 does not collide on it. -/
theorem put_getNar (wf : WellFormed cfg c tree) {text nar : Bytes} {info : Narinfo}
    {facts : Narinfo.Facts} {lit : Nar.Lit} {tree' : Node}
    (collisionFree : ∀ other, Sha256.hash other = Sha256.hash nar → other = nar)
    (admitted : admit cfg text nar = .ok (info, facts, lit)) (fresh : holds tree facts.path.hash = false)
    (applied : apply cfg c (.put text nar) tree = .ok tree') :
    getNar cfg c tree' facts.narHash = some nar := by
  have wf' := apply_wellFormed wf applied
  obtain ⟨checked, _, hashed, _⟩ := admit_ok admitted
  have read : record cfg c tree' facts.path.hash = some (info, facts) := by
    rw [put_written admitted fresh applied, written_record wf checked]
    simp
  have served := getNar_some wf' read
  cases got : getNar cfg c tree' facts.narHash with
  | none => simp [got] at served
  | some other =>
    have same := (getNar_verifies wf' got).1.trans hashed.symm
    rw [collisionFree other (Base32.encode_injective (by simp [Sha256.hash_length]) same)]

/-- Closure: in a cache that forbids dangling references, every reference
of a present path is itself served. -/
theorem references_present (wf : WellFormed cfg c tree) (strict : cfg.allowDangling = false)
    {hash : Bytes} {info : Narinfo} {facts : Narinfo.Facts}
    (read : record cfg c tree hash = some (info, facts)) :
    ∀ reference ∈ facts.references, (entry cfg c tree reference.hash).isSome = true := by
  intro reference listed
  rw [← holds_eq_entry wf]
  exact wf.closed strict hash info facts read reference listed

/-- Closure: a path another path refers to cannot be deleted. -/
theorem delete_referenced (wf : WellFormed cfg c tree) (strict : cfg.allowDangling = false)
    {hash other : Bytes} {info : Narinfo} {facts : Narinfo.Facts} {reference : StorePath}
    (read : record cfg c tree other = some (info, facts)) (differ : other ≠ hash)
    (listed : reference ∈ facts.references) (named : reference.hash = hash)
    (present : holds tree hash = true) :
    apply cfg c (.delete hash) tree = .error .referenced := by
  obtain ⟨info', facts', _, read', _⟩ := wf.bound hash present
  obtain ⟨nar, served, _⟩ := entry_of_record wf read
  have refers : referenced cfg c tree hash = true :=
    (referenced_iff wf hash).mpr ⟨other, _, differ, served, by
      rw [references_serve read]
      exact List.mem_map.mpr ⟨reference, listed, named⟩⟩
  simp [apply, read', strict, refers]

/-- An accepted `addSignature` appends the `Sig` line to the served narinfo
of its path and changes nothing else a client sees: the archive is the
same, and so is every other path. The path is never absent. -/
theorem addSignature_get (wf : WellFormed cfg c tree) {hash signature : Bytes}
    {served : Entry} {tree' : Node} (found : entry cfg c tree hash = some served)
    (applied : apply cfg c (.addSignature hash signature) tree = .ok tree') (other : Bytes) :
    entry cfg c tree' other =
      if other = hash then some (served.signed signature) else entry cfg c tree other := by
  have simulated := apply_simulates wf (.addSignature hash signature)
  rw [applied] at simulated
  simp only [Except.map, step, project, found] at simulated
  split at simulated
  · simp at simulated
  · split at simulated
    · simp at simulated
    · simp only [Except.ok.injEq, Foreign.mk.injEq, true_and] at simulated
      exact congrFun simulated other

/-- An accepted `addSignature` keeps the facts of its path: the store path,
`NarHash`, `NarSize`, and references the cache acts on are the same, and the
stored narinfo is the old one with the `Sig` line appended. -/
theorem addSignature_facts (wf : WellFormed cfg c tree) {hash signature : Bytes}
    {info : Narinfo} {facts : Narinfo.Facts} {tree' : Node}
    (read : record cfg c tree hash = some (info, facts))
    (applied : apply cfg c (.addSignature hash signature) tree = .ok tree') :
    record cfg c tree' hash = some (Narinfo.addSignature info signature, facts) := by
  simp only [apply, read] at applied
  split at applied
  · simp at applied
  · next valid =>
    split at applied
    · simp at applied
    · simp only [Except.ok.injEq] at applied
      rw [← applied, resigned_record wf read (Narinfo.validSignature_oneLine (by simpa using valid))]
      simp

/-- `GET <hash>.narinfo` is one lookup at `narinfo/<hash>`, and it returns
the narinfo `project` shows for that hash part. -/
theorem getNarinfo_entry (wf : WellFormed cfg c tree) (hash : Bytes) :
    getNarinfo c tree hash = (entry cfg c tree hash).map (·.narinfo) := by
  cases read : record cfg c tree hash with
  | some found =>
    obtain ⟨info, facts⟩ := found
    obtain ⟨text, onDisk, checked⟩ := record_read read
    obtain ⟨nar, served, _⟩ := entry_of_record wf read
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

/-- The mounted `store/` directory lists exactly the store paths that have
narinfos. -/
theorem store_lists (wf : WellFormed cfg c tree) (base : Bytes) :
    (Tree.find base (storeEntries tree)).isSome = true ↔
      ∃ hash info facts, record cfg c tree hash = some (info, facts) ∧ facts.path.base = base := by
  refine ⟨wf.listed base, ?_⟩
  rintro ⟨hash, info, facts, read, rfl⟩
  obtain ⟨nar, _, _, packed, _⟩ := entry_of_record wf read
  simp only [archive] at packed
  cases found : Tree.find facts.path.base (storeEntries tree) with
  | none => simp [found] at packed
  | some node => rfl

end Terrane.Nix.Cache
