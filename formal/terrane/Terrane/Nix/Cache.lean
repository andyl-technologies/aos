import Terrane.Authz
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
sees; `apply` turns an upload or a deletion into a new tree, which the
gateway commits with one compare-and-swap of the surface's ref.

## Requests

```text
GET|HEAD /nix-cache-info           StoreDir, WantMassQuery: 1, Priority
GET|HEAD /<hash>.narinfo           the served narinfo (Narinfo.serve)
GET|HEAD /nar/<narhash>.nar        the archive, uncompressed
PUT      /nar/<narhash>.nar        upload an archive
PUT      /<hash>.narinfo           upload a narinfo
DELETE   /<hash>.narinfo           delete a store path
```

`GET` and `HEAD` need the `read` verb on the surface's ref; `PUT` and
`DELETE` need `commit` (`verb`). `HEAD` answers as `GET` does, without the
body. Any other path is absent for `GET` and `HEAD`.

A client must upload uncompressed (`compression=none` in a stock client's
store URL). A compressed body is not an archive and is refused.

## Upload

A store path arrives as two requests, in either order. An uploaded archive
is parsed (`Nar.parse`, which accepts only the canonical form), its SHA-256
must equal the hash in the request path, and it is *staged* under that
hash. A staged archive is not in the tree and is not served. An uploaded
narinfo is checked (`Narinfo.check`), and then bound to its archive by
`NarHash`: the staged one, or one the tree already serves under that hash.
Binding is the surface write `Op.put`: it writes `narinfo/<hash>` and
`store/<base name>` in one commit. A narinfo that arrives before its
archive is staged, and bound when the archive arrives.

`Op.put` refuses when the narinfo fails its check, the archive is not
canonical, its hash or length differs from the narinfo's, or (unless the
cache allows dangling references) a reference other than the path itself
has no narinfo in the cache. A store path is immutable: a `put` for a hash
part the cache already holds succeeds and changes nothing. `Op.delete`
removes both entries; it refuses while another path refers to the one
deleted, unless dangling references are allowed. A refused request changes
neither the tree nor the staging state.

A reference is present when the cache has a narinfo for its hash part. That
is the question a client asks, and Nix identifies a store path by its hash
part.

## Well-formed trees

`WellFormed` is the commit rule. Every `narinfo/<hash>` reads and checks as
a narinfo for that hash part; its `store/` entry exists and serializes to an
archive with the narinfo's `NarHash` and `NarSize`; every `store/` entry has
its narinfo; and, unless dangling references are allowed, every reference
of every narinfo is present.

## Assumptions

* `Content.Kept`: the content store returns the bytes it stored.
* `put_getNar` alone assumes SHA-256 has no collision between the archive
  uploaded and one the cache already serves.

## Theorems

* `lawful`: the surface is `Lawful`: writes keep the tree well formed, and a
  client sees exactly what the cache's own rules (`step`) say.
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
* `getNarinfo_entry`: `GET <hash>.narinfo` is one tree lookup at
  `narinfo/<hash>`, and agrees with `project`.
* `store_lists`: the `store/` directory lists exactly the paths that have
  narinfos.
* `putNar_staged`: an archive with no narinfo waiting changes no tree.
* `refused_unchanged`: a refused request changes nothing.
* `handle_wellFormed`: every request leaves the tree well formed.
* `upload_either_order`: archive then narinfo, and narinfo then archive,
  give the tree of the one surface write.

The lemmas named `written_*` and `removed_*` state what a put and a delete
change and what they leave alone; the theorems above are built from them.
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

/-- The content store the surface reads and writes file bytes through. -/
structure Content where
  /-- Stores bytes and returns their reference. -/
  put : Bytes → ContentRef
  /-- The bytes of a reference, when the store has them. -/
  read : ContentRef → Option Bytes

/-- The content store returns what it stored. -/
def Content.Kept (c : Content) : Prop :=
  ∀ bytes, c.read (c.put bytes) = some bytes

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

/-- Why a request is refused. -/
inductive Error where
  /-- The narinfo fails its check. -/
  | narinfo (problem : Narinfo.Problem)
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
  deriving DecidableEq, Repr

/-- The checks on an upload that need no cache: the narinfo, the archive's
form, its hash, and its length, in that order. -/
def admit (cfg : Config) (text nar : Bytes) : Except Error (Narinfo × Narinfo.Facts × Nar.Lit) :=
  match Narinfo.read cfg.storeDir text, Nar.parse nar with
  | .error problem, _ => .error (.narinfo problem)
  | .ok _, none => .error .notCanonical
  | .ok (info, facts), some lit =>
    if Base32.encode (Sha256.hash nar) ≠ facts.narHash then .error .hashMismatch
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
  rebuild tree (Tree.insert facts.path.hash (.file false text.length (c.put text)) (infoEntries tree))
    (Tree.insert facts.path.base (Nar.store c.put lit) (storeEntries tree))

/-- The tree with one store path removed: its narinfo file and its
subtree. -/
def removed (tree : Node) (hash base : Bytes) : Node :=
  rebuild tree (Tree.erase hash (infoEntries tree)) (Tree.erase base (storeEntries tree))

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

/-- The hash parts a served narinfo refers to. -/
def references (cfg : Config) (text : Bytes) : List Bytes :=
  match Narinfo.read cfg.storeDir text with
  | .ok (_, facts) => facts.references.map (·.hash)
  | .error _ => []

open Classical in
/-- The cache's own rule, on what a client sees and nothing else. A `put`
that passes `admit` adds the path with its served narinfo and its archive,
unless the path is there already or a reference is missing. A `delete`
removes a path that is there and that no other path refers to. -/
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

/-- The commit rule: the trees the cache can present. -/
structure WellFormed (cfg : Config) (c : Content) (tree : Node) : Prop where
  /-- The root is a directory. -/
  root : ∃ entries, tree = .dir entries
  /-- `narinfo/` is in canonical order. -/
  sortedInfos : Tree.Sorted (infoEntries tree)
  /-- `store/` is in canonical order. -/
  sortedStore : Tree.Sorted (storeEntries tree)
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
    · next hashed =>
      split at admitted
      · simp at admitted
      · next sized =>
        simp only [Except.ok.injEq, Prod.mk.injEq] at admitted
        obtain ⟨rfl, rfl, rfl⟩ := admitted
        exact ⟨checked, parsed, Classical.not_not.mp hashed, Classical.not_not.mp sized⟩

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
theorem written_record (kept : c.Kept) (wf : WellFormed cfg c tree)
    (checked : Narinfo.read cfg.storeDir text = .ok (info, facts)) (hash : Bytes) :
    record cfg c (written c tree facts text lit) hash =
      if hash = facts.path.hash then some (info, facts) else record cfg c tree hash := by
  obtain ⟨root, rfl⟩ := wf.root
  by_cases same : hash = facts.path.hash <;>
    simp [record, stored_find, written, infoEntries_rebuild, Tree.find_insert, same, kept text, checked,
      Except.toOption]

/-- The archive of every base name after a put. -/
theorem written_archive (kept : c.Kept) (wf : WellFormed cfg c tree) (parsed : Nar.parse nar = some lit)
    (base : Bytes) :
    archive c (written c tree facts text lit) base =
      if base = facts.path.base then some nar else archive c tree base := by
  obtain ⟨root, rfl⟩ := wf.root
  by_cases same : base = facts.path.base <;>
    simp [archive, written, storeEntries_rebuild, Tree.find_insert, same, Nar.serialize_store kept parsed]

/-- The narinfo entries after a put. -/
theorem written_holds (wf : WellFormed cfg c tree) (hash : Bytes) :
    holds (written c tree facts text lit) hash = (decide (hash = facts.path.hash) || holds tree hash) := by
  obtain ⟨root, rfl⟩ := wf.root
  by_cases same : hash = facts.path.hash <;>
    simp [holds, written, infoEntries_rebuild, Tree.find_insert, same]

/-- What is served after a put: the new path's narinfo and archive, and
every other path as before. -/
theorem written_entry (kept : c.Kept) (wf : WellFormed cfg c tree)
    (admitted : admit cfg text nar = .ok (info, facts, lit)) (hash : Bytes) :
    entry cfg c (written c tree facts text lit) hash =
      if hash = facts.path.hash then some ⟨Narinfo.serve info, nar⟩ else entry cfg c tree hash := by
  obtain ⟨checked, parsed, _, _⟩ := admit_ok admitted
  simp only [entry, written_record kept wf checked, written_archive kept wf parsed]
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
theorem written_wellFormed (kept : c.Kept) (wf : WellFormed cfg c tree)
    (admitted : admit cfg text nar = .ok (info, facts, lit)) (fresh : holds tree facts.path.hash = false)
    (complete : missing cfg (holds tree) facts = none) :
    WellFormed cfg c (written c tree facts text lit) := by
  obtain ⟨checked, parsed, hashed, sized⟩ := admit_ok admitted
  have isValid := (Narinfo.read_valid checked).2
  have record' := written_record (lit := lit) kept wf checked
  have archive' := written_archive (facts := facts) (text := text) kept wf parsed
  have holds' := written_holds (facts := facts) (text := text) (lit := lit) wf
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · obtain ⟨root, rfl⟩ := wf.root
    exact ⟨_, rfl⟩
  · obtain ⟨root, rfl⟩ := wf.root
    rw [written, infoEntries_rebuild]
    exact Tree.sorted_insert _ _ wf.sortedInfos
  · obtain ⟨root, rfl⟩ := wf.root
    rw [written, storeEntries_rebuild]
    exact Tree.sorted_insert _ _ wf.sortedStore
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
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
  · obtain ⟨root, rfl⟩ := wf.root
    exact ⟨_, rfl⟩
  · obtain ⟨root, rfl⟩ := wf.root
    rw [removed, infoEntries_rebuild]
    exact Tree.sorted_erase _ wf.sortedInfos
  · obtain ⟨root, rfl⟩ := wf.root
    rw [removed, storeEntries_rebuild]
    exact Tree.sorted_erase _ wf.sortedStore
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

/-! ## The surface is lawful -/

/-- A write keeps the tree well formed. -/
theorem apply_wellFormed (kept : c.Kept) (wf : WellFormed cfg c tree) {op : Op} {tree' : Node}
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
          exact applied ▸ written_wellFormed kept wf admitted (by simpa using fresh) complete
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

/-- A client sees after a write exactly what the cache's own rule says. -/
theorem apply_simulates (kept : c.Kept) (wf : WellFormed cfg c tree) (op : Op) :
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
          exact funext fun hash => written_entry kept wf admitted hash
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

/-- The surface is lawful, given a content store that returns what it
stored. -/
theorem lawful (cfg : Config) {c : Content} (kept : c.Kept) : Surface.Lawful (surface cfg c) where
  preserves := fun _ _ _ wf applied => apply_wellFormed kept wf applied
  simulates := fun op _ wf => apply_simulates kept wf op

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
theorem put_get (kept : c.Kept) (wf : WellFormed cfg c tree) {text nar : Bytes} {info : Narinfo}
    {facts : Narinfo.Facts} {lit : Nar.Lit} {tree' : Node}
    (admitted : admit cfg text nar = .ok (info, facts, lit)) (fresh : holds tree facts.path.hash = false)
    (applied : apply cfg c (.put text nar) tree = .ok tree') :
    entry cfg c tree' facts.path.hash = some ⟨Narinfo.serve info, nar⟩ := by
  rw [put_written admitted fresh applied, written_entry kept wf admitted]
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
theorem put_getNar (kept : c.Kept) (wf : WellFormed cfg c tree) {text nar : Bytes} {info : Narinfo}
    {facts : Narinfo.Facts} {lit : Nar.Lit} {tree' : Node}
    (collisionFree : ∀ other, Sha256.hash other = Sha256.hash nar → other = nar)
    (admitted : admit cfg text nar = .ok (info, facts, lit)) (fresh : holds tree facts.path.hash = false)
    (applied : apply cfg c (.put text nar) tree = .ok tree') :
    getNar cfg c tree' facts.narHash = some nar := by
  have wf' := apply_wellFormed kept wf applied
  obtain ⟨checked, _, hashed, _⟩ := admit_ok admitted
  have read : record cfg c tree' facts.path.hash = some (info, facts) := by
    rw [put_written admitted fresh applied, written_record kept wf checked]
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

/-- `GET <hash>.narinfo` is one lookup at `narinfo/<hash>`, and it returns
the narinfo `project` shows for that hash part. -/
theorem getNarinfo_entry (wf : WellFormed cfg c tree) (hash : Bytes) :
    getNarinfo c tree hash = (entry cfg c tree hash).map (·.narinfo) := by
  cases read : record cfg c tree hash with
  | some found =>
    obtain ⟨info, facts⟩ := found
    obtain ⟨text, kept, checked⟩ := record_read read
    obtain ⟨nar, served, _⟩ := entry_of_record wf read
    simp [getNarinfo, kept, (Narinfo.read_valid checked).1, served]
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

/-! ## Requests and staging -/

/-- An HTTP method the cache answers. -/
inductive Method where
  /-- `GET`. -/
  | get
  /-- `HEAD`. -/
  | head
  /-- `PUT`. -/
  | put
  /-- `DELETE`. -/
  | delete
  deriving DecidableEq, Repr

/-- What a path names. -/
inductive Target where
  /-- `/nix-cache-info`. -/
  | cacheInfo
  /-- `/<hash>.narinfo`. -/
  | narinfo (hash : Bytes)
  /-- `/nar/<narhash>.nar`. -/
  | nar (narHash : Bytes)
  deriving DecidableEq, Repr

/-- A request the cache answers. -/
inductive Request where
  /-- Fetch a target. -/
  | get (target : Target)
  /-- Ask whether a target is there. -/
  | head (target : Target)
  /-- Upload an archive under its NAR hash. -/
  | putNar (narHash : Bytes) (body : Bytes)
  /-- Upload a narinfo under its hash part. -/
  | putNarinfo (hash : Bytes) (body : Bytes)
  /-- Delete the store path with a hash part. -/
  | delete (hash : Bytes)

/-- The target of a request path. The hash part is the 32 bytes before
`.narinfo`; the NAR hash is the 52 bytes before `.nar`. -/
def target (path : Bytes) : Option Target :=
  if path = ascii "/nix-cache-info" then some .cacheInfo
  else
    match stripPrefix (ascii "/nar/") path, stripPrefix (ascii "/") path with
    | some rest, _ =>
      if rest.drop (Base32.length 32) = ascii ".nar" then some (.nar (rest.take (Base32.length 32))) else none
    | none, some rest =>
      if rest.drop StorePath.hashLength = ascii ".narinfo" then some (.narinfo (rest.take StorePath.hashLength))
      else none
    | none, none => none

/-- The request a method, path, and body make, or none when the cache has
no such request. -/
def route (method : Method) (path body : Bytes) : Option Request :=
  match method, target path with
  | .get, some found => some (.get found)
  | .head, some found => some (.head found)
  | .put, some (.nar narHash) => some (.putNar narHash body)
  | .put, some (.narinfo hash) => some (.putNarinfo hash body)
  | .delete, some (.narinfo hash) => some (.delete hash)
  | _, _ => none

/-- The verb a request needs on the surface's ref. -/
def verb : Request → Authz.Verb
  | .get _ => .read
  | .head _ => .read
  | .putNar _ _ => .commit
  | .putNarinfo _ _ => .commit
  | .delete _ => .commit

/-- The gateway's state for one cache: the tree of the surface's ref, and
the uploads not yet bound. Staging is not in the tree, is not served, and
may be dropped at any time; a client then uploads again. -/
structure State where
  /-- The tree. -/
  tree : Node
  /-- Staged archives, by NAR hash, newest first. -/
  nars : List (Bytes × Bytes)
  /-- Staged narinfo texts waiting for their archive, oldest first. -/
  infos : List Bytes

/-- An answer. -/
inductive Response where
  /-- The body of a `GET`. Status 200. -/
  | ok (body : Bytes)
  /-- A `HEAD` of something that is there. Status 200. -/
  | present
  /-- An accepted `PUT` or `DELETE`. Status 200. -/
  | done
  /-- Nothing is there. Status 404. -/
  | absent
  /-- The request is refused. -/
  | refused (error : Error)
  /-- The cache has no such request. Status 405. -/
  | unsupported
  deriving DecidableEq, Repr

/-- The HTTP status of an answer. -/
def Response.status : Response → Nat
  | .ok _ => 200
  | .present => 200
  | .done => 200
  | .absent => 404
  | .refused .absent => 404
  | .refused .referenced => 409
  | .refused (.missingReference _) => 409
  | .refused _ => 400
  | .unsupported => 405

/-- What a target holds. -/
def fetch (cfg : Config) (c : Content) (tree : Node) : Target → Option Bytes
  | .cacheInfo => some (cacheInfo cfg)
  | .narinfo hash => getNarinfo c tree hash
  | .nar narHash => getNar cfg c tree narHash

/-- A sequence of writes, stopping at the first refusal. -/
def applyAll (cfg : Config) (c : Content) : List Op → Node → Except Error Node
  | [], tree => .ok tree
  | op :: ops, tree =>
    match apply cfg c op tree with
    | .ok next => applyAll cfg c ops next
    | .error refusal => .error refusal

/-- Commits writes as one change of the tree: `next` with the new tree when
every write is accepted, and otherwise the refusal and `old`, unchanged. -/
def commit (cfg : Config) (c : Content) (ops : List Op) (next old : State) : Response × State :=
  match applyAll cfg c ops old.tree with
  | .ok tree => (.done, { next with tree := tree })
  | .error refusal => (.refused refusal, old)

/-- Whether a staged narinfo text names a NAR hash. -/
def names (cfg : Config) (narHash : Bytes) (text : Bytes) : Bool :=
  match Narinfo.read cfg.storeDir text with
  | .ok (_, facts) => facts.narHash = narHash
  | .error _ => false

/-- Answers a request.

An archive must be canonical and must hash to the NAR hash in its path. If
staged narinfos name it, all of them are bound to it in one commit, oldest
first, and the request is refused if any is; otherwise the archive is
staged. A narinfo must pass its check and be uploaded under its own hash
part. It is bound to the staged archive with its `NarHash`, or else to the
archive the tree already serves under that hash; with neither, it is
staged. -/
def handle (cfg : Config) (c : Content) : Request → State → Response × State
  | .get found, state =>
    match fetch cfg c state.tree found with
    | some body => (.ok body, state)
    | none => (.absent, state)
  | .head found, state => (if (fetch cfg c state.tree found).isSome then .present else .absent, state)
  | .delete hash, state => commit cfg c [.delete hash] state state
  | .putNar narHash body, state =>
    if (Nar.parse body).isNone then (.refused .notCanonical, state)
    else if Base32.encode (Sha256.hash body) ≠ narHash then (.refused .hashMismatch, state)
    else
      match state.infos.filter (names cfg narHash) with
      | [] => (.done, { state with nars := (narHash, body) :: state.nars })
      | waiting =>
        commit cfg c (waiting.map (Op.put · body))
          { state with infos := state.infos.filter (!names cfg narHash ·) } state
  | .putNarinfo hash text, state =>
    match Narinfo.read cfg.storeDir text with
    | .error problem => (.refused (.narinfo problem), state)
    | .ok (_, facts) =>
      if facts.path.hash ≠ hash then (.refused .wrongName, state)
      else
        match (state.nars.lookup facts.narHash).or (getNar cfg c state.tree facts.narHash) with
        | some body =>
          commit cfg c [.put text body]
            { state with nars := state.nars.filter (·.1 ≠ facts.narHash) } state
        | none => (.done, { state with infos := state.infos ++ [text] })

/-- Answers an HTTP request. A path the cache does not know is absent for
`GET` and `HEAD` and unsupported otherwise. -/
def request (cfg : Config) (c : Content) (method : Method) (path body : Bytes) (state : State) :
    Response × State :=
  match route method path body with
  | some found => handle cfg c found state
  | none => (if method = .get ∨ method = .head then .absent else .unsupported, state)

/-- `applyAll` is the surface's `run`. -/
theorem applyAll_run (cfg : Config) (c : Content) (ops : List Op) (tree : Node) :
    applyAll cfg c ops tree = Surface.run (surface cfg c) ops tree := by
  induction ops generalizing tree with
  | nil => rfl
  | cons op ops ih =>
    simp only [applyAll, Surface.run, surface]
    cases apply cfg c op tree with
    | ok next => exact ih next
    | error refusal => rfl

/-- A commit leaves a well-formed tree. -/
theorem commit_wellFormed (kept : c.Kept) (ops : List Op) (next old : State)
    (wf : WellFormed cfg c old.tree) : WellFormed cfg c (commit cfg c ops next old).2.tree := by
  unfold commit
  cases ran : applyAll cfg c ops old.tree with
  | error refusal => exact wf
  | ok tree => exact Surface.run_preserves (lawful cfg kept) ops wf (applyAll_run cfg c ops old.tree ▸ ran)

/-- Every request leaves the tree well formed: staging never reaches the
tree except through the surface's writes. -/
theorem handle_wellFormed (kept : c.Kept) (found : Request) (state : State)
    (wf : WellFormed cfg c state.tree) : WellFormed cfg c (handle cfg c found state).2.tree := by
  cases found with
  | get found => simp only [handle]; split <;> exact wf
  | head found => exact wf
  | delete hash => exact commit_wellFormed kept _ _ _ wf
  | putNar narHash body =>
    simp only [handle]
    repeat' split
    all_goals first | exact wf | exact commit_wellFormed kept _ _ _ wf
  | putNarinfo hash text =>
    simp only [handle]
    repeat' split
    all_goals first | exact wf | exact commit_wellFormed kept _ _ _ wf

/-- An uploaded archive that no staged narinfo names is staged and nothing
else: the tree, and so everything the cache serves, is unchanged. -/
theorem putNar_staged (narHash body : Bytes) (state : State)
    (unnamed : state.infos.filter (names cfg narHash) = []) :
    (handle cfg c (.putNar narHash body) state).2.tree = state.tree := by
  simp only [handle, unnamed]
  repeat' split
  all_goals rfl

/-- A refused commit changes nothing. -/
theorem commit_refused {ops : List Op} {next old : State} {error : Error}
    (refused : (commit cfg c ops next old).1 = .refused error) : (commit cfg c ops next old).2 = old := by
  unfold commit at refused ⊢
  cases ran : applyAll cfg c ops old.tree with
  | ok tree => simp [ran] at refused
  | error refusal => rfl

/-- A refused request changes neither the tree nor the staging state. -/
theorem refused_unchanged {found : Request} {state : State} {error : Error}
    (refused : (handle cfg c found state).1 = .refused error) : (handle cfg c found state).2 = state := by
  generalize answered : handle cfg c found state = answer at refused ⊢
  cases found with
  | get found =>
    simp only [handle] at answered
    split at answered <;> subst answered <;> rfl
  | head found =>
    subst answered
    rfl
  | delete hash =>
    subst answered
    exact commit_refused refused
  | putNar narHash body =>
    simp only [handle] at answered
    split at answered
    · subst answered
      rfl
    · split at answered
      · subst answered
        rfl
      · split at answered
        · subst answered
          simp at refused
        · subst answered
          exact commit_refused refused
  | putNarinfo hash text =>
    simp only [handle] at answered
    split at answered
    · subst answered
      rfl
    · split at answered
      · subst answered
        rfl
      · split at answered
        · subst answered
          exact commit_refused refused
        · subst answered
          simp at refused

/-- Upload order does not matter. With nothing staged and the archive not
already served, uploading the archive and then the narinfo, or the narinfo
and then the archive, both end with the tree of the one surface write and
nothing staged. -/
theorem upload_either_order {text nar : Bytes} {info : Narinfo} {facts : Narinfo.Facts} {lit : Nar.Lit}
    {tree' : Node} (admitted : admit cfg text nar = .ok (info, facts, lit))
    (applied : apply cfg c (.put text nar) tree = .ok tree')
    (unserved : getNar cfg c tree facts.narHash = none) :
    (handle cfg c (.putNarinfo facts.path.hash text)
        (handle cfg c (.putNar facts.narHash nar) ⟨tree, [], []⟩).2).2 = ⟨tree', [], []⟩ ∧
      (handle cfg c (.putNar facts.narHash nar)
        (handle cfg c (.putNarinfo facts.path.hash text) ⟨tree, [], []⟩).2).2 = ⟨tree', [], []⟩ := by
  obtain ⟨checked, parsed, hashed, _⟩ := admit_ok admitted
  constructor
  · simp [handle, parsed, hashed, checked, commit, applyAll, applied]
  · simp [handle, parsed, hashed, checked, commit, applyAll, applied, List.lookup, unserved, names]

end Terrane.Nix.Cache
