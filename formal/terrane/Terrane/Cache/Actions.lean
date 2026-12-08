import Terrane.Cache.Actions.Key
import Terrane.Cache.Actions.Order
import Terrane.Authz

/-!
# The GitHub Actions cache

A workflow job saves a directory under a key and a later job restores it. The
cache service that the `actions/cache` client talks to has three write calls
(reserve, upload, commit) and one lookup. The gateway serves it from one
tree.

## Layout

```text
<version>/<name>/.../<name>.    one saved archive
```

`version` is the client's digest of the paths and compression it used: 64
lowercase hexadecimal digits. The names below it are the normalized key's path
(`Terrane.Cache.Actions.Key`): the key lowercased across ASCII `A`-`Z`, escaped,
cut into pieces of 200 bytes, the last piece ending in `.`. A key is any 1 to
512 bytes containing no comma (`,`, `0x2C`); most keys are one name.

## Writes

A save is staged outside the tree using the Actions Cache v2 (Twirp
`CacheService` + Azure BlockBlob `comp=block` / `comp=blocklist`) block model.
`reserve` opens an `Upload` for a `(version, key)` whose normalized key does
not exist; `Upload.stageBlock` stages a block under its `blockId` in any order
(last write wins for a repeated `blockId`); `Upload.commitBlocks` assembles the
archive in the caller's specified `blockList` order (failing if any listed
`blockId` is missing) and yields `Op.commit`, the one write the tree sees.
Nothing is visible to a lookup before the commit. A key that exists is never
overwritten: the commit of a second upload for the same `(version, normalizeKey key)`
is refused, so two jobs racing to save one key leave the first archive in place.
`Op.evict` removes an entry; it is the service's delete call and the retention
job's step. It leaves the directories of a long key's path in place; an empty
directory is no entry.

## Lookup

`lookup version key restoreKeys` matches keys and restore keys
case-insensitively (`normalizeKey`). It returns the entry
`(version, normalizeKey key)` when it exists. Otherwise it takes the restore
keys in the order given; for each, the candidates are the entries of that
version whose normalized key starts with the normalized restore key, and the
first restore key with a candidate decides. Matching compares normalized keys,
recovered from the paths with `decodeKey` (`keys`). It never compares names.

Among candidates the most recently written wins (`beats`, in
`Terrane.Cache.Actions.Order`): the greater stamp, and for equal stamps the lesser key. An entry's
stamp is its written time: the commit time of the commit that added it, or,
for an entry that a retention commit carried over, the time that commit
recorded for it in `.terrane/used` (`Terrane.Cache.Retention.Side.stamp`).
The gateway computes it with blame over the version directory and one read
of the side file.

Retention replaces the ref's history with one commit and removes expired
entries. A lookup is not disturbed by that: whenever the entry it answered
with is still there, it answers with the same entry (`lookup_survives`).

## Scope

GitHub scopes a cache by branch: a job reads its own branch's cache and the
base branch's, and writes only its own. Here that is the ref model and
nothing more. A job's token may fork the baseline and commit only to its own
branch, so its saves land on its own ref, and a lookup on the baseline reads
the baseline's tree. A job cannot plant an entry that a baseline job will
restore.

## Theorems

* `lawful`: the surface is `Surface.Lawful` for the service's rules `step`.
* `commit_first_wins`, `entry_stable`: the first commit of a key decides its
  content, and nothing but `evict` of that key changes it.
* `mem_keys`: the keys enumerated for a version are exactly its entries.
* `lookup_exact`: an exact match always wins.
* `lookup_sound`: a result is an entry of the requested version whose key is
  the requested key or starts with a restore key, and no other entry that
  starts with that restore key is preferred to it.
* `lookup_restores`: without an exact match, a restore key finds an entry
  exactly when some entry's key starts with it.
* `lookup_local`: a lookup depends on the tree only through the version's
  directory.
* `lookup_survives`: removing other entries, with the stamps of the rest
  unchanged, does not change a lookup's answer.
* `baseline_isolated`, `job_cannot_poison_baseline`: writes that are not
  authorized on the baseline, and in particular every write made with a job
  token, leave every lookup on the baseline unchanged.
-/

namespace Terrane.Cache.Actions

open Terrane.Tree (Canonical)

/-! ## State and writes -/

/-- What a client can observe: the archive under each version and key. -/
abbrev Caches := Bytes → Bytes → Option Bytes

/-- One write. -/
inductive Op where
  /-- Bind a completed upload to its key. -/
  | commit (version key : Bytes) (archive : Bytes)
  /-- Remove an entry. -/
  | evict (version key : Bytes)

/-- Why a write is refused. -/
inductive Error where
  /-- The version is not 64 lowercase hexadecimal digits. -/
  | invalidVersion
  /-- The key is empty, longer than 512 bytes, or contains a comma (`,`). -/
  | invalidKey
  /-- The key (case-insensitively) already has an archive for this version. -/
  | alreadyExists
  /-- There is no such entry to remove. -/
  | notFound
  deriving DecidableEq, Repr

/-- The service's own rules. Keys are normalized (`normalizeKey`) so lookups,
collisions, and evictions are case-insensitive. A commit adds an entry that
does not exist; it never replaces one. An eviction removes an entry that
exists. -/
def step : Op → Caches → Except Error Caches
  | .commit version key archive, caches =>
    if validHash version then
      if validKey key then
        let norm := normalizeKey key
        match caches version norm with
        | some _ => .error .alreadyExists
        | none => .ok fun v k => if v = version ∧ k = norm then some archive else caches v k
      else .error .invalidKey
    else .error .invalidVersion
  | .evict version key, caches =>
    let norm := normalizeKey key
    match caches version norm with
    | some _ => .ok fun v k => if v = version ∧ k = norm then none else caches v k
    | none => .error .notFound

/-- The path of an entry's archive in the tree, stored under its normalized
key. -/
def entryPath (version key : Bytes) : Path :=
  version :: keyPath (normalizeKey key)

/-- What a client sees of a tree: for each version and normalized key, the
readable file at the key's path below the version's directory. Other top-level
entries, such as `.terrane`, are not cache entries. -/
def project (contents : Contents) (tree : Node) : Caches :=
  fun version key =>
    if validHash version && validKey key && decide (normalizeKey key = key) then
      fileAt contents tree (entryPath version key)
    else none

/-- What a write does to the tree. -/
def apply (contents : Contents) : Op → Node → Except Error Node
  | .commit version key archive, tree =>
    if validHash version then
      if validKey key then
        match fileAt contents tree (entryPath version key) with
        | some _ => .error .alreadyExists
        | none => .ok (place (entryPath version key) (contents.file archive) tree)
      else .error .invalidKey
    else .error .invalidVersion
  | .evict version key, tree =>
    let norm := normalizeKey key
    match project contents tree version norm with
    | some _ => .ok (unplace (entryPath version norm) tree)
    | none => .error .notFound

/-- The GitHub Actions cache as a surface. It presents every canonical
tree. -/
def surface (contents : Contents) : Surface Caches Op Error where
  project := project contents
  apply := apply contents
  WellFormed := Canonical
  step := step

/-- Two entries' paths: if one is a prefix of the other, they share the same
version and normalized key. A write to one entry therefore reaches no other. -/
theorem entryPath_prefix {version key otherVersion otherKey : Bytes}
    (starts : entryPath version key <+: entryPath otherVersion otherKey) :
    version = otherVersion ∧ normalizeKey key = normalizeKey otherKey :=
  ⟨(List.cons_prefix_cons.mp starts).1, keyPath_prefix (List.cons_prefix_cons.mp starts).2⟩

/-- A write to the tree shows a client what the service's rules say. -/
theorem simulates (contents : Contents) (op : Op) (tree : Node) :
    (apply contents op tree).map (project contents) = step op (project contents tree) := by
  cases op with
  | commit version key archive =>
    simp only [apply, step]
    split
    · next valid =>
      split
      · next validK =>
        have validNorm : validKey (normalizeKey key) = true := by
          rw [validKey_normalizeKey]
          exact validK
        have idem : normalizeKey (normalizeKey key) = normalizeKey key := normalizeKey_idempotent key
        have entryNorm : entryPath version (normalizeKey key) = entryPath version key := by
          simp [entryPath, idem]
        simp only [project, valid, validNorm, idem, decide_true, Bool.and_self, ite_true, entryNorm]
        cases fileAt contents tree (entryPath version key) with
        | some _ => rfl
        | none =>
          simp only [Except.map, Except.ok.injEq]
          funext v k
          by_cases same : v = version ∧ k = normalizeKey key
          · obtain ⟨rfl, rfl⟩ := same
            simp [project, valid, validNorm, idem, entryNorm, fileAt, lookup_place, bytesOf_file]
          · simp only [project, same, ite_false]
            split
            · next validOther =>
              simp only [Bool.and_eq_true, decide_eq_true_eq] at validOther
              have normOther : normalizeKey k = k := validOther.2
              have apart : ¬ entryPath version key <+: entryPath v k := fun starts =>
                same ⟨(entryPath_prefix starts).1.symm, normOther ▸ (entryPath_prefix starts).2.symm⟩
              have apart' : ¬ entryPath v k <+: entryPath version key := fun starts =>
                same ⟨(entryPath_prefix starts).1, normOther ▸ (entryPath_prefix starts).2⟩
              simp [fileAt, lookup_place_other _ _ apart apart']
            · rfl
      · rfl
    · rfl
  | evict version key =>
    simp only [apply, step]
    cases project contents tree version (normalizeKey key) with
    | none => rfl
    | some _ =>
      simp only [Except.map, Except.ok.injEq]
      funext v k
      by_cases same : v = version ∧ k = normalizeKey key
      · obtain ⟨rfl, rfl⟩ := same
        simp [project, fileAt, lookup_unplace, entryPath, bytesOf]
      · simp only [project, same, ite_false]
        split
        · next validOther =>
          simp only [Bool.and_eq_true, decide_eq_true_eq] at validOther
          have normOther : normalizeKey k = k := validOther.2
          have idem : normalizeKey (normalizeKey key) = normalizeKey key := normalizeKey_idempotent key
          have apart : ¬ entryPath version (normalizeKey key) <+: entryPath v k := fun starts =>
            same ⟨(entryPath_prefix starts).1.symm,
              by rw [← normOther, ← (entryPath_prefix starts).2, idem]⟩
          have apart' : ¬ entryPath v k <+: entryPath version (normalizeKey key) := fun starts =>
            same ⟨(entryPath_prefix starts).1,
              by rw [← normOther, (entryPath_prefix starts).2, idem]⟩
          simp [fileAt, lookup_unplace_other _ apart apart']
        · rfl

/-- An accepted write keeps the tree canonical. -/
theorem apply_canonical {contents : Contents} {op : Op} {tree tree' : Node} (canon : Canonical tree)
    (applied : apply contents op tree = .ok tree') : Canonical tree' := by
  cases op with
  | commit version key archive =>
    simp only [apply] at applied
    split at applied
    · next valid =>
      split at applied
      · next validK =>
        split at applied
        · cases applied
        · cases applied
          refine canonical_place canon (fun name mem => ?_) (.file _ _ _)
          rcases List.mem_cons.mp mem with rfl | inKey
          · exact validName_of_validHash valid
          · exact keyPath_valid (by rw [validKey_normalizeKey]; exact validK) name inKey
      · cases applied
    · cases applied
  | evict version key =>
    simp only [apply] at applied
    split at applied
    · cases applied
      exact canonical_unplace canon _
    · cases applied

/-- The surface is lawful. -/
theorem lawful (contents : Contents) : Surface.Lawful (surface contents) where
  preserves := fun _ _ _ canon applied => apply_canonical canon applied
  simulates := fun op tree _ => simulates contents op tree

/-- The first commit of a key decides its content: the entry reads back under
its normalized key, and any second commit with the same version and a
case-insensitively equal key is refused. -/
theorem commit_first_wins {version key key₂ archive : Bytes} {caches caches' : Caches}
    (stepped : step (.commit version key archive) caches = .ok caches')
    (sameKey : normalizeKey key₂ = normalizeKey key) (second : Bytes) :
    caches' version (normalizeKey key) = some archive ∧
      step (.commit version key₂ second) caches' = .error .alreadyExists := by
  simp only [step] at stepped
  split at stepped
  · next valid =>
    split at stepped
    · next validK =>
      have validK₂ : validKey key₂ = true := by
        rw [← validKey_normalizeKey, sameKey, validKey_normalizeKey]
        exact validK
      split at stepped
      · cases stepped
      · cases stepped
        simp [step, valid, validK₂, sameKey]
    · cases stepped
  · cases stepped

/-- An entry changes only by its own eviction. -/
theorem entry_stable {op : Op} {caches caches' : Caches} {version key archive : Bytes}
    (present : caches version key = some archive) (stepped : step op caches = .ok caches')
    (kept : ∀ k, normalizeKey k = key → op ≠ .evict version k) :
    caches' version key = some archive := by
  cases op with
  | commit v k other =>
    simp only [step] at stepped
    split at stepped
    · split at stepped
      · split at stepped
        · cases stepped
        · next absent =>
          cases stepped
          by_cases same : version = v ∧ key = normalizeKey k
          · rw [same.1, same.2, absent] at present
            cases present
          · simp [same, present]
      · cases stepped
    · cases stepped
  | evict v k =>
    simp only [step] at stepped
    split at stepped
    · cases stepped
      have other : ¬ (version = v ∧ key = normalizeKey k) := fun same =>
        kept k same.2.symm (by rw [same.1])
      simp [other, present]
    · cases stepped

/-! ## Block-addressed staging (Actions Cache v2 / Azure BlockBlob) -/

/-- An upload in progress (Actions Cache v2 / Azure BlockBlob model): the
version and key it was reserved for, and the staged blocks (`blockId → bytes`,
newest write first). It lives in the gateway's staging area, not in the tree. -/
structure Upload where
  /-- The version the upload was reserved under. -/
  version : Bytes
  /-- The key the upload was reserved for. -/
  key : Bytes
  /-- Staged blocks as `(blockId, data)` pairs, newest write first so
  `List.lookup` gives Azure BlockBlob last-write-wins semantics when the same
  `blockId` is staged more than once. -/
  blocks : List (Bytes × Bytes)
  deriving DecidableEq, Repr

/-- Opens an upload. Refused when the names are invalid or the normalized key
already exists, so a client that would lose the race does not upload at all. -/
def reserve (caches : Caches) (version key : Bytes) : Except Error Upload :=
  if validHash version then
    if validKey key then
      match caches version (normalizeKey key) with
      | some _ => .error .alreadyExists
      | none => .ok ⟨version, key, []⟩
    else .error .invalidKey
  else .error .invalidVersion

/-- Stages a block (`comp=block`) under `blockId`. Blocks may arrive in any
order; staging the same `blockId` again overwrites its previous bytes (last
write wins per Azure BlockBlob semantics). -/
def Upload.stageBlock (upload : Upload) (blockId data : Bytes) : Upload :=
  { upload with blocks := (blockId, data) :: upload.blocks }

/-- Stages a list of `(blockId, data)` pairs in order. -/
def Upload.stageAll (upload : Upload) (staged : List (Bytes × Bytes)) : Upload :=
  staged.foldl (fun u pair => u.stageBlock pair.1 pair.2) upload

/-- Assembles blocks from an association list in the caller's specified
`blockList` order (`comp=blocklist`). Returns `none` if any listed `blockId`
is missing. -/
def assembleBlocks (blocks : List (Bytes × Bytes)) : List Bytes → Option Bytes
  | [] => some []
  | blockId :: rest =>
    match blocks.lookup blockId, assembleBlocks blocks rest with
    | some data, some tail => some (data ++ tail)
    | _, _ => none

/-- Assembles staged blocks in the caller's specified `blockList` order
(`comp=blocklist`). Returns `none` if any listed `blockId` has not been
staged. -/
def Upload.assemble (upload : Upload) (blockList : List Bytes) : Option Bytes :=
  assembleBlocks upload.blocks blockList

/-- Completes a block-staged upload (`comp=blocklist` +
`FinalizeCacheEntryUpload`): assembles the blocks in `blockList` order and
yields the write-once `Op.commit`, or `none` if any listed `blockId` is
missing. -/
def Upload.commitBlocks (upload : Upload) (blockList : List Bytes) : Option Op :=
  (upload.assemble blockList).map fun archive => .commit upload.version upload.key archive

/-- Completes a block-staged upload and additionally verifies that the
assembled archive matches the client's declared byte size. -/
def Upload.commitBlocksSized (upload : Upload) (blockList : List Bytes) (size : Nat) : Option Op :=
  (upload.assemble blockList).bind fun archive =>
    if archive.length = size then some (.commit upload.version upload.key archive) else none

/-- Staging the same `blockId` twice overwrites the earlier block (last write
wins). -/
theorem stageBlock_last_wins (upload : Upload) (blockId data₁ data₂ : Bytes) :
    ((upload.stageBlock blockId data₁).stageBlock blockId data₂).blocks.lookup blockId = some data₂ := by
  simp [Upload.stageBlock]

/-- Helper: `assembleBlocks` agrees when the block maps agree on every lookup. -/
theorem assembleBlocks_congr {b₁ b₂ : List (Bytes × Bytes)}
    (eq : ∀ id, b₁.lookup id = b₂.lookup id) :
    ∀ blockList : List Bytes, assembleBlocks b₁ blockList = assembleBlocks b₂ blockList
  | [] => rfl
  | id :: rest => by simp [assembleBlocks, eq id, assembleBlocks_congr eq rest]

/-- Out-of-order staging commutes: staging two distinct `blockId`s in either
order produces identical assembled archives and identical `commitBlocks`
operations. -/
theorem stageBlock_comm (upload : Upload) {id₁ id₂ : Bytes} (diff : id₁ ≠ id₂)
    (data₁ data₂ : Bytes) (blockList : List Bytes) :
    ((upload.stageBlock id₁ data₁).stageBlock id₂ data₂).commitBlocks blockList =
      ((upload.stageBlock id₂ data₂).stageBlock id₁ data₁).commitBlocks blockList := by
  have sameLookup : ∀ id,
      ((upload.stageBlock id₁ data₁).stageBlock id₂ data₂).blocks.lookup id =
        ((upload.stageBlock id₂ data₂).stageBlock id₁ data₁).blocks.lookup id := by
    intro id
    simp only [Upload.stageBlock, List.lookup]
    by_cases h₁ : id == id₁ <;> by_cases h₂ : id == id₂
    · simp only [beq_iff_eq] at h₁ h₂
      exact absurd (h₁.symm.trans h₂) diff
    · simp [h₁, h₂]
    · simp [h₁, h₂]
    · simp [h₁, h₂]
  simp only [Upload.commitBlocks, Upload.assemble, assembleBlocks_congr sameLookup blockList]
  rfl

/-- Lookup in a nodup association list is invariant under permutations. -/
theorem lookup_perm {l₁ l₂ : List (Bytes × Bytes)} (nodup : (l₁.map Prod.fst).Nodup)
    (perm : l₁.Perm l₂) (key : Bytes) : l₁.lookup key = l₂.lookup key := by
  induction perm with
  | nil => rfl
  | cons head _ ih =>
    simp only [List.map_cons, List.nodup_cons] at nodup
    simp only [List.lookup]
    split
    · rfl
    · exact ih nodup.2
  | swap x y rest =>
    simp only [List.map_cons, List.nodup_cons, List.mem_cons, not_or] at nodup
    have ne : y.1 ≠ x.1 := nodup.1.1
    simp only [List.lookup]
    by_cases hx : key == x.1 <;> by_cases hy : key == y.1
    · simp only [beq_iff_eq] at hx hy
      exact absurd (hy.symm.trans hx) ne
    · simp [hx, hy]
    · simp [hx, hy]
    · simp [hx, hy]
  | trans p₁ p₂ ih₁ ih₂ =>
    have nodupMid : (List.map Prod.fst _).Nodup := (p₁.map Prod.fst).nodup_iff.mp nodup
    exact (ih₁ nodup).trans (ih₂ nodupMid)

/-- Staging a list of blocks preserves `version` and `key` and prepends the
blocks in reverse order. -/
theorem stageAll_spec (upload : Upload) (staged : List (Bytes × Bytes)) :
    (upload.stageAll staged).version = upload.version ∧
      (upload.stageAll staged).key = upload.key ∧
      (upload.stageAll staged).blocks = staged.reverse ++ upload.blocks := by
  unfold Upload.stageAll
  induction staged generalizing upload with
  | nil => simp
  | cons pair rest ih =>
    simp only [List.foldl_cons, List.reverse_cons, List.append_assoc, List.singleton_append]
    exact ih (upload.stageBlock pair.1 pair.2)

/-- Lookup in concatenated association lists checks the first list, then the
second. -/
theorem lookup_append (l₁ l₂ : List (Bytes × Bytes)) (key : Bytes) :
    (l₁ ++ l₂).lookup key = (l₁.lookup key).or (l₂.lookup key) := by
  induction l₁ with
  | nil => rfl
  | cons pair rest ih =>
    simp only [List.cons_append, List.lookup]
    split
    · rfl
    · exact ih

/-- General out-of-order invariance: staging any permutation of blocks with
distinct `blockId`s produces the exact same `commitBlocks` result and
committed archive bytes. -/
theorem stageAll_perm (upload : Upload) {staged₁ staged₂ : List (Bytes × Bytes)}
    (nodup : (staged₁.map Prod.fst).Nodup) (perm : staged₁.Perm staged₂)
    (blockList : List Bytes) :
    (upload.stageAll staged₁).commitBlocks blockList =
      (upload.stageAll staged₂).commitBlocks blockList := by
  obtain ⟨v₁, k₁, b₁⟩ := stageAll_spec upload staged₁
  obtain ⟨v₂, k₂, b₂⟩ := stageAll_spec upload staged₂
  have sameLookup : ∀ id,
      (upload.stageAll staged₁).blocks.lookup id = (upload.stageAll staged₂).blocks.lookup id := by
    intro id
    rw [b₁, b₂, lookup_append, lookup_append]
    have revPerm : staged₁.reverse.Perm staged₂.reverse :=
      (List.reverse_perm staged₁).trans (perm.trans (List.reverse_perm staged₂).symm)
    have revNodup : (staged₁.reverse.map Prod.fst).Nodup :=
      ((List.reverse_perm staged₁).map Prod.fst).nodup_iff.mpr nodup
    rw [lookup_perm revNodup revPerm id]
  simp only [Upload.commitBlocks, Upload.assemble, v₁, v₂, k₁, k₂,
    assembleBlocks_congr sameLookup blockList]

/-- Listing any `blockId` that has not been staged causes `commitBlocks` to
fail (`none`). -/
theorem commitBlocks_missing (upload : Upload) {blockList : List Bytes} {missing : Bytes}
    (listed : missing ∈ blockList) (absent : upload.blocks.lookup missing = none) :
    upload.commitBlocks blockList = none := by
  have fail : assembleBlocks upload.blocks blockList = none := by
    induction blockList with
    | nil => cases listed
    | cons id rest ih =>
      rcases List.mem_cons.mp listed with rfl | inRest
      · simp [assembleBlocks, absent]
      · simp [assembleBlocks, ih inRest]
  simp [Upload.commitBlocks, Upload.assemble, fail]

/-- A committed block-staged upload is write-once: committing it stores the
assembled archive, and any subsequent commit for the same version and
case-insensitively equal key is refused with `alreadyExists`. -/
theorem commitBlocks_write_once {upload : Upload} {blockList : List Bytes} {op : Op}
    {caches caches' : Caches} (committed : upload.commitBlocks blockList = some op)
    (stepped : step op caches = .ok caches') {key₂ : Bytes}
    (sameKey : normalizeKey key₂ = normalizeKey upload.key) (second : Bytes) :
    ∃ archive, upload.assemble blockList = some archive ∧
      caches' upload.version (normalizeKey upload.key) = some archive ∧
      step (.commit upload.version key₂ second) caches' = .error .alreadyExists := by
  simp only [Upload.commitBlocks, Option.map_eq_some_iff] at committed
  obtain ⟨archive, assembled, rfl⟩ := committed
  exact ⟨archive, assembled, commit_first_wins stepped sameKey second⟩

/-! ## Enumerating a version -/

/-- The normalized keys of a version: every readable file within `maxNames`
names below the version's directory whose path is some valid normalized key's
path, as that key. A file at any other path is not an entry. -/
def keys (contents : Contents) (tree : Node) (version : Bytes) : List Bytes :=
  if validHash version then
    (files contents maxNames (.dir (dirAt tree [version]))).filterMap fun found =>
      (decodeKey found.1).filter fun key =>
        validKey key && decide (normalizeKey key = key) && decide (keyPath key = found.1)
  else []

/-- An entry's archive is read below the version's directory. -/
theorem fileAt_entry (contents : Contents) (tree : Node) (version key : Bytes) :
    fileAt contents (.dir (dirAt tree [version])) (keyPath (normalizeKey key)) =
      fileAt contents tree (entryPath version key) := by
  cases names : keyPath (normalizeKey key) with
  | nil => exact absurd names (keyPath_ne_nil (normalizeKey key))
  | cons name rest =>
    simp only [fileAt, entryPath, names]
    rw [lookup_dirAt]
    rfl

/-- The enumerated keys are exactly the version's entries. -/
theorem mem_keys {contents : Contents} {tree : Node} (canon : Canonical tree) (version key : Bytes) :
    key ∈ keys contents tree version ↔ (project contents tree version key).isSome = true := by
  unfold keys project
  cases valid : validHash version with
  | false => simp
  | true =>
    simp only [ite_true, List.mem_filterMap, Option.filter_eq_some_iff, Bool.and_eq_true,
      decide_eq_true_eq, Bool.true_and]
    constructor
    · rintro ⟨⟨path, archive⟩, listed, _, ⟨validK, norm⟩, same⟩
      have read := fileAt_of_mem_files (canonical_dirAt canon [version]) listed
      simp only at same
      rw [← same, ← norm, fileAt_entry] at read
      simp [validK, norm, read]
    · intro present
      cases validK : validKey key with
      | false => simp [validK] at present
      | true =>
        by_cases norm : normalizeKey key = key
        · simp only [validK, norm] at present
          cases read : fileAt contents tree (entryPath version key) with
          | none => simp [read] at present
          | some archive =>
            rw [← fileAt_entry, norm] at read
            exact ⟨(keyPath key, archive),
              mem_files_of_fileAt read (keyPath_ne_nil key) (keyPath_length validK),
              decodeKey_keyPath key, ⟨rfl, norm⟩, rfl⟩
        · simp [validK, norm] at present

/-! ## Lookup -/

/-- The key a lookup settles on: returns `none` immediately if the primary `key`
is invalid (never silently falling through to `restoreKeys`), otherwise returns
the normalized requested key when it exists, else what the non-empty restore
keys settle on (matching case-insensitively). -/
def matchKey (contents : Contents) (tree : Node) (stamp : Bytes → Nat) (version key : Bytes)
    (restoreKeys : List Bytes) : Option Bytes :=
  if !validKey key then none
  else if (project contents tree version (normalizeKey key)).isSome then some (normalizeKey key)
  else restore stamp (keys contents tree version) restoreKeys

/-- The lookup: the matched normalized key and its archive, or a miss. `stamp`
gives each key of the version its written time. -/
def lookup (contents : Contents) (tree : Node) (stamp : Bytes → Nat) (version key : Bytes)
    (restoreKeys : List Bytes) : Option (Bytes × Bytes) :=
  (matchKey contents tree stamp version key restoreKeys).bind fun found =>
    (project contents tree version found).map fun archive => (found, archive)

/-- An invalid primary key always misses (`none`), never falling through to
`restoreKeys`. -/
theorem lookup_invalid_key_none (contents : Contents) (tree : Node) (stamp : Bytes → Nat)
    (version key : Bytes) (restoreKeys : List Bytes) (invalid : validKey key = false) :
    lookup contents tree stamp version key restoreKeys = none := by
  simp [lookup, matchKey, invalid]

/-- An empty restore key `[]` is ignored and cannot match entries as a wildcard. -/
theorem lookup_empty_restore_ignored (contents : Contents) (tree : Node) (stamp : Bytes → Nat)
    (version key : Bytes) (absent : project contents tree version (normalizeKey key) = none) :
    lookup contents tree stamp version key [[]] = none := by
  unfold lookup matchKey
  by_cases hValid : validKey key = true
  · simp [hValid, absent, restore, candidates, best]
  · simp [hValid]

/-- Lookup is case-insensitive on both the primary key and all restore keys. -/
theorem lookup_case_insensitive (contents : Contents) (tree : Node) (stamp : Bytes → Nat)
    (version key : Bytes) (restoreKeys : List Bytes) :
    lookup contents tree stamp version key restoreKeys =
      lookup contents tree stamp version (normalizeKey key) (restoreKeys.map normalizeKey) := by
  have restoreNorm : restore stamp (keys contents tree version) (restoreKeys.map normalizeKey) =
      restore stamp (keys contents tree version) restoreKeys := by
    induction restoreKeys with
    | nil => rfl
    | cons stem rest ih =>
      simp only [restore, List.map_cons, List.findSome?_cons]
      cases hEmpty : stem.isEmpty with
      | true =>
        simp only [candidates, normalizeKey_isEmpty, hEmpty, ↓reduceIte, best]
        exact ih
      | false =>
        simp only [candidates, normalizeKey_isEmpty, hEmpty, Bool.false_eq_true, ↓reduceIte,
          normalizeKey_idempotent]
        cases best stamp (List.filter (fun key => List.isPrefixOf (normalizeKey stem) (normalizeKey key))
            (keys contents tree version)) with
        | some _ => rfl
        | none => exact ih
  simp [lookup, matchKey, validKey_normalizeKey, normalizeKey_idempotent, restoreNorm]

/-- An exact match (case-insensitively) always wins, whatever the restore keys
and stamps. -/
theorem lookup_exact {contents : Contents} {tree : Node} {version key archive : Bytes}
    (stamp : Bytes → Nat) (restoreKeys : List Bytes)
    (present : project contents tree version (normalizeKey key) = some archive) :
    lookup contents tree stamp version key restoreKeys = some (normalizeKey key, archive) := by
  have hValidNorm : validKey (normalizeKey key) = true := by
    simp only [project] at present
    split at present
    · next h => exact ((Bool.and_eq_true _ _).mp ((Bool.and_eq_true _ _).mp h).1).2
    · cases present
  have hValid : validKey key = true := by rwa [validKey_normalizeKey] at hValidNorm
  simp [lookup, matchKey, hValid, present]

/-- What a lookup returns is an entry of the requested version, and its
normalized key is the normalized requested key or starts with a non-empty
normalized restore key. In the second case no entry whose key starts with that
restore key is preferred to it. A lookup never crosses versions and never
returns a key the request did not name. -/
theorem lookup_sound {contents : Contents} {tree : Node} (canon : Canonical tree)
    {stamp : Bytes → Nat} {version key found archive : Bytes} {restoreKeys : List Bytes}
    (hit : lookup contents tree stamp version key restoreKeys = some (found, archive)) :
    project contents tree version found = some archive ∧
      (found = normalizeKey key ∨ ∃ stem ∈ restoreKeys, stem ≠ [] ∧
        normalizeKey stem <+: normalizeKey found ∧
        ∀ other, normalizeKey stem <+: normalizeKey other →
          (project contents tree version other).isSome = true →
          beats stamp other found = false) := by
  simp only [lookup, Option.bind_eq_some_iff, Option.map_eq_some_iff, Prod.mk.injEq] at hit
  obtain ⟨matched, settled, stored, present, rfl, rfl⟩ := hit
  refine ⟨present, ?_⟩
  unfold matchKey at settled
  split at settled
  · cases settled
  · split at settled
    · cases settled
      exact .inl rfl
    · obtain ⟨stem, listed, chosen⟩ := List.exists_of_findSome?_eq_some settled
      have hNotEmpty : stem.isEmpty = false := by
        cases hE : stem.isEmpty with
        | false => rfl
        | true => simp [candidates, hE, best] at chosen
      have hStemNe : stem ≠ [] := by
        intro hNil; subst hNil; simp at hNotEmpty
      have member := best_mem chosen
      simp only [candidates, hNotEmpty, Bool.false_eq_true, ↓reduceIte, List.mem_filter,
        List.isPrefixOf_iff_prefix] at member
      refine .inr ⟨stem, listed, hStemNe, member.2, fun other starts exists_ => ?_⟩
      refine best_newest chosen other ?_
      simp only [candidates, hNotEmpty, Bool.false_eq_true, ↓reduceIte, List.mem_filter,
        List.isPrefixOf_iff_prefix]
      exact ⟨(mem_keys canon version other).mpr exists_, starts⟩

/-- Prefix matching is on normalized keys. When the requested key is valid and
has no entry, a non-empty restore key finds an entry exactly when some entry's
normalized key starts with the normalized restore key. How the keys are escaped
and split into names plays no part. -/
theorem lookup_restores {contents : Contents} {tree : Node} (canon : Canonical tree)
    (stamp : Bytes → Nat) {version key : Bytes} (stem : Bytes)
    (validK : validKey key = true) (nonemptyStem : stem ≠ [])
    (absent : project contents tree version (normalizeKey key) = none) :
    (lookup contents tree stamp version key [stem]).isSome = true ↔
      ∃ other, normalizeKey stem <+: normalizeKey other ∧
        (project contents tree version other).isSome = true := by
  have hNotEmpty : stem.isEmpty = false := by
    cases stem with
    | nil => exact absurd rfl nonemptyStem
    | cons _ _ => rfl
  constructor
  · intro found
    cases hit : lookup contents tree stamp version key [stem] with
    | none => simp [hit] at found
    | some result =>
      obtain ⟨other, archive⟩ := result
      obtain ⟨present, exact | ⟨restoreKey, listed, _, starts, _⟩⟩ := lookup_sound canon hit
      · rw [exact, absent] at present
        cases present
      · simp only [List.mem_singleton] at listed
        subst listed
        exact ⟨other, starts, by simp [present]⟩
  · rintro ⟨other, starts, present⟩
    have member : other ∈ candidates (keys contents tree version) stem := by
      simp only [candidates, hNotEmpty, Bool.false_eq_true, ↓reduceIte, List.mem_filter,
        List.isPrefixOf_iff_prefix]
      exact ⟨(mem_keys canon version other).mpr present, starts⟩
    cases chosen : best stamp (candidates (keys contents tree version) stem) with
    | none =>
      rw [best_none chosen] at member
      cases member
    | some winner =>
      have hWinMem := best_mem chosen
      simp only [candidates, hNotEmpty, Bool.false_eq_true, ↓reduceIte, List.mem_filter] at hWinMem
      have stored := (mem_keys canon version winner).mp hWinMem.1
      cases archive : project contents tree version winner with
      | none => simp [archive] at stored
      | some bytes => simp [lookup, matchKey, validK, absent, restore, chosen, archive]

/-- A lookup reads the tree only through the version's directory. Two trees
with the same directory for a version answer every lookup of that version
alike, so the answer is a function of that directory, the stamps, and the
request. -/
theorem lookup_local {contents : Contents} {first second : Node} {version : Bytes}
    (same : dirAt first [version] = dirAt second [version]) (stamp : Bytes → Nat)
    (key : Bytes) (restoreKeys : List Bytes) :
    lookup contents first stamp version key restoreKeys =
      lookup contents second stamp version key restoreKeys := by
  have entries : ∀ other, project contents first version other =
      project contents second version other := by
    intro other
    simp only [project, ← fileAt_entry, same]
  have listed : keys contents first version = keys contents second version := by
    simp only [keys, same]
  simp only [lookup, matchKey, entries, listed]

/-- Removing entries does not change a lookup's answer while the answer's own
entry stays. `old` and `new` are the trees before and after; every entry of
`new` is an entry of `old` with the same archive and the same stamp. This is
what a retention commit does, so a lookup that hit before it and whose entry
survived hits the same entry after it. -/
theorem lookup_survives {contents : Contents} {old new : Node} (canonOld : Canonical old)
    (canonNew : Canonical new) {version : Bytes} {stampOld stampNew : Bytes → Nat}
    (kept : ∀ other, (project contents new version other).isSome = true →
      project contents new version other = project contents old version other)
    (same : ∀ other, (project contents new version other).isSome = true →
      stampNew other = stampOld other)
    {key found archive : Bytes} {restoreKeys : List Bytes}
    (hit : lookup contents old stampOld version key restoreKeys = some (found, archive))
    (survives : (project contents new version found).isSome = true) :
    lookup contents new stampNew version key restoreKeys = some (found, archive) := by
  simp only [lookup, Option.bind_eq_some_iff, Option.map_eq_some_iff, Prod.mk.injEq] at hit
  obtain ⟨matched, settled, stored, present, rfl, rfl⟩ := hit
  have stays : project contents new version matched = some stored := by
    rw [kept matched survives, present]
  have settledNew : matchKey contents new stampNew version key restoreKeys = some matched := by
    unfold matchKey at settled ⊢
    split at settled
    · cases settled
    · next hValid =>
      simp only [hValid]
      split at settled
      · cases settled
        simp [survives]
      · next absent =>
        have absentNew : ¬ (project contents new version (normalizeKey key)).isSome = true :=
          fun there => absent (by rw [← kept (normalizeKey key) there]; exact there)
        simp only [absentNew]
        refine restore_shrink (fun other listed => ?_) (fun other listed => ?_) settled
          ((mem_keys canonNew version matched).mpr survives)
        · have there := (mem_keys canonNew version other).mp listed
          exact (mem_keys canonOld version other).mpr (by rw [← kept other there]; exact there)
        · exact same other ((mem_keys canonNew version other).mp listed)
  simp [lookup, settledNew, stays]

/-! ## Scope -/

/-- The tree at the head of each ref. -/
abbrev Heads := Path → Node

/-- One attempted write: the ref it is aimed at, the proof of possession
sent with it, and the write. -/
structure Attempt where
  /-- The ref the write would commit to. -/
  ref : Path
  /-- The request's signature. -/
  possession : Authz.Signature
  /-- The write. -/
  op : Op

/-- What an attempt does. `allowed ref possession` is the authorization
decision for a commit to `ref`. A write lands on the ref it was authorized
for and on no other; a refused or unauthorized write changes nothing. -/
def attempt (contents : Contents) (allowed : Path → Authz.Signature → Bool) (heads : Heads)
    (write : Attempt) : Heads :=
  if allowed write.ref write.possession then
    match apply contents write.op (heads write.ref) with
    | .ok tree => fun ref => if ref = write.ref then tree else heads ref
    | .error _ => heads
  else heads

/-- Writes that are never authorized on the baseline leave the baseline's
tree, and so every lookup on it, exactly as they were. -/
theorem baseline_isolated (contents : Contents) {allowed : Path → Authz.Signature → Bool}
    {baseline : Path} (denied : ∀ possession, allowed baseline possession = false)
    (writes : List Attempt) (heads : Heads) :
    (writes.foldl (attempt contents allowed) heads) baseline = heads baseline := by
  induction writes generalizing heads with
  | nil => rfl
  | cons write rest ih =>
    rw [List.foldl_cons, ih]
    unfold attempt
    split
    · next permitted =>
      have elsewhere : baseline ≠ write.ref := fun same => by
        rw [← same, denied] at permitted
        cases permitted
      cases apply contents write.op (heads write.ref) with
      | ok tree => simp [elsewhere]
      | error refusal => rfl
    · rfl

/-- Scope isolation for a job. A job holds a token cut down to "fork the
baseline, commit to my branch". Whatever writes it attempts, on whatever
refs, the baseline's tree is unchanged, so a lookup on the baseline returns
what it returned before: the job cannot plant an entry for the baseline to
restore. -/
theorem job_cannot_poison_baseline (contents : Contents) {scheme : Authz.Scheme}
    {issuers : List Authz.Key} {now : Nat} {epochs : Domains.Domain → Path → Nat}
    (token : Authz.Token) {domain : Domains.Domain} {baseline branch : Path}
    (distinct : baseline ≠ branch) (deadline : Nat) (holder : Authz.Key)
    (signature : Authz.Signature) (writes : List Attempt) (heads : Heads)
    (stamp : Bytes → Nat) (version key : Bytes) (restoreKeys : List Bytes) :
    let allowed := fun ref possession =>
      Authz.authorize scheme issuers now epochs
        (token.append (Authz.jobBlock domain baseline branch deadline holder) signature)
        ⟨domain, some ref, .commit⟩ possession
    lookup contents ((writes.foldl (attempt contents allowed) heads) baseline) stamp version
        key restoreKeys =
      lookup contents (heads baseline) stamp version key restoreKeys := by
  intro allowed
  rw [baseline_isolated contents (fun possession =>
    Authz.job_cannot_advance_baseline token distinct deadline holder signature rfl possession)]

end Terrane.Cache.Actions
