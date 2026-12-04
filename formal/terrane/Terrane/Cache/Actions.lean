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
lowercase hexadecimal digits. The names below it are the key's path
(`Terrane.Cache.Actions.Key`): the key escaped, cut into pieces of 200
bytes, the last piece ending in `.`. A key is any 1 to 512 bytes; most keys
are one name.

## Writes

A save is staged outside the tree. `reserve` opens an `Upload` for a
`(version, key)` that does not exist; `Upload.append` adds the next chunk;
`Upload.commit` checks the total size the client states and yields
`Op.commit`, the one write the tree sees. Nothing is visible to a lookup
before the commit. A key that exists is never overwritten: the commit of a
second upload for the same `(version, key)` is refused, so two jobs racing to
save one key leave the first archive in place. `Op.evict` removes an entry;
it is the service's delete call and the retention job's step. It leaves the
directories of a long key's path in place; an empty directory is no entry.

## Lookup

`lookup version key restoreKeys` returns the entry `(version, key)` when it
exists. Otherwise it takes the restore keys in the order given; for each, the
candidates are the entries of that version whose key starts with the restore
key, and the first restore key with a candidate decides. Matching compares
keys, as the client wrote them, recovered from the paths with `decodeKey`
(`keys`). It never compares names.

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
  /-- The key is empty or longer than 512 bytes. -/
  | invalidKey
  /-- The key already has an archive for this version. -/
  | alreadyExists
  /-- There is no such entry to remove. -/
  | notFound
  deriving DecidableEq, Repr

/-- The service's own rules. A commit adds an entry that does not exist; it
never replaces one. An eviction removes an entry that exists. -/
def step : Op → Caches → Except Error Caches
  | .commit version key archive, caches =>
    if validHash version then
      if validKey key then
        match caches version key with
        | some _ => .error .alreadyExists
        | none => .ok fun v k => if v = version ∧ k = key then some archive else caches v k
      else .error .invalidKey
    else .error .invalidVersion
  | .evict version key, caches =>
    match caches version key with
    | some _ => .ok fun v k => if v = version ∧ k = key then none else caches v k
    | none => .error .notFound

/-- The path of an entry's archive in the tree. -/
def entryPath (version key : Bytes) : Path :=
  version :: keyPath key

/-- What a client sees of a tree: for each version and key, the readable
file at the key's path below the version's directory. Other top-level
entries, such as `.terrane`, are not cache entries. -/
def project (contents : Contents) (tree : Node) : Caches :=
  fun version key =>
    if validHash version && validKey key then fileAt contents tree (entryPath version key)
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
    match project contents tree version key with
    | some _ => .ok (unplace (entryPath version key) tree)
    | none => .error .notFound

/-- The GitHub Actions cache as a surface. It presents every canonical
tree. -/
def surface (contents : Contents) : Surface Caches Op Error where
  project := project contents
  apply := apply contents
  WellFormed := Canonical
  step := step

/-- Two entries' paths: if one is a prefix of the other, they are the same
entry. A write to one entry therefore reaches no other. -/
theorem entryPath_prefix {version key otherVersion otherKey : Bytes}
    (starts : entryPath version key <+: entryPath otherVersion otherKey) :
    version = otherVersion ∧ key = otherKey :=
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
        simp only [project, valid, validK, Bool.and_self, ite_true]
        cases fileAt contents tree (entryPath version key) with
        | some _ => rfl
        | none =>
          simp only [Except.map, Except.ok.injEq]
          funext v k
          by_cases same : v = version ∧ k = key
          · obtain ⟨rfl, rfl⟩ := same
            simp [project, valid, validK, fileAt, lookup_place, bytesOf_file]
          · have apart : ¬ entryPath version key <+: entryPath v k := fun starts =>
              same ⟨(entryPath_prefix starts).1.symm, (entryPath_prefix starts).2.symm⟩
            have apart' : ¬ entryPath v k <+: entryPath version key := fun starts =>
              same (entryPath_prefix starts)
            simp only [project, fileAt, lookup_place_other _ _ apart apart', same, ite_false]
      · rfl
    · rfl
  | evict version key =>
    simp only [apply, step]
    cases project contents tree version key with
    | none => rfl
    | some _ =>
      simp only [Except.map, Except.ok.injEq]
      funext v k
      by_cases same : v = version ∧ k = key
      · obtain ⟨rfl, rfl⟩ := same
        simp [project, fileAt, lookup_unplace, entryPath, bytesOf]
      · have apart : ¬ entryPath version key <+: entryPath v k := fun starts =>
          same ⟨(entryPath_prefix starts).1.symm, (entryPath_prefix starts).2.symm⟩
        have apart' : ¬ entryPath v k <+: entryPath version key := fun starts =>
          same (entryPath_prefix starts)
        simp only [project, fileAt, lookup_unplace_other _ apart apart', same, ite_false]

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
          · exact keyPath_valid validK name inKey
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

/-- The first commit of a key decides its content: the entry reads back, and
a second commit of the same version and key is refused. -/
theorem commit_first_wins {version key archive : Bytes} {caches caches' : Caches}
    (stepped : step (.commit version key archive) caches = .ok caches') (second : Bytes) :
    caches' version key = some archive ∧
      step (.commit version key second) caches' = .error .alreadyExists := by
  simp only [step] at stepped
  split at stepped
  · next valid =>
    split at stepped
    · next validK =>
      split at stepped
      · cases stepped
      · cases stepped
        simp [step, valid, validK]
    · cases stepped
  · cases stepped

/-- An entry changes only by its own eviction. -/
theorem entry_stable {op : Op} {caches caches' : Caches} {version key archive : Bytes}
    (present : caches version key = some archive) (stepped : step op caches = .ok caches')
    (kept : op ≠ .evict version key) : caches' version key = some archive := by
  cases op with
  | commit v k other =>
    simp only [step] at stepped
    split at stepped
    · split at stepped
      · split at stepped
        · cases stepped
        · next absent =>
          cases stepped
          by_cases same : version = v ∧ key = k
          · rw [same.1, same.2, absent] at present
            cases present
          · simp [same, present]
      · cases stepped
    · cases stepped
  | evict v k =>
    simp only [step] at stepped
    split at stepped
    · cases stepped
      have other : ¬ (version = v ∧ key = k) := fun same => kept (by rw [same.1, same.2])
      simp [other, present]
    · cases stepped

/-! ## Staging -/

/-- An upload in progress: the key it was reserved for and the bytes received
so far. It lives in the gateway's staging area, not in the tree. -/
structure Upload where
  /-- The version the upload was reserved under. -/
  version : Bytes
  /-- The key the upload was reserved for. -/
  key : Bytes
  /-- The bytes received so far, in order. -/
  received : Bytes

/-- Opens an upload. Refused when the names are invalid or the entry already
exists, so a client that would lose the race does not upload at all. -/
def reserve (caches : Caches) (version key : Bytes) : Except Error Upload :=
  if validHash version then
    if validKey key then
      match caches version key with
      | some _ => .error .alreadyExists
      | none => .ok ⟨version, key, []⟩
    else .error .invalidKey
  else .error .invalidVersion

/-- Adds a chunk that starts at `offset`. A chunk that does not start where
the bytes received so far end is refused, and the upload is unchanged. -/
def Upload.append (upload : Upload) (offset : Nat) (chunk : Bytes) : Option Upload :=
  if offset = upload.received.length then some { upload with received := upload.received ++ chunk }
  else none

/-- Completes an upload: the write that binds it, when the client's stated
size is the size received. -/
def Upload.commit (upload : Upload) (size : Nat) : Option Op :=
  if upload.received.length = size then some (.commit upload.version upload.key upload.received)
  else none

/-! ## Enumerating a version -/

/-- The keys of a version: every readable file within `maxNames` names below
the version's directory whose path is some valid key's path, as that key. A
file at any other path is not an entry. -/
def keys (contents : Contents) (tree : Node) (version : Bytes) : List Bytes :=
  if validHash version then
    (files contents maxNames (.dir (dirAt tree [version]))).filterMap fun found =>
      (decodeKey found.1).filter fun key => validKey key && decide (keyPath key = found.1)
  else []

/-- An entry's archive is read below the version's directory. -/
theorem fileAt_entry (contents : Contents) (tree : Node) (version key : Bytes) :
    fileAt contents (.dir (dirAt tree [version])) (keyPath key) =
      fileAt contents tree (entryPath version key) := by
  cases names : keyPath key with
  | nil => exact absurd names (keyPath_ne_nil key)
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
    · rintro ⟨⟨path, archive⟩, listed, _, validK, same⟩
      have read := fileAt_of_mem_files (canonical_dirAt canon [version]) listed
      simp only at same
      rw [← same, fileAt_entry] at read
      simp [validK, read]
    · intro present
      cases validK : validKey key with
      | false => simp [validK] at present
      | true =>
        simp only [validK, ite_true] at present
        cases read : fileAt contents tree (entryPath version key) with
        | none => simp [read] at present
        | some archive =>
          rw [← fileAt_entry] at read
          exact ⟨(keyPath key, archive),
            mem_files_of_fileAt read (keyPath_ne_nil key) (keyPath_length validK),
            decodeKey_keyPath key, rfl, rfl⟩

/-! ## Lookup -/

/-- The key a lookup settles on: the requested key when it exists, else what
the restore keys settle on. -/
def matchKey (contents : Contents) (tree : Node) (stamp : Bytes → Nat) (version key : Bytes)
    (restoreKeys : List Bytes) : Option Bytes :=
  if (project contents tree version key).isSome then some key
  else restore stamp (keys contents tree version) restoreKeys

/-- The lookup: the matched key and its archive, or a miss. `stamp` gives
each key of the version its written time. -/
def lookup (contents : Contents) (tree : Node) (stamp : Bytes → Nat) (version key : Bytes)
    (restoreKeys : List Bytes) : Option (Bytes × Bytes) :=
  (matchKey contents tree stamp version key restoreKeys).bind fun found =>
    (project contents tree version found).map fun archive => (found, archive)

/-- An exact match always wins, whatever the restore keys and stamps. -/
theorem lookup_exact {contents : Contents} {tree : Node} {version key archive : Bytes}
    (stamp : Bytes → Nat) (restoreKeys : List Bytes)
    (present : project contents tree version key = some archive) :
    lookup contents tree stamp version key restoreKeys = some (key, archive) := by
  simp [lookup, matchKey, present]

/-- What a lookup returns is an entry of the requested version, and its key
is the requested key or starts with one of the restore keys. In the second
case no entry whose key starts with that restore key is preferred to it. A
lookup never crosses versions and never returns a key the request did not
name. -/
theorem lookup_sound {contents : Contents} {tree : Node} (canon : Canonical tree)
    {stamp : Bytes → Nat} {version key found archive : Bytes} {restoreKeys : List Bytes}
    (hit : lookup contents tree stamp version key restoreKeys = some (found, archive)) :
    project contents tree version found = some archive ∧
      (found = key ∨ ∃ stem ∈ restoreKeys, stem <+: found ∧
        ∀ other, stem <+: other → (project contents tree version other).isSome = true →
          beats stamp other found = false) := by
  simp only [lookup, Option.bind_eq_some_iff, Option.map_eq_some_iff, Prod.mk.injEq] at hit
  obtain ⟨matched, settled, stored, present, rfl, rfl⟩ := hit
  refine ⟨present, ?_⟩
  unfold matchKey at settled
  split at settled
  · cases settled
    exact .inl rfl
  · obtain ⟨stem, listed, chosen⟩ := List.exists_of_findSome?_eq_some settled
    have member := best_mem chosen
    simp only [candidates, List.mem_filter, List.isPrefixOf_iff_prefix] at member
    refine .inr ⟨stem, listed, member.2, fun other starts exists_ => ?_⟩
    refine best_newest chosen other ?_
    simp only [candidates, List.mem_filter, List.isPrefixOf_iff_prefix]
    exact ⟨(mem_keys canon version other).mpr exists_, starts⟩

/-- Prefix matching is on keys. When the requested key has no entry, a
restore key finds an entry exactly when some entry's key starts with it. How
the keys are escaped and split into names plays no part. -/
theorem lookup_restores {contents : Contents} {tree : Node} (canon : Canonical tree)
    (stamp : Bytes → Nat) {version key : Bytes} (stem : Bytes)
    (absent : project contents tree version key = none) :
    (lookup contents tree stamp version key [stem]).isSome = true ↔
      ∃ other, stem <+: other ∧ (project contents tree version other).isSome = true := by
  constructor
  · intro found
    cases hit : lookup contents tree stamp version key [stem] with
    | none => simp [hit] at found
    | some result =>
      obtain ⟨other, archive⟩ := result
      obtain ⟨present, exact | ⟨restoreKey, listed, starts, _⟩⟩ := lookup_sound canon hit
      · rw [exact, absent] at present
        cases present
      · simp only [List.mem_singleton] at listed
        subst listed
        exact ⟨other, starts, by simp [present]⟩
  · rintro ⟨other, starts, present⟩
    have member : other ∈ candidates (keys contents tree version) stem := by
      simp only [candidates, List.mem_filter, List.isPrefixOf_iff_prefix]
      exact ⟨(mem_keys canon version other).mpr present, starts⟩
    cases chosen : best stamp (candidates (keys contents tree version) stem) with
    | none =>
      rw [best_none chosen] at member
      cases member
    | some winner =>
      have listed := (List.mem_filter.mp (best_mem chosen)).1
      have stored := (mem_keys canon version winner).mp listed
      cases archive : project contents tree version winner with
      | none => simp [archive] at stored
      | some bytes => simp [lookup, matchKey, absent, restore, chosen, archive]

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
      simp [survives]
    · next absent =>
      have absentNew : ¬ (project contents new version key).isSome = true := fun there =>
        absent (by rw [← kept key there]; exact there)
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
