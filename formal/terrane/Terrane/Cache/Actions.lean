import Terrane.Cache.Reapi

/-!
# The GitHub Actions cache

A workflow job saves a directory under a key and a later job restores it. The
cache service that the `actions/cache` client talks to has three write calls
(reserve, upload, commit) and one lookup. The gateway serves it from one
tree.

## Layout

```text
<version>/<key>    one saved archive
```

`version` is the client's digest of the paths and compression it used: 64
lowercase hexadecimal digits. `key` is the cache key. A key is stored as one
entry name, so the gateway refuses a key that is not a valid name: longer
than 255 bytes, or holding `/` or NUL.

## Writes

A save is staged outside the tree. `reserve` opens an `Upload` for a
`(version, key)` that does not exist; `Upload.append` adds the next chunk;
`Upload.commit` checks the total size the client states and yields
`Op.commit`, the one write the tree sees. Nothing is visible to a lookup
before the commit. A key that exists is never overwritten: the commit of a
second upload for the same `(version, key)` is refused, so two jobs racing to
save one key leave the first archive in place. `Op.evict` removes an entry;
it is the service's delete call and the retention job's step.

## Lookup

`lookup version key restoreKeys` returns the entry `(version, key)` when it
exists. Otherwise it takes the restore keys in the order given; for each, the
candidates are the entries of that version whose key starts with the restore
key, and the first restore key with a candidate decides.

Among candidates the most recently written wins. A tree holds no times, so
recency comes from history: `writtenAt key` is the position, counted along
the first-parent history of the ref being read, of the commit that added the
entry. The greater position wins. Two entries added by one commit have equal
positions, and then the lesser key in byte order wins (`beats`). The gateway
computes `writtenAt` with blame over the version directory.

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
* `best_mem`, `best_newest`, `best_none`: the chosen candidate is a
  candidate, no candidate beats it, and there is a choice whenever there is a
  candidate.
* `lookup_exact`: an exact match always wins.
* `lookup_sound`: a result is an entry of the requested version whose key is
  the requested key or starts with a restore key.
* `lookup_local`: a lookup depends on the tree only through the version's
  directory, so it is a function of that directory, the positions, and the
  request.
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
  /-- The key is not a valid entry name. -/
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
      if validName key then
        match caches version key with
        | some _ => .error .alreadyExists
        | none => .ok fun v k => if v = version ∧ k = key then some archive else caches v k
      else .error .invalidKey
    else .error .invalidVersion
  | .evict version key, caches =>
    match caches version key with
    | some _ => .ok fun v k => if v = version ∧ k = key then none else caches v k
    | none => .error .notFound

/-- What a client sees of a tree: the readable files one level below each
directory whose name is a version. Other top-level entries, such as
`.terrane`, are not cache entries. -/
def project (contents : Contents) (tree : Node) : Caches :=
  fun version key => if validHash version then fileAt contents tree [version, key] else none

/-- What a write does to the tree. -/
def apply (contents : Contents) : Op → Node → Except Error Node
  | .commit version key archive, tree =>
    if validHash version then
      if validName key then
        match fileAt contents tree [version, key] with
        | some _ => .error .alreadyExists
        | none => .ok (setEntry tree version key (contents.file archive))
      else .error .invalidKey
    else .error .invalidVersion
  | .evict version key, tree =>
    match project contents tree version key with
    | some _ => .ok (dropEntry tree version key)
    | none => .error .notFound

/-- The GitHub Actions cache as a surface. It presents every canonical
tree. -/
def surface (contents : Contents) : Surface Caches Op Error where
  project := project contents
  apply := apply contents
  WellFormed := Canonical
  step := step

/-- A write to the tree shows a client what the service's rules say. -/
theorem simulates (contents : Contents) (op : Op) (tree : Node) :
    (apply contents op tree).map (project contents) = step op (project contents tree) := by
  cases op with
  | commit version key archive =>
    simp only [apply, step]
    split
    · next valid =>
      split
      · simp only [project, valid, ite_true]
        cases fileAt contents tree [version, key] with
        | some _ => rfl
        | none =>
          simp only [Except.map, Except.ok.injEq]
          funext v k
          simp only [project, fileAt_setEntry]
          by_cases same : v = version ∧ k = key
          · simp [same, valid]
          · simp [same]
      · rfl
    · rfl
  | evict version key =>
    simp only [apply, step]
    cases project contents tree version key with
    | none => rfl
    | some _ =>
      simp only [Except.map, Except.ok.injEq]
      funext v k
      simp only [project, fileAt_dropEntry]
      by_cases same : v = version ∧ k = key <;> simp [same]

/-- An accepted write keeps the tree canonical. -/
theorem apply_canonical {contents : Contents} {op : Op} {tree tree' : Node} (canon : Canonical tree)
    (applied : apply contents op tree = .ok tree') : Canonical tree' := by
  cases op with
  | commit version key archive =>
    simp only [apply] at applied
    split at applied
    · next valid =>
      split at applied
      · next validKey =>
        split at applied
        · cases applied
        · cases applied
          exact canonical_setEntry canon (validName_of_validHash valid) validKey (.file _ _ _)
      · cases applied
    · cases applied
  | evict version key =>
    simp only [apply, project] at applied
    split at applied
    · next archive found =>
      cases applied
      have valid : validHash version = true := by
        cases isValid : validHash version with
        | true => rfl
        | false => simp [isValid] at found
      exact canonical_dropEntry key canon (validName_of_validHash valid)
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
    · next validKey =>
      split at stepped
      · cases stepped
      · cases stepped
        simp [step, valid, validKey]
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
    if validName key then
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

/-- The keys of a version, in byte order. -/
def keys (contents : Contents) (tree : Node) (version : Bytes) : List Bytes :=
  if validHash version then
    (dirAt tree [version]).filterMap fun entry =>
      (bytesOf contents (some entry.2)).map fun _ => entry.1
  else []

/-- The enumerated keys are exactly the version's entries. -/
theorem mem_keys {contents : Contents} {tree : Node} (canon : Canonical tree) (version key : Bytes) :
    key ∈ keys contents tree version ↔ (project contents tree version key).isSome = true := by
  have located : Tree.find key (dirAt tree [version]) = Tree.lookup tree [version, key] :=
    find_dirAt tree [version] key
  unfold keys project
  cases valid : validHash version with
  | false => simp
  | true =>
    simp only [ite_true, List.mem_filterMap, Option.map_eq_some_iff, fileAt, ← located]
    constructor
    · rintro ⟨⟨name, node⟩, mem, archive, readable, rfl⟩
      rw [Tree.find_of_mem (canonical_dirAt canon [version]).sorted mem, readable]
      rfl
    · intro present
      cases entry : Tree.find key (dirAt tree [version]) with
      | none => simp [entry, bytesOf] at present
      | some node =>
        rw [entry] at present
        cases readable : bytesOf contents (some node) with
        | none => simp [readable] at present
        | some archive => exact ⟨(key, node), Tree.mem_of_find entry, archive, readable, rfl⟩

/-! ## Choosing among candidates -/

/-- Whether candidate `a` is preferred to candidate `b`: it was written by a
later commit, or by the same commit and its key is the lesser. -/
def beats (writtenAt : Bytes → Nat) (a b : Bytes) : Bool :=
  decide (writtenAt b < writtenAt a) || (decide (writtenAt a = writtenAt b) && decide (a < b))

/-- The preferred candidate of a list. -/
def best (writtenAt : Bytes → Nat) : List Bytes → Option Bytes
  | [] => none
  | key :: rest =>
    match best writtenAt rest with
    | none => some key
    | some other => if beats writtenAt other key then some other else some key

/-- The candidates for a restore key: the keys that start with it. -/
def candidates (keys : List Bytes) (stem : Bytes) : List Bytes :=
  keys.filter fun key => stem.isPrefixOf key

/-- Preference is transitive. -/
theorem beats_trans {writtenAt : Bytes → Nat} {a b c : Bytes} (first : beats writtenAt a b = true)
    (second : beats writtenAt b c = true) : beats writtenAt a c = true := by
  simp only [beats, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at first second ⊢
  rcases first with later | ⟨same, less⟩
  · rcases second with later' | ⟨same', _⟩
    · exact .inl (by omega)
    · exact .inl (by omega)
  · rcases second with later' | ⟨same', less'⟩
    · exact .inl (by omega)
    · exact .inr ⟨by omega, List.lt_trans less less'⟩

/-- No candidate is preferred to itself. -/
theorem beats_irrefl (writtenAt : Bytes → Nat) (a : Bytes) : beats writtenAt a a = false := by
  simp [beats, List.lt_irrefl]

/-- Of two different candidates, one is preferred to the other. -/
theorem beats_total (writtenAt : Bytes → Nat) (a b : Bytes) :
    beats writtenAt a b = true ∨ a = b ∨ beats writtenAt b a = true := by
  simp only [beats, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq]
  rcases Nat.lt_trichotomy (writtenAt a) (writtenAt b) with lt | eq | gt
  · exact .inr (.inr (.inl lt))
  · by_cases less : a < b
    · exact .inl (.inr ⟨eq, less⟩)
    · by_cases same : a = b
      · exact .inr (.inl same)
      · refine .inr (.inr (.inr ⟨eq.symm, ?_⟩))
        rcases List.le_iff_lt_or_eq.mp (List.not_lt.mp less) with lt | eq'
        · exact lt
        · exact absurd eq'.symm same
  · exact .inl (.inl gt)

/-- There is a choice whenever there is a candidate. -/
theorem best_none {writtenAt : Bytes → Nat} {keys : List Bytes}
    (nothing : best writtenAt keys = none) : keys = [] := by
  cases keys with
  | nil => rfl
  | cons key rest =>
    simp only [best] at nothing
    split at nothing
    · cases nothing
    · split at nothing <;> cases nothing

/-- The choice is one of the candidates. -/
theorem best_mem {writtenAt : Bytes → Nat} {keys : List Bytes} {found : Bytes}
    (chosen : best writtenAt keys = some found) : found ∈ keys := by
  induction keys generalizing found with
  | nil => cases chosen
  | cons key rest ih =>
    simp only [best] at chosen
    split at chosen
    · cases chosen
      exact List.mem_cons_self
    · next other inner =>
      split at chosen
      · cases chosen
        exact List.mem_cons_of_mem _ (ih inner)
      · cases chosen
        exact List.mem_cons_self

/-- No candidate is preferred to the choice: none was written by a later
commit, and none written by the same commit has a lesser key. -/
theorem best_newest {writtenAt : Bytes → Nat} {keys : List Bytes} {found : Bytes}
    (chosen : best writtenAt keys = some found) :
    ∀ other ∈ keys, beats writtenAt other found = false := by
  induction keys generalizing found with
  | nil => cases chosen
  | cons key rest ih =>
    simp only [best] at chosen
    intro other mem
    split at chosen
    · next inner =>
      rw [← Option.some.inj chosen]
      rcases List.mem_cons.mp mem with same | inRest
      · rw [same]
        exact beats_irrefl writtenAt key
      · rw [best_none inner] at inRest
        cases inRest
    · next winner inner =>
      have none := ih inner other
      split at chosen
      · next wins =>
        rw [← Option.some.inj chosen]
        rcases List.mem_cons.mp mem with same | inRest
        · rw [same]
          cases back : beats writtenAt key winner with
          | false => rfl
          | true =>
            have loop := beats_trans wins back
            rw [beats_irrefl] at loop
            cases loop
        · exact none inRest
      · next loses =>
        rw [← Option.some.inj chosen]
        rcases List.mem_cons.mp mem with same | inRest
        · rw [same]
          exact beats_irrefl writtenAt key
        · cases over : beats writtenAt other key with
          | false => rfl
          | true =>
            rcases beats_total writtenAt winner other with ahead | same | behind
            · rw [beats_trans ahead over] at loses
              exact absurd rfl loses
            · rw [← same] at over
              rw [over] at loses
              exact absurd rfl loses
            · rw [behind] at none
              exact absurd (none inRest) (by simp)

/-! ## Lookup -/

/-- The key a lookup settles on: the requested key when it exists, else the
preferred candidate of the first restore key that has one. -/
def matchKey (contents : Contents) (tree : Node) (writtenAt : Bytes → Nat) (version key : Bytes)
    (restoreKeys : List Bytes) : Option Bytes :=
  if (project contents tree version key).isSome then some key
  else restoreKeys.findSome? fun stem => best writtenAt (candidates (keys contents tree version) stem)

/-- The lookup: the matched key and its archive, or a miss. -/
def lookup (contents : Contents) (tree : Node) (writtenAt : Bytes → Nat) (version key : Bytes)
    (restoreKeys : List Bytes) : Option (Bytes × Bytes) :=
  (matchKey contents tree writtenAt version key restoreKeys).bind fun found =>
    (project contents tree version found).map fun archive => (found, archive)

/-- An exact match always wins, whatever the restore keys and positions. -/
theorem lookup_exact {contents : Contents} {tree : Node} {version key archive : Bytes}
    (writtenAt : Bytes → Nat) (restoreKeys : List Bytes)
    (present : project contents tree version key = some archive) :
    lookup contents tree writtenAt version key restoreKeys = some (key, archive) := by
  simp [lookup, matchKey, present]

/-- What a lookup returns is an entry of the requested version, and its key
is the requested key or starts with one of the restore keys. A lookup never
crosses versions and never returns a key the request did not name. -/
theorem lookup_sound {contents : Contents} {tree : Node} (canon : Canonical tree)
    {writtenAt : Bytes → Nat} {version key found archive : Bytes} {restoreKeys : List Bytes}
    (hit : lookup contents tree writtenAt version key restoreKeys = some (found, archive)) :
    project contents tree version found = some archive ∧
      (found = key ∨ ∃ stem ∈ restoreKeys, stem <+: found ∧
        ∀ other, stem <+: other → (project contents tree version other).isSome = true →
          beats writtenAt other found = false) := by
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

/-- A lookup reads the tree only through the version's directory. Two trees
with the same directory for a version answer every lookup of that version
alike, so the answer is a function of that directory, the positions, and the
request. -/
theorem lookup_local {contents : Contents} {first second : Node} {version : Bytes}
    (same : dirAt first [version] = dirAt second [version]) (writtenAt : Bytes → Nat)
    (key : Bytes) (restoreKeys : List Bytes) :
    lookup contents first writtenAt version key restoreKeys =
      lookup contents second writtenAt version key restoreKeys := by
  have entries : ∀ other, project contents first version other =
      project contents second version other := by
    intro other
    have firstAt := find_dirAt first [version] other
    have secondAt := find_dirAt second [version] other
    simp only [List.cons_append, List.nil_append] at firstAt secondAt
    simp only [project, fileAt, ← firstAt, ← secondAt, same]
  have listed : keys contents first version = keys contents second version := by
    simp only [keys, same]
  simp only [lookup, matchKey, entries, listed]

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
    (writtenAt : Bytes → Nat) (version key : Bytes) (restoreKeys : List Bytes) :
    let allowed := fun ref possession =>
      Authz.authorize scheme issuers now epochs
        (token.append (Authz.jobBlock domain baseline branch deadline holder) signature)
        ⟨domain, some ref, .commit⟩ possession
    lookup contents ((writes.foldl (attempt contents allowed) heads) baseline) writtenAt version
        key restoreKeys =
      lookup contents (heads baseline) writtenAt version key restoreKeys := by
  intro allowed
  rw [baseline_isolated contents (fun possession =>
    Authz.job_cannot_advance_baseline token distinct deadline holder signature rfl possession)]

end Terrane.Cache.Actions
