import Terrane.Base
import Terrane.Ident
import Terrane.Relation
import Terrane.Format.Layout
import Terrane.Format.Keys
import Terrane.Provenance.Router

/-!
# Tree jobs

A tree job applies a function to every key of a tree (for example every
entry of one directory) and can be stopped and resumed at any point. It is
how long computations over a large tree run on machines that may be killed.

The job is shaped by five decisions.

* The sorted key list is cut into `n` contiguous shards by position alone
  (`shards`). The cut is a function of the keys and `n`, so every worker
  computes the same shards without talking to the others, and a shard is
  described by its first and last key.
* A job pins one `baseCommit` (`PinnedJob`) and records that commit digest in
  every shard's durable `CursorRecord` stored under `ns = "jobs"`, key
  `<job>/<shard>` (and optionally mirrored on a per-shard ref
  `jobs/<job>/<shard>`). Workers compute their shard partition from the tree of
  `baseCommit` rather than re-reading a moving `TARGET` ref, so concurrent
  commits to `TARGET` never cause workers to observe divergent key lists
  (`pinnedJob_agree`).
* Each shard appends monotonic `CursorRecord` WAL entries under `ns = "jobs"`,
  key `<job>/<shard>`. A shard takes its keys in order. For each key it first
  makes the key's effect durable and then records the cursor, the count of
  keys fully processed, in a `CursorRecord`. The last key
  fully processed is the one just before the cursor. A worker records the
  cursor for a key before it starts the next key.
* A worker that starts, or restarts after a crash, reads the cursor and
  continues with the key at it. It does not know whether that key's effect
  was already made durable, so it processes the key again. This is why the
  per-key function must be idempotent, and it is all that is required of it.
* A finished shard is folded back into the target with the ordinary
  three-way merge, base being the pinned fork point. Shards touch different
  keys, so their folds do not conflict with each other, and changes made to
  the target meanwhile survive wherever the job wrote nothing.

## Cursor record format

Each shard's cursor record is stored as one canonical CBOR array
(`Terrane.Cbor`):

```text
cursorRecord = [job, shard, totalShards, baseCommit, cursor]
job          = text          valid UTF-8 protocol name (`validUtf8Name`)
shard        = uint          zero-based shard index (`< totalShards`)
totalShards  = uint          total shard count (`0 < totalShards < 2^64`)
baseCommit   = bytes (32)    pinned base commit digest
cursor       = uint          keys fully processed in this shard (`< 2^64`)
```

This module does not know what a tree is. The fold-back theorems take the
tree's per-key lookup and its merge as parameters and state the two merge
properties they use as the hypothesis `Respects`.

Theorems:

* `shards_length`, `shards_flatten`: `n` shards that, laid end to end, are
  the key list: every key is in exactly one shard, at its old position.
* `shards_sizes`, `shards_balanced`: every shard holds the key count over
  `n`, rounded down or up, so any two differ by at most one key.
* `shards_ordered`: for strictly ascending keys each shard is ascending and
  every key of an earlier shard is below every key of a later one, so shards
  are disjoint ranges.
* `plan_some`: the executable planner refuses zero shards and unsorted keys
  and otherwise answers with `shards`.
* `decodeCursor_encodeCursor`, `decodeCursor_eq_some_iff`,
  `encodeCursor_injective`: canonical CBOR cursor records round-trip uniquely.
* `pinnedJob_agree`, `pinnedJob_covers`: workers pinning the same base commit
  and shard count compute identical shard partitions covering the snapshot.
* `uninterrupted_run`: a run without crashes ends with every key processed
  once, in order.
* `resume_same`: with an idempotent function, every run that finishes, with
  any number of crashes anywhere, ends with the result of the uninterrupted
  run.
* `job_same`: the same for a whole job, whatever the interleaving of its
  shards.
* `fold_back`: one fold keeps the target's value at every key the shard did
  not touch and delivers the shard's value at every key the target did not
  change.
* `foldAll_preserves`: folding all shards, one after another, keeps the
  target's value at every key no shard touched.
* `foldAll_delivers`: for disjoint shards, folding all shards delivers each
  shard's changes at every key the target left at `base`, surviving all
  subsequent folds.
-/

namespace Terrane.Jobs

variable {κ ρ : Type}

/-! ## Shards -/

/-- Cuts a key list into `n` contiguous shards. The first shard takes the
remaining length divided by the remaining shard count, rounded up, and so on;
sizes therefore differ by at most one (`shards_balanced`), and when there are
fewer keys than shards the last shards are empty. -/
def shards : Nat → List κ → List (List κ)
  | 0, _ => []
  | n + 1, keys =>
    let size := (keys.length + n) / (n + 1)
    keys.take size :: shards n (keys.drop size)

/-- There are exactly `n` shards. -/
theorem shards_length : ∀ (n : Nat) (keys : List κ), (shards n keys).length = n
  | 0, _ => rfl
  | n + 1, keys => by simp [shards, shards_length n]

/-- The shards cover the keys: laid end to end they are the key list. Every
key is therefore in one shard, in its old place, and none is added. -/
theorem shards_flatten : ∀ (n : Nat) (keys : List κ), 0 < n → (shards n keys).flatten = keys
  | 1, keys, _ => by simp [shards]
  | n + 2, keys, _ => by
    rw [shards, List.flatten_cons, shards_flatten (n + 1) _ (Nat.succ_pos n),
      List.take_append_drop]

/-- For keys in strictly ascending order (any relation `below` that holds
between each key and every later key), each shard is ascending and every key
of an earlier shard is below every key of a later shard. Two shards never
share a key, and a shard is exactly the keys between its first and last. -/
theorem shards_ordered {below : κ → κ → Prop} (n : Nat) {keys : List κ}
    (ascending : keys.Pairwise below) :
    (∀ shard ∈ shards n keys, shard.Pairwise below) ∧
      (shards n keys).Pairwise fun earlier later => ∀ x ∈ earlier, ∀ y ∈ later, below x y := by
  cases n with
  | zero => exact ⟨fun _ mem => (nomatch mem), List.Pairwise.nil⟩
  | succ n =>
    rw [← shards_flatten (n + 1) keys (Nat.succ_pos n)] at ascending
    exact List.pairwise_flatten.mp ascending

/-- Every shard holds the key count divided by the shard count, rounded down
or up. In products, to avoid division: `n * size` is within `n` of the key
count on both sides. -/
theorem shards_sizes : ∀ (n : Nat) (keys : List κ), ∀ shard ∈ shards n keys,
    n * shard.length < keys.length + n ∧ keys.length < n * shard.length + n
  | 0, _, _, mem => nomatch mem
  | n + 1, keys, shard, mem => by
    -- `size` is the key count over `n + 1`, rounded up.
    have low : (n + 1) * ((keys.length + n) / (n + 1)) ≤ keys.length + n := Nat.mul_div_le _ _
    have high : keys.length + n < (n + 1) * ((keys.length + n) / (n + 1) + 1) :=
      Nat.lt_mul_div_succ _ (Nat.succ_pos n)
    rw [shards, List.mem_cons] at mem
    generalize (keys.length + n) / (n + 1) = size at low high mem
    rw [Nat.add_one_mul] at low
    rw [Nat.mul_add_one, Nat.add_one_mul] at high
    have fits : size ≤ keys.length := by
      refine Nat.le_of_not_lt fun over => ?_
      have grown := Nat.mul_le_mul_left n (show keys.length + 1 ≤ size from over)
      rw [Nat.mul_add_one] at grown
      omega
    rw [Nat.add_one_mul]
    rcases mem with rfl | later
    · rw [List.length_take, Nat.min_eq_left fits]
      omega
    · have ⟨above, below⟩ := shards_sizes n (keys.drop size) shard later
      rw [List.length_drop] at above below
      -- A later shard is no longer than the first and at most one shorter.
      have notLonger : shard.length < size + 1 :=
        Nat.lt_of_mul_lt_mul_left (a := n) (by rw [Nat.mul_add_one]; omega)
      have notShorter : size < shard.length + 2 :=
        Nat.lt_of_mul_lt_mul_left (a := n) (by rw [Nat.mul_add]; omega)
      omega

/-- The shards are balanced: any two differ in size by at most one. -/
theorem shards_balanced (n : Nat) (keys : List κ) {a b : List κ} (first : a ∈ shards n keys)
    (second : b ∈ shards n keys) : a.length ≤ b.length + 1 := by
  have ⟨above, _⟩ := shards_sizes n keys a first
  have ⟨_, below⟩ := shards_sizes n keys b second
  have close : a.length < b.length + 2 :=
    Nat.lt_of_mul_lt_mul_left (a := n) (by rw [Nat.mul_add]; omega)
  omega

/-- The keys a shard covers, as its first and last key; `none` for an empty
shard. -/
def bounds (shard : List κ) : Option (κ × κ) :=
  match shard.head?, shard.getLast? with
  | some first, some last => some (first, last)
  | _, _ => none

/-- Plans a job over byte-string keys: the shards, or `none` when `n` is zero
or the keys are not strictly ascending in unsigned byte order. -/
def plan (n : Nat) (keys : List Bytes) : Option (List (List Bytes)) :=
  if 0 < n ∧ keys.Pairwise (· < ·) then some (shards n keys) else none

/-- A plan is `shards` of a positive count over strictly ascending keys. -/
theorem plan_some {n : Nat} {keys : List Bytes} {parts : List (List Bytes)}
    (planned : plan n keys = some parts) :
    0 < n ∧ keys.Pairwise (· < ·) ∧ parts = shards n keys := by
  unfold plan at planned
  split at planned
  · next ok => exact ⟨ok.1, ok.2, (Option.some.inj planned).symm⟩
  · exact nomatch planned

/-! ## Running one shard -/

/-- What is durable about one shard, plus one bit the worker holds in memory. -/
structure Progress (ρ : Type) where
  /-- The recorded cursor: how many of the shard's keys are fully processed. -/
  cursor : Nat
  /-- Whether the running worker has processed the key at the cursor. This
  is the worker's memory, lost in a crash. -/
  applied : Bool
  /-- The shard's durable result so far. -/
  result : ρ

/-- A shard before any work, on the result `initial` it was forked with. -/
def start (initial : ρ) : Progress ρ := ⟨0, false, initial⟩

/-- The steps of a shard. `f key` is the per-key function, acting on the
result. -/
inductive Step (f : κ → ρ → ρ) (keys : List κ) : Progress ρ → Progress ρ → Prop where
  /-- Process the key at the cursor: its effect becomes durable. A worker
  may do this more than once for the same key. -/
  | process {p : Progress ρ} {key : κ} :
    keys[p.cursor]? = some key → Step f keys p ⟨p.cursor, true, f key p.result⟩
  /-- Record the cursor past a key this worker has processed. -/
  | record {p : Progress ρ} : p.applied = true → Step f keys p ⟨p.cursor + 1, false, p.result⟩
  /-- Crash and resume from the last recorded cursor: the result and the
  cursor stay, the worker's memory is gone. -/
  | crash {p : Progress ρ} : Step f keys p ⟨p.cursor, false, p.result⟩

/-- The result of processing every key once, in order. -/
def uninterrupted (f : κ → ρ → ρ) (keys : List κ) (initial : ρ) : ρ :=
  keys.foldl (fun result key => f key result) initial

/-- Processing a key twice in a row is the same as processing it once. -/
def Idempotent (f : κ → ρ → ρ) : Prop :=
  ∀ key result, f key (f key result) = f key result

theorem uninterrupted_take_succ (f : κ → ρ → ρ) {keys : List κ} (initial : ρ) {i : Nat} {key : κ}
    (at_i : keys[i]? = some key) :
    uninterrupted f (keys.take (i + 1)) initial = f key (uninterrupted f (keys.take i) initial) := by
  simp [uninterrupted, List.take_add_one, at_i, List.foldl_append]

/-- A run with no crash processes every key once and records the cursor at
the end of the shard. -/
theorem uninterrupted_run (f : κ → ρ → ρ) (keys : List κ) (initial : ρ) :
    Star (Step f keys) (start initial) ⟨keys.length, false, uninterrupted f keys initial⟩ := by
  have upTo : ∀ i, i ≤ keys.length →
      Star (Step f keys) (start initial) ⟨i, false, uninterrupted f (keys.take i) initial⟩ := by
    intro i
    induction i with
    | zero => exact fun _ => .refl _
    | succ i ih =>
      intro bound
      have at_i : keys[i]? = some keys[i] := List.getElem?_eq_getElem bound
      rw [uninterrupted_take_succ f initial at_i]
      exact .tail (.tail (ih (Nat.le_of_lt bound)) (.process at_i)) (.record rfl)
  simpa using upTo keys.length (Nat.le_refl _)

/-- The invariant of a shard: its result is that of the keys before the
cursor, or that plus the key at the cursor; and a worker that remembers
processing the key at the cursor is right. -/
def Consistent (f : κ → ρ → ρ) (keys : List κ) (initial : ρ) (p : Progress ρ) : Prop :=
  (p.applied = false ∧ p.result = uninterrupted f (keys.take p.cursor) initial) ∨
    ∃ key, keys[p.cursor]? = some key ∧
      p.result = f key (uninterrupted f (keys.take p.cursor) initial)

theorem Step.consistent {f : κ → ρ → ρ} {keys : List κ} {initial : ρ} {p q : Progress ρ}
    (idempotent : Idempotent f) (step : Step f keys p q) (before : Consistent f keys initial p) :
    Consistent f keys initial q := by
  cases step with
  | @process key at_cursor =>
    refine .inr ⟨key, at_cursor, ?_⟩
    rcases before with ⟨_, clean⟩ | ⟨key', at_cursor', done⟩
    · exact congrArg (f key) clean
    · have same : key' = key := Option.some.inj (at_cursor'.symm.trans at_cursor)
      subst same
      show f key' p.result = _
      rw [done, idempotent]
  | record remembered =>
    rcases before with ⟨forgot, _⟩ | ⟨key, at_cursor, done⟩
    · rw [forgot] at remembered
      exact nomatch remembered
    · exact .inl ⟨rfl, done.trans (uninterrupted_take_succ f initial at_cursor).symm⟩
  | crash =>
    rcases before with ⟨_, clean⟩ | later
    · exact .inl ⟨rfl, clean⟩
    · exact .inr later

/-- A finished shard that is consistent holds the uninterrupted result. -/
theorem Consistent.finished {f : κ → ρ → ρ} {keys : List κ} {initial : ρ} {p : Progress ρ}
    (consistent : Consistent f keys initial p) (finished : p.cursor = keys.length) :
    p.result = uninterrupted f keys initial := by
  rcases consistent with ⟨_, clean⟩ | ⟨key, at_cursor, _⟩
  · simpa [finished] using clean
  · simp [finished] at at_cursor

/-- Resuming gives the same result. With an idempotent per-key function,
every run of a shard that reaches the end of its keys, through any number of
crashes at any points, ends with exactly the result of the run without
crashes. -/
theorem resume_same {f : κ → ρ → ρ} (idempotent : Idempotent f) {keys : List κ} {initial : ρ}
    {p : Progress ρ} (run : Star (Step f keys) (start initial) p)
    (finished : p.cursor = keys.length) : p.result = uninterrupted f keys initial :=
  Consistent.finished
    (Star.invariant (fun _ _ before step => step.consistent idempotent before) run (.inl ⟨rfl, rfl⟩))
    finished

/-! ## Running the job -/

/-- A step of a job: one of its shards takes a step. Shards share nothing,
so any interleaving is a run. -/
inductive JobStep (f : κ → ρ → ρ) (parts : List (List κ)) :
    List (Progress ρ) → List (Progress ρ) → Prop where
  | shard {job : List (Progress ρ)} {i : Nat} {keys : List κ} {p q : Progress ρ} :
    parts[i]? = some keys → job[i]? = some p → Step f keys p q →
    JobStep f parts job (job.set i q)

/-- A job before any work: every shard starts on the result at the fork
point. -/
def startJob (parts : List (List κ)) (initial : ρ) : List (Progress ρ) :=
  parts.map fun _ => start initial

/-- Every finished shard of a job holds the uninterrupted result of its own
keys, whatever the interleaving of shards and wherever any of them crashed.
The outcome of the job is therefore a function of the keys, the shard count,
the per-key function, and the fork point alone. -/
theorem job_same {f : κ → ρ → ρ} (idempotent : Idempotent f) {parts : List (List κ)} {initial : ρ}
    {job : List (Progress ρ)} (run : Star (JobStep f parts) (startJob parts initial) job)
    {i : Nat} {keys : List κ} {p : Progress ρ} (part : parts[i]? = some keys)
    (progress : job[i]? = some p) (finished : p.cursor = keys.length) :
    p.result = uninterrupted f keys initial := by
  have all : ∀ (i : Nat) keys p, parts[i]? = some keys → job[i]? = some p →
      Consistent f keys initial p := by
    refine Star.invariant (inv := fun job => ∀ (i : Nat) keys p, parts[i]? = some keys →
      job[i]? = some p → Consistent f keys initial p) ?_ run ?_
    · intro job _ before step i keys p part progress
      cases step with
      | @shard j keys' p' q part' progress' step =>
        by_cases same : j = i
        · subst same
          have bound : j < job.length := (List.getElem?_eq_some_iff.mp progress').1
          rw [List.getElem?_set_self bound, Option.some.injEq] at progress
          rw [part', Option.some.injEq] at part
          subst progress part
          exact step.consistent idempotent (before j keys' p' part' progress')
        · rw [List.getElem?_set_ne same] at progress
          exact before i keys p part progress
    · intro i keys p _ progress
      simp only [startJob, List.getElem?_map, Option.map_eq_some_iff] at progress
      obtain ⟨_, _, rfl⟩ := progress
      exact .inl ⟨rfl, rfl⟩
  exact (all i keys p part progress).finished finished

/-! ## Folding back -/

variable {τ ν : Type}

/-- What the fold-back theorems need of a three-way merge `merge base ours
theirs`, in terms of the tree's per-key lookup `get`: where one side left a
key as it was in the base, a successful merge has the other side's value. -/
structure Respects (get : τ → κ → Option ν) (merge : τ → τ → τ → Option τ) : Prop where
  /-- Where theirs did not change a key, the merge has ours. -/
  keepsOurs : ∀ {base ours theirs merged : τ} (key : κ), merge base ours theirs = some merged →
    get theirs key = get base key → get merged key = get ours key
  /-- Where ours did not change a key, the merge has theirs. -/
  takesTheirs : ∀ {base ours theirs merged : τ} (key : κ), merge base ours theirs = some merged →
    get ours key = get base key → get merged key = get theirs key

/-- Folding one shard back. `base` is the tree at the fork point, `target`
the target's tree now, `shard` the shard's finished tree. At every key the
shard left as in the base, the merged tree has the target's value, so every
concurrent change to other keys survives. At every key the target left as in
the base, the merged tree has the shard's value, so the shard's work lands. -/
theorem fold_back {get : τ → κ → Option ν} {merge : τ → τ → τ → Option τ}
    (respects : Respects get merge) {base target shard merged : τ}
    (folded : merge base target shard = some merged) (key : κ) :
    (get shard key = get base key → get merged key = get target key) ∧
      (get target key = get base key → get merged key = get shard key) :=
  ⟨respects.keepsOurs key folded, respects.takesTheirs key folded⟩

/-- Folds finished shards into the target one after another, each with the
fork point as base. `none` if a merge reports a conflict. -/
def foldAll (merge : τ → τ → τ → Option τ) (base : τ) : τ → List τ → Option τ
  | target, [] => some target
  | target, shard :: rest => (merge base target shard).bind fun next => foldAll merge base next rest

/-- After all shards are folded, every key that no shard changed has the
value the target had before the first fold. -/
theorem foldAll_preserves {get : τ → κ → Option ν} {merge : τ → τ → τ → Option τ}
    (respects : Respects get merge) {base : τ} (key : κ) :
    ∀ {target : τ} {results : List τ} {merged : τ}, foldAll merge base target results = some merged →
      (∀ shard ∈ results, get shard key = get base key) → get merged key = get target key
  | _, [], _, folded, _ => by
    cases folded
    rfl
  | target, shard :: rest, merged, folded, untouched => by
    rw [foldAll] at folded
    cases first : merge base target shard with
    | none => simp [first] at folded
    | some next =>
      rw [first, Option.bind_some] at folded
      have later := foldAll_preserves respects key folded
        (fun other mem => untouched other (List.mem_cons_of_mem _ mem))
      exact later.trans (respects.keepsOurs key first (untouched shard (by simp)))

/-- After all shards are folded, every key that `target` left at `base` and
every other shard (`j ≠ i`) left at `base` holds shard `i`'s value in `merged`.
For disjoint shards, each shard's changes therefore survive all subsequent
folds. -/
theorem foldAll_delivers {get : τ → κ → Option ν} {merge : τ → τ → τ → Option τ}
    (respects : Respects get merge) {base : τ} (key : κ) :
    ∀ {target : τ} {results : List τ} {merged : τ} {i : Nat} {shard : τ},
      foldAll merge base target results = some merged →
      get target key = get base key →
      results[i]? = some shard →
      (∀ j other, j ≠ i → results[j]? = some other → get other key = get base key) →
      get merged key = get shard key
  | _, [], _, _, _, _, _, atI, _ => by simp at atI
  | target, hd :: rest, merged, 0, shard, folded, targetUnchanged, atI, othersUntouched => by
    simp only [List.getElem?_cons_zero, Option.some.injEq] at atI
    subst atI
    rw [foldAll] at folded
    cases first : merge base target hd with
    | none => simp [first] at folded
    | some next =>
      rw [first, Option.bind_some] at folded
      have restUntouched : ∀ other ∈ rest, get other key = get base key := by
        intro other hMem
        obtain ⟨j, hLt, hj⟩ := List.getElem_of_mem hMem
        exact othersUntouched (j + 1) other (Nat.succ_ne_zero j)
          (by rw [List.getElem?_cons_succ, List.getElem?_eq_getElem hLt, hj])
      have later := foldAll_preserves respects key folded restUntouched
      exact later.trans (respects.takesTheirs key first targetUnchanged)
  | target, hd :: rest, merged, i + 1, shard, folded, targetUnchanged, atI, othersUntouched => by
    simp only [List.getElem?_cons_succ] at atI
    rw [foldAll] at folded
    cases first : merge base target hd with
    | none => simp [first] at folded
    | some next =>
      rw [first, Option.bind_some] at folded
      have hdUntouched : get hd key = get base key :=
        othersUntouched 0 hd (Nat.zero_ne_add_one i) (by simp)
      have nextUnchanged : get next key = get base key :=
        (respects.keepsOurs key first hdUntouched).trans targetUnchanged
      exact foldAll_delivers respects key folded nextUnchanged atI
        (fun j other hNe hAt =>
          othersUntouched (j + 1) other (fun h => hNe (Nat.succ.inj h))
            (by simpa [List.getElem?_cons_succ] using hAt))

/-! ## Cursor records and pinned base commits -/

/-- The durable cursor record stored on a shard's job ref
(`jobs/<job>/<shard>`). Pinning `baseCommit` ensures every worker of the job
reads the same key snapshot even when the target ref moves concurrently. -/
structure CursorRecord where
  /-- The job name (a valid UTF-8 protocol name). -/
  job : Bytes
  /-- Zero-based shard index (`shard < totalShards`). -/
  shard : Nat
  /-- Total number of shards in the job (`0 < totalShards`). -/
  totalShards : Nat
  /-- The pinned 32-byte base commit digest whose tree fixes the key list. -/
  baseCommit : Digest
  /-- Number of keys in this shard fully processed so far. -/
  cursor : Nat
  deriving DecidableEq, Repr

/-- Maximum byte length of a job name (`230` bytes), ensuring that the derived
per-shard WAL writer inbox identifier `jobWriterId job shard`
(`"job-" ++ job ++ "-" ++ seqText shard`, adding 25 bytes) stays within the
255-byte `validWriterName` limit (`jobWriterId_valid`). -/
def maxJobNameBytes : Nat := 230

/-- Whether a cursor record is valid and representable in canonical CBOR:
`job` is a valid UTF-8 protocol name of at most `maxJobNameBytes` (230) bytes,
`shard < totalShards < 2^64`, `baseCommit` is 32 bytes, and `cursor < 2^64`. -/
def CursorRecord.wellFormed (r : CursorRecord) : Bool :=
  validUtf8Name r.job && decide (r.job.length ≤ maxJobNameBytes) &&
    decide (r.shard < r.totalShards) &&
    decide (r.totalShards < Cbor.limit) && (r.baseCommit.bytes.length == 32) &&
    decide (r.cursor < Cbor.limit)

/-- Canonical CBOR layout of a cursor record:
`[job, shard, totalShards, baseCommit, cursor]`. -/
def cursorLayout : Format.Layout CursorRecord where
  toValue r :=
    .array [.text r.job, .uint r.shard, .uint r.totalShards,
      Format.digestValue r.baseCommit, .uint r.cursor]
  fromValue
    | .array [.text job, .uint shard, .uint totalShards, commit, .uint cursor] =>
      (Format.readDigest commit).bind fun baseCommit =>
        if validUtf8Name job && decide (job.length ≤ maxJobNameBytes) &&
            decide (shard < totalShards) then
          some ⟨job, shard, totalShards, baseCommit, cursor⟩
        else none
    | _ => none

/-- The cursor layout accepts only values produced by its writer. -/
theorem cursorLayout_exact : cursorLayout.Exact := by
  intro v r read
  simp only [cursorLayout] at read ⊢
  split at read
  · simp only [Option.bind_eq_some_iff] at read
    obtain ⟨commit, readCommit, accepted⟩ := read
    split at accepted
    · cases accepted
      simp [Format.digestValue_of_readDigest readCommit]
    · cases accepted
  · cases read

/-- A cursor record is valid for `cursorLayout` exactly when it is
well-formed. -/
theorem cursorLayout_valid_iff (r : CursorRecord) :
    cursorLayout.Valid r ↔ r.wellFormed = true := by
  obtain ⟨job, shard, totalShards, baseCommit, cursor⟩ := r
  simp only [CursorRecord.wellFormed, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq]
  constructor
  · rintro ⟨canonical, back⟩
    simp only [cursorLayout, Cbor.Value.wellFormed, Cbor.wellFormedItems, Bool.and_eq_true,
      decide_eq_true_eq] at canonical
    simp only [cursorLayout, Option.bind_eq_some_iff] at back
    obtain ⟨commit, readCommit, accepted⟩ := back
    split at accepted
    · rename_i ok
      cases accepted
      simp only [Bool.and_eq_true, decide_eq_true_eq] at ok
      have len32 : baseCommit.bytes.length = 32 :=
        (Format.readDigest_digestValue_iff baseCommit).mp readCommit
      exact ⟨⟨⟨⟨⟨ok.1.1, ok.1.2⟩, ok.2⟩, canonical.2.2.2.1⟩, len32⟩, canonical.2.2.2.2.2.1⟩
    · cases accepted
  · rintro ⟨⟨⟨⟨⟨jobValid, jobBound⟩, shardLt⟩, totalLt⟩, len32⟩, cursorLt⟩
    have jobLen : job.length < Cbor.limit := by
      have vn := validName_of_validUtf8Name jobValid
      simp only [validName, Bool.and_eq_true, decide_eq_true_eq] at vn
      exact Format.lt_limit (by omega)
    have shardLtLim : shard < Cbor.limit := Nat.lt_trans shardLt totalLt
    constructor
    · simp only [cursorLayout, Cbor.Value.wellFormed, Cbor.wellFormedItems, Bool.and_eq_true,
        decide_eq_true_eq, List.length_cons, List.length_nil]
      exact ⟨⟨Format.lt_limit (by decide),
          by simp [Cbor.depthItems, Format.digestValue, Cbor.Value.depth, Cbor.maxCborDepth]⟩,
        ⟨jobLen, by simp only [validUtf8Name, Bool.and_eq_true] at jobValid; exact jobValid.1.2⟩,
        shardLtLim, totalLt,
        by simpa [Cbor.Value.wellFormed] using Format.digestValue_wellFormed len32,
        cursorLt, trivial⟩
    · simp [cursorLayout, (Format.readDigest_digestValue_iff baseCommit).mpr len32,
        jobValid, jobBound, shardLt]

/-- Encodes a cursor record into canonical CBOR bytes. -/
def encodeCursor (r : CursorRecord) : Bytes :=
  cursorLayout.encode r

/-- Decodes a cursor record from canonical CBOR bytes. -/
def decodeCursor (bytes : Bytes) : Option CursorRecord :=
  cursorLayout.decode bytes

/-- `decodeCursor` accepts exactly the canonical CBOR encodings of
well-formed cursor records. -/
theorem decodeCursor_eq_some_iff (bytes : Bytes) (r : CursorRecord) :
    decodeCursor bytes = some r ↔ r.wellFormed = true ∧ encodeCursor r = bytes := by
  rw [← cursorLayout_valid_iff]
  exact Format.Layout.decode_eq_some_iff cursorLayout_exact bytes r

/-- Every well-formed cursor record round-trips through `encodeCursor` and
`decodeCursor`. -/
theorem decodeCursor_encodeCursor {r : CursorRecord} (wf : r.wellFormed = true) :
    decodeCursor (encodeCursor r) = some r :=
  (decodeCursor_eq_some_iff _ r).mpr ⟨wf, rfl⟩

/-- Different well-formed cursor records have different canonical encodings. -/
theorem encodeCursor_injective {a b : CursorRecord} (ha : a.wellFormed = true)
    (hb : b.wellFormed = true) (same : encodeCursor a = encodeCursor b) : a = b :=
  cursorLayout.encode_injective ((cursorLayout_valid_iff a).mpr ha)
    ((cursorLayout_valid_iff b).mpr hb) same

/-- A tree job pinned to a single immutable base commit and its sorted key
snapshot. Computing shards from `PinnedJob` rather than re-reading a moving
`TARGET` ref prevents workers from observing divergent key lists when `TARGET`
advances concurrently. -/
structure PinnedJob (κ : Type) where
  /-- The job name. -/
  job : Bytes
  /-- The pinned base commit digest. -/
  baseCommit : Digest
  /-- The total number of shards (`0 < totalShards`). -/
  totalShards : Nat
  /-- The strictly ascending key snapshot read from `baseCommit`. -/
  keys : List κ
  deriving DecidableEq, Repr

/-- The shard partition of a pinned job: a pure function of `totalShards` and
the pinned `keys` snapshot. -/
def PinnedJob.parts (j : PinnedJob κ) : List (List κ) :=
  shards j.totalShards j.keys

/-- The keys assigned to shard `i` of a pinned job, or `none` if out of
range. -/
def PinnedJob.shardKeys (j : PinnedJob κ) (i : Nat) : Option (List κ) :=
  j.parts[i]?

/-- Whether a cursor record belongs to this pinned job and names a valid
cursor position within its assigned shard. -/
def PinnedJob.matchesCursor (j : PinnedJob κ) (r : CursorRecord) : Prop :=
  r.job = j.job ∧ r.baseCommit = j.baseCommit ∧ r.totalShards = j.totalShards ∧
    ∃ keys, j.shardKeys r.shard = some keys ∧ r.cursor ≤ keys.length

/-- Two workers that pin the same base commit (and therefore read the same
key snapshot from that immutable commit) and the same shard count compute
identical shard partitions, even if the target ref has moved concurrently. -/
theorem pinnedJob_agree {a b : PinnedJob κ}
    (sameCommit : a.baseCommit = b.baseCommit)
    (sameShards : a.totalShards = b.totalShards)
    (snapshot : a.baseCommit = b.baseCommit → a.keys = b.keys) :
    a.parts = b.parts := by
  simp [PinnedJob.parts, sameShards, snapshot sameCommit]

/-- Every key in a pinned job with `0 < totalShards` appears in exactly one
shard, and laying all shards end to end reproduces the pinned key snapshot. -/
theorem pinnedJob_covers (j : PinnedJob κ) (pos : 0 < j.totalShards) :
    j.parts.length = j.totalShards ∧ j.parts.flatten = j.keys :=
  ⟨shards_length j.totalShards j.keys, shards_flatten j.totalShards j.keys pos⟩

/-! ## Unified WAL / Multimap Shard Cursors (`ns = "jobs"`) -/

/-- Catalog namespace for tree-job shard cursors in the unified WAL + L1 multimap. -/
def jobsNamespace : Bytes :=
  Ident.ascii "jobs"

/-- Canonical multimap key for `(job, shard)` under `ns = "jobs"`:
`<job>/<20-digit-shard>`. -/
def jobKey (job : Bytes) (shard : Nat) : Bytes :=
  job ++ [0x2F] ++ Format.Keys.seqText shard

/-- Writer inbox identifier for shard `shard` of `job` under `<domain>/wal/<writer>/`. -/
def jobWriterId (job : Bytes) (shard : Nat) : Bytes :=
  Ident.ascii "job-" ++ job ++ [0x2D] ++ Format.Keys.seqText shard

private theorem validUtf8_append {a b : Bytes}
    (ha : validUtf8 a = true) (hb : validUtf8 b = true) :
    validUtf8 (a ++ b) = true := by
  unfold validUtf8 at ha hb ⊢
  rw [Option.isSome_iff_exists] at ha hb ⊢
  obtain ⟨sa, hsa⟩ := ha
  obtain ⟨sb, hsb⟩ := hb
  have hba : (ByteArray.mk (a ++ b).toArray) = (ByteArray.mk a.toArray) ++ (ByteArray.mk b.toArray) := by
    apply ByteArray.ext
    simp [ByteArray.data_append]
  have hva : (ByteArray.mk a.toArray).IsValidUTF8 := by
    simp only [String.fromUTF8?] at hsa
    split at hsa
    · assumption
    · cases hsa
  have hvb : (ByteArray.mk b.toArray).IsValidUTF8 := by
    simp only [String.fromUTF8?] at hsb
    split at hsb
    · assumption
    · cases hsb
  have hvab : (ByteArray.mk (a ++ b).toArray).IsValidUTF8 := by
    rw [hba]
    exact ByteArray.IsValidUTF8.append hva hvb
  exact ⟨String.fromUTF8 _ hvab, by simp [String.fromUTF8?, hvab]⟩

private theorem validUtf8_digits (width n : Nat) :
    validUtf8 (Format.Keys.digits width n) = true := by
  induction width generalizing n with
  | zero =>
    show validUtf8 [] = true
    decide
  | succ w ih =>
    unfold Format.Keys.digits
    apply validUtf8_append (ih (n / 10))
    have hDigit : n % 10 < 10 := Nat.mod_lt n (by decide)
    have hCases : n % 10 = 0 ∨ n % 10 = 1 ∨ n % 10 = 2 ∨ n % 10 = 3 ∨ n % 10 = 4 ∨
        n % 10 = 5 ∨ n % 10 = 6 ∨ n % 10 = 7 ∨ n % 10 = 8 ∨ n % 10 = 9 := by omega
    rcases hCases with h | h | h | h | h | h | h | h | h | h <;> rw [h] <;> decide

/-- **Job Shard Writer Name Validity (`jobWriterId_valid`):**
For any valid UTF-8 protocol job name within `maxJobNameBytes` (230 bytes), the
per-shard WAL writer inbox name `jobWriterId job shard` ALWAYS satisfies
`Wal.validWriterName` (1..255 bytes, valid UTF-8, no `/`, NUL, control bytes,
`.`, `..`, `*`, or `**`). -/
theorem jobWriterId_valid {job : Bytes} {shard : Nat}
    (hJob : validUtf8Name job = true) (hLen : job.length ≤ maxJobNameBytes) :
    Wal.validWriterName (jobWriterId job shard) = true := by
  have hJobParts := hJob
  simp only [validUtf8Name, validName, Bool.and_eq_true, Bool.not_eq_true',
    List.contains_eq_mem, decide_eq_true_eq, decide_eq_false_iff_not,
    List.all_eq_true, bne_iff_ne] at hJobParts
  have hDigAll := (Format.Keys.digits_spec Format.Keys.seqWidth shard).1
  have hDigLen : (Format.Keys.seqText shard).length = 20 :=
    Format.Keys.digits_length Format.Keys.seqWidth shard
  have hPrefixLen : (Ident.ascii "job-").length = 4 := by decide
  have hTotLen : (jobWriterId job shard).length = job.length + 25 := by
    simp only [jobWriterId, List.length_append, hPrefixLen, List.length_singleton, hDigLen]
    omega
  have hDigAscii : ∀ b ∈ Format.Keys.seqText shard, 0x30 ≤ b ∧ b ≤ 0x39 := by
    intro b hb
    have hD := List.all_eq_true.mp hDigAll b hb
    simp only [Format.Keys.isDigit, Bool.and_eq_true, decide_eq_true_eq] at hD
    exact ⟨UInt8.le_iff_toNat_le.mpr hD.1, UInt8.le_iff_toNat_le.mpr hD.2⟩
  have hValidUtf8 : validUtf8 (jobWriterId job shard) = true := by
    unfold jobWriterId
    apply validUtf8_append
    · apply validUtf8_append
      · apply validUtf8_append (by decide) hJobParts.1.2
      · decide
    · exact validUtf8_digits Format.Keys.seqWidth shard
  have hNoSlash : (0x2F : UInt8) ∉ jobWriterId job shard := by
    unfold jobWriterId
    intro hMem
    simp only [List.mem_append, List.mem_singleton] at hMem
    rcases hMem with ((hPre | hJ) | hDash) | hDig
    · exact absurd hPre (by decide)
    · exact hJobParts.1.1.1.1.1.2 hJ
    · exact absurd hDash (by decide)
    · have ⟨hLo, _⟩ := hDigAscii _ hDig
      exact absurd hLo (by decide)
  have hNoNul : (0x00 : UInt8) ∉ jobWriterId job shard := by
    unfold jobWriterId
    intro hMem
    simp only [List.mem_append, List.mem_singleton] at hMem
    rcases hMem with ((hPre | hJ) | hDash) | hDig
    · exact absurd hPre (by decide)
    · exact hJobParts.1.1.1.1.2 hJ
    · exact absurd hDash (by decide)
    · have ⟨hLo, _⟩ := hDigAscii _ hDig
      exact absurd hLo (by decide)
  have hPrintable : (jobWriterId job shard).all (fun b => 0x20 ≤ b && b != 0x7F) = true := by
    rw [List.all_eq_true]
    intro b hb
    unfold jobWriterId at hb
    simp only [List.mem_append, List.mem_singleton] at hb
    rcases hb with ((hPre | hJ) | hDash) | hDig
    · have hAllPre : (Ident.ascii "job-").all (fun x => 0x20 ≤ x && x != 0x7F) = true := by decide
      exact List.all_eq_true.mp hAllPre b hPre
    · have ⟨hLo, hNe⟩ := hJobParts.2 b hJ
      simp [hLo, hNe]
    · subst hDash; decide
    · have ⟨hLo, hHi⟩ := hDigAscii b hDig
      simp only [Bool.and_eq_true, decide_eq_true_eq, bne_iff_ne]
      constructor
      · apply UInt8.le_iff_toNat_le.mpr
        have hLo' : (0x30 : UInt8).toNat ≤ b.toNat := UInt8.le_iff_toNat_le.mp hLo
        have h30 : (0x30 : UInt8).toNat = 48 := rfl
        have h20 : (0x20 : UInt8).toNat = 32 := rfl
        omega
      · intro hEq; subst hEq; exact absurd hHi (by decide)
  have hNeDot : jobWriterId job shard ≠ [0x2E] := by
    intro hEq; have := congrArg List.length hEq; rw [hTotLen] at this; simp at this
  have hNeDotDot : jobWriterId job shard ≠ [0x2E, 0x2E] := by
    intro hEq; have := congrArg List.length hEq; rw [hTotLen] at this; simp at this
  have hNeStar : jobWriterId job shard ≠ [0x2A] := by
    intro hEq; have := congrArg List.length hEq; rw [hTotLen] at this; simp at this
  have hNeStarStar : jobWriterId job shard ≠ [0x2A, 0x2A] := by
    intro hEq; have := congrArg List.length hEq; rw [hTotLen] at this; simp at this
  simp only [Wal.validWriterName, Terrane.validWriterName, validUtf8Name, validName,
    Bool.and_eq_true, Bool.not_eq_true', List.contains_eq_mem, decide_eq_true_eq,
    decide_eq_false_iff_not, bne_iff_ne]
  exact ⟨⟨⟨⟨⟨⟨⟨⟨⟨by rw [hTotLen]; omega, by rw [hTotLen]; unfold maxJobNameBytes at hLen; omega⟩,
    hNoSlash⟩, hNoNul⟩, hNeDot⟩, hNeDotDot⟩, hValidUtf8⟩, hPrintable⟩, hNeStar⟩, hNeStarStar⟩

/-- Distinct valid `(job, shard)` pairs produce distinct `ns = "jobs"` keys. -/
theorem jobKey_injective {j₁ j₂ : Bytes} {s₁ s₂ : Nat}
    (hj₁ : validUtf8Name j₁ = true) (hj₂ : validUtf8Name j₂ = true)
    (hs₁ : s₁ < Format.Keys.seqLimit) (hs₂ : s₂ < Format.Keys.seqLimit)
    (same : jobKey j₁ s₁ = jobKey j₂ s₂) : j₁ = j₂ ∧ s₁ = s₂ := by
  have hSplit := congrArg SlashPath.split same
  unfold jobKey at hSplit
  have hNo₁ := validUtf8Name_no_slash hj₁
  have hNo₂ := validUtf8Name_no_slash hj₂
  have hS1 : SlashPath.split (j₁ ++ [0x2F] ++ Format.Keys.seqText s₁) =
      [j₁, Format.Keys.seqText s₁] := by
    rw [List.append_assoc, List.singleton_append, SlashPath.split_append _ hNo₁]
    unfold Format.Keys.seqText
    rw [SlashPath.split_of_no_slash (Format.Keys.digits_no_slash _ _)]
  have hS2 : SlashPath.split (j₂ ++ [0x2F] ++ Format.Keys.seqText s₂) =
      [j₂, Format.Keys.seqText s₂] := by
    rw [List.append_assoc, List.singleton_append, SlashPath.split_append _ hNo₂]
    unfold Format.Keys.seqText
    rw [SlashPath.split_of_no_slash (Format.Keys.digits_no_slash _ _)]
  rw [hS1, hS2] at hSplit
  simp only [List.cons.injEq, and_true] at hSplit
  have hNum := congrArg Format.Keys.number hSplit.2
  unfold Format.Keys.seqText at hNum
  rw [Format.Keys.number_digits (Nat.lt_trans hs₁ Format.Keys.seqLimit_lt_pow),
    Format.Keys.number_digits (Nat.lt_trans hs₂ Format.Keys.seqLimit_lt_pow)] at hNum
  exact ⟨hSplit.1, Option.some.inj hNum⟩

private def pickMaxCursor : List CursorRecord → Option CursorRecord
  | [] => none
  | r :: rest =>
    match pickMaxCursor rest with
    | none => some r
    | some best => if best.cursor < r.cursor then some r else some best

private theorem pickMaxCursor_eq_none_iff (rs : List CursorRecord) :
    pickMaxCursor rs = none ↔ rs = [] := by
  cases rs with
  | nil => simp [pickMaxCursor]
  | cons a as =>
    simp only [pickMaxCursor, reduceCtorEq, iff_false]
    cases pickMaxCursor as with
    | none => intro h; cases h
    | some b => by_cases h : b.cursor < a.cursor <;> simp [h]

private theorem pickMaxCursor_mem {rs : List CursorRecord} {best : CursorRecord}
    (h : pickMaxCursor rs = some best) : best ∈ rs := by
  induction rs with
  | nil => cases h
  | cons r rest ih =>
    unfold pickMaxCursor at h
    cases hRest : pickMaxCursor rest with
    | none => rw [hRest] at h; cases h; exact List.mem_cons_self
    | some b =>
      rw [hRest] at h
      by_cases hLt : b.cursor < r.cursor
      · simp only [hLt, ↓reduceIte, Option.some.injEq] at h
        subst h; exact List.mem_cons_self
      · simp only [hLt, ↓reduceIte, Option.some.injEq] at h
        subst h; exact List.mem_cons_of_mem _ (ih hRest)

private theorem pickMaxCursor_ge {rs : List CursorRecord} {best r : CursorRecord}
    (h : pickMaxCursor rs = some best) (hMem : r ∈ rs) : r.cursor ≤ best.cursor := by
  induction rs generalizing best with
  | nil => cases hMem
  | cons x rest ih =>
    unfold pickMaxCursor at h
    cases hRest : pickMaxCursor rest with
    | none =>
      rw [hRest] at h
      cases h
      have hNil := (pickMaxCursor_eq_none_iff rest).mp hRest
      subst hNil
      cases List.mem_singleton.mp hMem
      exact Nat.le_refl _
    | some b =>
      rw [hRest] at h
      by_cases hLt : b.cursor < x.cursor
      · simp only [hLt, ↓reduceIte, Option.some.injEq] at h
        subst h
        rcases List.mem_cons.mp hMem with rfl | hInRest
        · exact Nat.le_refl _
        · have hLeB := ih hRest hInRest; omega
      · simp only [hLt, ↓reduceIte, Option.some.injEq] at h
        subst h
        rcases List.mem_cons.mp hMem with rfl | hInRest
        · omega
        · exact ih hRest hInRest

/-- Extracts admitted, non-recalled, non-tombstone-superseded live `CursorRecord`s
matching `(job, shard, expectedBaseCommit, expectedTotalShards, cursor ≤ maxCursor)`
inside one selector tier `tier`. Any live variant beaten by a non-recalled
`EntryKind.tombstone` in `tierAll` under `Provenance.variantBetter` is filtered
out before `pickMaxCursor`. -/
private def resolveShardCursorInTier (recalls : Provenance.RecallSet)
    (requiredLocal : List Provenance.ScopedLabel) (tier : Provenance.Tier)
    (keyVariants : List Provenance.Variant)
    (job : Bytes) (shard : Nat) (expectedBaseCommit : Digest)
    (expectedTotalShards maxCursor : Nat) : List Provenance.Variant × List CursorRecord :=
  let tierAll := keyVariants.filter (Provenance.Variant.satisfiesTier requiredLocal tier)
  let tierTombs := Provenance.activeTierTombstones requiredLocal recalls tier keyVariants
  let records := tierAll.filterMap fun v =>
    if !Provenance.isRecalled recalls v && v.kind == .live &&
        !(tierTombs.any fun tomb => Provenance.variantBetter tomb v) then
      match decodeCursor v.metadata with
      | some r =>
        if r.job == job && r.shard == shard &&
           r.baseCommit == expectedBaseCommit &&
           r.totalShards == expectedTotalShards &&
           decide (r.cursor ≤ maxCursor) then
          some r
        else none
      | none => none
    else none
  (tierAll, records)

/-- Evaluates shard cursor records per tier in descending priority order,
honoring `allowFallbackOnRecall`, `allowFallbackOnMiss`, and explicit
`EntryKind.tombstone` deletion barriers (never flattening tiers). -/
private def resolveShardCursorFromTiers (recalls : Provenance.RecallSet)
    (requiredLocal : List Provenance.ScopedLabel) (keyVariants : List Provenance.Variant)
    (job : Bytes) (shard : Nat) (expectedBaseCommit : Digest)
    (expectedTotalShards maxCursor : Nat) (tiers : List Provenance.Tier) : Option CursorRecord :=
  Provenance.selectTiered (fun tier =>
    let (tierAll, records) :=
      resolveShardCursorInTier recalls requiredLocal tier keyVariants
        job shard expectedBaseCommit expectedTotalShards maxCursor
    match pickMaxCursor records with
    | some win => .selected win
    | none =>
      let tierTombs := Provenance.activeTierTombstones requiredLocal recalls tier keyVariants
      let hadRecalled := tierAll.any fun v => Provenance.isRecalled recalls v
      Provenance.classifyEmptyTier (!tierTombs.isEmpty) hadRecalled) tiers

/-- Authoritative tier-scoped shard cursor resolution over `ns = "jobs"`.
Enforces `freshnessPolicyAllowed` and `checkFreshness` against `env`/`snap`/`ts`,
uses `Provenance.effectiveRecalls snap extraRecalls` (combining authenticated
`snap.recalls` with immediate uncompacted `extraRecalls`), walks
`Provenance.sortTiersDesc sel.tiers` strictly per tier (honoring
`allowFallbackOnMiss`, `allowFallbackOnRecall`, and `EntryKind.tombstone`
barriers), and validates `(job, shard, expectedBaseCommit, expectedTotalShards,
r.cursor ≤ maxCursor)` to close untrusted-writer, stale-run, and out-of-bounds
cursor hijacking. -/
def resolveShardCursor (env : Provenance.RouterEnv) (snap : Provenance.Snapshot)
    (ts : Option Provenance.Timestamp) (sel : Provenance.Selector)
    (variants : List Provenance.Variant)
    (job : Bytes) (shard : Nat) (expectedBaseCommit : Digest)
    (expectedTotalShards maxCursor : Nat)
    (extraRecalls : Provenance.RecallSet := ⟨[]⟩) : Option CursorRecord :=
  if !Provenance.freshnessPolicyAllowed env.minFreshness sel.freshness then none
  else if !Provenance.checkFreshness env.sigScheme env.snapshotKeys env.tsKeys
      env.catalogId env.domain sel.freshness sel.localFloorSeq env.now snap ts then none
  else
    let keyVariants := variants.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard
    resolveShardCursorFromTiers (Provenance.effectiveRecalls snap extraRecalls)
      sel.requiredLocal keyVariants job shard expectedBaseCommit expectedTotalShards maxCursor
      (Provenance.sortTiersDesc sel.tiers)

private theorem effectiveRecalls_empty (snap : Provenance.Snapshot) :
    Provenance.effectiveRecalls snap ⟨[]⟩ = snap.recalls := by
  cases h : snap.recalls
  simp [Provenance.effectiveRecalls, h]

/-- **Immediate Uncompacted Recall Enforcement (Job Shard Cursor):**
When every variant for `(jobsNamespace, jobKey job shard)` is recalled in
`extraRecalls`, `resolveShardCursor` returns `none` — even before compaction
folds `extraRecalls` into `snap.recalls`. -/
theorem resolveShardCursor_hides_extraRecalls (env : Provenance.RouterEnv)
    (snap : Provenance.Snapshot) (ts : Option Provenance.Timestamp)
    (sel : Provenance.Selector) (variants : List Provenance.Variant)
    (job : Bytes) (shard : Nat) (expectedBaseCommit : Digest)
    (expectedTotalShards maxCursor : Nat) (extraRecalls : Provenance.RecallSet)
    (allRecalled : ∀ v ∈ variants, v.ns = jobsNamespace → v.key = jobKey job shard →
      Provenance.isRecalled extraRecalls v = true) :
    resolveShardCursor env snap ts sel variants job shard expectedBaseCommit
      expectedTotalShards maxCursor extraRecalls = none := by
  unfold resolveShardCursor
  split
  · rfl
  · split
    · rfl
    · unfold resolveShardCursorFromTiers
      have hNone : ∀ tiers, Provenance.selectTiered (fun tier =>
          let (tierAll, records) :=
            resolveShardCursorInTier (Provenance.effectiveRecalls snap extraRecalls)
              sel.requiredLocal tier
              (variants.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard)
              job shard expectedBaseCommit expectedTotalShards maxCursor
          match pickMaxCursor records with
          | some win => .selected win
          | none =>
            let tierTombs := Provenance.activeTierTombstones sel.requiredLocal
              (Provenance.effectiveRecalls snap extraRecalls) tier
              (variants.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard)
            let hadRecalled := tierAll.any fun v =>
              Provenance.isRecalled (Provenance.effectiveRecalls snap extraRecalls) v
            Provenance.classifyEmptyTier (!tierTombs.isEmpty) hadRecalled) tiers = none := by
        intro tiers
        induction tiers with
        | nil => rfl
        | cons t rest ih =>
          simp only [Provenance.selectTiered]
          have hRecsNil : (resolveShardCursorInTier (Provenance.effectiveRecalls snap extraRecalls)
              sel.requiredLocal t
              (variants.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard)
              job shard expectedBaseCommit expectedTotalShards maxCursor).2 = [] := by
            unfold resolveShardCursorInTier
            dsimp only
            let keyVars := variants.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard
            let tierAll := keyVars.filter (Provenance.Variant.satisfiesTier sel.requiredLocal t)
            have hAux : ∀ xs : List Provenance.Variant, (∀ v ∈ xs, v ∈ tierAll) →
                xs.filterMap (fun v =>
                  if !Provenance.isRecalled (Provenance.effectiveRecalls snap extraRecalls) v &&
                      v.kind == .live &&
                      !((Provenance.activeTierTombstones sel.requiredLocal
                          (Provenance.effectiveRecalls snap extraRecalls) t keyVars).any
                        fun tomb => Provenance.variantBetter tomb v) then
                    match decodeCursor v.metadata with
                    | some r =>
                      if r.job == job && r.shard == shard &&
                         r.baseCommit == expectedBaseCommit &&
                         r.totalShards == expectedTotalShards &&
                         decide (r.cursor ≤ maxCursor) then some r else none
                    | none => none
                  else none) = [] := by
              intro xs hXs
              induction xs with
              | nil => rfl
              | cons v tl ihXs =>
                have hvKey := (List.mem_filter.mp (hXs v List.mem_cons_self)).1
                obtain ⟨hvIn, hvNK⟩ := List.mem_filter.mp hvKey
                simp only [Bool.and_eq_true, beq_iff_eq] at hvNK
                have hRecV := allRecalled v hvIn hvNK.1 hvNK.2
                have hEffV : Provenance.isRecalled (Provenance.effectiveRecalls snap extraRecalls) v = true := by
                  simp [Provenance.isRecalled_effectiveRecalls_iff, hRecV]
                simp only [List.filterMap_cons, hEffV, Bool.not_true, Bool.false_and,
                  Bool.false_eq_true, ↓reduceIte]
                exact ihXs fun u hu => hXs u (List.mem_cons_of_mem _ hu)
            exact hAux tierAll fun _ h => h
          rw [hRecsNil]
          simp only [pickMaxCursor, Provenance.classifyEmptyTier]
          cases hEmp : (Provenance.activeTierTombstones sel.requiredLocal
              (Provenance.effectiveRecalls snap extraRecalls) t
              (variants.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard)).isEmpty <;>
          cases hAnyR : ((resolveShardCursorInTier (Provenance.effectiveRecalls snap extraRecalls)
              sel.requiredLocal t
              (variants.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard)
              job shard expectedBaseCommit expectedTotalShards maxCursor).1.any fun v =>
              Provenance.isRecalled (Provenance.effectiveRecalls snap extraRecalls) v) <;>
            simp only [Bool.not_true, Bool.not_false, Bool.false_eq_true, ↓reduceIte] <;>
            (try split <;> first | rfl | exact ih)
      exact hNone (Provenance.sortTiersDesc sel.tiers)

/-- **Shard Cursor Monotonicity within a Single Tier (`resolveShardCursor_monotone`):**
When `sel.tiers = [tier]` (or within the active winning tier) and no tombstone
was added (`∀ v ∈ vs₂, v.kind = .live`), appending new live variants (`vs₁ ⊆ vs₂`)
can ONLY keep or advance the resolved shard cursor (always bounded by `maxCursor`). -/
theorem resolveShardCursor_monotone (env : Provenance.RouterEnv) (snap : Provenance.Snapshot)
    (ts : Option Provenance.Timestamp) (sel : Provenance.Selector) (tier : Provenance.Tier)
    (hSingle : Provenance.sortTiersDesc sel.tiers = [tier])
    {vs₁ vs₂ : List Provenance.Variant} (hSub : ∀ v ∈ vs₁, v ∈ vs₂)
    (hNoTomb : ∀ v ∈ vs₂, v.kind = .live)
    (job : Bytes) (shard : Nat) (expectedBaseCommit : Digest)
    (expectedTotalShards maxCursor : Nat) {r₁ : CursorRecord}
    (h₁ : resolveShardCursor env snap ts sel vs₁ job shard expectedBaseCommit
      expectedTotalShards maxCursor = some r₁) :
    ∃ r₂, resolveShardCursor env snap ts sel vs₂ job shard expectedBaseCommit
        expectedTotalShards maxCursor = some r₂ ∧
      r₁.cursor ≤ r₂.cursor ∧ r₂.cursor ≤ maxCursor := by
  unfold resolveShardCursor at h₁ ⊢
  split at h₁
  · cases h₁
  · rename_i hPol
    simp only [hPol]
    split at h₁
    · cases h₁
    · rename_i hFresh
      simp only [hFresh, hSingle, effectiveRecalls_empty] at h₁ ⊢
      unfold resolveShardCursorFromTiers resolveShardCursorInTier at h₁ ⊢
      simp only [Provenance.selectTiered, Provenance.activeTierTombstones, Provenance.classifyEmptyTier] at h₁ ⊢
      have hTombs1Nil : (((vs₁.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard).filter
          (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).filter
          fun v => v.kind == .tombstone && !Provenance.isRecalled snap.recalls v) = [] := by
        rw [List.filter_eq_nil_iff]
        intro v hv
        have hLive := hNoTomb v (hSub v (List.mem_filter.mp (List.mem_filter.mp hv).1).1)
        simp [hLive]
      have hTombs2Nil : (((vs₂.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard).filter
          (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).filter
          fun v => v.kind == .tombstone && !Provenance.isRecalled snap.recalls v) = [] := by
        rw [List.filter_eq_nil_iff]
        intro v hv
        have hLive := hNoTomb v (List.mem_filter.mp (List.mem_filter.mp hv).1).1
        simp [hLive]
      simp only [hTombs1Nil] at h₁
      simp only [hTombs2Nil]
      simp only [List.any_nil, Bool.not_false, Bool.and_true] at h₁ ⊢
      let f : Provenance.Variant → Option CursorRecord := fun v =>
        if !Provenance.isRecalled snap.recalls v && v.kind == .live then
          match decodeCursor v.metadata with
          | some r =>
            if r.job == job && r.shard == shard &&
               r.baseCommit == expectedBaseCommit &&
               r.totalShards == expectedTotalShards &&
               decide (r.cursor ≤ maxCursor) then
              some r
            else none
          | none => none
        else none
      let recs₁ := ((vs₁.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard).filter
        (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).filterMap f
      let recs₂ := ((vs₂.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard).filter
        (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).filterMap f
      cases hP1 : pickMaxCursor recs₁ with
      | none =>
        rw [hP1] at h₁
        simp only [List.isEmpty_nil, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h₁
        cases hAny : ((vs₁.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard).filter
            (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).any
            (fun v => Provenance.isRecalled snap.recalls v) <;>
          (simp only [hAny, ↓reduceIte, Bool.false_eq_true] at h₁; simp at h₁)
      | some w₁ =>
        rw [hP1] at h₁
        cases h₁
        have hR1Mem : r₁ ∈ recs₁ := pickMaxCursor_mem hP1
        obtain ⟨v, hv1, hvEq⟩ := List.mem_filterMap.mp hR1Mem
        obtain ⟨hv1Key, hv1Tier⟩ := List.mem_filter.mp hv1
        obtain ⟨hv1In, hv1Cond⟩ := List.mem_filter.mp hv1Key
        have hv2 : v ∈ (vs₂.filter fun u => u.ns == jobsNamespace && u.key == jobKey job shard).filter
            (Provenance.Variant.satisfiesTier sel.requiredLocal tier) :=
          List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨hSub v hv1In, hv1Cond⟩, hv1Tier⟩
        have hR1In2 : r₁ ∈ recs₂ := List.mem_filterMap.mpr ⟨v, hv2, hvEq⟩
        cases hP2 : pickMaxCursor recs₂ with
        | none =>
          rw [(pickMaxCursor_eq_none_iff _).mp hP2] at hR1In2
          cases hR1In2
        | some r₂ =>
          have hR2Mem : r₂ ∈ recs₂ := pickMaxCursor_mem hP2
          obtain ⟨v₂, _, hv2Eq⟩ := List.mem_filterMap.mp hR2Mem
          have hBound : r₂.cursor ≤ maxCursor := by
            dsimp only [f] at hv2Eq
            split at hv2Eq
            · cases hDec : decodeCursor v₂.metadata with
              | none => simp [hDec] at hv2Eq
              | some r =>
                simp only [hDec] at hv2Eq
                split at hv2Eq
                · next hOk =>
                  cases hv2Eq
                  simp only [Bool.and_eq_true, decide_eq_true_eq] at hOk
                  exact hOk.2
                · cases hv2Eq
            · cases hv2Eq
          refine ⟨r₂, ?_, pickMaxCursor_ge hP2 hR1In2, hBound⟩
          simp

/-- **Untrusted Writer Cannot Hijack Job Cursor (`untrusted_writer_cannot_hijack_job_cursor`):**
Appending arbitrary variants `untrusted` that fail every tier in `sel.tiers`
leaves `resolveShardCursor` bit-for-bit unchanged! -/
theorem untrusted_writer_cannot_hijack_job_cursor (env : Provenance.RouterEnv)
    (snap : Provenance.Snapshot) (ts : Option Provenance.Timestamp)
    (sel : Provenance.Selector) (job : Bytes) (shard : Nat) (expectedBaseCommit : Digest)
    (expectedTotalShards maxCursor : Nat) {trusted untrusted : List Provenance.Variant}
    (hUntrusted : ∀ v ∈ untrusted, ∀ t ∈ Provenance.sortTiersDesc sel.tiers,
      Provenance.Variant.satisfiesTier sel.requiredLocal t v = false) :
    resolveShardCursor env snap ts sel (trusted ++ untrusted) job shard expectedBaseCommit
        expectedTotalShards maxCursor =
      resolveShardCursor env snap ts sel trusted job shard expectedBaseCommit
        expectedTotalShards maxCursor := by
  unfold resolveShardCursor
  split
  · rfl
  · split
    · rfl
    · rw [effectiveRecalls_empty]
      suffices ∀ tiers, (∀ v ∈ untrusted, ∀ t ∈ tiers,
          Provenance.Variant.satisfiesTier sel.requiredLocal t v = false) →
          resolveShardCursorFromTiers snap.recalls sel.requiredLocal
            ((trusted ++ untrusted).filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard)
            job shard expectedBaseCommit expectedTotalShards maxCursor tiers =
          resolveShardCursorFromTiers snap.recalls sel.requiredLocal
            (trusted.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard)
            job shard expectedBaseCommit expectedTotalShards maxCursor tiers by
        exact this (Provenance.sortTiersDesc sel.tiers) hUntrusted
      intro tiers hU
      unfold resolveShardCursorFromTiers
      apply Provenance.selectTiered_order_independent
      intro tier hTier
      have hDrop :
          (untrusted.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard).filter
            (Provenance.Variant.satisfiesTier sel.requiredLocal tier) = [] := by
        rw [List.filter_eq_nil_iff]
        intro v hv
        simp [hU v (List.mem_filter.mp hv).1 tier hTier]
      have hTierEq :
          (((trusted ++ untrusted).filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard).filter
            (Provenance.Variant.satisfiesTier sel.requiredLocal tier)) =
          ((trusted.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard).filter
            (Provenance.Variant.satisfiesTier sel.requiredLocal tier)) := by
        rw [List.filter_append, List.filter_append, hDrop, List.append_nil]
      simp only [resolveShardCursorInTier, Provenance.activeTierTombstones, hTierEq]
      rfl

/-- **Stale Run Cannot Hijack Job Cursor (`stale_run_cannot_hijack_job_cursor`):**
Appending arbitrary non-recalled live cursor variants `stale` whose decoded
`baseCommit` or `totalShards` differs from `(expectedBaseCommit, expectedTotalShards)`
(or whose cursor exceeds `maxCursor`) leaves `resolveShardCursor` bit-for-bit
unchanged! -/
theorem stale_run_cannot_hijack_job_cursor (env : Provenance.RouterEnv)
    (snap : Provenance.Snapshot) (ts : Option Provenance.Timestamp)
    (sel : Provenance.Selector) (job : Bytes) (shard : Nat) (expectedBaseCommit : Digest)
    (expectedTotalShards maxCursor : Nat) {current stale : List Provenance.Variant}
    (hStaleLive : ∀ v ∈ stale, v.kind = .live ∧ Provenance.isRecalled snap.recalls v = false)
    (hStale : ∀ v ∈ stale, ∀ r, decodeCursor v.metadata = some r →
      r.baseCommit ≠ expectedBaseCommit ∨ r.totalShards ≠ expectedTotalShards ∨ maxCursor < r.cursor) :
    resolveShardCursor env snap ts sel (current ++ stale) job shard expectedBaseCommit
        expectedTotalShards maxCursor =
      resolveShardCursor env snap ts sel current job shard expectedBaseCommit
        expectedTotalShards maxCursor := by
  unfold resolveShardCursor
  split
  · rfl
  · split
    · rfl
    · rw [effectiveRecalls_empty]
      let keyPred : Provenance.Variant → Bool := fun v => v.ns == jobsNamespace && v.key == jobKey job shard
      suffices ∀ tiers,
          resolveShardCursorFromTiers snap.recalls sel.requiredLocal
            ((current ++ stale).filter keyPred)
            job shard expectedBaseCommit expectedTotalShards maxCursor tiers =
          resolveShardCursorFromTiers snap.recalls sel.requiredLocal
            (current.filter keyPred)
            job shard expectedBaseCommit expectedTotalShards maxCursor tiers by
        exact this (Provenance.sortTiersDesc sel.tiers)
      intro tiers
      unfold resolveShardCursorFromTiers
      apply Provenance.selectTiered_order_independent
      intro tier _
      simp only [resolveShardCursorInTier, Provenance.activeTierTombstones]
      let tierTombs := ((current.filter keyPred).filter
        (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).filter fun v =>
        v.kind == .tombstone && !Provenance.isRecalled snap.recalls v
      let recFn : Provenance.Variant → Option CursorRecord := fun v =>
        if !Provenance.isRecalled snap.recalls v && v.kind == .live &&
            !(tierTombs.any fun tomb => Provenance.variantBetter tomb v) then
          match decodeCursor v.metadata with
          | some r =>
            if r.job == job && r.shard == shard &&
               r.baseCommit == expectedBaseCommit &&
               r.totalShards == expectedTotalShards &&
               decide (r.cursor ≤ maxCursor) then
              some r
            else none
          | none => none
        else none
      have hStaleTombsNil :
          (((stale.filter keyPred).filter (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).filter
            fun v => v.kind == .tombstone && !Provenance.isRecalled snap.recalls v) = [] := by
        rw [List.filter_eq_nil_iff]
        intro v hv
        have hL := (hStaleLive v (List.mem_filter.mp (List.mem_filter.mp hv).1).1).1
        simp [hL]
      have hTombsEq :
          ((((current ++ stale).filter keyPred).filter (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).filter
            fun v => v.kind == .tombstone && !Provenance.isRecalled snap.recalls v) = tierTombs := by
        rw [List.filter_append, List.filter_append, List.filter_append, hStaleTombsNil, List.append_nil]
      have hStaleRecs :
          ((stale.filter keyPred).filter (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).filterMap
            recFn = [] := by
        have aux : ∀ xs : List Provenance.Variant,
            (∀ v ∈ xs, ∀ r, decodeCursor v.metadata = some r →
              r.baseCommit ≠ expectedBaseCommit ∨ r.totalShards ≠ expectedTotalShards ∨ maxCursor < r.cursor) →
            xs.filterMap recFn = [] := by
          intro xs hXs
          induction xs with
          | nil => rfl
          | cons u tl ihXs =>
            have hu := hXs u List.mem_cons_self
            have hNone : recFn u = none := by
              dsimp only [recFn]
              split
              · cases hDec : decodeCursor u.metadata with
                | none => rfl
                | some r =>
                  have hBad : (r.job == job && r.shard == shard &&
                      r.baseCommit == expectedBaseCommit &&
                      r.totalShards == expectedTotalShards &&
                      decide (r.cursor ≤ maxCursor)) = false := by
                    simp only [Bool.and_eq_false_iff, beq_eq_false_iff_ne, decide_eq_false_iff_not]
                    rcases hu r hDec with hBase | hShards | hCur
                    · exact .inl (.inl (.inr hBase))
                    · exact .inl (.inr hShards)
                    · exact .inr (by omega)
                  simp [hBad]
              · rfl
            simp only [List.filterMap_cons, hNone]
            exact ihXs fun v hv => hXs v (List.mem_cons_of_mem _ hv)
        exact aux _ fun v hv => hStale v (List.mem_filter.mp (List.mem_filter.mp hv).1).1
      have hStaleNoRec :
          ((stale.filter keyPred).filter (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).any
            (fun v => Provenance.isRecalled snap.recalls v) = false := by
        rw [List.any_eq_false]
        intro v hv
        have hR := (hStaleLive v (List.mem_filter.mp (List.mem_filter.mp hv).1).1).2
        simp [hR]
      have hRecsEq :
          (((current ++ stale).filter keyPred).filter (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).filterMap
            recFn =
          ((current.filter keyPred).filter (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).filterMap
            recFn := by
        rw [List.filter_append, List.filter_append, List.filterMap_append, hStaleRecs, List.append_nil]
      have hRecAnyEq :
          (((current ++ stale).filter keyPred).filter (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).any
            (fun v => Provenance.isRecalled snap.recalls v) =
          ((current.filter keyPred).filter (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).any
            (fun v => Provenance.isRecalled snap.recalls v) := by
        rw [List.filter_append, List.filter_append, List.any_append, hStaleNoRec, Bool.or_false]
      simp only [hTombsEq]
      change
        (match pickMaxCursor
            ((((current ++ stale).filter keyPred).filter (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).filterMap recFn) with
         | some win => Provenance.TierOutcome.selected win
         | none => Provenance.classifyEmptyTier (!tierTombs.isEmpty)
             ((((current ++ stale).filter keyPred).filter (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).any
               fun v => Provenance.isRecalled snap.recalls v)) = _
      simp only [hRecsEq, hRecAnyEq]
      rfl

/-- **First-Class `EntryKind.tombstone` Suppresses Older Job Cursors & Blocks
Lower-Tier Fallback (`jobs_tombstone_suppresses_older_cursor`):**
When the highest-priority tier `tier` contains a non-recalled `.tombstone`
variant `tomb` for `(job, shard)` that beats every non-recalled live variant
for `(job, shard)` in `tier` under `Provenance.variantBetter`,
`resolveShardCursor` returns `none` fail-closed — suppressing older live cursors
even with higher cursor numbers AND blocking fallback to any lower tier in `rest`! -/
theorem jobs_tombstone_suppresses_older_cursor (env : Provenance.RouterEnv)
    (snap : Provenance.Snapshot) (ts : Option Provenance.Timestamp)
    (sel : Provenance.Selector) (variants : List Provenance.Variant)
    (job : Bytes) (shard : Nat) (expectedBaseCommit : Digest)
    (expectedTotalShards maxCursor : Nat) (tier : Provenance.Tier) (rest : List Provenance.Tier)
    {tomb : Provenance.Variant}
    (hSort : Provenance.sortTiersDesc sel.tiers = tier :: rest)
    (hTombMem : tomb ∈ variants)
    (hTombNs : tomb.ns = jobsNamespace)
    (hTombKey : tomb.key = jobKey job shard)
    (hTombTier : Provenance.Variant.satisfiesTier sel.requiredLocal tier tomb = true)
    (hTombKind : tomb.kind = .tombstone)
    (hTombNotRec : Provenance.isRecalled snap.recalls tomb = false)
    (hBeatsAll : ∀ v ∈ variants, v.ns = jobsNamespace → v.key = jobKey job shard →
      Provenance.Variant.satisfiesTier sel.requiredLocal tier v = true →
      Provenance.isRecalled snap.recalls v = false → v.kind = .live →
      Provenance.variantBetter tomb v = true) :
    resolveShardCursor env snap ts sel variants job shard expectedBaseCommit
      expectedTotalShards maxCursor = none := by
  unfold resolveShardCursor
  split
  · rfl
  · split
    · rfl
    · rw [hSort, effectiveRecalls_empty]
      unfold resolveShardCursorFromTiers
      apply Provenance.selectTiered_blocked
      simp only [resolveShardCursorInTier, Provenance.classifyEmptyTier]
      let keyVars := variants.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard
      let tierAll := keyVars.filter (Provenance.Variant.satisfiesTier sel.requiredLocal tier)
      let tierTombs := Provenance.activeTierTombstones sel.requiredLocal snap.recalls tier keyVars
      have hTombInAll : tomb ∈ tierAll :=
        List.mem_filter.mpr ⟨List.mem_filter.mpr ⟨hTombMem, by simp [hTombNs, hTombKey]⟩, hTombTier⟩
      have hTombInTombs : tomb ∈ tierTombs :=
        List.mem_filter.mpr ⟨hTombInAll, by simp [hTombNotRec, hTombKind]⟩
      have hNonEmp : tierTombs.isEmpty = false := by
        cases hT : tierTombs with
        | nil => rw [hT] at hTombInTombs; cases hTombInTombs
        | cons _ _ => rfl
      have hRecsNil : tierAll.filterMap (fun v =>
          if !Provenance.isRecalled snap.recalls v && v.kind == .live &&
              !(tierTombs.any fun t => Provenance.variantBetter t v) then
            match decodeCursor v.metadata with
            | some r =>
              if r.job == job && r.shard == shard &&
                 r.baseCommit == expectedBaseCommit &&
                 r.totalShards == expectedTotalShards &&
                 decide (r.cursor ≤ maxCursor) then
                some r
              else none
            | none => none
          else none) = [] := by
        have aux : ∀ xs : List Provenance.Variant, (∀ v ∈ xs, v ∈ tierAll) →
            xs.filterMap (fun v =>
              if !Provenance.isRecalled snap.recalls v && v.kind == .live &&
                  !(tierTombs.any fun t => Provenance.variantBetter t v) then
                match decodeCursor v.metadata with
                | some r =>
                  if r.job == job && r.shard == shard &&
                     r.baseCommit == expectedBaseCommit &&
                     r.totalShards == expectedTotalShards &&
                     decide (r.cursor ≤ maxCursor) then
                    some r
                  else none
                | none => none
              else none) = [] := by
          intro xs hXs
          induction xs with
          | nil => rfl
          | cons v tl ih =>
            have hvAll := hXs v List.mem_cons_self
            obtain ⟨hvKey, hvTier⟩ := List.mem_filter.mp hvAll
            obtain ⟨hvMem, hvNK⟩ := List.mem_filter.mp hvKey
            simp only [Bool.and_eq_true, beq_iff_eq] at hvNK
            have hNone :
                (if !Provenance.isRecalled snap.recalls v && v.kind == .live &&
                    !(tierTombs.any fun t => Provenance.variantBetter t v) then
                  match decodeCursor v.metadata with
                  | some r =>
                    if r.job == job && r.shard == shard &&
                       r.baseCommit == expectedBaseCommit &&
                       r.totalShards == expectedTotalShards &&
                       decide (r.cursor ≤ maxCursor) then
                      some r
                    else none
                  | none => none
                else none) = none := by
              cases hR : Provenance.isRecalled snap.recalls v with
              | true => simp
              | false =>
                cases hK : v.kind with
                | tombstone => simp
                | live =>
                  have hAny : tierTombs.any (fun t => Provenance.variantBetter t v) = true :=
                    List.any_eq_true.mpr ⟨tomb, hTombInTombs,
                      hBeatsAll v hvMem hvNK.1 hvNK.2 hvTier hR hK⟩
                  simp [hAny]
            simp only [List.filterMap_cons, hNone]
            exact ih fun u hu => hXs u (List.mem_cons_of_mem _ hu)
        exact aux tierAll fun _ h => h
      change (match pickMaxCursor (tierAll.filterMap _) with
        | some win => Provenance.TierOutcome.selected win
        | none => if !tierTombs.isEmpty then .blocked else _) = .blocked
      rw [hRecsNil, hNonEmp]
      rfl

/-- **Job Cursor Recall Barrier (`resolveShardCursor_respects_recall_barrier`):**
When the highest-priority tier `tier` has `allowFallbackOnRecall = false`, no
admitted live cursor record in `tier`, and at least one recalled variant in
`tier`, `resolveShardCursor` fails closed (`none`) and NEVER falls back to
lower-priority tiers! -/
theorem resolveShardCursor_respects_recall_barrier (env : Provenance.RouterEnv)
    (snap : Provenance.Snapshot) (ts : Option Provenance.Timestamp)
    (sel : Provenance.Selector) (variants : List Provenance.Variant)
    (job : Bytes) (shard : Nat) (expectedBaseCommit : Digest)
    (expectedTotalShards maxCursor : Nat) (tier : Provenance.Tier) (rest : List Provenance.Tier)
    (hSort : Provenance.sortTiersDesc sel.tiers = tier :: rest)
    (hNoFallback : tier.allowFallbackOnRecall = false)
    (hNoRecords : (resolveShardCursorInTier snap.recalls sel.requiredLocal tier
      (variants.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard)
      job shard expectedBaseCommit expectedTotalShards maxCursor).2 = [])
    (hHadRec : ((variants.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard).filter
      (Provenance.Variant.satisfiesTier sel.requiredLocal tier)).any
      (fun v => Provenance.isRecalled snap.recalls v) = true) :
    resolveShardCursor env snap ts sel variants job shard expectedBaseCommit
      expectedTotalShards maxCursor = none := by
  unfold resolveShardCursor
  split
  · rfl
  · split
    · rfl
    · rw [hSort, effectiveRecalls_empty]
      unfold resolveShardCursorFromTiers
      simp only [Provenance.selectTiered]
      rw [hNoRecords]
      have hHadRec' : (resolveShardCursorInTier snap.recalls sel.requiredLocal tier
            (variants.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard)
            job shard expectedBaseCommit expectedTotalShards maxCursor).1.any
            (fun v => Provenance.isRecalled snap.recalls v) = true := hHadRec
      simp only [pickMaxCursor, Provenance.classifyEmptyTier, hHadRec', ↓reduceIte]
      cases hEmpty : (Provenance.activeTierTombstones sel.requiredLocal snap.recalls tier
          (variants.filter fun v => v.ns == jobsNamespace && v.key == jobKey job shard)).isEmpty <;>
        simp [hNoFallback]

end Terrane.Jobs
