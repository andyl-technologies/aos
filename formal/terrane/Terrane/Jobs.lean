import Terrane.Base
import Terrane.Relation

/-!
# Tree jobs

A tree job applies a function to every key of a tree (for example every
entry of one directory) and can be stopped and resumed at any point. It is
how long computations over a large tree run on machines that may be killed.

The job is shaped by four decisions.

* The sorted key list is cut into `n` contiguous shards by position alone
  (`shards`). The cut is a function of the keys and `n`, so every worker
  computes the same shards without talking to the others, and a shard is
  described by its first and last key.
* Each shard works on its own ref `jobs/<job>/<shard index>`, forked from the
  target's head. A shard takes its keys in order. For each key it first makes
  the key's effect durable and then records the cursor, the count of keys
  fully processed, in a commit on its ref. The last key fully processed is
  the one just before the cursor. A worker records the cursor for a key
  before it starts the next key.
* A worker that starts, or restarts after a crash, reads the cursor and
  continues with the key at it. It does not know whether that key's effect
  was already made durable, so it processes the key again. This is why the
  per-key function must be idempotent, and it is all that is required of it.
* A finished shard is folded back into the target with the ordinary
  three-way merge, base being the fork point. Shards touch different keys,
  so their folds do not conflict with each other, and changes made to the
  target meanwhile survive wherever the job wrote nothing.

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

end Terrane.Jobs
