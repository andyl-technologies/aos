import Terrane.Base

/-!
# Eviction: S3-FIFO

When a reservation does not fit, the cache frees space by deleting resident
entries. Which ones is decided here, by a policy that is a pure function of
two queues, so an implementation can be checked against it entry for entry.

The policy is S3-FIFO. Every resident entry is in exactly one of two FIFO
queues and carries one access bit:

* A new entry joins the tail of the probation queue with its bit clear
  (`insert`). Probation is meant to hold a tenth of the capacity
  (`Queues.probationTarget`).
* A read sets the entry's bit (`access`). Nothing else sets it, and a read
  moves nothing, so the hot path takes no queue lock.
* To free space the policy examines one queue head at a time (`scan`). It
  takes the probation head while probation is over its target, or when main
  is empty; otherwise the main head. An entry at the probation head that was
  read since it was inserted is promoted to the tail of main with its bit
  cleared; one that was not is a victim. An entry at the main head with its
  bit set goes back to the tail of main with the bit cleared; one with the
  bit clear is a victim.
* A pinned or in-grace entry is never a victim. At a head it is moved to the
  tail of its own queue unchanged, so it neither blocks the scan nor is
  promoted for being pinned.

Most entries are read once. They pass through the small probation queue and
leave without ever displacing an entry of main, which is why this policy
needs no ghost queue here: an entry evicted from probation and fetched again
is simply inserted again.

`plan` runs `scan` until the requested amount is freed, the scan limit is
reached, or both queues are empty. The scan limit bounds the work of one
request whatever the queues hold; a plan that could not free enough says so
(`Plan.satisfied`) and the reservation is refused. The cache passes
`Terrane.Host.Cache.pinned` as `pinned` and retires each victim in order.

## Theorems

* `plan_spares`: no victim is pinned or in grace.
* `plan_examined`: a plan examines at most the scan limit.
* `plan_frees`: a satisfied plan's victims hold at least the requested bytes.
* `plan_conserves`: the queues after the plan hold exactly the bytes of the
  queues before less the victims, so retiring the victims frees that much.
* `plan_victims_held`: every victim is an entry of the queues, with its size.
* `insert_probation`: a new entry enters probation with its bit clear.
* `promoted_accessed`: an entry is promoted only from the probation head and
  only with its bit set.
* `main_grows_by_promotion`: nothing else ever enters main.
* `scan_sets_no_bit`: scanning sets no access bit, so the bit that promotes
  an entry was set by a read after its insertion.
-/

namespace Terrane.Host.Evict

/-- A resident entry as the policy sees it. -/
structure Item (κ : Type) where
  /-- The entry's key. -/
  key : κ
  /-- Its quota charge in bytes. -/
  size : Nat
  /-- Whether it was read since the bit was last cleared. -/
  accessed : Bool
  deriving DecidableEq, Repr

/-- The two queues. The head of each list is its oldest entry, the next to be
examined; entries join at the tail. -/
structure Queues (κ : Type) where
  /-- The cache's byte limit. -/
  capacity : Nat
  /-- Entries not yet read a second time. -/
  probation : List (Item κ)
  /-- Entries that were. -/
  main : List (Item κ)

variable {κ : Type}

/-- Total bytes of a list of entries. -/
def bytes : List (Item κ) → Nat
  | [] => 0
  | i :: rest => i.size + bytes rest

/-- Bytes in both queues. -/
def Queues.bytes (q : Queues κ) : Nat :=
  Evict.bytes q.probation + Evict.bytes q.main

/-- The size probation is meant to stay within: a tenth of the capacity. -/
def Queues.probationTarget (q : Queues κ) : Nat :=
  q.capacity / 10

/-- Every entry of both queues as a key and a size. -/
def Queues.held (q : Queues κ) : List (κ × Nat) :=
  (q.probation ++ q.main).map fun i => (i.key, i.size)

/-- A newly admitted entry joins the tail of probation with its bit clear. -/
def insert (q : Queues κ) (key : κ) (size : Nat) : Queues κ :=
  { q with probation := q.probation ++ [⟨key, size, false⟩] }

/-- A read sets the entry's bit and moves nothing. -/
def access [DecidableEq κ] (q : Queues κ) (key : κ) : Queues κ :=
  let mark := fun (i : Item κ) => if i.key = key then { i with accessed := true } else i
  { q with probation := q.probation.map mark, main := q.main.map mark }

/-- An entry leaves the policy when the cache deletes or quarantines it. -/
def forget [DecidableEq κ] (q : Queues κ) (key : κ) : Queues κ :=
  { q with
    probation := q.probation.filter fun i => i.key != key
    main := q.main.filter fun i => i.key != key }

/-- What examining one queue head did. -/
inductive Outcome (κ : Type) where
  /-- The entry is a victim and left its queue. -/
  | evicted (item : Item κ)
  /-- The entry moved from the probation head to the tail of main. -/
  | promoted (item : Item κ)
  /-- The entry went back to the tail of its own queue. -/
  | kept (item : Item κ)

/-- The victim of an outcome, if it has one. -/
def Outcome.victims : Outcome κ → List (Item κ)
  | .evicted item => [item]
  | _ => []

/-- Whether the next entry examined is the probation head: probation is over
its target, or main has nothing to examine. -/
def Queues.fromProbation (q : Queues κ) : Bool :=
  decide (q.probationTarget < Evict.bytes q.probation) || q.main.isEmpty

/-- Examines the probation head. -/
def scanProbation (pinned : κ → Bool) (q : Queues κ) : Option (Outcome κ × Queues κ) :=
  match q.probation with
  | [] => none
  | i :: rest =>
    if pinned i.key then some (.kept i, { q with probation := rest ++ [i] })
    else if i.accessed then
      some (.promoted i,
        { q with probation := rest, main := q.main ++ [{ i with accessed := false }] })
    else some (.evicted i, { q with probation := rest })

/-- Examines the main head. -/
def scanMain (pinned : κ → Bool) (q : Queues κ) : Option (Outcome κ × Queues κ) :=
  match q.main with
  | [] => none
  | i :: rest =>
    if pinned i.key then some (.kept i, { q with main := rest ++ [i] })
    else if i.accessed then
      some (.kept i, { q with main := rest ++ [{ i with accessed := false }] })
    else some (.evicted i, { q with main := rest })

/-- Examines one entry: the probation head when `fromProbation` says so and
probation has one, else the main head, else the probation head. `none` when
both queues are empty. -/
def scan (pinned : κ → Bool) (q : Queues κ) : Option (Outcome κ × Queues κ) :=
  if q.fromProbation then
    (scanProbation pinned q).or (scanMain pinned q)
  else scanMain pinned q

/-- What the policy tells the cache to do. -/
structure Plan (κ : Type) where
  /-- The entries to delete, in order. -/
  victims : List (Item κ)
  /-- The queues with the victims gone and the survivors moved. -/
  queues : Queues κ
  /-- How many queue heads were examined. -/
  examined : Nat
  /-- Whether the victims hold at least the requested bytes. When false the
  cache refuses the reservation; it may still retire the victims. -/
  satisfied : Bool

/-- Chooses victims holding at least `need` bytes, examining at most `limit`
queue heads. `pinned` says which keys are pinned or in grace. -/
def plan (pinned : κ → Bool) : (limit : Nat) → Queues κ → (need : Nat) → Plan κ
  | 0, q, need => ⟨[], q, 0, need == 0⟩
  | limit + 1, q, need =>
    if need = 0 then ⟨[], q, 0, true⟩
    else
      match scan pinned q with
      | none => ⟨[], q, 0, false⟩
      | some (outcome, q') =>
        let rest := plan pinned limit q' (need - bytes outcome.victims)
        ⟨outcome.victims ++ rest.victims, rest.queues, rest.examined + 1, rest.satisfied⟩

/-! ## One scan step -/

/-- Bytes of a concatenation. -/
theorem bytes_append (a b : List (Item κ)) : bytes (a ++ b) = bytes a + bytes b := by
  induction a with
  | nil => simp [bytes]
  | cons i rest ih => simp only [List.cons_append, bytes, ih]; omega

/-- What holds of one examination. -/
structure ScanSpec (pinned : κ → Bool) (q : Queues κ) (outcome : Outcome κ) (q' : Queues κ) :
    Prop where
  /-- The bytes that left the queues are the victim's. -/
  conserves : q'.bytes + bytes outcome.victims = q.bytes
  /-- A victim is not pinned. -/
  spares : ∀ v ∈ outcome.victims, pinned v.key = false
  /-- A victim was in the queues. -/
  victim : ∀ v ∈ outcome.victims, (v.key, v.size) ∈ q.held
  /-- No entry appears from nowhere. -/
  held : ∀ x ∈ q'.held, x ∈ q.held
  /-- A promoted entry was the probation head, read and not pinned. -/
  promoted : ∀ i, outcome = .promoted i →
    q.probation.head? = some i ∧ i.accessed = true ∧ pinned i.key = false
  /-- An entry of main was in main or is the promoted entry. -/
  main : ∀ x ∈ q'.main, (∃ y ∈ q.main, y.key = x.key) ∨ ∃ i, outcome = .promoted i ∧ i.key = x.key
  /-- Probation gains nothing. -/
  probation : ∀ x ∈ q'.probation, x ∈ q.probation
  /-- No bit is set. -/
  bits : ∀ x ∈ q'.probation ++ q'.main, x.accessed = true → x ∈ q.probation ++ q.main

/-- Examining the probation head meets the specification. -/
theorem scanProbation_spec {pinned : κ → Bool} {q q' : Queues κ} {outcome : Outcome κ}
    (h : scanProbation pinned q = some (outcome, q')) : ScanSpec pinned q outcome q' := by
  unfold scanProbation at h
  split at h
  · simp at h
  · next i rest eq =>
    split at h
    · cases h
      constructor <;>
        simp_all [Queues.bytes, Queues.held, Outcome.victims, bytes, bytes_append] <;> grind
    · split at h
      · cases h
        constructor <;>
          simp_all [Queues.bytes, Queues.held, Outcome.victims, bytes, bytes_append] <;> grind
      · cases h
        constructor <;> simp_all [Queues.bytes, Queues.held, Outcome.victims, bytes] <;> grind

/-- Examining the main head meets the specification. -/
theorem scanMain_spec {pinned : κ → Bool} {q q' : Queues κ} {outcome : Outcome κ}
    (h : scanMain pinned q = some (outcome, q')) : ScanSpec pinned q outcome q' := by
  unfold scanMain at h
  split at h
  · simp at h
  · next i rest eq =>
    split at h
    · cases h
      constructor <;>
        simp_all [Queues.bytes, Queues.held, Outcome.victims, bytes, bytes_append] <;> grind
    · split at h
      · cases h
        constructor <;>
          simp_all [Queues.bytes, Queues.held, Outcome.victims, bytes, bytes_append] <;> grind
      · cases h
        constructor <;> simp_all [Queues.bytes, Queues.held, Outcome.victims, bytes] <;> grind

/-- Every examination meets the specification. -/
theorem scan_spec {pinned : κ → Bool} {q q' : Queues κ} {outcome : Outcome κ}
    (h : scan pinned q = some (outcome, q')) : ScanSpec pinned q outcome q' := by
  unfold scan at h
  split at h
  · cases probation : scanProbation pinned q with
    | some r =>
      simp only [probation, Option.some_or, Option.some.injEq] at h
      exact scanProbation_spec (h ▸ probation)
    | none =>
      simp only [probation, Option.none_or] at h
      exact scanMain_spec h
  · exact scanMain_spec h

/-! ## The policy's promises -/

/-- A newly admitted entry enters probation, at the tail, with its access bit
clear; main is untouched. -/
theorem insert_probation (q : Queues κ) (key : κ) (size : Nat) :
    (insert q key size).probation = q.probation ++ [⟨key, size, false⟩] ∧
      (insert q key size).main = q.main :=
  ⟨rfl, rfl⟩

/-- An entry is promoted only from the head of probation, only if it was read
since it was inserted, and never for being pinned. -/
theorem promoted_accessed {pinned : κ → Bool} {q q' : Queues κ} {i : Item κ}
    (h : scan pinned q = some (.promoted i, q')) :
    q.probation.head? = some i ∧ i.accessed = true ∧ pinned i.key = false :=
  (scan_spec h).promoted i rfl

/-- Promotion is the only way into main: after an examination every entry of
main was already in main or is the entry just promoted. -/
theorem main_grows_by_promotion {pinned : κ → Bool} {q q' : Queues κ} {outcome : Outcome κ}
    (h : scan pinned q = some (outcome, q')) {x : Item κ} (mem : x ∈ q'.main) :
    (∃ y ∈ q.main, y.key = x.key) ∨ ∃ i, outcome = .promoted i ∧ i.key = x.key :=
  (scan_spec h).main x mem

/-- Examining sets no access bit: an entry whose bit is set afterwards had it
set before. Only `access` sets a bit, so the bit that promotes an entry was
set by a read after its insertion and before it reached the head. -/
theorem scan_sets_no_bit {pinned : κ → Bool} {q q' : Queues κ} {outcome : Outcome κ}
    (h : scan pinned q = some (outcome, q')) {x : Item κ} (mem : x ∈ q'.probation ++ q'.main)
    (set : x.accessed = true) : x ∈ q.probation ++ q.main :=
  (scan_spec h).bits x mem set

/-- A plan examines at most the scan limit. -/
theorem plan_examined (pinned : κ → Bool) :
    ∀ (limit : Nat) (q : Queues κ) (need : Nat), (plan pinned limit q need).examined ≤ limit
  | 0, _, _ => Nat.le_refl 0
  | limit + 1, q, need => by
    simp only [plan]
    split
    · exact Nat.zero_le _
    · split
      · exact Nat.zero_le _
      · exact Nat.succ_le_succ (plan_examined pinned limit _ _)

/-- A satisfied plan's victims hold at least the requested bytes. A plan that
is not satisfied reports that it cannot free them. -/
theorem plan_frees (pinned : κ → Bool) :
    ∀ (limit : Nat) (q : Queues κ) (need : Nat),
      (plan pinned limit q need).satisfied = true → need ≤ bytes (plan pinned limit q need).victims
  | 0, _, need => by
    simp only [plan, beq_iff_eq]
    omega
  | limit + 1, q, need => by
    simp only [plan]
    split
    · omega
    · split
      · simp
      · next outcome q' _ =>
        intro satisfied
        have ih := plan_frees pinned limit q' (need - bytes outcome.victims) satisfied
        rw [bytes_append]
        omega

/-- The queues after a plan hold the bytes of the queues before less the
victims: retiring the victims frees exactly their bytes. -/
theorem plan_conserves (pinned : κ → Bool) :
    ∀ (limit : Nat) (q : Queues κ) (need : Nat),
      (plan pinned limit q need).queues.bytes + bytes (plan pinned limit q need).victims = q.bytes
  | 0, _, _ => rfl
  | limit + 1, q, need => by
    simp only [plan]
    split
    · rfl
    · split
      · rfl
      · next outcome q' found =>
        have ih := plan_conserves pinned limit q' (need - bytes outcome.victims)
        have step := (scan_spec found).conserves
        dsimp only
        rw [bytes_append]
        omega

/-- No victim is pinned or in grace. -/
theorem plan_spares (pinned : κ → Bool) :
    ∀ (limit : Nat) (q : Queues κ) (need : Nat),
      ∀ v ∈ (plan pinned limit q need).victims, pinned v.key = false
  | 0, _, _ => fun _ mem => by simp [plan] at mem
  | limit + 1, q, need => by
    simp only [plan]
    split
    · exact fun _ mem => by simp at mem
    · split
      · exact fun _ mem => by simp at mem
      · next outcome q' found =>
        intro v mem
        cases List.mem_append.mp mem with
        | inl now => exact (scan_spec found).spares v now
        | inr later => exact plan_spares pinned limit q' _ v later

/-- Every victim is an entry of the queues the plan started from, with the
size the queues recorded for it. -/
theorem plan_victims_held (pinned : κ → Bool) :
    ∀ (limit : Nat) (q : Queues κ) (need : Nat),
      ∀ v ∈ (plan pinned limit q need).victims, (v.key, v.size) ∈ q.held
  | 0, _, _ => fun _ mem => by simp [plan] at mem
  | limit + 1, q, need => by
    simp only [plan]
    split
    · exact fun _ mem => by simp at mem
    · split
      · exact fun _ mem => by simp at mem
      · next outcome q' found =>
        intro v mem
        cases List.mem_append.mp mem with
        | inl now => exact (scan_spec found).victim v now
        | inr later =>
          exact (scan_spec found).held _ (plan_victims_held pinned limit q' _ v later)

end Terrane.Host.Evict
