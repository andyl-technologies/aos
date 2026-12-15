import Terrane.Host.Cache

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
  promoted for being pinned. When every entry in the preferred queue is
  pinned, `scan` falls back to scanning the other queue so a fully-pinned
  queue can never starve eviction (`scan_falls_back`).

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
* `plan_keys`, `plan_distinct`: a plan invents no key and names none twice.
* `scan_falls_back`: whenever either queue holds an unpinned entry and the scan
  limit is large enough, eviction falls back across a fully-pinned preferred
  queue and finds a victim.
* `planPreferring_spec`, `planPreferring_examined`: the preferring plan takes
  covered entries first, spares pinned ones, frees what it says, and accounts
  for every examined entry within `limit`.
* `plan_evictable`: run with the cache's own pins over queues that describe
  the cache, every victim is a distinct, resident, unpinned entry, so
  `Cache.apply (.retire ...)` accepts each.
* `evict_inv`, `evict_frees`: deleting the victims keeps `Cache.Inv` and
  gives back exactly their bytes.
* `reserveEvicting_inv`, `reserveEvicting_succeeds`: reserve-then-evict
  either yields a state with the reservation recorded and the invariant
  intact, which it does whenever its one bounded plan is satisfied, or
  refuses and changes nothing.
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

/-- The keys of both queues. -/
def Queues.keys (q : Queues κ) : List κ :=
  (q.probation ++ q.main).map (·.key)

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

/-- Whether a list of items contains at least one unpinned entry. -/
def hasUnpinned (pinned : κ → Bool) (items : List (Item κ)) : Bool :=
  items.any fun i => !pinned i.key

/-- Whether the next entry examined is the probation head when both queues
have unpinned entries: probation is over its target, or main is empty. -/
def Queues.fromProbation (q : Queues κ) : Bool :=
  decide (q.probationTarget < Evict.bytes q.probation) || q.main.isEmpty

/-- Whether `scan` examines probation rather than main: uses `fromProbation`
when the preferred queue has an unpinned entry, and falls back to the other
queue whenever every entry in the preferred queue is pinned so a fully-pinned
queue cannot spin until `scanLimit` runs out. -/
def Queues.pickProbation (pinned : κ → Bool) (q : Queues κ) : Bool :=
  if q.fromProbation then
    hasUnpinned pinned q.probation || q.main.isEmpty
  else
    !hasUnpinned pinned q.main && !q.probation.isEmpty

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

/-- Examines one entry: chooses probation or main according to `pickProbation`
(falling back to the other queue when the preferred queue is empty or every
entry in it is pinned). `none` when both queues are empty. -/
def scan (pinned : κ → Bool) (q : Queues κ) : Option (Outcome κ × Queues κ) :=
  if q.pickProbation pinned then
    (scanProbation pinned q).or (scanMain pinned q)
  else
    (scanMain pinned q).or (scanProbation pinned q)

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
  /-- No key appears from nowhere. -/
  keys : ∀ k ∈ outcome.victims.map (·.key) ++ q'.keys, k ∈ q.keys
  /-- No key is duplicated: a victim is not also left in a queue. -/
  distinct : q.keys.Nodup → (outcome.victims.map (·.key) ++ q'.keys).Nodup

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
        simp_all [Queues.bytes, Queues.held, Queues.keys, Outcome.victims, bytes, bytes_append,
          List.nodup_append] <;> grind
    · split at h
      · cases h
        constructor <;>
          simp_all [Queues.bytes, Queues.held, Queues.keys, Outcome.victims, bytes, bytes_append,
          List.nodup_append] <;> grind
      · cases h
        constructor <;>
          simp_all [Queues.bytes, Queues.held, Queues.keys, Outcome.victims, bytes,
            List.nodup_append] <;> grind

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
        simp_all [Queues.bytes, Queues.held, Queues.keys, Outcome.victims, bytes, bytes_append,
          List.nodup_append] <;> grind
    · split at h
      · cases h
        constructor <;>
          simp_all [Queues.bytes, Queues.held, Queues.keys, Outcome.victims, bytes, bytes_append,
          List.nodup_append] <;> grind
      · cases h
        constructor <;>
          simp_all [Queues.bytes, Queues.held, Queues.keys, Outcome.victims, bytes,
            List.nodup_append] <;> grind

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
  · cases main : scanMain pinned q with
    | some r =>
      simp only [main, Option.some_or, Option.some.injEq] at h
      exact scanMain_spec (h ▸ main)
    | none =>
      simp only [main, Option.none_or] at h
      exact scanProbation_spec h

/-! ## Fallback across a fully-pinned queue -/

/-- Number of leading pinned entries before the first unpinned entry. -/
def leadPinned (pinned : κ → Bool) : List (Item κ) → Nat
  | [] => 0
  | i :: rest => if pinned i.key then 1 + leadPinned pinned rest else 0

/-- Number of unpinned entries with their access bit set. -/
def unpinnedAccessed (pinned : κ → Bool) : List (Item κ) → Nat
  | [] => 0
  | i :: rest => (if !pinned i.key && i.accessed then 1 else 0) + unpinnedAccessed pinned rest

/-- Progress measure bounding how many non-evicting `scan` steps can occur
before an unpinned entry is evicted. -/
def scanMeasure (pinned : κ → Bool) (q : Queues κ) : Nat :=
  let total := q.probation.length + q.main.length
  let activeLead :=
    if q.pickProbation pinned then leadPinned pinned q.probation
    else leadPinned pinned q.main
  (q.probation.length + unpinnedAccessed pinned q.main) * (total + 1) + activeLead

theorem leadPinned_le_length (pinned : κ → Bool) :
    ∀ items : List (Item κ), leadPinned pinned items ≤ items.length
  | [] => Nat.le_refl 0
  | i :: rest => by
    have ih := leadPinned_le_length pinned rest
    simp only [leadPinned, List.length_cons]
    split <;> omega

theorem leadPinned_append_pinned (pinned : κ → Bool) (i : Item κ) :
    ∀ rest : List (Item κ), hasUnpinned pinned rest = true →
      leadPinned pinned (rest ++ [i]) = leadPinned pinned rest
  | [], h => by simp [hasUnpinned] at h
  | x :: xs, h => by
    simp only [List.cons_append, leadPinned]
    cases pin : pinned x.key with
    | false => rfl
    | true =>
      have inTail : hasUnpinned pinned xs = true := by
        simpa [hasUnpinned, pin] using h
      simp [leadPinned_append_pinned pinned i xs inTail]

theorem unpinnedAccessed_le_length (pinned : κ → Bool) :
    ∀ items : List (Item κ), unpinnedAccessed pinned items ≤ items.length
  | [] => Nat.le_refl 0
  | i :: rest => by
    have ih := unpinnedAccessed_le_length pinned rest
    simp only [unpinnedAccessed, List.length_cons]
    split <;> omega

theorem unpinnedAccessed_append (pinned : κ → Bool) (a b : List (Item κ)) :
    unpinnedAccessed pinned (a ++ b) = unpinnedAccessed pinned a + unpinnedAccessed pinned b := by
  induction a with
  | nil => simp [unpinnedAccessed]
  | cons i rest ih =>
    simp only [List.cons_append, unpinnedAccessed, ih]
    omega

theorem hasUnpinned_append (pinned : κ → Bool) (a b : List (Item κ)) :
    hasUnpinned pinned (a ++ b) = (hasUnpinned pinned a || hasUnpinned pinned b) := by
  simp [hasUnpinned, List.any_append]

theorem scanMeasure_lt_bound (pinned : κ → Bool) (q : Queues κ) :
    scanMeasure pinned q <
      (q.probation.length + q.main.length + 1) * (q.probation.length + q.main.length + 1) := by
  have hacc := unpinnedAccessed_le_length pinned q.main
  have hlead : (if q.pickProbation pinned then leadPinned pinned q.probation
      else leadPinned pinned q.main) ≤ q.probation.length + q.main.length := by
    split
    · exact Nat.le_trans (leadPinned_le_length pinned q.probation) (Nat.le_add_right _ _)
    · exact Nat.le_trans (leadPinned_le_length pinned q.main) (Nat.le_add_left _ _)
  unfold scanMeasure
  dsimp only
  have hmul : (q.probation.length + unpinnedAccessed pinned q.main) *
      (q.probation.length + q.main.length + 1) ≤
      (q.probation.length + q.main.length) * (q.probation.length + q.main.length + 1) :=
    Nat.mul_le_mul_right _ (by omega)
  have hsq : (q.probation.length + q.main.length) * (q.probation.length + q.main.length + 1) +
      (q.probation.length + q.main.length + 1) =
      (q.probation.length + q.main.length + 1) * (q.probation.length + q.main.length + 1) := by
    rw [Nat.succ_mul]
  omega

/-- When probation is preferred but every entry in it is pinned and main is
non-empty, `scan` falls back to examining main. -/
theorem scan_falls_back_probation {pinned : κ → Bool} {q : Queues κ}
    (pref : q.fromProbation = true) (allPinned : hasUnpinned pinned q.probation = false)
    (nonEmpty : q.main ≠ []) : scan pinned q = scanMain pinned q := by
  cases hm : q.main with
  | nil => exact absurd hm nonEmpty
  | cons m ms =>
    simp only [scan, Queues.pickProbation, pref, allPinned, hm, List.isEmpty_cons, Bool.or_self,
      Bool.false_eq_true, ↓reduceIte, scanMain]
    split <;> try split
    all_goals rfl

/-- When main is preferred but every entry in it is pinned and probation is
non-empty, `scan` falls back to examining probation. -/
theorem scan_falls_back_main {pinned : κ → Bool} {q : Queues κ}
    (pref : q.fromProbation = false) (allPinned : hasUnpinned pinned q.main = false)
    (nonEmpty : q.probation ≠ []) : scan pinned q = scanProbation pinned q := by
  cases hp : q.probation with
  | nil => exact absurd hp nonEmpty
  | cons p ps =>
    simp only [scan, Queues.pickProbation, pref, allPinned, hp, List.isEmpty_cons, Bool.not_false,
      Bool.and_self, Bool.false_eq_true, ↓reduceIte, scanProbation]
    split <;> try split
    all_goals rfl

/-- Every scan step on queues holding at least one unpinned entry either
evicts a victim or strictly decreases `scanMeasure` while keeping an unpinned
entry present. -/
theorem scan_progress {pinned : κ → Bool} {q : Queues κ}
    (anyUnpinned : hasUnpinned pinned (q.probation ++ q.main) = true) :
    ∃ outcome q', scan pinned q = some (outcome, q') ∧
      (outcome.victims ≠ [] ∨
        (hasUnpinned pinned (q'.probation ++ q'.main) = true ∧
          scanMeasure pinned q' < scanMeasure pinned q)) := by
  rw [hasUnpinned_append, Bool.or_eq_true] at anyUnpinned
  cases pick : q.pickProbation pinned with
  | true =>
    have hprob : hasUnpinned pinned q.probation = true := by
      unfold Queues.pickProbation at pick
      split at pick
      · cases h : hasUnpinned pinned q.probation with
        | true => rfl
        | false =>
          simp only [h, Bool.false_or] at pick
          have hme : q.main = [] := List.isEmpty_iff.mp pick
          rcases anyUnpinned with hp | hm
          · rw [h] at hp; cases hp
          · simp [hme, hasUnpinned] at hm
      · simp only [Bool.and_eq_true, Bool.not_eq_true'] at pick
        rcases anyUnpinned with hp | hm
        · exact hp
        · rw [pick.1] at hm; cases hm
    cases hp : q.probation with
    | nil => simp [hp, hasUnpinned] at hprob
    | cons i rest =>
      cases pin : pinned i.key with
      | true =>
        have hrest : hasUnpinned pinned rest = true := by
          simpa [hp, hasUnpinned, pin] using hprob
        let q' : Queues κ := { q with probation := rest ++ [i] }
        refine ⟨.kept i, q', ?_, .inr ⟨?_, ?_⟩⟩
        · simp [scan, pick, scanProbation, hp, pin, q']
        · rw [hasUnpinned_append, Bool.or_eq_true]
          exact .inl (by simp [q', hasUnpinned_append, hrest])
        · have hbytes : bytes (rest ++ [i]) = bytes (i :: rest) := by
            simp [bytes_append, bytes]; omega
          have hfrom : q'.fromProbation = q.fromProbation := by
            simp [Queues.fromProbation, Queues.probationTarget, q', hp, hbytes]
          have hhas : hasUnpinned pinned q'.probation = true := by
            simp [q', hasUnpinned_append, hrest]
          have hne : (rest ++ [i]).isEmpty = false := by cases rest <;> rfl
          have hpick' : q'.pickProbation pinned = true := by
            unfold Queues.pickProbation at pick ⊢
            rw [hfrom]
            cases hf : q.fromProbation with
            | true => simp [hhas]
            | false =>
              simp only [hf, Bool.false_eq_true, ↓reduceIte, hp, List.isEmpty_cons, Bool.not_false,
                Bool.and_true] at pick
              simp [q', hne, pick]
          have hlen : (rest ++ [i]).length = (i :: rest).length := by simp
          have hlead : leadPinned pinned (rest ++ [i]) = leadPinned pinned rest :=
            leadPinned_append_pinned pinned i rest hrest
          unfold scanMeasure
          rw [pick, hpick']
          dsimp only [q']
          rw [hp, hlen, hlead]
          simp only [↓reduceIte, leadPinned, pin]
          omega
      | false =>
        cases acc : i.accessed with
        | false =>
          refine ⟨.evicted i, { q with probation := rest }, ?_, .inl (by simp [Outcome.victims])⟩
          simp [scan, pick, scanProbation, hp, pin, acc]
        | true =>
          let q' : Queues κ :=
            { q with probation := rest, main := q.main ++ [{ i with accessed := false }] }
          refine ⟨.promoted i, q', ?_, .inr ⟨?_, ?_⟩⟩
          · simp [scan, pick, scanProbation, hp, pin, acc, q']
          · rw [hasUnpinned_append, Bool.or_eq_true]
            exact .inr (by simp [q', hasUnpinned, pin])
          · have hacc' : unpinnedAccessed pinned q'.main = unpinnedAccessed pinned q.main := by
              simp [q', unpinnedAccessed_append, unpinnedAccessed]
            have htot : q'.probation.length + q'.main.length =
                q.probation.length + q.main.length := by
              simp [q', hp]; omega
            have hlead' : (if q'.pickProbation pinned then leadPinned pinned q'.probation
                else leadPinned pinned q'.main) ≤ q.probation.length + q.main.length := by
              split
              · have := leadPinned_le_length pinned q'.probation; omega
              · have := leadPinned_le_length pinned q'.main; omega
            unfold scanMeasure
            rw [pick, hacc', htot]
            dsimp only
            have hplen : q'.probation.length + 1 = q.probation.length := by simp [q', hp]
            have hsum : (q'.probation.length + unpinnedAccessed pinned q.main) + 1 =
                q.probation.length + unpinnedAccessed pinned q.main := by omega
            have hmul : (q'.probation.length + unpinnedAccessed pinned q.main) *
                (q.probation.length + q.main.length + 1) +
                (q.probation.length + q.main.length + 1) =
                (q.probation.length + unpinnedAccessed pinned q.main) *
                (q.probation.length + q.main.length + 1) := by
              rw [← hsum]
              exact (Nat.succ_mul _ _).symm
            omega
  | false =>
    have hmain : hasUnpinned pinned q.main = true := by
      unfold Queues.pickProbation at pick
      split at pick
      · simp only [Bool.or_eq_false_iff] at pick
        rcases anyUnpinned with hp | hm
        · rw [pick.1] at hp; cases hp
        · exact hm
      · cases h : hasUnpinned pinned q.main with
        | true => rfl
        | false =>
          simp only [h, Bool.not_false, Bool.true_and, Bool.not_eq_false'] at pick
          have hpe : q.probation = [] := List.isEmpty_iff.mp pick
          rcases anyUnpinned with hp | hm
          · simp [hpe, hasUnpinned] at hp
          · rw [h] at hm; cases hm
    cases hm : q.main with
    | nil => simp [hm, hasUnpinned] at hmain
    | cons i rest =>
      cases pin : pinned i.key with
      | true =>
        have hrest : hasUnpinned pinned rest = true := by
          simpa [hm, hasUnpinned, pin] using hmain
        let q' : Queues κ := { q with main := rest ++ [i] }
        refine ⟨.kept i, q', ?_, .inr ⟨?_, ?_⟩⟩
        · simp [scan, pick, scanMain, hm, pin, q']
        · rw [hasUnpinned_append, Bool.or_eq_true]
          exact .inr (by simp [q', hasUnpinned_append, hrest])
        · have hne : (rest ++ [i]).isEmpty = false := by
            cases rest <;> rfl
          have hfrom : q'.fromProbation = q.fromProbation := by
            simp only [Queues.fromProbation, Queues.probationTarget, q', hm, hne,
              List.isEmpty_cons, Bool.or_false]
            rfl
          have hhas : hasUnpinned pinned q'.main = true := by
            simp [q', hasUnpinned_append, hrest]
          have hpick' : q'.pickProbation pinned = false := by
            unfold Queues.pickProbation at pick ⊢
            rw [hfrom]
            cases hf : q.fromProbation with
            | true =>
              simp only [hf, ↓reduceIte, hm, List.isEmpty_cons, Bool.or_false] at pick
              simp [q', hne, pick]
            | false => simp [hhas]
          have hacc' : unpinnedAccessed pinned (rest ++ [i]) =
              unpinnedAccessed pinned (i :: rest) := by
            simp [unpinnedAccessed_append, unpinnedAccessed, pin]
          have hlen : (rest ++ [i]).length = (i :: rest).length := by simp
          have hlead : leadPinned pinned (rest ++ [i]) = leadPinned pinned rest :=
            leadPinned_append_pinned pinned i rest hrest
          unfold scanMeasure
          rw [pick, hpick']
          dsimp only [q']
          rw [hm, hlen, hacc', hlead]
          simp only [Bool.false_eq_true, ↓reduceIte, leadPinned, pin]
          omega
      | false =>
        cases acc : i.accessed with
        | false =>
          refine ⟨.evicted i, { q with main := rest }, ?_, .inl (by simp [Outcome.victims])⟩
          simp [scan, pick, scanMain, hm, pin, acc]
        | true =>
          let q' : Queues κ := { q with main := rest ++ [{ i with accessed := false }] }
          refine ⟨.kept i, q', ?_, .inr ⟨?_, ?_⟩⟩
          · simp [scan, pick, scanMain, hm, pin, acc, q']
          · rw [hasUnpinned_append, Bool.or_eq_true]
            exact .inr (by simp [q', hasUnpinned, pin])
          · have hacc' : unpinnedAccessed pinned q'.main + 1 = unpinnedAccessed pinned q.main := by
              simp [q', hm, unpinnedAccessed_append, unpinnedAccessed, pin, acc]; omega
            have htot : q'.probation.length + q'.main.length =
                q.probation.length + q.main.length := by
              simp [q', hm]
            have hlead' : (if q'.pickProbation pinned then leadPinned pinned q'.probation
                else leadPinned pinned q'.main) ≤ q.probation.length + q.main.length := by
              split
              · have := leadPinned_le_length pinned q'.probation; omega
              · have := leadPinned_le_length pinned q'.main; omega
            unfold scanMeasure
            rw [pick, htot]
            dsimp only
            have hplen : q'.probation.length = q.probation.length := rfl
            have hsum : (q'.probation.length + unpinnedAccessed pinned q'.main) + 1 =
                q.probation.length + unpinnedAccessed pinned q.main := by omega
            have hmul : (q'.probation.length + unpinnedAccessed pinned q'.main) *
                (q.probation.length + q.main.length + 1) +
                (q.probation.length + q.main.length + 1) =
                (q.probation.length + unpinnedAccessed pinned q.main) *
                (q.probation.length + q.main.length + 1) := by
              rw [← hsum]
              exact (Nat.succ_mul _ _).symm
            omega

/-- With a budget strictly greater than `scanMeasure`, `plan` finds at least
one victim whenever any entry in either queue is unpinned. -/
theorem plan_finds_victim (pinned : κ → Bool) :
    ∀ (limit : Nat) (q : Queues κ) (need : Nat), 0 < need →
      hasUnpinned pinned (q.probation ++ q.main) = true → scanMeasure pinned q < limit →
      (plan pinned limit q need).victims ≠ []
  | 0, _, _, _, _, hlt => by omega
  | limit + 1, q, need, hneed, anyUnpinned, hlt => by
    obtain ⟨outcome, q', hscan, hstep⟩ := scan_progress anyUnpinned
    have hne : need ≠ 0 := by omega
    simp only [plan, hne, ↓reduceIte, hscan]
    cases hstep with
    | inl evicted =>
      intro hempty
      exact evicted (List.append_eq_nil_iff.mp hempty).1
    | inr cont =>
      cases hv : outcome.victims with
      | cons v vs => simp
      | nil =>
        have hzero : bytes outcome.victims = 0 := by simp [hv, bytes]
        have ih := plan_finds_victim pinned limit q' (need - bytes outcome.victims)
          (by omega) cont.1 (by omega)
        simpa [hv] using ih

/-- If any entry in either queue is unpinned and `scanLimit` is at least
`(q.probation.length + q.main.length + 1)^2`, `plan` falls back across any
fully-pinned queue and finds a victim. -/
theorem scan_falls_back {pinned : κ → Bool} {limit need : Nat} {q : Queues κ}
    (hneed : 0 < need) (unpinned : ∃ i ∈ q.probation ++ q.main, pinned i.key = false)
    (budget : (q.probation.length + q.main.length + 1) *
      (q.probation.length + q.main.length + 1) ≤ limit) :
    (plan pinned limit q need).victims ≠ [] := by
  have has : hasUnpinned pinned (q.probation ++ q.main) = true := by
    obtain ⟨i, mem, hpin⟩ := unpinned
    exact List.any_eq_true.mpr ⟨i, mem, by simp [hpin]⟩
  exact plan_finds_victim pinned limit q need hneed has
    (Nat.lt_of_lt_of_le (scanMeasure_lt_bound pinned q) budget)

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

/-- Every key a plan names, as a victim or as a survivor, was in the queues. -/
theorem plan_keys (pinned : κ → Bool) :
    ∀ (limit : Nat) (q : Queues κ) (need : Nat),
      ∀ k ∈ (plan pinned limit q need).victims.map (·.key) ++
          (plan pinned limit q need).queues.keys,
        k ∈ q.keys
  | 0, _, _ => fun k mem => by simpa [plan] using mem
  | limit + 1, q, need => by
    simp only [plan]
    split
    · exact fun k mem => by simpa using mem
    · split
      · exact fun k mem => by simpa using mem
      · next outcome q' found =>
        have ih := plan_keys pinned limit q' (need - bytes outcome.victims)
        have step := (scan_spec found).keys
        intro k mem
        simp only [List.map_append, List.mem_append] at mem ih step ⊢
        grind

/-- With distinct keys in the queues, a plan's victims are distinct and none
of them is left in a queue. -/
theorem plan_distinct (pinned : κ → Bool) :
    ∀ (limit : Nat) (q : Queues κ) (need : Nat), q.keys.Nodup →
      ((plan pinned limit q need).victims.map (·.key) ++
        (plan pinned limit q need).queues.keys).Nodup
  | 0, _, _ => fun distinct => by simpa [plan] using distinct
  | limit + 1, q, need => by
    simp only [plan]
    split
    · exact fun distinct => by simpa using distinct
    · split
      · exact fun distinct => by simpa using distinct
      · next outcome q' found =>
        intro distinct
        have step := (scan_spec found).distinct distinct
        have ih := plan_distinct pinned limit q' (need - bytes outcome.victims)
          (List.nodup_append.mp step).2.1
        have inside := plan_keys pinned limit q' (need - bytes outcome.victims)
        simp only [List.map_append, List.nodup_append, List.mem_append] at step ih inside ⊢
        grind

/-! ## Covered entries first

A chunk body is *covered* when a resident sealed file was assembled from it:
a read of those bytes can be served from the sealed file, so the chunk body
is a second copy. `planPreferring` takes covered, unpinned entries first, in
queue order, from the first `limit` entries of each queue, and only then
runs the ordinary plan for what is still needed. Bytes are therefore stored
once when space is short. This is a preference of the eviction order and
nothing more: while space is plentiful both copies stay, and no invariant
says otherwise. -/

/-- Takes covered, unpinned entries from the first `window` entries of a
queue until `need` bytes are taken. Returns the victims, what is left, and
how many entries were examined. -/
def coveredFirst (pinned covered : κ → Bool) :
    (window : Nat) → List (Item κ) → (need : Nat) → List (Item κ) × List (Item κ) × Nat
  | 0, items, _ => ([], items, 0)
  | _ + 1, [], _ => ([], [], 0)
  | window + 1, i :: rest, need =>
    if need = 0 then ([], i :: rest, 0)
    else if covered i.key && !pinned i.key then
      let r := coveredFirst pinned covered window rest (need - i.size)
      (i :: r.1, r.2.1, r.2.2 + 1)
    else
      let r := coveredFirst pinned covered window rest need
      (r.1, i :: r.2.1, r.2.2 + 1)

/-- A plan that evicts covered entries before any other, sharing one
`limit` examination budget across both covered passes and the ordinary scan.
The covered-preference passes are capped to `limit / 2` examinations so the
fallback S3-FIFO `plan` always retains at least `limit - limit / 2` budget
(at least 1 step whenever `limit ≥ 1`) and uncovered queues cannot starve
eviction. -/
def planPreferring (pinned covered : κ → Bool) (limit : Nat) (q : Queues κ) (need : Nat) :
    Plan κ :=
  let coveredLimit := limit / 2
  let a := coveredFirst pinned covered coveredLimit q.probation need
  let b := coveredFirst pinned covered (coveredLimit - a.2.2) q.main (need - bytes a.1)
  let p := plan pinned (limit - a.2.2 - b.2.2)
    { q with probation := a.2.1, main := b.2.1 } (need - bytes a.1 - bytes b.1)
  { p with
    victims := a.1 ++ b.1 ++ p.victims
    examined := a.2.2 + b.2.2 + p.examined }

/-- What `coveredFirst` takes is covered and unpinned, it loses no bytes, and
it examines at most `window` entries. -/
theorem coveredFirst_spec (pinned covered : κ → Bool) :
    ∀ (window : Nat) (items : List (Item κ)) (need : Nat),
      (∀ v ∈ (coveredFirst pinned covered window items need).1,
        covered v.key = true ∧ pinned v.key = false) ∧
      bytes (coveredFirst pinned covered window items need).1 +
        bytes (coveredFirst pinned covered window items need).2.1 = bytes items ∧
      (coveredFirst pinned covered window items need).2.2 ≤ window
  | 0, _, _ => ⟨fun _ mem => by simp [coveredFirst] at mem, by simp [coveredFirst, bytes],
      Nat.le_refl 0⟩
  | _ + 1, [], _ => ⟨fun _ mem => by simp [coveredFirst] at mem, by simp [coveredFirst, bytes],
      Nat.zero_le _⟩
  | window + 1, i :: rest, need => by
    simp only [coveredFirst]
    split
    · exact ⟨fun _ mem => by simp at mem, by simp [bytes], Nat.zero_le _⟩
    · split
      · next take =>
        have ih := coveredFirst_spec pinned covered window rest (need - i.size)
        simp only [Bool.and_eq_true, Bool.not_eq_true'] at take
        refine ⟨fun v mem => ?_, by simp only [bytes]; omega, by dsimp only; omega⟩
        cases List.mem_cons.mp mem with
        | inl head => exact head ▸ take
        | inr tail => exact ih.1 v tail
      · have ih := coveredFirst_spec pinned covered window rest need
        exact ⟨ih.1, by simp only [bytes]; omega, by dsimp only; omega⟩

/-- When `coveredFirst` takes no victims, the queue is returned unchanged. -/
theorem coveredFirst_nil_unchanged (pinned covered : κ → Bool) :
    ∀ (window : Nat) (items : List (Item κ)) (need : Nat),
      (coveredFirst pinned covered window items need).1 = [] →
      (coveredFirst pinned covered window items need).2.1 = items
  | 0, _, _, _ => rfl
  | _ + 1, [], _, _ => rfl
  | window + 1, i :: rest, need, hnil => by
    simp only [coveredFirst] at hnil ⊢
    split at hnil
    · next hz => simp [hz]
    · split at hnil
      · simp at hnil
      · next hne hskip =>
        simp only [hne, ↓reduceIte, hskip]
        exact congrArg (i :: ·) (coveredFirst_nil_unchanged pinned covered window rest need hnil)

/-- A preferring plan examines at most `limit` entries across both covered
passes and the ordinary scan. -/
theorem planPreferring_examined (pinned covered : κ → Bool) (limit : Nat) (q : Queues κ)
    (need : Nat) : (planPreferring pinned covered limit q need).examined ≤ limit := by
  have ha := (coveredFirst_spec pinned covered (limit / 2) q.probation need).2.2
  have hb := (coveredFirst_spec pinned covered (limit / 2 - (coveredFirst pinned covered (limit / 2)
    q.probation need).2.2) q.main (need - bytes (coveredFirst pinned covered (limit / 2) q.probation
    need).1)).2.2
  have hp := plan_examined pinned (limit - (coveredFirst pinned covered (limit / 2) q.probation need).2.2 -
    (coveredFirst pinned covered (limit / 2 - (coveredFirst pinned covered (limit / 2) q.probation need).2.2)
      q.main (need - bytes (coveredFirst pinned covered (limit / 2) q.probation need).1)).2.2)
    { q with
      probation := (coveredFirst pinned covered (limit / 2) q.probation need).2.1
      main := (coveredFirst pinned covered (limit / 2 - (coveredFirst pinned covered (limit / 2) q.probation
        need).2.2) q.main (need - bytes (coveredFirst pinned covered (limit / 2) q.probation
        need).1)).2.1 }
    (need - bytes (coveredFirst pinned covered (limit / 2) q.probation need).1 -
      bytes (coveredFirst pinned covered (limit / 2 - (coveredFirst pinned covered (limit / 2) q.probation
        need).2.2) q.main (need - bytes (coveredFirst pinned covered (limit / 2) q.probation need).1)).1)
  simp only [planPreferring]
  omega

/-- A preferring plan's victims are the covered entries taken first, followed
by an ordinary plan's victims; none is pinned; it examines at most `limit`
entries; and when it is satisfied they hold at least the requested bytes. -/
theorem planPreferring_spec (pinned covered : κ → Bool) (limit : Nat) (q : Queues κ)
    (need : Nat) :
    let p := planPreferring pinned covered limit q need
    (∃ first rest, p.victims = first ++ rest ∧ ∀ v ∈ first, covered v.key = true) ∧
      (∀ v ∈ p.victims, pinned v.key = false) ∧ p.examined ≤ limit ∧
      (p.satisfied = true → need ≤ bytes p.victims) := by
  have a := coveredFirst_spec pinned covered (limit / 2) q.probation need
  have b := coveredFirst_spec pinned covered (limit / 2 - (coveredFirst pinned covered (limit / 2)
    q.probation need).2.2) q.main (need - bytes (coveredFirst pinned covered (limit / 2) q.probation
    need).1)
  refine ⟨⟨_, _, rfl, fun v mem => ?_⟩, fun v mem => ?_,
    planPreferring_examined pinned covered limit q need, fun satisfied => ?_⟩
  · cases List.mem_append.mp mem with
    | inl first => exact (a.1 v first).1
    | inr second => exact (b.1 v second).1
  · simp only [planPreferring, List.mem_append] at mem
    rcases mem with (first | second) | later
    · exact (a.1 v first).2
    · exact (b.1 v second).2
    · exact plan_spares pinned _ _ _ v later
  · have frees := plan_frees pinned _ _ _ satisfied
    simp only [planPreferring, bytes_append]
    omega

/-- Every item in `coveredFirst`'s victims or remaining queue came from `items`. -/
theorem coveredFirst_mem (pinned covered : κ → Bool) :
    ∀ (window : Nat) (items : List (Item κ)) (need : Nat) (v : Item κ),
      v ∈ (coveredFirst pinned covered window items need).1 ∨
        v ∈ (coveredFirst pinned covered window items need).2.1 →
      v ∈ items
  | 0, items, _, _, h => by
    simp only [coveredFirst, List.not_mem_nil, false_or] at h
    exact h
  | _ + 1, [], _, _, h => by simp [coveredFirst] at h
  | window + 1, i :: rest, need, v, h => by
    simp only [coveredFirst] at h
    split at h
    · simp only [List.not_mem_nil, false_or] at h
      exact h
    · split at h
      · rcases h with hV | hR
        · rcases List.mem_cons.mp hV with rfl | hTl
          · exact List.mem_cons_self
          · exact List.mem_cons_of_mem _ (coveredFirst_mem pinned covered window rest (need - i.size) v (.inl hTl))
        · exact List.mem_cons_of_mem _ (coveredFirst_mem pinned covered window rest (need - i.size) v (.inr hR))
      · rcases h with hV | hR
        · exact List.mem_cons_of_mem _ (coveredFirst_mem pinned covered window rest need v (.inl hV))
        · rcases List.mem_cons.mp hR with rfl | hTl
          · exact List.mem_cons_self
          · exact List.mem_cons_of_mem _ (coveredFirst_mem pinned covered window rest need v (.inr hTl))

/-- With distinct keys in `items`, `coveredFirst` partitions keys without
duplicating any key across victims and the remaining queue. -/
theorem coveredFirst_distinct (pinned covered : κ → Bool) :
    ∀ (window : Nat) (items : List (Item κ)) (need : Nat),
      (items.map (·.key)).Nodup →
      ((coveredFirst pinned covered window items need).1.map (·.key) ++
        (coveredFirst pinned covered window items need).2.1.map (·.key)).Nodup
  | 0, items, _, hNodup => by simpa [coveredFirst] using hNodup
  | _ + 1, [], _, _ => by simp [coveredFirst]
  | window + 1, i :: rest, need, hNodup => by
    simp only [List.map_cons, List.nodup_cons] at hNodup
    obtain ⟨hNotInRest, hRestNodup⟩ := hNodup
    simp only [coveredFirst]
    split
    · simp only [List.map_nil, List.nil_append, List.map_cons, List.nodup_cons]
      exact ⟨hNotInRest, hRestNodup⟩
    · split
      · have ih := coveredFirst_distinct pinned covered window rest (need - i.size) hRestNodup
        simp only [List.map_cons, List.cons_append, List.nodup_cons]
        refine ⟨fun hIn => hNotInRest ?_, ih⟩
        rcases List.mem_append.mp hIn with h1 | h2
        · obtain ⟨v, hv, hEq⟩ := List.mem_map.mp h1
          exact List.mem_map.mpr ⟨v, coveredFirst_mem pinned covered window rest (need - i.size) v (.inl hv), hEq⟩
        · obtain ⟨v, hv, hEq⟩ := List.mem_map.mp h2
          exact List.mem_map.mpr ⟨v, coveredFirst_mem pinned covered window rest (need - i.size) v (.inr hv), hEq⟩
      · have ih := coveredFirst_distinct pinned covered window rest need hRestNodup
        have hNotInBoth : i.key ∉ (coveredFirst pinned covered window rest need).1.map (·.key) ∧
            i.key ∉ (coveredFirst pinned covered window rest need).2.1.map (·.key) := by
          constructor <;> intro hIn <;>
            (obtain ⟨v, hv, hEq⟩ := List.mem_map.mp hIn;
             exact hNotInRest (List.mem_map.mpr ⟨v, coveredFirst_mem pinned covered window rest need v
               (by first | exact .inl hv | exact .inr hv), hEq⟩))
        simp only [List.map_cons, List.nodup_append, List.nodup_cons] at ih ⊢
        refine ⟨ih.1, ⟨hNotInBoth.2, ih.2.1⟩, fun a ha b hb => ?_⟩
        rcases List.mem_cons.mp hb with rfl | hbTl
        · exact fun hEq => hNotInBoth.1 (hEq ▸ ha)
        · exact ih.2.2 a ha b hbTl

/-- With distinct keys in `q`, `planPreferring`'s victims are distinct and none
of them remains in its output queues. -/
theorem planPreferring_distinct (pinned covered : κ → Bool) (limit : Nat) (q : Queues κ)
    (need : Nat) (distinct : q.keys.Nodup) :
    ((planPreferring pinned covered limit q need).victims.map (·.key) ++
      (planPreferring pinned covered limit q need).queues.keys).Nodup := by
  unfold planPreferring
  dsimp only
  let a := coveredFirst pinned covered (limit / 2) q.probation need
  let b := coveredFirst pinned covered (limit / 2 - a.2.2) q.main (need - bytes a.1)
  let qMid : Queues κ := { q with probation := a.2.1, main := b.2.1 }
  let p := plan pinned (limit - a.2.2 - b.2.2) qMid (need - bytes a.1 - bytes b.1)
  simp only [Queues.keys, List.map_append, List.nodup_append] at distinct
  obtain ⟨hProbNd, hMainNd, hDisjOrig⟩ := distinct
  have haNd := coveredFirst_distinct pinned covered (limit / 2) q.probation need hProbNd
  have hbNd := coveredFirst_distinct pinned covered (limit / 2 - a.2.2) q.main (need - bytes a.1) hMainNd
  have hSubA : ∀ k ∈ a.1.map (·.key) ++ a.2.1.map (·.key), k ∈ q.probation.map (·.key) := by
    intro k hk
    rcases List.mem_append.mp hk with h1 | h2
    · obtain ⟨v, hv, rfl⟩ := List.mem_map.mp h1
      exact List.mem_map.mpr ⟨v, coveredFirst_mem pinned covered (limit / 2) q.probation need v (.inl hv), rfl⟩
    · obtain ⟨v, hv, rfl⟩ := List.mem_map.mp h2
      exact List.mem_map.mpr ⟨v, coveredFirst_mem pinned covered (limit / 2) q.probation need v (.inr hv), rfl⟩
  have hSubB : ∀ k ∈ b.1.map (·.key) ++ b.2.1.map (·.key), k ∈ q.main.map (·.key) := by
    intro k hk
    rcases List.mem_append.mp hk with h1 | h2
    · obtain ⟨v, hv, rfl⟩ := List.mem_map.mp h1
      exact List.mem_map.mpr ⟨v, coveredFirst_mem pinned covered (limit / 2 - a.2.2) q.main (need - bytes a.1) v (.inl hv), rfl⟩
    · obtain ⟨v, hv, rfl⟩ := List.mem_map.mp h2
      exact List.mem_map.mpr ⟨v, coveredFirst_mem pinned covered (limit / 2 - a.2.2) q.main (need - bytes a.1) v (.inr hv), rfl⟩
  have hMidNd : qMid.keys.Nodup := by
    simp only [qMid, Queues.keys, List.map_append, List.nodup_append]
    exact ⟨(List.nodup_append.mp haNd).2.1, (List.nodup_append.mp hbNd).2.1,
      fun x hx y hy => hDisjOrig x (hSubA x (List.mem_append_right _ hx))
        y (hSubB y (List.mem_append_right _ hy))⟩
  have hpNd := plan_distinct pinned (limit - a.2.2 - b.2.2) qMid (need - bytes a.1 - bytes b.1) hMidNd
  have hpKeys := plan_keys pinned (limit - a.2.2 - b.2.2) qMid (need - bytes a.1 - bytes b.1)
  have haDisj := (List.nodup_append.mp haNd).2.2
  have hbDisj := (List.nodup_append.mp hbNd).2.2
  simp only [List.map_append, List.append_assoc, List.nodup_append] at haNd hbNd hpNd ⊢
  refine ⟨haNd.1, ⟨hbNd.1, hpNd, fun x hx y hy => ?_⟩, fun x hx y hy => ?_⟩
  · have hyMid : y ∈ a.2.1.map (·.key) ∨ y ∈ b.2.1.map (·.key) := by
      have hIn := hpKeys y (by simpa [List.mem_append] using hy)
      simpa [qMid, Queues.keys, List.mem_append] using hIn
    rcases hyMid with hyA | hyB
    · exact fun hEq => hDisjOrig y (hSubA y (List.mem_append_right _ hyA)) x (hSubB x (List.mem_append_left _ hx)) hEq.symm
    · exact hbDisj x hx y hyB
  · rcases List.mem_append.mp hy with hyB | hyP
    · exact hDisjOrig x (hSubA x (List.mem_append_left _ hx)) y (hSubB y (List.mem_append_left _ hyB))
    · have hyMid : y ∈ a.2.1.map (·.key) ∨ y ∈ b.2.1.map (·.key) := by
        have hIn := hpKeys y (by simpa [List.mem_append] using hyP)
        simpa [qMid, Queues.keys, List.mem_append] using hIn
      rcases hyMid with hyA | hyB
      · exact haDisj x hx y hyA
      · exact hDisjOrig x (hSubA x (List.mem_append_left _ hx)) y (hSubB y (List.mem_append_right _ hyB))

/-- Every victim chosen by `planPreferring` is an entry held in `q`, with its size. -/
theorem planPreferring_victims_held (pinned covered : κ → Bool) (limit : Nat) (q : Queues κ)
    (need : Nat) :
    ∀ v ∈ (planPreferring pinned covered limit q need).victims, (v.key, v.size) ∈ q.held := by
  unfold planPreferring
  dsimp only
  let a := coveredFirst pinned covered (limit / 2) q.probation need
  let b := coveredFirst pinned covered (limit / 2 - a.2.2) q.main (need - bytes a.1)
  let qMid : Queues κ := { q with probation := a.2.1, main := b.2.1 }
  intro v hv
  simp only [List.mem_append] at hv
  simp only [Queues.held, List.mem_map, List.mem_append]
  rcases hv with (hA | hB) | hP
  · exact ⟨v, .inl (coveredFirst_mem pinned covered (limit / 2) q.probation need v (.inl hA)), rfl⟩
  · exact ⟨v, .inr (coveredFirst_mem pinned covered (limit / 2 - a.2.2) q.main (need - bytes a.1) v (.inl hB)), rfl⟩
  · have hMid := plan_victims_held pinned (limit - a.2.2 - b.2.2) qMid
      (need - bytes a.1 - bytes b.1) v hP
    simp only [qMid, Queues.held, List.mem_map, List.mem_append] at hMid
    obtain ⟨w, hwA | hwB, hPair⟩ := hMid
    · exact ⟨w, .inl (coveredFirst_mem pinned covered (limit / 2) q.probation need w (.inr hwA)), hPair⟩
    · exact ⟨w, .inr (coveredFirst_mem pinned covered (limit / 2 - a.2.2) q.main (need - bytes a.1) w (.inr hwB)), hPair⟩

/-- `planPreferring` cannot be starved by uncovered queue prefixes: whenever
`0 < need`, at least one entry in either queue is unpinned, and `limit` is at
least `2 * (probation.length + main.length + 1)^2`, `planPreferring` always
finds at least one victim (either a covered entry or via fallback to S3-FIFO
`plan`). -/
theorem planPreferring_falls_back {pinned covered : κ → Bool} {limit need : Nat} {q : Queues κ}
    (hneed : 0 < need) (unpinned : ∃ i ∈ q.probation ++ q.main, pinned i.key = false)
    (budget : 2 * ((q.probation.length + q.main.length + 1) *
      (q.probation.length + q.main.length + 1)) ≤ limit) :
    (planPreferring pinned covered limit q need).victims ≠ [] := by
  unfold planPreferring
  dsimp only
  generalize haDef : coveredFirst pinned covered (limit / 2) q.probation need = a
  generalize hbDef : coveredFirst pinned covered (limit / 2 - a.2.2) q.main (need - bytes a.1) = b
  cases ha1 : a.1 with
  | cons v vs => simp
  | nil =>
    cases hb1 : b.1 with
    | cons w ws => simp
    | nil =>
      have haSpec := (coveredFirst_spec pinned covered (limit / 2) q.probation need).2.2
      rw [haDef] at haSpec
      have hbSpec := (coveredFirst_spec pinned covered (limit / 2 - a.2.2) q.main
        (need - bytes a.1)).2.2
      rw [hbDef] at hbSpec
      have haUnchanged := coveredFirst_nil_unchanged pinned covered (limit / 2) q.probation need
        (by rw [haDef]; exact ha1)
      rw [haDef] at haUnchanged
      have hbUnchanged := coveredFirst_nil_unchanged pinned covered (limit / 2 - a.2.2) q.main
        (need - bytes a.1) (by rw [hbDef]; exact hb1)
      rw [hbDef] at hbUnchanged
      have hqEq : ({ q with probation := a.2.1, main := b.2.1 } : Queues κ) = q := by
        cases q
        simp [haUnchanged, hbUnchanged]
      have hRemBudget : (q.probation.length + q.main.length + 1) *
          (q.probation.length + q.main.length + 1) ≤ limit - a.2.2 - b.2.2 := by
        omega
      have hPlan := scan_falls_back (pinned := pinned) (q := q) hneed unpinned hRemBudget
      simpa [hqEq, ha1, hb1, bytes] using hPlan

/-! ## Eviction applied to the cache

The cache runs the policy with `Cache.pinned` of its own state and deletes
each victim with the two delete steps. `reserveEvicting` is the whole
procedure for a reservation: compute how much must be freed, make one plan
within the scan limit, and either delete the victims and reserve, or change
nothing and refuse. -/

section Apply

open Cache

variable [DecidableEq κ]

/-- The queues describe the cache: their keys are distinct and each entry
they hold is a resident entry of that size. -/
structure Tracks (q : Queues κ) (s : State κ) : Prop where
  /-- A key is queued once. -/
  distinct : q.keys.Nodup
  /-- A queued entry is resident with the quota charge the queue recorded. -/
  resident : ∀ x ∈ q.held,
    ∃ e ∈ s.entries, e.key = x.1 ∧ e.charge s.diskCharge = x.2 ∧ e.place = .resident

/-- Deletes one key: rename away, then unlink. A refused step is skipped. -/
def evictOne (measure : Bytes → κ) (s : State κ) (k : κ) : State κ :=
  match apply measure s (.retire k) with
  | some u => (apply measure u (.unlink k)).getD u
  | none => s

/-- Deletes a plan's victims in order. -/
def evict (measure : Bytes → κ) (s : State κ) (victims : List (Item κ)) : State κ :=
  victims.foldl (fun s v => evictOne measure s v.key) s

/-- Reserves `amount` bytes under `id`, evicting first if they do not fit.
At most `scanLimit` queue heads are examined. The result is the new state and
queues, or `none` with nothing changed. -/
def reserveEvicting (measure : Bytes → κ) (scanLimit : Nat) (s : State κ) (q : Queues κ)
    (id amount : Nat) : Option (State κ × Queues κ) :=
  let p := plan (pinned s) scanLimit q (s.ledger.total + amount - s.limit)
  if p.satisfied then
    (apply measure (evict measure s p.victims) (.reserve id amount)).map fun t => (t, p.queues)
  else none

/-- Deleting one key keeps the invariant. -/
theorem evictOne_inv {measure : Bytes → κ} {s : State κ} (inv : Inv s) (k : κ) :
    Inv (evictOne measure s k) := by
  unfold evictOne
  split
  · next u retired =>
    have invU := inv_step inv retired
    cases unlinked : apply measure u (.unlink k) with
    | none => exact invU
    | some t => exact inv_step invU unlinked
  · exact inv

/-- Deleting any list of victims keeps the invariant. -/
theorem evict_inv {measure : Bytes → κ} :
    ∀ (victims : List (Item κ)) {s : State κ}, Inv s → Inv (evict measure s victims)
  | [], _, inv => inv
  | v :: rest, _, inv => evict_inv rest (evictOne_inv inv v.key)

/-- Removing a key after updating it is removing it. -/
theorem remove_update {k : κ} {g : Entry κ → Entry κ} (keep : ∀ e, (g e).key = e.key) :
    ∀ es : List (Entry κ), remove k (update k g es) = remove k es
  | [] => rfl
  | e :: es => by
    have ih := remove_update (k := k) keep es
    simp only [remove, update] at ih ⊢
    by_cases h : e.key = k <;> simp [h, keep, ih]

/-- Deleting a resident, unpinned entry is accepted at both steps, removes
exactly that entry, and gives back exactly its bytes. -/
theorem evictOne_frees {measure : Bytes → κ} {s : State κ} {e : Entry κ} (inv : Inv s)
    (mem : e ∈ s.entries) (resident : e.place = .resident) (unpinned : pinned s e.key = false) :
    (apply measure s (.retire e.key)).isSome = true ∧
      (evictOne measure s e.key).entries = remove e.key s.entries ∧
      (evictOne measure s e.key).leases = s.leases ∧ (evictOne measure s e.key).now = s.now ∧
      (evictOne measure s e.key).limit = s.limit ∧
      (evictOne measure s e.key).diskCharge = s.diskCharge ∧
      (evictOne measure s e.key).reservations = s.reservations ∧
      (evictOne measure s e.key).ledger.total + e.charge s.diskCharge = s.ledger.total := by
  have found := find_mem inv.distinct mem
  obtain ⟨u, retired, uEntries, uQuarantined, uLeases, uNow, uLimit, uCharge, uReservations⟩ :
      ∃ u, apply measure s (.retire e.key) = some u ∧
        u.entries = update e.key (fun x => { x with place := .pending }) s.entries ∧
        u.quarantined = s.quarantined ∧
        u.leases = s.leases ∧ u.now = s.now ∧ u.limit = s.limit ∧ u.diskCharge = s.diskCharge ∧
        u.reservations = s.reservations := by
    simp [apply, found, resident, unpinned]
  have invU := inv_step inv retired
  have moved : ({ e with place := .pending } : Entry κ) ∈ u.entries := by
    rw [uEntries]
    simpa using update_mem (k := e.key) (g := fun x => { x with place := .pending }) mem
  have found' : find e.key u.entries = some { e with place := .pending } :=
    find_mem invU.distinct moved
  obtain ⟨t, unlinked, tEntries, tQuarantined, tLeases, tNow, tLimit, tCharge, tReservations⟩ :
      ∃ t, apply measure u (.unlink e.key) = some t ∧ t.entries = remove e.key u.entries ∧
        t.quarantined = u.quarantined ∧
        t.leases = u.leases ∧ t.now = u.now ∧ t.limit = u.limit ∧ t.diskCharge = u.diskCharge ∧
        t.reservations = u.reservations := by
    simp [apply, found']
  have invT := inv_step invU unlinked
  have gone : t.entries = remove e.key s.entries := by
    rw [tEntries, uEntries]
    exact remove_update (k := e.key) (g := fun x => { x with place := .pending }) (fun _ => rfl)
      s.entries
  have sums := sums_remove s.diskCharge inv.distinct mem
  simp only [resident, Place.charged, Place.leaving, ↓reduceIte, Bool.false_eq_true] at sums
  have evicted : evictOne measure s e.key = t := by
    simp [evictOne, retired, unlinked]
  have r := invT.resident
  have p := invT.pending
  have v := invT.reserved
  rw [gone, tQuarantined, uQuarantined, tCharge, uCharge] at r
  rw [gone, tCharge, uCharge] at p
  rw [tReservations, uReservations] at v
  have r₀ := inv.resident
  have p₀ := inv.pending
  have v₀ := inv.reserved
  rw [evicted]
  refine ⟨by simp [retired], gone, tLeases.trans uLeases, tNow.trans uNow, tLimit.trans uLimit,
    tCharge.trans uCharge, tReservations.trans uReservations, ?_⟩
  simp only [Ledger.total]
  omega

/-- Deleting victims that are distinct, resident, and unpinned gives back
exactly their bytes and changes neither the limit nor the reservations. -/
theorem evict_frees {measure : Bytes → κ} :
    ∀ (victims : List (Item κ)) {s : State κ}, Inv s → (victims.map (·.key)).Nodup →
      (∀ v ∈ victims, ∃ e ∈ s.entries,
        e.key = v.key ∧ e.charge s.diskCharge = v.size ∧ e.place = .resident ∧
          pinned s e.key = false) →
      (evict measure s victims).ledger.total + bytes victims = s.ledger.total ∧
        (evict measure s victims).limit = s.limit ∧
        (evict measure s victims).reservations = s.reservations
  | [], _, _, _, _ => ⟨rfl, rfl, rfl⟩
  | v :: rest, s, inv, distinct, ok => by
    obtain ⟨e, mem, key, size, resident, unpinned⟩ := ok v (List.mem_cons_self ..)
    obtain ⟨_, entries, leases, now, limit, charge, reservations, total⟩ :=
      evictOne_frees (measure := measure) inv mem resident unpinned
    rw [key] at entries leases now limit charge reservations total
    simp only [List.map_cons, List.nodup_cons, List.mem_map, not_exists, not_and] at distinct
    have ih := evict_frees (measure := measure) rest (evictOne_inv inv v.key) distinct.2
      fun w later => by
        obtain ⟨x, member, xkey, xsize, xres, xpin⟩ := ok w (List.mem_cons_of_mem _ later)
        refine ⟨x, ?_, xkey, charge ▸ xsize, xres, ?_⟩
        · rw [entries]
          exact List.mem_filter.mpr ⟨member, by
            simpa [xkey] using fun same : w.key = v.key => distinct.1 w later same⟩
        · simpa only [pinned, leases, now] using xpin
    simp only [evict, List.foldl_cons, bytes] at ih ⊢
    exact ⟨by omega, ih.2.1.trans limit, ih.2.2.trans reservations⟩

/-- The victims of a plan made with the cache's own pins, from queues that
describe the cache, can all be deleted: each is a distinct, resident,
unpinned entry, so `Cache.apply (.retire ...)` accepts each in turn. -/
theorem plan_evictable {s : State κ} {q : Queues κ} (tracks : Tracks q s) (limit need : Nat) :
    ((plan (pinned s) limit q need).victims.map (·.key)).Nodup ∧
      ∀ v ∈ (plan (pinned s) limit q need).victims, ∃ e ∈ s.entries,
        e.key = v.key ∧ e.charge s.diskCharge = v.size ∧ e.place = .resident ∧
          pinned s e.key = false := by
  refine ⟨(List.nodup_append.mp (plan_distinct _ limit q need tracks.distinct)).1, fun v mem => ?_⟩
  obtain ⟨e, member, key, size, resident⟩ :=
    tracks.resident _ (plan_victims_held _ limit q need v mem)
  exact ⟨e, member, key, size, resident, key ▸ plan_spares _ limit q need v mem⟩

omit [DecidableEq κ] in
private theorem plan_queues_held (pinned : κ → Bool) :
    ∀ (limit : Nat) (q : Queues κ) (need : Nat) (x : κ × Nat),
      x ∈ (plan pinned limit q need).queues.held → x ∈ q.held
  | 0, _, _, _, hx => by simpa [plan] using hx
  | limit + 1, q, need, x, hx => by
    simp only [plan] at hx
    split at hx
    · exact hx
    · split at hx
      · exact hx
      · next outcome q' found =>
        exact (scan_spec found).held x (plan_queues_held pinned limit q' _ x hx)

private theorem evictOne_preserves_other {measure : Bytes → κ} {s : State κ} {k : κ}
    {e : Entry κ} (hMem : e ∈ s.entries) (hNe : e.key ≠ k) :
    e ∈ (evictOne measure s k).entries ∧ (evictOne measure s k).diskCharge = s.diskCharge := by
  unfold evictOne
  cases hRet : apply measure s (.retire k) with
  | none => exact ⟨hMem, rfl⟩
  | some u =>
    simp only [apply] at hRet
    cases hFind : find k s.entries with
    | none => simp [hFind] at hRet
    | some entry =>
      rw [hFind] at hRet
      simp only at hRet
      split at hRet
      · cases hRet
        have hInU : e ∈ update k (fun x => { x with place := .pending }) s.entries :=
          List.mem_map.mpr ⟨e, hMem, by simp [hNe]⟩
        let u' : State κ := { s with
          entries := update k (fun x => { x with place := .pending }) s.entries
          ledger := { s.ledger with
            resident := s.ledger.resident - entry.charge s.diskCharge
            pending := s.ledger.pending + entry.charge s.diskCharge } }
        change e ∈ ((apply measure u' (.unlink k)).getD u').entries ∧
          ((apply measure u' (.unlink k)).getD u').diskCharge = s.diskCharge
        cases hUnl : apply measure u' (.unlink k) with
        | none => exact ⟨hInU, rfl⟩
        | some t =>
          simp only [apply, u'] at hUnl
          cases hFind2 : find k (update k (fun x => { x with place := .pending }) s.entries) with
          | none => simp [hFind2] at hUnl
          | some entry2 =>
            rw [hFind2] at hUnl
            simp only at hUnl
            split at hUnl
            · cases hUnl
              exact ⟨List.mem_filter.mpr ⟨hInU, by simpa using hNe⟩, rfl⟩
            · cases hUnl
      · cases hRet

private theorem evict_preserves_other {measure : Bytes → κ} :
    ∀ (victims : List (Item κ)) {s : State κ} {e : Entry κ},
      e ∈ s.entries → e.key ∉ victims.map (·.key) →
      e ∈ (evict measure s victims).entries ∧ (evict measure s victims).diskCharge = s.diskCharge
  | [], _, _, hMem, _ => ⟨hMem, rfl⟩
  | v :: rest, s, e, hMem, hNotIn => by
    simp only [List.map_cons, List.mem_cons, not_or] at hNotIn
    have ⟨hMem1, hCh1⟩ := evictOne_preserves_other (measure := measure) hMem hNotIn.1
    have ⟨hMem2, hCh2⟩ := evict_preserves_other (measure := measure) rest hMem1 hNotIn.2
    exact ⟨hMem2, hCh2.trans hCh1⟩

/-- Reserve-then-evict preserves `Tracks q' t`: the remaining queues still have
distinct keys and every queued entry remains resident in `t` with the exact
recorded quota charge. -/
theorem reserveEvicting_tracks {measure : Bytes → κ} {scanLimit id amount : Nat} {s t : State κ}
    {q q' : Queues κ} (tracks : Tracks q s)
    (h : reserveEvicting measure scanLimit s q id amount = some (t, q')) :
    Tracks q' t := by
  unfold reserveEvicting at h
  dsimp only at h
  split at h
  · let p := plan (pinned s) scanLimit q (s.ledger.total + amount - s.limit)
    cases reserved : apply measure (evict measure s p.victims) (.reserve id amount) with
    | none => simp [p, reserved] at h
    | some u =>
      simp only [p, reserved, Option.map_some, Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      have hNd := plan_distinct (pinned s) scanLimit q (s.ledger.total + amount - s.limit) tracks.distinct
      have hNdParts := List.nodup_append.mp hNd
      refine ⟨hNdParts.2.1, fun x hx => ?_⟩
      have hxInQ : x ∈ q.held := plan_queues_held (pinned s) scanLimit q _ x hx
      obtain ⟨e, heMem, heKey, heCharge, heRes⟩ := tracks.resident x hxInQ
      have hxInKeys : x.1 ∈ p.queues.keys := by
        simp only [Queues.held, List.mem_map] at hx
        obtain ⟨item, hItem, hPair⟩ := hx
        have hK : item.key = x.1 := (Prod.mk.inj hPair).1
        simp only [Queues.keys, List.mem_map, List.mem_append]
        rcases List.mem_append.mp hItem with h1 | h2
        · exact ⟨item, .inl h1, hK⟩
        · exact ⟨item, .inr h2, hK⟩
      have hNotVictim : e.key ∉ p.victims.map (·.key) := by
        rw [heKey]
        intro hInV
        exact hNdParts.2.2 x.1 hInV x.1 hxInKeys rfl
      have ⟨hStillIn, hChEq⟩ := evict_preserves_other (measure := measure) p.victims heMem hNotVictim
      simp only [apply] at reserved
      split at reserved
      · cases reserved
        exact ⟨e, hStillIn, heKey, hChEq ▸ heCharge, heRes⟩
      · cases reserved
  · simp at h

/-- Reserve-then-evict keeps the invariant, and a result records the
reservation. A refusal is `none`: the caller's state is untouched, so no
partial eviction is ever observed. -/
theorem reserveEvicting_inv {measure : Bytes → κ} {scanLimit id amount : Nat} {s t : State κ}
    {q q' : Queues κ} (inv : Inv s)
    (h : reserveEvicting measure scanLimit s q id amount = some (t, q')) :
    Inv t ∧ (id, amount) ∈ t.reservations := by
  unfold reserveEvicting at h
  dsimp only at h
  split at h
  · cases reserved : apply measure (evict measure s
        (plan (pinned s) scanLimit q (s.ledger.total + amount - s.limit)).victims)
        (.reserve id amount) with
    | none => simp [reserved] at h
    | some u =>
      simp only [reserved, Option.map_some, Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, _⟩ := h
      refine ⟨inv_step (evict_inv _ inv) reserved, ?_⟩
      simp only [apply] at reserved
      split at reserved
      · cases reserved
        exact List.mem_cons_self ..
      · simp at reserved
  · simp at h

/-- Reserve-then-evict succeeds whenever the identifier is free and the one
bounded plan is satisfied: after the victims are deleted the reservation
fits. When the plan is not satisfied the reservation is refused. -/
theorem reserveEvicting_succeeds {measure : Bytes → κ} {scanLimit id amount : Nat} {s : State κ}
    {q : Queues κ} (inv : Inv s) (tracks : Tracks q s)
    (free : reservation id s.reservations = none)
    (satisfied : (plan (pinned s) scanLimit q (s.ledger.total + amount - s.limit)).satisfied =
      true) :
    (reserveEvicting measure scanLimit s q id amount).isSome = true := by
  obtain ⟨distinct, ok⟩ := plan_evictable tracks scanLimit (s.ledger.total + amount - s.limit)
  obtain ⟨total, limit, reservations⟩ := evict_frees (measure := measure) _ inv distinct ok
  have frees := plan_frees _ _ _ _ satisfied
  have fits : (evict measure s (plan (pinned s) scanLimit q
      (s.ledger.total + amount - s.limit)).victims).ledger.total + amount ≤ s.limit := by omega
  simp [reserveEvicting, satisfied, apply, reservations, free, limit, fits]

end Apply

end Terrane.Host.Evict
