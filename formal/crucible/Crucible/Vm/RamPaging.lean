import Crucible.Core.Machine

/-!
# Paused-only host RAM paging and `MemoryBudgetPermit` conservation

Formal 6-part model of `PagedRamRegion` (`crates/crucible/crucible-qemu-host/src/ram_paging/eviction.rs`),
`MemoryBudgetPermit` (`crates/crucible/crucible-qemu-host/src/ram_policy/budget.rs`), and
`ProductionVmRamPagingAuthority` (`crates/crucible/crucible-daemon/src/vm_lifecycle/ram_paging.rs`):

1. **State & Rules**: per-page `PageSlot` (`resident`, `dirty`, `backed`),
   `paused` boundary flag, `usedPermits ≤ maxPermits` permit accounting, and
   `Rules` (with weakened `dontneedBeforeBackingWrite` knob).
2. **Events & Refusals**: `setPaused`, `writePage`, `syncBacking`, `evictPage`
   (`madvise(MADV_DONTNEED)`), `restorePage`.
3. **Guards & Transitions**: `AllowedWith`, `checkWith`, `checkWith_sound`,
   `applyWith`, and `StepMachine` instance `machine`.
4. **Inductive Invariant (`Inv`)**: every evicted page is backed and clean
   (`resident = false → backed = true ∧ dirty = false`), permit conservation
   (`usedPermits = residentCount ∧ usedPermits ≤ maxPermits`), zero lost dirty
   pages, and zero unpaused evictions.
5. **Safety & Reachability Theorems**: `Inv.reach`, `evicted_always_backed`,
   `permits_conserved`, `no_eviction_while_running`, and
   `can_reach_evicted_and_restored`.
6. **Weakened-Rules Counterexample**: `dontneedBeforeBackingWrite_loses_dirty_page`
   proves that calling `MADV_DONTNEED` before writing and syncing a dirty page
   to durable backing storage permanently loses the dirty page, violating `Inv`.
-/

namespace Crucible.Vm.RamPaging

open Crucible

/-! ## Part 1: Page residency slots, budget permits, and rules -/

/-- Residency and backing-storage state of one 4 KiB host RAM page. -/
structure PageSlot where
  /-- Whether the page currently occupies resident host RAM (charged to `MemoryBudget`). -/
  resident : Bool
  /-- Whether the resident page contains mutations not yet flushed to durable backing storage. -/
  dirty : Bool
  /-- Whether durable backing storage holds a valid image of this page. -/
  backed : Bool
  deriving DecidableEq, Repr, BEq

/-- Initial clean resident page backed by zero-initialized durable storage. -/
def PageSlot.init : PageSlot where
  resident := true
  dirty := false
  backed := true

/-- Policy knobs for host RAM paging. -/
structure Rules where
  /-- Require `paused = true` before `MADV_DONTNEED` eviction. -/
  requirePausedForEvict : Bool := true
  /-- Require durable backing-file write (`backed = true ∧ dirty = false`) before `MADV_DONTNEED`. -/
  requireBackingWriteBeforeDontneed : Bool := true
  deriving DecidableEq, Repr

/-- Weakened rule set that permits `MADV_DONTNEED` before durable backing writeback. -/
def dontneedBeforeBackingWrite : Rules := { requireBackingWriteBeforeDontneed := false }

/-- Complete state of a paged VM RAM region and its `MemoryBudgetPermit`. -/
structure State where
  /-- Total logical 4 KiB pages in the region. -/
  totalPages : Nat
  /-- Whether the guest VM is currently at a paused checkpoint boundary. -/
  paused : Bool
  /-- Per-page residency, dirty, and backing state. -/
  pages : List PageSlot
  /-- Resident page permits currently held in `MemoryBudget`. -/
  usedPermits : Nat
  /-- Maximum page permits permitted by `MemoryBudget`. -/
  maxPermits : Nat
  /-- Count of dirty or unbacked pages discarded by `MADV_DONTNEED` (must remain 0). -/
  lostDirtyPages : Nat
  /-- Count of evictions performed while the guest was not paused (must remain 0). -/
  unpausedEvictions : Nat
  deriving DecidableEq, Repr

/-- Counts the number of resident pages in a page list. -/
def residentCount (pages : List PageSlot) : Nat :=
  (pages.filter (·.resident)).length

/-- Counts the number of evicted pages in a page list. -/
def evictedCount (pages : List PageSlot) : Nat :=
  (pages.filter (fun p => !p.resident)).length

/-- Constructs an initial all-resident state for `n` pages with budget `maxPermits ≥ n`. -/
def State.init (n maxPermits : Nat) : State where
  totalPages := n
  paused := false
  pages := List.replicate n PageSlot.init
  usedPermits := n
  maxPermits := max maxPermits n
  lostDirtyPages := 0
  unpausedEvictions := 0

/-- Default 4-page configuration with 4 permits. -/
def State.defaultInit : State := State.init 4 4

/-! ## Part 2: Events and refusals -/

/-- Transitions of the paused-only RAM paging and budget machine. -/
inductive Event where
  /-- Update paused-boundary tracking (`mark_node_paused`). -/
  | setPaused (paused : Bool)
  /-- Mutate a resident guest page (`write_page`), marking it dirty. -/
  | writePage (pageIdx : Nat)
  /-- Persist a resident page to durable backing storage (`write_all_at` + `sync_data`). -/
  | syncBacking (pageIdx : Nat)
  /-- Evict a page via `madvise(MADV_DONTNEED)` and shrink `MemoryBudgetPermit`. -/
  | evictPage (pageIdx : Nat)
  /-- Restore an evicted page from durable backing storage and grow `MemoryBudgetPermit`. -/
  | restorePage (pageIdx : Nat)
  deriving DecidableEq, Repr

/-- Structured refusal reasons returned by `checkWith`. -/
inductive Refusal where
  /-- Page index out of range (`pageIdx ≥ pages.length`). -/
  | outOfRange
  /-- Eviction rejected because the VM is not at a paused boundary (`RamPagingError::NotPaused`). -/
  | notPaused
  /-- Cannot resume/unpause while evicted pages remain unrestored (`NodePausedOrEvicted`). -/
  | evictedPagesRemain
  /-- Operation requires a resident page (`RamPagingError::PageEvicted`). -/
  | pageNotResident
  /-- Restore requires an evicted page. -/
  | pageAlreadyResident
  /-- Eviction rejected because dirty page was not synced to backing storage first. -/
  | backingNotSynced
  /-- Restore rejected because `MemoryBudget` lacks permit capacity (`MemoryBudgetError::Exhausted`). -/
  | budgetExhausted
  deriving DecidableEq, Repr, BEq

/-! ## Part 3: Guards, transition function, and `StepMachine` -/

/-- Guard predicate parameterized by `rules`. -/
def AllowedWith (rules : Rules) (s : State) : Event → Prop
  | .setPaused p =>
    p = true ∨ evictedCount s.pages = 0
  | .writePage idx =>
    ∃ slot, s.pages[idx]? = some slot ∧ slot.resident = true
  | .syncBacking idx =>
    ∃ slot, s.pages[idx]? = some slot ∧ slot.resident = true
  | .evictPage idx =>
    (rules.requirePausedForEvict = false ∨ s.paused = true) ∧
      ∃ slot, s.pages[idx]? = some slot ∧
        slot.resident = true ∧
        (rules.requireBackingWriteBeforeDontneed = false ∨
          (slot.backed = true ∧ slot.dirty = false))
  | .restorePage idx =>
    s.usedPermits + 1 ≤ s.maxPermits ∧
      ∃ slot, s.pages[idx]? = some slot ∧ slot.resident = false ∧ slot.backed = true

/-- Production guard predicate. -/
abbrev Allowed : State → Event → Prop := AllowedWith {}

/-- Executable guard check parameterized by `rules`. -/
def checkWith (rules : Rules) (s : State) : Event → Except Refusal Unit
  | .setPaused p =>
    if !p && evictedCount s.pages != 0 then .error .evictedPagesRemain
    else .ok ()
  | .writePage idx =>
    match s.pages[idx]? with
    | none => .error .outOfRange
    | some slot => if slot.resident then .ok () else .error .pageNotResident
  | .syncBacking idx =>
    match s.pages[idx]? with
    | none => .error .outOfRange
    | some slot => if slot.resident then .ok () else .error .pageNotResident
  | .evictPage idx =>
    if rules.requirePausedForEvict && !s.paused then .error .notPaused
    else
      match s.pages[idx]? with
      | none => .error .outOfRange
      | some slot =>
        if !slot.resident then .error .pageNotResident
        else if rules.requireBackingWriteBeforeDontneed && (!slot.backed || slot.dirty) then
          .error .backingNotSynced
        else .ok ()
  | .restorePage idx =>
    if s.usedPermits + 1 > s.maxPermits then .error .budgetExhausted
    else
      match s.pages[idx]? with
      | none => .error .outOfRange
      | some slot =>
        if slot.resident then .error .pageAlreadyResident
        else if !slot.backed then .error .backingNotSynced
        else .ok ()

/-- Soundness of `checkWith`. -/
theorem checkWith_sound (rules : Rules) (s : State) (e : Event)
    (h : checkWith rules s e = .ok ()) : AllowedWith rules s e := by
  cases e with
  | setPaused p =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases p with
    | true => exact .inl rfl
    | false =>
      simp only [Bool.not_false, Bool.true_and] at h
      by_cases he : evictedCount s.pages = 0
      · exact .inr he
      · simp [he] at h
  | writePage idx =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hg : s.pages[idx]? with
    | none => simp [hg] at h
    | some slot =>
      simp only [hg] at h
      cases hr : slot.resident with
      | true => exact ⟨slot, rfl, hr⟩
      | false => simp [hr] at h
  | syncBacking idx =>
    simp only [checkWith, AllowedWith] at h ⊢
    cases hg : s.pages[idx]? with
    | none => simp [hg] at h
    | some slot =>
      simp only [hg] at h
      cases hr : slot.resident with
      | true => exact ⟨slot, rfl, hr⟩
      | false => simp [hr] at h
  | evictPage idx =>
    simp only [checkWith, AllowedWith] at h ⊢
    have hp : rules.requirePausedForEvict = false ∨ s.paused = true := by
      cases hrp : rules.requirePausedForEvict with
      | false => exact .inl rfl
      | true =>
        cases hsp : s.paused with
        | true => exact .inr rfl
        | false => simp [hrp, hsp] at h
    have hcondp : (rules.requirePausedForEvict && !s.paused) = false := by
      rcases hp with h1 | h2
      · simp [h1]
      · simp [h2]
    simp only [hcondp, Bool.false_eq_true, ↓reduceIte] at h
    cases hg : s.pages[idx]? with
    | none => simp [hg] at h
    | some slot =>
      simp only [hg] at h
      cases hr : slot.resident with
      | false => simp [hr] at h
      | true =>
        simp only [hr, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at h
        refine ⟨hp, slot, rfl, hr, ?_⟩
        cases hrb : rules.requireBackingWriteBeforeDontneed with
        | false => exact .inl rfl
        | true =>
          cases hb : slot.backed with
          | false => simp [hrb, hb] at h
          | true =>
            cases hd : slot.dirty with
            | true => simp [hrb, hb, hd] at h
            | false => exact .inr ⟨rfl, rfl⟩
  | restorePage idx =>
    simp only [checkWith, AllowedWith] at h ⊢
    by_cases hgt : s.usedPermits + 1 > s.maxPermits
    · simp [hgt] at h
    · simp only [hgt, ↓reduceIte] at h
      cases hg : s.pages[idx]? with
      | none => simp [hg] at h
      | some slot =>
        simp only [hg] at h
        cases hr : slot.resident with
        | true => simp [hr] at h
        | false =>
          simp only [hr, Bool.false_eq_true, ↓reduceIte] at h
          cases hb : slot.backed with
          | false => simp [hb] at h
          | true => exact ⟨by omega, slot, rfl, hr, hb⟩

/-- Total transition function of the host RAM paging machine. -/
def applyWith (_rules : Rules) (s : State) : Event → State
  | .setPaused p =>
    { s with paused := p }
  | .writePage idx =>
    match s.pages[idx]? with
    | none => s
    | some slot =>
      { s with pages := s.pages.set idx { slot with dirty := true, backed := false } }
  | .syncBacking idx =>
    match s.pages[idx]? with
    | none => s
    | some slot =>
      { s with pages := s.pages.set idx { slot with dirty := false, backed := true } }
  | .evictPage idx =>
    match s.pages[idx]? with
    | none => s
    | some slot =>
      let lost := if !slot.backed || slot.dirty then 1 else 0
      let unpaused := if !s.paused then 1 else 0
      { s with
        pages := s.pages.set idx { slot with resident := false }
        usedPermits := s.usedPermits - 1
        lostDirtyPages := s.lostDirtyPages + lost
        unpausedEvictions := s.unpausedEvictions + unpaused }
  | .restorePage idx =>
    match s.pages[idx]? with
    | none => s
    | some slot =>
      { s with
        pages := s.pages.set idx { slot with resident := true, dirty := false }
        usedPermits := s.usedPermits + 1 }

/-- Production transition function. -/
def apply (s : State) (e : Event) : State :=
  applyWith {} s e

/-- `StepMachine` parameterized by `rules`. -/
def machineWith (rules : Rules) : StepMachine State Event Refusal where
  Allowed := AllowedWith rules
  apply := applyWith rules
  check := checkWith rules
  check_sound := checkWith_sound rules

/-- Production host RAM paging step machine. -/
def machine : StepMachine State Event Refusal :=
  machineWith {}

/-- One-step relation under `rules`. -/
abbrev stepWith (rules : Rules) : State → State → Prop :=
  (machineWith rules).step

/-- Production one-step relation. -/
abbrev step : State → State → Prop :=
  machine.step

/-! ## Part 4: Helper lemmas & inductive invariant -/

private theorem residentCount_replicate_init (n : Nat) :
    residentCount (List.replicate n PageSlot.init) = n := by
  induction n with
  | zero => rfl
  | succ k ih =>
    simp only [List.replicate_succ, residentCount, List.filter_cons, PageSlot.init, ↓reduceIte,
      List.length_cons]
    exact congrArg Nat.succ ih

private theorem residentCount_set_same_res (xs : List PageSlot) (idx : Nat) (slot v : PageSlot)
    (hget : xs[idx]? = some slot) (hsame : v.resident = slot.resident) :
    residentCount (xs.set idx v) = residentCount xs := by
  induction xs generalizing idx with
  | nil => simp at hget
  | cons x rest ih =>
    cases idx with
    | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at hget
      subst hget
      simp only [List.set, residentCount, List.filter_cons, hsame]
      cases x.resident <;> rfl
    | succ k =>
      simp only [List.getElem?_cons_succ] at hget
      simp only [List.set, residentCount, List.filter_cons]
      have hrec := ih k hget
      simp only [residentCount] at hrec
      cases x.resident <;> simp [hrec]

private theorem residentCount_set_evict (xs : List PageSlot) (idx : Nat) (slot : PageSlot)
    (hget : xs[idx]? = some slot) (hres : slot.resident = true) :
    residentCount (xs.set idx { slot with resident := false }) + 1 = residentCount xs := by
  induction xs generalizing idx with
  | nil => simp at hget
  | cons x rest ih =>
    cases idx with
    | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at hget
      subst hget
      simp [residentCount, List.set, hres]
    | succ k =>
      simp only [List.getElem?_cons_succ] at hget
      simp only [List.set, residentCount, List.filter_cons]
      have hrec := ih k hget
      simp only [residentCount] at hrec
      cases x.resident <;> simp <;> omega

private theorem residentCount_set_restore (xs : List PageSlot) (idx : Nat) (slot : PageSlot)
    (hget : xs[idx]? = some slot) (hres : slot.resident = false) :
    residentCount (xs.set idx { slot with resident := true, dirty := false }) =
      residentCount xs + 1 := by
  induction xs generalizing idx with
  | nil => simp at hget
  | cons x rest ih =>
    cases idx with
    | zero =>
      simp only [List.getElem?_cons_zero, Option.some.injEq] at hget
      subst hget
      simp [residentCount, List.set, hres]
    | succ k =>
      simp only [List.getElem?_cons_succ] at hget
      simp only [List.set, residentCount, List.filter_cons]
      have hrec := ih k hget
      simp only [residentCount] at hrec
      cases x.resident <;> simp <;> omega

private theorem mem_set_cases {α : Type} {xs : List α} {idx : Nat} {v x : α}
    (hmem : x ∈ xs.set idx v) : x = v ∨ x ∈ xs := by
  induction xs generalizing idx with
  | nil => simp [List.set] at hmem
  | cons y rest ih =>
    cases idx with
    | zero =>
      simp only [List.set, List.mem_cons] at hmem
      rcases hmem with rfl | hr
      · exact .inl rfl
      · exact .inr (List.mem_cons_of_mem y hr)
    | succ k =>
      simp only [List.set, List.mem_cons] at hmem
      rcases hmem with rfl | hr
      · exact .inr List.mem_cons_self
      · rcases ih hr with rfl | hrest
        · exact .inl rfl
        · exact .inr (List.mem_cons_of_mem y hrest)

/-- Inductive invariant of the host RAM paging and permit-conservation machine. -/
structure Inv (s : State) : Prop where
  /-- Page list length stays equal to `totalPages`. -/
  lengthFixed : s.pages.length = s.totalPages
  /-- Every evicted page is durably backed and clean. -/
  evictedBacked : ∀ p ∈ s.pages, p.resident = false → p.backed = true ∧ p.dirty = false
  /-- `usedPermits` exactly equals the resident page count. -/
  permitsEqResident : s.usedPermits = residentCount s.pages
  /-- Held permits never exceed `maxPermits`. -/
  permitsLeMax : s.usedPermits ≤ s.maxPermits
  /-- Zero dirty pages lost to premature `MADV_DONTNEED`. -/
  noLostDirty : s.lostDirtyPages = 0
  /-- Zero evictions performed while running (unpaused). -/
  noUnpausedEvict : s.unpausedEvictions = 0

/-! ## Part 5: Safety and reachability theorems -/

/-- Any `State.init n maxP` satisfies `Inv`. -/
theorem Inv.init (n maxP : Nat) : Inv (State.init n maxP) where
  lengthFixed := List.length_replicate
  evictedBacked := fun p hmem hres => by
    have hp := List.eq_of_mem_replicate hmem
    subst hp
    simp [PageSlot.init] at hres
  permitsEqResident := (residentCount_replicate_init n).symm
  permitsLeMax := Nat.le_max_right maxP n
  noLostDirty := rfl
  noUnpausedEvict := rfl

/-- Every allowed production step preserves `Inv`. -/
theorem Inv.step {s t : State} (hinv : Inv s) (hstep : step s t) : Inv t := by
  rcases hstep with ⟨e, hallow, rfl⟩
  dsimp only [machine, machineWith] at hallow ⊢
  cases e with
  | setPaused p =>
    exact
      { lengthFixed := hinv.lengthFixed
        evictedBacked := hinv.evictedBacked
        permitsEqResident := hinv.permitsEqResident
        permitsLeMax := hinv.permitsLeMax
        noLostDirty := hinv.noLostDirty
        noUnpausedEvict := hinv.noUnpausedEvict }
  | writePage idx =>
    rcases hallow with ⟨slot, hget, hres⟩
    have hrc := residentCount_set_same_res s.pages idx slot
      { slot with dirty := true, backed := false } hget rfl
    refine
      { lengthFixed := by simp [applyWith, hget, hinv.lengthFixed]
        evictedBacked := fun p hmem hnr => by
          simp only [applyWith, hget] at hmem
          rcases mem_set_cases hmem with rfl | hold
          · simp [hres] at hnr
          · exact hinv.evictedBacked p hold hnr
        permitsEqResident := by
          simp only [applyWith, hget]
          rw [hrc]
          exact hinv.permitsEqResident
        permitsLeMax := by simp [applyWith, hget, hinv.permitsLeMax]
        noLostDirty := by simp [applyWith, hget, hinv.noLostDirty]
        noUnpausedEvict := by simp [applyWith, hget, hinv.noUnpausedEvict] }
  | syncBacking idx =>
    rcases hallow with ⟨slot, hget, hres⟩
    have hrc := residentCount_set_same_res s.pages idx slot
      { slot with dirty := false, backed := true } hget rfl
    refine
      { lengthFixed := by simp [applyWith, hget, hinv.lengthFixed]
        evictedBacked := fun p hmem hnr => by
          simp only [applyWith, hget] at hmem
          rcases mem_set_cases hmem with rfl | hold
          · simp [hres] at hnr
          · exact hinv.evictedBacked p hold hnr
        permitsEqResident := by
          simp only [applyWith, hget]
          rw [hrc]
          exact hinv.permitsEqResident
        permitsLeMax := by simp [applyWith, hget, hinv.permitsLeMax]
        noLostDirty := by simp [applyWith, hget, hinv.noLostDirty]
        noUnpausedEvict := by simp [applyWith, hget, hinv.noUnpausedEvict] }
  | evictPage idx =>
    rcases hallow with ⟨hpRule, slot, hget, hres, hbRule⟩
    have hpaused : s.paused = true := by
      rcases hpRule with hfalse | heq
      · cases hfalse
      · exact heq
    have hbd : slot.backed = true ∧ slot.dirty = false := by
      rcases hbRule with hfalse | heq
      · cases hfalse
      · exact heq
    have hrc := residentCount_set_evict s.pages idx slot hget hres
    refine
      { lengthFixed := by simp [applyWith, hget, hinv.lengthFixed]
        evictedBacked := fun p hmem hnr => by
          simp only [applyWith, hget] at hmem
          rcases mem_set_cases hmem with rfl | hold
          · exact hbd
          · exact hinv.evictedBacked p hold hnr
        permitsEqResident := by
          simp only [applyWith, hget]
          have := hinv.permitsEqResident
          omega
        permitsLeMax := by
          simp only [applyWith, hget]
          have := hinv.permitsLeMax
          omega
        noLostDirty := by
          simp only [applyWith, hget, hbd.1, hbd.2, Bool.not_true, Bool.or_self,
            Bool.false_eq_true, ↓reduceIte, Nat.add_zero, hinv.noLostDirty]
        noUnpausedEvict := by
          simp only [applyWith, hget, hpaused, Bool.not_true, Bool.false_eq_true,
            ↓reduceIte, Nat.add_zero, hinv.noUnpausedEvict] }
  | restorePage idx =>
    rcases hallow with ⟨hcap, slot, hget, hnr, hbacked⟩
    have hrc := residentCount_set_restore s.pages idx slot hget hnr
    refine
      { lengthFixed := by simp [applyWith, hget, hinv.lengthFixed]
        evictedBacked := fun p hmem hnr' => by
          simp only [applyWith, hget] at hmem
          rcases mem_set_cases hmem with rfl | hold
          · cases hnr'
          · exact hinv.evictedBacked p hold hnr'
        permitsEqResident := by
          simp only [applyWith, hget]
          rw [hrc, hinv.permitsEqResident]
        permitsLeMax := by simp only [applyWith, hget]; exact hcap
        noLostDirty := by simp [applyWith, hget, hinv.noLostDirty]
        noUnpausedEvict := by simp [applyWith, hget, hinv.noUnpausedEvict] }

/-- Every reachable state from `State.init n maxP` satisfies `Inv`. -/
theorem Inv.reach {n maxP : Nat} {s : State} (r : Star RamPaging.step (State.init n maxP) s) :
    Inv s :=
  Star.invariant (fun _ _ h hs => h.step hs) r (Inv.init n maxP)

/-- Every evicted page in any reachable state is durably backed and clean. -/
theorem evicted_always_backed {n maxP : Nat} {s : State}
    (r : Star step (State.init n maxP) s) (p : PageSlot)
    (hmem : p ∈ s.pages) (hev : p.resident = false) :
    p.backed = true ∧ p.dirty = false :=
  (Inv.reach r).evictedBacked p hmem hev

/-- Permits are always conserved and never exceed `maxPermits`. -/
theorem permits_conserved {n maxP : Nat} {s : State}
    (r : Star step (State.init n maxP) s) :
    s.usedPermits ≤ s.maxPermits ∧ s.usedPermits = residentCount s.pages :=
  ⟨(Inv.reach r).permitsLeMax, (Inv.reach r).permitsEqResident⟩

/-- Eviction is always refused while running (`paused = false`). -/
theorem no_eviction_while_running (s : State) (idx : Nat) (hrun : s.paused = false) :
    checkWith {} s (.evictPage idx) = .error .notPaused := by
  simp [checkWith, hrun]

/-- Reachability of the full pause → write → sync → evict → restore → resume lifecycle. -/
theorem can_reach_evicted_and_restored :
    CanReach step
      (fun s => s.paused = false ∧ s.usedPermits = 4 ∧ evictedCount s.pages = 0)
      State.defaultInit := by
  let events : List Event :=
    [.setPaused true, .writePage 0, .syncBacking 0, .evictPage 0,
     .restorePage 0, .setPaused false]
  let sf := run apply State.defaultInit events
  have hok : machine.replayStrict 0 State.defaultInit events = .ok sf := rfl
  exact ⟨sf, StepMachine.replayStrict_reaches machine hok, by decide⟩

/-! ## Part 6: Weakened-rules counterexample -/

/-- Under `dontneedBeforeBackingWrite`, mutating page 0 and invoking `MADV_DONTNEED`
(`evictPage 0`) without calling `syncBacking 0` first discards the dirty page
(`lostDirtyPages = 1`), leaving an unbacked evicted page and violating `Inv`. -/
theorem dontneedBeforeBackingWrite_loses_dirty_page :
    ∃ s, Star (stepWith dontneedBeforeBackingWrite) State.defaultInit s ∧
      s.lostDirtyPages = 1 ∧ ¬ Inv s := by
  let events : List Event := [.setPaused true, .writePage 0, .evictPage 0]
  let sf := run (applyWith dontneedBeforeBackingWrite) State.defaultInit events
  have hok : (machineWith dontneedBeforeBackingWrite).replayStrict 0 State.defaultInit events =
      .ok sf := rfl
  refine ⟨sf, StepMachine.replayStrict_reaches (machineWith dontneedBeforeBackingWrite) hok,
    rfl, ?_⟩
  intro hinv
  have hzero := hinv.noLostDirty
  simp [sf, events, run, applyWith, State.defaultInit, State.init] at hzero

end Crucible.Vm.RamPaging
