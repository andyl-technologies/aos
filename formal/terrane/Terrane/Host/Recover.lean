import Terrane.Host.Seal
import Terrane.Host.Cache

/-!
# Startup recovery

When `terrane-seal` and `terrane-cached` start they do not know how the last
run ended. Recovery is therefore a function of what is on disk and nothing
else: it takes any directory state at all, plus the lease table, and returns
a state in which every invariant of `Terrane.Host.Seal` and
`Terrane.Host.Cache` holds. There is no journal to replay and no clean
shutdown marker; a start after a crash and a start after an orderly stop run
the same code.

The sealer, before it accepts a request (`recoverFs`):

1. unlinks everything in `staging/`: a file there was never linked or is a
   second name of a file that was;
2. checks every name in `sealed/` and unlinks it unless verity is enabled,
   the mode is `sealedMode`, and the content id it measures by reading the
   file equals the name (`sealedVerdict`); then fsyncs the directory.

The cache, before it answers a request (`recover`):

1. finishes every delete: unlinks each entry in the first phase;
2. reads every resident body and unlinks each one that does not measure to
   its key;
3. leaves `quarantine/` alone, still charged;
4. forgets every reservation: the writes they covered died with the process;
5. rebuilds the ledger by adding up what is left;
6. keeps the lease table exactly as it was read.

Recovery reads no other store. What it removed is content the home store
still has, because a write is durable there before it is acknowledged. A key
that a lease still pins but that has no resident entry after recovery
(`missing`) is fetched again from the tiers when a reader next opens it, and
not before.

## Facts relied on

* `QuotaBounds`: the project quota kept what is on disk within the limit.
  It is a hypothesis only of `recover_inv`, which starts from an arbitrary
  disk; a disk left by the model's own steps satisfies it (`system_inv`).
* A directory holds a name once (`recover_inv`'s `distinct`).
* After a restart no descriptor from the last run is open, and what recovery
  reads is what the disk holds (`recoverFs` clears writers and treats
  content as durable).

## Theorems

* `recoverFs_inv`: after the sealer's recovery, from any state whatever,
  every sealed name denotes a good file, and `staging/` is empty.
* `recoverFs_keeps`: a sealed name whose file is good is kept.
* `recoverFs_idempotent`: recovering twice is recovering once.
* `recover_inv`: after the cache's recovery, from any disk with distinct
  names and within its quota, the cache invariant holds.
* `system_inv`: the cache invariant holds in every state reachable by cache
  operations and crashes followed by recovery.
* `recover_idempotent`: recovering twice is recovering once.
* `recover_keeps_intact`: an entry that is resident and intact is kept.
* `recover_leases`: the lease table and the clock are untouched, so a lease
  survives a restart.
* `recover_accounts`: every entry is kept or listed in `removals` with the
  reason.
* `pinned_resident_or_missing`: after recovery a pinned key is resident or
  is in `missing`, the set fetched again on demand.
-/

namespace Terrane.Host.Recover

/-- Why recovery removed a name. -/
inductive Reason where
  /-- A file in `staging/`: residue of an interrupted seal. -/
  | stagingResidue
  /-- A sealed name whose file cannot be opened or read. -/
  | unreadable
  /-- A sealed name whose file does not have fs-verity enabled. -/
  | verityMissing
  /-- A sealed name whose file's mode is not `sealedMode`. -/
  | wrongMode
  /-- A sealed name whose file does not measure to the name. -/
  | measurementMismatch
  /-- An entry in the first phase of delete: the delete is finished. -/
  | pendingDelete
  /-- A resident body that does not measure to its key. -/
  | digestMismatch
  deriving DecidableEq, Repr

/-! ## The sealer's directories -/

section Sealer

variable {ι : Type} [DecidableEq ι]

/-- Why a sealed name is removed, or `none` when it is kept. -/
def sealedVerdict (measure : Bytes → ι) (s : Seal.Fs ι) (name : ι) (inode : Nat) :
    Option Reason :=
  match s.inode inode with
  | none => some .unreadable
  | some f =>
    if f.verity = false then some .verityMissing
    else if f.mode ≠ sealedMode then some .wrongMode
    else if measure f.content ≠ name then some .measurementMismatch
    else none

/-- What a sealed name denotes after recovery: its file if it passed every
check, else nothing. -/
def sealedKept (measure : Bytes → ι) (s : Seal.Fs ι) (name : ι) : Option Nat :=
  (s.sealed name).filter fun i => (sealedVerdict measure s name i).isNone

/-- The sealer's recovery. No descriptor of the last run is open, so no file
has a writer, and what recovery read is what the disk holds, so every file
is durable; `staging/` is emptied; `sealed/` keeps the names that pass. -/
def recoverFs (measure : Bytes → ι) (s : Seal.Fs ι) : Seal.Fs ι :=
  { inode := fun i => (s.inode i).map fun f => { f with writers := 0, synced := true }
    staging := fun _ => none
    sealed := sealedKept measure s
    durable := fun n => (sealedKept measure s n).isSome }

/-- A kept name passed every check. -/
theorem sealedVerdict_none {measure : Bytes → ι} {s : Seal.Fs ι} {n : ι} {i : Nat}
    (h : sealedVerdict measure s n i = none) :
    ∃ f, s.inode i = some f ∧ f.verity = true ∧ f.mode = sealedMode ∧ measure f.content = n := by
  unfold sealedVerdict at h
  split at h
  · simp at h
  · next f present =>
    refine ⟨f, present, ?_⟩
    repeat' split at h
    all_goals simp_all

/-- After the sealer's recovery, from any state at all, every name in
`sealed/` denotes a verity-enabled, read-only, durable file without writers
whose content measures to the name. -/
theorem recoverFs_inv (measure : Bytes → ι) (s : Seal.Fs ι) :
    Seal.Inv measure (recoverFs measure s) := by
  intro n i sealed
  simp only [recoverFs, sealedKept, Option.filter_eq_some_iff, Option.isNone_iff_eq_none]
    at sealed
  obtain ⟨f, present, verity, mode, content⟩ := sealedVerdict_none sealed.2
  exact ⟨{ f with writers := 0, synced := true }, by simp [recoverFs, present],
    verity, mode, rfl, rfl, content⟩

/-- After the sealer's recovery `staging/` is empty. -/
theorem recoverFs_staging (measure : Bytes → ι) (s : Seal.Fs ι) (name : Nat) :
    (recoverFs measure s).staging name = none :=
  rfl

/-- A sealed name whose file is verity-enabled, has the sealed mode, and
measures to the name is kept, with the same file. In particular recovery
removes nothing from `sealed/` in a state the sealer's own steps and crashes
can reach, because there every name is good. -/
theorem recoverFs_keeps {measure : Bytes → ι} {s : Seal.Fs ι} {n : ι} {i : Nat} {f : Seal.File}
    (sealed : s.sealed n = some i) (present : s.inode i = some f) (verity : f.verity = true)
    (mode : f.mode = sealedMode) (content : measure f.content = n) :
    (recoverFs measure s).sealed n = some i := by
  simp [recoverFs, sealedKept, sealed, sealedVerdict, present, verity, mode, content]

/-- Recovery does not change what a name's verdict is. -/
theorem sealedVerdict_recoverFs (measure : Bytes → ι) (s : Seal.Fs ι) (n : ι) (i : Nat) :
    sealedVerdict measure (recoverFs measure s) n i = sealedVerdict measure s n i := by
  cases present : s.inode i <;> simp [sealedVerdict, recoverFs, present]

/-- The sealer's recovery is idempotent. -/
theorem recoverFs_idempotent (measure : Bytes → ι) (s : Seal.Fs ι) :
    recoverFs measure (recoverFs measure s) = recoverFs measure s := by
  have sealed : ∀ n, sealedKept measure (recoverFs measure s) n = sealedKept measure s n := by
    intro n
    show ((sealedKept measure s n).filter fun i =>
      (sealedVerdict measure (recoverFs measure s) n i).isNone) = _
    simp only [sealedVerdict_recoverFs, sealedKept]
    cases s.sealed n with
    | none => rfl
    | some i =>
      cases verdict : (sealedVerdict measure s n i).isNone <;> simp [Option.filter, verdict]
  have inode : ∀ i, (recoverFs measure (recoverFs measure s)).inode i =
      (recoverFs measure s).inode i := by
    intro i
    cases present : s.inode i <;> simp [recoverFs, present]
  have sealed' : (recoverFs measure (recoverFs measure s)).sealed = (recoverFs measure s).sealed :=
    funext sealed
  have durable : (recoverFs measure (recoverFs measure s)).durable =
      (recoverFs measure s).durable :=
    funext fun n => congrArg Option.isSome (sealed n)
  have fields : Seal.Fs.mk (recoverFs measure (recoverFs measure s)).inode (fun _ => none)
        (recoverFs measure (recoverFs measure s)).sealed
        (recoverFs measure (recoverFs measure s)).durable =
      Seal.Fs.mk (recoverFs measure s).inode (fun _ => none) (recoverFs measure s).sealed
        (recoverFs measure s).durable := by
    rw [funext inode, sealed', durable]
  exact fields

end Sealer

/-! ## The cache's directories -/

section Cache

open Cache

variable {κ : Type} [DecidableEq κ]

/-- Why an entry is removed, or `none` when it is kept. -/
def verdict (measure : Bytes → κ) (e : Entry κ) : Option Reason :=
  match e.place with
  | .resident => if measure e.body = e.key then none else some .digestMismatch
  | .pending => some .pendingDelete
  | .quarantined => none

/-- The entries recovery keeps. -/
def survivors (measure : Bytes → κ) (es : List (Entry κ)) : List (Entry κ) :=
  es.filter fun e => (verdict measure e).isNone

/-- The cache's recovery. Of its argument it reads the entries, which are the
directory listing, the lease table, the clock, and the configuration; the
old counters and reservations are ignored. -/
def recover (measure : Bytes → κ) (s : State κ) : State κ :=
  { s with
    entries := survivors measure s.entries
    reservations := []
    ledger := measured (survivors measure s.entries) [] }

/-- What recovery removed and why. -/
def removals (measure : Bytes → κ) (s : State κ) : List (κ × Reason) :=
  s.entries.filterMap fun e => (verdict measure e).map fun reason => (e.key, reason)

/-- The keys a lease still pins that have no resident entry after recovery.
Recovery does not fetch them; a reader's next open misses and the cache
fetches the content from the tiers then. -/
def missing (measure : Bytes → κ) (s : State κ) : List κ :=
  ((s.leases.filter fun l => l.pins s.now).flatMap fun l => l.keys).filter fun k =>
    !(survivors measure s.entries).any fun e => e.key == k && e.place == .resident

/-- Filesystem fact: the project quota bounds the bytes under the cache
directory, so whatever a crash left on disk fits the limit. -/
def QuotaBounds (s : State κ) : Prop :=
  usage (fun _ => true) s.entries ≤ s.limit

omit [DecidableEq κ] in
/-- The two counted sums together are every byte. -/
theorem usage_split :
    ∀ es : List (Entry κ),
      usage Place.charged es + usage Place.leaving es = usage (fun _ => true) es
  | [] => rfl
  | e :: es => by
    have ih := usage_split es
    cases place : e.place <;>
      simp only [usage, place, Place.charged, Place.leaving, ↓reduceIte, Bool.false_eq_true] <;>
      omega

/-- Recovery only removes bytes. -/
theorem usage_survivors (measure : Bytes → κ) :
    ∀ es : List (Entry κ),
      usage (fun _ => true) (survivors measure es) ≤ usage (fun _ => true) es
  | [] => Nat.le_refl _
  | e :: es => by
    have ih := usage_survivors measure es
    simp only [survivors] at ih ⊢
    simp only [List.filter_cons]
    split <;> simp only [usage, ↓reduceIte] <;> omega

/-- After the cache's recovery, from any disk whose names are distinct and
whose bytes the quota bounded, the cache invariant holds: the ledger is what
is on disk, the charge is within the limit, and nothing is in the first
phase of delete. -/
theorem recover_inv (measure : Bytes → κ) {s : State κ}
    (distinct : (s.entries.map (·.key)).Nodup) (quota : QuotaBounds s) :
    Inv (recover measure s) := by
  refine ⟨rfl, rfl, rfl, ?_, ?_, ?_⟩
  · have split := usage_split (survivors measure s.entries)
    have fewer := usage_survivors measure s.entries
    simp only [QuotaBounds] at quota
    simp only [recover, measured, reservedBytes]
    omega
  · exact distinct.sublist (List.Sublist.map _ List.filter_sublist)
  · intro e mem place
    have kept : (verdict measure e).isNone = true := (List.mem_filter.mp mem).2
    simp [verdict, place] at kept

/-- What a crash leaves of a state: the disk, the lease table, and the
configuration. The counters, the reservations, and the clock are whatever
the new process starts with. -/
def Crashed (s d : State κ) : Prop :=
  d.entries = s.entries ∧ d.leases = s.leases ∧ d.limit = s.limit ∧ d.grace = s.grace

/-- One step of the cache across restarts: an accepted operation, or a crash
followed by recovery. -/
inductive Step (measure : Bytes → κ) : State κ → State κ → Prop where
  /-- The cache performs an operation. -/
  | op {s t : State κ} (op : Op κ) (accepted : apply measure s op = some t) : Step measure s t
  /-- The process dies at any point and recovery runs on what is left. -/
  | restart {s d : State κ} (crashed : Crashed s d) : Step measure s (recover measure d)

/-- The cache invariant holds in every state reachable by operations and by
crashes followed by recovery: the quota bound, the exact ledger, and the
exclusion of pinned keys from delete all survive any number of crashes. -/
theorem system_inv {measure : Bytes → κ} {limit grace : Nat} {s : State κ}
    (reach : Star (Step measure) (State.empty limit grace) s) : Inv s := by
  refine Star.invariant (fun s t inv step => ?_) reach (empty_inv limit grace)
  cases step with
  | op op accepted => exact inv_step inv accepted
  | restart crashed =>
    obtain ⟨entries, _, limit, _⟩ := crashed
    refine recover_inv measure (entries ▸ inv.distinct) ?_
    have split := usage_split s.entries
    have within := inv.within
    rw [inv.resident, inv.pending] at within
    simp only [QuotaBounds, entries, limit]
    omega

/-- The cache's recovery is idempotent. -/
theorem recover_idempotent (measure : Bytes → κ) (s : State κ) :
    recover measure (recover measure s) = recover measure s := by
  have again : survivors measure (survivors measure s.entries) = survivors measure s.entries := by
    simp [survivors, List.filter_filter]
  simp only [recover, again]

/-- Recovery never removes an entry that is resident and whose bytes measure
to its key, pinned or not. -/
theorem recover_keeps_intact {measure : Bytes → κ} {s : State κ} {e : Entry κ}
    (mem : e ∈ s.entries) (resident : e.place = .resident) (intact : measure e.body = e.key) :
    e ∈ (recover measure s).entries :=
  List.mem_filter.mpr ⟨mem, by simp [verdict, resident, intact]⟩

/-- Recovery does not touch the lease table or the clock: every lease that
was live before the restart is live after it, with the same keys and expiry. -/
theorem recover_leases (measure : Bytes → κ) (s : State κ) :
    (recover measure s).leases = s.leases ∧ (recover measure s).now = s.now :=
  ⟨rfl, rfl⟩

/-- Every entry is either kept or reported in `removals` with its reason. -/
theorem recover_accounts {measure : Bytes → κ} {s : State κ} {e : Entry κ} (mem : e ∈ s.entries) :
    e ∈ (recover measure s).entries ∨ ∃ reason, (e.key, reason) ∈ removals measure s := by
  cases why : verdict measure e with
  | none => exact .inl (List.mem_filter.mpr ⟨mem, by simp [why]⟩)
  | some reason => exact .inr ⟨reason, List.mem_filterMap.mpr ⟨e, mem, by simp [why]⟩⟩

/-- After recovery every pinned key either has a resident entry or is in
`missing`: the keys the cache fetches again when a reader asks, and the only
reason it contacts another store after a restart. -/
theorem pinned_resident_or_missing {measure : Bytes → κ} {s : State κ} {k : κ}
    (pin : pinned s k = true) :
    (∃ e ∈ (recover measure s).entries, e.key = k ∧ e.place = .resident) ∨
      k ∈ missing measure s := by
  simp only [pinned, List.any_eq_true, Bool.and_eq_true, List.contains_iff_mem] at pin
  obtain ⟨l, lease, named, pins⟩ := pin
  cases present : (survivors measure s.entries).any fun e => e.key == k && e.place == .resident
  · exact .inr (List.mem_filter.mpr
      ⟨List.mem_flatMap.mpr ⟨l, List.mem_filter.mpr ⟨lease, pins⟩, named⟩, by simp [present]⟩)
  · obtain ⟨e, mem, found⟩ := List.any_eq_true.mp present
    simp only [Bool.and_eq_true, beq_iff_eq] at found
    exact .inl ⟨e, mem, found.1, found.2⟩

end Cache

end Terrane.Host.Recover
