import Hub.Cache.Ready

/-!
# The jobs an apply creates, and what becomes of them

`Hub.Cache.keyJobs_spec` says what a job an apply creates is. This module
proves the converse, which reclamation needs: **an apply creates the job**
for every key it lists that the inventory saw, that no upload holds, and
that is clear on its placement; and from a quiet cache every job it creates
then succeeds, leaving its location cleared.

## Why the job is created

An apply walks its keys in order (`applyKeys`): the narinfo of each store
path it tombstones, referrers first, then the archives. For a key on a
placement it makes a job when the presence row is `present`, no upload holds
the key, no unfinished job already targets the location, and the key is
clear there: every catalogued store path that needs the key is tombstoned
and its narinfo on the placement is missing or has an unfinished job
(`keyClear`).

In a `Sweep`, the last condition always holds. The applied set is closed
from above, so every store path that refers to a tombstoned one is
tombstoned too: by this apply, in which case it comes earlier in the order
and its narinfo is missing or already has its job (`narinfo_jobs_cover`),
or by an earlier one, in which case the inventory found its narinfo gone
(`Sweep.tombs`). An archive follows once every store path sharing it is
tombstoned (`sweep_cover`). So after the apply, every location the apply was
to clear is recorded missing or has an unfinished job.

## Why the jobs then succeed

The apply ran with no job unfinished, so a new job's prerequisites are new
jobs, none is dead, and none has a recorded answer: the whole set is
`Runnable` (`apply_jobs_runnable`). `Hub.Cache.jobs_can_succeed` finishes
them, and each leaves its location empty, recorded missing, and uncharged
(`apply_drain`).

## Theorems

* `narinfo_mem_needs`, `nar_mem_needs_iff`: which keys a narinfo needs.
* `settling_mono`, `keyClear_mono`: a longer job table keeps a key settling
  and clear.
* `keyRows_cover`: **a present, unheld, clear key gets a job**, or has an
  unfinished one already.
* `keyJobs_append`: the jobs of two key lists in a row.
* `keyJobs_cover`: the same for a key anywhere in the list.
* `narinfo_jobs_cover`: in a sweep, after the narinfo keys, every applied
  store path's narinfo is missing or has an unfinished job on every
  placement.
* `sweep_cover`: in a sweep, the same, and every archive whose sharers are
  all tombstoned has an unfinished job wherever it is present.
* `fit_unclaimed`, `apply_jobs_runnable`: the jobs an apply creates in a
  quiet cache can all succeed.
* `apply_drain`: **after an apply in a quiet cache, workers finish every
  job it created, and every such location is cleared.**
* `close_frame`: every request can then be closed, changing only the
  receipts.
* `liveOn_quiet`, `flyingOn_quiet`: a quiet cache is deleting no key.
* `Sweep.clear`: in a sweep a narinfo is clear once the applied store paths
  before it are settling.
-/

namespace Hub.Cache

variable [Placements]

open Hub.Job (Phase)

variable {w : World} {tm : Timing} {s : State}

/-! ## Keys a narinfo needs -/

omit [Placements] in
/-- A narinfo needs another's narinfo exactly when it refers to it. -/
theorem narinfo_mem_needs {h r : Hash} : Key.narinfo r ∈ needs w h ↔ r ∈ w.refsOf h ∧ r ≠ h := by
  simp [needs]

omit [Placements] in
/-- A narinfo needs exactly the archive it names. -/
theorem nar_mem_needs_iff {h : Hash} {n : NarId} : Key.nar n ∈ needs w h ↔ w.narOf h = n := by
  constructor
  · intro mem
    rcases List.mem_cons.mp mem with same | later
    · exact (Key.nar.inj same).symm
    · obtain ⟨_, _, bad⟩ := List.mem_map.mp later
      cases bad
  · rintro rfl
    exact nar_mem_needs w h

/-! ## A key that is clear gets a job -/

variable {objects : List Obj} {presence : Loc → Pres} {epoch : Nat} {held : Key → Bool}

/-- A narinfo that is gone or being removed stays so in a longer table. -/
theorem settling_mono {acc : List DelJob} {p : Placement} {h : Hash} (more : List DelJob)
    (was : narinfoSettling presence acc p h = true) :
    narinfoSettling presence (acc ++ more) p h = true := by
  simp only [narinfoSettling, Bool.or_eq_true, List.any_append] at was ⊢
  exact was.imp_right .inl

/-- A key that is clear stays clear in a longer table. -/
theorem keyClear_mono {acc : List DelJob} {p : Placement} {k : Key} (more : List DelJob)
    (was : keyClear w objects presence acc p k = true) :
    keyClear w objects presence (acc ++ more) p k = true := by
  simp only [keyClear, List.all_eq_true, Bool.or_eq_true, Bool.and_eq_true] at was ⊢
  exact fun o ho => (was o ho).imp_right fun ⟨dead, settling⟩ => ⟨dead, settling_mono more settling⟩

/-- **A present, unheld, clear key gets a job.** After an apply handles a
key, a location the inventory saw holding it has an unfinished job: one that
was there, or the one the apply makes. -/
theorem keyRows_cover {acc : List DelJob} {k : Key} {p : Placement} {i : Identity}
    (seen : presence ⟨p, k⟩ = .present i) (free : held k = false)
    (clear : keyClear w objects presence acc p k = true) :
    ∃ x ∈ acc ++ keyRows w objects presence epoch true held acc k,
      DelJob.live x = true ∧ x.id.loc = ⟨p, k⟩ := by
  cases has : acc.any fun j => j.live && decide (j.id.loc = ⟨p, k⟩) with
  | true =>
    obtain ⟨x, hx, ok⟩ := List.any_eq_true.mp has
    simp only [Bool.and_eq_true, decide_eq_true_eq] at ok
    exact ⟨x, List.mem_append_left _ hx, ok.1, ok.2⟩
  | false =>
    have made : keyRow w objects presence epoch true held acc k p =
        some (newJob ⟨⟨p, k⟩, epoch⟩ i (keyNeeds w acc p k)) := by
      simp [keyRow, seen, free, has, clear]
    refine ⟨_, List.mem_append_right _
      (List.mem_filterMap.mpr ⟨p, Placement.mem_all p, made⟩), ?_, rfl⟩
    simp [DelJob.live, newJob_live]

/-- The jobs created for two lists of keys in a row: the second list is
handled against the table that holds the first list's jobs. -/
theorem keyJobs_append (topDown : Bool) :
    ∀ (first second : List Key) (acc : List DelJob),
      keyJobs w objects presence epoch topDown held acc (first ++ second) =
        keyJobs w objects presence epoch topDown held acc first ++
          keyJobs w objects presence epoch topDown held
            (acc ++ keyJobs w objects presence epoch topDown held acc first) second
  | [], second, acc => by simp [keyJobs]
  | k :: rest, second, acc => by
    simp [keyJobs, keyJobs_append topDown rest second, List.append_assoc]

/-- **A listed key that is clear when the apply starts gets a job**,
wherever it stands in the list. -/
theorem keyJobs_cover (free : ∀ k, held k = false) {k : Key} {p : Placement} {i : Identity}
    (seen : presence ⟨p, k⟩ = .present i) :
    ∀ (keys : List Key) (acc : List DelJob), k ∈ keys →
      keyClear w objects presence acc p k = true →
      ∃ x ∈ acc ++ keyJobs w objects presence epoch true held acc keys,
        DelJob.live x = true ∧ x.id.loc = ⟨p, k⟩
  | k0 :: rest, acc, mem, clear => by
    rcases List.mem_cons.mp mem with rfl | later
    · obtain ⟨x, hx, ok⟩ := keyRows_cover (epoch := epoch) seen (free k) clear
      refine ⟨x, ?_, ok⟩
      simp only [keyJobs, List.mem_append] at hx ⊢
      rcases hx with old | new
      · exact .inl old
      · exact .inr (.inl new)
    · obtain ⟨x, hx, ok⟩ := keyJobs_cover free seen rest
        (acc ++ keyRows w objects presence epoch true held acc k0) later (keyClear_mono _ clear)
      refine ⟨x, ?_, ok⟩
      simpa [keyJobs, List.append_assoc] using hx

/-! ## A sweep -/

/-- What an apply in a rested cache works with: no presence row is
`deleting`, every earlier tombstone's narinfo is recorded missing
everywhere, and the store paths it tombstones are closed from above and
listed referrers first. -/
structure Sweep (w : World) (objects : List Obj) (presence : Loc → Pres) (hashes : List Hash) :
    Prop where
  /-- No presence row is `deleting`: every earlier deletion was settled. -/
  settled : ∀ l i, presence l ≠ .deleting i
  /-- An earlier tombstone's narinfo is recorded missing on every
  placement. -/
  tombs : ∀ o ∈ objects, o.active = false → ∀ p, presence ⟨p, .narinfo o.hash⟩ = .missing
  /-- No active object outside the applied set refers to a member. -/
  closed : closedAbove w objects hashes = true
  /-- The applied set is listed referrers first. -/
  ordered : hashes.Pairwise fun a b => a = b ∨ a ∉ w.refsOf b

/-- In a sweep, a store path's narinfo is clear once the narinfos of the
applied store paths before it are missing or being removed. -/
theorem Sweep.clear {hashes : List Hash} (sw : Sweep w objects presence hashes) (now : Nat)
    {done rest : List Hash} {h : Hash} (split : hashes = done ++ h :: rest) {acc : List DelJob}
    (before : ∀ h' ∈ done, ∀ p, narinfoSettling presence acc p h' = true) (p : Placement) :
    keyClear w (objects.map (tombstone hashes now)) presence acc p (.narinfo h) = true := by
  simp only [keyClear, List.all_eq_true, List.mem_map, Bool.or_eq_true, Bool.not_eq_true',
    decide_eq_false_iff_not, Bool.and_eq_true]
  rintro o' ⟨o, ho, rfl⟩
  rw [tombstone_hash]
  by_cases need : Key.narinfo h ∈ needs w o.hash
  · obtain ⟨ref, other⟩ := narinfo_mem_needs.mp need
    have listedH : h ∈ hashes := by rw [split]; simp
    refine .inr ?_
    by_cases listed : o.hash ∈ hashes
    · refine ⟨tombstone_listed listed, ?_⟩
      rw [split] at listed
      rcases List.mem_append.mp listed with early | late
      · exact before o.hash early p
      · rcases List.mem_cons.mp late with same | after
        · exact absurd same.symm other
        · have order := sw.ordered
          rw [split] at order
          rcases (List.pairwise_cons.mp (List.pairwise_append.mp order).2.1).1 o.hash after with
            same | clear
          · exact absurd same other
          · exact absurd ref clear
    · cases act : o.active
      · rw [tombstone_spares listed]
        refine ⟨act, ?_⟩
        simp [narinfoSettling, sw.tombs o ho act p]
      · exact absurd listedH (closedAbove_spec sw.closed ho act listed ref)
  · exact .inl need

/-- **In a sweep, every applied store path's narinfo is missing or has an
unfinished job on every placement** once the apply has handled the narinfo
keys. -/
theorem narinfo_jobs_cover {hashes : List Hash} (sw : Sweep w objects presence hashes)
    (now : Nat) (free : ∀ k, held k = false) :
    ∀ (rest done : List Hash) (acc : List DelJob), hashes = done ++ rest →
      (∀ h' ∈ done, ∀ p, narinfoSettling presence acc p h' = true) →
      ∀ h ∈ hashes, ∀ p,
        narinfoSettling presence
          (acc ++ keyJobs w (objects.map (tombstone hashes now)) presence epoch true held acc
            (rest.map .narinfo)) p h = true
  | [], done, acc, split, before => by
    intro h hh p
    rw [split, List.append_nil] at hh
    simpa [keyJobs] using before h hh p
  | h0 :: tl, done, acc, split, before => by
    let rows := keyRows w (objects.map (tombstone hashes now)) presence epoch true held acc
      (.narinfo h0)
    have next : ∀ h' ∈ done ++ [h0], ∀ p, narinfoSettling presence (acc ++ rows) p h' = true := by
      intro h' hh' p
      rcases List.mem_append.mp hh' with early | here
      · exact settling_mono _ (before h' early p)
      · rw [List.mem_singleton.mp here]
        cases seen : presence ⟨p, .narinfo h0⟩ with
        | missing => simp [narinfoSettling, seen]
        | deleting i => exact absurd seen (sw.settled _ i)
        | present i =>
          obtain ⟨x, hx, live, at_⟩ :=
            keyRows_cover (epoch := epoch) seen (free _) (sw.clear now split before p)
          simp only [narinfoSettling, Bool.or_eq_true, List.any_eq_true, Bool.and_eq_true,
            decide_eq_true_eq]
          exact .inr ⟨x, hx, live, at_⟩
    have ih := narinfo_jobs_cover sw now free tl (done ++ [h0]) (acc ++ rows) (by simp [split]) next
    intro h hh p
    simpa [keyJobs, rows, List.append_assoc] using ih h hh p

/-- **In a sweep, the apply leaves every location it was to clear with an
unfinished job or already missing.** Every applied store path's narinfo is
missing or has an unfinished job on every placement, and an archive whose
catalogued sharers are all tombstoned has an unfinished job wherever the
inventory saw it. -/
theorem sweep_cover {hashes : List Hash} (sw : Sweep w objects presence hashes) (now : Nat)
    (free : ∀ k, held k = false) (acc : List DelJob) (orphans : List NarId) :
    (∀ h ∈ hashes, ∀ p,
      narinfoSettling presence
        (acc ++ keyJobs w (objects.map (tombstone hashes now)) presence epoch true held acc
          (applyKeys w (objects.map (tombstone hashes now)) hashes orphans)) p h = true) ∧
      ∀ n, n ∈ (((objects.map (tombstone hashes now)).filter fun o => !o.active).map fun o =>
          w.narOf o.hash) ++ orphans →
        (∀ o ∈ objects.map (tombstone hashes now), w.narOf o.hash = n → o.active = false) →
        ∀ p i, presence ⟨p, .nar n⟩ = .present i →
          ∃ x ∈ acc ++ keyJobs w (objects.map (tombstone hashes now)) presence epoch true held acc
              (applyKeys w (objects.map (tombstone hashes now)) hashes orphans),
            DelJob.live x = true ∧ x.id.loc = ⟨p, .nar n⟩ := by
  have narinfos := narinfo_jobs_cover (epoch := epoch) sw now free hashes [] acc (by simp)
    (fun _ h => nomatch h)
  constructor
  · intro h hh p
    have := settling_mono (keyJobs w (objects.map (tombstone hashes now)) presence epoch true held
      (acc ++ keyJobs w (objects.map (tombstone hashes now)) presence epoch true held acc
        (hashes.map .narinfo))
      ((((objects.map (tombstone hashes now)).filter fun o => !o.active).map (fun o =>
        w.narOf o.hash) ++ orphans).eraseDups.map .nar)) (narinfos h hh p)
    simpa [applyKeys, keyJobs_append, List.append_assoc] using this
  · intro n listed dead p i seen
    have clear : keyClear w (objects.map (tombstone hashes now)) presence
        (acc ++ keyJobs w (objects.map (tombstone hashes now)) presence epoch true held acc
          (hashes.map .narinfo)) p (.nar n) = true := by
      simp only [keyClear, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true',
        decide_eq_false_iff_not, Bool.and_eq_true]
      intro o' ho'
      by_cases need : Key.nar n ∈ needs w o'.hash
      · refine .inr ⟨dead o' ho' (nar_mem_needs_iff.mp need), ?_⟩
        obtain ⟨o, ho, rfl⟩ := List.mem_map.mp ho'
        rw [tombstone_hash]
        by_cases applied : o.hash ∈ hashes
        · exact narinfos o.hash applied p
        · have gone := dead _ ho' (nar_mem_needs_iff.mp need)
          rw [tombstone_spares applied] at gone
          simp [narinfoSettling, sw.tombs o ho gone p]
      · exact .inl need
    obtain ⟨x, hx, ok⟩ := keyJobs_cover (epoch := epoch) free seen
      ((((objects.map (tombstone hashes now)).filter fun o => !o.active).map (fun o =>
        w.narOf o.hash) ++ orphans).eraseDups.map .nar)
      (acc ++ keyJobs w (objects.map (tombstone hashes now)) presence epoch true held acc
        (hashes.map .narinfo))
      (List.mem_map_of_mem (List.mem_eraseDups.mpr listed)) clear
    refine ⟨x, ?_, ok⟩
    simpa [applyKeys, keyJobs_append, List.append_assoc] using hx

/-! ## The jobs succeed -/

/-- A job that is not claimed is fit. -/
theorem fit_unclaimed (jtm : Hub.Job.Timing) (receipts : List Receipt) {j : DelJob}
    (waiting : DelJob.claimed j = false) : fit jtm receipts j = true := by
  unfold fit
  cases hp : j.phase <;> simp [DelJob.claimed, hp] at waiting ⊢

/-- With no unfinished job, no key has one. -/
theorem liveOn_quiet {jobs : List DelJob} (noLive : anyLive jobs = false) (k : Key) :
    liveOn jobs k = false := by
  simp only [anyLive, List.any_eq_false] at noLive
  simp only [liveOn, List.any_eq_false, Bool.and_eq_true, not_and]
  exact fun j hj live => absurd live (noLive j hj)

/-- With no request in flight, no key has one. -/
theorem flyingOn_quiet {receipts : List Receipt} (noFlying : anyFlying receipts = false)
    (k : Key) : flyingOn receipts k = false := by
  simp only [anyFlying, List.any_eq_false] at noFlying
  simp only [flyingOn, List.any_eq_false, Bool.and_eq_true, not_and]
  exact fun r hr flying => absurd flying (noFlying r hr)

/-- **The jobs an apply creates in a quiet cache can all succeed.** Each is
unfinished and unclaimed, and its prerequisites are jobs of the same
apply, because no earlier job is unfinished. -/
theorem apply_jobs_runnable (noLive : anyLive s.jobs.jobs = false) {plan now : Nat} {p : Plan}
    (found : findPlan s.plans plan = some p) :
    Runnable tm (apply .strict w tm s (.gcApply plan now))
      ((applyJobs .strict w s p now).map (·.id)) := by
  intro id hid
  obtain ⟨j, hj, rfl⟩ := List.mem_map.mp hid
  have member : j ∈ (apply .strict w tm s (.gcApply plan now)).jobs.jobs := by
    simp only [apply, found]
    exact List.mem_append_right _ hj
  refine ⟨j, member, rfl, .inr ⟨(keyJobs_spec hj).2.1, ?_, ?_⟩⟩
  · obtain ⟨before, k, _, made, _⟩ := mem_keyJobs hj
    obtain ⟨q, i, rfl, _⟩ := mem_keyRows made
    exact fit_unclaimed _ _ (newJob_unclaimed _ _ _)
  · obtain ⟨before, k, _, made, sub⟩ := mem_keyJobs hj
    obtain ⟨q, i, rfl, _⟩ := mem_keyRows made
    intro n hn
    simp only [newJob, keyNeeds, List.mem_map, List.mem_filter, Bool.and_eq_true] at hn
    obtain ⟨x, ⟨hx, ⟨live, _⟩, _⟩, rfl⟩ := hn
    rcases List.mem_append.mp hx with old | new
    · have done := all_terminal noLive x old
      simp [DelJob.live, done] at live
    · exact List.mem_map_of_mem (sub x new)

/-- **After an apply in a quiet cache, workers finish every job it created.**
Steps of workers and the scheduler alone reach a state with no unfinished
job in which every location the apply created a job for is empty, recorded
missing, and charged nothing. -/
theorem apply_drain (valid : tm.job.Valid) (reach : Reachable w tm s)
    (noLive : anyLive s.jobs.jobs = false) {plan now : Nat} {p : Plan}
    (found : findPlan s.plans plan = some p)
    (ok : allowed .strict w tm s (.gcApply plan now) = true) :
    ∃ t, Star (Step w tm) (apply .strict w tm s (.gcApply plan now)) t ∧
      Reachable w tm t ∧ anyLive t.jobs.jobs = false ∧
      Worked (apply .strict w tm s (.gcApply plan now)) t ∧
      ∀ j ∈ applyJobs .strict w s p now, Cleared t j.id.loc := by
  have reach1 : Reachable w tm (apply .strict w tm s (.gcApply plan now)) :=
    .tail reach ⟨_, ok, rfl⟩
  obtain ⟨t, run, quiet, worked, done⟩ :=
    jobs_can_succeed valid reach1 (apply_jobs_runnable (tm := tm) noLive found)
  refine ⟨t, auto_run run, Star.trans reach1 (auto_run run), quiet, worked, fun j hj => ?_⟩
  have member : j ∈ (apply .strict w tm s (.gcApply plan now)).jobs.jobs := by
    simp only [apply, found]
    exact List.mem_append_right _ hj
  obtain ⟨j', hj', named, succeeded⟩ := done j.id (List.mem_map_of_mem hj)
  exact succeeded_cleared (Sched.reach valid reach1).table.ids_unique worked member
    (keyJobs_spec hj).2.1 hj' named succeeded

/-- **Every request can be closed once deletion has drained**, changing
nothing but the receipts. -/
theorem close_frame (unique : ReceiptsUnique s) (noLive : anyLive s.jobs.jobs = false) :
    ∃ t, Star (AutoStep w tm) s t ∧ anyFlying t.receipts = false ∧
      { t with receipts := s.receipts } = s := by
  obtain ⟨t, run, ⟨_, frame⟩, zero⟩ :=
    drain (step := AutoStep w tm)
      (fun t => ReceiptsUnique t ∧ { t with receipts := s.receipts } = s)
      (fun t => t.receipts.countP Receipt.flying)
      (fun t kept positive => by
        obtain ⟨r, hr, flying⟩ := List.countP_pos_iff.mp positive
        have found := find_own_receipt kept.1 hr
        have jobs : t.jobs = s.jobs := congrArg State.jobs kept.2.symm ▸ rfl
        have step : AutoStep w tm t (apply .strict w tm t (.close r.job r.attempt)) :=
          request_can_close found flying fun j hj => by
            rw [jobs] at hj
            exact all_terminal noLive j (findJob_some hj).1
        refine ⟨_, step, ⟨kept.1.step step.step, kept.2⟩, ?_⟩
        refine countP_map_lt (fun x after => ?_) hr flying ?_
        · split at after
          · cases after
          · exact after
        · simp [Receipt.isFor])
      _ s (Nat.le_refl _) ⟨unique, rfl⟩
  refine ⟨t, run, ?_, frame⟩
  simp only [anyFlying, List.any_eq_false]
  exact fun x hx => List.countP_eq_zero.mp zero x hx

end Hub.Cache
