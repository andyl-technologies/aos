import Hub.Cache.Safety

/-!
# What the catalog says is stored

Three facts that tie the catalog and the orphan table to the bytes at the
placements. The safety theorems do not need them; the reclamation theorems
do, because they are what makes a mark clean after an inventory and what
makes an orphan's deletion job creatable.

* **A scan never observes more than is stored.** While an attempt builds,
  nothing is deleted (`Inv.scan_quiet`), so an object the scan recorded is
  still stored when the attempt publishes.
* **An active object's narinfo is stored on some placement.** A store path
  is catalogued, or reactivated, only by a publication that observed its
  narinfo, and an active object's narinfo is never deleted
  (`Hub.Cache.live_bytes_kept`). With `Inv.served` this gives the narinfo of
  everything an active object refers to as stored beside it, so an inventory
  of a quiet cache leaves every reference of an active object active
  (`Hub.Cache.Ready`).
* **No catalogued narinfo names a recorded orphan.** The orphan table is
  written only by a publication, against the catalog the same publication
  writes, and the catalog gains store paths only by publication. So the
  claim-time and create-time conditions on an orphan's deletion job, which
  quantify over catalogued store paths sharing the archive, hold vacuously.

## Theorems

* `Stored.initial`, `Stored.step`, `Stored.reach`: the three facts hold in
  every reachable state.
* `observed_stored`: a narinfo a building attempt observed is stored.
* `named_of_rows`: a catalog whose store paths all come from another names
  no archive the other does not.
* `Stored.frame`, `Stored.still`: a step that changes none of what the
  invariant reads keeps it.
-/

namespace Hub.Cache

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

/-- What ties the catalog and the orphan table to the store. -/
structure Stored (w : World) (s : State) : Prop where
  /-- An object a building attempt observed is stored. -/
  staged : ∀ b, s.inventory.building = some b → ∀ l, b.staged l ≠ none → s.store l ≠ none
  /-- An active object's narinfo is stored on some placement. -/
  active : ∀ o ∈ s.objects, o.active = true → ∃ p, s.store ⟨p, .narinfo o.hash⟩ ≠ none
  /-- No catalogued narinfo names a recorded orphan. -/
  orphans : ∀ x ∈ s.orphans, named w s.objects x.nar = false

/-- The empty cache has no object, no orphan, and no attempt. -/
theorem Stored.initial (w : World) : Stored w State.initial :=
  { staged := fun _ h => nomatch h
    active := fun _ h => nomatch h
    orphans := fun _ h => nomatch h }

omit [Placements] in
/-- A catalog whose store paths all come from another names no archive the
other does not. -/
theorem named_of_rows {objects objects' : List Obj}
    (rows : ∀ o' ∈ objects', ∃ o ∈ objects, o.hash = o'.hash) {n : NarId}
    (unnamed : named w objects n = false) : named w objects' n = false := by
  simp only [named, List.any_eq_false, decide_eq_true_eq] at unnamed ⊢
  intro o' ho' names
  obtain ⟨o, ho, same⟩ := rows o' ho'
  exact unnamed o ho (by rw [same]; exact names)

/-- A narinfo a building attempt observed on some placement is stored on
that placement. -/
theorem observed_stored (st : Stored w s) {b : Build} (building : s.inventory.building = some b)
    {h : Hash} (seen : observed b.staged h = true) : ∃ p, s.store ⟨p, .narinfo h⟩ ≠ none := by
  simp only [observed, List.any_eq_true] at seen
  obtain ⟨p, _, some⟩ := seen
  refine ⟨p, st.staged b building _ fun none => ?_⟩
  rw [none] at some
  cases some

/-- A step that removes nothing stored, keeps what a building attempt
observed, adds no store path to the catalog, activates none, and leaves the
orphan table alone keeps the three facts. -/
theorem Stored.frame (st : Stored w s) {s' : State}
    (store : ∀ l, s.store l ≠ none → s'.store l ≠ none)
    (building : ∀ b', s'.inventory.building = some b' →
      ∃ b, s.inventory.building = some b ∧ b'.staged = b.staged)
    (objects : ∀ o' ∈ s'.objects, ∃ o ∈ s.objects, o.hash = o'.hash ∧
      (o'.active = true → o.active = true))
    (orphans : s'.orphans = s.orphans) : Stored w s' := by
  refine ⟨?_, ?_, ?_⟩
  · intro b' hb' l seen
    obtain ⟨b, hb, same⟩ := building b' hb'
    exact store l (st.staged b hb l (same ▸ seen))
  · intro o' ho' act
    obtain ⟨o, ho, same, was⟩ := objects o' ho'
    obtain ⟨p, stored⟩ := st.active o ho (was act)
    exact ⟨p, same ▸ store _ stored⟩
  · intro x hx
    rw [orphans] at hx
    exact named_of_rows (fun o' ho' => let ⟨o, ho, same, _⟩ := objects o' ho'; ⟨o, ho, same⟩)
      (st.orphans x hx)

/-- A step that leaves the store, the inventory, the catalog, and the orphan
table alone keeps the three facts. -/
theorem Stored.still (st : Stored w s) {s' : State} (store : s'.store = s.store)
    (inventory : s'.inventory = s.inventory) (objects : s'.objects = s.objects)
    (orphans : s'.orphans = s.orphans) : Stored w s' :=
  st.frame (fun l h => by rw [store]; exact h) (fun b' hb' => ⟨b', inventory ▸ hb', rfl⟩)
    (fun o' ho' => ⟨o', objects ▸ ho', rfl, id⟩) orphans

/-- **Every step keeps the catalog and the orphan table tied to the
store.** -/
theorem Stored.step {t : State} (inv : Inv w s) (st : Stored w s) (step : Step w tm s t) :
    Stored w t := by
  have whole := step
  obtain ⟨e, ok, rfl⟩ := step
  have same : ∀ o' ∈ s.objects, ∃ o ∈ s.objects, o.hash = o'.hash ∧
      (o'.active = true → o.active = true) := fun o h => ⟨o, h, rfl, id⟩
  cases e with
  | upload id etag =>
    simp only [apply]
    split
    · refine st.frame (fun l h => put_keeps h) (fun b' hb' => ?_) same rfl
      cases building : s.inventory.building with
      | none => simp [building] at hb'
      | some b =>
        simp only [building, Option.map_some, Option.some.injEq] at hb'
        exact ⟨b, rfl, by rw [← hb']⟩
    · exact st
  | inventoryBegin now =>
    refine ⟨fun b hb l seen => ?_, st.active, st.orphans⟩
    simp only [apply, Option.some.injEq] at hb
    rw [← hb] at seen
    exact absurd rfl seen
  | inventoryHeartbeat token now =>
    refine st.frame (fun _ h => h) (fun b' hb' => ?_) same rfl
    cases building : s.inventory.building with
    | none => simp [apply, building] at hb'
    | some b =>
      simp only [apply, building, Option.map_some, Option.some.injEq] at hb'
      exact ⟨b, rfl, by rw [← hb']⟩
  | inventoryScan token placement =>
    refine ⟨fun b' hb' l seen => ?_, st.active, st.orphans⟩
    cases building : s.inventory.building with
    | none => simp [apply, building] at hb'
    | some b =>
      simp only [apply, building, Option.map_some, Option.some.injEq] at hb'
      rw [← hb', Build.scan_staged] at seen
      split at seen
      · exact seen
      · exact st.staged b building l seen
  | inventoryPublish token now =>
    cases building : s.inventory.building with
    | none =>
      simp only [apply, building]
      exact st
    | some b =>
      simp only [apply, building]
      refine ⟨fun _ h => (nomatch h), fun o' ho' act => ?_, fun x hx => (mem_publishOrphans hx).2⟩
      rcases mem_publishObjects ho' with ⟨old, hold, rfl⟩ | ⟨_, found⟩
      · cases was : old.active
        · have seen : observed b.staged old.hash = true := by
            cases seen : observed b.staged old.hash
            · have kept : revive b.staged old = old := by simp [revive, seen]
              rw [kept, was] at act
              cases act
            · rfl
          rw [revive_hash]
          exact observed_stored st building seen
        · rw [revive_active was]
          exact st.active old hold was
      · have seen : observed b.staged o'.hash = true := by
          simp only [discovered, List.mem_eraseDups, List.mem_filter, Bool.and_eq_true] at found
          exact found.2.1
        exact observed_stored st building seen
  | inventoryFail token =>
    exact st.frame (fun _ h => h) (fun _ h => nomatch h) same rfl
  | inventoryReap now =>
    exact st.frame (fun _ h => h) (fun _ h => nomatch h) same rfl
  | markComplete id marks errors =>
    simp only [apply]
    split
    · refine st.frame (fun _ h => h) (fun b' hb' => ⟨b', hb', rfl⟩) (fun o' ho' => ?_) rfl
      dsimp only at ho'
      split at ho'
      · obtain ⟨o, ho, rfl⟩ := List.mem_map.mp ho'
        exact ⟨o, ho, by simp, by simp⟩
      · exact ⟨o', ho', rfl, fun h => h⟩
    · exact st
  | gcApply plan now =>
    simp only [apply]
    split
    · refine st.frame (fun _ h => h) (fun b' hb' => ⟨b', hb', rfl⟩) (fun o' ho' => ?_) rfl
      obtain ⟨o, ho, rfl⟩ := List.mem_map.mp ho'
      exact ⟨o, ho, by simp, fun act => (tombstone_survivor act).1⟩
    · exact st
  | reap hash now =>
    exact st.frame (fun _ h => h) (fun b' hb' => ⟨b', hb', rfl⟩)
      (fun o' ho' => ⟨o', (List.mem_filter.mp ho').1, rfl, id⟩) rfl
  | land id attempt =>
    cases receipt : findReceipt s.receipts id attempt with
    | none => simp [allowed, receipt] at ok
    | some r =>
      have flying : r.flying = true := by simpa [allowed, receipt] using ok
      obtain ⟨hr, rjob, _⟩ := findReceipt_some receipt
      have idle : s.inventory.building = none := by
        cases building : s.inventory.building with
        | none => rfl
        | some b =>
          exact absurd (.inr ⟨r, hr, flying, rfl⟩)
            (inv.scan_quiet (by simp [building]) r.job.loc.key)
      refine ⟨fun b hb => ?_, fun o ho act => ?_, ?_⟩
      · have : (apply .strict w tm s (.land id attempt)).inventory = s.inventory := by
          simp only [apply, receipt]
        rw [this, idle] at hb
        cases hb
      · have objects : (apply .strict w tm s (.land id attempt)).objects = s.objects := by
          simp only [apply, receipt]
        rw [objects] at ho
        obtain ⟨p, stored⟩ := st.active o ho act
        exact ⟨p, (live_bytes_kept inv whole (isActive_iff.mpr ⟨o, ho, rfl, act⟩) p).1 stored⟩
      · simp only [apply, receipt]
        exact st.orphans
  | ticketComplete id now =>
    simp only [apply, settleTicket]; split <;> first | exact st | exact st.still rfl rfl rfl rfl
  | ticketRecover id now =>
    simp only [apply, settleTicket]; split <;> first | exact st | exact st.still rfl rfl rfl rfl
  | ticketAbort id now =>
    simp only [apply]; split <;> first | exact st | exact st.still rfl rfl rfl rfl
  | planCreate id candidates orphans now =>
    simp only [apply]; split <;> first | exact st | exact st.still rfl rfl rfl rfl
  | respond id claim answer =>
    simp only [apply]; split <;> first | exact st | exact st.still rfl rfl rfl rfl
  | job e =>
    cases e with
    | claim id worker now =>
      simp only [apply]; split <;> first | exact st | exact st.still rfl rfl rfl rfl
    | submit | release | heartbeat | complete | fail | lapse | cascade | abandon | prune
    | crash => exact st.still rfl rfl rfl rfl
  | ticketBegin | ticketPrune | root | markBegin | markFail | acknowledge | planPrune
  | claimPrune | close | receiptPrune | writeOff | hold | unhold => exact st.still rfl rfl rfl rfl

/-- **The catalog and the orphan table are tied to the store in every
reachable state.** -/
theorem Stored.reach (reach : Reachable w tm s) : Stored w s := by
  have both : Inv w s ∧ Stored w s :=
    Star.invariant (step := Step w tm) (inv := fun s => Inv w s ∧ Stored w s)
      (fun _ _ inv step => ⟨inv.1.step step, inv.2.step inv.1 step⟩) reach
      ⟨Inv.initial w, Stored.initial w⟩
  exact both.2

end Hub.Cache
