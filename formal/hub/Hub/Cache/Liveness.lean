import Hub.Cache.Drain

/-!
# Nothing waits forever

The exits of the cache pipeline: from every state, some run of the
specified protocol reaches the state an operator is waiting for. None of
them needs a crashed process to come back.

* **A crashed scanner** holds a lease, and any replica reaps the attempt
  once the lease has expired by its own clock (`building_can_end`).
* **Deletion drains.** Every unfinished deletion job is finished by
  workers and the scheduler alone (`Hub.Cache.deletion_can_drain`, in
  `Hub.Cache.Drain`). An operator's abandon is a second, faster path
  (`deletion_can_be_abandoned`).
* **The next inventory can always begin**, with no operator step
  (`inventory_begin_reachable`): deletion drains, requests are closed, and
  a stuck attempt is reaped.
* **A request in flight can be closed** once its job is no longer claimed at
  that attempt (`request_can_close`).
* **A crashed uploader** leaves an active ticket, and recovery completes it
  as uncertain once it has expired, which returns its reservation
  (`ticket_can_leave_active`).
* **Requests in flight are closed.** At most one receipt exists per job and
  attempt (`ReceiptsUnique.reach`), so once deletion has drained every
  request can be closed (`requests_can_close`).
* **Inventory never waits for uploads, and uploads never wait for
  inventory.** Publication does not require that no ticket is active: it
  covers the tickets completed before the attempt began and leaves the rest
  for the next generation. `publish_reachable` reaches a published
  generation from every reachable state while leaving every active ticket
  active, and `begin_ignores_inventory` says ticket admission does not read
  the inventory at all, so the time an inventory can hold an upload back is
  zero.
* **The cache can always come to rest** (`can_come_to_rest`): from every
  reachable state a run reaches one with no unfinished job, no request in
  flight, no attempt building, a published inventory, and no ticket fencing
  anything. `every_ticket_released` is the part of it about tickets.
* **An inventory decides every tombstone**: after a publication a tombstone
  is revived or its narinfo is recorded missing on every placement
  (`publish_decides_tombstones`).
* **A crashed marker** leaves a building generation that anyone can discard
  (`mark_can_fail`). A crashed refresh is reaped by
  `Hub.Cache.Roots.crashed_refresh_can_be_reaped`.
* **A crashed applier leaves nothing behind**: an apply is one transaction,
  so it either committed its tombstones, jobs, and claim together or did
  nothing. Its jobs are ordinary rows any worker may claim.

## Theorems

* `building_can_end`: an expired inventory attempt can be reaped.
* `deletion_can_be_abandoned`: an operator can finish every job at once.
* `inventory_begin_reachable`: an inventory can begin from every reachable
  state, with no operator step.
* `request_can_close`: a request whose job is finished can be closed.
* `ticket_can_leave_active`: an expired ticket can be recovered.
* `tickets_can_settle`: every active ticket can be settled.
* `Stamped.reach`: a completed ticket is stamped with an attempt that has
  begun.
* `ReceiptsUnique.step`, `ReceiptsUnique.reach`, `unique_map`,
  `find_own_receipt`: one receipt per job and attempt.
* `requests_can_close`: every request can be closed once deletion drained.
* `scan_run`, `scans_spec`: a scanner can scan any list of placements, and
  what it has staged afterwards.
* `inventory_exact`: **a quiet cache can publish an inventory whose
  observation is the store**, whatever the number of placements.
* `inventory_run`, `publish_reachable`, `begin_ignores_inventory`:
  publication and admission do not wait for each other.
* `quiet_cache_covers_tickets`: one inventory releases every ticket.
* `can_come_to_rest`, `every_ticket_released`: from any reachable state a
  run reaches a quiet cache in which no ticket holds.
* `publish_decides_tombstones`: after a publication a tombstone's narinfo is
  recorded missing everywhere, or the object is active again.
* `mark_can_fail`: a building mark generation can be discarded.
* `countP_map_lt`, `abandon_drains`, `same_ticket`, `Stamped.map`,
  `Stamped.still`, `Stamped.step`, `touch_rows`, `covered_releases`: the
  lemmas the statements above are assembled from.
-/

namespace Hub.Cache

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

omit [Placements] in
/-- Rewriting rows so that none starts to satisfy a test, and one stops,
lowers the number that satisfy it. -/
theorem countP_map_lt {α : Type} {p : α → Bool} {f : α → α}
    (shrink : ∀ x, p (f x) = true → p x = true) :
    ∀ {l : List α} {x : α}, x ∈ l → p x = true → p (f x) = false →
      (l.map f).countP p < l.countP p
  | a :: rest, x, mem, was, gone => by
    have le : ∀ l : List α, (l.map f).countP p ≤ l.countP p := by
      intro l
      induction l with
      | nil => exact Nat.le_refl _
      | cons b tail ih =>
        simp only [List.map_cons, List.countP_cons]
        cases hb : p (f b)
        · simp only [Bool.false_eq_true, ite_false]; omega
        · simp only [shrink b hb, ite_true]; omega
    simp only [List.map_cons, List.countP_cons]
    rcases List.mem_cons.mp mem with rfl | later
    · have tail := le rest
      simp only [gone, was, Bool.false_eq_true, ite_false, ite_true]
      omega
    · have ih := countP_map_lt shrink later was gone
      cases ha : p (f a)
      · simp only [Bool.false_eq_true, ite_false]; omega
      · simp only [shrink a ha, ite_true]; omega

/-! ## Scanner -/

/-- **A crashed scanner does not block the inventory.** Any replica whose
clock has reached the attempt's expiry reaps it, and no attempt is building
afterwards. -/
theorem building_can_end {b : Build} (building : s.inventory.building = some b) :
    CanReach (Step w tm) (fun t => t.inventory.building = none) s :=
  .after ⟨.inventoryReap b.expires, by simp [allowed, building], rfl⟩ (.now rfl)

/-! ## Deletion -/

/-- Abandoning finishes the named job and revives none. -/
theorem abandon_drains {j : DelJob} (hj : j ∈ s.jobs.jobs) (live : j.live = true) (now : Nat) :
    Step w tm s (apply .strict w tm s (.job (.abandon j.id now))) ∧
      (apply .strict w tm s (.job (.abandon j.id now))).jobs.jobs.countP DelJob.live <
        s.jobs.jobs.countP DelJob.live := by
  constructor
  · refine ⟨_, ?_, rfl⟩
    simp only [allowed, jobAllowed, decide_eq_true_eq]
    exact ⟨j, hj, rfl, live⟩
  · simp only [apply, jobApply_strict, Hub.Job.apply, Hub.Job.State.update]
    refine countP_map_lt (fun x after => ?_) hj live ?_
    · simp only [DelJob.live, Hub.Job.touch, Hub.Job.abandonRow] at after ⊢
      split at after
      · split at after
        · exact after
        · simp [Hub.Job.Phase.terminal] at after
      · exact after
    · simp only [DelJob.live, Hub.Job.touch, Hub.Job.abandonRow, ite_true] at live ⊢
      split
      · next terminal => simp [terminal] at live
      · simp [Hub.Job.Phase.terminal]

/-- **An operator can always end deletion at once.** From any state, a run
of abandons, which changes only the job table and the leak records, reaches
one with no unfinished job. `deletion_can_drain` reaches the same without an
operator; this is the faster path an operator keeps. -/
theorem deletion_can_be_abandoned (s : State) :
    ∃ t, Star (Step w tm) s t ∧ anyLive t.jobs.jobs = false ∧ t.tickets = s.tickets ∧
      t.receipts = s.receipts ∧ t.inventory = s.inventory := by
  obtain ⟨t, run, ⟨tickets, receipts, inventory⟩, zero⟩ :=
    drain (step := Step w tm)
      (fun t => t.tickets = s.tickets ∧ t.receipts = s.receipts ∧ t.inventory = s.inventory)
      (fun t => t.jobs.jobs.countP DelJob.live)
      (fun t kept positive => by
        obtain ⟨j, hj, live⟩ := List.countP_pos_iff.mp positive
        obtain ⟨step, less⟩ := abandon_drains (w := w) (tm := tm) hj live 0
        exact ⟨_, step, kept, less⟩)
      _ s (Nat.le_refl _) ⟨rfl, rfl, rfl⟩
  refine ⟨t, run, ?_, tickets, receipts, inventory⟩
  simp only [anyLive, List.any_eq_false]
  exact fun j hj => List.countP_eq_zero.mp zero j hj

/-- **A request whose job is finished can be closed.** Once no worker holds
the job at that attempt, the request is closed and no longer counts as
possibly landing. -/
theorem request_can_close {id : JobId} {attempt : Nat} {r : Receipt}
    (found : findReceipt s.receipts id attempt = some r) (flying : r.flying = true)
    (finished : ∀ j, s.jobs.find id = some j → j.phase.terminal = true) :
    AutoStep w tm s (apply .strict w tm s (.close id attempt)) := by
  refine ⟨_, rfl, ?_, rfl⟩
  simp only [allowed, found, flying, Bool.true_and]
  cases job : s.jobs.find id with
  | none => rfl
  | some j =>
    have done := finished j job
    cases hp : j.phase <;> simp [hp, Hub.Job.Phase.terminal, DelJob.claimed] at done ⊢

/-! ## Tickets -/

/-- With distinct identities, two tickets with one identity are one
ticket. -/
theorem same_ticket {a b : Ticket} :
    ∀ {tickets : List Ticket}, (tickets.Pairwise fun x y => x.id ≠ y.id) → a ∈ tickets →
      b ∈ tickets → a.id = b.id → a = b
  | x :: rest, distinct, ha, hb, same => by
    obtain ⟨apart, tail⟩ := List.pairwise_cons.mp distinct
    rcases List.mem_cons.mp ha with rfl | ha' <;> rcases List.mem_cons.mp hb with rfl | hb'
    · rfl
    · exact absurd same (apart b hb')
    · exact absurd same.symm (apart a ha')
    · exact same_ticket tail ha' hb' same

/-- **A crashed uploader does not hold its ticket open.** Once the ticket has
expired, recovery completes it as uncertain, and one fewer ticket is
active. -/
theorem ticket_can_leave_active (quota : QuotaInv w s) {t : Ticket} (ht : t ∈ s.tickets)
    (act : t.active = true) :
    Step w tm s (apply .strict w tm s (.ticketRecover t.id t.expires)) ∧
      (apply .strict w tm s (.ticketRecover t.id t.expires)).tickets.countP Ticket.active <
        s.tickets.countP Ticket.active := by
  have found : findTicket s.tickets t.id = some t := by
    cases h : findTicket s.tickets t.id with
    | none =>
      simp only [findTicket, List.find?_eq_none, decide_eq_true_eq] at h
      exact absurd rfl (h t ht)
    | some first =>
      obtain ⟨hfirst, same⟩ := findTicket_some h
      rw [same_ticket quota.distinct hfirst ht same]
  constructor
  · exact ⟨_, by simp [allowed, found, act], rfl⟩
  · simp only [apply, settleTicket, found]
    refine countP_map_lt (fun x after => ?_) ht act ?_
    · unfold Ticket.touch Ticket.recoverRow at after
      split at after
      · split at after
        · next guard => exact guard.1
        · exact after
      · exact after
    · simp only [Ticket.touch, ite_true, Ticket.recoverRow]
      split
      · rfl
      · next no => exact absurd ⟨act, Nat.le_refl _⟩ no

/-- **Every active ticket can be settled.** From any reachable state a run
that touches neither the jobs, the receipts, nor the inventory reaches one
with no active ticket. -/
theorem tickets_can_settle (reach : Reachable w tm s) :
    ∃ t, Star (Step w tm) s t ∧ anyActive t.tickets = false ∧ t.jobs = s.jobs ∧
      t.receipts = s.receipts ∧ t.inventory = s.inventory := by
  obtain ⟨t, run, ⟨_, jobs, receipts, inventory⟩, zero⟩ :=
    drain (step := Step w tm)
      (fun t => QuotaInv w t ∧ t.jobs = s.jobs ∧ t.receipts = s.receipts ∧
        t.inventory = s.inventory)
      (fun t => t.tickets.countP Ticket.active)
      (fun t kept positive => by
        obtain ⟨ticket, ht, act⟩ := List.countP_pos_iff.mp positive
        obtain ⟨step, less⟩ := ticket_can_leave_active (tm := tm) kept.1 ht act
        refine ⟨_, step, ⟨kept.1.step step, ?_⟩, less⟩
        simp only [apply, settleTicket]
        split
        · exact kept.2
        · exact kept.2)
      _ s (Nat.le_refl _) ⟨QuotaInv.reach reach, rfl, rfl, rfl⟩
  refine ⟨t, run, ?_, jobs, receipts, inventory⟩
  simp only [anyActive, List.any_eq_false]
  exact fun x hx => List.countP_eq_zero.mp zero x hx

/-! ## Coverage -/

/-- Every completed ticket is stamped with an inventory attempt that has
begun, so the next attempt covers it. -/
def Stamped (s : State) : Prop :=
  ∀ t ∈ s.tickets, ∀ uncertain attempt, t.phase = .completed uncertain attempt →
    attempt ≤ s.inventory.begun

/-- A row transition that leaves a ticket's phase alone, or stamps it with
an attempt that has begun, or takes it out of `completed`, keeps tickets
stamped. -/
theorem Stamped.map {s' : State} (stamped : Stamped s) {f : Ticket → Ticket}
    (tickets : s'.tickets = s.tickets.map f) (begun : s.inventory.begun ≤ s'.inventory.begun)
    (rows : ∀ t, (f t).phase = t.phase ∨ (∀ u a, (f t).phase ≠ .completed u a) ∨
      ∃ u, (f t).phase = .completed u s.inventory.begun) : Stamped s' := by
  intro t' ht' u a phase
  rw [tickets] at ht'
  obtain ⟨t, ht, rfl⟩ := List.mem_map.mp ht'
  rcases rows t with same | never | ⟨u', now⟩
  · exact Nat.le_trans (stamped t ht u a (same ▸ phase)) begun
  · exact absurd phase (never u a)
  · rw [now] at phase
    cases phase
    exact begun

/-- A row transition on one identity inherits the three cases. -/
theorem touch_rows {begun : Nat} {f : Ticket → Ticket} (id : Nat)
    (rows : ∀ t, (f t).phase = t.phase ∨ (∀ u a, (f t).phase ≠ .completed u a) ∨
      ∃ u, (f t).phase = .completed u begun) (t : Ticket) :
    (Ticket.touch id f t).phase = t.phase ∨ (∀ u a, (Ticket.touch id f t).phase ≠ .completed u a) ∨
      ∃ u, (Ticket.touch id f t).phase = .completed u begun := by
  unfold Ticket.touch
  split
  · exact rows t
  · exact .inl rfl

/-- A step that leaves the tickets alone and does not lower the attempt
counter keeps tickets stamped. -/
theorem Stamped.still {s' : State} (stamped : Stamped s) (tickets : s'.tickets = s.tickets)
    (begun : s.inventory.begun ≤ s'.inventory.begun) : Stamped s' :=
  fun t ht u a phase => Nat.le_trans (stamped t (tickets ▸ ht) u a phase) begun

/-- Every step keeps tickets stamped. -/
theorem Stamped.step {t : State} (stamped : Stamped s) (step : Step w tm s t) : Stamped t := by
  obtain ⟨e, _, rfl⟩ := step
  cases e with
  | ticketBegin id key placement size now =>
    intro t' ht' u a phase
    simp only [apply, List.mem_append, List.mem_singleton] at ht'
    rcases ht' with old | rfl
    · exact stamped t' old u a phase
    · cases phase
  | upload id etag =>
    simp only [apply]
    split
    · refine stamped.map rfl ?_ (touch_rows id fun t => .inl t.putRow_keeps.2.2.2.2)
      cases s.inventory.building <;> exact Nat.le_refl _
    · exact stamped
  | ticketComplete id now =>
    simp only [apply, settleTicket]
    split
    · refine stamped.map rfl (Nat.le_refl _) (touch_rows id fun t => ?_)
      unfold Ticket.completeRow
      split
      · exact .inr (.inr ⟨false, rfl⟩)
      · exact .inl rfl
    · exact stamped
  | ticketRecover id now =>
    simp only [apply, settleTicket]
    split
    · refine stamped.map rfl (Nat.le_refl _) (touch_rows id fun t => ?_)
      unfold Ticket.recoverRow
      split
      · exact .inr (.inr ⟨true, rfl⟩)
      · exact .inl rfl
    · exact stamped
  | ticketAbort id now =>
    simp only [apply]
    split
    · refine stamped.map rfl (Nat.le_refl _) (touch_rows id fun t => ?_)
      unfold Ticket.abortRow
      split
      · exact .inr (.inl fun _ _ h => nomatch h)
      · exact .inl rfl
    · exact stamped
  | ticketPrune id now =>
    exact fun t' ht' u a phase => stamped t' (List.mem_filter.mp ht').1 u a phase
  | inventoryBegin now => exact stamped.still rfl (Nat.le_succ _)
  | inventoryPublish token now =>
    simp only [apply]
    split
    · refine stamped.map rfl (Nat.le_refl _) fun t => ?_
      unfold Ticket.coverRow
      split
      · exact .inr (.inl fun _ _ h => nomatch h)
      · exact .inl rfl
    · exact stamped
  | markComplete id marks errors => simp only [apply]; split <;> exact stamped
  | planCreate id candidates orphans now => simp only [apply]; split <;> exact stamped
  | gcApply plan now => simp only [apply]; split <;> exact stamped
  | land id attempt => simp only [apply]; split <;> exact stamped
  | respond id claim answer => simp only [apply]; split <;> exact stamped
  | job e =>
    cases e with
    | claim id worker now => simp only [apply]; split <;> exact stamped
    | submit | release | heartbeat | complete | fail | lapse | cascade | abandon | prune
    | crash => exact stamped
  | inventoryHeartbeat | inventoryScan | inventoryFail | inventoryReap | root | markBegin
  | markFail | acknowledge | planPrune | claimPrune | close | receiptPrune | reap
  | writeOff => exact stamped
  | hold bytes => exact stamped
  | unhold bytes => exact stamped

/-- In every reachable state, completed tickets are stamped with an attempt
that has begun. -/
theorem Stamped.reach (reach : Reachable w tm s) : Stamped s :=
  Star.invariant (step := Step w tm) (inv := Stamped) (fun _ _ inv step => inv.step step) reach
    (fun _ h => nomatch h)

/-- Coverage releases a ticket that is not active and was stamped before
the covering attempt. -/
theorem covered_releases {t : Ticket} {attempt generation : Nat} (inactive : t.active = false)
    (bound : ∀ u a, t.phase = .completed u a → a < attempt) :
    (t.coverRow attempt generation).holds = false := by
  unfold Ticket.coverRow
  split
  · simp [Ticket.holds, Ticket.active, Ticket.uncovered]
  · next no =>
    cases hp : t.phase with
    | completed u a => exact absurd (by simp [Ticket.coverable, hp, bound u a hp]) no
    | active => simp [Ticket.active, hp] at inactive
    | covered g => simp [Ticket.holds, Ticket.active, Ticket.uncovered, hp]
    | aborted => simp [Ticket.holds, Ticket.active, Ticket.uncovered, hp]

/-! ## Requests in flight -/

/-- No two receipts record the same request: at most one receipt exists for
each job and attempt. -/
def ReceiptsUnique (s : State) : Prop :=
  s.receipts.Pairwise fun a b => a.job = b.job → a.attempt ≠ b.attempt

/-- Rewriting receipts without changing which request each records keeps
them unique. -/
theorem unique_map {receipts : List Receipt} {f : Receipt → Receipt}
    (keeps : ∀ r, (f r).job = r.job ∧ (f r).attempt = r.attempt)
    (unique : receipts.Pairwise fun a b => a.job = b.job → a.attempt ≠ b.attempt) :
    (receipts.map f).Pairwise fun a b => a.job = b.job → a.attempt ≠ b.attempt :=
  unique.map _ fun a b h => by
    rw [(keeps a).1, (keeps b).1, (keeps a).2, (keeps b).2]
    exact h

/-- Every step keeps receipts unique: a claim writes a new receipt only when
the request has none. -/
theorem ReceiptsUnique.step {t : State} (unique : ReceiptsUnique s) (step : Step w tm s t) :
    ReceiptsUnique t := by
  obtain ⟨e, _, rfl⟩ := step
  cases e with
  | job e =>
    cases e with
    | claim id worker now =>
      simp only [apply]
      split
      · next j _ =>
        show (openReceipt s.receipts id j.attempt j.payload).Pairwise _
        unfold openReceipt
        split
        · exact unique_map (fun r => by split <;> exact ⟨rfl, rfl⟩) unique
        · next absent =>
          refine List.pairwise_append.mpr ⟨unique, List.pairwise_singleton _ _, ?_⟩
          intro a ha b hb job attempt
          simp only [List.mem_singleton] at hb
          subst hb
          refine absent (List.any_eq_true.mpr ⟨a, ha, ?_⟩)
          simp [Receipt.isFor, job, attempt]
      · exact unique
    | submit | release | heartbeat | complete | fail | lapse | cascade | abandon | prune
    | crash => exact unique
  | respond id claim answer =>
    simp only [apply]
    split
    · exact unique_map (fun r => by split <;> exact ⟨rfl, rfl⟩) unique
    · exact unique
  | close id attempt => exact unique_map (fun r => by split <;> exact ⟨rfl, rfl⟩) unique
  | receiptPrune id attempt => exact List.Pairwise.filter _ unique
  | upload id etag => simp only [apply]; split <;> exact unique
  | ticketComplete id now => simp only [apply, settleTicket]; split <;> exact unique
  | ticketRecover id now => simp only [apply, settleTicket]; split <;> exact unique
  | ticketAbort id now => simp only [apply]; split <;> exact unique
  | inventoryPublish token now => simp only [apply]; split <;> exact unique
  | markComplete id marks errors => simp only [apply]; split <;> exact unique
  | planCreate id candidates orphans now => simp only [apply]; split <;> exact unique
  | gcApply plan now => simp only [apply]; split <;> exact unique
  | land id attempt => simp only [apply]; split <;> exact unique
  | ticketBegin | ticketPrune | inventoryBegin | inventoryHeartbeat | inventoryScan
  | inventoryFail | inventoryReap | root | markBegin | markFail | acknowledge | planPrune
  | claimPrune | reap | writeOff | hold | unhold => exact unique

/-- **At most one receipt per request**, in every reachable state. -/
theorem ReceiptsUnique.reach (reach : Reachable w tm s) : ReceiptsUnique s :=
  Star.invariant (step := Step w tm) (inv := ReceiptsUnique) (fun _ _ inv step => inv.step step)
    reach .nil

/-- With unique receipts, looking a receipt's request up finds that
receipt. -/
theorem find_own_receipt {r : Receipt} :
    ∀ {receipts : List Receipt},
      (receipts.Pairwise fun a b => a.job = b.job → a.attempt ≠ b.attempt) → r ∈ receipts →
      findReceipt receipts r.job r.attempt = some r
  | x :: rest, unique, mem => by
    obtain ⟨apart, tail⟩ := List.pairwise_cons.mp unique
    rcases List.mem_cons.mp mem with rfl | later
    · simp [findReceipt, Receipt.isFor]
    · have other : x.isFor r.job r.attempt = false := by
        cases h : x.isFor r.job r.attempt
        · rfl
        · simp only [Receipt.isFor, Bool.and_eq_true, decide_eq_true_eq] at h
          exact absurd h.2 (apart r later h.1)
      have ih := find_own_receipt tail later
      simp only [findReceipt] at ih ⊢
      rw [List.find?_cons, other]
      exact ih

/-- **Every request in flight can be closed once deletion has drained.**
With no unfinished job, a run that changes only the receipts reaches a state
where no request may still land. -/
theorem requests_can_close (unique : ReceiptsUnique s) (noLive : anyLive s.jobs.jobs = false) :
    ∃ t, Star (AutoStep w tm) s t ∧ anyFlying t.receipts = false ∧ t.jobs = s.jobs ∧
      t.tickets = s.tickets ∧ t.inventory = s.inventory ∧ t.objects = s.objects ∧
      t.store = s.store ∧ t.presence = s.presence := by
  obtain ⟨t, run, ⟨_, jobs, tickets, inventory, objects, store, presence⟩, zero⟩ :=
    drain (step := AutoStep w tm)
      (fun t => ReceiptsUnique t ∧ t.jobs = s.jobs ∧ t.tickets = s.tickets ∧
        t.inventory = s.inventory ∧ t.objects = s.objects ∧ t.store = s.store ∧
        t.presence = s.presence)
      (fun t => t.receipts.countP Receipt.flying)
      (fun t kept positive => by
        obtain ⟨r, hr, flying⟩ := List.countP_pos_iff.mp positive
        have found := find_own_receipt kept.1 hr
        have step : AutoStep w tm t (apply .strict w tm t (.close r.job r.attempt)) :=
          request_can_close found flying fun j hj => by
            rw [kept.2.1] at hj
            exact all_terminal noLive j (findJob_some hj).1
        refine ⟨_, step, ⟨kept.1.step step.step, kept.2⟩, ?_⟩
        refine countP_map_lt (fun x after => ?_) hr flying ?_
        · split at after
          · cases after
          · exact after
        · simp [Receipt.isFor])
      _ s (Nat.le_refl _) ⟨unique, rfl, rfl, rfl, rfl, rfl, rfl⟩
  refine ⟨t, run, ?_, jobs, tickets, inventory, objects, store, presence⟩
  simp only [anyFlying, List.any_eq_false]
  exact fun x hx => List.countP_eq_zero.mp zero x hx

/-! ## Inventory -/

/-- A state with an inventory attempt building. -/
def withBuild (s : State) (b : Build) : State :=
  { s with inventory := { s.inventory with building := some b } }

/-- What a scanner has staged after scanning a list of placements: its lease
and identity are unchanged, every listed placement counts as scanned, and
its observation of a listed placement is the store. -/
theorem scans_spec (store : Store) :
    ∀ (ps : List Placement) (b : Build),
      (ps.foldl (fun b p => b.scan store p) b).attempt = b.attempt ∧
        (ps.foldl (fun b p => b.scan store p) b).expires = b.expires ∧
        (∀ p, p ∈ ps ∨ p ∈ b.scanned → p ∈ (ps.foldl (fun b p => b.scan store p) b).scanned) ∧
        ∀ l, (ps.foldl (fun b p => b.scan store p) b).staged l =
          if l.placement ∈ ps then store l else b.staged l
  | [], b => ⟨rfl, rfl, fun _ h => h.elim (fun x => nomatch x) id, fun _ => by simp⟩
  | q :: rest, b => by
    obtain ⟨attempt, expires, scanned, staged⟩ := scans_spec store rest (b.scan store q)
    refine ⟨attempt, expires, fun p h => ?_, fun l => ?_⟩
    · refine scanned p ?_
      rcases h with listed | before
      · rcases List.mem_cons.mp listed with rfl | later
        · exact .inr ((Build.scan_scanned b store p p).mpr (.inl rfl))
        · exact .inl later
      · exact .inr ((Build.scan_scanned b store q p).mpr (.inr before))
    · rw [List.foldl_cons, staged l, Build.scan_staged]
      by_cases here : l.placement = q
      · simp [here]
      · simp [here]

/-- **A scanner can scan any list of placements**, one step each. -/
theorem scan_run (s : State) :
    ∀ (ps : List Placement) (b : Build),
      Star (Step w tm) (withBuild s b) (withBuild s (ps.foldl (fun b p => b.scan s.store p) b))
  | [], _ => .refl _
  | p :: rest, b =>
    Star.head ⟨.inventoryScan b.attempt p, by simp [allowed, withBuild], rfl⟩
      (scan_run s rest (b.scan s.store p))

/-- The state after an inventory whose observation is exactly what is
stored is published. -/
def published (w : World) (tm : Timing) (s : State) : State :=
  apply .strict w tm
    (withBuild { s with inventory := { s.inventory with begun := s.inventory.begun + 1 } }
      { attempt := s.inventory.begun + 1, expires := 0, scanned := [], staged := s.store,
        touched := [] })
    (.inventoryPublish 0 0)

/-- **A quiet cache can publish an inventory whose observation is the
store.** With no unfinished job, no request in flight, and no attempt
building, a scanner begins, scans every placement, and publishes; nothing
is written or deleted meanwhile, so what it observed is what is stored. -/
theorem inventory_exact (lease : 0 < tm.inventoryLease) (noLive : anyLive s.jobs.jobs = false)
    (noFlying : anyFlying s.receipts = false) (idle : s.inventory.building = none) :
    Star (Step w tm) s (published w tm s) := by
  let base : State := { s with inventory := { s.inventory with begun := s.inventory.begun + 1 } }
  let b0 : Build :=
    { attempt := s.inventory.begun + 1, expires := 0 + tm.inventoryLease, scanned := [],
      staged := fun _ => none, touched := [] }
  let b := Placement.all.foldl (fun b p => b.scan base.store p) b0
  obtain ⟨attempt, expires, scanned, staged⟩ := scans_spec base.store Placement.all b0
  have begin : Step w tm s (withBuild base b0) :=
    ⟨.inventoryBegin 0, by simp [allowed, idle, noLive, noFlying, Policy.strict], rfl⟩
  have scans : Star (Step w tm) (withBuild base b0) (withBuild base b) :=
    scan_run base Placement.all b0
  have whole : b.staged = s.store := by
    funext l
    have := staged l
    simp only [Placement.mem_all, ite_true] at this
    exact this
  have complete : b.complete = true := by
    simp only [Build.complete, List.all_eq_true, decide_eq_true_eq]
    exact fun p hp => scanned p (.inl hp)
  have publish : Step w tm (withBuild base b) (published w tm s) := by
    refine ⟨.inventoryPublish b.attempt 0, ?_, ?_⟩
    · have inside : 0 < b.expires := by
        rw [show b.expires = b0.expires from expires]
        show 0 < 0 + tm.inventoryLease
        omega
      simp only [allowed, withBuild, complete, inside, decide_true, Bool.and_self, Bool.true_and,
        Bool.and_eq_true, Bool.not_eq_true']
      exact ⟨noLive, noFlying⟩
    · have row : b.attempt = s.inventory.begun + 1 := attempt
      simp only [published, apply, withBuild, whole, row]
      rfl
  exact Star.tail (Star.head begin scans) publish

/-- **An inventory can always be published once deletion is quiet.** With no
unfinished job, no request in flight, and no attempt building, a scanner
that begins, scans every placement, and publishes within its lease
succeeds, whatever tickets exist: active tickets do not hold publication
back, they carry over to the next generation. -/
theorem inventory_run (lease : 0 < tm.inventoryLease) (noLive : anyLive s.jobs.jobs = false)
    (noFlying : anyFlying s.receipts = false) (idle : s.inventory.building = none) :
    ∃ t, Star (Step w tm) s t ∧
      t.tickets = publishTickets (s.inventory.begun + 1) (s.inventory.generation + 1) s.tickets ∧
      t.inventory.generation = s.inventory.generation + 1 ∧ t.inventory.building = none ∧
      t.jobs = s.jobs ∧ t.receipts = s.receipts :=
  ⟨published w tm s, inventory_exact lease noLive noFlying idle, rfl, rfl, rfl, rfl, rfl⟩

/-- **Publication is reachable from every reachable state, with uploads
still in progress.** The run drains deletion, closes requests, ends a stuck
attempt, and publishes; it settles no ticket and needs none settled. -/
theorem publish_reachable (valid : tm.Valid) (reach : Reachable w tm s) :
    CanReach (Step w tm)
      (fun t => t.inventory.generation = s.inventory.generation + 1 ∧
        t.tickets.countP Ticket.active = s.tickets.countP Ticket.active) s := by
  have lease := valid.lease_pos
  obtain ⟨a, autoA, noLive, ticketsA, inventoryA, _⟩ := deletion_can_drain valid.job_valid reach
  have runA := auto_run autoA
  have reachA : Reachable w tm a := Star.trans reach runA
  obtain ⟨b, autoB, noFlying, jobsB, ticketsB, inventoryB, _⟩ :=
    requests_can_close (w := w) (tm := tm) (ReceiptsUnique.reach reachA) noLive
  have runB := auto_run autoB
  have quiet : anyLive b.jobs.jobs = false := jobsB ▸ noLive
  have covered : ∀ (attempt generation : Nat) (tickets : List Ticket),
      (publishTickets attempt generation tickets).countP Ticket.active =
        tickets.countP Ticket.active := by
    intro attempt generation tickets
    simp only [publishTickets, List.countP_map]
    refine List.countP_congr fun t _ => ?_
    simp only [Function.comp]
    unfold Ticket.coverRow
    split
    · next covers =>
      simp only [Ticket.coverable] at covers
      cases hp : t.phase <;> simp [hp, Ticket.active] at covers ⊢
    · rfl
  refine .extend (Star.trans runA runB) ?_
  cases building : b.inventory.building with
  | none =>
    obtain ⟨c, runC, tickets, generation, _⟩ := inventory_run lease quiet noFlying building
    exact ⟨c, runC, by rw [generation, inventoryB, inventoryA],
      by rw [tickets, covered, ticketsB, ticketsA]⟩
  | some attempt =>
    have step : Step w tm b (apply .strict w tm b (.inventoryReap attempt.expires)) :=
      ⟨_, by simp [allowed, building], rfl⟩
    obtain ⟨c, runC, tickets, generation, _⟩ :=
      inventory_run (w := w) (s := apply .strict w tm b (.inventoryReap attempt.expires)) lease
        quiet noFlying rfl
    have sameGeneration :
        (apply .strict w tm b (.inventoryReap attempt.expires)).inventory.generation =
          s.inventory.generation := by
      show b.inventory.generation = _
      rw [inventoryB, inventoryA]
    have sameTickets :
        (apply .strict w tm b (.inventoryReap attempt.expires)).tickets = s.tickets := by
      show b.tickets = _
      rw [ticketsB, ticketsA]
    exact ⟨c, Star.head step runC, by rw [generation, sameGeneration],
      by rw [tickets, covered, sameTickets]⟩

/-- **Nothing blocks the next inventory for ever, and no operator is
needed.** From every reachable state, steps of workers, the scheduler, and
the reaper alone reach a state in which a scanner may begin an inventory at
any clock reading: every deletion job is finished, every request is closed,
and a stuck attempt is reaped. -/
theorem inventory_begin_reachable (valid : tm.Valid) (reach : Reachable w tm s) :
    CanReach (AutoStep w tm)
      (fun t => ∀ now, allowed .strict w tm t (.inventoryBegin now) = true) s := by
  obtain ⟨a, runA, noLive, _⟩ := deletion_can_drain valid.job_valid reach
  have reachA : Reachable w tm a := Star.trans reach (auto_run runA)
  obtain ⟨b, runB, noFlying, jobsB, _⟩ :=
    requests_can_close (w := w) (tm := tm) (ReceiptsUnique.reach reachA) noLive
  have quiet : anyLive b.jobs.jobs = false := jobsB ▸ noLive
  refine .extend (Star.trans runA runB) ?_
  cases building : b.inventory.building with
  | none => exact .now fun now => by simp [allowed, building, quiet, noFlying, Policy.strict]
  | some attempt =>
    refine .after ⟨.inventoryReap attempt.expires, rfl, by simp [allowed, building], rfl⟩
      (.now fun now => ?_)
    simp only [allowed, apply, Policy.strict, Bool.not_true, Bool.false_or, Bool.true_and]
    simp [quiet, noFlying]

/-- **An upload is never held back by an inventory.** Whether a ticket may
begin does not depend on the inventory at all: no attempt, however long it
runs, closes admission. -/
theorem begin_ignores_inventory (inventory : Inventory) (id : Nat) (key : Key)
    (placement : Placement) (size now : Nat) :
    allowed .strict w tm { s with inventory := inventory } (.ticketBegin id key placement size now) =
      allowed .strict w tm s (.ticketBegin id key placement size now) :=
  rfl

/-- **One inventory releases every ticket.** In a cache with no active
ticket, no unfinished deletion job, no request in flight, and no attempt
building, one published inventory leaves no ticket holding: every completed
ticket is covered. -/
theorem quiet_cache_covers_tickets (stamped : Stamped s) (lease : 0 < tm.inventoryLease)
    (noActive : anyActive s.tickets = false) (noLive : anyLive s.jobs.jobs = false)
    (noFlying : anyFlying s.receipts = false) (idle : s.inventory.building = none) :
    ∃ t, Star (Step w tm) s t ∧ anyHolds t.tickets = false ∧ anyLive t.jobs.jobs = false ∧
      anyFlying t.receipts = false ∧ t.inventory.building = none ∧
      0 < t.inventory.generation := by
  obtain ⟨t, run, tickets, generation, building, jobs, receipts⟩ :=
    inventory_run (w := w) lease noLive noFlying idle
  refine ⟨t, run, ?_, jobs ▸ noLive, receipts ▸ noFlying, building, by omega⟩
  rw [tickets]
  simp only [anyHolds, List.any_eq_false, publishTickets, List.mem_map]
  rintro t' ⟨x, hx, rfl⟩
  have inactive : x.active = false := by
    simp only [anyActive, List.any_eq_false] at noActive
    simpa using noActive x hx
  have released := covered_releases (generation := s.inventory.generation + 1) inactive
    fun u a hp => Nat.lt_succ_of_le (stamped x hx u a hp)
  exact fun holds => Bool.noConfusion (released.symm.trans holds)

/-- **The cache can always come to rest.** From any reachable state a run
reaches one with no unfinished deletion job, no request in flight, no
attempt building, a published inventory, and no ticket fencing anything:
deletion drains, requests are closed, expired tickets are recovered, a stuck
attempt is reaped, and one inventory covers what was written. -/
theorem can_come_to_rest (valid : tm.Valid) (reach : Reachable w tm s) :
    ∃ t, Star (Step w tm) s t ∧ anyHolds t.tickets = false ∧ anyLive t.jobs.jobs = false ∧
      anyFlying t.receipts = false ∧ t.inventory.building = none ∧
      0 < t.inventory.generation := by
  have lease := valid.lease_pos
  obtain ⟨a, autoA, noLive, _⟩ := deletion_can_drain valid.job_valid reach
  have runA := auto_run autoA
  have reachA : Reachable w tm a := Star.trans reach runA
  obtain ⟨b, autoB, noFlying, jobsB, _⟩ :=
    requests_can_close (w := w) (tm := tm) (ReceiptsUnique.reach reachA) noLive
  have runB := auto_run autoB
  have reachB : Reachable w tm b := Star.trans reachA runB
  obtain ⟨c, runC, noActive, jobsC, receiptsC, _⟩ := tickets_can_settle reachB
  have reachC : Reachable w tm c := Star.trans reachB runC
  have quietJobs : anyLive c.jobs.jobs = false := by rw [jobsC, jobsB]; exact noLive
  have quietReceipts : anyFlying c.receipts = false := receiptsC ▸ noFlying
  cases building : c.inventory.building with
  | none =>
    obtain ⟨d, runD, rest⟩ := quiet_cache_covers_tickets (Stamped.reach reachC) lease noActive
      quietJobs quietReceipts building
    exact ⟨d, Star.trans (Star.trans (Star.trans runA runB) runC) runD, rest⟩
  | some attempt =>
    have step : Step w tm c (apply .strict w tm c (.inventoryReap attempt.expires)) :=
      ⟨_, by simp [allowed, building], rfl⟩
    obtain ⟨d, runD, rest⟩ := quiet_cache_covers_tickets (Stamped.reach (.tail reachC step))
      lease noActive quietJobs quietReceipts rfl
    exact ⟨d, Star.trans (Star.trans (Star.trans runA runB) runC) (Star.head step runD), rest⟩

/-- **Every ticket reaches covered and released**, from every reachable
state: some run reaches a state where no ticket fences anything. -/
theorem every_ticket_released (valid : tm.Valid) (reach : Reachable w tm s) :
    CanReach (Step w tm) (fun t => anyHolds t.tickets = false) s :=
  let ⟨t, run, released, _⟩ := can_come_to_rest valid reach
  ⟨t, run, released⟩

/-! ## Tombstones -/

/-- **An inventory decides every tombstone's narinfo.** In the catalog a
publication writes, an object that is still tombstoned has its narinfo
recorded missing on every placement: had the scan seen the narinfo anywhere,
the object would be active again. So after any inventory a tombstone is
either revived or its narinfo is confirmed gone, which is what the reaper
waits for; a deletion that was abandoned does not leave the tombstone
undecided. -/
theorem publish_decides_tombstones {staged : Store} {attempt : Nat} {tickets : List Ticket}
    {objects : List Obj} {o : Obj} (ho : o ∈ publishObjects staged attempt tickets objects)
    (dead : o.active = false) (p : Placement) :
    publishPresence staged ⟨p, .narinfo o.hash⟩ = .missing := by
  rcases List.mem_append.mp ho with old | fresh
  · obtain ⟨o0, _, rfl⟩ := List.mem_map.mp old
    unfold revive at dead ⊢
    split at dead
    · simp [Obj.active] at dead
    · next kept =>
      simp only [dead, Bool.not_false, Bool.true_and, Bool.not_eq_true] at kept
      simp only [kept, Bool.and_false, Bool.false_eq_true, ite_false]
      simp only [observed, List.any_eq_false] at kept
      have unseen := kept p (Placement.mem_all p)
      cases seen : staged ⟨p, .narinfo o0.hash⟩ with
      | none => simp [publishPresence, seen, Pres.ofObserved]
      | some i => simp [seen] at unseen
  · obtain ⟨h, _, rfl⟩ := List.mem_map.mp fresh
    simp [freshObj, Obj.active] at dead

/-! ## Marker -/

/-- **A crashed marker does not block marking.** A building generation can
be discarded by anyone, and a new one begun under another identity. -/
theorem mark_can_fail {g : MarkGen} (hg : g ∈ s.marking) :
    Step w tm s (apply .strict w tm s (.markFail g.id)) ∧
      ∀ x ∈ (apply .strict w tm s (.markFail g.id)).marking, x.id ≠ g.id := by
  constructor
  · refine ⟨_, ?_, rfl⟩
    simp only [allowed, List.any_eq_true, decide_eq_true_eq]
    exact ⟨g, hg, rfl⟩
  · intro x hx
    simpa using (List.mem_filter.mp hx).2

end Hub.Cache
