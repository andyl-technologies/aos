import Hub.Cache.Safety

/-!
# Races, failures, and accounting

The remaining safety statements of the cache pipeline: who wins a race, what
a failure leaves behind, and what the byte and quota counters mean.

## One winner per epoch

Every destructive decision is conditional on the cache epoch it was planned
at, and every committed change to the catalog, the roots, or the graph
advances the epoch. So of two transactions that both read one epoch, the
second to commit is refused:

* two applies (`apply_then_apply_refused`): the first advances the epoch, and
  the head mark the second needs is no longer current;
* a root change and an apply (`root_change_then_apply_refused`): once any
  change to the active roots commits, an apply planned before it is refused,
  for every plan and at every clock reading. The other order needs no
  refusal to be safe: the root arrives to find its object tombstoned, the
  object is not revived, and `Hub.Cache.tombstoned_root_blocks_apply` stops
  further collection until the path is published again. A refresh, the
  root change that is itself conditional on the epoch, is refused after the
  apply (`apply_then_refresh_publish_refused`).

An apply is never refused because of a ticket
(`apply_never_waits_for_tickets`), and a mark does not read the ticket table
at all, so neither waits for uploads to stop. A ticket only narrows what one
apply does.

`claims_distinct` in `Hub.Cache.EpochInv` records the consequence: at most
one apply ever committed from each epoch.

## The first sweep

A cache that has never deleted anything refuses every apply
(`apply_needs_acknowledgement`). The acknowledgement that enables deletion
deletes nothing itself, and advances the epoch so that the plan it named,
and every other plan that existed, can no longer be applied
(`acknowledge_deletes_nothing`, `acknowledge_then_apply_refused`). The
first sweep is therefore always planned again after the operator has seen a
complete one.

## Failure leaves the previous state

An inventory attempt that fails or is reaped leaves the catalog, the presence
rows, the generation number, the tickets, and the epoch exactly as they were
(`failed_inventory_preserves`). A failed mark leaves the head mark as it was
(`failed_mark_preserves`). A failed index fetch or refresh leaves the active
roots at every cutoff as they were (`failed_refresh_preserves`).

## Bytes

The two totals are sums over job rows, so they cannot drift from the rows. A
row is counted in at most one of them (`counted_at_most_once`). A job is
recorded succeeded only when the location is empty
(`complete_only_when_gone`), so reclaimed bytes are bytes that are gone. An
abandoned job moves its bytes into the leaked total and never into the
reclaimed one (`abandon_reclaims_nothing`). Every job step is a step of
`Hub.Job` (`job_step`), so that module's theorems that a terminal row never
changes and a result is recorded once apply to deletion jobs unchanged.

## Quota

`QuotaInv` says the reservation counter is exactly the sum of the active
tickets' sizes, that the committed counter is exactly the total of a
per-location ledger, and that reserved plus committed bytes never exceed the
quota. Completion releases a ticket's reservation and, if anything was
written, charges the location its size in place of its previous charge;
abort and an unwritten recovery charge nothing. The step that records a
confirmed deletion discharges the location, once
(`confirmed_deletion_discharges_once`). Bytes whose deletion was abandoned
stay charged (`unconfirmed_keeps_charge`) until the location is found empty,
by the next inventory or by an operator's write-off (`write_off_needs_leak`);
`Hub.Cache.Leak` proves what every charge stands for. The current code never
returns committed bytes when an object is deleted.

## Theorems

* `apply_then_apply_refused`, `root_change_then_apply_refused`,
  `apply_then_refresh_publish_refused`: one winner per epoch.
* `apply_never_waits_for_tickets`, `apply_takes_whole_plan`: an apply is
  never refused for a ticket, and skips nothing when no ticket is in the way.
* `apply_needs_acknowledgement`, `acknowledge_deletes_nothing`,
  `acknowledge_then_apply_refused`: the first sweep deletes nothing.
* `failed_inventory_preserves`, `failed_mark_preserves`,
  `failed_refresh_preserves`: a failure leaves the previous state.
* `job_step`: a step on the deletion jobs is a step of `Hub.Job`.
* `counted_at_most_once`, `complete_only_when_gone`,
  `abandon_reclaims_nothing`: byte totals are exact.
* `QuotaInv.initial`, `QuotaInv.step`, `QuotaInv.reach`,
  `quota_never_exceeded`: quota conservation.
* `charged_split`, `chargeAt_discharge`, `charged_dischargeAll_le`,
  `discharge_exact`, `settle_exact`,
  `QuotaInv.discharged`: ledger arithmetic.
* `begin_checks_references`: a narinfo ticket is admitted only with every
  referenced narinfo stored on the placement.
* `confirmed_deletion_discharges_once`, `unconfirmed_keeps_charge`,
  `write_off_needs_leak`: bytes are returned once, by confirmed deletion or
  by a write-off that found the location empty, and by nothing else on the
  deletion path.
* `stale_mark_refuses_apply`, `reservedOf_map`, `reservedOf_filter`,
  `reservedOf_release`, `distinct_touch`, `QuotaInv.still`, `QuotaInv.release`:
  the lemmas the statements above are assembled from.
-/

namespace Hub.Cache

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

/-! ## One winner per epoch -/

/-- **Two applies from one epoch have one winner.** After an apply commits,
every apply is refused until a new mark generation is built: for any plan and
any clock reading. -/
theorem apply_then_apply_refused {plan now : Nat}
    (ok : allowed .strict w tm s (.gcApply plan now) = true) (plan' now' : Nat) :
    allowed .strict w tm (apply .strict w tm s (.gcApply plan now)) (.gcApply plan' now') =
      false := by
  simp only [allowed] at ok
  cases found : findPlan s.plans plan with
  | none => simp [found] at ok
  | some p =>
    cases head : s.mark with
    | none => simp [found, head] at ok
    | some m =>
      simp only [found, head, Bool.and_eq_true, decide_eq_true_eq] at ok
      have current := ok.1.1.1.1.1.1.2
      simp only [apply, found, allowed, head]
      split
      · next heq =>
        cases heq
        have stale : ¬ m.epoch = s.epoch + 1 := by omega
        simp [stale]
      · rfl

/-- **A root change and an apply from one epoch: the apply loses.** After
any step that advances the epoch, and so after every change to the active
roots, every apply is refused until a new mark generation is built. -/
theorem stale_mark_refuses_apply (inv : EpochInv w s) {s' : State} (mark : s'.mark = s.mark)
    (epoch : s'.epoch = s.epoch + 1) (plan now : Nat) :
    allowed .strict w tm s' (.gcApply plan now) = false := by
  simp only [allowed]
  split
  · next p m _ head =>
    have old := inv.mark_old m (mark ▸ head)
    have stale : ¬ m.epoch = s'.epoch := by omega
    simp [stale]
  · rfl

/-- A committed root change that can alter the active roots defeats every
apply planned before it. -/
theorem root_change_then_apply_refused (inv : EpochInv w s) {e : Roots.Event}
    (bumps : Roots.bumps e = true) (plan now : Nat) :
    allowed .strict w tm (apply .strict w tm s (.root e)) (.gcApply plan now) = false :=
  stale_mark_refuses_apply (s' := apply .strict w tm s (.root e)) inv rfl
    (by show (if Roots.bumps e then s.epoch + 1 else s.epoch) = s.epoch + 1; rw [bumps]; rfl)
    plan now

/-- A refresh that captured the epoch before an apply cannot publish after
it. -/
theorem apply_then_refresh_publish_refused {plan now : Nat} {p : Plan}
    (found : findPlan s.plans plan = some p) {id owner at_ : Nat} {r : Roots.Refresh}
    (refresh : s.roots.findRefresh id = some r) (captured : r.expectEpoch ≤ s.epoch) :
    allowed .strict w tm (apply .strict w tm s (.gcApply plan now))
      (.root (.refreshPublish id owner at_)) = false := by
  simp only [apply, found, allowed]
  exact Roots.stale_epoch_refused refresh (by omega)

/-- **An apply never waits for uploads.** Whether an apply is accepted does
not depend on the ticket table at all. Tickets decide only *what* it does: a
candidate with an upload in progress on its narinfo or archive is skipped,
with everything it refers to (`Hub.Cache.apply_spares_ticketed`), and no job
is created for a key a holding ticket guards. Marking does not read the
tickets either. -/
theorem apply_never_waits_for_tickets (tickets : List Ticket) (plan now : Nat) :
    allowed .strict w tm { s with tickets := tickets } (.gcApply plan now) =
      allowed .strict w tm s (.gcApply plan now) :=
  rfl

/-- **With no upload in the way an apply tombstones its whole plan.** If no
holding ticket guards a candidate's narinfo or archive, and the plan is still
ordered and closed from above, as it was when it was created, nothing is
skipped. -/
theorem apply_takes_whole_plan {p : Plan}
    (free : ∀ c ∈ p.candidates, holdsOn w s.tickets (.narinfo c.hash) = false ∧
      holdsOn w s.tickets (.nar (w.narOf c.hash)) = false)
    (ordered : referrersFirst w (p.candidates.map (·.hash)) = true)
    (closed : closedAbove w s.objects (p.candidates.map (·.hash)) = true) :
    applied .strict w s p = p.candidates.map (·.hash) := by
  have all := applicable_all (w := w) (objects := s.objects) (kept := [])
    (held := fun h => Policy.strict.applyFencesTickets &&
      (holdsOn w s.tickets (.narinfo h) || holdsOn w s.tickets (.nar (w.narOf h))))
    (hashes := p.candidates.map (·.hash))
    (fun h hh => by
      obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hh
      simp [(free c hc).1, (free c hc).2])
    (by simpa using referrersFirst_iff.mp ordered) (by simpa using closed)
  simpa [applied] using all

/-! ## The first sweep -/

/-- No apply is accepted before deletion has been acknowledged. -/
theorem apply_needs_acknowledgement {plan now : Nat}
    (ok : allowed .strict w tm s (.gcApply plan now) = true) : s.destructive = true := by
  simp only [allowed] at ok
  split at ok
  · simp only [Bool.and_eq_true] at ok
    exact ok.1.1.1.1.1.1.1.1.1.1.1
  · cases ok

/-- **The acknowledgement deletes nothing**: it tombstones no object, creates
no job, and touches no stored byte. -/
theorem acknowledge_deletes_nothing (plan now : Nat) :
    (apply .strict w tm s (.acknowledge plan now)).objects = s.objects ∧
      (apply .strict w tm s (.acknowledge plan now)).jobs = s.jobs ∧
      (apply .strict w tm s (.acknowledge plan now)).store = s.store ∧
      (apply .strict w tm s (.acknowledge plan now)).presence = s.presence :=
  ⟨rfl, rfl, rfl, rfl⟩

/-- **The acknowledged plan is never the one applied.** After the
acknowledgement, every apply is refused until a new mark generation and a
new plan exist. -/
theorem acknowledge_then_apply_refused (inv : EpochInv w s) (plan now plan' now' : Nat) :
    allowed .strict w tm (apply .strict w tm s (.acknowledge plan now)) (.gcApply plan' now') =
      false :=
  stale_mark_refuses_apply (s' := apply .strict w tm s (.acknowledge plan now)) inv rfl rfl
    plan' now'

/-! ## Failure leaves the previous state -/

/-- **A failed or reaped inventory attempt publishes nothing.** The catalog,
the presence rows, the generation, the tickets, and the epoch are exactly as
they were. -/
theorem failed_inventory_preserves (e : Event)
    (failed : (∃ token, e = .inventoryFail token) ∨ ∃ now, e = .inventoryReap now) :
    (apply .strict w tm s e).objects = s.objects ∧
      (apply .strict w tm s e).presence = s.presence ∧
      (apply .strict w tm s e).inventory.generation = s.inventory.generation ∧
      (apply .strict w tm s e).tickets = s.tickets ∧
      (apply .strict w tm s e).epoch = s.epoch := by
  rcases failed with ⟨_, rfl⟩ | ⟨_, rfl⟩ <;> exact ⟨rfl, rfl, rfl, rfl, rfl⟩

/-- A failed mark generation leaves the head mark, the catalog, and the
epoch as they were. -/
theorem failed_mark_preserves (id : Nat) :
    (apply .strict w tm s (.markFail id)).mark = s.mark ∧
      (apply .strict w tm s (.markFail id)).objects = s.objects ∧
      (apply .strict w tm s (.markFail id)).epoch = s.epoch :=
  ⟨rfl, rfl, rfl⟩

/-- **A failed index fetch or refresh leaves every root in place.** A root
step that does not advance the epoch, which is every failure, staging, and
reaping step, leaves the active roots at every cutoff, and the epoch, as
they were. -/
theorem failed_refresh_preserves {e : Roots.Event} (quiet : Roots.bumps e = false) (cutoff : Nat) :
    Roots.activeAt (apply .strict w tm s (.root e)).roots cutoff = Roots.activeAt s.roots cutoff ∧
      (apply .strict w tm s (.root e)).epoch = s.epoch :=
  ⟨Roots.quiet_active tm s.epoch s.roots quiet cutoff, by simp [apply, quiet]⟩

/-! ## Bytes -/

/-- **A step on the deletion jobs is a step of the job protocol**, so
`Hub.Job.terminal_final` and `Hub.Job.result_recorded_once` hold of deletion
jobs: a finished job is never run again, and its result is recorded once. -/
theorem job_step {e : JobEvent} (ok : allowed .strict w tm s (.job e) = true) :
    Hub.Job.Step tm.job s.jobs (jobApply .strict tm s.jobs e) := by
  refine ⟨e, ?_, jobApply_strict tm s.jobs e⟩
  simp only [allowed] at ok
  cases e <;>
    simp only [jobAllowed, Policy.strict, Bool.and_eq_true, decide_eq_true_eq, ite_true] at ok
  case submit => cases ok
  case claim => exact ok.1.1.2
  case complete => exact ok.1
  case fail => exact ok.1
  case prune => exact ok.1
  all_goals exact ok

/-- **No job is counted twice.** Reclaimed and leaked bytes together never
exceed the bytes the jobs were created for: a row is in at most one total. -/
theorem counted_at_most_once (jobs : List DelJob) :
    reclaimed jobs + leaked jobs ≤ (jobs.map fun j => j.payload.size).sum := by
  induction jobs with
  | nil => simp [reclaimed, leaked]
  | cons j rest ih =>
    have row : (if j.phase.isSucceeded then j.payload.size else 0) +
        (if j.phase.isDead then j.payload.size else 0) ≤ j.payload.size := by
      cases j.phase <;> simp [Hub.Job.Phase.isSucceeded, Hub.Job.Phase.isDead]
    simp only [reclaimed, leaked, List.map_cons, List.sum_cons] at ih ⊢
    omega

/-- **Reclaimed bytes are gone.** A deletion job is recorded succeeded only
when its location is empty. -/
theorem complete_only_when_gone (inv : Inv w s) {id : JobId} {claim : Nat} {result : Outcome}
    {now : Nat} (ok : allowed .strict w tm s (.job (.complete id claim result now)) = true) :
    s.store id.loc = none := by
  simp only [allowed, jobAllowed, Bool.and_eq_true] at ok
  obtain ⟨_, ok⟩ := ok
  cases found : s.jobs.find id with
  | none => simp [found] at ok
  | some j =>
    simp only [found, Bool.and_eq_true] at ok
    obtain ⟨⟨owned, gone⟩, ok⟩ := ok
    cases receipt : findReceipt s.receipts id j.attempt with
    | none => simp [receipt] at ok
    | some r =>
      simp only [receipt, decide_eq_true_eq] at ok
      obtain ⟨hj, hid⟩ := findJob_some found
      obtain ⟨hr, rjob, _⟩ := findReceipt_some receipt
      exact rjob ▸ inv.responded_gone r hr ⟨result, ok, gone⟩
        ⟨j, hj, hid.trans rjob.symm, owned_live owned⟩

/-- **Abandoning a job reclaims nothing.** The reclaimed total is unchanged;
the job's bytes are reported as possibly remaining. -/
theorem abandon_reclaims_nothing (id : JobId) (now : Nat) :
    reclaimed (jobApply .strict tm s.jobs (.abandon id now)).jobs = reclaimed s.jobs.jobs := by
  rw [jobApply_strict]
  simp only [Hub.Job.apply, Hub.Job.State.update, reclaimed, List.map_map]
  congr 1
  refine List.map_congr_left fun j _ => ?_
  simp only [Function.comp, Hub.Job.touch, Hub.Job.abandonRow]
  split
  · split
    · rfl
    · next live =>
      cases hp : j.phase <;> simp [hp, Hub.Job.Phase.terminal, Hub.Job.Phase.isSucceeded] at live ⊢
  · rfl

/-! ## Quota -/

/-- What the quota counters maintain. -/
structure QuotaInv (w : World) (s : State) : Prop where
  /-- The reservation counter is the sum of the active tickets' sizes. -/
  reserved : s.reserved = reservedOf s.tickets
  /-- Ticket identities are distinct. -/
  distinct : s.tickets.Pairwise fun a b => a.id ≠ b.id
  /-- Reserved, committed, and held bytes together never exceed the
  quota. -/
  bounded : s.reserved + s.used + s.held ≤ w.quota
  /-- The committed counter is exactly what the ledger charges. -/
  ledger : s.used = charged s.ledger

/-- An empty cache satisfies the quota invariant. -/
theorem QuotaInv.initial (w : World) : QuotaInv w State.initial :=
  { reserved := rfl, distinct := .nil, bounded := Nat.zero_le _, ledger := rfl }

/-- A ledger's total is one location's charge plus the rest. -/
theorem charged_split (ledger : List Charge) (loc : Loc) :
    chargeAt ledger loc + charged (discharge ledger loc) = charged ledger := by
  induction ledger with
  | nil => rfl
  | cons c rest ih =>
    simp only [chargeAt, discharge, charged] at ih ⊢
    by_cases here : c.loc = loc
    · simp only [List.filter_cons, here, decide_true, Bool.not_true, ite_true, Bool.false_eq_true,
        ite_false, List.map_cons, List.sum_cons]
      omega
    · simp only [List.filter_cons, here, decide_false, Bool.not_false, ite_true,
        Bool.false_eq_true, ite_false, List.map_cons, List.sum_cons]
      omega

/-- Removing charges never raises the total. -/
theorem charged_dischargeAll_le (ledger : List Charge) (locs : List Loc) :
    charged (dischargeAll ledger locs) ≤ charged ledger := by
  induction ledger with
  | nil => exact Nat.le_refl _
  | cons c rest ih =>
    simp only [dischargeAll, charged] at ih ⊢
    by_cases here : c.loc ∈ locs
    · simp only [List.filter_cons, here, decide_true, Bool.not_true, Bool.false_eq_true,
        ite_false, List.map_cons, List.sum_cons]
      omega
    · simp only [List.filter_cons, here, decide_false, Bool.not_false, ite_true, List.map_cons,
        List.sum_cons]
      omega

/-- A discharged location is charged nothing. -/
theorem chargeAt_discharge (ledger : List Charge) (loc : Loc) :
    chargeAt (discharge ledger loc) loc = 0 := by
  induction ledger with
  | nil => rfl
  | cons c rest ih =>
    simp only [chargeAt, discharge, charged] at ih ⊢
    by_cases here : c.loc = loc
    · simpa [List.filter_cons, here] using ih
    · simpa [List.filter_cons, here] using ih

/-- Discharging a location lowers the committed total by exactly its
charge. -/
theorem discharge_exact {used : Nat} {ledger : List Charge} (exact : used = charged ledger)
    (loc : Loc) : used - chargeAt ledger loc = charged (discharge ledger loc) := by
  have split := charged_split ledger loc
  omega

/-- Settling a ticket keeps the committed total equal to the ledger, and
raises it by at most the ticket's size. -/
theorem settle_exact {used : Nat} {ledger : List Charge} (exact : used = charged ledger)
    (loc : Loc) (size : Nat) (written : Bool) :
    (if written then used - chargeAt ledger loc + size else used) =
        charged (if written then recharge ledger loc size else ledger) ∧
      (if written then used - chargeAt ledger loc + size else used) ≤ used + size := by
  have split := charged_split ledger loc
  cases written
  · exact ⟨exact, Nat.le_add_right _ _⟩
  · simp only [ite_true, recharge, charged, List.map_append, List.sum_append, List.map_cons,
      List.map_nil, List.sum_cons, List.sum_nil] at split ⊢
    simp only [charged] at exact
    omega

/-- Rewriting rows without changing which are active, or their sizes, keeps
the reservation total. -/
theorem reservedOf_map {f : Ticket → Ticket} (same : ∀ t, (f t).active = t.active ∧
    (f t).size = t.size) (tickets :
    List Ticket) : reservedOf (tickets.map f) = reservedOf tickets := by
  simp only [reservedOf, List.map_map]
  congr 1
  refine List.map_congr_left fun t _ => ?_
  simp [Function.comp, same t]

/-- Deleting only tickets that are not active keeps the reservation total. -/
theorem reservedOf_filter {keep : Ticket → Bool} (tickets : List Ticket)
    (dropped : ∀ t ∈ tickets, keep t = false → t.active = false) :
    reservedOf (tickets.filter keep) = reservedOf tickets := by
  induction tickets with
  | nil => rfl
  | cons a rest ih =>
    have tail := ih fun t ht => dropped t (List.mem_cons_of_mem _ ht)
    simp only [reservedOf, List.map_cons, List.sum_cons] at tail ⊢
    cases hk : keep a
    · simp [hk, dropped a (List.mem_cons_self) hk, tail]
    · simp [hk, tail]

/-- **Releasing one ticket releases exactly its reservation.** With distinct
identities, a row transition that takes the active ticket `t` out of
`active` and keeps its size lowers the total by `t.size`. -/
theorem reservedOf_release {f : Ticket → Ticket} :
    ∀ {tickets : List Ticket} {t : Ticket}, (tickets.Pairwise fun a b => a.id ≠ b.id) →
      t ∈ tickets → t.active = true → (f t).active = false →
      reservedOf (tickets.map (Ticket.touch t.id f)) + t.size = reservedOf tickets
  | a :: rest, t, distinct, ht, act, released => by
    obtain ⟨apart, tail⟩ := List.pairwise_cons.mp distinct
    simp only [reservedOf, List.map_cons, List.sum_cons]
    rcases List.mem_cons.mp ht with rfl | later
    · have untouched : rest.map (Ticket.touch t.id f) = rest := by
        have h : ∀ b ∈ rest, Ticket.touch t.id f b = b := fun b hb => by
          simp [Ticket.touch, Ne.symm (apart b hb)]
        rw [List.map_congr_left h, List.map_id']
      simp [untouched, Ticket.touch, released, act]
      omega
    · have other : Ticket.touch t.id f a = a := by simp [Ticket.touch, apart t later]
      have ih := reservedOf_release (f := f) tail later act released
      simp only [reservedOf] at ih
      rw [other]
      omega

/-- A step that leaves the tickets and the counters alone preserves the
quota invariant. -/
theorem QuotaInv.still (inv : QuotaInv w s) {s' : State} (tickets : s'.tickets = s.tickets)
    (reserved : s'.reserved = s.reserved) (used : s'.used = s.used)
    (ledger : s'.ledger = s.ledger) (held : s'.held = s.held := by rfl) : QuotaInv w s' :=
  { reserved := by rw [reserved, tickets]; exact inv.reserved
    distinct := by rw [tickets]; exact inv.distinct
    bounded := by rw [reserved, used, held]; exact inv.bounded
    ledger := by rw [used, ledger]; exact inv.ledger }

/-- A step that only discharges a location preserves the quota invariant. -/
theorem QuotaInv.discharged (inv : QuotaInv w s) {s' : State} (loc : Loc)
    (tickets : s'.tickets = s.tickets) (reserved : s'.reserved = s.reserved)
    (used : s'.used = s.used - chargeAt s.ledger loc)
    (ledger : s'.ledger = discharge s.ledger loc) (held : s'.held = s.held := by rfl) :
    QuotaInv w s' :=
  { reserved := by rw [reserved, tickets]; exact inv.reserved
    distinct := by rw [tickets]; exact inv.distinct
    bounded := by have := inv.bounded; rw [reserved, used, held]; omega
    ledger := by rw [used, ledger]; exact discharge_exact inv.ledger loc }

/-- Rewriting the rows with one identity keeps identities distinct when the
transition keeps identities. -/
theorem distinct_touch {f : Ticket → Ticket} (keeps : ∀ t, (f t).id = t.id) (id : Nat)
    {tickets : List Ticket} (distinct : tickets.Pairwise fun a b => a.id ≠ b.id) :
    (tickets.map (Ticket.touch id f)).Pairwise fun a b => a.id ≠ b.id := by
  have same : ∀ t, (Ticket.touch id f t).id = t.id := fun t => by
    unfold Ticket.touch
    split
    · exact keeps t
    · rfl
  exact distinct.map _ fun a b h => by rw [same a, same b]; exact h

/-- A ticket leaving `active` with its size moved or returned preserves the
quota invariant: `commit` is the size if the bytes are committed and zero if
the reservation is returned. -/
theorem QuotaInv.release (inv : QuotaInv w s) {s' : State} {t : Ticket} {f : Ticket → Ticket}
    (ht : t ∈ s.tickets) (act : t.active = true) (released : (f t).active = false)
    (keeps : ∀ t, (f t).id = t.id)
    (tickets : s'.tickets = s.tickets.map (Ticket.touch t.id f))
    (reserved : s'.reserved = s.reserved - t.size) (used : s'.used ≤ s.used + t.size)
    (ledger : s'.used = charged s'.ledger) (held : s'.held = s.held := by rfl) :
    QuotaInv w s' := by
  have total := reservedOf_release (f := f) inv.distinct ht act released
  have was := inv.reserved
  have bound := inv.bounded
  exact
    { reserved := by rw [reserved, tickets]; omega
      distinct := by rw [tickets]; exact distinct_touch keeps _ inv.distinct
      bounded := by rw [reserved, held]; omega
      ledger := ledger }

/-- **Every step preserves the quota invariant.** -/
theorem QuotaInv.step {t : State} (inv : QuotaInv w s) (step : Step w tm s t) : QuotaInv w t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | ticketBegin id key placement size now =>
    simp only [allowed, Bool.and_eq_true, decide_eq_true_eq] at ok
    obtain ⟨⟨⟨⟨⟨fresh, _⟩, room⟩, _⟩, _⟩, _⟩ := ok
    simp only [apply]
    exact
      { reserved := by
          have was := inv.reserved
          simp only [reservedOf, List.map_append, List.sum_append] at was ⊢
          simp [Ticket.active, was]
        distinct := by
          refine List.pairwise_append.mpr ⟨inv.distinct, List.pairwise_singleton _ _, ?_⟩
          intro a ha b hb
          simp only [List.mem_singleton] at hb
          subst hb
          simp only [findTicket, Option.isNone_iff_eq_none, List.find?_eq_none,
            decide_eq_true_eq] at fresh
          exact fresh a ha
        bounded := by dsimp only; omega
        ledger := inv.ledger }
  | upload id etag =>
    simp only [apply]
    split
    · exact
        { reserved := by
            dsimp only
            rw [reservedOf_map fun t => ?_]
            · exact inv.reserved
            · unfold Ticket.touch
              split
              · obtain ⟨_, _, _, size, phase⟩ := t.putRow_keeps
                exact ⟨by simp [Ticket.active, phase], size⟩
              · exact ⟨rfl, rfl⟩
          distinct := distinct_touch (fun t => t.putRow_keeps.1) _ inv.distinct
          bounded := inv.bounded
          ledger := inv.ledger }
    · exact inv
  | ticketComplete id now =>
    simp only [allowed] at ok
    cases found : findTicket s.tickets id with
    | none => simp [found] at ok
    | some t =>
      simp only [found, Bool.and_eq_true] at ok
      simp only [apply, settleTicket, found]
      obtain ⟨ht, rfl⟩ := findTicket_some found
      exact inv.release ht ok.1 (by
          unfold Ticket.completeRow
          split
          · rfl
          · next h => exact absurd ⟨ok.1, ok.2⟩ h)
        (fun x => (x.completeRow_keeps _ _).1) rfl rfl
        (settle_exact inv.ledger _ _ _).2 (settle_exact inv.ledger _ _ _).1
  | ticketRecover id now =>
    simp only [allowed] at ok
    cases found : findTicket s.tickets id with
    | none => simp [found] at ok
    | some t =>
      simp only [found, Bool.and_eq_true, decide_eq_true_eq] at ok
      simp only [apply, settleTicket, found]
      obtain ⟨ht, rfl⟩ := findTicket_some found
      exact inv.release ht ok.1 (by
          unfold Ticket.recoverRow
          split
          · rfl
          · next h => exact absurd ⟨ok.1, ok.2⟩ h)
        (fun x => (x.recoverRow_keeps _ _).1) rfl rfl
        (settle_exact inv.ledger _ _ _).2 (settle_exact inv.ledger _ _ _).1
  | ticketAbort id now =>
    simp only [allowed] at ok
    cases found : findTicket s.tickets id with
    | none => simp [found] at ok
    | some t =>
      simp only [found, Bool.and_eq_true, Bool.not_eq_true'] at ok
      simp only [apply, found]
      obtain ⟨ht, rfl⟩ := findTicket_some found
      exact inv.release ht ok.1 (by
          unfold Ticket.abortRow
          split
          · rfl
          · next h => exact absurd ⟨ok.1, ok.2⟩ h)
        (fun x => (x.abortRow_keeps _).1) rfl rfl (Nat.le_add_right _ _) inv.ledger
  | ticketPrune id now =>
    simp only [apply, Policy.strict]
    exact
      { reserved := by
          dsimp only
          rw [reservedOf_filter]
          · exact inv.reserved
          · intro t _ dropped
            simp only [Bool.not_eq_false', Bool.and_eq_true] at dropped
            have free := Ticket.prunable_not_holds dropped.2
            simp only [Ticket.holds, Bool.or_eq_false_iff] at free
            exact free.1
        distinct := inv.distinct.filter _
        bounded := inv.bounded
        ledger := inv.ledger }
  | inventoryPublish token now =>
    simp only [apply]
    split
    · exact
        { reserved := by
            dsimp only [publishTickets]
            rw [reservedOf_map fun t => ?_]
            · exact inv.reserved
            · refine ⟨?_, (t.coverRow_keeps _ _).2.2.2⟩
              unfold Ticket.coverRow
              split
              · next covers =>
                simp only [Ticket.coverable] at covers
                cases hp : t.phase <;> simp [hp, Ticket.active] at covers ⊢
              · rfl
          distinct := inv.distinct.map _ fun a b h => by
            rw [(a.coverRow_keeps _ _).1, (b.coverRow_keeps _ _).1]; exact h
          bounded := by
            have le := charged_dischargeAll_le s.ledger
              (settledEmpty ‹Build›.staged
                (publishTickets ‹Build›.attempt (s.inventory.generation + 1) s.tickets) s.leaks)
            have was := inv.bounded
            have exact := inv.ledger
            dsimp only
            omega
          ledger := rfl }
    · exact inv
  | markComplete id marks errors => simp only [apply]; split <;> first | exact inv.still rfl rfl rfl rfl | exact inv
  | planCreate id candidates orphans now => simp only [apply]; split <;> first | exact inv.still rfl rfl rfl rfl | exact inv
  | gcApply plan now => simp only [apply]; split <;> first | exact inv.still rfl rfl rfl rfl | exact inv
  | land id attempt => simp only [apply]; split <;> first | exact inv.still rfl rfl rfl rfl | exact inv
  | respond id claim answer => simp only [apply]; split <;> first | exact inv.still rfl rfl rfl rfl | exact inv
  | job e =>
    cases e with
    | claim id worker now => simp only [apply]; split <;> first | exact inv.still rfl rfl rfl rfl | exact inv
    | complete id claim result now => exact inv.discharged id.loc rfl rfl rfl rfl
    | submit | release | heartbeat | fail | lapse | cascade | abandon | prune
    | crash => exact inv.still rfl rfl rfl rfl
  | writeOff loc => exact inv.discharged loc rfl rfl rfl rfl
  | hold bytes =>
    simp only [allowed, decide_eq_true_eq] at ok
    exact
      { reserved := inv.reserved, distinct := inv.distinct
        bounded := by
          show s.reserved + s.used + (s.held + bytes) ≤ w.quota
          omega
        ledger := inv.ledger }
  | unhold bytes =>
    exact
      { reserved := inv.reserved, distinct := inv.distinct
        bounded := by
          have was := inv.bounded
          show s.reserved + s.used + (s.held - bytes) ≤ w.quota
          omega
        ledger := inv.ledger }
  | inventoryBegin | inventoryHeartbeat | inventoryScan | inventoryFail | inventoryReap | root
  | markBegin | markFail | acknowledge | planPrune | claimPrune | close | receiptPrune
  | reap => exact inv.still rfl rfl rfl rfl

/-- The quota invariant holds in every reachable state. -/
theorem QuotaInv.reach (reach : Reachable w tm s) : QuotaInv w s :=
  Star.invariant (step := Step w tm) (inv := QuotaInv w) (fun _ _ inv step => inv.step step) reach
    (QuotaInv.initial w)

/-- **Quota conservation.** In every reachable state the bytes reserved by
active tickets, the bytes committed by finished ones, and the bytes held for
provider uploads whose abort could not be confirmed are together within the
quota, and the reservation is exactly the active tickets' sizes: no
reservation is lost or released twice. -/
theorem quota_never_exceeded (reach : Reachable w tm s) :
    reservedOf s.tickets + s.used + s.held ≤ w.quota := by
  have inv := QuotaInv.reach reach
  rw [← inv.reserved]
  exact inv.bounded

/-- **Confirmed deletion returns a location's bytes exactly once.** The step
that records a deletion job succeeded lowers the committed total by exactly
what the location was charged, and leaves the location charged nothing, so
no later step can return those bytes again. -/
theorem confirmed_deletion_discharges_once (inv : QuotaInv w s) (id : JobId) (claim : Nat)
    (result : Outcome) (now : Nat) :
    (apply .strict w tm s (.job (.complete id claim result now))).used +
        chargeAt s.ledger id.loc = s.used ∧
      chargeAt (apply .strict w tm s (.job (.complete id claim result now))).ledger id.loc = 0 := by
  have split := charged_split s.ledger id.loc
  have exact := inv.ledger
  refine ⟨?_, chargeAt_discharge s.ledger id.loc⟩
  show s.used - chargeAt s.ledger id.loc + chargeAt s.ledger id.loc = s.used
  omega

/-- **Bytes whose deletion was not confirmed stay charged.** No step on the
deletion jobs other than a recorded success changes the committed total or
the ledger: an abandoned, failed, lapsed, or stalled job leaves its bytes
charged until an operator writes them off. -/
theorem unconfirmed_keeps_charge (e : JobEvent)
    (unconfirmed : ∀ id claim result now, e ≠ .complete id claim result now) :
    (apply .strict w tm s (.job e)).used = s.used ∧
      (apply .strict w tm s (.job e)).ledger = s.ledger := by
  cases e with
  | complete id claim result now => exact absurd rfl (unconfirmed id claim result now)
  | claim id worker now => simp only [apply]; split <;> exact ⟨rfl, rfl⟩
  | submit | release | heartbeat | fail | lapse | cascade | abandon | prune
  | crash => exact ⟨rfl, rfl⟩

/-- **A narinfo is admitted only with its references in place.** The narinfo
of every other store path it refers to is already stored on the placement;
otherwise the ticket is refused. A closure is uploaded dependencies first. -/
theorem begin_checks_references {id : Nat} {h : Hash} {placement : Placement} {size now : Nat}
    (ok : allowed .strict w tm s (.ticketBegin id (.narinfo h) placement size now) = true)
    {r : Hash} (ref : r ∈ w.refsOf h) (other : r ≠ h) :
    s.store ⟨placement, .narinfo r⟩ ≠ none := by
  simp only [allowed, Bool.and_eq_true, List.all_eq_true] at ok
  have stored := (ok.2 _ (ref_mem_needs ref other)).1.1
  intro empty
  simp [empty] at stored

/-- A write-off is accepted only for a location a leak record names, that
no unfinished job targets, and that is empty: bytes still stored are never
written off. -/
theorem write_off_needs_leak {loc : Loc} (ok : allowed .strict w tm s (.writeOff loc) = true) :
    (∃ x ∈ s.leaks, x.job.loc = loc) ∧ s.store loc = none := by
  simp only [allowed, leakedAt, Bool.and_eq_true, List.any_eq_true, decide_eq_true_eq,
    Option.isNone_iff_eq_none] at ok
  exact ⟨ok.1.1.1, ok.1.2⟩

end Hub.Cache
