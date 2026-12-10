import Hub.Cache.Liveness

/-!
# Every charge is explained

What a quota charge stands for, in every reachable state, and why pruning a
job row can never leave bytes charged with nothing on record to say why.

## The leak record

A deletion that is given up may leave its bytes at the placement. The step
that makes the job dead, whether a failure that used the last attempt, a
lapse, a cascade behind a dead prerequisite, or an operator's abandon,
writes a **leak record** for the job's location in the same transaction
(`death_writes_leak`). The record is a row of its own. No step on the job
table takes a location off the record (`leak_outlives_job`; a second death
at a location replaces its open record, so a location has at most one), and
pruning the dead job row changes neither the ledger nor the records
(`prune_keeps_charges`).

A leak record is consumed only by an observation of its location:

* a publication, when no upload may have changed the key since. If the scan
  found the location empty its charge is returned; if it found an object,
  the object is stored and goes back into the catalog or the orphan table,
  to be collected again;
* an operator's write-off, which is refused unless the location is empty.

Neither returns the charge of bytes that are still there.

## The statement

`charge_explained`: in every reachable state, a location with a nonzero
charge

* holds an object, or
* has an unfinished deletion job, or
* has a leak record.

So `used`, which is the ledger's total (`Hub.Cache.QuotaInv`), is made up of
charges for stored bytes, for bytes whose deletion is in progress, and for
recorded leaks, and of nothing else. A finished and pruned job never
appears in the list: its charge was returned when it succeeded, or it left a
leak record when it died.

The converse, that every stored object is charged exactly its size, is not
proved here. It is true of the specified protocol only outside an upload in
progress, whose bytes are covered by the ticket's reservation instead, and
stating it needs the stored size tied to the ticket's.

## The invariant

`ChargeInv` carries two more facts the statement needs:

* an active ticket under which bytes were written has an object at its
  location: nothing deletes under a holding ticket, so a completion that
  charges the location charges stored bytes;
* a request in flight at a charged location has an unfinished job or a leak
  record there, so when the request lands and empties the location the
  charge is still explained.

## Theorems

* `death_writes_leak`: the step that makes a job dead writes its leak
  record.
* `leak_outlives_job`: no step on the job table takes a location off the
  leak record.
* `prune_keeps_charges`: pruning a job changes neither the ledger, the
  committed counter, nor the leak records.
* `ChargeInv.initial`, `ChargeInv.step`, `ChargeInv.reach`: the invariant.
* `charge_explained`: **every charge is for stored bytes, a deletion in
  progress, or a recorded leak.**
* `chargeAt_cons`, `chargeAt_append`, `chargeAt_filter_le`,
  `chargeAt_filter_zero`, `chargeAt_recharge_other`, `active_row`,
  `active_touch`, `stays_live`, `dies_recorded`, `mem_openReceipt`,
  `ChargeInv.next`, `ChargeInv.still`, `ChargeInv.settle`, `ChargeInv.rows`,
  `ChargeInv.deaths`: the lemmas the statements above are assembled from.
-/

namespace Hub.Cache

variable [Placements]

open Hub.Job (Phase)

variable {w : World} {tm : Timing} {s : State}

/-! ## Leak records and job rows -/

/-- **The step that makes a job dead writes its leak record.** Whatever
step on the job table turns a row that was not dead into a dead one, the
state after it holds a leak record with the job's identity, its size, and
the reason. -/
theorem death_writes_leak (e : JobEvent) {j : DelJob} (hj : j ∈ s.jobs.jobs)
    (alive : j.phase.isDead = false) {reason : Hub.Job.Death}
    (dead : (deathRow tm.job s.jobs.jobs e j).phase = .dead reason) :
    ⟨j.id, j.payload.size, reason⟩ ∈ (apply .strict w tm s (.job e)).leaks := by
  have written : (⟨j.id, j.payload.size, reason⟩ : Leak) ∈ jobLeaks tm.job s.jobs.jobs e :=
    List.mem_filterMap.mpr ⟨j, hj, by simp [leakRow, dead, alive]⟩
  cases e with
  | fail id claim now => exact mem_recordLeaks_new written
  | lapse id now => exact mem_recordLeaks_new written
  | cascade id now => exact mem_recordLeaks_new written
  | abandon id now => exact mem_recordLeaks_new written
  | submit | release | claim | heartbeat | complete | prune | crash =>
    simp only [deathRow, id] at dead
    simp [dead, Phase.isDead] at alive

/-- **No step on the job table takes a location off the leak record.** A
location with a leak record before the step has one after it: the same
record, or, when the step made another job dead at that location, the new
record that replaced it. -/
theorem leak_outlives_job (e : JobEvent) {x : Leak} (hx : x ∈ s.leaks) :
    ∃ y ∈ (apply .strict w tm s (.job e)).leaks, y.job.loc = x.job.loc := by
  cases e with
  | claim id worker now =>
    simp only [apply]
    split <;> exact ⟨x, hx, rfl⟩
  | complete id claim result now => exact ⟨x, hx, rfl⟩
  | submit | release | heartbeat | fail | lapse | cascade | abandon | prune | crash =>
    exact recordLeaks_keeps hx

/-- **Pruning a job strands no charge.** It changes neither the ledger nor
the committed counter, and keeps every leak record. -/
theorem prune_keeps_charges (id : JobId) (now : Nat) :
    (apply .strict w tm s (.job (.prune id now))).ledger = s.ledger ∧
      (apply .strict w tm s (.job (.prune id now))).used = s.used ∧
      ∀ x ∈ s.leaks, x ∈ (apply .strict w tm s (.job (.prune id now))).leaks := by
  refine ⟨rfl, rfl, fun x hx => ?_⟩
  show x ∈ recordLeaks s.leaks (jobLeaks tm.job s.jobs.jobs (.prune id now))
  rw [jobLeaks_quiet (fun _ => rfl), recordLeaks_nil]
  exact hx

/-! ## Charges -/

/-- The charge of a location in a ledger with one more row. -/
theorem chargeAt_cons (c : Charge) (rest : List Charge) (l : Loc) :
    chargeAt (c :: rest) l = (if c.loc = l then c.size else 0) + chargeAt rest l := by
  by_cases here : c.loc = l <;> simp [chargeAt, charged, here]

/-- The charge of a location in two ledgers joined. -/
theorem chargeAt_append (a b : List Charge) (l : Loc) :
    chargeAt (a ++ b) l = chargeAt a l + chargeAt b l := by
  simp [chargeAt, charged, List.filter_append, List.map_append, List.sum_append]

/-- Removing rows from a ledger never raises a location's charge. -/
theorem chargeAt_filter_le (q : Charge → Bool) (l : Loc) :
    ∀ ledger : List Charge, chargeAt (ledger.filter q) l ≤ chargeAt ledger l
  | [] => Nat.le_refl _
  | c :: rest => by
    have ih := chargeAt_filter_le q l rest
    rw [List.filter_cons, chargeAt_cons]
    split
    · rw [chargeAt_cons]
      omega
    · omega

/-- Removing every row of a location leaves it charged nothing. -/
theorem chargeAt_filter_zero (q : Charge → Bool) (l : Loc) :
    ∀ ledger : List Charge, (∀ c ∈ ledger, c.loc = l → q c = false) →
      chargeAt (ledger.filter q) l = 0
  | [], _ => rfl
  | c :: rest, gone => by
    have ih := chargeAt_filter_zero q l rest fun x hx => gone x (List.mem_cons_of_mem _ hx)
    rw [List.filter_cons]
    split
    · next kept =>
      rw [chargeAt_cons, ih]
      by_cases here : c.loc = l
      · rw [gone c List.mem_cons_self here] at kept
        cases kept
      · simp [here]
    · exact ih

/-- Replacing one location's charge does not raise another's. -/
theorem chargeAt_recharge_other (ledger : List Charge) {loc l : Loc} (size : Nat)
    (other : loc ≠ l) : chargeAt (recharge ledger loc size) l ≤ chargeAt ledger l := by
  have le := chargeAt_filter_le (fun c => !decide (c.loc = loc)) l ledger
  rw [recharge, chargeAt_append, chargeAt_cons]
  simp only [other, ite_false, discharge]
  simpa [chargeAt, charged] using le

/-! ## Row facts -/

/-- A ticket row transition that leaves `active` leaves the row unless the
row is no longer active. -/
theorem active_row (t : Ticket) :
    (∀ attempt now, (t.completeRow attempt now).active = true → t.completeRow attempt now = t) ∧
      (∀ attempt now, (t.recoverRow attempt now).active = true →
        t.recoverRow attempt now = t) ∧
      (∀ now, (t.abortRow now).active = true → t.abortRow now = t) ∧
      (∀ attempt generation, (t.coverRow attempt generation).active = true →
        t.coverRow attempt generation = t) := by
  refine ⟨fun attempt now => ?_, fun attempt now => ?_, fun now => ?_,
    fun attempt generation => ?_⟩
  · unfold Ticket.completeRow
    split
    · intro h; simp [Ticket.active] at h
    · exact fun _ => rfl
  · unfold Ticket.recoverRow
    split
    · intro h; simp [Ticket.active] at h
    · exact fun _ => rfl
  · unfold Ticket.abortRow
    split
    · intro h; simp [Ticket.active] at h
    · exact fun _ => rfl
  · unfold Ticket.coverRow
    split
    · intro h; simp [Ticket.active] at h
    · exact fun _ => rfl

/-- The same of a transition restricted to one identity. -/
theorem active_touch {f : Ticket → Ticket} (rows : ∀ t, (f t).active = true → f t = t)
    (id : Nat) (t : Ticket) (act : (Ticket.touch id f t).active = true) :
    Ticket.touch id f t = t := by
  unfold Ticket.touch at act ⊢
  split
  · next named => exact rows t (by simpa [named] using act)
  · rfl

/-- Releasing, claiming, and extending a claim never finish a job. -/
theorem stays_live (jtm : Hub.Job.Timing) (jobs : List DelJob) (x : DelJob) :
    ((Hub.Job.releaseRow jobs x).phase.terminal = true → x.phase.terminal = true) ∧
      (∀ worker now, (Hub.Job.claimRow jtm worker now x).phase.terminal = true →
        x.phase.terminal = true) ∧
      (∀ claim now, (Hub.Job.beatRow jtm claim now x).phase.terminal = true →
        x.phase.terminal = true) := by
  refine ⟨?_, fun worker now => ?_, fun claim now => ?_⟩
  · unfold Hub.Job.releaseRow
    split
    · intro h; simp [Phase.terminal] at h
    · exact id
  · unfold Hub.Job.claimRow
    split
    · intro h; simp [Phase.terminal] at h
    · exact id
  · unfold Hub.Job.beatRow
    split
    · split
      · intro h; simp [Phase.terminal] at h
      · exact id
    · exact id

/-- A failure, a lapse, a cascade, or an abandon finishes a job only by
recording it dead. -/
theorem dies_recorded (jtm : Hub.Job.Timing) (jobs : List DelJob) (e : JobEvent) (x : DelJob) :
    (deathRow jtm jobs e x).id = x.id ∧
      ((deathRow jtm jobs e x).phase.terminal = true →
        x.phase.terminal = true ∨ ∃ reason, (deathRow jtm jobs e x).phase = .dead reason) := by
  cases e with
  | fail id claim now =>
    simp only [deathRow, Hub.Job.touch]
    split
    · unfold Hub.Job.failRow
      split
      · split
        · exact ⟨rfl, fun h => by simp [Phase.terminal] at h⟩
        · exact ⟨rfl, fun _ => .inr ⟨_, rfl⟩⟩
      · exact ⟨rfl, .inl⟩
    · exact ⟨rfl, .inl⟩
  | lapse id now =>
    simp only [deathRow, Hub.Job.touch]
    split
    · unfold Hub.Job.lapseRow
      split
      · exact ⟨rfl, fun _ => .inr ⟨_, rfl⟩⟩
      · exact ⟨rfl, .inl⟩
    · exact ⟨rfl, .inl⟩
  | cascade id now =>
    simp only [deathRow, Hub.Job.touch]
    split
    · unfold Hub.Job.cascadeRow
      split
      · exact ⟨rfl, fun _ => .inr ⟨_, rfl⟩⟩
      · exact ⟨rfl, .inl⟩
    · exact ⟨rfl, .inl⟩
  | abandon id now =>
    simp only [deathRow, Hub.Job.touch]
    split
    · unfold Hub.Job.abandonRow
      split
      · exact ⟨rfl, .inl⟩
      · exact ⟨rfl, fun _ => .inr ⟨_, rfl⟩⟩
    · exact ⟨rfl, .inl⟩
  | submit | release | claim | heartbeat | complete | prune | crash =>
    exact ⟨rfl, .inl⟩

/-- A receipt after a claim was a receipt before it, unchanged, or records
a request of the claimed job. -/
theorem mem_openReceipt {receipts : List Receipt} {id : JobId} {attempt : Nat}
    {expect : Identity} {r : Receipt} (mem : r ∈ openReceipt receipts id attempt expect) :
    r ∈ receipts ∨ r.job = id := by
  unfold openReceipt at mem
  split at mem
  · obtain ⟨r0, hr0, rfl⟩ := List.mem_map.mp mem
    split
    · next named =>
      simp only [Receipt.isFor, Bool.and_eq_true, decide_eq_true_eq] at named
      exact .inr named.1
    · exact .inl hr0
  · rcases List.mem_append.mp mem with old | new
    · exact .inl old
    · rw [List.mem_singleton.mp new]
      exact .inr rfl

/-! ## The invariant -/

/-- What explains a location's charge: an object stored there, an
unfinished deletion job for it, or a leak record naming it. -/
def Explained (s : State) (loc : Loc) : Prop :=
  s.store loc ≠ none ∨ (∃ j ∈ s.jobs.jobs, j.phase.terminal = false ∧ j.id.loc = loc) ∨
    ∃ x ∈ s.leaks, x.job.loc = loc

/-- What holds of the ledger in every reachable state. -/
structure ChargeInv (s : State) : Prop where
  /-- An active ticket under which bytes were written has an object at its
  location. -/
  written : ∀ t ∈ s.tickets, t.active = true → t.written = true →
    s.store ⟨t.placement, t.key⟩ ≠ none
  /-- Every charged location is explained. -/
  charged : ∀ loc, chargeAt s.ledger loc ≠ 0 → Explained s loc
  /-- A request in flight at a charged location has an unfinished job or a
  leak record there. -/
  flying : ∀ r ∈ s.receipts, r.flying = true → chargeAt s.ledger r.job.loc ≠ 0 →
    (∃ j ∈ s.jobs.jobs, j.phase.terminal = false ∧ j.id.loc = r.job.loc) ∨
      ∃ x ∈ s.leaks, x.job.loc = r.job.loc

/-- The empty cache charges nothing. -/
theorem ChargeInv.initial : ChargeInv State.initial :=
  { written := fun _ h => nomatch h
    charged := fun _ h => absurd rfl h
    flying := fun _ h => nomatch h }

/-- The invariant survives a step, given what the step does to each part of
the state: an object goes only where a request was in flight; a charge
appears only on a stored object no request can reach; an unfinished job at a
charged location stays unfinished or leaves a leak record; a leak record at
a charged location stays, or the location holds an object no request can
reach; and a request in flight was in flight, or has an unfinished job. -/
theorem ChargeInv.next (inv : ChargeInv s) {s' : State}
    (written : ∀ t ∈ s'.tickets, t.active = true → t.written = true →
      s'.store ⟨t.placement, t.key⟩ ≠ none)
    (store : ∀ l, s.store l ≠ none →
      s'.store l ≠ none ∨ ∃ r ∈ s.receipts, r.flying = true ∧ r.job.loc = l)
    (ledger : ∀ l, chargeAt s'.ledger l ≠ 0 →
      chargeAt s.ledger l ≠ 0 ∨
        (s'.store l ≠ none ∧ ∀ r ∈ s'.receipts, r.flying = true → r.job.loc ≠ l))
    (fate : ∀ x ∈ s.jobs.jobs, x.phase.terminal = false → chargeAt s'.ledger x.id.loc ≠ 0 →
      (∃ j ∈ s'.jobs.jobs, j.phase.terminal = false ∧ j.id.loc = x.id.loc) ∨
        ∃ y ∈ s'.leaks, y.job.loc = x.id.loc)
    (leaks : ∀ x ∈ s.leaks, chargeAt s'.ledger x.job.loc ≠ 0 →
      (∃ y ∈ s'.leaks, y.job.loc = x.job.loc) ∨
        (s'.store x.job.loc ≠ none ∧ ∀ r ∈ s'.receipts, r.flying = true → r.job.loc ≠ x.job.loc))
    (receipts : ∀ r' ∈ s'.receipts, r'.flying = true →
      (∃ r ∈ s.receipts, r.flying = true ∧ r.job.loc = r'.job.loc) ∨
        ∃ j ∈ s'.jobs.jobs, j.phase.terminal = false ∧ j.id.loc = r'.job.loc) :
    ChargeInv s' := by
  have working : ∀ l, chargeAt s'.ledger l ≠ 0 →
      ((∃ j ∈ s.jobs.jobs, j.phase.terminal = false ∧ j.id.loc = l) ∨
        ∃ x ∈ s.leaks, x.job.loc = l) → Explained s' l ∧
      ((∀ r ∈ s'.receipts, r.flying = true → r.job.loc ≠ l) ∨
        (∃ j ∈ s'.jobs.jobs, j.phase.terminal = false ∧ j.id.loc = l) ∨
          ∃ y ∈ s'.leaks, y.job.loc = l) := by
    rintro l charge (⟨x, hx, live, rfl⟩ | ⟨x, hx, rfl⟩)
    · have after := fate x hx live charge
      exact ⟨.inr after, .inr after⟩
    · rcases leaks x hx charge with kept | ⟨stored, unreachable⟩
      · exact ⟨.inr (.inr kept), .inr (.inr kept)⟩
      · exact ⟨.inl stored, .inl unreachable⟩
  refine ⟨written, fun l charge => ?_, fun r' hr' flying charge => ?_⟩
  · rcases ledger l charge with was | ⟨stored, _⟩
    · rcases inv.charged l was with stored | pending
      · rcases store l stored with still | ⟨r, hr, flying, rfl⟩
        · exact .inl still
        · exact (working _ charge (inv.flying r hr flying was)).1
      · exact (working l charge pending).1
    · exact .inl stored
  · rcases ledger _ charge with was | ⟨_, unreachable⟩
    · rcases receipts r' hr' flying with ⟨r, hr, wasFlying, same⟩ | job
      · rw [← same] at was charge
        rcases (working _ charge (inv.flying r hr wasFlying was)).2 with unreachable | found
        · exact absurd same.symm (unreachable r' hr' flying)
        · rw [same] at found
          exact found
      · exact .inl job
    · exact absurd rfl (unreachable r' hr' flying)

/-- A step that changes none of the tickets, the store, the ledger, the
jobs, the leak records, or the receipts keeps the invariant. -/
theorem ChargeInv.still (inv : ChargeInv s) {s' : State} (tickets : s'.tickets = s.tickets)
    (store : s'.store = s.store) (ledger : s'.ledger = s.ledger) (jobs : s'.jobs = s.jobs)
    (leaks : s'.leaks = s.leaks) (receipts : s'.receipts = s.receipts) : ChargeInv s' := by
  refine inv.next ?_ ?_ ?_ ?_ ?_ ?_
  · rw [tickets, store]
    exact inv.written
  · rw [store]
    exact fun _ h => .inl h
  · rw [ledger]
    exact fun _ h => .inl h
  · rw [jobs]
    exact fun x hx live _ => .inl ⟨x, hx, live, rfl⟩
  · rw [leaks]
    exact fun x hx _ => .inl ⟨x, hx, rfl⟩
  · rw [receipts]
    exact fun r hr flying => .inl ⟨r, hr, flying, rfl⟩

/-- Settling an active ticket keeps the invariant: if bytes were written
under it they are stored, and no request can reach them while it holds. -/
theorem ChargeInv.settle (inv : Inv w s) (charge : ChargeInv s) {t0 : Ticket}
    (ht0 : t0 ∈ s.tickets) (act : t0.active = true) {s' : State} {f : Ticket → Ticket} {id : Nat}
    (rows : ∀ t, (f t).active = true → f t = t)
    (tickets : s'.tickets = s.tickets.map (Ticket.touch id f)) (store : s'.store = s.store)
    (ledger : s'.ledger =
      if t0.written then recharge s.ledger ⟨t0.placement, t0.key⟩ t0.size else s.ledger)
    (jobs : s'.jobs = s.jobs) (leaks : s'.leaks = s.leaks) (receipts : s'.receipts = s.receipts) :
    ChargeInv s' := by
  refine charge.next ?_ ?_ ?_ ?_ ?_ ?_
  · intro t ht a wr
    rw [tickets] at ht
    obtain ⟨t1, ht1, rfl⟩ := List.mem_map.mp ht
    have same := active_touch rows id t1 a
    rw [same] at a wr ⊢
    rw [store]
    exact charge.written t1 ht1 a wr
  · rw [store]
    exact fun _ h => .inl h
  · intro l c
    rw [ledger] at c
    rw [store, receipts]
    cases wr : t0.written with
    | false =>
      simp only [wr, Bool.false_eq_true, ite_false] at c
      exact .inl c
    | true =>
      simp only [wr, ite_true] at c
      by_cases here : (⟨t0.placement, t0.key⟩ : Loc) = l
      · subst here
        refine .inr ⟨charge.written t0 ht0 act wr, fun r hr flying same => ?_⟩
        exact inv.fence t0 ht0 (by simp [Ticket.holds, act]) t0.key (Ticket.guards_self w t0)
          (.inr ⟨r, hr, flying, by rw [same]⟩)
      · have le := chargeAt_recharge_other s.ledger t0.size here
        exact .inl (by omega)
  · rw [jobs]
    exact fun x hx live _ => .inl ⟨x, hx, live, rfl⟩
  · rw [leaks]
    exact fun x hx _ => .inl ⟨x, hx, rfl⟩
  · rw [receipts]
    exact fun r hr flying => .inl ⟨r, hr, flying, rfl⟩

/-- A row transition on the jobs with one identity keeps the invariant, if
a job it finishes leaves a leak record. -/
theorem ChargeInv.rows (charge : ChargeInv s) {s' : State} {id : JobId} {f : DelJob → DelJob}
    (ids : ∀ x, (Hub.Job.touch id f x).id = x.id)
    (fate : ∀ x ∈ s.jobs.jobs, x.phase.terminal = false →
      (Hub.Job.touch id f x).phase.terminal = true → ∃ y ∈ s'.leaks, y.job.loc = x.id.loc)
    (jobs : s'.jobs = s.jobs.update id f) (tickets : s'.tickets = s.tickets)
    (store : s'.store = s.store) (ledger : s'.ledger = s.ledger)
    (leaks : ∀ x ∈ s.leaks, ∃ y ∈ s'.leaks, y.job.loc = x.job.loc)
    (receipts : s'.receipts = s.receipts) : ChargeInv s' := by
  refine charge.next ?_ ?_ ?_ ?_ ?_ ?_
  · rw [tickets, store]
    exact charge.written
  · rw [store]
    exact fun _ h => .inl h
  · rw [ledger]
    exact fun _ h => .inl h
  · intro x hx live _
    cases after : (Hub.Job.touch id f x).phase.terminal
    · refine .inl ⟨Hub.Job.touch id f x, ?_, after, by rw [ids]⟩
      rw [jobs]
      exact List.mem_map_of_mem hx
    · exact .inr (fate x hx live after)
  · exact fun x hx _ => .inl (leaks x hx)
  · rw [receipts]
    exact fun r hr flying => .inl ⟨r, hr, flying, rfl⟩

/-- A step that records jobs dead keeps the invariant: each death leaves a
leak record. -/
theorem ChargeInv.deaths (charge : ChargeInv s) (e : JobEvent) {id : JobId} {f : DelJob → DelJob}
    (row : ∀ x, deathRow tm.job s.jobs.jobs e x = Hub.Job.touch id f x)
    (jobs : (apply .strict w tm s (.job e)).jobs = s.jobs.update id f)
    (tickets : (apply .strict w tm s (.job e)).tickets = s.tickets)
    (store : (apply .strict w tm s (.job e)).store = s.store)
    (ledger : (apply .strict w tm s (.job e)).ledger = s.ledger)
    (receipts : (apply .strict w tm s (.job e)).receipts = s.receipts) :
    ChargeInv (apply .strict w tm s (.job e)) := by
  refine charge.rows (fun x => ?_) (fun x hx live after => ?_) jobs tickets store ledger
    (fun x hx => leak_outlives_job e hx) receipts
  · rw [← row]
    exact (dies_recorded tm.job s.jobs.jobs e x).1
  · rw [← row] at after
    rcases (dies_recorded tm.job s.jobs.jobs e x).2 after with was | ⟨reason, dead⟩
    · rw [was] at live
      cases live
    · refine ⟨_, death_writes_leak e hx ?_ dead, rfl⟩
      cases hp : x.phase <;> simp [hp, Phase.terminal, Phase.isDead] at live ⊢

/-- **Every step keeps the ledger explained.** -/
theorem ChargeInv.step {t : State} (inv : Inv w s) (quota : QuotaInv w s) (charge : ChargeInv s)
    (step : Step w tm s t) : ChargeInv t := by
  have post := inv.step step
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | ticketBegin id key placement size now =>
    refine charge.next (fun t ht act wr => ?_) (fun _ h => .inl h) (fun _ h => .inl h)
      (fun x hx live _ => .inl ⟨x, hx, live, rfl⟩) (fun x hx _ => .inl ⟨x, hx, rfl⟩)
      (fun r hr flying => .inl ⟨r, hr, flying, rfl⟩)
    rcases List.mem_append.mp ht with old | new
    · exact charge.written t old act wr
    · rw [List.mem_singleton.mp new] at wr
      cases wr
  | upload id etag =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, found]
      exact charge
    | some t0 =>
      simp only [apply, found]
      obtain ⟨ht0, rfl⟩ := findTicket_some found
      refine charge.next (fun t ht act wr => ?_) (fun l h => .inl ?_) (fun _ h => .inl h)
        (fun x hx live _ => .inl ⟨x, hx, live, rfl⟩) (fun x hx _ => .inl ⟨x, hx, rfl⟩)
        (fun r hr flying => .inl ⟨r, hr, flying, rfl⟩)
      · obtain ⟨t1, ht1, rfl⟩ := List.mem_map.mp ht
        show Store.put s.store _ _ _ ≠ none
        unfold Store.put
        split
        · simp
        · next other =>
          by_cases named : t1.id = t0.id
          · have same := same_ticket quota.distinct ht1 ht0 named
            subst same
            have keeps := t1.putRow_keeps
            exact absurd (by simp [Ticket.touch, keeps.2.1, keeps.2.2.1]) other
          · have unchanged : Ticket.touch t0.id Ticket.putRow t1 = t1 := by
              simp [Ticket.touch, named]
            rw [unchanged] at act wr ⊢
            exact charge.written t1 ht1 act wr
      · show Store.put s.store _ _ l ≠ none
        unfold Store.put
        split
        · simp
        · exact h
  | ticketComplete id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, settleTicket, found]
      exact charge
    | some t0 =>
      simp only [allowed, found, Bool.and_eq_true] at ok
      simp only [apply, settleTicket, found]
      exact charge.settle inv (findTicket_some found).1 ok.1 (fun t => (active_row t).1 _ _) rfl
        rfl rfl rfl rfl rfl
  | ticketRecover id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, settleTicket, found]
      exact charge
    | some t0 =>
      simp only [allowed, found, Bool.and_eq_true] at ok
      simp only [apply, settleTicket, found]
      exact charge.settle inv (findTicket_some found).1 ok.1 (fun t => (active_row t).2.1 _ _) rfl
        rfl rfl rfl rfl rfl
  | ticketAbort id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, found]
      exact charge
    | some t0 =>
      simp only [apply, found]
      refine charge.next (fun t ht act wr => ?_) (fun _ h => .inl h) (fun _ h => .inl h)
        (fun x hx live _ => .inl ⟨x, hx, live, rfl⟩) (fun x hx _ => .inl ⟨x, hx, rfl⟩)
        (fun r hr flying => .inl ⟨r, hr, flying, rfl⟩)
      obtain ⟨t1, ht1, rfl⟩ := List.mem_map.mp ht
      have same := active_touch (fun t => (active_row t).2.2.1 now) id t1 act
      rw [same] at act wr ⊢
      exact charge.written t1 ht1 act wr
  | ticketPrune id now =>
    exact charge.next (fun t ht act wr => charge.written t (List.mem_filter.mp ht).1 act wr)
      (fun _ h => .inl h) (fun _ h => .inl h) (fun x hx live _ => .inl ⟨x, hx, live, rfl⟩)
      (fun x hx _ => .inl ⟨x, hx, rfl⟩) (fun r hr flying => .inl ⟨r, hr, flying, rfl⟩)
  | inventoryPublish token now =>
    cases building : s.inventory.building with
    | none =>
      simp only [apply, building]
      exact charge
    | some b =>
      simp only [allowed, building, Bool.and_eq_true, Bool.not_eq_true'] at ok
      have exact := post.presence_exact
      simp only [apply, building] at exact ⊢
      have noFlying := all_closed ok.2
      refine charge.next (fun t ht act wr => ?_) (fun _ h => .inl h) (fun l c => .inl ?_)
        (fun x hx live _ => ?_) (fun x hx c => ?_) (fun r hr flying => ?_)
      · obtain ⟨t1, ht1, rfl⟩ := List.mem_map.mp ht
        have same := (active_row t1).2.2.2 _ _ act
        rw [same] at act wr ⊢
        exact charge.written t1 ht1 act wr
      · have le := chargeAt_filter_le
          (fun ch => !decide (ch.loc ∈ settledEmpty b.staged
            (publishTickets b.attempt (s.inventory.generation + 1) s.tickets) s.leaks))
          l s.ledger
        intro zero
        exact c (Nat.le_zero.mp (zero ▸ le))
      · rw [all_terminal ok.1.2 x hx] at live
        cases live
      · cases dirty : dirtyOn (publishTickets b.attempt (s.inventory.generation + 1) s.tickets)
            x.job.loc.key with
        | true => exact .inl ⟨x, List.mem_filter.mpr ⟨hx, dirty⟩, rfl⟩
        | false =>
          cases seen : b.staged x.job.loc with
          | none =>
            refine absurd (chargeAt_filter_zero _ _ s.ledger fun ch _ here => ?_) c
            have listed : ch.loc ∈ settledEmpty b.staged
                (publishTickets b.attempt (s.inventory.generation + 1) s.tickets) s.leaks := by
              rw [here]
              exact List.mem_map.mpr ⟨x, List.mem_filter.mpr ⟨hx, by simp [dirty, seen]⟩, rfl⟩
            simp [listed]
          | some i =>
            have agrees := exact x.job.loc dirty
            simp only [publishPresence, seen, Pres.ofObserved, Agrees] at agrees
            refine .inr ⟨by rw [agrees]; simp, fun r hr flying => ?_⟩
            rw [noFlying r hr] at flying
            cases flying
      · rw [noFlying r hr] at flying
        cases flying
  | gcApply plan now =>
    cases found : findPlan s.plans plan with
    | none =>
      simp only [apply, found]
      exact charge
    | some p =>
      simp only [apply, found]
      exact charge.next charge.written (fun _ h => .inl h) (fun _ h => .inl h)
        (fun x hx live _ => .inl ⟨x, List.mem_append_left _ hx, live, rfl⟩)
        (fun x hx _ => .inl ⟨x, hx, rfl⟩) (fun r hr flying => .inl ⟨r, hr, flying, rfl⟩)
  | job e =>
    cases e with
    | submit id payload needs => simp [allowed, jobAllowed] at ok
    | release id =>
      refine charge.rows (id := id) (f := Hub.Job.releaseRow s.jobs.jobs)
        (fun x => (Hub.Job.touch_lawful (Hub.Job.releaseRow_lawful (tm := tm.job) s.jobs.jobs)
          id).id x)
        (fun x _ live after => ?_) (jobApply_strict tm s.jobs (.release id)) rfl rfl rfl
        (fun x hx => recordLeaks_keeps hx) rfl
      unfold Hub.Job.touch at after
      split at after
      · rw [(stays_live tm.job s.jobs.jobs x).1 after] at live
        cases live
      · rw [after] at live
        cases live
    | heartbeat id claim now =>
      refine charge.rows (id := id) (f := Hub.Job.beatRow tm.job claim now)
        (fun x => (Hub.Job.touch_lawful (Hub.Job.beatRow_lawful (tm := tm.job) s.jobs.jobs
          claim now) id).id x)
        (fun x _ live after => ?_) (jobApply_strict tm s.jobs (.heartbeat id claim now)) rfl rfl
        rfl (fun x hx => recordLeaks_keeps hx) rfl
      unfold Hub.Job.touch at after
      split at after
      · rw [(stays_live tm.job s.jobs.jobs x).2.2 claim now after] at live
        cases live
      · rw [after] at live
        cases live
    | fail id claim now =>
      exact charge.deaths (.fail id claim now) (fun _ => rfl)
        (jobApply_strict tm s.jobs (.fail id claim now)) rfl rfl rfl rfl
    | lapse id now =>
      exact charge.deaths (.lapse id now) (fun _ => rfl)
        (jobApply_strict tm s.jobs (.lapse id now)) rfl rfl rfl rfl
    | cascade id now =>
      exact charge.deaths (.cascade id now) (fun _ => rfl)
        (jobApply_strict tm s.jobs (.cascade id now)) rfl rfl rfl rfl
    | abandon id now =>
      exact charge.deaths (.abandon id now) (fun _ => rfl)
        (jobApply_strict tm s.jobs (.abandon id now)) rfl rfl rfl rfl
    | claim id worker now =>
      cases found : s.jobs.find id with
      | none =>
        simp only [apply, found]
        exact charge
      | some j =>
        simp only [allowed, jobAllowed, found, Bool.and_eq_true] at ok
        simp only [apply, found]
        obtain ⟨hj, rfl⟩ := findJob_some found
        have keep : ∀ x ∈ s.jobs.jobs, x.phase.terminal = false →
            ∃ y ∈ (jobApply .strict tm s.jobs (.claim j.id worker now)).jobs,
              y.phase.terminal = false ∧ y.id.loc = x.id.loc := by
          intro x hx live
          refine ⟨Hub.Job.touch j.id (Hub.Job.claimRow tm.job worker now) x, ?_, ?_, ?_⟩
          · rw [jobApply_strict]
            exact List.mem_map_of_mem hx
          · cases after : (Hub.Job.touch j.id (Hub.Job.claimRow tm.job worker now) x).phase.terminal
            · rfl
            · unfold Hub.Job.touch at after
              split at after
              · rw [(stays_live tm.job s.jobs.jobs x).2.1 worker now after] at live
                cases live
              · rw [after] at live
                cases live
          · have ids :
                (Hub.Job.touch j.id (Hub.Job.claimRow tm.job worker now) x).id = x.id := by
              unfold Hub.Job.touch
              split
              · exact (keeps_claim tm.job worker now x).1
              · rfl
            rw [ids]
        refine charge.next charge.written (fun _ h => .inl h) (fun _ h => .inl h)
          (fun x hx live _ => .inl (keep x hx live)) (fun x hx _ => .inl ⟨x, hx, rfl⟩)
          (fun r hr flying => ?_)
        rcases mem_openReceipt hr with old | named
        · exact .inl ⟨r, old, flying, rfl⟩
        · rw [named]
          exact .inr (keep j hj (claimable_live ok.1.1.1))
    | complete id claim result now =>
      have le := fun l => chargeAt_filter_le (fun ch => !decide (ch.loc = id.loc)) l s.ledger
      refine charge.next charge.written (fun _ h => .inl h)
        (fun l c => .inl fun zero => c (Nat.le_zero.mp (zero ▸ le l)))
        (fun x hx live c => .inl ⟨x, ?_, live, rfl⟩) (fun x hx _ => .inl ⟨x, hx, rfl⟩)
        (fun r hr flying => .inl ⟨r, hr, flying, rfl⟩)
      have other : x.id ≠ id := by
        intro named
        exact c (by rw [named]; exact chargeAt_discharge s.ledger id.loc)
      have same : Hub.Job.touch id (Hub.Job.completeRow claim result now) x = x := by
        simp [Hub.Job.touch, other]
      show x ∈ (jobApply .strict tm s.jobs (.complete id claim result now)).jobs
      rw [jobApply_strict]
      exact same ▸ List.mem_map_of_mem hx
    | prune id now =>
      refine charge.next charge.written (fun _ h => .inl h) (fun _ h => .inl h)
        (fun x hx live _ => .inl ⟨x, ?_, live, rfl⟩)
        (fun x hx _ => .inl (recordLeaks_keeps hx))
        (fun r hr flying => .inl ⟨r, hr, flying, rfl⟩)
      show x ∈ (jobApply .strict tm s.jobs (.prune id now)).jobs
      rw [jobApply_strict]
      exact List.mem_filter.mpr ⟨hx, by simp [Hub.Job.prunable, live]⟩
    | crash worker =>
      exact charge.next charge.written (fun _ h => .inl h) (fun _ h => .inl h)
        (fun x hx live _ => .inl ⟨x, by
          show x ∈ (jobApply .strict tm s.jobs (.crash worker)).jobs
          rw [jobApply_strict]
          exact hx, live, rfl⟩)
        (fun x hx _ => .inl (recordLeaks_keeps hx))
        (fun r hr flying => .inl ⟨r, hr, flying, rfl⟩)
  | land id attempt =>
    cases found : findReceipt s.receipts id attempt with
    | none =>
      simp only [apply, found]
      exact charge
    | some r =>
      simp only [allowed, found] at ok
      simp only [apply, found]
      obtain ⟨hr, rfl, _⟩ := findReceipt_some found
      refine charge.next (fun t ht act wr => ?_) (fun l h => ?_) (fun _ h => .inl h)
        (fun x hx live _ => .inl ⟨x, hx, live, rfl⟩) (fun x hx _ => .inl ⟨x, hx, rfl⟩)
        (fun r hr flying => .inl ⟨r, hr, flying, rfl⟩)
      · have stored := charge.written t ht act wr
        show Store.condDelete _ s.store _ _ _ ≠ none
        unfold Store.condDelete
        split
        · next here =>
          exact absurd (.inr ⟨r, hr, ok, by rw [← here]⟩)
            (inv.fence t ht (by simp [Ticket.holds, act]) t.key (Ticket.guards_self w t))
        · exact stored
      · by_cases here : l = r.job.loc
        · exact .inr ⟨r, hr, ok, here.symm⟩
        · refine .inl ?_
          show Store.condDelete _ s.store _ _ l ≠ none
          unfold Store.condDelete
          simpa [here] using h
  | respond id claim answer =>
    cases found : s.jobs.find id with
    | none =>
      simp only [apply, found]
      exact charge
    | some j =>
      simp only [apply, found]
      have row : ∀ r0 : Receipt,
          (if r0.isFor id j.attempt then { r0 with response := some answer } else r0).flying =
              r0.flying ∧
            (if r0.isFor id j.attempt then { r0 with response := some answer } else r0).job =
              r0.job := by
        intro r0
        split <;> exact ⟨rfl, rfl⟩
      refine charge.next charge.written (fun _ h => .inl h) (fun _ h => .inl h)
        (fun x hx live _ => .inl ⟨x, hx, live, rfl⟩) (fun x hx _ => .inl ⟨x, hx, rfl⟩)
        (fun r hr flying => ?_)
      obtain ⟨r0, hr0, rfl⟩ := List.mem_map.mp hr
      exact .inl ⟨r0, hr0, (row r0).1 ▸ flying, by rw [(row r0).2]⟩
  | close id attempt =>
    have row : ∀ r0 : Receipt,
        (if r0.isFor id attempt then { r0 with flying := false } else r0).flying = true →
          r0.flying = true ∧
            (if r0.isFor id attempt then { r0 with flying := false } else r0).job = r0.job := by
      intro r0
      split <;> simp
    refine charge.next charge.written (fun _ h => .inl h) (fun _ h => .inl h)
      (fun x hx live _ => .inl ⟨x, hx, live, rfl⟩) (fun x hx _ => .inl ⟨x, hx, rfl⟩)
      (fun r hr flying => ?_)
    obtain ⟨r0, hr0, rfl⟩ := List.mem_map.mp hr
    exact .inl ⟨r0, hr0, (row r0 flying).1, by rw [(row r0 flying).2]⟩
  | receiptPrune id attempt =>
    exact charge.next charge.written (fun _ h => .inl h) (fun _ h => .inl h)
      (fun x hx live _ => .inl ⟨x, hx, live, rfl⟩) (fun x hx _ => .inl ⟨x, hx, rfl⟩)
      (fun r hr flying => .inl ⟨r, (List.mem_filter.mp hr).1, flying, rfl⟩)
  | writeOff loc =>
    have le := fun l => chargeAt_filter_le (fun ch => !decide (ch.loc = loc)) l s.ledger
    refine charge.next charge.written (fun _ h => .inl h)
      (fun l c => .inl fun zero => c (Nat.le_zero.mp (zero ▸ le l)))
      (fun x hx live _ => .inl ⟨x, hx, live, rfl⟩)
      (fun x hx c => .inl ⟨x, List.mem_filter.mpr ⟨hx, ?_⟩, rfl⟩)
      (fun r hr flying => .inl ⟨r, hr, flying, rfl⟩)
    have other : x.job.loc ≠ loc := by
      intro named
      exact c (by rw [named]; exact chargeAt_discharge s.ledger loc)
    simp [other]
  | markComplete id marks errors =>
    simp only [apply]
    split <;> first | exact charge | exact charge.still rfl rfl rfl rfl rfl rfl
  | planCreate id candidates orphans now =>
    simp only [apply]
    split <;> first | exact charge | exact charge.still rfl rfl rfl rfl rfl rfl
  | inventoryBegin | inventoryHeartbeat | inventoryScan | inventoryFail | inventoryReap | root
  | markBegin | markFail | acknowledge | planPrune | claimPrune | reap | hold | unhold =>
    exact charge.still rfl rfl rfl rfl rfl rfl

/-- **The ledger is explained in every reachable state.** -/
theorem ChargeInv.reach (reach : Reachable w tm s) : ChargeInv s := by
  have all : Inv w s ∧ QuotaInv w s ∧ ChargeInv s :=
    Star.invariant (step := Step w tm) (inv := fun s => Inv w s ∧ QuotaInv w s ∧ ChargeInv s)
      (fun _ _ inv step =>
        ⟨inv.1.step step, inv.2.1.step step, inv.2.2.step inv.1 inv.2.1 step⟩)
      reach ⟨Inv.initial w, QuotaInv.initial w, ChargeInv.initial⟩
  exact all.2.2

/-- **Every charge is for stored bytes, a deletion in progress, or a
recorded leak.** In every reachable state the committed counter is the
ledger's total, and each location the ledger charges holds an object, or has
an unfinished deletion job, or has a leak record. A charge is never left
behind by a job row that has been pruned. -/
theorem charge_explained (reach : Reachable w tm s) :
    s.used = charged s.ledger ∧ ∀ loc, chargeAt s.ledger loc ≠ 0 → Explained s loc :=
  ⟨(QuotaInv.reach reach).ledger, (ChargeInv.reach reach).charged⟩

end Hub.Cache
