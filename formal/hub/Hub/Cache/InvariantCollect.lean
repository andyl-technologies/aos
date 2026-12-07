import Hub.Cache.InvariantUpload

/-!
# The invariant under collection and deletion

Every step of a marker, a planner, an applier, a deletion worker, the object
store's side of a delete request, and the reaper preserves `Hub.Cache.Inv`.
With `Hub.Cache.InvariantUpload` this gives `Inv.step` and `Inv.reach`: the
invariant holds in every state the pipeline reaches.

The steps with content:

* **Apply** (`Inv.gcApply`) starts deletions. It creates a job only for a
  key no holding ticket guards, so the fence is kept; every job it creates
  is for a key the same transaction condemned; and it turns a presence row from
  `present` to `deleting` with the same identity, which stays true of the
  store.
* **Claim** (`Inv.jobClaim`) puts a request in flight. For an archive, the
  guard that every catalogued sharer's narinfo is `missing` on the placement,
  with `presence_exact` and `accounted`, shows no narinfo naming the archive
  is stored there; the fence shows none can arrive while the request may
  land.
* **Land** (`Inv.land`) removes bytes. It can only happen outside a scan. It
  removes exactly the identity the presence row is `deleting`, so the row
  stays true; it removes an archive only from a placement holding no narinfo
  that names it.
* **Complete** (`Inv.jobComplete`) records the location `missing`, which is
  true because the recorded answer said so and nothing could write the key
  since.
* **Reap** (`Inv.reap`) forgets a tombstone, which is sound for `accounted`
  because the narinfo is confirmed absent on every placement.

Every other step on the job table and the receipts only stops deletions
(`Inv.calm`).

## Theorems

* `Inv.calm`: a step that only moves jobs forward and closes, answers, or
  drops receipts preserves the invariant.
* `Inv.recatalog`: a step that rewrites catalog rows without reviving any
  preserves it.
* `Inv.markComplete`, `Inv.gcApply`, `Inv.jobClaim`, `Inv.jobComplete`,
  `Inv.jobStep`, `Inv.land`, `Inv.respond`, `Inv.close`, `Inv.receiptPrune`,
  `Inv.reap`: each step preserves the invariant.
* `Inv.step`: every step of the protocol preserves the invariant.
* `Inv.reach`: the invariant holds in every reachable state.
* `claimable_live`, `owned_live`, `jobApply_strict`, `condDelete_none`,
  `condDelete_stored`, `truthful_gone`, `catalogued_map`,
  `narinfo_mem_applyKeys`: facts about jobs,
  the store, and the catalog used above.
-/

namespace Hub.Cache

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

/-! ## Facts about jobs and the store -/

/-- A claimable job is unfinished. -/
theorem claimable_live {jtm : Hub.Job.Timing} {now : Nat} {j : DelJob}
    (h : Hub.Job.claimable jtm now j = true) : j.phase.terminal = false := by
  simp only [Hub.Job.claimable, Bool.and_eq_true] at h
  cases hp : j.phase <;> simp [hp, Hub.Job.Phase.terminal] at h ⊢

/-- A job owned under a claim number is unfinished. -/
theorem owned_live {claim : Nat} {j : DelJob} (h : Hub.Job.owned claim j = true) :
    j.phase.terminal = false := by
  simp only [Hub.Job.owned] at h
  cases hp : j.phase <;> simp [hp, Hub.Job.Phase.terminal] at h ⊢

/-- Under the specified policy a step on the job table is `Hub.Job`'s. -/
theorem jobApply_strict (tm : Timing) (jobs : Jobs) (e : JobEvent) :
    jobApply .strict tm jobs e = Hub.Job.apply tm.job jobs e := by
  cases e <;> simp [jobApply, Policy.strict]

/-- A conditional delete leaves an empty location empty. -/
theorem condDelete_none {exact : Bool} {st : Store} {loc l : Loc} {expect : Identity}
    (empty : st l = none) : st.condDelete exact loc expect l = none := by
  cases h : st.condDelete exact loc expect l with
  | none => rfl
  | some i => rw [condDelete_shrinks h] at empty; cases empty

/-- A location occupied after a conditional delete was occupied before. -/
theorem condDelete_stored {exact : Bool} {st : Store} {loc l : Loc} {expect : Identity}
    (stored : st.condDelete exact loc expect l ≠ none) : st l ≠ none :=
  fun empty => stored (condDelete_none empty)

omit [Placements] in
/-- An answer that confirms the object gone is truthful only of an empty
location. -/
theorem truthful_gone {exact : Bool} {found : Option Identity} {expect : Identity}
    {answer : Outcome} (ok : truthful exact found expect answer = true) (gone : answer.gone = true) :
    found = none := by
  cases answer <;> simp [truthful, Outcome.gone] at ok gone <;> exact ok

/-! ## Steps that only stop deletions -/

/-- **A step that starts no deletion preserves the invariant.** Jobs only
move forward; every receipt is an old one for the same request, not flying
unless it was, and with the same answer or an answer that is true of the
store. -/
theorem Inv.calm (inv : Inv w s) {s' : State} (shrink : Shrink s.jobs.jobs s'.jobs.jobs)
    (rows : ∀ r' ∈ s'.receipts, ∃ r ∈ s.receipts, r'.job = r.job ∧ r'.expect = r.expect ∧
      (r'.flying = true → r.flying = true) ∧
      (r'.response = r.response ∨
        ∀ answer, r'.response = some answer → answer.gone = true → s.store r.job.loc = none))
    (tickets : s'.tickets = s.tickets) (objects : s'.objects = s.objects)
    (presence : s'.presence = s.presence) (store : s'.store = s.store)
    (inventory : s'.inventory = s.inventory) (epoch : s'.epoch = s.epoch) : Inv w s' := by
  have quieter : Quieter s.jobs.jobs s.receipts s'.jobs.jobs s'.receipts :=
    Quieter.of_shrink shrink fun r' hr' flying =>
      let ⟨r, hr, job, _, was, _⟩ := rows r' hr'
      .inl ⟨r, hr, was flying, job.symm⟩
  constructor
  · rw [tickets]; exact inv.fence.quieter quieter
  · rw [objects]; exact inv.doomed.quieter quieter fun _ h => h
  · rw [presence]
    intro j' hj' live
    obtain ⟨j, hj, same, payload, wasLive⟩ := shrink j' hj'
    rw [← same, ← payload]
    exact inv.job_presence j hj (wasLive live)
  · rw [presence]
    intro r' hr' flying
    obtain ⟨r, hr, job, expect, was, _⟩ := rows r' hr'
    rw [job, expect]
    exact inv.receipt_presence r hr (was flying)
  · rw [inventory]
    exact fun building k deleting => inv.scan_quiet building k (quieter k deleting)
  · rw [inventory, store]; exact inv.staged_exact
  · rw [inventory, tickets]; exact inv.touched_dirty
  · rw [inventory]; exact inv.attempt_current
  · rw [tickets, presence, store]; exact inv.presence_exact
  · rw [objects, tickets, store]; exact inv.accounted
  · rw [store]
    intro r' hr' flying
    obtain ⟨r, hr, job, _, was, _⟩ := rows r' hr'
    rw [job]
    exact inv.nar_dispatch r hr (was flying)
  · rw [store]; exact inv.served
  · rw [tickets, store]; exact inv.ticket_nar
  · rw [store]
    intro r' hr' gone live
    obtain ⟨r, hr, job, _, _, answer⟩ := rows r' hr'
    rw [job]
    rcases answer with same | fresh
    · refine inv.responded_gone r hr (same ▸ gone) ?_
      obtain ⟨j', hj', id', unfinished⟩ := live
      obtain ⟨j, hj, sameId, _, wasLive⟩ := shrink j' hj'
      exact ⟨j, hj, sameId.trans (id'.trans job), wasLive unfinished⟩
    · obtain ⟨a, isSome, isGone⟩ := gone
      exact fresh a isSome isGone
  · rw [epoch]
    refine ⟨fun j' hj' => ?_, fun r' hr' => ?_⟩
    · obtain ⟨j, hj, same, _⟩ := shrink j' hj'
      rw [← same]
      exact inv.ids_old.1 j hj
    · obtain ⟨r, hr, job, _⟩ := rows r' hr'
      rw [job]
      exact inv.ids_old.2 r hr

/-- A step on the job table that is neither a claim nor a completion
preserves the invariant. -/
theorem Inv.jobStep (inv : Inv w s) {e : JobEvent} (notSubmit : isSubmit e = false)
    (leaks : List Leak) :
    Inv w { s with jobs := jobApply .strict tm s.jobs e, leaks := leaks } :=
  inv.calm (by rw [jobApply_strict]; exact shrink_apply tm.job s.jobs notSubmit)
    (fun r hr => ⟨r, hr, rfl, rfl, fun h => h, .inl rfl⟩) rfl rfl rfl rfl rfl rfl

/-- Recording an answer preserves the invariant: an answer that confirms the
object gone is recorded only when the location is empty. -/
theorem Inv.respond (inv : Inv w s) {id : JobId} {claim : Nat} {answer : Outcome}
    (ok : allowed .strict w tm s (.respond id claim answer) = true) :
    Inv w (apply .strict w tm s (.respond id claim answer)) := by
  simp only [allowed] at ok
  cases found : s.jobs.find id with
  | none => simp [found] at ok
  | some j =>
    simp only [found, Bool.and_eq_true] at ok
    simp only [apply, found]
    cases receipt : findReceipt s.receipts id j.attempt with
    | none => simp [receipt] at ok
    | some r =>
      simp only [receipt, Bool.and_eq_true] at ok
      refine inv.calm (Shrink.refl _) (fun r' hr' => ?_) rfl rfl rfl rfl rfl rfl
      obtain ⟨old, hold, job, _, expect, flying, answered⟩ := respondReceipt_spec hr'
      refine ⟨old, hold, job, expect, fun h => flying ▸ h, ?_⟩
      rcases answered with same | ⟨isAnswer, isFor⟩
      · exact .inl same
      · refine .inr fun a isSome gone => ?_
        have which : old.job = id := by
          simp only [Receipt.isFor, Bool.and_eq_true, decide_eq_true_eq] at isFor
          exact isFor.1
        rw [isAnswer] at isSome
        cases isSome
        rw [which]
        exact truthful_gone ok.2.2 gone

/-- Closing a request preserves the invariant. -/
theorem Inv.close (inv : Inv w s) {id : JobId} {attempt : Nat} :
    Inv w (apply .strict w tm s (.close id attempt)) := by
  simp only [apply]
  refine inv.calm (Shrink.refl _) (fun r' hr' => ?_) rfl rfl rfl rfl rfl rfl
  obtain ⟨old, hold, job, _, expect, answer, flying⟩ := closeReceipt_spec hr'
  exact ⟨old, hold, job, expect, flying, .inl answer⟩

/-- Deleting a receipt preserves the invariant. -/
theorem Inv.receiptPrune (inv : Inv w s) {id : JobId} {attempt : Nat} :
    Inv w (apply .strict w tm s (.receiptPrune id attempt)) := by
  simp only [apply]
  exact inv.calm (Shrink.refl _)
    (fun r hr => ⟨r, (List.mem_filter.mp hr).1, rfl, rfl, fun h => h, .inl rfl⟩)
    rfl rfl rfl rfl rfl rfl

/-! ## Claim, complete, land -/

/-- **Claiming a deletion job preserves the invariant.** The claim puts a
request in flight for a job that was already deleting its key, at a location
already recorded `deleting`. For an archive, no narinfo naming it is stored
on the placement: every catalogued sharer's narinfo is recorded missing there
and that record is true, and a narinfo that is not catalogued is not
stored. -/
theorem Inv.jobClaim (inv : Inv w s) {id : JobId} {worker now : Nat}
    (ok : allowed .strict w tm s (.job (.claim id worker now)) = true) :
    Inv w (apply .strict w tm s (.job (.claim id worker now))) := by
  simp only [allowed, jobAllowed, Policy.strict, Bool.not_true, Bool.false_or] at ok
  cases found : s.jobs.find id with
  | none => simp [found] at ok
  | some j =>
    simp only [found, Bool.and_eq_true] at ok
    obtain ⟨⟨⟨claimable, _⟩, idle⟩, gone⟩ := ok
    simp only [apply, found]
    obtain ⟨hj, hid⟩ := findJob_some found
    have live := claimable_live claimable
    have shrink : Shrink s.jobs.jobs (jobApply .strict tm s.jobs (.claim id worker now)).jobs := by
      rw [jobApply_strict]
      exact shrink_apply tm.job s.jobs rfl
    have deleting : Deleting s.jobs.jobs s.receipts id.loc.key :=
      .inl ⟨j, hj, live, by rw [hid]⟩
    have quieter : Quieter s.jobs.jobs s.receipts
        (jobApply .strict tm s.jobs (.claim id worker now)).jobs
        (openReceipt s.receipts id j.attempt j.payload) :=
      Quieter.of_shrink shrink fun r' hr' flying =>
        match openReceipt_spec hr' with
        | .inl old => .inl ⟨r', old, flying, rfl⟩
        | .inr ⟨job, _⟩ => .inr ⟨j, hj, live, hid.trans job.symm⟩
    have noBuild : s.inventory.building.isSome = false := by
      cases hb : s.inventory.building <;> simp [hb] at idle ⊢
    exact
      { fence := inv.fence.quieter quieter
        doomed := inv.doomed.quieter quieter fun _ h => h
        job_presence := by
          intro j' hj' unfinished
          obtain ⟨j0, hj0, same, payload, wasLive⟩ := shrink j' hj'
          rw [← same, ← payload]
          exact inv.job_presence j0 hj0 (wasLive unfinished)
        receipt_presence := by
          intro r' hr' flying
          rcases openReceipt_spec hr' with old | ⟨job, _, expect, _⟩
          · exact inv.receipt_presence r' old flying
          · rw [job, expect, ← hid]
            exact inv.job_presence j hj live
        scan_quiet := fun building => by
          rw [noBuild] at building
          cases building
        staged_exact := inv.staged_exact
        touched_dirty := inv.touched_dirty
        attempt_current := inv.attempt_current
        presence_exact := inv.presence_exact
        accounted := inv.accounted
        nar_dispatch := by
          intro r' hr' flying h need
          rcases openReceipt_spec hr' with old | ⟨job, _⟩
          · exact inv.nar_dispatch r' old flying h need
          · rw [job] at need ⊢
            have clean : dirtyOn s.tickets (.narinfo h) = false := by
              refine clean_of_not_held fun t ht holds key => ?_
              exact inv.fence t ht holds _ (Ticket.guards_need w key need) deleting
            cases stored : s.store ⟨id.loc.placement, .narinfo h⟩ with
            | none => rfl
            | some i =>
              have known : catalogued s.objects h = true := by
                rcases inv.accounted id.loc.placement h (by simp [stored]) with known | dirty
                · exact known
                · rw [clean] at dirty
                  cases dirty
              simp only [catalogued, List.any_eq_true, decide_eq_true_eq] at known
              obtain ⟨o, ho, hash⟩ := known
              simp only [narinfoGone, List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true',
                decide_eq_false_iff_not, decide_eq_true_eq] at gone
              have missing : s.presence ⟨id.loc.placement, .narinfo h⟩ = .missing := by
                rcases gone o ho with no | yes
                · exact absurd (by rw [hash]; exact need) no
                · exact hash ▸ yes
              have agrees := inv.presence_exact ⟨id.loc.placement, .narinfo h⟩ clean
              rw [missing] at agrees
              exact stored ▸ agrees
        served := inv.served
        ticket_nar := inv.ticket_nar
        responded_gone := by
          intro r' hr' answered unfinished
          have wasLive : ∃ j0 ∈ s.jobs.jobs, j0.id = r'.job ∧ j0.phase.terminal = false := by
            obtain ⟨j', hj', id', stillLive⟩ := unfinished
            obtain ⟨j0, hj0, same, _, was⟩ := shrink j' hj'
            exact ⟨j0, hj0, same.trans id', was stillLive⟩
          rcases openReceipt_spec hr' with old | ⟨job, _, _, answer⟩
          · exact inv.responded_gone r' old answered wasLive
          · rcases answer with none | ⟨old, hold, oldJob, same⟩
            · obtain ⟨a, isSome, _⟩ := answered
              rw [none] at isSome
              cases isSome
            · rw [job, ← oldJob]
              exact inv.responded_gone old hold (same ▸ answered) (by rw [oldJob, ← job]; exact wasLive)
        ids_old := by
          refine ⟨fun j' hj' => ?_, fun r' hr' => ?_⟩
          · obtain ⟨j0, hj0, same, _⟩ := shrink j' hj'
            rw [← same]
            exact inv.ids_old.1 j0 hj0
          · rcases openReceipt_spec hr' with old | ⟨job, _⟩
            · exact inv.ids_old.2 r' old
            · rw [job, ← hid]
              exact inv.ids_old.1 j hj }

/-- **Completing a deletion job preserves the invariant.** The location is
recorded missing, and it is: the recorded answer confirmed it empty, and no
upload could have written the key while the job was unfinished. -/
theorem Inv.jobComplete (inv : Inv w s) {id : JobId} {claim : Nat} {result : Outcome} {now : Nat}
    (ok : allowed .strict w tm s (.job (.complete id claim result now)) = true) :
    Inv w (apply .strict w tm s (.job (.complete id claim result now))) := by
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
      simp only [apply]
      obtain ⟨hj, hid⟩ := findJob_some found
      obtain ⟨hr, rjob, _⟩ := findReceipt_some receipt
      have live := owned_live owned
      have empty : s.store id.loc = none :=
        rjob ▸ inv.responded_gone r hr ⟨result, ok, gone⟩ ⟨j, hj, hid.trans rjob.symm, live⟩
      have shrink : Shrink s.jobs.jobs
          (jobApply .strict tm s.jobs (.complete id claim result now)).jobs := by
        rw [jobApply_strict]
        exact shrink_apply tm.job s.jobs rfl
      have quieter : Quieter s.jobs.jobs s.receipts
          (jobApply .strict tm s.jobs (.complete id claim result now)).jobs s.receipts :=
        Quieter.of_shrink shrink fun r' hr' flying => .inl ⟨r', hr', flying, rfl⟩
      exact
        { fence := inv.fence.quieter quieter
          doomed := inv.doomed.quieter quieter fun _ h => h
          job_presence := by
            intro j' hj' unfinished
            obtain ⟨j0, hj0, same, payload, wasLive⟩ := shrink j' hj'
            dsimp only
            split
            · exact .inr rfl
            · rw [← same, ← payload]
              exact inv.job_presence j0 hj0 (wasLive unfinished)
          receipt_presence := by
            intro r' hr' flying
            dsimp only
            split
            · exact .inr rfl
            · exact inv.receipt_presence r' hr' flying
          scan_quiet := fun building k deleting => inv.scan_quiet building k (quieter k deleting)
          staged_exact := inv.staged_exact
          touched_dirty := inv.touched_dirty
          attempt_current := inv.attempt_current
          presence_exact := by
            intro l clean
            dsimp only
            split
            · next here => rw [here]; exact empty
            · exact inv.presence_exact l clean
          accounted := inv.accounted
          nar_dispatch := inv.nar_dispatch
          served := inv.served
          ticket_nar := inv.ticket_nar
          responded_gone := by
            intro r' hr' answered unfinished
            refine inv.responded_gone r' hr' answered ?_
            obtain ⟨j', hj', id', stillLive⟩ := unfinished
            obtain ⟨j0, hj0, same, _, was⟩ := shrink j' hj'
            exact ⟨j0, hj0, same.trans id', was stillLive⟩
          ids_old := by
            refine ⟨fun j' hj' => ?_, inv.ids_old.2⟩
            obtain ⟨j0, hj0, same, _⟩ := shrink j' hj'
            rw [← same]
            exact inv.ids_old.1 j0 hj0 }

/-- **A delete request landing preserves the invariant.** It lands outside
any scan. It removes at most the identity its location is recorded as
`deleting`. If it removes an archive, no narinfo on that placement names the
archive, and no active narinfo ticket is relying on it. -/
theorem Inv.land (inv : Inv w s) {id : JobId} {attempt : Nat}
    (ok : allowed .strict w tm s (.land id attempt) = true) :
    Inv w (apply .strict w tm s (.land id attempt)) := by
  simp only [allowed] at ok
  cases receipt : findReceipt s.receipts id attempt with
  | none => simp [receipt] at ok
  | some r =>
    simp only [receipt] at ok
    simp only [apply, receipt, Policy.strict]
    obtain ⟨hr, rjob, _⟩ := findReceipt_some receipt
    have deleting : Deleting s.jobs.jobs s.receipts id.loc.key :=
      .inr ⟨r, hr, ok, by rw [rjob]⟩
    exact
      { inv with
        staged_exact := by
          intro b hb
          have building : s.inventory.building.isSome = true := by
            rw [show s.inventory.building = some b from hb]
            rfl
          exact absurd deleting (inv.scan_quiet building _)
        presence_exact := by
          intro l clean
          dsimp only
          by_cases here : l = id.loc
          · subst here
            have agrees := inv.presence_exact id.loc clean
            rw [condDelete_exact]
            rcases rjob ▸ inv.receipt_presence r hr ok with marked | missing
            · rw [marked] at agrees ⊢
              rcases agrees with empty | named
              · simp [empty, Agrees]
              · simp [named, Agrees]
            · rw [missing] at agrees ⊢
              simp [show s.store id.loc = none from agrees, Agrees]
          · rw [condDelete_other _ _ _ here]
            exact inv.presence_exact l clean
        accounted := fun p h stored => inv.accounted p h (condDelete_stored stored)
        nar_dispatch := fun r' hr' flying h need =>
          condDelete_none (inv.nar_dispatch r' hr' flying h need)
        served := by
          intro p h stored d need
          have was := inv.served p h (condDelete_stored stored) d need
          dsimp only
          by_cases here : (⟨p, d⟩ : Loc) = id.loc
          · have empty := inv.nar_dispatch r hr ok h (by rw [rjob, ← here]; exact need)
            rw [rjob, ← here] at empty
            exact absurd (condDelete_none empty) stored
          · rw [condDelete_other _ _ _ here]
            exact was
        ticket_nar := by
          intro t ht act h key d need
          dsimp only
          by_cases here : (⟨t.placement, d⟩ : Loc) = id.loc
          · refine absurd deleting ?_
            rw [← here]
            exact inv.fence t ht (by simp [Ticket.holds, act]) _ (Ticket.guards_need w key need)
          · rw [condDelete_other _ _ _ here]
            exact inv.ticket_nar t ht act h key d need
        responded_gone := fun r' hr' answered unfinished =>
          condDelete_none (inv.responded_gone r' hr' answered unfinished) }

/-! ## Mark, apply, reap -/

/-- **Rewriting catalog rows without reviving any preserves the invariant**,
provided no stored narinfo drops out of the catalog. -/
theorem Inv.recatalog (inv : Inv w s) {s' : State}
    (rows : ∀ o' ∈ s'.objects, ∃ o ∈ s.objects, o.hash = o'.hash ∧
      (o.active = false → o'.active = false))
    (kept : ∀ p h, s.store ⟨p, .narinfo h⟩ ≠ none → catalogued s.objects h = true →
      catalogued s'.objects h = true)
    (tickets : s'.tickets = s.tickets) (jobs : s'.jobs = s.jobs)
    (receipts : s'.receipts = s.receipts) (presence : s'.presence = s.presence)
    (store : s'.store = s.store) (inventory : s'.inventory = s.inventory)
    (epoch : s.epoch ≤ s'.epoch) : Inv w s' := by
  constructor
  · rw [tickets, jobs, receipts]; exact inv.fence
  · rw [jobs, receipts]
    exact inv.doomed.quieter (Quieter.refl _ _) (Condemned.of_rows rows)
  · rw [presence, jobs]; exact inv.job_presence
  · rw [presence, receipts]; exact inv.receipt_presence
  · rw [inventory, jobs, receipts]; exact inv.scan_quiet
  · rw [inventory, store]; exact inv.staged_exact
  · rw [inventory, tickets]; exact inv.touched_dirty
  · rw [inventory]; exact inv.attempt_current
  · rw [tickets, presence, store]; exact inv.presence_exact
  · rw [tickets, store]
    intro p h stored
    rcases inv.accounted p h stored with known | dirty
    · exact .inl (kept p h stored known)
    · exact .inr dirty
  · rw [receipts, store]; exact inv.nar_dispatch
  · rw [store]; exact inv.served
  · rw [tickets, store]; exact inv.ticket_nar
  · rw [jobs, receipts, store]; exact inv.responded_gone
  · rw [jobs, receipts]
    exact ⟨fun j hj => Nat.lt_of_lt_of_le (inv.ids_old.1 j hj) epoch,
      fun r hr => Nat.lt_of_lt_of_le (inv.ids_old.2 r hr) epoch⟩

omit [Placements] in
/-- Mapping catalog rows keeps a hash catalogued when the map keeps
hashes. -/
theorem catalogued_map {objects : List Obj} {f : Obj → Obj} (hash : ∀ o, (f o).hash = o.hash)
    {h : Hash} (was : catalogued objects h = true) : catalogued (objects.map f) h = true := by
  simp only [catalogued, List.any_eq_true, decide_eq_true_eq, List.mem_map] at was ⊢
  obtain ⟨o, ho, rfl⟩ := was
  exact ⟨f o, ⟨o, ho, rfl⟩, hash o⟩

/-- Completing a mark generation preserves the invariant: stamping changes
neither which objects exist nor which are active. -/
theorem Inv.markComplete (inv : Inv w s) {id : Nat} {marks errors : List Hash} :
    Inv w (apply .strict w tm s (.markComplete id marks errors)) := by
  simp only [apply]
  cases found : s.marking.find? fun g => decide (g.id = id) with
  | none => exact inv
  | some g =>
    dsimp only
    refine inv.recatalog (fun o' ho' => ?_) (fun p h _ known => ?_) rfl rfl rfl rfl rfl rfl
      (Nat.le_refl _)
    · dsimp only at ho'
      split at ho'
      · obtain ⟨o, ho, rfl⟩ := List.mem_map.mp ho'
        exact ⟨o, ho, by simp, fun dead => by simp [dead]⟩
      · exact ⟨o', ho', rfl, fun dead => dead⟩
    · dsimp only
      split
      · exact catalogued_map (stamp_hash _ _) known
      · exact known

omit [Placements] in
/-- A narinfo key among the keys of an apply is the narinfo of a store path
the apply tombstones. -/
theorem narinfo_mem_applyKeys {objects : List Obj} {hashes : List Hash} {orphans : List NarId}
    {h : Hash} (mem : Key.narinfo h ∈ applyKeys w objects hashes orphans) : h ∈ hashes := by
  simp only [applyKeys, List.mem_append, List.mem_map] at mem
  rcases mem with ⟨x, hx, same⟩ | ⟨n, _, impossible⟩
  · cases same
    exact hx
  · cases impossible

/-- **Applying a plan preserves the invariant.** A job is created only for a
key no holding ticket guards, so the fence is kept; every job created is for
a key this transaction condemned; each location's row goes from `present` to
`deleting` with the same identity. -/
theorem Inv.gcApply (inv : Inv w s) {plan now : Nat}
    (ok : allowed .strict w tm s (.gcApply plan now) = true) :
    Inv w (apply .strict w tm s (.gcApply plan now)) := by
  simp only [allowed] at ok
  cases found : findPlan s.plans plan with
  | none => simp [found] at ok
  | some p =>
    cases head : s.mark with
    | none => simp [found, head] at ok
    | some m =>
      simp only [found, head, Policy.strict, Bool.not_true, Bool.false_or, Bool.and_eq_true,
        Bool.not_eq_true'] at ok
      obtain ⟨⟨⟨⟨_, idle⟩, _⟩, _⟩, _⟩ := ok
      simp only [apply, found]
      have noBuild : s.inventory.building.isSome = false := by
        cases hb : s.inventory.building <;> simp [hb] at idle ⊢
      have rows : ∀ o' ∈ s.objects.map (tombstone (applied .strict w s p) now),
          ∃ o ∈ s.objects, o.hash = o'.hash ∧ (o.active = false → o'.active = false) := by
        intro o' ho'
        obtain ⟨o, ho, rfl⟩ := List.mem_map.mp ho'
        exact ⟨o, ho, by simp, tombstone_dead⟩
      have spec : ∀ j ∈ applyJobs .strict w s p now,
          j.id.epoch = s.epoch ∧ j.phase.terminal = false ∧
            s.presence j.id.loc = .present j.payload ∧
            holdsOn w s.tickets j.id.loc.key = false ∧
            Condemned w (s.objects.map (tombstone (applied .strict w s p) now)) j.id.loc.key := by
        intro j hj
        obtain ⟨epoch, live, seen, listed, free, dead⟩ := keyJobs_spec hj
        refine ⟨epoch, live, seen, by simpa [Policy.strict] using free, ?_⟩
        cases key : j.id.loc.key with
        | narinfo h =>
          rw [key] at listed
          intro o' ho' hash
          obtain ⟨o, _, rfl⟩ := List.mem_map.mp ho'
          exact tombstone_listed (by
            rw [tombstone_hash] at hash
            rw [hash]
            exact narinfo_mem_applyKeys listed)
        | nar n =>
          intro o' ho' share
          exact dead o' ho' (by rw [key, ← share]; exact nar_mem_needs w o'.hash)
      have seen := fun j hj => (spec j hj).2.2.1
      exact
        { fence := by
            intro t ht holds k guards
            rintro (⟨j, hj, live, key⟩ | flying)
            · rcases List.mem_append.mp hj with old | new
              · exact inv.fence t ht holds k guards (.inl ⟨j, old, live, key⟩)
              · have clear := (spec j new).2.2.2.1
                simp only [holdsOn, List.any_eq_false, Bool.and_eq_true, not_and,
                  Bool.not_eq_true] at clear
                rw [← key, clear t ht holds] at guards
                cases guards
            · exact inv.fence t ht holds k guards (.inr flying)
          doomed := by
            rintro k (⟨j, hj, live, key⟩ | flying)
            · rcases List.mem_append.mp hj with old | new
              · exact Condemned.of_rows rows k (inv.doomed k (.inl ⟨j, old, live, key⟩))
              · exact key ▸ (spec j new).2.2.2.2
            · exact Condemned.of_rows rows k (inv.doomed k (.inr flying))
          job_presence := by
            intro j hj live
            rcases List.mem_append.mp hj with old | new
            · rcases markDeleting_cases seen j.id.loc with same | ⟨i, was, _⟩
              · dsimp only
                rw [same]
                exact inv.job_presence j old live
              · rcases inv.job_presence j old live with h | h <;> rw [h] at was <;> cases was
            · exact .inl (markDeleting_row seen new)
          receipt_presence := by
            intro r hr flying
            rcases markDeleting_cases seen r.job.loc with same | ⟨i, was, _⟩
            · dsimp only
              rw [same]
              exact inv.receipt_presence r hr flying
            · rcases inv.receipt_presence r hr flying with h | h <;> rw [h] at was <;> cases was
          scan_quiet := fun building => by
            rw [noBuild] at building
            cases building
          staged_exact := inv.staged_exact
          touched_dirty := inv.touched_dirty
          attempt_current := inv.attempt_current
          presence_exact := by
            intro l clean
            have agrees := inv.presence_exact l clean
            rcases markDeleting_cases seen l with same | ⟨i, was, now⟩
            · dsimp only
              rw [same]
              exact agrees
            · dsimp only
              rw [now]
              rw [was] at agrees
              exact .inr agrees
          accounted := fun p h stored =>
            (inv.accounted p h stored).imp_left (catalogued_map (tombstone_hash _ _))
          nar_dispatch := inv.nar_dispatch
          served := inv.served
          ticket_nar := inv.ticket_nar
          responded_gone := by
            intro r hr answered unfinished
            refine inv.responded_gone r hr answered ?_
            obtain ⟨j, hj, same, live⟩ := unfinished
            rcases List.mem_append.mp hj with old | new
            · exact ⟨j, old, same, live⟩
            · have fresh := (spec j new).1
              have stale := inv.ids_old.2 r hr
              rw [← same, fresh] at stale
              exact absurd stale (Nat.lt_irrefl _)
          ids_old := by
            refine ⟨fun j hj => ?_, fun r hr => Nat.lt_succ_of_lt (inv.ids_old.2 r hr)⟩
            rcases List.mem_append.mp hj with old | new
            · exact Nat.lt_succ_of_lt (inv.ids_old.1 j old)
            · rw [(spec j new).1]
              exact Nat.lt_succ_self _ }

/-- **Reaping a tombstone preserves the invariant.** The catalog forgets the
object only when its narinfo is recorded missing on every placement and no
ticket may have changed that key, so no stored narinfo is left
uncatalogued. -/
theorem Inv.reap (inv : Inv w s) {hash now : Nat}
    (ok : allowed .strict w tm s (.reap hash now) = true) :
    Inv w (apply .strict w tm s (.reap hash now)) := by
  simp only [allowed, Bool.and_eq_true, Bool.not_eq_true'] at ok
  obtain ⟨⟨⟨⟨⟨⟨_, missing⟩, free⟩, _⟩, _⟩, _⟩, _⟩ := ok
  simp only [apply]
  refine inv.recatalog (fun o' ho' => ⟨o', (List.mem_filter.mp ho').1, rfl, fun dead => dead⟩)
    (fun p h stored known => ?_) rfl rfl rfl rfl rfl rfl (Nat.le_succ _)
  by_cases same : h = hash
  · subst same
    have clean : dirtyOn s.tickets (.narinfo h) = false := by
      refine clean_of_not_held fun t ht holds key => ?_
      simp only [holdsOn, List.any_eq_false, Bool.and_eq_true, not_and, Bool.not_eq_true] at free
      have guards := Ticket.guards_self w t
      rw [key, free t ht holds] at guards
      cases guards
    have agrees := inv.presence_exact ⟨p, .narinfo h⟩ clean
    simp only [List.all_eq_true, decide_eq_true_eq] at missing
    rw [missing p (Placement.mem_all p)] at agrees
    exact absurd agrees stored
  · simp only [catalogued, List.any_eq_true, decide_eq_true_eq, List.mem_filter,
      Bool.not_eq_true', decide_eq_false_iff_not] at known ⊢
    obtain ⟨o, ho, rfl⟩ := known
    exact ⟨o, ⟨ho, same⟩, rfl⟩

/-! ## Every step -/

/-- **Every step of the protocol preserves the invariant.** -/
theorem Inv.step {t : State} (inv : Inv w s) (step : Step w tm s t) : Inv w t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | ticketBegin id key placement size now => exact inv.ticketBegin ok
  | upload id etag => exact inv.upload ok
  | ticketComplete id now => exact inv.ticketComplete ok
  | ticketRecover id now => exact inv.ticketRecover ok
  | ticketAbort id now => exact inv.ticketAbort ok
  | ticketPrune id now => exact inv.ticketPrune
  | inventoryBegin now => exact inv.inventoryBegin ok
  | inventoryHeartbeat token now => exact inv.inventoryHeartbeat
  | inventoryScan token placement => exact inv.inventoryScan
  | inventoryPublish token now => exact inv.inventoryPublish ok
  | inventoryFail token => exact inv.inventoryEnd
  | inventoryReap now => exact inv.inventoryEnd
  | root e =>
    refine inv.frame rfl rfl rfl rfl rfl rfl rfl ?_
    simp only [apply]
    split <;> omega
  | markBegin id now => exact inv.frame rfl rfl rfl rfl rfl rfl rfl (Nat.le_refl _)
  | markComplete id marks errors => exact inv.markComplete
  | markFail id => exact inv.frame rfl rfl rfl rfl rfl rfl rfl (Nat.le_refl _)
  | planCreate id candidates orphans now =>
    simp only [apply]
    split
    · exact inv.frame rfl rfl rfl rfl rfl rfl rfl (Nat.le_refl _)
    · exact inv
  | acknowledge plan now => exact inv.frame rfl rfl rfl rfl rfl rfl rfl (Nat.le_succ _)
  | gcApply plan now => exact inv.gcApply ok
  | planPrune id now => exact inv.frame rfl rfl rfl rfl rfl rfl rfl (Nat.le_refl _)
  | claimPrune epoch => exact inv.frame rfl rfl rfl rfl rfl rfl rfl (Nat.le_refl _)
  | job e =>
    cases e with
    | submit id payload needs => simp [allowed, jobAllowed] at ok
    | claim id worker now => exact inv.jobClaim ok
    | complete id claim result now => exact inv.jobComplete ok
    | release id => exact inv.jobStep rfl _
    | heartbeat id claim now => exact inv.jobStep rfl _
    | fail id claim now => exact inv.jobStep rfl _
    | lapse id now => exact inv.jobStep rfl _
    | cascade id now => exact inv.jobStep rfl _
    | abandon id now => exact inv.jobStep rfl _
    | prune id now => exact inv.jobStep rfl _
    | crash worker => exact inv.jobStep rfl _
  | land id attempt => exact inv.land ok
  | respond id claim answer => exact inv.respond ok
  | close id attempt => exact inv.close
  | receiptPrune id attempt => exact inv.receiptPrune
  | reap hash now => exact inv.reap ok
  | writeOff loc => exact inv.frame rfl rfl rfl rfl rfl rfl rfl (Nat.le_refl _)
  | hold bytes => exact inv.frame rfl rfl rfl rfl rfl rfl rfl (Nat.le_refl _)
  | unhold bytes => exact inv.frame rfl rfl rfl rfl rfl rfl rfl (Nat.le_refl _)

/-- **The invariant holds in every reachable state**, under every
interleaving of uploaders, root changes, scanners, markers, planners,
appliers, deletion workers, the reaper, and delete requests landing late,
and for every clock reading any of them uses. -/
theorem Inv.reach (reach : Reachable w tm s) : Inv w s :=
  Star.invariant (step := Step w tm) (inv := Inv w) (fun _ _ inv step => inv.step step) reach
    (Inv.initial w)

end Hub.Cache
