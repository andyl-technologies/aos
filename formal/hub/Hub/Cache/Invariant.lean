import Hub.Cache.Protocol

/-!
# The cache pipeline: the invariant

What holds of every state the pipeline reaches, stated as one structure with
named fields. This module defines the fields and proves the facts about them
that do not depend on a particular step. `Hub.Cache.InvariantUpload` and
`Hub.Cache.InvariantCollect` prove that every step preserves the invariant,
and `Hub.Cache.Safety` draws the conclusions.

## The fields, and what each is for

The conclusion wanted is about bytes: a delete request that lands never
removes an object that is live or that an upload is still fencing, and never
leaves a narinfo without its archive. Each field is one link of that
argument.

* `fence`: a holding ticket's keys are not being deleted. No unfinished job
  and no request in flight names a key that an active or uncovered ticket
  guards. This is the mutual exclusion of upload and collection.
* `doomed`: a key that is being deleted is condemned: a narinfo key's object
  is tombstoned, and every catalogued store path sharing a NAR key's archive
  is tombstoned. Nothing reactivates an object while a job or request on it
  is outstanding.
* `job_presence`, `receipt_presence`: the location of an unfinished job, and
  of a request in flight, is recorded `deleting` with exactly the identity
  the job and the request name, or already `missing`.
* `scan_quiet`: while an inventory is building, no job is unfinished and no
  request is in flight, so nothing is deleted under a scan.
* `staged_exact`, `touched_dirty`, `attempt_current`: what a scan observed
  is what is stored, except under keys written since the scan began, and
  every such key has a ticket this attempt will not cover.
* `presence_exact`: a presence row is true of the store, unless a ticket may
  have changed the key since it was last inventoried.
* `accounted`: a stored narinfo is in the catalog or under such a ticket.
  Bytes arrive only through tickets, and inventory catalogues what tickets
  wrote.
* `nar_dispatch`: while a delete request for an archive may land on a
  placement, no narinfo naming that archive is stored there.
* `served`: a stored narinfo's archive is stored on the same placement.
* `ticket_nar`: an active narinfo ticket's archive is on its placement.
* `responded_gone`: once a request's answer confirms the object gone, the
  location stays empty for as long as its job is unfinished.
* `ids_old`: every job and receipt was created at an earlier epoch.

## Theorems

* `not_deleting`, `none_deleting`: the executable tests the guards use imply
  that a key is not being deleted.
* `Quieter.refl`, `Quieter.of_shrink`: steps on the job table only ever stop
  deletions; they never start one.
* `Fence.quieter`, `Doomed.quieter`: the fence and the condemnation survive
  any step that starts no deletion.
* `Fence.tickets`: the fence survives any step after which no new ticket
  holds.
* `Ticket.dirty_guard`: a ticket that may have changed a key holds and
  guards that key.
* `Inv.initial`: the empty cache satisfies the invariant.
* `all_terminal`, `all_closed`, `Condemned.of_rows`, `clean_of_not_held`,
  `findTicket_some`, `findJob_some`, `findReceipt_some`: small facts the
  preservation proofs share.
-/

namespace Hub.Cache

variable [Placements]

/-! ## Being deleted -/

/-- A key is being deleted: an unfinished job clears a location with it, or
a request naming such a location may still land. -/
def Deleting (jobs : List DelJob) (receipts : List Receipt) (k : Key) : Prop :=
  (∃ j ∈ jobs, j.phase.terminal = false ∧ j.id.loc.key = k) ∨
    ∃ r ∈ receipts, r.flying = true ∧ r.job.loc.key = k

/-- What it means for a key to be condemned by the catalog: its object, or
every catalogued store path sharing its archive, is tombstoned. -/
def Condemned (w : World) (objects : List Obj) : Key → Prop
  | .narinfo h => ∀ o ∈ objects, o.hash = h → o.active = false
  | .nar n => ∀ o ∈ objects, w.narOf o.hash = n → o.active = false

/-- The second job table and receipts are deleting no key the first were
not. -/
def Quieter (jobs : List DelJob) (receipts : List Receipt) (jobs' : List DelJob)
    (receipts' : List Receipt) : Prop :=
  ∀ k, Deleting jobs' receipts' k → Deleting jobs receipts k

/-- The guard's two tests imply the key is not being deleted. -/
theorem not_deleting {jobs : List DelJob} {receipts : List Receipt} {k : Key}
    (noJob : liveOn jobs k = false) (noRequest : flyingOn receipts k = false) :
    ¬ Deleting jobs receipts k := by
  simp only [liveOn, List.any_eq_false, Bool.and_eq_true, decide_eq_true_eq, not_and,
    DelJob.live, Bool.not_eq_true'] at noJob
  simp only [flyingOn, List.any_eq_false, Bool.and_eq_true, decide_eq_true_eq, not_and]
    at noRequest
  rintro (⟨j, hj, live, key⟩ | ⟨r, hr, flying, key⟩)
  · exact noJob j hj live key
  · exact noRequest r hr flying key

/-- With no unfinished job and no request in flight, no key is being
deleted. -/
theorem none_deleting {jobs : List DelJob} {receipts : List Receipt}
    (noJob : anyLive jobs = false) (noRequest : anyFlying receipts = false) (k : Key) :
    ¬ Deleting jobs receipts k := by
  simp only [anyLive, List.any_eq_false, DelJob.live, Bool.not_eq_true', Bool.not_eq_false]
    at noJob
  simp only [anyFlying, List.any_eq_false, Bool.not_eq_true] at noRequest
  rintro (⟨j, hj, live, _⟩ | ⟨r, hr, flying, _⟩)
  · rw [noJob j hj] at live
    cases live
  · rw [noRequest r hr] at flying
    cases flying

/-- With no unfinished job, every job is finished. -/
theorem all_terminal {jobs : List DelJob} (noJob : anyLive jobs = false) :
    ∀ j ∈ jobs, j.phase.terminal = true := by
  simpa [anyLive, DelJob.live] using noJob

/-- With no request in flight, every receipt is closed. -/
theorem all_closed {receipts : List Receipt} (noRequest : anyFlying receipts = false) :
    ∀ r ∈ receipts, r.flying = false := by
  simpa [anyFlying] using noRequest

/-- Nothing changed, nothing started. -/
theorem Quieter.refl (jobs : List DelJob) (receipts : List Receipt) :
    Quieter jobs receipts jobs receipts :=
  fun _ h => h

/-- A step that only moves jobs forward, and whose every flying receipt was
flying before or belongs to a job that was unfinished before, starts no
deletion. -/
theorem Quieter.of_shrink {jobs jobs' : List DelJob} {receipts receipts' : List Receipt}
    (shrink : Shrink jobs jobs')
    (calm : ∀ r' ∈ receipts', r'.flying = true →
      (∃ r ∈ receipts, r.flying = true ∧ r.job = r'.job) ∨
        ∃ j ∈ jobs, j.phase.terminal = false ∧ j.id = r'.job) :
    Quieter jobs receipts jobs' receipts' := by
  rintro k (⟨j', hj', live, key⟩ | ⟨r', hr', flying, key⟩)
  · obtain ⟨j, hj, same, _, wasLive⟩ := shrink j' hj'
    exact .inl ⟨j, hj, wasLive live, by rw [same]; exact key⟩
  · rcases calm r' hr' flying with ⟨r, hr, f, same⟩ | ⟨j, hj, live, same⟩
    · exact .inr ⟨r, hr, f, by rw [same]; exact key⟩
    · exact .inl ⟨j, hj, live, by rw [same]; exact key⟩

/-! ## The fields -/

/-- A holding ticket's keys are not being deleted. -/
def Fence (w : World) (tickets : List Ticket) (jobs : List DelJob) (receipts : List Receipt) :
    Prop :=
  ∀ t ∈ tickets, t.holds = true → ∀ k, t.guards w k = true → ¬ Deleting jobs receipts k

/-- A key that is being deleted is condemned. -/
def Doomed (w : World) (objects : List Obj) (jobs : List DelJob) (receipts : List Receipt) :
    Prop :=
  ∀ k, Deleting jobs receipts k → Condemned w objects k

/-- An unfinished job's location is recorded `deleting` with the job's
payload, or already `missing`. -/
def JobPresence (presence : Loc → Pres) (jobs : List DelJob) : Prop :=
  ∀ j ∈ jobs, j.phase.terminal = false →
    presence j.id.loc = .deleting j.payload ∨ presence j.id.loc = .missing

/-- A flying request's location is recorded `deleting` with the identity the
request names, or already `missing`. -/
def ReceiptPresence (presence : Loc → Pres) (receipts : List Receipt) : Prop :=
  ∀ r ∈ receipts, r.flying = true →
    presence r.job.loc = .deleting r.expect ∨ presence r.job.loc = .missing

/-- While an inventory is building nothing is being deleted. -/
def ScanQuiet (inventory : Inventory) (jobs : List DelJob) (receipts : List Receipt) : Prop :=
  inventory.building.isSome = true → ∀ k, ¬ Deleting jobs receipts k

/-- A scan's observation of a key not written since is what is stored. -/
def StagedExact (inventory : Inventory) (store : Store) : Prop :=
  ∀ b, inventory.building = some b → ∀ p ∈ b.scanned, ∀ k, k ∉ b.touched →
    b.staged ⟨p, k⟩ = store ⟨p, k⟩

/-- Every key written since the scan began has a ticket that may have
changed it and that this attempt does not cover. -/
def TouchedDirty (inventory : Inventory) (tickets : List Ticket) : Prop :=
  ∀ b, inventory.building = some b → ∀ k ∈ b.touched,
    ∃ t ∈ tickets, t.key = k ∧ t.dirty = true ∧ t.coverable b.attempt = false

/-- The building attempt is the newest one begun. -/
def AttemptCurrent (inventory : Inventory) : Prop :=
  ∀ b, inventory.building = some b → b.attempt = inventory.begun

/-- A presence row is true of the store unless a ticket may have changed the
key. -/
def PresenceExact (tickets : List Ticket) (presence : Loc → Pres) (store : Store) : Prop :=
  ∀ l, dirtyOn tickets l.key = false → Agrees (presence l) (store l)

/-- A stored narinfo is catalogued or under a ticket that may have written
it. -/
def Accounted (objects : List Obj) (tickets : List Ticket) (store : Store) : Prop :=
  ∀ p h, store ⟨p, .narinfo h⟩ ≠ none →
    catalogued objects h = true ∨ dirtyOn tickets (.narinfo h) = true

/-- While a delete request for an archive may land on a placement, no
narinfo naming that archive is stored there. -/
def NarDispatch (w : World) (receipts : List Receipt) (store : Store) : Prop :=
  ∀ r ∈ receipts, r.flying = true → ∀ h, r.job.loc.key ∈ needs w h →
    store ⟨r.job.loc.placement, .narinfo h⟩ = none

/-- A stored narinfo's archive is stored on the same placement. -/
def Served (w : World) (store : Store) : Prop :=
  ∀ p h, store ⟨p, .narinfo h⟩ ≠ none → ∀ d ∈ needs w h, store ⟨p, d⟩ ≠ none

/-- An active narinfo ticket's archive is stored on its placement. -/
def TicketNar (w : World) (tickets : List Ticket) (store : Store) : Prop :=
  ∀ t ∈ tickets, t.active = true → ∀ h, t.key = .narinfo h →
    ∀ d ∈ needs w h, store ⟨t.placement, d⟩ ≠ none

/-- A location whose request was answered "gone" is empty while its job is
unfinished. -/
def RespondedGone (jobs : List DelJob) (receipts : List Receipt) (store : Store) : Prop :=
  ∀ r ∈ receipts, (∃ answer, r.response = some answer ∧ answer.gone = true) →
    (∃ j ∈ jobs, j.id = r.job ∧ j.phase.terminal = false) → store r.job.loc = none

/-- Every job and receipt was created at an earlier epoch. -/
def IdsOld (epoch : Nat) (jobs : List DelJob) (receipts : List Receipt) : Prop :=
  (∀ j ∈ jobs, j.id.epoch < epoch) ∧ ∀ r ∈ receipts, r.job.epoch < epoch

/-- What holds in every reachable state. -/
structure Inv (w : World) (s : State) : Prop where
  /-- A holding ticket's keys are not being deleted. -/
  fence : Fence w s.tickets s.jobs.jobs s.receipts
  /-- A key that is being deleted is condemned. -/
  doomed : Doomed w s.objects s.jobs.jobs s.receipts
  /-- An unfinished job's location is `deleting` its payload, or `missing`. -/
  job_presence : JobPresence s.presence s.jobs.jobs
  /-- A flying request's location is `deleting` its identity, or `missing`. -/
  receipt_presence : ReceiptPresence s.presence s.receipts
  /-- While an inventory is building nothing is being deleted. -/
  scan_quiet : ScanQuiet s.inventory s.jobs.jobs s.receipts
  /-- A scan's observation of an unwritten key is what is stored. -/
  staged_exact : StagedExact s.inventory s.store
  /-- A key written since the scan began has an uncovered ticket. -/
  touched_dirty : TouchedDirty s.inventory s.tickets
  /-- The building attempt is the newest one begun. -/
  attempt_current : AttemptCurrent s.inventory
  /-- A presence row of an untouched key is true of the store. -/
  presence_exact : PresenceExact s.tickets s.presence s.store
  /-- A stored narinfo is catalogued or under a ticket. -/
  accounted : Accounted s.objects s.tickets s.store
  /-- No narinfo names an archive whose deletion may land. -/
  nar_dispatch : NarDispatch w s.receipts s.store
  /-- A stored narinfo's archive is stored on the same placement. -/
  served : Served w s.store
  /-- An active narinfo ticket's archive is stored on its placement. -/
  ticket_nar : TicketNar w s.tickets s.store
  /-- A location answered "gone" stays empty while its job is unfinished. -/
  responded_gone : RespondedGone s.jobs.jobs s.receipts s.store
  /-- Every job and receipt was created at an earlier epoch. -/
  ids_old : IdsOld s.epoch s.jobs.jobs s.receipts

/-! ## Facts about the fields -/

variable {w : World}

/-- The fence survives a step that starts no deletion. -/
theorem Fence.quieter {tickets : List Ticket} {jobs jobs' : List DelJob}
    {receipts receipts' : List Receipt} (fence : Fence w tickets jobs receipts)
    (quieter : Quieter jobs receipts jobs' receipts') : Fence w tickets jobs' receipts' :=
  fun t ht holds k guards deleting => fence t ht holds k guards (quieter k deleting)

/-- The fence survives a step after which every holding ticket was a holding
ticket guarding at least the same keys. -/
theorem Fence.tickets {tickets tickets' : List Ticket} {jobs : List DelJob}
    {receipts : List Receipt} (fence : Fence w tickets jobs receipts)
    (older : ∀ t' ∈ tickets', t'.holds = true →
      ∃ t ∈ tickets, t.holds = true ∧ t.key = t'.key) :
    Fence w tickets' jobs receipts := by
  intro t' ht' holds k guards
  obtain ⟨t, ht, held, key⟩ := older t' ht' holds
  exact fence t ht held k (by simpa [Ticket.guards, key] using guards)

/-- The condemnation survives a step that starts no deletion and revives
nothing. -/
theorem Doomed.quieter {objects objects' : List Obj} {jobs jobs' : List DelJob}
    {receipts receipts' : List Receipt} (doomed : Doomed w objects jobs receipts)
    (quieter : Quieter jobs receipts jobs' receipts')
    (dead : ∀ k, Condemned w objects k → Condemned w objects' k) :
    Doomed w objects' jobs' receipts' :=
  fun k deleting => dead k (doomed k (quieter k deleting))

omit [Placements] in
/-- A catalog whose every row comes from an old row with the same hash, and
is tombstoned if that row was, condemns every key the old catalog did. -/
theorem Condemned.of_rows {objects objects' : List Obj}
    (rows : ∀ o' ∈ objects', ∃ o ∈ objects, o.hash = o'.hash ∧ (o.active = false → o'.active = false))
    (k : Key) (was : Condemned w objects k) : Condemned w objects' k := by
  cases k with
  | narinfo h =>
    intro o' ho' hash
    obtain ⟨o, ho, same, dead⟩ := rows o' ho'
    exact dead (was o ho (same.trans hash))
  | nar n =>
    intro o' ho' share
    obtain ⟨o, ho, same, dead⟩ := rows o' ho'
    exact dead (was o ho (by rw [same]; exact share))

/-- A ticket that may have changed a key holds and guards that key. -/
theorem Ticket.dirty_guard {tickets : List Ticket} {k : Key} (dirty : dirtyOn tickets k = true) :
    ∃ t ∈ tickets, t.holds = true ∧ t.key = k := by
  simp only [dirtyOn, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq] at dirty
  obtain ⟨t, ht, key, d⟩ := dirty
  exact ⟨t, ht, Ticket.dirty_holds d, key⟩

/-- A key no holding ticket guards has not been changed by a ticket. -/
theorem clean_of_not_held {tickets : List Ticket} {k : Key}
    (free : ∀ t ∈ tickets, t.holds = true → t.key ≠ k) : dirtyOn tickets k = false := by
  cases h : dirtyOn tickets k
  · rfl
  · obtain ⟨t, ht, holds, key⟩ := Ticket.dirty_guard h
    exact absurd key (free t ht holds)

/-- The first ticket with an identity is a ticket with that identity. -/
theorem findTicket_some {tickets : List Ticket} {id : Nat} {t : Ticket}
    (found : findTicket tickets id = some t) : t ∈ tickets ∧ t.id = id :=
  ⟨List.mem_of_find?_eq_some found, by simpa using List.find?_some found⟩

/-- The first job with an identity is a job with that identity. -/
theorem findJob_some {jobs : Jobs} {id : JobId} {j : DelJob} (found : jobs.find id = some j) :
    j ∈ jobs.jobs ∧ j.id = id :=
  ⟨List.mem_of_find?_eq_some found, by simpa using List.find?_some found⟩

/-- The first receipt of a request is a receipt of that request. -/
theorem findReceipt_some {receipts : List Receipt} {id : JobId} {attempt : Nat} {r : Receipt}
    (found : findReceipt receipts id attempt = some r) :
    r ∈ receipts ∧ r.job = id ∧ r.attempt = attempt := by
  have isFor := List.find?_some found
  simp only [Receipt.isFor, Bool.and_eq_true, decide_eq_true_eq] at isFor
  exact ⟨List.mem_of_find?_eq_some found, isFor.1, isFor.2⟩

/-- The empty cache satisfies the invariant. -/
theorem Inv.initial (w : World) : Inv w State.initial :=
  { fence := fun _ h => nomatch h
    doomed := by
      rintro k (⟨_, h, _⟩ | ⟨_, h, _⟩) <;> exact nomatch h
    job_presence := fun _ h => nomatch h
    receipt_presence := fun _ h => nomatch h
    scan_quiet := fun h => nomatch h
    staged_exact := fun _ h => nomatch h
    touched_dirty := fun _ h => nomatch h
    attempt_current := fun _ h => nomatch h
    presence_exact := fun _ _ => rfl
    accounted := fun _ _ h => absurd rfl h
    nar_dispatch := fun _ h => nomatch h
    served := fun _ _ h => absurd rfl h
    ticket_nar := fun _ h => nomatch h
    responded_gone := fun _ h => nomatch h
    ids_old := ⟨fun _ h => (nomatch h), fun _ h => (nomatch h)⟩ }

end Hub.Cache
