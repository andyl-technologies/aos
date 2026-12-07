import Hub.Cache.Leak

/-!
# The quota equation

`Hub.Cache.charge_explained` says no charge is stranded: a charged location
holds an object, has an unfinished deletion job, or has a leak record. This
module proves the converse, and with it the equation the committed counter
satisfies.

## What a location is charged

Call a location *uploading* when an active ticket under which bytes were
written targets it: the object there is the upload's, and it is paid for by
the ticket's reservation until the ticket completes. For every other
location (`charge_exact`):

* **an object is stored there**: the location is charged exactly the
  object's size;
* **nothing is stored there**: the location is charged nothing, unless it
  has an unfinished deletion job or a leak record. That residue is the
  charge of an object whose deletion has not been recorded as finished: the
  delete landed and the completion is still to come, or the job was given up
  and the bytes may or may not be there. `Hub.Cache.residual_exact` says
  how much: the open leak record's bytes, or the unfinished job's reviewed
  size.

The equation follows by adding the locations up (`quota_equation`): for any
duplicate-free list of locations that includes every charged one, the
committed counter is the sum over the list of what each location is due,
where `due` is the stored object's size at a settled location with an
object, and the ledger's charge at an uploading or an empty location. The
reservation counter is the sum of the active tickets' sizes
(`Hub.Cache.QuotaInv`), and the two counters together never exceed the
quota.

## Why it holds

A stored object arrives only by an upload under an active ticket, and has
the ticket's declared size (`Exact.sized`). At most one active ticket
targets a key (`Exact.solo`), so nothing else writes the location while the
ticket is active, and no deletion can land on it while the ticket holds.
When the ticket completes or is recovered, the location's charge is replaced
by the ticket's size, which is the object's. Afterwards the charge is
removed only where nothing is stored: by a deletion job that succeeds, which
needs the provider's answer that the object is gone; by a publication
settling a leak record at a location its scan found empty and no ticket has
written since; and by an operator's write-off, which is refused while an
object is stored.

## Theorems

* `chargeAt_filter_keep`, `chargeAt_discharge_other`,
  `chargeAt_recharge_same`, `chargeAt_recharge_ne`: how the ledger's row
  operations change one location's charge.
* `Exact.initial`, `Exact.next`, `Exact.still`, `Exact.step`, `Exact.reach`:
  the exactness invariant holds in every reachable state.
* `charge_exact`: **every settled location is charged exactly what is
  stored there**, and an empty one only for a deletion not yet finished.
* `charged_sum`: a ledger's total is the sum of its locations' charges.
* `quota_equation`: **the committed counter is the sum of what every
  location is due.**
* `touch_older`, `touch_older_cover`, `coverRow_active`,
  `prunable_inactive`: ticket row transitions activate nothing, and neither
  cover nor prune an active ticket.
* `Exact.settle`: settling a ticket charges its location the object's size.
-/

namespace Hub.Cache

variable [Placements]

open Hub.Job (Phase)

variable {w : World} {tm : Timing} {s : State}

/-! ## Ledger arithmetic -/

/-- Removing rows of other locations leaves a location's charge. -/
theorem chargeAt_filter_keep (q : Charge → Bool) (l : Loc) (ledger : List Charge)
    (keep : ∀ c ∈ ledger, c.loc = l → q c = true) :
    chargeAt (ledger.filter q) l = chargeAt ledger l := by
  unfold chargeAt
  rw [List.filter_filter]
  congr 1
  refine List.filter_congr fun c hc => ?_
  by_cases here : c.loc = l
  · simp [here, keep c hc here]
  · simp [here]

/-- Removing one location's charge leaves another's. -/
theorem chargeAt_discharge_other (ledger : List Charge) {loc l : Loc} (other : loc ≠ l) :
    chargeAt (discharge ledger loc) l = chargeAt ledger l :=
  chargeAt_filter_keep _ l ledger fun c _ here => by
    have apart : c.loc ≠ loc := fun same => other (same.symm.trans here)
    simp [apart]

/-- A replaced charge is the new size. -/
theorem chargeAt_recharge_same (ledger : List Charge) (loc : Loc) (size : Nat) :
    chargeAt (recharge ledger loc size) loc = size := by
  rw [recharge, chargeAt_append, chargeAt_discharge, chargeAt_cons]
  simp [chargeAt, charged]

/-- Replacing one location's charge leaves another's. -/
theorem chargeAt_recharge_ne (ledger : List Charge) {loc l : Loc} (size : Nat) (other : loc ≠ l) :
    chargeAt (recharge ledger loc size) l = chargeAt ledger l := by
  rw [recharge, chargeAt_append, chargeAt_discharge_other ledger other, chargeAt_cons]
  simp [other, chargeAt, charged]

/-! ## The invariant -/

/-- Whether an upload is in progress at a location: an active ticket under
which bytes were written targets it. -/
def Uploading (s : State) (l : Loc) : Prop :=
  ∃ t ∈ s.tickets, t.active = true ∧ t.written = true ∧ (⟨t.placement, t.key⟩ : Loc) = l

/-- What makes every charge exact. -/
structure Exact (s : State) : Prop where
  /-- At most one active ticket targets a key. -/
  solo : ∀ a ∈ s.tickets, ∀ b ∈ s.tickets, a.active = true → b.active = true → a.key = b.key →
    a.id = b.id
  /-- The object under an active ticket that wrote has the ticket's size. -/
  sized : ∀ t ∈ s.tickets, t.active = true → t.written = true →
    ∃ i, s.store ⟨t.placement, t.key⟩ = some i ∧ i.size = t.size
  /-- A stored object outside an upload in progress is charged its size. -/
  charged : ∀ l i, s.store l = some i → ¬ Uploading s l → chargeAt s.ledger l = i.size

/-- An empty cache charges nothing and stores nothing. -/
theorem Exact.initial : Exact State.initial :=
  { solo := fun _ h => nomatch h
    sized := fun _ h => nomatch h
    charged := fun _ _ h => nomatch h }

/-- **A step that begins no ticket and settles none keeps every charge
exact**, if every active ticket was one with the same target and no more
written than before, every upload in progress still is one, the store
loses an object only at a key no active ticket targets, and a charge changes
only where nothing is stored afterwards. -/
theorem Exact.next (ex : Exact s) {s' : State}
    (older : ∀ t' ∈ s'.tickets, t'.active = true →
      ∃ t ∈ s.tickets, t.active = true ∧ t.id = t'.id ∧ t.key = t'.key ∧
        t.placement = t'.placement ∧ t.size = t'.size ∧ (t'.written = true → t.written = true))
    (newer : ∀ l, Uploading s l → Uploading s' l)
    (store : ∀ l, s'.store l = s.store l ∨
      (s'.store l = none ∧ ∀ t ∈ s.tickets, t.active = true → t.key ≠ l.key))
    (ledger : ∀ l, chargeAt s'.ledger l = chargeAt s.ledger l ∨ s'.store l = none) : Exact s' := by
  refine ⟨fun a' ha' b' hb' actA actB key => ?_, fun t' ht' act wr => ?_, fun l i stored idle => ?_⟩
  · obtain ⟨a, ha, aAct, aId, aKey, _⟩ := older a' ha' actA
    obtain ⟨b, hb, bAct, bId, bKey, _⟩ := older b' hb' actB
    rw [← aId, ← bId]
    exact ex.solo a ha b hb aAct bAct (by rw [aKey, bKey]; exact key)
  · obtain ⟨t, ht, tAct, _, tKey, tPlace, tSize, tWritten⟩ := older t' ht' act
    obtain ⟨i, stored, size⟩ := ex.sized t ht tAct (tWritten wr)
    rw [← tKey, ← tPlace, ← tSize]
    rcases store ⟨t.placement, t.key⟩ with same | ⟨_, free⟩
    · exact ⟨i, same.trans stored, size⟩
    · exact absurd rfl (free t ht tAct)
  · have before : s.store l = some i := by
      rcases store l with same | ⟨gone, _⟩
      · exact same.symm.trans stored
      · rw [gone] at stored
        cases stored
    rcases ledger l with same | gone
    · rw [same]
      exact ex.charged l i before fun uploading => idle (newer l uploading)
    · rw [gone] at stored
      cases stored

/-- A step that changes no ticket, no stored object, and no charge keeps
every charge exact. -/
theorem Exact.still (ex : Exact s) {s' : State} (tickets : s'.tickets = s.tickets)
    (store : s'.store = s.store) (ledger : s'.ledger = s.ledger) : Exact s' := by
  refine ex.next (fun t' ht' act => ⟨t', tickets ▸ ht', act, rfl, rfl, rfl, rfl, fun h => h⟩)
    (fun l ⟨t, ht, rest⟩ => ⟨t, tickets ▸ ht, rest⟩) (fun l => .inl (by rw [store]))
    (fun l => .inl (by rw [ledger]))

/-- A ticket row transition that changes only rows it makes inactive, or
leaves alone, keeps the active tickets and loses no upload in progress but
the ones it settles. -/
theorem touch_older {f : Ticket → Ticket} (rows : ∀ t, (f t).active = true → f t = t) (id : Nat)
    {tickets : List Ticket} {t' : Ticket} (ht' : t' ∈ tickets.map (Ticket.touch id f))
    (act : t'.active = true) : t' ∈ tickets := by
  obtain ⟨t, ht, rfl⟩ := List.mem_map.mp ht'
  rw [active_touch rows id t act]
  exact ht

/-- An active row after coverage was a row before it. -/
theorem touch_older_cover {attempt generation : Nat} {tickets : List Ticket} {t' : Ticket}
    (ht' : t' ∈ publishTickets attempt generation tickets) (act : t'.active = true) :
    t' ∈ tickets := by
  obtain ⟨t, ht, rfl⟩ := List.mem_map.mp ht'
  rw [(active_row t).2.2.2 attempt generation act]
  exact ht

/-- An active ticket is covered by no attempt. -/
theorem coverRow_active (attempt generation : Nat) {t : Ticket} (act : t.active = true) :
    t.coverRow attempt generation = t := by
  unfold Ticket.coverRow Ticket.coverable
  cases hp : t.phase <;> simp [hp, Ticket.active] at act ⊢

/-- An active ticket is not prunable. -/
theorem prunable_inactive {coveredOnly : Bool} {retention now : Nat} {t : Ticket}
    (act : t.active = true) : t.prunable coveredOnly retention now = false := by
  unfold Ticket.prunable
  cases hp : t.phase <;> simp [hp, Ticket.active] at act ⊢

/-- Settling an active ticket keeps every charge exact: the location is
charged the ticket's size, which is the size of the object written under
it. -/
theorem Exact.settle (ex : Exact s) (distinct : s.tickets.Pairwise fun a b => a.id ≠ b.id)
    {t0 : Ticket} (ht0 : t0 ∈ s.tickets) (act : t0.active = true) {s' : State}
    {f : Ticket → Ticket} (rows : ∀ t, (f t).active = true → f t = t)
    (settles : (f t0).active = false)
    (tickets : s'.tickets = s.tickets.map (Ticket.touch t0.id f)) (store : s'.store = s.store)
    (ledger : s'.ledger =
      if t0.written then recharge s.ledger ⟨t0.placement, t0.key⟩ t0.size else s.ledger) :
    Exact s' := by
  have old : ∀ t' ∈ s'.tickets, t'.active = true → t' ∈ s.tickets ∧ t' ≠ t0 := by
    intro t' ht' actT
    rw [tickets] at ht'
    refine ⟨touch_older rows t0.id ht' actT, fun same => ?_⟩
    obtain ⟨t, ht, made⟩ := List.mem_map.mp ht'
    have unchanged := active_touch rows t0.id t (made ▸ actT)
    have isT : t = t0 := (unchanged.symm.trans made).trans same
    rw [isT] at made
    have row : Ticket.touch t0.id f t0 = f t0 := by simp [Ticket.touch]
    rw [row] at made
    rw [← made, settles] at actT
    cases actT
  have kept : ∀ t ∈ s.tickets, t ≠ t0 → t ∈ s'.tickets := by
    intro t ht other
    rw [tickets]
    have apart : t.id ≠ t0.id := fun same => other (same_ticket distinct ht ht0 same)
    have unchanged : Ticket.touch t0.id f t = t := by simp [Ticket.touch, apart]
    exact unchanged ▸ List.mem_map_of_mem ht
  refine ⟨fun a ha b hb actA actB key => ?_, fun t ht actT wr => ?_, fun l i stored idle => ?_⟩
  · exact ex.solo a (old a ha actA).1 b (old b hb actB).1 actA actB key
  · rw [store]
    exact ex.sized t (old t ht actT).1 actT wr
  · rw [store] at stored
    cases wr : t0.written with
    | false =>
      rw [ledger]
      simp only [wr, Bool.false_eq_true, ite_false]
      refine ex.charged l i stored fun ⟨t, ht, tAct, tWr, at_⟩ => idle ?_
      have other : t ≠ t0 := fun same => by
        rw [same, wr] at tWr
        cases tWr
      exact ⟨t, kept t ht other, tAct, tWr, at_⟩
    | true =>
      rw [ledger]
      simp only [wr, ite_true]
      by_cases here : (⟨t0.placement, t0.key⟩ : Loc) = l
      · subst here
        obtain ⟨i0, stored0, size⟩ := ex.sized t0 ht0 act wr
        rw [chargeAt_recharge_same]
        rw [stored0] at stored
        cases stored
        exact size.symm
      · rw [chargeAt_recharge_ne s.ledger t0.size here]
        refine ex.charged l i stored fun ⟨t, ht, tAct, tWr, at_⟩ => idle ?_
        have other : t ≠ t0 := fun same => here (same ▸ at_)
        exact ⟨t, kept t ht other, tAct, tWr, at_⟩

/-- **Every step keeps every charge exact.** -/
theorem Exact.step {t : State} (inv : Inv w s) (quota : QuotaInv w s) (ex : Exact s)
    (step : Step w tm s t) : Exact t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | ticketBegin id key placement size now =>
    simp only [allowed, Bool.and_eq_true, Bool.not_eq_true', List.any_eq_false] at ok
    have unused : ∀ t ∈ s.tickets, t.id ≠ id := by
      have none_ := ok.1.1.1.1.1
      simp only [findTicket, Option.isNone_iff_eq_none, List.find?_eq_none,
        decide_eq_true_eq] at none_
      exact none_
    have free : ∀ t ∈ s.tickets, t.active = true → t.key ≠ key := by
      intro t ht act same
      have := ok.1.1.1.1.2 t ht
      simp [act, same] at this
    refine ⟨fun a ha b hb actA actB same => ?_, fun t ht act wr => ?_, fun l i stored idle => ?_⟩
    · rcases List.mem_append.mp ha with oldA | newA <;>
        rcases List.mem_append.mp hb with oldB | newB
      · exact ex.solo a oldA b oldB actA actB same
      · rw [List.mem_singleton.mp newB] at same
        exact absurd same (free a oldA actA)
      · rw [List.mem_singleton.mp newA] at same
        exact absurd same.symm (free b oldB actB)
      · rw [List.mem_singleton.mp newA, List.mem_singleton.mp newB]
    · rcases List.mem_append.mp ht with old | new
      · exact ex.sized t old act wr
      · rw [List.mem_singleton.mp new] at wr
        cases wr
    · exact ex.charged l i stored fun ⟨t, ht, rest⟩ =>
        idle ⟨t, List.mem_append_left _ ht, rest⟩
  | upload id etag =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, found]
      exact ex
    | some t0 =>
      simp only [allowed, found] at ok
      simp only [apply, found]
      obtain ⟨ht0, rfl⟩ := findTicket_some found
      have row : ∀ t ∈ s.tickets, (Ticket.touch t0.id Ticket.putRow t).id = t.id ∧
          (Ticket.touch t0.id Ticket.putRow t).key = t.key ∧
          (Ticket.touch t0.id Ticket.putRow t).placement = t.placement ∧
          (Ticket.touch t0.id Ticket.putRow t).size = t.size ∧
          (Ticket.touch t0.id Ticket.putRow t).active = t.active ∧
          (t ≠ t0 → Ticket.touch t0.id Ticket.putRow t = t) ∧
          (t.written = true → (Ticket.touch t0.id Ticket.putRow t).written = true) := by
        intro t ht
        unfold Ticket.touch
        split
        · next named =>
          have keeps := t.putRow_keeps
          refine ⟨keeps.1, keeps.2.1, keeps.2.2.1, keeps.2.2.2.1, by simp [Ticket.active, keeps.2.2.2.2],
            fun other => absurd (same_ticket quota.distinct ht ht0 named) other, fun wr => ?_⟩
          unfold Ticket.putRow
          split <;> simp [wr]
        · exact ⟨rfl, rfl, rfl, rfl, rfl, fun _ => rfl, fun h => h⟩
      refine ⟨fun a' ha' b' hb' actA actB same => ?_, fun t' ht' act wr => ?_,
        fun l i stored idle => ?_⟩
      · obtain ⟨a, ha, rfl⟩ := List.mem_map.mp ha'
        obtain ⟨b, hb, rfl⟩ := List.mem_map.mp hb'
        rw [(row a ha).1, (row b hb).1]
        exact ex.solo a ha b hb ((row a ha).2.2.2.2.1 ▸ actA) ((row b hb).2.2.2.2.1 ▸ actB)
          (by rw [← (row a ha).2.1, ← (row b hb).2.1]; exact same)
      · obtain ⟨t1, ht1, rfl⟩ := List.mem_map.mp ht'
        have act1 : t1.active = true := (row t1 ht1).2.2.2.2.1 ▸ act
        rw [(row t1 ht1).2.1, (row t1 ht1).2.2.1, (row t1 ht1).2.2.2.1]
        by_cases target : (⟨t1.placement, t1.key⟩ : Loc) = ⟨t0.placement, t0.key⟩
        · have key : t1.key = t0.key := congrArg Loc.key target
          have isT := same_ticket quota.distinct ht1 ht0 (ex.solo t1 ht1 t0 ht0 act1 ok key)
          subst isT
          exact ⟨⟨etag, t1.size, s.nextUpload⟩, by simp [Store.put], rfl⟩
        · have other : t1 ≠ t0 := fun same => target (by rw [same])
          rw [(row t1 ht1).2.2.2.2.2.1 other] at wr
          obtain ⟨i, stored, size⟩ := ex.sized t1 ht1 act1 wr
          exact ⟨i, by simpa [Store.put, target] using stored, size⟩
      · by_cases here : l = ⟨t0.placement, t0.key⟩
        · refine absurd ⟨Ticket.touch t0.id Ticket.putRow t0, List.mem_map_of_mem ht0, ?_, ?_, ?_⟩
            idle
          · rw [(row t0 ht0).2.2.2.2.1]
            exact ok
          · simp [Ticket.touch, Ticket.putRow, ok]
          · rw [(row t0 ht0).2.1, (row t0 ht0).2.2.1]
            exact here.symm
        · have before : s.store l = some i := by simpa [Store.put, here] using stored
          refine ex.charged l i before fun ⟨t1, ht1, act1, wr1, at_⟩ => idle ?_
          refine ⟨_, List.mem_map_of_mem ht1, (row t1 ht1).2.2.2.2.1.trans act1,
            (row t1 ht1).2.2.2.2.2.2 wr1, ?_⟩
          rw [(row t1 ht1).2.1, (row t1 ht1).2.2.1]
          exact at_
  | ticketComplete id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, settleTicket, found]
      exact ex
    | some t0 =>
      simp only [allowed, found, Bool.and_eq_true] at ok
      simp only [apply, settleTicket, found]
      obtain ⟨ht0, rfl⟩ := findTicket_some found
      exact ex.settle quota.distinct ht0 ok.1 (fun t => (active_row t).1 _ _)
        (by
          unfold Ticket.completeRow
          split
          · rfl
          · next no => exact absurd ok no) rfl rfl rfl
  | ticketRecover id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, settleTicket, found]
      exact ex
    | some t0 =>
      simp only [allowed, found, Bool.and_eq_true, decide_eq_true_eq] at ok
      simp only [apply, settleTicket, found]
      obtain ⟨ht0, rfl⟩ := findTicket_some found
      exact ex.settle quota.distinct ht0 ok.1 (fun t => (active_row t).2.1 _ _)
        (by
          unfold Ticket.recoverRow
          split
          · rfl
          · next no => exact absurd ok no) rfl rfl rfl
  | ticketAbort id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, found]
      exact ex
    | some t0 =>
      simp only [allowed, found, Bool.and_eq_true, Bool.not_eq_true'] at ok
      simp only [apply, found]
      obtain ⟨ht0, rfl⟩ := findTicket_some found
      refine ex.next (fun t' ht' act => ?_) (fun l ⟨t, ht, act, wr, at_⟩ => ?_)
        (fun _ => .inl rfl) (fun _ => .inl rfl)
      · exact ⟨t', touch_older (fun t => (active_row t).2.2.1 now) t0.id ht' act, act, rfl, rfl,
          rfl, rfl, fun h => h⟩
      · have other : t.id ≠ t0.id := fun same => by
          rw [same_ticket quota.distinct ht ht0 same, ok.2] at wr
          cases wr
        have unchanged : Ticket.touch t0.id (Ticket.abortRow now) t = t := by
          simp [Ticket.touch, other]
        exact ⟨t, unchanged ▸ List.mem_map_of_mem ht, act, wr, at_⟩
  | ticketPrune id now =>
    refine ex.next (fun t' ht' act => ⟨t', (List.mem_filter.mp ht').1, act, rfl, rfl, rfl, rfl, fun h => h⟩)
      (fun l ⟨t, ht, act, wr, at_⟩ => ⟨t, List.mem_filter.mpr ⟨ht, ?_⟩, act, wr, at_⟩)
      (fun _ => .inl rfl) (fun _ => .inl rfl)
    simp [prunable_inactive act]
  | inventoryPublish token now =>
    cases building : s.inventory.building with
    | none =>
      simp only [apply, building]
      exact ex
    | some b =>
      simp only [allowed, building, Bool.and_eq_true, Bool.not_eq_true'] at ok
      simp only [apply, building]
      refine ex.next (fun t' ht' act => ?_) (fun l ⟨t, ht, act, wr, at_⟩ => ?_)
        (fun _ => .inl rfl) (fun l => ?_)
      · exact ⟨t', touch_older_cover ht' act, act, rfl, rfl, rfl, rfl, fun h => h⟩
      · exact ⟨t, (coverRow_active b.attempt (s.inventory.generation + 1) act) ▸
          List.mem_map_of_mem (f := Ticket.coverRow b.attempt (s.inventory.generation + 1)) ht,
          act, wr, at_⟩
      · by_cases settled : l ∈ settledEmpty b.staged
            (publishTickets b.attempt (s.inventory.generation + 1) s.tickets) s.leaks
        · -- The scan found the location empty and no ticket has written it since.
          refine .inr ?_
          simp only [settledEmpty, List.mem_map, List.mem_filter, Bool.and_eq_true,
            Bool.not_eq_true', Option.isNone_iff_eq_none] at settled
          obtain ⟨x, ⟨_, clean, unseen⟩, rfl⟩ := settled
          have scanned : x.job.loc.placement ∈ b.scanned := by
            have complete := ok.1.1.2
            simp only [Build.complete, List.all_eq_true, decide_eq_true_eq] at complete
            exact complete _ (Placement.mem_all _)
          have untouched : x.job.loc.key ∉ b.touched := by
            intro touched
            obtain ⟨t, ht, key, dirty, uncovered⟩ :=
              inv.touched_dirty b building _ touched
            have row : t.coverRow b.attempt (s.inventory.generation + 1) = t := by
              simp [Ticket.coverRow, uncovered]
            have still : dirtyOn (publishTickets b.attempt (s.inventory.generation + 1) s.tickets)
                x.job.loc.key = true := by
              simp only [dirtyOn, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq]
              exact ⟨t, row ▸ List.mem_map_of_mem
                (f := Ticket.coverRow b.attempt (s.inventory.generation + 1)) ht, key, dirty⟩
            rw [clean] at still
            cases still
          have same := inv.staged_exact b building _ scanned _ untouched
          exact same.symm.trans unseen
        · exact .inl (chargeAt_filter_keep _ l s.ledger fun c _ here => by simp [here, settled])
  | gcApply plan now =>
    simp only [apply]
    split <;> first | exact ex | exact ex.still rfl rfl rfl
  | job e =>
    cases e with
    | submit id payload needs => simp [allowed, jobAllowed] at ok
    | claim id worker now =>
      simp only [apply]
      split <;> first | exact ex | exact ex.still rfl rfl rfl
    | complete id claim result now =>
      refine ex.next (fun t' ht' act => ⟨t', ht', act, rfl, rfl, rfl, rfl, fun h => h⟩) (fun _ h => h)
        (fun _ => .inl rfl) (fun l => ?_)
      by_cases here : id.loc = l
      · -- The provider answered that the object is gone.
        refine .inr ?_
        subst here
        simp only [allowed, jobAllowed, Bool.and_eq_true] at ok
        cases found : s.jobs.find id with
        | none => simp [found] at ok
        | some j =>
          obtain ⟨hj, rfl⟩ := findJob_some found
          cases receipt : findReceipt s.receipts j.id j.attempt with
          | none => simp [found, receipt] at ok
          | some r =>
            simp only [found, receipt, Bool.and_eq_true, decide_eq_true_eq] at ok
            obtain ⟨hr, named, _⟩ := findReceipt_some receipt
            have live : j.phase.terminal = false := by
              have owned := ok.2.1.1
              cases hp : j.phase <;> simp [Hub.Job.owned, hp, Phase.terminal] at owned ⊢
            have gone := inv.responded_gone r hr ⟨result, ok.2.2, ok.2.1.2⟩
              ⟨j, hj, named.symm, live⟩
            rw [named] at gone
            exact gone
      · exact .inl (chargeAt_discharge_other s.ledger here)
    | release | heartbeat | fail | lapse | cascade | abandon | prune | crash =>
      exact ex.still rfl rfl rfl
  | land id attempt =>
    cases found : findReceipt s.receipts id attempt with
    | none =>
      simp only [apply, found]
      exact ex
    | some r =>
      simp only [allowed, found] at ok
      simp only [apply, found]
      obtain ⟨hr, rfl, _⟩ := findReceipt_some found
      refine ex.next (fun t' ht' act => ⟨t', ht', act, rfl, rfl, rfl, rfl, fun h => h⟩) (fun _ h => h)
        (fun l => ?_) (fun _ => .inl rfl)
      by_cases here : l = r.job.loc
      · subst here
        cases stored : s.store r.job.loc with
        | none => exact .inl (by simp [Store.condDelete, stored])
        | some found' =>
          cases accepts : r.expect.accepts Policy.strict.exactIdentity found' with
          | false => exact .inl (by simp [Store.condDelete, stored, accepts])
          | true =>
            refine .inr ⟨by simp [Store.condDelete, stored, accepts], fun t ht act key => ?_⟩
            exact inv.fence t ht (by simp [Ticket.holds, act]) t.key (Ticket.guards_self w t)
              (.inr ⟨r, hr, ok, key.symm⟩)
      · exact .inl (by simp [Store.condDelete, here])
  | respond id claim answer =>
    simp only [apply]
    split <;> first | exact ex | exact ex.still rfl rfl rfl
  | writeOff loc =>
    simp only [allowed, Bool.and_eq_true, Bool.not_eq_true', Option.isNone_iff_eq_none] at ok
    refine ex.next (fun t' ht' act => ⟨t', ht', act, rfl, rfl, rfl, rfl, fun h => h⟩) (fun _ h => h)
      (fun _ => .inl rfl) (fun l => ?_)
    by_cases here : loc = l
    · exact .inr (here ▸ ok.1.2)
    · exact .inl (chargeAt_discharge_other s.ledger here)
  | markComplete id marks errors =>
    simp only [apply]
    split <;> first | exact ex | exact ex.still rfl rfl rfl
  | planCreate id candidates orphans now =>
    simp only [apply]
    split <;> first | exact ex | exact ex.still rfl rfl rfl
  | inventoryBegin | inventoryHeartbeat | inventoryScan | inventoryFail | inventoryReap | root
  | markBegin | markFail | acknowledge | planPrune | claimPrune | reap | close
  | receiptPrune | hold | unhold =>
    exact ex.still rfl rfl rfl

/-- **Every charge is exact in every reachable state.** -/
theorem Exact.reach (reach : Reachable w tm s) : Exact s := by
  have all : Inv w s ∧ QuotaInv w s ∧ Exact s :=
    Star.invariant (step := Step w tm) (inv := fun s => Inv w s ∧ QuotaInv w s ∧ Exact s)
      (fun _ _ inv step => ⟨inv.1.step step, inv.2.1.step step, inv.2.2.step inv.1 inv.2.1 step⟩)
      reach ⟨Inv.initial w, QuotaInv.initial w, Exact.initial⟩
  exact all.2.2

/-! ## The equation -/

/-- **Every settled location is charged exactly what is stored there.** In
every reachable state, a location with no upload in progress that holds an
object is charged the object's size; one that holds nothing is charged
nothing unless it has an unfinished deletion job or a leak record. -/
theorem charge_exact (reach : Reachable w tm s) {l : Loc} (settled : ¬ Uploading s l) :
    (∀ i, s.store l = some i → chargeAt s.ledger l = i.size) ∧
      (s.store l = none → chargeAt s.ledger l = 0 ∨
        (∃ j ∈ s.jobs.jobs, j.phase.terminal = false ∧ j.id.loc = l) ∨
          ∃ x ∈ s.leaks, x.job.loc = l) := by
  refine ⟨fun i stored => (Exact.reach reach).charged l i stored settled, fun empty => ?_⟩
  by_cases free : chargeAt s.ledger l = 0
  · exact .inl free
  · rcases (ChargeInv.reach reach).charged l free with stored | job | leak
    · exact absurd empty stored
    · exact .inr (.inl job)
    · exact .inr (.inr leak)

/-- **A ledger's total is the sum of its locations' charges**, over any
duplicate-free list of locations that includes every charged one. -/
theorem charged_sum :
    ∀ (locs : List Loc) (ledger : List Charge), locs.Nodup → (∀ c ∈ ledger, c.loc ∈ locs) →
      charged ledger = (locs.map fun l => chargeAt ledger l).sum
  | [], ledger, _, covers => by
    cases ledger with
    | nil => rfl
    | cons c rest => exact nomatch covers c List.mem_cons_self
  | l :: rest, ledger, nodup, covers => by
    obtain ⟨fresh, nodupRest⟩ := List.nodup_cons.mp nodup
    have ih := charged_sum rest (discharge ledger l) nodupRest fun c hc => by
      obtain ⟨mem, other⟩ := List.mem_filter.mp hc
      rcases List.mem_cons.mp (covers c mem) with here | later
      · simp [here] at other
      · exact later
    have same : (rest.map fun l' => chargeAt (discharge ledger l) l') =
        rest.map fun l' => chargeAt ledger l' :=
      List.map_congr_left fun l' hl' =>
        chargeAt_discharge_other ledger fun eq => fresh (eq ▸ hl')
    rw [List.map_cons, List.sum_cons, ← same, ← ih]
    exact (charged_split ledger l).symm

/-- What a location is due: the size of the object stored there, when one is
and no upload is in progress; otherwise the ledger's charge, which at an
empty location is nonzero only while a deletion is not recorded as
finished. -/
def due (s : State) (uploading : Loc → Bool) (l : Loc) : Nat :=
  match s.store l with
  | some i => if uploading l then chargeAt s.ledger l else i.size
  | none => chargeAt s.ledger l

/-- **The committed counter is the sum of what every location is due.** In
every reachable state, over any duplicate-free list of locations that
includes every charged one, and with `uploading` true exactly at the
locations of uploads in progress, the counter of committed bytes is the sum
of the stored objects' sizes at settled locations, plus the charges of
uploading locations and of empty ones. -/
theorem quota_equation (reach : Reachable w tm s) {locs : List Loc} (nodup : locs.Nodup)
    (covers : ∀ c ∈ s.ledger, c.loc ∈ locs) {uploading : Loc → Bool}
    (decides : ∀ l, uploading l = true ↔ Uploading s l) :
    s.used = (locs.map (due s uploading)).sum ∧ s.reserved = reservedOf s.tickets ∧
      s.reserved + s.used + s.held ≤ w.quota := by
  have quota := QuotaInv.reach reach
  refine ⟨?_, quota.reserved, quota.bounded⟩
  rw [quota.ledger, charged_sum locs s.ledger nodup covers]
  congr 1
  refine List.map_congr_left fun l _ => ?_
  unfold due
  cases stored : s.store l with
  | none => rfl
  | some i =>
    cases busy : uploading l with
    | true => simp
    | false =>
      have settled : ¬ Uploading s l := fun up => by
        rw [(decides l).mpr up] at busy
        cases busy
      simpa using (Exact.reach reach).charged l i stored settled

end Hub.Cache
