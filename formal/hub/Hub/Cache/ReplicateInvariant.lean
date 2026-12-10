import Hub.Cache.Replicate
import Hub.Cache.Residual

/-!
# Replication: what holds in every reachable state

`Hub.Cache.Replicate` adds copies and completeness marks to the pipeline.
This module proves what they mean.

## A cache that replicates is a cache

Every step of the layer is a step of the pipeline or leaves the pipeline's
state alone (`step_cache`), so the pipeline's state in a reachable state of
the layer is a reachable state of the pipeline (`cache_reachable`). Every
theorem of `Hub.Cache` therefore holds of it unchanged. Three are restated
here because they are what replication is asked about:

* `copy_never_breaks_closure`: a narinfo stored on a placement has the
  narinfo and the archive of every store path in its closure stored on that
  placement. A copy never makes a narinfo visible before its archive and its
  references are there.
* `copy_within_quota`: reserved and committed bytes never exceed the quota.
  A copy reserves the source object's size on the destination and is charged
  for it when its ticket completes.
* `copy_ticket_fences`: nothing a copy's ticket guards is being deleted.

## What a copy row means

`Inv.rows`: a copy row has an active destination ticket, on another
placement than its source, for the size the inventory observed at the
source; **the source still holds exactly the reviewed object**; and if bytes
were written under the ticket, the destination holds an object with the
source's tag and size (`transferred_is_source`).

The source cannot change while the copy is in progress, although nothing
locks it: at most one ticket is active on a key, across all placements, so
the destination ticket keeps every other writer off the key, and no deletion
of a key begins or lands while a ticket holds it. The comparison of the
source version in `transfer` therefore never fails in a reachable state
(`transfer_enabled`). It stays in the specification because it is the
provider's own check and costs nothing.

## What a completeness mark means

`Inv.marks`: a marked store path is an active object and its narinfo is
stored on the marked placement. With the pipeline's closure invariant that
gives the statement asked for (`complete_holds_closure`): **a placement
marked complete for a store path holds the narinfo and the archive of every
store path in its closure**, in every reachable state.

A mark stays true because nothing removes the narinfo of an active object:
a delete request can land only on a key whose object is tombstoned, and the
transaction that tombstones an object removes its marks.

## Theorems

* `store_frame`: a pipeline step changes what a location stores only by an
  upload to it or where a delete request for it was in flight.
* `active_older`: a ticket active after a pipeline step was active before
  with the same target, or the step began it.
* `findTicket_of_mem`, `findCopy_of_mem`, `same_copy`: rows are found by
  their identities.
* `step_cache`, `cache_reachable`: **the pipeline's state in a reachable
  state of the layer is a reachable state of the pipeline.**
* `Inv.initial`, `Inv.step`, `Inv.reach`: the layer's invariant.
* `copy_never_breaks_closure`, `copy_within_quota`, `copy_ticket_fences`:
  the pipeline's guarantees, of a cache that replicates.
* `transferred_is_source`: **a transferred object is the source's
  content.**
* `source_unchanged`, `transfer_enabled`: the source holds the reviewed
  object for as long as the copy is in progress, so the transfer is never
  refused.
* `complete_holds_closure`: **a placement marked complete holds the whole
  closure.**
* `mark_dropped_with_object`: a pipeline step that leaves a store path
  inactive leaves no mark for it.
-/

namespace Hub.Cache

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

/-! ## What a pipeline step changes -/

/-- **A pipeline step changes what a location stores only in two ways**: an
upload under an active ticket on that location writes an object of the
ticket's size there, or a delete request for that location was in flight. -/
theorem store_frame {e : Event} (ok : allowed .strict w tm s e = true) (l : Loc) :
    (apply .strict w tm s e).store l = s.store l ∨
      (∃ id etag t, e = .upload id etag ∧ findTicket s.tickets id = some t ∧ t.active = true ∧
        l = ⟨t.placement, t.key⟩ ∧
        (apply .strict w tm s e).store l = some ⟨etag, t.size, s.nextUpload⟩) ∨
      ∃ r ∈ s.receipts, r.flying = true ∧ r.job.loc = l := by
  cases e with
  | upload id etag =>
    cases found : findTicket s.tickets id with
    | none => exact .inl (by simp [apply, found])
    | some t =>
      simp only [allowed, found] at ok
      by_cases here : l = ⟨t.placement, t.key⟩
      · exact .inr (.inl ⟨id, etag, t, rfl, found, ok, here,
          by simp [apply, found, Store.put, here]⟩)
      · exact .inl (by simp [apply, found, Store.put, here])
  | land id attempt =>
    cases found : findReceipt s.receipts id attempt with
    | none => exact .inl (by simp [apply, found])
    | some r =>
      simp only [allowed, found] at ok
      obtain ⟨hr, named, _⟩ := findReceipt_some found
      by_cases here : l = id.loc
      · exact .inr (.inr ⟨r, hr, ok, by rw [named, here]⟩)
      · exact .inl (by simp [apply, found, Store.condDelete, here])
  | job e =>
    cases e with
    | claim id worker now =>
      simp only [apply]
      split <;> exact .inl rfl
    | submit | release | heartbeat | complete | fail | lapse | cascade | abandon | prune | crash =>
      exact .inl rfl
  | ticketComplete id now =>
    simp only [apply, settleTicket]
    split <;> exact .inl rfl
  | ticketRecover id now =>
    simp only [apply, settleTicket]
    split <;> exact .inl rfl
  | ticketAbort | inventoryPublish | markComplete | planCreate | gcApply | respond =>
    simp only [apply]
    split <;> exact .inl rfl
  | ticketBegin | ticketPrune | inventoryBegin | inventoryHeartbeat | inventoryScan
  | inventoryFail | inventoryReap | root | markBegin | markFail | acknowledge | planPrune
  | claimPrune | close | receiptPrune | reap | writeOff | hold | unhold =>
    exact .inl rfl

/-- **A ticket active after a pipeline step was active before**, with the
same identity, key, placement, and size, and had bytes written under it
before unless the step is an upload under it; or the step began it, and it
has no bytes yet. -/
theorem active_older {e : Event} (ok : allowed .strict w tm s e = true) {t' : Ticket}
    (ht' : t' ∈ (apply .strict w tm s e).tickets) (act : t'.active = true) :
    (∃ t ∈ s.tickets, t.active = true ∧ t.id = t'.id ∧ t.key = t'.key ∧
        t.placement = t'.placement ∧ t.size = t'.size ∧
        (t'.written = true → t.written = true ∨ ∃ etag, e = .upload t.id etag)) ∨
      (findTicket s.tickets t'.id = none ∧ t'.written = false) := by
  have keep : t' ∈ s.tickets →
      (∃ t ∈ s.tickets, t.active = true ∧ t.id = t'.id ∧ t.key = t'.key ∧
          t.placement = t'.placement ∧ t.size = t'.size ∧
          (t'.written = true → t.written = true ∨ ∃ etag, e = .upload t.id etag)) ∨
        (findTicket s.tickets t'.id = none ∧ t'.written = false) :=
    fun old => .inl ⟨t', old, act, rfl, rfl, rfl, rfl, .inl⟩
  cases e with
  | ticketBegin id key placement size now =>
    simp only [allowed, Bool.and_eq_true, Bool.not_eq_true', List.any_eq_false] at ok
    rcases List.mem_append.mp ht' with old | new
    · exact keep old
    · rw [List.mem_singleton.mp new]
      exact .inr ⟨Option.isNone_iff_eq_none.mp ok.1.1.1.1.1, rfl⟩
  | upload id etag =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, found] at ht'
      exact keep ht'
    | some t0 =>
      simp only [apply, found] at ht'
      obtain ⟨_, named0⟩ := findTicket_some found
      obtain ⟨t, ht, rfl⟩ := List.mem_map.mp ht'
      by_cases named : t.id = id
      · have row : Ticket.touch id Ticket.putRow t = t.putRow := by simp [Ticket.touch, named]
        rw [row] at act ⊢
        have keeps := t.putRow_keeps
        have was : t.active = true := by
          simpa [Ticket.active, keeps.2.2.2.2] using act
        exact .inl ⟨t, ht, was, keeps.1.symm, keeps.2.1.symm, keeps.2.2.1.symm,
          keeps.2.2.2.1.symm, fun _ => .inr ⟨etag, by rw [named]⟩⟩
      · have row : Ticket.touch id Ticket.putRow t = t := by simp [Ticket.touch, named]
        rw [row] at act ⊢
        exact .inl ⟨t, ht, act, rfl, rfl, rfl, rfl, .inl⟩
  | ticketComplete id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, settleTicket, found] at ht'
      exact keep ht'
    | some t0 =>
      simp only [apply, settleTicket, found] at ht'
      exact keep (touch_older (fun t => (active_row t).1 _ _) id ht' act)
  | ticketRecover id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, settleTicket, found] at ht'
      exact keep ht'
    | some t0 =>
      simp only [apply, settleTicket, found] at ht'
      exact keep (touch_older (fun t => (active_row t).2.1 _ _) id ht' act)
  | ticketAbort id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, found] at ht'
      exact keep ht'
    | some t0 =>
      simp only [apply, found] at ht'
      exact keep (touch_older (fun t => (active_row t).2.2.1 now) id ht' act)
  | ticketPrune id now => exact keep (List.mem_filter.mp ht').1
  | inventoryPublish token now =>
    cases building : s.inventory.building with
    | none =>
      simp only [apply, building] at ht'
      exact keep ht'
    | some b =>
      simp only [apply, building] at ht'
      exact keep (touch_older_cover ht' act)
  | job e =>
    cases e with
    | claim id worker now =>
      simp only [apply] at ht'
      split at ht' <;> exact keep ht'
    | submit | release | heartbeat | complete | fail | lapse | cascade | abandon | prune | crash =>
      exact keep ht'
  | land | markComplete | planCreate | gcApply | respond =>
    simp only [apply] at ht'
    split at ht' <;> exact keep ht'
  | inventoryBegin | inventoryHeartbeat | inventoryScan | inventoryFail | inventoryReap | root
  | markBegin | markFail | acknowledge | planPrune | claimPrune | close | receiptPrune | reap
  | writeOff | hold | unhold =>
    exact keep ht'

/-- A ticket in a table with distinct identities is found by its
identity. -/
theorem findTicket_of_mem {tickets : List Ticket}
    (distinct : tickets.Pairwise fun a b => a.id ≠ b.id) {t : Ticket} (ht : t ∈ tickets) :
    findTicket tickets t.id = some t := by
  cases found : findTicket tickets t.id with
  | none =>
    simp only [findTicket, List.find?_eq_none, decide_eq_true_eq] at found
    exact absurd rfl (found t ht)
  | some x =>
    obtain ⟨hx, same⟩ := findTicket_some found
    rw [same_ticket distinct hx ht same]

end Hub.Cache

namespace Hub.Cache.Replicate

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

/-! ## A cache that replicates is a cache -/

/-- **Every step of the layer is at most one step of the pipeline.** -/
theorem step_cache {t : State} (step : Step w tm s t) :
    Star (Hub.Cache.Step w tm) s.cache t.cache := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | cache e =>
    simp only [allowed, Bool.and_eq_true] at ok
    exact .single ⟨e, ok.1, rfl⟩
  | copyBegin id key source destination now =>
    simp only [allowed, Bool.and_eq_true] at ok
    cases seen : s.cache.presence ⟨source, key⟩ with
    | present i =>
      simp only [seen, Bool.and_eq_true, Rules.strict, ite_true] at ok
      simp only [apply, seen]
      exact .single ⟨_, ok.2.2, rfl⟩
    | missing => simp [seen] at ok
    | deleting i => simp [seen] at ok
  | transfer id =>
    cases copy : findCopy s.copies id with
    | none => simp [allowed, copy] at ok
    | some c =>
      cases found : findTicket s.cache.tickets id with
      | none => simp [allowed, copy, found] at ok
      | some t =>
        simp only [allowed, copy, found, Bool.and_eq_true] at ok
        simp only [apply, copy]
        exact .single ⟨.upload id c.expect.etag, by simp [Hub.Cache.allowed, found, ok.1], rfl⟩
  | placementComplete placement hash => exact .refl _
  | placementClear placement hash => exact .refl _

/-- **The pipeline's state in a reachable state of the layer is a reachable
state of the pipeline.** Every theorem of the pipeline holds of a cache that
replicates. -/
theorem cache_reachable (reach : Reachable w tm s) : Hub.Cache.Reachable w tm s.cache :=
  Star.invariant (step := Step w tm) (inv := fun s => Hub.Cache.Reachable w tm s.cache)
    (fun _ _ inv step => Star.trans inv (step_cache step)) reach (Star.refl _)

/-! ## The invariant -/

/-- What a copy row means. -/
def Row (s : State) (c : Copy) : Prop :=
  ∃ t ∈ s.cache.tickets, t.id = c.ticket ∧ t.active = true ∧ t.size = c.expect.size ∧
    t.placement ≠ c.source ∧ s.cache.store ⟨c.source, t.key⟩ = some c.expect ∧
    (t.written = true → ∃ i, s.cache.store ⟨t.placement, t.key⟩ = some i ∧
      i.etag = c.expect.etag ∧ i.size = c.expect.size)

/-- What holds of the copies and the marks in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- A copy row has an active ticket on another placement than its source,
  the source holds the reviewed object, and bytes written under the ticket
  are the source's. -/
  rows : ∀ c ∈ s.copies, Row s c
  /-- A ticket has at most one copy row. -/
  one : s.copies.Pairwise fun a b => a.ticket ≠ b.ticket
  /-- A marked store path is an active object whose narinfo is stored on the
  marked placement. -/
  marks : ∀ m ∈ s.complete, isActive s.cache.objects m.2 = true ∧
    s.cache.store ⟨m.1, .narinfo m.2⟩ ≠ none

/-- An empty cache has no copy and no mark. -/
theorem Inv.initial : Inv (State.initial) :=
  ⟨fun _ h => (nomatch h), List.Pairwise.nil, fun _ h => (nomatch h)⟩

/-- Two copy rows of one ticket are the same row. -/
theorem same_copy {copies : List Copy} (one : copies.Pairwise fun a b => a.ticket ≠ b.ticket)
    {a b : Copy} (ha : a ∈ copies) (hb : b ∈ copies) (same : a.ticket = b.ticket) : a = b := by
  induction copies with
  | nil => cases ha
  | cons x rest ih =>
    obtain ⟨apart, tail⟩ := List.pairwise_cons.mp one
    simp only [List.mem_cons] at ha hb
    rcases ha with rfl | ha <;> rcases hb with rfl | hb
    · rfl
    · exact absurd same (apart b hb)
    · exact absurd same.symm (apart a ha)
    · exact ih tail ha hb

/-- A copy row is found by its ticket. -/
theorem findCopy_of_mem {copies : List Copy}
    (one : copies.Pairwise fun a b => a.ticket ≠ b.ticket) {c : Copy} (hc : c ∈ copies) :
    findCopy copies c.ticket = some c := by
  cases found : findCopy copies c.ticket with
  | none =>
    simp only [findCopy, List.find?_eq_none, decide_eq_true_eq] at found
    exact absurd rfl (found c hc)
  | some x =>
    have hx := List.mem_of_find?_eq_some found
    have same : x.ticket = c.ticket := by simpa using List.find?_some found
    rw [same_copy one hx hc same]

/-- **Every step keeps the copies and the marks true.** -/
theorem Inv.step {t : State} (reach : Hub.Cache.Reachable w tm s.cache) (inv : Inv s)
    (step : Step w tm s t) : Inv t := by
  have base := Hub.Cache.Inv.reach reach
  have quota := QuotaInv.reach reach
  have ex := Exact.reach reach
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | cache e =>
    simp only [allowed, Bool.and_eq_true] at ok
    obtain ⟨ok, client⟩ := ok
    show Inv (State.mk (Hub.Cache.apply .strict w tm s.cache e)
      (s.copies.filter (keepCopy (Hub.Cache.apply .strict w tm s.cache e)))
      (s.complete.filter (keepMark (Hub.Cache.apply .strict w tm s.cache e))))
    refine ⟨fun c hc => ?_, inv.one.sublist List.filter_sublist, fun m hm => ?_⟩
    · -- The copy's ticket is still active; nothing but its own transfer
      -- writes under it, and nothing deletes under it.
      obtain ⟨hc, kept⟩ := List.mem_filter.mp hc
      obtain ⟨t, ht, idT, actT, sizeT, apart, source, written⟩ := inv.rows c hc
      simp only [keepCopy, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq] at kept
      obtain ⟨t', ht', act', id'⟩ := kept
      have notOwn : ∀ etag, e ≠ .upload t.id etag := by
        intro etag is
        rw [is] at client
        simp [clientStep, idT, findCopy_of_mem inv.one hc] at client
      have holds : t.holds = true := by simp [Ticket.holds, actT]
      -- A location with the ticket's key keeps its object.
      have still : ∀ p, (Hub.Cache.apply .strict w tm s.cache e).store ⟨p, t.key⟩ =
          s.cache.store ⟨p, t.key⟩ := by
        intro p
        rcases store_frame ok ⟨p, t.key⟩ with same | ⟨id2, etag2, t2, is, found2, act2, here, _⟩ |
          ⟨r, hr, flying, at_⟩
        · exact same
        · obtain ⟨ht2, named2⟩ := findTicket_some found2
          have key : t2.key = t.key := (congrArg Loc.key here).symm
          have same := ex.solo t2 ht2 t ht act2 actT key
          exact absurd (by rw [is, ← named2, same]) (notOwn etag2)
        · exact absurd (.inr ⟨r, hr, flying, by rw [at_]⟩)
            (base.fence t ht holds t.key (Ticket.guards_self w t))
      rcases active_older ok ht' act' with
        ⟨t1, ht1, act1, id1, key1, place1, size1, wr1⟩ | ⟨unused, _⟩
      · have isT : t1 = t := same_ticket quota.distinct ht1 ht (by rw [id1, id', idT])
        subst isT
        refine ⟨t', ht', id', act', size1 ▸ sizeT, place1 ▸ apart, ?_, fun wr => ?_⟩
        · rw [← key1, still]
          exact source
        · rcases wr1 wr with was | ⟨etag, is⟩
          · rw [← key1, ← place1, still]
            exact written was
          · exact absurd is (notOwn etag)
      · simp only [findTicket, List.find?_eq_none, decide_eq_true_eq] at unused
        exact absurd (idT.trans id'.symm) (unused t ht)
    · -- A delete request lands only on the key of a tombstoned object.
      obtain ⟨hm0, kept⟩ := List.mem_filter.mp hm
      obtain ⟨active, stored⟩ := inv.marks m hm0
      simp only [keepMark, Bool.and_eq_true] at kept
      refine ⟨kept.1, ?_⟩
      rcases store_frame ok ⟨m.1, .narinfo m.2⟩ with same | ⟨_, _, _, _, _, _, _, put⟩ |
        ⟨r, hr, flying, at_⟩
      · rw [same]
        exact stored
      · rw [put]
        exact fun h => nomatch h
      · have condemned := base.doomed (.narinfo m.2) (.inr ⟨r, hr, flying, by rw [at_]⟩)
        obtain ⟨o, ho, hash, alive⟩ := isActive_iff.mp active
        rw [condemned o ho hash] at alive
        cases alive
  | copyBegin id key source destination now =>
    simp only [allowed, Bool.and_eq_true, Bool.not_eq_true', decide_eq_false_iff_not] at ok
    cases seen : s.cache.presence ⟨source, key⟩ with
    | missing => simp [seen] at ok
    | deleting i => simp [seen] at ok
    | present i =>
      simp only [seen, Bool.and_eq_true, Bool.not_eq_true', Rules.strict, ite_true] at ok
      obtain ⟨apart, clean, admitted⟩ := ok
      simp only [apply, seen]
      have unused : ∀ t ∈ s.cache.tickets, t.id ≠ id := by
        simp only [Hub.Cache.allowed, Bool.and_eq_true] at admitted
        have none_ := admitted.1.1.1.1.1
        simp only [findTicket, Option.isNone_iff_eq_none, List.find?_eq_none,
          decide_eq_true_eq] at none_
        exact none_
      have stored : s.cache.store ⟨source, key⟩ = some i := by
        have agrees := base.presence_exact ⟨source, key⟩ clean
        rw [seen] at agrees
        exact agrees
      refine ⟨fun c hc => ?_, ?_, inv.marks⟩
      · rcases List.mem_append.mp hc with old | new
        · obtain ⟨t, ht, rest⟩ := inv.rows c old
          exact ⟨t, List.mem_append_left _ ht, rest⟩
        · rw [List.mem_singleton.mp new]
          exact ⟨_, List.mem_append_right _ (List.mem_singleton.mpr rfl), rfl, rfl, rfl,
            fun same => apart same.symm, stored, fun wr => nomatch wr⟩
      · refine List.pairwise_append.mpr ⟨inv.one, List.pairwise_singleton _ _, fun a ha b hb => ?_⟩
        rw [List.mem_singleton.mp hb]
        obtain ⟨t, ht, idT, _⟩ := inv.rows a ha
        exact fun same => unused t ht (idT.trans same)
  | transfer id =>
    cases copy : findCopy s.copies id with
    | none => simp [allowed, copy] at ok
    | some c =>
      cases found : findTicket s.cache.tickets id with
      | none => simp [allowed, copy, found] at ok
      | some t0 =>
        simp only [allowed, copy, found, Bool.and_eq_true, decide_eq_true_eq] at ok
        simp only [apply, copy, Hub.Cache.apply, found]
        obtain ⟨ht0, rfl⟩ := findTicket_some found
        have hc := List.mem_of_find?_eq_some copy
        have ticketC : c.ticket = t0.id := by simpa using List.find?_some copy
        refine ⟨fun c2 hc2 => ?_, inv.one, fun m hm => ?_⟩
        · obtain ⟨t2, ht2, id2, act2, size2, apart2, source2, written2⟩ := inv.rows c2 hc2
          by_cases named : t2.id = t0.id
          · -- This copy's own ticket: the object written is the source's.
            have isT : t2 = t0 := same_ticket quota.distinct ht2 ht0 named
            subst isT
            have isC : c2 = c := same_copy inv.one hc2 hc (by rw [← id2, ticketC])
            subst isC
            have row : Ticket.touch t2.id Ticket.putRow t2 = { t2 with written := true } := by
              simp [Ticket.touch, Ticket.putRow, ok.1]
            refine ⟨_, List.mem_map_of_mem ht2, ?_⟩
            rw [row]
            have away : (⟨c2.source, t2.key⟩ : Loc) ≠ ⟨t2.placement, t2.key⟩ :=
              fun same => apart2 (congrArg Loc.placement same).symm
            exact ⟨id2, act2, size2, apart2, by simpa [Store.put, away] using source2,
              fun _ => ⟨⟨c2.expect.etag, t2.size, s.cache.nextUpload⟩, by simp [Store.put], rfl,
                size2⟩⟩
          · have row : Ticket.touch t0.id Ticket.putRow t2 = t2 := by
              simp [Ticket.touch, named]
            have other : ∀ p, (⟨p, t2.key⟩ : Loc) ≠ ⟨t0.placement, t0.key⟩ := by
              intro p same
              exact named (ex.solo t2 ht2 t0 ht0 act2 ok.1 (congrArg Loc.key same))
            refine ⟨t2, row ▸ List.mem_map_of_mem ht2, id2, act2, size2, apart2, ?_, fun wr => ?_⟩
            · simpa [Store.put, other] using source2
            · obtain ⟨i, stored, rest⟩ := written2 wr
              exact ⟨i, by simpa [Store.put, other] using stored, rest⟩
        · obtain ⟨active, stored⟩ := inv.marks m hm
          refine ⟨active, ?_⟩
          by_cases here : (⟨m.1, .narinfo m.2⟩ : Loc) = ⟨t0.placement, t0.key⟩
          · simp [Store.put, here]
          · simpa [Store.put, here] using stored
  | placementComplete placement hash =>
    simp only [allowed, Bool.and_eq_true, Bool.not_eq_true'] at ok
    refine ⟨inv.rows, inv.one, fun m hm => ?_⟩
    rcases List.mem_append.mp hm with old | new
    · exact inv.marks m old
    · rw [List.mem_singleton.mp new]
      refine ⟨ok.1.1, ?_⟩
      have agrees := base.presence_exact ⟨placement, .narinfo hash⟩ ok.2
      cases seen : s.cache.presence ⟨placement, .narinfo hash⟩ with
      | present i =>
        rw [seen] at agrees
        have stored : s.cache.store ⟨placement, .narinfo hash⟩ = some i := agrees
        exact fun gone => nomatch stored.symm.trans gone
      | missing => simp [Pres.isPresent, seen] at ok
      | deleting i => simp [Pres.isPresent, seen] at ok
  | placementClear placement hash =>
    exact ⟨inv.rows, inv.one, fun m hm => inv.marks m (List.mem_filter.mp hm).1⟩

/-- **The copies and the marks are true in every reachable state.** -/
theorem Inv.reach (reach : Reachable w tm s) : Inv s := by
  have both : Hub.Cache.Reachable w tm s.cache ∧ Inv s :=
    Star.invariant (step := Step w tm)
      (inv := fun s => Hub.Cache.Reachable w tm s.cache ∧ Inv s)
      (fun _ _ inv step => ⟨Star.trans inv.1 (step_cache step), inv.2.step inv.1 step⟩) reach
      ⟨Star.refl _, Inv.initial⟩
  exact both.2

/-! ## The pipeline's guarantees, of a cache that replicates -/

/-- **Replication never makes a narinfo visible before its archive and its
references.** In every reachable state, on every placement, a stored narinfo
has the narinfo and the archive of every store path in its closure stored
beside it. -/
theorem copy_never_breaks_closure (reach : Reachable w tm s) {p : Placement} {h r : Hash}
    (stored : s.cache.store ⟨p, .narinfo h⟩ ≠ none) (member : Closure w h r) :
    s.cache.store ⟨p, .narinfo r⟩ ≠ none ∧ s.cache.store ⟨p, .nar (w.narOf r)⟩ ≠ none :=
  served_closure_present (cache_reachable reach) stored member

/-- **Copies stay within the quota.** The bytes reserved by active tickets,
copies included, and the bytes committed never exceed the quota. -/
theorem copy_within_quota (reach : Reachable w tm s) :
    reservedOf s.cache.tickets + s.cache.used ≤ w.quota :=
  Nat.le_trans (Nat.le_add_right _ _) (quota_never_exceeded (cache_reachable reach))

/-- **A copy's ticket fences its keys.** No key a holding ticket guards, a
copy's destination ticket included, has an unfinished deletion job or a
delete request in flight, on any placement. -/
theorem copy_ticket_fences (reach : Reachable w tm s) {t : Ticket} (ht : t ∈ s.cache.tickets)
    (holds : t.holds = true) {k : Key} (guards : t.guards w k = true) :
    ¬ Deleting s.cache.jobs.jobs s.cache.receipts k :=
  (Hub.Cache.Inv.reach (cache_reachable reach)).fence t ht holds k guards

/-! ## What a copy row and a mark mean -/

/-- **A transferred object is the source's content.** In every reachable
state a copy row has an active destination ticket, and if bytes were written
under it the destination holds an object with the tag and the size the
inventory observed at the source. -/
theorem transferred_is_source (reach : Reachable w tm s) {c : Copy} (hc : c ∈ s.copies) :
    ∃ t ∈ s.cache.tickets, t.id = c.ticket ∧ t.active = true ∧
      (t.written = true → ∃ i, s.cache.store ⟨t.placement, t.key⟩ = some i ∧
        i.etag = c.expect.etag ∧ i.size = c.expect.size) := by
  obtain ⟨t, ht, id, act, _, _, _, written⟩ := (Inv.reach reach).rows c hc
  exact ⟨t, ht, id, act, written⟩

/-- **The source does not change during a copy.** In every reachable state
the source location of a copy in progress holds exactly the object the
inventory observed. -/
theorem source_unchanged (reach : Reachable w tm s) {c : Copy} (hc : c ∈ s.copies) :
    ∃ t ∈ s.cache.tickets, t.id = c.ticket ∧ t.placement ≠ c.source ∧
      s.cache.store ⟨c.source, t.key⟩ = some c.expect := by
  obtain ⟨t, ht, id, _, _, apart, source, _⟩ := (Inv.reach reach).rows c hc
  exact ⟨t, ht, id, apart, source⟩

/-- **A copy in progress can always transfer.** The comparison of the source
version never refuses a transfer in a reachable state. -/
theorem transfer_enabled (reach : Reachable w tm s) {c : Copy} (hc : c ∈ s.copies) :
    allowed .strict w tm s (.transfer c.ticket) = true := by
  have inv := Inv.reach reach
  obtain ⟨t, ht, id, act, _, _, source, _⟩ := inv.rows c hc
  have distinct := (QuotaInv.reach (cache_reachable reach)).distinct
  have found : findTicket s.cache.tickets c.ticket = some t := id ▸ findTicket_of_mem distinct ht
  simp [allowed, findCopy_of_mem inv.one hc, found, act, source]

/-- **A placement marked complete holds the whole closure.** In every
reachable state, a store path marked complete on a placement is an active
object, and the narinfo and the archive of every store path in its closure
are stored on that placement. -/
theorem complete_holds_closure (reach : Reachable w tm s) {p : Placement} {h : Hash}
    (marked : (p, h) ∈ s.complete) :
    isActive s.cache.objects h = true ∧
      ∀ r, Closure w h r →
        s.cache.store ⟨p, .narinfo r⟩ ≠ none ∧ s.cache.store ⟨p, .nar (w.narOf r)⟩ ≠ none := by
  obtain ⟨active, stored⟩ := (Inv.reach reach).marks (p, h) marked
  exact ⟨active, fun r member => copy_never_breaks_closure reach stored member⟩

/-- **A mark does not outlive its object.** After a pipeline step that
leaves a store path inactive, tombstoned or removed, no placement is marked
complete for it. -/
theorem mark_dropped_with_object (e : Hub.Cache.Event) {p : Placement} {h : Hash}
    (inactive : isActive (Hub.Cache.apply .strict w tm s.cache e).objects h = false) :
    (p, h) ∉ (apply .strict w tm s (.cache e)).complete := by
  intro marked
  have kept : (p, h) ∈ s.complete.filter (keepMark (Hub.Cache.apply .strict w tm s.cache e)) := by
    simpa [apply, Rules.strict] using marked
  have keep := (List.mem_filter.mp kept).2
  simp [keepMark, inactive] at keep

end Hub.Cache.Replicate
