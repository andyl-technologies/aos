import Hub.Cache.ReplicateInvariant

/-!
# Repair: an object on one placement can be copied onto any other

A placement that lacks an object another placement holds can get it back.
This module proves the exit: from every reachable state in which the copy is
admitted, three steps put the object on the destination.

## The run

1. `copyBegin`: the destination ticket is admitted and the copy row
   written.
2. `transfer`: the provider's server-side copy lands. It is never refused,
   because the source cannot change while the destination ticket is active
   (`Hub.Cache.Replicate.transfer_enabled`).
3. `ticketComplete`: the Hub observed the object on the destination. The
   ticket is then uncovered, and the next inventory covers it and records
   the destination `present`, after which the placement can be marked
   complete for the store paths whose narinfo it now holds.

The run needs no clock assumption and no other actor. If the replicator
dies after step 1 or step 2 the ticket is recovered like any upload ticket
(`Hub.Cache.ticket_can_leave_active`), the copy row goes with it, and the
copy is begun again under a new ticket.

## What must hold for the copy to be admitted

`admission` spells out the guard of the first step:

* the source's presence row records an object, and no ticket may have
  changed the key since the inventory that recorded it;
* the ticket identity is unused, and no ticket is active on the key (on any
  placement: one writer per key);
* the object's size fits the quota beside what is reserved and committed;
* the key is not being deleted: no unfinished deletion job and no delete
  request in flight for it, on any placement;
* for a narinfo, its archive and the narinfo of every other store path it
  refers to are stored on the destination and are not being deleted.

The last condition is what orders the repair of a whole store path: the
archive and the referenced store paths first, the narinfo last. Each of
those is one application of `object_can_be_repaired`; the conditions of each
are established by the ones before it and by the pipeline's own exits.
`Hub.Cache.ReplicateClosure` proves the composition: from a calm cache the
whole closure is copied and the placement marked complete.

## Theorems

* `not_deleting_iff`: what "not being deleted" means for the guard's two
  tests.
* `admission`: the explicit conditions admit a ticket.
* `copy_can_complete`: **an admitted copy can run to completion**, leaving
  the destination with an object of the source's tag and size.
* `object_can_be_repaired`: **an object stored on one placement can be
  repaired onto any other**, under the explicit conditions.
-/

namespace Hub.Cache.Replicate

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

/-- A key that is not being deleted passes the guard's two tests. -/
theorem not_deleting_iff {jobs : List DelJob} {receipts : List Receipt} {k : Key}
    (quiet : ¬ Deleting jobs receipts k) : liveOn jobs k = false ∧ flyingOn receipts k = false := by
  constructor
  · cases busy : liveOn jobs k with
    | false => rfl
    | true =>
      simp only [liveOn, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq, DelJob.live,
        Bool.not_eq_true'] at busy
      obtain ⟨j, hj, live, key⟩ := busy
      exact absurd (.inl ⟨j, hj, live, key⟩) quiet
  · cases busy : flyingOn receipts k with
    | false => rfl
    | true =>
      simp only [flyingOn, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq] at busy
      obtain ⟨r, hr, flying, key⟩ := busy
      exact absurd (.inr ⟨r, hr, flying, key⟩) quiet

/-- **What admits a ticket.** An unused identity, no active ticket on the
key, room in the quota, a key that is not being deleted, and, for a narinfo,
its archive and its references stored on the placement and not being
deleted. -/
theorem admission {c : Hub.Cache.State} {id size now : Nat} {key : Key} {placement : Placement}
    (unused : findTicket c.tickets id = none)
    (idle : ∀ t ∈ c.tickets, t.active = true → t.key ≠ key)
    (room : c.reserved + c.used + c.held + size ≤ w.quota)
    (quiet : ¬ Deleting c.jobs.jobs c.receipts key)
    (closure : ∀ h, key = .narinfo h → ∀ d ∈ needs w h,
      c.store ⟨placement, d⟩ ≠ none ∧ ¬ Deleting c.jobs.jobs c.receipts d) :
    Hub.Cache.allowed .strict w tm c (.ticketBegin id key placement size now) = true := by
  have free : (c.tickets.any fun t => t.active && decide (t.key = key)) = false := by
    simp only [List.any_eq_false, Bool.and_eq_true, decide_eq_true_eq, not_and]
    exact idle
  obtain ⟨noJob, noRequest⟩ := not_deleting_iff quiet
  cases key with
  | nar n => simp [Hub.Cache.allowed, unused, free, room, noJob, noRequest]
  | narinfo h =>
    simp only [Hub.Cache.allowed, unused, free, room, noJob, noRequest, Option.isNone_none,
      Bool.not_false, Bool.and_self, decide_true, Bool.true_and, List.all_eq_true,
      Bool.and_eq_true, Bool.not_eq_true']
    intro d hd
    obtain ⟨stored, still⟩ := closure h rfl d hd
    obtain ⟨dJob, dRequest⟩ := not_deleting_iff still
    exact ⟨⟨Option.isSome_iff_ne_none.mpr stored, dJob⟩, dRequest⟩

/-- **An admitted copy can run to completion.** From every reachable state
in which the source's presence row records an object no ticket may have
changed, and a ticket on the destination for that object's size is admitted,
three steps (begin, transfer, complete) reach a state where the destination
holds an object with the source's tag and size, the source still holds its
own, and the destination ticket is completed and waits for an inventory. -/
theorem copy_can_complete (reach : Reachable w tm s) {id now : Nat} {key : Key}
    {source destination : Placement} {i : Identity} (apart : source ≠ destination)
    (seen : s.cache.presence ⟨source, key⟩ = .present i)
    (clean : dirtyOn s.cache.tickets key = false)
    (admitted : Hub.Cache.allowed .strict w tm s.cache
      (.ticketBegin id key destination i.size now) = true) :
    CanReach (Step w tm)
      (fun t =>
        (∃ j, t.cache.store ⟨destination, key⟩ = some j ∧ j.etag = i.etag ∧ j.size = i.size) ∧
          t.cache.store ⟨source, key⟩ = some i ∧
          ∃ ticket ∈ t.cache.tickets, ticket.id = id ∧ ticket.uncovered = true) s := by
  have stored : s.cache.store ⟨source, key⟩ = some i := by
    have agrees := (Hub.Cache.Inv.reach (cache_reachable reach)).presence_exact ⟨source, key⟩ clean
    rw [seen] at agrees
    exact agrees
  -- Step 1: the destination ticket and the copy row.
  have ok1 : allowed .strict w tm s (.copyBegin id key source destination now) = true := by
    simp [allowed, apart, seen, clean, admitted, Rules.strict]
  obtain ⟨s1, is1⟩ : ∃ s1, s1 = apply .strict w tm s (.copyBegin id key source destination now) :=
    ⟨_, rfl⟩
  have reach1 : Reachable w tm s1 := Star.tail reach ⟨_, ok1, is1⟩
  have cache1 : s1.cache =
      Hub.Cache.apply .strict w tm s.cache (.ticketBegin id key destination i.size now) := by
    rw [is1]
    simp only [apply, seen]
  have copies1 : s1.copies = s.copies ++ [⟨id, source, i⟩] := by
    rw [is1]
    simp only [apply, seen]
  have copy : (⟨id, source, i⟩ : Copy) ∈ s1.copies := by
    rw [copies1]
    exact List.mem_append_right _ (List.mem_singleton.mpr rfl)
  have inv1 := Inv.reach reach1
  obtain ⟨t1, ht1, id1, act1, size1, away1, _, _⟩ := inv1.rows _ copy
  have key1 : t1.key = key ∧ t1.placement = destination := by
    rw [cache1] at ht1
    rcases List.mem_append.mp ht1 with old | new
    · have none_ : findTicket s.cache.tickets id = none := by
        simp only [Hub.Cache.allowed, Bool.and_eq_true] at admitted
        exact Option.isNone_iff_eq_none.mp admitted.1.1.1.1.1
      simp only [findTicket, List.find?_eq_none, decide_eq_true_eq] at none_
      exact absurd id1 (none_ t1 old)
    · rw [List.mem_singleton.mp new]
      exact ⟨rfl, rfl⟩
  have distinct1 := (QuotaInv.reach (cache_reachable reach1)).distinct
  have named1 : t1.id = id := id1
  have found1 : findTicket s1.cache.tickets id = some t1 :=
    (congrArg (findTicket s1.cache.tickets) named1).symm.trans (findTicket_of_mem distinct1 ht1)
  have store1 : s1.cache.store = s.cache.store := by rw [cache1]; rfl
  -- Step 2: the bytes.
  have ok2 : allowed .strict w tm s1 (.transfer id) = true := transfer_enabled reach1 copy
  obtain ⟨s2, is2⟩ : ∃ s2, s2 = apply .strict w tm s1 (.transfer id) := ⟨_, rfl⟩
  have reach2 : Reachable w tm s2 := Star.tail reach1 ⟨_, ok2, is2⟩
  have cache2 : s2.cache = Hub.Cache.apply .strict w tm s1.cache (.upload id i.etag) := by
    rw [is2]
    simp only [apply, findCopy_of_mem inv1.one copy]
  have store2 : s2.cache.store =
      s1.cache.store.put ⟨t1.placement, t1.key⟩ ⟨i.etag, t1.size, s1.cache.nextUpload⟩ := by
    rw [cache2]
    simp only [Hub.Cache.apply, found1]
  have ht2 : Ticket.touch id Ticket.putRow t1 ∈ s2.cache.tickets := by
    rw [cache2]
    simp only [Hub.Cache.apply, found1]
    exact List.mem_map_of_mem ht1
  have row2 : Ticket.touch id Ticket.putRow t1 = { t1 with written := true } := by
    simp [Ticket.touch, Ticket.putRow, named1, act1]
  rw [row2] at ht2
  have distinct2 := (QuotaInv.reach (cache_reachable reach2)).distinct
  have found2 : findTicket s2.cache.tickets id = some { t1 with written := true } :=
    (congrArg (findTicket s2.cache.tickets) named1).symm.trans (findTicket_of_mem distinct2 ht2)
  have act2 : ({ t1 with written := true } : Ticket).active = true := act1
  -- Step 3: the Hub observes the object and completes the ticket.
  have ok3 : allowed .strict w tm s2 (.cache (.ticketComplete id now)) = true := by
    simp [allowed, Hub.Cache.allowed, found2, act2, clientStep]
  obtain ⟨s3, is3⟩ : ∃ s3, s3 = apply .strict w tm s2 (.cache (.ticketComplete id now)) :=
    ⟨_, rfl⟩
  have cache3 : s3.cache = Hub.Cache.apply .strict w tm s2.cache (.ticketComplete id now) := by
    rw [is3]
    rfl
  have store3 : s3.cache.store = s2.cache.store := by
    rw [cache3]
    simp only [Hub.Cache.apply, settleTicket, found2]
  have done : ({ t1 with written := true } : Ticket).completeRow s2.cache.inventory.begun now ∈
      s3.cache.tickets := by
    rw [cache3]
    simp only [Hub.Cache.apply, settleTicket, found2]
    have row : Ticket.touch id (Ticket.completeRow s2.cache.inventory.begun now)
        { t1 with written := true } =
        ({ t1 with written := true } : Ticket).completeRow s2.cache.inventory.begun now := by
      simp [Ticket.touch, named1]
    exact row ▸ List.mem_map_of_mem ht2
  refine ⟨s3, Star.tail (Star.tail (Star.single ⟨_, ok1, is1⟩) ⟨_, ok2, is2⟩) ⟨_, ok3, is3⟩,
    ?_, ?_, _, done, ?_, ?_⟩
  · refine ⟨⟨i.etag, t1.size, s1.cache.nextUpload⟩, ?_, rfl, size1⟩
    rw [store3, store2, ← key1.1, ← key1.2]
    simp [Store.put]
  · have other : (⟨source, key⟩ : Loc) ≠ ⟨t1.placement, t1.key⟩ := by
      rw [key1.2]
      exact fun same => apart (congrArg Loc.placement same)
    rw [store3, store2, Store.put_other _ _ other, store1]
    exact stored
  · have keeps := ({ t1 with written := true } : Ticket).completeRow_keeps
      s2.cache.inventory.begun now
    exact keeps.1.trans named1
  · simp [Ticket.completeRow, act2, Ticket.uncovered]

/-- **An object stored on one placement can be repaired onto any other.**
From every reachable state in which

* the last inventory recorded the object on the source and no ticket may
  have changed its key since,
* the ticket identity is unused and no ticket is active on the key,
* the object's size fits the quota,
* the key is not being deleted, and
* for a narinfo, its archive and the narinfo of every other store path it
  refers to are stored on the destination and are not being deleted,

a run of three steps reaches a state where the destination holds an object
with the source's tag and size and the source still holds its own. -/
theorem object_can_be_repaired (reach : Reachable w tm s) {id now : Nat} {key : Key}
    {source destination : Placement} {i : Identity} (apart : source ≠ destination)
    (seen : s.cache.presence ⟨source, key⟩ = .present i)
    (clean : dirtyOn s.cache.tickets key = false)
    (unused : findTicket s.cache.tickets id = none)
    (idle : ∀ t ∈ s.cache.tickets, t.active = true → t.key ≠ key)
    (room : s.cache.reserved + s.cache.used + s.cache.held + i.size ≤ w.quota)
    (quiet : ¬ Deleting s.cache.jobs.jobs s.cache.receipts key)
    (closure : ∀ h, key = .narinfo h → ∀ d ∈ needs w h,
      s.cache.store ⟨destination, d⟩ ≠ none ∧ ¬ Deleting s.cache.jobs.jobs s.cache.receipts d) :
    CanReach (Step w tm)
      (fun t =>
        (∃ j, t.cache.store ⟨destination, key⟩ = some j ∧ j.etag = i.etag ∧ j.size = i.size) ∧
          t.cache.store ⟨source, key⟩ = some i ∧
          ∃ ticket ∈ t.cache.tickets, ticket.id = id ∧ ticket.uncovered = true) s :=
  copy_can_complete (now := now) reach apart seen clean
    (admission unused idle room quiet closure)

end Hub.Cache.Replicate
