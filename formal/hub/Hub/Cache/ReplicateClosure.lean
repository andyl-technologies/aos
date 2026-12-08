import Hub.Cache.ReplicateRepair
import Hub.Cache.Ready

/-!
# Repair of a whole store path

`Hub.Cache.Replicate.object_can_be_repaired` copies one key, given that the
key is clean and idle, that nothing is deleting it, and that the
destination already holds what the key needs. This module discharges those
conditions for a whole store path: **a placement that holds a live store
path can give its whole closure to any other placement, which is then
marked complete for it.** What remains as a hypothesis is room in the quota
for the objects the destination lacks, and that references are acyclic.

## Two runs

The statement has two parts, and the split is forced.

1. **A cache that replicates can always come to rest**
   (`can_become_calm`). Copies in progress are ended, by completing a
   ticket that has its bytes and aborting one that has none; then the
   pipeline comes to rest (`Hub.Cache.can_come_to_rest`) and publishes one
   more inventory, whose observation is the store. The state reached is
   `Calm`: no copy row, no ticket fencing anything, no deletion in
   progress, no inventory building, and every presence row exactly what is
   stored.

2. **From a calm cache the closure is copied and marked**
   (`closure_can_be_repaired`). The run copies each key the destination
   lacks, the narinfos a store path refers to before its archive, its
   archive before its narinfo, and publishes an inventory after each copy,
   so the next copy again starts from a calm cache. The last step marks the
   destination complete.

The two are not joined into one statement "from every reachable state in
which a placement holds the closure", because the pipeline's theorem that a
cache comes to rest promises a run, not which steps it takes: nothing it
states excludes that the run applies a collection plan that was already
recorded and tombstones the store path. Joining the two parts needs the
pipeline's theorem to say that its run tombstones nothing. Until it does,
the statement is: come to rest, and if the store path is still live there,
repair it.

## What a copy between inventories does

`copied` is the pipeline's state after one copy (begin, transfer, complete);
`copied_spec` says what changed: one object is stored on the destination,
the committed bytes grew by at most its size, and no ticket is active.
Publishing an inventory then covers the copy's ticket, so no ticket fences
anything and every presence row is again what is stored (`copy_key`).

Each key therefore costs one inventory. Copies of different keys could
share an inventory; the run here does not try to, since it proves that the
repair is possible, not that it is fast.

## The quota

`owed` is what a key will cost: the size of the source's object if the
destination lacks the key, and nothing if it has it. The hypothesis is

```text
reserved + used + held + sum of owed over a list of keys <= quota
```

at the calm state, for any list that contains the narinfo and the archive
of every store path in the closure. Taking the list to be exactly those
keys, each once, makes the sum the bytes of the closure's objects not yet
on the destination, which is what the copies commit. A key listed twice is
counted twice.

## Theorems

* `findTicket_touch`, `findTicket_new`, `mem_le_sum`, `fresh_unused`: rows
  found by identity, and an identity no ticket has.
* `copyRow_found`, `begun_eq`: the copy's ticket once begun and once
  written.
* `copied_spec`: what one copy changes in the pipeline's state.
* `copy_steps`: the three steps of a copy, as steps of the layer.
* `lift_run`: with no copy in progress, every run of the pipeline is a run
  of the layer.
* `copies_can_end`: every copy in progress can be ended.
* `calm_published`: an inventory of a quiet cache with no active ticket
  leaves it calm.
* `can_become_calm`: **from every reachable state a run reaches a calm
  cache.**
* `owed_put_self`, `owed_put_le`, `owed_missing`, `sum_le`, `sum_drop`: the
  arithmetic of the budget.
* `Onward.refl`, `Onward.trans`: progress of a repair composes.
* `copy_key`: one key is copied and an inventory published, from a calm
  cache to a calm cache.
* `closure_trans`: a member of a member's closure is a member.
* `copy_closure`: the closure of a store path is copied, dependencies
  first.
* `closure_can_be_repaired`: **from a calm cache, a live store path held by
  one placement can be copied whole onto any other and marked complete
  there.**
* `repaired_holds_closure`: the state reached has the narinfo and the
  archive of every store path in the closure on the destination.
-/

namespace Hub.Cache.Replicate

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

/-! ## Rows found by identity -/

/-- Touching the rows with an identity touches the row found by it. -/
theorem findTicket_touch {f : Ticket → Ticket} (keeps : ∀ t, (f t).id = t.id) (id : Nat) :
    ∀ tickets : List Ticket,
      findTicket (tickets.map (Ticket.touch id f)) id = (findTicket tickets id).map f
  | [] => rfl
  | t :: rest => by
    have ih := findTicket_touch keeps id rest
    simp only [findTicket] at ih ⊢
    by_cases named : t.id = id
    · simp [Ticket.touch, named, keeps]
    · simpa [Ticket.touch, named] using ih

/-- A ticket appended under an unused identity is found by it. -/
theorem findTicket_new {tickets : List Ticket} {id : Nat}
    (unused : findTicket tickets id = none) (t : Ticket) (named : t.id = id) :
    findTicket (tickets ++ [t]) id = some t := by
  simp only [findTicket] at unused ⊢
  simp [List.find?_append, unused, named]

omit [Placements] in
/-- A member of a list of numbers is at most their sum. -/
theorem mem_le_sum : ∀ {l : List Nat} {x : Nat}, x ∈ l → x ≤ l.sum
  | y :: rest, x, mem => by
    rcases List.mem_cons.mp mem with rfl | later
    · simp only [List.sum_cons]
      omega
    · have := mem_le_sum later
      simp only [List.sum_cons]
      omega

/-- An identity no ticket has. -/
def fresh (c : Hub.Cache.State) : Nat := (c.tickets.map (·.id)).sum + 1

/-- No ticket has the fresh identity. -/
theorem fresh_unused (c : Hub.Cache.State) : findTicket c.tickets (fresh c) = none := by
  simp only [findTicket, List.find?_eq_none, decide_eq_true_eq]
  intro t ht named
  have := mem_le_sum (List.mem_map_of_mem (f := (·.id)) ht)
  simp only [fresh] at named
  omega

/-! ## One copy -/

/-- The destination ticket of a copy, as it is begun. -/
def copyRow (tm : Timing) (id : Nat) (key : Key) (destination : Placement) (i : Identity) :
    Ticket :=
  { id := id, key := key, placement := destination, size := i.size,
    expires := 0 + tm.ticketLifetime, phase := .active, written := false, finished := none }

/-- The copy's ticket is found once begun, and found written once the bytes
landed. -/
theorem copyRow_found {tickets : List Ticket} {id : Nat} (unused : findTicket tickets id = none)
    (tm : Timing) (key : Key) (destination : Placement) (i : Identity) :
    findTicket (tickets ++ [copyRow tm id key destination i]) id =
        some (copyRow tm id key destination i) ∧
      findTicket ((tickets ++ [copyRow tm id key destination i]).map
          (Ticket.touch id Ticket.putRow)) id =
        some { copyRow tm id key destination i with written := true } := by
  have found := findTicket_new unused (copyRow tm id key destination i) rfl
  refine ⟨found, ?_⟩
  rw [findTicket_touch (fun t => t.putRow_keeps.1) id, found]
  rfl

/-- Beginning a copy's ticket appends its row and reserves its size. -/
theorem begun_eq (c : Hub.Cache.State) (id : Nat) (key : Key) (destination : Placement)
    (i : Identity) :
    Hub.Cache.apply .strict w tm c (.ticketBegin id key destination i.size 0) =
      { c with tickets := c.tickets ++ [copyRow tm id key destination i],
               reserved := c.reserved + i.size } :=
  rfl

/-- The pipeline's state after one copy: a ticket is begun on the
destination, the bytes land under it, and the ticket is completed. -/
def copied (w : World) (tm : Timing) (c : Hub.Cache.State) (id : Nat) (key : Key)
    (destination : Placement) (i : Identity) : Hub.Cache.State :=
  Hub.Cache.apply .strict w tm
    (Hub.Cache.apply .strict w tm
      (Hub.Cache.apply .strict w tm c (.ticketBegin id key destination i.size 0))
      (.upload id i.etag))
    (.ticketComplete id 0)

/-- **What one copy changes.** The destination stores an object with the
source's tag and size; jobs, requests, the catalog, the reservation, and the
held bytes are as before; the committed bytes grew by at most the object's
size; and, if no ticket fenced anything before, no ticket is active. -/
theorem copied_spec (c : Hub.Cache.State) {id : Nat} (key : Key) (destination : Placement)
    (i : Identity) (unused : findTicket c.tickets id = none) :
    (copied w tm c id key destination i).store =
        c.store.put ⟨destination, key⟩ ⟨i.etag, i.size, c.nextUpload⟩ ∧
      (copied w tm c id key destination i).jobs = c.jobs ∧
      (copied w tm c id key destination i).receipts = c.receipts ∧
      (copied w tm c id key destination i).objects = c.objects ∧
      (copied w tm c id key destination i).reserved = c.reserved ∧
      (copied w tm c id key destination i).held = c.held ∧
      (copied w tm c id key destination i).used ≤ c.used + i.size ∧
      (c.inventory.building = none →
        (copied w tm c id key destination i).inventory.building = none) ∧
      (anyHolds c.tickets = false →
        anyActive (copied w tm c id key destination i).tickets = false) := by
  obtain ⟨found1, found2⟩ := copyRow_found unused tm key destination i
  have shape : copied w tm c id key destination i =
      { c with
        store := c.store.put ⟨destination, key⟩ ⟨i.etag, i.size, c.nextUpload⟩
        nextUpload := c.nextUpload + 1
        tickets := ((c.tickets ++ [copyRow tm id key destination i]).map
          (Ticket.touch id Ticket.putRow)).map
          (Ticket.touch id (Ticket.completeRow c.inventory.begun 0))
        inventory := { c.inventory with
          building := c.inventory.building.map fun b => { b with touched := key :: b.touched } }
        reserved := c.reserved + i.size - i.size
        used := c.used - chargeAt c.ledger ⟨destination, key⟩ + i.size
        ledger := recharge c.ledger ⟨destination, key⟩ i.size
        epoch := c.epoch + 1 } := by
    unfold copied
    rw [begun_eq]
    simp only [Hub.Cache.apply, settleTicket, found1, found2]
    rfl
  rw [shape]
  refine ⟨rfl, rfl, rfl, rfl, ?_, rfl, ?_, ?_, ?_⟩
  · show c.reserved + i.size - i.size = c.reserved
    omega
  · show c.used - chargeAt c.ledger ⟨destination, key⟩ + i.size ≤ c.used + i.size
    omega
  · intro idle
    show Option.map _ c.inventory.building = none
    rw [idle]
    rfl
  · intro noHolds
    simp only [anyHolds, List.any_eq_false] at noHolds
    simp only [anyActive, List.any_eq_false, List.mem_map, List.mem_append, List.mem_singleton]
    rintro t ⟨t1, ⟨t0, old | new, rfl⟩, rfl⟩
    · have idle : t0.active = false := by
        have := noHolds t0 old
        simp only [Ticket.holds, Bool.or_eq_true, not_or] at this
        simpa using this.1
      simp [Ticket.touch, Ticket.putRow, Ticket.completeRow, idle]
    · subst new
      simp [Ticket.touch, Ticket.putRow, Ticket.completeRow, Ticket.active, copyRow]

/-- **The three steps of a copy are steps of the layer.** From a state with
no copy in progress and no ticket fencing anything, where the source's
presence row records the object it stores and the destination ticket is
admitted, the layer reaches the state whose pipeline part is `copied`, again
with no copy in progress. -/
theorem copy_steps {id : Nat} {key : Key} {source destination : Placement} {i : Identity}
    (noCopies : s.copies = []) (noHolds : anyHolds s.cache.tickets = false)
    (apart : source ≠ destination) (seen : s.cache.presence ⟨source, key⟩ = .present i)
    (stored : s.cache.store ⟨source, key⟩ = some i)
    (admitted : Hub.Cache.allowed .strict w tm s.cache
      (.ticketBegin id key destination i.size 0) = true) :
    ∃ t, Star (Step w tm) s t ∧ t.cache = copied w tm s.cache id key destination i ∧
      t.copies = [] := by
  have unused : findTicket s.cache.tickets id = none := by
    simp only [Hub.Cache.allowed, Bool.and_eq_true] at admitted
    exact Option.isNone_iff_eq_none.mp admitted.1.1.1.1.1
  obtain ⟨found1, found2⟩ := copyRow_found unused tm key destination i
  have clean : dirtyOn s.cache.tickets key = false := clean_of_no_holds noHolds key
  -- Begin.
  have ok1 : allowed .strict w tm s (.copyBegin id key source destination 0) = true := by
    simp [allowed, apart, seen, clean, admitted, Rules.strict]
  let s1 : State :=
    { s with
      cache := Hub.Cache.apply .strict w tm s.cache (.ticketBegin id key destination i.size 0)
      copies := [⟨id, source, i⟩] }
  have is1 : s1 = apply .strict w tm s (.copyBegin id key source destination 0) := by
    simp [apply, seen, noCopies, s1]
  -- Transfer.
  have away : (⟨source, key⟩ : Loc) ≠ ⟨destination, key⟩ :=
    fun same => apart (congrArg Loc.placement same)
  have ok2 : allowed .strict w tm s1 (.transfer id) = true := by
    have row : findCopy [(⟨id, source, i⟩ : Copy)] id = some ⟨id, source, i⟩ := by
      simp [findCopy]
    simp only [allowed, s1, row, begun_eq, found1]
    simp [copyRow, Ticket.active, stored]
  let s2 : State :=
    { s1 with cache := Hub.Cache.apply .strict w tm s1.cache (.upload id i.etag) }
  have is2 : s2 = apply .strict w tm s1 (.transfer id) := by
    simp [apply, findCopy, s1, s2]
  -- Complete.
  have ok3 : allowed .strict w tm s2 (.cache (.ticketComplete id 0)) = true := by
    simp only [allowed, clientStep, Bool.and_true, s2, s1, begun_eq]
    simp only [Hub.Cache.apply, found1, Hub.Cache.allowed, found2]
    rfl
  have quiet := (copied_spec (w := w) (tm := tm) s.cache key destination i unused).2.2.2.2.2.2.2.2
    noHolds
  refine ⟨apply .strict w tm s2 (.cache (.ticketComplete id 0)),
    Star.tail (Star.tail (Star.single ⟨_, ok1, is1⟩) ⟨_, ok2, is2⟩) ⟨_, ok3, rfl⟩, rfl, ?_⟩
  show List.filter (keepCopy (copied w tm s.cache id key destination i)) [⟨id, source, i⟩] = []
  simp only [anyActive, List.any_eq_false] at quiet
  simp only [List.filter_eq_nil_iff, List.mem_singleton, keepCopy, List.any_eq_true,
    Bool.and_eq_true, decide_eq_true_eq, not_exists, not_and]
  rintro c rfl t ht active
  exact absurd active (quiet t ht)

/-! ## Coming to rest -/

/-- **With no copy in progress, every run of the pipeline is a run of the
layer.** The only pipeline step the layer refuses is an upload under a
copy's ticket. -/
theorem lift_run {c : Hub.Cache.State} (run : Star (Hub.Cache.Step w tm) s.cache c)
    (noCopies : s.copies = []) :
    ∃ t, Star (Step w tm) s t ∧ t.cache = c ∧ t.copies = [] := by
  induction run with
  | refl => exact ⟨s, .refl s, rfl, noCopies⟩
  | tail _ step ih =>
    obtain ⟨t, run, rfl, none_⟩ := ih
    obtain ⟨e, ok, rfl⟩ := step
    have client : clientStep t.copies e = true := by
      rw [none_]
      cases e <;> simp [clientStep, findCopy]
    refine ⟨apply .strict w tm t (.cache e),
      run.tail ⟨.cache e, by simp [allowed, ok, client], rfl⟩, rfl, ?_⟩
    show List.filter _ t.copies = []
    rw [none_]
    rfl

/-- **Every copy in progress can be ended.** A copy whose bytes landed has
its ticket completed, one whose bytes did not has its ticket aborted, and
the copy row goes with the ticket. -/
theorem copies_can_end :
    ∀ (n : Nat) {s : State}, s.copies.length ≤ n → Reachable w tm s →
      ∃ t, Star (Step w tm) s t ∧ t.copies = []
  | 0, s, short, _ => ⟨s, .refl s, List.length_eq_zero_iff.mp (Nat.le_zero.mp short)⟩
  | n + 1, s, short, reach => by
    cases rows : s.copies with
    | nil => exact ⟨s, .refl s, rows⟩
    | cons c rest =>
      have inv := Inv.reach reach
      have hc : c ∈ s.copies := rows ▸ List.mem_cons_self
      obtain ⟨t, ht, named, active, _⟩ := inv.rows c hc
      have distinct := (QuotaInv.reach (cache_reachable reach)).distinct
      have found : findTicket s.cache.tickets c.ticket = some t :=
        named ▸ findTicket_of_mem distinct ht
      -- The step that takes the ticket out of `active`.
      obtain ⟨e, ok, gone⟩ : ∃ e, allowed .strict w tm s (.cache e) = true ∧
          ∀ t' ∈ (Hub.Cache.apply .strict w tm s.cache e).tickets, t'.active = true →
            t'.id ≠ c.ticket := by
        have rows_gone : ∀ (f : Ticket → Ticket), (∀ x, x.id = c.ticket → x ∈ s.cache.tickets →
            (f x).active = false) →
            ∀ t' ∈ s.cache.tickets.map (Ticket.touch c.ticket f), t'.active = true →
              t'.id ≠ c.ticket := by
          intro f dead t' ht' act
          obtain ⟨x, hx, rfl⟩ := List.mem_map.mp ht'
          by_cases same : x.id = c.ticket
          · simp only [Ticket.touch, same, ite_true] at act
            exact absurd act (by simp [dead x same hx])
          · simp [Ticket.touch, same]
        have only : ∀ x, x.id = c.ticket → x ∈ s.cache.tickets → x = t :=
          fun x same hx => same_ticket distinct hx ht (same.trans named.symm)
        cases written : t.written with
        | true =>
          refine ⟨.ticketComplete c.ticket 0,
            by simp [allowed, clientStep, Hub.Cache.allowed, found, active, written], ?_⟩
          simp only [Hub.Cache.apply, settleTicket, found]
          refine rows_gone _ fun x same hx => ?_
          rw [only x same hx]
          unfold Ticket.completeRow
          split
          · rfl
          · next no => exact absurd ⟨active, written⟩ no
        | false =>
          refine ⟨.ticketAbort c.ticket 0,
            by simp [allowed, clientStep, Hub.Cache.allowed, found, active, written], ?_⟩
          simp only [Hub.Cache.apply, found]
          refine rows_gone _ fun x same hx => ?_
          rw [only x same hx]
          unfold Ticket.abortRow
          split
          · rfl
          · next no => exact absurd ⟨active, written⟩ no
      have step : Step w tm s (apply .strict w tm s (.cache e)) := ⟨_, ok, rfl⟩
      have fewer : (apply .strict w tm s (.cache e)).copies.length ≤ n := by
        show (List.filter (keepCopy (Hub.Cache.apply .strict w tm s.cache e)) s.copies).length ≤ n
        have dropped : keepCopy (Hub.Cache.apply .strict w tm s.cache e) c = false := by
          simp only [keepCopy, List.any_eq_false, Bool.and_eq_true, decide_eq_true_eq, not_and]
          exact fun t' ht' act => gone t' ht' act
        rw [rows, List.filter_cons_of_neg (by simp [dropped])]
        have := List.length_filter_le (keepCopy (Hub.Cache.apply .strict w tm s.cache e)) rest
        rw [rows] at short
        simp only [List.length_cons] at short
        omega
      obtain ⟨u, run, none_⟩ := copies_can_end n fewer (reach.tail step)
      exact ⟨u, Star.head step run, none_⟩

/-- A cache at rest: no copy in progress, no ticket fencing anything, no
deletion in progress, no inventory building, and every presence row exactly
what is stored. -/
structure Calm (w : World) (tm : Timing) (s : State) : Prop where
  /-- The state is reachable. -/
  reach : Reachable w tm s
  /-- No copy is in progress. -/
  noCopies : s.copies = []
  /-- No ticket fences anything. -/
  noHolds : anyHolds s.cache.tickets = false
  /-- No deletion job is unfinished. -/
  noLive : anyLive s.cache.jobs.jobs = false
  /-- No delete request may still land. -/
  noFlying : anyFlying s.cache.receipts = false
  /-- No inventory attempt is building. -/
  idle : s.cache.inventory.building = none
  /-- Every presence row is exactly what is stored. -/
  exact : ∀ l, s.cache.presence l = Pres.ofObserved (s.cache.store l)

/-- The layer state after an inventory of a quiet cache is calm, when no
ticket was active before it. -/
theorem calm_published {t : State} {c : Hub.Cache.State} (reach : Reachable w tm t)
    (cache : t.cache = published w tm c) (noCopies : t.copies = []) (stamped : Stamped c)
    (noActive : anyActive c.tickets = false) (noLive : anyLive c.jobs.jobs = false)
    (noFlying : anyFlying c.receipts = false) : Calm w tm t := by
  refine ⟨reach, noCopies, ?_, cache ▸ noLive, cache ▸ noFlying, cache ▸ rfl,
    fun l => cache ▸ rfl⟩
  rw [cache]
  show anyHolds (publishTickets (c.inventory.begun + 1) (c.inventory.generation + 1) c.tickets) =
    false
  simp only [anyHolds, List.any_eq_false, publishTickets, List.mem_map]
  rintro t' ⟨x, hx, rfl⟩
  have inactive : x.active = false := by
    simp only [anyActive, List.any_eq_false] at noActive
    simpa using noActive x hx
  have released := covered_releases (generation := c.inventory.generation + 1) inactive
    fun u a hp => Nat.lt_succ_of_le (stamped x hx u a hp)
  exact fun holds => Bool.noConfusion (released.symm.trans holds)

/-- **From every reachable state a run reaches a calm cache.** Copies in
progress are ended, the pipeline comes to rest, and one more inventory is
published. -/
theorem can_become_calm (valid : tm.Valid) (reach : Reachable w tm s) :
    ∃ t, Star (Step w tm) s t ∧ Calm w tm t := by
  obtain ⟨a, runA, noCopies⟩ := copies_can_end s.copies.length (Nat.le_refl _) reach
  have reachA : Reachable w tm a := Star.trans reach runA
  obtain ⟨c, runC, noHolds, noLive, noFlying, idle, _⟩ :=
    can_come_to_rest valid (cache_reachable reachA)
  have runD : Star (Hub.Cache.Step w tm) a.cache (published w tm c) :=
    runC.trans (inventory_exact valid.lease_pos noLive noFlying idle)
  obtain ⟨t, run, cache, none_⟩ := lift_run runD noCopies
  have reachT : Reachable w tm t := Star.trans reachA run
  have noActive : anyActive c.tickets = false := by
    simp only [anyHolds, List.any_eq_false] at noHolds
    simp only [anyActive, List.any_eq_false]
    intro x hx act
    exact noHolds x hx (by simp [Ticket.holds, act])
  exact ⟨t, runA.trans run,
    calm_published reachT cache none_
      (Stamped.reach (Star.trans (cache_reachable reachA) runC)) noActive noLive noFlying⟩

/-! ## The budget -/

/-- What a key will cost a repair: the size of the source's object if the
destination lacks the key, nothing if it has it. -/
def owed (source destination : Placement) (store : Store) (k : Key) : Nat :=
  if (store ⟨destination, k⟩).isSome then 0
  else ((store ⟨source, k⟩).map (·.size)).getD 0

/-- A key just written on the destination costs nothing more. -/
theorem owed_put_self (source destination : Placement) (store : Store) (k : Key) (i : Identity) :
    owed source destination (store.put ⟨destination, k⟩ i) k = 0 := by
  simp [owed, Store.put]

/-- Writing a key on the destination raises the cost of no key. -/
theorem owed_put_le {source destination : Placement} (apart : source ≠ destination)
    (store : Store) (k : Key) (i : Identity) (x : Key) :
    owed source destination (store.put ⟨destination, k⟩ i) x ≤ owed source destination store x := by
  by_cases same : x = k
  · rw [same, owed_put_self]
    exact Nat.zero_le _
  · have there : (⟨destination, x⟩ : Loc) ≠ ⟨destination, k⟩ :=
      fun eq => same (congrArg Loc.key eq)
    have here : (⟨source, x⟩ : Loc) ≠ ⟨destination, k⟩ :=
      fun eq => apart (congrArg Loc.placement eq)
    simp [owed, Store.put, there, here]

/-- A key the destination lacks costs the size of the source's object. -/
theorem owed_missing {source destination : Placement} {store : Store} {k : Key} {i : Identity}
    (stored : store ⟨source, k⟩ = some i) (lacks : store ⟨destination, k⟩ = none) :
    owed source destination store k = i.size := by
  simp [owed, stored, lacks]

omit [Placements] in
/-- A sum of smaller terms is smaller. -/
theorem sum_le {f g : Key → Nat} (le : ∀ x, g x ≤ f x) :
    ∀ keys : List Key, (keys.map g).sum ≤ (keys.map f).sum
  | [] => Nat.le_refl _
  | k :: rest => by
    have := sum_le le rest
    have := le k
    simp only [List.map_cons, List.sum_cons]
    omega

omit [Placements] in
/-- Paying for a listed key lowers the sum by its cost. -/
theorem sum_drop {f g : Key → Nat} (le : ∀ x, g x ≤ f x) {k : Key} (zero : g k = 0) :
    ∀ {keys : List Key}, k ∈ keys → (keys.map g).sum + f k ≤ (keys.map f).sum
  | x :: rest, mem => by
    simp only [List.map_cons, List.sum_cons]
    rcases List.mem_cons.mp mem with rfl | later
    · have := sum_le le rest
      omega
    · have := sum_drop le zero later
      have := le x
      omega

/-- The bytes reserved, committed, and held, with what a list of keys will
still cost, fit the quota. -/
def Budget (w : World) (source destination : Placement) (keys : List Key)
    (c : Hub.Cache.State) : Prop :=
  c.reserved + c.used + c.held + (keys.map (owed source destination c.store)).sum ≤ w.quota

/-! ## Progress of a repair -/

/-- A later state of a repair: reached by a run, calm, with the source
untouched, nothing removed, nothing tombstoned, and the budget kept. -/
structure Onward (w : World) (tm : Timing) (source destination : Placement) (keys : List Key)
    (s t : State) : Prop where
  /-- The later state is reached by a run. -/
  run : Star (Step w tm) s t
  /-- The later state is calm. -/
  calm : Calm w tm t
  /-- The source placement stores what it stored. -/
  same : ∀ k, t.cache.store ⟨source, k⟩ = s.cache.store ⟨source, k⟩
  /-- Nothing stored was removed. -/
  kept : ∀ l, s.cache.store l ≠ none → t.cache.store l ≠ none
  /-- No active object was tombstoned. -/
  alive : ∀ h, isActive s.cache.objects h = true → isActive t.cache.objects h = true
  /-- The budget still holds. -/
  budget : Budget w source destination keys t.cache

variable {source destination : Placement} {keys : List Key}

/-- A calm state within budget is a later state of itself. -/
theorem Onward.refl (calm : Calm w tm s) (budget : Budget w source destination keys s.cache) :
    Onward w tm source destination keys s s :=
  ⟨.refl s, calm, fun _ => rfl, fun _ h => h, fun _ h => h, budget⟩

/-- Progress composes. -/
theorem Onward.trans {t u : State} (first : Onward w tm source destination keys s t)
    (second : Onward w tm source destination keys t u) :
    Onward w tm source destination keys s u :=
  ⟨first.run.trans second.run, second.calm, fun k => (second.same k).trans (first.same k),
    fun l h => second.kept l (first.kept l h), fun h act => second.alive h (first.alive h act),
    second.budget⟩

/-- **One key is copied, from a calm cache to a calm cache.** If the source
stores the key, the destination lacks it and holds what the key needs, and
the key is within the budget, a run copies it and publishes an inventory. -/
theorem copy_key (valid : tm.Valid) (calm : Calm w tm s)
    (budget : Budget w source destination keys s.cache)
    (apart : source ≠ destination) {k : Key} (listed : k ∈ keys) {i : Identity}
    (stored : s.cache.store ⟨source, k⟩ = some i)
    (lacks : s.cache.store ⟨destination, k⟩ = none)
    (needed : ∀ h, k = .narinfo h → ∀ d ∈ needs w h, s.cache.store ⟨destination, d⟩ ≠ none) :
    ∃ t, Onward w tm source destination keys s t ∧ t.cache.store ⟨destination, k⟩ ≠ none := by
  have quiet : ∀ x, ¬ Deleting s.cache.jobs.jobs s.cache.receipts x := by
    have noLive := calm.noLive
    have noFlying := calm.noFlying
    simp only [anyLive, List.any_eq_false, DelJob.live, Bool.not_eq_true',
      Bool.not_eq_false] at noLive
    simp only [anyFlying, List.any_eq_false] at noFlying
    rintro x (⟨j, hj, live, _⟩ | ⟨r, hr, flying, _⟩)
    · exact absurd live (by simp [noLive j hj])
    · exact noFlying r hr flying
  have cost : owed source destination s.cache.store k = i.size := owed_missing stored lacks
  have unused := fresh_unused s.cache
  have seen : s.cache.presence ⟨source, k⟩ = .present i := by
    rw [calm.exact, stored]
    rfl
  have noHolds := calm.noHolds
  -- The destination ticket is admitted.
  have admitted : Hub.Cache.allowed .strict w tm s.cache
      (.ticketBegin (fresh s.cache) k destination i.size 0) = true := by
    refine admission unused (fun t ht act => ?_) ?_ (quiet k)
      fun h named d hd => ⟨needed h named d hd, quiet d⟩
    · simp only [anyHolds, List.any_eq_false] at noHolds
      exact absurd (by simp [Ticket.holds, act]) (noHolds t ht)
    · unfold Budget at budget
      have paid := sum_drop (f := owed source destination s.cache.store) (g := fun x =>
        if x = k then 0 else owed source destination s.cache.store x)
        (fun x => by by_cases e : x = k <;> simp [e]) (by simp) listed
      rw [cost] at paid
      omega
  obtain ⟨a, runA, cacheA, noneA⟩ := copy_steps calm.noCopies noHolds apart seen stored admitted
  have reachA : Reachable w tm a := Star.trans calm.reach runA
  obtain ⟨store, jobs, receipts, objects, reserved, held, used, idle, noActive⟩ :=
    copied_spec (w := w) (tm := tm) s.cache k destination i unused
  have noLiveA : anyLive a.cache.jobs.jobs = false := by rw [cacheA, jobs]; exact calm.noLive
  have noFlyingA : anyFlying a.cache.receipts = false := by
    rw [cacheA, receipts]; exact calm.noFlying
  have idleA : a.cache.inventory.building = none := by rw [cacheA]; exact idle calm.idle
  -- An inventory covers the copy.
  obtain ⟨t, runT, cacheT, noneT⟩ :=
    lift_run (inventory_exact (w := w) valid.lease_pos noLiveA noFlyingA idleA) noneA
  have reachT : Reachable w tm t := Star.trans reachA runT
  have calmT : Calm w tm t :=
    calm_published reachT cacheT noneT (Stamped.reach (cache_reachable reachA))
      (by rw [cacheA]; exact noActive noHolds) noLiveA noFlyingA
  have storeT : t.cache.store =
      s.cache.store.put ⟨destination, k⟩ ⟨i.etag, i.size, s.cache.nextUpload⟩ := by
    rw [cacheT]
    show a.cache.store = _
    rw [cacheA, store]
  -- The accounts after the copy and the inventory.
  have usedT : t.cache.used ≤ s.cache.used + i.size := by
    have exactA := (QuotaInv.reach (cache_reachable reachA)).ledger
    have less : t.cache.used ≤ a.cache.used := by
      rw [cacheT, exactA]
      exact charged_dischargeAll_le _ _
    rw [cacheA] at less
    omega
  have reservedT : t.cache.reserved = s.cache.reserved := by
    rw [cacheT]
    show a.cache.reserved = _
    rw [cacheA, reserved]
  have heldT : t.cache.held = s.cache.held := by
    rw [cacheT]
    show a.cache.held = _
    rw [cacheA, held]
  have paid := sum_drop (f := owed source destination s.cache.store)
    (g := owed source destination t.cache.store)
    (fun x => by rw [storeT]; exact owed_put_le apart _ _ _ x)
    (by rw [storeT]; exact owed_put_self _ _ _ _ _) listed
  rw [cost] at paid
  refine ⟨t, ⟨runA.trans runT, calmT, fun x => ?_, fun l had => ?_, fun h act => ?_, ?_⟩, ?_⟩
  · have other : (⟨source, x⟩ : Loc) ≠ ⟨destination, k⟩ :=
      fun same => apart (congrArg Loc.placement same)
    rw [storeT, Store.put_other _ _ other]
  · rw [storeT]
    by_cases here : l = ⟨destination, k⟩
    · simp [Store.put, here]
    · simpa [Store.put, here] using had
  · rw [cacheT]
    exact isActive_publish (objects := a.cache.objects) (by rw [cacheA, objects]; exact act)
  · unfold Budget at budget ⊢
    omega
  · rw [storeT]
    simp [Store.put]

/-! ## The closure -/

omit [Placements] in
/-- A member of a member's closure is a member. -/
theorem closure_trans {h m r : Hash} (first : Closure w h m) (second : Closure w m r) :
    Closure w h r := by
  induction second with
  | self => exact first
  | step _ ref ih => exact .step ih ref

/-- **The closure of a store path is copied, dependencies first.** From a
calm cache within budget, if the source stores the narinfo of a store path,
a run reaches a calm cache in which the destination stores it too. The run
copies, for each store path it meets, the narinfos it refers to, then its
archive, then its narinfo, skipping what the destination already has. -/
theorem copy_closure (valid : tm.Valid) {rank : Hash → Nat} (ranked : w.Ranked rank)
    (apart : source ≠ destination) :
    ∀ (n : Nat) (h : Hash), rank h < n → ∀ {s : State}, Calm w tm s →
      Budget w source destination keys s.cache →
      s.cache.store ⟨source, .narinfo h⟩ ≠ none →
      (∀ r, Closure w h r → Key.narinfo r ∈ keys ∧ Key.nar (w.narOf r) ∈ keys) →
      ∃ t, Onward w tm source destination keys s t ∧
        t.cache.store ⟨destination, .narinfo h⟩ ≠ none
  | 0, _, low, _, _, _, _, _ => absurd low (Nat.not_lt_zero _)
  | n + 1, h, low, s, calm, budget, stored, listed => by
    have served := (Hub.Cache.Inv.reach (cache_reachable calm.reach)).served source h stored
    -- The narinfos the store path refers to.
    have refs : ∀ (rs : List Hash), (∀ r ∈ rs, r ∈ w.refsOf h ∧ r ≠ h) →
        ∀ {a : State}, Onward w tm source destination keys s a →
          ∃ t, Onward w tm source destination keys a t ∧
            ∀ r ∈ rs, t.cache.store ⟨destination, .narinfo r⟩ ≠ none := by
      intro rs
      induction rs with
      | nil => exact fun _ a on => ⟨a, Onward.refl on.calm on.budget, fun _ none_ => nomatch none_⟩
      | cons r rest ih =>
        intro sub a on
        obtain ⟨ref, other⟩ := sub r List.mem_cons_self
        have lower : rank r < n := by
          have := ranked.refs_lower h r ref other
          omega
        have there : a.cache.store ⟨source, .narinfo r⟩ ≠ none := by
          rw [on.same]
          exact served _ (ref_mem_needs ref other)
        obtain ⟨b, onB, got⟩ := copy_closure valid ranked apart n r lower on.calm on.budget there
          fun x member => listed x (closure_trans (.step (.self h) ref) member)
        obtain ⟨t, onT, all⟩ :=
          ih (fun x hx => sub x (List.mem_cons_of_mem _ hx)) (on.trans onB)
        refine ⟨t, onB.trans onT, fun x hx => ?_⟩
        rcases List.mem_cons.mp hx with rfl | later
        · exact onT.kept _ got
        · exact all x later
    obtain ⟨a, onA, refsA⟩ := refs ((w.refsOf h).filter fun r => !decide (r = h))
      (fun r hr => by simpa using List.mem_filter.mp hr) (Onward.refl calm budget)
    -- Its archive.
    have archive : ∃ b, Onward w tm source destination keys a b ∧
        b.cache.store ⟨destination, .nar (w.narOf h)⟩ ≠ none := by
      cases lacks : a.cache.store ⟨destination, .nar (w.narOf h)⟩ with
      | some j =>
        exact ⟨a, Onward.refl onA.calm onA.budget, by rw [lacks]; exact fun x => nomatch x⟩
      | none =>
        have there := served _ (nar_mem_needs w h)
        rw [← onA.same] at there
        obtain ⟨i, hi⟩ := Option.ne_none_iff_exists'.mp there
        exact copy_key valid onA.calm onA.budget apart (listed h (.self h)).2 hi lacks
          fun _ named => Key.noConfusion named
    obtain ⟨b, onB, narB⟩ := archive
    -- Its narinfo, which needs both.
    cases lacks : b.cache.store ⟨destination, .narinfo h⟩ with
    | some j => exact ⟨b, onA.trans onB, by rw [lacks]; exact fun x => nomatch x⟩
    | none =>
      have there : b.cache.store ⟨source, .narinfo h⟩ ≠ none := by
        rw [onB.same, onA.same]
        exact stored
      obtain ⟨i, hi⟩ := Option.ne_none_iff_exists'.mp there
      have needed : ∀ h', Key.narinfo h = .narinfo h' → ∀ d ∈ needs w h',
          b.cache.store ⟨destination, d⟩ ≠ none := by
        intro h' named d hd
        cases named
        rcases List.mem_cons.mp hd with rfl | ref
        · exact narB
        · obtain ⟨r, hr, rfl⟩ := List.mem_map.mp ref
          exact onB.kept _ (refsA r hr)
      obtain ⟨t, onT, got⟩ :=
        copy_key valid onB.calm onB.budget apart (listed h (.self h)).1 hi lacks needed
      exact ⟨t, (onA.trans onB).trans onT, got⟩

/-- **From a calm cache, a live store path held by one placement can be
copied whole onto any other and marked complete there.** Hypotheses:

* references are acyclic apart from self-reference (`World.Ranked`);
* the cache is calm, which every reachable state can become
  (`can_become_calm`);
* the store path is an active object and its narinfo is stored on the
  source, so the source holds its whole closure;
* the quota has room, beside what is reserved, committed, and held, for
  what a list of keys containing the closure's narinfos and archives still
  costs on the destination.

The run copies each missing key, dependencies first, with an inventory
after each, and ends by marking the destination complete. -/
theorem closure_can_be_repaired (valid : tm.Valid) {rank : Hash → Nat} (ranked : w.Ranked rank)
    (calm : Calm w tm s) (apart : source ≠ destination) {h : Hash}
    (active : isActive s.cache.objects h = true)
    (stored : s.cache.store ⟨source, .narinfo h⟩ ≠ none)
    (listed : ∀ r, Closure w h r → Key.narinfo r ∈ keys ∧ Key.nar (w.narOf r) ∈ keys)
    (budget : Budget w source destination keys s.cache) :
    CanReach (Step w tm) (fun t => (destination, h) ∈ t.complete) s := by
  obtain ⟨a, on, got⟩ := copy_closure valid ranked apart (rank h + 1) h (Nat.lt_succ_self _)
    calm budget stored listed
  obtain ⟨i, hi⟩ := Option.ne_none_iff_exists'.mp got
  have ok : allowed .strict w tm a (.placementComplete destination h) = true := by
    simp [allowed, on.alive h active, on.calm.exact, hi, Pres.ofObserved, Pres.isPresent,
      clean_of_no_holds on.calm.noHolds]
  exact ⟨_, on.run.tail ⟨_, ok, rfl⟩, by simp [apply]⟩

/-- **After the repair the destination holds the whole closure.** Under the
hypotheses of `closure_can_be_repaired`, a run reaches a state in which the
destination is marked complete for the store path and stores the narinfo
and the archive of every store path in its closure. -/
theorem repaired_holds_closure (valid : tm.Valid) {rank : Hash → Nat} (ranked : w.Ranked rank)
    (calm : Calm w tm s) (apart : source ≠ destination) {h : Hash}
    (active : isActive s.cache.objects h = true)
    (stored : s.cache.store ⟨source, .narinfo h⟩ ≠ none)
    (listed : ∀ r, Closure w h r → Key.narinfo r ∈ keys ∧ Key.nar (w.narOf r) ∈ keys)
    (budget : Budget w source destination keys s.cache) :
    CanReach (Step w tm)
      (fun t => (destination, h) ∈ t.complete ∧
        ∀ r, Closure w h r →
          t.cache.store ⟨destination, .narinfo r⟩ ≠ none ∧
            t.cache.store ⟨destination, .nar (w.narOf r)⟩ ≠ none) s := by
  obtain ⟨t, run, marked⟩ :=
    closure_can_be_repaired valid ranked calm apart active stored listed budget
  exact ⟨t, run, marked, (complete_holds_closure (calm.reach.trans run) marked).2⟩

end Hub.Cache.Replicate
