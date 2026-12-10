import Hub.Cache.Objects

/-!
# Write tickets

Every cache write is journaled before bytes can reach a placement. The
journal row is a **write ticket** (`cache_write_tickets`). This module is the
ticket row and its transitions; `Hub.Cache.Protocol` puts them in the
pipeline.

## The row

A ticket names one key at one placement and the declared byte size.

```text
 begin --> active --complete (object observed)--> completed --inventory--> covered --prune--> removed
             |  \--recover (expired, outcome unknown)--> completed (uncertain) ----^
             \--abort (confirmed: nothing was written)--> aborted --prune--> removed
```

* **One active ticket per key.** The row holds a unique slot on
  `(cache, key)` while it is active.
* **`active`** means the upload capability may still be used. An upload under
  the ticket sets `written`.
* **`completed`** is the *uncovered* state: the write happened, or may have
  happened, and no complete inventory has yet looked at the key. The ticket
  still **holds**: it blocks marking and collection for the whole cache, and
  it keeps its key fenced against deletion. A ticket whose outcome is unknown
  completes as `uncertain`. It is never released because the object looks
  absent.
* **`covered`** records the inventory generation that covered the write. An
  inventory covers a ticket only if the ticket completed before that
  inventory *began*. The comparison is between two counters the database
  orders (`TicketPhase.completed` records the number of the inventory attempt
  current at completion), not between two wall clocks: the current code
  compares the completer's `finished_at` with the scanner's `created_at`,
  which a fast scanner clock turns into "covered by a scan that started
  before the write".
* **`aborted`** is reached only when nothing was written and the capability
  is void (a confirmed multipart abort, or a failure before any capability
  was issued).

## What a ticket fences

`Ticket.guards` lists the keys a holding ticket protects: its own key, and,
for a narinfo ticket, the NAR that narinfo names. Publishing is NAR first,
narinfo last, and the narinfo ticket is admitted only once the NAR is present
on the placement; from then until the ticket is covered nothing may delete
that NAR, or the upload would publish a narinfo whose archive is gone.

## Quota

The owning organization's bytes are reserved when the ticket begins and
settle exactly once: an abort releases the reservation; completion, confirmed
or uncertain, commits it. `reserved` is the sum over active tickets
(`reservedOf`), so a reservation cannot outlive its ticket and cannot be
released twice.

## Pruning

Only `covered` and `aborted` tickets are prunable. A `completed` ticket is
the only record that a write is not yet inventoried; the current code prunes
it after fourteen days regardless, which lets collection proceed against a
catalog that has never seen the write
(`Hub.Cache.Counterexample.pruned_ticket_orphans_upload`).

## Theorems

* `Ticket.dirty_holds`: a ticket that may have changed its key holds.
* `Ticket.guards_self`: a ticket guards its own key.
* `Ticket.guards_nar`: a narinfo ticket guards the NAR it names.
* `Ticket.guards_need`: and every key its narinfo needs.
* `completeRow_holds`, `recoverRow_holds`: completing keeps the ticket
  holding.
* `prunable_not_holds`: no holding ticket is prunable.
* `putRow_keeps`, `completeRow_keeps`, `recoverRow_keeps`, `abortRow_keeps`,
  `coverRow_keeps`: each row transition keeps identity, key, placement, and
  size.
-/

namespace Hub.Cache

variable [Placements]

/-- Where a ticket is in its life. -/
inductive TicketPhase where
  /-- The capability may still be used. -/
  | active
  /-- The write finished, or may have: not yet covered by an inventory.
  `attempt` is the number of the newest inventory attempt begun when the
  ticket completed. -/
  | completed (uncertain : Bool) (attempt : Nat)
  /-- A complete inventory that began after completion covered the write. -/
  | covered (generation : Nat)
  /-- Nothing was written and the capability is void. -/
  | aborted
  deriving DecidableEq, Repr

/-- One write ticket: a row of `cache_write_tickets`. -/
structure Ticket where
  /-- The ticket's identity. -/
  id : Nat
  /-- The key being written. -/
  key : Key
  /-- The placement the write is pinned to. -/
  placement : Placement
  /-- The declared size in bytes, reserved against the quota. -/
  size : Nat
  /-- When the ticket may be treated as expired, on the clock that began
  it. -/
  expires : Nat
  /-- Where the ticket is in its life. -/
  phase : TicketPhase
  /-- Whether an upload under the ticket reached the placement. The Hub
  learns this only by observing the object; it is what a confirmed
  completion checks and a confirmed abort excludes. -/
  written : Bool
  /-- When the ticket left `active`, on the clock of the actor that moved
  it. -/
  finished : Option Nat
  deriving DecidableEq, Repr

namespace Ticket

/-- Whether the ticket is active. -/
def active (t : Ticket) : Bool :=
  match t.phase with
  | .active => true
  | _ => false

/-- Whether the ticket is completed and not yet covered. -/
def uncovered (t : Ticket) : Bool :=
  match t.phase with
  | .completed _ _ => true
  | _ => false

/-- Whether the ticket still fences: it is active or uncovered. -/
def holds (t : Ticket) : Bool := t.active || t.uncovered

/-- Whether the ticket may have changed what is stored under its key since
the last inventory that covered the key. -/
def dirty (t : Ticket) : Bool := (t.active && t.written) || t.uncovered

/-- Whether a ticket protects a key: its own, and for a narinfo ticket the
NAR that narinfo names. -/
def guards (w : World) (t : Ticket) (k : Key) : Bool :=
  decide (t.key = k) ||
    match t.key with
    | .narinfo h => decide (k ∈ needs w h)
    | .nar _ => false

/-- Whether an inventory attempt covers the ticket: the ticket completed
before the attempt began. -/
def coverable (attempt : Nat) (t : Ticket) : Bool :=
  match t.phase with
  | .completed _ done => decide (done < attempt)
  | _ => false

/-- Whether a ticket may be deleted at a reading. With `coveredOnly` only a
covered or aborted ticket may; without it any ticket that left `active` may,
which is the current code's rule. -/
def prunable (coveredOnly : Bool) (retention now : Nat) (t : Ticket) : Bool :=
  (match t.phase with
    | .covered _ => true
    | .aborted => true
    | .completed _ _ => !coveredOnly
    | .active => false) &&
    match t.finished with
    | some done => decide (done + retention ≤ now)
    | none => false

/-! ## Row transitions -/

/-- An upload lands: an active ticket records that its key was written. -/
def putRow (t : Ticket) : Ticket :=
  if t.active then { t with written := true } else t

/-- Confirmed completion: an active ticket whose object was observed becomes
completed, stamped with the newest inventory attempt. -/
def completeRow (attempt now : Nat) (t : Ticket) : Ticket :=
  if t.active ∧ t.written = true then
    { t with phase := .completed false attempt, finished := some now }
  else t

/-- Recovery: an active ticket past its expiry becomes completed as
uncertain, whether or not anything was observed. -/
def recoverRow (attempt now : Nat) (t : Ticket) : Ticket :=
  if t.active ∧ t.expires ≤ now then
    { t with phase := .completed true attempt, finished := some now }
  else t

/-- Confirmed abort: an active ticket under which nothing was written
becomes aborted. -/
def abortRow (now : Nat) (t : Ticket) : Ticket :=
  if t.active ∧ t.written = false then { t with phase := .aborted, finished := some now } else t

/-- Coverage: a ticket completed before the attempt began becomes covered. -/
def coverRow (attempt generation : Nat) (t : Ticket) : Ticket :=
  if t.coverable attempt then { t with phase := .covered generation } else t

/-- A row transition restricted to the rows with one identity. -/
def touch (id : Nat) (f : Ticket → Ticket) (t : Ticket) : Ticket :=
  if t.id = id then f t else t

end Ticket

/-- The first ticket with an identity. -/
def findTicket (tickets : List Ticket) (id : Nat) : Option Ticket :=
  tickets.find? fun t => decide (t.id = id)

/-- Whether some holding ticket guards a key. -/
def holdsOn (w : World) (tickets : List Ticket) (k : Key) : Bool :=
  tickets.any fun t => t.holds && t.guards w k

/-- Whether some ticket may have changed what is stored under a key. -/
def dirtyOn (tickets : List Ticket) (k : Key) : Bool :=
  tickets.any fun t => decide (t.key = k) && t.dirty

/-- Whether any ticket holds. Marking and collection wait for none to. -/
def anyHolds (tickets : List Ticket) : Bool := tickets.any Ticket.holds

/-- Whether any ticket is active. -/
def anyActive (tickets : List Ticket) : Bool := tickets.any Ticket.active

/-- The bytes reserved: the declared sizes of the active tickets. -/
def reservedOf (tickets : List Ticket) : Nat :=
  (tickets.map fun t => if t.active then t.size else 0).sum

namespace Ticket

/-! ## Theorems -/

/-- A ticket that may have changed its key still holds. -/
theorem dirty_holds {t : Ticket} (h : t.dirty = true) : t.holds = true := by
  simp only [dirty, holds, Bool.or_eq_true, Bool.and_eq_true] at h ⊢
  rcases h with ⟨a, _⟩ | u
  · exact .inl a
  · exact .inr u

/-- A ticket guards its own key. -/
theorem guards_self (w : World) (t : Ticket) : t.guards w t.key = true := by
  simp [guards]

/-- A narinfo ticket guards every key its narinfo needs: the archive, and
the narinfo of every store path it refers to. -/
theorem guards_need (w : World) {t : Ticket} {h : Hash} (key : t.key = .narinfo h) {d : Key}
    (need : d ∈ needs w h) : t.guards w d = true := by
  simp [guards, key, need]

/-- A narinfo ticket guards the NAR its narinfo names. -/
theorem guards_nar (w : World) {t : Ticket} {h : Hash} (key : t.key = .narinfo h) :
    t.guards w (.nar (w.narOf h)) = true :=
  guards_need w key (nar_mem_needs w h)

/-- An upload keeps the ticket's identity, key, placement, size, and phase. -/
theorem putRow_keeps (t : Ticket) :
    t.putRow.id = t.id ∧ t.putRow.key = t.key ∧ t.putRow.placement = t.placement ∧
      t.putRow.size = t.size ∧ t.putRow.phase = t.phase := by
  unfold putRow; split <;> simp

/-- Completion keeps the ticket's identity, key, placement, and size. -/
theorem completeRow_keeps (attempt now : Nat) (t : Ticket) :
    (t.completeRow attempt now).id = t.id ∧ (t.completeRow attempt now).key = t.key ∧
      (t.completeRow attempt now).placement = t.placement ∧
      (t.completeRow attempt now).size = t.size := by
  unfold completeRow; split <;> simp

/-- Recovery keeps the ticket's identity, key, placement, and size. -/
theorem recoverRow_keeps (attempt now : Nat) (t : Ticket) :
    (t.recoverRow attempt now).id = t.id ∧ (t.recoverRow attempt now).key = t.key ∧
      (t.recoverRow attempt now).placement = t.placement ∧
      (t.recoverRow attempt now).size = t.size := by
  unfold recoverRow; split <;> simp

/-- Abort keeps the ticket's identity, key, placement, and size. -/
theorem abortRow_keeps (now : Nat) (t : Ticket) :
    (t.abortRow now).id = t.id ∧ (t.abortRow now).key = t.key ∧
      (t.abortRow now).placement = t.placement ∧ (t.abortRow now).size = t.size := by
  unfold abortRow; split <;> simp

/-- Coverage keeps the ticket's identity, key, placement, and size. -/
theorem coverRow_keeps (attempt generation : Nat) (t : Ticket) :
    (t.coverRow attempt generation).id = t.id ∧ (t.coverRow attempt generation).key = t.key ∧
      (t.coverRow attempt generation).placement = t.placement ∧
      (t.coverRow attempt generation).size = t.size := by
  unfold coverRow; split <;> simp

/-- A completed ticket still holds: completion never releases the fence. -/
theorem completeRow_holds (attempt now : Nat) {t : Ticket} (h : t.holds = true) :
    (t.completeRow attempt now).holds = true := by
  unfold completeRow; split
  · simp [holds, uncovered]
  · exact h

/-- A recovered ticket still holds: an unknown outcome never releases the
fence. -/
theorem recoverRow_holds (attempt now : Nat) {t : Ticket} (h : t.holds = true) :
    (t.recoverRow attempt now).holds = true := by
  unfold recoverRow; split
  · simp [holds, uncovered]
  · exact h

/-- **Pruning never removes a holding ticket.** Under the specified rule only
covered and aborted tickets are prunable. -/
theorem prunable_not_holds {retention now : Nat} {t : Ticket}
    (h : t.prunable true retention now = true) : t.holds = false := by
  unfold prunable at h
  cases hp : t.phase <;> simp [hp, holds, active, uncovered] at h ⊢

end Ticket

end Hub.Cache
