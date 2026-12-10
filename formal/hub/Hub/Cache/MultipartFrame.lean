import Hub.Cache.Residual

/-!
# What a pipeline step does to tickets and to the quota counters

Three facts about `Hub.Cache.Protocol` that a protocol layered over it needs
and that the pipeline's own theorems do not state, because the pipeline
never had to tell one ticket's history from another's:

* an active ticket stays active, with its identity and size, through every
  step except its own completion, recovery, or abort (`ticket_kept`);
* a ticket is marked written only by an `upload` under it; every other step
  leaves each ticket as written or unwritten as it was, and a new ticket
  starts unwritten (`written_origin`);
* only an admission raises the sum of reserved and committed bytes; every
  other step leaves it or lowers it (`spend_le`);
* only `hold` and `unhold` change the held bytes (`held_same`).

`Hub.Cache.Multipart` rests on these: an upload row's ticket cannot be
released behind its back, bytes cannot appear under a multipart ticket
except by completion, and bytes recorded outside the two counters stay
within the quota once every admission has checked for them.

## Theorems

* `tickets_same`: a step that is not a ticket step leaves the ticket table.
* `touch_other`, `settle_rows`, `touch_written`: what the row transitions
  keep.
* `ticket_kept`: **an active ticket stays active until it is settled.**
* `written_origin`: **a ticket is written only by an upload under it.**
* `charged_filter_le`: removing rows from a ledger never raises its total.
* `active_le_reserved`: an active ticket's size is within the reservation
  total.
* `spend_le`: **only an admission raises reserved plus committed bytes.**
* `held_same`: only `hold` and `unhold` change the held bytes.
-/

namespace Hub.Cache

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

/-- Whether a pipeline step is a ticket admission. -/
def isBegin : Event → Bool
  | .ticketBegin _ _ _ _ _ => true
  | _ => false

/-- Whether a pipeline step rewrites the ticket table. -/
def touchesTickets : Event → Bool
  | .ticketBegin _ _ _ _ _ | .upload _ _ | .ticketComplete _ _ | .ticketRecover _ _
  | .ticketAbort _ _ | .ticketPrune _ _ | .inventoryPublish _ _ => true
  | _ => false

/-- Whether a pipeline step changes the held bytes. -/
def isHold : Event → Bool
  | .hold _ | .unhold _ => true
  | _ => false

/-- A step other than `hold` and `unhold` leaves the held bytes as they
were. -/
theorem held_same (e : Event) (other : isHold e = false) :
    (apply .strict w tm s e).held = s.held := by
  cases e with
  | job e => cases e <;> first | rfl | (simp only [apply]; split <;> rfl)
  | _ =>
    first
    | rfl
    | (simp only [apply]; split <;> rfl)
    | (simp only [apply, settleTicket]; split <;> rfl)
    | cases other

/-- A step that is not a ticket step leaves the ticket table as it was. -/
theorem tickets_same (e : Event) (quiet : touchesTickets e = false) :
    (apply .strict w tm s e).tickets = s.tickets := by
  cases e with
  | job e => cases e <;> first | rfl | (simp only [apply]; split <;> rfl)
  | _ => first | rfl | (simp only [apply]; split <;> rfl) | cases quiet

/-- A row transition restricted to one identity leaves the other rows. -/
theorem touch_other {id : Nat} {f : Ticket → Ticket} {t : Ticket} (other : t.id ≠ id) :
    Ticket.touch id f t = t := by
  simp [Ticket.touch, other]

/-- **An active ticket stays active until it is settled.** Through any step
other than its own completion, recovery, or abort, an active ticket is still
in the table, active, with its identity, size, key, and placement. -/
theorem ticket_kept (e : Event) {t : Ticket} (ht : t ∈ s.tickets) (act : t.active = true)
    (unsettled : ∀ now, e ≠ .ticketComplete t.id now ∧ e ≠ .ticketRecover t.id now ∧
      e ≠ .ticketAbort t.id now) :
    ∃ t' ∈ (apply .strict w tm s e).tickets, t'.id = t.id ∧ t'.active = true ∧
      t'.size = t.size ∧ t'.key = t.key ∧ t'.placement = t.placement := by
  by_cases quiet : touchesTickets e = false
  · exact ⟨t, by rw [tickets_same e quiet]; exact ht, rfl, act, rfl, rfl, rfl⟩
  cases e with
  | ticketBegin id key placement size now =>
    exact ⟨t, List.mem_append_left _ ht, rfl, act, rfl, rfl, rfl⟩
  | upload id etag =>
    cases found : findTicket s.tickets id with
    | none => exact ⟨t, by simp only [apply, found]; exact ht, rfl, act, rfl, rfl, rfl⟩
    | some t0 =>
      refine ⟨Ticket.touch id Ticket.putRow t, by
        simp only [apply, found]
        exact List.mem_map_of_mem ht, ?_⟩
      unfold Ticket.touch
      split
      · have keeps := t.putRow_keeps
        exact ⟨keeps.1, by simpa [Ticket.active, keeps.2.2.2.2] using act, keeps.2.2.2.1,
          keeps.2.1, keeps.2.2.1⟩
      · exact ⟨rfl, act, rfl, rfl, rfl⟩
  | ticketComplete id now =>
    have other : t.id ≠ id := fun same => (unsettled now).1 (by rw [same])
    cases found : findTicket s.tickets id with
    | none =>
      exact ⟨t, by simp only [apply, settleTicket, found]; exact ht, rfl, act, rfl, rfl, rfl⟩
    | some t0 =>
      refine ⟨t, ?_, rfl, act, rfl, rfl, rfl⟩
      simp only [apply, settleTicket, found]
      exact (touch_other other) ▸ List.mem_map_of_mem ht
  | ticketRecover id now =>
    have other : t.id ≠ id := fun same => (unsettled now).2.1 (by rw [same])
    cases found : findTicket s.tickets id with
    | none =>
      exact ⟨t, by simp only [apply, settleTicket, found]; exact ht, rfl, act, rfl, rfl, rfl⟩
    | some t0 =>
      refine ⟨t, ?_, rfl, act, rfl, rfl, rfl⟩
      simp only [apply, settleTicket, found]
      exact (touch_other other) ▸ List.mem_map_of_mem ht
  | ticketAbort id now =>
    have other : t.id ≠ id := fun same => (unsettled now).2.2 (by rw [same])
    cases found : findTicket s.tickets id with
    | none => exact ⟨t, by simp only [apply, found]; exact ht, rfl, act, rfl, rfl, rfl⟩
    | some t0 =>
      refine ⟨t, ?_, rfl, act, rfl, rfl, rfl⟩
      simp only [apply, found]
      exact (touch_other other) ▸ List.mem_map_of_mem ht
  | ticketPrune id now =>
    exact ⟨t, List.mem_filter.mpr ⟨ht, by simp [prunable_inactive act]⟩, rfl, act, rfl, rfl, rfl⟩
  | inventoryPublish token now =>
    cases building : s.inventory.building with
    | none => exact ⟨t, by simp only [apply, building]; exact ht, rfl, act, rfl, rfl, rfl⟩
    | some b =>
      refine ⟨t, ?_, rfl, act, rfl, rfl, rfl⟩
      simp only [apply, building]
      exact (coverRow_active b.attempt (s.inventory.generation + 1) act) ▸
        List.mem_map_of_mem (f := Ticket.coverRow b.attempt (s.inventory.generation + 1)) ht
  | _ => exact absurd rfl quiet

/-- Completion, recovery, abort, and coverage leave a ticket's identity and
whether it was written. -/
theorem settle_rows (t : Ticket) :
    (∀ attempt now, (t.completeRow attempt now).id = t.id ∧
      (t.completeRow attempt now).written = t.written) ∧
    (∀ attempt now, (t.recoverRow attempt now).id = t.id ∧
      (t.recoverRow attempt now).written = t.written) ∧
    (∀ now, (t.abortRow now).id = t.id ∧ (t.abortRow now).written = t.written) ∧
    (∀ attempt generation, (t.coverRow attempt generation).id = t.id ∧
      (t.coverRow attempt generation).written = t.written) := by
  refine ⟨fun _ _ => ?_, fun _ _ => ?_, fun _ => ?_, fun _ _ => ?_⟩
  · unfold Ticket.completeRow; split <;> exact ⟨rfl, rfl⟩
  · unfold Ticket.recoverRow; split <;> exact ⟨rfl, rfl⟩
  · unfold Ticket.abortRow; split <;> exact ⟨rfl, rfl⟩
  · unfold Ticket.coverRow; split <;> exact ⟨rfl, rfl⟩

/-- A transition that keeps identity and the written mark does so when
restricted to one identity. -/
theorem touch_written {f : Ticket → Ticket}
    (keeps : ∀ t, (f t).id = t.id ∧ (f t).written = t.written) (id : Nat) (t : Ticket) :
    (Ticket.touch id f t).id = t.id ∧ (Ticket.touch id f t).written = t.written := by
  unfold Ticket.touch
  split
  · exact keeps t
  · exact ⟨rfl, rfl⟩

/-- **A ticket is written only by an upload under it.** A ticket that is
marked written after a step was marked written before it, or the step is an
`upload` under that ticket. A ticket a step admits starts unwritten. -/
theorem written_origin (e : Event) {t' : Ticket} (ht' : t' ∈ (apply .strict w tm s e).tickets)
    (wr : t'.written = true) :
    (∃ t ∈ s.tickets, t.id = t'.id ∧ t.written = true) ∨ ∃ etag, e = .upload t'.id etag := by
  have rows : ∀ {id : Nat} {f : Ticket → Ticket},
      (∀ t, (f t).id = t.id ∧ (f t).written = t.written) →
      t' ∈ s.tickets.map (Ticket.touch id f) →
        ∃ t ∈ s.tickets, t.id = t'.id ∧ t.written = true := by
    intro id f keeps mem
    obtain ⟨t, ht, rfl⟩ := List.mem_map.mp mem
    obtain ⟨sameId, sameWr⟩ := touch_written keeps id t
    exact ⟨t, ht, sameId.symm, sameWr ▸ wr⟩
  by_cases quiet : touchesTickets e = false
  · rw [tickets_same e quiet] at ht'
    exact .inl ⟨t', ht', rfl, wr⟩
  cases e with
  | ticketBegin id key placement size now =>
    rcases List.mem_append.mp ht' with old | new
    · exact .inl ⟨t', old, rfl, wr⟩
    · rw [List.mem_singleton.mp new] at wr
      cases wr
  | upload id etag =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, found] at ht'
      exact .inl ⟨t', ht', rfl, wr⟩
    | some t0 =>
      simp only [apply, found] at ht'
      obtain ⟨t, ht, rfl⟩ := List.mem_map.mp ht'
      by_cases named : t.id = id
      · refine .inr ⟨etag, ?_⟩
        have same : (Ticket.touch id Ticket.putRow t).id = id := by
          simp [Ticket.touch, named, t.putRow_keeps.1]
        rw [same]
      · rw [touch_other named] at wr ⊢
        exact .inl ⟨t, ht, rfl, wr⟩
  | ticketComplete id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, settleTicket, found] at ht'
      exact .inl ⟨t', ht', rfl, wr⟩
    | some t0 =>
      simp only [apply, settleTicket, found] at ht'
      exact .inl (rows (fun t => (settle_rows t).1 _ _) ht')
  | ticketRecover id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, settleTicket, found] at ht'
      exact .inl ⟨t', ht', rfl, wr⟩
    | some t0 =>
      simp only [apply, settleTicket, found] at ht'
      exact .inl (rows (fun t => (settle_rows t).2.1 _ _) ht')
  | ticketAbort id now =>
    cases found : findTicket s.tickets id with
    | none =>
      simp only [apply, found] at ht'
      exact .inl ⟨t', ht', rfl, wr⟩
    | some t0 =>
      simp only [apply, found] at ht'
      exact .inl (rows (fun t => (settle_rows t).2.2.1 _) ht')
  | ticketPrune id now => exact .inl ⟨t', (List.mem_filter.mp ht').1, rfl, wr⟩
  | inventoryPublish token now =>
    cases building : s.inventory.building with
    | none =>
      simp only [apply, building] at ht'
      exact .inl ⟨t', ht', rfl, wr⟩
    | some b =>
      simp only [apply, building] at ht'
      obtain ⟨t, ht, rfl⟩ := List.mem_map.mp ht'
      obtain ⟨sameId, sameWr⟩ := (settle_rows t).2.2.2 b.attempt (s.inventory.generation + 1)
      exact .inl ⟨t, ht, sameId.symm, sameWr ▸ wr⟩
  | _ => exact absurd rfl quiet

/-- Removing rows from a ledger never raises its total. -/
theorem charged_filter_le (q : Charge → Bool) :
    ∀ ledger : List Charge, charged (ledger.filter q) ≤ charged ledger
  | [] => Nat.le_refl _
  | c :: rest => by
    have ih := charged_filter_le q rest
    rw [List.filter_cons]
    split
    · simp only [charged, List.map_cons, List.sum_cons] at ih ⊢
      omega
    · simp only [charged, List.map_cons, List.sum_cons] at ih ⊢
      omega

/-- An active ticket's size is within the reservation total. -/
theorem active_le_reserved {tickets : List Ticket} {t : Ticket}
    (distinct : tickets.Pairwise fun a b => a.id ≠ b.id) (ht : t ∈ tickets)
    (act : t.active = true) : t.size ≤ reservedOf tickets := by
  have split := reservedOf_release (f := fun x => { x with phase := .aborted }) distinct ht act rfl
  omega

/-- **Only an admission raises reserved plus committed bytes.** Every step
other than `ticketBegin` leaves the sum of the two quota counters or lowers
it. -/
theorem spend_le (quota : QuotaInv w s) {e : Event} (ok : allowed .strict w tm s e = true)
    (other : isBegin e = false) :
    (apply .strict w tm s e).reserved + (apply .strict w tm s e).used ≤ s.reserved + s.used := by
  have settle : ∀ {id : Nat} {t0 : Ticket} {row : Ticket → Ticket},
      findTicket s.tickets id = some t0 → t0.active = true →
      (settleTicket s id row).reserved + (settleTicket s id row).used ≤ s.reserved + s.used := by
    intro id t0 row found act
    have within : t0.size ≤ s.reserved := by
      rw [quota.reserved]
      exact active_le_reserved quota.distinct (findTicket_some found).1 act
    simp only [settleTicket, found]
    split <;> omega
  cases e with
  | ticketBegin => cases other
  | ticketComplete id now =>
    cases found : findTicket s.tickets id with
    | none => simp [allowed, found] at ok
    | some t0 =>
      simp only [allowed, found, Bool.and_eq_true] at ok
      exact settle found ok.1
  | ticketRecover id now =>
    cases found : findTicket s.tickets id with
    | none => simp [allowed, found] at ok
    | some t0 =>
      simp only [allowed, found, Bool.and_eq_true] at ok
      exact settle found ok.1
  | ticketAbort id now =>
    cases found : findTicket s.tickets id with
    | none => simp [allowed, found] at ok
    | some t0 =>
      simp only [apply, found]
      omega
  | inventoryPublish token now =>
    cases building : s.inventory.building with
    | none => simp [allowed, building] at ok
    | some b =>
      simp only [apply, building]
      have le := charged_filter_le
        (fun c => !decide (c.loc ∈ settledEmpty b.staged
          (publishTickets b.attempt (s.inventory.generation + 1) s.tickets) s.leaks)) s.ledger
      have used := quota.ledger
      simp only [dischargeAll] at le ⊢
      omega
  | job e =>
    cases e with
    | complete id claim result now =>
      simp only [apply]
      omega
    | claim id worker now =>
      simp only [apply]
      split <;> exact Nat.le_refl _
    | _ => exact Nat.le_refl _
  | writeOff loc =>
    simp only [apply]
    omega
  | _ => first | exact Nat.le_refl _ | (simp only [apply]; split <;> exact Nat.le_refl _)

end Hub.Cache
