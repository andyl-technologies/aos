import Hub.Cache.MultipartAccounting

/-!
# Multipart uploads: every upload can be settled

A multipart upload must not be able to hold its ticket, its reservation, or
its provider session forever. This module proves that from every reachable
state, for every upload row, some run of the protocol ends with the
provider session gone, no session able to appear, and the row `completed` or
`aborted` (`upload_can_settle`).

The run is the abort path, which needs nothing from the uploader:

* an unfinished row is moved to `aborting` (`abortSend`);
* if the create request may still land, the Hub waits until it cannot
  (`createClose`);
* the abort arrives at the provider (`abortLand`) and the Hub records that
  no session remains (`abortConfirm`);
* a row that was given up is settled the same way, its part-leak record is
  consumed, and its held bytes are returned (`abortLand`, `leakSettle`;
  `leak_can_settle`).

That claim does not depend on the uploader. The other exit does: once the
uploader's parts have all arrived, the upload can complete and land
(`ready_can_complete`). The run sends the completion, lands it, records it,
and completes the ticket. What reachability supplies is the active ticket
with the row's size and location; what stays a hypothesis is what only the
uploader and the clock decide: at least one part is declared, the session
holds exactly the declared parts, and the reading is before the upload's
expiry. The declared sizes need not add up to the reservation: the object is
charged the reservation's size, as for a single-request upload.

Nothing settled is kept either. A settled row releases its ticket to the
pipeline's ordinary completion, recovery, or abort (`released_of_settled`),
and the row itself can be deleted once the ticket is no longer active and
the complete request cannot land (`settled_can_prune`). Until then the
ticket is held: release is refused while the row is unsettled
(`unsettled_refuses_release`).

## Assumptions

The runs use `abortLand`, `createClose`, and `completeClose`, which are
steps of the provider and of time; each close is taken at the first reading
its guard allows, the request's expiry plus the skew bound. That they are available is the
assumption that the provider eventually accepts an abort and that signed
requests expire. A provider that never accepts the abort is what `giveUp`
is for.

## Theorems

* `found_after`, `dropped`: a row after a rewrite, and the sessions after an
  abort.
* `aborting_settles`, `aborting_can_settle`, `held_can_settle`,
  `leaked_settles`: the abort path from each phase.
* `upload_can_settle`: **every upload can reach a settled row with no
  session.**
* `leak_can_settle`: **every part-leak record can be consumed.**
* `released_of_settled`, `unsettled_refuses_release`: **a ticket is held
  exactly while its upload is unsettled.**
* `prune_step`, `recover_then_prune`, `settled_can_prune`: **every settled
  row can be deleted.**
* `ticket_found`, `hasSession_of_exact`: a ticket and a session looked up.
* `completed_row_lands`, `written_row_lands`, `completing_lands`: the
  completing path from each phase.
* `ready_can_complete`: **an upload whose parts have all arrived can
  complete and land.**
-/

namespace Hub.Cache.Multipart

variable [Placements]

variable {w : World} {tm : Hub.Cache.Timing} {mt : Timing} {m : State}

/-- An upload is settled: no session, none can appear, and the row says
so. -/
def Settled (id : Nat) (n : State) : Prop :=
  NoSession n.sessions id ∧ id ∉ n.creates ∧
    rowIs n.uploads id (fun u => decide (u.phase = .completed) || decide (u.phase = .aborted)) =
      true

/-- The row of a ticket after a rewrite that keeps the ticket. -/
theorem found_after {uploads : List Upload} {id : Nat} {u0 : Upload} {f : Upload → Upload}
    (keeps : ∀ u, (f u).ticket = u.ticket) (found : findRow uploads id = some u0) :
    findRow (setRow uploads id f) id = some (f u0) := by
  simp [findRow_setRow keeps, found]

omit [Placements] in
/-- After an abort lands the ticket has no session. -/
theorem dropped (sessions : List Session) (id : Nat) :
    hasSession (sessions.filter fun x => !decide (x.ticket = id)) id = false := by
  simp [hasSession]

/-! ## The abort path -/

/-- An aborting row whose create request cannot land is settled by the abort
landing and the Hub recording it. -/
theorem aborting_settles {id : Nat} {u0 : Upload} (found : findRow m.uploads id = some u0)
    (phase : u0.phase = .aborting) (closed : u0.createOpen = false) (landed : id ∉ m.creates) :
    CanReach (Step w tm mt) (Settled id) m := by
  have strict : Rules.strict.abortWaitsCreate = true := rfl
  have land : allowed .strict w tm m (.abortLand id) = true := by
    simp [allowed, guards, rowIs, found, phase]
  have found1 : findRow (apply .strict w tm mt m (.abortLand id)).uploads id = some u0 := found
  have sessions : (apply .strict w tm mt m (.abortLand id)).sessions =
      m.sessions.filter fun x => !decide (x.ticket = id) := rfl
  have confirm :
      allowed .strict w tm (apply .strict w tm mt m (.abortLand id)) (.abortConfirm id) = true := by
    simp [allowed, guards, rowIs, found1, phase, closed, strict, sessions, dropped]
  refine .after ⟨_, land, rfl⟩ (.after ⟨_, confirm, rfl⟩ (.now ⟨?_, landed, ?_⟩))
  · exact noSession_iff.mp (dropped m.sessions id)
  · have row := found_after (f := fun u => { u with phase := .aborted }) (fun _ => rfl) found
    show rowIs (setRow m.uploads id fun u => { u with phase := .aborted }) id _ = true
    simp [rowIs, row]

/-- An aborting row is settled once its create request cannot land; the Hub
waits for that if it has to. -/
theorem aborting_can_settle {id : Nat} {u0 : Upload} (found : findRow m.uploads id = some u0)
    (phase : u0.phase = .aborting) (flag : id ∈ m.creates → u0.createOpen = true) :
    CanReach (Step w tm mt) (Settled id) m := by
  cases open_ : u0.createOpen with
  | false =>
    exact aborting_settles found phase open_ fun flying => by
      rw [flag flying] at open_
      cases open_
  | true =>
    have close :
        allowed .strict w tm m (.createClose id (u0.createUntil + tm.skew)) = true := by
      simp [allowed, guards, rowIs, found, open_]
    refine .after ⟨_, close, rfl⟩
      (aborting_settles (u0 := { u0 with createOpen := false }) ?_ phase rfl fun flying => ?_)
    · exact found_after (f := fun u => { u with createOpen := false }) (fun _ => rfl) found
    · have kept : id ∈ m.creates.filter fun c => !decide (c = id) := flying
      simp at kept

/-- An unfinished row is settled by aborting it. -/
theorem held_can_settle {id : Nat} {u0 : Upload} (found : findRow m.uploads id = some u0)
    (phase : u0.phase = .creating ∨ u0.phase = .ready ∨ u0.phase = .completing)
    (flag : id ∈ m.creates → u0.createOpen = true) : CanReach (Step w tm mt) (Settled id) m := by
  have send : allowed .strict w tm m (.abortSend id) = true := by
    rcases phase with h | h | h <;> simp [allowed, guards, rowIs, found, h]
  exact .after ⟨_, send, rfl⟩
    (aborting_can_settle (u0 := { u0 with phase := .aborting })
      (found_after (f := fun u => { u with phase := .aborting }) (fun _ => rfl) found) rfl flag)

/-- A row that was given up is settled by the abort landing, and its
part-leak record is consumed. -/
theorem leaked_settles {id : Nat} {u0 : Upload} (found : findRow m.uploads id = some u0)
    (phase : u0.phase = .leaked) (closed : u0.createOpen = false) (landed : id ∉ m.creates)
    (heldBytes : leakedOf m id ≤ m.cache.held) :
    CanReach (Step w tm mt) (fun n => Settled id n ∧ ∀ x ∈ n.leaks, x.ticket ≠ id) m := by
  have land : allowed .strict w tm m (.abortLand id) = true := by
    simp [allowed, guards, rowIs, found, phase]
  have found1 : findRow (apply .strict w tm mt m (.abortLand id)).uploads id = some u0 := found
  have sessions : (apply .strict w tm mt m (.abortLand id)).sessions =
      m.sessions.filter fun x => !decide (x.ticket = id) := rfl
  have settle :
      allowed .strict w tm (apply .strict w tm mt m (.abortLand id)) (.leakSettle id) = true := by
    have enough : leakedOf (apply .strict w tm mt m (.abortLand id)) id ≤
        (apply .strict w tm mt m (.abortLand id)).cache.held := heldBytes
    simp [allowed, guards, rowIs, found1, phase, closed, sessions, dropped, cacheGuard,
      Hub.Cache.allowed, enough]
  refine .after ⟨_, land, rfl⟩
    (.after ⟨_, settle, rfl⟩ (.now ⟨⟨?_, landed, ?_⟩, fun x hx => ?_⟩))
  · exact noSession_iff.mp (dropped m.sessions id)
  · have row := found_after (f := fun u => { u with phase := .aborted }) (fun _ => rfl) found
    show rowIs (setRow m.uploads id fun u => { u with phase := .aborted }) id _ = true
    simp [rowIs, row]
  · have kept : x ∈ m.leaks.filter fun x => !decide (x.ticket = id) := hx
    simpa using (List.mem_filter.mp kept).2

/-- **Every upload can be settled.** From every reachable state, for every
upload row, some run ends with no session of its ticket, none able to
appear, and the row `completed` or `aborted`. -/
theorem upload_can_settle (reach : Reachable w tm mt m) {u : Upload} (hu : u ∈ m.uploads) :
    CanReach (Step w tm mt) (Settled u.ticket) m := by
  have inv := Inv.reach reach
  have found := findRow_of_mem inv.rows hu
  have flag : u.ticket ∈ m.creates → u.createOpen = true := fun flying =>
    inv.createFlag found flying
  cases phase : u.phase with
  | creating => exact held_can_settle found (.inl phase) flag
  | ready => exact held_can_settle found (.inr (.inl phase)) flag
  | completing => exact held_can_settle found (.inr (.inr phase)) flag
  | aborting => exact aborting_can_settle found phase flag
  | completed =>
    obtain ⟨none_, landed⟩ := inv.clean u hu (.inl phase)
    exact .now ⟨none_, landed, by simp [rowIs, found, phase]⟩
  | aborted =>
    obtain ⟨none_, landed⟩ := inv.clean u hu (.inr phase)
    exact .now ⟨none_, landed, by simp [rowIs, found, phase]⟩
  | leaked =>
    obtain ⟨closed, _, _⟩ := inv.leaked u hu phase
    obtain ⟨n, run, good, _⟩ := leaked_settles (w := w) (tm := tm) (mt := mt) found phase closed
      (fun flying => by
        rw [flag flying] at closed
        cases closed)
      (by rw [inv.held]; exact leakBytes_filter_le _ m.leaks)
    exact ⟨n, run, good⟩

/-- **Every part-leak record can be consumed.** A row that was given up can
reach a settled row with no part-leak record of its ticket. -/
theorem leak_can_settle (reach : Reachable w tm mt m) {u : Upload} (hu : u ∈ m.uploads)
    (phase : u.phase = .leaked) :
    CanReach (Step w tm mt) (fun n => Settled u.ticket n ∧ ∀ x ∈ n.leaks, x.ticket ≠ u.ticket)
      m := by
  have inv := Inv.reach reach
  have found := findRow_of_mem inv.rows hu
  obtain ⟨closed, _, _⟩ := inv.leaked u hu phase
  exact leaked_settles found phase closed
    (fun flying => by
      rw [inv.createFlag found flying] at closed
      cases closed)
    (by rw [inv.held]; exact leakBytes_filter_le _ m.leaks)

/-! ## The ticket and the row afterwards -/

/-- **A settled upload releases its ticket**: the layer adds nothing to the
pipeline's guards for completing, recovering, or aborting it. -/
theorem released_of_settled {id : Nat} {u0 : Upload} (found : findRow m.uploads id = some u0)
    (settled : u0.phase.settled = true) : released .strict m id = true := by
  simp [released, found, settled]

/-- **An unsettled upload holds its ticket**: the ticket is not completed,
recovered, or aborted, whatever the clock reads. -/
theorem unsettled_refuses_release {id : Nat} {u0 : Upload}
    (found : findRow m.uploads id = some u0) (held : u0.phase.held = true) (now : Nat) :
    allowed .strict w tm m (.cache (.ticketComplete id now)) = false ∧
      allowed .strict w tm m (.cache (.ticketRecover id now)) = false ∧
      allowed .strict w tm m (.cache (.ticketAbort id now)) = false := by
  have kept : released .strict m id = false := by
    simp [released, found, Rules.strict, Phase.settled, held]
  refine ⟨?_, ?_, ?_⟩ <;> simp [allowed, guards, cacheExtra, kept]

/-- A settled row whose complete request cannot land and whose ticket is not
active is deleted. -/
theorem prune_step {id : Nat} {u0 : Upload} (found : findRow m.uploads id = some u0)
    (phase : u0.phase = .completed ∨ u0.phase = .aborted) (closed : u0.completeOpen = false)
    (inactive : ∀ t, findTicket m.cache.tickets id = some t → t.active = false) :
    CanReach (Step w tm mt) (fun n => findRow n.uploads id = none) m := by
  have ok : allowed .strict w tm m (.prune id) = true := by
    cases ticket : findTicket m.cache.tickets id with
    | none => rcases phase with h | h <;> simp [allowed, guards, rowIs, found, h, closed, ticket]
    | some t =>
      have off := inactive t ticket
      rcases phase with h | h <;> simp [allowed, guards, rowIs, found, h, closed, ticket, off]
  refine .after ⟨_, ok, rfl⟩ (.now ?_)
  show findRow (m.uploads.filter fun u => !decide (u.ticket = id)) id = none
  simp [findRow]

/-- A settled row whose complete request cannot land is deleted, after its
ticket is recovered if it is still active. -/
theorem recover_then_prune {id : Nat} {u0 : Upload} (found : findRow m.uploads id = some u0)
    (phase : u0.phase = .completed ∨ u0.phase = .aborted) (closed : u0.completeOpen = false) :
    CanReach (Step w tm mt) (fun n => findRow n.uploads id = none) m := by
  cases ticket : findTicket m.cache.tickets id with
  | none =>
    exact prune_step found phase closed fun t' h => by
      rw [ticket] at h
      cases h
  | some t =>
    cases act : t.active with
    | false =>
      exact prune_step found phase closed fun t' h => by
        rw [ticket] at h
        cases h
        exact act
    | true =>
      have settled : u0.phase.settled = true := by
        rcases phase with h | h <;> simp [h, Phase.settled, Phase.held]
      have recover :
          allowed .strict w tm m (.cache (.ticketRecover id t.expires)) = true := by
        simp [allowed, guards, cacheExtra, cacheGuard, released_of_settled found settled,
          Hub.Cache.allowed, ticket, act]
      have after :
          findTicket (apply .strict w tm mt m (.cache (.ticketRecover id t.expires))).cache.tickets
            id = some (t.recoverRow m.cache.inventory.begun t.expires) := by
        show findTicket
          (settleTicket m.cache id (Ticket.recoverRow m.cache.inventory.begun t.expires)).tickets
          id = _
        simp only [settleTicket, ticket]
        rw [findTicket_touch (fun x => (Ticket.recoverRow_keeps _ _ x).1), ticket]
        rfl
      have off : (t.recoverRow m.cache.inventory.begun t.expires).active = false := by
        unfold Ticket.recoverRow
        split
        · rfl
        · next stays => exact absurd ⟨act, Nat.le_refl _⟩ stays
      exact .after ⟨_, recover, rfl⟩
        (prune_step (u0 := u0) found phase closed fun t' h => by
          rw [after] at h
          cases h
          exact off)

/-- **Every settled row can be deleted.** A `completed` or `aborted` row can
reach a state with no row of its ticket, so the ticket's identity is free
again. -/
theorem settled_can_prune (reach : Reachable w tm mt m) {u : Upload} (hu : u ∈ m.uploads)
    (phase : u.phase = .completed ∨ u.phase = .aborted) :
    CanReach (Step w tm mt) (fun n => findRow n.uploads u.ticket = none) m := by
  have found := findRow_of_mem (Inv.reach reach).rows hu
  cases open_ : u.completeOpen with
  | false => exact recover_then_prune found phase open_
  | true =>
    have close :
        allowed .strict w tm m (.completeClose u.ticket (u.completeUntil + tm.skew)) = true := by
      simp [allowed, guards, rowIs, found, open_]
    exact .after ⟨_, close, rfl⟩
      (recover_then_prune (u0 := { u with completeOpen := false })
        (found_after (f := fun u => { u with completeOpen := false }) (fun _ => rfl) found)
        phase rfl)

/-! ## The completing path -/

/-- An upload has landed: no session remains, the row is `completed`, the
object is stored at the location, and the ticket is completed as observed,
not yet covered by an inventory. -/
def Landed (id : Nat) (loc : Loc) (object : Identity) (n : State) : Prop :=
  NoSession n.sessions id ∧
    rowIs n.uploads id (fun u => decide (u.phase = .completed)) = true ∧
    n.cache.store loc = some object ∧
    ∃ t ∈ n.cache.tickets, t.id = id ∧ t.written = true ∧
      ∃ attempt, t.phase = .completed false attempt

/-- A ticket in a table with distinct identities is the one found by its
identity. -/
theorem ticket_found {tickets : List Ticket}
    (distinct : tickets.Pairwise fun a b => a.id ≠ b.id) {t : Ticket} (ht : t ∈ tickets) :
    findTicket tickets t.id = some t := by
  cases found : findTicket tickets t.id with
  | none =>
    simp only [findTicket, List.find?_eq_none, decide_eq_true_eq] at found
    exact absurd rfl (found t ht)
  | some first =>
    obtain ⟨hfirst, same⟩ := findTicket_some found
    rw [same_ticket distinct hfirst ht same]

/-- A session that holds exactly the declared parts is a session. -/
theorem hasSession_of_exact {bound : Bool} {id : Nat}
    (stored : sessionExact bound m id = true) : hasSession m.sessions id = true := by
  unfold sessionExact at stored
  split at stored
  · next x _ session _ =>
    unfold findSession at session
    have named := List.find?_some session
    simp only [hasSession, List.any_eq_true]
    exact ⟨x, List.mem_of_find?_eq_some session, named⟩
  · cases stored

/-- The Hub completes the ticket of a `completed` row under which the object
was written. -/
theorem completed_row_lands {id now : Nat} {u0 : Upload} {t : Ticket} {object : Identity}
    (found : findRow m.uploads id = some u0) (phase : u0.phase = .completed)
    (ticket : findTicket m.cache.tickets id = some t) (act : t.active = true)
    (wrote : t.written = true) (stored : m.cache.store ⟨t.placement, t.key⟩ = some object)
    (gone : NoSession m.sessions id) :
    CanReach (Step w tm mt) (Landed id ⟨t.placement, t.key⟩ object) m := by
  have finish : allowed .strict w tm m (.cache (.ticketComplete id now)) = true := by
    simp [allowed, guards, cacheExtra, released, found, phase, Phase.settled, Phase.held,
      cacheGuard, Hub.Cache.allowed, ticket, act, wrote]
  have after :
      findTicket (apply .strict w tm mt m (.cache (.ticketComplete id now))).cache.tickets id =
        some (t.completeRow m.cache.inventory.begun now) := by
    show findTicket
      (settleTicket m.cache id (Ticket.completeRow m.cache.inventory.begun now)).tickets id = _
    simp only [settleTicket, ticket]
    rw [findTicket_touch (fun x => (Ticket.completeRow_keeps _ _ x).1), ticket]
    rfl
  have same : (apply .strict w tm mt m (.cache (.ticketComplete id now))).cache.store =
      m.cache.store := by
    show (settleTicket m.cache id (Ticket.completeRow m.cache.inventory.begun now)).store = _
    simp only [settleTicket, ticket]
  obtain ⟨mem, named⟩ := findTicket_some after
  refine .after ⟨_, finish, rfl⟩
    (.now ⟨gone, ?_, by rw [same]; exact stored, _, mem, named, ?_, ?_⟩)
  · show rowIs m.uploads id _ = true
    simp [rowIs, found, phase]
  · unfold Ticket.completeRow
    split <;> exact wrote
  · unfold Ticket.completeRow
    split
    · exact ⟨_, rfl⟩
    · next stays => exact absurd ⟨act, wrote⟩ stays

/-- The Hub records a completion it observed, then completes the ticket. -/
theorem written_row_lands {id now : Nat} {u0 : Upload} {t : Ticket} {object : Identity}
    (found : findRow m.uploads id = some u0) (phase : u0.phase = .completing)
    (ticket : findTicket m.cache.tickets id = some t) (act : t.active = true)
    (wrote : t.written = true) (stored : m.cache.store ⟨t.placement, t.key⟩ = some object)
    (gone : NoSession m.sessions id) :
    CanReach (Step w tm mt) (Landed id ⟨t.placement, t.key⟩ object) m := by
  have record : allowed .strict w tm m (.completed id) = true := by
    simp [allowed, guards, rowIs, found, phase, written, ticket, wrote, noSession_iff.mpr gone]
  exact .after ⟨_, record, rfl⟩
    (completed_row_lands (now := now) (u0 := { u0 with phase := .completed })
      (found_after (f := fun u => { u with phase := .completed }) (fun _ => rfl) found) rfl
      ticket act wrote stored gone)

/-- The complete request lands, the Hub records it, and the ticket is
completed. -/
theorem completing_lands {id now etag : Nat} {u0 : Upload} {t : Ticket}
    (found : findRow m.uploads id = some u0) (phase : u0.phase = .completing)
    (flying : id ∈ m.completes) (exact : sessionExact true m id = true)
    (ticket : findTicket m.cache.tickets id = some t) (act : t.active = true) :
    CanReach (Step w tm mt)
      (Landed id ⟨t.placement, t.key⟩
        { etag := etag, size := t.size, upload := m.cache.nextUpload }) m := by
  have strictSession : Rules.strict.sessionRule = true := rfl
  have strictDigest : Rules.strict.bindDigest = true := rfl
  have land : allowed .strict w tm m (.completeLand id etag) = true := by
    simp [allowed, guards, strictSession, strictDigest, flying, hasSession_of_exact exact, exact,
      cacheGuard, Hub.Cache.allowed, ticket, act]
  obtain ⟨gone, _, _, _⟩ := completeLand_consumes (mt := mt) land
  have kept := t.putRow_keeps
  have ticket1 :
      findTicket (apply .strict w tm mt m (.completeLand id etag)).cache.tickets id =
        some t.putRow := by
    show findTicket (Hub.Cache.apply .strict w tm m.cache (.upload id etag)).tickets id = _
    simp only [Hub.Cache.apply, ticket]
    rw [findTicket_touch (fun x => x.putRow_keeps.1), ticket]
    rfl
  have stored :
      (apply .strict w tm mt m (.completeLand id etag)).cache.store
          ⟨t.putRow.placement, t.putRow.key⟩ =
        some { etag := etag, size := t.size, upload := m.cache.nextUpload } := by
    rw [kept.2.2.1, kept.2.1]
    show (Hub.Cache.apply .strict w tm m.cache (.upload id etag)).store _ = _
    simp [Hub.Cache.apply, ticket]
  have landed := written_row_lands (w := w) (tm := tm) (mt := mt) (now := now)
    (m := apply .strict w tm mt m (.completeLand id etag)) (u0 := u0) found phase ticket1
    (by simpa [Ticket.active, kept.2.2.2.2] using act) (by simp [Ticket.putRow, act]) stored gone
  rw [kept.2.2.1, kept.2.1] at landed
  exact .after ⟨_, land, rfl⟩ landed

/-- **An upload whose parts have all arrived can complete and land.** From
every reachable state, for a `ready` row with at least one declared part
whose session holds exactly the declared parts, at a reading before the
upload's expiry, some run sends the completion, lands it, records it, and
completes the ticket: no session remains, the row is `completed`, the object
is stored at the row's location with the reservation's size, and the ticket
is completed as observed. -/
theorem ready_can_complete (reach : Reachable w tm mt m) {u : Upload} (hu : u ∈ m.uploads)
    (phase : u.phase = .ready) (declared : u.parts ≠ [])
    (stored : sessionExact true m u.ticket = true) {now : Nat} (unexpired : now < u.expires)
    (etag : Nat) :
    CanReach (Step w tm mt)
      (Landed u.ticket u.loc { etag := etag, size := u.size, upload := m.cache.nextUpload }) m := by
  have inv := Inv.reach reach
  have quota := QuotaInv.reach (cache_reachable reach)
  have found := findRow_of_mem inv.rows hu
  obtain ⟨t, ht, tid, act, size, loc⟩ := inv.ticket u hu (by simp [phase, Phase.held])
  have ticket : findTicket m.cache.tickets u.ticket = some t :=
    tid ▸ ticket_found quota.distinct ht
  have send : allowed .strict w tm m (.completeSend u.ticket now) = true := by
    simp [allowed, guards, rowIs, found, phase, unexpired, declared]
  have found1 := found_after
    (f := fun u => { u with phase := .completing, completeOpen := true,
                            completeUntil := now + mt.requestLifetime })
    (fun _ => rfl) found
  have exact1 :
      sessionExact true (apply .strict w tm mt m (.completeSend u.ticket now)) u.ticket = true := by
    unfold sessionExact at stored ⊢
    rw [found] at stored
    rw [show findRow (apply .strict w tm mt m (.completeSend u.ticket now)).uploads u.ticket = _
      from found1]
    have sessions : (apply .strict w tm mt m (.completeSend u.ticket now)).sessions =
        m.sessions := rfl
    rw [sessions]
    revert stored
    cases findSession m.sessions u.ticket <;> exact fun stored => stored
  have landed := completing_lands (w := w) (tm := tm) (mt := mt) (now := now) (etag := etag)
    (m := apply .strict w tm mt m (.completeSend u.ticket now)) found1 rfl List.mem_cons_self
    exact1 ticket act
  rw [size, loc] at landed
  exact .after ⟨_, send, rfl⟩ landed

end Hub.Cache.Multipart
