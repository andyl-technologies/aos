import Hub.Cache.Invariant

/-!
# The invariant under uploads and inventory

Every step of an uploader, of ticket recovery and pruning, and of an
inventory scanner preserves `Hub.Cache.Inv`.

The ticket transitions share one shape. `Settles` says what a row transition
must not do: change a ticket's key or placement, make a ticket hold or be
active that was not, or make a ticket that may have changed its key look
clean. Uploading, completing, recovering, and aborting all satisfy it, so
one theorem (`Inv.settle`) covers every step that only rewrites ticket rows.

The two steps with real content are `upload`, which changes what is stored,
and `inventoryPublish`, which changes what the catalog believes.

* An upload writes under an active ticket's key. Everything the invariant
  says about that location is conditional on no ticket having changed the
  key, and the upload marks its ticket as having done so; the rest follows
  from the fence, which says nothing is deleting a key an active ticket
  guards.
* A publication believes the scan's observation of a key only where no
  ticket remains that may have changed the key. Such a key was not written
  since the scan began (`touched_dirty`), so the observation is what is
  stored (`staged_exact`). A narinfo stored under a ticket this attempt
  covers was observed, and is catalogued (`discovered_catalogued`).

## Theorems

* `Settles.touch`, `settles_put`, `settles_complete`, `settles_recover`,
  `settles_abort`: the ticket row transitions are well behaved.
* `Inv.settle`: a step that rewrites ticket rows with a well behaved
  transition, moves the epoch forward, and changes nothing else the
  invariant reads, preserves it.
* `Inv.ticketBegin`, `Inv.upload`, `Inv.ticketComplete`, `Inv.ticketRecover`,
  `Inv.ticketAbort`, `Inv.ticketPrune`: the uploader's and recoverer's steps
  preserve the invariant.
* `Inv.inventoryBegin`, `Inv.inventoryHeartbeat`, `Inv.inventoryScan`,
  `Inv.inventoryPublish`, `Inv.inventoryEnd`: the scanner's steps preserve
  it.
* `dirtyOn_settle`, `clean_settle`, `settles_id`, `dirtyOn_begin`,
  `dirtyOn_kept`, `put_keeps`, `Inv.frame`: facts about ticket tables and the
  store used above.
-/

namespace Hub.Cache

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

/-! ## Ticket row transitions -/

/-- What a ticket row transition must not do, for an inventory attempt
numbered at most `attempt`. -/
structure Settles (attempt : Nat) (f : Ticket → Ticket) : Prop where
  /-- It keeps the key. -/
  key : ∀ t, (f t).key = t.key
  /-- It keeps the placement. -/
  placement : ∀ t, (f t).placement = t.placement
  /-- It makes no ticket hold that did not. -/
  holds : ∀ t, (f t).holds = true → t.holds = true
  /-- It makes no ticket active that was not. -/
  active : ∀ t, (f t).active = true → t.active = true
  /-- A ticket that may have changed its key still may, and one the attempt
  does not cover is still not covered. -/
  dirty : ∀ t, t.dirty = true →
    (f t).dirty = true ∧ (t.coverable attempt = false → (f t).coverable attempt = false)

/-- Restricting a well behaved transition to one identity keeps it well
behaved. -/
theorem Settles.touch {attempt : Nat} {f : Ticket → Ticket} (settles : Settles attempt f)
    (id : Nat) : Settles attempt (Ticket.touch id f) := by
  constructor <;> intro t <;> unfold Ticket.touch <;> split
  · exact settles.key t
  · rfl
  · exact settles.placement t
  · rfl
  · exact settles.holds t
  · exact fun h => h
  · exact settles.active t
  · exact fun h => h
  · exact settles.dirty t
  · exact fun h => ⟨h, fun c => c⟩

/-- An upload's row transition is well behaved. -/
theorem settles_put (attempt : Nat) : Settles attempt Ticket.putRow := by
  constructor <;> intro t <;> unfold Ticket.putRow <;> split
  all_goals first
    | rfl
    | exact id
    | (intro h; exact ⟨h, id⟩)
    | skip
  all_goals
    intro h
    rename_i act
    simp_all [Ticket.dirty, Ticket.active, Ticket.coverable, Ticket.uncovered]

/-- Completion's row transition is well behaved for any attempt up to the
one it stamps. -/
theorem settles_complete {attempt stamped : Nat} (le : attempt ≤ stamped) (now : Nat) :
    Settles attempt (Ticket.completeRow stamped now) := by
  constructor <;> intro t <;> unfold Ticket.completeRow <;> split
  all_goals first
    | rfl
    | exact id
    | (intro h; exact ⟨h, id⟩)
    | skip
  · rename_i act
    intro _
    simp [Ticket.holds, act.1]
  · intro h
    simp [Ticket.active] at h
  · intro _
    refine ⟨by simp [Ticket.dirty, Ticket.uncovered], fun _ => ?_⟩
    simp only [Ticket.coverable, decide_eq_false_iff_not]
    omega

/-- Recovery's row transition is well behaved for any attempt up to the one
it stamps. -/
theorem settles_recover {attempt stamped : Nat} (le : attempt ≤ stamped) (now : Nat) :
    Settles attempt (Ticket.recoverRow stamped now) := by
  constructor <;> intro t <;> unfold Ticket.recoverRow <;> split
  all_goals first
    | rfl
    | exact id
    | (intro h; exact ⟨h, id⟩)
    | skip
  · rename_i act
    intro _
    simp [Ticket.holds, act.1]
  · intro h
    simp [Ticket.active] at h
  · intro _
    refine ⟨by simp [Ticket.dirty, Ticket.uncovered], fun _ => ?_⟩
    simp only [Ticket.coverable, decide_eq_false_iff_not]
    omega

/-- Abort's row transition is well behaved: it changes only a ticket under
which nothing was written. -/
theorem settles_abort (attempt now : Nat) : Settles attempt (Ticket.abortRow now) := by
  constructor <;> intro t <;> unfold Ticket.abortRow <;> split
  all_goals first
    | rfl
    | exact id
    | (intro h; exact ⟨h, id⟩)
    | skip
  · intro h
    simp [Ticket.holds, Ticket.active, Ticket.uncovered] at h
  · intro h
    simp [Ticket.active] at h
  · rename_i act
    intro h
    simp [Ticket.dirty, Ticket.active, Ticket.uncovered, act.2] at h act
    cases hp : t.phase <;> simp [hp] at h act

/-- After rewriting rows with a well behaved transition, a key some ticket
may have changed is still one. -/
theorem dirtyOn_settle {attempt : Nat} {f : Ticket → Ticket} (settles : Settles attempt f)
    {tickets : List Ticket} {k : Key} (dirty : dirtyOn tickets k = true) :
    dirtyOn (tickets.map f) k = true := by
  simp only [dirtyOn, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq, List.mem_map]
    at dirty ⊢
  obtain ⟨t, ht, key, d⟩ := dirty
  exact ⟨f t, ⟨t, ht, rfl⟩, (settles.key t).trans key, (settles.dirty t d).1⟩

/-- After rewriting rows with a well behaved transition, a key no ticket may
have changed was one before. -/
theorem clean_settle {attempt : Nat} {f : Ticket → Ticket} (settles : Settles attempt f)
    {tickets : List Ticket} {k : Key} (clean : dirtyOn (tickets.map f) k = false) :
    dirtyOn tickets k = false := by
  cases h : dirtyOn tickets k
  · rfl
  · rw [dirtyOn_settle settles h] at clean
    cases clean

/-- **Rewriting ticket rows preserves the invariant.** A step that applies a
well behaved transition to the tickets, leaves the epoch no lower, and
changes nothing else the invariant reads, preserves it. With the identity
transition this is every step that touches only roots, marks, plans, and
claims. -/
theorem Inv.settle (inv : Inv w s) {f : Ticket → Ticket} (settles : Settles s.inventory.begun f)
    {s' : State} (tickets : s'.tickets = s.tickets.map f) (jobs : s'.jobs = s.jobs)
    (receipts : s'.receipts = s.receipts) (objects : s'.objects = s.objects)
    (presence : s'.presence = s.presence) (store : s'.store = s.store)
    (inventory : s'.inventory = s.inventory) (epoch : s.epoch ≤ s'.epoch) : Inv w s' := by
  constructor
  · rw [tickets, jobs, receipts]
    refine inv.fence.tickets fun t' ht' holds => ?_
    obtain ⟨t, ht, rfl⟩ := List.mem_map.mp ht'
    exact ⟨t, ht, settles.holds t holds, (settles.key t).symm⟩
  · rw [objects, jobs, receipts]; exact inv.doomed
  · rw [presence, jobs]; exact inv.job_presence
  · rw [presence, receipts]; exact inv.receipt_presence
  · rw [inventory, jobs, receipts]; exact inv.scan_quiet
  · rw [inventory, store]; exact inv.staged_exact
  · rw [inventory, tickets]
    intro b building k hk
    obtain ⟨t, ht, key, dirty, uncovered⟩ := inv.touched_dirty b building k hk
    have current := inv.attempt_current b building
    have kept := settles.dirty t dirty
    exact ⟨f t, List.mem_map.mpr ⟨t, ht, rfl⟩, (settles.key t).trans key, kept.1,
      by rw [current]; exact kept.2 (by rw [← current]; exact uncovered)⟩
  · rw [inventory]; exact inv.attempt_current
  · rw [tickets, presence, store]
    exact fun l clean => inv.presence_exact l (clean_settle settles clean)
  · rw [objects, tickets, store]
    intro p h stored
    rcases inv.accounted p h stored with known | dirty
    · exact .inl known
    · exact .inr (dirtyOn_settle settles dirty)
  · rw [receipts, store]; exact inv.nar_dispatch
  · rw [store]; exact inv.served
  · rw [tickets, store]
    intro t' ht' act h key d need
    obtain ⟨t, ht, rfl⟩ := List.mem_map.mp ht'
    rw [settles.placement t]
    exact inv.ticket_nar t ht (settles.active t act) h ((settles.key t).symm.trans key) d need
  · rw [jobs, receipts, store]; exact inv.responded_gone
  · rw [jobs, receipts]
    exact ⟨fun j hj => Nat.lt_of_lt_of_le (inv.ids_old.1 j hj) epoch,
      fun r hr => Nat.lt_of_lt_of_le (inv.ids_old.2 r hr) epoch⟩

/-- The identity transition is well behaved. -/
theorem settles_id (attempt : Nat) : Settles attempt id :=
  ⟨fun _ => rfl, fun _ => rfl, fun _ h => h, fun _ h => h, fun _ h => ⟨h, fun c => c⟩⟩

/-- **A step that touches none of what the invariant reads preserves it.**
The epoch may only move forward. -/
theorem Inv.frame (inv : Inv w s) {s' : State} (tickets : s'.tickets = s.tickets)
    (jobs : s'.jobs = s.jobs) (receipts : s'.receipts = s.receipts)
    (objects : s'.objects = s.objects) (presence : s'.presence = s.presence)
    (store : s'.store = s.store) (inventory : s'.inventory = s.inventory)
    (epoch : s.epoch ≤ s'.epoch) : Inv w s' :=
  inv.settle (settles_id _) (by simp [tickets]) jobs receipts objects presence store inventory
    epoch

/-! ## Uploader steps -/

/-- A new ticket has not changed its key. -/
theorem dirtyOn_begin (tickets : List Ticket) (t : Ticket) (clean : t.dirty = false) (k : Key) :
    dirtyOn (tickets ++ [t]) k = dirtyOn tickets k := by
  simp [dirtyOn, clean]

/-- A key some ticket may have changed is still one in any table that keeps
every such ticket. -/
theorem dirtyOn_kept {tickets tickets' : List Ticket}
    (kept : ∀ t ∈ tickets, t.dirty = true → t ∈ tickets') {k : Key}
    (dirty : dirtyOn tickets k = true) : dirtyOn tickets' k = true := by
  simp only [dirtyOn, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq] at dirty ⊢
  obtain ⟨t, ht, key, d⟩ := dirty
  exact ⟨t, kept t ht d, key, d⟩

/-- A write keeps whatever was stored elsewhere and leaves the written
location occupied. -/
theorem put_keeps {st : Store} {loc l : Loc} {i : Identity} (was : st l ≠ none) :
    st.put loc i l ≠ none := by
  by_cases h : l = loc
  · simp [Store.put, h]
  · simpa [Store.put, h] using was

/-- Beginning a ticket preserves the invariant: the guard establishes the
fence for the new ticket, and, for a narinfo, that its archive is stored. -/
theorem Inv.ticketBegin (inv : Inv w s) {id : Nat} {key : Key} {placement : Placement}
    {size now : Nat}
    (ok : allowed .strict w tm s (.ticketBegin id key placement size now) = true) :
    Inv w (apply .strict w tm s (.ticketBegin id key placement size now)) := by
  simp only [allowed, Bool.and_eq_true, Bool.not_eq_true'] at ok
  obtain ⟨⟨⟨⟨⟨_, _⟩, _⟩, noJob⟩, noRequest⟩, nar⟩ := ok
  simp only [apply]
  exact
    { inv with
      fence := by
        intro t ht holds k guards
        rcases List.mem_append.mp ht with old | new
        · exact inv.fence t old holds k guards
        · simp only [List.mem_singleton] at new
          subst new
          simp only [Ticket.guards, Bool.or_eq_true, decide_eq_true_eq] at guards
          rcases guards with rfl | viaNeed
          · exact not_deleting noJob noRequest
          · cases key with
            | nar n => simp at viaNeed
            | narinfo h =>
              simp only [decide_eq_true_eq] at viaNeed
              simp only [List.all_eq_true, Bool.and_eq_true, Bool.not_eq_true'] at nar
              exact not_deleting (nar k viaNeed).1.2 (nar k viaNeed).2
      touched_dirty := fun b hb k hk =>
        let ⟨t, ht, rest⟩ := inv.touched_dirty b hb k hk
        ⟨t, List.mem_append.mpr (.inl ht), rest⟩
      presence_exact := fun l clean =>
        inv.presence_exact l (by rw [dirtyOn_begin _ _ rfl] at clean; exact clean)
      accounted := fun p h stored => by
        rw [dirtyOn_begin _ _ rfl]
        exact inv.accounted p h stored
      ticket_nar := by
        intro t ht act h isNarinfo
        rcases List.mem_append.mp ht with old | new
        · exact inv.ticket_nar t old act h isNarinfo
        · simp only [List.mem_singleton] at new
          subst new
          simp only at isNarinfo
          subst isNarinfo
          simp only [List.all_eq_true, Bool.and_eq_true] at nar
          intro d need none
          dsimp only at none
          have stored := (nar d need).1.1
          simp [none] at stored }

/-- An upload preserves the invariant. It writes under an active ticket's
key; the ticket now counts as having changed the key, and nothing is
deleting a key that ticket guards. -/
theorem Inv.upload (inv : Inv w s) {id etag : Nat}
    (ok : allowed .strict w tm s (.upload id etag) = true) :
    Inv w (apply .strict w tm s (.upload id etag)) := by
  simp only [allowed] at ok
  cases found : findTicket s.tickets id with
  | none => simp [found] at ok
  | some t =>
    simp only [found] at ok
    simp only [apply, found]
    obtain ⟨ht, hid⟩ := findTicket_some found
    have settles := (settles_put s.inventory.begun).touch id
    have holds : t.holds = true := by simp [Ticket.holds, ok]
    have wrote : Ticket.touch id Ticket.putRow t ∈ s.tickets.map (Ticket.touch id Ticket.putRow) :=
      List.mem_map.mpr ⟨t, ht, rfl⟩
    have row : Ticket.touch id Ticket.putRow t = { t with written := true } := by
      simp [Ticket.touch, hid, Ticket.putRow, ok]
    have dirtied : dirtyOn (s.tickets.map (Ticket.touch id Ticket.putRow)) t.key = true := by
      simp only [dirtyOn, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq]
      refine ⟨_, wrote, ?_⟩
      rw [row]
      simp only [Ticket.dirty, Ticket.active, Ticket.uncovered] at ok ⊢
      cases hp : t.phase <;> simp [hp] at ok ⊢
    have fenced : ¬ Deleting s.jobs.jobs s.receipts t.key :=
      inv.fence t ht holds t.key (Ticket.guards_self w t)
    exact
      { fence := by
          refine inv.fence.tickets fun t' ht' held => ?_
          obtain ⟨t0, ht0, rfl⟩ := List.mem_map.mp ht'
          exact ⟨t0, ht0, settles.holds t0 held, (settles.key t0).symm⟩
        doomed := inv.doomed
        job_presence := inv.job_presence
        receipt_presence := inv.receipt_presence
        scan_quiet := fun building => inv.scan_quiet (by simpa using building)
        staged_exact := by
          intro b' hb' p hp k hk
          simp only [Option.map_eq_some_iff] at hb'
          obtain ⟨b, hb, rfl⟩ := hb'
          simp only [List.mem_cons, not_or] at hk
          dsimp only
          rw [inv.staged_exact b hb p hp k hk.2, Store.put_other]
          intro same
          exact hk.1 (congrArg Loc.key same)
        touched_dirty := by
          intro b' hb' k hk
          simp only [Option.map_eq_some_iff] at hb'
          obtain ⟨b, hb, rfl⟩ := hb'
          simp only [List.mem_cons] at hk
          rcases hk with rfl | old
          · refine ⟨_, wrote, ?_⟩
            rw [row]
            simp only [Ticket.dirty, Ticket.active, Ticket.uncovered, Ticket.coverable] at ok ⊢
            cases hp : t.phase <;> simp [hp] at ok ⊢
          · obtain ⟨t0, ht0, key, dirty, uncovered⟩ := inv.touched_dirty b hb k old
            have current := inv.attempt_current b hb
            have kept := settles.dirty t0 dirty
            exact ⟨_, List.mem_map.mpr ⟨t0, ht0, rfl⟩, (settles.key t0).trans key, kept.1,
              by rw [current]; exact kept.2 (by rw [← current]; exact uncovered)⟩
        attempt_current := by
          intro b' hb'
          simp only [Option.map_eq_some_iff] at hb'
          obtain ⟨b, hb, rfl⟩ := hb'
          exact inv.attempt_current b hb
        presence_exact := by
          intro l clean
          have other : l ≠ ⟨t.placement, t.key⟩ := by
            intro same
            rw [same, dirtied] at clean
            cases clean
          dsimp only
          rw [Store.put_other _ _ other]
          exact inv.presence_exact l (clean_settle settles clean)
        accounted := by
          intro p h stored
          dsimp only at stored ⊢
          by_cases here : (⟨p, .narinfo h⟩ : Loc) = ⟨t.placement, t.key⟩
          · have key : t.key = .narinfo h := (congrArg Loc.key here).symm
            exact .inr (key ▸ dirtied)
          · rw [Store.put_other _ _ here] at stored
            rcases inv.accounted p h stored with known | dirty
            · exact .inl known
            · exact .inr (dirtyOn_settle settles dirty)
        nar_dispatch := by
          intro r hr flying h need
          dsimp only
          by_cases here : (⟨r.job.loc.placement, .narinfo h⟩ : Loc) = ⟨t.placement, t.key⟩
          · have key : t.key = .narinfo h := (congrArg Loc.key here).symm
            exact absurd (.inr ⟨r, hr, flying, rfl⟩)
              (inv.fence t ht holds _ (Ticket.guards_need w key need))
          · rw [Store.put_other _ _ here]
            exact inv.nar_dispatch r hr flying h need
        served := by
          intro p h stored d need
          dsimp only at stored ⊢
          by_cases here : (⟨p, .narinfo h⟩ : Loc) = ⟨t.placement, t.key⟩
          · have key : t.key = .narinfo h := (congrArg Loc.key here).symm
            have place : p = t.placement := congrArg Loc.placement here
            exact put_keeps (place ▸ inv.ticket_nar t ht ok h key d need)
          · rw [Store.put_other _ _ here] at stored
            exact put_keeps (inv.served p h stored d need)
        ticket_nar := by
          intro t' ht' act h key d need
          obtain ⟨t0, ht0, rfl⟩ := List.mem_map.mp ht'
          dsimp only
          rw [settles.placement t0]
          exact put_keeps
            (inv.ticket_nar t0 ht0 (settles.active t0 act) h ((settles.key t0).symm.trans key) d
              need)
        responded_gone := by
          intro r hr gone live
          dsimp only
          by_cases here : r.job.loc = ⟨t.placement, t.key⟩
          · obtain ⟨j, hj, same, unfinished⟩ := live
            refine absurd (.inl ⟨j, hj, unfinished, ?_⟩) fenced
            rw [same, here]
          · rw [Store.put_other _ _ here]
            exact inv.responded_gone r hr gone live
        ids_old := inv.ids_old }

/-- Completing a ticket preserves the invariant. -/
theorem Inv.ticketComplete (inv : Inv w s) {id now : Nat}
    (ok : allowed .strict w tm s (.ticketComplete id now) = true) :
    Inv w (apply .strict w tm s (.ticketComplete id now)) := by
  simp only [allowed] at ok
  cases found : findTicket s.tickets id with
  | none => simp [found] at ok
  | some t =>
    simp only [apply, settleTicket, found]
    exact inv.settle ((settles_complete (Nat.le_refl _) now).touch id) rfl rfl rfl rfl rfl rfl rfl
      (Nat.le_succ _)

/-- Recovering an expired ticket preserves the invariant. -/
theorem Inv.ticketRecover (inv : Inv w s) {id now : Nat}
    (ok : allowed .strict w tm s (.ticketRecover id now) = true) :
    Inv w (apply .strict w tm s (.ticketRecover id now)) := by
  simp only [allowed] at ok
  cases found : findTicket s.tickets id with
  | none => simp [found] at ok
  | some t =>
    simp only [apply, settleTicket, found]
    exact inv.settle ((settles_recover (Nat.le_refl _) now).touch id) rfl rfl rfl rfl rfl rfl rfl
      (Nat.le_succ _)

/-- Aborting a ticket preserves the invariant. -/
theorem Inv.ticketAbort (inv : Inv w s) {id now : Nat}
    (ok : allowed .strict w tm s (.ticketAbort id now) = true) :
    Inv w (apply .strict w tm s (.ticketAbort id now)) := by
  simp only [allowed] at ok
  cases found : findTicket s.tickets id with
  | none => simp [found] at ok
  | some t =>
    simp only [apply, found]
    exact inv.settle ((settles_abort _ now).touch id) rfl rfl rfl rfl rfl rfl rfl (Nat.le_refl _)

/-- Pruning a ticket preserves the invariant: only a ticket that no longer
holds is prunable, and the invariant reads only holding tickets. -/
theorem Inv.ticketPrune (inv : Inv w s) {id now : Nat} :
    Inv w (apply .strict w tm s (.ticketPrune id now)) := by
  simp only [apply, Policy.strict]
  have kept : ∀ t ∈ s.tickets, t.holds = true →
      t ∈ s.tickets.filter fun t =>
        !(decide (t.id = id) && t.prunable true tm.ticketRetention now) := by
    intro t ht holds
    refine List.mem_filter.mpr ⟨ht, ?_⟩
    cases h : t.prunable true tm.ticketRetention now
    · simp
    · rw [Ticket.prunable_not_holds h] at holds
      cases holds
  have keptDirty := fun t ht (d : t.dirty = true) => kept t ht (Ticket.dirty_holds d)
  exact
    { inv with
      fence := inv.fence.tickets fun t' ht' holds =>
        ⟨t', (List.mem_filter.mp ht').1, holds, rfl⟩
      touched_dirty := fun b hb k hk =>
        let ⟨t, ht, key, dirty, rest⟩ := inv.touched_dirty b hb k hk
        ⟨t, keptDirty t ht dirty, key, dirty, rest⟩
      presence_exact := by
        intro l clean
        refine inv.presence_exact l ?_
        cases h : dirtyOn s.tickets l.key
        · rfl
        · rw [dirtyOn_kept keptDirty h] at clean
          cases clean
      accounted := fun p h stored =>
        (inv.accounted p h stored).imp_right (dirtyOn_kept keptDirty)
      ticket_nar := fun t ht act h key =>
        inv.ticket_nar t (List.mem_filter.mp ht).1 act h key }

/-! ## Scanner steps -/

/-- Beginning an inventory attempt preserves the invariant: the guard is
that nothing is being deleted, and the new staging area is empty. -/
theorem Inv.inventoryBegin (inv : Inv w s) {now : Nat}
    (ok : allowed .strict w tm s (.inventoryBegin now) = true) :
    Inv w (apply .strict w tm s (.inventoryBegin now)) := by
  simp only [allowed, Policy.strict, Bool.and_eq_true, Bool.not_true, Bool.false_or,
    Bool.not_eq_true'] at ok
  simp only [apply]
  exact
    { inv with
      scan_quiet := fun _ => none_deleting ok.2.1 ok.2.2
      staged_exact := by
        intro b hb p hp
        cases hb
        cases hp
      touched_dirty := by
        intro b hb k hk
        cases hb
        cases hk
      attempt_current := by
        intro b hb
        cases hb
        rfl }

/-- A heartbeat preserves the invariant. -/
theorem Inv.inventoryHeartbeat (inv : Inv w s) {token now : Nat} :
    Inv w (apply .strict w tm s (.inventoryHeartbeat token now)) := by
  simp only [apply]
  exact
    { inv with
      scan_quiet := fun building => inv.scan_quiet (by simpa using building)
      staged_exact := by
        intro b' hb'
        simp only [Option.map_eq_some_iff] at hb'
        obtain ⟨b, hb, rfl⟩ := hb'
        exact inv.staged_exact b hb
      touched_dirty := by
        intro b' hb'
        simp only [Option.map_eq_some_iff] at hb'
        obtain ⟨b, hb, rfl⟩ := hb'
        exact inv.touched_dirty b hb
      attempt_current := by
        intro b' hb'
        simp only [Option.map_eq_some_iff] at hb'
        obtain ⟨b, hb, rfl⟩ := hb'
        exact inv.attempt_current b hb }

/-- Scanning a placement preserves the invariant: the observation recorded
is what is stored. -/
theorem Inv.inventoryScan (inv : Inv w s) {token : Nat} {placement : Placement} :
    Inv w (apply .strict w tm s (.inventoryScan token placement)) := by
  simp only [apply]
  exact
    { inv with
      scan_quiet := fun building => inv.scan_quiet (by simpa using building)
      staged_exact := by
        intro b' hb' p hp k hk
        simp only [Option.map_eq_some_iff] at hb'
        obtain ⟨b, hb, rfl⟩ := hb'
        rw [Build.scan_staged]
        by_cases here : p = placement
        · simp [here]
        · simp only [here, ite_false]
          rcases (Build.scan_scanned b s.store placement p).mp hp with same | old
          · exact absurd same here
          · exact inv.staged_exact b hb p old k hk
      touched_dirty := by
        intro b' hb'
        simp only [Option.map_eq_some_iff] at hb'
        obtain ⟨b, hb, rfl⟩ := hb'
        exact inv.touched_dirty b hb
      attempt_current := by
        intro b' hb'
        simp only [Option.map_eq_some_iff] at hb'
        obtain ⟨b, hb, rfl⟩ := hb'
        exact inv.attempt_current b hb }

/-- Ending an attempt without publishing, by failure or by lease expiry,
preserves the invariant. -/
theorem Inv.inventoryEnd (inv : Inv w s) :
    Inv w { s with inventory := { s.inventory with building := none } } :=
  { inv with
    scan_quiet := fun h => nomatch h
    staged_exact := fun _ h => nomatch h
    touched_dirty := fun _ h => nomatch h
    attempt_current := fun _ h => nomatch h }

/-- **Publishing an inventory preserves the invariant.** Nothing is being
deleted, by the guard. A presence row is believed only for a key with no
ticket left that may have changed it; such a key was not written since the
scan began, so what was observed is what is stored. A narinfo stored under a
ticket this generation covers is catalogued. Active tickets are left as they
are and carry over to the next generation. -/
theorem Inv.inventoryPublish (inv : Inv w s) {token now : Nat}
    (ok : allowed .strict w tm s (.inventoryPublish token now) = true) :
    Inv w (apply .strict w tm s (.inventoryPublish token now)) := by
  simp only [allowed] at ok
  cases building : s.inventory.building with
  | none => simp [building] at ok
  | some b =>
    simp only [building, Bool.and_eq_true, Bool.not_eq_true'] at ok
    obtain ⟨⟨⟨_, complete⟩, noLive⟩, noFlying⟩ := ok
    simp only [apply, building]
    have quiet := none_deleting noLive noFlying
    have scanned : ∀ p, p ∈ b.scanned := by
      intro p
      simp only [Build.complete, List.all_eq_true, decide_eq_true_eq] at complete
      exact complete p (Placement.mem_all p)
    have untouched : ∀ k,
        dirtyOn (publishTickets b.attempt (s.inventory.generation + 1) s.tickets) k = false →
          k ∉ b.touched := by
      intro k clean hk
      obtain ⟨t, ht, key, dirty, uncovered⟩ := inv.touched_dirty b building k hk
      have same : t.coverRow b.attempt (s.inventory.generation + 1) = t := by
        simp [Ticket.coverRow, uncovered]
      have still : dirtyOn (publishTickets b.attempt (s.inventory.generation + 1) s.tickets) k
          = true := by
        simp only [dirtyOn, publishTickets, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq,
          List.mem_map]
        exact ⟨t, ⟨t, ht, same⟩, key, dirty⟩
      rw [still] at clean
      cases clean
    exact
      { fence := fun _ _ _ k _ => quiet k
        doomed := fun k deleting => absurd deleting (quiet k)
        job_presence := fun j hj live => by
          rw [all_terminal noLive j hj] at live
          cases live
        receipt_presence := fun r hr flying => by
          rw [all_closed noFlying r hr] at flying
          cases flying
        scan_quiet := fun h => nomatch h
        staged_exact := fun _ h => nomatch h
        touched_dirty := fun _ h => nomatch h
        attempt_current := fun _ h => nomatch h
        presence_exact := by
          intro l clean
          have seen : b.staged l = s.store l :=
            inv.staged_exact b building l.placement (scanned _) l.key (untouched _ clean)
          show Agrees (Pres.ofObserved (b.staged l)) (s.store l)
          rw [seen]
          exact Agrees.ofObserved _
        accounted := by
          intro p h stored
          cases clean :
            dirtyOn (publishTickets b.attempt (s.inventory.generation + 1) s.tickets) (.narinfo h)
          · refine .inl ?_
            have seen : b.staged ⟨p, .narinfo h⟩ = s.store ⟨p, .narinfo h⟩ :=
              inv.staged_exact b building p (scanned _) _ (untouched _ clean)
            have obs : observed b.staged h = true := by
              simp only [observed, List.any_eq_true]
              refine ⟨p, Placement.mem_all p, ?_⟩
              rw [seen]
              cases hs : s.store ⟨p, .narinfo h⟩
              · exact absurd hs stored
              · rfl
            rcases inv.accounted p h stored with known | dirty
            · exact publishObjects_catalogued known
            · simp only [dirtyOn, List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq] at dirty
              obtain ⟨t, ht, key, d⟩ := dirty
              cases covers : t.coverable b.attempt
              · have same : t.coverRow b.attempt (s.inventory.generation + 1) = t := by
                  simp [Ticket.coverRow, covers]
                have still :
                    dirtyOn (publishTickets b.attempt (s.inventory.generation + 1) s.tickets)
                      (.narinfo h) = true := by
                  simp only [dirtyOn, publishTickets, List.any_eq_true, Bool.and_eq_true,
                    decide_eq_true_eq, List.mem_map]
                  exact ⟨t, ⟨t, ht, same⟩, key, d⟩
                rw [still] at clean
                cases clean
              · exact discovered_catalogued ht covers key obs
          · exact .inr rfl
        nar_dispatch := fun r hr flying => by
          rw [all_closed noFlying r hr] at flying
          cases flying
        served := inv.served
        ticket_nar := by
          intro t' ht' act h key d need
          obtain ⟨t, ht, rfl⟩ := List.mem_map.mp ht'
          have was : t.active = true := by
            unfold Ticket.coverRow at act
            split at act
            · simp [Ticket.active] at act
            · exact act
          dsimp only
          rw [(t.coverRow_keeps _ _).2.2.1]
          exact inv.ticket_nar t ht was h ((t.coverRow_keeps _ _).2.1.symm.trans key) d need
        responded_gone := fun r _ _ ⟨j, hj, _, live⟩ => by
          rw [all_terminal noLive j hj] at live
          cases live
        ids_old := by
          have le : s.epoch ≤
              (if changed w s.objects (publishObjects b.staged b.attempt s.tickets s.objects)
                  s.presence (publishPresence b.staged) then s.epoch + 1 else s.epoch) := by
            split <;> omega
          exact ⟨fun j hj => Nat.lt_of_lt_of_le (inv.ids_old.1 j hj) le,
            fun r hr => Nat.lt_of_lt_of_le (inv.ids_old.2 r hr) le⟩ }

end Hub.Cache
