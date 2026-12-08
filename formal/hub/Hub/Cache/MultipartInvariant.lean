import Hub.Cache.MultipartRows
import Hub.Cache.MultipartFrame

/-!
# Multipart uploads: what holds in every reachable state

`Hub.Cache.Multipart.Inv` is the inductive invariant of the multipart layer,
and this module proves every step preserves it.

## The pipeline underneath

Every step of the layer is a run of steps of `Hub.Cache.Protocol` on the
pipeline state: none, one, or two (`cache_step`). So the pipeline
state of a reachable multipart state is a reachable pipeline state
(`cache_reachable`), and every theorem of the binary cache holds of
multipart tickets as it stands: the fence against deletion, the closure
rule, coverage by inventory, the quota equation, and reclamation.

## The fields

* `rows`: one upload row per ticket.
* `ticket`: a row that is not settled has its ticket, active, with the
  row's size and location. This is what "the ticket is not released while
  its session may exist" means as a fact about states.
* `sessions`, `session`: the provider has at most one session per ticket; a
  session's create request has landed, its parts have distinct numbers, and
  its row exists, is unsettled or leaked, and declares every stored part.
* `declared`: a row's declared parts fit its reservation.
* `creating`, `completing`: a request in flight has its row with the
  request still marked open; a create in flight has no session yet.
* `leaked`: a leaked row has both requests closed and a part-leak record
  for its reservation.
* `held`: the pipeline's held bytes are exactly the part-leak bytes, so the
  pipeline's quota invariant counts them.
* `clean`: a completed or aborted row has no session and none can appear.
* `written`: once an object is written under a row's ticket, the row has no
  session and none can appear.

## Theorems

* `allowed_cache`, `cache_step`, `cache_reachable`: **the pipeline state of
  a reachable multipart state is a reachable pipeline state.**
* `Inv.initial`, `Inv.update`, `Inv.cacheStep`, `Inv.addRow`,
  `Inv.dropSession`, `Inv.step`, `Inv.reach`: the invariant holds in every
  reachable state.
* `Inv.live`, `Inv.createFlag`, `Inv.completeFlag`: what the invariant says
  of one row.
-/

namespace Hub.Cache.Multipart

variable [Placements]

variable {w : World} {tm : Hub.Cache.Timing} {mt : Timing} {m : State}

/-! ## The pipeline underneath -/

/-- Every pipeline step a step of the layer takes is allowed by the pipeline
in the state before the step. -/
theorem allowed_cache {e : Event} (ok : allowed .strict w tm m e = true) :
    ∀ ce ∈ cacheEvents m e, Hub.Cache.allowed .strict w tm m.cache ce = true := by
  intro ce takes
  cases e with
  | cache e =>
    simp only [cacheEvents, List.mem_singleton] at takes
    subst takes
    simp only [allowed, guards, List.all_append, List.all_cons, List.all_nil, Bool.and_true,
      Bool.and_eq_true, cacheGuard] at ok
    exact ok.2
  | «begin» id key placement size now =>
    simp only [cacheEvents, List.mem_singleton] at takes
    subst takes
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      cacheGuard] at ok
    exact ok.2
  | completeLand id etag =>
    simp only [cacheEvents, List.mem_singleton] at takes
    subst takes
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      cacheGuard] at ok
    exact ok.2.2.2
  | giveUp id now =>
    simp only [cacheEvents, List.mem_cons, List.not_mem_nil, or_false] at takes
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      cacheGuard] at ok
    rcases takes with rfl | rfl
    · exact ok.2.2.2.2.1
    · exact ok.2.2.2.2.2
  | leakSettle id =>
    simp only [cacheEvents, List.mem_singleton] at takes
    subst takes
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      cacheGuard] at ok
    exact ok.2.2.2.2
  | _ => simp [cacheEvents] at takes

/-- **Every step of the layer is a run of pipeline steps**: none, one, or,
for giving an upload up, two. -/
theorem cache_step {n : State} (step : Step w tm mt m n) :
    Star (Hub.Cache.Step w tm) m.cache n.cache := by
  obtain ⟨e, ok, rfl⟩ := step
  have pipe := allowed_cache ok
  cases e with
  | cache e => exact .single ⟨e, pipe e (by simp [cacheEvents]), rfl⟩
  | «begin» id key placement size now =>
    exact .single ⟨_, pipe (.ticketBegin id key placement size now) (by simp [cacheEvents]), rfl⟩
  | completeLand id etag =>
    exact .single ⟨_, pipe (.upload id etag) (by simp [cacheEvents]), rfl⟩
  | leakSettle id =>
    exact .single ⟨_, pipe (.unhold (leakedOf m id)) (by simp [cacheEvents]), rfl⟩
  | giveUp id now =>
    -- Holding bytes leaves the tickets alone, so the recovery allowed before
    -- the hold is allowed after it.
    exact Star.head ⟨_, pipe (.hold (rowSize m id)) (by simp [cacheEvents]), rfl⟩
      (.single ⟨.ticketRecover id now, pipe (.ticketRecover id now) (by simp [cacheEvents]),
        rfl⟩)
  | _ => exact .refl _

/-- **The pipeline state of a reachable multipart state is a reachable
pipeline state**, so every theorem of the binary cache holds of it. -/
theorem cache_reachable (reach : Reachable w tm mt m) : Hub.Cache.Reachable w tm m.cache :=
  Star.invariant (step := Step w tm mt) (inv := fun m => Hub.Cache.Reachable w tm m.cache)
    (fun _ _ before step => before.trans (cache_step step)) reach (Star.refl _)

/-! ## The invariant -/

/-- What holds of the multipart layer in every reachable state. -/
structure Inv (w : World) (m : State) : Prop where
  /-- One upload row per ticket. -/
  rows : m.uploads.Pairwise fun a b => a.ticket ≠ b.ticket
  /-- A row that is not settled has its ticket, active, with the row's size
  and location. -/
  ticket : ∀ u ∈ m.uploads, u.phase.held = true →
    ∃ t ∈ m.cache.tickets, t.id = u.ticket ∧ t.active = true ∧ t.size = u.size ∧
      (⟨t.placement, t.key⟩ : Loc) = u.loc
  /-- The provider has at most one session per ticket. -/
  sessions : m.sessions.Pairwise fun a b => a.ticket ≠ b.ticket
  /-- A session's create request has landed, its parts have distinct
  numbers, and its row exists, is unsettled or leaked, and declares every
  stored part. -/
  session : ∀ x ∈ m.sessions, x.ticket ∉ m.creates ∧
    (x.parts.Pairwise fun a b => a.number ≠ b.number) ∧
    ∃ u ∈ m.uploads, u.ticket = x.ticket ∧ (u.phase.held = true ∨ u.phase = .leaked) ∧
      ∀ p ∈ x.parts, p ∈ u.parts
  /-- A row's declared parts fit its reservation. -/
  declared : ∀ u ∈ m.uploads, partBytes u.parts ≤ u.size
  /-- A create request in flight has its row, marked open, and no session
  yet. -/
  creating : ∀ id ∈ m.creates,
    (∃ u ∈ m.uploads, u.ticket = id ∧ u.createOpen = true) ∧ NoSession m.sessions id
  /-- A complete request in flight has its row, marked open. -/
  completing : ∀ id ∈ m.completes, ∃ u ∈ m.uploads, u.ticket = id ∧ u.completeOpen = true
  /-- A leaked row has both requests closed and a part-leak record for its
  reservation. -/
  leaked : ∀ u ∈ m.uploads, u.phase = .leaked → u.createOpen = false ∧ u.completeOpen = false ∧
    ∃ x ∈ m.leaks, x.ticket = u.ticket ∧ x.bytes = u.size
  /-- The pipeline's held bytes are exactly the part-leak bytes. -/
  held : m.cache.held = leakBytes m.leaks
  /-- A completed or aborted row has no session and none can appear. -/
  clean : ∀ u ∈ m.uploads, u.phase = .completed ∨ u.phase = .aborted →
    NoSession m.sessions u.ticket ∧ u.ticket ∉ m.creates
  /-- Once an object is written under a row's ticket, the row has no session
  and none can appear. -/
  written : ∀ u ∈ m.uploads, ∀ t ∈ m.cache.tickets, t.id = u.ticket → t.written = true →
    NoSession m.sessions u.ticket ∧ u.ticket ∉ m.creates

/-- An empty cache has no upload. -/
theorem Inv.initial (w : World) : Inv w State.initial :=
  { rows := .nil
    ticket := fun _ h => (nomatch h)
    sessions := .nil
    session := fun _ h => (nomatch h)
    declared := fun _ h => (nomatch h)
    creating := fun _ h => (nomatch h)
    completing := fun _ h => (nomatch h)
    leaked := fun _ h => (nomatch h)
    held := rfl
    clean := fun _ h => (nomatch h)
    written := fun _ h => (nomatch h) }

/-- A ticket with a session has a row that is unsettled or leaked. -/
theorem Inv.live (inv : Inv w m) {id : Nat} {u0 : Upload} (found : findRow m.uploads id = some u0)
    (some_ : ¬ NoSession m.sessions id) : u0.phase.held = true ∨ u0.phase = .leaked := by
  cases held : u0.phase.held with
  | true => exact .inl rfl
  | false =>
    refine .inr ?_
    cases leaked : decide (u0.phase = .leaked) with
    | true => exact of_decide_eq_true leaked
    | false =>
      refine absurd (fun x hx named => ?_) some_
      obtain ⟨_, _, u, hu, tk, live, _⟩ := inv.session x hx
      have isRow := row_eq inv.rows hu found (tk.trans named)
      subst isRow
      rcases live with h | l
      · rw [h] at held
        cases held
      · simp [l] at leaked

/-- A ticket whose create is in flight has its row marked open. -/
theorem Inv.createFlag (inv : Inv w m) {id : Nat} {u0 : Upload}
    (found : findRow m.uploads id = some u0) (flying : id ∈ m.creates) : u0.createOpen = true := by
  obtain ⟨⟨u, hu, tk, open_⟩, _⟩ := inv.creating id flying
  rw [← row_eq inv.rows hu found tk]
  exact open_

/-- A ticket whose completion is in flight has its row marked open. -/
theorem Inv.completeFlag (inv : Inv w m) {id : Nat} {u0 : Upload}
    (found : findRow m.uploads id = some u0) (flying : id ∈ m.completes) :
    u0.completeOpen = true := by
  obtain ⟨u, hu, tk, open_⟩ := inv.completing id flying
  rw [← row_eq inv.rows hu found tk]
  exact open_

/-- **A transaction on one row keeps the invariant**, given what it does to
that row: it keeps the ticket, size, and location; it keeps every declared
part and stays within the reservation; it makes no settled row unsettled; it
leaves a row with a session unsettled or leaked; and it keeps the request
marks, the leak record, and the "no session" facts true of the new phase. -/
theorem Inv.update (inv : Inv w m) {id : Nat} {u0 : Upload}
    (found : findRow m.uploads id = some u0) {f : Upload → Upload} {m' : State}
    (uploads : m'.uploads = setRow m.uploads id f)
    (sameTickets : m'.cache.tickets = m.cache.tickets)
    (sessions : m'.sessions = m.sessions) (creates : ∀ k ∈ m'.creates, k ∈ m.creates)
    (completes : ∀ k ∈ m'.completes, k = id ∨ k ∈ m.completes)
    (leaks : ∀ x ∈ m.leaks, x.ticket ≠ id → x ∈ m'.leaks)
    (heldBytes : m'.cache.held = leakBytes m'.leaks)
    (ticket : ∀ u, (f u).ticket = u.ticket)
    (same : (f u0).size = u0.size ∧ (f u0).loc = u0.loc)
    (parts : ∀ p ∈ u0.parts, p ∈ (f u0).parts) (bytes : partBytes (f u0).parts ≤ u0.size)
    (held : (f u0).phase.held = true → u0.phase.held = true)
    (live : ¬ NoSession m.sessions id → (f u0).phase.held = true ∨ (f u0).phase = .leaked)
    (createOpen : id ∈ m'.creates → (f u0).createOpen = true)
    (completeOpen : id ∈ m'.completes → (f u0).completeOpen = true)
    (leaked : (f u0).phase = .leaked → (f u0).createOpen = false ∧
      (f u0).completeOpen = false ∧ ∃ x ∈ m'.leaks, x.ticket = id ∧ x.bytes = u0.size)
    (clean : (f u0).phase = .completed ∨ (f u0).phase = .aborted →
      NoSession m.sessions id ∧ id ∉ m'.creates) : Inv w m' := by
  obtain ⟨hu0, tk0⟩ := findRow_some found
  -- Each new row is the old row, or the rewritten row of the ticket.
  have pick : ∀ u ∈ m.uploads,
      (u = u0 ∧ (if u.ticket = id then f u else u) = f u0) ∨
        (u.ticket ≠ id ∧ (if u.ticket = id then f u else u) = u) := by
    intro u hu
    by_cases named : u.ticket = id
    · have isRow := row_eq inv.rows hu found named
      subst isRow
      exact .inl ⟨rfl, by simp [named]⟩
    · exact .inr ⟨named, by simp [named]⟩
  have kept : ∀ u, (if u.ticket = id then f u else u).ticket = u.ticket := by
    intro u
    split
    · exact ticket u
    · rfl
  have row : ∀ u ∈ m.uploads, (if u.ticket = id then f u else u) ∈ m'.uploads := by
    intro u hu
    rw [uploads]
    exact List.mem_map_of_mem (f := fun u => if u.ticket = id then f u else u) hu
  refine ⟨?_, fun u' hu' held' => ?_, sessions ▸ inv.sessions, fun x hx => ?_,
    fun u' hu' => ?_, fun k hk => ?_, fun k hk => ?_, fun u' hu' leaked' => ?_, ?_,
    fun u' hu' done => ?_, fun u' hu' t ht named wr => ?_⟩
  · rw [uploads]
    exact inv.rows.map _ fun a b apart => by rw [kept a, kept b]; exact apart
  · rw [uploads] at hu'
    obtain ⟨u, hu, rfl⟩ := mem_setRow hu'
    rw [sameTickets]
    rcases pick u hu with ⟨rfl, eq⟩ | ⟨_, eq⟩
    · rw [eq] at held' ⊢
      obtain ⟨t, ht, tid, act, size, loc⟩ := inv.ticket u hu (held held')
      exact ⟨t, ht, tid.trans (ticket u).symm, act, size.trans same.1.symm, loc.trans same.2.symm⟩
    · rw [eq] at held' ⊢
      exact inv.ticket u hu held'
  · rw [sessions] at hx
    obtain ⟨landed, distinct, u, hu, tk, alive, stored⟩ := inv.session x hx
    refine ⟨fun flying => landed (creates _ flying), distinct, _, row u hu, (kept u).trans tk, ?_⟩
    rcases pick u hu with ⟨rfl, eq⟩ | ⟨_, eq⟩
    · rw [eq]
      have named : x.ticket = id := tk.symm.trans tk0
      exact ⟨live fun none_ => none_ x hx named, fun p hp => parts p (stored p hp)⟩
    · rw [eq]
      exact ⟨alive, stored⟩
  · rw [uploads] at hu'
    obtain ⟨u, hu, rfl⟩ := mem_setRow hu'
    rcases pick u hu with ⟨rfl, eq⟩ | ⟨_, eq⟩
    · rw [eq, same.1]
      exact bytes
    · rw [eq]
      exact inv.declared u hu
  · obtain ⟨⟨u, hu, tk, open_⟩, none_⟩ := inv.creating k (creates k hk)
    refine ⟨⟨_, row u hu, (kept u).trans tk, ?_⟩, sessions ▸ none_⟩
    rcases pick u hu with ⟨rfl, eq⟩ | ⟨_, eq⟩
    · rw [eq]
      exact createOpen ((tk.symm.trans tk0) ▸ hk)
    · rw [eq]
      exact open_
  · have old : ∀ u ∈ m.uploads, u.ticket = k → u.completeOpen = true →
        ∃ u' ∈ m'.uploads, u'.ticket = k ∧ u'.completeOpen = true := by
      intro u hu tk open_
      refine ⟨_, row u hu, (kept u).trans tk, ?_⟩
      rcases pick u hu with ⟨rfl, eq⟩ | ⟨_, eq⟩
      · rw [eq]
        exact completeOpen ((tk.symm.trans tk0) ▸ hk)
      · rw [eq]
        exact open_
    rcases completes k hk with rfl | was
    · refine ⟨_, row u0 hu0, (kept u0).trans tk0, ?_⟩
      rcases pick u0 hu0 with ⟨_, eq⟩ | ⟨other, _⟩
      · rw [eq]
        exact completeOpen hk
      · exact absurd tk0 other
    · obtain ⟨u, hu, tk, open_⟩ := inv.completing k was
      exact old u hu tk open_
  · rw [uploads] at hu'
    obtain ⟨u, hu, rfl⟩ := mem_setRow hu'
    rcases pick u hu with ⟨rfl, eq⟩ | ⟨other, eq⟩
    · rw [eq] at leaked' ⊢
      obtain ⟨c, d, x, hx, named, size⟩ := leaked leaked'
      exact ⟨c, d, x, hx, named.trans ((ticket u).trans tk0).symm, size.trans same.1.symm⟩
    · rw [eq] at leaked' ⊢
      obtain ⟨c, d, x, hx, named, size⟩ := inv.leaked u hu leaked'
      exact ⟨c, d, x, leaks x hx (by rw [named]; exact other), named, size⟩
  · exact heldBytes
  · rw [uploads] at hu'
    obtain ⟨u, hu, rfl⟩ := mem_setRow hu'
    rw [sessions]
    rcases pick u hu with ⟨rfl, eq⟩ | ⟨_, eq⟩
    · rw [eq] at done ⊢
      rw [ticket u, tk0]
      exact clean done
    · rw [eq] at done ⊢
      obtain ⟨none_, landed⟩ := inv.clean u hu done
      exact ⟨none_, fun flying => landed (creates _ flying)⟩
  · rw [uploads] at hu'
    obtain ⟨u, hu, rfl⟩ := mem_setRow hu'
    rw [sameTickets] at ht
    rw [kept u] at named ⊢
    rw [sessions]
    obtain ⟨none_, landed⟩ := inv.written u hu t ht named wr
    exact ⟨none_, fun flying => landed (creates _ flying)⟩

/-- **A pipeline step keeps the invariant**, if it does not settle the
ticket of an unsettled row, writes under a row's ticket only where the row
has no session and none can appear, and leaves the held bytes alone. -/
theorem Inv.cacheStep (inv : Inv w m) {e : Hub.Cache.Event}
    (unsettled : ∀ u ∈ m.uploads, u.phase.held = true → ∀ now,
      e ≠ .ticketComplete u.ticket now ∧ e ≠ .ticketRecover u.ticket now ∧
        e ≠ .ticketAbort u.ticket now)
    (writes : ∀ u ∈ m.uploads, ∀ etag, e = .upload u.ticket etag →
      NoSession m.sessions u.ticket ∧ u.ticket ∉ m.creates)
    (heldSame : (Hub.Cache.apply .strict w tm m.cache e).held = m.cache.held) :
    Inv w { m with cache := Hub.Cache.apply .strict w tm m.cache e } := by
  refine ⟨inv.rows, fun u hu held => ?_, inv.sessions, inv.session, inv.declared, inv.creating,
    inv.completing, inv.leaked, heldSame.trans inv.held, inv.clean,
    fun u hu t' ht' named wr => ?_⟩
  · obtain ⟨t, ht, tid, act, size, loc⟩ := inv.ticket u hu held
    obtain ⟨t', ht', tid', act', size', key', placement'⟩ :=
      ticket_kept (w := w) (tm := tm) e ht act (by rw [tid]; exact unsettled u hu held)
    refine ⟨t', ht', tid'.trans tid, act', size'.trans size, ?_⟩
    rw [key', placement']
    exact loc
  · rcases written_origin e ht' wr with ⟨t, ht, tid, was⟩ | ⟨etag, isUpload⟩
    · exact inv.written u hu t ht (tid.trans named) was
    · exact writes u hu etag (by rw [← named]; exact isUpload)

/-- **Beginning an upload keeps the invariant**: the new row is `creating`
with its create in flight, its ticket is the one just admitted, and nothing
was written under that ticket. -/
theorem Inv.addRow (inv : Inv w m) {u : Upload} (fresh : findRow m.uploads u.ticket = none)
    (phase : u.phase = .creating) (open_ : u.createOpen = true) (noParts : u.parts = [])
    (ticket : ∃ t ∈ m.cache.tickets, t.id = u.ticket ∧ t.active = true ∧ t.size = u.size ∧
      (⟨t.placement, t.key⟩ : Loc) = u.loc)
    (unwritten : ∀ t ∈ m.cache.tickets, t.id = u.ticket → t.written = false) :
    Inv w { m with uploads := m.uploads ++ [u], creates := u.ticket :: m.creates } := by
  have other : ∀ v ∈ m.uploads, v.ticket ≠ u.ticket := by
    intro v hv same
    have miss := List.find?_eq_none.mp fresh v hv
    simp [same] at miss
  have unseen : NoSession m.sessions u.ticket := by
    intro x hx named
    obtain ⟨_, _, v, hv, tk, _⟩ := inv.session x hx
    exact other v hv (tk.trans named)
  refine ⟨?_, fun v hv held => ?_, inv.sessions, fun x hx => ?_, fun v hv => ?_,
    fun k hk => ?_, fun k hk => ?_, fun v hv leaked => ?_, inv.held, fun v hv done => ?_,
    fun v hv t ht named wr => ?_⟩
  · refine List.pairwise_append.mpr ⟨inv.rows, List.pairwise_singleton _ _, fun a ha b hb => ?_⟩
    rw [List.mem_singleton.mp hb]
    exact other a ha
  · rcases List.mem_append.mp hv with old | new
    · exact inv.ticket v old held
    · rw [List.mem_singleton.mp new]
      exact ticket
  · obtain ⟨landed, distinct, v, hv, tk, alive, stored⟩ := inv.session x hx
    refine ⟨fun flying => ?_, distinct, v, List.mem_append_left _ hv, tk, alive, stored⟩
    rcases List.mem_cons.mp flying with new | old
    · exact unseen x hx new
    · exact landed old
  · rcases List.mem_append.mp hv with old | new
    · exact inv.declared v old
    · rw [List.mem_singleton.mp new, noParts]
      exact Nat.zero_le _
  · rcases List.mem_cons.mp hk with rfl | old
    · exact ⟨⟨u, List.mem_append_right _ (List.mem_singleton.mpr rfl), rfl, open_⟩, unseen⟩
    · obtain ⟨⟨v, hv, tk, flag⟩, none_⟩ := inv.creating k old
      exact ⟨⟨v, List.mem_append_left _ hv, tk, flag⟩, none_⟩
  · obtain ⟨v, hv, tk, flag⟩ := inv.completing k hk
    exact ⟨v, List.mem_append_left _ hv, tk, flag⟩
  · rcases List.mem_append.mp hv with old | new
    · exact inv.leaked v old leaked
    · rw [List.mem_singleton.mp new, phase] at leaked
      cases leaked
  · rcases List.mem_append.mp hv with old | new
    · obtain ⟨none_, landed⟩ := inv.clean v old done
      refine ⟨none_, fun flying => ?_⟩
      rcases List.mem_cons.mp flying with same | was
      · exact other v old same
      · exact landed was
    · rw [List.mem_singleton.mp new, phase] at done
      rcases done with h | h <;> cases h
  · rcases List.mem_append.mp hv with old | new
    · obtain ⟨none_, landed⟩ := inv.written v old t ht named wr
      refine ⟨none_, fun flying => ?_⟩
      rcases List.mem_cons.mp flying with same | was
      · exact other v old same
      · exact landed was
    · rw [List.mem_singleton.mp new] at named
      rw [unwritten t ht named] at wr
      cases wr

/-- **Discarding a ticket's sessions keeps the invariant**, with any
requests for completion closed or landed meanwhile. -/
theorem Inv.dropSession (inv : Inv w m) (id : Nat) {completes : List Nat}
    (fewer : ∀ k ∈ completes, k ∈ m.completes) :
    Inv w { m with sessions := m.sessions.filter fun x => !decide (x.ticket = id),
                   completes := completes } := by
  have sub : ∀ {k : Nat}, NoSession m.sessions k →
      NoSession (m.sessions.filter fun x => !decide (x.ticket = id)) k :=
    fun none_ x hx => none_ x (List.mem_filter.mp hx).1
  exact
    { rows := inv.rows
      ticket := inv.ticket
      sessions := inv.sessions.sublist List.filter_sublist
      session := fun x hx => inv.session x (List.mem_filter.mp hx).1
      declared := inv.declared
      creating := fun k hk => ⟨(inv.creating k hk).1, sub (inv.creating k hk).2⟩
      completing := fun k hk => inv.completing k (fewer k hk)
      leaked := inv.leaked
      held := inv.held
      clean := fun u hu done => ⟨sub (inv.clean u hu done).1, (inv.clean u hu done).2⟩
      written := fun u hu t ht named wr =>
        ⟨sub (inv.written u hu t ht named wr).1, (inv.written u hu t ht named wr).2⟩ }

/-! ## Every step -/

/-- **Every step keeps the invariant.** -/
theorem Inv.step {n : State} (inv : Inv w m) (step : Step w tm mt m n) : Inv w n := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | cache e =>
    simp only [allowed, guards, List.all_append, List.all_cons, List.all_nil, Bool.and_true,
      Bool.and_eq_true] at ok
    have extra := ok.1
    have quiet : isHold e = false := by
      cases e <;> first | rfl | simp [cacheExtra] at extra
    refine inv.cacheStep (fun u hu held now => ?_) (fun u hu etag isUpload => ?_)
      (held_same e quiet)
    · have found := findRow_of_mem inv.rows hu
      have unsettled : released .strict m u.ticket = false := by
        simp [released, found, Rules.strict, Phase.settled, held]
      refine ⟨fun same => ?_, fun same => ?_, fun same => ?_⟩ <;>
        · subst same
          simp [cacheExtra, unsettled] at extra
    · subst isUpload
      simp [cacheExtra, findRow_of_mem inv.rows hu] at extra
  | «begin» id key placement size now =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      Option.isNone_iff_eq_none] at ok
    obtain ⟨fresh, pipeAllowed⟩ := ok
    have stepped := inv.cacheStep (tm := tm) (e := .ticketBegin id key placement size now)
      (fun u hu held now => ⟨fun h => (nomatch h), fun h => (nomatch h), fun h => (nomatch h)⟩)
      (fun u hu etag h => (nomatch h)) rfl
    have unused : ∀ t ∈ m.cache.tickets, t.id ≠ id := by
      simp only [cacheGuard, Hub.Cache.allowed, Bool.and_eq_true] at pipeAllowed
      have none_ := pipeAllowed.1.1.1.1.1
      simp only [findTicket, Option.isNone_iff_eq_none, List.find?_eq_none,
        decide_eq_true_eq] at none_
      exact none_
    refine stepped.addRow
      (u :=
        { ticket := id, loc := ⟨placement, key⟩, size := size,
          expires := now + mt.uploadLifetime, createUntil := now + mt.requestLifetime,
          completeUntil := 0, phase := .creating, createOpen := true, completeOpen := false,
          parts := [] })
      fresh rfl rfl rfl
      ⟨_, List.mem_append_right _ (List.mem_singleton.mpr rfl), rfl, rfl, rfl, rfl⟩
      (fun t ht named => ?_)
    rcases List.mem_append.mp ht with old | new
    · exact absurd named (unused t old)
    · rw [List.mem_singleton.mp new]
  | createLand id =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true,
      decide_eq_true_eq] at ok
    obtain ⟨⟨u, hu, tk, open_⟩, unseen⟩ := inv.creating id ok
    have found := tk ▸ findRow_of_mem inv.rows hu
    have gone : ∀ {k : Nat}, k ≠ id → NoSession m.sessions k →
        NoSession (m.sessions ++ [{ ticket := id, parts := [] }]) k := by
      intro k other none_ x hx
      rcases List.mem_append.mp hx with old | new
      · exact none_ x old
      · rw [List.mem_singleton.mp new]
        exact fun same => other same.symm
    have sub : ∀ {k : Nat}, k ∈ (m.creates.filter fun c => !decide (c = id)) →
        k ∈ m.creates ∧ k ≠ id := by
      intro k hk
      have both := List.mem_filter.mp hk
      exact ⟨both.1, by simpa using both.2⟩
    exact
      { rows := inv.rows
        ticket := inv.ticket
        sessions := List.pairwise_append.mpr ⟨inv.sessions, List.pairwise_singleton _ _,
          fun a ha b hb => by rw [List.mem_singleton.mp hb]; exact unseen a ha⟩
        session := fun x hx => by
          rcases List.mem_append.mp hx with old | new
          · obtain ⟨landed, rest⟩ := inv.session x old
            exact ⟨fun flying => landed (sub flying).1, rest⟩
          · rw [List.mem_singleton.mp new]
            refine ⟨fun flying => (sub flying).2 rfl, .nil, u, hu, tk, ?_, fun _ h => (nomatch h)⟩
            cases held : u.phase.held with
            | true => exact .inl rfl
            | false =>
              refine .inr ?_
              cases phase : u.phase with
              | leaked => rfl
              | completed => exact absurd ok (tk ▸ (inv.clean u hu (.inl phase)).2)
              | aborted => exact absurd ok (tk ▸ (inv.clean u hu (.inr phase)).2)
              | _ => simp [phase, Phase.held] at held
        declared := inv.declared
        creating := fun k hk =>
          ⟨(inv.creating k (sub hk).1).1, gone (sub hk).2 (inv.creating k (sub hk).1).2⟩
        completing := inv.completing
        leaked := inv.leaked
        held := inv.held
        clean := fun v hv done => by
          obtain ⟨none_, landed⟩ := inv.clean v hv done
          exact ⟨gone (fun same => landed (same ▸ ok)) none_, fun flying => landed (sub flying).1⟩
        written := fun v hv t ht named wr => by
          obtain ⟨none_, landed⟩ := inv.written v hv t ht named wr
          exact ⟨gone (fun same => landed (same ▸ ok)) none_,
            fun flying => landed (sub flying).1⟩ }
  | created id =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      Option.isSome_iff_exists] at ok
    obtain ⟨⟨u0, found⟩, phase, session⟩ := ok
    simp only [rowIs, found, decide_eq_true_eq] at phase
    have some_ : ¬ NoSession m.sessions id := fun none_ => by
      rw [noSession_iff.mpr none_] at session
      cases session
    refine inv.update found (f := fun u => { u with phase := .ready, createOpen := false }) rfl rfl
      rfl (fun _ h => h) (fun _ h => .inr h) (fun _ h _ => h) inv.held (fun _ => rfl) ⟨rfl, rfl⟩
      (fun _ h => h) (inv.declared u0 (findRow_some found).1) (fun _ => by simp [phase, Phase.held])
      (fun _ => .inl rfl) (fun flying => absurd (inv.creating id flying).2 some_)
      (fun flying => (inv.completeFlag found flying :)) (fun h => (nomatch h))
      (fun done => by rcases done with h | h <;> cases h)
  | createClose id now =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      Option.isSome_iff_exists] at ok
    obtain ⟨⟨u0, found⟩, _⟩ := ok
    have hu0 := (findRow_some found).1
    have sub : ∀ {k : Nat}, k ∈ (m.creates.filter fun c => !decide (c = id)) →
        k ∈ m.creates ∧ k ≠ id := by
      intro k hk
      have both := List.mem_filter.mp hk
      exact ⟨both.1, by simpa using both.2⟩
    refine inv.update found (f := fun u => { u with createOpen := false }) rfl rfl rfl
      (fun _ h => (sub h).1) (fun _ h => .inr h) (fun _ h _ => h) inv.held (fun _ => rfl)
      ⟨rfl, rfl⟩ (fun _ h => h) (inv.declared u0 hu0) (fun h => h)
      (fun some_ => (inv.live found some_ :))
      (fun flying => absurd rfl (sub flying).2) (fun flying => (inv.completeFlag found flying :))
      (fun leaked => ?_) (fun done => ?_)
    · obtain ⟨_, closed, record⟩ := inv.leaked u0 hu0 leaked
      exact ⟨rfl, closed, (findRow_some found).2 ▸ record⟩
    · obtain ⟨none_, _⟩ := inv.clean u0 hu0 done
      exact ⟨(findRow_some found).2 ▸ none_, fun flying => (sub flying).2 rfl⟩
  | partIssue id part now =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      Option.isSome_iff_exists] at ok
    obtain ⟨⟨u0, found⟩, phase, _, _, room⟩ := ok
    simp only [rowIs, found, decide_eq_true_eq] at phase room
    have hu0 := (findRow_some found).1
    refine inv.update found (f := fun u => { u with parts := u.parts ++ [part] }) rfl rfl rfl
      (fun _ h => h) (fun _ h => .inr h) (fun _ h _ => h) inv.held (fun _ => rfl) ⟨rfl, rfl⟩
      (fun p hp => List.mem_append_left _ hp) ?_ (fun h => h)
      (fun _ => .inl (by simp [phase, Phase.held]))
      (fun flying => (inv.createFlag found flying :))
      (fun flying => (inv.completeFlag found flying :))
      (fun leaked => by simp [phase] at leaked)
      (fun done => by rcases done with h | h <;> simp [phase] at h)
    simpa [partBytes] using room
  | partLand id part =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true] at ok
    obtain ⟨_, declared⟩ := ok
    have kept : ∀ x : Session,
        (if x.ticket = id then storePart part x else x).ticket = x.ticket := by
      intro x
      split <;> rfl
    have sub : ∀ {k : Nat}, NoSession m.sessions k →
        NoSession (m.sessions.map fun x => if x.ticket = id then storePart part x else x) k := by
      intro k none_ x' hx'
      obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hx'
      rw [kept x]
      exact none_ x hx
    exact
      { rows := inv.rows
        ticket := inv.ticket
        sessions := inv.sessions.map _ fun a b apart => by rw [kept a, kept b]; exact apart
        session := fun x' hx' => by
          obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hx'
          obtain ⟨landed, distinct, u, hu, tk, alive, stored⟩ := inv.session x hx
          rw [kept x]
          refine ⟨landed, ?_, u, hu, tk, alive, ?_⟩
          · split
            · refine List.pairwise_append.mpr ⟨distinct.sublist List.filter_sublist,
                List.pairwise_singleton _ _, fun a ha b hb => ?_⟩
              rw [List.mem_singleton.mp hb]
              simpa using (List.mem_filter.mp ha).2
            · exact distinct
          · split
            · next named =>
              intro p hp
              rcases List.mem_append.mp hp with old | new
              · exact stored p (List.mem_filter.mp old).1
              · rw [List.mem_singleton.mp new]
                have found := findRow_of_mem inv.rows hu
                rw [tk, named] at found
                simpa [rowIs, found, Rules.strict] using declared
            · exact stored
        declared := inv.declared
        creating := fun k hk => ⟨(inv.creating k hk).1, sub (inv.creating k hk).2⟩
        completing := inv.completing
        leaked := inv.leaked
        held := inv.held
        clean := fun u hu done => ⟨sub (inv.clean u hu done).1, (inv.clean u hu done).2⟩
        written := fun u hu t ht named wr =>
          ⟨sub (inv.written u hu t ht named wr).1, (inv.written u hu t ht named wr).2⟩ }
  | completeSend id now =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      Option.isSome_iff_exists] at ok
    obtain ⟨⟨u0, found⟩, phase, _⟩ := ok
    simp only [rowIs, found, decide_eq_true_eq] at phase
    refine inv.update found
      (f := fun u =>
        { u with phase := .completing, completeOpen := true,
                 completeUntil := now + mt.requestLifetime })
      rfl rfl rfl
      (fun _ h => h) (fun k h => (List.mem_cons.mp h).imp_right fun old => old) (fun _ h _ => h)
      inv.held
      (fun _ => rfl) ⟨rfl, rfl⟩ (fun _ h => h) (inv.declared u0 (findRow_some found).1)
      (fun _ => by simp [phase, Phase.held]) (fun _ => .inl rfl)
      (fun flying => (inv.createFlag found flying :)) (fun _ => rfl) (fun h => (nomatch h))
      (fun done => by rcases done with h | h <;> cases h)
  | completeLand id etag =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      Rules.strict, Bool.not_true, Bool.false_or] at ok
    obtain ⟨_, session, _, _⟩ := ok
    have landed : id ∉ m.creates := by
      simp only [hasSession, List.any_eq_true, decide_eq_true_eq] at session
      obtain ⟨x, hx, named⟩ := session
      exact named ▸ (inv.session x hx).1
    have dropped := inv.dropSession id (completes := m.completes.filter fun c => !decide (c = id))
      fun k hk => (List.mem_filter.mp hk).1
    refine Inv.cacheStep (tm := tm) (e := .upload id etag) dropped
      (fun u hu held now => ⟨fun h => (nomatch h), fun h => (nomatch h), fun h => (nomatch h)⟩)
      (fun u hu etag' isUpload => ?_) (held_same _ rfl)
    have named : u.ticket = id := by
      cases isUpload
      rfl
    rw [named]
    exact ⟨fun x hx same => by simpa [same] using (List.mem_filter.mp hx).2, landed⟩
  | completeClose id now =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      Option.isSome_iff_exists] at ok
    obtain ⟨⟨u0, found⟩, _⟩ := ok
    have hu0 := (findRow_some found).1
    have sub : ∀ {k : Nat}, k ∈ (m.completes.filter fun c => !decide (c = id)) →
        k ∈ m.completes ∧ k ≠ id := by
      intro k hk
      have both := List.mem_filter.mp hk
      exact ⟨both.1, by simpa using both.2⟩
    refine inv.update found (f := fun u => { u with completeOpen := false }) rfl rfl rfl
      (fun _ h => h) (fun _ h => .inr (sub h).1) (fun _ h _ => h) inv.held (fun _ => rfl)
      ⟨rfl, rfl⟩ (fun _ h => h) (inv.declared u0 hu0) (fun h => h)
      (fun some_ => (inv.live found some_ :))
      (fun flying => (inv.createFlag found flying :)) (fun flying => absurd rfl (sub flying).2)
      (fun leaked => ?_) (fun done => ?_)
    · obtain ⟨closed, _, record⟩ := inv.leaked u0 hu0 leaked
      exact ⟨closed, rfl, (findRow_some found).2 ▸ record⟩
    · exact (findRow_some found).2 ▸ inv.clean u0 hu0 done
  | completed id =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      Option.isSome_iff_exists, Bool.not_eq_true'] at ok
    obtain ⟨⟨u0, found⟩, _, wrote, none_⟩ := ok
    obtain ⟨hu0, tk0⟩ := findRow_some found
    have settled : NoSession m.sessions id ∧ id ∉ m.creates := by
      unfold Multipart.written at wrote
      cases ticket : findTicket m.cache.tickets id with
      | none => simp [ticket] at wrote
      | some t =>
        simp only [ticket] at wrote
        obtain ⟨ht, tid⟩ := findTicket_some ticket
        exact tk0 ▸ inv.written u0 hu0 t ht (tid.trans tk0.symm) wrote
    refine inv.update found (f := fun u => { u with phase := .completed }) rfl rfl rfl
      (fun _ h => h) (fun _ h => .inr h) (fun _ h _ => h) inv.held (fun _ => rfl) ⟨rfl, rfl⟩
      (fun _ h => h) (inv.declared u0 hu0) (fun h => (nomatch h))
      (fun some_ => absurd (noSession_iff.mp none_) some_)
      (fun flying => absurd flying settled.2) (fun flying => (inv.completeFlag found flying :))
      (fun h => (nomatch h)) (fun _ => settled)
  | abortSend id =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      Option.isSome_iff_exists] at ok
    obtain ⟨⟨u0, found⟩, phase⟩ := ok
    simp only [rowIs, found, Bool.or_eq_true, decide_eq_true_eq] at phase
    refine inv.update found (f := fun u => { u with phase := .aborting }) rfl rfl rfl
      (fun _ h => h) (fun _ h => .inr h) (fun _ h _ => h) inv.held (fun _ => rfl) ⟨rfl, rfl⟩
      (fun _ h => h) (inv.declared u0 (findRow_some found).1) (fun _ => ?_) (fun _ => .inl rfl)
      (fun flying => (inv.createFlag found flying :))
      (fun flying => (inv.completeFlag found flying :))
      (fun h => (nomatch h)) (fun done => by rcases done with h | h <;> cases h)
    rcases phase with (h | h) | h <;> simp [h, Phase.held]
  | abortLand id => exact inv.dropSession id fun _ h => h
  | abortConfirm id =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      Option.isSome_iff_exists, Bool.not_eq_true', Rules.strict, Bool.not_true, Bool.false_or]
      at ok
    obtain ⟨⟨u0, found⟩, _, closed, none_⟩ := ok
    simp only [rowIs, found] at closed
    have landed : id ∉ m.creates := fun flying => by
      rw [inv.createFlag found flying] at closed
      cases closed
    refine inv.update found (f := fun u => { u with phase := .aborted }) rfl rfl rfl
      (fun _ h => h) (fun _ h => .inr h) (fun _ h _ => h) inv.held (fun _ => rfl) ⟨rfl, rfl⟩
      (fun _ h => h) (inv.declared u0 (findRow_some found).1) (fun h => (nomatch h))
      (fun some_ => absurd (noSession_iff.mp none_) some_)
      (fun flying => absurd flying landed) (fun flying => (inv.completeFlag found flying :))
      (fun h => (nomatch h)) (fun _ => ⟨noSession_iff.mp none_, landed⟩)
  | giveUp id now =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      Option.isSome_iff_exists] at ok
    obtain ⟨⟨u0, found⟩, _, createClosed, completeClosed, _, _⟩ := ok
    simp only [rowIs, found, Bool.not_eq_true'] at createClosed completeClosed
    obtain ⟨hu0, tk0⟩ := findRow_some found
    have landed : id ∉ m.creates := fun flying => by
      rw [inv.createFlag found flying] at createClosed
      cases createClosed
    have size : rowSize m id = u0.size := by simp [rowSize, found]
    -- First the hold with the row and the record, then the ticket's recovery.
    have marked : Inv w
        { m with
          cache := Hub.Cache.apply .strict w tm m.cache (.hold (rowSize m id))
          uploads := setRow m.uploads id fun u => { u with phase := .leaked }
          leaks := m.leaks ++ [{ ticket := id, loc := u0.loc, bytes := u0.size }] } := by
      refine inv.update found (f := fun u => { u with phase := .leaked }) rfl rfl rfl
        (fun _ h => h) (fun _ h => .inr h) (fun x hx _ => List.mem_append_left _ hx) ?_
        (fun _ => rfl) ⟨rfl, rfl⟩ (fun _ h => h) (inv.declared u0 hu0) (fun h => (nomatch h))
        (fun _ => .inr rfl) (fun flying => absurd flying landed)
        (fun flying => by
          rw [inv.completeFlag found flying] at completeClosed
          cases completeClosed)
        (fun _ => ⟨createClosed, completeClosed, _,
          List.mem_append_right _ (List.mem_singleton.mpr rfl), rfl, rfl⟩)
        (fun done => by rcases done with h | h <;> cases h)
      show m.cache.held + rowSize m id =
        leakBytes (m.leaks ++ [{ ticket := id, loc := u0.loc, bytes := u0.size }])
      rw [size, inv.held]
      simp [leakBytes]
    have stepped := Inv.cacheStep (tm := tm) (e := .ticketRecover id now) marked
      (fun u' hu' held now' => ?_) (fun _ _ _ h => (nomatch h)) (held_same _ rfl)
    · simpa [apply, applyLayer, cacheEvents, found] using stepped
    · have other : u'.ticket ≠ id := by
        intro named
        obtain ⟨u, hu, rfl⟩ := mem_setRow hu'
        by_cases isRow : u.ticket = id
        · simp [isRow, Phase.held] at held
        · simp [isRow] at named
      exact ⟨fun h => (nomatch h), fun h => by cases h; exact other rfl, fun h => (nomatch h)⟩
  | leakSettle id =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      Option.isSome_iff_exists, Bool.not_eq_true'] at ok
    obtain ⟨⟨u0, found⟩, _, closed, none_, _⟩ := ok
    simp only [rowIs, found] at closed
    have landed : id ∉ m.creates := fun flying => by
      rw [inv.createFlag found flying] at closed
      cases closed
    have split := leakBytes_split id m.leaks
    have was := inv.held
    refine inv.update found (f := fun u => { u with phase := .aborted }) rfl rfl rfl
      (fun _ h => h) (fun _ h => .inr h)
      (fun x hx other => List.mem_filter.mpr ⟨hx, by simp [other]⟩) ?_ (fun _ => rfl) ⟨rfl, rfl⟩
      (fun _ h => h) (inv.declared u0 (findRow_some found).1) (fun h => (nomatch h))
      (fun some_ => absurd (noSession_iff.mp none_) some_)
      (fun flying => absurd flying landed) (fun flying => (inv.completeFlag found flying :))
      (fun h => (nomatch h)) (fun _ => ⟨noSession_iff.mp none_, landed⟩)
    show m.cache.held - leakBytes (m.leaks.filter fun x => decide (x.ticket = id)) =
      leakBytes (m.leaks.filter fun x => !decide (x.ticket = id))
    omega
  | prune id =>
    simp only [allowed, guards, List.all_cons, List.all_nil, Bool.and_true, Bool.and_eq_true,
      Option.isSome_iff_exists] at ok
    obtain ⟨⟨u0, found⟩, phase, closed, _⟩ := ok
    simp only [rowIs, found, Bool.or_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at phase closed
    obtain ⟨hu0, tk0⟩ := findRow_some found
    obtain ⟨none_, landed⟩ := inv.clean u0 hu0 phase
    rw [tk0] at none_ landed
    have stays : ∀ u ∈ m.uploads, u.ticket ≠ id →
        u ∈ m.uploads.filter fun u => !decide (u.ticket = id) :=
      fun u hu other => List.mem_filter.mpr ⟨hu, by simp [other]⟩
    have sub : ∀ u ∈ (m.uploads.filter fun u => !decide (u.ticket = id)), u ∈ m.uploads :=
      fun u hu => (List.mem_filter.mp hu).1
    exact
      { rows := inv.rows.sublist List.filter_sublist
        ticket := fun u hu => inv.ticket u (sub u hu)
        sessions := inv.sessions
        session := fun x hx => by
          obtain ⟨flying, distinct, u, hu, tk, rest⟩ := inv.session x hx
          exact ⟨flying, distinct, u, stays u hu (fun named => none_ x hx (tk.symm.trans named)),
            tk, rest⟩
        declared := fun u hu => inv.declared u (sub u hu)
        creating := fun k hk => by
          obtain ⟨⟨u, hu, tk, open_⟩, unseen⟩ := inv.creating k hk
          exact ⟨⟨u, stays u hu (fun named => landed ((tk.symm.trans named) ▸ hk)), tk, open_⟩,
            unseen⟩
        completing := fun k hk => by
          obtain ⟨u, hu, tk, open_⟩ := inv.completing k hk
          refine ⟨u, stays u hu (fun named => ?_), tk, open_⟩
          rw [row_eq inv.rows hu found named, closed] at open_
          cases open_
        leaked := fun u hu => inv.leaked u (sub u hu)
        held := inv.held
        clean := fun u hu => inv.clean u (sub u hu)
        written := fun u hu => inv.written u (sub u hu) }

/-- **The invariant holds in every reachable state.** -/
theorem Inv.reach (reach : Reachable w tm mt m) : Inv w m :=
  Star.invariant (step := Step w tm mt) (inv := Inv w) (fun _ _ inv step => inv.step step) reach
    (Inv.initial w)

end Hub.Cache.Multipart
