import Hub.Cache.MultipartInvariant

/-!
# Multipart uploads: the bytes are accounted and completion happens once

The parts a provider session holds are bytes the organization is storing
before any object exists. This module proves they are never outside the
quota, and that a completion writes its object once.

## Where the bytes are counted

A session's parts are a subset of the parts its upload row declares, and the
declared parts fit the row's size, which is the ticket's reservation. So a
session of an unsettled row is covered by its active ticket's reservation
(`session_covered`). A row is marked `leaked` only together with a part-leak
record for the same size, so a session of a leaked row is covered by its
record. Sessions have distinct tickets, so the covers do not overlap: all
stored part bytes together are within the reserved bytes plus the part-leak
bytes (`stored_le`). The part-leak bytes are the pipeline's held bytes, so
the pipeline's own quota invariant bounds them with the reserved and
committed bytes (`accounted`, `stored_within_quota`).

## Once

A completion consumes the session (`completeLand_consumes`). A second
completion finds no session (`completeLand_once`), and none can appear
while the object written under the ticket is there
(`written_refuses_completeLand`). A lost reply is not answered by sending
the request again: the Hub observes the object and the absent session and
records `completed`, which changes nothing in the pipeline
(`completed_after_land`).

## Theorems

* `sum_split`, `sum_filter_one`, `sum_le_of_embed`: a sum over items with
  distinct keys is within a sum over covers that match them by key.
* `partBytes_le`: stored parts with distinct numbers, all declared, are
  within the declared bytes.
* `reservedOf_eq`, `findTicket_touch`: the reservation total and a ticket
  looked up after its row changed.
* `session_covered`: **each session is covered by its active ticket's
  reservation or by a part-leak record.**
* `stored_le`: **stored part bytes are within reserved plus part-leak
  bytes.**
* `accounted`, `stored_within_quota`: **reserved, committed, and part-leak
  bytes are within the quota, and so are stored parts with committed
  bytes.**
* `completeLand_consumes`, `completeLand_once`,
  `written_refuses_completeLand`: **a completion writes once.**
* `completed_after_land`: **a lost completion reply converges by
  observation, with no second write.**
-/

namespace Hub.Cache.Multipart

variable [Placements]

variable {w : World} {tm : Hub.Cache.Timing} {mt : Timing} {m : State}

/-! ## Sums over covers -/

omit [Placements] in
/-- A sum splits into the items that pass a test and those that fail it. -/
theorem sum_split {α : Type} (wt : α → Nat) (test : α → Bool) :
    ∀ items : List α,
      (items.map wt).sum =
        ((items.filter test).map wt).sum + ((items.filter fun a => !test a).map wt).sum
  | [] => rfl
  | a :: rest => by
    have ih := sum_split wt test rest
    cases pass : test a <;> simp [pass, ih] <;> omega

omit [Placements] in
/-- Among items with distinct keys, those passing a test that fixes the key
and bounds the weight weigh at most the bound together. -/
theorem sum_filter_one {α : Type} (key wt : α → Nat) (test : α → Bool) (k bound : Nat) :
    ∀ items : List α, (items.Pairwise fun a b => key a ≠ key b) →
      (∀ a ∈ items, test a = true → key a = k ∧ wt a ≤ bound) →
      ((items.filter test).map wt).sum ≤ bound
  | [], _, _ => Nat.zero_le _
  | a :: rest, distinct, fixes => by
    obtain ⟨apart, tail⟩ := List.pairwise_cons.mp distinct
    cases pass : test a with
    | false =>
      rw [List.filter_cons_of_neg (by simp [pass])]
      exact sum_filter_one key wt test k bound rest tail
        fun b hb => fixes b (List.mem_cons_of_mem _ hb)
    | true =>
      have alone : rest.filter test = [] :=
        List.filter_eq_nil_iff.mpr fun b hb passes =>
          apart b hb ((fixes a List.mem_cons_self pass).1.trans
            (fixes b (List.mem_cons_of_mem _ hb) passes).1.symm)
      rw [List.filter_cons_of_pos pass, alone]
      simpa using (fixes a List.mem_cons_self pass).2

omit [Placements] in
/-- **Items with distinct keys, each matched by key to a cover at least as
heavy, weigh at most the covers together.** A cover is a pair of a key and a
weight. -/
theorem sum_le_of_embed {α : Type} (key wt : α → Nat) :
    ∀ (covers : List (Nat × Nat)) (items : List α), (items.Pairwise fun a b => key a ≠ key b) →
      (∀ a ∈ items, ∃ c ∈ covers, c.1 = key a ∧ wt a ≤ c.2) →
      (items.map wt).sum ≤ (covers.map (·.2)).sum
  | [], [], _, _ => Nat.le_refl _
  | [], a :: _, _, covered => by
    obtain ⟨c, hc, _⟩ := covered a List.mem_cons_self
    cases hc
  | c :: rest, items, distinct, covered => by
    -- The items this cover matches weigh at most the cover; the others are
    -- matched by the remaining covers.
    have here := sum_filter_one key wt (fun a => decide (key a = c.1) && decide (wt a ≤ c.2)) c.1
      c.2 items distinct fun a _ passes => by simpa using passes
    have others := sum_le_of_embed key wt rest
      (items.filter fun a => !(decide (key a = c.1) && decide (wt a ≤ c.2)))
      (distinct.sublist List.filter_sublist) fun a ha => by
        obtain ⟨hitem, fails⟩ := List.mem_filter.mp ha
        obtain ⟨d, hd, same, le⟩ := covered a hitem
        rcases List.mem_cons.mp hd with rfl | tail
        · simp [same, le] at fails
        · exact ⟨d, tail, same, le⟩
    rw [sum_split wt (fun a => decide (key a = c.1) && decide (wt a ≤ c.2)) items]
    simp only [List.map_cons, List.sum_cons]
    omega

omit [Placements] in
/-- Stored parts with distinct numbers, all of them declared, are within the
declared bytes. -/
theorem partBytes_le {stored declared : List Part}
    (distinct : stored.Pairwise fun a b => a.number ≠ b.number)
    (sub : ∀ p ∈ stored, p ∈ declared) : partBytes stored ≤ partBytes declared := by
  have le := sum_le_of_embed (fun p : Part => p.number) (fun p => p.size)
    (declared.map fun p => (p.number, p.size)) stored distinct fun p hp =>
      ⟨(p.number, p.size), List.mem_map_of_mem (sub p hp), rfl, Nat.le_refl _⟩
  simpa [partBytes, List.map_map, Function.comp_def] using le

/-- The reservation total is the sizes of the active tickets. -/
theorem reservedOf_eq :
    ∀ tickets : List Ticket,
      reservedOf tickets = ((tickets.filter Ticket.active).map fun t => t.size).sum
  | [] => rfl
  | t :: rest => by
    have ih := reservedOf_eq rest
    simp only [reservedOf, List.map_cons, List.sum_cons] at ih ⊢
    cases act : t.active <;> simp [act, ih]

/-- Looking a ticket up after a transition on its row that keeps the
identity gives the row after the transition. -/
theorem findTicket_touch {f : Ticket → Ticket} (keeps : ∀ t, (f t).id = t.id) (id : Nat) :
    ∀ tickets : List Ticket,
      findTicket (tickets.map (Ticket.touch id f)) id = (findTicket tickets id).map f
  | [] => rfl
  | t :: rest => by
    have ih := findTicket_touch keeps id rest
    simp only [findTicket, List.map_cons, List.find?_cons] at ih ⊢
    by_cases named : t.id = id
    · simp [Ticket.touch, named, keeps]
    · simpa [Ticket.touch, named] using ih

/-! ## Where the bytes are counted -/

/-- The bytes of every part the provider holds in sessions. -/
def storedBytes (sessions : List Session) : Nat :=
  (sessions.map fun x => partBytes x.parts).sum

/-- **Each session is covered.** The parts a session holds are within the
reservation of its ticket, which is active, or within a part-leak record of
its ticket. -/
theorem session_covered (inv : Inv w m) {x : Session} (hx : x ∈ m.sessions) :
    (∃ t ∈ m.cache.tickets, t.id = x.ticket ∧ t.active = true ∧ partBytes x.parts ≤ t.size) ∨
      ∃ r ∈ m.leaks, r.ticket = x.ticket ∧ partBytes x.parts ≤ r.bytes := by
  obtain ⟨_, distinct, u, hu, tk, alive, stored⟩ := inv.session x hx
  have within : partBytes x.parts ≤ u.size :=
    Nat.le_trans (partBytes_le distinct stored) (inv.declared u hu)
  rcases alive with held | leaked
  · obtain ⟨t, ht, tid, act, size, _⟩ := inv.ticket u hu held
    exact .inl ⟨t, ht, tid.trans tk, act, size ▸ within⟩
  · obtain ⟨_, _, r, hr, named, bytes⟩ := inv.leaked u hu leaked
    exact .inr ⟨r, hr, named.trans tk, bytes ▸ within⟩

/-- **Stored part bytes are within reserved plus part-leak bytes.** -/
theorem stored_le (reach : Reachable w tm mt m) :
    storedBytes m.sessions ≤ m.cache.reserved + leakBytes m.leaks := by
  have inv := Inv.reach reach
  have quota := QuotaInv.reach (cache_reachable reach)
  have le := sum_le_of_embed (fun x : Session => x.ticket) (fun x => partBytes x.parts)
    (((m.cache.tickets.filter Ticket.active).map fun t => (t.id, t.size)) ++
      m.leaks.map fun r => (r.ticket, r.bytes))
    m.sessions inv.sessions fun x hx => by
      rcases session_covered inv hx with ⟨t, ht, tid, act, le⟩ | ⟨r, hr, named, le⟩
      · exact ⟨(t.id, t.size), List.mem_append_left _
          (List.mem_map_of_mem (List.mem_filter.mpr ⟨ht, act⟩)), tid, le⟩
      · exact ⟨(r.ticket, r.bytes), List.mem_append_right _ (List.mem_map_of_mem hr), named, le⟩
  rw [quota.reserved, reservedOf_eq]
  simpa [storedBytes, leakBytes, List.map_map, Function.comp_def] using le

/-- **Reserved, committed, and part-leak bytes are within the quota.** -/
theorem accounted (reach : Reachable w tm mt m) :
    m.cache.reserved + m.cache.used + leakBytes m.leaks ≤ w.quota :=
  (Inv.reach reach).held ▸ (QuotaInv.reach (cache_reachable reach)).bounded

/-- **Stored parts and committed bytes are within the quota.** -/
theorem stored_within_quota (reach : Reachable w tm mt m) :
    storedBytes m.sessions + m.cache.used ≤ w.quota := by
  have stored := stored_le reach
  have total := accounted reach
  omega

/-! ## Once -/

/-- **A completion consumes its session and its request, and writes one
object.** -/
theorem completeLand_consumes {id etag : Nat}
    (ok : allowed .strict w tm m (.completeLand id etag) = true) :
    NoSession (apply .strict w tm mt m (.completeLand id etag)).sessions id ∧
      id ∉ (apply .strict w tm mt m (.completeLand id etag)).completes ∧
      written (apply .strict w tm mt m (.completeLand id etag)) id = true ∧
      (apply .strict w tm mt m (.completeLand id etag)).cache.nextUpload =
        m.cache.nextUpload + 1 := by
  have pipe := allowed_cache ok (.upload id etag) (by simp [cacheEvents])
  cases found : findTicket m.cache.tickets id with
  | none => simp [Hub.Cache.allowed, found] at pipe
  | some t =>
    simp only [Hub.Cache.allowed, found] at pipe
    refine ⟨fun x hx named => ?_, fun flying => ?_, ?_, ?_⟩
    · have kept := (List.mem_filter.mp hx).2
      simp [named] at kept
    · have kept := (List.mem_filter.mp flying).2
      simp at kept
    · have after := findTicket_touch (f := Ticket.putRow) (fun t => t.putRow_keeps.1) id
        m.cache.tickets
      simp only [written, apply, cacheEvents, List.foldl_cons, List.foldl_nil, Hub.Cache.apply,
        found, after, Option.map_some]
      simp [Ticket.putRow, pipe]
    · simp [apply, cacheEvents, Hub.Cache.apply, found]

/-- **A second completion is refused.** -/
theorem completeLand_once {id etag again : Nat}
    (ok : allowed .strict w tm m (.completeLand id etag) = true) :
    allowed .strict w tm (apply .strict w tm mt m (.completeLand id etag))
      (.completeLand id again) = false := by
  have gone := noSession_iff.mpr (completeLand_consumes (mt := mt) ok).1
  have strict : Rules.strict.sessionRule = true := rfl
  simp [allowed, guards, strict, gone]

/-- **No completion lands while the object written under the ticket is
there.** -/
theorem written_refuses_completeLand (inv : Inv w m) {id etag : Nat}
    (wrote : written m id = true) :
    allowed .strict w tm m (.completeLand id etag) = false := by
  cases session : hasSession m.sessions id with
  | false => simp [allowed, guards, Rules.strict, session]
  | true =>
    simp only [hasSession, List.any_eq_true, decide_eq_true_eq] at session
    obtain ⟨x, hx, named⟩ := session
    obtain ⟨_, _, u, hu, tk, _⟩ := inv.session x hx
    unfold written at wrote
    cases ticket : findTicket m.cache.tickets id with
    | none => simp [ticket] at wrote
    | some t =>
      simp only [ticket] at wrote
      obtain ⟨ht, tid⟩ := findTicket_some ticket
      have none_ := (inv.written u hu t ht (tid.trans (tk.trans named).symm) wrote).1
      exact absurd tk.symm (none_ x hx)

/-- **A lost completion reply converges by observation.** After the
completion landed, the Hub's record of it is accepted, and recording it
changes nothing in the pipeline: no second write. -/
theorem completed_after_land {id etag : Nat} {u : Upload}
    (ok : allowed .strict w tm m (.completeLand id etag) = true)
    (found : findRow m.uploads id = some u) (phase : u.phase = .completing) :
    allowed .strict w tm (apply .strict w tm mt m (.completeLand id etag)) (.completed id) = true ∧
      (apply .strict w tm mt (apply .strict w tm mt m (.completeLand id etag))
          (.completed id)).cache =
        (apply .strict w tm mt m (.completeLand id etag)).cache := by
  obtain ⟨gone, _, wrote, _⟩ := completeLand_consumes (mt := mt) ok
  have rows : (apply .strict w tm mt m (.completeLand id etag)).uploads = m.uploads := rfl
  refine ⟨?_, rfl⟩
  simp [allowed, guards, rowIs, rows, found, phase, wrote, noSession_iff.mpr gone]

end Hub.Cache.Multipart
