import Hub.Cache.Multipart

/-!
# Multipart uploads: rows, sessions, and records by ticket

The small facts about lists keyed by a ticket that the invariant of
`Hub.Cache.Multipart` and the theorems after it use: an upload row is found
by its ticket when tickets are distinct, "no session" as a proposition, and
how the part-leak bytes split by ticket.

## Theorems

* `noSession_iff`: the test for a session fails exactly when there is none.
* `unique_ticket`, `row_eq`, `findRow_of_mem`: with distinct tickets, a row
  is the row found for its ticket.
* `leakBytes_filter_le`, `leakBytes_split`: removing part-leak records never
  raises their total, and the total is one ticket's records plus the others.
-/

namespace Hub.Cache.Multipart

variable [Placements]

/-- The provider has no session of a ticket. -/
def NoSession (sessions : List Session) (id : Nat) : Prop :=
  ∀ x ∈ sessions, x.ticket ≠ id

omit [Placements] in
/-- The test for a session fails exactly when there is none. -/
theorem noSession_iff {sessions : List Session} {id : Nat} :
    hasSession sessions id = false ↔ NoSession sessions id := by
  simp [hasSession, NoSession]

/-- Two rows of one ticket are the same row. -/
theorem unique_ticket {uploads : List Upload}
    (rows : uploads.Pairwise fun a b => a.ticket ≠ b.ticket) {a b : Upload} (ha : a ∈ uploads)
    (hb : b ∈ uploads) (same : a.ticket = b.ticket) : a = b := by
  induction uploads with
  | nil => cases ha
  | cons x rest ih =>
    obtain ⟨apart, tail⟩ := List.pairwise_cons.mp rows
    simp only [List.mem_cons] at ha hb
    rcases ha with rfl | ha <;> rcases hb with rfl | hb
    · rfl
    · exact absurd same (apart b hb)
    · exact absurd same.symm (apart a ha)
    · exact ih tail ha hb

/-- A row of a ticket is the row found for it. -/
theorem row_eq {uploads : List Upload} (rows : uploads.Pairwise fun a b => a.ticket ≠ b.ticket)
    {u u0 : Upload} {id : Nat} (hu : u ∈ uploads) (found : findRow uploads id = some u0)
    (named : u.ticket = id) : u = u0 :=
  unique_ticket rows hu (findRow_some found).1 (named.trans (findRow_some found).2.symm)

/-- Looking a row's ticket up finds the row. -/
theorem findRow_of_mem {uploads : List Upload}
    (rows : uploads.Pairwise fun a b => a.ticket ≠ b.ticket) {u : Upload} (hu : u ∈ uploads) :
    findRow uploads u.ticket = some u := by
  cases found : findRow uploads u.ticket with
  | none =>
    have miss := List.find?_eq_none.mp found u hu
    simp at miss
  | some u0 => rw [row_eq rows hu found rfl]

/-- Removing part-leak records never raises their total. -/
theorem leakBytes_filter_le (q : PartLeak → Bool) :
    ∀ leaks : List PartLeak, leakBytes (leaks.filter q) ≤ leakBytes leaks
  | [] => Nat.le_refl _
  | x :: rest => by
    have ih := leakBytes_filter_le q rest
    rw [List.filter_cons]
    split
    · simp only [leakBytes, List.map_cons, List.sum_cons] at ih ⊢
      omega
    · simp only [leakBytes, List.map_cons, List.sum_cons] at ih ⊢
      omega

/-- The part-leak bytes are those of one ticket's records and those of the
others. -/
theorem leakBytes_split (id : Nat) :
    ∀ leaks : List PartLeak,
      leakBytes leaks = leakBytes (leaks.filter fun x => decide (x.ticket = id)) +
        leakBytes (leaks.filter fun x => !decide (x.ticket = id))
  | [] => rfl
  | x :: rest => by
    have ih := leakBytes_split id rest
    simp only [leakBytes] at ih ⊢
    by_cases named : x.ticket = id <;> simp [named, ih] <;> omega

end Hub.Cache.Multipart
