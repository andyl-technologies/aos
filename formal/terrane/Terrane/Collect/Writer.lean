import Terrane.Publish
import Terrane.Collect

/-!
# A publishing writer is a session of the collector protocol

`Terrane.Publish` gives the order in which a writer makes a commit visible
and proves it safe against a crash. `Terrane.Collect` proves that sessions
and the collector never lose a reachable object. This module joins them: the
requests of `Publish.procedure`, read as events of one session, are steps
the collector protocol allows. A publishing writer is therefore one of the
writers `Collect.reachable_readable` quantifies over.

The reading (`publishEvents`):

* each `has` that answered yes is a `has` event;
* uploading a pack is an `upload` event; the pack's identifier is its
  content, as in `Publish`;
* uploading an index is no event: the collector protocol treats a pack and
  its index as one object, resolvable when both exist;
* the ref swap is a `commit` event that does not claim to descend, so the
  replaced value is retained; a writer whose commit has the old head as a
  parent may claim it and retain nothing.

`publish_allowed` runs these events one after another in a session that is
inside its commit window. Other participants may act in between in a real
run; what the session then needs is exactly what `Collect.Allowed` asks of
its commit, and a `has` or an upload that the collector overtakes simply
teaches the session less, so the gateway refuses the swap and the writer
starts over.

## Theorems

* `publishEvents_eq`: the events are the `has` answers, one upload per planned pack, and the swap.
* `Guarded.star`: a guarded list of events is a run of the protocol.
* `publish_allowed`: the events of a publication are allowed in order.
* `publish_run`: publishing is a run of the collector protocol.
-/

namespace Terrane.Collect

open Terrane.Store

variable {α ρ ω : Type} {tm : Timing} {g : Graph α}

/-- A publishing writer's request as an event of session `w`. -/
def ofEffect (w : ω) : Publish.Effect α ρ → Option (Event (List α) α ρ ω)
  | .putPack members => some (.upload w members members)
  | .putIndex _ => none
  | .swapRef r expect c => some (.commit w r expect c false)

/-- Everything a publication does, as events of session `w`: the `has`
questions that were answered yes, then the procedure's requests. -/
def publishEvents (w : ω) (isData present : α → Bool) (objects : List α) (r : ρ)
    (expect : Option α) (c : α) : List (Event (List α) α ρ ω) :=
  (objects.filter present).map (.has w) ++
    (Publish.procedure isData present objects r expect c).filterMap (ofEffect w)

/-- The events are the yes answers, one upload per planned pack, and the
swap. -/
theorem publishEvents_eq (w : ω) (isData present : α → Bool) (objects : List α) (r : ρ)
    (expect : Option α) (c : α) :
    publishEvents w isData present objects r expect c =
      (objects.filter present).map (.has w) ++
        ((Publish.plan isData present objects).map fun members => .upload w members members) ++
        [.commit w r expect c false] := by
  have uploads : ∀ packs : List (List α),
      (packs.flatMap fun members =>
        [Publish.Effect.putPack (ρ := ρ) members, .putIndex members]).filterMap (ofEffect w) =
        packs.map fun members => .upload w members members := by
    intro packs
    induction packs with
    | nil => rfl
    | cons members rest ih =>
      rw [List.flatMap_cons, List.filterMap_append, ih]
      rfl
  simp [publishEvents, Publish.procedure, List.filterMap_append, uploads, ofEffect]

variable [DecidableEq α] [DecidableEq ρ] [DecidableEq ω]

/-- Every event of a list is allowed in the state the ones before it
produce. -/
def Guarded (tm : Timing) (g : Graph α) :
    State (List α) α ρ ω → List (Event (List α) α ρ ω) → Prop
  | _, [] => True
  | s, e :: rest => Allowed tm g s e ∧ Guarded tm g (apply tm s e) rest

/-- The state after a list of events. -/
def runEvents (tm : Timing) (s : State (List α) α ρ ω) (events : List (Event (List α) α ρ ω)) :
    State (List α) α ρ ω :=
  events.foldl (apply tm) s

/-- A guarded list of events is a run of the protocol. -/
theorem Guarded.star :
    ∀ {events : List (Event (List α) α ρ ω)} {s : State (List α) α ρ ω},
      Guarded tm g s events → Star (Step tm g) s (runEvents tm s events)
  | [], s, _ => .refl s
  | e :: rest, s, guarded => by
    have tail := Guarded.star (events := rest) guarded.2
    show Star (Step tm g) s (runEvents tm (apply tm s e) rest)
    generalize runEvents tm (apply tm s e) rest = final at tail ⊢
    induction tail with
    | refl => exact (Star.refl s).tail ⟨e, guarded.1, rfl⟩
    | tail _ next ih => exact ih.tail next

/-- Running a list of events is running its two halves in turn. -/
theorem runEvents_append (s : State (List α) α ρ ω) (xs ys : List (Event (List α) α ρ ω)) :
    runEvents tm s (xs ++ ys) = runEvents tm (runEvents tm s xs) ys :=
  List.foldl_append

/-- Guarded lists compose. -/
theorem guarded_append {s : State (List α) α ρ ω} {xs ys : List (Event (List α) α ρ ω)}
    (first : Guarded tm g s xs) (second : Guarded tm g (runEvents tm s xs) ys) :
    Guarded tm g s (xs ++ ys) := by
  induction xs generalizing s with
  | nil => exact second
  | cons e rest ih => exact ⟨first.1, ih first.2 second⟩

/-- How far a publication has got. From the state `s` it started in, the
clock and the refs have not moved, the session is open with the same start
and knows `learned`, what the store resolved it still resolves, and the
packs of the plan that exist are whole and have no tombstone. -/
structure Progress (plan : List (List α)) (s t : State (List α) α ρ ω) (w : ω) (first : Nat)
    (learned : List α) : Prop where
  /-- The clock has not moved. -/
  now : t.now = s.now
  /-- No ref has moved. -/
  refs : t.refs = s.refs
  /-- The session is open and knows what it has learned. -/
  session : ∃ session, t.writers w = some session ∧ session.first = first ∧
    ∀ o ∈ learned, o ∈ session.known
  /-- Nothing has become unresolvable. -/
  resolves : ∀ o, Resolvable s.packs o → Resolvable t.packs o
  /-- A planned pack that exists holds its content and has no tombstone. -/
  clean : ∀ p ∈ t.packs, p.id ∈ plan → p.members = p.id ∧ p.tombstone = none

/-- A `has` the store answers yes teaches the session the object. -/
theorem Progress.has {plan : List (List α)} {s t : State (List α) α ρ ω} {w : ω} {first : Nat}
    {learned : List α} (progress : Progress plan s t w first learned) (o : α) :
    Progress plan s (apply tm t (.has w o)) w first (o :: learned) := by
  obtain ⟨session, open_, start, knows⟩ := progress.session
  refine ⟨progress.now, progress.refs,
    ⟨note t.now [o] [] (t.writers w), by simp [apply, State.notes], ?_, ?_⟩,
    progress.resolves, progress.clean⟩
  · simp [note, open_, start]
  · intro o' ho'
    simp only [note, open_, Option.getD_some]
    rcases List.mem_cons.mp ho' with rfl | ho'
    · simp
    · exact List.mem_append_right _ (knows o' ho')

/-- Uploading a planned pack teaches the session all its members. -/
theorem Progress.upload {plan : List (List α)} {s t : State (List α) α ρ ω} {w : ω}
    {first : Nat} {learned : List α} (progress : Progress plan s t w first learned)
    {members : List α} (planned : members ∈ plan) :
    Progress plan s (apply tm t (.upload w members members)) w first (members ++ learned) := by
  obtain ⟨session, open_, start, knows⟩ := progress.session
  -- The store after the upload: nothing lost, planned packs whole, the pack resolvable.
  have stored : (t.addPack tm members members).now = t.now ∧
      (t.addPack tm members members).refs = t.refs ∧
      (t.addPack tm members members).writers = t.writers ∧
      (∀ o, Resolvable t.packs o → Resolvable (t.addPack tm members members).packs o) ∧
      (∀ p ∈ (t.addPack tm members members).packs, p.id ∈ plan →
        p.members = p.id ∧ p.tombstone = none) ∧
      ∀ o ∈ members, Resolvable (t.addPack tm members members).packs o := by
    unfold State.addPack
    split
    · rename_i found
      have kept : ∀ p : Pack (List α) α, p.tombstone = none →
          (reupload tm t.now members p).tombstone = none := by
        intro p live
        unfold reupload
        split <;> first | rfl | exact live
      have same : ∀ p : Pack (List α) α, (reupload tm t.now members p).id = p.id ∧
          (reupload tm t.now members p).members = p.members := by
        intro p
        unfold reupload
        split <;> exact ⟨rfl, rfl⟩
      refine ⟨rfl, rfl, rfl, ?_, ?_, ?_⟩
      · rintro o ⟨p, hp, live, ho⟩
        exact ⟨_, List.mem_map_of_mem hp, kept p live, (same p).2 ▸ ho⟩
      · intro p' hp' named
        obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hp'
        have whole := progress.clean p hp ((same p).1 ▸ named)
        exact ⟨(same p).2.trans (whole.1.trans (same p).1.symm), kept p whole.2⟩
      · intro o ho
        obtain ⟨p, hp, named⟩ := List.any_eq_true.mp found
        have named : p.id = members := of_decide_eq_true named
        have whole := progress.clean p hp (named ▸ planned)
        exact ⟨_, List.mem_map_of_mem hp, kept p whole.2,
          (same p).2 ▸ whole.1 ▸ named ▸ ho⟩
    · refine ⟨rfl, rfl, rfl, fun o h => h.mono fun _ hp => List.mem_append_left _ hp, ?_, ?_⟩
      · intro p hp named
        rcases List.mem_append.mp hp with hp | hp
        · exact progress.clean p hp named
        · rw [List.mem_singleton.mp hp]
          exact ⟨rfl, rfl⟩
      · exact fun o ho =>
          ⟨_, List.mem_append_right _ (List.mem_singleton.mpr rfl), rfl, ho⟩
  obtain ⟨now, refs, writers, resolves, clean, resolved⟩ := stored
  refine ⟨now.trans progress.now, refs.trans progress.refs,
    ⟨note (t.addPack tm members members).now
      (members.filter fun o => decide (Resolvable (t.addPack tm members members).packs o)) []
      ((t.addPack tm members members).writers w), by simp [apply, State.notes], ?_, ?_⟩,
    fun o h => resolves o (progress.resolves o h), clean⟩
  · simp [note, writers, open_, start]
  · intro o ho
    simp only [note, writers, open_, Option.getD_some]
    rcases List.mem_append.mp ho with ho | ho
    · exact List.mem_append_left _ (List.mem_filter.mpr ⟨ho, decide_eq_true (resolved o ho)⟩)
    · exact List.mem_append_right _ (knows o ho)

/-- The `has` events are allowed in order and teach the session every object
asked for. -/
theorem guarded_has {plan : List (List α)} {s : State (List α) α ρ ω} {w : ω} {first : Nat} :
    ∀ (objects : List α) {t : State (List α) α ρ ω} {learned : List α},
      Progress plan s t w first learned → (∀ o ∈ objects, Resolvable s.packs o) →
      Guarded tm g t (objects.map (.has w)) ∧
        ∃ learned', (∀ o ∈ objects, o ∈ learned') ∧ (∀ o ∈ learned, o ∈ learned') ∧
          Progress plan s (runEvents tm t (objects.map (.has w))) w first learned'
  | [], _, learned, progress, _ =>
    ⟨trivial, learned, (fun _ h => nomatch h), (fun _ h => h), progress⟩
  | o :: rest, t, learned, progress, truthful => by
    obtain ⟨guarded, learned', asked, kept, done⟩ :=
      guarded_has rest (progress.has (tm := tm) o)
        fun o' ho' => truthful o' (List.mem_cons_of_mem _ ho')
    refine ⟨⟨progress.resolves o (truthful o List.mem_cons_self), guarded⟩, learned', ?_, ?_, done⟩
    · intro o' ho'
      rcases List.mem_cons.mp ho' with rfl | ho'
      · exact kept _ List.mem_cons_self
      · exact asked o' ho'
    · exact fun o' ho' => kept o' (List.mem_cons_of_mem _ ho')

/-- The uploads are allowed in order and teach the session every member of
every planned pack. -/
theorem guarded_uploads {plan : List (List α)} {s : State (List α) α ρ ω} {w : ω}
    {first : Nat} :
    ∀ (packs : List (List α)) {t : State (List α) α ρ ω} {learned : List α},
      Progress plan s t w first learned → (∀ members ∈ packs, members ∈ plan) →
      Guarded tm g t (packs.map fun members => .upload w members members) ∧
        ∃ learned', (∀ members ∈ packs, ∀ o ∈ members, o ∈ learned') ∧
          (∀ o ∈ learned, o ∈ learned') ∧
          Progress plan s
            (runEvents tm t (packs.map fun members => .upload w members members)) w first learned'
  | [], _, learned, progress, _ =>
    ⟨trivial, learned, (fun _ h => nomatch h), (fun _ h => h), progress⟩
  | members :: rest, t, learned, progress, planned => by
    obtain ⟨guarded, learned', uploaded, kept, done⟩ :=
      guarded_uploads rest
        (progress.upload (tm := tm) (planned members List.mem_cons_self))
        fun m hm => planned m (List.mem_cons_of_mem _ hm)
    refine ⟨⟨trivial, guarded⟩, learned', ?_, ?_, done⟩
    · intro m hm o ho
      rcases List.mem_cons.mp hm with rfl | hm
      · exact kept o (List.mem_append_left _ ho)
      · exact uploaded m hm o ho
    · exact fun o ho => kept o (List.mem_append_right _ ho)

/-- The events of a publication are allowed, each in the state the ones
before it produce. The session must be open and inside its window, the ref
must hold the value the writer started from, `objects` must contain
everything reachable from the commit, every `has` answer of yes must be
true, and the planned packs must be new to the store. -/
theorem publish_allowed {s : State (List α) α ρ ω} {w : ω} {session : Writer α}
    {isData present : α → Bool} {objects : List α} {r : ρ} {expect : Option α} {c : α}
    (open_ : s.writers w = some session)
    (window : s.now ≤ session.first + tm.window + tm.skew)
    (current : Expects s.refs r expect) (covers : ∀ o, Reachable g [c] o → o ∈ objects)
    (truthful : ∀ o ∈ objects, present o = true → Resolvable s.packs o)
    (new : ∀ p ∈ s.packs, p.id ∉ Publish.plan isData present objects) :
    Guarded tm g s (publishEvents w isData present objects r expect c) := by
  rw [publishEvents_eq]
  have start : Progress (Publish.plan isData present objects) s s w session.first [] :=
    ⟨rfl, rfl, ⟨session, open_, rfl, (fun _ h => nomatch h)⟩, (fun _ h => h),
      fun p hp named => absurd named (new p hp)⟩
  obtain ⟨asked, learned₁, yes, _, progress₁⟩ :=
    guarded_has (tm := tm) (g := g) (objects.filter present) start
      fun o ho => truthful o (List.mem_filter.mp ho).1 (List.mem_filter.mp ho).2
  obtain ⟨uploaded, learned₂, members, kept, progress₂⟩ :=
    guarded_uploads (tm := tm) (g := g) (Publish.plan isData present objects) progress₁
      fun _ h => h
  refine guarded_append (guarded_append asked uploaded) ⟨?_, trivial⟩
  rw [← runEvents_append] at progress₂
  obtain ⟨final, open', first, knows⟩ := progress₂.session
  refine ⟨final, open', ?_, progress₂.refs ▸ current, (fun h => nomatch h),
    fun o reach => .inl (knows o ?_)⟩
  · rw [progress₂.now, first]
    exact window
  · have ho := covers o reach
    cases has : present o with
    | true => exact kept o (yes o (List.mem_filter.mpr ⟨ho, has⟩))
    | false =>
      obtain ⟨pack, planned, inside⟩ := Publish.plan_covers isData ho has
      exact members pack planned o inside

/-- Publishing is a run of the collector protocol, so every state it passes
through, and every state other participants reach from them, is covered by
`Collect.reachable_readable`. -/
theorem publish_run {s : State (List α) α ρ ω} {w : ω} {session : Writer α}
    {isData present : α → Bool} {objects : List α} {r : ρ} {expect : Option α} {c : α}
    (open_ : s.writers w = some session)
    (window : s.now ≤ session.first + tm.window + tm.skew)
    (current : Expects s.refs r expect) (covers : ∀ o, Reachable g [c] o → o ∈ objects)
    (truthful : ∀ o ∈ objects, present o = true → Resolvable s.packs o)
    (new : ∀ p ∈ s.packs, p.id ∉ Publish.plan isData present objects) :
    Star (Step tm g) s
      (runEvents tm s (publishEvents w isData present objects r expect c)) :=
  (publish_allowed open_ window current covers truthful new).star

end Terrane.Collect
