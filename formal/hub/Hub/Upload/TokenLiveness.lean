import Hub.Upload.TokenInvariant

/-!
# Nothing is stuck behind a token

`Hub.Upload.TokenInvariant` shows the token protocol does nothing that
`Hub.Upload.Complete` cannot do. This module shows the converse that
matters for a service that runs for years: the token protocol can do
everything `Hub.Upload.Complete` can. Every run of the atomic protocol from
a reachable state is matched by a run of the token protocol that ends in the
same stores (`lift`), so every exit proved in `Hub.Upload.Liveness` is an
exit here (`canReach_lift`, `session_can_finish`, `key_can_be_freed`,
`later_session_can_reserve`).

The step that needs an argument is the guard beginning a promotion. In the
atomic protocol it needs a `promoting` row. Here it needs an unexpired token
and a session with no recorded token.

* **A token can always be had.** While the row is `promoting`, SQL signs the
  permission again on request (`Event.reissue`). A token lost with a crashed
  broker, or one that expired while the broker waited, is replaced. This is
  the reason the reissue step exists; without it a `promoting` row whose only
  token was lost would have no exit.
* **A recorded token means the promotion is already under way or over.**
  `Settled.spent` says a session with a recorded token has its promotion
  pending at the guard, or answered by a receipt, or its caller record
  marked terminal. The atomic protocol begins a promotion only when none of
  the three holds, so whenever it can begin one, no token is recorded and
  the reissued token is accepted.

The second point depends on how the guard retires receipts
(`Hub.Effect`): a receipt is removed only after the caller's record is
terminal, and that record never becomes non-terminal again without a
database restore. `Released` and `released_step` state it.

## Theorems

* `done_grows`, `receipt_step`, `pending_step`: what a step of the guard does to
  a caller record, a receipt, and a pending intent.
* `released_step`: a released receipt belongs to an operation whose caller record is terminal.
* `resolved_step`: an operation that is pending, answered, or finished stays so.
* `Settled.init`, `Settled.step`, `Settled.star`, `Settled.reach`: a recorded
  token always has its promotion pending, answered, or finished.
* `Bound.star`: the invariant of the token protocol holds along every run.
* `lift_step`, `lift`: every run of the atomic protocol is matched by a run of the token protocol.
* `canReach_lift`: whatever the atomic protocol can reach, the token protocol can reach.
* `session_can_finish`, `key_can_be_freed`, `later_session_can_reserve`: the
  exits of `Hub.Upload.Liveness`, in the token protocol.
* `recorded_has_outcome`: a `promoting` row with a recorded token and no pending
  intent has its receipt at the guard.
-/

namespace Hub.Upload.Token

open Hub.Store (Body)

/-! ## What the guard's steps keep -/

section Guard

variable {cfg : Effect.Timing} {g : Effect.State} {e : Effect.Event}

/-- Recording an outcome leaves the callers' records alone. -/
theorem record_done (g : Effect.State) (i : Effect.Intent) (out : Option Effect.Outcome) :
    (g.record i out).done = g.done := by
  cases out <;> rfl

/-- A caller record that is terminal stays terminal, short of a database
restore. -/
theorem done_grows (allowed : Effect.Allowed cfg g e) (kept : e.restores = false)
    {id : Effect.OpId} (marked : g.done id = true) : (Effect.apply g e).done id = true := by
  cases quiet : writesDone e with
  | false =>
    rw [done_kept quiet allowed]
    exact marked
  | true =>
    cases e with
    | finish other =>
      simp only [Effect.apply]
      split
      · rfl
      · exact marked
    | restoreSql done => cases kept
    | _ => cases quiet

/-- A receipt is still there after a step, unless the step retires it, which
needs it released. -/
theorem receipt_step (allowed : Effect.Allowed cfg g e) {id : Effect.OpId} {rc : Effect.Receipt}
    (held : g.receipts id = some rc) :
    (∃ rc', (Effect.apply g e).receipts id = some rc') ∨ ∃ at_, rc.released = some at_ := by
  cases e with
  | «begin» other kind => exact .inl ⟨rc, held⟩
  | dispatch =>
    obtain ⟨i, pending, _, _⟩ := allowed
    simp only [Effect.apply, pending]
    exact .inl ⟨rc, held⟩
  | land attempt =>
    obtain ⟨f, flying, _⟩ := allowed
    simp only [Effect.apply, flying]
    rw [(Effect.State.land_kept g attempt f).2.1]
    exact .inl ⟨rc, held⟩
  | drop attempt => exact .inl ⟨rc, held⟩
  | acknowledge =>
    obtain ⟨⟨i, pending⟩, _, out, landed⟩ := allowed
    simp only [Effect.apply, pending, landed]
    rw [record_receipts]
    split
    · exact .inl ⟨_, rfl⟩
    · exact .inl ⟨rc, held⟩
  | replay other kind => exact .inl ⟨rc, held⟩
  | crash => exact .inl ⟨rc, held⟩
  | settle =>
    obtain ⟨i, pending, _⟩ := allowed
    simp only [Effect.apply, pending]
    rw [record_receipts]
    split
    · exact .inl ⟨_, rfl⟩
    · exact .inl ⟨rc, held⟩
  | advance elapsed => exact .inl ⟨rc, held⟩
  | finish other => exact .inl ⟨rc, held⟩
  | release other =>
    obtain ⟨r, receipt, _, _⟩ := allowed
    simp only [Effect.apply, receipt]
    by_cases h : id = other
    · subst h
      exact .inl ⟨_, Map.set_same _ _ _⟩
    · rw [Map.set_other _ _ h]
      exact .inl ⟨rc, held⟩
  | retire other =>
    obtain ⟨r, receipt, at_, released, _⟩ := allowed
    by_cases h : id = other
    · subst h
      rw [held] at receipt
      cases receipt
      exact .inr ⟨at_, released⟩
    · simp only [Effect.apply]
      rw [Map.erase_other _ h]
      exact .inl ⟨rc, held⟩
  | restoreSql done => exact .inl ⟨rc, held⟩

/-- A pending intent is still pending after a step, or the step recorded its
receipt. -/
theorem pending_step (allowed : Effect.Allowed cfg g e) {p : Effect.Intent}
    (pending : g.pending = some p) :
    (∃ q, (Effect.apply g e).pending = some q ∧ q.id = p.id) ∨
      ∃ rc, (Effect.apply g e).receipts p.id = some rc := by
  cases e with
  | «begin» other kind =>
    rw [allowed.1] at pending
    cases pending
  | dispatch =>
    simp only [Effect.apply, pending]
    exact .inl ⟨_, rfl, rfl⟩
  | land attempt =>
    obtain ⟨f, flying, _⟩ := allowed
    simp only [Effect.apply, flying]
    rw [(Effect.State.land_kept g attempt f).1]
    exact .inl ⟨p, pending, rfl⟩
  | drop attempt => exact .inl ⟨p, pending, rfl⟩
  | acknowledge =>
    obtain ⟨_, _, out, landed⟩ := allowed
    simp only [Effect.apply, pending, landed]
    rw [record_receipts]
    exact .inr (by simp)
  | replay other kind => exact .inl ⟨p, pending, rfl⟩
  | crash => exact .inl ⟨p, pending, rfl⟩
  | settle =>
    simp only [Effect.apply, pending]
    rw [record_receipts]
    exact .inr (by simp)
  | advance elapsed => exact .inl ⟨p, pending, rfl⟩
  | finish other => exact .inl ⟨p, pending, rfl⟩
  | release other =>
    obtain ⟨r, receipt, _, _⟩ := allowed
    simp only [Effect.apply, receipt]
    exact .inl ⟨p, pending, rfl⟩
  | retire other => exact .inl ⟨p, pending, rfl⟩
  | restoreSql done => exact .inl ⟨p, pending, rfl⟩

/-- Every released receipt belongs to an operation whose caller record is
terminal. -/
def Released (g : Effect.State) : Prop :=
  ∀ id rc, g.receipts id = some rc → rc.released ≠ none → g.done id = true

/-- Every step other than a database restore keeps `Released`: a receipt is
released only for a terminal caller record, a new receipt is unreleased, and
a terminal record stays terminal. -/
theorem released_step (allowed : Effect.Allowed cfg g e) (kept : e.restores = false)
    (rel : Released g) : Released (Effect.apply g e) := by
  intro id rc held released
  have grows : g.done id = true → (Effect.apply g e).done id = true := done_grows allowed kept
  cases e with
  | «begin» other kind => exact grows (rel id rc held released)
  | dispatch =>
    obtain ⟨i, pending, _, _⟩ := allowed
    refine grows (rel id rc ?_ released)
    simpa only [Effect.apply, pending] using held
  | land attempt =>
    obtain ⟨f, flying, _⟩ := allowed
    refine grows (rel id rc ?_ released)
    simp only [Effect.apply, flying] at held
    rwa [(Effect.State.land_kept g attempt f).2.1] at held
  | drop attempt => exact grows (rel id rc held released)
  | acknowledge =>
    obtain ⟨⟨i, pending⟩, _, out, landed⟩ := allowed
    simp only [Effect.apply, pending, landed] at held
    rw [record_receipts] at held
    split at held
    · cases held
      exact absurd rfl released
    · exact grows (rel id rc held released)
  | replay other kind => exact grows (rel id rc held released)
  | crash => exact grows (rel id rc held released)
  | settle =>
    obtain ⟨i, pending, _⟩ := allowed
    simp only [Effect.apply, pending] at held
    rw [record_receipts] at held
    split at held
    · cases held
      exact absurd rfl released
    · exact grows (rel id rc held released)
  | advance elapsed => exact grows (rel id rc held released)
  | finish other => exact grows (rel id rc held released)
  | release other =>
    obtain ⟨r, receipt, marked, _⟩ := allowed
    by_cases h : id = other
    · subst h
      exact grows marked
    · simp only [Effect.apply, receipt] at held
      rw [Map.set_other _ _ h] at held
      exact grows (rel id rc held released)
  | retire other =>
    by_cases h : id = other
    · subst h
      simp [Effect.apply] at held
    · simp only [Effect.apply] at held
      rw [Map.erase_other _ h] at held
      exact grows (rel id rc held released)
  | restoreSql done => cases kept

/-- An operation is resolved at the guard when it is pending, or has a
receipt, or its caller record is terminal. A resolved operation is never
begun. -/
def Resolved (g : Effect.State) (id : Effect.OpId) : Prop :=
  (∃ p, g.pending = some p ∧ p.id = id) ∨ (∃ rc, g.receipts id = some rc) ∨ g.done id = true

/-- A resolved operation stays resolved, short of a database restore: a
pending intent ends in a receipt, and a receipt is retired only after the
caller's record is terminal. -/
theorem resolved_step (allowed : Effect.Allowed cfg g e) (kept : e.restores = false)
    (rel : Released g) {id : Effect.OpId} (was : Resolved g id) :
    Resolved (Effect.apply g e) id := by
  rcases was with ⟨p, pending, mine⟩ | ⟨rc, receipt⟩ | marked
  · rcases pending_step allowed pending with ⟨q, still, same⟩ | ⟨rc, receipt⟩
    · exact .inl ⟨q, still, same.trans mine⟩
    · exact .inr (.inl ⟨rc, mine ▸ receipt⟩)
  · rcases receipt_step allowed receipt with still | ⟨at_, released⟩
    · exact .inr (.inl still)
    · refine .inr (.inr (done_grows allowed kept (rel id rc receipt ?_)))
      rw [released]
      exact fun h => nomatch h
  · exact .inr (.inr (done_grows allowed kept marked))

/-- A resolved operation is not one the guard may begin. -/
theorem resolved_not_begun {id : Effect.OpId} {kind : Effect.Kind}
    (begins : Effect.Allowed cfg g (.begin id kind)) : ¬Resolved g id := by
  obtain ⟨idle, fresh, live, _⟩ := begins
  rintro (⟨p, pending, _⟩ | ⟨rc, receipt⟩ | marked)
  · rw [idle] at pending
    cases pending
  · rw [fresh] at receipt
    cases receipt
  · rw [live] at marked
    cases marked

end Guard

/-! ## A recorded token has its promotion under way or over -/

variable {su : Setup} {s t : State}

/-- What the liveness argument needs of every reachable state. -/
structure Settled (su : Setup) (s : State) : Prop where
  /-- A released receipt belongs to a terminal caller record. -/
  released : Released s.base.guard
  /-- A session with a recorded token has its promotion pending, answered,
  or finished. -/
  spent : ∀ i, s.recorded i ≠ none → Resolved s.base.guard (promoteOp i)

/-- The empty state has no receipts and no recorded tokens. -/
theorem Settled.init : Settled su .init where
  released := fun _ _ held => nomatch held
  spent := fun _ recorded => absurd rfl recorded

/-- The reservation never consents to a database restore. -/
theorem guardSide_kept {b : Hub.Upload.State} {g : Effect.Event}
    (side : guardSide b g = true) : g.restores = false := by
  cases g <;> first | rfl | simp [guardSide] at side

/-- Every step keeps `Settled`. -/
theorem Settled.step (st : Settled su s) {e : Event} (allowed : Allowed su s e) :
    Settled su (apply su s e) := by
  cases e with
  | step e =>
    rcases guard_frame su.cfg s.base e with same | ⟨g, rfl⟩
    · refine ⟨?_, ?_⟩
      · simpa only [apply, same] using st.released
      · intro i recorded
        simpa only [apply, same] using st.spent i recorded
    · obtain ⟨_, side, begins⟩ := allowed
      have kept := guardSide_kept side
      exact ⟨released_step begins kept st.released,
        fun i recorded => resolved_step begins kept st.released (st.spent i recorded)⟩
  | reissue i now =>
    simp only [apply]
    split
    · exact ⟨st.released, st.spent⟩
    · exact st
  | foreign tok => exact ⟨st.released, st.spent⟩
  | promote tok =>
    have begins := allowed.2.2.2.2.2
    refine ⟨released_step begins rfl st.released, ?_⟩
    intro i recorded
    by_cases h : i = tok.session
    · subst h
      exact .inl ⟨_, rfl, rfl⟩
    · have was : s.recorded i ≠ none := by simpa [apply, h] using recorded
      exact resolved_step begins rfl st.released (st.spent i was)

/-- `Settled` holds along every run. -/
theorem Settled.star (st : Settled su s) (run : Star (Step su) s t) : Settled su t := by
  refine Star.invariant (inv := Settled su) ?_ run st
  rintro a b settled ⟨e, allowed, rfl⟩
  exact settled.step allowed

/-- `Settled` holds in every reachable state. -/
theorem Settled.reach (run : Star (Step su) .init s) : Settled su s :=
  Settled.init.star run

/-- The invariant of the token protocol holds along every run. -/
theorem Bound.star (valid : su.cfg.Valid) (sound : su.unforgeable = true) (b : Bound su s)
    (run : Star (Step su) s t) : Bound su t := by
  refine Star.invariant (inv := Bound su) ?_ run b
  rintro a c bound ⟨e, allowed, rfl⟩
  exact bound.step valid sound allowed

/-! ## Every run of the atomic protocol can be taken with tokens -/

/-- One step of `Hub.Upload.Complete` is matched by a run of the token
protocol that ends in the same stores. A promotion is matched by a reissue
of the permission followed by the guard accepting it. -/
theorem lift_step (b : Bound su s) (st : Settled su s) {u : Hub.Upload.State}
    (h : Hub.Upload.Step su.cfg s.base u) : ∃ t, Star (Step su) s t ∧ t.base = u := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases quiet : isPromotion e with
  | false => exact ⟨apply su s (.step e), .single ⟨.step e, ⟨quiet, allowed⟩, rfl⟩, rfl⟩
  | true =>
    cases e with
    | guard g =>
      cases g with
      | «begin» id kind =>
        have even : id % 2 = 0 := by simpa [isPromotion] using quiet
        obtain ⟨side, begins⟩ := allowed
        simp only [guardSide, even, ite_true, Bool.and_eq_true, decide_eq_true_eq] at side
        obtain ⟨⟨owner, promoting⟩, staged⟩ := side
        have named : id = promoteOp (id / 2) := by
          have split := Nat.div_add_mod id 2
          rw [even] at split
          exact split.symm
        obtain ⟨r, row, phase⟩ := (Sess.sat_iff _ _).mp promoting
        have phase : r.phase = .promoting := of_decide_eq_true phase
        have closed := (b.base.loc (id / 2)).verified_closed row
          (by simp [phase, Phase.pastVerify]) (by simp [phase, Phase.winding])
        have kind : kind = .put r.declared := by
          simpa [closed, Stage.closedBody] using staged.symm
        subst kind
        have fresh : s.recorded (id / 2) = none := by
          cases found : s.recorded (id / 2) with
          | none => rfl
          | some tok =>
            have resolved := st.spent (id / 2) (by simp [found])
            rw [← named] at resolved
            exact absurd resolved (resolved_not_begun begins)
        let tok : Token :=
          ⟨id / 2, r.version, su.key, r.declared,
            s.base.guard.now + 1 + su.cfg.tm.permitLifetime⟩
        have signs : Allowed su s (.reissue (id / 2) (s.base.guard.now + 1)) := promoting
        have signed : apply su s (.reissue (id / 2) (s.base.guard.now + 1)) =
            { s with issued := tok :: s.issued } := by
          simp [apply, row, tok]
        have accepts : Allowed su { s with issued := tok :: s.issued } (.promote tok) := by
          refine ⟨.inl (List.mem_cons_self ..), rfl, owner, fresh, ?_, ?_⟩
          · show s.base.guard.now < s.base.guard.now + 1 + su.cfg.tm.permitLifetime
            exact Nat.lt_of_lt_of_le (Nat.lt_succ_self _) (Nat.le_add_right _ _)
          · show Effect.Allowed su.cfg.guard s.base.guard
              (.begin (promoteOp (id / 2)) (.put r.declared))
            rw [← named]
            exact begins
        refine ⟨apply su { s with issued := tok :: s.issued } (.promote tok),
          .tail (.single ⟨_, signs, signed.symm⟩) ⟨_, accepts, rfl⟩, ?_⟩
        show Hub.Upload.apply su.cfg s.base
            (.guard (.begin (promoteOp (id / 2)) (.put r.declared))) = _
        rw [← named]
      | _ => simp [isPromotion] at quiet
    | _ => simp [isPromotion] at quiet

/-- A run of `Hub.Upload.Complete`, from the stores of any state of the
token protocol that satisfies the invariants, is matched by a run of the
token protocol ending in the same stores. -/
theorem lift_from (valid : su.cfg.Valid) (sound : su.unforgeable = true)
    {a u : Hub.Upload.State} (run : Star (Hub.Upload.Step su.cfg) a u) :
    ∀ s : State, a = s.base → Bound su s → Settled su s →
      ∃ t, Star (Step su) s t ∧ t.base = u ∧ Bound su t ∧ Settled su t := by
  induction run with
  | refl =>
    intro s same b st
    exact ⟨s, .refl s, same.symm, b, st⟩
  | tail _ h ih =>
    intro s same b st
    obtain ⟨t, taken, base, bt, stt⟩ := ih s same b st
    subst base
    obtain ⟨t', more, base'⟩ := lift_step bt stt h
    exact ⟨t', taken.trans more, base', bt.star valid sound more, stt.star more⟩

/-- Every run of the atomic protocol from a reachable state of the token
protocol is matched by a run of the token protocol. -/
theorem lift (valid : su.cfg.Valid) (sound : su.unforgeable = true)
    (reached : Star (Step su) .init s) {u : Hub.Upload.State}
    (run : Star (Hub.Upload.Step su.cfg) s.base u) : ∃ t, Star (Step su) s t ∧ t.base = u := by
  obtain ⟨t, taken, base, _, _⟩ :=
    lift_from valid sound run s rfl (Bound.reach valid sound reached) (Settled.reach reached)
  exact ⟨t, taken, base⟩

/-- Whatever the atomic protocol can reach from a reachable state, the token
protocol can reach. -/
theorem canReach_lift (valid : su.cfg.Valid) (sound : su.unforgeable = true)
    (reached : Star (Step su) .init s) {goal : Hub.Upload.State → Prop}
    (can : CanReach (Hub.Upload.Step su.cfg) goal s.base) :
    CanReach (Step su) (fun t => goal t.base) s := by
  obtain ⟨u, run, good⟩ := can
  obtain ⟨t, taken, base⟩ := lift valid sound reached run
  refine ⟨t, taken, ?_⟩
  show goal t.base
  rw [base]
  exact good

/-! ## The exits, with tokens -/

/-- Every admitted session can reach a terminal row with its journal
deleted, in the token protocol. -/
theorem session_can_finish (valid : su.cfg.Valid) (sound : su.unforgeable = true)
    (reached : Star (Step su) .init s) {i : Nat} {r : Row}
    (row : (s.base.sess i).row = some r) :
    CanReach (Step su) (fun t => (t.base.sess i).deletedJ = true) s :=
  canReach_lift valid sound reached
    (Hub.Upload.session_can_finish valid (inv valid sound reached) row)

/-- The final key can always be freed: no reservation and no pending
intent. -/
theorem key_can_be_freed (valid : su.cfg.Valid) (sound : su.unforgeable = true)
    (reached : Star (Step su) .init s) :
    CanReach (Step su) (fun t => t.base.owner = none ∧ t.base.guard.pending = none) s :=
  canReach_lift valid sound reached (Hub.Upload.key_can_be_freed valid (inv valid sound reached))

/-- A later session whose book is open can come to hold the reservation. -/
theorem later_session_can_reserve (valid : su.cfg.Valid) (sound : su.unforgeable = true)
    (reached : Star (Step su) .init s) {j : Nat}
    (admitted : (s.base.sess j).row.isSome = true) («open» : s.base.barred j = false) :
    CanReach (Step su) (fun t => t.base.owner = some j) s :=
  canReach_lift valid sound reached
    (Hub.Upload.later_session_can_reserve valid (inv valid sound reached) admitted «open»)

/-- At rest the outcome is on record: a `promoting` row whose token the guard
recorded, with no intent pending for it, has the guard's receipt for its
promotion, which is what `commit` or `rollback` reads. -/
theorem recorded_has_outcome (b : Bound su s) (st : Settled su s) {i : Nat} {r : Row}
    (row : (s.base.sess i).row = some r) (promoting : r.phase = .promoting) {tok : Token}
    (recorded : s.recorded i = some tok)
    (rest : ∀ p, s.base.guard.pending = some p → p.id ≠ promoteOp i) :
    ∃ rc, s.base.guard.receipts (promoteOp i) = some rc := by
  rcases st.spent i (by simp [recorded]) with ⟨p, pending, mine⟩ | receipt | marked
  · exact absurd mine (rest p pending)
  · exact receipt
  · have terminal := b.base.doneTerminal i marked
    simp [Sess.sat, row, promoting, Phase.terminal] at terminal

end Hub.Upload.Token
