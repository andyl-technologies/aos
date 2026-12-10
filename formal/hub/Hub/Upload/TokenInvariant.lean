import Hub.Upload.Token

/-!
# What the token guarantees

`Hub.Upload.Token` replaces the guard's read of the session row by the check
of a signed token. This module proves that the replacement loses nothing:
with an unforgeable signature, every state the token protocol reaches is a
state of `Hub.Upload.Complete`, reached by its steps (`refines`,
`reach_base`). So every theorem of `Hub.Upload.Safety` holds of the token
protocol, in which no step reads two stores.

## Why the token check is enough

`Bound` is the invariant. Its three parts, beside the invariant of
`Hub.Upload.Complete`, are these.

* **An unspent token describes the row as it is** (`Bound.genuine`). A token
  for this final key whose session has no recorded token belongs to a row
  that is `promoting` right now, at the token's version, admitted for the
  token's bytes. The reason is the latch: a `promoting` row leaves only by
  `commit` or `rollback`, each needs the guard's receipt for the session's
  promotion, and the guard writes that receipt only for an intent it began
  for a recorded token (`Bound.answered`). So the row cannot have moved
  while the token is unspent, however old the token is and whatever the
  clocks say.
* **A recorded token describes the row the guard acted for**
  (`Bound.bound`): its session is the one it is recorded under, its bytes are
  the admitted bytes, and while the row is `promoting` its version is the
  row's.

`promote_sound` puts these together: when the guard accepts a token, the row
is `promoting` and the staging object is closed with exactly the token's
bytes, which is what the atomic step of `Hub.Upload.Complete` read.

## What an attacker or a stale broker can do with a token

Nothing. A token that was never signed is refused (`forged_refused`). A
token for another final key, or for a session that does not hold the
reservation, is refused (`wrongKey_refused`, `unreserved_refused`). A token
past its expiry on the guard's clock is refused (`expired_refused`). A second
token for a session, the same one or a reissue, is refused for ever after
the first is recorded (`replayed_refused`). And a token that outlives its
session is dead: once the row is on the abort side no token for the session
is accepted (`abort_side_token_dead`), because a row reaches the abort side
from `promoting` only by `rollback`, which needs the guard to have recorded
a token and answered *not performed* first (`rollback_settled_first`), and
reaches it from anywhere else only if no permission was ever signed.

Expiry carries no safety argument: every theorem here holds for any clocks.
It bounds how long a token that leaked into a log or a crashed process's
memory is of any use, which is why the guard checks it.

## A forgeable scheme

`forgeable_promotes_unpermitted` is the run a broken signature allows: the
guard begins the promotion of a session whose row never issued a
permission, the client aborts, and the final key is about to receive the
bytes of a session that is aborting.

## Theorems

* `row_frame`, `guard_frame`: which steps of `Hub.Upload.Complete` change a row,
  and which the guard.
* `Bound.init`, `Bound.step`, `Bound.reach`: the invariant holds in every reachable state.
* `promote_sound`: an accepted token implies the atomic step's conditions: the
  row is `promoting` and the staged object is closed with the token's bytes.
* `refines`, `reach_base`: every step of the token protocol is a step, or no
  step, of `Hub.Upload.Complete`.
* `inv`: the invariant of `Hub.Upload.Complete` holds in every state the token protocol reaches.
* `forged_refused`, `wrongKey_refused`, `unreserved_refused`, `expired_refused`:
  a token that fails a check does not promote.
* `recorded_kept`, `replayed_refused`: a recorded token is never replaced, and
  no second token is accepted for its session.
* `promote_binds`: an accepted token names the row's current version and admitted bytes.
* `abort_side_token_dead`: no token is accepted for a session on the abort side.
* `rollback_settled_first`: a rollback is accepted only after the guard recorded
  a token and answered not performed.
* `promotion_begins_by_token`: a promotion intent appears at the guard only by `promote`.
* `landing_needs_token`: a request that can still take effect at the final key
  belongs to an intent whose promotion has a recorded token for the admitted
  bytes.
* `committed_holds_admitted`: a committed session's final key holds the admitted
  bytes, in the token protocol.
* `row_guard_agree`: the row, the guard's receipt, and the recorded token never disagree.
* `forgeable_promotes_unpermitted`: with a forgeable signature, the guard
  promotes a session that was never permitted and then aborts.
* `unforgeable_refuses_same_run`: with an unforgeable signature the same run
  refuses the token and leaves nothing pending.
-/

namespace Hub.Upload.Token

open Hub.Store (Body)

variable {su : Setup} {s t : State}

/-! ## Which steps touch what -/

/-- A step of `Hub.Upload.Complete` leaves a session's row as it was unless
it is a row transition or the admission of that session. -/
theorem row_frame (cfg : Config) (b : Hub.Upload.State) (e : Hub.Upload.Event) (k : SessId) :
    ((Hub.Upload.apply cfg b e).sess k).row = (b.sess k).row ∨ (∃ op, e = .sql k op) ∨
      ∃ declared pins expiresAt now, e = .admit k declared pins expiresAt now := by
  cases e with
  | sql j op =>
    by_cases h : k = j
    · subst h
      exact .inr (.inl ⟨op, rfl⟩)
    · left
      cases held : (b.sess j).row <;> simp [Hub.Upload.apply, held, State.put, h]
  | admit j declared pins expiresAt now =>
    by_cases h : k = j
    · subst h
      exact .inr (.inr ⟨_, _, _, _, rfl⟩)
    · left
      simp [Hub.Upload.apply, State.put, h]
  | reserve j => exact .inl rfl
  | guard g => exact .inl rfl
  | ack j => exact .inl rfl
  | release j => exact .inl rfl
  | upload j content | freezeJ j | closeBegin j | closeLand j | closeDrop j | closeFinish j
  | closeGiveUp j | verify j | retainAbortJ j | cleanBegin j | cleanLand j | cleanDrop j
  | cleanFinish j | cleanGiveUp j | recordLeak j size | markSettled j | deleteJournal j =>
    left
    by_cases h : k = j
    · subst h
      simp [Hub.Upload.apply, State.put]
    · simp [Hub.Upload.apply, State.put, h]

/-- A step of `Hub.Upload.Complete` leaves the guard as it was unless it is
a step of the guard. -/
theorem guard_frame (cfg : Config) (b : Hub.Upload.State) (e : Hub.Upload.Event) :
    (Hub.Upload.apply cfg b e).guard = b.guard ∨ ∃ g, e = .guard g := by
  cases e with
  | guard g => exact .inr ⟨g, rfl⟩
  | sql j op =>
    left
    cases held : (b.sess j).row <;> simp [Hub.Upload.apply, held, State.put]
  | _ => exact .inl rfl

/-- A token in the network after a step of `Hub.Upload.Complete` was there
before, or the step is a `permit` and the token is the one it signs. -/
theorem issued_step {e : Hub.Upload.Event} {tok : Token}
    (member : tok ∈ (apply su s (.step e)).issued) :
    tok ∈ s.issued ∨ ∃ i expected current now r, e = .sql i (.permit expected current now) ∧
      (s.base.sess i).row = some r ∧
      tok = ⟨i, r.version + 1, su.key, r.declared, now + su.cfg.tm.permitLifetime⟩ := by
  cases e with
  | sql i op =>
    cases op with
    | permit expected current now =>
      cases held : (s.base.sess i).row with
      | none =>
        left
        simpa [apply, permitToken, held] using member
      | some r =>
        simp only [apply, permitToken, held, Option.map_some, List.mem_cons] at member
        rcases member with rfl | member
        · exact .inr ⟨i, expected, current, now, r, rfl, held, rfl⟩
        · exact .inl member
    | _ =>
      left
      simpa [apply, permitToken] using member
  | _ =>
    left
    simpa [apply, permitToken] using member

/-- A row that has left `admitted` and `staged_verified` never returns to
them, and never enters `promoting` again. -/
theorem after_begun {tm : Timing} {r : Row} {op : Op} (can : r.Can tm op)
    (pastAdmitted : r.phase ≠ .admitted) (pastVerified : r.phase ≠ .stagedVerified) :
    (r.after tm op).phase ≠ .admitted ∧ (r.after tm op).phase ≠ .stagedVerified ∧
      ((r.after tm op).phase = .promoting → False) := by
  cases op <;> cases phase : r.phase <;> simp_all [Row.Can, Row.after]

/-! ## The invariant -/

/-- What holds in every state the token protocol reaches, given an
unforgeable signature. -/
structure Bound (su : Setup) (s : State) : Prop where
  /-- The stores satisfy the invariant of `Hub.Upload.Complete`. -/
  base : Inv su.cfg s.base
  /-- A token for this key whose session has no recorded token belongs to a
  row that is `promoting` now, at the token's version, admitted for the
  token's bytes. -/
  genuine : ∀ tok ∈ s.issued, tok.key = su.key → s.recorded tok.session = none →
    ∃ r, (s.base.sess tok.session).row = some r ∧ r.phase = .promoting ∧
      tok.version = r.version ∧ tok.body = r.declared
  /-- A session whose promotion is pending or answered at the guard has a
  recorded token. -/
  answered : ∀ i : Nat,
    (∃ p, s.base.guard.pending = some p ∧ p.id = promoteOp i) ∨
      (∃ rc, s.base.guard.receipts (promoteOp i) = some rc) → s.recorded i ≠ none
  /-- A recorded token is recorded under its own session, names the admitted
  bytes of a row that has issued a permission, and names the row's version
  while the row is `promoting`. -/
  bound : ∀ i tok, s.recorded i = some tok →
    tok.session = i ∧ ∃ r, (s.base.sess i).row = some r ∧ tok.body = r.declared ∧
      r.phase ≠ .admitted ∧ r.phase ≠ .stagedVerified ∧
      (r.phase = .promoting → tok.version = r.version)

/-- The empty state satisfies the invariant. -/
theorem Bound.init : Bound su .init where
  base := Inv.init
  genuine := fun _ member => nomatch member
  answered := by
    intro i found
    rcases found with ⟨p, pending, _⟩ | ⟨rc, receipt⟩
    · cases pending
    · cases receipt
  bound := fun _ _ recorded => nomatch recorded

/-- An accepted token implies what the atomic step of `Hub.Upload.Complete`
read from the row: the guard's step is allowed there. The row is
`promoting`, the reservation is the session's, and the staged object is
closed with exactly the token's bytes. -/
theorem promote_sound (sound : su.unforgeable = true) (b : Bound su s) {tok : Token}
    (allowed : Allowed su s (.promote tok)) :
    Hub.Upload.Allowed su.cfg s.base (.guard (.begin (promoteOp tok.session) (.put tok.body))) := by
  obtain ⟨signed, key, owner, fresh, _, begins⟩ := allowed
  have member : tok ∈ s.issued := by
    rcases signed with member | forgeable
    · exact member
    · rw [sound] at forgeable
      cases forgeable
  obtain ⟨r, row, promoting, _, body⟩ := b.genuine tok member key fresh
  have closed := (b.base.loc tok.session).verified_closed row
    (by simp [promoting, Phase.pastVerify]) (by simp [promoting, Phase.winding])
  obtain ⟨even, half⟩ := promoteOp_even tok.session
  refine ⟨?_, begins⟩
  simp [guardSide, even, half, owner, Sess.sat, row, promoting, closed, Stage.closedBody, body]

/-- Every step keeps the invariant. -/
theorem Bound.step (valid : su.cfg.Valid) (sound : su.unforgeable = true) (b : Bound su s)
    {e : Event} (allowed : Allowed su s e) : Bound su (apply su s e) := by
  cases e with
  | step e =>
    obtain ⟨quiet, allowed⟩ := allowed
    have moved : Hub.Upload.Step su.cfg s.base (Hub.Upload.apply su.cfg s.base e) :=
      ⟨e, allowed, rfl⟩
    refine ⟨b.base.step valid moved, ?_, ?_, ?_⟩
    · intro tok member key fresh
      rcases issued_step member with member | ⟨i, expected, current, now, r, rfl, held, rfl⟩
      · obtain ⟨r, row, promoting, version, body⟩ := b.genuine tok member key fresh
        rcases row_frame su.cfg s.base e tok.session with same | ⟨op, rfl⟩ | ⟨_, _, _, _, rfl⟩
        · exact ⟨r, same ▸ row, promoting, version, body⟩
        · exfalso
          simp only [Hub.Upload.Allowed, row] at allowed
          refine b.answered tok.session (.inr ?_) fresh
          rcases promoting_exits promoting allowed.1 with ⟨_, _, _, rfl⟩ | ⟨_, rfl⟩
          · have found := allowed.2
            simp only [evidence, decide_eq_true_eq] at found
            cases receipt : s.base.guard.receipts (promoteOp tok.session) with
            | none => simp [receipt] at found
            | some rc => exact ⟨rc, rfl⟩
          · have found := allowed.2
            simp only [evidence, decide_eq_true_eq] at found
            cases receipt : s.base.guard.receipts (promoteOp tok.session) with
            | none => simp [receipt] at found
            | some rc => exact ⟨rc, rfl⟩
        · simp [Hub.Upload.Allowed, conditions, row] at allowed
      · exact ⟨_, sql_row held _, rfl, rfl, rfl⟩
    · intro i found
      show s.recorded i ≠ none
      rcases guard_frame su.cfg s.base e with same | ⟨g, rfl⟩
      · exact b.answered i (by simpa only [apply, same] using found)
      · have begins := allowed.2
        rcases found with ⟨p, pending, mine⟩ | ⟨rc, receipt⟩
        · by_cases isBegin : ∃ id kind, g = .begin id kind
          · obtain ⟨id, kind, rfl⟩ := isBegin
            have named : p.id = id := by
              have eq : some (Effect.Intent.mk id kind s.base.guard.attempts none) = some p := pending
              cases eq
              rfl
            have odd : ¬id % 2 = 0 := by simpa [isPromotion] using quiet
            rw [← named, mine] at odd
            exact absurd (promoteOp_even i).1 odd
          · have notBegin : ∀ id kind, g ≠ .begin id kind :=
              fun id kind eq => isBegin ⟨id, kind, eq⟩
            obtain ⟨q, was, same, _⟩ := pending_kept notBegin begins pending
            exact b.answered i (.inl ⟨q, was, same.trans mine⟩)
        · cases receipt_origin b.base.guardInv b.base.stamped begins receipt with
          | kept was held _ _ => exact b.answered i (.inr ⟨was, held⟩)
          | recorded p pending mine _ _ _ => exact b.answered i (.inl ⟨p, pending, mine⟩)
    · intro i tok recorded
      obtain ⟨session, r, row, body, pastAdmitted, pastVerified, version⟩ := b.bound i tok recorded
      refine ⟨session, ?_⟩
      cases row_step moved i with
      | same unchanged => exact ⟨r, unchanged ▸ row, body, pastAdmitted, pastVerified, version⟩
      | admitted fresh _ _ _ _ =>
        rw [row] at fresh
        cases fresh
      | moved r' op held can after =>
        rw [row] at held
        cases held
        obtain ⟨a, v, p⟩ := after_begun can pastAdmitted pastVerified
        exact ⟨_, after, by rw [Row.after_declared]; exact body, a, v, fun h => absurd h p⟩
  | reissue i now =>
    have promoting := (Sess.sat_iff _ _).mp allowed
    obtain ⟨r, row, phase⟩ := promoting
    have phase : r.phase = .promoting := of_decide_eq_true phase
    simp only [apply, row]
    refine ⟨b.base, ?_, b.answered, b.bound⟩
    intro tok member key fresh
    rcases List.mem_cons.mp member with rfl | member
    · exact ⟨r, row, phase, rfl, rfl⟩
    · exact b.genuine tok member key fresh
  | foreign tok =>
    refine ⟨b.base, ?_, b.answered, b.bound⟩
    intro other member key fresh
    rcases List.mem_cons.mp member with rfl | member
    · exact absurd key allowed
    · exact b.genuine other member key fresh
  | promote tok =>
    have begins := promote_sound sound b allowed
    obtain ⟨signed, key, owner, fresh, _, _⟩ := allowed
    have member : tok ∈ s.issued := by
      rcases signed with member | forgeable
      · exact member
      · rw [sound] at forgeable
        cases forgeable
    obtain ⟨r, row, promoting, version, body⟩ := b.genuine tok member key fresh
    refine ⟨b.base.step valid ⟨_, begins, rfl⟩, ?_, ?_, ?_⟩
    · intro other member key unspent
      have differs : other.session ≠ tok.session := by
        intro same
        simp [apply, same] at unspent
      have unspent : s.recorded other.session = none := by
        simpa [apply, differs] using unspent
      exact b.genuine other member key unspent
    · intro i found
      by_cases h : i = tok.session
      · simp [apply, h]
      · have kept : s.recorded i ≠ none := by
          rcases found with ⟨p, pending, mine⟩ | ⟨rc, receipt⟩
          · exfalso
            have eq : some (Effect.Intent.mk (promoteOp tok.session) (.put tok.body)
                s.base.guard.attempts none) = some p := pending
            cases eq
            exact h (promoteOp_injective mine).symm
          · exact b.answered i (.inr ⟨rc, receipt⟩)
        simpa [apply, h] using kept
    · intro i other recorded
      by_cases h : i = tok.session
      · subst h
        have same : other = tok := by simpa [apply] using recorded.symm
        subst same
        exact ⟨rfl, r, row, body, by simp [promoting], by simp [promoting], fun _ => version⟩
      · have was : s.recorded i = some other := by simpa [apply, h] using recorded
        exact b.bound i other was

/-- The invariant holds in every reachable state. -/
theorem Bound.reach (valid : su.cfg.Valid) (sound : su.unforgeable = true)
    (run : Star (Step su) .init s) : Bound su s := by
  refine Star.invariant (inv := Bound su) ?_ run Bound.init
  rintro a b bound ⟨e, allowed, rfl⟩
  exact bound.step valid sound allowed

/-! ## The token protocol is the protocol -/

/-- Every step of the token protocol is one step of `Hub.Upload.Complete`,
or leaves its stores untouched. -/
theorem refines (sound : su.unforgeable = true) (b : Bound su s) (h : Step su s t) :
    Star (Hub.Upload.Step su.cfg) s.base t.base := by
  obtain ⟨e, allowed, rfl⟩ := h
  cases e with
  | step e => exact .single ⟨e, allowed.2, rfl⟩
  | reissue i now =>
    simp only [apply]
    cases (s.base.sess i).row <;> exact .refl _
  | foreign tok => exact .refl _
  | promote tok => exact .single ⟨_, promote_sound sound b allowed, rfl⟩

/-- Every state the token protocol reaches is a state of
`Hub.Upload.Complete`. -/
theorem reach_base (valid : su.cfg.Valid) (sound : su.unforgeable = true)
    (run : Star (Step su) .init s) : Star (Hub.Upload.Step su.cfg) .init s.base := by
  induction run with
  | refl => exact .refl _
  | tail before h ih => exact ih.trans (refines sound (Bound.reach valid sound before) h)

/-- The invariant of `Hub.Upload.Complete` holds in every state the token
protocol reaches, so every theorem of `Hub.Upload.Safety` applies. -/
theorem inv (valid : su.cfg.Valid) (sound : su.unforgeable = true)
    (run : Star (Step su) .init s) : Inv su.cfg s.base :=
  (Bound.reach valid sound run).base

/-! ## Tokens that do not promote -/

/-- A token that was never signed is refused. -/
theorem forged_refused (sound : su.unforgeable = true) {tok : Token}
    (never : tok ∉ s.issued) : ¬Allowed su s (.promote tok) := by
  rintro ⟨signed, _⟩
  rcases signed with member | forgeable
  · exact never member
  · rw [sound] at forgeable
    cases forgeable

/-- A token for another final key is refused, whoever signed it. -/
theorem wrongKey_refused {tok : Token} (other : tok.key ≠ su.key) :
    ¬Allowed su s (.promote tok) :=
  fun allowed => other allowed.2.1

/-- A token for a session that does not hold the reservation is refused. -/
theorem unreserved_refused {tok : Token} (free : s.base.owner ≠ some tok.session) :
    ¬Allowed su s (.promote tok) :=
  fun allowed => free allowed.2.2.1

/-- A token past its expiry on the guard's clock is refused. -/
theorem expired_refused {tok : Token} (late : tok.expires ≤ s.base.guard.now) :
    ¬Allowed su s (.promote tok) := by
  intro allowed
  have live := allowed.2.2.2.2.1
  simp only [Hub.Time] at *
  omega

/-- A recorded token is never removed or replaced. -/
theorem recorded_kept (run : Star (Step su) s t) {i : SessId} {tok : Token}
    (recorded : s.recorded i = some tok) : t.recorded i = some tok := by
  induction run with
  | refl => exact recorded
  | tail _ h ih =>
    obtain ⟨e, allowed, rfl⟩ := h
    cases e with
    | step e => exact ih
    | reissue j now =>
      simp only [apply]
      split <;> exact ih
    | foreign other => exact ih
    | promote other =>
      have fresh := allowed.2.2.2.1
      have differs : i ≠ other.session := by
        intro same
        rw [← same, ih] at fresh
        cases fresh
      simpa [apply, differs] using ih

/-- Once a token is recorded for a session, no token for that session is
ever accepted again: not the same one, not a reissue, not after any number
of other steps. -/
theorem replayed_refused (run : Star (Step su) s t) {i : SessId} {first : Token}
    (recorded : s.recorded i = some first) {tok : Token} (same : tok.session = i) :
    ¬Allowed su t (.promote tok) := by
  intro allowed
  have fresh := allowed.2.2.2.1
  rw [same, recorded_kept run recorded] at fresh
  cases fresh

/-- An accepted token names the row as it is: `promoting`, at the token's
version, admitted for the token's bytes, with the staged object closed
holding exactly those bytes. -/
theorem promote_binds (sound : su.unforgeable = true) (b : Bound su s) {tok : Token}
    (allowed : Allowed su s (.promote tok)) :
    ∃ r, (s.base.sess tok.session).row = some r ∧ r.phase = .promoting ∧
      tok.version = r.version ∧ tok.body = r.declared ∧
      (s.base.sess tok.session).stage = .closed tok.body := by
  obtain ⟨signed, key, _, fresh, _, _⟩ := allowed
  have member : tok ∈ s.issued := by
    rcases signed with member | forgeable
    · exact member
    · rw [sound] at forgeable
      cases forgeable
  obtain ⟨r, row, promoting, version, body⟩ := b.genuine tok member key fresh
  have closed := (b.base.loc tok.session).verified_closed row
    (by simp [promoting, Phase.pastVerify]) (by simp [promoting, Phase.winding])
  exact ⟨r, row, promoting, version, body, body ▸ closed⟩

/-- No token is accepted for a session on the abort side: not one that
outlived a rollback, and not one for a session that aborted before any
permission was signed. -/
theorem abort_side_token_dead (sound : su.unforgeable = true) (b : Bound su s) {tok : Token}
    {r : Row} (row : (s.base.sess tok.session).row = some r) (side : r.phase.abortSide = true) :
    ¬Allowed su s (.promote tok) := by
  intro allowed
  obtain ⟨r', row', promoting, _⟩ := promote_binds sound b allowed
  rw [row] at row'
  cases row'
  simp [promoting, Phase.abortSide] at side

/-- A rollback is accepted only after the guard recorded a token for the
session and answered its promotion as not performed. The key is settled
through the guard before the row leaves `promoting`. -/
theorem rollback_settled_first (b : Bound su s) {i expected : Nat}
    (allowed : Allowed su s (.step (.sql i (.rollback expected)))) :
    (∃ tok, s.recorded i = some tok) ∧
      ∃ rc, s.base.guard.receipts (promoteOp i) = some rc ∧ rc.result = .notPerformed := by
  have allowed := allowed.2
  simp only [Hub.Upload.Allowed] at allowed
  cases row : (s.base.sess i).row with
  | none => simp [row] at allowed
  | some r =>
    simp only [row, evidence, decide_eq_true_eq] at allowed
    cases receipt : s.base.guard.receipts (promoteOp i) with
    | none => simp [receipt] at allowed
    | some rc =>
      have result : rc.result = .notPerformed := by simpa [receipt] using allowed.2
      have recorded := b.answered i (.inr ⟨rc, receipt⟩)
      cases found : s.recorded i with
      | none => exact absurd found recorded
      | some tok => exact ⟨⟨tok, rfl⟩, rc, rfl, result⟩

/-- A promotion intent appears at the guard only by `promote`: after any
step, a pending promotion was pending before, or the step is the guard
accepting a token for that session. -/
theorem promotion_begins_by_token {e : Event} (allowed : Allowed su s e) {p : Effect.Intent}
    {i : Nat} (pending : (apply su s e).base.guard.pending = some p) (mine : p.id = promoteOp i) :
    (∃ q, s.base.guard.pending = some q ∧ q.id = promoteOp i) ∨
      ∃ tok, e = .promote tok ∧ tok.session = i := by
  cases e with
  | step e =>
    obtain ⟨quiet, allowed⟩ := allowed
    rcases guard_frame su.cfg s.base e with same | ⟨g, rfl⟩
    · exact .inl ⟨p, by simpa only [apply, same] using pending, mine⟩
    · by_cases isBegin : ∃ id kind, g = .begin id kind
      · obtain ⟨id, kind, rfl⟩ := isBegin
        exfalso
        have named : p.id = id := by
          have eq : some (Effect.Intent.mk id kind s.base.guard.attempts none) = some p := pending
          cases eq
          rfl
        have odd : ¬id % 2 = 0 := by simpa [isPromotion] using quiet
        rw [← named, mine] at odd
        exact odd (promoteOp_even i).1
      · have notBegin : ∀ id kind, g ≠ .begin id kind := fun id kind eq => isBegin ⟨id, kind, eq⟩
        obtain ⟨q, was, same, _⟩ := pending_kept notBegin allowed.2 pending
        exact .inl ⟨q, was, same.trans mine⟩
  | reissue j now =>
    left
    simp only [apply] at pending
    split at pending <;> exact ⟨p, pending, mine⟩
  | foreign tok => exact .inl ⟨p, pending, mine⟩
  | promote tok =>
    right
    have eq : some (Effect.Intent.mk (promoteOp tok.session) (.put tok.body)
        s.base.guard.attempts none) = some p := pending
    cases eq
    exact ⟨tok, rfl, promoteOp_injective mine⟩

/-! ## The headline theorems, with separate actors -/

/-- A request that can still take effect at the final key belongs to the
guard's pending intent. If that intent is a session's promotion, the guard
holds a recorded token for the session; the token names the row's version
and the admitted bytes; the row is `promoting`; and the request writes
exactly those bytes. -/
theorem landing_needs_token (b : Bound su s) {attempt : Nat}
    (lands : Effect.Allowed su.cfg.guard s.base.guard (.land attempt)) :
    ∃ p, s.base.guard.pending = some p ∧ p.attempt = attempt ∧
      ∀ i : Nat, p.id = promoteOp i →
        ∃ tok r, s.recorded i = some tok ∧ (s.base.sess i).row = some r ∧
          r.phase = .promoting ∧ tok.version = r.version ∧ tok.body = r.declared ∧
          p.kind = .put tok.body := by
  obtain ⟨p, pending, mine, promotion⟩ := landing_is_reserved_promotion b.base lands
  refine ⟨p, pending, mine, ?_⟩
  intro i named
  obtain ⟨r, row, promoting, _, kind⟩ := promotion i named
  have recorded := b.answered i (.inl ⟨p, pending, named⟩)
  cases found : s.recorded i with
  | none => exact absurd found recorded
  | some tok =>
    obtain ⟨_, r', row', body, _, _, version⟩ := b.bound i tok found
    rw [row] at row'
    cases row'
    exact ⟨tok, r, rfl, row, promoting, version promoting, body, body ▸ kind⟩

/-- In the token protocol, a committed session's final key holds exactly the
admitted bytes at the incarnation the row records. -/
theorem committed_holds_admitted (valid : su.cfg.Valid) (sound : su.unforgeable = true)
    (run : Star (Step su) .init s) {i : Nat} {r : Row} (row : (s.base.sess i).row = some r)
    (committed : r.phase = .committed) :
    ∃ incarnation upload, r.final = some (incarnation, upload) ∧
      Holds s.base.guard incarnation upload r.declared :=
  Hub.Upload.committed_holds_admitted (inv valid sound run) row committed

/-- The row, the guard, and the recorded token never disagree. A committed
row names an incarnation at which the admitted bytes hold. A row on the
abort side has no completion receipt and the guard never answered its
promotion as stored. A promotion the guard answered as stored belongs to a
row that is `promoting` or `committed`. And a recorded token names the
admitted bytes, and the row's version while it is `promoting`. -/
theorem row_guard_agree (b : Bound su s) {i : Nat} {r : Row}
    (row : (s.base.sess i).row = some r) :
    (r.phase = .committed → ∃ incarnation upload, r.final = some (incarnation, upload) ∧
      Holds s.base.guard incarnation upload r.declared) ∧
    (r.phase.abortSide = true → r.final = none ∧
      ∀ rc incarnation upload, s.base.guard.receipts (promoteOp i) = some rc →
        rc.result ≠ .stored incarnation upload) ∧
    (∀ rc incarnation upload, s.base.guard.receipts (promoteOp i) = some rc →
      rc.result = .stored incarnation upload → r.phase = .promoting ∨ r.phase = .committed) ∧
    (∀ tok, s.recorded i = some tok →
      tok.body = r.declared ∧ (r.phase = .promoting → tok.version = r.version)) := by
  refine ⟨Hub.Upload.committed_holds_admitted b.base row, ?_, ?_, ?_⟩
  · intro side
    have never := abort_side_never_promoted b.base row side
    exact ⟨never.1, never.2.1⟩
  · intro rc incarnation upload receipt stored
    obtain ⟨r', row', _, landed⟩ := b.base.receiptPromote i rc receipt
    rw [row] at row'
    cases row'
    exact (landed incarnation upload stored).1
  · intro tok recorded
    obtain ⟨_, r', row', body, _, _, version⟩ := b.bound i tok recorded
    rw [row] at row'
    cases row'
    exact ⟨body, version⟩

/-! ## A forgeable signature -/

/-- The refusal of each step of a replay, or `none` where the step was
accepted. -/
def refusals {ε : Type} : List (Except ε Unit) → List (Option ε)
  | [] => []
  | .ok () :: rest => none :: refusals rest
  | .error why :: rest => some why :: refusals rest

/-- A session is admitted, uploaded, frozen, closed, verified, and holds the
reservation, but no permission was ever signed. A made-up token is presented
and the client then aborts. -/
def forgedRun : List Event :=
  [.step (.admit 1 ⟨7, 100⟩ 1 1000 0), .step (.upload 1 ⟨7, 100⟩),
   .step (.sql 1 (.freeze 1 1 10)), .step (.freezeJ 1), .step (.closeBegin 1),
   .step (.closeLand 1), .step (.closeFinish 1), .step (.verify 1),
   .step (.sql 1 (.stageVerified 2 1 10)), .step (.reserve 1),
   .promote ⟨1, 4, 0, ⟨7, 100⟩, 5000⟩, .step (.sql 1 (.abort 3))]

/-- The deployed constants with a signature anyone can produce. -/
def Setup.forgeable : Setup := ⟨Config.standard, 0, false⟩

/-- With a forgeable signature the guard accepts a token nobody signed. The
row was never `promoting`, so the client's abort is accepted afterwards, and
the guard is left with a pending promotion for a session that is aborting. -/
theorem forgeable_promotes_unpermitted :
    refusals (run Setup.forgeable .init forgedRun).1 = List.replicate 12 none ∧
      ((run Setup.forgeable .init forgedRun).2.base.sess 1).row.map (·.phase) =
        some .abortPending ∧
      (run Setup.forgeable .init forgedRun).2.base.guard.pending.map (·.id) =
        some (promoteOp 1) := by
  decide

/-- With an unforgeable signature the same token is refused, and the session
aborts with nothing pending at the guard. -/
theorem unforgeable_refuses_same_run :
    refusals (run Setup.standard .init forgedRun).1 =
        List.replicate 10 none ++ [some .forged, none] ∧
      (run Setup.standard .init forgedRun).2.base.guard.pending.isNone = true := by
  decide

end Hub.Upload.Token
