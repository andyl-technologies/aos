import Hub.Authority.Revocation
import Hub.Effect.System

/-!
# Exits

An authority lives for years. This module proves that none of its states is
a trap: whatever has happened, an operator can still close it, reopen it, or
retire it, and the issuer can still issue. The theorems are of the form
`CanReach`: from the given state some continuation of the protocol reaches the
goal. They promise no schedule, only that the way is never shut.

**The authority alone** (`Hub.Authority.Revocation` under the specified
rules):

* an authority that is not retired can always be blocked (`can_block`) and
  can always be retired (`can_retire`), at once: a denial waits for nothing;
* a blocked authority can always be admitted again (`can_reopen`): the cutoff
  is a fixed instant, time passes, and the admission is then accepted. The
  alternative exit, retirement, is `can_retire`;
* issuance never deadlocks (`issuance_never_deadlocks`): from every state
  that is not retired a new lease can be issued and returned. When the
  admission's evidence has expired the way is to block, wait for the cutoff,
  and admit again with fresh evidence.

Retirement is the one terminal state, and it is terminal on purpose
(`Issuer.retired_terminal`).

**The authority and its keys together.** `World` pairs the authority with the
per-key guards of `Hub.Effect`. A step of the world is a step of the authority
or a step of one key's guard; neither reads the other's state. So an unknown
outcome at one key blocks nothing else:

* the issuer's guards take no key's state as input, and a new lease can be
  issued without any key moving (`issuance_despite_unknown_keys`);
* every other key's guard is allowed exactly what it was allowed
  (`unknown_key_blocks_no_other_key`);
* the key itself can always end its fence, by the settlement of `Hub.Effect`,
  without the authority moving (`key_fence_ends`).

The converse also holds and matters: nothing the authority does (denial,
cutoff, reopening, retirement) clears a key's pending intent
(`authority_step_keeps_keys`). A cutoff is not a drain.

## Theorems

* `apply_command`: what an accepted command does to the state.
* `publish_step`: a publication the journal accepts is a step of the system.
* `reach_denied`: unless retired, the journal can be denied with any denying decision.
* `reach_blocked`, `reach_admitted`, `reach_issued`: the three legs of every
  exit, with what each preserves.
* `can_block`: an authority that is not retired can always be blocked.
* `can_retire`: an authority that is not retired can always be retired.
* `can_reopen`: a blocked authority can always be admitted again after its cutoff.
* `issuance_never_deadlocks`: unless retired, a new lease can always be issued and returned.
* `World.lift_authority`, `World.lift_keys`: runs of the authority and of the
  keys are runs of the world.
* `step_moves_one_side`: a step of the world moves the authority or one key, never both.
* `authority_step_keeps_keys`: a step that changes the journal changes no key's guard.
* `unknown_key_blocks_no_other_key`: a key's state does not change what any other key may do.
* `issuance_despite_unknown_keys`: a new lease can be issued while every key stays exactly as it is.
* `key_fence_ends`: any key can clear its pending intent while the authority and
  every other key stay as they are.
-/

namespace Hub.Authority.Exits

open Hub.Authority.Issuer
open Hub.Authority.Revocation

/-! ## Legs -/

/-- An accepted command replaces the journal, keeps the unsigned lease as
prepared, and records the admission if it made one. -/
theorem apply_command {tm : Timing} {s : State} {c : Command} {out : Outcome}
    (ran : s.journal.run tm c = .ok out) :
    apply tm s (.command c) =
      { s with journal := out.transition.next, prepared := out.lease.toList ++ s.prepared,
               openings := admissionsOf c s.instant ++ s.openings } := by
  simp only [apply, ran]

/-- A publication the journal accepts is a step of the system at an exact
reading of the instant, and leaves the journal advanced. -/
theorem publish_step {tm : Timing} {s : State} {p : Publication}
    (prepared : preparePublication tm s.journal p (Reading.exact s.instant) =
      .ok ⟨s.journal, s.journal.advance p (Reading.exact s.instant)⟩) :
    ∃ t, Step tm .strict s t ∧ t.journal = s.journal.advance p (Reading.exact s.instant) ∧
      t.instant = s.instant ∧ t.issued = s.issued := by
  have ran : s.journal.run tm (.publish p (Reading.exact s.instant)) =
      .ok ⟨⟨s.journal, s.journal.advance p (Reading.exact s.instant)⟩, none⟩ := by
    simp [Journal.run, prepared, Except.map]
  refine ⟨apply tm s (.command (.publish p (Reading.exact s.instant))),
    ⟨.command (.publish p (Reading.exact s.instant)),
      ⟨Reading.exact_qualified _, by simp [ran, Except.isOk, Except.toBool]⟩, rfl⟩, ?_⟩
  rw [apply_command ran]
  exact ⟨rfl, rfl, rfl⟩

/-- From any state whose journal is not retired, the journal can be denied
with the given decision. The sequence and the leases in circulation are
unchanged. -/
theorem reach_denied {tm : Timing} {s : State} (installed : 0 < s.journal.generation)
    (open_ : s.journal.standing ≠ .retired) {decision : Decision}
    (denial : decision.standing ≠ .admitted) :
    ∃ t, Star (Step tm .strict) s t ∧ t.journal.decision = decision ∧
      0 < t.journal.generation ∧ t.journal.lastSequence = s.journal.lastSequence ∧
      t.issued = s.issued := by
  let waited : State := { s with instant := s.instant + s.journal.clockFloor }
  have elapsed : Step tm .strict s waited := ⟨.elapse s.journal.clockFloor, trivial, rfl⟩
  have clock : (Reading.exact waited.instant).admissible tm waited.journal.clockFloor = true :=
    Reading.exact_admissible tm (Nat.le_add_left _ _)
  obtain ⟨t, moved, journal, _, issued⟩ :=
    publish_step (s := waited) (can_deny installed open_ clock denial 0)
  refine ⟨t, .tail (.single elapsed) moved, ?_, ?_, ?_, issued⟩
  · rw [journal]; rfl
  · rw [journal]; exact Nat.succ_pos _
  · rw [journal]; rfl

/-- From any state whose journal is not retired, the journal can be blocked. -/
theorem reach_blocked {tm : Timing} {s : State} (installed : 0 < s.journal.generation)
    (open_ : s.journal.standing ≠ .retired) :
    ∃ t, Star (Step tm .strict) s t ∧ t.journal.standing = .blocked ∧
      0 < t.journal.generation ∧ t.journal.lastSequence = s.journal.lastSequence ∧
      t.issued = s.issued := by
  obtain ⟨t, run, decision, rest⟩ :=
    reach_denied (tm := tm) installed open_ (decision := ⟨.blocked, 0⟩) (by simp)
  exact ⟨t, run, by simp [Journal.standing, decision], rest⟩

/-- From any state whose journal is blocked, the journal can be admitted
again: wait until the cutoff, then publish an admission with evidence that
has not expired. Afterwards the issuer's clock floor is the instant and the
evidence is still live. -/
theorem reach_admitted {tm : Timing} {s : State} (installed : 0 < s.journal.generation)
    (blocked : s.journal.standing = .blocked) :
    ∃ t, Star (Step tm .strict) s t ∧ t.journal.standing = .admitted ∧
      t.journal.lastSequence = s.journal.lastSequence ∧ t.journal.clockFloor = t.instant ∧
      t.instant < t.journal.validUntil ∧ t.issued = s.issued := by
  let wait := cutoff tm s.journal + s.journal.clockFloor
  let waited : State := { s with instant := s.instant + wait }
  have elapsed : Step tm .strict s waited := ⟨.elapse wait, trivial, rfl⟩
  have clock : (Reading.exact waited.instant).admissible tm waited.journal.clockFloor = true :=
    Reading.exact_admissible tm (by show s.journal.clockFloor ≤ s.instant + wait; omega)
  have reached : cutoff tm waited.journal ≤ (Reading.exact waited.instant).earliest := by
    show cutoff tm s.journal ≤ s.instant + wait - 0
    omega
  have live : (Reading.exact waited.instant).latest < waited.instant + 1 := by
    show waited.instant + 0 < waited.instant + 1
    omega
  obtain ⟨t, moved, journal, instant, issued⟩ :=
    publish_step (s := waited) (can_readmit installed blocked clock reached 0 live)
  refine ⟨t, .tail (.single elapsed) moved, ?_, ?_, ?_, ?_, issued⟩
  · rw [journal]; rfl
  · rw [journal]; rfl
  · rw [journal, instant]; rfl
  · rw [journal, instant]
    show waited.instant < waited.instant + 1
    omega

/-- From any state whose journal is admitted with live evidence and a clock
floor the instant has reached, a lease with the next sequence number can be
issued and returned. -/
theorem reach_issued {tm : Timing} (valid : tm.Valid) {s : State}
    (admitted : s.journal.standing = .admitted) (floor : s.journal.clockFloor ≤ s.instant)
    (live : s.instant < s.journal.validUntil) :
    ∃ t, Star (Step tm .strict) s t ∧
      ∃ l ∈ t.issued, l.sequence = s.journal.lastSequence + 1 := by
  let r := Reading.exact s.instant
  let lease := leaseOf tm s.journal 0 [] 0 (s.instant + 1) r
  have prepared := can_issue valid admitted (r := r) (Reading.exact_admissible tm floor)
    (by show s.instant + 0 < s.journal.validUntil; omega) (requested := s.instant + 1)
    (by show s.instant + 0 < s.instant + 1; omega) 0 [] 0
  have ran : s.journal.run tm (.issue s.journal.mark 0 [] 0 (s.instant + 1) r) =
      .ok ⟨⟨s.journal, s.journal.issued tm (s.instant + 1) r⟩, some lease⟩ := by
    simp [Journal.run, prepared, Except.map, lease]
  let written := apply tm s (.command (.issue s.journal.mark 0 [] 0 (s.instant + 1) r))
  have issue : Step tm .strict s written :=
    ⟨.command (.issue s.journal.mark 0 [] 0 (s.instant + 1) r),
      ⟨Reading.exact_qualified _, by simp [ran, Except.isOk, Except.toBool]⟩, rfl⟩
  have journal : written.journal = s.journal.issued tm (s.instant + 1) r := by
    show (apply tm s _).journal = _
    rw [apply_command ran]
  have held : written.prepared = lease :: s.prepared := by
    show (apply tm s _).prepared = _
    rw [apply_command ran]
    rfl
  have release : Step tm .strict written (apply tm written (.release lease)) := by
    refine ⟨.release lease, ⟨?_, ?_, ?_⟩, rfl⟩
    · rw [held]; exact List.mem_cons_self ..
    · rw [journal]; exact admitted
    · rw [journal]; rfl
  exact ⟨_, .tail (.single issue) release, lease, List.mem_cons_self .., rfl⟩

/-! ## Exits of the authority -/

/-- An authority that is not retired can always be blocked. -/
theorem can_block {tm : Timing} {s : State} (installed : 0 < s.journal.generation)
    (open_ : s.journal.standing ≠ .retired) :
    CanReach (Step tm .strict) (fun t => t.journal.standing = .blocked) s :=
  have ⟨t, run, blocked, _⟩ := reach_blocked (tm := tm) installed open_
  ⟨t, run, blocked⟩

/-- An authority that is not retired can always be retired. -/
theorem can_retire {tm : Timing} {s : State} (installed : 0 < s.journal.generation)
    (open_ : s.journal.standing ≠ .retired) :
    CanReach (Step tm .strict) (fun t => t.journal.standing = .retired) s :=
  have ⟨t, run, decision, _⟩ :=
    reach_denied (tm := tm) installed open_ (decision := ⟨.retired, 0⟩) (by simp)
  ⟨t, run, by simp [Journal.standing, decision]⟩

/-- A blocked authority can always be admitted again: the cutoff is a fixed
instant, and once it has passed the admission is accepted. -/
theorem can_reopen {tm : Timing} {s : State} (installed : 0 < s.journal.generation)
    (blocked : s.journal.standing = .blocked) :
    CanReach (Step tm .strict) (fun t => t.journal.standing = .admitted) s :=
  have ⟨t, run, admitted, _⟩ := reach_admitted (tm := tm) installed blocked
  ⟨t, run, admitted⟩

/-- Lease issuance never deadlocks: from every state whose journal is not
retired, some continuation issues and returns a lease with a sequence number
above every one issued so far. -/
theorem issuance_never_deadlocks {tm : Timing} (valid : tm.Valid) {s : State}
    (installed : 0 < s.journal.generation) (open_ : s.journal.standing ≠ .retired) :
    CanReach (Step tm .strict) (fun t => ∃ l ∈ t.issued, s.journal.lastSequence < l.sequence) s := by
  obtain ⟨b, toBlocked, blocked, installedB, sequenceB, _⟩ := reach_blocked (tm := tm) installed open_
  obtain ⟨a, toAdmitted, admitted, sequenceA, floor, live, _⟩ :=
    reach_admitted (tm := tm) installedB blocked
  obtain ⟨t, toIssued, l, member, sequence⟩ :=
    reach_issued valid admitted (Nat.le_of_eq floor) live
  exact ⟨t, (toBlocked.trans toAdmitted).trans toIssued, l, member, by omega⟩

/-! ## The authority and its keys -/

/-- One authority together with the guards of its object keys. -/
structure World (κ : Type) where
  /-- The issuer, its leases, and time. -/
  authority : State
  /-- The per-key guards. -/
  keys : Hub.Effect.System κ

namespace World

variable {κ : Type} [DecidableEq κ]

/-- One step of the world: a step of the authority, or a step of one key's
guard. Neither reads the other's state. -/
inductive Step (cfg : Hub.Effect.Timing) (tm : Timing) : World κ → World κ → Prop where
  /-- The issuer, a guard's lease check, or time takes a step. -/
  | authority {w : World κ} {a : State} (h : Revocation.Step tm .strict w.authority a) :
      Step cfg tm w ⟨a, w.keys⟩
  /-- One key's guard takes a step. -/
  | key {w : World κ} {k : Hub.Effect.System κ} (h : Hub.Effect.System.Step cfg w.keys k) :
      Step cfg tm w ⟨w.authority, k⟩

/-- A run of the authority is a run of the world in which no key moves. -/
theorem lift_authority {cfg : Hub.Effect.Timing} {tm : Timing} (keys : Hub.Effect.System κ)
    {a a' : State} (run : Star (Revocation.Step tm .strict) a a') :
    Star (Step cfg tm) ⟨a, keys⟩ ⟨a', keys⟩ := by
  induction run with
  | refl => exact .refl _
  | tail _ h ih => exact .tail ih (.authority (w := ⟨_, keys⟩) h)

/-- A run of the keys is a run of the world in which the authority does not
move. -/
theorem lift_keys {cfg : Hub.Effect.Timing} {tm : Timing} (authority : State)
    {k k' : Hub.Effect.System κ} (run : Star (Hub.Effect.System.Step cfg) k k') :
    Star (Step cfg tm) ⟨authority, k⟩ ⟨authority, k'⟩ := by
  induction run with
  | refl => exact .refl _
  | tail _ h ih => exact .tail ih (.key (w := ⟨authority, _⟩) h)

end World

variable {κ : Type} [DecidableEq κ]

/-- Every step of the world moves one side only: either the authority takes
a step and every key's guard is exactly as it was, or one key's guard takes a
step and the authority is exactly as it was. -/
theorem step_moves_one_side {cfg : Hub.Effect.Timing} {tm : Timing} {w w' : World κ}
    (h : World.Step cfg tm w w') :
    (w'.keys = w.keys ∧ Revocation.Step tm .strict w.authority w'.authority) ∨
      (w'.authority = w.authority ∧ Hub.Effect.System.Step cfg w.keys w'.keys) := by
  cases h with
  | authority moved => exact .inl ⟨rfl, moved⟩
  | key moved => exact .inr ⟨rfl, moved⟩

/-- Nothing the authority does changes any key's guard: a step that changes
the journal (a denial, an admission, a retirement, an issuance) clears no
pending intent and writes no receipt at any key. A cutoff is not a drain. -/
theorem authority_step_keeps_keys {cfg : Hub.Effect.Timing} {tm : Timing} {w w' : World κ}
    (h : World.Step cfg tm w w') (changed : w'.authority.journal ≠ w.authority.journal) :
    w'.keys = w.keys := by
  rcases step_moves_one_side h with ⟨kept, _⟩ | ⟨same, _⟩
  · exact kept
  · rw [same] at changed
    exact absurd rfl changed

/-- An unknown outcome at one key blocks no other key: whatever state `key`
is in, every step of every other key's guard is allowed exactly as before. -/
theorem unknown_key_blocks_no_other_key (cfg : Hub.Effect.Timing) (w : World κ) {key other : κ}
    (stuck : Hub.Effect.State) (differs : other ≠ key) (e : Hub.Effect.Event) :
    Hub.Effect.Allowed cfg (w.keys.put key stuck other) e ↔ Hub.Effect.Allowed cfg (w.keys other) e :=
  Hub.Effect.System.other_key_unblocked cfg w.keys stuck differs e

/-- A new lease can always be issued and returned while every key's guard
stays exactly as it is, pending intents included. -/
theorem issuance_despite_unknown_keys {cfg : Hub.Effect.Timing} {tm : Timing} (valid : tm.Valid)
    (w : World κ) (installed : 0 < w.authority.journal.generation)
    (open_ : w.authority.journal.standing ≠ .retired) :
    CanReach (World.Step cfg tm)
      (fun w' => (∃ l ∈ w'.authority.issued, w.authority.journal.lastSequence < l.sequence) ∧
        w'.keys = w.keys) w := by
  obtain ⟨t, run, issued⟩ := issuance_never_deadlocks valid installed open_
  exact ⟨⟨t, w.keys⟩, World.lift_authority w.keys run, issued, rfl⟩

/-- Any key can end its fence while the authority and every other key stay
as they are: the settlement path of the key's own guard needs nothing from
the issuer. -/
theorem key_fence_ends (cfg : Hub.Effect.Timing) (tm : Timing) (w : World κ) (key : κ) :
    CanReach (World.Step cfg tm)
      (fun w' => (w'.keys key).pending = none ∧ w'.authority = w.authority ∧
        ∀ other, other ≠ key → w'.keys other = w.keys other) w := by
  obtain ⟨k, run, idle, others⟩ := Hub.Effect.System.fence_ends cfg w.keys key
  exact ⟨⟨w.authority, k⟩, World.lift_keys w.authority run, idle, rfl, others⟩

end Hub.Authority.Exits
