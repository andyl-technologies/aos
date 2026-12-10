import Hub.Lease
import Hub.Lifecycle.Trace

/-!
# Restoring a lease row

`Hub.Lease` proves that a holder that was taken over never writes again. The
proof rests on the lease row's generation never repeating: with the next
generation number as the token (`Hub.Lease.counted_fresh`), a token is unique
because the generation only grows. A database restore replaces the lease row
with an older one. This module adds that event to the lease and specifies the
rule under which every theorem of `Hub.Lease` still holds.

## The rule

A restore of a lease row does three things in one step, before the restored
deployment serves:

1. **The generation is floored.** It becomes the larger of the backup's
   generation and a bound that is at least the generation the lease had
   reached before the restore. `Hub.Lifecycle.Floor` specifies where the
   bound comes from: a ceiling reserved outside the database, or the first
   number of the new deployment incarnation.
2. **The holder is cleared.** The backup may name a holder; that claim was
   granted before the restore, possibly taken over since, and its token may
   still be in some process's memory. Nobody holds a restored lease until
   someone acquires it again.
3. **The protected resource is whatever the backup holds.** It is ordinary
   restored data.

Every process keeps running across the restore and keeps the token it
remembers. Nothing has to reach or stop those processes: the next acquisition
is numbered above every token ever granted, so a remembered token never
matches again.

The lease uses numbered tokens here: an acquirer presents the next generation
number. That is the form the restore rule is about, since a random token does
not depend on the row.

## What backs each guard

The lease steps are backed as `Hub.Lease` states. The restore is one update
of the lease row by the restoring process while the deployment admits no
other writer (`Hub.Lifecycle.Restore`: reconciling mode under the new
incarnation). Its bound is read from the authority, which is outside the
database.

## Theorems

* `check_sound`, `check_complete`: `check` accepts exactly the allowed steps.
* `Sound.initial`, `Sound.step`, `Sound.reach`: the lease invariant and the
  numbered-token property hold in every state reachable by lease steps and
  floored restores, so every theorem of `Hub.Lease` stated over its invariant
  holds there.
* `acquire_needs_only_expiry`: with numbered tokens the freshness guard is
  never what refuses an acquisition, before or after a restore.
* `writers_exclusive`: all writes committed under one generation were made by
  one actor with one token, across restores.
* `restore_fences_holders`: after a floored restore no token granted before
  it is ever the holder's token again, and no write that commits afterwards
  carries one.
* `restored_reacquirable`: a restored lease can be taken by anyone.
* `unfloored_restore_regrants`: with a restore that installs the backup's
  row, a generation is granted twice and two actors both commit under it.
-/

namespace Hub.Lifecycle.RestoreLease

open Hub.Lease

variable {α ρ : Type}

/-! ## Steps -/

/-- The lease row as a backup holds it. -/
structure Image (ρ : Type) where
  /-- The holder recorded in the backup. -/
  holder : Option (Claim Nat)
  /-- The generation recorded in the backup. -/
  generation : Nat
  /-- The protected resource recorded in the backup. -/
  resource : ρ
  deriving DecidableEq, Repr

/-- A step of the lease, or a restore of its row. -/
inductive Event (α ρ : Type) where
  /-- An ordinary lease step. -/
  | lease (e : Lease.Event α Nat ρ)
  /-- The database is restored from a backup; `floor` is the bound the
  restoring process read outside the database. -/
  | restore (image : Image ρ) (floor : Nat)

/-- An acquisition presents the next generation number as its token. -/
def numbered (s : State α Nat ρ) : Lease.Event α Nat ρ → Prop
  | .acquire _ _ t => t = s.generation + 1
  | _ => True

/-- Whether an acquisition is numbered is decided by one comparison. -/
instance (s : State α Nat ρ) (e : Lease.Event α Nat ρ) : Decidable (numbered s e) := by
  cases e <;> unfold numbered <;> infer_instance

/-- When a step may happen. A restore needs a bound at least the generation
the lease has reached. -/
def Allowed (s : State α Nat ρ) : Event α ρ → Prop
  | .lease e => Lease.Allowed s e ∧ numbered s e
  | .restore _ floor => s.generation ≤ floor

/-- The lease after a floored restore: nobody holds it, the generation is at
least the bound, and the resource is the backup's. What the processes
remember, and the history, are not in the database and do not change. -/
def restored (s : State α Nat ρ) (image : Image ρ) (floor : Nat) : State α Nat ρ :=
  { s with holder := none, generation := max image.generation floor, resource := image.resource }

/-- What a step does. -/
def apply [DecidableEq α] (tm : Timing) (s : State α Nat ρ) : Event α ρ → State α Nat ρ
  | .lease e => Lease.apply tm s e
  | .restore image floor => restored s image floor

/-- Any allowed step. -/
def Step [DecidableEq α] (tm : Timing) : State α Nat ρ → State α Nat ρ → Prop :=
  StepOf Allowed (apply tm)

/-! ## Deciding a step -/

/-- Why a step is refused. -/
inductive Refusal where
  /-- The lease refuses the step for its own reason. -/
  | lease (why : Lease.Refusal)
  /-- Acquire: the token is not the next generation number. -/
  | tokenNotNext
  /-- Restore: the bound is below a generation already used. -/
  | floorBelowUsed
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed and says why not. -/
def check (s : State α Nat ρ) : Event α ρ → Option Refusal
  | .lease e =>
    match Lease.check s e with
    | .error why => some (.lease why)
    | .ok () => if numbered s e then none else some .tokenNotNext
  | .restore _ floor => if s.generation ≤ floor then none else some .floorBelowUsed

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State α Nat ρ} {e : Event α ρ} (accepted : check s e = none) :
    Allowed s e := by
  cases e with
  | lease e =>
    simp only [check] at accepted
    split at accepted
    · cases accepted
    · next ok =>
      split at accepted
      · next num => exact ⟨Lease.check_sound ok, num⟩
      · cases accepted
  | restore image floor =>
    simp only [check] at accepted
    split at accepted
    · assumption
    · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {s : State α Nat ρ} {e : Event α ρ} (allowed : Allowed s e) :
    check s e = none := by
  cases e with
  | lease e =>
    obtain ⟨ok, num⟩ := allowed
    simp only [check, Lease.check_complete ok, ite_eq_left_iff]
    exact fun h => absurd num h
  | restore image floor =>
    simp only [check, ite_eq_left_iff]
    exact fun h => absurd allowed h

/-! ## The invariant survives a restore -/

/-- What holds in every reachable state: the lease's own invariant, and every
granted token is a number no larger than the generation. -/
structure Sound (s : State α Nat ρ) : Prop where
  /-- The invariant of `Hub.Lease`. -/
  lease : Lease.Inv s
  /-- Tokens are generation numbers already reached. -/
  counted : Counted s

/-- A lease nobody has held satisfies both. -/
theorem Sound.initial (resource : ρ) : Sound (State.initial resource : State α Nat ρ) :=
  ⟨Lease.Inv.initial resource, fun _ h => nomatch h⟩

/-- A floored restore keeps the lease invariant: no grant is numbered past
the new generation, nobody holds the lease, and the history is untouched. -/
theorem restored_inv {s : State α Nat ρ} (inv : Lease.Inv s) (image : Image ρ) {floor : Nat}
    (bound : s.generation ≤ floor) : Lease.Inv (restored s image floor) :=
  have reached : s.generation ≤ max image.generation floor :=
    Nat.le_trans bound (Nat.le_max_right _ _)
  { grants_bounded := fun g hg => Nat.le_trans (inv.grants_bounded g hg) reached
    holder_granted := fun _ h => nomatch h
    token_unique := inv.token_unique
    generation_unique := inv.generation_unique
    memory_granted := inv.memory_granted
    memory_current := fun _ _ _ _ h => nomatch h
    commit_granted := inv.commit_granted
    log_bounded := fun c hc => Nat.le_trans (inv.log_bounded c hc) reached
    log_ordered := inv.log_ordered }

/-- Every step, a floored restore included, keeps the invariant. -/
theorem Sound.step [DecidableEq α] {tm : Timing} {s t : State α Nat ρ} (sound : Sound s)
    (step : Step tm s t) : Sound t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | lease e =>
    exact ⟨Lease.Inv.step (tm := tm) sound.lease ⟨e, allowed.1, rfl⟩,
      counted_step sound.counted e fun a now t same => by
        subst same
        exact allowed.2⟩
  | restore image floor =>
    exact ⟨restored_inv sound.lease image allowed, fun g hg =>
      Nat.le_trans (sound.counted g hg) (Nat.le_trans allowed (Nat.le_max_right _ _))⟩

/-- The invariant holds in every state reachable by lease steps and floored
restores. Every theorem of `Hub.Lease` stated over `Hub.Lease.Inv` therefore
holds across restores. -/
theorem Sound.reach [DecidableEq α] {tm : Timing} {s t : State α Nat ρ}
    (run : Star (Step tm) s t) (sound : Sound s) : Sound t :=
  Star.invariant (inv := Sound) (fun _ _ inv step => Sound.step inv step) run sound

/-- With numbered tokens the freshness guard never refuses: an acquirer whose
clock is past the expiry may take the lease with the next generation number,
before or after any restore. The guard that reads history in `Hub.Lease`
costs an implementation nothing. -/
theorem acquire_needs_only_expiry {s : State α Nat ρ} (sound : Sound s) (a : α) {now : Nat}
    (lapsed : lapsed now s.holder = true) :
    Allowed s (.lease (.acquire a now (s.generation + 1))) :=
  ⟨⟨lapsed, counted_fresh sound.counted⟩, rfl⟩

/-- All writes committed under one generation were made by one actor with one
token, whatever restores happened in between. -/
theorem writers_exclusive [DecidableEq α] {tm : Timing} {resource : ρ} {s : State α Nat ρ}
    (run : Star (Step tm) (State.initial resource) s) {c c' : Commit α Nat ρ} (hc : c ∈ s.log)
    (hc' : c' ∈ s.log) (same : c.generation = c'.generation) :
    c.actor = c'.actor ∧ c.token = c'.token :=
  one_writer_per_generation (Sound.reach run (Sound.initial resource)).lease hc hc' same

/-! ## A restore fences every earlier holder -/

/-- After a floored restore, in every later state: the holder's token, if
there is a holder, is above the generation the restore left, and so is the
token of every write committed since. -/
theorem after_restore [DecidableEq α] {tm : Timing} {u t : State α Nat ρ}
    (vacant : u.holder = none) (run : Star (Step tm) u t) :
    u.generation ≤ t.generation ∧ (∀ h, t.holder = some h → u.generation < h.token) ∧
      ∀ c ∈ t.log, c ∈ u.log ∨ u.generation < c.token := by
  refine Star.invariant
    (inv := fun v : State α Nat ρ =>
      u.generation ≤ v.generation ∧ (∀ h, v.holder = some h → u.generation < h.token) ∧
        ∀ c ∈ v.log, c ∈ u.log ∨ u.generation < c.token)
    ?_ run ⟨Nat.le_refl _, (fun h hh => by rw [vacant] at hh; cases hh), fun c hc => .inl hc⟩
  rintro v _ ⟨grown, above, recent⟩ ⟨e, allowed, rfl⟩
  cases e with
  | restore image floor =>
    exact ⟨Nat.le_trans grown (Nat.le_trans allowed (Nat.le_max_right _ _)),
      (fun _ hh => nomatch hh), recent⟩
  | lease e =>
    cases e with
    | acquire a now token =>
      have next : token = v.generation + 1 := allowed.2
      refine ⟨Nat.le_succ_of_le grown, fun h hh => ?_, recent⟩
      simp only [apply, Lease.apply, Option.some.injEq] at hh
      subst hh
      subst next
      exact Nat.lt_succ_of_le grown
    | renew a now =>
      obtain ⟨c, h, hm, hh, tok⟩ := holds_iff.mp allowed.1
      simp only [apply, Lease.apply, hm]
      refine ⟨grown, fun h' hh' => ?_, recent⟩
      simp only [Option.some.injEq] at hh'
      subst hh'
      exact tok ▸ above h hh
    | write a now value =>
      obtain ⟨c, h, hm, hh, tok⟩ := holds_iff.mp allowed.1
      simp only [apply, Lease.apply, hm]
      refine ⟨grown, above, fun c' hc' => ?_⟩
      rcases List.mem_cons.mp hc' with rfl | hc'
      · exact .inr (tok ▸ above h hh)
      · exact recent c' hc'
    | release a => exact ⟨grown, (fun _ hh => nomatch hh), recent⟩
    | crash a => exact ⟨grown, above, recent⟩

/-- After a floored restore, no token granted before it is ever the holder's
token again, and no write that commits afterwards carries one. A process that
held the lease before the restore, or was taken over long before it, still
remembers its token; that token is refused for good. No clock is assumed. -/
theorem restore_fences_holders [DecidableEq α] {tm : Timing} {s t : State α Nat ρ}
    (sound : Sound s) (image : Image ρ) {floor : Nat} (bound : s.generation ≤ floor)
    (run : Star (Step tm) (restored s image floor) t) {g : Grant α Nat} (granted : g ∈ s.grants) :
    (∀ h, t.holder = some h → h.token ≠ g.token) ∧
      ∀ c ∈ t.log, c ∈ s.log ∨ c.token ≠ g.token := by
  obtain ⟨_, above, recent⟩ := after_restore (u := restored s image floor) rfl run
  have old : g.token ≤ (restored s image floor).generation :=
    Nat.le_trans (sound.counted g granted) (Nat.le_trans bound (Nat.le_max_right _ _))
  refine ⟨fun h hh same => ?_, fun c hc => ?_⟩
  · have := above h hh
    omega
  · rcases recent c hc with was | later
    · exact .inl was
    · exact .inr fun same => by omega

/-- A restored lease can be taken: nobody holds it, so any actor acquires it
with the next generation number at any clock reading. -/
theorem restored_reacquirable [DecidableEq α] {tm : Timing} {s : State α Nat ρ} (sound : Sound s)
    (image : Image ρ) {floor : Nat} (bound : s.generation ≤ floor) (a : α) (now : Nat) :
    CanReach (Step tm) (fun u => holds u a = true) (restored s image floor) := by
  have after : Sound (restored s image floor) :=
    Sound.step (tm := tm) sound ⟨.restore image floor, bound, rfl⟩
  refine .after ⟨.lease (.acquire a now _), acquire_needs_only_expiry after a rfl, rfl⟩ (.now ?_)
  exact holds_iff.mpr ⟨_, _, Map.set_same _ _ _, rfl, rfl⟩

/-! ## The restore that installs the backup's row -/

/-- The lease as an implementation with numbered tokens checks it: an
acquisition compares the expiry and presents the next generation number, with
no record of earlier grants to consult; a restore is always possible. -/
def RawAllowed (s : State α Nat ρ) : Event α ρ → Prop
  | .lease (.acquire _ now t) => lapsed now s.holder = true ∧ t = s.generation + 1
  | .lease (.renew a _) => holds s a = true
  | .lease (.write a _ _) => holds s a = true
  | .lease (.release a) => holds s a = true
  | .lease (.crash _) => True
  | .restore _ _ => True

/-- Whether a step of that implementation is allowed is decided by its guard. -/
instance (s : State α Nat ρ) (e : Event α ρ) : Decidable (RawAllowed s e) := by
  cases e with
  | lease e => cases e <;> unfold RawAllowed <;> infer_instance
  | restore image floor => unfold RawAllowed; infer_instance

/-- The restore reported of the current code: the backup's lease row is
installed as it is. -/
def rawApply [DecidableEq α] (tm : Timing) (s : State α Nat ρ) : Event α ρ → State α Nat ρ
  | .lease e => Lease.apply tm s e
  | .restore image _ =>
    { s with holder := image.holder, generation := image.generation, resource := image.resource }

/-- The step relation with the unfloored restore. -/
def RawStep [DecidableEq α] (tm : Timing) : State α Nat ρ → State α Nat ρ → Prop :=
  StepOf RawAllowed (rawApply tm)

/-- With a restore that installs the backup's row, a generation is granted
twice. Actor 1 acquires generation 1. The database is restored from a backup
taken before that. Actor 2 acquires and is given generation 1 again. Both
remember token 1, both pass the comparison, and both commit: two actors have
written under one generation. -/
theorem unfloored_restore_regrants :
    ∃ t : State Nat Nat Nat, Star (RawStep Timing.controller) (State.initial 0) t ∧
      ∃ c ∈ t.log, ∃ c' ∈ t.log, c.generation = c'.generation ∧ c.actor ≠ c'.actor := by
  let events : List (Event Nat Nat) :=
    [.lease (.acquire 1 0 1), .restore ⟨none, 0, 0⟩ 0, .lease (.acquire 2 0 1),
     .lease (.write 2 0 6), .lease (.write 1 0 7)]
  refine ⟨run (rawApply Timing.controller) (State.initial 0) events,
    run_star (permit := fun s e => decide (RawAllowed s e)) (fun _ _ h => of_decide_eq_true h)
      (by decide), ⟨1, 1, 1, 7⟩, by decide, ⟨2, 1, 1, 6⟩, by decide, rfl, by decide⟩

end Hub.Lifecycle.RestoreLease
