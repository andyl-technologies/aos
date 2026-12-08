import Hub.Effect.Invariant

/-!
# Many keys

A placement has one guard per physical key, and the guards share nothing:
each has its own storage, its own clock, and its own requests in flight.
`System` is the family of all of them. A step of the system is a step of one
key (`System.Step`).

The point of keeping the fence per key is that an unknown outcome is local.
A step at one key leaves every other key's state exactly as it was
(`System.other_key_untouched`), so whatever another key could do before, it
can still do (`System.other_key_unblocked`): an upload whose reply was lost
does not hold up uploads, deletions, or settlement anywhere else. And each
key can leave its own fence without any step at another key
(`System.fence_ends`).

An implementation must therefore name a guard by the full physical key and
by nothing that can change: not the logical binding, not the credential
generation, not the SQL deployment. Two guards for one key would each see
the other's requests as outside writers, which is the unserialized case of
`Hub.Store.split_delete_unserialized`.

## Theorems

* `System.other_key_untouched`: a step at one key changes no other key's state.
* `System.other_key_unblocked`: a step at one key changes nothing about what any other key may do.
* `System.put_same`, `System.put_put`: moving a key to its own state changes
  nothing, and a second move replaces the first.
* `System.inv_reach`: every key of a reachable system satisfies the invariant.
* `System.lift`: a run of one key is a run of the system that touches only that key.
* `System.fence_ends`: every key can clear its pending intent while every other key stays as it is.
-/

namespace Hub.Effect

variable {κ : Type}

/-- The guards of a placement, by physical key. -/
abbrev System (κ : Type) := κ → State

namespace System

/-- A placement in which no key has been written. -/
def init : System κ := fun _ => State.init

variable [DecidableEq κ]

/-- The system after key `key` moves to state `t`. -/
def put (w : System κ) (key : κ) (t : State) : System κ :=
  fun k => if k = key then t else w k

/-- One step of the system: one key takes one step of its guard's protocol. -/
def Step (cfg : Timing) (w w' : System κ) : Prop :=
  ∃ key e, Allowed cfg (w key) e ∧ w' = w.put key (apply (w key) e)

/-- A step at one key changes no other key's state. -/
theorem other_key_untouched (w : System κ) {key other : κ} (t : State) (differs : other ≠ key) :
    w.put key t other = w other := by
  simp [put, differs]

/-- An unknown outcome at one key never blocks another: whatever state `key`
moves to, every event at any other key is allowed afterwards exactly if it
was allowed before. -/
theorem other_key_unblocked (cfg : Timing) (w : System κ) {key other : κ} (t : State)
    (differs : other ≠ key) (e : Event) :
    Allowed cfg (w.put key t other) e ↔ Allowed cfg (w other) e := by
  rw [other_key_untouched w t differs]

/-- Putting a key's own state back changes nothing. -/
theorem put_same (w : System κ) (key : κ) : w.put key (w key) = w := by
  funext k
  simp only [put]
  split
  · rename_i same
    rw [same]
  · rfl

/-- Moving a key twice leaves it where the second move put it. -/
theorem put_put (w : System κ) (key : κ) (t u : State) : (w.put key t).put key u = w.put key u := by
  funext k
  simp only [put]
  split <;> rfl

/-- A run of one key's guard is a run of the system in which no other key
moves. -/
theorem lift {cfg : Timing} (w : System κ) (key : κ) {t : State}
    (run : Star (Effect.Step cfg) (w key) t) : Star (Step cfg) w (w.put key t) := by
  induction run with
  | refl => rw [put_same]; exact .refl w
  | tail _ h ih =>
    obtain ⟨e, allowed, rfl⟩ := h
    refine .tail ih ⟨key, e, ?_, ?_⟩
    · simpa [put] using allowed
    · simp [put_put, put]

/-- Every key of a system reachable from the empty placement satisfies the
guard's invariant. -/
theorem inv_reach {cfg : Timing} (valid : cfg.Valid) {w : System κ}
    (run : Star (Step cfg) init w) (key : κ) : Inv cfg (w key) := by
  induction run with
  | refl => exact Inv.init
  | tail _ h ih =>
    obtain ⟨k, e, allowed, rfl⟩ := h
    simp only [put]
    split
    · rename_i same
      subst same
      exact ih.step valid ⟨e, allowed, rfl⟩
    · exact ih

/-- Every key can leave its fence on its own: from any system, key `key` can
reach a state with no pending intent by steps of its own guard, while every
other key stays exactly as it is. -/
theorem fence_ends (cfg : Timing) (w : System κ) (key : κ) :
    CanReach (Step cfg)
      (fun w' => (w' key).pending = none ∧ ∀ other, other ≠ key → w' other = w other) w := by
  obtain ⟨t, run, idle⟩ := Effect.fence_ends cfg (w key)
  refine ⟨w.put key t, lift w key run, ?_, fun other differs => other_key_untouched w t differs⟩
  simpa [put] using idle

end System

end Hub.Effect
