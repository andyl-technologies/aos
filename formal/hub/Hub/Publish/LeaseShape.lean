import Hub.Lease.Invariant

/-!
# Lease rows whose token is a counter

The pointer slot of a registry, the manifest session, and the mirror
scheduler lease each keep a counter on their row and hand the next value out
as the holder's token. This module holds what the three have in common when
they are read as the fenced lease of `Hub.Lease`: a description of the lease
states they correspond to, and the lease steps available from such a state.
Each row's own module (`Hub.Publish.SlotLease`, `Hub.Publish.SessionLease`,
`Hub.Publish.SchedulerLease`) uses these lemmas to match its steps to steps
of the lease.

* `Bounded l n` says no token above `n` was ever granted on the lease `l`.
  The row's counter is such a bound, so the next counter value is a token the
  lease accepts as never used. No randomness is assumed.
* `HeldBy l a c` says the lease is held under the claim `c` and the actor `a`
  remembers exactly that claim: `a` is the holder and may write, renew, and
  release.

## Theorems

* `Bounded.mono`, `Bounded.unused`: a bound can be raised, and the next value
  above a bound is an unused token.
* `HeldBy.holds`: the remembered claim is the current one, so every fenced
  step of the actor is allowed.
* `lapsed_free`, `HeldBy.lapsed`: a free lease, and a held lease whose expiry
  is not after the reading, can be taken.
* `acquire_step`, `acquire_held`, `acquire_bounded`: taking a lease with the
  next counter value is a lease step, leaves the taker holding it for the
  lease's lifetime from its reading, and raises the bound by one.
* `write_step`, `write_eq`, `write_held`, `write_bounded`: the holder's write
  is a lease step that records the write in the log and changes neither the
  holder nor the grants.
* `renew_step`, `renew_held`, `renew_bounded`, `renew_log`: the holder's
  renewal is a lease step that moves the expiry and records no write.
* `release_step`, `release_free`, `release_bounded`: the holder's release is
  a lease step that leaves the lease free.
-/

namespace Hub.Publish.LeaseShape

open Hub.Lease

variable {α ρ : Type} [DecidableEq α] {tm : Hub.Lease.Timing}

/-- No token above `n` was ever granted on the lease. -/
def Bounded (l : State α Nat ρ) (n : Nat) : Prop :=
  ∀ g ∈ l.grants, g.token ≤ n

/-- The lease is held under the claim `c`, and the actor `a` remembers that
claim. -/
def HeldBy (l : State α Nat ρ) (a : α) (c : Claim Nat) : Prop :=
  l.holder = some c ∧ l.memory a = some c

omit [DecidableEq α] in
/-- A bound on the granted tokens can be raised. -/
theorem Bounded.mono {l : State α Nat ρ} {n m : Nat} (bounded : Bounded l n) (le : n ≤ m) :
    Bounded l m :=
  fun g hg => Nat.le_trans (bounded g hg) le

omit [DecidableEq α] in
/-- The value after a bound on the granted tokens was never granted. -/
theorem Bounded.unused {l : State α Nat ρ} {n : Nat} (bounded : Bounded l n) :
    unused l.grants (n + 1) = true :=
  unused_iff.mpr fun g hg same => by
    have := bounded g hg
    omega

omit [DecidableEq α] in
/-- The actor that remembers the current claim passes the comparison every
fenced step makes. -/
theorem HeldBy.holds {l : State α Nat ρ} {a : α} {c : Claim Nat} (held : HeldBy l a c) :
    holds l a = true := by
  simp [Hub.Lease.holds, held.1, held.2]

omit [DecidableEq α] in
/-- A free lease can be taken at any reading. -/
theorem lapsed_free {l : State α Nat ρ} (free : l.holder = none) (now : Nat) :
    lapsed now l.holder = true := by
  simp [lapsed, free]

omit [DecidableEq α] in
/-- A held lease whose expiry is not after a reading can be taken at that
reading. -/
theorem HeldBy.lapsed {l : State α Nat ρ} {a : α} {c : Claim Nat} (held : HeldBy l a c)
    {now : Nat} (past : c.expires ≤ now) : lapsed now l.holder = true := by
  simp [Hub.Lease.lapsed, held.1, past]

/-- Taking a lapsed lease with the value after the bound is a step of the
lease. -/
theorem acquire_step {l : State α Nat ρ} {n : Nat} (bounded : Bounded l n) {now : Nat}
    (lapse : lapsed now l.holder = true) (a : α) :
    Step tm l (apply tm l (.acquire a now (n + 1))) :=
  ⟨.acquire a now (n + 1), ⟨lapse, bounded.unused⟩, rfl⟩

/-- After an acquisition the acquirer holds the lease for the lease's
lifetime from its own reading. -/
theorem acquire_held (l : State α Nat ρ) (a : α) (now token : Nat) :
    HeldBy (apply tm l (.acquire a now token)) a ⟨token, now + tm.ttl⟩ :=
  ⟨rfl, by simp [apply]⟩

/-- An acquisition with the value after the bound raises the bound by one. -/
theorem acquire_bounded {l : State α Nat ρ} {n : Nat} (bounded : Bounded l n) (a : α)
    (now : Nat) : Bounded (apply tm l (.acquire a now (n + 1))) (n + 1) := by
  intro g hg
  simp only [apply, List.mem_cons] at hg
  rcases hg with rfl | hg
  · exact Nat.le_refl _
  · exact Nat.le_succ_of_le (bounded g hg)

/-- The holder's write is a step of the lease. -/
theorem write_step {l : State α Nat ρ} {a : α} {c : Claim Nat} (held : HeldBy l a c)
    (now : Nat) (v : ρ) : Step tm l (apply tm l (.write a now v)) :=
  ⟨.write a now v, held.holds, rfl⟩

/-- The holder's write replaces the resource and adds one entry to the log,
carrying the holder's token and the current generation. -/
theorem write_eq {l : State α Nat ρ} {a : α} {c : Claim Nat} (held : HeldBy l a c)
    (now : Nat) (v : ρ) :
    apply tm l (.write a now v) =
      { l with resource := v, log := ⟨a, c.token, l.generation, v⟩ :: l.log } := by
  simp only [apply, held.2]

/-- A write changes neither the holder nor anyone's memory. -/
theorem write_held {l : State α Nat ρ} {a b : α} {c d : Claim Nat} (held : HeldBy l a c)
    (other : HeldBy l b d) (now : Nat) (v : ρ) : HeldBy (apply tm l (.write a now v)) b d := by
  rw [write_eq held]
  exact other

/-- A write grants nothing. -/
theorem write_bounded {l : State α Nat ρ} {a : α} {c : Claim Nat} (held : HeldBy l a c)
    {n : Nat} (bounded : Bounded l n) (now : Nat) (v : ρ) :
    Bounded (apply tm l (.write a now v)) n := by
  rw [write_eq held]
  exact bounded

/-- The holder's renewal is a step of the lease. -/
theorem renew_step {l : State α Nat ρ} {a : α} {c : Claim Nat} (held : HeldBy l a c)
    (now : Nat) : Step tm l (apply tm l (.renew a now)) :=
  ⟨.renew a now, held.holds, rfl⟩

/-- After a renewal the holder holds the lease, under the same token, for the
lease's lifetime from its reading. -/
theorem renew_held {l : State α Nat ρ} {a : α} {c : Claim Nat} (held : HeldBy l a c)
    (now : Nat) : HeldBy (apply tm l (.renew a now)) a ⟨c.token, now + tm.ttl⟩ := by
  simp only [apply, held.2]
  exact ⟨rfl, by simp⟩

/-- A renewal grants nothing. -/
theorem renew_bounded {l : State α Nat ρ} {a : α} {c : Claim Nat} (held : HeldBy l a c)
    {n : Nat} (bounded : Bounded l n) (now : Nat) : Bounded (apply tm l (.renew a now)) n := by
  simp only [apply, held.2]
  exact bounded

/-- A renewal records nothing in the log of writes. -/
theorem renew_log {l : State α Nat ρ} {a : α} {c : Claim Nat} (held : HeldBy l a c)
    (now : Nat) : (apply tm l (.renew a now)).log = l.log := by
  simp only [apply, held.2]

/-- The holder's release is a step of the lease. -/
theorem release_step {l : State α Nat ρ} {a : α} {c : Claim Nat} (held : HeldBy l a c) :
    Step tm l (apply tm l (.release a)) :=
  ⟨.release a, held.holds, rfl⟩

/-- A release leaves the lease free. -/
theorem release_free (l : State α Nat ρ) (a : α) : (apply tm l (.release a)).holder = none :=
  rfl

/-- A release grants nothing. -/
theorem release_bounded {l : State α Nat ρ} {n : Nat} (bounded : Bounded l n) (a : α) :
    Bounded (apply tm l (.release a)) n :=
  bounded

end Hub.Publish.LeaseShape
