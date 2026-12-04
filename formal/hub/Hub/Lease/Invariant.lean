import Hub.Lease.Protocol

/-!
# The fenced lease: invariant, safety, and exits

What holds in every reachable state of `Hub.Lease.Step`, the safety theorems
that follow, and the theorems that the lease can always be taken again.

No theorem in this module assumes anything about clocks. Readings are
arbitrary inputs to events, so each statement covers replicas whose clocks
run fast or slow, jump, or step backwards, and holders that stall for any
length of time between reading the clock and acting.

The invariant `Inv` ties the lease row to the two histories. Its core is
`commit_granted`: every write that ever committed carried the token granted
at the generation it committed under, and came from the actor that token was
granted to. `token_unique` and `generation_unique` then make "the holder" a
single actor per generation.

## Theorems

* `set_get`, `erase_get`: what a lookup finds after a write or a delete.
* `Inv.initial`, `Inv.acquire`, `Inv.renew`, `Inv.write`, `Inv.release`,
  `Inv.crash`, `Inv.step`, `Inv.reach`: the invariant holds initially, is kept
  by each step, and so holds in every reachable state.
* `acquire_bumps`: an acquisition raises the generation by exactly one.
* `step_extends`, `run_extends`: the generation never decreases, grants are
  never forgotten, and every newly committed write carries a generation at
  least the one the run started from.
* `one_writer_per_generation`: all writes committed under one generation were
  made by one actor with one token.
* `fenced_out`: after a takeover, no token granted before it ever commits a
  write again.
* `stale_token_never_current`: a token that is not current never becomes
  current again.
* `superseded_write_refused`: a write by a holder that was taken over is
  refused with the reason `superseded`.
* `crash_keeps_durable`: a crash changes no durable field.
* `acquire_after_expiry`: any reading at or past the expiry may take the
  lease with an unused token.
* `reacquirable`: from any state, any actor with an unused token can reach
  holding the lease.
* `takeover_open_to_all`: once the expiry is past by the skew bound on one
  clock, every replica whose clock agrees may take the lease.
* `counted_step`, `counted_fresh`: using the next generation number as the
  token satisfies the freshness guard by construction.
-/

namespace Hub.Lease

open Hub.Clock

variable {α τ ρ : Type} [DecidableEq α] [DecidableEq τ] {tm : Timing}

/-! ## The invariant -/

/-- What holds in every reachable state. -/
structure Inv (s : State α τ ρ) : Prop where
  /-- No grant is numbered past the current generation. -/
  grants_bounded : ∀ g ∈ s.grants, g.generation ≤ s.generation
  /-- The current holder's token is the one granted at the current
  generation. -/
  holder_granted :
    ∀ h, s.holder = some h → ∃ g ∈ s.grants, g.token = h.token ∧ g.generation = s.generation
  /-- A token was granted once. -/
  token_unique : ∀ g ∈ s.grants, ∀ g' ∈ s.grants, g.token = g'.token → g = g'
  /-- A generation was granted once. -/
  generation_unique : ∀ g ∈ s.grants, ∀ g' ∈ s.grants, g.generation = g'.generation → g = g'
  /-- An actor remembers only a token it was granted. -/
  memory_granted : ∀ a c, s.memory a = some c → ∃ g ∈ s.grants, g.actor = a ∧ g.token = c.token
  /-- An actor whose token is current remembers the expiry the lease row
  holds. -/
  memory_current :
    ∀ a c h, s.memory a = some c → s.holder = some h → h.token = c.token → c = h
  /-- Every committed write carried the token granted at the generation it
  committed under, and was made by the actor that token was granted to. -/
  commit_granted :
    ∀ c ∈ s.log, ∃ g ∈ s.grants,
      g.actor = c.actor ∧ g.token = c.token ∧ g.generation = c.generation
  /-- No write committed under a generation past the current one. -/
  log_bounded : ∀ c ∈ s.log, c.generation ≤ s.generation
  /-- Writes committed in generation order. -/
  log_ordered : s.log.Pairwise fun newer older => older.generation ≤ newer.generation

omit [DecidableEq τ] in
/-- A lookup after a write is the written value at that key and the old value
elsewhere. -/
theorem set_get {m : Map α (Claim τ)} {a b : α} {x c : Claim τ} (h : m.set a x b = some c) :
    (b = a ∧ c = x) ∨ (b ≠ a ∧ m b = some c) := by
  by_cases hb : b = a
  · subst hb
    rw [Map.set_same] at h
    exact .inl ⟨rfl, (Option.some.inj h).symm⟩
  · rw [Map.set_other m x hb] at h
    exact .inr ⟨hb, h⟩

omit [DecidableEq τ] in
/-- A lookup that finds something after a delete is at another key. -/
theorem erase_get {m : Map α (Claim τ)} {a b : α} {c : Claim τ} (h : m.erase a b = some c) :
    b ≠ a ∧ m b = some c := by
  by_cases hb : b = a
  · subst hb
    rw [Map.erase_same] at h
    cases h
  · rw [Map.erase_other m hb] at h
    exact ⟨hb, h⟩

omit [DecidableEq α] [DecidableEq τ] in
/-- The lease before anyone has held it satisfies the invariant. -/
theorem Inv.initial (resource : ρ) : Inv (State.initial resource : State α τ ρ) :=
  { grants_bounded := fun _ h => nomatch h
    holder_granted := fun _ h => nomatch h
    token_unique := fun _ h => nomatch h
    generation_unique := fun _ h => nomatch h
    memory_granted := fun _ _ h => nomatch h
    memory_current := fun _ _ _ h => nomatch h
    commit_granted := fun _ h => nomatch h
    log_bounded := fun _ h => nomatch h
    log_ordered := .nil }

/-- An acquisition keeps the invariant. -/
theorem Inv.acquire {s : State α τ ρ} (inv : Inv s) {a : α} {now : Nat} {t : τ}
    (allowed : Allowed s (.acquire a now t)) : Inv (apply tm s (.acquire a now t)) := by
  have fresh := unused_iff.mp allowed.2
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro g hg
    simp only [apply, List.mem_cons] at hg ⊢
    rcases hg with rfl | hg
    · exact Nat.le_refl _
    · exact Nat.le_succ_of_le (inv.grants_bounded g hg)
  · intro h hh
    simp only [apply, Option.some.injEq] at hh
    subst hh
    exact ⟨⟨a, t, s.generation + 1⟩, List.mem_cons_self, rfl, rfl⟩
  · intro g hg g' hg' same
    simp only [apply, List.mem_cons] at hg hg'
    rcases hg with rfl | hg <;> rcases hg' with rfl | hg'
    · rfl
    · exact absurd same.symm (fresh g' hg')
    · exact absurd same (fresh g hg)
    · exact inv.token_unique g hg g' hg' same
  · intro g hg g' hg' same
    simp only [apply, List.mem_cons] at hg hg'
    rcases hg with rfl | hg <;> rcases hg' with rfl | hg'
    · rfl
    · have := inv.grants_bounded g' hg'
      simp only at same
      omega
    · have := inv.grants_bounded g hg
      simp only at same
      omega
    · exact inv.generation_unique g hg g' hg' same
  · intro b c hc
    simp only [apply] at hc ⊢
    rcases set_get hc with ⟨rfl, rfl⟩ | ⟨_, old⟩
    · exact ⟨_, List.mem_cons_self, rfl, rfl⟩
    · obtain ⟨g, hg, who, tok⟩ := inv.memory_granted b c old
      exact ⟨g, List.mem_cons_of_mem _ hg, who, tok⟩
  · intro b c h hc hh same
    simp only [apply, Option.some.injEq] at hc hh
    subst hh
    rcases set_get hc with ⟨_, rfl⟩ | ⟨_, old⟩
    · rfl
    · obtain ⟨g, hg, _, tok⟩ := inv.memory_granted b c old
      exact absurd (tok.trans same.symm) (fresh g hg)
  · intro c hc
    obtain ⟨g, hg, facts⟩ := inv.commit_granted c hc
    exact ⟨g, List.mem_cons_of_mem _ hg, facts⟩
  · intro c hc
    exact Nat.le_succ_of_le (inv.log_bounded c hc)
  · exact inv.log_ordered

/-- A renewal keeps the invariant. -/
theorem Inv.renew {s : State α τ ρ} (inv : Inv s) {a : α} {now : Nat}
    (allowed : Allowed s (.renew a now)) : Inv (apply tm s (.renew a now)) := by
  obtain ⟨c, h, hm, hh, tok⟩ := holds_iff.mp allowed
  have shape : apply tm s (.renew a now) =
      { s with
        holder := some ⟨c.token, now + tm.ttl⟩
        memory := s.memory.set a ⟨c.token, now + tm.ttl⟩ } := by
    simp only [apply, hm]
  rw [shape]
  refine ⟨inv.grants_bounded, ?_, inv.token_unique, inv.generation_unique, ?_, ?_,
    inv.commit_granted, inv.log_bounded, inv.log_ordered⟩
  · intro h' hh'
    simp only [Option.some.injEq] at hh'
    subst hh'
    obtain ⟨g, hg, gtok, ggen⟩ := inv.holder_granted h hh
    exact ⟨g, hg, gtok.trans tok, ggen⟩
  · intro b c' hc'
    rcases set_get hc' with ⟨rfl, rfl⟩ | ⟨_, old⟩
    · exact inv.memory_granted b c hm
    · exact inv.memory_granted b c' old
  · intro b c' h' hc' hh' same
    simp only [Option.some.injEq] at hh'
    subst hh'
    rcases set_get hc' with ⟨_, rfl⟩ | ⟨other, old⟩
    · rfl
    · obtain ⟨g, hg, who, gtok⟩ := inv.memory_granted b c' old
      obtain ⟨g', hg', who', gtok'⟩ := inv.memory_granted a c hm
      have eq := inv.token_unique g hg g' hg' (gtok.trans (same.symm.trans gtok'.symm))
      exact absurd (who.symm.trans ((congrArg Grant.actor eq).trans who')) other

/-- A write keeps the invariant. -/
theorem Inv.write {s : State α τ ρ} (inv : Inv s) {a : α} {now : Nat} {v : ρ}
    (allowed : Allowed s (.write a now v)) : Inv (apply tm s (.write a now v)) := by
  obtain ⟨c, h, hm, hh, tok⟩ := holds_iff.mp allowed
  have shape : apply tm s (.write a now v) =
      { s with resource := v, log := ⟨a, c.token, s.generation, v⟩ :: s.log } := by
    simp only [apply, hm]
  rw [shape]
  refine ⟨inv.grants_bounded, inv.holder_granted, inv.token_unique, inv.generation_unique,
    inv.memory_granted, inv.memory_current, ?_, ?_, ?_⟩
  · intro w hw
    simp only [List.mem_cons] at hw
    rcases hw with rfl | hw
    · obtain ⟨g, hg, gtok, ggen⟩ := inv.holder_granted h hh
      obtain ⟨g', hg', who', gtok'⟩ := inv.memory_granted a c hm
      have eq := inv.token_unique g hg g' hg' (gtok.trans (tok.trans gtok'.symm))
      exact ⟨g, hg, (congrArg Grant.actor eq).trans who', gtok.trans tok, ggen⟩
    · exact inv.commit_granted w hw
  · intro w hw
    simp only [List.mem_cons] at hw
    rcases hw with rfl | hw
    · exact Nat.le_refl _
    · exact inv.log_bounded w hw
  · exact List.pairwise_cons.mpr ⟨fun older ho => inv.log_bounded older ho, inv.log_ordered⟩

omit [DecidableEq τ] in
/-- A release keeps the invariant. -/
theorem Inv.release {s : State α τ ρ} (inv : Inv s) (a : α) :
    Inv (apply tm s (.release a)) := by
  refine ⟨inv.grants_bounded, ?_, inv.token_unique, inv.generation_unique, ?_, ?_,
    inv.commit_granted, inv.log_bounded, inv.log_ordered⟩
  · intro h hh
    cases hh
  · intro b c hc
    exact inv.memory_granted b c (erase_get hc).2
  · intro b c h _ hh
    cases hh

omit [DecidableEq τ] in
/-- A crash keeps the invariant. -/
theorem Inv.crash {s : State α τ ρ} (inv : Inv s) (a : α) : Inv (apply tm s (.crash a)) := by
  refine ⟨inv.grants_bounded, inv.holder_granted, inv.token_unique, inv.generation_unique, ?_, ?_,
    inv.commit_granted, inv.log_bounded, inv.log_ordered⟩
  · intro b c hc
    exact inv.memory_granted b c (erase_get hc).2
  · intro b c h hc hh same
    exact inv.memory_current b c h (erase_get hc).2 hh same

/-- Every step keeps the invariant. -/
theorem Inv.step {s t : State α τ ρ} (inv : Inv s) (step : Step tm s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | acquire a now token => exact inv.acquire allowed
  | renew a now => exact inv.renew allowed
  | write a now v => exact inv.write allowed
  | release a => exact inv.release a
  | crash a => exact inv.crash a

/-- The invariant holds in every state reachable from one where it holds. -/
theorem Inv.reach {s t : State α τ ρ} (run : Star (Step tm) s t) (inv : Inv s) : Inv t :=
  Star.invariant (inv := Inv) (fun _ _ i st => Inv.step i st) run inv

/-! ## Safety -/

omit [DecidableEq τ] in
/-- An acquisition raises the generation by exactly one. -/
theorem acquire_bumps (s : State α τ ρ) (a : α) (now : Nat) (t : τ) :
    (apply tm s (.acquire a now t)).generation = s.generation + 1 :=
  rfl

/-- Over one step the generation never decreases, grants are never forgotten,
and a newly committed write carries the generation the step started from. -/
theorem step_extends {s t : State α τ ρ} (step : Step tm s t) :
    s.generation ≤ t.generation ∧ (∀ g ∈ s.grants, g ∈ t.grants) ∧
      ∀ c ∈ t.log, c ∈ s.log ∨ s.generation ≤ c.generation := by
  obtain ⟨e, _, rfl⟩ := step
  cases e with
  | acquire a now token =>
    exact ⟨Nat.le_succ _, fun g hg => List.mem_cons_of_mem _ hg, fun c hc => .inl hc⟩
  | renew a now =>
    simp only [apply]
    split <;> exact ⟨Nat.le_refl _, fun g hg => hg, fun c hc => .inl hc⟩
  | write a now v =>
    simp only [apply]
    split
    · refine ⟨Nat.le_refl _, fun g hg => hg, fun c hc => ?_⟩
      simp only [List.mem_cons] at hc
      rcases hc with rfl | hc
      · exact .inr (Nat.le_refl _)
      · exact .inl hc
    · exact ⟨Nat.le_refl _, fun g hg => hg, fun c hc => .inl hc⟩
  | release a => exact ⟨Nat.le_refl _, fun g hg => hg, fun c hc => .inl hc⟩
  | crash a => exact ⟨Nat.le_refl _, fun g hg => hg, fun c hc => .inl hc⟩

/-- Over any run the generation never decreases, grants are never forgotten,
and every write committed during the run carries a generation at least the
one the run started from. -/
theorem run_extends {s t : State α τ ρ} (run : Star (Step tm) s t) :
    s.generation ≤ t.generation ∧ (∀ g ∈ s.grants, g ∈ t.grants) ∧
      ∀ c ∈ t.log, c ∈ s.log ∨ s.generation ≤ c.generation := by
  induction run with
  | refl => exact ⟨Nat.le_refl _, fun _ hg => hg, fun _ hc => .inl hc⟩
  | tail _ step ih =>
    obtain ⟨gen, keep, fresh⟩ := ih
    obtain ⟨gen', keep', fresh'⟩ := step_extends step
    refine ⟨Nat.le_trans gen gen', fun g hg => keep' g (keep g hg), fun c hc => ?_⟩
    rcases fresh' c hc with old | recent
    · exact fresh c old
    · exact .inr (Nat.le_trans gen recent)

omit [DecidableEq α] [DecidableEq τ] in
/-- All writes committed under one generation were made by one actor with one
token. Two holders never both write under the same acquisition. -/
theorem one_writer_per_generation {s : State α τ ρ} (inv : Inv s) {c c' : Commit α τ ρ}
    (hc : c ∈ s.log) (hc' : c' ∈ s.log) (same : c.generation = c'.generation) :
    c.actor = c'.actor ∧ c.token = c'.token := by
  obtain ⟨g, hg, who, tok, gen⟩ := inv.commit_granted c hc
  obtain ⟨g', hg', who', tok', gen'⟩ := inv.commit_granted c' hc'
  have eq := inv.generation_unique g hg g' hg' (gen.trans (same.trans gen'.symm))
  exact ⟨who.symm.trans ((congrArg Grant.actor eq).trans who'),
    tok.symm.trans ((congrArg Grant.token eq).trans tok')⟩

/-- After a takeover, no token granted before it ever commits a write again.
`s` is any reachable state; a grant of an earlier generation than `s`'s is a
holder that has been taken over. Every write that commits in any run from `s`
carries a different token. The clocks are arbitrary. -/
theorem fenced_out {s t : State α τ ρ} (inv : Inv s) (run : Star (Step tm) s t)
    {g : Grant α τ} (hg : g ∈ s.grants) (superseded : g.generation < s.generation)
    {c : Commit α τ ρ} (hc : c ∈ t.log) (recent : c ∉ s.log) : c.token ≠ g.token := by
  intro same
  obtain ⟨_, keep, fresh⟩ := run_extends run
  have later : s.generation ≤ c.generation := (fresh c hc).resolve_left recent
  have invT := Inv.reach run inv
  obtain ⟨g', hg', _, tok', gen'⟩ := invT.commit_granted c hc
  have eq := invT.token_unique g' hg' g (keep g hg) (tok'.trans same)
  have : g.generation = c.generation := (congrArg Grant.generation eq).symm.trans gen'
  omega

/-- A token that is not the current token never becomes current again. The
only way to hold the lease after being taken over is a new acquisition with a
new token. -/
theorem stale_token_never_current {s t : State α τ ρ} (run : Star (Step tm) s t)
    {g : Grant α τ} (hg : g ∈ s.grants) (stale : ∀ h, s.holder = some h → h.token ≠ g.token) :
    ∀ h, t.holder = some h → h.token ≠ g.token := by
  have both : g ∈ t.grants ∧ ∀ h, t.holder = some h → h.token ≠ g.token := by
    refine Star.invariant
      (inv := fun u => g ∈ u.grants ∧ ∀ h, u.holder = some h → h.token ≠ g.token)
      ?_ run ⟨hg, stale⟩
    rintro u _ ⟨hgu, staleU⟩ ⟨e, allowed, rfl⟩
    cases e with
    | acquire a now token =>
      refine ⟨List.mem_cons_of_mem _ hgu, fun h hh => ?_⟩
      simp only [apply, Option.some.injEq] at hh
      subst hh
      exact fun same => unused_iff.mp allowed.2 g hgu same.symm
    | renew a now =>
      obtain ⟨c, h, hm, hh, tok⟩ := holds_iff.mp allowed
      simp only [apply, hm]
      refine ⟨hgu, fun h' hh' => ?_⟩
      simp only [Option.some.injEq] at hh'
      subst hh'
      exact fun same => staleU h hh (tok.trans same)
    | write a now v =>
      simp only [apply]
      split <;> exact ⟨hgu, staleU⟩
    | release a => exact ⟨hgu, fun h hh => nomatch hh⟩
    | crash a => exact ⟨hgu, staleU⟩
  exact both.2

omit [DecidableEq α] in
/-- A write by a holder that was taken over is refused, and so changes
nothing: the actor remembers a token, the token is not the current one, and
the check says `superseded`. -/
theorem superseded_write_refused {s : State α τ ρ} {a : α} {c : Claim τ} (now : Nat) (v : ρ)
    (remembers : s.memory a = some c) (stale : ∀ h, s.holder = some h → h.token ≠ c.token) :
    check s (.write a now v) = .error .superseded := by
  have refused : ¬ Allowed s (.write a now v) := by
    intro allowed
    obtain ⟨c', h, hm, hh, tok⟩ := holds_iff.mp allowed
    rw [remembers] at hm
    cases hm
    exact stale h hh tok
  simp [check, refused, reason, remembers]

omit [DecidableEq τ] in
/-- A crash changes no durable field: the holder record, the generation, and
the resource are what they were. There is no release on the way down. -/
theorem crash_keeps_durable (s : State α τ ρ) (a : α) :
    (apply tm s (.crash a)).holder = s.holder ∧
      (apply tm s (.crash a)).generation = s.generation ∧
      (apply tm s (.crash a)).resource = s.resource :=
  ⟨rfl, rfl, rfl⟩

/-! ## The lease can always be taken again -/

omit [DecidableEq α] in
/-- Any reading at or past the expiry may take the lease with an unused
token. -/
theorem acquire_after_expiry {s : State α τ ρ} (a : α) {now : Nat} {t : τ}
    (past : ∀ h, s.holder = some h → h.expires ≤ now) (fresh : unused s.grants t = true) :
    Allowed s (.acquire a now t) := by
  refine ⟨?_, fresh⟩
  cases hh : s.holder with
  | none => rfl
  | some h => simpa [lapsed] using past h hh

/-- From any state, any actor with an unused token can come to hold the
lease: the holder record always carries an expiry, so some clock reading is
past it. No state locks the lease permanently, whatever became of the holder. -/
theorem reacquirable (s : State α τ ρ) (a : α) {t : τ} (fresh : unused s.grants t = true) :
    CanReach (Step tm) (fun u => holds u a = true ∧ ∃ h, u.holder = some h ∧ h.token = t) s := by
  let now := match s.holder with
    | some h => h.expires
    | none => 0
  have allowed : Allowed s (.acquire a now t) := by
    refine acquire_after_expiry a (fun h hh => ?_) fresh
    simp only [now, hh]
    exact Nat.le_refl _
  refine CanReach.after ⟨_, allowed, rfl⟩ (CanReach.now ⟨?_, _, rfl, rfl⟩)
  exact holds_iff.mpr ⟨_, _, Map.set_same _ _ _, rfl, rfl⟩

omit [DecidableEq α] in
/-- Once the lease is past its expiry by the skew bound on one clock, every
replica whose clock agrees may take it. This is the liveness the skew bound
buys: a crashed holder delays takeover by at most `ttl + skew`. -/
theorem takeover_open_to_all {s : State α τ ρ} {h : Claim τ} (holder : s.holder = some h)
    {now other : Nat} (past : expiredForAll tm.bound now h.expires = true)
    (agree : Agree tm.bound now other) (b : α) {t : τ} (fresh : unused s.grants t = true) :
    Allowed s (.acquire b other t) := by
  refine acquire_after_expiry b (fun h' hh' => ?_) fresh
  rw [holder] at hh'
  cases hh'
  simpa [expired] using expiredForAll_expired past agree

/-! ## Tokens without randomness -/

/-- Every granted token is a number no larger than the generation. This holds
of a lease whose acquirers present the next generation number as their token. -/
def Counted (s : State α Nat ρ) : Prop :=
  ∀ g ∈ s.grants, g.token ≤ s.generation

/-- A lease that uses the next generation number as the token stays
`Counted`. -/
theorem counted_step {s : State α Nat ρ} (counted : Counted s) (e : Event α Nat ρ)
    (numbered : ∀ a now t, e = .acquire a now t → t = s.generation + 1) :
    Counted (apply tm s e) := by
  cases e with
  | acquire a now t =>
    have := numbered a now t rfl
    subst this
    intro g hg
    simp only [apply, List.mem_cons] at hg ⊢
    rcases hg with rfl | hg
    · exact Nat.le_refl _
    · exact Nat.le_succ_of_le (counted g hg)
  | renew a now =>
    simp only [apply]
    split <;> exact counted
  | write a now v =>
    simp only [apply]
    split <;> exact counted
  | release a => exact counted
  | crash a => exact counted

omit [DecidableEq α] in
/-- With numbered tokens the next generation number is always unused, so the
freshness guard holds by construction: the acquisition's own compare-and-swap
on the generation makes the token unique. -/
theorem counted_fresh {s : State α Nat ρ} (counted : Counted s) :
    unused s.grants (s.generation + 1) = true := by
  refine unused_iff.mpr fun g hg same => ?_
  have := counted g hg
  omega

end Hub.Lease
