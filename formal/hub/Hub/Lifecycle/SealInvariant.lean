import Hub.Lifecycle.Seal

/-!
# Key rotation: what holds in every reachable state

`Hub.Lifecycle.Seal` defines the rotation's steps. This module proves that no
secret is ever stranded, over every interleaving of replicas starting,
crashing, acknowledging, writing, and resealing, and that the rotation can be
finished from wherever it was interrupted. It then shows by concrete runs why
each rule is there, and specifies the first-use initialization of a generated
secret.

## First-use initialization

A secret the Hub generates for itself (the draft signing seed) is created by
whichever replica needs it first. Each replica generates a candidate, inserts
it only if no value is stored (one statement, backed by the row's unique
key), and then reads the stored value back and uses that. It never uses its
own candidate directly. `FirstUse` models this and proves all replicas use
the same value.

## Theorems

* `put_ok`, `announced_named`: the per-replica facts survive replacing one
  replica, and the announced key is named by the record.
* `resealRow_old`, `resealRow_hit`: a resealed row is under the old key only
  if it was before, and the row whose secret is resealed is not.
* `evict_all`: every membership row can be evicted.
* `permit_sound`: the boolean form of `check` is sound.
* `FirstUse.views_follow_slot`: every replica's value is the stored one.
* `Inv.initial`, `Inv.step`, `Inv.reach`: the rotation invariant holds in
  every reachable state.
* `rows_decryptable`: every sealed row can be decrypted by every serving
  replica.
* `nothing_undecryptable`: the list the reference executable prints is empty.
* `writer_key_held`: the key a writer seals under is held by every serving
  replica.
* `retired_seals_nothing`: no row is sealed under a retired key, so retiring
  a key never precedes verifying that nothing uses it.
* `dropped_key_unneeded`: a key a replica is allowed to drop is not needed.
* `resealRow_plain`: resealing does not change a secret.
* `olds_zero`, `olds_reseal_le`, `olds_reseal_lt`: each reseal of an old-key
  row leaves fewer old-key rows.
* `reseal_all`: every old-key row can be resealed.
* `resealing_completes`: a rotation that is resealing can always finish,
  retiring the old key, from any crash point.
* `announced_completes`: an announced rotation can always finish.
* `early_drop_strands_row`: if a replica may drop the old key before the
  rotation is verified, a serving replica holds a row it cannot decrypt.
* `unacknowledged_reseal_strands_writer`: if resealing may begin without every
  acknowledgement, a replica without the new key cannot read a new write.
* `same_id_skips`: when key identifiers are labels and two keys share one,
  the "already under the target key" check skips a row that the new key
  cannot open.
* `derived_id_exact`: when the identifier is derived from the material, the
  same check skips only rows already under the new key.
* `FirstUse.check_sound`, `FirstUse.check_complete`: the first-use check is
  exact.
* `FirstUse.first_value_wins`: a stored value is never replaced.
* `FirstUse.replicas_converge`: any two replicas use the same value.
* `FirstUse.can_obtain`: any replica can always obtain the value.
* `FirstUse.trusting_replicas_diverge`: replicas that use their own candidate
  without reading back end up with different values.
-/

namespace Hub.Lifecycle.Seal

/-! ## The invariant -/

/-- What holds of one replica, given the rotation record and the membership
and acknowledgement rows. -/
structure ReplicaOk (rotation : Rotation) (members acks : List Nat) (j : Nat) (x : Replica) :
    Prop where
  /-- A serving replica holds every key the record needs. -/
  holds : x.up = true → x.joined = true → j ∈ members → ∀ k ∈ rotation.needed, k ∈ x.keys
  /-- A serving replica that acknowledged holds the announced key. -/
  acked : x.up = true → x.joined = true → j ∈ members → j ∈ acks →
    ∀ o n, rotation = .announced o n → n ∈ x.keys

/-- The inductive invariant of the rotation. -/
structure Inv (s : State) : Prop where
  /-- The per-replica facts hold of every replica. -/
  replicas : ∀ j, ReplicaOk s.rotation s.members s.acks j (s.replicas j)
  /-- Every row is sealed under a key the record needs. -/
  rows : ∀ x ∈ s.rows, x.key ∈ s.rotation.needed
  /-- No key the record names is retired. -/
  live : ∀ k ∈ s.rotation.named, k ∉ s.retired
  /-- The two keys of a rotation differ. -/
  distinct : ∀ o n, s.rotation = .announced o n ∨ s.rotation = .resealing o n → n ≠ o

/-- Replacing one replica keeps the per-replica facts when they hold of the
replacement and still hold of the others. -/
theorem put_ok {rotation : Rotation} {members acks : List Nat} {s : State} {r : Nat} {x : Replica}
    (others : ∀ j, j ≠ r → ReplicaOk rotation members acks j (s.replicas j))
    (self : ReplicaOk rotation members acks r x) :
    ∀ j, ReplicaOk rotation members acks j ((s.put r x).replicas j) := by
  intro j
  by_cases h : j = r
  · subst h; rw [State.put_same]; exact self
  · rw [State.put_other _ _ h]; exact others j h

/-- The announced key is named by the record. -/
theorem announced_named {rotation : Rotation} {o n : Nat} (h : rotation = .announced o n) :
    n ∈ rotation.named := by
  rw [h]; simp [Rotation.named]

/-- The invariant holds of a fresh deployment. -/
theorem Inv.initial (active : Nat) : Inv (State.initial active) where
  replicas := fun _ => ⟨(fun h => nomatch h), (fun h => nomatch h)⟩
  rows := fun _ h => nomatch h
  live := fun _ _ h => nomatch h
  distinct := fun _ _ h => by rcases h with h | h <;> cases h

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | boot r keys =>
    exact
      { inv with
        replicas := put_ok (fun j _ => inv.replicas j)
          ⟨(fun _ h => by simp at h), (fun _ h => by simp at h)⟩ }
  | learn r k =>
    exact
      { inv with
        replicas := put_ok (fun j _ => inv.replicas j)
          ⟨(fun u jn m k' hk => mem_addKey_of_mem ((inv.replicas r).holds u jn m k' hk)),
            (fun u jn m a o n h => mem_addKey_of_mem ((inv.replicas r).acked u jn m a o n h))⟩ }
  | drop r k =>
    exact
      { inv with
        replicas := put_ok (fun j _ => inv.replicas j)
          ⟨(fun u jn m k' hk =>
              List.mem_filter.mpr ⟨(inv.replicas r).holds u jn m k' hk,
                decide_eq_true fun e =>
                  inv.live k' (Rotation.needed_sub_named hk) (by rw [e]; exact allowed.2)⟩),
            (fun u jn m a o n h =>
              List.mem_filter.mpr ⟨(inv.replicas r).acked u jn m a o n h,
                decide_eq_true fun e =>
                  inv.live n (announced_named h) (by rw [e]; exact allowed.2)⟩)⟩ }
  | join r =>
    have old : ∀ {j : Nat}, j ≠ r → j ∈ r :: s.members.filter (· ≠ r) → j ∈ s.members :=
      fun hne m => (List.mem_cons.mp m).elim (fun e => absurd e hne)
        (fun h => (List.mem_filter.mp h).1)
    exact
      { inv with
        replicas := put_ok
          (fun j hne =>
            ⟨(fun u jn m => (inv.replicas j).holds u jn (old hne m)),
              (fun u jn m a =>
                (inv.replicas j).acked u jn (old hne m) (List.mem_filter.mp a).1)⟩)
          ⟨(fun _ _ _ => allowed.2),
            (fun _ _ _ a => absurd rfl (of_decide_eq_true (List.mem_filter.mp a).2))⟩ }
  | ack r =>
    obtain ⟨_, o, n, hrot, held⟩ := allowed
    exact
      { inv with
        replicas := fun j =>
          ⟨(inv.replicas j).holds, fun u jn m a o' n' h => by
            rcases List.mem_cons.mp a with e | a
            · cases hrot.symm.trans h
              rw [e]; exact held
            · exact (inv.replicas j).acked u jn m (List.mem_filter.mp a).1 o' n' h⟩ }
  | crash r =>
    exact
      { inv with
        replicas := put_ok (fun j _ => inv.replicas j)
          ⟨(fun h => by simp at h), (fun h => by simp at h)⟩ }
  | evict r =>
    exact
      { inv with
        replicas := fun j =>
          ⟨(fun u jn m => (inv.replicas j).holds u jn (List.mem_filter.mp m).1),
            (fun u jn m a =>
              (inv.replicas j).acked u jn (List.mem_filter.mp m).1 (List.mem_filter.mp a).1)⟩ }
  | announce k =>
    obtain ⟨a, hrot, hne, hlive⟩ := allowed
    have e : apply s (.announce k) = { s with rotation := .announced a k, acks := [] } := by
      simp only [apply, hrot]
    rw [e]
    refine ⟨fun j => ⟨fun u jn m k' hk => (inv.replicas j).holds u jn m k' (by rw [hrot]; exact hk),
      fun _ _ _ a => nomatch a⟩, fun x hx => ?_, fun k' hk => ?_, fun o n h => ?_⟩
    · have := inv.rows x hx
      rw [hrot] at this
      exact this
    · simp only [Rotation.named, List.mem_cons, List.mem_nil_iff, or_false] at hk
      rcases hk with rfl | rfl
      · exact inv.live k' (by rw [hrot]; simp [Rotation.named])
      · exact hlive
    · rcases h with h | h
      · cases h; exact hne
      · cases h
  | cancel =>
    obtain ⟨o, n, hrot⟩ := allowed
    have e : apply s .cancel = { s with rotation := .stable o, acks := [] } := by
      simp only [apply, hrot]
    rw [e]
    refine ⟨fun j => ⟨fun u jn m k' hk => (inv.replicas j).holds u jn m k' (by rw [hrot]; exact hk),
      fun _ _ _ a => nomatch a⟩, fun x hx => ?_, fun k' hk => ?_, fun o' n' h => ?_⟩
    · have := inv.rows x hx
      rw [hrot] at this
      exact this
    · simp only [Rotation.named, List.mem_cons, List.mem_nil_iff, or_false] at hk
      rw [hk]
      exact inv.live o (by rw [hrot]; simp [Rotation.named])
    · rcases h with h | h <;> cases h
  | beginReseal =>
    obtain ⟨o, n, hrot, hall⟩ := allowed
    have e : apply s .beginReseal = { s with rotation := .resealing o n } := by
      simp only [apply, hrot]
    rw [e]
    refine ⟨fun j => ⟨fun u jn m k' hk => ?_, fun _ _ _ _ _ _ h => nomatch h⟩, fun x hx => ?_,
      fun k' hk => inv.live k' (by rw [hrot]; exact hk), fun o' n' h => ?_⟩
    · simp only [Rotation.needed, List.mem_cons, List.mem_nil_iff, or_false] at hk
      rcases hk with rfl | rfl
      · exact (inv.replicas j).holds u jn m k' (by rw [hrot]; simp [Rotation.needed])
      · exact (inv.replicas j).acked u jn m (hall j m) o k' hrot
    · have := inv.rows x hx
      rw [hrot] at this
      simp only [Rotation.needed, List.mem_cons, List.mem_nil_iff, or_false] at this ⊢
      exact .inl this
    · rcases h with h | h
      · cases h
      · cases h; exact inv.distinct o n (.inl hrot)
  | «seal» r id plain =>
    exact
      { inv with
        rows := fun x hx => by
          rcases List.mem_cons.mp hx with rfl | hx
          · exact s.rotation.active_mem_needed
          · exact inv.rows x (List.mem_filter.mp hx).1 }
  | reseal id =>
    obtain ⟨o, n, hrot⟩ := allowed
    have e : apply s (.reseal id) = { s with rows := resealRows o n id s.rows } := by
      simp only [apply, hrot]
    rw [e]
    refine { inv with rows := fun x hx => ?_ }
    simp only [resealRows, List.mem_map] at hx
    obtain ⟨y, hy, rfl⟩ := hx
    unfold resealRow
    split
    · show n ∈ s.rotation.needed
      rw [hrot]; simp [Rotation.needed]
    · exact inv.rows y hy
  | verify =>
    obtain ⟨o, n, hrot, clean⟩ := allowed
    have e : apply s .verify =
        { s with rotation := .stable n, retired := o :: s.retired, acks := [] } := by
      simp only [apply, hrot]
    rw [e]
    have hne := inv.distinct o n (.inr hrot)
    refine ⟨fun j => ⟨fun u jn m k' hk => ?_, fun _ _ _ a => nomatch a⟩, fun x hx => ?_,
      fun k' hk => ?_, fun o' n' h => ?_⟩
    · simp only [Rotation.needed, List.mem_cons, List.mem_nil_iff, or_false] at hk
      rw [hk]
      exact (inv.replicas j).holds u jn m n (by rw [hrot]; simp [Rotation.needed])
    · have := inv.rows x hx
      rw [hrot] at this
      simp only [Rotation.needed, List.mem_cons, List.mem_nil_iff, or_false] at this ⊢
      rcases this with h | h
      · exact absurd h (clean x hx)
      · exact h
    · simp only [Rotation.named, List.mem_cons, List.mem_nil_iff, or_false] at hk
      rw [hk]
      intro h
      rcases List.mem_cons.mp h with h | h
      · exact hne h
      · exact inv.live n (by rw [hrot]; simp [Rotation.named]) h
    · rcases h with h | h <;> cases h

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {active : Nat} {s : State} (reach : Star Step (State.initial active) s) :
    Inv s :=
  Star.invariant (fun _ _ inv step => inv.step step) reach (Inv.initial active)

/-! ## Safety -/

/-- Every sealed row can be decrypted by every serving replica: no secret is
ever stranded, at any point of a rotation, whatever crashed. -/
theorem rows_decryptable {active : Nat} {s : State} (reach : Star Step (State.initial active) s)
    {x : Row} (row : x ∈ s.rows) {r : Nat} (serving : Serving s r) :
    x.key ∈ (s.replicas r).keys :=
  let inv := Inv.reach reach
  (inv.replicas r).holds serving.1 serving.2.1 serving.2.2 x.key (inv.rows x row)

/-- The reference executable's list of undecryptable rows is always empty. -/
theorem nothing_undecryptable {active : Nat} {s : State}
    (reach : Star Step (State.initial active) s) (replicas : List Nat) :
    undecryptable s replicas = [] := by
  refine List.eq_nil_iff_forall_not_mem.mpr fun p hp => ?_
  simp only [undecryptable, List.mem_flatMap, List.mem_filter, List.mem_map,
    decide_eq_true_eq] at hp
  obtain ⟨r, ⟨_, serving⟩, x, ⟨hx, bad⟩, _⟩ := hp
  exact bad (rows_decryptable reach hx serving)

/-- The key a writer seals a new value under is held by every serving
replica, so a value written during a rotation is readable everywhere at once. -/
theorem writer_key_held {active : Nat} {s : State} (reach : Star Step (State.initial active) s)
    {r : Nat} (serving : Serving s r) : s.rotation.active ∈ (s.replicas r).keys :=
  ((Inv.reach reach).replicas r).holds serving.1 serving.2.1 serving.2.2 _
    s.rotation.active_mem_needed

/-- No row is sealed under a retired key: a key is retired only after the
check that nothing uses it, and nothing is sealed under it afterwards. -/
theorem retired_seals_nothing {active : Nat} {s : State}
    (reach : Star Step (State.initial active) s) {x : Row} (row : x ∈ s.rows) :
    x.key ∉ s.retired :=
  let inv := Inv.reach reach
  inv.live x.key (Rotation.needed_sub_named (inv.rows x row))

/-- A key a replica is allowed to drop is one the rotation record does not
need, now or later in the same rotation. -/
theorem dropped_key_unneeded {active : Nat} {s : State}
    (reach : Star Step (State.initial active) s) {r k : Nat} (allowed : Allowed s (.drop r k)) :
    k ∉ s.rotation.named :=
  fun named => (Inv.reach reach).live k named allowed.2

/-- Resealing changes the key a secret is sealed under and nothing else. -/
theorem resealRow_plain (old new id : Nat) (x : Row) :
    (resealRow old new id x).plain = x.plain ∧ (resealRow old new id x).id = x.id := by
  unfold resealRow
  split <;> exact ⟨rfl, rfl⟩

/-! ## A rotation can always finish -/

/-- The number of rows sealed under a key. -/
def olds (o : Nat) : List Row → Nat
  | [] => 0
  | x :: rest => (if x.key = o then 1 else 0) + olds o rest

/-- When no row is counted, no row is sealed under the key. -/
theorem olds_zero {o : Nat} : ∀ {rows : List Row}, olds o rows = 0 → ∀ x ∈ rows, x.key ≠ o
  | [], _, _, h => nomatch h
  | y :: ys, hz, x, hx => by
    simp only [olds] at hz
    rcases List.mem_cons.mp hx with rfl | hx
    · intro e
      simp [e] at hz
    · exact olds_zero (by omega) x hx

/-- A resealed row is under the old key only if it was before. -/
theorem resealRow_old {o n id : Nat} {x : Row} (hne : n ≠ o)
    (h : (resealRow o n id x).key = o) : x.key = o := by
  unfold resealRow at h
  split at h
  · exact absurd h hne
  · exact h

/-- Resealing the secret a row belongs to moves that row off the old key. -/
theorem resealRow_hit {o n : Nat} {x : Row} (hne : n ≠ o) (hx : x.key = o) :
    (resealRow o n x.id x).key ≠ o := by
  simp [resealRow, hx, hne]

/-- A reseal never adds a row under the old key. -/
theorem olds_reseal_le (o n id : Nat) (hne : n ≠ o) :
    ∀ rows : List Row, olds o (resealRows o n id rows) ≤ olds o rows
  | [] => Nat.le_refl _
  | y :: ys => by
    have ih := olds_reseal_le o n id hne ys
    simp only [resealRows] at ih
    simp only [resealRows, List.map_cons, olds]
    by_cases h1 : (resealRow o n id y).key = o
    · have h2 := resealRow_old hne h1
      simp only [h1, h2, ↓reduceIte]
      omega
    · simp only [h1, ↓reduceIte]
      split <;> omega

/-- Resealing the secret of a row under the old key leaves strictly fewer
rows under it. -/
theorem olds_reseal_lt {o n : Nat} (hne : n ≠ o) {x : Row} :
    ∀ {rows : List Row}, x ∈ rows → x.key = o → olds o (resealRows o n x.id rows) < olds o rows
  | [], h, _ => nomatch h
  | y :: ys, hx, hk => by
    have le := olds_reseal_le o n x.id hne ys
    simp only [resealRows] at le
    simp only [resealRows, List.map_cons, olds]
    rcases List.mem_cons.mp hx with rfl | hx
    · have h1 := resealRow_hit hne hk
      simp only [h1, hk, ↓reduceIte]
      omega
    · have ih := olds_reseal_lt hne hx hk
      simp only [resealRows] at ih
      by_cases h1 : (resealRow o n x.id y).key = o
      · have h2 := resealRow_old hne h1
        simp only [h1, h2, ↓reduceIte]
        omega
      · simp only [h1, ↓reduceIte]
        split <;> omega

/-- Every row under the old key can be resealed, one compare-and-swap at a
time, without retiring anything. -/
theorem reseal_all :
    ∀ (k : Nat) (s : State) (o n : Nat), s.rotation = .resealing o n → n ≠ o →
      olds o s.rows ≤ k →
      ∃ t, Star Step s t ∧ t.rotation = .resealing o n ∧ (∀ x ∈ t.rows, x.key ≠ o) ∧
        t.retired = s.retired := by
  intro k
  induction k with
  | zero =>
    intro s o n hrot _ h
    exact ⟨s, .refl s, hrot, olds_zero (Nat.le_zero.mp h), rfl⟩
  | succ k ih =>
    intro s o n hrot hne h
    by_cases found : ∃ x ∈ s.rows, x.key = o
    · obtain ⟨x, hx, hk⟩ := found
      have e : apply s (.reseal x.id) = { s with rows := resealRows o n x.id s.rows } := by
        simp only [apply, hrot]
      have fewer := olds_reseal_lt (n := n) hne hx hk
      obtain ⟨t, run, a, b, c⟩ :=
        ih (apply s (.reseal x.id)) o n (by rw [e]; exact hrot) hne
          (by rw [e]; show olds o (resealRows o n x.id s.rows) ≤ k; omega)
      exact ⟨t, Star.head ⟨.reseal x.id, ⟨o, n, hrot⟩, rfl⟩ run, a, b, by rw [c, e]⟩
    · exact ⟨s, .refl s, hrot, fun x hx e => found ⟨x, hx, e⟩, rfl⟩

/-- A rotation that is resealing can always finish: the remaining old-key
rows are resealed and the old key is retired. This holds from every crash
point, because the rotation record and the rows are all the progress there
is. -/
theorem resealing_completes {active : Nat} {s : State}
    (reach : Star Step (State.initial active) s) {o n : Nat}
    (hrot : s.rotation = .resealing o n) :
    CanReach Step (fun t => t.rotation = .stable n ∧ o ∈ t.retired) s := by
  have hne := (Inv.reach reach).distinct o n (.inr hrot)
  obtain ⟨t, run, trot, clean, _⟩ := reseal_all _ s o n hrot hne (Nat.le_refl _)
  refine ⟨apply t .verify, run.tail ⟨.verify, ⟨o, n, trot, clean⟩, rfl⟩, ?_⟩
  simp [apply, trot]

/-- Every membership row can be evicted, leaving the rotation record as it is. -/
theorem evict_all :
    ∀ (k : Nat) (s : State), s.members.length ≤ k →
      ∃ t, Star Step s t ∧ t.members = [] ∧ t.rotation = s.rotation := by
  intro k
  induction k with
  | zero =>
    intro s h
    exact ⟨s, .refl s, List.eq_nil_of_length_eq_zero (Nat.le_zero.mp h), rfl⟩
  | succ k ih =>
    intro s h
    cases hm : s.members with
    | nil => exact ⟨s, .refl s, hm, rfl⟩
    | cons m rest =>
      have short : (apply s (.evict m)).members.length ≤ k := by
        show (s.members.filter (· ≠ m)).length ≤ k
        rw [hm, List.filter_cons_of_neg (by simp)]
        have := List.length_filter_le (fun x : Nat => decide (x ≠ m)) rest
        rw [hm] at h
        simp only [List.length_cons] at h
        omega
      obtain ⟨t, run, a, b⟩ := ih _ short
      exact ⟨t, Star.head ⟨.evict m, trivial, rfl⟩ run, a, b⟩

/-- An announced rotation can always finish. In the ordinary course every
member acknowledges; the run exhibited here evicts the members instead, which
is what an operator does with one that never acknowledges. -/
theorem announced_completes {active : Nat} {s : State}
    (reach : Star Step (State.initial active) s) {o n : Nat}
    (hrot : s.rotation = .announced o n) :
    CanReach Step (fun t => t.rotation = .stable n ∧ o ∈ t.retired) s := by
  obtain ⟨t, run, empty, same⟩ := evict_all _ s (Nat.le_refl _)
  have trot : t.rotation = .announced o n := same.trans hrot
  have allowed : Allowed t .beginReseal :=
    ⟨o, n, trot, by rw [empty]; exact fun _ h => nomatch h⟩
  have next : (apply t .beginReseal).rotation = .resealing o n := by simp only [apply, trot]
  have run' := run.tail (⟨.beginReseal, allowed, rfl⟩ : Step t (apply t .beginReseal))
  exact CanReach.extend run' (resealing_completes (reach.trans run') next)

/-! ## Why each rule is there -/

/-- The boolean form of `check`, for exhibiting runs. -/
def permit (s : State) (e : Event) : Bool := (check s e).isNone

/-- A permitted step is allowed. -/
theorem permit_sound {s : State} {e : Event} (h : permit s e = true) : Allowed s e :=
  check_sound (Option.isNone_iff_eq_none.mp h)

/-- The check with the retirement guard on `drop` removed: a replica may
discard any key at any time. -/
def dropAnyCheck (s : State) : Event → Option Refusal
  | .drop r _ => firstFailure [(decide ((s.replicas r).up = true), .notRunning)]
  | e => check s e

/-- If a replica may drop the old key before the rotation is verified, a row
still sealed under it is stranded: the serving replica cannot decrypt it. -/
theorem early_drop_strands_row :
    ∃ t, Star (StepOf (fun s e => dropAnyCheck s e = none) apply) (State.initial 10) t ∧
      Serving t 1 ∧ ∃ x ∈ t.rows, x.key ∉ (t.replicas 1).keys :=
  ⟨run apply (State.initial 10)
      [.boot 1 [10, 20], .join 1, .seal 1 5 99, .announce 20, .ack 1, .beginReseal, .drop 1 10],
    run_star (permit := fun s e => (dropAnyCheck s e).isNone)
      (fun _ _ h => Option.isNone_iff_eq_none.mp h) (by decide), by decide, by decide⟩

/-- The check with the acknowledgement guard on `beginReseal` removed. -/
def unackedCheck (s : State) : Event → Option Refusal
  | .beginReseal =>
    match s.rotation with
    | .announced _ _ => none
    | _ => some .notAnnounced
  | e => check s e

/-- If resealing may begin before every member acknowledges the new key, a
writer seals under a key another serving replica does not hold. -/
theorem unacknowledged_reseal_strands_writer :
    ∃ t, Star (StepOf (fun s e => unackedCheck s e = none) apply) (State.initial 10) t ∧
      Serving t 1 ∧ ∃ x ∈ t.rows, x.key ∉ (t.replicas 1).keys :=
  ⟨run apply (State.initial 10)
      [.boot 1 [10], .join 1, .boot 2 [10, 20], .join 2, .announce 20, .beginReseal,
       .seal 2 5 99],
    run_star (permit := fun s e => (unackedCheck s e).isNone)
      (fun _ _ h => Option.isNone_iff_eq_none.mp h) (by decide), by decide, by decide⟩

/-- A key whose identifier is a label chosen apart from its material. -/
structure LabelledKey where
  /-- The label. -/
  id : Nat
  /-- The key material. -/
  material : Nat
  deriving DecidableEq, Repr

/-- A value sealed under a labelled key: it records the label, and only the
key with the same material opens it. -/
structure LabelledSealed where
  /-- The label of the sealing key. -/
  id : Nat
  /-- The material of the sealing key. -/
  material : Nat
  /-- The secret. -/
  plain : Nat
  deriving DecidableEq, Repr

/-- The reseal rule reported of the current code: a row whose label equals the
target key's label is taken to be already under the target key and skipped.
The result says whether the row was rewritten. -/
def labelledReseal (target : LabelledKey) (x : LabelledSealed) : LabelledSealed × Bool :=
  if x.id = target.id then (x, false) else (⟨target.id, target.material, x.plain⟩, true)

/-- Opening a labelled value with a keyring: the key is looked up by label and
must have the sealing material. -/
def labelledUnseal (keyring : List LabelledKey) (x : LabelledSealed) : Option Nat :=
  match keyring.find? (·.id = x.id) with
  | some key => if key.material = x.material then some x.plain else none
  | none => none

/-- When two different keys share a label, the reseal skips a row sealed under
the old one, reports nothing to do, and the row cannot be opened once only
the new key is held. -/
theorem same_id_skips (old new : LabelledKey) (plain : Nat) (sameLabel : old.id = new.id)
    (differ : old.material ≠ new.material) :
    labelledReseal new ⟨old.id, old.material, plain⟩ = (⟨old.id, old.material, plain⟩, false) ∧
      labelledUnseal [new] ⟨old.id, old.material, plain⟩ = none := by
  have differ' : ¬ new.material = old.material := fun h => differ h.symm
  simp [labelledReseal, labelledUnseal, sameLabel, differ']

/-- When the identifier is derived from the material, the same skip is exact:
a skipped row is already sealed under the target key's material. -/
theorem derived_id_exact (target : LabelledKey) (x : LabelledSealed)
    (derivedKey : target.id = target.material) (derivedRow : x.id = x.material)
    (skipped : (labelledReseal target x).2 = false) : x.material = target.material := by
  unfold labelledReseal at skipped
  split at skipped
  · rename_i h
    rw [← derivedRow, h, derivedKey]
  · cases skipped

/-! ## First-use initialization of a generated secret -/

namespace FirstUse

/-- The stored secret and what each replica uses. -/
structure State where
  /-- The stored value, if any replica has stored one. -/
  slot : Option Nat
  /-- The value each replica uses, once it has read one. -/
  views : Nat → Option Nat

/-- Nothing stored and nothing read. -/
def State.initial : State := { slot := none, views := fun _ => none }

/-- One step of one replica. -/
inductive Event where
  /-- A replica inserts its candidate if no value is stored. -/
  | insert (replica : Nat) (candidate : Nat)
  /-- A replica reads the stored value and uses it. -/
  | read (replica : Nat)
  /-- A replica dies and forgets what it read. -/
  | crash (replica : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. The insert is one statement whose "if no value is
stored" is the row's unique key. -/
def Allowed (s : State) : Event → Prop
  | .insert _ _ => True
  | .read _ => s.slot.isSome = true
  | .crash _ => True

/-- What a step does. -/
def apply (s : State) : Event → State
  | .insert _ candidate =>
    { s with slot := match s.slot with
        | some stored => some stored
        | none => some candidate }
  | .read r => { s with views := fun j => if j = r then s.slot else s.views j }
  | .crash r => { s with views := fun j => if j = r then none else s.views j }

/-- Any allowed step. -/
abbrev Step : State → State → Prop := StepOf Allowed apply

/-- Why a step is refused. -/
inductive Refusal where
  /-- Read: no value is stored yet. -/
  | notInitialized
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed. -/
def check (s : State) : Event → Option Refusal
  | .read _ => firstFailure [(s.slot.isSome, .notInitialized)]
  | _ => none

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check s e = none) : Allowed s e := by
  cases e with
  | insert r v => trivial
  | read r =>
    simp only [check, firstFailure_cons] at accepted
    exact accepted.1
  | crash r => trivial

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (allowed : Allowed s e) : check s e = none := by
  cases e with
  | insert r v => rfl
  | read r =>
    simp only [check, firstFailure_cons]
    exact ⟨allowed, rfl⟩
  | crash r => rfl

/-- A stored value is never replaced: the first insert wins. -/
theorem first_value_wins {s t : State} (step : Step s t) {v : Nat} (stored : s.slot = some v) :
    t.slot = some v := by
  obtain ⟨e, _, rfl⟩ := step
  cases e <;> simp [apply, stored]

/-- Every replica's value is the stored one. -/
theorem views_follow_slot {s : State} (reach : Star Step State.initial s) :
    ∀ r v, s.views r = some v → s.slot = some v := by
  refine Star.invariant (inv := fun s => ∀ r v, s.views r = some v → s.slot = some v) ?_ reach
    (fun _ _ h => nomatch h)
  intro s t inv step r v h
  have keep := fun u (stored : s.slot = some u) => first_value_wins step stored
  obtain ⟨e, _, rfl⟩ := step
  cases e with
  | insert q c => exact keep v (inv r v h)
  | read q =>
    by_cases hr : r = q
    · simpa [apply, hr] using h
    · exact inv r v (by simpa [apply, hr] using h)
  | crash q =>
    by_cases hr : r = q
    · simp [apply, hr] at h
    · exact inv r v (by simpa [apply, hr] using h)

/-- Any two replicas use the same value, whichever of them stored it. -/
theorem replicas_converge {s : State} (reach : Star Step State.initial s) {r q v u : Nat}
    (mine : s.views r = some v) (theirs : s.views q = some u) : v = u :=
  Option.some.inj
    ((views_follow_slot reach r v mine).symm.trans (views_follow_slot reach q u theirs))

/-- Any replica can always obtain the value: it inserts a candidate and reads
back. -/
theorem can_obtain (s : State) (r candidate : Nat) :
    CanReach Step (fun t => (t.views r).isSome = true) s := by
  have stored : (apply s (.insert r candidate)).slot.isSome = true := by
    cases h : s.slot <;> simp [apply, h]
  refine ⟨apply (apply s (.insert r candidate)) (.read r),
    Star.head ⟨.insert r candidate, trivial, rfl⟩ (Star.single ⟨.read r, stored, rfl⟩), ?_⟩
  simpa [apply] using stored

/-- The protocol in which a replica uses its own candidate as soon as it has
tried to insert it, without reading back. -/
def trustingApply (s : State) : Event → State
  | .insert r candidate =>
    { slot := match s.slot with
        | some stored => some stored
        | none => some candidate
      views := fun j => if j = r then some candidate else s.views j }
  | e => apply s e

/-- Replicas that use their own candidate without reading back end up using
different values. -/
theorem trusting_replicas_diverge :
    ∃ t, Star (StepOf Allowed trustingApply) State.initial t ∧ t.views 1 ≠ t.views 2 :=
  ⟨run trustingApply State.initial [.insert 1 7, .insert 2 8],
    run_star (permit := fun s e => (check s e).isNone)
      (fun _ _ h => check_sound (Option.isNone_iff_eq_none.mp h)) (by decide),
    by decide⟩

end FirstUse

end Hub.Lifecycle.Seal
