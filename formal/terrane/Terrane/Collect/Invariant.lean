import Terrane.Collect.Protocol

/-!
# The collector protocol: the invariant

`Inv` is the property every reachable state of the collector protocol has,
and `Inv.step` proves each step keeps it. `Terrane.Collect` draws the
guarantee from it.

The invariant has three parts beside bookkeeping about the clock.

* `Covered`: every object under a value a ref holds or retains is in some
  pack, and if that pack has a tombstone the collector cannot delete it
  while it alone holds the object: a mark taken `delay` after the tombstone
  holds the object, and until the ref is old enough for LIST either the
  tombstone is younger than `delay` or an older ref protects the object
  (`Prot`).
* `Promised`: every object a session knows is in some pack, and a tombstone
  on that pack is not older than the session.
* `Anchored`: every commit a session read is reachable from a value some ref
  holds, or retains since after the session began. After descending swaps
  that value is a descendant of the commit read.

The last two hold only while the session can still commit. `Promised.covered`
and `Anchored.covered` are the two timing arguments that turn a session's
evidence into cover for the ref it writes.

## Theorems

* `mem_values`: the roots of a ref are its value and the values it replaced less than `delay` ago.
* `Prot.evolve`, `Anchored.evolve`: a ref change keeps protection and anchoring, because the old value is retained.
* `Covered.transfer`: cover survives any change that removes no pack, adds no tombstone, and keeps protection.
* `Promised.covered`: what a session knows is covered for a ref it writes inside its window.
* `Anchored.covered`: what a session read is covered for a ref it writes inside its window.
* `Inv.notes`, `Inv.ease`, `Inv.lift`, `Inv.addPack`, `Inv.setHead`, `Inv.mark`, `Inv.tombstone`, `Inv.delete`: each kind of change keeps the invariant.
* `Inv.step`: every step of the protocol keeps the invariant.
-/

namespace Terrane.Collect

open Terrane.Store

variable {ι α ρ ω : Type} {tm : Timing} {g : Graph α}

/-! ## The invariant -/

/-- At time `time` a mark must hold `o`: a ref old enough for LIST has a
value, current or retained, that reaches it. -/
def Prot (tm : Timing) (g : Graph α) (refs : List (Ref ρ α)) (o : α) (time : Nat) : Prop :=
  ∃ y ∈ refs, y.created + tm.listLag ≤ time ∧ ∃ c ∈ y.values tm time, Reachable g [c] o

/-- A ref created at `created` may rely on `o`: some pack holds it, and if
that pack has a tombstone then, first, at every moment before the ref is
listed either the tombstone is younger than `delay` or an older ref protects
`o`, and second, any mark taken `delay` after the tombstone holds `o`. Such a
pack cannot be deleted while it alone holds `o`. -/
def Covered (tm : Timing) (g : Graph α) (packs : List (Pack ι α)) (refs : List (Ref ρ α))
    (mark : Option (Mark α)) (now created : Nat) (o : α) : Prop :=
  ∃ p ∈ packs, o ∈ p.members ∧ ∀ time, p.tombstone = some time →
    (∀ at_, now ≤ at_ → at_ < created + tm.listLag →
      at_ < time + tm.delay ∨ Prot tm g refs o at_) ∧
    ∀ m, mark = some m → time + tm.delay ≤ m.taken → o ∈ m.live

/-- A session begun at `first` may rely on `o`: some pack holds it, and if
that pack has a tombstone, the tombstone is not older than the session. -/
def Promised (packs : List (Pack ι α)) (first : Nat) (o : α) : Prop :=
  ∃ p ∈ packs, o ∈ p.members ∧ ∀ time, p.tombstone = some time → first ≤ time

/-- A session begun at `first` may rely on commit `c`: some ref has a value
that reaches `c`, and holds that value or retains it since after the session
began. The value is `c` itself when the session read it; it is a descendant
of `c` after descending swaps. -/
def Anchored (g : Graph α) (refs : List (Ref ρ α)) (first : Nat) (c : α) : Prop :=
  ∃ y ∈ refs, ∃ v, Reachable g [v] c ∧
    (y.head = some v ∨ ∃ time, (v, time) ∈ y.retired ∧ first ≤ time)

/-- The protocol's invariant. -/
structure Inv (tm : Timing) (g : Graph α) (s : State ι α ρ ω) : Prop where
  /-- The mark was not taken in the future. -/
  mark_past : ∀ m, s.mark = some m → m.taken ≤ s.now
  /-- Any in-flight non-atomic mark started in the past or present. -/
  markStart_past : ∀ t, s.markStarted = some t → t ≤ s.now
  /-- No session began in the future. -/
  writer_past : ∀ w session, s.writers w = some session → session.first ≤ s.now
  /-- No ref was created in the future. -/
  ref_past : ∀ x ∈ s.refs, x.created ≤ s.now
  /-- Every tombstone was written when its pack was older than `grace`, and
  not in the future. -/
  tomb_old : ∀ p ∈ s.packs, ∀ time, p.tombstone = some time →
    p.born + tm.grace < time ∧ time ≤ s.now
  /-- Every object under a value a ref holds or retains is covered. -/
  rooted : ∀ x ∈ s.refs, ∀ c ∈ x.values tm s.now, ∀ o, Reachable g [c] o →
    Covered tm g s.packs s.refs s.mark s.now x.created o
  /-- Every object a session knows is promised, while the session can still
  commit. -/
  known : ∀ w session, s.writers w = some session →
    s.now ≤ session.first + tm.window + tm.skew → ∀ o ∈ session.known,
      Promised s.packs session.first o
  /-- Every commit a session read is anchored, while the session can still
  commit. -/
  seen : ∀ w session, s.writers w = some session →
    s.now ≤ session.first + tm.window + tm.skew → ∀ c ∈ session.seen,
      Anchored g s.refs session.first c

/-- A commit is a root of a ref at a time when the ref holds it or replaced
it less than `delay` before. -/
theorem mem_values {x : Ref ρ α} {c : α} {time : Nat} :
    c ∈ x.values tm time ↔
      x.head = some c ∨ ∃ at_, (c, at_) ∈ x.retired ∧ time < at_ + tm.delay := by
  cases h : x.head <;> simp [Ref.values, h, eq_comm]

/-- `packs'` holds every pack of `packs`, with no tombstone `packs` lacked. -/
def Eases (packs packs' : List (Pack ι α)) : Prop :=
  ∀ p ∈ packs, ∃ p' ∈ packs', p'.members = p.members ∧
    ∀ time, p'.tombstone = some time → p.tombstone = some time

/-- Changing every pack by a function that keeps members and adds no
tombstone eases the store. -/
theorem eases_map {packs : List (Pack ι α)} {f : Pack ι α → Pack ι α}
    (spec : ∀ p, (f p).members = p.members ∧
      ∀ time, (f p).tombstone = some time → p.tombstone = some time) :
    Eases packs (packs.map f) :=
  fun p hp => ⟨f p, List.mem_map_of_mem hp, (spec p).1, (spec p).2⟩

/-- Adding packs eases the store. -/
theorem eases_append (packs extra : List (Pack ι α)) : Eases packs (packs ++ extra) :=
  fun p hp => ⟨p, List.mem_append_left _ hp, rfl, fun _ h => h⟩

/-- An eased store keeps every promise. -/
theorem Promised.ease {packs packs' : List (Pack ι α)} {first : Nat} {o : α}
    (ease : Eases packs packs') (h : Promised packs first o) : Promised packs' first o := by
  obtain ⟨p, hp, ho, tomb⟩ := h
  obtain ⟨p', hp', members, older⟩ := ease p hp
  exact ⟨p', hp', members ▸ ho, fun time ht => tomb time (older time ht)⟩

/-- What `has` answers is promised to any session. -/
theorem promised_of_resolvable {packs : List (Pack ι α)} {o : α} (h : Resolvable packs o)
    (first : Nat) : Promised packs first o :=
  let ⟨p, hp, live, ho⟩ := h
  ⟨p, hp, ho, fun time tomb => by rw [live] at tomb; cases tomb⟩

/-- The refs after a change at `now`: every record is still there with its
creation time; a value it held is reachable from the value it holds now, or
is retained since `now`; and a retained value is still retained (unchanged
or refreshed with timestamp `now`) unless it was retained `delay` or longer
ago. -/
def Evolves (tm : Timing) (g : Graph α) (now : Nat) (refs refs' : List (Ref ρ α)) : Prop :=
  ∀ y ∈ refs, ∃ y' ∈ refs', y'.created = y.created ∧
    (∀ c, y.head = some c →
      (∃ c', y'.head = some c' ∧ Reachable g [c'] c) ∨ (c, now) ∈ y'.retired) ∧
    ∀ e ∈ y.retired, e ∈ y'.retired ∨ (e.1, now) ∈ y'.retired ∨ e.2 + tm.delay ≤ now

/-- Refs that did not change have evolved. -/
theorem Evolves.refl (now : Nat) (refs : List (Ref ρ α)) : Evolves tm g now refs refs :=
  fun y hy => ⟨y, hy, rfl, fun c h => .inl ⟨c, h, .root (List.mem_singleton.mpr rfl)⟩,
    fun _ h => .inl h⟩

/-- What a ref protected, it still protects after the refs evolve, at any
time from the change until `delay` after it. A descending swap protects
through the new value; any other change through the retained one. -/
theorem Prot.evolve {now time : Nat} {refs refs' : List (Ref ρ α)} {o : α}
    (ev : Evolves tm g now refs refs') (after : now ≤ time) (soon : time < now + tm.delay)
    (h : Prot tm g refs o time) : Prot tm g refs' o time := by
  obtain ⟨y, hy, listed, c, hc, reach⟩ := h
  obtain ⟨y', hy', created, heads, retired⟩ := ev y hy
  rcases mem_values.mp hc with head | ⟨at_, member, active⟩
  · rcases heads c head with ⟨c', head', descends⟩ | member
    · exact ⟨y', hy', created ▸ listed, c', mem_values.mpr (.inl head'), descends.trans reach⟩
    · exact ⟨y', hy', created ▸ listed, c, mem_values.mpr (.inr ⟨now, member, soon⟩), reach⟩
  · rcases retired _ member with member | refreshed | dropped
    · exact ⟨y', hy', created ▸ listed, c, mem_values.mpr (.inr ⟨at_, member, active⟩), reach⟩
    · exact ⟨y', hy', created ▸ listed, c, mem_values.mpr (.inr ⟨now, refreshed, soon⟩), reach⟩
    · have dropped : at_ + tm.delay ≤ now := dropped
      omega

/-- A commit anchored for a session stays anchored after the refs evolve,
while the session is inside its window: a descending swap leaves it reachable
from the new value, any other change retains the old one, and an entry
retained since the session began is too young to be dropped. -/
theorem Anchored.evolve (valid : tm.Valid) {now first : Nat} {refs refs' : List (Ref ρ α)}
    {c : α} (ev : Evolves tm g now refs refs') (past : first ≤ now)
    (window : now ≤ first + tm.window + tm.skew) (h : Anchored g refs first c) :
    Anchored g refs' first c := by
  obtain ⟨y, hy, v, reach, h⟩ := h
  obtain ⟨y', hy', _, heads, retired⟩ := ev y hy
  rcases h with head | ⟨at_, member, after⟩
  · rcases heads v head with ⟨v', head', descends⟩ | member
    · exact ⟨y', hy', v', descends.trans reach, .inl head'⟩
    · exact ⟨y', hy', v, reach, .inr ⟨now, member, past⟩⟩
  · rcases retired _ member with member | refreshed | dropped
    · exact ⟨y', hy', v, reach, .inr ⟨at_, member, after⟩⟩
    · exact ⟨y', hy', v, reach, .inr ⟨now, refreshed, past⟩⟩
    · have dropped : at_ + tm.delay ≤ now := dropped
      have := valid.delay_long
      omega

/-- Cover carries over to a later state whose store is eased, whose refs
still protect what they protected, and whose mark is the same or gone. -/
theorem Covered.transfer {packs packs' : List (Pack ι α)} {refs refs' : List (Ref ρ α)}
    {mark mark' : Option (Mark α)} {now now' created : Nat} {o : α}
    (h : Covered tm g packs refs mark now created o) (ease : Eases packs packs')
    (later : now ≤ now') (past : created ≤ now')
    (prot : ∀ at_, now' ≤ at_ → at_ < now' + tm.listLag → Prot tm g refs o at_ →
      Prot tm g refs' o at_)
    (marks : ∀ m, mark' = some m → mark = some m) :
    Covered tm g packs' refs' mark' now' created o := by
  obtain ⟨p, hp, ho, cover⟩ := h
  obtain ⟨p', hp', members, older⟩ := ease p hp
  refine ⟨p', hp', members ▸ ho, fun time ht => ?_⟩
  obtain ⟨bridge, marked⟩ := cover time (older time ht)
  refine ⟨fun at_ lo hi => ?_, fun m hm => marked m (marks m hm)⟩
  rcases bridge at_ (Nat.le_trans later lo) hi with early | guarded
  · exact .inl early
  · exact .inr (prot at_ lo (by omega) guarded)

/-- The timing argument for `has`. An object promised to a session still
inside its window is covered for a ref created by now: a tombstone on its
pack is too recent for any mark, taken or to come before the ref is listed,
to license a deletion. -/
theorem Promised.covered (valid : tm.Valid) {packs : List (Pack ι α)} {refs : List (Ref ρ α)}
    {mark : Option (Mark α)} {first created now : Nat} {o : α} (h : Promised packs first o)
    (markPast : ∀ m, mark = some m → m.taken ≤ now) (past : created ≤ now)
    (window : now ≤ first + tm.window + tm.skew) : Covered tm g packs refs mark now created o := by
  obtain ⟨p, hp, ho, tomb⟩ := h
  have := valid.delay_long
  refine ⟨p, hp, ho, fun time ht => ⟨fun at_ _ hi => .inl ?_, fun m hm late => ?_⟩⟩
  · have := tomb time ht
    omega
  · have := tomb time ht
    have := markPast m hm
    omega

/-- The timing argument for a ref read. An object under a commit anchored for
a session still inside its window is covered for a ref created by now. Until
the new ref is listed, the ref that anchors the commit protects the object,
or whatever bridged that ref does. -/
theorem Anchored.covered (valid : tm.Valid) {packs : List (Pack ι α)} {refs : List (Ref ρ α)}
    {mark : Option (Mark α)} {first created now : Nat} {c o : α}
    (rooted : ∀ x ∈ refs, ∀ c ∈ x.values tm now, ∀ o, Reachable g [c] o →
      Covered tm g packs refs mark now x.created o)
    (h : Anchored g refs first c) (reach : Reachable g [c] o) (past : created ≤ now)
    (window : now ≤ first + tm.window + tm.skew) : Covered tm g packs refs mark now created o := by
  obtain ⟨y, hy, v, descends, anchor⟩ := h
  have := valid.delay_long
  have under := descends.trans reach
  -- The anchoring ref holds or retains the value until the new ref is listed.
  have holds : ∀ at_, at_ ≤ now + tm.listLag → v ∈ y.values tm at_ := by
    intro at_ soon
    rcases anchor with head | ⟨time, member, after⟩
    · exact mem_values.mpr (.inl head)
    · exact mem_values.mpr (.inr ⟨time, member, by omega⟩)
  obtain ⟨p, hp, ho, cover⟩ := rooted y hy v (holds now (by omega)) o under
  refine ⟨p, hp, ho, fun time ht => ⟨fun at_ lo hi => ?_, (cover time ht).2⟩⟩
  by_cases listed : y.created + tm.listLag ≤ at_
  · exact .inr ⟨y, hy, listed, v, holds at_ (by omega), under⟩
  · exact (cover time ht).1 at_ lo (by omega)

/-- `waited` holds exactly when the pack has a tombstone at least `delay`
older than the mark. -/
theorem waited_iff {m : Mark α} {p : Pack ι α} :
    waited tm m p = true ↔ ∃ time, p.tombstone = some time ∧ time + tm.delay ≤ m.taken := by
  unfold waited
  cases p.tombstone <;> simp

section Preservation

variable [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω]
variable {s : State ι α ρ ω}

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] in
/-- A session may note any object the store resolves and any commit a ref
holds. -/
theorem Inv.notes (inv : Inv tm g s) (w : ω) {objects commits : List α}
    (fresh : ∀ o ∈ objects, Resolvable s.packs o)
    (held : ∀ c ∈ commits, ∃ x ∈ s.refs, x.head = some c) :
    Inv tm g (s.notes w objects commits) where
  mark_past := inv.mark_past
  markStart_past := inv.markStart_past
  ref_past := inv.ref_past
  tomb_old := inv.tomb_old
  rooted := inv.rooted
  writer_past := by
    intro x session hx
    simp only [State.notes] at hx
    split at hx
    · cases hx
      cases prev : s.writers w with
      | none => exact Nat.le_refl _
      | some w₀ => exact inv.writer_past w w₀ prev
    · exact inv.writer_past x session hx
  known := by
    intro x session hx window o ho
    simp only [State.notes] at hx
    split at hx
    · cases hx
      rcases List.mem_append.mp ho with ho | ho
      · exact promised_of_resolvable (fresh o ho) _
      · cases prev : s.writers w with
        | none => rw [prev] at ho; cases ho
        | some w₀ =>
          rw [prev] at ho window
          exact (show note s.now objects commits (some w₀) = _ from rfl) ▸
            inv.known w w₀ prev window o ho
    · exact inv.known x session hx window o ho
  seen := by
    intro x session hx window c hc
    simp only [State.notes] at hx
    split at hx
    · cases hx
      rcases List.mem_append.mp hc with hc | hc
      · obtain ⟨y, hy, head⟩ := held c hc
        exact ⟨y, hy, c, .root (List.mem_singleton.mpr rfl), .inl head⟩
      · cases prev : s.writers w with
        | none => rw [prev] at hc; cases hc
        | some w₀ =>
          rw [prev] at hc window
          exact (show note s.now objects commits (some w₀) = _ from rfl) ▸
            inv.seen w w₀ prev window c hc
    · exact inv.seen x session hx window c hc

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- Easing the store keeps the invariant: packs added without tombstones,
tombstones removed. -/
theorem Inv.ease (inv : Inv tm g s) {packs : List (Pack ι α)} (ease : Eases s.packs packs)
    (old : ∀ p' ∈ packs, ∀ time, p'.tombstone = some time →
      ∃ p ∈ s.packs, p.born = p'.born ∧ p.tombstone = some time) :
    Inv tm g { s with packs := packs } where
  mark_past := inv.mark_past
  markStart_past := inv.markStart_past
  writer_past := inv.writer_past
  ref_past := inv.ref_past
  seen := inv.seen
  tomb_old := by
    intro p' hp' time ht
    obtain ⟨p, hp, born, tomb⟩ := old p' hp' time ht
    exact born ▸ inv.tomb_old p hp time tomb
  rooted := fun x hx c hc o reach =>
    (inv.rooted x hx c hc o reach).transfer ease (Nat.le_refl _) (inv.ref_past x hx)
      (fun _ _ _ h => h) (fun _ h => h)
  known := fun w session hw window o ho => (inv.known w session hw window o ho).ease ease

omit [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A changed pack keeps its members and age and gains no tombstone, for each
of the two changes that remove tombstones. -/
theorem lift_spec (tm : Timing) (now : Nat) (i : ι) (p : Pack ι α) :
    ((revive i p).members = p.members ∧ (revive i p).born = p.born ∧
        ∀ time, (revive i p).tombstone = some time → p.tombstone = some time) ∧
      ((reupload tm now i p).members = p.members ∧ (reupload tm now i p).born = p.born ∧
        ∀ time, (reupload tm now i p).tombstone = some time → p.tombstone = some time) := by
  unfold revive reupload
  constructor <;> split <;> first
    | exact ⟨rfl, rfl, fun _ h => by cases h⟩
    | exact ⟨rfl, rfl, fun _ h => h⟩

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- Removing tombstones keeps the invariant. -/
theorem Inv.lift (inv : Inv tm g s) {f : Pack ι α → Pack ι α}
    (spec : ∀ p, (f p).members = p.members ∧ (f p).born = p.born ∧
      ∀ time, (f p).tombstone = some time → p.tombstone = some time) :
    Inv tm g { s with packs := s.packs.map f } :=
  inv.ease (eases_map fun p => ⟨(spec p).1, (spec p).2.2⟩) fun p' hp' time ht => by
    obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hp'
    exact ⟨p, hp, (spec p).2.1.symm, (spec p).2.2 time ht⟩

omit [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- An upload keeps the invariant, whether the pack is new, exists, or exists
under a tombstone. -/
theorem Inv.addPack (inv : Inv tm g s) (i : ι) (members : List α) :
    Inv tm g (s.addPack tm i members) := by
  unfold State.addPack
  split
  · exact inv.lift fun p => (lift_spec tm s.now i p).2
  · refine inv.ease (eases_append _ _) fun p' hp' time ht => ?_
    rcases List.mem_append.mp hp' with hp' | hp'
    · exact ⟨p', hp', rfl, ht⟩
    · rw [List.mem_singleton.mp hp'] at ht
      cases ht

omit [DecidableEq ι] [DecidableEq ω] in
/-- Setting a ref makes the refs evolve, provided a swap that claims to
descend does: its new value reaches each value it replaces. -/
theorem evolves_setHead (s : State ι α ρ ω) (r : ρ) (head : Option α) (descends : Bool)
    (descending : descends = true → ∀ y ∈ s.refs, y.name = r → ∀ old, y.head = some old →
      ∃ c, head = some c ∧ Reachable g [c] old) :
    Evolves tm g s.now s.refs (s.setHead tm r head descends).refs := by
  have same : ∀ y ∈ s.refs, ∀ {refs' : List (Ref ρ α)}, y ∈ refs' →
      ∃ y' ∈ refs', y'.created = y.created ∧
        (∀ c, y.head = some c →
          (∃ c', y'.head = some c' ∧ Reachable g [c'] c) ∨ (c, s.now) ∈ y'.retired) ∧
        ∀ e ∈ y.retired, e ∈ y'.retired ∨ (e.1, s.now) ∈ y'.retired ∨ e.2 + tm.delay ≤ s.now :=
    fun y _ _ hy' => ⟨y, hy', rfl, fun c h => .inl ⟨c, h, .root (List.mem_singleton.mpr rfl)⟩,
      fun _ h => .inl h⟩
  simp only [State.setHead]
  split
  · intro y hy
    by_cases named : y.name = r
    · refine ⟨y.replace tm s.now head descends, List.mem_map.mpr ⟨y, hy, by simp [named]⟩, rfl,
        fun c hc => ?_, fun e he => ?_⟩
      · cases flag : descends with
        | true =>
          obtain ⟨c', new, reach⟩ := descending flag y hy named c hc
          exact .inl ⟨c', new, reach⟩
        | false => exact .inr (by simp [Ref.replace, hc])
      · by_cases active : s.now < e.2 + tm.delay
        · cases hhead : y.head with
          | none => exact .inl (by simp [Ref.replace, hhead, he, active])
          | some old =>
            cases flag : descends with
            | true => exact .inl (by simp [Ref.replace, hhead, he, active])
            | false =>
              by_cases eq : e.1 = old
              · exact .inr (.inl (by simp [Ref.replace, hhead, eq]))
              · exact .inl (by simp [Ref.replace, hhead, eq, he, active])
        · exact .inr (.inr (Nat.le_of_not_lt active))
    · exact same y hy (List.mem_map.mpr ⟨y, hy, by simp [named]⟩)
  · cases head with
    | none => exact fun y hy => same y hy hy
    | some c => exact fun y hy => same y hy (List.mem_append_left _ hy)

omit [DecidableEq ι] [DecidableEq ω] in
/-- Where the roots of a ref come from after the ref named `r` is set: a
root some record had before, or the new value, on a record of that name or on
a record created now when the name had none. -/
theorem values_setHead (s : State ι α ρ ω) (r : ρ) (head : Option α) (descends : Bool) :
    ∀ x' ∈ (s.setHead tm r head descends).refs, ∀ c ∈ x'.values tm s.now,
      (∃ y ∈ s.refs, y.created = x'.created ∧ c ∈ y.values tm s.now) ∨
        (head = some c ∧ ((∃ y ∈ s.refs, y.name = r ∧ y.created = x'.created) ∨
          (x'.created = s.now ∧ ∀ y ∈ s.refs, y.name ≠ r))) := by
  intro x' hx' c hc
  simp only [State.setHead] at hx'
  split at hx'
  · obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx'
    by_cases named : y.name = r
    · simp only [named, ↓reduceIte] at hc ⊢
      rcases mem_values.mp hc with new | ⟨at_, member, active⟩
      · exact .inr ⟨new, .inl ⟨y, hy, named, rfl⟩⟩
      · refine .inl ⟨y, hy, rfl, mem_values.mpr ?_⟩
        simp only [Ref.replace] at member
        cases isHead : y.head with
        | none =>
          simp only [isHead] at member
          exact .inr ⟨at_, (List.mem_filter.mp member).1, active⟩
        | some old =>
          simp only [isHead] at member
          cases descends with
          | true =>
            simp only [↓reduceIte] at member
            exact .inr ⟨at_, (List.mem_filter.mp member).1, active⟩
          | false =>
            simp only [Bool.false_eq_true, ↓reduceIte] at member
            rcases List.mem_cons.mp member with eq | inTail
            · cases eq
              exact .inl rfl
            · exact .inr ⟨at_, (List.mem_filter.mp (List.mem_filter.mp inTail).1).1, active⟩
    · simp only [named, ↓reduceIte] at hc ⊢
      exact .inl ⟨y, hy, rfl, hc⟩
  · rename_i unnamed
    have absent : ∀ y ∈ s.refs, y.name ≠ r := fun y hy named =>
      unnamed (List.any_eq_true.mpr ⟨y, hy, by simpa using named⟩)
    cases head with
    | none => exact .inl ⟨x', hx', rfl, hc⟩
    | some c' =>
      rcases List.mem_append.mp hx' with hx' | hx'
      · exact .inl ⟨x', hx', rfl, hc⟩
      · rw [List.mem_singleton.mp hx'] at hc ⊢
        rcases mem_values.mp hc with new | ⟨_, member, _⟩
        · exact .inr ⟨new, .inr ⟨rfl, absent⟩⟩
        · cases member

omit [DecidableEq ι] [DecidableEq ω] in
/-- Setting a ref keeps the invariant when a swap that claims to descend
does, and every object under the new value is covered for the records that
take it. `fresh` receives, for a record that existed, the cover of
everything under its old value. Entries dropped from the record were
retained `delay` or longer ago and are roots no more. -/
theorem Inv.setHead (valid : tm.Valid) (inv : Inv tm g s) (r : ρ) (head : Option α)
    (descends : Bool)
    (descending : descends = true → ∀ y ∈ s.refs, y.name = r → ∀ old, y.head = some old →
      ∃ c, head = some c ∧ Reachable g [c] old)
    (fresh : ∀ c, head = some c → ∀ o, Reachable g [c] o → ∀ created, created ≤ s.now →
      (∀ old o', (∀ y ∈ s.refs, y.name = r → y.head = some old) → (∃ y ∈ s.refs, y.name = r) →
        Reachable g [old] o' →
        Covered tm g s.packs (s.setHead tm r head descends).refs s.mark s.now created o') →
      Covered tm g s.packs (s.setHead tm r head descends).refs s.mark s.now created o) :
    Inv tm g (s.setHead tm r head descends) := by
  have ev := evolves_setHead (tm := tm) s r head descends descending
  have := valid.delay_long
  have carry : ∀ {created o}, created ≤ s.now →
      Covered tm g s.packs s.refs s.mark s.now created o →
      Covered tm g s.packs (s.setHead tm r head descends).refs s.mark s.now created o :=
    fun past h => h.transfer (fun p hp => ⟨p, hp, rfl, fun _ h => h⟩) (Nat.le_refl _) past
      (fun at_ lo hi => Prot.evolve ev lo (by omega)) (fun _ h => h)
  refine { mark_past := inv.mark_past, markStart_past := inv.markStart_past,
           writer_past := inv.writer_past, tomb_old := inv.tomb_old,
           known := inv.known, ref_past := ?_, rooted := ?_, seen := ?_ }
  · intro x' hx'
    simp only [State.setHead] at hx'
    split at hx'
    · obtain ⟨y, hy, rfl⟩ := List.mem_map.mp hx'
      split <;> exact inv.ref_past y hy
    · cases head with
      | none => exact inv.ref_past x' hx'
      | some c =>
        rcases List.mem_append.mp hx' with hx' | hx'
        · exact inv.ref_past x' hx'
        · rw [List.mem_singleton.mp hx']
          exact Nat.le_refl _
  · intro x' hx' c hc o reach
    rcases values_setHead s r head descends x' hx' c hc with ⟨y, hy, created, hc'⟩ | ⟨new, source⟩
    · exact created ▸ carry (inv.ref_past y hy) (inv.rooted y hy c hc' o reach)
    · rcases source with ⟨y, hy, named, created⟩ | ⟨created, absent⟩
      · refine fresh c new o reach _ (created ▸ inv.ref_past y hy) fun old o' heads _ reach' => ?_
        exact created ▸ carry (inv.ref_past y hy)
          (inv.rooted y hy old (mem_values.mpr (.inl (heads y hy named))) o' reach')
      · exact fresh c new o reach _ (Nat.le_of_eq created) fun old o' _ ⟨z, hz, named⟩ _ =>
          absurd named (absent z hz)
  · exact fun w session hw window c hc =>
      (inv.seen w session hw window c hc).evolve valid ev (inv.writer_past w session hw) window

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A mark keeps the invariant. A ref too young to be listed is safe without
being marked: its objects' tombstones are younger than `delay`, or an older
ref the mark does list protects them. -/
theorem Inv.mark (inv : Inv tm g s) {live : List α} (complete : Complete tm g s live) :
    Inv tm g { s with mark := some ⟨s.now, live⟩, markStarted := none } where
  mark_past := by
    intro m hm
    cases hm
    exact Nat.le_refl _
  markStart_past := by intro t ht; cases ht
  writer_past := inv.writer_past
  ref_past := inv.ref_past
  tomb_old := inv.tomb_old
  known := inv.known
  seen := inv.seen
  rooted := by
    intro x hx c hc o reach
    obtain ⟨p, hp, ho, cover⟩ := inv.rooted x hx c hc o reach
    refine ⟨p, hp, ho, fun time ht => ⟨(cover time ht).1, fun m hm late => ?_⟩⟩
    cases hm
    by_cases listed : x.created + tm.listLag ≤ s.now
    · exact complete x hx listed c hc o reach
    · have late : time + tm.delay ≤ s.now := late
      rcases (cover time ht).1 s.now (Nat.le_refl _) (by omega) with early | ⟨y, hy, old, c', hc', reach'⟩
      · omega
      · exact complete y hy old c' hc' o reach'

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- Starting Phase 1 of a non-atomic mark keeps the invariant. -/
theorem Inv.markStart (inv : Inv tm g s) :
    Inv tm g { s with markStarted := some s.now } where
  mark_past := inv.mark_past
  markStart_past := by
    intro t ht
    cases ht
    exact Nat.le_refl _
  writer_past := inv.writer_past
  ref_past := inv.ref_past
  tomb_old := inv.tomb_old
  known := inv.known
  seen := inv.seen
  rooted := inv.rooted

omit [DecidableEq ι] [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- Finishing Phase 1 of a non-atomic mark started at `startedAt` installs
`Mark.taken := startedAt` (strictly conservative relative to `s.now`) and keeps
the invariant. -/
theorem Inv.markEnd (inv : Inv tm g s) {startedAt : Nat} {live : List α}
    (started : s.markStarted = some startedAt) (complete : Complete tm g s live) :
    Inv tm g { s with mark := some ⟨startedAt, live⟩, markStarted := none } where
  mark_past := by
    intro m hm
    cases hm
    exact inv.markStart_past startedAt started
  markStart_past := by intro t ht; cases ht
  writer_past := inv.writer_past
  ref_past := inv.ref_past
  tomb_old := inv.tomb_old
  known := inv.known
  seen := inv.seen
  rooted := by
    intro x hx c hc o reach
    obtain ⟨p, hp, ho, cover⟩ := inv.rooted x hx c hc o reach
    refine ⟨p, hp, ho, fun time ht => ⟨(cover time ht).1, fun m hm late => ?_⟩⟩
    cases hm
    have hStartLe : startedAt ≤ s.now := inv.markStart_past startedAt started
    by_cases listed : x.created + tm.listLag ≤ s.now
    · exact complete x hx listed c hc o reach
    · have lateNow : time + tm.delay ≤ s.now := Nat.le_trans late hStartLe
      rcases (cover time ht).1 s.now (Nat.le_refl _) (by omega) with early | ⟨y, hy, old, c', hc', reach'⟩
      · omega
      · exact complete y hy old c' hc' o reach'

omit [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A tombstone seen after `entomb` is the new one on pack `i` or was there
before; members and age are unchanged. -/
theorem entomb_spec (now : Nat) (i : ι) (p : Pack ι α) :
    (entomb now i p).members = p.members ∧ (entomb now i p).born = p.born ∧
      ∀ time, (entomb now i p).tombstone = some time →
        (p.id = i ∧ time = now) ∨ p.tombstone = some time := by
  unfold entomb
  split
  · rename_i named
    exact ⟨rfl, rfl, fun _ h => .inl ⟨named, (Option.some.inj h).symm⟩⟩
  · exact ⟨rfl, rfl, fun _ h => .inr h⟩

omit [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A tombstone keeps the invariant. It is written now, so no mark is `delay`
past it, no ref can be unlisted that long, and no session began after it. -/
theorem Inv.tombstone (valid : tm.Valid) (inv : Inv tm g s) {m : Mark α} {i : ι}
    (candidate : Candidate tm s m i) :
    Inv tm g { s with packs := s.packs.map (entomb s.now i) } where
  mark_past := inv.mark_past
  markStart_past := inv.markStart_past
  writer_past := inv.writer_past
  ref_past := inv.ref_past
  seen := inv.seen
  tomb_old := by
    intro p' hp' time ht
    obtain ⟨p, hp, rfl⟩ := List.mem_map.mp hp'
    rw [(entomb_spec s.now i p).2.1]
    rcases (entomb_spec s.now i p).2.2 time ht with ⟨named, rfl⟩ | old
    · exact ⟨(candidate.2 p hp named).2.2.1, Nat.le_refl _⟩
    · exact inv.tomb_old p hp time old
  rooted := by
    intro x hx c hc o reach
    obtain ⟨p, hp, ho, cover⟩ := inv.rooted x hx c hc o reach
    refine ⟨entomb s.now i p, List.mem_map_of_mem hp, (entomb_spec s.now i p).1 ▸ ho,
      fun time ht => ?_⟩
    rcases (entomb_spec s.now i p).2.2 time ht with ⟨_, rfl⟩ | old
    · have := valid.delay_long
      have := inv.ref_past x hx
      refine ⟨fun at_ _ hi => .inl (by omega), fun m' hm' late => ?_⟩
      have := inv.mark_past m' hm'
      omega
    · exact cover time old
  known := by
    intro w session hw window o ho
    obtain ⟨p, hp, hmem, tomb⟩ := inv.known w session hw window o ho
    refine ⟨entomb s.now i p, List.mem_map_of_mem hp, (entomb_spec s.now i p).1 ▸ hmem,
      fun time ht => ?_⟩
    rcases (entomb_spec s.now i p).2.2 time ht with ⟨_, rfl⟩ | old
    · exact inv.writer_past w session hw
    · exact tomb time old

omit [DecidableEq α] [DecidableEq ρ] [DecidableEq ω] in
/-- A delete keeps the invariant. A ref that relied on the pack is in the
mark, so the delete condition found its object elsewhere; a session that
relied on it began at least `delay` ago and is over. -/
theorem Inv.delete (valid : tm.Valid) (inv : Inv tm g s) {m : Mark α} (hm : s.mark = some m)
    {i : ι} (doomed : Doomed tm s m i) :
    Inv tm g { s with packs := s.packs.filter fun p => decide (p.id ≠ i) } where
  mark_past := inv.mark_past
  markStart_past := inv.markStart_past
  writer_past := inv.writer_past
  ref_past := inv.ref_past
  seen := inv.seen
  tomb_old := fun p hp => inv.tomb_old p (List.mem_filter.mp hp).1
  rooted := by
    intro x hx c hc o reach
    obtain ⟨p, hp, ho, cover⟩ := inv.rooted x hx c hc o reach
    by_cases named : p.id = i
    · obtain ⟨time, ht, late⟩ := waited_iff.mp (doomed.2 p hp named).1
      obtain ⟨q, hq, qlive, qo⟩ := (doomed.2 p hp named).2 o ho ((cover time ht).2 m hm late)
      have other : q.id ≠ i := by
        intro same
        obtain ⟨time', ht', _⟩ := waited_iff.mp (doomed.2 q hq same).1
        rw [qlive] at ht'
        cases ht'
      exact ⟨q, List.mem_filter.mpr ⟨hq, by simpa using other⟩, qo,
        fun time' ht' => by rw [qlive] at ht'; cases ht'⟩
    · exact ⟨p, List.mem_filter.mpr ⟨hp, by simpa using named⟩, ho, cover⟩
  known := by
    intro w session hw window o ho
    obtain ⟨p, hp, hmem, tomb⟩ := inv.known w session hw window o ho
    by_cases named : p.id = i
    · obtain ⟨time, ht, late⟩ := waited_iff.mp (doomed.2 p hp named).1
      have := tomb time ht
      have := inv.mark_past m hm
      have := valid.delay_long
      have window : s.now ≤ session.first + tm.window + tm.skew := window
      omega
    · exact ⟨p, List.mem_filter.mpr ⟨hp, by simpa using named⟩, hmem, tomb⟩

/-- Every step of the protocol keeps the invariant. -/
theorem Inv.step (valid : tm.Valid) (inv : Inv tm g s) {e : Event ι α ρ ω}
    (allowed : Allowed tm g s e) : Inv tm g (apply tm s e) := by
  cases e with
  | has w o =>
    exact inv.notes w (fun o' ho' => by rw [List.mem_singleton.mp ho']; exact allowed)
      (fun _ h => nomatch h)
  | read w r c =>
    obtain ⟨x, hx, _, head⟩ := allowed
    exact inv.notes w (fun _ h => nomatch h)
      (fun c' hc' => by rw [List.mem_singleton.mp hc']; exact ⟨x, hx, head⟩)
  | upload w i members =>
    exact (inv.addPack i members).notes w
      (fun o ho => of_decide_eq_true (List.mem_filter.mp ho).2) (fun _ h => nomatch h)
  | commit w r expect c descends =>
    obtain ⟨session, hw, window, expects, descending, closure⟩ := allowed
    have reaches : descends = true → ∀ y ∈ s.refs, y.name = r → ∀ old, y.head = some old →
        ∃ c', some c = some c' ∧ Reachable g [c'] old :=
      fun flag y hy named old isHead =>
        ⟨c, rfl, descending flag old ((expects.1 y hy named).symm.trans isHead)⟩
    refine inv.setHead valid r (some c) descends reaches fun c' new o reach created past kept => ?_
    cases new
    have ev := evolves_setHead (tm := tm) s r (some c) descends reaches
    rcases closure o reach with ho | ho | ho
    · exact (inv.known w session hw window o ho).covered valid inv.mark_past past window
    · cases expect with
      | none => exact absurd ho Reachable.not_nil
      | some old => exact kept old o expects.1 (expects.2 (by simp)) ho
    · obtain ⟨c₀, hc₀, reach₀⟩ := ho.exists_root
      have := valid.delay_long
      exact (Anchored.covered valid inv.rooted (inv.seen w session hw window c₀ hc₀) reach₀ past
        window).transfer (fun p hp => ⟨p, hp, rfl, fun _ h => h⟩) (Nat.le_refl _) past
        (fun at_ lo hi => Prot.evolve ev lo (by omega)) (fun _ h => h)
  | abandon w =>
    refine { inv with writer_past := ?_, known := ?_, seen := ?_ } <;>
    · intro x session hx
      simp only [apply] at hx
      split at hx
      · cases hx
      · first | exact inv.writer_past x session hx | exact inv.known x session hx
              | exact inv.seen x session hx
  | unref r => exact inv.setHead valid r none false (fun h => nomatch h) (fun _ h => nomatch h)
  | mark epoch live => exact inv.mark allowed.2
  | markStart epoch => exact inv.markStart
  | markEnd epoch live =>
    obtain ⟨_, startedAt, hStart, _, hComplete⟩ := allowed
    simp only [apply, hStart]
    exact inv.markEnd hStart hComplete
  | tombstone epoch i =>
    obtain ⟨_, m, _, candidate⟩ := allowed
    exact inv.tombstone valid candidate
  | restore epoch i => exact inv.lift fun p => (lift_spec tm s.now i p).1
  | delete epoch i =>
    obtain ⟨_, m, hm, doomed⟩ := allowed
    exact inv.delete valid hm doomed
  | compact epoch j members =>
    refine inv.ease (eases_append _ _) fun p' hp' time ht => ?_
    rcases List.mem_append.mp hp' with hp' | hp'
    · exact ⟨p', hp', rfl, ht⟩
    · rw [List.mem_singleton.mp hp'] at ht
      cases ht
  | takeover =>
    refine { inv with mark_past := ?_, markStart_past := ?_, rooted := ?_ }
    · intro m hm
      cases hm
    · intro t ht
      cases ht
    · exact fun x hx c hc o reach =>
        (inv.rooted x hx c hc o reach).transfer (fun p hp => ⟨p, hp, rfl, fun _ h => h⟩)
          (Nat.le_refl _) (inv.ref_past x hx) (fun _ _ _ h => h) (fun _ h => nomatch h)
  | tick elapsed =>
    have later : s.now ≤ s.now + elapsed := Nat.le_add_right _ _
    exact
      { mark_past := fun m hm => Nat.le_trans (inv.mark_past m hm) later
        markStart_past := fun t ht => Nat.le_trans (inv.markStart_past t ht) later
        writer_past := fun w session hw => Nat.le_trans (inv.writer_past w session hw) later
        ref_past := fun x hx => Nat.le_trans (inv.ref_past x hx) later
        tomb_old := fun p hp time ht =>
          ⟨(inv.tomb_old p hp time ht).1, Nat.le_trans (inv.tomb_old p hp time ht).2 later⟩
        rooted := fun x hx c hc o reach => by
          have active : c ∈ x.values tm s.now := by
            rcases mem_values.mp hc with head | ⟨at_, member, active⟩
            · exact mem_values.mpr (.inl head)
            · exact mem_values.mpr (.inr ⟨at_, member, Nat.lt_of_le_of_lt later active⟩)
          exact (inv.rooted x hx c active o reach).transfer
            (fun p hp => ⟨p, hp, rfl, fun _ h => h⟩) later
            (Nat.le_trans (inv.ref_past x hx) later) (fun _ _ _ h => h) (fun _ h => h)
        known := fun w session hw window => inv.known w session hw (Nat.le_trans later window)
        seen := fun w session hw window => inv.seen w session hw (Nat.le_trans later window) }

end Preservation

end Terrane.Collect
