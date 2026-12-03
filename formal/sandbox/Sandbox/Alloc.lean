/-!
# Host identities

Three host-wide number spaces must never be shared between two sandboxes: the
XFS project ID that carries a sandbox's disk quota, the range of host user IDs
its user namespace maps to, and its network address. The daemon allocates one
*slot* per sandbox when it is created and releases it when the sandbox is
removed; all three identities are computed from the slot, so they cannot
disagree with each other.

Sandbox identifiers are never reused (`Authz.removed_permanent`), but slots
must be, because the host user ID space only fits a bounded number of ranges.

Files in an upper layer are stored with the user IDs the sandbox sees, and the
sandbox's range is applied by an ID-mapped mount. A snapshot or fork therefore
copies ownership that is independent of any slot, and the child of a fork
gets its own range without rewriting a file.

* a slot belongs to at most one sandbox, and a sandbox has at most one slot
  (`Slots` by construction, `Wf.unique`);
* allocation takes only a free slot and changes no other (`allocate_spec`),
  and succeeds whenever a slot is free (`allocate_complete`);
* release frees only the removed sandbox's slot (`release_spec`); and
* distinct slots give disjoint host user ID ranges (`hostUid_disjoint`).
-/

namespace Sandbox.Alloc

/-- The sandbox holding each slot. -/
abbrev Slots := Nat → Option Nat

/-- The slots `0` to `capacity - 1` exist. A slot table is well formed when
every held slot exists and no sandbox holds two. -/
structure Wf (capacity : Nat) (slots : Slots) : Prop where
  bounded : ∀ s id, slots s = some id → s < capacity
  unique : ∀ s s' id, slots s = some id → slots s' = some id → s = s'

/-- Gives the lowest free slot to a sandbox that has none, or returns `none`
when the sandbox has a slot or no slot is free. -/
def allocate (capacity : Nat) (slots : Slots) (id : Nat) : Option (Nat × Slots) :=
  if (List.range capacity).any (fun s => slots s == some id) then none
  else
    match (List.range capacity).find? fun s => (slots s).isNone with
    | none => none
    | some slot => some (slot, fun s => if s = slot then some id else slots s)

/-- Frees the slot of a removed sandbox. -/
def release (slots : Slots) (id : Nat) : Slots :=
  fun s => if slots s = some id then none else slots s

/-- Allocation takes a free, existing slot and changes no other. -/
theorem allocate_spec {capacity : Nat} {slots slots' : Slots} {id slot : Nat}
    (h : allocate capacity slots id = some (slot, slots')) :
    slot < capacity ∧ slots slot = none ∧ slots' slot = some id ∧
      ∀ s, s ≠ slot → slots' s = slots s := by
  unfold allocate at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · next found hfind =>
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      have free := List.find?_some hfind
      have inRange := List.mem_of_find?_eq_some hfind
      refine ⟨List.mem_range.mp inRange, by simpa using free, by simp, ?_⟩
      intro s distinct
      simp [distinct]

/-- Allocation keeps the slot table well formed. -/
theorem allocate_wf {capacity : Nat} {slots slots' : Slots} {id slot : Nat}
    (wf : Wf capacity slots) (h : allocate capacity slots id = some (slot, slots')) :
    Wf capacity slots' := by
  obtain ⟨inRange, _, _, frame⟩ := allocate_spec h
  have absent : ∀ s, slots s ≠ some id := by
    intro s held
    unfold allocate at h
    split at h
    · simp at h
    · next none =>
      exact none (List.any_eq_true.mpr ⟨s, List.mem_range.mpr (wf.bounded s id held), by simp [held]⟩)
  constructor
  · intro s owner held
    by_cases same : s = slot
    · exact same ▸ inRange
    · exact wf.bounded s owner (frame s same ▸ held)
  · intro s s' owner held held'
    by_cases same : s = slot <;> by_cases same' : s' = slot
    · rw [same, same']
    · subst same
      rw [(allocate_spec h).2.2.1] at held
      rw [frame s' same'] at held'
      exact absurd (Option.some.inj held ▸ held') (absent s')
    · subst same'
      rw [(allocate_spec h).2.2.1] at held'
      rw [frame s same] at held
      exact absurd (Option.some.inj held' ▸ held) (absent s)
    · exact wf.unique s s' owner (frame s same ▸ held) (frame s' same' ▸ held')

/-- Allocation succeeds whenever the sandbox has no slot and one is free. -/
theorem allocate_complete {capacity : Nat} {slots : Slots} {id : Nat}
    (absent : ∀ s, slots s ≠ some id) (free : ∃ s, s < capacity ∧ slots s = none) :
    ∃ result, allocate capacity slots id = some result := by
  obtain ⟨s, inRange, isFree⟩ := free
  unfold allocate
  split
  · next held =>
    obtain ⟨s', _, eq⟩ := List.any_eq_true.mp held
    exact absurd (by simpa using eq) (absent s')
  · split
    · next none =>
      have := List.find?_eq_none.mp none s (List.mem_range.mpr inRange)
      simp [isFree] at this
    · exact ⟨_, rfl⟩

/-- Release frees the removed sandbox's slot and no other. -/
theorem release_spec (slots : Slots) (id : Nat) :
    (∀ s, release slots id s ≠ some id) ∧
      ∀ s other, other ≠ id → (release slots id s = some other ↔ slots s = some other) := by
  constructor
  · intro s held
    unfold release at held
    split at held
    · simp at held
    · next kept => exact kept held
  · intro s other distinct
    unfold release
    split
    · next held => simp [held, Ne.symm distinct]
    · rfl

/-- Release keeps the slot table well formed. -/
theorem release_wf {capacity : Nat} {slots : Slots} (wf : Wf capacity slots) (id : Nat) :
    Wf capacity (release slots id) := by
  have held : ∀ s owner, release slots id s = some owner → slots s = some owner := by
    intro s owner h
    unfold release at h
    split at h
    · simp at h
    · exact h
  exact ⟨fun s owner h => wf.bounded s owner (held s owner h),
    fun s s' owner h h' => wf.unique s s' owner (held s owner h) (held s' owner h')⟩

/-! ## Identities derived from a slot -/

/-- The number of user IDs a sandbox sees. -/
def uidSpan : Nat := 65536

/-- The host user ID a sandbox's user ID maps to. -/
def hostUid (base slot uid : Nat) : Nat :=
  base + slot * uidSpan + uid

/-- A sandbox's XFS project ID. -/
def projectId (base slot : Nat) : Nat :=
  base + slot

/-- The host's address in the sandbox subnet, the gateway of every sandbox
and the address of its DNS stub. -/
def gateway (base : Nat) : Nat :=
  base + 1

/-- A sandbox's network address, as an offset into the sandbox subnet. -/
def address (base slot : Nat) : Nat :=
  base + 2 + slot

/-- Two sandboxes never map to the same host user ID. -/
theorem hostUid_disjoint {base slot slot' uid uid' : Nat} (inSpan : uid < uidSpan)
    (inSpan' : uid' < uidSpan) (h : hostUid base slot uid = hostUid base slot' uid') :
    slot = slot' ∧ uid = uid' := by
  simp only [hostUid, uidSpan] at *
  omega

/-- Two sandboxes never share a project ID or an address. -/
theorem projectId_injective {base slot slot' : Nat} :
    (projectId base slot = projectId base slot' → slot = slot') ∧
      (address base slot = address base slot' → slot = slot') := by
  simp only [projectId, address]
  omega

/-- No sandbox is given the host's gateway address. -/
theorem gateway_distinct (base slot : Nat) : address base slot ≠ gateway base := by
  simp only [address, gateway]
  omega

/-- Helper: `List.find?` on a prefix of natural numbers returns the first
element satisfying `p`. -/
private theorem find?_range_minimal {p : Nat → Bool} {n k : Nat}
    (h : (List.range n).find? p = some k) : ∀ m < k, p m = false := by
  induction n with
  | zero => simp at h
  | succ n ih =>
    rw [List.range_succ, List.find?_append] at h
    cases hf : (List.range n).find? p with
    | some j =>
      simp only [hf, Option.some_or, Option.some.injEq] at h
      subst h
      exact ih hf
    | none =>
      simp only [hf, Option.none_or, List.find?_cons] at h
      split at h
      · simp only [Option.some.injEq] at h
        subst h
        intro m hm
        exact Bool.eq_false_iff.mpr (List.find?_eq_none.mp hf m (List.mem_range.mpr hm))
      · simp at h

/-- Allocation always chooses the lowest free slot: every lower slot is
already occupied. -/
theorem allocate_minimal {capacity : Nat} {slots slots' : Slots} {id slot : Nat}
    (h : allocate capacity slots id = some (slot, slots')) :
    ∀ s < slot, slots s ≠ none := by
  unfold allocate at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · next found hfind =>
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, _⟩ := h
      intro s hs hnone
      have := find?_range_minimal hfind s hs
      simp [hnone] at this

/-- Every host UID of a slot below `capacity` lies strictly below
`base + capacity * uidSpan`. -/
theorem hostUid_lt {base capacity slot uid : Nat}
    (hslot : slot < capacity) (huid : uid < uidSpan) :
    hostUid base slot uid < base + capacity * uidSpan := by
  have mul_le : (slot + 1) * uidSpan ≤ capacity * uidSpan :=
    Nat.mul_le_mul_right uidSpan hslot
  simp only [hostUid, Nat.add_mul, Nat.one_mul] at *
  omega

end Sandbox.Alloc
