import Hub.Oci.Gc

/-!
# The OCI registry: the invariant

What every reachable state of a registry satisfies, whatever pushers,
taggers, planners, appliers, deletion workers, the provider, and registry
deletion do and in whatever order. `Hub.Oci.Safety` draws the user-facing
theorems from it.

The invariant has four parts, each about a few fields of the state, so that
a step is checked only against the parts whose fields it writes.

* `LockInv`: the registry lock is held exactly while a run is `applying`,
  and by that run.
* `TombInv`: a row that is not `active` exists only under the lock, has no
  root, and is named only by manifests that are not active either; and the
  rows that are not `deleting` are closed under edges.
* `StoreInv`: every row that is not `deleting` has its object on every
  placement the catalog records, at an upload version newer than every
  delete request ever recorded for that key. A claim's recorded writes are
  the same kind of fact for a row not yet inserted.
* `GraceInv`: a row carries an unreferenced stamp exactly when it has no
  root.

No part mentions a clock. Clocks decide when a plan's window is open and
when grace has elapsed; they decide nothing about which objects survive.

## Theorems

* `LockInv.frame`, `TombInv.frame`, `GraceInv.frame`: a part of the
  invariant survives a step that leaves the fields it reads alone.
* `TombInv.all_active`: with the lock free, every row is active.
* `map_some`, `closed_rewrite`, `TombInv.rewrite`, `StoreInv.rewrite`: the
  parts survive a rewrite of the rows that keeps their immutable columns.
* `StoreInv.runs`: the object part survives a change to the runs that issues
  no new version.
* `fresh_keeps`, `delete_keeps`: a write keeps every kept object, and so
  does a delete that addresses a request already recorded.
* `Inv.initial`: an empty registry satisfies the invariant.
* `apply_put`, `StoreInv.fresh`, `guard_catalog`: what a write does to the
  store and what the guard of `catalog` establishes.
* `Inv.claim`, `Inv.put`, `Inv.latePut`, `Inv.catalog`, `Inv.releaseClaim`:
  each push step preserves the invariant. `Hub.Oci.Preserve` has the other
  steps and the theorem for every reachable state.
-/

namespace Hub.Oci

/-! ## The four parts -/

/-- The lock and the runs agree. -/
structure LockInv (s : State) : Prop where
  /-- The lock names a run that is applying. The lock is never held with no
  live run. -/
  locked : ∀ r, s.lock = some r → ∃ run, s.runs r = some run ∧ run.phase = .applying
  /-- An applying run holds the lock, so at most one run is applying. -/
  applying : ∀ r run, s.runs r = some run → run.phase = .applying → s.lock = some r

/-- Rows that are not active are confined, unrooted, and unreferenced. -/
structure TombInv (s : State) : Prop where
  /-- A row that is not active exists only while the lock is held. -/
  tomb_locked : ∀ d row, s.blobs d = some row → row.lifecycle ≠ .active → s.lock ≠ none
  /-- A row that is not active has no root. -/
  tomb_unrooted : ∀ d row, s.blobs d = some row → row.lifecycle ≠ .active →
    ∀ root ∈ s.roots, root.digest ≠ d
  /-- A row that is not active is named only by manifests that are not
  active. -/
  tomb_parents : ∀ d row m parent, s.blobs d = some row → row.lifecycle ≠ .active →
    s.blobs m = some parent → d ∈ parent.children → parent.lifecycle ≠ .active
  /-- Every child of a row that is not `deleting` is catalogued and not
  `deleting`. -/
  closed : ∀ m parent c, s.blobs m = some parent → parent.lifecycle ≠ .deleting →
    c ∈ parent.children → ∃ child, s.blobs c = some child ∧ child.lifecycle ≠ .deleting
  /-- Every catalogued digest is in the scan list. -/
  known : ∀ d row, s.blobs d = some row → d ∈ s.known

/-- Objects of kept rows are present and newer than every delete request. -/
structure StoreInv (s : State) : Prop where
  /-- A row that is not `deleting` has its object on every placement the
  catalog records, at an upload version above every delete request recorded
  for that placement and digest. -/
  kept : ∀ d row p, s.blobs d = some row → row.lifecycle ≠ .deleting → p ∈ row.placed →
    ∃ w, s.store p d = some w ∧
      ∀ i ∈ s.intents, i.placement = p → i.digest = d → i.version < w
  /-- Every delete request names an upload version the provider has issued. -/
  intents_issued : ∀ i ∈ s.intents, i.version < s.nextVersion
  /-- Every stored object carries an upload version the provider has
  issued. -/
  store_issued : ∀ p d w, s.store p d = some w → w < s.nextVersion
  /-- Every action names an upload version the provider has issued. -/
  actions_issued : ∀ r run a, s.runs r = some run → a ∈ run.actions →
    a.version < s.nextVersion
  /-- A claimed digest has no row: only the claim holder inserts it. -/
  claim_fresh : ∀ d wrote, s.claims d = some wrote → s.blobs d = none
  /-- A write a claim records is still there, at the recorded upload version
  or a later one, and the recorded version is above every delete request for
  that placement and digest. -/
  claim_wrote : ∀ d wrote p w, s.claims d = some wrote → (p, w) ∈ wrote →
    ∃ w', s.store p d = some w' ∧ w ≤ w' ∧
      ∀ i ∈ s.intents, i.placement = p → i.digest = d → i.version < w

/-- The unreferenced stamp follows the roots. -/
structure GraceInv (s : State) : Prop where
  /-- A rooted row carries no stamp, so its grace starts afresh when its last
  root is removed. -/
  rooted_unstamped : ∀ d row, s.blobs d = some row → rooted s.roots d = true →
    row.since = none
  /-- An unrooted row carries a stamp, so its grace is running. -/
  unrooted_stamped : ∀ d row, s.blobs d = some row → rooted s.roots d = false →
    row.since.isSome = true

/-- The invariant of one registry. -/
structure Inv (s : State) : Prop where
  /-- The lock and the runs agree. -/
  lock : LockInv s
  /-- Rows that are not active are confined, unrooted, and unreferenced. -/
  tomb : TombInv s
  /-- Objects of kept rows are present. -/
  store : StoreInv s
  /-- The unreferenced stamp follows the roots. -/
  grace : GraceInv s

/-! ## Frames: a part depends only on its fields -/

/-- `LockInv` depends only on the lock and the runs. -/
theorem LockInv.frame {s t : State} (h : LockInv s) (lock : t.lock = s.lock)
    (runs : t.runs = s.runs) : LockInv t :=
  ⟨by rw [lock, runs]; exact h.locked, by rw [lock, runs]; exact h.applying⟩

/-- `TombInv` depends only on the catalog, the roots, the lock, and the scan
list. -/
theorem TombInv.frame {s t : State} (h : TombInv s) (blobs : t.blobs = s.blobs)
    (roots : t.roots = s.roots) (lock : t.lock = s.lock) (known : t.known = s.known) :
    TombInv t :=
  ⟨by rw [blobs, lock]; exact h.tomb_locked, by rw [blobs, roots]; exact h.tomb_unrooted,
    by rw [blobs]; exact h.tomb_parents, by rw [blobs]; exact h.closed,
    by rw [blobs, known]; exact h.known⟩

/-- `GraceInv` depends only on the catalog and the roots. -/
theorem GraceInv.frame {s t : State} (h : GraceInv s) (blobs : t.blobs = s.blobs)
    (roots : t.roots = s.roots) : GraceInv t :=
  ⟨by rw [blobs, roots]; exact h.rooted_unstamped,
    by rw [blobs, roots]; exact h.unrooted_stamped⟩

/-- With the lock free, every row is active. -/
theorem TombInv.all_active {s : State} (h : TombInv s) (free : s.lock = none) {d : Nat}
    {row : Blob} (hb : s.blobs d = some row) : row.lifecycle = .active := by
  by_cases live : row.lifecycle = .active
  · exact live
  · exact absurd free (h.tomb_locked d row hb live)

/-! ## Rewriting rows in place -/

/-- A row found after every row was rewritten is the rewrite of a row that
was there before. -/
theorem map_some {blobs : Map Nat Blob} {f : Nat → Blob → Blob} {d : Nat} {row : Blob}
    (h : (blobs d).map (f d) = some row) : ∃ old, blobs d = some old ∧ row = f d old := by
  cases hb : blobs d with
  | none => simp [hb] at h
  | some old => exact ⟨old, rfl, by simpa [hb] using h.symm⟩

/-- Closure under edges survives a rewrite that keeps edges and neither
creates nor removes a `deleting` row. -/
theorem closed_rewrite {s t : State} {f : Nat → Blob → Blob}
    (old : ∀ m parent c, s.blobs m = some parent → parent.lifecycle ≠ .deleting →
      c ∈ parent.children → ∃ child, s.blobs c = some child ∧ child.lifecycle ≠ .deleting)
    (blobs : ∀ d, t.blobs d = (s.blobs d).map (f d))
    (children : ∀ d row, (f d row).children = row.children)
    (back : ∀ d row, s.blobs d = some row → (f d row).lifecycle ≠ .deleting →
      row.lifecycle ≠ .deleting)
    (forth : ∀ d row, s.blobs d = some row → row.lifecycle ≠ .deleting →
      (f d row).lifecycle ≠ .deleting) :
    ∀ m parent c, t.blobs m = some parent → parent.lifecycle ≠ .deleting →
      c ∈ parent.children → ∃ child, t.blobs c = some child ∧ child.lifecycle ≠ .deleting := by
  intro m parent c hm live hc
  rw [blobs m] at hm
  obtain ⟨before, hs, rfl⟩ := map_some hm
  rw [children] at hc
  obtain ⟨child, hchild, alive⟩ := old m before c hs (back m before hs live) hc
  exact ⟨f c child, by rw [blobs c, hchild]; rfl, forth c child hchild alive⟩

/-- `TombInv` survives a rewrite that keeps edges and lifecycles, provided
every root afterwards was a root before or names a row that is active. -/
theorem TombInv.rewrite {s t : State} {f : Nat → Blob → Blob} (h : TombInv s)
    (blobs : ∀ d, t.blobs d = (s.blobs d).map (f d))
    (children : ∀ d row, (f d row).children = row.children)
    (life : ∀ d row, (f d row).lifecycle = row.lifecycle)
    (roots : ∀ root ∈ t.roots, root ∈ s.roots ∨
      ∀ row, s.blobs root.digest = some row → row.lifecycle = .active)
    (lock : t.lock = s.lock) (known : t.known = s.known) : TombInv t where
  tomb_locked := by
    intro d row hb dead
    rw [blobs d] at hb
    obtain ⟨before, hs, rfl⟩ := map_some hb
    rw [life] at dead
    rw [lock]
    exact h.tomb_locked d before hs dead
  tomb_unrooted := by
    intro d row hb dead root hr eq
    rw [blobs d] at hb
    obtain ⟨before, hs, rfl⟩ := map_some hb
    rw [life] at dead
    rcases roots root hr with was | active
    · exact h.tomb_unrooted d before hs dead root was eq
    · exact dead (active before (by rw [eq]; exact hs))
  tomb_parents := by
    intro d row m parent hb dead hm hc
    rw [blobs d] at hb
    obtain ⟨before, hs, rfl⟩ := map_some hb
    rw [blobs m] at hm
    obtain ⟨above, hp, rfl⟩ := map_some hm
    rw [life] at dead ⊢
    rw [children] at hc
    exact h.tomb_parents d before m above hs dead hp hc
  closed :=
    closed_rewrite h.closed blobs children (fun d row _ => by rw [life]; exact id)
      (fun d row _ => by rw [life]; exact id)
  known := by
    intro d row hb
    rw [blobs d] at hb
    obtain ⟨before, hs, _⟩ := map_some hb
    rw [known]
    exact h.known d before hs

/-- `StoreInv` survives a rewrite that keeps placements and creates no row
that is not `deleting` from one that was, with the objects, requests, and
claims untouched. -/
theorem StoreInv.rewrite {s t : State} {f : Nat → Blob → Blob} (h : StoreInv s)
    (blobs : ∀ d, t.blobs d = (s.blobs d).map (f d))
    (placed : ∀ d row, (f d row).placed = row.placed)
    (back : ∀ d row, s.blobs d = some row → (f d row).lifecycle ≠ .deleting →
      row.lifecycle ≠ .deleting)
    (store : t.store = s.store) (intents : t.intents = s.intents)
    (next : t.nextVersion = s.nextVersion) (claims : t.claims = s.claims)
    (actions : ∀ r run a, t.runs r = some run → a ∈ run.actions →
      a.version < s.nextVersion) : StoreInv t where
  kept := by
    intro d row p hb live hp
    rw [blobs d] at hb
    obtain ⟨before, hs, rfl⟩ := map_some hb
    rw [placed] at hp
    rw [store, intents]
    exact h.kept d before p hs (back d before hs live) hp
  intents_issued := by rw [intents, next]; exact h.intents_issued
  store_issued := by rw [store, next]; exact h.store_issued
  actions_issued := by rw [next]; exact actions
  claim_fresh := by
    intro d wrote hc
    rw [claims] at hc
    rw [blobs d, h.claim_fresh d wrote hc]
    rfl
  claim_wrote := by rw [claims, store, intents]; exact h.claim_wrote

/-- `StoreInv` survives a change to the runs alone that introduces no action
with an unissued version. -/
theorem StoreInv.runs {s t : State} (h : StoreInv s) (blobs : t.blobs = s.blobs)
    (store : t.store = s.store) (intents : t.intents = s.intents)
    (next : t.nextVersion = s.nextVersion) (claims : t.claims = s.claims)
    (actions : ∀ r run a, t.runs r = some run → a ∈ run.actions →
      a.version < s.nextVersion) : StoreInv t :=
  ⟨by rw [blobs, store, intents]; exact h.kept, by rw [intents, next]; exact h.intents_issued,
    by rw [store, next]; exact h.store_issued, by rw [next]; exact actions,
    by rw [claims, blobs]; exact h.claim_fresh,
    by rw [claims, store, intents]; exact h.claim_wrote⟩

/-- An object survives a fresh write to any key, at its version or a later
one. -/
theorem fresh_keeps {s : State} (h : StoreInv s) (p d : Nat) {p' d' w : Nat}
    (had : s.store p' d' = some w) :
    ∃ w', setObject s.store p d (some s.nextVersion) p' d' = some w' ∧ w ≤ w' := by
  unfold setObject
  by_cases same : p' = p ∧ d' = d
  · exact ⟨s.nextVersion, by simp [same], Nat.le_of_lt (h.store_issued p' d' w had)⟩
  · exact ⟨w, by simp [same, had], Nat.le_refl w⟩

/-- A recorded delete request leaves alone every object whose upload version
is above every request recorded for its key. -/
theorem delete_keeps {s : State} {p d v p' d' w : Nat} (had : s.store p' d' = some w)
    (above : ∀ i ∈ s.intents, i.placement = p' → i.digest = d' → i.version < w)
    (recorded : (⟨p, d, v⟩ : Intent) ∈ s.intents) :
    (if s.store p d = some v then setObject s.store p d none else s.store) p' d' = some w := by
  split
  · next hit =>
    unfold setObject
    by_cases same : p' = p ∧ d' = d
    · obtain ⟨rfl, rfl⟩ := same
      have eq : w = v := Option.some.inj (had.symm.trans hit)
      have := above ⟨p', d', v⟩ recorded rfl rfl
      simp only at this
      omega
    · simp [same, had]
  · exact had

/-! ## The empty registry -/

/-- An empty registry satisfies the invariant. -/
theorem Inv.initial : Inv State.initial where
  lock := ⟨(by intro r h; cases h), (by intro r run h; cases h)⟩
  tomb :=
    ⟨(by intro d row h; cases h), (by intro d row h; cases h),
      (by intro d row m parent h; cases h), (by intro m parent c h; cases h),
      (by intro d row h; cases h)⟩
  store :=
    ⟨(by intro d row p h; cases h), (by intro i h; cases h), (by intro p d w h; cases h),
      (by intro r run a h; cases h), (by intro d wrote h; cases h),
      (by intro d wrote p w h; cases h)⟩
  grace := ⟨(by intro d row h; cases h), (by intro d row h; cases h)⟩

/-! ## Pushers -/

variable {s : State}

/-- Taking a claim preserves the invariant. -/
theorem Inv.claim (inv : Inv s) {d : Nat} (ok : guard s (.claim d) = true) :
    Inv (apply s (.claim d)) := by
  simp only [guard, Bool.and_eq_true, Option.isNone_iff_eq_none] at ok
  obtain ⟨⟨_, _⟩, absent⟩ := ok
  refine ⟨inv.lock.frame rfl rfl, inv.tomb.frame rfl rfl rfl rfl, ?_, inv.grace.frame rfl rfl⟩
  refine ⟨inv.store.kept, inv.store.intents_issued, inv.store.store_issued,
    inv.store.actions_issued, ?_, ?_⟩
  · intro d' wrote hc
    by_cases same : d' = d
    · rw [same]; exact absent
    · exact inv.store.claim_fresh d' wrote (by simpa [apply, Map.set, same] using hc)
  · intro d' wrote p w hc hw
    by_cases same : d' = d
    · subst same
      have : wrote = [] := by simpa [apply, Map.set] using hc.symm
      subst this
      cases hw
    · exact inv.store.claim_wrote d' wrote p w (by simpa [apply, Map.set, same] using hc) hw

/-- What `put` does when the claim exists. -/
theorem apply_put {d p : Nat} {wrote : List (Nat × Nat)} (hc : s.claims d = some wrote) :
    apply s (.put d p) =
      { s with
        store := setObject s.store p d (some s.nextVersion)
        nextVersion := s.nextVersion + 1
        claims := s.claims.set d ((p, s.nextVersion) :: wrote) } := by
  simp only [apply, hc]

/-- The parts of `StoreInv` that a fresh write to one key preserves whatever
else happens to the claims. -/
theorem StoreInv.fresh (h : StoreInv s) (p d : Nat) {t : State} (blobs : t.blobs = s.blobs)
    (store : t.store = setObject s.store p d (some s.nextVersion))
    (intents : t.intents = s.intents) (next : t.nextVersion = s.nextVersion + 1)
    (runs : t.runs = s.runs)
    (fresh : ∀ d' wrote, t.claims d' = some wrote → s.blobs d' = none)
    (wrote : ∀ d' wrote p' w, t.claims d' = some wrote → (p', w) ∈ wrote →
      ∃ w', t.store p' d' = some w' ∧ w ≤ w' ∧
        ∀ i ∈ s.intents, i.placement = p' → i.digest = d' → i.version < w) : StoreInv t where
  kept := by
    intro d' row p' hb live hp
    rw [blobs] at hb
    obtain ⟨w, had, above⟩ := h.kept d' row p' hb live hp
    obtain ⟨w', now, le⟩ := fresh_keeps h p d had
    rw [store, intents]
    exact ⟨w', now, fun i hi hp hd => Nat.lt_of_lt_of_le (above i hi hp hd) le⟩
  intents_issued := by
    intro i hi
    rw [intents] at hi
    rw [next]
    exact Nat.lt_succ_of_lt (h.intents_issued i hi)
  store_issued := by
    intro p' d' w hw
    rw [store] at hw
    rw [next]
    unfold setObject at hw
    by_cases same : p' = p ∧ d' = d
    · simp only [same, and_self, ite_true, Option.some.injEq] at hw
      omega
    · simp only [same, ite_false] at hw
      exact Nat.lt_succ_of_lt (h.store_issued p' d' w hw)
  actions_issued := by
    intro r run a hr ha
    rw [runs] at hr
    rw [next]
    exact Nat.lt_succ_of_lt (h.actions_issued r run a hr ha)
  claim_fresh := by
    intro d' written hc
    rw [blobs]
    exact fresh d' written hc
  claim_wrote := by rw [intents]; exact wrote

/-- Writing the canonical object under a claim preserves the invariant. -/
theorem Inv.put (inv : Inv s) {d p : Nat} (ok : guard s (.put d p) = true) :
    Inv (apply s (.put d p)) := by
  simp only [guard, Option.isSome_iff_exists] at ok
  obtain ⟨wrote, hc⟩ := ok
  rw [apply_put hc]
  refine ⟨inv.lock.frame rfl rfl, inv.tomb.frame rfl rfl rfl rfl, ?_, inv.grace.frame rfl rfl⟩
  refine inv.store.fresh p d rfl rfl rfl rfl rfl ?_ ?_
  · intro d' written hw
    by_cases same : d' = d
    · rw [same]; exact inv.store.claim_fresh d wrote hc
    · exact inv.store.claim_fresh d' written (by simpa [Map.set, same] using hw)
  · intro d' written p' w hw mem
    by_cases same : d' = d
    · subst same
      have eq : written = (p, s.nextVersion) :: wrote := by simpa [Map.set] using hw.symm
      subst eq
      rcases List.mem_cons.mp mem with head | tail
      · obtain ⟨rfl, rfl⟩ := Prod.mk.inj head
        exact ⟨s.nextVersion, by simp [setObject], Nat.le_refl _,
          fun i hi _ _ => inv.store.intents_issued i hi⟩
      · obtain ⟨w', had, le, above⟩ := inv.store.claim_wrote d' wrote p' w hc tail
        obtain ⟨w'', now, le'⟩ := fresh_keeps inv.store p d' had
        exact ⟨w'', now, Nat.le_trans le le', above⟩
    · obtain ⟨w', had, le, above⟩ :=
        inv.store.claim_wrote d' written p' w (by simpa [Map.set, same] using hw) mem
      obtain ⟨w'', now, le'⟩ := fresh_keeps inv.store p d had
      exact ⟨w'', now, Nat.le_trans le le', above⟩

/-- A late write of the canonical object preserves the invariant. -/
theorem Inv.latePut (inv : Inv s) (d p : Nat) : Inv (apply s (.latePut d p)) := by
  refine ⟨inv.lock.frame rfl rfl, inv.tomb.frame rfl rfl rfl rfl, ?_, inv.grace.frame rfl rfl⟩
  refine inv.store.fresh p d rfl rfl rfl rfl rfl inv.store.claim_fresh ?_
  intro d' written p' w hw mem
  obtain ⟨w', had, le, above⟩ := inv.store.claim_wrote d' written p' w hw mem
  obtain ⟨w'', now, le'⟩ := fresh_keeps inv.store p d had
  exact ⟨w'', now, Nat.le_trans le le', above⟩

/-- What the guard of `catalog` establishes. -/
theorem guard_catalog {d : Nat} {children placed : List Nat} {size now : Nat}
    (ok : guard s (.catalog d children placed size now) = true) :
    s.lock = none ∧ ∃ wrote, s.claims d = some wrote ∧
      (∀ p ∈ placed, ∃ w, (p, w) ∈ wrote) ∧
      ∀ c ∈ children, ∃ child, s.blobs c = some child ∧ child.lifecycle = .active ∧
        ∀ p ∈ placed, p ∈ child.placed := by
  simp only [guard, Bool.and_eq_true, State.unlocked_iff] at ok
  obtain ⟨⟨free, _⟩, rest⟩ := ok
  cases hc : s.claims d with
  | none => simp [hc] at rest
  | some wrote =>
    simp only [hc, Bool.and_eq_true, List.all_eq_true, List.any_eq_true, beq_iff_eq] at rest
    refine ⟨free, wrote, rfl, ?_, ?_⟩
    · intro p hp
      obtain ⟨w, hw, eq⟩ := rest.1.1 p hp
      exact ⟨w.2, by rw [← eq]; exact hw⟩
    · intro c hcm
      have := rest.1.2 c hcm
      cases hb : s.blobs c with
      | none => simp [hb] at this
      | some child =>
        simp only [hb, Bool.and_eq_true, beq_iff_eq, List.all_eq_true,
          List.contains_iff_mem] at this
        exact ⟨child, rfl, this.1, this.2⟩

/-- Inserting a blob row preserves the invariant. -/
theorem Inv.catalog (inv : Inv s) {d : Nat} {children placed : List Nat} {size now : Nat}
    (ok : guard s (.catalog d children placed size now) = true) :
    Inv (apply s (.catalog d children placed size now)) := by
  obtain ⟨free, wrote, hc, written, kids⟩ := guard_catalog ok
  have absent : s.blobs d = none := inv.store.claim_fresh d wrote hc
  have other : ∀ {d' : Nat} {row : Blob},
      (apply s (.catalog d children placed size now)).blobs d' = some row → d' ≠ d →
        s.blobs d' = some row := by
    intro d' row hb ne
    simpa [apply, Map.set, ne] using hb
  have this_ : ∀ {row : Blob},
      (apply s (.catalog d children placed size now)).blobs d = some row →
        row = { children, placed, size, lifecycle := .active,
                since := if rooted s.roots d then none else some now } := by
    intro row hb
    simpa [apply, Map.set] using hb.symm
  have stays : ∀ {d' : Nat} {row : Blob}, s.blobs d' = some row →
      (apply s (.catalog d children placed size now)).blobs d' = some row := by
    intro d' row hb
    have ne : d' ≠ d := by
      intro eq
      rw [eq, absent] at hb
      cases hb
    simpa [apply, Map.set, ne] using hb
  have live : ∀ {d' : Nat} {row : Blob},
      (apply s (.catalog d children placed size now)).blobs d' = some row →
        row.lifecycle = .active := by
    intro d' row hb
    by_cases same : d' = d
    · subst same; rw [this_ hb]
    · exact inv.tomb.all_active free (other hb same)
  refine ⟨inv.lock.frame rfl rfl, ?_, ?_, ?_⟩
  · refine ⟨fun d' row hb dead => absurd (live hb) dead,
      fun d' row hb dead => absurd (live hb) dead,
      fun d' row m parent hb dead => absurd (live hb) dead, ?_, ?_⟩
    · intro m parent c hm alive hcm
      by_cases same : m = d
      · subst same
        rw [this_ hm] at hcm
        obtain ⟨child, hchild, active, _⟩ := kids c hcm
        exact ⟨child, stays hchild, by rw [active]; decide⟩
      · obtain ⟨child, hchild, notDeleting⟩ := inv.tomb.closed m parent c (other hm same) alive hcm
        exact ⟨child, stays hchild, notDeleting⟩
    · intro d' row hb
      by_cases same : d' = d
      · rw [same]; exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (inv.tomb.known d' row (other hb same))
  · refine ⟨?_, inv.store.intents_issued, inv.store.store_issued, inv.store.actions_issued,
      ?_, ?_⟩
    · intro d' row p hb alive hp
      by_cases same : d' = d
      · subst same
        rw [this_ hb] at hp
        obtain ⟨w, hw⟩ := written p hp
        obtain ⟨w', had, le, above⟩ := inv.store.claim_wrote d' wrote p w hc hw
        exact ⟨w', had, fun i hi hpl hd => Nat.lt_of_lt_of_le (above i hi hpl hd) le⟩
      · exact inv.store.kept d' row p (other hb same) alive hp
    · intro d' written' hw
      have ne : d' ≠ d := by
        intro eq
        rw [eq] at hw
        simp [apply, Map.erase] at hw
      have old : s.claims d' = some written' := by simpa [apply, Map.erase, ne] using hw
      have none := inv.store.claim_fresh d' written' old
      simpa [apply, Map.set, ne] using none
    · intro d' written' p w hw mem
      have ne : d' ≠ d := by
        intro eq
        rw [eq] at hw
        simp [apply, Map.erase] at hw
      exact inv.store.claim_wrote d' written' p w (by simpa [apply, Map.erase, ne] using hw) mem
  · refine ⟨?_, ?_⟩
    · intro d' row hb isRooted
      by_cases same : d' = d
      · subst same
        rw [this_ hb]
        have : rooted s.roots d' = true := isRooted
        simp [this]
      · exact inv.grace.rooted_unstamped d' row (other hb same) isRooted
    · intro d' row hb unrooted
      by_cases same : d' = d
      · subst same
        rw [this_ hb]
        have : rooted s.roots d' = false := unrooted
        simp [this]
      · exact inv.grace.unrooted_stamped d' row (other hb same) unrooted

/-- Releasing a claim preserves the invariant. -/
theorem Inv.releaseClaim (inv : Inv s) (d : Nat) : Inv (apply s (.releaseClaim d)) := by
  have old : ∀ {d' : Nat} {wrote : List (Nat × Nat)},
      (apply s (.releaseClaim d)).claims d' = some wrote → s.claims d' = some wrote := by
    intro d' wrote hw
    by_cases same : d' = d
    · rw [same] at hw
      simp [apply, Map.erase] at hw
    · simpa [apply, Map.erase, same] using hw
  exact ⟨inv.lock.frame rfl rfl, inv.tomb.frame rfl rfl rfl rfl,
    ⟨inv.store.kept, inv.store.intents_issued, inv.store.store_issued,
      inv.store.actions_issued, fun d' wrote hw => inv.store.claim_fresh d' wrote (old hw),
      fun d' wrote p w hw => inv.store.claim_wrote d' wrote p w (old hw)⟩,
    inv.grace.frame rfl rfl⟩

end Hub.Oci
