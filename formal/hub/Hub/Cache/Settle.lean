import Hub.Cache.Reclaim

/-!
# The roots can be settled

A collection needs two things of the root tables: every live subscription
**fresh** (its current refresh generation was built from the registry's
current indexed revision), and **no root on a store path that is not an
active object**, because such a root is a coverage error and an unclean
mark supports no plan. Both conditions are exits the root owners must be
able to reach, or collection stalls for ever behind a refresher that died
or a root nobody resolves. This module constructs the run.

## The run

1. **Every building refresh is ended.** A refresh whose lease has expired is
   reaped by any replica (`Event.refreshReap`); the run reaps each at its
   own expiry.
2. **Every subscription that is stale, or whose current generation roots a
   path that is not alive, is refreshed.** A refresher begins a generation,
   stages exactly the store paths of the current generation that are alive,
   and publishes. Nothing changed between its begin and its publish, so
   the publish's compare of version, index, epoch, and parent succeeds.
3. **Every manual root on a path that is not alive is deleted** by its
   owner.

Which store paths are alive is a parameter here (`alive`); the cache
supplies "is an active object".

## What the run keeps

A root on a path that is not an active object keeps nothing alive
(`Hub.Cache.Reach.root` requires an active object), so dropping it changes
no object's reachability. The run drops only such roots: at every cutoff
past the graces that were pending and the removal grace, **every root that
was active on a live path is still active** (`can_settle`, last conjunct).
Step 1 changes no root at any cutoff (`quiet_active`). Step 2 supersedes a
generation by one with the same live paths; the superseded generation stops
rooting after the removal grace, which is why the statement is about
cutoffs from a bound on. Step 3 removes a root whose path is not alive.

## What backs it

Nothing new. Every step is an ordinary step of `Hub.Cache.Roots` with its
own guard.

## Assumptions

* A refresh lease lasts some positive time (`Timing.Valid.refresh_pos`), so
  a refresher that begins and publishes at one clock reading is inside its
  lease.
* The refresher may stage any store paths. In the Hub they come from the
  subscription's selector over the registry index; the run stages the ones
  the cache holds.

## Theorems

* `Distinct.initial`, `Distinct.step`, `Distinct.run`: subscriptions,
  refreshes, and manual roots have distinct identities.
* `find_key`: with distinct identities a row is found by its identity.
* `countP_map_lt2`: rewriting rows lowers a count when one row stops being
  counted and none starts.
* `reap_step`, `refresh_run`, `delete_step`: the three kinds of step, each
  lowering its own count and keeping the live roots.
* `can_settle`: **from any root tables a run of root steps reaches tables
  with every live subscription fresh and, from some cutoff on, every active
  root alive**, having kept every live root.
* `Hub.Cache.roots_distinct`: identities are distinct in every reachable
  cache state.
* `Hub.Cache.roots_run`: a run of root steps is a run of the cache that
  changes only the root tables and the epoch.
* `pairwise_map_key`, `pairwise_append_key`, `unused_of_find`: distinct
  identities under a row change and an added row.
* `countP_map_lt`: changing one counted row to an uncounted one lowers the
  count.
* `retires_le_horizon`, `retired_le_horizon`: every retirement time is at
  most the horizon.
* `Kept.refl`, `Kept.quiet`, `mem_activeAt`: what a run keeps of the roots.
* `find_staging`, `stage_run`: a refresh can stage any list of hashes.
-/

namespace Hub.Cache.Roots

variable {tm : Timing}

/-! ## Steps and identities -/

/-- One step on the root tables of a cache at an epoch. The second component
is the cache epoch, which a step that can change the active roots
advances. -/
def Step (tm : Timing) (a b : State × Nat) : Prop :=
  ∃ e, allowed a.2 a.1 e = true ∧ b = (apply tm a.2 a.1 e, if bumps e then a.2 + 1 else a.2)

/-- Subscriptions, refreshes, and manual roots each have distinct
identities. -/
structure Distinct (st : State) : Prop where
  /-- No two subscriptions share an identity. -/
  subs : st.subs.Pairwise fun a b => a.id ≠ b.id
  /-- No two refreshes share an identity. -/
  refreshes : st.refreshes.Pairwise fun a b => a.id ≠ b.id
  /-- No two manual roots share an identity. -/
  manuals : st.manuals.Pairwise fun a b => a.id ≠ b.id

/-- The empty tables have no two rows at all. -/
theorem Distinct.initial : Distinct State.initial :=
  ⟨.nil, .nil, .nil⟩

/-- Rewriting rows without changing their identities keeps them distinct. -/
theorem pairwise_map_key {α : Type} (key : α → Nat) {f : α → α} (keeps : ∀ a, key (f a) = key a)
    {l : List α} (pw : l.Pairwise fun a b => key a ≠ key b) :
    (l.map f).Pairwise fun a b => key a ≠ key b :=
  List.pairwise_map.mpr (pw.imp fun {a b} h => by rw [keeps, keeps]; exact h)

/-- Adding a row whose identity is unused keeps identities distinct. -/
theorem pairwise_append_key {α : Type} (key : α → Nat) {l : List α} {x : α}
    (pw : l.Pairwise fun a b => key a ≠ key b) (unused : ∀ a ∈ l, key a ≠ key x) :
    (l ++ [x]).Pairwise fun a b => key a ≠ key b :=
  List.pairwise_append.mpr ⟨pw, List.pairwise_singleton _ _, fun a ha b hb => by
    rw [List.mem_singleton.mp hb]
    exact unused a ha⟩

/-- An identity no row is found under is unused. -/
theorem unused_of_find {α : Type} (key : α → Nat) {l : List α} {id : Nat}
    (absent : (l.find? fun a => decide (key a = id)).isNone = true) : ∀ a ∈ l, key a ≠ id := by
  intro a ha same
  have none : l.find? (fun a => decide (key a = id)) = none := by
    simpa using absent
  have := List.find?_eq_none.mp none a ha
  simp [same] at this

/-- **With distinct identities a row is found by its identity.** -/
theorem find_key {α : Type} (key : α → Nat) :
    ∀ {l : List α}, (l.Pairwise fun a b => key a ≠ key b) → ∀ {x : α}, x ∈ l →
      l.find? (fun a => decide (key a = key x)) = some x
  | y :: rest, pw, x, mem => by
    obtain ⟨apart, tail⟩ := List.pairwise_cons.mp pw
    rcases List.mem_cons.mp mem with rfl | later
    · simp
    · have other : key y ≠ key x := apart x later
      simp only [List.find?_cons, other, decide_false]
      exact find_key key tail later

/-- **Every step keeps identities distinct.** -/
theorem Distinct.step {st : State} (d : Distinct st) {epoch : Nat} {e : Event}
    (ok : allowed epoch st e = true) : Distinct (apply tm epoch st e) := by
  cases e with
  | subscribe sub index =>
    exact ⟨pairwise_append_key Sub.id d.subs (unused_of_find Sub.id ok), d.refreshes, d.manuals⟩
  | subSet sub expectVersion =>
    exact ⟨pairwise_map_key Sub.id (fun a => by split <;> rfl) d.subs, d.refreshes, d.manuals⟩
  | subRetire sub expectVersion now =>
    exact ⟨pairwise_map_key Sub.id (fun a => by split <;> rfl) d.subs, d.refreshes, d.manuals⟩
  | index sub rev =>
    exact ⟨pairwise_map_key Sub.id (fun a => by split <;> rfl) d.subs, d.refreshes, d.manuals⟩
  | indexFail sub => exact d
  | refreshBegin id sub owner now =>
    simp only [apply]
    split
    · simp only [allowed, Bool.and_eq_true] at ok
      exact ⟨d.subs, pairwise_append_key Refresh.id d.refreshes (unused_of_find Refresh.id ok.1.1),
        d.manuals⟩
    · exact d
  | refreshStage id owner hash =>
    exact ⟨d.subs, pairwise_map_key Refresh.id (fun a => by split <;> rfl) d.refreshes, d.manuals⟩
  | refreshPublish id owner now =>
    simp only [apply]
    split
    · exact ⟨pairwise_map_key Sub.id (fun a => by split <;> rfl) d.subs,
        pairwise_map_key Refresh.id (fun a => by split <;> first | rfl | (split <;> rfl)) d.refreshes,
        d.manuals⟩
    · exact d
  | refreshFail id owner =>
    exact ⟨d.subs, pairwise_map_key Refresh.id (fun a => by split <;> rfl) d.refreshes, d.manuals⟩
  | refreshReap id now =>
    exact ⟨d.subs, pairwise_map_key Refresh.id (fun a => by split <;> rfl) d.refreshes, d.manuals⟩
  | refreshPrune id now => exact ⟨d.subs, d.refreshes.filter _, d.manuals⟩
  | rootCreate id hash lease =>
    exact ⟨d.subs, d.refreshes, pairwise_append_key Manual.id d.manuals (unused_of_find Manual.id ok)⟩
  | leaseRenew root expectLease next =>
    exact ⟨d.subs, d.refreshes, pairwise_map_key Manual.id (fun a => by split <;> rfl) d.manuals⟩
  | leaseRevoke root expectLease =>
    exact ⟨d.subs, d.refreshes, pairwise_map_key Manual.id (fun a => by split <;> rfl) d.manuals⟩
  | rootDelete root =>
    exact ⟨d.subs, d.refreshes, pairwise_map_key Manual.id (fun a => by split <;> rfl) d.manuals⟩

/-- A run of root steps keeps identities distinct. -/
theorem Distinct.run {a b : State × Nat} (run : Star (Step tm) a b) (d : Distinct a.1) :
    Distinct b.1 :=
  Star.invariant (inv := fun x : State × Nat => Distinct x.1)
    (fun _ _ d ⟨_, ok, eq⟩ => eq ▸ d.step ok) run d

/-! ## Counting -/

/-- Rewriting rows lowers a count when one row stops being counted and no
row starts. The test may change with the rewrite. -/
theorem countP_map_lt2 {α : Type} {p q : α → Bool} {g : α → α} :
    ∀ {l : List α} {x : α}, (∀ a ∈ l, q (g a) = true → p a = true) → x ∈ l → p x = true →
      q (g x) = false → (l.map g).countP q < l.countP p
  | a :: rest, x, imp, mem, was, gone => by
    have le : ∀ l : List α, (∀ a ∈ l, q (g a) = true → p a = true) →
        (l.map g).countP q ≤ l.countP p := by
      intro l
      induction l with
      | nil => exact fun _ => Nat.le_refl _
      | cons b tail ih =>
        intro imp'
        have rest' := ih fun a ha => imp' a (List.mem_cons_of_mem _ ha)
        have head := imp' b List.mem_cons_self
        simp only [List.map_cons, List.countP_cons]
        cases hq : q (g b)
        · simp only [Bool.false_eq_true, ite_false]
          omega
        · simp only [head hq, ite_true]
          omega
    have tail := le rest fun a ha => imp a (List.mem_cons_of_mem _ ha)
    simp only [List.map_cons, List.countP_cons]
    rcases List.mem_cons.mp mem with rfl | later
    · simp only [gone, was, Bool.false_eq_true, ite_false, ite_true]
      omega
    · have ih := countP_map_lt2 (fun a ha => imp a (List.mem_cons_of_mem _ ha)) later was gone
      have head := imp a List.mem_cons_self
      cases hq : q (g a)
      · simp only [Bool.false_eq_true, ite_false]
        omega
      · simp only [head hq, ite_true]
        omega

/-! ## What the run keeps -/

/-- The latest time at which a pending grace ends: no superseded generation
and no retired subscription roots at a cutoff from here on. -/
def horizon (st : State) : Nat :=
  (st.refreshes.map fun r => r.retiresAt.getD 0).sum + (st.subs.map fun sb => sb.retired.getD 0).sum

/-- A superseded generation's grace ends by the horizon. -/
theorem retires_le_horizon {st : State} {r : Refresh} (hr : r ∈ st.refreshes) {stop : Nat}
    (at_ : r.retiresAt = some stop) : stop ≤ horizon st := by
  have := le_sum (List.mem_map_of_mem (f := fun r : Refresh => r.retiresAt.getD 0) hr)
  simp only [at_, Option.getD_some] at this
  exact Nat.le_trans this (Nat.le_add_right _ _)

/-- A retired subscription's grace ends by the horizon. -/
theorem retired_le_horizon {st : State} {sb : Sub} (hs : sb ∈ st.subs) {stop : Nat}
    (at_ : sb.retired = some stop) : stop ≤ horizon st := by
  have := le_sum (List.mem_map_of_mem (f := fun sb : Sub => sb.retired.getD 0) hs)
  simp only [at_, Option.getD_some] at this
  exact Nat.le_trans this (Nat.le_add_left _ _)

/-- What the run maintains relative to the tables it started from, for every
cutoff from a bound on: no superseded generation is still inside its grace,
and every root that was active on a live path is active. -/
def Kept (alive : Hash → Bool) (bound : Nat) (st0 st : State) : Prop :=
  ∀ c, bound ≤ c →
    (∀ r ∈ st.refreshes, ∀ stop, r.retiresAt = some stop → stop ≤ c) ∧
      ∀ x ∈ activeAt st0 c, alive x = true → x ∈ activeAt st c

/-- The tables keep their own live roots from the horizon on. -/
theorem Kept.refl (alive : Hash → Bool) (st : State) (grace : Nat) :
    Kept alive (horizon st + grace) st st :=
  fun _ le => ⟨fun _ hr _ at_ => Nat.le_trans (retires_le_horizon hr at_) (by omega),
    fun _ h _ => h⟩

/-- A hash is rooted at a cutoff exactly when a rooting generation stages it
or a rooting manual root names it. -/
theorem mem_activeAt {st : State} {c : Nat} {x : Hash} :
    x ∈ activeAt st c ↔
      (∃ r ∈ st.refreshes, r.rooting st.subs c = true ∧ x ∈ r.hashes) ∨
        ∃ m ∈ st.manuals, m.rooting c = true ∧ m.hash = x := by
  simp only [activeAt, List.mem_append, List.mem_flatMap, List.mem_filter, List.mem_map]
  constructor
  · rintro (⟨r, ⟨hr, rooting⟩, hx⟩ | ⟨m, ⟨hm, rooting⟩, rfl⟩)
    · exact .inl ⟨r, hr, rooting, hx⟩
    · exact .inr ⟨m, hm, rooting, rfl⟩
  · rintro (⟨r, hr, rooting, hx⟩ | ⟨m, hm, rooting, rfl⟩)
    · exact .inl ⟨r, ⟨hr, rooting⟩, hx⟩
    · exact .inr ⟨m, ⟨hm, rooting⟩, rfl⟩

/-- A step that changes no root at any cutoff and no generation's grace
keeps what the run maintains. -/
theorem Kept.quiet {alive : Hash → Bool} {bound : Nat} {st0 st st' : State}
    (kept : Kept alive bound st0 st) (roots : ∀ c, activeAt st' c = activeAt st c)
    (graces : ∀ r' ∈ st'.refreshes, ∃ r ∈ st.refreshes, r'.retiresAt = r.retiresAt) :
    Kept alive bound st0 st' := by
  intro c le
  obtain ⟨stops, live⟩ := kept c le
  refine ⟨fun r' hr' stop at_ => ?_, fun x hx ok => by rw [roots]; exact live x hx ok⟩
  obtain ⟨r, hr, same⟩ := graces r' hr'
  exact stops r hr stop (same ▸ at_)

/-! ## Ending building refreshes -/

/-- **A building refresh can be reaped at its expiry**, which lowers the
number of building refreshes and changes no root. -/
theorem reap_step {alive : Hash → Bool} {bound : Nat} {st0 st : State} {epoch : Nat}
    (d : Distinct st) (kept : Kept alive bound st0 st) {r : Refresh} (hr : r ∈ st.refreshes)
    (building : r.isBuilding = true) :
    ∃ st', Step tm (st, epoch) (st', epoch) ∧
      st'.refreshes.countP Refresh.isBuilding < st.refreshes.countP Refresh.isBuilding ∧
      Kept alive bound st0 st' := by
  obtain ⟨owner, expires, phase⟩ : ∃ owner expires, r.phase = .building owner expires := by
    cases hp : r.phase <;> simp [Refresh.isBuilding, hp] at building
    exact ⟨_, _, rfl⟩
  have found : st.findRefresh r.id = some r := find_key Refresh.id d.refreshes hr
  have lapsed : r.lapsed expires = true := by simp [Refresh.lapsed, phase]
  refine ⟨apply tm epoch st (.refreshReap r.id expires),
    ⟨.refreshReap r.id expires, by simp [allowed, found, lapsed], rfl⟩, ?_, ?_⟩
  · refine Hub.Cache.countP_map_lt (fun x after => ?_) hr building ?_
    · split at after
      · simp [Refresh.isBuilding] at after
      · exact after
    · simp [lapsed, Refresh.isBuilding]
  · refine kept.quiet (fun c => quiet_active tm epoch st rfl c) fun r' hr' => ?_
    obtain ⟨x, hx, rfl⟩ := List.mem_map.mp hr'
    refine ⟨x, hx, ?_⟩
    split <;> rfl

/-! ## Refreshing a subscription -/

/-- Whether a subscription needs nothing from a refresher: it is retired, or
it is fresh and every generation it points to roots only live paths. -/
def Sub.settled (alive : Hash → Bool) (refreshes : List Refresh) (sb : Sub) : Bool :=
  sb.retired.isSome ||
    (decide (sb.refreshed = some sb.index) &&
      refreshes.all fun r => !decide (sb.current = some r.id) || r.hashes.all alive)

/-- The live store paths of the generations a subscription points to. -/
def liveHashes (alive : Hash → Bool) (st : State) (sb : Sub) : List Hash :=
  ((st.refreshes.filter fun r => decide (sb.current = some r.id)).flatMap (·.hashes)).filter alive

/-- The generation a refresher builds for a subscription, with what it has
staged so far. -/
def staging (tm : Timing) (epoch id : Nat) (sb : Sub) (hashes : List Hash) : Refresh :=
  { id := id, sub := sb.id, phase := .building 0 (0 + tm.refreshLease),
    expectVersion := sb.version, expectIndex := sb.index, expectEpoch := epoch,
    expectParent := sb.current, hashes := hashes, retiresAt := none }

/-- The staging generation is found by its identity when the identity was
unused. -/
theorem find_staging {st : State} {id : Nat} (unused : ∀ r ∈ st.refreshes, r.id ≠ id)
    (epoch : Nat) (sb : Sub) (hashes : List Hash) :
    ({ st with refreshes := st.refreshes ++ [staging tm epoch id sb hashes] } : State).findRefresh
      id = some (staging tm epoch id sb hashes) := by
  have none : st.refreshes.find? (fun r => decide (r.id = id)) = none := by
    simp only [List.find?_eq_none, decide_eq_true_eq]
    exact unused
  simp [State.findRefresh, List.find?_append, none, staging]

/-- **A refresher can stage any list of store paths.** -/
theorem stage_run {st : State} {epoch id : Nat} (unused : ∀ r ∈ st.refreshes, r.id ≠ id)
    (sb : Sub) :
    ∀ (more staged : List Hash),
      Star (Step tm)
        ({ st with refreshes := st.refreshes ++ [staging tm epoch id sb staged] }, epoch)
        ({ st with refreshes := st.refreshes ++ [staging tm epoch id sb (more.reverse ++ staged)] },
          epoch)
  | [], staged => by simpa using Star.refl _
  | x :: rest, staged => by
    have next := stage_run (epoch := epoch) unused sb rest (x :: staged)
    have same : (x :: rest).reverse ++ staged = rest.reverse ++ x :: staged := by simp
    rw [same]
    refine Star.head ⟨.refreshStage id 0 x, ?_, ?_⟩ next
    · simp only [allowed, find_staging unused]
      rfl
    · have old : st.refreshes.map (fun r =>
          if r.id = id ∧ r.ownedBy 0 = true then { r with hashes := x :: r.hashes } else r) =
            st.refreshes := by
        refine (List.map_congr_left fun r hr => ?_).trans (List.map_id _)
        simp [unused r hr]
      simp only [apply, bumps, List.map_append, old, List.map_cons, List.map_nil]
      simp [staging, Refresh.ownedBy]

/-- **A subscription that needs a refresh gets one.** With no refresh
building, a refresher begins a generation for a live subscription, stages
the live store paths of its current generation, and publishes. Afterwards
the subscription is settled, no other subscription has become unsettled, no
refresh is building, the manual roots are untouched, and every live root is
kept. -/
theorem refresh_run (lease : 0 < tm.refreshLease) {alive : Hash → Bool} {bound : Nat}
    {st0 st : State} {epoch : Nat} (grace : tm.removalGrace ≤ bound) (d : Distinct st)
    (kept : Kept alive bound st0 st) (idle : ∀ r ∈ st.refreshes, r.isBuilding = false) {sb : Sub}
    (hs : sb ∈ st.subs) (unsettled : sb.settled alive st.refreshes = false) :
    ∃ st', Star (Step tm) (st, epoch) (st', epoch + 1) ∧
      (st'.subs.countP fun x => !x.settled alive st'.refreshes) <
        (st.subs.countP fun x => !x.settled alive st.refreshes) ∧
      (∀ r ∈ st'.refreshes, r.isBuilding = false) ∧ st'.manuals = st.manuals ∧
      Kept alive bound st0 st' := by
  have live : sb.retired = none := by
    cases h : sb.retired with
    | none => rfl
    | some stop => simp [Sub.settled, h] at unsettled
  let id := (st.refreshes.map (·.id)).sum + 1
  have unused : ∀ r ∈ st.refreshes, r.id ≠ id := fun r hr =>
    fresh_id (List.mem_map_of_mem (f := (·.id)) hr)
  have foundSub : st.findSub sb.id = some sb := find_key Sub.id d.subs hs
  let hashes := (liveHashes alive st sb).reverse
  let built := staging tm epoch id sb (hashes ++ [])
  let st2 : State := { st with refreshes := st.refreshes ++ [built] }
  -- Begin.
  have begin : Step tm (st, epoch)
      ({ st with refreshes := st.refreshes ++ [staging tm epoch id sb []] }, epoch) := by
    refine ⟨.refreshBegin id sb.id 0 0, ?_, ?_⟩
    · have absent : st.findRefresh id = none := by
        simp only [State.findRefresh, List.find?_eq_none, decide_eq_true_eq]
        exact unused
      have quiet : (st.refreshes.any fun r => decide (r.sub = sb.id) && r.isBuilding) = false := by
        simp only [List.any_eq_false, Bool.and_eq_true, decide_eq_true_eq, not_and,
          Bool.not_eq_true]
        exact fun r hr _ => idle r hr
      simp [allowed, absent, foundSub, live, quiet]
    · simp only [apply, foundSub, bumps]
      rfl
  -- Stage.
  have staged : Star (Step tm)
      ({ st with refreshes := st.refreshes ++ [staging tm epoch id sb []] }, epoch) (st2, epoch) :=
    stage_run unused sb (liveHashes alive st sb) []
  -- Publish.
  have foundBuilt : st2.findRefresh id = some built := find_staging unused epoch sb _
  have foundSub2 : st2.findSub sb.id = some sb := foundSub
  have publish : Step tm (st2, epoch) (apply tm epoch st2 (.refreshPublish id 0 0), epoch + 1) := by
    refine ⟨.refreshPublish id 0 0, ?_, rfl⟩
    have inside : built.lapsed 0 = false := by
      simp only [Refresh.lapsed, built, staging, decide_eq_false_iff_not]
      omega
    have own : built.ownedBy 0 = true := rfl
    have sub : built.sub = sb.id := rfl
    simp only [allowed, foundBuilt, own, inside, sub, foundSub2]
    simp [built, staging, live]
  -- What the publish wrote.
  let onSub : Sub → Sub := fun x =>
    if x.id = sb.id then
      { x with version := x.version + 1, current := some id, refreshed := some sb.index }
    else x
  let onRefresh : Refresh → Refresh := fun r =>
    if r.id = id ∧ r.ownedBy 0 = true then { r with phase := .complete }
    else if some r.id = sb.current ∧ r.sub = sb.id then
      { r with retiresAt := some (0 + tm.removalGrace) }
    else r
  have result : apply tm epoch st2 (.refreshPublish id 0 0) =
      { st with subs := st.subs.map onSub, refreshes := (st.refreshes ++ [built]).map onRefresh } := by
    simp only [apply, foundBuilt]
    rfl
  have keepsId : ∀ r, (onRefresh r).id = r.id ∧ (onRefresh r).hashes = r.hashes ∧
      (onRefresh r).sub = r.sub := by
    intro r
    simp only [onRefresh]
    split
    · exact ⟨rfl, rfl, rfl⟩
    · split <;> exact ⟨rfl, rfl, rfl⟩
  have newRow : onRefresh built = { built with phase := .complete } := by
    have own : built.ownedBy 0 = true := rfl
    have named : built.id = id := rfl
    simp only [onRefresh, named, own, and_self, ite_true]
  have oldRow : ∀ r ∈ st.refreshes, onRefresh r =
      if some r.id = sb.current ∧ r.sub = sb.id then
        { r with retiresAt := some (0 + tm.removalGrace) }
      else r := by
    intro r hr
    simp only [onRefresh, unused r hr, false_and, ite_false]
  have allAlive : ∀ x ∈ built.hashes, alive x = true := by
    intro x hx
    have : x ∈ liveHashes alive st sb := by simpa [built, staging, hashes] using hx
    exact (List.mem_filter.mp this).2
  refine ⟨_, Star.tail (Star.head begin staged) publish, ?_, ?_, ?_, ?_⟩
  · -- The subscription is settled and no other became unsettled.
    rw [result]
    refine countP_map_lt2 (g := onSub) (fun x hx after => ?_) hs (by simp [unsettled]) ?_
    · by_cases named : x.id = sb.id
      · have isSb : x = sb := by
          have := find_key Sub.id d.subs hx
          rw [named] at this
          exact Option.some.inj (this.symm.trans foundSub)
        rw [isSb]
        simp [unsettled]
      · have row : onSub x = x := by simp [onSub, named]
        rw [row] at after
        simp only [Bool.not_eq_true', Sub.settled, Bool.or_eq_false_iff, Bool.and_eq_false_iff,
          decide_eq_false_iff_not, List.all_eq_false, Bool.not_eq_true, Bool.or_eq_true,
          List.mem_map, not_or] at after ⊢
        refine ⟨after.1, after.2.imp_right ?_⟩
        rintro ⟨r', ⟨r, hr, rfl⟩, bad⟩
        rcases List.mem_append.mp hr with old | new
        · exact ⟨r, old, by simpa [(keepsId r).1, (keepsId r).2.1] using bad⟩
        · rw [List.mem_singleton.mp new, newRow] at bad
          exact absurd (List.all_eq_true.mpr allAlive) (by simpa using bad.2)
    · have row : onSub sb =
          { sb with version := sb.version + 1, current := some id, refreshed := some sb.index } := by
        simp [onSub]
      rw [row]
      simp only [Bool.not_eq_false', Sub.settled, live, Option.isSome_none, Bool.false_or,
        decide_true, Bool.true_and, List.all_eq_true, List.mem_map, Bool.or_eq_true,
        Bool.not_eq_true', decide_eq_false_iff_not, Option.some.injEq]
      rintro r' ⟨r, hr, rfl⟩
      rcases List.mem_append.mp hr with old | new
      · exact .inl fun same => unused r old ((keepsId r).1.symm.trans same.symm)
      · rw [List.mem_singleton.mp new, newRow]
        exact .inr allAlive
  · rw [result]
    intro r' hr'
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hr'
    rcases List.mem_append.mp hr with old | new
    · rw [oldRow r old]
      split
      · exact idle r old
      · exact idle r old
    · rw [List.mem_singleton.mp new, newRow]
      rfl
  · rw [result]
  · -- Every live root is kept.
    rw [result]
    intro c le
    obtain ⟨stops, roots⟩ := kept c le
    refine ⟨fun r' hr' stop at_ => ?_, fun x hx ok => ?_⟩
    · obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hr'
      rcases List.mem_append.mp hr with old | new
      · rw [oldRow r old] at at_
        split at at_
        · simp only [Option.some.injEq] at at_
          omega
        · exact stops r old stop at_
      · rw [List.mem_singleton.mp new, newRow] at at_
        cases at_
    · rcases mem_activeAt.mp (roots x hx ok) with ⟨r, hr, rooting, staged'⟩ | ⟨m, hm, rooting, named⟩
      · simp only [Refresh.rooting, Bool.and_eq_true, decide_eq_true_eq, Bool.or_eq_true,
          List.any_eq_true] at rooting
        obtain ⟨complete, how⟩ := rooting
        rcases how with ⟨x', hx', ⟨sameSub, current⟩, liveAt⟩ | grace
        · by_cases named : x'.id = sb.id
          · -- The superseded generation: its live paths were staged again.
            have isSb : x' = sb := by
              have := find_key Sub.id d.subs hx'
              rw [named] at this
              exact Option.some.inj (this.symm.trans foundSub)
            subst isSb
            refine mem_activeAt.mpr (.inl ⟨onRefresh built,
              List.mem_map_of_mem (List.mem_append_right _ (List.mem_singleton.mpr rfl)), ?_, ?_⟩)
            · rw [newRow]
              simp only [Refresh.rooting, decide_true, Bool.true_and, Bool.or_eq_true,
                List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq, List.mem_map]
              refine .inl ⟨onSub x', ⟨x', hx', rfl⟩, ?_⟩
              have row : onSub x' =
                  { x' with version := x'.version + 1, current := some id,
                            refreshed := some x'.index } := by
                simp [onSub]
              rw [row]
              exact ⟨⟨rfl, rfl⟩, by simp [Sub.live, live]⟩
            · rw [newRow]
              show x ∈ hashes ++ []
              simp only [List.append_nil, hashes, List.mem_reverse, liveHashes, List.mem_filter,
                List.mem_flatMap, decide_eq_true_eq]
              exact ⟨⟨r, ⟨hr, current⟩, staged'⟩, ok⟩
          · -- Another subscription's generation: nothing about it changed.
            have rowSub : onSub x' = x' := by simp [onSub, named]
            have rowRefresh : onRefresh r = r := by
              rw [oldRow r hr]
              have other : r.sub ≠ sb.id := fun same => named (sameSub.trans same)
              simp [other]
            refine mem_activeAt.mpr (.inl ⟨r, ?_, ?_, staged'⟩)
            · rw [← rowRefresh]
              exact List.mem_map_of_mem (List.mem_append_left _ hr)
            · simp only [Refresh.rooting, complete, decide_true, Bool.true_and, Bool.or_eq_true,
                List.any_eq_true, Bool.and_eq_true, decide_eq_true_eq, List.mem_map]
              exact .inl ⟨x', ⟨x', hx', rowSub⟩, ⟨sameSub, current⟩, liveAt⟩
        · -- A generation inside its grace: there is none from the bound on.
          cases at_ : r.retiresAt with
          | none => simp [at_] at grace
          | some stop =>
            have early := stops r hr stop at_
            simp only [at_, decide_eq_true_eq] at grace
            omega
      · exact mem_activeAt.mpr (.inr ⟨m, hm, rooting, named⟩)

/-! ## Deleting a root that keeps nothing alive -/

/-- **A manual root on a path that is not alive can be deleted**, which
lowers the number of such roots, touches no subscription or refresh, and
keeps every live root. -/
theorem delete_step {alive : Hash → Bool} {bound : Nat} {st0 st : State} {epoch : Nat}
    (d : Distinct st) (kept : Kept alive bound st0 st) {m : Manual} (hm : m ∈ st.manuals)
    (present : m.deleted = false) (dangling : alive m.hash = false) :
    ∃ st', Step tm (st, epoch) (st', epoch + 1) ∧
      (st'.manuals.countP fun x => !x.deleted && !alive x.hash) <
        (st.manuals.countP fun x => !x.deleted && !alive x.hash) ∧
      st'.subs = st.subs ∧ st'.refreshes = st.refreshes ∧ Kept alive bound st0 st' := by
  have found : st.findManual m.id = some m := find_key Manual.id d.manuals hm
  refine ⟨apply tm epoch st (.rootDelete m.id),
    ⟨.rootDelete m.id, by simp [allowed, found, present], rfl⟩, ?_, rfl, rfl, ?_⟩
  · refine Hub.Cache.countP_map_lt (fun x after => ?_) hm (by simp [present, dangling]) ?_
    · split at after
      · simp at after
      · exact after
    · simp
  · intro c le
    obtain ⟨stops, roots⟩ := kept c le
    refine ⟨stops, fun x hx ok => ?_⟩
    rcases mem_activeAt.mp (roots x hx ok) with ⟨r, hr, rooting, staged⟩ | ⟨m', hm', rooting, named⟩
    · exact mem_activeAt.mpr (.inl ⟨r, hr, rooting, staged⟩)
    · refine mem_activeAt.mpr (.inr ⟨m', ?_, rooting, named⟩)
      have other : m'.id ≠ m.id := by
        intro same
        have := find_key Manual.id d.manuals hm'
        rw [same] at this
        have isM : m' = m := Option.some.inj (this.symm.trans found)
        rw [isM] at named
        rw [← named, dangling] at ok
        cases ok
      refine List.mem_map.mpr ⟨m', hm', ?_⟩
      simp [other]

/-! ## The whole run -/

/-- **The roots can be settled.** From any root tables with distinct
identities, a run of root steps reaches tables in which every live
subscription is fresh and, at every cutoff from some bound on, every active
root is alive. The run drops only roots that keep nothing alive: at every
such cutoff, every root that was active on a live path is still active. -/
theorem can_settle (lease : 0 < tm.refreshLease) (alive : Hash → Bool) {st : State}
    (d : Distinct st) (epoch : Nat) :
    ∃ st' epoch' bound, Star (Step tm) (st, epoch) (st', epoch') ∧ allFresh st' = true ∧
      (∀ c, bound ≤ c → ∀ x ∈ activeAt st' c, alive x = true) ∧
      ∀ c, bound ≤ c → ∀ x ∈ activeAt st c, alive x = true → x ∈ activeAt st' c := by
  let low := horizon st + tm.removalGrace
  -- No refresh is left building.
  obtain ⟨a, runA, ⟨dA, keptA⟩, noneBuilding⟩ :=
    Hub.Cache.drain (step := Step tm)
      (fun x : State × Nat => Distinct x.1 ∧ Kept alive low st x.1)
      (fun x => x.1.refreshes.countP Refresh.isBuilding)
      (fun x keep positive => by
        obtain ⟨r, hr, building⟩ := List.countP_pos_iff.mp positive
        obtain ⟨st', step, less, kept'⟩ := reap_step (tm := tm) (epoch := x.2) keep.1 keep.2 hr building
        exact ⟨(st', x.2), step, ⟨Distinct.run (.single step) keep.1, kept'⟩, less⟩)
      _ (st, epoch) (Nat.le_refl _) ⟨d, Kept.refl alive st tm.removalGrace⟩
  -- Every subscription is settled.
  obtain ⟨b, runB, ⟨dB, keptB, idleB⟩, settled⟩ :=
    Hub.Cache.drain (step := Star (Step tm))
      (fun x : State × Nat => Distinct x.1 ∧ Kept alive low st x.1 ∧
        ∀ r ∈ x.1.refreshes, r.isBuilding = false)
      (fun x => x.1.subs.countP fun sb => !sb.settled alive x.1.refreshes)
      (fun x keep positive => by
        obtain ⟨sb, hs, unsettled⟩ := List.countP_pos_iff.mp positive
        obtain ⟨st', run, less, idle', _, kept'⟩ :=
          refresh_run (tm := tm) lease (epoch := x.2) (Nat.le_add_left _ _) keep.1 keep.2.1
            keep.2.2 hs (by simpa using unsettled)
        exact ⟨(st', x.2 + 1), run, ⟨Distinct.run run keep.1, kept', idle'⟩, less⟩)
      _ a (Nat.le_refl _)
      ⟨dA, keptA, fun r hr => by
        have := List.countP_eq_zero.mp noneBuilding r hr
        simpa using this⟩
  -- No manual root is left on a path that is not alive.
  obtain ⟨c, runC, ⟨_, keptC, subsC, refreshesC⟩, clean⟩ :=
    Hub.Cache.drain (step := Step tm)
      (fun x : State × Nat => Distinct x.1 ∧ Kept alive low st x.1 ∧ x.1.subs = b.1.subs ∧
        x.1.refreshes = b.1.refreshes)
      (fun x => x.1.manuals.countP fun m => !m.deleted && !alive m.hash)
      (fun x keep positive => by
        obtain ⟨m, hm, bad⟩ := List.countP_pos_iff.mp positive
        simp only [Bool.and_eq_true, Bool.not_eq_true'] at bad
        obtain ⟨st', step, less, subs', refreshes', kept'⟩ :=
          delete_step (tm := tm) (epoch := x.2) keep.1 keep.2.1 hm bad.1 bad.2
        exact ⟨(st', x.2 + 1), step, ⟨Distinct.run (.single step) keep.1, kept',
          subs'.trans keep.2.2.1, refreshes'.trans keep.2.2.2⟩, less⟩)
      _ b (Nat.le_refl _) ⟨dB, keptB, rfl, rfl⟩
  have run : Star (Step tm) (st, epoch) c :=
    (runA.trans (Hub.Cache.star_join runB)).trans runC
  have settledC : ∀ sb ∈ c.1.subs, sb.settled alive c.1.refreshes = true := by
    intro sb hs
    rw [subsC] at hs
    rw [refreshesC]
    have := List.countP_eq_zero.mp settled sb hs
    simpa using this
  refine ⟨c.1, c.2, low + horizon c.1 + 1, run, ?_, fun cut le x hx => ?_,
    fun cut le => (keptC cut (by omega)).2⟩
  · simp only [allFresh, List.all_eq_true, Bool.or_eq_true, decide_eq_true_eq]
    intro sb hs
    have := settledC sb hs
    simp only [Sub.settled, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq] at this
    exact this.imp_right fun h => h.1
  · rcases mem_activeAt.mp hx with ⟨r, hr, rooting, staged⟩ | ⟨m, hm, rooting, named⟩
    · simp only [Refresh.rooting, Bool.and_eq_true, decide_eq_true_eq, Bool.or_eq_true,
        List.any_eq_true] at rooting
      rcases rooting.2 with ⟨sb, hs, ⟨_, current⟩, liveAt⟩ | grace
      · have ok := settledC sb hs
        simp only [Sub.settled, Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq,
          List.all_eq_true, Bool.not_eq_true', decide_eq_false_iff_not] at ok
        rcases ok with retired | ⟨_, clean'⟩
        · cases at_ : sb.retired with
          | none => simp [at_] at retired
          | some stop =>
            have early := retired_le_horizon hs at_
            simp only [Sub.live, at_, decide_eq_true_eq] at liveAt
            omega
        · rcases clean' r hr with other | good
          · exact absurd current other
          · exact good x staged
      · cases at_ : r.retiresAt with
        | none => simp [at_] at grace
        | some stop =>
          have early := retires_le_horizon hr at_
          simp only [at_, decide_eq_true_eq] at grace
          omega
    · have counted := List.countP_eq_zero.mp clean m hm
      simp only [Manual.rooting, Bool.and_eq_true, Bool.not_eq_true'] at rooting
      cases ok : alive m.hash
      · simp [rooting.1, ok] at counted
      · exact named ▸ ok

end Hub.Cache.Roots

namespace Hub.Cache

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

/-- **Root identities are distinct in every reachable cache state.** -/
theorem roots_distinct (reach : Reachable w tm s) : Roots.Distinct s.roots := by
  refine Star.invariant (step := Step w tm) (inv := fun s => Roots.Distinct s.roots)
    (fun s t d step => ?_) reach Roots.Distinct.initial
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | root e => exact d.step ok
  | job e =>
    cases e with
    | claim id worker now => simp only [apply]; split <;> exact d
    | submit | release | heartbeat | complete | fail | lapse | cascade | abandon | prune
    | crash => exact d
  | upload id etag => simp only [apply]; split <;> exact d
  | ticketComplete id now => simp only [apply, settleTicket]; split <;> exact d
  | ticketRecover id now => simp only [apply, settleTicket]; split <;> exact d
  | ticketAbort id now => simp only [apply]; split <;> exact d
  | inventoryPublish token now => simp only [apply]; split <;> exact d
  | markComplete id marks errors => simp only [apply]; split <;> exact d
  | planCreate id candidates orphans now => simp only [apply]; split <;> exact d
  | gcApply plan now => simp only [apply]; split <;> exact d
  | land id attempt => simp only [apply]; split <;> exact d
  | respond id claim answer => simp only [apply]; split <;> exact d
  | ticketBegin | ticketPrune | inventoryBegin | inventoryHeartbeat | inventoryScan
  | inventoryFail | inventoryReap | markBegin | markFail | acknowledge | planPrune
  | claimPrune | close | receiptPrune | reap | writeOff | hold | unhold => exact d

/-- **A run of root steps is a run of the cache** that changes only the root
tables and the epoch. -/
theorem roots_run {a b : Roots.State × Nat} (run : Star (Roots.Step tm) a b) (s : State) :
    Star (Step w tm) { s with roots := a.1, epoch := a.2 } { s with roots := b.1, epoch := b.2 } := by
  induction run with
  | refl => exact .refl _
  | tail _ step ih =>
    obtain ⟨e, ok, rfl⟩ := step
    exact .tail ih ⟨.root e, ok, rfl⟩

end Hub.Cache
