import Hub.Cache.InvariantCollect

/-!
# What the cache pipeline guarantees

The conclusions of the invariant, in the terms an operator cares about.

## The headline

**Nothing that is live, and nothing an upload is still fencing, is ever
physically deleted**, under every interleaving of uploaders, root changes,
inventory scans, markers, planners, appliers, deletion workers, and late
delete requests, and whatever any actor's clock reads.

It is proved in two halves that meet at the tombstone.

*The physical half* needs no clock and no assumption about roots. Bytes
leave a placement only when a delete request lands, and a request can land
only on a key that is being deleted. `live_not_deleting` says the keys of an
active object are never being deleted; `ticketed_not_deleting` says the same
of every key an active or uncovered ticket guards. So `step_keeps_bytes`: a
stored object whose key is not being deleted is still stored after any step.
`live_bytes_kept` and `ticketed_bytes_kept` are that statement for the two
protected classes, and `landing_removes_only_condemned` is its converse: what
a landing request removes belonged to a tombstoned object and was under no
ticket.

*The logical half* is the epoch fence. Only `gcApply` tombstones.
`EpochInv.mark_valid` says a head mark generation whose epoch is still the
cache's epoch is valid for the catalog and the roots as they are now, since
every change to either advances the epoch. `apply_spares_rooted` follows: an
apply tombstones nothing that a root reason active at the mark's cutoff
keeps alive. `rooted_stays_active` extends it to every step.

Together (`rooted_object_kept`): an object that is active and rooted is,
after any step, still active with its narinfo and archive still stored.

*What "active root" means.* A root reason is active *at a cutoff*: the
clock reading of the collector that began the mark. Indefinite manual roots
and current refresh generations are active at every cutoff, so for them the
guarantee has no clock in it at all. A lease protects the cutoffs inside its
window; a lease holder whose clock is behind the collector's by the skew
bound must renew that much early. This is the only place a clock touches
safety, and it is inherent in what a lease is.

## Also proved here

* A narinfo that is stored has its archive stored on the same placement
  (`served_narinfo_has_nar`), and with it the narinfo and archive of every
  store path in its closure (`served_closure_present`). This is an invariant
  of the store, not of the catalog: a narinfo is admitted only when what it
  needs is already stored beside it, a ticket fences what its narinfo needs,
  and a deletion job is claimed only when every catalogued path that needs
  its key is confirmed gone from the placement. An abandoned deletion of a
  referrer therefore keeps everything it refers to in place, and an
  inventory that finds the referrer again finds its dependencies too.
* A root reason that names a tombstoned object revives nothing and makes
  every destructive apply refuse until it is repaired
  (`tombstoned_root_blocks_apply`).
* After an apply, no active object refers to an object that apply tombstoned
  (`apply_leaves_no_dangling`), and nothing was tombstoned under an upload
  (`apply_spares_ticketed`).

## Theorems

* `EpochInv.initial`, `EpochInv.step`, `EpochInv.reach`: the epoch fence's
  invariant holds in every reachable state.
* `live_not_deleting`, `ticketed_not_deleting`: the keys of a live object,
  and of a holding ticket, are not being deleted.
* `step_keeps_bytes`: a stored object whose key is not being deleted
  survives every step.
* `live_bytes_kept`, `ticketed_bytes_kept`: the two protected classes keep
  their bytes across every step.
* `landing_removes_only_condemned`: a landing request targets only a
  condemned key no ticket guards.
* `apply_spares_rooted`: an apply leaves active everything a root active at
  the mark's cutoff keeps alive.
* `rooted_stays_active`: so does every step.
* `rooted_object_kept`: a rooted active object stays active and stored.
* `served_narinfo_has_nar`: a stored narinfo's archive is stored.
* `served_closure_present`: so is the narinfo and archive of everything in
  its closure.
* `dependency_deleted_last`: a narinfo is deleted from a placement only when
  no narinfo referring to it is stored there.
* `tombstoned_root_blocks_apply`: a root on a tombstone blocks destructive
  apply.
* `apply_leaves_no_dangling`: an apply strands no reference.
* `apply_spares_ticketed`: an apply tombstones only candidates with no upload
  in progress on their keys.
* `EpochInv.frame`, `EpochInv.still`, `EpochInv.bump`, `unchanged_objects`,
  `isActive_publish`: the lemmas the statements above are assembled from.
-/

namespace Hub.Cache

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

/-! ## The epoch fence -/

/-- What the epoch fence maintains. -/
structure EpochInv (w : World) (s : State) : Prop where
  /-- A head mark generation built at the current epoch is valid for the
  catalog and the roots as they are now. -/
  mark_valid : ∀ m, s.mark = some m → m.epoch = s.epoch →
    markValid w s.objects (Roots.activeAt s.roots m.cutoff) m.marks m.errors = true
  /-- The head mark generation was built at the current epoch or earlier. -/
  mark_old : ∀ m, s.mark = some m → m.epoch ≤ s.epoch
  /-- A building generation begun at the current epoch recorded the roots
  that are active now. -/
  gens_exact : ∀ g ∈ s.marking, g.epoch = s.epoch → g.roots = Roots.activeAt s.roots g.cutoff
  /-- Every building generation began at the current epoch or earlier. -/
  gens_old : ∀ g ∈ s.marking, g.epoch ≤ s.epoch
  /-- Every apply claim is for an earlier epoch. -/
  claims_old : ∀ c ∈ s.claims, c.epoch < s.epoch
  /-- No two apply claims are for the same epoch: at most one plan was ever
  applied from each epoch. -/
  claims_distinct : s.claims.Pairwise fun a b => a.epoch ≠ b.epoch

/-- The empty cache satisfies the epoch fence's invariant. -/
theorem EpochInv.initial (w : World) : EpochInv w State.initial :=
  { mark_valid := fun _ h => nomatch h
    mark_old := fun _ h => nomatch h
    gens_exact := fun _ h => nomatch h
    gens_old := fun _ h => nomatch h
    claims_old := fun _ h => nomatch h
    claims_distinct := .nil }

/-- A step that leaves marks and claims alone preserves the fence's
invariant if it either advances the epoch or changes neither which objects
are active nor which roots are. -/
theorem EpochInv.frame (inv : EpochInv w s) {s' : State} (mark : s'.mark = s.mark)
    (marking : s'.marking = s.marking) (claims : s'.claims = s.claims)
    (epoch : s.epoch ≤ s'.epoch)
    (same : s'.epoch = s.epoch →
      (∀ h, isActive s'.objects h = isActive s.objects h) ∧
        ∀ c, Roots.activeAt s'.roots c = Roots.activeAt s.roots c) : EpochInv w s' := by
  constructor
  · intro m hm current
    rw [mark] at hm
    have old := inv.mark_old m hm
    have unmoved : s'.epoch = s.epoch := by omega
    obtain ⟨objects, roots⟩ := same unmoved
    rw [markValid_congr objects, roots]
    exact inv.mark_valid m hm (current.trans unmoved)
  · intro m hm
    rw [mark] at hm
    exact Nat.le_trans (inv.mark_old m hm) epoch
  · intro g hg current
    rw [marking] at hg
    have old := inv.gens_old g hg
    have unmoved : s'.epoch = s.epoch := by omega
    rw [(same unmoved).2]
    exact inv.gens_exact g hg (current.trans unmoved)
  · intro g hg
    rw [marking] at hg
    exact Nat.le_trans (inv.gens_old g hg) epoch
  · intro c hc
    rw [claims] at hc
    exact Nat.lt_of_lt_of_le (inv.claims_old c hc) epoch
  · rw [claims]
    exact inv.claims_distinct

/-- A step that changes nothing the fence reads preserves its invariant. -/
theorem EpochInv.still (inv : EpochInv w s) {s' : State} (mark : s'.mark = s.mark)
    (marking : s'.marking = s.marking) (claims : s'.claims = s.claims)
    (epoch : s'.epoch = s.epoch) (objects : s'.objects = s.objects) (roots : s'.roots = s.roots) :
    EpochInv w s' :=
  inv.frame mark marking claims (Nat.le_of_eq epoch.symm)
    fun _ => ⟨fun _ => by rw [objects], fun _ => by rw [roots]⟩

/-- A step that advances the epoch and leaves marks and claims alone
preserves the fence's invariant, whatever else it changes. -/
theorem EpochInv.bump (inv : EpochInv w s) {s' : State} (mark : s'.mark = s.mark)
    (marking : s'.marking = s.marking) (claims : s'.claims = s.claims)
    (epoch : s'.epoch = s.epoch + 1) : EpochInv w s' :=
  inv.frame mark marking claims (by omega) fun unmoved => by omega

/-- An inventory publication that does not advance the epoch left the
catalog as it was. -/
theorem unchanged_objects {objects published : List Obj} {presence seen : Loc → Pres}
    (h : changed w objects published presence seen = false) : published = objects := by
  simp only [changed, Bool.or_eq_false_iff, decide_eq_false_iff_not, Decidable.not_not] at h
  exact h.1

/-- **Every step preserves the epoch fence's invariant.** -/
theorem EpochInv.step {t : State} (inv : EpochInv w s) (step : Step w tm s t) : EpochInv w t := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | ticketBegin id key placement size now => exact inv.still rfl rfl rfl rfl rfl rfl
  | upload id etag =>
    simp only [apply]
    split
    · exact inv.still rfl rfl rfl rfl rfl rfl
    · exact inv
  | ticketComplete id now =>
    simp only [apply, settleTicket]
    split
    · exact inv.bump rfl rfl rfl rfl
    · exact inv
  | ticketRecover id now =>
    simp only [apply, settleTicket]
    split
    · exact inv.bump rfl rfl rfl rfl
    · exact inv
  | ticketAbort id now =>
    simp only [apply]
    split
    · exact inv.still rfl rfl rfl rfl rfl rfl
    · exact inv
  | ticketPrune id now => exact inv.still rfl rfl rfl rfl rfl rfl
  | inventoryBegin now => exact inv.still rfl rfl rfl rfl rfl rfl
  | inventoryHeartbeat token now => exact inv.still rfl rfl rfl rfl rfl rfl
  | inventoryScan token placement => exact inv.still rfl rfl rfl rfl rfl rfl
  | inventoryPublish token now =>
    simp only [apply]
    split
    · next b _ =>
      refine inv.frame rfl rfl rfl (by dsimp only; split <;> omega) fun unmoved => ?_
      dsimp only at unmoved ⊢
      cases moved : changed w s.objects (publishObjects b.staged b.attempt s.tickets s.objects)
        s.presence (publishPresence b.staged)
      · rw [unchanged_objects moved]
        exact ⟨fun _ => rfl, fun _ => rfl⟩
      · simp [moved] at unmoved
    · exact inv
  | inventoryFail token => exact inv.still rfl rfl rfl rfl rfl rfl
  | inventoryReap now => exact inv.still rfl rfl rfl rfl rfl rfl
  | root e =>
    simp only [apply]
    refine inv.frame rfl rfl rfl (by dsimp only; split <;> omega) fun unmoved => ?_
    dsimp only at unmoved ⊢
    cases quiet : Roots.bumps e
    · exact ⟨fun _ => rfl, fun c => Roots.quiet_active tm s.epoch s.roots quiet c⟩
    · simp [quiet] at unmoved
  | markBegin id now =>
    simp only [apply]
    exact
      { inv with
        gens_exact := by
          intro g hg current
          rcases List.mem_append.mp hg with old | new
          · exact inv.gens_exact g old current
          · simp only [List.mem_singleton] at new
            subst new
            rfl
        gens_old := by
          intro g hg
          rcases List.mem_append.mp hg with old | new
          · exact inv.gens_old g old
          · simp only [List.mem_singleton] at new
            subst new
            exact Nat.le_refl _ }
  | markComplete id marks errors =>
    simp only [allowed, Policy.strict, Bool.not_true, Bool.false_or] at ok
    simp only [apply]
    cases found : s.marking.find? fun g => decide (g.id = id) with
    | none => exact inv
    | some g =>
      simp only [found, Bool.and_eq_true, decide_eq_true_eq] at ok
      have hg := List.mem_of_find?_eq_some found
      exact
        { mark_valid := by
            intro m hm _
            cases hm
            dsimp only
            rw [← inv.gens_exact g hg ok.1]
            split
            · rw [markValid_congr (isActive_stamp _ _ _)]
              exact ok.2
            · exact ok.2
          mark_old := by
            intro m hm
            cases hm
            exact Nat.le_refl _
          gens_exact := fun x hx => inv.gens_exact x (List.mem_filter.mp hx).1
          gens_old := fun x hx => inv.gens_old x (List.mem_filter.mp hx).1
          claims_old := inv.claims_old
          claims_distinct := inv.claims_distinct }
  | markFail id =>
    simp only [apply]
    exact
      { inv with
        gens_exact := fun x hx => inv.gens_exact x (List.mem_filter.mp hx).1
        gens_old := fun x hx => inv.gens_old x (List.mem_filter.mp hx).1 }
  | planCreate id candidates orphans now =>
    simp only [apply]
    split
    · exact inv.still rfl rfl rfl rfl rfl rfl
    · exact inv
  | acknowledge plan now => exact inv.bump rfl rfl rfl rfl
  | gcApply plan now =>
    simp only [apply]
    split
    · exact
        { mark_valid := fun m hm current =>
            absurd (inv.mark_old m hm) (by dsimp only at current; omega)
          mark_old := fun m hm => Nat.le_succ_of_le (inv.mark_old m hm)
          gens_exact := fun g hg current =>
            absurd (inv.gens_old g hg) (by dsimp only at current; omega)
          gens_old := fun g hg => Nat.le_succ_of_le (inv.gens_old g hg)
          claims_old := by
            intro c hc
            rcases List.mem_append.mp hc with old | new
            · exact Nat.lt_succ_of_lt (inv.claims_old c old)
            · simp only [List.mem_singleton] at new
              subst new
              exact Nat.lt_succ_self _
          claims_distinct := by
            refine List.pairwise_append.mpr ⟨inv.claims_distinct, List.pairwise_singleton _ _, ?_⟩
            intro a ha b hb
            simp only [List.mem_singleton] at hb
            subst hb
            exact Nat.ne_of_lt (inv.claims_old a ha) }
    · exact inv
  | planPrune id now => exact inv.still rfl rfl rfl rfl rfl rfl
  | claimPrune epoch =>
    simp only [apply]
    exact
      { inv with
        claims_old := fun c hc => inv.claims_old c (List.mem_filter.mp hc).1
        claims_distinct := inv.claims_distinct.filter _ }
  | job e =>
    cases e with
    | claim id worker now =>
      simp only [apply]
      split
      · exact inv.still rfl rfl rfl rfl rfl rfl
      · exact inv
    | submit | release | heartbeat | complete | fail | lapse | cascade | abandon | prune
    | crash => exact inv.still rfl rfl rfl rfl rfl rfl
  | land id attempt =>
    simp only [apply]
    split
    · exact inv.still rfl rfl rfl rfl rfl rfl
    · exact inv
  | respond id claim answer =>
    simp only [apply]
    split
    · exact inv.still rfl rfl rfl rfl rfl rfl
    · exact inv
  | close id attempt => exact inv.still rfl rfl rfl rfl rfl rfl
  | receiptPrune id attempt => exact inv.still rfl rfl rfl rfl rfl rfl
  | reap hash now => exact inv.bump rfl rfl rfl rfl
  | writeOff loc => exact inv.still rfl rfl rfl rfl rfl rfl
  | hold bytes => exact inv.still rfl rfl rfl rfl rfl rfl
  | unhold bytes => exact inv.still rfl rfl rfl rfl rfl rfl

/-- The epoch fence's invariant holds in every reachable state. -/
theorem EpochInv.reach (reach : Reachable w tm s) : EpochInv w s :=
  Star.invariant (step := Step w tm) (inv := EpochInv w) (fun _ _ inv step => inv.step step) reach
    (EpochInv.initial w)

/-! ## The physical half -/

/-- **The keys of a live object are not being deleted.** No unfinished job
and no request in flight names an active object's narinfo or its archive. -/
theorem live_not_deleting (inv : Inv w s) {h : Hash} (act : isActive s.objects h = true) :
    ¬ Deleting s.jobs.jobs s.receipts (.narinfo h) ∧
      ¬ Deleting s.jobs.jobs s.receipts (.nar (w.narOf h)) := by
  obtain ⟨o, ho, hash, live⟩ := isActive_iff.mp act
  constructor
  · intro deleting
    have dead := inv.doomed _ deleting o ho hash
    rw [dead] at live
    cases live
  · intro deleting
    have dead := inv.doomed _ deleting o ho (by rw [hash])
    rw [dead] at live
    cases live

/-- **The keys of a holding ticket are not being deleted**: neither the key
an active or not yet inventoried upload wrote, nor the archive its narinfo
names. -/
theorem ticketed_not_deleting (inv : Inv w s) {t : Ticket} (ht : t ∈ s.tickets)
    (holds : t.holds = true) {k : Key} (guards : t.guards w k = true) :
    ¬ Deleting s.jobs.jobs s.receipts k :=
  inv.fence t ht holds k guards

/-- **A stored object whose key is not being deleted survives every step.**
Only a landing delete request removes bytes, and it lands only on a key that
is being deleted. -/
theorem step_keeps_bytes {t : State} (step : Step w tm s t) {l : Loc}
    (safe : ¬ Deleting s.jobs.jobs s.receipts l.key) (stored : s.store l ≠ none) :
    t.store l ≠ none := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | upload id etag =>
    simp only [apply]
    split
    · exact put_keeps stored
    · exact stored
  | land id attempt =>
    simp only [allowed] at ok
    cases receipt : findReceipt s.receipts id attempt with
    | none => simp [receipt] at ok
    | some r =>
      simp only [receipt] at ok
      simp only [apply, receipt]
      obtain ⟨hr, rjob, _⟩ := findReceipt_some receipt
      by_cases here : l = id.loc
      · exact absurd (.inr ⟨r, hr, ok, by rw [rjob, here]⟩) safe
      · show (s.store.condDelete true id.loc r.expect) l ≠ none
        rw [condDelete_other _ _ _ here]
        exact stored
  | ticketComplete id now => simp only [apply, settleTicket]; split <;> exact stored
  | ticketRecover id now => simp only [apply, settleTicket]; split <;> exact stored
  | ticketAbort id now => simp only [apply]; split <;> exact stored
  | inventoryPublish token now => simp only [apply]; split <;> exact stored
  | markComplete id marks errors => simp only [apply]; split <;> exact stored
  | planCreate id candidates orphans now => simp only [apply]; split <;> exact stored
  | gcApply plan now => simp only [apply]; split <;> exact stored
  | respond id claim answer => simp only [apply]; split <;> exact stored
  | job e =>
    cases e with
    | claim id worker now => simp only [apply]; split <;> exact stored
    | submit | release | heartbeat | complete | fail | lapse | cascade | abandon | prune
    | crash => exact stored
  | ticketBegin | ticketPrune | inventoryBegin | inventoryHeartbeat | inventoryScan
  | inventoryFail | inventoryReap | root | markBegin | markFail | acknowledge | planPrune
  | claimPrune | close | receiptPrune | reap | writeOff | hold | unhold => exact stored

/-- **A live object's bytes are never deleted.** If an object is active and
its narinfo, or its archive, is stored on a placement, then after any step
of any actor it is still stored there. -/
theorem live_bytes_kept (inv : Inv w s) {t : State} (step : Step w tm s t) {h : Hash}
    (act : isActive s.objects h = true) (p : Placement) :
    (s.store ⟨p, .narinfo h⟩ ≠ none → t.store ⟨p, .narinfo h⟩ ≠ none) ∧
      (s.store ⟨p, .nar (w.narOf h)⟩ ≠ none → t.store ⟨p, .nar (w.narOf h)⟩ ≠ none) :=
  ⟨step_keeps_bytes step (live_not_deleting inv act).1,
    step_keeps_bytes step (live_not_deleting inv act).2⟩

/-- **An object under an active or not yet inventoried ticket is never
deleted.** Whatever is stored under a key a holding ticket guards, including
the archive a narinfo ticket names, is still stored after any step. -/
theorem ticketed_bytes_kept (inv : Inv w s) {t : State} (step : Step w tm s t) {ticket : Ticket}
    (ht : ticket ∈ s.tickets) (holds : ticket.holds = true) {l : Loc}
    (guards : ticket.guards w l.key = true) (stored : s.store l ≠ none) : t.store l ≠ none :=
  step_keeps_bytes step (ticketed_not_deleting inv ht holds guards) stored

/-- **A delete request lands only on a condemned key that no ticket
guards.** Whatever it removes belonged to a tombstoned object, or to an
archive every catalogued sharer of which is tombstoned, and was not being
uploaded. -/
theorem landing_removes_only_condemned (inv : Inv w s) {id : JobId} {attempt : Nat}
    (ok : allowed .strict w tm s (.land id attempt) = true) :
    Condemned w s.objects id.loc.key ∧
      ∀ t ∈ s.tickets, t.holds = true → t.guards w id.loc.key = false := by
  simp only [allowed] at ok
  cases receipt : findReceipt s.receipts id attempt with
  | none => simp [receipt] at ok
  | some r =>
    simp only [receipt] at ok
    obtain ⟨hr, rjob, _⟩ := findReceipt_some receipt
    have deleting : Deleting s.jobs.jobs s.receipts id.loc.key := .inr ⟨r, hr, ok, by rw [rjob]⟩
    refine ⟨inv.doomed _ deleting, fun t ht holds => ?_⟩
    cases guards : t.guards w id.loc.key
    · rfl
    · exact absurd deleting (inv.fence t ht holds _ guards)

/-- **A stored narinfo's archive is stored on the same placement**, in every
reachable state: no interleaving serves a narinfo whose NAR is gone. -/
theorem served_narinfo_has_nar (reach : Reachable w tm s) {p : Placement} {h : Hash}
    (stored : s.store ⟨p, .narinfo h⟩ ≠ none) : s.store ⟨p, .nar (w.narOf h)⟩ ≠ none :=
  (Inv.reach reach).served p h stored _ (nar_mem_needs w h)

/-- The closure of a store path: itself, and everything reached by
following narinfo references. -/
inductive Closure (w : World) : Hash → Hash → Prop where
  /-- A store path is in its own closure. -/
  | self (h : Hash) : Closure w h h
  /-- A store path referred to by a member of the closure is in it. -/
  | step {h m r : Hash} : Closure w h m → r ∈ w.refsOf m → Closure w h r

/-- **Every served narinfo's whole closure is present.** In every reachable
state, if a narinfo is stored on a placement, then the narinfo and the
archive of every store path in its closure are stored on that placement. No
interleaving of uploads, collection, abandoned deletions, and late delete
requests leaves a served path with a missing dependency. -/
theorem served_closure_present (reach : Reachable w tm s) {p : Placement} {h r : Hash}
    (stored : s.store ⟨p, .narinfo h⟩ ≠ none) (member : Closure w h r) :
    s.store ⟨p, .narinfo r⟩ ≠ none ∧ s.store ⟨p, .nar (w.narOf r)⟩ ≠ none := by
  have inv := Inv.reach reach
  have narinfo : s.store ⟨p, .narinfo r⟩ ≠ none := by
    induction member with
    | self => exact stored
    | @step m r' _ ref ih =>
      by_cases same : r' = m
      · exact same ▸ ih
      · exact inv.served p m ih _ (ref_mem_needs ref same)
  exact ⟨narinfo, inv.served p r narinfo _ (nar_mem_needs w r)⟩

/-- **A dependency is deleted only after its referrers.** A delete request
for a narinfo may be in flight on a placement only while no narinfo that
refers to it is stored there: physical deletion is top-down. -/
theorem dependency_deleted_last (reach : Reachable w tm s) {receipt : Receipt}
    (hr : receipt ∈ s.receipts) (flying : receipt.flying = true) {r h : Hash}
    (target : receipt.job.loc.key = .narinfo r) (ref : r ∈ w.refsOf h) (other : r ≠ h) :
    s.store ⟨receipt.job.loc.placement, .narinfo h⟩ = none :=
  (Inv.reach reach).nar_dispatch receipt hr flying h (target ▸ ref_mem_needs ref other)

/-! ## The logical half -/

/-- Publication keeps an active hash active. -/
theorem isActive_publish {staged : Store} {attempt : Nat} {tickets : List Ticket}
    {objects : List Obj} {h : Hash} (act : isActive objects h = true) :
    isActive (publishObjects staged attempt tickets objects) h = true := by
  obtain ⟨o, ho, hash, live⟩ := isActive_iff.mp act
  refine isActive_iff.mpr ⟨o, ?_, hash, live⟩
  exact List.mem_append.mpr (.inl (List.mem_map.mpr ⟨o, ho, revive_active live⟩))

/-- **An apply tombstones nothing a root keeps alive.** Whatever a root
reason active at the head mark's cutoff reaches, through references among
active objects, is still active after the apply. -/
theorem apply_spares_rooted (inv : EpochInv w s) {plan now : Nat}
    (ok : allowed .strict w tm s (.gcApply plan now) = true) {m : Mark} (head : s.mark = some m)
    {h : Hash} (rooted : Reach w s.objects (Roots.activeAt s.roots m.cutoff) h) :
    isActive (apply .strict w tm s (.gcApply plan now)).objects h = true := by
  simp only [allowed] at ok
  cases found : findPlan s.plans plan with
  | none => simp [found] at ok
  | some p =>
    simp only [found, head, Bool.and_eq_true, decide_eq_true_eq] at ok
    have current := ok.1.1.1.1.1.1.2
    have eligible := ok.2
    simp only [apply, found]
    have marked := valid_contains_reach (inv.mark_valid m head current) rooted
    obtain ⟨o, ho, hash, live⟩ := isActive_iff.mp rooted.active
    refine isActive_iff.mpr ⟨_, List.mem_map.mpr ⟨o, ho, rfl⟩, by simpa using hash, ?_⟩
    rw [tombstone_spares]
    · exact live
    · intro applied
      have listed : o.hash ∈ p.candidates.map (·.hash) := by
        rcases applicable_sub applied with none | listed
        · cases none
        · exact listed
      obtain ⟨c, hc, same⟩ := List.mem_map.mp listed
      simp only [List.all_eq_true] at eligible
      exact Candidate.eligible_unmarked (eligible c hc) (by rw [same, hash]; exact marked)

/-- **No step tombstones a rooted object.** An object that is active, and
that a root reason active at the head mark's cutoff keeps alive whenever
there is a head mark, is still active after any step of any actor. -/
theorem rooted_stays_active (inv : EpochInv w s) {t : State} (step : Step w tm s t) {h : Hash}
    (act : isActive s.objects h = true)
    (rooted : ∀ m, s.mark = some m → Reach w s.objects (Roots.activeAt s.roots m.cutoff) h) :
    isActive t.objects h = true := by
  obtain ⟨e, ok, rfl⟩ := step
  cases e with
  | gcApply plan now =>
    cases head : s.mark with
    | none =>
      simp only [allowed, head] at ok
      cases findPlan s.plans plan <;> simp at ok
    | some m => exact apply_spares_rooted inv ok head (rooted m head)
  | inventoryPublish token now =>
    simp only [apply]
    split
    · exact isActive_publish act
    · exact act
  | markComplete id marks errors =>
    simp only [apply]
    split
    · dsimp only
      split
      · rw [isActive_stamp]; exact act
      · exact act
    · exact act
  | reap hash now =>
    simp only [allowed, Bool.and_eq_true] at ok
    obtain ⟨⟨⟨⟨⟨⟨⟨_, dead⟩, _⟩, _⟩, _⟩, _⟩, _⟩, _⟩ := ok
    simp only [apply]
    obtain ⟨o, ho, same, live⟩ := isActive_iff.mp act
    refine isActive_iff.mpr ⟨o, List.mem_filter.mpr ⟨ho, ?_⟩, same, live⟩
    simp only [Bool.not_eq_true', decide_eq_false_iff_not]
    intro isReaped
    simp only [List.all_eq_true, Bool.or_eq_true, Bool.not_eq_true', decide_eq_false_iff_not]
      at dead
    rcases dead o ho with no | tomb
    · exact no isReaped
    · simp only [Obj.active] at live
      cases ht : o.tombstoned <;> simp [ht] at tomb live
  | upload id etag => simp only [apply]; split <;> exact act
  | ticketComplete id now => simp only [apply, settleTicket]; split <;> exact act
  | ticketRecover id now => simp only [apply, settleTicket]; split <;> exact act
  | ticketAbort id now => simp only [apply]; split <;> exact act
  | planCreate id candidates orphans now => simp only [apply]; split <;> exact act
  | respond id claim answer => simp only [apply]; split <;> exact act
  | land id attempt => simp only [apply]; split <;> exact act
  | job e =>
    cases e with
    | claim id worker now => simp only [apply]; split <;> exact act
    | submit | release | heartbeat | complete | fail | lapse | cascade | abandon | prune
    | crash => exact act
  | ticketBegin | ticketPrune | inventoryBegin | inventoryHeartbeat | inventoryScan
  | inventoryFail | inventoryReap | root | markBegin | markFail | acknowledge | planPrune
  | claimPrune | close | receiptPrune | writeOff | hold | unhold => exact act

/-- **The headline.** In a reachable state, take an object that is active
and that a root reason active at the head mark's cutoff keeps alive. After
any step of any actor the object is still active, and its narinfo and its
archive are still stored on every placement that stored them. -/
theorem rooted_object_kept (reach : Reachable w tm s) {t : State} (step : Step w tm s t)
    {h : Hash} (act : isActive s.objects h = true)
    (rooted : ∀ m, s.mark = some m → Reach w s.objects (Roots.activeAt s.roots m.cutoff) h)
    (p : Placement) :
    isActive t.objects h = true ∧
      (s.store ⟨p, .narinfo h⟩ ≠ none → t.store ⟨p, .narinfo h⟩ ≠ none) ∧
      (s.store ⟨p, .nar (w.narOf h)⟩ ≠ none → t.store ⟨p, .nar (w.narOf h)⟩ ≠ none) :=
  ⟨rooted_stays_active (EpochInv.reach reach) step act rooted,
    live_bytes_kept (Inv.reach reach) step act p⟩

/-- **A root on a tombstone fails closed.** If a root reason active at the
head mark's cutoff names a hash that is not an active object (it was
tombstoned, or never uploaded), no destructive apply is accepted. The root
does not revive the object and does not make its deletion safe; collection
stops until the object is republished or the root is removed. -/
theorem tombstoned_root_blocks_apply (inv : EpochInv w s) {m : Mark} (head : s.mark = some m)
    {h : Hash} (isRoot : h ∈ Roots.activeAt s.roots m.cutoff)
    (dead : isActive s.objects h = false) (plan now : Nat) :
    allowed .strict w tm s (.gcApply plan now) = false := by
  cases ok : allowed .strict w tm s (.gcApply plan now)
  · rfl
  · simp only [allowed] at ok
    cases found : findPlan s.plans plan with
    | none => simp [found] at ok
    | some p =>
      simp only [found, head, Bool.and_eq_true, decide_eq_true_eq] at ok
      have current := ok.1.1.1.1.1.1.2
      have clean := ok.1.1.1.1.1.2
      have valid := inv.mark_valid m head current
      have marked : h ∈ m.marks := by
        have noErrors : m.errors = [] := by simpa [Mark.clean] using clean
        simp only [markValid, noErrors, Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true,
          decide_eq_true_eq] at valid
        rcases valid.1.1 h isRoot with yes | no
        · exact yes
        · cases no
      rw [valid_marks_active valid marked] at dead
      cases dead

/-- **An apply strands no reference.** After an apply, no object that is
still active refers to an object that apply tombstoned. This holds whichever
candidates the apply skipped: a candidate left active takes everything it
refers to out of the applied set with it. -/
theorem apply_leaves_no_dangling {plan now : Nat} {p : Plan}
    (found : findPlan s.plans plan = some p) {o : Obj}
    (ho : o ∈ (apply .strict w tm s (.gcApply plan now)).objects) (act : o.active = true)
    {r : Hash} (ref : r ∈ w.refsOf o.hash) : r ∉ applied .strict w s p := by
  simp only [apply, found, List.mem_map] at ho
  obtain ⟨o0, ho0, rfl⟩ := ho
  obtain ⟨was, outside⟩ := tombstone_survivor act
  rw [tombstone_hash] at ref
  exact applicable_closed (fun _ _ _ _ _ _ => List.not_mem_nil) o0 ho0 was outside r ref

/-- **An apply tombstones only its plan's candidates**, and none with an
upload in progress on its narinfo or its archive. -/
theorem apply_spares_ticketed {p : Plan} {h : Hash} (applied : h ∈ applied .strict w s p) :
    h ∈ p.candidates.map (·.hash) ∧ holdsOn w s.tickets (.narinfo h) = false ∧
      holdsOn w s.tickets (.nar (w.narOf h)) = false := by
  constructor
  · rcases applicable_sub applied with none | listed
    · cases none
    · exact listed
  · rcases applicable_free applied with none | free
    · cases none
    · simpa [Policy.strict] using free

end Hub.Cache
