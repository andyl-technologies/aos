import Hub.Cache.Objects

/-!
# Retention roots

What keeps a cache object alive: root reasons from retention subscriptions,
manual roots, and leases. This module is the root half of the cache
pipeline. It is a protocol of its own over the root tables, parameterized by
the cache's collection epoch, which `Hub.Cache.Protocol` supplies and
advances.

## Subscriptions and refresh generations

A subscription ties the cache to a registry. Its root reasons are not edited
in place. A **refresh** stages a whole new generation of reasons while
`building`, unreachable by any root query, and publishes it with one
compare-and-swap:

* **Begin** captures the subscription's version, the registry's indexed
  revision, the cache epoch, and the subscription's current refresh (the
  parent). It takes a lease: an owner token and an expiry.
* **Stage** adds a reason. Only the owner may stage, and only while the
  refresh is building.
* **Publish** succeeds only if the subscription version, the registry
  revision, the cache epoch, and the parent pointer are all still exactly
  what begin captured. It makes the refresh the subscription's current one,
  starts the parent's grace, advances the subscription version, and advances
  the cache epoch, all in one step. Two publishes for one subscription race
  on the subscription version and one wins (`publish_one_winner`).
* **Fail** and **reap** end a building refresh without publishing it. A
  failed refresh is never current (`failed_refresh_not_published`), and
  failing changes no root (`quiet_active`).

The current code gives a building refresh no lease, so a refresh whose
process died stays `building` forever. The specification gives it one: any
replica may reap a building refresh once its lease has expired by the
reaper's clock (`crashed_refresh_can_be_reaped`). The lease is fenced like
every other in the Hub: staging and publishing compare the owner in the
statement that writes, so a reaped owner's late publish is refused whatever
its clock says.

A superseded generation keeps rooting until its grace ends
(`Refresh.retiresAt`), so a release that drops out of a selector is not
collectable the instant the selector moves. A retired subscription keeps its
current generation for the same grace.

**The registry index.** A subscription is *fresh* when its current refresh
was built from the registry's current indexed revision. Destructive apply
requires every live subscription to be fresh. In the current code the index
advance commits in a registry transaction that does not touch the cache, so
apply's freshness check is a read nothing holds. The specification requires
the index advance to advance the epoch of every subscribed cache in the same
transaction (`Event.index` bumps), which makes it race apply on the epoch row
like every other root change. A failed index attempt changes nothing.

## Manual roots and leases

A manual root is indefinite or lease-governed. A lease-governed root holds
one head lease. Renewal swaps the head for a successor, revocation clears
it, deletion clears either form; each compares the head (or the root) it
read and advances the epoch. Expiry is never written: a lease roots exactly
the cutoffs in `[begins, expires)` (`lease_roots_window`), and the cutoff is
the reading of the collector that begins a mark. A lease holder that wants
its object kept must therefore renew before the expiry minus the skew bound
by its own clock.

## What backs each guard

Every transition here that reads more than the row it writes is one
transaction that compares and advances the cache epoch row
(`cache_gc_state.epoch`), or that compares a row version in the statement
that writes the row:

* subscription changes: `resource_version` on the subscription row, and the
  epoch row;
* refresh begin: the primary key of the new refresh row, and a unique slot
  for the one building refresh of a subscription;
* stage, fail, reap: the refresh row's own state and owner;
* publish: the refresh row's state and owner, the subscription row's
  version, the head pointer, the registry index row (locked in the same
  transaction that advances the epoch when it changes), and the epoch row;
* manual root and lease changes: the root row's version and head pointer,
  and the epoch row.

## Theorems

* `quiet_active`: a step that does not advance the epoch changes no active
  root at any cutoff. This covers begin, stage, fail, reap, and a failed
  index.
* `publish_needs_owner`: only a building refresh's owner publishes it.
* `failed_refresh_not_published`: once failed, a refresh cannot be published.
* `publish_one_winner`: after a publish, another refresh that captured the
  same subscription version is refused.
* `stale_epoch_refused`: a refresh that captured another epoch is refused.
* `lease_roots_window`: a lease-governed root is active exactly inside its
  head lease's window.
* `crashed_refresh_can_be_reaped`: a building refresh can always be reaped at
  its expiry.
* `check_sound`, `check_complete`: the decision accepts exactly the allowed
  steps.
* `Refresh.rooting_complete`, `Refresh.ownedBy_not_complete`,
  `Refresh.lapsed_not_complete`, `inert_map`, `find_map_refresh`,
  `find_map_sub`: facts about refresh rows used above.
* `renew_keeps_rooting`: a lease renewal roots every cutoff the root rooted
  before.
* `retired_index_refused`: no index advance on a retired subscription.
-/

namespace Hub.Cache.Roots

/-! ## State -/

/-- Where a refresh generation is in its life. -/
inductive Phase where
  /-- Being staged by `owner`, whose lease lasts until `expires`. -/
  | building (owner : Nat) (expires : Nat)
  /-- Published. It was, or is, some subscription's current generation. -/
  | complete
  /-- Ended without publishing. Terminal. -/
  | failed
  deriving DecidableEq, Repr

/-- One refresh generation: a row of `cache_retention_refreshes` with its
staged reasons. -/
structure Refresh where
  /-- The refresh's identity. -/
  id : Nat
  /-- The subscription it refreshes. -/
  sub : Nat
  /-- Where it is in its life. -/
  phase : Phase
  /-- The subscription version begin read. -/
  expectVersion : Nat
  /-- The registry's indexed revision begin read. -/
  expectIndex : Nat
  /-- The cache epoch begin read. -/
  expectEpoch : Nat
  /-- The subscription's current refresh when begin read it. -/
  expectParent : Option Nat
  /-- The store hashes this generation roots. -/
  hashes : List Hash
  /-- When a superseded generation stops rooting: its child's activation
  time plus the removal grace. `none` until it is superseded. -/
  retiresAt : Option Nat
  deriving DecidableEq, Repr

/-- One retention subscription: a row of `cache_retention_subscriptions`. -/
structure Sub where
  /-- The subscription's identity. -/
  id : Nat
  /-- Its resource version. -/
  version : Nat
  /-- The subscribed registry's current indexed revision. -/
  index : Nat
  /-- The current complete refresh. -/
  current : Option Nat
  /-- The indexed revision the current refresh was built from. -/
  refreshed : Option Nat
  /-- When a retired subscription stops rooting; `none` while it is live. -/
  retired : Option Nat
  deriving DecidableEq, Repr

/-- One retention lease. -/
structure Lease where
  /-- The lease's identity. -/
  id : Nat
  /-- The first cutoff it roots. -/
  begins : Nat
  /-- The first cutoff it no longer roots. -/
  expires : Nat
  deriving DecidableEq, Repr

/-- How a manual root protects. -/
inductive Protection where
  /-- Until the root is deleted. -/
  | indefinite
  /-- While the head lease's window contains the cutoff. No head means the
  lease was revoked. -/
  | leased (head : Option Lease)
  deriving DecidableEq, Repr

/-- One manual root: a row of `manual_retention_roots` with its lease head. -/
structure Manual where
  /-- The root's identity. -/
  id : Nat
  /-- The store hash it roots. -/
  hash : Hash
  /-- How it protects. -/
  protection : Protection
  /-- Its resource version. -/
  version : Nat
  /-- Whether it has been deleted. Roots are deleted logically. -/
  deleted : Bool
  deriving DecidableEq, Repr

/-- The root tables of one cache. -/
structure State where
  /-- The subscriptions. -/
  subs : List Sub
  /-- The refresh generations. -/
  refreshes : List Refresh
  /-- The manual roots. -/
  manuals : List Manual
  deriving DecidableEq, Repr

/-- No subscription and no root. -/
def State.initial : State := ⟨[], [], []⟩

/-! ## The active roots -/

/-- Whether a subscription still roots at a cutoff. -/
def Sub.live (c : Nat) (sb : Sub) : Bool :=
  match sb.retired with
  | none => true
  | some stop => decide (c < stop)

/-- Whether a refresh generation roots at a cutoff: it is complete, and it is
the current generation of a subscription that is live at the cutoff, or it
was superseded and its grace has not ended at the cutoff. -/
def Refresh.rooting (subs : List Sub) (c : Nat) (r : Refresh) : Bool :=
  decide (r.phase = .complete) &&
    ((subs.any fun sb => decide (sb.id = r.sub) && decide (sb.current = some r.id) && sb.live c) ||
      match r.retiresAt with
      | some stop => decide (c < stop)
      | none => false)

/-- Whether a manual root roots at a cutoff. -/
def Manual.rooting (c : Nat) (m : Manual) : Bool :=
  !m.deleted &&
    match m.protection with
    | .indefinite => true
    | .leased (some l) => decide (l.begins ≤ c) && decide (c < l.expires)
    | .leased none => false

/-- The store hashes rooted at a cutoff. This is the only root query: it
starts from current and grace-covered generations and from live manual
roots, and never treats every historical reason as active. -/
def activeAt (st : State) (c : Nat) : List Hash :=
  ((st.refreshes.filter (Refresh.rooting st.subs c)).flatMap (·.hashes)) ++
    (st.manuals.filter (Manual.rooting c)).map (·.hash)

/-- Whether every live subscription's current refresh was built from the
registry's current indexed revision. -/
def allFresh (st : State) : Bool :=
  st.subs.all fun sb => sb.retired.isSome || decide (sb.refreshed = some sb.index)

/-! ## Steps -/

/-- One step on the root tables. -/
inductive Event where
  /-- A subscription to a registry is created. -/
  | subscribe (sub index : Nat)
  /-- A subscription's selector is changed, naming the version read. -/
  | subSet (sub expectVersion : Nat)
  /-- A subscription is retired, naming the version read. -/
  | subRetire (sub expectVersion now : Nat)
  /-- The registry's index advances to a new revision. -/
  | index (sub rev : Nat)
  /-- An index attempt fails. -/
  | indexFail (sub : Nat)
  /-- A refresh begins, capturing what it must still find at publish. -/
  | refreshBegin (id sub owner now : Nat)
  /-- The owner stages one root reason. -/
  | refreshStage (id owner : Nat) (hash : Hash)
  /-- The owner publishes the refresh. -/
  | refreshPublish (id owner now : Nat)
  /-- The owner gives the refresh up. -/
  | refreshFail (id owner : Nat)
  /-- Any replica ends a building refresh whose lease has expired by its
  clock. -/
  | refreshReap (id now : Nat)
  /-- A failed refresh, or a superseded one past its grace, is deleted. -/
  | refreshPrune (id now : Nat)
  /-- A manual root is created, indefinite or under a first lease. -/
  | rootCreate (id : Nat) (hash : Hash) (lease : Option Lease)
  /-- The head lease is replaced by a successor, naming the head read. -/
  | leaseRenew (root expectLease : Nat) (next : Lease)
  /-- The head lease is revoked, naming the head read. -/
  | leaseRevoke (root expectLease : Nat)
  /-- A manual root is deleted. -/
  | rootDelete (root : Nat)
  deriving DecidableEq, Repr

/-- The first subscription with an identity. -/
def State.findSub (st : State) (id : Nat) : Option Sub :=
  st.subs.find? fun sb => decide (sb.id = id)

/-- The first refresh with an identity. -/
def State.findRefresh (st : State) (id : Nat) : Option Refresh :=
  st.refreshes.find? fun r => decide (r.id = id)

/-- The first manual root with an identity. -/
def State.findManual (st : State) (id : Nat) : Option Manual :=
  st.manuals.find? fun m => decide (m.id = id)

/-- Whether a refresh is building under an owner. This is the fence every
owner step compares. -/
def Refresh.ownedBy (owner : Nat) (r : Refresh) : Bool :=
  match r.phase with
  | .building o _ => decide (o = owner)
  | _ => false

/-- Whether a refresh is building. -/
def Refresh.isBuilding (r : Refresh) : Bool :=
  match r.phase with
  | .building _ _ => true
  | _ => false

/-- Whether a building refresh's lease has expired at a reading. -/
def Refresh.lapsed (now : Nat) (r : Refresh) : Bool :=
  match r.phase with
  | .building _ expires => decide (expires ≤ now)
  | _ => false

/-- Whether a refresh may be deleted at a reading. -/
def Refresh.prunable (now : Nat) (r : Refresh) : Bool :=
  match r.phase, r.retiresAt with
  | .failed, _ => true
  | .complete, some stop => decide (stop ≤ now)
  | _, _ => false

/-- Whether a manual root's head lease is the one named. -/
def Manual.headIs (lease : Nat) (m : Manual) : Bool :=
  !m.deleted &&
    match m.protection with
    | .leased (some l) => decide (l.id = lease)
    | _ => false

/-- Whether a lease continues a manual root's head lease: it roots every
cutoff the head lease roots. A renewal may extend the window and may not
move or shorten it. -/
def Manual.extendedBy (next : Lease) (m : Manual) : Bool :=
  match m.protection with
  | .leased (some l) => decide (next.begins ≤ l.begins) && decide (l.expires ≤ next.expires)
  | _ => false

/-- Whether a step may happen at a cache epoch. -/
def allowed (epoch : Nat) (st : State) : Event → Bool
  | .subscribe sub _ => (st.findSub sub).isNone
  | .subSet sub expectVersion =>
    match st.findSub sub with
    | some sb => decide (sb.version = expectVersion) && sb.retired.isNone
    | none => false
  | .subRetire sub expectVersion _ =>
    match st.findSub sub with
    | some sb => decide (sb.version = expectVersion) && sb.retired.isNone
    | none => false
  | .index sub _ =>
    match st.findSub sub with
    | some sb => sb.retired.isNone
    | none => false
  | .indexFail _ => true
  | .refreshBegin id sub _ _ =>
    (st.findRefresh id).isNone &&
      (match st.findSub sub with
        | some sb => sb.retired.isNone
        | none => false) &&
      !(st.refreshes.any fun r => decide (r.sub = sub) && r.isBuilding)
  | .refreshStage id owner _ =>
    match st.findRefresh id with
    | some r => r.ownedBy owner
    | none => false
  | .refreshPublish id owner now =>
    match st.findRefresh id with
    | some r =>
      r.ownedBy owner && !r.lapsed now &&
        match st.findSub r.sub with
        | some sb =>
          decide (sb.version = r.expectVersion) && decide (sb.index = r.expectIndex) &&
            decide (epoch = r.expectEpoch) && decide (sb.current = r.expectParent) &&
            sb.retired.isNone
        | none => false
    | none => false
  | .refreshFail id owner =>
    match st.findRefresh id with
    | some r => r.ownedBy owner
    | none => false
  | .refreshReap id now =>
    match st.findRefresh id with
    | some r => r.lapsed now
    | none => false
  | .refreshPrune id now =>
    match st.findRefresh id with
    | some r => r.prunable now
    | none => false
  | .rootCreate id _ _ => (st.findManual id).isNone
  | .leaseRenew root expectLease next =>
    match st.findManual root with
    | some m => m.headIs expectLease && m.extendedBy next
    | none => false
  | .leaseRevoke root expectLease =>
    match st.findManual root with
    | some m => m.headIs expectLease
    | none => false
  | .rootDelete root =>
    match st.findManual root with
    | some m => !m.deleted
    | none => false

/-- Whether a step advances the cache epoch. Every step that can change the
active roots at some cutoff does. -/
def bumps : Event → Bool
  | .indexFail _ => false
  | .refreshBegin _ _ _ _ => false
  | .refreshStage _ _ _ => false
  | .refreshFail _ _ => false
  | .refreshReap _ _ => false
  | _ => true

/-- What a step does. Each row transition changes only the rows that satisfy
its own guard, as an `UPDATE ... WHERE` does. -/
def apply (tm : Timing) (epoch : Nat) (st : State) : Event → State
  | .subscribe sub index =>
    { st with subs := st.subs ++
        [{ id := sub, version := 0, index := index, current := none, refreshed := none,
           retired := none }] }
  | .subSet sub _ =>
    { st with subs := st.subs.map fun sb =>
        if sb.id = sub then { sb with version := sb.version + 1 } else sb }
  | .subRetire sub _ now =>
    { st with subs := st.subs.map fun sb =>
        if sb.id = sub then
          { sb with version := sb.version + 1, retired := some (now + tm.removalGrace) }
        else sb }
  | .index sub rev =>
    { st with subs := st.subs.map fun sb => if sb.id = sub then { sb with index := rev } else sb }
  | .indexFail _ => st
  | .refreshBegin id sub owner now =>
    match st.findSub sub with
    | some sb =>
      { st with refreshes := st.refreshes ++
          [{ id := id, sub := sub, phase := .building owner (now + tm.refreshLease),
             expectVersion := sb.version, expectIndex := sb.index, expectEpoch := epoch,
             expectParent := sb.current, hashes := [], retiresAt := none }] }
    | none => st
  | .refreshStage id owner hash =>
    { st with refreshes := st.refreshes.map fun r =>
        if r.id = id ∧ r.ownedBy owner = true then { r with hashes := hash :: r.hashes } else r }
  | .refreshPublish id owner now =>
    match st.findRefresh id with
    | some mine =>
      { st with
        subs := st.subs.map fun sb =>
          if sb.id = mine.sub then
            { sb with version := sb.version + 1, current := some id,
                      refreshed := some mine.expectIndex }
          else sb
        refreshes := st.refreshes.map fun r =>
          if r.id = id ∧ r.ownedBy owner = true then { r with phase := .complete }
          else if some r.id = mine.expectParent ∧ r.sub = mine.sub then
            { r with retiresAt := some (now + tm.removalGrace) }
          else r }
    | none => st
  | .refreshFail id owner =>
    { st with refreshes := st.refreshes.map fun r =>
        if r.id = id ∧ r.ownedBy owner = true then { r with phase := .failed } else r }
  | .refreshReap id now =>
    { st with refreshes := st.refreshes.map fun r =>
        if r.id = id ∧ r.lapsed now = true then { r with phase := .failed } else r }
  | .refreshPrune id now =>
    { st with refreshes := st.refreshes.filter fun r => !(decide (r.id = id) && r.prunable now) }
  | .rootCreate id hash lease =>
    { st with manuals := st.manuals ++
        [{ id := id, hash := hash, version := 0, deleted := false,
           protection := match lease with
             | none => .indefinite
             | some l => .leased (some l) }] }
  | .leaseRenew root expectLease next =>
    { st with manuals := st.manuals.map fun m =>
        if m.id = root ∧ m.headIs expectLease = true then
          { m with protection := .leased (some next), version := m.version + 1 }
        else m }
  | .leaseRevoke root expectLease =>
    { st with manuals := st.manuals.map fun m =>
        if m.id = root ∧ m.headIs expectLease = true then
          { m with protection := .leased none, version := m.version + 1 }
        else m }
  | .rootDelete root =>
    { st with manuals := st.manuals.map fun m =>
        if m.id = root then { m with deleted := true, version := m.version + 1 } else m }

/-! ## Deciding steps -/

/-- Why a root step is refused. -/
inductive Refusal where
  /-- A row with this identity exists. -/
  | duplicate
  /-- No subscription has this identity. -/
  | noSuchSubscription
  /-- The subscription's version is not the one named. -/
  | staleVersion
  /-- The subscription is retired. -/
  | retired
  /-- Another refresh of the subscription is building. -/
  | refreshInProgress
  /-- No refresh has this identity. -/
  | noSuchRefresh
  /-- The refresh is not building under this owner. -/
  | notOwner
  /-- The owner's lease has expired by its own reading. -/
  | leaseExpired
  /-- The registry's index moved since the refresh began. -/
  | staleIndex
  /-- The cache epoch moved since the refresh began. -/
  | staleEpoch
  /-- The subscription's current refresh is not the captured parent. -/
  | staleParent
  /-- The refresh's lease has not expired by this reading. -/
  | leaseLive
  /-- The refresh is neither failed nor superseded past its grace. -/
  | notPrunable
  /-- No manual root has this identity. -/
  | noSuchRoot
  /-- The root is deleted, or its head lease is not the one named. -/
  | staleLease
  /-- The renewing lease would stop rooting a cutoff the head lease roots. -/
  | leaseGap
  deriving DecidableEq, Repr

/-- The reason a refused step is refused: the first condition that fails. -/
def reason (epoch : Nat) (st : State) : Event → Refusal
  | .subscribe _ _ => .duplicate
  | .subSet sub expectVersion | .subRetire sub expectVersion _ =>
    match st.findSub sub with
    | some sb => if sb.version = expectVersion then .retired else .staleVersion
    | none => .noSuchSubscription
  | .index sub _ =>
    match st.findSub sub with
    | some _ => .retired
    | none => .noSuchSubscription
  | .indexFail _ => .noSuchSubscription
  | .refreshBegin id sub _ _ =>
    if (st.findRefresh id).isSome then .duplicate
    else match st.findSub sub with
      | some sb => if sb.retired.isSome then .retired else .refreshInProgress
      | none => .noSuchSubscription
  | .refreshStage id _ _ | .refreshFail id _ =>
    match st.findRefresh id with
    | some _ => .notOwner
    | none => .noSuchRefresh
  | .refreshPublish id owner now =>
    match st.findRefresh id with
    | some r =>
      if !r.ownedBy owner then .notOwner
      else if r.lapsed now then .leaseExpired
      else match st.findSub r.sub with
        | some sb =>
          if sb.retired.isSome then .retired
          else if sb.version ≠ r.expectVersion then .staleVersion
          else if sb.index ≠ r.expectIndex then .staleIndex
          else if sb.current ≠ r.expectParent then .staleParent
          else if epoch ≠ r.expectEpoch then .staleEpoch
          else .staleVersion
        | none => .noSuchSubscription
    | none => .noSuchRefresh
  | .refreshReap id _ =>
    match st.findRefresh id with
    | some r => if r.isBuilding then .leaseLive else .notOwner
    | none => .noSuchRefresh
  | .refreshPrune id _ =>
    match st.findRefresh id with
    | some _ => .notPrunable
    | none => .noSuchRefresh
  | .rootCreate _ _ _ => .duplicate
  | .leaseRenew root expectLease _ =>
    match st.findManual root with
    | some m => if m.headIs expectLease then .leaseGap else .staleLease
    | none => .noSuchRoot
  | .leaseRevoke root _ | .rootDelete root =>
    match st.findManual root with
    | some _ => .staleLease
    | none => .noSuchRoot

/-- Decides whether a step is allowed, and says why not. -/
def check (epoch : Nat) (st : State) (e : Event) : Except Refusal Unit :=
  if allowed epoch st e then .ok () else .error (reason epoch st e)

/-- A step the check accepts is allowed. -/
theorem check_sound {epoch : Nat} {st : State} {e : Event} (accepted : check epoch st e = .ok ()) :
    allowed epoch st e = true := by
  unfold check at accepted
  split at accepted
  · assumption
  · cases accepted

/-- An allowed step is accepted. -/
theorem check_complete {epoch : Nat} {st : State} {e : Event}
    (ok : allowed epoch st e = true) : check epoch st e = .ok () := by
  simp [check, ok]

/-- The root tables with the epoch they are fenced by, for replaying root
steps on their own. -/
structure Cell where
  /-- The cache's collection epoch. -/
  epoch : Nat
  /-- The root tables. -/
  roots : State
  deriving DecidableEq, Repr

/-- Replays root steps, recording for each whether it was accepted. A refused
step changes nothing; an accepted one that bumps advances the epoch. -/
def trace (tm : Timing) (cell : Cell) : List Event → List (Except Refusal Unit) × Cell
  | [] => ([], cell)
  | e :: rest =>
    match check cell.epoch cell.roots e with
    | .ok () =>
      let next : Cell :=
        { epoch := if bumps e then cell.epoch + 1 else cell.epoch
          roots := apply tm cell.epoch cell.roots e }
      (.ok () :: (trace tm next rest).1, (trace tm next rest).2)
    | .error why => (.error why :: (trace tm cell rest).1, (trace tm cell rest).2)

/-! ## Theorems -/

/-- A refresh that is not complete roots nothing. -/
theorem Refresh.rooting_complete {subs : List Sub} {c : Nat} {r : Refresh}
    (h : r.rooting subs c = true) : r.phase = .complete := by
  simp only [Refresh.rooting, Bool.and_eq_true, decide_eq_true_eq] at h
  exact h.1

/-- Rewriting rows that root nothing, before and after, changes no rooted
hash. -/
theorem inert_map (subs : List Sub) (c : Nat) (f : Refresh → Refresh) :
    ∀ (l : List Refresh),
      (∀ r ∈ l, f r = r ∨ (r.phase ≠ .complete ∧ (f r).phase ≠ .complete)) →
      ((l.map f).filter (Refresh.rooting subs c)).flatMap (·.hashes) =
        (l.filter (Refresh.rooting subs c)).flatMap (·.hashes)
  | [], _ => rfl
  | r :: rest, inert => by
    have tail := inert_map subs c f rest fun x hx => inert x (List.mem_cons_of_mem _ hx)
    rcases inert r List.mem_cons_self with same | ⟨before, after⟩
    · simp only [List.map_cons, same, List.filter_cons]
      split <;> simp [tail]
    · have off : r.rooting subs c = false := by
        cases h : r.rooting subs c
        · rfl
        · exact absurd (Refresh.rooting_complete h) before
      have off' : (f r).rooting subs c = false := by
        cases h : (f r).rooting subs c
        · rfl
        · exact absurd (Refresh.rooting_complete h) after
      simp [off, off', tail]

/-- A refresh under an owner is building, so it is not complete. -/
theorem Refresh.ownedBy_not_complete {owner : Nat} {r : Refresh} (h : r.ownedBy owner = true) :
    r.phase ≠ .complete := by
  intro eq
  simp [Refresh.ownedBy, eq] at h

/-- A lapsed refresh is building, so it is not complete. -/
theorem Refresh.lapsed_not_complete {now : Nat} {r : Refresh} (h : r.lapsed now = true) :
    r.phase ≠ .complete := by
  intro eq
  simp [Refresh.lapsed, eq] at h

/-- **A step that does not advance the epoch changes no root.** Beginning,
staging, failing, or reaping a refresh, and a failed index attempt, leave the
active roots at every cutoff exactly as they were. In particular a failed
refresh cannot remove, or add, a single root. -/
theorem quiet_active (tm : Timing) (epoch : Nat) (st : State) {e : Event}
    (quiet : bumps e = false) (c : Nat) : activeAt (apply tm epoch st e) c = activeAt st c := by
  cases e with
  | indexFail sub => rfl
  | refreshBegin id sub owner now =>
    simp only [apply]
    cases st.findSub sub with
    | none => rfl
    | some sb => simp [activeAt, List.filter_append, Refresh.rooting]
  | refreshStage id owner hash =>
    simp only [apply, activeAt]
    rw [inert_map]
    intro r _
    by_cases h : r.id = id ∧ r.ownedBy owner = true
    · exact .inr (by simpa [h] using Refresh.ownedBy_not_complete h.2)
    · exact .inl (by simp [h])
  | refreshFail id owner =>
    simp only [apply, activeAt]
    rw [inert_map]
    intro r _
    by_cases h : r.id = id ∧ r.ownedBy owner = true
    · exact .inr (by simpa [h] using Refresh.ownedBy_not_complete h.2)
    · exact .inl (by simp [h])
  | refreshReap id now =>
    simp only [apply, activeAt]
    rw [inert_map]
    intro r _
    by_cases h : r.id = id ∧ r.lapsed now = true
    · exact .inr (by simpa [h] using Refresh.lapsed_not_complete h.2)
    · exact .inl (by simp [h])
  | subscribe | subSet | subRetire | index | refreshPublish | refreshPrune | rootCreate
  | leaseRenew | leaseRevoke | rootDelete => cases quiet

/-- Only the owner of a building refresh publishes it. -/
theorem publish_needs_owner {epoch : Nat} {st : State} {id owner now : Nat}
    (ok : allowed epoch st (.refreshPublish id owner now) = true) :
    ∃ r, st.findRefresh id = some r ∧ r.ownedBy owner = true := by
  simp only [allowed] at ok
  cases h : st.findRefresh id with
  | none => simp [h] at ok
  | some r =>
    simp only [h, Bool.and_eq_true] at ok
    exact ⟨r, rfl, ok.1.1⟩

/-- A refresh that captured another epoch cannot publish: any root, graph,
inventory, or collection change since it began defeats it. -/
theorem stale_epoch_refused {epoch : Nat} {st : State} {id owner now : Nat} {r : Refresh}
    (found : st.findRefresh id = some r) (moved : epoch ≠ r.expectEpoch) :
    allowed epoch st (.refreshPublish id owner now) = false := by
  simp only [allowed, found]
  cases st.findSub r.sub with
  | none => simp
  | some sb => simp [moved]

/-- Looking a refresh up after rows were rewritten without changing their
identities finds the rewritten row. -/
theorem find_map_refresh (f : Refresh → Refresh) (keeps : ∀ r, (f r).id = r.id) (id : Nat) :
    ∀ l : List Refresh,
      (l.map f).find? (fun r => decide (r.id = id)) =
        (l.find? fun r => decide (r.id = id)).map f
  | [] => rfl
  | r :: rest => by
    by_cases h : r.id = id
    · simp [keeps, h]
    · simp [keeps, h, find_map_refresh f keeps id rest]

/-- Looking a subscription up after rows were rewritten without changing
their identities finds the rewritten row. -/
theorem find_map_sub (f : Sub → Sub) (keeps : ∀ sb, (f sb).id = sb.id) (id : Nat) :
    ∀ l : List Sub,
      (l.map f).find? (fun sb => decide (sb.id = id)) =
        (l.find? fun sb => decide (sb.id = id)).map f
  | [] => rfl
  | sb :: rest => by
    by_cases h : sb.id = id
    · simp [keeps, h]
    · simp [keeps, h, find_map_sub f keeps id rest]

/-- **A failed refresh never becomes current.** Once its owner fails it, no
publish of it is accepted, at any epoch and under any owner. -/
theorem failed_refresh_not_published (tm : Timing) {epoch : Nat} {st : State} {id owner : Nat}
    (ok : allowed epoch st (.refreshFail id owner) = true) (epoch' owner' now : Nat) :
    allowed epoch' (apply tm epoch st (.refreshFail id owner)) (.refreshPublish id owner' now) =
      false := by
  simp only [allowed] at ok
  cases h : st.findRefresh id with
  | none => simp [h] at ok
  | some r =>
    simp only [h] at ok
    have hid : r.id = id := by
      have := List.find?_some h
      simpa using this
    simp only [allowed, apply, State.findRefresh]
    rw [find_map_refresh _ (by intro x; split <;> rfl)]
    have h' : st.refreshes.find? (fun r => decide (r.id = id)) = some r := h
    simp only [h', Option.map_some, hid, ok, and_self, ite_true]
    simp [Refresh.ownedBy]

/-- **Two publishes for one subscription have one winner.** After a refresh
publishes, any other refresh that captured the same subscription version is
refused: the subscription's version has moved. -/
theorem publish_one_winner (tm : Timing) {epoch : Nat} {st : State} {id owner now : Nat}
    {mine : Refresh} {sb : Sub}
    (found : st.findRefresh id = some mine) (foundSub : st.findSub mine.sub = some sb)
    {other : Nat} {theirs : Refresh}
    (foundOther :
      (apply tm epoch st (.refreshPublish id owner now)).findRefresh other = some theirs)
    (sameSub : theirs.sub = mine.sub) (sameVersion : theirs.expectVersion = sb.version)
    (epoch' owner' now' : Nat) :
    allowed epoch' (apply tm epoch st (.refreshPublish id owner now))
      (.refreshPublish other owner' now') = false := by
  have hid : sb.id = mine.sub := by
    have := List.find?_some foundSub
    simpa using this
  have subAfter :
      (apply tm epoch st (.refreshPublish id owner now)).findSub mine.sub =
        some { sb with version := sb.version + 1, current := some id,
                           refreshed := some mine.expectIndex } := by
    simp only [apply, found, State.findSub]
    rw [find_map_sub _ (by intro x; split <;> rfl)]
    have h' : st.subs.find? (fun x => decide (x.id = mine.sub)) = some sb := foundSub
    simp [h', hid]
  simp only [allowed, foundOther, sameSub, subAfter, sameVersion]
  simp

/-- A lease-governed root is active exactly at the cutoffs inside its head
lease's window. Expiry needs no write: it is read off the cutoff. -/
theorem lease_roots_window (m : Manual) (l : Lease) (c : Nat)
    (leased : m.protection = .leased (some l)) :
    m.rooting c = true ↔ m.deleted = false ∧ l.begins ≤ c ∧ c < l.expires := by
  simp [Manual.rooting, leased]

/-- **A renewal never unroots.** A lease that continues the head lease roots
every cutoff the root rooted before the renewal, so a holder that renews
cannot open a gap a collector could mark through. -/
theorem renew_keeps_rooting {m : Manual} {next : Lease} (continues : m.extendedBy next = true)
    {c : Nat} (was : m.rooting c = true) :
    ({ m with protection := .leased (some next), version := m.version + 1 } : Manual).rooting c =
      true := by
  unfold Manual.extendedBy at continues
  unfold Manual.rooting at was ⊢
  cases hp : m.protection with
  | indefinite => simp [hp] at continues
  | leased head =>
    cases head with
    | none => simp [hp] at continues
    | some l =>
      simp only [hp, Bool.and_eq_true, decide_eq_true_eq, Bool.not_eq_true'] at continues was ⊢
      exact ⟨was.1, by omega, by omega⟩

/-- An index advance is refused for a retired subscription: a retired
subscription's roots only run out their grace. -/
theorem retired_index_refused {epoch : Nat} {st : State} {sub rev stop : Nat} {sb : Sub}
    (found : st.findSub sub = some sb) (retired : sb.retired = some stop) :
    allowed epoch st (.index sub rev) = false := by
  simp [allowed, found, retired]

/-- **A crashed refresh does not block its subscription.** A building refresh
can be reaped by any replica whose clock has reached its expiry, with no
help from the owner. -/
theorem crashed_refresh_can_be_reaped {epoch : Nat} {st : State} {id owner expires : Nat}
    {r : Refresh} (found : st.findRefresh id = some r) (building : r.phase = .building owner expires) :
    allowed epoch st (.refreshReap id expires) = true := by
  simp [allowed, found, Refresh.lapsed, building]

end Hub.Cache.Roots
