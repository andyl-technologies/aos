import Hub.Oci.RunCharge
import Hub.Oci.RunExitSession

/-!
# A completing session can finish

A push ends with `finish`. There are two kinds. A session that holds the
materialization claim on its digest inserts the blob row: its transaction is
the registry's `catalog` and the removal of its upload root, together with
the ledger's commit of the session's reservation. A session that found the
digest already catalogued links to the existing row: its transaction removes
its root and releases its reservation, and the organization is charged once.

This module says exactly when each is accepted by the composite, and that a
size mismatch is never the reason for a refusal.

## The size

The session's `catalog` statement names `uploaded`, the bytes it appended.
The ledger's commit names the charge of the session's reservation, and the
transaction is accepted only if both name the same statement.
`Hub.Oci.Registry.Charged` says the two numbers are equal in every reachable
state, so the ledger's statement is the session's
(`Reached.commit_names_uploaded`).

## What an inserting finish needs

`finish_accepted` lists the conditions, and `finish_requires` shows the
registry's two are necessary:

* the session's own guard: it is completing, the caller's claim number is
  current, the materialization is done, and the canonical object is written;
* the session holds the claim on its digest;
* the registry is unlocked: no collection run holds the lock and no deletion
  holds the fence. A writer refused for this waits; the lock is always
  released (`Hub.Oci.Registry.Reached.applying_run_can_complete`);
* every child the manifest names is catalogued, `active`, and recorded on
  the session's placement. This is the client's obligation. The session's
  root keeps its own digest, not its children, so a child pushed earlier and
  left unreferenced can be collected before the manifest is finished; the
  finish is then refused until the child is pushed again.

Nothing else can refuse it. The ledger's commit is never refused: the bytes
were reserved chunk by chunk, so the limit is not consulted again, and no
other reservation is committed for the digest because a digest under a claim
has no row. Every other mechanism observes the two statements: at most one
session owns a claim, session identities are distinct, and a registry with a
session still open is not deleted.

The claim's expiry is not a condition. A holder whose claim has expired by
some other clock still finishes, unless a takeover has replaced its claim
number; that is the fence of `Hub.Oci.Upload`.

## What a deduplicated finish needs

Only the session's own guard (`dedup_finish_accepted`). Its statements
compare neither the lock nor the fence, the row it links to exists, and the
ledger's release is never refused.

## What backs each guard

The transaction is the session's row compare-and-swap (`Hub.Oci.Upload`),
the registry's `catalog`, which compares the state row and the claim row
(`Hub.Oci.guards`), and the ledger's compare-and-swap of the reservation
(`Hub.Oci.Quota`), committed together.

## Theorems

* `both`: a fact about each of two statements holds of the list of the two.
* `Reached.commit_names_uploaded`: the ledger's commit carries the session's
  `catalog` statement, with the session's digest and byte count.
* `finish_accepted`: an inserting finish is accepted, and what it leaves.
* `finish_requires`: an accepted inserting finish found the registry
  unlocked and every child present.
* `dedup_finish_accepted`: a deduplicated finish is accepted, and what it
  leaves.
* `completing_session_can_finish`: a completing session whose canonical
  object is written completes in one transaction.
-/

namespace Hub.Oci.Registry

open Hub.Oci
open Hub.Oci.Frame (Observer)
open Hub.Oci.Quota (Reservation)

variable {tm : Timing} {w : World} {placements : List Nat} {limit : Nat}

/-! ## The size -/

/-- **The ledger's commit carries the session's `catalog` statement.** For a
session that has not ended, the statement the ledger writes when it commits
the session's reservation names the session's digest and the bytes the
session uploaded, which is the first statement of the session's inserting
`finish`. So the transaction is never refused because the two tables
disagree about the size. -/
theorem Reached.commit_names_uploaded (reached : Reached tm placements limit w) {k i : Nat}
    {a : Refine.Upload.State} (hk : w.core.sessions[k]? = some a) (hi : w.held[k]? = some i)
    (live : a.up.phase.terminal = false) (claim at_ now : Nat) :
    Refine.Quota.statements w.core.quota (.commit i a.children [a.placement] now) =
      (Refine.Upload.statements a (.step (.finish claim at_ false) now)).take 1 := by
  obtain ⟨r, found, digest, _⟩ := reached.tied.row k i a hk hi
  have charge := reached.charge_is_uploaded hk hi found live
  simp only [Refine.Quota.statements, found, digest, charge]
  rfl

/-! ## An inserting finish -/

/-- A statement about each of two statements holds of every member of the
list of the two. -/
theorem both {p : Wire.Event → Prop} {x y : Wire.Event} (first : p x) (second : p y) :
    ∀ z ∈ [x, y], p z := by
  intro z hz
  rcases List.mem_cons.mp hz with rfl | rest
  · exact first
  · rw [List.mem_singleton.mp rest]
    exact second

/-- **An inserting finish is accepted** in every reachable state in which
the session's own guard holds, the session holds the claim, the registry is
unlocked, and every child of the manifest is catalogued, active, and on the
session's placement. Afterwards the session is `complete` and owns no claim,
and its reservation is committed for its digest at the bytes it uploaded. -/
theorem finish_accepted (reached : Reached tm placements limit w) {k : Nat}
    {a : Refine.Upload.State} (hk : w.core.sessions[k]? = some a) {claim at_ : Nat}
    (ok : Oci.Upload.Allowed a.up (.finish claim at_ false)) (owns : a.owns = true)
    (unlocked : w.core.wire.reg.unlocked = true)
    (kids : ∀ c ∈ a.children, ∃ child, w.core.wire.reg.blobs c = some child ∧
      child.lifecycle = .active ∧ a.placement ∈ child.placed)
    (now : Nat) :
    ∃ (w' : World) (b : Refine.Upload.State) (i : Nat) (res : Reservation),
      exec tm w (.session k (.finish claim at_ false) now) = some w' ∧ w'.held = w.held ∧
      w'.core.sessions[k]? = some b ∧ b.up.phase = .complete ∧ b.owns = false ∧
      w.held[k]? = some i ∧ w'.core.quota.ledger.rows[i]? = some res ∧
      res.phase = .committed ∧ res.digest = a.digest ∧ res.bytes = a.up.uploaded := by
  have good := reached.good
  have tied := reached.tied
  have sole := reached.sole
  -- The session, its reservation, and the statements.
  have mem : a ∈ w.core.sessions := List.mem_iff_getElem?.mpr ⟨k, hk⟩
  obtain ⟨shared, agree⟩ := good.sessions a mem
  have allowed : Oci.Upload.guard a.up (.finish claim at_ false) = true := ok
  have completing : a.up.phase = .completing := by
    simp only [Oci.Upload.guard, Bool.and_eq_true, beq_iff_eq] at allowed
    exact allowed.1.1.1
  have written : a.up.canonical = true := by
    simp only [Oci.Upload.guard, Bool.and_eq_true] at allowed
    exact allowed.2
  have live : a.up.phase.terminal = false := by rw [completing]; rfl
  have open_ := reached.live_not_committed hk (.inl live)
  obtain ⟨i, hi⟩ : ∃ i, w.held[k]? = some i := by
    have lt : k < w.held.length := by
      rw [tied.lens]
      exact (List.getElem?_eq_some_iff.mp hk).1
    exact ⟨w.held[k], List.getElem?_eq_getElem lt⟩
  obtain ⟨r, found, digest, pending, _⟩ := tied.row k i a hk hi
  have charge := reached.charge_is_uploaded hk hi found live
  have lt : i < w.core.quota.ledger.rows.length := (List.getElem?_eq_some_iff.mp found).1
  let x1 : Wire.Event := .gc (.catalog a.digest a.children [a.placement] a.up.uploaded now)
  let x2 : Wire.Event := .gc (.dropRoot .upload a.id a.digest now)
  let v : Wire.State := Wire.apply (Wire.apply w.core.wire x1) x2
  -- The registry allows both statements.
  obtain ⟨wrote, version, hc, wroteHere⟩ := agree.wrote owns written
  have hc' : w.core.wire.reg.claims a.digest = some wrote := shared ▸ hc
  have first : Wire.Allowed w.core.wire x1 := by
    have materialized : ([a.placement].all fun p => wrote.any fun w => w.1 == p) = true := by
      simp only [List.all_cons, List.all_nil, Bool.and_true, List.any_eq_true, beq_iff_eq]
      exact ⟨_, wroteHere, rfl⟩
    simp only [x1, Wire.Allowed, Wire.guard, Oci.guard, Wire.direct, Bool.and_true, unlocked,
      hc', materialized, Bool.true_and]
    refine Bool.and_eq_true_iff.mpr ⟨List.all_eq_true.mpr fun c hcm => ?_, rfl⟩
    obtain ⟨child, hb, active, placed⟩ := kids c hcm
    simp [hb, active, placed]
  have rootThere : a.root ∈ w.core.wire.reg.roots := shared ▸ agree.root live
  have second : Wire.Allowed (Wire.apply w.core.wire x1) x2 := by
    simp only [x1, x2, Wire.Allowed, Wire.guard, Oci.guard, Wire.direct, Bool.and_true]
    exact List.contains_iff_mem.mpr rootThere
  have ranRest : Wire.run (Wire.apply w.core.wire x1) [x2] = some v :=
    Refine.Upload.run_cons.mpr ⟨second, Refine.Upload.run_nil.mpr rfl⟩
  have ranCore : Wire.run w.core.wire [x1, x2] = some v :=
    Refine.Upload.run_cons.mpr ⟨first, ranRest⟩
  have ran : Wire.run a.wire [x1, x2] = some v := shared.symm ▸ ranCore
  -- The session's own step.
  let b : Refine.Upload.State :=
    { a with
      wire := v, owns := false
      up := Oci.Upload.apply tm.upload a.up (.finish claim at_ false) }
  have stepped : Refine.Upload.next tm.upload a (.step (.finish claim at_ false) now) =
      some b := by
    have emits : Refine.Upload.emit a now (.finish claim at_ false) = [x1, x2] := rfl
    simp only [Refine.Upload.next, allowed, Refine.Upload.extra, owns, Bool.and_self, ite_true,
      emits, ran, Option.map_some]
    rfl
  have acted : (sessionActor tm.upload (.step (.finish claim at_ false) now)).run a =
      some ([x1, x2], b) := by
    show (Refine.Upload.next tm.upload a (.step (.finish claim at_ false) now)).map _ = _
    rw [stepped]
    rfl
  -- The other sessions observe.
  obtain ⟨pre, post, eq, len⟩ := split_at hk
  have other : ∀ c ∈ pre ++ post, c.wire = w.core.wire ∧
      ∀ x ∈ [x1, x2], (Frame.Upload.observer tm.upload).outside c x := by
    intro c hc
    obtain ⟨j, ne, hj⟩ := others (a := a) hc
    rw [← eq] at hj
    rw [len] at ne
    have memC : c ∈ w.core.sessions := List.mem_iff_getElem?.mpr ⟨j, hj⟩
    refine ⟨(good.sessions c memC).1, both ?_ ?_⟩
    · refine Frame.Upload.outside_catalog _ c _ _ _ _ _ ?_
      cases cOwns : c.owns with
      | false => exact .inl rfl
      | true =>
        right
        intro same
        exact ne (sole j k c a hj hk cOwns owns same.symm)
    · exact Frame.Upload.outside_dropRoot _ c _ _ _ _
        (.inr (.inl fun same => ne (tied.ids j k c a hj hk same.symm)))
  have sessions := each_at_split (sessionWatcher tm.upload) (Frame.Upload.observer tm.upload)
    (sessionWatcher_complete _) (k := k) ranCore acted post
    (fun c hc => (other c (List.mem_append_right _ hc)).1)
    (fun c hc => (other c (List.mem_append_right _ hc)).2) pre 0
    (by rw [Nat.zero_add]; exact len)
    (fun c hc => (other c (List.mem_append_left _ hc)).1)
    (fun c hc => (other c (List.mem_append_left _ hc)).2)
  rw [← eq] at sessions
  -- The ledger commits the reservation on the same `catalog` and observes the rest.
  have noRow : w.core.wire.reg.blobs a.digest = none :=
    good.inv.store.claim_fresh _ wrote hc'
  let r1 : Reservation := { r with bytes := r.charge + 0, phase := .reserved }
  let q1 : Oci.Quota.State := Oci.Quota.apply w.core.quota.ledger (.reserve i 0)
  have q1rows : q1.rows = w.core.quota.ledger.rows.set i r1 := by
    simp only [q1, Oci.Quota.apply, found]
    rfl
  have g1 : Oci.Quota.guard w.core.quota.ledger (.reserve i 0) = true := by
    have bounded := good.quota.2.1.bounded
    rcases pending live with phase | phase <;>
      simp [Oci.Quota.guard, Oci.Quota.rowIs, found, phase, bounded]
  have uncharged : Oci.Quota.uncharged q1 a.digest = true := by
    unfold Oci.Quota.uncharged
    rw [q1rows]
    refine List.all_eq_true.mpr fun x hx => ?_
    rcases List.mem_or_eq_of_mem_set hx with old | rfl
    · cases cx : (x.phase == .committed && x.digest == a.digest) with
      | false => rfl
      | true =>
        simp only [Bool.and_eq_true, beq_iff_eq] at cx
        obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp old
        obtain ⟨row, hb, _⟩ := good.quota.2.2.charged j x hj cx.1
        rw [good.quota.1, cx.2, noRow] at hb
        cases hb
    · rfl
  have g2 : Oci.Quota.guard (Oci.Quota.apply w.core.quota.ledger (.reserve i 0)) (.commit i) =
      true := by
    show Oci.Quota.guard q1 (.commit i) = true
    have at_i : q1.rows[i]? = some r1 := by rw [q1rows, List.getElem?_set_self lt]
    have same : r1.digest = a.digest := digest
    simp only [Oci.Quota.guard, Oci.Quota.rowIs, at_i, same, uncharged, Bool.and_true]
    rfl
  have g3 : Wire.guard w.core.wire
      (.gc (.catalog a.digest a.children [a.placement] a.up.uploaded now)) = true := first
  let q' : Refine.Quota.State :=
    { wire := Wire.apply w.core.wire x1, ledger := Oci.Quota.apply q1 (.commit i) }
  have own : (ledgerActor (.commit i a.children [a.placement] now)).run w.core.quota =
      some ([x1], q') := by
    show (Refine.Quota.next w.core.quota (.commit i a.children [a.placement] now)).map _ = _
    simp only [Refine.Quota.next, found, g1, g2, g3, Bool.and_self, ite_true, Option.map_some,
      Refine.Quota.statements, digest, charge, good.quota.1]
    rfl
  have ledger : ledgerWatcher.part (some (ledgerActor (.commit i a.children [a.placement] now)))
      [x1, x2] w.core.quota = some (Frame.Quota.observer.afters [x2] q') := by
    have rest := all_of ledgerWatcher Frame.Quota.observer ledgerWatcher_complete [x2] q' v
      ranRest (fun x hx => by
        rw [List.mem_singleton.mp hx]
        exact Frame.Quota.outside_dropRoot q' _ _ _ _)
    simp only [Watcher.part, own]
    split
    · exact rest
    · next differs => exact absurd rfl differs
  -- The tag tables, the deletion, the builds, the plans, and the jobs observe.
  have tags := all_of tagWatcher Frame.Manifest.observer tagWatcher_complete [x1, x2]
    w.core.tags v (show Wire.run w.core.tags.wire [x1, x2] = some v from good.tags.1 ▸ ranCore)
    (both (Frame.Manifest.outside_catalog _ _ _ _ _ _)
      (Frame.Manifest.outside_dropRoot _ _ _ _ _ rfl))
  have purge := all_of purgeWatcher Frame.Purge.observer purgeWatcher_complete [x1, x2]
    w.core.purge v
    (show Wire.run w.core.purge.wire [x1, x2] = some v from good.purge.1 ▸ ranCore)
    (both
      (Frame.Purge.outside_live _ open_ x1 (by intro op h; simp [x1] at h)
        (by intro op h; simp [x1] at h))
      (Frame.Purge.outside_live _ open_ x2 (by intro op h; simp [x2] at h)
        (by intro op h; simp [x2] at h)))
  have builds := each_off buildWatcher Frame.Inventory.observer buildWatcher_complete
    (who := none) ranCore 0 w.core.builds (fun _ _ => rfl)
    (fun c hc => (good.builds c hc).1) (fun _ _ _ _ => trivial)
  have repairs := each_off repairWatcher Frame.Repair.observer repairWatcher_complete
    (who := none) ranCore 0 w.core.repairs (fun _ _ => rfl)
    (fun c hc => (good.repairs c hc).1) (fun _ _ _ _ => trivial)
  have jobs := each_off (jobWatcher tm.job) (Frame.Actions.observer tm.job)
    (jobWatcher_complete _) (who := none) ranCore 0 w.core.jobs (fun _ _ => rfl)
    (fun c hc => (good.jobs c hc).1) fun c _ =>
      both (Frame.Actions.outside_catalog _ c _ _ _ _ _)
        (Frame.Actions.outside_dropRoot _ c _ _ _ _)
  -- The transaction.
  have turned := turn_some (tm := tm) (c := w.core) (xs := [x1, x2])
    (cast :=
      { session := some (k, sessionActor tm.upload (.step (.finish claim at_ false) now))
        ledger := some (ledgerActor (.commit i a.children [a.placement] now)) })
    ranCore sessions tags ledger purge builds repairs jobs
  obtain ⟨core, turned', placed⟩ : ∃ c,
      turn tm w.core [x1, x2]
          { session := some (k, sessionActor tm.upload (.step (.finish claim at_ false) now))
            ledger := some (ledgerActor (.commit i a.children [a.placement] now)) } = some c ∧
        c.sessions = pre.map ((Frame.Upload.observer tm.upload).afters [x1, x2]) ++
          b :: post.map ((Frame.Upload.observer tm.upload).afters [x1, x2]) :=
    ⟨_, turned, rfl⟩
  -- What the ledger holds afterwards.
  obtain ⟨qk, steppedQ, afterQ⟩ := ledger_acted (turn_parts turned').2.1
  obtain ⟨r0, hr0, rowsQ⟩ := next_commit steppedQ
  rw [found] at hr0
  cases hr0
  refine ⟨{ w with core := core }, b, i, { r with bytes := r.charge + 0, phase := .committed },
    ?_, rfl, ?_, rfl, rfl, hi, ?_, rfl, digest, ?_⟩
  · simp only [exec, hk, hi]
    exact congrArg (Option.map _) turned'
  · show core.sessions[k]? = some b
    rw [placed, List.getElem?_append_right (by simp [len])]
    simp [len]
  · show core.quota.ledger.rows[i]? = _
    rw [afterQ, rowsQ, List.getElem?_set_self lt]
  · show r.charge + 0 = a.up.uploaded
    rw [Nat.add_zero, charge]

/-- **An accepted inserting finish found the registry unlocked and every
child present.** The two registry conditions of `finish_accepted` are
necessary: a finish while a run holds the lock or a deletion holds the fence
is refused, and so is a finish of a manifest one of whose children is not
catalogued, not active, or not on the session's placement. -/
theorem finish_requires {w' : World} {k claim at_ now : Nat} {a : Refine.Upload.State}
    (hk : w.core.sessions[k]? = some a)
    (done : exec tm w (.session k (.finish claim at_ false) now) = some w') :
    w.core.wire.reg.unlocked = true ∧
      ∀ c ∈ a.children, ∃ child, w.core.wire.reg.blobs c = some child ∧
        child.lifecycle = .active ∧ a.placement ∈ child.placed := by
  simp only [exec, hk] at done
  split at done
  case h_2 => cases done
  next a' i ha hi =>
  cases ha
  obtain ⟨c, ran, _⟩ := Option.map_eq_some_iff.mp done
  obtain ⟨xs, committed, _⟩ := turn_step ran
  have statements : Refine.Upload.statements a (.step (.finish claim at_ false) now) =
      [.gc (.catalog a.digest a.children [a.placement] a.up.uploaded now),
        .gc (.dropRoot .upload a.id a.digest now)] := rfl
  have first : Wire.run w.core.wire
      [.gc (.catalog a.digest a.children [a.placement] a.up.uploaded now),
        .gc (.dropRoot .upload a.id a.digest now)] = some c.wire := by
    rw [← statements]
    simp only [turn] at ran
    split at ran
    · next wire _ _ _ _ _ _ _ hw _ _ _ _ _ _ _ =>
      cases ran
      exact hw
    · cases ran
  have allowed := (Refine.Upload.run_cons.mp first).1
  simp only [Wire.Allowed, Wire.guard, Bool.and_eq_true] at allowed
  have guarded := allowed.1
  obtain ⟨_, _, _, _, present⟩ := guard_catalog guarded
  refine ⟨?_, fun c hc => ?_⟩
  · simp only [Oci.guard, Bool.and_eq_true] at guarded
    exact guarded.1
  · obtain ⟨child, hb, active, placed⟩ := present c hc
    exact ⟨child, hb, active, placed a.placement (List.mem_singleton.mpr rfl)⟩

/-! ## A deduplicated finish -/

/-- **A deduplicated finish is accepted** in every reachable state in which
the session's own guard holds and the session does not hold the claim. No
condition of the registry can refuse it. Afterwards the session is
`complete` and its reservation is released, so the organization is charged
for the blob once, by the session that inserted it. -/
theorem dedup_finish_accepted (reached : Reached tm placements limit w) {k : Nat}
    {a : Refine.Upload.State} (hk : w.core.sessions[k]? = some a) {claim at_ : Nat}
    (ok : Oci.Upload.Allowed a.up (.finish claim at_ true)) (unowned : a.owns = false)
    (now : Nat) :
    ∃ (w' : World) (b : Refine.Upload.State) (i : Nat) (res : Reservation),
      exec tm w (.session k (.finish claim at_ true) now) = some w' ∧ w'.held = w.held ∧
      w'.core.sessions[k]? = some b ∧ b.up.phase = .complete ∧ b.owns = false ∧
      w.held[k]? = some i ∧ w'.core.quota.ledger.rows[i]? = some res ∧
      res.phase = .released := by
  have good := reached.good
  have tied := reached.tied
  have mem : a ∈ w.core.sessions := List.mem_iff_getElem?.mpr ⟨k, hk⟩
  obtain ⟨shared, agree⟩ := good.sessions a mem
  have allowed : Oci.Upload.guard a.up (.finish claim at_ true) = true := ok
  have completing : a.up.phase = .completing := by
    simp only [Oci.Upload.guard, Bool.and_eq_true, beq_iff_eq] at allowed
    exact allowed.1.1.1
  have live : a.up.phase.terminal = false := by rw [completing]; rfl
  have open_ := reached.live_not_committed hk (.inl live)
  have linked : (a.reg.blobs a.digest).isSome = true := agree.dedup completing unowned
  obtain ⟨i, hi⟩ : ∃ i, w.held[k]? = some i := by
    have lt : k < w.held.length := by
      rw [tied.lens]
      exact (List.getElem?_eq_some_iff.mp hk).1
    exact ⟨w.held[k], List.getElem?_eq_getElem lt⟩
  obtain ⟨r, found, _, pending, _⟩ := tied.row k i a hk hi
  have lt : i < w.core.quota.ledger.rows.length := (List.getElem?_eq_some_iff.mp found).1
  let xs := Refine.Upload.closing a now
  obtain ⟨v, ran⟩ := Refine.Upload.closing_runs agree live now
  have ranCore : Wire.run w.core.wire xs = some v := shared ▸ ran
  have notOwned : ∀ {x : Wire.Event}, x ∈ xs → x = .gc (.dropRoot .upload a.id a.digest now) := by
    intro x hx
    rcases mem_closing hx with ⟨owns, _⟩ | is
    · rw [unowned] at owns
      cases owns
    · exact is
  -- The session's own step.
  let b : Refine.Upload.State :=
    { a with
      wire := v, owns := false
      up := Oci.Upload.apply tm.upload a.up (.finish claim at_ true) }
  have stepped : Refine.Upload.next tm.upload a (.step (.finish claim at_ true) now) =
      some b := by
    have emits : Refine.Upload.emit a now (.finish claim at_ true) =
        Refine.Upload.closing a now := rfl
    simp only [Refine.Upload.next, allowed, Refine.Upload.extra, linked, Bool.and_self, ite_true,
      emits, ran, Option.map_some]
    rfl
  have acted : (sessionActor tm.upload (.step (.finish claim at_ true) now)).run a =
      some (xs, b) := by
    show (Refine.Upload.next tm.upload a (.step (.finish claim at_ true) now)).map _ = _
    rw [stepped]
    rfl
  -- The other sessions observe.
  obtain ⟨pre, post, eq, len⟩ := split_at hk
  have other : ∀ c ∈ pre ++ post, c.wire = w.core.wire ∧
      ∀ x ∈ xs, (Frame.Upload.observer tm.upload).outside c x := by
    intro c hc
    obtain ⟨j, ne, hj⟩ := others (a := a) hc
    rw [← eq] at hj
    rw [len] at ne
    have memC : c ∈ w.core.sessions := List.mem_iff_getElem?.mpr ⟨j, hj⟩
    refine ⟨(good.sessions c memC).1, fun x hx => ?_⟩
    rw [notOwned hx]
    exact Frame.Upload.outside_dropRoot _ c _ _ _ _
      (.inr (.inl fun same => ne (tied.ids j k c a hj hk same.symm)))
  have sessions := each_at_split (sessionWatcher tm.upload) (Frame.Upload.observer tm.upload)
    (sessionWatcher_complete _) (k := k) ranCore acted post
    (fun c hc => (other c (List.mem_append_right _ hc)).1)
    (fun c hc => (other c (List.mem_append_right _ hc)).2) pre 0
    (by rw [Nat.zero_add]; exact len)
    (fun c hc => (other c (List.mem_append_left _ hc)).1)
    (fun c hc => (other c (List.mem_append_left _ hc)).2)
  rw [← eq] at sessions
  -- The ledger releases the reservation and observes.
  have releasable : Oci.Quota.guard w.core.quota.ledger (.release i) = true := by
    rcases pending live with phase | phase <;>
      simp [Oci.Quota.guard, Oci.Quota.rowIs, found, phase]
  let q : Refine.Quota.State :=
    { w.core.quota with ledger := Oci.Quota.apply w.core.quota.ledger (.release i) }
  have ledger : ledgerWatcher.part (some (ledgerActor (.release i))) xs w.core.quota =
      some (Frame.Quota.observer.afters xs q) := by
    have own : (ledgerActor (.release i)).run w.core.quota = some ([], q) := by
      show (Refine.Quota.next w.core.quota (.release i)).map _ = _
      simp only [Refine.Quota.next, releasable, ite_true, Option.map_some]
      rfl
    simp only [Watcher.part, own, List.length_nil, List.take_zero, ite_true, List.drop_zero]
    refine all_of ledgerWatcher Frame.Quota.observer ledgerWatcher_complete xs q v
      (show Wire.run w.core.quota.wire xs = some v from good.quota.1 ▸ ranCore) fun x hx => ?_
    rw [notOwned hx]
    exact Frame.Quota.outside_dropRoot q _ _ _ _
  -- The tag tables, the deletion, the builds, the plans, and the jobs observe.
  have tags := all_of tagWatcher Frame.Manifest.observer tagWatcher_complete xs w.core.tags v
    (show Wire.run w.core.tags.wire xs = some v from good.tags.1 ▸ ranCore) fun x hx => by
      rw [notOwned hx]
      exact Frame.Manifest.outside_dropRoot _ _ _ _ _ rfl
  have purge := all_of purgeWatcher Frame.Purge.observer purgeWatcher_complete xs w.core.purge v
    (show Wire.run w.core.purge.wire xs = some v from good.purge.1 ▸ ranCore) fun x hx => by
      rw [notOwned hx]
      exact Frame.Purge.outside_live _ open_ _ (by intro op h; cases h) (by intro op h; cases h)
  have builds := each_off buildWatcher Frame.Inventory.observer buildWatcher_complete
    (who := none) ranCore 0 w.core.builds (fun _ _ => rfl)
    (fun c hc => (good.builds c hc).1) (fun _ _ _ _ => trivial)
  have repairs := each_off repairWatcher Frame.Repair.observer repairWatcher_complete
    (who := none) ranCore 0 w.core.repairs (fun _ _ => rfl)
    (fun c hc => (good.repairs c hc).1) (fun _ _ _ _ => trivial)
  have jobs := each_off (jobWatcher tm.job) (Frame.Actions.observer tm.job)
    (jobWatcher_complete _) (who := none) ranCore 0 w.core.jobs (fun _ _ => rfl)
    (fun c hc => (good.jobs c hc).1) fun c _ x hx => by
      rw [notOwned hx]
      exact Frame.Actions.outside_dropRoot _ c _ _ _ _
  -- The transaction.
  have turned := turn_some (tm := tm) (c := w.core) (xs := xs)
    (cast :=
      { session := some (k, sessionActor tm.upload (.step (.finish claim at_ true) now))
        ledger := some (ledgerActor (.release i)) })
    ranCore sessions tags ledger purge builds repairs jobs
  obtain ⟨core, turned', placed⟩ : ∃ c,
      turn tm w.core xs
          { session := some (k, sessionActor tm.upload (.step (.finish claim at_ true) now))
            ledger := some (ledgerActor (.release i)) } = some c ∧
        c.sessions = pre.map ((Frame.Upload.observer tm.upload).afters xs) ++
          b :: post.map ((Frame.Upload.observer tm.upload).afters xs) :=
    ⟨_, turned, rfl⟩
  obtain ⟨qk, steppedQ, afterQ⟩ := ledger_acted (turn_parts turned').2.1
  obtain ⟨r0, hr0, rowsQ⟩ := next_release steppedQ
  rw [found] at hr0
  cases hr0
  refine ⟨{ w with core := core }, b, i, { r with phase := .released }, ?_, rfl, ?_, rfl, rfl, hi,
    ?_, rfl⟩
  · simp only [exec, hk, hi]
    exact congrArg (Option.map _) turned'
  · show core.sessions[k]? = some b
    rw [placed, List.getElem?_append_right (by simp [len])]
    simp [len]
  · show core.quota.ledger.rows[i]? = _
    rw [afterQ, rowsQ, List.getElem?_set_self lt]

/-! ## The exit -/

/-- **A completing session whose canonical object is written completes in
one transaction.** A session that does not hold the claim links to the
existing row, whatever the registry is doing. A session that holds the claim
inserts the row, which needs the registry unlocked and the manifest's
children present; the holder finishes at its own reading once its work is
done, naming its current claim number. -/
theorem completing_session_can_finish (reached : Reached tm placements limit w) {k : Nat}
    {a : Refine.Upload.State} (hk : w.core.sessions[k]? = some a)
    (completing : a.up.phase = .completing) (written : a.up.canonical = true)
    (registry : a.owns = true → w.core.wire.reg.unlocked = true ∧
      ∀ c ∈ a.children, ∃ child, w.core.wire.reg.blobs c = some child ∧
        child.lifecycle = .active ∧ a.placement ∈ child.placed) :
    CanReach (Run tm)
      (fun w' => ∃ b, w'.core.sessions[k]? = some b ∧ b.up.phase = .complete ∧
        b.owns = false) w := by
  have ok : ∀ deduplicated,
      Oci.Upload.Allowed a.up (.finish a.up.claim a.up.readyAt deduplicated) := by
    intro deduplicated
    simp [Oci.Upload.Allowed, Oci.Upload.guard, completing, written]
  cases owns : a.owns with
  | true =>
    obtain ⟨unlocked, kids⟩ := registry owns
    obtain ⟨w', b, _, _, done, _, hb, complete, free, _⟩ :=
      finish_accepted reached hk (ok false) owns unlocked kids a.up.readyAt
    exact CanReach.after ⟨_, done⟩ (CanReach.now ⟨b, hb, complete, free⟩)
  | false =>
    obtain ⟨w', b, _, _, done, _, hb, complete, free, _⟩ :=
      dedup_finish_accepted reached hk (ok true) owns a.up.readyAt
    exact CanReach.after ⟨_, done⟩ (CanReach.now ⟨b, hb, complete, free⟩)

end Hub.Oci.Registry
