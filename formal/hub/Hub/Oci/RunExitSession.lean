import Hub.Oci.RunTied
import Hub.Oci.RunLedger
import Hub.Oci.RunFrame
import Hub.Oci.RunFence

/-!
# The composite run: every upload session can end

`Hub.Oci.Refine.Upload.can_terminate` says a session joined to the registry
can always end, when every other party is an arbitrary registry step. This
module proves it of the composite run from the empty registry
(`Hub.Oci.Registry.Run`), where the other parties are the real mechanisms
and each must observe the statements that end the session.

## The transaction

A session that has not ended is failed at its own expiry reading. That is
one transaction (`Label.session k (.fail expires) expires`):

* the session moves to `failed` and gives up the claim if it owns it;
* the registry statements are `releaseClaim` (only if the session owns the
  claim) and `dropRoot` of the session's upload root;
* the ledger releases the session's reservation;
* every other mechanism observes the two statements.

`session_can_end` shows this transaction is never refused, in any state
reachable from the empty registry, with one exception stated below.

## Who must observe, and why each can

* **Another session** refuses to observe the removal of its own root and the
  release of a claim it owns. Its root is a different root because session
  ids are distinct (`Tied.ids`). Its claim is a different claim because at
  most one session owns the claim on a digest: `Sole`, proved here for every
  reachable state. (A session takes the claim with the registry's `claim`
  statement, which is refused while any claim on the digest exists.)
* **The ledger** takes part: it releases the reservation, which is `pending`
  or `reserved` because the session has not ended (`Tied.row`).
* **The tag tables, the builds, the repair plans, and the action jobs**
  observe both statements unconditionally.
* **The deletion operation** observes them unless it has committed.

## A deletion and a live session

The registry's `fenceTake` compares the collection lock and nothing else,
and the deletion commits on empty listings. If neither looked at upload
sessions, a deletion could commit while a session was open; after that the
operation observes only late provider deletes, and the session's closing
transaction would be refused for ever. The composite therefore takes the
fence only when every session has ended (`Hub.Oci.Registry.settled`), and
`Hub.Oci.Registry.Reached.live_not_committed` shows a reachable world with a
live session is not a deleted registry. `fail_accepted` keeps "the deletion
has not committed" as a hypothesis; `session_can_end` and
`claim_can_release` discharge it and hold from every reachable world.

## Theorems

* `all_of`, `each_off`, `each_at_split`: a watcher that computes every
  observation (`Watcher.Complete`, in `Hub.Oci.RunFrame`) computes the part
  of every instance outside whose footprint the statements lie.
* `session_all`, `acted_owns`, `next_owns`: what a transaction does to a
  session's ownership of the claim.
* `Sole.step`, `Sole.append`, `turn_sole`, `exec_sole`, `Reached.sole`: at
  most one session owns the claim on a digest.
* `mem_closing`, `split_at`, `others`: bookkeeping.
* `fail_accepted`: the failing transaction is accepted, and what it leaves.
* `session_can_end`: every session that has not ended can end.
* `claim_can_release`: every claim a session owns can be released.
-/

namespace Hub.Oci.Registry

open Hub.Oci
open Hub.Oci.Frame (Observer)
open Hub.Oci.Quota (Reservation)

/-! ## Computing the part of an observer -/

section Bridge

variable {σ : Type} {m : Machine σ}

/-- **A complete watcher observes a transaction outside the footprint.** -/
theorem all_of (w : Watcher σ m) (o : Observer m) (full : w.Complete) :
    ∀ (xs : List Wire.Event) (a : σ) (v : Wire.State), Wire.run (m.wire a) xs = some v →
      (∀ x ∈ xs, o.outside a x) → w.all xs a = some (o.afters xs a)
  | [], _, _, _, _ => rfl
  | x :: rest, a, v, ran, out => by
    simp only [Wire.run] at ran
    split at ran
    · next ok =>
      have here := out x List.mem_cons_self
      have seen := full a x _ (o.observes a x ok here)
      rw [← o.wire_after ok here] at ran
      have more := all_of w o full rest (o.after a x) v ran
        (fun y hy => o.stable a x y (out y (List.mem_cons_of_mem _ hy)))
      simp only [Watcher.all, seen]
      exact more
    · cases ran

/-- The parts of a list of instances none of which is the transaction's
actor: each observes. -/
theorem each_off (w : Watcher σ m) (o : Observer m) (full : w.Complete)
    {who : Option (Nat × Actor σ m)} {xs : List Wire.Event} {v v' : Wire.State}
    (ran : Wire.run v xs = some v') :
    ∀ (n : Nat) (as : List σ), (∀ j, n ≤ j → Watcher.pick who j = none) →
      (∀ a ∈ as, m.wire a = v) → (∀ a ∈ as, ∀ x ∈ xs, o.outside a x) →
      w.each who xs n as = some (as.map (o.afters xs))
  | _, [], _, _, _ => rfl
  | n, a :: rest, off, shared, out => by
    have first : w.part (Watcher.pick who n) xs a = some (o.afters xs a) := by
      rw [off n (Nat.le_refl n)]
      exact all_of w o full xs a v' (by rw [shared a List.mem_cons_self]; exact ran)
        (out a List.mem_cons_self)
    have more := each_off w o full ran (n + 1) rest (fun j hj => off j (by omega))
      (fun b hb => shared b (List.mem_cons_of_mem _ hb))
      (fun b hb => out b (List.mem_cons_of_mem _ hb))
    simp only [Watcher.each, first, more, List.map_cons]

/-- The parts of a list of instances one of which runs the transaction: it
runs its actor, whose statements are the whole transaction, and the others
observe. -/
theorem each_at_split (w : Watcher σ m) (o : Observer m) (full : w.Complete) {k : Nat}
    {act : Actor σ m} {xs : List Wire.Event} {v v' : Wire.State}
    (ran : Wire.run v xs = some v') {a b : σ} (acted : act.run a = some (xs, b))
    (post : List σ) (sharedPost : ∀ c ∈ post, m.wire c = v)
    (outPost : ∀ c ∈ post, ∀ x ∈ xs, o.outside c x) :
    ∀ (pre : List σ) (n : Nat), n + pre.length = k → (∀ c ∈ pre, m.wire c = v) →
      (∀ c ∈ pre, ∀ x ∈ xs, o.outside c x) →
      w.each (some (k, act)) xs n (pre ++ a :: post) =
        some (pre.map (o.afters xs) ++ b :: post.map (o.afters xs))
  | [], n, at_, _, _ => by
    have here : n = k := by simpa using at_
    subst here
    have first : w.part (Watcher.pick (some (n, act)) n) xs a = some b := by
      simp only [Watcher.pick, ite_true, Watcher.part, acted, List.take_length,
        List.drop_length, Watcher.all]
    have more := each_off w o full (who := some (n, act)) ran (n + 1) post
      (fun j hj => by
        have ne : ¬ n = j := by omega
        simp only [Watcher.pick, ne, ite_false])
      sharedPost outPost
    simp only [List.nil_append, Watcher.each, first, more, List.map_nil]
  | p :: pre, n, at_, shared, out => by
    have ne : ¬ k = n := by
      simp only [List.length_cons] at at_
      omega
    have first : w.part (Watcher.pick (some (k, act)) n) xs p = some (o.afters xs p) := by
      simp only [Watcher.pick, ne, ite_false]
      exact all_of w o full xs p v' (by rw [shared p List.mem_cons_self]; exact ran)
        (out p List.mem_cons_self)
    have more := each_at_split w o full (k := k) ran acted post sharedPost outPost pre (n + 1)
      (by simp only [List.length_cons] at at_; omega)
      (fun c hc => shared c (List.mem_cons_of_mem _ hc))
      (fun c hc => out c (List.mem_cons_of_mem _ hc))
    simp only [List.cons_append, Watcher.each, first, more, List.map_cons]

end Bridge

variable {tm : Timing} {w w' : World}

/-! ## One owner per claim -/

/-- At most one session owns the claim on a digest. -/
def Sole (c : State) : Prop :=
  ∀ (j k : Nat) (a b : Refine.Upload.State), c.sessions[j]? = some a → c.sessions[k]? = some b →
    a.owns = true → b.owns = true → a.digest = b.digest → j = k

/-- Observing changes neither whether a session owns the claim nor its
digest. -/
theorem session_all (tu : Oci.Upload.Timing) :
    ∀ (xs : List Wire.Event) (a b : Refine.Upload.State),
      (sessionWatcher tu).all xs a = some b → b.owns = a.owns ∧ b.digest = a.digest
  | [], a, b, done => by
    cases done
    exact ⟨rfl, rfl⟩
  | x :: rest, a, b, done => by
    simp only [Watcher.all] at done
    split at done
    · next k first =>
      have one : k.owns = a.owns ∧ k.digest = a.digest := by
        have first' : Refine.Upload.next tu a (.wire x) = some k := first
        simp only [Refine.Upload.next] at first'
        split at first'
        · cases first'
          exact ⟨rfl, rfl⟩
        · cases first'
      obtain ⟨owns, digest⟩ := session_all tu rest k b done
      exact ⟨owns.trans one.1, digest.trans one.2⟩
    · cases done

/-- A session with a step of its own ends owning the claim exactly when
that step leaves it owning it. -/
theorem acted_owns {tu : Oci.Upload.Timing} {ev : Refine.Upload.Event} {xs : List Wire.Event}
    {a b : Refine.Upload.State}
    (done : (sessionWatcher tu).part (some (sessionActor tu ev)) xs a = some b) :
    ∃ k, Refine.Upload.next tu a ev = some k ∧ b.owns = k.owns ∧ b.digest = k.digest := by
  simp only [Watcher.part] at done
  split at done
  · next mine k ran =>
    split at done
    · exact ⟨k, sessionActor_run ran, session_all tu _ k b done⟩
    · cases done
  · cases done

/-- A step keeps the session's digest, and leaves it owning the claim only
if it owned it before or no claim on the digest existed. -/
theorem next_owns {tu : Oci.Upload.Timing} {ev : Refine.Upload.Event}
    {a k : Refine.Upload.State} (done : Refine.Upload.next tu a ev = some k) :
    k.digest = a.digest ∧
      (k.owns = true → a.owns = true ∨ (a.wire.reg.claims a.digest).isNone = true) := by
  cases ev with
  | wire x =>
    simp only [Refine.Upload.next] at done
    split at done
    · cases done
      exact ⟨rfl, .inl⟩
    · cases done
  | send =>
    simp only [Refine.Upload.next] at done
    split at done
    · cases done
      exact ⟨rfl, .inl⟩
    · cases done
  | step e now =>
    simp only [Refine.Upload.next] at done
    split at done
    case isFalse => cases done
    obtain ⟨v, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    refine ⟨rfl, fun h => ?_⟩
    have h' : Refine.Upload.ownsAfter a e = true := h
    cases e with
    | claim at_ work =>
      right
      have absent : (a.wire.reg.blobs a.digest).isSome = false := by
        simpa [Refine.Upload.ownsAfter, Refine.Upload.State.reg] using h'
      simp only [Refine.Upload.emit, Refine.Upload.State.reg, absent, Bool.false_eq_true,
        ite_false] at ran
      have allowed := (Refine.Upload.run_cons.mp ran).1
      simp only [Wire.Allowed, Wire.guard, Oci.guard, Bool.and_eq_true] at allowed
      exact allowed.1.1.2
    | finish claim at_ deduplicated => cases h'
    | cancel => cases h'
    | fail at_ => cases h'
    | _ => exact .inl h'

/-- One owner per claim survives a change in which every session keeps its
digest, every session but one keeps its ownership, and that one gains the
claim only when no session owned a claim on its digest. -/
theorem Sole.step {c c' : State} (sole : Sole c) (len : c'.sessions.length = c.sessions.length)
    (k0 : Nat)
    (same : ∀ (j : Nat) (a : Refine.Upload.State), c.sessions[j]? = some a →
      ∃ b, c'.sessions[j]? = some b ∧ b.digest = a.digest ∧ (j ≠ k0 → b.owns = a.owns) ∧
        (b.owns = true → a.owns = true ∨
          ∀ (i : Nat) (a' : Refine.Upload.State), c.sessions[i]? = some a' → a'.owns = true →
            a'.digest ≠ a.digest)) :
    Sole c' := by
  intro j k b1 b2 h1 h2 o1 o2 dig
  obtain ⟨a1, ha1⟩ := back len h1
  obtain ⟨a2, ha2⟩ := back len h2
  obtain ⟨b1', hb1, d1, keep1, gain1⟩ := same j a1 ha1
  obtain ⟨b2', hb2, d2, keep2, gain2⟩ := same k a2 ha2
  rw [h1] at hb1
  rw [h2] at hb2
  cases hb1
  cases hb2
  have digest : a1.digest = a2.digest := d1.symm.trans (dig.trans d2)
  by_cases j0 : j = k0
  · by_cases k0' : k = k0
    · exact j0.trans k0'.symm
    · have owns2 : a2.owns = true := (keep2 k0').symm.trans o2
      rcases gain1 o1 with owns1 | fresh
      · exact sole j k a1 a2 ha1 ha2 owns1 owns2 digest
      · exact absurd digest.symm (fresh k a2 ha2 owns2)
  · have owns1 : a1.owns = true := (keep1 j0).symm.trans o1
    rcases gain2 o2 with owns2 | fresh
    · exact sole j k a1 a2 ha1 ha2 owns1 owns2 digest
    · exact absurd digest (fresh j a1 ha1 owns1)

/-- A new session, which owns no claim, keeps one owner per claim. -/
theorem Sole.append {c : State} (sole : Sole c) {new : Refine.Upload.State}
    (free : new.owns = false) : Sole { c with sessions := c.sessions ++ [new] } := by
  intro j k a b ha hb oa ob dig
  by_cases lj : j < c.sessions.length
  · by_cases lk : k < c.sessions.length
    · exact sole j k a b (app_old lj ha) (app_old lk hb) oa ob dig
    · rw [(app_new lk hb).2, free] at ob
      cases ob
  · rw [(app_new lj ha).2, free] at oa
    cases oa

/-- **A turn keeps one owner per claim.** The session that acts, if any,
gains the claim only by the registry's `claim` statement, which is refused
while a claim on the digest exists; and every owner's claim exists. -/
theorem turn_sole {c c' : State} {xs : List Wire.Event} {cast : Cast tm} (good : Good c)
    (sole : Sole c) (done : turn tm c xs cast = some c')
    (who : cast.session = none ∨
      ∃ k ev, cast.session = some (k, sessionActor tm.upload ev)) : Sole c' := by
  obtain ⟨len, each⟩ := turn_sessions done
  rcases who with none_ | ⟨k, ev, acting⟩
  · refine sole.step len 0 fun j a ha => ?_
    obtain ⟨b, hb, _, _, part⟩ := each j a ha
    rw [none_] at part
    obtain ⟨owns, digest⟩ := session_all tm.upload xs a b part
    exact ⟨b, hb, digest, fun _ => owns, fun h => .inl (owns ▸ h)⟩
  · refine sole.step len k fun j a ha => ?_
    obtain ⟨b, hb, _, _, part⟩ := each j a ha
    rw [acting] at part
    by_cases here : k = j
    · simp only [Watcher.pick, here, ite_true] at part
      obtain ⟨k1, stepped, owns, digest⟩ := acted_owns part
      obtain ⟨digest1, gain⟩ := next_owns stepped
      refine ⟨b, hb, digest.trans digest1, fun ne => absurd here.symm ne, fun h => ?_⟩
      rcases gain (owns ▸ h) with had | free
      · exact .inl had
      · right
        intro i a' ha' owned same
        have claimed := ((good.sessions a' (List.mem_iff_getElem?.mpr ⟨i, ha'⟩)).2.claim owned).2
        have shared : a'.wire = a.wire :=
          (good.sessions a' (List.mem_iff_getElem?.mpr ⟨i, ha'⟩)).1.trans
            (good.sessions a (List.mem_iff_getElem?.mpr ⟨j, ha⟩)).1.symm
        have claimed' : (a.wire.reg.claims a.digest).isSome = true := by
          rw [← shared, ← same]
          exact claimed
        rw [Option.isNone_iff_eq_none.mp free] at claimed'
        cases claimed'
    · simp only [Watcher.pick, here, ite_false] at part
      obtain ⟨owns, digest⟩ := session_all tm.upload xs a b part
      exact ⟨b, hb, digest, fun _ => owns, fun h => .inl (owns ▸ h)⟩

/-- **Every transaction keeps one owner per claim.** -/
theorem exec_sole {l : Label} (good : Good w.core) (sole : Sole w.core)
    (done : exec tm w l = some w') : Sole w'.core := by
  have watched : ∀ {xs : List Wire.Event} {cast : Cast tm}, cast.session = none →
      (turn tm w.core xs cast).map (fun c => ({ w with core := c } : World)) = some w' →
      Sole w'.core := by
    intro xs cast none_ h
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp h
    exact turn_sole good sole ran (.inl none_)
  cases l with
  | open_ id digest placement children expires =>
    simp only [exec] at done
    split at done
    case isFalse => cases done
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact (turn_sole good sole ran (.inl rfl)).append rfl
  | session k e now =>
    simp only [exec] at done
    split at done
    · obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
      exact turn_sole good sole ran (.inr ⟨k, _, rfl⟩)
    · cases done
  | send k =>
    simp only [exec] at done
    split at done
    · obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
      exact turn_sole good sole ran (.inr ⟨k, _, rfl⟩)
    · cases done
  | tag e now => exact watched rfl done
  | purge e =>
    simp only [exec] at done
    split at done
    · exact watched rfl done
    · cases done
  | build k e =>
    simp only [exec] at done
    split at done
    · exact watched rfl done
    · cases done
  | planRepair expires actions =>
    simp only [exec] at done
    split at done
    · cases done
      exact sole
    · cases done
  | repair k e =>
    simp only [exec] at done
    split at done
    · exact watched rfl done
    · cases done
  | enqueue r i payload =>
    simp only [exec] at done
    split at done
    · cases done
      exact sole
    · cases done
  | job k wk =>
    simp only [exec] at done
    split at done
    · exact watched rfl done
    · cases done
  | finalize r => exact watched rfl done
  | registry x =>
    obtain ⟨c, ran, rfl⟩ := Option.map_eq_some_iff.mp done
    exact turn_sole good sole ran (.inl rfl)

/-- **At most one session owns the claim on a digest**, in every state
reachable from the empty registry. -/
theorem Reached.sole {placements : List Nat} {limit : Nat}
    (reached : Reached tm placements limit w) : Sole w.core :=
  (Star.invariant (inv := fun u => Good u.core ∧ Sole u.core)
    (fun _ _ h st => let ⟨_, done⟩ := st; ⟨exec_good h.1 done, exec_sole h.1 h.2 done⟩)
    reached
    ⟨Good.initial placements limit, fun j _ a _ ha => by
      simp [World.initial] at ha⟩).2

/-! ## Bookkeeping -/

/-- The statements that end a session: the release of its claim, present
only if it owns the claim, and the removal of its root. -/
theorem mem_closing {a : Refine.Upload.State} {now : Nat} {x : Wire.Event}
    (mem : x ∈ Refine.Upload.closing a now) :
    (a.owns = true ∧ x = .gc (.releaseClaim a.digest)) ∨
      x = .gc (.dropRoot .upload a.id a.digest now) := by
  unfold Refine.Upload.closing at mem
  cases owns : a.owns <;> simp [owns] at mem
  · exact .inr mem
  · rcases mem with first | second
    · exact .inl ⟨rfl, first⟩
    · exact .inr second

/-- A filled position splits a list around it. -/
theorem split_at {α : Type} : ∀ {as : List α} {k : Nat} {a : α}, as[k]? = some a →
    ∃ pre post, as = pre ++ a :: post ∧ pre.length = k
  | [], _, _, h => by simp at h
  | x :: rest, 0, a, h => by
    simp only [List.getElem?_cons_zero, Option.some.injEq] at h
    exact ⟨[], rest, by rw [h]; rfl, rfl⟩
  | x :: rest, k + 1, a, h => by
    obtain ⟨pre, post, eq, len⟩ := split_at (as := rest) (k := k) (a := a) (by simpa using h)
    exact ⟨x :: pre, post, by rw [eq]; rfl, by simp [len]⟩

/-- Every other element of a split list sits at another position. -/
theorem others {α : Type} {pre post : List α} {a c : α} (mem : c ∈ pre ++ post) :
    ∃ j, j ≠ pre.length ∧ (pre ++ a :: post)[j]? = some c := by
  rcases List.mem_append.mp mem with before | after
  · obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp before
    have lt : j < pre.length := (List.getElem?_eq_some_iff.mp hj).1
    exact ⟨j, by omega, by rw [List.getElem?_append_left lt]; exact hj⟩
  · obtain ⟨j, hj⟩ := List.mem_iff_getElem?.mp after
    refine ⟨pre.length + (j + 1), by omega, ?_⟩
    rw [List.getElem?_append_right (by omega)]
    have at_ : pre.length + (j + 1) - pre.length = j + 1 := by omega
    rw [at_, List.getElem?_cons_succ]
    exact hj

/-! ## The exit -/

/-- **Failing a session that has not ended is accepted**, in any state that
satisfies the composite invariants, unless the registry's deletion has
committed. Afterwards the session is `failed` and owns no claim. -/
theorem fail_accepted (good : Good w.core) (tied : Tied w) (sole : Sole w.core) {k : Nat}
    {a : Refine.Upload.State} (hk : w.core.sessions[k]? = some a)
    (live : a.up.phase.terminal = false) (open_ : w.core.purge.loc.phase ≠ .committed) :
    ∃ w' b, exec tm w (.session k (.fail a.up.expires) a.up.expires) = some w' ∧
      w'.held = w.held ∧ w'.core.sessions[k]? = some b ∧ b.up.phase = .failed ∧
      b.owns = false ∧ b.digest = a.digest := by
  -- The session, its reservation, and the statements.
  have mem : a ∈ w.core.sessions := List.mem_iff_getElem?.mpr ⟨k, hk⟩
  obtain ⟨shared, agree⟩ := good.sessions a mem
  obtain ⟨i, hi⟩ : ∃ i, w.held[k]? = some i := by
    have lt : k < w.held.length := by
      rw [tied.lens]
      exact (List.getElem?_eq_some_iff.mp hk).1
    exact ⟨w.held[k], List.getElem?_eq_getElem lt⟩
  obtain ⟨r, found, _, pending, _⟩ := tied.row k i a hk hi
  let now := a.up.expires
  let xs := Refine.Upload.closing a now
  obtain ⟨v, ran⟩ := Refine.Upload.closing_runs agree live now
  have ranCore : Wire.run w.core.wire xs = some v := shared ▸ ran
  -- The session's own step.
  let b : Refine.Upload.State :=
    { a with wire := v, owns := false, up := Oci.Upload.apply tm.upload a.up (.fail now) }
  have allowed : Oci.Upload.guard a.up (.fail a.up.expires) = true := by
    simp [Oci.Upload.guard, live]
  have stepped : Refine.Upload.next tm.upload a (.step (.fail now) now) = some b := by
    simp only [Refine.Upload.next, allowed, Refine.Upload.extra, Bool.and_self, ite_true,
      Refine.Upload.emit, now, ran, Option.map_some]
    rfl
  have acted : (sessionActor tm.upload (.step (.fail now) now)).run a = some (xs, b) := by
    show (Refine.Upload.next tm.upload a (.step (.fail now) now)).map _ = _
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
    rcases mem_closing hx with ⟨owns, rfl⟩ | rfl
    · refine Frame.Upload.outside_releaseClaim _ c _ ?_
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
    rcases mem_closing hx with ⟨_, rfl⟩ | rfl
    · exact Frame.Quota.outside_releaseClaim q _
    · exact Frame.Quota.outside_dropRoot q _ _ _ _
  -- The tag tables, the deletion, the builds, the plans, and the jobs observe.
  have tags := all_of tagWatcher Frame.Manifest.observer tagWatcher_complete xs w.core.tags v
    (show Wire.run w.core.tags.wire xs = some v from good.tags.1 ▸ ranCore) fun x hx => by
      rcases mem_closing hx with ⟨_, rfl⟩ | rfl
      · exact Frame.Manifest.outside_releaseClaim _ _
      · exact Frame.Manifest.outside_dropRoot _ _ _ _ _ rfl
  have purge := all_of purgeWatcher Frame.Purge.observer purgeWatcher_complete xs w.core.purge v
    (show Wire.run w.core.purge.wire xs = some v from good.purge.1 ▸ ranCore) fun x hx => by
      refine Frame.Purge.outside_live _ open_ x ?_ ?_ <;>
        (intro op same
         rcases mem_closing hx with ⟨_, rfl⟩ | rfl <;> cases same)
  have builds := each_off buildWatcher Frame.Inventory.observer buildWatcher_complete
    (who := none) ranCore 0 w.core.builds (fun _ _ => rfl)
    (fun c hc => (good.builds c hc).1) (fun _ _ _ _ => trivial)
  have repairs := each_off repairWatcher Frame.Repair.observer repairWatcher_complete
    (who := none) ranCore 0 w.core.repairs (fun _ _ => rfl)
    (fun c hc => (good.repairs c hc).1) (fun _ _ _ _ => trivial)
  have jobs := each_off (jobWatcher tm.job) (Frame.Actions.observer tm.job)
    (jobWatcher_complete _) (who := none) ranCore 0 w.core.jobs (fun _ _ => rfl)
    (fun c hc => (good.jobs c hc).1) fun c _ x hx => by
      rcases mem_closing hx with ⟨_, rfl⟩ | rfl
      · exact Frame.Actions.outside_releaseClaim _ c _
      · exact Frame.Actions.outside_dropRoot _ c _ _ _ _
  -- The transaction.
  have turned := turn_some (tm := tm) (c := w.core) (xs := xs)
    (cast :=
      { session := some (k, sessionActor tm.upload (.step (.fail now) now))
        ledger := some (ledgerActor (.release i)) })
    ranCore sessions tags ledger purge builds repairs jobs
  obtain ⟨core, turned', placed⟩ : ∃ c,
      turn tm w.core xs
          { session := some (k, sessionActor tm.upload (.step (.fail now) now))
            ledger := some (ledgerActor (.release i)) } = some c ∧
        c.sessions = pre.map ((Frame.Upload.observer tm.upload).afters xs) ++
          b :: post.map ((Frame.Upload.observer tm.upload).afters xs) :=
    ⟨_, turned, rfl⟩
  refine ⟨{ w with core := core }, b, ?_, rfl, ?_, rfl, rfl, rfl⟩
  · simp only [exec, hk, hi]
    exact congrArg (Option.map _) turned'
  · show core.sessions[k]? = some b
    rw [placed, List.getElem?_append_right (by simp [len])]
    simp [len]

variable {placements : List Nat} {limit : Nat}

/-- **Every session that has not ended can end**, from every state
reachable from the empty registry: it becomes terminal, owns no claim, and
its reservation is released or committed. (A deleted registry has no such
session: `Reached.live_not_committed`.) -/
theorem session_can_end (reached : Reached tm placements limit w) {k : Nat}
    {a : Refine.Upload.State} (hk : w.core.sessions[k]? = some a)
    (live : a.up.phase.terminal = false) :
    CanReach (Run tm)
      (fun u => ∃ (b : Refine.Upload.State) (i : Nat) (r : Reservation),
        u.core.sessions[k]? = some b ∧ b.up.phase.terminal = true ∧ b.owns = false ∧
          u.held[k]? = some i ∧ u.core.quota.ledger.rows[i]? = some r ∧
          (r.phase = .committed ∨ r.phase = .released)) w := by
  have open_ := reached.live_not_committed hk (.inl live)
  obtain ⟨u, b, done, held, hb, failed, free, _⟩ :=
    fail_accepted (tm := tm) reached.good reached.tied reached.sole hk live open_
  have tied := exec_tied reached.tied done
  have terminal : b.up.phase.terminal = true := by rw [failed]; rfl
  obtain ⟨i, hi⟩ : ∃ i, u.held[k]? = some i := by
    have lt : k < u.held.length := by
      rw [tied.lens]
      exact (List.getElem?_eq_some_iff.mp hb).1
    exact ⟨u.held[k], List.getElem?_eq_getElem lt⟩
  obtain ⟨r, found, _, _, settled⟩ := tied.row k i b hb hi
  exact CanReach.after ⟨_, done⟩
    (CanReach.now ⟨b, i, r, hb, terminal, free, hi, found, settled terminal⟩)

/-- **Every claim a session owns can be released**: the session that owns
it can end, after which no session owns a claim on that digest. -/
theorem claim_can_release (reached : Reached tm placements limit w) {k : Nat}
    {a : Refine.Upload.State} (hk : w.core.sessions[k]? = some a) (owns : a.owns = true) :
    CanReach (Run tm)
      (fun u => ∀ (j : Nat) (b : Refine.Upload.State), u.core.sessions[j]? = some b →
        b.digest = a.digest → b.owns = false) w := by
  have open_ := reached.live_not_committed hk (.inr owns)
  have live : a.up.phase.terminal = false := by
    have completing :=
      ((reached.good.sessions a (List.mem_iff_getElem?.mpr ⟨k, hk⟩)).2.claim owns).1
    rw [completing]
    rfl
  obtain ⟨u, b, done, _, hb, _, free, digest⟩ :=
    fail_accepted (tm := tm) reached.good reached.tied reached.sole hk live open_
  have sole := exec_sole reached.good reached.sole done
  refine CanReach.after ⟨_, done⟩ (CanReach.now fun j c hc same => ?_)
  cases cOwns : c.owns with
  | false => rfl
  | true =>
    -- The only session that could still own it is the one that just ended.
    have other : ∃ a', w.core.sessions[j]? = some a' ∧ a'.owns = true ∧
        a'.digest = a.digest ∧ j ≠ k := by
      by_cases here : j = k
      · rw [here, hb] at hc
        cases hc
        rw [free] at cOwns
        cases cOwns
      · simp only [exec, hk] at done
        split at done
        case h_2 => cases done
        next _ i _ hi =>
        obtain ⟨core, ran, rfl⟩ := Option.map_eq_some_iff.mp done
        obtain ⟨len, each⟩ := turn_sessions ran
        obtain ⟨a', ha'⟩ := back len hc
        obtain ⟨c', hc', _, digest', part⟩ := each j a' ha'
        rw [hc] at hc'
        cases hc'
        have ne : ¬ k = j := fun h => here h.symm
        simp only [Watcher.pick, ne, ite_false] at part
        obtain ⟨owns', _⟩ := session_all tm.upload _ a' c part
        exact ⟨a', ha', owns'.symm.trans cOwns, digest'.symm.trans same, here⟩
    obtain ⟨a', ha', owns', digest', ne⟩ := other
    exact absurd (reached.sole j k a' a ha' hk owns' owns digest') ne

end Hub.Oci.Registry
