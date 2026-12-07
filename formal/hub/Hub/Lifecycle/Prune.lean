import Hub.Clock
import Hub.Lifecycle.Trace

/-!
# Pruning what a restore or a rotation may still need

Two records in the lifecycle protocols only grow: the revocation log of
`Hub.Lifecycle.Restore`, and the superseded keys and rotation records of
`Hub.Lifecycle.Seal`. Both exist because of something that can come back: a
database restored from a backup still lists a credential revoked since, and
still holds rows sealed under a key rotated out since. This module specifies
when an entry of each may be removed, and proves the removal never gives back
what the entry was guarding against.

The other two growing records are handled where they live. Rows of the
migration ledger are removed in `Hub.Lifecycle.Ledger`. A component
registration is removed only by the lapse of `Hub.Lifecycle.Registration`,
which proves the component has stopped before its registration stops counting.

## The revocation log (`Revocation`)

A credential is its identifier together with its expiry; the expiry is fixed
when the credential is issued. The authority, outside SQL, keeps:

* the **log**: the revoked credentials not yet pruned;
* the **epoch**: how many revocations there have ever been. Pruning does not
  change it;
* the **horizon**: every pruned credential expired at or before it.

A database records how many revocations it has applied and is believed only
when that equals the epoch. A database that is behind catches up with `sync`,
which removes from its credentials (a) every credential in the log and (b)
**every credential whose expiry is at or before the horizon**. Rule (b) is
what makes pruning safe: a backup taken before a revocation still lists the
credential, and if the log entry has been pruned, nothing in the log says so;
but the entry was pruned only after the credential's expiry, so its expiry is
at or before the horizon, and `sync` removes it. No clock is consulted for
safety. A new credential must expire after the horizon, so rule (b) never
removes one that was just issued.

An entry may be pruned when the credential's expiry is past, by the skew
bound, on the authority's clock (`Hub.Clock.expiredForAll`). The clock
matters only for what pruning costs: every credential rule (b) removes had
already expired on every clock that agrees with the authority's
(`pruned_expired_everywhere`), so no credential a verifier would still honour
is lost.

What backs each guard: `revoke` and `prune` are conditional writes of the
authority's record, which holds the log, the epoch, and the horizon together.
`sync` reads that record and writes the database's applied count and
credentials in one transaction. `present` compares the applied count with the
epoch as in `Hub.Lifecycle.Restore`.

## Keys and rotation records (`Keys`)

A superseded key may be removed from the keyring only when nothing that can
ever be read again is sealed under it: no row of the database, and **no row
of any retained backup**. A backup that outlives the key it was sealed under
restores to rows nobody can open. The rotation record of a key (the entry
that says the key was retired) may be removed only after the key itself is
gone from the keyring. Backups expire oldest first, so every superseded key
can eventually be removed.

What backs each guard: `dropKey` and `forget` are operator steps taken while
holding the rotation row of `Hub.Lifecycle.Seal`; the backup catalogue's
manifest names the keys each archive is sealed under
(`Hub.Lifecycle.Backup`).

## Theorems

* `Revocation.check_sound`, `Revocation.check_complete`, `Keys.check_sound`,
  `Keys.check_complete`: each `check` accepts exactly the allowed steps.
* `Revocation.Inv.initial`, `Revocation.Inv.step`, `Revocation.Inv.reach`:
  the invariant holds in every reachable state.
* `Revocation.revoked_never_accepted`: a credential that was ever revoked is
  accepted by no database or restored backup, whether its log entry is still
  there or was pruned.
* `Revocation.entry_can_be_pruned`: every log entry can be pruned once the
  clock passes its expiry; the log does not grow without bound.
* `Revocation.pruned_expired_everywhere`: a credential whose entry may be
  pruned has expired on every clock that agrees with the authority's, then
  and later.
* `Revocation.prune_without_horizon_revalidates`: with a `sync` that removes
  only what the log lists, a credential revoked and pruned is accepted from a
  restored backup.
* `Keys.Inv.initial`, `Keys.Inv.step`, `Keys.Inv.reach`: the invariant holds
  in every reachable state.
* `Keys.rows_decryptable`: every row is sealed under a key on the keyring,
  after any restore.
* `Keys.archives_decryptable`: every row of every retained backup is sealed
  under a key on the keyring.
* `Keys.forgotten_unreferenced`: a rotation record may be removed only when
  no row and no retained backup is sealed under its key.
* `Keys.backups_can_expire`, `Keys.key_can_be_dropped`: every superseded key
  can be removed from the keyring.
* `Keys.early_drop_strands_backup`: dropping a key that only a backup still
  uses leaves a restored row nobody can open.
-/

namespace Hub.Lifecycle.Prune

open Hub.Clock

/-! ## The revocation log -/

namespace Revocation

/-- A credential: its identifier and its expiry, fixed at issue. -/
abbrev Credential := Nat × Nat

/-- One database or backup: the credentials it holds as valid and how many
revocations it has applied. -/
structure Image where
  /-- The credentials SQL holds as valid. -/
  credentials : List Credential
  /-- How many revocations SQL has applied. -/
  applied : Nat
  deriving DecidableEq, Repr

/-- The authority's revocation record and every database and backup. -/
structure State where
  /-- The log: revoked credentials not yet pruned, newest first. -/
  entries : List Credential
  /-- How many revocations there have ever been. -/
  epoch : Nat
  /-- Every pruned credential expired at or before this. -/
  horizon : Nat
  /-- Every pruned credential. Kept to state the theorems. -/
  pruned : List Credential
  /-- Every database and backup of the lineage, by position. -/
  images : Nat → Image

/-- Nothing revoked, and every database empty. -/
def State.initial : State :=
  { entries := [], epoch := 0, horizon := 0, pruned := [], images := fun _ => ⟨[], 0⟩ }

/-- The state with one image replaced. -/
def State.put (s : State) (i : Nat) (x : Image) : State :=
  { s with images := fun j => if j = i then x else s.images j }

/-- One step of a deployment, the operator, or a client. -/
inductive Event where
  /-- A database issues a credential. -/
  | issue (image : Nat) (credential : Credential)
  /-- A database revokes a credential. -/
  | revoke (image : Nat) (credential : Credential)
  /-- A database applies the authority's record. -/
  | sync (image : Nat)
  /-- The authority prunes a log entry; `now` is its own clock. -/
  | prune (credential : Credential) (now : Nat)
  /-- A backup is taken, or restored: one image becomes a copy of another. -/
  | copy (source target : Nat)
  /-- A client presents a credential; `now` is the verifier's clock. -/
  | present (image : Nat) (credential : Credential) (now : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (k : Skew) (s : State) : Event → Prop
  | .issue i c => (s.images i).applied = s.epoch ∧ c ∉ s.entries ∧ s.horizon < c.2
  | .revoke i _ => (s.images i).applied = s.epoch
  | .sync _ => True
  | .prune c now => c ∈ s.entries ∧ expiredForAll k now c.2 = true
  | .copy _ _ => True
  | .present i c now => (s.images i).applied = s.epoch ∧ c ∈ (s.images i).credentials ∧ now < c.2

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (k : Skew) (s : State) (e : Event) : Decidable (Allowed k s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- The credentials a database keeps when it applies the authority's record:
those not in the log whose expiry is after the horizon. -/
def kept (entries : List Credential) (horizon : Nat) (credentials : List Credential) :
    List Credential :=
  credentials.filter fun c => decide (c ∉ entries ∧ horizon < c.2)

/-- What a step does. -/
def apply (s : State) : Event → State
  | .issue i c =>
    s.put i { s.images i with credentials := c :: (s.images i).credentials }
  | .revoke i c =>
    { s.put i
        { credentials := (s.images i).credentials.filter (· ≠ c),
          applied := (s.images i).applied + 1 } with
      entries := c :: s.entries, epoch := s.epoch + 1 }
  | .sync i =>
    s.put i { credentials := kept s.entries s.horizon (s.images i).credentials, applied := s.epoch }
  | .prune c _ =>
    { s with
      entries := s.entries.filter (· ≠ c), pruned := c :: s.pruned,
      horizon := max s.horizon c.2 }
  | .copy i j => s.put j (s.images i)
  | .present _ _ _ => s

/-- Any allowed step. -/
abbrev Step (k : Skew) : State → State → Prop := StepOf (Allowed k) apply

/-- Why a step is refused. -/
inductive Refusal where
  /-- Issue, revoke, or present: the database has not applied every
  revocation. -/
  | revocationsBehind
  /-- Issue: the credential is in the log. -/
  | credentialRevoked
  /-- Issue: the expiry is at or before the horizon. -/
  | expiryBehindHorizon
  /-- Prune: the credential is not in the log. -/
  | notInLog
  /-- Prune: the credential has not expired by the skew bound. -/
  | notYetExpired
  /-- Present: the database does not hold the credential as valid. -/
  | unknownCredential
  /-- Present: the credential has expired by the verifier's clock. -/
  | expired
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed and says why not. -/
def check (k : Skew) (s : State) : Event → Option Refusal
  | .issue i c =>
    firstFailure
      [(decide ((s.images i).applied = s.epoch), .revocationsBehind),
       (decide (c ∉ s.entries), .credentialRevoked),
       (decide (s.horizon < c.2), .expiryBehindHorizon)]
  | .revoke i _ => firstFailure [(decide ((s.images i).applied = s.epoch), .revocationsBehind)]
  | .sync _ => none
  | .prune c now =>
    firstFailure [(decide (c ∈ s.entries), .notInLog), (expiredForAll k now c.2, .notYetExpired)]
  | .copy _ _ => none
  | .present i c now =>
    firstFailure
      [(decide ((s.images i).applied = s.epoch), .revocationsBehind),
       (decide (c ∈ (s.images i).credentials), .unknownCredential),
       (decide (now < c.2), .expired)]

/-- A step the check accepts is allowed. -/
theorem check_sound {k : Skew} {s : State} {e : Event} (accepted : check k s e = none) :
    Allowed k s e := by
  cases e <;>
    first
    | trivial
    | (simp only [check, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true]
         at accepted
       exact accepted)

/-- An allowed step is accepted. -/
theorem check_complete {k : Skew} {s : State} {e : Event} (allowed : Allowed k s e) :
    check k s e = none := by
  cases e <;>
    first
    | rfl
    | (simp only [check, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true]
       exact allowed)

/-- An image is consistent with the authority's record: it has applied no
more revocations than exist, and if it has applied them all, it holds no
credential that was ever revoked. -/
def Synced (s : State) (x : Image) : Prop :=
  x.applied ≤ s.epoch ∧ (x.applied = s.epoch → ∀ c ∈ x.credentials, c ∉ s.entries ∧ c ∉ s.pruned)

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- Every database and backup is consistent with the authority's record. -/
  synced : ∀ i, Synced s (s.images i)
  /-- Every pruned credential expired at or before the horizon. -/
  past : ∀ c ∈ s.pruned, c.2 ≤ s.horizon

/-- The invariant holds before anything is issued. -/
theorem Inv.initial : Inv State.initial :=
  ⟨fun _ => ⟨Nat.le_refl _, fun _ _ h => nomatch h⟩, fun _ h => nomatch h⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {k : Skew} {s t : State} (inv : Inv s) (step : Step k s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | issue i c =>
    obtain ⟨_, fresh, beyond⟩ := allowed
    refine ⟨fun j => ?_, inv.past⟩
    by_cases hj : j = i
    · subst hj
      simp only [apply, State.put, ite_true]
      refine ⟨(inv.synced j).1, fun all x hx => ?_⟩
      rcases List.mem_cons.mp hx with e | hx
      · subst e
        exact ⟨fresh, fun was => by have := inv.past x was; omega⟩
      · exact (inv.synced j).2 all x hx
    · simp only [apply, State.put, hj, ite_false]
      exact inv.synced j
  | revoke i c =>
    refine ⟨fun j => ?_, inv.past⟩
    by_cases hj : j = i
    · subst hj
      simp only [apply, State.put, ite_true]
      refine ⟨Nat.succ_le_succ (inv.synced j).1, fun _ x hx => ?_⟩
      have hx' := List.mem_filter.mp hx
      have old := (inv.synced j).2 allowed x hx'.1
      refine ⟨fun h => ?_, old.2⟩
      rcases List.mem_cons.mp h with e | h
      · exact of_decide_eq_true hx'.2 e
      · exact old.1 h
    · simp only [apply, State.put, hj, ite_false]
      refine ⟨Nat.le_succ_of_le (inv.synced j).1, fun all => ?_⟩
      have behind := (inv.synced j).1
      have ahead : (s.images j).applied = s.epoch + 1 := all
      omega
  | sync i =>
    refine ⟨fun j => ?_, inv.past⟩
    by_cases hj : j = i
    · subst hj
      simp only [apply, State.put, ite_true]
      refine ⟨Nat.le_refl _, fun _ x hx => ?_⟩
      have facts := of_decide_eq_true (List.mem_filter.mp hx).2
      exact ⟨facts.1, fun was => by have := inv.past x was; omega⟩
    · simp only [apply, State.put, hj, ite_false]
      exact inv.synced j
  | prune c now =>
    obtain ⟨listed, _⟩ := allowed
    refine ⟨fun j => ⟨(inv.synced j).1, fun all x hx => ?_⟩, fun x hx => ?_⟩
    · have old := (inv.synced j).2 all x hx
      refine ⟨fun h => old.1 (List.mem_filter.mp h).1, fun h => ?_⟩
      rcases List.mem_cons.mp h with e | h
      · exact old.1 (e ▸ listed)
      · exact old.2 h
    · rcases List.mem_cons.mp hx with e | hx
      · subst e
        exact Nat.le_max_right _ _
      · exact Nat.le_trans (inv.past x hx) (Nat.le_max_left _ _)
  | copy i j =>
    refine ⟨fun l => ?_, inv.past⟩
    by_cases hl : l = j
    · subst hl
      simp only [apply, State.put, ite_true]
      exact inv.synced i
    · simp only [apply, State.put, hl, ite_false]
      exact inv.synced l
  | present i c now => exact inv

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {k : Skew} {s : State} (reach : Star (Step k) State.initial s) : Inv s :=
  Star.invariant (fun _ _ inv step => inv.step step) reach Inv.initial

/-- A credential that was ever revoked is accepted by no database and no
restored backup, whether its log entry is still there or has been pruned.
Pruning never makes a revoked credential valid again, and the proof consults
no clock. -/
theorem revoked_never_accepted {k : Skew} {s : State} (reach : Star (Step k) State.initial s)
    {i now : Nat} {c : Credential} (accepted : Allowed k s (.present i c now)) :
    c ∉ s.entries ∧ c ∉ s.pruned :=
  ((Inv.reach reach).synced i).2 accepted.1 c accepted.2.1

/-- Every log entry can be pruned: some reading of the authority's clock is
past its expiry by the skew bound. The log does not grow without bound. -/
theorem entry_can_be_pruned (k : Skew) {s : State} {c : Credential} (listed : c ∈ s.entries) :
    CanReach (Step k) (fun t => c ∉ t.entries) s :=
  .after ⟨.prune c (c.2 + k.bound), ⟨listed, by simp [expiredForAll]⟩, rfl⟩
    (.now fun h => of_decide_eq_true (List.mem_filter.mp h).2 rfl)

/-- A credential whose entry may be pruned has expired on every clock that
agrees with the authority's at that moment, and stays expired on any later
reading of such a clock. Pruning, and the horizon rule of `sync`, remove only
credentials no verifier within the skew bound would still honour. -/
theorem pruned_expired_everywhere {k : Skew} {now other later expires : Nat}
    (prunable : expiredForAll k now expires = true) (agree : Agree k now other)
    (after : other ≤ later) : expired later expires = true := by
  have := expiredForAll_expired prunable agree
  simp only [expired, decide_eq_true_eq] at this ⊢
  omega

/-- `sync` as it would be without the horizon: only what the log lists is
removed. -/
def lenientApply (s : State) : Event → State
  | .sync i =>
    s.put i
      { credentials := (s.images i).credentials.filter (· ∉ s.entries), applied := s.epoch }
  | e => apply s e

/-- The step relation with the lenient `sync`. -/
abbrev LenientStep (k : Skew) : State → State → Prop := StepOf (Allowed k) lenientApply

/-- Without the horizon rule, pruning re-validates a revoked credential.
Credential 7 (expiring at 100) is issued and a backup is taken. It is revoked
and, after its expiry, the entry is pruned. The backup is restored and
synced: nothing in the log names credential 7, so it stays, and the restored
database, now up to date, accepts it from a verifier whose clock reads 50.
Safety then rests on every verifier's clock; with the horizon rule it rests
on none. -/
theorem prune_without_horizon_revalidates :
    ∃ t, Star (LenientStep Skew.standard) State.initial t ∧ (7, 100) ∈ t.pruned ∧
      Allowed Skew.standard t (.present 1 (7, 100) 50) :=
  ⟨run lenientApply State.initial
      [.issue 0 (7, 100), .copy 0 1, .revoke 0 (7, 100), .prune (7, 100) 200, .sync 1],
    run_star (permit := fun s e => (check Skew.standard s e).isNone)
      (fun _ _ h => check_sound (Option.isNone_iff_eq_none.mp h)) (by decide), by decide,
    by decide⟩

end Revocation

/-! ## Keys and rotation records -/

namespace Keys

/-- The keyring, the rotation records, the sealed rows, and the retained
backups. A row is represented by the key it is sealed under. -/
structure State where
  /-- The key new values are sealed under. -/
  active : Nat
  /-- Every key the deployment can still open rows with. -/
  keyring : List Nat
  /-- The rotation records: keys that were rotated out. -/
  retired : List Nat
  /-- The key of each sealed row in the database. -/
  rows : List Nat
  /-- The key of each sealed row in each retained backup, oldest first. -/
  archives : List (List Nat)
  deriving DecidableEq, Repr

/-- One key, no row, no backup. -/
def State.initial (key : Nat) : State :=
  { active := key, keyring := [key], retired := [], rows := [], archives := [] }

/-- One step of the deployment or the operator. -/
inductive Event where
  /-- Rotate to a new key; the old one is recorded as retired and kept. -/
  | rotate (key : Nat)
  /-- Seal a new row under the active key. -/
  | sealRow
  /-- Reseal every row under the active key. -/
  | resealRows
  /-- Take a backup. -/
  | capture
  /-- The oldest backup passes its retention and is deleted. -/
  | expire
  /-- Restore the backup at this position. -/
  | restore (archive : Nat)
  /-- Remove a superseded key from the keyring. -/
  | dropKey (key : Nat)
  /-- Remove the rotation record of a key. -/
  | forget (key : Nat)
  deriving DecidableEq, Repr

/-- When a step may happen. -/
def Allowed (s : State) : Event → Prop
  | .rotate k => k ∉ s.keyring ∧ k ∉ s.retired
  | .sealRow => True
  | .resealRows => True
  | .capture => True
  | .expire => True
  | .restore i => (s.archives[i]?).isSome = true
  | .dropKey k => k ≠ s.active ∧ k ∉ s.rows ∧ ∀ a ∈ s.archives, k ∉ a
  | .forget k => k ∈ s.retired ∧ k ∉ s.keyring

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (s : State) (e : Event) : Decidable (Allowed s e) := by
  cases e <;> unfold Allowed <;> infer_instance

/-- What a step does. -/
def apply (s : State) : Event → State
  | .rotate k =>
    { s with active := k, keyring := k :: s.keyring, retired := s.active :: s.retired }
  | .sealRow => { s with rows := s.active :: s.rows }
  | .resealRows => { s with rows := s.rows.map fun _ => s.active }
  | .capture => { s with archives := s.archives ++ [s.rows] }
  | .expire => { s with archives := s.archives.drop 1 }
  | .restore i =>
    match s.archives[i]? with
    | some image => { s with rows := image }
    | none => s
  | .dropKey k => { s with keyring := s.keyring.filter (· ≠ k) }
  | .forget k => { s with retired := s.retired.filter (· ≠ k) }

/-- Any allowed step. -/
abbrev Step : State → State → Prop := StepOf Allowed apply

/-- Why a step is refused. -/
inductive Refusal where
  /-- Rotate: the key is on the keyring or was retired. -/
  | keyKnown
  /-- Restore: no backup at this position. -/
  | noSuchArchive
  /-- Drop: the key is the active key. -/
  | keyActive
  /-- Drop: a row of the database is sealed under the key. -/
  | rowUsesKey
  /-- Drop: a row of a retained backup is sealed under the key. -/
  | archiveUsesKey
  /-- Forget: the key has no rotation record. -/
  | notRetired
  /-- Forget: the key is still on the keyring. -/
  | keyStillHeld
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed and says why not. -/
def check (s : State) : Event → Option Refusal
  | .rotate k => firstFailure [(decide (k ∉ s.keyring ∧ k ∉ s.retired), .keyKnown)]
  | .restore i => firstFailure [((s.archives[i]?).isSome, .noSuchArchive)]
  | .dropKey k =>
    firstFailure
      [(decide (k ≠ s.active), .keyActive), (decide (k ∉ s.rows), .rowUsesKey),
       (decide (∀ a ∈ s.archives, k ∉ a), .archiveUsesKey)]
  | .forget k =>
    firstFailure [(decide (k ∈ s.retired), .notRetired), (decide (k ∉ s.keyring), .keyStillHeld)]
  | _ => none

/-- A step the check accepts is allowed. -/
theorem check_sound {s : State} {e : Event} (accepted : check s e = none) : Allowed s e := by
  cases e <;>
    first
    | trivial
    | (simp only [check, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true]
         at accepted
       exact accepted)

/-- An allowed step is accepted. -/
theorem check_complete {s : State} {e : Event} (allowed : Allowed s e) : check s e = none := by
  cases e <;>
    first
    | rfl
    | (simp only [check, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true]
       exact allowed)

/-- What holds in every reachable state. -/
structure Inv (s : State) : Prop where
  /-- The active key is on the keyring. -/
  active : s.active ∈ s.keyring
  /-- Every row is sealed under a key on the keyring. -/
  rows : ∀ r ∈ s.rows, r ∈ s.keyring
  /-- Every row of every retained backup is sealed under a key on the
  keyring. -/
  archives : ∀ a ∈ s.archives, ∀ r ∈ a, r ∈ s.keyring

/-- The invariant holds of a new deployment. -/
theorem Inv.initial (key : Nat) : Inv (State.initial key) :=
  ⟨List.mem_cons.mpr (.inl rfl), (fun _ h => nomatch h), fun _ h => nomatch h⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {s t : State} (inv : Inv s) (step : Step s t) : Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | rotate k =>
    exact ⟨List.mem_cons.mpr (.inl rfl), fun r hr => List.mem_cons_of_mem _ (inv.rows r hr),
      fun a ha r hr => List.mem_cons_of_mem _ (inv.archives a ha r hr)⟩
  | sealRow =>
    refine ⟨inv.active, fun r hr => ?_, inv.archives⟩
    rcases List.mem_cons.mp hr with e | hr
    · exact e ▸ inv.active
    · exact inv.rows r hr
  | resealRows =>
    refine ⟨inv.active, fun r hr => ?_, inv.archives⟩
    obtain ⟨_, _, e⟩ := List.mem_map.mp hr
    exact e ▸ inv.active
  | capture =>
    refine ⟨inv.active, inv.rows, fun a ha => ?_⟩
    rcases List.mem_append.mp ha with ha | ha
    · exact inv.archives a ha
    · rw [List.mem_singleton.mp ha]
      exact inv.rows
  | expire => exact ⟨inv.active, inv.rows, fun a ha => inv.archives a (List.mem_of_mem_drop ha)⟩
  | restore i =>
    simp only [apply]
    split
    · next image found =>
      exact ⟨inv.active, inv.archives image (List.mem_of_getElem? found), inv.archives⟩
    · exact inv
  | dropKey k =>
    obtain ⟨notActive, notRow, notArchived⟩ := allowed
    refine ⟨List.mem_filter.mpr ⟨inv.active, decide_eq_true fun e => notActive e.symm⟩,
      fun r hr => List.mem_filter.mpr ⟨inv.rows r hr, decide_eq_true fun e => notRow (e ▸ hr)⟩,
      fun a ha r hr =>
        List.mem_filter.mpr
          ⟨inv.archives a ha r hr, decide_eq_true fun e => notArchived a ha (e ▸ hr)⟩⟩
  | forget k => exact ⟨inv.active, inv.rows, inv.archives⟩

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {key : Nat} {s : State} (reach : Star Step (State.initial key) s) : Inv s :=
  Star.invariant (fun _ _ inv step => inv.step step) reach (Inv.initial key)

/-- Every row is sealed under a key on the keyring, in every reachable state,
including the rows a restore just brought back. Pruning the keyring never
strands a sealed row. -/
theorem rows_decryptable {key : Nat} {s : State} (reach : Star Step (State.initial key) s)
    {r : Nat} (row : r ∈ s.rows) : r ∈ s.keyring :=
  (Inv.reach reach).rows r row

/-- Every row of every retained backup is sealed under a key on the keyring:
any retained backup can be restored and read. -/
theorem archives_decryptable {key : Nat} {s : State} (reach : Star Step (State.initial key) s)
    {a : List Nat} (retained : a ∈ s.archives) {r : Nat} (row : r ∈ a) : r ∈ s.keyring :=
  (Inv.reach reach).archives a retained r row

/-- A rotation record may be removed only when no row of the database and no
row of any retained backup is sealed under its key. -/
theorem forgotten_unreferenced {key : Nat} {s : State} (reach : Star Step (State.initial key) s)
    {k : Nat} (allowed : Allowed s (.forget k)) : k ∉ s.rows ∧ ∀ a ∈ s.archives, k ∉ a :=
  let inv := Inv.reach reach
  ⟨fun h => allowed.2 (inv.rows k h), fun a ha h => allowed.2 (inv.archives a ha k h)⟩

/-- Every retained backup can expire, oldest first, leaving the rest of the
state as it is. -/
theorem backups_can_expire (n : Nat) :
    ∀ s : State, s.archives.length = n →
      CanReach Step (fun t => t = { s with archives := [] }) s := by
  induction n with
  | zero =>
    intro s empty
    exact .now (by cases s; simp_all)
  | succ n ih =>
    intro s len
    obtain ⟨t, run, done⟩ := ih (apply s .expire) (by simp [apply, len])
    exact ⟨t, Star.head ⟨.expire, trivial, rfl⟩ run, done⟩

/-- Every superseded key can be removed from the keyring: reseal the rows,
let the backups sealed under it expire, and drop it. No key has to be kept
for ever. -/
theorem key_can_be_dropped (s : State) {k : Nat} (superseded : k ≠ s.active) :
    CanReach Step (fun t => k ∉ t.keyring) s := by
  obtain ⟨t, run, done⟩ :=
    backups_can_expire (apply s .resealRows).archives.length (apply s .resealRows) rfl
  refine ⟨apply t (.dropKey k),
    Star.head ⟨.resealRows, trivial, rfl⟩ (run.tail ⟨.dropKey k, ?_, rfl⟩), ?_⟩
  · subst done
    refine ⟨superseded, fun h => ?_, fun _ h => nomatch h⟩
    obtain ⟨_, _, e⟩ := List.mem_map.mp h
    exact superseded e.symm
  · exact fun h => of_decide_eq_true (List.mem_filter.mp h).2 rfl

/-- The drop that looks only at the database: a key may go when no current
row is sealed under it. -/
def EarlyAllowed (s : State) : Event → Prop
  | .dropKey k => k ≠ s.active ∧ k ∉ s.rows
  | e => Allowed s e

/-- Whether a step under the early drop is allowed is decided by its guard. -/
instance (s : State) (e : Event) : Decidable (EarlyAllowed s e) := by
  cases e <;> unfold EarlyAllowed <;> infer_instance

/-- The step relation with the early drop. -/
abbrev EarlyStep : State → State → Prop := StepOf EarlyAllowed apply

/-- A key dropped while a backup still uses it strands that backup. A row is
sealed under key 1 and a backup is taken. The deployment rotates to key 2,
reseals, and drops key 1: no current row uses it. The backup is restored, and
its row is sealed under a key nobody holds. -/
theorem early_drop_strands_backup :
    ∃ t, Star EarlyStep (State.initial 1) t ∧ ∃ r ∈ t.rows, r ∉ t.keyring :=
  ⟨run apply (State.initial 1) [.sealRow, .capture, .rotate 2, .resealRows, .dropKey 1, .restore 0],
    run_star (permit := fun s e => decide (EarlyAllowed s e)) (fun _ _ h => of_decide_eq_true h)
      (by decide), 1, by decide, by decide⟩

end Keys

end Hub.Lifecycle.Prune
