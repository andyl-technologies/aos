import Hub.Lifecycle.ReconcileInvariant

/-!
# Backup archives: verification, schema range, and retention

`Hub.Lifecycle.Restore` and `Hub.Lifecycle.Reconcile` say what a restore
does with a backup. This module is about the backups themselves: what is
checked before one is installed, which backups a binary can restore at all,
and which may be deleted.

## Verification before a restore

An archive is a signed manifest and the content it describes. The manifest
states who signed it, the schema lineage and generation of the content, its
row count, its digest, and the sealing keys its rows are sealed under.
`verify` is the decision taken before anything is installed, in this order:

1. the signature verifies, and its key is one the restoring deployment
   pins. Nothing in an unsigned manifest is believed, so this is first;
2. the content read back has the manifest's digest and row count;
3. the content's schema generation is the manifest's, and its lineage is the
   restoring deployment's;
4. the generation is within the binary's range: not newer than the binary,
   and not older than the oldest generation the binary can migrate from;
5. every sealing key the manifest names is on the keyring
   (`Hub.Lifecycle.Prune.Keys` keeps it there while the archive is
   retained).

A verified archive restores to a state from which ordinary serving is
reachable (`verified_restores`): the checks are exactly what the restore
step of `Hub.Lifecycle.Reconcile` needs.

## A backup older than the binary's range

A backup older than the oldest generation the binary can migrate from is
refused; it cannot be restored directly. It is restored by an intermediate
release whose range contains it, migrated by that release, and backed up
again; that backup is at the intermediate release's generation and is within
the range of every release that can migrate from it
(`intermediate_release_bridges`). This is the same staircase as
`Hub.Lifecycle.Versions` requires of rollouts.

## Retention (`Catalogue`)

The catalogue lists the retained archives. An archive is **restorable** when
a restore drill has verified it and its generation is within the current
binary's range. Two rules keep one restorable archive at all times once one
exists:

* an archive past its retention may be pruned unless it is the last
  restorable one;
* a release that narrows the range (drops old migration scripts) may be
  adopted only when some archive is restorable under the new range. Take and
  verify a backup after migrating, before adopting such a release.

Retention is measured on the catalogue keeper's clock and affects only when
an archive may go, never whether one remains.

What backs each guard: the catalogue is one record outside the database,
written by compare-and-swap; `prune` and `adopt` compare it. The signature
key pins are deployment configuration outside the database, as the
deployment authority is.

## Theorems

* `verify_ok_iff`: an archive is accepted exactly when every check holds.
* `unsigned_refused`, `tampered_refused`, `too_old_refused`,
  `too_new_refused`: the refusals that matter most, individually.
* `verified_restores`: a verified archive can be restored, and the restored
  deployment can migrate, reconcile, and reach ordinary serving.
* `intermediate_release_bridges`: a backup taken in ordinary serving under an
  intermediate release is within the range of a later release that can
  migrate from the intermediate one.
* `Catalogue.check_sound`, `Catalogue.check_complete`: `check` accepts
  exactly the allowed steps.
* `Catalogue.Inv.initial`, `Catalogue.Inv.step`, `Catalogue.Inv.reach`: the
  live database stays within the binary's range.
* `Catalogue.coverage_kept`: once a restorable archive exists, one exists in
  every later state.
* `Catalogue.can_cover`: from any reachable state a restorable archive can be
  made.
* `Catalogue.prune_any_loses_coverage`: pruning by age alone deletes the last
  restorable archive.
-/

namespace Hub.Lifecycle.Backup

open Hub.Lifecycle.Reconcile

/-! ## Archives and verification -/

/-- What an archive's signed manifest states. -/
structure Manifest where
  /-- Whether the signature over the manifest verifies. -/
  signed : Bool
  /-- The key that signed it. -/
  signer : Nat
  /-- The schema lineage of the content. -/
  lineage : Nat
  /-- The schema generation of the content. -/
  generation : Nat
  /-- The number of rows in the content. -/
  rows : Nat
  /-- The digest of the content. -/
  digest : Nat
  /-- The sealing keys the content's rows are sealed under. -/
  keys : List Nat
  deriving DecidableEq, Repr

/-- An archive as the restoring process reads it. -/
structure Archive where
  /-- The manifest. -/
  manifest : Manifest
  /-- The SQL image in the content. -/
  image : Db
  /-- The digest of the content as read. -/
  digest : Nat
  deriving DecidableEq, Repr

/-- The number of rows in an image. -/
def rowCount (db : Db) : Nat :=
  db.live.length + db.garbage.length + db.untracked.length + db.uploads.length + db.jobs.length +
    db.charges.length

/-- What the restoring deployment checks an archive against. -/
structure Verifier where
  /-- The signing keys it pins. -/
  trusted : List Nat
  /-- Its schema lineage. -/
  lineage : Nat
  /-- The schema generations its binary supports. -/
  release : Release
  /-- The sealing keys it holds. -/
  keyring : List Nat
  deriving DecidableEq, Repr

/-- Why an archive is refused. -/
inductive Refusal where
  /-- The manifest's signature does not verify. -/
  | unsigned
  /-- The signature's key is not pinned. -/
  | untrustedSigner
  /-- The content's digest is not the manifest's. -/
  | digestMismatch
  /-- The content's row count is not the manifest's. -/
  | countMismatch
  /-- The content's schema generation is not the manifest's. -/
  | generationMismatch
  /-- The archive belongs to another schema lineage. -/
  | foreignLineage
  /-- The archive is newer than the binary. -/
  | tooNew
  /-- The archive is older than the binary can migrate from. -/
  | tooOld
  /-- A sealing key the archive needs is not on the keyring. -/
  | keyMissing
  deriving DecidableEq, Repr

/-- The decision taken before an archive is installed. `none` accepts. -/
def verify (v : Verifier) (a : Archive) : Option Refusal :=
  firstFailure
    [(a.manifest.signed, .unsigned), (decide (a.manifest.signer ∈ v.trusted), .untrustedSigner),
     (decide (a.digest = a.manifest.digest), .digestMismatch),
     (decide (rowCount a.image = a.manifest.rows), .countMismatch),
     (decide (a.image.generation = a.manifest.generation), .generationMismatch),
     (decide (a.manifest.lineage = v.lineage), .foreignLineage),
     (decide (a.manifest.generation ≤ v.release.newest), .tooNew),
     (decide (v.release.oldest ≤ a.manifest.generation), .tooOld),
     (decide (∀ k ∈ a.manifest.keys, k ∈ v.keyring), .keyMissing)]

/-- An archive is accepted exactly when every check holds. -/
theorem verify_ok_iff {v : Verifier} {a : Archive} :
    verify v a = none ↔
      a.manifest.signed = true ∧ a.manifest.signer ∈ v.trusted ∧ a.digest = a.manifest.digest ∧
        rowCount a.image = a.manifest.rows ∧ a.image.generation = a.manifest.generation ∧
        a.manifest.lineage = v.lineage ∧ a.manifest.generation ≤ v.release.newest ∧
        v.release.oldest ≤ a.manifest.generation ∧ ∀ k ∈ a.manifest.keys, k ∈ v.keyring := by
  simp only [verify, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true]

/-- An archive whose signature does not verify is refused, whatever else it
says. -/
theorem unsigned_refused (v : Verifier) {a : Archive} (bad : a.manifest.signed = false) :
    verify v a = some .unsigned := by
  simp [verify, firstFailure, bad]

/-- An archive whose content was altered after signing is refused. -/
theorem tampered_refused {v : Verifier} {a : Archive} (altered : a.digest ≠ a.manifest.digest) :
    verify v a ≠ none :=
  fun ok => altered (verify_ok_iff.mp ok).2.2.1

/-- An archive older than the oldest generation the binary can migrate from
is refused: it cannot be restored directly. -/
theorem too_old_refused {v : Verifier} {a : Archive}
    (older : a.manifest.generation < v.release.oldest) : verify v a ≠ none := by
  intro ok
  have := (verify_ok_iff.mp ok).2.2.2.2.2.2.2.1
  omega

/-- An archive newer than the binary is refused: restoring it would be a
downgrade. -/
theorem too_new_refused {v : Verifier} {a : Archive}
    (newer : v.release.newest < a.manifest.generation) : verify v a ≠ none := by
  intro ok
  have := (verify_ok_iff.mp ok).2.2.2.2.2.2.1
  omega

/-- A verified archive restores to a state from which ordinary serving is
reachable. Wherever the deployment is, the archive's image can be installed
under a new incarnation, migrated to the binary's generation, reconciled,
and served by the one admitted writer. -/
theorem verified_restores {v : Verifier} {a : Archive} (ok : verify v a = none) {s : State}
    (reach : Star (Step v.release) (State.initial v.release) s) {i : Nat}
    (catalogued : s.snapshots[i]? = some a.image) :
    CanReach (Step v.release)
      (fun t => t.authority.current = s.authority.minted + 1 ∧
        ∃ db, t.dbs t.authority.current = some db ∧ db.mode = .normal) s := by
  obtain ⟨_, _, _, _, same, _, newer, older, _⟩ := verify_ok_iff.mp ok
  exact restore_not_a_trap reach catalogued (same ▸ older) (same ▸ newer)

/-- A backup taken in ordinary serving under an intermediate release is at
that release's generation, and so within the range of any later release that
can migrate from it. An archive too old for the current binary is restored
by the intermediate release, backed up again, and that backup is
restorable. -/
theorem intermediate_release_bridges {mid later : Release} {s : State}
    (reach : Star (Step mid) (State.initial mid) s) {db : Db}
    (writer : s.dbs s.authority.current = some db) (normal : db.mode = .normal)
    (reachable : later.oldest ≤ mid.newest) (notPast : mid.newest ≤ later.newest) :
    later.oldest ≤ db.generation ∧ db.generation ≤ later.newest := by
  have := serving_schema_current reach writer normal
  omega

/-! ## Retention -/

namespace Catalogue

/-- One retained archive, as the catalogue lists it. -/
structure Entry where
  /-- The archive's identity. -/
  id : Nat
  /-- Its schema generation. -/
  generation : Nat
  /-- When it was taken, on the catalogue keeper's clock. -/
  takenAt : Nat
  /-- Whether a restore drill has verified it. -/
  verified : Bool
  deriving DecidableEq, Repr

/-- The binary's range, the live database's generation, and the catalogue. -/
structure State where
  /-- The schema generations the deployed binary supports. -/
  release : Release
  /-- The live database's schema generation. -/
  generation : Nat
  /-- The retained archives. -/
  archives : List Entry
  deriving DecidableEq, Repr

/-- A deployment at its binary's generation with no archive. -/
def State.initial (rel : Release) : State :=
  { release := rel, generation := rel.newest, archives := [] }

/-- An archive the binary could restore now: verified, and within range. -/
def Restorable (rel : Release) (e : Entry) : Prop :=
  e.verified = true ∧ rel.oldest ≤ e.generation ∧ e.generation ≤ rel.newest

/-- Whether an archive is restorable is decided by three comparisons. -/
instance (rel : Release) (e : Entry) : Decidable (Restorable rel e) := by
  unfold Restorable; infer_instance

/-- Some retained archive is restorable. -/
def Covered (s : State) : Prop := ∃ e ∈ s.archives, Restorable s.release e

/-- Whether some archive is restorable is decided by looking through the
catalogue. -/
instance (s : State) : Decidable (Covered s) := by
  unfold Covered; infer_instance

/-- One step of the operator or the retention sweep. -/
inductive Event where
  /-- Take a backup of the live database. -/
  | take (id : Nat) (now : Nat)
  /-- A restore drill verifies an archive. -/
  | drill (id : Nat)
  /-- The retention sweep deletes an archive. -/
  | prune (id : Nat) (now : Nat)
  /-- The live database is migrated one generation. -/
  | migrate
  /-- A new release is adopted. -/
  | adopt (release : Release)
  deriving DecidableEq, Repr

/-- When a step may happen. `retention` is how long an archive is kept. -/
def Allowed (retention : Nat) (s : State) : Event → Prop
  | .take id _ => ∀ e ∈ s.archives, e.id ≠ id
  | .drill _ => True
  | .prune id now =>
    (∀ e ∈ s.archives, e.id = id → e.takenAt + retention ≤ now) ∧
      (Covered s → ∃ e ∈ s.archives, e.id ≠ id ∧ Restorable s.release e)
  | .migrate => s.generation < s.release.newest
  | .adopt rel =>
    rel.oldest ≤ s.generation ∧ s.generation ≤ rel.newest ∧
      (Covered s → ∃ e ∈ s.archives, Restorable rel e)

/-- Whether a step is allowed is decided by evaluating its guard. -/
instance (retention : Nat) (s : State) (e : Event) : Decidable (Allowed retention s e) := by
  cases e <;> unfold Allowed Covered <;> infer_instance

/-- An archive after a drill of archive `id`. -/
def drilled (id : Nat) (e : Entry) : Entry :=
  if e.id = id then { e with verified := true } else e

/-- What a step does. -/
def apply (s : State) : Event → State
  | .take id now => { s with archives := ⟨id, s.generation, now, false⟩ :: s.archives }
  | .drill id => { s with archives := s.archives.map (drilled id) }
  | .prune id _ => { s with archives := s.archives.filter (·.id ≠ id) }
  | .migrate => { s with generation := s.generation + 1 }
  | .adopt rel => { s with release := rel }

/-- Any allowed step. -/
abbrev Step (retention : Nat) : State → State → Prop := StepOf (Allowed retention) apply

/-- Why a step is refused. -/
inductive Refusal where
  /-- Take: an archive with this identity exists. -/
  | archiveExists
  /-- Prune: the archive is within its retention. -/
  | retained
  /-- Prune: it is the last restorable archive. -/
  | lastRestorable
  /-- Migrate: the database is at the binary's generation. -/
  | alreadyCurrent
  /-- Adopt: the live database is outside the new release's range. -/
  | databaseOutOfRange
  /-- Adopt: no archive would be restorable under the new release. -/
  | wouldLoseCoverage
  deriving DecidableEq, Repr

/-- Decides whether a step is allowed and says why not. -/
def check (retention : Nat) (s : State) : Event → Option Refusal
  | .take id _ => firstFailure [(decide (∀ e ∈ s.archives, e.id ≠ id), .archiveExists)]
  | .drill _ => none
  | .prune id now =>
    firstFailure
      [(decide (∀ e ∈ s.archives, e.id = id → e.takenAt + retention ≤ now), .retained),
       (decide (Covered s → ∃ e ∈ s.archives, e.id ≠ id ∧ Restorable s.release e),
         .lastRestorable)]
  | .migrate => firstFailure [(decide (s.generation < s.release.newest), .alreadyCurrent)]
  | .adopt rel =>
    firstFailure
      [(decide (rel.oldest ≤ s.generation ∧ s.generation ≤ rel.newest), .databaseOutOfRange),
       (decide (Covered s → ∃ e ∈ s.archives, Restorable rel e), .wouldLoseCoverage)]

/-- A step the check accepts is allowed. -/
theorem check_sound {retention : Nat} {s : State} {e : Event}
    (accepted : check retention s e = none) : Allowed retention s e := by
  cases e with
  | drill id => trivial
  | adopt rel =>
    simp only [check, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true] at accepted
    exact ⟨accepted.1.1, accepted.1.2, accepted.2⟩
  | _ =>
    simp only [check, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true] at accepted
    exact accepted

/-- An allowed step is accepted. -/
theorem check_complete {retention : Nat} {s : State} {e : Event}
    (allowed : Allowed retention s e) : check retention s e = none := by
  cases e with
  | drill id => rfl
  | adopt rel =>
    simp only [check, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true]
    exact ⟨⟨allowed.1, allowed.2.1⟩, allowed.2.2⟩
  | _ =>
    simp only [check, firstFailure_cons, firstFailure_nil, decide_eq_true_eq, and_true]
    exact allowed

/-- What holds in every reachable state: the live database is within the
binary's range. -/
structure Inv (s : State) : Prop where
  /-- The database is not older than the binary can migrate from. -/
  lower : s.release.oldest ≤ s.generation
  /-- The database is not newer than the binary. -/
  upper : s.generation ≤ s.release.newest

/-- The invariant holds of a new deployment whose release is well formed. -/
theorem Inv.initial {rel : Release} (ordered : rel.oldest ≤ rel.newest) : Inv (State.initial rel) :=
  ⟨ordered, Nat.le_refl _⟩

/-- Every step preserves the invariant. -/
theorem Inv.step {retention : Nat} {s t : State} (inv : Inv s) (step : Step retention s t) :
    Inv t := by
  obtain ⟨e, allowed, rfl⟩ := step
  cases e with
  | take id now => exact ⟨inv.lower, inv.upper⟩
  | drill id => exact ⟨inv.lower, inv.upper⟩
  | prune id now => exact ⟨inv.lower, inv.upper⟩
  | migrate => exact ⟨Nat.le_succ_of_le inv.lower, allowed⟩
  | adopt rel => exact ⟨allowed.1, allowed.2.1⟩

/-- The invariant holds in every reachable state. -/
theorem Inv.reach {retention : Nat} {rel : Release} (ordered : rel.oldest ≤ rel.newest) {s : State}
    (reach : Star (Step retention) (State.initial rel) s) : Inv s :=
  Star.invariant (fun _ _ inv step => inv.step step) reach (Inv.initial ordered)

/-- A drill never makes an archive less restorable. -/
theorem drilled_restorable {rel : Release} {e : Entry} (id : Nat) (was : Restorable rel e) :
    Restorable rel (drilled id e) := by
  unfold drilled
  split
  · exact ⟨rfl, was.2⟩
  · exact was

/-- Once a restorable archive exists, one exists in every later state:
neither the retention sweep, nor a migration, nor adopting a release leaves
the deployment without a backup its binary can restore. -/
theorem coverage_kept {retention : Nat} {s t : State} (run : Star (Step retention) s t)
    (covered : Covered s) : Covered t := by
  refine Star.invariant (inv := Covered) ?_ run covered
  rintro u _ ⟨e, he, ok⟩ ⟨event, allowed, rfl⟩
  cases event with
  | take id now => exact ⟨e, List.mem_cons_of_mem _ he, ok⟩
  | drill id => exact ⟨drilled id e, List.mem_map_of_mem he, drilled_restorable id ok⟩
  | prune id now =>
    obtain ⟨other, hother, differs, good⟩ := allowed.2 ⟨e, he, ok⟩
    exact ⟨other, List.mem_filter.mpr ⟨hother, decide_eq_true differs⟩, good⟩
  | migrate => exact ⟨e, he, ok⟩
  | adopt rel => exact allowed.2.2 ⟨e, he, ok⟩

/-- From any state within the binary's range a restorable archive can be
made: take a backup and drill it. -/
theorem can_cover (retention : Nat) {s : State} (inv : Inv s) {id : Nat}
    (unused : ∀ e ∈ s.archives, e.id ≠ id) (now : Nat) : CanReach (Step retention) Covered s := by
  refine .after ⟨.take id now, unused, rfl⟩ (.after ⟨.drill id, trivial, rfl⟩ (.now ?_))
  have marked : drilled id ⟨id, s.generation, now, false⟩ = ⟨id, s.generation, now, true⟩ := by
    simp [drilled]
  refine ⟨drilled id ⟨id, s.generation, now, false⟩,
    List.mem_map_of_mem (List.mem_cons.mpr (.inl rfl)), ?_⟩
  rw [marked]
  exact ⟨rfl, inv.lower, inv.upper⟩

/-- The retention sweep that looks only at age. -/
def AgeOnlyAllowed (retention : Nat) (s : State) : Event → Prop
  | .prune id now => ∀ e ∈ s.archives, e.id = id → e.takenAt + retention ≤ now
  | e => Allowed retention s e

/-- Whether a step under the age-only sweep is allowed is decided by its
guard. -/
instance (retention : Nat) (s : State) (e : Event) : Decidable (AgeOnlyAllowed retention s e) := by
  cases e <;> unfold AgeOnlyAllowed <;> infer_instance

/-- The step relation with the age-only sweep. -/
abbrev AgeOnlyStep (retention : Nat) : State → State → Prop :=
  StepOf (AgeOnlyAllowed retention) apply

/-- Pruning by age alone deletes the last restorable archive. One backup is
taken and verified; a week later it is past its retention and the sweep
deletes it, although nothing else can be restored. -/
theorem prune_any_loses_coverage :
    ∃ s t, Covered s ∧ Star (AgeOnlyStep 604800) s t ∧ ¬ Covered t :=
  ⟨run apply (State.initial ⟨0, 3⟩) [.take 1 0, .drill 1], _, by decide,
    .single ⟨.prune 1 604800, by decide, rfl⟩, by decide⟩

end Catalogue

end Hub.Lifecycle.Backup
