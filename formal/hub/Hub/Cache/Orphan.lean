import Hub.Cache.Leak

/-!
# Orphan archives

An **orphan** is an archive that is stored on a placement and that no
catalogued narinfo names. Orphans arise when an archive is uploaded and its
narinfo never follows, and when a narinfo's last sharer is reaped while the
archive's own deletion was given up. Nothing in the catalog leads to an
orphan, so marking can never find it, and without a rule of its own it
would stay stored and charged for ever.

## The rule

* **Recording.** A publication writes the orphan table
  (`Hub.Cache.publishOrphans`): every archive it observed that no published
  catalog row names is recorded with the publisher's clock reading, the
  first time it is seen, and kept with that reading for as long as it stays
  observed and unnamed. An archive that gains a narinfo, or that is gone,
  leaves the table at the next publication.
* **Planning.** A plan may list orphans beside its candidates. Each must be
  a recorded orphan whose first-seen reading is older than
  `Timing.orphanGrace` by the planner's clock, or the plan is refused
  (`orphanIneligible`). The grace is the time an uploader has to follow an
  archive with its narinfo.
* **Applying.** An apply creates deletion jobs for the listed orphans that
  are still recorded, through the same `Hub.Cache.keyJobs` as every other
  key. So the same conditions hold of an orphan's job as of any archive's:
  the inventory saw exactly the identity the job names, no upload holds the
  key, and no catalogued store path that is still active shares the
  archive. The job is then an ordinary deletion job, with the same
  conditional delete, the same receipts, and the same leak record if it is
  given up.

## What is proved

The safety of orphan deletion is the safety of deletion: the headline
theorems do not distinguish how a job came to be. The statements here are
the ones a reader asks of orphans in particular.

* An archive under an upload is never deleted, whether the ticket is on the
  archive itself or on a narinfo that names it (`ticketed_orphan_kept`), and
  an apply creates no job for it (`apply_spares_held_keys`).
* An apply creates an archive's job only if every catalogued store path
  sharing the archive is tombstoned (`apply_jobs_condemned`), so an orphan
  that gained a live narinfo between plan and apply is left alone.
* A job is created only at a location the last inventory saw holding
  exactly the object the job names (`apply_jobs_observed`), so an orphan
  that was uploaded again since is not the object deleted.

`Hub.Cache.collection_can_apply` reaches an applied plan that lists any
recorded orphans past their grace. Such an apply creates the orphan's job
wherever the archive is stored (`Hub.Cache.sweep_cover`), and from every
reachable state a run ends with every such orphan's archive deleted and its
record dropped (`Hub.Cache.orphans_can_be_reclaimed`).

## Theorems

* `ticketed_orphan_kept`: an archive a holding ticket guards survives every
  step.
* `apply_spares_held_keys`: an apply creates no job for a key a holding
  ticket guards.
* `apply_jobs_condemned`: an apply creates a job only for a key every
  catalogued store path needing it has given up.
* `apply_jobs_observed`: an apply creates a job only where the inventory saw
  the job's payload.
-/

namespace Hub.Cache

variable [Placements]

variable {w : World} {tm : Timing} {s : State}

/-- **An archive under an upload is never deleted.** If a holding ticket is
on an archive, or on a narinfo that names it, whatever is stored under the
archive's key is still stored after any step: the archive may be an orphan
today and is about to stop being one. -/
theorem ticketed_orphan_kept (reach : Reachable w tm s) {t : State} (step : Step w tm s t)
    {ticket : Ticket} (ht : ticket ∈ s.tickets) (holds : ticket.holds = true) {p : Placement}
    {n : NarId} (guards : ticket.guards w (.nar n) = true)
    (stored : s.store ⟨p, .nar n⟩ ≠ none) : t.store ⟨p, .nar n⟩ ≠ none :=
  ticketed_bytes_kept (Inv.reach reach) step ht holds (l := ⟨p, .nar n⟩) guards stored

/-- **An apply creates no job for a key under an upload.** No job an apply
creates targets a key that a holding ticket guards. -/
theorem apply_spares_held_keys {p : Plan} {now : Nat} {j : DelJob}
    (created : j ∈ applyJobs .strict w s p now) : holdsOn w s.tickets j.id.loc.key = false := by
  simpa [Policy.strict] using (keyJobs_spec created).2.2.2.2.1

/-- **An apply deletes only what the catalog has given up.** For every job
an apply creates, each catalogued store path that needs the job's key, as
its archive or as a reference, is tombstoned after the apply. An orphan that
gained an active narinfo gets no job. -/
theorem apply_jobs_condemned {p : Plan} {now : Nat} {j : DelJob}
    (created : j ∈ applyJobs .strict w s p now) {o : Obj}
    (ho : o ∈ s.objects.map (tombstone (applied .strict w s p) now))
    (need : j.id.loc.key ∈ needs w o.hash) : o.active = false :=
  (keyJobs_spec created).2.2.2.2.2 o ho need

/-- **An apply deletes only what the inventory saw.** Every job an apply
creates is unfinished, of the apply's epoch, and targets a location the last
inventory recorded as holding exactly the object the job names. -/
theorem apply_jobs_observed {p : Plan} {now : Nat} {j : DelJob}
    (created : j ∈ applyJobs .strict w s p now) :
    j.id.epoch = s.epoch ∧ j.phase.terminal = false ∧
      s.presence j.id.loc = .present j.payload :=
  ⟨(keyJobs_spec created).1, (keyJobs_spec created).2.1, (keyJobs_spec created).2.2.1⟩

end Hub.Cache
