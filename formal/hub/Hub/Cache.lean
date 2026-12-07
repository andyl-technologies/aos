import Hub.Cache.Collect
import Hub.Cache.Residual
import Hub.Cache.Counterexample
import Hub.Cache.Everywhere
import Hub.Cache.ReplicateRepair
import Hub.Cache.ReplicateClosure
import Hub.Cache.ReplicateCounterexample
import Hub.Cache.MultipartAccounting
import Hub.Cache.MultipartLiveness
import Hub.Cache.MultipartCounterexample

/-!
# The binary cache

One Nix binary cache from upload to physical deletion: write tickets,
inventory, retention roots, marking, planning, applying, and deleting.

The claim of this area is that **nothing live, and nothing an upload is
still fencing, is ever physically deleted, and a narinfo is never served
without its archive**, under every interleaving of uploaders, root changes,
scanners, markers, planners, appliers, deletion workers, and delete requests
that land late, whatever any actor's clock reads, and for any finite list of
placements (`Hub.Cache.Placements`).

## Map

* `Hub.Cache.Objects`: the deployment's placements, keys, locations, the
  object store, catalog rows, presence, reachability, and the timing
  constants.
* `Hub.Cache.Roots`: subscriptions, refreshes, manual roots, and leases.
* `Hub.Cache.Tickets`, `Hub.Cache.Inventory`, `Hub.Cache.Mark`,
  `Hub.Cache.Plan`, `Hub.Cache.Deletion`: the rows of each stage.
* `Hub.Cache.Protocol`: the pipeline as one transition system.
* `Hub.Cache.Check`: deciding and replaying steps, and what backs each
  guard.
* `Hub.Cache.Invariant`, `Hub.Cache.InvariantUpload`,
  `Hub.Cache.InvariantCollect`: the inductive invariant.
* `Hub.Cache.Safety`: the headline and its corollaries.
* `Hub.Cache.Accounting`: races, the first sweep, failures, bytes, quota.
* `Hub.Cache.Sched`: the deletion job table stays schedulable.
* `Hub.Cache.Drain`: deletion drains with no operator step.
* `Hub.Cache.Liveness`: the exits of upload, inventory, and deletion.
* `Hub.Cache.Leak`: leak records, and what every quota charge stands for.
* `Hub.Cache.Orphan`: archives no narinfo names.
* `Hub.Cache.Closure`: the marked set as a computed closure, and ordering
  candidates referrers first.
* `Hub.Cache.Reclaim`: collection can run with uploads in progress.
* `Hub.Cache.Attempts`, `Hub.Cache.Worked`, `Hub.Cache.Work`: a claimed job
  has its request, what a worker's steps change, and live workers finish
  every job that can succeed.
* `Hub.Cache.Stored`: an active object's narinfo is stored somewhere, and
  no catalog row names a recorded orphan.
* `Hub.Cache.Settle`: the roots can always be settled.
* `Hub.Cache.Ready`: from every reachable state a run reaches a cache in
  which a collection can run.
* `Hub.Cache.Created`: an apply creates every job it should, and they all
  succeed.
* `Hub.Cache.Collect`: every unrooted object, orphan archive, and tombstone
  is reclaimed, bytes included, from every reachable state.
* `Hub.Cache.Quota`: every settled location is charged exactly what is
  stored there, and the equation the committed counter satisfies.
* `Hub.Cache.Residual`: one open leak record per location, what an empty
  location is charged, and the committed counter as an exact sum.
* `Hub.Cache.Counterexample`: what each rule is for.
* `Hub.Cache.Everywhere`: collection deletes on every placement or leaves
  a leak record for each location it could not clear.
* `Hub.Cache.Replicate`, `Hub.Cache.ReplicateInvariant`,
  `Hub.Cache.ReplicateRepair`, `Hub.Cache.ReplicateClosure`,
  `Hub.Cache.ReplicateCounterexample`: copies
  between placements through a ticket on the destination, completeness
  marks, and repair, as a layer over the pipeline.
* `Hub.Cache.Multipart`, `Hub.Cache.MultipartFrame`, `Hub.Cache.MultipartRows`,
  `Hub.Cache.MultipartInvariant`, `Hub.Cache.MultipartAccounting`,
  `Hub.Cache.MultipartLiveness`, `Hub.Cache.MultipartCounterexample`:
  multipart uploads as a ticket shape, with the provider upload accounted
  until it is completed or aborted.

## Theorems

None here. Start from `Hub.Cache.rooted_object_kept`,
`Hub.Cache.served_narinfo_has_nar`, `Hub.Cache.quota_never_exceeded`,
`Hub.Cache.charge_explained`, `Hub.Cache.charge_exact`,
`Hub.Cache.quota_equation`, `Hub.Cache.residual_exact`,
`Hub.Cache.quota_exact`, `Hub.Cache.deletion_can_drain`,
`Hub.Cache.jobs_can_succeed`, `Hub.Cache.can_come_to_rest`,
`Hub.Cache.can_become_ready`, `Hub.Cache.collection_can_apply`,
`Hub.Cache.unrooted_can_be_reclaimed`, `Hub.Cache.orphans_can_be_reclaimed`,
and `Hub.Cache.tombstones_can_be_reaped`.
-/
