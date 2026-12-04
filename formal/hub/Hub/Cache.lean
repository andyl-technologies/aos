import Hub.Cache.Liveness
import Hub.Cache.Counterexample

/-!
# The binary cache

One Nix binary cache from upload to physical deletion: write tickets,
inventory, retention roots, marking, planning, applying, and deleting.

The claim of this area is that **nothing live, and nothing an upload is
still fencing, is ever physically deleted, and a narinfo is never served
without its archive**, under every interleaving of uploaders, root changes,
scanners, markers, planners, appliers, deletion workers, and delete requests
that land late, whatever any actor's clock reads.

## Map

* `Hub.Cache.Objects`: keys, locations, the object store, catalog rows,
  presence, reachability, and the timing constants.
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
* `Hub.Cache.Liveness`: the exits.
* `Hub.Cache.Counterexample`: what each rule is for.

## Theorems

None here. Start from `Hub.Cache.rooted_object_kept`,
`Hub.Cache.served_narinfo_has_nar`, `Hub.Cache.quota_never_exceeded`, and
`Hub.Cache.can_come_to_rest`.
-/
