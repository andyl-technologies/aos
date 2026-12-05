# Conformance of the implementation

The [formal model](../formal-model.md) is the specification the Hub is being
brought into conformance with. This page records where the implementation
stands against it today. It is the work list: each entry states what the
specification requires, what the code does, and which theorem or
counterexample supports the requirement. The theorems are described in
[What is proved](../formal-model-theorems.md).

Read these three rules before using an entry.

- **Status.** Every claim about the code carries exactly one status.
  **confirmed** means the cited file was opened and the cited lines were read
  when the specification was written. **reported** means the claim comes from
  a survey of the code and was not re-confirmed against the file, or the
  behavior was not examined at all. **Re-check every reported item against
  the code before starting work on it.** A reported item may already be
  fixed, may be wrong, or may be worse than described.
- **Consequences are reasoned, not reproduced.** Each consequence follows from
  reading the code and from the model. None was reproduced on a running Hub,
  a real PostgreSQL, or a real object store. A counterexample theorem proves
  that the modelled shape reaches the bad state; it does not prove that the
  code has that shape.
- **Line numbers** are those of the tree when the specification was written.
  They drift; the function or statement named beside them is the anchor.

Each entry also has a kind:

- **correctness**: the current behavior can produce a wrong result (lost or
  wrongly deleted data, two writers, an authorization that should have been
  refused).
- **lifetime**: the current behavior can leave state stuck or leak it (a lock,
  fence, or record with no exit; storage or rows nothing reclaims).
- **design change**: the specification deliberately chooses a different
  protocol or constant. Nothing is known to be broken today.

Paths are relative to the repository root.

## Ranked summary

These are the items that can lose data or strand a deployment. They come
first.

| Rank | Item | Effect | Status |
| --- | --- | --- | --- |
| 1 | [SQL-1](sql.md#sql-1-collection-apply-and-ticket-begin-share-no-backed-exclusion) | On PostgreSQL, a cache collection can commit deletion jobs for a key while an upload ticket for that key is active. | confirmed |
| 2 | [LIFE-1](lifecycle.md#life-1-schema-admission-is-by-exact-identity), [LIFE-2](lifecycle.md#life-2-any-newer-generation-is-refused) | A database created by an earlier binary is refused by the current one, and the first upgraded replica makes every older replica unable to restart. | confirmed |
| 3 | [EFF-1](effects.md#eff-1-an-unknown-outcome-fences-its-key-with-no-settlement), [PUB-X3](publication.md#pub-x3-mirror-unknown-outcomes-have-no-settlement) | A lost reply or a crash between dispatch and receipt fences a storage key forever. | confirmed, reported |
| 4 | [OCI-7](oci.md#oci-7-an-applying-collection-run-has-no-exit), [CO-5](coordination.md#co-5-the-oci-collection-lock-has-no-expiry) | An OCI collection run whose delete can never succeed holds the registry lock forever; every push, tag, and policy change is refused. | confirmed |
| 5 | [UP-5](upload.md#up-5-the-reaper-finalizes-sessions-and-releases-their-slots), [UP-2](upload.md#up-2-promoting-is-not-a-latch) | A direct-upload reap or abort races an in-flight promotion: bytes land at the final key with no catalogue record, or the staging object leaks. | confirmed |
| 6 | [LIFE-12](lifecycle.md#life-12-restore-does-not-fence-the-old-deployment), [LIFE-13](lifecycle.md#life-13-restore-does-not-reconcile-before-accepting-writes), [LIFE-14](lifecycle.md#life-14-restore-resurrects-revoked-credentials) | A restored deployment and the one it replaces both write; a restored collection deletes an object published after the backup; a revoked credential works again. | confirmed |
| 7 | [PUB-A1](publication.md#pub-a1-write-authority-is-confirmed-without-fencing-the-old-writer), [PUB-A2](publication.md#pub-a2-no-write-in-flight-is-an-unbacked-absence-read) | A surface can have two writers during a write-authority promotion. | confirmed |
| 8 | [PUB-P2](publication.md#pub-p2-a-failed-publication-leaves-its-pointers-installed) | A failed publication leaves its pointers in the store and its watermark pending; the next publication is blocked. | confirmed |
| 9 | [PUB-S1](publication.md#pub-s1-pruning-deletes-releasing-stages) | Pruning deletes the record of a release that is already public. | confirmed |
| 10 | [RUN-9](runtime.md#run-9-placement-copies-are-unfenced-and-the-last-copy-can-be-removed) | A placement can be deleted while it holds the only verified copy of live objects. | confirmed |
| 11 | [UP-9](upload.md#up-9-the-cleanup-alarm-deletes-on-the-deadline-alone) | The upload journal's cleanup alarm erases the record that fences an unresolved effect. | confirmed |
| 12 | [OCI-1](oci.md#oci-1-the-lock-and-fence-are-tested-by-reads-of-other-tables), [OCI-3](oci.md#oci-3-the-planner-stamps-rows-unreferenced-on-its-own), [OCI-4](oci.md#oci-4-manifest-delete-checks-roots-in-one-repository), [OCI-6](oci.md#oci-6-the-inventory-lease-token-is-derived-not-unique) | An OCI collection can delete a digest a tag names, skip the grace period, stamp a digest another repository tags, or trust an inventory that a stalled builder sealed empty. | confirmed for the writer side; see each entry |
| 13 | [LIFE-9](lifecycle.md#life-9-key-rotation-keeps-no-durable-record) | A key rotation run while a replica lacks the new key, or dropped early, leaves sealed rows no replica can open. | confirmed |
| 14 | [CACHE-2](cache.md#cache-2-scan-and-deletion-overlap), [CACHE-8](cache.md#cache-8-a-nar-job-runs-once-its-narinfo-jobs-are-merely-terminal), [CACHE-22](cache.md#cache-22-nothing-orders-a-dependencys-deletion-after-its-referrers), [CACHE-13](cache.md#cache-13-a-registry-index-advance-does-not-advance-the-cache-epoch) | A cache scan reactivates a deleted object's row; a NAR or a dependency is deleted under a served narinfo; a plan applies across a registry index advance and collects a newly rooted object. | confirmed; see each entry |
| 15 | [CACHE-18](cache.md#cache-18-deleted-bytes-are-never-returned-to-quota), [CACHE-19](cache.md#cache-19-a-steady-stream-of-uploads-starves-the-inventory), [CACHE-23](cache.md#cache-23-apply-waits-for-every-ticket-in-the-cache) | Collected bytes stay charged to the organization forever, and continuous uploads keep any inventory from beginning and any collection from applying. | confirmed |

## Pages

Items are numbered within their area and keep their numbers when the
specification is revised.

| Page | Area | Items | Entries |
| --- | --- | --- | --- |
| [sql.md](sql.md) | SQL transactions | `SQL-` | 5 |
| [effects.md](effects.md) | Object store and effects | `EFF-` | 12 |
| [coordination.md](coordination.md) | Clocks, leases, epochs, and jobs | `CO-` | 11 |
| [iam.md](iam.md) | Authorization and identity | `IAM-` | 14 |
| [kernels.md](kernels.md) | Retention and delivery kernels | `KER-` | 7 |
| [lifecycle.md](lifecycle.md) | Lifecycle | `LIFE-` | 15 |
| [authority.md](authority.md) | Storage authority | `AUTH-` | 6 |
| [cache.md](cache.md) | Binary cache | `CACHE-` | 28 |
| [oci.md](oci.md) | OCI registry | `OCI-` | 18 |
| [upload.md](upload.md) | Direct upload | `UP-` | 12 |
| [publication.md](publication.md) | Publication | `PUB-` | 29 |
| [control.md](control.md) | Control plane | `CTL-` | 18 |
| [runtime.md](runtime.md) | Runtime | `RUN-` | 10 |
