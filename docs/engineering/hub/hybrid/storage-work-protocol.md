# Hybrid storage-work protocol and workflows

In `hybrid` mode, Native holds no R2 credentials and never proxies bulk object
bodies. All object inspection, bounded projection, inventory listing, and
guarded R2 mutation flow through a closed, HMAC-authenticated storage-work
protocol between `aos-hub` (Native) and `aos-hub-worker` (Cloudflare Worker).

## Authenticated work plans

Every Native-to-Worker storage call sends a canonical JSON `StorageWorkPlan`
signed with `StorageWorkKey` (`crates/hub/aos-hub-db/src/storage_work.rs`). The
Worker rejects any plan whose MAC, `deployment_id`, freshness window
(`issued_at` / `expires_at`), placement prefix, binding snapshot revision, or
operation size bounds fail validation.

Native separates interactive request traffic from background maintenance
concurrency in `RemoteStorageWorkClient`
(`crates/hub/aos-hub-native/src/storage_work.rs`) with configurable timeouts so
large `InspectSha256` or `ComposeOciBlob` calls do not starve user requests.

## Closed operation set

The storage-work protocol is intentionally closed — never arbitrary SQL or
arbitrary remote execution:

- **Metadata and bounded inspection:** `Head`, `ListPrefix` (paginated),
  `ReadBounded` (small verified metadata files such as narinfo, manifests, and
  index files), `InspectMetadataObjects` (executed concurrently across 32-path
  chunks during channel partition refresh), `InspectCanonicalImageMetadata`
  (reads and hashes canonical release-surface `aos.image.metadata/v2`
  documents up to 4 MiB beside storage and returns only the compact indexer
  projection plus exact raw SHA-256 so multi-hundred-KiB image metadata never
  crosses the Native-Worker boundary raw), `InspectGitObject` /
  `InspectGitObjects` (up to 32 sorted OIDs per plan with automatic fallback to
  the legacy 8-OID limit during rolling deploys and bisection on 256 KiB
  response caps; stage-wide OID preloading coalesces reads by 2-hex bundle
  shard), `InspectDocumentation` / `InspectDocumentationObjects` (batched,
  paginated native documentation index-field verification with automatic
  fallback to per-artifact `InspectDocumentation` on older Workers during
  rolling deploys), `InspectDocumentationContent`, `InspectSha256`,
  `InspectOciRange`, `InspectReleaseCatalogRange`, `InspectOciInventoryHash`,
  and `InspectGitTreeEntries` / pack-index tree projection.
- **Guarded writes and composition:** `PutBounded`, `CreateMultipart`,
  `CompleteMultipart`, `AbortMultipart`, `ComposeOciBlob`, `CopyPlacementObject`,
  and `DeleteObject` / `DeleteStagingObject` (each routed through
  `HybridObjectGuard`).
- **Binding custody and probes:** Single-credential capability probes return
  purpose-scoped evidence without publishing an unverified binding.

## Guarded mutations (`HybridObjectGuard`)

Visible R2 writes, multipart completions, and staging/claimed deletes serialize
through the per-key `HybridObjectGuard` Durable Object
(`crates/hub/aos-hub-worker/src/hybrid_object.rs`, `hybrid_object_state.rs`):

1. Persist a `PendingIntent` with its deterministic `operation_id`, monotonic
   attempt stamp (`x-amz-meta-aos-guard-attempt`), and `dispatched_at` mark
   before calling R2.
2. Execute the provider call and persist a terminal receipt before unlocking the
   key.
3. On retry with the same `operation_id`, replay the stored terminal receipt
   without repeating provider I/O; reject mismatched payloads.
4. On crash or lost reply, hold the key fenced and settle via alarm-driven
   readback (`settle_unknown_mutation`) or immediate `NotPerformed` settlement
   when no dispatch mark was recorded.

## Direct uploads

`DirectUploadService` keeps large client uploads off Native while enforcing
every integrity and tenancy check.

In `hybrid` topology, `HUB_HYBRID_UPLOAD_MODE=direct` (the default) uses a
single declarative, secret-free configuration contract on Native:

- `HUB_DIRECT_UPLOAD_PROFILE_FILE` (`HybridDirectUploadDeployConfig` JSON) pins
  every non-secret managed R2 coordinate, private-stage policy commitment, and
  clock/runtime bound without expiring offline qualification artifacts.
- `HUB_DIRECT_UPLOAD_GUARD_KEY_FILE` supplies the independent physical-guard
  HMAC key shared with the Worker's `HUB_DIRECT_UPLOAD_GUARD_KEY` secret and
  distinct from `HUB_STORAGE_WORK_KEY_FILE`.
- Startup fails closed whenever `HUB_HYBRID_UPLOAD_MODE=direct` omits either
  file, provides malformed JSON, reuses the storage-work key as the guard key,
  or mismatches `HUB_DEPLOYMENT_ID`. Deployments without signed direct uploads
  must explicitly select `HUB_HYBRID_UPLOAD_MODE=worker_proxy`.
- Native never holds R2 S3 credentials; on each invocation it queries the
  Worker's signed storage-capabilities endpoint, checks every declared
  coordinate and deterministic runtime qualification digest fail-closed, and
  pins the Worker-derived `credential_fingerprint` into each admitted session.

1. **Admission:** Native authenticates the caller, checks IAM permissions and
   org quota, reserves a session and quota slot in PostgreSQL, and issues a
   short-lived signed upload grant pinned to the session, placement, expected
   size, and digest. In legacy `worker_proxy` mode, objects strictly larger
   than `MAX_WORKER_PROXY_OBJECT_BYTES` (64 MiB, `crates/hub/aos-hub-api/src/limits.rs`)
   fail closed before streaming; objects larger than 64 MiB require
   `HUB_HYBRID_UPLOAD_MODE=direct` (up to `MAX_SINGLE_DIRECT_OBJECT_BYTES` =
   5 GiB single PUT or direct multipart).
2. **Data transfer:** The client streams parts directly to the Worker / R2
   staging address (`direct` mode by default, or `worker_proxy` when presigning
   is unavailable). Each presigned `UploadPart` binds `content-length`, `host`,
   and the SigV4 `x-amz-content-sha256` header (64-character lowercase
   hexadecimal SHA-256) rather than S3 flexible checksum headers
   (`x-amz-checksum-sha256` / `x-amz-checksum-algorithm` / `<ChecksumSHA256>`),
   because Cloudflare R2 rejects `x-amz-checksum-sha256` on `UploadPart` with
   `501 Not Implemented` while natively enforcing `x-amz-content-sha256` on
   every part upload. The Worker independently streams and verifies part sizes
   and SHA-256 digests without double-buffering payloads in JavaScript.
3. **Finalization and server-side promotion:** After private staging completes,
   dedicated bulk/metadata verification checks the staged bytes and the Worker
   promotes the verified private-stage object into its final public key via
   server-side `UploadPartCopy` (`presign_direct_upload_part_copy`) serialized
   through `HybridObjectGuard`. Native checks the signed guard evidence,
   re-verifies the live credential, IAM grant, binding, and placement in
   PostgreSQL, and atomically commits the catalog row and quota accounting.
4. **Cleanup and reaping:** Expired or aborted sessions are reaped by
   owner-fenced background jobs that remove staging objects and release
   uncommitted quota reservations.

## Indexing, OCI, and garbage collection

- **Registry indexing:** Native drives the indexing schedule and runs
  `aos-registry-format` trust verification and anti-rollback checks over
  bounded metadata fetched through storage work. Concurrent index runs for the
  same `(registry_id, placement_id)` serialize through an in-process
  single-flight gate (coalescing only followers that entered before the leader
  started reading storage) and coordinate across replicas via a
  `registry_index_build_heads` lease (periodic background ticks skip cleanly
  when busy, while explicit/post-publish callers surface retryable contention
  without regressing index state). Native auto-claimed build leases keep a
  300 s crash-recovery expiry and renew every 60 s from a scoped background
  heartbeat task aborted on completion, error, cancellation, or panic so long
  cold legacy reindexes remain fenced without weakening crashed-replica
  recovery. Content-verified `deployment_r2` inspection
  bursts reuse the fetcher's post-execution verified placement/binding fence
  for a short TTL after an initial live SQL check, while external bindings,
  evidence-producing reads (`Head`, `InspectSha256`, OCI ranges, pack-index
  verification), mutating plans, retries, and final snapshot commits always
  recheck SQL live. Failed index runs preserve the previous committed index.
- **OCI distribution:** Concurrent manifest uploads coalesce on a registry +
  digest finalization claim in PostgreSQL. Blob composition and range/digest
  verification execute on the Worker; Native owns repository tags, manifest
  references, and OCI GC runs.
- **Binary cache GC and replication:** Native owns retention root evaluation,
  epoch-fenced GC planning, and write tickets; the Worker performs bounded
  inventory scans, placement copies, and guarded deletes.
- **Upstream pull-through mirroring:** Core native mirroring
  (`crates/hub/aos-hub-native/src/mirror.rs`) runs directly from Native when
  configured on a registry.
