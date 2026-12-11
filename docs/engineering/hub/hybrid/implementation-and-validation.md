# Implementation and validation

Hybrid is a third, explicit Hub deployment mode alongside Native-only and
Worker-only. All three modes share one canonical Hub API and domain service;
hybrid does not fork business rules or database queries into the edge Worker.

## Code boundaries

| Crate | Hybrid responsibility |
| --- | --- |
| `crates/hub/aos-hub-service` | Canonical HTTP/Connect-JSON router, IAM, authorization, indexer, publication, and retention/GC domain logic. |
| `crates/hub/aos-hub-db` | PostgreSQL and SQLite `Database` backends, schema migrations, and the shared, runtime-neutral `StorageWorkPlan` / `StorageWorkOperation` wire protocol (`src/storage_work.rs`). |
| `crates/hub/aos-hub-native` | The `aos-hub` binary: `--topology hybrid` / `HUB_TOPOLOGY=hybrid` serving against PostgreSQL, verified edge ingress context, background orchestration, remote storage-work client, and Cloudflare Worker configuration/activation commands. |
| `crates/hub/aos-hub-worker` | Public edge ingress (`HUB_TOPOLOGY = "hybrid"`), static console assets, safe public caching and shielding, object byte paths, direct-upload staging/verification, Durable Object mutation guards, and the `/_internal/storage/v1/*` executor. |
| `crates/hub/aos-hub-console` | Shared web console bundle built from the same commit for both Native and Worker; Native checks the Worker's `console_asset_version` capability before opening its listener. |

Storage access crosses the runtime boundary through typed storage-work ports
rather than raw bulk object fetches:

- **Indexing and inspection:** `aos-hub-service` drives indexing through
  `SurfaceFetch` (including `fetch_metadata_batch`) and typed inspection
  operations. Native-only and Worker-only use in-process adapters; hybrid uses
  the remote storage-work client in `aos-hub-native/src/storage_work.rs` to
  execute batched metadata reads (`inspect_metadata_objects`), documentation
  parsing (`inspect_documentation`, `inspect_documentation_content`), Git and
  pack inspection, and streaming hashes beside storage. Native validates every
  remote result before committing SQL.
- **Mutations, uploads, and GC:** Direct uploads, inline visibility writes,
  OCI manifest/blob publication, inventory scans, mirroring, and conditional
  deletes route bulk bytes through Worker storage adapters and per-key mutation
  guards while Native retains admission, quota, revision fencing, and SQL
  commits.
- **Deployment packaging:** Companion infrastructure owns GCP Native service
  and Cloud SQL provisioning alongside Cloudflare R2 buckets, upload CORS,
  lifecycle rules, queues, and automated credential bootstrap described in the
  [deployment contract](state-deployment-and-portability.md#cloudflare-resource-provisioning).
  AOS publishes the container images (`container-aos-hub-oci`,
  `container-aos-hub-bootstrap-oci`) and Worker profile renderer
  (`aos-hub worker render-hybrid-config`). Native and Worker negotiate protocol
  versions, console asset identity, and deployment identity at startup; a
  mismatch fails readiness closed.

## Validation suites and acceptance gates

Local contract coverage runs against source-built components separately from
hosted provider qualification:

- Active `checks.fleet` Hub suites cover container packaging, OCI distribution,
  and native Hub workflows: `checks.fleet.hub-native-container` (qualifies the
  Native Hub container image in AOS-built containerd/runc),
  `checks.fleet.hub-oci`, `checks.fleet.native-hub-apm-smoke`, and
  `checks.fleet.native-hub-release-pipeline`.
- `tests/fleet/hub-hybrid.nix` and `tests/fleet/hub-hybrid-postgres.nix` define
  multi-VM hybrid contract tests with separate client, PostgreSQL Native Hub,
  Miniflare/workerd Worker with R2 emulation, and Garage S3 machines, comparing
  hybrid against Worker-only on the same signed fixtures. Both files are
  currently excluded from `checks.fleet` auto-discovery in `tests/checks.nix`
  (`excludedFleetFiles`) while the direct-external S3 fleet qualification
  harness is stabilized; direct-external runs invoke `hub-hybrid.nix`
  explicitly with `externalDirect = true` through
  `tests/fleet/_hub-hybrid-runtime.nix` and
  `tests/fleet/_hub-direct-development.nix`.
- Rust unit and integration tests across `aos-hub-db`, `aos-hub-service`,
  `aos-hub-native`, and `aos-hub-worker` verify protocol codecs, fencing,
  idempotency, and failure modes.

Hosted staging and production promotion requires measured evidence on the real
Cloudflare Worker, Cloud SQL PostgreSQL, and R2/S3 providers covering browser
pages, parallel multipart uploads, large immutable downloads, full release
indexing, inventory, mirroring, and GC. Record p50/p95/p99 TTFB, throughput,
errors, SQL pool usage, cross-cloud request counts, bytes per network boundary,
cache hits, Worker CPU/duration, and object-store requests against the
Worker-only and Native-only baselines:

- **Authenticated page latency:** Warm authenticated pages target p95 TTFB
  below 500 ms and p99 below 1 s from the primary test region; concurrent
  uploads may not raise p95 by more than 25% over the no-upload baseline.
- **Zero bulk transit through Native:** No complete NAR, image, bundle, OCI
  layer, upload body, or mirror copy transits Native. GCP outbound traffic is
  bounded plans and control responses; inbound traffic is bounded projections
  and verification inputs. Application byte accounting retains offered plan
  bytes and observed response-body bytes on cancelled or rejected exchanges,
  separately from validated-result and storage-source counters, and marks
  discarded unread HTTP error bodies. Provider network telemetry remains
  authoritative for billed wire bytes across R2 and S3 boundaries.
- **Bounded, parity-checked indexing:** Indexing batches cross-cloud calls,
  parses large bundles beside storage, and produces identical authoritative
  indexes across Native-only, Worker-only, and hybrid from the same signed
  fixtures.
- **Concurrent uploads and fail-closed isolation:** Uploads do not serialize
  through a single Durable Object or SQL transaction while bytes move. Public
  immutable cache hits may survive a Native outage only when identity and
  authorization are independently valid; authenticated control, private reads,
  and stale binding generations fail closed.

### External admission scale and safety

Managed external execution is a separate launch gate that requires declaring
the execution policy, protocol/key boundaries, and workload envelopes before
qualification. Metadata publication, Watermark checks, or SQL acknowledgement
alone do not satisfy it.

For `bounded_lease`, record configured TTL `T`, actual renewal interval `R`,
min/max TTL, qualified clock and dispatch uncertainty, maximum active exact
renewal cohorts `C` (scoped by association, purpose, executor, prefix, and
effect), cold-start fanout, retry bounds, and issuer RPC/CPU/commit headroom.
Steady renewal approximates `C/R` calls/s (early refresh or jitter can make
`R < T`, and cold isolates increase fanout). Qualification covers:

- Steady traffic at maximum `C` with the shortest TTL (checking coalescing and
  concurrent control/cutoff latency) and with the largest TTL plus attestation
  expiry cap (establishing the longest revocation window).
- Simultaneous cold cohorts, regional/isolate startup, and retry storms with
  recorded queue wait, p50/p95/p99 latency, signature CPU, bytes, and SQLite
  commits—without assuming a fleet-wide cache or unbounded retries.
- Many independent keys plus worst-case per-key/session bursts, small writes,
  and parallel multipart parts, verifying no per-effect issuer round trip and
  no serial streaming gate.
- Issuer outage through token expiry, verifier/key rotation, clock lag or
  rollback, and executor pause at the final expiry check, failing closed when
  bounds cannot be established.
- Fault injection for pre/post-issuance denial, lost replies, stale leases,
  same-generation forks, cutoff/reopen, credential rotation with unknown late
  I/O, duplicate part attempts, session freeze against in-flight parts,
  receipt-persistence failure, byte-identical recreation, SQL restore, and
  runtime restart. Neither HEAD nor TTL may settle an unknown effect.
- All-writer audit across Native-only, Worker-only, and hybrid producers,
  issuer key isolation, refusal of direct final-key presigned PUTs, and
  lifetime-preserving partition history. Authority-wide drain requires complete
  partitioned guard-directory settlement rather than SQL or provider listing.

Qualify `immediate_reservation` separately for any strict purpose, including
Begin/Settle rates, unresolved accounting, and generation rollover costs.
Neither policy enables external DELETE until every visible writer, frozen
claim/receipt chain, and actual provider deletion semantics are qualified.

### Direct-upload launch gates

Qualify the actual Managed R2 and external S3/R2 providers independently on the
real deployed Worker and publisher CLI:

- **Staged multipart correctness:** Exercise parallel out-of-order parts, sparse
  resume after restart, exact replay, changed input/geometry rejection,
  checksum corruption, embedded completion errors, lost create/close/promote/abort
  replies, receipt-persistence failures, and same-number part replacement.
  Verify signed `UploadPart` URLs fail after Complete and Abort (including
  in-flight races) and that unknown state survives expiry, SQL restore,
  credential rotation, and provider HEAD/listing.
- **Metadata throughput and zero Native bulk:** Run the publisher with
  thousands of small metadata files and large multipart objects, recording
  active transfers, spool memory, grant/control bytes, provider request counts,
  batch refusals, stage latency, and dependency barrier ordering. Browser gates
  verify exact-origin CORS, required checksum headers, ETag exposure, and
  expired grants. Verify Native refuses body routes before polling even with
  forged headers, and that GCP traffic stays metadata-sized with no silent
  proxy fallback.
- **Foreground and queued verification:** Qualify foreground and queued
  profiles separately on the actual Worker runner and provider, including an
  object above the foreground budget, consumer restart, lost enqueue/completion
  replies, conditional-read source replacement, Native authorization
  revocation, expired machine delegation, and whole-invocation wall/CPU/memory
  measurements. Measure batched metadata queue sends and read-evidence pages
  alongside actual concurrency.

## Failure and recovery checks

Inject Native origin outage, PostgreSQL outage, Worker storage-executor outage,
R2/S3 timeout, stale placement revision, expired work plan, partial multipart
upload, duplicate result delivery, cache eviction, and Worker revision mismatch.
Verify idempotent retries, stale-result rejection, GC root safety, private
cache isolation, operator visibility into stalled jobs, and end-to-end request
correlation across edge, Native, PostgreSQL, storage executor, and object store
without logging credentials or private object contents.
