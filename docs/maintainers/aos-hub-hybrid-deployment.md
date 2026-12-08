# Deploy a hybrid AOS Hub

This procedure creates a fresh Worker-fronted Native Hub. Native serves the
website and authoritative API from PostgreSQL. The public Worker serves object
bytes from its R2 binding and forwards bounded control requests to Native.
Native must have no R2 credential. The procedure assumes a new, empty Hub;
it does not convert an existing Worker HubDb or Native SQLite database.

Use one reviewed source commit for both artifacts. Keep the public origin,
Native origin, PostgreSQL instance, R2 bucket, deployment ID, and credentials
distinct for each environment. See the
[hybrid runtime topology](../engineering/hub/hybrid/README.md)
for the routing and storage contracts.

Concurrent OCI manifest uploads share one finalization claim per registry and
digest. Waiting uploads poll that claim without opening write transactions,
with increasing delays capped at 100 milliseconds and a ten-second wait budget.
An active SQL blob permits the waiting upload to attempt its own guarded
admission; physical object presence alone never authorizes completion. An upload
that does not converge within the bounded window returns a retryable error and
cleans up its own staging objects.

## Complete managed OCI metadata

The Managed R2 path keeps the existing 4 MiB manifest/index input limit. The
Worker hashes and parses the original client bytes before asking Native to
reserve their exact identity and cleanup address. Its completion request is an
empty closed control, not the original manifest. Runnable image configs use the
same storage-side parser and independent readback.

The guard holds the physical key while it checks pending mutations, reads the
actual R2 incarnation with an ETag condition, verifies the original SHA-256 and
size, and signs the parsed metadata under the separately installed direct guard
role. Native pins that role's reviewed source, script and clock policy. Each
canonical reply has a 4 MiB plus 64 KiB bound; generic storage-work limits remain
unchanged. Canonical metadata never substitutes for the original byte digest.

Native still requires repository-linked dependencies and exact placement
presence. The final transaction rechecks the live credential/IAM grant,
original reservation, current binding/writer and placement before updating the
catalogue and tag. A late or lost reply leaves an unresolved logical outcome;
retry the exact original with a current credential. A completed blob can be
read back at its canonical key without repeating materialization or its quota
charge, including after staging cleanup.

This path requires current independently accepted Managed R2 configuration.
It does not enable External S3 manifest staging, infer provider qualification
from metadata fixtures, or change Native-only and Worker-only byte validation.
Bounded signed closure and DSSE payload verification remain separate controls.

## Recover an ambiguous physical mutation

The R2 object guard persists a pending operation before visible PUT, multipart
completion or staging/claimed DELETE, then a terminal receipt before unlocking.
A lost response or restart between these steps leaves that object key fenced.
Visible mutations and storage-work HEAD observations remain blocked until the
operation is recovered. Other object keys can continue working.

A stored terminal receipt permits an exact replay without provider I/O; changed
operation payloads are rejected. Multipart completion retains the provider
upload identity and exact parts. The current ordinary PUT and staging-cleanup
helpers allocate fresh attempt identities: a new workflow invocation cannot
recover an earlier attempt unless it retained that identity. Explicit-operation
helpers support this replay, but workflow-wide identity retention and an
authenticated repair command remain incomplete.

Do not clear the pending claim based on an absent HEAD result, elapsed time,
lease expiry, or a restarted Worker. Those observations do not establish that
the dispatched provider operation has settled. Preserve the claim and provider
diagnostics, establish its terminal outcome with the provider, and persist its
matching terminal receipt before releasing the fence. Automatic provider
settlement and an authenticated repair command remain required before this
failure can recover without operator intervention. Terminal receipts must be
retained while Native can replay their action identities.

R2's documented Worker deletion API accepts keys without a conditional
argument; its consistency guarantee applies after the delete promise resolves.
See the [R2 Worker API reference](https://developers.cloudflare.com/r2/api/workers/workers-api-reference/#bucket-method-definitions).
The pending fence preserves safety while the provider outcome is unknown.
External S3 and its frozen cleanup endpoint still need the same mutation
boundary. R2 coverage requires an unchanged bucket attachment within one
deployment identity and all visible Hybrid writes using the guarded path.

## Prepare the paired deployment

1. Build `pkgs.aos-hub`, `pkgs.aos-hub-cloudflare`, and
   `pkgs.aos-hub-worker-dist` from the same commit. Record their store paths,
   the commit, and a unique `deploymentId`. Keep these paths until the
   deployment is qualified.
2. Create a PostgreSQL database near the Native service. Restrict its network
   access to Native. Configure TLS and backup through the database platform.
   Supply its URL through `aos.registry-hub.credentials.databaseUrl`.
3. Create the R2 bucket in the Cloudflare account that will run the Worker.
   The Native service receives neither an R2 binding nor an R2 API token.
4. Issue separate random values for the ingress and storage-work HMAC keys.
   Put the same ingress key in Native's `hybridIngressKey` credential and the
   Worker's `HUB_HYBRID_INGRESS_KEY` secret. Put the same storage key in
   Native's `storageWorkKey` credential and the Worker's
   `HUB_STORAGE_WORK_KEY` secret. Keep these keys distinct from release,
   session, route-reservation, and database credentials.
   Provision stable JWT and instance sealing keys through `jwtSecret` and
   `instanceSecretKey`. Every Native replica must use the same versions.
   Hybrid startup rejects an absent JWT or sealing-key file; it cannot generate
   these keys in an ephemeral local root.
5. Give the Native origin a private hostname and a certificate valid for that
   hostname. Configure the Worker to reach it over HTTPS. Restrict direct
   origin traffic at the network layer to Cloudflare and trusted probes;
   application ingress authentication remains mandatory. The probe hostname
   should be unused by clients and restricted to operators where the provider
   permits it.

Allow at least 600 seconds for release finalization at the Native service and
any intervening gateway. This operation checks the complete candidate and
installs its retained metadata before advertising release refs. The CLI gives
this operation a ten-minute deadline; ordinary API calls retain their shorter
request deadline.

Signed direct uploads are the default. For a storage binding without a
presigning endpoint, explicitly set `HUB_HYBRID_UPLOAD_MODE=worker_proxy` on
Native, or `aos.registry-hub.hybrid.uploadMode = "worker_proxy"` in the Nix
module. Clients then send upload bytes to the Worker; only bounded controls
reach Native. A failed direct upload never switches modes automatically.
Keep `direct` for deployments with signed upload URLs.

Configure `aos.registry-hub` on the Native host with `hybrid.enable = true`,
`externalUrl` set to the public Worker origin, `hybrid.originUrl` set to the
private Native origin, and `hybrid.workerUrl` set to a dedicated HTTPS probe
hostname on the same Worker. Keep this hostname attached when the public
hostname is added. Set `deploymentId`, `listen`, PostgreSQL and HMAC
credentials, TLS certificate and key, and the release evidence identities and
credentials required by the module. Provision route-reservation and domain-probe
credentials as for the existing Native service. The module passes the paired
URLs and credential file paths to `aos-hub serve --topology hybrid`.

Initialize the empty database with `aos-hub init` using the same
`HUB_DATABASE_URL_FILE` credential and root directory as the service. Migrate
once before opening traffic. The Native service retries startup while its
paired Worker is unavailable; it must become healthy without a manual restart
after the Worker starts. Keep public routing closed during this step.

The database URL file uses the same bounded private credential reader as Native
signing keys. Supply a regular, singly linked file owned by root or the service
user, with private permissions and a parent directory that other users cannot
write. The reader rejects symlinks, insecure metadata, oversized or changing
files, invalid UTF-8 and empty contents before connecting. Only trailing CR/LF
terminators are removed. Confirm these properties on the actual platform mount;
a configured secret mode alone does not prove its observed filesystem metadata.

Linux systemd credential views may show `0440` because the group bits represent
an ACL mask. The reader checks the opened file's ACL and accepts that mask only
when access is limited to root and the service user. Ordinary group-readable
files remain invalid. Archive signing inputs still require owner-only mode bits.

Release and channel receipt seeds use the same private credential reader. Their
UTF-8 standard-base64 text is trimmed before Ed25519 validation, and temporary
encoded buffers are zeroized after authority initialization. Mount separate
seeds for the two roles with distinct key IDs; public, symbolic or hard-linked
files are rejected before authority configuration.

## Native container artifact

The dedicated service image is exposed as `container-aos-hub-oci` and
`container-aos-hub-docker` in the flake. `container-aos-hub-index` coordinates
the amd64 and arm64 images; use the platform artifact supported by the selected
GCP runtime. Build the image and Worker from the same reviewed source commit.
The shared console package normalizes diagnostic store references before either
runtime hashes or embeds its assets. Verify that every immutable console URL in
Native's authenticated page is served by the Worker's local bundle; Native ELF
scrubbing must not change the bundle identity. Console asset bodies remain at
the edge and must not fall back to downloads from the Native origin.
Hybrid Native startup probes the paired Worker's authenticated capabilities
and rejects a missing or different console identity before opening its listener.
The image execs `/usr/bin/aos-hub serve` directly and has no initialized database,
credentials, or package-manager initialization step.

The separate initialization image is `container-aos-hub-bootstrap-oci` or
`container-aos-hub-bootstrap-docker`. It uses the service's binary and layers
and defaults to `/usr/bin/aos-hub init`. Register it as a bootstrap job with the
same database URL file, then execute it explicitly before opening public traffic.
For root initialization, set `HUB_BOOTSTRAP_ROOT_EMAIL` and
`HUB_BOOTSTRAP_ROOT_PASSWORD_FILE` to an owner-private password file. The image
contains no credential values. Deploying the job does not execute initialization;
do not execute it on every service release, because `init` can update an existing
root password. Its temporary local root is disposable when using PostgreSQL.

The service image defaults to `HUB_TOPOLOGY=hybrid`, `HUB_ROOT=/tmp/aos-hub`, and
`HUB_LISTEN=0.0.0.0:8080`. Supply `HUB_EXTERNAL_URL`, the paired origins and
deployment identity, PostgreSQL, release authority, and the credential-file
variables documented by `aos-hub serve --help`. Configure the platform's
listener port to match `HUB_LISTEN`. Platform TLS termination may front the
HTTP listener; signed hybrid ingress still authenticates each request.

Set `HUB_DNS_JSON_ENDPOINT` to an HTTPS DNS-over-JSON resolver (the systemd
module defaults to `https://dns.google/resolve`). Route-reservation and
domain-probe credential manifests are required before serving, even when the
new instance has no custom domains.

Mount credentials as read-only regular files with private permissions, owned
by root or the workload user, beneath a directory that is not writable by
other users. Set `HUB_JWT_SECRET_FILE` and `AOS_HUB_SECRET_KEY_FILE` to stable
external keys, along with the two paired HMAC key-file variables. The temporary
root is disposable in hybrid because PostgreSQL and the Worker own state; the
sealing key must not live there. Run `init` as a separate operator operation
against the same PostgreSQL URL before admitting requests. Native-only
containers explicitly set `HUB_TOPOLOGY=native` and mount a persistent
owner-private `HUB_ROOT` for SQLite and local object storage.

The GCP application registration must bind the service artifact, listener,
private credential files, and Cloud SQL connection. These platform resources
are owned by the companion infrastructure configuration; the AOS image does
not provision them. Run `nix-build -A checks.fleet.hub-native-container` to
qualify the image in AOS-built containerd/runc before deploying it.

## Render and deploy the Worker

The packaged `aos-hub-cloudflare` binary contains the matching Worker artifact.
Render a profile with `aos-hub worker render-hybrid-config`:

```sh
installer="$(nix build -f . pkgs.aos-hub-cloudflare --no-link --print-out-paths)"
worker_dist="$(nix build -f . pkgs.aos-hub-worker-dist --no-link --print-out-paths)"
wrangler="$(nix build -f . pkgs.miniflare --no-link --print-out-paths)/bin/wrangler"

mkdir -p hybrid-worker
cp "$worker_dist/shim.mjs" "$worker_dist/index.wasm" hybrid-worker/
cp -r "$worker_dist/assets" hybrid-worker/assets
"$installer/bin/aos-hub" worker render-hybrid-config \
  --name "$worker_name" --bucket "$r2_bucket" \
  --deployment-id "$deployment_id" \
  --external-url "$public_origin" \
  --native-origin-url "$native_origin" \
  --domain "$probe_hostname" --serve-assets \
  > hybrid-worker/wrangler.toml
```

Supply the values named above from the reviewed environment plan. Inspect the
generated profile: it has one R2 bucket binding, no HubDb Durable Object, no
session KV or job Queue, and `HUB_TOPOLOGY = "hybrid"`. Use an operator's
Cloudflare deployment identity with the intended account. The first deployment
attaches only the unused probe hostname. Upload the two HMAC secrets immediately
afterward; requests fail closed until both exist. Do not put secrets in
`wrangler.toml` or `.dev.vars` for a hosted deployment.

```sh
cd hybrid-worker
"$wrangler" deploy --config wrangler.toml
"$wrangler" secret put HUB_HYBRID_INGRESS_KEY --config wrangler.toml
"$wrangler" secret put HUB_STORAGE_WORK_KEY --config wrangler.toml
```

The secret commands prompt for values and each publishes a Worker revision;
enter the independently managed keys. If deploying a new Worker name, create
the R2 bucket before `deploy`. Preserve the same secrets on routine updates
unless carrying out a planned paired key rotation.

## Qualify before opening traffic

Check the deployment identity and both private protocols before attaching the
public hostname. An unauthenticated direct request to Native must return 401.
An unsigned storage capability request must return 401. A signed capability
probe from Native must report the exact deployment identity and supported
protocol. A mismatch keeps Native unready; it must not silently use local
storage. The supported operations must include `inspect_metadata_objects` for
batched channel refresh. Verify the Worker can reach the Native TLS hostname
and return a healthy response through the probe hostname.

Run `nix-build -A checks.fleet.hub-hybrid` for the four-VM contract test. The
client, PostgreSQL Native Hub, Miniflare/workerd Worker with R2 emulation, and
Garage S3 service run on separate machines. Both hybrid and Worker-only comparison
run through the pinned direct Worker runner with persistent real bindings; the
Worker-only case includes HubDb SQLite, request shards, KV, queues and rate
limits. The S3 fixture checks purpose-scoped
credential validation, inventory admission, and full, ranged, and HEAD reads
through Native authorization and Worker streaming. For the hosted environment,
exercise the same browser, CLI, Nix cache, publication, OCI, parallel upload,
inventory, and failure paths with representative release data. Record
p50/p95/p99 page time to first byte, upload impact, Worker and Native request
counts, SQL pool use, and cross-cloud bytes. The [hybrid acceptance gates](../engineering/hub/hybrid/implementation-and-validation.md)
apply before promoting the environment.

Native logs each storage-work terminal result with its operation, attempts,
serialized plan bytes, validated result bytes, and Worker source-byte count.
Indexing events also carry a task-scoped `index_run` and `registry_id`; release
walks add `release` and `tag_oid`. Group by run and release before summing.
Keep registry preload and channel work, which lacks a release field, in a
separate shared total. Completion events record the run outcome and release
snapshot reuse, including warm walks with no remote calls.

Multiply `request_bytes` by `attempts` to measure offered plan bytes including
retries. This is serialized application payload, not a provider network bill:
transport failures may prevent delivery, canceled calls have no terminal
result, and TLS/HTTP framing is excluded. `response_bytes` counts only validated
terminal results; rejected and retry response bodies are excluded. The fleet
report retains these distinctions and verifies exact signed release tags in
PostgreSQL, alongside the object-body exclusion checks.

Cross-mode index comparisons retain signed source timestamps, release and tag
identities, artifact metadata and channels. Container roots, closure members,
layers, provenance and evidence are compared when present. Each mode must have
a positive index generation and a valid retention digest. That digest binds local placement IDs,
observation times and incremental publication history, so its bytes differ
between deployments. Compare the signed contents independently of that local
retention identity.

The separate `hybrid storage exchange accounting` event records each plan's
`exchange_attempts`, total `offered_plan_bytes`, `observed_body_bytes`,
`discarded_status_responses`, elapsed time, and final outcome. It is emitted on
success, error, or cancellation after plan encoding, including malformed
responses and response chunks observed before a limit or read failure. Sum
these events independently of the terminal-result counters; adding both would
double-count successful traffic. They inherit the index run and release context.

`discarded_status_responses` counts HTTP error replies dropped without consuming
their bodies. `observed_body_bytes` excludes those bodies, internal client
prefetch, and framing; it is an application observation, not total inbound wire
usage. Offered plans include attempts whose transport may never deliver them.
Use provider network telemetry for billed bytes. Plans, credentials, and object
contents are not included in the accounting event.

Channel refresh batches up to 32 partitions per storage-work call. A warm
registry with two branches needs sixteen channel batches plus its HEAD and
refs checks when documents fit in one page per batch. Larger metadata pages
require additional calls. The fleet fixture verifies a signed populated
channel, bounded warm-refresh call and plan-byte totals, and pagination of
maximum-sized documents through the external S3 adapter. Worker source-byte
counts include documents read concurrently but deferred to the next page;
those documents may be read again on continuation.

For an operator-triggered refresh, run `aos-hub index` with the same database,
deployment identity, and storage-work credentials as the Native service:

```sh
HUB_TOPOLOGY=hybrid \
HUB_DATABASE_URL_FILE="$database_url_file" \
HUB_DEPLOYMENT_ID="$deployment_id" \
HUB_HYBRID_WORKER_URL="$probe_origin" \
HUB_STORAGE_WORK_KEY_FILE="$storage_work_key_file" \
HUB_SECRET_VERSION_MANIFEST_FILE="$secret_version_manifest_file" \
aos-hub index "$registry_slug"
```

Omit the registry slug to refresh all registries. Run as the workload user
with owner-private credential files; omit the secret manifest when no external
provider credentials are needed. The command verifies the paired Worker's
capabilities before indexing and returns a nonzero status if a registry fails.
Native-only indexing uses `HUB_TOPOLOGY=native` and its local storage adapter.

Only after those probes and recovery checks pass, render the same profile with
both `--domain "$probe_hostname"` and `--domain "$public_hostname"`, then
deploy it. This is the public cutover. Immediately verify public `/-/health`,
`/login`, and an authenticated `/-/instance` page. The health probe must
reach the Native handler through signed hybrid ingress under the configured
public authority. Direct origin probes need a valid ingress assertion for an
empty `GET /-/health`; neither an unsigned transport refusal nor an intermediary
404 establishes Native health. `/healthz` remains a local compatibility alias.
If qualification fails, keep or return the public route to the previous deployment.
Do not point a Worker-only HubDb deployment at this PostgreSQL state, or switch a Native
service to hybrid as an implicit data migration. For a fresh staging reset,
retain the old environment separately until its required data is republished
or a restore has been verified.

## Reconcile external physical authority and clock recovery

Deliver an existing root-reviewed desired physical authority decision from SQL
to the paired Worker metadata ledger with `aos-hub authority-control-sync`:

```sh
HUB_DATABASE_URL_FILE="$database_url_file" \
HUB_HYBRID_WORKER_URL="$probe_origin" \
HUB_DEPLOYMENT_ID="$deployment_id" \
HUB_STORAGE_WORK_KEY_FILE="$storage_work_key_file" \
HUB_EXTERNAL_GUARD_NAMESPACE_ID="$guard_namespace_id" \
HUB_EXTERNAL_STORAGE_EXECUTOR_ID="$storage_executor_id" \
aos-hub --root /var/lib/aos-hub authority-control-sync \
  --authority-id "$authority_id"
```

This command synchronizes existing `StorageAuthorityService` plan/apply
decisions and verifies fresh nonce-bound watermarks before acknowledging them
in SQL. It never creates equivalence assertions, reads provider credentials, or
enables external deletion. Higher blocked or retired floors can reconcile across
undelivered intermediate admissions via `DenyFromWatermark`; restored SQL behind
a newer remote watermark remains blocked.

For a dedicated external authority issuer using journal format 3 with an
immutable `clock_recovery` policy, recover an unresolved clock session after
stopping the issuer:

```sh
aos-hub-authority inspect-clock-session --configuration "$config" --output "$plan"
aos-hub-authority sign-clock-resolution --policy "$policy" --plan "$plan" \
  --reviewer-seed "$reviewer_seed" --output "$review"
aos-hub-authority resolve-clock-session --configuration "$config" \
  --review "$review" --output "$receipt"
aos-hub-authority serve --configuration "$config" --clock-resolution "$receipt"
```

Each step requires owner-private files and an exclusive lock on the pinned
journal inode. Passing the largest lease expiry closes only the old admission
window; it does not prove provider drain or settle unknown effects.

## Install reviewed mirror acceptance

Managed R2 mirroring, pack inspection, and live mirror delivery each require
independently reviewed acceptance artifacts beyond direct-upload acceptance.
Configure mirror reviewer trust and the separate KV namespace when rendering or
installing the Worker with `aos-hub worker render-hybrid-config` or
`install-hybrid` using `--mirror-qualification-public-key-file`,
`--mirror-acceptance-namespace-id`, and `--direct-upload-guard-key-file`.

Publish already-reviewed hosted artifacts without redeploying the measured
Worker:

```sh
aos-hub worker activate-hybrid-mirror \
  --direct-upload-guard-key-file "$guard_key" \
  --mirror-acceptance-file "$mirror_acceptance" \
  --mirror-pack-acceptance-file "$pack_acceptance"

aos-hub worker activate-hybrid-mirror-live \
  --direct-upload-acceptance-file "$direct_acceptance" \
  --direct-upload-guard-key-file "$guard_key" \
  --mirror-acceptance-file "$mirror_acceptance" \
  --mirror-pack-acceptance-file "$pack_acceptance" \
  --mirror-live-acceptance-file "$live_acceptance"
```

Omit `--mirror-pack-acceptance-file` when activating ordinary mirroring without
pack inspection. Both commands authenticate the running Worker's source, script
version, and profile through protected discovery before writing version-scoped
KV records; changing the deployment requires fresh measurements and review.

## External S3 conformance and R2 cache GC versions

Run the bounded operator-side S3 provider conformance experiment before
independent provider review using `aos-hub-provider-conformance`:

```sh
aos-hub-provider-conformance run \
  --config-file operator-config.json \
  --journal-directory new-provider-run \
  --output new-provider-observations.json

aos-hub-provider-conformance status --journal-directory new-provider-run
```

The JSON configuration names the HTTPS `endpoint`, `bucket`, `staging_prefix`
(ending in `.aos-direct-upload`), owner-private `credential_file`,
`private_policy_file`, `policy_review_file`, `policy_review_sha256`, and
optional `tls_ca_file`. Retries and redirects are disabled; unknown mutations
remain retained in the private journal, and `status` reads retained state
without issuing provider requests.

For Managed R2 cache garbage collection, every deletion plan requires the
provider upload incarnation captured by a complete cache inventory (matching
bytes, hash, and ETag alone do not identify a specific upload). Rescan legacy
versionless R2 inventories before creating new deletion plans, and abandon any
pending legacy versionless R2 job explicitly before scheduling fresh versioned
work.
