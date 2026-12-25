# Configure hybrid direct uploads

Direct uploads use the hybrid topology: Native owns admission, quota/tenancy
checks, and logical publication, while the Worker grants exact multipart
`UploadPart` requests and verifies the closed private staging object before
promoting it into the public surface. Routine Worker redeploys keep direct
uploads working without an offline KV re-signing ritual while preserving signed
upload grants, digest verification, quota enforcement, abandoned-upload reaping,
and fail-closed finalization.

Build the source-based installer with `aos-dev build package
aos-hub-cloudflare`. Use one persistent provider credential through Wrangler's
existing `CLOUDFLARE_API_TOKEN` or browser login. The account provisioning
credential stays with provider tooling. The bucket-scoped R2 S3 pair is a
separate persistent runtime credential, supplied through owner-private files and
delivered only as Worker secrets. Native never receives that pair. Routine
deployments preserve existing omitted secrets; uploads do not mint new tokens.

## Prepare the deployment

Select the Worker name, public and private Native origins, deployment ID,
private R2 bucket, permanent bucket namespace, and two dedicated queue names
(one for bulk content verification and one for semantic metadata verification).
Use separate ingress, storage-work, physical guard, and durable journal keys.
Native and the Worker must share the ingress, storage-work, and guard keys for
their respective roles.

Store the managed R2 profile in the closed JSON format documented in
[`HybridDirectUploadDeployConfig`](../../../crates/hub/aos-hub-native/src/cloudflare.rs).
The profile contains no secret values and is shared by both the Worker
installer and Native `aos-hub serve`:

```json
{
  "deployment_id": "hub-prod-v1",
  "bucket_namespace": "hub-prod-r2",
  "account_id": "0123456789abcdef0123456789abcdef",
  "bucket_name": "aos-hub-surfaces",
  "credential_id": "r2-direct-upload-1",
  "credential_generation": 1,
  "secret_version_ref": "r2-direct-upload-v1",
  "checksum_algorithm": "sha256",
  "private_policy_id": "deployment-r2-private-stage",
  "clock_uncertainty_seconds": 2
}
```

Optional field: `"maximum_object_bytes"` (integer in `1..=17179869184`) caps
the maximum object size in bytes; when omitted, Native adopts the Worker's
configured `HUB_DIRECT_UPLOAD_MAX_OBJECT_BYTES` (default 5 GiB).

Set these operator-selected values and file paths before running the example:
`WORKER_NAME`, `BUCKET`, `DEPLOYMENT_ID`, `PUBLIC_ORIGIN`, `NATIVE_ORIGIN`,
`BULK_QUEUE`, `METADATA_QUEUE`, `MAX_PARALLEL_OBJECTS`, `BULK_MAX_INVOCATIONS`,
`METADATA_MAX_INVOCATIONS`, `PROFILE_FILE`, `INGRESS_KEY_FILE`,
`STORAGE_WORK_KEY_FILE`, `GUARD_KEY_FILE`, `JOURNAL_KEY_FILE`,
`S3_ACCESS_KEY_FILE`, and `S3_SECRET_KEY_FILE`.
Secret files must be ordinary owner-private files in trusted directories.

## Deploy the Worker

```sh
hybrid_config=(
  --name "$WORKER_NAME" --bucket "$BUCKET"
  --deployment-id "$DEPLOYMENT_ID"
  --external-url "$PUBLIC_ORIGIN" --native-origin-url "$NATIVE_ORIGIN"
  --direct-upload-profile-file "$PROFILE_FILE"
  --direct-upload-bulk-queue "$BULK_QUEUE"
  --direct-upload-metadata-queue "$METADATA_QUEUE"
  --direct-upload-maximum-parallel-objects "$MAX_PARALLEL_OBJECTS"
  --direct-upload-bulk-maximum-concurrent-invocations "$BULK_MAX_INVOCATIONS"
  --direct-upload-metadata-maximum-concurrent-invocations "$METADATA_MAX_INVOCATIONS"
)

./result/bin/aos-hub worker render-hybrid-config "${hybrid_config[@]}" > wrangler.toml
./result/bin/aos-hub worker install-hybrid "${hybrid_config[@]}" \
  --hybrid-ingress-key-file "$INGRESS_KEY_FILE" \
  --storage-work-key-file "$STORAGE_WORK_KEY_FILE" \
  --direct-upload-guard-key-file "$GUARD_KEY_FILE" \
  --direct-upload-journal-key-file "$JOURNAL_KEY_FILE" \
  --direct-upload-access-key-id-file "$S3_ACCESS_KEY_FILE" \
  --direct-upload-secret-access-key-file "$S3_SECRET_KEY_FILE"
```

The installer attaches the `HybridDirectUpload` journal Durable Object class,
provisions the R2 bucket and bulk/metadata queues (plus their dead-letter
queues), deploys the prebuilt hybrid Worker artifact, and pushes the configured
secrets.

## Configure the paired Native service

Pass the same secret-free profile JSON and the independent guard key to Native
`aos-hub serve --topology hybrid` (with `HUB_HYBRID_UPLOAD_MODE=direct`, the
default):

- `HUB_DIRECT_UPLOAD_PROFILE_FILE` (`--direct-upload-profile-file`): path to
  the secret-free `HybridDirectUploadDeployConfig` JSON file.
- `HUB_DIRECT_UPLOAD_GUARD_KEY_FILE` (`--direct-upload-guard-key-file`):
  owner-private file holding the HMAC key shared with the Worker's
  `HUB_DIRECT_UPLOAD_GUARD_KEY` secret. Must differ from
  `HUB_STORAGE_WORK_KEY_FILE` and `HUB_HYBRID_INGRESS_KEY_FILE`.

Native never receives `HUB_DIRECT_UPLOAD_R2_ACCESS_KEY_ID`,
`HUB_DIRECT_UPLOAD_R2_SECRET_ACCESS_KEY`, or `HUB_DIRECT_UPLOAD_JOURNAL_KEY`.
At admission and capability discovery time, Native queries the Worker's signed
storage-capabilities endpoint on `HUB_HYBRID_WORKER_URL`, verifies every
secret-free coordinate, private-stage policy digest, and runtime bound against
`HUB_DIRECT_UPLOAD_PROFILE_FILE`, and pins the Worker-derived credential
fingerprint and whole-profile digest into each session so mid-session secret
drift fails closed.

In hybrid topology, `HUB_HYBRID_UPLOAD_MODE=direct` fails fast at startup if
`HUB_DIRECT_UPLOAD_PROFILE_FILE` or `HUB_DIRECT_UPLOAD_GUARD_KEY_FILE` is
absent, malformed, or does not match `HUB_DEPLOYMENT_ID`. Deployments that do
not enable managed R2 direct uploads must explicitly set
`HUB_HYBRID_UPLOAD_MODE=worker_proxy`.

## Runtime safeguards

- **Signed grants and bounded expiry:** Every `UploadPart` capability is scoped
  to one session, part number, size, and checksum algorithm, bounded by the
  admission's deadline.
- **Independent verification before promotion:** Completed staging uploads are
  verified asynchronously by the dedicated bulk and metadata queues before the
  `HybridObjectGuard` Durable Object promotes the object into its final key.
- **Quota, tenancy, and cleanup:** Native enforces tenant quotas and IAM
  authorization on admission and completion, and runs the direct-upload reaper
  to clean up abandoned sessions.
- **No Native bulk fallback:** Hybrid direct-required operation keeps bulk
  payload bytes off the Native control plane.

See the [hybrid deployment runbook](../../maintainers/aos-hub-hybrid-deployment.md)
for Native server startup, secret rotation, and operational checks.
