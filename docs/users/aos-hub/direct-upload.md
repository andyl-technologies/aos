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
The profile contains no secret values.

Set these operator-selected values and file paths before running the example:
`WORKER_NAME`, `BUCKET`, `DEPLOYMENT_ID`, `PUBLIC_ORIGIN`, `NATIVE_ORIGIN`,
`BULK_QUEUE`, `METADATA_QUEUE`, `MAX_PARALLEL_OBJECTS`, `BULK_MAX_INVOCATIONS`,
`METADATA_MAX_INVOCATIONS`, `PROFILE_FILE`, `INGRESS_KEY_FILE`,
`STORAGE_WORK_KEY_FILE`, `GUARD_KEY_FILE`, `JOURNAL_KEY_FILE`,
`S3_ACCESS_KEY_FILE`, and `S3_SECRET_KEY_FILE`.
Secret files must be ordinary owner-private files in trusted directories.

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
