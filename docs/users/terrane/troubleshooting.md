# Troubleshooting Terrane

Start with the process exit code or HTTP status code — Terrane fails closed
with distinct error classes before taking destructive action. See
[Exit codes](reference-cli.md#exit-codes) for the full numeric table.

## Common local CLI errors

- **`badValue` on `--store http://...` (exit `2`)**: `terrane` only accepts
  `file:///`, `s3://`, `gs://`, and `https://` store URLs. Configure TLS on
  `terraned` (and export `SSL_CERT_FILE=/path/to/ca.pem` for a local CA) rather
  than using plaintext `http://`.
- **Refused unsupported entry on `terrane commit` (exit `3`)**: Terrane trees
  store only regular files (with owner-execute `0100`), symlinks (`<= 4095`
  bytes), and directories. Remove or exclude FIFOs, Unix sockets, device nodes,
  files over 256 MiB, or invalid filenames before committing.
- **Refused `terrane checkout` target (exit `3`)**: `checkout` refuses any
  non-empty directory, regular file, or symlink at the destination path. Point
  it at a new or empty directory.
- **`terrane-compact` ignores commits written without `--token`**: Direct
  `file://` commits without `--token` use an ephemeral self-signed key so you
  can work locally with zero setup. `terrane-compact` only folds WAL segments
  signed by tokens from its configured `--issuer-key` list; use a store where
  writers pass `--token` when running compaction and `terraned`.

## Startup conditional-write probe failed

**Symptoms**: `terrane init`, `terraned`, `terrane-compact`, or `terrane-gc`
exits `6` (`unavailable`) or reports `ReadOnly` / probe failure at startup.

**Why**: Every writable daemon verifies conditional writes on a fresh
`PROBE/<nonce32>` key before serving:

- `terraned` runs 3-step `probe_create_only` (`If-None-Match: *`).
- `terrane-compact` runs 9-step `probe_create_swap` (absent-swap sentinel tag
  `"1"` so GCS `x-goog-if-generation-match: 0` cannot create).
- `terrane-gc` runs 11-step `probe_store` (create, swap, delete, post-delete
  swap rejection).

**Actions**:

1. Verify bucket credentials (`AWS_*` or `GCS_*` in `environmentFile`) grant
   the required role capability (`PutObject` for `terraned`/`terrane-compact`;
   `DeleteObject` only for `terrane-gc`).
2. For GCS (`gs://`), verify the URL uses `gs://` (not `s3://`) so
   `S3Config::for_gcs` sends `x-goog-if-generation-match`.
3. For local `file://` stores, verify directory ownership and permissions:
   `2770 terraned:terraned` and `SupplementaryGroups=terraned` on
   `terrane-compact` and `terrane-gc`.
4. Confirm the S3-compatible endpoint actually enforces `If-None-Match: *` and
   `If-Match` (returns HTTP `412` or `409` on mismatch); legacy endpoints that
   silently overwrite fail the probe by design.

## Authorization returns `404 Not Found` on a ref or pack that exists

**Symptoms**: `terrane` exits `5` (`notFound`) or `curl` receives `404` on
`/v1/<domain>/...` even though the object exists in the store.

**Why**: All `/v1` authorization failures — missing/malformed token, expired
root or `--before` caveat, wrong domain, missing `wal/<writer>` grant, active
`RecallTarget::TokenId` revocation, clock skew `> 300 s`, or replay nonce —
project intentionally to `404 Absent` to hide domain and object existence.

**Actions**:

1. Inspect the bundle with `terrane token show <file> --json`: check `expires`,
   `grants` (domain, pattern, verbs), `claims`, and `caveats`.
2. Confirm `--token` bundle permissions are strictly `0600` (not a symlink;
   group/other bits zero).
3. For WAL writes (`commit`, `fork`, `merge`, `tag`, `delete`, `terrane-job`),
   confirm the token carries a `commit` grant on `wal/<writer>` matching the
   token's `writer_id` claim (non-WAL patterns never match `wal/...`).
4. If the token carries a `Caveat::Provenance` (`--provenance`), pass a
   matching `--selector` (for example `--selector 'tier:1:origin.env=prod'`).
5. Check system clock synchronization (`Terrane-Proof` rejects timestamp skew
   exceeding `300 s`).
6. Check whether the issuer public key is listed in `issuers` in
   `/etc/terrane/config.toml` and whether the root token ID has been recalled.

## Edge worker returns `421 Misdirected Request`

**Symptoms**: Requests to `terrane-edge` receive HTTP `421` (`[13, home]`), or
`terrane` falls back to the home `terraned` gateway.

**Why**: `terrane-edge` returns `421` in four normal, fail-closed cases:

1. The route is not one of the 6 edge-served read routes (all writes, `has`,
   `catalogScan`, `?all=1`, `wal/*`).
2. **Uncompacted L0 WAL segments exist** under `<domain>/wal/` (edge never
   merges L0 WALs).
3. No verified L1 `Manifest`/`Snapshot` exists yet for `<domain>`, or a
   `strict:<seconds>` freshness check failed because `Timestamp` is expired.
4. `TERRANE_SNAPSHOT_KEYS` or `TERRANE_TS_KEYS` is missing or does not match
   `terrane-compact`'s signing keys.

**Actions**:

1. Confirm `terrane-compact.service` is running and advancing L1 manifests
   (and refreshing `Timestamp` within `timestampTtl`).
2. Confirm `terrane-gc.service` is running so compacted WAL segments older than
   `timing.grace` are cleaned up (while compacted WALs remain listed under
   `<domain>/wal/`, `terrane-edge` continues delegating catalog lookups to the
   home gateway).
3. Verify `TERRANE_HOME_GATEWAY`, `TERRANE_SNAPSHOT_KEYS`, `TERRANE_TS_KEYS`,
   and `TERRANE_CATALOG_ID` match `/etc/terrane/config.toml`.

## WAL gap or broken chain quarantine (`gc/quarantine-wal/`)

**Symptoms**: A writer's newer commits do not appear in L1 compaction, or
`terrane-gc` logs quarantined WAL segments under `gc/quarantine-wal/`.

**Why**: L0 WAL segments for each writer are strictly sequential (`seq = 1, 2,
...`) and hash-chained via `prev_wal_hash`. If segment `seq` is missing while
`seq + 1` exists (a gap), or `prev_wal_hash` disagrees with the preceding
segment (`chain_broken`), or a segment fails CBOR/signature decode (`corrupt`),
`terrane-compact` isolates that writer at its last contiguous valid watermark
so other writers continue unaffected. `terrane-gc` only quarantines a segment
when `w.created_at + list_lag < latest.created_at`, `w.created_at + grace <=
mark_taken`, and concrete evidence (`"corrupt"`, `"gap"`, or `"chain_broken"`)
exists; it deletes quarantined segments only after a second `grace` window.

**Actions**:

1. Check `GET /v1/<domain>/wal/<writer>` to inspect the writer's expected
   `(seq, prev_hash)` before retrying writes.
2. Never blindly retry `WalAppend` with a new sequence number after a `503` or
   network timeout — reread the writer head first (`HttpGatewayClient` returns
   `WalWriteReread` for this reason).
3. If an external tool wrote a corrupt segment, allow `terrane-gc` to
   quarantine and retire it past grace, or switch to a fresh `writer_id` token.

## `VerityDigestMismatch` or `terrane-seal` / `terrane-cached` startup failure

**Symptoms**: `terrane-seal` or `terrane-cached` rejects a sealed file during
recovery (`VerityDigestMismatch`, `VerityMissing`, `WrongMode`), or
`terrane-cached --setup-root` fails before daemons start.

**Actions**:

1. **Filesystem/mount check**: Verify `findmnt -no FSTYPE,OPTIONS
   /var/cache/terrane` reports `ext4` with `prjquota`, and `dumpe2fs -h` shows
   features `verity`, `project`, and `quota`.
2. **Non-empty root on first setup**: `--setup-root` requires an empty root
   directory when binding a new `projectId` for the first time. Clear stray
   files before re-running `systemctl restart terrane-cache-setup.service`.
3. **Verity digest mismatch or corruption**: `terrane-seal` fails closed and
   unlinks corrupt or unverified files from `sealed/` during recovery (use
   `--verify-full` for a full BLAKE3 re-hash). Corrupt chunks in `chunks/` are
   quarantined to `quarantine/<hex>-<qid>` without wedging the cache slot; the
   next read re-fetches and re-seals cleanly from upstream.
4. **Unit coupling**: Restarting `terrane-seal.service` automatically restarts
   `terrane-cached.service` (`BindsTo=` / `PartOf=`). Inspect both journals
   together (`journalctl -u terrane-seal -u terrane-cached`).

## FUSE mount invisible on host or `MOVE_MOUNT_BENEATH` reload fails

**Symptoms**: `terrane-fuse.service` is `active`, but `findmnt` on the host
does not show the mount, or `SIGHUP` reload in `--mode following` does not
update the visible tree.

**Actions**:

1. **Private mount namespace in systemd**: Check `systemctl cat
   terrane-fuse.service` for any directive that creates a private `CLONE_NEWNS`
   mount namespace (`ProtectSystem`, `ProtectHome`, `PrivateTmp`,
   `PrivateDevices`, `ProtectKernelModules`, `ProtectControlGroups`, or
   `PrivateNetwork`). Remove them; `modules/services/terrane.nix` intentionally
   omits all of them and isolates the network with
   `RestrictAddressFamilies=AF_UNIX`.
2. **Kernel & device**: Confirm `CONFIG_FUSE_PASSTHROUGH=y` is enabled in the
   kernel, `/dev/fuse` is accessible (`DeviceAllow=/dev/fuse rw`), and
   `AmbientCapabilities=CAP_SYS_ADMIN` is present.
3. **Atomic index swap**: In `--mode following`, write the new index to a
   sibling temp file and atomically `mv` it onto `indexPath` before sending
   `SIGHUP` (`systemctl reload terrane-fuse.service`). Overwriting in place can
   produce a truncated read; `terrane-fuse` rejects truncated indexes without
   advancing its stamp.

## `CatalogTiming` validation errors (`graceTooShort`)

**Symptoms**: Nix evaluation fails with `aos.terrane.timing must satisfy ...`,
or daemon startup fails with `graceTooShort`.

**Why**: Two-mark catalog GC requires strictly enough margin for in-flight
writers, active readers, and object-store listing lag:

```text
writerTtl + 2 * listLag < grace
readerTtl + 2 * listLag < grace
```

**Action**: Increase `timing.grace` (default `86400` s) or reduce `writerTtl` /
`readerTtl` / `listLag` (defaults `3600` s each) so both strict inequalities
hold with positive `mark_budget = grace - (max(writerTtl, readerTtl) + 2 *
listLag)`.

## `terrane promote` refused due to recall (anti-laundering)

**Symptoms**: `terrane promote` exits `3` (`refused`) even when the caller has
valid grants in both domains.

**Why**: `promotion_allowed` refuses to copy any commit whose root, closure
object, unsigned payload, or writer token is recalled in the source domain, the
destination domain, or globally — preventing recalled artifacts from being
laundered across disclosure domains.

**Actions**:

1. Inspect the commit and its closure objects against active recalls (`recall
   content`, `recall payload`, `recall token`).
2. Produce a clean new commit from un-recalled inputs using a non-revoked
   writer token, then promote the clean commit. Recalls are intentionally
   non-bypassable.

## TLS handshake failure with `terraned` (`CA:TRUE` leaf certificate)

**Symptoms**: `terrane` or `curl` fails TLS verification against `terraned`
with a certificate error even when `SSL_CERT_FILE` points to the cert.

**Why**: `terraned` and `terrane` use `rustls` / `webpki`, which strictly
rejects a self-signed leaf certificate carrying `BasicConstraints: CA:TRUE` or
missing a matching `SubjectAlternativeName` (`IP:` / `DNS:`).

**Action**: Issue a two-tier PKI (a root CA with `CA:TRUE`, signing a leaf
server certificate with `CA:FALSE` and `SAN=IP:<addr>,DNS:<host>`) and set
`SSL_CERT_FILE` on clients to the root CA PEM.
