# Sharded tree jobs

Terrane includes a resumable, sharded map-and-fold runner (`terrane-job`, also
accessible via `terrane job run` and `terrane job status`) for batch transforms
and inspections over large directory trees. Progress checkpoints live directly
in the store's `jobs` catalog namespace — never as hidden `.terrane` files
inside your tree.

> **`terrane job run` vs. `terrane-job`:** Use `terrane job run` when you want
> to pass a ref name (`heads/main`) directly and integrate with standard
> `terrane` flags. Use the standalone `terrane-job` binary when you need
> `--fold --into` to merge all completed shard commits back into a single
> target branch, or explicit `--key` / `--key-file` lists.

## How sharded jobs work

1. **Pinned base commit**: every shard of a job pins the exact same base commit
   (`--base blake3:<64-hex>` in `terrane-job`, or resolved from `<target>` in
   `terrane job run`).
2. **Deterministic key partitioning**: top-level UTF-8 directory entry names of
   the base tree (or explicit strictly ascending `--key` arguments) are
   partitioned contiguously across `0..shards`, with shard sizes differing by
   at most 1.
3. **WAL `CursorRecord` checkpoints**: after processing keys, each shard writes
   its data/metadata delta packs and appends **one** atomic signed WAL segment
   under writer inbox `job-<job>-<shard:020>` carrying two entries:
   - `ns = "jobs"`, key `<job>/<shard:020>`, canonical CBOR `CursorRecord`
     `[job, shard, totalShards, baseCommit, cursor]`
   - `ns = "refs"`, key `jobs/<job>/<shard>`, `RefOp::Advance` pointing to the
     shard's commit
4. **Crash and resume**: if a worker command fails on key `k`, `terrane-job`
   still persists the partial checkpoint for all completed keys `0..k` before
   exiting with status `1`. Re-running the same shard automatically reads the
   persisted `ns = "jobs"` cursor and resumes at key `k` without re-running
   completed keys.
5. **Fold**: once every shard `0..shards` has reached completion
   (`cursor == shard_keys.len()`), `--fold --into <REF>` three-way merges all
   shard trees against the base commit using `MergePolicy::Fail` and publishes
   a single multi-parent commit under writer `job-fold-<job>`.

## Running shards with `terrane-job`

Child worker commands receive five environment variables per key:

| Environment variable | Value |
| --- | --- |
| `TERRANE_JOB` | Job name (`<= 230` bytes) |
| `TERRANE_BASE_COMMIT` | Pinned `blake3:<64-hex>` base commit digest |
| `TERRANE_SHARD` | Zero-based shard index |
| `TERRANE_TOTAL_SHARDS` | Total shard count |
| `TERRANE_KEY` | Current top-level entry name being processed |

Example two-shard run against a local or remote store:

```sh
BASE="$(terrane status --store "$STORE" --ref heads/base --json | jq -r .target)"

# Run shard 0:
terrane-job \
  --store "$STORE" \
  --token /run/secrets/job.tok \
  --job nightly-lint \
  --base "$BASE" \
  --shards 2 \
  --shard 0 \
  --json \
  -- /usr/local/bin/check-entry.sh

# Run shard 1 (in parallel on another worker):
terrane-job \
  --store "$STORE" \
  --token /run/secrets/job.tok \
  --job nightly-lint \
  --base "$BASE" \
  --shards 2 \
  --shard 1 \
  --json \
  -- /usr/local/bin/check-entry.sh
```

For direct stores (`file://`, `s3://`, `gs://`), you may supply `--key-file
<seed>` instead of `--token` (or omit both to use an ephemeral seed). Gateway
stores (`https://`) require a mode-`0600` `--token` bundle with `commit` grants
on `wal/job-<job>-<shard:020>` (and `wal/job-fold-<job>` for folding).

## Running and inspecting via `terrane job`

You can also invoke shards and inspect checkpoint status through the `terrane`
CLI:

```sh
# Run shard 0 of job "nightly-lint" pinned to heads/base:
terrane job run \
  --store "$STORE" \
  --token /run/secrets/job.tok \
  --shards 2 \
  --shard 0 \
  nightly-lint heads/base \
  -- /usr/local/bin/check-entry.sh

# Inspect all persisted shard checkpoints in ns = "jobs":
terrane job status \
  --store "$STORE" \
  --token /run/secrets/job.tok \
  nightly-lint --json
```

Note the exit-code difference on worker failure: `terrane-job` exits `1` when
the child command returns non-zero (after saving the partial checkpoint),
whereas `terrane job run` maps worker failure to `Failure::Refused` (exit `3`).

## Crash recovery and resume

If shard `0` fails halfway through (for example, on the third key):

1. `terrane-job` prints `saved cursor <k>` to stderr and exits `1`.
2. Fix the transient issue and re-run the **exact same** `terrane-job` command.
3. The runner loads the latest live, non-recalled `CursorRecord` from merged
   L1 + L0 `ns = "jobs"`, checks that `(job, baseCommit, totalShards)` match
   (failing with exit `4` on mismatch), sets `start_cursor = max(--cursor,
   persisted_cursor)`, and processes only the remaining keys.
4. Re-running an already-completed shard is a clean no-op and emits no duplicate
   WAL segment.

## Folding completed shards (`--fold --into`)

Once every shard `0..N-1` has completed, fold all shard outputs into a target
ref:

```sh
terrane-job \
  --store "$STORE" \
  --token /run/secrets/job.tok \
  --job nightly-lint \
  --base "$BASE" \
  --shards 2 \
  --fold \
  --into heads/nightly-result \
  --json
```

Fold fails closed if:

- any shard checkpoint is missing (exit `5`);
- any shard's `baseCommit`, `totalShards`, or `cursor != shard_keys.len()`
  disagrees (exit `4`); or
- two shards modified the same path differently (`MergePolicy::Fail`, exit `4`).
