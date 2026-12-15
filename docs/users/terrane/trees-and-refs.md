# Trees and refs

This guide covers day-to-day directory tree workflows with the `terrane` CLI:
committing snapshots, inspecting history, branching, diffing, merging, tagging,
checking out, and syncing between stores.

> **Tokens are optional for local stores.** On direct `file://`, `s3://`, and
> `gs://` stores, omit `--token` for single-user workflows. Pass `--token` when
> talking to an `https://` gateway or when writing to a shared store compacted
> by `terrane-compact` (see [Tokens and provenance](tokens-and-provenance.md)).

## Filesystem tree model

Every directory tree uses Terrane's minimal, deterministic tree model
(`Terrane.Tree`):

- **Regular file**: exact byte stream plus a single boolean executable bit
  (derived on ingest solely from POSIX owner-execute `0100`; checked out as
  mode `0644` or `0755`).
- **Symlink**: uninterpreted target byte string of `1..=4095` bytes (never
  followed on ingest or checkout).
- **Directory**: sorted map of valid entry names (`1..=255` bytes, no `/`, no
  NUL, not `.` or `..`) to child entries.

Arbitrary POSIX ownership, timestamps, extended attributes, hard links, FIFOs,
sockets, and device nodes are not part of the tree model and are refused by
`terrane commit`.

Files are split deterministically with FastCDC gear-hash chunking (`min = 256
KiB`, `target = 1 MiB`, `max = 4 MiB`, up to `381,300` chunks per file), and
directories are partitioned into history-independent Prolly search trees (up to
1,024 entries per node, max depth 16). Two trees with the same paths, file
bytes, executable bits, and symlink targets always produce the exact same
`blake3:<64-hex>` root digest regardless of how they were constructed or merged.

## Views and revisions (`Rev` and `View`)

Commands accept two revision forms:

| Grammar | Examples | Accepted by |
| --- | --- | --- |
| `Rev` = `<commit>` \| `<ref>` | `blake3:a1b2...`, `heads/main`, `tags/v1.0`, `jobs/build/0` | `log`, `merge`, `tag`, `promote`, `endorse`, `job run` |
| `View` = `<rev>[:<subdir>]` | `heads/main`, `heads/main:bin`, `blake3:a1b2...:src/lib` | `checkout`, `diff`, `blame`, `mount`, `[[exposures]].view` |

Valid ref namespaces are strictly:

- `heads/<path>` — mutable branch heads;
- `tags/<path>` — immutable tags; and
- `jobs/<path>` — sharded job branch refs written by `terrane-job` / `terrane job run`.

Ref names may not contain `:` (reserved for the `:SUBDIR` separator in a
`View`), empty segments, `.`, or `..`.

## Committing, inspecting, and checking out

### `commit`

```sh
terrane commit \
  --store "$STORE" \
  --token "$TOKEN" \
  --ref heads/main \
  --message "release 1.2.0" \
  /path/to/directory --json
```

`commit` scans the directory descriptor-relatively (`openat` with `O_NOFOLLOW`
and `O_NONBLOCK`, bounded to `256 MiB` per file), builds chunks/manifests/Prolly
nodes, signs the commit with the token holder's Ed25519 key, uploads only
objects missing from the store (data packs before metadata packs), and appends
an immutable `RefOp::Advance` WAL segment in `ns = "refs"`. Committing to
`tags/*` is always refused (exit `3`).

If `/path/to/directory` is a writable overlayfs mount created by `terrane mount
--writable`, `commit` automatically reads `<dir>.terrane-state/state.json` for
the base commit, store, domain, and ref, merges upperdir changes, and advances
the mount atomically (see [Mounts and host cache](mounts-and-cache.md#writable-overlayfs-mounts)).

### `status`, `log`, `diff`, and `blame`

```sh
# Active heads for --ref plus latest verified L1 manifest summary:
terrane status --store "$STORE" --ref heads/main --json

# BFS commit history ordered by (timestamp desc, digest asc):
terrane log --store "$STORE" heads/main --json

# Compare two views (use --stat for file-count summary only):
terrane diff --store "$STORE" tags/v1.0 heads/main
terrane diff --store "$STORE" --stat heads/main:src heads/feature:src

# Find the commit that introduced a path inside a view:
terrane blame --store "$STORE" heads/main src/main.rs --json
```

### `checkout`

```sh
terrane checkout --store "$STORE" heads/main:sub /path/to/empty-or-absent-dir
```

`checkout` refuses any non-empty directory, regular file, or symlink (even a
symlink pointing to an empty directory) before writing a single byte. Every
directory, file (`0600` during write, then `fchmod` to `0644`/`0755`), and
symlink is created descriptor-relatively with `O_NOFOLLOW | O_EXCL` using a
bounded 64-FD directory stack.

## CRDT refs: `fork`, `merge`, `fold`, `tag`, and `delete`

Refs live in `ns = "refs"` as `RefOp::Advance { commit_id, parents }` and
`RefOp::Delete { supersedes }` WAL entries (`Terrane.Refs`):

- **Branch resolution (`heads/*`, `jobs/*`)**: filters out tombstoned variants
  first (so deleting a branch and later re-creating it succeeds), then computes
  the minimal active DAG heads from authenticated commit ancestry. If two
  writers concurrently advance `heads/main`, both heads remain visible in
  `status` until merged (`Refs.merge_collapses_heads`).
- **Tag resolution (`tags/*`)**: tags are immutable; if concurrent tag writes
  ever race across disconnected writers, resolution deterministically picks the
  earliest admitted variant (`tag_earlier`).

### Branching and merging

```sh
# Create a new branch under heads/ from an existing non-diverged ref:
terrane fork --store "$STORE" --token "$TOKEN" --from heads/main heads/feature

# Three-way merge another rev into --ref (default policy: fail):
terrane merge \
  --store "$STORE" --token "$TOKEN" \
  --ref heads/main \
  --policy fail \
  --message "merge feature" \
  heads/feature

# Fold a fork ref into an explicit target ref:
terrane fold \
  --store "$STORE" --token "$TOKEN" \
  --into heads/main \
  --policy ours \
  --message "fold feature" \
  heads/feature
```

Merge policies (`--policy`):

| Policy | Behavior on conflicting paths |
| --- | --- |
| `fail` (default) | Refuses the merge with exit `4` (`conflict`) when both sides modify the same path differently. |
| `ours` | Keeps the target branch's entry on conflict. |
| `theirs` | Takes the incoming branch's entry on conflict. |

`merge` and `fold` perform a three-way merge against the common ancestor and
append a new signed merge commit on the target ref (both commands refuse to
write to `tags/*` — keep tags immutable).

### Tagging and deleting

```sh
# Create immutable tags/v1.0 (default rev is --ref / heads/main):
terrane tag --store "$STORE" --token "$TOKEN" v1.0 heads/main

# Delete a mutable branch (refuses tags/*):
terrane delete --store "$STORE" --token "$TOKEN" heads/feature
```

Deleting a branch appends `RefOp::Delete` superseding its current active heads.
The underlying commits and packs remain intact until `terrane-gc` observes they
are unreachable past `timing.grace`.

## Replicating between stores (`push` and `pull`)

`push` and `pull` transfer missing packs (data packs before metadata packs)
between `--store` and `<remote>` and advance the destination ref in `ns =
"refs"`:

```sh
# Push specific refs from local --store to a remote gateway or bucket:
terrane push \
  --store file:///var/lib/terrane/store \
  --token /etc/terrane/push.tok \
  https://terrane.example \
  heads/main tags/v1.0

# Pull all active refs from a remote into local --store (omit ref args):
terrane pull \
  --store file:///var/lib/terrane/store \
  --token /etc/terrane/pull.tok \
  https://terrane.example
```

Transfer rules:

- The destination store must already be initialized with `terrane init`.
- `push` and `pull` upload only packs missing from the destination (data packs
  before metadata packs) and advance each destination ref when the source head
  is not already present on the destination.
- Replication stays within `--domain`; moving content across disclosure domains
  requires [`terrane promote`](tokens-and-provenance.md#cross-domain-promotion).
