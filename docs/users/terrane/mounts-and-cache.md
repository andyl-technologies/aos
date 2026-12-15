# Mounts and host cache

Instead of downloading and unpacking a whole directory tree onto disk with
`terrane checkout`, you can mount any Terrane branch, tag, commit, or
subdirectory lazily on Linux. Files are fetched on demand into a local,
quota-bounded host cache and verified by the Linux kernel with fs-verity.

## Choosing checkout vs. mount

| Mode | Command | Writable? | Best for |
| --- | --- | --- | --- |
| Full copy | `terrane checkout <view> <dir>` | Yes (plain local files) | Small trees, non-Linux hosts, or hosts without fs-verity/FUSE |
| Lazy FUSE mount | `terrane mount <view> <dir>` | Read-only | Large trees where jobs read only a fraction of files, or live-refreshing mounts (`--mode following`) |
| Composefs image | `terrane mount --image <view> <dir>` | Read-only | Kernel-native EROFS + overlayfs verification once files are already resident in the local cache |
| Writable overlay mount | `terrane mount --writable <view> <dir>` | Yes (commits edits back) | Editing or building inside a large tree without copying unchanged files, then running `terrane commit <dir>` |

> **On AOS hosts:** enabling `aos.terrane.cache.enable = true` provisions the
> accounts, quota root, and `terrane-seal`/`terrane-cached` systemd units
> automatically (see [Services and protocol surfaces](services-and-surfaces.md)).
> Skip straight to [Read-only mounts](#read-only-mounts-fuse-740-passthrough-and-composefs)
> once enabled. The manual setup below is for non-AOS Linux hosts.

## Filesystem and kernel prerequisites

Host caching and mounts require:

- Linux kernel with `CONFIG_FS_VERITY=y` and `CONFIG_FUSE_PASSTHROUGH=y`
  (checked by `checks.build.kernel-config`);
- `/dev/fuse` available for `terrane-fuse`; and
- an **ext4** filesystem formatted with fs-verity and project quotas and
  mounted with `prjquota`:

```sh
mkfs.ext4 -b 4096 -O verity,project,quota /dev/disk/by-label/terrane-cache
mount -t ext4 -o prjquota /dev/disk/by-label/terrane-cache /var/cache/terrane
findmnt -no OPTIONS /var/cache/terrane   # must include prjquota
```

Note that the root directory (`/var/cache/terrane`) must be **empty** on first
binding so `terrane-cached --setup-root` can attach `project_id` and
`FS_XFLAG_PROJINHERIT` before creating subdirectories.

## Privilege-separated cache daemons (UIDs `422..424`)

Host caching splits network I/O, kernel fs-verity sealing, and FUSE serving
across three dedicated accounts so no daemon can tamper with sealed files or
bypass its disk quota:

| Daemon | Account (`UID:GID`) | Supplementary groups | Network | Exclusive write ownership |
| --- | --- | --- | --- | --- |
| `terrane-cached` | `terrane-cache` (`422:422`) | `terraned` (if local `file://` store) | `AF_UNIX`, `AF_INET`, `AF_INET6` | `chunks/`, `quarantine/`, `state/` |
| `terrane-seal` | `terrane-seal` (`423:423`) | `terrane-cache` (`422`) | `PrivateNetwork=yes`, `AF_UNIX` only | `staging/`, `sealed/`, `pending/` |
| `terrane-fuse` | `terrane-fuse` (`424:424`) | `terrane-cache` (`422`) | `AF_UNIX` only (host mount namespace) | None (read-only FUSE over `/dev/fuse`) |

### Root pre-start setup (`terrane-cached --setup-root`)

Before starting `terrane-seal` and `terrane-cached`, run `--setup-root` as root
(automated by `terrane-cache-setup.service` when `aos.terrane.cache.enable =
true`):

```sh
install -d -m 3770 -o 422 -g 422 /run/terrane

terrane-cached --setup-root \
  --root /var/cache/terrane \
  --project-id 422 \
  --limit-bytes 68719476736 \
  --max-inodes 1000000 \
  --seal-uid 423 \
  --cache-uid 422 \
  --cache-gid 422
```

`--setup-root` verifies `EXT4_SUPER_MAGIC` and `prjquota`, installs the
persistent hard byte and inode limits via `quotactl_fd(Q_SETQUOTA)`, binds
`project_id` with `FS_XFLAG_PROJINHERIT`, and creates the single-mount
directory hierarchy (`fchown` before `fchmod` so `S_ISGID` bits survive):

- `/var/cache/terrane`: `422:422` `0750`
- `staging/`: `423:422` `2700` (staged files inherit GID `422`)
- `sealed/` and `sealed/00..ff`: `423:422` `2750` (sealed files are `0440`)
- `pending/`: `423:422` `0700`
- `chunks/` (`00..ff`), `quarantine/`, `state/`: `422:422` `0700`

### Starting `terrane-seal` and `terrane-cached`

Both daemons verify peer UIDs over `SO_PEERCRED`, exchange open descriptors
over `SCM_RIGHTS`, and install `TSYNC` seccomp-bpf allowlists (`Seccomp: 2` on
every thread) before accepting IPC:

```sh
# As UID 423, GID 423, supplementary group 422 (network-less):
terrane-seal \
  --socket /run/terrane/seal.sock \
  --root /var/cache/terrane \
  --cache-uid 422

# As UID 422, GID 422 (supplementary group 420 for local file:// store):
terrane-cached \
  --socket /run/terrane/cache.sock \
  --sealer-socket /run/terrane/seal.sock \
  --root /var/cache/terrane \
  --limit-bytes 68719476736 \
  --grace-secs 600 \
  --store file:///var/lib/terrane/store \
  --sealer-uid 423 \
  --reader-uid 424
```

`terrane-cached` manages disk space with S3-FIFO eviction (preferring chunks
already covered by a resident sealed file) and persists leases in
`state/leases` anchored to `/proc/sys/kernel/random/boot_id` so leases survive
daemon restarts within a boot and reset cleanly across reboots. In
[`modules/services/terrane.nix`](../../../modules/services/terrane.nix),
`terrane-cached.service` and `terrane-seal.service` are coupled via `BindsTo=`
and `PartOf=`.

## Read-only mounts: FUSE 7.40 passthrough and composefs

### Mounting via `terrane mount`

```sh
# FUSE 7.40 passthrough read-only mount (uses /run/terrane/cache.sock by default):
TERRANE_CACHE_SOCKET=/run/terrane/cache.sock \
  terrane mount --store file:///var/lib/terrane/store heads/main /mnt/view --json

# Unmount cleanly:
terrane unmount /mnt/view --json
```

`terrane mount` resolves the view, compiles and validates a binary `TRNINDEX`
structural index, and launches `terrane-fuse --passthrough`.

To compile only the validated structural index without mounting (for example,
to feed `aos.terrane.fuseMount.indexPath` or `terrane-fuse.service`):

```sh
TERRANE_MOUNT_INDEX_ONLY=1 \
TERRANE_MOUNT_INDEX_OUT=/var/lib/terrane/mount.idx \
  terrane mount --store file:///var/lib/terrane/store heads/main /run/terrane-mount --json
```

### Direct `terrane-fuse` with `--mode pinned` and `--mode following`

`terrane-fuse` serves a validated structural index over `/dev/fuse` with
unlimited kernel entry/attribute timeouts (`Timeout::Unlimited` = `2^32` s),
refcounted FUSE 7.40 `FUSE_PASSTHROUGH` backing descriptors (reusing one
backing descriptor across concurrent opens without redundant IPC), and `EROFS`
on all 14 write opcodes:

```sh
terrane-fuse \
  --index /var/lib/terrane/mount.idx \
  --mountpoint /run/terrane-mount \
  --cache-socket /run/terrane/cache.sock \
  --mode following \
  --passthrough
```

- **`--mode pinned`** (default): serves one immutable structural index for the
  lifetime of the process.
- **`--mode following`**: watches `--index` (polling `stat` every 50 ms) and
  reloads immediately on **`SIGHUP`** (`systemctl reload terrane-fuse.service`).
  To publish a new tree atomically without stalling readers or leaking stale
  kernel caches:
  1. Compile the new index to `/var/lib/terrane/mount.idx.tmp`.
  2. Atomically `mv` / `rename` it onto `/var/lib/terrane/mount.idx`.
  3. Send `SIGHUP` to `terrane-fuse`.
  `terrane-fuse` starts a fresh FUSE generation, attaches it underneath via
  `MOVE_MOUNT_BENEATH`, detaches the superseded top mount with
  `umount2(MNT_DETACH)`, and keeps the old generation draining until existing
  open file descriptors close.

> **Mount-namespace rule**: `terrane-fuse.service` must run in the host mount
> namespace. Never add `ProtectSystem`, `ProtectHome`, `PrivateTmp`,
> `PrivateDevices`, or `PrivateNetwork` to `terrane-fuse.service` — each creates
> a private `CLONE_NEWNS` + `MS_SLAVE` mount namespace that hides FUSE mounts
> and `MOVE_MOUNT_BENEATH` swaps from the host. Network isolation is enforced
> via `RestrictAddressFamilies=AF_UNIX`.

### Composefs images (`--image`)

When every non-empty file in the tree is already resident in `sealed/` with a
measured SHA-256 fs-verity digest, you can mount a kernel-native composefs
EROFS image instead of FUSE:

```sh
terrane mount --image \
  --store file:///var/lib/terrane/store \
  heads/main /mnt/cfs-view --json
```

`terrane mount` emits a deterministic 11-field `mkcomposefs --from-file` dump
(set `TERRANE_MKCOMPOSEFS` if `mkcomposefs` is not in `PATH`), mounts the
resulting EROFS image read-only, and stacks overlayfs with
`metacopy=on,redirect_dir=follow,verity=require` over `sealed/`. Any tampered
backing file fails immediately in the kernel with `EIO`. `--image` exposures
are strictly read-only.

## Writable overlayfs mounts

Pass `--writable` to wrap a read-only lower mount in a writable overlayfs
upperdir (`redirect_dir=nofollow,metacopy=off,index=off,userxattr`):

```sh
TERRANE_CACHE_SOCKET=/run/terrane/cache.sock \
  terrane mount --writable \
  --store file:///var/lib/terrane/store \
  heads/main /mnt/work --json
```

`terrane mount --writable` creates `<mountpoint>.terrane-state/` containing
`upper/`, `work/`, and `state.json` (recording the store URL, domain, ref, and
base commit).

Edit files normally inside `/mnt/work`, then commit directly from the mount
path:

```sh
printf 'updated\n' > /mnt/work/hello.txt
rm -f /mnt/work/old.txt

terrane commit \
  --ref heads/work \
  --message "edit via writable mount" \
  /mnt/work --json
```

`terrane commit` scans the upperdir under a per-mountpoint `flock` (failing
closed on forbidden `*.overlay.redirect`/`metacopy` xattrs or non-whiteout
special files), merges whiteouts and changes against the base tree, publishes
the new commit, swaps the lower mount atomically via `MOVE_MOUNT_BENEATH`, and
advances `state.json` so subsequent edits build on the new commit.

When finished, `terrane unmount /mnt/work --json` detaches both overlay and
lower mounts and cleans up `<mountpoint>.terrane-state/`.

## AOS sandbox integration

On AOS hosts running both `aos.terrane` and `aos.sandbox`, local sandboxes can
boot directly from verified Terrane trees (`--base terrane:[<domain>:]<ref>`)
and attach read-only Terrane trees lazily via `terrane-fuse` (`--uid`/`--gid`
mapped to the sandbox slot) with `terrane-cached` lease pinning, or publish and
restore portable sandbox snapshots (`aos.sandbox.terrane-snapshot/v1`). See
[Terrane integration and in-sandbox builds](../../engineering/sandbox/terrane-integration.md)
for the sandbox trust boundary and host configuration.
