# Mounts and FUSE

This page covers Layer 8 mount realization (`terrane-mount` and `terrane-fuse`):
pure-Rust FUSE 7.40 passthrough, atomic following-mode `MOVE_MOUNT_BENEATH`
reloads, composefs EROFS + overlayfs `verity=require`, and writable overlayfs
upperdir commits. `Realize.same_view` proves that FUSE and composefs realize
observationally equivalent read-only trees (`How::Image` iff `image_supported
&& resident && expressible`, else `How::Fuse`).

## Pure-Rust FUSE 7.40 passthrough (`terrane-fuse`)

`crates/terrane/terrane-fuse` implements Linux FUSE 7.40 directly over
`/dev/fuse` with zero `libfuse` dependency:

- **Buffer & protocol constants**: `FUSE_READ_BUFFER_SIZE = 132 KiB` (`128 KiB
  + 4 KiB`), `MAX_FUSE_READ_SIZE = 1 MiB`, `MAX_FUSE_PAGES = 16`, `max_write =
  4096`, `time_gran = 1 s`, `ROOT_INO = 1`, `FIRST_INO = 16`, skipping
  `UNKNOWN_INO = 0xFFFF_FFFF`.
- **`FUSE_INIT` negotiation**: rejects `major != 7` (`ENOSYS`). Negotiates
  `FUSE_ASYNC_READ`, `FUSE_DO_READDIRPLUS`, `FUSE_READDIRPLUS_AUTO`,
  `FUSE_PARALLEL_DIROPS`, `FUSE_MAX_PAGES`, `FUSE_CACHE_SYMLINKS`,
  `FUSE_INIT_EXT`, `FUSE_ALLOW_IDMAP`, and `FUSE_PASSTHROUGH` (bit 37) with
  `max_stack_depth = 1` (leaving room for writable overlayfs within Linux's
  `FILESYSTEM_MAX_STACK_DEPTH = 2`) when `--passthrough` is set and
  `minor >= 40`.
- **Unlimited kernel caching (`Timeout::Unlimited`)**: returns
  `TIMEOUT_UNLIMITED_SECS = 1 << 32` (~136 years, avoiding signed `time64_t`
  wrap) in **both** `--mode pinned` and `--mode following` because following
  mode replaces the entire mount rather than mutating inodes in place.
- **Owner & writable-lower overrides**: `--uid` / `--gid` rewrite reported
  inode ownership (used by `aos-sbx-rootfs` without `MOUNT_ATTR_IDMAP`);
  `--for-writable-lower` additionally ORs owner-write `0200` onto regular files
  and directories (`0644`/`0755`) for overlayfs lower layers.

### Backing-FD reuse, refcounting, and lock discipline

Passthrough ioctls (`crates/terrane/terrane-fuse/src/passthrough.rs`):
`FUSE_DEV_IOC_BACKING_OPEN = 0x4010_E501` (`FuseBackingMap { fd, flags,
padding }`) and `FUSE_DEV_IOC_BACKING_CLOSE = 0x4004_E502`.

- Empty files (`size == 0`) allocate `Handle::EmptyFile` with zero
  `terrane-cached` IPC or passthrough ioctls.
- Per-inode `cached_opens` prevents mixing buffered and passthrough opens on
  the same inode (which triggers kernel `-EBUSY`).
- **Concurrent open reuse (`n -> n + 1`)**: if `backing(ino)` already exists,
  `FUSE_OPEN` increments `opens` and reuses `backing_id` with zero IPC or
  `BACKING_OPEN`.
- **First open (`0 -> 1`)**: drops `Mutex<LiveState>`, pins `LeaseGuard`, calls
  `OpenSealed` over `cache.sock` (passing `(ContentRef, size)` for on-miss
  sealing), re-acquires the lock, reuses a racing worker's backing if one
  arrived first (closing the redundant handle outside the lock), or registers
  `BACKING_OPEN` (falling back to `FOPEN_KEEP_CACHE` buffered reads if the
  kernel declines).
- **Release (`1 -> 0` only)**: `FUSE_RELEASE` calls `BACKING_CLOSE` **under the
  lock** only when `opens` transitions `1 -> 0` (preventing `-EBUSY` races
  against concurrent `OPEN`), then sends `CloseHandle` outside the lock.
- **Write denial & post-destroy `EIO`**: all 14 `WriteOp` opcodes and write
  `OPEN` flags return `EROFS`; unknown opcodes return `ENOSYS`. `FUSE_DESTROY`
  drains every handle, closes all backings and cache handles, sets `destroyed =
  true`, and makes every subsequent non-`Forget`/`Destroy` request return `EIO`.

### Atomic `--mode following` reload (`SIGHUP` + `MOVE_MOUNT_BENEATH`)

In `--mode following`, the supervisor polls every 50 ms for `SIGHUP` or an
`IndexStamp { dev, ino, len, mtime, ctime }` change on `--index`:

1. Loads and validates the replacement `TRNINDEX` (`LoadedIndex::load_file_with_stamp`).
2. Acquires a new cache lease, opens a fresh `/dev/fuse`, and spawns worker
   threads **before** `move_mount`.
3. Attaches the new FUSE mount underneath via `MOVE_MOUNT_BENEATH (0x200)` and
   detaches the old top mount via `umount2(MNT_DETACH)` (retrying `EINTR` up to
   3 times).
4. Moves the prior generation to `draining` so existing open FDs finish cleanly.
   Transient reload errors leave `last_stamp` unchanged.

## Composefs (`terrane-mount/src/composefs.rs`, `mount.rs`, `linux.rs`)

- **11-field `mkcomposefs --from-file` dump** (depth-first ascending path
  pre-order):
  `PATH SIZE MODE NLINK UID GID RDEV MTIME PAYLOAD CONTENT DIGEST`
  - `PAYLOAD`: `<aa>/<64-hex>` relative to `sealed/` for non-empty regular
    files, escaped symlink target (`\xHH`, lone `-` as `\x2d`), or `-` for empty
    files/dirs.
  - `CONTENT`: always `-`.
  - `DIGEST`: 64-lowercase-hex SHA-256 fs-verity digest for non-empty regular
    files, else `-`.
- **Expressibility**: root is `Dir`, file sizes `< 2^63`, symlinks non-empty,
  NUL-free, `< 4096` bytes, and all non-empty files resident in `sealed/` with
  measured verity digests.
- **Mount sequence**: runs `mkcomposefs --from-file - <img_path>` (draining
  stderr on a scoped thread), mounts EROFS read-only (`fsopen("erofs")` or
  `/dev/loop-control` `LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR`), then mounts
  overlayfs (`fsopen("overlay")` with `FSCONFIG_SET_FD` for `lowerdir+` and
  `datadir+` = `sealed/`, `metacopy=on,redirect_dir=follow,verity=require`,
  `MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV`, with legacy
  `mount(2)` fallback).

## Writable overlayfs and upperdir commit (`terrane-mount/src/overlay.rs`, `linux.rs`)

- **Mount options**: `fsopen("overlay")` with `FSCONFIG_SET_FD` for
  `lowerdir+`, `upperdir`, `workdir`, plus
  `redirect_dir=nofollow,metacopy=off,index=off,userxattr` and
  `MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV` (legacy `mount(2)` fallback on
  `ENOSYS|EINVAL|EOPNOTSUPP`).
- **Serialized atomic swaps (`MountLock`)**: opens lockfile with `O_NOFOLLOW`,
  takes `flock(LOCK_EX)`, persists a monotonic 20-digit sequence `{seq:020}\n`
  with `sync_data()`, rejects `seq <= current_seq`, attaches via
  `MOVE_MOUNT_BENEATH`, and detaches the old mount before advancing `seq`.
- **Upperdir scan (`scan_upper_dir`)**: iterative `*at` walk with
  `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`, regular files opened
  `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` + re-`fstat`, xattrs read
  via `fgetxattr` (or `/proc/self/fd/<N>` for `O_PATH` symlinks). Fails closed
  on forbidden `*.overlay.redirect`/`metacopy` xattrs, non-empty files with
  `*.overlay.whiteout`, unexpected xattr read errors, or non-whiteout special
  files; interprets `{user,trusted}.overlay.opaque == "y"`, char `0:0`
  whiteouts, and Linux 6.7+ 0-byte `*.overlay.whiteout` (`Overlay.commit_eq_merged`).
- **Confined views (`surface.rs`)**: `MAX_LINKS = 40`, clamps `..` at view
  root, and rebases absolute symlinks to view root (`Surface.resolve_confined`).
