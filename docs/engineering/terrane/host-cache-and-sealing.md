# Host cache and sealing

This page covers Terrane's Linux kernel-API wrappers (Layer 7:
`aos-linux-fsverity`, `aos-linux-project-quota`, `aos-linux-seccomp`) and
privilege-separated host cache stack (Layer 8: `terrane-host-model`,
`terrane-host-ipc`, `terrane-seal`, `terrane-cached`).

## Single-mount directory layout and ext4 project quotas

`terrane-cache-setup.service` runs `terrane-cached --setup-root` as root before
either cache daemon starts:

1. Opens `--root` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` and
   aligns `limit_bytes` down to `4096` bytes (`QuotaSetup::cache_limit`).
2. Calls `aos_linux_project_quota::LinuxProjectQuotaBinding::install_or_bind`
   (persistent binding): verifies `EXT4_SUPER_MAGIC (0xEF53)` and active
   `prjquota` (`Q_GETINFO`), checks unassigned empty root on initial bind (or
   existing matching `(project_id, FS_XFLAG_PROJINHERIT)` on re-bind), issues
   `SYS_quotactl_fd(Q_SETQUOTA)` + `Q_SYNC` + read-back verification (`1024`-B
   VFS blocks, `max_inodes <= 2^28`), sets `FS_IOC_FSSETXATTR` with
   `FS_XFLAG_PROJINHERIT (0x200)` + `fsync`, and re-verifies `(st_dev, st_ino)`.
3. Creates the single-mount directory tree running `fchown` **before** `fchmod`
   (because Linux `chown` clears `S_ISGID`):
   - `<root>/`: `422:422` `0750`
   - `staging/`: `423:422` `2700` (setgid so staged files inherit GID `422`)
   - `sealed/` & `sealed/00..ff`: `423:422` `2750` (sealed files are `0440`)
   - `pending/`: `423:422` `0700`
   - `chunks/` (`00..ff`, live chunks `0400`), `quarantine/`, `state/`:
     `422:422` `0700`

Keeping the entire root under one `ReadWritePaths=` entry in systemd ensures
`linkat(staging -> sealed)`, `renameat(sealed -> pending)`, and
`renameat(chunks -> quarantine)` remain on one VFS mount (avoiding `EXDEV`)
while Unix DAC ownership strictly separates UID `422` and UID `423`.

## 9-step fs-verity sealing protocol (`terrane-seal`, `aos-linux-fsverity`)

`terrane-seal` (UID `423`, `PrivateNetwork=yes`, `AF_UNIX` only) pins directory
FDs for `staging/`, `pending/`, `sealed/`, and all 256 `sealed/00..ff` buckets
at startup. On `SealerRequest::Seal(claim_id, claim_len)` + 1 `SCM_RIGHTS` FD:

1. Verifies source FD is `RegularFile`; opens `staging/seal-<pid>-<seq:016x>`
   (`O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, `0600`) guarded by RAII
   `StagingGuard`.
2. Copies strictly `claim_len` bytes in 64 KiB chunks (`ShortRead` on early
   EOF, `OversizedInput` via 1-byte extra probe).
3. Drops `write_fd` (`writers == 0`, required for `FS_IOC_ENABLE_VERITY`).
4. Reopens `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`, verifies `(st_dev, st_ino)`
   unchanged, calls `aos_linux_fsverity::enable_verity` (`FS_IOC_ENABLE_VERITY`
   `0x4080_6685`, SHA-256, 4 KiB blocks, `salt_size = 0`, `sig_size = 0`).
5. `fchmod(ro_fd, 0440)` and `fsync(ro_fd)`.
6. Re-reads immutable file from offset 0 computing BLAKE3
   `"terrane-file-v1\0" || bytes` (`ClaimMismatch` if `!= claim_id` or length
   mismatch), calls `measure_verity` (`FS_IOC_MEASURE_VERITY` `0xC004_6686`),
   computes `allocated_bytes` (`st_blocks * 512`).
7. Publishes via `linkat(staging_fd, name, sealed_buckets[claim_id[0]], hex_id, 0)`
   (tolerating `EEXIST`).
8. `fsync(bucket_fd)` **before** disarming `StagingGuard` and replying.
9. `unlinkat(staging_fd, name)`.

## S3-FIFO eviction, durable leases, and crash recovery (`terrane-cached`)

- **Quota math (`terrane-host-model/src/system.rs`)**:
  `verity_overhead(4096, bytes) = block_aligned(aligned / 100 + 8192)`,
  `sealed_disk_charge = block_aligned + verity_overhead`. Sealing reserves
  `sealed_disk_charge + block_aligned` for simultaneous unlinked reassembly FD +
  sealed file + verity tree. `total_charge = resident + reserved + pending +
  draining_bytes` (where `resident` includes `quarantined_bytes` and `draining`
  tracks unlinked sealed inodes still pinned by open reader handles).
- **S3-FIFO eviction (`terrane-host-model/src/evict.rs`)**: `probation` (target
  10%) + `main` (90%) with pinned-queue fallback (`Queues::pick_probation`),
  covered-chunk preference (`scan_limit = 256`, spending up to `limit / 2`
  evicting chunks already covered by a resident sealed file), and two-phase
  transactional delete (`.pending` / `pending/<hex>` outside the mutex; phase-1
  failure re-queues, phase-2 failure retains `pending` charge until recovery).
- **Durable `boot_id`-anchored leases (`lease_store.rs`)**: `state/leases`
  canonical CBOR v3 `[3, boot_id, [[id, [key...], expiry, released, owner_uid],
  ...]]` anchored to `/proc/sys/kernel/random/boot_id` and clocked by
  `CLOCK_BOOTTIME`. Bounds: `MAX_LEASE_TTL_SECS = 86_400`, `MAX_LEASE_KEYS =
  65_536`, `MAX_ACTIVE_LEASES = 4_096`, `MAX_READ_RANGE_LEN = 512 KiB`. Only
  the `SO_PEERCRED` owner UID or root (`0`) may use or release a lease;
  releasing retains pins for `grace_secs` while refusing new opens/reads.
- **Crash recovery & non-wedging quarantine (`recover.rs`, `sealer.rs`,
  `chunk_store.rs`)**: `terrane-seal` unlinks all `staging/` and `pending/`
  residue and audits all 256 `sealed/00..ff` buckets (filename/prefix, regular
  file, `FS_VERITY_FL`, mode `0440`, optional `expected_verity` digest check ->
  `Reason::VerityDigestMismatch`, and full BLAKE3 re-hash under `--verify-full`).
  `terrane-cached` sweeps `*.tmp`/`*.pending` chunks, preserves `quarantine/`
  entries in `ledger.resident`, and rebuilds S3-FIFO queues. Runtime chunk
  digest mismatches move the offending inode (`quarantine_if_same_inode`) into
  `quarantine/<hex>-<qid>` under `SingleFlight`, freeing the active slot for
  immediate re-fetch.

## Unix-socket IPC (`terrane-host-ipc`)

- Framing: `AF_UNIX` `SOCK_STREAM`, `u32_be(len) || canonical_cbor[len]`,
  `1 <= len <= 1 MiB` (`MAX_IPC_FRAME`).
- `SCM_RIGHTS`: attached to byte 0 via `sendmsg(..., MSG_NOSIGNAL)` and
  received with `recvmsg(..., MSG_CMSG_CLOEXEC)` checking `MSG_CTRUNC` and
  closing excess FDs incrementally against `EMFILE` DoS.
- `SO_PEERCRED`: `getsockopt(SOL_SOCKET, SO_PEERCRED)` verifying `--cache-uid`
  (on `terrane-seal`), `--sealer-uid`, and `--reader-uid` (on `terrane-cached`).
- Operational requests: Sealer tags `1..=5` (`Seal`, `RenameToPending`,
  `UnlinkPending`, `SyncRecover`, `SyncRecoverPage`); Cache tags `1..=6`
  (`AcquireLease`, `ReleaseLease`, `OpenSealed` returning 1 FD over
  `SCM_RIGHTS`, `CloseHandle`, `ReadRange`, `MeasureVerity`).

## `TSYNC` seccomp-bpf confinement (`aos-linux-seccomp`)

Pure-Rust classic BPF (`MAX_INSNS = 4096`) verifies `seccomp_data.arch`
(`AUDIT_ARCH_X86_64` / `AUDIT_ARCH_AARCH64`, killing x32 syscalls on `x86_64`
with `SECCOMP_RET_KILL_PROCESS`), enforces `PR_SET_NO_NEW_PRIVS`, and installs
with `SECCOMP_FILTER_FLAG_TSYNC` so **every** thread shares `Seccomp: 2`.
Ioctl allowlists match both `OFFSET_ARG1_HI == 0` and `OFFSET_ARG1_LO == cmd`.

All three profiles build on `base_runtime_allowlist()` (default-deny `EPERM`,
blocking `execve`, `fork`, `vfork`, `unshare`, `setns`, `quotactl`,
`quotactl_fd`, `SYS_FILE_SETATTR`, `io_uring_*`, `FS_IOC_FSSETXATTR`, and
`FS_IOC_SETFLAGS`):

| Profile | Socket syscalls | Allowed ioctls | Installed by |
| --- | --- | --- | --- |
| `terrane_seal_profile()` | `accept4`, `sendmsg`, `recvmsg`, sockopts/shutdown/socketpair (**no** `socket`, `bind`, `listen`, `connect`) | `FS_IOC_ENABLE_VERITY`, `FS_IOC_MEASURE_VERITY`, `FS_IOC_GETFLAGS`, `FIONBIO`, `FIOCLEX` | `terrane-seal` (after socket bind) |
| `terrane_cached_profile()` | Full client + Unix server sockets | `FS_IOC_MEASURE_VERITY`, `FS_IOC_GETFLAGS`, `FIONBIO`, `FIOCLEX` (**no** `FS_IOC_ENABLE_VERITY`) | `terrane-cached` (after Tokio + socket bind) |
| `terrane_compact_profile()` | Outbound client sockets only (**no** `bind`, `listen`, `accept`, `accept4`) | `FIONBIO`, `FIOCLEX` (**no** verity ioctls) | `terrane-compact` (after store open) |
