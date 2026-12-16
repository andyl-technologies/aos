# Run your own binary or library in Crucible

Crucible executes ordinary Linux binaries, shared libraries, and multi-service
stacks inside deterministic QEMU TCG guests. You do not need to rewrite your
application against a simulator SDK or use the built-in example fixtures.

## Open guest command lines

`WorldNode::cmdline` is open: `World` validation accepts arbitrary
guest-interpreted kernel and application tokens. Only `wcfg=` (read-only
content-addressed configuration trees) is validated by `World`.
`crucible.workload=` is completely optional—`httpd`, `httpget`, and `bench` are
only helper conventions for built-in fixtures. Every byte of `cmdline` enters
`World::id()` and `ScenarioDef::id()`, so workload parameters are deterministic
and content-addressed automatically.

## Choose a deployment path

Pick the lightest workflow that fits your binary and dependencies:

| Path | Best for | Custom rootfs needed? |
| --- | --- | --- |
| **1. 9p staging (`--stage`)** | Fast iteration on a binary, test script, or bundle of binaries and `.so` libraries on the stock guest image | No |
| **2. Custom ext4 images (`--root-image`, `--node-root-image`, or `--store`)** | Full OS userlands, system services, or distinct per-node images | Yes |
| **3. Shared rootfs + per-node `cmdline` roles** | Multi-node clusters where every VM runs from one immutable disk image and selects its role at boot | One shared image |

## 1. Stage a binary or directory over 9p (fastest)

You can run your own binary or directory on the stock guest image
(`aos-minimal-root.ext4`) without building an ext4 image. Pass `--stage` (and
optionally `--stage-cmd`) to `crucible run`, `crucible verify`, or
`crucible search`:

```sh
# Stage one binary or directory onto every VM node:
crucible --store .crucible/store --artifact-dir .crucible/artifacts \
  run --stage ./my-test-bin my.scenario.toml

# Stage different directories onto specific nodes and choose the executable:
crucible --store .crucible/store --artifact-dir .crucible/artifacts \
  run \
  --stage server=./dist/server \
  --stage client=./dist/client \
  --stage-cmd /mnt/crucible/bin/client \
  my.scenario.toml
```

`--stage-cmd` takes a single whitespace-free executable path (serialized into
`crucible.stage_exec=<PATH>` on the kernel command line). To pass arguments or
run multiple commands, stage an executable wrapper script at
`/mnt/crucible/entrypoint` (or point `--stage-cmd` at a staged wrapper script).

What `--stage` does deterministically:

1. **Packs the host path** with `FsTree::from_host_path`:
   - A single file is mapped to `/entrypoint` and `/bin/<name>`.
   - A directory is packed via a sorted `O_NOFOLLOW` recursive walk that strips
     host mtimes, UIDs/GIDs, and inodes, sets permissions to `0o555`, and
     rejects escaping symlinks and special files (default limits: 64 MiB total,
     4096 entries, depth 32).
2. **Freezes canonical identity**: stores the canonical blob in `--store`,
   attaches a `WorldIoNode::ninep` sub-node (one per node, matching the
   `SLOT_9P_IO` limit) before computing `ScenarioDef::id()`, and appends
   `crucible.stage=9p` (plus `crucible.stage_exec=<PATH>` when `--stage-cmd` is
   set) to the node's `cmdline`.
3. **Boots inside the stock guest**: when `crucible.stage=9p` is present on
   `/proc/cmdline`, `/init` mounts writable `tmpfs` filesystems on `/tmp` and
   `/dev/shm`, mounts the `crucible` 9p tag read-only at `/mnt/crucible`,
   prepends `/mnt/crucible/bin:/mnt/crucible` to `PATH` and `/mnt/crucible/lib`
   to `LD_LIBRARY_PATH`, prints `CRUCIBLE_STAGE_9P_READY`, executes
   `crucible.stage_exec=` (or `/mnt/crucible/entrypoint`) after
   `crucible-guest setup-complete`, and emits `CRUCIBLE_STAGE_9P_EXIT=<code>`
   with its exit status.

For scenarios checked into TOML or CI, pack the directory into `--store` once
and pin the returned `blake3:<hex>` hash in `WorldIoNode::ninep`:

```sh
crucible --store .crucible/store store pack-9p ./dist/my-workload
# Prints: blake3:<64-hex-chars>
```

## 2. Boot custom per-node or shared guest images

When your workload needs a full runtime closure, custom `/etc` configuration, or
different root images per node, supply guest assets directly on the CLI (supported
on `run`, `verify`, `save`, `resume`, `replay`, `search`, `fuzz`, `debug`, and
`serve`):

```sh
# Whole-run override:
crucible --store .crucible/store --artifact-dir .crucible/artifacts \
  run --root-image ./my-root.ext4 my.scenario.toml

# Per-node overrides (repeatable):
crucible --store .crucible/store --artifact-dir .crucible/artifacts \
  run \
  --node-root-image server=./server.ext4 \
  --node-root-image client=./client.ext4 \
  my.scenario.toml
```

Crucible also accepts `--kernel`, `--initrd`, `--node-kernel <NODE=PATH>`,
`--node-initrd <NODE=PATH>`, `--kernel-cmdline`, `--root-image-format
raw|qcow2`, and `--run-state-root`. Precedence is always:

```text
CLI flag  >  CRUCIBLE_* environment variable  >  packaged wrapper default
```

**Content-addressed store fallback:** instead of passing host paths on every
invocation, store immutable images in `--store` and set `WorldNode::root_image`,
`kernel`, or `initrd` to `blake3:<hash>`. `ProductionVmLifecycleConfig` resolves
those hashes from `--store` and materializes them atomically as `0o444` files
under `<run_state_root>/blob-assets/<blake3>.bin`.

### Build a reproducible ext4 root image

Create a root filesystem directory containing `/init`, your binaries, and their
shared libraries, then build an ext4 image without `mount` or root privileges:

```sh
fakeroot -- mkfs.ext4 -d rootfs -L my-workload -m 0 -q \
  -O '^has_journal,^metadata_csum,^64bit' root.ext4 128M
chmod 0444 root.ext4
```

`chmod 0444` is important: Crucible boots each VM with a per-node copy-on-write
(CoW) overlay backed by the base image, so marking the base image read-only
guards against accidental writes and keeps repeated runs isolated. For a
complete multi-service Nix example that packages Envoy, nginx, `curl`, and
Python into one ext4 image, inspect
[`tests/crucible/_envoy-network-guest.nix`](../../../tests/crucible/_envoy-network-guest.nix)
and its init script
[`tests/crucible/fixtures/envoy-network/init.sh`](../../../tests/crucible/fixtures/envoy-network/init.sh).

## 3. Run heterogeneous roles from one shared rootfs

For multi-node systems, you often only need one immutable `root.ext4`. Boot the
same image on every VM and select each node's behavior from custom
`WorldNode::cmdline` tokens parsed in `/init`:

```sh
# In /init (inside the shared rootfs):
cmdline=" $(cat /proc/cmdline) "
case "$cmdline" in
  *" my_app.role=server "*) exec /bin/my-server ;;
  *" my_app.role=client "*) exec /bin/my-client --peer 10.77.0.2 ;;
  *) echo "unknown role" >&2; exit 2 ;;
esac
```

Because each VM receives its own writable CoW overlay and every byte of
`cmdline` enters `World::id()` and `ScenarioDef::id()`, role selection and
tuning knobs remain isolated and content-addressed without maintaining separate
disk images per node.

## Assertions: black-box vs white-box

Crucible evaluates all assertions on the host from deterministic observations
(see [Properties, observations, and verdicts](properties-and-evidence.md)):

- **Black-box (zero guest code changes):** write structured lines to the serial
  console (`console=ttyS0` on `x86_64`, `console=ttyAMA0` on `aarch64`) and
  assert on them with `console_match`, or assert on modeled network, storage,
  and node-lifecycle facts.
- **White-box (optional `crucible-guest` and Guest Decision SDKs):** call
  `crucible-guest setup-complete` after boot setup so Crucible can take fast
  post-boot savepoints and branch cleanly, and use the zero-dependency Rust,
  Python, Go, C, or POSIX `sh` SDKs in [Guest Decision SDKs](guest-sdks.md) to
  register typed selectables, emit `guest_marker` events/assertions at exact
  retired-instruction counts, and draw seeded randomness with automatic
  fallback outside Crucible.

## Fast local edit-run-verify-debug loop

Every command runs strictly non-root by default — no root privileges, host
cgroup-v2 setup, or ext4 project-quota provisioning required:

```sh
# 1. Run your freshly built binary under modeled faults (add --formal-model or
#    --workload-oracle to attach a live formal checker):
crucible --store .crucible/store --artifact-dir .crucible/artifacts \
  run --stage ./my-test-bin my.scenario.toml

# 2. Verify determinism across independent reductions:
crucible --store .crucible/store --artifact-dir .crucible/artifacts \
  verify --stage ./my-test-bin --runs 3 my.scenario.toml

# 3. Replay a retained finding deterministically:
crucible --store .crucible/store --artifact-dir .crucible/artifacts \
  replay ./finding.crucible

# 4. Inspect the exact failing execution interactively:
crucible --store .crucible/store --artifact-dir .crucible/artifacts \
  debug ./finding.crucible
```

## Next steps

- [Quickstart](quickstart.md) — build Crucible and run the first representative
  scenario.
- [Scenarios](scenarios.md) — scenario layers, canonical TOML, and guest asset
  resolution.
- [Authoring fault scenarios](authoring.md) — attach deterministic network,
  storage, and node faults to your workload.
- [Formal verification](formal-verification.md) — attach `--formal-model` and
  `--workload-oracle` live checkers to runs and replays.
- [Interactive control and debugging](debugging.md) — inspect guest state, GDB,
  and live sessions from `crucible debug`.
