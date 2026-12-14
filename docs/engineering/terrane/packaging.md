# Packaging and AOS service integration

This page documents how Terrane is built hermetically from source via Bazel and
Nix (`pkgs.terrane`, `pkgs.terrane-edge-dist`) and composed into AOS hosts via
[`modules/services/terrane.nix`](../../../modules/services/terrane.nix).

## Native eight-binary package (`pkgs.terrane`)

- **Bazel package (`crates/terrane/BUILD.bazel`)**: `//crates/terrane:package`
  (`aos_package`, `license_domain = "apache-host"`, `Apache-2.0`, version
  `0.1.0`) bundles all **eight** native executables into `bin/`:
  `terrane`, `terraned`, `terrane-gc`, `terrane-compact`, `terrane-cached`,
  `terrane-seal`, `terrane-fuse`, `terrane-job`.
- **Nix derivation ([`pkgs/tools/terrane.nix`](../../../pkgs/tools/terrane.nix))**:
  delegates to `mkAosBazelPackage` (`-c opt`, `runtimeDeps = [gcc-libs zstd]`)
  for `x86_64-linux` and `aarch64-linux` (`role = "public-package"`).
- **Qualification `smokeTest` (`commandProbe`)**:
  - `primary`: verifies all 8 binaries exist and are executable under `$out/bin/`
    and runs `--help` cleanly (`exit 0`, stdout contains `Usage:`) on all 7
    help-capable binaries (`terrane-job`, `terraned`, `terrane-gc`,
    `terrane-compact`, `terrane-cached`, `terrane-seal`, `terrane-fuse`).
  - `badInput`: invokes `terrane not-a-command` and asserts usage exit code `2`.

Build inside `nix develop`:

```sh
aos-dev build package terrane
```

## Cloudflare Worker WASM bundle (`pkgs.terrane-edge-dist`)

[`pkgs/tools/terrane-edge-dist.nix`](../../../pkgs/tools/terrane-edge-dist.nix)
builds the deployable Cloudflare Worker bundle hermetically from source with
zero network access:

1. Constructs a minimal `mkAosBazelWorkspace` containing only the 9-crate
   WASM-clean closure (`terrane-authz`, `terrane-catalog`, `terrane-cbor`,
   `terrane-core`, `terrane-edge`, `terrane-format`, `terrane-pack`,
   `terrane-trust`, `terrane-wire`) plus `tools/bazel`.
2. Compiles `//crates/terrane/terrane-edge:wasm_package` with `-c opt
   --platforms=//tools/bazel/toolchains:wasm32`.
3. Runs `wasm-bindgen --target bundler --no-typescript --out-name index`,
   rewrites the bindgen glue preamble for Cloudflare Workers ESM loading, and
   bundles `shim.js` with `esbuild --format=esm --bundle` (marking
   `./index.wasm`, `cloudflare:sockets`, and `cloudflare:workers` external).
4. Installs `$out/shim.mjs` and `$out/index.wasm`.
5. **Qualification `smokeTest`**: `primary` verifies `shim.mjs` references
   `index.wasm` and `index.wasm` starts with the WebAssembly magic `\0asm`;
   `badInput` verifies no undeclared `shim.mjs.map` source map is emitted.

Build inside `nix develop`:

```sh
aos-dev build package terrane-edge-dist
```

## Dendritic system module (`modules/services/terrane.nix`)

[`modules/services/terrane.nix`](../../../modules/services/terrane.nix) is an
opt-in Dendritic module (`options.aos.terrane.enable`, default `false`):

- **Packages & files**: installs `pkgs.terrane` and `pkgs.composefs` into
  `environment.systemPackages`; renders `/etc/terrane/config.toml` (camelCase
  keys matching `terrane-config`), `/etc/sysusers.d/terrane.conf`, and
  `/etc/tmpfiles.d/terrane.conf`.
- **Evaluation-time assertions**: mirrors `Terrane.Config.problems` at Nix eval
  time (scheme-to-kind matching, unique 64-hex issuers/snapshot/ts keys,
  paired TLS paths, `CatalogTiming` grace inequalities, distinct
  `snapshotKeyFile != tsKeyFile`, lease `0 < margin < term`, unique exposure
  endpoints, `legacyCacheMultiDomain`, and expiring-surface restrictions for
  `retention` / `quotaBytes`).
- **Static UID/GID allocation (`420..425`)**: provisions `terraned` (`420`),
  `terrane-gc` (`421`), `terrane-cache` (`422`), `terrane-seal` (`423`,
  supplementary `terrane-cache`), `terrane-fuse` (`424`, supplementary
  `terrane-cache`), and `terrane-compact` (`425`). When `storeKind =
  "directory"`, adds `terrane-gc`, `terrane-cache`, and `terrane-compact` to
  supplementary group `terraned` (`420`) with `UMask=0007` over the `2770`
  directory store.
- **Systemd hardening and lifecycle topology**:
  - `commonHardening` sets `NoNewPrivileges=yes`, `ProtectSystem=strict`,
    `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`,
    `CapabilityBoundingSet=""`, `MemoryDenyWriteExecute=yes`,
    `RestrictNamespaces=yes`, `SystemCallArchitectures=native`, and intentionally
    omits `RestrictSUIDSGID=yes` so `S_ISGID` inheritance on `sealed/`
    (`2750`), `staging/` (`2700`), and directory stores (`2770`) works without
    `EPERM` on `mkdirat`.
  - `terrane-cache-setup.service` runs root pre-start `install -d -m 3770` on
    `ipcDir` and `terrane-cached --setup-root` (retaining block-device
    visibility for `quotactl_fd`).
  - `terrane-cached.service` and `terrane-seal.service` are coupled via
    `BindsTo=` / `PartOf=`, each given a single `ReadWritePaths = [cache.directory
    ipcDir]` so atomic `linkat`/`renameat` stay on one VFS mount.
  - `terrane-compact.service` mounts `snapshotKeyFile` and `tsKeyFile` via
    `ReadOnlyPaths=` (mode `0400`, owned `425:425`).
  - `terrane-fuse.service` runs in the **host mount namespace** (deliberately
    omitting `ProtectSystem`, `PrivateTmp`, `PrivateDevices`, and
    `PrivateNetwork`), isolating network access via
    `RestrictAddressFamilies=AF_UNIX`, granting `DeviceAllow=/dev/fuse rw` and
    `AmbientCapabilities=CAP_SYS_ADMIN`, and wiring `ExecReload = kill -HUP
    $MAINPID` when `mode = "following"`.
  - `environmentFile` is wired **only** to `terraned`, `terrane-gc`,
    `terrane-compact`, and `terrane-cached`.
