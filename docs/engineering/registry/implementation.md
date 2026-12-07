# Registry implementation

This page maps the registry design onto crates, modules, CLI boundaries, and
persisted client state. Design rationale and protocols live in
[`architecture.md`](architecture.md), [`http-layout.md`](http-layout.md),
[`repository-layout.md`](repository-layout.md),
[`versioning-and-channels.md`](versioning-and-channels.md),
[`packs-and-deltas.md`](packs-and-deltas.md),
[`signing-and-trust.md`](signing-and-trust.md),
[`publishing.md`](publishing.md), [`release-stages.md`](release-stages.md),
and [`nix-cache.md`](nix-cache.md).

---

## 1. Crate ownership and CLI boundaries

| Crate | Role |
|---|---|
| `crates/registry/aos-registry-format` | Wasm-clean, I/O-free wire contracts (`manifest.rs`, `stack.rs`, `consumer.rs`, `keymap.rs`, TUF, tag verification). |
| `crates/registry/aos-registry-client` | Consumer sync (`registry/git/`), pure-Rust dumb-HTTP reader (`registry/dumb_http.rs`), libgit2 repo access (`registry/repo.rs`), object store (`registry/objectstore.rs`), pack/delta fetch (`registry/fetch.rs`), key store and SSHSIG verification (`security.rs`, `registry/keys.rs`), and dry-run barrier (`dry_run.rs`). |
| `crates/registry/aos-registry-authoring` | Producer (`apr`): command parser (`commands.rs`), handlers (`registry_ops/`), pack/thinpack builders (`registry/pack.rs`, `registry/thinpack.rs`), static Nix cache generator (`registry/nixcache/`), and ordered static uploader (`registry/static_upload.rs`). |
| `crates/packages/aos-package-manager` | Host package installation, narinfo-driven NAR download (`download.rs`), `store/` verification (`verify.rs`), and `apm` subcommands (`lib.rs`). |
| `crates/artifacts/aos-nar` | Shared `NarInfo` parser/formatter (`info.rs`) and static cache rendering / `NarInfoSigner` (`cache.rs`). |
| `crates/packages/aos-nix-cache` | Static object upload/download backends (`fs`, `http`, `s3`, `sftp`). |
| `crates/core/aos-sshsig` | Pure-Rust Ed25519 OpenSSH keygen, signing, and SSHSIG verification. |

Independent `apm` and `apr` parsers live in `crates/cli/aos-cli/src/cli/mod.rs`
(`ApmCli`, `AprCli`). Consumer registry commands live under `apm registry`;
producer commands exist only in `apr`. `aos` has no package subcommand,
AOS-specific release orchestration runs under `aos maintain release`, and
private on-host lifecycle operations run through `aos-package-runtime`.

Neither `apr` nor `apm` executes a `git` binary in production (`registry::repo`
and `registry::porcelain` use libgit2; `registry::dumb_http` handles plain
`http(s)://` and rejects `bundle-list.toml` origins). Test-only `gitcmd`
helpers exist solely for stock-Git interoperability tests.

---

## 2. Producer module map (`apr`)

All handlers live under `crates/registry/aos-registry-authoring/src/registry_ops/`
(re-exported by `registry_ops.rs`; full command semantics in
[`publishing.md`](publishing.md)):

| Commands | Module |
|---|---|
| `apr create` | `lifecycle.rs` |
| `apr keys ...`, `apr trust ...` | `trust.rs` |
| `apr publish` | `publish.rs` |
| `apr commit`, `apr push` | `workflow.rs` |
| `apr store ...` | `store_commands.rs` |
| `apr tag`, `apr sign` | `tags.rs` |
| `apr channel ...` | `channels.rs` |
| `apr cache ...`, `apr origin ...` | `distribution.rs` |
| `apr release`, `apr stage ...` | `release.rs` |

Every mutating handler refreshes `info/refs`, `objects/info/packs`, and
`objects/info/alternates` via `registry::objectstore`. `apr release` holds a
local publisher lock and coordinates `--stage` / `--from-stage` candidate
revisions ([`release-stages.md`](release-stages.md)).

---

## 3. Consumer sync and persisted state (`apm`)

`apm update` drives `registry::git::sync_git`, which assembles trusted keys
without TOFU, verifies and fast-forwards the roster head, validates `keys.toml`,
verifies the selected release (`tag → tag → commit` + AOS-TUF), extracts
`packages/`, `store/`, provenance, `registry.toml`, `keys.toml`, and
`.gitattributes`, pins rotated keys last, and persists `[registry.state]`
([`signing-and-trust.md`](signing-and-trust.md)).

Channel sync resolves the persisted bucket with probe-forward fallback and
fetches objects via `registry::fetch` (thin delta → `X.Y.0` full pack → loose
fallback; [`packs-and-deltas.md`](packs-and-deltas.md)). Torn-publish e2e tests
verify that an early partition naming an unpublished release is skipped in
favor of the prior usable partition/floor and that interleaved stale writes are
rejected as rollbacks.

Per-registry config files in `registries.d/<name>.toml` are merged across
`/etc/apm` (overridable via `APM_SYSTEM_CONFIG_DIR`), `/var/lib/apm/config`,
and (user scope) `~/.config/apm`. Mutable sync state lives in `[registry.state]`
(`RegistryState` in `crates/registry/aos-registry-format/src/consumer.rs`):

```toml
[registry.state]
last_commit = "<sha256 commit>"
selected_channel = "stable"
default_channel = "stable"
last_roster_commit = "<sha256 commit>"
floor = "1.4.2"
bucket = 183
retained = ["1.0.0", "1.4.0", "1.4.2"]
last_update = "2026-02-16T12:00:00Z"
tuf_root_version = 3
tuf_targets_version = 41
tuf_snapshot_version = 41
tuf_timestamp_version = 977
```

| Field | Purpose |
|---|---|
| `last_commit` | Last verified selected commit (base for selected-release fast-forward check). |
| `selected_channel` | Tracked channel name (configured or discovered from `HEAD`). |
| `default_channel` | Persisted `HEAD` channel when no explicit tracking mode is configured. |
| `last_roster_commit` | Last verified trust-roster commit (fast-forwarded independently of selected release). |
| `floor` | Monotonic semver anti-rollback floor. |
| `bucket` | Persisted rollout partition (`0`–`255`). |
| `retained` | Local delta-base releases kept on disk (minimum `{X.0.0, X.Y.0, X.Y.Z}`); others are pruned. |
| `last_update` | Local freshness clock; refreshed on first sync and semver advance only, checked against `max_staleness_seconds`. |
| `tuf_*_version` | Monotonic AOS-TUF metadata version floors per role. |

---

## 4. Key validation targets

- `checks.vm.apm.registry-validation-stock-git-matrix` — dumb-HTTP sha256 clone
  interoperability with pinned Git 2.42.0 and current Git.
- `checks.vm.apm.registry-validation-origin-cdn-layout` — immutable-first
  upload ordering and per-path `Cache-Control`/content-type metadata.
- `checks.vm.apm.registry-validation-stock-nix-backend-array` — static Nix
  cache (`require-sigs = true`) and mixed `file://`/`s3://`/`sftp://` uploads.
- `AOS_PACKAGE_TEST_REAL_NIX_CACHE=1` — opt-in host-store-mutating Rust e2e
  cache tests.
