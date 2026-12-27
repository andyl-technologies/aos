# Release maintainer machine and configuration

Describes the designated maintainer machine (`aos.services.releaseCoordinator`),
its `release-tooling` closure, maintainer TOML configuration, and Hub credential
resolution. Part of the [canonical release coordinator](canonical-releases.md)
reference; read by [release commands](release-commands.md).

## Configure the designated maintainer machine

Enable `aos.services.releaseCoordinator` only in private machine configuration
with six hermetic wrapper programs: manual content-release driver, restricted
TUF timestamp renewal, encrypted backup, clean-directory restore verification,
alert delivery, and alert-delivery check. The public module carries no machine
identity or deployment paths.

The module creates isolated locked service accounts and state directories, loads
disjoint credentials via systemd credentials, and rejects Nix-store credential
paths:
- **Content release (`aos-release-coordinator.service`):** manual start only (no
  timer; the no-CI control point).
- **Timers:** TUF timestamp renewal every 12h, backup daily, network-denied
  restore check weekly, alert check (`aos-release-alert-check.service`) weekly.
- **Fitness attestations:** `aos-release-alert-check` records `alert-delivery`
  and the restore check records `storage-restore` under `fitnessRoot` (default
  `/var/lib/aos-release-coordinator/fitness`, setgid `aos-release-fitness`),
  signed via `fitnessCredentials`. Machine-run attestations expire after 14 days;
  manual `aos maintain release fitness run <kind>` drills expire after 90 days.
- **Locking and alerts:** Failed units invoke the isolated alert service with
  only the unit name and alert credentials. Content release, backup, and restore
  share a nonblocking advisory lock (overlaps fail closed and alert). Timestamp
  renewal uses separate state, credentials, and no content-state lock.
- **Credential hygiene:** Wrappers take no CLI secrets, read from
  `$CREDENTIALS_DIRECTORY`, and keep staging and production upload credentials
  in separate operator steps.

### Release tooling environment

The coordinator resolves its own store path, per-platform qualification
executors (`libexec/aos-release/executors/<platform>/{run,identity}`), and
[file-backed signer](release-step-commands.md#file-backed-signer-for-registries-without-an-hsm)
(`libexec/aos-release/signer/aos-release-signer`) from the `release-tooling`
closure (`AOS_RELEASE_TOOLING`, entered via `nix develop .#release` or installed
for service wrappers).

Without the wrapper, `aos maintain release` falls back to its owning
`/nix/store/<name>` root; out-of-store binaries (e.g. `cargo build`) can inspect
state but refuse `new`, `advance`, and qualification steps. All roles on a host
must run the same closure so the `tooling` fitness binding matches.

### Maintainer configuration

Search order: `--config`, `$AOS_RELEASE_CONFIG`, `/etc/aos-release/maintainer.toml`,
`~/.config/aos/release.toml`. Schema: `aos.release.maintainer-config/v1`
(unknown keys rejected). Keep separate files, state, and credentials per
registry.

```toml
schema_version = "aos.release.maintainer-config/v1"
work_root = "/var/lib/aos-release-coordinator/releases"
fitness_root = "/var/lib/aos-release-coordinator/fitness"
registry = "andyl/experimental"
protected_branch = "master"
contributor_authorization = "/etc/aos-release/release-contributor-authorization.json"
retention_policy = "/etc/aos-release/release-retention-policy.md"
restricted_operator_policy = "/etc/aos-release/restricted-operator-policy.md"
predecessor_bundle = "/var/lib/aos-release-coordinator/predecessor"
trusted_keys = ["release-evidence-v1=/etc/aos-release/keys/release-evidence-v1.pub"]

[git]
name = "AOS Release"
email = "release@aos.andyl.org"

[surfaces.staging]
# Optional on `testing`-tier registries (omit to publish `production/edge`
# directly to `[surfaces.production]`). Required on `production`-tier
# registries (`andyl/main` or self-hosted `registry_tier = "production"`).
kind = "hub"
origin = "https://aos.staging.andyl.org"
identity = "staging-2026-09"
receipt_keys = ["staging-publication-v1=/etc/aos-release/keys/staging-publication-v1.pub"]
# Optional: falls back to AOS_TOKEN, then active `aos hub login` profile.
token_credential = "staging-token"

[surfaces.production]
kind = "static"
origin = "s3://aos-registry/andyl-experimental"
readback_origin = "https://cdn.example.org/andyl-experimental"
identity = "cdn-2026-09"
s3_region = "auto"
s3_endpoint = "https://s3.example.org"

[signer]
config = "/etc/aos-release/signer.json"
timeout_seconds = 900
provider_revision = "provider-2026-09"

[signer.roles.registry]
key_id = "registry-v1"
public_key = "/etc/aos-release/keys/registry-v1.pub"
verification_identity = "provider-registry-slot"

[signer.roles.surface-receipt]
key_id = "surface-v1"
public_key = "/etc/aos-release/keys/surface-v1.pub"
verification_identity = "provider-surface-slot"

[signer.roles.release-evidence]
threshold = 2
keys = [
  { key_id = "release-evidence-v1", public_key = "/etc/aos-release/keys/release-evidence-v1.pub", verification_identity = "slot-1" },
  { key_id = "release-evidence-v2", public_key = "/etc/aos-release/keys/release-evidence-v2.pub", verification_identity = "slot-2" },
]

[tuf]
root = "/etc/aos-release/tuf/root.json"
trusted_root_keys = ["root-v1=/etc/aos-release/keys/root-v1.pub"]
trusted_root_threshold = 1

[reviewer]
key_id = "release-evidence-v1"
public_key = "/etc/aos-release/keys/release-evidence-v1.pub"

[alert]
program = "/etc/aos-release/bin/alert"
destination = "oncall@example.org"
```

| Key | Meaning |
| --- | --- |
| `schema_version` | `aos.release.maintainer-config/v1` |
| `work_root` | Private directory holding one work directory per release |
| `fitness_root` | Shared directory for `<kind>/<performed_at>.json` fitness attestations |
| `registry` | Registry published by this config (`andyl/main`, `andyl/experimental*`, or a self-hosted `<org>/<registry>`); `new --registry` must match |
| `registry_tier` | Optional for built-in `andyl/*` registries (cannot contradict their fixed tier); required (`production` or `testing`) for self-hosted `<org>/<registry>` slugs |
| `protected_branch` | Protected source branch (`master` only) |
| `branch_prefix` | Optional prefix for overridden `<prefix>hotfix-*` branches (falls back to `AOS_BRANCH_PREFIX`, git config `aos.branchPrefix`, `spice.branchCreate.prefix`, `github.user`) |
| `signing_mode` | `local` (default, synchronous) or `multiparty` (prepare requests, collect co-signer shares via `aos maintain release sign`); also allowed under `[signer]` if matching |
| `contributor_authorization`, `retention_policy`, `restricted_operator_policy` | Policy files whose digests the plan binds (restricted policy is never published) |
| `predecessor_bundle` | Verified signed bundle of the prior release for qualification and change scoping |
| `trusted_keys` | Independently obtained `KEY_ID=PATH` manifest verification keys |
| `git.name`, `git.email` | Organization release identity for registry commits/tags (no control chars or angle brackets) |
| `surfaces.<role>.kind`, `origin`, `readback_origin`, `identity` | `hub` or `static` (`file://`, `s3://`, `sftp://`); `readback_origin` required for `s3://`/`sftp://`; `identity` is Hub deployment ID or `.aos-surface`; `[surfaces.staging]` is required for `production`-tier registries and optional for `testing`-tier single-surface direct publication |
| `surfaces.<role>.receipt_keys` | `KEY_ID=PATH` keys verifying publication and channel receipts (Hub receipt keys or static `surface-receipt` key) |
| `surfaces.<role>.token_credential` | Optional Hub token credential name under `$CREDENTIALS_DIRECTORY` or absolute path ([Hub credentials](#hub-credentials)) |
| `surfaces.<role>.s3_region`, `s3_profile`, `s3_endpoint` | S3 settings for `s3://` origins (AWS default credential chain) |
| `surfaces.<role>.ssh_key_credential`, `ssh_password_credential` | SFTP credentials for `sftp://` origins |
| `surfaces.<role>.hub_schema` | Reported Hub schema version (`hub-schema` fitness binding; Hub surfaces only) |
| `signer.config`, `signer.executable` | External signer config (`AOS_RELEASE_SIGNER_CONFIG`, required if `executable` unset) and optional adapter path (defaults to bundled `aos-release-signer`) |
| `signer.timeout_seconds`, `signer.provider_revision` | Per-operation timeout (1–900s, default 900) and default provider revision |
| `signer.roles.<role>` | Single-key (`key_id`, `public_key`, `verification_identity`, threshold 1) or multi-key (`keys`, `threshold`), plus optional `provider_revision` override |
| `tuf.root`, `trusted_root_keys`, `trusted_root_threshold` | Current TUF root and independent verification inputs |
| `reviewer.key_id`, `public_key` | Release-evidence key for `review` and `fitness run` |
| `alert.program`, `alert.destination` | Alert program and destination (section digest = `alert-config` fitness binding) |

`predecessor_bundle`, `trusted_keys`, `[tuf]`, `[reviewer]`, and `[alert]` are
optional until a command needs them. `[surfaces.staging]` is required on
`production`-tier registries and optional on `testing`-tier registries: when
omitted, `aos maintain release new`/`run`/`advance` reads the registry base
from `[surfaces.production]` and plans and publishes only `production/edge`
directly (`profile = "build"`, `after = []`) without staging receipts or
staging qualification evidence. When both surfaces are configured, staging and
production must have distinct identities.

For Hub production surfaces, `--hub <URL>` (or `AOS_HUB`) overrides
`surfaces.production.origin` at plan time (`new` / `run --version`); once a
plan is frozen, post-plan commands (`run`, `advance`, `publish`, `step publish`,
`step bootstrap`, `step channel advance`, `step timestamp publish`) verify
that any supplied `--hub` URL equals the frozen plan's Hub origin and fail
closed on mismatch. Every `*_credential` resolves no-follow under
`$CREDENTIALS_DIRECTORY` or an absolute path and is trimmed; no secrets live
in the TOML file.

#### Hub credentials

Workflow commands (`new`, `advance`, `publish`) resolve Hub tokens in order:
1. surface `token_credential`;
2. non-empty `AOS_TOKEN`;
3. active renewable `aos hub login` profile for that origin
   (`$AOS_CONFIG_HOME/hub-profiles.json`, else `$XDG_CONFIG_HOME/aos/` or
   `~/.config/aos/`), auto-refreshed before use and per multipart operation.

If both surfaces are Hubs without `token_credential`, run
`aos hub login --hub <origin>` before switching surfaces or set
`token_credential` on one (`AOS_TOKEN` applies to every Hub lacking
`token_credential`). An unreadable configured credential fails closed without
falling through. Direct `step` commands check `--token` / `AOS_TOKEN`, then
`--config` `token_credential`, then the active login profile; `status` and
`explain` are offline.
