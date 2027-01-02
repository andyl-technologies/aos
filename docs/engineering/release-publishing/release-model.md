# Release model

This page defines the vocabulary of canonical release publishing — registry,
tier, channel, release class, surface, destination, and profile — and the
policy each one carries. The contracts live in
`crates/release/aos-release-format`; the shipped policy values live in the
Nix-evaluated qualification contract under `qualification/modules/`.

## Registries and tiers

AOS defines two built-in registries — `andyl/main` (the supported catalog) and
`andyl/experimental` (the experimental registry) — alongside support for
self-hosted and on-premises `<org>/<registry>` slugs outside the reserved
`andyl/` namespace (`crates/release/aos-release-format/src/registry.rs`).
Registries are separate security and assurance domains: they differ in key
custody, publication infrastructure, and data lifecycle, not in the maturity
of the software they carry. Maturity is expressed by channels inside a
registry, so there is no environment- or maturity-named registry. Releases
never move across registries.

| Registry | Tier | Channel kinds | Surfaces |
|---|---|---|---|
| `andyl/main` | `production` (fixed) | `edge`, `candidate`, `stable` | `staging` and `production` (both required) |
| `andyl/experimental` | `testing` (fixed) | `edge` only | `production` (direct), optional `staging` |
| `<org>/<registry>` (self-hosted, `org != andyl`) | explicit `registry_tier` (`production` or `testing`) | follows tier | follows tier |

Built-in `andyl/*` tiers are fixed and cannot be overridden or downgraded
(`andyl/main` is always `production`). Self-hosted registries outside `andyl/`
must declare an explicit `registry_tier` in maintainer configuration and frozen
plans (`--tier production|testing`), failing closed when omitted.

The experimental registry exists to publish experimental `edge` builds and
rehearse changes to the release mechanism against its own trust root and
disposable data. A destructive experimental-root reset advances the registry
identity (`andyl/experimental-v2`, and so on) so an old image cannot silently
accept a replacement out-of-band root.

## Channels and release classes

A channel's *kind* is the prefix before the first `-`, so a per-train channel
such as `stable-2026.3` has kind `stable`. Each channel keeps the registry's
256 signed partitions ([versioning and channels](../registry/versioning-and-channels.md));
those partitions are rollout rings within a channel, not additional channels.

All release-facing crates share one strict, bijective, `Ord`-consistent version
and identifier grammar (`crates/core/aos-core/src/version.rs`):

```text
ReleaseVersion   := <YYYY>.<M>.<P> [ -rc.<N> | -dev.<YYYYMMDD>.<N> ]
ReleaseId        := "release-" <ReleaseVersion>
ReleaseSourceTag := "release/" <ReleaseVersion>
OciReleaseTag    := <ReleaseVersion>
```

Release versions are SemVer without a `v` prefix, with the first three numeric
fields used as a calendar train (`ReleaseClass::from_version` in
`crates/release/aos-release-format/src/plan.rs`, with destination and request
submodules under `crates/release/aos-release-format/src/plan/` (`destinations.rs`,
`request.rs`, `containers.rs`)). The prerelease form selects the release class,
and the class limits which channel kinds it may reach
(`class_allows_channel_kind` in
`crates/release/aos-release-format/src/plan/destinations.rs`):

| Version | Class | Allowed channel kinds |
|---|---|---|
| `2026.10.0-dev.20260902.1` | edge | `edge` |
| `2026.10.0-rc.2` | candidate | `candidate` |
| `2026.9.0`, `2026.9.1` | stable | `candidate`, then `stable` |

Months have no leading zero because SemVer forbids leading zeroes; precedence
is ordinary SemVer precedence, and build metadata is not used. Every version is
globally unique and immutable: a failed candidate number is never reused, and a
stable release is the same signed final-version candidate with a later channel
promotion, not a retag. The consumer's monotonic floor is registry-wide, so a
host that took a `candidate` release cannot switch to an older `stable`
release; it waits for `stable` to reach its version.

## Surfaces and destinations

Each `production`-tier registry has both a **staging** and a **production**
surface, and every consumer-facing destination (`production/production/*`)
requires a preceding staging publication (`after = ["staging"]`) and staging
qualification evidence.

Each `testing`-tier registry (such as `andyl/experimental` or a self-hosted
single-Hub `testing` registry) may omit `[surfaces.staging]` and publish
directly to a single consumer-facing `[surfaces.production]` surface
(`production/testing/edge` selects `profile = "build"` with `after = []`).
Maintainers who want to exercise the two-surface staging flow on a `testing`
registry may still configure `[surfaces.staging]`, in which case both
`staging/edge` and `production/edge` are planned with distinct surface
identities.

A surface is either an AOS Hub deployment (at any configured `https://` origin
URL, optionally selected at plan time via `--hub <URL>` or `AOS_HUB`) or a
**static origin** (filesystem, S3, or SFTP, written directly by the maintainer
host and read back anonymously). A static surface proves its identity with a
`.aos-surface` file served at its read-back root, advances channels by
compare-and-swap on a signed generation record, and issues publication and
channel receipts signed by the surface-receipt role. A Hub surface uses its
RPC publication protocol and its own receipt key.

When both surfaces are configured, supported surface pairs are Hub staging
with Hub production, Hub staging with static production, and static staging
with static production. Static staging with Hub production is rejected because
a Hub cannot verify static staging receipts
(`crates/release/aos-release-format/src/plan/destinations.rs`). Once a plan is
frozen, its surface origins and identities are immutable: passing a different
`--hub` URL to post-plan commands fails closed.

A **destination** is one `<surface>/<channel>` target, such as
`staging/candidate` or `production/stable-2026.3`. The plan freezes every
destination's selected profile digest, derived gates, soak, and rollout rings,
so changing any of them (including through a signed override) changes the plan
digest:

```json
{"name":"production/stable","surface":"production","channel":"stable",
 "profile":"soak","profile_digest":"sha256:...","soak_seconds":604800,
 "gates":[{"policy_id":"build-integrity","policy_digest":"sha256:...","blocking":true}],
 "rings":[{"partitions":4,"observe_seconds":86400},{"partitions":256,"observe_seconds":0}]}
```

## Profiles

A destination is one `(surface, registry tier, channel kind)` cell of the
publication table (`qualification/modules/destinations.nix`), and it selects a
named **profile** (`qualification/modules/profiles.nix`, validated against the
Rust qualification contract under
`crates/release/aos-release-format/src/qualification/`): the bundle of
requirements, claims, soak, review, matrix completeness, fitness, rollout
rings, and override policy a release must satisfy before reaching it.

| Destination (surface/tier/kind) | Profile | Prerequisites (`after`) |
|---|---|---|
| `staging/*/*` | `build` | none (`[]`) |
| `production/testing/edge` | `build` | none (`[]`) |
| `production/production/edge` | `smoke` | `["staging"]` |
| `production/production/candidate` | `functional` | `["staging"]` |
| `production/production/stable` | `soak` | `["staging"]` |

| Profile | Meaning | Soak | Review | Complete matrix | Rollout |
|---|---|---|---|---|---|
| `build` | Reproducible, authorized build of the complete closure. | none | 0 | no | all 256 partitions |
| `smoke` | Automated exact-byte functional checks on the changed targets. | none | 0 | no | all 256 partitions |
| `functional` | Reviewed functional qualification of every target with fresh environment fitness. | none | 1 | no | all 256 partitions |
| `soak` | Complete-matrix qualification with a week of observation and staged rollout. | 7 days | 1 | yes | 4, 32, 128, then 256 partitions, observing 1, 1, and 2 days |

The contract's assertions enforce that every profile requires
`build-integrity`, that functional profiles keep the native ability
qualification requirements, that a `qualified` claim requires
`rollout-observation` and at least one day of soak, and that rollout rings
strictly increase and end at all 256 partitions.

**Fitness attestations** prove recovery capability of the environment rather
than of one release. Profiles name the fitness kinds they require and their
freshness: `functional` requires weekly storage-restore and alert-delivery
attestations and quarterly authority-recovery and hub-restore exercises;
`soak` adds a quarterly key-rotation exercise. Attestations are signed,
identity-bound inputs (`fitness.rs`) checked against the destination's profile
at publication time; they are not repeated per release.

An **emergency** is not a separate release class. It is a threshold-signed
**profile override** (`profile_override.rs`) of the `soak` profile's soak
window and rings, which is the only profile whose override policy permits
relaxing them. The override is bound into the plan digest.

## First releases and predecessors

Ordinary releases bind a same-registry `qualification_predecessor` so
change-scoped profiles (`smoke`) test only changed cells and update/recovery
qualification exercises transitions from the previous release. A brand-new
registry has no prior publication yet: planning with `--first-release` sets
`first_release = true` on the generation-0 `ReleasePlan`, which authorizes
omitting `qualification_predecessor` (skipping only predecessor-dependent
transition obligations while keeping every other qualification requirement).

## Platform matrix and first-class OCI containers

The package matrix contains exactly four targets: `x86_64-linux`,
`aarch64-linux`, `x86_64-darwin`, and `aarch64-darwin`
(`crates/release/aos-release-format/src/platform.rs`). Only the two Linux
targets carry system images and recovery artifacts; a Darwin image cell is
invalid. Package eligibility is a fail-closed, Nix-derived inventory
(`inventory/`); a profile that requires a complete matrix (`soak`) admits a
release only when every cell is present and qualified.

Canonical OCI containers are first-class entries in `ReleasePlan.containers`
(`ContainerPlan` in `crates/release/aos-release-format/src/plan/containers.rs`),
binding the target repository, Nix `publicationInputs` derivation and output
store path, non-deferred Linux target platforms, canonical `OciReleaseTag`
(`:<version>`), and DSSE attestation contract (`aos-container-signature-dsse-v1`).
During Stage 3 (`sign`), `finalize_container` signs each planned container over
`sign-exchange-v1` under `SignerRole::Container` and installs its verified
bundle atomically at `containers/<repo>/<image>/finalized/`. During channel
promotion, Hub's `AdvanceReleaseChannel` updates the channel frontier,
partitions, and verified OCI tags (`:<version>`, `:<channel>`, and `:latest`
for `stable`) in one atomic checked database transaction. `ChannelService`
(`ListChannels` and `GetChannel`) exposes each channel's authoritative
compare-and-swap `generation` from the Hub's channel-advance ledgers
(`release_channel_advances` and `release_direct_channel_advances`), and
`HubSurface::current_generation` queries the Hub before advancing a ring
(taking the maximum with local known receipts and failing closed on RPC errors)
so delta releases advance cleanly from the predecessor's committed generation.

## Six-stage resumable engine and incremental fast path

The porcelain executes releases through a six-stage state machine —
`plan -> build -> sign -> publish -> verify -> promote` — driven by
`aos maintain release run` (with `new`, `advance`, `publish`, `status`,
`explain`, and `abort` retained as explicit entry points). Each work directory
stores its authoritative stage transitions, resumable item checkpoints, rollout
halts, emergency overrides, and hash-chained journal rows in `<work>/state.sqlite`
and exports one canonical `<work>/journal.jsonl`.

Local build, image, container, registry, and cache outputs stage inside sibling
`.tmp-*` directories and install atomically via `renameat_with(..., NOREPLACE)`
plus parent `fsync`; interrupted runs automatically clean orphaned `.tmp-*`
directories on resume without ever overwriting committed outputs. During
registry finalization (`finalize_registry`), the engine also emits one signed
canonical release catalog (`aos.release.catalog/v1` at
`releases/<class>/<version>/release-catalog.json`) containing the release's
packages, pre-extracted native documentation search rows, container release
root, and system OS image delivery contracts so Hub indexers ingest the entire
release in a single verified read without remote `.nar` decompression.

When a cryptographically verified `qualification_predecessor` bundle is
configured (and `--no-delta-reuse` is not set), planning evaluates per-platform
Nix inventories in parallel with deterministic ordering, `build` reuses
verified predecessor `--check` attestations for unchanged reproduced
derivations, `prepare-registry` verifies and carries forward unchanged package
entries (catalog TOML, active-key-signed DSSE provenance, reachable `store/`
realisation records, and deterministically chained transparency-log entries)
from the verified predecessor bundle's finalized registry commit while
authoring and signing changed packages concurrently under a single publish lock
with deduplicated `store/` batching and deterministic canonical output,
`finalize-cache` reuses active-key-verified `.narinfo` signatures for unchanged
store paths, and `finalize-image` reuses verified finalized image sets when the
unsigned assembly digest, platform, and active signing keys match exactly. Any
single-byte input change, metadata or companion-digest drift, key rotation, or
corrupted predecessor signature fails closed.

Release evaluations pass the planned calendar version dynamically via
`--argstr releaseVersion <version>` into `default.nix` (`lib/build/mk-system.nix`
into `modules/base/system.nix`), overriding static profile fallbacks during
image assembly derivation, container `publicationInputs` instantiation, and
artifact profile verification while leaving default evaluations unchanged when
`releaseVersion` is omitted. During Stage 2 (`build`), root instantiation
covers packages, planned `logical-disk` unsigned image assemblies, and planned
containers, and `build` unconditionally verifies store validity and realizes
every unrealized planned `logical-disk` unsigned image assembly (as well as
planned container derivations) before entering Stage 3 (`sign`) — including on
delta builds where all package outputs are already valid in `/nix/store`.

Operational recovery preserves monotonic anti-rollback and signature custody:
`aos maintain release halt --to <dest> --reason <text>` records an audited halt
in `<work>/state.sqlite` and `<work>/journal.jsonl` that immediately stops
further ring expansion; `aos maintain release revert --bad <release-id> --to-commit <sha>`
prepares a strictly higher fix-forward patch release from a known-good commit;
and `aos maintain release override-emergency` (or `run --emergency-override`)
records explicit operator reason and justification without weakening
cryptographic verification or TUF floors.
