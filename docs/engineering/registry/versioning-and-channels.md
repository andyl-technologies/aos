# Registry versioning and channels

This page defines how AOS registries version releases (bare semver), model
channels (unsigned frontier branches plus 256 signed rollout partitions),
assign hosts to deterministic buckets, enforce monotonic anti-rollback, and
configure client tracking modes. See [`http-layout.md`](http-layout.md),
[`signing-and-trust.md`](signing-and-trust.md),
[`packs-and-deltas.md`](packs-and-deltas.md),
[`publishing.md`](publishing.md), [`release-stages.md`](release-stages.md),
and [`implementation.md`](implementation.md).

---

## 1. Three-layer model

| Concept | Modeled as | Signed? | Consumed by |
|---|---|---|---|
| **Release** | `refs/tags/<semver>` → commit | **yes** | stock git (`verify-tag`) + AOS |
| **Channel branch** | `refs/heads/<channel>` (head = **frontier**) | no | stock git convenience |
| **Channel rollout** | 256 partition tag objects `/channels/<name>/00..ff` | **yes** | AOS rollout only |

The branch head is a derived unsigned pointer tracking the **frontier** (the
newest release any partition targets), and `HEAD` symlinks to the default
channel branch. Stock `git pull <channel>` always lands on the frontier with no
rollout gating; only AOS clients follow the 256 signed partitions.

---

## 2. Semver versioning and release paths

Releases use standard [semver](https://semver.org/) with **no `v` prefix**
(`1.1.2`, `1.1.0-alpha.1`, `1.0.0-beta+exp.sha.5114f85`). Precedence follows
semver exactly (numeric `major.minor.patch`, prerelease `<` release, numeric
`<` alphanumeric identifiers, build metadata `+…` ignored for precedence) and
agrees with Git commit ancestry because publishers only tag forward.

Release object directories live at `/releases/<major>/<minor>/<patch…>/`, where
the third segment holds everything after `major.minor`:

| Semver | Release path |
|---|---|
| `1.1.2` | `/releases/1/1/2/` |
| `1.1.0-alpha.1` | `/releases/1/1/0-alpha.1/` |
| `1.0.0-beta+exp.sha.5114f85` | `/releases/1/0/0-beta+exp.sha.5114f85/` |

---

## 3. 256 signed partition tags and bucket selection

Each channel serves **exactly 256** raw signed annotated Git tag objects at
`/channels/<name>/00`…`ff` (outside `info/refs`, invisible to stock Git). Each
tag carries embedded tag-name `<name>` and points at a signed semver tag
(`tag → tag → commit`), verified for both Ed25519 signature and name-binding
([`signing-and-trust.md`](signing-and-trust.md)).

### Deterministic, persisted bucket

On first channel sync, a consumer chooses one bucket once and persists it in
`[registry.state].bucket`:

```text
bucket = low_byte(sha256(registry_name || "\0" || registry_local_salt))
```

`registry_local_salt` is freshly generated random material (deliberately not
`/etc/machine-id`, so cloned images do not share a bucket). Persisting the
bucket prevents hosts from flapping across updates.

### Resolution and probe-forward fallback

On `apm update`:

1. Fetch `/channels/<name>/<bucket>` and verify signature + `tag_name == <name>`.
2. If the partition file is missing or fails verification, **probe forward**
   deterministically: try `(bucket + 1) mod 256` up to 256 times; if none
   verifies, fail closed without inventing a target.
3. Follow `partition tag → semver tag` (verifying signature + `tag_name == <semver>`).
4. Enforce the monotonic anti-rollback floor, then fetch release objects via
   thin delta → full pack → loose fallback ([`packs-and-deltas.md`](packs-and-deltas.md)).

---

## 4. Publisher-controlled rollout and fix-forward anti-rollback

To roll a release to `N/256` (~`0.39%` per bucket) of the fleet, point `N`
partitions at the new semver tag and leave `256 - N` partitions pointing at the
prior release (no separate baseline field is needed):

```text
step 0: 00      → 1.1.0   (  1/256 ≈ 0.4% canary)
step 1: 00..0f  → 1.1.0   ( 16/256 ≈ 6%)
step 2: 00..7f  → 1.1.0   (128/256 = 50%)
step 3: 00..ff  → 1.1.0   (256/256 = 100%)
```

Because buckets are persisted, cohorts grow monotonically without reshuffling,
and no central host inventory is required. As soon as any partition advances to
`1.1.0`, `refs/heads/<channel>` moves to `commit(1.1.0)` (the frontier) even
while held buckets remain on `1.0.0`.

**Monotonic floor:** Every consumer persists `[registry.state].floor` (highest
accepted semver) and requires both `precedence(target) >= floor` and Git
ancestry `is_ancestor(last_commit, target.commit)`. Downgrades are rejected
even when validly signed.

**Fix-forward abort:** Never decrement partitions back to a prior release (the
consumer floor blocks it). Instead, publish a higher semver (`1.1.1`) fixing or
reverting the regression and advance the affected partitions to `1.1.1`; held
buckets stay untouched on `1.0.0`.

---

## 5. Tracking modes

`apm` merges `registries.d/<name>.toml` across `/etc/apm`, `/var/lib/apm/config`,
and (user scope) `~/.config/apm` (`ProfileScope::config_layers` in
`crates/registry/aos-registry-client/src/types/mod.rs`). At most one tracking
field may be set (`TrackingMode` in
`crates/registry/aos-registry-format/src/consumer/state.rs`, parsed by
`tracking_mode` in
`crates/registry/aos-registry-format/src/consumer/config.rs`):

| Config field | `TrackingMode` | Behavior |
|---|---|---|
| `channel = "stable"` | `Channel` | Follows host's signed partition in that channel, subject to monotonic floor and TUF timestamp expiry. |
| `branch = "stable"` | `Branch` | Follows named branch head without rollout bucketing. |
| `tag = "1.1.0"` | `Tag` | Immutable pin to signed `refs/tags/1.1.0`. |
| `version = "~1.1"` | `Version` | Best signed semver tag matching constraint (exact pin disables TUF timestamp expiry). |
| `commit = "<sha>"` | `Commit` | Immutable pin to exact commit. |
| *(none)* | `Default` | Discovers default channel from origin `HEAD` on first sync (`discover_default_channel` in `crates/registry/aos-registry-client/src/registry/git/`), persists `default_channel`, and tracks its signed partitions thereafter so later `HEAD` changes never silently switch channels. |

Immutable pins (`commit`, `tag`, exact `version`) verify TUF signatures,
hashes, and metadata version floors when present without expiring historical
snapshots ([`signing-and-trust.md`](signing-and-trust.md)).
