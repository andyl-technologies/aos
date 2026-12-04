# Registry design rationale: comparison with APT

The AOS registry keeps APT's core distribution discipline — **signed static
indices over dumb HTTP with content-addressed artifacts** — and replaces
hand-generated flat text files with a **bare sha256 Git repository** published
verbatim as static files. The Merkle DAG gives signed ancestry, torn-publish
safety, reproducible snapshots, and stock `git clone` support without a smart
server.

| APT mechanism | AOS git-native equivalent | Reference |
|---|---|---|
| `InRelease` (inline-signed root + `Valid-Until`) | SSH-Ed25519 signed annotated Git tag object (pure pointer: `object`, `type`, tag name, `tagger`, signature) plus AOS-TUF `tuf/timestamp.json` freshness | [`signing-and-trust.md`](signing-and-trust.md) |
| `Release` / `Release.gpg` | `HEAD`, `info/refs` (`update-server-info`), and relative `objects/info/alternates` | [`http-layout.md`](http-layout.md) |
| `Packages` stanzas + `Depends` solver | Committed Git tree (`packages/`, `store/`, `registry.toml`, `keys.toml`) with precomputed explicit dependency closures | [`repository-layout.md`](repository-layout.md), [`nix-cache.md`](nix-cache.md) |
| `pool/*.deb` + `by-hash/SHA256/<h>` | Content-addressed root loose store `/objects/<xx>/<62-hex>` (sha256) + immutable per-release full packs + atomic ref flips | [`http-layout.md`](http-layout.md), [`publishing.md`](publishing.md) |
| `Packages.diff` (pdiff) | Thin zstd-compressed delta packs (`delta-<from-semver>.pack.zst`) over the object DAG | [`packs-and-deltas.md`](packs-and-deltas.md) |
| `dists/<suite>/` + `Components` | Channel branches (`refs/heads/<channel>`, `HEAD` = default channel); no `[components]` table | [`versioning-and-channels.md`](versioning-and-channels.md) |
| `Phased-Update-Percentage` | 256 signed partition tags `/channels/<name>/00..ff` with deterministic per-host bucket pinning and monotonic anti-rollback floor | [`versioning-and-channels.md`](versioning-and-channels.md) |
| `signed-by=` keyring | Out-of-band anchor (`trusted-keys.d/<registry>.pub`) + in-band rotatable `keys.toml` roster | [`signing-and-trust.md`](signing-and-trust.md) |
| `snapshot.debian.org` | Intrinsic: every signed semver tag addresses an immutable commit and content-addressed closure | [`versioning-and-channels.md`](versioning-and-channels.md) |
| Nix binary cache (bonus) | Orthogonal static NAR cache (`nix-cache-info`, `*.narinfo`, `nar/`) signed by a separate cache-role Ed25519 key | [`nix-cache.md`](nix-cache.md) |

**Deliberately dropped from APT:** regenerated flat `Packages`/`Release` text,
OpenPGP/GPG (replaced by role-separated Ed25519 keys), install-time `Depends`
SAT solving (replaced by explicit closures), `Components`, and `Contents-<arch>`
file indices. See [`architecture.md`](architecture.md) and
[`implementation.md`](implementation.md) for the full design and crate map.
