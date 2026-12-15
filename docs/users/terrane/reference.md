# Terrane Reference

This reference catalogs the shipped `terrane` command-line interface, all seven
daemon and helper binaries, the `/etc/terrane/config.toml` schema, the
`options.aos.terrane.*` Nix module surface, and the canonical value grammars.
Use the task guides from the [guide map](README.md#guide-map) for worked
procedures and the pages below to look up exact flag names, defaults, and
validation rules.

| Page | Contents |
| --- | --- |
| [Command-line reference](reference-cli.md) | All 7 global flags, all 29 `terrane` commands, exit codes, environment variables, and flags for `terraned`, `terrane-compact`, `terrane-gc`, `terrane-cached`, `terrane-seal`, `terrane-fuse`, and `terrane-job`. |
| [Configuration reference](reference-config.md) | Complete `/etc/terrane/config.toml` schema (camelCase keys), `options.aos.terrane.*` Nix module table, and `--selector`, `--freshness`, `StoreUrl`, and `View` grammars. |
| [Troubleshooting](troubleshooting.md) | Failure-to-action guide for startup probes, authz `404`, edge `421`, WAL gap quarantine, `VerityDigestMismatch`, FUSE mount namespaces, `CatalogTiming`, and recall-blocked promotions. |

Read [Support boundaries](support.md) before assuming a schema field or backend
is operationally supported without host prerequisites.

Direct implementation sources of truth:

- [`crates/terrane/terrane-cli/src/parser.rs`](../../../crates/terrane/terrane-cli/src/parser.rs) — `terrane` CLI grammar, global flags, and 29 commands
- [`crates/terrane/terrane-config/src/schema.rs`](../../../crates/terrane/terrane-config/src/schema.rs) and [`crates/terrane/terrane-config/src/parse.rs`](../../../crates/terrane/terrane-config/src/parse.rs) — strict camelCase TOML/JSON schema and validator
- [`crates/terrane/terrane-config/src/values.rs`](../../../crates/terrane/terrane-config/src/values.rs) — `StoreUrl`, `View`, `Selector`, and `Freshness` parsers
- [`modules/services/terrane.nix`](../../../modules/services/terrane.nix) — AOS declarative systemd service module

## Value conventions

| Notation | Grammar / Meaning |
| --- | --- |
| `<Digest>` | `blake3:<64 lowercase hex digits>` (71 ASCII characters). |
| `<Ref>` | `heads/<path>`, `tags/<path>`, or `jobs/<path>`; UTF-8 protocol name segments (`1..=255` bytes, no `/`, NUL, `:`, `.`, or `..`). |
| `<RefPath>` | `/`-separated valid entry names without `:` (used for `tag <name>` and `job run/status <name>`). |
| `<TreePath>` | `/`-separated valid entry names (`1..=255` bytes each, no `/`, NUL, `.`, or `..`). |
| `<Rev>` | `<Digest>` or `<Ref>`. |
| `<View>` | `<Rev>` or `<Rev>:<TreePath>` (no trailing `:`). |
| `<Domain>` | `public` or private name (`1..=63` bytes of `[a-z0-9.-]`, excluding `.`, `..`, and `public`). |
| `<StoreUrl>` | `file:///<clean-path>`, `s3://<bucket>[/<prefix>]`, `gs://<bucket>[/<prefix>]`, or `https://<host>[:<port>][/]`. |
| `<Path>` | Non-empty host filesystem path without NUL bytes. Config paths require clean non-root absolute paths (`is_non_root_absolute`). |
| `<Number>` | Unsigned decimal integer (`1..=18` ASCII digits). |
| `<Policy>` | `fail`, `ours`, or `theirs`. |
| `<Grant>` | `<Pattern>=<Verb>[,<Verb>...]` where `<Verb>` is one of `read`, `fork`, `commit`, `tag`, `admin`. |
| `<Pattern>` | Wire-valid ref glob pattern (`<= 64` segments, `*` and `**` wildcards). |
| `<Claim>` | `<key>=<value>` where `<key>` is a valid UTF-8 protocol name and `<value>` is NUL-free UTF-8. |
| `<Provenance>` | `(origin\|endorsed).<key>=<value>` (no `local.*` in capability tokens). |
| `<Freshness>` | `monotonic` or `strict:<positive-seconds>`. |
| `<Selector>` | `;`-separated `tier:`, `local:`, and optional `fresh:` clauses (`<= 4096` bytes). |
| `<hex32>` / `<hex64>` | 32 or 64 lowercase hexadecimal characters (16-byte `catalogId` or 32-byte Ed25519 key). |
