# Engineering standards

Crucible code is a determinism artifact: a determinism bug produces flaky
results, which is the exact failure mode Crucible exists to eliminate. This page
states only what Crucible adds on top of the repository-wide Rust, Nix,
documentation, and license rules in [`AGENTS.md`](../../../AGENTS.md),
[`docs/engineering/code-style.md`](../code-style.md), and
[`docs/legal/licensing.md`](../../legal/licensing.md).

See [testing-and-gates.md](testing-and-gates.md) for the gate catalog,
[crate-structure.md](crate-structure.md) for crate layering and unsafe fences,
and the [glossary](glossary.md) for vocabulary.

```text
compile time   gate:harness-lint             bans constructs that leak order
run time       gate:layer0-determinism,      detects leaks static lint cannot see
               gate:adversarial-determinism
diagnosis      gate:divergence-bisect        localizes what slips through
review         determinism review checklist  catches design-level leaks
```

| Standard | Enforcer | Nix check |
| --- | --- | --- |
| Rust lints & rustdoc | `cargo clippy -D warnings`, `cargo doc -D warnings -D missing_docs` | `checks.rust.crucible-{controller,qemu-plugin,guest}` |
| License boundary | `gate_license_boundary.rs` | `checks.crucible.phase1.gates.licenseBoundary` |
| QEMU patch license ledger | `phase6-qemu-patch-license-ledger.nix` | `checks.crucible.phase6.qemuPatchLicenseLedger` |
| ABI conformance | `gate_abi_conformance` targets | `checks.crucible.phase2.gates.abiConformance` |

## Crucible-specific rustdoc and error rules

In addition to [`AGENTS.md`](../../../AGENTS.md) (`#![deny(missing_docs)]`,
tagged fences, comments-only doc passes, no `.unwrap()`/`.expect()` in
production):

- **Crate-root module maps & format sketches**: Every crate root documents a
  `Module map:` paragraph; format owners (`crucible-qemu-shmem/src/lib.rs`,
  `crucible-qemu-protocol/src/lib.rs`, `crucible-test-support/src/abi.rs`)
  include a tagged format sketch. `crucible-cli` and `crucible-qemu-plugin` are
  excluded from `cargo test --doc`, so avoid `rust`/`no_run` fences there.
  `# Errors` sections name the determinism invariant or gate defended.
- **Typed errors and observational logging**: Library crates use typed error
  enums (`thiserror`); erased error crates (`anyhow`, `eyre`, `miette`),
  `bail!`, `Result<_, String>`, and direct `println!`/`eprintln!`/`print!` are
  banned outside binary entry points (`crucible-cli`, `src/main.rs`,
  `src/bin/`). Diagnostics go through `tracing` and never feed back into run
  state. Invariant violations that must fail loudly use an explicit `panic!` or
  `assert!` naming the invariant.

## Harness lint

`gate:harness-lint` enforces zero-tolerance static bans via two tiers:

1. **Clippy tier**: `[workspace.lints.clippy]` in `crates/Cargo.toml` denies
   `all`, `disallowed_methods`, `disallowed_types`, `expect_used`,
   `float_arithmetic`, and `unwrap_used`; `crates/clippy.toml` bans host clocks,
   host RNGs, and `HashMap`/`HashSet`/`DefaultHasher`/`RandomState`. Package
   builds run `cargo clippy --all-targets -- -D warnings`.
2. **Static-analysis tier**: Scans Crucible sources for hash iteration,
   unordered `select!`, bare `unsafe`, distribution-metadata flow into identity
   paths, guidance floats, and malformed lint annotations.

| Rule | Banned construct | Use instead |
| --- | --- | --- |
| `host-wall-clock`, `host-monotonic-time` | `SystemTime`, `UNIX_EPOCH`, `Instant` | Virtual time derived from icount (wall clock only in observational tracing) |
| `thread-global-rng`, `host-rng` | `thread_rng`, `rand::rng`, `from_entropy`, `OsRng`, `getrandom` | Seeded decision RNG (forked per entity by name hash) |
| `unordered-map-set`, `hash-iteration`, `default-random-hasher` | `HashMap`, `HashSet`, `DefaultHasher`, `RandomState`, hash iteration | `BTreeMap`, `BTreeSet`, or sorted `Vec` |
| `nondeterministic-select`, `unordered-select` | Unbiased `select!` or unordered readiness poll | Biased, priority-ordered selection |
| `distribution-metadata-flow` | Host/lease/claim/fleet metadata in `State`, `Decision`, `ContentHash`, artifacts | Keep coordination metadata strictly off identity paths |
| `guidance-ordering-float` | `f32`/`f64` on decision, guidance, or adaptive-ordering paths | Integers, basis points, or fixed-point |

Strength varies by crate role (see [crate-structure.md](crate-structure.md)).
Provably safe exceptions require a comment immediately above the item (and above
any `#[allow(...)]`):

```rust
// crucible-lint: allow unordered-map-set -- lookup-only cache; iteration order never escapes
```

Never weaken lint configuration to turn a check green; fix the root cause.

## Concurrency, ABI, and oracle tests

- **Unsafe and SPSC**: Crate-level unsafe fences live in
  [crate-structure.md](crate-structure.md#unsafe-fence). SPSC ring `unsafe` is
  admitted only when `assert_spsc_ring_exhaustive_ordering_model` and
  `assert_spsc_ring_exhaustive_trace_properties` (with weakened-ordering
  negative controls) pass (`spsc=exhaustive-ordering-model`).
- **ABI and oracle**: Golden-vector, version, and round-trip tests plus codec
  and block/9p wire fuzzing cover all versioned boundaries. Replay-oracle
  targets materialize fat checkpoints and compare canonical hashes against thin
  replay (`assert_twice_reduce_canonical_digest`; never human-formatted dumps).
- **No flakes or retries**: Gate tests never sleep, retry, or `#[ignore]`
  nondeterminism.
- **Determinism-core coverage floor**: Separate instrumented builds
  (`crucible-determinism-core-coverage`) require named branch/error coverage of
  `scheduler-quantum-loop`, `scheduler-ordering-keys`, `error-variant-floor`,
  `instantiate-recursion`, `sim-backend-error-variants`,
  `content-addressed-digest`, `replay-oracle-path`, `decision-rng-and-forking`,
  `spsc-ring`, `protocol-codec`, and `reproduction-artifact-serializer`.
- **Commit atomicity**: Versioned ABI changes, golden-vector regeneration, and
  dependent engine logic land together; determinism changes never mix with
  unrelated formatting churn.
- **License boundary**: Enforced fail-closed by `gate:license-boundary`
  ([gate catalog](testing-and-gates.md#gate-catalog)); see
  [../../legal/licensing.md](../../legal/licensing.md).

## Determinism review checklist

Apply to every PR touching `crucible-determinism`, `crucible-qemu-shmem`,
`crucible-qemu-protocol`, `crucible-device`, `crucible-engine`, or any
ordering-significant host path. Block merge on any unchecked item:

```text
Ordering
[ ] Ordering-significant collections use BTree*/sorted Vec (or annotated allow).
[ ] Sorts use total, stable keys: (virtual_time, consumer, producer, sequence).
[ ] Simultaneous readiness polls are biased/priority-ordered.

Time, randomness, numerics
[ ] No host wall/monotonic clock feeds State; virtual time is icount-derived.
[ ] All randomness uses the seeded per-entity decision RNG.
[ ] No f32/f64 on decision/guidance paths; use integers or fixed-point.

State purity and content addressing
[ ] State remains a pure function of (ScenarioDef, Schedule).
[ ] Canonical vs observational log entries are separated by schema.
[ ] Serialization and content hashing are canonical and order-independent.

ABI, unsafe, errors, tests
[ ] ABI changes bump versions, regenerate golden vectors, and pass gate:abi-conformance.
[ ] Any unsafe is inside an unsafe-boundary crate with // SAFETY: and SPSC model tests.
[ ] No .unwrap()/.expect() in production; typed library errors; explicit invariant panics.
[ ] Layer gate covers the change with a failing negative control; no lint weakening or retries.
```

Fix every surfaced leak at its root — never with retries, jitter tolerances, or
comparison fudge factors.
