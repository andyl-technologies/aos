# Workloads and worked examples

Crucible's only participants are QEMU guests and I/O sub-nodes: **application
traffic always originates inside guests** (`APPLICATION_TRAFFIC_ORIGINATES_IN_GUEST
= true`, `WorkloadEngineRole::ObservationAndSteeringOnly`). There is no
host-side traffic generator (the `workload_model` integration test statically
bans `WorkloadGenerator`, `HostTrafficInjector`, and `inject_application_traffic`),
because injecting synthetic records would break unmodified guests and reintroduce
host timing. Crucible observes black-box effects and shapes traffic solely via
the fault model.

Authoritative sources: `crucible-engine/src/model/{workload,validation,family}.rs`
and `crucible-engine/src/example_corpus.rs`. See
[../../users/crucible/examples.md](../../users/crucible/examples.md) and
[../../users/crucible/cookbook.md](../../users/crucible/cookbook.md).

## Scenario parameters on the kernel command line

`WorldNode::cmdline` accepts arbitrary guest-interpreted kernel and workload
tokens (for example, custom `crucible.workload=<my-app>` values, short seeds
such as `wseed=42`, or generic Linux/application keys like `rate=`, `count=`,
`target=`, and `load_pattern=`). Because the entire command line enters
`World::id()` and `ScenarioDef::id()`, every workload parameter is immutable,
content-addressed scenario configuration rather than a post-boot host poke.

Only `wcfg=` is validated by `World`:

| Key | Validation / role |
| --- | --- |
| `wcfg` | **Validated by `World`**: `<readonly_rootfs\|readonly_9p>,export=<blake3:ref>,mount=<abs path>`; unique per node; `readonly_rootfs` must match `WorldNode::root_image` |
| `crucible.workload` | Optional fixture convention (`GuestWorkloadBinary`: `httpd`, `httpget`, `bench`); arbitrary values accepted by `World` |
| `wseed` | Optional fixture convention (`GuestWorkloadSeed`: `0x` + 64 lowercase hex digits, 256-bit `Seed`, black-box); arbitrary values accepted by `World` |
| `load_pattern`, `spike_mode`, `load_time_source` | Optional fixture conventions (`GuestWorkloadPattern`, `GuestWorkloadSpikeMode`, `GuestWorkloadTimeSource`); arbitrary values accepted by `World` |
| Scalar keys (`target`, `rate`, `rate_per_sec`, `{base,peak,burst}_rate_per_sec`, `count`, `payload_size{,_bytes}`, `initial_keys`, `key_growth_per_sec`, `key_cap`) | Optional fixture convention (`GuestWorkloadParameterKey` / `GuestWorkloadScalarParameter`); arbitrary keys and values accepted by `World` |

Larger configs use read-only content-addressed trees (`readonly_rootfs` matching
`root_image`, or `readonly_9p` with path-hashed QIDs and sorted readdir).
`World` validation enforces `wcfg=` uniqueness, `blake3:` content-addressed
exports, portable absolute mount paths, and `readonly_rootfs` agreement with
`root_image`, while leaving all other command-line tokens open to arbitrary
guest workloads.

**In-guest randomness & virtual-time patterns**: Guests derive reproducible
entropy transparently from `fw_cfg` (`opt/crucible/seed`) and seeded `virtio-rng`
(plus optional independent `wseed`), with zero white-box requirement.
Built-in time-varying fixtures (`steady`, `spike` via virtual-time rate or
`StartNode` burst, `cardinality_growth`, and `correlated_failure` via
signal-driven crash bindings) derive exclusively from virtual time and are
available as opt-in helpers in `GuestWorkloadLoadPatternFixture`.

## Worked example corpus (`crucible.example-corpus.v2`)

`crates/crucible/crucible-engine/src/example_corpus.rs` ships four executable,
content-addressed fixtures (`builtin:<name>`):

| Fixture | Topology & seed | Demonstrates |
| --- | --- | --- |
| `happy-path.scn` | 2 x86_64 VMs (`server` httpd, `client` httpget x100), white-box off, seed 42 | Zero guest components; black-box console assertions (`no-crashes`, `all-requests-succeed` within 60 s ticks) + `Action::pass()` on quiescence |
| `partition-recovery.scn` | 3 replicas (`db-0..2`, white-box on), triangle links, seed 99 | Guest assertions (`no-split-brain`, `replicas-reconciled`), `wait-ready` console + coverage trigger, 10 s heal timer, `converges-after-heal` (30 s) |
| `crash-restart.scn` | Same 3 replicas, seed 7 | Black-box `IoPattern` write trigger stopping `db-1`, 5 s restart (`StartNode`), `data-not-lost`, `reconverges` (40 s) |
| `fault-campaign.fam` | `ScenarioFamily` (8 seeds, 3–5 nodes, ring/mesh, white-box on) | Full `run_fault_campaign_example`: coverage-guided fuzzing, planted violation, `FindingReproductionArtifact` replay, save/resume/fork in `MemoryDagStore`, `validate_unified_operation` |

## Running and verifying

- `run_example_scenario` / `verify_example_scenario_runs` (default 5 runs)
  require byte-identical event logs, fingerprints, assertion reports, and replay
  results (`ReplayDiverged` / `VerifyDiverged` on drift).
- `crucible selftest` runs the built-in corpus only in `cfg(test)` /
  `test-double` builds; the installed CLI refuses non-QEMU gates.
- `crucible verify --runs N --adversarial [--bisect]` exercises each run across
  hostile profiles (`loaded-single-core`, `reordered-two-core`,
  `loaded-many-core`) and bisects mismatches.

Verified by the `crucible-engine` integration tests (`workload_model`,
`workload_load_patterns`, `workload_parameterization`) and
`checks.crucible.phase1.guestEntropyLaunch`.
