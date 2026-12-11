# Workloads and worked examples

Crucible's only participants are QEMU guests and I/O sub-nodes: **application
traffic always originates inside guests** (`APPLICATION_TRAFFIC_ORIGINATES_IN_GUEST
= true`, `WorkloadEngineRole::ObservationAndSteeringOnly`). There is no
host-side traffic generator (`checks.crucible.phase4.workloadModel` statically
bans `WorkloadGenerator`, `HostTrafficInjector`, and `inject_application_traffic`),
because injecting synthetic records would break unmodified guests and reintroduce
host timing. Crucible observes black-box effects and shapes traffic solely via
the fault model.

Authoritative sources: `crucible-engine/src/model/{workload,validation,family}.rs`
and `crucible-engine/src/example_corpus.rs`. See
[../../users/crucible/examples.md](../../users/crucible/examples.md) and
[../../users/crucible/cookbook.md](../../users/crucible/cookbook.md).

## Scenario parameters on the kernel command line

Workload parameters live as plain tokens on `WorldNode::cmdline` (part of World
canonical identity — never poked by the host after boot):

| Key | Values / type |
| --- | --- |
| `crucible.workload` | Closed `GuestWorkloadBinary`: `httpd`, `httpget`, `bench` |
| `wseed` | `GuestWorkloadSeed`: `0x` + 64 lowercase hex digits (256-bit `Seed`, black-box) |
| `load_pattern` | `steady`, `spike`, `cardinality_growth`, `correlated_failure` |
| `spike_mode` | `virtual_time_rate`, `start_node_burst` (required iff `load_pattern=spike`) |
| `load_time_source` | `virtual_time` only (required iff `spike` or `cardinality_growth`) |
| `wcfg` | `<readonly_rootfs\|readonly_9p>,export=<blake3:ref>,mount=<abs path>` |
| 12 scalar keys | `target`, `rate`, `rate_per_sec`, `{base,peak,burst}_rate_per_sec`, `count`, `payload_size{,_bytes}`, `initial_keys`, `key_growth_per_sec`, `key_cap` (non-empty, whitespace-free) |

Larger configs use read-only content-addressed trees (`readonly_rootfs` matching
`root_image`, or `readonly_9p` with path-hashed QIDs and sorted readdir).
World validation rejects unknown/duplicate keys, mismatched rootfs exports,
invalid mount paths, and inconsistent pattern/mode/time-source combinations.

**In-guest randomness & virtual-time patterns**: Guests derive reproducible
entropy transparently from `fw_cfg` (`opt/crucible/seed`) and seeded `virtio-rng`
(plus optional independent `wseed`), with zero white-box requirement.
Time-varying shapes (`steady`, `spike` via virtual-time rate or `StartNode`
burst, `cardinality_growth`, and `correlated_failure` via signal-driven crash
bindings) must derive exclusively from virtual time (validated fixtures in
`GuestWorkloadLoadPatternFixture`).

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

Verified by `checks.crucible.phase4.{workloadModel,workloadSeed,workloadLoadPatterns,workloadVirtualTimeShapes,workloadParameterization}`,
`phase1.guestEntropyLaunch`, and `phase7.adversarialExampleVerify`.
