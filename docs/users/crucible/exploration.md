# Exploration

Exploration is useful only after an ordinary run is deterministic. If repeated
reductions disagree, investigate with `verify --bisect` before expanding the
schedule space; otherwise search results mix system behavior with harness drift.

## State-space search

`search` expands the temporal graph under a bounded policy:

```sh
./result/bin/crucible \
  --seed 0x2a \
  search scenario.toml \
  --strategy bfs \
  --max-depth 64 \
  --max-states 1000 \
  --on-violation stop
```

The strategies are:

- `bfs` — breadth-first expansion; this is the default.
- `dfs` — depth-first expansion.
- `guided` — coverage-guided frontier selection.

`--max-states` defaults to `1`, which is intentionally conservative but rarely
useful for a real search. Set both state and depth bounds explicitly in CI.

`--on-violation` defaults to `stop`; `collect` is the alternate policy value.
`stop` ends the search after its first property violation or concrete
execution timeout. `collect` continues within the supplied bounds and retains
every distinct finding. Repeated identical reproductions are deduplicated. Each
retained finding receives a reproduction artifact and an entry in the
run's signed findings ledger. A property counterexample exits with status
`1`; a concrete timeout without a property finding exits with status `2`.

Advanced searches may load schedule-named assertion truths:

```sh
--schedule-named-truths truths.toml
```

Backend-retained assertion evidence is a public, authenticated search input:

```sh
--retained-evidence retained-evidence.toml
```

The CLI validates the current evidence schema and its scenario, node,
configuration, and white-box bindings before search. The packaged-QEMU route
retains the exact source in the guarded campaign finding-oracle proof.

Search is currently local (`--daemon` search is rejected) and runs strictly
non-root by default without a provisioned campaign deployment. Use the
first-class guest asset flags (`--kernel`, `--root-image`, `--node-root-image`,
etc.) to override boot images; see
[Execution isolation](running.md#execution-isolation-non-root-default-vs-opt-in-guarded).

### Hot-forking during search

Local `crucible search` accelerates branch expansion automatically using the
same whole-world copy-on-write hot-fork machinery as packaged campaigns:

- **Post-boot (`setup-complete`) template worlds.** After guests finish booting
  and signal `crucible-guest setup-complete`, Crucible captures a live paused
  post-boot template world so explored branches do not re-boot Linux from cold
  genesis.
- **Decision-point (`NextChoice`) hot-fork anchors.** As search reaches choice
  boundaries (guest selectables or fault decisions), promoted decision-point
  worlds retained in the `HotForkAnchorCatalog` let sibling branches fork
  directly from that decision point with copy-on-write RAM and branch-private
  overlays instead of replaying earlier decisions from boot.
- **Transparent fallback and bit-exact determinism.** Hot-forking is strictly a
  performance acceleration. If a decision-point anchor is not promoted yet,
  Crucible forks from the post-boot template (replaying only the short
  post-boot decision prefix) or falls back to cold replay from genesis. State
  identity, canonical event traces, findings, and `.crucible` reproduction
  artifacts are bit-identical either way.

This works out of the box in non-root local mode as well as in packaged
campaign daemon deployments; see
[Hot-fork acceleration](campaigns.md#hot-fork-acceleration) and
[Hot fork and exact checkpoints](../../engineering/crucible/campaigns/hot-fork-and-checkpoints.md).

## Coverage-guided fuzzing

`fuzz` samples a `ScenarioFamily`, runs concrete pinned scenarios, and feeds
basic-block coverage back into later selection:

```sh
./result/bin/crucible \
  --seed 0x2a \
  fuzz fault-campaign.fam \
  --runs 100 \
  --coverage basic-block \
  --corpus .crucible/corpus \
  --on-violation collect
```

The family may be supplied as a positional argument or with `--family`, but not
both. Accepted sources are:

- `fault-campaign.fam`;
- a family TOML file; or
- a `blake3:<hash>` in `--store`.

Only `basic-block` coverage is currently exposed. `--runs` defaults to `1`.
Use an explicit seed for the campaign identity and an explicit corpus directory
if accepted cases must survive between invocations.

Fuzz uses the same `--on-violation stop|collect` policy as search. Property
violations and concrete execution timeouts become non-passing outcomes,
reproduction artifacts, and signed-ledger entries. If both kinds are collected, the property
failure status `1` takes precedence over timeout status `2`.

The built-in fault campaign also has a deterministic proof path used by the
repository gates. It is useful as a workflow smoke test, not as evidence that a
user family exercises every live-QEMU exploration path.

Fuzzing is currently local (`--daemon` fuzz is rejected), runs strictly
non-root by default, and accepts the first-class guest asset flags.

## Semantic deduplication and formal oracles

Rather than searching the schedule space blindly, you can attach a Lean 4
workload model of your application's **intended behavior** built with
`Crucible.Workload.Guidance` (such as `bin/spatial-pacing-oracle` or a custom
oracle speaking `crucible.formal-oracle.v1`). When an attached oracle
advertises `"supports_guidance": true`, it emits deterministic exploration
metadata on every accepted step that steers `crucible search` straight toward
invariant cliffs and identifies high-value hot-fork anchors:

- **`abstract_state_key`** — a canonical summary of the workload's intended
  abstract state (for example link state, inflight bucket, queue depths, and
  fault status) used to recognize equivalent abstract states across concrete
  branches;
- **`margins`** — signed headroom to each proven invariant boundary, letting
  guided search prioritize branches whose headroom is shrinking toward zero;
- **`fork_interest`** — deterministic priority, tags, and
  `fork_interest.recommended_anchor` flags that identify cliff boundaries where
  promoting a decision-point hot-fork anchor gives the highest branching
  payoff; and
- **`adversarial_seeds`** — queryable deterministic observation prefixes that
  drive the workload straight onto high-interest boundaries.

Use `--abstract-dedup <soft|hard>` (default `soft`) to control how guided
exploration reacts when a branch revisits a previously seen
`abstract_state_key`:

- **`soft` (default)** — deprioritizes branches whose abstract state key has
  already been visited without pruning concrete states. Choose `soft` when
  completeness matters, because two distinct concrete implementation bugs can
  collapse onto the same abstract key.
- **`hard`** — prunes branches whose abstract state key has already been
  visited. Choose `hard` to maximize abstract state-space coverage within a
  tight exploration budget, accepting that distinct concrete states sharing one
  abstract key may be skipped.

```sh
./result/bin/crucible \
  --seed 0x2a \
  search scenario.toml \
  --strategy guided \
  --max-depth 64 \
  --max-states 256 \
  --on-violation collect \
  --workload-oracle ./result/bin/spatial-pacing-oracle \
  --oracle-mode fail-closed \
  --abstract-dedup soft
```

Switch to `--abstract-dedup hard` when you want `search` to spend a tight
`--max-states` budget exploring distinct abstract states rather than revisiting
concrete variants of the same abstract key.

Live formal oracle flags (`--formal-model`, `--workload-oracle`,
`--trace-profile`, `--trace-enable`, `--trace-disable`, `--oracle-mode`,
`--oracle-encoding`, and `--abstract-dedup`) are accepted on local `run`,
`search`, `replay`, `debug`, `campaign replay`, and `campaign debug`
invocations. To audit a completed campaign DAG, `Fat == Thin` tape equivalence,
and `CRUCOBJE` content-store closure offline with zero host provisioning, run
`crucible-model diff-campaign <MANIFEST_OR_DIR | ->`. See
[Formal verification](formal-verification.md) and
[Formal oracle options](reference-cli.md#formal-oracle-options).

## Findings and triage

`triage` clusters the findings retained by an exact campaign snapshot. It
connects to the campaign owner, authenticates snapshot membership, every
retained finding occurrence, its reproduction objects, and its native replay
proof, then groups failures by signature, optionally minimizes
representatives, stores the result, and writes reports. It does not read a
local findings ledger.

```sh
./result/bin/crucible \
  --format markdown \
  triage --campaign-socket "$CAMPAIGN_SOCKET" --principal operator \
  network-recovery --snapshot "$SNAPSHOT" \
  --policy default \
  --minimize representative \
  --report .crucible/triage
```

`crucible campaign --socket "$CAMPAIGN_SOCKET" --principal operator triage
network-recovery --snapshot "$SNAPSHOT"` is the equivalent long form. See
[Campaigns](campaigns.md) for creating campaigns and selecting snapshots.

Signature policies are `coarse`, `default`, `fine`, and `exact`. Finer policies
split more findings; coarser policies are more aggressive about grouping.

Minimization modes are:

- `none` — report representatives unchanged;
- `representative` — minimize one deterministic representative per cluster;
- `all` — minimize every selected representative.

Use `--recompute-signatures` when auditing retained findings. It recomputes
signatures and fails if retained signature evidence drifts.

Without `--report`, triage reports go to `--artifact-dir`. Triage objects are
stored under `<artifact-dir>/campaign-triage-store`.

Search and fuzz write a signed v4 findings ledger automatically when they
retain at least one finding. Its default location is
`<artifact-dir>/findings/<digest>.crucible-findings`; use
`--findings-out <path>` on either command when automation needs a fixed path.
An explicit path is created even when the run has zero findings, yielding a
valid signed ledger with `finding_count=0`. Without an explicit path, a
zero-finding run does not create a ledger. The ledger binds each artifact to
its exact event frames, coverage fingerprint, typed finding evidence, and
discovery signature. Retain it with the run's reproduction artifacts; the
current `triage` command does not accept it as input.

Timeout clusters are reportable but not shrinkable by the offline model
minimizer. When minimization is requested, triage retains the original timeout
representative and records `not-applicable-timeout` with zero attempted
candidates. `--minimize none` instead records `not-requested`.

## Distributed campaigns

Campaign state is stored in content-addressed blob and ref backends (`crucible-store` and `crucible-store-s3`). Multi-host fleet execution is not yet exposed as a standalone CLI daemon; run single-host campaigns through `crucible campaign` and `crucible serve`.
