# Crucible Guest Decision SDKs

Crucible's default mode is **black-box**: unmodified binaries run without any
SDK. When you want a guest workload to expose structured branchable decisions
(typed selectables), emit exact-icount assertions or coverage markers, signal
post-boot readiness, or draw scenario-seeded randomness, use the zero-dependency
**Crucible Guest Decision SDKs**.

Five idiomatic language SDKs are provided:

| Language | Source path | Packaging | Transport |
| --- | --- | --- | --- |
| **Rust** | [`crates/crucible/crucible-guest/src/client.rs`](../../../crates/crucible/crucible-guest/src/client.rs) | `crucible-guest` crate | Direct in-process Linux doorbell (`x86_64` / `aarch64`) |
| **Python** | [`crates/crucible/crucible-guest/sdk/python/crucible_guest.py`](../../../crates/crucible/crucible-guest/sdk/python/crucible_guest.py) | `pkgs.crucible-guest-sdks` (`$out/lib/python3/site-packages/crucible_guest.py`) | One-shot `crucible-guest` static binary |
| **Go** | [`crates/crucible/crucible-guest/sdk/go/crucibleguest.go`](../../../crates/crucible/crucible-guest/sdk/go/crucibleguest.go) | `pkgs.crucible-guest-sdks` (`$out/share/crucible-guest-sdks/go/`) | One-shot `crucible-guest` static binary (pluggable `Transport`) |
| **C99/C11** | [`crates/crucible/crucible-guest/sdk/c/crucible_guest.h`](../../../crates/crucible/crucible-guest/sdk/c/crucible_guest.h) | `pkgs.crucible-guest-sdks` (`$out/include/crucible_guest.h`, `$out/lib/libcrucible_guest.a`, `pkg-config crucible-guest`) | One-shot `crucible-guest` static binary |
| **Bash / POSIX `sh`** | [`crates/crucible/crucible-guest/sdk/sh/crucible-guest.sh`](../../../crates/crucible/crucible-guest/sdk/sh/crucible-guest.sh) | `pkgs.crucible-guest-sdks` (`$out/lib/crucible-guest/crucible-guest.sh`) | One-shot `crucible-guest` static binary |

## Single-source wire protocol and hot-fork safety

All binary encoding for the `CRBL` doorbell frames and `SelectableRegisterV1` /
`SelectionRequestV1` / `SelectionReplyV1` messages lives in one crate:
`crates/crucible/crucible-qemu-protocol`. Rust workloads link that codec
directly through `crucible-guest`; Python, Go, C, and shell workloads invoke
the static `crucible-guest` executable (`pkgs.crucible-guest`) one shot per
call. One-shot calls avoid persistent helper subprocesses whose buffered pipes
could desynchronize across signals or Crucible hot-fork checkpoints.

## Automatic safe fallback outside Crucible

Every SDK runs cleanly in ordinary local development, unit tests, and
production outside Crucible:

- **Eager local validation:** illegal identifiers, inverted ranges, zero steps,
  off-step defaults, duplicate registrations, unknown selectable IDs, and
  invalid random widths fail immediately even outside Crucible.
- **Automatic fallback (default):** when `crucible-guest` is absent, the
  doorbell is unavailable, or `CRUCIBLE_GUEST_DISABLE=1` is set:
  - lifecycle and observational markers (`setup_complete`, `test_done`,
    `event`, `coverage`, `assert_*`, `reachable`, `unreachable`) are no-ops;
  - `choose_*` returns the selectable's declared default value;
  - `random_bytes` / `random_u64` falls back to OS randomness (`/dev/urandom`
    or `crypto/rand`).
- **Strict mode (opt-in):** pass strict mode (`Client::strict()`,
  `fallback=False`, `WithStrict()`, `.strict = true`, or `--strict`) when a
  test harness must fail closed if Crucible is not attached.

Environment variables recognized by the SDKs:

| Variable | Effect |
| --- | --- |
| `CRUCIBLE_GUEST_BIN` | Explicit path to `crucible-guest` (otherwise searches `PATH`, `/bin/crucible-guest`, `/crucible-guest`). |
| `CRUCIBLE_GUEST_DISABLE` | Set to `1`, `true`, or `yes` to force local fallback mode immediately. |
| `CRUCIBLE_GUEST_STATE_DIR` | Optional directory used by `crucible-guest.sh` to persist monotonic sequence numbers across `$(...)` subshells. |

## Packaging into a guest image

Build the SDK bundle and static guest binary from the repository root:

```sh
aos-dev build package crucible-guest-sdks
```

`pkgs.crucible-guest-sdks` includes `pkgs.crucible-guest` in its runtime
closure and installs:

- `$out/include/crucible_guest.h`, `$out/lib/libcrucible_guest.a`, and
  `$out/lib/pkgconfig/crucible-guest.pc` for C/C++ builds;
- `$out/lib/python3/site-packages/crucible_guest.py` for Python workloads;
- `$out/share/crucible-guest-sdks/go/` (`go.mod` + `crucibleguest.go`) for Go
  workloads (add a `replace andyl.org/crucible/guest => ...` directive);
- `$out/lib/crucible-guest/crucible-guest.sh` for POSIX `sh` and Bash scripts.

For fast iteration without rebuilding an ext4 image, copy the single SDK file
for your language alongside your script or binary and stage it with `--stage`
(see [Run your own binary or library](custom-workloads.md)).

## Matching scenario declaration

Guest selectables require white-box mode on the VM node (`white_box = "enabled"`)
and matching catalog declarations in the scenario. Register every selectable
**before** calling `setup_complete` so Crucible freezes the guest catalog at
`ReadyPoint::AgentSignal` and checks it against the scenario.

In canonical scenario TOML (`schema = "crucible.scenario.v9"`), enable white-box
mode, configure selectable ceilings under `[scenario]`, and include each
declared `[[selectable]]` entry (emitted in canonical hex by
`ScenarioDefForm::to_toml()`):

```toml
schema = "crucible.scenario.v9"

[scenario]
id = "blake3:<generated-scenario-hash>"
seed = "0x000102030405060708090a0b0c0d0e0f"
app_random_draw_cap = 1024
selectable_declarations_per_node = 32
selectable_declarations_per_world = 128
selectable_requests_per_selectable = 1000
selectable_requests_per_node = 10000

[[world.node]]
id = "app"
arch = "x86_64"
memory_mib = 512
smp_vcpus = 1
white_box = "enabled"
ready_point = { kind = "agent_signal" }

# Emitted by ScenarioDefForm::with_selectables(...).to_toml():
[[selectable]]
canonical_hex = "<canonical-bytes-of-SelectableDeclaration>"
```

Construct matching `SelectableDeclaration` records in Rust with
`crucible_campaign` and `crucible_engine::ScenarioSelectables`, then export
canonical TOML or compile directly for a campaign with
`crucible campaign scenario compile` (see
[Campaign inputs](campaigns-inputs.md) and
[Typed selectables and the choice protocol](../../engineering/crucible/campaigns/choice-protocol.md)):

```rust,ignore
use std::collections::{BTreeMap, BTreeSet};
use crucible_campaign::{
    AlternativeId, BooleanDomain, CampaignHash, ChoiceClassContext, ChoiceDomain,
    ChoiceSource, ChoiceValue, DiscreteAlternative, DiscreteDomain, ExactRational,
    IntegerDomain, IntegerRepresentation, IntegerValue, SelectableDeclaration,
};
use crucible_engine::{ScenarioSelectableLimits, ScenarioSelectables};
use crucible_qemu_protocol::SELECTABLE_PROTOCOL_VERSION;

let source = ChoiceSource::Guest {
    node: String::from("app"),
    protocol_version: u32::from(SELECTABLE_PROTOCOL_VERSION),
};

let fast_path = SelectableDeclaration::new(
    "feature.fast_path",
    source.clone(),
    ChoiceDomain::Boolean(BooleanDomain::new(1)?),
    ChoiceValue::Boolean(false),
    ChoiceClassContext::new(BTreeSet::new())?,
    BTreeSet::new(),
    true,
)?;

let retry_limit = SelectableDeclaration::new(
    "retry.limit",
    source.clone(),
    ChoiceDomain::Integer(IntegerDomain::new(
        1,
        IntegerRepresentation::Unsigned64,
        IntegerValue::Unsigned(1),
        IntegerValue::Unsigned(9),
        2,
        Some(String::from("quanta")),
        ExactRational::new(1, 1)?,
        Vec::new(),
    )?),
    ChoiceValue::Integer(IntegerValue::Unsigned(3)),
    ChoiceClassContext::new(BTreeSet::new())?,
    BTreeSet::new(),
    true,
)?;

let selectables = ScenarioSelectables::new(
    &world,
    ScenarioSelectableLimits::new(32, 128, 1000, 10000)?,
    vec![fast_path, retry_limit],
)?;
let scenario = base_scenario.with_selectables(selectables)?;
```

## Examples by language

### Rust

Add `crucible-guest` as a dependency and use `Client` with typed selectable
specs and handles:

```rust,ignore
use crucible_guest::{
    Client, ClientError, DiscreteChoice, DiscreteSpec, I64Spec, U64Spec,
};

const FAST_ID: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const SAFE_ID: &str = "0202020202020202020202020202020202020202020202020202020202020202";

fn main() -> Result<(), ClientError> {
    let mut client = Client::open();

    let fast_path = client.register_bool("feature.fast_path", false)?;
    let retry_limit = client.register_u64_spec(
        U64Spec::new("retry.limit", 1..=9, 3)
            .with_step(2)
            .with_unit("quanta"),
    )?;
    let clock_skew = client.register_i64_spec(
        I64Spec::new("clock.skew_ms", -10..=10, 0)
            .with_step(2)
            .with_unit("ms"),
    )?;
    let safe = DiscreteChoice::parse(SAFE_ID, "safe")?;
    let fast = DiscreteChoice::parse(FAST_ID, "fast")?;
    let policy = client.register_discrete_spec(DiscreteSpec::new(
        "recovery.policy",
        safe.id(),
        vec![fast, safe],
    ))?;

    client.setup_complete()?;

    let use_fast = fast_path.choose(&mut client, "request/1")?;
    let retries = retry_limit.choose(&mut client, "request/1")?;
    let skew = clock_skew.choose(&mut client, "request/1")?;
    let chosen = policy.choose(&mut client, "request/1")?;
    let jitter = client.random_u64("backoff")? % 100;

    client.event(
        "request.configured",
        [
            ("fast", use_fast.to_string()),
            ("retries", retries.to_string()),
            ("skew_ms", skew.to_string()),
            ("policy", policy.label_for(chosen).unwrap_or("unknown").to_owned()),
            ("jitter", jitter.to_string()),
        ],
    )?;
    client.coverage("request-configured")?;
    client.assert_always("inv.retry-bounds", "retries in 1..=9", (1..=9).contains(&retries))?;
    client.assert_sometimes("cov.fast-path", "fast path exercised", use_fast)?;
    client.test_done()?;
    Ok(())
}
```

### Python

Import `crucible_guest` (zero external dependencies) and use `CrucibleClient`
with frozen specs, typed handles, and context-manager cleanup:

```python
from crucible_guest import CrucibleClient, DiscreteSpec, U64Spec

FAST_ID = "01" * 32
SAFE_ID = "02" * 32

with CrucibleClient(auto_test_done=True) as client:
    fast_path = client.register_bool("feature.fast_path", default=False)
    retry_limit = client.register(
        U64Spec("retry.limit", minimum=1, maximum=9, default=3, step=2, unit="quanta")
    )
    policy = client.register(
        DiscreteSpec(
            "recovery.policy",
            default_id=SAFE_ID,
            alternatives={FAST_ID: "fast", SAFE_ID: "safe"},
        )
    )

    client.setup_complete()

    use_fast = fast_path.choose("request/1")
    retries = retry_limit.choose("request/1")
    chosen = policy.choose("request/1")
    jitter = client.random_u64("backoff") % 100

    client.event(
        "request.configured",
        fast=use_fast,
        retries=retries,
        policy=policy.label_for(chosen),
        jitter=jitter,
    )
    client.coverage("request-configured")
    client.assert_always("inv.retry-bounds", "retries in 1..=9", 1 <= retries <= 9)
    client.assert_sometimes("cov.fast-path", "fast path exercised", use_fast)
```

### Go

Import `andyl.org/crucible/guest` (stdlib-only) and pass `context.Context` plus
functional options:

```go
package main

import (
	"context"
	"fmt"
	"log"
	"time"

	crucible "andyl.org/crucible/guest"
)

const (
	fastID = "0101010101010101010101010101010101010101010101010101010101010101"
	safeID = "0202020202020202020202020202020202020202020202020202020202020202"
)

func main() {
	ctx := context.Background()
	client := crucible.NewClient(crucible.WithTimeout(5 * time.Second))

	fastPath, err := client.RegisterBool(ctx, "feature.fast_path", false)
	if err != nil {
		log.Fatal(err)
	}
	retryLimit, err := client.RegisterU64(
		ctx, "retry.limit", 1, 9, 3,
		crucible.WithStep(2),
		crucible.WithUnit("quanta"),
	)
	if err != nil {
		log.Fatal(err)
	}
	policy, err := client.RegisterDiscrete(ctx, "recovery.policy", safeID, map[string]string{
		fastID: "fast",
		safeID: "safe",
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := client.SetupComplete(ctx); err != nil {
		log.Fatal(err)
	}

	useFast, err := fastPath.Choose(ctx, "request/1")
	if err != nil {
		log.Fatal(err)
	}
	retries, err := retryLimit.Choose(ctx, "request/1")
	if err != nil {
		log.Fatal(err)
	}
	chosen, err := policy.Choose(ctx, "request/1")
	if err != nil {
		log.Fatal(err)
	}
	label, _ := policy.LabelFor(chosen)
	jitter, err := client.RandomU64(ctx, "backoff")
	if err != nil {
		log.Fatal(err)
	}

	_ = client.Event(ctx, "request.configured", map[string]string{
		"fast":    fmt.Sprintf("%t", useFast),
		"retries": fmt.Sprintf("%d", retries),
		"policy":  label,
		"jitter":  fmt.Sprintf("%d", jitter%100),
	})
	_ = client.Coverage(ctx, "request-configured")
	_ = client.AssertAlways(ctx, "inv.retry-bounds", "retries in 1..=9", retries >= 1 && retries <= 9)
	_ = client.AssertSometimes(ctx, "cov.fast-path", "fast path exercised", useFast)
	_ = client.TestDone(ctx)
}
```

### C (C99 / C11)

Compile against `crucible_guest.h` and `libcrucible_guest.a` (or compile
`crucible_guest.c` directly into a static init binary):

```c
#include "crucible_guest.h"
#include <stdio.h>

static const char FAST_ID[] =
    "0101010101010101010101010101010101010101010101010101010101010101";
static const char SAFE_ID[] =
    "0202020202020202020202020202020202020202020202020202020202020202";

int main(void) {
    crucible_client_options_t client_opts = CRUCIBLE_CLIENT_OPTIONS_INIT;
    crucible_client_t *client = crucible_client_create(&client_opts);
    if (client == NULL) {
        return 1;
    }

    crucible_bool_opts_t fast_opts = CRUCIBLE_BOOL_OPTS_INIT;
    crucible_register_bool(client, "feature.fast_path", &fast_opts);

    crucible_u64_opts_t retry_opts = CRUCIBLE_U64_OPTS_INIT;
    retry_opts.min = 1;
    retry_opts.max = 9;
    retry_opts.step = 2;
    retry_opts.default_value = 3;
    retry_opts.unit = "quanta";
    crucible_register_u64(client, "retry.limit", &retry_opts);

    crucible_discrete_alt_t alts[2] = {{FAST_ID, "fast"}, {SAFE_ID, "safe"}};
    crucible_discrete_opts_t policy_opts = {
        .default_id = SAFE_ID,
        .alternatives = alts,
        .alternative_count = 2,
    };
    crucible_register_discrete(client, "recovery.policy", &policy_opts);
    crucible_setup_complete(client);

    bool use_fast = false;
    uint64_t retries = 0;
    char chosen[CRUCIBLE_ALT_ID_BUF_LEN];
    uint64_t jitter = 0;

    crucible_choose_bool(client, "feature.fast_path", "request/1", &use_fast);
    crucible_choose_u64(client, "retry.limit", "request/1", &retries);
    crucible_choose_discrete(client, "recovery.policy", "request/1", chosen);
    crucible_random_u64(client, "backoff", &jitter);

    char retry_str[32];
    snprintf(retry_str, sizeof(retry_str), "%llu", (unsigned long long)retries);
    crucible_kv_t kvs[2] = {
        {"fast", use_fast ? "true" : "false"},
        {"retries", retry_str},
    };
    crucible_event(client, "request.configured", kvs, 2);
    crucible_coverage(client, "request-configured");
    crucible_assert_always(client, "inv.retry-bounds", "retries in 1..=9",
                           retries >= 1 && retries <= 9);
    crucible_assert_sometimes(client, "cov.fast-path", "fast path exercised", use_fast);
    crucible_test_done(client);

    crucible_client_destroy(client);
    return 0;
}
```

### Bash / POSIX `sh`

Source `crucible-guest.sh` and use named options with standard `$(...)`
stdout capture (monotonic sequence numbers persist automatically across
subshells):

```sh
set -eu
. /lib/crucible-guest/crucible-guest.sh

FAST_ID="0101010101010101010101010101010101010101010101010101010101010101"
SAFE_ID="0202020202020202020202020202020202020202020202020202020202020202"

crucible_guest_init
trap 'crucible_guest_cleanup' EXIT

crucible_register_bool feature.fast_path --default false
crucible_register_u64 retry.limit --min 1 --max 9 --step 2 --default 3 --unit quanta
crucible_register_discrete recovery.policy \
    --default "$SAFE_ID" \
    --alt "$FAST_ID=fast" \
    --alt "$SAFE_ID=safe"
crucible_setup_complete

use_fast=$(crucible_choose_bool feature.fast_path --instance request/1)
retries=$(crucible_choose_u64 retry.limit --instance request/1)
policy=$(crucible_choose_discrete recovery.policy --instance request/1)
jitter=$(crucible_random_u64 --tag backoff)

crucible_event request.configured "fast=$use_fast" "retries=$retries" "policy=$policy"
crucible_coverage request-configured
crucible_assert_always inv.retry-bounds "retries in 1..=9" true
crucible_assert_sometimes cov.fast-path "fast path exercised" "$use_fast"
crucible_test_done
```

## Related guides

- [Run your own binary or library](custom-workloads.md) — stage workloads over
  9p or build reproducible ext4 guest images.
- [Properties, observations, and verdicts](properties-and-evidence.md) — assert
  on guest markers and lifecycle signals.
- [Guest-host channel](../../engineering/crucible/guest-host-channel.md) — wire
  ABI details for the trapped-instruction doorbell.
- [Typed selectables and the choice protocol](../../engineering/crucible/campaigns/choice-protocol.md) —
  host-side catalog verification, branching, and replay semantics.
