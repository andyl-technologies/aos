# Runtime abilities: modules, packages, and execution

This guide is for package module authors who declare abilities, write or
compose handlers, and version package interfaces. Operators who only install
and configure packages can start with [Manage packages](packages.md) and
[Configure an AOS host](configuration.md). For runtime, evaluation, and
protocol internals see the
[abilities engineering pages](../../engineering/abilities/README.md),
[evaluation](../../engineering/abilities/evaluation.md), and
[execution](../../engineering/abilities/execution.md).

An AOS package can carry both built software and a Nix configuration module.
Modules compose through Nix's `options`/`config` fixed point; ability
operations add typed, deferred host modifications that evaluate to data and are
executed later by the Rust runtime.

```mermaid
flowchart LR
  contracts["Interface modules"] --> evaluation["Nix module fixed point"]
  packages["Package configuration"] --> evaluation
  operators["Operator configuration"] --> evaluation
  backends["Handler modules"] --> evaluation
  evaluation --> effects["Typed effect graph"]
  effects --> transaction["APM transaction infrastructure"]
  transaction --> handlers["Selected handlers"]
  handlers --> primitives["OS primitives"]
```

A profile, container, or host is an installation scope using the same
evaluator. In inactive containers, file/configuration effects run separately
from startup effects (see [packages in containers](containers.md)); missing
enabled handlers still fail evaluation rather than silently dropping work.

## Read an ability declaration

An ability groups named operations. Each operation declares an `input` module,
a `result` module, an optional `handler`, and configured `effects`:

```nix
aos.abilities.filesystem.operations.directory = {
  input = { /* Module declaring path, owner, mode, etc. */ };
  result = { /* Module declaring the returned path, etc. */ };
  handler = { /* Selected implementation module. */ };

  effects.database = {
    input.path = "/var/lib/database";
    input.mode = "0700";
    lifetime = "persistent";
  };

  effects.cache = {
    input.path = "/var/cache/example";
    input.mode = "0755";
  };
};
```

During Nix evaluation, effects are pure data: each receives an identity,
dependencies, and lifetime, and its `outputs` holds typed deferred references
resolved at runtime after the handler returns. `database` uses `persistent`
lifetime (retained until explicit retirement); `cache` uses the default
`instance` lifetime (removed when absent from desired configuration).

## Define an interface with ordinary modules

Operation `input` and `result` schemas are ordinary mergeable Nix modules:

```nix
{ lib, ... }: {
  aos.abilities.service.operations.ensure = {
    input = { name, lib, ... }: {
      options = {
        name = lib.mkOption {
          type = lib.types.str;
          default = name;
          description = "Name of the service instance.";
        };
        command = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          description = "Program and arguments to run.";
        };
      };
    };

    result.options.handle = lib.mkOption {
      type = lib.types.str;
      description = "Service identity returned by the manager.";
    };
  };
}
```

Another module can extend the same operation input (`aos.abilities.service.operations.ensure.input.options.after = ...`)
using normal imports, defaults, priorities, and type checks. The operation's
read-only `module` attribute exposes its effect submodule for composed handlers.

## Offer a convenient domain option

A manager package can reuse an operation's `input` module under a user-facing
option such as `aos.services` and derive effects from the merged result:

```nix
{ config, lib, ... }: {
  options.aos.services = lib.mkOption {
    default = {};
    extensible = true;
    type = lib.types.lazyAttrsOf (lib.types.submodule [
      config.aos.abilities.service.operations.ensure.input
      { options.enable = lib.mkEnableOption "this service"; }
    ]);
  };

  config.aos.abilities.service.operations.ensure.effects =
    lib.mapAttrs
      (_: service: {
        input = builtins.removeAttrs service [ "enable" ];
      })
      (lib.filterAttrs (_: service: service.enable) config.aos.services);
}
```

`extensible = true` allows other package modules to supply defaults (for
example, `aos.services.web.command = [ (lib.getExe package) "--foreground" ];`)
while operators enable instances (`aos.services.web = { enable = true; after = [ "network" ]; };`).
Domains without a convenience layer configure
`aos.abilities.<ability>.operations.<operation>.effects.<name>.input` directly.

## Select or compose a handler

An implementation package binds its built program (or a named output such as
`package.handlers` so admission hashes only the small handler NAR):

```nix
{ package, ... }: {
  aos.abilities.service.operations.ensure.handler.program = package;
}
```

A handler can also compose lower operations using `lib.types.deferred` inputs
so output references create execution dependencies without launching an extra
wrapper process:

```nix
{ config, ... }:
let
  install = config.aos.abilities.init.operations.install;
  supervise = config.aos.abilities.supervision.operations.ensure;
in {
  aos.abilities.service.operations.ensure.handler =
    { input, children, ... }: {
      children.definition = {
        imports = [ install.module ];
        input = { inherit (input) name command; };
      };
      children.running = {
        imports = [ supervise.module ];
        input = {
          definition = children.definition.outputs.path;
          inherit (input) after;
        };
      };
      exports.handle = children.running.outputs.handle;
    };
}
```

```mermaid
flowchart LR
  install["init.install"] -->|"typed path result"| supervise["supervision.ensure"]
  supervise -->|"typed handle result"| service["service.ensure result"]
```

In production `serviceManagement`, a daemon package can similarly declare a
`resourceGroup` effect and pass `group.outputs.name` into
`aos.services.<name>.resources.resource_group`, or include a configuration
file's `outputs.resource` in `aos.services.<name>.activationInputs` (or set
`lifecycle.restart_token`) so content changes trigger `lifecycle.configuration_change_action`
even when the path stays unchanged. Advisory services may set
`lifecycle.start_mode = "enqueue"` so queued startup failures stay visible in
the service manager without failing the transaction.

Note the distinction between domain-policy `input.after` (service startup
order) and an effect's own `after` field (activation graph ordering via output
references). An enabled operation with no selected handler fails graph
construction; unused interfaces and doc generation need no handler.

## Build and publish the package

Add `module` (directory containing `module.nix`) and `moduleDeps` (interface or
implementation packages, separate from `buildDeps`/`runtimeDeps`) to the recipe:

```nix
{ mkDerivation, service-interface, ... }:
mkDerivation {
  pname = "web-server";
  version = "1";
  module = ./web-server-module; # Contains module.nix.
  moduleDeps = [ service-interface ];
}
```

## Version and compose interfaces across packages

Interfaces follow their owner's release version (package version for package
interfaces; host OS release version for OS/base interfaces; there is no
independent ability version).

- **Compatibility shorthand in `version`:** bare strict SemVer (`"7.4.2"`)
  defaults to caret compatibility; `"^7.4.2"`, `"~7.4.2"`, and `"=7.4.2"`
  publish version `7.4.2` with caret, tilde, or exact requirements respectively.
  Non-SemVer strings remain exact-only.
- **Consumer requirements:** `moduleDeps = [ service-interface ];` captures the
  provider's `package.versionRequirement` into the consumer's published
  companion. Override the range or pin an exact source identity when needed:

```nix
{ mkDerivation, service-interface, ... }:
mkDerivation {
  pname = "web-server";
  version = "3.0.0";
  module = ./web-server-module;
  moduleDeps = [
    { package = service-interface; packageVersion = "^7.0"; }
    # Or pin immutable source identity: { package = service-interface; exact = true; }
  ];
  osVersion = "^1.0"; # Constrains the fixed host OS release (never auto-upgrades OS).
}
```

- **Range syntax & resolution:** Rust SemVer syntax (caret, tilde, comparisons,
  wildcards, comma intersections; prereleases require an explicit comparator;
  bounded to 128-byte versions / 4,096-byte / 32-comparator ranges). Resolution
  selects **one exact package identity per package name per scope** across
  transitive ranges, records choices in a resolution lock for offline
  reconfiguration/boot/rollback, and snapshots the current host OS release on
  each mutation.
- **Structural compatibility check:** Compare generated `options.json` between
  releases (`--owner <pkg>` or `--os`; optional `--exceptions exceptions.json`
  array of `{ "id": "...", "reason": "..." }`):

```sh
aos ability check-compat before-options.json after-options.json --owner service-interface
aos ability check-compat before-options.json after-options.json --os
```

Removed operations/fields, newly required inputs, and type changes fail unless
the new release falls outside the previous captured range or carries a reviewed
exception.

## Bind runtime dependencies

Pass `runtimeDeps` as an attribute set when dependencies play distinct roles
(including two artifacts of the same package):

```nix
runtimeDeps = {
  predecessor = previousImage;
  candidate = nextImage;
};
```

The module receives `dependencies.predecessor` and `dependencies.candidate` as
artifact values retaining their real package names, versions, and outputs;
interpolating `"${dependencies.candidate}"` retains the artifact in the effect
graph. `moduleDeps` exposes configuration interfaces without installing their
payloads; evaluation retains only outputs actually referenced by the bound
graph.

| Build output | Contents |
| --- | --- |
| Package outputs | Built software and runtime dependencies |
| `module` | Immutable source directory (`module.nix` entry point) |
| `deploymentArtifact/deployment.json` | `aos.package.deployment` envelope (platform, outputs, deps, module source) |
| `documentationArtifact/options.json` | `aos.module.documentation` generated from `mkOption` declarations |

Export reference documentation without building handlers:

```sh
nix eval --json --file . pkgs.web-server.documentation > options.json
```

Keep descriptions beside `mkOption`; do not maintain a second hand-written
option catalog.

## Evaluate an installation scope

```nix
lib.evalPackageModules {
  scope = [ "host" "main" ];
  packages = [ web-server selected-service-backend ];
  operatorModules = [ { aos.services.web.enable = true; } ];
}
```

Returns `config`, `options`, `documentation`, and `deployment`
(`aos.package.transaction`, containing the serialized `aos.activation.graph`).
On deployed hosts, APM runs stock Nix in pure/restricted mode (IFD disabled)
against locked immutable sources and explicit artifacts (`package`,
`dependencies`, `packageName`, `packageVersion`, `lib`, `config`, `options`),
and retains an `aos.package.evaluation-input` descriptor replayable via
`aos ability evaluate <input.json> --nix-store "$AOS_NIX_STORE"`. See
[evaluation internals](../../engineering/abilities/evaluation.md) for
sandboxed source loading, `evaluationInput`, and Rust entry points.

## Runtime lifetimes and journal inspection

Logical effect identity is `(scope, package, ability, operation, instance)`
(plus parent for composed children), so package upgrades reconcile in place
instead of recreating identity.

| Lifetime | Retention |
| --- | --- |
| `instance` (default) | Reconcile across generations; remove when absent from desired config |
| `transaction` | Remove after dependent operations finish |
| `persistent` | Retain across reboots and package removal until explicitly retired |

Retire a persistent effect explicitly using its retained effect ID (omission
alone never deletes persistent state; unknown IDs are rejected):

```nix
{
  aos.activation.retire = [ "<retained-effect-id>" ];
}
```

For handler process protocol (`apply`/`remove`/`observe`), crash recovery,
initrd/ESP journals, boot reconciliation, observers, and image staging
documents, see [execution internals](../../engineering/abilities/execution.md).

### Journal inspection

Read-only inspection verifies complete frames and state transitions over an
observed prefix without taking the journal lock (leaving incomplete trailing
frames unchanged and performing no repair or execution):

```sh
aos ability journal activation.journal --format json
```

Inspection reports recorded desired state, pending invocations, active
restorations, and completion; it does not prove live host resources match.

## Inspect the generated reference and execution path

Inspect `options.json` or `transaction.json` offline without Nix or a repo
checkout:

```sh
aos docs runtime options.json
aos docs runtime transaction.json --format json
aos docs runtime transaction.json --format html --output execution.html
```

In AOS Hub, open `/-/runtime-abilities` (or `POST` raw JSON to
`/-/api/runtime-documentation?format=html`) to render interactive option and
dependency graphs without retaining submitted documents.

For a runnable end-to-end example covering publication, deployment evaluation,
handler execution, reconfiguration, and pruning, see
[`package_deployment_check`](../../../crates/packages/aos-package-manager/examples/package_deployment_check.rs)
and [`tests/effects/deployment-fixture.nix`](../../../tests/effects/deployment-fixture.nix).
