# Review package security

AOS package security begins with a hermetic build and continues through the
package's typed ability declarations. Maintainers must review both boundaries:
a sandboxed build does not make the resulting program safe to run, and a
careful runtime declaration cannot repair an unauthenticated build.

The operator-visible runtime model is documented in [Understand native package
runtime policy](../users/aos/package-runtime-policy.md). Trust and publication duties
are documented in [Maintain the AOS trust model](trust-model.md).

## Preserve the build sandbox

Every package must build from fixed source with bootstrap tools and AOS
packages. Package expressions must not depend on host executables, host include
paths, upstream nixpkgs, undeclared environment state, or evaluation-time
network results.

Review source URLs, hashes, dependency locks, patches, generated sources, and
all build inputs together. Keep tools in `buildDeps`, linked or runtime inputs
in `runtimeDeps`, and propagated interfaces in `propagatedDeps`. Test the
installed behavior that matters instead of treating a successful derivation as
functional evidence.

## Review the native package contract

A package with runtime configuration publishes a `module` directory and explicit
`moduleDeps`. Its native input/result option modules, selected handlers, and
configured effects compose in the deployment fixed point. Reference docs and the
deferred transaction are derived from that configuration; package metadata must
not maintain a second unit, permission, credential, or dependency catalog.

See the [native runtime guide](../users/aos/runtime-abilities.md) for the current
API. The removed `abilities` and `configModule` recipe arguments fail once the
package's native artifacts are evaluated, and there are no static provider or
request maps.

For each declaration, verify:

- the interface is provider neutral or clearly package specific;
- request schemas reject unknown and malformed fields;
- the package asks only for resources needed by its documented behavior;
- provider selection and aggregation remain deterministic;
- effects name their native owner and preserve rollback semantics;
- secrets use typed opaque references rather than Nix or store values; and
- qualification claims exercise the selected implementation.

Review the final module fixed point as the runtime authority. A package-local
projection is useful authoring feedback, but it cannot prove which provider or
resource the complete system selects.

## Review privileged effects explicitly

Treat writable host paths, host networking, devices, Linux capabilities,
kernel settings, firewall changes, static identities, and boot resources as
security-sensitive requests. Record why the workload needs each one, how the
native provider limits it, the test demonstrating the need, and the condition
for removing it.

Keep policy in the adapter that owns the resource. Do not weaken a global
preset to accommodate one package, and do not reproduce adapter policy inside
the package contract.

## Validate the change

Run the package build, its focused checks, the ability/package-contract checks,
and the system evaluation that selects it. Changes to live activation,
attestation, registry admission, or image policy also require the corresponding
VM or fleet gate.

Useful baseline commands are:

```sh
aos-dev build check effects --no-out-link
aos-dev build package PACKAGE --no-out-link
aos maintain advisory status
aos maintain advisory check
aos maintain advisory scan --live
aos maintain advisory refresh-inventory --check
aos maintain advisory refresh-snapshot --check
```

When a native library in `security/advisories/native-inventory.json` carries
security backport patches, both `checks.advisories` and
`aos maintain advisory check` verify every declared patch file's SHA-256 digest
against the repository and fail closed on missing or modified patches. For
release assembly, generate and verify the canonical
`inputs/advisory-disposition.json` with `aos maintain advisory
generate-disposition` (with `--live` or `--osv-report`) and `aos maintain
advisory verify-disposition`; see [Dependency advisory gate](dependency-advisories.md)
for the complete advisory workflow.

When an `mkUpstream` package source declares an upstream cryptographic
`verification` specification (detached OpenSSH SSHSIG, detached Ed25519,
detached OpenPGP via isolated `gpgv`, or a signed `SHA256SUMS` manifest),
`aos maintain` verifies the downloaded release bytes against the pinned
upstream keys fail-closed and records `verified-authentic` source assurance.
Failed signature verification never downgrades to `origin-integrity`. See
[Update contract](../engineering/package-maintenance/update-contract.md) for
the schema fields.

The [service sandbox](../engineering/packages/service-sandbox.md) and
[package attestation](../engineering/packages/attestation.md) notes describe how
declarations become unit directives and measured evidence. Current package and
module code remains the authority for shipped behavior.
