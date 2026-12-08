# Hosted registry policy and runbooks

AOS isolates trust and lifecycle domains in separate registries rather than
channels.

| Registry | Local APM alias | Purpose | Channels | Destinations | Data policy |
| --- | --- | --- | --- | --- | --- |
| `andyl/main` | `andyl` | Supported registry: hardware-backed keys, strict provenance, durable history | `edge`, `candidate`, `stable` | `staging/{edge,candidate,stable}`, `production/{edge,candidate,stable}` | Durable |
| `andyl/experimental` | `andyl-experimental` | Rehearsal of build, release, and key mechanisms on experimental infrastructure | `edge` | `staging/edge`, `production/edge` | Disposable |

Registries differ in infrastructure and key custody, not stream maturity:
`edge` (integration), `candidate` (weekly RC), and `stable` (supported) all
live in `andyl/main` under one root. Each destination selects its profile from
the [qualification contract](qualification.md#surfaces-and-destinations);
experimental epochs (`andyl/experimental-vN`) share `andyl/experimental`'s
destinations.

Key rules:
- **No cross-registry graduation:** Promote to `andyl/main` via a new release
  plan from a reviewed commit, never a channel move from experimental.
- **No emergency release class:** Main emergencies use a
  [signed profile override](qualification.md#profile-overrides) on
  `production/stable` (shortening soak/rings only).
- **No `andyl/nightly` registry:** Rapid releases use `edge`; staged rollouts
  use profile rings.
- **Identity vs. alias:** Signed releases, receipts, TUF, and Hub APIs use
  slash-qualified names (`andyl/experimental`); APM config filenames, clone
  dirs, and trust lines use slash-free aliases (`andyl-experimental:Ed25519:...`).

## Surfaces

`staging` and `production` are isolated publication surfaces of the same signed
registry identity (never create `andyl/staging`). Each surface is an AOS Hub
deployment or a [static origin](release-static-surfaces.md#static-surfaces)
(filesystem, S3, or SFTP with HTTPS read-back). Hub staging may pair with Hub
or static production; static staging requires static production.

Staging is maintainer-facing (requires only a verified build, moves immediately
for executors/reviewers; consumers must not configure it). Production is
consumer-facing and requires staging publication plus destination qualification.

## Trust-root epochs

Routine key rotation stays in-band under the same registry identity. If
experimental work invalidates history or the out-of-band root, advance epochs:

```text
andyl/experimental       root epoch 1
andyl/experimental-v2    root epoch 2
andyl/experimental-v3    root epoch 3
```

Never serve a new out-of-band root under an old identity: old experimental
images fail closed until reinstalled, and the old epoch goes read-only for a
bounded window before deletion.

## Operation index

- [`registry-experimental.md`](registry-experimental.md) — experimental registry runbook.
- [`registry-main.md`](registry-main.md) — fail-closed production runbook.
- [`canonical-releases.md`](canonical-releases.md) — `aos maintain release` phases and signed evidence.
- [`trust-model.md`](trust-model.md) — authority chain, baked anchors, and runtime trust boundaries.
- [`package-security.md`](package-security.md) — package review and confinement gates.
- [`aos-hub-deployment.md`](aos-hub-deployment.md) — Worker deployment to staging and production.
- [`aos-hub-backup-recovery.md`](aos-hub-backup-recovery.md) — Hub backup set and restore order.
- [`contributor-licensing.md`](contributor-licensing.md) — mandatory contributor authorization gate.

`aos maintain` proposes source updates; `aos maintain release` freezes and
publishes registries from merged commits. Maintenance runs never write a hosted
registry directly.

## One-machine operating model

One maintainer host may run all jobs, but security domains stay separate:
use distinct state directories and credentials for experimental vs. main and
staging vs. production, load only the current phase's credentials, verify
surface identity before mutation, and serialize jobs with the coordinator lock
([`canonical-releases.md`](canonical-releases.md)).

Keep encrypted off-host backups of private keys, authoring repos, closed
bundles, logs, and recovery manifests, verified by `storage-restore`,
`authority-recovery`, and `hub-restore`
([fitness exercises](release-checklist.md#fitness-exercises)). Co-located keys
do not form an independent human quorum: `andyl/experimental` allows one-machine
operation with distinct per-role keys, while `andyl/main` remains closed until
its launch decision defines cross-custodian thresholds.
