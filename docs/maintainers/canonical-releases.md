# Canonical release coordinator

Canonical AOS releases are driven by a single frozen `aos.release.plan/v1` that
binds the clean source revision, registry base, complete package and image
matrices, signer roles, staging and production surfaces, destination profiles
and gates, change scope, accepted profile overrides, and retention policy
before any build or signing occurs.

- **Registry separation:** `andyl/main` carries `edge`, `candidate`, and
  `stable` with strict production provenance; `andyl/experimental` (and any
  `andyl/experimental-vN` epoch) carries `edge` only. Experimental releases
  never promote into `andyl/main`. `andyl/main` remains closed until its launch
  gates close.
- **Baked release profile:** Disk images and OCI containers bind their exact
  publishing registry (`aos.release`: registry URL, `hubUrl`, trust alias, root
  epoch, channel, experimental notice). `hubUrl` must match the target Hub
  origin (production Hub whenever a plan includes production; build
  `aos-experimental-staging` for staging-only Hub plans per
  [Hub deployment](aos-hub-deployment.md#build-artifacts-for-the-staging-destination)).
  Static surfaces have no Hub origin to bind. Inspect contract obligations with
  `aos maintain release step contract --registry <registry>`.
- **Canonical image security posture:** Enables external Secure Boot, separate
  module and PCR-policy roles, lockdown, measured boot, encrypted state,
  dm-verity, signed recovery, audit, firewalling, and hardened runtime.
  SELinux is explicitly excluded until labeled-root construction and an
  enforcing boot gate exist.
- **Command layers:** `aos maintain release` workflow commands (`run`, `new`,
  `advance`, `publish`, `halt`, `revert`, `override-emergency`, `status`,
  `list`, `explain`, `review`, `sign`, `abort`, `discard`, `template`,
  `fitness`) drive `aos maintain release step ...` in-process against a
  [maintainer configuration](release-maintainer-machine.md#maintainer-configuration)
  and [work directory](release-commands.md#work-directory-layout) backed by
  `<work>/state.sqlite` and one exported `<work>/journal.jsonl`. Every
  operation fails closed and supports Hub or
  [static surfaces](release-static-surfaces.md#static-surfaces).

Start with the [release checklist](release-checklist.md); see
[qualification](qualification.md) for profiles and fitness,
[trust model](trust-model.md) for role compromise boundaries, and
[canonical release publishing](../engineering/release-publishing/README.md) for
implementation design.

## Pages

| Page | Contents |
| --- | --- |
| [Release commands](release-commands.md) | `aos maintain release` workflow commands, multi-party signing, overrides, and work directory layout |
| [Release maintainer machine and configuration](release-maintainer-machine.md) | Coordinator services, release tooling closure, maintainer config, and Hub credentials |
| [Release step commands](release-step-commands.md) | Every fail-closed `aos maintain release step` operation and recovery rules |
| [Static release surfaces](release-static-surfaces.md) | Origin schemes, supported surface pairs, surface identity, layout, channels, and receipts without a Hub |

## Operational boundary and acceptance gates

Do not bypass isolated registry transactions, closed bundle finalization,
role-separated signing, publication receipts, anonymous public read-back, or
compare-and-swap channel updates with ad hoc publishes or manual object copies.

Run the Hub and end-to-end release pipeline gates with:

```sh
nix-build -A checks.registry-hub --no-out-link
nix-build -A checks.fleet.native-hub-release-pipeline --no-out-link
```

`checks.fleet.native-hub-release-pipeline` exercises native TLS Hub staging and
production deployments, first-release bootstrap, offline verification,
four-platform public-byte publication, and channel compare-and-swap (native
functional qualification on each architecture still runs on the real platform
executors during an actual release).
