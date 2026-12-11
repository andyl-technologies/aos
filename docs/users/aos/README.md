# Use AOS

AOS is an immutable Linux distribution for headless servers and edge systems.
These guides are for developers installing, configuring, and operating AOS on
their own machines.

AOS is an early preview. The public golden image is not published yet.
First-boot storage provisioning, runtime `host.nix` activation, package
profiles, and durable A/B image and configuration generations are present in
the tree. They remain early-preview interfaces that must be qualified on the
exact image and platform. Persistent state is ext4 by default, on partitions
or on MD RAID arrays declared from `host.nix`, and sealed to the TPM on
measured-boot images. xfs data volumes and the encrypted-ZFS bare-metal
installer are opt-in at lower stability tiers (see
[filesystem support tiers](support-status.md#filesystem-support-tiers)). The checked-in verified-boot variants still use public test keys;
production deployments must supply their own trust material.

## The operating model

| Layer | How it is managed | Persistence |
| --- | --- | --- |
| System image | Installed from the AOS golden image | Immutable root and UEFI image |
| First-boot storage | Literal `host.nix` supplied through metadata | Committed once; later changes are drift |
| Host configuration | Pure `host.nix` evaluation and authenticated package configuration | Numbered configuration generations under `/var/lib/profiles/system` |
| User packages | `apm install`, `upgrade`, `remove`, and `rollback` after account storage is provisioned | Per-user profile generations under `/var/lib/profiles/per-user` |
| Runtime system packages | `apm install --system PACKAGE`, `upgrade --system`, and `remove --system` | Machine-wide package generations under `/var/lib/profiles/system` |
| OS image | `apm image install`, `upgrade`, and `rollback` | A/B image generations under `/var/lib/profiles/image` |

### Choosing an execution environment

AOS runs the same Nix package modules and native abilities across three
execution environments with different isolation and operational tradeoffs:

| Dimension | Bare-metal / VM (`aos vm`) | OCI Container (`aos container`) | Local Sandbox (`aos sandbox`) |
| --- | --- | --- | --- |
| Isolation boundary | Dedicated kernel, UEFI/KVM hypervisor | Shared kernel, OCI runtime | Shared kernel, `systemd-nspawn` user/net/mount namespaces + fixed seccomp profile + XFS project quota |
| Guest init & abilities | Full AOS systemd, kernel, storage, and TPM abilities | Native container deployment (`AOS_RUNTIME=container`), optional systemd | Same native container deployment (`pkgs.mkSandboxImage` + `aos-sandbox-guest`), guest `systemd` PID 1 + local `nix-daemon` |
| Configuration & secrets | `host.nix`, `apm config`, TPM-sealed credentials | Baked OCI image + runtime env/mounts | First-boot and live hot-swapped `/run/host/config` (`aos sandbox config`), `credential.deliver` via `/run/host/credentials` |
| Storage & portability | Persistent disk / A/B partitions | Immutable OCI image layers | XFS reflink snapshots, forks, immutable exports, and Terrane base images/snapshots |
| Best for | Untrusted kernels, production servers, full-OS qualification | Portable stateless/service workloads for OCI registries and orchestrators | Single-host dev shells, untrusted builds, agent workflows, and rapid snapshotting |

Three command names cover different jobs in the AOS toolchain:

| Command | Use it for |
| --- | --- |
| `apm` | Consuming packages and switching configuration or image generations |
| `apr` | Creating, signing, and publishing package registries from a maintainer host |
| `aos` | Repository and AOS Hub tooling from a development or operations host |

All three are independent programs backed by shared Rust libraries. `aos` has
no package-management subcommand, `apm` cannot publish registries, and `apr`
cannot install packages. Private activation and evaluation operations run
through `aos-package-runtime`; that executable is reserved for AOS services
and is not an operator CLI.

The base image installs `apm`, while AOS units reference the private runtime by
an absolute store path. It does not put `aos` or `apr` on the image `PATH`.
This keeps source construction, registry-authoring authority, package
consumption, and on-host activation as distinct installed capabilities.

## Start here

Read [AOS support status](support-status.md) first to see what is implemented.
Then follow the pages in order: [install an image](installation.md), supply a
[`host.nix`](host-nix.md), [configure the host](configuration.md), and
[manage packages](packages.md). Keep [Troubleshoot a host](troubleshooting.md)
and [Recover an AOS host](recovery.md) at hand for the first boot.

## Terms used in these guides

| Term | Meaning |
| --- | --- |
| A/B slots | Two root partitions; an image update writes the inactive one and the next boot tries it |
| UKI | Unified kernel image: kernel, initrd, and command line in one signed EFI binary |
| ESP | EFI System Partition, where firmware finds the boot loader and UKIs |
| PCR | TPM platform configuration register; measured boot records boot state in PCRs |
| NAR | Nix archive, the serialized form of a store path that registries sign and caches serve |
| CEL | Canonical event log of package and generation measurements |
| sysroot | The registry package that carries an operating-system image |
| Stage 2 | The host stage after the initrd hands off, where configuration is evaluated and activated |
| Generation | A numbered, retained package, configuration, or image state that rollback can select |

## Install and configure

- [AOS support status](support-status.md) lists implemented and incomplete
  operational surfaces.
- [Install an image](installation.md) covers image formats, disk sizing,
  metadata transports, and deployment checks.
- [Understand and operate `host.nix`](host-nix.md) covers first-boot policy,
  trust, storage, drift, and diagnostics.
- [Configure an AOS host](configuration.md) explains what `host.nix` and `apm`
  can change today and what still belongs to the release image.
- [Configure networking](networking.md) covers DHCP, static addressing, DNS,
  diagnostics, and current advanced-networking limits.
- [Deploy AOS in production](deployment.md) covers golden-image qualification,
  platform import, bare metal, and fleet promotion.

## Operate the host

- [Manage packages](packages.md) covers installing, upgrading, removing, and
  rolling back machine-wide and personal packages, plus optional package sets
  from a file.
- [Configure package registries](registries.md) covers the built-in registry,
  other public and internal registries, priorities, credentials, and trust.
- [Understand native package runtime policy](package-runtime-policy.md) explains how
  typed package requests become concrete host resources.
- [Packages in AOS containers](containers.md) covers installing packages in
  container images, init selection, and startup recovery.
- [Local sandboxes](sandbox.md) covers creating, configuring, snapshotting,
  hibernating, and exchanging code with isolated single-host Linux sandboxes
  (see also the [agent skill workflow](sandbox-skill.md)).
- [Operate an AOS host](operations.md) covers services, logs, storage,
  packages, monitoring, and maintenance.
- [Configure redundant and encrypted storage](host-nix.md#mirror-the-system-state)
  covers MD mirrors for `/var` and data volumes, TPM-sealed data volumes, and
  their mount units.
- [Run ZFS storage](storage-zfs.md) covers the opt-in ZFS path: the memory
  budget, dataset declarations, pool lifecycle, and the metrics that move
  before a host runs into trouble.
- [Upgrade and roll back a host](upgrades.md) covers the independent image and
  configuration generation axes, A/B boot counting, and failure semantics.
- [Use Secure Boot and verify package trust](secure-boot.md) follows the chain
  from firmware through the immutable root to signed package content.
- [Control access](access-control.md) covers accounts, SSH, privilege, and
  break-glass access.
- [Harden an AOS host](security-hardening.md) covers security presets, kernel
  policy, service isolation, and production qualification.
- [Audit an AOS host](auditing.md) covers audit policy, logs, evidence, and
  verification limits.
- [Manage certificates and CA trust](certificates.md) covers TLS identities,
  internal CAs, rotation, and compromise response.
- [Manage secrets on AOS](secrets.md) defines safe build-time and runtime
  handling, rotation, and incident response.
- [Recover an AOS host](recovery.md) covers first boot, activation, packages,
  disk pressure, Hub state, and reimaging decisions.
- [Troubleshoot a host](troubleshooting.md) maps boot, provisioning, package,
  and generation failures to the relevant state and logs.

## Develop and maintain AOS

- [Package an application for AOS](package-authoring.md) follows a service from
  its derivation through image inclusion, registry publication, and upgrade.
- [Inspect ability plans and retained execution](ability-inspection.md) covers
  offline checked graphs, private operator views, retained diagnostics, and
  realized artifact-consumption evidence.
- Package and service configuration is generated from each package's Nix
  interface and signed runtime contract. Use `apm docs`, `apm options`, the
  offline `apm docs serve` browser, or the package documentation workspace in
  AOS Hub. The generated reference covers nginx, Envoy, k3s and add-ons,
  registry services, containerd, databases and storage, identity services,
  network daemons, and KubeEdge without maintaining a second Markdown schema.
- [Runtime abilities](runtime-abilities.md) explains native package modules,
  mergeable operation contracts, composed handlers, and the build-to-runtime
  path. Use `aos docs runtime` to inspect generated references and deferred
  transactions. The guide marks the remaining consumer migration explicitly.
- [Use the AOS command-line tools](cli.md) covers `aos` image download, local
  VMs, output modes, completions, and attestation verification. The commands
  that need a source checkout are in
  [Use the repository CLI](../../maintainers/repository-cli.md).
- [Maintain the source tree](../../maintainers/) covers Nix builds, image
  production, the repository CLI, and tests.
- [Build and boot from source](../../maintainers/source-build-quickstart.md) is
  the maintainer integration tutorial; it is not the normal installation path.
  [quickstart.md](quickstart.md) only points there.

Registry producers should continue with
[Operate an AOS package registry](../registry/). Hub operators should use the
[AOS Hub guide](../aos-hub/).
