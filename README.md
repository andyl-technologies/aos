# `AOS // ANDYL OS`

[![Status: early preview](https://img.shields.io/badge/status-early%20preview-orange)](#project-status)
[![License: multi-license](https://img.shields.io/badge/license-multi--license-blue)](docs/legal/licensing.md)

AOS is an immutable Linux distribution for headless servers and edge systems. Its bootstrap toolchain, userspace, packages, system images, and tests are built from source in this repository without nixpkgs dependencies.

## Get started

1. [Install the AOS image](docs/users/aos/installation.md) on a machine or
   import it into a hypervisor.
2. [Configure the host](docs/users/aos/host-nix.md) with first-boot
   `host.nix` policy.
3. [Install and manage packages](docs/users/aos/packages.md) with `apm`.
4. [Operate the host](docs/users/aos/operations.md), apply
   [upgrades](docs/users/aos/upgrades.md), and use the
   [recovery guide](docs/users/aos/recovery.md) when needed.

Check the [support-status matrix](docs/users/aos/support-status.md) before planning a deployment.

## Projects

- **[AOS](docs/users/aos/README.md)**
  is the operating system, package manager, and host operating model.
- **[AOS Hub](docs/users/aos-hub/)** hosts package registries and binary caches.
  It runs as a native service or as a Cloudflare Worker and exposes a web
  console, HTTP API, and the registry and cache protocols used by `apr`, `apm`,
  Git, and Nix. It is also the planned distribution point for AOS system
  images.
- **[Crucible](docs/users/crucible/)** provides deterministic state-space
  exploration and debugging for unmodified QEMU guests.
- **[Terrane](docs/users/terrane/)** is a content-addressed object store with
  branchable filesystem trees, a unified L0 WAL / L1 Prolly labeled-multimap
  catalog, cryptographic provenance and recalls, fs-verity host caching, FUSE
  7.40 and composefs mounts, and opt-in Nix/REAPI/OCI/Actions cache surfaces.

## Documentation

- [AOS user documentation](docs/users/aos/) covers installation,
  configuration, packages, security, upgrades, operations, and recovery.
- [AOS Hub documentation](docs/users/aos-hub/) covers its trust model, web,
  API, CLI, native, and Cloudflare deployments.
- [Registry release stages](docs/engineering/registry/release-stages.md) explains unpublished
  candidate uploads and revision checks. Registry maintainers use `apr release`;
  AOS qualification and destination orchestration use `aos maintain release`.
- [Registry operator documentation](docs/users/registry/) covers hosting,
  signing, publishing, staged rollouts, and incident response.
- [Crucible documentation](docs/users/crucible/) covers deterministic
  exploration, reproduction, debugging, and CI.
- [Terrane documentation](docs/users/terrane/) covers branchable trees,
  capability tokens and provenance, host caching and mounts, daemon operations,
  artifact-cache surfaces, sharded jobs, and the Cloudflare edge worker.
- [Downstream flake guide](docs/engineering/downstream/quickstart.md) shows how
  another repository builds with AOS as its only flake input, under the
  versioned [downstream flake API](docs/engineering/downstream/flake-api.md).
- [Maintainer documentation](docs/maintainers/) covers source builds, trust and
  package security, image production, repository development, and tests.
- [Engineering documentation](docs/engineering/README.md) explains how each
  component is implemented and why, including build, boot, packages,
  registries, Hub, releases, Crucible, and Terrane.

## Contributing

Bug reports and feature proposals are welcome in
[GitHub Issues](https://github.com/andyl-technologies/aos/issues). Report
undisclosed vulnerabilities privately under the [security policy](SECURITY.md).

External contributions are currently disabled, and only project contributors
may open pull requests. Before changing packages, images, or build tooling,
read:

- the [contribution requirements](CONTRIBUTING.md), which cover contributor
  authorization, the DCO sign-off, and the license-boundary checks that apply
  before a change is merged;
- the [development builds guide](docs/engineering/build/development-builds.md)
  for the development shell, `aos-dev`, and the build caches; and
- the [maintainer guide](docs/maintainers/) for source builds, checks, and
  releases.

## Project status

AOS is under active development. Interfaces and disk formats may change before
the first stable release. Public installation images, a production
external-signing workflow, durable kernel updates, and complete runtime
`host.nix` activation are not available yet.

## License

Original AOS code is generally licensed under the
[Apache License 2.0](LICENSE). The repository and its distributions also contain
separately licensed components, including QEMU and its Crucible integration.
GitHub's Apache-2.0 label describes that default; it does not describe every
component in this multi-license repository. The
[licensing guide](docs/legal/README.md) points to the authoritative component
map, contribution agreement, and complete license texts.
