# AOS licensing

This document is the repository's authoritative map of license scopes. A file's
SPDX identifier or an explicit license notice in its component takes precedence
over the defaults below. Third-party files retain their existing licenses.

## License map

| Scope | License |
| --- | --- |
| Original AOS code without a more specific notice | Apache-2.0 |
| Upstream packaged third-party software (including QEMU, Linux, glibc, GCC, and other packages under `pkgs/`) | Each upstream project's applicable license and notices |

The complete license texts are in [`LICENSES/`](../../LICENSES/). The root
[`LICENSE`](../../LICENSE) remains the Apache License 2.0 default for original
AOS code and allows GitHub to identify that default accurately. The repository
and AOS distributions are multi-license aggregates: the presence of
Apache-licensed code does not relicense third-party components, and this
project does not claim that all bundled software is Apache-2.0.

## Distribution and corresponding source

Packaged outputs carry accurate license metadata for each component they
contain. The legal characterization of a particular distribution depends on the
facts of that distribution; in all cases, each component's applicable license
and notices must be honored. Package and release descriptions must list the
licenses they contain and must not describe a bundle containing copyleft
components as wholly Apache-2.0.

Anyone distributing binaries covered by copyleft licenses must satisfy the
applicable upstream corresponding-source obligations. When a package declares an
enforced release policy requiring a matching corresponding-source artifact in
the published closure, `apr publish` and `apr release --store-path` fail closed
if that artifact or its identity match is absent.

This repository document describes project policy and is not legal advice.

## Contributions

Contributions follow the license applicable to the files changed. External AOS
contributors require the external contributor license agreement. Current Andyl,
Inc. employees contributing within the scope of their employment are covered by
Andyl's standard CIAA and internal contribution authorization instead. See
[`CONTRIBUTING.md`](../../CONTRIBUTING.md) and the
[`External Contributor License Agreement`](external-contributor-license-agreement.md).
