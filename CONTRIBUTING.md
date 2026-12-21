# Contributing to AOS

Anyone may open issues for bugs and feature requests. External contributions
are currently disabled, and only project contributors may open pull requests.
The authorization requirements below do not enable external contributions.
Report undisclosed vulnerabilities privately under the
[security policy](SECURITY.md); reporting does not require a contributor
agreement.

Project contributors must read
[the repository license map](docs/legal/licensing.md) before opening a change.

## Development setup

The [development builds guide](docs/engineering/build/development-builds.md)
covers the development shell, the `aos-dev` entry point, and the build caches.
AOS is built hermetically from source: add new dependencies to the AOS package
graph instead of importing them from nixpkgs.

## Code style

New Rust and Nix code follows the repository's
[code style guide](docs/engineering/code-style.md). Existing difficult code is context, not
a precedent. Feature contributions should leave the local design no worse and
improve it where that is safe and proportionate. Keep formatting,
documentation-only work, behavior-preserving refactors, and behavior changes
reviewable as distinct changes whenever practical.

## Design documentation

A pull request that makes or changes a design decision records it in the
relevant page under [`docs/engineering/`](docs/engineering/README.md), in the
same pull request. Engineering pages describe the code as it is and the reasons
for its shape; they change with the code instead of accumulating proposals
beside it. AOS has no separate design-record or proposal process, and new
documents must not cite the retired RFC series. The
[code style guide](docs/engineering/code-style.md#documentation) gives the exact
rule and how it distinguishes external standards such as IETF RFCs.

## Rust workspace ownership

Before adding or splitting a crate, read the
[Rust workspace guide](docs/engineering/rust-workspace.md) and check its
inventory for existing reusable code and name collisions. A directory hierarchy does not scope Cargo names.
Use a full package name that identifies its capability or owning subsystem, and
keep its leaf directory consistent with that name. Add a crate for a justified
consumer, dependency, platform, packaging, or license boundary; otherwise use
modules in the existing owner.

## Contributor agreement

Every external human contributor must accept the
[AOS External Contributor License Agreement](docs/legal/external-contributor-license-agreement.md)
before a contribution is merged. The contributor keeps copyright. If an
employer or another organization owns rights in the contribution, the external
contributor must first obtain authority sufficient to make every grant and
representation in the agreement. A contribution cannot be accepted without
that authority; AOS does not provide a separate organization-level agreement
path.

Current Andyl, Inc. employees contributing within the scope of their employment
are covered by Andyl's standard Confidential Information and Invention
Assignment Agreement (CIAA) and internal contribution authorization. They do
not accept the external agreement. Employee status and contribution authority
must be verified from a private Andyl record tied to the contributor's stable
GitHub user ID; a company-domain email address alone is not sufficient.
Contractors, former employees, and anyone whose employee authorization cannot
be verified follow the external-contributor path.

The Project Steward is Andyl, Inc., a Delaware corporation. Its current contact
and legal-notice instructions, agreement status, and designated acceptance
mechanism are published at <https://cla.andyl.org/aos>.

### Acceptance and enforcement

An external contribution may be merged only when the canonical frontend above
identifies the agreement and acceptance mechanism as active, the
Andyl-operated service has recorded the contributor's acceptance, and its
required repository check is passing. The service implementation and deployment
are separate from this repository.

The service and its private records must bind each acceptance to:

- the exact agreement version, its content digest, and an archived copy of the
  accepted text;
- the signer's legal name, email address, contact address, authenticated stable
  GitHub user ID, and current GitHub login;
- an unambiguous act of assent or signature, UTC timestamp, and unique record
  identifier; and
- an active, superseded, or disabled status for future contributions and the
  pull requests or commit
  identities evaluated against it.

The merge check must fail closed when an external acceptance or verified
employee authorization is absent, an identity or agreement version does not
match, an authorization is no longer active, or the verifier is unavailable or
returns an error. Maintainers must not bypass a missing or indeterminate result.
See the
[maintainer contributor-authorization policy](docs/maintainers/contributor-licensing.md)
for the complete intake and record-handling requirements.

## License by path

- Original AOS files use Apache-2.0 unless a more specific notice applies.
- Third-party code and upstream packages retain their own licenses and notices.

Every contribution is licensed under the license that applies to the files it
changes. A change that moves code across a license boundary needs explicit
maintainer review and must preserve provenance.
