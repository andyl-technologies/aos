# Maintain the AOS trust model

Maintainers preserve a chain of authorization from reviewed source to a booted
system and its installed packages: builds establish artifact identity, release
roles authorize specific artifacts, Secure Boot and dm-verity authenticate the
running image, and signed registry metadata authorizes imported package closures.
See also [canonical releases](canonical-releases.md),
[package security](package-security.md), and
[registry engineering docs](../engineering/registry/README.md).

Canonical production publication remains disabled until launch gates complete
([canonical release publishing](../engineering/release-publishing/README.md)).
Checked-in Secure Boot keys are public test fixtures with no production identity.

## Understand the composed chain

On a Secure Boot + dm-verity system, the initial package trust anchor is baked
into the authenticated OS root:

```text
reviewed source and fixed inputs
  -> hermetic Nix derivations and recorded NAR identities
  -> externally finalized image and release artifacts
  -> enrolled UEFI db verifies systemd-boot and the UKI
  -> the UKI authenticates its kernel, initrd, command line, and root hash
  -> dm-verity authenticates the immutable EROFS root
  -> the root supplies /etc/apm registry and configuration trust anchors
  -> signed registry history and TUF metadata authorize a release
  -> the signed store realization graph authorizes every selected NAR
  -> APM imports the verified closure into /nix/store
```

Secure Boot verifies the UKI, which binds the dm-verity root hash; the
authenticated root carries the bootstrap registry keys. Images without
dm-verity do not cryptographically bind their root filesystem to the UKI.
The signed store graph admits downloaded closures; non-verity store paths are
not protected from host-root compromise after admission.

## Keep trust roles separate

Each authority has one scope; protocol compatibility does not permit key reuse.

| Role | Authorizes | Must not authorize |
| --- | --- | --- |
| Firmware PK and KEK | Firmware Secure Boot key database updates | Registry releases, packages, or caches |
| Secure Boot db | systemd-boot, normal/recovery UKIs, firmware payloads | Registry history or NAR substitution |
| Kernel-module signer | Loadable kernel modules for one kernel policy | UKIs or package metadata |
| PCR-policy signer | Approved UKI measurements for sealed-state unlock | Firmware execution or registry history |
| Registry release signer | Registry commits, releases, key rosters, store graphs | Bootable binaries, channel movement, or TUF root rotation |
| Registry channel signers | Partitions for one named channel within its class | Release content or another channel |
| Nix-cache signer | Exact narinfo fingerprints | Registry names, releases, or channels |
| TUF roles | Root evolution, delegated targets, snapshots, timestamps | Secure Boot or cache signatures |
| Provenance signer | Source, build, and artifact identity statements | Release selection or boot authorization |
| Release-evidence and qualification roles | Completion and qualification of a closed release | Artifact construction or Hub administration |
| Hub deployment and upload credentials | Writes to one deployment or registry surface | Artifact or package authenticity |

Registry and Nix narinfo signatures both use Ed25519 formats, but canonical
policy separates their keys. Never count one key twice toward a threshold or
accept a signature from another role.

Registry catalog TUF signs its four top-level roles with active registry keys
in one process; release-bundle distribution TUF keeps separate per-role keys
even on `andyl/experimental`. Production images require a threshold-authenticated
TUF root alongside the registry anchor
([security and keys](../engineering/release-publishing/security-and-keys.md)).

Private production keys must never enter:
- the repository or a source archive;
- a derivation, builder environment, build log, or Nix store path;
- a registry clone, publication tree, or AOS Hub;
- a shell environment, CLI argument, or release evidence bundle.

External or hardware signers receive bounded, domain-separated requests and
return signatures verified against independently supplied public material.

## Preserve source and build identity

Packages build hermetically from pinned sources using AOS-built tools (no host
tools, ambient network, unpinned source, or nixpkgs). A build alone does not
authorize publication; `step build` enforces the frozen plan:

1. realize exact frozen derivations;
2. reject deriver or output-path drift;
3. record source and output NAR identities;
4. repeat-build with Nix `--check` for production-tier registries (failing
   closed on drift; testing-tier plans record `not-checked`);
5. emit the SBOM and append-only build evidence.

Contributor authorization is an independent prerequisite
([contributor licensing](contributor-licensing.md)).

## Maintain image trust

Ordinary Nix builds produce unsigned assemblies; external finalization binds an
assembly to Secure Boot, kernel-module, and PCR-policy roles and verifies every
download format reconstructs identical logical disk bytes.

Treat edits to image-baked trust anchors as authority transitions:
- `/etc/apm/trusted-keys.d` (registry bootstrap keys);
- `/etc/apm/registries.d` (registry definitions and bootstrap caches);
- `/etc/apm/trusted-sb-certs.d` (Secure Boot db certificates);
- `/etc/apm/trusted-config-keys.d` (signed-configuration keys).

The first three are protected by dm-verity. Signed `host.nix` (or
platform-trusted configuration when enabled) may install writable overlays under
`/var/lib/apm/config`.

APM does not currently read `/etc/apm/trusted-sb-certs.d`: upgrades rely on
firmware Secure Boot enforcement and boot counting at boot, while recovery
verifies UKIs against the db certificates in its own initrd. Never use checked-in
test keys for enrollment or storage sealing.

## Maintain registry and store trust

A registry release authenticates both the package catalog and `store/`
realization graph (blessed NAR hash, size, and references); any missing,
revoked, or mismatched entry fails closed. Hubs, object stores, CDNs, and
caches only transport bytes: APM verifies decompressed NARs against the signed
graph before import, while signed narinfo independently supports stock Nix
substitution.

Publication invariants:
- finalize in a clean isolated clone at the exact planned base;
- include complete closures, not only roots;
- verify catalog, store-graph, policy, doc, source, and provenance bindings
  before committing and tagging;
- generate caches from the finalized isolated registry;
- upload immutable objects before channel or timestamp pointers;
- verify uploaded bytes through unauthenticated public read-back;
- advance consumers only through signed, monotonic, fix-forward state.

The initial registry key must reach consumers out of band (typically baked into
the image). A verified `keys.toml` roster can add or retire keys afterward, but
a sole compromised key cannot safely self-revoke in band.

## Maintain runtime attestation bindings

- PCR 7: Secure Boot policy state.
- PCR 11: UKI measurements and signed boot phases.
- PCR 12: external boot inputs.
- PCR 15: committed native package generations.

Generation events bind the committed deployment, evaluation inputs, and
admission evidence to the running image; package events bind name, version,
root digest, and native companion digest
([package attestation](../engineering/packages/attestation.md)). Verifiers must
replay the event log against signed catalogs and policy. PCR 15 does not cover
inactive downloads, user profiles, implicit dependencies, or arbitrary store
paths (those are admitted by the signed realization graph).

## Review trust-changing changes

Treat edits to keys, trust directories, signature formats, signed schemas, store
graphs, cache fingerprints, image catalogs, PCR inputs, thresholds, channel
rules, or accepted config sources as trust-changing. Before merge, verify:

1. the authority scope and exact artifacts it authorizes;
2. old-to-new compatibility and rollback behavior;
3. non-circular distribution to existing hosts;
4. containment if any single role is compromised;
5. zero private material in evaluation or the Nix store;
6. fail-closed parsing on missing, duplicate, unknown, or malformed fields;
7. negative tests for tampering, unknown keys, rollback, role confusion, and
   incomplete closures;
8. synchronized operator and incident documentation.

Run the narrowest relevant eval, VM, fleet, and release gates; local subsets do
not waive the canonical release plan's gate matrix.

## Respond according to the compromised role

| Compromise | Immediate consequence | Required response |
| --- | --- | --- |
| Registry key | Unauthorized catalog or store-graph edits | Stop publication, preserve evidence, retire with a surviving key or distribute a new anchor out of band |
| Cache key | Forged narinfo signatures | Remove cache, rotate key, continue enforcing the signed registry graph |
| Hub or object-store credential | Altered or withheld served bytes | Revoke credential, restore immutable objects, verify public read-back |
| Secure Boot db key | Forged bootable binaries | Stop rollout, replace db via firmware process, rotate dependent artifacts, recover affected hosts |
| PCR-policy key | Unauthorized sealed-state unlock policy | Rotate policy authority and reseal via verified recovery |
| Sole registry bootstrap key | No safe in-band recovery | Ship a new anchor via trusted image or independent operator channel |

Never respond by deleting evidence, rolling consumers backward, or weakening
verification. Preserve immutable releases, fix forward, and re-establish root
trust outside the compromised authority.

## Continue with the operational guides

- [Canonical release coordinator](canonical-releases.md)
- [Build and customize release images](system-images.md)
- [Review package security](package-security.md)
- [Operate an AOS package registry](../users/registry/README.md)
- [Secure Boot and package trust](../users/aos/secure-boot.md)
