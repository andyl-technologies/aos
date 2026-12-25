# Registry key management

`andyl/experimental` uses file-backed keys without an HSM; its trust root and
keys are completely separate from `andyl/main`.

## Intended management for andyl/main

This is the target production policy (GCP/AWS KMS/HSM adapters and main launch
gates are not yet implemented). Keep private authority outside the Hub, Nix
derivations, store closures, source checkouts, and published bundles; Hub login,
encryption, upload, and receipt keys are separate authorities.

| Authority | Intended custody and policy |
| --- | --- |
| TUF root | 3 offline hardware-backed keys, independent custody, 2-of-3 |
| TUF top-level targets and delegations | Separate offline hardware-backed keys, 2-of-3 |
| TUF stable release | Separate offline hardware-backed keys, independent custody, 2-of-3 |
| TUF edge and candidate release | Dedicated operator-present hardware-backed keys, 1-of-2 |
| TUF snapshot | Dedicated restricted online signer; authorized metadata only |
| TUF timestamp | Separate restricted online signer; authorized snapshot renewal only |
| Registry Git commit and tag | Dedicated hardware-backed Ed25519 signer |
| Edge, candidate, and stable channels | Distinct signer per channel; cannot authorize release content |
| Nix cache | Dedicated non-exportable Ed25519 key for narinfo fingerprints |
| OCI container attestation (`container`) | Dedicated hardware-backed Ed25519 SSHSIG signer (`aos-container-signature-dsse-v1`) |
| Release evidence and qualification | Separate hardware-backed authorities bound to release/qualification evidence |
| Static surface receipts (`surface-receipt`) | Restricted online signer for static surfaces only (Hubs use deployment keys) |
| Secure Boot PK, KEK, db, module, PCR policy | Distinct hardware-backed authorities per boot role |

`release-evidence` signs manifests, journals, qualification reviews, completion
approvals, bootstrap intents, fitness attestations, and profile overrides.
Never import experimental keys into main; thresholds require genuinely
independent custodians and credentials.

## Provider integration requirements

Provision dedicated AOS keys with narrowly scoped signing identities, pinned
key versions and fingerprints, separated administration vs. signing roles,
audit logging, and deletion protection (never trust a mutable `latest` alias).

Qualify all required wire formats before adoption: Ed25519, OpenSSH SSHSIG,
Nix narinfo signatures, and boot-signing formats (ECDSA keys cannot replace
Ed25519). Signers must enforce role, registry, version, release identity, and
payload binding via `sign-exchange-v1`, verify returned signatures against
pinned public material, and fail closed on wrong-role or substituted-key
responses. Include provider account recovery in release recovery drills.

## Inventory, rotation, and recovery

Track every key in a public inventory: key ID, role, registry, algorithm,
fingerprint, immutable version/device ID, custodian, activation/review dates,
successor, recovery status, and last verified use. Keep private credentials and
recovery material separate.

Planned rotation order (establish new authority before retiring old):

1. Publish intermediate TUF roots signed by both old and new thresholds,
   preserving version floors and delegation policy.
2. Overlap registry keys in signed `keys.toml`, test against the old baked
   anchor, and update Hub trust sets with the overlap set.
3. Rotate cache and channel keys independently; keep keys required by retained
   artifacts, bootstrap images, and recovery media.
4. Establish firmware and recovery coverage for new boot keys before revoking
   or retiring old ones.
5. Retire old signers only after coverage is proven; never delete keys needed
   for recovery.

Rehearse loss (surviving threshold or provider recovery) and compromise (freeze
publication, retain evidence, fix forward or re-bootstrap out of band; never
weaken verification). Hub seal-key rotation must preserve backup-paired keys
until all sealed values migrate and verify; JWT rotation invalidates access
tokens only.

See [security and keys](../engineering/release-publishing/security-and-keys.md),
[main runbook](registry-main.md), and
[Hub backup and recovery](aos-hub-backup-recovery.md).
