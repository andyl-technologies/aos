# Package and generation attestation

AOS extends TPM PCR 15 with each committed native host package generation so a
remote verifier can bind a TPM quote to the activated package set alongside
measured boot (PCRs 7, 11, 12). See
[CLI reference](../../users/aos/cli.md#verify-runtime-attestation-evidence) and
[Maintain the AOS trust model](../../maintainers/trust-model.md#maintain-runtime-attestation-bindings).

| Piece | Location |
| --- | --- |
| Event log, PCR extension, quotes, and replay | `crates/packages/aos-package-attestation/src/` (`event_log/`, `quote.rs`, `tpm.rs`, `enrollment.rs`, `primitives.rs`, `paths.rs`) |
| Generation evidence record | `crates/packages/aos-package-manager/src/attestation/native/` |
| Package measurement tuple | `aos_registry_format::measurement` |
| Registry feature flag | `attestation-v1` in `aos_registry_format::consumer` |
| Quote smoke test | `tests/fleet/package-attestation-quote.nix` |

## Event log

Measurements append to `/run/log/aos-packages.cel` (JSON-lines
`aos-package-cel-v1`). Each entry records sequence number, PCR 15, `sha256`
digest, event type, canonical text, and type-specific fields:

- `aos-pcr-baseline`: PCR 15 value observed before AOS events, anchoring replay.
- `aos-generation-attestation`: committed generation (journal sequence,
  desired-content digest, activation ID).
- `aos-package-set` / `aos-package`: package sets and tuples (not currently
  emitted by activation, but replayed and catalog-checked when present).

The full canonical record stays in the CEL while only its SHA-256 digest is
passed to the TPM helper (never mirroring into systemd's userspace log).
Without a TPM, events still append without touching PCR 15. Once a TPM extend
is attempted, the CEL entry is retained even on helper error so retries recover
safely.

## Package tuple

```text
aos-package-v1|name=<length>:<name>|version=<length>:<version>|root-digest=<length>:<digest>|manifest-digest=<length>:<digest>
```

Measured as SHA-256 of the length-prefixed text. `manifest-digest` is the
deployment envelope digest when no other companions exist, otherwise
`native_package_binding_digest` over deployment, documentation, and
qualification locators. Publishing registries advertise `attestation-v1`.

## Generation evidence

During generation commit (`sysroot/image_rollout/boot_commit.rs`),
`attestation::native::persist` writes `gen-<N>/gen-attestation.json`, extends
PCR 15, and stores a quote in `gen-<N>/gen-attestation-quote/`. A pending
transaction file fixes the activation ID before extension so recovery reuses it
and rejects changed inputs.

The record binds generation number, journal sequence, desired-content digest,
and evaluation-input descriptor to each input root's NAR hash, size, references,
and signed admission authority, plus the sysroot's boot contract, ready-phase
PCR 11 pin, and dm-verity root hash. Measurement fails closed if live PCR 11
differs from the pin. Admission receipts are evidence only — expected values
always come from verifier-owned policy and catalogs.

## Quotes and verification

- `apm attest quote`: creates EK/AK with AOS TPM tools and quotes
  `sha256:7,11,12,15` over a verifier nonce (tool paths/TCTI overridable via
  `AOS_TPM2_*`).
- `apm attest enroll`: adds a quote bundle's AK/EK identity and enrollment
  proof to a verifier catalog.
- `apm attest catalog`: prints golden package measurements from registry
  metadata.
- `apm attest verify`: replays the CEL from baseline against PCR 15, validates
  package tuples against the golden catalog, and checks generation evidence
  against policy.

A PCR value without its CEL and verifier policy proves nothing. PCR 15 does not
cover inactive downloads, user profiles, implicit dependencies, or arbitrary
store paths (admitted via the signed realization graph).
