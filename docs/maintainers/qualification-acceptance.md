# Qualification support matrix and acceptance checks

Target support matrix, assurance levels, test axes, and per-target acceptance
checks for the [release qualification](qualification.md) contract.

## Target support matrix

Each row binds an artifact, function, environment scope, and assurance level.
Required executor cases and signed reports govern release approval; the matrix
cannot substitute for missing observations or alter frozen gates.

### Assurance levels

| Level | Required evidence | Permitted claim |
| --- | --- | --- |
| **A0: unassessed** | No compatibility assessment or applicable test results | Compatibility unknown |
| **A1: assessed** | Reviewed CPU/ABI, firmware/device interfaces, enabled kernel drivers, firmware availability, and exclusions | Expected to work within documented scope; no execution claim |
| **A2: exercised** | A1 + direct tests of exact artifact and stated functions on recorded configurations | Listed functions passed on tested configurations |
| **A3: qualified** | A2 + full acceptance checks, update/recovery transitions, profile soak window, and review | Complete stated contract passed on tested configurations |

Levels measure evidence, not statistical reliability or certification.
Successful builds never establish A1 hardware compatibility. Failed, expired,
or incompatible scopes are recorded explicitly and never hidden under a lower
level. A2/A3 cover only the exact tested environment-inventory digest; broader
families retain A1 outside tested configurations, and component passes do not
imply untested Cartesian combinations. Reassess and mark prior results stale
when artifacts, kernel config, drivers, firmware, QEMU/runtime, or cloud
profiles change.

### Test axes and required release coverage

Record exact non-wildcard fields per configuration: artifact/manifest/kernel
digests, architecture/CPU SKU/microcode, physical board/firmware/Secure Boot/TPM,
PCI/USB device IDs and bound drivers, QEMU version/machine/CPU/accelerator
(`TCG` vs `KVM` separately), cloud provider/SKU/region/device profile, and
container host/runtime/cgroup/network/volume layers. Changing accelerator, SKU,
or NIC creates a distinct configuration.

Mandatory reference targets (defined in
[`qualification/modules/qemu.nix`](../../qualification/modules/qemu.nix) and
[`qualification/modules/containers.nix`](../../qualification/modules/containers.nix);
platforms in [`qualification/deferred-platforms.nix`](../../qualification/deferred-platforms.nix)
are optional while deferred, currently empty):

| Target ID | Environment / Runtime | Min assurance | Scope |
| --- | --- | --- | --- |
| `disk-x86_64-linux` | QEMU `q35` + KVM, persistent UEFI/TPM, virtio disk/NIC | A3 | Staging A2 + soak A3; record host/guest CPU |
| `disk-aarch64-linux` | QEMU `virt` + TCG, persistent UEFI/TPM, virtio disk/NIC | A3 (functional) | Staging A2 + soak A3; record emulated CPU |
| `container-x86_64-linux` | Native x86_64 containerd/runc | A3 | Persistent network workload + recorded host |
| `container-aarch64-linux` | containerd/runc inside QEMU TCG `virt` guest on x86_64 | A3 (emulated) | Three-layer inventory (host, guest, container); no native ARM64 claim |

Physical hardware, cloud VMs, extra QEMU accelerators, and optional features
(redundant storage, GPU, watchdogs) receive no blanket assurance from reference
VMs and require explicit pre-plan claims and target cases.

Retain a per-release results matrix recording for every claim: stable ID,
compatibility scope predicates, tested inventory IDs, required assurance and
blocking flag, achieved assurance/status/incompatibilities, artifact/plan/case
digests and report references, and owner/expiry/invalidation triggers.

## Acceptance checks by target kind

### QEMU and disk images (A3 lifecycle; 2 vCPU / 8 GiB RAM / 32 GiB disk)

| Check | Pass condition |
| --- | --- |
| Download & install | Anonymous resumed download; signatures/digests verify; advertised disk formats reconstruct identical raw GPT bytes; clean provisioning without fixture keys |
| Boot | 10 consecutive clean reboots + 3 full VM stop/start cycles without repair; persistent firmware/TPM and expected identity/services |
| Host configuration | User/SSH key, hostname, DNS, time, DHCP/static addressing survive reboot; config activate and rollback match expected identity |
| Boot & storage integrity | Valid encrypted-state unlock; tampered boot/root and unauthorized keys rejected; documented recovery respects trust policy |
| Update & rollback | 3 predecessor ↔ candidate cycles verifying boot blessing, selection, config binding, and retained generations |
| Interrupted update & recovery | Interrupt at each exposed commit boundary (before/after boot selection); boots committed image or fallback; explicit rollback + offline recovery + subsequent update succeed |
| Persistent workload | nginx HTTP/TLS passes valid certs and rejects invalid certs; numbered durable records match hashes across reboot/update/rollback/recovery |
| Resource exhaustion | Full state/update storage and memory pressure fail cleanly without corrupting committed state, and recover once freed |
| Observation | Mixed network/package/data workload across full profile soak with retained counts and zero unresolved integrity/function failures |

Numeric cycle counts are bound into each case; scenario reports must record
actual counts and comparisons, not just booleans.

### OCI containers

Run with AOS-built `containerd`/`runc` natively on x86_64 and inside full-system
QEMU TCG ARM64 Linux on x86_64 (no host binfmt user-mode emulation):

- **Pull & launch:** anonymous pull by immutable digest selects architecture and
  verifies manifest/config/layer digests; documented run command starts workload
  without extra privileges.
- **Network, lifecycle & limits:** published ports/DNS work across restarts; 10
  stop/start/recreate cycles on a named volume respect graceful stop timeouts
  and preserve committed hashes (including across abrupt kill); CPU/memory limits
  and OOM/signal handling preserve committed volume data.
- **Replacement & soak:** candidate digest replacement + documented rollback
  verify data compatibility; profile/trust identity and soak workload counts
  pass with zero unresolved failures.

### Physical hardware and cloud VMs

- **Physical hardware:** UEFI, Secure Boot, persistent TPM 2.0, verified
  in-kernel storage/NIC drivers at install and recovery, full disk-image checks
  with 3 real cold power cycles (interrupted writes on expendable test storage
  only), installer boot, link-loss recovery, clean power-off, and machine-check/
  storage/thermal monitoring over soak.
- **Cloud VMs:** full disk-image checks plus image import, clean instance
  creation, metadata/SSH provisioning, DNS/time, persistent volume reattachment
  with hash check, stop/start, replacement, cross-tenant isolation, and
  provider-console recovery. Local QEMU passes never satisfy cloud claims.

### Software packages and roles

Every published package/platform cell requires native anonymous install,
closure/signature verification, and a declarative `mkQualificationPackageProbe`
exercising both a primary operation and a bad-input rejection path (using only
`@profile-out@`, `@profile-output:<name>@`, `@out@`, `@output:<name>@`, and
harness `@cc@`/`@cxx@`/`@python@`/`@bash@`; bare builds or `--version` never
suffice):

- **Libraries:** compile/link/run public-API consumer (plus dependent runtime
  check where applicable).
- **Build tools:** compile/transform representative input and inspect output.
- **`system-integrity`:** dependent boot, auth, signature rejection, config,
  update, and recovery checks (shell/coreutils, OpenSSH, OpenSSL, chrony,
  filesystem/crypto tools).
- **`qualified-workload`:** nginx HTTP/TLS + persistent state; containerd/runc
  lifecycle, networking, limits, and error paths.
- **`general-catalog`:** package-specific input, expected output, and observed
  result.

Dependencies inherit the strongest role (`system-integrity` > `qualified-workload`
> `general-catalog`) through the signed runtime closure (`qualification cases`
reports effective roles). Public status (`qualified`, `preview`, `blocked`,
`not-applicable`) is separate from role; known failure of a basic advertised
function blocks the artifact regardless of status.
