"""Human-readable pass descriptions for image qualification checks."""

from __future__ import annotations

CHECK_DETAILS = {
    "anonymous-download": (
        "The exact recovery package and server image object graph was downloaded anonymously."
    ),
    "closure-verification": (
        "The staged package closure and both generations of recovery UKIs "
        "carried the exact signed executable."
    ),
    "functional-behavior": (
        "The recovery console booted from both recovery copies and completed "
        "the authenticated transition."
    ),
    "dependency-obligations": (
        "The package NAR and image closure identities remained bound across "
        "candidate and predecessor execution."
    ),
    "permissions-and-confinement": (
        "The embedded executable mode matched the staged package and recovery "
        "retained its bounded environment."
    ),
    "anonymous-download-and-resume": (
        "The candidate graph was downloaded anonymously and its largest object "
        "completed through two exact HTTP ranges."
    ),
    "disk-format-equivalence": (
        "Raw, QCOW2, VMDK, and VHD decoded to the exact published logical disk."
    ),
    "uefi-boot": (
        "The exact published disk booted through the target UEFI and "
        "systemd-boot UKI path."
    ),
    "repeated-warm-and-cold-boot": (
        "Ten warm boots and three complete QEMU, firmware, and TPM power "
        "cycles completed."
    ),
    "provisioning": (
        "First boot committed the platform host configuration and durable "
        "provisioning audit."
    ),
    "host-configuration": (
        "The platform-authenticated host module enabled the qualification "
        "SSH and network policy."
    ),
    "ssh-dns-time-network": (
        "SSH control, DNS resolution, HTTPS reachability, DHCP networking, "
        "and synchronized time passed."
    ),
    "boot-integrity-and-encrypted-state": (
        "Secure Boot enforced, TPM state persisted, dm-verity supplied the "
        "read-only root, and /var used LUKS."
    ),
    "no-fixture-authorities": (
        "The published image exposed no fleet test agent or fixture authority marker."
    ),
    "configuration-activation-and-rollback": (
        "Two host generations activated, malformed input was rejected, and "
        "explicit configuration rollback restored the first."
    ),
    "package-install-change-remove-recover": (
        "The signed nginx root installed, its configuration changed, removal "
        "withdrew it, and reconciliation restored it."
    ),
    "nginx-http-tls": (
        "The installed nginx served the committed payload over HTTP and "
        "certificate-verified TLS."
    ),
    "persistent-workload": (
        "The nginx state and operation journal remained on persistent /var storage."
    ),
    "reboot-persistence": (
        "Every warm, cold, update, rollback, fallback, and recovery boot "
        "retained acknowledged state."
    ),
    "bounded-generation-retention": (
        "System generation cleanup retained the active generation within the "
        "configured keep bound."
    ),
    "disk-and-memory-pressure": (
        "Bounded disk exhaustion and a memory-capped transient unit failed "
        "without losing the workload state."
    ),
    "preceding-image-identity": (
        "The booted predecessor release ID matched the frozen verified "
        "predecessor manifest."
    ),
    "upgrade": "APM authenticated and staged the public candidate into the inactive A/B slot.",
    "configuration-rebind": (
        "Candidate boots rebound the active configuration generation to the "
        "running image generation."
    ),
    "boot-blessing": (
        "Successful candidate boots cleared pending state and published the "
        "candidate as the durable default."
    ),
    "interrupted-writes-and-reboots": (
        "A killed live staging operation followed by reboot converged to a "
        "committed image with intact data."
    ),
    "automatic-fallback": (
        "A corrupted candidate UKI was rejected under Secure Boot and the "
        "known-good predecessor resumed."
    ),
    "explicit-rollback": (
        "APM selected and booted the retained predecessor as the durable image default."
    ),
    "repeated-update-and-rollback": (
        "Three predecessor-to-candidate updates and explicit rollbacks completed."
    ),
    "committed-data-preserved": (
        "The fsynced transition marker survived every update, rollback, "
        "fallback, and offline recovery operation."
    ),
    "offline-recovery": (
        "Recovery A authenticated removable signed media, restored slot B, "
        "and Recovery B verified it before one-shot boot."
    ),
    "update-after-recovery": (
        "After offline restoration the host rolled back and completed another "
        "signed public candidate update."
    ),
}
