"""Measured/verified boot and TPM-sealed /var fleet test entrypoint."""

import importlib.util
import sys

_lib_spec = importlib.util.spec_from_file_location("measured_boot_lib", MEASURED_BOOT_LIB)
_lib = importlib.util.module_from_spec(_lib_spec)
sys.modules["measured_boot_lib"] = _lib
_lib_spec.loader.exec_module(_lib)

if MEASURED_BOOT_DIR not in sys.path:
    sys.path.insert(0, MEASURED_BOOT_DIR)

from first_boot import phase_first_boot_and_sealing
from recovery import phase_recovery_and_fail_closed
from slot_b import phase_slot_b_and_addons

ctx = _lib.MeasuredBootContext(
    target=target,
    CS=CS,
    VS=VS,
    OBJCOPY=OBJCOPY,
    JQ=JQ,
    CMP=CMP,
    MEASURE=MEASURE,
    APM=APM,
    PACKAGE_RUNTIME=PACKAGE_RUNTIME,
    TPM2_CHECKQUOTE=TPM2_CHECKQUOTE,
    TPM2_PCREXTEND=TPM2_PCREXTEND,
    TPM2_PCRREAD=TPM2_PCRREAD,
    VAR_POLICY_MIGRATE=VAR_POLICY_MIGRATE,
    MOUNT=MOUNT,
    UMOUNT=UMOUNT,
    BOOTCTL=BOOTCTL,
    COREUTILS=COREUTILS,
    UTIL_LINUX=UTIL_LINUX,
    EFITOOLS=EFITOOLS,
    SECURE_BOOT_TEST_KEYS=SECURE_BOOT_TEST_KEYS,
    SYSTEMD=SYSTEMD,
)

state = phase_first_boot_and_sealing(ctx)
state = phase_slot_b_and_addons(ctx, state)
phase_recovery_and_fail_closed(ctx, state)
