"""Phases 1-4: Setup Mode first boot, Secure Boot enrollment, /var TPM2 sealing & migration, unattended reboot."""

import base64
import hashlib
import json

from measured_boot_lib import VARDEV


def phase_first_boot_and_sealing(ctx):
    """Phases 1-4: Setup Mode first boot, SB enrollment, /var TPM2 sealing & migration, unattended reboot."""
    target = ctx.target
    CS = ctx.CS
    JQ = ctx.JQ
    TPM2_CHECKQUOTE = ctx.TPM2_CHECKQUOTE
    TPM2_PCREXTEND = ctx.TPM2_PCREXTEND
    TPM2_PCRREAD = ctx.TPM2_PCRREAD
    VAR_POLICY_MIGRATE = ctx.VAR_POLICY_MIGRATE
    UTIL_LINUX = ctx.UTIL_LINUX
    EFITOOLS = ctx.EFITOOLS
    SECURE_BOOT_TEST_KEYS = ctx.SECURE_BOOT_TEST_KEYS
    SYSTEMD = ctx.SYSTEMD
    wait_multi_user = ctx.wait_multi_user
    efivar_byte = ctx.efivar_byte
    var_source = ctx.var_source
    mount_source = ctx.mount_source
    assert_recurrent_substrate = ctx.assert_recurrent_substrate
    assert_verified_root = ctx.assert_verified_root
    assert_tamper_rejected = ctx.assert_tamper_rejected
    assert_generation_attestation = ctx.assert_generation_attestation
    read_pcr12 = ctx.read_pcr12

    # ════ 1. First boot — Setup Mode; vTPM present ════════════════════
    wait_multi_user("boot1 (setup)")
    assert efivar_byte("SetupMode") == 1, "expected Setup Mode before enrollment"
    assert efivar_byte("SecureBoot") == 0, "SB should not be enforcing yet"
    # The emulated TPM is wired in and the kernel TCG driver bound it.
    target.succeed("test -e /dev/tpm0")
    target.succeed("test -e /sys/class/tpm/tpm0")
    # /var is up (plain) so the system is healthy pre-enrollment.
    assert var_source() != "", "/var not mounted on first boot"
    target.succeed(
        "test -e /dev/disk/by-partlabel/aos-provenance-operator-v1"
    )
    # The sealed data mirror exists from the first-boot transaction but
    # carries nothing yet: sealing waits for enforcing Secure Boot, and the
    # wanted-only mount unit leaves the boot healthy without it.
    target.succeed("test -e /dev/md/sealed")
    target.fail(f"{CS} isLuks /dev/md/sealed")
    assert mount_source("/srv/sealed") == "", "sealed volume mounted before it was sealed"
    target.succeed("test ! -e /dev/mapper/sealed")
    target.succeed("test -s /var/lib/aos-provisioning/audit.json")
    measurement_unit = "aos-image-measurement-index.service"
    try:
        target.wait_until_succeeds(
            f"systemctl is-active {measurement_unit}", timeout=60
        )
    except Exception:
        print(target.succeed(
            f"systemctl status {measurement_unit} --no-pager 2>&1 || true"
        ))
        print(target.succeed(
            f"journalctl -b -u {measurement_unit} --no-pager 2>&1 || true"
        ))
        raise
    for unit in (
        "aos-activate.service",
        "aos-image-boot-commit.service",
    ):
        try:
            target.wait_until_succeeds(
                f"systemctl is-active {unit}", timeout=420
            )
        except Exception:
            print(target.succeed(f"systemctl status {unit} --no-pager 2>&1 || true"))
            print(target.succeed(f"journalctl -b -u {unit} --no-pager 2>&1 || true"))
            raise
        state = target.succeed(
            f"systemctl show {unit} -p ActiveState --value"
        ).strip()
        if state != "active":
            print(target.succeed(f"systemctl status {unit} --no-pager 2>&1 || true"))
            print(target.succeed(f"journalctl -b -u {unit} --no-pager 2>&1 || true"))
            print(target.succeed(
                f"{TPM2_PCRREAD} sha256:15 2>&1 || true; "
                "cat /run/log/aos-packages.cel 2>&1 || true"
            ))
            raise AssertionError(f"{unit} is {state}, expected active")
    # The retained operator module must be attested under the exact platform
    # identity recorded by initrd authorization. Reaching multi-user also
    # proves the mandatory quote was published successfully.
    target.succeed(f"""
        current=$(readlink -f /var/lib/profiles/system/current)
        {JQ} -e \
          '.quote_status == "quoted"
           and .schema == "aos.package.generation-attestation"
           and (.evaluation.libraryNarHash | startswith("sha256:"))' \
          $current/gen-attestation.json
    """)

    # ════ 2. Enroll db → KEK → PK, reboot into enforcing SB ═══════════
    eu = f"PATH={UTIL_LINUX}/bin:$PATH {EFITOOLS}/bin/efi-updatevar"
    keys = SECURE_BOOT_TEST_KEYS
    for var in ("db", "KEK", "PK"):
        target.succeed(f"{eu} -f {keys}/{var}.auth {var} 2>&1")
    assert efivar_byte("SetupMode") == 0, "PK enrollment should exit Setup Mode"
    target.reboot(timeout=600)

    # ════ 3. First enforcing boot — /var sealed to the signed policy ══
    wait_multi_user("boot2 (enforcing seal)")
    assert efivar_byte("SecureBoot") == 1, "Secure Boot should be enforcing"
    target.succeed("test ! -e /run/aos-metadata")
    # /var is now a LUKS2 device, mounted via the device-mapper node.
    # isLuks confirms LUKS; inspect the machine-readable metadata because
    # the human dump's verbose TPM2 blob can exceed the agent capture limit.
    target.succeed(f"{CS} isLuks {VARDEV}")
    legacy_metadata = json.loads(target.succeed(
        f"{CS} luksDump --dump-json-metadata {VARDEV}"
    ))
    legacy_tpm_tokens = [
        token for token in legacy_metadata["tokens"].values()
        if token["type"] == "systemd-tpm2"
    ]
    assert len(legacy_tpm_tokens) == 1, legacy_tpm_tokens
    assert sorted(legacy_tpm_tokens[0]["tpm2-pcrs"]) == [7], legacy_tpm_tokens
    legacy_recovery_tokens = [
        token for token in legacy_metadata["tokens"].values()
        if token["type"] == "systemd-recovery"
    ]
    assert len(legacy_recovery_tokens) == 1, legacy_recovery_tokens
    recovery_key_encoded = base64.b64encode(
        target.succeed("cat /run/aos-var-recovery.key").encode()
    ).decode()
    recovery_key = base64.b64decode(recovery_key_encoded).decode().strip()

    # systemd-boot extends PCR 12 for its entry selection even when the UKI's
    # signed embedded command line remains authoritative. Retain the achieved
    # clean value and require every later clean boot to reproduce it exactly.
    clean_pcr12 = read_pcr12()
    assert clean_pcr12 != "0" * 64, (
        "clean boot did not record its boot-loader selection in PCR 12"
    )
    migration_evidence = "/var/lib/aos/security/var-policy-migration.json"
    target.fail(f"""
        AOS_VAR_POLICY_MIGRATE_STOP_AFTER_VERIFY=1 {VAR_POLICY_MIGRATE} \
          {VARDEV} \
          /run/aos-var-recovery.key \
          /etc/aos/pcr-sign.pem \
          /run/systemd/tpm2-pcr-signature.json \
          {migration_evidence}
    """, timeout=180)
    interrupted_evidence = json.loads(target.succeed(f"cat {migration_evidence}"))
    assert interrupted_evidence["state"] == "verified", interrupted_evidence
    interrupted_metadata = json.loads(target.succeed(
        f"{CS} luksDump --dump-json-metadata {VARDEV}"
    ))
    assert len([
        token for token in interrupted_metadata["tokens"].values()
        if token["type"] == "systemd-tpm2"
    ]) == 2, interrupted_metadata
    target.succeed(
        f"{CS} open --test-passphrase "
        f"--key-slot {interrupted_evidence['recovery_keyslot']} "
        f"--key-file /run/aos-var-recovery.key {VARDEV}"
    )
    target.succeed(f"""
        {VAR_POLICY_MIGRATE} \
          {VARDEV} \
          /run/aos-var-recovery.key \
          /etc/aos/pcr-sign.pem \
          /run/systemd/tpm2-pcr-signature.json \
          {migration_evidence}
    """, timeout=180)
    migrated_metadata = json.loads(target.succeed(
        f"{CS} luksDump --dump-json-metadata {VARDEV}"
    ))
    migrated_tpm_tokens = [
        token for token in migrated_metadata["tokens"].values()
        if token["type"] == "systemd-tpm2"
    ]
    assert len(migrated_tpm_tokens) == 1, migrated_tpm_tokens
    migrated_token = migrated_tpm_tokens[0]
    assert sorted(migrated_token["tpm2-pcrs"]) == [7, 12], migrated_token
    assert sorted(migrated_token["tpm2_pubkey_pcrs"]) == [11], migrated_token
    assert migrated_token["tpm2-pcr-bank"] == "sha256", migrated_token
    expected_pubkey = base64.b64encode(
        target.succeed("cat /etc/aos/pcr-sign.pem").encode()
    ).decode()
    assert migrated_token["tpm2_pubkey"] == expected_pubkey, migrated_token
    evidence = json.loads(target.succeed(f"cat {migration_evidence}"))
    assert evidence["schema"] == "aos.var-tpm-policy-migration/v1", evidence
    assert evidence["state"] == "complete", evidence
    assert evidence["pinned_pcrs"] == [7, 12], evidence
    assert evidence["recovery_authorized"] is True, evidence
    assert read_pcr12() == clean_pcr12, "migration changed the live PCR-12 state"

    evidence_digest = target.succeed(
        f"sha256sum {migration_evidence} | cut -d' ' -f1"
    ).strip()
    metadata_digest = hashlib.sha256(json.dumps(
        migrated_metadata, sort_keys=True, separators=(",", ":")
    ).encode()).hexdigest()
    invalid_evidence_mutations = [
        ".planned_old_tpm_keyslots = [-1]",
        ".old_token_ids = [0.5]",
        '.verified_tpm_token_id = "0"',
        '.verified_tpm_keyslot = "0"',
    ]
    for mutation in invalid_evidence_mutations:
        target.succeed(f"cp {migration_evidence} /run/var-policy-migration.valid.json")
        target.succeed(f"""
            {JQ} '{mutation}' {migration_evidence} \
              > /run/var-policy-migration.invalid.json
            mv /run/var-policy-migration.invalid.json {migration_evidence}
        """)
        target.fail(f"""
            {VAR_POLICY_MIGRATE} \
              {VARDEV} \
              /run/aos-var-recovery.key \
              /etc/aos/pcr-sign.pem \
              /run/systemd/tpm2-pcr-signature.json \
              {migration_evidence}
        """, timeout=180)
        target.succeed(f"mv /run/var-policy-migration.valid.json {migration_evidence}")
    target.succeed(f"""
        {VAR_POLICY_MIGRATE} \
          {VARDEV} \
          /run/aos-var-recovery.key \
          /etc/aos/pcr-sign.pem \
          /run/systemd/tpm2-pcr-signature.json \
          {migration_evidence}
    """, timeout=180)
    assert target.succeed(
        f"sha256sum {migration_evidence} | cut -d' ' -f1"
    ).strip() == evidence_digest, "completed migration evidence was rewritten"
    rerun_metadata = json.loads(target.succeed(
        f"{CS} luksDump --dump-json-metadata {VARDEV}"
    ))
    assert hashlib.sha256(json.dumps(
        rerun_metadata, sort_keys=True, separators=(",", ":")
    ).encode()).hexdigest() == metadata_digest, "idempotent rerun changed LUKS metadata"

    dump = target.succeed(f"{CS} luksDump {VARDEV}")
    sealed_luks_digest = hashlib.sha256(dump.encode()).hexdigest()
    src = var_source()
    assert src == "/dev/mapper/var", f"/var not on the LUKS mapper: {src!r}"

    # The same enforcing boot sealed the data mirror: LUKS2 on the array,
    # tagged so a plan-less boot can still recognise it, its own recovery
    # key off the volume, and the filesystem mounted by label.
    target.succeed(f"{CS} isLuks /dev/md/sealed")
    sealed_export = target.succeed(
        f"{UTIL_LINUX}/sbin/blkid -c /dev/null -p -o export /dev/md/sealed"
    )
    assert "LABEL=sealed" in sealed_export, sealed_export
    assert "SUBSYSTEM=aos-volume" in sealed_export, sealed_export
    sealed_metadata = json.loads(target.succeed(
        f"{CS} luksDump --dump-json-metadata /dev/md/sealed"
    ))
    assert [
        token["type"] for token in sealed_metadata["tokens"].values()
    ].count("systemd-tpm2") == 1, sealed_metadata["tokens"]
    target.succeed("test -s /run/aos-volume-recovery/sealed.key")
    assert mount_source("/srv/sealed") == "/dev/mapper/sealed", (
        "sealed data volume not mounted from its mapper"
    )
    target.succeed("echo sealed-probe > /srv/sealed/probe && sync")

    # The home volume sealed in the same pass; /home is bound over it and
    # the declared account's home was created on the sealed filesystem.
    target.succeed(f"{CS} isLuks /dev/disk/by-partlabel/home")
    target.succeed("test -s /run/aos-volume-recovery/home.key")
    assert mount_source("/var/home") == "/dev/mapper/home", (
        "sealed home volume not mounted from its mapper"
    )
    assert " /home " in target.succeed("cat /proc/mounts"), "/home is not bound"
    home_owner = target.succeed("stat -c '%U:%G %a' /home/alice").strip()
    assert home_owner == "alice:alice 700", home_owner
    target.succeed(
        "systemd-run --wait --quiet --uid=alice --gid=alice "
        "bash -c 'echo home-probe > \"$HOME/probe\"' && sync"
    )
    target.succeed("test \"$(cat /var/home/alice/probe)\" = home-probe")
    seal_log = target.succeed(
        "journalctl -b -k --no-pager 2>&1"
    )
    assert "isLuks=N" in seal_log, seal_log
    assert "unlocking var from" not in seal_log, seal_log
    assert_recurrent_substrate("boot2")

    root_hash, root_data, root_hash_device, expected_pcr11 = assert_verified_root()
    assert_generation_attestation(root_hash, expected_pcr11)

    # A guard-valid boot can still acquire a different PCR-12 state. The
    # TPM policy itself must deny the exact TPM token while the retained,
    # exact recovery keyslot remains usable.
    target.succeed(f"{TPM2_PCREXTEND} 12:sha256={'a5' * 32}")
    assert read_pcr12() != clean_pcr12
    # A quote over the original PCR selection must fail against a fresh
    # PCR payload after the deliberate PCR-12 extension.
    current_generation = target.succeed(
        "readlink -f /var/lib/profiles/system/current"
    ).strip()
    quote_dir = f"{current_generation}/gen-attestation-quote"
    retained_record = json.loads(target.succeed(
        f"cat {current_generation}/gen-attestation.json"
    ))
    retained_quote = json.loads(bytes.fromhex(retained_record["quote"]).decode())
    retained_nonce = retained_quote["nonce"]
    target.succeed(f"{TPM2_PCRREAD} -o /tmp/changed-pcrs sha256:7,11,12,15")
    target.fail(f"""
        {TPM2_CHECKQUOTE} -u {quote_dir}/ak.pub -m {quote_dir}/quote.msg \
          -s {quote_dir}/quote.sig -f /tmp/changed-pcrs \
          -l sha256:7,11,12,15 -g sha256 -q {retained_nonce}
    """)
    target.fail(
        f"{CS} open --test-passphrase --token-only "
        f"--token-id {evidence['verified_tpm_token_id']} "
        f"--external-tokens-path {SYSTEMD}/lib/cryptsetup {VARDEV}"
    )
    target.succeed(
        f"{CS} open --test-passphrase "
        f"--key-slot {evidence['recovery_keyslot']} "
        f"--key-file /run/aos-var-recovery.key {VARDEV}"
    )

    # ════ 4. Reboot — /var must unlock UNATTENDED via the TPM2 token ══
    target.reboot(timeout=600)
    wait_multi_user("boot3 (unattended unlock)")
    assert efivar_byte("SecureBoot") == 1
    assert read_pcr12() == clean_pcr12, "clean reboot changed pinned PCR 12"
    src = var_source()
    assert src == "/dev/mapper/var", (
        f"/var did not unlock via TPM2 on reboot (source {src!r})"
    )
    dump = target.succeed(f"{CS} luksDump {VARDEV}")
    assert "systemd-tpm2" in dump, "TPM2 token vanished across reboot"
    assert hashlib.sha256(dump.encode()).hexdigest() == sealed_luks_digest, (
        "LUKS metadata changed on the steady-state unlock boot; formatting or "
        "enrollment must run only when state is absent"
    )
    unlock_log = target.succeed(
        "journalctl -b -k --no-pager 2>&1"
    )
    assert "isLuks=Y" in unlock_log, unlock_log
    assert "unlocking var from /dev/disk/by-partlabel/var via TPM2" in unlock_log, unlock_log
    assert "isLuks=N" not in unlock_log, unlock_log
    assert_recurrent_substrate("boot3")
    # The unlock above proves the signed policy extracted and compared in
    # assert_verified_root() was accepted by the TPM across a fresh boot.
    assert_verified_root()
    assert_tamper_rejected(root_hash, root_data, root_hash_device)
    print("=== /var unsealed UNATTENDED via TPM2 across reboot ===")

    # The data mirror unlocked unattended in the same pass and kept its
    # contents.
    assert mount_source("/srv/sealed") == "/dev/mapper/sealed", (
        "sealed data volume did not unlock via TPM2 on reboot"
    )
    target.succeed("test \"$(cat /srv/sealed/probe)\" = sealed-probe")
    assert "unlocking sealed from /dev/md/sealed via TPM2" in unlock_log, unlock_log

    # So did the home volume, and the account's home came back with it.
    assert mount_source("/var/home") == "/dev/mapper/home", (
        "sealed home volume did not unlock via TPM2 on reboot"
    )
    assert "unlocking home from /dev/disk/by-partlabel/home via TPM2" in unlock_log, unlock_log
    target.succeed("test \"$(cat /home/alice/probe)\" = home-probe")

    return {
        "clean_pcr12": clean_pcr12,
        "evidence": evidence,
        "recovery_key": recovery_key,
        "recovery_key_encoded": recovery_key_encoded,
        "root_hash": root_hash,
    }
