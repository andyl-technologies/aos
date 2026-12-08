"""Measured/verified boot and TPM-sealed /var fleet test script."""

import base64
import hashlib
import importlib.util
import json
import re
import shlex

_lib_spec = importlib.util.spec_from_file_location("measured_boot_lib", MEASURED_BOOT_LIB)
_lib = importlib.util.module_from_spec(_lib_spec)
_lib_spec.loader.exec_module(_lib)

MeasuredBootContext = _lib.MeasuredBootContext
VARDEV = _lib.VARDEV
assert_external_cmdline_absent = _lib.assert_external_cmdline_absent


def phase_first_boot_and_sealing(ctx):
    """Phases 1-4: Setup Mode first boot, SB enrollment, /var TPM2 sealing & migration, unattended reboot."""
    target = ctx.target
    CS = ctx.CS
    JQ = ctx.JQ
    APM = ctx.APM
    VAR_POLICY_MIGRATE = ctx.VAR_POLICY_MIGRATE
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


def phase_slot_b_and_addons(ctx, state):
    """Phases 5-6: A/B slot switching, counted-candidate PCR-12 checks, and external cmdline/addon isolation."""
    target = ctx.target
    CS = ctx.CS
    JQ = ctx.JQ
    MEASURE = ctx.MEASURE
    APM = ctx.APM
    TPM2_PCREXTEND = ctx.TPM2_PCREXTEND
    MOUNT = ctx.MOUNT
    UMOUNT = ctx.UMOUNT
    BOOTCTL = ctx.BOOTCTL
    COREUTILS = ctx.COREUTILS
    UTIL_LINUX = ctx.UTIL_LINUX
    SYSTEMD = ctx.SYSTEMD
    wait_multi_user = ctx.wait_multi_user
    var_source = ctx.var_source
    read_pcr12 = ctx.read_pcr12
    serial_offset = ctx.serial_offset
    wait_serial = ctx.wait_serial
    serial_since = ctx.serial_since

    clean_pcr12 = state["clean_pcr12"]
    evidence = state["evidence"]
    recovery_key_encoded = state["recovery_key_encoded"]
    root_hash = state["root_hash"]

    # ════ 5. A/B and counted-candidate PCR-12 qualification ════════
    # Populate the initially empty B data/hash partitions from the verified
    # A bytes, then boot the independently measured slot-B UKI under a
    # counted filename. This isolates the boot-entry lifecycle from payload
    # differences: every supported clean transition must leave PCR 12 at its
    # reset value while PCR 11 selects the slot-specific signed policy. The
    # temporary generation also records recovery B exactly as a production
    # slot-B generation would; initrd seeding rejects cross-slot recovery
    # metadata before switch-root.
    candidate_name = "aos-qualify-slot-b+3.efi"
    stable_name = "aos-qualify-slot-b.efi"
    image_state_a_text = target.succeed("cat /var/lib/profiles/image/state.json")
    image_state_a = json.loads(image_state_a_text)
    running_a = image_state_a["running"]
    generation_a = next(
        generation for generation in image_state_a["generations"]
        if generation["number"] == running_a
    )
    stable_a_name = re.sub(
        r"\+[0-9]+(?:-[0-9]+)?(?=\.efi$)",
        "",
        generation_a["uki_path"].split("/")[-1],
    )
    image_state_a_encoded = base64.b64encode(image_state_a_text.encode()).decode()
    target.succeed(f"""
        dd if=/dev/disk/by-partlabel/root-a of=/dev/disk/by-partlabel/root-b bs=4M conv=fsync status=none
        dd if=/dev/disk/by-partlabel/root-a-hash of=/dev/disk/by-partlabel/root-b-hash bs=4M conv=fsync status=none
        mkdir -p /run/aos-uki-b-media
        {MOUNT} -t ext4 -o ro /dev/disk/by-label/aos-uki-b /run/aos-uki-b-media
        {MOUNT} -o remount,rw /boot
        cp /run/aos-uki-b-media/uki-b.efi /boot/EFI/Linux/{candidate_name}
        recovery_b_digest=$({COREUTILS}/bin/sha256sum \
          /boot/EFI/AOS/recovery-b.efi | {COREUTILS}/bin/cut -d' ' -f1)
        recovery_b_size=$({COREUTILS}/bin/stat -c %s \
          /boot/EFI/AOS/recovery-b.efi)
        {JQ} --arg candidate "EFI/Linux/{candidate_name}" \
          --arg recovery_digest "$recovery_b_digest" \
          --argjson recovery_size "$recovery_b_size" '
          .running as $running
          | (.generations[] | select(.number == $running)) |=
              (.uki_source_path = (.uki_source_path // .uki_path)
               | .uki_path = $candidate
               | .slot = "B"
               | .recovery.copy = "B"
               | .recovery.uki_path = "EFI/AOS/recovery-b.efi"
               | .recovery.entry_path = "loader/entries/recovery-b.conf"
               | .recovery.source_path = "recovery-b.efi"
               | .recovery.sha256 = $recovery_digest
               | .recovery.byte_size = $recovery_size
               | del(.initrd_pcr11, .expected_pcr11))
          | .default = $running
          | .pending = null
        ' /var/lib/profiles/image/state.json > /var/lib/profiles/image/.state.json.qualify-b
        mv /var/lib/profiles/image/.state.json.qualify-b /var/lib/profiles/image/state.json
        sync /var/lib/profiles/image
        {BOOTCTL} set-oneshot {stable_name}
        {MOUNT} -o remount,ro /boot
        {UMOUNT} /run/aos-uki-b-media
    """, timeout=300)
    target.reboot(timeout=600)
    wait_multi_user("boot4 (counted slot-B candidate)")
    assert read_pcr12() == clean_pcr12, "counted slot-B boot changed PCR 12"
    assert "/dev/disk/by-partlabel/root-b" in target.succeed("cat /proc/cmdline")
    assert var_source() == "/dev/mapper/var"
    target.succeed("test -e /boot/EFI/Linux/aos-qualify-slot-b+2-1.efi")
    image_state_b = json.loads(target.succeed("cat /var/lib/profiles/image/state.json"))
    generation_b = next(
        generation for generation in image_state_b["generations"]
        if generation["number"] == image_state_b["running"]
    )
    assert generation_b["slot"] == "B"
    assert generation_b["uki_path"] == f"EFI/Linux/{candidate_name}"
    assert generation_b["uki_source_path"] == (
        generation_a.get("uki_source_path") or generation_a["uki_path"]
    )
    assert re.fullmatch(r"[0-9a-f]{64}", generation_b["initrd_pcr11"])
    target.fail("journalctl -b -u aos-seed-profiles.service --no-pager | grep -F 'Failed'")

    target.succeed(f"""
        {MOUNT} -o remount,rw /boot
        {SYSTEMD}/lib/systemd/systemd-bless-boot --path=/boot good
        {BOOTCTL} set-default {stable_name}
        test -e /boot/EFI/Linux/{stable_name}
        {MOUNT} -o remount,ro /boot
    """)
    assert read_pcr12() == clean_pcr12, "committing candidate changed PCR 12"

    target.reboot(timeout=600)
    wait_multi_user("boot5 (committed slot-B candidate)")
    assert read_pcr12() == clean_pcr12, "committed slot-B boot changed PCR 12"
    assert "/dev/disk/by-partlabel/root-b" in target.succeed("cat /proc/cmdline")
    assert var_source() == "/dev/mapper/var"

    target.reboot(timeout=600)
    wait_multi_user("boot6 (normal reboot after commit)")
    assert read_pcr12() == clean_pcr12, "post-commit reboot changed PCR 12"
    assert "/dev/disk/by-partlabel/root-b" in target.succeed("cat /proc/cmdline")
    assert var_source() == "/dev/mapper/var"

    # This is deliberately a bootloader/PCR qualification using identical
    # immutable payload bytes, not an APM image-generation transition.
    # Restore the exact coherent AOS image index and durable A entry before
    # later tests exercise the production evaluation/commit services.
    target.succeed(f"""
        printf '%s' {image_state_a_encoded} | base64 -d > /var/lib/profiles/image/.state.json.qualify-a
        mv /var/lib/profiles/image/.state.json.qualify-a /var/lib/profiles/image/state.json
        sync /var/lib/profiles/image
        {MOUNT} -o remount,rw /boot
        {BOOTCTL} set-default {stable_a_name}
        {MOUNT} -o remount,ro /boot
    """)
    target.reboot(timeout=600)
    wait_multi_user("boot7 (coherent slot-A state restored)")
    assert read_pcr12() == clean_pcr12
    assert "/dev/disk/by-partlabel/root-a" in target.succeed("cat /proc/cmdline")
    assert var_source() == "/dev/mapper/var"
    assert json.loads(target.succeed("cat /var/lib/profiles/image/state.json")) == image_state_a

    # ════ 6. External command-line transports cannot override UKIs ════
    # Under enforcing Secure Boot, systemd-boot measures Type #1 entry
    # options into PCR 12 and the stub then discards them when an embedded
    # .cmdline exists. The signed command line remains authoritative while
    # the changed PCR denies unattended /var unlock.
    target.succeed(f"""
        {MOUNT} -o remount,rw /boot
        printf '%s\n' \
          'title AOS EFI LoadOptions rejection test' \
          'efi /EFI/Linux/{stable_a_name}' \
          'options rdinit=/bin/sh' \
          > /boot/loader/entries/aos-load-options-test.conf
        {BOOTCTL} set-oneshot aos-load-options-test.conf
        sync /boot
        {MOUNT} -o remount,ro /boot
    """)
    transcript = target.relaunch_with_smbios_oem_strings(
        [], expect_agent=False, settle=45
    )
    assert_external_cmdline_absent(transcript, "rdinit=/bin/sh")
    assert "aos-var-crypt: TPM2 unlock of var failed" in transcript, transcript[-12000:]
    assert "AOS recovery>" not in transcript, transcript[-12000:]

    target.relaunch_with_smbios_oem_strings([], timeout=600)
    wait_multi_user("clean recovery after EFI LoadOptions rejection")
    assert read_pcr12() == clean_pcr12
    assert var_source() == "/dev/mapper/var"
    target.succeed(f"""
        {MOUNT} -o remount,rw /boot
        rm -f /boot/loader/entries/aos-load-options-test.conf
        {MOUNT} -o remount,ro /boot
    """)

    # A db-signed addon is accepted and measured into PCR 12, but its
    # command-line fragment is discarded. The changed PCR denies unattended
    # /var unlock, proving measurement happened even though rdinit did not.
    target.succeed(f"""
        set -eu
        mkdir -p /run/aos-uki-b-media
        {MOUNT} -t ext4 -o ro /dev/disk/by-label/aos-uki-b /run/aos-uki-b-media
        {MOUNT} -o remount,rw /boot
        cp /boot/EFI/Linux/{stable_a_name} /boot/EFI/Linux/aos-signed-addon-test.efi
        mkdir -p /boot/EFI/Linux/aos-signed-addon-test.efi.extra.d
        cp /run/aos-uki-b-media/signed.addon.efi \
          /boot/EFI/Linux/aos-signed-addon-test.efi.extra.d/injected.addon.efi
        {BOOTCTL} set-oneshot aos-signed-addon-test.efi
        sync /boot
        {MOUNT} -o remount,ro /boot
        {UMOUNT} /run/aos-uki-b-media
    """)
    transcript = target.relaunch_with_smbios_oem_strings(
        [], expect_agent=False, settle=45
    )
    assert "Ignoring externally supplied command line because the UKI embeds one." in transcript, transcript[-12000:]
    assert_external_cmdline_absent(transcript, "rdinit=/bin/sh")
    assert "aos-var-crypt: TPM2 unlock of var failed" in transcript, transcript[-12000:]
    assert "AOS recovery>" not in transcript, transcript[-12000:]

    target.relaunch_with_smbios_oem_strings([], timeout=600)
    wait_multi_user("clean recovery after signed addon")
    assert read_pcr12() == clean_pcr12
    assert var_source() == "/dev/mapper/var"
    target.succeed(f"""
        {MOUNT} -o remount,rw /boot
        rm -rf /boot/EFI/Linux/aos-signed-addon-test.efi.extra.d
        rm -f /boot/EFI/Linux/aos-signed-addon-test.efi
        {MOUNT} -o remount,ro /boot
    """)

    # An unsigned addon is rejected by the Secure Boot image loader before
    # its .cmdline is measured. The copied UKI still boots with clean PCR 12.
    target.succeed(f"""
        set -eu
        mkdir -p /run/aos-uki-b-media
        {MOUNT} -t ext4 -o ro /dev/disk/by-label/aos-uki-b /run/aos-uki-b-media
        {MOUNT} -o remount,rw /boot
        cp /boot/EFI/Linux/{stable_a_name} /boot/EFI/Linux/aos-unsigned-addon-test.efi
        mkdir -p /boot/EFI/Linux/aos-unsigned-addon-test.efi.extra.d
        cp /run/aos-uki-b-media/unsigned.addon.efi \
          /boot/EFI/Linux/aos-unsigned-addon-test.efi.extra.d/injected.addon.efi
        {BOOTCTL} set-oneshot aos-unsigned-addon-test.efi
        sync /boot
        {MOUNT} -o remount,ro /boot
        {UMOUNT} /run/aos-uki-b-media
    """)
    offset = serial_offset()
    target.relaunch_with_smbios_oem_strings([], timeout=600)
    wait_multi_user("unsigned addon rejection")
    transcript = serial_since(offset)
    assert "injected.addon.efi" in transcript and "ignoring" in transcript, transcript[-12000:]
    assert_external_cmdline_absent(transcript, "rdinit=/bin/sh")
    assert read_pcr12() == clean_pcr12
    assert var_source() == "/dev/mapper/var"
    target.succeed(f"""
        {MOUNT} -o remount,rw /boot
        rm -rf /boot/EFI/Linux/aos-unsigned-addon-test.efi.extra.d
        rm -f /boot/EFI/Linux/aos-unsigned-addon-test.efi
        {MOUNT} -o remount,ro /boot
    """)

    # Recovery has no TPM-authorized degraded mode to preserve. After
    # measuring an external fragment, the stub refuses the launch rather
    # than entering even the bounded recovery console.
    target.succeed(f"""
        {BOOTCTL} set-oneshot recovery-a.conf
        sync
    """)
    transcript = target.relaunch_with_smbios_oem_strings(
        ["io.systemd.stub.kernel-cmdline-extra=rdinit=/bin/sh"],
        expect_agent=False,
        settle=45,
    )
    assert "Ignoring externally supplied command line because the UKI embeds one." in transcript, transcript[-12000:]
    assert "Refusing recovery boot with an external command line." in transcript, transcript[-12000:]
    assert "Linux version" not in transcript, transcript[-12000:]
    assert "AOS recovery>" not in transcript, transcript[-12000:]
    assert "aos-var-crypt: unlocking var from" not in transcript, transcript[-12000:]

    target.relaunch_with_smbios_oem_strings([], timeout=600)
    wait_multi_user("normal boot after refused recovery SMBIOS launch")
    assert read_pcr12() == clean_pcr12

    # SMBIOS Type-11 fragments are accepted and measured before being
    # discarded, so every case must deny the PCR-12-bound TPM token.
    appended_inputs = [
        "SYSTEMD_SULOGIN_FORCE=1",
        "rdinit=/bin/sh",
        f"roothash={root_hash}",
        "rd.systemd.unit=emergency.target",
    ]
    for appended in appended_inputs:
        transcript = target.relaunch_with_smbios_oem_strings(
            [f"io.systemd.stub.kernel-cmdline-extra={appended}"],
            expect_agent=False,
            settle=45,
        )
        assert (
            "Ignoring externally supplied command line because the UKI embeds one."
            in transcript
        ), transcript
        if appended.startswith("roothash="):
            kernel_cmdlines = [
                line.split("Command line:", 1)[1].strip()
                for line in transcript.splitlines()
                if "Command line:" in line
            ]
            assert kernel_cmdlines, transcript
            effective_cmdline = kernel_cmdlines[-1].split()
            assert effective_cmdline.count(appended) == 1, effective_cmdline
        else:
            assert_external_cmdline_absent(transcript, appended)
        assert "aos-var-crypt: TPM2 unlock of var failed" in transcript, transcript
        assert "AOS recovery>" not in transcript, transcript

        target.relaunch_with_smbios_oem_strings([], timeout=600)
        wait_multi_user(f"clean recovery after appended input {appended}")
        assert read_pcr12() == clean_pcr12
        assert var_source() == "/dev/mapper/var"
        target.succeed(f"""
            printf '%s' {recovery_key_encoded} | base64 -d > /run/aos-var-recovery.key
            chmod 0600 /run/aos-var-recovery.key
            {CS} open --test-passphrase \
              --key-slot {evidence['recovery_keyslot']} \
              --key-file /run/aos-var-recovery.key {VARDEV}
        """)


    state["stable_a_name"] = stable_a_name
    return state


def phase_recovery_and_fail_closed(ctx, state):
    """Phases 7-9: Paired recovery UKIs, corrupt-root fallback, and failed-ready-phase fault injection."""
    target = ctx.target
    CS = ctx.CS
    JQ = ctx.JQ
    MOUNT = ctx.MOUNT
    UMOUNT = ctx.UMOUNT
    BOOTCTL = ctx.BOOTCTL
    COREUTILS = ctx.COREUTILS
    UTIL_LINUX = ctx.UTIL_LINUX
    SYSTEMD = ctx.SYSTEMD
    wait_multi_user = ctx.wait_multi_user
    var_source = ctx.var_source
    mount_source = ctx.mount_source
    serial_offset = ctx.serial_offset
    wait_serial = ctx.wait_serial
    reboot_recovery_console = ctx.reboot_recovery_console

    recovery_key = state["recovery_key"]
    stable_a_name = state["stable_a_name"]

    # ════ 7. Paired recovery UKIs boot without normal storage ═════
    recovery_state = target.succeed(
        "base64 -w0 /var/lib/profiles/image/state.json"
    ).strip()

    # The bounded console rejects a wrong key, accepts the per-machine key,
    # contains a maintenance shell, and closes both /var and its mapper on
    # shell exit. Exercise a valid authenticated restore while recovery A is
    # running; it may replace only B.
    target.succeed(f"{BOOTCTL} set-oneshot recovery-a.conf && sync")
    transcript = reboot_recovery_console()
    assert "AOS signed recovery environment" in transcript, transcript[-12000:]

    offset = serial_offset()
    target.send_serial("7\n")
    wait_serial("AOS /var recovery key:", offset)
    offset = serial_offset()
    target.send_serial("definitely-wrong-recovery-key\n")
    wait_serial("persistent state remains locked", offset)

    offset = serial_offset()
    target.send_serial("7\n")
    wait_serial("AOS /var recovery key:", offset)
    offset = serial_offset()
    target.send_serial(recovery_key + "\n")
    wait_serial("persistent state authenticated and mounted at /var", offset)

    offset = serial_offset()
    target.send_serial("8\n")
    wait_serial("AOS authenticated maintenance shell", offset)
    offset = serial_offset()
    target.send_serial(
        "test -e /dev/mapper/var && while read -r device mountpoint rest; do "
        "if test \"$mountpoint\" = /var; then echo AOS_RECOVERY_SHELL_OK; break; fi; "
        "done < /proc/mounts\nexit\n"
    )
    shell_transcript = wait_serial(
        "maintenance session ended; persistent state is locked", offset
    )
    assert "AOS_RECOVERY_SHELL_OK" in shell_transcript, shell_transcript[-12000:]
    offset = serial_offset()
    target.send_serial("1\n")
    status_transcript = wait_serial("persistent-state: locked", offset)
    assert "cleanup-required-mapper-open" not in status_transcript, status_transcript[-12000:]

    offset = serial_offset()
    target.send_serial("6\n")
    wait_serial("type RESTORE SLOT B to continue:", offset, timeout=600)
    offset = serial_offset()
    target.send_serial("RESTORE SLOT B\n")
    wait_serial("AOS /var recovery key:", offset)
    offset = serial_offset()
    target.send_serial(recovery_key + "\n")
    wait_serial("slot B restored", offset, timeout=900)
    offset = serial_offset()
    target.send_serial("3\n")
    wait_serial("slot B: verified", offset, timeout=600)
    offset = serial_offset()
    target.send_serial("2\n")
    wait_serial("slot A: verified", offset, timeout=600)
    target.send_serial("p\n")
    target.relaunch_with_smbios_oem_strings([], timeout=600)
    wait_multi_user("normal boot after authenticated recovery restore")
    assert target.succeed(
        "base64 -w0 /var/lib/profiles/image/state.json"
    ).strip() == recovery_state
    assert var_source() == "/dev/mapper/var"

    # The same transport becomes malicious. Recovery must reject its changed
    # manifest before confirmation, key prompting, or any destination write.
    target.succeed(f"""
        mkdir -p /run/aos-recovery-media
        {MOUNT} -t ext4 -o rw /dev/disk/by-label/AOS-RECOVERY /run/aos-recovery-media
        printf '\n' >> /run/aos-recovery-media/aos/recovery/recovery-bundle.json
        sync /run/aos-recovery-media
        {UMOUNT} /run/aos-recovery-media
        {BOOTCTL} set-oneshot recovery-a.conf
        sync
    """)
    transcript = reboot_recovery_console()
    assert "AOS signed recovery environment" in transcript, transcript[-12000:]
    offset = serial_offset()
    target.send_serial("6\n")
    rejected = wait_serial("restore refused:", offset)
    assert "type RESTORE SLOT" not in rejected, rejected[-12000:]
    assert "AOS /var recovery key:" not in rejected, rejected[-12000:]
    target.send_serial("p\n")
    target.relaunch_with_smbios_oem_strings([], timeout=600)
    wait_multi_user("normal boot after tampered recovery bundle rejection")
    assert target.succeed(
        "base64 -w0 /var/lib/profiles/image/state.json"
    ).strip() == recovery_state
    assert var_source() == "/dev/mapper/var"

    recovery_entries = target.succeed(
        "find /boot/EFI/Linux -maxdepth 1 -type f -name '*.efi' -printf '%f\\n' | sort"
    )
    for copy in ["a", "b"]:
        target.succeed(f"{BOOTCTL} set-oneshot recovery-{copy}.conf && sync")
        transcript = reboot_recovery_console()
        assert "AOS signed recovery environment" in transcript, transcript[-12000:]
        assert "Persistent state is locked. Networking is disabled." in transcript, transcript[-12000:]
        assert "unlocking var from" not in transcript, transcript[-12000:]
        assert "Switching root" not in transcript, transcript[-12000:]
        assert "Reached target Network" not in transcript, transcript[-12000:]
        assert "Give root password for maintenance" not in transcript, transcript[-12000:]

        target.relaunch_with_smbios_oem_strings([], timeout=600)
        wait_multi_user(f"normal boot after recovery {copy.upper()}")
        assert target.succeed(
            "base64 -w0 /var/lib/profiles/image/state.json"
        ).strip() == recovery_state
        assert target.succeed(
            "find /boot/EFI/Linux -maxdepth 1 -type f -name '*.efi' -printf '%f\\n' | sort"
        ) == recovery_entries
        assert var_source() == "/dev/mapper/var"

    # A normal boot is intentionally fail-closed when its paired recovery
    # artifact cannot be authenticated. Make the untouched recovery copy the
    # fallback instead: reaching its signed copy identity proves both that
    # firmware rejected the modified PE and that the retained copy remains
    # usable. The authenticated maintenance shell then repairs only the
    # damaged recovery artifact before normal boot resumes.
    for copy in ["a", "b"]:
        retained = "b" if copy == "a" else "a"
        target.succeed(f"""
            {MOUNT} -o remount,rw /boot
            cp /boot/EFI/AOS/recovery-{copy}.efi /var/recovery-{copy}.efi.qualified
            printf X | dd of=/boot/EFI/AOS/recovery-{copy}.efi bs=1 seek=4096 conv=notrunc
            sync /boot
            {MOUNT} -o remount,ro /boot
            {BOOTCTL} set-default recovery-{retained}.conf
            {BOOTCTL} set-oneshot recovery-{copy}.conf
            sync
        """)
        transcript = reboot_recovery_console()
        assert "AOS signed recovery environment" in transcript, transcript[-12000:]

        offset = serial_offset()
        target.send_serial("1\n")
        status_transcript = wait_serial(
            f"recovery-copy: {retained.upper()}", offset
        )
        assert f"recovery-copy: {copy.upper()}" not in status_transcript

        offset = serial_offset()
        target.send_serial("7\n")
        wait_serial("AOS /var recovery key:", offset)
        offset = serial_offset()
        target.send_serial(recovery_key + "\n")
        wait_serial("persistent state authenticated and mounted at /var", offset)
        offset = serial_offset()
        target.send_serial("8\n")
        wait_serial("AOS authenticated maintenance shell", offset)
        offset = serial_offset()
        target.send_serial(f"""
            set -e
            mkdir -p /run/aos-recovery/esp
            mount -t vfat -o rw /dev/disk/by-partlabel/ESP /run/aos-recovery/esp
            cp /var/recovery-{copy}.efi.qualified /run/aos-recovery/esp/EFI/AOS/recovery-{copy}.efi
            sync
            mount -o remount,rw,nosuid,nodev,noexec /sys/firmware/efi/efivars
            bootctl --esp-path /run/aos-recovery/esp set-default {stable_a_name}
            mount -o remount,ro,nosuid,nodev,noexec /sys/firmware/efi/efivars
            umount /run/aos-recovery/esp
            echo AOS_RECOVERY_COPY_REPAIRED
            exit
        """)
        repair_transcript = wait_serial(
            "maintenance session ended; persistent state is locked", offset
        )
        assert "AOS_RECOVERY_COPY_REPAIRED" in repair_transcript, repair_transcript[-12000:]

        target.send_serial("p\n")
        target.relaunch_with_smbios_oem_strings([], timeout=600)
        wait_multi_user(f"normal boot after repairing recovery {copy.upper()}")
        assert var_source() == "/dev/mapper/var"
        target.succeed(f"rm -f /var/recovery-{copy}.efi.qualified")

    # ════ 8. A real corrupt counted root fails and falls back ════
    recovery_a_before = target.succeed(
        "sha256sum /boot/EFI/AOS/recovery-a.efi | cut -d ' ' -f1"
    ).strip()
    target.succeed(f"""
        set -eu
        mkdir -p /run/aos-uki-b-media
        {MOUNT} -t ext4 -o ro /dev/disk/by-label/aos-uki-b /run/aos-uki-b-media
        {MOUNT} -o remount,rw /boot
        cp /run/aos-uki-b-media/uki-b.efi /boot/EFI/Linux/aos-corrupt-slot-b+1.efi
        sync /boot
        {MOUNT} -o remount,ro /boot
        {UMOUNT} /run/aos-uki-b-media
        printf X | dd of=/dev/disk/by-partlabel/root-b bs=1 seek=4096 conv=notrunc
        sync /dev/disk/by-partlabel/root-b
        {BOOTCTL} set-oneshot aos-corrupt-slot-b.efi
        sync
    """)
    transcript = target.relaunch_with_smbios_oem_strings(
        [], expect_agent=False, settle=45
    )
    assert (
        "AOS root verification failure: corrupt root rejected; /var unmounted"
        in transcript
    ), transcript[-12000:]
    assert "Switching root" not in transcript, transcript[-12000:]
    assert "unlocking var from" not in transcript, transcript[-12000:]
    assert "Give root password for maintenance" not in transcript, transcript[-12000:]

    target.relaunch_with_smbios_oem_strings([], timeout=600)
    wait_multi_user("known-good slot-A fallback after corrupt slot B")
    assert "/dev/disk/by-partlabel/root-a" in target.succeed("cat /proc/cmdline")
    assert var_source() == "/dev/mapper/var"
    assert target.succeed(
        "sha256sum /boot/EFI/AOS/recovery-a.efi | cut -d ' ' -f1"
    ).strip() == recovery_a_before

    # ════ 9. Fault injection — failed ready phase must not bless ═══
    target.succeed(f"""
        set -eu
        mkdir -p /var/etc/systemd/system/systemd-pcrphase.service.d
        printf '%s\n' '[Unit]' 'FailureAction=none' \
          '[Service]' 'ExecStart=' \
          'ExecStart={COREUTILS}/bin/false' \
          > /var/etc/systemd/system/systemd-pcrphase.service.d/fail.conf
        {JQ} '.pending = .running' /var/lib/profiles/image/state.json \
          > /var/lib/profiles/image/.state.json.pcrphase-fault
        mv /var/lib/profiles/image/.state.json.pcrphase-fault \
          /var/lib/profiles/image/state.json
        sync
    """)
    target.reboot(timeout=600)
    target.wait_until_succeeds(
        "systemctl is-failed systemd-pcrphase.service", timeout=120
    )
    target.succeed(
        'test "$(systemctl show aos-activate.service -p ActiveState --value)" = inactive'
    )
    running = target.succeed(
        f"{JQ} -er '.running' /var/lib/profiles/image/state.json"
    ).strip()
    pending = target.succeed(
        f"{JQ} -er '.pending' /var/lib/profiles/image/state.json"
    ).strip()
    assert pending == running, (
        f"failed ready phase changed pending image: running={running}, pending={pending}"
    )
    target.succeed("test -e /run/aos/image-reeval-required")
    target.fail("systemctl is-active aos-image-boot-commit.service")
    print("=== failed PCR 11 ready phase left the image pending and unblessed ===")


ctx = MeasuredBootContext(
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
