"""Phases 5-6: A/B slot switching, counted-candidate PCR-12 checks, and external cmdline/addon isolation."""

import base64
import json
import re

from measured_boot_lib import VARDEV, assert_external_cmdline_absent


def phase_slot_b_and_addons(ctx, state):
    """Phases 5-6: A/B slot switching, counted-candidate PCR-12 checks, and external cmdline/addon isolation."""
    target = ctx.target
    CS = ctx.CS
    JQ = ctx.JQ
    MOUNT = ctx.MOUNT
    UMOUNT = ctx.UMOUNT
    BOOTCTL = ctx.BOOTCTL
    COREUTILS = ctx.COREUTILS
    SYSTEMD = ctx.SYSTEMD
    wait_multi_user = ctx.wait_multi_user
    var_source = ctx.var_source
    read_pcr12 = ctx.read_pcr12
    serial_offset = ctx.serial_offset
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
