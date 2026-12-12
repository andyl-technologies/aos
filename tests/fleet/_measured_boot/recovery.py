"""Phases 7-9: Paired recovery UKIs, corrupt-root fallback, and failed-ready-phase fault injection."""


def phase_recovery_and_fail_closed(ctx, state):
    """Phases 7-9: Paired recovery UKIs, corrupt-root fallback, and failed-ready-phase fault injection."""
    target = ctx.target
    JQ = ctx.JQ
    MOUNT = ctx.MOUNT
    UMOUNT = ctx.UMOUNT
    BOOTCTL = ctx.BOOTCTL
    COREUTILS = ctx.COREUTILS
    wait_multi_user = ctx.wait_multi_user
    var_source = ctx.var_source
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
