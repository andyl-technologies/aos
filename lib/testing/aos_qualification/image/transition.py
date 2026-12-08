"""Predecessor-to-candidate upgrade, rollback, fallback, and offline recovery checks."""

from __future__ import annotations

import re
import shlex
from typing import Any

from .env import object_with_suffix
from .vm import VirtualMachine


class TransitionMixin:
    """Exercises A/B image transitions, rollbacks, Secure Boot fallback, and recovery."""

    def exercise_transition(self) -> None:
        _, predecessor = object_with_suffix(self.predecessor_objects, "qcow2")
        recovery_media = self.build_recovery_media()
        machine = VirtualMachine(
            "transition",
            predecessor,
            self.host_config,
            self.key,
            self.counts,
            recovery_media,
            env=self.env,
        )
        self.current = machine
        recovery_key = self.enroll(machine)
        self._assert_release(machine, self.predecessor_version, "predecessor")
        machine.ssh(
            "set -eu; mkdir -p /var/lib/qualification; "
            "printf 'committed-transition-data\\n' "
            ">/var/lib/qualification/transition-state; "
            "cd /var/lib/qualification; "
            "sha256sum transition-state >transition-state.sha256; "
            "sync transition-state transition-state.sha256"
        )
        self._stage_registry(machine)

        machine.ssh(
            "set -eu; "
            "before=$(dd if=/dev/disk/by-partlabel/root-b bs=4M count=1 status=none | sha256sum); "
            "nohup bash -c 'exec apm image upgrade --yes' "
            ">/var/lib/qualification/interrupted.log 2>&1 & pid=$!; "
            "echo $pid >/var/lib/qualification/interrupted.pid; changed=0; "
            "for attempt in $(seq 1 900); do "
            "kill -0 $pid; "
            "now=$(dd if=/dev/disk/by-partlabel/root-b bs=4M count=1 status=none | sha256sum); "
            "if test \"$now\" != \"$before\"; then changed=1; break; fi; sleep 1; done; "
            "test $changed -eq 1; kill -KILL $pid; wait $pid 2>/dev/null || true",
            timeout=1200,
        )
        machine.reboot()
        interrupted = self._read_remote_json(
            machine,
            "/var/lib/profiles/image/state.json",
        )
        if (
            interrupted["running"] != interrupted["default"]
            or interrupted.get("pending") is not None
        ):
            raise RuntimeError("interrupted image staging did not recover atomically")
        self._assert_release(machine, self.predecessor_version, "predecessor")
        self._assert_transition_data(machine)

        predecessor_generation: int | None = None
        candidate_generation: int | None = None
        for _ in range(3):
            machine.ssh("apm image upgrade --yes", timeout=1800)
            staged = self._read_remote_json(machine, "/var/lib/profiles/image/state.json")
            if staged.get("pending") != staged.get("default"):
                raise RuntimeError("candidate staging did not publish one pending default")
            if predecessor_generation is None:
                predecessor_generation = staged["running"]
            elif staged["running"] != predecessor_generation:
                raise RuntimeError("repeated update did not begin from the retained predecessor")
            candidate_generation = staged["pending"]
            if (
                not isinstance(predecessor_generation, int)
                or not isinstance(candidate_generation, int)
                or predecessor_generation < 1
                or candidate_generation < 1
                or predecessor_generation == candidate_generation
            ):
                raise RuntimeError("image staging published invalid generation identities")
            candidate = next(
                row
                for row in staged["generations"]
                if row["number"] == candidate_generation
            )
            self._verify_staged_candidate(machine, candidate)
            machine.reboot()
            self._assert_release(machine, self.candidate_version, "candidate")
            committed = self._read_remote_json(machine, "/var/lib/profiles/image/state.json")
            if (
                committed["running"] != candidate_generation
                or committed["default"] != candidate_generation
                or committed.get("pending") is not None
            ):
                raise RuntimeError("candidate boot was not durably blessed")
            self._assert_transition_data(machine)
            system_state = self._read_remote_json(
                machine, "/var/lib/profiles/system/state.json"
            )
            current_system = next(
                row
                for row in system_state["generations"]
                if row["number"] == system_state["current"]
            )
            if current_system["image_gen_parent"] != candidate_generation:
                raise RuntimeError("configuration was not rebound to the running candidate")
            machine.ssh(f"apm image rollback --generation {predecessor_generation}")
            machine.reboot()
            self._assert_release(machine, self.predecessor_version, "predecessor")
            rolled_back = self._read_remote_json(
                machine, "/var/lib/profiles/image/state.json"
            )
            if (
                rolled_back["running"] != predecessor_generation
                or rolled_back["default"] != predecessor_generation
                or rolled_back.get("pending") is not None
            ):
                raise RuntimeError("explicit image rollback did not commit")
            self._assert_transition_data(machine)
            self.counts.update_rollback_cycles += 1

        machine.ssh("apm image upgrade --yes", timeout=1800)
        staged = self._read_remote_json(machine, "/var/lib/profiles/image/state.json")
        candidate_generation = staged["pending"]
        candidate = next(
            row for row in staged["generations"]
            if row["number"] == candidate_generation
        )
        self._verify_staged_candidate(machine, candidate)
        candidate_path = candidate["uki_path"]
        machine.ssh(
            "set -eu; mount -o remount,rw /boot; printf '\\000' | dd of="
            + shlex.quote("/boot/" + candidate_path)
            + " bs=1 seek=0 conv=notrunc status=none; sync /boot; mount -o remount,ro /boot"
        )
        for _ in range(4):
            machine.reboot()
        fallback = self._read_remote_json(machine, "/var/lib/profiles/image/state.json")
        if (
            fallback["running"] != predecessor_generation
            or fallback["default"] != predecessor_generation
            or fallback.get("pending") is not None
        ):
            raise RuntimeError("Secure Boot rejection did not converge to the known-good image")
        self._assert_transition_data(machine)

        mark = machine.serial_mark()
        machine.ssh("set -eu; bootctl set-oneshot recovery-a.conf; sync")
        machine.ssh("systemctl reboot", check=False)
        machine.serial_wait("AOS recovery> ", mark)
        machine.serial_send("6")
        machine.serial_wait("type RESTORE SLOT B to continue: ", mark)
        machine.serial_send("RESTORE SLOT B")
        machine.serial_wait("AOS /var recovery key:", mark)
        machine.serial_send(recovery_key)
        machine.serial_wait("slot B restored", mark, 1800)
        machine.serial_send("2")
        machine.serial_wait("slot A: verified", mark)
        machine.serial_send("4")
        machine.wait_for_ssh(720)
        self._assert_release(machine, self.predecessor_version, "predecessor")
        mark = machine.serial_mark()
        machine.ssh("set -eu; bootctl set-oneshot recovery-b.conf; sync")
        machine.ssh("systemctl reboot", check=False)
        machine.serial_wait("AOS recovery> ", mark)
        machine.serial_send("3")
        machine.serial_wait("slot B: verified", mark)
        machine.serial_send("5")
        machine.wait_for_ssh(720)
        self._assert_release(machine, self.candidate_version, "candidate")
        self._assert_transition_data(machine)

        state = self._read_remote_json(machine, "/var/lib/profiles/image/state.json")
        if state["running"] != candidate_generation:
            raise RuntimeError("offline-restored candidate did not boot")
        machine.ssh(f"apm image rollback --generation {predecessor_generation}")
        machine.reboot()
        self._stage_registry(machine)
        machine.ssh("apm image upgrade --yes", timeout=1800)
        staged = self._read_remote_json(machine, "/var/lib/profiles/image/state.json")
        final_candidate = next(
            row
            for row in staged["generations"]
            if row["number"] == staged["pending"]
        )
        self._verify_staged_candidate(machine, final_candidate)
        machine.reboot()
        self._assert_release(machine, self.candidate_version, "candidate")
        final_state = self._read_remote_json(machine, "/var/lib/profiles/image/state.json")
        final_generation = final_candidate["number"]
        if (
            final_state["running"] != final_generation
            or final_state["default"] != final_generation
            or final_state.get("pending") is not None
        ):
            raise RuntimeError("post-recovery candidate was not durably blessed")
        self._assert_transition_data(machine)

    @staticmethod
    def _verify_staged_candidate(
        machine: VirtualMachine,
        candidate: dict[str, Any],
    ) -> None:
        uki_path = candidate.get("uki_path")
        if (
            candidate.get("slot") != "B"
            or not isinstance(uki_path, str)
            or re.fullmatch(r"EFI/Linux/[A-Za-z0-9+._-]+[.]efi", uki_path) is None
        ):
            raise RuntimeError("staged candidate does not occupy canonical slot B")

        expected_roothash = candidate.get("root_verity_roothash")
        if not isinstance(expected_roothash, str) or re.fullmatch(
            r"[0-9a-f]{64}", expected_roothash
        ) is None:
            raise RuntimeError("staged candidate omits its canonical verity root")

        media = "/run/qualification-recovery/aos/recovery"
        installed_uki = "/boot/" + uki_path
        machine.ssh(
            "set -eu; "
            "mkdir -p /run/qualification-recovery; "
            "mount -t ext4 -o ro /dev/disk/by-label/AOS-RECOVERY "
            "/run/qualification-recovery; "
            f"test \"$(cat {media}/root.roothash)\" = "
            f"{shlex.quote(expected_roothash)}; "
            f"root_size=$(stat -c %s {media}/root.img); "
            f"verity_size=$(stat -c %s {media}/root.verity); "
            f"test \"$(head -c $root_size /dev/disk/by-partlabel/root-b "
            f"| sha256sum | cut -d ' ' -f1)\" = "
            f"\"$(sha256sum {media}/root.img | cut -d ' ' -f1)\"; "
            f"test \"$(head -c $verity_size "
            f"/dev/disk/by-partlabel/root-b-hash "
            f"| sha256sum | cut -d ' ' -f1)\" = "
            f"\"$(sha256sum {media}/root.verity | cut -d ' ' -f1)\"; "
            f"test \"$(sha256sum {shlex.quote(installed_uki)} "
            f"| cut -d ' ' -f1)\" = "
            f"\"$(sha256sum {media}/uki-b.efi | cut -d ' ' -f1)\"; "
            f"test \"$(sha256sum /boot/EFI/AOS/recovery-b.efi "
            f"| cut -d ' ' -f1)\" = "
            f"\"$(sha256sum {media}/recovery-b.efi | cut -d ' ' -f1)\"; "
            "umount /run/qualification-recovery",
            timeout=1200,
        )

    @staticmethod
    def _assert_transition_data(machine: VirtualMachine) -> None:
        machine.ssh(
            "set -eu; cd /var/lib/qualification; "
            "sha256sum -c transition-state.sha256; "
            "grep -Fx committed-transition-data transition-state"
        )

    @staticmethod
    def _assert_release(machine: VirtualMachine, expected: str, role: str) -> None:
        actual = machine.ssh(
            'set -eu; . /etc/os-release; printf %s "$AOS_RELEASE_ID"'
        ).strip()
        if actual != expected:
            raise RuntimeError(
                f"booted {role} identity {actual!r} differs from {expected!r}"
            )
