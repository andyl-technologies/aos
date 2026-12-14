"""Exercises authenticated physical image transitions through native user APIs.

The Nix fixture supplies immutable candidate artifacts and explicit site hooks.
This harness never edits image indices, native receipts, or activation journals.
"""

from __future__ import annotations

import json
import shlex
import textwrap
import time
from typing import Any

from _native_image_acceptance_checks import (
    BOOT_GUID,
    assert_candidate_payload,
    assert_image_identity,
    assert_initrd_journal_continuity as _assert_initrd_journal_continuity,
    enroll_secure_boot,
    initrd_journal_snapshot as _initrd_journal_snapshot,
    publish_signed_candidate,
)
from _native_image_common import (
    IMAGE_STATE,
    read_bounded_json,
    read_image_state,
    select_generation,
    write_guest_file_b64,
)


IMAGE_RECEIPT = "/var/lib/profiles/image/active-native-rollout.json"
SITE_WORKTREE = "/var/lib/aos-test/native-image-site"


def read_json(path: str) -> dict[str, Any]:
    """Reads a bounded guest document through the retained inspection toolkit."""
    return read_bounded_json(runtime, COREUTILS, path)


def image_state() -> dict[str, Any]:
    """Requires the native image index, never a synthesized physical state."""
    return read_image_state(read_json)


def generation(state: dict[str, Any], number: int) -> dict[str, Any]:
    """Selects one exact retained image generation."""
    return select_generation(state, number)


def assert_identity(record: dict[str, Any]) -> None:
    """Checks live boot selection against immutable retained image metadata."""
    assert_image_identity(runtime, record, coreutils=COREUTILS, read_json=read_json)


def initrd_journal_snapshot() -> dict[str, Any]:
    """Captures retained authority without decoding or repairing private frames."""
    return _initrd_journal_snapshot(
        runtime, coreutils=COREUTILS, nix_bin=NIX_BIN, read_json=read_json
    )


def assert_initrd_journal_continuity(original: dict[str, Any]) -> None:
    """Requires original generation history, admission metadata and custody roots."""
    _assert_initrd_journal_continuity(
        runtime, original, coreutils=COREUTILS, nix_bin=NIX_BIN, read_json=read_json
    )


def secure_boot() -> None:
    """Enrolls explicit fixture keys and proves firmware enforcement after boot."""
    enroll_secure_boot(
        runtime,
        od=OD,
        util_linux=UTIL_LINUX,
        efi_updatevar=EFI_UPDATEVAR,
        secure_boot_keys=SECURE_BOOT_KEYS,
        systemctl=SYSTEMCTL,
    )


def publish_candidate() -> None:
    """Publishes the exact measured candidate through a signed release registry."""
    publish_signed_candidate(
        runtime,
        git_bin=GIT_BIN,
        nix_bin=NIX_BIN,
        apr=APR,
        jq=JQ,
        apm=APM,
        sha256sum=SHA256SUM,
        coreutils=COREUTILS,
        candidate_top=CANDIDATE_TOP,
        candidate_source_drv=CANDIDATE_SOURCE_DRV,
        candidate_image=CANDIDATE_IMAGE,
        candidate_image_disk=CANDIDATE_IMAGE_DISK,
        candidate_image_info=CANDIDATE_IMAGE_INFO,
        read_json=read_json,
    )


def wait_for_transition(predicate: str, unit: str, timeout: float = 1800) -> None:
    """Waits for a physical transition and rejects a failed submission promptly."""
    unit_name = shlex.quote(unit + ".service")
    journalctl = shlex.quote(SYSTEMCTL.rsplit("/", 1)[0] + "/journalctl")
    # CLD_EXITED is 1; shutdown signals can precede a legitimate physical reboot.
    command = textwrap.dedent(f"""
        if {predicate}; then
            exit 0
        fi
        result=$({SYSTEMCTL} show {unit_name} --property=Result --value)
        code=$({SYSTEMCTL} show {unit_name} --property=ExecMainCode --value)
        status=$({SYSTEMCTL} show {unit_name} --property=ExecMainStatus --value)
        if test "$result" = exit-code && test "$code" = 1 && test "$status" -gt 0; then
            {{
                {SYSTEMCTL} show {unit_name} --property=ActiveState,SubState,Result,ExecMainStatus
                {journalctl} --unit={unit_name} --no-pager --lines=40
            }} 2>&1 | {COREUTILS}/head --bytes=65536
            exit 125
        fi
        exit 1
    """)
    deadline = time.monotonic() + timeout
    last_error = "transition predicate has not succeeded"

    while time.monotonic() < deadline:
        try:
            code, stdout, stderr = runtime.execute(command)
        except Exception as error:
            # The control channel can disappear during an expected reboot.
            last_error = str(error)
        else:
            if code == 125:
                diagnostic = (stdout + stderr).decode("utf-8", errors="replace")
                raise RuntimeError(f"image transition unit {unit} failed: {diagnostic}")
            if code == 0:
                return
            last_error = stderr.decode("utf-8", errors="replace")

        time.sleep(0.5)

    raise RuntimeError(f"image transition timed out after {timeout}s: {predicate}: {last_error}")


def invoke_reboot(arguments: str, label: str) -> None:
    """Runs the ordinary native CLI and requires a real subsequent boot."""
    before = runtime.succeed(f"{COREUTILS}/cat /proc/sys/kernel/random/boot_id").strip()
    runtime.succeed(
        f"{SYSTEMD_RUN} --quiet --unit={shlex.quote(label)} --property=Type=exec {APM} {arguments}"
    )
    wait_for_transition(
        f'test "$({COREUTILS}/cat /proc/sys/kernel/random/boot_id)" != {shlex.quote(before)}',
        label,
    )
    runtime.wait_until_succeeds(
        f"{SYSTEMCTL} is-active --quiet aos-image-boot-commit.service", timeout=900
    )
    runtime.wait_until_succeeds(
        f"{JQ} -e '.pending == null and .active_rollout == null' {IMAGE_STATE}", timeout=900
    )


def counted_boot_fallback(original: dict[str, Any], initrd_before: dict[str, Any]) -> None:
    """Exhausts three real candidate boots before native activation or health."""
    runtime.succeed(f"printf '%s\\n' {shlex.quote(CANDIDATE_TOP)} > /var/lib/aos-test/blocked-image-toplevel")
    runtime.succeed(
        f"{SYSTEMD_RUN} --quiet --unit=native-image-counted-failure "
        f"--property=Type=exec {APM} image upgrade --yes --drain --reboot"
    )
    boot_ids = set()
    for left, done in ((2, 1), (1, 2), (0, 3)):
        candidate_selected = f'test "$({COREUTILS}/readlink /run/current-system)" = {shlex.quote(CANDIDATE_TOP)}'
        if done == 1:
            wait_for_transition(candidate_selected, "native-image-counted-failure")
        else:
            runtime.wait_until_succeeds(candidate_selected, timeout=1800)
        runtime.wait_until_succeeds(f"{SYSTEMCTL} is-failed --quiet aos-activate.service", timeout=900)
        assert_initrd_journal_continuity(initrd_before)
        state = image_state()
        candidate = generation(state, state["pending"])
        stem = candidate["boot_provider_state"]["evidence"]["installed-entry"].rsplit("/", 1)[1].split("+", 1)[0]
        actual_entry = f"/boot/EFI/Linux/{stem}+{left}-{done}.efi"
        runtime.succeed(f"test -f {shlex.quote(actual_entry)}")
        boot_id = runtime.succeed(f"{COREUTILS}/cat /proc/sys/kernel/random/boot_id").strip()
        if boot_id in boot_ids:
            raise RuntimeError("counted failure did not perform a new physical boot")
        boot_ids.add(boot_id)
        if runtime.execute(
            f"test -f /var/lib/aos-test/health-observations && {COREUTILS}/cat /var/lib/aos-test/health-observations"
        )[0] == 0:
            observations = runtime.succeed(f"{COREUTILS}/cat /var/lib/aos-test/health-observations")
            if CANDIDATE_TOP in observations:
                raise RuntimeError("blocked candidate unexpectedly ran site health")
        runtime.reboot(timeout=600)
    runtime.wait_until_succeeds(f"{SYSTEMCTL} is-active --quiet aos-image-boot-commit.service", timeout=900)
    runtime.wait_until_succeeds(
        f"{JQ} -e '.running == {original['number']} and .pending == null "
        f'and .active_rollout == null and .last_rollout.status == "boot_failed"\' {IMAGE_STATE}',
        timeout=900,
    )
    assert_identity(original)
    assert_initrd_journal_continuity(initrd_before)
    runtime.succeed(f"{COREUTILS}/rm /var/lib/aos-test/blocked-image-toplevel")


def assert_candidate(record: dict[str, Any]) -> None:
    """Requires exact authenticated candidate identity and installed payload bytes."""
    assert_candidate_payload(
        runtime,
        record,
        coreutils=COREUTILS,
        sha256sum=SHA256SUM,
        candidate_top=CANDIDATE_TOP,
        candidate_executor=CANDIDATE_EXECUTOR,
        candidate_boot_contract=CANDIDATE_BOOT_CONTRACT,
        candidate_image_info=CANDIDATE_IMAGE_INFO,
        read_json=read_json,
    )


def retire(request: dict[str, Any]) -> None:
    """Submits explicit expired lease retirement through ordinary operator source."""
    deadline = request["retention-expires-at-millis"] // 1000 + 1
    runtime.succeed(f"{DATE} -s @{deadline}")
    source_path = "/var/lib/aos-test/native-image-retirement.nix"
    source = (
        "{ ... }: { aos.imageRollout.retiredRequests = [ (builtins.fromJSON "
        + json.dumps(json.dumps(request))
        + ") ]; }"
    )
    write_guest_file_b64(runtime, COREUTILS, source_path, source)
    runtime.succeed(
        f"{APM} config add {source_path} --name native-image-retirement.nix --worktree {SITE_WORKTREE}"
    )
    runtime.succeed(
        f"{APM} config apply --worktree {SITE_WORKTREE} --eval-root /var/lib/aos-test/native-image-retirement-eval",
        timeout=1800,
    )


def run() -> None:
    """Checks transitions after the fixture enrolls firmware and stages its inputs."""
    runtime.wait_until_succeeds(f"{SYSTEMCTL} is-active --quiet aos-image-boot-commit.service", timeout=600)
    # Fault inputs must be created after enrollment seals the persistent volume.
    runtime.succeed(f"{COREUTILS}/mkdir -p /var/lib/aos-test")
    # Retain site sources before image selections append transient intent modules.
    runtime.succeed(f"{APM} config discard --worktree {SITE_WORKTREE}", timeout=1800)
    original = generation(image_state(), image_state()["running"])
    assert_identity(original)
    publish_candidate()
    initrd_before = initrd_journal_snapshot()
    counted_boot_fallback(original, initrd_before)

    invoke_reboot("image upgrade --yes --drain --reboot", "native-image-upgrade")
    selected = image_state()
    candidate = generation(selected, selected["running"])
    assert_candidate(candidate)
    assert_identity(candidate)
    if candidate["native_executor_ref"] == original["native_executor_ref"]:
        raise RuntimeError("qualified transition did not exercise executor ownership handoff")
    before = image_state()
    runtime.succeed(f"{SYSTEMCTL} restart aos-image-boot-commit.service", timeout=300)
    if image_state() != before:
        raise RuntimeError("native boot-commit replay changed settled image authority")

    invoke_reboot(
        f"image rollback --generation {original['number']} --drain --reboot",
        "native-image-rollback",
    )
    assert_identity(generation(image_state(), image_state()["running"]))
    if image_state()["running"] != original["number"]:
        raise RuntimeError("native rollback did not restore the retained predecessor")

    runtime.succeed(
        f"printf '%s\\n' {shlex.quote(candidate['toplevel'])} > /var/lib/aos-test/unhealthy-image-toplevel; "
        f"{COREUTILS}/touch /var/lib/aos-test/rollout-health-fail"
    )
    invoke_reboot("image upgrade --yes --drain --reboot", "native-image-health-failure")
    runtime.wait_until_succeeds(
        f"{JQ} -e '.running == {original['number']} and .pending == null and .active_rollout == null' {IMAGE_STATE}",
        timeout=1800,
    )
    assert_identity(original)
    receipt = read_json(IMAGE_RECEIPT)
    retire(receipt["input"]["rollout"])
    retired = generation(image_state(), candidate["number"])
    if retired["boot_provider_state"]["evidence"].get("retired") is not True:
        raise RuntimeError("admitted expired retirement did not release the inactive slot")
    if image_state()["running"] != original["number"]:
        raise RuntimeError("retirement changed the live image")
    if (
        retired["module_library"] != candidate["module_library"]
        or retired["native_executor_ref"] != candidate["native_executor_ref"]
    ):
        raise RuntimeError("physical retirement discarded historical native identity")
