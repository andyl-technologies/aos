"""Initrd journal custody, Secure Boot enrollment, and candidate publication checks."""

from __future__ import annotations

import re
import shlex
import textwrap
from typing import Any, Callable

from _native_image_common import resolve_uki_source_path


BOOT_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"


def assert_image_identity(
    runtime: Any,
    record: dict[str, Any],
    *,
    coreutils: str,
    read_json: Callable[[str], dict[str, Any]],
) -> None:
    """Checks live boot selection against immutable retained image metadata."""
    actual = runtime.succeed(f"{coreutils}/readlink /run/current-system").strip()
    if actual != record["toplevel"]:
        raise RuntimeError("live boot differs from the retained native image")
    for name, expected in (
        ("native-executor-ref", record["native_executor_ref"]),
        ("boot-artifact-contract", record["boot_artifact_contract"]),
        ("state-version", record["state_version"]),
        ("evaluation-descriptor", record["evaluation_descriptor"]),
    ):
        actual = runtime.succeed(
            f"{coreutils}/cat {shlex.quote(record['toplevel'] + '/meta/' + name)}"
        ).strip()
        if actual != expected:
            raise RuntimeError(f"immutable native image differs at {name}")
    library = read_json(record["toplevel"] + "/meta/module-library.json")
    if library != record["module_library"]:
        raise RuntimeError("image native library identity differs")
    evidence = record["boot_provider_state"]["evidence"]
    cmdline = runtime.succeed(f"{coreutils}/cat /proc/cmdline")
    if f"systemd.verity_root_data=/dev/disk/by-partlabel/root-{evidence['slot'].lower()}" not in cmdline.split():
        raise RuntimeError("actual boot is outside the retained physical slot")


def assert_candidate_payload(
    runtime: Any,
    record: dict[str, Any],
    *,
    coreutils: str,
    sha256sum: str,
    candidate_top: str,
    candidate_executor: str,
    candidate_boot_contract: str,
    candidate_image_info: str,
    read_json: Callable[[str], dict[str, Any]],
) -> None:
    """Requires exact authenticated candidate identity and installed payload bytes."""
    if (
        record["toplevel"] != candidate_top
        or record["native_executor_ref"] != candidate_executor
        or record["boot_artifact_contract"] != candidate_boot_contract
    ):
        raise RuntimeError("physical candidate differs from its signed immutable fixture")
    evidence = record["boot_provider_state"]["evidence"]
    source = resolve_uki_source_path(evidence["uki-source-path"])
    actual = runtime.succeed(f"{sha256sum} {shlex.quote(source)}").split()[0]
    if actual != evidence["uki-sha256"].removeprefix("sha256:"):
        raise RuntimeError("installed UKI payload differs from its authenticated receipt")
    metadata = read_json(candidate_image_info)
    expected = metadata["efi"]["normal_" + evidence["slot"].lower()]["artifact"]
    if actual != expected["sha256"].removeprefix("sha256:"):
        raise RuntimeError("installed UKI differs from the independently published slot bytes")
    actual_size = int(runtime.succeed(f"{coreutils}/stat -c %s {shlex.quote(source)}").strip())
    if actual_size != expected["size_bytes"]:
        raise RuntimeError("installed UKI length differs from the published slot bytes")


def initrd_journal_snapshot(
    runtime: Any,
    *,
    coreutils: str,
    nix_bin: str,
    read_json: Callable[[str], dict[str, Any]],
) -> dict[str, Any]:
    """Captures retained authority without decoding or repairing private frames."""
    state = runtime.succeed(
        f"{coreutils}/head --bytes=4097 /run/current-system/meta/initrd-state-directory"
    )
    if (
        len(state.encode()) > 4096
        or not state.startswith("/")
        or any(part in ("", ".", "..") for part in state.split("/")[1:])
        or any(character in state for character in "\x00\n\r")
    ):
        raise RuntimeError("invalid selected initrd state directory")

    quoted_state = shlex.quote(state)
    runtime.succeed(f"test -d {quoted_state} && test ! -L {quoted_state}")

    journals = {}
    for name in ("generations.journal", "effects.journal"):
        path = state + "/" + name
        quoted = shlex.quote(path)
        runtime.succeed(f"test -f {quoted} && test ! -L {quoted}")
        size = int(runtime.succeed(f"{coreutils}/stat -c %s {quoted}").strip())
        if not 0 < size <= 134217728:
            raise RuntimeError("initrd journal exceeds its acceptance boundary")
        digest = runtime.succeed(f"{coreutils}/sha256sum {quoted}").split()[0]
        journals[name] = {"size": size, "sha256": digest}

    def entries(directory: str, pattern: str) -> list[str]:
        quoted_directory = shlex.quote(state + "/" + directory)
        runtime.succeed(f"test -d {quoted_directory} && test ! -L {quoted_directory}")
        listing = runtime.succeed(
            f"for path in {shlex.quote(state + '/' + directory)}/*; do "
            f'test -e "$path" || test -L "$path" || continue; '
            f"printf '%s\\n' \"${{path##*/}}\"; done | {coreutils}/head --bytes=1048577"
        )
        names = listing.splitlines()
        if len(listing.encode()) > 1048576 or len(names) > 4096:
            raise RuntimeError("initrd retained authority inventory exceeds its boundary")
        if not names or any(re.fullmatch(pattern, name) is None for name in names):
            raise RuntimeError("unexpected initrd retained authority entry")
        return sorted(names)

    admissions = {}
    for name in entries("admissions", r"[0-9a-f]{64}\.json"):
        path = state + "/admissions/" + name
        runtime.succeed(f"test -f {shlex.quote(path)} && test ! -L {shlex.quote(path)}")
        size = int(runtime.succeed(f"{coreutils}/stat -c %s {shlex.quote(path)}").strip())
        if not 0 < size <= 4096:
            raise RuntimeError("initrd admission metadata exceeds its acceptance boundary")
        receipt = read_json(path)
        if set(receipt) != {"path", "digest"}:
            raise RuntimeError("unexpected retained initrd admission metadata")
        digest = runtime.succeed(f"{coreutils}/sha256sum {shlex.quote(path)}").split()[0]
        admissions[name] = {"receipt": receipt, "sha256": digest}

    names = entries("roots", r"[0-9a-f]{64}")
    chunks = []
    total_bytes = 0
    for offset in range(0, len(names), 64):
        commands = []
        for name in names[offset : offset + 64]:
            path = shlex.quote(state + "/roots/" + name)
            commands.append(
                f"test -L {path} && printf '%s\\t' {name} && {coreutils}/readlink {path}"
            )
        chunk = runtime.succeed(
            "set -eu; { " + "; ".join(commands) + f"; }} | {coreutils}/head --bytes=65537"
        )
        chunk_bytes = len(chunk.encode())
        total_bytes += chunk_bytes
        if chunk_bytes > 65536 or total_bytes > 1048576:
            raise RuntimeError("initrd retention targets exceed their boundary")
        chunks.append(chunk)
    listing = "".join(chunks)
    roots = {}
    for line in listing.splitlines():
        name, root = line.split("\t", 1)
        if name not in names or name in roots:
            raise RuntimeError("initrd retention link inventory changed")
        if re.fullmatch(r"/nix/store/[0-9a-z]{32}-[^/\x00\n]+", root) is None:
            raise RuntimeError("initrd retention root is not an exact store member")
        roots[name] = root
    if set(roots) != set(names):
        raise RuntimeError("initrd retention link inventory is incomplete")
    targets = sorted(set(roots.values()))
    for offset in range(0, len(targets), 64):
        arguments = " ".join(shlex.quote(root) for root in targets[offset : offset + 64])
        runtime.succeed(f"NIX_REMOTE= {nix_bin}/nix-store --check-validity {arguments}")
    return {"state": state, "journals": journals, "admissions": admissions, "roots": roots}


def assert_initrd_journal_continuity(
    runtime: Any,
    original: dict[str, Any],
    *,
    coreutils: str,
    nix_bin: str,
    read_json: Callable[[str], dict[str, Any]],
) -> None:
    """Requires original generation history, admission metadata and custody roots."""
    current = initrd_journal_snapshot(
        runtime, coreutils=coreutils, nix_bin=nix_bin, read_json=read_json
    )
    if current["state"] != original["state"]:
        raise RuntimeError("selected initrd journal namespace changed")
    # Exact frame prefixes preserve original generation IDs without a second
    # parser for the runtime-owned journal format. New records may append.
    for name, before in original["journals"].items():
        if current["journals"][name]["size"] < before["size"]:
            raise RuntimeError("retained initrd journal was truncated")
        path = shlex.quote(current["state"] + "/" + name)
        digest = runtime.succeed(
            f"{coreutils}/head --bytes={before['size']} {path} | {coreutils}/sha256sum"
        ).split()[0]
        if digest != before["sha256"]:
            raise RuntimeError("retained initrd journal prefix changed")
    for kind in ("admissions", "roots"):
        for name, value in original[kind].items():
            if current[kind].get(name) != value:
                raise RuntimeError(f"original initrd {kind} identity disappeared or changed")


def enroll_secure_boot(
    runtime: Any,
    *,
    od: str,
    util_linux: str,
    efi_updatevar: str,
    secure_boot_keys: str,
    systemctl: str,
) -> None:
    """Enrolls explicit fixture keys and proves firmware enforcement after boot."""

    def variable(name: str) -> int:
        path = f"/sys/firmware/efi/efivars/{name}-{BOOT_GUID}"
        return int(runtime.succeed(f"{od} -An -tu1 -j4 -N1 {shlex.quote(path)}").strip())

    if variable("SetupMode") == 1:
        for name in ("db", "KEK", "PK"):
            runtime.succeed(
                f"PATH={util_linux}:$PATH {efi_updatevar} "
                f"-f {shlex.quote(secure_boot_keys + '/' + name + '.auth')} {name}"
            )
        runtime.reboot(timeout=600)
        # The initrd fallback agent answers before persistent host state is mounted.
        runtime.wait_until_succeeds(
            f"{systemctl} is-active --quiet aos-image-boot-commit.service",
            timeout=600,
        )
    if variable("SecureBoot") != 1:
        raise RuntimeError("physical fixture did not enable Secure Boot")


def publish_signed_candidate(
    runtime: Any,
    *,
    git_bin: str,
    nix_bin: str,
    apr: str,
    jq: str,
    apm: str,
    sha256sum: str,
    coreutils: str,
    candidate_top: str,
    candidate_source_drv: str,
    candidate_image: str,
    candidate_image_disk: str,
    candidate_image_info: str,
    read_json: Callable[[str], dict[str, Any]],
) -> None:
    """Publishes the exact measured candidate through a signed release registry."""
    runtime.succeed(
        textwrap.dedent(f"""
        set -eu
        export HOME=/tmp/native-image-release
        export GIT_AUTHOR_NAME=Fixture GIT_AUTHOR_EMAIL=fixture@example.test
        export GIT_COMMITTER_NAME=Fixture GIT_COMMITTER_EMAIL=fixture@example.test
        export NIX_REMOTE=""
        export NIX_CONF_DIR=/tmp/native-image-nix-conf
        export PATH={git_bin}:{nix_bin}:$PATH
        mkdir -p "$HOME" "$NIX_CONF_DIR"
        printf 'experimental-features = nix-command\\nsandbox = false\\nbuild-users-group =\\n' > "$NIX_CONF_DIR/nix.conf"
        if keygen=$({apr} --json keys generate release --registry native-image); then
            :
        else
            status=$?
            printf '%s\\n' "$keygen" >&2
            exit "$status"
        fi
        public=$(printf '%s\\n' "$keygen" | {jq} -er '.public_key')
        key=$(printf '%s\\n' "$keygen" | {jq} -er '.private_key')
        test -n "$public"
        test -s "$key"
        {apr} create native-image --trust-key "$public" --trust-key-id release --key "$key"
        registry="$HOME/.local/share/apm/registries/native-image"
        mkdir -p "$HOME/.config/apm/registries.d"
        printf '[registry]\\nname = "native-image"\\nurl = "file://%s"\\n\\n[registry.signing_keys]\\nrelease = "%s"\\n' "$registry" "$key" > "$HOME/.config/apm/registries.d/native-image.toml"
        # Publish the same source derivation that the fixture transfers.
        {apr} --json publish {shlex.quote(candidate_top)} --name aos \\
          --version 9999.0.0-image-rollback --description 'Native physical image acceptance' \\
          --license Apache-2.0 --maintainer fixture --sysroot --source-drv {shlex.quote(candidate_source_drv)} \\
          --image-payload {shlex.quote(candidate_image)} --image-disk {shlex.quote(candidate_image_disk)} \\
          --image-info {shlex.quote(candidate_image_info)} --image-format raw \\
          --image-contract-schema aos.image.metadata/v1 \\
          --no-ca --registry native-image --key-id release > /tmp/native-image-publication.json
        # Admission requires published NAR metadata even for pre-imported bytes.
        {apr} cache generate --registry native-image --output /var/lib/aos-test/native-image-cache \\
          --cache-url file:///var/lib/aos-test/native-image-cache --registry-key-id release --jobs 2
        {apr} release 1.0.0 --registry native-image --key-id release
        {apm} registry --system add "file://$registry" --name native-image --tag 1.0.0 --trust-key "$public" --no-clone
        {apm} update --system --registry native-image
    """),
        timeout=1800,
    )
    publication = read_json("/tmp/native-image-publication.json")
    images = publication["images"]
    if len(images) != 1:
        raise RuntimeError("signed publication lacks one exact physical image")
    contract = images[0]["delivery"]["artifact_contract"]
    if (
        contract["schema"] != "aos.image.metadata/v1"
        or contract["document"]["store_path"] != candidate_image_info
    ):
        raise RuntimeError("signed publication names another provider contract")
    document = contract["document"]
    actual_digest = runtime.succeed(f"{sha256sum} {shlex.quote(candidate_image_info)}").split()[0]
    actual_size = int(
        runtime.succeed(f"{coreutils}/stat -c %s {shlex.quote(candidate_image_info)}").strip()
    )
    if actual_digest != document["sha256"] or actual_size != document["byte_size"]:
        raise RuntimeError("published provider document differs from its exact authenticated bytes")
    metadata = read_json(candidate_image_info)
    if metadata["schema_version"] != contract["schema"]:
        raise RuntimeError("physical metadata differs from its declared contract")
    for slot in ("a", "b"):
        normal = metadata["efi"]["normal_" + slot]
        if not re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", normal["expected_ready_pcr11"]):
            raise RuntimeError("signed provider contract lacks both measured physical slots")
