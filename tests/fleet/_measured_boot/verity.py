"""dm-verity root, UKI PCR-11 policy, and lower-store verification helpers."""

from __future__ import annotations

import json
import re
import shlex
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from context import MeasuredBootContext


def assert_verified_root(ctx: MeasuredBootContext):
    cmdline, tokens, root_hash, data_device, hash_device = _parse_verity_cmdline(ctx)
    _verify_live_verity_mapper(ctx, root_hash, data_device, hash_device)
    calculated_ready = _verify_uki_pcr11_and_policy(ctx, cmdline, tokens)
    _verify_lower_store_artifacts(ctx)
    return root_hash, data_device, hash_device, calculated_ready


def assert_tamper_rejected(
    ctx: MeasuredBootContext, root_hash: str, data_device: str, hash_device: str
) -> None:
    # Exercise the same root hash/tree against a private copy. Altering
    # the copy avoids destabilizing the running root mapper while still
    # proving dm-verity rejects changed root bytes against the booted
    # UKI's authenticated hash.
    ctx.target.succeed(
        f"""
        set -eu
        dd if={data_device} of=/var/tmp/root-tamper.img bs=4M status=none
        dd if={hash_device} of=/var/tmp/root-tamper.verity bs=4M status=none
        {ctx.VS} verify /var/tmp/root-tamper.img /var/tmp/root-tamper.verity {root_hash}
        original=$({ctx.COREUTILS}/bin/od -An -tu1 -j1024 -N1 /var/tmp/root-tamper.img)
        set -- $original
        if [ "$1" -eq 0 ]; then changed='\\001'; else changed='\\000'; fi
        printf "$changed" | dd of=/var/tmp/root-tamper.img bs=1 seek=1024 conv=notrunc status=none
        if {ctx.VS} verify /var/tmp/root-tamper.img /var/tmp/root-tamper.verity {root_hash} \\
             > /var/tmp/tamper-verify.out 2>&1; then
          echo 'altered root data unexpectedly passed dm-verity verification' >&2
          exit 1
        fi
        rm -f /var/tmp/root-tamper.img /var/tmp/root-tamper.verity
        """,
        timeout=300,
    )


def _parse_verity_cmdline(ctx: MeasuredBootContext):
    cmdline = ctx.target.succeed("cat /proc/cmdline").strip()
    tokens = cmdline.split()
    roots = [t.split("=", 1)[1] for t in tokens if t.startswith("root=")]
    roothashes = [t.split("=", 1)[1] for t in tokens if t.startswith("roothash=")]
    data_devices = [
        t.split("=", 1)[1] for t in tokens if t.startswith("systemd.verity_root_data=")
    ]
    hash_devices = [
        t.split("=", 1)[1] for t in tokens if t.startswith("systemd.verity_root_hash=")
    ]
    assert roots == ["/dev/mapper/root"], f"unexpected root= tokens: {roots!r}"
    assert len(roothashes) == 1, f"expected one roothash=, got {roothashes!r}"
    root_hash = roothashes[0]
    assert len(root_hash) == 64 and all(c in "0123456789abcdef" for c in root_hash), (
        f"invalid sha256 roothash: {root_hash!r}"
    )
    assert len(data_devices) == 1 and len(hash_devices) == 1, (
        f"verity device hints are not unique: data={data_devices!r}, "
        f"hash={hash_devices!r}"
    )
    slot_pairs = {
        "/dev/disk/by-partlabel/root-a": "/dev/disk/by-partlabel/root-a-hash",
        "/dev/disk/by-partlabel/root-b": "/dev/disk/by-partlabel/root-b-hash",
    }
    assert data_devices[0] in slot_pairs, f"unknown root slot: {data_devices[0]!r}"
    assert hash_devices[0] == slot_pairs[data_devices[0]], (
        f"cross-slot verity devices: {data_devices[0]!r}, {hash_devices[0]!r}"
    )
    return cmdline, tokens, root_hash, data_devices[0], hash_devices[0]


def _verify_live_verity_mapper(
    ctx: MeasuredBootContext, root_hash: str, data_device: str, hash_device: str
) -> None:
    # The root mount and the named mapper must resolve to the same dm
    # device even if /proc/mounts chooses the /dev/dm-N spelling.
    root_source = ctx.mount_source("/")
    mapper = ctx.target.succeed("readlink -f /dev/mapper/root").strip()
    mounted = ctx.target.succeed(f"readlink -f {root_source}").strip()
    assert mounted == mapper, (
        f"/ is not mounted from /dev/mapper/root: {root_source!r} -> {mounted!r}, "
        f"mapper -> {mapper!r}"
    )

    status = ctx.target.succeed(f"{ctx.VS} status root")
    status_fields = {
        match.group(1).strip().lower(): match.group(2).strip()
        for line in status.splitlines()
        if (match := re.match(r"^\s*([^:]+):\s*(.*?)\s*$", line))
    }
    assert status_fields.get("type", "").lower() == "verity", (
        f"root mapper is not verity:\n{status}"
    )
    assert status_fields.get("status", "").lower() == "verified", (
        f"root mapper is not verified:\n{status}"
    )
    assert status_fields.get("root hash", "").lower() == root_hash, (
        f"live verity root hash does not match cmdline {root_hash}:\n{status}"
    )
    expected_data = ctx.target.succeed(f"readlink -f {data_device}").strip()
    expected_hash = ctx.target.succeed(f"readlink -f {hash_device}").strip()
    assert status_fields.get("data device") == expected_data, (
        f"live verity data device does not match slot: {status}"
    )
    assert status_fields.get("hash device") == expected_hash, (
        f"live verity hash device does not match slot: {status}"
    )


def _verify_uki_pcr11_and_policy(
    ctx: MeasuredBootContext, cmdline: str, tokens: list[str]
) -> str:
    # Extract the booted UKI's own cmdline. Its root hash and device
    # tuple must be the same bytes the kernel consumed; Secure Boot's
    # Authenticode signature covers this section as part of the PE.
    uki = ctx.target.succeed("""
        set -eu
        uki=__missing__
        for candidate in /boot/EFI/Linux/aos-*.efi; do
          uki="$candidate"
          break
        done
        test "$uki" != __missing__
        printf '%s' "$uki"
    """).strip()
    ctx.target.succeed(
        f"{ctx.OBJCOPY} -O binary --only-section=.cmdline {uki} /tmp/uki.cmdline"
    )
    uki_cmdline = ctx.target.succeed("tr -d '\\000' < /tmp/uki.cmdline").strip()
    assert uki_cmdline.split() == tokens, (
        f"running cmdline differs from UKI .cmdline:\nUKI={uki_cmdline!r}\nrun={cmdline!r}"
    )

    # Independently reproduce sd-stub's PCR-11 measurements from every
    # measured section of the booted UKI. The current PCR must be one of
    # the boot-phase values calculated from this exact section set. Since
    # `.cmdline` contains `roothash=`, this is the measured root binding.
    pcr_check = ctx.target.succeed(f"""
        set -eu
        work=/tmp/aos-pcr11-check
        rm -rf "$work"
        mkdir -p "$work"
        args=""
        for section in linux osrel cmdline initrd ucode splash dtb uname sbat pcrpkey; do
          {ctx.OBJCOPY} -O binary --only-section=.$section {uki} "$work/$section" 2>/dev/null || true
          if [ -s "$work/$section" ]; then
            args="$args --$section=$work/$section"
          fi
        done
        {ctx.MEASURE} calculate --bank=sha256 $args > "$work/calculated"
        {ctx.MEASURE} status --bank=sha256 > "$work/current"
        actual=""
        while IFS= read -r line; do
          case "$line" in
            11:sha256=*)
              actual=$(printf '%s' "$line" | {ctx.COREUTILS}/bin/cut -d= -f2)
              break
              ;;
          esac
        done < "$work/current"
        test -n "$actual"
        matched=false
        while IFS= read -r line; do
          case "$line" in
            11:*="$actual") matched=true; break ;;
          esac
        done < "$work/calculated"
        "$matched"
        printf '%s' "$actual"
    """).strip()
    assert len(pcr_check) == 64 and all(c in "0123456789abcdef" for c in pcr_check), (
        f"invalid achieved PCR11: {pcr_check!r}"
    )
    expected_pcr11 = (
        ctx.target.succeed(f"""
        {ctx.JQ} -er \\
          '.running as $running
           | .generations[]
           | select(.number == $running)
           | .expected_pcr11' \\
          /var/lib/profiles/image/state.json
    """)
        .strip()
        .removeprefix("sha256:")
        .lower()
    )
    calculated = ctx.target.succeed("cat /tmp/aos-pcr11-check/calculated").splitlines()
    calculated_phases = [
        line.split("=", 1)[1]
        for line in calculated
        if line.startswith("11:sha256=")
    ]
    calculated_ready = calculated_phases[-1]
    assert expected_pcr11 == calculated_ready, (
        "image index does not match the booted UKI's stable ready-phase "
        f"measurement: index={expected_pcr11!r}, "
        f"calculated={calculated_ready!r}"
    )

    # sd-stub must have materialized this UKI's signed PCR policy. A
    # semantic JSON comparison tolerates PE section padding. The later
    # unattended TPM unlock is the load-bearing validation that the TPM
    # accepted this signed policy rather than a merely present blob.
    ctx.target.succeed(f"""
        set -eu
        {ctx.OBJCOPY} -O binary --only-section=.pcrsig {uki} /tmp/uki.pcrsig.raw
        tr -d '\\000' < /tmp/uki.pcrsig.raw > /tmp/uki.pcrsig.json
        test -s /run/systemd/tpm2-pcr-signature.json
        {ctx.JQ} -e '.sha256 | type == "array" and length > 0' /tmp/uki.pcrsig.json
        {ctx.JQ} -S . /tmp/uki.pcrsig.json > /tmp/uki.pcrsig.canonical
        {ctx.JQ} -S . /run/systemd/tpm2-pcr-signature.json > /tmp/runtime.pcrsig.canonical
        {ctx.CMP} /tmp/uki.pcrsig.canonical /tmp/runtime.pcrsig.canonical
    """)
    return calculated_ready


def _verify_lower_store_artifacts(ctx: MeasuredBootContext) -> None:
    # Source evaluation and its packaged runtime must both reside on
    # the physically verified lower filesystem, independently of the
    # writable Nix overlay.
    descriptor = json.loads(
        ctx.target.succeed("cat /usr/lib/aos/host/deployment/evaluation.json")
    )
    library = descriptor["library"]
    assert library.startswith("/nix/store/"), library
    library_root = "/".join(library.split("/")[:4])
    runtime = "/".join(ctx.PACKAGE_RUNTIME.split("/")[:4])
    for label, path, required in (
        ("module-library", library_root, "default.nix"),
        ("package-runtime", runtime, "bin/aos-package-runtime"),
    ):
        lower = "/usr/lib/aos/nix/store/" + path.removeprefix("/nix/store/")
        ctx.target.succeed(f"test -e {shlex.quote(lower + '/' + required)}")
        root_dev = ctx.target.succeed("stat -c %d /").strip()
        lower_dev = ctx.target.succeed(
            f"stat -c %d {shlex.quote(lower + '/' + required)}"
        ).strip()
        assert lower_dev == root_dev, (
            f"{label} source is not on the verified root filesystem"
        )
