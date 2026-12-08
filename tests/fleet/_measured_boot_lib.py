"""Shared verification helpers for the measured-boot fleet test."""

import base64
from dataclasses import dataclass
import hashlib
import json
import os
import re
import shlex
import time

SB_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
VARDEV = "/dev/disk/by-partlabel/var"


@dataclass
class MeasuredBootContext:
    """Carries the target guest handle and Nix-injected tool paths."""

    target: object
    CS: str
    VS: str
    OBJCOPY: str
    JQ: str
    CMP: str
    MEASURE: str
    APM: str
    PACKAGE_RUNTIME: str
    TPM2_CHECKQUOTE: str
    TPM2_PCREXTEND: str
    TPM2_PCRREAD: str
    VAR_POLICY_MIGRATE: str
    MOUNT: str
    UMOUNT: str
    BOOTCTL: str
    COREUTILS: str
    UTIL_LINUX: str
    EFITOOLS: str
    SECURE_BOOT_TEST_KEYS: str
    SYSTEMD: str

    def read_pcr12(self) -> str:
        output = self.target.succeed(f"{self.TPM2_PCRREAD} sha256:12")
        match = re.search(r"^\s*12\s*:\s*0x([0-9A-Fa-f]+)\s*$", output, re.M)
        assert match is not None, output
        value = match.group(1).lower()
        assert len(value) == 64, output
        return value

    def serial_offset(self) -> int:
        try:
            return os.path.getsize(self.target.serial_log_path)
        except OSError:
            return 0

    def wait_serial(self, marker: str, offset: int, timeout: int = 300) -> str:
        deadline = time.monotonic() + timeout
        transcript = ""
        while time.monotonic() < deadline:
            try:
                with open(self.target.serial_log_path, "rb") as serial:
                    serial.seek(offset)
                    transcript = serial.read().decode("utf-8", errors="replace")
            except OSError:
                transcript = ""
            if marker in transcript:
                return transcript
            time.sleep(0.25)
        raise AssertionError(
            f"serial marker {marker!r} not observed:\n{transcript[-12000:]}"
        )

    def serial_since(self, offset: int) -> str:
        try:
            with open(self.target.serial_log_path, "rb") as serial:
                serial.seek(offset)
                return serial.read().decode("utf-8", errors="replace")
        except OSError:
            return ""

    def reboot_recovery_console(self) -> str:
        boundary = "AOS_TEST_RECOVERY_REBOOT_BOUNDARY"
        boundary_offset = self.serial_offset()
        self.target.succeed(f"echo {boundary} > /dev/ttyS0")
        self.wait_serial(boundary, boundary_offset)
        offset = self.serial_offset()
        self.target.execute(
            "(sleep 1; systemctl reboot) >/dev/null 2>&1 &", timeout=30
        )
        self.target.agent.close()
        transcript = self.wait_serial("AOS recovery>", offset)
        recovery_start = transcript.rfind("AOS signed recovery environment")
        assert recovery_start >= 0, transcript[-12000:]
        return transcript[recovery_start:]

    def efivar_byte(self, name: str) -> int:
        path = f"/sys/firmware/efi/efivars/{name}-{SB_GUID}"
        out = self.target.succeed(f"od -An -tu1 -j4 -N1 {path}").strip()
        return int(out)

    def var_source(self) -> str:
        # The /var mount source, read from /proc/mounts (no findmnt in
        # the agent's restricted PATH). Trailing `true` keeps the command
        # exit 0 -- the while loop otherwise returns the status of its
        # last (non-matching) iteration.
        return self.target.succeed(
            "while read -r dev mnt rest; do "
            'if [ "$mnt" = /var ]; then echo "$dev"; fi; '
            "done < /proc/mounts; true"
        ).strip()

    def assert_recurrent_substrate(self, label: str) -> None:
        # Repart convergence and stage-2 tmpfiles are lifecycle operations:
        # they run on every boot, while destructive formatting is guarded by
        # observed state inside the implementing tool/service.
        repart_log = self.target.succeed(
            "journalctl -b -u aos-repart.service --no-pager 2>&1"
        )
        assert "durable operator provisioning marker present" in repart_log, (
            f"{label}: repart did not perform its committed-layout pass:\n{repart_log}"
        )
        self.target.succeed("systemctl is-active systemd-tmpfiles-setup.service")
        entered = self.target.succeed(
            "systemctl show systemd-tmpfiles-setup.service "
            "-p ActiveEnterTimestampMonotonic --value"
        ).strip()
        assert int(entered) > 0, f"{label}: tmpfiles did not run in this boot"

    def mount_source(self, mountpoint: str) -> str:
        return self.target.succeed(
            "while read -r dev mnt rest; do "
            f'if [ "$mnt" = {mountpoint} ]; then echo "$dev"; fi; '
            "done < /proc/mounts; true"
        ).strip()

    def wait_multi_user(self, label: str) -> None:
        # The swtpm-backed enforcing/seal boot is slow (argon2 luksFormat
        # + many TPM PCR round-trips through the emulator), and 180s was
        # marginal -- multi-user occasionally landed just past it. Give it
        # the same generous budget as the harness boot timeout. The agent
        # autologins, so it stays reachable even if multi-user.target is
        # blocked; on timeout, dump what is still pending so an opaque
        # "deadline fired" becomes a named culprit.
        try:
            self.target.wait_until_succeeds(
                "systemctl is-active multi-user.target", timeout=420
            )
        except Exception:
            print(f"=== {label}: multi-user.target stalled — diagnostics ===")
            failed = self.target.succeed(
                "systemctl --failed --no-legend 2>&1 || true"
            ).strip()
            if failed:
                print("--- failed units ---")
                print(failed)
                for line in failed.splitlines():
                    fields = line.split()
                    unit = fields[1] if fields and fields[0] == "*" else fields[0]
                    print(f"--- journalctl -u {unit} -b ---")
                    print(
                        self.target.succeed(
                            f"journalctl -u {unit} -b --no-pager -n 120 2>&1 || true"
                        )
                    )
            for cmd in (
                "systemctl list-jobs --no-pager",
                "systemctl --failed --no-pager",
                "journalctl -b --no-pager | tail -n 80",
            ):
                print(f"--- {cmd} ---")
                print(self.target.succeed(f"{cmd} 2>&1 || true"))
            raise

    def assert_verified_root(self):
        cmdline, tokens, root_hash, data_device, hash_device = _parse_verity_cmdline(self)
        _verify_live_verity_mapper(self, root_hash, data_device, hash_device)
        calculated_ready = _verify_uki_pcr11_and_policy(self, cmdline, tokens)
        _verify_lower_store_artifacts(self)
        return root_hash, data_device, hash_device, calculated_ready

    def assert_tamper_rejected(self, root_hash: str, data_device: str, hash_device: str) -> None:
        # Exercise the same root hash/tree against a private copy. Altering
        # the copy avoids destabilizing the running root mapper while still
        # proving dm-verity rejects changed root bytes against the booted
        # UKI's authenticated hash.
        self.target.succeed(
            f"""
            set -eu
            dd if={data_device} of=/var/tmp/root-tamper.img bs=4M status=none
            dd if={hash_device} of=/var/tmp/root-tamper.verity bs=4M status=none
            {self.VS} verify /var/tmp/root-tamper.img /var/tmp/root-tamper.verity {root_hash}
            original=$({self.COREUTILS}/bin/od -An -tu1 -j1024 -N1 /var/tmp/root-tamper.img)
            set -- $original
            if [ "$1" -eq 0 ]; then changed='\\001'; else changed='\\000'; fi
            printf "$changed" | dd of=/var/tmp/root-tamper.img bs=1 seek=1024 conv=notrunc status=none
            if {self.VS} verify /var/tmp/root-tamper.img /var/tmp/root-tamper.verity {root_hash} \\
                 > /var/tmp/tamper-verify.out 2>&1; then
              echo 'altered root data unexpectedly passed dm-verity verification' >&2
              exit 1
            fi
            rm -f /var/tmp/root-tamper.img /var/tmp/root-tamper.verity
            """,
            timeout=300,
        )

    def assert_generation_attestation(self, root_hash: str, expected_pcr11: str) -> None:
        generation_dir, generation = _activate_attested_generation(self)
        record_path, quote_dir, record, library_root = _verify_attestation_record_fields(
            self, generation_dir, generation, root_hash, expected_pcr11
        )
        embedded, canonical_bare, record_digest, parsed_pcrs = _verify_embedded_tpm_quote(
            self, quote_dir, record, expected_pcr11
        )
        baseline_pcr15 = _replay_cel_pcr15(self, record, canonical_bare, embedded)
        _verify_public_attestation_cli(
            self,
            record,
            record_path,
            quote_dir,
            record_digest,
            library_root,
            root_hash,
            expected_pcr11,
            parsed_pcrs,
            baseline_pcr15,
        )


def assert_external_cmdline_absent(transcript: str, fragment: str) -> None:
    kernel_cmdlines = [
        line.split("Command line:", 1)[1].strip()
        for line in transcript.splitlines()
        if "Command line:" in line
    ]
    assert kernel_cmdlines, transcript[-12000:]
    effective_cmdline = kernel_cmdlines[-1].split()
    assert fragment not in effective_cmdline, effective_cmdline


def canonical_json(value) -> str:
    """Encode canonical attestation JSON independently of the AOS CLI."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        encoded = ['"']
        for char in value:
            if char == '"':
                encoded.append('\\"')
            elif char == "\\":
                encoded.append("\\\\")
            elif ord(char) < 0x20:
                encoded.append(f"\\u{ord(char):04x}")
            else:
                encoded.append(char)
        encoded.append('"')
        return "".join(encoded)
    if isinstance(value, list):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        return (
            "{"
            + ",".join(
                canonical_json(key) + ":" + canonical_json(value[key])
                for key in sorted(value)
            )
            + "}"
        )
    raise TypeError(f"unsupported canonical JSON value: {type(value)!r}")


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


def _activate_attested_generation(ctx: MeasuredBootContext):
    # Force a post-enrollment generation so the quote records the
    # enforcing PCR-7 state rather than the Setup-Mode first boot. This
    # host consumes one image-local config module; signed registry
    # release/store verification remains covered by registry fixtures.
    attested_host = """{ ... }: {
      aos.abilities.configuration.operations.file.effects.measured-attested.input = {
        path = "/run/aos/runtime-config-attested";
        content = "enforcing\\n";
        mode = "0600";
      };
    }
    """
    encoded = base64.b64encode(attested_host.encode()).decode()
    worktree = "/run/runtime-config-attested-worktree"
    ctx.target.succeed(
        f"""
        mkdir -p {worktree}
        chmod 0700 {worktree}
        printf '%s' {encoded} | base64 -d > {worktree}/configuration.nix
        chmod 0600 {worktree}/configuration.nix
        {ctx.APM} switch --worktree {worktree} \\
          --eval-root /run/runtime-config-attestation-switch
        systemctl restart aos-image-boot-commit.service
        test -s /run/aos/runtime-config-attested
        """,
        timeout=300,
    )
    generation_dir = ctx.target.succeed(
        "readlink -f /var/lib/profiles/system/current"
    ).strip()
    generation = int(generation_dir.rsplit("gen-", 1)[1])
    return generation_dir, generation


def _verify_attestation_record_fields(
    ctx: MeasuredBootContext,
    generation_dir: str,
    generation: int,
    root_hash: str,
    expected_pcr11: str,
):
    record_path = f"{generation_dir}/gen-attestation.json"
    quote_dir = f"{generation_dir}/gen-attestation-quote"
    record = json.loads(ctx.target.succeed(f"cat {record_path}"))
    marker = json.loads(ctx.target.succeed(f"cat {generation_dir}/native-deployment.json"))
    descriptor_bytes = ctx.target.succeed(f"cat {generation_dir}/evaluation.json").encode()
    descriptor = json.loads(descriptor_bytes)

    assert record["schema"] == "aos.package.generation-attestation", record
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", record["activation_id"]), record
    assert record["quote_status"] == "quoted", record
    assert record["profile_generation"] == generation == marker["profile_generation"]
    assert record["sequence"] == marker["sequence"]
    assert record["content"] == marker["content"]
    assert record["evaluation"] == descriptor
    assert record["evaluation_sha256"] == (
        "sha256:" + hashlib.sha256(descriptor_bytes).hexdigest()
    )
    assert record["image"]["root_verity_roothash"] == root_hash
    assert record["image"]["expected_pcr11"] == "sha256:" + expected_pcr11
    library_root = "/".join(descriptor["library"].split("/")[:4])
    assert record["inputs"][library_root]["nar_hash"] == descriptor["libraryNarHash"]
    assert descriptor["runtimeConfiguration"], descriptor
    for source in descriptor["configuration"] + descriptor["runtimeConfiguration"]:
        root = "/".join(source.split("/")[:4])
        assert root in record["inputs"], (source, record["inputs"])
    return record_path, quote_dir, record, library_root


def _verify_embedded_tpm_quote(
    ctx: MeasuredBootContext, quote_dir: str, record: dict, expected_pcr11: str
):
    # The embedded quote is independently signature-checked under its
    # AK. Its PCR payload must be byte-identical to a fresh read of the
    # same 7/11/12/15 selection; PCR 7 and 11 cannot be silently omitted.
    embedded = json.loads(bytes.fromhex(record["quote"]).decode())
    assert embedded["schema"] == "aos.gen-attestation-quote/v1", embedded
    assert embedded["pcr_selection"] == "sha256:7,11,12,15", embedded
    bare = dict(record)
    bare["quote"] = ""
    canonical_bare = canonical_json(bare).encode()
    record_digest = hashlib.sha256(canonical_bare).hexdigest()
    assert embedded["nonce"] == record_digest, embedded
    for field, filename in (
        ("ak_public", "ak.pub"),
        ("quote_message", "quote.msg"),
        ("quote_signature", "quote.sig"),
        ("quote_pcrs", "quote.pcrs"),
    ):
        assert embedded[field] == ctx.target.succeed(
            f"od -An -v -tx1 {quote_dir}/{filename} | tr -d ' \\n'"
        ).strip(), field
    ctx.target.succeed(f"""
        {ctx.TPM2_CHECKQUOTE} \\
          -u {quote_dir}/ak.pub \\
          -m {quote_dir}/quote.msg \\
          -s {quote_dir}/quote.sig \\
          -f {quote_dir}/quote.pcrs \\
          -l sha256:7,11,12,15 \\
          -g sha256 -q {record_digest}
        {ctx.TPM2_PCRREAD} -o /tmp/runtime-config-current-pcrs sha256:7,11,12,15
        {ctx.CMP} {quote_dir}/quote.pcrs /tmp/runtime-config-current-pcrs
    """)
    pcrs = ctx.target.succeed(f"{ctx.TPM2_PCRREAD} sha256:7,11,12")
    parsed = {
        int(index): value.lower()
        for index, value in re.findall(
            r"^\s*(7|11|12)\s*:\s*0x([0-9A-Fa-f]+)\s*$", pcrs, re.M
        )
    }
    assert set(parsed) == {7, 11, 12}, pcrs
    assert parsed[11] == expected_pcr11, (parsed, expected_pcr11)
    assert parsed[7] != "0" * 64, parsed
    return embedded, canonical_bare, record_digest, parsed


def _replay_cel_pcr15(
    ctx: MeasuredBootContext, record: dict, canonical_bare: bytes, embedded: dict
) -> str:
    # Replay the CEL through this generation event. The replayed PCR 15
    # must be exactly the value covered by the checked quote, and the
    # event bytes must be the canonical record with `quote` omitted.
    records = [
        json.loads(line)
        for line in ctx.target.succeed("cat /run/log/aos-packages.cel").splitlines()
        if line.strip()
    ]
    pcr15 = bytes(32)
    baseline_pcr15 = None
    saw_generation = False
    for event in records:
        if event["event_type"] == "aos-pcr-baseline":
            baseline_pcr15 = event["pcr_value"]
            baseline = event["pcr_value"].removeprefix("sha256:")
            assert re.fullmatch(r"[0-9a-f]{64}", baseline), event
            pcr15 = bytes.fromhex(baseline)
            continue
        digest = event["digest"].removeprefix("sha256:")
        assert digest == hashlib.sha256(event["event"].encode()).hexdigest(), event
        pcr15 = hashlib.sha256(pcr15 + bytes.fromhex(digest)).digest()
        if (
            event["event_type"] == "aos-generation-attestation"
            and event["activation_id"] == record["activation_id"]
        ):
            assert event["generation_id"] == f'{record["sequence"]}:{record["content"]}'
            assert event["event"].encode() == canonical_bare
            saw_generation = True
            break
    assert saw_generation, records
    assert baseline_pcr15 is not None, records
    assert pcr15.hex() == embedded["quoted_pcr15"], (
        pcr15.hex(),
        embedded["quoted_pcr15"],
    )
    return baseline_pcr15


def _verify_public_attestation_cli(
    ctx: MeasuredBootContext,
    record: dict,
    record_path: str,
    quote_dir: str,
    record_digest: str,
    library_root: str,
    root_hash: str,
    expected_pcr11: str,
    parsed_pcrs: dict,
    baseline_pcr15: str,
) -> None:
    # The physical lower image supplies this independent admission
    # catalog. Quoted input receipts cannot manufacture their own source
    # authority. The public verifier replays the exact retained descriptor.
    admission_path = ctx.target.succeed(
        "readlink -f /usr/lib/aos/host/deployment/admission.json"
    ).strip()
    admission_bytes = ctx.target.succeed(f"cat {shlex.quote(admission_path)}").encode()
    admission = json.loads(admission_bytes)
    assert admission["schema"] == "aos.package.admission", admission
    receipt = {
        "path": admission_path,
        "digest": "sha256:" + hashlib.sha256(admission_bytes).hexdigest(),
    }
    image_roots = {
        root["storePath"]: {
            "store_path": root["storePath"],
            "nar_hash": root["narHash"],
            "nar_size": root["narSize"],
            "references": root["references"],
            "release": None,
            "image": receipt,
        }
        for root in admission["roots"]
    }
    assert library_root in image_roots, library_root
    image = dict(record["image"])
    image["toplevel"] = ctx.target.succeed("readlink -f /usr/lib/aos/toplevel").strip()
    image["boot_artifact_contract"] = ctx.target.succeed(
        "cat /usr/lib/aos/toplevel/meta/boot-artifact-contract"
    ).strip()
    image["expected_pcr11"] = "sha256:" + expected_pcr11
    image["root_verity_roothash"] = root_hash
    verity_uuids = [
        token.split("=", 1)[1]
        for token in ctx.target.succeed("cat /proc/cmdline").split()
        if token.startswith("aos.verity-uuid=")
    ]
    assert len(verity_uuids) == 1, verity_uuids
    image["root_verity_uuid"] = verity_uuids[0]
    assert record["image"] == image, (record["image"], image)
    policy = {
        "schema": "aos.package.generation-attestation-policy",
        "image": image,
        "expected_pcr7": parsed_pcrs[7],
        "expected_pcr12": parsed_pcrs[12],
        "library_nar_hash": image_roots[library_root]["nar_hash"],
        "image_roots": [[receipt, image_roots]],
        "allow_local_root_runtime_modules": True,
    }
    policy_encoded = base64.b64encode(
        json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()
    ).decode()
    ctx.target.succeed(
        f"printf '%s' {policy_encoded} | base64 -d > /run/runtime-config-attestation-policy.json"
    )
    ctx.target.succeed(
        f"""
        printf '%s\\n' 'measured-boot fixture identity proof' \\
          > /run/runtime-config-attestation-enrollment.txt
        rm -f /run/runtime-config-attestation-identities.json
        {ctx.APM} attest enroll \\
          --quote-dir {quote_dir} \\
          --label measured-boot-target \\
          --method out-of-band \\
          --evidence-file /run/runtime-config-attestation-enrollment.txt \\
          --catalog-file /run/runtime-config-attestation-identities.json
        """,
        timeout=300,
    )
    verification = json.loads(
        ctx.target.succeed(
            f"""
        {ctx.APM} --json attest verify --system \\
          --event-log /run/log/aos-packages.cel \\
          --pcr15-baseline {baseline_pcr15} \\
          --quote-dir {quote_dir} \\
          --nonce {record_digest} \\
          --quote-identity-file /run/runtime-config-attestation-identities.json \\
          --generation-attestation {record_path} \\
          --generation-policy-file /run/runtime-config-attestation-policy.json
        """,
            timeout=300,
        )
    )
    assert verification["generation_verified"] is True, verification
    assert verification["quote_bundle_verified"] is True, verification
    assert verification["quote_identity_pinned"] is True, verification
    assert verification["generation"]["rederived"] is True, verification
