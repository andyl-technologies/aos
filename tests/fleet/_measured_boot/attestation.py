"""Generation attestation, TPM quote, and CEL PCR-15 verification helpers."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shlex
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from context import MeasuredBootContext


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


def assert_generation_attestation(
    ctx: MeasuredBootContext, root_hash: str, expected_pcr11: str
) -> None:
    generation_dir, generation = _activate_attested_generation(ctx)
    record_path, quote_dir, record, library_root = _verify_attestation_record_fields(
        ctx, generation_dir, generation, root_hash, expected_pcr11
    )
    embedded, canonical_bare, record_digest, parsed_pcrs = _verify_embedded_tpm_quote(
        ctx, quote_dir, record, expected_pcr11
    )
    baseline_pcr15 = _replay_cel_pcr15(ctx, record, canonical_bare, embedded)
    _verify_public_attestation_cli(
        ctx,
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
