"""Binds every published image encoding to one tested logical boot subject.

The report is local build/runtime evidence, not a release-admission report.
Each system contributes eight format cells and one boot subject. Aggregation
rejects missing cells, mismatched identities, and incomplete security checks.
"""

from __future__ import annotations

import argparse
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

_SUPPORT_ROOT = Path(__file__).resolve().parent
if (_SUPPORT_ROOT / "aos_qualification").is_dir() and str(_SUPPORT_ROOT) not in sys.path:
    sys.path.insert(0, str(_SUPPORT_ROOT))

from aos_qualification.common import (
    ascii_hex_digest,
    canonical_ascii,
    hash_file,
    read_json,
    run as _common_run,
)


FORMATS = ("qcow2", "qcow2-xz", "raw", "raw-xz", "vhd", "vhd-xz", "vmdk", "vmdk-xz")
QEMU_FORMATS = {"qcow2": "qcow2", "raw": "raw", "vhd": "vpc", "vmdk": "vmdk"}
REPORT_SCHEMA = "aos.image-matrix-report/v1"
REQUIRED_BOOT_CHECKS = {
    "uefi",
    "provisioning",
    "configurationActivation",
    "configurationRejection",
    "persistentState",
}
HEX_SHA256 = re.compile(r"[0-9a-f]{64}")
STORE_PATH = re.compile(r"/nix/store/[0-9a-z]{32}-[^/]+(?:/.*)?")


class MatrixError(RuntimeError):
    """Indicates that an image input or its runtime evidence violates the matrix."""


def require(condition: bool, message: str) -> None:
    """Rejects an unmet condition even when Python assertions are disabled."""

    if not condition:
        raise MatrixError(message)


canonical = partial(canonical_ascii, trailing_newline=True)
digest = partial(ascii_hex_digest, trailing_newline=True)


def is_sha256(value: Any) -> bool:
    """Recognizes a complete lowercase SHA-256 identity."""

    return isinstance(value, str) and HEX_SHA256.fullmatch(value) is not None


def run(arguments: list[str], *, timeout: int = 1800) -> subprocess.CompletedProcess[str]:
    """Runs a native tool and preserves its diagnostic on failure."""

    return _common_run(
        arguments,
        timeout=timeout,
        error_type=MatrixError,
        include_status=False,
    )


def validate_manifest(manifest: dict[str, Any]) -> None:
    """Checks platform scope and exact per-system format/security declarations."""

    require(manifest.get("schema") == "aos.image-matrix-input/v1", "unknown input schema")
    require(manifest.get("platform") in {"x86_64-linux", "aarch64-linux"}, "unsupported guest platform")
    require(manifest.get("buildPlatform") == "x86_64-linux", "matrix requires the native x86 build tools")
    require(
        isinstance(manifest.get("sourceIdentity"), str)
        and STORE_PATH.fullmatch(manifest["sourceIdentity"]) is not None,
        "runtime evidence requires a final immutable Nix store source",
    )
    require(tuple(manifest.get("formats", ())) == FORMATS, "matrix format inventory differs")
    systems = manifest.get("systems")
    require(isinstance(systems, list) and bool(systems), "empty system inventory")
    names = [system["name"] for system in systems]
    require(len(names) == len(set(names)), "duplicate system subject")

    for system in systems:
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", system["name"]) is not None, "unsafe system name")
        require(set(system["images"]) == set(FORMATS), f"{system['name']}: incomplete formats")
        extra_disks = system.get("extraDisks")
        require(
            isinstance(extra_disks, list),
            f"{system['name']}: missing extra disk inventory",
        )
        for disk in extra_disks:
            require(
                isinstance(disk, dict)
                and set(disk) == {"sizeMiB"}
                and type(disk["sizeMiB"]) is int
                and disk["sizeMiB"] > 0,
                f"{system['name']}: invalid extra disk",
            )
        security = system["expected"]["security"]
        for field in ("readOnlyRoot", "verity", "secureBoot", "measuredBoot"):
            require(type(security.get(field)) is bool, f"{system['name']}: missing security expectation {field}")
        require(security.get("lockdown") in {"none", "integrity", "confidentiality"}, "invalid lockdown expectation")
        require(not security["measuredBoot"] or security["secureBoot"], "measured boot requires Secure Boot")
        require(security["lockdown"] == "none" or security["secureBoot"], "lockdown requires Secure Boot")


def subject_binding(manifest: dict[str, Any], system: dict[str, Any]) -> str:
    """Binds a report to its source, exact artifacts, host tools and expectations."""

    return digest({
        "sourceIdentity": manifest["sourceIdentity"],
        "platform": manifest["platform"],
        "buildPlatform": manifest["buildPlatform"],
        "tools": manifest["tools"],
        "firmwareCode": manifest["firmwareCode"],
        "firmwareVars": manifest["firmwareVars"],
        "system": system,
    })


def validate_metadata(
    manifest: dict[str, Any], system: dict[str, Any], image_format: str,
    metadata: dict[str, Any], path: Path,
) -> None:
    """Checks the actual artifact bytes against their declared format contract."""

    context = f"{system['name']}/{image_format}"
    require(metadata.get("schemaVersion") == 2, f"{context}: unknown image metadata")
    require(metadata.get("format") == image_format, f"{context}: metadata format differs")
    require(metadata.get("platform") == manifest["platform"], f"{context}: platform differs")
    require(metadata.get("version") == system["expected"]["version"], f"{context}: version differs")
    require("moduleAbi" not in metadata, f"{context}: retired module ABI remains")
    if image_format == "raw":
        compression = "zstd"
    elif image_format.endswith("-xz"):
        compression = "xz"
    else:
        compression = "none"
    require(metadata.get("compression") == compression, f"{context}: compression differs")
    require(path.is_file(), f"{context}: artifact file is missing")
    require(type(metadata.get("byteSize")) is int and metadata["byteSize"] > 0, f"{context}: invalid size")
    require(path.stat().st_size == metadata["byteSize"], f"{context}: byte size differs")
    require(hash_file(path) == metadata.get("sha256"), f"{context}: artifact hash differs")
    require(
        is_sha256(metadata.get("logicalDiskSha256")),
        f"{context}: invalid logical disk hash",
    )
    require(
        type(metadata.get("virtualSizeBytes")) is int and metadata["virtualSizeBytes"] > 0,
        f"{context}: invalid virtual size",
    )
    budget = metadata.get("artifactBudgetsMiB", {}).get("download")
    require(type(budget) is int and budget > 0, f"{context}: missing artifact budget")
    require(metadata["byteSize"] <= budget * 1024 * 1024, f"{context}: artifact exceeds budget")
    require(not ({"root", "efi", "disk", "rootfsSha256", "uki", "capabilities"} & metadata.keys()),
            f"{context}: provider facts leaked into the delivery envelope")


def validate_contract(
    manifest: dict[str, Any], system: dict[str, Any], contract: dict[str, Any],
    delivery: dict[str, Any], directory: Path,
) -> None:
    """Checks canonical geometry and retained provider artifacts independently of delivery."""

    context = system["name"]
    require(contract.get("schema_version") in {"aos.image.metadata/v1", "aos.image.metadata/v2"},
            f"{context}: unknown provider contract")
    require(contract.get("platform") == manifest["platform"], f"{context}: provider platform differs")
    require(contract.get("version") == system["expected"]["version"], f"{context}: provider version differs")
    require(not ({"virtualSizeBytes", "artifactBudgetsMiB", "schemaVersion", "partitions"} & contract.keys()),
            f"{context}: delivery facts leaked into the provider contract")
    disk = contract.get("disk", {})
    logical = disk.get("logical", {})
    sectors = disk.get("layout", {}).get("disk_sectors")
    require(type(sectors) is int and sectors > 0, f"{context}: invalid canonical disk geometry")
    require(logical.get("size_bytes") == sectors * 512 == delivery["virtualSizeBytes"],
            f"{context}: delivery virtual size differs from canonical geometry")
    require(logical.get("sha256") == "sha256:" + delivery["logicalDiskSha256"],
            f"{context}: delivery logical hash differs from provider contract")

    def artifact(fact: dict[str, Any]) -> None:
        path = fact.get("path")
        require(isinstance(path, str) and path not in {"", ".", ".."} and Path(path).name == path,
                f"{context}: unsafe provider artifact path")
        source = directory / path
        size = fact.get("size_bytes")
        require(type(size) is int and size > 0 and source.is_file() and source.stat().st_size == size,
                f"{context}: provider artifact size differs")
        require(fact.get("sha256") == "sha256:" + hash_file(source),
                f"{context}: provider artifact hash differs")

    root = contract.get("root", {})
    artifact({"path": "root.img", "size_bytes": root.get("filesystem_size_bytes"),
              "sha256": root.get("filesystem_sha256")})
    security = system["expected"]["security"]
    require((root.get("root_hash") is not None) is security["verity"],
            f"{context}: verity artifact expectation differs")
    if security["verity"]:
        artifact({"path": "root.verity", "size_bytes": root.get("verity_size_bytes"),
                  "sha256": root.get("verity_sha256")})
    certificate = contract.get("secure_boot_certificate_sha256")
    require((certificate is not None) is security["secureBoot"],
            f"{context}: signing artifact expectation differs")
    if certificate is not None:
        require(isinstance(certificate, str) and certificate.startswith("sha256:") and is_sha256(certificate[7:]),
                f"{context}: invalid signing certificate identity")
    efi = contract.get("efi", {})
    artifact(efi.get("bootloader", {}))
    for slot in ("normal_a", "normal_b"):
        uki = efi.get(slot, {})
        artifact(uki.get("artifact", {}))
        measurement_fields = ("measurement", "measurement_signature", "expected_ready_pcr11")
        present = [uki.get(field) is not None for field in measurement_fields]
        require(all(present) or not any(present), f"{context}: incomplete measurement artifact binding")
        measured = all(present)
        require(measured is security["measuredBoot"], f"{context}: measurement artifact expectation differs")
        if measured:
            pcr = uki["expected_ready_pcr11"]
            require(isinstance(pcr, str) and pcr.startswith("sha256:") and is_sha256(pcr[7:]),
                    f"{context}: invalid measured PCR identity")
            artifact(uki["measurement"])
            artifact(uki["measurement_signature"])
    for slot in ("recovery_a", "recovery_b"):
        if efi.get(slot) is not None:
            artifact(efi[slot])


def stream_xz_sha256(xz_bin: str, source: Path) -> tuple[int, str]:
    """Decompresses an XZ stream and returns `(decoded_byte_size, sha256_hex)`."""

    process = subprocess.Popen(
        [xz_bin, "-q", "-d", "-c", "--", str(source)],
        stdout=subprocess.PIPE,
    )
    if process.stdout is None:
        raise MatrixError("xz decoder did not expose its output pipe")
    hashed = hashlib.sha256()
    size = 0
    while block := process.stdout.read(8 * 1024 * 1024):
        size += len(block)
        hashed.update(block)
    if process.wait() != 0:
        raise MatrixError(f"xz decompression failed for {source}")
    return size, hashed.hexdigest()


def verify_formats(
    manifest: dict[str, Any], system: dict[str, Any], work: Path,
) -> tuple[list[dict[str, Any]], Path, dict[str, Any]]:
    """Decodes all eight artifacts and proves complete logical disk equality."""

    artifacts = {}
    for image_format in FORMATS:
        directory = Path(system["images"][image_format])
        metadata_path = directory / "image-delivery.json"
        contract_path = directory / "image-info.json"
        contract = read_json(contract_path)
        metadata = read_json(metadata_path)
        filename = metadata.get("filename")
        require(
            isinstance(filename, str)
            and filename not in {"", ".", ".."}
            and Path(filename).name == filename,
            "unsafe artifact filename",
        )
        artifact = directory / filename
        validate_metadata(manifest, system, image_format, metadata, artifact)
        validate_contract(manifest, system, contract, metadata, directory)
        artifacts[image_format] = (metadata, artifact, metadata_path, contract_path, contract)

    raw, raw_path, _, raw_contract_path, raw_contract = artifacts["raw"]
    logical = work / "logical.raw"
    run([manifest["tools"]["zstd"], "-q", "-d", "-f", str(raw_path), "-o", str(logical)])
    require(logical.stat().st_size == raw["virtualSizeBytes"], "decoded raw geometry differs")
    require(hash_file(logical) == raw["logicalDiskSha256"], "decoded raw hash differs")

    cells = []
    for image_format in FORMATS:
        metadata, artifact, metadata_path, contract_path, contract = artifacts[image_format]
        require(contract_path.read_bytes() == raw_contract_path.read_bytes(),
                f"{system['name']}/{image_format}: canonical provider contract bytes differ")
        for field in ("logicalDiskSha256", "virtualSizeBytes", "name"):
            require(
                metadata.get(field) == raw.get(field),
                f"{system['name']}/{image_format}: {field} differs from raw",
            )
        if image_format == "raw-xz":
            decoded_size, decoded_sha256 = stream_xz_sha256(manifest["tools"]["xz"], artifact)
            require(
                decoded_size == raw["virtualSizeBytes"],
                f"{image_format}: decoded geometry differs",
            )
            require(
                decoded_sha256 == raw["logicalDiskSha256"],
                f"{image_format}: decoded logical disk hash differs",
            )
        elif image_format.endswith("-xz"):
            base_format = image_format.removesuffix("-xz")
            base_meta = artifacts[base_format][0]
            decoded_size, decoded_sha256 = stream_xz_sha256(manifest["tools"]["xz"], artifact)
            require(
                decoded_size == base_meta["byteSize"] and decoded_sha256 == base_meta["sha256"],
                f"{image_format}: decoded bytes differ from canonical {base_format}",
            )
        elif image_format != "raw":
            information = json.loads(run([
                manifest["tools"]["qemuImg"], "info", "--output=json",
                "-f", QEMU_FORMATS[image_format], str(artifact),
            ]).stdout)
            require(
                information.get("virtual-size") == raw["virtualSizeBytes"],
                f"{image_format}: decoded geometry differs",
            )
            run([
                manifest["tools"]["qemuImg"], "compare", "-f", "raw",
                "-F", QEMU_FORMATS[image_format], str(logical), str(artifact),
            ])
        cells.append({
            "format": image_format,
            "artifact": str(artifact),
            "artifactSha256": metadata["sha256"],
            "metadataSha256": hash_file(metadata_path),
            "byteSize": metadata["byteSize"],
            "virtualSizeBytes": raw["virtualSizeBytes"],
            "logicalDiskSha256": raw["logicalDiskSha256"],
            "equivalent": True,
        })
    return cells, logical, raw_contract


def validate_security(expected: dict[str, Any], observed: dict[str, Any]) -> None:
    """Requires positive observations for every enabled security capability."""

    fields = (
        "rootFilesystem", "readOnlyRoot", "verity", "secureBoot", "measuredBoot", "lockdown",
    )
    for field in fields:
        require(
            field in observed
            and type(observed[field]) is type(expected[field])
            and observed[field] == expected[field],
            f"security observation differs: {field}",
        )
    require(
        observed.get("encryptedState") is expected["measuredBoot"],
        "encrypted state differs from image capability",
    )
    if expected["measuredBoot"]:
        require(observed.get("tpm") is True, "measured image lacks an observed TPM")
        require(
            observed.get("measurementIndexActive") is True,
            "measured image lacks the active PCR measurement index",
        )
    if expected["lockdown"] != "none":
        require(observed.get("lockdownRejection") is True, "lockdown has no rejected forbidden operation")


def validate_subject_report(
    manifest: dict[str, Any], system: dict[str, Any], report: dict[str, Any],
) -> None:
    """Checks complete runtime evidence and its binding to every format cell."""

    require(report.get("name") == system["name"], "report has another system name")
    require(report.get("binding") == subject_binding(manifest, system), "report input binding differs")
    cells = report.get("formats", [])
    require(
        len(cells) == len(FORMATS)
        and {cell.get("format") for cell in cells} == set(FORMATS),
        "report has missing or duplicate format cells",
    )
    logical_hashes = {cell.get("logicalDiskSha256") for cell in cells}
    require(len(logical_hashes) == 1 and None not in logical_hashes, "format cells do not share one logical disk")
    logical_hash = next(iter(logical_hashes))
    require(is_sha256(logical_hash), "invalid report logical hash")
    for cell in cells:
        require(cell.get("equivalent") is True, "format equivalence was not observed")
        require(
            str(Path(cell["artifact"]).parent) == system["images"][cell["format"]],
            "format artifact belongs to another output",
        )
        require(type(cell.get("byteSize")) is int and cell["byteSize"] > 0, "format cell lacks byte size")
        for field in ("artifactSha256", "metadataSha256"):
            require(is_sha256(cell.get(field)), f"format cell lacks {field}")

    boot = report.get("boot", {})
    require(boot.get("logicalDiskSha256") == logical_hash, "boot did not use the format-equivalent logical disk")
    require(boot.get("formatBinding") == "decoded-logical-disk", "unsupported boot/format binding")
    require(
        all(type(boot.get(field)) is int and boot[field] >= 1 for field in ("warmBoots", "coldBoots")),
        "boot persistence cycles are incomplete",
    )
    checks = boot.get("checks", {})
    require(
        set(checks) == REQUIRED_BOOT_CHECKS
        and all(value is True for value in checks.values()),
        "boot checks are incomplete",
    )
    observations = boot.get("observations", [])
    require(
        len(observations) == 3
        and {item.get("phase") for item in observations} == {"initial", "warm", "cold"},
        "runtime observations are incomplete",
    )
    configured = boot.get("configuration", {})
    require(type(configured.get("generation")) is int, "committed configuration generation is missing")
    for field in ("runtimeModulesDigest", "baselineModulesDigest"):
        require(is_sha256(configured.get(field)), f"configuration input is missing: {field}")
    library_hash = configured.get("libraryNarHash")
    require(isinstance(library_hash, str) and library_hash.startswith("sha256:")
            and is_sha256(library_hash[7:]), "configuration evaluator NAR identity is missing")
    machine = "x86_64" if manifest["platform"] == "x86_64-linux" else "aarch64"
    for observation in observations:
        require(observation.get("machine") == machine, "guest architecture differs")
        for field in ("toplevel", "version", "kernel"):
            require(observation.get(field) == system["expected"][field], f"guest identity differs: {field}")
        validate_security(system["expected"]["security"], observation.get("security", {}))
        if observation["phase"] != "initial":
            current = observation.get("configuration", {})
            require(
                type(current.get("generation")) is int
                and current["generation"] >= configured["generation"],
                "reboot reverted configuration generation",
            )
            for field in ("runtimeModulesDigest", "baselineModulesDigest", "libraryNarHash"):
                require(current.get(field) == configured[field], f"reboot changed configuration input: {field}")
    require(boot.get("imageUpdateClaims") is False, "boot evidence must not claim image transitions")


def merge_reports(manifest: dict[str, Any], reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregates only one complete, correctly bound report per system."""

    validate_manifest(manifest)
    subjects = []
    for report in reports:
        require(report.get("schema") == REPORT_SCHEMA, "unknown report schema")
        require(report.get("platform") == manifest["platform"], "report platform differs")
        require(report.get("sourceIdentity") == manifest["sourceIdentity"], "report source differs")
        subjects.extend(report.get("systems", []))
    by_name = {subject["name"]: subject for subject in subjects}
    expected_names = {system["name"] for system in manifest["systems"]}
    require(
        len(by_name) == len(subjects) and set(by_name) == expected_names,
        "matrix has missing, duplicate or unexpected systems",
    )
    for system in manifest["systems"]:
        validate_subject_report(manifest, system, by_name[system["name"]])
    return {
        "schema": REPORT_SCHEMA,
        "sourceIdentity": manifest["sourceIdentity"],
        "platform": manifest["platform"],
        "buildPlatform": manifest["buildPlatform"],
        "systems": [by_name[name] for name in sorted(by_name)],
        "formatCells": len(subjects) * len(FORMATS),
        "bootSubjects": len(subjects),
        "evidenceScope": "format-equivalence-and-boot-runtime",
    }


def qualify(manifest: dict[str, Any]) -> dict[str, Any]:
    """Verifies one immutable subject and boots its shared logical disk."""

    validate_manifest(manifest)
    require(len(manifest["systems"]) == 1, "individual runner requires one system")
    require(os.uname().machine == "x86_64", "runner is not executing on the declared native build host")
    system = manifest["systems"][0]
    work = Path.cwd() / "work"
    work.mkdir()
    cells, logical, metadata = verify_formats(manifest, system, work)

    # Import only after validation: the release transport reads its environment
    # at import time, but the signed release Scenario is never instantiated.
    from image_matrix_boot import boot_system

    boot = boot_system(manifest, system, logical, metadata, work)
    report = {
        "schema": REPORT_SCHEMA,
        "platform": manifest["platform"],
        "sourceIdentity": manifest["sourceIdentity"],
        "systems": [{
            "name": system["name"],
            "binding": subject_binding(manifest, system),
            "formats": cells,
            "boot": boot,
        }],
    }
    return merge_reports(manifest, [report])


def main() -> None:
    """Runs one subject or verifies the complete aggregate."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("run", "merge"))
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("reports", nargs="*", type=Path)
    arguments = parser.parse_args()
    manifest = read_json(arguments.manifest)
    if arguments.operation == "run":
        require(not arguments.reports, "individual run does not consume reports")
        report = qualify(manifest)
    else:
        report = merge_reports(manifest, [read_json(path) for path in arguments.reports])
    arguments.output.write_bytes(canonical(report))


if __name__ == "__main__":
    main()
