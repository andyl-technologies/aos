"""Verifies exported cross-compiled AArch64 ELF binaries."""

import json
from pathlib import Path
import subprocess
import sys


EXPECTED_BINS = {
    "bin/cpp-fixture",
    "bin/rust-fixture",
    "bin/aos-boot-identity",
}


def verify_packages(packages_dir: Path, readelf: str) -> None:
    found = set()
    for manifest_path in sorted(packages_dir.glob("*/manifest.json")):
        manifest = json.loads(manifest_path.read_text())
        for item in manifest["artifacts"]:
            dest = item["destination"]
            if dest in EXPECTED_BINS:
                artifact = manifest_path.parent / "files" / dest
                header = subprocess.check_output([readelf, "-h", str(artifact)], text=True)
                if "AArch64" not in header:
                    raise SystemExit(f"expected AArch64 ELF for {dest}, got:\n{header}")
                found.add(dest)
    if found != EXPECTED_BINS:
        raise SystemExit(f"missing expected cross artifacts: {sorted(EXPECTED_BINS - found)}")


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        raise SystemExit("usage: verify_cross_aarch64_elf.py <packages-dir> <readelf>")
    verify_packages(Path(args[0]), args[1])


if __name__ == "__main__":
    main()
