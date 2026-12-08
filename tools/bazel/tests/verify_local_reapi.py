"""Verifies local REAPI remote execution, cache hits, and fixture outputs."""

import json
from pathlib import Path
import subprocess
import sys


def load_events(path: Path) -> list[dict]:
    """Reads Bazel's stream of successive JSON execution records."""
    text = path.read_text()
    decoder = json.JSONDecoder()
    events = []
    while text.strip():
        text = text.lstrip()
        event, length = decoder.raw_decode(text)
        events.append(event)
        text = text[length:]
    return events


def verify_local_reapi(first_dir: Path, second_dir: Path) -> None:
    first_events = load_events(first_dir / "evidence/execution.json")
    second_events = load_events(second_dir / "evidence/execution.json")

    remote_runs = [e for e in first_events if e.get("runner") == "remote"]
    runners = {e.get("runner") for e in first_events}
    assert remote_runs, f"expected actions executed with runner=remote, got runners={runners}"

    second_hits = [
        e
        for e in second_events
        if e.get("cacheHit") and e.get("mnemonic") in {"Rustc", "CppCompile", "CppLink"}
    ]
    assert second_hits, "expected remote cache hits on second remote-exec build"

    manifests = list((first_dir / "packages").glob("*/manifest.json"))
    assert len(manifests) == 1, f"expected one fixture package, got {manifests}"
    pkg_files = manifests[0].parent / "files"
    for binary in ("bin/rust-fixture", "bin/cpp-fixture"):
        out = subprocess.check_output([str(pkg_files / binary)], text=True).strip()
        assert out == "answer=42", f"unexpected output from {binary}: {out!r}"


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        raise SystemExit("usage: verify_local_reapi.py <first-result-dir> <second-result-dir>")
    verify_local_reapi(Path(args[0]), Path(args[1]))


if __name__ == "__main__":
    main()
