"""Verifies Rust disk cache reuse across first-party edits and @aos_crates deps."""

import json
from pathlib import Path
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


def verify_exec_log(log_path: Path) -> None:
    events = load_events(log_path)
    rustc = [e for e in events if e.get("mnemonic") == "Rustc"]
    aos_core = [e for e in rustc if e.get("targetLabel") == "//crates/core/aos-core:aos_core"]
    external = [e for e in rustc if "aos_crates" in e.get("targetLabel", "")]

    if len(aos_core) != 1 or aos_core[0].get("cacheHit"):
        raise SystemExit(f"expected edited aos-core to recompile, got {aos_core}")
    if not external:
        raise SystemExit("expected third-party @aos_crates Rustc actions in execution log")
    misses = [e["targetLabel"] for e in external if not e.get("cacheHit")]
    if misses:
        raise SystemExit(f"expected all @aos_crates Rustc actions to hit disk cache, misses: {misses}")


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        raise SystemExit("usage: verify_exec_log.py <execution-log-json>")
    verify_exec_log(Path(args[0]))


if __name__ == "__main__":
    main()
