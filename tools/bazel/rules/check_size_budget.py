"""Checks raw and gzip-compressed byte budgets for a built Bazel artifact."""

import argparse
import gzip
import json
import pathlib
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify artifact size budgets.")
    parser.add_argument("--input", required=True, type=pathlib.Path)
    parser.add_argument("--output", required=True, type=pathlib.Path)
    parser.add_argument("--label", required=True)
    parser.add_argument("--max-raw-bytes", type=int, default=0)
    parser.add_argument("--max-gzip-bytes", type=int, default=0)
    args = parser.parse_args()

    payload = args.input.read_bytes()
    raw_bytes = len(payload)
    gzip_bytes = (
        len(gzip.compress(payload, compresslevel=9, mtime=0))
        if args.max_gzip_bytes > 0
        else None
    )

    failures: list[str] = []
    if args.max_raw_bytes > 0 and raw_bytes > args.max_raw_bytes:
        failures.append(
            f"raw size {raw_bytes} B exceeds budget {args.max_raw_bytes} B"
        )
    if args.max_gzip_bytes > 0 and gzip_bytes is not None and gzip_bytes >= args.max_gzip_bytes:
        failures.append(
            f"gzipped size {gzip_bytes} B reaches/exceeds budget {args.max_gzip_bytes} B"
        )

    if failures:
        sys.stderr.write(
            f"size budget failed for {args.label} ({args.input.name}): "
            + "; ".join(failures)
            + "\n"
        )
        return 1

    report = {
        "label": args.label,
        "artifact": args.input.name,
        "raw_bytes": raw_bytes,
        "gzip_bytes": gzip_bytes,
        "max_raw_bytes": args.max_raw_bytes or None,
        "max_gzip_bytes": args.max_gzip_bytes or None,
    }
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
