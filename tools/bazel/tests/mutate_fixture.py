"""Mutates the Bazel test fixture mains to force downstream recompilation."""

from pathlib import Path
import sys


EDITS = (
    ("main.rs", "fixture_library::answer()", "fixture_library::answer() + 1"),
    ("main.cc", "fixture_answer()", "fixture_answer() + 1"),
)


def mutate_fixture(workspace: Path) -> None:
    root = workspace / "tools/bazel/tests/fixture"
    for filename, original, replacement in EDITS:
        path = root / filename
        text = path.read_text()
        if text.count(original) != 1:
            raise ValueError(f"fixture edit no longer applies: {filename}")
        path.write_text(text.replace(original, replacement))


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        raise SystemExit("usage: mutate_fixture.py <workspace>")
    mutate_fixture(Path(args[0]))


if __name__ == "__main__":
    main()
