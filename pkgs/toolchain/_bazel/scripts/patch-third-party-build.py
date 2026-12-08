"""Tolerate Info-ZIP exit code 12 when stripping classifier JARs.

Source-built classifier JARs already contain only their target library.
Info-ZIP returns 12 when no removal matches; preserve that valid archive while
retaining other failures.
"""

from pathlib import Path


def main():
    path = Path("third_party/BUILD")
    original = path.read_text()
    command = '"zip -qd $@ */license/* " + UNNECESSARY_DYNAMIC_LIBRARIES'
    if command in original:
        assert original.count(command) == 1
        replacement = command.replace('"zip -qd', '"(zip -qd') + ' + " || test $$? -eq 12)"'
        path.write_text(original.replace(command, replacement))


if __name__ == "__main__":
    main()
