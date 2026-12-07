"""Minimal xattr -c/-l [-s] shim for Linux-hosted Darwin OpenJDK builds.

OpenJDK clears Finder/resource-fork attributes from copied image files. The
build runs on Linux, so implement list/clear operations through Python's
native extended-attribute API.
"""

import os
import sys


def main():
    flags = sys.argv[1] if len(sys.argv) > 1 else ""
    operations = set(flags[1:]) if flags.startswith("-") else set()
    if (
        len(sys.argv) != 3
        or not operations.intersection({"c", "l"})
        or not operations.issubset({"c", "l", "s"})
    ):
        print("usage: xattr -c|-l [-s] path", file=sys.stderr)
        return 2

    path = sys.argv[2]
    follow_symlinks = "s" not in operations
    try:
        names = os.listxattr(path, follow_symlinks=follow_symlinks)
        if "l" in operations:
            for name in names:
                value = os.getxattr(path, name, follow_symlinks=follow_symlinks)
                print(f"{name}: {value!r}")
        else:
            for name in names:
                os.removexattr(path, name, follow_symlinks=follow_symlinks)
    except OSError as error:
        print(f"xattr: {path}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
