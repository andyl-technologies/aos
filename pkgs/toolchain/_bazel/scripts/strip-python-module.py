"""Remove rules_python toolchain/pip registrations from MODULE.bazel.

rules_python's repository rule invokes repository_ctx.execute(), which requires
process-wrapper (a pre-built ELF expecting /lib64). The Bazel bootstrap build
target (//src:bazel_nojdk) does not need a Python toolchain for vendoring or
bootstrapping.
"""

import sys


def main():
    with open(sys.argv[1], "r") as f:
        lines = f.readlines()

    skip = False
    result = []
    for line in lines:
        stripped = line.strip()
        if any(
            stripped.startswith(p)
            for p in [
                "python = use_extension(",
                "python.toolchain(",
                "pip = use_extension(",
                "pip.parse(",
                "use_repo(pip,",
            ]
        ):
            skip = True
        if skip:
            if stripped == ")" or stripped.startswith("use_repo(pip,"):
                skip = False
                continue
            continue
        result.append(line)

    with open(sys.argv[1], "w") as f:
        f.writelines(result)


if __name__ == "__main__":
    main()
