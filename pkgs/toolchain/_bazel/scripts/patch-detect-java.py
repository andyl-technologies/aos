"""Patch rules_java's _detect_java_version to read the JDK release file.

Running java -XshowSettings:properties fails under repository_ctx.execute in
the bootstrap Bazel sandbox; reading JAVA_VERSION from the release file avoids
spawning a subprocess.
"""

import re
import sys


def main():
    filepath = sys.argv[1]
    with open(filepath, "r") as fh:
        content = fh.read()

    new_func = (
        "def _detect_java_version(repository_ctx, java_bin):\n"
        '    release_path = java_bin.dirname.dirname.get_child("release")\n'
        "    if release_path.exists:\n"
        "        for line in repository_ctx.read(release_path).splitlines():\n"
        '            if line.startswith("JAVA_VERSION="):\n'
        '                version = line.split("=", 1)[1].strip().replace(\'"\', "")\n'
        '                parts = version.split(".")\n'
        "                major = parts[0]\n"
        '                if major == "1" and len(parts) > 1:\n'
        "                    return parts[1]\n"
        "                return major\n"
        "    return None\n\n"
    )
    content = re.sub(
        r"def _detect_java_version\(.*?\n(?=def )",
        new_func,
        content,
        count=1,
        flags=re.DOTALL,
    )
    with open(filepath, "w") as fh:
        fh.write(content)


if __name__ == "__main__":
    main()
