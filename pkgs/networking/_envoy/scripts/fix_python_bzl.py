"""Remove upstream Python toolchain registrations from Envoy Starlark files."""

import re
import sys

with open(sys.argv[1], "r") as f:
    content = f.read()

# Remove python_register_toolchains(...) call block (handles nested parens)
content = re.sub(r"\n\s*#[^\n]*[Rr]egisters[^\n]*\n", "\n", content)
content = re.sub(
    r"\n\s*python_register_toolchains\(.*?\n\s*\)\n",
    "\n",
    content,
    flags=re.DOTALL,
)
# Remove _python_minor_version function if still present
content = re.sub(r"\ndef _python_minor_version\([^)]*\):\n[^\n]*\n", "\n", content)
# Remove PYTHON_VERSION/PYTHON_MINOR_VERSION if still present
content = re.sub(r"\n# Python version[^\n]*\n", "\n", content)
content = re.sub(r"\nPYTHON_VERSION = [^\n]*\n", "\n", content)
content = re.sub(r"\nPYTHON_MINOR_VERSION = [^\n]*\n", "\n", content)
# Remove python_version parameter from function signature and calls
content = re.sub(r",\s*\n\s*python_version\s*=\s*PYTHON_VERSION", "", content)
content = re.sub(r"\s*python_version\s*=\s*python_version,", "", content)

with open(sys.argv[1], "w") as f:
    f.write(content)
