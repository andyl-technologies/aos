# shellcheck shell=bash
# Build-only smoke verification for Linux-hosted Darwin C/C++ toolchains.
# Invoked by tests/build/darwin-cross-smoke.nix with target and fixture env vars.
set -euo pipefail

smoke_dir="${DARWIN_CROSS_SMOKE_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/_darwin-cross-smoke" && pwd)}"

# shellcheck source=tests/build/_darwin-cross-smoke/_toolchain-and-dsymutil.bash
source "$smoke_dir/_toolchain-and-dsymutil.bash"
# shellcheck source=tests/build/_darwin-cross-smoke/_corefoundation.bash
source "$smoke_dir/_corefoundation.bash"
# shellcheck source=tests/build/_darwin-cross-smoke/_frameworks.bash
source "$smoke_dir/_frameworks.bash"
# shellcheck source=tests/build/_darwin-cross-smoke/_cocoa-and-appkit.bash
source "$smoke_dir/_cocoa-and-appkit.bash"
# shellcheck source=tests/build/_darwin-cross-smoke/_foundation-and-v8.bash
source "$smoke_dir/_foundation-and-v8.bash"
# shellcheck source=tests/build/_darwin-cross-smoke/_cmake-ninja.bash
source "$smoke_dir/_cmake-ninja.bash"
