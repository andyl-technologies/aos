# shellcheck shell=bash
# Self-contained mock-backed test suite for the aos-dev CLI.
set -euo pipefail

test_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=${1:-$(cd "$test_dir/../../.." && pwd)}
if [[ -n ${2:-} ]]; then
  scratch=$2
else
  scratch=$(mktemp -d "${TMPDIR:-/tmp}/aos-dev-cli-test.XXXXXXXX")
  cli_test_pid=$$
  trap 'if [[ $BASHPID -eq $cli_test_pid ]]; then rm -rf "$scratch"; fi' EXIT
fi
mkdir -p "$scratch/bin"

cat > "$scratch/bin/nix" <<'MOCK'
#!@BASH@
if [[ $1 == config && $2 == show ]]; then
  printf 'trusted-users = root %s\n' "$(id -un)"
  exit 0
fi
if [[ $1 == develop && $* == *hub-direct-shell.nix* ]]; then
  printf '%s\n' "$@" > "$AOS_DEV_TEST_DIRECT_ARGS"
  printf '%s\n' "$AOS_DEV_ROOT" > "$AOS_DEV_TEST_DIRECT_ROOT"
  exit 0
fi
case " $* " in
  *'nix-config.nix text '*)
    printf '%s\n' \
      'extra-substituters = https://cdn.aos.andyl.org/andyl/experimental/' \
      'extra-trusted-public-keys = andyl-experimental-nix-cache-v1:1eydap438KfoN+1wAumCXOewnzzg2Cc5mq9WwEb9z/I=' \
      'fallback = true'
    ;;
  *' category packages '*' crossSystem x86_64-darwin '*) printf 'alpha\nbeta\ndarwin-runtimes' ;;
  *' category packages '*) printf 'alpha\nbeta' ;;
  *' category checks '*' scope build.aos-dev-cli '*) printf 'build.aos-dev-cli' ;;
  *' category checks '*' scope build.aos-dev '*) : ;;
  *' category checks '*' scope build '*) printf 'build.aos-dev-cli\nbuild.aos-dev-cache-identity' ;;
  *' category checks '*' scope fleet.hub-hybrid-postgres '*) printf 'fleet.hub-hybrid-postgres' ;;
  *' category checks '*)
    [[ ${AOS_DEV_TEST_SCOPED_CHECK_ONLY:-0} != 1 ]] || exit 1
    printf 'eval\nbuild'
    ;;
  *' category images '*) printf 'server:qcow2\nserver-secureboot:installer' ;;
  *' category containers '*) printf 'aos:oci' ;;
  *' category builds '*)
    [[ ${AOS_DEV_TEST_BLOCK_BUILD_LIST:-0} != 1 ]] || exit 19
    printf 'server:toplevel'
    ;;
  *) exit 1 ;;
esac
MOCK

cat > "$scratch/bin/nix-build" <<'MOCK'
#!@BASH@
printf '%s\n' "$*" >> "$AOS_DEV_TEST_LOG"
printf '%s\n' "${NIX_CONFIG:-}" >> "$AOS_DEV_TEST_NIX_CONFIG_LOG"
case " $* " in
  *'cache-mount-smoke.nix'*)
    if [[ -n ${AOS_DEV_TEST_PROBE_STATUS:-} ]]; then
      if [[ ${AOS_DEV_TEST_PROBE_INTERRUPTED:-0} == 1 ]]; then
        printf 'error: interrupted by the user\n' >&2
      fi
      exit "$AOS_DEV_TEST_PROBE_STATUS"
    fi
    printf '%s\n' /tmp/aos-dev-test-probe
    ;;
  *' -A pkgs.aos '*) printf '%s\n' "$AOS_DEV_TEST_CLI" ;;
  *' -A pkgs.aos.apm '*|*' -A pkgs.aos.apr '*) printf '%s\n' "$AOS_DEV_TEST_CLI" ;;
  *) printf '%s\n' /tmp/aos-dev-test-output ;;
esac
MOCK

cat > "$scratch/bin/setfacl" <<'MOCK'
#!@BASH@
exit 0
MOCK

cat > "$scratch/bin/getfacl" <<'MOCK'
#!@BASH@
printf 'default:user::rwx\ndefault:group::rwx\ndefault:other::rwx\n'
MOCK

cat > "$scratch/bin/nix-store" <<'MOCK'
#!@BASH@
[[ $1 == --query ]] || exit 1
case $2 in
  --deriver) printf '/nix/store/00000000000000000000000000000000-test.drv\n' ;;
  --binding) [[ $3 == GOCACHE ]] && printf '/aos-build-cache/go\n' ;;
  *) exit 1 ;;
esac
MOCK

mkdir -p "$scratch/cli/bin"
cat > "$scratch/cli/bin/aos" <<'MOCK'
#!@BASH@
[[ ${NIX_CONFIG:-} == *'fallback = true'* ]] || exit 1
[[ ${NIX_CONFIG:-} == *'https://cdn.aos.andyl.org/andyl/experimental/'* ]] || exit 1
printf '%s\n' "$*" >> "$AOS_DEV_TEST_RELEASE_LOG"
printf '%s\n' "${0##*/}" >> "$AOS_DEV_TEST_TOOL_LOG"
printf '<%s>' "$@" >> "$AOS_DEV_TEST_TOOL_ARGS_LOG"
printf '\n' >> "$AOS_DEV_TEST_TOOL_ARGS_LOG"
MOCK

sed -i "s|@BASH@|$BASH|" "$scratch/bin/nix-build" "$scratch/bin/nix" "$scratch/bin/setfacl" "$scratch/bin/getfacl" "$scratch/bin/nix-store" "$scratch/cli/bin/aos"
chmod +x "$scratch/bin/nix-build" "$scratch/bin/nix" "$scratch/bin/setfacl" "$scratch/bin/getfacl" "$scratch/bin/nix-store" "$scratch/cli/bin/aos"
cp "$scratch/cli/bin/aos" "$scratch/cli/bin/apm"
cp "$scratch/cli/bin/aos" "$scratch/cli/bin/apr"

export PATH="$scratch/bin:$PATH"
# Keep build-command tests independent of the sandbox's placeholder HOME.
export AOS_DEV_CACHE_DIR="$scratch/default-cache"
export AOS_DEV_TEST_LOG="$scratch/nix-build.log"
export AOS_DEV_TEST_CLI="$scratch/cli"
export AOS_DEV_TEST_RELEASE_LOG="$scratch/release.log"
export AOS_DEV_TEST_TOOL_LOG="$scratch/tools.log"
export AOS_DEV_TEST_TOOL_ARGS_LOG="$scratch/tool-args.log"
export AOS_DEV_TEST_NIX_CONFIG_LOG="$scratch/nix-config.log"

bash -n "$root/tools/dev/aos-dev" "$root"/tools/dev/lib/*.bash "$test_dir"/*.bash
bash "$root/tools/dev/aos-dev" help | grep -Fq 'Usage: aos-dev'
bash "$root/tools/dev/aos-dev" completion bash | grep -Fq '_aos_dev_complete()'

# shellcheck source=tools/dev/tests/_build-and-shell.bash
source "$test_dir/_build-and-shell.bash"
# shellcheck source=tools/dev/tests/_cache-and-journal.bash
source "$test_dir/_cache-and-journal.bash"
# shellcheck source=tools/dev/tests/_bazel-reapi.bash
source "$test_dir/_bazel-reapi.bash"
