set -euo pipefail

root=$1
scratch=$2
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

bash -n "$root/tools/dev/aos-dev" "$root"/tools/dev/lib/*.bash
bash "$root/tools/dev/aos-dev" help | grep -Fq 'Usage: aos-dev'
bash "$root/tools/dev/aos-dev" completion bash | grep -Fq '_aos_dev_complete()'

# The focused loop enters its small shell directly and preserves parser args.
export AOS_DEV_TEST_DIRECT_ARGS="$scratch/direct-args"
export AOS_DEV_TEST_DIRECT_ROOT="$scratch/direct-root"
CARGO_TARGET_DIR="$scratch/cargo-target" bash "$root/tools/dev/aos-dev" \
  test hub-direct unit --timeout 9
grep -Fxq -- "$root/tools/dev/hub-direct-shell.nix" "$AOS_DEV_TEST_DIRECT_ARGS"
grep -Fxq -- "$root/tools/dev/hub-direct.py" "$AOS_DEV_TEST_DIRECT_ARGS"
grep -Fxq -- unit "$AOS_DEV_TEST_DIRECT_ARGS"
grep -Fxq -- --timeout "$AOS_DEV_TEST_DIRECT_ARGS"
grep -Fxq -- 9 "$AOS_DEV_TEST_DIRECT_ARGS"
grep -Fxq -- "$root" "$AOS_DEV_TEST_DIRECT_ROOT"
if bash "$root/tools/dev/aos-dev" test unknown > "$scratch/direct-invalid.log" 2>&1; then
  exit 1
fi
test "$(bash "$root/tools/dev/aos-dev" list packages)" = $'alpha\nbeta'
test "$(bash "$root/tools/dev/aos-dev" list check)" = $'eval\nbuild'
test "$(bash "$root/tools/dev/aos-dev" list check build)" = 'build'
test "$(bash "$root/tools/dev/aos-dev" list check build.)" = $'build.aos-dev-cli\nbuild.aos-dev-cache-identity'
test "$(bash "$root/tools/dev/aos-dev" list check build.aos-dev)" = $'build.aos-dev-cli\nbuild.aos-dev-cache-identity'
test "$(bash "$root/tools/dev/aos-dev" list check build.aos-dev-cli)" = 'build.aos-dev-cli'
test "$(AOS_DEV_TEST_SCOPED_CHECK_ONLY=1 bash "$root/tools/dev/aos-dev" \
  --release build check fleet.hub-hybrid-postgres --no-out-link)" = /tmp/aos-dev-test-output
grep -Fq -- '-A checks.fleet.hub-hybrid-postgres --no-out-link' "$AOS_DEV_TEST_LOG"
test "$(bash "$root/tools/dev/aos-dev" --release build check build.aos-dev-cli --no-out-link)" = /tmp/aos-dev-test-output
grep -Fq -- '-A checks.build.aos-dev-cli --no-out-link' "$AOS_DEV_TEST_LOG"
test "$(bash "$root/tools/dev/aos-dev" --release build check package-documentation --no-out-link)" = /tmp/aos-dev-test-output
grep -Fq -- '-A checks.package-documentation --no-out-link' "$AOS_DEV_TEST_LOG"
if bash "$root/tools/dev/aos-dev" --release build check 'build..invalid' --no-out-link >/dev/null 2>&1; then
  echo 'malformed check target was accepted' >&2
  exit 1
fi
test "$(bash "$root/tools/dev/aos-dev" --release build package alpha --no-out-link)" = /tmp/aos-dev-test-output
grep -Fq -- '-A pkgs.alpha --no-out-link' "$AOS_DEV_TEST_LOG"
test "$(AOS_DEV_TEST_BLOCK_BUILD_LIST=1 bash "$root/tools/dev/aos-dev" --release build build server:toplevel --no-out-link)" = /tmp/aos-dev-test-output
grep -Fq -- '-A systems.server.build.toplevel --no-out-link' "$AOS_DEV_TEST_LOG"
if bash "$root/tools/dev/aos-dev" --release build build 'server:..invalid' --no-out-link >/dev/null 2>&1; then
  echo 'malformed system build target was accepted' >&2
  exit 1
fi
test "$(bash "$root/tools/dev/aos-dev" --release all checks --no-out-link)" = /tmp/aos-dev-test-output
grep -Fq -- '-A allChecks --no-out-link' "$AOS_DEV_TEST_LOG"
if bash "$root/tools/dev/aos-dev" --release build package darwin-runtimes --no-out-link >/dev/null 2>&1; then
  echo 'cross-only package was accepted without its target' >&2
  exit 1
fi
test "$(bash "$root/tools/dev/aos-dev" --release build package darwin-runtimes \
  --argstr crossSystem x86_64-darwin --no-out-link)" = /tmp/aos-dev-test-output
grep -Fq -- '-A pkgs.darwin-runtimes --argstr crossSystem x86_64-darwin --no-out-link' "$AOS_DEV_TEST_LOG"
if grep -Fq -- 'sharedBuildCache' "$AOS_DEV_TEST_LOG"; then
  echo 'release command enabled shared cache' >&2
  exit 1
fi
AOS_DEV_SYSTEM=x86_64-linux bash "$root/tools/dev/aos-dev" --release all builds --dry-run >/dev/null
grep -Fq -- '-A allPackages --no-out-link --dry-run' "$AOS_DEV_TEST_LOG"
grep -Fq -- '-A systems.server.build.image.qcow2 --no-out-link --dry-run' "$AOS_DEV_TEST_LOG"
grep -Fq -- '-A systems.server-secureboot.installerMedia --no-out-link --dry-run' "$AOS_DEV_TEST_LOG"
bash "$root/tools/dev/aos-dev" --release build image server-secureboot:installer \
  --arg hostConfiguration ./host.nix --no-out-link >/dev/null
grep -Fq -- '-A systems.server-secureboot.installerMedia --arg hostConfiguration ./host.nix --no-out-link' "$AOS_DEV_TEST_LOG"
grep -Fq -- '-A containerImages.aos.platforms.x86_64-linux.ociLayout --no-out-link --dry-run' "$AOS_DEV_TEST_LOG"
grep -Fq -- '-A systems.server.build.toplevel --no-out-link --dry-run' "$AOS_DEV_TEST_LOG"
bash "$root/tools/dev/aos-dev" release plan --dry-run
grep -Fxq -- 'maintain release plan --dry-run' "$AOS_DEV_TEST_RELEASE_LOG"
grep -Fq -- '-A pkgs.aos --no-out-link' "$AOS_DEV_TEST_LOG"
if grep -Fq -- 'sharedBuildCache' "$AOS_DEV_TEST_LOG"; then
  echo 'release workflow enabled shared cache' >&2
  exit 1
fi

: > "$AOS_DEV_TEST_LOG"
: > "$AOS_DEV_TEST_RELEASE_LOG"
: > "$AOS_DEV_TEST_TOOL_LOG"
for tool in aos apm apr; do
  NIX_CONFIG='keep-outputs = true' bash "$root/tools/dev/aos-dev" run "$tool" --help 'argument with spaces' ''
  bash "$root/tools/dev/aos-dev" run package "$tool" --version
done
test "$(cat "$AOS_DEV_TEST_TOOL_LOG")" = $'aos\naos\napm\napm\napr\napr'
test "$(grep -Fxc -- '<--help><argument with spaces><>' "$AOS_DEV_TEST_TOOL_ARGS_LOG")" = 3
test "$(grep -Fxc -- '--version' "$AOS_DEV_TEST_RELEASE_LOG")" = 3
grep -Fq -- '-A pkgs.aos.apm --no-out-link' "$AOS_DEV_TEST_LOG"
grep -Fq -- '-A pkgs.aos.apr --no-out-link' "$AOS_DEV_TEST_LOG"
if grep -Eq 'shared(Go|Bazel|Rust|Accache|Image)|extra-sandbox-paths' "$AOS_DEV_TEST_LOG"; then
  echo 'tool execution changed production derivation identities' >&2
  exit 1
fi
grep -Fxq 'keep-outputs = true' "$AOS_DEV_TEST_NIX_CONFIG_LOG"
grep -Fxq 'extra-substituters = https://cdn.aos.andyl.org/andyl/experimental/' "$AOS_DEV_TEST_NIX_CONFIG_LOG"
grep -Fxq 'extra-trusted-public-keys = andyl-experimental-nix-cache-v1:1eydap438KfoN+1wAumCXOewnzzg2Cc5mq9WwEb9z/I=' "$AOS_DEV_TEST_NIX_CONFIG_LOG"
grep -Fxq 'fallback = true' "$AOS_DEV_TEST_NIX_CONFIG_LOG"

: > "$AOS_DEV_TEST_LOG"
(
  aos_dev_root=$root
  aos_dev_mode=development
  aos_dev_go_cache=true
  aos_dev_bazel_cache=true
  aos_dev_rust_target_cache=true
  aos_dev_rust_incremental=true
  aos_dev_image_cache=true
  source "$root/tools/dev/lib/common.bash"
  source "$root/tools/dev/lib/cache.bash"
  source "$root/tools/dev/lib/cache-bazel-remote.bash"
  source "$root/tools/dev/lib/cache-report.bash"
  aos_dev_cache_dir=$scratch/cache
  aos_dev_cache_check_nix() { aos_dev_cache_nix_options=(--option extra-sandbox-paths "/aos-build-cache/go=$aos_dev_cache_dir/go"); }
  aos_dev_cache_prepare() { :; }
  aos_dev_nix_build -A pkgs.alpha --no-out-link >/dev/null
)
grep -Fq -- '--argstr sharedImageCacheDir /aos-build-cache/images' "$AOS_DEV_TEST_LOG"
grep -Fq -- '--argstr sharedGoCacheDir /aos-build-cache/go' "$AOS_DEV_TEST_LOG"
grep -Fq -- '--argstr sharedBazelCacheDir /aos-build-cache/bazel' "$AOS_DEV_TEST_LOG"
grep -Fq -- '--argstr sharedRustTargetDir /aos-build-cache/rust' "$AOS_DEV_TEST_LOG"
grep -Fq -- '--arg sharedRustIncremental true' "$AOS_DEV_TEST_LOG"
grep -Fq -- '--option extra-sandbox-paths /aos-build-cache/go=' "$AOS_DEV_TEST_LOG"

: > "$AOS_DEV_TEST_LOG"
bash "$root/tools/dev/aos-dev" --no-go-cache --no-bazel-cache --no-rust-target-cache \
  --no-image-cache --no-accache --rust-incremental build package alpha --no-out-link >/dev/null
if grep -Eq -- 'shared(GoCacheDir|BazelCacheDir|RustTargetDir|AccacheDir|AccacheStateDir|ImageCacheDir)' "$AOS_DEV_TEST_LOG"; then
  echo 'disabled directory cache received a Nix path' >&2
  exit 1
fi
grep -Fq -- '--arg sharedRustIncremental true' "$AOS_DEV_TEST_LOG"
if grep -Fq -- 'extra-sandbox-paths' "$AOS_DEV_TEST_LOG"; then
  echo 'incremental-only build requested a sandbox mount' >&2
  exit 1
fi

: > "$AOS_DEV_TEST_LOG"
bash "$root/tools/dev/aos-dev" --no-go-cache --no-bazel-cache --no-rust-target-cache \
  --no-image-cache --no-accache --no-rust-incremental build package alpha --no-out-link >/dev/null
if grep -Eq -- 'shared(GoCacheDir|BazelCacheDir|RustTargetDir|AccacheDir|AccacheStateDir|ImageCacheDir)|sharedRustIncremental|extra-sandbox-paths' "$AOS_DEV_TEST_LOG"; then
  echo 'all-disabled build changed ordinary Nix arguments' >&2
  exit 1
fi

: > "$AOS_DEV_TEST_LOG"
AOS_DEV_GO_CACHE_DIR=/custom/go-cache \
  AOS_DEV_CACHE_DIR="$scratch/custom-cache" \
  bash "$root/tools/dev/aos-dev" --no-bazel-cache --no-rust-target-cache \
    --no-image-cache --no-accache --no-rust-incremental build package alpha --no-out-link >/dev/null
grep -Fq -- '--argstr sharedGoCacheDir /custom/go-cache' "$AOS_DEV_TEST_LOG"
grep -Fq -- "/custom/go-cache=$scratch/custom-cache/go" "$AOS_DEV_TEST_LOG"

: > "$AOS_DEV_TEST_LOG"
bash "$root/tools/dev/aos-dev" --release --go-cache --image-cache build package alpha --no-out-link >/dev/null
if grep -Eq -- 'shared(Go|Image)CacheDir' "$AOS_DEV_TEST_LOG"; then
  echo 'release mode allowed an enabling cache flag' >&2
  exit 1
fi

# Compiler caching defaults on alongside incremental compilation. Custom
# sandbox paths remain independent of the host storage root.
: > "$AOS_DEV_TEST_LOG"
AOS_DEV_ACCACHE_DIR=/custom/actions AOS_DEV_ACCACHE_STATE_DIR=/custom/action-state \
  AOS_DEV_CACHE_DIR="$scratch/compiler-cache" \
  bash "$root/tools/dev/aos-dev" --no-go-cache --no-bazel-cache --no-rust-target-cache \
    build package alpha --no-out-link >/dev/null
grep -Fq -- '--argstr sharedAccacheDir /custom/actions' "$AOS_DEV_TEST_LOG"
grep -Fq -- '--argstr sharedAccacheStateDir /custom/action-state' "$AOS_DEV_TEST_LOG"
grep -Fq -- "/custom/actions=$scratch/compiler-cache/accache" "$AOS_DEV_TEST_LOG"
grep -Fq -- '--arg sharedRustIncremental true' "$AOS_DEV_TEST_LOG"

# Image storage cannot alias any other enabled sandbox cache.
for duplicate in /aos-build-cache/go /aos-build-cache/bazel /aos-build-cache/rust /aos-build-cache/accache /aos-build-cache/accache-state; do
  if AOS_DEV_IMAGE_CACHE_DIR=$duplicate bash "$root/tools/dev/aos-dev" build package alpha --no-out-link >"$scratch/duplicate.log" 2>&1; then
    echo 'duplicate image cache path was accepted' >&2
    exit 1
  fi
  grep -Fq 'sandbox cache paths must be distinct' "$scratch/duplicate.log"
done

# The broad enable flag restores every backend after individual opt-outs.
: > "$AOS_DEV_TEST_LOG"
bash "$root/tools/dev/aos-dev" --no-accache --cache build package alpha --no-out-link >/dev/null
grep -Fq -- '--argstr sharedAccacheDir ' "$AOS_DEV_TEST_LOG"

: > "$AOS_DEV_TEST_LOG"
bash "$root/tools/dev/aos-dev" --no-accache build package alpha --no-out-link >/dev/null
if grep -Fq 'sharedAccache' "$AOS_DEV_TEST_LOG"; then
  echo 'disabled compiler cache received Nix configuration' >&2
  exit 1
fi
grep -Fq -- '--arg sharedRustIncremental true' "$AOS_DEV_TEST_LOG"

: > "$AOS_DEV_TEST_LOG"
bash "$root/tools/dev/aos-dev" --release --accache build package alpha --no-out-link >/dev/null
if grep -Eq 'sharedAccache|extra-sandbox-paths' "$AOS_DEV_TEST_LOG"; then
  echo 'release mode enabled the compiler action cache' >&2
  exit 1
fi

# XDG storage works without a writable /var/tmp and preserves the explicit
# override for developers who intentionally keep their prior cache location.
(
  unset AOS_DEV_CACHE_DIR
  export XDG_CACHE_HOME="$scratch/xdg-cache"
  # Model the parent modes independently of this test sandbox's /build mode.
  stat() { printf '755\n'; }
  source "$root/tools/dev/lib/cache.bash"
  test "$aos_dev_cache_dir" = "$scratch/xdg-cache/aos-dev"
  unset XDG_CACHE_HOME
  source "$root/tools/dev/lib/cache.bash"
  test "$aos_dev_cache_dir" = "$HOME/.cache/aos-dev"
  export XDG_CACHE_HOME="$scratch/xdg-cache"
  stat() { printf '700\n'; }
  source "$root/tools/dev/lib/cache.bash"
  test "$aos_dev_cache_dir" = "/var/tmp/aos-dev-cache-$(id -u)"
  export AOS_DEV_CACHE_DIR="$scratch/explicit-cache"
  source "$root/tools/dev/lib/cache.bash"
  test "$aos_dev_cache_dir" = "$scratch/explicit-cache"
)

export AOS_DEV_CACHE_DIR="$scratch/maintenance"

# Init and doctor only inspect the daemon and local directories; neither
# should realize a package or require a compiler cache executable.
: > "$AOS_DEV_TEST_LOG"
if bash "$root/tools/dev/aos-dev" cache doctor > "$scratch/doctor.out" 2>&1; then
  echo 'cache doctor accepted an uninitialized cache' >&2
  exit 1
fi
grep -Fq 'run cache init first' "$scratch/doctor.out"
bash "$root/tools/dev/aos-dev" cache init > "$scratch/init.out"
bash "$root/tools/dev/aos-dev" cache doctor > "$scratch/doctor.out"
grep -Fq 'Go, Bazel, and Rust cache directories and ACLs are ready' "$scratch/doctor.out"
test ! -s "$AOS_DEV_TEST_LOG"

# Action-cache cleanup may evict blobs during builds, but must never unlink
# a held action lock or discard the separate provenance history.
mkdir -p "$AOS_DEV_CACHE_DIR/accache/cas/ab" "$AOS_DEV_CACHE_DIR/accache-state/locks"
printf blob > "$AOS_DEV_CACHE_DIR/accache/cas/ab/old"
printf lock > "$AOS_DEV_CACHE_DIR/accache-state/locks/held"
touch -t 200001010000 "$AOS_DEV_CACHE_DIR/accache/cas/ab/old"
accache_preview=$(bash "$root/tools/dev/aos-dev" cache accache prune --before 2001-01-01 --dry-run)
printf '%s\n' "$accache_preview" | grep -Fq 'would remove'
test -e "$AOS_DEV_CACHE_DIR/accache/cas/ab/old"
bash "$root/tools/dev/aos-dev" cache accache prune --before 2001-01-01 >/dev/null
test ! -e "$AOS_DEV_CACHE_DIR/accache/cas/ab/old"
bash "$root/tools/dev/aos-dev" cache clear accache >/dev/null
test -e "$AOS_DEV_CACHE_DIR/accache-state/locks/held"

# The journal identifies direct build requests and their derivers, without
# pretending that opaque Go/Bazel file keys identify a particular package.
printf '/nix/store/00000000000000000000000000000000-test\n' > "$scratch/outputs"
(
  source "$root/tools/dev/lib/common.bash"
  source "$root/tools/dev/lib/cache.bash"
  source "$root/tools/dev/lib/cache-bazel-remote.bash"
  source "$root/tools/dev/lib/cache-report.bash"
  aos_dev_cache_dir=$AOS_DEV_CACHE_DIR
  aos_dev_go_cache=true
  aos_dev_bazel_cache=false
  aos_dev_rust_target_cache=false
  aos_dev_cache_record_builds "$scratch/outputs" pkgs.alpha
)
bash "$root/tools/dev/aos-dev" cache go builds | grep -Fq $'go\tpkgs.alpha\t/nix/store/00000000000000000000000000000000-test.drv'
test -z "$(bash "$root/tools/dev/aos-dev" cache bazel builds)"

# The explicit sandbox probe preserves interruption status and Nix diagnostics.
: > "$AOS_DEV_TEST_LOG"
bash "$root/tools/dev/aos-dev" cache verify-mount > "$scratch/probe.out"
grep -Fq 'Nix build users can write the shared cache' "$scratch/probe.out"
test "$(grep -c 'cache-mount-smoke.nix' "$AOS_DEV_TEST_LOG")" -eq 2
grep -Fq -- '--check --no-out-link' "$AOS_DEV_TEST_LOG"

if AOS_DEV_TEST_PROBE_STATUS=1 AOS_DEV_TEST_PROBE_INTERRUPTED=1 \
    bash "$root/tools/dev/aos-dev" cache verify-mount > "$scratch/probe.out" 2>&1; then
  echo 'interrupted cache probe succeeded' >&2
  exit 1
else
  test "$?" -eq 1
fi
grep -Fq 'sandbox probe interrupted (nix-build exit status 1)' "$scratch/probe.out"
grep -Fq 'error: interrupted by the user' "$scratch/probe.out"

if AOS_DEV_TEST_PROBE_STATUS=130 bash "$root/tools/dev/aos-dev" cache verify-mount > "$scratch/probe.out" 2>&1; then
  echo 'interrupted cache probe succeeded' >&2
  exit 1
else
  test "$?" -eq 130
fi
grep -Fq 'sandbox probe interrupted (nix-build exit status 130)' "$scratch/probe.out"
if grep -Fq 'cannot access' "$scratch/probe.out"; then
  echo 'interrupted cache probe reported a false permission error' >&2
  exit 1
fi

printf old > "$AOS_DEV_CACHE_DIR/go/old-entry"
printf new > "$AOS_DEV_CACHE_DIR/go/new-entry"
mkdir -p "$AOS_DEV_CACHE_DIR/go/nested"
printf nested > "$AOS_DEV_CACHE_DIR/go/nested/entry"
printf bazel > "$AOS_DEV_CACHE_DIR/bazel/entry"
printf rust > "$AOS_DEV_CACHE_DIR/rust/entry"
mkdir -p "$AOS_DEV_CACHE_DIR/rust/example-contract/release"
printf unit > "$AOS_DEV_CACHE_DIR/rust/example-contract/release/unit"
touch -t 200001010000 "$AOS_DEV_CACHE_DIR/rust/example-contract"

rust_status=$(bash "$root/tools/dev/aos-dev" cache rust status)
printf '%s\n' "$rust_status" | grep -Fq 'rust target trees: 1'
rust_entries=$(bash "$root/tools/dev/aos-dev" cache rust entries)
printf '%s\n' "$rust_entries" | grep -Fq 'example-contract'
rust_preview=$(bash "$root/tools/dev/aos-dev" cache rust prune --before 2001-01-01 --dry-run)
printf '%s\n' "$rust_preview" | grep -Fq 'would remove'
test -e "$AOS_DEV_CACHE_DIR/rust/example-contract/release/unit"
bash "$root/tools/dev/aos-dev" cache rust prune --before 2001-01-01 >/dev/null
test ! -e "$AOS_DEV_CACHE_DIR/rust/example-contract"

mkdir -p "$AOS_DEV_CACHE_DIR/rust/empty-contract"
touch -t 200001010000 "$AOS_DEV_CACHE_DIR/rust/empty-contract"
bash "$root/tools/dev/aos-dev" cache rust compact --dry-run | grep -Fq 'empty-contract'
bash "$root/tools/dev/aos-dev" cache rust compact >/dev/null
test ! -e "$AOS_DEV_CACHE_DIR/rust/empty-contract"

mkdir -p "$AOS_DEV_CACHE_DIR/rust/active-contract/release"
printf unit > "$AOS_DEV_CACHE_DIR/rust/active-contract/release/unit"
touch "$AOS_DEV_CACHE_DIR/rust/active-contract/.aos-source.lock"
flock -x "$AOS_DEV_CACHE_DIR/rust/active-contract/.aos-source.lock" -c 'sleep 2' &
locker=$!
sleep 0.1
bash "$root/tools/dev/aos-dev" cache rust prune --before 2999-01-01 > "$scratch/active-prune.out" 2>&1
test -e "$AOS_DEV_CACHE_DIR/rust/active-contract/release/unit"
grep -Fq 'skipped active Rust target tree' "$scratch/active-prune.out"
wait "$locker"
bash "$root/tools/dev/aos-dev" cache rust prune --before 2999-01-01 >/dev/null
test ! -e "$AOS_DEV_CACHE_DIR/rust/active-contract"
touch -t 200001010000 "$AOS_DEV_CACHE_DIR/go/old-entry"

usage=$(bash "$root/tools/dev/aos-dev" cache usage)
printf '%s\n' "$usage" | grep -Fq "$AOS_DEV_CACHE_DIR/go"
preview=$(bash "$root/tools/dev/aos-dev" cache prune --dry-run)
printf '%s\n' "$preview" | grep -Fq 'would remove'
test -f "$AOS_DEV_CACHE_DIR/go/old-entry"
bash "$root/tools/dev/aos-dev" cache prune --days 14 --max-gib 1 >/dev/null
test ! -e "$AOS_DEV_CACHE_DIR/go/old-entry"
test -f "$AOS_DEV_CACHE_DIR/go/new-entry"
bash "$root/tools/dev/aos-dev" cache clear go >/dev/null
test ! -e "$AOS_DEV_CACHE_DIR/go/new-entry"
test ! -e "$AOS_DEV_CACHE_DIR/go/nested"
test -f "$AOS_DEV_CACHE_DIR/bazel/entry"
bash "$root/tools/dev/aos-dev" cache clear rust >/dev/null
test ! -e "$AOS_DEV_CACHE_DIR/rust/entry"

truncate -s 1073741825 "$AOS_DEV_CACHE_DIR/bazel/large-entry"
bash "$root/tools/dev/aos-dev" cache bazel prune --days 999 --max-gib 1 --dry-run > "$scratch/size-preview.out"
grep -Fq "would remove $AOS_DEV_CACHE_DIR/bazel/large-entry" "$scratch/size-preview.out"
test -f "$AOS_DEV_CACHE_DIR/bazel/large-entry"
bash "$root/tools/dev/aos-dev" cache prune --days 999 --max-gib 1 >/dev/null
test ! -e "$AOS_DEV_CACHE_DIR/bazel/large-entry"

# Ignore rules must not hide source files that path-based builds still copy.
sources=$scratch/source-tracking
mkdir -p "$sources/src/result"
printf 'result\n' > "$sources/.gitignore"
printf '// module\n' > "$sources/src/result/operations.rs"
GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "$sources" init --quiet

if (
  aos_dev_root=$sources
  source "$root/tools/dev/lib/common.bash"
  source "$root/tools/dev/lib/commands.bash"
  aos_dev_check_sources
) 2> "$scratch/sources.err"; then
  echo 'ignored source file was accepted' >&2
  exit 1
fi
grep -Fxq '  src/result/operations.rs' "$scratch/sources.err"

printf 'result\n!result/\n' > "$sources/.gitignore"
(
  aos_dev_root=$sources
  source "$root/tools/dev/lib/common.bash"
  source "$root/tools/dev/lib/commands.bash"
  aos_dev_check_sources
)

# Local Bazel REAPI Unix socket auto-detection, explicit flags, and release isolation.
bazel_sock_cache=$scratch/bazel-remote-cache
mkdir -p "$bazel_sock_cache"
python3 - "$bazel_sock_cache/bazel-remote.sock" <<'PY' &
import socket, sys, time
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.bind(sys.argv[1])
sock.listen(1)
time.sleep(30)
PY
sock_pid=$!
trap 'kill "$sock_pid" 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do
  [[ -S "$bazel_sock_cache/bazel-remote.sock" ]] && break
  sleep 0.05
done
test -S "$bazel_sock_cache/bazel-remote.sock"

: > "$AOS_DEV_TEST_LOG"
AOS_DEV_CACHE_DIR="$bazel_sock_cache" \
  bash "$root/tools/dev/aos-dev" --no-go-cache --no-bazel-cache --no-rust-target-cache \
    --no-image-cache --no-accache --no-rust-incremental build package alpha --no-out-link >/dev/null
grep -Fq -- '--argstr sharedBazelRemoteSocket /aos-build-cache/bazel-remote.sock' "$AOS_DEV_TEST_LOG"
grep -Fq -- "/aos-build-cache/bazel-remote.sock=$bazel_sock_cache/bazel-remote.sock" "$AOS_DEV_TEST_LOG"
if grep -Fq -- 'sharedBazelRemoteExec' "$AOS_DEV_TEST_LOG"; then
  echo 'auto-detected Bazel socket enabled remote exec without opt-in' >&2
  exit 1
fi

: > "$AOS_DEV_TEST_LOG"
AOS_DEV_CACHE_DIR="$bazel_sock_cache" \
  bash "$root/tools/dev/aos-dev" --no-go-cache --no-bazel-cache --no-rust-target-cache \
    --no-image-cache --no-accache --no-rust-incremental --bazel-remote-exec \
    build package alpha --no-out-link >/dev/null
grep -Fq -- '--argstr sharedBazelRemoteSocket /aos-build-cache/bazel-remote.sock' "$AOS_DEV_TEST_LOG"
grep -Fq -- '--arg sharedBazelRemoteExec true' "$AOS_DEV_TEST_LOG"

: > "$AOS_DEV_TEST_LOG"
AOS_DEV_CACHE_DIR="$bazel_sock_cache" \
  bash "$root/tools/dev/aos-dev" --no-go-cache --no-bazel-cache --no-rust-target-cache \
    --no-image-cache --no-accache --no-rust-incremental --no-bazel-remote \
    build package alpha --no-out-link >/dev/null
if grep -Eq -- 'sharedBazelRemote|bazel-remote\.sock' "$AOS_DEV_TEST_LOG"; then
  echo '--no-bazel-remote still injected the local Bazel socket' >&2
  exit 1
fi

: > "$AOS_DEV_TEST_LOG"
AOS_DEV_CACHE_DIR="$bazel_sock_cache" \
  bash "$root/tools/dev/aos-dev" --release --bazel-remote --bazel-remote-exec \
    build package alpha --no-out-link >/dev/null
if grep -Eq -- 'sharedBazelRemote|bazel-remote\.sock|extra-sandbox-paths' "$AOS_DEV_TEST_LOG"; then
  echo 'release mode allowed a local Bazel remote socket' >&2
  exit 1
fi

if AOS_DEV_CACHE_DIR="$bazel_sock_cache" \
    bash "$root/tools/dev/aos-dev" --bazel-remote-socket "$scratch/missing.sock" \
      build package alpha --no-out-link >"$scratch/missing-sock.log" 2>&1; then
  echo 'missing explicit Bazel remote socket was accepted' >&2
  exit 1
fi
grep -Fq 'Bazel remote backend socket not found' "$scratch/missing-sock.log"

if AOS_DEV_CACHE_DIR="$bazel_sock_cache" \
    AOS_DEV_BAZEL_REMOTE_SOCKET=/aos-build-cache/bazel \
    bash "$root/tools/dev/aos-dev" build package alpha --no-out-link >"$scratch/dup-sock.log" 2>&1; then
  echo 'duplicate Bazel remote socket sandbox path was accepted' >&2
  exit 1
fi
grep -Fq 'sandbox cache paths must be distinct' "$scratch/dup-sock.log"

kill "$sock_pid" 2>/dev/null || true
wait "$sock_pid" 2>/dev/null || true
trap - EXIT

# aos-dev bazel uses a bounded persistent server in dev mode, shares the local
# disk cache, and switches to batch/uncached mode under --release.
fake_bazel_launcher=$scratch/fake-bazel-launcher
mkdir -p "$fake_bazel_launcher/bin"
cat > "$fake_bazel_launcher/bin/aos-bazel" <<SH
#!$BASH
printf '%s\n' "\$AOS_BAZEL_OUTPUT_BASE" > "\$AOS_DEV_TEST_BAZEL_BASE"
printf '%s\n' "\$*" > "\$AOS_DEV_TEST_BAZEL_ARGS"
SH
chmod +x "$fake_bazel_launcher/bin/aos-bazel"

export AOS_DEV_TEST_BAZEL_BASE=$scratch/bazel-base.log
export AOS_DEV_TEST_BAZEL_ARGS=$scratch/bazel-args.log
(
  aos_dev_root=$root
  aos_dev_mode=development
  aos_dev_bazel_cache=true
  aos_dev_bazel_remote=false
  source "$root/tools/dev/lib/common.bash"
  source "$root/tools/dev/lib/cache.bash"
  source "$root/tools/dev/lib/cache-bazel-remote.bash"
  source "$root/tools/dev/lib/bazel.bash"
  aos_dev_cache_dir=$scratch/bazel-dev-cache
  aos_dev_nix_build_ordinary() { printf '%s\n' "$fake_bazel_launcher"; }
  aos_dev_cache_prepare() { mkdir -p "$aos_dev_cache_dir/bazel"; }
  aos_dev_bazel build //tools/bazel/tests/fixture:package
)
grep -Fq -- "--cache $scratch/bazel-dev-cache/bazel" "$AOS_DEV_TEST_BAZEL_ARGS"
grep -Fq -- '--no-batch -- build //tools/bazel/tests/fixture:package' "$AOS_DEV_TEST_BAZEL_ARGS"

(
  aos_dev_root=$root
  aos_dev_mode=release
  aos_dev_bazel_cache=true
  aos_dev_bazel_remote=false
  source "$root/tools/dev/lib/common.bash"
  source "$root/tools/dev/lib/cache.bash"
  source "$root/tools/dev/lib/cache-bazel-remote.bash"
  source "$root/tools/dev/lib/bazel.bash"
  aos_dev_cache_dir=$scratch/bazel-dev-cache
  aos_dev_nix_build_ordinary() { printf '%s\n' "$fake_bazel_launcher"; }
  aos_dev_bazel build //tools/bazel/tests/fixture:package
)
if grep -Fq -- '--cache' "$AOS_DEV_TEST_BAZEL_ARGS"; then
  echo 'release aos-dev bazel enabled disk cache' >&2
  exit 1
fi
grep -Fq -- '--batch -- build //tools/bazel/tests/fixture:package' "$AOS_DEV_TEST_BAZEL_ARGS"

# aos-dev bazel rust-project forwards --rust-project-output and targets.
(
  aos_dev_root=$root
  aos_dev_mode=development
  aos_dev_bazel_cache=true
  aos_dev_bazel_remote=false
  source "$root/tools/dev/lib/common.bash"
  source "$root/tools/dev/lib/cache.bash"
  source "$root/tools/dev/lib/cache-bazel-remote.bash"
  source "$root/tools/dev/lib/bazel.bash"
  aos_dev_cache_dir=$scratch/bazel-dev-cache
  aos_dev_nix_build_ordinary() { printf '%s\n' "$fake_bazel_launcher"; }
  aos_dev_cache_prepare() { mkdir -p "$aos_dev_cache_dir/bazel"; }
  aos_dev_bazel rust-project --output "$scratch/rust-project.json" //crates/core/aos-core:aos_core
)
grep -Fq -- "--rust-project-output $scratch/rust-project.json -- //crates/core/aos-core:aos_core" "$AOS_DEV_TEST_BAZEL_ARGS"

# aos-dev cache bazel-remote manages start, status, and stop lifecycle.
fake_reapi_pkg=$scratch/fake-reapi-pkg
mkdir -p "$fake_reapi_pkg/bin"
cat > "$fake_reapi_pkg/bin/aos-reapi-local" <<SH
#!$BASH
printf '%s\n' "\$*" > "\$AOS_DEV_TEST_REAPI_ARGS"
socket=""
while (( \$# > 0 )); do
  case \$1 in
    --socket) socket=\$2; shift 2 ;;
    *) shift ;;
  esac
done
python3 - "\$socket" <<'PY'
import os, signal, socket, sys, time
path = sys.argv[1]
if os.path.exists(path):
    os.unlink(path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(path)
srv.listen(1)
running = True
def stop(_sig, _frame):
    global running
    running = False
signal.signal(signal.SIGTERM, stop)
while running:
    time.sleep(0.05)
srv.close()
if os.path.exists(path):
    os.unlink(path)
PY
SH
chmod +x "$fake_reapi_pkg/bin/aos-reapi-local"

export AOS_DEV_TEST_REAPI_ARGS=$scratch/reapi-args.log
(
  aos_dev_root=$root
  aos_dev_mode=development
  source "$root/tools/dev/lib/common.bash"
  source "$root/tools/dev/lib/cache.bash"
  source "$root/tools/dev/lib/cache-bazel-remote.bash"
  aos_dev_cache_dir=$scratch/reapi-dev-cache
  aos_dev_nix_build_ordinary() { printf '%s\n' "$fake_reapi_pkg"; }
  aos_dev_cache_prepare() { mkdir -p "$aos_dev_cache_dir/bazel"; }

  aos_dev_cache_command bazel-remote start --exec --jobs 6 >/dev/null
  test -S "$aos_dev_cache_dir/bazel-remote.sock"
  aos_dev_cache_command bazel-remote status | grep -Fq 'running pid='
  grep -Fq -- '--enable-execution' "$AOS_DEV_TEST_REAPI_ARGS"
  grep -Fq -- '--jobs 6' "$AOS_DEV_TEST_REAPI_ARGS"
  aos_dev_cache_command bazel-remote stop >/dev/null
  if aos_dev_cache_command bazel-remote status >/dev/null 2>&1; then
    echo 'bazel-remote status unexpectedly reported running after stop' >&2
    exit 1
  fi
)
