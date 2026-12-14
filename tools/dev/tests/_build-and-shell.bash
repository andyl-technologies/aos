# shellcheck shell=bash
# Tests for aos-dev target listing, release isolation, tool execution,
# and development build cache flag plumbing.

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
