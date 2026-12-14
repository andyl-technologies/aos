# shellcheck shell=bash
# Tests for local Bazel REAPI socket detection, aos-dev bazel invocation,
# and aos-dev cache bazel-remote lifecycle management.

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
for _ in $(seq 1 50); do
  [[ -S "$bazel_sock_cache/bazel-remote.sock" ]] && break
  sleep 0.05
done
test -S "$bazel_sock_cache/bazel-remote.sock"

(
  trap 'kill "$sock_pid" 2>/dev/null || true' EXIT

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
)
wait "$sock_pid" 2>/dev/null || true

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
