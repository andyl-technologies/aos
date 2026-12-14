# Local REAPI cache and remote execution check extracted from tests/build/_bazel-reapi-and-cache.nix.
# Embedded via builtins.readFile after _bazel-cache-common.sh and store path exports.

mkdir -p "$TMPDIR/reapi-cache"
stage_workspace "$TMPDIR/producer-ws"
stage_workspace "$TMPDIR/consumer-ws"
stage_workspace "$TMPDIR/exec-ws"

"$PYTHON3" "$MUTATE_FIXTURE_PY" "$TMPDIR/consumer-ws"

sock="$TMPDIR/reapi.sock"
reapi_pid=""
trap stop_local_reapi EXIT

start_local_reapi "$sock" "$TMPDIR/reapi-cache" "$TMPDIR/reapi.log"

# 1. Verify remote cache (--remote_cache=unix://...) hit reuse and exact outputs.
run_build producer "$TMPDIR/producer-ws" --remote-socket "$sock"
run_build consumer "$TMPDIR/consumer-ws" --remote-socket "$sock"
run_build uncached "$TMPDIR/consumer-ws"

"$PYTHON3" "$VERIFY_SCRIPTS/verify_cache.py" \
  --producer "$TMPDIR/results/producer" \
  --consumer "$TMPDIR/results/consumer" \
  --uncached "$TMPDIR/results/uncached" \
  --output "$TMPDIR/cache-verify"

# 2. Verify remote execution (--remote_executor=unix://...) on a fresh CAS.
stop_local_reapi
rm -rf "$TMPDIR/reapi-cache-exec" "$sock"
mkdir -p "$TMPDIR/reapi-cache-exec"

start_local_reapi "$sock" "$TMPDIR/reapi-cache-exec" "$TMPDIR/reapi-exec.log"

run_build remote-exec-1 "$TMPDIR/exec-ws" --remote-socket "$sock" --remote-exec
run_build remote-exec-2 "$TMPDIR/exec-ws" --remote-socket "$sock" --remote-exec

"$PYTHON3" "$VERIFY_SCRIPTS/verify_local_reapi.py" \
  "$TMPDIR/results/remote-exec-1" \
  "$TMPDIR/results/remote-exec-2"

mkdir -p "$out"
printf 'PASS\n' > "$out/result"
