# Standalone disk-cache check extracted from tests/build/_bazel-reapi-and-cache.nix.
# Embedded via builtins.readFile after _bazel-cache-common.sh and store path exports.

mkdir -p "$TMPDIR/disk-cache"
stage_workspace "$TMPDIR/producer-ws"
stage_workspace "$TMPDIR/consumer-ws"

"$PYTHON3" "$MUTATE_FIXTURE_PY" "$TMPDIR/consumer-ws"

run_build producer "$TMPDIR/producer-ws" --cache "$TMPDIR/disk-cache"
run_build consumer "$TMPDIR/consumer-ws" --cache "$TMPDIR/disk-cache"
run_build uncached "$TMPDIR/consumer-ws"

"$PYTHON3" "$VERIFY_SCRIPTS/verify_cache.py" \
  --producer "$TMPDIR/results/producer" \
  --consumer "$TMPDIR/results/consumer" \
  --uncached "$TMPDIR/results/uncached" \
  --output "$out"
