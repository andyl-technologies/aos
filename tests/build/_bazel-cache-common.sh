# Shared Bazel cache/REAPI test helpers for tests/build/_bazel-reapi-and-cache.nix.
# Embedded via builtins.readFile after tool and workspace store path exports.

stage_workspace() {
  dest="$1"
  mkdir -p "$dest"
  cp -a "$WORKSPACE_SOURCE/." "$dest/"
  chmod -R u+w "$dest"
  cp "$WORKSPACE_LOCK" "$dest/MODULE.bazel.lock"
}

run_build() {
  name="$1"
  ws="$2"
  shift 2
  out_dir="$TMPDIR/results/$name"
  mkdir -p "$out_dir/evidence"
  "$PYTHON3" "$LAUNCHER_PY" \
    --config "$WORKSPACE_CONFIG" --workspace "$ws" \
    --output-base "$TMPDIR/out-$name" --nix-sandbox \
    "$@" \
    -- build //tools/bazel/tests/fixture:package \
    --execution_log_json_file="$out_dir/evidence/execution.json" \
    --build_event_json_file="$out_dir/evidence/events.json"
  "$PYTHON3" "$EXPORT_PACKAGES_PY" \
    --events "$out_dir/evidence/events.json" --output "$out_dir/packages"
}

stop_local_reapi() {
  if [ -n "${reapi_pid:-}" ]; then
    kill "$reapi_pid" 2>/dev/null || true
    wait "$reapi_pid" 2>/dev/null || true
    reapi_pid=""
  fi
}

start_local_reapi() {
  sock="$1"
  cache_dir="$2"
  log_file="$3"
  "$AOS_REAPI_LOCAL" \
    --socket "$sock" \
    --cache-dir "$cache_dir" \
    --enable-execution \
    --jobs 4 \
    >"$log_file" 2>&1 &
  reapi_pid=$!

  for _ in $(seq 1 100); do
    test -S "$sock" && break
    if ! kill -0 "$reapi_pid" 2>/dev/null; then
      cat "$log_file" >&2
      exit 1
    fi
    sleep 0.05
  done
  test -S "$sock"
}
