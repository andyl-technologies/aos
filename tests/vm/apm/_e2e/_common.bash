# Shared publisher, logged execution, and static-cache helpers for E2E VM tests.
# Embedded by tests/vm/apm/e2e.nix before each scenario script.

publish_fixture_package() {
  local project="$1"
  shift
  (cd "$project" && publish_vm_package "$@")
}

release_fixture_registry() {
  local registry="$1"
  local version="$2"
  local -a channel_options=(--channel stable)
  if [ "$version" = 1.0.0 ]; then
    channel_options+=(--init-channel)
  else
    channel_options+=(--count 256)
  fi
  release_vm_package "$version" --registry "$registry" "${channel_options[@]}"
}

commit_fixture_changes() {
  local registry_dir="$1"
  local message="$2"
  git -C "$registry_dir" add -A
  if ! git -C "$registry_dir" diff --cached --quiet; then
    git -C "$registry_dir" commit -m "$message"
  fi
}

APM_STORE_LOG_PREFIX="e2e"
APM_DELETE_REFERRERS=1

run_logged() {
  log="$1"
  shift
  status_file="$log.status"
  rm -f "$log" "$status_file"

  (
    set +e
    "$@"
    status="$?"
    printf '%s\n' "$status" > "$status_file"
    exit "$status"
  ) 2>&1 | tee "$log"

  status=$(cat "$status_file" 2>/dev/null || printf '125\n')
  rm -f "$status_file"
  return "$status"
}

start_static_cache() {
  port="$1"
  directory="$2"
  log="$3"
  PYTHONUNBUFFERED=1 python3 -m http.server "$port" --bind 127.0.0.1 \
    --directory "$directory" > "$log" 2>&1 &
  CACHE_PID=$!

  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -sf "http://127.0.0.1:$port/nix-cache-info" >/dev/null; then
      pass "static cache HTTP server started on $port"
      return
    fi
    sleep 1
  done

  cat "$log" 2>/dev/null || true
  fail "static cache HTTP server started on $port"
}

stop_static_cache() {
  if [ "${CACHE_PID:-}" ]; then
    kill "$CACHE_PID" 2>/dev/null || true
    wait "$CACHE_PID" 2>/dev/null || true
  fi
}
