# Shared Nix store, cache, profile, and assertion helpers for APM/APR VM tests.
# Embedded by tests/vm/apm/fixtures.nix via setupPreamble.

assert_store_valid() {
  local path="$1"
  local label="$2"
  local prefix="${APM_STORE_LOG_PREFIX:-apm}"
  local store_cmd="${APM_NIX_STORE_CMD:-nix-store}"
  if "$store_cmd" --check-validity "$path" > "/tmp/$prefix-valid-$label.out" 2>&1; then
    pass "$label valid in store"
  else
    cat "/tmp/$prefix-valid-$label.out"
    fail "$label should be valid in store"
  fi
}

assert_store_missing() {
  local path="$1"
  local label="$2"
  local prefix="${APM_STORE_LOG_PREFIX:-apm}"
  local store_cmd="${APM_NIX_STORE_CMD:-nix-store}"
  if "$store_cmd" --check-validity "$path" > "/tmp/$prefix-missing-$label.out" 2>&1; then
    cat "/tmp/$prefix-missing-$label.out"
    fail "$label should be missing from store"
  else
    pass "$label missing from store"
  fi
}

delete_store_path() {
  local path="$1"
  local label="$2"
  local prefix="${APM_STORE_LOG_PREFIX:-apm}"
  local store_cmd="${APM_NIX_STORE_CMD:-nix-store}"
  if [ "${APM_DELETE_REFERRERS:-0}" = "1" ]; then
    # Retained publication inventories also refer to the unused payload.
    # Remove its fixture referrers so this test exercises a real download.
    local -a referring_paths
    local referrers_file="/tmp/$prefix-referrers-$label"
    "$store_cmd" --query --referrers-closure "$path" > "$referrers_file"
    mapfile -t referring_paths < "$referrers_file"
    rm -f "$referrers_file"
    if "$store_cmd" --delete --ignore-liveness "${referring_paths[@]}" > "/tmp/$prefix-delete-$label.out" 2>&1; then
      pass "$label deleted before apm download"
    else
      cat "/tmp/$prefix-delete-$label.out"
      fail "$label should be deletable before apm download"
      return 1
    fi
  else
    if "$store_cmd" --delete --ignore-liveness "$path" > "/tmp/$prefix-delete-$label.out" 2>&1; then
      pass "$label deleted before apm download"
    else
      cat "/tmp/$prefix-delete-$label.out"
      fail "$label should be deletable before apm download"
      return 1
    fi
  fi
  assert_store_missing "$path" "$label"
}

assert_symlink_exists() {
  if [ -L "$1" ]; then
    pass "$2"
  else
    fail "$2 (symlink not found: $1)"
  fi
}

assert_symlink_not_exists() {
  if [ -L "$1" ]; then
    fail "$2 (symlink should not exist: $1)"
  else
    pass "$2"
  fi
}

generation_count() {
  local profile="${1:-$PROFILE}"
  if [ -d "$profile" ]; then
    find "$profile" -maxdepth 1 -type d -name 'gen-*' | wc -l | tr -d ' '
  else
    printf '0'
  fi
}

cache_nar_count() {
  local cache_dir="${1:-$HOME/.cache/apm}"
  find "$cache_dir" -type f -name '*.nar.zst' 2>/dev/null | wc -l | tr -d ' '
}

cache_nar_http_get_count() {
  local log_file="${1:-${APM_CACHE_HTTP_LOG:-}}"
  grep -E 'GET /nar/.*\.nar\.zst HTTP/' "$log_file" 2>/dev/null | wc -l | tr -d ' '
}

wait_for_cache_server() {
  local target="${1:-${APM_CACHE_SERVER_PORT:-}}"
  local url
  case "$target" in
    http://*|https://*)
      url="$target"
      ;;
    *)
      url="http://127.0.0.1:$target/nix-cache-info"
      ;;
  esac
  local _i
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if "${CURL:-curl}" -sf "$url" >/dev/null; then
      return 0
    fi
    sleep 1
  done
  return 1
}

as_maintainer() {
  export HOME="${MAINTAINER_HOME:-/tmp}"
  export USER=root
}

as_consumer() {
  export HOME="$CONSUMER_HOME"
  export USER="$APM_CONSUMER_USER"
  mkdir -p "$HOME"
}
