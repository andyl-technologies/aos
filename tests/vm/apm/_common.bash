# Shared Nix store-validity and deletion helpers for APM/APR VM tests.
# Embedded by tests/vm/apm/fixtures.nix via setupPreamble.

assert_store_valid() {
  local path="$1"
  local label="$2"
  local prefix="${APM_STORE_LOG_PREFIX:-apm}"
  if nix-store --check-validity "$path" > "/tmp/$prefix-valid-$label.out" 2>&1; then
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
  if nix-store --check-validity "$path" > "/tmp/$prefix-missing-$label.out" 2>&1; then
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
  if [ "${APM_DELETE_REFERRERS:-0}" = "1" ]; then
    # Retained publication inventories also refer to the unused payload.
    # Remove its fixture referrers so this test exercises a real download.
    local -a referring_paths
    local referrers_file="/tmp/$prefix-referrers-$label"
    nix-store --query --referrers-closure "$path" > "$referrers_file"
    mapfile -t referring_paths < "$referrers_file"
    rm -f "$referrers_file"
    if nix-store --delete --ignore-liveness "${referring_paths[@]}" > "/tmp/$prefix-delete-$label.out" 2>&1; then
      pass "$label deleted before apm download"
    else
      cat "/tmp/$prefix-delete-$label.out"
      fail "$label should be deletable before apm download"
      return 1
    fi
  else
    if nix-store --delete --ignore-liveness "$path" > "/tmp/$prefix-delete-$label.out" 2>&1; then
      pass "$label deleted before apm download"
    else
      cat "/tmp/$prefix-delete-$label.out"
      fail "$label should be deletable before apm download"
      return 1
    fi
  fi
  assert_store_missing "$path" "$label"
}
