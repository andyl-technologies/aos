# Shared host APR/APM test harness helpers.
#
# Sourced by host workflow drivers under pkgs/tools/aos/tests/. Expects the
# Nix wrapper to export:
#   AOS_SELF_PKG, AOS_BASH_PKG, AOS_COREUTILS_PKG, AOS_FINDUTILS_PKG,
#   AOS_GIT_PKG, AOS_GREP_PKG, AOS_JQ_PKG, AOS_NIX_PKG, AOS_OPENSSH_PKG,
#   AOS_PYTHON3_PKG, AOS_ZSTD_PKG

HARNESS_LABEL="${HARNESS_LABEL:-host APR/APM workflow}"
HARNESS_LOG_LABEL="${HARNESS_LOG_LABEL:-Recent host APR/APM workflow logs}"
HARNESS_GIT_AUTHOR_NAME="${HARNESS_GIT_AUTHOR_NAME:-Host Command Test}"
HARNESS_GIT_AUTHOR_EMAIL="${HARNESS_GIT_AUTHOR_EMAIL:-host-command@example.invalid}"
HARNESS_EXTRA_PATH="${HARNESS_EXTRA_PATH:-}"
HARNESS_SERVER_PIDS=()

failed_line=""
failed_command=""

record_failure() {
  local status=$?
  failed_line="$1"
  failed_command="$2"
  return "$status"
}

dump_recent_work_files() {
  if ! test -d "${work:-}"; then
    return
  fi
  printf '\n%s:\n' "$HARNESS_LOG_LABEL" >&2
  local path
  for path in $("$AOS_FINDUTILS_PKG/bin/find" "$work" -maxdepth 1 -type f -printf '%T@ %p\n' | "$AOS_COREUTILS_PKG/bin/sort" -nr | "$AOS_COREUTILS_PKG/bin/head" -20 | "$AOS_COREUTILS_PKG/bin/cut" -d ' ' -f2-); do
    printf '\n--- %s ---\n' "$path" >&2
    "$AOS_COREUTILS_PKG/bin/tail" -n 80 "$path" >&2 || true
  done
}

cleanup() {
  local status=$?
  if test "$status" -ne 0; then
    printf '\n%s failed with exit %s\n' "$HARNESS_LABEL" "$status" >&2
    if test -n "$failed_line"; then
      printf 'Failed near line %s: %s\n' "$failed_line" "$failed_command" >&2
    fi
    dump_recent_work_files
  fi
  local pid
  if test "${#HARNESS_SERVER_PIDS[@]}" -gt 0; then
    for pid in "${HARNESS_SERVER_PIDS[@]}"; do
      if test -n "$pid"; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
      fi
    done
  fi
}

print_command() {
  if test "$#" -eq 0; then
    printf '<empty>\n'
    return
  fi
  printf '%s' "$1"
  shift
  local arg
  for arg in "$@"; do
    printf ' %s' "$arg"
  done
  printf '\n'
}

log_command() {
  {
    printf '>>> '
    print_command "$@"
  } >&3
  {
    printf '>>> '
    print_command "$@"
  } >> "$work/commands.log"
}

run_clean() {
  log_command "$@"
  local clean_path="$AOS_COREUTILS_PKG/bin:$AOS_FINDUTILS_PKG/bin:$AOS_GIT_PKG/bin:$AOS_NIX_PKG/bin:$AOS_ZSTD_PKG/bin"
  if test -n "${HARNESS_EXTRA_PATH:-}"; then
    clean_path="${HARNESS_EXTRA_PATH}:$clean_path"
  fi
  local -a env_args=(
    HOME="$home"
    XDG_CONFIG_HOME="$config"
    XDG_DATA_HOME="$data"
    XDG_CACHE_HOME="$cache"
    AOS_PROFILE_ROOT="$profile_root"
    AOS_ROOT="$aos_root"
    AOS_NIX_STORE_DIR="$store_dir"
    AOS_NIX_STATE_DIR="$state_dir"
    NIX_REMOTE=""
    NIX_CONF_DIR="$nix_conf"
    GIT_CONFIG_NOSYSTEM=1
    GIT_AUTHOR_NAME="$HARNESS_GIT_AUTHOR_NAME"
    GIT_AUTHOR_EMAIL="$HARNESS_GIT_AUTHOR_EMAIL"
    GIT_COMMITTER_NAME="$HARNESS_GIT_AUTHOR_NAME"
    GIT_COMMITTER_EMAIL="$HARNESS_GIT_AUTHOR_EMAIL"
    PATH="$clean_path"
  )
  if test -n "${system_config:-}"; then
    env_args+=(APM_SYSTEM_CONFIG_DIR="$system_config")
  fi
  env -i "${env_args[@]}" "$@"
}

run_without_git_identity() {
  log_command "$@"
  local clean_path="$AOS_COREUTILS_PKG/bin:$AOS_FINDUTILS_PKG/bin:$AOS_GIT_PKG/bin:$AOS_NIX_PKG/bin:$AOS_ZSTD_PKG/bin"
  if test -n "${HARNESS_EXTRA_PATH:-}"; then
    clean_path="${HARNESS_EXTRA_PATH}:$clean_path"
  fi
  local -a env_args=(
    HOME="$home"
    XDG_CONFIG_HOME="$config"
    XDG_DATA_HOME="$data"
    XDG_CACHE_HOME="$cache"
    AOS_PROFILE_ROOT="$profile_root"
    AOS_ROOT="$aos_root"
    AOS_NIX_STORE_DIR="$store_dir"
    AOS_NIX_STATE_DIR="$state_dir"
    NIX_REMOTE=""
    NIX_CONF_DIR="$nix_conf"
    GIT_CONFIG_NOSYSTEM=1
    PATH="$clean_path"
  )
  if test -n "${system_config:-}"; then
    env_args+=(APM_SYSTEM_CONFIG_DIR="$system_config")
  fi
  env -i "${env_args[@]}" "$@"
}

assert_path_absent() {
  local path="$1"
  if test -e "$path"; then
    find "$path" -maxdepth 2 -print
    exit 1
  fi
}

assert_no_profile() {
  assert_path_absent "$profile"
  assert_path_absent "$default_profile"
}

assert_default_profile_absent() {
  assert_path_absent "$default_profile"
}

assert_default_system_config_unused() {
  if "$AOS_FINDUTILS_PKG/bin/find" "$system_config" -mindepth 1 -print -quit | "$AOS_GREP_PKG/bin/grep" -q .; then
    "$AOS_FINDUTILS_PKG/bin/find" "$system_config" -mindepth 1 -maxdepth 3 -print
    exit 1
  fi
}

profile_generation_count() {
  if test -d "$profile"; then
    find "$profile" -maxdepth 1 -type d -name 'gen-*' | wc -l | tr -d ' '
  else
    printf '0'
  fi
}

nix_store() {
  env \
    NIX_REMOTE="" \
    NIX_CONF_DIR="$nix_conf" \
    NIX_STORE_DIR="$store_dir" \
    NIX_STATE_DIR="$state_dir" \
    PATH="$AOS_COREUTILS_PKG/bin:$AOS_FINDUTILS_PKG/bin:$AOS_NIX_PKG/bin:$AOS_ZSTD_PKG/bin" \
    nix-store "$@"
}

nix_build() {
  env \
    HOME="$home" \
    XDG_CACHE_HOME="$cache" \
    NIX_REMOTE="" \
    NIX_CONF_DIR="$nix_conf" \
    NIX_STORE_DIR="$store_dir" \
    NIX_STATE_DIR="$state_dir" \
    NIX_LOG_DIR="$state_dir/log/nix" \
    PATH="$AOS_COREUTILS_PKG/bin:$AOS_FINDUTILS_PKG/bin:$AOS_NIX_PKG/bin:$AOS_ZSTD_PKG/bin" \
    nix-build "$@"
}

# Start a loopback static HTTP server for a cache or registry tree and register
# its PID for automatic teardown in cleanup().
# Usage: start_cache_server <port> <directory> <log-file> [pid-var-name]
start_cache_server() {
  local port="$1"
  local directory="$2"
  local log_file="$3"
  local pid_var="${4:-}"
  local pid=""

  PYTHONUNBUFFERED=1 "$AOS_PYTHON3_PKG/bin/python3" -m http.server "$port" \
    --bind 127.0.0.1 --directory "$directory" \
    > "$log_file" 2>&1 &
  pid=$!
  "$AOS_COREUTILS_PKG/bin/sleep" 1
  if ! kill -0 "$pid" 2>/dev/null; then
    cat "$log_file"
    exit 1
  fi
  HARNESS_SERVER_PIDS+=("$pid")
  if test -n "$pid_var"; then
    printf -v "$pid_var" '%s' "$pid"
  fi
}

# Initialize an isolated scratch tree, daemonless Nix database, and traps.
# Usage: init_host_harness <work-subdir>
init_host_harness() {
  local subdir="$1"

  work="$TMPDIR/$subdir"
  home="$work/home"
  config="$work/config"
  data="$work/share"
  cache="$work/cache"
  profile_root="$work/profiles"
  aos_root="$work/aos-root"
  store_dir="$aos_root/store"
  state_dir="$aos_root/var/nix"
  nix_conf="$work/nix-conf"

  mkdir -p \
    "$home" "$config" "$data" "$cache" "$cache/nix" \
    "$profile_root" "$store_dir" "$state_dir/db" \
    "$state_dir/gcroots" "$state_dir/log/nix" "$nix_conf"

  cat > "$nix_conf/nix.conf" << NIXCONF
experimental-features = nix-command
sandbox = false
substituters =
NIXCONF

  # Keep harness tracing out of command output files that intentionally
  # capture stderr with 2>&1.
  exec 3>&2
  trap 'record_failure "$LINENO" "$BASH_COMMAND"' ERR
  trap cleanup EXIT

  nix_store --init > "$work/nix-store-init.out" 2>&1
}
