# Derivations see stable backend paths inside the sandbox, independent of the
# host cache root. Prefer XDG storage when Nix can reach its parents. Private
# homes use the existing /var/tmp layout without requiring sudo or a mount.
aos_dev_default_cache_dir() {
  local candidate=${XDG_CACHE_HOME:-$HOME/.cache}/aos-dev parent mode
  parent=${candidate%/*}
  while [[ $parent == /* && $parent != / ]]; do
    if [[ -e $parent ]]; then
      mode=$(stat -Lc '%a' "$parent" 2>/dev/null) || break
      # Every Nix build UID must be able to traverse the source. A configured
      # group/ACL or host bind alias can instead be selected explicitly with
      # AOS_DEV_CACHE_DIR; do not guess membership or change home permissions.
      [[ $mode =~ ^[0-7]+$ ]] && (( (8#$mode & 1) != 0 )) || break
    fi
    parent=${parent%/*}
    [[ -n $parent ]] || parent=/
  done
  if [[ $parent == / ]]; then
    printf '%s\n' "$candidate"
  else
    printf '/var/tmp/aos-dev-cache-%s\n' "$(id -u)"
  fi
}

aos_dev_cache_dir=${AOS_DEV_CACHE_DIR:-$(aos_dev_default_cache_dir)}
aos_dev_image_cache_path=${AOS_DEV_IMAGE_CACHE_DIR:-/aos-build-cache/images}
aos_dev_go_cache_path=${AOS_DEV_GO_CACHE_DIR:-/aos-build-cache/go}
aos_dev_bazel_cache_path=${AOS_DEV_BAZEL_CACHE_DIR:-/aos-build-cache/bazel}
aos_dev_bazel_remote_socket_path=${AOS_DEV_BAZEL_REMOTE_SOCKET:-/aos-build-cache/bazel-remote.sock}
aos_dev_rust_cache_path=${AOS_DEV_RUST_TARGET_DIR:-/aos-build-cache/rust}
aos_dev_accache_path=${AOS_DEV_ACCACHE_DIR:-/aos-build-cache/accache}
aos_dev_accache_state_path=${AOS_DEV_ACCACHE_STATE_DIR:-/aos-build-cache/accache-state}

aos_dev_bazel_remote_host_socket_effective() {
  printf '%s\n' "${aos_dev_bazel_remote_host_socket:-$aos_dev_cache_dir/bazel-remote.sock}"
}

aos_dev_bazel_remote_active() {
  local mode=${aos_dev_bazel_remote:-auto}
  [[ ${aos_dev_mode:-development} != release && $mode != false ]] || return 1
  local host_socket
  host_socket=$(aos_dev_bazel_remote_host_socket_effective)
  if [[ $mode == true ]]; then
    [[ $host_socket == /* && $host_socket != *' '* ]] || \
      aos_dev_error "Bazel remote socket path must be an absolute path without spaces: $host_socket"
    [[ -S $host_socket ]] || \
      aos_dev_error "Bazel remote backend socket not found at '$host_socket'"
    return 0
  fi
  [[ $host_socket == /* && $host_socket != *' '* && -S $host_socket ]]
}

aos_dev_cache_validate_sandbox_paths() {
  # Each backend is mounted separately. A developer may choose the exact path
  # that the corresponding language builder sees inside the Nix sandbox.
  local path other
  local -a cache_paths=("$aos_dev_go_cache_path" "$aos_dev_bazel_cache_path" "$aos_dev_rust_cache_path")
  if [[ ${aos_dev_accache:-false} == true ]]; then
    cache_paths+=("$aos_dev_accache_path" "$aos_dev_accache_state_path")
  fi
  [[ ${aos_dev_image_cache:-false} != true ]] || cache_paths+=("$aos_dev_image_cache_path")
  if aos_dev_bazel_remote_active; then
    cache_paths+=("$aos_dev_bazel_remote_socket_path")
  fi
  local index other_index
  for ((index = 0; index < ${#cache_paths[@]}; index++)); do
    for ((other_index = index + 1; other_index < ${#cache_paths[@]}; other_index++)); do
      [[ ${cache_paths[index]} != "${cache_paths[other_index]}" ]] || aos_dev_error 'sandbox cache paths must be distinct'
    done
  done
  for path in "${cache_paths[@]}"; do
    for other in "${cache_paths[@]}"; do
      [[ $path == "$other" || $path != "$other/"* ]] || aos_dev_error 'sandbox cache paths must not be nested'
    done
    [[ $path == /* && $path != / && $path != /nix && $path != /nix/* && \
       ! $path =~ [[:space:]] && $path != *'/../'* && $path != *'/./'* && \
       $path != */.. && $path != */. ]] || \
      aos_dev_error "sandbox cache path must be an absolute path without spaces or dot segments: $path"
  done
}

aos_dev_cache_check_nix() {
  # sandbox-paths is restricted by the daemon. A client setting from an
  # untrusted user is silently ignored, so check the configured local policy
  # before asking the daemon to build. The daemon remains the final authority.
  local configuration trusted paths username group mapping backend sandbox_path
  local -a mappings=()
  aos_dev_cache_validate_sandbox_paths
  for backend in go bazel rust accache accache-state images; do
    case $backend in
      images) sandbox_path=$aos_dev_image_cache_path; [[ ${aos_dev_image_cache:-false} == true ]] || continue ;;
      accache) sandbox_path=$aos_dev_accache_path; [[ ${aos_dev_accache:-false} == true ]] || continue ;;
      accache-state) sandbox_path=$aos_dev_accache_state_path; [[ ${aos_dev_accache:-false} == true ]] || continue ;;
      go) sandbox_path=$aos_dev_go_cache_path; [[ ${1:-} == all || $aos_dev_go_cache == true ]] || continue ;;
      bazel) sandbox_path=$aos_dev_bazel_cache_path; [[ ${1:-} == all || $aos_dev_bazel_cache == true ]] || continue ;;
      rust) sandbox_path=$aos_dev_rust_cache_path; [[ ${1:-} == all || $aos_dev_rust_target_cache == true ]] || continue ;;
    esac
    mappings+=("$sandbox_path=$aos_dev_cache_dir/$backend")
  done
  if aos_dev_bazel_remote_active; then
    mappings+=("$aos_dev_bazel_remote_socket_path=$(aos_dev_bazel_remote_host_socket_effective)")
  fi
  configuration=$(nix config show 2>/dev/null) || \
    configuration=$(nix show-config 2>/dev/null) || \
    aos_dev_error 'cannot read Nix daemon configuration'
  trusted=$(printf '%s\n' "$configuration" | sed -n 's/^trusted-users = //p')
  paths=$(printf '%s\n' "$configuration" | sed -n 's/^sandbox-paths = //p')
  username=$(id -un)
  aos_dev_cache_nix_options=()

  # Trusted users can request the mount per invocation. This keeps release
  # and qualification sandboxes free of the cache path.
  if [[ $(id -u) == 0 || " $trusted " == *" $username "* || " $trusted " == *" * "* ]]; then
    aos_dev_cache_nix_options=(--option extra-sandbox-paths "${mappings[*]}")
    return
  fi

  for group in $(id -Gn); do
    if [[ " $trusted " == *" @$group "* ]]; then
      aos_dev_cache_nix_options=(--option extra-sandbox-paths "${mappings[*]}")
      return
    fi
  done

  # A static daemon mount is a fallback for developers who cannot be trusted
  # users. Accept the earlier single-root mount for its default child paths,
  # so existing daemon configuration continues to work during migration.
  local bazel_remote_active=false
  if aos_dev_bazel_remote_active; then
    bazel_remote_active=true
  fi
  if [[ $aos_dev_go_cache_path == /aos-build-cache/go && \
     $aos_dev_bazel_cache_path == /aos-build-cache/bazel && \
     $aos_dev_rust_cache_path == /aos-build-cache/rust && \
     ( ${aos_dev_image_cache:-false} == false || $aos_dev_image_cache_path == /aos-build-cache/images ) && \
     ( ${aos_dev_accache:-false} == false || ( $aos_dev_accache_path == /aos-build-cache/accache && \
     $aos_dev_accache_state_path == /aos-build-cache/accache-state ) ) && \
     ( $bazel_remote_active == false || ( $aos_dev_bazel_remote_socket_path == /aos-build-cache/bazel-remote.sock && \
     $(aos_dev_bazel_remote_host_socket_effective) == "$aos_dev_cache_dir/bazel-remote.sock" ) ) && \
     " $paths " == *" /aos-build-cache=$aos_dev_cache_dir "* ]]; then
    return
  fi

  # Per-backend static mounts are visible in every sandbox on that daemon.
  for mapping in "${mappings[@]}"; do
    [[ " $paths " == *" $mapping "* ]] || \
      aos_dev_error "Nix daemon rejected client sandbox paths for '$username'; ask an administrator to trust this user or add '$mapping' to daemon sandbox-paths"
  done
}

aos_dev_cache_prepare() {
  # Validate before mkdir/chmod so an accidental broad path or symlink cannot
  # turn cache initialization into a host filesystem permission change.
  [[ $aos_dev_cache_dir == /* ]] || aos_dev_error 'AOS_DEV_CACHE_DIR must be an absolute path'
  [[ $aos_dev_cache_dir != *' '* ]] || aos_dev_error 'cache path cannot contain spaces'
  [[ $aos_dev_cache_dir != / && $aos_dev_cache_dir != /tmp && \
     $aos_dev_cache_dir != /var/tmp && $aos_dev_cache_dir != "$HOME" && \
     $aos_dev_cache_dir != "$HOME/.cache" ]] || \
    aos_dev_error 'AOS_DEV_CACHE_DIR is too broad for cache setup'

  local path
  for path in "$aos_dev_cache_dir" "$aos_dev_cache_dir/go" "$aos_dev_cache_dir/bazel" \
      "$aos_dev_cache_dir/images" "$aos_dev_cache_dir/rust" "$aos_dev_cache_dir/accache" "$aos_dev_cache_dir/accache-state"; do
    [[ ! -L $path ]] || aos_dev_error "cache setup refuses symlink: $path"
    # /var/tmp is shared. Refuse a path pre-created by another user instead
    # of changing its mode.
    [[ ! -e $path || -O $path ]] || aos_dev_error "cache setup refuses path owned by another user: $path"
  done

  aos_dev_require_command setfacl
  aos_dev_require_command getfacl
  mkdir -p "$aos_dev_cache_dir"/{go,bazel,rust,accache,accache-state,images}
  # Nix builds run under different nixbld UIDs. All artifact trees must
  # support writers from all of those users.
  # Default ACLs make new cache entries writable across UIDs without changing
  # the build's umask. A permissive build umask also changes test fixtures and
  # can invalidate tests that check private credential directories.
  chmod 0755 "$aos_dev_cache_dir"
  chmod 0777 "$aos_dev_cache_dir/"{go,bazel,rust,accache,accache-state,images}
  for path in "$aos_dev_cache_dir/"{go,bazel,rust,accache,accache-state,images}; do
    if ! aos_dev_cache_has_default_acl "$path" && \
        [[ -n $(find "$path" -mindepth 1 ! -name '.aos-cache.lock' -print -quit) ]]; then
      aos_dev_error "existing cache entries under '$path' lack inherited permissions; run cache clear ${path##*/}, then cache init"
    fi
    setfacl -m d:u::rwx,d:g::rwx,d:o::rwx "$path" || \
      aos_dev_error "cannot set default ACL on '$path'; shared builds need filesystem ACL support"
  done
}

aos_dev_cache_has_default_acl() {
  local acl
  acl=$(getfacl -cp -- "$1" 2>/dev/null) || return 1
  [[ $acl == *'default:user::rwx'* && \
     $acl == *'default:group::rwx'* && \
     $acl == *'default:other::rwx'* ]]
}

aos_dev_cache_verify_mount() {
  aos_dev_require_command nix-build

  # Use the source bootstrap shell and coreutils, whose closure is much
  # smaller than the current AOS toolchain.
  aos_dev_cache_probe_once
  # A realized output alone can hide a mount that has since become inaccessible.
  aos_dev_cache_probe_once --check
}

aos_dev_cache_probe_once() {
  aos_dev_configure_nix
  local log status interrupted=false
  local -a compiler_probe_options=()
  if [[ ${aos_dev_accache:-false} == true ]]; then
    compiler_probe_options=(--argstr accacheCacheDir "$aos_dev_accache_path"
      --argstr accacheStateDir "$aos_dev_accache_state_path")
  fi
  log=$(mktemp)
  local quoted_log old_exit_trap
  printf -v quoted_log '%q' "$log"
  old_exit_trap=$(trap -p EXIT)
  trap "rm -f -- $quoted_log" EXIT RETURN

  # Nix may report a user interruption with exit status 1 instead of 130.
  # Keep its diagnostics live and inspect the message before reporting the
  # failure. Redirect stdout after duplicating stderr into the pipe.
  if nix-build "$aos_dev_root/tools/dev/cache-mount-smoke.nix" \
      --argstr goCacheDir "$aos_dev_go_cache_path" \
      --argstr bazelCacheDir "$aos_dev_bazel_cache_path" \
      --argstr rustCacheDir "$aos_dev_rust_cache_path" \
      "${compiler_probe_options[@]}" "$@" --no-out-link "${aos_dev_cache_nix_options[@]}" \
      2>&1 >/dev/null | tee "$log" >&2; then
    rm -f -- "$log"
    trap - RETURN
    eval "${old_exit_trap:-trap - EXIT}"
    return 0
  else
    status=$?
  fi

  if grep -Fq 'interrupted by the user' "$log"; then
    interrupted=true
  fi
  rm -f -- "$log"
  trap - RETURN
  eval "${old_exit_trap:-trap - EXIT}"
  aos_dev_cache_probe_error "$status" "$interrupted"
  return "$status"
}

aos_dev_cache_probe_error() {
  local status=$1 interrupted=${2:-false}
  if [[ $interrupted == true ]] || (( status == 130 || status == 143 )); then
    printf 'aos-dev: sandbox probe interrupted (nix-build exit status %s)\n' "$status" >&2
  else
    printf 'aos-dev: sandbox probe failed (nix-build exit status %s); inspect the Nix error above\n' "$status" >&2
  fi
}

aos_dev_cache_command() {
  # Init and doctor check daemon mount policy; local maintenance can still run
  # when the Nix daemon is unavailable.
  local action=${1:-doctor}
  case $action in
    init)
      aos_dev_cache_check_nix all
      aos_dev_cache_prepare
      printf 'Shared caches ready in %s\n' "$aos_dev_cache_dir"
      ;;
    doctor)
      aos_dev_cache_check_nix all
      printf 'Cache directory: %s\n' "$aos_dev_cache_dir"
      [[ -d $aos_dev_cache_dir ]] || aos_dev_error 'run cache init first'
      [[ -w $aos_dev_cache_dir ]] || aos_dev_error 'cache directory is not writable'
      aos_dev_require_command getfacl
      local -a doctor_paths=("$aos_dev_cache_dir/"{go,bazel,rust})
      if [[ ${aos_dev_accache:-false} == true ]]; then
        doctor_paths+=("$aos_dev_cache_dir/"{accache,accache-state})
      fi
      [[ ${aos_dev_image_cache:-false} != true ]] || doctor_paths+=("$aos_dev_cache_dir/images")
      for path in "${doctor_paths[@]}"; do
        aos_dev_cache_has_default_acl "$path" || \
          aos_dev_error "shared cache permissions are incomplete at '$path'; run cache init"
      done
      printf 'Go, Bazel, and Rust cache directories and ACLs are ready.\n'
      printf 'Run cache verify-mount for an optional Nix sandbox probe.\n'
      ;;
    verify-mount)
      [[ $# == 1 ]] || aos_dev_error 'cache verify-mount accepts no arguments'
      aos_dev_cache_check_nix all
      aos_dev_cache_verify_mount
      printf 'Nix build users can write the shared cache.\n'
      ;;
    status)
      aos_dev_cache_usage
      ;;
    usage) aos_dev_cache_usage ;;
    prune) shift; aos_dev_cache_prune "$@" ;;
    clear) shift; aos_dev_cache_clear "$@" ;;
    images)
      shift
      case ${1:-status} in
        status|prune)
          local image_driver
          image_driver=$(aos_dev_nix_build_ordinary -A pkgs.aos-test-driver --no-out-link)
          "$image_driver/bin/aos-test-image-cache" "${1:-status}" "$aos_dev_cache_dir/images" "${@:2}"
          ;;
        *) aos_dev_error 'cache images accepts status or prune [--days N] [--max-gib N]' ;;
      esac
      ;;
    go|bazel|rust|accache) aos_dev_cache_backend_command "$action" "${@:2}" ;;
    bazel-remote) shift; aos_dev_cache_bazel_remote_command "$@" ;;
    *) aos_dev_error "unknown cache command '$action'" ;;
  esac
}

aos_dev_cache_bazel_remote_pid_file() {
  printf '%s/bazel-remote.pid\n' "$aos_dev_cache_dir"
}

aos_dev_cache_bazel_remote_log_file() {
  printf '%s/bazel-remote.log\n' "$aos_dev_cache_dir"
}

aos_dev_pid_start_time() {
  local pid=$1 stat rest
  local -a fields=()
  [[ -r /proc/$pid/stat ]] || return 1
  IFS= read -r stat < "/proc/$pid/stat" || return 1
  # Field 2 is `(comm)` and may contain spaces or parentheses; field 22
  # (starttime) is index 19 after the final closing parenthesis.
  rest=${stat##*')'}
  read -r -a fields <<< "$rest"
  [[ ${#fields[@]} -gt 19 && ${fields[19]} =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "${fields[19]}"
}

aos_dev_cache_bazel_remote_running_pid() {
  local pid_file pid expected_start='' actual_start='' comm=''
  pid_file=$(aos_dev_cache_bazel_remote_pid_file)
  [[ -f $pid_file ]] || return 1
  read -r pid expected_start _ < "$pid_file" 2>/dev/null || return 1
  [[ $pid =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null || return 1
  if [[ -r /proc/$pid/comm ]]; then
    IFS= read -r comm < "/proc/$pid/comm" 2>/dev/null || return 1
    [[ $comm == aos-reapi-local ]] || return 1
  fi
  if [[ -n $expected_start ]]; then
    actual_start=$(aos_dev_pid_start_time "$pid" 2>/dev/null || true)
    [[ -n $actual_start && $actual_start == "$expected_start" ]] || return 1
  fi
  printf '%s\n' "$pid"
}

aos_dev_cache_bazel_remote_command() {
  local subcommand=${1:-status}
  shift || true
  local socket pid_file log_file pid start_time=''
  socket=$(aos_dev_bazel_remote_host_socket_effective)
  pid_file=$(aos_dev_cache_bazel_remote_pid_file)
  log_file=$(aos_dev_cache_bazel_remote_log_file)

  case $subcommand in
    start)
      local enable_exec=false
      local jobs=""
      local max_size_gib=""
      while (( $# > 0 )); do
        case $1 in
          --exec) enable_exec=true; shift ;;
          --socket)
            (( $# >= 2 )) || aos_dev_error 'cache bazel-remote start --socket requires a path'
            socket=$2; shift 2 ;;
          --socket=*) socket=${1#*=}; shift ;;
          --jobs)
            (( $# >= 2 )) || aos_dev_error 'cache bazel-remote start --jobs requires a count'
            jobs=$2; shift 2 ;;
          --jobs=*) jobs=${1#*=}; shift ;;
          --max-size-gib)
            (( $# >= 2 )) || aos_dev_error 'cache bazel-remote start --max-size-gib requires a number'
            max_size_gib=$2; shift 2 ;;
          --max-size-gib=*) max_size_gib=${1#*=}; shift ;;
          *) aos_dev_error "unknown option '$1' for cache bazel-remote start" ;;
        esac
      done
      if pid=$(aos_dev_cache_bazel_remote_running_pid); then
        printf 'Local REAPI daemon already running (pid %s) at %s\n' "$pid" "$socket"
        return 0
      fi
      aos_dev_cache_prepare
      local daemon_pkg
      daemon_pkg=$(aos_dev_nix_build_ordinary -A pkgs.aos-reapi-local --no-out-link)
      local -a daemon_args=(
        --socket "$socket"
        --cache-dir "$aos_dev_cache_dir/bazel-reapi"
      )
      [[ -z $jobs ]] || daemon_args+=(--jobs "$jobs")
      [[ $enable_exec != true ]] || daemon_args+=(--enable-execution)
      [[ -z $max_size_gib ]] || daemon_args+=(--max-size-gib "$max_size_gib")

      rm -f "$socket" "$pid_file"
      nohup "$daemon_pkg/bin/aos-reapi-local" "${daemon_args[@]}" >"$log_file" 2>&1 </dev/null &
      pid=$!
      start_time=$(aos_dev_pid_start_time "$pid" 2>/dev/null || true)
      if [[ -n $start_time ]]; then
        printf '%s %s\n' "$pid" "$start_time" > "$pid_file"
      else
        printf '%s\n' "$pid" > "$pid_file"
      fi

      local attempt
      for ((attempt = 0; attempt < 100; attempt++)); do
        if [[ -S $socket ]]; then
          printf 'Local REAPI daemon listening (pid %s) at %s\n' "$pid" "$socket"
          return 0
        fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.05
      done
      rm -f "$pid_file"
      aos_dev_error "local REAPI daemon failed to bind '$socket'; inspect '$log_file'"
      ;;
    stop)
      while (( $# > 0 )); do
        case $1 in
          --socket)
            (( $# >= 2 )) || aos_dev_error 'cache bazel-remote stop --socket requires a path'
            socket=$2; shift 2 ;;
          --socket=*) socket=${1#*=}; shift ;;
          *) aos_dev_error "unknown option '$1' for cache bazel-remote stop" ;;
        esac
      done
      if pid=$(aos_dev_cache_bazel_remote_running_pid); then
        kill "$pid" 2>/dev/null || true
        local attempt
        for ((attempt = 0; attempt < 50; attempt++)); do
          kill -0 "$pid" 2>/dev/null || break
          sleep 0.05
        done
        if kill -0 "$pid" 2>/dev/null; then
          aos_dev_error "local REAPI daemon (pid $pid) did not exit after SIGTERM"
        fi
        rm -f "$pid_file" "$socket"
        printf 'Stopped local REAPI daemon (pid %s)\n' "$pid"
      else
        rm -f "$pid_file" "$socket"
        printf 'Local REAPI daemon is not running\n'
      fi
      ;;
    status)
      while (( $# > 0 )); do
        case $1 in
          --socket)
            (( $# >= 2 )) || aos_dev_error 'cache bazel-remote status --socket requires a path'
            socket=$2; shift 2 ;;
          --socket=*) socket=${1#*=}; shift ;;
          *) aos_dev_error "unknown option '$1' for cache bazel-remote status" ;;
        esac
      done
      if pid=$(aos_dev_cache_bazel_remote_running_pid) && [[ -S $socket ]]; then
        printf 'running pid=%s socket=%s log=%s\n' "$pid" "$socket" "$log_file"
      else
        printf 'stopped socket=%s\n' "$socket"
        return 1
      fi
      ;;
    help|--help|-h)
      printf 'Usage: aos-dev cache bazel-remote <start|stop|status> [--exec] [--socket PATH] [--jobs N] [--max-size-gib N]\n'
      ;;
    *)
      aos_dev_error "unknown cache bazel-remote command '$subcommand' (expected start, stop, or status)"
      ;;
  esac
}
