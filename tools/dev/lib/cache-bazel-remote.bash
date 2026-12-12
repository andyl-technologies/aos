# shellcheck shell=bash
# Local Bazel REAPI daemon lifecycle (start, stop, status) backed by
# pkgs.aos-reapi-local.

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
