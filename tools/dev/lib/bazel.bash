# shellcheck shell=bash
# Bazel development shares action results while keeping each worktree's mutable
# execution state separate. Credentials and ambient compiler flags are removed
# by the AOS launcher before Bazel starts.
aos_dev_bazel() (
  (( $# > 0 )) || aos_dev_error 'bazel requires a command and optional labels'
  local launcher identity output_parent output_base status
  launcher=$(aos_dev_nix_build_ordinary -A pkgs.aosBazelLauncher --no-out-link)
  identity=$(printf '%s\n%s\n' "$aos_dev_root" "$launcher" | sha256sum)
  identity=${identity%% *}
  output_parent="$aos_dev_cache_dir/bazel-output-bases"
  mkdir -p "$output_parent"

  local -a cache_options=()
  local -a lifecycle_options=()
  if [[ $aos_dev_mode == development ]]; then
    # Keep a bounded persistent JVM on the host for fast edit loops while
    # sharing the exact same action cache or local Unix socket as Nix builds.
    lifecycle_options=(--no-batch)
    output_base="$output_parent/$identity/output"
    if [[ $aos_dev_bazel_cache == true ]]; then
      aos_dev_cache_prepare
      cache_options+=(--cache "$aos_dev_cache_dir/bazel")
    fi
    if aos_dev_bazel_remote_active; then
      cache_options+=(--remote-socket "$(aos_dev_bazel_remote_host_socket_effective)")
      [[ ${aos_dev_bazel_remote_exec:-false} != true ]] || cache_options+=(--remote-exec)
    fi
  else
    lifecycle_options=(--batch)
    output_base=$(mktemp -d "$output_parent/qualification.XXXXXXXX")/output
    trap 'rm -rf -- "${output_base%/output}"' EXIT
  fi

  local subcommand=$1
  status=0
  if [[ $subcommand == rust-project ]]; then
    shift
    local output_path="$aos_dev_root/rust-project.json"
    local -a targets=()
    while (( $# > 0 )); do
      case $1 in
        --output)
          (( $# >= 2 )) || aos_dev_error 'bazel rust-project --output requires a path'
          output_path=$2
          shift 2
          ;;
        --output=*)
          output_path=${1#*=}
          shift
          ;;
        *)
          targets+=("$1")
          shift
          ;;
      esac
    done
    (( ${#targets[@]} > 0 )) || targets=('//crates/...')
    AOS_DEV_ROOT="$aos_dev_root" AOS_BAZEL_OUTPUT_BASE="$output_base" \
      "$launcher/bin/aos-bazel" "${cache_options[@]}" "${lifecycle_options[@]}" \
      --rust-project-output "$output_path" -- "${targets[@]}" || status=$?
    return "$status"
  fi

  AOS_DEV_ROOT="$aos_dev_root" AOS_BAZEL_OUTPUT_BASE="$output_base" \
    "$launcher/bin/aos-bazel" "${cache_options[@]}" "${lifecycle_options[@]}" -- "$@" || status=$?

  return "$status"
)
