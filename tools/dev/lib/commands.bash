# shellcheck shell=bash
aos_dev_build() {
  local category=${1:-} name=${2:-}
  [[ -n $category && -n $name ]] || aos_dev_error 'build requires a category and target name'
  shift 2
  category=$(aos_dev_category "$category") || aos_dev_error "unknown target category '$category'"

  # Validate cross-only roots against the same package set that Nix will build.
  local cross_system= argument_index
  local -a build_args=("$@")
  for ((argument_index = 0; argument_index < ${#build_args[@]}; argument_index++)); do
    if [[ ${build_args[argument_index]} == --argstr && ${build_args[argument_index + 1]:-} == crossSystem ]]; then
      cross_system=${build_args[argument_index + 2]:-}
    fi
  done
  aos_dev_validate_target "$category" "$name" "$cross_system"

  local attr
  attr=$(aos_dev_target_attr "$category" "$name")
  aos_dev_nix_build -A "$attr" "$@"
}

aos_dev_run() {
  aos_dev_configure_nix

  case ${1:-} in
    aos|apm|apr)
      local tool=$1
      shift
      aos_dev_run_tool "$tool" "$@"
      return
      ;;
  esac

  local category=${1:-} name=${2:-}
  [[ -n $category && -n $name ]] || aos_dev_error 'run requires a category and target name'
  shift 2
  category=$(aos_dev_category "$category") || aos_dev_error "unknown run category '$category'"

  if [[ $category == packages && ( $name == aos || $name == apm || $name == apr ) ]]; then
    aos_dev_run_tool "$name" "$@"
    return
  fi

  if [[ $category == images ]]; then
    # A qcow2 image is run by the AOS VM CLI, which is itself a Nix package.
    # The image uses the selected build mode; its CLI retains production identity.
    [[ $name == *:qcow2 ]] || aos_dev_error 'VM run requires a qcow2 image'
    local image
    image=$(aos_dev_build image "$name" --no-out-link)
    # The AOS VM command accepts a built disk image and its own run flags.
    local vm
    vm=$(aos_dev_nix_build_ordinary -A pkgs.aos-vm --no-out-link)
    exec "$vm/bin/aos" vm run "$image/aos-${name%%:*}.qcow2" "$@"
  fi

  if [[ $category == containers ]]; then
    # Docker archives carry their own RepoTags. Read the built archive instead
    # of guessing a tag from the friendly target name.
    local variant=${name%%:*}
    local archive docker
    archive=$(aos_dev_build container "$variant:docker" --no-out-link)
    docker=$(aos_dev_nix_build -A pkgs.docker --no-out-link)
    local jq_tool reference
    jq_tool=$(aos_dev_nix_build -A pkgs.jq --no-out-link)
    reference=$("$jq_tool/bin/jq" -r '.[0].RepoTags[0]' "$archive/manifest.json")
    local -a docker_options=() command_args=()
    # Options before -- belong to docker run; the rest is the container's
    # command. Arrays preserve arguments containing spaces and empty strings.
    while (( $# > 0 )); do
      if [[ $1 == -- ]]; then
        shift
        command_args=("$@")
        break
      fi
      docker_options+=("$1")
      shift
    done
    "$docker/bin/docker" load -i "$archive/image.docker.tar" >&2
    exec "$docker/bin/docker" run --rm "${docker_options[@]}" "$reference" "${command_args[@]}"
  fi

  [[ $category == packages ]] || aos_dev_error 'run supports packages, images, and containers'
  local output
  output=$(aos_dev_build package "$name" --no-out-link)
  if [[ -x $output/bin/$name ]]; then
    exec "$output/bin/$name" "$@"
  fi

  local -a programs=("$output"/bin/*)
  # A package whose executable differs from its attr name is runnable when
  # it exposes exactly one program; multiple programs need an explicit path.
  [[ ${#programs[@]} == 1 && -x ${programs[0]} ]] || \
    aos_dev_error "cannot select a program in $output/bin; run an executable there explicitly"
  exec "${programs[0]}" "$@"
}

aos_dev_run_tool() {
  local tool=$1 attr=pkgs.aos output
  shift
  if [[ $tool != aos ]]; then
    attr+=".$tool"
  fi

  output=$(aos_dev_nix_build_ordinary -A "$attr" --no-out-link)
  exec "$output/bin/$tool" "$@"
}

aos_dev_all() {
  # CI and pre-commit entry points use the same target resolvers as ad-hoc
  # commands, avoiding a second hard-coded list of image/container attrs.
  local category=${1:-}
  [[ -n $category ]] || aos_dev_error 'all requires a category'
  shift
  case $category in
    packages) aos_dev_nix_build -A allPackages "$@" ;;
    checks) aos_dev_nix_build -A allChecks "$@" ;;
    builds) aos_dev_all_builds "$@" ;;
    format) aos_dev_fmt all --check "$@" ;;
    sources) aos_dev_check_sources "$@" ;;
    ci)
      aos_dev_check_sources
      aos_dev_fmt all --check
      aos_dev_nix_build -A checks.eval "$@"
      aos_dev_all_builds "$@"
      aos_dev_nix_build -A allChecks "$@"
      ;;
    *) aos_dev_error 'all requires packages, checks, builds, format, sources, or ci' ;;
  esac
}

aos_dev_check_sources() {
  (($# == 0)) || aos_dev_error 'all sources takes no arguments'

  # Path-based Nix sources copy ignored files from the working tree, so a
  # build can pass locally while the commit lacks a file it needs. Reject
  # source-shaped files that ignore rules hide from Git, tracked or not.
  git -C "$aos_dev_root" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
    || aos_dev_error 'all sources requires a Git checkout'

  # Pathspec exclusions keep Git from walking Cargo target directories.
  local hidden path
  hidden=$(
    git -C "$aos_dev_root" ls-files --cached --others --ignored --exclude-standard -- \
      '*.rs' '*.nix' '*Cargo.toml' \
      ':(exclude)crates/target' ':(exclude)cli/target' \
      ':(exclude).claude' ':(exclude).worktrees' ':(exclude).direnv'
  ) || aos_dev_error 'cannot list ignored source files'

  if [[ -n $hidden ]]; then
    printf 'aos-dev: ignore rules hide these source files from Git:\n' >&2
    while IFS= read -r path; do
      printf '  %s\n' "$path" >&2
    done <<< "$hidden"
    exit 1
  fi
}

aos_dev_all_builds() {
  # The package aggregate is one derivation; images and containers are separate
  # roots and must be requested individually to exercise their output builders.
  aos_dev_nix_build -A allPackages --no-out-link "$@"

  local target entries attr
  entries=$(aos_dev_list images)
  while IFS= read -r target; do
    [[ -n $target ]] || continue
    attr=$(aos_dev_target_attr images "$target")
    aos_dev_nix_build -A "$attr" --no-out-link "$@"
  done <<< "$entries"

  entries=$(aos_dev_list containers)
  while IFS= read -r target; do
    [[ -n $target ]] || continue
    attr=$(aos_dev_target_attr containers "$target")
    aos_dev_nix_build -A "$attr" --no-out-link "$@"
  done <<< "$entries"

  entries=$(aos_dev_list builds)
  while IFS= read -r target; do
    # Other build outputs may be metadata or checks. The aggregate build
    # target covers system roots and unsigned image assembly explicitly.
    [[ $target == *:toplevel || $target == *:unsignedImageAssembly ]] || continue
    attr=$(aos_dev_target_attr builds "$target")
    aos_dev_nix_build -A "$attr" --no-out-link "$@"
  done <<< "$entries"
}

aos_dev_cargo() {
  # Resolve only the Cargo shell. Flake command lookup enumerates the much
  # larger package output set before reaching devShells on this repository.
  AOS_DEV_ROOT="$aos_dev_root" AOS_DEV_SYSTEM="$aos_dev_system" \
    nix develop --impure --expr \
      'let root = builtins.toPath (builtins.getEnv "AOS_DEV_ROOT"); system = builtins.getEnv "AOS_DEV_SYSTEM"; in ((import (root + "/flake.nix")).outputs {}).devShells.${system}.cargo' \
      -c cargo "$@"
}

aos_dev_test() {
  [[ ${1:-} == hub-direct ]] || aos_dev_error 'test requires hub-direct [all|unit|runtime|paired|queue|stress|overload|pointers]'
  shift

  # Select only this small shell with a persistent Cargo output directory.
  # No fleet images or packaged CLI.
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/aos-dev/hub-direct-target}"
  AOS_DEV_ROOT="$aos_dev_root" nix develop --accept-flake-config \
    --file "$aos_dev_root/tools/dev/hub-direct-shell.nix" \
    -c python3 "$aos_dev_root/tools/dev/hub-direct.py" "$@"
}

aos_dev_fmt() {
  aos_dev_configure_nix

  # Formatting tools come from AOS's own source-built package set. They do
  # not need the shared compiler caches to inspect or format the checkout.
  local language=nix
  case ${1:-} in
    nix|rust|all) language=$1; shift ;;
  esac

  if [[ $language == nix || $language == all ]]; then
    local formatter
    formatter=$(nix-build "$aos_dev_root/default.nix" -A pkgs.alejandra --no-out-link)
    "$formatter/bin/alejandra" "$@" "$aos_dev_root"
  fi

  if [[ $language == rust || $language == all ]]; then
    local rust rust_dev
    rust=$(nix-build "$aos_dev_root/default.nix" -A pkgs.rust --no-out-link)
    rust_dev=$(nix-build "$aos_dev_root/default.nix" -A pkgs.rust.dev --no-out-link)
    PATH="$rust_dev/bin:$rust/bin:$PATH" \
      "$rust_dev/bin/cargo-fmt" --all --manifest-path "$aos_dev_root/crates/Cargo.toml" "$@"
  fi
}

aos_dev_release() {
  aos_dev_configure_nix

  # Release operations always use the ordinary package identity, regardless
  # of the caller's default development mode.
  local cli
  cli=$(aos_dev_nix_build_ordinary -A pkgs.aos --no-out-link)
  "$cli/bin/aos" maintain release "$@"
}

aos_dev_completion() {
  # Completion asks the CLI's target lister, so new attrs appear without edits.
  [[ ${1:-} == bash ]] || aos_dev_error 'only Bash completion is available'
  cat <<'COMPLETION'
_aos_dev_complete() {
  local current=${COMP_WORDS[COMP_CWORD]}
  if (( COMP_CWORD == 1 )); then
    COMPREPLY=( $(compgen -W 'list build run cargo bazel test all fmt release cache completion help --image-cache --no-image-cache --release --no-cache --cache --cache-dir --go-cache --no-go-cache --bazel-cache --no-bazel-cache --bazel-remote --no-bazel-remote --bazel-remote-socket --bazel-remote-exec --no-bazel-remote-exec --rust-target-cache --no-rust-target-cache --rust-incremental --no-rust-incremental --accache --no-accache' -- "$current") )
  elif (( COMP_CWORD == 2 )) && [[ ${COMP_WORDS[1]} == test ]]; then
    COMPREPLY=( $(compgen -W 'hub-direct' -- "$current") )
  elif (( COMP_CWORD == 3 )) && [[ ${COMP_WORDS[1]} == test && ${COMP_WORDS[2]} == hub-direct ]]; then
    COMPREPLY=( $(compgen -W 'all unit runtime paired queue stress overload pointers' -- "$current") )
  elif (( COMP_CWORD == 2 )); then
    COMPREPLY=( $(compgen -W 'aos apm apr package image container check build eval packages images containers checks builds evals ci format sources nix rust go bazel all init doctor verify-mount status usage entries intermediates builds prune compact clear' -- "$current") )
  elif (( COMP_CWORD == 3 )) && [[ ${COMP_WORDS[1]} == build || ${COMP_WORDS[1]} == run ]]; then
    COMPREPLY=( $(compgen -W "$(aos-dev list "${COMP_WORDS[2]}" "$current" 2>/dev/null)" -- "$current") )
  fi
}
complete -F _aos_dev_complete aos-dev
COMPLETION
}

aos_dev_main() {
  # Cache flags precede the command. Explicit release mode always wins, even
  # if an enabling flag appears later on the command line.
  aos_dev_mode=development
  aos_dev_go_cache=true
  aos_dev_bazel_cache=true
  aos_dev_bazel_remote=auto
  aos_dev_bazel_remote_exec=false
  aos_dev_bazel_remote_host_socket=${AOS_DEV_BAZEL_REMOTE_HOST_SOCKET:-}
  aos_dev_rust_target_cache=true
  aos_dev_rust_incremental=true
  aos_dev_accache=true
  aos_dev_image_cache=true
  while (( $# > 0 )); do
    case $1 in
      --release|--no-cache) aos_dev_mode=release; shift ;;
      --cache)
        aos_dev_go_cache=true
        aos_dev_bazel_cache=true
        aos_dev_bazel_remote=auto
        aos_dev_rust_target_cache=true
        aos_dev_rust_incremental=true
        aos_dev_accache=true
        aos_dev_image_cache=true
        shift
        ;;
      --image-cache) aos_dev_image_cache=true; shift ;;
      --no-image-cache) aos_dev_image_cache=false; shift ;;
      --accache) aos_dev_accache=true; shift ;;
      --no-accache) aos_dev_accache=false; shift ;;
      --go-cache) aos_dev_go_cache=true; shift ;;
      --no-go-cache) aos_dev_go_cache=false; shift ;;
      --bazel-cache) aos_dev_bazel_cache=true; shift ;;
      --no-bazel-cache) aos_dev_bazel_cache=false; shift ;;
      --bazel-remote) aos_dev_bazel_remote=true; shift ;;
      --no-bazel-remote)
        aos_dev_bazel_remote=false
        aos_dev_bazel_remote_exec=false
        shift
        ;;
      --bazel-remote-socket)
        (( $# >= 2 )) || aos_dev_error '--bazel-remote-socket requires an absolute path'
        aos_dev_bazel_remote_host_socket=$2
        aos_dev_bazel_remote=true
        shift 2
        ;;
      --bazel-remote-exec)
        aos_dev_bazel_remote_exec=true
        aos_dev_bazel_remote=true
        shift
        ;;
      --no-bazel-remote-exec) aos_dev_bazel_remote_exec=false; shift ;;
      --rust-target-cache) aos_dev_rust_target_cache=true; shift ;;
      --no-rust-target-cache) aos_dev_rust_target_cache=false; shift ;;
      --rust-incremental) aos_dev_rust_incremental=true; shift ;;
      --no-rust-incremental) aos_dev_rust_incremental=false; shift ;;
      --cache-dir)
        (( $# >= 2 )) || aos_dev_error '--cache-dir requires an absolute path'
        aos_dev_cache_dir=$2
        shift 2
        ;;
      *) break ;;
    esac
  done

  if [[ -n ${AOS_DEV_SYSTEM:-} ]]; then
    aos_dev_system=$AOS_DEV_SYSTEM
  else
    local host_arch host_os
    host_arch=$(uname -m)
    case $host_arch in
      arm64) host_arch=aarch64 ;;
    esac
    case $(uname -s) in
      Darwin) host_os=darwin ;;
      Linux) host_os=linux ;;
      *) host_os=$(uname -s | tr '[:upper:]' '[:lower:]') ;;
    esac
    aos_dev_system="${host_arch}-${host_os}"
  fi
  cd "$aos_dev_root" || aos_dev_error 'cannot enter the repository root'

  local command=${1:-help}
  if (( $# > 0 )); then shift; fi
  case $command in
    list) aos_dev_list "$@" ;;
    build) aos_dev_build "$@" ;;
    run) aos_dev_run "$@" ;;
    bazel) aos_dev_bazel "$@" ;;
    cargo) aos_dev_cargo "$@" ;;
    test) aos_dev_test "$@" ;;
    all) aos_dev_all "$@" ;;
    fmt) aos_dev_fmt "$@" ;;
    release) aos_dev_release "$@" ;;
    cache) aos_dev_cache_command "$@" ;;
    completion) aos_dev_completion "$@" ;;
    help|-h|--help) aos_dev_usage ;;
    *) aos_dev_error "unknown command '$command'; run 'aos-dev help'" ;;
  esac
}
