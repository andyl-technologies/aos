# Maintainer publication helpers for the multi-registry priority VM test.
# Embedded by tests/vm/apm/multi_registry.nix before _priority/*.bash.

maintainer_apr() {
  HOME=/tmp \
  USER=root \
  XDG_CONFIG_HOME=/tmp/.config \
  XDG_DATA_HOME=/tmp/.local/share \
  XDG_CACHE_HOME=/tmp/.cache \
    "$APR" "$@"
}

maintainer_publish() {
  local project="$1"
  shift
  (
    cd "$project"
    HOME=/tmp USER=root \
    XDG_DATA_HOME=/tmp/.local/share XDG_CACHE_HOME=/tmp/.cache \
      publish_vm_package "$@"
  )
}

commit_registry_if_dirty() {
  local reg_dir="$1"
  local message="$2"
  git -C "$reg_dir" add -A
  if ! git -C "$reg_dir" diff --cached --quiet; then
    git -C "$reg_dir" commit -m "$message"
  fi
}

maintainer_release_and_push() {
  local registry="$1"
  local reg_dir="$REG_STORAGE/$registry"
  local counter_file="/tmp/$registry-release-counter"
  local seq=0
  if [ -f "$counter_file" ]; then
    seq=$(cat "$counter_file")
  fi
  local -a channel_options=(--channel stable)
  if [ "$seq" -eq 0 ]; then
    channel_options+=(--init-channel)
  else
    channel_options+=(--count 256)
  fi
  local release_ver="1.$seq.0"
  echo $((seq + 1)) > "$counter_file"
  HOME=/tmp USER=root \
  XDG_DATA_HOME=/tmp/.local/share XDG_CACHE_HOME=/tmp/.cache \
    release_vm_package "$release_ver" --registry "$registry" "${channel_options[@]}"
  local branch
  branch=$(git -C "$reg_dir" symbolic-ref --short HEAD)
  git -C "/tmp/$registry-origin.git" symbolic-ref HEAD "refs/heads/$branch"
  git -C "$reg_dir" push origin --mirror
  git -C "/tmp/$registry-origin.git" symbolic-ref HEAD "refs/heads/$branch"
  rm -rf "/tmp/$registry-origin.git/channels"
  if [ -d "$reg_dir/.git/channels" ]; then
    cp -r "$reg_dir/.git/channels" "/tmp/$registry-origin.git/channels"
  fi
}

registry_trust_key() {
  local registry="$1"
  local pubkey
  pubkey=$(cut -d ' ' -f2 < "/tmp/vm-publish-keys/$registry.pub")
  printf '%s:Ed25519:%s\n' "$registry" "$pubkey"
}

project_for_registry() {
  case "$1" in
    low-priority) printf '%s\n' "$LOW_PRIORITY_PROJECT" ;;
    high-priority) printf '%s\n' "$HIGH_PRIORITY_PROJECT" ;;
    *) echo "unknown priority registry: $1" >&2; return 1 ;;
  esac
}

publish_priority_registry() {
  registry="$1"
  store_path="$2"
  version="$3"
  cache_dir="$4"
  cache_url="$5"

  HOME=/tmp USER=root \
  XDG_CONFIG_HOME=/tmp/.config XDG_DATA_HOME=/tmp/.local/share \
    create_publish_registry "$registry"
  reg_dir="$REG_STORAGE/$registry"
  project=$(project_for_registry "$registry")
  maintainer_publish "$project" "$store_path" \
    --registry "$registry"
  maintainer_apr cache generate \
    --registry "$registry" \
    --output "$cache_dir" \
    --cache-url "$cache_url" \
    --priority 45 \
    --no-commit
  commit_registry_if_dirty "$reg_dir" "release: priority-tool $version"
  git init --bare --object-format=sha256 "/tmp/$registry-origin.git"
  git -C "$reg_dir" remote add origin "/tmp/$registry-origin.git"
  maintainer_release_and_push "$registry"
}

publish_priority_tool_update() {
  registry="$1"
  store_path="$2"
  version="$3"
  cache_dir="$4"
  cache_url="$5"

  reg_dir="$REG_STORAGE/$registry"
  maintainer_publish "$HIGH_UPGRADE_PROJECT" "$store_path" \
    --registry "$registry"
  maintainer_apr cache generate \
    --registry "$registry" \
    --output "$cache_dir" \
    --cache-url "$cache_url" \
    --priority 45 \
    --no-commit
  commit_registry_if_dirty "$reg_dir" "release: priority-tool $version"
  maintainer_release_and_push "$registry"
}

publish_priority_client() {
  registry="$1"
  store_path="$2"
  cache_dir="$3"
  cache_url="$4"

  reg_dir="$REG_STORAGE/$registry"
  project=$(project_for_registry "$registry")
  maintainer_publish "$project" "$store_path" \
    --registry "$registry"
  maintainer_apr cache generate \
    --registry "$registry" \
    --output "$cache_dir" \
    --cache-url "$cache_url" \
    --priority 45 \
    --no-commit
  commit_registry_if_dirty "$reg_dir" "release: priority-client 1.0.0"
  maintainer_release_and_push "$registry"
}

publish_same_version_tool() {
  registry="$1"
  store_path="$2"
  cache_dir="$3"
  cache_url="$4"

  reg_dir="$REG_STORAGE/$registry"
  project=$(project_for_registry "$registry")
  maintainer_publish "$project" "$store_path" \
    --registry "$registry"
  maintainer_apr cache generate \
    --registry "$registry" \
    --output "$cache_dir" \
    --cache-url "$cache_url" \
    --priority 45 \
    --no-commit
  commit_registry_if_dirty "$reg_dir" "release: same-version-tool 1.0.0"
  maintainer_release_and_push "$registry"
}

publish_switch_tool() {
  registry="$1"
  store_path="$2"
  cache_dir="$3"
  cache_url="$4"

  reg_dir="$REG_STORAGE/$registry"
  project=$(project_for_registry "$registry")
  maintainer_publish "$project" "$store_path" \
    --registry "$registry"
  maintainer_apr cache generate \
    --registry "$registry" \
    --output "$cache_dir" \
    --cache-url "$cache_url" \
    --priority 45 \
    --no-commit
  commit_registry_if_dirty "$reg_dir" "release: switch-tool 1.0.0"
  maintainer_release_and_push "$registry"
}
