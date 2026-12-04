# Host APR/APM command-surface section: Package holds, generation rollbacks, and reinstall workflows.
# Sourced by pkgs/tools/aos/tests/host-apr-apm-command-surface.bash.

main_home="$home"
main_config="$config"
main_data="$data"
main_cache="$cache"
main_profile_root="$profile_root"
main_profile="$profile"
home="$work/commit-pin-home"
config="$work/commit-pin-config"
data="$work/commit-pin-share"
cache="$work/commit-pin-cache"
profile_root="$work/commit-pin-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
install_remote_v1_tracking="commit:$($AOS_COREUTILS_PKG/bin/printf '%s' "$install_remote_v1_commit" | $AOS_COREUTILS_PKG/bin/cut -c1-12)"
run_clean $AOS_SELF_PKG/bin/apm --json registry add --no-verify "file://$install_origin" \
  --name host-install-commit \
  --commit "$install_remote_v1_commit" \
  > "$work/apm-add-host-install-commit.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg url "file://$install_origin" \
  --arg commit "$install_remote_v1_commit" \
  --arg tracking "$install_remote_v1_tracking" \
  --arg config_path "$config/apm/registries.d/host-install-commit.toml" \
  '.action == "registry_add"
    and .status == "added"
    and .registry == "host-install-commit"
    and .name == "host-install-commit"
    and .url == $url
    and .priority == 500
    and .enabled == true
    and .tracking == $tracking
    and .clone == true
    and .synced == true
    and .sync_error == null
    and .packages == 3
    and .last_commit == $commit
    and .config == $config_path
    and .signing_required == false
    and .verification_disabled == true
    and .trusted_key_pinned == false' \
  "$work/apm-add-host-install-commit.json" >/dev/null
grep -q "commit = \"$install_remote_v1_commit\"" \
  "$config/apm/registries.d/host-install-commit.toml"
run_clean $AOS_SELF_PKG/bin/apm --json search hostinstall \
  --registry host-install-commit \
  > "$work/apm-search-host-install-commit.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostinstall"
    and .[0].registry == "host-install-commit"
    and .[0].version == "1.0.0"' \
  "$work/apm-search-host-install-commit.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json update --registry host-install-commit \
  > "$work/apm-update-host-install-commit-current.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg commit "$install_remote_v1_commit" \
  --arg tracking "$install_remote_v1_tracking" \
  '.registry == "host-install-commit"
    and .updated == 0
    and (.registries | length == 1)
    and .registries[0].registry == "host-install-commit"
    and .registries[0].status == "current"
    and .registries[0].tracking == $tracking
    and .registries[0].commit == $commit' \
  "$work/apm-update-host-install-commit-current.json" >/dev/null
if nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-before-commit-pin.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_store" \
    > "$work/nix-delete-host-install-before-commit-pin.out" 2>&1
fi
if nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-before-commit-pin.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_leaf_store" \
    > "$work/nix-delete-host-leaf-before-commit-pin.out" 2>&1
fi
if nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-commit-pin-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-install-commit-pin-deleted.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-commit-pin-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-commit-pin-deleted.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-commit \
  --yes > "$work/apm-install-host-install-commit.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" --arg leaf "$install_leaf_store" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-commit"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  "$work/apm-install-host-install-commit.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-commit-run.out"
grep -q "host leaf package executed" "$work/host-install-commit-run.out"
grep -q "host install package executed" "$work/host-install-commit-run.out"
if grep -q "v2 executed" "$work/host-install-commit-run.out"; then
  cat "$work/host-install-commit-run.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json list --upgradable \
  --registry host-install-commit > "$work/apm-upgradable-host-install-commit.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' \
  "$work/apm-upgradable-host-install-commit.json" >/dev/null
assert_default_profile_absent
rm -rf "$profile_root"
home="$main_home"
config="$main_config"
data="$main_data"
cache="$main_cache"
profile_root="$main_profile_root"
profile="$main_profile"

main_home="$home"
main_config="$config"
main_data="$data"
main_cache="$cache"
main_profile_root="$profile_root"
main_profile="$profile"
home="$work/provider-switch-home"
config="$work/provider-switch-config"
data="$work/provider-switch-share"
cache="$work/provider-switch-cache"
profile_root="$work/provider-switch-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm --json registry add --no-verify "file://$install_origin" \
  --name host-install-low \
  --commit "$install_remote_v1_commit" \
  --priority 100 > "$work/apm-add-host-install-low.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg commit "$install_remote_v1_commit" \
  '.action == "registry_add"
    and .status == "added"
    and .registry == "host-install-low"
    and .priority == 100
    and .enabled == true
    and .synced == true
    and .last_commit == $commit
    and .packages == 3' \
  "$work/apm-add-host-install-low.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json registry add --no-verify "file://$install_origin" \
  --name host-install-high \
  --branch stable \
  --priority 900 > "$work/apm-add-host-install-high.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "registry_add"
    and .status == "added"
    and .registry == "host-install-high"
    and .priority == 900
    and .enabled == true
    and .synced == true
    and (.last_commit | length == 64)
    and .packages == 3' \
  "$work/apm-add-host-install-high.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json search hostinstall \
  > "$work/apm-search-provider-priority.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostinstall"
    and .[0].registry == "host-install-high"
    and .[0].version == "2.0.0"' \
  "$work/apm-search-provider-priority.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json policy hostinstall \
  > "$work/apm-policy-provider-priority-before-install.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package == "hostinstall"
    and .installed == null
    and .candidate == "2.0.0"
    and (.versions | length == 2)
    and .versions[0].version == "2.0.0"
    and .versions[0].registry == "host-install-high"
    and .versions[0].priority == 900
    and .versions[0].installed == false
    and .versions[1].version == "1.0.0"
    and .versions[1].registry == "host-install-low"
    and .versions[1].priority == 100
    and .versions[1].installed == false
    and .unavailable_installed == []' \
  "$work/apm-policy-provider-priority-before-install.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-low \
  --yes > "$work/apm-install-host-install-low.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" --arg leaf "$install_leaf_store" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-low"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and .downloads.planned == 0
    and .downloads.downloaded == 0
    and .downloads.imported == 0' \
  "$work/apm-install-host-install-low.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-provider-low-run.out"
grep -q "host leaf package executed" \
  "$work/host-install-provider-low-run.out"
grep -q "host install package executed" \
  "$work/host-install-provider-low-run.out"
if grep -q "v2 executed" "$work/host-install-provider-low-run.out"; then
  cat "$work/host-install-provider-low-run.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json policy hostinstall \
  > "$work/apm-policy-provider-priority-low-installed.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package == "hostinstall"
    and .installed == "1.0.0"
    and .candidate == "2.0.0"
    and (.versions | length == 2)
    and .versions[0].version == "2.0.0"
    and .versions[0].registry == "host-install-high"
    and .versions[0].installed == false
    and .versions[1].version == "1.0.0"
    and .versions[1].registry == "host-install-low"
    and .versions[1].installed == true
    and .unavailable_installed == []' \
  "$work/apm-policy-provider-priority-low-installed.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json upgrade hostinstall --dry-run \
  > "$work/apm-upgrade-provider-low-dry-run.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "upgrade"
    and .status == "current"
    and .requested == ["hostinstall"]
    and .exclude == []
    and .dry_run == true
    and .generation == null
    and .upgraded == 0
    and .held_back == []
    and .upgrades == []
    and .downloads.planned == 0
    and .downloads.downloaded == 0
    and .downloads.imported == 0' \
  "$work/apm-upgrade-provider-low-dry-run.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json reinstall hostinstall --dry-run \
  > "$work/apm-reinstall-provider-low-dry-run.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" --arg leaf "$install_leaf_store" \
  '[.downloads.paths[].store_path] as $downloaded_paths
  | .action == "reinstall"
    and .status == "planned"
    and .requested == ["hostinstall"]
    and .reinstall == true
    and .dry_run == true
    and .generation == null
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-low"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.downloads.planned >= 2)
    and .downloads.downloaded == 0
    and .downloads.imported == 0
    and ($downloaded_paths | index($store) != null)
    and ($downloaded_paths | index($leaf) != null)' \
  "$work/apm-reinstall-provider-low-dry-run.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json reinstall hostinstall --yes \
  > "$work/apm-reinstall-provider-low.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" --arg leaf "$install_leaf_store" \
  '[.downloads.paths[].store_path] as $downloaded_paths
  | .action == "reinstall"
    and .status == "reinstalled"
    and .requested == ["hostinstall"]
    and .reinstall == true
    and .dry_run == false
    and .generation == 2
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-low"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)
    and ($downloaded_paths | index($store) != null)
    and ($downloaded_paths | index($leaf) != null)' \
  "$work/apm-reinstall-provider-low.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-provider-low-after-reinstall.out"
grep -q "host leaf package executed" \
  "$work/host-install-provider-low-after-reinstall.out"
grep -q "host install package executed" \
  "$work/host-install-provider-low-after-reinstall.out"
if grep -q "v2 executed" "$work/host-install-provider-low-after-reinstall.out"; then
  cat "$work/host-install-provider-low-after-reinstall.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-high \
  --yes > "$work/apm-install-provider-switch-high.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" --arg leaf "$install_leaf_store_v2" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .generation == 3
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-high"
    and .roots[0].version == "2.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and .downloads.planned == 0
    and .downloads.downloaded == 0
    and .downloads.imported == 0' \
  "$work/apm-install-provider-switch-high.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-provider-high-run.out"
grep -q "host leaf package v2 executed" \
  "$work/host-install-provider-high-run.out"
grep -q "host install package v2 executed" \
  "$work/host-install-provider-high-run.out"
run_clean $AOS_SELF_PKG/bin/apm --json list --installed \
  > "$work/apm-installed-provider-switch-high.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 2
    and all(.[]; .registry == "host-install-high")
    and any(.[]; .name == "hostinstall"
      and .version == "2.0.0"
      and .status == "installed")
    and any(.[]; .name == "hostleaf"
      and .version == "2.0.0"
      and .status == "installed")' \
  "$work/apm-installed-provider-switch-high.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json autoremove --dry-run \
  > "$work/apm-autoremove-provider-switch-high.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "autoremove"
    and .status == "current"
    and .requested == []
    and .autoremove == true
    and .dry_run == false
    and .generation == null
    and .removed == 0
    and .explicit_removed == 0
    and .orphan_removed == 0
    and .packages == []
    and .orphans == []' \
  "$work/apm-autoremove-provider-switch-high.json" >/dev/null
assert_default_profile_absent
rm -rf "$profile_root"
home="$main_home"
config="$main_config"
data="$main_data"
cache="$main_cache"
profile_root="$main_profile_root"
profile="$main_profile"

main_home="$home"
main_config="$config"
main_data="$data"
main_cache="$cache"
main_profile_root="$profile_root"
main_profile="$profile"
home="$work/provider-explicit-dep-home"
config="$work/provider-explicit-dep-config"
data="$work/provider-explicit-dep-share"
cache="$work/provider-explicit-dep-cache"
profile_root="$work/provider-explicit-dep-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm --json registry add --no-verify "file://$install_origin" \
  --name host-explicit-low \
  --commit "$install_remote_v1_commit" \
  --priority 100 > "$work/apm-add-host-explicit-low.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg commit "$install_remote_v1_commit" \
  '.action == "registry_add"
    and .status == "added"
    and .registry == "host-explicit-low"
    and .priority == 100
    and .enabled == true
    and .synced == true
    and .last_commit == $commit
    and .packages == 3' \
  "$work/apm-add-host-explicit-low.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json registry add --no-verify "file://$install_origin" \
  --name host-explicit-high \
  --branch stable \
  --priority 900 > "$work/apm-add-host-explicit-high.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "registry_add"
    and .status == "added"
    and .registry == "host-explicit-high"
    and .priority == 900
    and .enabled == true
    and .synced == true
    and (.last_commit | length == 64)
    and .packages == 3' \
  "$work/apm-add-host-explicit-high.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-explicit-low \
  --yes > "$work/apm-install-host-explicit-low.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" --arg leaf "$install_leaf_store" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-explicit-low"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))' \
  "$work/apm-install-host-explicit-low.json" >/dev/null
$AOS_JQ_PKG/bin/jq -e \
  '.apm.name == "hostleaf" and .apm.explicit == false' \
  "$profile/meta/$install_leaf_hash.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json install hostleaf \
  --registry host-explicit-low \
  --yes > "$work/apm-promote-host-explicit-leaf.json"
$AOS_JQ_PKG/bin/jq -e --arg leaf "$install_leaf_store" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostleaf"]
    and .generation == 2
    and (.roots | length == 1)
    and .roots[0].name == "hostleaf"
    and .roots[0].registry == "host-explicit-low"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $leaf
    and .roots[0].explicit == true
    and (.closure | length == 1)
    and .closure[0].name == "hostleaf"
    and .closure[0].store_path == $leaf
    and .closure[0].explicit == true' \
  "$work/apm-promote-host-explicit-leaf.json" >/dev/null
$AOS_JQ_PKG/bin/jq -e \
  '.apm.name == "hostleaf" and .apm.explicit == true' \
  "$profile/meta/$install_leaf_hash.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-explicit-high \
  --yes > "$work/apm-switch-host-explicit-parent-high.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" --arg leaf "$install_leaf_store_v2" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .generation == 3
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-explicit-high"
    and .roots[0].version == "2.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))' \
  "$work/apm-switch-host-explicit-parent-high.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-explicit-parent-high-run.out"
grep -q "host leaf package v2 executed" \
  "$work/host-explicit-parent-high-run.out"
grep -q "host install package v2 executed" \
  "$work/host-explicit-parent-high-run.out"
run_clean $AOS_SELF_PKG/bin/apm --json list --installed \
  > "$work/apm-installed-host-explicit-provider-switch.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 3
    and any(.[]; .name == "hostinstall"
      and .registry == "host-explicit-high"
      and .version == "2.0.0"
      and .status == "installed")
    and any(.[]; .name == "hostleaf"
      and .registry == "host-explicit-high"
      and .version == "2.0.0"
      and .status == "installed")
    and any(.[]; .name == "hostleaf"
      and .registry == "host-explicit-low"
      and .version == "1.0.0"
      and .status == "installed")' \
  "$work/apm-installed-host-explicit-provider-switch.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json remove hostinstall --autoremove --dry-run \
  > "$work/apm-remove-host-explicit-parent-dry-run.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" --arg leaf "$install_leaf_store_v2" \
  '.action == "remove"
    and .status == "planned"
    and .requested == ["hostinstall"]
    and .autoremove == true
    and .dry_run == true
    and .generation == null
    and .removed == 2
    and .explicit_removed == 1
    and .orphan_removed == 1
    and (.packages | length == 1)
    and .packages[0].name == "hostinstall"
    and .packages[0].registry == "host-explicit-high"
    and .packages[0].version == "2.0.0"
    and .packages[0].store_path == $store
    and .packages[0].explicit == true
    and (.orphans | length == 1)
    and .orphans[0].name == "hostleaf"
    and .orphans[0].registry == "host-explicit-high"
    and .orphans[0].version == "2.0.0"
    and .orphans[0].store_path == $leaf
    and .orphans[0].explicit == false' \
  "$work/apm-remove-host-explicit-parent-dry-run.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-explicit-parent-after-remove-dry-run.out"
grep -q "host leaf package v2 executed" \
  "$work/host-explicit-parent-after-remove-dry-run.out"
grep -q "host install package v2 executed" \
  "$work/host-explicit-parent-after-remove-dry-run.out"
run_clean $AOS_SELF_PKG/bin/apm --json remove hostinstall --autoremove --yes \
  > "$work/apm-remove-host-explicit-parent.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" --arg leaf "$install_leaf_store_v2" \
  '.action == "remove"
    and .status == "removed"
    and .requested == ["hostinstall"]
    and .autoremove == true
    and .dry_run == false
    and .generation == 4
    and .removed == 2
    and .explicit_removed == 1
    and .orphan_removed == 1
    and (.packages | length == 1)
    and .packages[0].name == "hostinstall"
    and .packages[0].registry == "host-explicit-high"
    and .packages[0].version == "2.0.0"
    and .packages[0].store_path == $store
    and (.orphans | length == 1)
    and .orphans[0].name == "hostleaf"
    and .orphans[0].registry == "host-explicit-high"
    and .orphans[0].version == "2.0.0"
    and .orphans[0].store_path == $leaf' \
  "$work/apm-remove-host-explicit-parent.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json list --installed \
  > "$work/apm-installed-host-explicit-after-parent-remove.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostleaf"
    and .[0].registry == "host-explicit-low"
    and .[0].version == "1.0.0"
    and .[0].status == "installed"' \
  "$work/apm-installed-host-explicit-after-parent-remove.json" >/dev/null
"$profile/current/bin/host-leaf-tool" \
  > "$work/host-explicit-leaf-after-parent-remove.out"
grep -q "host leaf package executed" \
  "$work/host-explicit-leaf-after-parent-remove.out"
if grep -q "v2 executed" "$work/host-explicit-leaf-after-parent-remove.out"; then
  cat "$work/host-explicit-leaf-after-parent-remove.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json autoremove --dry-run \
  > "$work/apm-autoremove-host-explicit-after-parent-remove.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "autoremove"
    and .status == "current"
    and .requested == []
    and .autoremove == true
    and .dry_run == false
    and .generation == null
    and .removed == 0
    and .explicit_removed == 0
    and .orphan_removed == 0
    and .packages == []
    and .orphans == []' \
  "$work/apm-autoremove-host-explicit-after-parent-remove.json" >/dev/null
assert_default_profile_absent
rm -rf "$profile_root"
home="$main_home"
config="$main_config"
data="$main_data"
cache="$main_cache"
profile_root="$main_profile_root"
profile="$main_profile"

run_clean $AOS_SELF_PKG/bin/apm rollback --list > "$work/apm-rollback-list-host-install-v2.out" 2>&1
grep -q "gen-1: .*hostinstall 1.0.0" "$work/apm-rollback-list-host-install-v2.out"
grep -q "gen-2: .*hostinstall 2.0.0" "$work/apm-rollback-list-host-install-v2.out"
grep -q "gen-2: .*current" "$work/apm-rollback-list-host-install-v2.out"
run_clean $AOS_SELF_PKG/bin/apm --json rollback --list > "$work/apm-rollback-list-host-install-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 2
    and any(.[]; .generation == 1
      and .current == false
      and (.roots | any(.registry == "host-install-client"
        and .package.name == "hostinstall"
        and .package.version == "1.0.0")))
    and any(.[]; .generation == 2
      and .current == true
      and (.roots | any(.registry == "host-install-client"
        and .package.name == "hostinstall"
        and .package.version == "2.0.0")))' \
  "$work/apm-rollback-list-host-install-v2.json" >/dev/null

run_clean $AOS_SELF_PKG/bin/apm --json rollback --dry-run > "$work/apm-rollback-host-install-dry-run.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg old "$install_store" \
  --arg old_leaf "$install_leaf_store" \
  --arg new "$install_store_v2" \
  --arg new_leaf "$install_leaf_store_v2" \
  '.action == "rollback"
    and .status == "planned"
    and .requested_generation == null
    and .from_generation == 2
    and .to_generation == 1
    and .dry_run == true
    and .generation == null
    and (.restored | length == 2)
    and (.restored | any(.store_path == $old
      and .registry == "host-install-client"
      and .package.name == "hostinstall"
      and .package.version == "1.0.0"))
    and (.restored | any(.store_path == $old_leaf
      and .registry == "host-install-client"
      and .package.name == "hostleaf"
      and .package.version == "1.0.0"))
    and (.removed | length == 2)
    and (.removed | any(.store_path == $new
      and .registry == "host-install-client"
      and .package.name == "hostinstall"
      and .package.version == "2.0.0"))
    and (.removed | any(.store_path == $new_leaf
      and .registry == "host-install-client"
      and .package.name == "hostleaf"
      and .package.version == "2.0.0"))
    and (.current_roots | any(.store_path == $new
      and .package.name == "hostinstall"
      and .package.version == "2.0.0"))
    and (.current_roots | any(.store_path == $new_leaf
      and .package.name == "hostleaf"
      and .package.version == "2.0.0"))
    and (.target_roots | any(.store_path == $old
      and .package.name == "hostinstall"
      and .package.version == "1.0.0"))
    and (.target_roots | any(.store_path == $old_leaf
      and .package.name == "hostleaf"
      and .package.version == "1.0.0"))' \
  "$work/apm-rollback-host-install-dry-run.json" >/dev/null
"$profile/current/bin/host-install-tool" > "$work/host-install-v2-after-rollback-dry-run.out"
grep -q "host leaf package v2 executed" "$work/host-install-v2-after-rollback-dry-run.out"
grep -q "host install package v2 executed" "$work/host-install-v2-after-rollback-dry-run.out"
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm --json rollback > "$work/apm-rollback-host-install.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg old "$install_store" \
  --arg old_leaf "$install_leaf_store" \
  --arg new "$install_store_v2" \
  --arg new_leaf "$install_leaf_store_v2" \
  '.action == "rollback"
    and .status == "rolled_back"
    and .requested_generation == null
    and .from_generation == 2
    and .to_generation == 1
    and .dry_run == false
    and .generation == 1
    and (.restored | length == 2)
    and (.restored | any(.store_path == $old
      and .registry == "host-install-client"
      and .package.name == "hostinstall"
      and .package.version == "1.0.0"))
    and (.restored | any(.store_path == $old_leaf
      and .registry == "host-install-client"
      and .package.name == "hostleaf"
      and .package.version == "1.0.0"))
    and (.removed | length == 2)
    and (.removed | any(.store_path == $new
      and .registry == "host-install-client"
      and .package.name == "hostinstall"
      and .package.version == "2.0.0"))
    and (.removed | any(.store_path == $new_leaf
      and .registry == "host-install-client"
      and .package.name == "hostleaf"
      and .package.version == "2.0.0"))
    and (.current_roots | any(.store_path == $new
      and .package.name == "hostinstall"
      and .package.version == "2.0.0"))
    and (.current_roots | any(.store_path == $new_leaf
      and .package.name == "hostleaf"
      and .package.version == "2.0.0"))
    and (.target_roots | any(.store_path == $old
      and .package.name == "hostinstall"
      and .package.version == "1.0.0"))
    and (.target_roots | any(.store_path == $old_leaf
      and .package.name == "hostleaf"
      and .package.version == "1.0.0"))' \
  "$work/apm-rollback-host-install.json" >/dev/null
"$profile/current/bin/host-install-tool" > "$work/host-install-v1-after-rollback.out"
grep -q "host leaf package executed" "$work/host-install-v1-after-rollback.out"
grep -q "host install package executed" "$work/host-install-v1-after-rollback.out"
run_clean $AOS_SELF_PKG/bin/apm list --installed > "$work/apm-installed-host-install-rollback.out" 2>&1
grep -q "hostinstall/host-install-client" "$work/apm-installed-host-install-rollback.out"
grep -q "1.0.0" "$work/apm-installed-host-install-rollback.out"
grep -q "upgradable: 2.0.0" "$work/apm-installed-host-install-rollback.out"
run_clean $AOS_SELF_PKG/bin/apm --json verify hostinstall > "$work/apm-verify-host-install-rollback.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" \
  '.package == "hostinstall"
    and .registry == "host-install-client"
    and .version == "1.0.0"
    and .store_path == $store
    and .verified == true' \
  "$work/apm-verify-host-install-rollback.json" >/dev/null
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm upgrade hostinstall --yes \
  > "$work/apm-upgrade-host-install-after-rollback.out" 2>&1
grep -q "Upgraded 1 package" "$work/apm-upgrade-host-install-after-rollback.out"
"$profile/current/bin/host-install-tool" > "$work/host-install-v2-after-rollback-upgrade.out"
grep -q "host leaf package v2 executed" "$work/host-install-v2-after-rollback-upgrade.out"
grep -q "host install package v2 executed" "$work/host-install-v2-after-rollback-upgrade.out"
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm rollback --list \
  > "$work/apm-rollback-list-host-install-after-roll-forward.out" 2>&1
grep -q "gen-1: .*hostinstall 1.0.0" \
  "$work/apm-rollback-list-host-install-after-roll-forward.out"
grep -q "gen-3: .*hostinstall 2.0.0" \
  "$work/apm-rollback-list-host-install-after-roll-forward.out"
grep -q "gen-3: .*current" \
  "$work/apm-rollback-list-host-install-after-roll-forward.out"
run_clean $AOS_SELF_PKG/bin/apm --json rollback --generation 1 \
  > "$work/apm-rollback-host-install-explicit-v1.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg old "$install_store" \
  --arg old_leaf "$install_leaf_store" \
  --arg new "$install_store_v2" \
  --arg new_leaf "$install_leaf_store_v2" \
  '.action == "rollback"
    and .status == "rolled_back"
    and .requested_generation == 1
    and .from_generation == 3
    and .to_generation == 1
    and .dry_run == false
    and .generation == 1
    and (.restored | length == 2)
    and (.restored | any(.store_path == $old
      and .registry == "host-install-client"
      and .package.name == "hostinstall"
      and .package.version == "1.0.0"))
    and (.restored | any(.store_path == $old_leaf
      and .registry == "host-install-client"
      and .package.name == "hostleaf"
      and .package.version == "1.0.0"))
    and (.removed | length == 2)
    and (.removed | any(.store_path == $new
      and .registry == "host-install-client"
      and .package.name == "hostinstall"
      and .package.version == "2.0.0"))
    and (.removed | any(.store_path == $new_leaf
      and .registry == "host-install-client"
      and .package.name == "hostleaf"
      and .package.version == "2.0.0"))' \
  "$work/apm-rollback-host-install-explicit-v1.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-v1-after-explicit-rollback.out"
grep -q "host leaf package executed" \
  "$work/host-install-v1-after-explicit-rollback.out"
grep -q "host install package executed" \
  "$work/host-install-v1-after-explicit-rollback.out"
if grep -q "v2 executed" "$work/host-install-v1-after-explicit-rollback.out"; then
  cat "$work/host-install-v1-after-explicit-rollback.out"
  exit 1
fi
assert_default_profile_absent
run_clean $AOS_SELF_PKG/bin/apm --json rollback --generation 3 \
  > "$work/apm-rollback-host-install-explicit-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg old "$install_store" \
  --arg old_leaf "$install_leaf_store" \
  --arg new "$install_store_v2" \
  --arg new_leaf "$install_leaf_store_v2" \
  '.action == "rollback"
    and .status == "rolled_back"
    and .requested_generation == 3
    and .from_generation == 1
    and .to_generation == 3
    and .dry_run == false
    and .generation == 3
    and (.restored | length == 2)
    and (.restored | any(.store_path == $new
      and .registry == "host-install-client"
      and .package.name == "hostinstall"
      and .package.version == "2.0.0"))
    and (.restored | any(.store_path == $new_leaf
      and .registry == "host-install-client"
      and .package.name == "hostleaf"
      and .package.version == "2.0.0"))
    and (.removed | length == 2)
    and (.removed | any(.store_path == $old
      and .registry == "host-install-client"
      and .package.name == "hostinstall"
      and .package.version == "1.0.0"))
    and (.removed | any(.store_path == $old_leaf
      and .registry == "host-install-client"
      and .package.name == "hostleaf"
      and .package.version == "1.0.0"))' \
  "$work/apm-rollback-host-install-explicit-v2.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-v2-after-explicit-roll-forward.out"
grep -q "host leaf package v2 executed" \
  "$work/host-install-v2-after-explicit-roll-forward.out"
grep -q "host install package v2 executed" \
  "$work/host-install-v2-after-explicit-roll-forward.out"
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm --json hold hostinstall > "$work/apm-hold-host-install.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" \
  '.action == "hold"
    and .status == "held"
    and .package == "hostinstall"
    and .name == "hostinstall"
    and .version == "2.0.0"
    and .registry == "host-install-client"
    and .store_path == $store
    and .held == true' \
  "$work/apm-hold-host-install.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json held > "$work/apm-held-host-install.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" \
  'length == 1
    and .[0].name == "hostinstall"
    and .[0].version == "2.0.0"
    and .[0].registry == "host-install-client"
    and .[0].store_path == $store' \
  "$work/apm-held-host-install.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json list --held \
  --registry host-install-client > "$work/apm-list-held-host-install.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostinstall"
    and .[0].registry == "host-install-client"
    and .[0].version == "2.0.0"
    and (.[0].status | contains("installed"))
    and (.[0].status | contains("held"))' \
  "$work/apm-list-held-host-install.json" >/dev/null

run_clean $AOS_SELF_PKG/bin/apm --json reinstall hostinstall --dry-run \
  > "$work/apm-reinstall-held-host-install-dry-run.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" --arg leaf "$install_leaf_store_v2" \
  '[.downloads.paths[].store_path] as $downloaded_paths
  | .action == "reinstall"
    and .status == "planned"
    and .requested == ["hostinstall"]
    and .reinstall == true
    and .download_only == false
    and .no_deps == false
    and .dry_run == true
    and .generation == null
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].version == "2.0.0"
    and .roots[0].registry == "host-install-client"
    and .roots[0].store_path == $store
    and .roots[0].explicit == true
    and (.downloads.planned >= 2)
    and .downloads.downloaded == 0
    and .downloads.imported == 0
    and ($downloaded_paths | index($store) != null)
    and ($downloaded_paths | index($leaf) != null)' \
  "$work/apm-reinstall-held-host-install-dry-run.json" >/dev/null
"$profile/current/bin/host-install-tool" > "$work/host-install-v2-after-reinstall-dry-run.out"
grep -q "host leaf package v2 executed" "$work/host-install-v2-after-reinstall-dry-run.out"
grep -q "host install package v2 executed" "$work/host-install-v2-after-reinstall-dry-run.out"
run_clean $AOS_SELF_PKG/bin/apm --json held > "$work/apm-held-host-install-after-reinstall-dry-run.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" \
  'length == 1
    and .[0].name == "hostinstall"
    and .[0].version == "2.0.0"
    and .[0].registry == "host-install-client"
    and .[0].store_path == $store' \
  "$work/apm-held-host-install-after-reinstall-dry-run.json" >/dev/null
test "$(profile_generation_count)" = "3"
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm --json reinstall hostinstall --yes \
  > "$work/apm-reinstall-held-host-install.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" --arg leaf "$install_leaf_store_v2" \
  '[.downloads.paths[].store_path] as $downloaded_paths
  | .action == "reinstall"
    and .status == "reinstalled"
    and .requested == ["hostinstall"]
    and .reinstall == true
    and .download_only == false
    and .no_deps == false
    and .dry_run == false
    and .generation == 4
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].version == "2.0.0"
    and .roots[0].registry == "host-install-client"
    and .roots[0].store_path == $store
    and .roots[0].explicit == true
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)
    and ($downloaded_paths | index($store) != null)
    and ($downloaded_paths | index($leaf) != null)' \
  "$work/apm-reinstall-held-host-install.json" >/dev/null
"$profile/current/bin/host-install-tool" > "$work/host-install-v2-after-reinstall.out"
grep -q "host leaf package v2 executed" "$work/host-install-v2-after-reinstall.out"
grep -q "host install package v2 executed" "$work/host-install-v2-after-reinstall.out"
run_clean $AOS_SELF_PKG/bin/apm --json held > "$work/apm-held-host-install-after-reinstall.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" \
  'length == 1
    and .[0].name == "hostinstall"
    and .[0].version == "2.0.0"
    and .[0].registry == "host-install-client"
    and .[0].store_path == $store' \
  "$work/apm-held-host-install-after-reinstall.json" >/dev/null
assert_default_profile_absent

