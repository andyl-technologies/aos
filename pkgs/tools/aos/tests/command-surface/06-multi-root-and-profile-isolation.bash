# Host APR/APM command-surface section: Multi-root installs, store deletion/re-import, and profile isolation.
# Sourced by pkgs/tools/aos/tests/host-apr-apm-command-surface.bash.

multi_root_home="$home"
multi_root_config="$config"
multi_root_data="$data"
multi_root_cache="$cache"
multi_root_profile_root="$profile_root"
multi_root_profile="$profile"
home="$work/multi-root-home"
config="$work/multi-root-config"
data="$work/multi-root-share"
cache="$work/multi-root-cache"
profile_root="$work/multi-root-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify "file://$install_origin" \
  --name host-install-multi-root \
  --branch stable > "$work/apm-add-host-install-multi-root.out" 2>&1
grep -q "Registry 'host-install-multi-root' added" \
  "$work/apm-add-host-install-multi-root.out"
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall hostleaf \
  --registry host-install-multi-root \
  --yes > "$work/apm-install-host-install-multi-root.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" --arg leaf "$install_leaf_store" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall", "hostleaf"]
    and .generation == 1
    and (.roots | length == 2)
    and (.roots | any(.name == "hostinstall"
      and .registry == "host-install-multi-root"
      and .version == "1.0.0"
      and .store_path == $store
      and .explicit == true))
    and (.roots | any(.name == "hostleaf"
      and .registry == "host-install-multi-root"
      and .version == "1.0.0"
      and .store_path == $leaf
      and .explicit == true))
    and (.closure | length == 2)
    and (.closure | any(.name == "hostinstall"
      and .store_path == $store
      and .explicit == true))
    and (.closure | any(.name == "hostleaf"
      and .store_path == $leaf
      and .explicit == true))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  "$work/apm-install-host-install-multi-root.json" >/dev/null
$AOS_JQ_PKG/bin/jq -e \
  '.apm.name == "hostleaf" and .apm.explicit == true' \
  "$profile/meta/$install_leaf_hash.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-multi-root-run.out"
grep -q "host leaf package executed" \
  "$work/host-install-multi-root-run.out"
grep -q "host install package executed" \
  "$work/host-install-multi-root-run.out"
"$profile/current/bin/host-leaf-tool" \
  > "$work/host-leaf-multi-root-run.out"
grep -q "host leaf package executed" \
  "$work/host-leaf-multi-root-run.out"
run_clean $AOS_SELF_PKG/bin/apm --json remove hostinstall --autoremove --yes \
  > "$work/apm-remove-host-install-multi-root.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" \
  '.action == "remove"
    and .status == "removed"
    and .requested == ["hostinstall"]
    and .autoremove == true
    and .dry_run == false
    and .generation == 2
    and .removed == 1
    and .explicit_removed == 1
    and .orphan_removed == 0
    and (.packages | length == 1)
    and .packages[0].name == "hostinstall"
    and .packages[0].registry == "host-install-multi-root"
    and .packages[0].store_path == $store
    and .packages[0].explicit == true
    and .orphans == []' \
  "$work/apm-remove-host-install-multi-root.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json list --installed \
  --registry host-install-multi-root > "$work/apm-list-host-leaf-multi-root.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostleaf"
    and .[0].registry == "host-install-multi-root"
    and .[0].version == "1.0.0"
    and .[0].status == "installed"' \
  "$work/apm-list-host-leaf-multi-root.json" >/dev/null
"$profile/current/bin/host-leaf-tool" \
  > "$work/host-leaf-multi-root-after-app-remove.out"
grep -q "host leaf package executed" \
  "$work/host-leaf-multi-root-after-app-remove.out"
assert_default_profile_absent
rm -rf "$profile_root"
home="$multi_root_home"
config="$multi_root_config"
data="$multi_root_data"
cache="$multi_root_cache"
profile_root="$multi_root_profile_root"
profile="$multi_root_profile"
nix_store --delete --ignore-liveness "$install_store" \
  > "$work/nix-delete-host-install-after-multi-root.out" 2>&1
nix_store --delete --ignore-liveness "$install_leaf_store" \
  > "$work/nix-delete-host-leaf-after-multi-root.out" 2>&1
if nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-after-multi-root-delete.out" 2>&1; then
  cat "$work/nix-valid-host-install-after-multi-root-delete.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-after-multi-root-delete.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-after-multi-root-delete.out"
  exit 1
fi
assert_no_profile

disabled_home="$home"
disabled_config_root="$config"
disabled_data="$data"
disabled_cache="$cache"
disabled_profile_root="$profile_root"
disabled_profile="$profile"
home="$work/disabled-home"
config="$work/disabled-config"
data="$work/disabled-share"
cache="$work/disabled-cache"
profile_root="$work/disabled-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify "file://$install_origin" \
  --name host-install-disabled \
  --branch stable > "$work/apm-add-host-install-disabled.out" 2>&1
grep -q "Registry 'host-install-disabled' added" \
  "$work/apm-add-host-install-disabled.out"
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-disabled \
  --yes > "$work/apm-install-host-install-disabled.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" --arg leaf "$install_leaf_store" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-disabled"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  "$work/apm-install-host-install-disabled.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-disabled-before-disable.out"
grep -q "host leaf package executed" \
  "$work/host-install-disabled-before-disable.out"
grep -q "host install package executed" \
  "$work/host-install-disabled-before-disable.out"
disabled_registry_config="$config/apm/registries.d/host-install-disabled.toml"
run_clean $AOS_SELF_PKG/bin/apm --json registry disable host-install-disabled \
  > "$work/apm-registry-disable-host-install-disabled.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg config_path "$disabled_registry_config" \
  '.action == "registry_disable"
    and .status == "disabled"
    and .registry == "host-install-disabled"
    and .enabled == false
    and .previous_enabled == true
    and .changed == true
    and .config == $config_path
    and .packages == 3' \
  "$work/apm-registry-disable-host-install-disabled.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json registry disable host-install-disabled \
  > "$work/apm-registry-disable-host-install-disabled-again.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "registry_disable"
    and .status == "unchanged"
    and .registry == "host-install-disabled"
    and .enabled == false
    and .previous_enabled == false
    and .changed == false
    and .packages == 3' \
  "$work/apm-registry-disable-host-install-disabled-again.json" >/dev/null
grep -q 'enabled = false' "$disabled_registry_config"
run_clean $AOS_SELF_PKG/bin/apm --json registry list \
  > "$work/apm-registry-list-disabled.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "host-install-disabled"
    and .[0].enabled == false
    and .[0].status == "disabled"
    and .[0].packages == 3' \
  "$work/apm-registry-list-disabled.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json search hostinstall \
  --registry host-install-disabled > "$work/apm-search-disabled.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' \
  "$work/apm-search-disabled.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json search hostinstall --installed \
  --registry host-install-disabled > "$work/apm-search-installed-disabled.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostinstall"
    and .[0].registry == "host-install-disabled"
    and .[0].version == "1.0.0"
    and .[0].description == "installed package unavailable in registry"' \
  "$work/apm-search-installed-disabled.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json list --installed \
  --registry host-install-disabled > "$work/apm-list-installed-disabled.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 2
    and any(.[]; .name == "hostinstall"
      and .registry == "host-install-disabled"
      and .version == "1.0.0"
      and (.status | contains("installed"))
      and (.status | contains("unavailable")))
    and any(.[]; .name == "hostleaf"
      and .registry == "host-install-disabled"
      and .version == "1.0.0"
      and (.status | contains("installed"))
      and (.status | contains("unavailable")))' \
  "$work/apm-list-installed-disabled.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json policy hostinstall \
  > "$work/apm-policy-disabled.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package == "hostinstall"
    and .installed == "1.0.0"
    and .candidate == null
    and .versions == []
    and (.unavailable_installed | length == 1)
    and .unavailable_installed[0].version == "1.0.0"
    and .unavailable_installed[0].registry == "host-install-disabled"' \
  "$work/apm-policy-disabled.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json source hostinstall --show-drv \
  > "$work/apm-source-disabled.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg source "$install_drv" \
  --arg store "$install_store" \
  '.package == "hostinstall"
    and .registry == "host-install-disabled"
    and .source_drv == $source
    and .installed == true
    and .installed_store_path == $store' \
  "$work/apm-source-disabled.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json depends hostinstall \
  > "$work/apm-depends-disabled.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg app "$install_hash" \
  --arg leaf "$install_leaf_hash" \
  '.package == "hostinstall"
    and .registry == "host-install-disabled"
    and .installed == true
    and .tree.name == "hostinstall"
    and .tree.store_hash == $app
    and (.tree.children | any(.name == "hostleaf"
      and .version == "1.0.0"
      and .store_hash == $leaf))
    and .unique_store_paths >= 2' \
  "$work/apm-depends-disabled.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json rdepends hostleaf \
  > "$work/apm-rdepends-disabled.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg leaf "$install_leaf_hash" \
  '.package == "hostleaf"
    and .target_versions == "1.0.0"
    and (.target_hashes | index($leaf) != null)
    and (.dependents | any(.name == "hostinstall"
      and .version == "1.0.0"))' \
  "$work/apm-rdepends-disabled.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json orphans \
  > "$work/apm-orphans-disabled.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' \
  "$work/apm-orphans-disabled.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json upgrade --dry-run \
  > "$work/apm-upgrade-disabled-dry-run.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "upgrade"
    and .status == "current"
    and .requested == []
    and .exclude == []
    and .dry_run == true
    and .generation == null
    and .upgraded == 0
    and .held_back == []
    and .upgrades == []
    and .downloads.planned == 0
    and .downloads.downloaded == 0
    and .downloads.imported == 0' \
  "$work/apm-upgrade-disabled-dry-run.json" >/dev/null
if run_clean $AOS_SELF_PKG/bin/apm --json update --registry host-install-disabled \
  > "$work/apm-update-disabled-registry.out" 2>&1; then
  cat "$work/apm-update-disabled-registry.out"
  exit 1
fi
grep -q "registry 'host-install-disabled' is not enabled" \
  "$work/apm-update-disabled-registry.out"
run_clean $AOS_SELF_PKG/bin/apm --json registry enable host-install-disabled \
  > "$work/apm-registry-enable-host-install-disabled.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg config_path "$disabled_registry_config" \
  '.action == "registry_enable"
    and .status == "enabled"
    and .registry == "host-install-disabled"
    and .enabled == true
    and .previous_enabled == false
    and .changed == true
    and .config == $config_path
    and .packages == 3' \
  "$work/apm-registry-enable-host-install-disabled.json" >/dev/null
grep -q 'enabled = true' "$disabled_registry_config"
run_clean $AOS_SELF_PKG/bin/apm --json update --registry host-install-disabled \
  > "$work/apm-update-reenabled-registry.json"
$AOS_JQ_PKG/bin/jq -e \
  '.registry == "host-install-disabled"
    and (.registries | length == 1)
    and .registries[0].registry == "host-install-disabled"
    and (.registries[0].status == "updated" or .registries[0].status == "current")
    and .registries[0].packages == 3' \
  "$work/apm-update-reenabled-registry.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json search hostinstall \
  --registry host-install-disabled > "$work/apm-search-reenabled.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostinstall"
    and .[0].registry == "host-install-disabled"
    and .[0].version == "1.0.0"' \
  "$work/apm-search-reenabled.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-disabled-after-queries.out"
grep -q "host leaf package executed" \
  "$work/host-install-disabled-after-queries.out"
grep -q "host install package executed" \
  "$work/host-install-disabled-after-queries.out"
assert_default_profile_absent
rm -rf "$profile_root"
home="$disabled_home"
config="$disabled_config_root"
data="$disabled_data"
cache="$disabled_cache"
profile_root="$disabled_profile_root"
profile="$disabled_profile"
nix_store --delete --ignore-liveness "$install_store" \
  > "$work/nix-delete-host-install-after-disabled.out" 2>&1
nix_store --delete --ignore-liveness "$install_leaf_store" \
  > "$work/nix-delete-host-leaf-after-disabled.out" 2>&1
if nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-after-disabled-delete.out" 2>&1; then
  cat "$work/nix-valid-host-install-after-disabled-delete.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-after-disabled-delete.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-after-disabled-delete.out"
  exit 1
fi
assert_no_profile

run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-client \
  --dry-run > "$work/apm-install-host-install-dry-run.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" --arg leaf "$install_leaf_store" \
  '[.downloads.paths[].store_path] as $downloaded_paths
  | .action == "install"
    and .status == "planned"
    and .requested == ["hostinstall"]
    and .reinstall == false
    and .download_only == false
    and .no_deps == false
    and .dry_run == true
    and .generation == null
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-client"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and (.downloads.planned >= 2)
    and .downloads.downloaded == 0
    and .downloads.imported == 0
    and ($downloaded_paths | index($store) != null)
    and ($downloaded_paths | index($leaf) != null)' \
  "$work/apm-install-host-install-dry-run.json" >/dev/null
if nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-after-install-dry-run.out" 2>&1; then
  cat "$work/nix-valid-host-install-after-install-dry-run.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-after-install-dry-run.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-after-install-dry-run.out"
  exit 1
fi
assert_no_profile

run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-client \
  --download-only \
  --yes > "$work/apm-download-only-host-install.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" --arg leaf "$install_leaf_store" \
  '[.downloads.paths[].store_path] as $downloaded_paths
  | .action == "install"
    and .status == "downloaded"
    and .requested == ["hostinstall"]
    and .reinstall == false
    and .download_only == true
    and .no_deps == false
    and .dry_run == false
    and .generation == null
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-client"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and .downloads.imported == 0
    and ($downloaded_paths | index($store) != null)
    and ($downloaded_paths | index($leaf) != null)' \
  "$work/apm-download-only-host-install.json" >/dev/null
find "$cache/apm" -type f | grep -q .
if nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-after-download-only.out" 2>&1; then
  cat "$work/nix-valid-host-install-after-download-only.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-after-download-only.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-after-download-only.out"
  exit 1
fi
assert_no_profile

run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-client \
  --yes > "$work/apm-install-host-install.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" --arg leaf "$install_leaf_store" \
  '[.downloads.paths[].store_path] as $downloaded_paths
  | .action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .reinstall == false
    and .download_only == false
    and .no_deps == false
    and .dry_run == false
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-client"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and .roots[0].explicit == true
    and (.closure | length >= 2)
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)
    and ($downloaded_paths | index($store) != null)
    and ($downloaded_paths | index($leaf) != null)' \
  "$work/apm-install-host-install.json" >/dev/null
nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-imported.out" 2>&1
nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-imported.out" 2>&1
"$profile/current/bin/host-install-tool" > "$work/host-install-run.out"
grep -q "host leaf package executed" "$work/host-install-run.out"
grep -q "host install package executed" "$work/host-install-run.out"
"$profile/current/bin/host-leaf-tool" > "$work/host-leaf-run.out"
grep -q "host leaf package executed" "$work/host-leaf-run.out"
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm --json search hostinstall --installed \
  --registry host-install-client > "$work/apm-search-installed-host-install.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostinstall"
    and .[0].registry == "host-install-client"
    and .[0].version == "1.0.0"' \
  "$work/apm-search-installed-host-install.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json list --installed \
  --registry host-install-client > "$work/apm-list-installed-host-install.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 2
    and any(.[]; .name == "hostinstall"
      and .registry == "host-install-client"
      and .version == "1.0.0"
      and .status == "installed")
    and any(.[]; .name == "hostleaf"
      and .registry == "host-install-client"
      and .version == "1.0.0"
      and .status == "installed")' \
  "$work/apm-list-installed-host-install.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json show hostinstall \
  --registry host-install-client > "$work/apm-show-installed-host-install.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" \
  '.name == "hostinstall"
    and .registry == "host-install-client"
    and .version == "1.0.0"
    and .installed == true
    and .store_path == $store
    and (.dependencies | index("hostleaf") != null)' \
  "$work/apm-show-installed-host-install.json" >/dev/null
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm verify hostinstall > "$work/apm-verify-host-install.out" 2>&1
grep -q "integrity verified" "$work/apm-verify-host-install.out"
run_clean $AOS_SELF_PKG/bin/apm --json verify hostinstall > "$work/apm-verify-host-install.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" \
  '.package == "hostinstall"
    and .registry == "host-install-client"
    and .version == "1.0.0"
    and .store_path == $store
    and .verified == true
    and (.expected_nar_hash | startswith("sha256:"))
    and (.actual_nar_hash | startswith("sha256:"))' \
  "$work/apm-verify-host-install.json" >/dev/null
assert_default_profile_absent
run_clean $AOS_SELF_PKG/bin/apm source hostinstall --show-drv \
  > "$work/apm-source-host-install.out" 2>&1
grep -q "$install_drv" "$work/apm-source-host-install.out"
run_clean $AOS_SELF_PKG/bin/apm --json source hostinstall --show-drv \
  > "$work/apm-source-host-install.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg source "$install_drv" \
  --arg store "$install_store" \
  '.package == "hostinstall"
    and .registry == "host-install-client"
    and .source_drv == $source
    and (.source_nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and .installed == true
    and .installed_store_path == $store' \
  "$work/apm-source-host-install.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json source hostinstall --fetch --verify \
  > "$work/apm-source-host-install-verify.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg source "$install_drv" \
  --arg store "$install_store" \
  '.package == "hostinstall"
    and .registry == "host-install-client"
    and .source_drv == $source
    and (.source_nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and .installed == true
    and .installed_store_path == $store
    and .built_path == $store
    and (.expected_nar_hash | startswith("sha256:"))
    and (.actual_nar_hash | startswith("sha256:"))
    and .verified == true' \
  "$work/apm-source-host-install-verify.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm files hostinstall > "$work/apm-files-host-install.out" 2>&1
grep -q "bin/host-install-tool" "$work/apm-files-host-install.out"
run_clean $AOS_SELF_PKG/bin/apm --json files hostleaf > "$work/apm-files-host-leaf.json"
$AOS_JQ_PKG/bin/jq -e \
  'index("bin/host-leaf-tool") != null and index("share/host-leaf/payload.txt") != null' \
  "$work/apm-files-host-leaf.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json depends hostinstall > "$work/apm-depends-host-install.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg app "$install_hash" \
  --arg leaf "$install_leaf_hash" \
  '.package == "hostinstall"
    and .registry == "host-install-client"
    and .installed == true
    and .tree.name == "hostinstall"
    and .tree.store_hash == $app
    and (.tree.children | any(.name == "hostleaf"
      and .version == "1.0.0"
      and .store_hash == $leaf))
    and .unique_store_paths >= 2' \
  "$work/apm-depends-host-install.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json rdepends hostleaf > "$work/apm-rdepends-host-leaf.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg leaf "$install_leaf_hash" \
  '.package == "hostleaf"
    and .target_versions == "1.0.0"
    and (.target_hashes | index($leaf) != null)
    and (.dependents | any(.name == "hostinstall" and .version == "1.0.0"))' \
  "$work/apm-rdepends-host-leaf.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json policy hostleaf > "$work/apm-policy-host-leaf.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package == "hostleaf"
    and .installed == "1.0.0"
    and .candidate == "1.0.0"
    and (.versions | any(.version == "1.0.0"
      and .registry == "host-install-client"
      and .installed == true))' \
  "$work/apm-policy-host-leaf.json" >/dev/null

install_leaf_store_v2=$(nix_build "$work/host-install-fixtures.nix" -A leafV2 --no-out-link)
install_leaf_hash_v2=$(basename "$install_leaf_store_v2" | cut -d- -f1)
install_leaf_drv_v2=$(nix_store -q --deriver "$install_leaf_store_v2")
test -e "$install_leaf_drv_v2"
install_store_v2=$(nix_build "$work/host-install-fixtures.nix" -A appV2 --no-out-link)
install_hash_v2=$(basename "$install_store_v2" | cut -d- -f1)
install_drv_v2=$(nix_store -q --deriver "$install_store_v2")
test -e "$install_drv_v2"
run_clean $AOS_SELF_PKG/bin/apr --json publish "$install_leaf_store_v2" \
  --name hostleaf \
  --version 2.0.0 \
  --description "Host APM dependency fixture v2" \
  --license MIT \
  --maintainer host@example.invalid \
  --registry host-install-channel \
  --key-id channel \
  --no-commit > "$work/apr-publish-host-leaf-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$install_leaf_store_v2" \
  --arg source "$install_leaf_drv_v2" \
  '.action == "publish"
    and .registry == "host-install-channel"
    and .package == "hostleaf"
    and .version == "2.0.0"
    and .store_path == $store
    and .source.store_path == $source
    and (.source.nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and (.source.nar_size > 0)
    and .committed == false' \
  "$work/apr-publish-host-leaf-v2.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json publish "$install_store_v2" \
  --name hostinstall \
  --version 2.0.0 \
  --description "Host APM install fixture v2" \
  --license MIT \
  --maintainer host@example.invalid \
  --registry host-install-channel \
  --key-id channel \
  --no-commit > "$work/apr-publish-host-install-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$install_store_v2" \
  --arg source "$install_drv_v2" \
  '.action == "publish"
    and .registry == "host-install-channel"
    and .package == "hostinstall"
    and .version == "2.0.0"
    and .store_path == $store
    and .source.store_path == $source
    and (.source.nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and (.source.nar_size > 0)
    and .committed == false' \
  "$work/apr-publish-host-install-v2.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json cache generate \
  --registry host-install-channel \
  --output "$work/install-static-cache-output/cache" \
  --key "$work/host-install-cache-signing-key" \
  --cache-url "http://127.0.0.1:$install_cache_port/cache" \
  --priority 77 \
  --no-commit > "$work/apr-cache-host-install-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg output "$work/install-static-cache-output/cache" \
  --arg cache_url "http://127.0.0.1:$install_cache_port/cache" \
  --arg upload_url "$install_default_upload" \
  --arg upload_url_mirror "$install_default_upload_mirror" \
  '.action == "cache_generate"
    and .registry == "host-install-channel"
    and .output_dir == $output
    and .paths >= 4
    and .narinfos >= 4
    and .nars >= 4
    and .cache_url == $cache_url
    and .priority == 77
    and .upload_urls == [$upload_url, $upload_url_mirror]
    and .uploaded == true
    and .cache_pointer_updated == false
    and .committed == false' \
  "$work/apr-cache-host-install-v2.json" >/dev/null
test -f "$work/install-static-cache-output/cache/$install_leaf_hash.narinfo"
test -f "$work/install-static-cache-output/cache/$install_leaf_hash_v2.narinfo"
test -f "$work/install-static-cache-output/cache/$install_hash_v2.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-output/cache/$install_leaf_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-output/cache/$install_leaf_hash_v2.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-output/cache/$install_hash_v2.narinfo"
test -f "$work/install-static-cache-upload/cache/$install_leaf_hash.narinfo"
test -f "$work/install-static-cache-upload/cache/$install_leaf_hash_v2.narinfo"
test -f "$work/install-static-cache-upload/cache/$install_hash.narinfo"
test -f "$work/install-static-cache-upload/cache/$install_hash_v2.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/cache/$install_leaf_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/cache/$install_leaf_hash_v2.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/cache/$install_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/cache/$install_hash_v2.narinfo"
find "$work/install-static-cache-upload/cache/nar" -type f | grep -q .
test -f "$work/install-static-cache-upload/cache-mirror/$install_leaf_hash_v2.narinfo"
test -f "$work/install-static-cache-upload/cache-mirror/$install_hash_v2.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/cache-mirror/$install_leaf_hash_v2.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/cache-mirror/$install_hash_v2.narinfo"
find "$work/install-static-cache-upload/cache-mirror/nar" -type f | grep -q .
git -C "$install_reg" add -A
git -C "$install_reg" \
  -c gpg.format=ssh \
  -c gpg.ssh.program=$AOS_OPENSSH_PKG/bin/ssh-keygen \
  -c user.signingkey="$work/host-install-release-key" \
  commit -S -m "release: hostinstall 2.0.0" \
  > "$work/git-commit-host-install-v2.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json release 2.0.0 \
  --registry host-install-channel \
  --key "$work/host-install-release-key" \
  --cache-key "$work/host-install-cache-signing-key" \
  --cache-url "http://127.0.0.1:$install_cache_port/cache" \
  --cache-priority 77 \
  --channel stable \
  --count 256 > "$work/apr-release-host-install-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg cache_url "http://127.0.0.1:$install_cache_port/cache" \
  --arg upload_url "$install_default_upload" \
  --arg upload_url_mirror "$install_default_upload_mirror" \
  '.action == "release"
    and .status == "released"
    and .registry == "host-install-channel"
    and .version == "2.0.0"
    and .dry_run == false
    and .cache_url == $cache_url
    and .cache_priority == 77
    and .cache_pointer_updated == false
    and .upload_urls == [$upload_url, $upload_url_mirror]
    and .channel.name == "stable"
    and .channel.action == "advance"
    and .channel.count == 256
    and .channel.touched_partitions == 256
    and (.cache.paths >= 4)
    and (.cache.remote_skipped >= 4)
    and (.full_pack | startswith("pack-") and endswith(".pack"))
    and (.deltas | index("delta-1.0.0.pack.zst") != null)
    and (.uploaded_files > 0)
    and (.uploaded_bytes > 0)' \
  "$work/apr-release-host-install-v2.json" >/dev/null
git -C "$install_reg" rev-parse --verify '2.0.0^{tag}' \
  > "$work/apr-release-host-install-v2-tag.out"
test -f "$work/install-static-cache-upload/cache/$install_leaf_hash_v2.narinfo"
test -f "$work/install-static-cache-upload/cache/$install_hash_v2.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/cache/$install_leaf_hash_v2.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/cache/$install_hash_v2.narinfo"
test -f "$work/install-static-cache-upload/cache/releases/2/0/0/objects/info/packs"
test -f "$work/install-static-cache-upload/cache/releases/2/0/0/objects/pack/delta-1.0.0.pack.zst"
grep -q "BEGIN SSH SIGNATURE" \
  "$work/install-static-cache-upload/cache/channels/stable/00"
test -f "$work/install-static-cache-upload/cache-mirror/releases/2/0/0/objects/info/packs"
test -f "$work/install-static-cache-upload/cache-mirror/releases/2/0/0/objects/pack/delta-1.0.0.pack.zst"
grep -q "BEGIN SSH SIGNATURE" \
  "$work/install-static-cache-upload/cache-mirror/channels/stable/00"

home="$static_channel_home"
config="$static_channel_config"
data="$static_channel_data"
cache="$static_channel_cache"
profile_root="$static_channel_profile_root"
profile="$static_channel_profile"
channel_config="$config/apm/registries.d/host-install-channel.toml"
run_clean $AOS_SELF_PKG/bin/apm --json update --registry host-install-channel \
  > "$work/apm-update-host-install-channel-v2.json" 2>&1 || {
  cat "$work/apm-update-host-install-channel-v2.json"
  exit 1
}
$AOS_JQ_PKG/bin/jq -e \
  '.registry == "host-install-channel"
    and .updated == 1
    and (.registries | length == 1)
    and .registries[0].registry == "host-install-channel"
    and .registries[0].status == "updated"
    and .registries[0].packages == 3
    and .registries[0].updated == 3
    and .registries[0].added == 0
    and .registries[0].removed == 0
    and (.registries[0].commit | length == 64)' \
  "$work/apm-update-host-install-channel-v2.json" >/dev/null || {
  cat "$work/apm-update-host-install-channel-v2.json"
  exit 1
}
grep -q 'floor = "2.0.0"' "$channel_config"
run_clean $AOS_SELF_PKG/bin/apm list --upgradable \
  > "$work/apm-upgradable-host-install-channel.out" 2>&1 || {
  cat "$work/apm-upgradable-host-install-channel.out"
  exit 1
}
grep -q "hostinstall/host-install-channel" \
  "$work/apm-upgradable-host-install-channel.out" || {
  cat "$work/apm-upgradable-host-install-channel.out"
  exit 1
}
grep -q "upgradable: 2.0.0" \
  "$work/apm-upgradable-host-install-channel.out" || {
  cat "$work/apm-upgradable-host-install-channel.out"
  exit 1
}
nix_store --delete --ignore-liveness "$install_store_v2" \
  > "$work/nix-delete-host-install-channel-upgrade-v2.out" 2>&1
nix_store --delete --ignore-liveness "$install_leaf_store_v2" \
  > "$work/nix-delete-host-leaf-channel-upgrade-v2.out" 2>&1
if nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-channel-upgrade-v2-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-install-channel-upgrade-v2-deleted.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store_v2" \
  > "$work/nix-valid-host-leaf-channel-upgrade-v2-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-channel-upgrade-v2-deleted.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json upgrade hostinstall --yes \
  > "$work/apm-upgrade-host-install-channel-v2.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" \
  '.action == "upgrade"
    and .status == "upgraded"
    and .requested == ["hostinstall"]
    and .exclude == []
    and .dry_run == false
    and .generation == 2
    and .upgraded == 1
    and .held_back == []
    and (.upgrades | length == 1)
    and .upgrades[0].name == "hostinstall"
    and .upgrades[0].registry == "host-install-channel"
    and .upgrades[0].old_version == "1.0.0"
    and .upgrades[0].new_version == "2.0.0"
    and .upgrades[0].new_store_path == $store
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  "$work/apm-upgrade-host-install-channel-v2.json" >/dev/null
nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-channel-upgrade-v2-imported.out" 2>&1
nix_store --check-validity "$install_leaf_store_v2" \
  > "$work/nix-valid-host-leaf-channel-upgrade-v2-imported.out" 2>&1
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-channel-upgrade-v2-run.out"
grep -q "host leaf package v2 executed" \
  "$work/host-install-channel-upgrade-v2-run.out"
grep -q "host install package v2 executed" \
  "$work/host-install-channel-upgrade-v2-run.out"
"$profile/current/bin/host-leaf-tool" \
  > "$work/host-leaf-channel-upgrade-v2-run.out"
grep -q "host leaf package v2 executed" \
  "$work/host-leaf-channel-upgrade-v2-run.out"
assert_default_profile_absent
rm -rf "$profile_root"
home="$main_home"
config="$main_config"
data="$main_data"
cache="$main_cache"
profile_root="$main_profile_root"
profile="$main_profile"

