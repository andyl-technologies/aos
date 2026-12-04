# Host APR/APM command-surface section: Consumer NAR download cache, unpublish/retirement, and final assertions.
# Sourced by pkgs/tools/aos/tests/host-apr-apm-command-surface.bash.

# The consumer NAR download cache lives directly under <cache>/apm as
# <hash>.nar.zst; producer static caches under <cache>/apm/registry-static
# are a separate artifact that `apm clean` does not manage. Scope the
# download-cache assertions to maxdepth 1 so they only cover what clean
# is responsible for.
if ! find "$cache/apm" -maxdepth 1 -name '*.nar.zst' | grep -q .; then
  find "$cache/apm" -maxdepth 2 -print 2>/dev/null || true
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json clean > "$work/apm-clean-host-install-cache.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "clean"
    and .mode == "cache"
    and .status == "cleaned"
    and .files_removed >= 1
    and .freed_bytes > 0
    and (.freed | length > 0)' \
  "$work/apm-clean-host-install-cache.json" >/dev/null
if find "$cache/apm" -maxdepth 1 -name '*.nar.zst' | grep -q .; then
  find "$cache/apm" -maxdepth 2 -print
  exit 1
fi
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm --json unhold hostinstall > "$work/apm-unhold-host-install.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" \
  '.action == "unhold"
    and .status == "unheld"
    and .package == "hostinstall"
    and .name == "hostinstall"
    and .version == "2.0.0"
    and .registry == "host-install-client"
    and .store_path == $store
    and .held == false' \
  "$work/apm-unhold-host-install.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json held > "$work/apm-held-host-install-after-unhold.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' "$work/apm-held-host-install-after-unhold.json" >/dev/null
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm --json remove hostinstall --autoremove --dry-run \
  > "$work/apm-remove-host-install-autoremove-dry-run.json"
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
    and .packages[0].version == "2.0.0"
    and .packages[0].registry == "host-install-client"
    and .packages[0].store_path == $store
    and .packages[0].explicit == true
    and .packages[0].held == false
    and (.orphans | length == 1)
    and .orphans[0].name == "hostleaf"
    and .orphans[0].version == "2.0.0"
    and .orphans[0].registry == "host-install-client"
    and .orphans[0].store_path == $leaf
    and .orphans[0].explicit == false' \
  "$work/apm-remove-host-install-autoremove-dry-run.json" >/dev/null
"$profile/current/bin/host-install-tool" > "$work/host-install-v2-after-remove-dry-run.out"
grep -q "host leaf package v2 executed" "$work/host-install-v2-after-remove-dry-run.out"
grep -q "host install package v2 executed" "$work/host-install-v2-after-remove-dry-run.out"
run_clean $AOS_SELF_PKG/bin/apm list --installed > "$work/apm-installed-after-remove-dry-run.out" 2>&1
grep -q "hostinstall/host-install-client" "$work/apm-installed-after-remove-dry-run.out"
grep -q "hostleaf/host-install-client" "$work/apm-installed-after-remove-dry-run.out"
test "$(profile_generation_count)" = "4"
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm --json remove hostinstall --yes \
  > "$work/apm-remove-host-install.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" \
  '.action == "remove"
    and .status == "removed"
    and .requested == ["hostinstall"]
    and .autoremove == false
    and .dry_run == false
    and .generation == 5
    and .removed == 1
    and .explicit_removed == 1
    and .orphan_removed == 0
    and (.packages | length == 1)
    and .packages[0].name == "hostinstall"
    and .packages[0].version == "2.0.0"
    and .packages[0].registry == "host-install-client"
    and .packages[0].store_path == $store
    and .packages[0].explicit == true
    and .packages[0].held == false
    and .orphans == []' \
  "$work/apm-remove-host-install.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm list --installed > "$work/apm-installed-after-host-remove.out" 2>&1
if grep -q "hostinstall" "$work/apm-installed-after-host-remove.out"; then
  cat "$work/apm-installed-after-host-remove.out"
  exit 1
fi
grep -q "hostleaf/host-install-client" "$work/apm-installed-after-host-remove.out"
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm --json autoremove --yes \
  > "$work/apm-autoremove-host-leaf.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_leaf_store_v2" \
  '.action == "autoremove"
    and .status == "removed"
    and .requested == []
    and .autoremove == true
    and .dry_run == false
    and .generation == 6
    and .removed == 1
    and .explicit_removed == 0
    and .orphan_removed == 1
    and .packages == []
    and (.orphans | length == 1)
    and .orphans[0].name == "hostleaf"
    and .orphans[0].version == "2.0.0"
    and .orphans[0].registry == "host-install-client"
    and .orphans[0].store_path == $store
    and .orphans[0].explicit == false' \
  "$work/apm-autoremove-host-leaf.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm list --installed > "$work/apm-installed-after-host-autoremove.out" 2>&1
if grep -q "hostleaf" "$work/apm-installed-after-host-autoremove.out"; then
  cat "$work/apm-installed-after-host-autoremove.out"
  exit 1
fi
assert_default_profile_absent

test "$(profile_generation_count)" = "6"
run_clean $AOS_SELF_PKG/bin/apm --json clean --generations --keep 1 \
  > "$work/apm-clean-host-install-generations.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "clean"
    and .mode == "generations"
    and .status == "cleaned"
    and .keep == 1
    and .current_generation == 6
    and .generations_before == [1, 2, 3, 4, 5, 6]
    and .generations_after == [6]
    and .removed_generations == [1, 2, 3, 4, 5]
    and .removed == 5' \
  "$work/apm-clean-host-install-generations.json" >/dev/null
test "$(profile_generation_count)" = "1"
test -d "$profile/gen-6"
test ! -e "$profile/gen-1"
test ! -e "$profile/gen-2"
test ! -e "$profile/gen-3"
test ! -e "$profile/gen-4"
test ! -e "$profile/gen-5"
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm --json gc > "$work/apm-gc-host-install.json" 2>&1 || {
  cat "$work/apm-gc-host-install.json"
  exit 1
}
$AOS_JQ_PKG/bin/jq -e \
  --arg store_dir "$store_dir" \
  --arg state_dir "$state_dir" \
  '.action == "gc"
    and .status == "completed"
    and .success == true
    and .nix_store_dir == $store_dir
    and .nix_state_dir == $state_dir
    and (.stdout | type == "string")
    and (.stderr | type == "string")' \
  "$work/apm-gc-host-install.json" >/dev/null || {
  cat "$work/apm-gc-host-install.json"
  exit 1
}
assert_default_profile_absent

auto_home="$home"
auto_config="$config"
auto_data="$data"
auto_cache="$cache"
auto_profile_root="$profile_root"
auto_profile="$profile"
home="$work/auto-autoremove-home"
config="$work/auto-autoremove-config"
data="$work/auto-autoremove-share"
cache="$work/auto-autoremove-cache"
profile_root="$work/auto-autoremove-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config/apm" "$data" "$cache" "$profile_root"
cat > "$config/apm/apm.conf" << 'EOF'
[settings]
assume_yes = true
auto_autoremove = true
EOF
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify "file://$install_origin" \
  --name host-install-auto-remove \
  --branch stable > "$work/apm-add-host-install-auto-remove.out" 2>&1
grep -q "Registry 'host-install-auto-remove' added" \
  "$work/apm-add-host-install-auto-remove.out"
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-auto-remove \
  > "$work/apm-install-host-install-auto-remove.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" --arg leaf "$install_leaf_store_v2" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-auto-remove"
    and .roots[0].version == "2.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  "$work/apm-install-host-install-auto-remove.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-auto-remove-before-remove.out"
grep -q "host leaf package v2 executed" \
  "$work/host-install-auto-remove-before-remove.out"
grep -q "host install package v2 executed" \
  "$work/host-install-auto-remove-before-remove.out"
run_clean $AOS_SELF_PKG/bin/apm --json remove hostinstall --dry-run \
  > "$work/apm-remove-host-install-auto-remove-dry-run.json"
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
    and .packages[0].version == "2.0.0"
    and .packages[0].registry == "host-install-auto-remove"
    and .packages[0].store_path == $store
    and .packages[0].explicit == true
    and (.orphans | length == 1)
    and .orphans[0].name == "hostleaf"
    and .orphans[0].version == "2.0.0"
    and .orphans[0].registry == "host-install-auto-remove"
    and .orphans[0].store_path == $leaf
    and .orphans[0].explicit == false' \
  "$work/apm-remove-host-install-auto-remove-dry-run.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-auto-remove-after-dry-run.out"
grep -q "host leaf package v2 executed" \
  "$work/host-install-auto-remove-after-dry-run.out"
grep -q "host install package v2 executed" \
  "$work/host-install-auto-remove-after-dry-run.out"
test "$(profile_generation_count)" = "1"
run_clean $AOS_SELF_PKG/bin/apm --json remove hostinstall \
  > "$work/apm-remove-host-install-auto-remove.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" --arg leaf "$install_leaf_store_v2" \
  '.action == "remove"
    and .status == "removed"
    and .requested == ["hostinstall"]
    and .autoremove == true
    and .dry_run == false
    and .generation == 2
    and .removed == 2
    and .explicit_removed == 1
    and .orphan_removed == 1
    and (.packages | length == 1)
    and .packages[0].name == "hostinstall"
    and .packages[0].version == "2.0.0"
    and .packages[0].registry == "host-install-auto-remove"
    and .packages[0].store_path == $store
    and .packages[0].explicit == true
    and (.orphans | length == 1)
    and .orphans[0].name == "hostleaf"
    and .orphans[0].version == "2.0.0"
    and .orphans[0].registry == "host-install-auto-remove"
    and .orphans[0].store_path == $leaf
    and .orphans[0].explicit == false' \
  "$work/apm-remove-host-install-auto-remove.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json list --installed \
  --registry host-install-auto-remove > "$work/apm-installed-auto-remove-empty.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' \
  "$work/apm-installed-auto-remove-empty.json" >/dev/null
test "$(profile_generation_count)" = "2"
assert_default_profile_absent
rm -rf "$profile_root"
home="$auto_home"
config="$auto_config"
data="$auto_data"
cache="$auto_cache"
profile_root="$auto_profile_root"
profile="$auto_profile"

bad_parallel_home="$work/bad-parallel-home"
bad_parallel_config="$work/bad-parallel-config"
bad_parallel_data="$work/bad-parallel-share"
bad_parallel_cache="$work/bad-parallel-cache"
bad_parallel_profile_root="$work/bad-parallel-profiles"
home="$bad_parallel_home"
config="$bad_parallel_config"
data="$bad_parallel_data"
cache="$bad_parallel_cache"
profile_root="$bad_parallel_profile_root"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify "file://$install_origin" \
  --name bad-parallel-reg \
  --branch stable > "$work/apm-add-bad-parallel-reg.out" 2>&1
grep -q "Registry 'bad-parallel-reg' added" \
  "$work/apm-add-bad-parallel-reg.out"
cat > "$config/apm/apm.conf" << 'EOF'
[settings]
parallel_downloads = 0
EOF
if nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-v2-before-bad-parallel.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_store_v2" \
    > "$work/nix-delete-host-install-v2-before-bad-parallel.out" 2>&1
fi
if nix_store --check-validity "$install_leaf_store_v2" \
  > "$work/nix-valid-host-leaf-v2-before-bad-parallel.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_leaf_store_v2" \
    > "$work/nix-delete-host-leaf-v2-before-bad-parallel.out" 2>&1
fi
set +e
run_clean $AOS_COREUTILS_PKG/bin/timeout 10s \
  $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry bad-parallel-reg \
  --yes > "$work/apm-install-bad-parallel.json" 2>&1
bad_parallel_status=$?
set -e
if test "$bad_parallel_status" = "0"; then
  cat "$work/apm-install-bad-parallel.json"
  exit 1
fi
if test "$bad_parallel_status" = "124"; then
  echo "apm install hung with parallel_downloads = 0"
  cat "$work/apm-install-bad-parallel.json"
  exit 1
fi
grep -q "parallel_downloads must be at least 1" \
  "$work/apm-install-bad-parallel.json"
assert_default_profile_absent

home="$auto_home"
config="$auto_config"
data="$auto_data"
cache="$auto_cache"
profile_root="$auto_profile_root"
profile="$auto_profile"

if nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-v2-before-orphan.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_store_v2" \
    > "$work/nix-delete-host-install-v2-before-orphan.out" 2>&1
fi
if nix_store --check-validity "$install_leaf_store_v2" \
  > "$work/nix-valid-host-leaf-v2-before-orphan.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_leaf_store_v2" \
    > "$work/nix-delete-host-leaf-v2-before-orphan.out" 2>&1
fi
home="$work/orphan-home"
config="$work/orphan-config"
data="$work/orphan-share"
cache="$work/orphan-cache"
profile_root="$work/orphan-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify "file://$install_origin" \
  --name orphan-reg \
  --branch stable > "$work/apm-add-orphan-reg.out" 2>&1
grep -q "Registry 'orphan-reg' added" "$work/apm-add-orphan-reg.out"
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry orphan-reg \
  --yes > "$work/apm-install-orphan-reg.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" --arg leaf "$install_leaf_store_v2" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "orphan-reg"
    and .roots[0].version == "2.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  "$work/apm-install-orphan-reg.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-orphan-before-remove.out"
grep -q "host leaf package v2 executed" \
  "$work/host-install-orphan-before-remove.out"
grep -q "host install package v2 executed" \
  "$work/host-install-orphan-before-remove.out"
run_clean $AOS_SELF_PKG/bin/apm --json orphans \
  > "$work/apm-orphans-before-registry-remove.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' \
  "$work/apm-orphans-before-registry-remove.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json registry remove orphan-reg \
  > "$work/apm-registry-remove-orphan-reg.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg config_path "$config/apm/registries.d/orphan-reg.toml" \
  --arg local_path "$data/apm/registries/orphan-reg" \
  '.action == "registry_remove"
    and .status == "removed"
    and .registry == "orphan-reg"
    and .name == "orphan-reg"
    and .keep_local == false
    and .force == false
    and .config == $config_path
    and .config_removed == true
    and .local == $local_path
    and .local_removed == true
    and .cache_removed == true
    and .trusted_keys_removed == false
    and .orphan_command == "apm orphans"' \
  "$work/apm-registry-remove-orphan-reg.json" >/dev/null
test ! -e "$config/apm/registries.d/orphan-reg.toml"
test ! -e "$data/apm/registries/orphan-reg"
test ! -e "$data/apm/remote/orphan-reg"
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-orphan-after-remove.out"
grep -q "host leaf package v2 executed" \
  "$work/host-install-orphan-after-remove.out"
grep -q "host install package v2 executed" \
  "$work/host-install-orphan-after-remove.out"
run_clean $AOS_SELF_PKG/bin/apm --json orphans \
  > "$work/apm-orphans-after-registry-remove.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 2
    and any(.[]; .name == "hostinstall"
      and .version == "2.0.0"
      and .registry == "orphan-reg"
      and .explicit == true)
    and any(.[]; .name == "hostleaf"
      and .version == "2.0.0"
      and .registry == "orphan-reg"
      and .explicit == false)' \
  "$work/apm-orphans-after-registry-remove.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json registry add --no-verify "file://$install_origin" \
  --name orphan-reg \
  --branch stable > "$work/apm-registry-reattach-orphan-reg.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg config_path "$config/apm/registries.d/orphan-reg.toml" \
  '.action == "registry_add"
    and .status == "added"
    and .registry == "orphan-reg"
    and .name == "orphan-reg"
    and .tracking == "branch:stable"
    and .clone == true
    and .synced == true
    and .verification_disabled == true
    and .config == $config_path
    and .packages >= 3' \
  "$work/apm-registry-reattach-orphan-reg.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json orphans \
  > "$work/apm-orphans-after-registry-reattach.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' \
  "$work/apm-orphans-after-registry-reattach.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json verify hostinstall \
  > "$work/apm-verify-orphan-reattached.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$install_store_v2" \
  '.package == "hostinstall"
    and .registry == "orphan-reg"
    and .version == "2.0.0"
    and .store_path == $store
    and .verified == true
    and (.expected_nar_hash | startswith("sha256:"))
    and (.actual_nar_hash | startswith("sha256:"))' \
  "$work/apm-verify-orphan-reattached.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json registry remove orphan-reg --keep-local \
  > "$work/apm-registry-remove-orphan-reg-keep-local.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg config_path "$config/apm/registries.d/orphan-reg.toml" \
  --arg local_path "$data/apm/registries/orphan-reg" \
  '.action == "registry_remove"
    and .status == "removed"
    and .registry == "orphan-reg"
    and .name == "orphan-reg"
    and .keep_local == true
    and .force == false
    and .config == $config_path
    and .config_removed == true
    and .local == $local_path
    and .local_removed == false
    and .cache_removed == false
    and .trusted_keys_removed == false
    and .orphan_command == "apm orphans"' \
  "$work/apm-registry-remove-orphan-reg-keep-local.json" >/dev/null
test ! -e "$config/apm/registries.d/orphan-reg.toml"
test -d "$data/apm/registries/orphan-reg"
test -d "$data/apm/remote/orphan-reg"
run_clean $AOS_SELF_PKG/bin/apm --json orphans \
  > "$work/apm-orphans-after-registry-keep-local-remove.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 2
    and any(.[]; .name == "hostinstall"
      and .version == "2.0.0"
      and .registry == "orphan-reg"
      and .explicit == true)
    and any(.[]; .name == "hostleaf"
      and .version == "2.0.0"
      and .registry == "orphan-reg"
      and .explicit == false)' \
  "$work/apm-orphans-after-registry-keep-local-remove.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json registry add --no-verify "file://$install_origin" \
  --name orphan-reg \
  --branch stable > "$work/apm-registry-reattach-orphan-reg-after-keep-local.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg config_path "$config/apm/registries.d/orphan-reg.toml" \
  '.action == "registry_add"
    and .status == "added"
    and .registry == "orphan-reg"
    and .name == "orphan-reg"
    and .tracking == "branch:stable"
    and .clone == true
    and .synced == true
    and .verification_disabled == true
    and .config == $config_path
    and .packages >= 3' \
  "$work/apm-registry-reattach-orphan-reg-after-keep-local.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json orphans \
  > "$work/apm-orphans-after-keep-local-reattach.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' \
  "$work/apm-orphans-after-keep-local-reattach.json" >/dev/null
assert_default_profile_absent

home="$main_home"
config="$main_config"
data="$main_data"
cache="$main_cache"
profile_root="$main_profile_root"
profile="$main_profile"
if nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-before-unpublish-client.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_store_v2" \
    > "$work/nix-delete-host-install-before-unpublish-client.out" 2>&1
fi
if nix_store --check-validity "$install_leaf_store_v2" \
  > "$work/nix-valid-host-leaf-before-unpublish-client.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_leaf_store_v2" \
    > "$work/nix-delete-host-leaf-before-unpublish-client.out" 2>&1
fi
home="$work/unpublish-home"
config="$work/unpublish-config"
data="$work/unpublish-share"
cache="$work/unpublish-cache"
profile_root="$work/unpublish-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify "file://$install_origin" \
  --name host-install-retired \
  --branch stable > "$work/apm-add-host-install-retired.out" 2>&1
grep -q "Registry 'host-install-retired' added" \
  "$work/apm-add-host-install-retired.out"
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-retired \
  --yes > "$work/apm-install-host-install-retired-before-unpublish.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" --arg leaf "$install_leaf_store_v2" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-retired"
    and .roots[0].version == "2.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  "$work/apm-install-host-install-retired-before-unpublish.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-retired-before-unpublish-run.out"
grep -q "host leaf package v2 executed" \
  "$work/host-install-retired-before-unpublish-run.out"
grep -q "host install package v2 executed" \
  "$work/host-install-retired-before-unpublish-run.out"
retired_home="$home"
retired_config="$config"
retired_data="$data"
retired_cache="$cache"
retired_profile_root="$profile_root"
retired_profile="$profile"

home="$main_home"
config="$main_config"
data="$main_data"
cache="$main_cache"
profile_root="$main_profile_root"
profile="$main_profile"
run_clean $AOS_SELF_PKG/bin/apr --json unpublish hostinstall 1.0.0 \
  --registry host-install-channel \
  --no-commit > "$work/apr-unpublish-host-install-v1.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "unpublish"
    and .registry == "host-install-channel"
    and .package == "hostinstall"
    and .version == "1.0.0"
    and .platform == null
    and .status == "updated"
    and .package_file == "packages/h/hostinstall.toml"
    and .package_file_removed == false
    and .committed == false
    and .commit_message == null' \
  "$work/apr-unpublish-host-install-v1.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr status --registry host-install-channel \
  > "$work/apr-status-host-install-after-unpublish-v1.out" 2>&1
grep -q "packages/h/hostinstall.toml" \
  "$work/apr-status-host-install-after-unpublish-v1.out"
run_clean $AOS_SELF_PKG/bin/apr --json unpublish hostinstall 1.1.0 \
  --registry host-install-channel \
  --no-commit > "$work/apr-unpublish-host-install-v11.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "unpublish"
    and .registry == "host-install-channel"
    and .package == "hostinstall"
    and .version == "1.1.0"
    and .platform == null
    and .status == "updated"
    and .package_file == "packages/h/hostinstall.toml"
    and .package_file_removed == false
    and .committed == false
    and .commit_message == null' \
  "$work/apr-unpublish-host-install-v11.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json unpublish hostinstall 2.0.0 \
  --registry host-install-channel \
  --message "retire hostinstall package" \
  --key "$work/host-install-release-key" \
  > "$work/apr-unpublish-host-install-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "unpublish"
    and .registry == "host-install-channel"
    and .package == "hostinstall"
    and .version == "2.0.0"
    and .platform == null
    and .status == "removed"
    and .package_file == "packages/h/hostinstall.toml"
    and .package_file_removed == true
    and .committed == true
    and .commit_message == "retire hostinstall package"
    and (.head | length == 64)' \
  "$work/apr-unpublish-host-install-v2.json" >/dev/null
test ! -e "$install_reg/packages/h/hostinstall.toml"
test -f "$install_reg/store/$(printf %.2s "$install_hash")/$install_hash"
test -f "$install_reg/store/$(printf %.2s "$install_hash_v11")/$install_hash_v11"
test -f "$install_reg/store/$(printf %.2s "$install_hash_v2")/$install_hash_v2"
if run_clean $AOS_SELF_PKG/bin/apr --json show hostinstall \
  --registry host-install-channel > "$work/apr-show-host-install-after-unpublish.json" 2>&1; then
  cat "$work/apr-show-host-install-after-unpublish.json"
  exit 1
fi
$AOS_JQ_PKG/bin/jq -e \
  --arg message "package 'hostinstall' not found in registry" \
  '.error | contains($message)' \
  "$work/apr-show-host-install-after-unpublish.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json packages --registry host-install-channel \
  > "$work/apr-packages-after-host-install-unpublish.json"
$AOS_JQ_PKG/bin/jq -e \
  'all(.[]; .name != "hostinstall")
    and any(.[]; .name == "hostleaf" and .version == "2.0.0")' \
  "$work/apr-packages-after-host-install-unpublish.json" >/dev/null
unpublish_head=$(git -C "$install_reg" rev-parse HEAD)
run_clean $AOS_SELF_PKG/bin/apr --json push \
  --registry host-install-channel \
  --branch stable > "$work/apr-push-host-install-unpublish.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg head "$unpublish_head" \
  '.action == "push"
    and .branch == "stable"
    and .set_upstream == false
    and .force == false
    and .head == $head
    and (.branches | any(.name == "origin/stable" and .remote == true))' \
  "$work/apr-push-host-install-unpublish.json" >/dev/null

home="$retired_home"
config="$retired_config"
data="$retired_data"
cache="$retired_cache"
profile_root="$retired_profile_root"
profile="$retired_profile"
run_clean $AOS_SELF_PKG/bin/apm --json update --registry host-install-retired \
  > "$work/apm-update-host-install-retired-after-unpublish.json" 2>&1 || {
  cat "$work/apm-update-host-install-retired-after-unpublish.json"
  exit 1
}
$AOS_JQ_PKG/bin/jq -e \
  --arg head "$unpublish_head" \
  '.registry == "host-install-retired"
    and .updated == 1
    and (.registries | length == 1)
    and .registries[0].registry == "host-install-retired"
    and .registries[0].status == "updated"
    and .registries[0].commit == $head
    and .registries[0].packages == 2
    and .registries[0].added == 0
    and .registries[0].updated == 2
    and .registries[0].removed == 1' \
  "$work/apm-update-host-install-retired-after-unpublish.json" >/dev/null || {
  cat "$work/apm-update-host-install-retired-after-unpublish.json"
  exit 1
}
run_clean $AOS_SELF_PKG/bin/apm --json search hostinstall \
  --registry host-install-retired \
  > "$work/apm-search-host-install-retired-after-unpublish.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' \
  "$work/apm-search-host-install-retired-after-unpublish.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm policy hostinstall \
  > "$work/apm-policy-host-install-retired-after-unpublish.out" 2>&1
grep -q "Installed: 2.0.0" \
  "$work/apm-policy-host-install-retired-after-unpublish.out"
grep -q "Candidate: (none)" \
  "$work/apm-policy-host-install-retired-after-unpublish.out"
grep -q "installed, unavailable" \
  "$work/apm-policy-host-install-retired-after-unpublish.out"
run_clean $AOS_SELF_PKG/bin/apm --json policy hostinstall \
  > "$work/apm-policy-host-install-retired-after-unpublish.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package == "hostinstall"
    and .installed == "2.0.0"
    and .candidate == null
    and .versions == []
    and (.unavailable_installed | length == 1)
    and .unavailable_installed[0].version == "2.0.0"
    and .unavailable_installed[0].registry == "host-install-retired"' \
  "$work/apm-policy-host-install-retired-after-unpublish.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json search hostinstall --installed \
  > "$work/apm-search-installed-host-install-retired-after-unpublish.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostinstall"
    and .[0].registry == "host-install-retired"
    and .[0].version == "2.0.0"' \
  "$work/apm-search-installed-host-install-retired-after-unpublish.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json source hostinstall --show-drv \
  > "$work/apm-source-host-install-retired-after-unpublish.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg source "$install_drv_v2" \
  --arg store "$install_store_v2" \
  '.package == "hostinstall"
    and .registry == "host-install-retired"
    and .source_drv == $source
    and (.source_nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and .installed == true
    and .installed_store_path == $store' \
  "$work/apm-source-host-install-retired-after-unpublish.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-retired-after-unpublish-run.out"
grep -q "host leaf package v2 executed" \
  "$work/host-install-retired-after-unpublish-run.out"
grep -q "host install package v2 executed" \
  "$work/host-install-retired-after-unpublish-run.out"
assert_default_profile_absent
assert_default_system_config_unused

mkdir -p "$out"
echo "PASS" > "$out/result"
