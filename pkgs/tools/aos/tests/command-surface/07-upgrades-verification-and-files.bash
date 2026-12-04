# Host APR/APM command-surface section: Package upgrades, verification, and installed file inventory.
# Sourced by pkgs/tools/aos/tests/host-apr-apm-command-surface.bash.

main_home="$home"
main_config="$config"
main_data="$data"
main_cache="$cache"
main_profile_root="$profile_root"
main_profile="$profile"
home="$work/channel-v2-home"
config="$work/channel-v2-config"
data="$work/channel-v2-share"
cache="$work/channel-v2-cache"
profile_root="$work/channel-v2-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add "http://127.0.0.1:$install_cache_port/cache" \
  --name host-install-channel \
  --channel stable \
  --trust-key "$install_channel_trust_key" \
  > "$work/apm-add-host-install-channel-v2.out" 2>&1
grep -q "Registry 'host-install-channel' added" \
  "$work/apm-add-host-install-channel-v2.out"
channel_v2_config="$config/apm/registries.d/host-install-channel.toml"
grep -q 'channel = "stable"' "$channel_v2_config"
grep -q 'floor = "2.0.0"' "$channel_v2_config"
run_clean $AOS_SELF_PKG/bin/apm search hostinstall \
  --registry host-install-channel \
  > "$work/apm-search-host-install-channel-v2.out" 2>&1
grep -q "hostinstall/host-install-channel 2.0.0" \
  "$work/apm-search-host-install-channel-v2.out"
nix_store --delete --ignore-liveness "$install_store_v2" \
  > "$work/nix-delete-host-install-channel-v2.out" 2>&1
nix_store --delete --ignore-liveness "$install_leaf_store_v2" \
  > "$work/nix-delete-host-leaf-channel-v2.out" 2>&1
if nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-channel-v2-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-install-channel-v2-deleted.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store_v2" \
  > "$work/nix-valid-host-leaf-channel-v2-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-channel-v2-deleted.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-channel \
  --yes > "$work/apm-install-host-install-channel-v2.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" --arg leaf "$install_leaf_store_v2" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-channel"
    and .roots[0].version == "2.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  "$work/apm-install-host-install-channel-v2.json" >/dev/null
nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-channel-v2-imported.out" 2>&1
nix_store --check-validity "$install_leaf_store_v2" \
  > "$work/nix-valid-host-leaf-channel-v2-imported.out" 2>&1
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-channel-v2-run.out"
grep -q "host leaf package v2 executed" "$work/host-install-channel-v2-run.out"
grep -q "host install package v2 executed" "$work/host-install-channel-v2-run.out"
assert_default_profile_absent
rm -rf "$profile_root"
home="$main_home"
config="$main_config"
data="$main_data"
cache="$main_cache"
profile_root="$main_profile_root"
profile="$main_profile"

git -C "$install_reg" push origin 1.0.0 2.0.0 \
  > "$work/git-push-host-install-tags.out" 2>&1
main_home="$home"
main_config="$config"
main_data="$data"
main_cache="$cache"
main_profile_root="$profile_root"
main_profile="$profile"
home="$work/tagged-home"
config="$work/tagged-config"
data="$work/tagged-share"
cache="$work/tagged-cache"
profile_root="$work/tagged-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify "file://$install_origin" \
  --name host-install-tag \
  --tag 1.0.0 > "$work/apm-add-host-install-tag.out" 2>&1
grep -q "Registry 'host-install-tag' added" \
  "$work/apm-add-host-install-tag.out"
tag_config="$config/apm/registries.d/host-install-tag.toml"
grep -q 'tag = "1.0.0"' "$tag_config"
run_clean $AOS_SELF_PKG/bin/apm search hostinstall \
  --registry host-install-tag \
  > "$work/apm-search-host-install-tag.out" 2>&1
grep -q "hostinstall/host-install-tag 1.0.0" \
  "$work/apm-search-host-install-tag.out"
if grep -q "2.0.0" "$work/apm-search-host-install-tag.out"; then
  cat "$work/apm-search-host-install-tag.out"
  exit 1
fi
if nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-before-tag.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_store" \
    > "$work/nix-delete-host-install-before-tag.out" 2>&1
fi
if nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-before-tag.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_leaf_store" \
    > "$work/nix-delete-host-leaf-before-tag.out" 2>&1
fi
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-tag \
  --yes > "$work/apm-install-host-install-tag.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" --arg leaf "$install_leaf_store" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-tag"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  "$work/apm-install-host-install-tag.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-tag-run.out"
grep -q "host leaf package executed" "$work/host-install-tag-run.out"
grep -q "host install package executed" "$work/host-install-tag-run.out"
if grep -q "v2 executed" "$work/host-install-tag-run.out"; then
  cat "$work/host-install-tag-run.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm list --upgradable \
  > "$work/apm-upgradable-host-install-tag.out" 2>&1
if grep -q "hostinstall/host-install-tag" \
  "$work/apm-upgradable-host-install-tag.out"; then
  cat "$work/apm-upgradable-host-install-tag.out"
  exit 1
fi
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
home="$work/version-home"
config="$work/version-config"
data="$work/version-share"
cache="$work/version-cache"
profile_root="$work/version-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm --json registry add --no-verify "file://$install_origin" \
  --name host-install-version \
  --version '^1.0' > "$work/apm-add-host-install-version.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg config_path "$config/apm/registries.d/host-install-version.toml" \
  '.action == "registry_add"
    and .status == "added"
    and .registry == "host-install-version"
    and .name == "host-install-version"
    and .tracking == "version:^1.0"
    and .clone == true
    and .synced == true
    and .packages == 3
    and .config == $config_path
    and .verification_disabled == true
    and (.last_commit | length == 64)' \
  "$work/apm-add-host-install-version.json" >/dev/null
version_config="$config/apm/registries.d/host-install-version.toml"
grep -q 'version = "^1.0"' "$version_config"
run_clean $AOS_SELF_PKG/bin/apm search hostinstall \
  --registry host-install-version \
  > "$work/apm-search-host-install-version.out" 2>&1
grep -q "hostinstall/host-install-version 1.0.0" \
  "$work/apm-search-host-install-version.out"
if grep -q "2.0.0" "$work/apm-search-host-install-version.out"; then
  cat "$work/apm-search-host-install-version.out"
  exit 1
fi
if nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-before-version.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_store" \
    > "$work/nix-delete-host-install-before-version.out" 2>&1
fi
if nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-before-version.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_leaf_store" \
    > "$work/nix-delete-host-leaf-before-version.out" 2>&1
fi
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-version \
  --yes > "$work/apm-install-host-install-version.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" --arg leaf "$install_leaf_store" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-version"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  "$work/apm-install-host-install-version.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-version-run.out"
grep -q "host leaf package executed" "$work/host-install-version-run.out"
grep -q "host install package executed" "$work/host-install-version-run.out"
if grep -q "v2 executed" "$work/host-install-version-run.out"; then
  cat "$work/host-install-version-run.out"
  exit 1
fi
assert_default_profile_absent
version_home="$home"
version_config_root="$config"
version_data="$data"
version_cache="$cache"
version_profile_root="$profile_root"
version_profile="$profile"
home="$main_home"
config="$main_config"
data="$main_data"
cache="$main_cache"
profile_root="$main_profile_root"
profile="$main_profile"

install_leaf_store_v11=$(nix_build "$work/host-install-fixtures.nix" -A leafV11 --no-out-link)
install_leaf_hash_v11=$(basename "$install_leaf_store_v11" | cut -d- -f1)
install_leaf_drv_v11=$(nix_store -q --deriver "$install_leaf_store_v11")
test -e "$install_leaf_drv_v11"
install_store_v11=$(nix_build "$work/host-install-fixtures.nix" -A appV11 --no-out-link)
install_hash_v11=$(basename "$install_store_v11" | cut -d- -f1)
install_drv_v11=$(nix_store -q --deriver "$install_store_v11")
test -e "$install_drv_v11"
run_clean $AOS_SELF_PKG/bin/apr --json publish "$install_leaf_store_v11" \
  --name hostleaf \
  --version 1.1.0 \
  --description "Host APM dependency fixture v1.1" \
  --license MIT \
  --maintainer host@example.invalid \
  --registry host-install-channel \
  --key-id channel \
  --no-commit > "$work/apr-publish-host-leaf-v11.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$install_leaf_store_v11" \
  --arg source "$install_leaf_drv_v11" \
  '.action == "publish"
    and .registry == "host-install-channel"
    and .package == "hostleaf"
    and .version == "1.1.0"
    and .store_path == $store
    and .source.store_path == $source
    and (.source.nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and (.source.nar_size > 0)
    and .committed == false' \
  "$work/apr-publish-host-leaf-v11.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json publish "$install_store_v11" \
  --name hostinstall \
  --version 1.1.0 \
  --description "Host APM install fixture v1.1" \
  --license MIT \
  --maintainer host@example.invalid \
  --registry host-install-channel \
  --key-id channel \
  --no-commit > "$work/apr-publish-host-install-v11.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$install_store_v11" \
  --arg source "$install_drv_v11" \
  '.action == "publish"
    and .registry == "host-install-channel"
    and .package == "hostinstall"
    and .version == "1.1.0"
    and .store_path == $store
    and .source.store_path == $source
    and (.source.nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and (.source.nar_size > 0)
    and .committed == false' \
  "$work/apr-publish-host-install-v11.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json cache generate \
  --registry host-install-channel \
  --output "$work/install-static-cache-output/cache" \
  --key "$work/host-install-cache-signing-key" \
  --cache-url "http://127.0.0.1:$install_cache_port/cache" \
  --priority 77 \
  --no-commit > "$work/apr-cache-host-install-v11.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg output "$work/install-static-cache-output/cache" \
  --arg cache_url "http://127.0.0.1:$install_cache_port/cache" \
  --arg upload_url "$install_default_upload" \
  --arg upload_url_mirror "$install_default_upload_mirror" \
  '.action == "cache_generate"
    and .registry == "host-install-channel"
    and .output_dir == $output
    and .paths >= 6
    and .narinfos >= 6
    and .nars >= 6
    and .cache_url == $cache_url
    and .priority == 77
    and .upload_urls == [$upload_url, $upload_url_mirror]
    and .uploaded == true
    and .cache_pointer_updated == false
    and .committed == false' \
  "$work/apr-cache-host-install-v11.json" >/dev/null
test -f "$work/install-static-cache-output/cache/$install_leaf_hash_v11.narinfo"
test -f "$work/install-static-cache-output/cache/$install_hash_v11.narinfo"
test -f "$work/install-static-cache-upload/cache/$install_leaf_hash_v11.narinfo"
test -f "$work/install-static-cache-upload/cache/$install_hash_v11.narinfo"
test -f "$work/install-static-cache-upload/cache-mirror/$install_leaf_hash_v11.narinfo"
test -f "$work/install-static-cache-upload/cache-mirror/$install_hash_v11.narinfo"
git -C "$install_reg" add -A
git -C "$install_reg" \
  -c gpg.format=ssh \
  -c gpg.ssh.program=$AOS_OPENSSH_PKG/bin/ssh-keygen \
  -c user.signingkey="$work/host-install-release-key" \
  commit -S -m "release: hostinstall 1.1.0" \
  > "$work/git-commit-host-install-v11.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json release 1.1.0 \
  --registry host-install-channel \
  --key "$work/host-install-release-key" \
  --cache-key "$work/host-install-cache-signing-key" \
  --cache-url "http://127.0.0.1:$install_cache_port/cache" \
  --cache-priority 77 > "$work/apr-release-host-install-v11.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg cache_url "http://127.0.0.1:$install_cache_port/cache" \
  --arg upload_url "$install_default_upload" \
  --arg upload_url_mirror "$install_default_upload_mirror" \
  '.action == "release"
    and .status == "released"
    and .registry == "host-install-channel"
    and .version == "1.1.0"
    and .dry_run == false
    and .cache_url == $cache_url
    and .cache_priority == 77
    and .cache_pointer_updated == false
    and .upload_urls == [$upload_url, $upload_url_mirror]
    and .channel == null
    and (.cache.paths >= 6)
    and (.cache.narinfos + .cache.remote_skipped >= 6)
    and (.full_pack | startswith("pack-") and endswith(".pack"))
    and (.uploaded_files > 0)
    and (.uploaded_bytes > 0)' \
  "$work/apr-release-host-install-v11.json" >/dev/null
git -C "$install_reg" rev-parse --verify '1.1.0^{tag}' \
  > "$work/apr-release-host-install-v11-tag.out"
test -f "$work/install-static-cache-upload/cache/$install_leaf_hash_v11.narinfo"
test -f "$work/install-static-cache-upload/cache/$install_hash_v11.narinfo"
test -f "$work/install-static-cache-upload/cache/releases/1/1/0/objects/info/packs"
test -f "$work/install-static-cache-upload/cache-mirror/releases/1/1/0/objects/info/packs"
git -C "$install_reg" push origin 1.1.0 \
  > "$work/git-push-host-install-version-tag.out" 2>&1

home="$version_home"
config="$version_config_root"
data="$version_data"
cache="$version_cache"
profile_root="$version_profile_root"
profile="$version_profile"
run_clean $AOS_SELF_PKG/bin/apm --json update --registry host-install-version \
  > "$work/apm-update-host-install-version-v11.json" 2>&1 || {
  cat "$work/apm-update-host-install-version-v11.json"
  exit 1
}
$AOS_JQ_PKG/bin/jq -e \
  '.registry == "host-install-version"
    and .updated == 1
    and (.registries | length == 1)
    and .registries[0].registry == "host-install-version"
    and .registries[0].status == "updated"
    and .registries[0].packages == 3
    and .registries[0].updated == 3
    and .registries[0].added == 0
    and .registries[0].removed == 0
    and (.registries[0].commit | length == 64)' \
  "$work/apm-update-host-install-version-v11.json" >/dev/null || {
  cat "$work/apm-update-host-install-version-v11.json"
  exit 1
}
run_clean $AOS_SELF_PKG/bin/apm search hostinstall \
  --registry host-install-version \
  > "$work/apm-search-host-install-version-v11.out" 2>&1
grep -q "hostinstall/host-install-version 1.1.0" \
  "$work/apm-search-host-install-version-v11.out"
if grep -q "2.0.0" "$work/apm-search-host-install-version-v11.out"; then
  cat "$work/apm-search-host-install-version-v11.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm list --upgradable \
  > "$work/apm-upgradable-host-install-version.out" 2>&1 || {
  cat "$work/apm-upgradable-host-install-version.out"
  exit 1
}
grep -q "hostinstall/host-install-version" \
  "$work/apm-upgradable-host-install-version.out" || {
  cat "$work/apm-upgradable-host-install-version.out"
  exit 1
}
grep -q "upgradable: 1.1.0" \
  "$work/apm-upgradable-host-install-version.out" || {
  cat "$work/apm-upgradable-host-install-version.out"
  exit 1
}
if grep -q "2.0.0" "$work/apm-upgradable-host-install-version.out"; then
  cat "$work/apm-upgradable-host-install-version.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json list --upgradable \
  --registry host-install-version > "$work/apm-upgradable-host-install-version.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostinstall"
    and .[0].registry == "host-install-version"
    and .[0].version == "1.0.0"
    and (.[0].status | contains("installed"))
    and (.[0].status | contains("upgradable: 1.1.0"))
    and (.[0].status | contains("2.0.0") | not)' \
  "$work/apm-upgradable-host-install-version.json" >/dev/null
nix_store --delete --ignore-liveness "$install_store_v11" \
  > "$work/nix-delete-host-install-version-v11.out" 2>&1
nix_store --delete --ignore-liveness "$install_leaf_store_v11" \
  > "$work/nix-delete-host-leaf-version-v11.out" 2>&1
if nix_store --check-validity "$install_store_v11" \
  > "$work/nix-valid-host-install-version-v11-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-install-version-v11-deleted.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store_v11" \
  > "$work/nix-valid-host-leaf-version-v11-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-version-v11-deleted.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json full-upgrade --yes \
  > "$work/apm-full-upgrade-host-install-version.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v11" \
  '.action == "upgrade"
    and .status == "upgraded"
    and .requested == []
    and .exclude == []
    and .dry_run == false
    and .generation == 2
    and .upgraded == 1
    and .held_back == []
    and (.upgrades | length == 1)
    and .upgrades[0].name == "hostinstall"
    and .upgrades[0].registry == "host-install-version"
    and .upgrades[0].old_version == "1.0.0"
    and .upgrades[0].new_version == "1.1.0"
    and .upgrades[0].new_store_path == $store
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  "$work/apm-full-upgrade-host-install-version.json" >/dev/null
nix_store --check-validity "$install_store_v11" \
  > "$work/nix-valid-host-install-version-v11-imported.out" 2>&1
nix_store --check-validity "$install_leaf_store_v11" \
  > "$work/nix-valid-host-leaf-version-v11-imported.out" 2>&1
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-version-v11-run.out"
grep -q "host leaf package v1.1 executed" \
  "$work/host-install-version-v11-run.out"
grep -q "host install package v1.1 executed" \
  "$work/host-install-version-v11-run.out"
if grep -q "v2 executed" "$work/host-install-version-v11-run.out"; then
  cat "$work/host-install-version-v11-run.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json list --installed \
  --registry host-install-version > "$work/apm-list-installed-host-install-version-v11.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 2
    and any(.[]; .name == "hostinstall"
      and .registry == "host-install-version"
      and .version == "1.1.0"
      and .status == "installed")
    and any(.[]; .name == "hostleaf"
      and .registry == "host-install-version"
      and .version == "1.1.0"
      and .status == "installed")' \
  "$work/apm-list-installed-host-install-version-v11.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json policy hostinstall \
  > "$work/apm-policy-host-install-version-v11.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package == "hostinstall"
    and .installed == "1.1.0"
    and .candidate == "1.1.0"
    and (.versions | length == 1)
    and .versions[0].version == "1.1.0"
    and .versions[0].registry == "host-install-version"
    and .versions[0].installed == true
    and .unavailable_installed == []' \
  "$work/apm-policy-host-install-version-v11.json" >/dev/null
assert_default_profile_absent
rm -rf "$profile_root"
home="$main_home"
config="$main_config"
data="$main_data"
cache="$main_cache"
profile_root="$main_profile_root"
profile="$main_profile"

run_clean $AOS_SELF_PKG/bin/apm --json update --registry host-install-client \
  > "$work/apm-update-host-install-v2-before-push.json" 2>&1 || {
  cat "$work/apm-update-host-install-v2-before-push.json"
  exit 1
}
$AOS_JQ_PKG/bin/jq -e \
  --arg commit "$install_remote_v1_commit" \
  '.registry == "host-install-client"
    and .updated == 1
    and (.registries | length == 1)
    and .registries[0].registry == "host-install-client"
    and .registries[0].status == "updated"
    and .registries[0].commit == $commit
    and .registries[0].packages == 3
    and .registries[0].updated == 0
    and .registries[0].added == 0
    and .registries[0].removed == 0' \
  "$work/apm-update-host-install-v2-before-push.json" >/dev/null || {
  cat "$work/apm-update-host-install-v2-before-push.json"
  exit 1
}
run_clean $AOS_SELF_PKG/bin/apm list --upgradable \
  > "$work/apm-upgradable-host-install-before-push.out" 2>&1 || {
  cat "$work/apm-upgradable-host-install-before-push.out"
  exit 1
}
if grep -q "hostinstall/host-install-client" "$work/apm-upgradable-host-install-before-push.out"; then
  cat "$work/apm-upgradable-host-install-before-push.out"
  exit 1
fi
install_remote_v2_commit=$(git -C "$install_reg" rev-parse HEAD)
run_clean $AOS_SELF_PKG/bin/apr --json push \
  --registry host-install-channel \
  --branch stable > "$work/apr-push-host-install-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg head "$install_remote_v2_commit" \
  '.action == "push"
    and .branch == "stable"
    and .set_upstream == false
    and .force == false
    and .head == $head
    and (.branches | any(.name == "origin/stable" and .remote == true))' \
  "$work/apr-push-host-install-v2.json" >/dev/null

main_home="$home"
main_config="$config"
main_data="$data"
main_cache="$cache"
main_profile_root="$profile_root"
main_profile="$profile"
if nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-no-deps-before-delete.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_store_v2" \
    > "$work/nix-delete-host-install-no-deps-before.out" 2>&1
fi
if nix_store --check-validity "$install_leaf_store_v2" \
  > "$work/nix-valid-host-leaf-no-deps-before-delete.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_leaf_store_v2" \
    > "$work/nix-delete-host-leaf-no-deps-before.out" 2>&1
fi
home="$work/no-deps-home"
config="$work/no-deps-config"
data="$work/no-deps-share"
cache="$work/no-deps-cache"
profile_root="$work/no-deps-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify "file://$install_origin" \
  --name host-install-no-deps \
  --branch stable > "$work/apm-add-host-install-no-deps.out" 2>&1
grep -q "Registry 'host-install-no-deps' added" \
  "$work/apm-add-host-install-no-deps.out"
if run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-no-deps \
  --no-deps \
  --yes > "$work/apm-install-host-install-no-deps-missing.json" 2>&1; then
  cat "$work/apm-install-host-install-no-deps-missing.json"
  exit 1
fi
$AOS_JQ_PKG/bin/jq -e \
  '.error
    | contains("--no-deps requested")
    and contains("hostleaf")
    and contains("store path")' \
  "$work/apm-install-host-install-no-deps-missing.json" >/dev/null
if nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-no-deps-missing.out" 2>&1; then
  cat "$work/nix-valid-host-install-no-deps-missing.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store_v2" \
  > "$work/nix-valid-host-leaf-no-deps-missing.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-no-deps-missing.out"
  exit 1
fi
assert_no_profile
run_clean $AOS_SELF_PKG/bin/apm --json install hostleaf \
  --registry host-install-no-deps \
  --yes > "$work/apm-install-host-leaf-no-deps-base.json"
$AOS_JQ_PKG/bin/jq -e --arg leaf "$install_leaf_store_v2" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostleaf"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostleaf"
    and .roots[0].registry == "host-install-no-deps"
    and .roots[0].version == "2.0.0"
    and .roots[0].store_path == $leaf
    and (.downloads.planned >= 1)
    and (.downloads.downloaded >= 1)
    and (.downloads.imported >= 1)' \
  "$work/apm-install-host-leaf-no-deps-base.json" >/dev/null
nix_store --check-validity "$install_leaf_store_v2" \
  > "$work/nix-valid-host-leaf-no-deps-base-imported.out" 2>&1
"$profile/current/bin/host-leaf-tool" \
  > "$work/host-leaf-no-deps-base-run.out"
grep -q "host leaf package v2 executed" \
  "$work/host-leaf-no-deps-base-run.out"
if nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-no-deps-before-app.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_store_v2" \
    > "$work/nix-delete-host-install-no-deps-before-app.out" 2>&1
fi
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-no-deps \
  --no-deps \
  --yes > "$work/apm-install-host-install-no-deps.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .reinstall == false
    and .download_only == false
    and .no_deps == true
    and .dry_run == false
    and .generation == 2
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-no-deps"
    and .roots[0].version == "2.0.0"
    and .roots[0].store_path == $store
    and (.closure | length == 1)
    and .closure[0].name == "hostinstall"
    and .closure[0].store_path == $store
    and .closure[0].explicit == true
    and .downloads.planned == 1
    and .downloads.downloaded == 1
    and .downloads.imported == 1' \
  "$work/apm-install-host-install-no-deps.json" >/dev/null
nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-no-deps-imported.out" 2>&1
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-no-deps-run.out"
grep -q "host leaf package v2 executed" \
  "$work/host-install-no-deps-run.out"
grep -q "host install package v2 executed" \
  "$work/host-install-no-deps-run.out"
run_clean $AOS_SELF_PKG/bin/apm list --installed \
  > "$work/apm-installed-host-install-no-deps.out" 2>&1
grep -q "hostleaf/host-install-no-deps" \
  "$work/apm-installed-host-install-no-deps.out"
grep -q "hostinstall/host-install-no-deps" \
  "$work/apm-installed-host-install-no-deps.out"
assert_default_profile_absent
rm -rf "$profile_root"
home="$main_home"
config="$main_config"
data="$main_data"
cache="$main_cache"
profile_root="$main_profile_root"
profile="$main_profile"

run_clean $AOS_SELF_PKG/bin/apm --json update --registry host-install-client \
  > "$work/apm-update-host-install-v2.json" 2>&1 || {
  cat "$work/apm-update-host-install-v2.json"
  exit 1
}
$AOS_JQ_PKG/bin/jq -e \
  '.registry == "host-install-client"
    and .updated == 1
    and (.registries | length == 1)
    and .registries[0].registry == "host-install-client"
    and .registries[0].status == "updated"
    and .registries[0].packages == 3
    and .registries[0].updated == 3
    and .registries[0].added == 0
    and .registries[0].removed == 0
    and (.registries[0].commit | length == 64)' \
  "$work/apm-update-host-install-v2.json" >/dev/null || {
  cat "$work/apm-update-host-install-v2.json"
  exit 1
}
run_clean $AOS_SELF_PKG/bin/apm list --upgradable \
  > "$work/apm-upgradable-host-install.out" 2>&1 || {
  cat "$work/apm-upgradable-host-install.out"
  exit 1
}
grep -q "hostinstall/host-install-client" "$work/apm-upgradable-host-install.out" || {
  cat "$work/apm-upgradable-host-install.out"
  exit 1
}
grep -q "upgradable: 2.0.0" "$work/apm-upgradable-host-install.out" || {
  cat "$work/apm-upgradable-host-install.out"
  exit 1
}
run_clean $AOS_SELF_PKG/bin/apm --json list --upgradable \
  --registry host-install-client > "$work/apm-upgradable-host-install.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostinstall"
    and .[0].registry == "host-install-client"
    and .[0].version == "1.0.0"
    and (.[0].status | contains("installed"))
    and (.[0].status | contains("upgradable: 2.0.0"))' \
  "$work/apm-upgradable-host-install.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json policy hostinstall \
  > "$work/apm-policy-host-install-upgradable.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package == "hostinstall"
    and .installed == "1.0.0"
    and .candidate == "2.0.0"
    and (.versions | length == 1)
    and .versions[0].version == "2.0.0"
    and .versions[0].registry == "host-install-client"
    and .versions[0].installed == false
    and (.unavailable_installed | any(.version == "1.0.0"
      and .registry == "host-install-client"))' \
  "$work/apm-policy-host-install-upgradable.json" >/dev/null

run_clean $AOS_SELF_PKG/bin/apm --json hold hostinstall \
  > "$work/apm-hold-host-install-before-upgrade.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" \
  '.action == "hold"
    and .status == "held"
    and .package == "hostinstall"
    and .name == "hostinstall"
    and .version == "1.0.0"
    and .registry == "host-install-client"
    and .store_path == $store
    and .held == true' \
  "$work/apm-hold-host-install-before-upgrade.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json upgrade hostinstall --dry-run \
  > "$work/apm-upgrade-host-install-held-dry-run.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" \
  '.action == "upgrade"
    and .status == "held_back"
    and .requested == ["hostinstall"]
    and .exclude == []
    and .dry_run == true
    and .generation == null
    and .upgraded == 0
    and .upgrades == []
    and (.held_back | length == 1)
    and .held_back[0].name == "hostinstall"
    and .held_back[0].registry == "host-install-client"
    and .held_back[0].old_version == "1.0.0"
    and .held_back[0].new_version == "2.0.0"
    and .held_back[0].new_store_path == $store
    and .downloads.planned == 0
    and .downloads.downloaded == 0
    and .downloads.imported == 0' \
  "$work/apm-upgrade-host-install-held-dry-run.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-after-held-upgrade-dry-run.out"
grep -q "host leaf package executed" \
  "$work/host-install-after-held-upgrade-dry-run.out"
grep -q "host install package executed" \
  "$work/host-install-after-held-upgrade-dry-run.out"
if grep -q "v2 executed" "$work/host-install-after-held-upgrade-dry-run.out"; then
  cat "$work/host-install-after-held-upgrade-dry-run.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json unhold hostinstall \
  > "$work/apm-unhold-host-install-before-upgrade.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" \
  '.action == "unhold"
    and .status == "unheld"
    and .package == "hostinstall"
    and .name == "hostinstall"
    and .version == "1.0.0"
    and .registry == "host-install-client"
    and .store_path == $store
    and .held == false' \
  "$work/apm-unhold-host-install-before-upgrade.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json upgrade --exclude hostinstall --dry-run \
  > "$work/apm-upgrade-host-install-excluded-dry-run.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" \
  '.action == "upgrade"
    and .status == "held_back"
    and .requested == []
    and .exclude == ["hostinstall"]
    and .dry_run == true
    and .generation == null
    and .upgraded == 0
    and .upgrades == []
    and (.held_back | length == 1)
    and .held_back[0].name == "hostinstall"
    and .held_back[0].registry == "host-install-client"
    and .held_back[0].old_version == "1.0.0"
    and .held_back[0].new_version == "2.0.0"
    and .held_back[0].new_store_path == $store
    and .downloads.planned == 0
    and .downloads.downloaded == 0
    and .downloads.imported == 0' \
  "$work/apm-upgrade-host-install-excluded-dry-run.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-after-excluded-upgrade-dry-run.out"
grep -q "host leaf package executed" \
  "$work/host-install-after-excluded-upgrade-dry-run.out"
grep -q "host install package executed" \
  "$work/host-install-after-excluded-upgrade-dry-run.out"
if grep -q "v2 executed" "$work/host-install-after-excluded-upgrade-dry-run.out"; then
  cat "$work/host-install-after-excluded-upgrade-dry-run.out"
  exit 1
fi
test "$(profile_generation_count)" = "1"
assert_default_profile_absent

nix_store --delete --ignore-liveness "$install_store_v2" \
  > "$work/nix-delete-host-install-v2.out" 2>&1
nix_store --delete --ignore-liveness "$install_leaf_store_v2" \
  > "$work/nix-delete-host-leaf-v2.out" 2>&1
if nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-v2-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-install-v2-deleted.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store_v2" \
  > "$work/nix-valid-host-leaf-v2-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-v2-deleted.out"
  exit 1
fi

run_clean $AOS_SELF_PKG/bin/apm --json upgrade hostinstall --dry-run \
  > "$work/apm-upgrade-host-install-dry-run.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" --arg leaf "$install_leaf_store_v2" \
  '[.downloads.paths[].store_path] as $downloaded_paths
  | .action == "upgrade"
    and .status == "planned"
    and .requested == ["hostinstall"]
    and .exclude == []
    and .dry_run == true
    and .generation == null
    and .upgraded == 1
    and .held_back == []
    and (.upgrades | length == 1)
    and .upgrades[0].name == "hostinstall"
    and .upgrades[0].registry == "host-install-client"
    and .upgrades[0].old_version == "1.0.0"
    and .upgrades[0].new_version == "2.0.0"
    and .upgrades[0].new_store_path == $store
    and (.downloads.planned >= 2)
    and .downloads.downloaded == 0
    and .downloads.imported == 0
    and ($downloaded_paths | index($store) != null)
    and ($downloaded_paths | index($leaf) != null)' \
  "$work/apm-upgrade-host-install-dry-run.json" >/dev/null
if nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-v2-after-upgrade-dry-run.out" 2>&1; then
  cat "$work/nix-valid-host-install-v2-after-upgrade-dry-run.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store_v2" \
  > "$work/nix-valid-host-leaf-v2-after-upgrade-dry-run.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-v2-after-upgrade-dry-run.out"
  exit 1
fi
"$profile/current/bin/host-install-tool" > "$work/host-install-after-upgrade-dry-run.out"
grep -q "host leaf package executed" "$work/host-install-after-upgrade-dry-run.out"
grep -q "host install package executed" "$work/host-install-after-upgrade-dry-run.out"
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm --json full-upgrade --dry-run \
  > "$work/apm-full-upgrade-host-install-dry-run.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" \
  '.action == "upgrade"
    and .status == "planned"
    and .requested == []
    and .exclude == []
    and .dry_run == true
    and .generation == null
    and .upgraded == 1
    and .held_back == []
    and (.upgrades | length == 1)
    and .upgrades[0].name == "hostinstall"
    and .upgrades[0].registry == "host-install-client"
    and .upgrades[0].old_version == "1.0.0"
    and .upgrades[0].new_version == "2.0.0"
    and .upgrades[0].new_store_path == $store
    and (.downloads.planned >= 2)
    and .downloads.downloaded == 0
    and .downloads.imported == 0' \
  "$work/apm-full-upgrade-host-install-dry-run.json" >/dev/null
if nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-v2-after-full-upgrade-dry-run.out" 2>&1; then
  cat "$work/nix-valid-host-install-v2-after-full-upgrade-dry-run.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store_v2" \
  > "$work/nix-valid-host-leaf-v2-after-full-upgrade-dry-run.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-v2-after-full-upgrade-dry-run.out"
  exit 1
fi
"$profile/current/bin/host-install-tool" > "$work/host-install-after-full-upgrade-dry-run.out"
grep -q "host leaf package executed" "$work/host-install-after-full-upgrade-dry-run.out"
grep -q "host install package executed" "$work/host-install-after-full-upgrade-dry-run.out"
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm --json upgrade hostinstall --yes \
  > "$work/apm-upgrade-host-install.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" --arg leaf "$install_leaf_store_v2" \
  '[.downloads.paths[].store_path] as $downloaded_paths
  | .action == "upgrade"
    and .status == "upgraded"
    and .requested == ["hostinstall"]
    and .exclude == []
    and .dry_run == false
    and .generation == 2
    and .upgraded == 1
    and .held_back == []
    and (.upgrades | length == 1)
    and .upgrades[0].name == "hostinstall"
    and .upgrades[0].registry == "host-install-client"
    and .upgrades[0].old_version == "1.0.0"
    and .upgrades[0].new_version == "2.0.0"
    and .upgrades[0].new_store_path == $store
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)
    and ($downloaded_paths | index($store) != null)
    and ($downloaded_paths | index($leaf) != null)' \
  "$work/apm-upgrade-host-install.json" >/dev/null
nix_store --check-validity "$install_store_v2" \
  > "$work/nix-valid-host-install-v2-imported.out" 2>&1
nix_store --check-validity "$install_leaf_store_v2" \
  > "$work/nix-valid-host-leaf-v2-imported.out" 2>&1
"$profile/current/bin/host-install-tool" > "$work/host-install-v2-run.out"
grep -q "host leaf package v2 executed" "$work/host-install-v2-run.out"
grep -q "host install package v2 executed" "$work/host-install-v2-run.out"
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm --json list --installed \
  --registry host-install-client > "$work/apm-list-installed-host-install-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 2
    and any(.[]; .name == "hostinstall"
      and .registry == "host-install-client"
      and .version == "2.0.0"
      and .status == "installed")
    and any(.[]; .name == "hostleaf"
      and .registry == "host-install-client"
      and .version == "2.0.0"
      and .status == "installed")' \
  "$work/apm-list-installed-host-install-v2.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json policy hostinstall \
  > "$work/apm-policy-host-install-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package == "hostinstall"
    and .installed == "2.0.0"
    and .candidate == "2.0.0"
    and (.versions | length == 1)
    and .versions[0].version == "2.0.0"
    and .versions[0].registry == "host-install-client"
    and .versions[0].installed == true
    and .unavailable_installed == []' \
  "$work/apm-policy-host-install-v2.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json depends hostinstall \
  > "$work/apm-depends-host-install-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg app "$install_hash_v2" \
  --arg leaf "$install_leaf_hash_v2" \
  '.package == "hostinstall"
    and .registry == "host-install-client"
    and .installed == true
    and .tree.name == "hostinstall"
    and .tree.store_hash == $app
    and (.tree.children | any(.name == "hostleaf"
      and .version == "2.0.0"
      and .store_hash == $leaf))
    and .unique_store_paths >= 2' \
  "$work/apm-depends-host-install-v2.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json rdepends hostleaf \
  > "$work/apm-rdepends-host-leaf-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg leaf "$install_leaf_hash_v2" \
  '.package == "hostleaf"
    and .target_versions == "2.0.0"
    and (.target_hashes | index($leaf) != null)
    and (.dependents | any(.name == "hostinstall"
      and .version == "2.0.0"))' \
  "$work/apm-rdepends-host-leaf-v2.json" >/dev/null
assert_default_profile_absent

run_clean $AOS_SELF_PKG/bin/apm verify hostinstall > "$work/apm-verify-host-install-v2.out" 2>&1
grep -q "integrity verified" "$work/apm-verify-host-install-v2.out"
run_clean $AOS_SELF_PKG/bin/apm --json verify hostinstall > "$work/apm-verify-host-install-v2.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store_v2" \
  '.package == "hostinstall"
    and .registry == "host-install-client"
    and .version == "2.0.0"
    and .store_path == $store
    and .verified == true
    and (.expected_nar_hash | startswith("sha256:"))
    and (.actual_nar_hash | startswith("sha256:"))' \
  "$work/apm-verify-host-install-v2.json" >/dev/null
assert_default_profile_absent
run_clean $AOS_SELF_PKG/bin/apm files hostinstall > "$work/apm-files-host-install-v2.out" 2>&1
grep -q "bin/host-install-tool" "$work/apm-files-host-install-v2.out"
run_clean $AOS_SELF_PKG/bin/apm --json files hostinstall > "$work/apm-files-host-install-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  'index("bin/host-install-tool") != null and index("share/host-install/payload.txt") != null' \
  "$work/apm-files-host-install-v2.json" >/dev/null

