# Host APR/APM command-surface section: Install cache server, immutable /etc registry seeds, and sysroot image channel.
# Sourced by pkgs/tools/aos/tests/host-apr-apm-command-surface.bash.

start_cache_server "$install_cache_port" "$work/install-static-cache-upload" "$work/install-cache-server.log" install_cache_server_pid
main_home="$home"
main_config="$config"
main_data="$data"
main_cache="$cache"
main_profile_root="$profile_root"
main_profile="$profile"

system_provisioned_config="$work/system-provisioned-etc-apm"
mkdir -p "$system_provisioned_config/registries.d"
cat > "$system_provisioned_config/registries.d/host-install-channel.toml" << EOF
[registry]
name = "host-install-channel"
url = "file://$install_origin"
priority = 650
enabled = true
branch = "stable"

[registry.signing]
required = true
public_key = "$install_channel_trust_key"
EOF
home="$work/system-provisioned-home"
config="$work/system-provisioned-config"
data="$work/system-provisioned-share"
cache="$work/system-provisioned-cache"
profile_root="$work/system-provisioned-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_COREUTILS_PKG/bin/env \
  APM_SYSTEM_CONFIG_DIR="$system_provisioned_config" \
  $AOS_SELF_PKG/bin/apm --json registry list \
  > "$work/apm-system-provisioned-registry-list-before-update.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg url "file://$install_origin" \
  'length == 1
    and .[0].name == "host-install-channel"
    and .[0].url == $url
    and .[0].priority == 650
    and .[0].tracking == "branch:stable"
    and .[0].packages == 0
    and .[0].last_commit == null
    and .[0].signing_required == true' \
  "$work/apm-system-provisioned-registry-list-before-update.json" >/dev/null
test ! -e "$config/apm/registries.d/host-install-channel.toml"
run_clean $AOS_COREUTILS_PKG/bin/env \
  APM_SYSTEM_CONFIG_DIR="$system_provisioned_config" \
  $AOS_SELF_PKG/bin/apm --json update --registry host-install-channel \
  > "$work/apm-system-provisioned-update.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg head "$install_remote_v1_commit" \
  '.action == "update"
    and .registry == "host-install-channel"
    and .updated == 1
    and .registries[0].registry == "host-install-channel"
    and .registries[0].status == "updated"
    and .registries[0].tracking == "branch:stable"
    and .registries[0].commit == $head
    and .registries[0].packages >= 3
    and .registries[0].added >= 3
    and .registries[0].updated == 0
    and .registries[0].removed == 0' \
  "$work/apm-system-provisioned-update.json" >/dev/null
# A user-scope `apm update` reads the registry from the immutable /etc
# seed (APM_SYSTEM_CONFIG_DIR) but records sync state as a delta in the
# user writable layer (XDG config). The seed is never mutated.
system_provisioned_state_config="$config/apm/registries.d/host-install-channel.toml"
grep -q "last_commit = \"$install_remote_v1_commit\"" \
  "$system_provisioned_state_config"
grep -q "last_update = \"" \
  "$system_provisioned_state_config"
if grep -q "last_commit = " \
  "$system_provisioned_config/registries.d/host-install-channel.toml"; then
  cat "$system_provisioned_config/registries.d/host-install-channel.toml"
  exit 1
fi
grep -q "$install_channel_trust_key" \
  "$config/apm/trusted-keys.d/host-install-channel.pub"
run_clean $AOS_COREUTILS_PKG/bin/env \
  APM_SYSTEM_CONFIG_DIR="$system_provisioned_config" \
  $AOS_SELF_PKG/bin/apm search hostinstall \
  --registry host-install-channel \
  > "$work/apm-system-provisioned-search.out" 2>&1
grep -q "hostinstall/host-install-channel 1.0.0" \
  "$work/apm-system-provisioned-search.out"
if nix_store --check-validity "$install_store" \
  > "$work/nix-valid-system-provisioned-install-before-delete.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_store" \
    > "$work/nix-delete-system-provisioned-install-before-download.out" 2>&1
fi
if nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-system-provisioned-leaf-before-delete.out" 2>&1; then
  nix_store --delete --ignore-liveness "$install_leaf_store" \
    > "$work/nix-delete-system-provisioned-leaf-before-download.out" 2>&1
fi
run_clean $AOS_COREUTILS_PKG/bin/env \
  APM_SYSTEM_CONFIG_DIR="$system_provisioned_config" \
  $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-channel \
  --yes > "$work/apm-system-provisioned-install.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$install_store" \
  --arg leaf "$install_leaf_store" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-channel"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  "$work/apm-system-provisioned-install.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/system-provisioned-host-install-run.out"
grep -q "host leaf package executed" \
  "$work/system-provisioned-host-install-run.out"
grep -q "host install package executed" \
  "$work/system-provisioned-host-install-run.out"
run_clean $AOS_COREUTILS_PKG/bin/env \
  APM_SYSTEM_CONFIG_DIR="$system_provisioned_config" \
  $AOS_SELF_PKG/bin/apm --json registry list \
  > "$work/apm-system-provisioned-registry-list-after-install.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg head "$install_remote_v1_commit" \
  'length == 1
    and .[0].name == "host-install-channel"
    and .[0].packages >= 3
    and .[0].tracking == "branch:stable"
    and .[0].signing_required == true
    and .[0].last_commit == $head' \
  "$work/apm-system-provisioned-registry-list-after-install.json" >/dev/null
grep -q '\[registry.state\]' \
  "$system_provisioned_state_config"
grep -q "last_commit = \"$install_remote_v1_commit\"" \
  "$system_provisioned_state_config"
# A registry defined by an immutable /etc seed cannot be removed through
# apm; the mutation is refused with a clear error. The supported way to
# retract it is to blank the seed fragment (a provisioning operation).
if run_clean $AOS_COREUTILS_PKG/bin/env \
  APM_SYSTEM_CONFIG_DIR="$system_provisioned_config" \
  $AOS_SELF_PKG/bin/apm --json registry remove host-install-channel \
  > "$work/apm-system-provisioned-registry-remove.out" 2>&1; then
  cat "$work/apm-system-provisioned-registry-remove.out"
  exit 1
fi
grep -q "read-only seed" \
  "$work/apm-system-provisioned-registry-remove.out"
# The seed-backed registry stays configured until the seed is blanked.
run_clean $AOS_COREUTILS_PKG/bin/env \
  APM_SYSTEM_CONFIG_DIR="$system_provisioned_config" \
  $AOS_SELF_PKG/bin/apm --json registry list \
  > "$work/apm-system-provisioned-registry-list-before-blank.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1 and .[0].name == "host-install-channel"' \
  "$work/apm-system-provisioned-registry-list-before-blank.json" >/dev/null
# Blank the seed fragment to retract the registry; runtime deltas in the
# writable layer fall away once the seed no longer declares a `[registry]`.
: > "$system_provisioned_config/registries.d/host-install-channel.toml"
run_clean $AOS_COREUTILS_PKG/bin/env \
  APM_SYSTEM_CONFIG_DIR="$system_provisioned_config" \
  $AOS_SELF_PKG/bin/apm --json registry list \
  > "$work/apm-system-provisioned-registry-list-after-remove.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' \
  "$work/apm-system-provisioned-registry-list-after-remove.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/system-provisioned-host-install-after-registry-remove.out"
grep -q "host leaf package executed" \
  "$work/system-provisioned-host-install-after-registry-remove.out"
grep -q "host install package executed" \
  "$work/system-provisioned-host-install-after-registry-remove.out"
run_clean $AOS_COREUTILS_PKG/bin/env \
  APM_SYSTEM_CONFIG_DIR="$system_provisioned_config" \
  $AOS_SELF_PKG/bin/apm --json orphans \
  > "$work/apm-system-provisioned-orphans-after-registry-remove.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 2
    and any(.[]; .name == "hostinstall"
      and .version == "1.0.0"
      and .registry == "host-install-channel"
      and .explicit == true)
    and any(.[]; .name == "hostleaf"
      and .version == "1.0.0"
      and .registry == "host-install-channel"
      and .explicit == false)' \
  "$work/apm-system-provisioned-orphans-after-registry-remove.json" >/dev/null
assert_default_profile_absent
rm -rf "$profile_root"
home="$main_home"
config="$main_config"
data="$main_data"
cache="$main_cache"
profile_root="$main_profile_root"
profile="$main_profile"

image_channel_trust_key="host-image-channel:Ed25519:$install_release_public_key"
image_cache_url="http://127.0.0.1:$install_cache_port/image-cache"
image_upload_url="file://$work/install-static-cache-upload/image-cache"
run_clean $AOS_SELF_PKG/bin/apr create host-image-channel \
  --trust-key "$image_channel_trust_key" \
  --trust-key-id channel \
  --key "$work/host-install-release-key" \
  > "$work/apr-create-host-image-channel.out" 2>&1
image_reg="$data/apm/registries/host-image-channel"
git -C "$image_reg" config user.name "Host Command Test"
git -C "$image_reg" config user.email "host-command@example.invalid"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify --no-clone "file://$image_reg" \
  --name host-image-channel > "$work/apm-add-image-author-config.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr keys register channel \
  --registry host-image-channel \
  --key "$work/host-install-release-key" \
  > "$work/apr-keys-register-image.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json publish "$sysroot_store" \
  --name hostsysroot \
  --version 1.0.0 \
  --description "Host sysroot image fixture" \
  --license MIT \
  --maintainer host@example.invalid \
  --sysroot \
  --image-payload "$sysroot_image_store" \
  --image-disk "$sysroot_image_disk_store" \
  --image-info "$sysroot_image_info_store" \
  --image-format qcow2 \
  --image-contract-schema aos.image.metadata/v1 \
  --registry host-image-channel \
  --key-id channel \
  --no-commit > "$work/apr-publish-host-sysroot-image.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$sysroot_store" \
  --arg source "$sysroot_drv" \
  --arg image "$sysroot_image_disk_store" \
  '.action == "publish"
    and .registry == "host-image-channel"
    and .package == "hostsysroot"
    and .version == "1.0.0"
    and .platform == "x86_64-linux"
    and .store_path == $store
    and .source.store_path == $source
    and .sysroot == true
    and (.images | length == 1)
    and .images[0].format == "qcow2"
    and .images[0].store_path == $image
    and (.images[0].nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and (.images[0].nar_size > 0)
    and .package_file == "packages/h/hostsysroot.toml"
    and .committed == false' \
  "$work/apr-publish-host-sysroot-image.json" >/dev/null
grep -q '\[\[versions.platforms.x86_64-linux.images\]\]' \
  "$image_reg/packages/h/hostsysroot.toml"
run_clean $AOS_SELF_PKG/bin/apr --json cache generate \
  --registry host-image-channel \
  --output "$work/image-static-cache-output/cache" \
  --key "$work/host-install-cache-signing-key" \
  --cache-url "$image_cache_url" \
  --upload-url "$image_upload_url" \
  --priority 71 \
  --no-commit > "$work/apr-cache-host-image-channel.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg output "$work/image-static-cache-output/cache" \
  --arg cache_url "$image_cache_url" \
  --arg upload_url "$image_upload_url" \
  '.action == "cache_generate"
    and .registry == "host-image-channel"
    and .output_dir == $output
    and .paths >= 2
    and .narinfos >= 2
    and .nars >= 2
    and .cache_url == $cache_url
    and .priority == 71
    and .upload_urls == [$upload_url]
    and .uploaded == true
    and .cache_pointer_updated == true
    and .committed == false' \
  "$work/apr-cache-host-image-channel.json" >/dev/null
test -f "$work/install-static-cache-upload/image-cache/$sysroot_hash.narinfo"
test -f "$work/install-static-cache-upload/image-cache/$sysroot_image_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/image-cache/$sysroot_image_hash.narinfo"
git -C "$image_reg" add -A
git -C "$image_reg" \
  -c gpg.format=ssh \
  -c gpg.ssh.program=$AOS_OPENSSH_PKG/bin/ssh-keygen \
  -c user.signingkey="$work/host-install-release-key" \
  commit -S -m "release: hostsysroot 1.0.0 image" \
  > "$work/git-commit-host-image-channel.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json release 1.0.0 \
  --registry host-image-channel \
  --key "$work/host-install-release-key" \
  --cache-key "$work/host-install-cache-signing-key" \
  --cache-url "$image_cache_url" \
  --cache-priority 71 \
  --upload-url "$image_upload_url" \
  --channel stable \
  --init-channel > "$work/apr-release-host-image-channel.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg cache_url "$image_cache_url" \
  --arg upload_url "$image_upload_url" \
  '.action == "release"
    and .status == "released"
    and .registry == "host-image-channel"
    and .version == "1.0.0"
    and .cache_url == $cache_url
    and .cache_priority == 71
    and .upload_urls == [$upload_url]
    and .channel.name == "stable"
    and .channel.action == "init"
    and .channel.touched_partitions == 256
    and (.cache.paths >= 2)
    and (.cache.remote_skipped >= 2)
    and (.uploaded_files > 0)
    and (.uploaded_bytes > 0)' \
  "$work/apr-release-host-image-channel.json" >/dev/null
test -f "$work/install-static-cache-upload/image-cache/channels/stable/00"
test -f "$work/install-static-cache-upload/image-cache/$sysroot_image_hash.narinfo"

if nix_store --check-validity "$sysroot_image_disk_store" \
  > "$work/nix-valid-host-sysroot-image-before-delete.out" 2>&1; then
  nix_store --delete --ignore-liveness "$sysroot_image_disk_store" \
    > "$work/nix-delete-host-sysroot-image-before-download.out" 2>&1
fi
if nix_store --check-validity "$sysroot_image_disk_store" \
  > "$work/nix-valid-host-sysroot-image-after-delete.out" 2>&1; then
  cat "$work/nix-valid-host-sysroot-image-after-delete.out"
  exit 1
fi
home="$work/image-client-home"
config="$work/image-client-config"
data="$work/image-client-share"
cache="$work/image-client-cache"
profile_root="$work/image-client-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add "$image_cache_url" \
  --name host-image-channel \
  --channel stable \
  --trust-key "$image_channel_trust_key" \
  > "$work/apm-add-host-image-channel.out" 2>&1
grep -q "Registry 'host-image-channel' added" \
  "$work/apm-add-host-image-channel.out"
run_clean $AOS_SELF_PKG/bin/apm search hostsysroot \
  --registry host-image-channel \
  > "$work/apm-search-host-image-channel.out" 2>&1
grep -q "hostsysroot/host-image-channel 1.0.0" \
  "$work/apm-search-host-image-channel.out"
run_clean $AOS_SELF_PKG/bin/apm --json image download hostsysroot \
  --registry host-image-channel \
  --format qcow2 \
  --output "$work/hostsysroot-dry-run.qcow2" \
  --dry-run > "$work/apm-install-host-sysroot-image-dry-run.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$sysroot_image_disk_store" \
  --arg output "$work/hostsysroot-dry-run.qcow2" \
  '.action == "image_download"
    and .status == "planned"
    and .package == "hostsysroot"
    and .version == "1.0.0"
    and .format == "qcow2"
    and .store_path == $store
    and .output == $output
    and .dry_run == true
    and .downloads.planned == 1
    and .downloads.downloaded == 0
    and .downloads.imported == 0' \
  "$work/apm-install-host-sysroot-image-dry-run.json" >/dev/null
test ! -e "$work/hostsysroot-dry-run.qcow2"
if nix_store --check-validity "$sysroot_image_disk_store" \
  > "$work/nix-valid-host-sysroot-image-after-dry-run.out" 2>&1; then
  cat "$work/nix-valid-host-sysroot-image-after-dry-run.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json image download hostsysroot \
  --registry host-image-channel \
  --format qcow2 \
  --output "$work/hostsysroot-downloaded.qcow2" \
  --yes > "$work/apm-install-host-sysroot-image.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$sysroot_image_disk_store" \
  --arg output "$work/hostsysroot-downloaded.qcow2" \
  '.action == "image_download"
    and .status == "downloaded"
    and .package == "hostsysroot"
    and .version == "1.0.0"
    and .format == "qcow2"
    and .store_path == $store
    and .output == $output
    and .dry_run == false
    and .downloads.planned == 1
    and .downloads.downloaded == 1
    and .downloads.imported == 1' \
  "$work/apm-install-host-sysroot-image.json" >/dev/null
cmp "$AOS_IMAGE_QCOW2_PKG/aos-test.qcow2" "$work/hostsysroot-downloaded.qcow2"
cmp "$sysroot_image_disk_store" "$work/hostsysroot-downloaded.qcow2"
nix_store --check-validity "$sysroot_image_disk_store" \
  > "$work/nix-valid-host-sysroot-image-imported.out" 2>&1
assert_default_profile_absent
assert_no_profile
rm -rf "$profile_root"
home="$main_home"
config="$main_config"
data="$main_data"
cache="$main_cache"
profile_root="$main_profile_root"
profile="$main_profile"

home="$work/direct-home"
config="$work/direct-config"
data="$work/direct-share"
cache="$work/direct-cache"
profile_root="$work/direct-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify "$direct_release_url" \
  --name host-direct-release \
  --tag 1.0.0 > "$work/apm-add-host-direct-release.out" 2>&1
grep -q "Registry 'host-direct-release' added" \
  "$work/apm-add-host-direct-release.out"
grep -q 'tag = "1.0.0"' \
  "$config/apm/registries.d/host-direct-release.toml"
run_clean $AOS_SELF_PKG/bin/apm search hostdirect \
  --registry host-direct-release \
  > "$work/apm-search-host-direct-release.out" 2>&1
grep -q "hostdirect/host-direct-release 1.0.0" \
  "$work/apm-search-host-direct-release.out"
nix_store --delete --ignore-liveness "$install_store" \
  > "$work/nix-delete-host-direct-install.out" 2>&1
nix_store --delete --ignore-liveness "$install_leaf_store" \
  > "$work/nix-delete-host-direct-leaf.out" 2>&1
if nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-direct-install-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-direct-install-deleted.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-direct-leaf-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-direct-leaf-deleted.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json install hostdirect \
  --registry host-direct-release \
  --yes > "$work/apm-install-host-direct-release.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostdirect"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostdirect"
    and .roots[0].registry == "host-direct-release"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostdirect" and .store_path == $store and .explicit == true))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  "$work/apm-install-host-direct-release.json" >/dev/null
"$profile/current/bin/host-install-tool" \
  > "$work/host-direct-release-run.out"
grep -q "host leaf package executed" "$work/host-direct-release-run.out"
grep -q "host install package executed" "$work/host-direct-release-run.out"
assert_default_profile_absent
rm -rf "$profile_root"
home="$work/channel-home"
config="$work/channel-config"
data="$work/channel-share"
cache="$work/channel-cache"
profile_root="$work/channel-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add "http://127.0.0.1:$install_cache_port/cache" \
  --name host-install-channel \
  --channel stable \
  --trust-key "$install_channel_trust_key" \
  > "$work/apm-add-host-install-channel.out" 2>&1
grep -q "Registry 'host-install-channel' added" \
  "$work/apm-add-host-install-channel.out"
channel_config="$config/apm/registries.d/host-install-channel.toml"
grep -q 'channel = "stable"' "$channel_config"
grep -q 'floor = "1.0.0"' "$channel_config"
grep -q 'bucket = ' "$channel_config"
grep -q 'public_key = "host-install-channel:Ed25519:' "$channel_config"
run_clean $AOS_SELF_PKG/bin/apm search hostinstall \
  --registry host-install-channel \
  > "$work/apm-search-host-install-channel.out" 2>&1
grep -q "hostinstall/host-install-channel 1.0.0" \
  "$work/apm-search-host-install-channel.out"
grep -q "http://127.0.0.1:$install_cache_port/cache" \
  "$data/apm/registries/host-install-channel/registry.toml"
assert_no_profile
nix_store --delete --ignore-liveness "$install_store" \
  > "$work/nix-delete-host-install-channel.out" 2>&1
nix_store --delete --ignore-liveness "$install_leaf_store" \
  > "$work/nix-delete-host-leaf-channel.out" 2>&1
if nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-channel-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-install-channel-deleted.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-channel-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-channel-deleted.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-channel \
  --yes > "$work/apm-install-host-install-channel.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" --arg leaf "$install_leaf_store" \
  '[.downloads.paths[].store_path] as $downloaded_paths
  | .action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-channel"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)
    and ($downloaded_paths | index($store) != null)
    and ($downloaded_paths | index($leaf) != null)' \
  "$work/apm-install-host-install-channel.json" >/dev/null
nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-channel-imported.out" 2>&1
nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-channel-imported.out" 2>&1
"$profile/current/bin/host-install-tool" \
  > "$work/host-install-channel-run.out"
grep -q "host leaf package executed" "$work/host-install-channel-run.out"
grep -q "host install package executed" "$work/host-install-channel-run.out"
"$profile/current/bin/host-leaf-tool" \
  > "$work/host-leaf-channel-run.out"
grep -q "host leaf package executed" "$work/host-leaf-channel-run.out"
assert_default_profile_absent
static_channel_home="$home"
static_channel_config="$config"
static_channel_data="$data"
static_channel_cache="$cache"
static_channel_profile_root="$profile_root"
static_channel_profile="$profile"
home="$work/bulk-home"
config="$work/bulk-config"
data="$work/bulk-share"
cache="$work/bulk-cache"
profile_root="$work/bulk-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add "http://127.0.0.1:$install_cache_port/cache" \
  --name host-install-channel \
  --channel stable \
  --trust-key "$install_channel_trust_key" \
  > "$work/apm-add-host-bulk-channel.out" 2>&1
grep -q "Registry 'host-install-channel' added" \
  "$work/apm-add-host-bulk-channel.out"
run_clean $AOS_SELF_PKG/bin/apm search hostbulk \
  --registry host-install-channel \
  > "$work/apm-search-host-bulk-channel.out" 2>&1
grep -q "hostbulk/host-install-channel 1.0.0" \
  "$work/apm-search-host-bulk-channel.out"
nix_store --delete --ignore-liveness "$bulk_store" \
  > "$work/nix-delete-host-bulk-channel.out" 2>&1
if nix_store --check-validity "$bulk_store" \
  > "$work/nix-valid-host-bulk-channel-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-bulk-channel-deleted.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json install hostbulk \
  --registry host-install-channel \
  --yes > "$work/apm-install-host-bulk-channel.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$bulk_store" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostbulk"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostbulk"
    and .roots[0].registry == "host-install-channel"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostbulk" and .store_path == $store and .explicit == true))
    and (.downloads.planned >= 1)
    and (.downloads.downloaded >= 1)
    and (.downloads.imported >= 1)' \
  "$work/apm-install-host-bulk-channel.json" >/dev/null
nix_store --check-validity "$bulk_store" \
  > "$work/nix-valid-host-bulk-channel-imported.out" 2>&1
"$profile/current/bin/host-bulk-verify" \
  > "$work/host-bulk-channel-run.out"
grep -q "host bulk package verified 48 files" \
  "$work/host-bulk-channel-run.out"
run_clean $AOS_SELF_PKG/bin/apm --json show hostbulk \
  --registry host-install-channel > "$work/apm-show-host-bulk-channel.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$bulk_store" \
  '.name == "hostbulk"
    and .registry == "host-install-channel"
    and .version == "1.0.0"
    and .installed == true
    and .store_path == $store
    and (.nar_size > 1000000)' \
  "$work/apm-show-host-bulk-channel.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json files hostbulk \
  > "$work/apm-files-host-bulk-channel.json"
$AOS_JQ_PKG/bin/jq -e \
  'index("bin/host-bulk-verify") != null
    and index("share/host-bulk/data/chunk-01.txt") != null
    and index("share/host-bulk/data/chunk-48.txt") != null' \
  "$work/apm-files-host-bulk-channel.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json verify hostbulk \
  > "$work/apm-verify-host-bulk-channel.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$bulk_store" \
  '.package == "hostbulk"
    and .registry == "host-install-channel"
    and .version == "1.0.0"
    and .store_path == $store
    and .verified == true
    and (.expected_nar_hash | startswith("sha256:"))
    and (.actual_nar_hash | startswith("sha256:"))' \
  "$work/apm-verify-host-bulk-channel.json" >/dev/null
assert_default_profile_absent
rm -rf "$profile_root"
home="$main_home"
config="$main_config"
data="$main_data"
cache="$main_cache"
profile_root="$main_profile_root"
profile="$main_profile"

run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify "file://$install_origin" \
  --name host-install-client \
  --branch stable > "$work/apm-add-host-install.out" 2>&1
grep -q "Registry 'host-install-client' added" "$work/apm-add-host-install.out"

nix_store --delete --ignore-liveness "$install_store" \
  > "$work/nix-delete-host-install.out" 2>&1
nix_store --delete --ignore-liveness "$install_leaf_store" \
  > "$work/nix-delete-host-leaf.out" 2>&1
if nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-install-deleted.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-deleted.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-deleted.out"
  exit 1
fi

run_clean $AOS_SELF_PKG/bin/apm --json source hostinstall --show-drv \
  > "$work/apm-source-host-install-preinstall.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg source "$install_drv" \
  '.package == "hostinstall"
    and .registry == "host-install-client"
    and .source_drv == $source
    and (.source_nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and .installed == false
    and .installed_store_path == null' \
  "$work/apm-source-host-install-preinstall.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json source hostinstall --fetch \
  > "$work/apm-source-host-install-fetch.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg source "$install_drv" \
  --arg store "$install_store" \
  '.package == "hostinstall"
    and .registry == "host-install-client"
    and .source_drv == $source
    and (.source_nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and .installed == false
    and .installed_store_path == null
    and .realised_path == $store' \
  "$work/apm-source-host-install-fetch.json" >/dev/null
nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-source-fetch.out" 2>&1
nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-source-fetch.out" 2>&1
"$install_store/bin/host-install-tool" \
  > "$work/host-install-source-fetch-run.out"
grep -q "host leaf package executed" "$work/host-install-source-fetch-run.out"
grep -q "host install package executed" "$work/host-install-source-fetch-run.out"
nix_store --delete --ignore-liveness "$install_store" \
  > "$work/nix-delete-host-install-after-source-fetch.out" 2>&1
nix_store --delete --ignore-liveness "$install_leaf_store" \
  > "$work/nix-delete-host-leaf-after-source-fetch.out" 2>&1
if nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-after-source-fetch-delete.out" 2>&1; then
  cat "$work/nix-valid-host-install-after-source-fetch-delete.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-after-source-fetch-delete.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-after-source-fetch-delete.out"
  exit 1
fi

promote_home="$home"
promote_config="$config"
promote_data="$data"
promote_cache="$cache"
promote_profile_root="$profile_root"
promote_profile="$profile"
home="$work/promote-home"
config="$work/promote-config"
data="$work/promote-share"
cache="$work/promote-cache"
profile_root="$work/promote-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify "file://$install_origin" \
  --name host-install-promote \
  --branch stable > "$work/apm-add-host-install-promote.out" 2>&1
grep -q "Registry 'host-install-promote' added" \
  "$work/apm-add-host-install-promote.out"
run_clean $AOS_SELF_PKG/bin/apm --json install hostinstall \
  --registry host-install-promote \
  --yes > "$work/apm-install-host-install-promote-base.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" --arg leaf "$install_leaf_store" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostinstall"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostinstall"
    and .roots[0].registry == "host-install-promote"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.closure | any(.name == "hostinstall" and .store_path == $store and .explicit == true))
    and (.closure | any(.name == "hostleaf" and .store_path == $leaf and .explicit == false))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  "$work/apm-install-host-install-promote-base.json" >/dev/null
$AOS_JQ_PKG/bin/jq -e \
  '.apm.name == "hostleaf" and .apm.explicit == false' \
  "$profile/meta/$install_leaf_hash.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json install hostleaf \
  --registry host-install-promote \
  --yes > "$work/apm-install-host-leaf-promote.json"
$AOS_JQ_PKG/bin/jq -e --arg leaf "$install_leaf_store" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostleaf"]
    and .generation == 2
    and (.roots | length == 1)
    and .roots[0].name == "hostleaf"
    and .roots[0].registry == "host-install-promote"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $leaf
    and .roots[0].explicit == true
    and (.closure | length == 1)
    and .closure[0].name == "hostleaf"
    and .closure[0].store_path == $leaf
    and .closure[0].explicit == true
    and .downloads.planned == 0
    and .downloads.downloaded == 0
    and .downloads.imported == 0' \
  "$work/apm-install-host-leaf-promote.json" >/dev/null
$AOS_JQ_PKG/bin/jq -e \
  '.apm.name == "hostleaf" and .apm.explicit == true' \
  "$profile/meta/$install_leaf_hash.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json remove hostinstall --autoremove --dry-run \
  > "$work/apm-remove-host-install-promote-dry-run.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" \
  '.action == "remove"
    and .status == "planned"
    and .requested == ["hostinstall"]
    and .autoremove == true
    and .dry_run == true
    and .generation == null
    and .removed == 1
    and .explicit_removed == 1
    and .orphan_removed == 0
    and (.packages | length == 1)
    and .packages[0].name == "hostinstall"
    and .packages[0].store_path == $store
    and .packages[0].explicit == true
    and .orphans == []' \
  "$work/apm-remove-host-install-promote-dry-run.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json remove hostinstall --autoremove --yes \
  > "$work/apm-remove-host-install-promote.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_store" \
  '.action == "remove"
    and .status == "removed"
    and .requested == ["hostinstall"]
    and .autoremove == true
    and .dry_run == false
    and .generation == 3
    and .removed == 1
    and .explicit_removed == 1
    and .orphan_removed == 0
    and (.packages | length == 1)
    and .packages[0].name == "hostinstall"
    and .packages[0].store_path == $store
    and .orphans == []' \
  "$work/apm-remove-host-install-promote.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json list --installed \
  --registry host-install-promote > "$work/apm-list-host-leaf-promoted.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostleaf"
    and .[0].registry == "host-install-promote"
    and .[0].version == "1.0.0"
    and .[0].status == "installed"' \
  "$work/apm-list-host-leaf-promoted.json" >/dev/null
"$profile/current/bin/host-leaf-tool" \
  > "$work/host-leaf-promoted-after-app-remove.out"
grep -q "host leaf package executed" \
  "$work/host-leaf-promoted-after-app-remove.out"
assert_default_profile_absent
rm -rf "$profile_root"
home="$promote_home"
config="$promote_config"
data="$promote_data"
cache="$promote_cache"
profile_root="$promote_profile_root"
profile="$promote_profile"
nix_store --delete --ignore-liveness "$install_store" \
  > "$work/nix-delete-host-install-after-promote.out" 2>&1
nix_store --delete --ignore-liveness "$install_leaf_store" \
  > "$work/nix-delete-host-leaf-after-promote.out" 2>&1
if nix_store --check-validity "$install_store" \
  > "$work/nix-valid-host-install-after-promote-delete.out" 2>&1; then
  cat "$work/nix-valid-host-install-after-promote-delete.out"
  exit 1
fi
if nix_store --check-validity "$install_leaf_store" \
  > "$work/nix-valid-host-leaf-after-promote-delete.out" 2>&1; then
  cat "$work/nix-valid-host-leaf-after-promote-delete.out"
  exit 1
fi
assert_no_profile

