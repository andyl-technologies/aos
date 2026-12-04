# Host APR/APM command-surface section: Channel publishing, SRI/base32 metadata, collaboration, and subtree workflows.
# Sourced by pkgs/tools/aos/tests/host-apr-apm-command-surface.bash.

run_clean $AOS_SELF_PKG/bin/apr create host-install-channel \
  --trust-key "$install_channel_trust_key" \
  --trust-key-id channel \
  --key "$work/host-install-release-key" \
  > "$work/apr-create-host-install.out" 2>&1
install_reg="$data/apm/registries/host-install-channel"
git -C "$install_reg" config user.name "Host Command Test"
git -C "$install_reg" config user.email "host-command@example.invalid"
run_clean $AOS_SELF_PKG/bin/apm --json registry add --no-verify --no-clone "file://$install_reg" \
  --name host-install-channel \
  > "$work/apm-add-host-install-author-config.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg config_path "$config/apm/registries.d/host-install-channel.toml" \
  '.action == "registry_add"
    and .status == "added"
    and .registry == "host-install-channel"
    and .clone == false
    and .synced == false
    and .config == $config_path
    and .verification_disabled == true' \
  "$work/apm-add-host-install-author-config.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr keys register channel \
  --registry host-install-channel \
  --key "$work/host-install-release-key" \
  > "$work/apr-keys-register-host-install.out" 2>&1
if run_clean $AOS_SELF_PKG/bin/apr publish "$install_store" \
  --name ../../escaped-publish \
  --description "Invalid package name fixture" \
  --license MIT \
  --maintainer host@example.invalid \
  --registry host-install-channel \
  --no-commit > "$work/apr-publish-invalid-package-name.out" 2>&1; then
  cat "$work/apr-publish-invalid-package-name.out"
  exit 1
fi
grep -q "invalid package name" \
  "$work/apr-publish-invalid-package-name.out"
test ! -e "$install_reg/escaped-publish.toml"
if run_clean $AOS_SELF_PKG/bin/apr publish "$install_leaf_store" \
  --name hostbadplatform \
  --version 1.0.0 \
  --platform 'x86_64-linux]' \
  --description "Invalid platform fixture" \
  --license MIT \
  --maintainer host@example.invalid \
  --registry host-install-channel \
  --no-commit > "$work/apr-publish-invalid-platform.out" 2>&1; then
  cat "$work/apr-publish-invalid-platform.out"
  exit 1
fi
grep -q "invalid platform name" \
  "$work/apr-publish-invalid-platform.out"
test ! -e "$install_reg/packages/h/hostbadplatform.toml"
run_clean $AOS_SELF_PKG/bin/apr --json publish "$install_leaf_store" \
  --name hostleaf \
  --version 1.0.0 \
  --description "Host \"APM\" dependency fixture" \
  --license MIT \
  --maintainer host@example.invalid \
  --registry host-install-channel \
  --key-id channel \
  --no-commit > "$work/apr-publish-host-leaf.json"
# nix-store uses Nix base32, while persisted metadata may use SRI.
# Validate a complete SHA-256 digest in either supported encoding.
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$install_leaf_store" \
  --arg source "$install_leaf_drv" \
  '.action == "publish"
    and .registry == "host-install-channel"
    and .package == "hostleaf"
    and .version == "1.0.0"
    and .platform == "x86_64-linux"
    and .store_path == $store
    and (.nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and (.closure_size > 0)
    and .source.store_path == $source
    and (.source.nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and (.source.nar_size > 0)
    and .committed == false' \
  "$work/apr-publish-host-leaf.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json show hostleaf \
  --registry host-install-channel > "$work/apr-show-host-leaf-quoted-description.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package.name == "hostleaf"
    and .package.description == "Host \"APM\" dependency fixture"' \
  "$work/apr-show-host-leaf-quoted-description.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json publish "$install_store" \
  --name hostinstall \
  --version 1.0.0 \
  --description "Host APM install fixture" \
  --license MIT \
  --maintainer host@example.invalid \
  --registry host-install-channel \
  --key-id channel \
  --no-commit > "$work/apr-publish-host-install.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$install_store" \
  --arg source "$install_drv" \
  '.action == "publish"
    and .registry == "host-install-channel"
    and .package == "hostinstall"
    and .version == "1.0.0"
    and .platform == "x86_64-linux"
    and .store_path == $store
    and (.nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and (.nar_size > 0)
    and (.closure_size > 0)
    and .source.store_path == $source
    and (.source.nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and (.source.nar_size > 0)
    and .sysroot == false
    and .previous == null
    and .images == []
    and .package_file == "packages/h/hostinstall.toml"
    and .committed == false
    and .commit_message == null
    and .current == "stable"
    and (.head | length == 64)' \
  "$work/apr-publish-host-install.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json publish "$bulk_store" \
  --name hostbulk \
  --version 1.0.0 \
  --description "Host APM bulk data fixture" \
  --license MIT \
  --maintainer host@example.invalid \
  --registry host-install-channel \
  --key-id channel \
  --no-commit > "$work/apr-publish-host-bulk.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$bulk_store" \
  --arg source "$bulk_drv" \
  '.action == "publish"
    and .registry == "host-install-channel"
    and .package == "hostbulk"
    and .version == "1.0.0"
    and .platform == "x86_64-linux"
    and .store_path == $store
    and (.nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and (.nar_size > 1000000)
    and (.closure_size > 1000000)
    and .source.store_path == $source
    and (.source.nar_hash | test("^sha256(:[0-9abcdfghijklmnpqrsvwxyz]{52}|-[A-Za-z0-9+/]{43}=)$"))
    and (.source.nar_size > 0)
    and .sysroot == false
    and .previous == null
    and .images == []
    and .package_file == "packages/h/hostbulk.toml"
    and .committed == false
    and .commit_message == null
    and .current == "stable"
    and (.head | length == 64)' \
  "$work/apr-publish-host-bulk.json" >/dev/null
grep -q "$install_leaf_hash" "$install_reg/store/$(printf %.2s "$install_hash")/$install_hash"
run_clean $AOS_SELF_PKG/bin/apr --json verify \
  --registry host-install-channel > "$work/apr-verify-host-install-all.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "verify"
    and .status == "ok"
    and .registry == "host-install-channel"
    and .package == null
    and .fix == false
    and .checked == 3
    and .roots == 3
    and .repaired == 0
    and .errors == 0' \
  "$work/apr-verify-host-install-all.json" >/dev/null
$AOS_COREUTILS_PKG/bin/rm "$install_reg/store/$(printf %.2s "$install_hash")/$install_hash"
run_clean $AOS_SELF_PKG/bin/apr --json verify \
  --registry host-install-channel \
  --package hostinstall \
  --fix > "$work/apr-verify-host-install-fix.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "verify"
    and .status == "ok"
    and .registry == "host-install-channel"
    and .package == "hostinstall"
    and .fix == true
    and .checked == 1
    and .roots == 1
    and .repaired == 1
    and .errors == 0' \
  "$work/apr-verify-host-install-fix.json" >/dev/null
grep -q "$install_leaf_hash" "$install_reg/store/$(printf %.2s "$install_hash")/$install_hash"
install_default_upload="file://$work/install-static-cache-upload/cache"
install_default_upload_mirror="file://$work/install-static-cache-upload/cache-mirror"
run_clean $AOS_SELF_PKG/bin/apr --json origin config \
  --registry host-install-channel \
  --upload-url "$install_default_upload" \
  --upload-url "$install_default_upload_mirror" \
  --header "X-Test-Workflow: host-install" \
  > "$work/apr-origin-config-host-install.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg upload_url "$install_default_upload" \
  --arg upload_url_mirror "$install_default_upload_mirror" \
  --arg config_path "$config/apm/registries.d/host-install-channel.toml" \
  '.action == "origin_config"
    and .registry == "host-install-channel"
    and .config == $config_path
    and .upload_auth.upload_urls == [$upload_url, $upload_url_mirror]
    and .upload_auth.headers == ["X-Test-Workflow: host-install"]' \
  "$work/apr-origin-config-host-install.json" >/dev/null
grep -q '\[registry.upload_auth\]' \
  "$config/apm/registries.d/host-install-channel.toml"
grep -q 'upload_urls = \[' \
  "$config/apm/registries.d/host-install-channel.toml"
run_clean $AOS_SELF_PKG/bin/apr --json origin config \
  --registry host-install-channel \
  > "$work/apr-origin-config-host-install-show.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg upload_url "$install_default_upload" \
  --arg upload_url_mirror "$install_default_upload_mirror" \
  '.action == "origin_config"
    and .registry == "host-install-channel"
    and .upload_auth.upload_urls == [$upload_url, $upload_url_mirror]
    and .upload_auth.headers == ["X-Test-Workflow: host-install"]' \
  "$work/apr-origin-config-host-install-show.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json origin config \
  --registry host-install-channel \
  --unset headers \
  > "$work/apr-origin-config-host-install-unset-headers.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg upload_url "$install_default_upload" \
  --arg upload_url_mirror "$install_default_upload_mirror" \
  '.action == "origin_config"
    and .registry == "host-install-channel"
    and .upload_auth.upload_urls == [$upload_url, $upload_url_mirror]
    and .upload_auth.headers == []' \
  "$work/apr-origin-config-host-install-unset-headers.json" >/dev/null
if grep -q '^headers = ' \
  "$config/apm/registries.d/host-install-channel.toml"; then
  cat "$config/apm/registries.d/host-install-channel.toml"
  exit 1
fi
grep -q 'upload_urls = \[' \
  "$config/apm/registries.d/host-install-channel.toml"
# CPU parallelism must not exhaust descriptor limits while querying
# the source closure or opening NAR dumps. Keep this limit local to
# the cache-generation regression so later workflows retain theirs.
(
  ulimit -n 128
  run_clean $AOS_SELF_PKG/bin/apr --json cache generate \
    --registry host-install-channel \
    --output "$work/install-static-cache-output/cache" \
    --key "$work/host-install-cache-signing-key" \
    --cache-url "http://127.0.0.1:$install_cache_port/cache" \
    --priority 77 --jobs 512 \
    --no-commit > "$work/apr-cache-host-install.json"
)
$AOS_JQ_PKG/bin/jq -e \
  --arg output "$work/install-static-cache-output/cache" \
  --arg cache_url "http://127.0.0.1:$install_cache_port/cache" \
  --arg upload_url "$install_default_upload" \
  --arg upload_url_mirror "$install_default_upload_mirror" \
  '.action == "cache_generate"
    and .registry == "host-install-channel"
    and .output_dir == $output
    and .paths >= 3
    and .narinfos >= 3
    and .nars >= 3
    and .cache_url == $cache_url
    and .priority == 77
    and .upload_urls == [$upload_url, $upload_url_mirror]
    and .uploaded == true
    and .cache_pointer_updated == true
    and .committed == false' \
  "$work/apr-cache-host-install.json" >/dev/null
test -f "$work/install-static-cache-output/cache/$install_leaf_hash.narinfo"
test -f "$work/install-static-cache-output/cache/$install_hash.narinfo"
test -f "$work/install-static-cache-output/cache/$bulk_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-output/cache/$install_leaf_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-output/cache/$install_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-output/cache/$bulk_hash.narinfo"
test -f "$work/install-static-cache-upload/cache/nix-cache-info"
test -f "$work/install-static-cache-upload/cache/$install_leaf_hash.narinfo"
test -f "$work/install-static-cache-upload/cache/$install_hash.narinfo"
test -f "$work/install-static-cache-upload/cache/$bulk_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/cache/$install_leaf_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/cache/$install_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/cache/$bulk_hash.narinfo"
find "$work/install-static-cache-upload/cache/nar" -type f | grep -q .
test -f "$work/install-static-cache-upload/cache-mirror/nix-cache-info"
test -f "$work/install-static-cache-upload/cache-mirror/$install_leaf_hash.narinfo"
test -f "$work/install-static-cache-upload/cache-mirror/$install_hash.narinfo"
test -f "$work/install-static-cache-upload/cache-mirror/$bulk_hash.narinfo"
find "$work/install-static-cache-upload/cache-mirror/nar" -type f | grep -q .
git -C "$install_reg" add -A
git -C "$install_reg" \
  -c gpg.format=ssh \
  -c gpg.ssh.program=$AOS_OPENSSH_PKG/bin/ssh-keygen \
  -c user.signingkey="$work/host-install-release-key" \
  commit -S -m "release: hostinstall 1.0.0" \
  > "$work/git-commit-host-install.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json release 1.0.0 \
  --registry host-install-channel \
  --key "$work/host-install-release-key" \
  --cache-key "$work/host-install-cache-signing-key" \
  --cache-url "http://127.0.0.1:$install_cache_port/cache" \
  --cache-priority 77 \
  --channel stable \
  --init-channel > "$work/apr-release-host-install-v1.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg cache_url "http://127.0.0.1:$install_cache_port/cache" \
  --arg upload_url "$install_default_upload" \
  --arg upload_url_mirror "$install_default_upload_mirror" \
  '.action == "release"
    and .status == "released"
    and .registry == "host-install-channel"
    and .version == "1.0.0"
    and .dry_run == false
    and .cache_url == $cache_url
    and .cache_priority == 77
    and .cache_pointer_updated == false
    and .upload_urls == [$upload_url, $upload_url_mirror]
    and .channel.name == "stable"
    and .channel.action == "init"
    and .channel.touched_partitions == 256
    and (.cache.paths >= 3)
    and (.cache.remote_skipped >= 3)
    and (.full_pack | startswith("pack-") and endswith(".pack"))
    and .deltas == []
    and (.uploaded_files > 0)
    and (.uploaded_bytes > 0)' \
  "$work/apr-release-host-install-v1.json" >/dev/null
git -C "$install_reg" rev-parse --verify '1.0.0^{tag}' \
  > "$work/apr-release-host-install-v1-tag.out"
git -C "$install_reg" cat-file -p 1.0.0 \
  > "$work/apr-release-host-install-v1-tag-object.out"
grep -q "BEGIN SSH SIGNATURE" \
  "$work/apr-release-host-install-v1-tag-object.out"
test -f "$work/install-static-cache-upload/cache/$install_leaf_hash.narinfo"
test -f "$work/install-static-cache-upload/cache/$install_hash.narinfo"
test -f "$work/install-static-cache-upload/cache/$bulk_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/cache/$install_leaf_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/cache/$install_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/cache/$bulk_hash.narinfo"
test -f "$work/install-static-cache-upload/cache/HEAD"
test -f "$work/install-static-cache-upload/cache/info/refs"
test -f "$work/install-static-cache-upload/cache/releases/1/0/0/objects/info/packs"
test -f "$work/install-static-cache-upload/cache/channels/stable/00"
grep -q "BEGIN SSH SIGNATURE" \
  "$work/install-static-cache-upload/cache/channels/stable/00"
test -f "$work/install-static-cache-upload/cache/$install_leaf_hash.narinfo"
test -f "$work/install-static-cache-upload/cache/$install_hash.narinfo"
test -f "$work/install-static-cache-upload/cache/$bulk_hash.narinfo"
find "$work/install-static-cache-upload/cache/releases/1/0/0/objects/pack" \
  -name 'pack-*.pack' | grep -q .
test -f "$work/install-static-cache-upload/cache-mirror/HEAD"
test -f "$work/install-static-cache-upload/cache-mirror/info/refs"
test -f "$work/install-static-cache-upload/cache-mirror/releases/1/0/0/objects/info/packs"
test -f "$work/install-static-cache-upload/cache-mirror/channels/stable/00"
test -f "$work/install-static-cache-upload/cache-mirror/$install_leaf_hash.narinfo"
test -f "$work/install-static-cache-upload/cache-mirror/$install_hash.narinfo"
test -f "$work/install-static-cache-upload/cache-mirror/$bulk_hash.narinfo"
find "$work/install-static-cache-upload/cache-mirror/releases/1/0/0/objects/pack" \
  -name 'pack-*.pack' | grep -q .
run_clean $AOS_SELF_PKG/bin/apr --json origin upload \
  --registry host-install-channel \
  --cache-dir "$cache/apm/registry-static/host-install-channel" \
  > "$work/apr-origin-upload-host-install-defaults.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg upload_url "$install_default_upload" \
  --arg upload_url_mirror "$install_default_upload_mirror" \
  --arg cache_dir "$cache/apm/registry-static/host-install-channel" \
  '.action == "origin_upload"
    and .registry == "host-install-channel"
    and .upload_urls == [$upload_url, $upload_url_mirror]
    and .cache_dir == $cache_dir
    and .files > 0
    and .bytes > 0' \
  "$work/apr-origin-upload-host-install-defaults.json" >/dev/null
install_origin="$work/host-install-origin.git"
git init --bare --object-format=sha256 "$install_origin" \
  > "$work/git-init-host-install-origin.out" 2>&1
git -C "$install_reg" remote add origin "$install_origin"
install_remote_v1_commit=$(git -C "$install_reg" rev-parse HEAD)
run_clean $AOS_SELF_PKG/bin/apr --json push \
  --registry host-install-channel \
  --branch stable \
  --set-upstream > "$work/apr-push-host-install-v1.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg head "$install_remote_v1_commit" \
  '.action == "push"
    and .branch == "stable"
    and .set_upstream == true
    and .force == false
    and .head == $head
    and (.branches | any(.name == "origin/stable" and .remote == true))' \
  "$work/apr-push-host-install-v1.json" >/dev/null

collab_origin="$work/host-collab-origin.git"
git init --bare --object-format=sha256 "$collab_origin" \
  > "$work/git-init-host-collab-origin.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr create host-collab \
  --trust-key "host-collab:Ed25519:$install_release_public_key" \
  --trust-key-id channel \
  --key "$work/host-install-release-key" \
  --remote "$collab_origin" \
  > "$work/apr-create-host-collab.out" 2>&1
collab_a_reg="$data/apm/registries/host-collab"
git -C "$collab_a_reg" config user.name "Host Maintainer A"
git -C "$collab_a_reg" config user.email "host-maintainer-a@example.invalid"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify --no-clone "file://$collab_a_reg" \
  --name host-collab > "$work/apm-add-collab-a-author-config.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr keys register channel \
  --registry host-collab \
  --key "$work/host-install-release-key" \
  > "$work/apr-keys-register-collab-a.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json publish "$install_leaf_store" \
  --name hostcollab \
  --version 1.0.0 \
  --description "Host collaboration fixture" \
  --license MIT \
  --maintainer maintainer-a@example.invalid \
  --registry host-collab \
  --key-id channel \
  --message "publish hostcollab from maintainer A" \
  > "$work/apr-publish-host-collab-a.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$install_leaf_store" \
  '.action == "publish"
    and .registry == "host-collab"
    and .package == "hostcollab"
    and .version == "1.0.0"
    and .store_path == $store
    and .committed == true
    and .commit_message == "publish hostcollab from maintainer A"' \
  "$work/apr-publish-host-collab-a.json" >/dev/null
collab_a_commit=$(git -C "$collab_a_reg" rev-parse HEAD)
run_clean $AOS_SELF_PKG/bin/apr --json push \
  --registry host-collab \
  --branch stable \
  --set-upstream > "$work/apr-push-host-collab-a.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg head "$collab_a_commit" \
  '.action == "push"
    and .branch == "stable"
    and .set_upstream == true
    and .force == false
    and .head == $head' \
  "$work/apr-push-host-collab-a.json" >/dev/null

collab_main_home="$home"
collab_main_config="$config"
collab_main_data="$data"
collab_main_cache="$cache"
collab_main_profile_root="$profile_root"
collab_main_profile="$profile"
home="$work/collab-b-home"
config="$work/collab-b-config"
data="$work/collab-b-share"
cache="$work/collab-b-cache"
profile_root="$work/collab-b-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data/apm/registries" "$cache" "$profile_root"
collab_b_reg="$data/apm/registries/host-collab"
git clone --branch stable "$collab_origin" "$collab_b_reg" \
  > "$work/git-clone-host-collab-b.out" 2>&1
git -C "$collab_b_reg" config user.name "Host Maintainer B"
git -C "$collab_b_reg" config user.email "host-maintainer-b@example.invalid"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify --no-clone "file://$collab_b_reg" \
  --name host-collab > "$work/apm-add-collab-b-author-config.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr keys register channel \
  --registry host-collab \
  --key "$work/host-install-release-key" \
  > "$work/apr-keys-register-collab-b.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json show hostcollab \
  --registry host-collab > "$work/apr-show-host-collab-b-base.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package.name == "hostcollab"
    and .versions[0].version == "1.0.0"' \
  "$work/apr-show-host-collab-b-base.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json publish "$bulk_store" \
  --name hostcollabbulk \
  --version 1.0.0 \
  --description "Host collaboration bulk fixture" \
  --license MIT \
  --maintainer maintainer-b@example.invalid \
  --registry host-collab \
  --key-id channel \
  --message "publish hostcollabbulk from maintainer B" \
  > "$work/apr-publish-host-collab-b.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$bulk_store" \
  '.action == "publish"
    and .registry == "host-collab"
    and .package == "hostcollabbulk"
    and .version == "1.0.0"
    and .store_path == $store
    and (.nar_size > 1000000)
    and .committed == true
    and .commit_message == "publish hostcollabbulk from maintainer B"' \
  "$work/apr-publish-host-collab-b.json" >/dev/null
collab_b_commit=$(git -C "$collab_b_reg" rev-parse HEAD)
run_clean $AOS_SELF_PKG/bin/apr --json push \
  --registry host-collab \
  --branch stable > "$work/apr-push-host-collab-b.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg head "$collab_b_commit" \
  '.action == "push"
    and .branch == "stable"
    and .set_upstream == false
    and .force == false
    and .head == $head' \
  "$work/apr-push-host-collab-b.json" >/dev/null
assert_default_profile_absent
rm -rf "$profile_root"
home="$collab_main_home"
config="$collab_main_config"
data="$collab_main_data"
cache="$collab_main_cache"
profile_root="$collab_main_profile_root"
profile="$collab_main_profile"

run_clean $AOS_SELF_PKG/bin/apr --json pull --rebase \
  --registry host-collab > "$work/apr-pull-host-collab-a.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg head "$collab_b_commit" \
  '.action == "pull"
    and .rebase == true
    and .current == "stable"
    and .head == $head
    and (.branches | any(.name == "origin/stable" and .remote == true))' \
  "$work/apr-pull-host-collab-a.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json show hostcollabbulk \
  --registry host-collab > "$work/apr-show-host-collab-a-after-pull.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package.name == "hostcollabbulk"
    and .versions[0].version == "1.0.0"
    and .versions[0].platforms."x86_64-linux".closure_size > 1000000' \
  "$work/apr-show-host-collab-a-after-pull.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json packages \
  --registry host-collab > "$work/apr-packages-host-collab-after-pull.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 2
    and any(.[]; .name == "hostcollab" and .version == "1.0.0")
    and any(.[]; .name == "hostcollabbulk" and .version == "1.0.0")' \
  "$work/apr-packages-host-collab-after-pull.json" >/dev/null

home="$work/collab-consumer-home"
config="$work/collab-consumer-config"
data="$work/collab-consumer-share"
cache="$work/collab-consumer-cache"
profile_root="$work/collab-consumer-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm --json registry add --no-verify \
  "file://$collab_origin" \
  --name host-collab-client \
  --branch stable > "$work/apm-add-host-collab-client.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg head "$collab_b_commit" \
  '.action == "registry_add"
    and .status == "added"
    and .registry == "host-collab-client"
    and .tracking == "branch:stable"
    and .synced == true
    and .last_commit == $head
    and .packages == 2' \
  "$work/apm-add-host-collab-client.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json search hostcollab \
  --registry host-collab-client > "$work/apm-search-host-collab-client.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 2
    and any(.[]; .name == "hostcollab" and .version == "1.0.0")
    and any(.[]; .name == "hostcollabbulk" and .version == "1.0.0")' \
  "$work/apm-search-host-collab-client.json" >/dev/null
assert_default_profile_absent
rm -rf "$profile_root"
home="$collab_main_home"
config="$collab_main_config"
data="$collab_main_data"
cache="$collab_main_cache"
profile_root="$collab_main_profile_root"
profile="$collab_main_profile"

subtree_origin="$work/host-subtree-origin.git"
git init --bare --object-format=sha256 "$subtree_origin" \
  > "$work/git-init-host-subtree-origin.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json create host-subtree \
  --trust-key "host-subtree:Ed25519:$install_release_public_key" \
  --trust-key-id channel \
  --key "$work/host-install-release-key" \
  --remote "$subtree_origin" \
  > "$work/apr-create-host-subtree.json"
subtree_reg="$data/apm/registries/host-subtree"
$AOS_JQ_PKG/bin/jq -e --arg reg "$subtree_reg" \
  '.action == "create"
    and .registry == "host-subtree"
    and .path == $reg
    and .remote != null
    and .current == "stable"
    and (.head | length == 64)' \
  "$work/apr-create-host-subtree.json" >/dev/null
git -C "$subtree_reg" config user.name "Host Subtree Maintainer"
git -C "$subtree_reg" config user.email "host-subtree@example.invalid"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify --no-clone "file://$subtree_reg" \
  --name host-subtree > "$work/apm-add-host-subtree-author-config.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr keys register channel \
  --registry host-subtree \
  --key "$work/host-install-release-key" \
  > "$work/apr-keys-register-host-subtree.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json publish "$install_leaf_store" \
  --name hostsubtree \
  --version 1.0.0 \
  --description "Host registry command surface fixture" \
  --license MIT \
  --maintainer host-subtree@example.invalid \
  --registry host-subtree \
  --key-id channel \
  --message "publish hostsubtree via apr" \
  > "$work/apr-publish-host-subtree.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$install_leaf_store" \
  '.action == "publish"
    and .registry == "host-subtree"
    and .package == "hostsubtree"
    and .version == "1.0.0"
    and .store_path == $store
    and .committed == true
    and .commit_message == "publish hostsubtree via apr"' \
  "$work/apr-publish-host-subtree.json" >/dev/null
subtree_commit=$(git -C "$subtree_reg" rev-parse HEAD)
run_clean $AOS_SELF_PKG/bin/apr --json push \
  --registry host-subtree \
  --branch stable \
  --set-upstream > "$work/apr-push-host-subtree.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg head "$subtree_commit" \
  '.action == "push"
    and .branch == "stable"
    and .set_upstream == true
    and .force == false
    and .head == $head' \
  "$work/apr-push-host-subtree.json" >/dev/null

subtree_main_home="$home"
subtree_main_config="$config"
subtree_main_data="$data"
subtree_main_cache="$cache"
subtree_main_profile_root="$profile_root"
subtree_main_profile="$profile"
home="$work/subtree-consumer-home"
config="$work/subtree-consumer-config"
data="$work/subtree-consumer-share"
cache="$work/subtree-consumer-cache"
profile_root="$work/subtree-consumer-profiles"
profile="$profile_root/per-user/unknown"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm --json registry add --no-verify \
  "file://$subtree_origin" \
  --name host-subtree-client \
  --branch stable > "$work/apm-registry-add-host-subtree-client.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg head "$subtree_commit" \
  '.action == "registry_add"
    and .status == "added"
    and .registry == "host-subtree-client"
    and .tracking == "branch:stable"
    and .synced == true
    and .last_commit == $head
    and .packages == 1' \
  "$work/apm-registry-add-host-subtree-client.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json registry list \
  > "$work/apm-registry-list-host-subtree-client.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg head "$subtree_commit" \
  'length == 1
    and .[0].name == "host-subtree-client"
    and .[0].enabled == true
    and .[0].status == "enabled"
    and .[0].packages == 1
    and .[0].last_commit == $head' \
  "$work/apm-registry-list-host-subtree-client.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json search hostsubtree \
  --registry host-subtree-client > "$work/apm-search-host-subtree-client.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostsubtree"
    and .[0].version == "1.0.0"
    and .[0].registry == "host-subtree-client"' \
  "$work/apm-search-host-subtree-client.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json --yes install hostsubtree \
  --registry host-subtree-client > "$work/apm-install-host-subtree.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_leaf_store" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["hostsubtree"]
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "hostsubtree"
    and .roots[0].registry == "host-subtree-client"
    and .roots[0].version == "1.0.0"
    and .roots[0].store_path == $store
    and (.closure | length == 1)
    and .closure[0].name == "hostsubtree"
    and .closure[0].store_path == $store
    and .closure[0].explicit == true' \
  "$work/apm-install-host-subtree.json" >/dev/null
"$profile/current/bin/host-leaf-tool" \
  > "$work/apm-host-subtree-run.out"
grep -q "host leaf package executed" \
  "$work/apm-host-subtree-run.out"
run_clean $AOS_SELF_PKG/bin/apm --json show hostsubtree \
  --registry host-subtree-client > "$work/apm-show-host-subtree.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_leaf_store" \
  '.name == "hostsubtree"
    and .registry == "host-subtree-client"
    and .version == "1.0.0"
    and .installed == true
    and .store_path == $store
    and .description == "Host registry command surface fixture"' \
  "$work/apm-show-host-subtree.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json list --installed \
  --registry host-subtree-client > "$work/apm-list-installed-host-subtree.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostsubtree"
    and .[0].registry == "host-subtree-client"
    and .[0].version == "1.0.0"
    and .[0].status == "installed"' \
  "$work/apm-list-installed-host-subtree.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json files hostsubtree \
  > "$work/apm-files-host-subtree.json"
$AOS_JQ_PKG/bin/jq -e \
  'index("bin/host-leaf-tool") != null
    and index("share/host-leaf/payload.txt") != null' \
  "$work/apm-files-host-subtree.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json verify hostsubtree \
  > "$work/apm-verify-host-subtree.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_leaf_store" \
  '.package == "hostsubtree"
    and .registry == "host-subtree-client"
    and .version == "1.0.0"
    and .store_path == $store
    and .verified == true
    and (.expected_nar_hash | startswith("sha256:"))
    and (.actual_nar_hash | startswith("sha256:"))' \
  "$work/apm-verify-host-subtree.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json --yes remove hostsubtree \
  > "$work/apm-remove-host-subtree.json"
$AOS_JQ_PKG/bin/jq -e --arg store "$install_leaf_store" \
  '.action == "remove"
    and .status == "removed"
    and .requested == ["hostsubtree"]
    and .autoremove == false
    and .dry_run == false
    and .generation == 2
    and .removed == 1
    and .explicit_removed == 1
    and .orphan_removed == 0
    and (.packages | length == 1)
    and .packages[0].name == "hostsubtree"
    and .packages[0].registry == "host-subtree-client"
    and .packages[0].version == "1.0.0"
    and .packages[0].store_path == $store
    and .orphans == []' \
  "$work/apm-remove-host-subtree.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json list --installed \
  --registry host-subtree-client > "$work/apm-list-installed-host-subtree-removed.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' \
  "$work/apm-list-installed-host-subtree-removed.json" >/dev/null
if test -e "$profile/current/bin/host-leaf-tool"; then
  "$profile/current/bin/host-leaf-tool"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm --json registry remove host-subtree-client \
  > "$work/apm-registry-remove-host-subtree-client.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg config_path "$config/apm/registries.d/host-subtree-client.toml" \
  --arg local_path "$data/apm/registries/host-subtree-client" \
  '.action == "registry_remove"
    and .status == "removed"
    and .registry == "host-subtree-client"
    and .name == "host-subtree-client"
    and .keep_local == false
    and .force == false
    and .config == $config_path
    and .config_removed == true
    and .local == $local_path
    and .local_removed == true
    and .cache_removed == true
    and .trusted_keys_removed == false' \
  "$work/apm-registry-remove-host-subtree-client.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json registry list \
  > "$work/apm-registry-list-after-host-subtree-remove.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' \
  "$work/apm-registry-list-after-host-subtree-remove.json" >/dev/null
assert_default_profile_absent
rm -rf "$profile_root"
home="$subtree_main_home"
config="$subtree_main_config"
data="$subtree_main_data"
cache="$subtree_main_cache"
profile_root="$subtree_main_profile_root"
profile="$subtree_main_profile"

