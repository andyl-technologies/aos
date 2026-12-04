# Host APR/APM command-surface section: Merge review, direct release, and key registration/rotation/revocation.
# Sourced by pkgs/tools/aos/tests/host-apr-apm-command-surface.bash.

run_clean $AOS_SELF_PKG/bin/apr create host-merge-review \
  --trust-key "host-merge-review:Ed25519:$install_release_public_key" \
  --trust-key-id channel \
  --key "$work/host-install-release-key" \
  > "$work/apr-create-host-merge-review.out" 2>&1
merge_reg="$data/apm/registries/host-merge-review"
git -C "$merge_reg" config user.name "Host Merge Reviewer"
git -C "$merge_reg" config user.email "host-merge-reviewer@example.invalid"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify --no-clone "file://$merge_reg" \
  --name host-merge-review > "$work/apm-add-merge-author-config.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr keys register channel \
  --registry host-merge-review \
  --key "$work/host-install-release-key" \
  > "$work/apr-keys-register-merge.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json publish "$install_leaf_store" \
  --name hostmergeleaf \
  --version 1.0.0 \
  --description "Host merge review base fixture" \
  --license MIT \
  --maintainer merge-reviewer@example.invalid \
  --registry host-merge-review \
  --key-id channel \
  --message "publish hostmergeleaf base" \
  > "$work/apr-publish-host-merge-base.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$install_leaf_store" \
  '.action == "publish"
    and .registry == "host-merge-review"
    and .package == "hostmergeleaf"
    and .version == "1.0.0"
    and .store_path == $store
    and .committed == true
    and .commit_message == "publish hostmergeleaf base"' \
  "$work/apr-publish-host-merge-base.json" >/dev/null

run_clean $AOS_SELF_PKG/bin/apr branch create feature/hostmerge-no-ff \
  --registry host-merge-review > "$work/apr-branch-create-host-merge-no-ff.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr branch switch feature/hostmerge-no-ff \
  --registry host-merge-review > "$work/apr-branch-switch-host-merge-no-ff.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json publish "$install_store" \
  --name hostmergeapp \
  --version 1.0.0 \
  --description "Host merge review no-ff fixture" \
  --license MIT \
  --maintainer merge-reviewer@example.invalid \
  --registry host-merge-review \
  --key-id channel \
  --message "publish hostmergeapp feature" \
  > "$work/apr-publish-host-merge-no-ff.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$install_store" \
  '.action == "publish"
    and .registry == "host-merge-review"
    and .package == "hostmergeapp"
    and .version == "1.0.0"
    and .store_path == $store
    and .committed == true' \
  "$work/apr-publish-host-merge-no-ff.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr branch switch stable \
  --registry host-merge-review > "$work/apr-branch-switch-host-merge-stable-before-no-ff.out" 2>&1
merge_before_no_ff=$(git -C "$merge_reg" rev-parse HEAD)
run_clean $AOS_SELF_PKG/bin/apr --json merge feature/hostmerge-no-ff \
  --no-ff \
  --registry host-merge-review > "$work/apr-merge-host-merge-no-ff.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg before "$merge_before_no_ff" \
  '.action == "merge"
    and .branch == "feature/hostmerge-no-ff"
    and .no_ff == true
    and .squash == false
    and .current == "stable"
    and .head != $before
    and (.head | length == 64)
    and (.output | contains("Merge made"))
    and (.branches | any(.name == "stable" and .current == true))' \
  "$work/apr-merge-host-merge-no-ff.json" >/dev/null
merge_no_ff_parents=$(git -C "$merge_reg" rev-list --parents -n 1 HEAD)
set -- $merge_no_ff_parents
test "$#" = "3"
run_clean $AOS_SELF_PKG/bin/apr --json show hostmergeapp \
  --registry host-merge-review > "$work/apr-show-host-merge-no-ff.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package.name == "hostmergeapp"
    and .versions[0].version == "1.0.0"' \
  "$work/apr-show-host-merge-no-ff.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr branch delete feature/hostmerge-no-ff \
  --registry host-merge-review > "$work/apr-branch-delete-host-merge-no-ff.out" 2>&1

run_clean $AOS_SELF_PKG/bin/apr branch create feature/hostmerge-squash \
  --registry host-merge-review > "$work/apr-branch-create-host-merge-squash.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr branch switch feature/hostmerge-squash \
  --registry host-merge-review > "$work/apr-branch-switch-host-merge-squash.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json publish "$bulk_store" \
  --name hostmergebulk \
  --version 1.0.0 \
  --description "Host merge review squash fixture" \
  --license MIT \
  --maintainer merge-reviewer@example.invalid \
  --registry host-merge-review \
  --key-id channel \
  --message "publish hostmergebulk feature" \
  > "$work/apr-publish-host-merge-squash.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$bulk_store" \
  '.action == "publish"
    and .registry == "host-merge-review"
    and .package == "hostmergebulk"
    and .version == "1.0.0"
    and .store_path == $store
    and (.nar_size > 1000000)
    and .committed == true' \
  "$work/apr-publish-host-merge-squash.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr branch switch stable \
  --registry host-merge-review > "$work/apr-branch-switch-host-merge-stable-before-squash.out" 2>&1
merge_before_squash=$(git -C "$merge_reg" rev-parse HEAD)
run_clean $AOS_SELF_PKG/bin/apr --json merge feature/hostmerge-squash \
  --squash \
  --registry host-merge-review > "$work/apr-merge-host-merge-squash.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg before "$merge_before_squash" \
  '.action == "merge"
    and .branch == "feature/hostmerge-squash"
    and .no_ff == false
    and .squash == true
    and .current == "stable"
    and .head == $before
    and (.output | contains("Squash commit"))
    and (.branches | any(.name == "stable" and .current == true))' \
  "$work/apr-merge-host-merge-squash.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json status \
  --registry host-merge-review > "$work/apr-status-host-merge-squash.json"
$AOS_JQ_PKG/bin/jq -e \
  '.clean == false
    and (.entries | any(.index == "A" and .path == "packages/h/hostmergebulk.toml"))' \
  "$work/apr-status-host-merge-squash.json" >/dev/null
git -C "$merge_reg" commit -m "merge: squash hostmergebulk feature" \
  > "$work/git-commit-host-merge-squash.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json show hostmergebulk \
  --registry host-merge-review > "$work/apr-show-host-merge-squash.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package.name == "hostmergebulk"
    and .versions[0].version == "1.0.0"
    and .versions[0].platforms."x86_64-linux".closure_size > 1000000' \
  "$work/apr-show-host-merge-squash.json" >/dev/null

run_clean $AOS_SELF_PKG/bin/apr branch create feature/hostmerge-conflict \
  --registry host-merge-review > "$work/apr-branch-create-host-merge-conflict.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr branch switch feature/hostmerge-conflict \
  --registry host-merge-review > "$work/apr-branch-switch-host-merge-conflict.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json publish "$install_store" \
  --name hostmergeleaf \
  --version 1.0.0 \
  --description "Feature-side conflicting host merge fixture" \
  --license MIT \
  --maintainer merge-reviewer@example.invalid \
  --registry host-merge-review \
  --key-id channel \
  --message "feature: update conflicting hostmergeleaf" \
  > "$work/apr-publish-host-merge-conflict-feature.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$install_store" \
  '.action == "publish"
    and .registry == "host-merge-review"
    and .package == "hostmergeleaf"
    and .version == "1.0.0"
    and .store_path == $store
    and .committed == true' \
  "$work/apr-publish-host-merge-conflict-feature.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr branch switch stable \
  --registry host-merge-review > "$work/apr-branch-switch-host-merge-stable-before-conflict.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr --json publish "$bulk_store" \
  --name hostmergeleaf \
  --version 1.0.0 \
  --description "Stable-side conflicting host merge fixture" \
  --license MIT \
  --maintainer merge-reviewer@example.invalid \
  --registry host-merge-review \
  --key-id channel \
  --message "stable: update conflicting hostmergeleaf" \
  > "$work/apr-publish-host-merge-conflict-stable.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$bulk_store" \
  '.action == "publish"
    and .registry == "host-merge-review"
    and .package == "hostmergeleaf"
    and .version == "1.0.0"
    and .store_path == $store
    and (.nar_size > 1000000)
    and .committed == true' \
  "$work/apr-publish-host-merge-conflict-stable.json" >/dev/null
merge_before_conflict=$(git -C "$merge_reg" rev-parse HEAD)
if run_clean $AOS_SELF_PKG/bin/apr --json merge feature/hostmerge-conflict \
  --registry host-merge-review > "$work/apr-merge-host-merge-conflict.out" 2>&1; then
  cat "$work/apr-merge-host-merge-conflict.out"
  exit 1
fi
grep -q "git merge -- feature/hostmerge-conflict failed" \
  "$work/apr-merge-host-merge-conflict.out"
grep -q "merge has conflicts" "$work/apr-merge-host-merge-conflict.out"
test "$(git -C "$merge_reg" rev-parse HEAD)" = "$merge_before_conflict"
# libgit2 performs the merge in-process and refuses a conflicting merge
# cleanly: HEAD is unchanged and no half-merged index/worktree is left
# behind (unlike the git CLI, which would leave UU conflict markers and a
# MERGE_HEAD to `git merge --abort`). The repository stays recoverable
# without any cleanup.
git -C "$merge_reg" status --porcelain \
  > "$work/git-status-host-merge-conflict.out"
test ! -s "$work/git-status-host-merge-conflict.out"
test ! -e "$merge_reg/.git/MERGE_HEAD"
run_clean $AOS_SELF_PKG/bin/apr --json status \
  --registry host-merge-review > "$work/apr-status-host-merge-after-conflict-abort.json"
$AOS_JQ_PKG/bin/jq -e \
  '.clean == true and .entries == []' \
  "$work/apr-status-host-merge-after-conflict-abort.json" >/dev/null

run_clean $AOS_SELF_PKG/bin/apr --json packages \
  --registry host-merge-review > "$work/apr-packages-host-merge-review.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 3
    and any(.[]; .name == "hostmergeleaf" and .version == "1.0.0")
    and any(.[]; .name == "hostmergeapp" and .version == "1.0.0")
    and any(.[]; .name == "hostmergebulk" and .version == "1.0.0")' \
  "$work/apr-packages-host-merge-review.json" >/dev/null
assert_no_profile

run_clean $AOS_SELF_PKG/bin/apr create host-direct-release \
  --trust-key "host-direct-release:Ed25519:$install_release_public_key" \
  --trust-key-id initial \
  --key "$work/host-install-release-key" \
  > "$work/apr-create-host-direct-release.out" 2>&1
direct_reg="$data/apm/registries/host-direct-release"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify --no-clone "file://$direct_reg" \
  --name host-direct-release > "$work/apm-add-host-direct-author-config.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr keys register initial \
  --registry host-direct-release \
  --key "$work/host-install-release-key" \
  > "$work/apr-keys-register-host-direct.out" 2>&1
direct_release_url="http://127.0.0.1:$install_cache_port/direct-release"
run_clean $AOS_SELF_PKG/bin/apr --json release 1.0.0 \
  --registry host-direct-release \
  --store-path "$install_store" \
  --name hostdirect \
  --description "Host direct release fixture" \
  --license MIT \
  --maintainer host@example.invalid \
  --key-id initial \
  --cache-key "$work/host-install-cache-signing-key" \
  --cache-url "$direct_release_url" \
  --cache-priority 66 \
  --upload-url "file://$work/install-static-cache-upload/direct-release" \
  > "$work/apr-release-host-direct.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg cache_url "$direct_release_url" \
  --arg upload_url "file://$work/install-static-cache-upload/direct-release" \
  '.action == "release"
    and .status == "released"
    and .registry == "host-direct-release"
    and .version == "1.0.0"
    and .dry_run == false
    and .cache_url == $cache_url
    and .cache_priority == 66
    and .cache_pointer_updated == true
    and .upload_urls == [$upload_url]
    and (.cache.paths >= 2)
    and (.cache.narinfos >= 2)
    and (.cache.nars >= 2)
    and (.full_pack | startswith("pack-") and endswith(".pack"))
    and .deltas == []
    and (.uploaded_files > 0)
    and (.uploaded_bytes > 0)' \
  "$work/apr-release-host-direct.json" >/dev/null
test -f "$direct_reg/packages/h/hostdirect.toml"
grep -q "$direct_release_url" "$direct_reg/registry.toml"
git -C "$direct_reg" rev-parse --verify '1.0.0^{tag}' \
  > "$work/apr-release-host-direct-tag.out"
git -C "$direct_reg" cat-file -p 1.0.0 \
  > "$work/apr-release-host-direct-tag-object.out"
grep -q "BEGIN SSH SIGNATURE" \
  "$work/apr-release-host-direct-tag-object.out"
test -f "$work/install-static-cache-upload/direct-release/$install_leaf_hash.narinfo"
test -f "$work/install-static-cache-upload/direct-release/$install_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/direct-release/$install_leaf_hash.narinfo"
grep -q '^Sig: hostcache:' \
  "$work/install-static-cache-upload/direct-release/$install_hash.narinfo"
test -f "$work/install-static-cache-upload/direct-release/HEAD"
test -f "$work/install-static-cache-upload/direct-release/info/refs"
test -f "$work/install-static-cache-upload/direct-release/releases/1/0/0/objects/info/packs"
test -f "$work/install-static-cache-upload/direct-release/nix-cache-info"
test -f "$work/install-static-cache-upload/direct-release/$install_leaf_hash.narinfo"
test -f "$work/install-static-cache-upload/direct-release/$install_hash.narinfo"
find "$work/install-static-cache-upload/direct-release/releases/1/0/0/objects/pack" \
  -name 'pack-*.pack' | grep -q .

keyadd_public_key=$($AOS_COREUTILS_PKG/bin/cut -d ' ' -f2 < "$work/host-install-release-key.pub")
keyadd_initial_trust_key="host-keyadd:Ed25519:$keyadd_public_key"
run_clean $AOS_SELF_PKG/bin/apr create host-keyadd \
  --trust-key "$keyadd_initial_trust_key" \
  --trust-key-id initial \
  --key "$work/host-install-release-key" \
  > "$work/apr-create-host-keyadd.out" 2>&1
keyadd_reg="$data/apm/registries/host-keyadd"
run_clean $AOS_SELF_PKG/bin/apm --json registry add --no-verify "file://$keyadd_reg" \
  --name host-keyadd \
  --no-clone > "$work/apm-add-host-keyadd-config.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg url "file://$keyadd_reg" \
  --arg config_path "$config/apm/registries.d/host-keyadd.toml" \
  '.action == "registry_add"
    and .status == "added"
    and .registry == "host-keyadd"
    and .name == "host-keyadd"
    and .url == $url
    and .priority == 500
    and .enabled == true
    and .tracking == "default"
    and .clone == false
    and .synced == false
    and .config == $config_path
    and .signing_required == false
    and .verification_disabled == true
    and .trusted_key_pinned == false' \
  "$work/apm-add-host-keyadd-config.json" >/dev/null
$AOS_OPENSSH_PKG/bin/ssh-keygen -q -t ed25519 -N "" \
  -f "$work/host-keyadd-external-key"
cat > "$host_bin/emit-host-keyadd-key" << EOF
#!$AOS_RUNTIME_SHELL
exec $AOS_COREUTILS_PKG/bin/cat "$work/host-keyadd-external-key"
EOF
chmod +x "$host_bin/emit-host-keyadd-key"
run_clean $AOS_SELF_PKG/bin/apr --json keys register external \
  --registry host-keyadd \
  --key-command "emit-host-keyadd-key" \
  > "$work/apr-keys-register-external.json"
host_keyadd_external=$($AOS_JQ_PKG/bin/jq -r '.public_key' \
  "$work/apr-keys-register-external.json")
$AOS_JQ_PKG/bin/jq -e \
  --arg key "$host_keyadd_external" \
  --arg config_path "$config/apm/registries.d/host-keyadd.toml" \
  '.action == "keys_register"
    and .status == "registered"
    and .registry == "host-keyadd"
    and .id == "external"
    and .source == "command"
    and .configured == true
    and .config == $config_path
    and .public_key == $key
    and (.fingerprint | length > 0)' \
  "$work/apr-keys-register-external.json" >/dev/null
grep -q '"external" = { command = "' \
  "$config/apm/registries.d/host-keyadd.toml"
grep -q 'command = "emit-host-keyadd-key"' \
  "$config/apm/registries.d/host-keyadd.toml"
run_clean $AOS_SELF_PKG/bin/apr --json keys add external "$host_keyadd_external" \
  --registry host-keyadd \
  --key "$work/host-install-release-key" \
  > "$work/apr-keys-add-external.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg key "$host_keyadd_external" \
  '.action == "keys_add"
    and .status == "added"
    and .registry == "host-keyadd"
    and .id == "external"
    and .key == $key
    and .committed == true' \
  "$work/apr-keys-add-external.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json keys list --registry host-keyadd \
  > "$work/apr-keys-list-host-keyadd-external.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg initial "$keyadd_initial_trust_key" \
  --arg external "$host_keyadd_external" \
  '.registry == "host-keyadd"
    and (.active | any(.id == "initial" and .key == $initial))
    and (.active | any(.id == "external" and .key == $external))
    and .revoked == []' \
  "$work/apr-keys-list-host-keyadd-external.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json release 0.1.0 \
  --registry host-keyadd \
  --store-path "$install_leaf_store" \
  --name hostexternal \
  --description "Host external key-command release fixture" \
  --license MIT \
  --maintainer host@example.invalid \
  --key-id external \
  > "$work/apr-release-host-keyadd-external.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "release"
    and .status == "released"
    and .registry == "host-keyadd"
    and .version == "0.1.0"
    and .dry_run == false
    and .cache == null
    and .cache_pointer_updated == false
    and .uploaded_files == null
    and (.full_pack | startswith("pack-") and endswith(".pack"))' \
  "$work/apr-release-host-keyadd-external.json" >/dev/null
test -f "$keyadd_reg/packages/h/hostexternal.toml"
git -C "$keyadd_reg" rev-parse --verify '0.1.0^{tag}' \
  > "$work/apr-release-host-keyadd-external-tag.out"
git -C "$keyadd_reg" cat-file -p 0.1.0 \
  > "$work/apr-release-host-keyadd-external-tag-object.out"
grep -q "BEGIN SSH SIGNATURE" \
  "$work/apr-release-host-keyadd-external-tag-object.out"
run_clean $AOS_SELF_PKG/bin/apr --json keys generate next \
  --registry host-keyadd \
  --add \
  --key "$work/host-install-release-key" \
  > "$work/apr-keys-generate-add-next.json"
host_keyadd_next=$($AOS_JQ_PKG/bin/jq -r '.public_key' \
  "$work/apr-keys-generate-add-next.json")
host_keyadd_next_path="$config/apm/keys/host-keyadd-next.key"
$AOS_JQ_PKG/bin/jq -e \
  --arg key "$host_keyadd_next" \
  --arg key_path "$host_keyadd_next_path" \
  --arg config_path "$config/apm/registries.d/host-keyadd.toml" \
  '.action == "keys_generate"
    and .status == "generated"
    and .registry == "host-keyadd"
    and .id == "next"
    and .private_key == $key_path
    and .public_key == $key
    and .configured == true
    and .config == $config_path
    and .added == true
    and .committed == true
    and (.fingerprint | length > 0)' \
  "$work/apr-keys-generate-add-next.json" >/dev/null
test -f "$host_keyadd_next_path"
grep -q "$host_keyadd_next" "$keyadd_reg/keys.toml"
grep -q 'id = "next"' "$keyadd_reg/keys.toml"
grep -q '"next" = "' "$config/apm/registries.d/host-keyadd.toml"
git -C "$keyadd_reg" log --oneline -1 \
  > "$work/git-log-host-keyadd-next.out"
grep -q "registry: add signing key next" \
  "$work/git-log-host-keyadd-next.out"
run_clean $AOS_SELF_PKG/bin/apr --json keys list --registry host-keyadd \
  > "$work/apr-keys-list-host-keyadd.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg initial "$keyadd_initial_trust_key" \
  --arg next "$host_keyadd_next" \
  '.registry == "host-keyadd"
    and (.active | any(.id == "initial" and .key == $initial))
    and (.active | any(.id == "next" and .key == $next))
    and .revoked == []' \
  "$work/apr-keys-list-host-keyadd.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json release 1.0.0 \
  --registry host-keyadd \
  --store-path "$install_leaf_store" \
  --name hostkeyed \
  --description "Host generated key-id release fixture" \
  --license MIT \
  --maintainer host@example.invalid \
  --key-id next \
  > "$work/apr-release-host-keyadd.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "release"
    and .status == "released"
    and .registry == "host-keyadd"
    and .version == "1.0.0"
    and .dry_run == false
    and .cache == null
    and .cache_pointer_updated == false
    and .uploaded_files == null
    and (.full_pack | startswith("pack-") and endswith(".pack"))' \
  "$work/apr-release-host-keyadd.json" >/dev/null
test -f "$keyadd_reg/packages/h/hostkeyed.toml"
git -C "$keyadd_reg" rev-parse --verify '1.0.0^{tag}' \
  > "$work/apr-release-host-keyadd-tag.out"
git -C "$keyadd_reg" cat-file -p 1.0.0 \
  > "$work/apr-release-host-keyadd-tag-object.out"
grep -q "BEGIN SSH SIGNATURE" \
  "$work/apr-release-host-keyadd-tag-object.out"
run_clean $AOS_SELF_PKG/bin/apr --json keys retire next \
  --registry host-keyadd \
  --vouched-by initial \
  --reason "manual rotation" \
  --key "$work/host-install-release-key" \
  --no-resign > "$work/apr-keys-retire-next-no-resign.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "keys_retire"
    and .status == "retired"
    and .registry == "host-keyadd"
    and .id == "next"
    and .reason == "manual rotation"
    and .vouched_by == "initial"
    and .committed == true
    and .resigned == false
    and (.resign_plan.release_tags | index("1.0.0") != null)
    and (.resign_plan.release_tags | index("0.1.0") == null)
    and .resign_plan.channel_partitions == []' \
  "$work/apr-keys-retire-next-no-resign.json" >/dev/null
git -C "$keyadd_reg" log --oneline -1 \
  > "$work/git-log-host-keyadd-retire-next.out"
grep -q "registry: retire signing key next" \
  "$work/git-log-host-keyadd-retire-next.out"
run_clean $AOS_SELF_PKG/bin/apr --json keys list --registry host-keyadd \
  > "$work/apr-keys-list-host-keyadd-retired.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg initial "$keyadd_initial_trust_key" \
  '.registry == "host-keyadd"
    and (.active | any(.id == "initial" and .key == $initial))
    and (.active | all(.id != "next"))
    and (.revoked | any(.id == "next"
      and .reason == "manual rotation"))' \
  "$work/apr-keys-list-host-keyadd-retired.json" >/dev/null

