# Host APR/APM command-surface section: CLI help, gc, config validation, and basic registry lifecycle.
# Sourced by pkgs/tools/aos/tests/host-apr-apm-command-surface.bash.

run_clean $AOS_SELF_PKG/bin/apr --help > "$work/apr-help.out"
grep -q "Usage:" "$work/apr-help.out"
run_clean $AOS_SELF_PKG/bin/apm --help > "$work/apm-help.out"
grep -q "Usage:" "$work/apm-help.out"
run_clean $AOS_SELF_PKG/bin/apm --json gc > "$work/apm-gc-alt-store.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "$store_dir" \
  --arg state "$state_dir" \
  '.action == "gc"
    and .status == "completed"
    and .success == true
    and .nix_store_dir == $store
    and .nix_state_dir == $state
    and (.stdout | type == "string")
    and (.stderr | type == "string")' \
  "$work/apm-gc-alt-store.json" >/dev/null

invalid_config="$work/invalid-config"
mkdir -p "$invalid_config/apm"
cat > "$invalid_config/apm/apm.conf" << 'EOF'
[settings]
parallel_downloads = 0
EOF
if run_clean $AOS_COREUTILS_PKG/bin/env \
  XDG_CONFIG_HOME="$invalid_config" \
  $AOS_SELF_PKG/bin/apm --json gc > "$work/apm-invalid-parallel-downloads.out" 2>&1; then
  cat "$work/apm-invalid-parallel-downloads.out"
  exit 1
fi
grep -q "parallel_downloads must be at least 1" \
  "$work/apm-invalid-parallel-downloads.out"

invalid_registry_config="$work/invalid-registry-config"
mkdir -p "$invalid_registry_config/apm/registries.d"
cat > "$invalid_registry_config/apm/registries.d/escape.toml" << 'EOF'
[registry]
name = "../escaped-config"
url = "file:///invalid"
EOF
if run_clean $AOS_COREUTILS_PKG/bin/env \
  XDG_CONFIG_HOME="$invalid_registry_config" \
  $AOS_SELF_PKG/bin/apm registry list \
  > "$work/apm-invalid-registry-config.out" 2>&1; then
  cat "$work/apm-invalid-registry-config.out"
  exit 1
fi
grep -q "the name must match the file stem" \
  "$work/apm-invalid-registry-config.out"

if run_clean $AOS_SELF_PKG/bin/apr create ../escaped-create \
  > "$work/apr-create-invalid-registry-name.out" 2>&1; then
  cat "$work/apr-create-invalid-registry-name.out"
  exit 1
fi
grep -q "invalid registry name" \
  "$work/apr-create-invalid-registry-name.out"
test ! -e "$data/apm/escaped-create"

invalid_bootstrap_key="invalid-bootstrap:Ed25519:bWlzbWF0Y2g="
if run_clean $AOS_SELF_PKG/bin/apr create invalid-bootstrap \
  --trust-key "$invalid_bootstrap_key" \
  --trust-key-id bad/id \
  > "$work/apr-create-invalid-trust-key-id.out" 2>&1; then
  cat "$work/apr-create-invalid-trust-key-id.out"
  exit 1
fi
grep -q "key id" \
  "$work/apr-create-invalid-trust-key-id.out"
test ! -e "$data/apm/registries/invalid-bootstrap"

if run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify "file://$work" \
  --name ../escaped-add \
  > "$work/apm-add-invalid-registry-name.out" 2>&1; then
  cat "$work/apm-add-invalid-registry-name.out"
  exit 1
fi
grep -q "invalid registry name" \
  "$work/apm-add-invalid-registry-name.out"
test ! -e "$config/apm/escaped-add.toml"
test ! -e "$data/apm/registries/escaped-add"

if run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify --no-clone "file://$work" \
  --name invalid-branch-tracking \
  --branch feature..bad \
  > "$work/apm-add-invalid-branch-tracking.out" 2>&1; then
  cat "$work/apm-add-invalid-branch-tracking.out"
  exit 1
fi
grep -q "invalid branch name" \
  "$work/apm-add-invalid-branch-tracking.out"
test ! -e "$config/apm/registries.d/invalid-branch-tracking.toml"
test ! -e "$data/apm/registries/invalid-branch-tracking"

if run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify --no-clone "file://$work" \
  --name invalid-tag-tracking \
  --tag 'release@{1}' \
  > "$work/apm-add-invalid-tag-tracking.out" 2>&1; then
  cat "$work/apm-add-invalid-tag-tracking.out"
  exit 1
fi
grep -q "invalid git ref name" \
  "$work/apm-add-invalid-tag-tracking.out"
test ! -e "$config/apm/registries.d/invalid-tag-tracking.toml"
test ! -e "$data/apm/registries/invalid-tag-tracking"

if run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify --no-clone "file://$work" \
  --name invalid-commit-tracking \
  --commit main \
  > "$work/apm-add-invalid-commit-tracking.out" 2>&1; then
  cat "$work/apm-add-invalid-commit-tracking.out"
  exit 1
fi
grep -q "invalid commit hash" \
  "$work/apm-add-invalid-commit-tracking.out"
test ! -e "$config/apm/registries.d/invalid-commit-tracking.toml"
test ! -e "$data/apm/registries/invalid-commit-tracking"

quoted_registry_url="file://$work/registry \"quoted\""
run_clean $AOS_SELF_PKG/bin/apm --json registry add --no-verify --no-clone "$quoted_registry_url" \
  --name quoted-url-reg \
  --branch stable \
  > "$work/apm-add-quoted-url-reg.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg url "$quoted_registry_url" \
  '.action == "registry_add"
    and .status == "added"
    and .registry == "quoted-url-reg"
    and .url == $url
    and .tracking == "branch:stable"
    and .clone == false
    and .verification_disabled == true' \
  "$work/apm-add-quoted-url-reg.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json registry list \
  > "$work/apm-list-quoted-url-reg.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg url "$quoted_registry_url" \
  'any(.name == "quoted-url-reg"
    and .url == $url
    and .tracking == "branch:stable"
    and .signing_required == false)' \
  "$work/apm-list-quoted-url-reg.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm registry remove quoted-url-reg \
  > "$work/apm-remove-quoted-url-reg.out" 2>&1
test ! -e "$config/apm/registries.d/quoted-url-reg.toml"

escaped_remove="$data/apm/escaped-remove"
mkdir -p "$escaped_remove"
printf '%s\n' "must stay put" > "$escaped_remove/sentinel"
if run_clean $AOS_SELF_PKG/bin/apm registry remove ../escaped-remove --force \
  > "$work/apm-remove-invalid-registry-name.out" 2>&1; then
  cat "$work/apm-remove-invalid-registry-name.out"
  exit 1
fi
grep -q "invalid registry name" \
  "$work/apm-remove-invalid-registry-name.out"
test -f "$escaped_remove/sentinel"

invalid_trust_key="../escaped-trust:Ed25519:bWlzbWF0Y2g="
if run_clean $AOS_SELF_PKG/bin/apr trust pin ../escaped-trust "$invalid_trust_key" \
  > "$work/apr-trust-pin-invalid-registry-name.out" 2>&1; then
  cat "$work/apr-trust-pin-invalid-registry-name.out"
  exit 1
fi
grep -q "invalid registry name" \
  "$work/apr-trust-pin-invalid-registry-name.out"
test ! -e "$config/apm/escaped-trust.pub"

if run_clean $AOS_SELF_PKG/bin/apr trust list ../escaped-trust \
  > "$work/apr-trust-list-invalid-registry-name.out" 2>&1; then
  cat "$work/apr-trust-list-invalid-registry-name.out"
  exit 1
fi
grep -q "invalid registry name" \
  "$work/apr-trust-list-invalid-registry-name.out"

mkdir -p "$config/apm"
printf '%s\n' "must stay put" > "$config/apm/escaped-trust.pub"
if run_clean $AOS_SELF_PKG/bin/apr trust remove ../escaped-trust \
  > "$work/apr-trust-remove-invalid-registry-name.out" 2>&1; then
  cat "$work/apr-trust-remove-invalid-registry-name.out"
  exit 1
fi
grep -q "invalid registry name" \
  "$work/apr-trust-remove-invalid-registry-name.out"
grep -qx "must stay put" "$config/apm/escaped-trust.pub"

reg="$data/apm/registries/host-reg"
run_clean $AOS_SELF_PKG/bin/apr --json create host-reg > "$work/apr-create.json"
$AOS_JQ_PKG/bin/jq -e --arg reg "$reg" \
  '.action == "create"
    and .registry == "host-reg"
    and .path == $reg
    and .remote == null
    and .trust_key_id == null
    and .current == "stable"
    and (.head | length == 64)
    and (.branches | any(.name == "stable" and .current == true))' \
  "$work/apr-create.json" >/dev/null
test -f "$reg/registry.toml"
test -d "$reg/.git"
git -C "$reg" config user.name "Host Command Test"
git -C "$reg" config user.email "host-command@example.invalid"

git -C "$reg" log -1 --format=%an > "$work/author-name.out"
git -C "$reg" log -1 --format=%ae > "$work/author-email.out"
grep -qx "Host Command Test" "$work/author-name.out"
grep -qx "host-command@example.invalid" "$work/author-email.out"

remove_keep="$data/apm/registries/remove-keep-local"
run_clean $AOS_SELF_PKG/bin/apr create remove-keep-local \
  > "$work/apr-create-remove-keep-local.out" 2>&1
if run_clean $AOS_SELF_PKG/bin/apm registry remove remove-keep-local \
  > "$work/apm-registry-remove-keep-local-unsafe.out" 2>&1; then
  cat "$work/apm-registry-remove-keep-local-unsafe.out"
  exit 1
fi
grep -q "local authoring clone" \
  "$work/apm-registry-remove-keep-local-unsafe.out"
grep -q "no remote is configured" \
  "$work/apm-registry-remove-keep-local-unsafe.out"
test -d "$remove_keep"
run_clean $AOS_SELF_PKG/bin/apr remove remove-keep-local --keep-local \
  > "$work/apr-remove-keep-local.out" 2>&1
grep -q "Registry 'remove-keep-local' removed" \
  "$work/apr-remove-keep-local.out"
test -d "$remove_keep"
run_clean $AOS_SELF_PKG/bin/apr remove remove-keep-local --force \
  > "$work/apr-remove-keep-local-force.out" 2>&1
grep -q "Registry 'remove-keep-local' removed" \
  "$work/apr-remove-keep-local-force.out"
test ! -e "$remove_keep"

remove_dirty="$data/apm/registries/remove-dirty"
run_clean $AOS_SELF_PKG/bin/apr create remove-dirty \
  > "$work/apr-create-remove-dirty.out" 2>&1
printf '%s\n' "local maintainer notes" \
  > "$remove_dirty/maintainer-notes.txt"
if run_clean $AOS_SELF_PKG/bin/apm registry remove remove-dirty \
  > "$work/apm-registry-remove-dirty.out" 2>&1; then
  cat "$work/apm-registry-remove-dirty.out"
  exit 1
fi
grep -q "local authoring clone" "$work/apm-registry-remove-dirty.out"
grep -q "uncommitted changes" "$work/apm-registry-remove-dirty.out"
test -f "$remove_dirty/maintainer-notes.txt"
run_clean $AOS_SELF_PKG/bin/apr --json remove remove-dirty --force \
  > "$work/apr-remove-dirty-force.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg local_path "$remove_dirty" \
  '.action == "registry_remove"
    and .status == "removed"
    and .registry == "remove-dirty"
    and .name == "remove-dirty"
    and .keep_local == false
    and .force == true
    and .config_removed == false
    and .local == $local_path
    and .local_removed == true
    and .cache_removed == false
    and .trusted_keys_removed == false
    and .orphan_command == "apm orphans"' \
  "$work/apr-remove-dirty-force.json" >/dev/null
test ! -e "$remove_dirty"

remove_unpushed_origin="$work/remove-unpushed-origin.git"
git init --bare --object-format=sha256 "$remove_unpushed_origin" \
  > "$work/git-init-remove-unpushed-origin.out" 2>&1
remove_unpushed="$data/apm/registries/remove-unpushed"
run_clean $AOS_SELF_PKG/bin/apr create remove-unpushed \
  --remote "$remove_unpushed_origin" \
  > "$work/apr-create-remove-unpushed.out" 2>&1
git -C "$remove_unpushed" remote get-url origin \
  > "$work/git-remove-unpushed-origin.out"
grep -qx "$remove_unpushed_origin" \
  "$work/git-remove-unpushed-origin.out"
if run_clean $AOS_SELF_PKG/bin/apm registry remove remove-unpushed \
  > "$work/apm-registry-remove-unpushed.out" 2>&1; then
  cat "$work/apm-registry-remove-unpushed.out"
  exit 1
fi
grep -q "local authoring clone" "$work/apm-registry-remove-unpushed.out"
grep -q "not pushed to any remote" \
  "$work/apm-registry-remove-unpushed.out"
test -d "$remove_unpushed"
git -C "$remove_unpushed" push origin stable \
  > "$work/git-push-remove-unpushed.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr remove remove-unpushed \
  > "$work/apr-remove-unpushed-after-push.out" 2>&1
grep -q "Registry 'remove-unpushed' removed" \
  "$work/apr-remove-unpushed-after-push.out"
test ! -e "$remove_unpushed"

run_clean $AOS_SELF_PKG/bin/apr keys generate root --registry host-reg \
  > "$work/apr-keys-generate-root.out" 2>&1
host_key_root=$(grep -o 'host-reg:Ed25519:[A-Za-z0-9+/=]*' "$work/apr-keys-generate-root.out" | head -1)
host_key_root_path="$config/apm/keys/host-reg-root.key"
test -f "$host_key_root_path"

run_clean $AOS_SELF_PKG/bin/apr keys generate backup --registry host-reg \
  > "$work/apr-keys-generate-backup.out" 2>&1
host_key_backup=$(grep -o 'host-reg:Ed25519:[A-Za-z0-9+/=]*' "$work/apr-keys-generate-backup.out" | head -1)
host_key_backup_path="$config/apm/keys/host-reg-backup.key"
test -f "$host_key_backup_path"

run_clean $AOS_SELF_PKG/bin/apr keys generate canary --registry host-reg \
  > "$work/apr-keys-generate-canary.out" 2>&1
host_key_canary=$(grep -o 'host-reg:Ed25519:[A-Za-z0-9+/=]*' "$work/apr-keys-generate-canary.out" | head -1)
host_key_foreign="other-reg:Ed25519:bWlzbWF0Y2g="
trust_file="$config/apm/trusted-keys.d/host-reg.pub"

run_clean $AOS_SELF_PKG/bin/apr keys list --registry host-reg \
  > "$work/apr-keys-list-empty.out" 2>&1
grep -q "Registry 'host-reg' has no keys in keys.toml" \
  "$work/apr-keys-list-empty.out"
run_clean $AOS_SELF_PKG/bin/apr --json keys list --registry host-reg \
  > "$work/apr-keys-list-empty.json"
$AOS_JQ_PKG/bin/jq -e \
  '.registry == "host-reg" and .active == [] and .revoked == []' \
  "$work/apr-keys-list-empty.json" >/dev/null
assert_no_profile

run_clean $AOS_SELF_PKG/bin/apr keys add root "$host_key_root" \
  --registry host-reg \
  --no-commit > "$work/apr-keys-add-root-no-commit.out" 2>&1
grep -q "Added active signing key 'root'" \
  "$work/apr-keys-add-root-no-commit.out"
grep -q 'id = "root"' "$reg/keys.toml"
grep -q "$host_key_root" "$reg/keys.toml"
run_clean $AOS_SELF_PKG/bin/apr status --registry host-reg \
  > "$work/apr-status-keys-no-commit.out" 2>&1
grep -q "keys.toml" "$work/apr-status-keys-no-commit.out"
run_clean $AOS_SELF_PKG/bin/apr --json status --registry host-reg \
  > "$work/apr-status-keys-no-commit.json"
$AOS_JQ_PKG/bin/jq -e \
  '.clean == false
    and (.entries | any(.status == " M" and .path == "keys.toml"))' \
  "$work/apr-status-keys-no-commit.json" >/dev/null
if git -C "$reg" log --oneline --grep "registry: add signing key root" \
  | grep -q .; then
  cat "$work/apr-status-keys-no-commit.out"
  exit 1
fi
git -C "$reg" add keys.toml
git -C "$reg" commit -m "registry: add host root signing key" \
  > "$work/git-commit-host-root-key.out" 2>&1

if run_clean $AOS_SELF_PKG/bin/apr keys add duplicate "$host_key_root" \
  --key "$host_key_root_path" \
  --registry host-reg > "$work/apr-keys-add-duplicate.out" 2>&1; then
  cat "$work/apr-keys-add-duplicate.out"
  exit 1
fi
grep -q "signing key already exists" "$work/apr-keys-add-duplicate.out"

if run_clean $AOS_SELF_PKG/bin/apr keys add foreign "$host_key_foreign" \
  --key "$host_key_root_path" \
  --registry host-reg > "$work/apr-keys-add-foreign.out" 2>&1; then
  cat "$work/apr-keys-add-foreign.out"
  exit 1
fi
grep -q "belongs to registry 'other-reg', expected 'host-reg'" \
  "$work/apr-keys-add-foreign.out"

run_clean $AOS_SELF_PKG/bin/apr keys add backup "$host_key_backup" \
  --key "$host_key_root_path" \
  --registry host-reg > "$work/apr-keys-add-backup.out" 2>&1
grep -q "Added active signing key 'backup'" \
  "$work/apr-keys-add-backup.out"
run_clean $AOS_SELF_PKG/bin/apr keys retire root \
  --key "$host_key_backup_path" \
  --registry host-reg \
  --reason "host rotation" > "$work/apr-keys-retire-root.out" 2>&1
grep -q "Retired signing key 'root'.*vouched by 'backup'" \
  "$work/apr-keys-retire-root.out"
run_clean $AOS_SELF_PKG/bin/apr keys list --registry host-reg \
  > "$work/apr-keys-list-rotated.out" 2>&1
grep -q "backup:" "$work/apr-keys-list-rotated.out"
grep -q "root: host rotation" "$work/apr-keys-list-rotated.out"
run_clean $AOS_SELF_PKG/bin/apr --json keys list --registry host-reg \
  > "$work/apr-keys-list-rotated.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg backup "$host_key_backup" \
  '.registry == "host-reg"
    and (.active | any(.id == "backup" and .key == $backup))
    and (.revoked | any(.id == "root" and .reason == "host rotation"))' \
  "$work/apr-keys-list-rotated.json" >/dev/null
git -C "$reg" log --oneline > "$work/apr-keys-log.out"
grep -q "registry: add signing key backup" "$work/apr-keys-log.out"
grep -q "registry: retire signing key root" "$work/apr-keys-log.out"
assert_no_profile

run_clean $AOS_SELF_PKG/bin/apr trust list host-reg \
  > "$work/apr-trust-list-empty.out" 2>&1
grep -q "host-reg: no pinned keys" "$work/apr-trust-list-empty.out"
run_clean $AOS_SELF_PKG/bin/apr --json trust list host-reg \
  > "$work/apr-trust-list-empty.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1 and .[0].registry == "host-reg" and .[0].keys == []' \
  "$work/apr-trust-list-empty.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json trust pin host-reg "$host_key_root" \
  > "$work/apr-trust-pin-root.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg key "$host_key_root" \
  '.action == "trust_pin"
    and .status == "pinned"
    and .registry == "host-reg"
    and .replace == false
    and .key == $key
    and .algorithm == "Ed25519"
    and .source == "Tofu"
    and (.fingerprint | length > 0)' \
  "$work/apr-trust-pin-root.json" >/dev/null
test -f "$trust_file"
grep -q "$host_key_root" "$trust_file"
run_clean $AOS_SELF_PKG/bin/apr --json trust pin host-reg "$host_key_backup" \
  > "$work/apr-trust-pin-backup.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg key "$host_key_backup" \
  '.action == "trust_pin"
    and .status == "pinned"
    and .registry == "host-reg"
    and .replace == false
    and .key == $key
    and .algorithm == "Ed25519"
    and .source == "Tofu"
    and (.fingerprint | length > 0)' \
  "$work/apr-trust-pin-backup.json" >/dev/null
test "$(wc -l < "$trust_file")" = "2"
run_clean $AOS_SELF_PKG/bin/apr trust list host-reg \
  > "$work/apr-trust-list-pinned.out" 2>&1
grep -q "host-reg: Ed25519" "$work/apr-trust-list-pinned.out"
run_clean $AOS_SELF_PKG/bin/apr --json trust list host-reg \
  > "$work/apr-trust-list-pinned.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].registry == "host-reg"
    and (.[0].keys | length == 2)
    and (.[0].keys | all(.algorithm == "Ed25519" and .source == "Tofu"))' \
  "$work/apr-trust-list-pinned.json" >/dev/null
if run_clean $AOS_SELF_PKG/bin/apr trust pin host-reg "$host_key_foreign" \
  > "$work/apr-trust-pin-foreign.out" 2>&1; then
  cat "$work/apr-trust-pin-foreign.out"
  exit 1
fi
grep -q "belongs to registry 'other-reg', expected 'host-reg'" \
  "$work/apr-trust-pin-foreign.out"
run_clean $AOS_SELF_PKG/bin/apr --json trust pin host-reg "$host_key_canary" --replace \
  > "$work/apr-trust-replace.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg key "$host_key_canary" \
  '.action == "trust_pin"
    and .status == "replaced"
    and .registry == "host-reg"
    and .replace == true
    and .key == $key
    and .algorithm == "Ed25519"
    and .source == "Tofu"
    and (.fingerprint | length > 0)' \
  "$work/apr-trust-replace.json" >/dev/null
test "$(wc -l < "$trust_file")" = "1"
grep -q "$host_key_canary" "$trust_file"
run_clean $AOS_SELF_PKG/bin/apr --json trust remove host-reg \
  > "$work/apr-trust-remove.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "trust_remove"
    and .status == "removed"
    and .registry == "host-reg"
    and .removed == true' \
  "$work/apr-trust-remove.json" >/dev/null
test ! -e "$trust_file"
run_clean $AOS_SELF_PKG/bin/apr --json trust remove host-reg \
  > "$work/apr-trust-remove-repeat.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "trust_remove"
    and .status == "current"
    and .registry == "host-reg"
    and .removed == false' \
  "$work/apr-trust-remove-repeat.json" >/dev/null
assert_no_profile

run_clean $AOS_SELF_PKG/bin/apr status --registry host-reg > "$work/apr-status.out" 2>&1
if grep -q '[^[:space:]]' "$work/apr-status.out"; then
  cat "$work/apr-status.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apr --json status --registry host-reg \
  > "$work/apr-status-clean.json"
$AOS_JQ_PKG/bin/jq -e \
  '.clean == true and .entries == []' \
  "$work/apr-status-clean.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json packages --registry host-reg > "$work/apr-packages-empty.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' "$work/apr-packages-empty.json" >/dev/null
mkdir -p "$reg/packages/e"
cat > "$reg/packages/e/escaped-package.toml" << 'EOF'
[package]
name = "../escaped-package"
description = "Invalid hand-written package metadata"
license = "MIT"
maintainer = "host@example.invalid"
EOF
if run_clean $AOS_SELF_PKG/bin/apr packages --registry host-reg \
  > "$work/apr-packages-invalid-package-name.out" 2>&1; then
  cat "$work/apr-packages-invalid-package-name.out"
  exit 1
fi
grep -q "invalid package name" \
  "$work/apr-packages-invalid-package-name.out"
$AOS_COREUTILS_PKG/bin/rm -f "$reg/packages/e/escaped-package.toml"
invalid_package="../../escaped-package"
printf '%s\n' "must stay put" > "$reg/escaped-package.toml"
if run_clean $AOS_SELF_PKG/bin/apr show "$invalid_package" \
  --registry host-reg > "$work/apr-show-invalid-package-name.out" 2>&1; then
  cat "$work/apr-show-invalid-package-name.out"
  exit 1
fi
grep -q "invalid package name" \
  "$work/apr-show-invalid-package-name.out"
if run_clean $AOS_SELF_PKG/bin/apr log --package "$invalid_package" \
  --registry host-reg > "$work/apr-log-invalid-package-name.out" 2>&1; then
  cat "$work/apr-log-invalid-package-name.out"
  exit 1
fi
grep -q "invalid package name" \
  "$work/apr-log-invalid-package-name.out"
if run_clean $AOS_SELF_PKG/bin/apr unpublish "$invalid_package" \
  --registry host-reg \
  --no-commit > "$work/apr-unpublish-invalid-package-name.out" 2>&1; then
  cat "$work/apr-unpublish-invalid-package-name.out"
  exit 1
fi
grep -q "invalid package name" \
  "$work/apr-unpublish-invalid-package-name.out"
grep -qx "must stay put" "$reg/escaped-package.toml"
pkg_hash="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
mkdir -p "$reg/packages/h" "$reg/store/$(printf %.2s "$pkg_hash")"
printf '%s\n' \
  '[package]' \
  'name = "hostpkg"' \
  'description = "Host-authored package metadata"' \
  'homepage = "https://example.invalid/hostpkg"' \
  'license = "MIT"' \
  'maintainer = "host@example.invalid"' \
  "" \
  '[[versions]]' \
  'version = "1.0.0"' \
  "" \
  '[versions.platforms.x86_64-linux]' \
  "store_path = \"/nix/store/$pkg_hash-hostpkg-1.0.0\"" \
  'nar_hash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="' \
  'nar_size = 1234' \
  'closure_size = 1234' \
  'source_drv = ""' \
  'source_nar_hash = ""' \
  'references = []' \
  > "$reg/packages/h/hostpkg.toml"
printf 'nar:sha256:0000000000000000000000000000000000000000000000000000:1234\n' > "$reg/store/$(printf %.2s "$pkg_hash")/$pkg_hash"
printf '%s\n' \
  "" \
  '[caches]' \
  "endpoint = \"http://127.0.0.1:$cache_port/cache\"" \
  >> "$reg/registry.toml"

run_clean $AOS_SELF_PKG/bin/apr status --registry host-reg > "$work/apr-status-dirty.out" 2>&1
grep -q "registry.toml" "$work/apr-status-dirty.out"
grep -q "packages/h/hostpkg.toml" "$work/apr-status-dirty.out"
grep -q "store/$(printf %.2s "$pkg_hash")/$pkg_hash" "$work/apr-status-dirty.out"
run_clean $AOS_SELF_PKG/bin/apr --json status --registry host-reg \
  > "$work/apr-status-dirty.json"
$AOS_JQ_PKG/bin/jq -e --arg closure "store/$(printf %.2s "$pkg_hash")/$pkg_hash" \
  '.clean == false
    and (.entries | any(.path == "registry.toml"))
    and (.entries | any(.path == "packages/h/hostpkg.toml"))
    and (.entries | any(.path == $closure))' \
  "$work/apr-status-dirty.json" >/dev/null

run_clean $AOS_SELF_PKG/bin/apr diff --registry host-reg --stat > "$work/apr-diff-stat.out" 2>&1
grep -q "registry.toml" "$work/apr-diff-stat.out"
run_clean $AOS_SELF_PKG/bin/apr --json diff --registry host-reg --stat \
  > "$work/apr-diff-stat.json"
$AOS_JQ_PKG/bin/jq -e \
  '.remote == false
    and .stat == true
    and .clean == false
    and (.changed_files | any(.status == "M" and .path == "registry.toml"))
    and (.output | contains("registry.toml"))' \
  "$work/apr-diff-stat.json" >/dev/null

git -C "$reg" add -A
git -C "$reg" commit -m "release: hostpkg 1.0.0" > "$work/git-commit-package.out" 2>&1

run_clean $AOS_SELF_PKG/bin/apr --json branch create release/host-json-feature --registry host-reg \
  > "$work/apr-branch-create-json.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "create"
    and .branch == "release/host-json-feature"
    and .current == "stable"
    and (.branches | any(.name == "release/host-json-feature" and .current == false))
    and (.branches | any(.name == "stable" and .current == true))' \
  "$work/apr-branch-create-json.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json branch delete release/host-json-feature --registry host-reg \
  > "$work/apr-branch-delete-json.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "delete"
    and .branch == "release/host-json-feature"
    and .current == "stable"
    and (.branches | all(.name != "release/host-json-feature"))
    and (.branches | any(.name == "stable" and .current == true))' \
  "$work/apr-branch-delete-json.json" >/dev/null

if run_clean $AOS_SELF_PKG/bin/apr branch create --registry host-reg -- -bad-branch \
  > "$work/apr-branch-create-invalid-option.out" 2>&1; then
  cat "$work/apr-branch-create-invalid-option.out"
  exit 1
fi
grep -q "invalid branch name" "$work/apr-branch-create-invalid-option.out"
if git -C "$reg" show-ref --verify --quiet refs/heads/-bad-branch; then
  exit 1
fi
if run_clean $AOS_SELF_PKG/bin/apr branch switch 'feature@{1}' --registry host-reg \
  > "$work/apr-branch-switch-invalid-refexpr.out" 2>&1; then
  cat "$work/apr-branch-switch-invalid-refexpr.out"
  exit 1
fi
grep -q "invalid branch name" "$work/apr-branch-switch-invalid-refexpr.out"
if run_clean $AOS_SELF_PKG/bin/apr branch delete feature//bad --registry host-reg \
  > "$work/apr-branch-delete-invalid-path.out" 2>&1; then
  cat "$work/apr-branch-delete-invalid-path.out"
  exit 1
fi
grep -q "invalid branch name" "$work/apr-branch-delete-invalid-path.out"

run_clean $AOS_SELF_PKG/bin/apr branch create feature/hostpkg-metadata --registry host-reg > "$work/apr-branch-create.out" 2>&1
grep -q "Created branch 'feature/hostpkg-metadata'" "$work/apr-branch-create.out"
run_clean $AOS_SELF_PKG/bin/apr branch switch feature/hostpkg-metadata --registry host-reg > "$work/apr-branch-switch.out" 2>&1
grep -q "Switched to branch 'feature/hostpkg-metadata'" "$work/apr-branch-switch.out"
run_clean $AOS_SELF_PKG/bin/apr --json branch list --registry host-reg \
  > "$work/apr-branch-list-feature-current.json"
$AOS_JQ_PKG/bin/jq -e \
  '.branches
    | (any(.name == "feature/hostpkg-metadata" and .current == true)
      and any(.name == "stable" and .current == false))' \
  "$work/apr-branch-list-feature-current.json" >/dev/null
printf '%s\n' \
  '[package]' \
  'name = "hostpkg"' \
  'description = "Host-authored package metadata from feature branch"' \
  'homepage = "https://example.invalid/hostpkg"' \
  'license = "MIT"' \
  'maintainer = "host@example.invalid"' \
  "" \
  '[[versions]]' \
  'version = "1.0.0"' \
  "" \
  '[versions.platforms.x86_64-linux]' \
  "store_path = \"/nix/store/$pkg_hash-hostpkg-1.0.0\"" \
  'nar_hash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="' \
  'nar_size = 1234' \
  'closure_size = 1234' \
  'source_drv = ""' \
  'source_nar_hash = ""' \
  'references = []' \
  > "$reg/packages/h/hostpkg.toml"
git -C "$reg" add packages/h/hostpkg.toml
git -C "$reg" commit -m "release: hostpkg 1.0.0 feature metadata" \
  > "$work/git-commit-host-feature.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr branch switch stable --registry host-reg > "$work/apr-branch-switch-stable.out" 2>&1
grep -q "Switched to branch 'stable'" "$work/apr-branch-switch-stable.out"
run_clean $AOS_SELF_PKG/bin/apr branch list --registry host-reg > "$work/apr-branch-list.out" 2>&1
grep -q "feature/hostpkg-metadata" "$work/apr-branch-list.out"
run_clean $AOS_SELF_PKG/bin/apr --json branch list --registry host-reg \
  > "$work/apr-branch-list-stable-current.json"
$AOS_JQ_PKG/bin/jq -e \
  '.branches
    | (any(.name == "stable" and .current == true)
      and any(.name == "feature/hostpkg-metadata" and .current == false))' \
  "$work/apr-branch-list-stable-current.json" >/dev/null
if run_clean $AOS_SELF_PKG/bin/apr merge feature..bad --registry host-reg \
  > "$work/apr-merge-invalid-branch-name.out" 2>&1; then
  cat "$work/apr-merge-invalid-branch-name.out"
  exit 1
fi
grep -q "invalid branch name" \
  "$work/apr-merge-invalid-branch-name.out"
run_clean $AOS_SELF_PKG/bin/apr --json merge feature/hostpkg-metadata --registry host-reg \
  > "$work/apr-merge-feature.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "merge"
    and .branch == "feature/hostpkg-metadata"
    and .no_ff == false
    and .squash == false
    and .current == "stable"
    and (.head | length == 64)
    and (.output | contains("Fast-forward"))
    and (.branches | any(.name == "stable" and .current == true))' \
  "$work/apr-merge-feature.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr branch delete feature/hostpkg-metadata --registry host-reg > "$work/apr-branch-delete-feature.out" 2>&1
grep -q "Deleted branch 'feature/hostpkg-metadata'" "$work/apr-branch-delete-feature.out"
run_clean $AOS_SELF_PKG/bin/apr branch list --registry host-reg > "$work/apr-branch-list-after-delete.out" 2>&1
if grep -q "feature/hostpkg-metadata" "$work/apr-branch-list-after-delete.out"; then
  cat "$work/apr-branch-list-after-delete.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apr --json branch list --registry host-reg \
  > "$work/apr-branch-list-after-delete.json"
$AOS_JQ_PKG/bin/jq -e \
  '.branches
    | (any(.name == "stable" and .current == true)
      and all(.name != "feature/hostpkg-metadata"))' \
  "$work/apr-branch-list-after-delete.json" >/dev/null

run_clean $AOS_SELF_PKG/bin/apr packages --registry host-reg > "$work/apr-packages.out" 2>&1
grep -q "hostpkg 1.0.0" "$work/apr-packages.out"
run_clean $AOS_SELF_PKG/bin/apr --json packages --registry host-reg > "$work/apr-packages.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1 and .[0].name == "hostpkg" and .[0].version == "1.0.0"' \
  "$work/apr-packages.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr show hostpkg --registry host-reg > "$work/apr-show.out" 2>&1
grep -q "Host-authored package metadata" "$work/apr-show.out"
run_clean $AOS_SELF_PKG/bin/apr --json show hostpkg --registry host-reg > "$work/apr-show.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package.name == "hostpkg"
    and .package.description == "Host-authored package metadata from feature branch"
    and .versions[0].version == "1.0.0"
    and .versions[0].platforms."x86_64-linux".store_path == "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hostpkg-1.0.0"' \
  "$work/apr-show.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr show hostpkg --registry host-reg --raw > "$work/apr-show-raw.out" 2>&1
grep -q "store_path = \"/nix/store/$pkg_hash-hostpkg-1.0.0\"" "$work/apr-show-raw.out"
run_clean $AOS_SELF_PKG/bin/apr verify --registry host-reg > "$work/apr-verify.out" 2>&1
grep -q "Verified 1 package(s), 1 closure root(s), no errors" "$work/apr-verify.out"
run_clean $AOS_SELF_PKG/bin/apr --json verify --registry host-reg \
  > "$work/apr-verify.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "verify"
    and .status == "ok"
    and .registry == "host-reg"
    and .package == null
    and .fix == false
    and .checked == 1
    and .roots == 1
    and .repaired == 0
    and .errors == 0' \
  "$work/apr-verify.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr log --registry host-reg --package hostpkg -n 1 > "$work/apr-log-package.out" 2>&1
grep -q "release: hostpkg 1.0.0" "$work/apr-log-package.out"
run_clean $AOS_SELF_PKG/bin/apr --json log --registry host-reg --package hostpkg -n 1 \
  > "$work/apr-log-package.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package == "hostpkg"
    and .limit == 1
    and (.commits | length == 1)
    and (.commits[0].subject | contains("release: hostpkg 1.0.0"))
    and (.commits[0].hash | length == 64)
    and (.commits[0].timestamp > 0)' \
  "$work/apr-log-package.json" >/dev/null

git init --bare --object-format=sha256 "$work/host-origin.git" > "$work/git-init-origin.out" 2>&1
git -C "$reg" remote add origin "$work/host-origin.git"
if run_clean $AOS_SELF_PKG/bin/apr push --registry host-reg --branch feature..bad \
  > "$work/apr-push-invalid-branch-name.out" 2>&1; then
  cat "$work/apr-push-invalid-branch-name.out"
  exit 1
fi
grep -q "invalid branch name" \
  "$work/apr-push-invalid-branch-name.out"
run_clean $AOS_SELF_PKG/bin/apr push --registry host-reg --branch stable --set-upstream > "$work/apr-push.out" 2>&1
grep -q "Pushed." "$work/apr-push.out"
run_clean $AOS_SELF_PKG/bin/apr --json push --registry host-reg --branch stable \
  > "$work/apr-push-json.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "push"
    and .branch == "stable"
    and .set_upstream == false
    and .force == false
    and .current == "stable"
    and (.head | length == 64)
    and (.branches | any(.name == "origin/stable" and .remote == true))' \
  "$work/apr-push-json.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json pull --registry host-reg \
  > "$work/apr-pull-json.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "pull"
    and .rebase == false
    and .current == "stable"
    and (.head | length == 64)
    and (.output as $out
      | (($out | contains("Already up to date"))
        or ($out | contains("Already up-to-date"))))' \
  "$work/apr-pull-json.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr diff --registry host-reg --remote --stat > "$work/apr-diff-remote.out" 2>&1
grep -q "No pending changes" "$work/apr-diff-remote.out"
run_clean $AOS_SELF_PKG/bin/apr --json diff --registry host-reg --remote --stat \
  > "$work/apr-diff-remote.json"
$AOS_JQ_PKG/bin/jq -e \
  '.remote == true
    and .stat == true
    and .clean == true
    and .changed_files == []
    and (.base | length > 0)' \
  "$work/apr-diff-remote.json" >/dev/null

system_registry_config="$aos_root/var/lib/apm/config/registries.d/host-reg-system.toml"
user_shadow_config="$config/apm/registries.d/host-reg-system.toml"
system_registry_cache="$aos_root/var/lib/apm/remote/host-reg-system"
system_registry_clone="$aos_root/var/lib/apm/registries/host-reg-system"
run_clean $AOS_SELF_PKG/bin/apm --json registry --system add \
  --no-verify "file://$work/host-origin.git" \
  --name host-reg-system \
  --branch stable \
  --priority 777 > "$work/apm-system-registry-add.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg config_path "$system_registry_config" \
  '.action == "registry_add"
    and .status == "added"
    and .registry == "host-reg-system"
    and .priority == 777
    and .tracking == "branch:stable"
    and .clone == true
    and .synced == true
    and .verification_disabled == true
    and .config == $config_path
    and .packages == 1
    and (.last_commit | length == 64)' \
  "$work/apm-system-registry-add.json" >/dev/null
grep -q 'last_commit = ' "$system_registry_config"
test -d "$system_registry_cache/packages"
test -d "$system_registry_clone"
test ! -e "$user_shadow_config"
test ! -e "$data/apm/remote/host-reg-system"
run_clean $AOS_SELF_PKG/bin/apm --json registry --system list \
  > "$work/apm-system-registry-list.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "host-reg-system"
    and .[0].priority == 777
    and .[0].enabled == true
    and .[0].packages == 1
    and .[0].tracking == "branch:stable"' \
  "$work/apm-system-registry-list.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm --json registry --system disable host-reg-system \
  > "$work/apm-system-registry-disable.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg config_path "$system_registry_config" \
  '.action == "registry_disable"
    and .status == "disabled"
    and .registry == "host-reg-system"
    and .enabled == false
    and .previous_enabled == true
    and .changed == true
    and .config == $config_path' \
  "$work/apm-system-registry-disable.json" >/dev/null
grep -q 'enabled = false' "$system_registry_config"
if run_clean $AOS_SELF_PKG/bin/apm update --registry host-reg-system \
  > "$work/apm-system-registry-update-disabled.out" 2>&1; then
  cat "$work/apm-system-registry-update-disabled.out"
  exit 1
fi
grep -q "registry 'host-reg-system' is not enabled" \
  "$work/apm-system-registry-update-disabled.out"
run_clean $AOS_SELF_PKG/bin/apm --json registry --system enable host-reg-system \
  > "$work/apm-system-registry-enable.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg config_path "$system_registry_config" \
  '.action == "registry_enable"
    and .status == "enabled"
    and .registry == "host-reg-system"
    and .enabled == true
    and .previous_enabled == false
    and .changed == true
    and .config == $config_path' \
  "$work/apm-system-registry-enable.json" >/dev/null
grep -q 'enabled = true' "$system_registry_config"
run_clean $AOS_SELF_PKG/bin/apm --json registry --system remove host-reg-system \
  > "$work/apm-system-registry-remove.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg config_path "$system_registry_config" \
  --arg local_path "$system_registry_clone" \
  '.action == "registry_remove"
    and .status == "removed"
    and .registry == "host-reg-system"
    and .keep_local == false
    and .config == $config_path
    and .config_removed == true
    and .local == $local_path
    and .local_removed == true
    and .cache_removed == true' \
  "$work/apm-system-registry-remove.json" >/dev/null
test ! -e "$system_registry_config"
test ! -e "$system_registry_cache"
test ! -e "$system_registry_clone"
test ! -e "$user_shadow_config"
$AOS_COREUTILS_PKG/bin/rmdir "$aos_root/var/lib/apm/config/registries.d"
assert_no_profile

run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify "file://$reg" --name host-reg-client > "$work/apm-registry-add.out" 2>&1
grep -q "Registry 'host-reg-client' added" "$work/apm-registry-add.out"
run_clean $AOS_SELF_PKG/bin/apm registry list > "$work/apm-registry-list.out" 2>&1
grep -q "host-reg-client" "$work/apm-registry-list.out"
run_clean $AOS_SELF_PKG/bin/apm --json registry list > "$work/apm-registry-list.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "host-reg-client"
    and .[0].enabled == true
    and .[0].status == "enabled"
    and .[0].packages == 1' \
  "$work/apm-registry-list.json" >/dev/null
assert_no_profile
run_clean $AOS_SELF_PKG/bin/apm search hostpkg --registry host-reg-client > "$work/apm-search.out" 2>&1
grep -q "hostpkg/host-reg-client 1.0.0" "$work/apm-search.out"
run_clean $AOS_SELF_PKG/bin/apm --json search hostpkg --registry host-reg-client > "$work/apm-search.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1 and .[0].name == "hostpkg" and .[0].registry == "host-reg-client" and .[0].version == "1.0.0"' \
  "$work/apm-search.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm search hostpkg --installed > "$work/apm-search-installed.out" 2>&1
if grep -q "hostpkg" "$work/apm-search-installed.out"; then
  cat "$work/apm-search-installed.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apm show hostpkg --registry host-reg-client > "$work/apm-show.out" 2>&1
grep -q "Host-authored package metadata" "$work/apm-show.out"
run_clean $AOS_SELF_PKG/bin/apm --json show hostpkg --registry host-reg-client > "$work/apm-show.json"
$AOS_JQ_PKG/bin/jq -e \
  '.name == "hostpkg" and .registry == "host-reg-client" and .installed == false and .store_path == "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hostpkg-1.0.0"' \
  "$work/apm-show.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm list --registry host-reg-client > "$work/apm-list.out" 2>&1
grep -q "hostpkg/host-reg-client 1.0.0" "$work/apm-list.out"
run_clean $AOS_SELF_PKG/bin/apm --json list --registry host-reg-client > "$work/apm-list.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1 and .[0].name == "hostpkg" and .[0].status == ""' \
  "$work/apm-list.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apm policy hostpkg > "$work/apm-policy.out" 2>&1
grep -q "Candidate: 1.0.0" "$work/apm-policy.out"
run_clean $AOS_SELF_PKG/bin/apm --json policy hostpkg > "$work/apm-policy.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package == "hostpkg"
    and .installed == null
    and .candidate == "1.0.0"
    and (.versions | length == 1)
    and .versions[0].registry == "host-reg-client"' \
  "$work/apm-policy.json" >/dev/null
assert_no_profile
run_clean $AOS_SELF_PKG/bin/apm --json depends hostpkg > "$work/apm-depends.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package == "hostpkg"
    and .installed == false
    and .registry == "host-reg-client"
    and .tree.name == "hostpkg"
    and .tree.children == []' \
  "$work/apm-depends.json" >/dev/null
assert_no_profile
run_clean $AOS_SELF_PKG/bin/apm --json rdepends hostpkg > "$work/apm-rdepends.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package == "hostpkg"
    and .target_versions == "1.0.0"
    and .dependents == []' \
  "$work/apm-rdepends.json" >/dev/null
assert_no_profile
run_clean $AOS_SELF_PKG/bin/apm held > "$work/apm-held.out" 2>&1
grep -q "No packages are held" "$work/apm-held.out"
assert_no_profile
run_clean $AOS_SELF_PKG/bin/apm --json held > "$work/apm-held.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' "$work/apm-held.json" >/dev/null
assert_no_profile
if run_clean $AOS_SELF_PKG/bin/apm hold hostpkg > "$work/apm-hold-missing.out" 2>&1; then
  cat "$work/apm-hold-missing.out"
  exit 1
fi
grep -q "package not found: hostpkg" "$work/apm-hold-missing.out"
assert_no_profile
if run_clean $AOS_SELF_PKG/bin/apm unhold hostpkg > "$work/apm-unhold-missing.out" 2>&1; then
  cat "$work/apm-unhold-missing.out"
  exit 1
fi
grep -q "package not found: hostpkg" "$work/apm-unhold-missing.out"
assert_no_profile
run_clean $AOS_SELF_PKG/bin/apm upgrade --yes > "$work/apm-upgrade-empty.out" 2>&1
grep -q "All packages are up to date" "$work/apm-upgrade-empty.out"
assert_no_profile
run_clean $AOS_SELF_PKG/bin/apm --json clean --generations --keep 1 \
  > "$work/apm-clean-generations-empty.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "clean"
    and .mode == "generations"
    and .status == "current"
    and .keep == 1
    and .current_generation == null
    and .generations_before == []
    and .generations_after == []
    and .removed_generations == []
    and .removed == 0' \
  "$work/apm-clean-generations-empty.json" >/dev/null
assert_no_profile
if run_clean $AOS_SELF_PKG/bin/apm remove hostpkg --yes > "$work/apm-remove-missing.out" 2>&1; then
  cat "$work/apm-remove-missing.out"
  exit 1
fi
grep -q "nothing installed" "$work/apm-remove-missing.out"
assert_no_profile
if run_clean $AOS_SELF_PKG/bin/apm autoremove --yes > "$work/apm-autoremove-empty.out" 2>&1; then
  cat "$work/apm-autoremove-empty.out"
  exit 1
fi
grep -q "nothing installed" "$work/apm-autoremove-empty.out"
assert_no_profile
if run_clean $AOS_SELF_PKG/bin/apm rollback > "$work/apm-rollback-empty.out" 2>&1; then
  cat "$work/apm-rollback-empty.out"
  exit 1
fi
grep -q "no active generation" "$work/apm-rollback-empty.out"
assert_no_profile
run_clean $AOS_SELF_PKG/bin/apm rollback --list > "$work/apm-rollback-list.out" 2>&1
grep -q "No profile generations" "$work/apm-rollback-list.out"
assert_no_profile
run_clean $AOS_SELF_PKG/bin/apm --json rollback --list > "$work/apm-rollback-list.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' "$work/apm-rollback-list.json" >/dev/null
assert_no_profile
if run_clean $AOS_SELF_PKG/bin/apm files hostpkg > "$work/apm-files.out" 2>&1; then
  cat "$work/apm-files.out"
  exit 1
fi
grep -q "package not installed: hostpkg" "$work/apm-files.out"
assert_no_profile
run_clean $AOS_SELF_PKG/bin/apm orphans > "$work/apm-orphans.out" 2>&1
grep -q "No orphaned packages" "$work/apm-orphans.out"
assert_no_profile
run_clean $AOS_SELF_PKG/bin/apm --json orphans > "$work/apm-orphans.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' "$work/apm-orphans.json" >/dev/null
assert_no_profile
run_clean $AOS_SELF_PKG/bin/apm registry remove host-reg-client --keep-local > "$work/apm-registry-remove.out" 2>&1
grep -q "Registry 'host-reg-client' removed" "$work/apm-registry-remove.out"
test -d "$data/apm/registries/host-reg-client"

