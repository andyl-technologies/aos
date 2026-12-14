# Phase 3 of the APM command-surface VM workflow: upgradeface full-upgrade,
# sourceful v2 upgrade and source root replacement, clean, and gc help.
# Embedded by tests/vm/apm/packages/command-surface.nix after _install-and-query.bash.

echo "==> Maintainer: publish command-surface upgrade candidate"
export HOME=/tmp
export USER=root
APM_CONFIG="$HOME/.config/apm"
publish_upgradeface 2.0.0 "$UPGRADE_V2_STORE" v2
assert_file_contains "$REG_DIR/packages/u/upgradeface.toml" \
  "$UPGRADE_V2_HASH" "published upgradeface v2 metadata records store hash"
generate_surface_cache upgrade
assert_file_exists "/tmp/surface-cache/$UPGRADE_V2_HASH.narinfo" \
  "static cache has upgradeface v2 narinfo"
commit_surface_registry "release: command surface upgradeface 2.0.0"
git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

echo "==> Consumer: query and apply real command-surface upgrade"
export HOME=/tmp/surface-consumer
export USER=surfaceuser
APM_CONFIG="$HOME/.config/apm"
delete_store_path "$UPGRADE_V2_STORE" "upgradeface-v2"

$APM --json update --registry surface-reg > /tmp/surface-update.json 2>&1 || {
  cat /tmp/surface-update.json
  fail "apm update fetches command-surface upgrade"
}
"$JQ" -e \
  '.registry == "surface-reg"
    and .updated == 1
    and (.registries | length == 1)
    and .registries[0].registry == "surface-reg"
    and .registries[0].status == "updated"
    and .registries[0].packages >= 1
    and .registries[0].updated >= 1
    and .registries[0].added == 0
    and .registries[0].removed == 0
    and (.registries[0].commit | length == 64)' \
  /tmp/surface-update.json >/dev/null || {
  cat /tmp/surface-update.json
  fail "apm --json update reports command-surface upgrade sync"
}
pass "apm --json update reports command-surface upgrade sync"
run_ok list-upgradable "$APM" list --upgradable
assert_file_contains /tmp/surface-list-upgradable.out "upgradeface/surface-reg" \
  "apm list --upgradable includes upgradable package"
assert_file_contains /tmp/surface-list-upgradable.out "upgradable: 2.0.0" \
  "apm list --upgradable reports candidate"
assert_file_not_contains /tmp/surface-list-upgradable.out "surface-leaf" \
  "apm list --upgradable does not advertise automatic dependency"
run_ok list-upgradable-json "$APM" --json list --upgradable
"$JQ" -e \
  'length == 1
    and .[0].name == "upgradeface"
    and .[0].registry == "surface-reg"
    and .[0].version == "1.0.0"
    and (.[0].status | contains("installed"))
    and (.[0].status | contains("upgradable: 2.0.0"))' \
  /tmp/surface-list-upgradable-json.out >/dev/null
run_ok policy-upgrade "$APM" policy upgradeface
assert_file_contains /tmp/surface-policy-upgrade.out "Candidate: 2.0.0" \
  "apm policy reports upgrade candidate"
assert_file_contains /tmp/surface-policy-upgrade.out "Installed: 1.0.0" \
  "apm policy reports installed upgradeface version"

run_ok reinstall-dry-run "$APM" reinstall surfacepkg --dry-run
assert_file_contains /tmp/surface-reinstall-dry-run.out "packages will be reinstalled" \
  "apm reinstall dry-run resolves installed real package"
assert_file_contains /tmp/surface-reinstall-dry-run.out "Dry run -- no changes made" \
  "apm reinstall dry-run avoids profile mutation"
run_ok full-upgrade-dry-run "$APM" --json full-upgrade --dry-run
"$JQ" -e --arg store "$UPGRADE_V2_STORE" \
  '.action == "upgrade"
    and .status == "planned"
    and .requested == []
    and .exclude == []
    and .dry_run == true
    and .generation == null
    and .upgraded == 1
    and .held_back == []
    and (.upgrades | length == 1)
    and .upgrades[0].name == "upgradeface"
    and .upgrades[0].registry == "surface-reg"
    and .upgrades[0].old_version == "1.0.0"
    and .upgrades[0].new_version == "2.0.0"
    and .upgrades[0].new_store_path == $store
    and .downloads.planned == 1
    and .downloads.downloaded == 0
    and .downloads.imported == 0' \
  /tmp/surface-full-upgrade-dry-run.out >/dev/null || {
  cat /tmp/surface-full-upgrade-dry-run.out
  fail "apm --json full-upgrade dry-run reports planned upgrade"
}
"$UPGRADE_BIN" > /tmp/surface-upgradeface-before-full-upgrade.out
assert_file_contains /tmp/surface-upgradeface-before-full-upgrade.out "^upgradeface 1.0.0$" \
  "dry-run leaves upgradeface v1 active"

rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM --json full-upgrade --yes > /tmp/surface-full-upgrade.out 2>&1 || {
  cat /tmp/surface-full-upgrade.out
  fail "apm full-upgrade downloads and activates upgradeface v2"
}
"$JQ" -e --arg store "$UPGRADE_V2_STORE" \
  '.action == "upgrade"
    and .status == "upgraded"
    and .requested == []
    and .exclude == []
    and .dry_run == false
    and .generation == 5
    and .upgraded == 1
    and .held_back == []
    and (.upgrades | length == 1)
    and .upgrades[0].name == "upgradeface"
    and .upgrades[0].registry == "surface-reg"
    and .upgrades[0].old_version == "1.0.0"
    and .upgrades[0].new_version == "2.0.0"
    and .upgrades[0].new_store_path == $store
    and (.downloads.planned >= 1)
    and (.downloads.downloaded >= 1)
    and (.downloads.imported >= 1)' \
  /tmp/surface-full-upgrade.out >/dev/null || {
  cat /tmp/surface-full-upgrade.out
  fail "apm --json full-upgrade reports activated upgrade"
}
assert_store_valid "$UPGRADE_V2_STORE" "upgradeface-v2"
"$UPGRADE_BIN" > /tmp/surface-upgradeface-v2-run.out
assert_file_contains /tmp/surface-upgradeface-v2-run.out "^upgradeface 2.0.0$" \
  "full-upgraded executable runs from profile"
run_ok rollback-list-json "$APM" --json rollback --list
"$JQ" -e \
  'map(select(.current == true)) as $current
    | ($current | length == 1)
    and ($current[0].roots | map(.package.name) | index("surfacepkg"))
    and ($current[0].roots | map(.package.name) | index("upgradeface"))
    and ($current[0].roots | map(.package.name) | index("sourceful"))' \
  /tmp/surface-rollback-list-json.out >/dev/null

echo "==> Maintainer: publish newer sourceful candidate"
export HOME=/tmp
export USER=root
APM_CONFIG="$HOME/.config/apm"
publish_sourceful 2.0.0 "$SOURCE_V2_STORE" "$SOURCE_V2_SRC_STORE" v2
assert_file_contains "$REG_DIR/packages/s/sourceful.toml" \
  "$SOURCE_V2_HASH" "published sourceful v2 metadata records store hash"
assert_file_contains "$REG_DIR/packages/s/sourceful.toml" \
  "$SOURCE_V2_SRC_STORE" "published sourceful v2 metadata records distinct source path"
generate_surface_cache source-v2
assert_file_exists "/tmp/surface-cache/$SOURCE_V2_HASH.narinfo" \
  "static cache has sourceful v2 narinfo"
assert_file_exists "/tmp/surface-cache/$SOURCE_V2_SRC_HASH.narinfo" \
  "static cache has sourceful v2 source narinfo"
commit_surface_registry "release: command surface sourceful 2.0.0"
git -C "$REG_DIR" push origin "$DEFAULT_BRANCH"

echo "==> Consumer: source verification follows installed sourceful metadata"
export HOME=/tmp/surface-consumer
export USER=surfaceuser
APM_CONFIG="$HOME/.config/apm"
delete_store_path "$SOURCE_V2_STORE" "sourceful-v2"
$APM update --registry surface-reg > /tmp/surface-update-sourceful.out 2>&1 || {
  cat /tmp/surface-update-sourceful.out
  fail "apm update fetches sourceful v2 metadata"
}
cat /tmp/surface-update-sourceful.out
run_ok list-upgradable-sourceful "$APM" list --upgradable
assert_file_contains /tmp/surface-list-upgradable-sourceful.out "sourceful/surface-reg" \
  "apm list --upgradable includes sourceful v2 candidate"
assert_file_contains /tmp/surface-list-upgradable-sourceful.out "upgradable: 2.0.0" \
  "apm list --upgradable reports sourceful candidate version"
run_ok source-sourceful-installed "$APM" source sourceful
assert_file_contains /tmp/surface-source-sourceful-installed.out "$SOURCE_V1_SRC_STORE" \
  "apm source uses installed sourceful v1 source path after v2 appears"
assert_file_not_contains /tmp/surface-source-sourceful-installed.out "$SOURCE_V2_SRC_STORE" \
  "apm source does not use latest uninstalled sourceful v2 source path"
run_ok source-sourceful-show-drv-installed "$APM" source sourceful --show-drv
assert_file_contains /tmp/surface-source-sourceful-show-drv-installed.out "$SOURCE_V1_SRC_STORE" \
  "apm source --show-drv uses installed sourceful v1 source path after v2 appears"
assert_file_not_contains /tmp/surface-source-sourceful-show-drv-installed.out "$SOURCE_V2_SRC_STORE" \
  "apm source --show-drv does not use latest uninstalled sourceful v2 source path"
run_ok source-sourceful-fetch-installed "$APM" source sourceful --fetch
assert_file_contains /tmp/surface-source-sourceful-fetch-installed.out "Source realised: $SOURCE_V1_SRC_STORE" \
  "apm source --fetch realises installed sourceful v1 source path after v2 appears"
assert_file_not_contains /tmp/surface-source-sourceful-fetch-installed.out "$SOURCE_V2_SRC_STORE" \
  "apm source --fetch does not realise latest uninstalled sourceful v2 source path"
run_ok source-sourceful-verify-installed "$APM" source sourceful --verify
assert_file_contains /tmp/surface-source-sourceful-verify-installed.out "$SOURCE_V1_SRC_STORE" \
  "apm source --verify uses installed sourceful v1 source path after v2 appears"
assert_file_not_contains /tmp/surface-source-sourceful-verify-installed.out "$SOURCE_V2_SRC_STORE" \
  "apm source --verify does not use latest uninstalled sourceful v2 source path"
assert_file_contains /tmp/surface-source-sourceful-verify-installed.out "matches installed binary" \
  "apm source --verify still validates installed sourceful v1"
"$SOURCE_BIN" > /tmp/surface-sourceful-still-v1-run.out
assert_file_contains /tmp/surface-sourceful-still-v1-run.out "^sourceful 1.0.0$" \
  "sourceful remains v1 until explicitly upgraded"

echo "==> Consumer: upgrade sourceful and replace source roots"
$APM upgrade sourceful --yes > /tmp/surface-upgrade-sourceful.out 2>&1 || {
  cat /tmp/surface-upgrade-sourceful.out
  fail "apm upgrade downloads and activates sourceful v2"
}
cat /tmp/surface-upgrade-sourceful.out
assert_file_contains /tmp/surface-upgrade-sourceful.out "Downloading" \
  "sourceful upgrade downloads v2 NAR"
assert_file_contains /tmp/surface-upgrade-sourceful.out "Upgraded 1 package" \
  "sourceful upgrade creates profile generation"
assert_store_valid "$SOURCE_V2_STORE" "sourceful-v2"
"$SOURCE_BIN" > /tmp/surface-sourceful-v2-run.out
assert_file_contains /tmp/surface-sourceful-v2-run.out "^sourceful 2.0.0$" \
  "sourceful v2 executable runs after upgrade"
assert_symlink_not_exists "$PROFILE/current/src/$SOURCE_V1_SRC_HASH" \
  "sourceful upgrade removes old v1 source root from current generation"
assert_symlink_exists "$PROFILE/current/src/$SOURCE_V2_SRC_HASH" \
  "sourceful upgrade activates v2 source root"
assert_file_contains "$PROFILE/meta/$SOURCE_V2_HASH.json" \
  "$SOURCE_V2_SRC_STORE" "sourceful metadata records v2 source root"

run_ok clean "$APM" --json clean
"$JQ" -e \
  '.action == "clean"
    and .mode == "cache"
    and .status == "cleaned"
    and .files_removed >= 1
    and .freed_bytes > 0
    and (.freed | length > 0)' \
  /tmp/surface-clean.out >/dev/null || {
  cat /tmp/surface-clean.out
  fail "apm --json clean reports removed NAR cache files"
}
if find "$HOME/.cache/apm" -name '*.nar.zst' | grep -q .; then
  fail "apm clean should remove cached NAR files"
else
  pass "apm clean removed cached NAR files"
fi
run_ok clean-generations "$APM" --json clean --generations --keep 1
"$JQ" -e \
  '.action == "clean"
    and .mode == "generations"
    and .status == "cleaned"
    and .keep == 1
    and .removed >= 1
    and (.removed_generations | length >= 1)
    and .generations_after_count <= 1' \
  /tmp/surface-clean-generations.out >/dev/null || {
  cat /tmp/surface-clean-generations.out
  fail "apm --json clean --generations reports pruned command-surface generations"
}
if [ "$(generation_count)" -le 1 ]; then
  pass "apm clean --generations keeps at most one old generation"
else
  fail "apm clean --generations should prune old generations"
fi
run_ok gc-help "$APM" gc --help
assert_file_contains /tmp/surface-gc-help.out "garbage collection" \
  "apm gc command surface is present without mutating the VM store"
