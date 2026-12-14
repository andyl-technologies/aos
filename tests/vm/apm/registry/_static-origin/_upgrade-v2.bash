# Phase 3 of the static-origin closure VM workflow: v2 release upload,
# JSON dry-run and real upgrade, execution, and v2 source --verify.
# Embedded by tests/vm/apm/registry/static-origin.nix after _download-and-install.bash.

echo "==> Maintainer: release v2 with a new anonymous closure dependency"
export HOME=/tmp
export USER=root
assert_store_valid "$LEAF_V2_STORE" "closure-leaf-v2"
assert_store_valid "$ROOT_V2_STORE" "closure-root-v2"
assert_store_valid "$ROOT_V2_SOURCE_STORE" "closure-root-source-v2"
nix-store -q --references "$ROOT_V2_STORE" > /tmp/static-release-root-v2-refs.out
assert_file_contains /tmp/static-release-root-v2-refs.out "$LEAF_V2_STORE" \
  "release root v2 has a real Nix reference to closure-leaf v2"
$APR release 2.0.0 \
  --registry static-release-reg \
  --store-path "$ROOT_V2_STORE" \
  --name static-closure \
  --description "Static release closure fixture" \
  --license MIT \
  --maintainer static-release@example.invalid \
  --previous 1.0.0 \
  --source-drv "$ROOT_V2_SOURCE_STORE" \
  --key-id initial \
  --cache-key /tmp/static-release-cache.sec \
  --cache-url http://127.0.0.1:18120 \
  --upload-url file:///tmp/static-release-origin \
  > /tmp/static-release-v2.out 2>&1 || {
  cat /tmp/static-release-v2.out
  fail "apr release uploads static origin and cache for v2"
}
cat /tmp/static-release-v2.out
assert_file_contains /tmp/static-release-v2.out "Created signed tag '2.0.0'" \
  "apr release creates signed v2 tag for uploaded origin"
assert_file_contains /tmp/static-release-v2.out "Uploaded" \
  "apr release uploads v2 static origin files"
assert_file_contains /tmp/static-release-v2.out "Source drv: $ROOT_V2_SOURCE_STORE" \
  "apr release reports v2 explicit source provenance"
assert_file_contains "$REG_DIR/packages/s/static-closure.toml" \
  "source_drv = \"$ROOT_V2_SOURCE_STORE\"" \
  "release metadata records v2 source provenance"
assert_file_exists "/tmp/static-release-origin/$ROOT_V2_HASH.narinfo" \
  "uploaded static origin has v2 root narinfo"
assert_file_exists "/tmp/static-release-origin/$LEAF_V2_HASH.narinfo" \
  "uploaded static origin has v2 dependency narinfo"
assert_file_exists "/tmp/static-release-origin/$ROOT_V2_SOURCE_HASH.narinfo" \
  "uploaded static origin has v2 source narinfo"
assert_file_contains "/tmp/static-release-origin/$ROOT_V2_HASH.narinfo" \
  "Sig: static-release-cache:" \
  "uploaded static origin signs v2 root narinfo"
assert_file_contains "/tmp/static-release-origin/$LEAF_V2_HASH.narinfo" \
  "Sig: static-release-cache:" \
  "uploaded static origin signs v2 dependency narinfo"
assert_file_contains "/tmp/static-release-origin/$ROOT_V2_SOURCE_HASH.narinfo" \
  "Sig: static-release-cache:" \
  "uploaded static origin signs v2 source narinfo"

echo "==> Consumer: upgrade from uploaded static origin downloads anonymous v2 closure"
export HOME=/tmp/static-release-consumer
export USER=staticreleaseuser
delete_store_path "$ROOT_V2_SOURCE_STORE" "closure-root-source-v2"
delete_store_path "$ROOT_V2_STORE" "closure-root-v2"
delete_store_path "$LEAF_V2_STORE" "closure-leaf-v2"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM update --registry static-release-reg > /tmp/static-release-update-v2.out 2>&1 || {
  cat /tmp/static-release-update-v2.out
  fail "apm update syncs uploaded static origin v2"
}
cat /tmp/static-release-update-v2.out
$APM list --upgradable > /tmp/static-release-upgradable-v2.out 2>&1 || {
  cat /tmp/static-release-upgradable-v2.out
  fail "apm list --upgradable sees static release v2"
}
assert_file_contains /tmp/static-release-upgradable-v2.out "static-closure" \
  "upgradable list names static release package"
assert_file_contains /tmp/static-release-upgradable-v2.out "2.0.0" \
  "upgradable list reports static release v2"

echo "==> Consumer: JSON dry-run upgrade reports anonymous v2 closure without downloading"
NAR_GETS_BEFORE_UPGRADE_DRY_RUN=$(cache_nar_http_get_count)
$APM --json upgrade static-closure --dry-run \
  > /tmp/static-release-upgrade-v2-dry-run-json.out 2>&1 || {
  cat /tmp/static-release-upgrade-v2-dry-run-json.out
  fail "apm --json upgrade --dry-run plans anonymous v2 closure from uploaded origin"
}
if "$JQ" -e --arg root "$ROOT_V2_STORE" --arg leaf "$LEAF_V2_STORE" \
  '[.downloads.paths[].store_path] as $downloaded_paths
  | .action == "upgrade"
    and .status == "planned"
    and .dry_run == true
    and .generation == null
    and .requested == ["static-closure"]
    and .downloads.planned == 2
    and .downloads.downloaded == 0
    and .downloads.imported == 0
    and (.upgrades | length == 1)
    and .upgrades[0].name == "static-closure"
    and .upgrades[0].old_version == "1.0.0"
    and .upgrades[0].new_version == "2.0.0"
    and .upgrades[0].new_store_path == $root
    and ($downloaded_paths | index($root) != null)
    and ($downloaded_paths | index($leaf) != null)' \
  /tmp/static-release-upgrade-v2-dry-run-json.out >/dev/null; then
  pass "apm --json upgrade --dry-run reports anonymous v2 closure"
else
  cat /tmp/static-release-upgrade-v2-dry-run-json.out
  fail "apm --json upgrade --dry-run reports anonymous v2 closure"
fi
assert_file_not_contains /tmp/static-release-upgrade-v2-dry-run-json.out "Downloading" \
  "apm --json upgrade --dry-run emits clean JSON while planning"
if [ "$(cache_nar_http_get_count)" = "$NAR_GETS_BEFORE_UPGRADE_DRY_RUN" ]; then
  pass "json upgrade dry-run fetches no v2 release NAR bodies"
else
  cat /tmp/static-release-http.log || true
  fail "json upgrade dry-run should not fetch v2 release NAR bodies"
fi
if [ "$(cache_nar_count)" = "0" ]; then
  pass "json upgrade dry-run leaves NAR cache empty"
else
  fail "json upgrade dry-run should not cache release NARs"
fi
assert_store_missing "$ROOT_V2_STORE" "closure-root-v2"
assert_store_missing "$LEAF_V2_STORE" "closure-leaf-v2"
assert_store_missing "$ROOT_V2_SOURCE_STORE" "closure-root-source-v2"
if [ "$(generation_count)" = "1" ]; then
  pass "json upgrade dry-run creates no new profile generation"
else
  fail "json upgrade dry-run should not create a profile generation"
fi

echo "==> Consumer: JSON upgrade from uploaded static origin downloads anonymous v2 closure"
NAR_GETS_BEFORE_UPGRADE=$(cache_nar_http_get_count)
$APM --json upgrade static-closure --yes \
  > /tmp/static-release-upgrade-v2-json.out 2>&1 || {
  cat /tmp/static-release-upgrade-v2-json.out
  fail "apm --json upgrade downloads anonymous v2 closure from uploaded origin"
}
if "$JQ" -e --arg root "$ROOT_V2_STORE" --arg leaf "$LEAF_V2_STORE" \
  '[.downloads.paths[].store_path] as $downloaded_paths
  | .action == "upgrade"
    and .status == "upgraded"
    and .dry_run == false
    and .generation == 2
    and .requested == ["static-closure"]
    and .downloads.planned == 2
    and .downloads.downloaded == 2
    and .downloads.imported == 2
    and (.upgrades | length == 1)
    and .upgrades[0].name == "static-closure"
    and .upgrades[0].old_version == "1.0.0"
    and .upgrades[0].new_version == "2.0.0"
    and .upgrades[0].new_store_path == $root
    and ($downloaded_paths | index($root) != null)
    and ($downloaded_paths | index($leaf) != null)' \
  /tmp/static-release-upgrade-v2-json.out >/dev/null; then
  pass "apm --json upgrade reports downloaded anonymous v2 closure"
else
  cat /tmp/static-release-upgrade-v2-json.out
  fail "apm --json upgrade reports downloaded anonymous v2 closure"
fi
assert_file_not_contains /tmp/static-release-upgrade-v2-json.out "Downloading" \
  "apm --json upgrade emits clean JSON while downloading"
assert_file_not_contains /tmp/static-release-upgrade-v2-json.out "Importing packages" \
  "apm --json upgrade emits clean JSON while importing"
assert_file_not_contains /tmp/static-release-upgrade-v2-json.out "Updating profile" \
  "apm --json upgrade emits clean JSON while switching profile"
EXPECTED_NAR_GETS_AFTER_UPGRADE=$((NAR_GETS_BEFORE_UPGRADE + 2))
if [ "$(cache_nar_http_get_count)" = "$EXPECTED_NAR_GETS_AFTER_UPGRADE" ]; then
  pass "upgrade fetches exactly two v2 release NAR bodies"
else
  cat /tmp/static-release-http.log || true
  fail "upgrade should fetch exactly two v2 release NAR bodies"
fi
if [ "$(cache_nar_count)" = "2" ]; then
  pass "upgrade leaves root and dependency v2 NARs in user cache"
else
  fail "upgrade should cache exactly two v2 release NARs"
fi
assert_store_valid "$ROOT_V2_STORE" "closure-root-v2"
assert_store_valid "$LEAF_V2_STORE" "closure-leaf-v2"
assert_store_missing "$ROOT_V2_SOURCE_STORE" "closure-root-source-v2"
"$PROFILE/current/bin/closure-root" > /tmp/static-release-run-v2.out
assert_file_contains /tmp/static-release-run-v2.out \
  "^closure-root 2.0.0 via closure-leaf 2.0.0$" \
  "upgraded release closure executes with its v2 dependency"
if [ ! -L "$PROFILE/current/src/$ROOT_SOURCE_HASH" ]; then
  pass "source root for v1 release is removed after upgrade"
else
  fail "source root for v1 release should be removed after upgrade"
fi
if [ -L "$PROFILE/current/src/$ROOT_V2_SOURCE_HASH" ]; then
  pass "upgraded release closure roots v2 source provenance"
else
  fail "upgraded release closure should root v2 source provenance"
fi
$APM source static-closure --verify \
  > /tmp/static-release-source-verify-v2.out 2>&1 || {
  cat /tmp/static-release-source-verify-v2.out
  fail "apm source --verify validates upgraded release source provenance"
}
cat /tmp/static-release-source-verify-v2.out
assert_file_contains /tmp/static-release-source-verify-v2.out "Downloading 1 NAR" \
  "apm source --verify fetches missing v2 source path"
assert_file_contains /tmp/static-release-source-verify-v2.out "$ROOT_V2_SOURCE_STORE" \
  "apm source --verify uses v2 release source path"
assert_file_contains /tmp/static-release-source-verify-v2.out "matches installed binary" \
  "apm source --verify compares v2 release source with installed binary"
assert_store_valid "$ROOT_V2_SOURCE_STORE" "closure-root-source-v2"

kill "$ORIGIN_PID" 2>/dev/null || true
wait "$ORIGIN_PID" 2>/dev/null || true
check_fail
