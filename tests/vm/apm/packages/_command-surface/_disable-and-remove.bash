# Phase 4 of the APM command-surface VM workflow: registry disable/enable,
# registry remove, orphan reporting, orphaned package removal, and teardown.
# Embedded by tests/vm/apm/packages/command-surface.nix after _upgrade-and-sourceful.bash.

echo "==> Consumer: disable and re-enable registry with real installed packages"
SURFACE_REG_CONFIG="$APM_CONFIG/registries.d/surface-reg.toml"
$APM --json registry disable surface-reg > /tmp/surface-registry-disable.json 2>&1 || {
  cat /tmp/surface-registry-disable.json
  fail "apm registry disable succeeds for command-surface registry"
}
"$JQ" -e \
  --arg config "$SURFACE_REG_CONFIG" \
  '.action == "registry_disable"
    and .status == "disabled"
    and .registry == "surface-reg"
    and .enabled == false
    and .previous_enabled == true
    and .changed == true
    and .config == $config
    and .packages >= 4' \
  /tmp/surface-registry-disable.json >/dev/null || {
  cat /tmp/surface-registry-disable.json
  fail "apm --json registry disable reports command-surface registry state"
}
pass "apm --json registry disable reports command-surface registry state"
assert_file_contains "$SURFACE_REG_CONFIG" "enabled = false" \
  "apm registry disable persists command-surface disabled state"
$APM --json registry disable surface-reg > /tmp/surface-registry-disable-again.json 2>&1 || {
  cat /tmp/surface-registry-disable-again.json
  fail "apm registry disable is idempotent for command-surface registry"
}
"$JQ" -e \
  --arg config "$SURFACE_REG_CONFIG" \
  '.action == "registry_disable"
    and .status == "unchanged"
    and .registry == "surface-reg"
    and .enabled == false
    and .previous_enabled == false
    and .changed == false
    and .config == $config
    and .packages >= 4' \
  /tmp/surface-registry-disable-again.json >/dev/null || {
  cat /tmp/surface-registry-disable-again.json
  fail "idempotent apm --json registry disable reports unchanged state"
}
pass "idempotent apm --json registry disable reports unchanged state"
run_ok registry-disable-text-again "$APM" registry disable surface-reg
assert_file_contains /tmp/surface-registry-disable-text-again.out "already disabled" \
  "idempotent text-mode registry disable reports unchanged state"
run_ok registry-list-disabled "$APM" registry list
assert_file_contains /tmp/surface-registry-list-disabled.out "disabled" \
  "apm registry list reports command-surface registry disabled"
run_ok search-disabled "$APM" --json search surfacepkg --registry surface-reg
"$JQ" -e 'length == 0' /tmp/surface-search-disabled.out >/dev/null || {
  cat /tmp/surface-search-disabled.out
  fail "disabled registry search hides registry packages"
}
run_ok search-installed-disabled "$APM" --json search surfacepkg --installed --registry surface-reg
"$JQ" -e \
  'length == 1
    and .[0].name == "surfacepkg"
    and .[0].registry == "surface-reg"
    and .[0].version == "1.0.0"
    and .[0].description == "installed package unavailable in registry"' \
  /tmp/surface-search-installed-disabled.out >/dev/null || {
  cat /tmp/surface-search-installed-disabled.out
  fail "disabled registry installed search uses profile metadata"
}
pass "disabled registry installed search uses profile metadata"
if $APM --json update --registry surface-reg > /tmp/surface-update-disabled.json 2>&1; then
  cat /tmp/surface-update-disabled.json
  fail "apm update should reject disabled command-surface registry"
else
  pass "apm update rejects disabled command-surface registry"
fi
assert_file_contains /tmp/surface-update-disabled.json "registry 'surface-reg' is not enabled" \
  "disabled registry update failure names disabled registry"
run_ok orphans-disabled "$APM" orphans
assert_file_contains /tmp/surface-orphans-disabled.out "No orphaned packages" \
  "disabled configured registry does not orphan command-surface packages"
"$SURFACE_BIN" > /tmp/surface-run-while-disabled.out
assert_file_contains /tmp/surface-run-while-disabled.out "^surfacepkg 1.0.0 via surface-leaf 1.0.0$" \
  "installed surfacepkg executable still runs while registry is disabled"

$APM --json registry enable surface-reg > /tmp/surface-registry-enable.json 2>&1 || {
  cat /tmp/surface-registry-enable.json
  fail "apm registry enable succeeds for command-surface registry"
}
"$JQ" -e \
  --arg config "$SURFACE_REG_CONFIG" \
  '.action == "registry_enable"
    and .status == "enabled"
    and .registry == "surface-reg"
    and .enabled == true
    and .previous_enabled == false
    and .changed == true
    and .config == $config
    and .packages >= 4' \
  /tmp/surface-registry-enable.json >/dev/null || {
  cat /tmp/surface-registry-enable.json
  fail "apm --json registry enable reports command-surface registry state"
}
pass "apm --json registry enable reports command-surface registry state"
assert_file_contains "$SURFACE_REG_CONFIG" "enabled = true" \
  "apm registry enable persists command-surface enabled state"
run_ok registry-enable-text-again "$APM" registry enable surface-reg
assert_file_contains /tmp/surface-registry-enable-text-again.out "already enabled" \
  "idempotent text-mode registry enable reports unchanged state"
$APM --json update --registry surface-reg > /tmp/surface-update-reenabled.json 2>&1 || {
  cat /tmp/surface-update-reenabled.json
  fail "apm update succeeds after command-surface registry re-enable"
}
"$JQ" -e \
  '.registry == "surface-reg"
    and (.registries | length == 1)
    and .registries[0].registry == "surface-reg"
    and (.registries[0].status == "updated" or .registries[0].status == "current")
    and .registries[0].packages >= 4' \
  /tmp/surface-update-reenabled.json >/dev/null || {
  cat /tmp/surface-update-reenabled.json
  fail "apm --json update reports re-enabled command-surface registry"
}
pass "apm --json update reports re-enabled command-surface registry"
run_ok verify-after-registry-enable "$APM" verify surfacepkg
assert_file_contains /tmp/surface-verify-after-registry-enable.out "integrity verified" \
  "apm verify validates package after registry re-enable"

run_ok orphans-none "$APM" orphans
assert_file_contains /tmp/surface-orphans-none.out "No orphaned packages" \
  "apm orphans reports clean state while registry is configured"
assert_dir_exists "$HOME/.local/share/apm/registries/surface-reg" \
  "local registry clone exists before registry remove"
$APM registry remove surface-reg --keep-local > /tmp/surface-registry-remove.out 2>&1 || {
  cat /tmp/surface-registry-remove.out
  fail "apm registry remove --keep-local succeeds after real installs"
}
cat /tmp/surface-registry-remove.out
assert_file_contains /tmp/surface-registry-remove.out "Registry 'surface-reg' removed" \
  "apm registry remove reports removed registry"
assert_file_contains /tmp/surface-registry-remove.out "now orphaned" \
  "apm registry remove reports installed packages become orphans"
assert_file_not_exists "$APM_CONFIG/registries.d/surface-reg.toml" \
  "apm registry remove deletes registry config"
assert_dir_exists "$HOME/.local/share/apm/registries/surface-reg" \
  "apm registry remove --keep-local keeps local clone"
run_ok orphans-removed "$APM" orphans
assert_file_contains /tmp/surface-orphans-removed.out "surfacepkg" \
  "apm orphans lists package from removed registry"
assert_file_contains /tmp/surface-orphans-removed.out "surface-leaf" \
  "apm orphans lists automatic dependency from removed registry"
assert_file_contains /tmp/surface-orphans-removed.out "upgradeface" \
  "apm orphans lists additional package from removed registry"
assert_file_contains /tmp/surface-orphans-removed.out "sourceful" \
  "apm orphans lists sourceful package from removed registry"
assert_file_contains /tmp/surface-orphans-removed.out "removed registry 'surface-reg'" \
  "apm orphans names the removed registry"
run_ok orphans-removed-json "$APM" --json orphans
"$JQ" -e \
  'map(.name) as $names
    | ($names | index("surfacepkg"))
    and ($names | index("surface-leaf"))
    and ($names | index("upgradeface"))
    and ($names | index("sourceful"))
    and (map(select(.name == "surface-leaf" and .explicit == false)) | length == 1)
    and (map(select(.registry == "surface-reg")) | length == 4)' \
  /tmp/surface-orphans-removed-json.out >/dev/null

run_ok source-sourceful-verify-after-registry-remove "$APM" source sourceful --verify
assert_file_contains /tmp/surface-source-sourceful-verify-after-registry-remove.out \
  "$SOURCE_V2_SRC_STORE" \
  "apm source --verify uses installed source metadata after registry removal"
assert_file_contains /tmp/surface-source-sourceful-verify-after-registry-remove.out \
  "matches installed binary" \
  "apm source --verify validates orphaned installed sourceful package"

echo "==> Consumer: remove orphaned sourceful package and source root"
$APM remove sourceful --yes > /tmp/surface-remove-sourceful.out 2>&1 || {
  cat /tmp/surface-remove-sourceful.out
  fail "apm remove sourceful succeeds after registry removal"
}
cat /tmp/surface-remove-sourceful.out
assert_file_contains /tmp/surface-remove-sourceful.out "Removed 1 package" \
  "apm remove reports sourceful removal"
if [ -e "$SOURCE_BIN" ]; then
  fail "sourceful executable should be absent after removal"
else
  pass "sourceful executable absent after removal"
fi
assert_symlink_not_exists "$PROFILE/current/src/$SOURCE_V2_SRC_HASH" \
  "sourceful remove drops v2 source root from current generation"
assert_file_not_exists "$PROFILE/meta/$SOURCE_V2_HASH.json" \
  "sourceful metadata removed after sourceful removal"

if kill "$CACHE_PID" 2>/dev/null; then
  pass "static cache HTTP server stopped"
fi
wait "$CACHE_PID" 2>/dev/null || true
check_fail
