# Phase 2b of the multi-registry priority VM test: duplicate-name upgrade,
# rollback, roll-forward, and removal.
# Embedded by tests/vm/apm/multi_registry.nix after _duplicate-install-and-hold.bash.

run_priority_duplicate_upgrade_and_remove() {
CONSUMER_HOME="$HOME"
CONSUMER_USER="$USER"
CONSUMER_APM_CONFIG="$APM_CONFIG"
export HOME=/tmp
export USER=root
APM_CONFIG="$HOME/.config/apm"
publish_priority_tool_update high-priority "$HIGH_UPGRADE_STORE" 2.1.0 \
  /tmp/high-priority-cache http://127.0.0.1:18102
export HOME="$CONSUMER_HOME"
export USER="$CONSUMER_USER"
APM_CONFIG="$CONSUMER_APM_CONFIG"
assert_file_exists "/tmp/high-priority-cache/$HIGH_UPGRADE_HASH.narinfo" \
  "high priority cache has upgraded duplicate narinfo"
delete_store_path "$HIGH_UPGRADE_STORE" "high-priority-tool-upgrade"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM --json update --registry high-priority \
  > /tmp/priority-client-update-high-upgrade.json 2>&1 || {
  cat /tmp/priority-client-update-high-upgrade.json
  fail "apm --json update fetches upgraded duplicate registry metadata"
}
if $JQ -e '
  .registry == "high-priority"
  and .updated == 1
  and (.registries | length == 1)
  and .registries[0].registry == "high-priority"
  and .registries[0].status == "updated"
  and .registries[0].packages == 3
  and .registries[0].updated >= 1
  and (.registries[0].commit | length == 64)
' /tmp/priority-client-update-high-upgrade.json >/dev/null; then
  pass "apm --json update reports upgraded high-priority duplicate"
else
  cat /tmp/priority-client-update-high-upgrade.json
  fail "apm --json update should report upgraded high-priority duplicate"
fi
$APM list --upgradable --registry high-priority \
  > /tmp/priority-client-upgradable-high-tool.out 2>&1 || {
  cat /tmp/priority-client-upgradable-high-tool.out
  fail "apm list --upgradable reports upgraded explicit duplicate"
}
assert_file_contains /tmp/priority-client-upgradable-high-tool.out \
  "priority-tool/high-priority 2.0.0" \
  "upgradable duplicate list keeps installed high-priority source"
assert_file_contains /tmp/priority-client-upgradable-high-tool.out \
  "upgradable: 2.1.0" \
  "upgradable duplicate list reports upgraded high-priority version"
$APM --json upgrade priority-tool --dry-run \
  > /tmp/priority-client-upgrade-high-tool-dry-run.json 2>&1 || {
  cat /tmp/priority-client-upgrade-high-tool-dry-run.json
  fail "apm --json upgrade --dry-run plans explicit duplicate upgrade"
}
if $JQ -e \
  --arg old_hash "$HIGH_HASH" \
  --arg new_store "$HIGH_UPGRADE_STORE" \
  '.action == "upgrade"
    and .status == "planned"
    and .dry_run == true
    and .upgraded == 1
    and (.upgrades | length == 1)
    and .upgrades[0].name == "priority-tool"
    and .upgrades[0].registry == "high-priority"
    and .upgrades[0].old_store_hash == $old_hash
    and .upgrades[0].new_version == "2.1.0"
    and .upgrades[0].new_store_path == $new_store
    and .downloads.planned >= 1
    and (.downloads.paths
      | map(select(.store_path == $new_store))
      | length == 1)' \
  /tmp/priority-client-upgrade-high-tool-dry-run.json >/dev/null; then
  pass "duplicate-name upgrade dry-run selects explicit high-priority root"
else
  cat /tmp/priority-client-upgrade-high-tool-dry-run.json
  fail "duplicate-name upgrade dry-run should not target low-priority dependency"
fi
$APM --json upgrade priority-tool --yes \
  > /tmp/priority-client-upgrade-high-tool.json 2>&1 || {
  cat /tmp/priority-client-upgrade-high-tool.json
  fail "apm --json upgrade preserves explicit duplicate source"
}
if $JQ -e \
  --arg old_hash "$HIGH_HASH" \
  --arg new_store "$HIGH_UPGRADE_STORE" \
  '.action == "upgrade"
    and .status == "upgraded"
    and .dry_run == false
    and .upgraded == 1
    and (.upgrades | length == 1)
    and .upgrades[0].registry == "high-priority"
    and .upgrades[0].old_store_hash == $old_hash
    and .upgrades[0].new_store_path == $new_store
    and .downloads.downloaded >= 1
    and .downloads.imported >= 1' \
  /tmp/priority-client-upgrade-high-tool.json >/dev/null; then
  pass "duplicate-name upgrade preserves explicit high-priority source"
else
  cat /tmp/priority-client-upgrade-high-tool.json
  fail "duplicate-name upgrade should preserve explicit high-priority source"
fi
UPGRADED_DUPLICATE_GENERATION=$($JQ -r '.generation' \
  /tmp/priority-client-upgrade-high-tool.json)
assert_store_valid "$HIGH_UPGRADE_STORE" "upgraded high priority duplicate"
if [ -e "$CURRENT_PROFILE/meta/$HIGH_HASH.json" ]; then
  cat "$CURRENT_PROFILE/meta/$HIGH_HASH.json"
  fail "duplicate-name upgrade should delete old high-priority metadata"
else
  pass "duplicate-name upgrade deletes old high-priority metadata"
fi
assert_file_contains "$CURRENT_PROFILE/meta/$LOW_HASH.json" \
  '"explicit": false' "duplicate-name upgrade keeps low dependency automatic"
assert_file_contains "$CURRENT_PROFILE/meta/$LOW_HASH.json" \
  '"held": false' "duplicate-name upgrade keeps low dependency unheld"
assert_file_contains "$CURRENT_PROFILE/meta/$HIGH_UPGRADE_HASH.json" \
  '"explicit": true' "duplicate-name upgrade keeps high package explicit"
assert_file_contains "$CURRENT_PROFILE/meta/$HIGH_UPGRADE_HASH.json" \
  '"held": false' "duplicate-name upgrade keeps high package unheld"
"$PROFILE_TOOL" > /tmp/priority-tool-after-upgrade-high.out
assert_file_contains /tmp/priority-tool-after-upgrade-high.out \
  "priority-tool 2.1.0 from high-priority" \
  "duplicate-name upgrade activates high-priority executable"

$APM --json rollback --generation "$PRE_UPGRADE_DUPLICATE_GENERATION" \
  > /tmp/priority-client-rollback-pre-upgrade.json 2>&1 || {
  cat /tmp/priority-client-rollback-pre-upgrade.json
  fail "apm --json rollback restores pre-upgrade duplicate generation"
}
if $JQ -e \
  --argjson from "$UPGRADED_DUPLICATE_GENERATION" \
  --argjson to "$PRE_UPGRADE_DUPLICATE_GENERATION" \
  --arg restored_store "$HIGH_STORE" \
  --arg removed_store "$HIGH_UPGRADE_STORE" \
  '.action == "rollback"
    and .status == "rolled_back"
    and .from_generation == $from
    and .to_generation == $to
    and .requested_generation == $to
    and .generation > $from
    and (.restored
      | map(select(.store_path == $restored_store))
      | length == 1)
    and (.removed
      | map(select(.store_path == $removed_store))
      | length == 1)' \
  /tmp/priority-client-rollback-pre-upgrade.json >/dev/null; then
  pass "duplicate-name rollback restores pre-upgrade high-priority root"
else
  cat /tmp/priority-client-rollback-pre-upgrade.json
  fail "duplicate-name rollback should switch back to the pre-upgrade root"
fi
ROLLED_BACK_DUPLICATE_GENERATION=$($JQ -r '.generation' \
  /tmp/priority-client-rollback-pre-upgrade.json)
assert_file_contains "$CURRENT_PROFILE/meta/$LOW_HASH.json" \
  '"explicit": false' "duplicate-name rollback keeps low dependency automatic"
assert_file_contains "$CURRENT_PROFILE/meta/$HIGH_HASH.json" \
  '"explicit": true' "duplicate-name rollback restores old high package explicit"
assert_file_contains "$CURRENT_PROFILE/meta/$HIGH_HASH.json" \
  '"held": false' "duplicate-name rollback preserves old high package unheld"
if [ -e "$CURRENT_PROFILE/meta/$HIGH_UPGRADE_HASH.json" ]; then
  cat "$CURRENT_PROFILE/meta/$HIGH_UPGRADE_HASH.json"
  fail "duplicate-name rollback should remove upgraded high metadata from current generation"
else
  pass "duplicate-name rollback removes upgraded high metadata from current generation"
fi
"$PROFILE_TOOL" > /tmp/priority-tool-after-rollback-high.out
assert_file_contains /tmp/priority-tool-after-rollback-high.out \
  "priority-tool 2.0.0 from high-priority" \
  "duplicate-name rollback reactivates pre-upgrade high-priority executable"

$APM --json rollback --generation "$UPGRADED_DUPLICATE_GENERATION" \
  > /tmp/priority-client-rollback-upgraded.json 2>&1 || {
  cat /tmp/priority-client-rollback-upgraded.json
  fail "apm --json rollback restores upgraded duplicate generation"
}
if $JQ -e \
  --argjson from "$ROLLED_BACK_DUPLICATE_GENERATION" \
  --argjson to "$UPGRADED_DUPLICATE_GENERATION" \
  --arg restored_store "$HIGH_UPGRADE_STORE" \
  --arg removed_store "$HIGH_STORE" \
  '.action == "rollback"
    and .status == "rolled_back"
    and .from_generation == $from
    and .to_generation == $to
    and .requested_generation == $to
    and .generation > $from
    and (.restored
      | map(select(.store_path == $restored_store))
      | length == 1)
    and (.removed
      | map(select(.store_path == $removed_store))
      | length == 1)' \
  /tmp/priority-client-rollback-upgraded.json >/dev/null; then
  pass "duplicate-name rollback restores upgraded high-priority root"
else
  cat /tmp/priority-client-rollback-upgraded.json
  fail "duplicate-name rollback should switch forward to the upgraded root"
fi
assert_file_contains "$CURRENT_PROFILE/meta/$LOW_HASH.json" \
  '"explicit": false' "duplicate-name roll-forward keeps low dependency automatic"
assert_file_contains "$CURRENT_PROFILE/meta/$HIGH_UPGRADE_HASH.json" \
  '"explicit": true' "duplicate-name roll-forward restores upgraded high package explicit"
assert_file_contains "$CURRENT_PROFILE/meta/$HIGH_UPGRADE_HASH.json" \
  '"held": false' "duplicate-name roll-forward preserves upgraded high package unheld"
if [ -e "$CURRENT_PROFILE/meta/$HIGH_HASH.json" ]; then
  cat "$CURRENT_PROFILE/meta/$HIGH_HASH.json"
  fail "duplicate-name roll-forward should remove old high metadata from current generation"
else
  pass "duplicate-name roll-forward removes old high metadata from current generation"
fi
"$PROFILE_TOOL" > /tmp/priority-tool-after-roll-forward-high.out
assert_file_contains /tmp/priority-tool-after-roll-forward-high.out \
  "priority-tool 2.1.0 from high-priority" \
  "duplicate-name roll-forward reactivates upgraded high-priority executable"

$APM --json remove priority-tool --dry-run \
  > /tmp/priority-client-remove-high-tool-dry-run.json 2>&1 || {
  cat /tmp/priority-client-remove-high-tool-dry-run.json
  fail "apm --json remove --dry-run plans duplicate-name explicit removal"
}
if $JQ -e --arg store "$HIGH_UPGRADE_STORE" '
  .action == "remove"
  and .status == "planned"
  and .requested == ["priority-tool"]
  and .dry_run == true
  and .removed == 1
  and .explicit_removed == 1
  and .orphan_removed == 0
  and (.orphans | length == 0)
  and (.packages | length == 1)
  and .packages[0].name == "priority-tool"
  and .packages[0].registry == "high-priority"
  and .packages[0].store_path == $store
  and .packages[0].explicit == true
' /tmp/priority-client-remove-high-tool-dry-run.json >/dev/null; then
  pass "duplicate-name dry-run removes only the explicit high-priority package"
else
  cat /tmp/priority-client-remove-high-tool-dry-run.json
  fail "duplicate-name dry-run should preserve the automatic low-priority dependency"
fi

$APM --json remove priority-tool --yes \
  > /tmp/priority-client-remove-high-tool.json 2>&1 || {
  cat /tmp/priority-client-remove-high-tool.json
  fail "apm --json remove deletes duplicate-name explicit package"
}
if $JQ -e --arg store "$HIGH_UPGRADE_STORE" '
  .action == "remove"
  and .status == "removed"
  and .dry_run == false
  and .removed == 1
  and .explicit_removed == 1
  and .orphan_removed == 0
  and (.orphans | length == 0)
  and (.packages | length == 1)
  and .packages[0].registry == "high-priority"
  and .packages[0].store_path == $store
' /tmp/priority-client-remove-high-tool.json >/dev/null; then
  pass "duplicate-name remove deletes only the explicit high-priority package"
else
  cat /tmp/priority-client-remove-high-tool.json
  fail "duplicate-name remove should leave the automatic low-priority dependency"
fi
if [ -L "$CURRENT_PROFILE/usr/$LOW_HASH" ]; then
  pass "duplicate-name remove preserves low-priority dependency root"
else
  fail "duplicate-name remove should preserve low-priority dependency root"
fi
if [ -L "$CURRENT_PROFILE/usr/$HIGH_UPGRADE_HASH" ]; then
  fail "duplicate-name remove should drop high-priority explicit root"
else
  pass "duplicate-name remove drops high-priority explicit root"
fi
assert_file_contains "$CURRENT_PROFILE/meta/$LOW_HASH.json" \
  '"explicit": false' "duplicate-name remove preserves low dependency metadata"
if [ -e "$CURRENT_PROFILE/meta/$HIGH_UPGRADE_HASH.json" ]; then
  cat "$CURRENT_PROFILE/meta/$HIGH_UPGRADE_HASH.json"
  fail "duplicate-name remove should delete high-priority metadata"
else
  pass "duplicate-name remove deletes high-priority metadata"
fi
"$PROFILE_CLIENT" > /tmp/priority-client-after-high-remove.out
assert_file_contains /tmp/priority-client-after-high-remove.out \
  "priority-tool 9.0.0 from low-priority" \
  "client still executes low-priority dependency after duplicate remove"
"$PROFILE_TOOL" > /tmp/priority-tool-after-high-remove.out
assert_file_contains /tmp/priority-tool-after-high-remove.out \
  "priority-tool 9.0.0 from low-priority" \
  "profile executable falls back to low-priority dependency after duplicate remove"
$APM --json autoremove --dry-run \
  > /tmp/priority-client-autoremove-after-high-remove.json 2>&1 || {
  cat /tmp/priority-client-autoremove-after-high-remove.json
  fail "apm --json autoremove --dry-run handles preserved duplicate dependency"
}
if $JQ -e '
  .action == "autoremove"
  and .status == "current"
  and .removed == 0
  and .orphan_removed == 0
' /tmp/priority-client-autoremove-after-high-remove.json >/dev/null; then
  pass "preserved duplicate dependency is still needed by remaining client"
else
  cat /tmp/priority-client-autoremove-after-high-remove.json
  fail "preserved duplicate dependency should not become an orphan"
fi
}
