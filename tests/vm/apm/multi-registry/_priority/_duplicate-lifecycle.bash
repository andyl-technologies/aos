# Phase 2 of the multi-registry priority VM test: duplicate-name install,
# hold/unhold, reinstall, upgrade, rollback, roll-forward, and removal.
# Embedded by tests/vm/apm/multi_registry.nix after _setup-and-discovery.bash.

run_priority_duplicate_lifecycle() {
export HOME=/tmp/priority-client-consumer
export USER=priorityclient
mkdir -p "$HOME"
APM_CONFIG="$HOME/.config/apm"

$APM registry add file:///tmp/low-priority-origin.git \
  --name low-priority \
  --trust-key "$LOW_TRUST_KEY" \
  --channel stable \
  --priority 100
$APM registry add file:///tmp/high-priority-origin.git \
  --name high-priority \
  --trust-key "$HIGH_TRUST_KEY" \
  --channel stable \
  --priority 900

mount -o remount,rw / || true
delete_store_path "$LOW_CLIENT_STORE" "low-priority-client-fresh"
delete_store_path "$LOW_STORE" "low-priority-tool-client-dep"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"

$APM install priority-client --registry low-priority --yes \
  > /tmp/priority-install-client-fresh.out 2>&1 || {
  cat /tmp/priority-install-client-fresh.out
  fail "apm install priority-client downloads selected-registry dependency"
}
cat /tmp/priority-install-client-fresh.out
assert_file_contains /tmp/priority-install-client-fresh.out \
  "Additional dependencies" \
  "client install plans selected-registry priority-tool dependency"
assert_file_contains /tmp/priority-install-client-fresh.out \
  "Downloading 2 NAR" \
  "client install downloads root and selected-registry dependency"
assert_store_valid "$LOW_CLIENT_STORE" "fresh low priority client"
assert_store_valid "$LOW_STORE" "fresh low priority client dependency"
PROFILE_CLIENT="/var/lib/profiles/per-user/$USER/current/bin/priority-client"
PROFILE_TOOL="/var/lib/profiles/per-user/$USER/current/bin/priority-tool"
"$PROFILE_CLIENT" > /tmp/priority-run-client-fresh.out
assert_file_contains /tmp/priority-run-client-fresh.out \
  "priority-tool 9.0.0 from low-priority" \
  "fresh client executes low-priority dependency"
"$PROFILE_TOOL" > /tmp/priority-run-client-dep-fresh.out
assert_file_contains /tmp/priority-run-client-dep-fresh.out \
  "priority-tool 9.0.0 from low-priority" \
  "fresh client exposes low-priority dependency executable"
CURRENT_PROFILE="/var/lib/profiles/per-user/$USER/current"
assert_file_contains "$CURRENT_PROFILE/meta/$LOW_CLIENT_HASH.json" \
  '"explicit": true' "client metadata is explicit"
assert_file_contains "$CURRENT_PROFILE/meta/$LOW_HASH.json" \
  '"explicit": false' "selected-registry dependency metadata is automatic"
$APM list --installed > /tmp/priority-installed-client-fresh.out 2>&1
assert_file_contains /tmp/priority-installed-client-fresh.out \
  "priority-client/low-priority 1.0.0" \
  "fresh client install records low-priority client"
assert_file_contains /tmp/priority-installed-client-fresh.out \
  "priority-tool/low-priority 9.0.0" \
  "fresh client install records low-priority dependency"
if $GREP -q "priority-tool/high-priority" \
  /tmp/priority-installed-client-fresh.out; then
  cat /tmp/priority-installed-client-fresh.out
  fail "fresh client install should not pull high-priority duplicate dependency"
else
  pass "fresh client install excludes high-priority duplicate dependency"
fi

delete_store_path "$HIGH_STORE" "high-priority-tool-client-explicit"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM install priority-tool --yes \
  > /tmp/priority-client-install-high-tool.out 2>&1 || {
  cat /tmp/priority-client-install-high-tool.out
  fail "apm install adds explicit high-priority duplicate beside client dependency"
}
cat /tmp/priority-client-install-high-tool.out
assert_file_contains /tmp/priority-client-install-high-tool.out "Downloading" \
  "explicit duplicate install downloads high-priority NAR"
assert_store_valid "$HIGH_STORE" "explicit high priority duplicate"
assert_file_contains "$CURRENT_PROFILE/meta/$LOW_HASH.json" \
  '"explicit": false' "explicit duplicate install keeps low dependency automatic"
assert_file_contains "$CURRENT_PROFILE/meta/$HIGH_HASH.json" \
  '"explicit": true' "explicit duplicate install records high package as explicit"
$APM --json list --installed \
  > /tmp/priority-installed-client-with-high-tool.json 2>&1 || {
  cat /tmp/priority-installed-client-with-high-tool.json
  fail "apm --json list --installed reports duplicate installed sources"
}
if $JQ -e '
  map(select(.name == "priority-tool")) as $matches
  | ($matches | length == 2)
    and (map(select(.name == "priority-client"
      and .registry == "low-priority"
      and .version == "1.0.0")) | length == 1)
    and ($matches
      | map(select(.registry == "low-priority"
        and .version == "9.0.0"
        and (.status | contains("installed"))))
      | length == 1)
    and ($matches
      | map(select(.registry == "high-priority"
        and .version == "2.0.0"
        and (.status | contains("installed"))))
      | length == 1)
' /tmp/priority-installed-client-with-high-tool.json >/dev/null; then
  pass "apm --json list --installed keeps both duplicate sources visible"
else
  cat /tmp/priority-installed-client-with-high-tool.json
  fail "apm --json list --installed keeps both duplicate sources visible"
fi

$APM --json hold priority-tool \
  > /tmp/priority-client-hold-high-tool.json 2>&1 || {
  cat /tmp/priority-client-hold-high-tool.json
  fail "apm --json hold selects explicit duplicate-name package"
}
if $JQ -e --arg store "$HIGH_STORE" '
  .action == "hold"
  and .status == "held"
  and .name == "priority-tool"
  and .registry == "high-priority"
  and .store_path == $store
  and .held == true
' /tmp/priority-client-hold-high-tool.json >/dev/null; then
  pass "duplicate-name hold selects the explicit high-priority package"
else
  cat /tmp/priority-client-hold-high-tool.json
  fail "duplicate-name hold should not hold the automatic low-priority dependency"
fi
assert_file_contains "$CURRENT_PROFILE/meta/$LOW_HASH.json" \
  '"held": false' "duplicate-name hold leaves low dependency unheld"
assert_file_contains "$CURRENT_PROFILE/meta/$HIGH_HASH.json" \
  '"held": true' "duplicate-name hold marks high explicit package held"
$APM --json held > /tmp/priority-client-held-high-tool.json 2>&1 || {
  cat /tmp/priority-client-held-high-tool.json
  fail "apm --json held reports explicit duplicate-name hold"
}
if $JQ -e --arg store "$HIGH_STORE" '
  length == 1
  and .[0].name == "priority-tool"
  and .[0].registry == "high-priority"
  and .[0].store_path == $store
' /tmp/priority-client-held-high-tool.json >/dev/null; then
  pass "held list reports only the high-priority duplicate"
else
  cat /tmp/priority-client-held-high-tool.json
  fail "held list should not include the automatic low-priority dependency"
fi

$APM --json reinstall priority-tool --dry-run \
  > /tmp/priority-client-reinstall-high-tool-dry-run.json 2>&1 || {
  cat /tmp/priority-client-reinstall-high-tool-dry-run.json
  fail "apm --json reinstall --dry-run preserves explicit duplicate source"
}
if $JQ -e --arg store "$HIGH_STORE" '
  .action == "reinstall"
  and .status == "planned"
  and .dry_run == true
  and (.roots | length == 1)
  and .roots[0].name == "priority-tool"
  and .roots[0].registry == "high-priority"
  and .roots[0].store_path == $store
' /tmp/priority-client-reinstall-high-tool-dry-run.json >/dev/null; then
  pass "duplicate-name reinstall dry-run preserves explicit high-priority source"
else
  cat /tmp/priority-client-reinstall-high-tool-dry-run.json
  fail "duplicate-name reinstall dry-run should not select low-priority dependency"
fi

$APM --json reinstall priority-tool --yes \
  > /tmp/priority-client-reinstall-high-tool.json 2>&1 || {
  cat /tmp/priority-client-reinstall-high-tool.json
  fail "apm --json reinstall preserves explicit duplicate source"
}
if $JQ -e --arg store "$HIGH_STORE" '
  .action == "reinstall"
  and .status == "reinstalled"
  and .dry_run == false
  and (.roots | length == 1)
  and .roots[0].registry == "high-priority"
  and .roots[0].store_path == $store
' /tmp/priority-client-reinstall-high-tool.json >/dev/null; then
  pass "duplicate-name reinstall preserves explicit high-priority source"
else
  cat /tmp/priority-client-reinstall-high-tool.json
  fail "duplicate-name reinstall should not switch to low-priority dependency"
fi
PRE_UPGRADE_DUPLICATE_GENERATION=$($JQ -r '.generation' \
  /tmp/priority-client-reinstall-high-tool.json)
assert_file_contains "$CURRENT_PROFILE/meta/$LOW_HASH.json" \
  '"explicit": false' "duplicate-name reinstall keeps low dependency automatic"
assert_file_contains "$CURRENT_PROFILE/meta/$LOW_HASH.json" \
  '"held": false' "duplicate-name reinstall keeps low dependency unheld"
assert_file_contains "$CURRENT_PROFILE/meta/$HIGH_HASH.json" \
  '"explicit": true' "duplicate-name reinstall keeps high package explicit"
assert_file_contains "$CURRENT_PROFILE/meta/$HIGH_HASH.json" \
  '"held": true' "duplicate-name reinstall preserves high package hold"
"$PROFILE_TOOL" > /tmp/priority-tool-after-reinstall-high.out
assert_file_contains /tmp/priority-tool-after-reinstall-high.out \
  "priority-tool 2.0.0 from high-priority" \
  "duplicate-name reinstall keeps high-priority executable active"

$APM --json unhold priority-tool \
  > /tmp/priority-client-unhold-high-tool.json 2>&1 || {
  cat /tmp/priority-client-unhold-high-tool.json
  fail "apm --json unhold selects explicit duplicate-name package"
}
if $JQ -e --arg store "$HIGH_STORE" '
  .action == "unhold"
  and .status == "unheld"
  and .name == "priority-tool"
  and .registry == "high-priority"
  and .store_path == $store
  and .held == false
' /tmp/priority-client-unhold-high-tool.json >/dev/null; then
  pass "duplicate-name unhold selects the explicit high-priority package"
else
  cat /tmp/priority-client-unhold-high-tool.json
  fail "duplicate-name unhold should not target the automatic low-priority dependency"
fi
assert_file_contains "$CURRENT_PROFILE/meta/$LOW_HASH.json" \
  '"held": false' "duplicate-name unhold leaves low dependency unheld"
assert_file_contains "$CURRENT_PROFILE/meta/$HIGH_HASH.json" \
  '"held": false' "duplicate-name unhold clears high explicit package hold"
$APM --json held > /tmp/priority-client-held-after-unhold.json 2>&1 || {
  cat /tmp/priority-client-held-after-unhold.json
  fail "apm --json held reports no duplicate holds after unhold"
}
if $JQ -e 'length == 0' \
  /tmp/priority-client-held-after-unhold.json >/dev/null; then
  pass "held list is empty after duplicate-name unhold"
else
  cat /tmp/priority-client-held-after-unhold.json
  fail "held list should be empty after duplicate-name unhold"
fi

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
