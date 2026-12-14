# Phase 2a of the multi-registry priority VM test: duplicate-name install,
# hold/unhold, and reinstall.
# Embedded by tests/vm/apm/multi_registry.nix after _setup-and-discovery.bash.

run_priority_duplicate_install_and_hold() {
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
}
