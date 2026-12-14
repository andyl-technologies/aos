# Phase 3 of the multi-registry priority VM test: unfiltered high-priority
# install, explicit source switch, and source-preserving reinstall.
# Embedded by tests/vm/apm/multi_registry.nix after _duplicate-upgrade-and-remove.bash.

run_priority_high_and_switch() {
export HOME=/tmp/priority-consumer
export USER=priorityuser
APM_CONFIG="$HOME/.config/apm"

mount -o remount,rw / || true
delete_store_path "$HIGH_STORE" "high-priority-tool"
delete_store_path "$SAME_HIGH_STORE" "high-priority-same-version-tool"
delete_store_path "$SWITCH_HIGH_STORE" "high-priority-switch-tool"
delete_store_path "$LOW_CLIENT_STORE" "low-priority-client"
delete_store_path "$LOW_STORE" "low-priority-tool"
delete_store_path "$SAME_LOW_STORE" "low-priority-same-version-tool"
delete_store_path "$SWITCH_LOW_STORE" "low-priority-switch-tool"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"

$APM install priority-tool --yes > /tmp/priority-install-high.out 2>&1 || {
  cat /tmp/priority-install-high.out
  fail "apm install downloads high priority package"
}
cat /tmp/priority-install-high.out
assert_file_contains /tmp/priority-install-high.out "Downloading" \
  "unfiltered install downloads the high priority NAR"
assert_file_contains /tmp/priority-install-high.out "Installed 1 package" \
  "unfiltered install updates profile"
assert_store_valid "$HIGH_STORE" "high priority tool"
PROFILE_TOOL="/var/lib/profiles/per-user/$USER/current/bin/priority-tool"
"$PROFILE_TOOL" > /tmp/priority-run-high.out
assert_file_contains /tmp/priority-run-high.out \
  "priority-tool 2.0.0 from high-priority" \
  "unfiltered install executes high priority package"
$APM list --installed > /tmp/priority-installed-high.out 2>&1
assert_file_contains /tmp/priority-installed-high.out \
  "priority-tool/high-priority 2.0.0" \
  "installed metadata records high priority registry"
if grep -q "priority-tool/low-priority" /tmp/priority-installed-high.out; then
  cat /tmp/priority-installed-high.out
  fail "unfiltered install should not install lower priority duplicate"
else
  pass "unfiltered install excludes lower priority duplicate"
fi
$APM --json list --installed > /tmp/priority-installed-high.json 2>&1 || {
  cat /tmp/priority-installed-high.json
  fail "apm --json list --installed reports high priority install"
}
if $JQ -e '
  map(select(.name == "priority-tool")) as $matches
  | ($matches | length == 1)
    and $matches[0].registry == "high-priority"
    and $matches[0].version == "2.0.0"
    and ($matches[0].status | contains("installed"))
' /tmp/priority-installed-high.json >/dev/null; then
  pass "apm --json list --installed records high priority source"
else
  cat /tmp/priority-installed-high.json
  fail "apm --json list --installed records high priority source"
fi

$APM install switch-tool --yes > /tmp/switch-install-high.out 2>&1 || {
  cat /tmp/switch-install-high.out
  fail "apm install downloads high priority switch-tool"
}
cat /tmp/switch-install-high.out
assert_file_contains /tmp/switch-install-high.out "Downloading" \
  "unfiltered switch-tool install downloads high priority NAR"
assert_store_valid "$SWITCH_HIGH_STORE" "high priority switch-tool"
CURRENT_PROFILE="/var/lib/profiles/per-user/$USER/current"
if [ -L "$CURRENT_PROFILE/usr/$SWITCH_HIGH_HASH" ]; then
  pass "unfiltered switch-tool install records high priority profile root"
else
  fail "unfiltered switch-tool install should root the high priority package"
fi
PROFILE_SWITCH_TOOL="/var/lib/profiles/per-user/$USER/current/bin/switch-tool"
"$PROFILE_SWITCH_TOOL" > /tmp/switch-run-high.out
assert_file_contains /tmp/switch-run-high.out \
  "switch-tool 1.0.0 from high-priority" \
  "unfiltered switch-tool install executes high priority package"
$APM hold switch-tool > /tmp/switch-hold-high.out 2>&1 || {
  cat /tmp/switch-hold-high.out
  fail "apm hold marks high priority switch-tool held"
}
cat /tmp/switch-hold-high.out
assert_file_contains /tmp/switch-hold-high.out "set on hold" \
  "apm hold reports high priority switch-tool hold"
$APM held > /tmp/switch-held-high.out 2>&1 || {
  cat /tmp/switch-held-high.out
  fail "apm held lists high priority switch-tool"
}
assert_file_contains /tmp/switch-held-high.out \
  "switch-tool 1.0.0 (high-priority)" \
  "held list reports high priority switch-tool before source switch"

$APM install switch-tool --registry low-priority --yes \
  > /tmp/switch-install-low.out 2>&1 || {
  cat /tmp/switch-install-low.out
  fail "apm install --registry switches installed package source"
}
cat /tmp/switch-install-low.out
assert_file_contains /tmp/switch-install-low.out "Downloading" \
  "source switch downloads lower priority NAR"
assert_store_valid "$SWITCH_LOW_STORE" "low priority switch-tool"
"$PROFILE_SWITCH_TOOL" > /tmp/switch-run-low.out
assert_file_contains /tmp/switch-run-low.out \
  "switch-tool 1.0.0 from low-priority" \
  "source switch profile executable comes from selected registry"
assert_file_contains "$CURRENT_PROFILE/meta/$SWITCH_LOW_HASH.json" \
  '"held": true' "source switch preserves held metadata"
$APM held > /tmp/switch-held-low.out 2>&1 || {
  cat /tmp/switch-held-low.out
  fail "apm held lists selected registry switch-tool after source switch"
}
assert_file_contains /tmp/switch-held-low.out \
  "switch-tool 1.0.0 (low-priority)" \
  "held list follows selected registry after source switch"
if [ -L "$CURRENT_PROFILE/usr/$SWITCH_LOW_HASH" ]; then
  pass "source switch records selected registry profile root"
else
  fail "source switch should root the selected registry package"
fi
if [ -L "$CURRENT_PROFILE/usr/$SWITCH_HIGH_HASH" ]; then
  fail "source switch should drop previous registry profile root"
else
  pass "source switch drops previous registry profile root"
fi
$APM list --installed > /tmp/switch-installed-low.out 2>&1
assert_file_contains /tmp/switch-installed-low.out \
  "switch-tool/low-priority 1.0.0" \
  "source switch records selected registry metadata"
if $GREP -q "switch-tool/high-priority" /tmp/switch-installed-low.out; then
  cat /tmp/switch-installed-low.out
  fail "source switch should drop previous registry metadata"
else
  pass "source switch drops previous registry metadata"
fi
$APM --json list --installed > /tmp/switch-installed-low.json 2>&1 || {
  cat /tmp/switch-installed-low.json
  fail "apm --json list --installed reports selected source switch"
}
if $JQ -e '
  map(select(.name == "switch-tool")) as $matches
  | ($matches | length == 1)
    and $matches[0].registry == "low-priority"
    and $matches[0].version == "1.0.0"
    and ($matches[0].status | contains("installed"))
    and ($matches[0].status | contains("held"))
' /tmp/switch-installed-low.json >/dev/null; then
  pass "apm --json list --installed follows selected registry after source switch"
else
  cat /tmp/switch-installed-low.json
  fail "apm --json list --installed follows selected registry after source switch"
fi

rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM reinstall switch-tool --yes > /tmp/switch-reinstall-low-source.out 2>&1 || {
  cat /tmp/switch-reinstall-low-source.out
  fail "apm reinstall preserves selected registry source"
}
cat /tmp/switch-reinstall-low-source.out
assert_file_contains /tmp/switch-reinstall-low-source.out "Downloading" \
  "source-preserving reinstall downloads selected lower priority NAR"
assert_file_contains /tmp/switch-reinstall-low-source.out "Reinstalled 1 package" \
  "source-preserving reinstall creates repair generation"
"$PROFILE_SWITCH_TOOL" > /tmp/switch-run-low-after-reinstall.out
assert_file_contains /tmp/switch-run-low-after-reinstall.out \
  "switch-tool 1.0.0 from low-priority" \
  "plain reinstall keeps selected registry executable"
assert_file_contains "$CURRENT_PROFILE/meta/$SWITCH_LOW_HASH.json" \
  '"held": true' "plain reinstall preserves held metadata"
$APM held > /tmp/switch-held-low-after-reinstall.out 2>&1 || {
  cat /tmp/switch-held-low-after-reinstall.out
  fail "apm held lists selected registry switch-tool after reinstall"
}
assert_file_contains /tmp/switch-held-low-after-reinstall.out \
  "switch-tool 1.0.0 (low-priority)" \
  "held list follows selected registry after reinstall"
if [ -L "$CURRENT_PROFILE/usr/$SWITCH_LOW_HASH" ]; then
  pass "plain reinstall keeps selected registry profile root"
else
  fail "plain reinstall should keep selected registry profile root"
fi
if [ -L "$CURRENT_PROFILE/usr/$SWITCH_HIGH_HASH" ]; then
  fail "plain reinstall should not restore higher priority duplicate"
else
  pass "plain reinstall does not restore higher priority duplicate"
fi
$APM list --installed > /tmp/switch-installed-after-reinstall.out 2>&1
assert_file_contains /tmp/switch-installed-after-reinstall.out \
  "switch-tool/low-priority 1.0.0" \
  "plain reinstall keeps selected registry metadata"
if $GREP -q "switch-tool/high-priority" /tmp/switch-installed-after-reinstall.out; then
  cat /tmp/switch-installed-after-reinstall.out
  fail "plain reinstall should not restore high priority metadata"
else
  pass "plain reinstall keeps high priority metadata absent"
fi
}
