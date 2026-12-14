# Phase 4 of the multi-registry priority VM test: registry-filtered low-priority
# install, depends/rdepends, same-version policy, upgradable check, and teardown.
# Embedded by tests/vm/apm/multi_registry.nix after _high-priority-and-switch.bash.

run_priority_low_and_policy() {
export HOME=/tmp/priority-filter-consumer
export USER=priorityfilter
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
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"

$APM install priority-tool --registry low-priority --yes \
  > /tmp/priority-install-low.out 2>&1 || {
  cat /tmp/priority-install-low.out
  fail "apm install --registry downloads selected lower priority package"
}
cat /tmp/priority-install-low.out
assert_file_contains /tmp/priority-install-low.out "Downloading" \
  "registry-filtered install downloads the lower priority NAR"
assert_store_valid "$LOW_STORE" "low priority tool"
PROFILE_TOOL="/var/lib/profiles/per-user/$USER/current/bin/priority-tool"
"$PROFILE_TOOL" > /tmp/priority-run-low.out
assert_file_contains /tmp/priority-run-low.out \
  "priority-tool 9.0.0 from low-priority" \
  "registry-filtered install executes lower priority package"
$APM list --installed > /tmp/priority-installed-low.out 2>&1
assert_file_contains /tmp/priority-installed-low.out \
  "priority-tool/low-priority 9.0.0" \
  "registry-filtered install records selected registry"
$APM --json list --installed --registry low-priority \
  > /tmp/priority-installed-low.json 2>&1 || {
  cat /tmp/priority-installed-low.json
  fail "apm --json list --installed --registry reports selected lower priority install"
}
if $JQ -e '
  length == 1
  and .[0].name == "priority-tool"
  and .[0].registry == "low-priority"
  and .[0].version == "9.0.0"
  and (.[0].status | contains("installed"))
' /tmp/priority-installed-low.json >/dev/null; then
  pass "apm --json list --installed --registry filters to selected lower priority install"
else
  cat /tmp/priority-installed-low.json
  fail "apm --json list --installed --registry filters to selected lower priority install"
fi

$APM depends priority-tool > /tmp/priority-depends-low.out 2>&1 || {
  cat /tmp/priority-depends-low.out
  fail "apm depends uses installed lower priority duplicate"
}
cat /tmp/priority-depends-low.out
assert_file_contains /tmp/priority-depends-low.out \
  "priority-tool (9.0.0).*\\[low-priority, installed\\]" \
  "depends reports installed lower priority duplicate root"
if $GREP -q "priority-tool (2.0.0)" /tmp/priority-depends-low.out; then
  cat /tmp/priority-depends-low.out
  fail "depends should not report higher priority duplicate for installed package"
else
  pass "depends does not report higher priority duplicate for installed package"
fi

$APM install priority-client --registry low-priority --yes \
  > /tmp/priority-install-client.out 2>&1 || {
  cat /tmp/priority-install-client.out
  fail "apm install downloads lower priority client package"
}
cat /tmp/priority-install-client.out
assert_file_contains /tmp/priority-install-client.out "Downloading" \
  "registry-filtered install downloads the lower priority client NAR"
assert_store_valid "$LOW_CLIENT_STORE" "low priority client"
PROFILE_CLIENT="/var/lib/profiles/per-user/$USER/current/bin/priority-client"
"$PROFILE_CLIENT" > /tmp/priority-run-client.out
assert_file_contains /tmp/priority-run-client.out \
  "priority-tool 9.0.0 from low-priority" \
  "lower priority client executes against its registry dependency"

$APM rdepends priority-tool > /tmp/priority-rdepends-low.out 2>&1 || {
  cat /tmp/priority-rdepends-low.out
  fail "apm rdepends handles installed lower priority dependency target"
}
cat /tmp/priority-rdepends-low.out
assert_file_contains /tmp/priority-rdepends-low.out \
  "priority-client (1.0.0)" \
  "rdepends follows installed dependency target instead of higher priority duplicate"

$APM install same-version-tool --registry low-priority --yes \
  > /tmp/same-version-install-low.out 2>&1 || {
  cat /tmp/same-version-install-low.out
  fail "apm install --registry downloads selected same-version package"
}
cat /tmp/same-version-install-low.out
assert_file_contains /tmp/same-version-install-low.out "Downloading" \
  "registry-filtered install downloads the same-version low priority NAR"
assert_store_valid "$SAME_LOW_STORE" "low priority same-version tool"
PROFILE_SAME_TOOL="/var/lib/profiles/per-user/$USER/current/bin/same-version-tool"
"$PROFILE_SAME_TOOL" > /tmp/same-version-run-low.out
assert_file_contains /tmp/same-version-run-low.out \
  "same-version-tool 1.0.0 from low-priority" \
  "registry-filtered install executes selected same-version package"

$APM policy same-version-tool > /tmp/same-version-policy-low.out 2>&1 || {
  cat /tmp/same-version-policy-low.out
  fail "apm policy handles same-version duplicate registry package"
}
cat /tmp/same-version-policy-low.out
assert_file_contains /tmp/same-version-policy-low.out \
  "\*\*\* 1.0.0  100  low-priority" \
  "policy marks the installed low-priority same-version candidate"
if $GREP -Eq '^ \*\*\* 1\.0\.0  900  high-priority$' \
  /tmp/same-version-policy-low.out; then
  cat /tmp/same-version-policy-low.out
  fail "policy should not mark the high-priority duplicate as installed"
else
  pass "policy does not mark the uninstalled same-version high-priority candidate"
fi
$APM --json policy same-version-tool > /tmp/same-version-policy-low.json 2>&1 || {
  cat /tmp/same-version-policy-low.json
  fail "apm --json policy handles same-version duplicate registry package"
}
if $JQ -e '
  .package == "same-version-tool"
  and .installed == "1.0.0"
  and .candidate == "1.0.0"
  and (.versions | length == 2)
  and (.versions[0].registry == "high-priority")
  and (.versions[0].priority == 900)
  and (.versions[0].installed == false)
  and (.versions[1].registry == "low-priority")
  and (.versions[1].priority == 100)
  and (.versions[1].installed == true)
' /tmp/same-version-policy-low.json >/dev/null; then
  pass "apm --json policy marks only the installed same-version source"
else
  cat /tmp/same-version-policy-low.json
  fail "apm --json policy marks only the installed same-version source"
fi

$APM list --upgradable > /tmp/priority-upgradable-low.out 2>&1 || {
  cat /tmp/priority-upgradable-low.out
  fail "apm list --upgradable handles same-name lower priority install"
}
if grep -q "priority-tool" /tmp/priority-upgradable-low.out; then
  cat /tmp/priority-upgradable-low.out
  fail "lower priority install should not upgrade across registries"
else
  pass "lower priority install is not upgraded across registries"
fi

kill "$LOW_CACHE_PID" "$HIGH_CACHE_PID" 2>/dev/null || true
wait "$LOW_CACHE_PID" "$HIGH_CACHE_PID" 2>/dev/null || true
check_fail
}
