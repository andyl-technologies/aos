# Phase 2 of the channel workflow VM test: v2.0.0 partition rollout, v3.0.0
# direct channel advance, consumer upgrades, and server cleanup.
# Embedded by tests/vm/apm/registry/channels.nix after _publish-and-v1-install.bash.

as_maintainer
$APR release 2.0.0 \
  --registry chan-reg \
  --store-path "$TOOL_V2_STORE" \
  --name channel-tool \
  --description "Channel workflow tool" \
  --license MIT \
  --maintainer channel@example.invalid \
  --previous 1.0.0 \
  --key-id initial \
  --cache-url http://127.0.0.1:18091 \
  --upload-url file:///tmp/channel-cache \
  --channel stable \
  --partitions "$BUCKET" \
  > /tmp/channel-release-v2.out 2>&1 || {
  cat /tmp/channel-release-v2.out
  fail "apr release advances consumer channel partition"
}
cat /tmp/channel-release-v2.out
assert_file_contains /tmp/channel-release-v2.out \
  "Advanced channel 'stable' 1 partition(s) to 2.0.0" \
  "apr release advances selected channel partition"
assert_file_exists "/tmp/channel-cache/$TOOL_V2_HASH.narinfo" \
  "static cache has channel-tool v2 narinfo"
assert_file_exists "/tmp/channel-cache/$TOOL_V2_DEP_HASH.narinfo" \
  "static cache has channel-tool v2 dependency narinfo"
$APR channel status stable --registry chan-reg > /tmp/channel-status-v2.out 2>&1
assert_file_contains /tmp/channel-status-v2.out "2.0.0" \
  "channel status reports v2 frontier"
assert_file_contains /tmp/channel-status-v2.out "1/256" \
  "channel status reports one v2 partition"
$APR --json channel status stable --registry chan-reg \
  > /tmp/channel-status-v2.json 2>&1 || {
  cat /tmp/channel-status-v2.json
  fail "apr --json channel status reports advanced channel"
}
"$JQ" -e \
  '.channel == "stable"
    and .frontier == "2.0.0"
    and .missing_partitions == 0
    and (.versions | any(.version == "2.0.0" and .partitions == 1))
    and (.versions | any(.version == "1.0.0" and .partitions == 255))' \
  /tmp/channel-status-v2.json >/dev/null || {
  cat /tmp/channel-status-v2.json
  fail "apr --json channel status reports advanced partition counts"
}
pass "apr --json channel status reports advanced partition counts"

as_consumer
delete_store_path "$TOOL_V2_STORE" "v2"
delete_store_path "$TOOL_V2_DEP_STORE" "v2-dep"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"

$APM update --registry chan-reg > /tmp/channel-update-v2.out 2>&1 || {
  cat /tmp/channel-update-v2.out
  fail "apm update follows advanced channel partition"
}
cat /tmp/channel-update-v2.out
assert_file_contains "$CONSUMER_CONFIG" 'floor = "2.0.0"' \
  "channel update raises consumer semver floor"
$APM list --upgradable > /tmp/channel-upgradable.out 2>&1 || {
  cat /tmp/channel-upgradable.out
  fail "apm list --upgradable sees channel upgrade"
}
assert_file_contains /tmp/channel-upgradable.out "channel-tool" \
  "channel upgrade candidate names package"
assert_file_contains /tmp/channel-upgradable.out "2.0.0" \
  "channel upgrade candidate shows v2"

$APM upgrade channel-tool --yes > /tmp/channel-upgrade.out 2>&1 || {
  cat /tmp/channel-upgrade.out
  fail "apm upgrade downloads and activates channel v2"
}
cat /tmp/channel-upgrade.out
assert_file_contains /tmp/channel-upgrade.out "Downloading 2 NAR" \
  "apm upgrade downloads v2 root and dependency NARs"
assert_file_contains /tmp/channel-upgrade.out "Upgraded 1 package" \
  "apm upgrade activates channel v2"
"$PROFILE_TOOL" > /tmp/channel-tool-v2.out
assert_file_contains /tmp/channel-tool-v2.out \
  "^closure-root 2.0.0 via closure-leaf 2.0.0$" \
  "upgraded v2 channel closure executes with its dependency"

as_maintainer
$APR release 3.0.0 \
  --registry chan-reg \
  --store-path "$TOOL_V3_STORE" \
  --name channel-tool \
  --description "Channel workflow tool" \
  --license MIT \
  --maintainer channel@example.invalid \
  --previous 2.0.0 \
  --key-id initial \
  --cache-url http://127.0.0.1:18091 \
  --upload-url file:///tmp/channel-cache \
  > /tmp/channel-release-v3.out 2>&1 || {
  cat /tmp/channel-release-v3.out
  fail "apr release creates v3 before direct channel advance"
}
cat /tmp/channel-release-v3.out
assert_file_contains /tmp/channel-release-v3.out \
  "Created signed tag '3.0.0'" \
  "apr release creates signed v3 tag"
assert_file_exists "/tmp/channel-cache/$TOOL_V3_HASH.narinfo" \
  "static cache has channel-tool v3 narinfo"
assert_file_exists "/tmp/channel-cache/$TOOL_V3_DEP_HASH.narinfo" \
  "static cache has channel-tool v3 dependency narinfo"

if $APR channel advance stable 3.0.0 \
  --registry chan-reg \
  --key-id initial \
  --count 1 \
  --partitions "$BUCKET" \
  > /tmp/channel-advance-conflict.out 2>&1; then
  cat /tmp/channel-advance-conflict.out
  fail "apr channel advance should reject conflicting partition selectors"
else
  cat /tmp/channel-advance-conflict.out
  pass "apr channel advance rejects conflicting partition selectors"
fi
assert_file_contains /tmp/channel-advance-conflict.out \
  "use only one of --count or --partitions" \
  "apr channel advance explains selector conflict"

$APR channel advance stable 3.0.0 \
  --registry chan-reg \
  --key-id initial \
  --partitions "$BUCKET" \
  > /tmp/channel-advance-v3.out 2>&1 || {
  cat /tmp/channel-advance-v3.out
  fail "apr channel advance moves selected consumer partition"
}
cat /tmp/channel-advance-v3.out
assert_file_contains /tmp/channel-advance-v3.out \
  "Advanced channel 'stable' 1 partition(s) to 3.0.0" \
  "apr channel advance reports direct partition rollout"
$APR channel status stable --registry chan-reg > /tmp/channel-status-v3.out 2>&1
assert_file_contains /tmp/channel-status-v3.out "3.0.0" \
  "channel status reports v3 frontier after direct advance"
assert_file_contains /tmp/channel-status-v3.out "1/256" \
  "channel status keeps one v3 partition after direct advance"

as_consumer
delete_store_path "$TOOL_V3_STORE" "v3"
delete_store_path "$TOOL_V3_DEP_STORE" "v3-dep"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"

$APM update --registry chan-reg > /tmp/channel-update-v3.out 2>&1 || {
  cat /tmp/channel-update-v3.out
  fail "apm update follows direct channel advance"
}
cat /tmp/channel-update-v3.out
assert_file_contains "$CONSUMER_CONFIG" 'floor = "3.0.0"' \
  "direct channel advance raises consumer semver floor"
$APM list --upgradable > /tmp/channel-upgradable-v3.out 2>&1 || {
  cat /tmp/channel-upgradable-v3.out
  fail "apm list --upgradable sees direct channel advance"
}
assert_file_contains /tmp/channel-upgradable-v3.out "channel-tool" \
  "direct channel upgrade candidate names package"
assert_file_contains /tmp/channel-upgradable-v3.out "3.0.0" \
  "direct channel upgrade candidate shows v3"

$APM upgrade channel-tool --yes > /tmp/channel-upgrade-v3.out 2>&1 || {
  cat /tmp/channel-upgrade-v3.out
  fail "apm upgrade downloads and activates directly advanced v3"
}
cat /tmp/channel-upgrade-v3.out
assert_file_contains /tmp/channel-upgrade-v3.out "Downloading 2 NAR" \
  "apm upgrade downloads directly advanced v3 root and dependency NARs"
assert_file_contains /tmp/channel-upgrade-v3.out "Upgraded 1 package" \
  "apm upgrade activates directly advanced v3"
"$PROFILE_TOOL" > /tmp/channel-tool-v3.out
assert_file_contains /tmp/channel-tool-v3.out \
  "^closure-root 3.0.0 via closure-leaf 3.0.0$" \
  "upgraded v3 channel closure executes with its dependency"

kill "$ORIGIN_PID" "$CACHE_PID" 2>/dev/null || true
wait "$ORIGIN_PID" "$CACHE_PID" 2>/dev/null || true
check_fail
