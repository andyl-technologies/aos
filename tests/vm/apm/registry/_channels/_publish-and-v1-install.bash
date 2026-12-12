# Phase 1 of the channel workflow VM test: registry setup, dirty-tree check,
# v1.0.0 release, static origin/cache servers, and consumer v1 install.
# Embedded by tests/vm/apm/registry/channels.nix after fixture preamble and exports.

echo "==> Test: signed channel rollout, sync, install, and upgrade"

APM_STORE_LOG_PREFIX="channel"
MAINTAINER_HOME="/tmp"
CONSUMER_HOME="/tmp/channel-consumer"
APM_CONSUMER_USER="channeluser"

TOOL_V1_HASH=$(basename "$TOOL_V1_STORE" | cut -d- -f1)
TOOL_V1_DEP_HASH=$(basename "$TOOL_V1_DEP_STORE" | cut -d- -f1)
TOOL_V2_HASH=$(basename "$TOOL_V2_STORE" | cut -d- -f1)
TOOL_V2_DEP_HASH=$(basename "$TOOL_V2_DEP_STORE" | cut -d- -f1)
TOOL_V3_HASH=$(basename "$TOOL_V3_STORE" | cut -d- -f1)
TOOL_V3_DEP_HASH=$(basename "$TOOL_V3_DEP_STORE" | cut -d- -f1)
nix-store -q --references "$TOOL_V1_STORE" > /tmp/channel-v1-refs.out
assert_file_contains /tmp/channel-v1-refs.out "$TOOL_V1_DEP_STORE" \
  "channel v1 root has a real dependency closure"
nix-store -q --references "$TOOL_V2_STORE" > /tmp/channel-v2-refs.out
assert_file_contains /tmp/channel-v2-refs.out "$TOOL_V2_DEP_STORE" \
  "channel v2 root has a real dependency closure"
nix-store -q --references "$TOOL_V3_STORE" > /tmp/channel-v3-refs.out
assert_file_contains /tmp/channel-v3-refs.out "$TOOL_V3_DEP_STORE" \
  "channel v3 root has a real dependency closure"

ssh-keygen -q -t ed25519 -N "" -f /tmp/channel-release-key
CHANNEL_PUBLIC=$(cut -d ' ' -f2 < /tmp/channel-release-key.pub)
CHANNEL_TRUST_KEY="chan-reg:Ed25519:$CHANNEL_PUBLIC"

$APR create chan-reg --trust-key "$CHANNEL_TRUST_KEY" \
  --key /tmp/channel-release-key
REG_DIR="$REG_STORAGE/chan-reg"
register_publish_key chan-reg initial /tmp/channel-release-key
assert_file_contains "$REG_DIR/keys.toml" "chan-reg:Ed25519" \
  "registry records initial channel trust key"
{
  printf '[registry]\n'
  printf 'name = "chan-reg"\n'
  printf 'url = "file://%s"\n\n' "$REG_DIR"
  printf '[registry.signing_keys]\n'
  printf 'initial = "/tmp/channel-release-key"\n'
} > "$APM_CONFIG/registries.d/chan-reg.toml"

echo "local maintainer note" > "$REG_DIR/maintainer-notes.txt"
if $APR release 1.0.0 \
  --registry chan-reg \
  --store-path "$TOOL_V1_STORE" \
  --name channel-tool \
  --description "Channel workflow tool" \
  --license MIT \
  --maintainer channel@example.invalid \
  --key-id initial \
  --cache-url http://127.0.0.1:18091 \
  --upload-url file:///tmp/channel-cache \
  --channel stable \
  --init-channel \
  > /tmp/channel-release-dirty.out 2>&1; then
  cat /tmp/channel-release-dirty.out
  fail "apr release --store-path should refuse a dirty registry before publishing"
else
  cat /tmp/channel-release-dirty.out
  assert_file_contains /tmp/channel-release-dirty.out \
    "uncommitted changes" \
    "apr release --store-path reports dirty registry preflight"
fi
assert_file_not_exists "$REG_DIR/packages/c/channel-tool.toml" \
  "dirty release does not write package metadata"
if git -C "$REG_DIR" rev-parse "1.0.0^{tag}" >/tmp/channel-release-dirty-tag.out 2>&1; then
  cat /tmp/channel-release-dirty-tag.out
  fail "dirty release should not create a release tag"
else
  pass "dirty release does not create a release tag"
fi
if git -C "$REG_DIR" ls-tree -r --name-only HEAD | grep -q "maintainer-notes.txt"; then
  fail "dirty release should not commit unrelated maintainer scratch files"
else
  pass "dirty release leaves unrelated maintainer scratch files out of HEAD"
fi
rm -f "$REG_DIR/maintainer-notes.txt"

$APR release 1.0.0 \
  --registry chan-reg \
  --store-path "$TOOL_V1_STORE" \
  --name channel-tool \
  --description "Channel workflow tool" \
  --license MIT \
  --maintainer channel@example.invalid \
  --key-id initial \
  --cache-url http://127.0.0.1:18091 \
  --upload-url file:///tmp/channel-cache \
  --channel stable \
  --init-channel \
  > /tmp/channel-release-v1.out 2>&1 || {
  cat /tmp/channel-release-v1.out
  fail "apr release initializes signed channel"
}
cat /tmp/channel-release-v1.out
assert_file_contains /tmp/channel-release-v1.out \
  "Initialized channel 'stable' with 256/256 partitions on 1.0.0" \
  "apr release initializes every channel partition"
assert_file_exists "$REG_DIR/.git/channels/stable/00" \
  "channel partition object is written to static origin"
assert_file_contains "$REG_DIR/.git/channels/stable/00" \
  "BEGIN SSH SIGNATURE" "channel partition object is signed"

assert_file_exists "/tmp/channel-cache/$TOOL_V1_HASH.narinfo" \
  "static cache has channel-tool v1 narinfo"
assert_file_exists "/tmp/channel-cache/$TOOL_V1_DEP_HASH.narinfo" \
  "static cache has channel-tool v1 dependency narinfo"

$APR channel init canary 1.0.0 \
  --registry chan-reg \
  --key-id initial \
  > /tmp/channel-init-canary.out 2>&1 || {
  cat /tmp/channel-init-canary.out
  fail "apr channel init initializes canary channel with key id"
}
cat /tmp/channel-init-canary.out
assert_file_contains /tmp/channel-init-canary.out \
  "Initialized channel 'canary' with 256/256 partitions on 1.0.0" \
  "apr channel init reports direct channel initialization"
assert_file_exists "$REG_DIR/.git/channels/canary/00" \
  "direct channel init writes static partition object"
assert_file_contains "$REG_DIR/.git/channels/canary/00" \
  "BEGIN SSH SIGNATURE" "direct channel init signs partition object"
$APR channel status canary --registry chan-reg > /tmp/channel-status-canary.out 2>&1
assert_file_contains /tmp/channel-status-canary.out "1.0.0" \
  "direct channel init status reports release frontier"
assert_file_contains /tmp/channel-status-canary.out "256/256" \
  "direct channel init status reports full partition set"

"$IP" link set lo up || true
"$IP" addr add 127.0.0.1/8 dev lo 2>/dev/null || true

start_static_http_server "$REG_DIR/.git" 18090 /tmp/channel-origin-http.log
ORIGIN_PID=$HTTP_SERVER_PID
start_static_http_server /tmp/channel-cache 18091 /tmp/channel-cache-http.log
CACHE_PID=$HTTP_SERVER_PID
if wait_for_cache_server http://127.0.0.1:18090/info/refs \
  && wait_for_cache_server 18091 \
  && curl -sf http://127.0.0.1:18090/channels/stable/00 >/tmp/channel-00.tag; then
  pass "static origin and cache HTTP servers started"
else
  cat /tmp/channel-origin-http.log || true
  cat /tmp/channel-cache-http.log || true
  fail "static origin and cache HTTP servers started"
fi
curl -sf http://127.0.0.1:18090/channels/canary/00 \
  >/tmp/channel-canary-00.tag || {
  cat /tmp/channel-origin-http.log || true
  fail "direct channel init is served by static origin"
}
assert_file_contains /tmp/channel-canary-00.tag \
  "BEGIN SSH SIGNATURE" "static origin serves direct channel partition"

as_consumer

$APM registry add http://127.0.0.1:18090 \
  --name chan-reg \
  --channel stable \
  --trust-key "$CHANNEL_TRUST_KEY" \
  > /tmp/channel-add.out 2>&1 || {
  cat /tmp/channel-add.out
  fail "apm registry add syncs signed channel"
}
cat /tmp/channel-add.out
CONSUMER_CONFIG="$HOME/.config/apm/registries.d/chan-reg.toml"
assert_file_contains "$CONSUMER_CONFIG" 'channel = "stable"' \
  "consumer config records channel tracking"
assert_file_contains "$CONSUMER_CONFIG" 'public_key = "chan-reg:Ed25519:' \
  "consumer config records trusted signing key"
assert_file_contains "$CONSUMER_CONFIG" 'floor = "1.0.0"' \
  "initial channel sync records semver floor"
assert_file_contains "$CONSUMER_CONFIG" "bucket = " \
  "initial channel sync records rollout bucket"
BUCKET=$(grep '^bucket = ' "$CONSUMER_CONFIG" | cut -d= -f2 | tr -d ' ')
if [ -n "$BUCKET" ]; then
  pass "consumer rollout bucket is readable"
else
  fail "consumer rollout bucket is readable"
fi

$APM search channel-tool --registry chan-reg > /tmp/channel-search-v1.out 2>&1
assert_file_contains /tmp/channel-search-v1.out "1.0.0" \
  "consumer sees channel v1 package"
assert_file_contains "$HOME/.local/share/apm/registries/chan-reg/registry.toml" \
  "http://127.0.0.1:18091" "consumer syncs channel cache endpoint"

mount -o remount,rw / || true
delete_store_path "$TOOL_V1_STORE" "v1"
delete_store_path "$TOOL_V1_DEP_STORE" "v1-dep"

$APM install channel-tool --registry chan-reg --yes \
  > /tmp/channel-install-v1.out 2>&1 || {
  cat /tmp/channel-install-v1.out
  fail "apm install downloads channel v1"
}
cat /tmp/channel-install-v1.out
assert_file_contains /tmp/channel-install-v1.out "Downloading 2 NAR" \
  "apm install downloads v1 root and dependency NARs"
PROFILE_TOOL="/var/lib/profiles/per-user/$USER/current/bin/closure-root"
"$PROFILE_TOOL" > /tmp/channel-tool-v1.out
assert_file_contains /tmp/channel-tool-v1.out \
  "^closure-root 1.0.0 via closure-leaf 1.0.0$" \
  "installed v1 channel closure executes with its dependency"
