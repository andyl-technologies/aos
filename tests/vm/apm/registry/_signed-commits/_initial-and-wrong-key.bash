# Phase 1 of the signed-commits VM test: trusted v1 release and install,
# wrong-key v2 rejection, and trusted v3 recovery upgrade.
# Embedded by tests/vm/apm/registry/signed-commits.nix after _helpers.bash.

echo "==> Maintainer: release signed-tool 1.0.0 with trusted commit key"
$APR create signed-reg --trust-key "$TRUST_KEY" --trust-key-id initial \
  --key "$GOOD_KEY"
register_publish_key signed-reg initial "$GOOD_KEY"
REG_DIR="$REG_STORAGE/signed-reg"
DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
assert_file_contains "$REG_DIR/keys.toml" 'id = "initial"' \
  "registry records initial commit signing key id"
assert_file_contains "$REG_DIR/keys.toml" "$TRUST_KEY" \
  "registry records initial commit signing key value"

git init --bare --object-format=sha256 /tmp/signed-origin.git
git -C /tmp/signed-origin.git symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
git -C "$REG_DIR" remote add origin /tmp/signed-origin.git

"$IP" link set lo up || true
"$IP" addr add 127.0.0.1/8 dev lo 2>/dev/null || true

nix --extra-experimental-features nix-command key generate-secret \
  --key-name signed-cache > /tmp/signed-cache.sec

release_signed_tool 1.0.0 "$TOOL_V1_STORE" initial v1
assert_file_exists "/tmp/signed-cache/$TOOL_V1_HASH.narinfo" \
  "static cache has signed-tool v1 narinfo"
assert_file_exists "/tmp/signed-cache/$TOOL_V1_DEP_HASH.narinfo" \
  "static cache has signed-tool v1 dependency narinfo"
assert_file_contains "$REG_DIR/registry.toml" \
  "http://127.0.0.1:18106" "registry records signed cache URL"
assert_file_exists "$REG_DIR/tuf/root.json" \
  "release seals TUF root metadata into the registry tree"
git -C "$REG_DIR" cat-file -p HEAD > /tmp/signed-head-v1.object
assert_file_contains /tmp/signed-head-v1.object \
  "BEGIN SSH SIGNATURE" "release commit v1 carries SSH signature"
push_branch

PYTHONUNBUFFERED=1 python3 -m http.server 18106 --bind 127.0.0.1 \
  --directory /tmp/signed-cache > /tmp/signed-cache-http.log 2>&1 &
CACHE_PID=$!
if wait_for_cache_server 18106; then
  pass "signed static cache HTTP server started"
else
  cat /tmp/signed-cache-http.log || true
  fail "signed static cache HTTP server started"
fi

echo "==> Consumer: add trusted signed registry and install v1"
export HOME=/tmp/signed-consumer
export USER=signeduser
APM_CONFIG="$HOME/.config/apm"
mkdir -p "$HOME"

$APM registry add file:///tmp/signed-origin.git \
  --name signed-reg \
  --branch "$DEFAULT_BRANCH" \
  --trust-key "$TRUST_KEY" > /tmp/signed-add.out 2>&1 || {
  cat /tmp/signed-add.out
  fail "apm registry add syncs trusted signed registry"
}
cat /tmp/signed-add.out
assert_file_contains /tmp/signed-add.out "Signing.*trusted key.*pinned" \
  "registry add reports pinned signing key"
CONFIG_FILE="$APM_CONFIG/registries.d/signed-reg.toml"
assert_file_contains "$CONFIG_FILE" "required = true" \
  "consumer config requires signed commits"
assert_file_contains "$CONFIG_FILE" "$TRUST_KEY" \
  "consumer config stores trusted signing key"
assert_file_contains "$HOME/.local/share/apm/registries/signed-reg/registry.toml" \
  "http://127.0.0.1:18106" "signed registry sync materializes cache endpoint"
assert_file_contains "$HOME/.local/share/apm/registries/signed-reg/keys.toml" \
  'id = "initial"' "signed registry sync materializes initial trust roster"
assert_file_contains "$HOME/.local/share/apm/registries/signed-reg/keys.toml" \
  "$TRUST_KEY" "signed registry sync materializes initial trust key"

$APM search signed-tool --registry signed-reg > /tmp/signed-search-v1.out 2>&1 || {
  cat /tmp/signed-search-v1.out
  fail "apm search sees trusted signed v1"
}
assert_file_contains /tmp/signed-search-v1.out "1.0.0" \
  "trusted signed registry exposes v1"

delete_store_path "$TOOL_V1_STORE" "signed-tool-v1"
delete_store_path "$TOOL_V1_DEP_STORE" "signed-leaf-v1"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM install signed-tool --registry signed-reg --yes \
  > /tmp/signed-install-v1.out 2>&1 || {
  cat /tmp/signed-install-v1.out
  fail "apm install downloads trusted signed v1"
}
cat /tmp/signed-install-v1.out
assert_file_contains /tmp/signed-install-v1.out "Downloading 2 NAR" \
  "apm install downloads signed v1 closure"
assert_store_valid "$TOOL_V1_STORE" "signed-tool-v1"
assert_store_valid "$TOOL_V1_DEP_STORE" "signed-leaf-v1"
PROFILE_TOOL="/var/lib/profiles/per-user/$USER/current/bin/signed-tool"
"$PROFILE_TOOL" > /tmp/signed-run-v1.out
assert_file_contains /tmp/signed-run-v1.out \
  "^signed-tool 1.0.0 via signed-leaf 1.0.0$" \
  "trusted signed v1 executable runs through dependency"

echo "==> Maintainer: release v2 sealed by the trusted key, commit re-signed wrong"
export HOME=/tmp
export USER=root
APM_CONFIG="$HOME/.config/apm"
# Seal v2's TUF with the trusted key, then re-sign only the commit with an
# untrusted key: the tree (and TUF metadata) stay valid, isolating the
# rejection to the commit signature.
release_signed_tool 2.0.0 "$TOOL_V2_STORE" initial v2-bad --previous 1.0.0
assert_file_exists "/tmp/signed-cache/$TOOL_V2_HASH.narinfo" \
  "static cache has signed-tool v2 narinfo"
assert_file_exists "/tmp/signed-cache/$TOOL_V2_DEP_HASH.narinfo" \
  "static cache has signed-tool v2 dependency narinfo"
amend_commit "$BAD_KEY" v2-bad
push_branch

echo "==> Consumer: reject wrong-key registry update"
export HOME=/tmp/signed-consumer
export USER=signeduser
APM_CONFIG="$HOME/.config/apm"
if $APM update --registry signed-reg > /tmp/signed-update-bad.out 2>&1; then
  cat /tmp/signed-update-bad.out
  fail "apm update should reject commit signed by wrong key"
else
  cat /tmp/signed-update-bad.out
  pass "apm update rejects commit signed by wrong key"
fi
assert_file_contains /tmp/signed-update-bad.out \
  "commit signature verification failed" \
  "wrong-key update reports signature verification failure"
$APM search signed-tool --registry signed-reg > /tmp/signed-search-after-bad.out 2>&1 || {
  cat /tmp/signed-search-after-bad.out
  fail "apm search still works after rejected signed update"
}
assert_file_contains /tmp/signed-search-after-bad.out "1.0.0" \
  "rejected signed update leaves v1 metadata active"
assert_file_not_contains /tmp/signed-search-after-bad.out "2.0.0" \
  "rejected signed update does not expose wrong-key v2"
"$PROFILE_TOOL" > /tmp/signed-run-after-bad.out
assert_file_contains /tmp/signed-run-after-bad.out \
  "^signed-tool 1.0.0 via signed-leaf 1.0.0$" \
  "wrong-key update leaves installed v1 active"

echo "==> Maintainer: release v3 sealed and signed by the trusted key"
export HOME=/tmp
export USER=root
APM_CONFIG="$HOME/.config/apm"
release_signed_tool 3.0.0 "$TOOL_V3_STORE" initial v3-good --previous 2.0.0
assert_file_exists "/tmp/signed-cache/$TOOL_V3_HASH.narinfo" \
  "static cache has signed-tool v3 narinfo"
assert_file_exists "/tmp/signed-cache/$TOOL_V3_DEP_HASH.narinfo" \
  "static cache has signed-tool v3 dependency narinfo"
push_branch

echo "==> Consumer: recover on trusted signed update and upgrade"
export HOME=/tmp/signed-consumer
export USER=signeduser
APM_CONFIG="$HOME/.config/apm"
delete_store_path "$TOOL_V3_STORE" "signed-tool-v3"
delete_store_path "$TOOL_V3_DEP_STORE" "signed-leaf-v3"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM update --registry signed-reg > /tmp/signed-update-good.out 2>&1 || {
  cat /tmp/signed-update-good.out
  fail "apm update accepts trusted signed v3"
}
cat /tmp/signed-update-good.out
$APM list --upgradable > /tmp/signed-upgradable-v3.out 2>&1 || {
  cat /tmp/signed-upgradable-v3.out
  fail "apm list --upgradable sees trusted v3"
}
assert_file_contains /tmp/signed-upgradable-v3.out "signed-tool" \
  "trusted signed v3 update names package"
assert_file_contains /tmp/signed-upgradable-v3.out "3.0.0" \
  "trusted signed v3 update reports candidate"

$APM upgrade signed-tool --yes > /tmp/signed-upgrade-v3.out 2>&1 || {
  cat /tmp/signed-upgrade-v3.out
  fail "apm upgrade downloads trusted signed v3"
}
cat /tmp/signed-upgrade-v3.out
assert_file_contains /tmp/signed-upgrade-v3.out "Downloading 2 NAR" \
  "apm upgrade downloads signed v3 closure"
assert_store_valid "$TOOL_V3_STORE" "signed-tool-v3"
assert_store_valid "$TOOL_V3_DEP_STORE" "signed-leaf-v3"
"$PROFILE_TOOL" > /tmp/signed-run-v3.out
assert_file_contains /tmp/signed-run-v3.out \
  "^signed-tool 3.0.0 via signed-leaf 3.0.0$" \
  "trusted signed v3 executable runs through dependency"
