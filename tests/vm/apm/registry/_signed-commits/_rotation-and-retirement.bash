# Phase 2 of the signed-commits VM test: roster rotation (v4/v5), initial
# key retirement with TUF root rotation, and forged retired-key rejection.
# Embedded by tests/vm/apm/registry/signed-commits.nix after _initial-and-wrong-key.bash.

echo "==> Maintainer: rotate trust roster to add a new signing key, release v4"
export HOME=/tmp
export USER=root
APM_CONFIG="$HOME/.config/apm"
# Add the next key to the roster in a commit signed by the still-trusted
# initial key, then re-seal + publish v4 on top. The consumer accepts the
# rotation because it is delivered by a currently-trusted key.
$APR keys add next "$NEXT_TRUST_KEY" --registry signed-reg \
  --key "$GOOD_KEY" > /tmp/signed-keys-add-next.out 2>&1 || {
  cat /tmp/signed-keys-add-next.out
  fail "apr keys add next succeeds"
}
cat /tmp/signed-keys-add-next.out
assert_file_contains "$REG_DIR/keys.toml" 'id = "next"' \
  "registry records next commit signing key id"
assert_file_contains "$REG_DIR/keys.toml" "$NEXT_TRUST_KEY" \
  "registry records next commit signing key value"
release_signed_tool 4.0.0 "$TOOL_V4_STORE" initial v4 --previous 3.0.0
assert_file_exists "/tmp/signed-cache/$TOOL_V4_HASH.narinfo" \
  "static cache has signed-tool v4 narinfo"
push_branch

echo "==> Consumer: accept roster rotation and upgrade to v4"
export HOME=/tmp/signed-consumer
export USER=signeduser
APM_CONFIG="$HOME/.config/apm"
delete_store_path "$TOOL_V4_STORE" "signed-tool-v4"
delete_store_path "$TOOL_V4_DEP_STORE" "signed-leaf-v4"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM update --registry signed-reg > /tmp/signed-update-rotate.out 2>&1 || {
  cat /tmp/signed-update-rotate.out
  fail "apm update accepts roster rotation signed by existing key"
}
cat /tmp/signed-update-rotate.out
assert_file_contains "$HOME/.local/share/apm/registries/signed-reg/keys.toml" \
  'id = "next"' "consumer materializes rotated trust key id"
assert_file_contains "$HOME/.local/share/apm/registries/signed-reg/keys.toml" \
  "$NEXT_TRUST_KEY" "consumer materializes rotated trust key value"
$APM upgrade signed-tool --yes > /tmp/signed-upgrade-v4.out 2>&1 || {
  cat /tmp/signed-upgrade-v4.out
  fail "apm upgrade downloads signed v4"
}
cat /tmp/signed-upgrade-v4.out
assert_file_contains /tmp/signed-upgrade-v4.out "Downloading 2 NAR" \
  "apm upgrade downloads signed v4 closure"
assert_store_valid "$TOOL_V4_STORE" "signed-tool-v4"
assert_store_valid "$TOOL_V4_DEP_STORE" "signed-leaf-v4"
"$PROFILE_TOOL" > /tmp/signed-run-v4.out
assert_file_contains /tmp/signed-run-v4.out \
  "^signed-tool 4.0.0 via signed-leaf 4.0.0$" \
  "rotated-roster v4 executable runs through dependency"

echo "==> Maintainer: release v5 with a commit signed by the rotated key"
export HOME=/tmp
export USER=root
APM_CONFIG="$HOME/.config/apm"
# Seal v5 with the trusted initial key, then re-sign the commit with the
# rotated next key (now an active roster member): the consumer accepts it.
release_signed_tool 5.0.0 "$TOOL_V5_STORE" initial v5 --previous 4.0.0
assert_file_exists "/tmp/signed-cache/$TOOL_V5_HASH.narinfo" \
  "static cache has signed-tool v5 narinfo"
amend_commit "$NEXT_KEY" v5
push_branch

echo "==> Consumer: accept update signed by rotated key and upgrade to v5"
export HOME=/tmp/signed-consumer
export USER=signeduser
APM_CONFIG="$HOME/.config/apm"
delete_store_path "$TOOL_V5_STORE" "signed-tool-v5"
delete_store_path "$TOOL_V5_DEP_STORE" "signed-leaf-v5"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM update --registry signed-reg > /tmp/signed-update-v5.out 2>&1 || {
  cat /tmp/signed-update-v5.out
  fail "apm update accepts commit signed by rotated key"
}
cat /tmp/signed-update-v5.out
$APM upgrade signed-tool --yes > /tmp/signed-upgrade-v5.out 2>&1 || {
  cat /tmp/signed-upgrade-v5.out
  fail "apm upgrade downloads rotated-key signed v5"
}
cat /tmp/signed-upgrade-v5.out
assert_file_contains /tmp/signed-upgrade-v5.out "Downloading 2 NAR" \
  "apm upgrade downloads signed v5 closure"
assert_store_valid "$TOOL_V5_STORE" "signed-tool-v5"
assert_store_valid "$TOOL_V5_DEP_STORE" "signed-leaf-v5"
"$PROFILE_TOOL" > /tmp/signed-run-v5.out
assert_file_contains /tmp/signed-run-v5.out \
  "^signed-tool 5.0.0 via signed-leaf 5.0.0$" \
  "rotated-key signed v5 executable runs through dependency"

echo "==> Maintainer: retire the original signing key and rotate the TUF root"
export HOME=/tmp
export USER=root
APM_CONFIG="$HOME/.config/apm"
$APR keys retire initial --vouched-by next --reason "rotation complete" \
  --key "$NEXT_KEY" \
  --registry signed-reg > /tmp/signed-keys-retire-initial.out 2>&1 || {
  cat /tmp/signed-keys-retire-initial.out
  fail "apr keys retire initial succeeds"
}
cat /tmp/signed-keys-retire-initial.out
assert_file_contains "$REG_DIR/keys.toml" 'revoked' \
  "registry records retired signing key section"
assert_file_contains "$REG_DIR/keys.toml" 'id = "initial"' \
  "registry records retired initial signing key id"
# Retiring a key revokes it in the roster and re-signs tags but does not
# re-seal the TUF root, which still lists the retired key. Rotate the root
# off the retired key with a metadata-only release co-signed by the
# retiring key (--rotate-from) so consumers can authorize the transition.
reseal_release 5.1.0 "$NEXT_KEY" retire-reseal --previous 5.0.0 \
  --rotate-from "$GOOD_KEY"
assert_file_not_contains "$REG_DIR/tuf/root.json" "$GOOD_PUBLIC" \
  "rotated TUF root drops the retired key material"
push_branch

echo "==> Consumer: accept retirement signed by rotated key"
export HOME=/tmp/signed-consumer
export USER=signeduser
APM_CONFIG="$HOME/.config/apm"
$APM update --registry signed-reg > /tmp/signed-update-retire.out 2>&1 || {
  cat /tmp/signed-update-retire.out
  fail "apm update accepts original key retirement"
}
cat /tmp/signed-update-retire.out
assert_file_contains "$HOME/.local/share/apm/registries/signed-reg/keys.toml" \
  'revoked' "consumer materializes retired signing key section"
assert_file_contains "$HOME/.local/share/apm/registries/signed-reg/keys.toml" \
  'id = "initial"' "consumer materializes retired initial signing key id"

echo "==> Maintainer: forge a commit signed by the retired original key"
export HOME=/tmp
export USER=root
APM_CONFIG="$HOME/.config/apm"
# Seal the metadata with the active next key, then re-sign the commit with
# the retired initial key: the consumer must reject the retired signature.
reseal_release 5.2.0 "$NEXT_KEY" retired-forge --previous 5.1.0
amend_commit "$GOOD_KEY" retired-forge
push_branch

echo "==> Consumer: reject update signed by retired original key"
export HOME=/tmp/signed-consumer
export USER=signeduser
APM_CONFIG="$HOME/.config/apm"
if $APM update --registry signed-reg > /tmp/signed-update-retired.out 2>&1; then
  cat /tmp/signed-update-retired.out
  fail "apm update should reject commit signed by retired key"
else
  cat /tmp/signed-update-retired.out
  pass "apm update rejects retired-key signed commit"
fi
assert_file_contains /tmp/signed-update-retired.out \
  "commit signature verification failed" \
  "retired-key update reports signature verification failure"
$APM search signed-tool --registry signed-reg > /tmp/signed-search-after-retired.out 2>&1 || {
  cat /tmp/signed-search-after-retired.out
  fail "apm search still works after rejected retired-key update"
}
assert_file_contains /tmp/signed-search-after-retired.out "5.0.0" \
  "rejected retired-key update leaves v5 metadata active"
"$PROFILE_TOOL" > /tmp/signed-run-after-retired.out
assert_file_contains /tmp/signed-run-after-retired.out \
  "^signed-tool 5.0.0 via signed-leaf 5.0.0$" \
  "retired-key update leaves installed v5 active"

if kill "$CACHE_PID" 2>/dev/null; then
  pass "signed static cache HTTP server stopped"
fi
wait "$CACHE_PID" 2>/dev/null || true

check_fail
