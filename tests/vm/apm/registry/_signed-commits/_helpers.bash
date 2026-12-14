# Shared helpers, key setup, and store validation for the signed-commits VM test.
# Embedded by tests/vm/apm/registry/signed-commits.nix after fixture preamble.

APM_STORE_LOG_PREFIX="signed"

echo "==> Test: trusted signed commits for registry sync"

export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=/tmp/empty-gitconfig
: > "$GIT_CONFIG_GLOBAL"

# `apr release` is the only producer command that seals TUF metadata
# (root/targets/snapshot/timestamp) into a signed commit: it publishes the
# store path, generates + uploads the static cache, signs the commit, and
# creates the signed release tag. Consumers reject any synced commit whose
# TUF metadata is missing or stale, so the legacy `apr publish --no-commit`
# + hand `git commit -S` flow no longer authorizes a sync.
release_signed_tool() {
  version="$1"
  store="$2"
  key_id="$3"
  label="$4"
  shift 4
  $APR release "$version" \
    --registry signed-reg \
    --store-path "$store" \
    --name signed-tool \
    --description "Signed commit trust workflow tool" \
    --license MIT \
    --maintainer signed-commit@example.invalid \
    --key-id "$key_id" \
    --cache-key /tmp/signed-cache.sec \
    --cache-url http://127.0.0.1:18106 \
    --cache-priority 52 \
    --upload-url file:///tmp/signed-cache \
    "$@" > "/tmp/signed-release-$label.out" 2>&1 || {
    cat "/tmp/signed-release-$label.out"
    fail "apr release signed-tool $version ($label) succeeds"
    return 1
  }
  cat "/tmp/signed-release-$label.out"
}

# A metadata-only release re-seals TUF without publishing a package. It is
# used to re-seal the root after a roster change (rotation/retirement),
# because `apr keys add`/`apr keys retire` commit the roster but do not
# re-seal the TUF root themselves.
reseal_release() {
  version="$1"
  key="$2"
  label="$3"
  shift 3
  $APR release "$version" \
    --registry signed-reg \
    --key "$key" \
    --cache-key /tmp/signed-cache.sec \
    --cache-url http://127.0.0.1:18106 \
    --cache-priority 52 \
    --upload-url file:///tmp/signed-cache \
    "$@" > "/tmp/signed-reseal-$label.out" 2>&1 || {
    cat "/tmp/signed-reseal-$label.out"
    fail "apr reseal release $version ($label) succeeds"
    return 1
  }
  cat "/tmp/signed-reseal-$label.out"
}

# Re-sign only the HEAD commit with a different key, leaving the sealed TUF
# tree untouched. Used to forge a commit whose TUF metadata is valid (good
# key) but whose commit signature is from an untrusted/retired key, so the
# consumer's rejection is specifically a commit-signature failure.
amend_commit() {
  key="$1"
  label="$2"
  git -C "$REG_DIR" \
    -c gpg.format=ssh \
    -c "user.signingkey=$key" \
    commit --amend --no-edit -S > "/tmp/signed-amend-$label.out" 2>&1 || {
    cat "/tmp/signed-amend-$label.out"
    fail "re-sign commit $label succeeds"
    return 1
  }
  git -C "$REG_DIR" cat-file -p HEAD > "/tmp/signed-amend-$label.object"
  assert_file_contains "/tmp/signed-amend-$label.object" \
    "BEGIN SSH SIGNATURE" "re-signed commit $label carries SSH signature"
}

push_branch() {
  git -C "$REG_DIR" push origin "$DEFAULT_BRANCH" \
    > /tmp/signed-push.out 2>&1 || {
    cat /tmp/signed-push.out
    fail "git push signed-reg branch"
    return 1
  }
}

GOOD_KEY=/tmp/signed-commit-good
BAD_KEY=/tmp/signed-commit-bad
NEXT_KEY=/tmp/signed-commit-next
ssh-keygen -q -t ed25519 -N "" -f "$GOOD_KEY"
ssh-keygen -q -t ed25519 -N "" -f "$BAD_KEY"
ssh-keygen -q -t ed25519 -N "" -f "$NEXT_KEY"
GOOD_PUBLIC=$(cut -d ' ' -f2 < "$GOOD_KEY.pub")
NEXT_PUBLIC=$(cut -d ' ' -f2 < "$NEXT_KEY.pub")
TRUST_KEY="signed-reg:Ed25519:$GOOD_PUBLIC"
NEXT_TRUST_KEY="signed-reg:Ed25519:$NEXT_PUBLIC"

TOOL_V1_HASH=$(basename "$TOOL_V1_STORE" | cut -d- -f1)
TOOL_V1_DEP_HASH=$(basename "$TOOL_V1_DEP_STORE" | cut -d- -f1)
TOOL_V2_HASH=$(basename "$TOOL_V2_STORE" | cut -d- -f1)
TOOL_V2_DEP_HASH=$(basename "$TOOL_V2_DEP_STORE" | cut -d- -f1)
TOOL_V3_HASH=$(basename "$TOOL_V3_STORE" | cut -d- -f1)
TOOL_V3_DEP_HASH=$(basename "$TOOL_V3_DEP_STORE" | cut -d- -f1)
TOOL_V4_HASH=$(basename "$TOOL_V4_STORE" | cut -d- -f1)
TOOL_V4_DEP_HASH=$(basename "$TOOL_V4_DEP_STORE" | cut -d- -f1)
TOOL_V5_HASH=$(basename "$TOOL_V5_STORE" | cut -d- -f1)
TOOL_V5_DEP_HASH=$(basename "$TOOL_V5_DEP_STORE" | cut -d- -f1)

mount -o remount,rw / || true
nix-store -q --references "$TOOL_V1_STORE" > /tmp/signed-v1-refs.out
assert_file_contains /tmp/signed-v1-refs.out "$TOOL_V1_DEP_STORE" \
  "signed-tool v1 root has a real dependency closure"
nix-store -q --references "$TOOL_V2_STORE" > /tmp/signed-v2-refs.out
assert_file_contains /tmp/signed-v2-refs.out "$TOOL_V2_DEP_STORE" \
  "signed-tool v2 root has a real dependency closure"
nix-store -q --references "$TOOL_V3_STORE" > /tmp/signed-v3-refs.out
assert_file_contains /tmp/signed-v3-refs.out "$TOOL_V3_DEP_STORE" \
  "signed-tool v3 root has a real dependency closure"
nix-store -q --references "$TOOL_V4_STORE" > /tmp/signed-v4-refs.out
assert_file_contains /tmp/signed-v4-refs.out "$TOOL_V4_DEP_STORE" \
  "signed-tool v4 root has a real dependency closure"
nix-store -q --references "$TOOL_V5_STORE" > /tmp/signed-v5-refs.out
assert_file_contains /tmp/signed-v5-refs.out "$TOOL_V5_DEP_STORE" \
  "signed-tool v5 root has a real dependency closure"
assert_store_valid "$TOOL_V1_STORE" "signed-tool-v1"
assert_store_valid "$TOOL_V1_DEP_STORE" "signed-leaf-v1"
assert_store_valid "$TOOL_V2_STORE" "signed-tool-v2"
assert_store_valid "$TOOL_V2_DEP_STORE" "signed-leaf-v2"
assert_store_valid "$TOOL_V3_STORE" "signed-tool-v3"
assert_store_valid "$TOOL_V3_DEP_STORE" "signed-leaf-v3"
assert_store_valid "$TOOL_V4_STORE" "signed-tool-v4"
assert_store_valid "$TOOL_V4_DEP_STORE" "signed-leaf-v4"
assert_store_valid "$TOOL_V5_STORE" "signed-tool-v5"
assert_store_valid "$TOOL_V5_DEP_STORE" "signed-leaf-v5"
