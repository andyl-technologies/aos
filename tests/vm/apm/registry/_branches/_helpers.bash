# Shared helpers and initial registry setup for the APR branch VM workflow.
# Embedded by tests/vm/apm/registry/branches.nix after fixture preamble.

echo "==> Test: real APR branch create, switch, publish, merge modes, pull"
export GIT_MERGE_AUTOEDIT=no

FEATURE_HASH=$(basename "$FEATURE_STORE" | cut -d- -f1)
FEATURE_DEP_HASH=$(basename "$FEATURE_DEP_STORE" | cut -d- -f1)

publish_feature_package() {
  publish_vm_package "$FEATURE_STORE" \
    --name featurepkg \
    --version 1.0.0 \
    --description "Real branch workflow fixture" \
    --license MIT \
    --maintainer branch@example.invalid \
    --registry test-reg \
    --no-commit > /tmp/branch-publish.out 2>&1 || {
    cat /tmp/branch-publish.out
    fail "apr publish featurepkg on feature branch succeeds"
    return 1
  }
  cat /tmp/branch-publish.out
}

commit_branch_changes() {
  message="$1"
  git -C "$REG_DIR" add -A
  git -C "$REG_DIR" commit -m "$message" > /tmp/branch-commit.out 2>&1 || {
    cat /tmp/branch-commit.out
    fail "registry commit succeeds: $message"
    return 1
  }
  cat /tmp/branch-commit.out
}

mount -o remount,rw / || true
nix-store -q --references "$FEATURE_STORE" > /tmp/branch-feature-refs.out
assert_file_contains /tmp/branch-feature-refs.out "$FEATURE_DEP_STORE" \
  "feature package has a real Nix reference to its dependency"

create_publish_registry test-reg
REG_DIR="$REG_STORAGE/test-reg"
DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
