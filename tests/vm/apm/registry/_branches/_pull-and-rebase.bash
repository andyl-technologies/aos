# Phase 3 of the APR branch VM workflow: maintainer push, pull --rebase,
# and fast-forward pull between collaborating clones.
# Embedded by tests/vm/apm/registry/branches.nix after _merge-modes.bash.

echo "==> Test: APR pull and pull --rebase between maintainer clones"

git init --bare --object-format=sha256 /tmp/branch-origin.git
git -C "$REG_DIR" remote add origin /tmp/branch-origin.git
git --git-dir=/tmp/branch-origin.git symbolic-ref HEAD "refs/heads/$DEFAULT_BRANCH"
$APR --json push --registry test-reg --set-upstream \
  > /tmp/branch-initial-push.json 2>&1 || {
  cat /tmp/branch-initial-push.json
  fail "apr push --set-upstream publishes current default branch"
}
"$JQ" -e \
  --arg default "$DEFAULT_BRANCH" \
  --arg remote "origin/$DEFAULT_BRANCH" \
  '.action == "push"
    and .branch == $default
    and .set_upstream == true
    and .force == false
    and .current == $default
    and (.head | length == 64)
    and (.branches | any(.name == $remote and .remote == true))' \
  /tmp/branch-initial-push.json >/dev/null || {
  cat /tmp/branch-initial-push.json
  fail "apr --json push --set-upstream reports current branch push"
}
pass "apr --json push --set-upstream reports current branch push"
$APR --json branch list --registry test-reg \
  > /tmp/branch-list-after-push.json 2>&1 || {
  cat /tmp/branch-list-after-push.json
  fail "apr --json branch list succeeds after pushing default branch"
}
"$JQ" -e \
  --arg default "$DEFAULT_BRANCH" \
  --arg remote "origin/$DEFAULT_BRANCH" \
  '.branches
    | (any(.name == $default and .current == true and .remote == false)
      and any(.name == $remote and .current == false and .remote == true))' \
  /tmp/branch-list-after-push.json >/dev/null || {
  cat /tmp/branch-list-after-push.json
  fail "apr --json branch list reports remote tracking branch"
}
pass "apr --json branch list reports remote tracking branch"

COLLAB_DIR="$REG_STORAGE/collab-reg"
git clone /tmp/branch-origin.git "$COLLAB_DIR" \
  > /tmp/branch-collab-clone.out 2>&1 || {
  cat /tmp/branch-collab-clone.out
  fail "second maintainer clone succeeds"
}
cat /tmp/branch-collab-clone.out
$APR show featurepkg --registry collab-reg \
  > /tmp/branch-collab-show-feature.out 2>&1 || {
  cat /tmp/branch-collab-show-feature.out
  fail "second maintainer clone can query merged package"
}
assert_file_contains /tmp/branch-collab-show-feature.out \
  "Real branch workflow fixture" \
  "second maintainer clone sees merged package metadata"

publish_vm_package "$FEATURE_DEP_STORE" \
  --name collab-local \
  --version 1.0.0 \
  --description "Local collaborator package before rebase" \
  --license MIT \
  --maintainer branch@example.invalid \
  --registry collab-reg \
  --no-commit > /tmp/branch-collab-local-publish.out 2>&1 || {
  cat /tmp/branch-collab-local-publish.out
  fail "second maintainer publishes local package before pull --rebase"
}
cat /tmp/branch-collab-local-publish.out
git -C "$COLLAB_DIR" add -A
git -C "$COLLAB_DIR" commit -m "publish collaborator local package" \
  > /tmp/branch-collab-local-commit.out 2>&1 || {
  cat /tmp/branch-collab-local-commit.out
  fail "second maintainer commits local package before pull --rebase"
}
cat /tmp/branch-collab-local-commit.out

publish_vm_package "$FEATURE_STORE" \
  --name remote-added \
  --version 1.0.0 \
  --description "Remote maintainer package for pull workflow" \
  --license MIT \
  --maintainer branch@example.invalid \
  --registry test-reg \
  --no-commit > /tmp/branch-remote-added-publish.out 2>&1 || {
  cat /tmp/branch-remote-added-publish.out
  fail "first maintainer publishes remote package"
}
cat /tmp/branch-remote-added-publish.out
git -C "$REG_DIR" add -A
git -C "$REG_DIR" commit -m "publish remote added package" \
  > /tmp/branch-remote-added-commit.out 2>&1 || {
  cat /tmp/branch-remote-added-commit.out
  fail "first maintainer commits remote package"
}
cat /tmp/branch-remote-added-commit.out
$APR --json diff --registry test-reg --remote --stat \
  > /tmp/branch-primary-ahead-diff.json 2>&1 || {
  cat /tmp/branch-primary-ahead-diff.json
  fail "apr diff --remote reports local commit ahead of upstream"
}
"$JQ" -e \
  '.remote == true
    and .stat == true
    and .clean == false
    and (.changed_files | any(.status == "A" and .path == "packages/r/remote-added.toml"))
    and (.output | contains("packages/r/remote-added.toml"))' \
  /tmp/branch-primary-ahead-diff.json >/dev/null || {
  cat /tmp/branch-primary-ahead-diff.json
  fail "apr --json diff --remote reports unpushed maintainer package"
}
pass "apr --json diff --remote reports unpushed maintainer package"
$APR push --registry test-reg --branch "$DEFAULT_BRANCH" \
  > /tmp/branch-remote-added-push.out 2>&1 || {
  cat /tmp/branch-remote-added-push.out
  fail "first maintainer pushes remote package"
}
cat /tmp/branch-remote-added-push.out

$APR packages --registry collab-reg > /tmp/branch-collab-before-rebase.out 2>&1 || {
  cat /tmp/branch-collab-before-rebase.out
  fail "second maintainer lists packages before pull --rebase"
}
assert_file_contains /tmp/branch-collab-before-rebase.out "collab-local" \
  "second maintainer sees local package before pull --rebase"
assert_file_not_contains /tmp/branch-collab-before-rebase.out "remote-added" \
  "second maintainer does not see remote package before pull --rebase"

$APR --json pull --registry collab-reg --rebase > /tmp/branch-collab-rebase.json 2>&1 || {
  cat /tmp/branch-collab-rebase.json
  fail "apr pull --rebase updates second maintainer clone"
}
"$JQ" -e --arg default "$DEFAULT_BRANCH" \
  '.action == "pull"
    and .rebase == true
    and .current == $default
    and (.head | length == 64)
    and (.branches | any(.name == $default and .current == true))' \
  /tmp/branch-collab-rebase.json >/dev/null || {
  cat /tmp/branch-collab-rebase.json
  fail "apr --json pull --rebase reports rebased maintainer clone"
}
pass "apr --json pull --rebase reports rebased maintainer clone"
$APR packages --registry collab-reg > /tmp/branch-collab-after-rebase.out 2>&1 || {
  cat /tmp/branch-collab-after-rebase.out
  fail "second maintainer lists packages after pull --rebase"
}
assert_file_contains /tmp/branch-collab-after-rebase.out "collab-local" \
  "pull --rebase preserves local maintainer package"
assert_file_contains /tmp/branch-collab-after-rebase.out "remote-added" \
  "pull --rebase imports remote maintainer package"
$APR verify --registry collab-reg > /tmp/branch-collab-verify.out 2>&1 || {
  cat /tmp/branch-collab-verify.out
  fail "rebased maintainer clone verifies"
}
assert_file_contains /tmp/branch-collab-verify.out "no errors" \
  "rebased maintainer clone has valid registry metadata"
COLLAB_HEAD_PARENTS=$(git -C "$COLLAB_DIR" rev-list --parents -n 1 HEAD | wc -w)
if [ "$COLLAB_HEAD_PARENTS" = "2" ]; then
  pass "apr pull --rebase keeps a linear local maintainer commit"
else
  fail "apr pull --rebase should leave a linear head, got $COLLAB_HEAD_PARENTS fields"
  git -C "$COLLAB_DIR" log --oneline --graph -5
fi

$APR --json push --registry collab-reg --branch "$DEFAULT_BRANCH" \
  > /tmp/branch-collab-push.json 2>&1 || {
  cat /tmp/branch-collab-push.json
  fail "second maintainer pushes rebased package"
}
"$JQ" -e --arg default "$DEFAULT_BRANCH" \
  '.action == "push"
    and .branch == $default
    and .set_upstream == false
    and .force == false
    and .current == $default
    and (.head | length == 64)' \
  /tmp/branch-collab-push.json >/dev/null || {
  cat /tmp/branch-collab-push.json
  fail "apr --json push reports rebased package push"
}
pass "apr --json push reports rebased package push"
$APR --json pull --registry test-reg > /tmp/branch-primary-pull.json 2>&1 || {
  cat /tmp/branch-primary-pull.json
  fail "first maintainer pulls collaborator package"
}
"$JQ" -e --arg default "$DEFAULT_BRANCH" \
  '.action == "pull"
    and .rebase == false
    and .current == $default
    and (.head | length == 64)
    and (.output | contains("Fast-forward"))' \
  /tmp/branch-primary-pull.json >/dev/null || {
  cat /tmp/branch-primary-pull.json
  fail "apr --json pull reports collaborator package import"
}
pass "apr --json pull reports collaborator package import"
$APR show collab-local --registry test-reg \
  > /tmp/branch-primary-show-collab.out 2>&1 || {
  cat /tmp/branch-primary-show-collab.out
  fail "first maintainer sees collaborator package after pull"
}
assert_file_contains /tmp/branch-primary-show-collab.out \
  "Local collaborator package before rebase" \
  "plain apr pull imports collaborator package metadata"
$APR verify --registry test-reg > /tmp/branch-primary-verify-pulled.out 2>&1 || {
  cat /tmp/branch-primary-verify-pulled.out
  fail "first maintainer registry verifies after pull"
}
assert_file_contains /tmp/branch-primary-verify-pulled.out "no errors" \
  "first maintainer registry remains valid after pull"

check_fail
