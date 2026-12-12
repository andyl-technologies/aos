# Phase 1 of the APR maintainer VM workflow: grouped release branch,
# package publication, cache generation, status/diff/log, and branch merge.
# Embedded by tests/vm/apm/registry/maintainer.nix after fixture preamble.

echo "==> Test: full registry maintainer release and consumer install"

GIT_HASH=$(basename "$GIT_STORE" | cut -d- -f1)
CURL_HASH=$(basename "$CURL_STORE" | cut -d- -f1)
RUNNER_HASH=$(basename "$RUNNER_STORE" | cut -d- -f1)
RUNNER_DEP_HASH=$(basename "$RUNNER_DEP_STORE" | cut -d- -f1)
nix-store -q --references "$RUNNER_STORE" > /tmp/maint-runner-refs.out
assert_file_contains /tmp/maint-runner-refs.out "$RUNNER_DEP_STORE" \
  "maint-runner root has a real dependency closure"

# Maintainer creates a local registry and prepares a grouped release branch.
create_publish_registry maint-reg
REG_DIR="$REG_STORAGE/maint-reg"
DEFAULT_BRANCH=$(git -C "$REG_DIR" symbolic-ref --short HEAD)
$APR branch create release-2026q2 --registry maint-reg
$APR branch switch release-2026q2 --registry maint-reg

publish_vm_package "$GIT_STORE" \
  --name maint-git \
  --version 1.0.0 \
  --description "Git from the maintainer workflow" \
  --homepage "https://git-scm.com" \
  --license GPL-2.0-only \
  --maintainer release@example.invalid \
  --registry maint-reg \
  --no-commit
publish_vm_package "$CURL_STORE" \
  --name maint-curl \
  --version 1.0.0 \
  --description "Curl from the maintainer workflow" \
  --homepage "https://curl.se" \
  --license curl \
  --maintainer release@example.invalid \
  --registry maint-reg \
  --no-commit
publish_vm_package "$RUNNER_STORE" \
  --name maint-runner \
  --version 1.0.0 \
  --description "Executable payload from the maintainer workflow" \
  --license MIT \
  --maintainer release@example.invalid \
  --registry maint-reg \
  --no-commit

$APR cache generate \
  --registry maint-reg \
  --output /tmp/maint-cache \
  --cache-url http://127.0.0.1:18082 \
  --priority 41 \
  --no-commit

$APR status --registry maint-reg > /tmp/maint-status.out 2>&1 || {
  cat /tmp/maint-status.out
  fail "apr status reports pending maintainer changes"
}
cat /tmp/maint-status.out
assert_file_contains /tmp/maint-status.out "packages/m/maint-git.toml" \
  "apr status shows git package metadata"
assert_file_contains /tmp/maint-status.out "packages/m/maint-curl.toml" \
  "apr status shows curl package metadata"
assert_file_contains /tmp/maint-status.out "packages/m/maint-runner.toml" \
  "apr status shows runner package metadata"
assert_file_contains /tmp/maint-status.out "registry.toml" \
  "apr status shows cache pointer update"
$APR --json status --registry maint-reg > /tmp/maint-status.json 2>&1 || {
  cat /tmp/maint-status.json
  fail "apr --json status reports pending maintainer changes"
}
"$JQ" -e \
  '.clean == false
    and (.entries | any(.path == "packages/m/maint-git.toml"))
    and (.entries | any(.path == "packages/m/maint-curl.toml"))
    and (.entries | any(.path == "packages/m/maint-runner.toml"))
    and (.entries | any(.path == "registry.toml"))' \
  /tmp/maint-status.json >/dev/null || {
  cat /tmp/maint-status.json
  fail "apr --json status reports real changeset paths"
}
pass "apr --json status reports real changeset paths"

$APR diff --registry maint-reg --stat > /tmp/maint-diff-stat.out 2>&1 || {
  cat /tmp/maint-diff-stat.out
  fail "apr diff --stat reports tracked maintainer changes"
}
cat /tmp/maint-diff-stat.out
assert_file_contains /tmp/maint-diff-stat.out "registry.toml" \
  "apr diff --stat shows tracked cache pointer update"
assert_file_contains /tmp/maint-diff-stat.out "packages/m/maint-git.toml" \
  "apr diff --stat shows untracked git package metadata"
assert_file_contains /tmp/maint-diff-stat.out "packages/m/maint-curl.toml" \
  "apr diff --stat shows untracked curl package metadata"
assert_file_contains /tmp/maint-diff-stat.out "packages/m/maint-runner.toml" \
  "apr diff --stat shows untracked runner package metadata"
$APR --json diff --registry maint-reg --stat \
  > /tmp/maint-diff-stat.json 2>&1 || {
  cat /tmp/maint-diff-stat.json
  fail "apr --json diff --stat reports tracked maintainer changes"
}
"$JQ" -e \
  '.remote == false
    and .stat == true
    and .clean == false
    and (.changed_files | any(.status == "M" and .path == "registry.toml"))
    and (.changed_files | any(.status == "A" and .path == "packages/m/maint-git.toml" and .untracked == true))
    and (.changed_files | any(.status == "A" and .path == "packages/m/maint-curl.toml" and .untracked == true))
    and (.changed_files | any(.status == "A" and .path == "packages/m/maint-runner.toml" and .untracked == true))
    and (.output | contains("registry.toml"))
    and (.output | contains("packages/m/maint-git.toml"))
    and (.output | contains("packages/m/maint-curl.toml"))
    and (.output | contains("packages/m/maint-runner.toml"))' \
  /tmp/maint-diff-stat.json >/dev/null || {
  cat /tmp/maint-diff-stat.json
  fail "apr --json diff --stat reports full maintainer changeset"
}
pass "apr --json diff --stat reports full maintainer changeset"

git -C "$REG_DIR" status --short --untracked-files=all \
  > /tmp/changeset.status
cat /tmp/changeset.status
assert_file_contains /tmp/changeset.status "packages/m/maint-git.toml" \
  "changeset includes git package metadata"
assert_file_contains /tmp/changeset.status "packages/m/maint-curl.toml" \
  "changeset includes curl package metadata"
assert_file_contains /tmp/changeset.status "packages/m/maint-runner.toml" \
  "changeset includes runner package metadata"
assert_file_contains /tmp/changeset.status "registry.toml" \
  "changeset includes cache pointer update"
assert_file_exists "$REG_DIR/store/$(printf %.2s "$GIT_HASH")/$GIT_HASH" \
  "changeset includes git store record"
assert_file_exists "$REG_DIR/store/$(printf %.2s "$CURL_HASH")/$CURL_HASH" \
  "changeset includes curl store record"
assert_file_exists "$REG_DIR/store/$(printf %.2s "$RUNNER_HASH")/$RUNNER_HASH" \
  "changeset includes runner store record"

git -C "$REG_DIR" add -A
git -C "$REG_DIR" commit -m "release: publish maintainer tools"
git -C "$REG_DIR" diff --name-only "$DEFAULT_BRANCH"..HEAD > /tmp/changeset.files
cat /tmp/changeset.files
assert_file_contains /tmp/changeset.files "packages/m/maint-git.toml" \
  "release diff carries git package"
assert_file_contains /tmp/changeset.files "packages/m/maint-curl.toml" \
  "release diff carries curl package"
assert_file_contains /tmp/changeset.files "packages/m/maint-runner.toml" \
  "release diff carries runner package"
assert_file_contains /tmp/changeset.files "registry.toml" \
  "release diff carries cache endpoint"
$APR log --registry maint-reg --package maint-runner -n 1 \
  > /tmp/maint-log-runner.out 2>&1 || {
  cat /tmp/maint-log-runner.out
  fail "apr log --package reports package history"
}
cat /tmp/maint-log-runner.out
assert_file_contains /tmp/maint-log-runner.out \
  "release: publish maintainer tools" \
  "apr log --package shows maintainer package commit"
$APR --json log --registry maint-reg --package maint-runner -n 1 \
  > /tmp/maint-log-runner.json 2>&1 || {
  cat /tmp/maint-log-runner.json
  fail "apr --json log --package reports package history"
}
"$JQ" -e \
  '.package == "maint-runner"
    and .limit == 1
    and (.commits | length == 1)
    and .commits[0].subject == "release: publish maintainer tools"
    and (.commits[0].hash | length > 0)
    and (.commits[0].short_hash | length > 0)
    and (.commits[0].timestamp > 0)' \
  /tmp/maint-log-runner.json >/dev/null || {
  cat /tmp/maint-log-runner.json
  fail "apr --json log --package reports maintainer package commit"
}
pass "apr --json log --package reports maintainer package commit"

$APR packages --registry maint-reg > /tmp/maint-packages.out 2>&1
assert_file_contains /tmp/maint-packages.out "maint-git" \
  "apr packages lists git"
assert_file_contains /tmp/maint-packages.out "maint-curl" \
  "apr packages lists curl"
assert_file_contains /tmp/maint-packages.out "maint-runner" \
  "apr packages lists runner"
$APR verify --registry maint-reg

$APR branch switch "$DEFAULT_BRANCH" --registry maint-reg
$APR merge release-2026q2 --registry maint-reg
