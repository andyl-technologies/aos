# Phase 1 of the APR branch VM workflow: branch create, switch, publish,
# fast-forward merge, and branch deletion.
# Embedded by tests/vm/apm/registry/branches.nix after _helpers.bash.

$APR --json branch create json-branch --registry test-reg \
  > /tmp/branch-json-create.json 2>&1 || {
  cat /tmp/branch-json-create.json
  fail "apr --json branch create succeeds"
}
"$JQ" -e --arg default "$DEFAULT_BRANCH" \
  '.action == "create"
    and .branch == "json-branch"
    and .current == $default
    and (.branches | any(.name == "json-branch" and .current == false and .remote == false))
    and (.branches | any(.name == $default and .current == true and .remote == false))' \
  /tmp/branch-json-create.json >/dev/null || {
  cat /tmp/branch-json-create.json
  fail "apr --json branch create reports created branch"
}
pass "apr --json branch create reports created branch"
$APR --json branch delete json-branch --registry test-reg \
  > /tmp/branch-json-delete.json 2>&1 || {
  cat /tmp/branch-json-delete.json
  fail "apr --json branch delete succeeds"
}
"$JQ" -e --arg default "$DEFAULT_BRANCH" \
  '.action == "delete"
    and .branch == "json-branch"
    and .current == $default
    and (.branches | all(.name != "json-branch"))
    and (.branches | any(.name == $default and .current == true and .remote == false))' \
  /tmp/branch-json-delete.json >/dev/null || {
  cat /tmp/branch-json-delete.json
  fail "apr --json branch delete reports deleted branch"
}
pass "apr --json branch delete reports deleted branch"

$APR branch create feature-1 --registry test-reg > /tmp/branch-create.out 2>&1 || {
  cat /tmp/branch-create.out
  fail "apr branch create succeeds"
}
cat /tmp/branch-create.out
assert_file_contains /tmp/branch-create.out "Created branch 'feature-1'" \
  "apr branch create reports feature branch"

$APR --json branch switch feature-1 --registry test-reg \
  > /tmp/branch-switch-feature.json 2>&1 || {
  cat /tmp/branch-switch-feature.json
  fail "apr --json branch switch feature-1 succeeds"
}
"$JQ" -e --arg default "$DEFAULT_BRANCH" \
  '.action == "switch"
    and .branch == "feature-1"
    and .current == "feature-1"
    and (.branches | any(.name == "feature-1" and .current == true and .remote == false))
    and (.branches | any(.name == $default and .current == false and .remote == false))' \
  /tmp/branch-switch-feature.json >/dev/null || {
  cat /tmp/branch-switch-feature.json
  fail "apr --json branch switch reports feature branch as current"
}
pass "apr --json branch switch reports feature branch as current"
$APR branch switch feature-1 --registry test-reg > /tmp/branch-switch-feature.out 2>&1 || {
  cat /tmp/branch-switch-feature.out
  fail "apr branch switch feature-1 succeeds"
}
cat /tmp/branch-switch-feature.out
assert_file_contains /tmp/branch-switch-feature.out "Switched to branch 'feature-1'" \
  "apr branch switch reports feature branch"
$APR --json branch list --registry test-reg \
  > /tmp/branch-list-feature-current.json 2>&1 || {
  cat /tmp/branch-list-feature-current.json
  fail "apr --json branch list succeeds on feature branch"
}
"$JQ" -e --arg default "$DEFAULT_BRANCH" \
  '.branches
    | (any(.name == "feature-1" and .current == true and .remote == false)
      and any(.name == $default and .current == false and .remote == false))' \
  /tmp/branch-list-feature-current.json >/dev/null || {
  cat /tmp/branch-list-feature-current.json
  fail "apr --json branch list reports feature branch as current"
}
pass "apr --json branch list reports feature branch as current"

publish_feature_package
commit_branch_changes "publish featurepkg 1.0.0 on feature branch"
assert_file_exists "$REG_DIR/packages/f/featurepkg.toml" \
  "published package exists on feature branch"
assert_file_contains "$REG_DIR/packages/f/featurepkg.toml" "$FEATURE_HASH" \
  "feature branch package metadata records real store hash"
assert_file_exists "$REG_DIR/store/$(printf %.2s "$FEATURE_HASH")/$FEATURE_HASH" \
  "feature branch store record exists"
assert_file_contains "$REG_DIR/store/$(printf %.2s "$FEATURE_HASH")/$FEATURE_HASH" "$FEATURE_DEP_HASH" \
  "feature branch store record lists dependency edge"

$APR packages --registry test-reg > /tmp/branch-packages-feature.out 2>&1 || {
  cat /tmp/branch-packages-feature.out
  fail "apr packages lists feature branch package"
}
assert_file_contains /tmp/branch-packages-feature.out "featurepkg 1.0.0" \
  "apr packages sees feature package on feature branch"
$APR --json packages --registry test-reg \
  > /tmp/branch-packages-feature.json 2>&1 || {
  cat /tmp/branch-packages-feature.json
  fail "apr --json packages lists feature branch package"
}
"$JQ" -e \
  'length == 1 and .[0].name == "featurepkg" and .[0].version == "1.0.0"' \
  /tmp/branch-packages-feature.json >/dev/null || {
  cat /tmp/branch-packages-feature.json
  fail "apr --json packages sees feature package on feature branch"
}
pass "apr --json packages sees feature package on feature branch"
$APR verify --registry test-reg > /tmp/branch-verify-feature.out 2>&1 || {
  cat /tmp/branch-verify-feature.out
  fail "apr verify accepts feature branch package"
}
assert_file_contains /tmp/branch-verify-feature.out "no errors" \
  "apr verify validates feature branch closure metadata"

$APR branch switch "$DEFAULT_BRANCH" --registry test-reg > /tmp/branch-switch-default.out 2>&1 || {
  cat /tmp/branch-switch-default.out
  fail "apr branch switch default succeeds"
}
cat /tmp/branch-switch-default.out
assert_file_contains /tmp/branch-switch-default.out "Switched to branch '$DEFAULT_BRANCH'" \
  "apr branch switch reports default branch"
$APR --json branch list --registry test-reg \
  > /tmp/branch-list-default-current.json 2>&1 || {
  cat /tmp/branch-list-default-current.json
  fail "apr --json branch list succeeds on default branch"
}
"$JQ" -e --arg default "$DEFAULT_BRANCH" \
  '.branches
    | (any(.name == $default and .current == true and .remote == false)
      and any(.name == "feature-1" and .current == false and .remote == false))' \
  /tmp/branch-list-default-current.json >/dev/null || {
  cat /tmp/branch-list-default-current.json
  fail "apr --json branch list reports default branch as current"
}
pass "apr --json branch list reports default branch as current"

assert_file_not_exists "$REG_DIR/packages/f/featurepkg.toml" \
  "package not on default branch before merge"
assert_file_not_exists "$REG_DIR/store/$(printf %.2s "$FEATURE_HASH")/$FEATURE_HASH" \
  "store record not on default branch before merge"
$APR packages --registry test-reg > /tmp/branch-packages-default.out 2>&1 || {
  cat /tmp/branch-packages-default.out
  fail "apr packages succeeds on default branch before merge"
}
assert_file_not_contains /tmp/branch-packages-default.out "featurepkg" \
  "apr packages hides feature package before merge"
$APR --json packages --registry test-reg \
  > /tmp/branch-packages-default.json 2>&1 || {
  cat /tmp/branch-packages-default.json
  fail "apr --json packages succeeds on default branch before merge"
}
"$JQ" -e 'length == 0' \
  /tmp/branch-packages-default.json >/dev/null || {
  cat /tmp/branch-packages-default.json
  fail "apr --json packages hides feature package before merge"
}
pass "apr --json packages hides feature package before merge"

$APR --json merge feature-1 --registry test-reg > /tmp/branch-merge.json 2>&1 || {
  cat /tmp/branch-merge.json
  fail "apr merge feature branch succeeds"
}
"$JQ" -e --arg default "$DEFAULT_BRANCH" \
  '.action == "merge"
    and .branch == "feature-1"
    and .no_ff == false
    and .squash == false
    and .current == $default
    and (.head | length == 64)
    and (.output | contains("Fast-forward"))
    and (.branches | any(.name == $default and .current == true))' \
  /tmp/branch-merge.json >/dev/null || {
  cat /tmp/branch-merge.json
  fail "apr --json merge reports merged branch"
}
pass "apr --json merge reports merged branch"

assert_file_exists "$REG_DIR/packages/f/featurepkg.toml" \
  "package exists on default branch after merge"
assert_file_exists "$REG_DIR/store/$(printf %.2s "$FEATURE_HASH")/$FEATURE_HASH" \
  "store record exists on default branch after merge"
$APR show featurepkg --registry test-reg > /tmp/branch-show-merged.out 2>&1 || {
  cat /tmp/branch-show-merged.out
  fail "apr show resolves merged package"
}
assert_file_contains /tmp/branch-show-merged.out "Real branch workflow fixture" \
  "apr show displays merged package metadata"
$APR --json show featurepkg --registry test-reg \
  > /tmp/branch-show-merged.json 2>&1 || {
  cat /tmp/branch-show-merged.json
  fail "apr --json show resolves merged package"
}
"$JQ" -e \
  --arg store "$FEATURE_STORE" \
  '.package.name == "featurepkg"
    and .package.description == "Real branch workflow fixture"
    and .versions[0].version == "1.0.0"
    and .versions[0].platforms."x86_64-linux".store_path == $store' \
  /tmp/branch-show-merged.json >/dev/null || {
  cat /tmp/branch-show-merged.json
  fail "apr --json show displays merged closure metadata"
}
pass "apr --json show displays merged closure metadata"
$APR verify --registry test-reg > /tmp/branch-verify-merged.out 2>&1 || {
  cat /tmp/branch-verify-merged.out
  fail "apr verify accepts merged branch package"
}
assert_file_contains /tmp/branch-verify-merged.out "no errors" \
  "apr verify validates merged closure metadata"
$APR branch list --registry test-reg > /tmp/branch-list.out 2>&1 || {
  cat /tmp/branch-list.out
  fail "apr branch list succeeds"
}
assert_file_contains /tmp/branch-list.out "feature-1" \
  "apr branch list shows feature branch"
$APR --json branch list --registry test-reg > /tmp/branch-list.json 2>&1 || {
  cat /tmp/branch-list.json
  fail "apr --json branch list succeeds"
}
"$JQ" -e --arg default "$DEFAULT_BRANCH" \
  '.branches
    | (any(.name == $default and .current == true and .remote == false)
      and any(.name == "feature-1" and .current == false and .remote == false))' \
  /tmp/branch-list.json >/dev/null || {
  cat /tmp/branch-list.json
  fail "apr --json branch list shows merged feature branch"
}
pass "apr --json branch list shows merged feature branch"

$APR branch delete feature-1 --registry test-reg \
  > /tmp/branch-delete.out 2>&1 || {
  cat /tmp/branch-delete.out
  fail "apr branch delete removes merged feature branch"
}
cat /tmp/branch-delete.out
assert_file_contains /tmp/branch-delete.out "Deleted branch 'feature-1'" \
  "apr branch delete reports deleted feature branch"
$APR branch list --registry test-reg > /tmp/branch-list-after-delete.out 2>&1 || {
  cat /tmp/branch-list-after-delete.out
  fail "apr branch list succeeds after delete"
}
assert_file_not_contains /tmp/branch-list-after-delete.out "feature-1" \
  "apr branch list hides deleted feature branch"
$APR --json branch list --registry test-reg \
  > /tmp/branch-list-after-delete.json 2>&1 || {
  cat /tmp/branch-list-after-delete.json
  fail "apr --json branch list succeeds after delete"
}
"$JQ" -e --arg default "$DEFAULT_BRANCH" \
  '.branches
    | (any(.name == $default and .current == true and .remote == false)
      and all(.name != "feature-1"))' \
  /tmp/branch-list-after-delete.json >/dev/null || {
  cat /tmp/branch-list-after-delete.json
  fail "apr --json branch list hides deleted feature branch"
}
pass "apr --json branch list hides deleted feature branch"
