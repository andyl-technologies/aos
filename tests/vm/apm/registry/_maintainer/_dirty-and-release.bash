# Phase 2 of the APR maintainer VM workflow: release dry-run, dirty tree
# refusal, signed release, origin push, cache HTTP serving, and apr validate.
# Embedded by tests/vm/apm/registry/maintainer.nix after _publish-and-cache.bash.

release_vm_package --json 1.0.0 \
  --registry maint-reg \
  --cache-url http://127.0.0.1:18084 \
  --channel stable \
  --init-channel \
  --upload-url file:///tmp/maint-origin-dry-run \
  --dry-run \
  > /tmp/release-dry-run.json 2>&1 || {
  cat /tmp/release-dry-run.json
  fail "apr release --dry-run plans full maintainer release"
}
"$JQ" -e \
  '.action == "release"
    and .status == "planned"
    and .registry == "maint-reg"
    and .version == "1.0.0"
    and .dry_run == true
    and .cache_url == "http://127.0.0.1:18084"
    and (.cache_dir | endswith("/apm/registry-static/maint-reg"))
    and .upload_urls == ["file:///tmp/maint-origin-dry-run"]
    and .channel.name == "stable"
    and .channel.action == "init"
    and .channel.touched_partitions == null
    and .cache == null
    and .full_pack == null
    and .deltas == []
    and (.planned_steps | index("commit_cache_pointer") != null)
    and (.planned_steps | index("generate_static_cache") != null)
    and (.planned_steps | index("initialize_channel") != null)
    and (.planned_steps | index("upload_static_origin") != null)' \
  /tmp/release-dry-run.json >/dev/null || {
  cat /tmp/release-dry-run.json
  fail "apr --json release --dry-run reports full release plan"
}
pass "apr --json release --dry-run reports full release plan"
if git -C "$REG_DIR" rev-parse "1.0.0^{tag}" >/tmp/release-dry-run-tag.out 2>&1; then
  cat /tmp/release-dry-run-tag.out
  fail "release dry-run should not create release tag"
else
  pass "release dry-run does not create release tag"
fi
if [ -e "$REG_DIR/.git/releases/1/0/0" ]; then
  fail "release dry-run should not write release pack artifacts"
else
  pass "release dry-run does not write release pack artifacts"
fi
if [ -e /tmp/maint-release-cache-dry-run ]; then
  fail "release dry-run should not generate static cache output"
else
  pass "release dry-run does not generate static cache output"
fi
if [ -e /tmp/maint-origin-dry-run ]; then
  fail "release dry-run should not upload static origin files"
else
  pass "release dry-run does not upload static origin files"
fi
if grep -q "http://127.0.0.1:18084" "$REG_DIR/registry.toml"; then
  fail "release dry-run should not mutate registry cache pointer"
else
  pass "release dry-run leaves registry cache pointer unchanged"
fi
if git -C "$REG_DIR" status --short --untracked-files=all | grep -q .; then
  git -C "$REG_DIR" status --short --untracked-files=all
  fail "release dry-run should leave worktree clean"
else
  pass "release dry-run leaves worktree clean"
fi

echo "dirty maintainer scratch note" > "$REG_DIR/maintainer-notes.txt"
if release_vm_package 1.0.0 \
  --registry maint-reg \
  --cache-url http://127.0.0.1:18083 \
  --upload-url file:///tmp/maint-cache \
  > /tmp/dirty-release.out 2>&1; then
  cat /tmp/dirty-release.out
  fail "apr release should refuse dirty registry before cache pointer commit"
else
  cat /tmp/dirty-release.out
  assert_file_contains /tmp/dirty-release.out "uncommitted changes" \
    "apr release refuses dirty registry"
  if git -C "$REG_DIR" log --oneline -1 | grep -q "registry: update static cache pointer"; then
    fail "dirty release should not commit cache pointer"
  else
    pass "dirty release does not commit cache pointer"
  fi
  if git -C "$REG_DIR" ls-tree -r --name-only HEAD | grep -q "maintainer-notes.txt"; then
    fail "dirty release should not sweep unrelated files into HEAD"
  else
    pass "dirty release does not commit unrelated dirty file"
  fi
  if grep -q "http://127.0.0.1:18083" "$REG_DIR/registry.toml"; then
    fail "dirty release should not mutate registry cache pointer"
  else
    pass "dirty release leaves registry cache pointer unchanged"
  fi
fi
rm -f "$REG_DIR/maintainer-notes.txt"

release_vm_package --json 1.0.0 \
  --registry maint-reg \
  --cache-url http://127.0.0.1:18082 \
  --upload-url file:///tmp/maint-cache \
  > /tmp/release.json 2>&1 || {
  cat /tmp/release.json
  fail "apr release signs merged release"
}
"$JQ" -e \
  '.action == "release"
    and .status == "released"
    and .registry == "maint-reg"
    and .version == "1.0.0"
    and .dry_run == false
    and .cache_url == "http://127.0.0.1:18082"
    and .cache_pointer_updated == false
    and (.full_pack | startswith("pack-") and endswith(".pack"))
    and .deltas == []
    and (.cache.paths >= 3)
    and (.uploaded_files > 0)' \
  /tmp/release.json >/dev/null || {
  cat /tmp/release.json
  fail "apr --json release reports signed maintainer release"
}
pass "apr --json release reports signed maintainer release"
if git -C "$REG_DIR" rev-parse "1.0.0^{tag}" >/tmp/release-tag.out 2>&1; then
  pass "apr release creates annotated tag object"
else
  cat /tmp/release-tag.out
  fail "apr release should create annotated tag object"
fi
assert_file_contains "$REG_DIR/.git/releases/1/0/0/objects/info/packs" \
  "pack-" "apr release records full pack artifact"

git init --bare --object-format=sha256 /tmp/maint-origin.git
git -C "$REG_DIR" remote add origin /tmp/maint-origin.git
$APR push --registry maint-reg --branch "$DEFAULT_BRANCH" \
  > /tmp/maint-push.out 2>&1 || {
  cat /tmp/maint-push.out
  fail "apr push publishes default branch"
}
cat /tmp/maint-push.out
assert_file_contains /tmp/maint-push.out "Pushed." \
  "apr push reports successful branch push"
$APR diff --registry maint-reg --remote --stat \
  > /tmp/maint-remote-diff.out 2>&1 || {
  cat /tmp/maint-remote-diff.out
  fail "apr diff --remote compares against pushed branch"
}
cat /tmp/maint-remote-diff.out
assert_file_contains /tmp/maint-remote-diff.out "No pending changes" \
  "apr diff --remote is clean after pushing branch"
$APR --json diff --registry maint-reg --remote --stat \
  > /tmp/maint-remote-diff.json 2>&1 || {
  cat /tmp/maint-remote-diff.json
  fail "apr --json diff --remote compares against pushed branch"
}
"$JQ" -e \
  '.remote == true
    and .stat == true
    and .clean == true
    and (.changed_files | length == 0)
    and (.base | length > 0)
    and (.output | contains("0 files changed"))' \
  /tmp/maint-remote-diff.json >/dev/null || {
  cat /tmp/maint-remote-diff.json
  fail "apr --json diff --remote is clean after pushing branch"
}
pass "apr --json diff --remote is clean after pushing branch"
git -C "$REG_DIR" push origin 1.0.0

assert_file_exists "/tmp/maint-cache/$GIT_HASH.narinfo" \
  "static cache contains git narinfo"
assert_file_exists "/tmp/maint-cache/$CURL_HASH.narinfo" \
  "static cache contains curl narinfo"
assert_file_exists "/tmp/maint-cache/$RUNNER_HASH.narinfo" \
  "static cache contains runner narinfo"
assert_file_exists "/tmp/maint-cache/$RUNNER_DEP_HASH.narinfo" \
  "static cache contains runner dependency narinfo"
assert_dir_exists /tmp/maint-cache/nar \
  "static cache contains NAR directory"

"$IP" link set lo up || true
"$IP" addr add 127.0.0.1/8 dev lo 2>/dev/null || true

PYTHONUNBUFFERED=1 python3 -m http.server 18082 --bind 127.0.0.1 \
  --directory /tmp/maint-cache > /tmp/maint-cache-http.log 2>&1 &
CACHE_PID=$!
for _i in 1 2 3 4 5 6 7 8 9 10; do
  if curl -sf http://127.0.0.1:18082/nix-cache-info >/dev/null; then
    break
  fi
  sleep 1
done
if ! curl -sf http://127.0.0.1:18082/nix-cache-info >/dev/null; then
  cat /tmp/maint-cache-http.log || true
  fail "static cache HTTP server started"
else
  pass "static cache HTTP server started"
fi
curl -sf "http://127.0.0.1:18082/$RUNNER_HASH.narinfo" > /tmp/runner.narinfo
assert_file_contains /tmp/runner.narinfo "URL: nar/" \
  "consumer can fetch runner narinfo over HTTP"

$APR validate --registry maint-reg --jobs 4 \
  > /tmp/maint-validate.out 2>&1 || {
  cat /tmp/maint-validate.out
  fail "apr validate confirms generated cache contents"
}
cat /tmp/maint-validate.out
assert_file_contains /tmp/maint-validate.out "All 3 entries found in caches" \
  "apr validate checks every published cache entry"
$APR --json validate --registry maint-reg --jobs 4 \
  > /tmp/maint-validate.json 2>&1 || {
  cat /tmp/maint-validate.json
  fail "apr --json validate confirms generated cache contents"
}
"$JQ" -e \
  '.status == "ok"
    and .fix == false
    and .jobs == 4
    and .caches == 1
    and .checked == 3
    and .found == 3
    and .missing == 0
    and .removed == 0
    and .missing_entries == []' \
  /tmp/maint-validate.json >/dev/null || {
  cat /tmp/maint-validate.json
  fail "apr --json validate reports generated cache contents"
}
pass "apr --json validate reports generated cache contents"
$APR validate --registry maint-reg \
  --package maint-runner \
  --platform x86_64-linux \
  --jobs 2 > /tmp/maint-validate-runner.out 2>&1 || {
  cat /tmp/maint-validate-runner.out
  fail "apr validate filtered to one package succeeds"
}
assert_file_contains /tmp/maint-validate-runner.out "All 1 entries found in caches" \
  "apr validate honors package and platform filters"
$APR --json validate --registry maint-reg \
  --package maint-runner \
  --platform x86_64-linux \
  --jobs 2 > /tmp/maint-validate-runner.json 2>&1 || {
  cat /tmp/maint-validate-runner.json
  fail "apr --json validate filtered to one package succeeds"
}
"$JQ" -e \
  '.status == "ok"
    and .package == "maint-runner"
    and .platform == "x86_64-linux"
    and .checked == 1
    and .found == 1
    and .missing == 0' \
  /tmp/maint-validate-runner.json >/dev/null || {
  cat /tmp/maint-validate-runner.json
  fail "apr --json validate honors package and platform filters"
}
pass "apr --json validate honors package and platform filters"
if $APR validate --registry maint-reg --jobs 0 \
  > /tmp/maint-validate-jobs-zero.out 2>&1; then
  cat /tmp/maint-validate-jobs-zero.out
  fail "apr validate should reject zero parallelism"
else
  assert_file_contains /tmp/maint-validate-jobs-zero.out \
    "jobs must be greater than zero" \
    "apr validate rejects zero parallelism"
fi

rm -f "/tmp/maint-cache/$CURL_HASH.narinfo"
if $APR validate --registry maint-reg --package maint-curl --jobs 1 \
  > /tmp/maint-validate-missing-curl.out 2>&1; then
  cat /tmp/maint-validate-missing-curl.out
  fail "apr validate should fail when a cache entry is missing"
else
  cat /tmp/maint-validate-missing-curl.out
  assert_file_contains /tmp/maint-validate-missing-curl.out \
    "not found in any cache" \
    "apr validate reports the missing cache entry before fix"
fi
if $APR --json validate --registry maint-reg --package maint-curl --jobs 1 \
  > /tmp/maint-validate-missing-curl.json 2>&1; then
  cat /tmp/maint-validate-missing-curl.json
  fail "apr --json validate should fail when a cache entry is missing"
else
  "$JQ" -e --arg store "$CURL_STORE" \
    '.error
      | contains("0 found, 1 missing")
      and contains("maint-curl")
      and contains($store)' \
    /tmp/maint-validate-missing-curl.json >/dev/null || {
    cat /tmp/maint-validate-missing-curl.json
    fail "apr --json validate reports the missing cache entry before fix"
  }
  pass "apr --json validate reports the missing cache entry before fix"
fi
$APR --json validate --registry maint-reg --package maint-curl --jobs 1 --fix \
  > /tmp/maint-validate-fix-curl.json 2>&1 || {
  cat /tmp/maint-validate-fix-curl.json
  fail "apr validate --fix prunes missing cache entry metadata"
}
"$JQ" -e --arg store "$CURL_STORE" \
  '.status == "fixed"
    and .package == "maint-curl"
    and .fix == true
    and .checked == 1
    and .found == 0
    and .missing == 1
    and .removed == 1
    and (.missing_entries | length == 1)
    and .missing_entries[0].name == "maint-curl"
    and .missing_entries[0].store_path == $store
    and (.missing_entries[0].details | length > 0)' \
  /tmp/maint-validate-fix-curl.json >/dev/null || {
  cat /tmp/maint-validate-fix-curl.json
  fail "apr --json validate --fix reports pruned missing entry"
}
pass "apr --json validate --fix reports pruned missing entry"
assert_file_not_exists "$REG_DIR/packages/m/maint-curl.toml" \
  "apr validate --fix removes package with no cached versions"
$APR packages --registry maint-reg \
  > /tmp/maint-packages-after-validate-fix.out 2>&1 || {
  cat /tmp/maint-packages-after-validate-fix.out
  fail "apr packages succeeds after validate --fix"
}
assert_file_not_contains /tmp/maint-packages-after-validate-fix.out \
  "maint-curl" \
  "apr packages hides cache-pruned package"
assert_file_contains /tmp/maint-packages-after-validate-fix.out \
  "maint-runner" \
  "apr packages keeps cache-backed package after validate --fix"
git -C "$REG_DIR" status --short > /tmp/maint-validate-fix-status.out
assert_file_contains /tmp/maint-validate-fix-status.out \
  "packages/m/maint-curl.toml" \
  "apr validate --fix leaves a maintainer changeset"
git -C "$REG_DIR" add -A
git -C "$REG_DIR" commit -m "drop maint-curl missing from cache" \
  > /tmp/maint-validate-fix-commit.out 2>&1 || {
  cat /tmp/maint-validate-fix-commit.out
  fail "maintainer commits validate --fix changeset"
}
cat /tmp/maint-validate-fix-commit.out
$APR verify --registry maint-reg \
  > /tmp/maint-verify-after-validate-fix.out 2>&1 || {
  cat /tmp/maint-verify-after-validate-fix.out
  fail "apr verify accepts registry after validate --fix"
}
assert_file_contains /tmp/maint-verify-after-validate-fix.out \
  "no errors" \
  "apr verify validates registry after validate --fix"
