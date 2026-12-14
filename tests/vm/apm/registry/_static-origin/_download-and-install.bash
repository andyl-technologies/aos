# Phase 2 of the static-origin closure VM workflow: consumer sync, no-deps
# refusal, JSON and text download-only, normal install, and source --verify.
# Embedded by tests/vm/apm/registry/static-origin.nix after _setup-and-stock-nix.bash.

export HOME=/tmp/static-release-consumer
export USER=staticreleaseuser
mkdir -p "$HOME"
$APM registry add http://127.0.0.1:18120 \
  --name static-release-reg \
  --trust-key "$STATIC_RELEASE_TRUST_KEY" \
  --branch "$DEFAULT_BRANCH" > /tmp/static-release-add.out 2>&1 || {
  cat /tmp/static-release-add.out
  fail "apm registry add syncs uploaded static origin"
}
cat /tmp/static-release-add.out
assert_file_contains /tmp/static-release-add.out "Signing.*trusted key.*pinned" \
  "consumer pins static release registry signing key"
assert_file_contains "$HOME/.local/share/apm/registries/static-release-reg/registry.toml" \
  "http://127.0.0.1:18120" \
  "consumer synced cache endpoint from uploaded origin"
$APM search static-closure --registry static-release-reg \
  > /tmp/static-release-search.out 2>&1 || {
  cat /tmp/static-release-search.out
  fail "apm search sees uploaded release package"
}
assert_file_contains /tmp/static-release-search.out "static-closure" \
  "consumer sees package from uploaded static origin"

delete_store_path "$ROOT_STORE" "closure-root"
delete_store_path "$LEAF_STORE" "closure-leaf"
assert_store_missing "$ROOT_SOURCE_STORE" "closure-root-source"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"

echo "==> Consumer: no-deps refuses an unpublished missing closure reference"
if $APM install static-closure \
  --registry static-release-reg \
  --no-deps \
  --yes > /tmp/static-release-no-deps-missing.out 2>&1; then
  cat /tmp/static-release-no-deps-missing.out
  fail "apm install --no-deps should fail when anonymous closure dependency is absent"
else
  cat /tmp/static-release-no-deps-missing.out
  pass "apm install --no-deps fails before downloading anonymous closure dependency"
fi
assert_file_contains /tmp/static-release-no-deps-missing.out \
  "no-deps requested but dependency store path" \
  "failed no-deps install reports missing anonymous dependency"
assert_file_not_contains /tmp/static-release-no-deps-missing.out "Downloading" \
  "failed no-deps install does not download NAR bodies"
if [ "$(cache_nar_count)" = "0" ]; then
  pass "failed no-deps install leaves NAR cache empty"
else
  fail "failed no-deps install should not cache release NARs"
fi
assert_store_missing "$ROOT_STORE" "closure-root"
assert_store_missing "$LEAF_STORE" "closure-leaf"
assert_store_missing "$ROOT_SOURCE_STORE" "closure-root-source"
if [ "$(generation_count)" = "0" ] && [ ! -e "$PROFILE/current" ]; then
  pass "failed no-deps install creates no profile generation"
else
  fail "failed no-deps install should not create a profile generation"
fi

echo "==> Consumer: JSON download-only fetches anonymous closure without importing"
NAR_GETS_BEFORE_JSON_DOWNLOAD_ONLY=$(cache_nar_http_get_count)
$APM --json install static-closure \
  --registry static-release-reg \
  --download-only \
  --yes > /tmp/static-release-download-only-json.out 2>&1 || {
  cat /tmp/static-release-download-only-json.out
  fail "apm --json install --download-only downloads anonymous release closure"
}
if "$JQ" -e --arg root "$ROOT_STORE" --arg leaf "$LEAF_STORE" \
  '[.downloads.paths[].store_path] as $downloaded_paths
  | .action == "install"
    and .status == "downloaded"
    and .download_only == true
    and .dry_run == false
    and .generation == null
    and .downloads.planned == 2
    and .downloads.downloaded == 2
    and .downloads.imported == 0
    and (.roots | length == 1)
    and .roots[0].name == "static-closure"
    and (.closure | length == 1)
    and ($downloaded_paths | index($root) != null)
    and ($downloaded_paths | index($leaf) != null)' \
  /tmp/static-release-download-only-json.out >/dev/null; then
  pass "apm --json install --download-only reports downloaded anonymous closure"
else
  cat /tmp/static-release-download-only-json.out
  fail "apm --json install --download-only reports downloaded anonymous closure"
fi
assert_file_not_contains /tmp/static-release-download-only-json.out "Downloading" \
  "apm --json install --download-only emits clean JSON while downloading"
if [ "$(cache_nar_count)" = "2" ]; then
  pass "json download-only leaves root and dependency NARs in user cache"
else
  fail "json download-only should cache exactly two release NARs"
fi
EXPECTED_NAR_GETS_AFTER_JSON_DOWNLOAD_ONLY=$((NAR_GETS_BEFORE_JSON_DOWNLOAD_ONLY + 2))
if [ "$(cache_nar_http_get_count)" = "$EXPECTED_NAR_GETS_AFTER_JSON_DOWNLOAD_ONLY" ]; then
  pass "json download-only fetches exactly two release NAR bodies"
else
  cat /tmp/static-release-http.log || true
  fail "json download-only should fetch exactly two release NAR bodies"
fi
assert_store_missing "$ROOT_STORE" "closure-root"
assert_store_missing "$LEAF_STORE" "closure-leaf"
assert_store_missing "$ROOT_SOURCE_STORE" "closure-root-source"
if [ "$(generation_count)" = "0" ] && [ ! -e "$PROFILE/current" ]; then
  pass "json download-only creates no profile generation"
else
  fail "json download-only should not create a profile generation"
fi
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"

echo "==> Consumer: download-only fetches anonymous closure without importing"
NAR_GETS_BEFORE_DOWNLOAD_ONLY=$(cache_nar_http_get_count)
$APM install static-closure \
  --registry static-release-reg \
  --download-only \
  --yes > /tmp/static-release-download-only.out 2>&1 || {
  cat /tmp/static-release-download-only.out
  fail "apm install --download-only downloads anonymous release closure"
}
cat /tmp/static-release-download-only.out
assert_file_contains /tmp/static-release-download-only.out "Downloading 2 NAR" \
  "download-only downloads root and anonymous dependency NARs"
assert_file_contains /tmp/static-release-download-only.out "no profile changes made" \
  "download-only reports no profile mutation"
assert_file_not_contains /tmp/static-release-download-only.out "Importing packages" \
  "download-only does not import release closure"
assert_file_not_contains /tmp/static-release-download-only.out "Updating profile" \
  "download-only does not update profile"
if [ "$(cache_nar_count)" = "2" ]; then
  pass "download-only leaves root and dependency NARs in user cache"
else
  fail "download-only should cache exactly two release NARs"
fi
EXPECTED_NAR_GETS_AFTER_DOWNLOAD_ONLY=$((NAR_GETS_BEFORE_DOWNLOAD_ONLY + 2))
if [ "$(cache_nar_http_get_count)" = "$EXPECTED_NAR_GETS_AFTER_DOWNLOAD_ONLY" ]; then
  pass "download-only fetches exactly two release NAR bodies"
else
  cat /tmp/static-release-http.log || true
  fail "download-only should fetch exactly two release NAR bodies"
fi
assert_store_missing "$ROOT_STORE" "closure-root"
assert_store_missing "$LEAF_STORE" "closure-leaf"
assert_store_missing "$ROOT_SOURCE_STORE" "closure-root-source"
if [ "$(generation_count)" = "0" ] && [ ! -e "$PROFILE/current" ]; then
  pass "download-only creates no profile generation"
else
  fail "download-only should not create a profile generation"
fi

echo "==> Consumer: normal install reuses cached anonymous closure and activates"
NAR_GETS_BEFORE_INSTALL=$(cache_nar_http_get_count)
$APM install static-closure --registry static-release-reg --yes \
  > /tmp/static-release-install.out 2>&1 || {
  cat /tmp/static-release-install.out
  fail "apm install downloads anonymous closure from uploaded origin"
}
cat /tmp/static-release-install.out
assert_file_contains /tmp/static-release-install.out "Downloading" \
  "apm install downloads release closure NARs"
assert_file_contains /tmp/static-release-install.out "Installed 1 package" \
  "apm install activates static release package"
if [ "$(cache_nar_http_get_count)" = "$NAR_GETS_BEFORE_INSTALL" ]; then
  pass "normal install reuses cached anonymous closure NAR bodies"
else
  cat /tmp/static-release-http.log || true
  fail "normal install should not refetch cached anonymous closure NAR bodies"
fi
if [ "$(cache_nar_count)" = "2" ]; then
  pass "download cache contains the root and dependency NARs"
else
  fail "download cache should contain exactly two NARs"
fi
assert_store_valid "$ROOT_STORE" "closure-root"
assert_store_valid "$LEAF_STORE" "closure-leaf"
assert_store_missing "$ROOT_SOURCE_STORE" "closure-root-source"

"$PROFILE/current/bin/closure-root" > /tmp/static-release-run.out
assert_file_contains /tmp/static-release-run.out \
  "^closure-root 1.0.0 via closure-leaf 1.0.0$" \
  "installed release closure executes with its dependency"
if [ -L "$PROFILE/current/src/$ROOT_SOURCE_HASH" ]; then
  pass "installed release closure roots v1 source provenance"
else
  fail "installed release closure should root v1 source provenance"
fi
$APM source static-closure --verify \
  > /tmp/static-release-source-verify.out 2>&1 || {
  cat /tmp/static-release-source-verify.out
  fail "apm source --verify validates release-published source provenance"
}
cat /tmp/static-release-source-verify.out
assert_file_contains /tmp/static-release-source-verify.out "Downloading 1 NAR" \
  "apm source --verify fetches missing v1 source path"
assert_file_contains /tmp/static-release-source-verify.out "$ROOT_SOURCE_STORE" \
  "apm source --verify uses v1 release source path"
assert_file_contains /tmp/static-release-source-verify.out "matches installed binary" \
  "apm source --verify compares v1 release source with installed binary"
assert_store_valid "$ROOT_SOURCE_STORE" "closure-root-source"
