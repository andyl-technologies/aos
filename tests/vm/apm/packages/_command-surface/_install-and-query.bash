# Phase 2 of the APM command-surface VM workflow: consumer install, search,
# show, list, hold, depends/rdepends, policy, files, source, and verify.
# Embedded by tests/vm/apm/packages/command-surface.nix after _setup-and-publish.bash.

echo "==> Consumer: install command-surface packages through apm"
export HOME=/tmp/surface-consumer
export USER=surfaceuser
APM_CONFIG="$HOME/.config/apm"
mkdir -p "$HOME"
$APM registry add --no-verify file:///tmp/surface-origin.git \
  --name surface-reg \
  --branch "$DEFAULT_BRANCH" > /tmp/surface-registry-add.out 2>&1 || {
  cat /tmp/surface-registry-add.out
  fail "apm registry add syncs command-surface registry"
}
cat /tmp/surface-registry-add.out

delete_store_path "$SURFACE_STORE" "surfacepkg"
delete_store_path "$LEAF_STORE" "surface-leaf"
delete_store_path "$UPGRADE_V1_STORE" "upgradeface-v1"
delete_store_path "$SOURCE_V1_STORE" "sourceful-v1"
delete_store_path "$SOURCE_V1_SRC_STORE" "sourceful-source-v1"
delete_store_path "$SOURCE_CLOSURE_SRC_STORE" "sourceclosure-source-root"
delete_store_path "$SOURCE_CLOSURE_DEP_STORE" "sourceclosure-source-helper"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"

$APM --json install surfacepkg --registry surface-reg --yes > /tmp/surface-install.json 2>&1 || {
  cat /tmp/surface-install.json
  fail "apm install downloads surfacepkg closure"
}
"$JQ" -e \
  --arg surface "$SURFACE_STORE" \
  --arg leaf "$LEAF_STORE" \
  '.action == "install"
    and .status == "installed"
    and .requested == ["surfacepkg"]
    and .reinstall == false
    and .download_only == false
    and .no_deps == false
    and .dry_run == false
    and .generation == 1
    and (.roots | length == 1)
    and .roots[0].name == "surfacepkg"
    and .roots[0].registry == "surface-reg"
    and .roots[0].store_path == $surface
    and .roots[0].explicit == true
    and (.closure | any(.name == "surfacepkg" and .store_path == $surface and .explicit == true))
    and (.closure | any(.name == "surface-leaf" and .store_path == $leaf and .explicit == false))
    and (.downloads.planned >= 2)
    and (.downloads.downloaded >= 2)
    and (.downloads.imported >= 2)' \
  /tmp/surface-install.json >/dev/null || {
  cat /tmp/surface-install.json
  fail "apm --json install reports real dependency install"
}
pass "apm --json install reports real dependency install"
assert_store_valid "$SURFACE_STORE" "surfacepkg"
assert_store_valid "$LEAF_STORE" "surface-leaf"
"$SURFACE_BIN" > /tmp/surface-run.out
assert_file_contains /tmp/surface-run.out "^surfacepkg 1.0.0 via surface-leaf 1.0.0$" \
  "installed surfacepkg executable runs from profile"
"$LEAF_BIN" > /tmp/surface-leaf-run.out
assert_file_contains /tmp/surface-leaf-run.out "^surface-leaf 1.0.0$" \
  "installed dependency executable runs from profile"
assert_file_contains "$PROFILE/meta/$SURFACE_HASH.json" '"explicit": true' \
  "surfacepkg metadata is explicit"
assert_file_contains "$PROFILE/meta/$LEAF_HASH.json" '"explicit": false' \
  "surface-leaf metadata is automatic"

$APM install upgradeface --registry surface-reg --yes > /tmp/surface-install-upgradeface.out 2>&1 || {
  cat /tmp/surface-install-upgradeface.out
  fail "apm install downloads upgradeface v1"
}
cat /tmp/surface-install-upgradeface.out
assert_store_valid "$UPGRADE_V1_STORE" "upgradeface-v1"
"$UPGRADE_BIN" > /tmp/surface-upgradeface-v1-run.out
assert_file_contains /tmp/surface-upgradeface-v1-run.out "^upgradeface 1.0.0$" \
  "installed upgradeface v1 executable runs from profile"

$APM install sourceful --registry surface-reg --yes > /tmp/surface-install-sourceful.out 2>&1 || {
  cat /tmp/surface-install-sourceful.out
  fail "apm install downloads sourceful v1"
}
cat /tmp/surface-install-sourceful.out
assert_file_contains /tmp/surface-install-sourceful.out "Downloading 1 NAR" \
  "sourceful install downloads v1 NAR"
assert_file_contains /tmp/surface-install-sourceful.out "Installed 1 package" \
  "sourceful install creates profile generation"
assert_store_valid "$SOURCE_V1_STORE" "sourceful-v1"
"$SOURCE_BIN" > /tmp/surface-sourceful-v1-run.out
assert_file_contains /tmp/surface-sourceful-v1-run.out "^sourceful 1.0.0$" \
  "installed sourceful v1 executable runs from profile"
assert_file_contains "$PROFILE/meta/$SOURCE_V1_HASH.json" \
  "$SOURCE_V1_SRC_STORE" "sourceful metadata records v1 source root"
assert_symlink_exists "$PROFILE/current/src/$SOURCE_V1_SRC_HASH" \
  "sourceful v1 source root is active after install"
assert_store_missing "$SOURCE_V1_SRC_STORE" \
  "sourceful v1 source root before explicit fetch"
assert_file_contains "$PROFILE/meta/$SOURCE_V1_HASH.json" '"explicit": true' \
  "sourceful metadata is explicit"

run_ok search-desc "$APM" search Surface
assert_file_contains /tmp/surface-search-desc.out "^surfacepkg 1.0.0 \[registry: surface-reg\] - Surface command fixture$" "apm search labels the registry separately"
run_ok search-names "$APM" search surface --names-only
assert_file_contains /tmp/surface-search-names.out "surfacepkg" "apm search --names-only finds package names"
run_ok search-installed "$APM" search surface --installed
assert_file_contains /tmp/surface-search-installed.out "^surfacepkg 1.0.0 \[registry: surface-reg\] - Surface command fixture$" "apm search --installed labels the source registry"
run_ok search-installed-json "$APM" --json search surface --installed
"$JQ" -e \
  'map(select(.name == "surfacepkg" and .registry == "surface-reg" and .version == "1.0.0")) | length == 1' \
  /tmp/surface-search-installed-json.out >/dev/null

run_ok show "$APM" show surfacepkg
assert_file_contains /tmp/surface-show.out "Surface command fixture" "apm show prints package details"
assert_file_contains /tmp/surface-show.out "Installed.*yes" "apm show sees installed profile metadata"
assert_file_contains /tmp/surface-show.out "surface-leaf" "apm show resolves real dependency names"
run_ok show-json "$APM" --json show surfacepkg
"$JQ" -e --arg store "$SURFACE_STORE" \
  '.name == "surfacepkg"
    and .registry == "surface-reg"
    and .version == "1.0.0"
    and .installed == true
    and .store_path == $store
    and (.dependencies | index("surface-leaf"))' \
  /tmp/surface-show-json.out >/dev/null
run_ok show-permissions "$APM" show surfacepkg --permissions
assert_file_contains /tmp/surface-show-permissions.out "surfacepkg" \
  "apm show --permissions resolves the real package"
run_ok list "$APM" list
assert_file_contains /tmp/surface-list.out "surfacepkg/surface-reg" "apm list includes registry package"
run_ok list-installed "$APM" list --installed
assert_file_contains /tmp/surface-list-installed.out "surfacepkg/surface-reg" \
  "apm list --installed reports surfacepkg"
assert_file_contains /tmp/surface-list-installed.out "upgradeface/surface-reg" \
  "apm list --installed reports upgradeface"
assert_file_contains /tmp/surface-list-installed.out "sourceful/surface-reg" \
  "apm list --installed reports sourceful"
run_ok list-installed-json "$APM" --json list --installed
"$JQ" -e \
  'map(.name) as $names
    | ($names | index("surfacepkg"))
    and ($names | index("surface-leaf"))
    and ($names | index("upgradeface"))
    and ($names | index("sourceful"))
    and (map(select(.name == "surfacepkg" and .status == "installed")) | length == 1)' \
  /tmp/surface-list-installed-json.out >/dev/null

$APM --json hold surfacepkg > /tmp/surface-hold.json 2>&1 || {
  cat /tmp/surface-hold.json
  fail "apm hold succeeds for real installed package"
}
"$JQ" -e --arg store "$SURFACE_STORE" \
  '.action == "hold"
    and .status == "held"
    and .package == "surfacepkg"
    and .name == "surfacepkg"
    and .version == "1.0.0"
    and .registry == "surface-reg"
    and .store_path == $store
    and .held == true' \
  /tmp/surface-hold.json >/dev/null || {
  cat /tmp/surface-hold.json
  fail "apm --json hold reports real installed package"
}
run_ok list-held "$APM" list --held
assert_file_contains /tmp/surface-list-held.out "surfacepkg/surface-reg" \
  "apm list --held reports held package"
run_ok list-held-json "$APM" --json list --held
"$JQ" -e \
  'length == 1
    and .[0].name == "surfacepkg"
    and .[0].registry == "surface-reg"
    and (.[0].status | contains("installed"))
    and (.[0].status | contains("held"))' \
  /tmp/surface-list-held-json.out >/dev/null
run_ok held-json "$APM" --json held
"$JQ" -e \
  'length == 1
    and .[0].name == "surfacepkg"
    and .[0].registry == "surface-reg"
    and .[0].version == "1.0.0"
    and (.[0].store_path | contains("surfacepkg-1.0.0"))' \
  /tmp/surface-held-json.out >/dev/null

run_ok depends "$APM" depends surfacepkg
assert_file_contains /tmp/surface-depends.out "surface-leaf" \
  "apm depends resolves real published dependency"
run_ok depends-json "$APM" --json depends surfacepkg
"$JQ" -e \
  '.package == "surfacepkg"
    and .installed == true
    and .registry == "surface-reg"
    and .tree.name == "surfacepkg"
    and (.tree.children | any(.name == "surface-leaf"))' \
  /tmp/surface-depends-json.out >/dev/null
run_ok rdepends "$APM" rdepends surface-leaf
assert_file_contains /tmp/surface-rdepends.out "surfacepkg" \
  "apm rdepends finds real installed reverse dependency"
run_ok rdepends-json "$APM" --json rdepends surface-leaf
"$JQ" -e \
  '.package == "surface-leaf"
    and .target_versions == "1.0.0"
    and (.dependents | any(.name == "surfacepkg" and .version == "1.0.0"))' \
  /tmp/surface-rdepends-json.out >/dev/null
run_ok policy-surface "$APM" policy surfacepkg
assert_file_contains /tmp/surface-policy-surface.out "Candidate: 1.0.0" \
  "apm policy reports current surfacepkg candidate"
assert_file_contains /tmp/surface-policy-surface.out "Installed: 1.0.0" \
  "apm policy reports installed surfacepkg version"
run_ok policy-surface-json "$APM" --json policy surfacepkg
"$JQ" -e \
  '.package == "surfacepkg"
    and .installed == "1.0.0"
    and .candidate == "1.0.0"
    and (.versions | any(.version == "1.0.0" and .registry == "surface-reg" and .installed == true))' \
  /tmp/surface-policy-surface-json.out >/dev/null

run_ok files "$APM" files surfacepkg
assert_file_contains /tmp/surface-files.out "bin/surfacepkg" \
  "apm files walks installed store path"
run_ok files-json "$APM" --json files surfacepkg
"$JQ" -e 'index("bin/surfacepkg") != null' \
  /tmp/surface-files-json.out >/dev/null
run_fail source-default "$APM" source surfacepkg
assert_file_contains /tmp/surface-source-default.out "no source derivation recorded" \
  "apm source reports APR-published packages without source drv"
run_fail source-fetch "$APM" source surfacepkg --fetch
assert_file_contains /tmp/surface-source-fetch.out "no source derivation recorded" \
  "apm source --fetch reports missing source drv"
assert_store_missing "$SOURCE_CLOSURE_SRC_STORE" \
  "sourceclosure source root before explicit fetch"
assert_store_missing "$SOURCE_CLOSURE_DEP_STORE" \
  "sourceclosure source-only dependency before explicit fetch"
run_ok sourceclosure-source "$APM" source sourceclosure
assert_file_contains /tmp/surface-sourceclosure-source.out "$SOURCE_CLOSURE_SRC_STORE" \
  "apm source reports registry candidate source closure root"
run_ok sourceclosure-fetch "$APM" source sourceclosure --fetch
assert_file_contains /tmp/surface-sourceclosure-fetch.out "Downloading 2 NAR" \
  "apm source --fetch downloads source root and source-only dependency"
assert_file_contains /tmp/surface-sourceclosure-fetch.out "Source realised: $SOURCE_CLOSURE_SRC_STORE" \
  "apm source --fetch realises registry candidate source closure root"
assert_store_valid "$SOURCE_CLOSURE_SRC_STORE" "sourceclosure-source-root"
assert_store_valid "$SOURCE_CLOSURE_DEP_STORE" "sourceclosure-source-helper"
"$SOURCE_CLOSURE_SRC_STORE/bin/sourceclosure-source" > /tmp/surface-sourceclosure-run.out
assert_file_contains /tmp/surface-sourceclosure-run.out \
  "^sourceclosure source 1.0.0 via sourceclosure-source-helper 1.0.0$" \
  "fetched source closure executes with its source-only dependency"
run_ok source-sourceful "$APM" source sourceful
assert_file_contains /tmp/surface-source-sourceful.out "$SOURCE_V1_SRC_STORE" \
  "apm source reports sourceful v1 source path"
assert_file_contains /tmp/surface-source-sourceful.out "Source NAR hash" \
  "apm source reports sourceful source NAR hash"
run_ok source-sourceful-json "$APM" --json source sourceful
"$JQ" -e --arg source "$SOURCE_V1_SRC_STORE" --arg store "$SOURCE_V1_STORE" \
  '.package == "sourceful"
    and .registry == "surface-reg"
    and .source_drv == $source
    and .installed == true
    and .installed_store_path == $store
    and (.source_nar_hash | startswith("sha256:"))' \
  /tmp/surface-source-sourceful-json.out >/dev/null
run_ok source-sourceful-show-drv "$APM" source sourceful --show-drv
assert_file_contains /tmp/surface-source-sourceful-show-drv.out "$SOURCE_V1_SRC_STORE" \
  "apm source --show-drv reports sourceful v1 source path"
run_ok source-sourceful-show-drv-json "$APM" --json source sourceful --show-drv
"$JQ" -e --arg source "$SOURCE_V1_SRC_STORE" --arg store "$SOURCE_V1_STORE" \
  '.package == "sourceful"
    and .registry == "surface-reg"
    and .source_drv == $source
    and .installed == true
    and .installed_store_path == $store
    and (.source_nar_hash | startswith("sha256:"))' \
  /tmp/surface-source-sourceful-show-drv-json.out >/dev/null
run_ok source-sourceful-fetch-json-missing "$APM" --json source sourceful --fetch
"$JQ" -e --arg source "$SOURCE_V1_SRC_STORE" --arg store "$SOURCE_V1_STORE" \
  '.package == "sourceful"
    and .registry == "surface-reg"
    and .source_drv == $source
    and .installed == true
    and .installed_store_path == $store
    and .realised_path == $source
    and (.source_nar_hash | startswith("sha256:"))' \
  /tmp/surface-source-sourceful-fetch-json-missing.out >/dev/null
assert_file_not_contains /tmp/surface-source-sourceful-fetch-json-missing.out "Fetching source" \
  "apm --json source --fetch emits clean JSON while downloading source"
assert_store_valid "$SOURCE_V1_SRC_STORE" "sourceful-source-v1-json-fetch"
delete_store_path "$SOURCE_V1_SRC_STORE" "sourceful-source-v1-after-json-fetch"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
run_ok source-sourceful-fetch "$APM" source sourceful --fetch
assert_file_contains /tmp/surface-source-sourceful-fetch.out "Downloading 1 NAR" \
  "apm source --fetch downloads missing sourceful v1 source NAR"
assert_file_contains /tmp/surface-source-sourceful-fetch.out "Source realised: $SOURCE_V1_SRC_STORE" \
  "apm source --fetch realises sourceful v1 derivation"
assert_store_valid "$SOURCE_V1_SRC_STORE" "sourceful-source-v1"
run_ok source-sourceful-fetch-json "$APM" --json source sourceful --fetch
"$JQ" -e --arg source "$SOURCE_V1_SRC_STORE" --arg store "$SOURCE_V1_STORE" \
  '.package == "sourceful"
    and .registry == "surface-reg"
    and .source_drv == $source
    and .installed == true
    and .installed_store_path == $store
    and .realised_path == $source
    and (.source_nar_hash | startswith("sha256:"))' \
  /tmp/surface-source-sourceful-fetch-json.out >/dev/null
run_ok source-sourceful-verify "$APM" source sourceful --verify
assert_file_contains /tmp/surface-source-sourceful-verify.out "$SOURCE_V1_SRC_STORE" \
  "apm source --verify uses sourceful v1 source path"
assert_file_contains /tmp/surface-source-sourceful-verify.out "matches installed binary" \
  "apm source --verify compares sourceful rebuild with installed binary"
delete_store_path "$SOURCE_V1_SRC_STORE" "sourceful-source-v1-before-json-verify"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
run_ok source-sourceful-verify-json "$APM" --json source sourceful --verify
"$JQ" -e --arg source "$SOURCE_V1_SRC_STORE" --arg store "$SOURCE_V1_STORE" \
  '.package == "sourceful"
    and .registry == "surface-reg"
    and .source_drv == $source
    and .installed == true
    and .installed_store_path == $store
    and .built_path == $source
    and .verified == true
    and (.expected_nar_hash | startswith("sha256:"))
    and (.actual_nar_hash | startswith("sha256:"))' \
  /tmp/surface-source-sourceful-verify-json.out >/dev/null
assert_file_not_contains /tmp/surface-source-sourceful-verify-json.out "Rebuilding" \
  "apm --json source --verify emits clean JSON while downloading source"
assert_store_valid "$SOURCE_V1_SRC_STORE" "sourceful-source-v1-json-verify"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"
$APM reinstall sourceful --yes > /tmp/surface-reinstall-sourceful.out 2>&1 || {
  cat /tmp/surface-reinstall-sourceful.out
  fail "apm reinstall downloads and rewrites sourceful v1"
}
cat /tmp/surface-reinstall-sourceful.out
assert_file_contains /tmp/surface-reinstall-sourceful.out "Downloading 1 NAR" \
  "sourceful reinstall downloads v1 NAR"
assert_file_contains /tmp/surface-reinstall-sourceful.out "Reinstalled 1 package" \
  "sourceful reinstall creates profile generation"
"$SOURCE_BIN" > /tmp/surface-sourceful-v1-run-after-reinstall.out
assert_file_contains /tmp/surface-sourceful-v1-run-after-reinstall.out "^sourceful 1.0.0$" \
  "sourceful v1 executable runs after reinstall"
assert_symlink_exists "$PROFILE/current/src/$SOURCE_V1_SRC_HASH" \
  "sourceful reinstall keeps v1 source root active"
assert_file_contains "$PROFILE/meta/$SOURCE_V1_HASH.json" \
  "$SOURCE_V1_SRC_STORE" "sourceful reinstall preserves v1 source metadata"
run_ok verify "$APM" verify surfacepkg
assert_file_contains /tmp/surface-verify.out "integrity verified" \
  "apm verify validates real installed NAR hash"
run_ok verify-json "$APM" --json verify surfacepkg
"$JQ" -e --arg store "$SURFACE_STORE" \
  '.package == "surfacepkg"
    and .registry == "surface-reg"
    and .version == "1.0.0"
    and .store_path == $store
    and .verified == true
    and (.expected_nar_hash | startswith("sha256:"))
    and (.actual_nar_hash | startswith("sha256:"))' \
  /tmp/surface-verify-json.out >/dev/null
