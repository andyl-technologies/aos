# End-to-end APR/APM package install, upgrade, rollback, remove, and autoremove VM test.
# Embedded by tests/vm/apm/e2e.nix after _e2e/_common.bash.

run_e2e_full_lifecycle() {
echo "==> Test: APR/APM package lifecycle with real downloads"

TOOL_V1_STORE="$E2E_TOOL_V1"
TOOL_V2_STORE="$E2E_TOOL_V2"
TOOL_V1_DEP_STORE="$E2E_HELPER_V1"
TOOL_V2_DEP_STORE="$E2E_HELPER_V2"
TOOL_V1_HASH=$(basename "$TOOL_V1_STORE" | cut -d- -f1)
TOOL_V2_HASH=$(basename "$TOOL_V2_STORE" | cut -d- -f1)
TOOL_V1_DEP_HASH=$(basename "$TOOL_V1_DEP_STORE" | cut -d- -f1)
TOOL_V2_DEP_HASH=$(basename "$TOOL_V2_DEP_STORE" | cut -d- -f1)

publish_e2e_tool() {
  version="$1"
  store_path="$2"
  dep_store_path="$3"
  project="$4"
  run_logged "/tmp/e2e-publish-interpreters-$version.out" publish_fixture_interpreters "$project" e2e-reg || {
    fail "apr publish fixture interpreter dependencies"
    return 1
  }
  run_logged "/tmp/e2e-publish-helper-$version.out" publish_fixture_package "$project" "$dep_store_path" \
    --registry e2e-reg || {
    fail "apr publish e2e-helper $version"
  }

  run_logged "/tmp/e2e-publish-$version.out" publish_fixture_package "$project" "$store_path" \
    --registry e2e-reg || {
    fail "apr publish e2e-tool $version"
  }

  run_logged "/tmp/e2e-verify-$version.out" "$APR" verify --registry e2e-reg || {
    fail "apr verify accepts e2e-tool $version"
  }

  run_logged "/tmp/e2e-cache-$version.out" "$APR" cache generate \
    --registry e2e-reg \
    --output /tmp/e2e-cache \
    --cache-url http://127.0.0.1:18120 \
    --priority 45 \
    --no-commit || {
    fail "apr cache generate e2e-tool $version"
  }

  commit_fixture_changes "$REG_DIR" "release: e2e-tool $version"
  run_logged "/tmp/e2e-release-$version.out" release_fixture_registry e2e-reg "$version" || {
    fail "apr release authenticates e2e-tool $version"
    return 1
  }
}

create_publish_registry e2e-reg
REG_DIR="$REG_STORAGE/e2e-reg"
REGISTRY_TRUST="e2e-reg:Ed25519:$(cut -d ' ' -f2 /tmp/vm-publish-keys/e2e-reg.pub)"

publish_e2e_tool 1.0.0 "$TOOL_V1_STORE" "$TOOL_V1_DEP_STORE" $E2E_PUBLICATION_V1
assert_file_exists "/tmp/e2e-cache/$TOOL_V1_HASH.narinfo" \
  "static cache has e2e-tool v1 narinfo"
assert_file_exists "/tmp/e2e-cache/$TOOL_V1_DEP_HASH.narinfo" \
  "static cache has e2e-helper v1 narinfo"

$IP link set lo up || true
$IP addr add 127.0.0.1/8 dev lo 2>/dev/null || true
start_static_cache 18120 /tmp/e2e-cache /tmp/e2e-cache-http.log

export HOME=/tmp/e2e-consumer
export USER=e2euser
PROFILE="/var/lib/profiles/per-user/$USER"
mkdir -p "$HOME"
run_logged /tmp/e2e-registry-add.out "$APM" registry add --trust-key "$REGISTRY_TRUST" "file://$REG_DIR" \
  --name e2e-reg \
  --channel stable || {
  fail "apm registry add syncs e2e registry"
}

run_logged /tmp/e2e-search.out "$APM" search e2e-tool --registry e2e-reg || {
  fail "apm search finds e2e-tool"
}
assert_file_contains /tmp/e2e-search.out "e2e-tool" \
  "apm search reports published e2e-tool"
run_logged /tmp/e2e-show-v1.out "$APM" show e2e-tool --registry e2e-reg || {
  fail "apm show resolves e2e-tool v1"
}
assert_file_contains /tmp/e2e-show-v1.out "Version.*1.0.0" \
  "apm show reports e2e-tool v1"

mount -o remount,rw / || true
delete_store_path "$TOOL_V1_STORE" "e2e-tool-v1"
delete_store_path "$TOOL_V1_DEP_STORE" "e2e-helper-v1"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"

run_logged /tmp/e2e-install-v1.out "$APM" install e2e-tool --registry e2e-reg --yes || {
  fail "apm install downloads e2e-tool v1"
}
assert_file_contains /tmp/e2e-install-v1.out "Downloading 2 NAR" \
  "apm install downloads e2e-tool v1 closure"
assert_file_contains /tmp/e2e-install-v1.out "Installed 1 package" \
  "apm install creates e2e profile generation"
assert_store_valid "$TOOL_V1_STORE" "e2e-tool-v1"
assert_store_valid "$TOOL_V1_DEP_STORE" "e2e-helper-v1"
"$PROFILE/current/bin/e2e-tool" > /tmp/e2e-run-v1.out
assert_file_contains /tmp/e2e-run-v1.out "e2e-helper 1.0.0 executed" \
  "installed e2e-tool v1 executes dependency"
assert_file_contains /tmp/e2e-run-v1.out "e2e-tool 1.0.0 executed" \
  "installed e2e-tool v1 executes from profile"
"$PROFILE/current/bin/e2e-helper" > /tmp/e2e-helper-run-v1.out
assert_file_contains /tmp/e2e-helper-run-v1.out "e2e-helper 1.0.0 executed" \
  "installed e2e-helper v1 executes from profile"
run_logged /tmp/e2e-verify-installed-v1.out "$APM" verify e2e-tool || {
  fail "apm verify succeeds for installed e2e-tool v1"
}
run_logged /tmp/e2e-installed-v1.out "$APM" list --installed || {
  fail "apm list --installed succeeds after installing e2e-tool v1"
}
assert_file_contains /tmp/e2e-installed-v1.out "e2e-tool/e2e-reg" \
  "apm list --installed reports e2e-tool v1"
assert_file_contains /tmp/e2e-installed-v1.out "1.0.0" \
  "apm list --installed reports e2e-tool v1 version"
assert_file_contains /tmp/e2e-installed-v1.out "e2e-helper/e2e-reg" \
  "apm list --installed reports e2e-helper dependency v1"

export HOME=/tmp
APM_CONFIG="$HOME/.config/apm"
publish_e2e_tool 2.0.0 "$TOOL_V2_STORE" "$TOOL_V2_DEP_STORE" $E2E_PUBLICATION_V2
assert_file_exists "/tmp/e2e-cache/$TOOL_V2_HASH.narinfo" \
  "static cache has e2e-tool v2 narinfo"
assert_file_exists "/tmp/e2e-cache/$TOOL_V2_DEP_HASH.narinfo" \
  "static cache has e2e-helper v2 narinfo"

export HOME=/tmp/e2e-consumer
export USER=e2euser
APM_CONFIG="$HOME/.config/apm"
delete_store_path "$TOOL_V2_STORE" "e2e-tool-v2"
delete_store_path "$TOOL_V2_DEP_STORE" "e2e-helper-v2"
rm -rf "$HOME/.cache/apm"
mkdir -p "$HOME/.cache/apm"

run_logged /tmp/e2e-update-v2.out "$APM" update --registry e2e-reg || {
  fail "apm update syncs e2e-tool v2"
}
run_logged /tmp/e2e-upgradable.out "$APM" list --upgradable || {
  fail "apm list --upgradable succeeds for e2e-tool"
}
assert_file_contains /tmp/e2e-upgradable.out "e2e-tool" \
  "apm list --upgradable reports e2e-tool"
assert_file_contains /tmp/e2e-upgradable.out "2.0.0" \
  "apm list --upgradable reports e2e-tool v2"

run_logged /tmp/e2e-upgrade.out "$APM" upgrade --yes || {
  fail "apm upgrade downloads e2e-tool v2"
}
assert_file_contains /tmp/e2e-upgrade.out "Downloading 2 NAR" \
  "apm upgrade downloads e2e-tool v2 closure"
assert_file_contains /tmp/e2e-upgrade.out "Upgraded 1 package" \
  "apm upgrade creates e2e v2 generation"
assert_store_valid "$TOOL_V2_STORE" "e2e-tool-v2"
assert_store_valid "$TOOL_V2_DEP_STORE" "e2e-helper-v2"
"$PROFILE/current/bin/e2e-tool" > /tmp/e2e-run-v2.out
assert_file_contains /tmp/e2e-run-v2.out "e2e-helper 2.0.0 executed" \
  "upgraded e2e-tool v2 executes dependency"
assert_file_contains /tmp/e2e-run-v2.out "e2e-tool 2.0.0 executed" \
  "upgraded e2e-tool v2 executes from profile"
"$PROFILE/current/bin/e2e-helper" > /tmp/e2e-helper-run-v2.out
assert_file_contains /tmp/e2e-helper-run-v2.out "e2e-helper 2.0.0 executed" \
  "upgraded e2e-helper v2 executes from profile"
run_logged /tmp/e2e-installed-v2.out "$APM" list --installed || {
  fail "apm list --installed succeeds after upgrading e2e-tool v2"
}
assert_file_contains /tmp/e2e-installed-v2.out "e2e-tool/e2e-reg" \
  "apm list --installed reports e2e-tool v2"
assert_file_contains /tmp/e2e-installed-v2.out "2.0.0" \
  "apm list --installed reports e2e-tool v2 version"
assert_file_not_contains /tmp/e2e-installed-v2.out "1.0.0" \
  "apm list --installed drops e2e-tool v1 after upgrade"
assert_file_contains /tmp/e2e-installed-v2.out "e2e-helper/e2e-reg" \
  "apm list --installed reports e2e-helper dependency v2"

run_logged /tmp/e2e-rollback.out "$APM" rollback || {
  fail "apm rollback returns e2e-tool to v1"
}
assert_file_contains /tmp/e2e-rollback.out "Restored generation 1 as generation 3" \
  "apm rollback restores e2e v1 in a new generation"
"$PROFILE/current/bin/e2e-tool" > /tmp/e2e-run-rollback.out
assert_file_contains /tmp/e2e-run-rollback.out "e2e-helper 1.0.0 executed" \
  "rolled-back e2e-tool v1 executes dependency"
assert_file_contains /tmp/e2e-run-rollback.out "e2e-tool 1.0.0 executed" \
  "rolled-back e2e-tool v1 executes from profile"
"$PROFILE/current/bin/e2e-helper" > /tmp/e2e-helper-run-rollback.out
assert_file_contains /tmp/e2e-helper-run-rollback.out "e2e-helper 1.0.0 executed" \
  "rolled-back e2e-helper v1 executes from profile"
run_logged /tmp/e2e-verify-rollback.out "$APM" verify e2e-tool || {
  fail "apm verify succeeds after e2e rollback"
}
run_logged /tmp/e2e-installed-rollback.out "$APM" list --installed || {
  fail "apm list --installed succeeds after rolling back e2e-tool"
}
assert_file_contains /tmp/e2e-installed-rollback.out "e2e-tool/e2e-reg" \
  "apm list --installed reports rolled-back e2e-tool"
assert_file_contains /tmp/e2e-installed-rollback.out "1.0.0" \
  "apm list --installed reports rolled-back e2e-tool v1"
assert_file_contains /tmp/e2e-installed-rollback.out "e2e-helper/e2e-reg" \
  "apm list --installed reports rolled-back e2e-helper v1"

run_logged /tmp/e2e-remove.out "$APM" remove e2e-tool --yes || {
  fail "apm remove deletes e2e-tool"
}
assert_file_contains /tmp/e2e-remove.out "Removed" \
  "apm remove reports e2e-tool removal"
if [ -e "$PROFILE/current/bin/e2e-tool" ]; then
  fail "removed e2e-tool executable should not remain in current profile"
else
  pass "removed e2e-tool executable is absent from current profile"
fi
run_logged /tmp/e2e-installed-after-remove.out "$APM" list --installed || {
  fail "apm list --installed succeeds after removing e2e-tool"
}
assert_file_not_contains /tmp/e2e-installed-after-remove.out "e2e-tool" \
  "apm list --installed omits removed e2e-tool"
assert_file_contains /tmp/e2e-installed-after-remove.out "e2e-helper/e2e-reg" \
  "apm list --installed keeps orphaned e2e-helper before autoremove"

run_logged /tmp/e2e-autoremove.out "$APM" autoremove --yes || {
  fail "apm autoremove deletes orphaned e2e-helper"
}
assert_file_contains /tmp/e2e-autoremove.out "Removed" \
  "apm autoremove reports orphaned e2e-helper removal"
run_logged /tmp/e2e-installed-after-autoremove.out "$APM" list --installed || {
  fail "apm list --installed succeeds after autoremoving e2e-helper"
}
assert_file_not_contains /tmp/e2e-installed-after-autoremove.out "e2e-helper" \
  "apm list --installed omits autoremoved e2e-helper"

stop_static_cache
check_fail
}
