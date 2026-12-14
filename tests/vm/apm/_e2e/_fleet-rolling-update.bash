# End-to-end APR/APM rolling update and isolated rollback across two profile consumers.
# Embedded by tests/vm/apm/e2e.nix after _e2e/_common.bash.

run_e2e_fleet_rolling_update() {
echo "==> Test: APR/APM rolling update across two profile consumers"

FLEET_V1_STORE="$FLEET_TOOL_V1"
FLEET_V2_STORE="$FLEET_TOOL_V2"
FLEET_V1_DEP_STORE="$FLEET_HELPER_V1"
FLEET_V2_DEP_STORE="$FLEET_HELPER_V2"
FLEET_V1_HASH=$(basename "$FLEET_V1_STORE" | cut -d- -f1)
FLEET_V2_HASH=$(basename "$FLEET_V2_STORE" | cut -d- -f1)
FLEET_V1_DEP_HASH=$(basename "$FLEET_V1_DEP_STORE" | cut -d- -f1)
FLEET_V2_DEP_HASH=$(basename "$FLEET_V2_DEP_STORE" | cut -d- -f1)

publish_fleet_tool() {
  version="$1"
  store_path="$2"
  dep_store_path="$3"
  project="$4"
  run_logged "/tmp/fleet-publish-interpreters-$version.out" publish_fixture_interpreters "$project" fleet-reg || {
    fail "apr publish fixture interpreter dependencies"
    return 1
  }
  run_logged "/tmp/fleet-publish-helper-$version.out" publish_fixture_package "$project" "$dep_store_path" \
    --registry fleet-reg || {
    fail "apr publish fleet-helper $version"
  }
  run_logged "/tmp/fleet-publish-$version.out" publish_fixture_package "$project" "$store_path" \
    --registry fleet-reg || {
    fail "apr publish fleet-tool $version"
  }
  run_logged "/tmp/fleet-cache-$version.out" "$APR" cache generate \
    --registry fleet-reg \
    --output /tmp/fleet-cache \
    --cache-url http://127.0.0.1:18122 \
    --priority 47 \
    --no-commit || {
    fail "apr cache generate fleet-tool $version"
  }
  commit_fixture_changes "$REG_DIR" "release: fleet-tool $version"
  run_logged "/tmp/fleet-release-$version.out" release_fixture_registry fleet-reg "$version" || {
    fail "apr release authenticates fleet-tool $version"
    return 1
  }
}

run_fleet_profile() {
  user="$1"
  expected_helper="$2"
  expected_tool="$3"
  "/var/lib/profiles/per-user/$user/current/bin/fleet-tool" \
    > "/tmp/fleet-run-$user.out"
  assert_file_contains "/tmp/fleet-run-$user.out" "$expected_helper" \
    "fleet profile $user runs dependency $expected_helper"
  assert_file_contains "/tmp/fleet-run-$user.out" "$expected_tool" \
    "fleet profile $user runs root $expected_tool"
  "/var/lib/profiles/per-user/$user/current/bin/fleet-helper" \
    > "/tmp/fleet-helper-run-$user.out"
  assert_file_contains "/tmp/fleet-helper-run-$user.out" "$expected_helper" \
    "fleet profile $user exposes dependency $expected_helper"
}

create_publish_registry fleet-reg
REG_DIR="$REG_STORAGE/fleet-reg"
REGISTRY_TRUST="fleet-reg:Ed25519:$(cut -d ' ' -f2 /tmp/vm-publish-keys/fleet-reg.pub)"

publish_fleet_tool 1.0.0 "$FLEET_V1_STORE" "$FLEET_V1_DEP_STORE" $FLEET_PUBLICATION_V1
assert_file_exists "/tmp/fleet-cache/$FLEET_V1_HASH.narinfo" \
  "static cache has fleet-tool v1 narinfo"
assert_file_exists "/tmp/fleet-cache/$FLEET_V1_DEP_HASH.narinfo" \
  "static cache has fleet-helper v1 narinfo"

$IP link set lo up || true
$IP addr add 127.0.0.1/8 dev lo 2>/dev/null || true
start_static_cache 18122 /tmp/fleet-cache /tmp/fleet-cache-http.log

mount -o remount,rw / || true
delete_store_path "$FLEET_V1_STORE" "fleet-tool-v1"
delete_store_path "$FLEET_V1_DEP_STORE" "fleet-helper-v1"

export HOME=/tmp/fleet-a
export USER=fleet_a
mkdir -p "$HOME"
run_logged /tmp/fleet-a-add.out "$APM" registry add --trust-key "$REGISTRY_TRUST" "file://$REG_DIR" \
  --name fleet-reg \
  --channel stable || {
  fail "fleet A registry add succeeds"
}
run_logged /tmp/fleet-a-install-v1.out "$APM" install fleet-tool --registry fleet-reg --yes || {
  fail "fleet A installs v1"
}
assert_file_contains /tmp/fleet-a-install-v1.out "Downloading 2 NAR" \
  "fleet A downloads v1 closure"
run_fleet_profile fleet_a \
  "fleet-helper 1.0.0 executed" \
  "fleet-tool 1.0.0 executed"

export HOME=/tmp/fleet-b
export USER=fleet_b
mkdir -p "$HOME"
delete_store_path "$FLEET_V1_STORE" "fleet-tool-v1-fleet-b"
delete_store_path "$FLEET_V1_DEP_STORE" "fleet-helper-v1-fleet-b"
run_logged /tmp/fleet-b-add.out "$APM" registry add --trust-key "$REGISTRY_TRUST" "file://$REG_DIR" \
  --name fleet-reg \
  --channel stable || {
  fail "fleet B registry add succeeds"
}
run_logged /tmp/fleet-b-install-v1.out "$APM" install fleet-tool --registry fleet-reg --yes || {
  fail "fleet B installs v1"
}
assert_file_contains /tmp/fleet-b-install-v1.out "Downloading 2 NAR" \
  "fleet B downloads v1 closure"
run_fleet_profile fleet_a \
  "fleet-helper 1.0.0 executed" \
  "fleet-tool 1.0.0 executed"
run_fleet_profile fleet_b \
  "fleet-helper 1.0.0 executed" \
  "fleet-tool 1.0.0 executed"

export HOME=/tmp
APM_CONFIG="$HOME/.config/apm"
publish_fleet_tool 2.0.0 "$FLEET_V2_STORE" "$FLEET_V2_DEP_STORE" $FLEET_PUBLICATION_V2
assert_file_exists "/tmp/fleet-cache/$FLEET_V2_HASH.narinfo" \
  "static cache has fleet-tool v2 narinfo"
assert_file_exists "/tmp/fleet-cache/$FLEET_V2_DEP_HASH.narinfo" \
  "static cache has fleet-helper v2 narinfo"

export HOME=/tmp/fleet-a
export USER=fleet_a
APM_CONFIG="$HOME/.config/apm"
delete_store_path "$FLEET_V2_STORE" "fleet-tool-v2"
delete_store_path "$FLEET_V2_DEP_STORE" "fleet-helper-v2"
run_logged /tmp/fleet-a-update-v2.out "$APM" update --registry fleet-reg || {
  fail "fleet A update syncs v2"
}
run_logged /tmp/fleet-a-upgrade-v2.out "$APM" upgrade --yes || {
  fail "fleet A upgrades to v2"
}
assert_file_contains /tmp/fleet-a-upgrade-v2.out "Upgraded 1 package" \
  "fleet A upgrade creates v2 generation"
assert_file_contains /tmp/fleet-a-upgrade-v2.out "Downloading 2 NAR" \
  "fleet A downloads v2 closure"
run_fleet_profile fleet_a \
  "fleet-helper 2.0.0 executed" \
  "fleet-tool 2.0.0 executed"

export HOME=/tmp/fleet-b
export USER=fleet_b
APM_CONFIG="$HOME/.config/apm"
run_fleet_profile fleet_b \
  "fleet-helper 1.0.0 executed" \
  "fleet-tool 1.0.0 executed"

delete_store_path "$FLEET_V2_STORE" "fleet-tool-v2-fleet-b"
delete_store_path "$FLEET_V2_DEP_STORE" "fleet-helper-v2-fleet-b"
run_logged /tmp/fleet-b-update-v2.out "$APM" update --registry fleet-reg || {
  fail "fleet B update syncs v2"
}
run_logged /tmp/fleet-b-upgrade-v2.out "$APM" upgrade --yes || {
  fail "fleet B upgrades to v2"
}
assert_file_contains /tmp/fleet-b-upgrade-v2.out "Downloading 2 NAR" \
  "fleet B downloads v2 closure"
run_fleet_profile fleet_a \
  "fleet-helper 2.0.0 executed" \
  "fleet-tool 2.0.0 executed"
run_fleet_profile fleet_b \
  "fleet-helper 2.0.0 executed" \
  "fleet-tool 2.0.0 executed"

export HOME=/tmp/fleet-a
export USER=fleet_a
APM_CONFIG="$HOME/.config/apm"
run_logged /tmp/fleet-a-rollback.out "$APM" rollback || {
  fail "fleet A rolls back to v1"
}
assert_file_contains /tmp/fleet-a-rollback.out "Restored generation 1 as generation 3" \
  "fleet A rollback restores v1 in a new generation"
run_fleet_profile fleet_a \
  "fleet-helper 1.0.0 executed" \
  "fleet-tool 1.0.0 executed"

export HOME=/tmp/fleet-b
export USER=fleet_b
APM_CONFIG="$HOME/.config/apm"
run_fleet_profile fleet_b \
  "fleet-helper 2.0.0 executed" \
  "fleet-tool 2.0.0 executed"

stop_static_cache
check_fail
}
