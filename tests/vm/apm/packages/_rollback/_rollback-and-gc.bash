# Phase 2 of the rollback VM test: explicit, dry-run, and plain rollbacks,
# generation cleanup with --keep 1, and missing-generation error checks.
# Embedded by tests/vm/apm/packages/rollback.nix after _publish-and-upgrade.bash.

echo "==> Consumer: rollback explicitly to generation 1"
$APM --json rollback --generation 1 > /tmp/rollback-to-gen1.json 2>&1 || {
  cat /tmp/rollback-to-gen1.json
  fail "apm rollback --generation 1 succeeds"
}
"$JQ" -e \
  --arg restored "$ROLLBACK_V1_STORE" \
  --arg removed "$ROLLBACK_V3_STORE" \
  '.action == "rollback"
    and .status == "rolled_back"
    and .requested_generation == 1
    and .from_generation == 3
    and .to_generation == 1
    and .dry_run == false
    and .generation == 1
    and (.restored | length == 1)
    and .restored[0].store_path == $restored
    and .restored[0].registry == "rollback-reg"
    and .restored[0].package.name == "rollback-tool"
    and .restored[0].package.version == "1.0.0"
    and (.removed | length == 1)
    and .removed[0].store_path == $removed
    and .removed[0].registry == "rollback-reg"
    and .removed[0].package.name == "rollback-tool"
    and .removed[0].package.version == "3.0.0"
    and (.current_roots | any(.store_path == $removed
      and .package.name == "rollback-tool"
      and .package.version == "3.0.0"))
    and (.target_roots | any(.store_path == $restored
      and .package.name == "rollback-tool"
      and .package.version == "1.0.0"))' \
  /tmp/rollback-to-gen1.json >/dev/null || {
  cat /tmp/rollback-to-gen1.json
  fail "apm --json rollback reports explicit generation transition"
}
assert_current_generation 1 "rollback profile current is generation 1 after explicit rollback"
assert_current_tool_version 1.0.0
$APM list --installed > /tmp/rollback-installed-gen1.out 2>&1 || {
  cat /tmp/rollback-installed-gen1.out
  fail "apm list --installed succeeds after generation 1 rollback"
}
assert_file_contains /tmp/rollback-installed-gen1.out "rollback-tool" \
  "installed list names rollback-tool after generation 1 rollback"
assert_file_contains /tmp/rollback-installed-gen1.out "1.0.0" \
  "installed metadata follows generation 1 rollback"
assert_file_contains /tmp/rollback-installed-gen1.out "upgradable: 3.0.0" \
  "installed list reports generation 3 as an upgrade candidate after generation 1 rollback"

$APM rollback --list > /tmp/rollback-list-gen1-current.out 2>&1 || {
  cat /tmp/rollback-list-gen1-current.out
  fail "apm rollback --list works after generation 1 rollback"
}
assert_list_marks_current 1 /tmp/rollback-list-gen1-current.out

echo "==> Consumer: explicit rollback target can switch back to generation 3"
$APM rollback --generation 3 > /tmp/rollback-to-gen3.out 2>&1 || {
  cat /tmp/rollback-to-gen3.out
  fail "apm rollback --generation 3 succeeds"
}
cat /tmp/rollback-to-gen3.out
assert_current_generation 3 "rollback profile current is generation 3 after explicit target"
assert_current_tool_version 3.0.0

echo "==> Consumer: dry-run rollback does not switch generation"
$APM --json rollback --dry-run > /tmp/rollback-dry-run.json 2>&1 || {
  cat /tmp/rollback-dry-run.json
  fail "apm rollback --dry-run succeeds"
}
"$JQ" -e \
  --arg restored "$ROLLBACK_V2_STORE" \
  --arg removed "$ROLLBACK_V3_STORE" \
  '.action == "rollback"
    and .status == "planned"
    and .requested_generation == null
    and .from_generation == 3
    and .to_generation == 2
    and .dry_run == true
    and .generation == null
    and (.restored | length == 1)
    and .restored[0].store_path == $restored
    and .restored[0].registry == "rollback-reg"
    and .restored[0].package.name == "rollback-tool"
    and .restored[0].package.version == "2.0.0"
    and (.removed | length == 1)
    and .removed[0].store_path == $removed
    and .removed[0].registry == "rollback-reg"
    and .removed[0].package.name == "rollback-tool"
    and .removed[0].package.version == "3.0.0"
    and (.current_roots | any(.store_path == $removed
      and .package.name == "rollback-tool"
      and .package.version == "3.0.0"))
    and (.target_roots | any(.store_path == $restored
      and .package.name == "rollback-tool"
      and .package.version == "2.0.0"))' \
  /tmp/rollback-dry-run.json >/dev/null || {
  cat /tmp/rollback-dry-run.json
  fail "apm --json rollback --dry-run reports planned previous-generation transition"
}
assert_current_generation 3 "rollback dry-run keeps generation 3 active"
assert_current_tool_version 3.0.0

echo "==> Consumer: plain rollback selects previous generation"
$APM --json rollback > /tmp/rollback-plain.json 2>&1 || {
  cat /tmp/rollback-plain.json
  fail "plain apm rollback succeeds"
}
"$JQ" -e \
  --arg restored "$ROLLBACK_V2_STORE" \
  --arg removed "$ROLLBACK_V3_STORE" \
  '.action == "rollback"
    and .status == "rolled_back"
    and .requested_generation == null
    and .from_generation == 3
    and .to_generation == 2
    and .dry_run == false
    and .generation == 2
    and (.restored | length == 1)
    and .restored[0].store_path == $restored
    and .restored[0].registry == "rollback-reg"
    and .restored[0].package.name == "rollback-tool"
    and .restored[0].package.version == "2.0.0"
    and (.removed | length == 1)
    and .removed[0].store_path == $removed
    and .removed[0].registry == "rollback-reg"
    and .removed[0].package.name == "rollback-tool"
    and .removed[0].package.version == "3.0.0"
    and (.current_roots | any(.store_path == $removed
      and .package.name == "rollback-tool"
      and .package.version == "3.0.0"))
    and (.target_roots | any(.store_path == $restored
      and .package.name == "rollback-tool"
      and .package.version == "2.0.0"))' \
  /tmp/rollback-plain.json >/dev/null || {
  cat /tmp/rollback-plain.json
  fail "apm --json rollback reports previous-generation transition"
}
assert_current_generation 2 "rollback profile current is generation 2 after plain rollback"
assert_current_tool_version 2.0.0

echo "==> Consumer: clean generations keeps rolled-back current generation"
$APM --json clean --generations --keep 1 > /tmp/rollback-clean-generations.json 2>&1 || {
  cat /tmp/rollback-clean-generations.json
  fail "apm clean --generations succeeds after rollback"
}
"$JQ" -e \
  '.action == "clean"
    and .mode == "generations"
    and .status == "cleaned"
    and .keep == 1
    and .current_generation == 2
    and .generations_before == [1, 2, 3]
    and .generations_after == [2, 3]
    and .removed_generations == [1]
    and .removed == 1' \
  /tmp/rollback-clean-generations.json >/dev/null || {
  cat /tmp/rollback-clean-generations.json
  fail "apm --json clean --generations reports pruned rollback generation"
}
assert_generation_missing 1 "clean generations prunes generation 1"
assert_generation_exists 2 "clean generations keeps rolled-back current generation"
assert_generation_exists 3 "clean generations keeps latest generation"
assert_current_generation 2 "clean generations leaves generation 2 current"
assert_current_tool_version 2.0.0
$APM rollback --list > /tmp/rollback-list-after-clean.out 2>&1 || {
  cat /tmp/rollback-list-after-clean.out
  fail "apm rollback --list works after generation cleanup"
}
cat /tmp/rollback-list-after-clean.out
assert_file_not_contains /tmp/rollback-list-after-clean.out "gen-1:" \
  "rollback list no longer shows pruned generation"
assert_file_contains /tmp/rollback-list-after-clean.out "gen-2: rollback-tool 2.0.0" \
  "rollback list keeps current generation after cleanup"
assert_file_contains /tmp/rollback-list-after-clean.out "gen-3: rollback-tool 3.0.0" \
  "rollback list keeps latest generation after cleanup"
assert_list_marks_current 2 /tmp/rollback-list-after-clean.out
$APM list --installed > /tmp/rollback-installed-after-clean.out 2>&1 || {
  cat /tmp/rollback-installed-after-clean.out
  fail "apm list --installed works after generation cleanup"
}
assert_file_contains /tmp/rollback-installed-after-clean.out "rollback-tool" \
  "installed list names rollback-tool after generation cleanup"
assert_file_contains /tmp/rollback-installed-after-clean.out "2.0.0" \
  "installed metadata follows rolled-back current generation after cleanup"

if $APM rollback --generation 99 > /tmp/rollback-missing.out 2>&1; then
  cat /tmp/rollback-missing.out
  fail "rollback to missing generation should fail"
else
  pass "rollback to missing generation fails"
fi
assert_file_contains /tmp/rollback-missing.out "generation 99 not found" \
  "rollback missing generation reports target"
assert_current_generation 2 "failed rollback keeps generation 2 active"

kill "$CACHE_PID" 2>/dev/null || true
wait "$CACHE_PID" 2>/dev/null || true

check_fail
