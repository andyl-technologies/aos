# Phase 1 of the multi-registry priority VM test: publish fixtures, start static
# caches, configure priority registries, and verify discovery/policy ordering.
# Embedded by tests/vm/apm/multi_registry.nix after _priority-helpers.bash.

run_priority_setup_and_discovery() {
echo "==> Test: real multi-registry priority resolution and install"

APM_STORE_LOG_PREFIX="priority"
APM_DELETE_REFERRERS=1

LOW_STORE="$PRIORITY_LOW_TOOL"
HIGH_STORE="$PRIORITY_HIGH_TOOL"
HIGH_UPGRADE_STORE="$PRIORITY_HIGH_UPGRADE_TOOL"
LOW_CLIENT_STORE="$PRIORITY_LOW_CLIENT"
SAME_LOW_STORE="$SAME_VERSION_LOW_TOOL"
SAME_HIGH_STORE="$SAME_VERSION_HIGH_TOOL"
SWITCH_LOW_STORE="$SWITCH_LOW_TOOL"
SWITCH_HIGH_STORE="$SWITCH_HIGH_TOOL"
LOW_HASH=$(basename "$LOW_STORE" | cut -d- -f1)
HIGH_HASH=$(basename "$HIGH_STORE" | cut -d- -f1)
HIGH_UPGRADE_HASH=$(basename "$HIGH_UPGRADE_STORE" | cut -d- -f1)
LOW_CLIENT_HASH=$(basename "$LOW_CLIENT_STORE" | cut -d- -f1)
SAME_LOW_HASH=$(basename "$SAME_LOW_STORE" | cut -d- -f1)
SAME_HIGH_HASH=$(basename "$SAME_HIGH_STORE" | cut -d- -f1)
SWITCH_LOW_HASH=$(basename "$SWITCH_LOW_STORE" | cut -d- -f1)
SWITCH_HIGH_HASH=$(basename "$SWITCH_HIGH_STORE" | cut -d- -f1)

publish_priority_registry low-priority "$LOW_STORE" 9.0.0 \
  /tmp/low-priority-cache http://127.0.0.1:18101
publish_priority_client low-priority "$LOW_CLIENT_STORE" \
  /tmp/low-priority-cache http://127.0.0.1:18101
publish_same_version_tool low-priority "$SAME_LOW_STORE" \
  /tmp/low-priority-cache http://127.0.0.1:18101
publish_switch_tool low-priority "$SWITCH_LOW_STORE" \
  /tmp/low-priority-cache http://127.0.0.1:18101
publish_priority_registry high-priority "$HIGH_STORE" 2.0.0 \
  /tmp/high-priority-cache http://127.0.0.1:18102
publish_same_version_tool high-priority "$SAME_HIGH_STORE" \
  /tmp/high-priority-cache http://127.0.0.1:18102
publish_switch_tool high-priority "$SWITCH_HIGH_STORE" \
  /tmp/high-priority-cache http://127.0.0.1:18102
LOW_BRANCH=$(git -C "$REG_STORAGE/low-priority" symbolic-ref --short HEAD)
HIGH_BRANCH=$(git -C "$REG_STORAGE/high-priority" symbolic-ref --short HEAD)

assert_file_exists "/tmp/low-priority-cache/$LOW_HASH.narinfo" \
  "low priority cache has package narinfo"
assert_file_exists "/tmp/low-priority-cache/$LOW_CLIENT_HASH.narinfo" \
  "low priority cache has client narinfo"
assert_file_exists "/tmp/high-priority-cache/$HIGH_HASH.narinfo" \
  "high priority cache has package narinfo"
assert_file_exists "/tmp/low-priority-cache/$SAME_LOW_HASH.narinfo" \
  "low priority cache has same-version narinfo"
assert_file_exists "/tmp/high-priority-cache/$SAME_HIGH_HASH.narinfo" \
  "high priority cache has same-version narinfo"
assert_file_exists "/tmp/low-priority-cache/$SWITCH_LOW_HASH.narinfo" \
  "low priority cache has switch-tool narinfo"
assert_file_exists "/tmp/high-priority-cache/$SWITCH_HIGH_HASH.narinfo" \
  "high priority cache has switch-tool narinfo"

$IP link set lo up || true
$IP addr add 127.0.0.1/8 dev lo 2>/dev/null || true

PYTHONUNBUFFERED=1 python3 -m http.server 18101 --bind 127.0.0.1 \
  --directory /tmp/low-priority-cache > /tmp/low-priority-cache-http.log 2>&1 &
LOW_CACHE_PID=$!
PYTHONUNBUFFERED=1 python3 -m http.server 18102 --bind 127.0.0.1 \
  --directory /tmp/high-priority-cache > /tmp/high-priority-cache-http.log 2>&1 &
HIGH_CACHE_PID=$!
for _i in 1 2 3 4 5 6 7 8 9 10; do
  if $CURL -sf http://127.0.0.1:18101/nix-cache-info >/dev/null \
    && $CURL -sf http://127.0.0.1:18102/nix-cache-info >/dev/null; then
    break
  fi
  sleep 1
done
if $CURL -sf http://127.0.0.1:18101/nix-cache-info >/dev/null \
  && $CURL -sf http://127.0.0.1:18102/nix-cache-info >/dev/null; then
  pass "priority static cache HTTP servers started"
else
  cat /tmp/low-priority-cache-http.log || true
  cat /tmp/high-priority-cache-http.log || true
  fail "priority static cache HTTP servers started"
fi

export HOME=/tmp/priority-consumer
export USER=priorityuser
mkdir -p "$HOME"
APM_CONFIG="$HOME/.config/apm"

LOW_TRUST_KEY=$(registry_trust_key low-priority)
HIGH_TRUST_KEY=$(registry_trust_key high-priority)

$APM registry add file:///tmp/low-priority-origin.git \
  --name low-priority \
  --trust-key "$LOW_TRUST_KEY" \
  --channel stable \
  --priority 100
$APM registry add file:///tmp/high-priority-origin.git \
  --name high-priority \
  --trust-key "$HIGH_TRUST_KEY" \
  --channel stable \
  --priority 900

$APR list > /tmp/priority-registry-list.out 2>&1
assert_file_contains /tmp/priority-registry-list.out \
  "high-priority (priority 900)" "apr list shows high priority registry"
assert_file_contains /tmp/priority-registry-list.out \
  "low-priority (priority 100)" "apr list shows low priority registry"
$APR --json list > /tmp/priority-registry-list.json 2>&1 || {
  cat /tmp/priority-registry-list.json
  fail "apr --json list reports configured priority registries"
}
if $JQ -e '
  (map(select(.name == "high-priority"
    and .priority == 900
    and .status == "enabled"
    and .tracking == "channel:stable")) | length == 1)
  and (map(select(.name == "low-priority"
    and .priority == 100
    and .status == "enabled"
    and .tracking == "channel:stable")) | length == 1)
' /tmp/priority-registry-list.json >/dev/null; then
  pass "apr --json list preserves priority and tracking metadata"
else
  cat /tmp/priority-registry-list.json
  fail "apr --json list preserves priority and tracking metadata"
fi
$APM --json registry list \
  > /tmp/priority-aos-registry-list.json 2>&1 || {
  cat /tmp/priority-aos-registry-list.json
  fail "apm registry list reports configured priority registries"
}
if $JQ -e '
  (map(select(.name == "high-priority"
    and .priority == 900
    and .status == "enabled"
    and .tracking == "channel:stable")) | length == 1)
  and (map(select(.name == "low-priority"
    and .priority == 100
    and .status == "enabled"
    and .tracking == "channel:stable")) | length == 1)
' /tmp/priority-aos-registry-list.json >/dev/null; then
  pass "apm registry list preserves priority and tracking metadata"
else
  cat /tmp/priority-aos-registry-list.json
  fail "apm registry list preserves priority and tracking metadata"
fi

$APM search priority-tool > /tmp/priority-search.out 2>&1 || {
  cat /tmp/priority-search.out
  fail "apm search resolves priority-selected package"
}
cat /tmp/priority-search.out
assert_file_contains /tmp/priority-search.out \
  "priority-tool 2.0.0 \[registry: high-priority\]" \
  "search returns the high priority package"
if grep -q "priority-tool/low-priority" /tmp/priority-search.out; then
  cat /tmp/priority-search.out
  fail "search should deduplicate lower priority package"
else
  pass "search hides lower priority duplicate"
fi
$APM --json search priority-tool > /tmp/priority-search.json 2>&1 || {
  cat /tmp/priority-search.json
  fail "apm --json search resolves priority-selected package"
}
if $JQ -e '
  (map(select(.name == "priority-tool"
    and .registry == "high-priority"
    and .version == "2.0.0")) | length == 1)
  and (map(select(.name == "priority-tool"
    and .registry == "low-priority")) | length == 0)
' /tmp/priority-search.json >/dev/null; then
  pass "apm --json search deduplicates priority-tool to high priority package"
else
  cat /tmp/priority-search.json
  fail "apm --json search deduplicates priority-tool to high priority package"
fi
$APM --json search priority-tool \
  > /tmp/priority-aos-package-search.json 2>&1 || {
  cat /tmp/priority-aos-package-search.json
  fail "apm search resolves priority-selected package"
}
if $JQ -e '
  (map(select(.name == "priority-tool"
    and .registry == "high-priority"
    and .version == "2.0.0")) | length == 1)
  and (map(select(.name == "priority-tool"
    and .registry == "low-priority")) | length == 0)
' /tmp/priority-aos-package-search.json >/dev/null; then
  pass "apm search deduplicates priority-tool to high priority package"
else
  cat /tmp/priority-aos-package-search.json
  fail "apm search deduplicates priority-tool to high priority package"
fi
$APM --json search priority-tool --registry low-priority \
  > /tmp/priority-search-low.json 2>&1 || {
  cat /tmp/priority-search-low.json
  fail "apm --json search --registry resolves lower priority package"
}
if $JQ -e '
  (map(select(.name == "priority-tool"
    and .registry == "low-priority"
    and .version == "9.0.0")) | length == 1)
  and (map(select(.name == "priority-tool"
    and .registry == "high-priority")) | length == 0)
' /tmp/priority-search-low.json >/dev/null; then
  pass "apm --json search --registry reports selected lower priority package"
else
  cat /tmp/priority-search-low.json
  fail "apm --json search --registry reports selected lower priority package"
fi

$APM policy priority-tool > /tmp/priority-policy.out 2>&1 || {
  cat /tmp/priority-policy.out
  fail "apm policy reports all registry candidates"
}
cat /tmp/priority-policy.out
assert_file_contains /tmp/priority-policy.out "Candidate: 2.0.0" \
  "policy candidate follows registry priority over higher version"
assert_file_contains /tmp/priority-policy.out "2.0.0  900  high-priority" \
  "policy lists high priority candidate"
assert_file_contains /tmp/priority-policy.out "9.0.0  100  low-priority" \
  "policy lists lower priority candidate"
$APM --json policy priority-tool > /tmp/priority-policy.json 2>&1 || {
  cat /tmp/priority-policy.json
  fail "apm --json policy reports all registry candidates"
}
if $JQ -e '
  .package == "priority-tool"
  and .installed == null
  and .candidate == "2.0.0"
  and (.versions | length == 2)
  and (.versions[0].version == "2.0.0")
  and (.versions[0].priority == 900)
  and (.versions[0].registry == "high-priority")
  and (.versions[0].installed == false)
  and (.versions[1].version == "9.0.0")
  and (.versions[1].priority == 100)
  and (.versions[1].registry == "low-priority")
  and (.versions[1].installed == false)
' /tmp/priority-policy.json >/dev/null; then
  pass "apm --json policy orders duplicate candidates by priority"
else
  cat /tmp/priority-policy.json
  fail "apm --json policy orders duplicate candidates by priority"
fi

$APM show priority-tool > /tmp/priority-show.out 2>&1 || {
  cat /tmp/priority-show.out
  fail "apm show uses priority-selected package"
}
assert_file_contains /tmp/priority-show.out "high-priority" \
  "show reports the high priority registry"
assert_file_contains /tmp/priority-show.out "2.0.0" \
  "show reports the high priority version"
}
