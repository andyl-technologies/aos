# Origin and CDN layout validation VM test.
# Embedded by tests/vm/apm/registry_validation.nix after _mock-servers.bash.

run_origin_cdn_layout() {
  set -e
  ip link set lo up || true
  ip addr add 127.0.0.1/8 dev lo 2>/dev/null || true
  export AWS_ACCESS_KEY_ID=aos-test
  export AWS_SECRET_ACCESS_KEY=aos-test-secret
  export AWS_EC2_METADATA_DISABLED=true

  STORE_PATH="$BACKEND_ROOT_TOOL"
  LEAF_PATH="$BACKEND_LEAF_TOOL"
  STORE_HASH=$(basename "$STORE_PATH" | cut -d- -f1)
  LEAF_HASH=$(basename "$LEAF_PATH" | cut -d- -f1)
  create_registry_for_store_path cdn-cache "$STORE_PATH"
  nix-store -q --references "$STORE_PATH" > /tmp/cdn-root-refs.out
  grep -q "$LEAF_PATH" /tmp/cdn-root-refs.out
  grep -q "$LEAF_HASH" "$REG_STORAGE/cdn-cache/store/$(printf %.2s "$STORE_HASH")/$STORE_HASH"
  nix --extra-experimental-features nix-command key generate-secret \
    --key-name aos-cache > /tmp/nix-cache.sec
  $APR cache generate --registry cdn-cache \
    --output /tmp/generated-cache \
    --key /tmp/nix-cache.sec \
    --priority 37 \
    --no-commit

  create_publish_registry cdn-reg
  REG_DIR="$REG_STORAGE/cdn-reg"
  mkdir -p "$REG_DIR/channels/stable" "$REG_DIR/.git/channels/stable"
  printf 'channel-pointer\n' > "$REG_DIR/.git/channels/stable/00"
  mkdir -p \
    "$REG_DIR/target/debug" \
    "$REG_DIR/.git/target/debug" \
    /tmp/generated-cache/target/debug \
    /tmp/generated-cache/tmp
  dd if=/dev/zero of="$REG_DIR/target/debug/worktree-build.bin" \
    bs=1M count=2 status=none
  dd if=/dev/zero of="$REG_DIR/.git/target/debug/git-build.bin" \
    bs=1M count=2 status=none
  dd if=/dev/zero of=/tmp/generated-cache/target/debug/cache-build.bin \
    bs=1M count=2 status=none
  printf 'scratch\n' > /tmp/generated-cache/tmp/scratch.txt
  cat > "$APM_CONFIG/registries.d/cdn-reg.toml" << 'EOF'
[registry]
name = "cdn-reg"
url = "file:///tmp/cdn-reg-origin"
priority = 500

[registry.upload_auth]
s3_region = "us-east-1"
s3_endpoint = "http://127.0.0.1:19001"
EOF

  start_s3_server 19001 /tmp/s3-origin-root /tmp/s3-origin-events.jsonl
  $APR origin upload --registry cdn-reg \
    --cache-dir /tmp/generated-cache \
    --upload-url s3://aos-origin/origin \
    > /tmp/origin-upload.log 2>&1
  cat /tmp/origin-upload.log

  cat > /tmp/assert-origin-cdn.py << 'PY'
import json
import os
import sys

events_path, root, store_hash, leaf_hash = sys.argv[1:5]
with open(events_path, encoding="utf-8") as f:
    events = [json.loads(line) for line in f if line.strip()]

def rel(path):
    prefix = "aos-origin/origin/"
    if not path.startswith(prefix):
        raise AssertionError(f"unexpected upload path {path}")
    return path[len(prefix):]

put_events = [e for e in events if e["method"] == "PUT"]
rel_events = [(rel(e["path"]), e) for e in put_events]
forbidden = [
    "target/",
    "/target/",
    "tmp/",
    "/tmp/",
    "worktree-build.bin",
    "git-build.bin",
    "cache-build.bin",
    "scratch.txt",
]
for path, _ in rel_events:
    for marker in forbidden:
        if marker in path:
            raise AssertionError(f"unexpected scratch/build output upload: {path}")
by_path = {path: event for path, event in rel_events}
mutable_policy = "public, max-age=60, s-maxage=60, must-revalidate"
immutable_policy = "public, max-age=31536000, s-maxage=31536000, immutable"

# Cache publication is a separate transaction: NAR payloads precede
# their narinfos, and nix-cache-info moves last. The origin transaction
# starts after that marker. Its immutable-header payloads must precede
# all replaceable metadata. Loose Git objects are deliberately
# replaceable because their compressed wire encoding is not fixed by
# their object ID; pack payloads remain immutable.
cache_marker = next(
    (i for i, (path, _) in enumerate(rel_events) if path == "nix-cache-info"),
    None,
)
if cache_marker is None:
    raise AssertionError("nix-cache-info was not uploaded")
cache_events = rel_events[:cache_marker + 1]
first_narinfo = next(
    (i for i, (path, _) in enumerate(cache_events) if path.endswith(".narinfo")),
    None,
)
if first_narinfo is None:
    raise AssertionError("no narinfo uploads recorded")
if any(not path.startswith("nar/") for path, _ in cache_events[:first_narinfo]):
    raise AssertionError("cache metadata appeared before all NAR payloads")
if any(not path.endswith(".narinfo") for path, _ in cache_events[first_narinfo:-1]):
    raise AssertionError("cache payload appeared after narinfo publication began")

origin_events = rel_events[cache_marker + 1:]
if not origin_events:
    raise AssertionError("no origin uploads recorded")
first_mutable = next(
    (
        i
        for i, (_, event) in enumerate(origin_events)
        if event["cache_control"] == mutable_policy
    ),
    None,
)
if first_mutable is None:
    raise AssertionError("no mutable origin uploads recorded")
if any(
    event["cache_control"] != immutable_policy
    for _, event in origin_events[:first_mutable]
):
    raise AssertionError("non-immutable origin upload appeared in immutable group")
if any(
    event["cache_control"] == immutable_policy
    for _, event in origin_events[first_mutable:]
):
    raise AssertionError("immutable origin upload appeared after mutable group")

expected_mutable = [
    "HEAD",
    "info/refs",
    "nix-cache-info",
]
for path in expected_mutable:
    event = by_path[path]
    assert event["cache_control"] == mutable_policy, event
    assert event["content_type"] == "text/plain", event

object_events = [
    (path, event)
    for path, event in rel_events
    if path.startswith("objects/") and not path.startswith("objects/info/")
]
if not object_events:
    raise AssertionError("no git object uploads found")
loose_object_events = [
    (path, event)
    for path, event in object_events
    if len(path.split("/")) == 3 and len(path.split("/")[1]) == 2
]
if not loose_object_events:
    raise AssertionError("no loose git object uploads found")
for _, event in loose_object_events:
    assert event["cache_control"] == mutable_policy, event
for path, event in object_events:
    if path.endswith(".pack"):
        assert event["cache_control"] == immutable_policy, event

narinfo_events = [(p, e) for p, e in rel_events if p.endswith(".narinfo")]
narinfo_paths = {path for path, _ in narinfo_events}
expected_narinfos = {f"{store_hash}.narinfo", f"{leaf_hash}.narinfo"}
if not expected_narinfos.issubset(narinfo_paths):
    raise AssertionError(f"missing root/leaf narinfo uploads {expected_narinfos}, got {narinfo_events}")
# Narinfos are served with the mutable cache policy (they can be
# re-signed in place); the NARs they reference stay immutable.
for _, event in narinfo_events:
    assert event["cache_control"] == mutable_policy, event
    assert event["content_type"] == "text/x-nix-narinfo", event

nar_events = [(p, e) for p, e in rel_events if p.startswith("nar/")]
if len(nar_events) != len(narinfo_events):
    raise AssertionError(f"expected one NAR per narinfo, got narinfos={narinfo_events}, nars={nar_events}")
for _, event in nar_events:
    assert event["cache_control"] == immutable_policy, event
    assert event["content_type"] == "application/x-nix-nar", event

alternates = os.path.join(root, "objects/info/alternates")
if os.path.exists(alternates):
    with open(alternates, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            if line.startswith("/") or "://" in line:
                raise AssertionError(f"non-relative alternate: {line}")
PY
  python3 /tmp/assert-origin-cdn.py \
    /tmp/s3-origin-events.jsonl /tmp/s3-origin-root/aos-origin/origin \
    "$STORE_HASH" "$LEAF_HASH" > /tmp/assert-origin-cdn.log 2>&1 || {
    cat /tmp/assert-origin-cdn.log
    exit 1
  }
  cat /tmp/assert-origin-cdn.log
  test ! -e /tmp/s3-origin-root/aos-origin/origin/target
  test ! -e /tmp/s3-origin-root/aos-origin/origin/tmp
  rm -rf "$REG_DIR/target" /tmp/generated-cache/target /tmp/generated-cache/tmp

  release_vm_package 1.0.0 --registry cdn-reg \
    --upload-url s3://aos-origin/release \
    > /tmp/release-upload.log 2>&1
  cat /tmp/release-upload.log
  grep -q "Released cdn-reg 1.0.0" /tmp/release-upload.log
  test -f /tmp/s3-origin-root/aos-origin/release/HEAD
  test -f /tmp/s3-origin-root/aos-origin/release/info/refs
  test -f /tmp/s3-origin-root/aos-origin/release/releases/1/0/0/objects/info/packs
  test ! -e /tmp/s3-origin-root/aos-origin/release/target

  release_vm_package 1.0.0 --registry cdn-reg \
    --upload-url s3://aos-origin/release-resume \
    --resume \
    > /tmp/release-resume-upload.log 2>&1
  cat /tmp/release-resume-upload.log
  grep -q "Release tag 1.0.0 already exists at HEAD; resuming." \
    /tmp/release-resume-upload.log
  grep -q "Full pack .* already exists; resuming." /tmp/release-resume-upload.log
  grep -q "Released cdn-reg 1.0.0" /tmp/release-resume-upload.log
  test -f /tmp/s3-origin-root/aos-origin/release-resume/HEAD
  test -f /tmp/s3-origin-root/aos-origin/release-resume/info/refs
  test -f /tmp/s3-origin-root/aos-origin/release-resume/releases/1/0/0/objects/info/packs
  test ! -e /tmp/s3-origin-root/aos-origin/release-resume/target

  echo "registry origin CDN layout validation passed"
}
