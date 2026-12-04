# Host APR/APM command-surface section: Static cache HTTP validation, release resume, and package/image build fixtures.
# Sourced by pkgs/tools/aos/tests/host-apr-apm-command-surface.bash.

cache_root="$work/static-cache"
mkdir -p "$cache_root/cache/nar" "$reg/packages/m"
printf '%s\n' \
  'StoreDir: /nix/store' \
  'WantMassQuery: 1' \
  'Priority: 41' \
  > "$cache_root/cache/nix-cache-info"
# Transport fixtures still follow the producer's content-addressed
# payload URL contract, including truthful file hash and size fields.
printf '%s\n' "hostpkg NAR payload" > "$work/hostpkg-cache-payload"
payload_hash=$(sha256sum "$work/hostpkg-cache-payload" | cut -d ' ' -f1)
payload_size=$(wc -c < "$work/hostpkg-cache-payload" | tr -d ' ')
payload_name="$pkg_hash-sha256-$payload_hash.nar"
mv "$work/hostpkg-cache-payload" "$cache_root/cache/nar/$payload_name"
printf '%s\n' \
  "StorePath: /nix/store/$pkg_hash-hostpkg-1.0.0" \
  "URL: nar/$payload_name" \
  "Compression: none" \
  "FileHash: sha256:$payload_hash" \
  "FileSize: $payload_size" \
  'NarHash: sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' \
  'NarSize: 1234' \
  'References:' \
  > "$cache_root/cache/$pkg_hash.narinfo"

missing_hash="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
printf '%s\n' \
  '[package]' \
  'name = "missingpkg"' \
  'description = "Package metadata for a missing cache entry"' \
  'homepage = "https://example.invalid/missingpkg"' \
  'license = "MIT"' \
  'maintainer = "host@example.invalid"' \
  "" \
  '[[versions]]' \
  'version = "1.0.0"' \
  "" \
  '[versions.platforms.x86_64-linux]' \
  "store_path = \"/nix/store/$missing_hash-missingpkg-1.0.0\"" \
  'nar_hash = "sha256-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="' \
  'nar_size = 4321' \
  'closure_size = 4321' \
  'source_drv = ""' \
  'source_nar_hash = ""' \
  'references = []' \
  > "$reg/packages/m/missingpkg.toml"
git -C "$reg" add packages/m/missingpkg.toml
git -C "$reg" commit -m "release: missingpkg 1.0.0" > "$work/git-commit-missing-package.out" 2>&1

start_cache_server "$cache_port" "$cache_root" "$work/cache-server.log" cache_server_pid

if run_clean $AOS_SELF_PKG/bin/apr validate --registry host-reg --jobs 2 > "$work/apr-validate-missing.out" 2>&1; then
  cat "$work/apr-validate-missing.out"
  exit 1
fi
grep -q "hostpkg: /nix/store/$pkg_hash-hostpkg-1.0.0" "$work/apr-validate-missing.out" && {
  cat "$work/apr-validate-missing.out"
  exit 1
}
grep -q "missingpkg: /nix/store/$missing_hash-missingpkg-1.0.0 not found in any cache" "$work/apr-validate-missing.out"
grep -q "1 found, 1 missing" "$work/apr-validate-missing.out"
test -f "$reg/packages/m/missingpkg.toml"
assert_no_profile
if run_clean $AOS_SELF_PKG/bin/apr --json validate --registry host-reg --jobs 2 \
  > "$work/apr-validate-missing.json" 2>&1; then
  cat "$work/apr-validate-missing.json"
  exit 1
fi
$AOS_JQ_PKG/bin/jq -e \
  --arg store "/nix/store/$missing_hash-missingpkg-1.0.0" \
  '.error
    | contains("1 found, 1 missing")
    and contains("missingpkg")
    and contains($store)' \
  "$work/apr-validate-missing.json" >/dev/null
test -f "$reg/packages/m/missingpkg.toml"
assert_no_profile

run_clean $AOS_SELF_PKG/bin/apr --json validate --registry host-reg --jobs 2 --fix \
  > "$work/apr-validate-fix.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg store "/nix/store/$missing_hash-missingpkg-1.0.0" \
  '.status == "fixed"
    and .fix == true
    and .checked == 2
    and .found == 1
    and .missing == 1
    and .removed == 1
    and (.missing_entries | length == 1)
    and .missing_entries[0].name == "missingpkg"
    and .missing_entries[0].store_path == $store
    and (.missing_entries[0].details | length > 0)' \
  "$work/apr-validate-fix.json" >/dev/null
test ! -e "$reg/packages/m/missingpkg.toml"
assert_no_profile

run_clean $AOS_SELF_PKG/bin/apr validate --registry host-reg --package hostpkg --jobs 2 > "$work/apr-validate-hostpkg.out" 2>&1
grep -q "All 1 entries found in caches" "$work/apr-validate-hostpkg.out"
assert_no_profile
run_clean $AOS_SELF_PKG/bin/apr --json validate --registry host-reg --package hostpkg --jobs 2 \
  > "$work/apr-validate-hostpkg.json"
$AOS_JQ_PKG/bin/jq -e \
  '.status == "ok"
    and .package == "hostpkg"
    and .fix == false
    and .checked == 1
    and .found == 1
    and .missing == 0
    and .removed == 0
    and .missing_entries == []' \
  "$work/apr-validate-hostpkg.json" >/dev/null
assert_no_profile

git -C "$reg" add -A
git -C "$reg" commit -m "registry: prune missing cache metadata" > "$work/git-commit-validate-fix.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr status --registry host-reg > "$work/apr-status-clean-before-release.out" 2>&1
if grep -q '[^[:space:]]' "$work/apr-status-clean-before-release.out"; then
  cat "$work/apr-status-clean-before-release.out"
  exit 1
fi

$AOS_OPENSSH_PKG/bin/ssh-keygen -q -t ed25519 -N "" -f "$work/release-key"
manual_tag_head=$(git -C "$reg" rev-parse HEAD)
if run_clean $AOS_SELF_PKG/bin/apr tag \
  --registry host-reg \
  --key "$work/release-key" \
  -- -bad-tag > "$work/apr-tag-invalid-option.out" 2>&1; then
  cat "$work/apr-tag-invalid-option.out"
  exit 1
fi
grep -q "git ref name" "$work/apr-tag-invalid-option.out"
if git -C "$reg" show-ref --verify --quiet refs/tags/-bad-tag; then
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apr --json tag manual-checkpoint \
  --registry host-reg \
  --message "manual checkpoint before release" \
  --key "$work/release-key" \
  > "$work/apr-tag-manual-checkpoint.json"
manual_tag_object=$(git -C "$reg" rev-parse 'manual-checkpoint^{tag}')
manual_tag_commit=$(git -C "$reg" rev-parse 'manual-checkpoint^{commit}')
test "$manual_tag_commit" = "$manual_tag_head"
$AOS_JQ_PKG/bin/jq -e \
  --arg target "$manual_tag_head" \
  --arg object "$manual_tag_object" \
  '.action == "tag"
    and .status == "tagged"
    and .registry == "host-reg"
    and .tag == "manual-checkpoint"
    and .message == "manual checkpoint before release"
    and .target == $target
    and .tag_object == $object' \
  "$work/apr-tag-manual-checkpoint.json" >/dev/null
git -C "$reg" cat-file -p manual-checkpoint \
  > "$work/apr-tag-manual-checkpoint.out"
grep -q "manual checkpoint before release" \
  "$work/apr-tag-manual-checkpoint.out"
grep -q "BEGIN SSH SIGNATURE" \
  "$work/apr-tag-manual-checkpoint.out"
grep -q "refs/tags/manual-checkpoint" "$reg/.git/info/refs"
run_clean $AOS_SELF_PKG/bin/apr status --registry host-reg \
  > "$work/apr-status-after-manual-tag.out" 2>&1
if grep -q '[^[:space:]]' "$work/apr-status-after-manual-tag.out"; then
  cat "$work/apr-status-after-manual-tag.out"
  exit 1
fi
assert_no_profile

run_clean $AOS_SELF_PKG/bin/apr --json release 1.0.0 \
  --registry host-reg \
  --key "$work/release-key" \
  --dry-run \
  --cache-url "http://127.0.0.1:$cache_port/cache" \
  --upload-url "file://$work/dry-upload" \
  > "$work/apr-release-dry-run.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg cache_url "http://127.0.0.1:$cache_port/cache" \
  --arg upload_url "file://$work/dry-upload" \
  '.action == "release"
    and .status == "planned"
    and .registry == "host-reg"
    and .version == "1.0.0"
    and .dry_run == true
    and .resume == false
    and (.cache_dir | endswith("/apm/registry-static/host-reg"))
    and .cache_url == $cache_url
    and .upload_urls == [$upload_url]
    and .cache == null
    and .full_pack == null
    and .deltas == []
    and (.planned_steps | index("generate_static_cache") != null)
    and (.planned_steps | index("upload_static_origin") != null)' \
  "$work/apr-release-dry-run.json" >/dev/null
test ! -e "$work/dry-upload"
if git -C "$reg" rev-parse --verify '1.0.0^{tag}' > "$work/release-dry-run-tag.out" 2>&1; then
  cat "$work/release-dry-run-tag.out"
  exit 1
fi
run_clean $AOS_SELF_PKG/bin/apr status --registry host-reg > "$work/apr-status-after-dry-run.out" 2>&1
if grep -q '[^[:space:]]' "$work/apr-status-after-dry-run.out"; then
  cat "$work/apr-status-after-dry-run.out"
  exit 1
fi
assert_no_profile

run_clean $AOS_SELF_PKG/bin/apr --json release 1.0.0 \
  --registry host-reg \
  --key "$work/release-key" \
  > "$work/apr-release.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "release"
    and .status == "released"
    and .registry == "host-reg"
    and .version == "1.0.0"
    and .dry_run == false
    and .resume == false
    and (.full_pack | startswith("pack-") and endswith(".pack"))
    and .deltas == []
    and .cache == null
    and .cache_pointer_updated == false
    and .uploaded_files == null' \
  "$work/apr-release.json" >/dev/null
git -C "$reg" rev-parse --verify '1.0.0^{tag}' > "$work/release-tag-object.out"
git -C "$reg" cat-file -p 1.0.0 > "$work/release-tag.out"
grep -q "BEGIN SSH SIGNATURE" "$work/release-tag.out"
grep -q "tag 1.0.0" "$work/release-tag.out"
find "$reg/.git/releases/1/0/0/objects/pack" -name 'pack-*.pack' | grep -q .

run_clean $AOS_SELF_PKG/bin/apr --json release 1.0.0 \
  --registry host-reg \
  --key "$work/release-key" \
  --resume \
  > "$work/apr-release-resume.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "release"
    and .status == "released"
    and .registry == "host-reg"
    and .version == "1.0.0"
    and .resume == true
    and (.full_pack | startswith("pack-") and endswith(".pack"))
    and .deltas == []' \
  "$work/apr-release-resume.json" >/dev/null
assert_no_profile

$AOS_OPENSSH_PKG/bin/ssh-keygen -q -t ed25519 -N "" -f "$work/resume-release-key"
resume_public_key=$($AOS_COREUTILS_PKG/bin/cut -d ' ' -f2 < "$work/resume-release-key.pub")
run_clean $AOS_SELF_PKG/bin/apr create host-resume \
  --trust-key "host-resume:Ed25519:$resume_public_key" \
  --trust-key-id initial \
  --key "$work/resume-release-key" \
  > "$work/apr-create-host-resume.out" 2>&1
resume_reg="$data/apm/registries/host-resume"
git -C "$resume_reg" config user.name "Host Command Test"
git -C "$resume_reg" config user.email "host-command@example.invalid"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify --no-clone "file://$resume_reg" \
  --name host-resume > "$work/apm-add-host-resume-author-config.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr keys register initial \
  --registry host-resume \
  --key "$work/resume-release-key" \
  > "$work/apr-keys-register-host-resume.out" 2>&1
# Build a small real package registered in this test's Nix store to
# release (apr release introspects the store path via `nix-store`).
cat > "$work/resume-build.sh" << 'SCRIPT'
set -eu
@AOS_COREUTILS@/bin/mkdir -p "$out/bin"
{
  printf '%s\n' '#!@AOS_BASH@/bin/bash'
  printf '%s\n' 'printf "host resume package executed\n"'
} > "$out/bin/hostresume-tool"
@AOS_COREUTILS@/bin/chmod +x "$out/bin/hostresume-tool"
SCRIPT
cat > "$work/resume-fixture.nix" << 'NIX'
derivation {
  name = "hostresume-1.0.0";
  system = "x86_64-linux";
  builder = "@AOS_BASH@/bin/bash";
  args = [ ./resume-build.sh ];
}
NIX
$AOS_PYTHON3_PKG/bin/python3 - "$work/resume-build.sh" "$work/resume-fixture.nix" \
  "$AOS_BASH_PKG" "$AOS_COREUTILS_PKG" << 'PY'
from pathlib import Path
import sys
for p in sys.argv[1:3]:
    path = Path(p)
    path.write_text(
        path.read_text()
        .replace("@AOS_BASH@", sys.argv[3])
        .replace("@AOS_COREUTILS@", sys.argv[4])
    )
PY
resume_store=$(nix_build "$work/resume-fixture.nix" --no-out-link)
# The release pipeline now generates and uploads the static cache
# before creating the signed tag, so a partially-interrupted release
# can no longer be simulated with a missing store path. Instead drive
# the resume contract directly: a completed release creates a signed
# tag + release pack; re-releasing the same version must refuse unless
# --resume is given, and --resume reuses the existing tag/pack.
run_clean $AOS_SELF_PKG/bin/apr --json release 1.0.0 \
  --registry host-resume \
  --store-path "$resume_store" \
  --name hostresume \
  --description "Host release resume fixture" \
  --license MIT \
  --maintainer host@example.invalid \
  --key-id initial \
  --cache-url "http://127.0.0.1:$cache_port/resume-cache" \
  --upload-url "file://$work/resume-upload" \
  > "$work/apr-release-host-resume-initial.json"
$AOS_JQ_PKG/bin/jq -e '.status == "released" and .version == "1.0.0"' \
  "$work/apr-release-host-resume-initial.json" >/dev/null
git -C "$resume_reg" rev-parse --verify '1.0.0^{tag}' \
  > "$work/apr-release-host-resume-tag.out"
resume_pack_dir="$resume_reg/.git/releases/1/0/0/objects/pack"
test "$(find "$resume_pack_dir" -name 'pack-*.pack' | grep -c .)" = "1"
if run_clean $AOS_SELF_PKG/bin/apr --json release 1.0.0 \
  --registry host-resume \
  --key "$work/resume-release-key" \
  --cache-url "http://127.0.0.1:$cache_port/resume-cache" \
  --upload-url "file://$work/resume-upload" \
  > "$work/apr-release-host-resume-without-flag.json" 2>&1; then
  cat "$work/apr-release-host-resume-without-flag.json"
  exit 1
fi
grep -q "already exists" \
  "$work/apr-release-host-resume-without-flag.json"
run_clean $AOS_SELF_PKG/bin/apr --json release 1.0.0 \
  --registry host-resume \
  --key "$work/resume-release-key" \
  --cache-url "http://127.0.0.1:$cache_port/resume-cache" \
  --upload-url "file://$work/resume-upload" \
  --resume > "$work/apr-release-host-resume-after-interrupt.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "release"
    and .status == "released"
    and .registry == "host-resume"
    and .version == "1.0.0"
    and .resume == true
    and (.full_pack | startswith("pack-") and endswith(".pack"))' \
  "$work/apr-release-host-resume-after-interrupt.json" >/dev/null
test "$(find "$resume_pack_dir" -name 'pack-*.pack' | grep -c .)" = "1"
assert_no_profile

if run_clean $AOS_SELF_PKG/bin/apr sign --registry host-reg --key "$work/release-key" \
  > "$work/apr-sign-missing-tag.out" 2>&1; then
  cat "$work/apr-sign-missing-tag.out"
  exit 1
fi
grep -q "pass the existing tag name to re-sign" "$work/apr-sign-missing-tag.out"

if run_clean $AOS_SELF_PKG/bin/apr sign bad..tag \
  --registry host-reg \
  --key "$work/release-key" \
  > "$work/apr-sign-invalid-refexpr.out" 2>&1; then
  cat "$work/apr-sign-invalid-refexpr.out"
  exit 1
fi
grep -q "git ref name" "$work/apr-sign-invalid-refexpr.out"

initial_tag_object=$(git -C "$reg" rev-parse '1.0.0^{tag}')
initial_tag_commit=$(git -C "$reg" rev-parse '1.0.0^{commit}')
$AOS_OPENSSH_PKG/bin/ssh-keygen -q -t ed25519 -N "" -f "$work/release-key-next"
run_without_git_identity $AOS_SELF_PKG/bin/apr --json sign 1.0.0 \
  --registry host-reg \
  --key "$work/release-key-next" \
  > "$work/apr-sign.json"
resigned_tag_object=$(git -C "$reg" rev-parse '1.0.0^{tag}')
resigned_tag_commit=$(git -C "$reg" rev-parse '1.0.0^{commit}')
test "$resigned_tag_commit" = "$initial_tag_commit"
test "$resigned_tag_object" != "$initial_tag_object"
$AOS_JQ_PKG/bin/jq -e \
  --arg target "$initial_tag_commit" \
  --arg previous "$initial_tag_object" \
  --arg object "$resigned_tag_object" \
  '.action == "sign"
    and .status == "signed"
    and .registry == "host-reg"
    and .tag == "1.0.0"
    and .target == $target
    and .previous_tag_object == $previous
    and .tag_object == $object' \
  "$work/apr-sign.json" >/dev/null
git -C "$reg" cat-file -p 1.0.0 > "$work/release-tag-resigned.out"
grep -q "BEGIN SSH SIGNATURE" "$work/release-tag-resigned.out"
assert_no_profile

v2_hash="cccccccccccccccccccccccccccccccc"
printf '%s\n' \
  "" \
  '[[versions]]' \
  'version = "2.0.0"' \
  "" \
  '[versions.platforms.x86_64-linux]' \
  "store_path = \"/nix/store/$v2_hash-hostpkg-2.0.0\"" \
  'nar_hash = "sha256-CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="' \
  'nar_size = 2345' \
  'closure_size = 2345' \
  'source_drv = ""' \
  'source_nar_hash = ""' \
  'references = []' \
  >> "$reg/packages/h/hostpkg.toml"
mkdir -p "$reg/store/$(printf %.2s "$v2_hash")"
printf 'nar:sha256:0000000000000000000000000000000000000000000000000000:1234\n' > "$reg/store/$(printf %.2s "$v2_hash")/$v2_hash"
git -C "$reg" add -A
git -C "$reg" commit -m "release: hostpkg 2.0.0" > "$work/git-commit-v2-package.out" 2>&1

run_clean $AOS_SELF_PKG/bin/apr --json release 2.0.0 \
  --registry host-reg \
  --key "$work/release-key-next" \
  --rotate-from "$work/release-key" \
  > "$work/apr-release-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "release"
    and .status == "released"
    and .registry == "host-reg"
    and .version == "2.0.0"
    and (.full_pack | startswith("pack-") and endswith(".pack"))
    and (.deltas | index("delta-1.0.0.pack.zst") != null)' \
  "$work/apr-release-v2.json" >/dev/null
find "$reg/.git/releases/2/0/0/objects/pack" -name 'pack-*.pack' | grep -q .
test -f "$reg/.git/releases/2/0/0/objects/pack/delta-1.0.0.pack.zst"
git -C "$reg" rev-parse --verify '2.0.0^{tag}' > "$work/release-v2-tag-object.out"
git -C "$reg" cat-file -p 2.0.0 > "$work/release-v2-tag.out"
grep -q "BEGIN SSH SIGNATURE" "$work/release-v2-tag.out"

run_clean $AOS_SELF_PKG/bin/apr --json packages --registry host-reg --outdated \
  > "$work/apr-packages-outdated.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostpkg"
    and .[0].version == "2.0.0"' \
  "$work/apr-packages-outdated.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr packages --registry host-reg --outdated \
  > "$work/apr-packages-outdated.out" 2>&1
grep -q "hostpkg 2.0.0" "$work/apr-packages-outdated.out"
run_clean $AOS_SELF_PKG/bin/apr --json packages --registry host-reg --outdated \
  --platform x86_64-linux > "$work/apr-packages-outdated-x86_64.json"
$AOS_JQ_PKG/bin/jq -e \
  'length == 1
    and .[0].name == "hostpkg"
    and .[0].version == "2.0.0"' \
  "$work/apr-packages-outdated-x86_64.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json packages --registry host-reg --outdated \
  --platform aarch64-linux > "$work/apr-packages-outdated-aarch64.json"
$AOS_JQ_PKG/bin/jq -e 'length == 0' \
  "$work/apr-packages-outdated-aarch64.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json show hostpkg --registry host-reg \
  --version 1.0.0 > "$work/apr-show-hostpkg-v1.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package.name == "hostpkg"
    and (.versions | length == 1)
    and .versions[0].version == "1.0.0"
    and .versions[0].platforms."x86_64-linux".store_path == "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hostpkg-1.0.0"' \
  "$work/apr-show-hostpkg-v1.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr --json show hostpkg --registry host-reg \
  --version 2.0.0 > "$work/apr-show-hostpkg-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  '.package.name == "hostpkg"
    and (.versions | length == 1)
    and .versions[0].version == "2.0.0"
    and .versions[0].platforms."x86_64-linux".store_path == "/nix/store/cccccccccccccccccccccccccccccccc-hostpkg-2.0.0"' \
  "$work/apr-show-hostpkg-v2.json" >/dev/null
if run_clean $AOS_SELF_PKG/bin/apr --json show hostpkg --registry host-reg \
  --version 9.9.9 > "$work/apr-show-hostpkg-missing-version.json" 2>&1; then
  cat "$work/apr-show-hostpkg-missing-version.json"
  exit 1
fi
$AOS_JQ_PKG/bin/jq -e \
  '.error | contains("does not contain version")' \
  "$work/apr-show-hostpkg-missing-version.json" >/dev/null

run_clean $AOS_SELF_PKG/bin/apr --json channel init canary 1.0.0 \
  --registry host-reg \
  --key "$work/release-key-next" \
  > "$work/apr-channel-init.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "channel_init"
    and .registry == "host-reg"
    and .channel == "canary"
    and .version == "1.0.0"
    and .partitions == 256
    and .frontier == "1.0.0"' \
  "$work/apr-channel-init.json" >/dev/null
test -f "$reg/.git/channels/canary/00"
grep -q "BEGIN SSH SIGNATURE" "$reg/.git/channels/canary/00"
run_clean $AOS_SELF_PKG/bin/apr channel status canary --registry host-reg > "$work/apr-channel-status-v1.out" 2>&1
grep -q "Frontier: 1.0.0" "$work/apr-channel-status-v1.out"
grep -q "1.0.0: 256/256" "$work/apr-channel-status-v1.out"
run_clean $AOS_SELF_PKG/bin/apr --json channel status canary --registry host-reg \
  > "$work/apr-channel-status-v1.json"
$AOS_JQ_PKG/bin/jq -e \
  '.channel == "canary"
    and .frontier == "1.0.0"
    and .missing_partitions == 0
    and (.versions | length == 1)
    and .versions[0].version == "1.0.0"
    and .versions[0].partitions == 256' \
  "$work/apr-channel-status-v1.json" >/dev/null

run_clean $AOS_SELF_PKG/bin/apr --json channel advance canary 2.0.0 \
  --registry host-reg \
  --key "$work/release-key-next" \
  --partitions 0x00,0x2a \
  > "$work/apr-channel-advance.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "channel_advance"
    and .registry == "host-reg"
    and .channel == "canary"
    and .version == "2.0.0"
    and .status == "advanced"
    and .partition_count == 2
    and (.partitions | index(0) != null)
    and (.partitions | index(42) != null)
    and .frontier == "2.0.0"' \
  "$work/apr-channel-advance.json" >/dev/null
run_clean $AOS_SELF_PKG/bin/apr channel status canary --registry host-reg > "$work/apr-channel-status-v2.out" 2>&1
grep -q "Frontier: 2.0.0" "$work/apr-channel-status-v2.out"
grep -q "2.0.0: 2/256" "$work/apr-channel-status-v2.out"
grep -q "1.0.0: 254/256" "$work/apr-channel-status-v2.out"
run_clean $AOS_SELF_PKG/bin/apr --json channel status canary --registry host-reg \
  > "$work/apr-channel-status-v2.json"
$AOS_JQ_PKG/bin/jq -e \
  '.channel == "canary"
    and .frontier == "2.0.0"
    and .missing_partitions == 0
    and (.versions | any(.version == "2.0.0" and .partitions == 2))
    and (.versions | any(.version == "1.0.0" and .partitions == 254))' \
  "$work/apr-channel-status-v2.json" >/dev/null

upload_root="$work/uploaded-origin"
upload_root_mirror="$work/uploaded-origin-mirror"
run_clean $AOS_SELF_PKG/bin/apr --json origin upload \
  --registry host-reg \
  --cache-dir "$cache_root/cache" \
  --upload-url "file://$upload_root" \
  --upload-url "file://$upload_root_mirror" \
  > "$work/apr-origin-upload.json"
$AOS_JQ_PKG/bin/jq -e \
  --arg upload_url "file://$upload_root" \
  --arg upload_url_mirror "file://$upload_root_mirror" \
  --arg cache_dir "$cache_root/cache" \
  '.action == "origin_upload"
    and .registry == "host-reg"
    and .upload_urls == [$upload_url, $upload_url_mirror]
    and .cache_dir == $cache_dir
    and .files > 0
    and .bytes > 0
    and (.bytes_human | length > 0)' \
  "$work/apr-origin-upload.json" >/dev/null
test -f "$upload_root/HEAD"
test -f "$upload_root/info/refs"
test -f "$upload_root/releases/1/0/0/objects/info/packs"
test -f "$upload_root/releases/2/0/0/objects/info/packs"
find "$upload_root/releases/2/0/0/objects/pack" -name 'pack-*.pack' | grep -q .
test -f "$upload_root/releases/2/0/0/objects/pack/delta-1.0.0.pack.zst"
test -f "$upload_root/channels/canary/00"
test -f "$upload_root/$pkg_hash.narinfo"
test -f "$upload_root/nar/$payload_name"
test -f "$upload_root_mirror/HEAD"
test -f "$upload_root_mirror/info/refs"
test -f "$upload_root_mirror/releases/1/0/0/objects/info/packs"
test -f "$upload_root_mirror/releases/2/0/0/objects/info/packs"
find "$upload_root_mirror/releases/2/0/0/objects/pack" -name 'pack-*.pack' | grep -q .
test -f "$upload_root_mirror/releases/2/0/0/objects/pack/delta-1.0.0.pack.zst"
test -f "$upload_root_mirror/channels/canary/00"
test -f "$upload_root_mirror/$pkg_hash.narinfo"
test -f "$upload_root_mirror/nar/$payload_name"
assert_no_profile

cat > "$work/host-build-leaf.sh" << 'SCRIPT'
set -eu
@AOS_COREUTILS@/bin/mkdir -p "$out/bin" "$out/share/host-leaf"
{
  printf '%s\n' '#!@AOS_BASH@/bin/bash'
  printf '%s\n' 'printf "host leaf package executed\n"'
} > "$out/bin/host-leaf-tool"
@AOS_COREUTILS@/bin/chmod +x "$out/bin/host-leaf-tool"
printf '%s\n' "host leaf payload" > "$out/share/host-leaf/payload.txt"
SCRIPT
cat > "$work/host-build-leaf-v11.sh" << 'SCRIPT'
set -eu
@AOS_COREUTILS@/bin/mkdir -p "$out/bin" "$out/share/host-leaf"
{
  printf '%s\n' '#!@AOS_BASH@/bin/bash'
  printf '%s\n' 'printf "host leaf package v1.1 executed\n"'
} > "$out/bin/host-leaf-tool"
@AOS_COREUTILS@/bin/chmod +x "$out/bin/host-leaf-tool"
printf '%s\n' "host leaf payload v1.1" > "$out/share/host-leaf/payload.txt"
SCRIPT
cat > "$work/host-build-leaf-v2.sh" << 'SCRIPT'
set -eu
@AOS_COREUTILS@/bin/mkdir -p "$out/bin" "$out/share/host-leaf"
{
  printf '%s\n' '#!@AOS_BASH@/bin/bash'
  printf '%s\n' 'printf "host leaf package v2 executed\n"'
} > "$out/bin/host-leaf-tool"
@AOS_COREUTILS@/bin/chmod +x "$out/bin/host-leaf-tool"
printf '%s\n' "host leaf payload v2" > "$out/share/host-leaf/payload.txt"
SCRIPT
cat > "$work/host-build-app-v1.sh" << 'SCRIPT'
set -eu
leaf="$1"
@AOS_COREUTILS@/bin/mkdir -p "$out/bin" "$out/share/host-install"
{
  printf '%s\n' '#!@AOS_BASH@/bin/bash'
  printf '%s\n' "\"$leaf/bin/host-leaf-tool\""
  printf '%s\n' 'printf "host install package executed\n"'
} > "$out/bin/host-install-tool"
@AOS_COREUTILS@/bin/chmod +x "$out/bin/host-install-tool"
printf '%s\n' "host install payload" > "$out/share/host-install/payload.txt"
SCRIPT
cat > "$work/host-build-app-v11.sh" << 'SCRIPT'
set -eu
leaf="$1"
@AOS_COREUTILS@/bin/mkdir -p "$out/bin" "$out/share/host-install"
{
  printf '%s\n' '#!@AOS_BASH@/bin/bash'
  printf '%s\n' "\"$leaf/bin/host-leaf-tool\""
  printf '%s\n' 'printf "host install package v1.1 executed\n"'
} > "$out/bin/host-install-tool"
@AOS_COREUTILS@/bin/chmod +x "$out/bin/host-install-tool"
printf '%s\n' "host install payload v1.1" > "$out/share/host-install/payload.txt"
SCRIPT
cat > "$work/host-build-app-v2.sh" << 'SCRIPT'
set -eu
leaf="$1"
@AOS_COREUTILS@/bin/mkdir -p "$out/bin" "$out/share/host-install"
{
  printf '%s\n' '#!@AOS_BASH@/bin/bash'
  printf '%s\n' "\"$leaf/bin/host-leaf-tool\""
  printf '%s\n' 'printf "host install package v2 executed\n"'
} > "$out/bin/host-install-tool"
@AOS_COREUTILS@/bin/chmod +x "$out/bin/host-install-tool"
printf '%s\n' "host install payload v2" > "$out/share/host-install/payload.txt"
SCRIPT
cat > "$work/host-build-bulk.sh" << 'SCRIPT'
set -eu
@AOS_COREUTILS@/bin/mkdir -p "$out/bin" "$out/share/host-bulk/data"

i=1
while [ "$i" -le 48 ]; do
  suffix=$(printf '%02d' "$i")
  file="$out/share/host-bulk/data/chunk-$suffix.txt"
  : > "$file"
  j=1
  while [ "$j" -le 512 ]; do
    printf 'hostbulk file=%02d line=%04d payload=abcdefghijklmnopqrstuvwxyz0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ\n' \
      "$i" "$j" >> "$file"
    j=$((j + 1))
  done
  i=$((i + 1))
done

@AOS_COREUTILS@/bin/cat > "$out/bin/host-bulk-verify" << EOF
#!@AOS_BASH@/bin/bash
set -eu
data="$out/share/host-bulk/data"
count=\$(@AOS_FINDUTILS@/bin/find "\$data" -type f -name 'chunk-*.txt' | @AOS_COREUTILS@/bin/wc -l)
count=\$(printf '%s' "\$count" | @AOS_COREUTILS@/bin/tr -d ' ')
if [ "\$count" != "48" ]; then
  printf 'expected 48 data files, got %s\n' "\$count" >&2
  exit 1
fi
@AOS_GREP@/bin/grep -q 'hostbulk file=01 line=0001' "\$data/chunk-01.txt"
@AOS_GREP@/bin/grep -q 'hostbulk file=48 line=0512' "\$data/chunk-48.txt"
bytes=\$(@AOS_COREUTILS@/bin/wc -c "\$data"/chunk-*.txt | @AOS_COREUTILS@/bin/tail -n 1 | @AOS_COREUTILS@/bin/tr -dc '0-9')
printf 'host bulk package verified %s files %s bytes\n' "\$count" "\$bytes"
EOF
@AOS_COREUTILS@/bin/chmod +x "$out/bin/host-bulk-verify"
SCRIPT
cat > "$work/host-build-sysroot.sh" << 'SCRIPT'
set -eu
@AOS_COREUTILS@/bin/mkdir -p "$out/bin" "$out/etc"
printf '%s\n' "host sysroot payload" > "$out/etc/host-sysroot-release"
SCRIPT
cat > "$work/host-build-sysroot-image.sh" << 'SCRIPT'
set -eu
@AOS_COREUTILS@/bin/mkdir -p "$out"
# Reuse the authenticated VM fixture's real GPT/FAT disk and embedded
# UKI, retaining its exact hashes, geometry, and artifact budgets.
@AOS_COREUTILS@/bin/cp '@AOS_IMAGE_FIXTURE@/aos-test.qcow2' "$out/hostsysroot.qcow2"
@AOS_JQ@/bin/jq -S \
  '.name = "hostsysroot" | .version = "1.0.0" | .filename = "hostsysroot.qcow2"' \
  '@AOS_IMAGE_FIXTURE@/image-info.json' > "$out/image-info.json"
SCRIPT
cat > "$work/host-project-image-file.sh" << 'SCRIPT'
set -eu
source=$1
member=$2
# Bare derivations need not precreate a directory for file outputs.
if test -d "$out"; then
  @AOS_COREUTILS@/bin/rmdir "$out"
fi
@AOS_COREUTILS@/bin/cp "$source/$member" "$out"
SCRIPT
substitute_fixture_paths() {
  $AOS_PYTHON3_PKG/bin/python3 - "$1" "$AOS_BASH_PKG" "$AOS_COREUTILS_PKG" "$AOS_FINDUTILS_PKG" "$AOS_GREP_PKG" "$AOS_JQ_PKG" "$AOS_IMAGE_QCOW2_PKG" << 'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
path.write_text(
    path.read_text()
    .replace("@AOS_BASH@", sys.argv[2])
    .replace("@AOS_COREUTILS@", sys.argv[3])
    .replace("@AOS_FINDUTILS@", sys.argv[4])
    .replace("@AOS_GREP@", sys.argv[5])
    .replace("@AOS_JQ@", sys.argv[6])
    .replace("@AOS_IMAGE_FIXTURE@", sys.argv[7])
)
PY
}
substitute_fixture_paths "$work/host-build-leaf.sh"
substitute_fixture_paths "$work/host-build-leaf-v11.sh"
substitute_fixture_paths "$work/host-build-leaf-v2.sh"
substitute_fixture_paths "$work/host-build-app-v1.sh"
substitute_fixture_paths "$work/host-build-app-v11.sh"
substitute_fixture_paths "$work/host-build-app-v2.sh"
substitute_fixture_paths "$work/host-build-bulk.sh"
substitute_fixture_paths "$work/host-build-sysroot.sh"
substitute_fixture_paths "$work/host-build-sysroot-image.sh"
substitute_fixture_paths "$work/host-project-image-file.sh"
cat > "$work/host-install-fixtures.nix" << 'NIX'
let
  bash = "@AOS_BASH@/bin/bash";
  system = "x86_64-linux";
  leafV1 = derivation {
    name = "hostleaf-1.0.0";
    inherit system;
    builder = bash;
    args = [ ./host-build-leaf.sh ];
  };
  leafV11 = derivation {
    name = "hostleaf-1.1.0";
    inherit system;
    builder = bash;
    args = [ ./host-build-leaf-v11.sh ];
  };
  leafV2 = derivation {
    name = "hostleaf-2.0.0";
    inherit system;
    builder = bash;
    args = [ ./host-build-leaf-v2.sh ];
  };
  app = name: leaf: builderScript: derivation {
    inherit name system;
    builder = bash;
    args = [
      builderScript
      leaf
    ];
    inherit leaf;
  };
  bulk = derivation {
    name = "hostbulk-1.0.0";
    inherit system;
    builder = bash;
    args = [ ./host-build-bulk.sh ];
  };
  sysroot = derivation {
    name = "hostsysroot-1.0.0";
    inherit system;
    builder = bash;
    args = [ ./host-build-sysroot.sh ];
  };
  sysrootImage = derivation {
    name = "hostsysroot-image-1.0.0";
    inherit system;
    builder = bash;
    args = [ ./host-build-sysroot-image.sh ];
  };
  imageArtifact = name: member: derivation {
    inherit name system;
    builder = bash;
    args = [ ./host-project-image-file.sh sysrootImage member ];
    source = sysrootImage;
  };
  sysrootImageDisk = imageArtifact "hostsysroot-image-disk-1.0.0" "hostsysroot.qcow2";
  sysrootImageInfo = imageArtifact "hostsysroot-image-info-1.0.0" "image-info.json";
in {
  leaf = leafV1;
  inherit leafV1 leafV11 leafV2 bulk sysroot sysrootImage sysrootImageDisk sysrootImageInfo;
  appV1 = app "hostinstall-1.0.0" leafV1 ./host-build-app-v1.sh;
  appV11 = app "hostinstall-1.1.0" leafV11 ./host-build-app-v11.sh;
  appV2 = app "hostinstall-2.0.0" leafV2 ./host-build-app-v2.sh;
}
NIX
substitute_fixture_paths "$work/host-install-fixtures.nix"

install_leaf_store=$(nix_build "$work/host-install-fixtures.nix" -A leaf --no-out-link)
install_leaf_hash=$(basename "$install_leaf_store" | cut -d- -f1)
install_leaf_drv=$(nix_store -q --deriver "$install_leaf_store")
test -e "$install_leaf_drv"
install_store=$(nix_build "$work/host-install-fixtures.nix" -A appV1 --no-out-link)
install_hash=$(basename "$install_store" | cut -d- -f1)
install_drv=$(nix_store -q --deriver "$install_store")
test -e "$install_drv"
bulk_store=$(nix_build "$work/host-install-fixtures.nix" -A bulk --no-out-link)
bulk_hash=$(basename "$bulk_store" | cut -d- -f1)
bulk_drv=$(nix_store -q --deriver "$bulk_store")
test -e "$bulk_drv"
sysroot_store=$(nix_build "$work/host-install-fixtures.nix" -A sysroot --no-out-link)
sysroot_hash=$(basename "$sysroot_store" | cut -d- -f1)
sysroot_drv=$(nix_store -q --deriver "$sysroot_store")
test -e "$sysroot_drv"
sysroot_image_store=$(nix_build "$work/host-install-fixtures.nix" -A sysrootImage --no-out-link)
sysroot_image_disk_store=$(nix_build "$work/host-install-fixtures.nix" -A sysrootImageDisk --no-out-link)
sysroot_image_info_store=$(nix_build "$work/host-install-fixtures.nix" -A sysrootImageInfo --no-out-link)
sysroot_image_hash=$(basename "$sysroot_image_disk_store" | cut -d- -f1)
sysroot_image_drv=$(nix_store -q --deriver "$sysroot_image_disk_store")
test -e "$sysroot_image_drv"

$AOS_OPENSSH_PKG/bin/ssh-keygen -q -t ed25519 -N "" -f "$work/host-install-release-key"
install_release_public_key=$($AOS_COREUTILS_PKG/bin/cut -d ' ' -f2 < "$work/host-install-release-key.pub")
install_channel_trust_key="host-install-channel:Ed25519:$install_release_public_key"
$AOS_PYTHON3_PKG/bin/python3 - << 'PY' > "$work/host-install-cache-signing-key"
import base64

print("hostcache:" + base64.b64encode(bytes(range(32))).decode("ascii"))
PY
