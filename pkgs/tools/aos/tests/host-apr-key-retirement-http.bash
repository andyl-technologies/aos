# Host APR key-retirement HTTP workflow test.
#
# Invoked by pkgs/tools/aos/_tests.nix (host-apr-key-retirement-http) with
# AOS_*_PKG environment variables pointing at the required Nix store inputs.
set -eu

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=_host-harness.bash
. "$SCRIPT_DIR/_host-harness.bash"

HARNESS_LABEL="host APR key-retirement HTTP workflow"
HARNESS_LOG_LABEL="Recent host APR key-retirement logs"
HARNESS_GIT_AUTHOR_NAME="Host Key Retirement Test"
HARNESS_GIT_AUTHOR_EMAIL="host-key-retirement@example.invalid"

init_host_harness "aos-host-key-retirement-http"

port="18139"
server_pid=""

cat > "$work/build-package.sh" << SCRIPT
set -eu
$AOS_COREUTILS_PKG/bin/mkdir -p "\$out/bin"
{
  printf '%s\n' '#!$AOS_BASH_PKG/bin/bash'
  printf '%s\n' 'printf "host key retirement package executed\n"'
} > "\$out/bin/host-key-retirement-tool"
$AOS_COREUTILS_PKG/bin/chmod +x "\$out/bin/host-key-retirement-tool"
SCRIPT
cat > "$work/package.nix" << NIX
derivation {
  name = "hostkeyresign-1.0.0";
  system = "x86_64-linux";
  builder = "$AOS_BASH_PKG/bin/bash";
  args = [ ./build-package.sh ];
}
NIX
store_path=$(nix_build "$work/package.nix" --no-out-link)

$AOS_OPENSSH_PKG/bin/ssh-keygen -q -t ed25519 -N "" -f "$work/initial-release-key"
public_key=$($AOS_COREUTILS_PKG/bin/cut -d ' ' -f2 < "$work/initial-release-key.pub")
trust_key="host-keyresign:Ed25519:$public_key"
run_clean $AOS_SELF_PKG/bin/apr create host-keyresign \
  --trust-key "$trust_key" \
  --trust-key-id initial \
  --key "$work/initial-release-key" \
  > "$work/apr-create-host-keyresign.out" 2>&1
reg="$data/apm/registries/host-keyresign"
run_clean $AOS_SELF_PKG/bin/apm registry add --no-verify "file://$reg" \
  --name host-keyresign \
  --no-clone > "$work/apm-add-host-keyresign-config.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr keys register initial \
  --registry host-keyresign \
  --key "$work/initial-release-key" \
  > "$work/apr-keys-register-host-keyresign.out" 2>&1
run_clean $AOS_SELF_PKG/bin/apr keys generate next \
  --registry host-keyresign \
  --add \
  --key "$work/initial-release-key" \
  > "$work/apr-keys-generate-next.out" 2>&1
host_keyresign_next=$(grep -o 'host-keyresign:Ed25519:[A-Za-z0-9+/=]*' \
  "$work/apr-keys-generate-next.out" | head -1)
grep -q "$host_keyresign_next" "$reg/keys.toml"
run_clean $AOS_SELF_PKG/bin/apr --json release 1.0.0 \
  --registry host-keyresign \
  --store-path "$store_path" \
  --name hostkeyresign \
  --description "Host key retirement re-sign fixture" \
  --license MIT \
  --maintainer host@example.invalid \
  --key-id initial \
  > "$work/apr-release-host-keyresign.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "release"
    and .status == "released"
    and .registry == "host-keyresign"
    and .version == "1.0.0"' \
  "$work/apr-release-host-keyresign.json" >/dev/null
initial_tag=$(git -C "$reg" rev-parse '1.0.0^{tag}')
run_clean $AOS_SELF_PKG/bin/apr sign 1.0.0 \
  --registry host-keyresign \
  --key-id next \
  > "$work/apr-sign-next.out" 2>&1
next_tag=$(git -C "$reg" rev-parse '1.0.0^{tag}')
test "$next_tag" != "$initial_tag"

# The consumer fetches this registry over dumb HTTP; refresh the
# server-info advertisement so info/refs lists the current branch and
# the re-signed 1.0.0 tag (and packed objects) the TUF root verifies
# against.
run_clean $AOS_GIT_PKG/bin/git -C "$reg" update-server-info \
  > "$work/git-update-server-info.out" 2>&1
start_cache_server "$port" "$data/apm/registries" "$work/http-server.log" server_pid

producer_home="$home"
producer_config="$config"
producer_data="$data"
producer_cache="$cache"
producer_profile_root="$profile_root"

home="$work/new-key-tag-client-home"
config="$work/new-key-tag-client-config"
data="$work/new-key-tag-client-share"
cache="$work/new-key-tag-client-cache"
profile_root="$work/new-key-tag-client-profiles"
new_key_tag_home="$home"
new_key_tag_config="$config"
new_key_tag_data="$data"
new_key_tag_cache="$cache"
new_key_tag_profile_root="$profile_root"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add "http://127.0.0.1:$port/host-keyresign/.git" \
  --name host-keyresign \
  --tag 1.0.0 \
  --trust-key "$trust_key" \
  > "$work/apm-add-host-keyresign-new-key-tag.out" 2>&1
grep -q "Registry 'host-keyresign' added" \
  "$work/apm-add-host-keyresign-new-key-tag.out"
run_clean $AOS_SELF_PKG/bin/apm search hostkeyresign \
  --registry host-keyresign \
  > "$work/apm-search-host-keyresign-new-key-tag.out" 2>&1
grep -q "hostkeyresign/host-keyresign 1.0.0" \
  "$work/apm-search-host-keyresign-new-key-tag.out"
new_key_tag_trust_file="$config/apm/trusted-keys.d/host-keyresign.pub"
grep -q "$trust_key" "$new_key_tag_trust_file"
grep -q "$host_keyresign_next" "$new_key_tag_trust_file"
grep -q 'last_roster_commit = "' \
  "$config/apm/registries.d/host-keyresign.toml"

home="$work/new-key-version-client-home"
config="$work/new-key-version-client-config"
data="$work/new-key-version-client-share"
cache="$work/new-key-version-client-cache"
profile_root="$work/new-key-version-client-profiles"
new_key_version_home="$home"
new_key_version_config="$config"
new_key_version_data="$data"
new_key_version_cache="$cache"
new_key_version_profile_root="$profile_root"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add "http://127.0.0.1:$port/host-keyresign/.git" \
  --name host-keyresign \
  --version '^1.0' \
  --trust-key "$trust_key" \
  > "$work/apm-add-host-keyresign-new-key-version.out" 2>&1
grep -q "Registry 'host-keyresign' added" \
  "$work/apm-add-host-keyresign-new-key-version.out"
run_clean $AOS_SELF_PKG/bin/apm search hostkeyresign \
  --registry host-keyresign \
  > "$work/apm-search-host-keyresign-new-key-version.out" 2>&1
grep -q "hostkeyresign/host-keyresign 1.0.0" \
  "$work/apm-search-host-keyresign-new-key-version.out"
new_key_version_trust_file="$config/apm/trusted-keys.d/host-keyresign.pub"
grep -q "$trust_key" "$new_key_version_trust_file"
grep -q "$host_keyresign_next" "$new_key_version_trust_file"
grep -q 'last_roster_commit = "' \
  "$config/apm/registries.d/host-keyresign.toml"

home="$producer_home"
config="$producer_config"
data="$producer_data"
cache="$producer_cache"
profile_root="$producer_profile_root"

run_clean $AOS_SELF_PKG/bin/apr keys retire next \
  --registry host-keyresign \
  --vouched-by initial \
  --reason "rotation complete" \
  --key "$work/initial-release-key" \
  > "$work/apr-keys-retire-next.out" 2>&1
grep -q "Retired signing key 'next'" "$work/apr-keys-retire-next.out"
resigned_tag=$(git -C "$reg" rev-parse '1.0.0^{tag}')
test "$resigned_tag" != "$next_tag"

git ls-remote "http://127.0.0.1:$port/host-keyresign/.git" \
  "refs/tags/1.0.0" > "$work/git-ls-remote-host-keyresign.out" 2>&1 || {
  cat "$work/git-ls-remote-host-keyresign.out"
  exit 1
}
grep -q "$resigned_tag" "$work/git-ls-remote-host-keyresign.out" || {
  cat "$work/git-ls-remote-host-keyresign.out"
  exit 1
}

home="$new_key_tag_home"
config="$new_key_tag_config"
data="$new_key_tag_data"
cache="$new_key_tag_cache"
profile_root="$new_key_tag_profile_root"
run_clean $AOS_SELF_PKG/bin/apm update --registry host-keyresign \
  > "$work/apm-update-host-keyresign-new-key-tag-retired.out" 2>&1
grep -q "$trust_key" "$new_key_tag_trust_file"
if grep -q "$host_keyresign_next" "$new_key_tag_trust_file"; then
  cat "$new_key_tag_trust_file"
  exit 1
fi

home="$new_key_version_home"
config="$new_key_version_config"
data="$new_key_version_data"
cache="$new_key_version_cache"
profile_root="$new_key_version_profile_root"
run_clean $AOS_SELF_PKG/bin/apm update --registry host-keyresign \
  > "$work/apm-update-host-keyresign-new-key-version-retired.out" 2>&1
grep -q "$trust_key" "$new_key_version_trust_file"
if grep -q "$host_keyresign_next" "$new_key_version_trust_file"; then
  cat "$new_key_version_trust_file"
  exit 1
fi

home="$producer_home"
config="$producer_config"
data="$producer_data"
cache="$producer_cache"
profile_root="$producer_profile_root"

producer_home="$home"
producer_config="$config"
producer_data="$data"
producer_cache="$cache"
producer_profile_root="$profile_root"

# Retiring 'next' revokes it in the roster and re-signs the release
# tags, but the TUF root sealed at 1.0.0 still lists 'next' with a
# 2-of-2 threshold, so a fresh consumer cannot bootstrap that release
# with only the surviving key. Rotating the root happens at the next
# release: re-seal a 1.1.0 release whose new 1-of-1 root is co-signed
# by the retiring key (--rotate-from), authorizing the transition off
# the old root. Fresh consumers then bootstrap the clean root.
cat > "$work/build-package-v11.sh" << SCRIPT
set -eu
$AOS_COREUTILS_PKG/bin/mkdir -p "\$out/bin"
{
  printf '%s\n' '#!$AOS_BASH_PKG/bin/bash'
  printf '%s\n' 'printf "host key retirement package 1.1.0 executed\n"'
} > "\$out/bin/host-key-retirement-tool"
$AOS_COREUTILS_PKG/bin/chmod +x "\$out/bin/host-key-retirement-tool"
SCRIPT
cat > "$work/package-v11.nix" << NIX
derivation {
  name = "hostkeyresign-1.1.0";
  system = "x86_64-linux";
  builder = "$AOS_BASH_PKG/bin/bash";
  args = [ ./build-package-v11.sh ];
}
NIX
store_path_v11=$(nix_build "$work/package-v11.nix" --no-out-link)
run_clean $AOS_SELF_PKG/bin/apr --json release 1.1.0 \
  --registry host-keyresign \
  --store-path "$store_path_v11" \
  --name hostkeyresign \
  --description "Host key retirement re-seal fixture" \
  --license MIT \
  --maintainer host@example.invalid \
  --previous 1.0.0 \
  --key-id initial \
  --rotate-from "$config/apm/keys/host-keyresign-next.key" \
  > "$work/apr-release-host-keyresign-v11.json"
$AOS_JQ_PKG/bin/jq -e \
  '.action == "release"
    and .status == "released"
    and .registry == "host-keyresign"
    and .version == "1.1.0"' \
  "$work/apr-release-host-keyresign-v11.json" >/dev/null
# The rotated 1-of-1 root must drop 'next' entirely.
git -C "$reg" show HEAD:tuf/root.json \
  > "$work/host-keyresign-rotated-root.json"
if grep -q "$host_keyresign_next" "$work/host-keyresign-rotated-root.json"; then
  cat "$work/host-keyresign-rotated-root.json"
  exit 1
fi
run_clean $AOS_GIT_PKG/bin/git -C "$reg" update-server-info \
  > "$work/git-update-server-info-v11.out" 2>&1

home="$work/tag-client-home"
config="$work/tag-client-config"
data="$work/tag-client-share"
cache="$work/tag-client-cache"
profile_root="$work/tag-client-profiles"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add "http://127.0.0.1:$port/host-keyresign/.git" \
  --name host-keyresign \
  --tag 1.1.0 \
  --trust-key "$trust_key" \
  > "$work/apm-add-host-keyresign-tag.out" 2>&1
grep -q "Registry 'host-keyresign' added" \
  "$work/apm-add-host-keyresign-tag.out"
run_clean $AOS_SELF_PKG/bin/apm search hostkeyresign \
  --registry host-keyresign \
  > "$work/apm-search-host-keyresign-tag.out" 2>&1
grep -q "hostkeyresign/host-keyresign 1.1.0" \
  "$work/apm-search-host-keyresign-tag.out"
tag_trust_file="$config/apm/trusted-keys.d/host-keyresign.pub"
grep -q "$trust_key" "$tag_trust_file"
if grep -q "$host_keyresign_next" "$tag_trust_file"; then
  cat "$tag_trust_file"
  exit 1
fi
grep -q 'last_roster_commit = "' \
  "$config/apm/registries.d/host-keyresign.toml"

home="$work/version-client-home"
config="$work/version-client-config"
data="$work/version-client-share"
cache="$work/version-client-cache"
profile_root="$work/version-client-profiles"
mkdir -p "$home" "$config" "$data" "$cache" "$profile_root"
run_clean $AOS_SELF_PKG/bin/apm registry add "http://127.0.0.1:$port/host-keyresign/.git" \
  --name host-keyresign \
  --version '^1.1' \
  --trust-key "$trust_key" \
  > "$work/apm-add-host-keyresign-version.out" 2>&1
grep -q "Registry 'host-keyresign' added" \
  "$work/apm-add-host-keyresign-version.out"
run_clean $AOS_SELF_PKG/bin/apm search hostkeyresign \
  --registry host-keyresign \
  > "$work/apm-search-host-keyresign-version.out" 2>&1
grep -q "hostkeyresign/host-keyresign 1.1.0" \
  "$work/apm-search-host-keyresign-version.out"
version_trust_file="$config/apm/trusted-keys.d/host-keyresign.pub"
grep -q "$trust_key" "$version_trust_file"
if grep -q "$host_keyresign_next" "$version_trust_file"; then
  cat "$version_trust_file"
  exit 1
fi
grep -q 'last_roster_commit = "' \
  "$config/apm/registries.d/host-keyresign.toml"

home="$producer_home"
config="$producer_config"
data="$producer_data"
cache="$producer_cache"
profile_root="$producer_profile_root"

mkdir -p "$out"
echo "PASS" > "$out/result"
