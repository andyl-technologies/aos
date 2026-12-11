# Check script extracted from tests/containers/runtime.nix.
# Embedded via builtins.readFile after fixture and store path exports.

set -eu

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

state_dir="$TEST_ROOT/nix/var/nix"
store_dir="$TEST_ROOT/nix/store"
gcroots="$state_dir/gcroots"
store_uri="local?root=$TEST_ROOT"
runtime_path='profile-bin:profile-sbin:/usr/bin:/usr/sbin:/bin'

mkdir -p "$store_dir" "$state_dir" "$TEST_ROOT/etc/aos"
printf 'tier=testing\n' > "$TEST_ROOT/etc/aos/release-profile"
printf 'ANDYL OS EXPERIMENTAL\nnot for production use\n' > "$TEST_ROOT/etc/issue"
while IFS= read -r store_path; do
  cp -a --no-preserve=ownership "$store_path" "$store_dir/"
done < "$REFERENCE_GRAPH/store-paths"

record="$TMPDIR/record"
literal='literal; touch /build/aos-container-runtime-shell-reparse'
PATH="$runtime_path" \
  AOS_RELEASE_TIER=production \
  AOS_CONTAINER_TEST_RECORD="$record" \
  AOS_CONTAINER_TEST_LOCK="$state_dir/.aos-container-init.lock" \
  "$INIT_PROGRAM/init" \
    "$RECORDER/bin/aos-container-runtime-recorder" \
    'first argument' "$literal" 2> "$TMPDIR/testing-warning"

grep -Fx 'ANDYL OS EXPERIMENTAL' "$TMPDIR/testing-warning" >/dev/null \
  || fail "testing container init did not display its release warning"
grep -Fx 'not for production use' "$TMPDIR/testing-warning" >/dev/null \
  || fail "testing container init omitted the support disclaimer"

grep -Fx "path=$runtime_path" "$record" >/dev/null \
  || fail "init did not restore the exact OCI PATH before exec"
grep -Fx "nix-remote=$store_uri" "$record" >/dev/null \
  || fail "init did not select the rooted local store"
grep -Fx 'read-only=unset' "$record" >/dev/null \
  || fail "writable initialization exported the read-only marker"
grep -Fx 'init-lock=released' "$record" >/dev/null \
  || fail "init lock leaked across workload exec"
test "$(stat -c %a "$state_dir/.aos-container-init.lock")" = 600 \
  || fail "init lock mode is not private"
grep -Fx 'schema=aos.container.ready/v1' \
  "$state_dir/.aos-container-ready" >/dev/null \
  || fail "init did not publish the readiness schema"
pid1_stat=$(< /proc/1/stat)
pid1_fields_text="${pid1_stat##*) }"
read -r -a pid1_fields <<< "$pid1_fields_text"
grep -Fx "pid1_start_time=${pid1_fields[19]}" \
  "$state_dir/.aos-container-ready" >/dev/null \
  || fail "readiness marker is not bound to the current PID 1"
grep -Fx 'arg=first argument' "$record" >/dev/null
grep -Fx "arg=$literal" "$record" >/dev/null \
  || fail "init reparsed an argv element"
test ! -e /build/aos-container-runtime-shell-reparse \
  || fail "init executed shell syntax from argv"

test -d "$gcroots/aos-container-baked" \
  || fail "baked GC-root set is not a real directory"
test ! -L "$gcroots/aos-container-baked" \
  || fail "baked GC-root set must not be an indirection symlink"
test -d "$gcroots/aos-profiles/per-user/root" \
  || fail "APM profile root is not inside Nix-scanned gcroots"
for baked_root in "${ROOTS[@]}"; do
  root_name=${baked_root##*/}
  test "$(readlink "$gcroots/aos-container-baked/$root_name")" = "$baked_root" \
    || fail "baked GC root has the wrong target: $root_name"
  nix-store --store "$store_uri" --check-validity "$baked_root" \
    || fail "baked root is not valid after initialization: $baked_root"
done

# Repeated setup must keep an exact root directory in place. Docker
# RUN layers cannot atomically exchange an inherited lower directory.
roots_identity=$(stat -c '%d:%i' "$gcroots/aos-container-baked")
PATH="$runtime_path" "$INIT_PROGRAM/init" --setup-only
test "$(stat -c '%d:%i' "$gcroots/aos-container-baked")" = "$roots_identity" \
  || fail "repeated setup replaced an unchanged baked GC-root set"

# Simulate an interrupted initializer and a corrupted live root set.
stale="$gcroots/.aos-container-baked.fresh.interrupted"
mkdir "$stale"
ln -s "$FIRST_PACKAGE" "$stale/$FIRST_NAME"
rm "$gcroots/aos-container-baked/$FIRST_NAME"
ln -s "$SECOND_PACKAGE" "$gcroots/aos-container-baked/tampered"

PATH="$runtime_path" AOS_CONTAINER_TEST_RECORD="$record" \
  "$INIT_PROGRAM/init" "$RECORDER/bin/aos-container-runtime-recorder" repaired
test ! -e "$stale" \
  || fail "init did not clean an interrupted temporary GC-root set"
test ! -e "$gcroots/aos-container-baked/tampered" \
  || fail "init did not replace a corrupted baked GC-root set"
test "$(stat -c '%d:%i' "$gcroots/aos-container-baked")" = "$roots_identity" \
  || fail "repair replaced the baked GC-root directory"
test "$(find "$gcroots/aos-container-baked" -mindepth 1 -maxdepth 1 | wc -l)" \
  -eq "${#ROOTS[@]}" \
  || fail "reconciled baked GC-root set has unexpected entries"

# A substituted directory symlink must be replaced without writing
# roots into its target, even when that target is otherwise writable.
foreign="$TMPDIR/foreign-baked-roots"
mkdir "$foreign"
printf preserved > "$foreign/unrelated"
foreign_before=$(find "$foreign" -printf '%P:%y:%l\n' | sort | sha256sum)
rm -rf "$gcroots/aos-container-baked"
ln -s "$foreign" "$gcroots/aos-container-baked"
PATH="$runtime_path" "$INIT_PROGRAM/init" --setup-only
test -d "$gcroots/aos-container-baked" && test ! -L "$gcroots/aos-container-baked" \
  || fail "init did not repair a substituted baked-root directory symlink"
foreign_after=$(find "$foreign" -printf '%P:%y:%l\n' | sort | sha256sum)
test "$foreign_before" = "$foreign_after" \
  || fail "baked-root repair changed a foreign symlink target"

nix-store --store "$store_uri" --gc
while IFS= read -r baked_root; do
  nix-store --store "$store_uri" --check-validity "$baked_root" \
    || fail "baked root was collected after reconciliation: $baked_root"
  test -e "$TEST_ROOT$baked_root" \
    || fail "baked root bytes were collected: $baked_root"
done < "$BAKED_ROOT_INVENTORY/baked-roots"

# A writable state mount must reconstruct its DB even when the store
# itself is read-only, while marking package mutation unsupported.
rm -rf "$state_dir/db" "$state_dir/gcroots"
mkdir -p "$state_dir"
chmod 0555 "$store_dir"
PATH="$runtime_path" AOS_CONTAINER_TEST_RECORD="$record" \
  "$READ_ONLY_INIT_PROGRAM/init" "$RECORDER/bin/aos-container-runtime-recorder" store-read-only
grep -Fx 'read-only=1' "$record" >/dev/null \
  || fail "read-only store did not export the runtime marker"
cmp "$state_dir/.aos-container-read-only" - <<'EOF' \
  || fail "read-only store did not persist the runtime marker"
schema=aos.container.read-only/v1
EOF
test -d "$state_dir/db" \
  || fail "writable Nix state was not rebuilt for a read-only store"
test -d "$state_dir/gcroots/aos-container-baked" \
  || fail "baked roots were not rebuilt with writable state"

# With state itself read-only, init must perform no DB/root mutation
# and still exec an immutable baked command with the stable marker.
state_before=$(find "$state_dir" -printf '%P:%y:%l\n' | sort | sha256sum)
chmod 0555 "$state_dir"
PATH="$runtime_path" AOS_CONTAINER_TEST_RECORD="$record" \
  "$INIT_PROGRAM/init" "$RECORDER/bin/aos-container-runtime-recorder" state-read-only
state_after=$(find "$state_dir" -printf '%P:%y:%l\n' | sort | sha256sum)
test "$state_before" = "$state_after" \
  || fail "read-only state path was mutated"
grep -Fx 'read-only=1' "$record" >/dev/null \
  || fail "read-only state did not export the runtime marker"
grep -Fx 'arg=state-read-only' "$record" >/dev/null \
  || fail "read-only startup did not exec the baked command"

mkdir facade-root
gzip -dc "$FACADE_LAYER/blob" \
  | tar --same-permissions --no-same-owner -xf - -C facade-root
test "$(readlink facade-root/usr/bin/shared)" = "$FIRST_PACKAGE/bin/shared" \
  || fail "baked facade did not preserve first-wins package order"
test "$(readlink facade-root/usr/bin/second-only)" = "$SECOND_PACKAGE/sbin/second-only" \
  || fail "baked facade omitted an sbin executable"
test ! -e facade-root/usr/bin/.hidden-internal \
  || fail "baked facade exposed a hidden wrapper implementation"
jq -e '
  .schema == "aos.container.facade-policy/v1"
  and .directoryOrder == ["bin", "sbin"]
  and .expectedCollisions == ["shared"]
' "$FACADE_LAYER/facade.json" >/dev/null
jq -e \
  --arg winner "$FIRST_PACKAGE/bin/shared" \
  --arg shadowed "$SECOND_PACKAGE/bin/shared" '
    .collisions == [{
      name: "shared",
      winner: $winner,
      shadowed: $shadowed,
      shadowedSource: $shadowed
    }]
  ' "$FACADE_LAYER/facade.json" >/dev/null \
  || fail "baked facade collision manifest is incorrect"

mkdir production-metadata production-facade
gzip -dc "$PRODUCTION_METADATA/blob" \
  | tar --same-permissions --no-same-owner -xf - -C production-metadata
gzip -dc "$PRODUCTION_FACADE/blob" \
  | tar --same-permissions --no-same-owner -xf - -C production-facade

test "$(stat -c %a production-metadata/run)" = 755 \
  || fail "production /run is not traversable by service accounts"
test "$(stat -c %a production-metadata/root)" = 700 \
  || fail "production HOME is not private"
test "$(stat -c %a production-metadata/tmp)" = 1777 \
  || fail "production /tmp mode is incorrect"
test "$(stat -c %a production-metadata/etc/shadow)" = 600 \
  || fail "production shadow mode is incorrect"
test "$(stat -c %a production-metadata/etc/passwd)" = 644
test "$(stat -c %a production-metadata/etc/group)" = 644
test "$(stat -c %a production-metadata/usr/bin/aos-container-init)" = 555 \
  || fail "production init is not executable"
test "$(stat -c %a production-metadata/nix/var/nix/.aos-container-init.lock)" = 600 \
  || fail "production init lock mode is not private"
test ! -s production-metadata/nix/var/nix/.aos-container-init.lock \
  || fail "production init lock is not empty"
grep -Fx 'root:x:0:0:root:/root:/usr/bin/sh' production-metadata/etc/passwd >/dev/null
grep -Fx 'root:x:0:' production-metadata/etc/group >/dev/null
grep -Fx 'root:!:1::::::' production-metadata/etc/shadow >/dev/null
grep -Fx 'sandbox = false' production-metadata/etc/nix/nix.conf >/dev/null
grep -Fx 'substituters =' production-metadata/etc/nix/nix.conf >/dev/null
test -s production-metadata/usr/lib/aos/nix-registration
cmp production-metadata/etc/os-release production-metadata/usr/lib/aos/toplevel/os-release \
  || fail "immutable container identity differs from the installed identity"
grep -Fx 'ID=aos' production-metadata/usr/lib/aos/toplevel/os-release >/dev/null
grep -Fx "AOS_PACKAGE_MODULE_LIBRARY=$PACKAGE_MODULE_LIBRARY" \
  production-metadata/usr/lib/aos/toplevel/os-release >/dev/null
test "$(stat -c %a production-metadata/usr/lib/aos/toplevel/os-release)" = 444 \
  || fail "immutable container identity mode is incorrect"
cmp production-metadata/usr/lib/aos/nix-registration "$PRODUCTION_REFERENCE_GRAPH/registration" \
  || fail "embedded production registration differs from the authoritative graph"
cmp production-metadata/usr/lib/aos-container/store-paths \
  "$PRODUCTION_REFERENCE_GRAPH/store-paths" \
  || fail "embedded production store inventory differs from the authoritative graph"
printf '%s\n' "${BAKED_ROOTS[@]}" > expected-production-package-roots
cp expected-production-package-roots expected-production-baked-roots
printf '%s\n' "$DEPLOYMENT_ARTIFACT" >> expected-production-baked-roots
cmp expected-production-baked-roots \
  production-metadata/usr/lib/aos-container/baked-roots \
  || fail "embedded baked roots differ from the selected packages and native deployment artifact"
test "$(readlink production-metadata/var/lib/profiles)" \
  = /nix/var/nix/gcroots/aos-profiles \
  || fail "APM profiles are not rooted inside Nix gcroots"
for ca_alias in \
  etc/ssl/certs/ca-certificates.crt \
  etc/ssl/certs/ca-bundle.crt \
  etc/pki/tls/certs/ca-bundle.crt; do
  test -L "production-metadata/$ca_alias" \
    || fail "missing production CA alias: $ca_alias"
done
test ! -e production-metadata/etc/hosts
test ! -e production-metadata/etc/hostname
test ! -e production-metadata/etc/resolv.conf
grep -Fx "AOS_STATE_VERSION=$SYSTEM_STATE_VERSION" \
  production-metadata/etc/os-release >/dev/null
if grep -q '^AOS_MODULE_ABI=' production-metadata/etc/os-release; then
  fail "production metadata retains the retired module ABI"
fi

test -L production-facade/usr/bin/apm \
  || fail "production facade omits apm"
test ! -e production-facade/usr/bin/aos
test ! -e production-facade/usr/bin/apr
for shell_file in etc/bashrc etc/profile etc/inputrc root/.bashrc root/.bash_profile; do
  test -f "production-metadata/$shell_file" \
    || fail "production metadata omits $shell_file"
done
test ! -e production-facade/usr/bin/.aos-unwrapped
test ! -e production-facade/usr/bin/.apm-unwrapped
test ! -e production-facade/usr/bin/.apr-unwrapped
jq -r '.packageRoots[]' "$PRODUCTION_FACADE/facade.json" > facade-baked-roots
cmp expected-production-package-roots facade-baked-roots \
  || fail "production facade uses different package roots"
jq -e '
    .expectedCollisions == []
    and .collisions == []
  ' "$PRODUCTION_FACADE/facade.json" >/dev/null \
  || fail "production facade collisions differ from reviewed policy"

jq -e \
  --arg version "$SYSTEM_VERSION" \
  --arg stateVersion "$SYSTEM_STATE_VERSION" '
    .config.Labels["org.opencontainers.image.version"] == $version
    and .config.Labels["dev.andyl.aos.state-version"] == $stateVersion
    and (.config.Labels | has("dev.andyl.aos.module-abi") | not)
    and (.config.Env | index("NIX_REMOTE=local") != null)
    and (.config.Env | index("PATH=/var/lib/profiles/per-user/root/current/bin:/var/lib/profiles/per-user/root/current/sbin:/usr/bin:/usr/sbin:/bin") != null)
    and (.config | has("Volumes") | not)
    and .config.Volumes == null
  ' "$PRODUCTION_IMAGE/config.json" >/dev/null \
  || fail "production OCI config omits release/runtime metadata"

for forbidden_root in "${FORBIDDEN_RUNTIME_ROOTS[@]}"; do
  if grep -Fx "$forbidden_root" "$PRODUCTION_REFERENCE_GRAPH/store-paths" >/dev/null; then
    fail "bootable-system artifact entered the container closure: $forbidden_root"
  fi
done

for self_contained in \
  "$PRODUCTION_METADATA" \
  "$PRODUCTION_FACADE" \
  "$PRODUCTION_IMAGE" \
  "$PRODUCTION_DOCKER_ARCHIVE" \
  "$PRODUCTION_INDEX"; do
  test -z "$(nix-store -q --references "$self_contained")" \
    || fail "published container output retains a Nix reference: $self_contained"
done

mkdir -p "$out"
printf '%s\n' PASS > "$out/result"
cp "$FACADE_LAYER/facade.json" "$out/facade.json"
