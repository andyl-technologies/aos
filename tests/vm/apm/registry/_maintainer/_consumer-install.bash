# Phase 3 of the APR maintainer VM workflow: fresh consumer sync, real NAR
# download and install, execution, and file listing verification.
# Embedded by tests/vm/apm/registry/maintainer.nix after _dirty-and-release.bash.

# Consumer uses a fresh HOME and the published git origin.
export HOME=/tmp/consumer
export USER=maintconsumer
mkdir -p "$HOME"
$APM registry add --no-verify file:///tmp/maint-origin.git --name maint-reg --tag 1.0.0
$APM search maint-runner --registry maint-reg > /tmp/consumer-search.out 2>&1
assert_file_contains /tmp/consumer-search.out "maint-runner" \
  "consumer registry exposes runner package"
assert_file_contains "$HOME/.local/share/apm/registries/maint-reg/registry.toml" \
  "http://127.0.0.1:18082" "consumer synced cache endpoint"

# Force a real download by removing the target package from the VM store.
mount -o remount,rw / || true
nix-store --delete --ignore-liveness "$RUNNER_STORE" > /tmp/delete-runner.out 2>&1 || {
  cat /tmp/delete-runner.out
  fail "deleted runner store path before install"
}
nix-store --delete --ignore-liveness "$RUNNER_DEP_STORE" > /tmp/delete-runner-dep.out 2>&1 || {
  cat /tmp/delete-runner-dep.out
  fail "deleted runner dependency store path before install"
}
if nix-store --check-validity "$RUNNER_STORE" >/tmp/runner-valid.out 2>&1; then
  cat /tmp/runner-valid.out
  fail "runner store path should be missing before install"
else
  pass "runner store path missing before install"
fi
if nix-store --check-validity "$RUNNER_DEP_STORE" >/tmp/runner-dep-valid.out 2>&1; then
  cat /tmp/runner-dep-valid.out
  fail "runner dependency store path should be missing before install"
else
  pass "runner dependency store path missing before install"
fi

$APM install maint-runner --registry maint-reg --yes > /tmp/install-runner.out 2>&1 || {
  cat /tmp/install-runner.out
  fail "apm install downloads and imports runner"
}
cat /tmp/install-runner.out
assert_file_contains /tmp/install-runner.out "Downloading 2 NAR" \
  "apm install downloaded runner closure"
assert_file_contains /tmp/install-runner.out "Installed 1 package" \
  "apm install completed profile update"
if find "$HOME/.cache/apm" -name '*.nar.zst' | grep -q .; then
  pass "downloaded NAR retained in user cache"
else
  fail "downloaded NAR retained in user cache"
fi
nix-store --check-validity "$RUNNER_STORE" >/tmp/runner-valid-after.out 2>&1
nix-store --check-validity "$RUNNER_DEP_STORE" >/tmp/runner-dep-valid-after.out 2>&1

PROFILE_RUNNER="/var/lib/profiles/per-user/$USER/current/bin/maint-runner"
if [ -x "$PROFILE_RUNNER" ]; then
  pass "installed profile exposes runner executable"
else
  fail "installed profile exposes runner executable"
fi
"$PROFILE_RUNNER" > /tmp/profile-runner.out
assert_file_contains /tmp/profile-runner.out \
  "^maint-runner 1.0.0 via maint-runner-dep 1.0.0$" \
  "installed runner executes from profile through dependency"
$APM files maint-runner > /tmp/maint-runner-files.out 2>&1 || {
  cat /tmp/maint-runner-files.out
  fail "apm files lists installed maintainer package"
}
cat /tmp/maint-runner-files.out
assert_file_contains /tmp/maint-runner-files.out "bin/maint-runner" \
  "apm files lists installed executable"
assert_file_contains /tmp/maint-runner-files.out "bin/maint-runner-link" \
  "apm files lists file symlink without resolving it"
assert_file_contains /tmp/maint-runner-files.out "share/maint-runner/payload.bin" \
  "apm files lists large payload"
assert_file_contains /tmp/maint-runner-files.out "share/maint-runner/current" \
  "apm files lists directory symlink without recursing"
assert_file_not_contains /tmp/maint-runner-files.out "current/current" \
  "apm files does not recurse through directory symlink loop"
$APM list > /tmp/apm-list.out 2>&1
assert_file_contains /tmp/apm-list.out "maint-runner" \
  "apm list shows installed maintainer package"

kill "$CACHE_PID" 2>/dev/null || true
wait "$CACHE_PID" 2>/dev/null || true
check_fail
