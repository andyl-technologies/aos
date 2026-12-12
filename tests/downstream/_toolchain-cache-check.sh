# Toolchain cache check test extracted from tests/downstream/toolchain-cache-check.nix.
# Embedded via builtins.readFile after TOOLCHAIN_CACHE_CHECK is exported.

export STUB_LOG="$TMPDIR/nix-arguments"

run() {
  : > "$STUB_LOG"
  STUB_SCENARIO=$1
  shift
  export STUB_SCENARIO
  status=0
  "$TOOLCHAIN_CACHE_CHECK" "$@" > "$TMPDIR/stdout" 2> "$TMPDIR/stderr" || status=$?
}

fail() {
  echo "toolchain-cache-check test: $*" >&2
  cat "$TMPDIR/stdout" "$TMPDIR/stderr" >&2
  exit 1
}

run substitutable
[ "$status" -eq 0 ] || fail "substitutable set exited $status"
grep -q -- '--dry-run' "$STUB_LOG" || fail "default mode did not dry-run"
grep -q 'fake-x86_64-linux-cc.drv^\*' "$STUB_LOG" || fail "x86_64-linux set not requested"
grep -q 'fake-aarch64-linux-cc.drv^\*' "$STUB_LOG" || fail "aarch64-linux set not requested"

run builds
[ "$status" -eq 1 ] || fail "local builds exited $status, expected 1"
grep -q '2 derivations would be built locally' "$TMPDIR/stderr" || fail "build count missing"
grep -q '22222222222222222222222222222222-go.drv' "$TMPDIR/stderr" || fail "built path missing"
if grep -q '44444444444444444444444444444444-glibc' "$TMPDIR/stderr"; then
  fail "a fetched path was reported as a local build"
fi

run unknown
[ "$status" -eq 2 ] || fail "unrealizable paths exited $status, expected 2"
grep -q '55555555555555555555555555555555-cc.drv' "$TMPDIR/stderr" || fail "unrealizable path missing"

run fails
[ "$status" -eq 2 ] || fail "failing nix exited $status, expected 2"

run substitutable --system aarch64-linux
[ "$status" -eq 0 ] || fail "system selection exited $status"
if grep -q 'fake-x86_64-linux' "$STUB_LOG"; then
  fail "an unselected system was requested"
fi

run substitutable --system riscv64-linux
[ "$status" -eq 2 ] || fail "unknown system exited $status, expected 2"

run substitutable --store /clean-store
[ "$status" -eq 0 ] || fail "separate store exited $status"
grep -q '^--extra-experimental-features nix-command copy --no-check-sigs --to /clean-store /nix/store/.*fake-x86_64-linux-cc.drv' "$STUB_LOG" ||
  fail "derivations were not copied into the separate store"
grep -q -- 'build --no-link --store /clean-store' "$STUB_LOG" || fail "the build did not use the separate store"

run substitutable --realise -- --option substituters https://cache.invalid/
[ "$status" -eq 0 ] || fail "realization exited $status"
grep -q -- '--max-jobs 0' "$STUB_LOG" || fail "realization allowed local builds"
grep -q -- '--option substituters https://cache.invalid/' "$STUB_LOG" || fail "nix arguments were not forwarded"
if grep -q -- '--dry-run' "$STUB_LOG"; then
  fail "realization ran a dry run"
fi

mkdir -p "$out"
echo PASS > "$out/result"
