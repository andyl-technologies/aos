# Guest /init body for Guile AArch64 resource-limit and POSIX regressions.
# Embedded via builtins.readFile from tests/build/guile-resource-limits.nix
# after the AOS bash shebang and guest PATH export.

mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
export HOME=/root TMPDIR=/tmp LC_ALL=C
test "$(uname -m)" = aarch64
guile -c '(exit (if (defined? (quote setrlimit)) 0 1))'

for test in test-out-of-memory test-stack-overflow test-sigaction-fork; do
  if ! timeout --signal=KILL 300 bash "/tests/$test"; then
    echo "AOS_GUILE_RESOURCE_LIMIT_FAIL:$test"
    exec sleep infinity
  fi
  echo "AOS_GUILE_RESOURCE_LIMIT_PASS:$test"
done

cd /tmp
export TEST_SUITE_DIR=/source/test-suite
export GUILE_LOAD_PATH=/source/test-suite
for test in posix.test 00-repl-server.test; do
  log="/tmp/guile-$test.log"
  if ! timeout --signal=KILL 300 guile --debug --no-auto-compile -L /source/test-suite \
    -e main -s /source/test-suite/guile-test \
    --test-suite /source/test-suite/tests --log-file "$log" "$test"; then
    cat "$log"
    echo "AOS_GUILE_RESOURCE_LIMIT_FAIL:$test"
    exec sleep infinity
  fi
  cat "$log"
  echo "AOS_GUILE_RESOURCE_LIMIT_PASS:$test"
done

echo AOS_GUILE_RESOURCE_LIMITS_COMPLETE
exec sleep infinity
