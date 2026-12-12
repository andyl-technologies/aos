# Immutable system transition option contract VM test.
# Embedded by tests/vm/apm/kernel.nix after exporting APM.

set -eu

must_fail_with() {
  expected=$1
  shift
  output=/tmp/transition-output
  if "$@" >"$output" 2>&1; then
    echo "FAIL: command unexpectedly succeeded: $*" >&2
    cat "$output" >&2
    exit 1
  fi
  if ! grep -Fq -- "$expected" "$output"; then
    echo "FAIL: command did not report expected contract: $*" >&2
    echo "expected: $expected" >&2
    cat "$output" >&2
    exit 1
  fi
}

# The supported image transition controls remain discoverable.
"$APM" image install --help > /tmp/install-help
grep -Fq -- "--reboot" /tmp/install-help
grep -Fq -- "--drain" /tmp/install-help

# Retained legacy spellings are accepted only to produce a precise
# migration error; they are not advertised as production features.
if grep -Fq -- "--kexec" /tmp/install-help; then
  echo "FAIL: --kexec must not be advertised" >&2
  exit 1
fi
if grep -Fq -- "--live" /tmp/install-help; then
  echo "FAIL: --live must not be advertised" >&2
  exit 1
fi

must_fail_with \
  "--kexec is not supported for immutable A/B image transitions" \
  "$APM" image install server --kexec
must_fail_with \
  "--live is not supported for immutable A/B image transitions" \
  "$APM" image install server --live
must_fail_with \
  "--drain requires --reboot" \
  "$APM" image install server --drain
must_fail_with \
  "unexpected argument '--reboot'" \
  "$APM" install server --reboot
must_fail_with \
  "unexpected argument '--reboot'" \
  "$APM" image download server --format raw --reboot

must_fail_with \
  "--kexec is not supported for immutable A/B image transitions" \
  "$APM" image upgrade --kexec
must_fail_with \
  "--live is not supported for immutable A/B image transitions" \
  "$APM" image upgrade --live
must_fail_with \
  "--drain requires --reboot" \
  "$APM" image upgrade --drain
must_fail_with \
  "unexpected argument '--reboot'" \
  "$APM" upgrade --reboot

# Configuration rollback never changes the booted image. Transition
# controls belong only to the explicit image rollback axis.
must_fail_with \
  "unexpected argument '--reboot'" \
  "$APM" config rollback --reboot
must_fail_with \
  "unexpected argument '--reboot'" \
  "$APM" rollback --reboot
must_fail_with \
  "--kexec is not supported for immutable A/B image transitions" \
  "$APM" image rollback --kexec
must_fail_with \
  "--live is not supported for immutable A/B image transitions" \
  "$APM" image rollback --live
must_fail_with \
  "--drain requires --reboot" \
  "$APM" image rollback --drain
must_fail_with \
  "unexpected argument '--reboot'" \
  "$APM" image list --reboot

# Package scope flags cannot select image or declarative workflows.
must_fail_with \
  "unexpected argument '--reboot'" \
  "$APM" install server --system --reboot
must_fail_with \
  "unexpected argument '--reboot'" \
  "$APM" upgrade --system --reboot
must_fail_with \
  "unexpected argument '--reboot'" \
  "$APM" rollback --system --reboot
must_fail_with \
  "unexpected argument '--image'" \
  "$APM" install server --system --image raw
must_fail_with \
  "unexpected argument '--image'" \
  "$APM" rollback --system --image
must_fail_with \
  "unexpected argument '--from'" \
  "$APM" install --system --from /tmp/desired.toml
must_fail_with \
  "unexpected argument '--system'" \
  "$APM" image install server --system

# Clap itself owns mutual exclusion between transition strategies.
must_fail_with \
  "cannot be used with" \
  "$APM" image install server --kexec --reboot

echo "system transition option contracts passed"
