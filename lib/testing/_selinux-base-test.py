"""SELinux base policy VM smoke check script for lib/testing/selinux-base.nix."""

import textwrap


def assert_refpolicy_loaded():
    vm.wait_until_succeeds(
        "test -d /sys/fs/selinux "
        "&& test -f /sys/fs/selinux/enforce "
        "&& test \"$(cat /sys/fs/selinux/enforce)\" = 1 "
        "&& test -f /etc/selinux/refpolicy/policy/policy.* "
        "&& test -x /usr/libexec/selinux/hll/pp "
        "&& semodule -s refpolicy -l | grep -E '^base\\b'",
        timeout=360,
    )


def allow_test_agent_systemd_control():
    vm.succeed(textwrap.dedent("""\
    cat > /tmp/aos_selinux_test_agent_systemd.te <<'EOF'
    module aos_selinux_test_agent_systemd 1.0;

    require {
      type kernel_t;
      type unlabeled_t;
      class service { reload start status stop };
    }

    allow kernel_t unlabeled_t:service { reload start status stop };
    EOF
    checkmodule -M -m -o /tmp/aos_selinux_test_agent_systemd.mod /tmp/aos_selinux_test_agent_systemd.te
    semodule_package -o /tmp/aos_selinux_test_agent_systemd.pp -m /tmp/aos_selinux_test_agent_systemd.mod
    semodule -s refpolicy -i /tmp/aos_selinux_test_agent_systemd.pp
    semodule -s refpolicy -l | grep -E '^aos_selinux_test_agent_systemd\\b'
    """), timeout=120)


assert_refpolicy_loaded()
allow_test_agent_systemd_control()

vm.reboot()
assert_refpolicy_loaded()
allow_test_agent_systemd_control()

vm.succeed("""
cat > /tmp/aos_selinux_smoke.te <<'EOF'
module aos_selinux_smoke 1.0;

require {
  role system_r;
}

type aos_selinux_smoke_t;
role system_r types aos_selinux_smoke_t;
EOF
checkmodule -M -m -o /tmp/aos_selinux_smoke.mod /tmp/aos_selinux_smoke.te
semodule_package -o /tmp/aos_selinux_smoke.pp -m /tmp/aos_selinux_smoke.mod
semodule -s refpolicy -i /tmp/aos_selinux_smoke.pp
semodule -s refpolicy -l | grep -E '^aos_selinux_smoke\\b'
""", timeout=120)

vm.succeed(f"""
set -eu
unit=selinux-native.service
deny=selinux-native-deny.service

test -f {GENERATED_POLICY}/{GENERATED_MODULE}.te
test -s {GENERATED_POLICY}/{GENERATED_MODULE}.mod
test -s {GENERATED_POLICY}/{GENERATED_MODULE}.pp
semodule -s refpolicy -i {GENERATED_POLICY}/{GENERATED_MODULE}.pp
semodule -s refpolicy -l | grep -E '^{GENERATED_MODULE}\\b'

systemctl cat $unit | grep -F 'SELinuxContext=system_u:system_r:{GENERATED_TYPE}'
systemctl cat $deny | grep -F 'SELinuxContext=system_u:system_r:{GENERATED_TYPE}'
systemctl cat $unit | grep -F '{COREUTILS}/bin/sleep 300'
systemctl cat $deny | grep -F '{COREUTILS}/bin/touch /tmp/aos-selinux-denied'

systemctl reset-failed $unit $deny || true
systemctl restart $unit || {{
  systemctl status --no-pager $unit || true
  journalctl -b --no-pager -u $unit || true
  journalctl -k -b --no-pager | grep -Ei 'avc|selinux' || true
  exit 1
}}
pid=$(systemctl show --property=MainPID --value $unit)
if [ -z "$pid" ] || [ "$pid" = 0 ]; then
  systemctl status --no-pager $unit || true
  echo "native SELinux service did not report a running MainPID" >&2
  exit 1
fi
context=$(cat "/proc/$pid/attr/current")
case "$context" in
  system_u:system_r:{GENERATED_TYPE}|system_u:system_r:{GENERATED_TYPE}:s0)
    ;;
  *)
    systemctl status --no-pager $unit || true
    echo "native SELinux service ran with unexpected context: $context" >&2
    exit 1
    ;;
esac
systemctl stop $unit

rm -f /tmp/aos-selinux-denied
if systemctl start $deny; then
  echo "native SELinux service unexpectedly wrote /tmp/aos-selinux-denied" >&2
  exit 1
fi
test ! -e /tmp/aos-selinux-denied
""", timeout=120)
