"""Trusted overlay helper unit context fleet test."""

vm.wait_for_unit("multi-user.target", timeout=120)
vm.succeed("systemctl start aos-service-root-systemd-test.service")
vm.succeed(
    "test \"$(findmnt -n -o FSTYPE "
    "/run/aos/service-roots/systemd-test/workload.service/merged)\" = overlay"
)
vm.succeed(
    "grep -qx immutable "
    "/run/aos/service-roots/systemd-test/workload.service/merged/share/payload"
)
vm.succeed("test \"$(stat -c %a /run/aos/service-roots/systemd-test)\" = 711")
vm.succeed("test \"$(stat -c %a /run/aos/service-roots/systemd-test/workload.service)\" = 711")
vm.succeed("test \"$(stat -c %a /run/aos/service-roots/systemd-test/workload.service/merged)\" = 711")
vm.succeed("test \"$(stat -c %a /run/aos/service-roots/systemd-test/workload.service/upper)\" = 700")
vm.succeed("test \"$(stat -c %a /run/aos/service-roots/systemd-test/workload.service/work)\" = 700")
try:
    vm.succeed("systemctl start workload.service")
except Exception:
    print(vm.succeed(
        "systemctl status --no-pager --full workload.service || true; "
        "journalctl --no-pager -u workload.service -n 100 || true; "
        "namei -l /run/aos/service-roots/systemd-test/workload.service/merged || true; "
        "findmnt /run/aos/service-roots/systemd-test/workload.service/merged || true"
    ))
    raise
vm.succeed("systemctl is-active --quiet workload.service")
vm.succeed("grep -qx state /var/lib/private/aos-service-root-workload/state")
vm.succeed("grep -qx runtime /run/aos-service-root-workload/runtime")
vm.succeed("grep -qx log /var/log/private/aos-service-root-workload/log")
vm.succeed(f"grep -qx immutable {PAYLOAD}/share/payload")
vm.succeed("systemctl stop workload.service")
vm.succeed("systemctl stop aos-service-root-systemd-test.service")
vm.succeed("test ! -e /run/aos/service-roots/systemd-test")
vm.succeed(f"grep -qx immutable {PAYLOAD}/share/payload")
