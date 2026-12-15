"""Tests syscall hardening profiles, device nodes, managed directory isolation, MAC, and privilege bounds."""

from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

try:
    from . import common
    from .common import (
        NativeHandlerTestCase,
        hardening_policy,
        invocation,
        service,
    )
except ImportError:
    import common
    from common import (
        NativeHandlerTestCase,
        hardening_policy,
        invocation,
        service,
    )


class HardeningSandboxTests(NativeHandlerTestCase):
    def test_workload_profiles_preserve_master_syscall_filters(self):
        for profile, expected in [
            ("privileged", []),
            ("restricted", ["SystemCallFilter=@system-service"]),
            ("system-service", ["SystemCallFilter=@system-service"]),
        ]:
            with self.subTest(profile=profile):
                value = service()
                policy = hardening_policy(profile)
                policy["denied_operation_action"] = "return-permission-denied"
                value["policy"] = {"hardening": policy}

                rendered = common.handler_module.realize_service(value)["units"]["example.service"]

                filters = [line for line in rendered.splitlines() if line.startswith("SystemCallFilter=")]
                self.assertEqual(filters, expected)
                self.assertIn("SystemCallErrorNumber=EPERM", rendered)

    def test_explicit_syscall_exceptions_follow_profile_and_exclusions(self):
        value = service()
        policy = hardening_policy("system-service")
        policy["operation_deny"] = ["privileged", "mount"]
        policy["operation_allow"] = ["clock", "change-file-ownership"]
        value["policy"] = {"hardening": policy}

        rendered = common.handler_module.realize_service(value)["units"]["example.service"]

        filters = [line for line in rendered.splitlines() if line.startswith("SystemCallFilter=")]
        self.assertEqual(filters, [
            "SystemCallFilter=@system-service",
            "SystemCallFilter=~@privileged @mount",
            "SystemCallFilter=@clock @chown",
        ])
        self.assertNotIn("SystemCallErrorNumber=", rendered)

    def test_required_character_device_is_present(self):
        with tempfile.TemporaryDirectory() as root:
            instance = common.handler_module.Handler(
                invocation("device", "present", {"path": "/dev/null"}),
                "unused", root, Path(root) / "state",
            )

            self.assertEqual(instance.device("apply"), {"resource": "/dev/null"})
            self.assertEqual(instance.device("observe")["status"], "current")

    def test_required_block_device_is_present(self):
        with tempfile.TemporaryDirectory() as root:
            value = {"path": "/dev/fixture-block", "kind": "block"}
            instance = common.handler_module.Handler(
                invocation("device", "present", value),
                "unused", root, Path(root) / "state",
            )

            # Unit coverage does not create privileged device nodes on the host.
            block_stat = SimpleNamespace(st_mode=stat.S_IFBLK | 0o600)
            with patch.object(common.handler_module.os, "stat", return_value=block_stat):
                self.assertEqual(instance.device("apply"), {"resource": value["path"]})
                self.assertEqual(instance.device("observe")["status"], "current")

    def test_required_device_rejects_wrong_kind_and_regular_files(self):
        with tempfile.TemporaryDirectory() as root:
            ordinary = Path(root) / "ordinary"
            ordinary.write_text("not a device")
            wrong_nodes = [
                ("/dev/null", "block"),
                (str(ordinary), "character"),
                (str(ordinary), "block"),
            ]

            for path, kind in wrong_nodes:
                with self.subTest(path=path, kind=kind):
                    value = {"path": path, "kind": kind}
                    instance = common.handler_module.Handler(
                        invocation("device", "present", value),
                        "unused", root, Path(root) / "state",
                    )

                    with self.assertRaisesRegex(ValueError, "wrong kind"):
                        instance.device("apply")
                    self.assertEqual(instance.device("observe")["status"], "retry-safe")

    def test_required_device_rejects_absent_path(self):
        with tempfile.TemporaryDirectory() as root:
            for kind in ["character", "block"]:
                with self.subTest(kind=kind):
                    value = {"path": str(Path(root) / "missing"), "kind": kind}
                    instance = common.handler_module.Handler(
                        invocation("device", "present", value),
                        "unused", root, Path(root) / "state",
                    )

                    with self.assertRaisesRegex(ValueError, "absent"):
                        instance.device("apply")
                    self.assertEqual(instance.device("observe")["status"], "retry-safe")

    def test_managed_directories_remain_writable_in_service_namespace(self):
        purposes = {
            "runtime": ("RuntimeDirectory", "/run/"),
            "state": ("StateDirectory", "/var/lib/"),
            "cache": ("CacheDirectory", "/var/cache/"),
            "logs": ("LogsDirectory", "/var/log/"),
            "configuration": ("ConfigurationDirectory", "/etc/"),
        }
        for purpose, (directive, root) in purposes.items():
            with self.subTest(purpose=purpose):
                value = service()
                value["directories"] = {"managed": [{
                    "path": "example/state", "purpose": purpose, "mode": "0700",
                    "retention": "persistent", "owner": "state-owner", "group": "state-group",
                }]}
                value["isolation"] = {
                    "privilege": "privileged", "filesystem": "read-only-system",
                    "home_access": "inaccessible", "network": "host", "process_visibility": "host",
                    "termination_scope": "all-processes", "temporary_directory": "private",
                    "root_directory": "/srv/service-root",
                    "temporary_filesystems": [{"path": root.rstrip("/"), "read_only": True}],
                    "devices": [], "host_paths": [], "permit_core_dumps": False,
                }

                with patch.object(common.handler_module, "TRUE_EXECUTABLE", "/nix/store/coreutils/bin/true"):
                    rendered = common.handler_module.realize_service(value)
                directory_name = next(name for name in rendered["units"] if name != "example.service")
                directory = rendered["units"][directory_name]
                main = rendered["units"]["example.service"]

                self.assertIn(directive + '="example/state"', directory)
                self.assertIn(directive + "Mode=0700", directory)
                self.assertIn("User=state-owner", directory)
                self.assertIn("Group=state-group", directory)
                self.assertIn("Requires=" + directory_name, main)
                self.assertIn("After=" + directory_name, main)
                self.assertIn("ProtectSystem=strict", main)
                self.assertIn("RootDirectory=/srv/service-root\n", main)
                self.assertIn('TemporaryFileSystem="' + root.rstrip("/") + ':ro"', main)
                self.assertIn('BindPaths="' + root + 'example/state"', main)
                self.assertNotIn(directive + "=", main)

    def test_managed_public_keys_are_created_before_a_readonly_daemon_view(self):
        value = dict(service(), service="sshd")
        value["directories"] = {"managed": [{
            "path": "ssh/authorized_keys", "purpose": "configuration", "mode": "0755",
            "retention": "persistent", "owner": "root", "group": "root",
        }]}
        value["configuration"] = {"views": [{
            "name": "authorized-keys", "source": "/etc/ssh/authorized_keys", "optional": False,
        }]}

        with patch.object(common.handler_module, "TRUE_EXECUTABLE", "/nix/store/coreutils/bin/true"):
            rendered = common.handler_module.realize_service(value)
        main = rendered["units"]["sshd.service"]
        directory_name = next(name for name in rendered["units"] if name != "sshd.service")
        directory = rendered["units"][directory_name]

        self.assertIn('ConfigurationDirectory="ssh/authorized_keys"', directory)
        self.assertIn("ConfigurationDirectoryMode=0755", directory)
        self.assertIn("User=root", directory)
        self.assertIn("Group=root", directory)
        self.assertIn("Before=sshd.service", directory)
        self.assertIn("Requires=" + directory_name, main)
        self.assertIn("After=" + directory_name, main)
        self.assertIn('ReadOnlyPaths="/etc/ssh/authorized_keys"', main)
        self.assertNotIn("ReadOnlyPaths=", directory)
        self.assertNotIn("RuntimeDirectory=", directory)
        self.assertNotIn("BindsTo=", directory)

    def test_registry_state_directory_precedes_sandboxed_bootstrap_service(self):
        value = dict(service(), service="aos-registry-sync", activation_owner="image", auto_start=False)
        value["directories"] = {"managed": [{
            "path": "apm", "purpose": "state", "mode": "0755",
            "retention": "persistent", "owner": "root", "group": "root",
        }]}
        value["isolation"] = {
            "privilege": "privileged", "filesystem": "read-only-system",
            "home_access": "inaccessible", "network": "host", "process_visibility": "host",
            "termination_scope": "all-processes", "temporary_directory": "private",
            "devices": [], "host_paths": [{"source": "/var/lib/apm", "mode": "read-write"}],
            "permit_core_dumps": False,
        }

        with patch.object(common.handler_module, "TRUE_EXECUTABLE", "/nix/store/coreutils/bin/true"):
            rendered = common.handler_module.realize_service(value)
        directory_name = next(name for name in rendered["units"] if name != "aos-registry-sync.service")
        directory = rendered["units"][directory_name]
        registry = rendered["units"]["aos-registry-sync.service"]

        self.assertIn('StateDirectory="apm"', directory)
        self.assertIn("StateDirectoryMode=0755", directory)
        self.assertIn("User=root", directory)
        self.assertIn("Group=root", directory)
        self.assertIn("Before=aos-registry-sync.service", directory)
        self.assertIn("Requires=" + directory_name, registry)
        self.assertIn("After=" + directory_name, registry)
        self.assertIn('BindPaths="/var/lib/apm"', registry)

    def test_mac_enforcement_uses_an_actual_state_condition(self):
        common.handler_module.MAC_CONDITION_EXECUTABLE = "/nix/store/service/bin/aos-service-handler"
        value = service()
        value["conditions"] = {"all": [{"kind": "mandatory-access-control", "state": "enforcing", "negated": True}]}

        text = common.handler_module.realize_service(value)["units"]["example.service"]

        self.assertIn('ExecCondition="/nix/store/service/bin/aos-service-handler" "check-mac" "--negated"', text)
        self.assertNotIn("selinux-enforcing", text)

    def test_no_new_privileges_combines_policy_and_isolation_once(self):
        for policy, isolation, expected in [
            (False, "privileged", "yes"),
            (True, "unprivileged", "yes"),
            (True, "privileged", "no"),
            (None, "unprivileged", "yes"),
        ]:
            with self.subTest(policy=policy, isolation=isolation):
                value = {"isolation": {
                    "privilege": isolation, "network": "host", "temporary_directory": "shared",
                    "filesystem": "host", "home_access": "host", "process_visibility": "host",
                    "termination_scope": "all-processes", "permit_core_dumps": False,
                    "devices": [], "host_paths": [],
                }}
                if policy is not None:
                    value["policy"] = {"hardening": {"allow_privilege_escalation": policy}}
                unit = common.handler_module.Unit()
                with patch.object(common.handler_module, "hardening"):
                    common.handler_module.process_features(unit, value)

                directives = [line for line in unit.sections["Service"] if line.startswith("NoNewPrivileges=")]
                self.assertEqual(directives, ["NoNewPrivileges=" + expected])
