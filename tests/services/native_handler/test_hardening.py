"""Tests syscall hardening profiles, devices, resource groups, limits, and directory isolation."""

import fcntl
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import patch

try:
    from . import common
    from .common import (
        ConfigurationProcess,
        NativeHandlerTestCase,
        active_bus_manager,
        bootstrap_bus,
        configuration_handler,
        hardening_policy,
        invocation,
        scalar_path_service,
        service,
    )
except ImportError:
    import common
    from common import (
        ConfigurationProcess,
        NativeHandlerTestCase,
        active_bus_manager,
        bootstrap_bus,
        configuration_handler,
        hardening_policy,
        invocation,
        scalar_path_service,
        service,
    )


class HardeningAndResourcesTests(NativeHandlerTestCase):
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
    def test_resource_group_cannot_escape_owning_package(self):
        for group in ["aos-pkg-foreign-builds", "aos-pkg-example2", "aos-pkg-example2-builds", "system"]:
            with self.subTest(group=group), tempfile.TemporaryDirectory() as root:
                value = dict(service(), resources={"resource_group": group})
                request = invocation("serviceManagement", "realize", value)
                request["effect"]["identity"] = ["test", "example", "serviceManagement", "realize", "main"]
                instance = common.handler_module.Handler(request, "unused", root, Path(root) / "state")

                with self.assertRaisesRegex(ValueError, "owning package"):
                    instance.service("apply")

                self.assertFalse((Path(root) / "example.service").exists())
    def test_own_package_root_and_child_groups_reconcile_and_parse(self):
        for group in ["aos-pkg-example", "aos-pkg-example-builds"]:
            with self.subTest(group=group), tempfile.TemporaryDirectory() as root:
                value = dict(service(), resources={"resource_group": group})
                value["lifecycle"]["start"][0]["executable"] = {
                    "path": str(common.systemd_analyze), "arguments": ["--version"],
                }
                request = invocation("serviceManagement", "realize", value)
                request["effect"]["identity"] = ["test", "example", "serviceManagement", "realize", "main"]
                units = Path(root) / "units"
                instance = common.handler_module.Handler(request, "unused", units, Path(root) / "state")
                instance.manager = active_bus_manager([])

                result = instance.service("apply")
                unit = units / "example.service"
                vendor_units = common.systemd_analyze.parent.parent / "lib/systemd/system"
                environment = dict(os.environ, SYSTEMD_UNIT_PATH=f"{units}:{vendor_units}",
                                   SYSTEMD_LOG_COLOR="0", SYSTEMD_LOG_LEVEL="debug")
                verified = subprocess.run(
                    [str(common.systemd_analyze), "--man=no", "--generators=no", "verify", str(unit)],
                    env=environment, capture_output=True, text=True, check=False,
                )

                self.assertEqual(result["resource"], "example.service")
                self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
                self.assertIn("Slice: " + group + ".slice", verified.stdout)
    def test_typed_resource_group_reference_authorizes_its_producer_namespace(self):
        reference = {
            "_type": "aos-effect-output",
            "identity": ["test", "consumer", "serviceManagement", "resourceGroup", "root"],
            "output": "name", "schema": {"kind": "string"},
        }
        for group in ["aos-pkg-consumer", "aos-pkg-consumer-builds"]:
            with self.subTest(group=group), tempfile.TemporaryDirectory() as root:
                value = dict(service(), resources={"resource_group": group})
                value["lifecycle"]["start"][0]["executable"] = {
                    "path": str(common.systemd_analyze), "arguments": ["--version"],
                }
                request = invocation("serviceManagement", "realize", value)
                request["effect"] = {
                    "identity": ["test", "service-management", "serviceManagement", "realize", "main"],
                    "input": dict(value, resources={"resource_group": reference}),
                }
                units = Path(root) / "units"
                instance = common.handler_module.Handler(request, "unused", units, Path(root) / "state")
                instance.manager = active_bus_manager([])

                result = instance.service("apply")
                unit = units / "example.service"
                vendor_units = common.systemd_analyze.parent.parent / "lib/systemd/system"
                environment = dict(os.environ, SYSTEMD_UNIT_PATH=f"{units}:{vendor_units}",
                                   SYSTEMD_LOG_COLOR="0", SYSTEMD_LOG_LEVEL="debug")
                verified = subprocess.run(
                    [str(common.systemd_analyze), "--man=no", "--generators=no", "verify", str(unit)],
                    env=environment, capture_output=True, text=True, check=False,
                )

                self.assertEqual(result["resource"], "example.service")
                self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
                self.assertIn("Slice: " + group + ".slice", verified.stdout)
    def test_resource_group_reference_rejects_wrong_producer_or_resolved_name(self):
        reference = {
            "_type": "aos-effect-output",
            "identity": ["test", "consumer", "serviceManagement", "resourceGroup", "root"],
            "output": "name", "schema": {"kind": "string"},
        }
        invalid_references = [
            dict(reference, _type="other"), dict(reference, output="resource"),
            dict(reference, identity=["test", "consumer", "identity", "group", "root"]),
            dict(reference, identity=["test", "consumer", "serviceManagement", "realize", "root"]),
            dict(reference, identity="consumer/serviceManagement/resourceGroup/root"),
            dict(reference, identity=["consumer", "resourceGroup", "root"]),
            dict(reference, identity=["test", None, "serviceManagement", "resourceGroup", "root"]),
            dict(reference, identity=["test", "../consumer", "serviceManagement", "resourceGroup", "root"]),
            dict(reference, identity=["test", "consumer", "serviceManagement", "resourceGroup", ""]),
        ]
        cases = [(invalid, "aos-pkg-consumer") for invalid in invalid_references]
        cases += [(reference, group) for group in ["aos-pkg-other", "aos-pkg-consumer2", "aos-pkg-service-management"]]
        cases.append(("aos-pkg-consumer", "aos-pkg-consumer"))

        for raw_group, group in cases:
            with self.subTest(reference=raw_group, resolved_group=group), tempfile.TemporaryDirectory() as root:
                value = dict(service(), resources={"resource_group": group})
                request = invocation("serviceManagement", "realize", value)
                request["effect"] = {
                    "identity": ["test", "service-management", "serviceManagement", "realize", "main"],
                    "input": dict(value, resources={"resource_group": raw_group}),
                }
                instance = common.handler_module.Handler(request, "unused", root, Path(root) / "state")

                with self.assertRaises(ValueError):
                    instance.service("apply")

                self.assertFalse((Path(root) / "example.service").exists())
    def test_process_limits_and_privacy_reach_actual_pinned_manager(self):
        value = scalar_path_service()
        value.pop("terminal")
        value["lifecycle"]["environment_files"] = []
        value["lifecycle"]["start"][0]["executable"] = {
            "path": str(common.systemd_analyze), "arguments": ["--version"],
        }
        value["resources"] = {
            "open_files": {"kind": "range", "soft": 1024, "hard": 4096},
            "processes": {"kind": "range", "soft": 16, "hard": 64},
            "locked_memory_bytes": {"kind": "range", "soft": 4096, "hard": 8192},
        }
        policy = hardening_policy()
        policy["resource_control_access"] = "private"
        policy["process_filesystem_scope"] = "processes"
        value["policy"] = {"hardening": policy}

        privacy_cases = [
            ("same-user", "host", "ptraceable"),
            ("self", "host", "invisible"),
            ("all", "private", "invisible"),
        ]
        for visibility, isolation_visibility, parsed_visibility in privacy_cases:
            with self.subTest(visibility=visibility, isolation=isolation_visibility), tempfile.TemporaryDirectory() as root:
                policy["process_visibility"] = visibility
                value["isolation"]["process_visibility"] = isolation_visibility
                units = Path(root) / "units"
                common.handler_module.render_services({"example": value}, units)
                unit = units / "example.service"
                vendor_units = common.systemd_analyze.parent.parent / "lib/systemd/system"
                environment = dict(os.environ, SYSTEMD_UNIT_PATH=f"{units}:{vendor_units}",
                                   SYSTEMD_LOG_COLOR="0", SYSTEMD_LOG_LEVEL="debug")

                verified = subprocess.run(
                    [str(common.systemd_analyze), "--man=no", "--generators=no", "verify", str(unit)],
                    env=environment, capture_output=True, text=True, check=False,
                )

                self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
                for parsed in [
                    "LimitNOFILE: 4096", "LimitNOFILESoft: 1024",
                    "LimitNPROC: 64", "LimitNPROCSoft: 16",
                    "LimitMEMLOCK: 8192", "LimitMEMLOCKSoft: 4096",
                    "ProtectControlGroups: private", "ProcSubset: pid",
                    "ProtectProc: " + parsed_visibility,
                ]:
                    with self.subTest(parsed=parsed):
                        self.assertIn(parsed, verified.stdout)
                self.assertEqual(unit.read_text().count("ProtectProc="), 1)

                # The default full process filesystem remains visible unless
                # a policy explicitly narrows it to process directories.
                policy.pop("process_filesystem_scope", None)
                common.handler_module.render_services({"example": value}, units)
                unrestricted = subprocess.run(
                    [str(common.systemd_analyze), "--man=no", "--generators=no", "verify", str(unit)],
                    env=environment, capture_output=True, text=True, check=False,
                )

                self.assertEqual(unrestricted.returncode, 0, unrestricted.stdout + unrestricted.stderr)
                self.assertIn("ProcSubset: all", unrestricted.stdout)
                policy["process_filesystem_scope"] = "processes"
    def test_process_resource_ranges_reject_invalid_bounds(self):
        for field in ["open_files", "processes", "locked_memory_bytes"]:
            for soft, hard in [(2, 1), (-1, 10), (1, 9007199254740992), (True, 10), (1, False), (1.0, 10)]:
                with self.subTest(field=field, soft=soft, hard=hard):
                    value = dict(service(), resources={field: {
                        "kind": "range", "soft": soft, "hard": hard,
                    }})

                    with self.assertRaisesRegex(ValueError, "invalid process resource"):
                        common.handler_module.realize_service(value)
    def test_soft_and_hard_limits_cannot_be_applied_to_cgroup_resources(self):
        for field in ["tasks", "memory_high_bytes", "memory_max_bytes", "memory_swap_max_bytes"]:
            with self.subTest(field=field):
                value = dict(service(), resources={field: {
                    "kind": "range", "soft": 1, "hard": 10,
                }})

                with self.assertRaisesRegex(ValueError, "require a process resource"):
                    common.handler_module.realize_service(value)
    def test_service_owned_runtime_mode_reaches_actual_pinned_manager(self):
        value = service()
        value["lifecycle"]["start"][0]["executable"] = {
            "path": str(common.systemd_analyze), "arguments": ["--version"],
        }
        value["storage"] = {"mounts": [{
            "name": "runtime", "source": "/run/example", "access": "read-write",
            "ownership": "service-identity", "directory_mode": "0750",
        }]}

        with tempfile.TemporaryDirectory() as root:
            units = Path(root) / "units"
            common.handler_module.render_services({"example": value}, units)
            unit = units / "example.service"
            vendor_units = common.systemd_analyze.parent.parent / "lib/systemd/system"
            environment = dict(os.environ, SYSTEMD_UNIT_PATH=f"{units}:{vendor_units}",
                               SYSTEMD_LOG_COLOR="0", SYSTEMD_LOG_LEVEL="debug")

            verified = subprocess.run(
                [str(common.systemd_analyze), "--man=no", "--generators=no", "verify", str(unit)],
                env=environment, capture_output=True, text=True, check=False,
            )

            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
            self.assertIn("RuntimeDirectoryMode=0750\n", unit.read_text())
            self.assertIn("RuntimeDirectoryMode: 0750", verified.stdout)
    def test_service_owned_directory_modes_remain_unspecified_by_default(self):
        for directory_mode in [None, "absent"]:
            with self.subTest(directory_mode=directory_mode):
                mount = {
                    "name": "runtime", "source": "/run/example", "access": "read-write",
                    "ownership": "service-identity",
                }
                if directory_mode is None:
                    mount["directory_mode"] = None
                value = dict(service(), storage={"mounts": [mount]})

                unit = common.handler_module.realize_service(value)["units"]["example.service"]

                self.assertIn('RuntimeDirectory="example"', unit)
                self.assertNotIn("RuntimeDirectoryMode=", unit)
    def test_service_owned_directories_require_one_mode_per_kind(self):
        mounts = [{
            "name": name, "source": "/run/" + name, "access": "read-write",
            "ownership": "service-identity", "directory_mode": directory_mode,
        } for name, directory_mode in [("first", "0750"), ("second", "0700")]]
        value = dict(service(), storage={"mounts": mounts})

        with self.assertRaisesRegex(ValueError, "common mode for each kind"):
            common.handler_module.realize_service(value)

        mounts[1]["directory_mode"] = "0750"
        unit = common.handler_module.realize_service(value)["units"]["example.service"]

        self.assertEqual(unit.count("RuntimeDirectoryMode=0750\n"), 1)
        self.assertIn('RuntimeDirectory="first"', unit)
        self.assertIn('RuntimeDirectory="second"', unit)
    def test_provider_owned_mount_cannot_set_manager_directory_mode(self):
        value = dict(service(), storage={"mounts": [{
            "name": "state", "source": "/var/lib/example", "access": "read-write",
            "ownership": "provider", "directory_mode": "0750",
        }]})

        with self.assertRaisesRegex(ValueError, "requires service-identity ownership"):
            common.handler_module.realize_service(value)
    def test_storage_logs_mode_must_match_actual_logging_directories(self):
        value = dict(service(), storage={"mounts": [{
            "name": "log", "source": "/var/log/example", "access": "read-write",
            "ownership": "service-identity", "directory_mode": "0750",
        }]})
        value["logging"] = {
            "standard_output": "structured", "standard_error": "structured",
            "directories": ["other-log"], "directory_mode": "0700",
        }

        with self.assertRaisesRegex(ValueError, "common mode for each kind"):
            common.handler_module.realize_service(value)

        value["logging"]["directory_mode"] = "0750"
        unit = common.handler_module.realize_service(value)["units"]["example.service"]

        self.assertEqual(unit.count("LogsDirectoryMode=0750\n"), 1)
        self.assertIn('LogsDirectory="other-log"', unit)
        self.assertIn('LogsDirectory="example"', unit)

        value["logging"]["directories"] = []
        value["logging"]["directory_mode"] = "0700"
        unit = common.handler_module.realize_service(value)["units"]["example.service"]

        self.assertIn("LogsDirectoryMode=0750\n", unit)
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
