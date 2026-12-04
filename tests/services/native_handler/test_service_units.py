"""Tests systemd unit rendering, scalar escaping, socket activation, and service identity."""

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


class ServiceUnitRenderingTests(NativeHandlerTestCase):
    def test_command_arguments_remain_literal(self):
        rendered = common.handler_module.realize_service(service())["units"]["example.service"]
        self.assertIn('"a b" "$$USER" "%%i"', rendered)
        self.assertIn("Restart=on-failure", rendered)
    def test_temporary_parent_mask_preserves_explicit_child_bind(self):
        value = service()
        value["isolation"] = {
            "privilege": "unprivileged", "network": "host", "temporary_directory": "shared",
            "filesystem": "read-only-system", "home_access": "inaccessible",
            "process_visibility": "host", "termination_scope": "all-processes",
            "permit_core_dumps": False, "devices": [],
            "host_paths": [{"source": "/var/lib/coordinator/fitness", "mode": "read-write"}],
            "temporary_filesystems": [{"path": "/var/lib/coordinator", "read_only": True}],
        }
        rendered = common.handler_module.realize_service(value)["units"]["example.service"]
        self.assertIn('TemporaryFileSystem="/var/lib/coordinator:ro"', rendered)
        self.assertIn('BindPaths="/var/lib/coordinator/fitness"', rendered)
    def test_daemon_scheduling_and_socket_directory_are_rendered(self):
        value = service()
        value["resources"] = {"resource_group": "aos-pkg-example-builds"}
        value["scheduling"] = {"cpu_policy": "batch", "nice": 0, "io_class": "best-effort", "io_priority": 5}
        value["socket_activation"] = {"sockets": [{
            "name": "daemon", "enabled": True, "endpoints": [],
            "mode": "0666", "directory_mode": "0755", "prerequisites": ["policy"], "remove_on_stop": True,
        }]}
        units = common.handler_module.realize_service(value)["units"]
        self.assertIn("Slice=aos-pkg-example-builds.slice", units["example.service"])
        self.assertIn("CPUSchedulingPolicy=batch", units["example.service"])
        socket = next(text for name, text in units.items() if name.endswith(".socket"))
        self.assertIn("DirectoryMode=0755", socket)
        self.assertIn("Requires=policy.service", socket)
    def test_socket_activation_and_install_links_are_rendered(self):
        value = service()
        value["socket_activation"] = {"sockets": [{"name": "bus", "manager_name": "dbus", "enabled": True, "endpoints": [{"kind": "unix", "path": "/run/dbus/system_bus_socket"}], "mode": "0666", "remove_on_stop": False}]}
        realized = common.handler_module.realize_service(value)
        self.assertIn('ListenStream=/run/dbus/system_bus_socket', realized["units"]["dbus.socket"])
        self.assertEqual(realized["links"]["sockets.target.wants/dbus.socket"], "../dbus.socket")
    def test_rendered_socket_units_pass_pinned_manager_parser(self):
        value = bootstrap_bus()
        value["lifecycle"]["start"] = [{
            "executable": {"path": str(common.systemd_analyze), "arguments": ["--version"]},
            "ignore_failure": False,
        }]
        value["directories"] = {"managed": [{
            "path": "dbus", "purpose": purpose, "mode": "0755", "retention": "persistent",
        } for purpose in ("runtime", "state")]}
        value["socket_activation"]["sockets"][0]["endpoints"] += [
            {"kind": "unix", "path": "/run/aos-test/socket %literal"},
            {"kind": "network", "address": "127.0.0.1", "port": 45000, "transport": "tcp"},
            {"kind": "network", "address": "::1", "port": 45001, "transport": "udp"},
        ]

        with tempfile.TemporaryDirectory() as root:
            units = Path(root) / "units"
            with patch.object(common.handler_module, "TRUE_EXECUTABLE", str(common.systemd_analyze)):
                common.handler_module.render_services({"dbus": value}, units)
            vendor_units = common.systemd_analyze.parent.parent / "lib/systemd/system"
            environment = dict(os.environ, SYSTEMD_UNIT_PATH=f"{units}:{vendor_units}",
                               SYSTEMD_LOG_COLOR="0", SYSTEMD_LOG_LEVEL="warning")
            unit_paths = sorted(str(path) for path in units.iterdir() if path.suffix in {".service", ".socket"})

            verified = subprocess.run(
                [str(common.systemd_analyze), "--man=no", "--generators=no", "verify", *unit_paths],
                env=environment, capture_output=True, text=True, check=False,
            )

            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
            self.assertNotIn("Failed to parse", verified.stderr)
            socket = (units / "dbus.socket").read_text()
            self.assertIn("ListenStream=/run/dbus/system_bus_socket\n", socket)
            self.assertIn("ListenStream=/run/aos-test/socket %%literal\n", socket)
            self.assertIn("ListenStream=127.0.0.1:45000\n", socket)
            self.assertIn("ListenDatagram=[::1]:45001\n", socket)

            # Reproduce the old Exec-style quoting so this gate must catch it.
            quoted_lines = []
            for line in socket.splitlines():
                if line.startswith(("ListenStream=", "ListenDatagram=")):
                    key, address = line.split("=", 1)
                    line = f'{key}="{address}"'
                quoted_lines.append(line)
            (units / "dbus.socket").write_text("\n".join(quoted_lines) + "\n")

            rejected = subprocess.run(
                [str(common.systemd_analyze), "--man=no", "--generators=no", "verify", *unit_paths],
                env=environment, capture_output=True, text=True, check=False,
            )

            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("Failed to parse address value", rejected.stderr)
    def test_scalar_paths_preserve_actual_pinned_manager_paths(self):
        value = scalar_path_service()
        value["lifecycle"]["start"][0]["executable"] = {
            "path": str(common.systemd_analyze), "arguments": ["--version"],
        }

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
            self.assertNotIn("path is not absolute", verified.stderr)
            for parsed in [
                "EnvironmentFile: /etc/aos/runtime %literal.env",
                "EnvironmentFile: -/etc/aos/optional %literal.env",
                "RootDirectory: /", "WorkingDirectory: /", "TTYPath: /dev/tty %literal",
                "PIDFile: /run/aos %literal.pid",
            ]:
                with self.subTest(parsed=parsed):
                    self.assertIn(parsed, verified.stdout)
            text = unit.read_text()
            self.assertIn("EnvironmentFile=/etc/aos/runtime %%literal.env\n", text)
            self.assertIn("EnvironmentFile=-/etc/aos/optional %%literal.env\n", text)

            # EnvironmentFile is silently ignored, and PIDFile is silently
            # prefixed with /run, when Exec-style quotes reach these parsers.
            quoted = text.replace(
                "EnvironmentFile=/etc/aos/runtime %%literal.env",
                'EnvironmentFile="/etc/aos/runtime %%literal.env"',
            ).replace("PIDFile=/run/aos %%literal.pid", 'PIDFile="/run/aos %%literal.pid"')
            unit.write_text(quoted)
            rejected_paths = subprocess.run(
                [str(common.systemd_analyze), "--man=no", "--generators=no", "verify", str(unit)],
                env=environment, capture_output=True, text=True, check=False,
            )

            self.assertIn("EnvironmentFile= path is not absolute, ignoring", rejected_paths.stderr)
            self.assertIn('PIDFile: /run/"/run/aos %literal.pid"', rejected_paths.stdout)
    def test_scalar_descriptions_conditions_and_credential_tuples_use_pinned_grammar(self):
        value = bootstrap_bus()
        value["lifecycle"]["description"] = "Bus words %literal"
        value["lifecycle"]["start"][0]["executable"] = {
            "path": str(common.systemd_analyze), "arguments": ["--version"],
        }
        value["conditions"] = {"all": [
            {"kind": "kernel-argument", "argument": "aos-test=%literal", "negated": False},
            {"kind": "kernel-argument", "argument": "aos-test=a value %literal", "negated": True},
        ]}
        value["directories"] = {"managed": [{
            "path": "dbus", "purpose": "state", "mode": "0755", "retention": "persistent",
        }]}
        value["credentials"] = {"views": [
            {"name": "plain", "reference": "/run/plain %literal", "encrypted": False},
            {"name": "encrypted", "reference": "/run/encrypted %literal", "encrypted": True},
        ]}

        with tempfile.TemporaryDirectory() as root:
            units = Path(root) / "units"
            with patch.object(common.handler_module, "TRUE_EXECUTABLE", str(common.systemd_analyze)):
                common.handler_module.render_services({"dbus": value}, units)
            vendor_units = common.systemd_analyze.parent.parent / "lib/systemd/system"
            environment = dict(os.environ, SYSTEMD_UNIT_PATH=f"{units}:{vendor_units}",
                               SYSTEMD_LOG_COLOR="0", SYSTEMD_LOG_LEVEL="debug")
            unit_paths = sorted(str(path) for path in units.iterdir() if path.suffix in {".service", ".socket"})

            verified = subprocess.run(
                [str(common.systemd_analyze), "--man=no", "--generators=no", "verify", *unit_paths],
                env=environment, capture_output=True, text=True, check=False,
            )

            self.assertEqual(verified.returncode, 0, verified.stdout + verified.stderr)
            for parsed in [
                "Description: Bus words %literal\n",
                "Description: Bus words %literal (system-bus)\n",
                "Description: Managed state directory dbus\n",
                "ConditionKernelCommandLine: aos-test=%literal untested",
                "ConditionKernelCommandLine: !aos-test=a value %literal untested",
            ]:
                with self.subTest(parsed=parsed):
                    self.assertIn(parsed, verified.stdout)
            main = units / "dbus.service"
            text = main.read_text()
            # The credential parser splits ':' without unquoting either field;
            # its debug dump does not expose credentials, so check exact tuples.
            self.assertIn("LoadCredential=plain:/run/plain %%literal\n", text)
            self.assertIn("LoadCredentialEncrypted=encrypted:/run/encrypted %%literal\n", text)

            quoted_lines = []
            for line in text.splitlines():
                if line.startswith(("Description=", "ConditionKernelCommandLine=")):
                    key, scalar = line.split("=", 1)
                    prefix = "!" if scalar.startswith("!") else ""
                    line = f'{key}={prefix}"{scalar[len(prefix):]}"'
                quoted_lines.append(line)
            main.write_text("\n".join(quoted_lines) + "\n")
            old_rendering = subprocess.run(
                [str(common.systemd_analyze), "--man=no", "--generators=no", "verify", *unit_paths],
                env=environment, capture_output=True, text=True, check=False,
            )

            self.assertIn('Description: "Bus words %literal"', old_rendering.stdout)
            self.assertIn('ConditionKernelCommandLine: "aos-test=%literal" untested', old_rendering.stdout)
            self.assertIn('ConditionKernelCommandLine: !"aos-test=a value %literal" untested', old_rendering.stdout)
    def test_scalar_text_rejects_injection_and_kernel_condition_control_prefixes(self):
        for invalid in ["text\nInjected=yes", "text\rInjected=yes", "text\0", " text", "text ", "text\\"]:
            with self.subTest(description=invalid):
                value = service()
                value["lifecycle"]["description"] = invalid

                with self.assertRaises(ValueError):
                    common.handler_module.realize_service(value)

        for invalid in ["!flag", "|flag", "arg\nInjected=yes", "arg\rInjected=yes", "arg\\"]:
            for negated in [False, True]:
                with self.subTest(argument=invalid, negated=negated):
                    value = service()
                    value["conditions"] = {"all": [{
                        "kind": "kernel-argument", "argument": invalid, "negated": negated,
                    }]}

                    with self.assertRaises(ValueError):
                        common.handler_module.realize_service(value)
    def test_credential_identifiers_and_scalar_sources_are_validated(self):
        for invalid in ["name:other", "name\\other", "name other", '"name', "", ".", "..", "a" * 129]:
            with self.subTest(name=invalid):
                value = service()
                value["credentials"] = {"views": [{
                    "name": invalid, "reference": "/run/credential", "encrypted": False,
                }]}

                with self.assertRaises(ValueError):
                    common.handler_module.realize_service(value)

        for invalid in ["relative/path", "/run/credential\nInjected=yes", "/run/credential\r", "/run/credential\\"]:
            with self.subTest(reference=invalid):
                value = service()
                value["credentials"] = {"views": [{
                    "name": "token", "reference": invalid, "encrypted": True,
                }]}

                with self.assertRaises(ValueError):
                    common.handler_module.realize_service(value)
    def test_scalar_paths_reject_control_characters_and_unrepresentable_paths(self):
        fields = [
            ("lifecycle", "environment_files", 0, "source"),
            ("isolation", "root_directory"), ("terminal", "device"),
            ("lifecycle", "working_directory"), ("termination", "process_id_file"),
        ]
        for field in fields:
            for invalid in [
                "/tmp/path\nInjected=yes", "/tmp/path\rInjected=yes", "/tmp/path\0",
                "/tmp/path\\", "/tmp/path ", " /tmp/path", "relative/path",
            ]:
                with self.subTest(field=field, path=invalid):
                    value = scalar_path_service()
                    container = value
                    for key in field[:-1]:
                        container = container[key]
                    container[field[-1]] = invalid

                    with self.assertRaises(ValueError):
                        common.handler_module.realize_service(value)
    def test_socket_addresses_reject_scalar_injection_and_unrepresentable_suffixes(self):
        for invalid in (
            "/run/test\n[Service]", "/run/test\rInjected=yes", "/run/test\0socket",
            "/run/test\\", "/run/test ",
        ):
            with self.subTest(path=invalid):
                value = bootstrap_bus()
                value["socket_activation"]["sockets"][0]["endpoints"][0]["path"] = invalid

                with self.assertRaises(ValueError):
                    common.handler_module.realize_service(value)

        for invalid in ("127.0.0.1\n[Service]", "::1\rInjected=yes", "127.0.0.1\0"):
            with self.subTest(address=invalid):
                value = bootstrap_bus()
                value["socket_activation"]["sockets"][0]["endpoints"] = [{
                    "kind": "network", "address": invalid, "port": 45000, "transport": "tcp",
                }]

                with self.assertRaises(ValueError):
                    common.handler_module.realize_service(value)
    def test_directory_units_keep_independent_owners_and_modes(self):
        common.handler_module.TRUE_EXECUTABLE = "/nix/store/example-coreutils/bin/true"
        value = service()
        value["directories"] = {"managed": [{"path": "example/state", "purpose": "state", "mode": "0750", "retention": "persistent", "owner": "state-owner", "group": "state-group"}]}
        units = common.handler_module.realize_service(value)["units"]
        directory = next(text for name, text in units.items() if name != "example.service")
        self.assertIn("User=state-owner", directory)
        self.assertIn("Group=state-group", directory)
        self.assertIn("StateDirectoryMode=0750", directory)
        self.assertIn('StateDirectory="example/state"', directory)
    def test_unnamed_services_use_distinct_domain_instance_keys(self):
        first = dict(service(), service="", instance="first.main")
        second = dict(service(), service="", instance="second.main")
        self.assertNotEqual(common.handler_module.service_identity(first), common.handler_module.service_identity(second))
    def test_path_conditions_use_scalar_paths_and_literal_specifiers(self):
        value = service()
        value["conditions"] = {"all": [
            {"kind": "path", "predicate": "exists", "path": "/tmp/a path%literal", "negated": True},
            {"kind": "path", "predicate": "is-mount-point", "path": "/run/etc", "negated": False},
        ]}

        text = common.handler_module.realize_service(value)["units"]["example.service"]

        self.assertIn("ConditionPathExists=!/tmp/a path%%literal\n", text)
        self.assertIn("ConditionPathIsMountPoint=/run/etc\n", text)
        self.assertIn('"a b" "$$USER" "%%i"', text)

        value["conditions"]["all"][0]["path"] = "/tmp/path\nInjected=yes"
        with self.assertRaises(ValueError):
            common.handler_module.realize_service(value)
    def test_configuration_fingerprints_are_not_manager_unit_dependencies(self):
        value = service()
        value["dependencies"] = {"after": ["configuration:path-hash:content-hash", "dbus.service"]}
        text = common.handler_module.realize_service(value)["units"]["example.service"]
        self.assertIn("After=dbus.service", text)
        self.assertNotIn("configuration:path-hash", text)
    def test_service_identity_preserves_declared_name_before_domain_instance(self):
        value = dict(service(), service="tailscaled", instance="tailscale")

        self.assertEqual(common.handler_module.service_identity(value), "tailscaled.service")
        value["manager_identity"] = {"name": "custom-vpn", "aliases": []}
        self.assertEqual(common.handler_module.service_identity(value), "custom-vpn.service")
        value.pop("manager_identity")
        value.pop("service")
        self.assertEqual(common.handler_module.service_identity(value), "tailscale.service")
    def test_template_identity_uses_the_declared_template_name(self):
        value = dict(service(), instantiation={"kind": "template", "template": "worker"})
        self.assertEqual(common.handler_module.service_identity(value), "worker@.service")
    def test_search_path_preserves_package_bin_and_sbin_tools(self):
        value = service()
        value["environment"] = {
            "variables": {},
            "search_path": ["/nix/store/bridge-utils", "/nix/store/iptables"],
        }

        text = common.handler_module.realize_service(value)["units"]["example.service"]

        self.assertIn(
            "ExecSearchPath=/nix/store/bridge-utils/bin:/nix/store/bridge-utils/sbin:"
            "/nix/store/iptables/bin:/nix/store/iptables/sbin",
            text,
        )
    def test_instance_identity_preserves_template_resource(self):
        value = dict(service(), service="ignored", instance="domain.instance")
        value["instantiation"] = {
            "kind": "instance", "template_resource": "worker@.service", "instance": "member",
        }

        self.assertEqual(common.handler_module.service_identity(value), "worker@member.service")
    def test_environment_preserves_literal_dollars_without_exec_expansion(self):
        value = service()
        value["environment"] = {"variables": {"PASSWORD": "$value%literal"}, "search_path": []}
        text = common.handler_module.realize_service(value)["units"]["example.service"]
        self.assertIn('Environment="PASSWORD=$value%%literal"', text)
