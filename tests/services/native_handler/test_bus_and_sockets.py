"""Tests host activator, package convergence, observer units, and bootstrap bus adoption."""

import json
import os
from pathlib import Path
import tempfile

try:
    from . import common
    from .common import (
        NativeHandlerTestCase,
        active_bus_manager,
        bootstrap_bus,
        invocation,
        service,
    )
except ImportError:
    import common
    from common import (
        NativeHandlerTestCase,
        active_bus_manager,
        bootstrap_bus,
        invocation,
        service,
    )


class BusAndSocketsTests(NativeHandlerTestCase):
    def test_host_activator_publishes_mounts_in_the_manager_namespace(self):
        self.assertIsNotNone(common.host_activation_input, "requires the actual host activator projection")
        value = json.loads(common.host_activation_input.read_text())

        text = common.handler_module.realize_service(value)["units"]["aos-activate.service"]
        directives = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)

        self.assertEqual(directives["PrivateTmp"], "no")
        self.assertEqual(directives["ProtectSystem"], "no")
        self.assertEqual(directives["ProtectHome"], "no")
        self.assertEqual(directives["NoNewPrivileges"], "no")
        for directive in [
            "PrivateMounts", "RootDirectory", "RootImage", "MountFlags",
            "BindPaths", "BindReadOnlyPaths", "ReadOnlyPaths", "ReadWritePaths",
            "InaccessiblePaths", "TemporaryFileSystem", "RuntimeDirectory",
            "StateDirectory", "CacheDirectory", "LogsDirectory", "ConfigurationDirectory",
        ]:
            with self.subTest(directive=directive):
                self.assertNotIn(directive, directives)

    def test_package_convergence_retains_native_host_executor_authority(self):
        self.assertIsNotNone(common.package_convergence_input, "requires the actual package convergence projection")
        value = json.loads(common.package_convergence_input.read_text())

        text = common.handler_module.realize_service(value)["units"]["package-profile-convergence.service"]
        directives = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)

        for directive in ["PrivateTmp", "ProtectSystem", "ProtectHome", "NoNewPrivileges"]:
            with self.subTest(directive=directive):
                self.assertEqual(directives[directive], "no")
        for directive in [
            "PrivateMounts", "PrivateDevices", "RootDirectory", "RootImage",
            "BindPaths", "BindReadOnlyPaths", "ReadOnlyPaths", "ReadWritePaths",
            "InaccessiblePaths", "TemporaryFileSystem", "CapabilityBoundingSet",
            "RestrictNamespaces", "SystemCallFilter", "ProtectControlGroups",
            "ProtectKernelTunables", "ProtectKernelModules",
        ]:
            with self.subTest(directive=directive):
                self.assertNotIn(directive, directives)
        self.assertIn('/bin/apm" "install" "--system" "--from" "/run/apm/package-profile-desired.toml" "--yes"', directives["ExecStart"])
        self.assertIn("After=aos-activate.service", text)
        self.assertIn("Requires=aos-registry-sync.service", text)
        self.assertEqual(directives["TimeoutStartSec"], "120000ms")

    def test_manager_observer_projection_preserves_native_units_and_enablement_links(self):
        services = {
            key: dict(
                service(), service=name, activation_owner="manager", auto_start=False,
            )
            for key, name in {
                "ability-crucible.adapter": "aos-ability-crucible",
                "boundary-observer.controller": "aos-ability-boundary-controller",
            }.items()
        }
        expected_links = {
            f"multi-user.target.wants/{name}.service": f"../{name}.service"
            for name in ["aos-ability-crucible", "aos-ability-boundary-controller"]
        }

        with tempfile.TemporaryDirectory() as root:
            units = Path(root) / "units"
            common.handler_module.render_services(services, units)

            native_links = {}
            for value in services.values():
                rendered = common.handler_module.realize_service(value)
                native_links.update(rendered["links"])
                for name, text in rendered["units"].items():
                    self.assertEqual((units / name).read_bytes(), text.encode())
            image_links = {
                str(path.relative_to(units)): os.readlink(path)
                for path in units.rglob("*") if path.is_symlink()
            }

            self.assertEqual(native_links, expected_links)
            self.assertEqual(image_links, native_links)

    def test_bootstrap_bus_adopts_exact_units_and_links_without_restart(self):
        with tempfile.TemporaryDirectory() as root:
            units = Path(root) / "units"
            state = Path(root) / "state"
            value = bootstrap_bus()
            common.handler_module.render_services({"dbus": value}, units)
            rendered = common.handler_module.realize_service(value)
            before = {name: (units / name).read_bytes() for name in rendered["units"]}
            instance = common.handler_module.Handler(
                invocation("serviceManagement", "realize", value), "unused", units, state,
            )
            calls = []
            instance.manager = active_bus_manager(calls)

            result = instance.service("apply")

            self.assertEqual(result["resource"], "dbus.service")
            self.assertEqual(instance.owned_state["owner"], "ability")
            self.assertFalse(instance.owned_state["pending"])
            self.assertEqual(before, {name: (units / name).read_bytes() for name in rendered["units"]})
            self.assertTrue(instance.links_match(rendered["links"]))
            self.assertFalse(any(call[0] in {"restart", "reload-or-restart", "stop"} for call in calls))
            self.assertEqual(instance.service("observe")["status"], "current")

    def test_adopted_bus_configuration_revision_reloads_without_changing_unit_bytes(self):
        with tempfile.TemporaryDirectory() as root:
            units = Path(root) / "units"
            state = Path(root) / "state"
            value = dict(bootstrap_bus(), dependencyValues=["configuration:dbus:first"])
            common.handler_module.render_services({"dbus": value}, units)
            initial = common.handler_module.Handler(
                invocation("serviceManagement", "realize", value), "unused", units, state,
            )
            calls = []
            initial.manager = active_bus_manager(calls)
            previous = initial.service("apply")
            original_bytes = (units / "dbus.service").read_bytes()
            updated_value = dict(value, dependencyValues=["configuration:dbus:changed"])
            updated = common.handler_module.Handler(
                invocation("serviceManagement", "realize", updated_value, "changed", previous),
                "unused", units, state,
            )
            calls.clear()
            updated.manager = active_bus_manager(calls)

            updated.service("apply")

            self.assertEqual(calls.count(("reload-or-restart", "dbus.service")), 1)
            self.assertEqual((units / "dbus.service").read_bytes(), original_bytes)
            self.assertEqual(updated.service("observe")["status"], "current")

    def test_bootstrap_bus_rejects_external_unit_drift_before_adoption(self):
        with tempfile.TemporaryDirectory() as root:
            units = Path(root) / "units"
            value = bootstrap_bus()
            common.handler_module.render_services({"dbus": value}, units)
            (units / "dbus.service").write_text("[Service]\nExecStart=/external\n")
            instance = common.handler_module.Handler(
                invocation("serviceManagement", "realize", value), "unused", units, Path(root) / "state",
            )
            calls = []
            instance.manager = active_bus_manager(calls)

            with self.assertRaisesRegex(ValueError, "conflicts with external configuration"):
                instance.service("apply")

            self.assertEqual(calls, [])
            self.assertIsNone(instance.owned_state)
            self.assertEqual(instance.service("observe")["status"], "indeterminate")

    def test_bootstrap_bus_interrupted_dispatch_retains_uncertainty(self):
        with tempfile.TemporaryDirectory() as root:
            units = Path(root) / "units"
            state = Path(root) / "state"
            value = bootstrap_bus()
            document = invocation("serviceManagement", "realize", value)
            common.handler_module.render_services({"dbus": value}, units)
            instance = common.handler_module.Handler(document, "unused", units, state)
            calls = []
            delegate = active_bus_manager(calls)

            def interrupted_manager(*args, **kwargs):
                result = delegate(*args, **kwargs)
                if args == ("start", "dbus.service"):
                    raise RuntimeError("manager response interrupted after dispatch")
                return result

            instance.manager = interrupted_manager

            with self.assertRaisesRegex(RuntimeError, "response interrupted"):
                instance.service("apply")

            recovered = common.handler_module.Handler(document, "unused", units, state)
            self.assertTrue(recovered.owned_state["pending"])
            self.assertTrue(recovered.owned_state["dispatching"])
            calls.clear()
            recovered.manager = active_bus_manager(calls)

            self.assertEqual(recovered.service("observe")["status"], "indeterminate")
            self.assertTrue(all(call[0] == "show" for call in calls))
            self.assertTrue(recovered.owned_state["pending"])
