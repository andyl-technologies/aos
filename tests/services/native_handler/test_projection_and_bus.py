"""Tests host activation, package convergence, image projection, and bootstrap bus adoption."""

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


class ProjectionAndBusTests(NativeHandlerTestCase):
    def projected_service(self, root):
        self.assertIsNotNone(common.projected_service_input, "requires the actual bootstrap operation projection")
        self.assertIsNotNone(common.projected_service_units, "requires immutable units from the actual renderer")
        value = json.loads(common.projected_service_input.read_text())
        rendered = common.handler_module.realize_service(value)
        units = Path(root) / "units"
        units.mkdir()
        originals = {}
        for name, text in rendered["units"].items():
            target = common.projected_service_units / name
            self.assertEqual(target.read_bytes(), text.encode())
            (units / name).symlink_to(target)
            originals[name] = target.read_bytes()
        for name, target in rendered["links"].items():
            path = units / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to(target)
        instance = common.handler_module.Handler(
            invocation("serviceManagement", "realize", value), "unused", units, Path(root) / "state",
        )
        calls = []
        instance.manager = active_bus_manager(calls)
        return value, rendered, instance, calls, originals
    def retained_service_with_new_image_projection(self, root, owner="image", bootstrap=False):
        value, rendered, initial, calls, originals = self.projected_service(root)
        value.update(activation_owner=owner, bootstrap=bootstrap)
        value["lifecycle"]["description"] = "Retained predecessor service definition"
        retained = common.handler_module.realize_service(value)
        for name in rendered["units"]:
            (initial.unit_directory / name).unlink()
        initial.service("apply")

        for name in rendered["units"]:
            leaf = initial.unit_directory / name
            self.assertEqual(leaf.read_bytes(), retained["units"][name].encode())
            leaf.unlink()
            leaf.symlink_to(common.projected_service_units / name)
        return initial, retained, rendered, calls, originals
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
    def test_image_projection_converts_exact_aliases_then_removes_only_namespace_entries(self):
        with tempfile.TemporaryDirectory() as root:
            value, rendered, instance, calls, originals = self.projected_service(root)

            instance.service("apply")

            self.assertEqual(instance.service("observe")["status"], "current")
            self.assertEqual(instance.owned_state["image_units"], {})
            for name in rendered["units"]:
                self.assertFalse((instance.unit_directory / name).is_symlink())
                self.assertEqual((instance.unit_directory / name).read_bytes(), originals[name])
            self.assertEqual(instance.owned_state["id"], instance.invocation["id"])
            self.assertEqual(instance.owned_state["revision"], "first")
            self.assertTrue(instance.links_match(rendered["links"]))

            instance.service("remove")

            for name in rendered["units"] | rendered["links"]:
                self.assertFalse((instance.unit_directory / name).exists())
                self.assertFalse((instance.unit_directory / name).is_symlink())
            self.assertEqual(originals, {name: (common.projected_service_units / name).read_bytes() for name in originals})
            self.assertFalse(instance.owned_state_path.exists())
            instance.invocation["action"] = "remove"
            self.assertEqual(instance.service("observe")["status"], "absent")
    def test_image_projection_update_recovers_pending_replacement_without_mutating_source(self):
        with tempfile.TemporaryDirectory() as root:
            value, rendered, initial, calls, originals = self.projected_service(root)
            previous = initial.service("apply")
            changed = dict(value, lifecycle=dict(value["lifecycle"], description="Changed authenticated service"))
            document = invocation("serviceManagement", "realize", changed, "changed", previous)
            updated = common.handler_module.Handler(document, "unused", initial.unit_directory, initial.state_directory)
            updated.manager = active_bus_manager(calls)
            original_write = common.handler_module.durable_write

            def interrupted_write(path, contents, *args):
                original_write(path, contents, *args)
                if Path(path).parent == updated.unit_directory:
                    raise RuntimeError("interrupted after durable unit replacement")

            with patch.object(common.handler_module, "durable_write", interrupted_write):
                with self.assertRaisesRegex(RuntimeError, "durable unit replacement"):
                    updated.service("apply")

            recovered = common.handler_module.Handler(document, "unused", initial.unit_directory, initial.state_directory)
            recovered.manager = active_bus_manager(calls)
            self.assertTrue(recovered.owned_state["pending"])
            self.assertEqual(recovered.service("observe")["status"], "retry-safe")
            recovered.service("apply")

            self.assertEqual(recovered.service("observe")["status"], "current")
            self.assertFalse(recovered.owned_state["pending"])
            main = rendered["resource"]
            self.assertFalse((recovered.unit_directory / main).is_symlink())
            self.assertIn("Changed authenticated service", (recovered.unit_directory / main).read_text())
            self.assertEqual(originals, {name: (common.projected_service_units / name).read_bytes() for name in originals})
            recovered.service("remove")
            self.assertFalse((recovered.unit_directory / main).exists())
    def test_image_projection_interrupted_before_conversion_retains_exact_pending_custody(self):
        with tempfile.TemporaryDirectory() as root:
            value, rendered, instance, calls, originals = self.projected_service(root)
            original_write = common.handler_module.durable_write

            def interrupted_write(path, contents, *args):
                if Path(path).parent == instance.unit_directory:
                    raise RuntimeError("interrupted before unit conversion")
                return original_write(path, contents, *args)

            with patch.object(common.handler_module, "durable_write", interrupted_write):
                with self.assertRaisesRegex(RuntimeError, "before unit conversion"):
                    instance.service("apply")

            recovered = common.handler_module.Handler(instance.invocation, "unused", instance.unit_directory, instance.state_directory)
            recovered.manager = active_bus_manager(calls)
            self.assertTrue(recovered.owned_state["pending"])
            for name in rendered["units"]:
                self.assertTrue((instance.unit_directory / name).is_symlink())
                self.assertEqual(recovered.owned_state["image_units"][name], {
                    "target": str(common.projected_service_units / name),
                    "digest": common.handler_module.digest(originals[name]),
                })
            with patch.object(common.handler_module, "image_unit_digest", side_effect=FileNotFoundError("pending source disappeared")):
                self.assertEqual(recovered.service("observe")["status"], "indeterminate")
                with self.assertRaises(FileNotFoundError):
                    recovered.service("apply")
            self.assertEqual(recovered.service("observe")["status"], "retry-safe")
            recovered.service("apply")
            self.assertEqual(recovered.service("observe")["status"], "current")
            self.assertEqual(recovered.owned_state["image_units"], {})
    def test_owned_projection_no_longer_depends_on_original_store_target(self):
        with tempfile.TemporaryDirectory() as root:
            value, rendered, instance, calls, originals = self.projected_service(root)
            instance.service("apply")
            changed = dict(value, lifecycle=dict(value["lifecycle"], description="Owned update"))
            updated = common.handler_module.Handler(
                invocation("serviceManagement", "realize", changed, "changed", instance.service("apply")),
                "unused", instance.unit_directory, instance.state_directory,
            )
            updated.manager = active_bus_manager(calls)

            # Simulate GC of the old immutable source without deleting the
            # shared fixture. Completed ownership must never query it again.
            with patch.object(common.handler_module, "image_unit_digest", side_effect=FileNotFoundError("old image source collected")):
                self.assertEqual(instance.service("observe")["status"], "current")
                updated.service("apply")
                self.assertEqual(updated.service("observe")["status"], "current")
                updated.service("remove")
            self.assertEqual(originals, {name: (common.projected_service_units / name).read_bytes() for name in originals})
    def test_completed_bootstrap_projection_is_readopted_after_coldboot(self):
        for owner, bootstrap in [("ability", True), ("manager", False), ("image", False)]:
            with self.subTest(owner=owner), tempfile.TemporaryDirectory() as root:
                value, rendered, initial, calls, originals = self.projected_service(root)
                value.update(activation_owner=owner, bootstrap=bootstrap)
                initial.service("apply")
                self.assertFalse(initial.owned_state["pending"])
                self.assertEqual(initial.owned_state["image_units"], {})

                for name in rendered["units"]:
                    leaf = initial.unit_directory / name
                    leaf.unlink()
                    leaf.symlink_to(common.projected_service_units / name)
                before = list(calls)
                recovered = common.handler_module.Handler(
                    initial.invocation, "unused", initial.unit_directory, initial.state_directory,
                )
                recovered.manager = active_bus_manager(calls)

                self.assertEqual(recovered.service("observe")["status"], "current")
                self.assertFalse(any(call[0] in {"start", "restart", "reload-or-restart"} for call in calls[len(before):]))
                recovered.service("apply")

                for name in rendered["units"]:
                    self.assertFalse((recovered.unit_directory / name).is_symlink())
                    self.assertEqual((recovered.unit_directory / name).read_bytes(), originals[name])
                self.assertEqual(recovered.owned_state["image_units"], {})
                self.assertEqual(recovered.service("observe")["status"], "current")
    def test_selected_new_image_projection_restores_retained_service_bytes(self):
        for owner, bootstrap in [("image", False), ("manager", False), ("ability", True)]:
            with self.subTest(owner=owner), tempfile.TemporaryDirectory() as root:
                initial, retained, rendered, calls, originals = self.retained_service_with_new_image_projection(
                    root, owner, bootstrap,
                )
                before = list(calls)
                recovered = common.handler_module.Handler(
                    initial.invocation, "unused", initial.unit_directory, initial.state_directory,
                    image_unit_directory=common.projected_service_units,
                )
                recovered.manager = active_bus_manager(calls)
                name = rendered["resource"]
                self.assertNotEqual(retained["units"][name].encode(), originals[name])

                self.assertEqual(recovered.service("observe")["status"], "retry-safe")
                recovered.service("apply")

                self.assertEqual(recovered.service("observe")["status"], "current")
                self.assertFalse(recovered.owned_state["pending"])
                self.assertEqual(recovered.owned_state["image_units"], {})
                for unit_name, text in retained["units"].items():
                    leaf = recovered.unit_directory / unit_name
                    self.assertFalse(leaf.is_symlink())
                    self.assertEqual(leaf.read_bytes(), text.encode())
                if owner != "ability":
                    self.assertFalse(any(
                        call[0] in {"start", "restart", "reload", "reload-or-restart"}
                        for call in calls[len(before):]
                    ))
                self.assertEqual(originals, {
                    unit_name: (common.projected_service_units / unit_name).read_bytes()
                    for unit_name in originals
                })
    def test_new_image_projection_requires_selected_target_and_completed_owned_state(self):
        for change in ("missing-selection", "wrong-directory", "foreign-target", "pending", "removing", "dispatching", "receipt-kind", "receipt-hash", "ineligible"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as root:
                initial, retained, rendered, calls, originals = self.retained_service_with_new_image_projection(root)
                name = rendered["resource"]
                leaf = initial.unit_directory / name
                selected = common.projected_service_units
                if change == "missing-selection":
                    selected = None
                elif change == "wrong-directory":
                    selected = Path(root) / "unselected-units"
                    selected.mkdir()
                elif change == "foreign-target":
                    # Another immutable fixture member is not the selected unit.
                    leaf.unlink()
                    leaf.symlink_to(common.projected_service_input)
                elif change in {"pending", "removing", "dispatching"}:
                    initial.save(dict(initial.owned_state, **{change: True}))
                elif change == "receipt-kind":
                    initial.save(dict(initial.owned_state, kind="not-service"))
                elif change == "receipt-hash":
                    initial.save(dict(initial.owned_state, units=dict(initial.owned_state["units"], **{name: "0" * 64})))
                else:
                    initial.value.update(activation_owner="ability", bootstrap=False)
                saved_owned_state = initial.owned_state_path.read_bytes()
                before = list(calls)
                recovered = common.handler_module.Handler(
                    initial.invocation, "unused", initial.unit_directory, initial.state_directory,
                    image_unit_directory=selected,
                )
                recovered.manager = active_bus_manager(calls)

                self.assertEqual(recovered.service("observe")["status"], "indeterminate")
                with self.assertRaises((ValueError, OSError)):
                    recovered.service("apply")

                self.assertEqual(recovered.owned_state_path.read_bytes(), saved_owned_state)
                self.assertTrue(leaf.is_symlink())
                self.assertEqual(calls, before)
                self.assertEqual(originals, {
                    unit_name: (common.projected_service_units / unit_name).read_bytes()
                    for unit_name in originals
                })
    def test_completed_projection_refuses_unproven_owned_state_or_alias(self):
        for change in ("pending", "pending-target", "removing", "dispatching", "receipt-kind", "receipt-hash", "ineligible", "foreign-target", "desired-hash"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as root:
                value, rendered, initial, calls, originals = self.projected_service(root)
                initial.service("apply")
                name = rendered["resource"]
                leaf = initial.unit_directory / name
                leaf.unlink()
                leaf.symlink_to(common.projected_service_units / name)

                if change in {"pending", "removing", "dispatching"}:
                    initial.save(dict(initial.owned_state, **{change: True}))
                elif change == "pending-target":
                    initial.save(dict(initial.owned_state, pending=True, image_units={name: {
                        "target": str(common.projected_service_units / name),
                        "digest": initial.owned_state["units"][name],
                    }}))
                    leaf.unlink()
                    leaf.symlink_to(common.projected_service_units / "different.service")
                elif change == "receipt-kind":
                    initial.save(dict(initial.owned_state, kind="not-service"))
                elif change == "receipt-hash":
                    initial.save(dict(initial.owned_state, units=dict(initial.owned_state["units"], **{name: "0" * 64})))
                elif change == "ineligible":
                    value.update(bootstrap=False, activation_owner="ability")
                elif change == "desired-hash":
                    value["lifecycle"]["description"] = "Different desired definition"
                else:
                    foreign = Path(root) / "foreign.service"
                    foreign.write_bytes(originals[name])
                    leaf.unlink()
                    leaf.symlink_to(foreign)
                saved_owned_state = initial.owned_state_path.read_bytes()

                self.assertEqual(initial.service("observe")["status"], "indeterminate")
                with self.assertRaises((ValueError, OSError)):
                    initial.service("apply")
                self.assertEqual(initial.owned_state_path.read_bytes(), saved_owned_state)
                self.assertTrue(leaf.is_symlink())
    def test_image_projection_rejects_unselected_mutable_and_changed_aliases(self):
        with tempfile.TemporaryDirectory() as root:
            value, rendered, initial, calls, originals = self.projected_service(root)
            ordinary = dict(value, bootstrap=False)
            unselected = common.handler_module.Handler(
                invocation("serviceManagement", "realize", ordinary), "unused", initial.unit_directory, initial.state_directory,
            )
            with self.assertRaisesRegex(ValueError, "no authenticated image projection"):
                unselected.service("apply")
            self.assertIsNone(unselected.owned_state)

            mismatched = dict(value, lifecycle=dict(value["lifecycle"], description="Different authenticated content"))
            mismatch = common.handler_module.Handler(
                invocation("serviceManagement", "realize", mismatched), "unused", initial.unit_directory, initial.state_directory,
            )
            with self.assertRaisesRegex(ValueError, "conflicts with authenticated rendered content"):
                mismatch.service("apply")
            self.assertIsNone(mismatch.owned_state)

            main = rendered["resource"]
            mutable = Path(root) / "mutable.service"
            mutable.write_bytes(originals[main])
            leaf = initial.unit_directory / main
            leaf.unlink()
            leaf.symlink_to(mutable)
            with self.assertRaisesRegex(ValueError, "canonical immutable store member"):
                initial.service("apply")
            self.assertIsNone(initial.owned_state)
            self.assertEqual(calls, [])

            leaf.unlink()
            leaf.symlink_to(common.projected_service_units / main)
            initial.service("apply")
            saved_owned_state = initial.owned_state_path.read_bytes()
            leaf.unlink()
            leaf.symlink_to(common.projected_service_units / main)
            # Ordinary services cannot adopt even a matching immutable alias
            # over a definition already owned by their completed ownership record.
            initial.value = dict(initial.value, bootstrap=False, activation_owner="ability")
            for action in ["apply", "remove"]:
                with self.subTest(action=action), self.assertRaisesRegex(ValueError, "no authenticated image projection"):
                    initial.service(action)
            self.assertEqual(initial.service("observe")["status"], "indeterminate")
            self.assertEqual(initial.owned_state_path.read_bytes(), saved_owned_state)
            self.assertEqual(originals, {name: (common.projected_service_units / name).read_bytes() for name in originals})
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
