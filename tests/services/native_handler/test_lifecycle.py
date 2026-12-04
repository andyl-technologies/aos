"""Tests service start/stop/reload dispatch, removal guards, restarts, and crash recovery."""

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


class ServiceLifecycleTests(NativeHandlerTestCase):
    def test_removal_guard_refusal_preserves_service_and_owned_state(self):
        with tempfile.TemporaryDirectory() as root:
            value = service()
            value["lifecycle"]["removal_guard"] = [{
                "executable": {"path": "/nix/store/control/bin/control", "arguments": ["drained"]},
                "ignore_failure": False,
            }]
            instance = common.handler_module.Handler(invocation("serviceManagement", "realize", value), "unused", root, Path(root) / "state")
            calls = []
            instance.manager = lambda *args, **kwargs: (calls.append(args) or subprocess.CompletedProcess(args, 0, "", ""))
            with patch.object(common.handler_module.subprocess, "run") as guard:
                instance.service("apply")
                guard.assert_not_called()
                before = dict(instance.owned_state)
                calls.clear()
                guard.return_value = subprocess.CompletedProcess([], 1, "", "workers remain")
                with self.assertRaisesRegex(ValueError, "workers remain"):
                    instance.service("remove")
                self.assertEqual(instance.owned_state, before)
                self.assertTrue((Path(root) / "example.service").exists())
                self.assertEqual(calls, [])
    def test_disabling_service_stops_listener_without_removal_guard(self):
        with tempfile.TemporaryDirectory() as root:
            value = service()
            value["lifecycle"]["removal_guard"] = [{
                "executable": {"path": "/nix/store/control/bin/control", "arguments": ["drained"]},
                "ignore_failure": False,
            }]
            initial = common.handler_module.Handler(invocation("serviceManagement", "realize", value), "unused", root, Path(root) / "state")
            initial.manager = lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, "", "")
            initial.service("apply")
            disabled = dict(value, enabled=False, auto_start=False)
            updated = common.handler_module.Handler(invocation("serviceManagement", "realize", disabled, "disabled", {}), "unused", root, Path(root) / "state")
            calls = []
            updated.manager = lambda *args, **kwargs: (calls.append(args) or subprocess.CompletedProcess(args, 0, "", ""))
            with patch.object(common.handler_module.subprocess, "run") as guard:
                updated.service("apply")
                guard.assert_not_called()
            self.assertTrue(any(call[0] == "stop" and "example.service" in call for call in calls))
            self.assertTrue((Path(root) / "example.service").exists())
    def test_service_update_reload_and_owned_removal(self):
        with tempfile.TemporaryDirectory() as root:
            units = Path(root) / "units"
            state = Path(root) / "state"
            value = service()
            first = common.handler_module.Handler(invocation("serviceManagement", "realize", value), "unused", units, state)
            commands = []
            manager = active_bus_manager(commands)
            first.manager = manager
            first.service("apply")
            self.assertIn(("start", "example.service"), commands)
            value["lifecycle"]["description"] = "Updated example service"
            commands.clear()
            second = common.handler_module.Handler(invocation("serviceManagement", "realize", value, "changed", {}), "unused", units, state)
            second.manager = manager
            second.service("apply")
            self.assertEqual(commands.count(("reload-or-restart", "example.service")), 1)
            self.assertEqual(second.service("observe")["status"], "current")
            second.service("remove")
            self.assertFalse((units / "example.service").exists())
    def test_dependency_only_revision_keeps_identical_service_running(self):
        with tempfile.TemporaryDirectory() as root:
            units = Path(root) / "units"
            state = Path(root) / "state"
            value = dict(service(), configurationGeneration="/var/lib/aos/configuration-lowers/first/etc.erofs")
            calls = []
            first = common.handler_module.Handler(
                invocation("serviceManagement", "realize", value), "unused", units, state,
            )
            first.manager = active_bus_manager(calls)
            first.service("apply")
            original_unit = (units / "example.service").read_bytes()
            original_links = dict(first.owned_state["links"])

            changed = dict(value, configurationGeneration="/var/lib/aos/configuration-lowers/second/etc.erofs")
            second = common.handler_module.Handler(
                invocation("serviceManagement", "realize", changed, "dependency-changed", {}),
                "unused", units, state,
            )
            calls.clear()
            second.manager = active_bus_manager(calls)
            second.service("apply")

            self.assertEqual((units / "example.service").read_bytes(), original_unit)
            self.assertEqual(second.owned_state["links"], original_links)
            self.assertFalse(any(call[0] in {"start", "restart", "reload", "reload-or-restart"} for call in calls))
            self.assertFalse(second.owned_state["pending"])
            self.assertEqual(second.owned_state["revision"], "dependency-changed")
            self.assertEqual(second.service("observe")["status"], "current")
    def test_restart_token_requests_one_lifecycle_dispatch_without_unit_changes(self):
        for change, operation in [("restart", "restart"), ("reload", "reload-or-restart")]:
            with self.subTest(change=change), tempfile.TemporaryDirectory() as root:
                units = Path(root) / "units"
                state = Path(root) / "state"
                value = service()
                value["lifecycle"].update(configuration_change_action=change, restart_token="first")
                calls = []
                first = common.handler_module.Handler(
                    invocation("serviceManagement", "realize", value), "unused", units, state,
                )
                first.manager = active_bus_manager(calls)
                first.service("apply")
                original_unit = (units / "example.service").read_bytes()

                value["lifecycle"]["restart_token"] = "second"
                changed = common.handler_module.Handler(
                    invocation("serviceManagement", "realize", value, "token-changed", {}),
                    "unused", units, state,
                )
                calls.clear()
                changed.manager = active_bus_manager(calls)
                changed.service("apply")

                self.assertEqual((units / "example.service").read_bytes(), original_unit)
                self.assertEqual([call for call in calls if call[0] in {"start", "restart", "reload", "reload-or-restart"}], [(operation, "example.service")])
                self.assertEqual(changed.service("observe")["status"], "current")
    def test_interrupted_unit_write_retains_the_required_configuration_dispatch(self):
        with tempfile.TemporaryDirectory() as root:
            units = Path(root) / "units"
            state = Path(root) / "state"
            value = service()
            calls = []
            first = common.handler_module.Handler(
                invocation("serviceManagement", "realize", value), "unused", units, state,
            )
            first.manager = active_bus_manager(calls)
            first.service("apply")

            value["lifecycle"]["description"] = "Changed service before interrupted publication"
            changed_invocation = invocation("serviceManagement", "realize", value, "changed", {})
            changed = common.handler_module.Handler(changed_invocation, "unused", units, state)
            changed.manager = active_bus_manager(calls)
            original_write = common.handler_module.durable_write
            def interrupted_write(path, contents, *args, **kwargs):
                original_write(path, contents, *args, **kwargs)
                if Path(path) == units / "example.service":
                    raise RuntimeError("unit publication reply unavailable")

            calls.clear()
            with patch.object(common.handler_module, "durable_write", side_effect=interrupted_write):
                with self.assertRaisesRegex(RuntimeError, "publication reply unavailable"):
                    changed.service("apply")
            self.assertTrue(changed.owned_state["pending"])
            self.assertFalse(any(call[0] in {"start", "restart", "reload", "reload-or-restart"} for call in calls))

            recovered = common.handler_module.Handler(changed_invocation, "unused", units, state)
            recovered.manager = active_bus_manager(calls)
            self.assertEqual(recovered.service("observe")["status"], "retry-safe")
            recovered.service("apply")

            self.assertEqual(calls.count(("reload-or-restart", "example.service")), 1)
            self.assertFalse(recovered.owned_state["pending"])
            self.assertEqual(recovered.service("observe")["status"], "current")
    def test_interrupted_configuration_only_update_retains_one_required_reload(self):
        for mutation in ["restart_token", "dependencyValues"]:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as root:
                units = Path(root) / "units"
                state = Path(root) / "state"
                value = service()
                value["lifecycle"]["restart_token"] = "first"
                value["dependencyValues"] = [{"digest": "first"}]
                calls = []
                first = common.handler_module.Handler(
                    invocation("serviceManagement", "realize", value), "unused", units, state,
                )
                first.manager = active_bus_manager(calls)
                first.service("apply")
                original_unit = (units / "example.service").read_bytes()
                original_configuration = dict(first.owned_state["configuration"])

                if mutation == "restart_token":
                    value["lifecycle"]["restart_token"] = "second"
                else:
                    value["dependencyValues"] = [{"digest": "second"}]
                changed_invocation = invocation("serviceManagement", "realize", value, "changed", {})
                changed = common.handler_module.Handler(changed_invocation, "unused", units, state)
                changed.manager = active_bus_manager(calls)
                original_write = common.handler_module.durable_write

                def interrupted_write(path, contents, *args, **kwargs):
                    original_write(path, contents, *args, **kwargs)
                    if Path(path) == units / "example.service":
                        raise RuntimeError("configuration publication reply unavailable")

                calls.clear()
                with patch.object(common.handler_module, "durable_write", side_effect=interrupted_write):
                    with self.assertRaisesRegex(RuntimeError, "publication reply unavailable"):
                        changed.service("apply")

                self.assertEqual((units / "example.service").read_bytes(), original_unit)
                self.assertTrue(changed.owned_state["pending"])
                self.assertEqual(changed.owned_state["previous_configuration"], original_configuration)
                self.assertNotEqual(changed.owned_state["configuration"], original_configuration)
                self.assertFalse(any(call[0] in {"start", "restart", "reload", "reload-or-restart"} for call in calls))

                recovered = common.handler_module.Handler(changed_invocation, "unused", units, state)
                recovered.manager = active_bus_manager(calls)
                self.assertEqual(recovered.owned_state["previous_configuration"], original_configuration)
                self.assertEqual(recovered.service("observe")["status"], "retry-safe")
                recovered.service("apply")

                self.assertEqual([call for call in calls if call[0] in {"start", "restart", "reload", "reload-or-restart"}], [("reload-or-restart", "example.service")])
                self.assertFalse(recovered.owned_state["pending"])
                self.assertEqual(recovered.service("observe")["status"], "current")
    def test_inactive_ordinary_service_restores_with_start_without_configuration_restart(self):
        with tempfile.TemporaryDirectory() as root:
            units = Path(root) / "units"
            state = Path(root) / "state"
            value = service()
            calls = []
            first = common.handler_module.Handler(
                invocation("serviceManagement", "realize", value), "unused", units, state,
            )
            first.manager = active_bus_manager(calls)
            first.service("apply")

            restored = common.handler_module.Handler(
                invocation("serviceManagement", "realize", value, "first", {}),
                "unused", units, state,
            )
            def inactive_manager(*args, **kwargs):
                calls.append(args)
                output = "inactive\n" if "--value" in args else (
                    "ActiveState=inactive\nResult=success\n"
                    "ExecMainStartTimestampMonotonic=100\nExecMainExitTimestampMonotonic=150\n"
                )
                return subprocess.CompletedProcess(args, 0, output, "")

            calls.clear()
            restored.manager = inactive_manager
            self.assertEqual(restored.service("observe")["status"], "retry-safe")
            calls.clear()
            restored.service("apply")

            self.assertEqual([call for call in calls if call[0] in {"start", "restart", "reload", "reload-or-restart"}], [("start", "example.service")])
            restored.manager = active_bus_manager(calls)
            self.assertEqual(restored.service("observe")["status"], "current")
    def test_image_owned_service_is_never_started(self):
        with tempfile.TemporaryDirectory() as root:
            value = dict(service(), activation_owner="image")
            instance = common.handler_module.Handler(invocation("serviceManagement", "realize", value), "unused", root, Path(root) / "state")
            calls = []
            instance.manager = lambda *args, **kwargs: calls.append(args)
            instance.service("apply")
            self.assertEqual(calls, [("daemon-reload",)])
    def test_enqueued_report_keeps_failed_unit_visible_without_repeating_dispatch(self):
        with tempfile.TemporaryDirectory() as root:
            value = service()
            value["lifecycle"].update(
                execution_model="oneshot", start_mode="enqueue",
                configuration_change_action="restart", remain_after_exit=True,
            )
            units = Path(root) / "units"
            state = Path(root) / "state"
            calls = []

            def manager(*args, **kwargs):
                calls.append(args)
                return subprocess.CompletedProcess(args, 0, (
                    "ActiveState=failed\nResult=exit-code\n"
                    "ExecMainStartTimestampMonotonic=100\n"
                    "ExecMainExitTimestampMonotonic=150\n"
                ), "")

            first = common.handler_module.Handler(
                invocation("serviceManagement", "realize", value), "unused", units, state,
            )
            first.manager = manager
            first.service("apply")

            self.assertIn(("start", "--no-block", "example.service"), calls)
            self.assertFalse(first.owned_state["pending"])
            before = list(calls)
            self.assertEqual(first.service("observe")["status"], "current")
            self.assertEqual(calls, before)

            dependency_changed = dict(value, configurationGeneration="/var/lib/aos/configuration-lowers/next/etc.erofs")
            unchanged = common.handler_module.Handler(
                invocation("serviceManagement", "realize", dependency_changed, "dependency-changed", {}),
                "unused", units, state,
            )
            unchanged.manager = manager
            before_dispatches = [call for call in calls if call[0] in {"start", "restart", "reload", "reload-or-restart"}]
            unchanged.service("apply")
            self.assertEqual(
                [call for call in calls if call[0] in {"start", "restart", "reload", "reload-or-restart"}],
                before_dispatches,
            )
            self.assertEqual(unchanged.service("observe")["status"], "current")
            self.assertFalse(unchanged.owned_state["pending"])

            value["lifecycle"]["description"] = "Updated advisory report"
            changed = common.handler_module.Handler(
                invocation("serviceManagement", "realize", value, "changed", {}),
                "unused", units, state,
            )
            changed.manager = manager
            changed.service("apply")

            self.assertEqual(calls.count(("restart", "--no-block", "example.service")), 1)
            self.assertIn("Updated advisory report", (units / "example.service").read_text())

            (units / "example.service").write_text("foreign unit")
            self.assertEqual(changed.service("observe")["status"], "indeterminate")
    def test_reenabled_failed_enqueue_dispatches_once_for_each_startup_control(self):
        for startup_control in ["enabled", "auto_start"]:
            with self.subTest(startup_control=startup_control), tempfile.TemporaryDirectory() as root:
                units = Path(root) / "units"
                state = Path(root) / "state"
                value = service()
                value["lifecycle"].update(
                    execution_model="oneshot", start_mode="enqueue",
                    configuration_change_action="restart", remain_after_exit=True,
                )
                calls = []

                def failed_manager(*args, **kwargs):
                    calls.append(args)
                    output = "failed\n" if "--value" in args else (
                        "ActiveState=failed\nResult=exit-code\n"
                        "ExecMainStartTimestampMonotonic=100\nExecMainExitTimestampMonotonic=150\n"
                    )
                    return subprocess.CompletedProcess(args, 0, output, "")

                initial = common.handler_module.Handler(
                    invocation("serviceManagement", "realize", value), "unused", units, state,
                )
                initial.manager = failed_manager
                initial.service("apply")
                self.assertEqual(initial.service("observe")["status"], "current")
                original_unit = (units / "example.service").read_bytes()

                disabled_value = dict(value, **{startup_control: False})
                disabled = common.handler_module.Handler(
                    invocation("serviceManagement", "realize", disabled_value, "disabled", {}),
                    "unused", units, state,
                )
                disabled.manager = failed_manager
                calls.clear()
                disabled.service("apply")
                self.assertFalse(any(call[0] in {"start", "restart", "reload", "reload-or-restart"} for call in calls))
                self.assertEqual((units / "example.service").read_bytes(), original_unit)

                enabled = common.handler_module.Handler(
                    invocation("serviceManagement", "realize", value, "reenabled", {}),
                    "unused", units, state,
                )
                enabled.manager = failed_manager
                calls.clear()
                enabled.service("apply")
                self.assertEqual(
                    [call for call in calls if call[0] in {"start", "restart", "reload", "reload-or-restart"}],
                    [("restart", "--no-block", "example.service")],
                )
                self.assertEqual((units / "example.service").read_bytes(), original_unit)
                self.assertEqual(enabled.service("observe")["status"], "current")

                unchanged_value = dict(value, configurationGeneration="/var/lib/aos/configuration-lowers/next/etc.erofs")
                unchanged = common.handler_module.Handler(
                    invocation("serviceManagement", "realize", unchanged_value, "dependency-changed", {}),
                    "unused", units, state,
                )
                unchanged.manager = failed_manager
                calls.clear()
                unchanged.service("apply")
                self.assertFalse(any(call[0] in {"start", "restart", "reload", "reload-or-restart"} for call in calls))
                self.assertEqual(unchanged.service("observe")["status"], "current")
    def test_interrupted_enqueue_requires_actual_new_execution_evidence(self):
        for start_mode in ("wait", "enqueue"):
            with self.subTest(start_mode=start_mode), tempfile.TemporaryDirectory() as root:
                value = service()
                value["lifecycle"].update(execution_model="oneshot", start_mode=start_mode)
                state = Path(root) / "state"
                calls = []

                def lost_reply(*args, **kwargs):
                    calls.append(args)
                    if args[0] == "start":
                        raise RuntimeError("manager reply unavailable")
                    return subprocess.CompletedProcess(args, 0, (
                        "ActiveState=inactive\nResult=success\n"
                        "ExecMainStartTimestampMonotonic=100\n"
                        "ExecMainExitTimestampMonotonic=150\n"
                    ), "")

                instance = common.handler_module.Handler(
                    invocation("serviceManagement", "realize", value), "unused", root, state,
                )
                instance.manager = lost_reply
                with self.assertRaisesRegex(RuntimeError, "reply unavailable"):
                    instance.service("apply")

                recovered = common.handler_module.Handler(
                    invocation("serviceManagement", "realize", value), "unused", root, state,
                )
                recovered.manager = lost_reply
                self.assertEqual(recovered.service("observe")["status"], "indeterminate")
                self.assertTrue(recovered.owned_state["pending"])
                self.assertEqual(sum(call[0] == "start" for call in calls), 1)

                recovered.manager = lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, (
                    "ActiveState=failed\nResult=exit-code\n"
                    "ExecMainStartTimestampMonotonic=200\n"
                    "ExecMainExitTimestampMonotonic=250\n"
                ), "")
                expected = "current" if start_mode == "enqueue" else "indeterminate"
                self.assertEqual(recovered.service("observe")["status"], expected)
                self.assertEqual(recovered.owned_state["pending"], start_mode == "wait")
    def test_invalid_service_start_mode_fails_before_manager_dispatch(self):
        with tempfile.TemporaryDirectory() as root:
            value = service()
            value["lifecycle"]["start_mode"] = "ignore-failure"
            instance = common.handler_module.Handler(
                invocation("serviceManagement", "realize", value),
                "unused", root, Path(root) / "state",
            )
            instance.manager = lambda *args, **kwargs: self.fail("invalid mode reached manager")

            with self.assertRaisesRegex(ValueError, "dispatch mode"):
                instance.service("apply")
    def test_pending_service_dispatch_is_not_blindly_repeated(self):
        with tempfile.TemporaryDirectory() as root:
            value = service()
            instance = common.handler_module.Handler(invocation("serviceManagement", "realize", value), "unused", root, Path(root) / "state")
            rendered = common.handler_module.realize_service(value)
            for name, contents in rendered["units"].items():
                common.handler_module.durable_write(Path(root) / name, contents.encode())
            instance.save({"kind": "service", "units": {name: common.handler_module.digest(contents.encode()) for name, contents in rendered["units"].items()}, "pending": True, "dispatching": True, "prior_start": "100"})
            instance.manager = lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, "ActiveState=inactive\nResult=success\nExecMainStartTimestampMonotonic=100\nExecMainExitTimestampMonotonic=150\n", "")
            self.assertEqual(instance.service("observe")["status"], "indeterminate")
            instance.manager = lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, "ActiveState=inactive\nResult=success\nExecMainStartTimestampMonotonic=200\nExecMainExitTimestampMonotonic=250\n", "")
            self.assertEqual(instance.service("observe")["status"], "current")
