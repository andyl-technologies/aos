"""Tests service lifecycle states, removal guards, start/stop transitions, and pending dispatches."""

from pathlib import Path
import subprocess
import tempfile
from unittest.mock import patch

try:
    from . import common
    from .common import (
        NativeHandlerTestCase,
        active_bus_manager,
        invocation,
        service,
    )
except ImportError:
    import common
    from common import (
        NativeHandlerTestCase,
        active_bus_manager,
        invocation,
        service,
    )


class ServiceLifecycleStatesTests(NativeHandlerTestCase):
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
