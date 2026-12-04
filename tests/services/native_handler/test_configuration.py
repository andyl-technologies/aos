"""Tests configuration provider reconciliation, ownership isolation, locking, and path moves."""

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


class ConfigurationProviderTests(NativeHandlerTestCase):
    def test_structured_toml_roundtrips_nested_keys_and_arrays(self):
        value = {"server": {"name": "a b", "enabled": True, "ports": [443, 8443]}, "plugins.io.example": {"path": "/run/example", "registries": [{"host": "registry.example", "tls": True}]}}
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "example.toml"
            document = invocation("configuration", "file", {"path": str(path), "format": "toml", "value": value, "mode": "0600"})
            ConfigurationProcess(document, Path(root) / "state").file("apply")
            self.assertEqual(tomllib.loads(path.read_text()), value)
    def test_configuration_update_observe_remove_and_external_edit_rejection(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "etc/example.conf"
            state = Path(root) / "state"
            value = {"path": str(path), "content": "first", "mode": "0600"}
            initial = configuration_handler(invocation("configuration", "file", value), "unused", root, state)
            first = initial.file("apply")
            self.assertEqual(path.read_text(), "first")
            self.assertEqual(initial.file("observe")["status"], "current")
            value = dict(value, content="second")
            updated = configuration_handler(invocation("configuration", "file", value, "second", {}), "unused", root, state)
            self.assertEqual(updated.file("observe")["status"], "retry-safe")
            second = updated.file("apply")
            self.assertNotEqual(first["resource"], second["resource"])
            path.write_text("external")
            self.assertEqual(updated.file("observe")["status"], "indeterminate")
            with self.assertRaises(ValueError):
                updated.file("remove")
            path.write_text("second")
            updated.file("remove")
            self.assertFalse(path.exists())
    def test_pending_configuration_can_reconcile_after_crash(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "file"
            path.write_text("prior")
            value = {"path": str(path), "content": "next", "mode": "0644"}
            instance = configuration_handler(invocation("configuration", "file", value), "unused", root, Path(root) / "state")
            instance.save({"kind": "configuration", "path": str(path), "digest": common.handler_module.digest(b"next"), "previous_digest": common.handler_module.digest(b"prior"), "pending": True})
            self.assertEqual(instance.file("observe")["status"], "retry-safe")
    def test_configuration_owned_states_reject_other_scope_ownership(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "file"
            value = {"path": str(path), "content": "shared", "mode": "0644"}
            first = configuration_handler(invocation("configuration", "file", value), "unused", root, Path(root) / "state")
            first.file("apply")
            other = dict(invocation("configuration", "file", value), id="other-scope")
            second = configuration_handler(other, "unused", root, Path(root) / "state")
            with self.assertRaisesRegex(ValueError, "another installation effect"):
                second.file("apply")
    def test_configuration_provider_rejects_service_owned_path(self):
        with tempfile.TemporaryDirectory() as root:
            units = Path(root) / "units"
            state = Path(root) / "state"
            instance = common.handler_module.Handler(invocation("serviceManagement", "realize", service()), "unused", units, state)
            instance.manager = lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout="", stderr="")
            instance.service("apply")
            path = units / "example.service"
            value = {"path": str(path), "content": path.read_text(), "mode": "0644"}
            other = dict(invocation("configuration", "file", value), id="configuration-owner")
            configuration = ConfigurationProcess(other, state)

            with self.assertRaisesRegex(ValueError, "another installation effect"):
                configuration.file("apply")
    def test_service_rejects_configuration_owned_path(self):
        with tempfile.TemporaryDirectory() as root:
            units = Path(root) / "units"
            state = Path(root) / "state"
            rendered = common.handler_module.realize_service(service())["units"]["example.service"]
            value = {"path": str(units / "example.service"), "content": rendered, "mode": "0644"}
            configuration = ConfigurationProcess(invocation("configuration", "file", value), state)
            configuration.file("apply")
            other = dict(invocation("serviceManagement", "realize", service()), id="service-owner")
            instance = common.handler_module.Handler(other, "unused", units, state)

            with self.assertRaisesRegex(ValueError, "another installation effect"):
                instance.service("apply")
    def test_standalone_configuration_process_needs_no_service_manager(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "configuration"
            document = invocation("configuration", "file", {"path": str(path), "content": "portable", "mode": "0600"})
            provider = ConfigurationProcess(document, Path(root) / "state")
            self.assertEqual(provider.file("apply")["path"], str(path))
            self.assertEqual(path.read_text(), "portable")
            self.assertEqual(provider.file("observe")["status"], "current")
            path.write_text("external edit")
            self.assertEqual(provider.file("observe")["status"], "indeterminate")
            path.write_text("portable")
            self.assertEqual(provider.file("remove"), {})
            self.assertFalse(path.exists())
    def test_installed_provider_keeps_writable_payload_unchanged(self):
        with tempfile.TemporaryDirectory() as root:
            payload = Path(root) / "provider"
            payload.write_bytes(common.configuration_wrapper.read_bytes())
            payload.chmod(0o700)
            before = payload.read_bytes()
            document = invocation("configuration", "file", {"path": str(Path(root) / "configuration"), "content": "portable", "mode": "0600"})
            subprocess.run([str(payload), "--state-directory", str(Path(root) / "state"), "apply"], input=json.dumps(document), capture_output=True, text=True, env={}, check=True)
            self.assertEqual(payload.read_bytes(), before)
    def test_configuration_provider_shares_python_service_lock(self):
        with tempfile.TemporaryDirectory() as root:
            state = Path(root) / "state"
            state.mkdir()
            document = invocation("configuration", "file", {"path": str(Path(root) / "configuration"), "content": "portable", "mode": "0600"})
            with open(state / ".lock", "a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                process = subprocess.Popen([str(common.configuration_wrapper), "--state-directory", str(state), "apply"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    with self.assertRaises(subprocess.TimeoutExpired):
                        process.communicate(json.dumps(document), timeout=0.1)
                    self.assertFalse((Path(root) / "configuration").exists())
                    fcntl.flock(lock, fcntl.LOCK_UN)
                    output, error = process.communicate(timeout=5)
                    self.assertEqual(process.returncode, 0, error)
                    self.assertEqual(json.loads(output)["path"], str(Path(root) / "configuration"))
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.communicate()
    def test_configuration_views_are_not_interpreted_as_environment_files(self):
        value = service()
        value["configuration"] = {"views": [{"name": "settings", "source": "/etc/example.json", "optional": False}]}
        text = common.handler_module.realize_service(value)["units"]["example.service"]
        self.assertIn('ReadOnlyPaths="/etc/example.json"', text)
        self.assertNotIn("EnvironmentFile=", text)
    def test_configuration_path_move_retains_old_path_through_a_retry(self):
        with tempfile.TemporaryDirectory() as root:
            old_path = Path(root) / "old.conf"
            new_path = Path(root) / "new.conf"
            old_path.write_text("old")
            new_path.write_text("new")
            value = {"path": str(new_path), "content": "new", "mode": "0600"}
            instance = configuration_handler(invocation("configuration", "file", value), "unused", root, Path(root) / "state")
            instance.save({
                "kind": "configuration", "path": str(new_path), "pending": True,
                "digest": common.handler_module.digest(b"new"),
                "previous_digest": None, "previous_path": str(old_path),
                "previous_path_digest": common.handler_module.digest(b"old"),
            })

            instance.file("apply")

            self.assertFalse(old_path.exists())
            self.assertEqual(new_path.read_text(), "new")
            self.assertEqual(instance.file("observe")["status"], "current")
    def test_activation_link_drift_is_observed_and_safe_absence_is_repaired(self):
        with tempfile.TemporaryDirectory() as root:
            value = dict(service(), activation_owner="manager")
            instance = common.handler_module.Handler(invocation("serviceManagement", "realize", value), "unused", root, Path(root) / "state")
            instance.manager = lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, "", "")
            instance.service("apply")
            link = Path(root) / "multi-user.target.wants/example.service"
            link.unlink()

            self.assertEqual(instance.service("observe")["status"], "retry-safe")
            instance.service("apply")
            self.assertTrue(link.is_symlink())

            link.unlink()
            link.symlink_to("../external.service")
            self.assertEqual(instance.service("observe")["status"], "indeterminate")
            with self.assertRaises(ValueError):
                instance.service("remove")
    def test_file_metadata_drift_requires_reconciliation(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "file"
            value = {"path": str(path), "content": "data", "mode": "0600"}
            instance = configuration_handler(invocation("configuration", "file", value), "unused", root, Path(root) / "state")
            instance.file("apply")
            path.chmod(0o644)

            self.assertEqual(instance.file("observe")["status"], "retry-safe")
            instance.file("apply")
            self.assertEqual(instance.file("observe")["status"], "current")
    def test_pending_path_move_removal_cleans_both_owned_destinations(self):
        with tempfile.TemporaryDirectory() as root:
            old_path = Path(root) / "old.conf"
            new_path = Path(root) / "new.conf"
            old_path.write_text("old")
            new_path.write_text("new")
            value = {"path": str(new_path), "content": "new", "mode": "0600"}
            instance = configuration_handler(invocation("configuration", "file", value), "unused", root, Path(root) / "state")
            instance.save({
                "kind": "configuration", "path": str(new_path), "pending": True,
                "digest": common.handler_module.digest(b"new"),
                "previous_digest": None, "previous_path": str(old_path),
                "previous_path_digest": common.handler_module.digest(b"old"),
            })

            instance.file("remove")

            self.assertFalse(old_path.exists())
            self.assertFalse(new_path.exists())
            self.assertFalse(instance.owned_state_path.exists())
    def test_remove_observation_retries_owned_configuration_then_proves_absence(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "example.conf"
            value = {"path": str(path), "content": "owned", "mode": "0600"}
            state = Path(root) / "state"
            instance = configuration_handler(invocation("configuration", "file", value), "unused", root, state)
            instance.file("apply")
            removal = invocation("configuration", "file", value)
            removal["action"] = "remove"
            recovered = configuration_handler(removal, "unused", root, state)

            self.assertEqual(recovered.file("observe")["status"], "retry-safe")
            recovered.file("remove")
            settled = configuration_handler(removal, "unused", root, state)
            self.assertEqual(settled.file("observe")["status"], "absent")
    def test_remove_observation_never_repeats_an_uncertain_stop(self):
        with tempfile.TemporaryDirectory() as root:
            value = dict(service(), auto_start=False)
            state = Path(root) / "state"
            instance = common.handler_module.Handler(invocation("serviceManagement", "realize", value), "unused", root, state)
            instance.manager = lambda *args, **kwargs: subprocess.CompletedProcess(args, 0, "", "")
            instance.service("apply")
            removal = invocation("serviceManagement", "realize", value)
            removal["action"] = "remove"
            recovered = common.handler_module.Handler(removal, "unused", root, state)

            self.assertEqual(recovered.service("observe")["status"], "retry-safe")

            def fail_stop(*args, **kwargs):
                raise RuntimeError("unknown partial stop")

            recovered.manager = fail_stop
            with self.assertRaises(RuntimeError):
                recovered.service("remove")
            pending = common.handler_module.Handler(removal, "unused", root, state)
            self.assertEqual(pending.service("observe")["status"], "indeterminate")
            self.assertTrue((Path(root) / "example.service").exists())
