"""Shared fixture builders and dynamic module loader for native-handler tests."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

handler_path = None
configuration_path = None
configuration_wrapper = None
systemd_analyze = None
host_activation_input = None
package_convergence_input = None
projected_service_input = None
projected_service_units = None
storage_path = None

configuration_module = None
storage_module = None
handler_module = None


def _load_modules():
    global configuration_module, storage_module, handler_module

    configuration_spec = importlib.util.spec_from_file_location(
        "aos_service_resources", configuration_path
    )
    configuration_module = importlib.util.module_from_spec(configuration_spec)
    sys.modules["aos_service_resources"] = configuration_module
    configuration_spec.loader.exec_module(configuration_module)

    storage_spec = importlib.util.spec_from_file_location(
        "aos_service_storage", storage_path
    )
    storage_module = importlib.util.module_from_spec(storage_spec)
    sys.modules["aos_service_storage"] = storage_module
    storage_spec.loader.exec_module(storage_module)

    spec = importlib.util.spec_from_file_location("service_handler", handler_path)
    handler_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(handler_module)


def configure_from_argv(argv):
    """Consume positional Nix-provided paths from argv and load handler modules."""
    global handler_path, configuration_path, configuration_wrapper
    global systemd_analyze, host_activation_input, package_convergence_input
    global projected_service_input, projected_service_units, storage_path

    def _pop_path(default=None):
        if len(argv) > 1 and not argv[1].startswith("-"):
            return Path(argv.pop(1))
        return default

    default_handler = (
        Path(__file__).resolve().parents[3]
        / "pkgs/system/_systemd-abilities/service-handler.py"
    )
    handler_path = _pop_path(default_handler)
    configuration_path = _pop_path(handler_path.parent / "aos_service_resources.py")
    configuration_wrapper = _pop_path(None)
    systemd_analyze = _pop_path(None)
    host_activation_input = _pop_path(None)
    package_convergence_input = _pop_path(None)
    projected_service_input = _pop_path(None)
    projected_service_units = _pop_path(None)
    storage_path = _pop_path(handler_path.parent / "aos_service_storage.py")
    _load_modules()


def ensure_loaded():
    """Load default checkout-relative handler modules when invoked via unittest discover."""
    if handler_module is None:
        configure_from_argv([sys.argv[0]])


class NativeHandlerTestCase(unittest.TestCase):
    """Base TestCase that ensures handler modules are loaded before running tests."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        ensure_loaded()


def service():
    return {
        "service": "example", "enabled": True, "auto_start": True,
        "activation_owner": "ability",
        "lifecycle": {
            "description": "Example service", "execution_model": "foreground",
            "environment_files": [], "condition": [], "pre_start": [],
            "start": [{"executable": {"path": "/nix/store/example/bin/example", "arguments": ["a b", "$USER", "%i"]}, "ignore_failure": False}],
            "post_start": [], "stop": [], "post_stop": [],
            "restart": "on-failure", "restart_delay_millis": 1000,
            "configuration_change_action": "reload", "remain_after_exit": False,
            "start_timeout_millis": 90000, "stop_timeout_millis": 90000,
        },
    }


def invocation(ability, operation, value, revision="first", previous=None):
    return {"id": "example-effect", "effect": {"identity": ["test", ability, operation, "main"]}, "input": value, "revision": revision, "previous": previous}


class ConfigurationProcess:
    """Exercises the installed provider using test-only ownership record fixtures."""

    def __init__(self, document, state_directory):
        self.invocation = document
        self.state_directory = Path(state_directory)
        self.owned_state_path = self.state_directory / (handler_module.digest(document["id"].encode()) + ".json")

    def save(self, owned_state):
        self.state_directory.mkdir(parents=True, exist_ok=True)
        owned_state = dict(owned_state, id=self.invocation["id"], revision=self.invocation["revision"])
        owned_state["owned_paths"] = sorted({owned_state["path"], *([owned_state["previous_path"]] if owned_state.get("previous_path") else [])})
        self.owned_state_path.write_text(json.dumps(owned_state))

    def file(self, action):
        if configuration_wrapper is None:
            raise unittest.SkipTest("requires the source-built configuration provider")
        document = dict(self.invocation)
        if action != "observe":
            document["action"] = action
        result = subprocess.run(
            [str(configuration_wrapper), "--state-directory", str(self.state_directory), action],
            input=json.dumps(document), capture_output=True, text=True, env={},
        )
        if result.returncode:
            raise ValueError(result.stderr)
        return json.loads(result.stdout)


def configuration_handler(document, systemctl, unit_directory, state_directory):
    return ConfigurationProcess(document, state_directory)


def hardening_policy(profile="privileged"):
    return {
        "privilege_bounds": {"kind": "unrestricted", "privileges": []},
        "ambient_privileges": [], "operation_allow": [], "operation_deny": [],
        "resource_control_delegation": False, "resource_control_access": "host",
        "device_access_scope": "shared", "host_clock_mutation": True,
        "host_name_mutation": True, "operating_system_log_access": True,
        "operating_system_extension_access": True, "operating_system_tunable_access": True,
        "writable_executable_memory": True, "permit_realtime": True,
        "permit_elevated_file_identity": True, "lock_execution_personality": False,
        "isolation_domains": [], "network_families": [],
        "isolation_domain_creation": "allowed", "memory_pressure_adjustment": 0,
        "process_visibility": "all", "operation_architectures": [],
        "operation_profile": profile, "denied_operation_action": "kill-process",
        "allow_privilege_escalation": True,
    }


def bootstrap_bus():
    value = dict(service(), service="dbus", bootstrap=True)
    value["policy"] = {"hardening": hardening_policy()}
    value["manager_identity"] = {"name": "dbus", "aliases": ["messagebus"]}
    value["socket_activation"] = {"sockets": [{
        "name": "system-bus", "manager_name": "dbus", "enabled": True,
        "endpoints": [{"kind": "unix", "path": "/run/dbus/system_bus_socket"}],
        "mode": "0666", "remove_on_stop": False,
    }]}
    return value


def scalar_path_service():
    value = service()
    value["lifecycle"]["environment_files"] = [
        {"source": "/etc/aos/runtime %literal.env", "optional": False},
        {"source": "/etc/aos/optional %literal.env", "optional": True},
    ]
    value["lifecycle"]["working_directory"] = "/"
    value["isolation"] = {
        "privilege": "privileged", "filesystem": "host", "home_access": "host",
        "network": "host", "process_visibility": "host", "termination_scope": "all-processes",
        "temporary_directory": "shared", "root_directory": "/",
        "temporary_filesystems": [], "devices": [], "host_paths": [], "permit_core_dumps": False,
    }
    value["terminal"] = {
        "device": "/dev/tty %literal", "reset": False, "hangup": False,
        "deallocate": False, "send_hangup_on_stop": False,
    }
    value["termination"] = {
        "process_id_file": "/run/aos %literal.pid", "send_to_all_processes": True,
    }
    return value


def active_bus_manager(calls):
    def manager(*args, **kwargs):
        calls.append(args)
        output = "active\n" if "--value" in args else (
            "ActiveState=active\nResult=success\n"
            "ExecMainStartTimestampMonotonic=100\nExecMainExitTimestampMonotonic=0\n"
        )
        return subprocess.CompletedProcess(args, 0, output, "")
    return manager
