"""Shared fixtures and dynamic handler loader for network-handler unit tests."""

from contextlib import ExitStack, contextmanager
import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

SOURCE = None
RESOLVER_POLICY = None
handler = None


def configure_from_argv(argv):
    """Loads the network handler module and vendor resolver policy from CLI arguments."""
    global SOURCE, RESOLVER_POLICY, handler

    SOURCE = Path(argv.pop(1)).resolve()
    RESOLVER_POLICY = Path(argv.pop(1)).resolve(strict=True)
    specification = importlib.util.spec_from_file_location("network_handler", SOURCE)
    if specification is None or specification.loader is None:
        raise RuntimeError("cannot load network handler module")
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    handler = module


def vendor_resolver_link():
    """Returns the installed vendor tmpfiles path and target for /etc/resolv.conf."""
    entries = [
        line.split()
        for line in RESOLVER_POLICY.read_text().splitlines()
        if line.startswith("L!") and line.split()[1] == "/etc/resolv.conf"
    ]
    if len(entries) != 1:
        raise ValueError("expected one installed vendor resolver link")
    return Path(entries[0][1]), entries[0][-1]


@contextmanager
def isolated_network():
    """Creates a temporary root and mocked handler state for isolated network tests."""
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        root = Path(directory).resolve(strict=True)
        (root / "etc").mkdir()
        state_path = root / "state"
        state_path.mkdir(mode=0o700)
        # Host tests retain real file/link/ownership record IO without requiring root.
        # Only the private state directory's owner metadata is simulated.
        state = MagicMock(wraps=state_path)
        state.__truediv__.side_effect = state_path.__truediv__
        state.stat.return_value = SimpleNamespace(st_uid=0, st_mode=state_path.stat().st_mode)
        stack.enter_context(patch.object(handler, "STATE", state))
        stack.enter_context(
            patch.object(handler, "Path", side_effect=lambda path: root if path == "/" else Path(path))
        )
        stack.enter_context(patch.object(handler, "units", return_value={}))
        commands = stack.enter_context(patch.object(handler, "command"))
        args = SimpleNamespace(action="apply", systemctl="fixture-systemctl")
        invocation = {
            "id": "resolver-fixture",
            "revision": "0" * 64,
            "effect": {"identity": ["fixture", "network", "configure", "resolver"]},
            "input": policy([]),
            "action": "apply",
            "previous": None,
        }
        yield root, args, invocation, commands


def physical(name="eth0"):
    """Returns a static ethernet link fixture."""
    return {
        "name": name,
        "kind": "ethernet",
        "selector": {"kind": "name", "value": name},
        "addressing": {
            "dhcp": False,
            "addresses": ["192.0.2.5/24"],
            "gateway": "192.0.2.1",
            "dns": ["192.0.2.53"],
        },
    }


def policy(links):
    """Returns an operator network policy fixture wrapping the given links."""
    return {
        "authority": "operator",
        "mtu": 9000,
        "links": links,
        "resolver": {
            "enabled": True,
            "nameservers": ["192.0.2.53"],
            "search": ["example.test"],
            "dnssec": "yes",
        },
    }
