# Shared K3s fleet test helpers for tests/fleet/k3s-*.nix.
# Embedded via builtins.readFile after k3s-lifecycle.py and tool path exports
# (APM, COREUTILS_PKG, IPROUTE2_PKG).

import base64
import shlex


def apply_k3s_module(machine, name, module, replace=False):
    """Add or replace a host configuration module and activate it via apm."""
    encoded = base64.b64encode(module.encode()).decode()
    path = f"/run/{name}.nix"
    cache = f"/run/{name}-cache"
    edit = (
        f"{APM} config replace {name}.nix {path}"
        if replace
        else f"{APM} config add {path} --name {name}.nix"
    )
    machine.succeed(
        f"mkdir -p {cache} && "
        f"printf '%s' '{encoded}' | base64 -d > {path} && "
        f"XDG_CACHE_HOME={cache} {edit} && "
        f"XDG_CACHE_HOME={cache} {APM} config apply "
        f"--eval-root /run/{name}-eval || {{ "
        "systemctl status --no-pager -l aos-activate.service; "
        "journalctl -u aos-activate.service --no-pager -n 200; "
        "exit 1; }",
        timeout=600,
    )


def dump_unit(machine, unit):
    """Print systemd status and recent journal lines for a guest unit."""
    print(f"--- {machine.name}: systemctl status {unit} ---")
    print(
        machine.succeed(
            f"systemctl status --no-pager -l {unit} 2>&1 || true",
            timeout=30,
        )
    )
    print(f"--- {machine.name}: journalctl -u {unit} ---")
    print(
        machine.succeed(
            f"journalctl -u {unit} --no-pager -n 200 2>&1 || true",
            timeout=30,
        )
    )


def wait_unit_active(machine, unit, timeout):
    """Wait for a guest systemd unit to become active, dumping diagnostics on failure."""
    try:
        machine.wait_until_succeeds(
            f"systemctl is-active {unit}", timeout=timeout
        )
    except Exception:
        dump_unit(machine, unit)
        print(f"--- {machine.name}: failed units ---")
        print(machine.succeed("systemctl --failed --no-pager 2>&1 || true"))
        print(f"--- {machine.name}: pending jobs ---")
        print(machine.succeed("systemctl list-jobs --no-pager 2>&1 || true"))
        raise


def bootstrap_k3s_cluster(
    server,
    server_module_name,
    server_module,
    worker,
    worker_module_name,
    worker_module,
):
    """Distribute a post-boot join token, configure link-scope routes, and apply modules.

    Generates the shared join token on ``server``, installs it into each guest's
    platform system-credential namespace, waits for ``aos-config.target``, adds
    a link-scope default route on the gateway-less fleet L2 network, applies
    both typed k3s modules, and asserts the token never leaks into either
    machine's manifest.
    """
    token = server.succeed(
        f"{COREUTILS_PKG}/bin/head -c 24 /dev/urandom | "
        f"{COREUTILS_PKG}/bin/od -An -tx1 | "
        f"{COREUTILS_PKG}/bin/tr -d ' \\n'"
    ).strip()
    assert len(token) == 48, token

    machines = (server, worker)
    for machine in machines:
        machine.succeed(
            "mkdir -p /run/credentials/@system && "
            f"printf %s {shlex.quote(token)} > "
            "/run/credentials/@system/k3s-token && "
            "chmod 0600 /run/credentials/@system/k3s-token"
        )

    for machine in machines:
        machine.wait_until_succeeds(
            "systemctl is-active --quiet aos-config.target", timeout=300
        )

    # The fleet test network is intentionally gateway-less. k3s still requires
    # a default route while discovering the host interface, even when node-ip
    # and flannel-iface are pinned, so provide a link-scope route for discovery.
    for machine in machines:
        machine.succeed(f"{IPROUTE2_PKG}/sbin/ip route replace default dev eth0")

    apply_k3s_module(server, server_module_name, server_module)
    apply_k3s_module(worker, worker_module_name, worker_module)

    for machine in machines:
        manifest = machine.succeed("cat /run/aos/manifest.json")
        assert token not in manifest, "cluster token leaked into the manifest"

    return token
