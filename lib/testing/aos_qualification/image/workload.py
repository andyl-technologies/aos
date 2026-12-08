"""Guest configuration, package lifecycle, verity, and pressure exercises."""

from __future__ import annotations

import ipaddress
import json
import re
import shlex
import tomllib
from typing import Any

from ..common import run
from .env import read_remote_json
from .vm import VirtualMachine


class WorkloadMixin:
    """Exercises registry staging, host config, nginx workload, verity, and pressure."""

    @classmethod
    def _read_remote_json(cls, machine: VirtualMachine, path: str) -> Any:
        return read_remote_json(machine, path)

    def _stage_registry(self, machine: VirtualMachine) -> None:
        config_path = f"/etc/apm/registries.d/{self.registry_client}.toml"
        source = machine.ssh(f"cat {shlex.quote(config_path)}")
        config = tomllib.loads(source)
        registry = config.get("registry", {})
        signing = registry.get("signing", {})
        if (
            registry.get("name") != self.registry_client
            or signing.get("required") is not True
            or not isinstance(signing.get("public_key"), str)
            or not signing["public_key"].startswith(self.registry_client + ":Ed25519:")
        ):
            raise RuntimeError("baked registry does not carry the required trust anchor")
        lines = source.splitlines()
        url_lines = [index for index, line in enumerate(lines) if line.startswith("url = ")]
        channel_lines = [
            index for index, line in enumerate(lines) if line.startswith("channel = ")
        ]
        tag_lines = [index for index, line in enumerate(lines) if line.startswith("tag = ")]
        if len(url_lines) != 1 or len(channel_lines) != 1 or tag_lines:
            raise RuntimeError(
                "baked registry does not have the expected URL and channel selector"
            )
        lines[url_lines[0]] = f"url = {json.dumps(self.staging_url)}"

        # Canonical registry finalization signs the release version as its exact Git tag.
        lines[channel_lines[0]] = f"tag = {json.dumps(self.candidate_version)}"

        overlay = self.work / f"{self.registry_client}.toml"
        overlay.write_text("\n".join(lines) + "\n", encoding="utf-8")
        destination = f"/var/lib/apm/config/registries.d/{self.registry_client}.toml"
        machine.ssh("install -d -m 0755 /var/lib/apm/config/registries.d")
        machine.copy_to(overlay, destination + ".new")
        machine.ssh(
            f"set -eu; install -m 0644 {shlex.quote(destination + '.new')} "
            f"{shlex.quote(destination)}; "
            f"rm {shlex.quote(destination + '.new')}; "
            f"apm update --system --registry {shlex.quote(self.registry_client)}",
            timeout=600,
        )

    def _exercise_configuration_and_packages(self, machine: VirtualMachine) -> None:
        self._stage_registry(machine)
        machine.ssh(
            "set -eu; "
            "printf 'packages = [\"cryptsetup\", \"curl\", \"iproute2\", "
            "\"nginx\"]\\n' >/run/desired.toml; "
            "apm apply --system --from /run/desired.toml --yes",
            timeout=1200,
        )
        machine.ssh(
            "set -eu; "
            "command -v curl; command -v ip; command -v nginx; "
            "command -v veritysetup"
        )
        self._exercise_verity_rejection(machine)

        certificate = self.work / "tls.crt"
        private_key = self.work / "tls.key"
        run(
            [
                self.env.openssl,
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=DNS:localhost",
                "-keyout",
                str(private_key),
                "-out",
                str(certificate),
            ]
        )
        machine.ssh(
            "set -eu; mkdir -p /var/lib/qualification/www; "
            "printf 'acknowledged-payload\\n' "
            ">/var/lib/qualification/www/state"
        )
        machine.copy_to(certificate, "/var/lib/qualification/cert.pem")
        machine.copy_to(private_key, "/var/lib/qualification/key.pem")
        nginx_config = self.work / "nginx.conf"
        nginx_config.write_text(
            """user nobody;
worker_processes 1;
pid /run/qualification-nginx.pid;
error_log /var/lib/qualification/error.log;
events { worker_connections 128; }
http {
  access_log /var/lib/qualification/access.log;
  client_body_temp_path /var/lib/qualification/body;
  proxy_temp_path /var/lib/qualification/proxy;
  fastcgi_temp_path /var/lib/qualification/fastcgi;
  uwsgi_temp_path /var/lib/qualification/uwsgi;
  scgi_temp_path /var/lib/qualification/scgi;
  server {
    listen 8080;
    listen 8443 ssl;
    server_name localhost;
    add_header X-AOS-Qualification initial;
    ssl_certificate /var/lib/qualification/cert.pem;
    ssl_certificate_key /var/lib/qualification/key.pem;
    root /var/lib/qualification/www;
  }
}
""",
            encoding="utf-8",
        )
        machine.copy_to(nginx_config, "/var/lib/qualification/nginx.conf")
        machine.ssh("chmod 0600 /var/lib/qualification/key.pem")

        network = machine.ssh(
            "set -eu; "
            "interface=$(ip -4 route show default | awk 'NR == 1 {print $5}'); "
            "address=$(ip -4 -o address show dev $interface scope global "
            "| awk 'NR == 1 {print $4}'); "
            "gateway=$(ip -4 route show default dev $interface "
            "| awk 'NR == 1 {print $3}'); "
            "dns=$(resolvectl dns $interface | awk 'NR == 1 {print $NF}'); "
            "printf '%s\\n%s\\n%s\\n%s\\n' $interface $address $gateway $dns"
        ).splitlines()
        if len(network) != 4 or re.fullmatch(r"[A-Za-z0-9_.-]+", network[0]) is None:
            raise RuntimeError("guest did not expose one safe default network interface")
        try:
            ipaddress.ip_interface(network[1])
            ipaddress.ip_address(network[2])
            ipaddress.ip_address(network[3])
        except ValueError as error:
            raise RuntimeError("guest DHCP state is not a valid static configuration") from error
        interface, address, gateway, dns = network

        host_one = self.work / "runtime-one.nix"
        host_two = self.work / "runtime-two.nix"
        base = self.host_config.read_text(encoding="utf-8").rsplit("}", 1)[0]
        service = '''  aos.abilities.identity.operations.group.effects.qualification.input = {
    name = "qualification";
    requested_id = 2000;
  };
  aos.abilities.identity.operations.principal.effects.qualification = {
    after = [config.aos.abilities.identity.operations.group.effects.qualification.outputs.resource];
    input = {
      name = "qualification";
      requested_id = 2000;
      primary_group = config.aos.abilities.identity.operations.group.effects.qualification.outputs.name;
      home_directory = "/var/lib/qualification-user";
      login_access = "enabled";
      description = "Qualification operator";
    };
  };
  aos.abilities.configuration.operations.file.effects.qualification-user-key = {
    after = [config.aos.abilities.identity.operations.principal.effects.qualification.outputs.resource];
    input = {
      path = "/etc/ssh/authorized_keys/qualification";
      content = "__PUBLIC_KEY__\\n";
      mode = "0600";
      owner = config.aos.abilities.identity.operations.principal.effects.qualification.outputs.name;
      group = config.aos.abilities.identity.operations.group.effects.qualification.outputs.name;
    };
  };
  aos.abilities.filesystem.operations.directory.effects.qualification-home = {
    lifetime = "persistent";
    after = [config.aos.abilities.identity.operations.principal.effects.qualification.outputs.resource];
    input = {
      path = "/var/lib/qualification-user";
      mode = "0700";
      owner = config.aos.abilities.identity.operations.principal.effects.qualification.outputs.name;
      group = config.aos.abilities.identity.operations.group.effects.qualification.outputs.name;
    };
  };
  aos.services.qualification-nginx = {
    enable = true;
    lifecycle = {
      description = "Qualification persistent nginx workload";
      execution_model = "foreground";
      environment_files = [];
      condition = [];
      pre_start = [];
      start = [{
        executable.path = "/bin/nginx";
        executable.arguments = ["-c" "/var/lib/qualification/nginx.conf" "-g" "daemon off;"];
        ignore_failure = false;
      }];
      post_start = [];
      stop = [];
      post_stop = [];
      restart = "on-failure";
      restart_delay_millis = 1000;
      remain_after_exit = false;
      start_timeout_millis = 90000;
      stop_timeout_millis = 90000;
    };
    dependencies = {
      after = ["network.target"];
      before = [];
      requires = [];
      wants = [];
      wanted_by = ["multi-user.target"];
    };
    reload = {
      strategy = "command";
      completion = "command-exit";
      commands = [{
        executable.path = "/bin/nginx";
        executable.arguments = ["-c" "/var/lib/qualification/nginx.conf" "-s" "reload"];
        ignore_failure = false;
      }];
    };
  };
'''.replace(
            "__PUBLIC_KEY__",
            self.key.with_suffix(".pub").read_text(encoding="ascii").strip(),
        )
        dhcp_policy = '''  aos.networking = {
    hostName = "qualification-one";
    useDHCP = true;
  };
'''
        static_policy = f'''  aos.networking = {{
    hostName = "qualification-two";
    useDHCP = false;
    nameservers = [ "{dns}" ];
    interfaces.{json.dumps(interface)} = {{
      address = "{address}";
      gateway = "{gateway}";
      dns = "{dns}";
    }};
  }};
'''
        host_one.write_text(
            base
            + service
            + dhcp_policy
            + '  aos.abilities.configuration.operations.file.effects.qualification-generation.input = { path = "/etc/qualification-generation"; content = "one\\n"; };\n}\n'
        )
        host_two.write_text(
            base
            + service
            + static_policy
            + '  aos.abilities.configuration.operations.file.effects.qualification-generation.input = { path = "/etc/qualification-generation"; content = "two\\n"; };\n}\n'
        )
        machine.copy_to(host_one, "/run/runtime-one.nix")
        machine.copy_to(host_two, "/run/runtime-two.nix")
        machine.ssh(
            "apm config add /run/runtime-one.nix --name 10-runtime.nix "
            "--worktree /var/lib/aos/config/qualification-image; "
            "apm switch --worktree /var/lib/aos/config/qualification-image "
            "--eval-root /run/qualification-switch-one",
            timeout=600,
        )
        generation_one = self._native_profile_generation(machine)
        if not isinstance(generation_one, int) or generation_one < 1:
            raise RuntimeError("first configuration activation lacks a valid generation")
        machine.ssh('test "$(cat /proc/sys/kernel/hostname)" = qualification-one')
        operator_uid = machine.ssh("id -u", user="qualification").strip()
        if operator_uid != "2000":
            raise RuntimeError("named qualification user could not authenticate over SSH")
        self._assert_persistent_workload(machine)

        machine.ssh(
            "set -eu; "
            "cp /var/lib/qualification/nginx.conf /var/lib/qualification/nginx.good; "
            "printf 'invalid;\\n' >>/var/lib/qualification/nginx.conf; "
            "! nginx -t -c /var/lib/qualification/nginx.conf"
        )
        self._assert_persistent_workload(machine)
        machine.ssh(
            "set -eu; "
            "mv /var/lib/qualification/nginx.good /var/lib/qualification/nginx.conf; "
            "sed -i 's/X-AOS-Qualification initial/X-AOS-Qualification changed/' "
            "/var/lib/qualification/nginx.conf; "
            "nginx -t -c /var/lib/qualification/nginx.conf; "
            "systemctl reload qualification-nginx.service"
        )
        machine.ssh(
            "curl --fail --silent --dump-header - --output /dev/null "
            "http://localhost:8080/state | grep -Fi 'X-AOS-Qualification: changed'"
        )

        machine.ssh(
            "set -eu; printf '{ invalid = ; }\\n' >/run/invalid.nix; "
            "apm config replace 10-runtime.nix /run/invalid.nix "
            "--worktree /var/lib/aos/config/qualification-image; "
            "! apm switch --worktree /var/lib/aos/config/qualification-image "
            "--eval-root /run/qualification-switch-invalid"
        )
        self._assert_persistent_workload(machine)
        machine.ssh(
            "apm config replace 10-runtime.nix /run/runtime-two.nix "
            "--worktree /var/lib/aos/config/qualification-image; "
            "apm switch --worktree /var/lib/aos/config/qualification-image "
            "--eval-root /run/qualification-switch-two",
            timeout=600,
        )
        machine.wait_for_ssh(180)
        machine.ssh("grep -Fx two /etc/qualification-generation")
        machine.ssh(
            f'set -eu; test "$(cat /proc/sys/kernel/hostname)" = qualification-two; '
            f"ip -4 -o address show dev {shlex.quote(interface)} "
            f"| grep -F ' {address} '; "
            f"ip -4 route show default dev {shlex.quote(interface)} "
            f"| grep -F 'via {gateway}'; "
            f"resolvectl dns {shlex.quote(interface)} | grep -F {shlex.quote(dns)}"
        )
        machine.ssh(f"apm config rollback --generation {generation_one}", timeout=600)
        machine.wait_for_ssh(180)
        machine.ssh("grep -Fx one /etc/qualification-generation")
        machine.ssh('test "$(cat /proc/sys/kernel/hostname)" = qualification-one')

        machine.ssh(
            "set -eu; printf 'packages = []\\n' >/run/desired.toml; "
            "apm apply --system --from /run/desired.toml --yes",
            timeout=600,
        )
        machine.ssh("test ! -x /bin/nginx")
        machine.ssh(
            "set -eu; "
            "printf 'packages = [\"cryptsetup\", \"curl\", \"iproute2\", "
            "\"nginx\"]\\n' >/run/desired.toml; "
            "apm apply --system --from /run/desired.toml --yes",
            timeout=1200,
        )
        machine.ssh("systemctl restart qualification-nginx.service")
        self._assert_persistent_workload(machine)

    @classmethod
    def _native_package_runtime(cls, machine: VirtualMachine) -> str:
        """Selects the exact private runtime output admitted by the native image."""
        bundle = "/usr/lib/aos/host/deployment"
        packages = cls._read_remote_json(machine, bundle + "/packages.json")
        admission = cls._read_remote_json(machine, bundle + "/admission.json")
        roots = {root["storePath"] for root in admission["roots"]}
        runtime_roots = {
            artifact["outputs"]["packageRuntime"]
            for artifact in packages["artifacts"]
            if artifact["name"] == "aos" and "packageRuntime" in artifact["outputs"]
        }
        if len(runtime_roots) != 1 or not runtime_roots.issubset(roots):
            raise RuntimeError("native image lacks one exact admitted package runtime output")
        return next(iter(runtime_roots)) + "/bin/aos-package-runtime"

    @classmethod
    def _native_profile_generation(cls, machine: VirtualMachine) -> int:
        """Reads the checked committed generation through its admitted private helper."""
        executable = shlex.quote(cls._native_package_runtime(machine))
        generation = json.loads(
            machine.ssh(
                f"{executable} deployment-current --profile /var/lib/profiles/system --committed-during-recovery"
            )
        )["generation"]
        if type(generation) is not int or generation < 0:
            raise RuntimeError("native image profile lacks a committed generation")
        return generation

    def _assert_persistent_workload(self, machine: VirtualMachine) -> None:
        machine.ssh("systemctl is-active --quiet qualification-nginx.service")
        machine.ssh(
            "curl --fail --silent --show-error "
            "http://localhost:8080/state | grep -Fx acknowledged-payload"
        )
        machine.ssh(
            "curl --fail --silent --show-error "
            "--cacert /var/lib/qualification/cert.pem "
            "https://localhost:8443/state | grep -Fx acknowledged-payload"
        )
        machine.ssh("! curl --fail --silent https://localhost:8443/state")
        machine.ssh(
            "set -eu; ledger=/var/lib/qualification/operations; touch $ledger; "
            "expected=1; while read -r number observed; do "
            "test $number -eq $expected; "
            "wanted=$(printf 'acknowledged-payload:%s\\n' $number "
            "| sha256sum | cut -d ' ' -f1); test $observed = $wanted; "
            "expected=$((expected + 1)); done < $ledger; "
            "digest=$(printf 'acknowledged-payload:%s\\n' $expected "
            "| sha256sum | cut -d ' ' -f1); "
            "printf '%s %s\\n' $expected $digest >>$ledger; sync $ledger"
        )
        self.counts.workload_operations += 1

    @staticmethod
    def _exercise_verity_rejection(machine: VirtualMachine) -> None:
        machine.ssh(
            "set -eu; "
            "root_hash=$(sed -n 's/.* roothash=\\([^ ]*\\).*/\\1/p' /proc/cmdline); "
            "data=$(sed -n 's/.* systemd.verity_root_data=\\([^ ]*\\).*/\\1/p' "
            "/proc/cmdline); "
            "hash=$(sed -n 's/.* systemd.verity_root_hash=\\([^ ]*\\).*/\\1/p' "
            "/proc/cmdline); "
            "test -n \"$root_hash\"; test -b \"$data\"; test -b \"$hash\"; "
            "dd if=$data of=/var/tmp/qualification-root.img bs=4M status=none; "
            "dd if=$hash of=/var/tmp/qualification-root.verity bs=4M status=none; "
            "veritysetup verify /var/tmp/qualification-root.img "
            "/var/tmp/qualification-root.verity $root_hash; "
            "original=$(od -An -tu1 -j1024 -N1 /var/tmp/qualification-root.img); "
            "set -- $original; if test $1 -eq 0; then changed='\\001'; "
            "else changed='\\000'; fi; "
            "printf $changed | dd of=/var/tmp/qualification-root.img "
            "bs=1 seek=1024 conv=notrunc status=none; "
            "! veritysetup verify /var/tmp/qualification-root.img "
            "/var/tmp/qualification-root.verity $root_hash; "
            "rm /var/tmp/qualification-root.img /var/tmp/qualification-root.verity",
            timeout=600,
        )

    @staticmethod
    def _exercise_pressure(machine: VirtualMachine) -> None:
        machine.ssh(
            "set -eu; mkdir -p /var/lib/qualification/pressure; "
            "while test $(df -Pm /var | awk 'NR == 2 {print $4}') -gt 96; do "
            "dd if=/dev/zero "
            "of=/var/lib/qualification/pressure/$(date +%s%N) "
            "bs=1M count=64 status=none || break; done; "
            "! dd if=/dev/zero "
            "of=/var/lib/qualification/pressure/exhaust "
            "bs=1M count=256 status=none; "
            "rm -rf /var/lib/qualification/pressure; sync",
            timeout=1200,
        )
        machine.ssh(
            "set -eu; ! systemd-run --quiet --wait --collect -p MemoryMax=32M "
            "bash -c 'dd if=/dev/zero of=/dev/shm/qualification-memory "
            "bs=1M count=128 status=none; sleep 2'; "
            "rm -f /dev/shm/qualification-memory",
            timeout=180,
        )
