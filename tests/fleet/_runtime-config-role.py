"""Host-selected role closure activation acceptance script."""

import json
import textwrap


runtime.wait_until_succeeds(
    "systemctl is-active --quiet aos-activate.service", timeout=300
)
runtime.wait_until_succeeds(
    "systemctl is-active --quiet sshd.service", timeout=120
)
runtime.wait_until_succeeds(
    "systemctl is-active --quiet chronyd.service", timeout=120
)
runtime.succeed("test -d /var/empty")
runtime.succeed("test -d /var/lib/chrony")
runtime.succeed("test -d /var/log/chrony")
runtime.succeed("test -d /run/chrony")

profile = "/var/lib/profiles/system"
generation = json.loads(runtime.succeed(
    f"{RUNTIME} deployment-current --profile {profile} --committed-during-recovery"
))["generation"]
descriptor = json.loads(runtime.succeed(f"cat {profile}/gen-{generation}/evaluation.json"))
marker = json.loads(runtime.succeed(f"cat {profile}/gen-{generation}/native-deployment.json"))
assert descriptor["scope"] == ["profile", "system"], descriptor
assert descriptor["runtimeConfiguration"], descriptor
roots = {artifact["path"] for artifact in descriptor["packages"]["artifacts"]}
for module in descriptor["packages"]["modules"]:
    roots.add(module["artifacts"]["package"]["path"])
    roots.update(artifact["path"] for artifact in module["artifacts"]["dependencies"].values())
expected = {OPENSSH: "sshd.service", CHRONY: "chronyd.service"}
for store_path, unit in expected.items():
    assert store_path in roots, (store_path, roots)
    runtime.succeed(f"test -d {store_path}")
    assert store_path in runtime.succeed(f"systemctl cat {unit}"), unit

# Role policy is live but did not mutate the golden-image storage
# boundary or conscript feature payloads onto the login PATH.
runtime.succeed("read value < /proc/sys/vm/swappiness; test \"$value\" = 10")
runtime.succeed("read value < /proc/sys/vm/vfs_cache_pressure; test \"$value\" = 200")
runtime.fail("command -v chronyd")
runtime.fail("command -v sshd")

# A malformed tmpfiles rule fails its native prerequisite before the
# new daemon starts. The previous committed role remains authoritative.
runtime.succeed("mkdir -p /run/aos-tmpfiles-fault")
tmpfiles_fault_cmd = (
    textwrap.dedent(r"""
    cat > /run/aos-tmpfiles-fault/host.nix <<'MODULE'
    { config, ... }: {
      aos.roles.edge.enable = true;
      aos.abilities.configuration.operations.file.effects.tmpfiles-fault.input = {
        path = "/etc/tmpfiles.d/aos-test-invalid.conf";
        content = "d /run/aos-invalid-mode not-a-mode root root -\n";
        mode = "0644";
      };
      aos.services.aos-tmpfiles-fault-canary = {
        enable = true;
        activationAfter = [ config.aos.abilities.configuration.operations.file.effects.tmpfiles-fault.outputs.resource ];
        lifecycle = {
          description = "Reject invalid ownership before starting a new daemon";
          execution_model = "oneshot";
          environment_files = [];
          condition = [];
          pre_start = [{
            executable = {
              path = "@SYSTEMD@/bin/systemd-tmpfiles";
              arguments = [ "--create" "/etc/tmpfiles.d/aos-test-invalid.conf" ];
            };
            ignore_failure = false;
          }];
          start = [{ executable = { path = "@COREUTILS@/bin/touch"; arguments = [ "/run/aos-tmpfiles-fault-canary" ]; }; ignore_failure = false; }];
          post_start = [];
          stop = [];
          post_stop = [];
          restart = "never";
          restart_delay_millis = 0;
          configuration_change_action = "restart";
          remain_after_exit = true;
          start_timeout_millis = 30000;
          stop_timeout_millis = 30000;
        };
      };
    }
    MODULE
    """)
    .replace("@SYSTEMD@", SYSTEMD)
    .replace("@COREUTILS@", COREUTILS)
)
runtime.succeed(tmpfiles_fault_cmd)
status, stdout, stderr = runtime.execute(
    f"{APM} switch --worktree /run/aos-tmpfiles-fault",
    timeout=600,
)
assert status != 0, (status, stdout, stderr)
current = json.loads(runtime.succeed(
    f"{RUNTIME} deployment-current --profile {profile} --committed-during-recovery"
))["generation"]
assert current == generation, (current, generation)
assert json.loads(runtime.succeed(f"cat {profile}/gen-{current}/native-deployment.json")) == marker
runtime.fail("test -e /run/aos-tmpfiles-fault-canary")
runtime.fail("systemctl is-active --quiet aos-tmpfiles-fault-canary.service")
runtime.succeed("systemctl is-active --quiet sshd.service")
runtime.succeed("systemctl is-active --quiet chronyd.service")
