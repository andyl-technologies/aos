##! End-to-end Firecracker VM test for AOS local sandbox store isolation
##! (`aos-sbx-store`), live closure mount propagation, GC-root protection,
##! and strictly in-sandbox local Nix store isolation (zero host `nix-daemon` proxy).
{
  lib,
  pkgs,
  mkSystem,
  testing,
}: let
  sandboxSystem = mkSystem {
    modules = [
      ../../systems/_server-vm.nix
      {
        aos.sandbox = {
          enable = true;
          sandboxes.declared-worker = {
            autoStart = true;
            memory = 536870912;
            cpu = 200;
            tasks = 256;
            disk = 268435456;
            roots = [pkgs.socat];
            configuration = ''
              { ... }: {
                aos.abilities.configuration.operations.file.effects.declared-worker-motd.input = {
                  path = "/etc/declared-worker-motd";
                  content = "declared-host-sandbox-ok\n";
                  mode = "0644";
                };
                aos.users.groups.declgrp.gid = 2300;
                aos.users.users.decluser = {
                  uid = 2300;
                  group = "declgrp";
                  home = "/var/empty";
                  shell = "/bin/bash";
                  description = "Declared Host Sandbox User";
                };
              }
            '';
          };
        };
        environment.systemPackages = [
          pkgs.gawk
          pkgs.nix
          pkgs.socat
        ];
      }
    ];
    systemName = "server-sandbox-store";
  };

  sandboxBase = "${pkgs.aos-sandbox-base}";
  bashPkg = "${pkgs.bash}";
  coreutilsPkg = "${pkgs.coreutils}";
  gawkPkg = "${pkgs.gawk}";
  nixPkg = "${pkgs.nix}";
  socatPkg = "${pkgs.socat}";
in
  testing.mkVMTest {
    name = "sandbox-store";
    system = sandboxSystem;
    memory = 2048;
    timeout = 540;
    kernelParams = ["earlycon=uart,io,0x3f8"];
    extraDisks = [{sizeMiB = 768;}];
    testScript = ''
      import json
      import shlex
      import textwrap

      SANDBOX_BASE = ${builtins.toJSON sandboxBase}
      BASH_PKG = ${builtins.toJSON bashPkg}
      COREUTILS_PKG = ${builtins.toJSON coreutilsPkg}
      GAWK_PKG = ${builtins.toJSON gawkPkg}
      NIX_PKG = ${builtins.toJSON nixPkg}
      SOCAT_PKG = ${builtins.toJSON socatPkg}

      USERS = {
          "alice": (1000, 100, "100,960", "/var/home/alice"),
      }

      def _as_cmd(user, cmd):
          uid, gid, groups, home = USERS[user]
          return (
              f"env HOME={shlex.quote(home)} USER={shlex.quote(user)} "
              f"setpriv --reuid={uid} --regid={gid} --groups={groups} "
              f"/bin/sh -c {shlex.quote(cmd)}"
          )

      def run_as(user, cmd, timeout=30):
          return vm.succeed(_as_cmd(user, cmd), timeout=timeout)

      def fail_as(user, cmd):
          return vm.fail(_as_cmd(user, cmd))

      # 1. Provision user, XFS /var/lib/aos-sandbox, and a live multi-user host nix-daemon.
      vm.succeed(textwrap.dedent(f"""
          set -eu
          mkdir -p /var/home/alice
          grep -q '^alice:' /etc/passwd || echo 'alice:x:1000:100:Alice:/var/home/alice:/bin/sh' >> /etc/passwd
          grep -q '^alice:' /etc/shadow || echo 'alice:!*::0:99999:7:::' >> /etc/shadow
          sed -i 's/^aos-sandbox-users:x:\\([0-9]*\\):.*/aos-sandbox-users:x:\\1:alice/' /etc/group
          chown 1000:100 /var/home/alice

          # Start host nix-daemon (used by aos-sbx-store for host GC-root registration; never exposed to sandboxes).
          mkdir -p /etc/nix /nix/var/nix/daemon-socket /nix/var/nix/gcroots/auto
          printf '%s\n' \
            'experimental-features = nix-command' \
            'trusted-users = root' \
            'allowed-users = *' \
            'sandbox = false' \
            'build-users-group =' > /tmp/sandbox-nix.conf
          if [ -e /etc/nix/nix.conf ]; then
            mount --bind /tmp/sandbox-nix.conf /etc/nix/nix.conf
          else
            cp /tmp/sandbox-nix.conf /etc/nix/nix.conf
          fi
          NIX_CONFIG= {NIX_PKG}/bin/nix-daemon >/tmp/nix-daemon.log 2>&1 &
          for i in $(seq 1 100); do
            if NIX_CONFIG= NIX_REMOTE=daemon {NIX_PKG}/bin/nix store ping >/dev/null 2>&1; then
              break
            fi
            sleep 0.1
          done
          NIX_CONFIG= NIX_REMOTE=daemon {NIX_PKG}/bin/nix store ping

          # Keep the running VM system and host os-release rooted so nix-collect-garbage
          # only sweeps the unrooted test victim path.
          for p in /run/current-system /etc/os-release /usr/lib/os-release; do
            if [ -e "$p" ]; then
              target=$(readlink -f "$p")
              case "$target" in
                /nix/store/*) ln -sfn "$target" "/nix/var/nix/gcroots/host-$(basename "$p")" ;;
              esac
            fi
          done

          systemctl stop aos-sandboxd.service || true
          modprobe xfs || true
          mkfs.xfs -f -m reflink=1,crc=1 /dev/vdb
          mkdir -p /var/lib/aos-sandbox
          mount -t xfs -o prjquota /dev/vdb /var/lib/aos-sandbox
          chmod 0700 /var/lib/aos-sandbox

          systemctl start aos-sbx-gateway.service
          systemctl start aos-sbx-dns.service
          systemctl start systemd-journald@aos-audit.socket
          systemctl start systemd-journald@aos-sandbox.socket
          systemctl start aos-sandboxd.socket
          systemctl start aos-sandboxd.service
      """).strip())

      vm.wait_until_succeeds("systemctl is-active --quiet aos-sandboxd.service")

      # 2. Create a sandbox with no extra `--root` flags (systemd + nix + apm come from base root tree).
      sbx_id = int(run_as(
          "alice",
          f"aos-sandbox create alpha --base {shlex.quote(SANDBOX_BASE)} "
          "--disk 256M --memory 512M --cpu 200 --tasks 256",
      ).strip())
      try:
          run_as("alice", "aos-sandbox start alpha", timeout=90)
      except Exception:
          print("=== systemctl status aos-sandbox-1.service ===")
          print(vm.execute("systemctl status aos-sandbox-1.service --no-pager || true")[1])
          print("=== journalctl --namespace=aos-sandbox ===")
          print(vm.execute("journalctl --namespace=aos-sandbox --no-pager -n 80 || true")[1])
          raise

      # Verify NO host nix-daemon proxy unit exists on the host!
      vm.fail(f"systemctl is-active --quiet aos-sandbox-{sbx_id}-nix.service")

      # 2b. Verify guest PID 1 IS systemd and system reached clean `running` state!
      pid1_comm = run_as("alice", "aos-sandbox exec alpha -- cat /proc/1/comm").strip()
      assert pid1_comm == "systemd", f"expected guest PID 1 systemd, got {pid1_comm!r}"
      rc, sys_state_raw, _ = vm.execute(_as_cmd("alice", "aos-sandbox exec alpha -- systemctl is-system-running"))
      sys_state = (sys_state_raw.decode() if isinstance(sys_state_raw, bytes) else sys_state_raw).strip()
      if sys_state != "running":
          print("=== guest systemctl --failed ===")
          print(vm.execute(_as_cmd("alice", "aos-sandbox exec alpha -- systemctl --failed --no-pager || true"))[1])
          print("=== guest systemctl list-units --all ===")
          print(vm.execute(_as_cmd("alice", "aos-sandbox exec alpha -- systemctl list-units --all --no-pager || true"))[1])
          print("=== guest journalctl ===")
          print(vm.execute(_as_cmd("alice", "aos-sandbox exec alpha -- journalctl --no-pager -n 60 || true"))[1])
          print("=== host aos-sandbox journal ===")
          print(vm.execute("journalctl --namespace=aos-sandbox --no-pager -n 60 || true")[1])
      assert sys_state == "running", f"expected guest systemd running, got {sys_state!r}"

      # Verify in-sandbox `nix-daemon.socket` is listening inside the sandbox.
      sock_state = run_as("alice", "aos-sandbox exec alpha -- systemctl is-active nix-daemon.socket").strip()
      assert sock_state == "active", sock_state
      run_as("alice", "aos-sandbox exec alpha -- test -S /nix/var/nix/daemon-socket/socket")

      # 2c. Multi-user guest services via `systemctl` (custom service running as `User=sandbox`).
      run_as(
          "alice",
          "aos-sandbox exec alpha -- /bin/sh -c '"
          "cat > /etc/systemd/system/sandbox-worker.service << \"UNIT\"\n"
          "[Unit]\n"
          "Description=Custom unprivileged guest worker\n\n"
          "[Service]\n"
          "Type=oneshot\n"
          "RemainAfterExit=yes\n"
          "User=sandbox\n"
          "Group=sandbox\n"
          "ExecStart=/bin/sh -c \"id -u > /home/sandbox/worker.uid && id -g > /home/sandbox/worker.gid\"\n"
          "UNIT\n"
          "systemctl daemon-reload && systemctl start sandbox-worker.service'",
      )
      assert run_as("alice", "aos-sandbox exec alpha -- systemctl is-active sandbox-worker.service").strip() == "active"
      assert run_as("alice", "aos-sandbox exec alpha -- cat /home/sandbox/worker.uid").strip() == "1000"
      assert run_as("alice", "aos-sandbox exec alpha -- cat /home/sandbox/worker.gid").strip() == "1000"

      # 2d. Native AOS abilities/effects runtime: D-Bus, aos-container-startup, live
      #     `apm config add` + `apm config apply` (file + user/group + systemd service) + rollback!
      assert run_as("alice", "aos-sandbox exec alpha -- systemctl is-active dbus.service").strip() == "active"
      assert run_as("alice", "aos-sandbox exec alpha -- systemctl is-active aos-container-startup.service").strip() == "active"
      run_as("alice", "aos-sandbox exec alpha -- test -f /run/aos/container-service-ready")

      native_cfg = textwrap.dedent(f"""
          {{ ... }}: {{
            aos.abilities.configuration.operations.file.effects.sandbox-motd.input = {{
              path = "/etc/sandbox-native-motd";
              content = "native-abilities-v1\\n";
              mode = "0644";
            }};
            aos.users.groups.appgrp.gid = 2100;
            aos.users.users.appuser = {{
              uid = 2100;
              group = "appgrp";
              home = "/var/empty";
              shell = "/bin/bash";
              description = "Native Abilities Demo User";
            }};
            aos.services.demo-echo = {{
              enable = true;
              service = "demo-echo";
              lifecycle = {{
                description = "Native Abilities Demo Service";
                execution_model = "oneshot";
                environment_files = [];
                condition = [];
                pre_start = [];
                start = [
                  {{
                    executable = {{
                      path = "{BASH_PKG}/bin/bash";
                      arguments = ["-c" "printf 'demo-service-ran\\n' > /run/demo-echo.stamp"];
                    }};
                    ignore_failure = false;
                  }}
                ];
                post_start = [];
                stop = [];
                post_stop = [];
                restart = "never";
                restart_delay_millis = 0;
                configuration_change_action = "restart";
                remain_after_exit = true;
                start_timeout_millis = 30000;
                stop_timeout_millis = 30000;
              }};
              dependencies = {{
                after = [];
                before = [];
                requires = [];
                wants = [];
                required_mounts = [];
              }};
              isolation = {{
                privilege = "privileged";
                filesystem = "host";
                home_access = "host";
                network = "host";
                process_visibility = "host";
                termination_scope = "all-processes";
                temporary_directory = "shared";
                devices = [];
                host_paths = [];
                permit_core_dumps = true;
              }};
            }};
          }}
      """).strip()
      run_as(
          "alice",
          f"aos-sandbox exec alpha -- /bin/sh -c {shlex.quote('cat > /tmp/demo.nix << \"NIXEOF\"\n' + native_cfg + '\nNIXEOF')}",
      )
      try:
          run_as("alice", "aos-sandbox exec alpha -- apm config add /tmp/demo.nix --name 10-demo.nix")
          run_as("alice", "aos-sandbox exec alpha -- apm config apply", timeout=120)
      except Exception:
          print("=== guest apm config apply failure diagnostics ===")
          print(vm.execute(_as_cmd("alice", "aos-sandbox exec alpha -- systemctl status dbus.service aos-container-startup.service --no-pager || true"))[1])
          print(vm.execute(_as_cmd("alice", "aos-sandbox exec alpha -- journalctl --no-pager -n 80 || true"))[1])
          raise

      assert run_as("alice", "aos-sandbox exec alpha -- cat /etc/sandbox-native-motd").strip() == "native-abilities-v1"
      assert run_as("alice", "aos-sandbox exec alpha -- id -u appuser").strip() == "2100"
      assert run_as("alice", "aos-sandbox exec alpha -- id -g appuser").strip() == "2100"
      assert run_as("alice", "aos-sandbox exec alpha -- systemctl is-active demo-echo.service").strip() == "active"
      assert run_as("alice", "aos-sandbox exec alpha -- cat /run/demo-echo.stamp").strip() == "demo-service-ran"

      # Roll back live configuration atomically to generation 1!
      run_as("alice", "aos-sandbox exec alpha -- apm config rollback --generation 1", timeout=120)
      fail_as("alice", "aos-sandbox exec alpha -- test -e /etc/sandbox-native-motd")
      fail_as("alice", "aos-sandbox exec alpha -- systemctl is-active --quiet demo-echo.service")

      # 3. Closure isolation: `nix` is visible inside `/nix/store`, while `gawk` and `socat` are NOT!
      run_as("alice", "aos-sandbox exec alpha -- nix-store --version")
      fail_as("alice", f"aos-sandbox exec alpha -- test -e {shlex.quote(GAWK_PKG)}")
      fail_as("alice", f"aos-sandbox exec alpha -- test -e {shlex.quote(SOCAT_PKG)}")

      # 4. Live `store add`: propagate `gawk` and its closure into the ALREADY-RUNNING sandbox!
      run_as("alice", f"aos-sandbox store add alpha {shlex.quote(GAWK_PKG)}")
      gawk_out = run_as(
          "alice",
          f"aos-sandbox exec alpha -- {shlex.quote(GAWK_PKG)}/bin/awk 'BEGIN {{ print \"live-ok\" }}'",
      ).strip()
      assert gawk_out == "live-ok", gawk_out
      # `socat` is still invisible!
      fail_as("alice", f"aos-sandbox exec alpha -- test -e {shlex.quote(SOCAT_PKG)}")

      # 5. GC-root safety: add an unrooted host store path, attach to sandbox, run GC -> survives!
      victim = vm.succeed(
          f"printf 'keep-me-alive\\n' > /tmp/gc-victim.txt && "
          f"NIX_REMOTE=daemon {NIX_PKG}/bin/nix-store --add /tmp/gc-victim.txt"
      ).strip()
      run_as("alice", f"aos-sandbox store add alpha {shlex.quote(victim)}")
      assert run_as("alice", f"aos-sandbox exec alpha -- cat {shlex.quote(victim)}").strip() == "keep-me-alive"

      vm.succeed(f"NIX_REMOTE=daemon {NIX_PKG}/bin/nix-collect-garbage >/dev/null 2>&1 || true")
      vm.succeed(f"test -e {shlex.quote(victim)}")
      assert run_as("alice", f"aos-sandbox exec alpha -- cat {shlex.quote(victim)}").strip() == "keep-me-alive"

      # 6. Live `store remove`: unmount referrer-first & drop GC root -> disappears immediately and GC reclaims!
      run_as("alice", f"aos-sandbox store remove alpha {shlex.quote(victim)}")
      fail_as("alice", f"aos-sandbox exec alpha -- test -e {shlex.quote(victim)}")
      vm.succeed(f"NIX_REMOTE=daemon {NIX_PKG}/bin/nix-collect-garbage >/dev/null 2>&1")
      vm.fail(f"test -e {shlex.quote(victim)}")

      # 7. In-sandbox local Nix store operations & strict host isolation:
      #    a) Read-only query (`--query --requisites`) works against seeded local DB.
      reqs = run_as(
          "alice",
          f"aos-sandbox exec --env HOME=/tmp alpha -- "
          f"{shlex.quote(NIX_PKG)}/bin/nix-store --query --requisites {shlex.quote(GAWK_PKG)}",
      )
      assert GAWK_PKG in reqs, reqs

      #    b) Real multi-derivation `nix-build` as unprivileged `sandbox` user (UID 1000)
      #       talking to in-sandbox `nix-daemon` with `sandbox = true`, `sandbox-fallback = false`,
      #       and `build-users-group = nixbld`. Proves real per-derivation mount/net/pid
      #       sub-sandboxing, `nixbld` UID isolation, and zero host `/nix/store` mutation!
      dep_script = (
          'export PATH="$coreutils/bin"; '
          'uid="$(id -u)"; '
          'read inner outer len < /proc/self/uid_map; '
          'if [ "$uid" -ne 1000 ] || [ "$inner" -ne 1000 ] || [ "$outer" -lt 30001 ] || [ "$outer" -gt 30032 ]; then '
          'echo "unexpected nixbld uid_map: uid=$uid map=$inner:$outer:$len" >&2; exit 1; fi; '
          'if [ -e /work ] || [ -e /etc/aos-sandbox-roots ]; then '
          'echo "sandbox = true isolation failed" >&2; exit 1; fi; '
          'printf "dep-ok-uid-%s" "$outer" > "$out"'
      )
      app_script = (
          'export PATH="$coreutils/bin"; '
          'printf "%s+app-ok\\n" "$(cat "$dep")" > "$out"'
      )
      build_expr = textwrap.dedent(f"""
          let
            system = builtins.currentSystem;
            bash = (builtins.storePath "{BASH_PKG}") + "/bin/bash";
            coreutils = builtins.storePath "{COREUTILS_PKG}";
            dep = derivation {{
              name = "sandbox-dep";
              inherit system coreutils;
              builder = bash;
              args = ["-eu" "-c" {json.dumps(dep_script)}];
            }};
          in
            derivation {{
              name = "sandbox-app";
              inherit system coreutils dep;
              builder = bash;
              args = ["-eu" "-c" {json.dumps(app_script)}];
            }}
      """).strip()
      run_as(
          "alice",
          f"aos-sandbox exec alpha -- /bin/sh -c {shlex.quote('cat > /home/sandbox/build.nix << \"NIXEOF\"\n' + build_expr + '\nNIXEOF\nchown 1000:1000 /home/sandbox/build.nix')}",
      )
      try:
          built_out = run_as(
              "alice",
              "aos-sandbox exec --user 1000 --group 1000 "
              "--env HOME=/home/sandbox --env NIX_REMOTE=daemon alpha -- "
              'nix-build /home/sandbox/build.nix --option substituters "" --no-out-link',
          ).strip().splitlines()[-1]
      except Exception:
          print("=== guest nix-daemon status & journal ===")
          print(vm.execute(_as_cmd("alice", "aos-sandbox exec alpha -- systemctl status nix-daemon.service --no-pager || true"))[1])
          print(vm.execute(_as_cmd("alice", "aos-sandbox exec alpha -- journalctl -u nix-daemon.service --no-pager -n 60 || true"))[1])
          raise
      assert built_out.startswith("/nix/store/") and built_out.endswith("-sandbox-app"), built_out
      built_content = run_as("alice", f"aos-sandbox exec alpha -- cat {shlex.quote(built_out)}").strip()
      assert built_content.startswith("dep-ok-uid-300") and built_content.endswith("+app-ok"), built_content
      # Confirm in-sandbox nix-daemon ran inside the sandbox and NEVER touched host `/nix/store`!
      assert run_as("alice", "aos-sandbox exec alpha -- systemctl is-active nix-daemon.service").strip() == "active"
      vm.fail(f"test -e {shlex.quote(built_out)}")

      # 8. Clean SIGRTMIN+3 stop & restart preserves both lower roots and local `/nix/store` builds!
      run_as("alice", "aos-sandbox stop alpha")
      run_as("alice", "aos-sandbox start alpha", timeout=90)
      assert run_as("alice", "aos-sandbox exec alpha -- cat /proc/1/comm").strip() == "systemd"
      assert run_as("alice", "aos-sandbox exec alpha -- systemctl is-system-running").strip() == "running"
      assert run_as("alice", f"aos-sandbox exec alpha -- cat {shlex.quote(built_out)}").strip() == built_content
      gawk_after = run_as(
          "alice",
          f"aos-sandbox exec alpha -- {shlex.quote(GAWK_PKG)}/bin/awk 'BEGIN {{ print \"restarted-ok\" }}'",
      ).strip()
      assert gawk_after == "restarted-ok", gawk_after
      run_as("alice", "aos-sandbox stop alpha")
      run_as("alice", "aos-sandbox remove alpha")

      # 9. First-boot cloud-init-style `--config` Nix layering + hot runtime overlay + `--config` update!
      cloud_v1 = textwrap.dedent("""
          { ... }: {
            aos.abilities.configuration.operations.file.effects.cloud-motd.input = {
              path = "/etc/first-boot-motd";
              content = "cloud-init-v1\\n";
              mode = "0644";
            };
            aos.users.groups.cloudgrp.gid = 2200;
            aos.users.users.clouduser = {
              uid = 2200;
              group = "cloudgrp";
              home = "/var/empty";
              shell = "/bin/bash";
              description = "First-Boot Layered User";
            };
          }
      """).strip() + "\n"
      cloud_v2 = textwrap.dedent("""
          { ... }: {
            aos.abilities.configuration.operations.file.effects.cloud-motd.input = {
              path = "/etc/first-boot-motd";
              content = "cloud-init-v2\\n";
              mode = "0644";
            };
            aos.users.groups.cloudgrp.gid = 2200;
            aos.users.users.clouduser = {
              uid = 2200;
              group = "cloudgrp";
              home = "/var/empty";
              shell = "/bin/bash";
              description = "First-Boot Layered User";
            };
          }
      """).strip() + "\n"
      runtime_overlay = textwrap.dedent("""
          { ... }: {
            aos.abilities.configuration.operations.file.effects.runtime-overlay.input = {
              path = "/etc/runtime-overlay-motd";
              content = "runtime-overlay-ok\\n";
              mode = "0644";
            };
          }
      """).strip() + "\n"
      run_as("alice", f"cat > /tmp/cloud-v1.nix <<'NIX'\n{cloud_v1}NIX\n")
      run_as("alice", f"cat > /tmp/cloud-v2.nix <<'NIX'\n{cloud_v2}NIX\n")

      run_as(
          "alice",
          f"aos-sandbox create layered --base {shlex.quote(SANDBOX_BASE)} "
          "--disk 256M --memory 512M --cpu 200 --tasks 256 "
          "--config /tmp/cloud-v1.nix",
      )
      st_layered = json.loads(run_as("alice", "aos-sandbox status --json layered"))
      assert st_layered.get("configModules") == ["00-host-00-cloud-v1.nix"], st_layered

      # First start must converge `/run/host/config` BEFORE `aos-sandbox start` returns!
      run_as("alice", "aos-sandbox start layered", timeout=150)
      assert run_as("alice", "aos-sandbox exec layered -- systemctl is-system-running").strip() == "running"
      assert run_as("alice", "aos-sandbox exec layered -- systemctl is-active aos-sandbox-config.service").strip() == "active"
      assert run_as("alice", "aos-sandbox exec layered -- cat /etc/first-boot-motd").strip() == "cloud-init-v1"
      assert run_as("alice", "aos-sandbox exec layered -- id -u clouduser").strip() == "2200"
      assert run_as("alice", "aos-sandbox exec layered -- id -g clouduser").strip() == "2200"
      receipt_v1 = run_as("alice", "aos-sandbox exec layered -- cat /var/lib/apm/sandbox-config-adopted.sha256").strip()
      assert len(receipt_v1) == 64, receipt_v1

      # Layer an interactive runtime config module ON TOP of the host-provided first-boot config.
      run_as(
          "alice",
          "aos-sandbox exec layered -- /bin/sh -c "
          + shlex.quote(
              f"cat > /tmp/runtime-overlay.nix <<'NIX'\n{runtime_overlay}NIX\n"
              "apm config add /tmp/runtime-overlay.nix --name 60-runtime-overlay.nix && "
              "apm config apply"
          ),
          timeout=120,
      )
      assert run_as("alice", "aos-sandbox exec layered -- cat /etc/runtime-overlay-motd").strip() == "runtime-overlay-ok"
      assert run_as("alice", "aos-sandbox exec layered -- cat /etc/first-boot-motd").strip() == "cloud-init-v1"

      # Update host `--config` via `configure` + restart: host module updates to v2,
      # while the interactive runtime module `60-runtime-overlay.nix` is preserved!
      run_as("alice", "aos-sandbox stop layered")
      run_as("alice", "aos-sandbox configure layered --config /tmp/cloud-v2.nix")
      run_as("alice", "aos-sandbox start layered", timeout=150)
      assert run_as("alice", "aos-sandbox exec layered -- cat /etc/first-boot-motd").strip() == "cloud-init-v2"
      assert run_as("alice", "aos-sandbox exec layered -- cat /etc/runtime-overlay-motd").strip() == "runtime-overlay-ok"
      receipt_v2 = run_as("alice", "aos-sandbox exec layered -- cat /var/lib/apm/sandbox-config-adopted.sha256").strip()
      assert receipt_v2 != receipt_v1 and len(receipt_v2) == 64, (receipt_v1, receipt_v2)

      # Second restart with unchanged config takes the SHA-256 fast path cleanly.
      run_as("alice", "aos-sandbox stop layered")
      run_as("alice", "aos-sandbox start layered", timeout=90)
      assert run_as("alice", "aos-sandbox exec layered -- cat /etc/first-boot-motd").strip() == "cloud-init-v2"
      run_as("alice", "aos-sandbox stop layered")
      run_as("alice", "aos-sandbox remove layered")

      # 10. Declarative host-side sandbox (`aos.sandbox.sandboxes.declared-worker`) via `aos-sandbox-reconcile.service`!
      vm.succeed("systemctl start aos-sandbox-reconcile.service", timeout=180)
      assert vm.succeed("aos-sandbox exec declared-worker -- systemctl is-system-running").strip() == "running"
      assert vm.succeed("aos-sandbox exec declared-worker -- cat /etc/declared-worker-motd").strip() == "declared-host-sandbox-ok"
      assert vm.succeed("aos-sandbox exec declared-worker -- id -u decluser").strip() == "2300"
      assert vm.succeed("aos-sandbox exec declared-worker -- id -g decluser").strip() == "2300"
      socat_out = vm.succeed(f"aos-sandbox exec declared-worker -- {shlex.quote(SOCAT_PKG)}/bin/socat -V")
      assert "socat" in socat_out, socat_out

      # Re-running `aos-sandbox-reconcile.service` is completely idempotent.
      vm.succeed("systemctl restart aos-sandbox-reconcile.service", timeout=90)
      assert vm.succeed("aos-sandbox exec declared-worker -- cat /etc/declared-worker-motd").strip() == "declared-host-sandbox-ok"
    '';
  }
