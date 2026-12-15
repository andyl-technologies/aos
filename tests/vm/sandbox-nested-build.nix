##! End-to-end VM test for hierarchical nested sandboxes, ephemeral direct-PID-1
##! build workers, measured spawn latency, and zero-`nix-daemon` `aos-build-broker`
##! realizations inside a nested sandbox.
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
          capacity = 32;
          maxPerUser = 16;
          buildBroker = {
            enable = true;
            retireHostNixDaemon = true;
          };
        };
        environment.systemPackages = [
          pkgs.bash
          pkgs.coreutils
          pkgs.nix
        ];
      }
    ];
    systemName = "server-sandbox-nested-build";
  };

  sandboxBase = "${pkgs.aos-sandbox-base}";
  aosSandboxPkg = "${pkgs.aos-sandbox}";
  bashPkg = "${pkgs.bash}";
  coreutilsPkg = "${pkgs.coreutils}";
  nixPkg = "${pkgs.nix}";
in
  testing.mkVMTest {
    name = "sandbox-nested-build";
    system = sandboxSystem;
    memory = 2048;
    timeout = 540;
    kernelParams = ["earlycon=uart,io,0x3f8"];
    extraDisks = [{sizeMiB = 1024;}];
    testScript = ''
      import json
      import shlex
      import statistics
      import textwrap
      import time

      SANDBOX_BASE = ${builtins.toJSON sandboxBase}
      AOS_SANDBOX_PKG = ${builtins.toJSON aosSandboxPkg}
      BASH_PKG = ${builtins.toJSON bashPkg}
      COREUTILS_PKG = ${builtins.toJSON coreutilsPkg}
      NIX_PKG = ${builtins.toJSON nixPkg}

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

      def run_as(user, cmd, timeout=60):
          return vm.succeed(_as_cmd(user, cmd), timeout=timeout)

      def fail_as(user, cmd, timeout=30):
          return vm.fail(_as_cmd(user, cmd), timeout=timeout)

      # 1. Provision user alice and XFS state pool (NO host nix-daemon!).
      vm.succeed(r"""
          set -eu
          mkdir -p /var/home/alice
          if ! grep -q '^alice:' /etc/passwd; then
              printf 'alice:x:1000:100:Alice:/var/home/alice:/bin/sh\n' >> /etc/passwd
          fi
          if ! grep -q '^alice:' /etc/shadow; then
              printf 'alice:!*::0:99999:7:::\n' >> /etc/shadow
          fi
          sed -i 's/^aos-sandbox-users:x:\([0-9]*\):.*/aos-sandbox-users:x:\1:alice/' /etc/group
          chown -R 1000:100 /var/home/alice

          DEV=""
          for cand in /dev/vdb /dev/vdc /dev/sdb; do
              if [ -b "$cand" ]; then
                  DEV="$cand"
                  break
              fi
          done
          test -n "$DEV"
          mkfs.xfs -f "$DEV"
          mkdir -p /var/lib/aos-sandbox
          mount -t xfs -o prjquota "$DEV" /var/lib/aos-sandbox
          chmod 0711 /var/lib/aos-sandbox
          systemctl restart aos-sandboxd.socket aos-sandboxd.service
      """)

      # Confirm host nix-daemon is retired and host aos-build-broker is active.
      vm.fail("systemctl is-active --quiet nix-daemon.service")
      vm.fail("systemctl is-active --quiet nix-daemon.socket")
      vm.succeed("systemctl is-active --quiet aos-sandboxd.service")
      vm.succeed("systemctl is-active --quiet aos-build-broker.service")

      # 2. Real Linux 6.18 latency benchmark: Ephemeral direct-PID-1 vs Systemd PID 1.
      ephemeral_spec = {
          "base": SANDBOX_BASE,
          "initMode": "ephemeral",
          "roots": [BASH_PKG, COREUTILS_PKG],
          "limits": {
              "memory": 536870912,
              "cpu": 200,
              "tasks": 256,
              "disk": 268435456,
          },
          "network": {"dns": False, "allow": [], "publish": []},
      }
      vm.succeed(
          "cat > /tmp/ephemeral-spec.json << 'JSON'\n"
          + json.dumps(ephemeral_spec)
          + "\nJSON\nchmod 0644 /tmp/ephemeral-spec.json"
      )

      eph_start_ms = []
      eph_exec_ms = []
      eph_total_ms = []
      for idx in range(5):
          name = f"bench-eph-{idx}"
          t0 = time.monotonic()
          run_as("alice", f"aos-sandbox create {name} --spec /tmp/ephemeral-spec.json")
          t1 = time.monotonic()
          run_as("alice", f"aos-sandbox start {name}")
          t2 = time.monotonic()
          out = run_as("alice", f"aos-sandbox exec {name} -- {BASH_PKG}/bin/bash -c 'echo eph-ok'").strip()
          t3 = time.monotonic()
          assert out == "eph-ok", out
          # Confirm ephemeral PID 1 is aos-sbx-init (not systemd) and /nix/store is RO.
          if idx == 0:
              p1 = run_as("alice", f"aos-sandbox exec {name} -- {COREUTILS_PKG}/bin/cat /proc/1/comm").strip()
              assert p1 != "systemd", f"expected ephemeral direct PID 1, got {p1!r}"
              fail_as("alice", f"aos-sandbox exec {name} -- {COREUTILS_PKG}/bin/touch /nix/store/ro-check")
          run_as("alice", f"aos-sandbox stop {name}")
          run_as("alice", f"aos-sandbox rm {name}")
          t4 = time.monotonic()
          eph_start_ms.append((t2 - t1) * 1000.0)
          eph_exec_ms.append((t3 - t2) * 1000.0)
          eph_total_ms.append((t4 - t0) * 1000.0)

      print(
          f"BENCH_VM_EPH_LATENCY: ephemeral_start_p50_ms={statistics.median(eph_start_ms):.1f} "
          f"ephemeral_start_min_ms={min(eph_start_ms):.1f} "
          f"ephemeral_start_max_ms={max(eph_start_ms):.1f} "
          f"ephemeral_exec_p50_ms={statistics.median(eph_exec_ms):.1f} "
          f"ephemeral_lifecycle_p50_ms={statistics.median(eph_total_ms):.1f}",
          flush=True,
      )

      t_sys0 = time.monotonic()
      run_as("alice", f"aos-sandbox create bench-sys --base {shlex.quote(SANDBOX_BASE)}")
      t_sys1 = time.monotonic()
      try:
          run_as("alice", "aos-sandbox start bench-sys", timeout=120)
      except Exception:
          print("=== aos-sandbox journal ===", flush=True)
          print(vm.execute("journalctl --namespace=aos-sandbox --no-pager -n 120")[1], flush=True)
          raise
      t_sys2 = time.monotonic()
      assert run_as("alice", "aos-sandbox exec bench-sys -- cat /proc/1/comm").strip() == "systemd"
      run_as("alice", "aos-sandbox stop bench-sys")
      run_as("alice", "aos-sandbox rm bench-sys")
      sys_start_ms = (t_sys2 - t_sys1) * 1000.0

      print(
          f"BENCH_VM_LATENCY: ephemeral_start_p50_ms={statistics.median(eph_start_ms):.1f} "
          f"ephemeral_start_min_ms={min(eph_start_ms):.1f} "
          f"ephemeral_start_max_ms={max(eph_start_ms):.1f} "
          f"ephemeral_exec_p50_ms={statistics.median(eph_exec_ms):.1f} "
          f"ephemeral_lifecycle_p50_ms={statistics.median(eph_total_ms):.1f} "
          f"systemd_start_ms={sys_start_ms:.1f}",
          flush=True,
      )

      # 3. Create an unrelated host sandbox `host-other` to verify strict subtree isolation.
      run_as("alice", f"aos-sandbox create host-other --base {shlex.quote(SANDBOX_BASE)}")

      # 4. Create & start parent sandbox (ephemeral) with nesting (`maxDepth=2`) and `buildBroker=true`.
      parent_spec = {
          "base": SANDBOX_BASE,
          "initMode": "ephemeral",
          "roots": [AOS_SANDBOX_PKG, BASH_PKG, COREUTILS_PKG, NIX_PKG],
          "limits": {
              "memory": 1073741824,
              "cpu": 400,
              "tasks": 512,
              "disk": 536870912,
          },
          "network": {"dns": False, "allow": [], "publish": []},
          "nesting": {
              "maxDepth": 2,
              "maxChildren": 8,
              "diskPool": 1073741824,
              "buildBroker": True,
          },
      }
      vm.succeed(
          "cat > /tmp/parent-spec.json << 'JSON'\n"
          + json.dumps(parent_spec)
          + "\nJSON\nchmod 0644 /tmp/parent-spec.json"
      )
      parent_info = json.loads(run_as("alice", "aos-sandbox create parent --spec /tmp/parent-spec.json --json"))
      parent_id = parent_info["sandbox"]
      try:
          run_as("alice", "aos-sandbox start parent", timeout=60)
      except Exception:
          print("=== aos-sandboxd journal ===", flush=True)
          print(vm.execute("journalctl -u aos-sandboxd.service --no-pager -n 80")[1], flush=True)
          print("=== aos-sandbox journal ===", flush=True)
          print(vm.execute("journalctl --namespace=aos-sandbox --no-pager -n 120")[1], flush=True)
          raise

      # Verify parent has /run/host/sandbox.sock, /run/host/build.sock, RO /nix/store,
      # and zero guest nix-daemon / nixbld users.
      run_as("alice", f"aos-sandbox exec parent -- {COREUTILS_PKG}/bin/test -S /run/host/sandbox.sock")
      run_as("alice", f"aos-sandbox exec parent -- {COREUTILS_PKG}/bin/test -S /run/host/build.sock")
      fail_as("alice", f"aos-sandbox exec parent -- {COREUTILS_PKG}/bin/touch /nix/store/parent-ro-check")
      parent_passwd = run_as("alice", f"aos-sandbox exec parent -- {COREUTILS_PKG}/bin/cat /etc/passwd")
      assert "nixbld" not in parent_passwd, parent_passwd

      # Subtree isolation: parent cannot see `host-other` or itself in `aos-sandbox ls`.
      parent_list = json.loads(
          run_as("alice", f"aos-sandbox exec parent -- {AOS_SANDBOX_PKG}/bin/aos-sandbox ls --json")
      )
      assert parent_list["sandboxes"] == [], f"expected empty subtree list, got {parent_list!r}"

      # Monotonic attenuation refusals over `/run/host/sandbox.sock`:
      bad_depth = {
          "base": SANDBOX_BASE,
          "initMode": "ephemeral",
          "limits": {"memory": 536870912, "cpu": 200, "tasks": 256, "disk": 268435456},
          "nesting": {"maxDepth": 2, "maxChildren": 2, "diskPool": 0},
      }
      bad_net = {
          "base": SANDBOX_BASE,
          "initMode": "ephemeral",
          "limits": {"memory": 536870912, "cpu": 200, "tasks": 256, "disk": 268435456},
          "network": {"dns": True, "allow": [], "publish": []},
      }
      run_as(
          "alice",
          f"aos-sandbox exec parent -- {BASH_PKG}/bin/bash -c "
          + shlex.quote(
              f"{COREUTILS_PKG}/bin/cat > /tmp/bad-depth.json << 'JSON'\n" + json.dumps(bad_depth) + "\nJSON\n"
              f"{COREUTILS_PKG}/bin/cat > /tmp/bad-net.json << 'JSON'\n" + json.dumps(bad_net) + "\nJSON"
          ),
      )
      fail_as("alice", f"aos-sandbox exec parent -- {AOS_SANDBOX_PKG}/bin/aos-sandbox create bad-d --spec /tmp/bad-depth.json")
      fail_as("alice", f"aos-sandbox exec parent -- {AOS_SANDBOX_PKG}/bin/aos-sandbox create bad-n --spec /tmp/bad-net.json")

      # 5. Inside `parent`, create and start depth-1 nested sandbox `child` (ephemeral + `buildBroker=true`)!
      child_spec = {
          "base": SANDBOX_BASE,
          "initMode": "ephemeral",
          "roots": [BASH_PKG, COREUTILS_PKG, NIX_PKG],
          "limits": {
              "memory": 536870912,
              "cpu": 200,
              "tasks": 256,
              "disk": 268435456,
          },
          "network": {"dns": False, "allow": [], "publish": []},
          "nesting": {
              "maxDepth": 1,
              "maxChildren": 4,
              "diskPool": 536870912,
              "buildBroker": True,
          },
      }
      run_as(
          "alice",
          f"aos-sandbox exec parent -- {BASH_PKG}/bin/bash -c "
          + shlex.quote(f"{COREUTILS_PKG}/bin/cat > /tmp/child-spec.json << 'JSON'\n" + json.dumps(child_spec) + "\nJSON"),
      )
      child_created = json.loads(
          run_as("alice", f"aos-sandbox exec parent -- {AOS_SANDBOX_PKG}/bin/aos-sandbox create child --spec /tmp/child-spec.json --json")
      )
      child_id = child_created["sandbox"]
      t_child0 = time.monotonic()
      try:
          run_as("alice", f"aos-sandbox exec parent -- {AOS_SANDBOX_PKG}/bin/aos-sandbox start child", timeout=120)
      except Exception:
          print("=== aos-sandboxd journal ===", flush=True)
          print(vm.execute("journalctl -u aos-sandboxd.service --no-pager -n 80")[1], flush=True)
          print("=== aos-sandbox journal ===", flush=True)
          print(vm.execute("journalctl --namespace=aos-sandbox --no-pager -n 120")[1], flush=True)
          raise
      child_start_ms = (time.monotonic() - t_child0) * 1000.0
      print(f"BENCH_VM_NESTED_CHILD_START: nested_ephemeral_start_ms={child_start_ms:.1f}", flush=True)

      # Verify parent runs inside `aos-sandbox-p<parent_id>.slice`, nesting child
      # runs inside `aos-sandbox-p<parent_id>-p<child_id>.slice` beneath it, and
      # parent sees child in `ls`.
      parent_slice = vm.succeed(f"systemctl show -p Slice --value aos-sandbox-{parent_id}.service").strip()
      assert parent_slice == f"aos-sandbox-p{parent_id}.slice", parent_slice
      child_slice = vm.succeed(f"systemctl show -p Slice --value aos-sandbox-{child_id}.service").strip()
      assert child_slice == f"aos-sandbox-p{parent_id}-p{child_id}.slice", child_slice
      parent_list_after = json.loads(
          run_as("alice", f"aos-sandbox exec parent -- {AOS_SANDBOX_PKG}/bin/aos-sandbox ls --json")
      )
      assert [s["name"] for s in parent_list_after["sandboxes"]] == ["child"], parent_list_after

      # Hardening checks (C4): `limits` over `child.sock` returns only parent's
      # attenuated envelope (no host subnet/roots/terrane internals), and
      # post-create escalation via `allow` / `share` is rejected.
      parent_limits = json.loads(
          run_as("alice", f"aos-sandbox exec parent -- {AOS_SANDBOX_PKG}/bin/aos-sandbox limits --json")
      )
      assert parent_limits["bases"] == [SANDBOX_BASE], parent_limits
      assert "subnet" not in parent_limits and "terrane" not in parent_limits, parent_limits
      assert parent_limits["attachRoots"] == [] and parent_limits["secretRoots"] == [], parent_limits
      fail_as("alice", f"aos-sandbox exec parent -- {AOS_SANDBOX_PKG}/bin/aos-sandbox allow child internet")
      fail_as("alice", f"aos-sandbox exec parent -- {AOS_SANDBOX_PKG}/bin/aos-sandbox share child bob:operator")

      # 6. Inside the NESTED sandbox `child`, run a REAL multi-derivation `nix-build`
      #    talking to `/run/host/build.sock` (`aos-build-broker`), which spawns real
      #    ephemeral direct-PID-1 child build sandboxes, promotes outputs via `openat2`,
      #    and propagates them read-only into `child`'s `/nix/store`!
      nested_build_expr = textwrap.dedent(f"""
          let
            system = builtins.currentSystem;
            bash = (builtins.storePath "{BASH_PKG}") + "/bin/bash";
            coreutils = builtins.storePath "{COREUTILS_PKG}";
            dep = derivation {{
              name = "nested-dep";
              inherit system coreutils;
              builder = bash;
              args = ["-eu" "-c" "export PATH=$coreutils/bin; printf 'nested-dep-ok' > $out"];
            }};
          in
            derivation {{
              name = "nested-app";
              inherit system coreutils dep;
              builder = bash;
              args = ["-eu" "-c" "export PATH=$coreutils/bin; printf '%s+nested-app-ok\\n' \\"$(cat $dep)\\" > $out"];
            }}
      """).strip()
      run_as(
          "alice",
          f"aos-sandbox exec parent -- {AOS_SANDBOX_PKG}/bin/aos-sandbox exec child -- {BASH_PKG}/bin/bash -c "
          + shlex.quote(f"{COREUTILS_PKG}/bin/cat > /tmp/nested-build.nix << 'NIX'\n" + nested_build_expr + "\nNIX"),
      )

      # Confirm child's /nix/store is read-only and has /run/host/build.sock.
      fail_as("alice", f"aos-sandbox exec parent -- {AOS_SANDBOX_PKG}/bin/aos-sandbox exec child -- {COREUTILS_PKG}/bin/touch /nix/store/child-ro-check")
      run_as("alice", f"aos-sandbox exec parent -- {AOS_SANDBOX_PKG}/bin/aos-sandbox exec child -- {COREUTILS_PKG}/bin/test -S /run/host/build.sock")

      t_build0 = time.monotonic()
      try:
          built_out = run_as(
              "alice",
              f"aos-sandbox exec parent -- {AOS_SANDBOX_PKG}/bin/aos-sandbox exec "
              f"--env HOME=/root --env NIX_REMOTE=unix:///run/host/build.sock child -- "
              f'{NIX_PKG}/bin/nix-build /tmp/nested-build.nix --option substituters "" --no-out-link',
              timeout=180,
          ).strip().splitlines()[-1]
      except Exception:
          print("=== aos-sandboxd journal ===", flush=True)
          print(vm.execute("journalctl -u aos-sandboxd.service --no-pager -n 100 || true")[1], flush=True)
          print("=== aos-sandbox namespace journal ===", flush=True)
          print(vm.execute("journalctl --namespace=aos-sandbox --no-pager -n 80 || true")[1], flush=True)
          raise
      build_ms = (time.monotonic() - t_build0) * 1000.0
      print(f"BENCH_VM_NESTED_NIX_BUILD: two_drv_ms={build_ms:.1f} out={built_out}", flush=True)

      assert built_out.startswith("/nix/store/") and built_out.endswith("-nested-app"), built_out
      built_content = run_as(
          "alice",
          f"aos-sandbox exec parent -- {AOS_SANDBOX_PKG}/bin/aos-sandbox exec child -- {COREUTILS_PKG}/bin/cat {shlex.quote(built_out)}",
      ).strip()
      assert built_content == "nested-dep-ok+nested-app-ok", built_content

      # Host /nix/store was NEVER mutated, and neither host nor guest ever ran nix-daemon!
      vm.fail(f"test -e {shlex.quote(built_out)}")
      vm.fail("systemctl is-active --quiet nix-daemon.service")

      # 7. Bottom-up cascade teardown: stopping `parent` stops `child` automatically!
      run_as("alice", "aos-sandbox stop parent", timeout=90)
      vm.fail(f"systemctl is-active --quiet aos-sandbox-{child_id}.service")
      vm.fail(f"systemctl is-active --quiet aos-sandbox-{parent_id}.service")

      # Clean up `parent` (cascades removal of `child`) and `host-other`.
      run_as("alice", "aos-sandbox rm parent")
      run_as("alice", "aos-sandbox rm host-other")
      final_list = json.loads(run_as("alice", "aos-sandbox ls --json"))
      assert final_list["sandboxes"] == [], final_list

      print("ALL NESTED SANDBOX + EPHEMERAL BENCHMARK + BUILD BROKER VM TESTS PASSED")
    '';
  }
