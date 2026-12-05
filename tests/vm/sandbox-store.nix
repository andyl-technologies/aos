##! End-to-end Firecracker VM test for AOS local sandbox store isolation
##! (`aos-sbx-store`), live closure mount propagation, GC-root protection,
##! and unprivileged Nix 2.24.12 worker-protocol proxying (`aos-sbx-nixproxy`).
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
        aos.sandbox.enable = true;
        environment.systemPackages = [
          pkgs.jq
          pkgs.nix
          pkgs.python3
        ];
      }
    ];
    systemName = "server-sandbox-store";
  };

  baseImage = "${pkgs.aos-sandbox-base-image}";
  jqPkg = "${pkgs.jq}";
  nixPkg = "${pkgs.nix}";
  pythonPkg = "${pkgs.python3}";
in
  testing.mkVMTest {
    name = "sandbox-store";
    system = sandboxSystem;
    memory = 2048;
    timeout = 360;
    kernelParams = ["earlycon=uart,io,0x3f8"];
    extraDisks = [{sizeMiB = 512;}];
    testScript = ''
      import json
      import shlex
      import textwrap

      BASE_IMAGE = ${builtins.toJSON baseImage}
      JQ_PKG = ${builtins.toJSON jqPkg}
      NIX_PKG = ${builtins.toJSON nixPkg}
      PYTHON_PKG = ${builtins.toJSON pythonPkg}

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

      def run_as(user, cmd):
          return vm.succeed(_as_cmd(user, cmd))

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

          # Start host nix-daemon (only root is trusted; nobody/aos-sbx-nixproxy is untrusted).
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

      # 2. Create a closure-mode sandbox seeded with `--root <nix>` ONLY.
      sbx_id = int(run_as(
          "alice",
          f"aos-sandbox create alpha --image {shlex.quote(BASE_IMAGE)} "
          f"--store closure --root {shlex.quote(NIX_PKG)} "
          "--disk 64M --memory 256M --cpu 100 --tasks 64",
      ).strip())
      try:
          run_as("alice", "aos-sandbox start alpha")
      except Exception:
          print("=== aos-sandboxd journal ===")
          print(vm.execute("journalctl -u aos-sandboxd.service --no-pager -n 60 || true")[1])
          print("=== nixproxy status ===")
          print(vm.execute(f"systemctl status aos-sandbox-{sbx_id}-nix.service --no-pager || true")[1])
          print("=== nixproxy journal ===")
          print(vm.execute(f"journalctl -u aos-sandbox-{sbx_id}-nix.service --no-pager -n 40 || true")[1])
          raise

      # Verify nixproxy runs unprivileged (`nobody`, NOT root).
      try:
          proxy_uid = vm.succeed(
              f"systemctl show aos-sandbox-{sbx_id}-nix.service -p MainPID --value | "
              "xargs -I{} awk '/^Uid:/{print $2}' /proc/{}/status"
          ).strip()
      except Exception:
          print("=== nixproxy status ===")
          print(vm.execute(f"systemctl status aos-sandbox-{sbx_id}-nix.service --no-pager || true")[1])
          print("=== nixproxy journal ===")
          print(vm.execute(f"journalctl -u aos-sandbox-{sbx_id}-nix.service --no-pager -n 40 || true")[1])
          print("=== aos-sandboxd journal ===")
          print(vm.execute("journalctl -u aos-sandboxd.service --no-pager -n 40 || true")[1])
          raise
      assert proxy_uid != "0", f"aos-sbx-nixproxy must not run as root, got uid {proxy_uid}"

      # 3. Closure isolation: `nix` is visible inside `/nix/store`, while `jq` and `python3` are NOT!
      run_as(
          "alice",
          f"aos-sandbox exec --env NIX_REMOTE=daemon alpha -- {shlex.quote(NIX_PKG)}/bin/nix-store --version",
      )
      fail_as("alice", f"aos-sandbox exec alpha -- test -e {shlex.quote(JQ_PKG)}")
      fail_as("alice", f"aos-sandbox exec alpha -- test -e {shlex.quote(PYTHON_PKG)}")

      # 4. Live `store add`: propagate `jq` and its closure into the ALREADY-RUNNING sandbox!
      run_as("alice", f"aos-sandbox store add alpha {shlex.quote(JQ_PKG)}")
      jq_out = run_as(
          "alice",
          f"aos-sandbox exec alpha -- {shlex.quote(JQ_PKG)}/bin/jq -n '{{live: true}}'",
      )
      assert json.loads(jq_out) == {"live": True}, jq_out
      # `python3` is still invisible!
      fail_as("alice", f"aos-sandbox exec alpha -- test -e {shlex.quote(PYTHON_PKG)}")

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

      # 7. Nix proxy end-to-end inside closure-mode sandbox:
      #    a) Read-only query (`--query --requisites`) works.
      reqs = run_as(
          "alice",
          f"aos-sandbox exec --env NIX_REMOTE=daemon --env HOME=/tmp alpha -- "
          f"{shlex.quote(NIX_PKG)}/bin/nix-store --query --requisites {shlex.quote(JQ_PKG)}",
      )
      assert JQ_PKG in reqs, reqs

      #    b) Sanitized `SetOptions` strips malicious overrides cleanly without breaking queries.
      sanitized = run_as(
          "alice",
          f"aos-sandbox exec --env NIX_REMOTE=daemon --env HOME=/tmp alpha -- "
          f"{shlex.quote(NIX_PKG)}/bin/nix-store "
          "--option substituters http://evil.invalid --option sandbox false "
          f"--query --requisites {shlex.quote(JQ_PKG)}",
      )
      assert JQ_PKG in sanitized, sanitized

      #    c) Realize (`nix-store --add`) synchronously roots & mounts the new path BEFORE returning!
      guest_added = run_as(
          "alice",
          f"aos-sandbox exec --env NIX_REMOTE=daemon --env HOME=/tmp alpha -- "
          f"/bin/sh -c 'printf \"from-guest\\n\" > /tmp/g.txt && "
          f"p=$({shlex.quote(NIX_PKG)}/bin/nix-store --add /tmp/g.txt) && "
          "echo \"$p\" && cat \"$p\"'",
      ).strip().splitlines()
      assert len(guest_added) == 2 and guest_added[0].startswith("/nix/store/"), guest_added
      assert guest_added[1] == "from-guest", guest_added

      # Verify the realized path is persisted in spec.json roots and GC-protected!
      spec = json.loads(vm.succeed(f"cat /var/lib/aos-sandbox/sandboxes/{sbx_id}/spec.json"))
      assert guest_added[0] in spec["roots"], spec["roots"]

      #    d) Refused administrative operations MUST be blocked by aos-sbx-nixproxy!
      for bad_cmd in [
          f"{shlex.quote(NIX_PKG)}/bin/nix-store --gc",
          f"{shlex.quote(NIX_PKG)}/bin/nix-store --optimise",
          f"{shlex.quote(NIX_PKG)}/bin/nix-store --verify",
          f"{shlex.quote(NIX_PKG)}/bin/nix-store --add-root /tmp/evil-root --indirect -r {shlex.quote(JQ_PKG)}",
      ]:
          rc, out, err = vm.execute(
              _as_cmd(
                  "alice",
                  f"aos-sandbox exec --env NIX_REMOTE=daemon --env HOME=/tmp alpha -- {bad_cmd}",
              )
          )
          out_s = out.decode("utf-8", "replace") if isinstance(out, bytes) else (out or "")
          err_s = err.decode("utf-8", "replace") if isinstance(err, bytes) else (err or "")
          combined = out_s + err_s
          assert rc != 0, f"expected refusal for {bad_cmd}, got rc=0 out={combined}"
          assert "not permitted by aos-sbx-nixproxy" in combined, (
              f"unexpected error for {bad_cmd}: {combined}"
          )

      # 8. Stop & restart preserves roots and cleans up staging mounts cleanly.
      run_as("alice", "aos-sandbox stop alpha")
      vm.fail(f"systemctl is-active --quiet aos-sandbox-{sbx_id}-nix.service")
      run_as("alice", "aos-sandbox start alpha")
      assert run_as("alice", f"aos-sandbox exec alpha -- cat {shlex.quote(guest_added[0])}").strip() == "from-guest"
      run_as("alice", "aos-sandbox stop alpha")
      run_as("alice", "aos-sandbox remove alpha")

      # 9. In-sandbox local Nix builds (`--store local`):
      #    - No host nix-daemon socket and no aos-sbx-nixproxy unit
      #    - Lower closure (`nix`) is mounted read-only while `/nix/store` is writable on XFS
      #    - `nix-store --add` inside the sandbox writes to the sandbox's own local store DB
      #      and NEVER leaks into the host `/nix/store`.
      local_id = int(run_as(
          "alice",
          f"aos-sandbox create local-builder --image {shlex.quote(BASE_IMAGE)} "
          f"--store local --root {shlex.quote(NIX_PKG)} "
          "--disk 64M --memory 256M --cpu 100 --tasks 64",
      ).strip())
      run_as("alice", "aos-sandbox start local-builder")
      vm.fail(f"systemctl is-active --quiet aos-sandbox-{local_id}-nix.service")
      fail_as("alice", "aos-sandbox exec local-builder -- test -S /nix/var/nix/daemon-socket/socket")

      local_added = run_as(
          "alice",
          f"aos-sandbox exec --env HOME=/tmp local-builder -- "
          f"/bin/sh -c 'printf \"isolated-local-build\\n\" > /tmp/local.txt && "
          f"p=$({shlex.quote(NIX_PKG)}/bin/nix-store --add /tmp/local.txt) && "
          "echo \"$p\" && cat \"$p\"'",
      ).strip().splitlines()
      assert len(local_added) == 2 and local_added[0].startswith("/nix/store/"), local_added
      assert local_added[1] == "isolated-local-build", local_added
      # Host `/nix/store` MUST NOT contain the sandbox's local build output.
      vm.fail(f"test -e {shlex.quote(local_added[0])}")

      run_as("alice", "aos-sandbox stop local-builder")
      run_as("alice", "aos-sandbox remove local-builder")
    '';
  }
