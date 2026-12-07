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

      # 2. Create a sandbox seeded with `--root <nix>` ONLY.
      sbx_id = int(run_as(
          "alice",
          f"aos-sandbox create alpha --image {shlex.quote(BASE_IMAGE)} "
          f"--root {shlex.quote(NIX_PKG)} "
          "--disk 64M --memory 256M --cpu 100 --tasks 64",
      ).strip())
      run_as("alice", "aos-sandbox start alpha")

      # Verify NO host nix-daemon proxy unit or socket exists for the sandbox!
      vm.fail(f"systemctl is-active --quiet aos-sandbox-{sbx_id}-nix.service")
      fail_as("alice", "aos-sandbox exec alpha -- test -S /nix/var/nix/daemon-socket/socket")

      # 3. Closure isolation: `nix` is visible inside `/nix/store`, while `jq` and `python3` are NOT!
      run_as(
          "alice",
          f"aos-sandbox exec alpha -- {shlex.quote(NIX_PKG)}/bin/nix-store --version",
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

      # 7. In-sandbox local Nix store operations & strict host isolation:
      #    a) Read-only query (`--query --requisites`) works against seeded local DB.
      reqs = run_as(
          "alice",
          f"aos-sandbox exec --env HOME=/tmp alpha -- "
          f"{shlex.quote(NIX_PKG)}/bin/nix-store --query --requisites {shlex.quote(JQ_PKG)}",
      )
      assert JQ_PKG in reqs, reqs

      #    b) `nix-store --add` inside the sandbox writes to the sandbox's own XFS-quota
      #       `/nix/store` + local DB and NEVER leaks into the host `/nix/store`.
      local_added = run_as(
          "alice",
          f"aos-sandbox exec --env HOME=/tmp alpha -- "
          f"/bin/sh -c 'printf \"isolated-local-build\\n\" > /tmp/local.txt && "
          f"p=$({shlex.quote(NIX_PKG)}/bin/nix-store --add /tmp/local.txt) && "
          "echo \"$p\" && cat \"$p\"'",
      ).strip().splitlines()
      assert len(local_added) == 2 and local_added[0].startswith("/nix/store/"), local_added
      assert local_added[1] == "isolated-local-build", local_added
      vm.fail(f"test -e {shlex.quote(local_added[0])}")

      # 8. Stop & restart preserves both lower roots and persistent local `/nix/store` outputs!
      run_as("alice", "aos-sandbox stop alpha")
      run_as("alice", "aos-sandbox start alpha")
      assert run_as("alice", f"aos-sandbox exec alpha -- cat {shlex.quote(local_added[0])}").strip() == "isolated-local-build"
      jq_after = run_as(
          "alice",
          f"aos-sandbox exec alpha -- {shlex.quote(JQ_PKG)}/bin/jq -n '{{restarted: true}}'",
      )
      assert json.loads(jq_after) == {"restarted": True}, jq_after
      run_as("alice", "aos-sandbox stop alpha")
      run_as("alice", "aos-sandbox remove alpha")
    '';
  }
