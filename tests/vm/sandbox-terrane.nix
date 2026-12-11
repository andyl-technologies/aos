##! End-to-end KVM VM test for full Terrane + AOS Sandbox integration.
##!
##! Exercises:
##! 1. `aos.terrane.enable = true` alongside `aos.sandbox.enable = true`
##!    (verifying `aos.sandbox.terrane.enable` auto-defaults to `true` and
##!    `aos.sandbox.terrane.issuers` inherits `aos.terrane.issuers`).
##! 2. `terrane` CLI <-> `aos-sandboxd` `FsStore` interoperability (packs,
##!    indexes, ref records, and `StoreKey::Log` ref-log entries).
##! 3. Canonical disclosure domains (`public`, `private/alice`), NAR-sanitized
##!    `export terrane`, live `terrane:<ref>` attachments with durable
##!    `terrane-cached` lease pinning + debounced `access-log.txt`, setuid
##!    stripping (`0555`), `--noexec`, and atomic `MOVE_MOUNT_BENEATH` refresh
##!    via `aos-sandbox refresh`.
##! 4. Workspace seeding via `--seed terrane:<ref>`.
##! 5. Unified local store: writable XFS-quota `/nix/store` + `/nix/var` with
##!    NO host `nix-daemon` socket bound into the sandbox, running builds inside
##!    the sandbox's own cgroup & quota.
##! 6. Online two-mark `terrane-gc --fs-root /var/lib/terrane/store --once`.
##! 7. `aos-sandbox rm` / `ls` CLI aliases and formal-model policy enforcement.
{
  lib,
  pkgs,
  mkSystem,
  testing,
}: let
  sandboxTerraneSystem = mkSystem {
    modules = [
      ../../systems/_server-vm.nix
      {
        aos.terrane = {
          enable = true;
          issuers = [
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
          ];
          gateway.enable = true;
          cache = {
            enable = true;
            directory = "/var/cache/terrane/cache";
            limit = 134217728;
          };
        };

        # Deliberately omit `aos.sandbox.terrane.enable = true` to verify it
        # automatically defaults to `config.aos.terrane.enable`.
        aos.sandbox = {
          enable = true;
          terrane.domains = ["public" "private/alice"];
        };

        environment.systemPackages = [pkgs.python3 pkgs.e2fsprogs];
      }
    ];
    systemName = "server-sandbox-terrane";
  };

  sandboxBase = "${pkgs.aos-sandbox-base}";
in
  testing.mkVMTest {
    name = "sandbox-terrane";
    system = sandboxTerraneSystem;
    memory = 2048;
    timeout = 420;
    kernelParams = ["earlycon=uart,io,0x3f8"];
    extraDisks = [
      {sizeMiB = 512;}
      {sizeMiB = 256;}
    ];
    testScript = ''
      import json
      import shlex
      import textwrap

      SANDBOX_BASE = ${builtins.toJSON sandboxBase}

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

      # 1. Provision Alice, Terrane system accounts, XFS /var/lib/aos-sandbox,
      #    initialize Terrane FsStore, and bring up daemons.
      vm.succeed(textwrap.dedent("""
          set -eu
          mkdir -p /var/home/alice
          grep -q '^alice:' /etc/passwd || echo 'alice:x:1000:100:Alice:/var/home/alice:/bin/sh' >> /etc/passwd
          grep -q '^alice:' /etc/shadow || echo 'alice:!*::0:99999:7:::' >> /etc/shadow
          grep -q '^terraned:' /etc/passwd || echo 'terraned:x:420:420:Terrane HTTP gateway:/:/sbin/nologin' >> /etc/passwd
          grep -q '^terrane-gc:' /etc/passwd || echo 'terrane-gc:x:421:421:Terrane GC:/:/sbin/nologin' >> /etc/passwd
          grep -q '^terrane-cache:' /etc/passwd || echo 'terrane-cache:x:422:422:Terrane cache:/:/sbin/nologin' >> /etc/passwd
          grep -q '^terrane-seal:' /etc/passwd || echo 'terrane-seal:x:423:423:Terrane sealer:/:/sbin/nologin' >> /etc/passwd
          grep -q '^terrane-fuse:' /etc/passwd || echo 'terrane-fuse:x:424:424:Terrane FUSE:/:/sbin/nologin' >> /etc/passwd
          for u in terraned terrane-gc terrane-cache terrane-seal terrane-fuse; do
            grep -q "^$u:" /etc/shadow || echo "$u:!*::0:99999:7:::" >> /etc/shadow
          done
          sed -i 's/^aos-sandbox-users:x:\\([0-9]*\\):.*/aos-sandbox-users:x:\\1:alice/' /etc/group
          chown 1000:100 /var/home/alice

          systemctl stop aos-sandboxd.service terrane-cached.service terrane-seal.service terrane-cache-setup.service terraned.service || true

          modprobe xfs || true
          mkfs.xfs -f -m reflink=1,crc=1 /dev/vdb
          mkdir -p /var/lib/aos-sandbox
          mount -t xfs -o prjquota /dev/vdb /var/lib/aos-sandbox
          chmod 0700 /var/lib/aos-sandbox

          # Format /dev/vdc as ext4 with kernel fs-verity + project quota for `terrane-cached` + `terrane-seal`.
          mkfs.ext4 -q -F -b 4096 -O verity,project,quota /dev/vdc
          mkdir -p /var/lib/terrane/store /var/cache/terrane /run/terrane
          mount -t ext4 -o prjquota /dev/vdc /var/cache/terrane
          mkdir -p /var/cache/terrane/cache

          test -f /var/lib/terrane/store/objects/f_STORE.obj || terrane init --store file:///var/lib/terrane/store --json

          systemctl reset-failed terrane-cache-setup.service terrane-seal.service terrane-cached.service || true
          systemctl start terrane-cache-setup.service
          systemctl start terrane-seal.service
          for _ in $(seq 1 50); do
            test -S /run/terrane/seal.sock && break
            sleep 0.1
          done
          systemctl start terrane-cached.service
          systemctl start aos-sbx-gateway.service
          systemctl start aos-sbx-dns.service
          systemctl start systemd-journald@aos-audit.socket
          systemctl start systemd-journald@aos-sandbox.socket
          systemctl start aos-sandboxd.socket
          systemctl start aos-sandboxd.service
      """).strip())

      vm.wait_until_succeeds("systemctl is-active --quiet aos-sandboxd.service")
      vm.wait_until_succeeds("systemctl is-active --quiet terrane-seal.service")
      vm.wait_until_succeeds("systemctl is-active --quiet terrane-cached.service")
      vm.wait_until_succeeds("test -S /run/terrane/seal.sock && test -S /run/terrane/cache.sock")

      # 2. Verify `aos-sandbox limits --json` reports auto-enabled Terrane,
      #    canonical domains, inherited issuers, and healthy host sockets.
      limits = json.loads(run_as("alice", "aos-sandbox limits --json"))
      status = limits["terrane"]
      assert status["enabled"] is True, f"expected terrane auto-enabled: {status}"
      assert status["store"] == "file:///var/lib/terrane/store", status
      assert status["store_initialized"] is True, status
      assert status["cache_socket_ready"] is True, status
      assert status["seal_socket_ready"] is True, status
      assert status["domains"] == ["public", "private/alice"], status
      assert len(status["issuers"]) == 1, status

      # 3. Create & start `producer`, populate /work/out with data, setuid tool, symlink.
      run_as("alice", f"aos-sandbox create producer --base {shlex.quote(SANDBOX_BASE)}")
      run_as("alice", "aos-sandbox start producer", timeout=90)
      run_as("alice", textwrap.dedent("""
          aos-sandbox exec producer -- /bin/sh -c '
              set -eu
              mkdir -p /work/out/sub
              printf "v1\\n" > /work/out/data.txt
              printf "nested-v1\\n" > /work/out/sub/info.txt
              printf "#!/bin/sh\\necho tool-ran-v1\\n" > /work/out/tool.sh
              chmod 4755 /work/out/tool.sh
              ln -s data.txt /work/out/latest
          '
      """).strip())

      # 4. Publish /work/out to Terrane ref `heads/artifacts` with --freeze.
      pub1 = json.loads(run_as(
          "alice",
          "aos-sandbox export terrane --freeze --subpath out --message 'release v1' --json producer heads/artifacts",
      ))
      assert pub1["seq"] == 1, pub1
      assert pub1["ref"] == "heads/artifacts", pub1
      assert pub1["domain"] == "public", pub1
      assert pub1["commit"].startswith("blake3:"), pub1

      # Verify byte-for-byte FsStore interoperability with `terrane status` AND L0 WAL segment written!
      tstat1 = json.loads(vm.succeed(
          "terrane status --store file:///var/lib/terrane/store --ref heads/artifacts --json"
      ))
      assert tstat1["domain"] == "public", tstat1
      assert tstat1["target"] == pub1["commit"], (tstat1, pub1)
      assert tstat1["heads"] == [pub1["commit"]], (tstat1, pub1)
      vm.succeed("test -f /var/lib/terrane/store/objects/d_public/d_wal/d_aos-sandbox/f_00000000000000000001.wal.obj")

      # Publish into canonical private domain `private/alice`.
      pub_priv = json.loads(run_as(
          "alice",
          "aos-sandbox export terrane --freeze --subpath out --domain private/alice --json producer heads/private-art",
      ))
      assert pub_priv["domain"] == "private/alice", pub_priv
      assert pub_priv["seq"] == 1, pub_priv

      # 5. Create & start `consumer`, attach live using typed `terrane:<ref>` syntax!
      run_as("alice", f"aos-sandbox create consumer --base {shlex.quote(SANDBOX_BASE)}")
      run_as("alice", "aos-sandbox start consumer", timeout=90)

      run_as("alice", "aos-sandbox attach --follow consumer art terrane:heads/artifacts")
      run_as("alice", "aos-sandbox attach --noexec consumer art_nx terrane:heads/artifacts")
      run_as("alice", "aos-sandbox attach --domain private/alice --subpath sub consumer priv_sub terrane:heads/private-art")

      # Verify contents, symlink, NAR setuid stripping (0555), read-only (EROFS),
      # noexec enforcement, private subpath, AND durable `terrane-cached` lease + access-log!
      assert run_as("alice", "aos-sandbox exec consumer -- cat /mnt/art/data.txt").strip() == "v1"
      assert run_as("alice", "aos-sandbox exec consumer -- cat /mnt/art/latest").strip() == "v1"
      assert run_as("alice", "aos-sandbox exec consumer -- /mnt/art/tool.sh").strip() == "tool-ran-v1"
      mode_tool = run_as("alice", "aos-sandbox exec consumer -- stat -c %a /mnt/art/tool.sh").strip()
      assert mode_tool == "555", f"expected setuid stripped to 555, got {mode_tool}"
      fail_as("alice", "aos-sandbox exec consumer -- /bin/sh -c 'echo hack >> /mnt/art/data.txt'")

      assert run_as("alice", "aos-sandbox exec consumer -- cat /mnt/art_nx/data.txt").strip() == "v1"
      fail_as("alice", "aos-sandbox exec consumer -- /mnt/art_nx/tool.sh")
      assert run_as("alice", "aos-sandbox exec consumer -- cat /mnt/priv_sub/info.txt").strip() == "nested-v1"

      # Verify `terrane-cached` recorded the live lease & debounced state/access-log.txt!
      vm.succeed("test -s /var/cache/terrane/cache/state/access-log.txt")
      # Verify public attachment mounted lazily via real `terrane-fuse` over `/dev/fuse`!
      vm.succeed("grep -q 'terrane-fuse' /proc/mounts")
      # Verify staging lives on XFS disk (`/var/lib/aos-sandbox`), NOT `/run` tmpfs!
      vm.succeed("test ! -d /run/aos-sandbox/*/terrane-trees")

      # 6. Producer updates /work/out to v2 and publishes seq=2.
      run_as("alice", textwrap.dedent("""
          aos-sandbox exec producer -- /bin/sh -c '
              set -eu
              printf "v2\\n" > /work/out/data.txt
              printf "#!/bin/sh\\necho tool-ran-v2\\n" > /work/out/tool.sh
              chmod 0755 /work/out/tool.sh
          '
      """).strip())
      pub2 = json.loads(run_as(
          "alice",
          "aos-sandbox export terrane --freeze --subpath out --message 'release v2' --json producer heads/artifacts",
      ))
      assert pub2["seq"] == 2, pub2
      assert pub2["commit"] != pub1["commit"], (pub1, pub2)

      # 7. Atomic live hot-refresh via `aos-sandbox refresh` (`MOVE_MOUNT_BENEATH`).
      assert run_as("alice", "aos-sandbox exec consumer -- cat /mnt/art/data.txt").strip() == "v1"
      run_as("alice", "aos-sandbox refresh consumer art")
      assert run_as("alice", "aos-sandbox exec consumer -- cat /mnt/art/data.txt").strip() == "v2"
      assert run_as("alice", "aos-sandbox exec consumer -- /mnt/art/tool.sh").strip() == "tool-ran-v2"

      # 8. Seed a brand-new sandbox using `--seed terrane:heads/artifacts`!
      #    Verify writable in-sandbox `/nix/store` (XFS-quota-backed) and NO host nix-daemon socket!
      run_as(
          "alice",
          f"aos-sandbox create seeded --base {shlex.quote(SANDBOX_BASE)} --seed terrane:heads/artifacts",
      )
      run_as("alice", "aos-sandbox start seeded", timeout=90)
      assert run_as("alice", "aos-sandbox exec seeded -- cat /work/data.txt").strip() == "v2"
      assert run_as("alice", "aos-sandbox exec seeded -- /work/tool.sh").strip() == "tool-ran-v2"
      # Verify guest systemd PID 1 and zero guest or host-proxy nix-daemon!
      assert run_as("alice", "aos-sandbox exec seeded -- cat /proc/1/comm").strip() == "systemd"
      fail_as("alice", "aos-sandbox exec seeded -- systemctl is-active --quiet nix-daemon.socket")
      fail_as("alice", "aos-sandbox exec seeded -- systemctl is-active --quiet nix-daemon.service")
      vm.fail("systemctl is-active --quiet 'aos-sandbox-*-nix.service'")
      # Verify `/nix/store` is writable inside `StoreMode::Local` (charged to sandbox XFS quota)
      # and isolated from the host `/nix/store`!
      run_as(
          "alice",
          "aos-sandbox exec seeded -- /bin/sh -c 'mkdir -p /nix/store/00000000000000000000000000000000-local-build && printf built-inside > /nix/store/00000000000000000000000000000000-local-build/out.txt'",
      )
      assert (
          run_as("alice", "aos-sandbox exec seeded -- cat /nix/store/00000000000000000000000000000000-local-build/out.txt").strip()
          == "built-inside"
      )
      vm.succeed("test ! -e /nix/store/00000000000000000000000000000000-local-build")

      # 9. Run online two-mark `terrane-gc --once` against the live store while sandboxes run!
      vm.succeed("terrane-gc --fs-root /var/lib/terrane/store --once")

      # 10. Policy & formal-model enforcement:
      fail_as("alice", "aos-sandbox attach --write consumer bad_rw terrane:heads/artifacts")
      fail_as("alice", "aos-sandbox attach --domain private/forbidden consumer bad_dom terrane:heads/artifacts")
      fail_as("alice", "aos-sandbox export terrane --domain private/forbidden producer heads/artifacts")

      # 11. Verify `ls` and `rm` short aliases cleanly tear down all sandboxes!
      listed = run_as("alice", "aos-sandbox ls")
      assert "seeded" in listed and "consumer" in listed and "producer" in listed, listed
      for name in ("seeded", "consumer", "producer"):
          run_as("alice", f"aos-sandbox stop {name}")
          run_as("alice", f"aos-sandbox rm {name}")

      print("ALL FULL SANDBOX + TERRANE INTEGRATION TESTS PASSED")
    '';
  }
