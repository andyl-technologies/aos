##! End-to-end KVM VM test for full Terrane + AOS Sandbox integration.
##!
##! Exercises:
##! 1. `aos.terrane.enable = true` alongside `aos.sandbox.enable = true`
##!    (verifying `aos.sandbox.terrane.enable` auto-defaults to `true` and
##!    `aos.sandbox.terrane.issuers` inherits `aos.terrane.issuers`).
##! 2. `terrane` CLI <-> `aos-sandboxd` `FsStore` interoperability (packs,
##!    indexes, ref records, and `StoreKey::Log` ref-log entries).
##! 3. Canonical disclosure domains (`public`, `private/alice`, `private/a.b`,
##!    `private/a-b`), verifying collision-free per-domain IPC socket isolation
##!    (`private-a-db` vs `private-a--b`), sanitized `export terrane`, live
##!    `terrane:<ref>` attachments with durable `terrane-cached` lease pinning,
##!    FUSE mount UID/GID ownership parity with the XFS fallback, lazy FUSE
##!    mount startup without full-tree RAM/cache hydration, setuid stripping
##!    (`0555`), `--noexec`, and atomic `MOVE_MOUNT_BENEATH` refresh.
##! 4. `snapshot_terrane.rs` setuid/setgid bit stripping on `snapshot create` ->
##!    `snapshot publish` -> `restore --from-terrane`.
##! 5. Workspace seeding via `--seed terrane:<ref>` and unified writable local
##!    XFS-quota `/nix/store` with NO host `nix-daemon`.
##! 6. Per-domain lease cleanup verification (zero leaked leases remaining in
##!    `terrane-cached` state/journal across all domains after sandbox teardown).
##! 7. Online two-mark `terrane-gc --fs-root /var/lib/terrane/store --issuer-key ... --once`.
##! 8. `aos-sandbox rm` / `ls` CLI aliases and formal-model policy enforcement.
{
  lib,
  pkgs,
  mkSystem,
  testing,
}: let
  # Deterministic Ed25519 issuer public key for seed bytes 01..20.
  testIssuerPubHex = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";

  sandboxTerraneSystem = mkSystem {
    modules = [
      ../../systems/_server-vm.nix
      {
        aos.terrane = {
          enable = true;
          issuers = [testIssuerPubHex];
          gateway.enable = true;
          cache = {
            enable = true;
            directory = "/var/cache/terrane/cache";
            limit = 134217728;
            domains = {
              private-a-db = {
                domain = "private/a.b";
                directory = "/var/cache/terrane/dom-a-db";
                limit = 33554432;
                projectId = 432;
              };
              private-a--b = {
                domain = "private/a-b";
                directory = "/var/cache/terrane/dom-a--b";
                limit = 33554432;
                projectId = 433;
              };
            };
          };
        };

        # Deliberately omit `aos.sandbox.terrane.enable = true` to verify it
        # automatically defaults to `config.aos.terrane.enable`.
        aos.sandbox = {
          enable = true;
          terrane.domains = ["public" "private/alice" "private/a.b" "private/a-b"];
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
    timeout = 480;
    kernelParams = ["earlycon=uart,io,0x3f8"];
    extraDisks = [
      {sizeMiB = 512;}
      {sizeMiB = 384;}
    ];
    testScript = ''
      import json
      import shlex
      import textwrap

      SANDBOX_BASE = ${builtins.toJSON sandboxBase}
      ISSUER_PUB_HEX = ${builtins.toJSON testIssuerPubHex}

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

      def count_active_leases(state_dir):
          """Parse terrane-cached state/leases + state/leases.journal and return the count of unreleased leases."""
          script = textwrap.dedent(f"""
              import os, pathlib, struct

              def cbor_decode_at(buf, off):
                  b = buf[off]
                  major, ai = b >> 5, b & 0x1F
                  off += 1
                  if ai < 24:
                      val = ai
                  elif ai == 24:
                      val, off = buf[off], off + 1
                  elif ai == 25:
                      val, off = struct.unpack_from(">H", buf, off)[0], off + 2
                  elif ai == 26:
                      val, off = struct.unpack_from(">I", buf, off)[0], off + 4
                  elif ai == 27:
                      val, off = struct.unpack_from(">Q", buf, off)[0], off + 8
                  else:
                      raise ValueError(ai)
                  if major == 0:
                      return val, off
                  if major == 2:
                      return buf[off:off + val], off + val
                  if major == 3:
                      return buf[off:off + val].decode("utf-8"), off + val
                  if major == 4:
                      out = []
                      for _ in range(val):
                          item, off = cbor_decode_at(buf, off)
                          out.append(item)
                      return out, off
                  raise ValueError(major)

              sdir = pathlib.Path({state_dir!r})
              live = set()
              base = sdir / "leases"
              if base.is_file():
                  raw = base.read_bytes()
                  if raw:
                      snap, _ = cbor_decode_at(raw, 0)
                      # snap = [3, boot_id, [[id, keys, expiry, released, owner_uid], ...]]
                      for entry in snap[2]:
                          lid, _, _, released = entry[0], entry[1], entry[2], entry[3]
                          if released == 0:
                              live.add(lid)
              jpath = sdir / "leases.journal"
              if jpath.is_file():
                  jb = jpath.read_bytes()
                  if len(jb) >= 8 and jb[:8] == b"TRNLJRNL":
                      # header: 8B magic + 4B ver + 32B base_hash + 4B boot_len + boot_id + 32B hash
                      boot_len = struct.unpack_from("<I", jb, 44)[0]
                      off = 48 + boot_len + 32
                      while off + 36 <= len(jb):
                          plen = struct.unpack_from("<I", jb, off)[0]
                          off += 36
                          payload = jb[off:off + plen]
                          off += plen
                          op, _ = cbor_decode_at(payload, 0)
                          kind, lid = op[0], op[1]
                          if kind == 1:
                              live.add(lid)
                          elif kind == 3:
                              live.discard(lid)
              print(len(live))
          """).strip()
          return int(vm.succeed(f"python3 -c {shlex.quote(script)}").strip())

      # 1. Provision Alice, Terrane system accounts, XFS /var/lib/aos-sandbox,
      #    initialize Terrane FsStore, and bring up public + per-domain daemons.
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

          systemctl stop aos-sandboxd.service \
            terrane-cached.service terrane-seal.service terrane-cache-setup.service \
            terrane-cached-private-a-db.service terrane-seal-private-a-db.service terrane-cache-setup-private-a-db.service \
            terrane-cached-private-a--b.service terrane-seal-private-a--b.service terrane-cache-setup-private-a--b.service \
            terraned.service || true

          modprobe xfs || true
          mkfs.xfs -f -m reflink=1,crc=1 /dev/vdb
          mkdir -p /var/lib/aos-sandbox
          mount -t xfs -o prjquota /dev/vdb /var/lib/aos-sandbox
          chmod 0700 /var/lib/aos-sandbox

          # Format /dev/vdc as ext4 with kernel fs-verity + project quota for public and private domain caches.
          mkfs.ext4 -q -F -b 4096 -O verity,project,quota /dev/vdc
          mkdir -p /var/lib/terrane/store /var/cache/terrane /run/terrane
          mount -t ext4 -o prjquota /dev/vdc /var/cache/terrane
          mkdir -p /var/cache/terrane/cache /var/cache/terrane/dom-a-db /var/cache/terrane/dom-a--b

          test -f /var/lib/terrane/store/objects/f_STORE.obj || terrane init --store file:///var/lib/terrane/store --json
          chown -R terraned:terraned /var/lib/terrane/store
          chmod -R g+rwX /var/lib/terrane/store

          systemctl reset-failed \
            terrane-cache-setup.service terrane-seal.service terrane-cached.service \
            terrane-cache-setup-private-a-db.service terrane-seal-private-a-db.service terrane-cached-private-a-db.service \
            terrane-cache-setup-private-a--b.service terrane-seal-private-a--b.service terrane-cached-private-a--b.service || true

          systemctl start terrane-cache-setup.service terrane-cache-setup-private-a-db.service terrane-cache-setup-private-a--b.service
          systemctl start terrane-seal.service terrane-seal-private-a-db.service terrane-seal-private-a--b.service
          for sock in \
            /run/terrane/seal.sock \
            /run/terrane/domains/private-a-db/seal.sock \
            /run/terrane/domains/private-a--b/seal.sock; do
            for _ in $(seq 1 50); do
              test -S "$sock" && break
              sleep 0.1
            done
          done
          systemctl start terrane-cached.service terrane-cached-private-a-db.service terrane-cached-private-a--b.service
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
      vm.wait_until_succeeds("systemctl is-active --quiet terrane-cached-private-a-db.service")
      vm.wait_until_succeeds("systemctl is-active --quiet terrane-cached-private-a--b.service")
      vm.wait_until_succeeds(
          "test -S /run/terrane/cache.sock "
          "&& test -S /run/terrane/domains/private-a-db/cache.sock "
          "&& test -S /run/terrane/domains/private-a--b/cache.sock"
      )

      # 2. Verify `aos-sandbox limits --json` reports auto-enabled Terrane,
      #    canonical domains, inherited issuers, and healthy host sockets.
      limits = json.loads(run_as("alice", "aos-sandbox limits --json"))
      status = limits["terrane"]
      assert status["enabled"] is True, f"expected terrane auto-enabled: {status}"
      assert status["store"] == "file:///var/lib/terrane/store", status
      assert status["store_initialized"] is True, status
      assert status["cache_socket_ready"] is True, status
      assert status["seal_socket_ready"] is True, status
      assert status["domains"] == ["public", "private/alice", "private/a.b", "private/a-b"], status
      assert len(status["issuers"]) == 1, status

      # 3. Create & start `producer`, populate /work/out with data, setuid tool, symlink,
      #    plus distinct private/a.b vs private/a-b trees AND a 16 MiB lazy-hydration tree!
      run_as("alice", f"aos-sandbox create producer --base {shlex.quote(SANDBOX_BASE)}")
      run_as("alice", "aos-sandbox start producer", timeout=90)
      run_as("alice", textwrap.dedent("""
          aos-sandbox exec producer -- /bin/sh -c '
              set -eu
              mkdir -p /work/out/sub /work/dom-dot /work/dom-dash /work/lazy
              printf "v1\\n" > /work/out/data.txt
              printf "nested-v1\\n" > /work/out/sub/info.txt
              printf "#!/bin/sh\\necho tool-ran-v1\\n" > /work/out/tool.sh
              chmod 4755 /work/out/tool.sh
              ln -s data.txt /work/out/latest

              printf "from-domain-a-dot-b\\n" > /work/dom-dot/who.txt
              printf "from-domain-a-dash-b\\n" > /work/dom-dash/who.txt

              printf "lazy-tiny-ok\\n" > /work/lazy/tiny.txt
              dd if=/dev/urandom of=/work/lazy/unread-16m.bin bs=1048576 count=16 status=none
              sha256sum /work/lazy/unread-16m.bin | cut -d" " -f1 > /work/lazy-sha256.txt

              # Plant setuid + setgid (6755) files in BOTH overlayfs upper (/etc) and /work
              # to verify snapshot_terrane.rs strips setuid/setgid on snapshot publish + restore!
              printf "#!/bin/sh\\necho upper-suid\\n" > /etc/setuid-test.sh
              chmod 6755 /etc/setuid-test.sh
              printf "#!/bin/sh\\necho work-suid\\n" > /work/work-suid.sh
              chmod 6755 /work/work-suid.sh
          '
      """).strip(), timeout=60)
      lazy_expected_sha = run_as("alice", "aos-sandbox exec producer -- cat /work/lazy-sha256.txt").strip()
      assert len(lazy_expected_sha) == 64, lazy_expected_sha

      # 4. Publish /work/out to public, private/alice, private/a.b, private/a-b, and /work/lazy!
      pub1 = json.loads(run_as(
          "alice",
          "aos-sandbox export terrane --freeze --subpath out --message 'release v1' --json producer heads/artifacts",
      ))
      assert pub1["seq"] == 1 and pub1["domain"] == "public" and pub1["commit"].startswith("blake3:"), pub1

      tstat1 = json.loads(vm.succeed(
          "terrane status --store file:///var/lib/terrane/store --ref heads/artifacts --json"
      ))
      assert tstat1["domain"] == "public" and tstat1["target"] == pub1["commit"], (tstat1, pub1)
      vm.succeed("test -f /var/lib/terrane/store/objects/d_public/d_wal/d_aos-sandbox/f_00000000000000000001.wal.obj")

      pub_lazy = json.loads(run_as(
          "alice",
          "aos-sandbox export terrane --freeze --subpath lazy --message 'lazy 16m' --json producer heads/lazy-tree",
          timeout=60,
      ))
      assert pub_lazy["domain"] == "public", pub_lazy

      pub_priv = json.loads(run_as(
          "alice",
          "aos-sandbox export terrane --freeze --subpath out --domain private/alice --json producer heads/private-art",
      ))
      assert pub_priv["domain"] == "private/alice" and pub_priv["seq"] == 1, pub_priv

      pub_dot = json.loads(run_as(
          "alice",
          "aos-sandbox export terrane --freeze --subpath dom-dot --domain private/a.b --json producer heads/who",
      ))
      assert pub_dot["domain"] == "private/a.b", pub_dot

      pub_dash = json.loads(run_as(
          "alice",
          "aos-sandbox export terrane --freeze --subpath dom-dash --domain private/a-b --json producer heads/who",
      ))
      assert pub_dash["domain"] == "private/a-b", pub_dash

      # 5. Create & start `consumer` (public + XFS-fallback private/alice + lazy 16 MiB tree),
      #    plus dedicated `consumer_dot` (private/a.b) and `consumer_dash` (private/a-b) sandboxes
      #    (each sandbox belongs to at most one private disclosure domain by lattice policy!).
      run_as("alice", f"aos-sandbox create consumer --base {shlex.quote(SANDBOX_BASE)}")
      run_as("alice", "aos-sandbox start consumer", timeout=90)
      run_as("alice", f"aos-sandbox create consumer_dot --base {shlex.quote(SANDBOX_BASE)}")
      run_as("alice", "aos-sandbox start consumer_dot", timeout=90)
      run_as("alice", f"aos-sandbox create consumer_dash --base {shlex.quote(SANDBOX_BASE)}")
      run_as("alice", "aos-sandbox start consumer_dash", timeout=90)

      run_as("alice", "aos-sandbox attach --follow consumer art terrane:heads/artifacts")
      run_as("alice", "aos-sandbox attach --noexec consumer art_nx terrane:heads/artifacts")
      run_as("alice", "aos-sandbox attach --domain private/alice --subpath sub consumer priv_sub terrane:heads/private-art")
      run_as("alice", "aos-sandbox attach consumer lazy terrane:heads/lazy-tree")
      # Cross-private-domain attachment onto the same sandbox (`private/alice` + `private/a.b`) MUST be refused!
      fail_as("alice", "aos-sandbox attach --domain private/a.b consumer bad_mix terrane:heads/who")

      run_as("alice", "aos-sandbox attach --domain private/a.b consumer_dot dom_dot terrane:heads/who")
      run_as("alice", "aos-sandbox attach --domain private/a-b consumer_dash dom_dash terrane:heads/who")

      # Verify contents, symlink, setuid stripping (0555), read-only (EROFS), noexec, AND
      # distinct private/a.b vs private/a-b socket isolation (zero collision)!
      assert run_as("alice", "aos-sandbox exec consumer -- cat /mnt/art/data.txt").strip() == "v1"
      assert run_as("alice", "aos-sandbox exec consumer -- cat /mnt/art/latest").strip() == "v1"
      assert run_as("alice", "aos-sandbox exec consumer -- /mnt/art/tool.sh").strip() == "tool-ran-v1"
      mode_tool = run_as("alice", "aos-sandbox exec consumer -- stat -c %a /mnt/art/tool.sh").strip()
      assert mode_tool == "555", f"expected setuid stripped to 555, got {mode_tool}"
      fail_as("alice", "aos-sandbox exec consumer -- /bin/sh -c 'echo hack >> /mnt/art/data.txt'")

      assert run_as("alice", "aos-sandbox exec consumer -- cat /mnt/art_nx/data.txt").strip() == "v1"
      fail_as("alice", "aos-sandbox exec consumer -- /mnt/art_nx/tool.sh")
      assert run_as("alice", "aos-sandbox exec consumer -- cat /mnt/priv_sub/info.txt").strip() == "nested-v1"

      # Distinct private/a.b vs private/a-b mounts read their own isolated domain caches!
      assert run_as("alice", "aos-sandbox exec consumer_dot -- cat /mnt/dom_dot/who.txt").strip() == "from-domain-a-dot-b"
      assert run_as("alice", "aos-sandbox exec consumer_dash -- cat /mnt/dom_dash/who.txt").strip() == "from-domain-a-dash-b"
      vm.succeed("test -s /var/cache/terrane/dom-a-db/state/access-log.txt")
      vm.succeed("test -s /var/cache/terrane/dom-a--b/state/access-log.txt")
      assert count_active_leases("/var/cache/terrane/cache/state") >= 1
      assert count_active_leases("/var/cache/terrane/dom-a-db/state") >= 1
      assert count_active_leases("/var/cache/terrane/dom-a--b/state") >= 1

      # Verify FUSE mount UID/GID ownership parity with the XFS fallback (both map to 0:0 inside guest userns)!
      fuse_owner = run_as("alice", "aos-sandbox exec consumer -- stat -c '%u:%g' /mnt/art/data.txt").strip()
      dot_owner = run_as("alice", "aos-sandbox exec consumer_dot -- stat -c '%u:%g' /mnt/dom_dot/who.txt").strip()
      xfs_owner = run_as("alice", "aos-sandbox exec consumer -- stat -c '%u:%g' /mnt/priv_sub/info.txt").strip()
      assert fuse_owner == xfs_owner == dot_owner == "0:0", (fuse_owner, dot_owner, xfs_owner)

      # Verify lazy FUSE mount starts without full-tree RAM or sealed-cache hydration!
      # Read ONLY tiny.txt before touching unread-16m.bin.
      assert run_as("alice", "aos-sandbox exec consumer -- cat /mnt/lazy/tiny.txt").strip() == "lazy-tiny-ok"
      vm.succeed("grep -q 'terrane-fuse' /proc/mounts")
      sealed_bytes_before = int(
          vm.succeed("python3 -c 'import pathlib; print(sum(p.stat().st_size for p in pathlib.Path(\"/var/cache/terrane/cache/sealed\").rglob(\"*\") if p.is_file()))'").strip()
      )
      assert sealed_bytes_before < 4 * 1024 * 1024, (
          f"lazy FUSE mount eagerly hydrated 16 MiB unread file into sealed cache ({sealed_bytes_before} bytes)"
      )
      max_fuse_rss_kib = int(
          vm.succeed("python3 -c 'import pathlib; print(max(int([l for l in p.read_text().splitlines() if l.startswith(\"VmRSS:\")][0].split()[1]) for p in pathlib.Path(\"/proc\").glob(\"[0-9]*/status\") if \"Name:\\tterrane-fuse\" in p.read_text()))'").strip()
      )
      assert max_fuse_rss_kib < 32 * 1024, f"terrane-fuse VmRSS too high ({max_fuse_rss_kib} KiB)"

      # Now demand-read the 16 MiB file through lazy FUSE and verify its SHA-256 matches!
      got_lazy_sha = run_as(
          "alice",
          "aos-sandbox exec consumer -- sha256sum /mnt/lazy/unread-16m.bin",
          timeout=60,
      ).split()[0]
      assert got_lazy_sha == lazy_expected_sha, (got_lazy_sha, lazy_expected_sha)

      # Verify staging lives on XFS disk (`/var/lib/aos-sandbox`), NOT `/run` tmpfs!
      vm.succeed("test -s /var/cache/terrane/cache/state/access-log.txt")
      vm.succeed("test ! -d /run/aos-sandbox/*/terrane-trees")

      # 6. Producer updates /work/out to v2 and publishes seq=2; hot-refresh consumer via MOVE_MOUNT_BENEATH.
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
      assert pub2["seq"] >= 2 and pub2["commit"] != pub1["commit"], (pub1, pub2)

      assert run_as("alice", "aos-sandbox exec consumer -- cat /mnt/art/data.txt").strip() == "v1"
      run_as("alice", "aos-sandbox refresh consumer art")
      assert run_as("alice", "aos-sandbox exec consumer -- cat /mnt/art/data.txt").strip() == "v2"
      assert run_as("alice", "aos-sandbox exec consumer -- /mnt/art/tool.sh").strip() == "tool-ran-v2"

      # 7. Verify snapshot_terrane.rs setuid/setgid bit stripping on snapshot publish + restore --from-terrane!
      run_as("alice", "aos-sandbox stop producer")
      run_as("alice", "aos-sandbox snapshot create producer snap1")
      run_as("alice", "aos-sandbox snapshot publish producer snap1 --to heads/snap-suid", timeout=60)
      run_as("alice", f"aos-sandbox create restored --base {shlex.quote(SANDBOX_BASE)}")
      run_as("alice", "aos-sandbox restore restored --from-terrane heads/snap-suid", timeout=60)
      run_as("alice", "aos-sandbox start restored", timeout=90)
      upper_suid_mode = run_as("alice", "aos-sandbox exec restored -- stat -c %a /etc/setuid-test.sh").strip()
      work_suid_mode = run_as("alice", "aos-sandbox exec restored -- stat -c %a /work/work-suid.sh").strip()
      assert upper_suid_mode == "755", f"expected setuid/setgid stripped on upper snapshot restore (755), got {upper_suid_mode}"
      assert work_suid_mode == "755", f"expected setuid/setgid stripped on work snapshot restore (755), got {work_suid_mode}"

      # 8. Seed a brand-new sandbox using `--seed terrane:heads/artifacts`!
      run_as(
          "alice",
          f"aos-sandbox create seeded --base {shlex.quote(SANDBOX_BASE)} --seed terrane:heads/artifacts",
      )
      run_as("alice", "aos-sandbox start seeded", timeout=90)
      assert run_as("alice", "aos-sandbox exec seeded -- cat /work/data.txt").strip() == "v2"
      assert run_as("alice", "aos-sandbox exec seeded -- /work/tool.sh").strip() == "tool-ran-v2"
      assert run_as("alice", "aos-sandbox exec seeded -- cat /proc/1/comm").strip() == "systemd"
      fail_as("alice", "aos-sandbox exec seeded -- systemctl is-active --quiet nix-daemon.socket")
      fail_as("alice", "aos-sandbox exec seeded -- systemctl is-active --quiet nix-daemon.service")
      vm.fail("systemctl is-active --quiet 'aos-sandbox-*-nix.service'")
      run_as(
          "alice",
          "aos-sandbox exec seeded -- /bin/sh -c 'mkdir -p /nix/store/00000000000000000000000000000000-local-build && printf built-inside > /nix/store/00000000000000000000000000000000-local-build/out.txt'",
      )
      assert (
          run_as("alice", "aos-sandbox exec seeded -- cat /nix/store/00000000000000000000000000000000-local-build/out.txt").strip()
          == "built-inside"
      )
      vm.succeed("test ! -e /nix/store/00000000000000000000000000000000-local-build")

      # 9. Run online two-mark `terrane-gc --once` with `issuer_keys` configured cleanly!
      vm.succeed(
          f"terrane-gc --config /etc/terrane/config.toml --fs-root /var/lib/terrane/store --issuer-key {shlex.quote(ISSUER_PUB_HEX)} --once"
      )

      # 10. Policy & formal-model enforcement:
      fail_as("alice", "aos-sandbox attach --write consumer bad_rw terrane:heads/artifacts")
      fail_as("alice", "aos-sandbox attach --domain private/forbidden consumer bad_dom terrane:heads/artifacts")
      fail_as("alice", "aos-sandbox export terrane --domain private/forbidden producer heads/artifacts")

      # 11. Tear down all sandboxes and verify ZERO leaked leases remain across all domain caches!
      listed = run_as("alice", "aos-sandbox ls")
      assert all(n in listed for n in ("seeded", "consumer", "consumer_dot", "consumer_dash", "producer", "restored")), listed
      for name in ("seeded", "restored", "consumer", "consumer_dot", "consumer_dash"):
          run_as("alice", f"aos-sandbox stop {name}")
      for name in ("seeded", "restored", "consumer", "consumer_dot", "consumer_dash", "producer"):
          run_as("alice", f"aos-sandbox rm {name}")

      for state_dir in (
          "/var/cache/terrane/cache/state",
          "/var/cache/terrane/dom-a-db/state",
          "/var/cache/terrane/dom-a--b/state",
      ):
          leaked = count_active_leases(state_dir)
          assert leaked == 0, f"leaked {leaked} active leases in {state_dir} after sandbox teardown"

      print("ALL FULL SANDBOX + TERRANE INTEGRATION TESTS PASSED")
    '';
  }
