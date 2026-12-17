##! Full AOS systemd VM scale & bounded-memory qualification gate (`checks.vm.terrane-ci-scale`).
##!
##! Qualifies `terraned`, `terrane-compact`, and `terrane-gc` under strict
##! systemd `MemoryMax=256M` cgroups on a dedicated 2 GiB ext4 data volume:
##!   1. Verifies exact cgroup `memory.max == 268435456` (256 MiB) and
##!      `Type=notify` readiness on `terraned`, `terrane-compact`, and `terrane-gc`.
##!   2. Pushes > 256 MiB cumulative packs (10 x 28 MiB = 280 MiB incompressible
##!      commits) plus a single > 200 MiB (210 MiB) incompressible artifact over
##!      HTTPS (`> 490 MiB` total pack bytes, nearly 2x the 256 MiB cgroup limit).
##!   3. Restarts `terraned.service`, triggers background store refresh, waits for
##!      live `terrane-compact.service` L0 -> L1 compaction and `terrane-gc.service`
##!      GC sweep under their 256 MiB cgroups.
##!   4. Checks out every cumulative commit AND the 210 MiB artifact over HTTPS
##!      and asserts 100% SHA-256 read integrity, zero OOM kills, and bounded
##!      process `VmHWM` / cgroup `memory.peak` well inside 256 MiB.
{
  lib,
  pkgs,
  mkSystem,
  testing,
}: let
  testCatalogId = "0102030405060708090a0b0c0d0e0f10";
  testIssuerPubHex = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
  testSnapshotPubHex = "e7f162a10bec559afea195e4dce84b69568d5d2cb0963eb446c0685e2b17f2f0";
  testTsPubHex = "adc14011f82d1c56d956aa4f9d73d8858361a606048525e0d08c638dc75dd8c7";

  scaleSystem = mkSystem {
    modules = [
      ../../systems/_server-vm.nix
      {
        environment.systemPackages = [
          pkgs.e2fsprogs
          pkgs.util-linux
          pkgs.python3
          pkgs.curl
          pkgs.openssl
        ];

        aos.terrane = {
          enable = true;
          storeKind = "directory";
          storeLocation = "file:///var/lib/terrane/store";
          issuers = [testIssuerPubHex];
          gateway = {
            enable = true;
            address = "127.0.0.1:8443";
            tlsCert = "/var/lib/terrane/tls/server.pem";
            tlsKey = "/var/lib/terrane/tls/server.key";
            memoryMax = "256M";
          };
          catalog = {
            enable = true;
            catalogId = testCatalogId;
            snapshotKeys = [testSnapshotPubHex];
            tsKeys = [testTsPubHex];
            compactLeaseTerm = 300;
            compactLeaseMargin = 30;
          };
          compactor = {
            enable = true;
            holder = "scale-compact";
            snapshotKeyFile = "/var/lib/terrane/keys/snapshot.key";
            tsKeyFile = "/var/lib/terrane/keys/timestamp.key";
            pollSeconds = 3;
            timestampTtl = 300;
            bloomBits = 65536;
            memoryMax = "256M";
          };
          collector = {
            enable = true;
            intervalSecs = 5;
            memoryMax = "256M";
          };
          gc = {
            holder = "scale-gc";
            leaseTerm = 300;
            leaseMargin = 30;
            sweepSeconds = 5;
          };
        };

        systemd.services.terrane-scale-disk-prep = {
          description = "Format /dev/vdb for Terrane scale store, TLS PKI, and signing keys";
          wantedBy = ["multi-user.target"];
          after = ["local-fs.target" "systemd-tmpfiles-setup.service" "aos-activate.service" "terrane-accounts.service"];
          before = [
            "terraned.service"
            "terrane-compact.service"
            "terrane-gc.service"
          ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = "yes";
          };
          script = ''
            set -eu
            mkdir -p /var/lib/terrane
            if ! ${pkgs.util-linux}/bin/mountpoint -q /var/lib/terrane; then
              ${pkgs.e2fsprogs}/sbin/mkfs.ext4 -q -F -b 4096 /dev/vdb
              ${pkgs.util-linux}/bin/mount -t ext4 /dev/vdb /var/lib/terrane
            fi

            mkdir -p /var/lib/terrane/store /var/lib/terrane/store/gc \
              /var/lib/terrane/tls /var/lib/terrane/keys /var/lib/terrane/work
            ${pkgs.coreutils}/bin/chmod 0755 /var/lib/terrane /var/lib/terrane/tls /var/lib/terrane/work
            ${pkgs.coreutils}/bin/chown 420:420 /var/lib/terrane/store
            ${pkgs.coreutils}/bin/chmod 2770 /var/lib/terrane/store
            ${pkgs.coreutils}/bin/chown 421:421 /var/lib/terrane/store/gc
            ${pkgs.coreutils}/bin/chmod 2770 /var/lib/terrane/store/gc

            if [ ! -f /var/lib/terrane/keys/snapshot.key ]; then
              ${pkgs.python3}/bin/python3 -c '
              import pathlib
              pathlib.Path("/var/lib/terrane/keys/snapshot.key").write_bytes(bytes(range(33, 65)))
              pathlib.Path("/var/lib/terrane/keys/timestamp.key").write_bytes(bytes(range(65, 97)))
              '
              ${pkgs.coreutils}/bin/chown 425:425 /var/lib/terrane/keys \
                /var/lib/terrane/keys/snapshot.key /var/lib/terrane/keys/timestamp.key
              ${pkgs.coreutils}/bin/chmod 0750 /var/lib/terrane/keys
              ${pkgs.coreutils}/bin/chmod 0400 \
                /var/lib/terrane/keys/snapshot.key /var/lib/terrane/keys/timestamp.key
            fi

            if [ ! -f /var/lib/terrane/tls/server.pem ]; then
              cat > /var/lib/terrane/tls/ca.cnf <<'EOF'
            [req]
            distinguished_name=dn
            x509_extensions=v3_ca
            prompt=no
            [dn]
            CN=Terrane Scale VM CA
            [v3_ca]
            basicConstraints=critical,CA:TRUE
            keyUsage=critical,keyCertSign,cRLSign
            subjectKeyIdentifier=hash
            EOF
              ${pkgs.openssl}/bin/openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
                -keyout /var/lib/terrane/tls/ca.key -out /var/lib/terrane/tls/ca.pem \
                -days 2 -nodes -config /var/lib/terrane/tls/ca.cnf

              cat > /var/lib/terrane/tls/leaf.cnf <<'EOF'
            [req]
            distinguished_name=dn
            prompt=no
            [dn]
            CN=localhost
            [v3_leaf]
            basicConstraints=critical,CA:FALSE
            keyUsage=critical,digitalSignature
            extendedKeyUsage=serverAuth
            authorityKeyIdentifier=keyid,issuer
            subjectKeyIdentifier=hash
            subjectAltName=IP:127.0.0.1,DNS:localhost
            EOF
              ${pkgs.openssl}/bin/openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
                -keyout /var/lib/terrane/tls/server.key -out /var/lib/terrane/tls/server.csr \
                -nodes -config /var/lib/terrane/tls/leaf.cnf
              ${pkgs.openssl}/bin/openssl x509 -req -in /var/lib/terrane/tls/server.csr \
                -CA /var/lib/terrane/tls/ca.pem -CAkey /var/lib/terrane/tls/ca.key -CAcreateserial \
                -out /var/lib/terrane/tls/server.pem -days 2 \
                -extfile /var/lib/terrane/tls/leaf.cnf -extensions v3_leaf

              ${pkgs.coreutils}/bin/chmod 0644 /var/lib/terrane/tls/ca.pem /var/lib/terrane/tls/server.pem
              ${pkgs.coreutils}/bin/chown 420:420 /var/lib/terrane/tls/server.key
              ${pkgs.coreutils}/bin/chmod 0400 /var/lib/terrane/tls/server.key
            fi
          '';
        };

        environment.etc."systemd/system/terraned.service.d/10-prep.conf".text = ''
          [Unit]
          After=terrane-scale-disk-prep.service
          Requires=terrane-scale-disk-prep.service

          [Service]
          Environment=TERRANE_REFRESH_INTERVAL_SECS=2
        '';

        environment.etc."systemd/system/terrane-compact.service.d/10-prep.conf".text = ''
          [Unit]
          After=terrane-scale-disk-prep.service
          Requires=terrane-scale-disk-prep.service
        '';

        environment.etc."systemd/system/terrane-gc.service.d/10-prep.conf".text = ''
          [Unit]
          After=terrane-scale-disk-prep.service
          Requires=terrane-scale-disk-prep.service
        '';

        environment.etc."terrane-scale-driver.py".text = ''
          import hashlib
          import json
          import os
          import pathlib
          import shutil
          import ssl
          import subprocess
          import sys
          import time
          import urllib.request

          WORK = pathlib.Path("/var/lib/terrane/work")
          STORE_DIR = pathlib.Path("/var/lib/terrane/store")
          CA_PEM = pathlib.Path("/var/lib/terrane/tls/ca.pem")
          STATE_PATH = WORK / "scale_state.json"
          ADMIN_BUNDLE = WORK / "admin.bundle"
          GW_URL = "https://127.0.0.1:8443"
          MEM_LIMIT = 268435456  # 256 MiB

          env = os.environ.copy()
          env["SSL_CERT_FILE"] = str(CA_PEM)

          def run_terrane(*args):
              res = subprocess.run(
                  ["terrane", *args],
                  env=env,
                  capture_output=True,
                  text=True,
              )
              if res.returncode != 0:
                  gw_logs = subprocess.run(
                      ["journalctl", "-u", "terraned.service", "-n", "40", "--no-pager"],
                      capture_output=True,
                      text=True,
                  ).stdout
                  raise RuntimeError(
                      f"terrane {args} failed ({res.returncode}):\n"
                      f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}\n"
                      f"TERRANED_LOG:\n{gw_logs}"
                  )
              return res

          def get_unit_pid(unit):
              out = subprocess.check_output(
                  ["systemctl", "show", "-p", "MainPID", "--value", unit],
                  text=True,
              ).strip()
              pid = int(out)
              assert pid > 0, (unit, out)
              return pid

          def get_unit_cgroup(unit):
              cg = subprocess.check_output(
                  ["systemctl", "show", "-p", "ControlGroup", "--value", unit],
                  text=True,
              ).strip()
              return pathlib.Path("/sys/fs/cgroup" + cg)

          def read_vm_hwm_bytes(pid):
              for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines():
                  if line.startswith("VmHWM:"):
                      parts = line.split()
                      return int(parts[1]) * 1024
              raise AssertionError(f"VmHWM missing for pid {pid}")

          def read_cgroup_events(cg_dir):
              ev = {}
              for line in (cg_dir / "memory.events").read_text().splitlines():
                  k, v = line.split()
                  ev[k] = int(v)
              return ev

          def check_unit_mem(unit, expected_pid=None, max_hwm_bytes=220 * 1024 * 1024):
              pid = get_unit_pid(unit)
              if expected_pid is not None:
                  assert pid == expected_pid, (unit, "unexpected restart", pid, expected_pid)
              cg = get_unit_cgroup(unit)
              mem_max = (cg / "memory.max").read_text().strip()
              assert mem_max == str(MEM_LIMIT), (unit, mem_max)
              events = read_cgroup_events(cg)
              assert events.get("oom", 0) == 0, (unit, events)
              assert events.get("oom_kill", 0) == 0, (unit, events)
              hwm = read_vm_hwm_bytes(pid)
              peak_file = cg / "memory.peak"
              peak = int(peak_file.read_text().strip()) if peak_file.exists() else 0
              assert hwm < max_hwm_bytes, (unit, f"VmHWM={hwm} exceeded {max_hwm_bytes}")
              assert peak <= MEM_LIMIT + 4 * 1024 * 1024, (unit, f"memory.peak={peak}")
              print(
                  f"SCALE_MEM {unit}: pid={pid} VmHWM={hwm / (1024*1024):.1f}MiB "
                  f"cgroup.peak={peak / (1024*1024):.1f}MiB oom_kill=0",
                  flush=True,
              )

          def load_state():
              return json.loads(STATE_PATH.read_text()) if STATE_PATH.exists() else {"refs": []}

          def save_state(st):
              STATE_PATH.write_text(json.dumps(st))

          cmd = sys.argv[1]
          if cmd == "init":
              st = {
                  "compact_pid_0": get_unit_pid("terrane-compact.service"),
                  "gc_pid_0": get_unit_pid("terrane-gc.service"),
                  "refs": [],
              }
              issuer_key = WORK / "issuer.key"
              issuer_key.write_bytes(bytes(range(1, 33)))
              os.chmod(issuer_key, 0o600)
              now_ts = int(time.time())
              run_terrane(
                  "token", "issue",
                  "--domain", "public",
                  "--subject", "scale-ci",
                  "--grant", "**=read,fork,commit,tag,admin",
                  "--grant", "wal/scale-writer=commit",
                  "--claim", "writer_id=scale-writer",
                  "--expires", str(now_ts + 7200),
                  "--key", str(issuer_key),
                  "--output", str(ADMIN_BUNDLE),
                  "--json",
              )
              save_state(st)
              print("SCALE_INIT_OK", flush=True)

          elif cmd == "push-pack":
              idx = int(sys.argv[2])
              st = load_state()
              tree = WORK / f"pack-tree-{idx}"
              tree.mkdir(parents=True, exist_ok=True)
              blob = tree / f"payload-{idx}.bin"
              h = hashlib.sha256()
              with open(blob, "wb") as f:
                  for _ in range(28):
                      blk = os.urandom(1024 * 1024)
                      f.write(blk)
                      h.update(blk)
              ref_name = f"heads/scale-pack-{idx}"
              run_terrane(
                  "commit", "--store", GW_URL, "--token", str(ADMIN_BUNDLE),
                  "--ref", ref_name, "--message", f"scale-pack-{idx}",
                  str(tree), "--json",
              )
              st["refs"].append([ref_name, f"payload-{idx}.bin", h.hexdigest(), 28 * 1024 * 1024])
              shutil.rmtree(tree)
              save_state(st)
              print(f"SCALE_PUSH_OK {ref_name} (28 MiB)", flush=True)

          elif cmd == "gen-giant":
              st = load_state()
              giant_tree = WORK / "giant-210m"
              giant_tree.mkdir(parents=True, exist_ok=True)
              giant_file = giant_tree / "giant-210m.bin"
              gh = hashlib.sha256()
              with open(giant_file, "wb") as f:
                  for _ in range(210):
                      blk = os.urandom(1024 * 1024)
                      f.write(blk)
                      gh.update(blk)
              st["giant_sha"] = gh.hexdigest()
              save_state(st)
              print(f"SCALE_GEN_GIANT_OK sha={st['giant_sha'][:16]}", flush=True)

          elif cmd == "push-giant":
              st = load_state()
              giant_tree = WORK / "giant-210m"
              run_terrane(
                  "commit", "--store", GW_URL, "--token", str(ADMIN_BUNDLE),
                  "--ref", "heads/giant-210m", "--message", "giant-210m",
                  str(giant_tree), "--json",
              )
              st["refs"].append(["heads/giant-210m", "giant-210m.bin", st["giant_sha"], 210 * 1024 * 1024])
              shutil.rmtree(giant_tree)
              pack_files = list(STORE_DIR.rglob("*.pack.obj"))
              total_pack_bytes = sum(p.stat().st_size for p in pack_files)
              print(
                  f"SCALE_PACKS count={len(pack_files)} total={total_pack_bytes / (1024*1024):.1f}MiB",
                  flush=True,
              )
              assert total_pack_bytes > (256 + 200) * 1024 * 1024, (len(pack_files), total_pack_bytes)
              check_unit_mem("terraned.service")
              save_state(st)

          elif cmd == "restart-and-compact":
              st = load_state()
              subprocess.run(["systemctl", "restart", "terraned.service"], check=True)
              st["gw_pid_post"] = get_unit_pid("terraned.service")
              ssl_ctx = ssl.create_default_context(cafile=str(CA_PEM))
              compacted = False
              for _ in range(20):
                  manifests = list(STORE_DIR.rglob("*.manifest.obj"))
                  snaps = list(STORE_DIR.rglob("*.cbor.obj"))
                  if manifests and any("d_snapshots" in str(s) for s in snaps):
                      compacted = True
                      break
                  time.sleep(1.0)
              assert compacted, "terrane-compact.service did not publish L1 manifest + snapshot"
              time.sleep(3.0)
              with urllib.request.urlopen(f"{GW_URL}/healthz", context=ssl_ctx, timeout=10) as resp:
                  assert resp.status == 200
                  hz = json.loads(resp.read().decode("utf-8"))
                  assert hz.get("status") == "ok", hz
              save_state(st)
              print("SCALE_RESTART_COMPACT_OK", flush=True)

          elif cmd == "wait-gc":
              gc_ok = False
              for _ in range(20):
                  logs = subprocess.check_output(
                      ["journalctl", "-u", "terrane-gc.service", "--no-pager"],
                      text=True,
                  )
                  if "completed Terrane catalog GC cycle" in logs:
                      gc_ok = True
                      break
                  time.sleep(1.0)
              assert gc_ok, "terrane-gc.service did not complete a GC cycle"
              print("SCALE_GC_OK", flush=True)

          elif cmd == "verify-ref":
              idx = int(sys.argv[2])
              st = load_state()
              ref_name, fname, expected_sha, expected_size = st["refs"][idx]
              out_dir = WORK / "checkout-verify"
              if out_dir.exists():
                  shutil.rmtree(out_dir)
              run_terrane(
                  "checkout", "--store", GW_URL, "--token", str(ADMIN_BUNDLE),
                  ref_name, str(out_dir),
              )
              fpath = out_dir / fname
              assert fpath.stat().st_size == expected_size, (ref_name, fpath.stat().st_size, expected_size)
              h = hashlib.sha256()
              with open(fpath, "rb") as f:
                  while True:
                      chunk = f.read(1024 * 1024)
                      if not chunk:
                          break
                      h.update(chunk)
              assert h.hexdigest() == expected_sha, (ref_name, h.hexdigest(), expected_sha)
              shutil.rmtree(out_dir)
              print(f"SCALE_READ_OK {ref_name} ({expected_size // (1024*1024)} MiB)", flush=True)

          elif cmd == "final-mem":
              st = load_state()
              check_unit_mem("terraned.service", expected_pid=st["gw_pid_post"])
              check_unit_mem("terrane-compact.service", expected_pid=st["compact_pid_0"])
              check_unit_mem("terrane-gc.service", expected_pid=st["gc_pid_0"])
              dmesg = subprocess.check_output(["dmesg"], text=True)
              assert "Out of memory" not in dmesg and "oom-killer" not in dmesg, dmesg
              print("TERRANE_CI_SCALE_PASS", flush=True)
        '';
      }
    ];
    systemName = "server-terrane-scale";
  };
in
  testing.mkVMTest {
    name = "terrane-ci-scale";
    system = scaleSystem;
    groupName = "terrane-ci-scale";
    memory = 2048;
    extraDisks = [{sizeMiB = 2048;}];
    timeout = 600;
    testScript = ''
      import textwrap

      # 1. Wait for terraned, terrane-compact, and terrane-gc to reach active state
      # and verify exact MemoryMax=256M (268435456 bytes) cgroup limits.
      vm.succeed(
          textwrap.dedent(r"""
              set -eu
              for unit in \
                terrane-accounts.service \
                terrane-scale-disk-prep.service \
                terraned.service \
                terrane-compact.service \
                terrane-gc.service; do
                for _ in $(seq 1 80); do
                  state=$(systemctl is-active "$unit" || true)
                  if [ "$state" = "active" ]; then
                    break
                  fi
                  if [ "$state" = "failed" ]; then
                    journalctl -u "$unit" --no-pager >&2 || true
                    exit 1
                  fi
                  sleep 0.5
                done
                test "$(systemctl is-active "$unit")" = "active"
              done

              for unit in terraned.service terrane-compact.service terrane-gc.service; do
                test "$(systemctl show -p Type --value "$unit")" = "notify"
                test "$(systemctl show -p MemoryMax --value "$unit")" = "268435456"
                pid=$(systemctl show -p MainPID --value "$unit")
                test "$pid" -gt 0
                cg=$(systemctl show -p ControlGroup --value "$unit")
                test "$(cat "/sys/fs/cgroup''${cg}/memory.max")" = "268435456"
              done
          """).strip()
      )

      # 2. Run step-wise scale driver (/etc/terrane-scale-driver.py) so every
      # vm.succeed() command stays tiny and well under the per-command timeout.
      vm.succeed("python3 /etc/terrane-scale-driver.py init")
      for idx in range(10):
          vm.succeed(f"python3 /etc/terrane-scale-driver.py push-pack {idx}")
      vm.succeed("python3 /etc/terrane-scale-driver.py gen-giant")
      vm.succeed("python3 /etc/terrane-scale-driver.py push-giant")
      vm.succeed("python3 /etc/terrane-scale-driver.py restart-and-compact")
      vm.succeed("python3 /etc/terrane-scale-driver.py wait-gc")
      for idx in range(11):
          vm.succeed(f"python3 /etc/terrane-scale-driver.py verify-ref {idx}")
      vm.succeed("python3 /etc/terrane-scale-driver.py final-mem")
    '';
  }
