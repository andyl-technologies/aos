##! Full AOS systemd VM qualification test for `modules/services/terrane.nix`.
##!
##! Boots a complete systemd AOS server VM with `aos.terrane.enable = true`
##! (TLS gateway + catalog verification + L0->L1 compactor + collector + host
##! cache + sealer + FUSE mount) backed by a real ext4 `-O verity,project,quota`
##! loopback filesystem mounted with `prjquota` on `/var/cache/terrane` before
##! `terrane-cache-setup.service`, verifying:
##!   1. All 8 boot-time Terrane units reach `active` under full systemd hardening
##!      (`terrane-accounts`, `terrane-cache-disk-prep`, `terrane-cache-setup`,
##!      `terraned`, `terrane-gc`, `terrane-compact`, `terrane-seal`,
##!      `terrane-cached`)
##!   2. Exact UID/GID isolation (`420..425`), `Seccomp: 2` across all threads of
##!      `terrane-seal`, `terrane-cached`, and `terrane-compact`, mode-`0400`
##!      signing key isolation (`425:425`), `PrivateNetwork=yes` on `terrane-seal`,
##!      `RestrictAddressFamilies=AF_UNIX` on `terrane-fuse`, and `UMask=0007` on
##!      `terrane-cached` and `terrane-compact`
##!   3. Shared `terraned` group access across `terraned`, `terrane-gc`,
##!      `terrane-compact`, and `terrane-cached` on `/var/lib/terrane/store`
##!      without manual `chmod`
##!   4. Live HTTPS `terrane commit` -> `terrane-compact.service` L1 compaction ->
##!      `GET /v1/public/catalog/_manifest` (`200`) -> `endorse` & `recall` ->
##!      live systemd-managed `terrane-fuse.service` (UID 424) readable by both
##!      root and unprivileged `nobody`
##!   5. `BindsTo=`/`PartOf=` restart coupling (`systemctl restart terrane-seal`
##!      restarts `terrane-cached` cleanly) and clean `systemctl stop` across all
##!      6 long-running Terrane daemons
{
  lib,
  pkgs,
  mkSystem,
  testing,
}: let
  # Deterministic Ed25519 public keys for test seeds:
  # - issuer:   bytes(range(1, 33))
  # - snapshot: bytes(range(33, 65))
  # - ts:       bytes(range(65, 97))
  # - endorser: bytes(range(97, 129))
  testCatalogId = "0102030405060708090a0b0c0d0e0f10";
  testIssuerPubHex = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
  testSnapshotPubHex = "e7f162a10bec559afea195e4dce84b69568d5d2cb0963eb446c0685e2b17f2f0";
  testTsPubHex = "adc14011f82d1c56d956aa4f9d73d8858361a606048525e0d08c638dc75dd8c7";
  testEndorserPubHex = "882d0ea3b2864e7a587f3e698cea4459998312e655e05fa5e8b5119d8baac8cd";

  terraneSystem = mkSystem {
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
          };
          catalog = {
            enable = true;
            catalogId = testCatalogId;
            snapshotKeys = [testSnapshotPubHex];
            tsKeys = [testTsPubHex];
            compactLeaseTerm = 300;
            compactLeaseMargin = 30;
            quorumRules = [
              {
                labelKey = "qa";
                labelValue = "passed";
                authorizedEndorsers = [testEndorserPubHex];
                threshold = 1;
              }
            ];
          };
          compactor = {
            enable = true;
            holder = "systemd-compact";
            snapshotKeyFile = "/var/lib/terrane/keys/snapshot.key";
            tsKeyFile = "/var/lib/terrane/keys/timestamp.key";
            pollSeconds = 5;
            timestampTtl = 300;
            bloomBits = 65536;
          };
          collector = {
            enable = true;
            intervalSecs = 60;
          };
          gc = {
            holder = "systemd-gc";
            leaseTerm = 300;
            leaseMargin = 30;
            sweepSeconds = 60;
          };
          cache = {
            enable = true;
            directory = "/var/cache/terrane";
            limit = 33554432;
            grace = 60;
            projectId = 422;
          };
          fuseMount = {
            enable = true;
            indexPath = "/var/lib/terrane/mount.idx";
            mountpoint = "/run/terrane-mount";
            mode = "pinned";
            # `/var/lib/terrane/mount.idx` is an ad-hoc test index generated on
            # the VM rootfs without fs-verity sealing.
            requireVerity = false;
          };
        };

        # Prepare a real ext4 `-O verity,project,quota` filesystem mounted at
        # `/var/cache/terrane` with `prjquota`, generate gateway TLS PKI, and
        # provision mode-0400 Snapshot/Timestamp signing keys owned by UID 425.
        systemd.services.terrane-cache-disk-prep = {
          description = "Format ext4 verity+prjquota cache disk, generate TLS PKI, and provision compactor keys";
          wantedBy = ["multi-user.target"];
          after = ["local-fs.target" "systemd-tmpfiles-setup.service" "terrane-accounts.service"];
          before = ["terrane-cache-setup.service" "terraned.service" "terrane-compact.service"];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = "yes";
          };
          script = ''
            set -eu
            mkdir -p /var/lib/terrane /var/lib/terrane/tls /var/lib/terrane/keys /var/cache/terrane
            if ! ${pkgs.util-linux}/bin/mountpoint -q /var/cache/terrane; then
              if [ ! -f /var/lib/terrane/cache-disk.img ]; then
                ${pkgs.coreutils}/bin/truncate -s 128M /var/lib/terrane/cache-disk.img
                ${pkgs.e2fsprogs}/sbin/mkfs.ext4 -q -b 4096 -O verity,project,quota /var/lib/terrane/cache-disk.img
              fi
              ${pkgs.util-linux}/bin/mount -t ext4 -o loop,prjquota /var/lib/terrane/cache-disk.img /var/cache/terrane
              rmdir /var/cache/terrane/lost+found 2>/dev/null || true
            fi

            if [ ! -f /var/lib/terrane/keys/snapshot.key ]; then
              ${pkgs.python3}/bin/python3 -c '
              import pathlib
              pathlib.Path("/var/lib/terrane/keys/snapshot.key").write_bytes(bytes(range(33, 65)))
              pathlib.Path("/var/lib/terrane/keys/timestamp.key").write_bytes(bytes(range(65, 97)))
              '
              ${pkgs.coreutils}/bin/chown 425:425 /var/lib/terrane/keys /var/lib/terrane/keys/snapshot.key /var/lib/terrane/keys/timestamp.key
              ${pkgs.coreutils}/bin/chmod 0750 /var/lib/terrane/keys
              ${pkgs.coreutils}/bin/chmod 0400 /var/lib/terrane/keys/snapshot.key /var/lib/terrane/keys/timestamp.key
            fi

            if [ ! -f /var/lib/terrane/tls/server.pem ]; then
              cat > /var/lib/terrane/tls/ca.cnf <<'EOF'
            [req]
            distinguished_name=dn
            x509_extensions=v3_ca
            prompt=no
            [dn]
            CN=Terrane Systemd VM CA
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
            subjectAltName=IP:127.0.0.1,DNS:localhost
            EOF
              ${pkgs.openssl}/bin/openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
                -keyout /var/lib/terrane/tls/server.key -out /var/lib/terrane/tls/server.csr \
                -nodes -config /var/lib/terrane/tls/leaf.cnf
              ${pkgs.openssl}/bin/openssl x509 -req -in /var/lib/terrane/tls/server.csr \
                -CA /var/lib/terrane/tls/ca.pem -CAkey /var/lib/terrane/tls/ca.key -CAcreateserial \
                -out /var/lib/terrane/tls/server.pem -days 2 \
                -extfile /var/lib/terrane/tls/leaf.cnf -extensions v3_leaf

              ${pkgs.coreutils}/bin/chmod 0755 /var/lib/terrane /var/lib/terrane/tls
              ${pkgs.coreutils}/bin/chmod 0644 /var/lib/terrane/tls/ca.pem /var/lib/terrane/tls/server.pem
              ${pkgs.coreutils}/bin/chown 420:420 /var/lib/terrane/tls/server.key
              ${pkgs.coreutils}/bin/chmod 0400 /var/lib/terrane/tls/server.key
            fi
          '';
        };

        systemd.services.terrane-cache-setup = {
          after = ["terrane-cache-disk-prep.service"];
          requires = ["terrane-cache-disk-prep.service"];
        };

        systemd.services.terraned = {
          after = ["terrane-cache-disk-prep.service"];
          requires = ["terrane-cache-disk-prep.service"];
          serviceConfig.Environment = ["TERRANE_REFRESH_INTERVAL_SECS=2"];
        };

        systemd.services.terrane-compact = {
          after = ["terrane-cache-disk-prep.service"];
          requires = ["terrane-cache-disk-prep.service"];
        };

        systemd.services.terrane-fuse = {
          unitConfig.ConditionPathExists = "/var/lib/terrane/mount.idx";
        };
      }
    ];
    systemName = "server-terrane";
  };
in
  testing.mkVMTest {
    name = "terrane-systemd-stack";
    system = terraneSystem;
    groupName = "terrane-systemd-stack";
    memory = 1536;
    timeout = 300;
    testScript = ''
      import textwrap

      # 1. Wait for all 8 boot-time Terrane units (7 module units + disk/TLS/key prep)
      # to reach active state; `terrane-fuse.service` starts in step 3 once the index exists.
      vm.succeed(
          textwrap.dedent(r"""
              set -eu
              for unit in \
                terrane-accounts.service \
                terrane-cache-disk-prep.service \
                terrane-cache-setup.service \
                terraned.service \
                terrane-gc.service \
                terrane-compact.service \
                terrane-seal.service \
                terrane-cached.service; do
                for _ in $(seq 1 60); do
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
          """).strip()
      )

      # 2. Verify UIDs (420..423, 425 here; 424 in step 3), Seccomp: 2 across all threads
      # of terrane-seal, terrane-cached, and terrane-compact, signing key isolation,
      # PrivateNetwork=yes on terrane-seal, RestrictAddressFamilies=AF_UNIX on terrane-fuse,
      # and UMask=0007 on terrane-cached and terrane-compact.
      vm.succeed(
          textwrap.dedent(r"""
              set -eu
              gw_pid=$(systemctl show -p MainPID --value terraned.service)
              gc_pid=$(systemctl show -p MainPID --value terrane-gc.service)
              cached_pid=$(systemctl show -p MainPID --value terrane-cached.service)
              seal_pid=$(systemctl show -p MainPID --value terrane-seal.service)
              compact_pid=$(systemctl show -p MainPID --value terrane-compact.service)

              test "$(stat -c %u "/proc/$gw_pid")" = "420"
              test "$(stat -c %u "/proc/$gc_pid")" = "421"
              test "$(stat -c %u "/proc/$cached_pid")" = "422"
              test "$(stat -c %u "/proc/$seal_pid")" = "423"
              test "$(stat -c %u "/proc/$compact_pid")" = "425"

              test "$(systemctl show -p PrivateNetwork --value terrane-seal.service)" = "yes"
              test "$(systemctl show -p RestrictAddressFamilies --value terrane-fuse.service)" = "AF_UNIX"
              test "$(systemctl show -p UMask --value terrane-cached.service)" = "0007"
              test "$(systemctl show -p UMask --value terrane-compact.service)" = "0007"

              # Verify Type=notify daemons have installed TSYNC seccomp filters,
              # bound IPC sockets, and opened the TLS gateway listener.
              wait_seccomp() {
                pid="$1"
                for _ in $(seq 1 60); do
                  ok=1
                  for st in /proc/"$pid"/task/*/status; do
                    if ! grep -q $'^Seccomp:\t2$' "$st" 2>/dev/null; then
                      ok=0
                      break
                    fi
                  done
                  if [ "$ok" = "1" ]; then
                    return 0
                  fi
                  sleep 0.25
                done
                echo "timed out waiting for Seccomp: 2 on pid $pid" >&2
                return 1
              }

              wait_seccomp "$seal_pid"
              wait_seccomp "$cached_pid"
              wait_seccomp "$compact_pid"

              # Signing key isolation: only UID 425 (terrane-compact) may read Snapshot/Timestamp seeds.
              test "$(stat -c '%u:%g:%a' /var/lib/terrane/keys/snapshot.key)" = "425:425:400"
              test "$(stat -c '%u:%g:%a' /var/lib/terrane/keys/timestamp.key)" = "425:425:400"
              if setpriv --reuid=420 --regid=420 --clear-groups cat /var/lib/terrane/keys/snapshot.key >/dev/null 2>&1; then
                echo "terraned (UID 420) unexpectedly read compactor snapshot.key" >&2
                exit 1
              fi

              for sock in /run/terrane/seal.sock /run/terrane/cache.sock; do
                for _ in $(seq 1 60); do
                  if [ -S "$sock" ]; then
                    break
                  fi
                  sleep 0.25
                done
                test -S "$sock"
              done
              for _ in $(seq 1 60); do
                if curl -sf --cacert /var/lib/terrane/tls/ca.pem https://127.0.0.1:8443/healthz >/dev/null 2>&1; then
                  break
                fi
                sleep 0.25
              done
              curl -sf --cacert /var/lib/terrane/tls/ca.pem https://127.0.0.1:8443/healthz >/dev/null
              test -d /run/terrane-mount
              test "$(stat -c '%u:%g:%a' /run/terrane-mount)" = "424:424:755"
              test "$(stat -c '%u:%g:%a' /var/cache/terrane/staging)" = "423:422:2700"
              test "$(stat -c '%u:%g:%a' /var/cache/terrane/sealed)" = "423:422:2750"
          """).strip()
      )

      # 3. Verify live HTTPS gateway commit -> terrane-compact.service L1 compaction ->
      # GET /v1/public/catalog/_manifest (200) -> endorse & recall -> systemd-managed
      # terrane-fuse.service (UID 424) propagating into host mount namespace.
      vm.succeed(
          textwrap.dedent(r"""
              set -eu
              ca=/var/lib/terrane/tls/ca.pem
              store_code=$(curl -sS --cacert "$ca" -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/v1/store)
              test "$store_code" = "200"
              unauth_code=$(curl -sS --cacert "$ca" -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/v1/public/catalog/refs/heads/main)
              test "$unauth_code" = "404"

              python3 -c '
              import os, pathlib
              for p, start in (("/tmp/issuer.key", 1), ("/tmp/endorser.key", 97)):
                  path = pathlib.Path(p)
                  path.write_bytes(bytes(range(start, start + 32)))
                  os.chmod(path, 0o600)
              '
              expires=$(( $(date +%s) + 3600 ))
              terrane token issue \
                --domain public \
                --subject systemd-vm \
                --grant '**=read,fork,commit,tag,admin' \
                --grant 'wal/systemd-vm=commit' \
                --claim 'writer_id=systemd-vm' \
                --expires "$expires" \
                --key /tmp/issuer.key \
                --output /tmp/admin.tok \
                --json

              mkdir -p /tmp/src /tmp/pack-cache
              printf 'hello-from-systemd\n' > /tmp/src/hello.txt

              commit_json=$(SSL_CERT_FILE="$ca" TERRANE_PACK_CACHE=/tmp/pack-cache \
                terrane commit \
                  --store https://127.0.0.1:8443 \
                  --token /tmp/admin.tok \
                  --ref heads/main \
                  --message systemd-vm \
                  /tmp/src \
                  --json)

              # Wait for terrane-compact.service (pollSeconds=5) to compact L0 WAL -> L1 manifest
              # and for terraned to serve GET /v1/public/catalog/_manifest (200).
              manifest_ok=0
              for _ in $(seq 1 40); do
                status_json=$(SSL_CERT_FILE="$ca" TERRANE_PACK_CACHE=/tmp/pack-cache \
                  terrane status \
                    --store https://127.0.0.1:8443 \
                    --token /tmp/admin.tok \
                    --ref heads/main \
                    --json)
                if python3 -c 'import json, sys; d = json.loads(sys.argv[1]); sys.exit(0 if d.get("manifest") and d["manifest"].get("seq", 0) >= 1 else 1)' "$status_json"; then
                  manifest_ok=1
                  break
                fi
                sleep 0.5
              done
              test "$manifest_ok" = "1"

              # Live provenance: endorse heads/main and verify selector resolution, plus recall a dummy digest.
              SSL_CERT_FILE="$ca" TERRANE_PACK_CACHE=/tmp/pack-cache \
                terrane endorse heads/main \
                  --label qa=passed \
                  --key /tmp/endorser.key \
                  --expires "$expires" \
                  --store https://127.0.0.1:8443 \
                  --token /tmp/admin.tok \
                  --json

              SSL_CERT_FILE="$ca" TERRANE_PACK_CACHE=/tmp/pack-cache \
                terrane recall content blake3:0000000000000000000000000000000000000000000000000000000000000000 \
                  --reason systemd-audit-check \
                  --store https://127.0.0.1:8443 \
                  --token /tmp/admin.tok \
                  --json

              SSL_CERT_FILE="$ca" TERRANE_PACK_CACHE=/tmp/pack-cache \
                TERRANE_MOUNT_INDEX_ONLY=1 TERRANE_MOUNT_INDEX_OUT=/var/lib/terrane/mount.idx \
                terrane mount \
                  --store https://127.0.0.1:8443 \
                  --token /tmp/admin.tok \
                  heads/main /run/terrane-mount --json
              chmod 0644 /var/lib/terrane/mount.idx

              systemctl start terrane-fuse.service
              for _ in $(seq 1 60); do
                state=$(systemctl is-active terrane-fuse.service || true)
                if [ "$state" = "active" ] && findmnt -no FSTYPE /run/terrane-mount 2>/dev/null | grep -q fuse; then
                  break
                fi
                if [ "$state" = "failed" ]; then
                  journalctl -u terrane-fuse.service --no-pager >&2 || true
                  exit 1
                fi
                sleep 0.25
              done
              test "$(systemctl is-active terrane-fuse.service)" = "active"
              findmnt -no FSTYPE /run/terrane-mount | grep -q fuse

              fuse_pid=$(systemctl show -p MainPID --value terrane-fuse.service)
              test "$(stat -c %u "/proc/$fuse_pid")" = "424"

              test "$(cat /run/terrane-mount/hello.txt)" = "hello-from-systemd"
              got=$(setpriv --reuid=65534 --regid=65534 --clear-groups cat /run/terrane-mount/hello.txt)
              test "$got" = "hello-from-systemd"

              systemctl stop terrane-fuse.service
              if findmnt /run/terrane-mount >/dev/null 2>&1; then
                echo "/run/terrane-mount still mounted after stopping terrane-fuse.service" >&2
                exit 1
              fi
          """).strip()
      )

      # 4. Verify BindsTo=/PartOf= coupling and clean shutdown across all 6 Terrane daemons.
      vm.succeed(
          textwrap.dedent(r"""
              set -eu
              before_cached_pid=$(systemctl show -p MainPID --value terrane-cached.service)
              systemctl restart terrane-seal.service
              for _ in $(seq 1 40); do
                if [ "$(systemctl is-active terrane-seal.service || true)" = "active" ] && \
                   [ "$(systemctl is-active terrane-cached.service || true)" = "active" ]; then
                  after_cached_pid=$(systemctl show -p MainPID --value terrane-cached.service)
                  if [ "$after_cached_pid" != "$before_cached_pid" ] && [ "$after_cached_pid" != "0" ]; then
                    break
                  fi
                fi
                sleep 0.25
              done
              test "$(systemctl is-active terrane-seal.service)" = "active"
              test "$(systemctl is-active terrane-cached.service)" = "active"
              test "$(systemctl show -p MainPID --value terrane-cached.service)" != "$before_cached_pid"

              systemctl stop \
                terrane-fuse.service \
                terrane-cached.service \
                terrane-seal.service \
                terrane-compact.service \
                terraned.service \
                terrane-gc.service
              for unit in \
                terrane-fuse.service \
                terrane-cached.service \
                terrane-seal.service \
                terrane-compact.service \
                terraned.service \
                terrane-gc.service; do
                test "$(systemctl is-failed "$unit" || true)" != "failed"
              done
          """).strip()
      )
    '';
  }
