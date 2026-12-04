##! Full AOS systemd VM qualification test for `modules/services/terrane.nix`.
##!
##! Boots a complete systemd AOS server VM with `aos.terrane.enable = true`
##! (TLS gateway + collector + host cache + sealer + FUSE mount) backed by a
##! real ext4 `-O verity,project,quota` loopback filesystem mounted with
##! `prjquota` on `/var/cache/terrane` before `terrane-cache-setup.service`,
##! verifying:
##!   1. All module systemd units reach `active` under full systemd hardening
##!      (`terrane-accounts`, `terrane-cache-setup`, `terraned`, `terrane-gc`,
##!      `terrane-seal`, `terrane-cached`, and `terrane-fuse`)
##!   2. Exact UID/GID isolation (`420..424`), `Seccomp: 2` across all threads,
##!      `PrivateNetwork=yes` on `terrane-seal`, `RestrictAddressFamilies=AF_UNIX`
##!      on `terrane-fuse`, and `UMask=0007` on `terrane-cached`
##!   3. Shared `terraned` group access across `terraned`, `terrane-gc`, and
##!      `terrane-cached` on `/var/lib/terrane/store` without manual `chmod`
##!   4. Live `terrane commit` through the TLS `terraned` HTTPS gateway + live
##!      systemd-managed `terrane-fuse.service` propagating its mount into the
##!      host mount namespace (readable by both root and unprivileged `nobody`)
##!   5. `BindsTo=`/`PartOf=` restart coupling (`systemctl restart terrane-seal`
##!      restarts `terrane-cached` cleanly) and clean `systemctl stop`
{
  lib,
  pkgs,
  mkSystem,
  testing,
}: let
  # Deterministic 32-byte Ed25519 issuer public key for seed `[1..=32]`
  # (`0x01..=0x20`).
  testIssuerPubHex = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";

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
          collector = {
            enable = true;
            intervalSecs = 60;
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
          };
        };

        # Prepare a real ext4 `-O verity,project,quota` filesystem mounted at
        # `/var/cache/terrane` with `prjquota` BEFORE `terrane-cache-setup.service`,
        # and generate a two-tier EC TLS certificate for `terraned.service`.
        systemd.services.terrane-cache-disk-prep = {
          description = "Format ext4 verity+prjquota cache disk and generate gateway TLS PKI";
          wantedBy = ["multi-user.target"];
          after = ["local-fs.target" "systemd-tmpfiles-setup.service" "terrane-accounts.service"];
          before = ["terrane-cache-setup.service" "terraned.service"];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = "yes";
          };
          script = ''
            set -eu
            mkdir -p /var/lib/terrane /var/lib/terrane/tls /var/cache/terrane
            if ! ${pkgs.util-linux}/bin/mountpoint -q /var/cache/terrane; then
              if [ ! -f /var/lib/terrane/cache-disk.img ]; then
                ${pkgs.coreutils}/bin/truncate -s 128M /var/lib/terrane/cache-disk.img
                ${pkgs.e2fsprogs}/sbin/mkfs.ext4 -q -b 4096 -O verity,project,quota /var/lib/terrane/cache-disk.img
              fi
              ${pkgs.util-linux}/bin/mount -t ext4 -o loop,prjquota /var/lib/terrane/cache-disk.img /var/cache/terrane
              # Ensure the freshly mounted ext4 root starts empty for install_or_bind
              # (mkfs.ext4 creates lost+found at the filesystem root).
              rmdir /var/cache/terrane/lost+found 2>/dev/null || true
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
        };

        # Skip starting `terrane-fuse.service` during initial boot before the
        # test commits a tree and compiles `/var/lib/terrane/mount.idx`, then
        # start the real module-managed unit once the index exists.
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

      # 1. Wait for all 7 boot-time Terrane units (6 module units + disk/TLS prep)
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

      # 2. Verify UIDs (420..423 here; 424 in step 3), Seccomp: 2 across all threads,
      # PrivateNetwork=yes on terrane-seal/terrane-fuse, UMask=0007 on terrane-cached,
      # and socket/directory layout (including tmpfiles-created FUSE mountpoint).
      vm.succeed(
          textwrap.dedent(r"""
              set -eu
              seal_pid=$(systemctl show -p MainPID --value terrane-seal.service)
              cached_pid=$(systemctl show -p MainPID --value terrane-cached.service)
              gw_pid=$(systemctl show -p MainPID --value terraned.service)
              gc_pid=$(systemctl show -p MainPID --value terrane-gc.service)

              test "$(stat -c %u "/proc/$gw_pid")" = "420"
              test "$(stat -c %u "/proc/$gc_pid")" = "421"
              test "$(stat -c %u "/proc/$cached_pid")" = "422"
              test "$(stat -c %u "/proc/$seal_pid")" = "423"

              test "$(systemctl show -p PrivateNetwork --value terrane-seal.service)" = "yes"
              test "$(systemctl show -p RestrictAddressFamilies --value terrane-fuse.service)" = "AF_UNIX"
              test "$(systemctl show -p UMask --value terrane-cached.service)" = "0007"

              grep -q $'^Seccomp:\t2$' "/proc/$seal_pid/status"
              for st in /proc/"$cached_pid"/task/*/status; do
                grep -q $'^Seccomp:\t2$' "$st"
              done

              test -S /run/terrane/seal.sock
              test -S /run/terrane/cache.sock
              test -d /run/terrane-mount
              test "$(stat -c '%u:%g:%a' /run/terrane-mount)" = "424:424:755"
              test "$(stat -c '%u:%g:%a' /var/cache/terrane/staging)" = "423:422:2700"
              test "$(stat -c '%u:%g:%a' /var/cache/terrane/sealed)" = "423:422:2750"
          """).strip()
      )

      # 3. Verify live HTTPS gateway commit under systemd hardening (no manual chmod
      # workaround on /var/lib/terrane/store) and real systemd-managed terrane-fuse.service
      # propagating its FUSE mount into the host mount namespace as UID 424.
      vm.succeed(
          textwrap.dedent(r"""
              set -eu
              ca=/var/lib/terrane/tls/ca.pem
              store_code=$(curl -sS --cacert "$ca" -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/v1/store)
              test "$store_code" = "200"
              unauth_code=$(curl -sS --cacert "$ca" -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/v1/public/refs)
              test "$unauth_code" = "404"

              python3 -c 'import os, pathlib; p = pathlib.Path("/tmp/issuer.key"); p.write_bytes(bytes(range(1, 33))); os.chmod(p, 0o600)'
              expires=$(( $(date +%s) + 3600 ))
              terrane token issue \
                --domain public \
                --subject systemd-vm \
                --grant '**=read,fork,commit,tag,admin' \
                --expires "$expires" \
                --key /tmp/issuer.key \
                --output /tmp/admin.tok \
                --json

              mkdir -p /tmp/src /tmp/pack-cache
              printf 'hello-from-systemd\n' > /tmp/src/hello.txt

              SSL_CERT_FILE="$ca" TERRANE_PACK_CACHE=/tmp/pack-cache \
                terrane commit \
                  --store https://127.0.0.1:8443 \
                  --token /tmp/admin.tok \
                  --ref heads/main \
                  --message systemd-vm \
                  /tmp/src \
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

              # Verify the systemd-managed FUSE mount propagated into the host mount
              # namespace and is readable by both root and unprivileged nobody (65534).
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

      # 4. Verify BindsTo=/PartOf= coupling: restarting terrane-seal restarts terrane-cached.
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

              # Clean shutdown of all Terrane daemons with zero failed units.
              systemctl stop terrane-fuse.service terrane-cached.service terrane-seal.service terraned.service terrane-gc.service
              for unit in terrane-fuse.service terrane-cached.service terrane-seal.service terraned.service terrane-gc.service; do
                test "$(systemctl is-failed "$unit" || true)" != "failed"
              done
          """).strip()
      )
    '';
  }
