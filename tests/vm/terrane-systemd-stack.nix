##! Full AOS systemd VM qualification test for `modules/services/terrane.nix`.
##!
##! Boots a complete systemd AOS server VM with `aos.terrane.enable = true`
##! (TLS gateway + catalog verification + L0->L1 multi-domain compactor +
##! collector + legacy & multi-domain `[[caches]]` host caches + sealers +
##! fs-verity-enforced FUSE mount) backed by a real ext4 `-O verity,project,quota`
##! loopback filesystem mounted with `prjquota`, verifying:
##!   1. All boot-time Terrane units (including multi-domain `[[caches]]` units
##!      for `public` and `private/team`) reach `active` under `Type = "notify"`
##!      readiness (`MainPID > 0`, `ActiveState=active`, `Type=notify`)
##!   2. Exact UID/GID isolation (`420..425`), per-role `EnvironmentFile`
##!      isolation, `directory`-mode permission isolation (`terrane-cached`
##!      `ReadOnlyPaths` on `/var/lib/terrane/store`, `InaccessiblePaths` hiding
##!      `/var/lib/terrane/store/gc`, and refusal of store deletion/GC credential
##!      access by `terraned` and `terrane-cached`)
##!   3. Cgroup `MemoryMax` enforcement on all Terrane services
##!   4. `Seccomp: 2` across all threads of `terrane-seal`, `terrane-cached`,
##!      `terrane-compact`, and `terrane-fuse`, plus `--require-verity` on
##!      `terrane-fuse.service` with a real fs-verity-sealed structural index
##!   5. Multi-domain `[[caches]]` rendering in `/etc/terrane/config.toml` and
##!      live `terrane-compact --all-domains` compacting BOTH `public` and
##!      `private/team` into L1 manifests
##!   6. `BindsTo=`/`PartOf=` restart coupling (`systemctl restart terrane-seal`
##!      restarts `terrane-cached` cleanly) and clean `systemctl stop`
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
            environmentFile = "/var/lib/terrane/env/gateway.env";
            memoryMax = "512M";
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
            pollSeconds = 3;
            timestampTtl = 300;
            bloomBits = 65536;
            environmentFile = "/var/lib/terrane/env/compact.env";
            memoryMax = "512M";
          };
          collector = {
            enable = true;
            intervalSecs = 60;
            environmentFile = "/var/lib/terrane/env/gc.env";
            memoryMax = "512M";
          };
          gc = {
            holder = "systemd-gc";
            leaseTerm = 300;
            leaseMargin = 30;
            sweepSeconds = 60;
          };
          cache = {
            enable = true;
            directory = "/var/cache/terrane-vol/legacy";
            limit = 33554432;
            grace = 60;
            projectId = 422;
            environmentFile = "/var/lib/terrane/env/cache.env";
            memoryMax = "256M";
            sealMemoryMax = "128M";
            domains = {
              public = {
                domain = "public";
                directory = "/var/cache/terrane-vol/dom-public";
                limit = 16777216;
                grace = 60;
                projectId = 430;
                environmentFile = "/var/lib/terrane/env/cache-public.env";
                memoryMax = "256M";
                sealMemoryMax = "128M";
              };
              private-team = {
                domain = "private/team";
                directory = "/var/cache/terrane-vol/dom-team";
                limit = 16777216;
                grace = 60;
                projectId = 431;
                environmentFile = "/var/lib/terrane/env/cache-team.env";
                memoryMax = "256M";
                sealMemoryMax = "128M";
              };
            };
          };
          fuseMount = {
            enable = true;
            indexPath = "/var/cache/terrane-vol/indices/mount.idx";
            mountpoint = "/run/terrane-mount";
            mode = "pinned";
            requireVerity = true;
            memoryMax = "128M";
          };
        };

        # Prepare a real ext4 `-O verity,project,quota` filesystem mounted at
        # `/var/cache/terrane-vol` with `prjquota`, generate gateway TLS PKI,
        # provision mode-0400 Snapshot/Timestamp signing keys owned by UID 425,
        # and provision role-isolated mode-0400 EnvironmentFiles.
        systemd.services.terrane-cache-disk-prep = {
          description = "Format ext4 verity+prjquota cache disk, generate TLS PKI, keys, and role EnvironmentFiles";
          wantedBy = ["multi-user.target"];
          after = ["local-fs.target" "systemd-tmpfiles-setup.service" "aos-activate.service" "terrane-accounts.service"];
          before = [
            "terrane-cache-setup.service"
            "terrane-cache-setup-public.service"
            "terrane-cache-setup-private-team.service"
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
            mkdir -p /var/lib/terrane /var/lib/terrane/tls /var/lib/terrane/keys /var/lib/terrane/env /var/cache/terrane-vol
            if ! ${pkgs.util-linux}/bin/mountpoint -q /var/cache/terrane-vol; then
              if [ ! -f /var/lib/terrane/cache-disk.img ]; then
                ${pkgs.coreutils}/bin/truncate -s 192M /var/lib/terrane/cache-disk.img
                ${pkgs.e2fsprogs}/sbin/mkfs.ext4 -q -b 4096 -O verity,project,quota /var/lib/terrane/cache-disk.img
              fi
              ${pkgs.util-linux}/bin/mount -t ext4 -o loop,prjquota /var/lib/terrane/cache-disk.img /var/cache/terrane-vol
              rmdir /var/cache/terrane-vol/lost+found 2>/dev/null || true
            fi

            mkdir -p /var/cache/terrane-vol/legacy /var/cache/terrane-vol/dom-public /var/cache/terrane-vol/dom-team /var/cache/terrane-vol/indices
            ${pkgs.coreutils}/bin/chown 422:422 /var/cache/terrane-vol/legacy /var/cache/terrane-vol/dom-public /var/cache/terrane-vol/dom-team
            ${pkgs.coreutils}/bin/chmod 0750 /var/cache/terrane-vol/legacy /var/cache/terrane-vol/dom-public /var/cache/terrane-vol/dom-team
            ${pkgs.coreutils}/bin/chmod 0755 /var/cache/terrane-vol/indices

            # Role-isolated mode-0400 EnvironmentFiles owned strictly by each role UID.
            printf 'TERRANE_ROLE_MARKER=gateway\n' > /var/lib/terrane/env/gateway.env
            printf 'TERRANE_ROLE_MARKER=gc\n' > /var/lib/terrane/env/gc.env
            printf 'TERRANE_ROLE_MARKER=compact\n' > /var/lib/terrane/env/compact.env
            printf 'TERRANE_ROLE_MARKER=cache-legacy\n' > /var/lib/terrane/env/cache.env
            printf 'TERRANE_ROLE_MARKER=cache-public\n' > /var/lib/terrane/env/cache-public.env
            printf 'TERRANE_ROLE_MARKER=cache-team\n' > /var/lib/terrane/env/cache-team.env
            ${pkgs.coreutils}/bin/chown 420:420 /var/lib/terrane/env/gateway.env
            ${pkgs.coreutils}/bin/chown 421:421 /var/lib/terrane/env/gc.env
            ${pkgs.coreutils}/bin/chown 425:425 /var/lib/terrane/env/compact.env
            ${pkgs.coreutils}/bin/chown 422:422 /var/lib/terrane/env/cache.env /var/lib/terrane/env/cache-public.env /var/lib/terrane/env/cache-team.env
            ${pkgs.coreutils}/bin/chmod 0400 /var/lib/terrane/env/*.env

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

        environment.etc = {
          "systemd/system/terrane-cache-setup.service.d/10-prep.conf".text = ''
            [Unit]
            After=terrane-cache-disk-prep.service
            Requires=terrane-cache-disk-prep.service
          '';

          "systemd/system/terrane-cache-setup-public.service.d/10-prep.conf".text = ''
            [Unit]
            After=terrane-cache-disk-prep.service
            Requires=terrane-cache-disk-prep.service
          '';

          "systemd/system/terrane-cache-setup-private-team.service.d/10-prep.conf".text = ''
            [Unit]
            After=terrane-cache-disk-prep.service
            Requires=terrane-cache-disk-prep.service
          '';

          "systemd/system/terraned.service.d/10-prep.conf".text = ''
            [Unit]
            After=terrane-cache-disk-prep.service
            Requires=terrane-cache-disk-prep.service

            [Service]
            Environment=TERRANE_REFRESH_INTERVAL_SECS=2
          '';

          "systemd/system/terrane-compact.service.d/10-prep.conf".text = ''
            [Unit]
            After=terrane-cache-disk-prep.service
            Requires=terrane-cache-disk-prep.service
          '';

          "systemd/system/terrane-gc.service.d/10-prep.conf".text = ''
            [Unit]
            After=terrane-cache-disk-prep.service
            Requires=terrane-cache-disk-prep.service
          '';

          "systemd/system/terrane-fuse.service.d/10-prep.conf".text = ''
            [Unit]
            ConditionPathExists=/var/cache/terrane-vol/indices/mount.idx
          '';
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
    timeout = 360;
    testScript = ''
      import textwrap

      # 1. Wait for all boot-time Terrane units (including multi-domain [[caches]] units)
      # to reach active state and verify Type=notify readiness + MemoryMax cgroups!
      vm.succeed(
          textwrap.dedent(r"""
              set -eu
              for unit in \
                terrane-accounts.service \
                terrane-cache-disk-prep.service \
                terrane-cache-setup.service \
                terrane-cache-setup-public.service \
                terrane-cache-setup-private-team.service \
                terraned.service \
                terrane-gc.service \
                terrane-compact.service \
                terrane-seal.service \
                terrane-cached.service \
                terrane-seal-public.service \
                terrane-cached-public.service \
                terrane-seal-private-team.service \
                terrane-cached-private-team.service; do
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
                if [ "$(systemctl is-active "$unit" || true)" != "active" ]; then
                  systemctl status aos-activate.service --no-pager >&2 || true
                  journalctl -u aos-activate.service --no-pager -n 80 >&2 || true
                  systemctl status "$unit" --no-pager >&2 || true
                  journalctl -u "$unit" --no-pager -n 40 >&2 || true
                  exit 1
                fi
              done

              # Verify Type=notify readiness & exact finite MemoryMax cgroups on every long-running daemon.
              check_notify_and_mem() {
                unit="$1"
                expected_bytes="$2"
                test "$(systemctl show -p Type --value "$unit")" = "notify"
                test "$(systemctl show -p ActiveState --value "$unit")" = "active"
                test "$(systemctl show -p SubState --value "$unit")" = "running"
                pid=$(systemctl show -p MainPID --value "$unit")
                test "$pid" -gt 0
                mem_max=$(systemctl show -p MemoryMax --value "$unit")
                test "$mem_max" = "$expected_bytes"
                cg=$(systemctl show -p ControlGroup --value "$unit")
                if [ -f "/sys/fs/cgroup''${cg}/memory.max" ]; then
                  test "$(cat "/sys/fs/cgroup''${cg}/memory.max")" = "$expected_bytes"
                fi
              }

              check_notify_and_mem terraned.service 536870912
              check_notify_and_mem terrane-gc.service 536870912
              check_notify_and_mem terrane-compact.service 536870912
              check_notify_and_mem terrane-cached.service 268435456
              check_notify_and_mem terrane-seal.service 134217728
              check_notify_and_mem terrane-cached-public.service 268435456
              check_notify_and_mem terrane-seal-public.service 134217728
              check_notify_and_mem terrane-cached-private-team.service 268435456
              check_notify_and_mem terrane-seal-private-team.service 134217728
          """).strip(),
          timeout=90,
      )

      # 2. Verify UIDs (420..423, 425), per-role EnvironmentFile isolation, directory-mode
      # permission isolation (ReadOnlyPaths on terrane-cached, InaccessiblePaths on store/gc,
      # refusal of store deletion/GC credential access), multi-domain [[caches]] config, and Seccomp: 2.
      vm.succeed(
          textwrap.dedent(r"""
              set -eu
              gw_pid=$(systemctl show -p MainPID --value terraned.service)
              gc_pid=$(systemctl show -p MainPID --value terrane-gc.service)
              cached_pid=$(systemctl show -p MainPID --value terrane-cached.service)
              seal_pid=$(systemctl show -p MainPID --value terrane-seal.service)
              compact_pid=$(systemctl show -p MainPID --value terrane-compact.service)
              dom_pub_cached_pid=$(systemctl show -p MainPID --value terrane-cached-public.service)
              dom_team_cached_pid=$(systemctl show -p MainPID --value terrane-cached-private-team.service)

              test "$(stat -c %u "/proc/$gw_pid")" = "420"
              test "$(stat -c %u "/proc/$gc_pid")" = "421"
              test "$(stat -c %u "/proc/$cached_pid")" = "422"
              test "$(stat -c %u "/proc/$seal_pid")" = "423"
              test "$(stat -c %u "/proc/$compact_pid")" = "425"

              # Per-role EnvironmentFile isolation: each daemon received ONLY its own role marker.
              check_env_marker() {
                pid="$1"
                expected="$2"
                tr '\0' '\n' < "/proc/$pid/environ" | grep -Fx "TERRANE_ROLE_MARKER=$expected" >/dev/null
              }
              check_env_marker "$gw_pid" "gateway"
              check_env_marker "$gc_pid" "gc"
              check_env_marker "$compact_pid" "compact"
              check_env_marker "$cached_pid" "cache-legacy"
              check_env_marker "$dom_pub_cached_pid" "cache-public"
              check_env_marker "$dom_team_cached_pid" "cache-team"

              # Verify terraned (420) and terrane-cached (422) cannot read terrane-gc credentials
              # or compactor signing keys, nor traverse /var/lib/terrane/store/gc!
              for uid in 420 422; do
                if setpriv --reuid="$uid" --regid="$uid" --clear-groups cat /var/lib/terrane/env/gc.env >/dev/null 2>&1; then
                  echo "UID $uid unexpectedly read terrane-gc EnvironmentFile" >&2
                  exit 1
                fi
                if setpriv --reuid="$uid" --regid="$uid" --clear-groups cat /var/lib/terrane/keys/snapshot.key >/dev/null 2>&1; then
                  echo "UID $uid unexpectedly read compactor snapshot.key" >&2
                  exit 1
                fi
                if setpriv --reuid="$uid" --regid="$uid" --groups=420 ls /var/lib/terrane/store/gc >/dev/null 2>&1; then
                  echo "UID $uid unexpectedly accessed /var/lib/terrane/store/gc" >&2
                  exit 1
                fi
              done

              # Verify directory-mode ReadOnlyPaths + InaccessiblePaths inside live daemon mount namespaces!
              # Create a sentinel store object to prove terrane-cached cannot delete or mutate it.
              touch /var/lib/terrane/store/.ro-probe
              chown 420:420 /var/lib/terrane/store/.ro-probe
              chmod 0660 /var/lib/terrane/store/.ro-probe

              # Inside terrane-cached's mount namespace, /var/lib/terrane/store is ReadOnlyPaths (EROFS)
              # and /var/lib/terrane/store/gc is InaccessiblePaths!
              for cpid in "$cached_pid" "$dom_pub_cached_pid" "$dom_team_cached_pid"; do
                if nsenter -t "$cpid" -m -- setpriv --reuid=422 --regid=422 --groups=420 rm -f /var/lib/terrane/store/.ro-probe 2>/dev/null; then
                  echo "terrane-cached (pid $cpid) unexpectedly deleted store object!" >&2
                  exit 1
                fi
                if nsenter -t "$cpid" -m -- setpriv --reuid=422 --regid=422 --groups=420 touch /var/lib/terrane/store/.cached-write 2>/dev/null; then
                  echo "terrane-cached (pid $cpid) unexpectedly wrote into local store!" >&2
                  exit 1
                fi
                if nsenter -t "$cpid" -m -- setpriv --reuid=422 --regid=422 --groups=420 ls /var/lib/terrane/store/gc >/dev/null 2>&1; then
                  echo "terrane-cached (pid $cpid) unexpectedly saw /var/lib/terrane/store/gc despite InaccessiblePaths!" >&2
                  exit 1
                fi
                test "$(nsenter -t "$cpid" -m -- stat -c %a /var/lib/terrane/store/gc)" = "0"
              done
              test -f /var/lib/terrane/store/.ro-probe
              rm -f /var/lib/terrane/store/.ro-probe

              # Inside terraned's mount namespace, /var/lib/terrane/store/gc is InaccessiblePaths!
              if nsenter -t "$gw_pid" -m -- setpriv --reuid=420 --regid=420 ls /var/lib/terrane/store/gc >/dev/null 2>&1; then
                echo "terraned unexpectedly saw /var/lib/terrane/store/gc despite InaccessiblePaths!" >&2
                exit 1
              fi
              test "$(nsenter -t "$gw_pid" -m -- stat -c %a /var/lib/terrane/store/gc)" = "0"

              # Verify multi-domain [[caches]] rendered into /etc/terrane/config.toml (and NO legacy [cache]).
              grep -Fq '[[caches]]' /etc/terrane/config.toml
              grep -Fq 'domain = "public"' /etc/terrane/config.toml
              grep -Fq 'domain = "team"' /etc/terrane/config.toml
              if grep -Fq '[cache]' /etc/terrane/config.toml; then
                echo "unexpected legacy [cache] table alongside [[caches]] in /etc/terrane/config.toml" >&2
                exit 1
              fi

              test "$(systemctl show -p PrivateNetwork --value terrane-seal.service)" = "yes"
              test "$(systemctl show -p RestrictAddressFamilies --value terrane-fuse.service)" = "AF_UNIX"
              test "$(systemctl show -p UMask --value terrane-cached.service)" = "0007"
              test "$(systemctl show -p UMask --value terrane-compact.service)" = "0007"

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

              for sock in \
                /run/terrane/seal.sock \
                /run/terrane/cache.sock \
                /run/terrane/domains/public/seal.sock \
                /run/terrane/domains/public/cache.sock \
                /run/terrane/domains/private-team/seal.sock \
                /run/terrane/domains/private-team/cache.sock; do
                for _ in $(seq 1 60); do
                  if [ -S "$sock" ]; then
                    break
                  fi
                  sleep 0.25
                done
                test -S "$sock"
              done

              curl -sf --cacert /var/lib/terrane/tls/ca.pem https://127.0.0.1:8443/healthz >/dev/null
              test -d /run/terrane-mount
              test "$(stat -c '%u:%g:%a' /run/terrane-mount)" = "424:424:755"
              test "$(stat -c '%u:%g:%a' /var/cache/terrane-vol/legacy/staging)" = "423:422:2700"
              test "$(stat -c '%u:%g:%a' /var/cache/terrane-vol/legacy/sealed)" = "423:422:2750"
          """).strip()
      )

      # 3. Verify live HTTPS gateway commit on BOTH `public` and `private/team` ->
      # terrane-compact.service (`--all-domains`) L1 compaction on BOTH domains ->
      # HTTP DELETE refusal on terraned -> fs-verity-sealed mount.idx + live
      # terrane-fuse.service (`--require-verity`, `Seccomp: 2`, `Type=notify`, `MemoryMax`).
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

              terrane token issue \
                --domain team \
                --subject systemd-team \
                --grant '**=read,fork,commit,tag,admin' \
                --grant 'wal/systemd-team=commit' \
                --claim 'writer_id=systemd-team' \
                --expires "$expires" \
                --key /tmp/issuer.key \
                --output /tmp/team.tok \
                --json

              mkdir -p /tmp/src /tmp/team-src /tmp/pack-cache
              printf 'hello-from-systemd\n' > /tmp/src/hello.txt
              printf 'hello-from-private-team\n' > /tmp/team-src/secret.txt

              SSL_CERT_FILE="$ca" TERRANE_PACK_CACHE=/tmp/pack-cache \
                terrane commit \
                  --store https://127.0.0.1:8443 \
                  --token /tmp/admin.tok \
                  --ref heads/main \
                  --message systemd-vm \
                  /tmp/src \
                  --json >/dev/null

              SSL_CERT_FILE="$ca" TERRANE_PACK_CACHE=/tmp/pack-cache \
                terrane commit \
                  --store https://127.0.0.1:8443 \
                  --domain team \
                  --token /tmp/team.tok \
                  --ref heads/team-main \
                  --message systemd-team-vm \
                  /tmp/team-src \
                  --json >/dev/null

              # Verify terraned refuses HTTP DELETE on store packs and leaves pack files intact.
              pack_file=$(find /var/lib/terrane/store/objects/d_public -name '*.pack.obj' | head -n 1)
              test -f "$pack_file"
              pack_name=$(basename "$pack_file" .pack.obj)
              pack_id="''${pack_name#f_}"
              pack_id="''${pack_id%%-*}"
              del_code=$(curl -sS --cacert "$ca" -X DELETE -o /dev/null -w '%{http_code}' "https://127.0.0.1:8443/v1/public/packs/$pack_id")
              test "$del_code" = "404" -o "$del_code" = "405"
              test -f "$pack_file"

              # Wait for terrane-compact.service (`--all-domains`, pollSeconds=3) to compact BOTH
              # `public` AND `private/team` L0 WAL -> L1 manifests!
              wait_manifest() {
                domain_arg="$1"
                tok_file="$2"
                ref_name="$3"
                ok=0
                for _ in $(seq 1 50); do
                  status_json=$(SSL_CERT_FILE="$ca" TERRANE_PACK_CACHE=/tmp/pack-cache \
                    terrane status \
                      --store https://127.0.0.1:8443 \
                      --domain "$domain_arg" \
                      --token "$tok_file" \
                      --ref "$ref_name" \
                      --json)
                  if python3 -c 'import json, sys; d = json.loads(sys.argv[1]); sys.exit(0 if d.get("manifest") and d["manifest"].get("seq", 0) >= 1 else 1)' "$status_json"; then
                    ok=1
                    break
                  fi
                  sleep 0.5
                done
                test "$ok" = "1"
              }
              wait_manifest "public" "/tmp/admin.tok" "heads/main"
              wait_manifest "team" "/tmp/team.tok" "heads/team-main"

              # Confirm private/team L1 manifest object actually exists on disk.
              test -n "$(find /var/lib/terrane/store/objects/d_private/d_team/d_manifests -name 'f_*.manifest.obj' 2>/dev/null)"

              # Live provenance: endorse heads/main and recall a dummy digest.
              SSL_CERT_FILE="$ca" TERRANE_PACK_CACHE=/tmp/pack-cache \
                terrane endorse heads/main \
                  --label qa=passed \
                  --key /tmp/endorser.key \
                  --expires "$expires" \
                  --store https://127.0.0.1:8443 \
                  --token /tmp/admin.tok \
                  --json >/dev/null

              SSL_CERT_FILE="$ca" TERRANE_PACK_CACHE=/tmp/pack-cache \
                terrane recall content blake3:0000000000000000000000000000000000000000000000000000000000000000 \
                  --reason systemd-audit-check \
                  --store https://127.0.0.1:8443 \
                  --token /tmp/admin.tok \
                  --json >/dev/null

              # Compile mount.idx onto the verity-enabled ext4 volume and seal it with real kernel fs-verity!
              SSL_CERT_FILE="$ca" TERRANE_PACK_CACHE=/tmp/pack-cache \
                TERRANE_MOUNT_INDEX_ONLY=1 TERRANE_MOUNT_INDEX_OUT=/var/cache/terrane-vol/indices/mount.idx \
                terrane mount \
                  --store https://127.0.0.1:8443 \
                  --token /tmp/admin.tok \
                  heads/main /run/terrane-mount --json >/dev/null
              chmod 0644 /var/cache/terrane-vol/indices/mount.idx

              python3 -c '
              import fcntl, os, struct
              # FS_IOC_ENABLE_VERITY = _IOW("f", 133, struct fsverity_enable_arg [128 bytes]) = 0x40806685
              FS_IOC_ENABLE_VERITY = 0x40806685
              # version=1, hash_algorithm=1 (SHA-256), block_size=4096, salt_size=0, rest zeroed (128 bytes)
              arg = struct.pack("<IIII", 1, 1, 4096, 0).ljust(128, b"\x00")
              assert len(arg) == 128, len(arg)
              fd = os.open("/var/cache/terrane-vol/indices/mount.idx", os.O_RDONLY)
              try:
                  fcntl.ioctl(fd, FS_IOC_ENABLE_VERITY, arg)
              finally:
                  os.close(fd)
              '

              if ! systemctl start terrane-fuse.service; then
                systemctl status terrane-fuse.service --no-pager >&2 || true
                journalctl -u terrane-fuse.service --no-pager >&2 || true
                exit 1
              fi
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
              test "$(systemctl show -p Type --value terrane-fuse.service)" = "notify"
              test "$(systemctl show -p MemoryMax --value terrane-fuse.service)" = "134217728"
              findmnt -no FSTYPE /run/terrane-mount | grep -q fuse

              fuse_pid=$(systemctl show -p MainPID --value terrane-fuse.service)
              test "$fuse_pid" -gt 0
              test "$(stat -c %u "/proc/$fuse_pid")" = "424"
              tr '\0' '\n' < "/proc/$fuse_pid/cmdline" | grep -Fx -- "--require-verity" >/dev/null

              # Verify Seccomp: 2 across ALL threads of terrane-fuse.service!
              for _ in $(seq 1 60); do
                ok=1
                for st in /proc/"$fuse_pid"/task/*/status; do
                  if ! grep -q $'^Seccomp:\t2$' "$st" 2>/dev/null; then
                    ok=0
                    break
                  fi
                done
                if [ "$ok" = "1" ]; then
                  break
                fi
                sleep 0.25
              done
              for st in /proc/"$fuse_pid"/task/*/status; do
                grep -q $'^Seccomp:\t2$' "$st"
              done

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

      # 4. Verify BindsTo=/PartOf= coupling and clean shutdown across all Terrane daemons.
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
                terrane-cached-public.service \
                terrane-seal-public.service \
                terrane-cached-private-team.service \
                terrane-seal-private-team.service \
                terrane-compact.service \
                terraned.service \
                terrane-gc.service
              for unit in \
                terrane-fuse.service \
                terrane-cached.service \
                terrane-seal.service \
                terrane-cached-public.service \
                terrane-seal-public.service \
                terrane-cached-private-team.service \
                terrane-seal-private-team.service \
                terrane-compact.service \
                terraned.service \
                terrane-gc.service; do
                test "$(systemctl is-failed "$unit" || true)" != "failed"
              done
          """).strip()
      )
    '';
  }
