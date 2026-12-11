##! End-to-end Firecracker VM test for AOS local sandbox networking, nftables
##! default-deny firewall, DNS stub, conntrack revocation, published ports,
##! and on-demand `forward` (`dial`).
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
          internet = true;
          destinations = ["192.0.2.0/24"];
          dnsUseHostResolv = false;
          dnsmasqExtraArgs = [
            "--address=/sandbox.test/192.0.2.10"
          ];
        };
        environment.systemPackages = [pkgs.python3];
      }
    ];
    systemName = "server-sandbox-network";
  };

  sandboxBase = "${pkgs.aos-sandbox-base}";
  pythonPkg = "${pkgs.python3}";
  pythonBin = "${pkgs.python3}/bin/python3";
in
  testing.mkVMTest {
    name = "sandbox-network";
    system = sandboxSystem;
    memory = 2048;
    timeout = 360;
    kernelParams = ["earlycon=uart,io,0x3f8"];
    extraDisks = [{sizeMiB = 512;}];
    testScript = ''
      import json
      import shlex
      import textwrap
      import time

      SANDBOX_BASE = ${builtins.toJSON sandboxBase}
      PY_PKG = ${builtins.toJSON pythonPkg}
      PY = ${builtins.toJSON pythonBin}

      USERS = {
          "alice": (1000, 100, "100,960", "/var/home/alice"),
          "bob": (1001, 100, "100,960", "/var/home/bob"),
          "admin": (1002, 100, "100,960,961", "/var/home/admin"),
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

      def sbx_py(user, box, code):
          cmd = f"aos-sandbox exec {shlex.quote(box)} -- {shlex.quote(PY)} -c {shlex.quote(code)}"
          return run_as(user, cmd)

      def sbx_py_fail(user, box, code):
          cmd = f"aos-sandbox exec {shlex.quote(box)} -- {shlex.quote(PY)} -c {shlex.quote(code)}"
          return fail_as(user, cmd)

      # 1. Provision users, XFS /var/lib/aos-sandbox, and an external routed netns `ext-peer`
      #    hosting:
      #      - 192.0.2.10:8080 & :8081 (explicitly allowed CIDR `192.0.2.0/24`)
      #      - 1.1.1.10:8080           (public non-reserved `internet` address)
      #    Packets from sandboxes to both destinations genuinely traverse the host's
      #    `forward` filter hook and `postrouting` masquerade NAT hook.
      vm.succeed(textwrap.dedent(f"""
          set -eu
          mkdir -p /var/home/alice /var/home/bob /var/home/admin
          grep -q '^alice:' /etc/passwd || echo 'alice:x:1000:100:Alice:/var/home/alice:/bin/sh' >> /etc/passwd
          grep -q '^bob:' /etc/passwd || echo 'bob:x:1001:100:Bob:/var/home/bob:/bin/sh' >> /etc/passwd
          grep -q '^admin:' /etc/passwd || echo 'admin:x:1002:100:Admin:/var/home/admin:/bin/sh' >> /etc/passwd
          grep -q '^alice:' /etc/shadow || echo 'alice:!*::0:99999:7:::' >> /etc/shadow
          grep -q '^bob:' /etc/shadow || echo 'bob:!*::0:99999:7:::' >> /etc/shadow
          grep -q '^admin:' /etc/shadow || echo 'admin:!*::0:99999:7:::' >> /etc/shadow
          sed -i 's/^aos-sandbox-users:x:\\([0-9]*\\):.*/aos-sandbox-users:x:\\1:alice,bob,admin/' /etc/group
          sed -i 's/^aos-sandbox-admins:x:\\([0-9]*\\):.*/aos-sandbox-admins:x:\\1:admin/' /etc/group
          chown 1000:100 /var/home/alice
          chown 1001:100 /var/home/bob
          chown 1002:100 /var/home/admin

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

          # Create external peer netns and route 192.0.2.0/24 and 1.1.1.0/24 into it.
          ip netns add ext-peer
          ip link add ext-host type veth peer name ext-guest netns ext-peer
          ip link set ext-host up
          ip addr replace 198.18.0.1/30 dev ext-host
          ip route replace 192.0.2.0/24 via 198.18.0.2 dev ext-host
          ip route replace 1.1.1.0/24 via 198.18.0.2 dev ext-host

          ip netns exec ext-peer ip link set lo up
          ip netns exec ext-peer ip link set ext-guest up
          ip netns exec ext-peer ip addr replace 198.18.0.2/30 dev ext-guest
          ip netns exec ext-peer ip addr add 192.0.2.10/32 dev lo
          ip netns exec ext-peer ip addr add 1.1.1.10/32 dev lo
          ip netns exec ext-peer ip route replace default via 198.18.0.1 dev ext-guest
      """).strip())

      vm.wait_until_succeeds("systemctl is-active --quiet aos-sbx-gateway.service")
      vm.wait_until_succeeds("systemctl is-active --quiet aos-sbx-dns.service")
      vm.wait_until_succeeds("systemctl is-active --quiet aos-sandboxd.service")

      # Launch multi-listener TCP echo server inside `ext-peer` (192.0.2.10:8080, :8081, 1.1.1.10:8080)
      # AND a host listener on 10.200.0.1:9090 (must NEVER be reachable from any sandbox).
      vm.succeed(textwrap.dedent(f"""
          cat >/tmp/echo_srv.py <<'EOF'
          import socket, sys, threading

          def handle(conn, addr, label):
              try:
                  while True:
                      data = conn.recv(1024)
                      if not data:
                          break
                      conn.sendall(f"{{label}}:{{addr[0]}}:".encode() + data)
              finally:
                  conn.close()

          def serve(host, port, label):
              s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
              s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
              s.bind((host, port))
              s.listen(32)
              while True:
                  c, a = s.accept()
                  threading.Thread(target=handle, args=(c, a, label), daemon=True).start()

          for spec in sys.argv[1:]:
              h, p, lbl = spec.split(":")
              threading.Thread(target=serve, args=(h, int(p), lbl), daemon=True).start()
          threading.Event().wait()
          EOF
          ip netns exec ext-peer {PY} /tmp/echo_srv.py 192.0.2.10:8080:cidr8080 192.0.2.10:8081:cidr8081 1.1.1.10:8080:inet8080 >/tmp/ext-srv.log 2>&1 &
          {PY} /tmp/echo_srv.py 10.200.0.1:9090:host9090 >/tmp/host-srv.log 2>&1 &
      """).strip())

      vm.wait_until_succeeds(
          f"{PY} -c 'import socket; s=socket.create_connection((\"192.0.2.10\", 8080), 2); s.sendall(b\"hi\"); assert b\"cidr8080:\" in s.recv(64)'"
      )
      vm.wait_until_succeeds(
          f"{PY} -c 'import socket; s=socket.create_connection((\"1.1.1.10\", 8080), 2); s.sendall(b\"hi\"); assert b\"inet8080:\" in s.recv(64)'"
      )
      vm.wait_until_succeeds(
          f"{PY} -c 'import socket; s=socket.create_connection((\"10.200.0.1\", 9090), 2); s.sendall(b\"hi\"); assert b\"host9090:\" in s.recv(64)'"
      )

      # 2. Create and start `alpha` (default-deny, --dns off) and `beta` (with --dns on and published port)
      #    for Alice, plus `gamma` for Bob.
      alpha_id = int(run_as(
          "alice",
          f"aos-sandbox create alpha --base {shlex.quote(SANDBOX_BASE)} --root {shlex.quote(PY_PKG)} "
          "--dns off --disk 32M --memory 256M --cpu 100 --tasks 64",
      ).strip())
      beta_id = int(run_as(
          "alice",
          f"aos-sandbox create beta --base {shlex.quote(SANDBOX_BASE)} --root {shlex.quote(PY_PKG)} "
          "--dns on --publish 127.0.0.1:18080:8000 --disk 32M --memory 256M --cpu 100 --tasks 64",
      ).strip())
      gamma_id = int(run_as(
          "bob",
          f"aos-sandbox create gamma --base {shlex.quote(SANDBOX_BASE)} --root {shlex.quote(PY_PKG)} "
          "--dns off --disk 32M --memory 256M --cpu 100 --tasks 64",
      ).strip())

      try:
          run_as("alice", "aos-sandbox start alpha")
          run_as("alice", "aos-sandbox start beta")
          run_as("bob", "aos-sandbox start gamma")
      except Exception:
          print("=== aos-sandboxd journal ===")
          print(vm.execute("journalctl -u aos-sandboxd.service --no-pager -n 60 || true")[1])
          print("=== nft list ruleset ===")
          print(vm.execute("nft list ruleset || true")[1])
          raise

      # Verify `inet aos_sbx` table and guest sysctls (`Confine.guestSysctls`)
      nft_out = vm.succeed("nft list table inet aos_sbx")
      assert f"e_{alpha_id}" in nft_out and f"h_{alpha_id}" in nft_out, nft_out

      sysctls = sbx_py("alice", "alpha", textwrap.dedent("""
          print(open('/proc/sys/net/ipv4/ip_unprivileged_port_start').read().strip())
          print(open('/proc/sys/net/ipv6/conf/all/disable_ipv6').read().strip())
      """)).strip().splitlines()
      assert sysctls[0] == "0", sysctls
      assert sysctls[1] == "1", sysctls
      ping_range = vm.succeed(
          f"nsenter --net=/run/aos-sandbox/netns/{alpha_id} cat /proc/sys/net/ipv4/ping_group_range"
      ).strip()
      assert ping_range.split() == ["0", "65535"], ping_range

      # Unprivileged user inside sandbox can bind port 80 because ip_unprivileged_port_start=0.
      sbx_py("alice", "alpha", textwrap.dedent("""
          import socket
          s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
          s.bind(('127.0.0.1', 80))
          s.close()
      """))

      # 3. Default-deny verification on `alpha`:
      #    Cannot reach external CIDR, internet, host gateway:9090, or DNS stub (since --dns off).
      tcp_probe = """
      import socket, sys
      host, port = sys.argv[1], int(sys.argv[2])
      s = socket.create_connection((host, port), timeout=1.5)
      s.settimeout(1.5)
      s.sendall(b'ping')
      print(s.recv(128).decode())
      """
      def probe_tcp(user, box, host, port):
          code = (
              f"import socket; s=socket.create_connection(({host!r}, {port}), timeout=1.5); "
              "s.settimeout(1.5); s.sendall(b'ping'); print(s.recv(128).decode())"
          )
          return sbx_py(user, box, code).strip()

      def probe_tcp_blocked(user, box, host, port):
          code = (
              f"import socket; s=socket.create_connection(({host!r}, {port}), timeout=1.0); "
              "s.settimeout(1.0); s.sendall(b'ping'); s.recv(128)"
          )
          sbx_py_fail(user, box, code)

      probe_tcp_blocked("alice", "alpha", "192.0.2.10", 8080)
      probe_tcp_blocked("alice", "alpha", "1.1.1.10", 8080)
      probe_tcp_blocked("alice", "alpha", "10.200.0.1", 9090)

      # DNS stub test: blocked on `alpha` (--dns off), succeeds on `beta` (--dns on).
      dns_query_code = textwrap.dedent("""
          import socket
          # Minimal DNS A query for `sandbox.test`
          pkt = (
              b'\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00'
              b'\\x07sandbox\\x04test\\x00\\x00\\x01\\x00\\x01'
          )
          s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
          s.settimeout(1.5)
          s.sendto(pkt, ('10.200.0.1', 53))
          resp, _ = s.recvfrom(512)
          # Last 4 bytes of single A answer are 192.0.2.10
          ip = '.'.join(str(b) for b in resp[-4:])
          print(ip)
          assert ip == '192.0.2.10', ip
      """)
      sbx_py_fail("alice", "alpha", dns_query_code)
      try:
          dns_ip = sbx_py("alice", "beta", dns_query_code).strip()
      except Exception:
          print("=== nft list ruleset ===")
          print(vm.execute("nft list ruleset || true")[1])
          print("=== journalctl -u aos-sbx-dns ===")
          print(vm.execute("journalctl -u aos-sbx-dns.service --no-pager -n 40 || true")[1])
          print("=== ss -ulnp ===")
          print(vm.execute("ss -ulnp || true")[1])
          print("=== ip addr / route ===")
          print(vm.execute("ip addr; ip route || true")[1])
          print("=== host dns test ===")
          print(vm.execute(f"{PY} -c {shlex.quote(dns_query_code)} || true")[1])
          raise
      assert dns_ip == "192.0.2.10", dns_ip

      # Even with --dns on, `beta` still cannot reach host port 9090!
      probe_tcp_blocked("alice", "beta", "10.200.0.1", 9090)

      # 4. Dynamic `net allow` for CIDR `192.0.2.0/24:8080/tcp` + masquerade check:
      run_as("alice", "aos-sandbox net allow alpha 192.0.2.0/24:8080/tcp")
      reply = probe_tcp("alice", "alpha", "192.0.2.10", 8080)
      assert reply.startswith("cidr8080:198.18.0.1:ping"), f"expected masqueraded reply, got {reply}"
      # Different port and different IP remain blocked!
      probe_tcp_blocked("alice", "alpha", "192.0.2.10", 8081)
      probe_tcp_blocked("alice", "alpha", "1.1.1.10", 8080)

      # 5. Dynamic `net deny` MUST immediately kill an already-established TCP flow via `conntrack -D`!
      hold_job = run_as(
          "alice",
          f"aos-sandbox exec --detach alpha -- {shlex.quote(PY)} -c "
          + shlex.quote(textwrap.dedent("""
              import socket, time, sys
              s = socket.create_connection(('192.0.2.10', 8080), timeout=2.0)
              s.settimeout(2.0)
              s.sendall(b'first')
              r1 = s.recv(64).decode()
              assert 'cidr8080:' in r1, r1
              open('/tmp/conn-ready', 'w').write('ok')
              # Wait until host tells us to send the second packet after `net deny`
              while True:
                  try:
                      if open('/tmp/conn-go').read().strip() == 'go':
                          break
                  except FileNotFoundError:
                      pass
                  time.sleep(0.05)
              s.settimeout(1.5)
              try:
                  s.sendall(b'second')
                  r2 = s.recv(64)
                  if r2:
                      print('STILL_OPEN:' + r2.decode(), flush=True)
                      sys.exit(9)
                  print('EOF_CLOSED', flush=True)
              except OSError as e:
                  print(f'SEVERED:{type(e).__name__}', flush=True)
          """)),
      ).strip()
      vm.wait_until_succeeds(
          _as_cmd("alice", "aos-sandbox exec alpha -- test -f /tmp/conn-ready")
      )
      # Revoke while the TCP socket is established and idle!
      run_as("alice", "aos-sandbox net deny alpha 192.0.2.0/24:8080/tcp")
      run_as("alice", "aos-sandbox exec alpha -- /bin/sh -c 'echo go > /tmp/conn-go'")
      run_as("alice", f"aos-sandbox job wait alpha {hold_job}")
      hold_log = run_as("alice", f"aos-sandbox job logs alpha {hold_job}").strip()
      assert "STILL_OPEN" not in hold_log and ("SEVERED:" in hold_log or "EOF_CLOSED" in hold_log), (
          f"expected established flow severed after net deny, got: {hold_log}"
      )
      probe_tcp_blocked("alice", "alpha", "192.0.2.10", 8080)

      # 6. `internet` target allows public 1.1.1.10:8080, NEVER reaches reserved 10.200.0.1 or peers!
      run_as("alice", "aos-sandbox net allow alpha internet:8080/tcp")
      inet_reply = probe_tcp("alice", "alpha", "1.1.1.10", 8080)
      assert inet_reply.startswith("inet8080:198.18.0.1:ping"), inet_reply
      probe_tcp_blocked("alice", "alpha", "10.200.0.1", 9090)

      # 7. Peer-to-peer isolation and same-owner peer allow (`alpha -> beta:8080/tcp`):
      #    Start TCP servers inside `beta` (0.0.0.0:8080 for peer test, 127.0.0.1:8000 for publish/forward)
      #    and inside Bob's `gamma` (0.0.0.0:8080).
      beta_srv_code = textwrap.dedent("""
          import socket, threading
          def serve(host, port, tag):
              s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
              s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
              s.bind((host, port))
              s.listen(16)
              while True:
                  c, _ = s.accept()
                  data = c.recv(256)
                  c.sendall(f'{tag}:'.encode() + data)
                  c.close()
          threading.Thread(target=serve, args=('0.0.0.0', 8080, 'beta-peer'), daemon=True).start()
          threading.Thread(target=serve, args=('127.0.0.1', 8000, 'beta-loop'), daemon=True).start()
          open('/tmp/beta-ready', 'w').write('ok')
          threading.Event().wait()
      """)
      run_as("alice", f"aos-sandbox exec --detach beta -- {shlex.quote(PY)} -c {shlex.quote(beta_srv_code)}")
      vm.wait_until_succeeds(_as_cmd("alice", "aos-sandbox exec beta -- test -f /tmp/beta-ready"))

      gamma_srv_code = textwrap.dedent("""
          import socket, threading
          s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
          s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
          s.bind(('0.0.0.0', 8080))
          s.listen(16)
          open('/tmp/gamma-ready', 'w').write('ok')
          while True:
              c, _ = s.accept()
              c.sendall(b'gamma:' + c.recv(256))
              c.close()
      """)
      run_as("bob", f"aos-sandbox exec --detach gamma -- {shlex.quote(PY)} -c {shlex.quote(gamma_srv_code)}")
      vm.wait_until_succeeds(_as_cmd("bob", "aos-sandbox exec gamma -- test -f /tmp/gamma-ready"))

      # Discover `beta` and `gamma` IPv4 addresses from inside each sandbox (`host0`).
      beta_ip = sbx_py("alice", "beta", textwrap.dedent("""
          import socket
          s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
          s.connect(('10.200.0.1', 53))
          print(s.getsockname()[0])
      """)).strip()
      gamma_ip = sbx_py("bob", "gamma", textwrap.dedent("""
          import socket
          s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
          s.connect(('10.200.0.1', 53))
          print(s.getsockname()[0])
      """)).strip()
      assert beta_ip.startswith("10.200.") and gamma_ip.startswith("10.200."), (beta_ip, gamma_ip)

      # Even with `internet:8080/tcp` allowed, `alpha` CANNOT reach `beta` or `gamma`!
      probe_tcp_blocked("alice", "alpha", beta_ip, 8080)
      probe_tcp_blocked("alice", "alpha", gamma_ip, 8080)

      # Cross-owner peer allow (Alice -> Bob's `gamma`) MUST be rejected!
      fail_as("alice", f"aos-sandbox net allow alpha sandbox:{gamma_id}:8080/tcp")

      # Same-owner peer allow (`alpha -> beta:8080/tcp`) succeeds!
      run_as("alice", "aos-sandbox net allow alpha sandbox:beta:8080/tcp")
      peer_reply = probe_tcp("alice", "alpha", beta_ip, 8080)
      assert peer_reply == "beta-peer:ping", peer_reply
      # Bob's `gamma` is still unreachable.
      probe_tcp_blocked("alice", "alpha", gamma_ip, 8080)

      # 8. Published port (`--publish 127.0.0.1:18080:8000` on `beta`):
      pub_reply = vm.succeed(
          f"{PY} -c 'import socket; s=socket.create_connection((\"127.0.0.1\", 18080), 3); "
          "s.settimeout(3); s.sendall(b\"pub\"); print(s.recv(64).decode())'"
      ).strip()
      assert pub_reply == "beta-loop:pub", f"unexpected publish reply: {pub_reply}"

      # Non-admin publishing non-loopback `0.0.0.0:18081:8000` MUST be refused!
      fail_as(
          "alice",
          f"aos-sandbox create badpub --base {shlex.quote(SANDBOX_BASE)} --publish 0.0.0.0:18081:8000",
      )

      # Admin publishing non-loopback `0.0.0.0:18082:8000` is allowed!
      run_as(
          "admin",
          f"aos-sandbox create admpub --base {shlex.quote(SANDBOX_BASE)} --publish 0.0.0.0:18082:8000",
      )
      run_as("admin", "aos-sandbox start admpub")
      run_as("admin", "aos-sandbox stop admpub")
      run_as("admin", "aos-sandbox remove admpub")

      # Port conflict: a second sandbox publishing the SAME `127.0.0.1:18080:8000` MUST fail to start!
      run_as(
          "alice",
          f"aos-sandbox create conflict --base {shlex.quote(SANDBOX_BASE)} --publish 127.0.0.1:18080:8000",
      )
      fail_as("alice", "aos-sandbox start conflict")
      run_as("alice", "aos-sandbox remove conflict")

      # 9. On-demand port forwarding (`aos-sandbox forward` -> `dial`):
      vm.succeed(
          _as_cmd("alice", "aos-sandbox forward beta 127.0.0.1:19090:8000 >/tmp/fwd.log 2>&1 &")
      )
      vm.wait_until_succeeds(
          f"{PY} -c 'import socket; s=socket.create_connection((\"127.0.0.1\", 19090), 2); "
          "s.settimeout(2); s.sendall(b\"fwd\"); assert s.recv(64).decode() == \"beta-loop:fwd\"'"
      )

      # 10. Clean teardown removes veths, netns files, and nftables chains.
      run_as("alice", "aos-sandbox stop alpha")
      run_as("alice", "aos-sandbox stop beta")
      run_as("bob", "aos-sandbox stop gamma")
      nft_after = vm.succeed("nft list table inet aos_sbx")
      assert f"e_{alpha_id}" not in nft_after and f"e_{beta_id}" not in nft_after, nft_after
      vm.fail(f"ip link show sbx{alpha_id}")
      vm.fail(f"test -e /run/aos-sandbox/netns/{alpha_id}")
    '';
  }
