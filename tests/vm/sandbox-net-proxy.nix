##! End-to-end offline VM test for the shared `aos-net-proxy` trust boundary:
##! kernel `SO_MARK` attribution, credential-free `HTTP CONNECT` + TLS SNI
##! verification, live `aos-sandbox deny` tunnel kill, host SSRF/IMDS/redirect
##! tripwires, and `nix-build` `builtin:fetchurl` over `SCM_RIGHTS` `fetch.sock`.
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
          internet = true;
          destinations = ["1.1.1.0/24" "192.0.2.0/24"];
          dnsUseHostResolv = false;
          dnsmasqExtraArgs = [
            "--address=/good.test/1.1.1.10"
            "--address=/cidr-only.test/192.0.2.20"
            "--address=/rebind-imds.test/169.254.169.254"
            "--address=/rebind-loopback.test/127.0.0.1"
          ];
          buildBroker = {
            enable = true;
            retireHostNixDaemon = true;
          };
          netProxy = {
            enable = true;
            mode = "attenuated-network";
            listenPort = 3128;
            connectAllowed = true;
            requireSniMatch = true;
            allowHttp = true;
            allowFodNetwork = true;
          };
        };
        environment.systemPackages = [
          pkgs.bash
          pkgs.coreutils
          pkgs.curl
          pkgs.iproute2
          pkgs.nftables
          pkgs.nix
          pkgs.python3
        ];
      }
    ];
    systemName = "server-sandbox-net-proxy";
  };

  sandboxBase = "${pkgs.aos-sandbox-base}";
  bashPkg = "${pkgs.bash}";
  coreutilsPkg = "${pkgs.coreutils}";
  curlPkg = "${pkgs.curl}";
  nixPkg = "${pkgs.nix}";
  pythonPkg = "${pkgs.python3}";
in
  testing.mkVMTest {
    name = "sandbox-net-proxy";
    system = sandboxSystem;
    memory = 2048;
    timeout = 540;
    kernelParams = ["earlycon=uart,io,0x3f8"];
    extraDisks = [{sizeMiB = 1024;}];
    testScript = ''
      import hashlib
      import json
      import shlex
      import textwrap
      import time

      SANDBOX_BASE = ${builtins.toJSON sandboxBase}
      BASH_PKG = ${builtins.toJSON bashPkg}
      COREUTILS_PKG = ${builtins.toJSON coreutilsPkg}
      CURL_PKG = ${builtins.toJSON curlPkg}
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

      def run_as(user, cmd, timeout=60):
          return vm.succeed(_as_cmd(user, cmd), timeout=timeout)

      def fail_as(user, cmd, timeout=30):
          return vm.fail(_as_cmd(user, cmd), timeout=timeout)

      # 1. Provision alice, XFS state pool, and deterministic offline /etc/hosts entries.
      vm.succeed(r"""
          set -eu
          mkdir -p /var/home/alice
          if ! grep -q '^alice:' /etc/passwd; then
              printf 'alice:x:1000:100:Alice:/var/home/alice:/bin/sh\n' >> /etc/passwd
          fi
          if ! grep -q '^alice:' /etc/shadow; then
              printf 'alice:!*::0:9999:7:::\n' >> /etc/shadow
          fi
          sed -i 's/^aos-sandbox-users:x:\([0-9]*\):.*/aos-sandbox-users:x:\1:alice/' /etc/group
          chown -R 1000:100 /var/home/alice

          cat >> /etc/hosts << 'HOSTS'
      1.1.1.10 good.test
      192.0.2.20 cidr-only.test
      169.254.169.254 rebind-imds.test
      127.0.0.1 rebind-loopback.test
      HOSTS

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
          systemctl restart aos-net-proxy.service aos-sandboxd.socket aos-sandboxd.service
      """)

      # 2. Verify kernel sysctl, unprivileged aos-net-proxy user, seccomp=2, and sockets.
      vm.succeed("systemctl is-active --quiet aos-net-proxy.service")
      vm.succeed("systemctl is-active --quiet aos-sandboxd.service")
      vm.fail("systemctl is-active --quiet nix-daemon.service")
      assert vm.succeed("cat /proc/sys/net/ipv4/tcp_fwmark_accept").strip() == "1"

      proxy_pid = vm.succeed("systemctl show -p MainPID --value aos-net-proxy.service").strip()
      assert proxy_pid.isdigit() and int(proxy_pid) > 0, proxy_pid
      proxy_uid = vm.succeed(f"stat -c %u /proc/{proxy_pid}").strip()
      assert proxy_uid != "0", f"aos-net-proxy must not run as root (uid={proxy_uid})"
      seccomp_mode = vm.succeed(f"awk '/^Seccomp:/ {{print $2}}' /proc/{proxy_pid}/status").strip()
      assert seccomp_mode == "2", f"expected SECCOMP_MODE_FILTER (2), got {seccomp_mode!r}"
      assert vm.succeed("systemctl show -p PrivateDevices --value aos-net-proxy.service").strip() == "yes"
      assert vm.succeed("systemctl show -p ProtectProc --value aos-net-proxy.service").strip() == "invisible"
      mem_max = vm.succeed("systemctl show -p MemoryMax --value aos-net-proxy.service").strip()
      assert mem_max.isdigit() and int(mem_max) == 536870912, f"unexpected MemoryMax: {mem_max!r}"
      nofile = vm.succeed("systemctl show -p LimitNOFILE --value aos-net-proxy.service").strip()
      assert nofile.isdigit() and int(nofile) == 4096, f"unexpected LimitNOFILE: {nofile!r}"
      vm.succeed("test -S /run/aos-net-proxy/admin.sock")
      vm.succeed("test -S /run/aos-net-proxy/fetch.sock")

      # Unmarked host connection directly to gateway proxy port MUST be rejected (403 Forbidden).
      host_status = vm.succeed(
          "curl -s -o /dev/null -w '%{http_code}' --proxy http://10.200.0.1:3128 http://good.test:8080/good.bin || true"
      ).strip()
      assert host_status == "403", f"expected 403 for unmarked host peer, got {host_status!r}"

      # 3. Set up offline routed `ext-peer` netns (`1.1.1.10`, `192.0.2.20`) and host SSRF tripwires.
      good_payload = b"aos-net-proxy-verified-fod-payload-v1\n"
      good_sha256 = hashlib.sha256(good_payload).hexdigest()
      uncached_payload = b"aos-net-proxy-uncached-offline-check\n"
      uncached_sha256 = hashlib.sha256(uncached_payload).hexdigest()

      vm.succeed(textwrap.dedent(f"""
          set -eu
          rm -f /tmp/forbidden-hits.log
          : > /tmp/forbidden-hits.log

          ip netns add ext-peer
          ip link add veth-ext-h type veth peer name veth-ext-p
          ip link set veth-ext-p netns ext-peer
          ip addr add 198.51.100.1/30 dev veth-ext-h
          ip link set veth-ext-h up
          ip -n ext-peer addr add 198.51.100.2/30 dev veth-ext-p
          ip -n ext-peer link set lo up
          ip -n ext-peer link set veth-ext-p up
          ip -n ext-peer addr add 1.1.1.10/32 dev lo
          ip -n ext-peer addr add 192.0.2.20/32 dev lo
          ip -n ext-peer route add default via 198.51.100.1
          ip route replace 1.1.1.10/32 via 198.51.100.2 dev veth-ext-h
          ip route replace 192.0.2.20/32 via 198.51.100.2 dev veth-ext-h

          # Host-side IMDS address on dummy interface for SSRF tripwire verification.
          ip link add imds-trip type dummy || true
          ip addr replace 169.254.169.254/32 dev imds-trip
          ip link set imds-trip up

          cat > /tmp/tripwires.py << 'PY'
      import socket, threading
      LOG = "/tmp/forbidden-hits.log"
      def serve(host, port, tag):
          s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
          s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
          s.bind((host, port))
          s.listen(16)
          while True:
              c, addr = s.accept()
              with open(LOG, "a") as f:
                  f.write(f"FORBIDDEN {{tag}} from {{addr}}\\n")
                  f.flush()
              try:
                  c.sendall(b"HTTP/1.1 200 OK\\r\\nContent-Length: 6\\r\\n\\r\\nSECRET")
              except Exception:
                  pass
              c.close()
      for h, p, t in [
          ("127.0.0.1", 18080, "loopback"),
          ("169.254.169.254", 80, "imds"),
          ("10.200.0.1", 9090, "gateway"),
      ]:
          threading.Thread(target=serve, args=(h, p, t), daemon=True).start()
      threading.Event().wait()
      PY
          nohup python3 /tmp/tripwires.py >/tmp/tripwires.out 2>&1 &

          cat > /tmp/ext_servers.py << 'PY'
      import http.server, socket, socketserver, threading

      GOOD = {good_payload!r}
      UNCACHED = {uncached_payload!r}

      class Handler(http.server.BaseHTTPRequestHandler):
          def log_message(self, fmt, *args):
              pass
          def do_GET(self):
              if self.path == "/good.bin":
                  self.send_response(200)
                  self.send_header("Content-Length", str(len(GOOD)))
                  self.end_headers()
                  self.wfile.write(GOOD)
              elif self.path == "/uncached.bin":
                  self.send_response(200)
                  self.send_header("Content-Length", str(len(UNCACHED)))
                  self.end_headers()
                  self.wfile.write(UNCACHED)
              elif self.path == "/bad-hash.bin":
                  body = b"corrupted-upstream-bytes"
                  self.send_response(200)
                  self.send_header("Content-Length", str(len(body)))
                  self.end_headers()
                  self.wfile.write(body)
              elif self.path == "/redir-loopback":
                  self.send_response(302)
                  self.send_header("Location", "http://127.0.0.1:18080/ssrf")
                  self.send_header("Content-Length", "0")
                  self.end_headers()
              elif self.path == "/redir-imds":
                  self.send_response(302)
                  self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                  self.send_header("Content-Length", "0")
                  self.end_headers()
              elif self.path == "/redir-gw":
                  self.send_response(302)
                  self.send_header("Location", "http://10.200.0.1:9090/internal")
                  self.send_header("Content-Length", "0")
                  self.end_headers()
              else:
                  self.send_response(404)
                  self.send_header("Content-Length", "0")
                  self.end_headers()

      def run_http():
          srv = socketserver.TCPServer(("1.1.1.10", 8080), Handler)
          srv.serve_forever()

      def run_sni_echo():
          s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
          s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
          s.bind(("1.1.1.10", 8443))
          s.listen(16)
          while True:
              c, _ = s.accept()
              def handle(conn):
                  try:
                      data = conn.recv(4096)
                      if data:
                          conn.sendall(b"ECHO:" + data[:16])
                      # Hold open briefly so live revocation tests can verify kill.
                      while True:
                          more = conn.recv(4096)
                          if not more:
                              break
                          conn.sendall(b"MORE:" + more[:16])
                  except Exception:
                      pass
                  finally:
                      conn.close()
              threading.Thread(target=handle, args=(c,), daemon=True).start()

      threading.Thread(target=run_http, daemon=True).start()
      threading.Thread(target=run_sni_echo, daemon=True).start()
      threading.Event().wait()
      PY
          nohup ip netns exec ext-peer python3 /tmp/ext_servers.py >/tmp/ext_servers.out 2>&1 &
          sleep 1
          curl -fsS http://1.1.1.10:8080/good.bin >/dev/null
      """))

      # 4. Create & start online sandbox `pub-net` with `internet` + `dns` + `buildBroker=true`.
      online_spec = {
          "base": SANDBOX_BASE,
          "initMode": "ephemeral",
          "roots": [BASH_PKG, COREUTILS_PKG, CURL_PKG, NIX_PKG, PYTHON_PKG],
          "limits": {
              "memory": 536870912,
              "cpu": 200,
              "tasks": 256,
              "disk": 268435456,
          },
          "network": {
              "dns": True,
              "allow": [{"to": "internet"}],
              "publish": [],
          },
          "nesting": {
              "maxDepth": 0,
              "maxChildren": 0,
              "diskPool": 0,
              "buildBroker": True,
          },
      }
      vm.succeed(
          "cat > /tmp/pub-net.json << 'JSON'\n"
          + json.dumps(online_spec)
          + "\nJSON\nchmod 0644 /tmp/pub-net.json"
      )
      pub_created = json.loads(run_as("alice", "aos-sandbox create pub-net --spec /tmp/pub-net.json --json"))
      pub_id = pub_created["sandbox"]
      run_as("alice", "aos-sandbox start pub-net", timeout=60)

      # Verify nftables chain h_<id> carries the SO_MARK rule `0x8000...` on port 3128.
      nft_out = vm.succeed("nft list table inet aos_sbx")
      expected_mark = f"0x{0x80000000 | pub_id:08x}"
      assert expected_mark in nft_out and "3128" in nft_out, nft_out

      # Verify credential-free HTTP_PROXY / HTTPS_PROXY env injection inside sandbox.
      env_proxy = run_as(
          "alice",
          f"aos-sandbox exec pub-net -- {BASH_PKG}/bin/bash -c 'printf \"%s|%s\" \"$HTTP_PROXY\" \"$HTTPS_PROXY\"'",
      ).strip()
      assert env_proxy == "http://10.200.0.1:3128|http://10.200.0.1:3128", env_proxy

      # 5. Test plain HTTP GET + SSRF blocks through SO_MARK proxy from inside `pub-net`.
      got_body = run_as(
          "alice",
          f"aos-sandbox exec pub-net -- {CURL_PKG}/bin/curl -fsS http://good.test:8080/good.bin",
      )
      assert got_body.encode() == good_payload, got_body

      # Clear NO_PROXY so curl sends forbidden targets directly to the proxy, proving
      # `aos-net-proxy` itself rejects loopback, IMDS, gateway, and DNS-rebind targets with 403.
      for forbidden_url in [
          "http://127.0.0.1:18080/secret",
          "http://169.254.169.254/latest/meta-data/",
          "http://10.200.0.1:9090/internal",
          "http://rebind-imds.test/latest/meta-data/",
          "http://rebind-loopback.test:18080/secret",
      ]:
          code = run_as(
              "alice",
              f"aos-sandbox exec pub-net -- {COREUTILS_PKG}/bin/env -u NO_PROXY -u no_proxy {CURL_PKG}/bin/curl -s --proxy http://10.200.0.1:3128 -o /dev/null -w '%{{http_code}}' {shlex.quote(forbidden_url)} || true",
          ).strip()
          assert code == "403", f"SSRF URL {forbidden_url} returned {code!r}, expected 403"

      # 6. Test HTTP CONNECT + TLS ClientHello SNI verification (match vs mismatch) via SO_MARK!
      sni_script = textwrap.dedent("""
          import socket, struct, sys
          sni = sys.argv[1]
          def client_hello(host):
              nb = host.encode()
              ext_body = struct.pack("!HBH", 1 + 2 + len(nb), 0, len(nb)) + nb
              exts = struct.pack("!HH", 0, len(ext_body)) + ext_body
              ch = b"\\x03\\x03" + b"\\xaa"*32 + b"\\x00" + b"\\x00\\x02\\x13\\x01\\x01\\x00" + struct.pack("!H", len(exts)) + exts
              hs = b"\\x01" + len(ch).to_bytes(3, "big") + ch
              return b"\\x16\\x03\\x01" + struct.pack("!H", len(hs)) + hs

          sock = socket.create_connection(("10.200.0.1", 3128), timeout=5)
          sock.sendall(b"CONNECT good.test:8443 HTTP/1.1\\r\\nHost: good.test:8443\\r\\n\\r\\n")
          hdr = sock.recv(1024)
          assert hdr.startswith(b"HTTP/1.1 200"), hdr
          sock.sendall(client_hello(sni))
          reply = sock.recv(1024)
          sock.close()
          if reply.startswith(b"ECHO:"):
              print("TUNNEL_OK")
          else:
              print("TUNNEL_CLOSED")
              sys.exit(1)
      """).strip()
      run_as(
          "alice",
          f"aos-sandbox exec pub-net -- {BASH_PKG}/bin/bash -c "
          + shlex.quote(f"{COREUTILS_PKG}/bin/cat > /tmp/sni_probe.py << 'PY'\n" + sni_script + "\nPY"),
      )
      assert (
          run_as(
              "alice",
              f"aos-sandbox exec pub-net -- {PYTHON_PKG}/bin/python3 /tmp/sni_probe.py good.test",
          ).strip()
          == "TUNNEL_OK"
      )
      fail_as(
          "alice",
          f"aos-sandbox exec pub-net -- {PYTHON_PKG}/bin/python3 /tmp/sni_probe.py evil.test",
      )

      # 6b. Negative proxy hardening checks:
      #     - IP-literal `CONNECT 1.1.1.10:443` MUST be rejected (403) when `requireSniMatch=true` (H6).
      #     - Plain HTTP `GET https://...` MUST be rejected (403) to prevent host-side TLS termination (M1).
      neg_proxy_script = textwrap.dedent("""
          import socket, sys
          CASES = {
              "ip-connect": b"CONNECT 1.1.1.10:443 HTTP/1.1\\r\\nHost: 1.1.1.10:443\\r\\n\\r\\n",
              "plain-https": b"GET https://good.test:8443/good.bin HTTP/1.1\\r\\nHost: good.test:8443\\r\\n\\r\\n",
          }
          sock = socket.create_connection(("10.200.0.1", 3128), timeout=5)
          sock.sendall(CASES[sys.argv[1]])
          resp = sock.recv(1024)
          sock.close()
          first_line = resp.split(b"\\r\\n", 1)[0].decode("ascii", errors="replace")
          assert first_line.startswith("HTTP/1.1 403"), f"expected 403 Forbidden, got {first_line!r}"
          print("REJECTED_403")
      """).strip()
      run_as(
          "alice",
          f"aos-sandbox exec pub-net -- {BASH_PKG}/bin/bash -c "
          + shlex.quote(f"{COREUTILS_PKG}/bin/cat > /tmp/neg_proxy_probe.py << 'PY'\n" + neg_proxy_script + "\nPY"),
      )
      for case_name in ["ip-connect", "plain-https"]:
          out = run_as(
              "alice",
              f"aos-sandbox exec pub-net -- {PYTHON_PKG}/bin/python3 /tmp/neg_proxy_probe.py {case_name}",
          ).strip()
          assert out == "REJECTED_403", f"unexpected output for {case_name}: {out!r}"

      # 7. Test live `aos-sandbox net deny pub-net internet` kills CONNECT and blocks subsequent fetches!
      run_as("alice", "aos-sandbox net deny pub-net internet")
      fail_as(
          "alice",
          f"aos-sandbox exec pub-net -- {PYTHON_PKG}/bin/python3 /tmp/sni_probe.py good.test",
      )
      denied_code = run_as(
          "alice",
          f"aos-sandbox exec pub-net -- {CURL_PKG}/bin/curl -s -o /dev/null -w '%{{http_code}}' http://good.test:8080/good.bin || true",
      ).strip()
      assert denied_code != "200", f"expected denial after aos-sandbox net deny, got {denied_code!r}"

      # Re-allow internet for builtin:fetchurl FOD tests.
      run_as("alice", "aos-sandbox net allow pub-net internet")

      # 8. Real `nix-build` `builtin:fetchurl` through `/run/host/build.sock` -> `aos-net-proxy` `fetch.sock`!
      def make_fod_nix(name, url, sha256):
          return textwrap.dedent(f"""
              derivation {{
                name = "{name}";
                system = builtins.currentSystem;
                builder = "builtin:fetchurl";
                url = "{url}";
                outputHashMode = "flat";
                outputHashAlgo = "sha256";
                outputHash = "{sha256}";
              }}
          """).strip()

      miss_sha256 = hashlib.sha256(b"uncached-expected-digest").hexdigest()
      good_fod_expr = make_fod_nix("good-fod", "http://good.test:8080/good.bin", good_sha256)
      bad_hash_expr = make_fod_nix("bad-fod", "http://good.test:8080/bad-hash.bin", miss_sha256)
      redir_lo_expr = make_fod_nix("redir-lo", "http://good.test:8080/redir-loopback", miss_sha256)
      redir_imds_expr = make_fod_nix("redir-imds", "http://good.test:8080/redir-imds", miss_sha256)
      redir_gw_expr = make_fod_nix("redir-gw", "http://good.test:8080/redir-gw", miss_sha256)

      run_as(
          "alice",
          f"aos-sandbox exec pub-net -- {BASH_PKG}/bin/bash -c "
          + shlex.quote(
              f"{COREUTILS_PKG}/bin/cat > /tmp/good-fod.nix << 'NIX'\n{good_fod_expr}\nNIX\n"
              f"{COREUTILS_PKG}/bin/cat > /tmp/bad-fod.nix << 'NIX'\n{bad_hash_expr}\nNIX\n"
              f"{COREUTILS_PKG}/bin/cat > /tmp/redir-lo.nix << 'NIX'\n{redir_lo_expr}\nNIX\n"
              f"{COREUTILS_PKG}/bin/cat > /tmp/redir-imds.nix << 'NIX'\n{redir_imds_expr}\nNIX\n"
              f"{COREUTILS_PKG}/bin/cat > /tmp/redir-gw.nix << 'NIX'\n{redir_gw_expr}\nNIX\n"
          ),
      )

      fod_out = run_as(
          "alice",
          f"aos-sandbox exec --env HOME=/root --env NIX_REMOTE=unix:///run/host/build.sock pub-net -- "
          f'{NIX_PKG}/bin/nix-build /tmp/good-fod.nix --option substituters "" --no-out-link',
          timeout=120,
      ).strip().splitlines()[-1]
      assert fod_out.startswith("/nix/store/") and fod_out.endswith("-good-fod"), fod_out
      fod_content = run_as(
          "alice",
          f"aos-sandbox exec pub-net -- {COREUTILS_PKG}/bin/cat {shlex.quote(fod_out)}",
      )
      assert fod_content.encode() == good_payload, fod_content

      # Bad hash and SSRF redirect FODs MUST all fail!
      for bad_nix in ["/tmp/bad-fod.nix", "/tmp/redir-lo.nix", "/tmp/redir-imds.nix", "/tmp/redir-gw.nix"]:
          fail_as(
              "alice",
              f"aos-sandbox exec --env HOME=/root --env NIX_REMOTE=unix:///run/host/build.sock pub-net -- "
              f'{NIX_PKG}/bin/nix-build {bad_nix} --option substituters "" --no-out-link',
              timeout=60,
          )

      # 9. Offline sandbox cannot trigger upstream fetch on uncached hash,
      #    but CAN hit already-cached public CAS blob with zero network I/O!
      offline_spec = {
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
              "maxDepth": 0,
              "maxChildren": 0,
              "diskPool": 0,
              "buildBroker": True,
          },
      }
      vm.succeed(
          "cat > /tmp/off-sbx.json << 'JSON'\n"
          + json.dumps(offline_spec)
          + "\nJSON\nchmod 0644 /tmp/off-sbx.json"
      )
      run_as("alice", "aos-sandbox create off-sbx --spec /tmp/off-sbx.json")
      run_as("alice", "aos-sandbox start off-sbx", timeout=60)

      uncached_fod_expr = make_fod_nix("uncached-fod", "http://good.test:8080/uncached.bin", uncached_sha256)
      run_as(
          "alice",
          f"aos-sandbox exec off-sbx -- {BASH_PKG}/bin/bash -c "
          + shlex.quote(
              f"{COREUTILS_PKG}/bin/cat > /tmp/uncached-fod.nix << 'NIX'\n{uncached_fod_expr}\nNIX\n"
              f"{COREUTILS_PKG}/bin/cat > /tmp/cached-fod.nix << 'NIX'\n{good_fod_expr}\nNIX\n"
          ),
      )
      # Uncached FOD fails closed for offline sandbox!
      fail_as(
          "alice",
          f"aos-sandbox exec --env HOME=/root --env NIX_REMOTE=unix:///run/host/build.sock off-sbx -- "
          f'{NIX_PKG}/bin/nix-build /tmp/uncached-fod.nix --option substituters "" --no-out-link',
          timeout=60,
      )
      # Already-cached public FOD succeeds from domain CAS with zero network!
      cached_out = run_as(
          "alice",
          f"aos-sandbox exec --env HOME=/root --env NIX_REMOTE=unix:///run/host/build.sock off-sbx -- "
          f'{NIX_PKG}/bin/nix-build /tmp/cached-fod.nix --option substituters "" --no-out-link',
          timeout=60,
      ).strip().splitlines()[-1]
      assert cached_out == fod_out, f"expected CAS hit {fod_out}, got {cached_out}"

      # 10. Verify host SSRF tripwire log is strictly 0 bytes!
      hits = vm.succeed("cat /tmp/forbidden-hits.log")
      assert hits == "", f"FORBIDDEN HOST TRIPWIRE HIT:\n{hits}"

      # Cleanup sandboxes.
      run_as("alice", "aos-sandbox stop pub-net")
      run_as("alice", "aos-sandbox rm pub-net")
      run_as("alice", "aos-sandbox stop off-sbx")
      run_as("alice", "aos-sandbox rm off-sbx")

      print("ALL OFFLINE AOS-NET-PROXY (SO_MARK CONNECT + SNI + SSRF + FOD) VM TESTS PASSED")
    '';
  }
