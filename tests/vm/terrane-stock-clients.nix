##! Headless Firecracker KVM qualification gate for stock clients against `terraned`
##! (`checks.vm.terrane-stock-clients`).
##!
##! Exercises real stock AOS-built clients and complete v1.1/v2 surface protocols
##! over live `terraned`:
##!   1. Stock AOS-built `bazel` (`pkgs.bazel`): builds a Starlark target producing
##!      an output symlink (`declare_symlink`) and a > 10 MiB (12 MiB) CAS blob
##!      against `terraned`'s REAPI v2 Unix socket (`--remote_cache=unix://...`),
##!      wipes local output bases, rebuilds against BOTH the Unix socket AND the
##!      TCP/TLS endpoint (`--remote_cache=grpcs://...` with Bearer auth), and
##!      asserts `remote cache hit` plus exact output bytes and symlink fidelity.
##!   2. Stock AOS-built `nix` (`pkgs.nix`): pushes a > 150 MiB (160 MiB) closure
##!      with `nix copy --to http://127.0.0.1:8081` against `terraned`'s loopback
##!      Nix sidecar listener, asserts `.narinfo` advertises `Compression: zstd`
##!      and `URL: nar/<hash>.nar.zst`, copies back into a fresh Nix store with
##!      `nix copy --from`, and verifies integrity via `nix store verify` + SHA-256.
##!   3. OCI Distribution v1.1 (`POST`/`PATCH` `Content-Range` + `416` / `PUT` /
##!      `GET` `Range` `206` + `416` / `MountBlob` repo-scoped authz / manifests /
##!      `tags/list` RFC 5988 `Link` pagination / `referrers?artifactType=`).
##!   4. GitHub Actions Cache v2 (Twirp `CreateCacheEntry` -> unauthenticated
##!      absolute SAS block + XML blocklist upload -> `FinalizeCacheEntryUpload` ->
##!      `GetCacheEntryDownloadURL` -> unauthenticated `HEAD` / `Range` `206` /
##!      `416` / full download).
{
  testing,
  pkgs,
}: let
  nixRuntimeDeps = [
    pkgs.nix
    pkgs.brotli
    pkgs.curl
    pkgs.openssl
    pkgs.sqlite
    pkgs.boost
    pkgs.editline
    pkgs.libsodium
    pkgs.libarchive
    pkgs.gc
    pkgs.lowdown
    pkgs.bzip2
    pkgs.zlib
  ];
  nixLibPath = builtins.concatStringsSep ":" (map (pkg: "${pkg}/lib") nixRuntimeDeps);
in
  testing.mkVMTest {
    name = "terrane-stock-clients";
    memory = 3072;
    extraWritableMiB = 3072;
    headlessVcpuCount = 2;
    timeout = 600;
    rootfsDeps =
      nixRuntimeDeps
      ++ [
        pkgs.terrane
        pkgs.bazel
        pkgs.openjdk-21
        pkgs.bash
        pkgs.coreutils
        pkgs.findutils
        pkgs.diffutils
        pkgs.grep
        pkgs.sed
        pkgs.gawk
        pkgs.gzip
        pkgs.tar
        pkgs.which
        pkgs.zstd
        pkgs.iproute2
        pkgs.python3
      ];
    testScript = ''
      set -eu

      ${pkgs.iproute2}/sbin/ip link set lo up
      export HOME=/var/work/home
      export USER=root
      mkdir -p "$HOME" /tmp /var/work

      # Minimal /etc/passwd and /etc/group for Bazel JVM and Nix store client.
      if [ ! -f /etc/passwd ]; then
        printf 'root:x:0:0:root:/var/work/home:${pkgs.bash}/bin/bash\n' > /etc/passwd
      fi
      if [ ! -f /etc/group ]; then
        printf 'root:x:0:\n' > /etc/group
      fi

      ${pkgs.python3}/bin/python3 - <<'PY'
      import hashlib
      import json
      import os
      import pathlib
      import shutil
      import signal
      import ssl
      import subprocess
      import textwrap
      import time
      import urllib.error
      import urllib.request

      TERRANE_BIN = "${pkgs.terrane}/bin"
      BAZEL_BIN = "${pkgs.bazel}/bin/bazel"
      NIX_BIN = "${pkgs.nix}/bin/nix"
      NIX_STORE_BIN = "${pkgs.nix}/bin/nix-store"
      BASH_BIN = "${pkgs.bash}/bin/bash"
      OPENSSL_BIN = "${pkgs.openssl}/bin/openssl"
      PYTHON_BIN = "${pkgs.python3}/bin/python3"
      NIX_LIB_PATH = "${nixLibPath}"

      WORK = pathlib.Path("/var/work/stock-clients")
      STORE_DIR = WORK / "store"
      STAGING_DIR = WORK / "staging"
      TLS_DIR = WORK / "tls"
      for d in (WORK, STORE_DIR, STAGING_DIR, TLS_DIR):
          d.mkdir(parents=True, exist_ok=True)

      CATALOG_ID = "0102030405060708090a0b0c0d0e0f10"
      ISSUER_PUB_HEX = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
      GW_URL = "https://127.0.0.1:8443"
      NIX_LOOPBACK_ADDR = "127.0.0.1:8081"
      NIX_LOOPBACK_URL = f"http://{NIX_LOOPBACK_ADDR}"
      REAPI_SOCK = WORK / "reapi.sock"

      # 1. Generate TLS PKI (CA + localhost/127.0.0.1 leaf cert).
      ca_cnf = TLS_DIR / "ca.cnf"
      ca_cnf.write_text(
          "[req]\n"
          "distinguished_name=dn\n"
          "x509_extensions=v3_ca\n"
          "prompt=no\n"
          "[dn]\n"
          "CN=Terrane Stock Clients CA\n"
          "[v3_ca]\n"
          "basicConstraints=critical,CA:TRUE\n"
          "keyUsage=critical,keyCertSign,cRLSign\n"
          "subjectKeyIdentifier=hash\n"
      )
      ca_key = TLS_DIR / "ca.key"
      ca_pem = TLS_DIR / "ca.pem"
      subprocess.run(
          [
              OPENSSL_BIN, "req", "-x509", "-newkey", "ec",
              "-pkeyopt", "ec_paramgen_curve:prime256v1",
              "-keyout", str(ca_key), "-out", str(ca_pem),
              "-days", "2", "-nodes", "-config", str(ca_cnf),
          ],
          check=True,
      )
      leaf_cnf = TLS_DIR / "leaf.cnf"
      leaf_cnf.write_text(
          "[req]\n"
          "distinguished_name=dn\n"
          "prompt=no\n"
          "[dn]\n"
          "CN=localhost\n"
          "[v3_leaf]\n"
          "basicConstraints=critical,CA:FALSE\n"
          "keyUsage=critical,digitalSignature\n"
          "extendedKeyUsage=serverAuth\n"
          "authorityKeyIdentifier=keyid,issuer\n"
          "subjectKeyIdentifier=hash\n"
          "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
      )
      srv_key = TLS_DIR / "server.key"
      srv_csr = TLS_DIR / "server.csr"
      srv_pem = TLS_DIR / "server.pem"
      subprocess.run(
          [
              OPENSSL_BIN, "req", "-new", "-newkey", "ec",
              "-pkeyopt", "ec_paramgen_curve:prime256v1",
              "-keyout", str(srv_key), "-out", str(srv_csr),
              "-nodes", "-config", str(leaf_cnf),
          ],
          check=True,
      )
      subprocess.run(
          [
              OPENSSL_BIN, "x509", "-req", "-in", str(srv_csr),
              "-CA", str(ca_pem), "-CAkey", str(ca_key), "-CAcreateserial",
              "-out", str(srv_pem), "-days", "2",
              "-extfile", str(leaf_cnf), "-extensions", "v3_leaf",
          ],
          check=True,
      )

      # 2. Initialize store & issue admin token bundle.
      init_res = json.loads(
          subprocess.run(
              [
                  f"{TERRANE_BIN}/terrane", "init",
                  "--store", f"file://{STORE_DIR}",
                  "--json",
              ],
              check=True,
              capture_output=True,
              text=True,
          ).stdout
      )
      assert init_res["initialized"] is True, init_res
      issuer_key = WORK / "issuer.key"
      issuer_key.write_bytes(bytes(range(1, 33)))
      os.chmod(issuer_key, 0o600)

      admin_bundle = WORK / "admin.bundle"
      now_ts = int(time.time())
      subprocess.run(
          [
              f"{TERRANE_BIN}/terrane", "token", "issue",
              "--domain", "public",
              "--subject", "stock-clients",
              "--grant", "**=read,fork,commit,tag,admin",
              "--grant", "wal/stock-writer=commit",
              "--claim", "writer_id=stock-writer",
              "--expires", str(now_ts + 7200),
              "--key", str(issuer_key),
              "--output", str(admin_bundle),
              "--json",
          ],
          check=True,
      )

      # 3. Write surface bearer rules and terraned config.toml.
      bearer_path = WORK / "bearer.json"
      bearer_path.write_text(
          json.dumps(
              [
                  {
                      "token": "reapi-stock-token",
                      "subject": "bazel-tls-client",
                      "domain": "public",
                      "surfaces": ["reapi"],
                      "read": True,
                      "commit": True,
                  },
                  {
                      "token": "oci-all",
                      "subject": "oci-all-client",
                      "domain": "public",
                      "surfaces": ["oci"],
                      "read": True,
                      "commit": True,
                  },
                  {
                      "token": "oci-only-b",
                      "subject": "oci-b-client",
                      "domain": "public",
                      "surfaces": ["oci"],
                      "oci_repos": ["team/b"],
                      "read": True,
                      "commit": True,
                  },
                  {
                      "token": "actions-v2-token",
                      "subject": "github-runner",
                      "domain": "public",
                      "surfaces": ["actions"],
                      "read": True,
                      "commit": True,
                  },
              ],
              indent=2,
          )
      )
      os.chmod(bearer_path, 0o600)

      cfg_path = WORK / "terraned.toml"
      cfg_path.write_text(
          textwrap.dedent(
              f"""
              issuers = ["{ISSUER_PUB_HEX}"]
              ipcDir = "{WORK}/ipc"

              [[tiers]]
              kind = "directory"
              location = "file://{STORE_DIR}"
              home = true

              [gateway]
              address = "127.0.0.1:8443"
              tlsCert = "{srv_pem}"
              tlsKey = "{srv_key}"
              maxPack = 67108864
              maxSurfaceUploadBytes = 536870912
              stagingDir = "{STAGING_DIR}"
              publicUrl = "{GW_URL}"
              loopbackNixAddress = "{NIX_LOOPBACK_ADDR}"
              surfaceBearerTokens = "{bearer_path}"

              [[exposures]]
              surface = "nix"
              domain = "public"
              view = "heads/surface/nix"
              endpoint = "{NIX_LOOPBACK_URL}"
              reader = "following"
              writer = "manual"
              tokenFile = "{admin_bundle}"

              [[exposures]]
              surface = "reapi"
              domain = "public"
              view = "heads/surface/reapi"
              endpoint = "{GW_URL}/reapi"
              reader = "following"
              writer = "manual"
              tokenFile = "{admin_bundle}"

              [[exposures]]
              surface = "oci"
              domain = "public"
              view = "heads/surface/oci"
              endpoint = "{GW_URL}/oci"
              reader = "following"
              writer = "manual"
              tokenFile = "{admin_bundle}"

              [[exposures]]
              surface = "actions"
              domain = "public"
              view = "heads/surface/actions"
              endpoint = "{GW_URL}/actions"
              reader = "following"
              writer = "manual"
              tokenFile = "{admin_bundle}"
              """
          ).lstrip()
      )

      terraned_log = WORK / "terraned.log"
      terraned_proc = subprocess.Popen(
          [
              f"{TERRANE_BIN}/terraned",
              "--config", str(cfg_path),
              "--reapi-unix-socket", str(REAPI_SOCK),
              "--reapi-unix-mode", "0660",
              "--reapi-unix-allowed-uid", "0",
              "--reapi-domain-token", f"public={admin_bundle}",
          ],
          stdout=open(terraned_log, "wb"),
          stderr=subprocess.STDOUT,
      )

      ssl_ctx = ssl.create_default_context(cafile=str(ca_pem))

      def http_req(url, method="GET", headers=None, body=None, use_tls=True):
          req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
          ctx = ssl_ctx if use_tls else None
          try:
              with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:
                  return resp.status, dict(resp.headers.items()), resp.read()
          except urllib.error.HTTPError as err:
              return err.code, dict(err.headers.items()), err.read()

      try:
          # Wait for HTTPS gateway, loopback Nix listener, and REAPI Unix socket.
          ready = False
          last_probe = None
          for _ in range(100):
              if terraned_proc.poll() is not None:
                  raise RuntimeError(f"terraned exited early:\n{terraned_log.read_text()}")
              try:
                  st, _, b1 = http_req(f"{GW_URL}/healthz")
                  st_nix, _, b2 = http_req(f"{NIX_LOOPBACK_URL}/nix-cache-info", use_tls=False)
                  last_probe = (st, st_nix, REAPI_SOCK.exists(), b1[:80], b2[:80])
                  if st == 200 and st_nix == 200 and REAPI_SOCK.exists():
                      ready = True
                      break
              except Exception as exc:
                  last_probe = repr(exc)
              time.sleep(0.2)
          assert ready, f"terraned failed to become ready (last_probe={last_probe}):\n{terraned_log.read_text()}"
          print("STOCK_CLIENTS terraned ready (HTTPS + REAPI Unix + Nix loopback)", flush=True)

          # =====================================================================
          # PART 1: Stock AOS-built `bazel` against REAPI v2 (Unix + TCP/TLS)
          # =====================================================================
          ws = WORK / "bazel-ws"
          ws.mkdir(parents=True, exist_ok=True)
          (ws / "MODULE.bazel").write_text('module(name = "terrane_stock_client")\n')
          gen_script = WORK / "gen_12m_blob.py"
          gen_script.write_text(
              textwrap.dedent(
                  """
                  import hashlib
                  import sys

                  out = sys.argv[1]
                  # Deterministic 12 MiB (> 10 MiB) incompressible payload via chained SHA-256 blocks.
                  with open(out, "wb") as f:
                      seed = b"terrane-stock-bazel-cas-blob-v1"
                      block = bytearray()
                      for i in range(12 * 32):
                          block.clear()
                          for j in range(1024):
                              seed = hashlib.sha256(seed + i.to_bytes(4, "little") + j.to_bytes(2, "little")).digest()
                              block.extend(seed)
                          f.write(block)
                  """
              ).lstrip()
          )
          (ws / "defs.bzl").write_text(
              textwrap.dedent(
                  """
                  def _big_with_symlink_impl(ctx):
                      blob = ctx.actions.declare_file(ctx.attr.name + ".bin")
                      link = ctx.actions.declare_symlink(ctx.attr.name + ".link")
                      ctx.actions.run_shell(
                          outputs = [blob, link],
                          command = "set -eu; \\"$PYTHON3\\" \\"$GEN_SCRIPT\\" \\"$OUT_BLOB\\"; ln -s \\"$LINK_TARGET\\" \\"$OUT_LINK\\"",
                          env = {
                              "PYTHON3": ctx.attr.python3,
                              "GEN_SCRIPT": ctx.attr.gen_script,
                              "OUT_BLOB": blob.path,
                              "OUT_LINK": link.path,
                              "LINK_TARGET": ctx.attr.name + ".bin",
                          },
                          use_default_shell_env = False,
                      )
                      return [DefaultInfo(files = depset([blob, link]))]

                  big_with_symlink = rule(
                      implementation = _big_with_symlink_impl,
                      attrs = {
                          "python3": attr.string(mandatory = True),
                          "gen_script": attr.string(mandatory = True),
                      },
                  )
                  """
              ).lstrip()
          )
          (ws / "BUILD.bazel").write_text(
              textwrap.dedent(
                  f"""
                  load(":defs.bzl", "big_with_symlink")

                  big_with_symlink(
                      name = "big_artifact",
                      python3 = "{PYTHON_BIN}",
                      gen_script = "{gen_script}",
                  )
                  """
              ).lstrip()
          )

          # Create an offline file:// bzlmod registry + minimal module stubs so stock
          # Bazel 9 resolves @bazel_tools builtin deps hermetically with zero network.
          bzl_reg = WORK / "bazel-offline-registry"
          bzl_reg.mkdir(parents=True, exist_ok=True)
          (bzl_reg / "bazel_registry.json").write_text("{}\n")
          bzl_stubs = WORK / "bazel-stubs"
          override_flags = [f"--registry=file://{bzl_reg}"]
          for mod_name in (
              "protobuf", "platforms", "rules_cc", "rules_java", "rules_python",
              "rules_shell", "rules_license", "zlib", "apple_support", "buildozer",
          ):
              mdir = bzl_stubs / mod_name
              mdir.mkdir(parents=True, exist_ok=True)
              (mdir / "MODULE.bazel").write_text(
                  f'module(name = "{mod_name}", version = "99.0.0")\n'
              )
              (mdir / "BUILD.bazel").write_text("")
              if mod_name == "platforms":
                  (mdir / "os").mkdir(exist_ok=True)
                  (mdir / "os" / "BUILD.bazel").write_text(
                      'package(default_visibility = ["//visibility:public"])\n'
                      'constraint_setting(name = "os")\n'
                      'constraint_value(name = "linux", constraint_setting = ":os")\n'
                  )
                  (mdir / "cpu").mkdir(exist_ok=True)
                  (mdir / "cpu" / "BUILD.bazel").write_text(
                      'package(default_visibility = ["//visibility:public"])\n'
                      'constraint_setting(name = "cpu")\n'
                      'constraint_value(name = "x86_64", constraint_setting = ":cpu")\n'
                  )
                  (mdir / "host").mkdir(exist_ok=True)
                  (mdir / "host" / "BUILD.bazel").write_text(
                      'package(default_visibility = ["//visibility:public"])\n'
                      'platform(name = "host", constraint_values = ["//os:linux", "//cpu:x86_64"])\n'
                  )
                  (mdir / "host" / "constraints.bzl").write_text(
                      'HOST_CONSTRAINTS = ["//os:linux", "//cpu:x86_64"]\n'
                  )
              override_flags.append(f"--override_module={mod_name}={mdir}")

          def run_bazel(user_root, extra_args):
              cmd = [
                  BAZEL_BIN,
                  f"--output_user_root={user_root}",
                  "--nohome_rc",
                  "--nosystem_rc",
                  "build",
                  "--lockfile_mode=off",
                  "--noenable_workspace",
                  *override_flags,
                  f"--shell_executable={BASH_BIN}",
                  "--spawn_strategy=local",
                  "--verbose_failures",
                  *extra_args,
                  "//:big_artifact",
              ]
              res = subprocess.run(cmd, cwd=str(ws), capture_output=True, text=True)
              if res.returncode != 0:
                  raise RuntimeError(
                      f"bazel failed ({res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
                  )
              return res.stdout + "\n" + res.stderr

          def shutdown_bazel(user_root):
              subprocess.run(
                  [BAZEL_BIN, f"--output_user_root={user_root}", "--nohome_rc", "--nosystem_rc", "shutdown"],
                  cwd=str(ws),
                  capture_output=True,
              )

          def verify_bazel_outputs(ws_dir):
              bin_dir = ws_dir / "bazel-bin"
              blob_path = bin_dir / "big_artifact.bin"
              link_path = bin_dir / "big_artifact.link"
              assert blob_path.exists(), f"missing {blob_path}"
              assert blob_path.stat().st_size == 12 * 1024 * 1024, blob_path.stat().st_size
              assert os.path.islink(link_path), f"expected symlink at {link_path}"
              assert os.readlink(link_path) == "big_artifact.bin", os.readlink(link_path)
              h = hashlib.sha256()
              with open(blob_path, "rb") as f:
                  for chunk in iter(lambda: f.read(1024 * 1024), b""):
                      h.update(chunk)
              return h.hexdigest()

          # Cold build #1 against REAPI v2 Unix socket (populates ActionCache + > 10 MiB CAS).
          bazel_u1 = WORK / "bazel-u1"
          out1 = run_bazel(bazel_u1, [f"--remote_cache=unix://{REAPI_SOCK}"])
          sha1 = verify_bazel_outputs(ws)
          shutdown_bazel(bazel_u1)
          shutil.rmtree(bazel_u1)
          for p in ws.glob("bazel-*"):
              if p.is_symlink() or p.is_file():
                  p.unlink()
          print(f"STOCK_BAZEL cold build OK sha256={sha1[:16]}...", flush=True)

          # Warm build #2 from completely fresh output_user_root against REAPI v2 Unix socket!
          bazel_u2 = WORK / "bazel-u2"
          out2 = run_bazel(bazel_u2, [f"--remote_cache=unix://{REAPI_SOCK}"])
          assert "remote cache hit" in out2, f"expected remote cache hit in:\n{out2}"
          sha2 = verify_bazel_outputs(ws)
          assert sha2 == sha1, (sha2, sha1)
          shutdown_bazel(bazel_u2)
          shutil.rmtree(bazel_u2)
          for p in ws.glob("bazel-*"):
              if p.is_symlink() or p.is_file():
                  p.unlink()
          print("STOCK_BAZEL Unix socket remote cache hit + symlink + 12 MiB CAS verified!", flush=True)

          # Warm build #3 from fresh output_user_root against TCP/TLS REAPI v2 with Bearer auth!
          bazel_u3 = WORK / "bazel-u3"
          out3 = run_bazel(
              bazel_u3,
              [
                  "--remote_cache=grpcs://127.0.0.1:8443",
                  f"--tls_certificate={ca_pem}",
                  "--remote_header=Authorization=Bearer reapi-stock-token",
              ],
          )
          assert "remote cache hit" in out3, f"expected TLS remote cache hit in:\n{out3}"
          sha3 = verify_bazel_outputs(ws)
          assert sha3 == sha1, (sha3, sha1)
          shutdown_bazel(bazel_u3)
          shutil.rmtree(bazel_u3)
          print("STOCK_BAZEL TCP/TLS Bearer remote cache hit verified!", flush=True)

          # =====================================================================
          # PART 2: Stock AOS-built `nix` (> 150 MiB closure, zstd .narinfo/.nar.zst)
          # =====================================================================
          nix_conf_dir = WORK / "nix-conf"
          nix_conf_dir.mkdir(parents=True, exist_ok=True)
          (nix_conf_dir / "nix.conf").write_text(
              "experimental-features = nix-command\n"
              "sandbox = false\n"
              "substituters =\n"
          )
          nix_env = os.environ.copy()
          nix_env["NIX_REMOTE"] = ""
          nix_env["NIX_CONF_DIR"] = str(nix_conf_dir)
          nix_env["LD_LIBRARY_PATH"] = NIX_LIB_PATH
          nix_env["HOME"] = str(WORK / "nix-home")
          (WORK / "nix-home").mkdir(parents=True, exist_ok=True)

          nix_src_root = WORK / "nix-src"
          nix_dst_root = WORK / "nix-dst"
          for r in (nix_src_root, nix_dst_root):
              (r / "nix" / "store").mkdir(parents=True, exist_ok=True)
              (r / "nix" / "var" / "nix" / "db").mkdir(parents=True, exist_ok=True)
              (r / "nix" / "var" / "nix" / "gcroots").mkdir(parents=True, exist_ok=True)

          # Create a > 150 MiB (160 MiB) multi-file closure payload and import into nix_src_root.
          payload_dir = WORK / "nix-payload-160m"
          payload_dir.mkdir(parents=True, exist_ok=True)
          expected_nix_hashes = {}
          for idx in range(4):
              fpath = payload_dir / f"chunk-{idx}.bin"
              h = hashlib.sha256()
              with open(fpath, "wb") as f:
                  for _ in range(40):  # 4 x 40 MiB = 160 MiB
                      blk = os.urandom(1024 * 1024)
                      f.write(blk)
                      h.update(blk)
              expected_nix_hashes[f"chunk-{idx}.bin"] = h.hexdigest()
          (payload_dir / "meta.txt").write_text("terrane-stock-nix-160m\n")
          expected_nix_hashes["meta.txt"] = hashlib.sha256(b"terrane-stock-nix-160m\n").hexdigest()

          add_res = subprocess.run(
              [
                  NIX_BIN, "store", "add-path",
                  "--store", f"local?root={nix_src_root}",
                  "--name", "terrane-closure-160m",
                  str(payload_dir),
              ],
              env=nix_env,
              check=True,
              capture_output=True,
              text=True,
          )
          store_path = add_res.stdout.strip()
          assert store_path.startswith("/nix/store/"), store_path
          store_hash = store_path[len("/nix/store/"):].split("-", 1)[0]
          shutil.rmtree(payload_dir)
          print(f"STOCK_NIX added 160 MiB store path: {store_path}", flush=True)

          # Copy > 150 MiB closure TO terraned's loopback Nix listener!
          subprocess.run(
              [
                  NIX_BIN, "copy",
                  "--from", f"local?root={nix_src_root}",
                  "--to", f"{NIX_LOOPBACK_URL}?compression=zstd",
                  "--no-check-sigs",
                  store_path,
              ],
              env=nix_env,
              check=True,
          )

          # Inspect .narinfo served by terraned: must declare Compression: zstd and .nar.zst URL!
          st, hdrs, narinfo_bytes = http_req(
              f"{NIX_LOOPBACK_URL}/{store_hash}.narinfo", use_tls=False
          )
          assert st == 200, (st, narinfo_bytes)
          narinfo = narinfo_bytes.decode("utf-8")
          assert "Compression: zstd\n" in narinfo, narinfo
          nar_url = None
          nar_size = 0
          for line in narinfo.splitlines():
              if line.startswith("URL: "):
                  nar_url = line[len("URL: "):].strip()
              elif line.startswith("NarSize: "):
                  nar_size = int(line[len("NarSize: "):].strip())
          assert nar_url and nar_url.endswith(".nar.zst"), narinfo
          assert nar_size > 150 * 1024 * 1024, (nar_size, narinfo)

          # Verify .nar.zst magic header via HTTP GET.
          req = urllib.request.Request(f"{NIX_LOOPBACK_URL}/{nar_url}")
          with urllib.request.urlopen(req, timeout=60) as resp:
              assert resp.status == 200
              magic = resp.read(4)
              assert magic == b"\x28\xb5\x2f\xfd", magic
          print(f"STOCK_NIX narinfo verified: Compression=zstd URL={nar_url} NarSize={nar_size}", flush=True)

          # Copy > 150 MiB closure BACK into a fresh Nix store using a clean consumer HOME
          # (empty binary-cache sqlite so stock `nix` fetches `.narinfo` + `.nar.zst` from terraned)
          # and verify via `nix store verify` + SHA-256!
          nix_dst_env = nix_env.copy()
          nix_dst_home = WORK / "nix-home-dst"
          nix_dst_home.mkdir(parents=True, exist_ok=True)
          nix_dst_env["HOME"] = str(nix_dst_home)
          subprocess.run(
              [
                  NIX_BIN, "copy",
                  "--from", NIX_LOOPBACK_URL,
                  "--to", f"local?root={nix_dst_root}",
                  "--no-check-sigs",
                  store_path,
              ],
              env=nix_dst_env,
              check=True,
          )
          subprocess.run(
              [
                  NIX_BIN, "store", "verify",
                  "--store", f"local?root={nix_dst_root}",
                  "--no-trust",
                  store_path,
              ],
              env=nix_env,
              check=True,
          )
          restored_dir = nix_dst_root / store_path.lstrip("/")
          for fname, want_sha in expected_nix_hashes.items():
              h = hashlib.sha256()
              with open(restored_dir / fname, "rb") as f:
                  for chunk in iter(lambda: f.read(1024 * 1024), b""):
                      h.update(chunk)
              assert h.hexdigest() == want_sha, (fname, h.hexdigest(), want_sha)
          shutil.rmtree(nix_src_root)
          shutil.rmtree(nix_dst_root)
          print("STOCK_NIX 160 MiB round-trip copy + nix store verify + SHA-256 verified!", flush=True)

          # =====================================================================
          # PART 3: OCI Distribution v1.1 full surface client
          # =====================================================================
          oci_all = {"Authorization": "Bearer oci-all"}
          oci_only_b = {"Authorization": "Bearer oci-only-b"}

          # Unauthenticated POST -> 401 + WWW-Authenticate.
          st, hdrs, _ = http_req(f"{GW_URL}/v2/team/a/blobs/uploads/", method="POST")
          assert st == 401, st
          www = {k.lower(): v for k, v in hdrs.items()}.get("www-authenticate", "")
          assert 'Bearer realm="https://127.0.0.1:8443/v2/token"' in www, www

          # POST start upload -> 202 + Location.
          st, hdrs, _ = http_req(
              f"{GW_URL}/v2/team/a/blobs/uploads/", method="POST", headers=oci_all
          )
          assert st == 202, st
          upload_loc = {k.lower(): v for k, v in hdrs.items()}["location"]

          part1 = b"OCI-CHUNK-01-" * 100
          part2 = b"OCI-CHUNK-02-" * 200
          full_blob = part1 + part2
          full_digest = "sha256:" + hashlib.sha256(full_blob).hexdigest()

          # Valid PATCH Content-Range -> 202.
          st, hdrs, _ = http_req(
              f"{GW_URL}{upload_loc}",
              method="PATCH",
              headers={**oci_all, "Content-Range": f"0-{len(part1) - 1}"},
              body=part1,
          )
          assert st == 202, st
          assert {k.lower(): v for k, v in hdrs.items()}.get("range") == f"0-{len(part1) - 1}", hdrs

          # Misaligned PATCH Content-Range -> 416.
          st, hdrs, _ = http_req(
              f"{GW_URL}{upload_loc}",
              method="PATCH",
              headers={**oci_all, "Content-Range": f"0-{len(part1) - 1}"},
              body=part1,
          )
          assert st == 416, st

          # Finalize PUT with Content-Range + digest -> 201.
          st, _, _ = http_req(
              f"{GW_URL}{upload_loc}?digest={full_digest}",
              method="PUT",
              headers={**oci_all, "Content-Range": f"{len(part1)}-{len(full_blob) - 1}"},
              body=part2,
          )
          assert st == 201, st

          # GET Range -> 206 Partial Content + invalid Range -> 416.
          st, hdrs, body = http_req(
              f"{GW_URL}/v2/team/a/blobs/{full_digest}",
              headers={**oci_all, "Range": "bytes=10-49"},
          )
          assert st == 206, st
          assert body == full_blob[10:50], (len(body), body[:20])
          assert {k.lower(): v for k, v in hdrs.items()}.get("content-range") == f"bytes 10-49/{len(full_blob)}", hdrs

          st, _, _ = http_req(
              f"{GW_URL}/v2/team/a/blobs/{full_digest}",
              headers={**oci_all, "Range": "bytes=99999-100000"},
          )
          assert st == 416, st

          # MountBlob cross-repo authz: oci-only-b cannot read team/a (202 fallback), oci-all mounts (201).
          st, _, _ = http_req(
              f"{GW_URL}/v2/team/b/blobs/uploads/?mount={full_digest}&from=team/a",
              method="POST",
              headers=oci_only_b,
          )
          assert st == 202, st
          st, _, _ = http_req(
              f"{GW_URL}/v2/team/b/blobs/uploads/?mount={full_digest}&from=team/a",
              method="POST",
              headers=oci_all,
          )
          assert st == 201, st
          st, _, _ = http_req(
              f"{GW_URL}/v2/team/b/blobs/{full_digest}", method="HEAD", headers=oci_all
          )
          assert st == 200, st

          # Manifests + tags/list pagination (RFC 5988 Link) + referrers?artifactType= filtering.
          base_manifest = json.dumps(
              {
                  "schemaVersion": 2,
                  "mediaType": "application/vnd.oci.image.manifest.v1+json",
                  "config": {
                      "mediaType": "application/vnd.oci.image.config.v1+json",
                      "digest": full_digest,
                      "size": len(full_blob),
                  },
                  "layers": [],
              }
          ).encode("utf-8")
          subject_digest = "sha256:" + hashlib.sha256(base_manifest).hexdigest()
          for tag in ("v1", "v2", "v3"):
              st, _, _ = http_req(
                  f"{GW_URL}/v2/team/a/manifests/{tag}",
                  method="PUT",
                  headers={**oci_all, "Content-Type": "application/vnd.oci.image.manifest.v1+json"},
                  body=base_manifest,
              )
              assert st == 201, (tag, st)

          st, hdrs, body = http_req(f"{GW_URL}/v2/team/a/tags/list?n=2", headers=oci_all)
          assert st == 200, st
          assert json.loads(body)["tags"] == ["v1", "v2"], body
          link_hdr = {k.lower(): v for k, v in hdrs.items()}.get("link")
          assert link_hdr == '</v2/team/a/tags/list?n=2&last=v2>; rel="next"', hdrs

          st, hdrs, body = http_req(f"{GW_URL}/v2/team/a/tags/list?n=2&last=v2", headers=oci_all)
          assert st == 200, st
          assert json.loads(body)["tags"] == ["v3"], body
          assert "link" not in {k.lower() for k in hdrs}, hdrs

          sbom_m = json.dumps(
              {
                  "schemaVersion": 2,
                  "mediaType": "application/vnd.oci.image.manifest.v1+json",
                  "artifactType": "application/vnd.example.sbom",
                  "config": {
                      "mediaType": "application/vnd.oci.empty.v1+json",
                      "digest": full_digest,
                      "size": len(full_blob),
                  },
                  "layers": [],
                  "subject": {
                      "mediaType": "application/vnd.oci.image.manifest.v1+json",
                      "digest": subject_digest,
                      "size": len(base_manifest),
                  },
              }
          ).encode("utf-8")
          sbom_digest = "sha256:" + hashlib.sha256(sbom_m).hexdigest()
          sig_m = json.dumps(
              {
                  "schemaVersion": 2,
                  "mediaType": "application/vnd.oci.image.manifest.v1+json",
                  "artifactType": "application/vnd.example.sig",
                  "config": {
                      "mediaType": "application/vnd.oci.empty.v1+json",
                      "digest": full_digest,
                      "size": len(full_blob),
                  },
                  "layers": [],
                  "subject": {
                      "mediaType": "application/vnd.oci.image.manifest.v1+json",
                      "digest": subject_digest,
                      "size": len(base_manifest),
                  },
              }
          ).encode("utf-8")
          sig_digest = "sha256:" + hashlib.sha256(sig_m).hexdigest()
          for dig, payload in ((sbom_digest, sbom_m), (sig_digest, sig_m)):
              st, _, _ = http_req(
                  f"{GW_URL}/v2/team/a/manifests/{dig}",
                  method="PUT",
                  headers={**oci_all, "Content-Type": "application/vnd.oci.image.manifest.v1+json"},
                  body=payload,
              )
              assert st == 201, (dig, st)

          st, hdrs, body = http_req(
              f"{GW_URL}/v2/team/a/referrers/{subject_digest}?artifactType=application%2Fvnd.example.sbom",
              headers=oci_all,
          )
          assert st == 200, st
          assert {k.lower(): v for k, v in hdrs.items()}.get("oci-filters-applied") == "artifactType", hdrs
          ref_idx = json.loads(body)
          assert len(ref_idx["manifests"]) == 1, ref_idx
          assert ref_idx["manifests"][0]["digest"] == sbom_digest, ref_idx
          print("STOCK_OCI v1.1 full surface verified!", flush=True)

          # =====================================================================
          # PART 4: GitHub Actions Cache v2 (Twirp + unauth SAS + Range download)
          # =====================================================================
          act_hdrs = {
              "Authorization": "Bearer actions-v2-token",
              "Content-Type": "application/json",
          }
          cache_key = "stock-cargo-cache-v2"
          cache_ver = "a" * 64

          st, _, body = http_req(
              f"{GW_URL}/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry",
              method="POST",
              headers=act_hdrs,
              body=json.dumps({"key": cache_key, "version": cache_ver}).encode("utf-8"),
          )
          assert st == 200, (st, body)
          create_resp = json.loads(body)
          assert create_resp.get("ok") is True, create_resp
          upload_url = create_resp["signed_upload_url"]
          assert upload_url.startswith(f"{GW_URL}/_terrane/actions-upload/"), upload_url

          blk1 = b"GHA-BLOCK-1-" * 512
          blk2 = b"GHA-BLOCK-2-" * 512
          expected_archive = blk1 + blk2

          # Unauthenticated SAS block uploads & XML BlockList assembly.
          st, _, _ = http_req(f"{upload_url}?comp=block&blockid=blk1", method="PUT", body=blk1)
          assert st == 201, st
          st, _, _ = http_req(f"{upload_url}?comp=block&blockid=blk2", method="PUT", body=blk2)
          assert st == 201, st
          blocklist = (
              b'<?xml version="1.0" encoding="utf-8"?>'
              b"<BlockList><Latest>blk1</Latest><Latest>blk2</Latest></BlockList>"
          )
          st, _, _ = http_req(f"{upload_url}?comp=blocklist", method="PUT", body=blocklist)
          assert st == 201, st

          st, _, body = http_req(
              f"{GW_URL}/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload",
              method="POST",
              headers=act_hdrs,
              body=json.dumps(
                  {"key": cache_key, "version": cache_ver, "size_bytes": len(expected_archive)}
              ).encode("utf-8"),
          )
          assert st == 200, (st, body)

          st, _, body = http_req(
              f"{GW_URL}/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL",
              method="POST",
              headers=act_hdrs,
              body=json.dumps(
                  {"key": cache_key, "version": cache_ver, "restore_keys": []}
              ).encode("utf-8"),
          )
          assert st == 200, (st, body)
          dl_url = json.loads(body)["signed_download_url"]
          assert dl_url.startswith(f"{GW_URL}/_terrane/actions-download/"), dl_url

          # Unauthenticated HEAD, Range 206, invalid Range 416, and full GET.
          st, hdrs, _ = http_req(dl_url, method="HEAD")
          assert st == 200, st
          assert {k.lower(): v for k, v in hdrs.items()}.get("accept-ranges") == "bytes", hdrs

          st, hdrs, part = http_req(dl_url, headers={"Range": "bytes=64-191"})
          assert st == 206, st
          assert part == expected_archive[64:192], len(part)

          st, _, _ = http_req(dl_url, headers={"Range": "bytes=999999-1000000"})
          assert st == 416, st

          st, _, full_dl = http_req(dl_url)
          assert st == 200, st
          assert full_dl == expected_archive, (len(full_dl), len(expected_archive))
          print("STOCK_ACTIONS v2 full surface verified!", flush=True)
          print("TERRANE_STOCK_CLIENTS_PASS", flush=True)
      finally:
          terraned_proc.send_signal(signal.SIGTERM)
          try:
              terraned_proc.wait(timeout=10)
          except subprocess.TimeoutExpired:
              terraned_proc.kill()
              terraned_proc.wait()
      PY
    '';
  }
