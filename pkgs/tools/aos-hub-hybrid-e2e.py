"""End-to-end verification of the production hybrid AOS Hub stack.

Executes the compiled lean hybrid Worker (`pkgs.aos-hub-worker-dist`) under
real `workerd`/Miniflare behind a strict RFC 9110 HTTPS reverse proxy talking to
`aos-hub serve --topology hybrid` and an ephemeral `pkgs.postgresql` instance.

Scenarios:
  a. Fail-closed startup fence (`direct` mode without profile/acceptance files)
  b. 28-way concurrent immutable upload burst + RFC 9110 `Content-Length: 0`
  c. Instance-owned namespaced OCI push from a read-only (`0444`) hardlinked
     (`nlink == 2`) OCI layout, plus Distribution v1.1 sequence & catalog pull
  d. Canonical `release-2026.12.0-rc.1` publication, `AdvanceReleaseChannel`,
     and `> 8 MiB` streamed Connect RPC response (`SealRegistryPublicationManifest`)
  e. Declarative direct-upload profile handshake with distinct probe/public URLs
  f. Public HTML browse cache (including empty registry `/-/abilities`) and raw
     uncompressed `\\0asm` asset integrity
  g. Full `direct_required` release lifecycle via real `aos` CLI: detached HEAD
     distinct from SemVer tag, staged + inline uploads (`<= 64 KiB` inline and
     `> 64 KiB` staged), post-commit index convergence, CDN read-back, channel
     advance, OCI tag promotion, `aos image list` / `ResolveImage`, and full
     public browse + cache-hit verification
  h. Failure-recovery & resume: stale/expired local checkpoint journal entries,
     aborted unverified session rotation, reconstructed sealed manifest session
     resume, and idempotent `CommitRegistryPublication` replay after a failed
     index job
"""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

DEPLOYMENT_ID = "hybrid-e2e-v1"
ROOT_EMAIL = "operator@example.test"
ROOT_PASSWORD = "hybrid-e2e-root-password"
R2_ACCOUNT_ID = "0123456789abcdef0123456789abcdef"
R2_BUCKET = "hybrid-e2e-surfaces"
R2_NAMESPACE = "hybrid-e2e-ns"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_secret(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


def wait_port(proc: subprocess.Popen, port: int, label: str):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{label} exited during startup")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"{label} did not bind port {port}")


def stop_proc(proc: subprocess.Popen | None):
    if proc is None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def make_tls(work: Path, openssl: str):
    """Generates a strict X.509 CA + localhost leaf certificate (OpenSSL 4 / Python 3.14)."""
    (work / "tls.ext").write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="utf-8",
    )
    for cmd in (
        ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
         "-subj", "/CN=Hybrid E2E CA", "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign",
         "-addext", "subjectKeyIdentifier=hash", "-addext", "authorityKeyIdentifier=keyid:always",
         "-keyout", "ca.key", "-out", "ca.crt"],
        ["req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
         "-keyout", "tls.key", "-out", "tls.csr"],
        ["x509", "-req", "-in", "tls.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
         "-CAcreateserial", "-days", "2", "-extfile", "tls.ext", "-out", "tls.crt"],
    ):
        subprocess.run([openssl, *cmd], cwd=work, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    (work / "ca.key").chmod(0o600)
    (work / "tls.key").chmod(0o600)
    (work / "ca.crt").chmod(0o644)
    (work / "tls.crt").chmod(0o644)


def ed25519_pair(openssl: str, work: Path, name: str) -> tuple[str, str]:
    """Returns (seed_b64, pubkey_b64) using AOS OpenSSL."""
    pem = work / f"{name}.pem"
    subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(pem)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    priv = subprocess.check_output([openssl, "pkey", "-in", str(pem), "-outform", "DER"], stderr=subprocess.PIPE)
    pub = subprocess.check_output([openssl, "pkey", "-in", str(pem), "-pubout", "-outform", "DER"], stderr=subprocess.PIPE)
    pem.unlink()
    return base64.b64encode(priv[-32:]).decode(), base64.b64encode(pub[-32:]).decode()


class _HTTPSServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128


class StrictProxy:
    """HTTPS reverse proxy enforcing RFC 9110 Content-Length on empty writes and streaming responses."""

    def __init__(self, listen: int, upstream: int, cert: Path, key: Path,
                 *, upstream_ca: Path | None = None, strict_rfc9110: bool = True):
        self.upstream = upstream
        self.upstream_ca = upstream_ca
        self.strict = strict_rfc9110
        self.lock = threading.Lock()
        self.rejected_411 = 0
        self.empty_cl0 = 0
        self.recent_errors: list[str] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, fmt, *a): return

            def _read_body(self, cl, te):
                if te and "chunked" in te.lower():
                    out = []
                    while True:
                        n = int(self.rfile.readline().strip().split(b";", 1)[0], 16)
                        if n == 0:
                            self.rfile.readline()
                            return b"".join(out)
                        out.append(self.rfile.read(n))
                        self.rfile.readline()
                if cl is not None:
                    n = int(cl.strip())
                    return self.rfile.read(n) if n > 0 else b""
                return None

            def handle_any(self):
                cl, te = self.headers.get("Content-Length"), self.headers.get("Transfer-Encoding")
                if outer.strict and self.command in ("POST", "PUT", "PATCH"):
                    if cl is None and te is None:
                        with outer.lock: outer.rejected_411 += 1
                        self.send_response(411)
                        self.send_header("Content-Length", "0")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.close_connection = True
                        return
                    if cl is not None and cl.strip() == "0":
                        with outer.lock: outer.empty_cl0 += 1

                body = self._read_body(cl, te)
                if outer.upstream_ca is not None:
                    ctx = ssl.create_default_context(cafile=str(outer.upstream_ca))
                    conn = http.client.HTTPSConnection("127.0.0.1", outer.upstream, context=ctx, timeout=120)
                else:
                    conn = http.client.HTTPConnection("127.0.0.1", outer.upstream, timeout=120)
                try:
                    hop = {"connection", "transfer-encoding", "keep-alive", "proxy-connection", "content-length"}
                    fwd = {k: v for k, v in self.headers.items() if k.lower() not in hop}
                    if body is not None:
                        fwd["Content-Length"] = str(len(body))
                    conn.request(self.command, self.path, body=body, headers=fwd)
                    resp = conn.getresponse()
                    self.send_response(resp.status, resp.reason)
                    rcl = resp.getheader("Content-Length")
                    for k, v in resp.getheaders():
                        if k.lower() not in ("connection", "transfer-encoding", "keep-alive"):
                            self.send_header(k, v)
                    chunked = self.command != "HEAD" and rcl is None and resp.status not in (204, 304)
                    if chunked:
                        self.send_header("Transfer-Encoding", "chunked")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    captured = bytearray()
                    if self.command != "HEAD":
                        while chunk := resp.read(65536):
                            if (resp.status >= 400 or "/direct-upload/" in self.path) and len(captured) < 2048:
                                captured.extend(chunk[: 2048 - len(captured)])
                            self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n" if chunked else chunk)
                        if chunked:
                            self.wfile.write(b"0\r\n\r\n")
                    text_err = captured.decode("utf-8", "replace")
                    if resp.status >= 400 or ('"errors":[{' in text_err):
                        with outer.lock:
                            outer.recent_errors.append(
                                f"{self.command} {self.path} -> {resp.status}: {text_err}"
                            )
                            del outer.recent_errors[:-10]
                except (ConnectionError, OSError):
                    try:
                        self.send_response(502)
                        self.send_header("Content-Length", "0")
                        self.send_header("Connection", "close")
                        self.end_headers()
                    except OSError:
                        pass
                finally:
                    self.close_connection = True
                    conn.close()

            do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

        self.server = _HTTPSServer(("127.0.0.1", listen), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self): self.thread.start()
    def stop(self): self.server.shutdown(); self.server.server_close()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl): return None


class HybridEnv:
    """Owns ephemeral PostgreSQL, proxies, Native `aos-hub`, and Miniflare `workerd`."""

    def __init__(self, args):
        self.args = args
        self.work = Path(tempfile.mkdtemp(prefix="aos-hub-hybrid-e2e-"))
        self.work.chmod(0o700)
        self.secrets = self.work / "secrets"
        self.secrets.mkdir(mode=0o700)
        self.pg_root = Path(tempfile.mkdtemp(prefix="aos-hub-hybrid-pg-"))
        self.pg_root.chmod(0o755)

        (
            self.pg_port,
            self.native_port,
            self.origin_port,
            self.worker_port,
            self.probe_port,
            self.s3_port,
        ) = (free_port() for _ in range(6))
        self.public_url = f"https://localhost:{self.worker_port}"
        self.probe_url = f"https://localhost:{self.probe_port}"
        self.origin_url = f"https://localhost:{self.origin_port}"
        self.s3_url = f"https://localhost:{self.s3_port}"
        self.db_url = f"postgresql://postgres@127.0.0.1:{self.pg_port}/hubtest"

        make_tls(self.work, args.openssl)
        self.ca_crt, self.tls_crt, self.tls_key = self.work / "ca.crt", self.work / "tls.crt", self.work / "tls.key"

        self.ingress_key = secrets.token_hex(32)
        self.storage_key = secrets.token_hex(32)
        self.guard_key = secrets.token_hex(32)
        self.journal_key = secrets.token_hex(32)
        self.r2_access_key = "AKIAHYBRIDE2EWORKERONLY01"
        self.r2_secret_key = secrets.token_hex(32)

        pub_seed, pub_pub = ed25519_pair(args.openssl, self.work, "pub")
        chan_seed, _ = ed25519_pair(args.openssl, self.work, "chan")
        _, probe_pub_std = ed25519_pair(args.openssl, self.work, "probe")
        self.probe_pubkey = base64.urlsafe_b64encode(base64.b64decode(probe_pub_std)).rstrip(b"=").decode()

        route_keys = {"activeVersion": 1, "keys": [{"version": 1, "keyBase64": base64.b64encode(secrets.token_bytes(32)).decode()}]}
        profile = {
            "deployment_id": DEPLOYMENT_ID, "bucket_namespace": R2_NAMESPACE,
            "account_id": R2_ACCOUNT_ID, "bucket_name": R2_BUCKET,
            "credential_id": "r2-direct-e2e-1", "credential_generation": 1,
            "secret_version_ref": "r2-direct-e2e-v1", "checksum_algorithm": "sha256",
            "private_policy_id": "deployment-r2-private-stage", "clock_uncertainty_seconds": 2,
        }
        profile_local_s3 = {**profile, "s3_endpoint_origin": self.s3_url}
        direct_policy = {
            "version": 1,
            "privateEndpoints": [{
                "origin": self.s3_url,
                "privateCidrs": ["127.0.0.1/32", "::1/128"],
            }],
            "rootCertificateFiles": [str(self.ca_crt)],
        }
        self.files = {
            k: write_secret(self.secrets / name, val + "\n")
            for k, name, val in (
                ("db", "db.url", self.db_url),
                ("jwt", "jwt.key", secrets.token_hex(32)),
                ("seal", "seal.key", secrets.token_hex(32)),
                ("ingress", "ingress.key", self.ingress_key),
                ("storage", "storage.key", self.storage_key),
                ("guard", "guard.key", self.guard_key),
                ("route_keys", "route-keys.json", json.dumps(route_keys)),
                ("pub_key", "pub.key", pub_seed),
                ("chan_key", "chan.key", chan_seed),
                ("pub_keys", "pub-keys.json", json.dumps({"pub-v1": pub_pub})),
                ("qual_keys", "qual-keys.json", "{}"),
                ("profile", "direct-profile.json", json.dumps(profile, indent=2)),
                ("profile_local_s3", "direct-profile-local-s3.json", json.dumps(profile_local_s3, indent=2)),
                ("direct_policy", "direct-provider-policy.json", json.dumps(direct_policy, indent=2)),
            )
        }

        self.pg_proc = self.native_proc = self.worker_proc = None
        self.origin_proxy = StrictProxy(self.origin_port, self.native_port, self.tls_crt, self.tls_key, strict_rfc9110=True)
        self.probe_proxy = StrictProxy(self.probe_port, self.worker_port, self.tls_crt, self.tls_key,
                                       upstream_ca=self.ca_crt, strict_rfc9110=False)
        ctx = ssl.create_default_context(cafile=str(self.ca_crt))
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect(), urllib.request.HTTPSHandler(context=ctx),
        )
        self.base_env = {
            k: v for k, v in os.environ.items()
            if not k.startswith("HUB_") and k.lower() not in ("http_proxy", "https_proxy", "all_proxy")
        }
        home_dir = self.work / "home"
        home_dir.mkdir(mode=0o700)
        self.base_env.update(
            HOME=str(home_dir),
            XDG_CONFIG_HOME=str(home_dir / ".config"),
            XDG_CACHE_HOME=str(home_dir / ".cache"),
            SSL_CERT_FILE=str(self.ca_crt),
            NODE_EXTRA_CA_CERTS=str(self.ca_crt),
            NO_PROXY="*",
        )
        self.token = self.cookie = None
        self.checks = []

    def ok(self, cond: bool, msg: str):
        if not cond:
            raise AssertionError(f"FAIL: {msg}")
        self.checks.append(msg)
        print(f"  [PASS] {msg}", flush=True)

    def start_postgres(self):
        pg = Path(self.args.postgresql) / "bin"
        data, sock = self.pg_root / "data", self.pg_root / "sock"
        data.mkdir(mode=0o700); sock.mkdir(mode=0o755)
        kw = {}
        if os.geteuid() == 0:
            nb = pwd.getpwnam("nobody")
            os.chown(data, nb.pw_uid, nb.pw_gid); os.chown(sock, nb.pw_uid, nb.pw_gid)
            kw = {"user": "nobody", "group": "nobody"}
        log = (self.work / "postgres.log").open("ab")
        subprocess.run([str(pg / "initdb"), "--no-locale", "--encoding=UTF8", "--auth=trust",
                        "--username=postgres", "--pgdata", str(data)], stdout=log, stderr=log, check=True, **kw)
        self.pg_proc = subprocess.Popen([str(pg / "postgres"), "-D", str(data), "-h", "127.0.0.1",
                                         "-k", str(sock), "-p", str(self.pg_port)], stdout=log, stderr=log, **kw)
        for _ in range(100):
            if subprocess.run([str(pg / "pg_isready"), "-h", "127.0.0.1", "-p", str(self.pg_port), "-U", "postgres"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                break
            time.sleep(0.1)
        else:
            raise TimeoutError("PostgreSQL did not become ready")
        subprocess.run([str(pg / "createdb"), "-h", "127.0.0.1", "-p", str(self.pg_port), "-U", "postgres", "hubtest"],
                       check=True, stdout=log, stderr=log)
        subprocess.run([self.args.aos_hub, "init", "--root-email", ROOT_EMAIL, "--root-password-stdin"],
                       input=(ROOT_PASSWORD + "\n").encode(), check=True, stdout=log, stderr=log,
                       env=dict(self.base_env, HUB_TOPOLOGY="hybrid", HUB_DATABASE_URL_FILE=str(self.files["db"])))

    def psql(self, sql: str) -> str:
        pg = Path(self.args.postgresql) / "bin" / "psql"
        res = subprocess.run(
            [str(pg), "-h", "127.0.0.1", "-p", str(self.pg_port), "-U", "postgres",
             "-d", "hubtest", "-v", "ON_ERROR_STOP=1", "-At", "-c", sql],
            env=self.base_env, capture_output=True, text=True, check=True, timeout=30,
        )
        return res.stdout.strip()

    def native_env(
        self,
        upload_mode: str,
        *,
        with_direct_profile: bool = False,
        local_s3: bool = False,
    ) -> dict:
        env = dict(self.base_env, **{
            "HUB_TOPOLOGY": "hybrid", "HUB_HYBRID_UPLOAD_MODE": upload_mode,
            "HUB_LISTEN": f"127.0.0.1:{self.native_port}",
            "HUB_DATABASE_URL_FILE": str(self.files["db"]),
            "HUB_DEPLOYMENT_ID": DEPLOYMENT_ID,
            "HUB_EXTERNAL_URL": self.public_url,
            "HUB_HYBRID_WORKER_URL": self.probe_url,
            "HUB_HYBRID_ORIGIN_URL": self.origin_url,
            "HUB_JWT_SECRET_FILE": str(self.files["jwt"]),
            "AOS_HUB_SECRET_KEY_FILE": str(self.files["seal"]),
            "HUB_HYBRID_INGRESS_KEY_FILE": str(self.files["ingress"]),
            "HUB_STORAGE_WORK_KEY_FILE": str(self.files["storage"]),
            "HUB_ROUTE_RESERVATION_KEYS_FILE": str(self.files["route_keys"]),
            "HUB_RELEASE_RECEIPT_KEY_ID": "pub-v1", "HUB_RELEASE_RECEIPT_KEY_FILE": str(self.files["pub_key"]),
            "HUB_CHANNEL_RECEIPT_KEY_ID": "chan-v1", "HUB_CHANNEL_RECEIPT_KEY_FILE": str(self.files["chan_key"]),
            "HUB_RELEASE_PUBLICATION_KEYS_FILE": str(self.files["pub_keys"]),
            "HUB_QUALIFICATION_KEYS_FILE": str(self.files["qual_keys"]),
            "HUB_OCI_PULL_ENABLED": "true", "HUB_OCI_PUSH_ENABLED": "true",
            "HUB_OCI_VERIFIED_PUBLICATION_ENABLED": "true",
            "HUB_OCI_ADMINISTRATION_ENABLED": "true", "HUB_OCI_GC_ENABLED": "true",
            "HUB_REINDEX_INTERVAL": "0",
        })
        if with_direct_profile:
            profile_key = "profile_local_s3" if local_s3 else "profile"
            env["HUB_DIRECT_UPLOAD_PROFILE_FILE"] = str(self.files[profile_key])
            env["HUB_DIRECT_UPLOAD_GUARD_KEY_FILE"] = str(self.files["guard"])
        return env

    def start_worker(self, *, direct: bool = False, local_s3: bool = False):
        dist = Path(self.args.worker_dist)
        bindings = {
            "HUB_TOPOLOGY": "hybrid", "HUB_DEPLOYMENT_ID": DEPLOYMENT_ID,
            "HUB_EXTERNAL_URL": self.public_url, "HUB_HYBRID_ORIGIN_URL": self.origin_url,
            "HUB_HYBRID_INGRESS_KEY": self.ingress_key, "HUB_STORAGE_WORK_KEY": self.storage_key,
        }
        if direct:
            bindings.update({
                "HUB_DIRECT_UPLOAD_MANAGED_R2": "true",
                "HUB_DIRECT_UPLOAD_PUBLIC_ORIGIN": self.public_url,
                "HUB_DIRECT_UPLOAD_R2_BUCKET_NAMESPACE": R2_NAMESPACE,
                "HUB_DIRECT_UPLOAD_R2_ACCOUNT_ID": R2_ACCOUNT_ID,
                "HUB_DIRECT_UPLOAD_R2_BUCKET_NAME": R2_BUCKET,
                "HUB_DIRECT_UPLOAD_R2_CREDENTIAL_ID": "r2-direct-e2e-1",
                "HUB_DIRECT_UPLOAD_R2_CREDENTIAL_GENERATION": "1",
                "HUB_DIRECT_UPLOAD_R2_SECRET_VERSION_REF": "r2-direct-e2e-v1",
                "HUB_DIRECT_UPLOAD_R2_CHECKSUM": "sha256",
                "HUB_DIRECT_UPLOAD_R2_PRIVATE_POLICY_ID": "deployment-r2-private-stage",
                "HUB_DIRECT_UPLOAD_CLOCK_UNCERTAINTY_SECONDS": "2",
                "HUB_DIRECT_UPLOAD_GUARD_KEY": self.guard_key,
                "HUB_DIRECT_UPLOAD_JOURNAL_KEY": self.journal_key,
                "HUB_DIRECT_UPLOAD_R2_ACCESS_KEY_ID": self.r2_access_key,
                "HUB_DIRECT_UPLOAD_R2_SECRET_ACCESS_KEY": self.r2_secret_key,
                "HUB_DIRECT_VERIFY_BULK_NAME": "hybrid-e2e-bulk",
                "HUB_DIRECT_VERIFY_METADATA_NAME": "hybrid-e2e-meta",
                "HUB_DIRECT_VERIFY_MAX_PARALLEL_OBJECTS": "4",
            })
            if local_s3:
                bindings["HUB_DIRECT_UPLOAD_R2_S3_ENDPOINT"] = self.s3_url
        worker_cfg = {
            "name": "aos-hub-hybrid-e2e", "scriptPath": str(dist / "shim.mjs"),
            "assets": {"directory": str(dist / "assets"),
                       "routerConfig": {"has_user_worker": True},
                       "assetConfig": {"html_handling": "none"}},
            "compatibilityDate": "2024-09-23",
            "compatibilityFlags": ["nodejs_compat", "enable_request_signal"],
            "host": "127.0.0.1", "port": self.worker_port,
            "certificatePath": str(self.tls_crt), "privateKeyPath": str(self.tls_key),
            "resourcePersistencePath": str(self.work / "worker-state"),
            "durableObjectsPersist": True, "kvPersist": True, "r2Persist": True,
            "durableObjects": {
                "HYBRID_OBJECT_GUARD": {"className": "HybridObjectGuard", "useSQLite": True},
                "HYBRID_BINDING_STATE": {"className": "HybridBindingState", "useSQLite": True},
                "HYBRID_DIRECT_UPLOAD": {"className": "HybridDirectUpload", "useSQLite": True},
            },
            "r2Buckets": {"REGISTRY_BUCKET": R2_BUCKET},
            "kvNamespaces": {"SESSIONS": "hybrid-e2e-sessions"},
            "queueProducers": {"HUB_DIRECT_VERIFY_BULK": "hybrid-e2e-bulk",
                               "HUB_DIRECT_VERIFY_METADATA": "hybrid-e2e-meta"},
            "queueConsumers": {"hybrid-e2e-bulk": {"maxBatchSize": 10},
                               "hybrid-e2e-meta": {"maxBatchSize": 10}},
            "bindings": bindings,
        }
        if direct and local_s3:
            worker_cfg["s3Port"] = self.s3_port
            worker_cfg["s3BucketName"] = R2_BUCKET
        cfg = write_secret(self.work / "worker.json", json.dumps(worker_cfg))
        env = dict(self.base_env)
        if self.args.workerd:
            env["MINIFLARE_WORKERD_PATH"] = self.args.workerd
        log = (self.work / "workerd.log").open("ab")
        self.worker_proc = subprocess.Popen(
            [self.args.nodejs, self.args.worker_runner, self.args.miniflare, str(cfg)],
            stdout=log, stderr=subprocess.STDOUT, env=env,
        )
        wait_port(self.worker_proc, self.worker_port, "workerd")
        if direct and local_s3:
            wait_port(self.worker_proc, self.s3_port, "s3-bridge")

    def start_native(
        self,
        upload_mode: str,
        *,
        with_direct_profile: bool = False,
        local_s3: bool = False,
    ):
        log = (self.work / "native.log").open("ab")
        self.native_proc = subprocess.Popen(
            [self.args.aos_hub, "serve"], stdout=log, stderr=subprocess.STDOUT,
            env=self.native_env(
                upload_mode,
                with_direct_profile=with_direct_profile,
                local_s3=local_s3,
            ),
        )
        wait_port(self.native_proc, self.native_port, "aos-hub")

    def wait_ready(self):
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if self.native_proc and self.native_proc.poll() is not None:
                raise RuntimeError("aos-hub exited early")
            if self.worker_proc and self.worker_proc.poll() is not None:
                raise RuntimeError("workerd exited early")
            try:
                status, body, _ = self.http("GET", "/.well-known/aos-deployment")
                if status == 200 and body == DEPLOYMENT_ID.encode():
                    return
            except (urllib.error.URLError, TimeoutError, OSError):
                pass
            time.sleep(0.15)
        raise TimeoutError("Hybrid stack did not report deployment identity")

    def http(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None):
        url = path if path.startswith("https://") else self.public_url + path
        req = urllib.request.Request(url, data=body, headers=dict(headers or {}), method=method)
        try:
            with self.opener.open(req, timeout=120) as r:
                return r.status, r.read(), {k.lower(): v for k, v in r.headers.items()}
        except urllib.error.HTTPError as e:
            return e.code, e.read(), {k.lower(): v for k, v in e.headers.items()}

    def rpc(self, service: str, method: str, payload: dict, *, auth: str | None = None, raw: bool = False):
        hdrs = {"Content-Type": "application/json", "Connect-Protocol-Version": "1"}
        tok = self.token if auth is None else auth
        if tok:
            hdrs["Authorization"] = f"Bearer {tok}"
        status, body, rh = self.http("POST", f"/aos.hub.v1.{service}/{method}", json.dumps(payload).encode(), hdrs)
        if raw:
            return status, body, rh
        if status != 200:
            raise RuntimeError(f"RPC {service}/{method} failed ({status}): {body.decode(errors='replace')}")
        return json.loads(body) if body else {}

    def reviewed(self, service: str, action: str, plan_req: dict, key: str):
        plan = self.rpc(service, f"Plan{action}", {**plan_req, "idempotencyKey": f"{key}-plan"})["plan"]
        return self.rpc(service, action, {
            "planId": plan["planId"], "confirmationHash": plan["confirmationHash"],
            "idempotencyKey": f"{key}-apply",
        })

    def cli_hub(self, args: list[str]) -> dict:
        res = subprocess.run(
            [self.args.aos, "--json", "--progress", "off", "--color", "never",
             "hub", *args, "--hub", self.public_url, "--token", self.token],
            env=self.base_env, capture_output=True, text=True, timeout=120,
        )
        if res.returncode != 0:
            raise RuntimeError(f"aos hub {' '.join(args)} failed:\n{res.stdout}\n{res.stderr}")
        return json.loads(res.stdout)

    def reviewed_cli(self, label: str, action: list[str], plan_args: list[str], extra: list[str] | None = None) -> dict:
        plan = self.cli_hub([*action, "plan", *plan_args, "--idempotency-key", f"{label}-plan"])["data"]["plan"]
        return self.cli_hub([
            *action, "apply", "--plan-id", plan["plan_id"], "--confirm-hash", plan["confirmation_hash"],
            "--yes", "--idempotency-key", f"{label}-apply", *(extra or []),
        ])

    def login(self) -> bytes:
        form = urllib.parse.urlencode({"email": ROOT_EMAIL, "password": ROOT_PASSWORD}).encode()
        st, _, hdrs = self.http("POST", "/login/password", form,
                                {"Content-Type": "application/x-www-form-urlencoded", "Origin": self.public_url})
        assert st in (200, 302, 303), f"login failed: {st}"
        self.cookie = hdrs.get("set-cookie", "").split(";", 1)[0]
        st, shell, _ = self.http("GET", "/-/instance", headers={"Cookie": self.cookie})
        assert st == 200, f"/-/instance failed: {st}"
        csrf = re.search(rb'name="aos-session-csrf" content="([^"]+)"', shell)
        assert csrf, "missing CSRF meta tag"
        st, body, _ = self.http("POST", "/-/auth/session-token", b"", {
            "Cookie": self.cookie, "Origin": self.public_url,
            "x-aos-csrf": csrf[1].decode(), "x-aos-console-route": "/-/instance",
        })
        assert st == 200, f"session-token failed: {st} {body!r}"
        self.token = json.loads(body)["accessToken"]
        return shell

    def dump_logs(self):
        if self.origin_proxy.recent_errors:
            print("=== recent origin_proxy >=400 responses ===", flush=True)
            for line in self.origin_proxy.recent_errors:
                print(line, flush=True)
        for name in ("native.log", "workerd.log", "postgres.log"):
            p = self.work / name
            if p.exists():
                print(f"=== tail {name} ===\n" + "\n".join(p.read_text(errors="replace").splitlines()[-50:]), flush=True)

    def cleanup(self):
        stop_proc(self.native_proc); stop_proc(self.worker_proc)
        self.origin_proxy.stop(); self.probe_proxy.stop()
        stop_proc(self.pg_proc)
        shutil.rmtree(self.work, ignore_errors=True)
        shutil.rmtree(self.pg_root, ignore_errors=True)


def provision_surface(env: HybridEnv, target: str, prefix: str, label: str):
    env.reviewed_cli(f"plc-{label}", ["placement", "add"], [
        target, "primary", "--binding", "instance-default", "--prefix", prefix,
        "--kind", "complete", "--desired-state", "active", "--read", "enabled",
    ])
    plc = env.cli_hub(["placement", "show", target, "primary"])["data"]["placement"]
    env.reviewed_cli(f"scan-{label}", ["placement", "scan"],
                     [target, "primary", "--if-version", plc["resource_version"]], extra=["--wait", "--timeout", "1m"])
    plc = env.cli_hub(["placement", "show", target, "primary"])["data"]["placement"]
    env.reviewed_cli(f"prom-{label}", ["placement", "promote"],
                     [target, "primary", "--if-version", plc["resource_version"]])


def prepare_signed_surface(env: HybridEnv) -> tuple[str, str, list[tuple[str, bytes]]]:
    """Creates a signed root registry surface via `apr create` + `apr origin upload`."""
    home, surface = env.work / "apr-home", env.work / "apr-surface"
    home.mkdir(); surface.mkdir()
    aenv = dict(env.base_env, HOME=str(home), USER="hybrid-e2e",
                XDG_CONFIG_HOME=str(home / ".config"), XDG_DATA_HOME=str(home / ".local/share"),
                PATH=f"{Path(env.args.git).parent}:{env.base_env.get('PATH', '')}")
    for k, v in (("user.name", "Hybrid E2E"), ("user.email", "hybrid-e2e@example.test")):
        subprocess.run([env.args.git, "config", "--global", k, v], env=aenv, check=True)
    gen = subprocess.run([env.args.apr, "keys", "generate", "initial", "--registry", "main"],
                         env=aenv, capture_output=True, text=True, check=True)
    trust = re.search(r"Public key:\s*(\S+)", gen.stdout + gen.stderr)[1]
    key_path = home / ".config/apm/keys/main-initial.key"
    subprocess.run([env.args.apr, "create", "main", "--trust-key", trust,
                    "--trust-key-id", "initial", "--key", str(key_path)],
                   env=aenv, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    subprocess.run([env.args.apr, "origin", "upload", "--registry", "main",
                    "--upload-url", f"file://{surface}"],
                   env=aenv, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    head_ref = (surface / "HEAD").read_text().strip().removeprefix("ref: ")
    base_commit = next(
        line.split("\t", 1)[0] for line in (surface / "info/refs").read_text().splitlines()
        if line.split("\t", 1)[1] == head_ref
    )
    files = [(p.relative_to(surface).as_posix(), p.read_bytes()) for p in sorted(surface.rglob("*")) if p.is_file()]
    return trust, base_commit, files


def scenario_a_startup_fence(env: HybridEnv):
    print("==> Scenario (a): Fail-closed startup fence", flush=True)
    res = subprocess.run([env.args.aos_hub, "serve"], env=env.native_env("direct"),
                         capture_output=True, text=True, timeout=15)
    env.ok(res.returncode != 0 and "HUB_DIRECT_UPLOAD_PROFILE_FILE" in (res.stdout + res.stderr),
           "direct mode without profile/acceptance fails fast at startup")


def scenario_b_concurrent_burst(env: HybridEnv, base_commit: str, surface_files: list[tuple[str, bytes]]) -> str:
    print("==> Scenario (b): Concurrent immutable upload burst + RFC 9110 Content-Length: 0", flush=True)
    env.origin_proxy.empty_cl0 = env.origin_proxy.rejected_411 = 0
    objects, payloads = [], {}
    for i in range(28):
        raw = f"hybrid-burst-{i:02d}-".encode() + secrets.token_bytes(65536)
        d = sha256_hex(raw)
        path = f"nar/burst{i:02d}-sha256-{d}.nar.zst"
        objects.append({"path": path, "sha256": d, "byteSize": len(raw), "kind": "immutable", "mediaType": "application/zstd"})
        payloads[path] = raw
    for path, raw in surface_files:
        media = "text/plain" if path == "info/refs" else (
            "text/plain; charset=utf-8" if path == "HEAD" or path.startswith("info/") else "application/octet-stream"
        )
        objects.append({"path": path, "sha256": sha256_hex(raw), "byteSize": len(raw), "kind": "mutable_pointer", "mediaType": media})
        payloads[path] = raw

    pub = env.rpc("PublishService", "BeginRegistryPublication", {
        "registry": "andyl/main", "generation": "burst-gen-1",
        "refsDigest": sha256_hex(payloads["info/refs"]), "defaultCommit": base_commit, "objects": objects,
    })
    put_one = lambda o: (o["path"], *env.http("PUT", o["uploadUrl"], payloads[o["path"]],
                                              {"Authorization": f"Bearer {env.token}", "Content-Type": o["mediaType"]})[:2])

    imm = [o for o in pub["objects"] if o["kind"] == "immutable"]
    with ThreadPoolExecutor(max_workers=28) as pool:
        bad = [(p, s) for p, s, _ in pool.map(put_one, imm) if s not in (200, 201)]
    env.ok(not bad, f"all {len(imm)} concurrent immutable uploads succeeded ({len(bad)} failed)")

    # Upload mutable pointers sequentially so optimistic watermark CAS never contends.
    mut = sorted((o for o in pub["objects"] if o["kind"] == "mutable_pointer"),
                 key=lambda o: (o["path"] in ("info/refs", "HEAD"), o["path"]))
    bad_mut = [(p, s) for p, s, _ in (put_one(o) for o in mut) if s not in (200, 201)]
    env.ok(not bad_mut, f"all {len(mut)} signed registry surface pointers uploaded")

    committed = env.rpc("PublishService", "CommitRegistryPublication", {"publicationId": pub["publicationId"]})
    env.ok(committed.get("state") == "ready", "burst publication committed ready")
    wlog = (env.work / "workerd.log").read_text(errors="replace")
    env.ok("IoContext" not in wlog and "Uncaught" not in wlog and "error code: 1101" not in wlog.lower(),
           "zero workerd IoContext / 1101 crashes during 28-way concurrent burst")
    env.ok(env.origin_proxy.rejected_411 == 0 and env.origin_proxy.empty_cl0 >= 28,
           f"strict RFC 9110 proxy saw {env.origin_proxy.empty_cl0} empty writes with Content-Length: 0 and 0 x 411")
    return pub["publicationId"]


def scenario_c_namespaced_oci(env: HybridEnv):
    print("==> Scenario (c): Instance-owned namespaced OCI push from read-only hardlinked layout", flush=True)
    scope = env.cli_hub(["org", "show", "andyl"])["data"]["organization"]["stable_id"]
    env.reviewed_cli("oci-sa", ["org", "service-account", "create"], ["andyl", "oci-ctrl"])
    env.reviewed_cli("oci-role", ["org", "member", "set-role"], [
        "--principal-kind", "service_account", "--principal", "andyl/oci-ctrl",
        "--scope", scope, "--role", "owner", "--if-version", "absent",
    ])
    secret = env.reviewed_cli("oci-tok", ["access-token", "issue"], [
        scope, "--owner", "service_account:andyl/oci-ctrl",
        "--permission", "endpoint.read", "--permission", "endpoint.manage",
        "--permission", "read", "--permission", "publish",
        "--ttl-secs", "3600", "--comment", "hybrid-e2e-controller",
    ])["data"]["result"]["secret"]
    st, grant, _ = env.http(
        "POST", "/oauth2/token",
        urllib.parse.urlencode({"grant_type": "urn:aos:params:oauth:grant-type:provisioning-token"}).encode(),
        {"Content-Type": "application/x-www-form-urlencoded", "Authorization": f"Bearer {secret}"},
    )
    env.ok(st == 200, "controller OAuth token minted")
    ctrl_tok = json.loads(grant)["access_token"]

    env.reviewed_cli("oci-dom", ["domain", "add"], ["localhost", "--org", "andyl"])
    env.reviewed_cli("oci-ep", ["endpoint", "add"], [
        env.public_url, "--stable-id", "hybrid-e2e-endpoint", "--org", "andyl",
        "--network-policy", "instance:public@1", "--ingress", "layer7",
        "--listener-provider", "layer7", "--listener-resource-id", "aos-hub-worker",
        "--tls-provider", "external", "--certificate-ref", "credential:hybrid-e2e-tls",
        "--probe-provider", "native-file", "--probe-signer-secret-ref", "e2e-probe-v1",
        f"--probe-public-key={env.probe_pubkey}",
    ])
    ep = env.cli_hub(["endpoint", "show", "hybrid-e2e-endpoint"])["data"]["endpoint"]
    gen = int(ep["desired_generation"])
    env.rpc("DeliveryControllerService", "ReportEndpoint", {
        "stableId": "hybrid-e2e-endpoint", "expectedObservationVersion": ep["resource_version"],
        "controllerLeaseId": "hybrid-e2e-lease", "controllerGeneration": 1,
        "observation": {"observedGeneration": gen, "boundaryRevision": ep["desired"]["boundary_revision"],
                        "state": "healthy", "listenerObserved": True, "tlsObserved": True},
    }, auth=ctrl_tok)
    env.reviewed("InstanceService", "CreateInstanceOciRoute", {
        "stableId": "instance-oci:hybrid-e2e",
        "spec": {"endpointId": "hybrid-e2e-endpoint", "endpointGeneration": gen,
                 "accessPolicy": {"public": True}, "defaultRegistry": "", "enabled": True},
        "expectedResourceVersion": "", "updateMask": [], "bindExistingReservation": False,
    }, "inst-oci-route")
    env.reviewed("ContainerService", "SetContainerNamespace", {
        "registry": "andyl/main", "enabled": True, "expectedResourceVersion": "",
    }, "inst-oci-ns")

    layout, links = env.work / "oci-layout", env.work / "oci-hardlinks"
    (layout / "blobs/sha256").mkdir(parents=True); links.mkdir()
    layer = b"hybrid-e2e-oci-layer-payload\n" * 64
    layer_h = sha256_hex(layer)
    cfg = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Cmd": ["/bin/sh"]},
                      "rootfs": {"type": "layers", "diff_ids": [f"sha256:{layer_h}"]}}, separators=(",", ":")).encode()
    cfg_h = sha256_hex(cfg)
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": f"sha256:{cfg_h}", "size": len(cfg)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": f"sha256:{layer_h}", "size": len(layer)}],
    }, separators=(",", ":")).encode()
    manifest_h = sha256_hex(manifest)
    index = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
                       "digest": f"sha256:{manifest_h}", "size": len(manifest),
                       "platform": {"architecture": "amd64", "os": "linux"}}],
    }, separators=(",", ":")).encode()
    for dst, data in (
        (layout / "blobs/sha256" / layer_h, layer), (layout / "blobs/sha256" / cfg_h, cfg),
        (layout / "blobs/sha256" / manifest_h, manifest),
        (layout / "oci-layout", b'{"imageLayoutVersion":"1.0.0"}\n'), (layout / "index.json", index),
    ):
        dst.write_bytes(data); os.link(dst, links / dst.name); dst.chmod(0o444)
        st_info = os.stat(dst)
        assert (st_info.st_mode & 0o777) == 0o444 and st_info.st_nlink == 2

    authority = f"localhost:{env.worker_port}"
    push = subprocess.run([
        env.args.aos, "--json", "--progress", "off", "--color", "never",
        "container", "push", str(layout), f"{authority}/andyl/main/app:v1",
        "--hub", env.public_url, "--token", ctrl_tok,
    ], env=env.base_env, capture_output=True, text=True, timeout=180)
    detail = "" if push.returncode == 0 else f": {(push.stdout + push.stderr)[:300]}"
    env.ok(push.returncode == 0, f"aos container push accepted 0444 hardlinked (nlink=2) layout{detail}")
    pushed = json.loads(push.stdout)
    index_digest = pushed["index_digest"]
    env.ok(pushed.get("manifest_digest") == f"sha256:{manifest_h}", "pushed manifest digest matches hardlinked layout")

    st, tok_body, _ = env.http(
        "GET", "/v2/token?" + urllib.parse.urlencode([
            ("service", authority),
            ("scope", "repository:andyl/main/app:pull,push"),
            ("scope", "repository:andyl/main/mounted:pull,push"),
        ]), headers={"Authorization": f"Bearer {ctrl_tok}"},
    )
    env.ok(st == 200, "OCI bearer token exchanged")
    oci_auth = {"Authorization": f"Bearer {json.loads(tok_body)['token']}"}

    st, _, hdrs = env.http("POST", "/v2/andyl/main/app/blobs/uploads/", b"", oci_auth)
    loc = hdrs.get("location", "")
    env.ok(st == 202 and "/v2/andyl/main/app/blobs/uploads/" in loc, f"POST blobs/uploads/ returned namespaced Location")
    extra = b"chunk-one-chunk-two-"
    st, _, hdrs = env.http("PATCH", loc, extra[:10],
                           {**oci_auth, "Content-Type": "application/octet-stream", "Content-Range": "0-9"})
    loc2 = hdrs.get("location", loc)
    env.ok(st == 202, "OCI PATCH chunk succeeded")
    sep = "&" if "?" in loc2 else "?"
    st, _, _ = env.http("PUT", f"{loc2}{sep}digest={urllib.parse.quote(f'sha256:{sha256_hex(extra)}')}",
                        extra[10:], {**oci_auth, "Content-Type": "application/octet-stream"})
    env.ok(st == 201, "OCI PUT finalized chunked upload")

    for digest in (f"sha256:{cfg_h}", f"sha256:{layer_h}"):
        q = urllib.parse.urlencode({"mount": digest, "from": "andyl/main/app"})
        st, _, _ = env.http("POST", f"/v2/andyl/main/mounted/blobs/uploads/?{q}", b"", oci_auth)
        env.ok(st == 201, f"cross-repo from= mount succeeded ({digest[:19]})")
    st, _, _ = env.http("PUT", "/v2/andyl/main/mounted/manifests/v1", manifest,
                        {**oci_auth, "Content-Type": "application/vnd.oci.image.manifest.v1+json"})
    env.ok(st == 201, "PUT namespaced mounted manifest succeeded")

    repos = {r["repository"] for r in env.rpc("ContainerService", "ListContainerRepositories",
                                              {"registry": "andyl/main", "pageSize": 20}).get("repositories", [])}
    env.ok({"app", "mounted"}.issubset(repos), f"OCI catalog indexed repositories {sorted(repos)}")
    res = env.rpc("ContainerService", "ResolveContainerTag", {
        "registry": "andyl/main", "repository": "app", "tag": "v1",
        "operatingSystem": "linux", "architecture": "amd64",
    })
    env.ok(res.get("tag", {}).get("digest") == index_digest
           and res.get("selectedPlatform", {}).get("manifestDigest") == f"sha256:{manifest_h}",
           "ResolveContainerTag matches pushed index & platform manifest digests")

    st, body, hdrs = env.http("GET", "/v2/andyl/main/app/manifests/v1")
    env.ok(st == 200 and hdrs.get("docker-content-digest") == index_digest and body == index,
           "GET namespaced index manifest returns 200 with exact digest and bytes")
    st, body, hdrs = env.http("GET", "/v2/andyl/main/mounted/manifests/v1")
    env.ok(st == 200 and hdrs.get("docker-content-digest") == f"sha256:{manifest_h}" and body == manifest,
           "GET namespaced mounted manifest returns 200 with exact digest and bytes")
    st, body, _ = env.http("GET", f"/v2/andyl/main/app/blobs/sha256:{layer_h}")
    env.ok(st == 200 and body == layer, "GET namespaced blob streams exact bytes from Worker R2")
    return {
        "ctrl_tok": ctrl_tok,
        "authority": authority,
        "index": index,
        "index_digest": index_digest,
        "manifest": manifest,
        "manifest_h": manifest_h,
    }


def scenario_d_release_and_large_rpc(env: HybridEnv, base_pub_id: str, base_commit: str, refs_digest: str):
    print("==> Scenario (d): Canonical release-<ver> + AdvanceReleaseChannel + >8 MiB Connect RPC", flush=True)
    idx = json.dumps({"schema": 1, "release": "release-2026.12.0-rc.1"}).encode()
    pub2 = env.rpc("PublishService", "BeginRegistryPublication", {
        "registry": "andyl/main", "generation": "release-gen-2",
        "refsDigest": refs_digest, "defaultCommit": base_commit, "parentPublicationId": base_pub_id,
        "objects": [{"path": "web/index.json", "sha256": sha256_hex(idx), "byteSize": len(idx),
                     "kind": "mutable_pointer", "mediaType": "application/json"}],
    })
    o = pub2["objects"][0]
    st, _, _ = env.http("PUT", o["uploadUrl"], idx, {"Authorization": f"Bearer {env.token}", "Content-Type": o["mediaType"]})
    env.ok(st in (200, 201), "staging release publication object uploaded")
    env.rpc("PublishService", "CommitRegistryPublication", {"publicationId": pub2["publicationId"]})

    bundle_d = f"sha256:{sha256_hex(b'hybrid-e2e-bundle-rc1')}"
    manifest_d = f"sha256:{sha256_hex(b'hybrid-e2e-manifest-rc1')}"
    env.rpc("PublishService", "BeginReleasePublication", {
        "registry": "andyl/main", "bundleDigest": bundle_d, "releaseId": "release-2026.12.0-rc.1",
        "manifestDigest": manifest_d, "registryBaseCommit": base_commit,
        "stagingDeploymentId": DEPLOYMENT_ID, "productionDeploymentId": "prod-deployment-e2e",
        "backingPublicationId": base_pub_id,
    })
    staging = env.rpc("PublishService", "CommitReleasePublication", {
        "registry": "andyl/main", "bundleDigest": bundle_d, "environment": "staging",
        "publicationId": pub2["publicationId"], "expectedDeploymentId": DEPLOYMENT_ID,
        "stagingReceiptDigest": "", "destination": "staging/edge",
    })
    env.ok(json.loads(staging["signedReceiptJson"])["payload"]["release_id"] == "release-2026.12.0-rc.1",
           "CommitReleasePublication signed canonical release-2026.12.0-rc.1 receipt")

    adv_req = {
        "registry": "andyl/main", "channel": "edge", "priorGeneration": 0,
        "firstPartition": 0, "lastPartition": 255, "manifestDigest": manifest_d,
        "publicationReceiptDigest": staging["receiptDigest"], "destination": "staging/edge", "ring": 1,
    }
    adv = env.rpc("PublishService", "AdvanceReleaseChannel", adv_req)
    payload = json.loads(adv["signedReceiptJson"])["payload"]
    env.ok(payload["channel"] == "edge" and payload["ring"] == 1,
           "AdvanceReleaseChannel accepted canonical release-2026.12.0-rc.1")
    env.ok(env.rpc("PublishService", "AdvanceReleaseChannel", adv_req) == adv,
           "AdvanceReleaseChannel retry is idempotent")

    # Stream >8 MiB Connect RPC response via SealRegistryPublicationManifest (13,000 objects -> ~8.14 MiB).
    env.reviewed_cli("reg-stream", ["registry", "create"], ["--org", "andyl", "--name", "stream", "--visibility", "public"])
    provision_surface(env, "registry:andyl/stream", "registries/stream", "stream")
    pad, dummy_sha, count = "p" * 340, sha256_hex(b"{}\n"), 13000
    items = [{"path": f"web/packages/{pad}-{i:05d}.json", "sha256": dummy_sha, "byteSize": 3,
              "kind": "mutable_pointer", "mediaType": "application/json"} for i in range(count)]
    inv_digest = lambda objs, sort: sha256_hex(json.dumps(
        sorted([[x["path"], x["sha256"], x["byteSize"], x["kind"], x["mediaType"]] for x in objs]) if sort
        else [[x["path"], x["sha256"], x["byteSize"], x["kind"], x["mediaType"]] for x in objs],
        separators=(",", ":"),
    ).encode())
    sess = env.rpc("PublishService", "BeginRegistryPublicationManifest", {
        "registry": "andyl/stream", "generation": "stream-over-8mib",
        "refsDigest": sha256_hex(b"stream-refs"), "manifestDigest": inv_digest(items, True), "objectCount": count,
    })
    for off in range(0, count, 256):
        chunk = items[off:off + 256]
        env.rpc("PublishService", "AppendRegistryPublicationManifest", {
            "publicationId": sess["publicationId"], "leaseToken": sess["leaseToken"],
            "chunkIndex": off // 256, "chunkDigest": inv_digest(chunk, False), "objects": chunk,
        })
    st, raw_body, _ = env.rpc("PublishService", "SealRegistryPublicationManifest",
                              {"publicationId": sess["publicationId"], "leaseToken": sess["leaseToken"]}, raw=True)
    env.ok(st == 200 and len(raw_body) > 8 * 1024 * 1024,
           f"SealRegistryPublicationManifest streamed {len(raw_body) / (1024 * 1024):.2f} MiB (>8 MiB) through Worker")
    sealed = json.loads(raw_body).get("objects", [])
    env.ok(len(sealed) == count and sealed[0]["path"] == items[0]["path"] and sealed[-1]["path"] == items[-1]["path"],
           f"streamed >8 MiB Connect RPC JSON intact ({len(sealed)} objects)")


def scenario_f_browse_cache_and_wasm(env: HybridEnv, instance_html: bytes):
    print("==> Scenario (f): Public HTML browse cache & WASM asset integrity", flush=True)
    env.reviewed_cli("reg-empty", ["registry", "create"], ["--org", "andyl", "--name", "empty-browse", "--visibility", "public"])
    for route in ("/", "/andyl/empty-browse/-/abilities"):
        st1, body1, _ = env.http("GET", route, headers={"Accept": "text/html"})
        env.ok(st1 == 200 and b"<html" in body1.lower(), f"anonymous GET {route} returned 200 HTML")
        hit = False
        for _ in range(15):
            time.sleep(0.1)
            st2, _, h2 = env.http("GET", route, headers={"Accept": "text/html"})
            if st2 == 200 and h2.get("x-aos-front-cache") == "hit" and h2.get("x-aos-browse-cache") == "hit":
                hit = True
                break
        env.ok(hit, f"second anonymous GET {route} hit hybrid browse cache")

    m = re.search(rb'src="/_assets/hub\.js\?v=([a-f0-9]{8})"', instance_html)
    env.ok(m is not None, "authenticated shell names versioned asset hash")
    ver = m[1].decode()
    wasm_path = f"/_assets/hub-upload-{ver}_bg.wasm"
    st, wasm, hdrs = env.http("GET", wasm_path)
    expected = (Path(env.args.worker_dist) / f"assets/_assets/hub-upload-{ver}_bg.wasm").read_bytes()
    env.ok(st == 200 and wasm[:4] == b"\x00asm" and wasm == expected and "immutable" in hdrs.get("cache-control", ""),
           f"GET {wasm_path} returned raw uncompressed \\0asm ({len(wasm)} bytes, immutable)")


def scenario_e_declarative_direct_upload(env: HybridEnv):
    print("==> Scenario (e): Declarative direct-upload profile handshake (distinct probe vs public origin)", flush=True)
    env.reviewed_cli("direct-cache", ["cache", "create"], ["andyl/direct-e2e", "--name", "Direct E2E", "--visibility", "private"])
    cache_obj = env.cli_hub(["cache", "show", "andyl/direct-e2e"])["data"]["cache"]
    cache_id = cache_obj.get("stable_id") or cache_obj.get("cache_id") or cache_obj["slug"]
    provision_surface(env, "cache:andyl/direct-e2e", "caches/direct-e2e", "cache")

    stop_proc(env.native_proc); env.native_proc = None
    stop_proc(env.worker_proc); env.worker_proc = None
    env.start_worker(direct=True)
    env.start_native("direct", with_direct_profile=True)
    env.wait_ready()
    env.login()

    whoami = env.rpc("IdentityService", "WhoAmI", {})
    env.ok(whoami.get("transferMode") == "direct_required", "WhoAmI reports transferMode=direct_required")
    caps = env.rpc("DirectUploadService", "GetCapabilities", {"target": {"kind": "cache", "cacheId": cache_id}})
    env.ok(caps.get("transferMode") == "direct_required" and len(caps.get("profiles", [])) == 1
           and bool(caps["profiles"][0].get("profileFingerprint")),
           "DirectUploadService/GetCapabilities verified Worker profile over distinct probe origin")

    payload = b"direct-upload-handshake-object\n"
    psha = sha256_hex(payload)
    begun = env.rpc("DirectUploadService", "BeginBatch", {
        "operationId": secrets.token_hex(32),
        "items": [{
            "version": 1, "clientOperationId": secrets.token_hex(32),
            "target": {"kind": "cache_object", "cacheId": cache_id, "path": "nar/direct-test.nar"},
            "expectedSha256": psha, "byteSize": str(len(payload)), "partSize": str(5 * 1024 * 1024),
            "dependencyPhase": "content", "transferMode": "direct_required",
        }],
    })
    sessions = begun.get("sessions", [])
    env.ok(len(sessions) == 1 and not begun.get("errors") and len(sessions[0]["placements"]) == 1,
           "DirectUploadService/BeginBatch admitted session via HybridDirectUpload DO + R2")

    sess = sessions[0]
    granted = env.rpc("DirectUploadService", "GrantPartsBatch", {
        "operationId": secrets.token_hex(32),
        "items": [{
            "session": sess["session"], "placement": sess["placements"][0],
            "operationId": secrets.token_hex(32),
            "part": {"partNumber": 1, "offset": "0", "byteSize": str(len(payload)), "sha256": psha,
                     "checksum": {"algorithm": "sha256", "value": psha}},
        }],
    })
    grants = granted.get("grants", [])
    grant_url = grants[0].get("url", "") if grants else ""
    grant_headers = {
        h["name"]: h["value"] for h in grants[0].get("requiredHeaders", [])
    } if grants else {}
    env.ok(
        len(grants) == 1
        and "X-Amz-Signature=" in grant_url
        and "X-Amz-SignedHeaders=content-length%3Bhost%3Bx-amz-content-sha256" in grant_url
        and R2_ACCOUNT_ID in grant_url
        and grant_headers == {"content-length": str(len(payload)), "x-amz-content-sha256": psha},
        "DirectUploadService/GrantPartsBatch issued presigned R2 UploadPart capability with x-amz-content-sha256",
    )

    aborted = env.rpc("DirectUploadService", "Abort", {
        "operationId": secrets.token_hex(32),
        "items": [{"session": sess["session"], "operationId": secrets.token_hex(32),
                   "expectedResourceVersion": sess["resourceVersion"]}],
    })
    env.ok(not aborted.get("errors"), "DirectUploadService/Abort cleanly retired admitted session")


def _wait_registry_index(env: HybridEnv, registry: str, publication_id: str, expected_commit: str, timeout: float = 60.0) -> dict:
    deadline = time.monotonic() + timeout
    last = {}
    while time.monotonic() < deadline:
        last = env.rpc("RegistryService", "GetRegistryIndexStatus", {
            "registry": registry, "publicationId": publication_id,
        })
        job = last.get("latestJob") or {}
        if job.get("state") == "failed":
            raise AssertionError(f"registry index job failed: {job}")
        if (
            last.get("indexState") == "fresh"
            and last.get("lastIndexedCommit") == expected_commit
            and job.get("state") == "succeeded"
        ):
            return last
        time.sleep(0.25)
    raise AssertionError(f"registry index did not converge to fresh/{expected_commit}: {last}")


def _build_composed_release_surface(
    env: HybridEnv,
    *,
    version: str,
    seed_label: str,
) -> dict:
    """Authors a signed Git release surface with detached HEAD, OS images, .nar/.narinfo, TUF, and >64 KiB metadata."""
    apr_home = env.work / "apr-home"
    repo = apr_home / ".local/share/apm/registries/main"
    key_path = apr_home / ".config/apm/keys/main-initial.key"
    ssh_keygen = env.args.openssh or shutil.which("ssh-keygen") or "ssh-keygen"
    aenv = dict(
        env.base_env,
        HOME=str(apr_home),
        USER="hybrid-e2e",
        XDG_CONFIG_HOME=str(apr_home / ".config"),
        XDG_DATA_HOME=str(apr_home / ".local/share"),
        PATH=f"{Path(env.args.git).parent}:{Path(ssh_keygen).parent}:{env.base_env.get('PATH', '')}",
    )

    def run_git(*git_args: str) -> str:
        res = subprocess.run(
            [
                env.args.git, "-C", str(repo),
                "-c", "gpg.format=ssh",
                "-c", f"gpg.ssh.program={ssh_keygen}",
                "-c", f"user.signingkey={key_path}",
                *git_args,
            ],
            env=aenv, capture_output=True, text=True, check=True, timeout=60,
        )
        return res.stdout.strip()

    nar_bytes = f"hybrid-direct-nar-{version}-{seed_label}-".encode() + secrets.token_bytes(8192)
    nar_sha = sha256_hex(nar_bytes)
    store_hash = hashlib.sha256(f"store-{version}-{seed_label}".encode()).hexdigest()[:32]
    nar_rel = f"nar/{store_hash}-sha256-{nar_sha}.nar.zst"
    store_path = f"/nix/store/{store_hash}-hello-{version}"

    # Commit 1: signed release commit with package + docs.
    (repo / "packages/00").mkdir(parents=True, exist_ok=True)
    (repo / "docs").mkdir(parents=True, exist_ok=True)
    (repo / "packages/00/hello.toml").write_text(
        f'[package]\nname = "hello"\ndescription = "Hybrid E2E release package {version}"\n'
        f'license = "MIT"\nmaintainer = "aos"\n\n[[versions]]\nversion = "{version}"\n\n'
        f'[versions.platforms.x86_64-linux]\nstore_path = "{store_path}"\n'
        f'closure_size = {len(nar_bytes)}\nsource_drv = ""\nsource_nar_hash = "sha256:{nar_sha}"\n',
        encoding="utf-8",
    )
    (repo / "docs/hello.md").write_text(
        f"# hello {version}\n\nPublished via hybrid direct_required E2E ({seed_label}).\n",
        encoding="utf-8",
    )
    run_git("add", "packages/00/hello.toml", "docs/hello.md")
    run_git("commit", "-S", "-m", f"Release {version} ({seed_label})")
    release_commit = run_git("rev-parse", "HEAD")

    # Signed annotated SemVer tag pointing at release_commit.
    run_git("tag", "-s", version, "-m", f"Canonical release {version}")
    tag_oid = run_git("rev-parse", f"refs/tags/{version}")

    # Commit 2: distinct detached HEAD commit OID so HEAD != SemVer tag commit.
    (repo / "docs/release-note.md").write_text(
        f"# Post-tag head {version}\n\nDetached HEAD marker for {seed_label}.\n",
        encoding="utf-8",
    )
    run_git("add", "docs/release-note.md")
    run_git("commit", "-S", "-m", f"Post-tag detached HEAD for {version}")
    head_commit = run_git("rev-parse", "HEAD")
    assert head_commit != release_commit, "detached HEAD commit must differ from SemVer tag commit"

    surface = env.work / f"surface-{seed_label}"
    if surface.exists():
        shutil.rmtree(surface)
    surface.mkdir(parents=True)
    subprocess.run(
        [env.args.apr, "origin", "upload", "--registry", "main", "--upload-url", f"file://{surface}"],
        env=aenv, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=120,
    )

    # Write detached HEAD commit OID and explicit info/refs including the SemVer tag.
    (surface / "HEAD").write_text(f"{head_commit}\n", encoding="utf-8")
    refs_text = (
        f"{head_commit}\trefs/heads/edge\n"
        f"{tag_oid}\trefs/tags/{version}\n"
    )
    (surface / "info").mkdir(parents=True, exist_ok=True)
    (surface / "info/refs").write_text(refs_text, encoding="utf-8")

    # Immutable .nar.zst + multiple small mutable .narinfo files (<= 64 KiB -> inline path).
    (surface / "nar").mkdir(parents=True, exist_ok=True)
    (surface / nar_rel).write_bytes(nar_bytes)
    narinfo_primary = (
        f"StorePath: {store_path}\nURL: {nar_rel}\nCompression: zstd\n"
        f"FileHash: sha256:{nar_sha}\nFileSize: {len(nar_bytes)}\n"
        f"NarHash: sha256:{nar_sha}\nNarSize: {len(nar_bytes)}\nReferences: \n"
    ).encode("utf-8")
    narinfo_path = f"{store_hash}.narinfo"
    (surface / narinfo_path).write_bytes(narinfo_primary)
    extra_bytes = f"hybrid-direct-extra-nar-{version}-{seed_label}-".encode() + secrets.token_bytes(4096)
    extra_sha = sha256_hex(extra_bytes)
    extra_hash = hashlib.sha256(f"extra-{version}-{seed_label}".encode()).hexdigest()[:32]
    extra_nar_rel = f"nar/{extra_hash}-sha256-{extra_sha}.nar.zst"
    (surface / extra_nar_rel).write_bytes(extra_bytes)
    (surface / f"{extra_hash}.narinfo").write_bytes(
        f"StorePath: /nix/store/{extra_hash}-extra-{version}\nURL: {extra_nar_rel}\n"
        f"Compression: zstd\nFileHash: sha256:{extra_sha}\nFileSize: {len(extra_bytes)}\n"
        f"NarHash: sha256:{extra_sha}\nNarSize: {len(extra_bytes)}\nReferences: \n".encode("utf-8")
    )
    (surface / "nix-cache-info").write_bytes(b"StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 30\n")

    # Small mutable TUF timestamp pointer (<= 64 KiB -> inline path).
    (surface / "tuf").mkdir(parents=True, exist_ok=True)
    tuf_bytes = json.dumps({
        "signed": {
            "_type": "timestamp",
            "spec_version": "1.0.31",
            "version": 1,
            "release": f"release-{version}",
            "commit": head_commit,
        },
        "signatures": [],
    }, separators=(",", ":")).encode("utf-8")
    (surface / "tuf/timestamp.json").write_bytes(tuf_bytes)

    # Large metadata objects (> 64 KiB -> staged direct-upload path):
    # - versioned immutable TUF targets (`tuf/<seed>.targets.json`, CDN-readable)
    # - large mutable pointer (`web/index.json`, exercises staged upload on mutable_pointer > 64 KiB)
    tuf_targets_rel = f"tuf/{seed_label}.targets.json"
    large_catalog_bytes = json.dumps({
        "schema": "aos.hybrid-e2e.catalog/v1",
        "release": f"release-{version}",
        "headCommit": head_commit,
        "entries": [
            {"index": i, "pkg": f"hello-{i:04d}", "pad": "x" * 160}
            for i in range(480)
        ],
    }, separators=(",", ":")).encode("utf-8")
    assert len(large_catalog_bytes) > 64 * 1024, f"expected >64 KiB catalog, got {len(large_catalog_bytes)}"
    (surface / tuf_targets_rel).write_bytes(large_catalog_bytes)
    (surface / "web").mkdir(parents=True, exist_ok=True)
    (surface / "web/index.json").write_bytes(large_catalog_bytes)

    # Canonical OS disk images + aos.image.metadata/v2 under releases/edge/<version>/images/server/x86_64-linux/.
    img_dir = surface / f"releases/edge/{version}/images/server/x86_64-linux"
    img_dir.mkdir(parents=True, exist_ok=True)
    logical_bytes = f"logical-disk-server-x86_64-linux-{version}".encode("utf-8")
    formats_spec = (
        ("raw", "aos.raw.zst", f"raw-disk-{version}-{seed_label}-".encode() + secrets.token_bytes(16384)),
        ("qcow2", "aos.qcow2", f"qcow2-disk-{version}-{seed_label}-".encode() + secrets.token_bytes(16384)),
        ("vmdk", "aos.vmdk", f"vmdk-disk-{version}-{seed_label}-".encode() + secrets.token_bytes(4096)),
        ("vhd", "aos.vhd", f"vhd-disk-{version}-{seed_label}-".encode() + secrets.token_bytes(4096)),
    )
    format_entries = []
    image_payloads = {}
    for fmt_id, filename, payload in formats_spec:
        (img_dir / fmt_id).write_bytes(payload)
        image_payloads[fmt_id] = payload
        format_entries.append({
            "id": fmt_id,
            "path": filename,
            "size_bytes": len(payload),
            "sha256": f"sha256:{sha256_hex(payload)}",
        })
    meta_bytes = json.dumps({
        "schema_version": "aos.image.metadata/v2",
        "version": version,
        "release_id": version,
        "platform": "x86_64-linux",
        "system_variant": "server",
        "disk": {
            "logical": {
                "id": "logical-disk",
                "path": "image.logical.raw",
                "size_bytes": len(logical_bytes),
                "sha256": f"sha256:{sha256_hex(logical_bytes)}",
            }
        },
        "formats": format_entries,
    }, separators=(",", ":")).encode("utf-8")
    (img_dir / "metadata").write_bytes(meta_bytes)

    return {
        "version": version,
        "surface": surface,
        "release_commit": release_commit,
        "head_commit": head_commit,
        "nar_rel": nar_rel,
        "nar_bytes": nar_bytes,
        "narinfo_path": narinfo_path,
        "narinfo_bytes": narinfo_primary,
        "tuf_bytes": tuf_bytes,
        "tuf_targets_rel": tuf_targets_rel,
        "large_catalog_bytes": large_catalog_bytes,
        "image_payloads": image_payloads,
        "refs_bytes": refs_text.encode("utf-8"),
    }


def _upload_direct_publication(env: HybridEnv, surface: Path, journal: Path, *, timeout: int = 300) -> tuple[dict, str]:
    res = subprocess.run(
        [
            env.args.aos, "--json", "--progress", "off", "--color", "never",
            "hub", "registry", "publish", "upload", "andyl/main",
            "--hub", env.public_url, "--token", env.token,
            "--root", str(surface),
            "--direct-provider-policy", str(env.files["direct_policy"]),
            "--direct-upload-journal", str(journal),
        ],
        env=env.base_env, capture_output=True, text=True, timeout=timeout,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"aos hub registry publish upload failed (rc={res.returncode}):\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return json.loads(res.stdout), res.stderr


def scenario_g_direct_release_lifecycle(env: HybridEnv, oci_info: dict) -> dict:
    print("==> Scenario (g): Full direct_required release upload, index, verify, promote & browse", flush=True)
    # Restart Worker + Native in direct mode wired to the local HTTPS S3-to-Miniflare-R2 bridge.
    stop_proc(env.native_proc); env.native_proc = None
    stop_proc(env.worker_proc); env.worker_proc = None
    env.start_worker(direct=True, local_s3=True)
    env.start_native("direct", with_direct_profile=True, local_s3=True)
    env.wait_ready()
    env.login()

    rc2 = _build_composed_release_surface(env, version="2026.12.0-rc.2", seed_label="rc2")
    journal_dir = env.work / "direct-journals"
    journal_dir.mkdir(mode=0o700, exist_ok=True)
    journal_rc2 = journal_dir / "rc2.sqlite"

    uploaded, stderr = _upload_direct_publication(env, rc2["surface"], journal_rc2)
    pub_data = uploaded["data"].get("publication", uploaded["data"])
    pub_id = pub_data["publication_id"]
    env.ok(pub_data.get("state") == "ready", f"direct_required release publication {pub_id} committed ready")
    env.ok(
        "inline_committed=" in stderr or "Direct upload client:" in stderr,
        "aos CLI emitted direct-upload client diagnostics",
    )

    # Verify both staged direct sessions AND inline pointer sessions landed in PostgreSQL.
    staged_count = int(env.psql(
        f"SELECT COUNT(*) FROM direct_upload_sessions "
        f"WHERE publication_id = '{pub_id}' AND state = 'committed';"
    ))
    env.ok(staged_count >= 5, f"direct_required staged uploads committed via S3-R2 bridge + Queue ({staged_count} sessions)")
    inline_count = int(env.psql(
        f"SELECT COUNT(*) FROM direct_inline_objects "
        f"WHERE publication_id = '{pub_id}' AND state = 'committed';"
    ))
    env.ok(inline_count >= 3, f"direct_required small mutable pointers published via PublishInlineBatch ({inline_count} objects)")

    # Verify post-commit index convergence to detached HEAD commit OID with zero failed index jobs.
    idx_status = _wait_registry_index(env, "andyl/main", pub_id, rc2["head_commit"])
    env.ok(
        idx_status.get("indexState") == "fresh"
        and idx_status.get("lastIndexedCommit") == rc2["head_commit"]
        and rc2["head_commit"] != rc2["release_commit"],
        "post-commit index converged fresh at detached HEAD commit OID distinct from SemVer tag",
    )
    failed_jobs = int(env.psql("SELECT COUNT(*) FROM registry_index_jobs WHERE state = 'failed';"))
    env.ok(failed_jobs == 0, "zero failed registry_index_jobs after direct_required publication")

    # Refresh endpoint health observation and add a public delivery route so canonical surface + CDN read-back work.
    ep = env.cli_hub(["endpoint", "show", "hybrid-e2e-endpoint"])["data"]["endpoint"]
    gen = int(ep["desired_generation"])
    env.rpc("DeliveryControllerService", "ReportEndpoint", {
        "stableId": "hybrid-e2e-endpoint", "expectedObservationVersion": ep["resource_version"],
        "controllerLeaseId": "hybrid-e2e-lease", "controllerGeneration": 1,
        "observation": {"observedGeneration": gen, "boundaryRevision": ep["desired"]["boundary_revision"],
                        "state": "healthy", "listenerObserved": True, "tlsObserved": True},
    }, auth=oci_info["ctrl_tok"])
    env.reviewed_cli("main-route-add", ["route", "add"], [
        "registry:andyl/main", "--stable-id", "hybrid-e2e-main-route",
        "--endpoint", f"hybrid-e2e-endpoint@{gen}", "--base-path", "/andyl/main",
        "--mode", "hub-proxy", "--placement", "primary",
        "--serves", "git", "--serves", "cache", "--serves", "web", "--access", "public",
    ])
    routes = env.cli_hub(["route", "list", "registry:andyl/main"])["data"]["routes"]
    route = next(r for r in routes if r["stable_id"] == "hybrid-e2e-main-route")
    env.reviewed_cli("main-route-en", ["route", "enable"], [
        "hybrid-e2e-main-route", "--if-version", route["resource_version"],
    ])
    for audience in ("git", "nix_cache", "web"):
        env.reviewed_cli(f"main-route-canon-{audience}", ["route", "canonical"], [
            "registry:andyl/main", "hybrid-e2e-main-route", "--audience", audience,
        ])

    # Wait for the topology probe controller to observe the newly enabled hub-proxy route as healthy.
    route_deadline = time.monotonic() + 30.0
    route_ready = False
    while time.monotonic() < route_deadline:
        cur_routes = env.cli_hub(["route", "list", "registry:andyl/main"])["data"]["routes"]
        cur = next((r for r in cur_routes if r["stable_id"] == "hybrid-e2e-main-route"), {})
        if (cur.get("observation") or {}).get("state") == "healthy":
            route_ready = True
            break
        time.sleep(0.2)
    env.ok(route_ready, "topology probe controller observed hybrid-e2e-main-route healthy")

    # [verify] CDN read-back for sampled .narinfo, .nar.zst, TUF, >64 KiB catalog, OS images, info/refs, HEAD.
    for rel, expected_bytes in (
        (rc2["narinfo_path"], rc2["narinfo_bytes"]),
        (rc2["nar_rel"], rc2["nar_bytes"]),
        ("tuf/timestamp.json", rc2["tuf_bytes"]),
        (rc2["tuf_targets_rel"], rc2["large_catalog_bytes"]),
        ("info/refs", rc2["refs_bytes"]),
        ("HEAD", f"{rc2['head_commit']}\n".encode("utf-8")),
        (f"releases/edge/{rc2['version']}/images/server/x86_64-linux/raw", rc2["image_payloads"]["raw"]),
        (f"releases/edge/{rc2['version']}/images/server/x86_64-linux/qcow2", rc2["image_payloads"]["qcow2"]),
    ):
        st, body, _ = env.http("GET", f"/andyl/main/{rel}")
        env.ok(
            st == 200 and sha256_hex(body) == sha256_hex(expected_bytes) and len(body) == len(expected_bytes),
            f"[verify] CDN read-back GET /andyl/main/{rel} returned exact bytes ({len(body)} B)",
        )

    # [promote] Release publication + AdvanceReleaseChannel (edge, all 256 partitions) + OCI tag promotions.
    bundle_d = f"sha256:{sha256_hex(b'hybrid-e2e-bundle-rc2')}"
    manifest_d = f"sha256:{sha256_hex(b'hybrid-e2e-manifest-rc2')}"
    env.rpc("PublishService", "BeginReleasePublication", {
        "registry": "andyl/main", "bundleDigest": bundle_d, "releaseId": f"release-{rc2['version']}",
        "manifestDigest": manifest_d, "registryBaseCommit": rc2["head_commit"],
        "stagingDeploymentId": DEPLOYMENT_ID, "productionDeploymentId": "prod-deployment-e2e",
        "backingPublicationId": pub_id,
    })
    rel_commit = env.rpc("PublishService", "CommitReleasePublication", {
        "registry": "andyl/main", "bundleDigest": bundle_d, "environment": "staging",
        "publicationId": pub_id, "expectedDeploymentId": DEPLOYMENT_ID,
        "stagingReceiptDigest": "", "destination": "staging/edge",
    })
    adv = env.rpc("PublishService", "AdvanceReleaseChannel", {
        "registry": "andyl/main", "channel": "edge", "priorGeneration": 1,
        "firstPartition": 0, "lastPartition": 255, "manifestDigest": manifest_d,
        "publicationReceiptDigest": rel_commit["receiptDigest"],
        "destination": "staging/edge", "ring": 1,
    })
    adv_payload = json.loads(adv["signedReceiptJson"])["payload"]
    env.ok(
        adv_payload["channel"] == "edge" and adv_payload["ring"] == 1
        and adv_payload.get("manifest_digest") == manifest_d,
        f"[promote] AdvanceReleaseChannel advanced edge across all 256 partitions to release-{rc2['version']}",
    )

    # Trigger an incremental re-index on the same commit after AdvanceReleaseChannel
    # (clearing the prior succeeded job row while keeping registry_index fresh so
    # CommitRegistryPublication replay enters the incremental channel refresh path)
    # and assert that `edge` stays active with all 256 partitions intact.
    before_gen = int(env.psql(
        "SELECT generation FROM registry_index "
        "WHERE registry_id = (SELECT id FROM registries WHERE slug = 'andyl/main');"
    ))
    env.psql(f"DELETE FROM registry_index_jobs WHERE target_publication_id = '{pub_id}';")
    reindexed = env.rpc("PublishService", "CommitRegistryPublication", {"publicationId": pub_id})
    env.ok(reindexed.get("state") == "ready", "CommitRegistryPublication replay triggered incremental re-index")
    _wait_registry_index(env, "andyl/main", pub_id, rc2["head_commit"])
    after_gen = int(env.psql(
        "SELECT generation FROM registry_index "
        "WHERE registry_id = (SELECT id FROM registries WHERE slug = 'andyl/main');"
    ))
    env.ok(
        after_gen > before_gen,
        f"incremental re-index after AdvanceReleaseChannel incremented registry_index.generation ({before_gen} -> {after_gen})",
    )
    edge_channel = env.rpc("ChannelService", "GetChannel", {"slug": "andyl/main", "name": "edge"}, auth="").get("channel") or {}
    edge_parts = edge_channel.get("partitions") or []
    env.ok(
        edge_channel.get("name") == "edge"
        and edge_channel.get("frontier") == f"release-{rc2['version']}"
        and len(edge_parts) == 256
        and all(p.get("release") == f"release-{rc2['version']}" for p in edge_parts),
        f"GetChannel(edge) remained active with all 256 partitions at release-{rc2['version']} after incremental re-index",
    )

    st, tok_body, _ = env.http(
        "GET", "/v2/token?" + urllib.parse.urlencode([
            ("service", oci_info["authority"]),
            ("scope", "repository:andyl/main/app:pull,push"),
        ]), headers={"Authorization": f"Bearer {oci_info['ctrl_tok']}"},
    )
    env.ok(st == 200, "OCI token minted for release tag promotion")
    oci_auth = {"Authorization": f"Bearer {json.loads(tok_body)['token']}"}
    for tag in ("edge", rc2["version"], "latest"):
        st, _, _ = env.http(
            "PUT", f"/v2/andyl/main/app/manifests/{tag}", oci_info["index"],
            {**oci_auth, "Content-Type": "application/vnd.oci.image.index.v1+json"},
        )
        env.ok(st == 201, f"[promote] OCI container tag andyl/main/app:{tag} promoted")

    # Consumer verification: aos image list (both bare and --channel edge) + ResolveImage (bare & release- prefixed).
    for extra_args, label in (([], "default"), (["--channel", "edge"], "--channel edge")):
        res = subprocess.run(
            [
                env.args.aos, "--json", "--progress", "off", "--color", "never",
                "image", "list", "--hub", env.public_url, "--registry", "andyl/main", *extra_args,
            ],
            env=env.base_env, capture_output=True, text=True, timeout=60,
        )
        env.ok(
            res.returncode == 0 and rc2["version"] in res.stdout,
            f"aos image list ({label}) returned verified {rc2['version']} OS images",
        )

    download_url = None
    for req_label, req_payload in (
        (f"bare {rc2['version']}", {"slug": "andyl/main", "release": rc2["version"],
                                    "architecture": "x86_64", "format": "raw"}),
        (f"release-{rc2['version']}", {"slug": "andyl/main", "release": f"release-{rc2['version']}",
                                       "architecture": "x86_64", "format": "raw"}),
        ("channel=edge", {"slug": "andyl/main", "channel": "edge",
                          "architecture": "x86_64", "format": "raw"}),
    ):
        resolved = env.rpc("ImageService", "ResolveImage", req_payload, auth="")
        img = resolved.get("image") or {}
        url = img.get("downloadUrl", "")
        expected_sha = sha256_hex(rc2["image_payloads"]["raw"])
        env.ok(
            img.get("sha256") in (expected_sha, f"sha256:{expected_sha}") and bool(url),
            f"ResolveImage ({req_label}) resolved verified raw disk image",
        )
        download_url = download_url or url

    st_head, _, hdrs_head = env.http("HEAD", download_url)
    st_get, dl_body, _ = env.http("GET", download_url)
    env.ok(
        st_head == 200 and st_get == 200
        and len(dl_body) == len(rc2["image_payloads"]["raw"])
        and sha256_hex(dl_body) == sha256_hex(rc2["image_payloads"]["raw"]),
        "direct OS image HEAD + GET returned HTTP 200 with exact size and SHA-256",
    )

    # OCI manifest GET on promoted tags.
    for tag in ("edge", rc2["version"], "latest"):
        st, body, hdrs = env.http("GET", f"/v2/andyl/main/app/manifests/{tag}")
        env.ok(
            st == 200 and hdrs.get("docker-content-digest") == oci_info["index_digest"] and body == oci_info["index"],
            f"anonymous GET /v2/andyl/main/app/manifests/{tag} returned HTTP 200 with exact digest",
        )

    # Public HTML browse routes: canonical routes must also hit the Worker browse cache on second GET;
    # channel-filtered views must resolve to 200 HTML containing the promoted release.
    browse_routes = (
        ("/andyl/main/-/images", True),
        ("/andyl/main/-/images?channel=edge", False),
        ("/andyl/main/-/releases", True),
        ("/andyl/main/-/packages", True),
        ("/andyl/main/-/abilities", True),
        ("/andyl/main/-/docs", True),
        ("/andyl/main/-/containers", True),
        ("/andyl/main/-/containers?channel=edge", False),
        ("/andyl/main/-/channels", True),
    )
    for route_path, expect_cache_hit in browse_routes:
        st1, body1, h1 = env.http("GET", route_path, headers={"Accept": "text/html"})
        target_path = route_path
        if st1 == 307 and h1.get("location"):
            target_path = h1["location"]
            st1, body1, h1 = env.http("GET", target_path, headers={"Accept": "text/html"})
        env.ok(
            st1 == 200 and b"<html" in body1.lower(),
            f"anonymous GET {route_path} resolved to 200 HTML ({target_path})",
        )
        if expect_cache_hit:
            hit = False
            for _ in range(15):
                time.sleep(0.1)
                st2, _, h2 = env.http("GET", target_path, headers={"Accept": "text/html"})
                if st2 == 200 and h2.get("x-aos-browse-cache") == "hit":
                    hit = True
                    break
            env.ok(hit, f"second anonymous GET {target_path} returned x-aos-browse-cache: hit")

    rc2["publication_id"] = pub_id
    return rc2


def scenario_h_resume_and_index_recovery(env: HybridEnv, rc2: dict):
    print("==> Scenario (h): Resume recovery (stale/aborted journal, reconstructed sealed manifest, failed index replay)", flush=True)
    rc3 = _build_composed_release_surface(env, version="2026.12.0-rc.3", seed_label="rc3")
    journal_dir = env.work / "direct-journals"
    journal_dir.mkdir(mode=0o700, exist_ok=True)
    journal_rc3 = journal_dir / "rc3-resume.sqlite"

    # Run 1: upload rc.3 cleanly so the client populates a genuine SQLite checkpoint journal
    # (publication_header, sealed publication_admission with next_chunk_index >= 1, and complete rows).
    first_upload, _ = _upload_direct_publication(env, rc3["surface"], journal_rc3)
    first_pub = first_upload["data"].get("publication", first_upload["data"])
    rc3_pub_id = first_pub["publication_id"]
    env.ok(first_pub["state"] == "ready", f"initial rc.3 publication {rc3_pub_id} committed")
    _wait_registry_index(env, "andyl/main", rc3_pub_id, rc3["head_commit"])

    # Simulate an interrupted/failed publication + server cleanup + session expiry/abort:
    # 1. Roll publication state back to rc.2 and mark rc.3 as failed.
    # 2. Delete rc.3's registry_publication_manifest_sessions row so retry reconstructs it
    #    as state='sealed' with next_chunk_index=0.
    # 3. Keep rc3["nar_rel"] verified in registry_publication_object_evidence while marking its
    #    direct_upload_sessions row state='aborted' (stale/aborted local completion for already-verified object).
    # 4. Remove tuf/targets.json (and pointers) from registry_publication_object_evidence
    #    AND mark tuf/targets.json's direct_upload_sessions row state='aborted'
    #    (aborted local completion for still-unverified object requiring generation rotation).
    # Mark the 3 target sessions terminally aborted (with valid direct_upload_abort_intents rows,
    # matching server-side expiry reaping) while keeping the client's local SQLite journal intact:
    # - rc3["nar_rel"] stays verified in object_placements + registry_publication_object_evidence
    #   (stale/aborted local completion for an already-verified object).
    # - tuf/rc3.targets.json & web/index.json have their verification evidence cleared
    #   (aborted local completions for unverified objects requiring generation rotation & re-upload).
    abort_targets = env.psql(
        f"SELECT session_id, logical_fingerprint FROM direct_upload_sessions "
        f"WHERE publication_id = '{rc3_pub_id}' "
        f"AND object_path IN ('{rc3['nar_rel']}', '{rc3['tuf_targets_rel']}', 'web/index.json');"
    ).splitlines()
    assert len(abort_targets) == 3, f"expected 3 direct sessions to abort, got {abort_targets}"
    abort_ids = [line.split("|")[0] for line in abort_targets]
    ids_sql = ", ".join(f"'{sid}'" for sid in abort_ids)
    now_ts = int(time.time())
    abort_inserts = []
    for line in abort_targets:
        sid, fp = line.split("|")
        op_id = secrets.token_hex(32)
        receipt = secrets.token_hex(32)
        intent_json = json.dumps({
            "session": {"sessionId": sid, "logicalFingerprint": fp},
            "operationId": op_id,
            "expectedResourceVersion": "1",
        }, separators=(",", ":"))
        intent_digest = sha256_hex(intent_json.encode("utf-8"))
        abort_inserts.append(
            f"INSERT INTO direct_upload_abort_intents "
            f"(deployment_id, session_id, operation_id, expected_resource_version, "
            f" intent_digest, intent_json, admitted_at, terminal_receipt_digest, settled_at) "
            f"VALUES ('{DEPLOYMENT_ID}', '{sid}', '{op_id}', 1, "
            f"        '{intent_digest}', '{intent_json}', {now_ts}, '{receipt}', {now_ts});"
        )
    abort_inserts_sql = "\n        ".join(abort_inserts)

    env.psql(f"""
        BEGIN;
        UPDATE registry_publication_state
           SET current_publication_id = '{rc2["publication_id"]}',
               resource_version = resource_version + 1
         WHERE registry_id = (SELECT id FROM registries WHERE slug = 'andyl/main');
        UPDATE registry_index_publication_state
           SET publication_id = '{rc2["publication_id"]}'
         WHERE registry_id = (SELECT id FROM registries WHERE slug = 'andyl/main');
        UPDATE registry_placement_publication_watermarks
           SET mutable_publication_id = '{rc2["publication_id"]}',
               pending_publication_id = NULL,
               resource_version = resource_version + 1
         WHERE registry_id = (SELECT id FROM registries WHERE slug = 'andyl/main');
        UPDATE registry_publications
           SET state = 'preparing', completed_at = NULL
         WHERE publication_id = '{rc3_pub_id}';
        UPDATE registry_publication_placements
           SET state = 'preparing'
         WHERE publication_id = '{rc3_pub_id}';
        DELETE FROM registry_publication_manifest_sessions
         WHERE publication_id = '{rc3_pub_id}';
        DELETE FROM direct_upload_completion_receipts
         WHERE session_id IN ({ids_sql});
        DELETE FROM direct_upload_stage_receipts
         WHERE session_id IN ({ids_sql});
        DELETE FROM direct_upload_baselines
         WHERE session_id IN ({ids_sql});
        DELETE FROM direct_upload_completion_intents
         WHERE session_id IN ({ids_sql});
        DELETE FROM direct_upload_abort_intents
         WHERE session_id IN ({ids_sql});
        UPDATE direct_upload_sessions
           SET state = 'aborted',
               final_dependency_phase = NULL,
               completed_at = NULL,
               promotion_state = 'rolled_back',
               promotion_deadline = NULL,
               resource_version = resource_version + 1
         WHERE session_id IN ({ids_sql});
        {abort_inserts_sql}
        DELETE FROM direct_inline_objects
         WHERE publication_id = '{rc3_pub_id}';
        DELETE FROM registry_publication_object_evidence
         WHERE publication_id = '{rc3_pub_id}'
           AND surface_object_id IN (
               SELECT id FROM surface_objects
                WHERE object_key IN ('{rc3["tuf_targets_rel"]}', 'web/index.json', 'HEAD', 'info/refs', 'tuf/timestamp.json')
           );
        UPDATE object_placements
           SET provider_version = 'e2e-verified-v1',
               direct_upload_session_id = NULL
         WHERE surface_object_id IN (
               SELECT id FROM surface_objects
                WHERE registry_id = (SELECT id FROM registries WHERE slug = 'andyl/main')
                  AND object_key = '{rc3["nar_rel"]}'
           );
        DELETE FROM object_placements
         WHERE surface_object_id IN (
               SELECT id FROM surface_objects
                WHERE registry_id = (SELECT id FROM registries WHERE slug = 'andyl/main')
                  AND object_key IN ('{rc3["tuf_targets_rel"]}', 'web/index.json', 'HEAD', 'info/refs', 'tuf/timestamp.json')
           );
        COMMIT;
    """)

    # Also remove the unverified objects from Miniflare R2 so the destination baseline
    # matches an interrupted upload that never promoted them.
    for key in (rc3["tuf_targets_rel"], "web/index.json"):
        st, _, _ = env.http("DELETE", f"https://localhost:{env.s3_port}/{R2_BUCKET}/registries/main/{key}")
        env.ok(st == 204, f"cleared R2 object registries/main/{key} for interrupted-upload simulation")

    # Run 2: resume the EXACT same aos CLI upload with the EXACT same local SQLite journal.
    resumed_upload, _ = _upload_direct_publication(env, rc3["surface"], journal_rc3)
    resumed_pub = resumed_upload["data"].get("publication", resumed_upload["data"])
    env.ok(
        resumed_pub["publication_id"] == rc3_pub_id and resumed_pub["state"] == "ready",
        "resumed upload accepted reconstructed sealed session, skipped stale verified entry, rotated aborted session, and committed ready",
    )
    catalog_sessions = int(env.psql(
        f"SELECT COUNT(*) FROM direct_upload_sessions "
        f"WHERE publication_id = '{rc3_pub_id}' "
        f"AND object_path IN ('{rc3['tuf_targets_rel']}', 'web/index.json') "
        f"AND state = 'committed';"
    ))
    env.ok(
        catalog_sessions == 2,
        f"aborted unverified {rc3['tuf_targets_rel']} and web/index.json rotated to fresh generations and committed",
    )
    _wait_registry_index(env, "andyl/main", rc3_pub_id, rc3["head_commit"])

    # Sub-scenario (h1b): Settled direct-upload checkpoint rows are pruned automatically
    # after clean finish(), and server-side idempotent CompleteBatch replay on an
    # already-Committed session returns state=committed with zero errors.
    import sqlite3
    with sqlite3.connect(str(journal_rc3)) as conn:
        remaining_rows = conn.execute("SELECT COUNT(*) FROM direct_records").fetchone()[0]
    env.ok(
        remaining_rows == 0,
        f"settled SQLite direct-upload journal automatically pruned (remaining rows={remaining_rows})",
    )
    intent_json = env.psql(
        f"SELECT ci.intent_json "
        f"FROM direct_upload_completion_intents ci "
        f"JOIN direct_upload_sessions s "
        f"  ON s.deployment_id = ci.deployment_id AND s.session_id = ci.session_id "
        f"WHERE s.publication_id = '{rc3_pub_id}' AND s.state = 'committed' "
        f"LIMIT 1;"
    ).strip()
    assert intent_json, "expected committed DirectCompleteRequest intent_json in Postgres"
    complete_item = json.loads(intent_json)
    replay_batch = {
        "operationId": secrets.token_hex(32),
        "items": [complete_item],
    }
    replay_resp = env.rpc("DirectUploadService", "CompleteBatch", replay_batch)
    env.ok(
        not replay_resp.get("errors")
        and len(replay_resp.get("sessions", [])) == 1
        and replay_resp["sessions"][0].get("state") == "committed",
        "idempotent CompleteBatch replay on already-Committed session returned committed with zero errors",
    )

    # Simulate post-settlement 24h DO eviction (deleting HybridDirectUpload DO
    # storage after MarkSettled + staging cleanup) and verify that replaying
    # CompleteBatch on the already-Committed session STILL returns committed
    # with zero errors (never state=committed alongside errors=[unavailable]).
    worker_state = env.work / "worker-state"
    evicted_dirs = [
        p for p in worker_state.rglob("*HybridDirectUpload*") if p.is_dir()
    ] if worker_state.exists() else []
    assert evicted_dirs, (
        f"expected HybridDirectUpload DO persistence dir under {worker_state}; "
        f"found {[str(p.relative_to(worker_state)) for p in worker_state.rglob('*')][:20]}"
    )
    stop_proc(env.worker_proc); env.worker_proc = None
    for d in evicted_dirs:
        shutil.rmtree(d)
    env.start_worker(direct=True, local_s3=True)
    env.wait_ready()
    evicted_replay = env.rpc("DirectUploadService", "CompleteBatch", {
        "operationId": secrets.token_hex(32),
        "items": [complete_item],
    })
    env.ok(
        not evicted_replay.get("errors")
        and len(evicted_replay.get("sessions", [])) == 1
        and evicted_replay["sessions"][0].get("state") == "committed",
        "CompleteBatch replay on already-Committed session after DO eviction returned committed with zero errors",
    )

    # Sub-scenario (h2): Idempotent CommitRegistryPublication replay after a failed index job.
    prior_jobs = int(env.psql(
        f"SELECT COUNT(*) FROM registry_index_jobs WHERE target_publication_id = '{rc3_pub_id}';"
    ))
    env.psql(f"""
        BEGIN;
        UPDATE registry_index_jobs
           SET state = 'failed', error_message = 'injected e2e indexer failure'
         WHERE target_publication_id = '{rc3_pub_id}';
        UPDATE registry_index
           SET state = 'failed', error = 'injected e2e indexer failure'
         WHERE registry_id = (SELECT id FROM registries WHERE slug = 'andyl/main');
        COMMIT;
    """)
    replayed = env.rpc("PublishService", "CommitRegistryPublication", {"publicationId": rc3_pub_id})
    env.ok(replayed.get("state") == "ready", "idempotent CommitRegistryPublication replay returned ready")
    recovered = _wait_registry_index(env, "andyl/main", rc3_pub_id, rc3["head_commit"])
    after_jobs = int(env.psql(
        f"SELECT COUNT(*) FROM registry_index_jobs WHERE target_publication_id = '{rc3_pub_id}';"
    ))
    env.ok(
        after_jobs > prior_jobs and recovered.get("indexState") == "fresh",
        f"idempotent CommitRegistryPublication replay after failed index job enqueued fresh job ({prior_jobs} -> {after_jobs}) and converged fresh",
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for f in ("aos", "apr", "git", "aos-hub", "worker-dist", "miniflare", "nodejs", "openssl", "postgresql", "worker-runner"):
        p.add_argument(f"--{f}", required=True)
    p.add_argument("--openssh", default="")
    p.add_argument("--workerd", default="")
    env = HybridEnv(p.parse_args())
    try:
        env.start_postgres()
        scenario_a_startup_fence(env)

        env.origin_proxy.start(); env.probe_proxy.start()
        env.start_worker(direct=False)
        env.start_native("worker_proxy")
        env.wait_ready()
        instance_html = env.login()

        trust, base_commit, surface_files = prepare_signed_surface(env)
        env.reviewed_cli("org-andyl", ["org", "create"], ["--slug", "andyl", "--display-name", "Andyl Hybrid E2E"])
        scope = env.cli_hub(["org", "show", "andyl"])["data"]["organization"]["stable_id"]
        env.reviewed_cli("grant-net", ["network-policy", "grant"], ["instance:public", "--consumer-scope", scope])
        env.reviewed_cli("grant-bind", ["binding", "grant"], ["instance:default", "--consumer-scope", scope])
        env.reviewed_cli("reg-main", ["registry", "create"],
                         ["--org", "andyl", "--name", "main", "--visibility", "public", "--trust-key", trust])
        provision_surface(env, "registry:andyl/main", "registries/main", "main")

        base_pub_id = scenario_b_concurrent_burst(env, base_commit, surface_files)
        oci_info = scenario_c_namespaced_oci(env)
        scenario_d_release_and_large_rpc(env, base_pub_id, base_commit, sha256_hex(dict(surface_files)["info/refs"]))
        scenario_f_browse_cache_and_wasm(env, instance_html)
        scenario_e_declarative_direct_upload(env)
        rc2 = scenario_g_direct_release_lifecycle(env, oci_info)
        scenario_h_resume_and_index_recovery(env, rc2)
        print(f"PASS aos-hub-hybrid-e2e ({len(env.checks)} checks)", flush=True)
    except Exception:
        env.dump_logs()
        raise
    finally:
        env.cleanup()


if __name__ == "__main__":
    main()
