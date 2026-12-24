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
                    if self.command != "HEAD":
                        while chunk := resp.read(65536):
                            self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n" if chunked else chunk)
                        if chunked:
                            self.wfile.write(b"0\r\n\r\n")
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

        self.pg_port, self.native_port, self.origin_port, self.worker_port, self.probe_port = (
            free_port() for _ in range(5)
        )
        self.public_url = f"https://localhost:{self.worker_port}"
        self.probe_url = f"https://localhost:{self.probe_port}"
        self.origin_url = f"https://localhost:{self.origin_port}"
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

    def native_env(self, upload_mode: str, *, with_direct_profile: bool = False) -> dict:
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
            env["HUB_DIRECT_UPLOAD_PROFILE_FILE"] = str(self.files["profile"])
            env["HUB_DIRECT_UPLOAD_GUARD_KEY_FILE"] = str(self.files["guard"])
        return env

    def start_worker(self, *, direct: bool = False):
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
        cfg = write_secret(self.work / "worker.json", json.dumps({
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
        }))
        env = dict(self.base_env)
        if self.args.workerd:
            env["MINIFLARE_WORKERD_PATH"] = self.args.workerd
        log = (self.work / "workerd.log").open("ab")
        self.worker_proc = subprocess.Popen(
            [self.args.nodejs, self.args.worker_runner, self.args.miniflare, str(cfg)],
            stdout=log, stderr=subprocess.STDOUT, env=env,
        )
        wait_port(self.worker_proc, self.worker_port, "workerd")

    def start_native(self, upload_mode: str, *, with_direct_profile: bool = False):
        log = (self.work / "native.log").open("ab")
        self.native_proc = subprocess.Popen(
            [self.args.aos_hub, "serve"], stdout=log, stderr=subprocess.STDOUT,
            env=self.native_env(upload_mode, with_direct_profile=with_direct_profile),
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
        "--probe-public-key", env.probe_pubkey,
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


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for f in ("aos", "apr", "git", "aos-hub", "worker-dist", "miniflare", "nodejs", "openssl", "postgresql", "worker-runner"):
        p.add_argument(f"--{f}", required=True)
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
        scenario_c_namespaced_oci(env)
        scenario_d_release_and_large_rpc(env, base_pub_id, base_commit, sha256_hex(dict(surface_files)["info/refs"]))
        scenario_f_browse_cache_and_wasm(env, instance_html)
        scenario_e_declarative_direct_upload(env)
        print(f"PASS aos-hub-hybrid-e2e ({len(env.checks)} checks)", flush=True)
    except Exception:
        env.dump_logs()
        raise
    finally:
        env.cleanup()


if __name__ == "__main__":
    main()
