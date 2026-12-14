# Shared mock S3, HTTP auth, SFTP, and fixture-registry helpers for registry validation VM tests.
# Embedded by tests/vm/apm/registry_validation.nix before backend-array and origin-cdn-layout tests.

create_registry_for_store_path() {
  reg_name="$1"
  store_path="$2"
  store_hash=$(basename "$store_path" | cut -d- -f1)

  create_publish_registry "$reg_name" > "/tmp/$reg_name-create.log" 2>&1 || {
    cat "/tmp/$reg_name-create.log"
    return 1
  }
  cat "/tmp/$reg_name-create.log"

  publish_vm_package "$store_path" \
    --name fixture \
    --version 1.0.0 \
    --description "VM validation fixture" \
    --license MIT \
    --maintainer registry@example.com \
    --registry "$reg_name" \
    --no-commit > "/tmp/$reg_name-publish.log" 2>&1 || {
    cat "/tmp/$reg_name-publish.log"
    return 1
  }
  cat "/tmp/$reg_name-publish.log"

  reg_dir="$REG_STORAGE/$reg_name"
  test -f "$reg_dir/packages/f/fixture.toml"
  test -f "$reg_dir/store/$(printf %.2s "$store_hash")/$store_hash"
  grep -q "$store_path" "$reg_dir/packages/f/fixture.toml"
  grep -q "nar:sha256:" "$reg_dir/store/$(printf %.2s "$store_hash")/$store_hash"

  $APR verify --registry "$reg_name" > "/tmp/$reg_name-verify.log" 2>&1 || {
    cat "/tmp/$reg_name-verify.log"
    return 1
  }
  cat "/tmp/$reg_name-verify.log"
}
start_s3_server() {
  s3_port="$1"
  s3_root="$2"
  s3_events="$3"
  mkdir -p "$s3_root"
  : > "$s3_events"
  cat > /tmp/aos-s3-server.py << 'PY'
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

port = int(sys.argv[1])
root = sys.argv[2]
events = sys.argv[3]

def object_path(raw_path):
    path = unquote(urlsplit(raw_path).path)
    return path.lstrip("/")

def disk_path(key):
    return os.path.join(root, key)

def log_event(method, key, headers):
    row = {
        "method": method,
        "path": key,
        "cache_control": headers.get("Cache-Control"),
        "content_type": headers.get("Content-Type"),
    }
    with open(events, "a", encoding="utf-8") as f:
        f.write(json.dumps(row, sort_keys=True) + "\n")

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path == "/health":
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        key = object_path(self.path)
        path = disk_path(key)
        if not os.path.isfile(path):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        with open(path, "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        key = object_path(self.path)
        path = disk_path(key)
        if not os.path.isfile(path):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(os.path.getsize(path)))
        self.end_headers()

    def do_PUT(self):
        key = object_path(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        path = disk_path(key)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(body)
        log_event("PUT", key, self.headers)
        self.send_response(200)
        self.send_header("ETag", '"aos-vm-test"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, fmt, *args):
        return

ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
PY
  PYTHONUNBUFFERED=1 python3 /tmp/aos-s3-server.py "$s3_port" "$s3_root" "$s3_events" \
    > /tmp/aos-s3-server.log 2>&1 &
  S3_PID=$!
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -sf "http://127.0.0.1:$s3_port/health" >/dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "S3 test server did not start"
  cat /tmp/aos-s3-server.log || true
  return 1
}
start_http_auth_server() {
  http_port="$1"
  http_root="$2"
  http_events="$3"
  mkdir -p "$http_root"
  : > "$http_events"
  cat > /tmp/aos-http-auth-server.py << 'PY'
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

port = int(sys.argv[1])
root = sys.argv[2]
events = sys.argv[3]
expected_auth = "Basic YW9zLXVwbG9hZGVyOmNhY2hlLXNlY3JldA=="
expected_header = "registry-validation"

def object_path(raw_path):
    path = unquote(urlsplit(raw_path).path)
    return path.lstrip("/")

def disk_path(key):
    return os.path.join(root, key)

def log_event(method, key, headers, auth_ok):
    row = {
        "method": method,
        "path": key,
        "auth_present": headers.get("Authorization") is not None,
        "auth_ok": auth_ok,
        "fixture_header": headers.get("X-AOS-Fixture"),
        "cache_control": headers.get("Cache-Control"),
        "content_type": headers.get("Content-Type"),
    }
    with open(events, "a", encoding="utf-8") as f:
        f.write(json.dumps(row, sort_keys=True) + "\n")

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def authenticated(self):
        return (
            self.headers.get("Authorization") == expected_auth
            and self.headers.get("X-AOS-Fixture") == expected_header
        )

    def reject(self, key):
        log_event(self.command, key, self.headers, False)
        body = b"unauthorized\n"
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="aos-test"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        key = object_path(self.path)
        if not self.authenticated():
            self.reject(key)
            return
        path = disk_path(key)
        if not os.path.isfile(path):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        with open(path, "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        key = object_path(self.path)
        if not self.authenticated():
            self.reject(key)
            return
        log_event("HEAD", key, self.headers, True)
        path = disk_path(key)
        if not os.path.isfile(path):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(os.path.getsize(path)))
        self.end_headers()

    def do_PUT(self):
        key = object_path(self.path)
        if not self.authenticated():
            self.reject(key)
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        path = disk_path(key)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(body)
        log_event("PUT", key, self.headers, True)
        self.send_response(200)
        self.send_header("ETag", '"aos-http-auth-test"')
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, fmt, *args):
        return

ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
PY
  PYTHONUNBUFFERED=1 python3 /tmp/aos-http-auth-server.py "$http_port" "$http_root" "$http_events" \
    > /tmp/aos-http-auth-server.log 2>&1 &
  HTTP_AUTH_PID=$!
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if curl -sf "http://127.0.0.1:$http_port/health" >/dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "HTTP auth test server did not start"
  cat /tmp/aos-http-auth-server.log || true
  return 1
}
start_sftp_server() {
  mkdir -p /run/sshd /var/empty /root/.ssh
  grep -q '^sshd:' /etc/passwd || echo 'sshd:x:74:74:sshd:/var/empty:/sbin/nologin' >> /etc/passwd
  grep -q '^sshd:' /etc/group || echo 'sshd:x:74:' >> /etc/group
  ssh-keygen -q -t ed25519 -N "" -f /tmp/sftp-host-key
  ssh-keygen -q -t ed25519 -N "" -f /tmp/sftp-client-key
  cp /tmp/sftp-client-key.pub /tmp/sftp-authorized-keys
  chmod 600 /tmp/sftp-client-key /tmp/sftp-authorized-keys
  cat > /tmp/sshd_config << EOF
Port 2222
ListenAddress 127.0.0.1
HostKey /tmp/sftp-host-key
PidFile /tmp/sshd.pid
PermitRootLogin yes
AuthorizedKeysFile /tmp/sftp-authorized-keys
PasswordAuthentication no
ChallengeResponseAuthentication no
UsePAM no
StrictModes no
Subsystem sftp ${pkgs.openssh}/libexec/sftp-server
EOF
  ${pkgs.openssh}/sbin/sshd -D -e -f /tmp/sshd_config > /tmp/sshd.log 2>&1 &
  SSHD_PID=$!
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if ssh -i /tmp/sftp-client-key -p 2222 \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/tmp/known_hosts \
      -o BatchMode=yes root@127.0.0.1 true >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "sshd did not start"
  cat /tmp/sshd.log || true
  return 1
}
