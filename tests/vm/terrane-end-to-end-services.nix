##! Headless Firecracker KVM end-to-end service & protocol qualification test.
##!
##! Exercises real multi-process Terrane production workflows over loopback TLS:
##!   1. Live `terraned` with real TLS certificate (`rustls`, ALPN `h2`/`http/1.1`),
##!      `[catalog]` Snapshot/Timestamp verification keys & QA quorum rule, and
##!      opt-in Nix/REAPI/OCI/Actions protocol surfaces backed by `FsStore`
##!   2. Full `terrane` CLI workflow over `https://` (`SSL_CERT_FILE`):
##!      `init` (`catalogId`), `token issue --claim`, `token attenuate --provenance`,
##!      `token show` (0600 enforcement), `commit`, `status`, `log`, `diff`, `tag`,
##!      `fork`, `merge`, `checkout`, plus negative auth checks (404 existence
##!      hiding and read-only token write refusal)
##!   3. Live `terrane-compact --once` L0 WAL -> L1 Prolly multimap compaction +
##!      authenticated `GET /v1/public/catalog/_manifest` (`200`) + `endorse` ->
##!      `--selector` resolution -> `promote` -> `recall` deny-overrides &
##!      blocked recall laundering
##!   4. Live `terrane-job` multi-shard map + mid-shard forced failure + durable
##!      `ns = "jobs"` WAL `CursorRecord` checkpoint auto-resume + `--fold --into`
##!   5. Live `terrane-gc --once` reclaiming aged unpaired orphan files while
##!      preserving reachable public commits and cross-domain `private/team -> public`
##!      pack references
##!   6. Built `pkgs.terrane-edge-dist` WebAssembly + Worker JS bundle audit
{
  testing,
  pkgs,
}:
testing.mkVMTest {
  name = "terrane-end-to-end-services";
  memory = 1024;
  rootfsDeps = [
    pkgs.terrane
    pkgs.terrane-edge-dist
    pkgs.openssl
    pkgs.iproute2
    pkgs.curl
    pkgs.coreutils
    pkgs.python3
  ];
  testScript = ''
    set -eu

    ${pkgs.iproute2}/sbin/ip link set lo up

    ${pkgs.python3}/bin/python3 - <<'PY'
    import json
    import os
    import pathlib
    import signal
    import socket
    import stat
    import subprocess
    import tempfile
    import time

    TERRANE_BIN = "${pkgs.terrane}/bin"
    EDGE_DIST = pathlib.Path("${pkgs.terrane-edge-dist}")
    OPENSSL_BIN = "${pkgs.openssl}/bin/openssl"
    CURL_BIN = "${pkgs.curl}/bin/curl"

    WORK = pathlib.Path("/tmp/terrane-e2e")
    STORE_DIR = WORK / "store"
    TLS_DIR = WORK / "tls"
    KEYS_DIR = WORK / "keys"
    for d in (WORK, STORE_DIR, TLS_DIR, KEYS_DIR):
        d.mkdir(parents=True, exist_ok=True)

    def ed25519_pub_hex(seed_bytes):
        pkcs8_der = bytes.fromhex("302e020100300506032b657004220420") + seed_bytes
        with tempfile.NamedTemporaryFile() as f:
            f.write(pkcs8_der)
            f.flush()
            pub_der = subprocess.check_output(
                [OPENSSL_BIN, "pkey", "-inform", "DER", "-in", f.name, "-pubout", "-outform", "DER"]
            )
        return pub_der[-32:].hex()

    # 1. Generate a real two-tier EC PKI (root CA + leaf server cert with SAN)
    # so rustls/webpki accepts the server cert (webpki rejects CA:TRUE as leaf).
    ca_cert_path = TLS_DIR / "ca.pem"
    ca_key_path = TLS_DIR / "ca.key"
    ca_cfg = TLS_DIR / "ca.cnf"
    ca_cfg.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "x509_extensions=v3_ca\n"
        "prompt=no\n"
        "[dn]\n"
        "CN=Terrane VM Test CA\n"
        "[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n"
    )
    subprocess.run(
        [
            OPENSSL_BIN, "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", str(ca_key_path), "-out", str(ca_cert_path),
            "-days", "2", "-nodes", "-config", str(ca_cfg),
        ],
        check=True,
        capture_output=True,
    )

    cert_path = TLS_DIR / "server.pem"
    key_path = TLS_DIR / "server.key"
    csr_path = TLS_DIR / "server.csr"
    leaf_cfg = TLS_DIR / "leaf.cnf"
    leaf_cfg.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "prompt=no\n"
        "[dn]\n"
        "CN=localhost\n"
        "[v3_leaf]\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
    )
    subprocess.run(
        [
            OPENSSL_BIN, "req", "-new", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", str(key_path), "-out", str(csr_path),
            "-nodes", "-config", str(leaf_cfg),
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            OPENSSL_BIN, "x509", "-req", "-in", str(csr_path),
            "-CA", str(ca_cert_path), "-CAkey", str(ca_key_path), "-CAcreateserial",
            "-out", str(cert_path), "-days", "2",
            "-extfile", str(leaf_cfg), "-extensions", "v3_leaf",
        ],
        check=True,
        capture_output=True,
    )

    PACK_CACHE = WORK / "pack-cache"

    def run_terrane(*args, extra_env=None, check=True):
        env = os.environ.copy()
        env["SSL_CERT_FILE"] = str(ca_cert_path)
        env["TERRANE_PACK_CACHE"] = str(PACK_CACHE)
        if extra_env:
            env.update(extra_env)
        res = subprocess.run(
            [f"{TERRANE_BIN}/terrane", *args],
            capture_output=True,
            text=True,
            env=env,
        )
        if check and res.returncode != 0:
            raise RuntimeError(
                f"terrane {args} failed ({res.returncode}): stdout={res.stdout!r} stderr={res.stderr!r}"
            )
        return res

    # Initialize FsStore and mint distinct Ed25519 issuer, Snapshot, Timestamp, and QA endorser keys.
    store_url = f"file://{STORE_DIR}"
    init_res = json.loads(run_terrane("init", "--store", store_url, "--json").stdout)
    assert init_res["initialized"] is True, init_res
    catalog_id = init_res["catalogId"]
    assert len(catalog_id) == 32, init_res

    issuer_seed = KEYS_DIR / "issuer.key"
    snapshot_seed = KEYS_DIR / "snapshot.key"
    ts_seed = KEYS_DIR / "timestamp.key"
    endorser_seed = KEYS_DIR / "qa-endorser.key"
    for p, start in (
        (issuer_seed, 1),
        (snapshot_seed, 33),
        (ts_seed, 65),
        (endorser_seed, 97),
    ):
        p.write_bytes(bytes(range(start, start + 32)))
        os.chmod(p, 0o600)

    snapshot_pub_hex = ed25519_pub_hex(snapshot_seed.read_bytes())
    ts_pub_hex = ed25519_pub_hex(ts_seed.read_bytes())
    endorser_pub_hex = ed25519_pub_hex(endorser_seed.read_bytes())

    now_ts = int(time.time())
    admin_bundle = WORK / "admin.tok"
    issued = json.loads(
        run_terrane(
            "token", "issue",
            "--domain", "public",
            "--subject", "vm-admin",
            "--grant", "**=read,fork,commit,tag,admin",
            "--grant", "wal/vm-admin=commit",
            "--claim", "writer_id=vm-admin",
            "--claim", "env=vm",
            "--expires", str(now_ts + 7200),
            "--key", str(issuer_seed),
            "--output", str(admin_bundle),
            "--json",
        ).stdout
    )
    assert stat.S_IMODE(os.stat(admin_bundle).st_mode) == 0o600
    assert issued["id"].startswith("blake3:"), issued
    issuer_pub_hex = issued["issuer"]
    assert len(issuer_pub_hex) == 64, issued

    shown = json.loads(run_terrane("token", "show", str(admin_bundle), "--json").stdout)
    assert shown["subject"] == "vm-admin", shown
    assert shown["grants"], shown
    assert len(shown["claims"]) == 2, shown

    ro_bundle = WORK / "readonly.tok"
    run_terrane(
        "token", "attenuate", str(admin_bundle),
        "--domain", "public",
        "--grant", "**=read",
        "--before", str(now_ts + 3600),
        "--provenance", "origin.env=vm",
        "--output", str(ro_bundle),
        "--json",
    )
    assert stat.S_IMODE(os.stat(ro_bundle).st_mode) == 0o600
    ro_shown = json.loads(run_terrane("token", "show", str(ro_bundle), "--json").stdout)
    assert any(c.get("kind") == "provenance" for c in ro_shown["caveats"]), ro_shown

    # Bootstrap genesis L1 manifest + signed Snapshot + Timestamp + Hotcache via terrane-compact --once
    # with a short 2s lease so step 3 also exercises live lease takeover (epoch 1 -> epoch 2).
    genesis_compact_at = time.monotonic()
    genesis_compact = subprocess.run(
        [
            f"{TERRANE_BIN}/terrane-compact",
            "--store", store_url,
            "--domain", "public",
            "--issuer-key", issuer_pub_hex,
            "--snapshot-key-file", str(snapshot_seed),
            "--ts-key-file", str(ts_seed),
            "--lease-term", "2",
            "--lease-margin", "1",
            "--once",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "compacted=true" in genesis_compact.stderr, genesis_compact.stderr

    # 2. Boot live TLS terraned with [catalog] verification keys, QA quorum rule, and opt-in exposures.
    gw_cfg = WORK / "terraned.toml"
    gw_cfg.write_text(
        f'issuers = ["{issuer_pub_hex}"]\n'
        'ipcDir = "/tmp/terrane-e2e/ipc"\n'
        "\n"
        "[[tiers]]\n"
        'kind = "directory"\n'
        f'location = "{store_url}"\n'
        "home = true\n"
        "\n"
        "[[exposures]]\n"
        'view = "heads/surface/nix"\n'
        'domain = "public"\n'
        'surface = "nix"\n'
        'endpoint = "https://127.0.0.1:18443/nix"\n'
        'reader = "following"\n'
        'writer = "manual"\n'
        f'tokenFile = "{admin_bundle}"\n'
        "\n"
        "[[exposures]]\n"
        'view = "heads/surface/reapi"\n'
        'domain = "public"\n'
        'surface = "reapi"\n'
        'endpoint = "https://127.0.0.1:18443/reapi"\n'
        'reader = "following"\n'
        'writer = "manual"\n'
        f'tokenFile = "{admin_bundle}"\n'
        "\n"
        "[[exposures]]\n"
        'view = "heads/surface/oci"\n'
        'domain = "public"\n'
        'surface = "oci"\n'
        'endpoint = "https://127.0.0.1:18443/oci"\n'
        'reader = "following"\n'
        'writer = "manual"\n'
        f'tokenFile = "{admin_bundle}"\n'
        "\n"
        "[[exposures]]\n"
        'view = "heads/surface/actions"\n'
        'domain = "public"\n'
        'surface = "actions"\n'
        'endpoint = "https://127.0.0.1:18443/actions"\n'
        'reader = "following"\n'
        'writer = "manual"\n'
        f'tokenFile = "{admin_bundle}"\n'
        "\n"
        "[gateway]\n"
        'address = "127.0.0.1:18443"\n'
        f'tlsCert = "{cert_path}"\n'
        f'tlsKey = "{key_path}"\n'
        "maxPack = 134217728\n"
        "\n"
        "[catalog]\n"
        f'catalogId = "{catalog_id}"\n'
        f'snapshotKeys = ["{snapshot_pub_hex}"]\n'
        f'tsKeys = ["{ts_pub_hex}"]\n'
        "compactLeaseTerm = 300\n"
        "compactLeaseMargin = 30\n"
        "\n"
        "[[catalog.quorumRules]]\n"
        'labelKey = "qa"\n'
        'labelValue = "passed"\n'
        f'authorizedEndorsers = ["{endorser_pub_hex}"]\n'
        "threshold = 1\n"
    )
    terraned_env = os.environ.copy()
    terraned_env["TERRANE_REFRESH_INTERVAL_SECS"] = "1"
    terraned_proc = subprocess.Popen(
        [f"{TERRANE_BIN}/terraned", "--config", str(gw_cfg)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=terraned_env,
    )
    try:
        terraned_ready = False
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if terraned_proc.poll() is not None:
                out, err = terraned_proc.communicate()
                raise RuntimeError(f"terraned exited early ({terraned_proc.returncode}): {out!r} {err!r}")
            try:
                with socket.create_connection(("127.0.0.1", 18443), timeout=0.5):
                    terraned_ready = True
                    break
            except OSError:
                time.sleep(0.05)
        assert terraned_ready, "timed out waiting for terraned to listen on 127.0.0.1:18443"

        gw_url = "https://127.0.0.1:18443"

        # Verify TLS + HTTP/2 ALPN negotiation: GET /v1/store -> 200, unauthenticated
        # catalog lookup -> 404 existence hiding (Terrane.Wire.Gateway).
        store_probe = subprocess.run(
            [
                CURL_BIN, "-sS", "--http2", "--cacert", str(ca_cert_path),
                "-o", "/dev/null", "-w", "%{http_code} %{http_version}",
                f"{gw_url}/v1/store",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        store_code, http_ver = store_probe.split()
        assert store_code == "200", f"expected 200 on public /v1/store, got {store_probe}"
        assert http_ver == "2", f"expected HTTP/2 ALPN negotiation on TLS terraned, got {store_probe}"

        unauth_cat = subprocess.run(
            [
                CURL_BIN, "-sS", "--http2", "--cacert", str(ca_cert_path),
                "-o", "/dev/null", "-w", "%{http_code}",
                f"{gw_url}/v1/public/catalog/refs/heads/main",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        assert unauth_cat == "404", f"expected 404 on unauthenticated catalog route, got {unauth_cat}"

        # Verify protocol surfaces respond over TLS HTTP/2 and reject unauthenticated writes.
        for surface_path in ("/nix-cache-info", "/v2/"):
            code = subprocess.run(
                [CURL_BIN, "-sS", "--http2", "--cacert", str(ca_cert_path), "-o", "/dev/null", "-w", "%{http_code}", f"{gw_url}{surface_path}"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            assert code == "200", (surface_path, code)

        grpc_empty_req = WORK / "grpc-empty.bin"
        grpc_empty_req.write_bytes(b"\x00\x00\x00\x00\x00")
        reapi_hdrs = WORK / "reapi-caps.hdr"
        reapi_body = WORK / "reapi-caps.bin"
        reapi_caps_probe = subprocess.run(
            [
                CURL_BIN, "-sS", "--http2", "--cacert", str(ca_cert_path),
                "-X", "POST", "-H", "Content-Type: application/grpc",
                "--data-binary", f"@{grpc_empty_req}",
                "-D", str(reapi_hdrs), "-o", str(reapi_body),
                "-w", "%{http_code} %{http_version}",
                f"{gw_url}/build.bazel.remote.execution.v2.Capabilities/GetCapabilities",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        reapi_code, reapi_ver = reapi_caps_probe.split()
        reapi_hdr_text = reapi_hdrs.read_text().lower()
        assert reapi_code == "200" and reapi_ver == "2", (reapi_caps_probe, reapi_hdr_text)
        assert "grpc-status: 0" in reapi_hdr_text, reapi_hdr_text
        assert len(reapi_body.read_bytes()) > 5, "empty GetCapabilities gRPC payload"

        reapi_unauth_hdrs = WORK / "reapi-unauth.hdr"
        subprocess.run(
            [
                CURL_BIN, "-sS", "--http2", "--cacert", str(ca_cert_path),
                "-X", "POST", "-H", "Content-Type: application/grpc",
                "--data-binary", f"@{grpc_empty_req}",
                "-D", str(reapi_unauth_hdrs), "-o", "/dev/null",
                f"{gw_url}/build.bazel.remote.execution.v2.ContentAddressableStorage/BatchUpdateBlobs",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        assert "grpc-status: 16" in reapi_unauth_hdrs.read_text().lower(), reapi_unauth_hdrs.read_text()

        for method, surface_path in (
            ("PUT", "/00000000000000000000000000000000.narinfo"),
            ("POST", "/v2/library/app/blobs/uploads/"),
            ("POST", "/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry"),
        ):
            code = subprocess.run(
                [
                    CURL_BIN, "-sS", "--http2", "-X", method,
                    "--cacert", str(ca_cert_path),
                    "-H", "Content-Type: application/json", "-d", "{}",
                    "-o", "/dev/null", "-w", "%{http_code}",
                    f"{gw_url}{surface_path}",
                ],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            assert code == "401", (method, surface_path, code)

        # Full CLI workflow over live HTTPS terraned (L0 WAL appends + catalog queries).
        tree1 = WORK / "tree1"
        (tree1 / "dir").mkdir(parents=True)
        (tree1 / "a.txt").write_text("alpha\n")
        (tree1 / "dir" / "b.txt").write_text("beta\n")

        c1 = json.loads(
            run_terrane(
                "commit", "--store", gw_url, "--token", str(admin_bundle),
                "--ref", "heads/main", "--message", "first-https-commit",
                str(tree1), "--json",
            ).stdout
        )
        assert c1["seq"] == 1, c1

        # Read-only attenuated token MUST be refused on write.
        ro_write = run_terrane(
            "commit", "--store", gw_url, "--token", str(ro_bundle),
            "--ref", "heads/main", "--message", "forbidden-write",
            str(tree1), "--json",
            check=False,
        )
        assert ro_write.returncode != 0, "read-only token unexpectedly permitted commit"

        tree2 = WORK / "tree2"
        (tree2 / "dir").mkdir(parents=True)
        (tree2 / "a.txt").write_text("alpha-v2\n")
        (tree2 / "dir" / "b.txt").write_text("beta\n")
        (tree2 / "c.txt").write_text("gamma\n")

        c2 = json.loads(
            run_terrane(
                "commit", "--store", gw_url, "--token", str(admin_bundle),
                "--ref", "heads/main", "--message", "second-https-commit",
                str(tree2), "--json",
            ).stdout
        )
        assert c2["seq"] == 2, c2

        # Provenance-caveated ro_bundle MUST be refused when no matching selector is supplied.
        ro_unsel = run_terrane(
            "log", "--store", gw_url, "--token", str(ro_bundle), "heads/main", "--json",
            check=False,
        )
        assert ro_unsel.returncode != 0, "provenance-caveated token unexpectedly succeeded without matching --selector"

        ro_sel = "tier:1:origin.env=vm"
        log_out = json.loads(
            run_terrane(
                "log", "--store", gw_url, "--token", str(ro_bundle),
                "--selector", ro_sel, "heads/main", "--json",
            ).stdout
        )
        assert len(log_out["commits"]) == 2, log_out
        assert {row["commit"] for row in log_out["commits"]} == {c1["commit"], c2["commit"]}, log_out

        run_terrane("tag", "--store", gw_url, "--token", str(admin_bundle), "v1.0", "heads/main", "--json")
        run_terrane(
            "fork", "--store", gw_url, "--token", str(admin_bundle),
            "--from", "heads/main", "heads/feature", "--json",
        )

        for ref_name in ("heads/main", "heads/feature", "tags/v1.0"):
            st_out = json.loads(
                run_terrane(
                    "status", "--store", gw_url, "--token", str(ro_bundle),
                    "--selector", ro_sel, "--ref", ref_name, "--json",
                ).stdout
            )
            assert st_out["target"] == c2["commit"], (ref_name, st_out)

        # Diverge heads/feature and heads/main with non-conflicting files, then three-way merge.
        tree_feat = WORK / "tree-feat"
        (tree_feat / "dir").mkdir(parents=True)
        (tree_feat / "a.txt").write_text("alpha-v2\n")
        (tree_feat / "dir" / "b.txt").write_text("beta\n")
        (tree_feat / "c.txt").write_text("gamma\n")
        (tree_feat / "feature.txt").write_text("from-feature\n")
        run_terrane(
            "commit", "--store", gw_url, "--token", str(admin_bundle),
            "--ref", "heads/feature", "--message", "feature-commit",
            str(tree_feat), "--json",
        )

        tree_main = WORK / "tree-main"
        (tree_main / "dir").mkdir(parents=True)
        (tree_main / "a.txt").write_text("alpha-v2\n")
        (tree_main / "dir" / "b.txt").write_text("beta\n")
        (tree_main / "c.txt").write_text("gamma\n")
        (tree_main / "main-only.txt").write_text("from-main\n")
        run_terrane(
            "commit", "--store", gw_url, "--token", str(admin_bundle),
            "--ref", "heads/main", "--message", "main-diverge-commit",
            str(tree_main), "--json",
        )

        merged = json.loads(
            run_terrane(
                "merge", "--store", gw_url, "--token", str(admin_bundle),
                "--ref", "heads/main", "--message", "merge-feature-into-main",
                "heads/feature", "--json",
            ).stdout
        )
        assert merged["commit"] != c2["commit"], merged

        merged_checkout = WORK / "checkout-https-merged"
        run_terrane(
            "checkout", "--store", gw_url, "--token", str(ro_bundle),
            "--selector", ro_sel, "heads/main", str(merged_checkout),
        )
        assert (merged_checkout / "a.txt").read_text() == "alpha-v2\n"
        assert (merged_checkout / "dir" / "b.txt").read_text() == "beta\n"
        assert (merged_checkout / "c.txt").read_text() == "gamma\n"
        assert (merged_checkout / "feature.txt").read_text() == "from-feature\n"
        assert (merged_checkout / "main-only.txt").read_text() == "from-main\n"

        # Verify /healthz (JSON) and /metrics (Prometheus text) outside /v1/.
        healthz = json.loads(
            subprocess.run(
                [CURL_BIN, "-sSf", "--cacert", str(ca_cert_path), f"{gw_url}/healthz"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        )
        assert healthz["status"] == "ok", healthz
        assert healthz["packs"] >= 2 and healthz["wal_segments"] >= 4, healthz

        metrics_body = subprocess.run(
            [CURL_BIN, "-sSf", "--cacert", str(ca_cert_path), f"{gw_url}/metrics"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        assert "terrane_gateway_requests_total" in metrics_body, metrics_body
        assert "terrane_surface_requests_total" in metrics_body, metrics_body

        # 3. Live terrane-compact --once -> L1 manifest + Snapshot + Timestamp + Hotcache!
        # Wait past the 2s genesis lease term + 1s margin so a fresh compactor takes over cleanly.
        wait_remaining = (genesis_compact_at + 3.5) - time.monotonic()
        if wait_remaining > 0:
            time.sleep(wait_remaining)
        compact_res = subprocess.run(
            [
                f"{TERRANE_BIN}/terrane-compact",
                "--store", store_url,
                "--domain", "public",
                "--issuer-key", issuer_pub_hex,
                "--snapshot-key-file", str(snapshot_seed),
                "--ts-key-file", str(ts_seed),
                "--once",
            ],
            capture_output=True,
            text=True,
        )
        assert compact_res.returncode == 0, f"terrane-compact failed: stdout={compact_res.stdout!r} stderr={compact_res.stderr!r}"
        assert "completed Terrane compaction tick" in compact_res.stderr, compact_res.stderr
        assert "compacted=true" in compact_res.stderr, compact_res.stderr

        # Wait for terraned refresh_from_store to observe the L1 manifest via GET /v1/public/catalog/_manifest.
        manifest_seen = False
        manifest_deadline = time.monotonic() + 10.0
        while time.monotonic() < manifest_deadline:
            st_l1 = json.loads(
                run_terrane(
                    "status", "--store", gw_url, "--token", str(ro_bundle),
                    "--selector", ro_sel, "--ref", "heads/main", "--json",
                ).stdout
            )
            if st_l1.get("manifest") is not None and st_l1["manifest"]["seq"] >= 2:
                manifest_seen = True
                break
            time.sleep(0.25)
        assert manifest_seen, "terraned did not serve L1 manifest via GET /v1/public/catalog/_manifest"

        # Provenance: endorse heads/main with QA quorum key and resolve via --selector!
        endorsed = json.loads(
            run_terrane(
                "endorse", "heads/main",
                "--label", "qa=passed",
                "--key", str(endorser_seed),
                "--expires", str(now_ts + 7200),
                "--store", gw_url,
                "--token", str(admin_bundle),
                "--json",
            ).stdout
        )
        assert endorsed["id"].startswith("blake3:"), endorsed

        sel_status = json.loads(
            run_terrane(
                "status", "--store", gw_url, "--token", str(admin_bundle),
                "--ref", "heads/main",
                "--selector", "tier:1:endorsed.qa=passed",
                "--json",
            ).stdout
        )
        assert sel_status["target"] == merged["commit"], sel_status

        # Cross-domain promotion + recall deny-overrides + blocked recall laundering.
        priv_tree = WORK / "priv-tree"
        priv_tree.mkdir(parents=True)
        (priv_tree / "release.txt").write_text("promoted-artifact\n")
        priv_c = json.loads(
            run_terrane(
                "commit", "--store", store_url, "--domain", "team",
                "--ref", "heads/release", "--message", "team-release",
                str(priv_tree), "--json",
            ).stdout
        )
        promoted = json.loads(
            run_terrane(
                "promote", "heads/release",
                "--domain", "team", "--into", "public", "--target", "heads/promoted",
                "--store", store_url, "--json",
            ).stdout
        )
        assert promoted["promoted"] == priv_c["commit"], promoted

        # Recall a private staging commit and verify recall blocks promotion laundering.
        tainted_tree = WORK / "tainted-tree"
        tainted_tree.mkdir(parents=True)
        (tainted_tree / "bad.txt").write_text("recalled-payload\n")
        tainted_c = json.loads(
            run_terrane(
                "commit", "--store", store_url, "--domain", "team",
                "--ref", "heads/tainted", "--message", "tainted-build",
                str(tainted_tree), "--json",
            ).stdout
        )
        recall_res = json.loads(
            run_terrane(
                "recall", "content", tainted_c["commit"],
                "--domain", "team", "--reason", "cve-block-test",
                "--store", store_url, "--json",
            ).stdout
        )
        assert recall_res["kind"] == "content", recall_res

        tainted_st = json.loads(
            run_terrane(
                "status", "--store", store_url, "--domain", "team",
                "--ref", "heads/tainted", "--json",
            ).stdout
        )
        assert tainted_st["target"] is None, f"recalled commit remained visible: {tainted_st}"

        launder = run_terrane(
            "promote", "heads/tainted",
            "--domain", "team", "--into", "public", "--target", "heads/laundered",
            "--store", store_url, "--json",
            check=False,
        )
        assert launder.returncode != 0, "promote unexpectedly laundered a recalled commit"

        # Verify terrane diff and cold-cache checkout over TLS gateway.
        gw_diff = json.loads(
            run_terrane(
                "diff", "--store", gw_url, "--token", str(ro_bundle),
                c1["commit"], c2["commit"], "--json",
            ).stdout
        )
        assert gw_diff["changes"], gw_diff

        for pack_file in (PACK_CACHE / "public").glob("*.pack"):
            pack_file.unlink()
        cold_checkout = WORK / "checkout-https-cold"
        run_terrane(
            "checkout", "--store", gw_url, "--token", str(ro_bundle),
            "--selector", ro_sel, "tags/v1.0", str(cold_checkout),
        )
        assert (cold_checkout / "a.txt").read_text() == "alpha-v2\n"
        assert (cold_checkout / "dir" / "b.txt").read_text() == "beta\n"
        assert (cold_checkout / "c.txt").read_text() == "gamma\n"

        # Multi-replica refresh_from_store: write a WAL commit directly to the backing store.
        tree3 = WORK / "tree3"
        tree3.mkdir(parents=True)
        (tree3 / "replica.txt").write_text("from-peer-replica\n")
        c3 = json.loads(
            run_terrane(
                "commit", "--store", store_url, "--token", str(admin_bundle),
                "--ref", "heads/replica2", "--message", "peer-replica-write",
                str(tree3), "--json",
            ).stdout
        )
        refreshed = False
        refresh_deadline = time.monotonic() + 10.0
        while time.monotonic() < refresh_deadline:
            st = json.loads(
                run_terrane(
                    "status", "--store", gw_url, "--token", str(ro_bundle),
                    "--selector", ro_sel, "--ref", "heads/replica2", "--json",
                ).stdout
            )
            if st["target"] == c3["commit"]:
                refreshed = True
                break
            time.sleep(0.25)
        assert refreshed, "terraned periodic refresh_from_store did not pick up peer WAL write"
    finally:
        if terraned_proc.poll() is None:
            terraned_proc.send_signal(signal.SIGTERM)
        out, err = terraned_proc.communicate(timeout=10)
        assert terraned_proc.returncode == 0, f"terraned exit={terraned_proc.returncode} out={out!r} err={err!r}"

    # 4. Live terrane-job multi-shard map, forced mid-shard failure, ns="jobs" WAL checkpoint resume, and fold.
    job_store = WORK / "job-store"
    job_store_url = f"file://{job_store}"
    run_terrane("init", "--store", job_store_url, "--json")
    job_src = WORK / "job-src"
    job_src.mkdir(parents=True)
    for name in ("k1", "k2", "k3", "k4"):
        (job_src / name).write_text(f"val-{name}\n")
    job_base = json.loads(
        run_terrane(
            "commit", "--store", job_store_url, "--ref", "heads/base",
            "--message", "job-base", str(job_src), "--json",
        ).stdout
    )["commit"]

    worker_script = WORK / "flaky-worker.py"
    fail_marker = WORK / "failed-once"
    worker_log = WORK / "worker-keys.log"
    worker_script.write_text(
        "import os, pathlib, sys\n"
        "key = os.environ['TERRANE_KEY']\n"
        f"marker = pathlib.Path({str(fail_marker)!r})\n"
        f"log = pathlib.Path({str(worker_log)!r})\n"
        "if key == 'k2' and not marker.exists():\n"
        "    marker.write_text('tripped')\n"
        "    sys.exit(42)\n"
        "with log.open('a') as f:\n"
        "    f.write(f'{key}\\n')\n"
    )
    os.chmod(worker_script, 0o755)

    first_shard0 = subprocess.run(
        [
            f"{TERRANE_BIN}/terrane-job", "--store", job_store_url,
            "--job", "demo", "--base", job_base, "--shards", "2", "--shard", "0",
            "--key-file", str(issuer_seed), "--",
            "${pkgs.python3}/bin/python3", str(worker_script),
        ],
        capture_output=True,
        text=True,
    )
    assert first_shard0.returncode != 0, (first_shard0.returncode, first_shard0.stdout, first_shard0.stderr)
    assert "saved cursor 1" in first_shard0.stderr, first_shard0.stderr
    assert fail_marker.exists()

    resumed_shard0 = json.loads(
        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane-job", "--store", job_store_url,
                "--job", "demo", "--base", job_base, "--shards", "2", "--shard", "0",
                "--key-file", str(issuer_seed), "--json", "--",
                "${pkgs.python3}/bin/python3", str(worker_script),
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    assert resumed_shard0["cursor"] == 2, resumed_shard0

    shard1 = json.loads(
        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane-job", "--store", job_store_url,
                "--job", "demo", "--base", job_base, "--shards", "2", "--shard", "1",
                "--key-file", str(issuer_seed), "--json", "--",
                "${pkgs.python3}/bin/python3", str(worker_script),
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    assert shard1["cursor"] == 2, shard1

    folded = json.loads(
        subprocess.run(
            [
                f"{TERRANE_BIN}/terrane-job", "--store", job_store_url,
                "--job", "demo", "--base", job_base, "--shards", "2",
                "--fold", "--into", "heads/folded", "--key-file", str(issuer_seed), "--json",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )
    assert folded["totalShards"] == 2 and folded["into"] == "heads/folded", folded
    assert worker_log.read_text().splitlines() == ["k1", "k2", "k3", "k4"], worker_log.read_text()

    # 5. Live terrane-gc --once: reclaim aged unpaired orphan pack/index while
    #    preserving all live public + private/team WAL/L1 packs.
    packs_root = STORE_DIR / "objects" / "d_public" / "d_packs"
    orphan_dir = packs_root / "d_aa"
    orphan_dir.mkdir(parents=True, exist_ok=True)
    orphan_pack = orphan_dir / ("f_" + "a" * 64 + "-" + "b" * 32 + ".pack.obj")
    orphan_pack.write_bytes(b"orphaned-pack-without-index")
    orphan_idx = orphan_dir / ("f_" + "a" * 64 + "-" + "c" * 32 + ".idx.obj")
    orphan_idx.write_bytes(b"orphaned-index-without-pack")
    aged = time.time() - 100000
    os.utime(orphan_pack, (aged, aged))
    os.utime(orphan_idx, (aged, aged))

    gc_res = subprocess.run(
        [f"{TERRANE_BIN}/terrane-gc", "--fs-root", str(STORE_DIR), "--once"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "completed Terrane catalog GC cycle" in gc_res.stderr, gc_res.stderr
    assert "orphan_files=2" in gc_res.stderr, gc_res.stderr
    assert "packs_tombstoned=0" in gc_res.stderr, gc_res.stderr
    assert not orphan_idx.exists(), "terrane-gc failed to delete unpaired aged .idx file"
    tombstone = (
        STORE_DIR / "objects" / "d_gc" / "d_trash" / "d_public"
        / ("f_" + "a" * 64 + "-" + "b" * 32 + ".obj")
    )
    assert tombstone.is_file(), f"terrane-gc failed to tombstone unpaired aged .pack at {tombstone}"

    team_status = json.loads(
        run_terrane(
            "status", "--store", store_url, "--domain", "team",
            "--ref", "heads/release", "--json",
        ).stdout
    )
    assert team_status["target"] == priv_c["commit"], team_status

    post_gc_out = WORK / "post-gc-checkout"
    run_terrane("checkout", "--store", store_url, "heads/main", str(post_gc_out))
    assert (post_gc_out / "a.txt").read_text() == "alpha-v2\n"
    assert (post_gc_out / "c.txt").read_text() == "gamma\n"
    assert (post_gc_out / "feature.txt").read_text() == "from-feature\n"
    assert (post_gc_out / "main-only.txt").read_text() == "from-main\n"

    # 6. Audit the built pkgs.terrane-edge-dist WebAssembly + Cloudflare Worker ES module bundle.
    wasm_path = EDGE_DIST / "index.wasm"
    shim_path = EDGE_DIST / "shim.mjs"
    assert wasm_path.is_file(), f"missing index.wasm in {EDGE_DIST}"
    assert shim_path.is_file(), f"missing shim.mjs in {EDGE_DIST}"
    wasm_bytes = wasm_path.read_bytes()
    assert wasm_bytes[:8] == b"\x00asm\x01\x00\x00\x00", wasm_bytes[:8]
    assert len(wasm_bytes) > 1024, len(wasm_bytes)
    shim_text = shim_path.read_text()
    assert "shim_default as default" in shim_text or "export default" in shim_text, "shim.mjs missing default Worker export"

    print("terrane end-to-end services VM qualification passed")
    PY
  '';
}
