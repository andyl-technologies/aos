# Terrane Quickstart

This quickstart runs an end-to-end local Terrane workflow in one temporary
directory: initializing a `file://` store, minting Ed25519 keys and capability
tokens, committing/branching/merging/tagging/checking out trees over a live
`terraned` gateway, compacting L0 WAL segments into an L1 Prolly catalog with
`terrane-compact`, endorsing and querying with `--selector`, recalling tainted
content, and running `terrane-gc --once`.

Every command below mirrors the live workflow qualified by
`checks.vm.terrane-end-to-end-services`
([`tests/vm/terrane-end-to-end-services.nix`](../../../tests/vm/terrane-end-to-end-services.nix)).

## 1. Build the Terrane suite

From the repository root inside `nix develop`:

```sh
aos-dev build package terrane
export PATH="$PWD/result/bin:$PATH"
```

Create a clean working directory:

```sh
WORK="$(mktemp -d)"
mkdir -p "$WORK/store" "$WORK/keys" "$WORK/tree-v1" "$WORK/tree-v2" "$WORK/pack-cache"
export TERRANE_PACK_CACHE="$WORK/pack-cache"
```

## 2. Initialize the store and mint signing keys

Initialize the local directory store (`init` runs the conditional-write startup
probe and writes `STORE` containing the store UUID and 32-hex `catalogId`), and
capture `CATALOG_ID`:

```sh
INIT_JSON="$(terrane init --store "file://$WORK/store" --json)"
CATALOG_ID="$(printf '%s' "$INIT_JSON" | jq -r .catalogId)"
printf '%s\n' "$INIT_JSON"
```

Generate four distinct 32-byte Ed25519 seed files (mode `0600`) for the
issuer, Snapshot authority, Timestamp authority, and a QA endorser. Any tool
that writes 32 random bytes (or 64 lowercase hex characters) works; here is a
short Python snippet using standard `os.urandom`:

```sh
python3 - "$WORK/keys" <<'PY'
import os, pathlib, sys
root = pathlib.Path(sys.argv[1])
for name in ("issuer.key", "snapshot.key", "timestamp.key", "qa-endorser.key"):
    p = root / name
    p.write_bytes(os.urandom(32))
    os.chmod(p, 0o600)
PY
```

## 3. Issue and attenuate capability tokens

Issue an admin token bundle with `origin` claims (`writer_id=admin`, `env=dev`)
and an explicit `wal/admin=commit` grant. The output file is created mode
`0600` (`terrane` refuses token bundles readable by group or others):

```sh
NOW="$(date +%s)"
EXPIRES="$((NOW + 7200))"

ADMIN_TOK_JSON="$(terrane token issue \
  --domain public \
  --subject admin \
  --grant '**=read,fork,commit,tag,admin' \
  --grant 'wal/admin=commit' \
  --claim 'writer_id=admin' \
  --claim 'env=dev' \
  --expires "$EXPIRES" \
  --key "$WORK/keys/issuer.key" \
  --output "$WORK/keys/admin.tok" \
  --json)"

ISSUER_PUB="$(printf '%s' "$ADMIN_TOK_JSON" | jq -r .issuer)"
terrane token show "$WORK/keys/admin.tok" --json
```

Derive a read-only token offline with a shorter expiry and a provenance caveat
requiring `origin.env=dev`:

```sh
terrane token attenuate "$WORK/keys/admin.tok" \
  --domain public \
  --grant '**=read' \
  --before "$((NOW + 3600))" \
  --provenance 'origin.env=dev' \
  --output "$WORK/keys/readonly.tok" \
  --json
```

## 4. Commit, branch, merge, tag, and check out locally

Populate a sample tree and commit it directly to the local `file://` store:

```sh
printf 'hello terrane\n' > "$WORK/tree-v1/hello.txt"
mkdir -p "$WORK/tree-v1/bin"
printf '#!/bin/sh\necho ok\n' > "$WORK/tree-v1/bin/run.sh"
chmod 0755 "$WORK/tree-v1/bin/run.sh"
ln -s ../hello.txt "$WORK/tree-v1/bin/link"

C1="$(terrane commit \
  --store "file://$WORK/store" \
  --token "$WORK/keys/admin.tok" \
  --ref heads/main \
  --message 'initial commit' \
  "$WORK/tree-v1" \
  --json | jq -r .commit)"
```

Inspect status and history, fork a branch, make divergent edits, merge, tag,
and check out:

```sh
terrane status --store "file://$WORK/store" --ref heads/main --json
terrane log --store "file://$WORK/store" heads/main --json

terrane fork \
  --store "file://$WORK/store" \
  --token "$WORK/keys/admin.tok" \
  --from heads/main \
  heads/feature --json

cp -a "$WORK/tree-v1/." "$WORK/tree-v2/"
printf 'feature addition\n' > "$WORK/tree-v2/feature.txt"
terrane commit \
  --store "file://$WORK/store" \
  --token "$WORK/keys/admin.tok" \
  --ref heads/feature \
  --message 'add feature.txt' \
  "$WORK/tree-v2" --json

terrane merge \
  --store "file://$WORK/store" \
  --token "$WORK/keys/admin.tok" \
  --ref heads/main \
  --message 'merge feature into main' \
  heads/feature --json

terrane tag \
  --store "file://$WORK/store" \
  --token "$WORK/keys/admin.tok" \
  v1.0 heads/main --json

terrane checkout \
  --store "file://$WORK/store" \
  tags/v1.0 "$WORK/checked-out"
ls -la "$WORK/checked-out" "$WORK/checked-out/bin"
```

## 5. Run L0-to-L1 compaction with `terrane-compact`

Derive the public keys for `snapshot.key`, `timestamp.key`, and
`qa-endorser.key` (using `terrane token issue` into a scratch file or any
Ed25519 tool; the `.issuer` field of `terrane token issue --json` prints the
64-hex public key of `--key`):

```sh
pub_of() {
  terrane token issue \
    --domain public --subject pubcheck --grant '**=read' \
    --expires "$EXPIRES" --key "$1" --output "$WORK/keys/.tmp.tok" --json \
    | jq -r .issuer
  rm -f "$WORK/keys/.tmp.tok"
}

SNAP_PUB="$(pub_of "$WORK/keys/snapshot.key")"
TS_PUB="$(pub_of "$WORK/keys/timestamp.key")"
QA_PUB="$(pub_of "$WORK/keys/qa-endorser.key")"
```

Compact the L0 WAL segments into L1 Prolly multimap shards, Hotcache, signed
`Snapshot`, and signed `Timestamp`:

```sh
terrane-compact \
  --store "file://$WORK/store" \
  --domain public \
  --issuer-key "$ISSUER_PUB" \
  --snapshot-key-file "$WORK/keys/snapshot.key" \
  --ts-key-file "$WORK/keys/timestamp.key" \
  --once
```

`terrane-compact` opens the store strictly in `OpenMode::CreateSwap` (it never
deletes objects) and installs `terrane_compact_profile()` `TSYNC` seccomp-bpf
on Linux.

## 6. Start `terraned` and query over HTTP

Write a minimal `/etc/terrane/config.toml`-format configuration (camelCase keys
with strict unknown-field rejection). For local experimentation without TLS,
omit `tlsCert`/`tlsKey`; for production and HTTP/2 (`h2`), supply a CA-signed
leaf certificate (`CA:FALSE` with `SAN=IP:127.0.0.1,DNS:localhost`):

```sh
cat > "$WORK/terraned.toml" <<EOF
issuers = ["$ISSUER_PUB"]

[[tiers]]
kind = "directory"
location = "file://$WORK/store"
home = true

[gateway]
address = "127.0.0.1:18443"
maxPack = 134217728

[catalog]
catalogId = "$CATALOG_ID"
snapshotKeys = ["$SNAP_PUB"]
tsKeys = ["$TS_PUB"]
compactLeaseTerm = 300
compactLeaseMargin = 30

[[catalog.quorumRules]]
labelKey = "qa"
labelValue = "passed"
authorizedEndorsers = ["$QA_PUB"]
threshold = 1
EOF

TERRANE_REFRESH_INTERVAL_SECS=2 terraned --config "$WORK/terraned.toml" &
TERRANED_PID=$!
```

Verify `/healthz`, `/metrics`, and existence-hiding `404` on unauthenticated
domain routes:

```sh
curl -fsS http://127.0.0.1:18443/healthz
curl -fsS http://127.0.0.1:18443/metrics | head -n 10
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18443/v1/public/catalog/refs/heads/main
# prints 404
```

Read with the attenuated read-only token (which carries the `origin.env=dev`
provenance caveat):

```sh
# Succeeds when --selector matches the caveat:
terrane log \
  --store http://127.0.0.1:18443 \
  --token "$WORK/keys/readonly.tok" \
  --selector 'tier:1:origin.env=dev' \
  heads/main --json
```

(When using TLS with a local CA, replace `http://` with `https://` and export
`SSL_CERT_FILE=/path/to/ca.pem`.)

## 7. Endorse, select by quorum, and recall

Publish a QA endorsement bound to `heads/main` and query using an
`endorsed.qa=passed` selector:

```sh
terrane endorse \
  --store "file://$WORK/store" \
  --token "$WORK/keys/admin.tok" \
  --label 'qa=passed' \
  --key "$WORK/keys/qa-endorser.key" \
  --expires "$EXPIRES" \
  heads/main --json

terrane status \
  --store "file://$WORK/store" \
  --ref heads/main \
  --selector 'tier:1:endorsed.qa=passed' --json
```

Now publish a content recall against a commit digest and verify that reads
immediately fail closed (`target: null`):

```sh
terrane recall content \
  --store "file://$WORK/store" \
  --token "$WORK/keys/admin.tok" \
  --reason 'quickstart-demo-recall' \
  "$C1" --json
```

## 8. Run one catalog garbage-collection pass

Run a single `terrane-gc` cycle in `--dry-run` mode first, then live:

```sh
terrane-gc --fs-root "$WORK/store" --dry-run --once
terrane-gc --fs-root "$WORK/store" --once
```

`terrane-gc` is the sole program that opens the store in `OpenMode::ReadWrite`
with delete privileges. Newly unreachable objects are never deleted immediately:
they are tombstoned after `timing.grace` (default `86400` s = 24 hours) and
only removed after a second mark past grace.

Stop the local gateway and clean up:

```sh
kill "$TERRANED_PID"
wait "$TERRANED_PID" || true
rm -rf "$WORK"
```

## Next steps

- Read [Trees and refs](trees-and-refs.md) for branching, three-way merge
  policies, and `push`/`pull`.
- Read [Tokens and provenance](tokens-and-provenance.md) for cross-domain
  `promote`, token revocation, and freshness modes.
- Read [Mounts and host cache](mounts-and-cache.md) to mount trees with FUSE
  7.40 passthrough or composefs.
- Read [Services and protocol surfaces](services-and-surfaces.md) to configure
  Terrane declaratively on an AOS host with `modules/services/terrane.nix`.
