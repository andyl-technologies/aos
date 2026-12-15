# Terrane Quickstart

This guide has two parts:

- **Part 1 (2 minutes)** runs a complete local workflow against a plain
  directory store — **no keys, no tokens, no config files, and no daemons**.
- **Part 2 (5 minutes, optional)** sets up a signed store with capability
  tokens, an HTTPS `terraned` gateway, compaction, QA endorsements, an
  emergency recall, and garbage collection.

## Prerequisites

From the repository root inside `nix develop` (or direnv), build the Terrane
suite and put it on `PATH`:

```sh
aos-dev build package terrane
export PATH="$PWD/result/bin:$PATH"
```

Part 2 also uses `openssl`, `jq`, and `curl`.

---

## Part 1: Local quickstart (zero daemons, zero keys)

Create a temporary workspace with a store folder and a sample directory to
snapshot:

```sh
WORK="$(mktemp -d)"
mkdir -p "$WORK/store" "$WORK/app/bin"

printf 'hello terrane\n' > "$WORK/app/README.md"
printf '#!/bin/sh\necho ok\n' > "$WORK/app/bin/run.sh"
chmod 0755 "$WORK/app/bin/run.sh"
ln -s ../README.md "$WORK/app/bin/readme-link"
```

### 1. Initialize the store and commit a directory

`terrane init` prepares the directory (or S3/GCS bucket) as a Terrane store.
`terrane commit` chunks and deduplicates the files and records a signed commit
on `heads/main`:

```sh
terrane init --store "file://$WORK/store"

terrane commit \
  --store "file://$WORK/store" \
  --ref heads/main \
  --message "initial snapshot" \
  "$WORK/app"
```

Example output:

```text
initialized store file:///tmp/.../store (uuid=...)
committed blake3:... on heads/main (wal_seq=1)
```

Inspect the current head and commit history:

```sh
terrane status --store "file://$WORK/store" --ref heads/main
terrane log --store "file://$WORK/store" heads/main
```

### 2. Branch, edit, diff, and merge

Fork a new branch, add a file, commit to the branch, diff against `heads/main`,
and merge back:

```sh
terrane fork \
  --store "file://$WORK/store" \
  --from heads/main \
  heads/experiment

printf 'v2 notes\n' > "$WORK/app/notes.txt"

terrane commit \
  --store "file://$WORK/store" \
  --ref heads/experiment \
  --message "add notes" \
  "$WORK/app"

terrane diff --store "file://$WORK/store" heads/main heads/experiment
# prints: A notes.txt

terrane merge \
  --store "file://$WORK/store" \
  --ref heads/main \
  --message "merge experiment" \
  heads/experiment
```

Only the new `notes.txt` chunk and updated directory metadata are written; the
existing files in `bin/` and `README.md` are reused without re-uploading.

### 3. Tag and check out (full tree or a single subdirectory)

Create an immutable tag (`terrane tag` adds the `tags/` prefix automatically)
and check out either the entire tree or just the `bin/` subdirectory using
`:subdir` view syntax:

```sh
terrane tag --store "file://$WORK/store" v1.0 heads/main

# Check out the full release tree:
terrane checkout --store "file://$WORK/store" tags/v1.0 "$WORK/out"
ls -la "$WORK/out" "$WORK/out/bin"

# Or check out only the bin/ subdirectory:
terrane checkout --store "file://$WORK/store" tags/v1.0:bin "$WORK/out-bin"
ls -la "$WORK/out-bin"
```

Notice that `bin/run.sh` keeps its executable bit (`0755`) and `bin/readme-link`
stays a symlink.

### 4. Sync to a second store

Replicate your branches and tags to another store with `terrane push`. Here we
push to a second local directory, and the exact same command works with an
`s3://` or `gs://` bucket URL:

```sh
mkdir -p "$WORK/remote"
terrane init --store "file://$WORK/remote"

terrane push \
  --store "file://$WORK/store" \
  "file://$WORK/remote" \
  heads/main tags/v1.0

terrane status --store "file://$WORK/remote" --ref tags/v1.0
```

Clean up Part 1 if you are stopping here:

```sh
rm -rf "$WORK"
```

---

## Part 2: Shared HTTPS gateway, tokens, compaction, approvals, recalls, and GC (optional)

When multiple teams, CI runners, or hosts share a store, put `terraned` in front
of the bucket and enable signed capability tokens, periodic compaction, and
garbage collection.

> **Why a fresh store directory?** Direct local writes in Part 1 use an
> ephemeral self-signed key so you can start without setup. `terrane-compact`
> and `terraned` only accept writes signed by tokens from a configured issuer
> key, so Part 2 starts from a clean store with explicit keys.

### 1. Initialize a store, signing keys, and local TLS certificates

`terrane` enforces `https://` for gateways (plaintext `http://` is rejected).
Create a fresh workspace, initialize the store, generate four distinct 32-byte
Ed25519 signing seeds (issuer, Snapshot authority, Timestamp authority, and QA
endorser), and mint a temporary local CA and leaf certificate (`CA:FALSE` with
`SAN=IP:127.0.0.1,DNS:localhost`):

```sh
WORK="$(mktemp -d)"
mkdir -p "$WORK/store" "$WORK/keys" "$WORK/tls" "$WORK/tree" "$WORK/pack-cache"
export TERRANE_PACK_CACHE="$WORK/pack-cache"

INIT_JSON="$(terrane init --store "file://$WORK/store" --json)"
CATALOG_ID="$(printf '%s' "$INIT_JSON" | jq -r .catalogId)"

for name in issuer snapshot timestamp qa-endorser; do
  openssl rand -out "$WORK/keys/$name.key" 32
  chmod 0600 "$WORK/keys/$name.key"
done

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$WORK/tls/ca.key" -out "$WORK/tls/ca.pem" \
  -days 1 -subj "/CN=Terrane Quickstart CA" 2>/dev/null

openssl req -newkey rsa:2048 -nodes \
  -keyout "$WORK/tls/server.key" -out "$WORK/tls/server.csr" \
  -subj "/CN=localhost" 2>/dev/null

cat > "$WORK/tls/ext.cnf" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,DNS:localhost
EOF

openssl x509 -req -in "$WORK/tls/server.csr" \
  -CA "$WORK/tls/ca.pem" -CAkey "$WORK/tls/ca.key" -CAcreateserial \
  -out "$WORK/tls/server.pem" -days 1 -extfile "$WORK/tls/ext.cnf" 2>/dev/null
chmod 0600 "$WORK/tls/server.key"
```

### 2. Issue an admin token and derive a read-only token offline

Issue a root token with origin claims (`writer_id=admin`, `env=dev`) and
attenuate it offline into a read-only token restricted to artifacts originating
from `origin.env=dev`. Token files are always mode `0600`:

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

terrane token attenuate "$WORK/keys/admin.tok" \
  --domain public \
  --grant '**=read' \
  --before "$((NOW + 3600))" \
  --provenance 'origin.env=dev' \
  --output "$WORK/keys/readonly.tok" \
  --json
```

Extract the 64-hex public keys of the snapshot, timestamp, and QA endorser
seeds for the gateway configuration:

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

### 3. Start the `terraned` HTTPS gateway

Write a minimal gateway configuration with one QA approval rule (`qa=passed`,
threshold 1) and start `terraned`:

```sh
cat > "$WORK/terraned.toml" <<EOF
issuers = ["$ISSUER_PUB"]

[[tiers]]
kind = "directory"
location = "file://$WORK/store"
home = true

[gateway]
address = "127.0.0.1:18443"
tlsCert = "$WORK/tls/server.pem"
tlsKey = "$WORK/tls/server.key"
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

TERRANE_REFRESH_INTERVAL_SECS=1 terraned --config "$WORK/terraned.toml" &
TERRANED_PID=$!

export SSL_CERT_FILE="$WORK/tls/ca.pem"
```

Verify health and confirm that unauthenticated domain routes return an
existence-hiding `404`:

```sh
curl -fsS --cacert "$WORK/tls/ca.pem" https://127.0.0.1:18443/healthz
curl -s --cacert "$WORK/tls/ca.pem" -o /dev/null -w '%{http_code}\n' \
  https://127.0.0.1:18443/v1/public/catalog/refs/heads/main
# prints: 404
```

### 4. Commit over HTTPS, compact, and read with the read-only token

Commit a directory through `terraned`, run one `terrane-compact` pass to fold
the write log into an indexed snapshot, and read back with `readonly.tok`:

```sh
printf 'hello terrane\n' > "$WORK/tree/README.md"

C1="$(terrane commit \
  --store https://127.0.0.1:18443 \
  --token "$WORK/keys/admin.tok" \
  --ref heads/main \
  --message 'initial commit' \
  "$WORK/tree" \
  --json | jq -r .commit)"

terrane-compact \
  --store "file://$WORK/store" \
  --domain public \
  --issuer-key "$ISSUER_PUB" \
  --snapshot-key-file "$WORK/keys/snapshot.key" \
  --ts-key-file "$WORK/keys/timestamp.key" \
  --once

sleep 2

terrane log \
  --store https://127.0.0.1:18443 \
  --token "$WORK/keys/readonly.tok" \
  --selector 'tier:1:origin.env=dev' \
  heads/main --json

terrane checkout \
  --store https://127.0.0.1:18443 \
  --token "$WORK/keys/readonly.tok" \
  --selector 'tier:1:origin.env=dev' \
  heads/main "$WORK/checked-out"
```

### 5. Endorse, filter by approval, and recall

Publish a QA endorsement on `heads/main`, verify that a selector requiring
`endorsed.qa=passed` resolves the commit, then recall `$C1` and confirm reads
immediately fail closed (`"target": null`):

```sh
terrane endorse \
  --store https://127.0.0.1:18443 \
  --token "$WORK/keys/admin.tok" \
  --label 'qa=passed' \
  --key "$WORK/keys/qa-endorser.key" \
  --expires "$EXPIRES" \
  heads/main --json

sleep 2

terrane status \
  --store https://127.0.0.1:18443 \
  --token "$WORK/keys/readonly.tok" \
  --ref heads/main \
  --selector 'tier:1:origin.env=dev,endorsed.qa=passed' --json

terrane recall content \
  --store https://127.0.0.1:18443 \
  --token "$WORK/keys/admin.tok" \
  --reason 'quickstart-demo-recall' \
  "$C1" --json

sleep 2

terrane status \
  --store https://127.0.0.1:18443 \
  --token "$WORK/keys/readonly.tok" \
  --ref heads/main \
  --selector 'tier:1:origin.env=dev' --json
```

### 6. Run a garbage-collection check and clean up

Run one dry-run `terrane-gc` pass to inspect live and orphan counts (omit
`--dry-run` in production; `terrane-gc` holds a short store lease while running
and never deletes newly unreachable objects until after the configured grace
period):

```sh
terrane-gc --fs-root "$WORK/store" --dry-run --once
```

Stop `terraned` and remove the temporary directory:

```sh
kill "$TERRANED_PID"
wait "$TERRANED_PID" || true
rm -rf "$WORK"
```

## Next steps

- **Work with trees daily**: [Trees and refs](trees-and-refs.md) covers
  branching, three-way merge conflict policies, `diff`, `blame`, and `push`/`pull`.
- **Mount trees instead of checking them out**: [Mounts and host cache](mounts-and-cache.md)
  compares `checkout`, FUSE mounts, composefs images, and writable mounts.
- **Set up team access and approvals**: [Tokens and provenance](tokens-and-provenance.md)
  covers private domains, token attenuation, cross-domain `promote`, and recalls.
- **Deploy on AOS or expose OCI/REAPI/Actions/Nix caches**:
  [Services and protocol surfaces](services-and-surfaces.md) covers
  `modules/services/terrane.nix` and `[[exposures]]`.
