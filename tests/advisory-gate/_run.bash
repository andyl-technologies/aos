# shellcheck shell=bash
# Hermetic advisory gate check script for tests/advisory-gate/default.nix.
# Source, vendor, database, and binary paths are bound by the Nix preamble.

repository="$TMPDIR/repository"
mkdir -p \
  "$repository/crates" \
  "$repository/pkgs/security" \
  "$repository/pkgs/db" \
  "$repository/pkgs/networking" \
  "$repository/pkgs/compression" \
  "$repository/security/advisories" \
  "$repository/tests/advisory-gate"
cp -R "$CRATES_SRC"/. "$repository/crates/"
cp "$OPENSSL_NIX" "$repository/pkgs/security/openssl.nix"
cp "$SQLITE_NIX" "$repository/pkgs/db/sqlite.nix"
cp "$LIBSSH2_NIX" "$repository/pkgs/networking/libssh2.nix"
cp "$LIBSSH2_ETM_PATCH" "$repository/pkgs/networking/libssh2-validate-etm-packet-length.patch"
cp "$LIBSSH2_SFTP_PATCH" "$repository/pkgs/networking/libssh2-clear-consumed-sftp-response.patch"
cp "$ZLIB_NIX" "$repository/pkgs/compression/zlib.nix"
cp "$DENY_TOML" "$repository/security/advisories/deny.toml"
cp "$EXCEPTIONS_JSON" "$repository/security/advisories/exceptions.json"
cp "$NATIVE_INVENTORY_JSON" "$repository/security/advisories/native-inventory.json"
cp "$SNAPSHOT_JSON" "$repository/security/advisories/snapshot.json"
cp "$TEST_LIBGIT2_SSH" "$repository/tests/advisory-gate/test_libgit2_ssh_command.py"
chmod -R u+w "$repository"

cd "$repository"
export AOS_CARGO_VENDOR="$CARGO_VENDOR"
python3 -m unittest discover -s tests/advisory-gate -p 'test_*.py'
export CARGO_HOME="$TMPDIR/cargo-home"
mkdir -p "$CARGO_HOME" .cargo
if [ -f "$CARGO_VENDOR/.cargo/config.toml" ]; then
  sed "s|@vendor@|$CARGO_VENDOR|g" "$CARGO_VENDOR/.cargo/config.toml" > .cargo/config.toml
else
  printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "%s"\n' \
    "$CARGO_VENDOR" > .cargo/config.toml
fi

export AOS_ADVISORY_DB_ROOT="$TMPDIR/advisory-databases"
mkdir -p "$AOS_ADVISORY_DB_ROOT"
cp -R "$RUSTSEC_DATABASE" "$AOS_ADVISORY_DB_ROOT/advisory-db-3157b0e258782691"
chmod -R u+w "$AOS_ADVISORY_DB_ROOT"

cargoReports=
for target in \
  x86_64-unknown-linux-gnu \
  aarch64-unknown-linux-gnu \
  x86_64-apple-darwin \
  aarch64-apple-darwin \
  wasm32-unknown-unknown
do
  report="$TMPDIR/cargo-deny-$target.jsonl"
  set +e
  cargo-deny -f json \
    --manifest-path crates/Cargo.toml \
    --config security/advisories/deny.toml \
    --target "$target" \
    --all-features \
    --offline \
    --locked \
    check advisories 2> "$report"
  status=$?
  set -e
  if [ "$status" -ne 0 ] && [ "$status" -ne 1 ]; then
    cat "$report" >&2
    exit "$status"
  fi
  if [ "$status" -eq 1 ] && [ ! -s "$report" ]; then
    echo "cargo-deny returned findings without a JSON report for $target" >&2
    exit 1
  fi
  cargoReports="$cargoReports --cargo-report $report"
done

if [ -f "$ACCACHE_VENDOR/.cargo/config.toml" ]; then
  sed "s|@vendor@|$ACCACHE_VENDOR|g" "$ACCACHE_VENDOR/.cargo/config.toml" > .cargo/config.toml
else
  printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "%s"\n' \
    "$ACCACHE_VENDOR" > .cargo/config.toml
fi

report="$TMPDIR/cargo-deny-accache.jsonl"
set +e
cargo-deny -f json \
  --manifest-path crates/accache/Cargo.toml \
  --config security/advisories/deny.toml \
  --target x86_64-unknown-linux-gnu \
  --all-features \
  --offline \
  --locked \
  check advisories 2> "$report"
status=$?
set -e
if [ "$status" -ne 0 ] && [ "$status" -ne 1 ]; then
  cat "$report" >&2
  exit "$status"
fi
cargoReports="$cargoReports --cargo-report $report"

# Run hermetically inside the cached Nix derivation so build results do
# not depend on wall-clock time. Live snapshot freshness and exception
# expiry against the current UTC date are enforced by
# `aos maintain advisory check` (or `aos-advisory-gate check --today`).
"$AOS_PKG/bin/aos-advisory-gate" check \
  --repository "$repository" \
  --snapshot security/advisories/snapshot.json \
  --exceptions security/advisories/exceptions.json \
  --native-inventory security/advisories/native-inventory.json \
  --lock crates/Cargo.lock \
  --lock crates/accache/Cargo.lock \
  --hermetic \
  $cargoReports

mkdir -p "$out"
printf 'PASS\n' > "$out/result"
