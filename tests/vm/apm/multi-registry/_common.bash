# Shared store DB initialization helper for multi-registry VM tests.
# Embedded by tests/vm/apm/multi_registry.nix before cross-containment and mirror tests.

init_store_db() {
  local dir="$1"
  "$SQLITE" "$dir/var/nix/db/db.sqlite" << 'SQL'
CREATE TABLE IF NOT EXISTS ValidPaths (
  id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
  path TEXT UNIQUE NOT NULL, hash TEXT NOT NULL,
  registrationTime INTEGER NOT NULL,
  deriver TEXT, narSize INTEGER, ultimate INTEGER, sigs TEXT, ca TEXT
);
CREATE TABLE IF NOT EXISTS Refs (
  referrer INTEGER NOT NULL, reference INTEGER NOT NULL,
  PRIMARY KEY (referrer, reference)
);
PRAGMA journal_mode=WAL;
SQL
  chmod 666 "$dir/var/nix/db/db.sqlite"
  chmod 666 "$dir/var/nix/db/db.sqlite-wal" 2>/dev/null || true
  chmod 666 "$dir/var/nix/db/db.sqlite-shm" 2>/dev/null || true
  chmod 777 "$dir/var/nix/db"
}
