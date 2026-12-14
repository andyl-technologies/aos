# ConnectRPC framing and real-build Nix DB helpers for RPC VM tests.
# Embedded by tests/vm/apm/rpc.nix after _aos-serve-helpers.bash.

write_rpc_server_config() {
  write_aos_server_config "max_concurrent_builds = 2"
}

write_octal_byte() {
  octal=$(printf '%03o' "$1")
  printf "\\$octal"
}

write_connect_json_request() {
  body="$1"
  out="$2"
  len=${#body}
  b1=$(((len >> 24) & 255))
  b2=$(((len >> 16) & 255))
  b3=$(((len >> 8) & 255))
  b4=$((len & 255))
  {
    printf '\000'
    write_octal_byte "$b1"
    write_octal_byte "$b2"
    write_octal_byte "$b3"
    write_octal_byte "$b4"
    printf '%s' "$body"
  } > "$out"
}

connect_json_payload() {
  "$TAIL_BIN" -c +6 "$1"
}

init_real_build_nix_db() {
  root="$1"
  export NIX_REMOTE=""
  export NIX_CONF_DIR=/tmp/nix-conf
  export LD_LIBRARY_PATH="${NIX_LIB_PATH}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  export AOS_NIX_STORE_DIR=/nix/store
  export AOS_NIX_STATE_DIR="$root/var/nix"

  rm -f "$root/var/nix/db/db.sqlite" \
    "$root/var/nix/db/db.sqlite-shm" \
    "$root/var/nix/db/db.sqlite-wal"
  mkdir -p /dev/pts
  mount -t devpts devpts /dev/pts 2>/dev/null || true
  mkdir -p "$NIX_CONF_DIR" "$root/var/nix/db" "$root/var/nix/gcroots"
  "$CAT_BIN" > "$NIX_CONF_DIR/nix.conf" << 'NIXCONF'
experimental-features = nix-command
sandbox = false
build-users-group =
max-build-log-size = 10485760
max-silent-time = 0
substituters =
timeout = 0
NIXCONF

  NIX_STORE_DIR=/nix/store NIX_STATE_DIR="$root/var/nix" \
    "$NIX_STORE_BIN" --init || true
  NIX_STORE_DIR=/nix/store NIX_STATE_DIR="$root/var/nix" \
    "$NIX_STORE_BIN" --load-db < /usr/lib/aos/nix-registration
}
