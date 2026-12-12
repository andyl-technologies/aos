# Static ELF, eBPF, and AArch64 cross-compile verification extracted from tests/build/_bazel-cross-and-dev.nix.
# Embedded via builtins.readFile after package and tool store path exports.

assert_static_elf() {
  bin="$1"
  test -x "$bin"
  if "$READELF" -l "$bin" | grep -Fq 'INTERP'; then
    echo "expected static ELF without PT_INTERP: $bin" >&2
    exit 1
  fi
  if "$READELF" -d "$bin" 2>/dev/null | grep -Fq '(NEEDED)'; then
    echo "expected static ELF without NEEDED entries: $bin" >&2
    exit 1
  fi
}

assert_static_elf "$CRUCIBLE_GUEST_PKG/bin/crucible-guest"
assert_static_elf "$NIX_STORE_PROVIDER_PKG/bin/aos-nix-store-provider"
assert_static_elf "$EBPF_LSM_PKG/bin/aos-ebpf-lsm-provider"
assert_static_elf "$EBPF_NET_PKG/bin/aos-ebpf-net-policy-provider"

"$CRUCIBLE_GUEST_PKG/bin/crucible-guest" --help > "$TMPDIR/crucible-guest.help"
grep -Fq 'verbs:' "$TMPDIR/crucible-guest.help"

if "$NIX_STORE_PROVIDER_PKG/bin/aos-nix-store-provider" --invalid-probe 2>"$TMPDIR/nix-store.err"; then
  echo "aos-nix-store-provider unexpectedly accepted invalid arguments" >&2
  exit 1
fi
test -s "$TMPDIR/nix-store.err"

assert_bpf_object() {
  obj="$1"
  test -f "$obj"
  "$READELF" -h "$obj" | grep -Fq 'Linux BPF'
  "$READELF" -S "$obj" | grep -Fq '.BTF'
  if "$READELF" -S "$obj" | grep -Fq '.debug_info'; then
    echo "expected DWARF stripped from eBPF object: $obj" >&2
    exit 1
  fi
}

assert_bpf_object "$EBPF_LSM_PKG/lib/bpf/aos-ebpf-lsm-task-audit.bpf.o"
assert_bpf_object "$EBPF_NET_PKG/lib/bpf/aos-ebpf-net-policy.bpf.o"

cat > "$TMPDIR/lsm-policy.json" <<'JSON'
{
  "version": 1,
  "name": "aos-lsm-task-audit",
  "programs": ["aos_lsm_file_mprotect"]
}
JSON
"$EBPF_LSM_PKG/libexec/aos-ebpf-lsm-loader" validate \
  --policy "$TMPDIR/lsm-policy.json" \
  --object "$EBPF_LSM_PKG/lib/bpf/aos-ebpf-lsm-task-audit.bpf.o"

cat > "$TMPDIR/net-policy.json" <<'JSON'
{
  "version": 1,
  "package": "sample",
  "mode": "private",
  "securityLabel": "aos-pkg-sample",
  "tcp": {"bind": [8000], "connect": [443]},
  "ebpf": {
    "identity": "aos-pkg-sample",
    "hooks": ["socket_bind", "socket_connect"],
    "tcp": {"bind": [8000], "connect": [443]}
  }
}
JSON
"$EBPF_NET_PKG/libexec/aos-ebpf-net-policy-loader" validate \
  --policy "$TMPDIR/net-policy.json" \
  --object "$EBPF_NET_PKG/lib/bpf/aos-ebpf-net-policy.bpf.o"

if [ -n "${CROSS_AARCH64_PACKAGES:-}" ]; then
  "$PYTHON3" "$VERIFY_CROSS_AARCH64_PY" "$CROSS_AARCH64_PACKAGES" "$READELF"
fi

mkdir -p "$out"
printf 'PASS\n' > "$out/result"
