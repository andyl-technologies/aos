# Git pack and thin-delta performance validation VM test.
# Embedded by tests/vm/apm/registry_validation.nix.

run_pack_delta_perf() {
  set -e
  now_ns() {
    date +%s%N
  }

  metric() {
    name="$1"
    value="$2"
    echo "REGISTRY_PERF_METRIC $name=$value"
  }

  mkdir -p /tmp/perf-src/packages
  cd /tmp/perf-src
  git init --object-format=sha256
  git config user.name "VM Test"
  git config user.email "vm@example.com"
  for i in $(seq 1 80); do
    dir=$(printf "packages/%02d" "$i")
    mkdir -p "$dir"
    printf 'name = "pkg-%02d"\nversion = "1.0.0"\n' "$i" > "$dir/pkg.toml"
  done
  git add -A
  git commit -m "release 1"
  V1=$(git rev-parse HEAD)

  start=$(now_ns)
  git pack-objects --revs /tmp/full-pack << EOF
$V1
EOF
  end=$(now_ns)
  FULL_NAME=$(ls /tmp/full-pack-*.pack | head -1)
  metric full_pack_bytes "$(wc -c < "$FULL_NAME")"
  metric full_pack_ns "$((end - start))"

  git clone --bare /tmp/perf-src /tmp/perf-consumer.git

  for i in $(seq 1 80); do
    printf 'name = "pkg-%02d"\nversion = "1.0.1"\n' "$i" > "packages/$(printf "%02d" "$i")/pkg.toml"
  done
  git add -A
  git commit -m "release 2"
  V2=$(git rev-parse HEAD)

  start=$(now_ns)
  {
    echo "$V2"
    echo "^$V1"
  } | git pack-objects --thin --stdout > /tmp/delta.pack
  end=$(now_ns)
  metric thin_delta_bytes "$(wc -c < /tmp/delta.pack)"
  metric thin_delta_ns "$((end - start))"

  start=$(now_ns)
  zstd -q -f /tmp/delta.pack -o /tmp/delta.pack.zst
  end=$(now_ns)
  metric zstd_delta_bytes "$(wc -c < /tmp/delta.pack.zst)"
  metric zstd_ns "$((end - start))"

  start=$(now_ns)
  zstd -q -d -f /tmp/delta.pack.zst -o /tmp/delta.unpack
  git -C /tmp/perf-consumer.git index-pack --fix-thin --stdin < /tmp/delta.unpack
  end=$(now_ns)
  metric reconstruct_ns "$((end - start))"
  git -C /tmp/perf-consumer.git cat-file -e "$V2^{commit}"

  echo "registry pack/delta perf validation passed"
}
