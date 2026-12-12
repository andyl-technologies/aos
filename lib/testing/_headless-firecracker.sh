# Headless Firecracker VM test runner extracted from lib/testing/vm.nix.
# Parameterized via mkDerivation environment variables (ROOTFS, KERNEL,
# TEST_NAME, TEST_INPUT_IMG, VM_MEMORY_MIB, VM_VCPU_COUNT, VM_TIMEOUT,
# HOST_CPU_PIN, HOST_CPU_PIN_INDEX, AOS_TEST_DRIVER_PYTHONPATH, PYTHON3,
# TASKSET, TRUE_BIN).
set -eu

SERIAL_LOG="$TMPDIR/serial.log"
SERIAL_PIPE="$TMPDIR/serial.pipe"
FC_LOG="$TMPDIR/fc.log"
CONFIG="$TMPDIR/vm_config.json"

VMLINUX=$(ls "$KERNEL"/boot/vmlinux-* | head -1)
if [ -z "$VMLINUX" ]; then
  echo "ERROR: No vmlinux kernel image found in $KERNEL/boot/"
  exit 1
fi

PYTHONPATH="$AOS_TEST_DRIVER_PYTHONPATH" \
  "$PYTHON3" -m aos_test_driver.image_cache copy "$ROOTFS" rootfs.img
chmod u+w rootfs.img

echo "Kernel: $VMLINUX"
echo "Rootfs: rootfs.img ($(ls -lh rootfs.img | awk '{print $5}'))"
echo "Memory: $VM_MEMORY_MIB MiB"
ls -la /dev/kvm 2>/dev/null && echo "KVM: available" || echo "KVM: NOT available"

cat > "$CONFIG" << CFGEOF
{
  "boot-source": {
    "kernel_image_path": "$VMLINUX",
    "boot_args": "console=ttyS0 reboot=k panic=1 root=/dev/vda ro init=/init quiet"
  },
  "drives": [
    {
      "drive_id": "rootfs",
      "path_on_host": "$(pwd)/rootfs.img",
      "is_root_device": true,
      "is_read_only": false,
      "cache_type": "Unsafe",
      "io_engine": "Sync"
    },
    {
      "drive_id": "test-input",
      "path_on_host": "$TEST_INPUT_IMG",
      "is_root_device": false,
      "is_read_only": true
    }
  ],
  "machine-config": {
    "vcpu_count": $VM_VCPU_COUNT,
    "mem_size_mib": $VM_MEMORY_MIB,
    "smt": false,
    "track_dirty_pages": false,
    "huge_pages": "None"
  }
}
CFGEOF

unset LD_LIBRARY_PATH || true

echo "==> Launching Firecracker for test: $TEST_NAME"

rm -f "$SERIAL_PIPE"
mkfifo "$SERIAL_PIPE"
tee "$SERIAL_LOG" < "$SERIAL_PIPE" \
  | sed -u \
      -e 's/\r$//' \
      -e '/^[0-9][0-9][0-9][0-9]-[0-9].*\[anonymous-instance:/d' &
SERIAL_MIRROR_PID=$!

# Stop at the first CPU instead of triggering SIGPIPE under pipefail.
first_cpuinfo_field() {
  sed -n "/^$1[[:space:]]*:/ { s/^[^:]*:[[:space:]]*//; p; q; }" /proc/cpuinfo
}

set -- firecracker --no-api --config-file "$CONFIG"
if [ "$HOST_CPU_PIN" = "1" ]; then
  host_allowed=$(sed -n 's/^Cpus_allowed_list:[[:space:]]*//p' /proc/self/status)
  if [ -n "$HOST_CPU_PIN_INDEX" ]; then
    host_cpu="$HOST_CPU_PIN_INDEX"
  else
    host_cpu=$(printf '%s\n' "$host_allowed" | cut -d , -f 1 | cut -d - -f 1)
  fi
  test -n "$host_cpu"
  "$TASKSET" -c "$host_cpu" "$TRUE_BIN"
  host_model=$(first_cpuinfo_field 'model name')
  test -n "$host_model"
  host_family=$(first_cpuinfo_field 'cpu family')
  host_model_number=$(first_cpuinfo_field model)
  host_stepping=$(first_cpuinfo_field stepping)
  host_microcode=$(first_cpuinfo_field microcode)
  test -n "$host_family" && test -n "$host_model_number" && test -n "$host_stepping" && test -n "$host_microcode"
  host_boot_id=$(cat /proc/sys/kernel/random/boot_id)
  test -n "$host_boot_id"
  printf 'host_name=%s\nhost_boot_id=%s\nhost_cpu_model=%s\nhost_cpu_family=%s\nhost_cpu_model_number=%s\nhost_cpu_stepping=%s\nhost_cpu_microcode=%s\nhost_kernel_release=%s\nhost_allowed_cpus=%s\nhost_pinned_cpu=%s\n' \
    "$(uname -n)" "$host_boot_id" "$host_model" "$host_family" "$host_model_number" \
    "$host_stepping" "$host_microcode" "$(uname -r)" "$host_allowed" "$host_cpu" \
    > "$TMPDIR/host-reference.env"
  set -- "$TASKSET" -c "$host_cpu" "$@"
fi
if [ -n "$VM_TIMEOUT" ]; then
  set -- timeout --kill-after=5 "$VM_TIMEOUT" "$@"
fi

FC_EXIT=0
"$@" > "$SERIAL_PIPE" 2>"$FC_LOG" || FC_EXIT=$?
wait "$SERIAL_MIRROR_PID" 2>/dev/null || true

echo "Firecracker exited with code: $FC_EXIT"

if [ "$FC_EXIT" -eq 0 ] && ! grep -q "TEST_RESULT:FAIL" "$SERIAL_LOG" && grep -q "TEST_RESULT:PASS" "$SERIAL_LOG"; then
  echo ""
  echo "==> TEST PASSED: $TEST_NAME"
  mkdir -p "$out"
  cp "$SERIAL_LOG" "$out/serial.log"
  cp "$FC_LOG" "$out/fc.log" 2>/dev/null || true
  if [ "$HOST_CPU_PIN" = "1" ]; then
    cp "$TMPDIR/host-reference.env" "$out/host-reference.env"
  fi
  echo "PASS" > "$out/result"
elif grep -q "TEST_RESULT:FAIL" "$SERIAL_LOG"; then
  echo ""
  echo "==> TEST FAILED: $TEST_NAME"
  echo "--- serial.log ---"
  cat "$SERIAL_LOG"
  echo "--- fc.log ---"
  cat "$FC_LOG" 2>/dev/null || true
  exit 1
else
  echo ""
  echo "==> ERROR: No test result marker found in serial output"
  echo "--- serial.log ---"
  cat "$SERIAL_LOG"
  echo "--- fc.log ---"
  cat "$FC_LOG" 2>/dev/null || true
  exit 1
fi
