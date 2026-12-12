#!/bin/sh
# /init — PID 1 for headless Firecracker microVM test
# Mounts essential filesystems, runs the test, reports result via serial.

# PATH must be set BEFORE mount calls — kernel runs init with empty env.
# /usr/local/bin here is inside the generated Firecracker rootfs, not the
# host filesystem. It contains gcc/g++ wrappers that must shadow raw
# bootstrap tools.
export PATH="/usr/local/bin:@depPaths@:/bin:/usr/bin:/sbin:/usr/sbin"
export HOME=/tmp

# The VM compiler uses the same split libc outputs as the build stdenv.
export C_INCLUDE_PATH="@libcDev@/include"
export LIBRARY_PATH="@libc@/lib"
export LD_LIBRARY_PATH="@libc@/lib"

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run

# Run the test in a child shell, then capture its exit code. Placing a
# shell compound command directly on the left side of `||` suppresses
# errexit throughout that compound command, so failed assertions could
# otherwise fall through to TEST_RESULT:PASS.
mkdir -p /run/aos-test-input
mount -t ext4 -o ro /dev/vdb /run/aos-test-input || {
  echo 'TEST_RESULT:FAIL'
  sync
  reboot -f
}
cp /run/aos-test-input/test /run/aos-vm-test
chmod 0700 /run/aos-vm-test

test_result=0
@bashPkg@/bin/bash /run/aos-vm-test || test_result=$?

if [ "$test_result" -eq 0 ]; then
  echo 'TEST_RESULT:PASS'
else
  echo 'TEST_RESULT:FAIL'
fi

# Shut down via reboot(2) instead of SysRq 'b'. The previous
# `echo b > /proc/sysrq-trigger` is `emergency_restart()` — an
# immediate hard reset that skips every device .shutdown callback,
# including the 8250 UART's tx-FIFO drain. The trailing
# TEST_RESULT:PASS|FAIL line lives in that FIFO between the guest
# kernel and Firecracker's emulated UART; under heavy host CPU
# contention Firecracker's vmm thread may not be scheduled in the
# 200 ms grace before the reset, so the marker is lost and the
# host's post-mortem `grep TEST_RESULT:` lands in the "No test
# result marker found" branch — a flake that scales with host load.
#
# `reboot -f` (util-linux is in allDeps and already symlinked into
# /sbin) issues reboot(2) with LINUX_REBOOT_CMD_RESTART. The
# kernel runs the orderly restart path which drains tty/UART
# buffers as part of device_shutdown(); Firecracker still exits
# cleanly on the resulting KVM_EXIT_SYSTEM_EVENT. The pre-sync
# belts-and-braces filesystem buffers (not strictly needed for
# the marker, but free); the half-second sleep gives Firecracker
# extra slack on top of what reboot(2) provides.
sync
sleep 0.5
reboot -f
