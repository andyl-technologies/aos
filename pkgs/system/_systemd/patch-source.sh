# Source tree patching phase for systemd.
# Sourced by the mkDerivation builder shell (POSIX sh) after unpacking so
# patchShebangs from stdenv/setup.sh remains available.
: "${AOS_LIBSECCOMP:?}" "${AOS_KMOD:?}"

nativePython=$(command -v python3)

# kernel-install and its complete plugin set live with ukify in the
# tools output. Preserve administrator overrides in /etc/kernel.
test "$(grep -Fc '"/usr/lib/kernel/install.d"' src/kernel-install/kernel-install.c)" -eq 1
sed -i \
  "s|\"/usr/lib/kernel/install.d\"|\"$tools/lib/kernel/install.d\"|" \
  src/kernel-install/kernel-install.c

# libseccomp is loaded on demand, so DT_NEEDED-based RPATH shrinking
# cannot retain its search directory. Bind the loader to the AOS
# library explicitly so syscall filters work without host libraries.
test "$(grep -Fc '"libseccomp.so.2"' src/shared/seccomp-util.c)" -eq 1
sed -i \
  "s|\"libseccomp.so.2\"|\"${AOS_LIBSECCOMP}/lib/libseccomp.so.2\"|" \
  src/shared/seccomp-util.c

# Configure executes helpers such as git-setup.sh directly. Bind
# their interpreters through the standard build-environment helper.
patchShebangs .

# Preserve Python shebang pinning for non-executable sources too.
for f in $(find . -type f -name '*.py'); do
  if head -1 "$f" | grep -q '^#!'; then
    sed -i "1s|#!/usr/bin/env python3|#!$nativePython|" "$f"
    sed -i "1s|#!/usr/bin/python3|#!$nativePython|" "$f"
  fi
done

# linux/vm_sockets.h needs struct sockaddr/sa_family_t from sys/socket.h.
# glibc 2.39's linux/vm_sockets.h doesn't include it automatically.
sed -i 's|#include <linux/vm_sockets.h>|#include <sys/socket.h>\n#include <linux/vm_sockets.h>|' \
  src/basic/socket-util.h

# Rewrite hardcoded binary paths that don't have a meson
# `-D<tool>-path=` equivalent.
sed -i "s|/sbin/modprobe|${AOS_KMOD}/sbin/modprobe|g" units/modprobe@.service
sed -i "s|/usr/lib/systemd/catalog/|$out/lib/systemd/catalog/|g" \
  src/libsystemd/sd-journal/catalog.c

# Replace DEFAULT_PATH macros with the Nix store bin path.
# systemd uses these to resolve bare names in ExecStart= (e.g.
# systemd-tmpfiles, udevadm, journalctl).  Upstream defaults to
# /usr/{,local/}{s,}bin which don't exist on AOS.
# (Same approach as NixOS: single $out/bin, no FHS paths.)
sed -i \
  -e 's|#define DEFAULT_PATH_WITH_FULL_SBIN .*|#define DEFAULT_PATH_WITH_FULL_SBIN "'"$out"'/bin:'"$out"'/lib/systemd"|' \
  -e 's|#define DEFAULT_PATH_WITH_LOCAL_SBIN .*|#define DEFAULT_PATH_WITH_LOCAL_SBIN DEFAULT_PATH_WITH_FULL_SBIN|' \
  -e 's|#define DEFAULT_PATH_WITHOUT_SBIN .*|#define DEFAULT_PATH_WITHOUT_SBIN DEFAULT_PATH_WITH_FULL_SBIN|' \
  -e 's|#define DEFAULT_PATH_COMPAT .*|#define DEFAULT_PATH_COMPAT DEFAULT_PATH_WITH_FULL_SBIN|' \
  src/basic/path-util.h
