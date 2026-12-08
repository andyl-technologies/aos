# Populate the initrd directory skeleton, runtime Nix closure, udev rules,
# /bin symlinks, kernel modules (shared with the retained kernel output), and
# early firmware. Invoked via $CONFIG_SHELL by _initrd-builder.nix.
set -euo pipefail

: "${AOS_REGISTRATION:?}" "${AOS_SYSTEMD:?}" "${AOS_KERNEL_MODULE_TREE:?}" \
  "${AOS_KERNEL_RELEASE:?}" "${AOS_KMOD:?}" "${AOS_SHARE_KERNEL_MODULES_SH:?}"

echo "==> Assembling AOS systemd initrd"

# Copy exactly the same realized closure that the guest registers.
cp "${AOS_REGISTRATION}/store-paths" closure-paths
echo "    $(wc -l < closure-paths) unique store paths in initrd closure"

# ── 1. Directory skeleton ───────────────────────────────────────
mkdir -p root/bin
mkdir -p root/sbin
mkdir -p root/etc/systemd/system
mkdir -p root/etc/modules-load.d
mkdir -p root/lib/systemd/system
mkdir -p root/lib/systemd/system-generators
mkdir -p root/lib/aos
printf 'aos.config-bundle/v1\n' > root/lib/aos/configuration-capabilities
mkdir -p root/lib/modules
mkdir -p root/nix/store
mkdir -p root/proc root/sys root/dev root/run root/tmp root/sysroot root/var
mkdir -p -m 700 root/root

# /usr -> . so /usr/lib/<...> paths resolve to /lib/<...>. systemd
# and several helpers synthesise /usr paths internally.
ln -s . root/usr

# /sbin/init is systemd itself. The kernel also looks for
# /init at the archive root (rdinit=/init defaults), so a
# missing top-level /init makes the kernel silently skip the
# initramfs with "check access for rdinit=/init failed: -2,
# ignoring" and boot straight from root=. Symlink it too.
ln -sfn "${AOS_SYSTEMD}/lib/systemd/systemd" root/sbin/init
ln -sfn "${AOS_SYSTEMD}/lib/systemd/systemd" root/init

# ── 2. Copy the full runtime closures of all initrd packages ────
total=$(wc -l < closure-paths)
count=0
while IFS= read -r p; do
  count=$((count + 1))
  if [ $((count % 50)) -eq 0 ] || [ "$count" -eq "$total" ]; then
    printf '    [%d/%d] %s\n' "$count" "$total" "$(basename "$p")"
  fi
  cp -a "$p" "root$p"
done < closure-paths

# udev only searches its configured vendor directory plus the
# conventional /etc and /run override directories. Dependencies
# such as device-mapper install rules beneath their own immutable
# prefixes, so collect those rules into the initrd's vendor view.
# Without 10-dm.rules/13-dm-disk.rules, veritysetup can create
# /dev/dm-0 while systemd waits forever for dev-mapper-root.device.
mkdir -p root/lib/udev/rules.d
for rules_dir in root/nix/store/*/lib/udev/rules.d; do
  [ -d "$rules_dir" ] || continue
  for rule in "$rules_dir"/*.rules; do
    [ -e "$rule" ] || continue
    name=$(basename "$rule")
    target="/${rule#root/}"
    if [ -e "root/lib/udev/rules.d/$name" ]; then
      echo "initrd-builder: duplicate udev rule $name" >&2
      exit 1
    fi
    ln -s "$target" "root/lib/udev/rules.d/$name"
  done
done

# ── 3. Short /bin symlinks for the binaries we need by name ────
while IFS='	' read -r src_bin bin_name; do
  [ -n "$bin_name" ] || continue
  ln -sfn "$src_bin" "root/bin/$bin_name"
done <<EOF
${AOS_INITRD_BINARIES:-}
EOF

# ── 4. Kernel modules ──────────────────────────────────────────
if [ -d "${AOS_KERNEL_MODULE_TREE}" ]; then
  mkdir -p "root/lib/modules/${AOS_KERNEL_RELEASE}"
  cp -a "${AOS_KERNEL_MODULE_TREE}/." "root/lib/modules/${AOS_KERNEL_RELEASE}/"
  find root/lib/modules -type d -exec chmod u+w {} +
else
  echo "initrd-builder: selected kernel module tree ${AOS_KERNEL_MODULE_TREE} not found" >&2
  exit 1
fi

for package in ${AOS_KERNEL_MODULE_PACKAGES:-}; do
  if [ ! -d "$package/lib/modules" ]; then
    echo "initrd-builder: external module package $package has no module tree" >&2
    exit 1
  fi
  find root/lib/modules -type d -exec chmod u+w {} +
  cp -a "$package/lib/modules/." root/lib/modules/
done

for module_dir in root/lib/modules/*; do
  # External module packages may restore the copied release
  # directory's read-only store mode after the kernel tree was
  # made writable. Only the parent directory needs write access
  # to unlink the build/source symlinks; recursively chmodding does
  # not follow those symlinks and therefore cannot repair it.
  chmod u+w root/lib/modules "$module_dir"
  rm -f "$module_dir/build" "$module_dir/source"
  "${AOS_KMOD}/sbin/depmod" -b root "$(basename "$module_dir")"
done

# Admission retains the complete kernel output. Share unchanged
# payloads with the conventional view without modifying either name's
# contents or depmod's independently generated metadata.
(
  set -- "$PWD/root" "$AOS_KERNEL_MODULE_TREE" "$AOS_KERNEL_RELEASE"
  . "$AOS_SHARE_KERNEL_MODULES_SH"
)

# Firmware selected specifically for early storage, network, and TPM drivers.
mkdir -p root/lib/firmware
for package in ${AOS_FIRMWARE_PACKAGES:-}; do
  if [ ! -d "$package/lib/firmware" ]; then
    echo "initrd-builder: firmware package $package has no firmware tree" >&2
    exit 1
  fi
  cp -a "$package/lib/firmware/." root/lib/firmware/
done
