# Build phase script for lib/testing/firecracker.nix (mkFirecrackerRootfs).
# Expects AOS_BASH, COREUTILS, UTIL_LINUX, BOOTSTRAP, REGINFO, REBOOT_HELPER,
# INIT_SCRIPT_FILE, EXTRA_WRITABLE_MIB, and ROOTFS_DEPS from the derivation
# environment, plus @imageMetadata*@ substitutions applied by firecracker.nix.

mkdir -p rootfs/nix/store
# Preserve the real store's trusted-parent mode. The
# ownership is normalized under fakeroot when mkfs
# records the staging tree in the guest image.
chmod 0755 rootfs/nix rootfs/nix/store
# FHS-looking paths in this builder are staged under
# ./rootfs and become the guest VM filesystem only.
mkdir -p rootfs/bin rootfs/sbin rootfs/usr/bin rootfs/usr/sbin rootfs/usr/local/bin
mkdir -p rootfs/dev rootfs/proc rootfs/sys rootfs/tmp rootfs/run
mkdir -p rootfs/etc rootfs/var/log rootfs/var/tmp

# Collect all unique store paths from the closure graphs
cp "$REGINFO/store-paths" all-paths

echo "==> Copying $(wc -l < all-paths) store paths to rootfs"

count=0
total=$(wc -l < all-paths)
while IFS= read -r p; do
  count=$((count + 1))
  if [ -e "$p" ]; then
    # NAR inputs have no hardlink identity; store
    # optimization must not change guest inode layout.
    cp -a --no-preserve=links "$p" rootfs/nix/store/
  fi
  if [ $((count % 10)) -eq 0 ]; then
    printf '\r    [%d/%d]' "$count" "$total"
  fi
done < all-paths
echo ""

# Headless tests do not run the stage-2 Nix DB seed
# unit, but they can load the same registration stream
# explicitly when they exercise Nix store operations.
mkdir -p rootfs/usr/lib/aos
cp "$REGINFO/registration" rootfs/usr/lib/aos/nix-registration

# /bin/sh -> bash (required for shell scripts)
ln -sfn "$AOS_BASH/bin/bash" rootfs/bin/sh
ln -sfn "$AOS_BASH/bin/bash" rootfs/bin/bash

# coreutils in /bin and /usr/bin
for bin in "$COREUTILS"/bin/*; do
  name=$(basename "$bin")
  ln -sfn "$bin" "rootfs/bin/$name" 2>/dev/null || true
  ln -sfn "$bin" "rootfs/usr/bin/$name" 2>/dev/null || true
done

# util-linux (mount, umount, etc.) in /bin, /sbin, /usr/bin, /usr/sbin
if [ -d "$UTIL_LINUX/bin" ]; then
  for bin in "$UTIL_LINUX"/bin/*; do
    name=$(basename "$bin")
    if [ ! -e "rootfs/bin/$name" ]; then
      ln -sfn "$bin" "rootfs/bin/$name" 2>/dev/null || true
    fi
    if [ ! -e "rootfs/usr/bin/$name" ]; then
      ln -sfn "$bin" "rootfs/usr/bin/$name" 2>/dev/null || true
    fi
  done
fi
if [ -d "$UTIL_LINUX/sbin" ]; then
  for bin in "$UTIL_LINUX"/sbin/*; do
    name=$(basename "$bin")
    ln -sfn "$bin" "rootfs/sbin/$name" 2>/dev/null || true
    if [ ! -e "rootfs/usr/sbin/$name" ]; then
      ln -sfn "$bin" "rootfs/usr/sbin/$name" 2>/dev/null || true
    fi
  done
fi

# bootstrap tools in /usr/bin (skip compiler/linker — wrappers created below)
for bin in "$BOOTSTRAP"/bin/*; do
  name=$(basename "$bin")
  case "$name" in
    gcc|g++|cc|c++|ld|cpp) continue ;;
  esac
  if [ ! -e "rootfs/usr/bin/$name" ]; then
    ln -sfn "$bin" "rootfs/usr/bin/$name" 2>/dev/null || true
  fi
done

# Create gcc/g++/ld/cpp wrapper scripts in the VM-local
# /usr/local/bin. These do not reference the host rootfs.

# Reuse the source-built stdenv wrappers. bootstrapTools
# is a compiler wrapper, not a combined GCC/glibc tree;
# its embedded flags select the proper split outputs.
for compiler in gcc cc g++ c++ ld; do
  ln -s "$BOOTSTRAP/bin/$compiler" "rootfs/usr/local/bin/$compiler"
done
cat > rootfs/usr/local/bin/cpp << CPPWRAP
#!/bin/sh
exec $BOOTSTRAP/bin/gcc -E "\$@"
CPPWRAP
chmod +x rootfs/usr/local/bin/cpp

# Orderly reboot drains serial result markers.
cp "$REBOOT_HELPER/bin/reboot" rootfs/sbin/reboot

# Symlink binaries from all rootfsDeps
for dep in $ROOTFS_DEPS; do
  if [ -d "$dep/bin" ]; then
    for bin in "$dep/bin/"*; do
      name=$(basename "$bin")
      if [ ! -e "rootfs/usr/bin/$name" ]; then
        ln -sfn "$bin" "rootfs/usr/bin/$name" 2>/dev/null || true
      fi
    done
  fi
  if [ -d "$dep/sbin" ]; then
    for bin in "$dep/sbin/"*; do
      name=$(basename "$bin")
      if [ ! -e "rootfs/usr/sbin/$name" ]; then
        ln -sfn "$bin" "rootfs/usr/sbin/$name" 2>/dev/null || true
      fi
    done
  fi
done

# Minimal /etc files
echo "aos-fc-test" > rootfs/etc/hostname
cat > rootfs/etc/passwd << 'PASSWD'
root:x:0:0:root:/root:/bin/sh
nobody:x:65534:65534:Nobody:/:/sbin/nologin
PASSWD
cat > rootfs/etc/group << 'GROUP'
root:x:0:
nobody:x:65534:
GROUP

# Install the generated init script. It is materialized
# separately so large lifecycle tests never become one
# oversized argument to this derivation's builder.
cp "$INIT_SCRIPT_FILE/init" rootfs/init

# Host allocation and directory st_size must not change
# image geometry when the same tree is reconstructed.
TREE_BYTES=$(@imageMetadataCommand@ size rootfs)
STORE_MB=$(( TREE_BYTES / 1048576 ))
# 3x for ext4 overhead (journal, inodes, superblocks) + 512MB headroom.
# Some tests also keep full guest checkpoints on this writable root.
IMAGE_MB=$(( STORE_MB * 3 + 512 + EXTRA_WRITABLE_MIB ))
# Minimum 512MB to avoid tiny filesystem issues
if [ "$IMAGE_MB" -lt 512 ]; then IMAGE_MB=512; fi

echo "==> Rootfs closure: ${STORE_MB}MB, image: ${IMAGE_MB}MB"
# Keep the directory output compatible with runtime recipes.
mkdir -p "$out"
# Nix builders do not run as uid 0, but the populated
# guest root filesystem must. In particular, native
# services reject secrets beneath store parents owned
# by an unrelated build uid. fakeroot makes mkfs record
# production-like uid/gid values without a host mount.
@imageMetadataEnvironment@
IMAGE_UUID=$(@imageMetadataCommand@ tree aos-headless-root rootfs)
fakeroot -- mkfs.ext4 @imageMetadataExt4Options@ -d rootfs -L rootfs -m 1 -q \
  "$out/root.img" "${IMAGE_MB}M"
