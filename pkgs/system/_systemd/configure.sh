# Meson configure phase for systemd.
# Sourced by the mkDerivation builder shell (POSIX sh) so exported build
# environment variables and the `cd build` directory change persist into the
# subsequent build and install phases.
: "${AOS_UKIFY_PYTHON_PATH:?}" "${AOS_VERSION:?}" "${AOS_UTIL_LINUX:?}" "${AOS_KMOD:?}" "${AOS_LINUX_HEADERS:?}"

# Ensure meson's Python module, pefile, and pyelftools
# are findable both at meson-configure time and when
# ninja later invokes patched python3 scripts (e.g.
# src/boot/generate-hwids-section.py which imports
# ukify -> pefile).
nativeMesonRoot=$(dirname "$(dirname "$(command -v meson)")")
export PYTHONPATH="$nativeMesonRoot/lib/python3/site-packages:${AOS_UKIFY_PYTHON_PATH}${PYTHONPATH:+:$PYTHONPATH}"

# systemd's meson.build uses `pymod.find_installation(
# 'python3', modules: ['elftools'])` -- meson's python
# module runs the probe through `subprocess.run` with
# an env-sanitized child, so the parent's PYTHONPATH
# export above does NOT reach that check. Wrap python3
# with a shell script that re-exports PYTHONPATH and
# exec's the real interpreter; put the wrapper first
# in PATH so meson's `find_program('python3')` lands
# on it. (The exported PYTHONPATH at phase level
# still handles the ninja build path, which invokes
# scripts by their pinned store-path shebangs.)
mkdir -p .python-wrapper/bin
cat > .python-wrapper/bin/python3 << PYW
#!$CONFIG_SHELL
export PYTHONPATH="${AOS_UKIFY_PYTHON_PATH}\${PYTHONPATH:+:\$PYTHONPATH}"
exec $(command -v python3) "\$@"
PYW
chmod +x .python-wrapper/bin/python3
export PATH="$(pwd)/.python-wrapper/bin:$PATH"

# Explicit RPATH so systemd binaries find their own shared libs
export LDFLAGS="${LDFLAGS:-} -Wl,-rpath,$out/lib -Wl,-rpath,$out/lib/systemd"

# Override compiled-in binary paths so systemd references its
# own store path at runtime (not /lib/systemd/systemd).
export CFLAGS="${CFLAGS:-} \
  -Wno-error=missing-prototypes -Wno-error=return-type \
  -DSYSTEMD_BINARY_PATH=\"\\\"$out/lib/systemd/systemd\\\"\" \
  -DSYSTEMD_CGROUP_AGENTS_PATH=\"\\\"$out/lib/systemd/systemd-cgroups-agent\\\"\""

# Strip linux-headers from C_INCLUDE_PATH so we can add it as
# -I in build.ninja with controlled ordering (GCC ignores -I for
# dirs already in C_INCLUDE_PATH, which is treated as -isystem).
export C_INCLUDE_PATH="$(echo "$C_INCLUDE_PATH" | tr ':' '\n' | grep -v linux-headers | tr '\n' ':' | sed 's/:$//')"

mkdir -p build && cd build
meson setup .. \
  $mesonFlags \
  --prefix=$out \
  --sysconfdir=/etc \
  -Dwerror=false \
  --buildtype=release \
  -Dmode=release \
  -Dsysvinit-path="" \
  -Dsysvrcnd-path="" \
  -Dutmp=true \
  -Dhibernate=false \
  -Dldconfig=false \
  -Dresolve=true \
  -Defi=true \
  -Dbootloader=enabled \
  -Dukify=enabled \
  -Dsbat-distro=aos \
  -Dsbat-distro-generation=1 \
  '-Dsbat-distro-summary=ANDYL OS' \
  -Dsbat-distro-pkgname=systemd \
  -Dsbat-distro-version="${AOS_VERSION}" \
  -Dsbat-distro-url=https://andyl.com \
  -Dtpm=true \
  -Denvironment-d=false \
  -Dbinfmt=false \
  -Drepart=enabled \
  -Dcoredump=true \
  -Dpstore=false \
  -Doomd=true \
  -Dlogind=true \
  -Dhostnamed=true \
  -Dlocaled=false \
  -Dmachined=false \
  -Dportabled=false \
  -Dsysext=false \
  -Duserdb=false \
  -Dhomed=disabled \
  -Dnetworkd=true \
  -Dtimedated=true \
  -Dtimesyncd=true \
  -Dremote=disabled \
  -Dnss-myhostname=true \
  -Dnss-mymachines=disabled \
  -Dnss-resolve=enabled \
  -Dnss-systemd=true \
  -Dfirstboot=false \
  -Drandomseed=true \
  -Dbacklight=false \
  -Dvconsole=false \
  -Dquotacheck=false \
  -Dsysusers=true \
  -Dtmpfiles=true \
  -Dimportd=disabled \
  -Dhwdb=true \
  -Drfkill=false \
  -Dxdg-autostart=false \
  -Dman=disabled \
  -Dhtml=disabled \
  -Dtranslations=false \
  -Dinstall-sysconfdir=false \
  -Dcreate-log-dirs=false \
  -Dsshconfdir=no \
  -Dsshdconfdir=no \
  -Dacl=enabled \
  -Dpam=enabled \
  -Dlibcryptsetup=enabled \
  -Dlibcryptsetup-plugins=enabled \
  -Dseccomp=enabled \
  -Dselinux=enabled \
  -Dapparmor=disabled \
  -Daudit=enabled \
  -Dkmod=enabled \
  -Dblkid=enabled \
  -Dfdisk=enabled \
  -Dgnutls=disabled \
  -Dopenssl=enabled \
  -Dp11kit=disabled \
  -Dlibfido2=disabled \
  -Dtpm2=enabled \
  -Dlibcurl=disabled \
  -Dlibidn2=disabled \
  -Dlibidn=disabled \
  -Dlibiptc=disabled \
  -Dqrencode=disabled \
  -Dgcrypt=disabled \
  -Delfutils=enabled \
  -Dzlib=enabled \
  -Dlz4=enabled \
  -Dxz=enabled \
  -Dzstd=enabled \
  -Ddefault-dnssec=no \
  -Ddefault-mdns=no \
  -Ddefault-llmnr=no \
  -Dmount-path="${AOS_UTIL_LINUX}/bin/mount" \
  -Dumount-path="${AOS_UTIL_LINUX}/bin/umount" \
  -Dagetty-path="${AOS_UTIL_LINUX}/sbin/agetty" \
  -Dswapon-path="${AOS_UTIL_LINUX}/sbin/swapon" \
  -Dswapoff-path="${AOS_UTIL_LINUX}/sbin/swapoff" \
  -Dsulogin-path="${AOS_UTIL_LINUX}/sbin/sulogin" \
  -Dnologin-path="${AOS_UTIL_LINUX}/sbin/nologin" \
  -Dkmod-path="${AOS_KMOD}/bin/kmod" \
  -Ddbuspolicydir=$out/share/dbus-1/system.d \
  -Ddbussessionservicedir=$out/share/dbus-1/services \
  -Ddbussystemservicedir=$out/share/dbus-1/system-services \
  -Ddbus-interfaces-dir=$out/share/dbus-1/interfaces

# systemd's src/include/override/ has replacement headers (sys/syscall.h,
# sys/socket.h, sys/mount.h, linux/keyctl.h, etc.) that use
# #include_next to chain to glibc while adding missing defines
# (SCM_MAX_FD, KEY_POS_VIEW, __NR_setxattrat, struct xattr_args...).
#
# Problem: cc-wrapper injects -isystem /glibc/include BEFORE meson's
# -isystem for the override dir, so glibc headers always win.
#
# Fix: AFTER meson generates build.ninja (so configure checks are
# unaffected), promote overrides from -isystem to -I and append
# linux-headers -I so the search order is:
#   1. override/ (-I, has fallback defines + #include_next)
#   2. linux-headers (-I, newer kernel UAPI than glibc's bundled copy)
#   3. glibc (-isystem from cc-wrapper)
sed -i 's|-isystem\.\./src/include/override|-I../src/include/override|g' build.ninja
sed -i 's|-isystemsrc/include/override|-Isrc/include/override|g' build.ninja
sed -i "s|-isystem\\.\\./src/include/uapi|-I../src/include/uapi -I${AOS_LINUX_HEADERS}/include|g" build.ninja

# Rename conflicting defines in config.h so our CFLAGS
# -DSYSTEMD_BINARY_PATH etc. take effect without warnings.
sed -i \
  -e 's/SYSTEMD_BINARY_PATH/_SYSTEMD_BINARY_PATH_MESON/' \
  -e 's/SYSTEMD_CGROUP_AGENTS_PATH/_SYSTEMD_CGROUP_AGENTS_PATH_MESON/' \
  config.h
