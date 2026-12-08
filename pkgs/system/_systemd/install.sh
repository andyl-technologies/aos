# Install phase for systemd.
# Invoked via $CONFIG_SHELL from the Meson build directory.
set -eu

: "${AOS_BOOT_INTEGRITY_TARGET:?}" "${AOS_PYTHON3:?}" "${AOS_BASH:?}" \
  "${AOS_VERITY_ROOT_SETUP_IN:?}" "${AOS_BOOT_CREDENTIAL_SEAL_IN:?}"

# DESTDIR=/ satisfies systemd's "test -n $DESTDIR" guard that skips
# live-system mutations during packaging.  With --prefix=$out, all
# install paths are already absolute Nix store paths, so DESTDIR=/
# is effectively a no-op for prefix-relative targets.
DESTDIR=/ ninja install

# This target realizes the provider-neutral boot-integrity-failure
# milestone for the selected systemd boot platform.
cp "${AOS_BOOT_INTEGRITY_TARGET}" \
  "$out/lib/systemd/system/aos-boot-integrity-failure.target"

# Source generators must run with native Python during the cross
# build. Retarget installed scripts to the AArch64 interpreter.
nativePythonRoot=$(dirname "$(dirname "$(command -v python3)")")
nativePythonRefs=$(mktemp)
if grep -IrlZ -F "$nativePythonRoot" "$out" > "$nativePythonRefs" 2>/dev/null; then
  xargs -0 -r sed -i "s|$nativePythonRoot|${AOS_PYTHON3}|g" < "$nativePythonRefs"
else
  grepStatus=$?
  # No references is expected when upstream installed scripts
  # already use the target interpreter. Preserve real grep errors.
  [ "$grepStatus" -eq 1 ] || exit "$grepStatus"
fi
rm -f "$nativePythonRefs"

# Upstream leaves several installed helpers on host-global
# interpreters, which do not exist on AOS. Keep the explicit list in
# sync with the installed systemd and kernel-install entry points.
for script in \
  "$out/lib/kernel/install.d/50-depmod.install" \
  "$out/lib/kernel/install.d/90-loaderentry.install" \
  "$out/lib/kernel/install.d/90-uki-copy.install" \
  "$out/lib/systemd/systemd-update-helper"; do
  sed -i "1c #!${AOS_BASH}/bin/bash" "$script"
done
sed -i "1c #!${AOS_PYTHON3}/bin/python3" \
  "$out/lib/kernel/install.d/60-ukify.install"

mkdir -p "$out/libexec"
sed "s|@bash@|${AOS_BASH}|g" \
  "${AOS_VERITY_ROOT_SETUP_IN}" \
  > "$out/libexec/aos-systemd-verity-root-setup"
chmod 0555 "$out/libexec/aos-systemd-verity-root-setup"

sed \
  -e "s|@bash@|${AOS_BASH}|g" \
  -e "s|@systemd_creds@|$out/bin/systemd-creds|g" \
  "${AOS_BOOT_CREDENTIAL_SEAL_IN}" \
  > "$out/libexec/aos-boot-credential-seal"
chmod 0555 "$out/libexec/aos-boot-credential-seal"
