# Post-install RPATH fixup and wrapper installation phase for systemd.
# Invoked via $CONFIG_SHELL after ninja install.
set -eu

: "${AOS_SYSTEMD_RUNTIME_LIBRARY_PATH:?}" "${AOS_BASH:?}" "${AOS_BINUTILS:?}" \
  "${AOS_UKIFY_PYTHON_PATH:?}" "${AOS_PYTHON3:?}"

# Meson does not preserve the cc-wrapper RPATH on every target.
# First resolve direct dependencies and discard unused build paths,
# then retain the declared runtime paths for systemd's dlopen calls.
# Those libraries are deliberately absent from DT_NEEDED.
find "$out" -type f | while read -r executable; do
  patchelf --print-needed "$executable" >/dev/null 2>&1 || continue
  patchelf --add-rpath \
    "$out/lib:$out/lib/systemd:${AOS_SYSTEMD_RUNTIME_LIBRARY_PATH}" \
    "$executable"
  patchelf --shrink-rpath "$executable"
  patchelf --add-rpath \
    "$out/lib:$out/lib/systemd:${AOS_SYSTEMD_RUNTIME_LIBRARY_PATH}" \
    "$executable"
done

# systemd's LUKS2 token plugins (libcryptsetup-token-*.so) are loaded
# via dlopen from $out/lib/cryptsetup/. DT_RPATH on the binary does not
# propagate to libraries loaded via dlopen, so systemd-cryptsetup and
# systemd-cryptenroll need LD_LIBRARY_PATH extended at runtime.
for f in bin/systemd-cryptsetup bin/systemd-cryptenroll; do
  if [ -x "$out/$f" ]; then
    wrapped="$out/$f"
    mv "$wrapped" "$wrapped.unwrapped"
    cat > "$wrapped" << EOF
#!${AOS_BASH}/bin/bash
export LD_LIBRARY_PATH="$out/lib/cryptsetup\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
exec "$wrapped.unwrapped" "\$@"
EOF
    chmod +x "$wrapped"
  fi
done

# ukify: pefile must be importable when the wrapped shebang runs.
# Relocate ukify into the `tools` output so python3 / pefile / pyelftools
# do not enter PID-1 systemd's closure, and wrap it with PYTHONPATH + PATH.
if [ -x "$out/bin/ukify" ]; then
  mkdir -p "$tools/bin"
  mv "$out/bin/ukify" "$tools/bin/.ukify-unwrapped"
  sed -i "1c #!${AOS_PYTHON3}/bin/python3" \
    "$tools/bin/.ukify-unwrapped"
  cat > "$tools/bin/ukify" << EOF
#!${AOS_BASH}/bin/bash
export PATH="${AOS_BINUTILS}/bin:\$PATH"
export PYTHONPATH="${AOS_UKIFY_PYTHON_PATH}\${PYTHONPATH:+:\$PYTHONPATH}"
exec "${AOS_PYTHON3}/bin/python3" "$tools/bin/.ukify-unwrapped" "\$@"
EOF
  chmod +x "$tools/bin/ukify"
fi

mkdir -p "$tools/lib/kernel"
mv "$out/bin/kernel-install" "$tools/bin/kernel-install"
mv "$out/lib/kernel/install.d" "$tools/lib/kernel/install.d"

# The Python plugin imports ukify as a module, so point it at the
# unwrapped source instead of the public shell launcher. Both tools
# receive the same pefile and pyelftools module search path.
ukify_hook="$tools/lib/kernel/install.d/60-ukify.install"
mv "$ukify_hook" "$ukify_hook.unwrapped"
cat > "$ukify_hook" << EOF
#!${AOS_BASH}/bin/bash
export PYTHONPATH="${AOS_UKIFY_PYTHON_PATH}\${PYTHONPATH:+:\$PYTHONPATH}"
export KERNEL_INSTALL_UKIFY="\${KERNEL_INSTALL_UKIFY:-$tools/bin/.ukify-unwrapped}"
exec "${AOS_PYTHON3}/bin/python3" "$ukify_hook.unwrapped" "\$@"
EOF
chmod +x "$ukify_hook"
