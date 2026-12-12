##! pkgs/build-support/_builders/_cross-introspection.nix — Cross GObject Introspection wrapper snippet.
##!
##! Emits a shell fragment that writes `.aos-introspection/{ldd-target,g-ir-scanner}`
##! and a rewritten `gobject-introspection-1.0.pc`, then prepends `.aos-introspection`
##! to `PKG_CONFIG_PATH` so native scanner tools inspect target libraries during cross builds.
{
  buildPackages,
  stdenv,
  gobject-introspection,
}: ''
  # Use native scanner programs while describing target GI libraries.
  mkdir -p .aos-introspection
  cat > .aos-introspection/ldd-target <<'EOF'
  #!${buildPackages.bash}/bin/bash
  exec ${stdenv.glibc}/lib/${stdenv.hostPlatform.dynamicLinker} --list "$@"
  EOF
  cat > .aos-introspection/g-ir-scanner <<EOF
  #!${buildPackages.bash}/bin/bash
  exec ${buildPackages.gobject-introspection}/bin/g-ir-scanner --use-ldd-wrapper="$PWD/.aos-introspection/ldd-target" "\$@"
  EOF
  chmod +x .aos-introspection/ldd-target .aos-introspection/g-ir-scanner
  cp ${gobject-introspection}/lib/pkgconfig/gobject-introspection-1.0.pc .aos-introspection/
  sed -i \
    -e "s|^g_ir_scanner=.*|g_ir_scanner=$PWD/.aos-introspection/g-ir-scanner|" \
    -e 's|^g_ir_compiler=.*|g_ir_compiler=${buildPackages.gobject-introspection}/bin/g-ir-compiler|' \
    .aos-introspection/gobject-introspection-1.0.pc
  export PKG_CONFIG_PATH="$PWD/.aos-introspection:$PKG_CONFIG_PATH"
''
