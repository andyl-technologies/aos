##! pkgs/build-support/_builders/_gpgrt-config.nix — Cross gpgrt-config wrapper snippet.
##!
##! Emits a shell fragment that writes `.aos-build-tools/gpgrt-config` running
##! the target `gpgrt-config` script under the native configure shell and sets
##! `GPGRT_CONFIG`, `PKG_CONFIG_LIBDIR`, and `PKG_CONFIG_PATH` so target `.pc`
##! metadata resolves cleanly during cross builds.
{
  libgpg-error,
  pkgConfigDeps ? [libgpg-error],
}: let
  pkgConfigPath = builtins.concatStringsSep ":" (map (dep: "${dep}/lib/pkgconfig") pkgConfigDeps);
in ''
  mkdir -p .aos-build-tools
  cat > .aos-build-tools/gpgrt-config <<EOF
  #!$CONFIG_SHELL
  exec "$CONFIG_SHELL" ${libgpg-error}/bin/gpgrt-config "\$@"
  EOF
  chmod +x .aos-build-tools/gpgrt-config
  export GPGRT_CONFIG="$PWD/.aos-build-tools/gpgrt-config"
  export PKG_CONFIG_LIBDIR=
  export PKG_CONFIG_PATH="${pkgConfigPath}''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
''
