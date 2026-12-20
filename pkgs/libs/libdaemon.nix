##! libdaemon — Lightweight C library for writing Unix daemons
{
  mkAutotoolsPackage,
  fetchurl,
  buildPackages,
  lib,
  stdenv,
  file,
}: let
  version = "0.14";
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;
in
  mkAutotoolsPackage {
    # The Unix daemon library uses the glibc and Darwin UNIX03 interfaces.
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinPublic;

    pname = "libdaemon";
    inherit version;

    src = fetchurl {
      urls = [
        "https://0pointer.de/lennart/projects/libdaemon/libdaemon-${version}.tar.gz"
      ];
      hash = "sha256-/SPrX2+Ybcx+cIMHNVujKJq+A8w4H8R6gLykpQqmuDQ=";
    };

    buildDeps = [file] ++ lib.optional isDarwinCross buildPackages.automake;
    runtimeDeps = [];
    propagatedDeps = [];

    postUnpack =
      ''
        sed -i 's|/usr/bin/file|${file}/bin/file|g' configure
      ''
      + lib.optionalString isDarwinCross ''
        # The bundled 2009 config.guess/config.sub predate aarch64-apple-darwin.
        # Refresh both helpers from the AOS-built automake before configure.
        cp ${buildPackages.automake}/share/automake-*/config.guess config.guess
        cp ${buildPackages.automake}/share/automake-*/config.sub config.sub
      '';

    # The setpgrp signature probe must run a target program. glibc
    # and Darwin's default UNIX03 interface both declare setpgrp(void).
    preConfigure = lib.optionalString stdenv.isCross ''
      export ac_cv_func_setpgrp_void=yes
    '';

    configureFlags = ["--enable-shared"];

    meta = {
      description = "Lightweight C library for writing Unix daemons";
      homepage = "https://0pointer.de/lennart/projects/libdaemon/";
      license = "LGPL-2.1-or-later";
    };
  }
