# stdenv/toolchains/gcc3_4_cross/manifest.nix - GCC 3.4 cross-tier POSIX tool manifest
{
  buildPlatform,
  hostPlatform,
  crossGccStage2,
  crossBinutils,
  crossGlibc,
}: let
  tripletBuildHost = [
    "--build=${buildPlatform.config}"
    "--host=${hostPlatform.config}"
  ];

  tripletNoNls = tripletBuildHost ++ ["--disable-nls"];
  autotoolsVars = "AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true";

  crossCompiler = {
    gcc = crossGccStage2;
    binutils = crossBinutils;
    glibc = crossGlibc;
  };

  crossTool = attrs: let
    userConfigureEnv = attrs.configureEnv or "";
  in
    {
      compiler = crossCompiler;
      buildDeps = [
        crossGccStage2
        crossBinutils
      ];
      gccVersion = "3.4.6";
      cc = "${crossGccStage2}/bin/${hostPlatform.config}-gcc";
      cflags = "-O2 -isystem ${crossGlibc}/include";
      cppflags = "";
      ldflags = "-L${crossGlibc}/lib -static -Wl,--whole-archive -lnss_files -lnss_dns -lresolv -Wl,--no-whole-archive";
      configureEnv = ''
        unset CXX CXXFLAGS
        unset C_INCLUDE_PATH CPLUS_INCLUDE_PATH CPATH LIBRARY_PATH LD_LIBRARY_PATH
        unset PKG_CONFIG_PATH

        mkdir -p "$TMPDIR/crossbin"
        ln -sf "${crossGccStage2}/bin/${hostPlatform.config}-gcc" "$TMPDIR/crossbin/gcc"
        ln -sf "${crossGccStage2}/bin/${hostPlatform.config}-gcc" "$TMPDIR/crossbin/cc"
        for tool in ld ar ranlib strip nm objdump size; do
          ln -sf "${crossBinutils}/bin/${hostPlatform.config}-$tool" "$TMPDIR/crossbin/$tool"
        done
        export PATH="$TMPDIR/crossbin:$PATH"

        export LD="${crossBinutils}/bin/${hostPlatform.config}-ld"
        export AR="${crossBinutils}/bin/${hostPlatform.config}-ar"
        export RANLIB="${crossBinutils}/bin/${hostPlatform.config}-ranlib"
        export STRIP="${crossBinutils}/bin/${hostPlatform.config}-strip"
        export NM="${crossBinutils}/bin/${hostPlatform.config}-nm"
        export OBJDUMP="${crossBinutils}/bin/${hostPlatform.config}-objdump"
        export SIZE="${crossBinutils}/bin/${hostPlatform.config}-size"

        ${userConfigureEnv}
      '';
      meta = {
        build = {
          os = "linux";
          cpu = [
            "x86_64"
            "i686"
          ];
        };
        execute = {
          os = "linux";
          cpu = ["x86_64"];
        };
      };
    }
    // attrs;

  fakeScript = name: ''
    printf '#!%s\nexit 0\n' "$AOS_BASH" > "$TMPDIR/fakebin/${name}"
    chmod +x "$TMPDIR/fakebin/${name}"
  '';

  fakeAutotools = ''
    mkdir -p "$TMPDIR/fakebin"
    for tool in autoconf autoheader aclocal automake autoreconf autom4te; do
      printf '#!%s\nexit 0\n' "$AOS_BASH" > "$TMPDIR/fakebin/$tool"
      chmod +x "$TMPDIR/fakebin/$tool"
    done
    export PATH="$TMPDIR/fakebin:$PATH"
  '';

  stripMakefileRegenRules = ''
    find . -name Makefile | while read f; do
      sed -i 's/^Makefile:.*/Makefile:/; s/^config\.status:.*/config.status:/; s/^configure:.*/configure:/' "$f"
    done
  '';
in {
  bash = crossTool {
    pname = "bash";
    version = "3.0";
    url = "https://mirrors.kernel.org/gnu/bash/bash-3.0.tar.gz";
    hash = "sha256-ctP52A+0Yi557lAZMUZot71nRxgvoJKMh0IAK3VoWG8=";
    configureFlags =
      tripletNoNls
      ++ [
        "--without-bash-malloc"
        "bash_cv_func_sigsetjmp=present"
        # glibc supports getcwd(NULL, 0). The cross default selects Bash's
        # fallback, which cannot resolve directories across sandbox bind mounts.
        "bash_cv_getcwd_malloc=yes"
      ];
    preConfigure = ''
      mkdir -p "$TMPDIR/fakebin"
      ${fakeScript "size"}
      ${fakeScript "makeinfo"}
      export PATH="$TMPDIR/fakebin:$PATH"
    '';
    buildScript = ''
      make SHELL="$CONFIG_SHELL" -j"$NIX_BUILD_CORES"
    '';
    postInstall = ''
      test -x "$out/bin/bash" || { echo "FATAL: bash not installed"; exit 1; }
      if test ! -e "$out/bin/sh"; then
        ln -sf bash "$out/bin/sh"
      fi
      test -x "$out/bin/sh" || { echo "FATAL: sh not installed"; exit 1; }
    '';
  };

  coreutils = crossTool {
    pname = "coreutils";
    version = "5.2.1";
    url = "https://mirrors.kernel.org/gnu/coreutils/coreutils-5.2.1.tar.bz2";
    hash = "sha256-TrEk6ZeaOrGqrC+8fDxVZmtlMNLjFX3AYYeCkIyyrx4=";
    configureFlags = tripletNoNls;
    postInstall = ''
      for tool in cat chmod cp ln ls mkdir mv rm rmdir; do
        test -x "$out/bin/$tool" || { echo "FATAL: coreutils $tool not installed"; exit 1; }
      done
    '';
  };

  gnumake = crossTool {
    pname = "gnumake";
    version = "3.80";
    url = "https://mirrors.kernel.org/gnu/make/make-3.80.tar.bz2";
    hash = "sha256-qZs557BMMzck9Iw4/t5wlIHPtp+v5+Mq5Chbf635Lxs=";
    configureFlags = tripletNoNls;
    postInstall = ''
      test -f "$out/bin/make" || { echo "FATAL: make not installed"; exit 1; }
    '';
  };

  sed = crossTool {
    pname = "sed";
    version = "4.1.2";
    url = "https://mirrors.kernel.org/gnu/sed/sed-4.1.2.tar.gz";
    hash = "sha256-Y46De6dl1doKMMmLV8KVPOzqloJ4gvWUYSrKzpPO7qs=";
    configureFlags = tripletNoNls;
    postInstall = ''
      test -f "$out/bin/sed" || { echo "FATAL: sed not installed"; exit 1; }
    '';
  };

  grep = crossTool {
    pname = "grep";
    version = "2.5.1";
    url = "https://mirrors.kernel.org/gnu/grep/grep-2.5.1.tar.bz2";
    hash = "sha256-/KBTKktYAhhjtmc9xlsnXz40yv07Mn3PR9omWvNZd4o=";
    configureFlags =
      tripletNoNls
      ++ [
        "--disable-perl-regexp"
      ];
    postInstall = ''
      test -f "$out/bin/grep" || { echo "FATAL: grep not installed"; exit 1; }
    '';
  };

  gawk = crossTool {
    pname = "gawk";
    version = "3.1.3";
    url = "https://mirrors.kernel.org/gnu/gawk/gawk-3.1.3.tar.bz2";
    hash = "sha256-yAH/509blKxaQe6RdMJhVgd2RpZKkGJ8SwW2/y0qEmc=";
    configureFlags = tripletNoNls;
    postInstall = ''
      test -f "$out/bin/gawk" || { echo "FATAL: gawk not installed"; exit 1; }
      test -f "$out/bin/gawk" && test ! -f "$out/bin/awk" && ln -sf gawk "$out/bin/awk"
    '';
  };

  findutils = crossTool {
    pname = "findutils";
    version = "4.1.20";
    url = "https://mirrors.kernel.org/gnu/findutils/findutils-4.1.20.tar.gz";
    hash = "sha256-jF3VClylQ2f6GG9ilLgex6Nl421nDZ/qxiIny1E+Y6s=";
    configureFlags = tripletNoNls;
    postUnpack = ''
      : > gnulib/lib/getline.c
      : > gnulib/lib/getline.h
      find . -type f -exec touch {} + 2>/dev/null || true
    '';
    preConfigure = fakeAutotools;
    postConfigure = stripMakefileRegenRules;
    buildScript = ''
      make SHELL="$CONFIG_SHELL" -j"$NIX_BUILD_CORES" ${autotoolsVars}
    '';
    installScript = ''
      make SHELL="$CONFIG_SHELL" install ${autotoolsVars}
    '';
    postInstall = ''
      test -f "$out/bin/find" || { echo "FATAL: find not installed"; exit 1; }
      test -f "$out/bin/xargs" || { echo "FATAL: xargs not installed"; exit 1; }
    '';
  };

  diffutils = crossTool {
    pname = "diffutils";
    version = "2.8.1";
    url = "https://mirrors.kernel.org/gnu/diffutils/diffutils-2.8.1.tar.gz";
    hash = "sha256-xQAXSLBpIk3Zi/G7nuh3Mhx96LMyyKrVrz4qc3LSP1o=";
    configureFlags = tripletNoNls;
    postInstall = ''
      test -f "$out/bin/diff" || { echo "FATAL: diff not installed"; exit 1; }
    '';
  };

  tar = crossTool {
    pname = "tar";
    version = "1.14";
    url = "https://mirrors.kernel.org/gnu/tar/tar-1.14.tar.gz";
    hash = "sha256-wXMMqSPBK47YfoV3rpQLD02E1fL0SWZ6c6uDJCvXh8c=";
    configureFlags = tripletNoNls;
    postInstall = ''
      test -f "$out/bin/tar" || { echo "FATAL: tar not installed"; exit 1; }
    '';
  };

  gzip = crossTool {
    pname = "gzip";
    version = "1.3.5";
    url = "https://alpha.gnu.org/gnu/gzip/gzip-1.3.5.tar.gz";
    hash = "sha256-Yxgg5WY1Pq/EvcDZ2CIcJsfva10QolR4Pb6bysiMqgc=";
    postInstall = ''
      test -f "$out/bin/gzip" || { echo "FATAL: gzip not installed"; exit 1; }
    '';
  };

  patch = crossTool {
    pname = "patch";
    version = "2.5.4";
    url = "https://mirrors.kernel.org/gnu/patch/patch-2.5.4.tar.gz";
    hash = "sha256-3S/Fp0W/ylRQ0T1wMv3EerECUUquPvs/4zSm7/h995k=";
    postInstall = ''
      test -f "$out/bin/patch" || { echo "FATAL: patch not installed"; exit 1; }
    '';
  };
}
