# stdenv/toolchains/gcc8/manifest.nix - GCC 8 tier POSIX tool manifest
{
  buildPlatform,
  hostPlatform,
  m4,
  flex,
  bison,
  perl,
  autoconf,
  automake,
  texinfo,
  help2man,
}: let
  tripletFlags = [
    "--build=${hostPlatform.config}"
    "--host=${hostPlatform.config}"
    "--target=${hostPlatform.config}"
  ];

  tripletNoNls = tripletFlags ++ ["--disable-nls"];
  autotoolsVars = "AUTOCONF=true AUTOHEADER=true ACLOCAL=true AUTOMAKE=true";
  autotoolsDeps = [
    m4
    flex
    bison
    autoconf
    automake
    texinfo
    help2man
  ];

  gnuMeta = description: homepage: license: {
    inherit description homepage license;
  };
in {
  perl = {
    pname = "perl";
    version = "5.26.3";
    url = "https://www.cpan.org/src/5.0/perl-5.26.3.tar.xz";
    hash = "sha256-4KF82u1TBK6heD5Qfla7AAHdcsRvIRVT6tOlgMPzgTU=";
    freezeAutotoolsTimestamps = false;
    configureScript = ''
      sed -i "s|'/bin/pwd'|'$PWD_CMD', '/bin/pwd'|" dist/PathTools/Cwd.pm

      sed -i \
        -e "s|/usr/include/errno.h|$AOS_GLIBC/include/errno.h|g" \
        -e "s|/usr/local/include/errno.h|$AOS_GLIBC/include/errno.h|g" \
        ext/Errno/Errno_pm.PL

      ./Configure -des \
        -Dprefix="$out" \
        -Dcc="$CC" \
        -Dccflags="$CFLAGS" \
        -Dldflags="$LDFLAGS" \
        -Dloclibpth="$AOS_GLIBC/lib" \
        -Dlocincpth="$AOS_GLIBC/include" \
        -Dlibs="-lm -lpthread -ldl -lcrypt" \
        -Ddefault_inc_excludes_dot=n \
        -Dusethreads=n \
        -Dusedl=n \
        -Uusedl \
        -Ui_xlocale
    '';
    configureEnv = ''
      PWD_CMD="$(type -P pwd)"
      export PWD_CMD
    '';
    buildScript = ''
      make SHELL="$CONFIG_SHELL" -j"$NIX_BUILD_CORES"
    '';
    installScript = ''
      make SHELL="$CONFIG_SHELL" install ${autotoolsVars}
    '';
    meta = gnuMeta "Practical Extraction and Report Language, version 5.26.3" "https://www.perl.org/" "Artistic-1.0-Perl OR GPL-1.0-or-later";
  };

  texinfo = {
    pname = "texinfo";
    version = "6.5";
    url = "https://mirrors.kernel.org/gnu/texinfo/texinfo-6.5.tar.xz";
    hash = "sha256-d3dLP0oGwgcFzC7xyASGRCLjz5UjXpZbHwCkbffaX2I=";
    buildDeps = [perl];
    configureFlags =
      tripletFlags
      ++ [
        "--disable-perl-xs"
        "--disable-nls"
      ];
    configureEnv = ''
      export PERL="${perl}/bin/perl"
    '';
    postFreeze = ''
      find . \( -name '*.1' -o -name '*.info' \) -exec touch -t 200001010200.00 {} + 2>/dev/null || true
    '';
    buildScript = ''
      make SHELL="$CONFIG_SHELL" -k -j"$NIX_BUILD_CORES" ${autotoolsVars} || true
      test -f tp/texi2any || { echo "FATAL: texi2any not built"; exit 1; }
    '';
    installScript = ''
      make SHELL="$CONFIG_SHELL" install -k ${autotoolsVars} || true
      test -f "$out/bin/makeinfo" || { echo "FATAL: makeinfo not installed"; exit 1; }
    '';
    meta = gnuMeta "GNU documentation system, version 6.5" "https://www.gnu.org/software/texinfo/" "GPL-3.0-or-later";
  };

  help2man = {
    pname = "help2man";
    version = "1.47.6";
    url = "https://mirrors.kernel.org/gnu/help2man/help2man-1.47.6.tar.xz";
    hash = "sha256-2RsClbcqY45KVk9kPk5tGSh3kTH2KMAPNWwTvzNt5G8=";
    buildDeps = [perl];
    configureInSource = true;
    configureFlags = [
      "--build=${hostPlatform.config}"
      "--host=${hostPlatform.config}"
    ];
    configureEnv = ''
      export PERL="${perl}/bin/perl"
    '';
    meta = gnuMeta "GNU help2man 1.47.6 generates man pages from --help output" "https://www.gnu.org/software/help2man/" "GPL-3.0-or-later";
  };

  m4 = {
    pname = "m4";
    version = "1.4.19";
    url = "https://mirrors.kernel.org/gnu/m4/m4-1.4.19.tar.xz";
    hash = "sha256-Y67eXG0zttmxNRHNC+LKwEby5w/QoHqpVzoEqCeDr5Y=";
    buildDeps = [
      texinfo
      help2man
    ];
    configureFlags = tripletNoNls;
    meta = gnuMeta "GNU macro processor, version 1.4.19" "https://www.gnu.org/software/m4/" "GPL-3.0-or-later";
  };

  flex = {
    pname = "flex";
    version = "2.6.1";
    url = "https://github.com/westes/flex/releases/download/v2.6.1/flex-2.6.1.tar.xz";
    hash = "sha256-LHpBLBZA4JTLBY2bL+OdRQGG4JV0vrt6oo94PjeZED8=";
    buildDeps = [
      texinfo
      help2man
      m4
    ];
    configureFlags = tripletNoNls;
    configureEnv = ''
      export M4="${m4}/bin/m4"
    '';
    makeFlags = [''SUBDIRS="lib src"''];
    installFlags = [''SUBDIRS="lib src"''];
    postInstall = ''
      ln -s flex "$out/bin/lex"
    '';
    meta = gnuMeta "Fast lexical analyser generator, version 2.6.1" "https://github.com/westes/flex" "BSD-2-Clause";
  };

  bison = {
    pname = "bison";
    version = "3.8.2";
    url = "https://mirrors.kernel.org/gnu/bison/bison-3.8.2.tar.xz";
    hash = "sha256-m7oCFMz38QecXVkhAEUie89hlRmEDr+oDNOEnP9aW/I=";
    buildDeps = [
      texinfo
      help2man
      m4
      perl
      flex
    ];
    configureFlags = tripletNoNls;
    configureEnv = ''
      export M4="${m4}/bin/m4"
    '';
    postInstall = ''
      mkdir -p "$out/bin"
      cat > "$out/bin/yacc" <<YACC
      #!$AOS_BASH
      exec "$out/bin/bison" -y "\$@"
      YACC
      chmod +x "$out/bin/yacc"
    '';
    meta = gnuMeta "GNU parser generator, version 3.8.2" "https://www.gnu.org/software/bison/" "GPL-3.0-or-later";
  };

  autoconf = {
    pname = "autoconf";
    version = "2.69";
    url = "https://mirrors.kernel.org/gnu/autoconf/autoconf-2.69.tar.xz";
    hash = "sha256-ZOvOyfisWySHElqGp3YNJZGsnh09vVlIljP53mKldoQ=";
    buildDeps = [
      texinfo
      help2man
      m4
      perl
    ];
    configureFlags = tripletFlags;
    configureEnv = ''
      export M4="${m4}/bin/m4"
      export PERL="${perl}/bin/perl"
    '';
    meta = gnuMeta "GNU Autoconf, version 2.69" "https://www.gnu.org/software/autoconf/" "GPL-3.0-or-later";
  };

  automake = {
    pname = "automake";
    version = "1.16.1";
    url = "https://mirrors.kernel.org/gnu/automake/automake-1.16.1.tar.xz";
    hash = "sha256-XQW7OKI/0zErEK6pOED+7Ghb30pBFG54iChIFl066SE=";
    buildDeps = [
      texinfo
      help2man
      m4
      perl
      autoconf
    ];
    configureFlags = tripletFlags;
    configureEnv = ''
      export PERL="${perl}/bin/perl"
    '';
    postConfigure = ''
      mkdir -p t
      touch "$sourceDir/doc/amhello-1.0.tar.gz" 2>/dev/null || true
      find "$sourceDir/doc" -name '*.info' -exec touch {} + 2>/dev/null || true
    '';
    meta = gnuMeta "GNU Automake, version 1.16.1" "https://www.gnu.org/software/automake/" "GPL-2.0-or-later";
  };

  gperf = {
    pname = "gperf";
    version = "3.1";
    url = "https://mirrors.kernel.org/gnu/gperf/gperf-3.1.tar.gz";
    hash = "sha256-WIVGuUW7pLcLajphboC0q0ZuPzMCSjUvwhmBEs27OuI=";
    configureFlags = tripletFlags;
    useCxx = true;
    meta = gnuMeta "GNU perfect hash function generator, version 3.1" "https://www.gnu.org/software/gperf/" "GPL-3.0-or-later";
  };

  python3 = {
    name = "python-3.8.18";
    pname = "python";
    version = "3.8.18";
    url = "https://www.python.org/ftp/python/3.8.18/Python-3.8.18.tar.xz";
    hash = "sha256-P/txzTSaMmunsvrcfn34a6V33ZxJF+UqhAGtvadAXj8=";
    freezeAutotoolsTimestamps = false;
    configureScript = ''
      cat > Modules/Setup.local <<'SETUP_EOF'
      _posixsubprocess _posixsubprocess.c
      select selectmodule.c
      fcntl fcntlmodule.c
      _struct _struct.c
      math mathmodule.c _math.c
      binascii binascii.c
      _contextvars _contextvarsmodule.c
      _sha1 sha1module.c
      _sha256 sha256module.c
      _sha512 sha512module.c
      _md5 md5module.c
      _blake2 _blake2/blake2module.c _blake2/blake2b_impl.c _blake2/blake2s_impl.c
      _sha3 _sha3/sha3module.c
      _random _randommodule.c
      SETUP_EOF

      CC="$CC" \
      CXX="$CXX" \
      CFLAGS="$CFLAGS" \
      LDFLAGS="$LDFLAGS" \
      ./configure \
        --prefix="$out" \
        --build=${buildPlatform.config} \
        --host=${hostPlatform.config} \
        --disable-shared \
        --without-ensurepip \
        ac_cv_file__dev_ptmx=yes \
        ac_cv_file__dev_ptc=no
    '';
    postConfigure = ''
      sed -i '/^build_all:/s/ sharedmods / /' Makefile
    '';
    installScript = ''
      make SHELL="$CONFIG_SHELL" install SHAREDMODS=""
    '';
    postInstall = ''
      [ -f "$out/bin/python3.8" ] && [ ! -f "$out/bin/python3" ] && ln -sf python3.8 "$out/bin/python3"
      [ -f "$out/bin/python3" ] && [ ! -f "$out/bin/python" ] && ln -sf python3 "$out/bin/python"
      "$out/bin/python3" -E -S ${../../runtime_python_scripts.py} "$out"
    '';
    meta = gnuMeta "Python 3.8.18 minimal interpreter for build scripts" "https://www.python.org/" "PSF-2.0";
  };

  bash = {
    pname = "bash";
    version = "4.4";
    url = "https://mirrors.kernel.org/gnu/bash/bash-4.4.tar.gz";
    hash = "sha256-2GszksEgLo/1pCOzAuYoTbf49DXqnzm1sbIP06w238s=";
    buildDeps = autotoolsDeps;
    makeInfo = "${texinfo}/bin/makeinfo";
    configureFlags =
      tripletFlags
      ++ [
        "--without-bash-malloc"
        "--disable-nls"
      ];
    # This release does not declare the generated helper executables as
    # prerequisites of every consumer that invokes them.
    buildScript = ''
      make SHELL="$CONFIG_SHELL" -j"$NIX_BUILD_CORES"
    '';
    postInstall = ''
      [ -f "$out/bin/bash" ] && [ ! -f "$out/bin/sh" ] && ln -sf bash "$out/bin/sh"
    '';
    meta = gnuMeta "GNU Bourne-Again SHell, version 4.4" "https://www.gnu.org/software/bash/" "GPL-3.0-or-later";
  };

  coreutils = {
    pname = "coreutils";
    version = "8.30";
    url = "https://mirrors.kernel.org/gnu/coreutils/coreutils-8.30.tar.xz";
    hash = "sha256-6DGzqGCRSWzbpyBBH5dI3oFQd5j2Ewrervhy0gbhsFc=";
    buildDeps = autotoolsDeps ++ [perl];
    makeInfo = "${texinfo}/bin/makeinfo";
    configureFlags = tripletNoNls;
    postConfigure =
      if hostPlatform.constraints.cpu == "aarch64"
      then ''
        # stdbuf preloads this shared library; it cannot embed static libc.
        # Keep the executable link flags and select shared libc only here.
        printf '\nsrc/libstdbuf.so: LDFLAGS := $(filter-out -static,$(LDFLAGS)) -Wl,-rpath,%s/lib\n' \
          "$AOS_GLIBC" >> Makefile
      ''
      else "";
    meta = gnuMeta "GNU core utilities (ls, cat, cp, mv, etc.), version 8.30" "https://www.gnu.org/software/coreutils/" "GPL-3.0-or-later";
  };

  gnumake = {
    pname = "gnumake";
    version = "4.3";
    url = "https://mirrors.kernel.org/gnu/make/make-4.3.tar.gz";
    hash = "sha256-4F/d5HxffKRctpfpc4lP9PXXnhO3UO1X17Ztje/Hjhk=";
    buildDeps = autotoolsDeps;
    makeInfo = "${texinfo}/bin/makeinfo";
    configureFlags = tripletNoNls;
    meta = gnuMeta "GNU Make build automation tool, version 4.3" "https://www.gnu.org/software/make/" "GPL-3.0-or-later";
  };

  sed = {
    pname = "sed";
    version = "4.5";
    url = "https://mirrors.kernel.org/gnu/sed/sed-4.5.tar.xz";
    hash = "sha256-eq1zyIOcK9rcqUdviE0pU82s6VZ+zQ2Q+ZWfIp0Ua0A=";
    buildDeps = autotoolsDeps;
    makeInfo = "${texinfo}/bin/makeinfo";
    configureFlags = tripletNoNls;
    meta = gnuMeta "GNU stream editor, version 4.5" "https://www.gnu.org/software/sed/" "GPL-3.0-or-later";
  };

  grep = {
    pname = "grep";
    version = "3.1";
    url = "https://mirrors.kernel.org/gnu/grep/grep-3.1.tar.xz";
    hash = "sha256-22JcerO7PudXs5JqXPqNnhw5ka0kcHqD3eil7yv3oH4=";
    buildDeps = autotoolsDeps;
    makeInfo = "${texinfo}/bin/makeinfo";
    configureFlags =
      tripletNoNls
      ++ ["--disable-perl-regexp"];
    meta = gnuMeta "GNU grep pattern matching utility, version 3.1" "https://www.gnu.org/software/grep/" "GPL-3.0-or-later";
  };

  gawk = {
    pname = "gawk";
    version = "4.2.1";
    url = "https://mirrors.kernel.org/gnu/gawk/gawk-4.2.1.tar.xz";
    hash = "sha256-0RGXhedG1GqCCdKLLeQEpX+YOqSGcPTiJVMdO9wXVVE=";
    buildDeps = autotoolsDeps;
    makeInfo = "${texinfo}/bin/makeinfo";
    configureFlags = tripletNoNls;
    postInstall = ''
      [ -f "$out/bin/gawk" ] && [ ! -f "$out/bin/awk" ] && ln -sf gawk "$out/bin/awk"
    '';
    meta = gnuMeta "GNU awk pattern scanning and processing language, version 4.2.1" "https://www.gnu.org/software/gawk/" "GPL-3.0-or-later";
  };

  findutils = {
    pname = "findutils";
    version = "4.6.0";
    url = "https://mirrors.kernel.org/gnu/findutils/findutils-4.6.0.tar.gz";
    hash = "sha256-3tTJ9zcxzUj+w7a9rMzolkc7bY4zfpYS4WzxQxuxFp0=";
    buildDeps = autotoolsDeps;
    makeInfo = "${texinfo}/bin/makeinfo";
    configureFlags = tripletNoNls;
    cppflags = "-nostdinc -isystem $GCC_INCDIR -isystem $GCC_INCDIR-fixed -isystem $AOS_GLIBC/include -D_IO_ftrylockfile -D_IO_IN_BACKUP=0x100 -include sys/sysmacros.h";
    meta = gnuMeta "GNU find, xargs, and locate utilities, version 4.6.0" "https://www.gnu.org/software/findutils/" "GPL-3.0-or-later";
  };

  diffutils = {
    pname = "diffutils";
    version = "3.6";
    url = "https://mirrors.kernel.org/gnu/diffutils/diffutils-3.6.tar.xz";
    hash = "sha256-1iHovdS1c5GMgUX3rmGBfRvp3rTI0jKKZc6o4R14O9Y=";
    buildDeps = autotoolsDeps;
    makeInfo = "${texinfo}/bin/makeinfo";
    configureFlags = tripletNoNls;
    postUnpack = ''
      if [ -f man/help2man ]; then
        printf '#!%s\nexit 0\n' "$AOS_BASH" > man/help2man
        chmod +x man/help2man
        find . -name '*.1' -exec touch {} + 2>/dev/null || true
      fi
    '';
    meta = gnuMeta "GNU file comparison utilities (diff, cmp, sdiff, diff3), version 3.6" "https://www.gnu.org/software/diffutils/" "GPL-3.0-or-later";
  };

  tar = {
    pname = "tar";
    version = "1.30";
    url = "https://mirrors.kernel.org/gnu/tar/tar-1.30.tar.xz";
    hash = "sha256-8b+S27HhqyeRGoYeqN3oII7ndIZsRsC7bq1B9NH00tM=";
    buildDeps = autotoolsDeps;
    makeInfo = "${texinfo}/bin/makeinfo";
    configureFlags = tripletNoNls;
    meta = gnuMeta "GNU tar archiving utility, version 1.30" "https://www.gnu.org/software/tar/" "GPL-3.0-or-later";
  };

  gzip = {
    pname = "gzip";
    version = "1.9";
    url = "https://mirrors.kernel.org/gnu/gzip/gzip-1.9.tar.xz";
    hash = "sha256-rlBhRPwZi9j4Hx9K0ZzmPVotZeQjMyVZd88dzxR5CJo=";
    buildDeps = autotoolsDeps;
    makeInfo = "${texinfo}/bin/makeinfo";
    configureFlags = [];
    cppflags = "-nostdinc -isystem $GCC_INCDIR -isystem $GCC_INCDIR-fixed -isystem $AOS_GLIBC/include -D_IO_ftrylockfile -D_IO_IN_BACKUP=0x100";
    meta = gnuMeta "GNU gzip compression utility, version 1.9" "https://www.gnu.org/software/gzip/" "GPL-3.0-or-later";
  };

  patch = {
    pname = "patch";
    version = "2.7.6";
    url = "https://mirrors.kernel.org/gnu/patch/patch-2.7.6.tar.xz";
    hash = "sha256-rGEL2per4Nn2t8ljJVoR3LGWwl4zfGH5Tkd41jLx2P0=";
    buildDeps = autotoolsDeps;
    makeInfo = "${texinfo}/bin/makeinfo";
    configureFlags = [];
    meta = gnuMeta "GNU patch file patching utility, version 2.7.6" "https://www.gnu.org/software/patch/" "GPL-3.0-or-later";
  };
}
