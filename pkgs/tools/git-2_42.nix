##! git-2_42 -- Pinned minimum Git for registry compatibility tests
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  pkg-config,
  patch,
  perl,
  python3,
  autoconf,
  curl,
  openssl,
  zlib,
  expat,
  pcre2,
  gettext,
  bash,
  stdenv,
  buildPackages,
}: let
  version = "2.42.0";
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;
  buildBash =
    if isDarwinCross
    then buildPackages.bash
    else bash;
  buildPerl =
    if isDarwinCross
    then buildPackages.perl
    else perl;
  buildPython3 =
    if isDarwinCross
    then buildPackages.python3
    else python3;
  gettextRuntime =
    if isDarwinCross
    then gettext.lib
    else gettext;
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "git-2_42";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "A fixed byte sequence to encode as a Git blob object.";
        operation = "Compute the blob object identifier with Git 2.42 hash-object.";
        expected = "Git emits the exact SHA-1 object identifier.";
        argv = ["@out@/bin/git" "hash-object" "--stdin"];
        stdin = "qualification object\n";
        stdout = "157adbdcc19d3c521d96614eb0e7af902f2bdfb4\n";
        stderr = "";
      };
      badInput = {
        input = "A path that does not exist.";
        operation = "Hash the missing path as a Git object.";
        expected = "Git rejects the missing input with status 128.";
        argv = ["@out@/bin/git" "hash-object" "@work@/bad-input/missing"];
        exitCode = 128;
        stdout = "";
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://mirrors.edge.kernel.org/pub/software/scm/git/git-${version}.tar.xz"
        "https://www.kernel.org/pub/software/scm/git/git-${version}.tar.xz"
      ];
      hash = "sha256-MnghDp/SmUuEhN1+Pd2eqLlA71IXDNtgbaqU2IfJOw0=";
    };
    sourceRoot = "git-${version}";

    # OpenSSL 4 hides ASN.1 string fields behind its public accessors.
    patches = [./git-patches/2.42-openssl-asn1-accessors.patch];

    extraBuildDeps =
      [
        pkg-config
        patch
        perl
        python3
        autoconf
      ]
      ++ [
        (
          if isDarwinCross
          then buildPackages.gettext
          else gettext
        )
      ];
    runtimeDeps = [
      curl
      openssl
      zlib
      expat
      pcre2
      gettextRuntime
      perl
      python3
      bash
    ];
    propagatedDeps = [];
    disallowedReferences = lib.optionals isDarwinCross [
      buildBash
      buildPerl
      buildPython3
      buildPackages.gettext
    ];

    dontDisableStatic = true;

    preConfigure =
      ''
        # This compatibility release predates C23's unreachable macro,
        # which conflicts with its reflog helper under newer GCC defaults.
        export CFLAGS="''${CFLAGS:--g -O2 -Wall} -std=gnu11"

        # Runtime dependencies do not add their configuration tools to PATH.
        export CURL_CONFIG=${curl}/bin/curl-config

        make configure
      ''
      + lib.optionalString isDarwinCross ''
        # These runtime probes describe fixed Darwin libc behavior. Seed
        # them when the target binaries cannot run on the Linux builder.
        export ac_cv_fread_reads_directories=yes
        export ac_cv_snprintf_returns_bogus=no
        export ac_cv_iconv_omits_bom=no
      ''
      + lib.optionalString (stdenv.isCross && stdenv.hostPlatform.isLinux) ''
        # Git's libc probes accept directory fopen and C99 truncation
        # results on the target; configure cannot execute them itself.
        export ac_cv_fread_reads_directories=yes
        export ac_cv_snprintf_returns_bogus=no
      '';

    configureFlags =
      [
        "--with-curl=${curl}"
        "--with-openssl=${openssl}"
        "--with-expat=${expat}"
        "--with-zlib=${zlib}"
        "--with-pcre2=${pcre2}"
        "--with-libpcre2"
        "--without-tcltk"
      ]
      # Darwin's precompose support calls iconv directly; its SDK provides the
      # canonical header and system-library stub.
      ++ lib.optional (!isDarwinCross) "--without-iconv";

    # Git's Makefile runs uname independently of configure. Override the Linux
    # builder result so config.mak.uname selects the target Darwin capabilities.
    makeFlags =
      [
        "NO_INSTALL_HARDLINKS=1"
        "SHELL_PATH=${buildBash}/bin/bash"
        "PERL_PATH=${buildPerl}/bin/perl"
        "PYTHON_PATH=${buildPython3}/bin/python3"
      ]
      ++ lib.optionals isDarwinCross [
        "uname_S=Darwin"
        "uname_M=${stdenv.hostPlatform.darwinArch}"
        "uname_R=22.1.0"
      ];

    postInstall = lib.optionalString isDarwinCross ''
      retarget_tool_root() {
        nativeRoot=$1
        targetRoot=$2
        [ "$nativeRoot" = "$targetRoot" ] && return
        if [ "''${#nativeRoot}" -ne "''${#targetRoot}" ]; then
          echo "cannot retarget unequal-length store paths" >&2
          exit 1
        fi
        # Git also compiles these paths into Mach-O binaries, so search
        # binary and text outputs. Equal-length replacement preserves
        # load-command and string-table offsets.
        { grep -rlZ -F "$nativeRoot" "$out" 2>/dev/null || true; } \
          | xargs -0 -r sed -i "s|$nativeRoot|$targetRoot|g"
      }
      retarget_tool_root ${buildBash} ${bash}
      retarget_tool_root ${buildPerl} ${perl}
      retarget_tool_root ${buildPython3} ${python3}
    '';

    meta = {
      description = "git 2.42.0 -- pinned registry compatibility floor";
      homepage = "https://git-scm.com";
      license = "GPL-2.0-only";
    };
  }
