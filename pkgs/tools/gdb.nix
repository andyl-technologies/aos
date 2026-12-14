##! GNU GDB — source-level debugger and remote debugging client
{
  lib,
  mkAutotoolsPackage,
  fetchurl,
  bison,
  flex,
  texinfo,
  pkg-config,
  file,
  perl,
  gettext,
  python3,
  gmp,
  mpfr,
  expat,
  readline,
  ncurses,
  zlib,
  xz,
  zstd,
  bash,
  stdenv,
  buildPackages,
}: let
  version = "17.2";
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;
  mkCcForBuild = import ../build-support/_builders/_cc-for-build.nix;
  pythonConfigureProgram =
    if isDarwinCross
    then "$PWD/aos-python-config"
    else "${python3}/bin/python3";
in
  mkAutotoolsPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "gdb";
    smokeTest = lib.qualification.commandProbe {
      "primary" = {
        "artifacts" = [];
        "expected" = "GDB decodes the debug object and emits the exact integer value.";
        "files" = {
          "program.c" = "int qualification_value = 42;\nint main(void) { return 0; }\n";
        };
        "input" = "A debug executable containing a global integer symbol.";
        "operation" = "Load its symbols with GDB and print the global value.";
        "steps" = [
          {
            "argv" = [
              "@cc@"
              "-g"
              "program.c"
              "-o"
              "program"
            ];
            "exit_code" = 0;
            "stderr" = {
              "exact" = "";
            };
            "stdout" = {
              "exact" = "";
            };
          }
          {
            "argv" = [
              "@out@/bin/gdb"
              "--batch"
              "--quiet"
              "-ex"
              "file program"
              "-ex"
              "print qualification_value"
            ];
            "exit_code" = 0;
            "stderr" = {
              "exact" = "";
            };
            "stdout" = {
              "exact" = "$1 = 42\n";
            };
          }
        ];
      };
      "badInput" = {
        "artifacts" = [];
        "expected" = "GDB rejects the file format with status 1.";
        "files" = {
          "invalid" = "not an executable\n";
        };
        "input" = "A text file that is not an executable or object file.";
        "operation" = "Load the malformed object with GDB's file command.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/gdb"
              "--batch"
              "--quiet"
              "-ex"
              "file invalid"
            ];
            "exit_code" = 1;
            "observes_rejection" = true;
            "stdout" = {
              "exact" = "";
            };
          }
        ];
      };
    };

    inherit version;

    src = fetchurl {
      urls = [
        "https://ftp.gnu.org/gnu/gdb/gdb-${version}.tar.xz"
        "https://mirrors.kernel.org/gnu/gdb/gdb-${version}.tar.xz"
      ];
      hash = "sha256-HANsDXLks9H7XJTIhjKt1vnXb018TS6nk8EqnxmjIow=";
    };
    sourceRoot = "gdb-${version}";

    extraBuildDeps = [
      bison
      flex
      texinfo
      pkg-config
      file
      perl
      gettext
      python3
    ];
    runtimeDeps =
      [
        bash
        python3
        gmp
        mpfr
        expat
        readline
        ncurses
        zlib
        xz
        zstd
      ]
      ++ lib.optionals isDarwinCross [gettext.lib];
    propagatedDeps = [];
    disallowedReferences = lib.optionals isDarwinCross [
      buildPackages.bash
      buildPackages.cc
      buildPackages.llvm
    ];

    dontDisableStatic = true;

    preConfigure = lib.optionalString isDarwinCross (
      ''
        # Top-level binutils-gdb rejects unversioned Darwin targets and
        # has no native AArch64 Darwin backend. A versioned x86_64
        # debugger target enables the Darwin client on both Darwin host
        # architectures; --enable-targets=all retains the multiarch and
        # remote-debugging backends.
        # The native compiler wrapper inherits the target hardening and
        # SDK environment. Isolate GDB's build-machine generators from
        # Darwin-only flags such as arm64 PAC before invoking it.
      ''
      + mkCcForBuild {cxx = true;}
      + ''
        export CFLAGS_FOR_BUILD=
        export CXXFLAGS_FOR_BUILD=
        export LDFLAGS_FOR_BUILD=

        cat > aos-python-config <<'PYTHON_CONFIG'
        #!${buildPackages.bash}/bin/bash
        # GDB invokes this as "program python-config.py --option".  A
        # target Python cannot run on the Linux builder, so answer the
        # configuration query directly from the target package.
        case "$2" in
          --includes|--cflags)
            echo "-I${python3}/include/python3.14"
            ;;
          --libs|--ldflags)
            echo "-L${python3}/lib -lpython3.14"
            ;;
          --prefix|--exec-prefix)
            echo "${python3}"
            ;;
          *)
            exit 1
            ;;
        esac
        PYTHON_CONFIG
        chmod +x aos-python-config
      ''
    );

    configureFlags =
      lib.optionals isDarwinCross [
        "--target=x86_64-apple-darwin22"
        "--program-prefix="
      ]
      ++ [
        "--enable-targets=all"
        "--enable-64-bit-bfd"
        "--enable-tui"
        "--with-python=${pythonConfigureProgram}"
        "--with-python-libdir=${python3}/lib"
        "--with-system-readline"
        "--with-system-zlib"
        "--with-expat"
        "--with-lzma"
      ];

    makeFlags = lib.optionals isDarwinCross [
      "CC_FOR_BUILD=$PWD/.aos-build-tools/cc-for-build"
      "CXX_FOR_BUILD=$PWD/.aos-build-tools/cxx-for-build"
      "CFLAGS_FOR_BUILD="
      "CXXFLAGS_FOR_BUILD="
      "LDFLAGS_FOR_BUILD="
    ];
    buildFlags = ["all-gdb" "all-gdbserver"];
    installTargets = ["install-gdb" "install-gdbserver"];

    postInstall = ''
      for script in "$out/bin/gdb-add-index" "$out/bin/gcore" "$out/bin/gstack"; do
        [ -f "$script" ] || continue
        sed -i "1s|^#!.*|#!${bash}/bin/bash|" "$script"
      done
      test -x "$out/bin/gdb"
      ${
        if isDarwinCross
        then ''
          ${buildPackages.llvm}/bin/llvm-objdump --macho --private-header \
            "$out/bin/gdb" >/dev/null
        ''
        else ''
          test -x "$out/bin/gdbserver"
          "$out/bin/gdb" --batch \
            -ex 'python import sys; assert sys.version_info >= (3, 14)' \
            -ex 'set architecture i386:x86-64' \
            -ex 'set architecture aarch64' \
            -ex 'show architecture'
        ''
      }
      mkdir -p "$out/share/licenses/gdb"
      cp COPYING3 "$out/share/licenses/gdb/GPL-3.0.txt"
    '';

    meta = {
      description = "GNU debugger with multi-architecture remote debugging support";
      homepage = "https://www.gnu.org/software/gdb/";
      license = "GPL-3.0-or-later";
      mainProgram = "gdb";
    };
  }
