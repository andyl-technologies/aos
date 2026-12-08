##! Shared builder for intermediate OpenJDK bootstrap compilers.
##! Underscore prefix = not auto-discovered. Imported by openjdk-N.nix files.
{
  lib,
  stdenv,
  buildPackages,
  fetchurl,
  mkDerivation,
  gnumake,
  autoconf,
  bash,
  which,
  zip,
  unzip,
  gawk,
  coreutils,
  zlib,
  alsa-lib,
  binutils,
  cups,
  file,
  fontconfig,
  freetype,
  xorg-stubs,
  bootstrapTools,
  krb5 ? null,
}: {
  major,
  version,
  build,
  srcHash,
  prevJdk,
  platformSupport ?
    if major < 17
    then lib.packagePlatform.presets.linuxAndDarwinX86Toolchain
    else lib.packagePlatform.presets.linuxAndDarwinToolchain,
  repoSuffix ? "u",
  extraConfigureFlags ? [],
  extraBuildDeps ? [],
  extraDarwinFrameworks ? [],
  extraPatches ? [],
  smokeTest ?
    lib.qualification.commandProbe {
      "primary" = {
        "artifacts" = [];
        "expected" = "The packaged toolchain produces runnable bytecode that prints 42.";
        "files" = {
          "Answer.java" = "public final class Answer {\n    public static void main(String[] arguments) {\n        System.out.println(19 + 23);\n    }\n}\n";
        };
        "input" = "A Java class that prints the sum of 19 and 23.";
        "operation" = "Compile the class with javac and execute it with java.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/javac"
              "Answer.java"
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
              "@out@/bin/java"
              "-cp"
              "."
              "Answer"
            ];
            "exit_code" = 0;
            "stderr" = {
              "exact" = "";
            };
            "stdout" = {
              "exact" = "42\n";
            };
          }
        ];
      };
      "badInput" = {
        "artifacts" = [];
        "expected" = "javac rejects the source with its compilation-failure status.";
        "files" = {
          "Invalid.java" = "public final class Invalid {\n    public static int answer() { return; }\n}\n";
        };
        "input" = "A Java class whose return statement has no expression.";
        "operation" = "Compile the malformed class with javac.";
        "steps" = [
          {
            "argv" = [
              "@out@/bin/javac"
              "Invalid.java"
            ];
            "exit_code" = 1;
            "observes_rejection" = true;
          }
        ];
      };
    },
}: let
  darwinToolsLib = import ./_darwin-tools;
  mkQualifiedDerivation = attrs:
    mkDerivation (attrs
      // (
        if smokeTest == null
        then {}
        else {inherit smokeTest;}
      ));
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;
  isLinuxCross = stdenv.isCross && stdenv.hostPlatform.isLinux;
  isLinuxArmCross = stdenv.isCross && stdenv.hostPlatform.isLinux && stdenv.hostPlatform.isAarch64;
  buildTarget =
    if isDarwinCross || isLinuxArmCross
    then "images"
    else "bootcycle-images";
  jdkImage =
    if isDarwinCross || isLinuxArmCross
    then "build/*/images/jdk"
    else "build/*/bootcycle-build/images/jdk";
  buildTools =
    if isDarwinCross
    then buildPackages
    else {
      inherit
        gnumake
        autoconf
        bash
        which
        zip
        unzip
        gawk
        coreutils
        binutils
        file
        ;
    };

  # Boot Java executes build-time generators; target compilers still build the JVM.
  bootJdk =
    if isDarwinCross || isLinuxArmCross
    then builtins.getAttr "openjdk-${toString (major - 1)}" buildPackages
    else prevJdk;

  # A matching native JDK assembles images without an auxiliary host JVM build.
  buildJdk =
    if isDarwinCross || isLinuxArmCross
    then builtins.getAttr "openjdk-${toString major}" buildPackages
    else null;
  linuxBuildJdkFlag =
    if isLinuxArmCross
    then " --with-build-jdk=${buildJdk}"
    else "";

  # jpackage embeds native launchers in the module image, beyond ELF scrubbing.
  # Replace the full compiler prefix, including its hash, but retain assertions.
  linuxJpackageCxxFlag =
    if isLinuxCross && major >= 14
    then " -ffile-prefix-map=${stdenv.gcc}=/aos-toolchain"
    else "";
  # JDK 16 and 17 omit the configured X include directory from several headless AWT
  # compilation rules when cross compiling. Keep those rules on the target
  # header set selected by configure.
  linuxLegacyX11CFlag =
    if isLinuxCross && major >= 16 && major <= 17
    then " -I${xorg-stubs}/include"
    else "";

  nativeMig =
    if isDarwinCross
    then
      import ../../darwin/_darwin-mig.nix {
        inherit fetchurl buildPackages;
      }
    else null;
  # JDK 11 and later invoke MIG while generating the Darwin serviceability agent.
  darwinMigCompiler =
    if isDarwinCross && major >= 11
    then ''

      # Apple's MIG driver must preprocess Mach definitions with the
      # target compiler. Without MIGCC, this cross build invokes
      # `env -E` instead of a compiler during source generation.
      export MIGCC="${stdenv.cc}/bin/cc"
    ''
    else "";
  tag = "jdk-${version}+${build}";
  repo = "jdk${toString major}${repoSuffix}";
  # JDK 9/10 interpret --with-freetype as a filesystem prefix; the bundled/system
  # selector was introduced in JDK 11. Use the target AOS library on older ports.
  darwinFreetypeFlags =
    if major <= 10
    then "--with-freetype-include=${freetype}/include/freetype2 --with-freetype-lib=${freetype}/lib"
    else "--with-freetype=bundled";
  # JDK 9 still uses pre-C23 unspecified-argument C declarations. Confine
  # their compatibility mode to C; the build phase removes copied VM flags.
  darwinLegacyCFlag =
    if major == 9
    then "-std=gnu17 "
    else "";

  # Their Clang setup predates the compiler's C++17 default and requires the
  # same GNU C++98 dialect that the GCC path already selects upstream.
  darwinLegacyCxxFlag =
    if major <= 10
    then "-std=gnu++98"
    else "";
  darwinFrameworkFlags = builtins.concatStringsSep " " (
    builtins.map (
      framework: "-F${framework}/Library/Frameworks"
    )
    extraDarwinFrameworks
  );
  darwinFrameworkRpathFlags = builtins.concatStringsSep " " (
    builtins.map (
      framework: "-Wl,-rpath,${framework}/Library/Frameworks"
    )
    extraDarwinFrameworks
  );
  darwinKrb5 =
    if isDarwinCross
    then assert krb5 != null; krb5
    else "";
  jdkTreePrefix =
    if major == 9
    then "jdk/"
    else "";
  hotspotTreePrefix =
    if major == 9
    then "hotspot/"
    else "";
  autoconfDir =
    if major == 9
    then "common/autoconf"
    else "make/autoconf";
  extraCfgStr = builtins.concatStringsSep " " extraConfigureFlags;
in
  mkQualifiedDerivation {
    pname = "openjdk-${toString major}";
    inherit platformSupport;
    inherit version;

    src = fetchurl {
      urls = [
        "https://github.com/openjdk/${repo}/archive/refs/tags/${tag}.tar.gz"
      ];
      hash = srcHash;
    };

    buildDeps =
      [
        buildTools.gnumake
        buildTools.autoconf
        buildTools.bash
        buildTools.which
        buildTools.zip
        buildTools.unzip
        buildTools.gawk
        buildTools.coreutils
        buildTools.binutils
        buildTools.file
        xorg-stubs
      ]
      ++ (
        if isDarwinCross
        then [nativeMig buildTools.python3 buildJdk]
        else []
      )
      ++ extraBuildDeps;
    runtimeDeps =
      [
        zlib
        fontconfig
        freetype
      ]
      ++ (
        if isDarwinCross
        then
          extraDarwinFrameworks
          ++ [darwinKrb5]
        else []
      );

    patches = extraPatches;

    phases = [
      {
        name = "unpack";
        script = ''
          tar xf $src
          cd jdk*-*

          AOS_IS_DARWIN_CROSS=${
            if isDarwinCross
            then "1"
            else "0"
          } \
          AOS_MAJOR=${toString major} \
          AOS_PATCH_MEDIALIB=${
            if isDarwinCross
            then "${darwinToolsLib.patchMediaLib}"
            else ""
          } \
          "$CONFIG_SHELL" ${./_openjdk-bootstrap-unpack.sh}
        '';
      }
      {
        name = "configure";
        script =
          if isDarwinCross
          then ''
            AOS_MAJOR=${toString major} \
            AOS_AUTOCONF_DIR=${autoconfDir} \
            AOS_JDK_TREE_PREFIX=${jdkTreePrefix} \
            AOS_HOTSPOT_TREE_PREFIX=${hotspotTreePrefix} \
            AOS_NATIVE_MIG=${nativeMig} \
            AOS_DARWIN_KRB5=${darwinKrb5} \
            AOS_CUPS=${cups} \
            "$CONFIG_SHELL" ${./_openjdk-bootstrap-darwin-patch.sh}

            AOS_MAJOR=${toString major} \
            AOS_AUTOCONF_DIR=${autoconfDir} \
            AOS_JDK_TREE_PREFIX=${jdkTreePrefix} \
            "$CONFIG_SHELL" ${./_openjdk-bootstrap-darwin-headless.sh}

                        # Install Linux-hosted Darwin shims (xattr, SetFile, build-clang*).
                        darwinTools=$TMPDIR/darwin-tools
                        mkdir -p "$darwinTools"
                        ${darwinToolsLib.installXattr {
              inherit buildTools;
              dest = "$darwinTools/xattr";
            }}
                        ${darwinToolsLib.installSetFile {
              inherit buildTools;
              dest = "$darwinTools/SetFile";
            }}
                        ${darwinToolsLib.installBuildClangWrappers {
              inherit buildTools;
              dir = "$darwinTools";
              cxxExtraFlag = darwinLegacyCxxFlag;
            }}

                        # LLVM supplies native inspectors/editors for emitted Mach-O files.
                        ln -s ${buildTools.llvm}/bin/llvm-otool "$darwinTools/otool"
                        ln -s ${buildTools.llvm}/bin/llvm-install-name-tool \
                          "$darwinTools/install_name_tool"
                        export PATH="$darwinTools:$PATH"

                        # The cross derivation contains both the previous boot
                        # JDK and the current native BuildJDK. A global library
                        # search path can mix their same-named JNI libraries
                        # (for example JDK 20 libnio with JDK 21 libnet). Every
                        # AOS native tool has a complete rpath, so isolate each
                        # JDK to its own adjacent libraries.
                        export LD_LIBRARY_PATH=

                        # The cross stdenv's global C++ search path describes the Darwin
                        # target. It must not leak into BuildJDK/ADLC, while target c++
                        # already receives its libc++ headers from the cc wrapper.
                        export CPLUS_INCLUDE_PATH=

                        # The native stdenv records -rpath-link for ELF linkers. Darwin's
                        # ld64 has no equivalent option, so retain the target library
                        # rpaths while removing only that Linux-specific search hint.
                        darwinLdflags=
                        for flag in ''${NIX_LDFLAGS:-}; do
                          case "$flag" in
                            -Wl,-rpath-link,*) ;;
                            *) darwinLdflags="$darwinLdflags $flag" ;;
                          esac
                        done

                        # Configure the emitted JDK for Darwin while retaining a native
                        # boot JDK. Darwin uses its CoreAudio port, so ALSA must not enter
                        # either the target inputs or configure result.
                        $CONFIG_SHELL configure \
                          BUILD_CC=$darwinTools/build-clang \
                          BUILD_CXX=$darwinTools/build-clang++ \
                          --openjdk-target=${stdenv.hostPlatform.config} \
                          --with-toolchain-type=clang \
                          --with-sysroot=${stdenv.sdk} \
                          --with-boot-jdk=${bootJdk} \
                          --with-build-jdk=${buildJdk} \
                          --enable-headless-only \
                          --with-native-debug-symbols=none \
                          --disable-warnings-as-errors \
                          --with-zlib=system \
                          --with-libjpeg=bundled \
                          --with-giflib=bundled \
                          --with-libpng=bundled \
                          --with-lcms=bundled \
                          ${darwinFreetypeFlags} \
                          --with-cups-include=${cups}/include \
                          --x-includes=${xorg-stubs}/include \
                          --x-libraries=${xorg-stubs}/lib \
                          --with-version-build=${build} \
                          --with-version-opt=aos \
                          --with-version-pre= \
                          --with-extra-cflags="${darwinLegacyCFlag}-Wno-error -fcommon -fno-delete-null-pointer-checks ${darwinFrameworkFlags}" \
                          --with-extra-cxxflags="-Wno-error -fno-delete-null-pointer-checks ${darwinLegacyCxxFlag} ${darwinFrameworkFlags}" \
                          --with-extra-ldflags="$darwinLdflags ${darwinFrameworkFlags} ${darwinFrameworkRpathFlags}" \
                          --with-jobs=$NIX_BUILD_CORES \
                          ${extraCfgStr}
                        grep -q '^ENABLE_HEADLESS_ONLY := true$' build/*/spec.gmk
          ''
          else ''
            # GCC 16 defaults C sources to C23. The bootstrap ladder starts
            # with pre-C23 native code whose empty parameter lists retain
            # their historical unspecified-argument meaning under C17.
            $CONFIG_SHELL configure \
              --with-boot-jdk=${bootJdk}${linuxBuildJdkFlag} \
              --enable-headless-only \
              --with-native-debug-symbols=none \
              --disable-warnings-as-errors \
              --with-zlib=system \
              --with-libjpeg=bundled \
              --with-giflib=bundled \
              --with-libpng=bundled \
              --with-lcms=bundled \
              --with-cups-include=${cups}/include \
              --with-alsa=${alsa-lib} \
              --with-freetype-include=${freetype}/include/freetype2 \
              --with-freetype-lib=${freetype}/lib \
              --x-includes=${xorg-stubs}/include \
              --x-libraries=${xorg-stubs}/lib \
              --with-version-build=${build} \
              --with-version-opt=aos \
              --with-version-pre= \
              --with-extra-cflags="-std=gnu17 -Wno-error -fcommon -fno-lifetime-dse -fno-delete-null-pointer-checks${linuxLegacyX11CFlag}" \
              --with-extra-cxxflags="-Wno-error -fno-lifetime-dse -fno-delete-null-pointer-checks${linuxJpackageCxxFlag}" \
              --with-extra-ldflags="''${NIX_LDFLAGS:-}" \
              --with-jobs=$NIX_BUILD_CORES \
              ${extraCfgStr}
          '';
      }
      {
        name = "build";
        script = ''
          # Remove -z defs from generated spec.gmk — our xorg-stubs don't
          # export all X11 symbols and some JDK libs use runtime-resolved deps
          find build -name 'spec.gmk' 2>/dev/null | while read f; do
            # Older configure releases also copy extra C flags into HotSpot's
            # C++ flags. Keep the C17 compatibility mode confined to C code.
            sed -i \
              '/^JVM_CFLAGS[[:space:]]*:=/s/-std=gnu17[[:space:]]*//g' \
              "$f"
            sed -i \
              '/^EXTRA_CFLAGS[[:space:]]*=/s/-std=gnu17[[:space:]]*//g' \
              "$f"
            test "$(sed -n '/^JVM_CFLAGS[[:space:]]*:=/p' "$f" | grep -Fc -- '-std=gnu17')" -eq 0
            test "$(sed -n '/^EXTRA_CFLAGS[[:space:]]*=/p' "$f" | grep -Fc -- '-std=gnu17')" -eq 0

            sed -i 's/-Xlinker -z -Xlinker defs//g; s/-Wl,-z,defs//g' "$f" 2>/dev/null || true
          done${darwinMigCompiler}

          make ${buildTarget} JOBS=$NIX_BUILD_CORES
        '';
      }
      {
        name = "install";
        script =
          if isDarwinCross
          then ''
            mkdir -p $out
            cp -a ${jdkImage}/* $out/
            test -x "$out/bin/java"
            test -x "$out/bin/javac"
            test -f "$out/lib/server/libjvm.dylib"
            test ! -e "$out/lib/libosxui.dylib"
            test ! -e "$out/lib/shaders.metallib"
          ''
          else ''
            mkdir -p $out
            cp -a ${jdkImage}/* $out/

            # Patch ELF binaries with the correct dynamic linker and rpath
            INTERP=$(cat "${bootstrapTools}/nix-support/dynamic-linker")
            BT_LIB=$(dirname "$INTERP")

            # Find libstdc++ directory (nested under lib/gcc/...)
            STDCXX_FILE=$(find "$BT_LIB" -name 'libstdc++.so.6' -not -name '*.py' 2>/dev/null | head -1)
            STDCXX_DIR=""
            if [ -n "$STDCXX_FILE" ]; then
              STDCXX_DIR=$(dirname "$STDCXX_FILE")
            fi
            RPATH="$out/lib:$out/lib/jli:$out/lib/server:$BT_LIB"
            if [ -n "$STDCXX_DIR" ]; then
              RPATH="$RPATH:$STDCXX_DIR"
            fi
            # Add runtime dependency library paths
            RPATH="$RPATH:${zlib}/lib:${fontconfig}/lib:${freetype}/lib"

            # Patch executables
            for f in $out/bin/* $out/lib/jspawnhelper; do
              if [ -f "$f" ] && [ ! -L "$f" ]; then
                patchelf --set-interpreter "$INTERP" \
                         --set-rpath "$RPATH" \
                         "$f" 2>/dev/null || true
              fi
            done

            # Patch shared libraries
            find $out/lib -name '*.so' -o -name '*.so.*' | while read f; do
              if [ -f "$f" ] && [ ! -L "$f" ]; then
                patchelf --set-rpath "$RPATH" \
                         "$f" 2>/dev/null || true
              fi
            done
          '';
      }
    ];

    meta = {
      description = "OpenJDK ${toString major} — bootstrap chain intermediate";
      homepage = "https://openjdk.org";
      license = "GPL-2.0-with-classpath-exception";
    };
  }
