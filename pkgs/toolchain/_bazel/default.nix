##! Shared builder for Bazel versions.
##! Underscore prefix = not auto-discovered. Imported by bazel-N.nix files.
##!
##! Three-stage bootstrap: (1) source-built bazel-bootstrap vendors external deps
##! into a fixed-output derivation, (2) compile.sh builds a minimal Bazel
##! from javac, (3) that minimal Bazel builds the real Bazel using vendored
##! deps with --repository_disable_download.
{
  mkDerivation,
  fetchurl,
  lib,
  stdenv,
  buildPackages,
  bash,
  coreutils,
  which,
  zip,
  unzip,
  gawk,
  python3,
  openjdk-21,
  gcc,
  binutils,
  grep,
  gzip,
  patch,
  diffutils,
  findutils,
  sed,
  tar,
  xz,
  file,
  patchelf,
  bazel-bootstrap,
  nativeBazelBootstrap ? null,
  qemu-img ? null,
  bootstrapTools,
  gcc-libs,
  llvm,
}: {
  version,
  srcHash,
  vendorDepsHash,
  platformSupport,
  source ? null,
  update ? null,
  smokeTest ? null,
  # Major version string for the version check test (e.g. "7.7", "8.6", "9.0")
  versionCheck ? builtins.substring 0 3 version,
}: let
  mkQualifiedDerivation = attrs:
    mkDerivation (attrs
      // (
        if smokeTest == null
        then {}
        else {inherit smokeTest;}
      ));
  isCross = stdenv.isCross;
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;
  bootstrapJavaRuntime =
    if source == null
    then "local_jdk_21"
    else "local_jdk";
  needsDarwinMdns = builtins.compareVersions version "8.0.0" >= 0;
  needsRulesJavaRuntime = builtins.compareVersions version "9.0.0" >= 0;
  darwinIOKitUserSrc =
    if isDarwinCross
    then
      fetchurl {
        urls = [
          "https://github.com/apple-oss-distributions/IOKitUser/archive/323ead896d04424f87184d8f6ff0cce811aab106.tar.gz"
        ];
        hash = "sha256-Gg76WBI81dEDJ1pd+vLXXjoKVjhHXS17tXPdBL/zD8w=";
      }
    else null;
  darwinXnuSrc =
    if isDarwinCross
    then
      fetchurl {
        urls = [
          "https://github.com/apple-oss-distributions/xnu/archive/f6217f891ac0bb64f3d375211650a4c1ff8ca1ea.tar.gz"
        ];
        hash = "sha256-B2MUbStUWbBw2AKqupUmzq1/sNVdDVG6AGmBgDAVCxU=";
      }
    else null;
  darwinLibnotifySrc =
    if isDarwinCross
    then
      fetchurl {
        urls = [
          "https://github.com/apple-oss-distributions/Libnotify/archive/715d461778f6b93c821d99390a0078bd6f6d8c04.tar.gz"
        ];
        hash = "sha256-3Y5oYWjcpcOLtnDDn00x8JLjfdbaOwMy9S4ywbjuMws=";
      }
    else null;
  darwinMdnsResponderSrc =
    if isDarwinCross && needsDarwinMdns
    then
      fetchurl {
        urls = [
          "https://github.com/darlinghq/darling-mDNSResponder/archive/7e38ef562b4f3d41bffabb3e30d844d8042d3bbd.tar.gz"
        ];
        hash = "sha256-hPVgEJgzqCQA0xNHfdnwSIhKHaVFMHONnKY72L2Rk5c=";
      }
    else null;
  # Build-machine tools always come from `buildPackages`, which equals the host
  # package set on native builds and resolves to the build host on cross builds.
  buildBash = buildPackages.bash;
  buildCoreutils = buildPackages.coreutils;
  buildWhich = buildPackages.which;
  buildZip = buildPackages.zip;
  buildUnzip = buildPackages.unzip;
  buildGawk = buildPackages.gawk;
  buildPython3 = buildPackages.python3;
  buildOpenjdk = buildPackages.openjdk-21;
  buildOpenjdk8 = buildPackages.openjdk-8;
  buildGcc = buildPackages.gcc;
  buildBinutils = buildPackages.binutils;
  buildGrep = buildPackages.grep;
  buildGzip = buildPackages.gzip;
  buildPatch = buildPackages.patch;
  buildDiffutils = buildPackages.diffutils;
  buildFindutils = buildPackages.findutils;
  buildSed = buildPackages.sed;
  buildTar = buildPackages.tar;
  buildXz = buildPackages.xz;
  buildFile = buildPackages.file;
  buildPatchelf = buildPackages.patchelf;
  buildBazelBootstrap =
    if nativeBazelBootstrap != null
    then nativeBazelBootstrap
    else buildPackages.bazel-bootstrap;
  buildProguard = buildBazelBootstrap.passthru.offlineProguard;
  prepareFastutilTools = import ./fastutil-source-tools.nix {
    proguard = buildProguard;
    jdk8 = buildOpenjdk8;
    platformClasspath =
      if builtins.compareVersions version "9.0.0" >= 0
      then "platformclasspath_nostrip"
      else "platformclasspath";
  };
  sourceRemoteJavaTools = import ./remote-java-tools.nix {
    inherit buildPackages;
    mkDerivation = buildPackages.mkDerivation;
    bazelSource = src;
    bazelBootstrap = buildBazelBootstrap;
    bazelAsm = buildBazelBootstrap.passthru.offlineAsm;
    bazelJacoco = buildBazelBootstrap.passthru.offlineJacoco;
    bazelProguard = buildProguard;
    bazelErrorProne = buildBazelBootstrap.passthru.offlineErrorProne;
    mavenRepositories = [buildBazelBootstrap.passthru.offlineMavenJars];
  };
  buildQemuImg = buildPackages.qemu-img;
  sourcePythonRuntime = import ./python-runtime.nix {inherit buildPackages;};
  sourcePythonRepositoryName =
    if builtins.compareVersions version "8.0.0" >= 0
    then "rules_python++python+python_3_11_x86_64-unknown-linux-gnu"
    else "rules_python~~python~python_3_11_x86_64-unknown-linux-gnu";
  upstreamSourceModules =
    if builtins.compareVersions version "9.0.0" >= 0
    then
      import ./offline-modules-9.nix {
        inherit buildPackages;
        fetchgit = lib.fetchgit;
        bazelSource = src;
        rulesGraalvmBase = buildBazelBootstrap.passthru.offlineModules.rules_graalvm;
        rulesKotlin = buildBazelBootstrap.passthru.offlineModules.rules_kotlin;
        zstdJniBase = buildBazelBootstrap.passthru.offlineModules.zstd-jni;
      }
    else if builtins.compareVersions version "8.0.0" < 0
    then
      import ./offline-modules-7.nix {
        inherit buildPackages;
        fetchgit = lib.fetchgit;
        bazelSource = src;
        sharedModules = buildBazelBootstrap.passthru.offlineModules;
      }
    else buildBazelBootstrap.passthru.offlineModules;
  sourceModules =
    upstreamSourceModules
    // {
      rules_python = import ./rules-python-tools.nix {inherit buildPackages;} {
        source = upstreamSourceModules.rules_python;
        python = buildPython3;
      };
      rules_java = import ./rules-java-tools.nix {inherit buildPackages;} {
        source = upstreamSourceModules.rules_java;
        version =
          if builtins.compareVersions version "9.0.0" >= 0
          then "9.1.0"
          else if builtins.compareVersions version "8.0.0" < 0
          then "7.6.5"
          else "8.14.0";
      };
    };
  sourceRepositoryFlags =
    if source == null
    then []
    else
      builtins.filter (flag: flag != null) (lib.mapAttrsToList (
          name: path: let
            canonicalName =
              if builtins.compareVersions version "8.0.0" >= 0
              then name
              else builtins.replaceStrings ["+"] ["~"] name;
          in
            if path == null || (builtins.compareVersions version "8.0.0" < 0 && (lib.strings.hasPrefix "+" name || name == "grpc++grpc_repo_deps_ext+com_envoyproxy_protoc_gen_validate"))
            then null
            else "--override_repository=${canonicalName}=${path}"
        )
        buildBazelBootstrap.passthru.offlineRepositories)
      ++ [
        "--override_repository=${
          if builtins.compareVersions version "8.0.0" >= 0
          then "rules_java++toolchains+remote_java_tools"
          else "rules_java~~toolchains~remote_java_tools"
        }=${sourceRemoteJavaTools}"
      ]
      ++ ["--override_repository=${sourcePythonRepositoryName}=${sourcePythonRuntime}"]
      ++ lib.optionals (builtins.compareVersions version "8.0.0" < 0) [
        "--override_repository=grpc~~grpc_repo_deps_ext~com_google_googleapis=${sourceModules.grpc-googleapis}"
        "--override_repository=grpc~~grpc_repo_deps_ext~envoy_api=${sourceModules.grpc-envoy-api}"
        "--override_repository=grpc~~grpc_repo_deps_ext~com_github_cncf_udpa=${sourceModules.grpc-udpa}"
        "--override_repository=grpc~~grpc_repo_deps_ext~rules_cc=${sourceModules.grpc-rules-cc}"
        "--override_repository=grpc~~grpc_repo_deps_ext~bazel_gazelle=${sourceModules.grpc-gazelle}"
        "--override_repository=grpc~~grpc_repo_deps_ext~bazel_skylib=${sourceModules.grpc-skylib}"
        "--override_repository=grpc~~grpc_repo_deps_ext~com_envoyproxy_protoc_gen_validate=${import ./protoc-gen-validate-source.nix {
          inherit buildPackages;
          mkDerivation = buildPackages.mkDerivation;
          fetchgit = lib.fetchgit;
          bazelOfflineModules = buildBazelBootstrap.passthru.offlineModules;
          pythonRuntimeProvidedByDeps = true;
        }}"
      ];
  sourceModuleFlags =
    if source == null
    then []
    else
      builtins.filter (flag: flag != null) (lib.mapAttrsToList (
          name: path:
          # Bazel 7's older protocol graph does not include these newer modules.
            if path == null || (builtins.compareVersions version "8.0.0" < 0 && (lib.strings.hasPrefix "grpc-" name || builtins.elem name ["chicory" "rules_apple" "rules_foreign_cc" "rules_fuzzing" "rules_shell" "rules_swift"]))
            then null
            else "--override_module=${name}=${path}"
        )
        sourceModules);
  buildSourceModuleFlags =
    if source != null && isCross && stdenv.hostPlatform.isLinux && stdenv.hostPlatform.isAarch64
    then
      map (flag:
        builtins.replaceStrings
        [
          "--override_module=blake3=${sourceModules.blake3}"
          "--override_module=abseil-cpp=${sourceModules.abseil-cpp}"
        ]
        [
          "--override_module=blake3=$BLAKE3_SOURCE"
          "--override_module=abseil-cpp=$ABSEIL_SOURCE"
        ]
        flag)
      sourceModuleFlags
    else sourceModuleFlags;
  buildBootstrapTools = buildPackages.bootstrapTools;
  buildGccLibs = buildPackages.gcc-libs;
  # The ARM cross bootstrap runs target-architecture Bazel exec tools.
  bazelExecGccLibs = gcc-libs;
  bazelExecRuntimePath = lib.optionalString stdenv.hostPlatform.isLinux ":${bazelExecGccLibs}/lib";
  buildLlvm = buildPackages.llvm;
  darwinBazelCpu =
    if stdenv.hostPlatform.isAarch64
    then "darwin_arm64"
    else "darwin_x86_64";
  darwinBazelCpuConstraint =
    if stdenv.hostPlatform.isAarch64
    then "aarch64"
    else "x86_64";
  darwinTargetTriple = stdenv.hostPlatform.config;
  llvmMajor = builtins.head (lib.splitString "." buildLlvm.version);

  repackBazelPy = ./scripts/repack-bazel.py;
  crossRepackBazelPy = ./scripts/repack-bazel-cross.py;

  linuxToolchainBuild =
    builtins.replaceStrings
    [
      "@buildPackagesCc@"
      "@buildBinutils@"
      "@buildLlvm@"
      "@buildGcc@"
    ]
    [
      "${buildPackages.cc}"
      "${buildBinutils}"
      "${buildLlvm}"
      "${buildGcc}"
    ]
    (builtins.readFile ./toolchains/linux-BUILD.bazel.in);

  darwinToolchainBuild =
    builtins.replaceStrings
    [
      "@rulesJavaRuntimeLoad@"
      "@darwinBazelCpuConstraint@"
      "@openjdk21@"
      "@bootstrapJavaRuntime@"
      "@darwinBazelCpu@"
      "@darwinTargetTriple@"
      "@stdenvSdk@"
      "@stdenvDarwinRuntimes@"
      "@stdenvCc@"
      "@buildLlvm@"
      "@llvmMajor@"
      "@darwinMdnsCompileFlags@"
    ]
    [
      (lib.optionalString needsRulesJavaRuntime ''
        # Bazel 9 migrated java_runtime from the native compatibility shell to
        # rules_java. Load the real implementation so its runtime attributes
        # and JavaRuntimeInfo provider remain available during bootstrap.
        load("@rules_java//java/common/rules:java_runtime.bzl", "java_runtime")
      '')
      darwinBazelCpuConstraint
      "${openjdk-21}"
      bootstrapJavaRuntime
      darwinBazelCpu
      darwinTargetTriple
      "${stdenv.sdk}"
      "${stdenv.darwinRuntimes}"
      "${stdenv.cc}"
      "${buildLlvm}"
      llvmMajor
      (lib.optionalString needsDarwinMdns '', "-D__HAS_DISPATCH__=1", "-faligned-allocation"'')
    ]
    (builtins.readFile ./toolchains/darwin-BUILD.bazel.in);

  # All tools Bazel needs in PATH during build and at runtime. A Darwin client
  # can re-evaluate the embedded xcode-locator genrule, so retain a real
  # Darwin-hosted Clang instead of the Linux cross wrapper used at bootstrap.
  toolsPath = lib.makeBinPath (
    [
      bash
      coreutils
      which
      zip
      unzip
      gawk
      python3
      gcc
      binutils
      grep
      gzip
      patch
      diffutils
      findutils
      sed
      tar
      xz
      file
    ]
    ++ lib.optional isDarwinCross llvm
  );
  baseBuildToolsPath =
    if isCross
    then
      lib.makeBinPath [
        buildBash
        buildCoreutils
        buildWhich
        buildZip
        buildUnzip
        buildGawk
        buildPython3
        buildGcc
        buildBinutils
        buildGrep
        buildGzip
        buildPatch
        buildDiffutils
        buildFindutils
        buildSed
        buildTar
        buildXz
        buildFile
      ]
    else toolsPath;
  # Bazel 9 samples compiler-worker memory through ps on the Linux executor.
  buildToolsPath =
    baseBuildToolsPath
    + lib.optionalString needsRulesJavaRuntime ":${buildPackages.procps-ng}/bin";

  # Cross builds keep the javac bootstrap and execution actions on Linux. A
  # separate Darwin crosstool is selected only for target C/C++ actions,
  # including the launcher, JNI library, process-wrapper, and build-runfiles
  # payloads.
  darwinBuildPrefix = ''
    # Leave BAZEL unset so compile.sh creates its Java bootstrap runner with
    # the native JDK. That runner understands this dist archive's exact vendor
    # layout and remains Linux-hosted while it builds the Darwin target.
    unset BAZEL
    export CC="${buildPackages.cc}/bin/cc"
    export CXX="${buildPackages.cc}/bin/c++"

    mkdir -p aos-darwin-toolchain aos-linux-toolchain
    unix_cc_toolchain_config=tools/cpp/unix_cc_toolchain_config.bzl
    if grep -q '_cc_toolchain_config = "cc_toolchain_config"' \
      "$unix_cc_toolchain_config"; then
      # Bazel 8+ leaves only a compatibility forwarding module in the dist
      # archive. Copy the pinned rules_cc implementation so this package-local
      # toolchain can adjust its Darwin archiver without modifying the vendor
      # fixed-output derivation.
      unix_cc_toolchain_config=${
      if source != null
      then sourceModules.rules_cc + "/cc/private/toolchain/unix_cc_toolchain_config.bzl"
      else vendorDeps + "/rules_cc~/cc/private/toolchain/unix_cc_toolchain_config.bzl"
    }
      if [ ! -f "$unix_cc_toolchain_config" ]; then
        echo "Bazel ${version}: vendored Unix C++ toolchain config is missing" >&2
        exit 1
      fi
    fi
    cp "$unix_cc_toolchain_config" \
      aos-darwin-toolchain/unix_cc_toolchain_config.bzl
    cp "$unix_cc_toolchain_config" \
      aos-linux-toolchain/unix_cc_toolchain_config.bzl

    # The generated macOS feature assumes `ar` is Apple's libtool and emits
    # `-static -o`. AOS supplies LLVM ar, whose archive operation is `rcs`.
    if ! grep -q 'enabled = not is_linux,' \
      aos-darwin-toolchain/unix_cc_toolchain_config.bzl; then
      echo "Bazel ${version}: macOS libtool feature anchor is missing" >&2
      exit 1
    fi
    sed -i 's/enabled = not is_linux,/enabled = False,/' \
      aos-darwin-toolchain/unix_cc_toolchain_config.bzl

    {
      printf '%s\n' '#!${buildBash}/bin/bash'
      printf '%s\n' 'set -eu'
      printf '%s\n' 'compiling=false'
      printf '%s\n' 'c_source=false'
      printf '%s\n' 'cxx_source=false'
      printf '%s\n' 'for arg in "$@"; do'
      printf '%s\n' '  case "$arg" in'
      printf '%s\n' '    -c|-S|-E|-M|-MM|-fsyntax-only) compiling=true ;;'
      printf '%s\n' '    *.c|*.m|*.s|*.S) c_source=true ;;'
      printf '%s\n' '    *.cc|*.cp|*.cpp|*.cxx|*.C|*.mm) cxx_source=true ;;'
      printf '%s\n' '  esac'
      printf '%s\n' 'done'
      printf '%s\n' 'if [ "$compiling" = true ] && [ "$c_source" = true ] && [ "$cxx_source" = false ]; then'
      printf '%s\n' '  exec ${stdenv.cc}/bin/cc "$@"'
      printf '%s\n' 'fi'
      printf '%s\n' 'exec ${stdenv.cc}/bin/c++ "$@"'
    } > aos-darwin-toolchain/compiler
    chmod +x aos-darwin-toolchain/compiler

    # Keep host/exec C++ actions on a fully declared native toolchain. Bazel's
    # Java bootstrap otherwise loses the auto-configured builtin include list
    # when a distinct target platform is selected, and its include scanner
    # rejects every GCC/glibc system header as an undeclared absolute include.
    cp aos-darwin-toolchain/compiler aos-linux-toolchain/compiler
    sed -i \
      -e 's|${stdenv.cc}/bin/cc|${buildPackages.cc}/bin/cc|g' \
      -e 's|${stdenv.cc}/bin/c++|${buildPackages.cc}/bin/c++|g' \
      aos-linux-toolchain/compiler
    sed -i '/^set -eu$/a unset AOS_HARDENING_DISABLE AOS_HARDENING_ENABLE AOS_TARGET_ARCH AOS_TARGET_PLATFORM MACOSX_DEPLOYMENT_TARGET NIX_CFLAGS_COMPILE NIX_CFLAGS_LINK NIX_CXXFLAGS_COMPILE NIX_LDFLAGS SDKROOT' \
      aos-linux-toolchain/compiler

    : > aos-linux-toolchain/include-dirs
    for language in xc xc++; do
      ./aos-linux-toolchain/compiler -E -"$language" - -v \
        </dev/null >/dev/null 2> aos-linux-toolchain/include-search
      ${buildGawk}/bin/awk '
        /#include <\.\.\.> search starts here:/ { capture = 1; next }
        /End of search list\./ { capture = 0 }
        capture { sub(/^[[:space:]]+/, ""); print }
      ' aos-linux-toolchain/include-search \
        | while IFS= read -r include_dir; do
            ${buildCoreutils}/bin/realpath "$include_dir"
          done >> aos-linux-toolchain/include-dirs
    done
    sort -u -o aos-linux-toolchain/include-dirs \
      aos-linux-toolchain/include-dirs
    {
      printf '%s\n' 'HOST_BUILTIN_INCLUDE_DIRECTORIES = ['
      while IFS= read -r include_dir; do
        printf '    "%s",\n' "$include_dir"
      done < aos-linux-toolchain/include-dirs
      printf '%s\n' ']'
    } > aos-linux-toolchain/host_builtin_dirs.bzl

    # The redistributable AOS SDK intentionally exposes only the Foundation
    # declarations needed by the existing package set. Bazel's real Xcode
    # locator uses a few more public selectors. Overlay those declarations for
    # this one toolchain rather than replacing the locator with a reduced stub.
    mkdir -p aos-darwin-toolchain/include/Foundation
    cp ${stdenv.sdk}/System/Library/Frameworks/Foundation.framework/Headers/Foundation.h \
      aos-darwin-toolchain/include/Foundation/Foundation.h
    sed -i \
      -e 's/id \*itemsPtr;/id __unsafe_unretained *itemsPtr;/' \
      -e 's/objects:(id \[\])buffer/objects:(id __unsafe_unretained [])buffer/' \
      aos-darwin-toolchain/include/Foundation/Foundation.h
    cp ${./toolchains/AOSBazelFoundation.h} aos-darwin-toolchain/AOSBazelFoundation.h

    # Bazel 7 still uses the public run-loop FSEvents API. The compact AOS SDK
    # carries the matching schedule call but omits its legacy unschedule peer
    # from both the header and text stub, even though Darwin exports it.
    mkdir -p aos-darwin-toolchain/include/CoreServices
    cp ${stdenv.sdk}/System/Library/Frameworks/CoreServices.framework/Headers/CoreServices.h \
      aos-darwin-toolchain/include/CoreServices/CoreServices.h
    if ! grep -q '^Boolean FSEventStreamStart' \
      aos-darwin-toolchain/include/CoreServices/CoreServices.h; then
      echo "Bazel ${version}: FSEvents header anchor is missing" >&2
      exit 1
    fi
    sed -i '/^Boolean FSEventStreamStart/i\void FSEventStreamUnscheduleFromRunLoop(FSEventStreamRef streamRef, CFRunLoopRef runLoop, CFStringRef runLoopMode);' \
      aos-darwin-toolchain/include/CoreServices/CoreServices.h${lib.optionalString needsRulesJavaRuntime ''

      sed -i '/^Boolean FSEventStreamStart/i\Boolean FSEventStreamSetExclusionPaths(FSEventStreamRef streamRef, CFArrayRef pathsToExclude);' \
        aos-darwin-toolchain/include/CoreServices/CoreServices.h''}

    mkdir -p aos-darwin-toolchain/include/pthread
    cp ${./toolchains/pthread-spawn.h} aos-darwin-toolchain/include/pthread/spawn.h
    ${buildTar}/bin/tar -xOf ${darwinLibnotifySrc} \
      --wildcards '*/notify_keys.h' \
      > aos-darwin-toolchain/include/notify_keys.h
    ${lib.optionalString needsDarwinMdns ''
      # Bazel 8+ includes gRPC's CoreFoundation event engine, which uses
      # Bonjour's public DNS Service Discovery API. The compact SDK already
      # exports these libSystem symbols, but omits Apple's declaration header.
      ${buildTar}/bin/tar -xOf ${darwinMdnsResponderSrc} \
        --wildcards '*/mDNSShared/dns_sd.h' \
        > aos-darwin-toolchain/include/dns_sd.h
    ''}mkdir -p aos-darwin-toolchain/include/IOKit/pwr_mgt
    ${buildTar}/bin/tar -xOf ${darwinIOKitUserSrc} \
      --wildcards '*/pwr_mgt.subproj/IOPMLib.h' \
      > aos-darwin-toolchain/include/IOKit/pwr_mgt/IOPMLib.h
    ${buildTar}/bin/tar -xOf ${darwinIOKitUserSrc} \
      --wildcards '*/pwr_mgt.subproj/IOPMKeys.h' \
      > aos-darwin-toolchain/include/IOKit/pwr_mgt/IOPMKeys.h
    ${buildTar}/bin/tar -xOf ${darwinXnuSrc} \
      --wildcards '*/iokit/IOKit/pwr_mgt/IOPMLibDefs.h' \
      > aos-darwin-toolchain/include/IOKit/pwr_mgt/IOPMLibDefs.h
    ${buildTar}/bin/tar -xOf ${darwinXnuSrc} \
      --wildcards '*/iokit/IOKit/pwr_mgt/IOPM.h' \
      > aos-darwin-toolchain/include/IOKit/pwr_mgt/IOPM.h
    ${buildTar}/bin/tar -xOf ${darwinXnuSrc} \
      --wildcards '*/iokit/IOKit/IOMessage.h' \
      > aos-darwin-toolchain/include/IOKit/IOMessage.h

    # The SDK's IOKit link surface currently contains only the package-set
    # symbols. Preserve that surface and add the public power-management
    # functions consumed by Bazel's CPU and suspension-monitor JNI code.
    mkdir -p aos-darwin-toolchain/frameworks/IOKit.framework
    cp ${stdenv.sdk}/System/Library/Frameworks/IOKit.framework/IOKit.tbd \
      aos-darwin-toolchain/frameworks/IOKit.framework/IOKit.tbd
    sed -i '/      - _kIOMasterPortDefault/a\      - _IOAllowPowerChange\n      - _IONotificationPortSetDispatchQueue\n      - _IOPMAssertionCreateWithName\n      - _IOPMAssertionRelease\n      - _IOPMCopyCPUPowerStatus\n      - _IORegisterForSystemPower' \
      aos-darwin-toolchain/frameworks/IOKit.framework/IOKit.tbd
    mkdir -p aos-darwin-toolchain/frameworks/CoreServices.framework
    cp ${stdenv.sdk}/System/Library/Frameworks/CoreServices.framework/CoreServices.tbd \
      aos-darwin-toolchain/frameworks/CoreServices.framework/CoreServices.tbd
    if ! grep -q '      - _FSEventStreamStart' \
      aos-darwin-toolchain/frameworks/CoreServices.framework/CoreServices.tbd; then
      echo "Bazel ${version}: FSEvents text-stub anchor is missing" >&2
      exit 1
    fi
    sed -i '/      - _FSEventStreamStart/a\      - _FSEventStreamUnscheduleFromRunLoop' \
      aos-darwin-toolchain/frameworks/CoreServices.framework/CoreServices.tbd${lib.optionalString needsRulesJavaRuntime ''

      sed -i '/      - _FSEventStreamStart/a\      - _FSEventStreamSetExclusionPaths' \
        aos-darwin-toolchain/frameworks/CoreServices.framework/CoreServices.tbd''}

    # The client asks CoreFoundation for filesystem properties when warning
    # about remote volumes and excluding Bazel state from backups. Its headers
    # expose these APIs, so extend the package-local link surface to match.
    mkdir -p aos-darwin-toolchain/frameworks/CoreFoundation.framework
    cp ${stdenv.sdk}/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation.tbd \
      aos-darwin-toolchain/frameworks/CoreFoundation.framework/CoreFoundation.tbd
    if ! grep -q '      - _CFDataCreateMutable' \
      aos-darwin-toolchain/frameworks/CoreFoundation.framework/CoreFoundation.tbd; then
      echo "Bazel ${version}: CoreFoundation text-stub anchor is missing" >&2
      exit 1
    fi
    sed -i '/      - _CFDataCreateMutable/a\      - _CFErrorCopyDescription\n      - _CFURLCopyResourcePropertyForKey\n      - _kCFURLIsExcludedFromBackupKey\n      - _kCFURLVolumeIsLocalKey' \
      aos-darwin-toolchain/frameworks/CoreFoundation.framework/CoreFoundation.tbd

    cat <<'LINUX_TOOLCHAIN_EOF' > aos-linux-toolchain/BUILD.bazel
    ${lib.removeSuffix "\n" linuxToolchainBuild}
    LINUX_TOOLCHAIN_EOF

    cat <<'DARWIN_TOOLCHAIN_EOF' > aos-darwin-toolchain/BUILD.bazel
    ${lib.removeSuffix "\n" darwinToolchainBuild}
    DARWIN_TOOLCHAIN_EOF

    # Darwin selects commands that normally require Xcode and BSD md5. The
    # AOS compiler wrapper and native coreutils provide the same operations.
    sed -i \
      's|/usr/bin/xcrun --sdk macosx clang -mmacosx-version-min=10.13 -fobjc-arc -framework CoreServices \\|${stdenv.cc}/bin/cc -Iaos-darwin-toolchain/include -include aos-darwin-toolchain/AOSBazelFoundation.h -fobjc-arc -framework ApplicationServices -framework CoreServices \\|' \
      tools/osx/BUILD
    sed -i \
      's| -arch arm64 -arch x86_64 -o \$@ \$<| -o $@ $(location xcode_locator.m)|' \
      tools/osx/BUILD
    sed -i \
      's|"//src/conditions:darwin": \["xcode_locator.m"\],|"//src/conditions:darwin": ["xcode_locator.m", "//aos-darwin-toolchain:compiler-files"],|' \
      tools/osx/BUILD
    sed -i \
      's|md5_cmd % ("/sbin/md5", "/sbin/md5", "head -c 32")|md5_cmd % ("${buildCoreutils}/bin/md5sum", "${buildCoreutils}/bin/md5sum", "head -c 32")|' \
      src/BUILD

    # compile.sh explicitly resets both platforms to @platforms//host. Keep
    # the Linux host platform, but replace the target and select the split
    # crosstools after every common bootstrap flag.
    if ! grep -q -- '--platforms=@platforms//host' compile.sh; then
      echo "Bazel ${version}: compile.sh host-platform anchor is missing" >&2
      exit 1
    fi
    sed -i \
      's|--platforms=@platforms//host \\|--platforms=//aos-darwin-toolchain:target-platform --cpu=${darwinBazelCpu} --host_cpu=k8 --crosstool_top=//aos-darwin-toolchain:toolchain --host_crosstool_top=//aos-linux-toolchain:toolchain --extra_toolchains=//aos-linux-toolchain:registered-toolchain --extra_toolchains=//aos-darwin-toolchain:registered-toolchain --extra_toolchains=//aos-darwin-toolchain:darwin-java-runtime-toolchain --noenable_platform_specific_config \\|' \
      compile.sh

    # compile.sh locates the completed binary with a separate `bazel info`
    # invocation. Give that query the same target CPU so it looks in the
    # Darwin configuration directory instead of the Linux k8 directory.
    if ! grep -q '_run_bootstrapping_bazel info "bazel-bin"' \
      scripts/bootstrap/bootstrap.sh; then
      echo "Bazel ${version}: bazel-bin lookup anchor is missing" >&2
      exit 1
    fi
    sed -i \
      's|_run_bootstrapping_bazel info "bazel-bin"|_run_bootstrapping_bazel info "bazel-bin" --platforms=//aos-darwin-toolchain:target-platform --cpu=${darwinBazelCpu} --noenable_platform_specific_config|' \
      scripts/bootstrap/bootstrap.sh
  '';

  src =
    if source != null
    then source
    else
      fetchurl {
        urls = [
          "https://github.com/bazelbuild/bazel/releases/download/${version}/bazel-${version}-dist.zip"
        ];
        hash = srcHash;
      };

  # Fixed-output derivation: vendor all external dependencies using the
  # source-built Java bootstrap runner.
  vendorDeps = builtins.derivation {
    name = "bazel-vendor-deps-${version}";
    system = lib.system;
    builder = "${buildBash}/bin/bash";
    args = [
      "-c"
      ''
        set -eu
        export PATH="${buildToolsPath}:${buildOpenjdk}/bin:${buildPatchelf}/bin:$PATH"
        export HOME="$TMPDIR/home"
        mkdir -p "$HOME"
        export JAVA_HOME="${buildOpenjdk}"

        export PATH="${buildBazelBootstrap}/bin:$PATH"

        # Bazel's Git source checkout contains no bundled compiled
        # release artifacts. Older recipes retain the dist ZIP path.
        mkdir -p "$TMPDIR/bazel_src"
        cd "$TMPDIR/bazel_src"
        if [ -d ${src} ]; then
          cp -R ${src}/. .
          chmod -R u+w .
        else
          unzip -q ${src}
        fi
        ${lib.optionalString (source != null) prepareFastutilTools}

        # Apply reproducibility patch when the target test file exists.
        if [ -f src/test/shell/bazel/list_source_repository.bzl ]; then
          patch --batch -p1 < ${../bazel-patches/test_source_sort.patch} || true
        fi

        # Remove .bazelrc — it may contain options (e.g. --downloader_config)
        # that the bootstrap bazel (older version) doesn't understand.
        rm -f .bazelrc

        # Remove rules_python toolchain/pip registrations from MODULE.bazel.
        python3 ${./scripts/strip-python-module.py} MODULE.bazel 2>/dev/null || true

        # Also strip pip/python references from src/BUILD since we removed
        # the pip extension from MODULE.bazel. The load() and requirement()
        # calls would fail because @bazel_pip_dev_deps no longer exists.
        sed -i '/bazel_pip_dev_deps/d' src/BUILD 2>/dev/null || true
        sed -i '/requirement("bazel-runfiles")/d' src/BUILD 2>/dev/null || true

        # Ensure BUILD files exist for directories referenced by MODULE.bazel
        # (Bazel 8+ references src/test/shell/bazel:list_source_repository.bzl)
        mkdir -p src/test/shell/bazel
        touch src/test/shell/bazel/BUILD
        # Create a stub .bzl file if missing (dist zip may omit test files)
        if [ ! -f src/test/shell/bazel/list_source_repository.bzl ]; then
          echo 'list_source_repository = repository_rule(implementation = lambda ctx: None, attrs = {})' \
            > src/test/shell/bazel/list_source_repository.bzl
        fi

        # Common vendor flags:
        # --check_direct_dependencies=off: bootstrap version resolves different BCR versions
        # --check_bazel_compatibility=off: bootstrap version may be older than required
        VENDOR_FLAGS=(
          --check_direct_dependencies=off
          --check_bazel_compatibility=off
          --repository_disable_download
          --repo_env=JAVA_HOME=${buildOpenjdk}
          --repo_env=PATH="$PATH"
          --repo_env=CC=${buildGcc}/bin/gcc
        )
        ${lib.optionalString (builtins.compareVersions version "9.0.0" < 0) ''
          VENDOR_FLAGS+=("--override_repository=rules_java_builtin=${sourceModules.rules_java}")
        ''}
        ${builtins.concatStringsSep "\n" (map (flag: "VENDOR_FLAGS+=(\"${flag}\")") sourceRepositoryFlags)}
        ${builtins.concatStringsSep "\n" (map (flag: "VENDOR_FLAGS+=(\"${flag}\")") sourceModuleFlags)}

        # Fetch module metadata first — triggers rules_java repo setup so
        # we can patch _detect_java_version before the actual vendor step.
        if [ "${buildBazelBootstrap.version}" = "7.7.1" ]; then
          bazel --batch --ignore_all_rc_files \
            --output_user_root="$TMPDIR/bazel_cache" \
            --server_javabase="${buildOpenjdk}" \
            mod deps --curses=no \
            "''${VENDOR_FLAGS[@]}" 2>&1 || true
        fi

        # Patch rules_java: replace _detect_java_version to read release file
        # instead of running java -XshowSettings:properties.
        for f in $(find "$TMPDIR/bazel-bootstrap-output" -path "*/external/rules_java*/local_java_repository.bzl" 2>/dev/null); do
          chmod u+w "$f" 2>/dev/null || true
          python3 ${./scripts/patch-detect-java.py} "$f"
        done

        # Vendor all external dependencies
        bazel --batch --ignore_all_rc_files \
          --output_user_root="$TMPDIR/bazel_cache" \
          --server_javabase="${buildOpenjdk}" \
          vendor //src:bazel_nojdk \
          --curses=no \
          --vendor_dir="$out" \
          --verbose_failures \
          --spawn_strategy=standalone \
          --tool_java_runtime_version=${bootstrapJavaRuntime} \
          --java_runtime_version=${bootstrapJavaRuntime} \
          --tool_java_language_version=21 \
          --java_language_version=21 \
          --extra_toolchains=@bazel_tools//tools/jdk:all \
          "''${VENDOR_FLAGS[@]}"

        # Clean non-reproducible artifacts
        find "$out" -name "*.pyc" -type f -delete
        rm -rf "$out/gazelle~~non_module_deps~bazel_gazelle_go_repository_cache/gocache" 2>/dev/null || true
        rm -f "$out/rules_go~~go_sdk~go_default_sdk/versions.json" 2>/dev/null || true
        rm -f "$out/bazel-external" 2>/dev/null || true

        # Maven maintenance helpers record proxy arguments and optional
        # credentials. They are unused by the offline build and must not
        # enter a reproducible dependency output.
        for maven_repository in \
          "$out/rules_jvm_external~~maven~maven" \
          "$out/rules_jvm_external++maven+maven"; do
          if [ ! -d "$maven_repository" ]; then
            continue
          fi
          rm -f "$maven_repository/outdated.sh" "$maven_repository/netrc"

          # Materialize the manifest link into the temporary source tree.
          imported_maven_install="$maven_repository/imported_maven_install.json"
          if [ -L "$imported_maven_install" ]; then
            rm "$imported_maven_install"
            install -m 0644 maven_install.json "$imported_maven_install"
          fi
        done

        # Remove files/directories that reference Nix store paths.
        # FODs must not contain store path references. Marker files from
        # rules_python and similar repo rules record the build environment
        # (PATH, JAVA_HOME, etc.) which contains store paths. Remove them.
        # Keep rules_python~ source (needed by rules_pkg's py_binary) but
        # delete generated Python toolchain/pip repos that contain store paths.
        find "$out" -name "*.marker" -delete 2>/dev/null || true
        rm -rf "$out/rules_python"*pip* 2>/dev/null || true
        rm -rf "$out/rules_python"*python* 2>/dev/null || true
        rm -rf "$out/rules_python"*pythons* 2>/dev/null || true

        # Scan for any remaining store path references and remove them
        find "$out" -type f | while read f; do
          if grep -qI '/nix/store/' "$f" 2>/dev/null; then
            echo "WARNING: removing file with store path refs: ''${f#$out/}"
            rm -f "$f"
          fi
        done
      ''
    ];

    outputHash = vendorDepsHash;
    outputHashMode = "recursive";
    outputHashAlgo = "sha256";
    preferLocalBuild = true;
  };

  # Bazel 9 source patches carry their own context and must apply exactly;
  # older versions keep their separately maintained source trees.
  isBazel9 = builtins.compareVersions version "9.0.0" >= 0;

  # Offline workspace checks execute the packaged Bazel on the build host.
  hasOfflineChecks = isBazel9 && !isCross;
in
  mkQualifiedDerivation {
    passthru.sourceBootstrap = buildBazelBootstrap;
    passthru.sourceJavaTools = sourceRemoteJavaTools;
    passthru.sourcePythonRuntime = sourcePythonRuntime;
    passthru.sourceModules = sourceModules;
    pname = "bazel";
    inherit platformSupport;
    inherit version;
    inherit update;

    # The binary is an ELF+zip self-extractor. Generic ELF mutation and
    # line-oriented reference scrubbing both corrupt the appended zip payload.
    dontStrip = true;
    dontPatchELF = true;
    dontNukeRefs = true;

    inherit src;

    buildDeps =
      [
        buildBash
        buildCoreutils
        buildWhich
        buildZip
        buildUnzip
        buildGawk
        buildPython3
        buildOpenjdk
        buildGcc
        buildBinutils
        buildGrep
        buildGzip
        buildPatch
        buildDiffutils
        buildFindutils
        buildSed
        buildTar
        buildXz
        buildFile
        buildPatchelf
      ]
      ++ lib.optional (source != null) buildQemuImg
      ++ lib.optionals (source != null) [buildProguard buildOpenjdk8]
      ++ lib.optional needsRulesJavaRuntime buildPackages.procps-ng;
    runtimeDeps =
      [
        bash
        coreutils
        which
        zip
        unzip
        gawk
        python3
        openjdk-21
        findutils
        file
        gcc-libs
      ]
      ++ lib.optional isDarwinCross llvm;
    propagatedDeps = [];

    phases = [
      {
        name = "unpack";
        script = ''
          # The source checkout is already unpacked; dist ZIPs need extraction.
          mkdir bazel_src
          cd bazel_src
          if [ -d "$src" ]; then
            cp -R "$src"/. .
            chmod -R u+w .
          else
            unzip -q "$src"
          fi
        '';
      }
      {
        name = "patch";
        script = ''
          ${lib.optionalString isBazel9 ''
            # Re-hash disk cache entries before trusting them. A shared cache
            # must not turn one damaged file into wrong package outputs.
            patch --batch -p1 < ${../bazel-patches/disk-cache-integrity.patch}

            # Run shell commands through a pinned Bash instead of /bin/sh,
            # which hermetic sandboxes need not provide. The placeholder is
            # resolved after the path rewrites below, which would otherwise
            # rewrite the /bin/bash suffix of the pinned path again.
            patch --batch -p1 < ${../bazel-patches/pinned-command-shell.patch}
          ''}
          ${lib.optionalString (source != null && builtins.compareVersions version "9.0.0" < 0) ''
            # The dist archive bundles an empty Android emulator
            # snapshot. Recreate it with AOS-built qemu-img and zip.
            test ! -e tools/android/emulator/snapshots.img.zip
            ${buildQemuImg}/bin/qemu-img create -f qcow2 \
              -o compat=0.10,cluster_size=65536 \
              tools/android/emulator/snapshots.img 500M
            (cd tools/android/emulator && \
              ${buildZip}/bin/zip -X -q snapshots.img.zip snapshots.img && \
              rm snapshots.img)
          ''}
          ${lib.optionalString (source != null) prepareFastutilTools}
          ${lib.optionalString (source != null) ''
            # Source-built classifier JARs already contain only their
            # target library. Info-ZIP returns 12 when no removal matches;
            # preserve that valid archive while retaining other failures.
            ${buildPython3}/bin/python3 ${./scripts/patch-third-party-build.py}
          ''}
          # Apply patches (|| true — patches may not apply to all versions)
          patch --batch -p1 < ${../bazel-patches/java_toolchain.patch} || true
          if [ -f src/test/shell/bazel/list_source_repository.bzl ]; then
            patch --batch -p1 < ${../bazel-patches/test_source_sort.patch} || true
          fi

          # Replace hardcoded paths throughout the source tree
          find . -type f \( -name '*.sh' -o -name '*.bzl' -o -name 'BUILD' \
               -o -name 'BUILD.*' -o -name 'WORKSPACE' -o -name '*.py' \
               -o -name '*.java' -o -name '*.cc' -o -name '*.tpl' \
               -o -name '*.txt' \) | \
            while read f; do
              sed -i \
                -e "s|/usr/local/bin/bash|${buildBash}/bin/bash|g" \
                -e "s|/usr/bin/bash|${buildBash}/bin/bash|g" \
                -e "s|/bin/bash|${buildBash}/bin/bash|g" \
                -e "s|/usr/bin/env python3|${buildPython3}/bin/python3|g" \
                -e "s|/usr/bin/env python\\([^[:alnum:]_]\\)|${buildPython3}/bin/python3\\1|g" \
                -e "s|/usr/bin/env python$|${buildPython3}/bin/python3|g" \
                -e "s|/usr/bin/env bash|${buildBash}/bin/bash|g" \
                -e "s|/usr/bin/env|${buildCoreutils}/bin/env|g" \
                -e "s|/bin/true|${buildCoreutils}/bin/true|g" \
                "$f" 2>/dev/null || true
            done

          # These Python launcher templates are not used to build Bazel;
          # they ship in its embedded tools and run on the installed
          # host. Use that host's AOS interpreters, never the build
          # platform's or a system path such as /bin/sh.
          sed -i "s|%shebang%|#!${python3}/bin/python3|" \
            tools/python/python_bootstrap_template.txt 2>/dev/null || true
          sed -i '1s|^#!/bin/sh$|#!${bash}/bin/bash|' tools/python/pywrapper_template.txt
          test "$(head -n 1 tools/python/pywrapper_template.txt)" = "#!${bash}/bin/bash"

          # Apply strict_action_env patch (substitute placeholder with AOS tool paths)
          patch --batch -p1 < ${../bazel-patches/strict_action_env.patch} || true
          sed -i "s|@strictActionEnvPatch@|${toolsPath}|g" \
            src/main/java/com/google/devtools/build/lib/bazel/rules/BazelRuleClassProvider.java

          # Apply bazel_rc patch and substitute placeholder
          patch --batch -p1 < ${../bazel-patches/bazel_rc.patch} || true
          sed -i "s|@bazelSystemBazelRCPath@|/dev/null|g" \
            src/main/cpp/option_processor.cc

          ${lib.optionalString isBazel9 ''
            # The shell is compiled into the installed Bazel, so it must be
            # the target platform's Bash even when cross-building.
            shell_sources=$(grep -rl --include='*.java' '@aosShell@' src/main/java)
            test "$(printf '%s\n' "$shell_sources" | wc -l)" = 4
            sed -i 's|@aosShell@|${bash}/bin/bash|g' $shell_sources
            # Documentation comments may still mention /bin/sh as an example.
            if grep -rn --include='*.java' '"/bin/sh"\|#!/bin/sh' src/main/java |
              grep -v '^[^:]*:[0-9]*: *\(\*\|//\)'; then
              echo "Bazel source still hard-codes /bin/sh" >&2
              exit 1
            fi
          ''}

          # Strip rules_python toolchain/pip registrations from MODULE.bazel
          # (same as vendor FOD step — prevents downloading pre-built Python)
          python3 ${./scripts/strip-python-module.py} MODULE.bazel 2>/dev/null || true

          # Strip pip/python references from src/BUILD
          sed -i '/bazel_pip_dev_deps/d' src/BUILD 2>/dev/null || true
          sed -i '/requirement("bazel-runfiles")/d' src/BUILD 2>/dev/null || true
        '';
      }
      {
        name = "build";
        script =
          (lib.optionalString isDarwinCross darwinBuildPrefix)
          + ''
            # Set up vendor directory from FOD output
            cp -a ${vendorDeps} ../vendor_dir
            chmod -R u+w ../vendor_dir

            # Bazel 7 (bootstrap) uses ~ in canonical repo names, but Bazel 8+
            # uses + as the separator. Rename vendored directories and update
            # file contents to match the target Bazel version's convention.
            MAJOR=$(echo "${version}" | cut -d. -f1)
            if [ "$MAJOR" -ge 8 ]; then
              # Rename directories: ~ → +
              for dir in ../vendor_dir/*~*; do
                [ -e "$dir" ] || continue
                newdir=$(echo "$dir" | sed 's/~/_TILDE_/g' | sed 's/_TILDE_/+/g')
                if [ "$dir" != "$newdir" ]; then
                  mv "$dir" "$newdir"
                fi
              done
              # Update references inside files: replace ~ separator with + in repo names.
              # Patterns: ~~ → ++, name~name → name+name, name~// → name+// (path separator),
              # name~" → name+" (end of string), name~' → name+' (end of string)
              find ../vendor_dir -type f \( -name '*.bzl' -o -name '*.bazel' -o -name 'BUILD' -o -name 'BUILD.*' -o -name 'WORKSPACE' -o -name 'MODULE.bazel' \) | \
                while read f; do
                  sed -i \
                    -e 's/~~/++/g' \
                    -e 's/\([a-z0-9_]\)~\([a-z0-9]\)/\1+\2/g' \
                    -e 's/\([a-z0-9_]\)~\//\1+\//g' \
                    -e "s/\([a-z0-9_]\)~\"/\1+\"/g" \
                    -e "s/\([a-z0-9_]\)~'/\1+'/g" \
                    "$f" 2>/dev/null || true
                done
            fi

            # Remove generated repos that depend on the Bazel version's built-in
            # symbols (they were generated by the bootstrap Bazel 7 and may have
            # wrong symbol definitions for the target version).
            rm -rf ../vendor_dir/*bazel_features_globals* 2>/dev/null || true
            rm -rf ../vendor_dir/*version_extension* 2>/dev/null || true

            # Regenerate VENDOR.bazel — only pin directories that exist in the
            # vendor dir. Repos with local=True (e.g. bazel_features globals_repo)
            # are NOT in the vendor dir, so they won't be pinned and will
            # regenerate dynamically under the bootstrap Bazel.
            rm -f ../vendor_dir/VENDOR.bazel
            find ../vendor_dir -maxdepth 1 -mindepth 1 -type d -printf 'pin("@@%P")\n' > ../vendor_dir/VENDOR.bazel

            # Fix for bootstrap Bazel: the javac-compiled bootstrap Bazel reports
            # an empty native.bazel_version. bazel_features' parse_version treats
            # empty strings as "dev" (999999.999999.999999). Patch to report the
            # actual target version so bazel_features generates correct globals.
            sed -i 's|v = "999999.999999.999999"|v = "${version}"|' \
              ../vendor_dir/bazel_features+/private/parse.bzl 2>/dev/null || true
            sed -i 's|v = "999999.999999.999999"|v = "${version}"|' \
              ../vendor_dir/bazel_features~/private/parse.bzl 2>/dev/null || true

            # Patch shebangs and interpreter paths in vendored deps.
            # Also patches DEFAULT_STUB_SHEBANG in rules_python .bzl files
            # and stage1_bootstrap_template.sh since /usr/bin/env and /bin/bash
            # don't exist in the Nix sandbox.
            # Order matters: replace longer/more-specific paths first to avoid
            # double-substitution. "/bin/bash" must come BEFORE "/usr/bin/env bash"
            # because the replacement contains "/bin/bash" as a substring.
            find ../vendor_dir -type f \( -name '*.py' -o -name '*.txt' -o -name '*.tpl' -o -name '*.bzl' -o -name '*.sh' \) | \
              while read f; do
                sed -i \
                  -e "s|/usr/local/bin/bash|${buildBash}/bin/bash|g" \
                  -e "s|/usr/bin/bash|${buildBash}/bin/bash|g" \
                  -e "s|/bin/bash|${buildBash}/bin/bash|g" \
                  -e "s|/usr/bin/env python3|${buildPython3}/bin/python3|g" \
                  -e "s|/usr/bin/env python|${buildPython3}/bin/python3|g" \
                  -e "s|/usr/bin/env bash|${buildBash}/bin/bash|g" \
                  -e "s|/usr/bin/env|${buildCoreutils}/bin/env|g" \
                  "$f" 2>/dev/null || true
              done
            find ../vendor_dir -type f -name '*.sh' \
              -exec sed -i "1s|^#!/bin/sh$|#!${buildBash}/bin/bash|" {} +

            ${lib.optionalString (source != null && version == "7.7.1") ''
              # The source-built AutoValue processor loads support classes at
              # execution time, but rules_jvm_external omits those dependencies.
              MAVEN_BUILD=../vendor_dir/rules_jvm_external~~maven~maven/BUILD
              cp ${buildBazelBootstrap.passthru.offlineMavenJars}/maven/net/ltgt/gradle/incap/incap/1.0.0/incap-1.0.0.jar \
                ../vendor_dir/rules_jvm_external~~maven~maven/aos-incap.jar
              cp ${buildBazelBootstrap.passthru.offlineMavenJars}/maven/com/google/escapevelocity/escapevelocity/1.1/escapevelocity-1.1.jar \
                ../vendor_dir/rules_jvm_external~~maven~maven/aos-escapevelocity.jar
              ${buildPython3}/bin/python3 ${./scripts/patch-maven-build.py} "$MAVEN_BUILD"
            ''}

            ${lib.optionalString (isCross && stdenv.hostPlatform.isLinux && stdenv.hostPlatform.isAarch64) ''
              # compile.sh must retain its native platform for the bootstrap JDK
              # toolchains. Select BLAKE3's ARM implementation explicitly while
              # the output configuration uses the cross compiler.
              ${lib.optionalString (source != null) ''
                # Source overrides bypass the vendor tree. Patch local copies
                # and pass those same copies to the compilation module resolver.
                BLAKE3_SOURCE="$PWD/aos-source-modules/blake3"
                ABSEIL_SOURCE="$PWD/aos-source-modules/abseil-cpp"
                mkdir -p aos-source-modules
                cp -R ${sourceModules.blake3} "$BLAKE3_SOURCE"
                cp -R ${sourceModules.abseil-cpp} "$ABSEIL_SOURCE"
                chmod -R u+w aos-source-modules
              ''}
              BLAKE3_BUILD=${
                if source != null
                then ''"$BLAKE3_SOURCE/BUILD.bazel"''
                else ''$(find ../vendor_dir -maxdepth 2 -path '*/blake3*/BUILD.bazel' -print -quit)''
              }
              test -n "$BLAKE3_BUILD"
              if grep -q '@bazel_tools//src/conditions:linux_x86_64' "$BLAKE3_BUILD"; then
                test "$(grep -Fc '@bazel_tools//src/conditions:linux_x86_64' "$BLAKE3_BUILD")" = 2
                test "$(grep -Fc '@bazel_tools//src/conditions:linux_aarch64' "$BLAKE3_BUILD")" = 2
                sed -i \
                  -e 's|@bazel_tools//src/conditions:linux_x86_64|@bazel_tools//src/conditions:linux_ppc|g' \
                  -e 's|@bazel_tools//src/conditions:linux_aarch64|@bazel_tools//src/conditions:linux_x86_64|g' \
                  "$BLAKE3_BUILD"
              else
                BLAKE3_BUILD=$(dirname "$BLAKE3_BUILD")/c/BUILD.bazel
                test "$(grep -Fc '@platforms//cpu:x86_64' "$BLAKE3_BUILD")" = 1
                test "$(grep -Fc '@platforms//cpu:aarch64' "$BLAKE3_BUILD")" = 1
                sed -i \
                  -e 's|@platforms//cpu:x86_64|@platforms//cpu:ppc|g' \
                  -e 's|@platforms//cpu:aarch64|@platforms//cpu:x86_64|g' \
                  "$BLAKE3_BUILD"

                ABSEIL_RANDOM_BUILD=${
                if source != null
                then ''"$ABSEIL_SOURCE/absl/random/internal/BUILD.bazel"''
                else ''$(find ../vendor_dir -path '*/abseil-cpp*/absl/random/internal/BUILD.bazel' -print -quit)''
              }
                test "$(grep -Fc '@platforms//cpu:x86_64' "$ABSEIL_RANDOM_BUILD")" = 1
                test "$(grep -Fc '@platforms//cpu:aarch64' "$ABSEIL_RANDOM_BUILD")" = 1
                sed -i \
                  -e 's|@platforms//cpu:x86_64|@platforms//cpu:s390x|g' \
                  -e 's|@platforms//cpu:aarch64|@platforms//cpu:x86_64|g' \
                  "$ABSEIL_RANDOM_BUILD"
              fi
            ''}

            # Derive bootstrapTools lib path from CONFIG_SHELL (set by mkDerivation)
            BT_LIB=$(dirname "$(dirname "$CONFIG_SHELL")")/lib

            # Create a bash wrapper that always sets PATH and LD_LIBRARY_PATH.
            # Bazel genrules use `exec env -` which strips all vars including PATH.
            # The --action_env flags don't work with the javac-compiled bootstrap
            # Bazel for genrules. We use --shell_executable to point to this wrapper.
            mkdir -p ../tools
            cat > ../tools/bash-with-path << BASHWRAP
            #!${buildBash}/bin/bash
            export PATH="${buildToolsPath}:\$PATH"
            export LD_LIBRARY_PATH="$BT_LIB${bazelExecRuntimePath}''${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
            exec ${buildBash}/bin/bash "\$@"
            BASHWRAP
            chmod +x ../tools/bash-with-path

            export HOME=$(mktemp -d)
            export JAVA_HOME="${buildOpenjdk}"
            export EMBED_LABEL="${version}- (@non-git)"
            export PATH="${lib.optionalString isCross "${buildPackages.cc}/bin:"}${buildToolsPath}:$PATH"

            # Unset C_INCLUDE_PATH so Bazel's CC toolchain auto-detection doesn't
            # pick up bootstrapTools/include as a -I flag, which breaks
            # #include_next <stdlib.h> in the C++ standard library headers.
            # The cc-wrapper's built-in -isystem flag provides glibc headers.
            unset C_INCLUDE_PATH CPATH CPLUS_INCLUDE_PATH

            # Fix shebangs in compile.sh and bootstrap scripts
            sed -i "s|#!/bin/bash|#!${buildBash}/bin/bash|g" compile.sh
            sed -i "s|#!/bin/bash|#!${buildBash}/bin/bash|g" scripts/bootstrap/compile.sh
            sed -i "s|shasum -a 256|sha256sum|g" scripts/bootstrap/compile.sh

            # Patch compile.sh: remove --action_env=PATH (inherit from host, which
            # is empty under env -). Our EXTRA_BAZEL_ARGS provides an explicit
            # --action_env=PATH=${toolsPath} instead. Also fix --build_python_zip.
            sed -i '/--action_env=PATH/d' compile.sh
            sed -i "s|--build_python_zip|--nobuild_python_zip|g" scripts/bootstrap/compile.sh

            # Set EXTRA_BAZEL_ARGS which gets included in _BAZEL_ARGS in bootstrap.sh.
            # --vendor_dir provides all vendored deps from the FOD.
            # --repository_disable_download prevents any network access.
            VENDOR_ABS="$(cd ../vendor_dir && pwd)"
            ${lib.optionalString (source != null) ''
              ${buildPython3}/bin/python3 ${./_bazel-registry-lock.py} "$VENDOR_ABS"
            ''}

            # Bazel exec actions clear the environment before running C++ tools
            # such as protoc, so their runtime library must be linked. Bazel 8
            # and 9 select gold, which emits zero-filled executables with this
            # toolchain; use BFD for both target and execution-tool links.
            export EXTRA_BAZEL_ARGS="
              --jobs=''${NIX_BUILD_CORES:-1}
              --verbose_failures
              --curses=no
              ${lib.optionalString (version == "7.7.1") ''
              --nouse_ijars
              --strict_java_deps=off
              --nostart_end_lib
              --linkopt=-fuse-ld=bfd
              --host_linkopt=-fuse-ld=bfd
            ''}
              ${lib.optionalString (version == "8.6.0" || version == "9.2.0") ''
              --nouse_ijars
              --nostart_end_lib
              --linkopt=-fuse-ld=bfd
              --host_linkopt=-fuse-ld=bfd
            ''}
              ${lib.optionalString stdenv.hostPlatform.isLinux ''
              --linkopt=-Wl,-rpath,${gcc-libs}/lib
              --host_linkopt=-Wl,-rpath,${bazelExecGccLibs}/lib
            ''}
              ${lib.optionalString (isCross && stdenv.hostPlatform.isLinux && stdenv.hostPlatform.isAarch64) ''
              --repo_env=CC=${stdenv.cc}/bin/cc
              --repo_env=CXX=${stdenv.cc}/bin/c++
              --cpu=aarch64
              --host_cpu=aarch64
              --noenable_platform_specific_config
            ''}
              --tool_java_runtime_version=${bootstrapJavaRuntime}
              --java_runtime_version=${bootstrapJavaRuntime}
              --tool_java_language_version=21
              --java_language_version=21
              --extra_toolchains=@bazel_tools//tools/jdk:all
              --vendor_dir=$VENDOR_ABS
              --repository_disable_download
              ${builtins.concatStringsSep "\n" sourceRepositoryFlags}
              ${builtins.concatStringsSep "\n" buildSourceModuleFlags}
              --repo_env=JAVA_HOME=${buildOpenjdk}
              ${lib.optionalString (builtins.compareVersions version "9.0.0" >= 0) ''
              --repo_env=PATH=${buildToolsPath}
              --repo_env=CC=${
                if isDarwinCross
                then buildPackages.cc
                else stdenv.cc
              }/bin/cc
              --repo_env=CXX=${
                if isDarwinCross
                then buildPackages.cc
                else stdenv.cc
              }/bin/c++
            ''}
              --nobuild_python_zip
              --incompatible_strict_action_env
              --action_env=PATH=${buildToolsPath}
              --host_action_env=PATH=${buildToolsPath}
              --action_env=LD_LIBRARY_PATH=$BT_LIB${bazelExecRuntimePath}
              --host_action_env=LD_LIBRARY_PATH=$BT_LIB${bazelExecRuntimePath}
              --shell_executable=$(cd ../tools && pwd)/bash-with-path
              --python_path=${buildPython3}/bin/python3
            "

            # compile.sh invokes the bootstrap Bazel with its own arguments
            # rather than reading our normal .bazelrc. Feed it the same disk
            # action cache used by mkBazelPackage in development builds.
            if [ -n "''${AOS_BAZEL_DISK_CACHE:-}" ]; then
              export EXTRA_BAZEL_ARGS="$EXTRA_BAZEL_ARGS --disk_cache=$AOS_BAZEL_DISK_CACHE"
            fi

            ${lib.optionalString (source != null) ''
                # A Git checkout lacks the generated Java classes in dist ZIPs.
                # Start from the already source-built AOS bootstrap runner.
                cp -R ${buildBazelBootstrap}/share/bazel-bootstrap-derived/. derived/
              chmod -R u+w derived
              # The native bootstrap generates gRPC service sources alongside
              # protobuf messages; their execution-time classpath must accompany
              # the retained inputs consumed by starlark-deps.
              mkdir -p derived/jars/aos-grpc
              cp -rL ${buildBazelBootstrap.passthru.offlineMavenJars}/maven/io/grpc/. \
                derived/jars/aos-grpc/
              for support in com/google/auto/auto-common com/google/escapevelocity \
                net/ltgt/gradle/incap com/squareup/javapoet; do
                mkdir -p "derived/jars/aos-processors/$support"
                cp -rL "${buildBazelBootstrap.passthru.offlineMavenJars}/maven/$support/." \
                  "derived/jars/aos-processors/$support/"
              done
                mkdir -p derived/maven
                # Use the analyzed source-backed Maven exports. The dist bootstrap
                # normally overrides this repository with bundled JARs, which are
                # absent from our Git checkout and are not valid release inputs.
                cp -R "$VENDOR_ABS/${
                if builtins.compareVersions version "8.0.0" >= 0
                then "rules_jvm_external++maven+maven"
                else "rules_jvm_external~~maven~maven"
              }"/. derived/maven/
                chmod -R u+w derived/maven
                printf '%s\n' '${
                if builtins.compareVersions version "8.0.0" >= 0
                then "rules_jvm_external++maven+maven"
                else "rules_jvm_external~~maven~maven"
              }' \
                  > derived/maven/MAVEN_CANONICAL_REPO_NAME
                # Bazel 9 obtains this launcher from the source Java rules.
                if test -f src/main/java/com/google/devtools/build/lib/bazel/rules/java/java_stub_template.txt; then
                  cp src/main/java/com/google/devtools/build/lib/bazel/rules/java/java_stub_template.txt \
                    tools/jdk/java_stub_template.txt
                fi
                export BAZEL=${buildBazelBootstrap}/bin/bazel
            ''}

            # Run the bootstrap build
            ${buildBash}/bin/bash ./compile.sh
          '';
      }
      {
        name = "install";
        script =
          if isDarwinCross
          then ''
            mkdir -p $out/bin $out/share

            # The installed wrapper and all runtime defaults belong to the
            # Darwin host, even though their build-time counterparts executed
            # on Linux.
            cat > $out/share/bazel.bazelrc << BAZELRC
            startup --server_javabase=${openjdk-21}
            build --extra_toolchains=@bazel_tools//tools/jdk:all
            build --tool_java_runtime_version=local_jdk
            build --java_runtime_version=local_jdk
            try-import /etc/bazel.bazelrc
            BAZELRC

            BAZEL_BIN=output/bazel
            if [ ! -f "$BAZEL_BIN" ]; then
              echo "ERROR: compile.sh did not produce output/bazel" >&2
              exit 1
            fi

            ${buildPython3}/bin/python3 ${crossRepackBazelPy} \
              "$BAZEL_BIN" "$out/bin/bazel-real" \
              "${stdenv.cc}/bin/cc" "${llvm}/bin/clang" \
              "${buildBash}" "${bash}" \
              "${buildCoreutils}" "${coreutils}" \
              "${buildWhich}" "${which}" \
              "${buildZip}" "${zip}" \
              "${buildUnzip}" "${unzip}" \
              "${buildGawk}" "${gawk}" \
              "${buildPython3}" "${python3}" \
              "${buildOpenjdk}" "${openjdk-21}" \
              "${buildGcc}" "${gcc}" \
              "${buildBinutils}" "${binutils}" \
              "${buildGrep}" "${grep}" \
              "${buildGzip}" "${gzip}" \
              "${buildPatch}" "${patch}" \
              "${buildDiffutils}" "${diffutils}" \
              "${buildFindutils}" "${findutils}" \
              "${buildSed}" "${sed}" \
              "${buildTar}" "${tar}" \
              "${buildXz}" "${xz}" \
              "${buildFile}" "${file}" \
              "${buildPatchelf}" "${patchelf}" \
              "${buildBootstrapTools}" "${bootstrapTools}" \
              "${buildGccLibs}" "${gcc-libs}" \
              "${buildLlvm}" "${llvm}"

            cat > $out/bin/bazel << WRAPPER
            #!${bash}/bin/bash
            export PATH="${toolsPath}:\$PATH"
            export JAVA_HOME="${openjdk-21}"
            exec $out/bin/bazel-real "\$@"
            WRAPPER
            chmod +x $out/bin/bazel

            mkdir -p $out/nix-support
            echo "${toolsPath}" >> $out/nix-support/depends
          ''
          else ''
            mkdir -p $out/bin $out/share

            # Create bazelrc with AOS defaults
            cat > $out/share/bazel.bazelrc << BAZELRC
            startup --server_javabase=${openjdk-21}
            build --extra_toolchains=@bazel_tools//tools/jdk:all
            build --tool_java_runtime_version=local_jdk
            build --java_runtime_version=local_jdk
            try-import /etc/bazel.bazelrc
            BAZELRC

            BAZEL_BIN=output/bazel
            if [ ! -f "$BAZEL_BIN" ]; then
              echo "ERROR: compile.sh did not produce output/bazel" >&2
              exit 1
            fi

            # The output binary is a self-extracting ELF+zip. Patchelf changes the
            # ELF portion's size, corrupting the zip central directory offsets.
            # Use the shared repack script.
            INTERP=$(cat "${bootstrapTools}/nix-support/dynamic-linker")
            BT_LIB=$(dirname "$INTERP")
            RPATH="$BT_LIB:${gcc-libs}/lib"

            python3 ${repackBazelPy} \
              "$BAZEL_BIN" "$INTERP" "$RPATH" \
              "${patchelf}/bin/patchelf" \
              "$out/bin/bazel-real"

            # Create wrapper script
            cat > $out/bin/bazel << WRAPPER
            #!${bash}/bin/bash
            export PATH="${toolsPath}:\$PATH"
            export JAVA_HOME="${openjdk-21}"
            exec $out/bin/bazel-real "\$@"
            WRAPPER
            chmod +x $out/bin/bazel

            # Save references for Nix's scanner
            mkdir -p $out/nix-support
            echo "${toolsPath}" >> $out/nix-support/depends
          '';
      }
    ];

    meta = {
      description = "Bazel ${version} — build and test tool built from source";
      homepage = "https://bazel.build";
      license = "Apache-2.0";
    };

    checks = {
      testing,
      self,
      pkgs,
    }: let
      offlineCheck = import ./offline-check.nix {
        inherit lib sourceModules;
        inherit (pkgs) runCommand;
        bazel = self;
        registry = "${vendorDeps}/_registries/bcr.bazel.build";
      };
    in
      {
        version = testing.mkVMTest {
          name = "build-systems-bazel-${version}-version";
          rootfsDeps = [self];
          testScript = ''
            OUTPUT=$(bazel --version 2>&1)
            case "$OUTPUT" in
              *"${versionCheck}"*)
                echo "==> bazel version: PASS"
                ;;
              *)
                echo "==> ERROR: unexpected bazel version: $OUTPUT" >&2
                exit 1
                ;;
            esac
          '';
        };
      }
      // lib.optionalAttrs hasOfflineChecks {
        # A corrupt disk cache entry must be a miss: the action re-executes,
        # produces the correct output and replaces the damaged entry.
        disk-cache-integrity = offlineCheck {
          name = "bazel-${version}-disk-cache-integrity";
          files = {
            "MODULE.bazel" = ''
              module(name = "disk_cache_integrity")
            '';
            "BUILD.bazel" = ''
              genrule(
                  name = "greeting",
                  outs = ["greeting.txt"],
                  cmd = "echo cached-greeting > $@",
              )
            '';
          };
          script = ''
            expected="cached-greeting"
            cache="$TMPDIR/disk-cache"

            build_greeting() {
              run_bazel "$TMPDIR/output-$1" build //:greeting \
                --disk_cache="$cache" \
                --execution_log_json_file="$out/$1-execution.json"
              cat "$TMPDIR/output-$1/execroot/_main/bazel-out/k8-fastbuild/bin/greeting.txt"
            }

            test "$(build_greeting populate)" = "$expected"

            # CAS entries are named by the SHA-256 of their content.
            digest=$(printf '%s\n' "$expected" | sha256sum | cut -d' ' -f1)
            blob="$cache/cas/''${digest:0:2}/$digest"
            test -f "$blob"

            # Keep the size intact so only a content hash can tell.
            printf 'corrupted-value\n' > "$blob"
            test "$(wc -c < "$blob")" = "$(printf '%s\n' "$expected" | wc -c)"

            actual=$(build_greeting recover)
            if [ "$actual" != "$expected" ]; then
              echo "disk cache served corrupt content: $actual" >&2
              exit 1
            fi

            # The recovery must have re-executed the action, not reused it.
            if ! grep -q '"runner": "local"' "$out/recover-execution.json"; then
              echo "corrupt disk cache entry was not re-executed" >&2
              exit 1
            fi

            # The re-executed action replaces the evicted entry.
            test "$(sha256sum < "$blob" | cut -d' ' -f1)" = "$digest"
          '';
        };

        # Bazel must build without /bin/sh, including the workspace status
        # command, which Bazel runs through its own shell rather than the
        # configured shell executable.
        no-bin-sh = offlineCheck {
          name = "bazel-${version}-no-bin-sh";
          buildDeps = [pkgs.util-linux];
          files = {
            "MODULE.bazel" = ''
              module(name = "no_bin_sh")
            '';
            "BUILD.bazel" = ''
              genrule(
                  name = "status",
                  outs = ["status.txt"],
                  stamp = 1,
                  cmd = "grep '^STABLE_SHELL_FREE ' bazel-out/stable-status.txt > $@",
              )
            '';
            # No shebang: the status command is interpreted by Bazel's shell.
            "workspace-status.sh" = ''
              echo "STABLE_SHELL_FREE ok"
            '';
          };
          script = ''
            chmod +x workspace-status.sh
            mkdir "$TMPDIR/empty-bin"
            export -f run_bazel

            # Hide the sandbox's /bin in a private mount namespace.
            unshare --user --map-root-user --mount -- ${pkgs.bash}/bin/bash -euc '
              mount --bind "$TMPDIR/empty-bin" /bin
              test ! -e /bin/sh
              run_bazel "$TMPDIR/output" build //:status \
                --workspace_status_command="$PWD/workspace-status.sh"
            '

            test "$(cat "$TMPDIR/output/execroot/_main/bazel-out/k8-fastbuild/bin/status.txt")" \
              = "STABLE_SHELL_FREE ok"
          '';
        };
      };
  }
