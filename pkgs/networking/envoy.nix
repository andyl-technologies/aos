##! Envoy proxy — high-performance L7 proxy built from source
##!
##! Uses mkBazelPackage (two-phase FOD build adapted from nixpkgs):
##! (1) fetchBazelDeps fetches Bazel external deps, then removes opaque artifacts
##! (2) bazelPhases builds offline with source-built execution tools
{
  mkBazelPackage,
  fetchBazelDeps,
  stdenv,
  buildPackages,
  fetchurl,
  lib,
  bazel-7,
  bash,
  coreutils,
  which,
  zip,
  unzip,
  gawk,
  python3,
  openjdk,
  gcc,
  glibc,
  binutils,
  llvm,
  rust,
  go-1_24,
  cmake,
  ninja,
  grep,
  gzip,
  patch,
  diffutils,
  findutils,
  sed,
  tar,
  xz,
  file,
  ca-certificates,
  perl,
  gnumake,
  pkg-config,
  autoconf,
  automake,
  m4,
  patchelf,
  bootstrapTools,
  service-management,
}: let
  version = "1.37.0";
  isCross = stdenv.isCross;
  isDarwinCross = stdenv.isCross && stdenv.hostPlatform.isDarwin;
  isLinuxCross = stdenv.isCross && stdenv.hostPlatform.isLinux;
  isSameTripleLinuxCross =
    isLinuxCross
    && stdenv.buildPlatform.config == stdenv.hostPlatform.config;

  # Repository rules, generators, and execution-platform actions stay on the
  # Linux build platform. Explicit target toolchains below produce the final
  # foreign-platform Envoy binary.
  buildBazel =
    if isCross
    then buildPackages.bazel-7
    else bazel-7;
  buildJdk =
    if isCross
    then buildPackages.openjdk
    else openjdk;
  buildBash =
    if isCross
    then buildPackages.bash
    else bash;
  buildCoreutils =
    if isCross
    then buildPackages.coreutils
    else coreutils;
  buildWhich =
    if isCross
    then buildPackages.which
    else which;
  buildZip =
    if isCross
    then buildPackages.zip
    else zip;
  buildUnzip =
    if isCross
    then buildPackages.unzip
    else unzip;
  buildGawk =
    if isCross
    then buildPackages.gawk
    else gawk;
  buildPython =
    if isCross
    then buildPackages.python3
    else python3;
  buildGcc =
    if isCross
    then buildPackages.gcc
    else gcc;
  buildBinutils =
    if isCross
    then buildPackages.binutils
    else binutils;
  buildLlvm =
    if isCross
    then buildPackages.llvm
    else llvm;
  buildRust =
    if isCross
    then rust.passthru.buildTool
    else rust;
  buildGo =
    if isCross
    then buildPackages.go-1_24
    else go-1_24;
  buildAntlr4Tool = import ./envoy-patches/_antlr4-tool.nix {
    mkDerivation = buildPackages.mkDerivation;
    fetchurl = buildPackages.fetchurl;
    inherit buildJdk buildPython;
    icu4j = buildPackages.icu4j;
  };
  nativeRust =
    if isCross
    then buildPackages.rust
    else rust;
  buildCmake =
    if isCross
    then buildPackages.cmake
    else cmake;
  buildNinja =
    if isCross
    then buildPackages.ninja
    else ninja;
  buildGrep =
    if isCross
    then buildPackages.grep
    else grep;
  buildGzip =
    if isCross
    then buildPackages.gzip
    else gzip;
  buildPatch =
    if isCross
    then buildPackages.patch
    else patch;
  buildDiffutils =
    if isCross
    then buildPackages.diffutils
    else diffutils;
  buildFindutils =
    if isCross
    then buildPackages.findutils
    else findutils;
  buildSed =
    if isCross
    then buildPackages.sed
    else sed;
  buildTar =
    if isCross
    then buildPackages.tar
    else tar;
  buildXz =
    if isCross
    then buildPackages.xz
    else xz;
  buildFile =
    if isCross
    then buildPackages.file
    else file;
  buildPerl =
    if isCross
    then buildPackages.perl
    else perl;
  buildGnumake =
    if isCross
    then buildPackages.gnumake
    else gnumake;
  buildPkgConfig =
    if isCross
    then buildPackages.pkg-config
    else pkg-config;
  buildAutoconf =
    if isCross
    then buildPackages.autoconf
    else autoconf;
  buildAutomake =
    if isCross
    then buildPackages.automake
    else automake;
  buildM4 =
    if isCross
    then buildPackages.m4
    else m4;
  buildCaCertificates =
    if isCross
    then buildPackages.ca-certificates
    else ca-certificates;
  buildPatchelf =
    if isCross
    then buildPackages.patchelf
    else patchelf;
  buildBootstrapTools =
    if isCross
    then buildPackages.bootstrapTools
    else bootstrapTools;
  darwinBazelCpu =
    if stdenv.hostPlatform.isAarch64
    then "darwin_arm64"
    else "darwin_x86_64";
  darwinBazelCpuConstraint =
    if stdenv.hostPlatform.isAarch64
    then "aarch64"
    else "x86_64";
  darwinTargetTriple = stdenv.hostPlatform.config;
  targetTriple = stdenv.hostPlatform.config;
  targetGcc =
    if isLinuxCross
    then stdenv.cc.cc
    else gcc;
  targetCxxIncludePrefix =
    if isSameTripleLinuxCross
    then targetGcc
    else "${targetGcc}/${targetTriple}";
  targetCxxLibraryDirectory =
    if isSameTripleLinuxCross
    then "${targetGcc}/lib64"
    else "${targetGcc}/${targetTriple}/lib64";
  linuxBazelCpu =
    if stdenv.hostPlatform.isAarch64
    then "aarch64"
    else "k8";
  linuxBazelCpuConstraint =
    if stdenv.hostPlatform.isAarch64
    then "aarch64"
    else "x86_64";
  linuxFileArchitecture =
    if stdenv.hostPlatform.isAarch64
    then "ARM aarch64"
    else "x86-64";
  llvmMajor = builtins.head (lib.splitString "." buildLlvm.version);

  tools = [
    buildBash
    buildCoreutils
    buildWhich
    buildZip
    buildUnzip
    buildGawk
    buildPython
    buildGcc
    buildBinutils
    buildLlvm
    buildRust
    buildCmake
    buildNinja
    buildGrep
    buildGzip
    buildPatch
    buildDiffutils
    buildFindutils
    buildSed
    buildTar
    buildXz
    buildFile
    buildPerl
    buildGnumake
    buildPkgConfig
    buildAutoconf
    buildAutomake
    buildM4
  ];

  src = fetchurl {
    urls = [
      "https://github.com/envoyproxy/envoy/archive/v${version}.tar.gz"
    ];
    hash = "sha256-XPOlNCvf/owcwowK+mGiRlTR94FIDT3MImyB/kGh5xM=";
  };
  darwinMdnsResponderSrc =
    if isDarwinCross
    then
      fetchurl {
        urls = [
          "https://github.com/darlinghq/darling-mDNSResponder/archive/7e38ef562b4f3d41bffabb3e30d844d8042d3bbd.tar.gz"
        ];
        hash = "sha256-hPVgEJgzqCQA0xNHfdnwSIhKHaVFMHONnKY72L2Rk5c=";
      }
    else null;

  # Store path scrubbing map — shared between fetch and build phases
  # Use unsafeDiscardStringContext because Nix disallows store path refs as dynamic attr keys
  scrub = builtins.unsafeDiscardStringContext;
  scrubMap = {
    "${scrub buildPython}" = "__AOS_PYTHON__";
    "${scrub buildBash}" = "__AOS_BASH__";
    "${scrub buildCoreutils}" = "__AOS_COREUTILS__";
    "${scrub buildRust}" = "__AOS_RUST__";
    "${scrub buildJdk}" = "__AOS_JDK__";
    "${scrub buildGcc}" = "__AOS_GCC__";
    "${scrub buildBinutils}" = "__AOS_BINUTILS__";
    "${scrub buildLlvm}" = "__AOS_LLVM__";
  };

  toolchains = import ./_envoy/toolchains.nix {
    inherit
      lib
      stdenv
      buildPackages
      version
      isCross
      isDarwinCross
      isLinuxCross
      isSameTripleLinuxCross
      buildBazel
      buildBash
      buildBinutils
      buildGcc
      buildLlvm
      buildTar
      glibc
      targetGcc
      targetTriple
      targetCxxIncludePrefix
      targetCxxLibraryDirectory
      darwinBazelCpu
      darwinBazelCpuConstraint
      darwinTargetTriple
      darwinMdnsResponderSrc
      linuxBazelCpu
      linuxBazelCpuConstraint
      llvmMajor
      ;
    nixBuildBazelTemplate = ./envoy-patches/nix-build.BUILD.bazel;
  };

  # Source patching — shared between fetch and build phases
  postPatchScript =
    toolchains.darwinToolchainSetup
    + toolchains.linuxToolchainSetup
    + ''
      # Apply patches
      patch -p1 < ${./envoy-patches/0001-use-system-python.patch}
      patch -p1 < ${./envoy-patches/0003-use-system-cc-toolchains.patch}
      patch -p1 < ${./envoy-patches/0004-bump-rules-rust.patch}
      ${lib.optionalString (!isDarwinCross) ''
        # Keep the committed Cargo graph while advancing rules_rust's
        # exact repository-rule checksum. Darwin retains its separately
        # proven cross-platform fixed-output graph.
        sed -i \
          's/"checksum": "b864c94e442ea41673dcae0f7039f7afb9ef5c4287962b4464b406f670a8e6d7"/"checksum": "1a3594db8f7293ad95cc02e807d844330cdf741cbb8edcbbbc42b36ee953adba"/' \
          source/extensions/dynamic_modules/sdk/rust/Cargo.Bazel.lock
        grep -q \
          '"checksum": "1a3594db8f7293ad95cc02e807d844330cdf741cbb8edcbbbc42b36ee953adba"' \
          source/extensions/dynamic_modules/sdk/rust/Cargo.Bazel.lock
      ''}
      cat >> bazel/rules_rust.patch << 'RULES_RUST_SHEBANG_EOF'
      ${toolchains.rulesRustPatchFragment}RULES_RUST_SHEBANG_EOF

      # Remove .bazelversion so AOS Bazel is used directly
      rm -f .bazelversion

      # Ensure python toolchain registration is fully removed
      python3 ${./_envoy/scripts/fix_python_bzl.py} bazel/repositories_extra.bzl

      # Replace yq-based YAML parsing with dummy data
      python3 ${./_envoy/scripts/fix_repo_bzl.py} bazel/repo.bzl

      # Remove yq/jq toolchain registrations (pre-built Go binaries)
      sed -i '/register_yq_toolchains/d' bazel/dependency_imports.bzl
      sed -i '/register_jq_toolchains/d' bazel/dependency_imports.bzl

      # Disable toolchains_llvm setup — we use AOS-built GCC
      sed -i '/bazel_toolchain_dependencies/d' bazel/repositories_extra.bzl
      sed -i '/toolchain_llvm/d' bazel/repositories_extra.bzl 2>/dev/null || true

      # Remove envoy_toolchains() from WORKSPACE — it loads @toolchains_llvm rules
      # which transitively need @helly25_bzl (defined by bazel_toolchain_dependencies, now removed)
      sed -i '/envoy_toolchains/d' WORKSPACE
      cat > bazel/toolchains.bzl << 'TOOLCHAINS_EOF'
      ${toolchains.dummyToolchainsBzl}TOOLCHAINS_EOF

      # Remove llvm_toolchain references from dependency_imports_extra.bzl
      sed -i '/llvm_toolchain/d' bazel/dependency_imports_extra.bzl
      sed -i '/llvm_register_toolchains/d' bazel/dependency_imports_extra.bzl

      # Remove emsdk/emscripten (wasm toolchain — not needed)
      sed -i '/emsdk/d' bazel/dependency_imports.bzl
      sed -i '/emscripten/d' bazel/dependency_imports.bzl
      sed -i '/emsdk/d' bazel/repositories_extra.bzl
      sed -i '/_emsdk/d' bazel/repositories.bzl

      # Remove Envoy's upstream bazel_toolchains repository. Execution
      # policy remains external and can still be supplied by Bazel's rc.
      sed -i '/bazel_toolchains/d' bazel/repositories.bzl

      # Stub out RBE BUILD files that use @bazel_toolchains
      # Provide stub platform targets so references from other BUILD files work
      cat > bazel/rbe/toolchains/BUILD << 'RBE_EOF'
      # AOS: upstream RBE platform disabled — provide stub platform target
      platform(
          name = "rbe_linux_gcc_platform",
          visibility = ["//visibility:public"],
      )
      RBE_EOF
      cat > bazel/platforms/rbe/BUILD << 'RBE_EOF'
      # AOS: upstream RBE platform disabled
      RBE_EOF
      if [ -f mobile/bazel/platforms/rbe/BUILD ]; then
        echo '# AOS: upstream RBE platform disabled' > mobile/bazel/platforms/rbe/BUILD
      fi

      # Remove -Werror (GCC may produce warnings Clang doesn't)
      sed -i '/"-Werror"/d' bazel/envoy_internal.bzl

      # Remove host_platform from --config=gcc (our stub platform has no CC toolchain)
      # We'll set flags directly instead
      sed -i '/host_platform.*rbe_linux_gcc/d' .bazelrc
      # Use lld linker (envoy's auto-configured CC toolchain uses lld-specific flags
      # like --start-lib that bfd doesn't support)
      sed -i 's/-fuse-ld=gold/-fuse-ld=lld/g' .bazelrc

      # Remove javabase from .bazelrc (set via --server_javabase)
      sed -i '/javabase=/d' .bazelrc

      # Set up Rust toolchain symlinks for Bazel
      mkdir -p bazel/nix
      ln -sf ${
        if isCross
        then "${nativeRust}/bin/rustc.unwrapped"
        else "${buildRust}/bin/rustc"
      } bazel/nix/rustc
      ln -sf ${
        if isCross
        then "${nativeRust}/bin/cargo"
        else "${buildRust}/bin/cargo"
      } bazel/nix/cargo
      ln -sf ${
        if isCross
        then "${nativeRust}/bin/rustdoc.unwrapped"
        else "${buildRust}/bin/rustdoc"
      } bazel/nix/rustdoc
      ln -sf ${buildRust} bazel/nix/rustcroot
      ${toolchains.rustToolchainBuildScript}

      # Inject Rust toolchain templates and bootstrap settings into crate_universe
      sed -i \
        -e 's|crate_universe_dependencies()|crate_universe_dependencies(bootstrap=True, rust_toolchain_cargo_template="@@//bazel/nix:cargo", rust_toolchain_rustc_template="@@//bazel/nix:rustc")|' \
        -e 's|crates_repository(|crates_repository(generator="@@cargo_bazel_bootstrap//:cargo-bazel", supported_platform_triples=["x86_64-unknown-linux-gnu"${
        lib.optionalString isDarwinCross '', "x86_64-apple-darwin", "aarch64-apple-darwin"''
        + lib.optionalString isLinuxCross '', "${targetTriple}"''
      }], rust_toolchain_cargo_template="@@//bazel/nix:cargo", rust_toolchain_rustc_template="@@//bazel/nix:rustc",|' \
        bazel/dependency_imports.bzl

      # Fix luajit build script shebang
      sed -i 's|#!/usr/bin/env python3|#!${buildPython}/bin/python3|' \
        bazel/foreign_cc/luajit.patch 2>/dev/null || true

      # Replace shebangs throughout the source tree
      find . -type f \( -name '*.sh' -o -name '*.bzl' -o -name 'BUILD' \
           -o -name 'BUILD.*' -o -name 'WORKSPACE' -o -name '*.py' \
           -o -name '*.tpl' \) | \
        while read f; do
          sed -i \
            -e "s|/usr/local/bin/bash|${buildBash}/bin/bash|g" \
            -e "s|/usr/bin/bash|${buildBash}/bin/bash|g" \
            -e "s|/bin/bash|${buildBash}/bin/bash|g" \
            -e "s|/usr/bin/env python3|${buildPython}/bin/python3|g" \
            -e "s|/usr/bin/env python|${buildPython}/bin/python3|g" \
            -e "s|/usr/bin/env bash|${buildBash}/bin/bash|g" \
            -e "s|/usr/bin/env|${buildCoreutils}/bin/env|g" \
            -e "s|/bin/true|${buildCoreutils}/bin/true|g" \
            "$f" 2>/dev/null || true
        done
    '';
in
  mkBazelPackage {
    platformSupport = lib.packagePlatform.presets.linuxAndDarwinToolchain;
    pname = "envoy";
    smokeTest = lib.qualification.singleCommandProbe {
      primary = {
        input = "An Envoy bootstrap configuration with empty static listener and cluster sets.";
        operation = "Validate the bootstrap configuration without starting the proxy.";
        expected = "Envoy accepts the complete offline configuration.";
        argv = ["@out@/bin/envoy" "--mode" "validate" "--config-path" "envoy.yaml"];
        files = {
          "envoy.yaml" = "static_resources:\n  listeners: []\n  clusters: []\n";
        };
        timeoutSeconds = 120;
      };
      badInput = {
        input = "An Envoy bootstrap with an unknown top-level field.";
        operation = "Validate the malformed bootstrap configuration.";
        expected = "Envoy rejects the unknown field with status 1.";
        argv = ["@out@/bin/envoy" "--mode" "validate" "--config-path" "invalid.yaml"];
        files = {
          "invalid.yaml" = "aos_unknown_field: 42\n";
        };
        timeoutSeconds = 120;
      };
    };

    inherit src;
    # Deprecated configuration can become fatal without a major release.
    # https://www.envoyproxy.io/docs/envoy/latest/faq/configuration/deprecation
    version = "=${version}";
    passthru.evidenceSources = buildAntlr4Tool.passthru.evidenceSources;

    bazel = buildBazel;
    jdk = buildJdk;
    module = ./_envoy;
    moduleDeps = [service-management];

    inherit tools;
    caCertificates = buildCaCertificates;

    # The Bazel build already passes --linkopt=-no-pie and
    # --host_linkopt=-no-pie; make the policy explicit.
    hardeningDisable = ["pie"];

    postPatch = postPatchScript;
    bazelTarget = "//source/exe:envoy-static";
    bazelFlags =
      [
        "--noenable_bzlmod"
        "--define=wasm=disabled"
      ]
      ++ lib.optionals isDarwinCross [
        "--noenable_platform_specific_config"
        "--platforms=//aos-darwin-toolchain:target-platform"
        "--cpu=${darwinBazelCpu}"
        "--host_cpu=k8"
        "--crosstool_top=//aos-darwin-toolchain:toolchain"
        "--host_crosstool_top=@local_config_cc//:toolchain"
        "--extra_toolchains=//aos-darwin-toolchain:registered-toolchain"
        "--repo_env=CC=${buildGcc}/bin/gcc"
        "--repo_env=CXX=${buildGcc}/bin/g++"
      ]
      ++ lib.optionals isLinuxCross [
        "--noenable_platform_specific_config"
        "--config=linux"
        "--platforms=//aos-linux-cross-toolchain:target-platform"
        "--cpu=${linuxBazelCpu}"
        "--host_cpu=k8"
        "--crosstool_top=//aos-linux-cross-toolchain:toolchain"
        "--host_crosstool_top=//aos-linux-host-toolchain:toolchain"
        "--extra_toolchains=//aos-linux-cross-toolchain:registered-toolchain"
        "--repo_env=CC=${buildPackages.cc}/bin/cc"
        "--repo_env=CXX=${buildPackages.cc}/bin/c++"
        "--repo_env=BAZEL_USE_CPP_ONLY_TOOLCHAIN=1"
      ]
      ++ lib.optionals (isLinuxCross && !isSameTripleLinuxCross) [
        "--extra_toolchains=//aos-linux-host-toolchain:registered-toolchain"
      ];
    inherit scrubMap;

    # --- Fetch-specific ---
    depsHash =
      if isDarwinCross
      then "sha256-6/knJlyWgf0AmnzKg/zGECjfQ3zbK5anDIUVJVUHVs0="
      else "sha256-uydyo4JuyqE1e55HOtM6LidYy9XnAMnFku+1IuEhWag=";
    fetchPostPatch = "";
    bazelFetchFlags = [
      "--extra_toolchains=//bazel/nix:${
        if isCross
        then "rust_nix_target"
        else "rust_nix_x86_64"
      }"
    ];
    fetchEnv = {
      CARGO_BAZEL_REPIN = "true";
    };
    postFetch = ''
      # Fix tcmalloc GCC warning
      find "$bazelOut/external" -path "*/com_github_google_tcmalloc/tcmalloc/copts.bzl" | \
        while read f; do
          sed -i '/TCMALLOC_GCC_FLAGS = \[/a\    "-Wno-changes-meaning",' "$f" 2>/dev/null || true
        done

      # CMake 3.1 → 3.5 compat fix for libevent
      find "$bazelOut/external" -path "*/com_github_libevent_libevent/CMakeLists.txt" | \
        while read f; do
          sed -i 's/cmake_minimum_required(VERSION 3\.1/cmake_minimum_required(VERSION 3.5/' "$f" 2>/dev/null || true
        done

      # Save Cargo.Bazel.lock
      if [ -f source/extensions/dynamic_modules/sdk/rust/Cargo.Bazel.lock ]; then
        cp source/extensions/dynamic_modules/sdk/rust/Cargo.Bazel.lock "$bazelOut/external/Cargo.Bazel.lock"
      fi

      # Remove cargo_bazel_bootstrap (compiled binary references store paths)
      rm -rf "$bazelOut/external/cargo_bazel_bootstrap"
      # Clean up crate index build artifacts (keep generated BUILD files)
      find "$bazelOut/external" -path "*/dynamic_modules_rust_sdk_crate_index/.cargo_home" \
        -exec rm -rf {} + 2>/dev/null || true
      find "$bazelOut/external" -path "*/dynamic_modules_rust_sdk_crate_index/splicing-output" \
        -exec rm -rf {} + 2>/dev/null || true

      # Remove prebuilt JDK toolchains
      rm -rf "$bazelOut/external/remotejdk"*
      rm -rf "$bazelOut/external/local_jdk"
      rm -rf "$bazelOut/external/android_tools" "$bazelOut/external/android_gmaven_r8"
      find "$bazelOut/external/repository_cache" -maxdepth 1 -type f \
        \( -iname '*remotejdk*' -o -iname '*remote_java_tools*' -o -iname '*android*' \) \
        -delete 2>/dev/null || true

      # Remove Go caches
      rm -rf "$bazelOut/external/bazel_gazelle_go_repository_cache/gocache" 2>/dev/null || true
      rm -rf "$bazelOut/external/bazel_gazelle_go_repository_cache/pkg" 2>/dev/null || true

      # Downloaded executables and Java archives are never build inputs.
      # Repository overrides retain source; source-built tools are supplied
      # separately during the offline build.
      chmod -R u+w "$bazelOut/external"
      ${buildPython}/bin/python3 ${./envoy-patches/source-only-bazel-deps.py} \
        "$bazelOut/external"
    '';

    # --- Build-specific ---
    bazelBuildFlags =
      if isDarwinCross
      then [
        "-c opt"
        "--config=macos"
        "--spawn_strategy=standalone"
        "--extra_toolchains=@local_jdk//:all"
        "--java_runtime_version=local_jdk"
        "--tool_java_runtime_version=local_jdk"
        "--extra_toolchains=//bazel/nix:rust_nix_target"
        "--strip=always"
        "--host_linkopt=-fuse-ld=lld"
        "--host_linkopt=-no-pie"
        "--cxxopt=-Wno-error"
      ]
      else if isLinuxCross
      then [
        "-c opt"
        "--spawn_strategy=remote,standalone"
        "--extra_toolchains=@local_jdk//:all"
        "--java_runtime_version=local_jdk"
        "--tool_java_runtime_version=local_jdk"
        "--extra_toolchains=//bazel/nix:rust_nix_target"
        "--strip=always"
        "--host_linkopt=-fuse-ld=lld"
        "--host_linkopt=-no-pie"
        "--cxxopt=-Wno-changes-meaning"
        "--cxxopt=-Wno-error"
      ]
      else [
        "-c opt"
        "--config=gcc"
        "--spawn_strategy=remote,standalone"
        "--extra_toolchains=@local_jdk//:all"
        "--java_runtime_version=local_jdk"
        "--tool_java_runtime_version=local_jdk"
        "--extra_toolchains=//bazel/nix:rust_nix_x86_64"
        "--strip=always"
        "--linkopt=-fuse-ld=lld"
        "--host_linkopt=-fuse-ld=lld"
        "--action_env=BAZEL_LINKOPTS=-lm:-fuse-ld=lld"
        "--linkopt=-no-pie"
        "--host_linkopt=-no-pie"
        "--linkopt=-Wl,-z,noexecstack"
        "--linkopt=-Wl,--unresolved-symbols=ignore-in-object-files"
        "--cxxopt=-Wno-changes-meaning"
        "--cxxopt=-Wno-error"
      ];
    # Execution-platform generators linked by rules_go do not retain the
    # compiler launcher's runtime RPATH. Pass the matching GCC runtime into
    # the store-backed Bazel shell wrapper for same-triple Linux cross builds.
    bazelShellExtraLibDirs = lib.optional isSameTripleLinuxCross targetCxxLibraryDirectory;
    preBazelBuild = ''
      AOS_ENVOY_IS_DARWIN_CROSS=${
        if isDarwinCross
        then "1"
        else "0"
      }
      AOS_ENVOY_IS_LINUX_CROSS=${
        if isLinuxCross
        then "1"
        else "0"
      }
      AOS_ENVOY_VERSION=${version}
      AOS_ENVOY_PATCH=${buildPatch}
      AOS_ENVOY_GO=${buildGo}
      AOS_ENVOY_GO_VERSION=${buildGo.version}
      AOS_ENVOY_PYTHON=${buildPython}
      AOS_ENVOY_BINUTILS=${buildBinutils}
      AOS_ENVOY_BOOTSTRAP_TOOLS=${buildBootstrapTools}
      AOS_ENVOY_BASH=${buildBash}
      AOS_ENVOY_PERL=${buildPerl}
      AOS_ENVOY_COREUTILS=${buildCoreutils}
      AOS_ENVOY_JDK=${buildJdk}
      AOS_ENVOY_ANTLR4_TOOL=${buildAntlr4Tool}
      AOS_ENVOY_BUILD_CC=${buildPackages.cc}
      AOS_ENVOY_BUILD_GCC=${buildGcc}
      AOS_ENVOY_GAWK=${buildGawk}
      AOS_ENVOY_LLVM=${buildLlvm}
      AOS_ENVOY_CEL_ANTLR_PATCH=${./envoy-patches/cel-source-antlr-tool.patch}
      AOS_ENVOY_GO_LINK_MEMFD=${./envoy-patches/go-link-memfd.py}
      AOS_ENVOY_GO_LINK_SYNC_PATCH=${./envoy-patches/go-link-sync.patch}
      AOS_ENVOY_CEL_CC_EMBED=${./envoy-patches/cel-cc-embed.py}
      AOS_ENVOY_LINKER_MMAP_SYNC_C=${./envoy-patches/linker-mmap-sync.c}
      AOS_ENVOY_GO_STUBS=${./_envoy/go-stubs}
      . ${./_envoy/pre-bazel-build.sh}
    '';
    installPhase =
      if isDarwinCross
      then ''
        # Repository and host-tool discovery run without Darwin target
        # identity. Restore it before the generic Darwin fixup validates and
        # records the installed output.
        export AOS_CROSS_COMPILING=1
        export AOS_TARGET_PLATFORM="${stdenv.hostPlatform.system}"
        export AOS_TARGET_ARCH="${stdenv.hostPlatform.darwinArch}"

        mkdir -p $out/bin

        ENVOY_BIN=$TMPDIR/output/execroot/envoy/bazel-out/${darwinBazelCpu}-opt/bin/source/exe/envoy-static
        if [ ! -f "$ENVOY_BIN" ]; then
          echo "ERROR: Bazel did not produce the ${darwinBazelCpu} Envoy binary" >&2
          find "$TMPDIR/output" -name envoy-static -type f -print >&2 || true
          exit 1
        fi

        cp "$ENVOY_BIN" $out/bin/envoy
        chmod +x $out/bin/envoy

        header=$(${stdenv.cc}/bin/objdump --macho --private-header $out/bin/envoy)
        case "${stdenv.hostPlatform.parsed.cpu.name}:$header" in
          x86_64:*X86_64*|aarch64:*ARM64*) ;;
          *)
            echo "Envoy output has the wrong Mach-O architecture" >&2
            echo "$header" >&2
            exit 1
            ;;
        esac
      ''
      else ''
        mkdir -p $out/bin

        ENVOY_BIN=$TMPDIR/output/execroot/envoy/bazel-out/k8-opt/bin/source/exe/envoy-static
        if [ ! -f "$ENVOY_BIN" ]; then
          # Try alternative path
          ENVOY_BIN=$(find $TMPDIR/output -name envoy-static -type f 2>/dev/null | head -1)
        fi
        if [ -z "$ENVOY_BIN" ] || [ ! -f "$ENVOY_BIN" ]; then
          echo "ERROR: bazel did not produce envoy-static binary" >&2
          find $TMPDIR/output -name 'envoy*' -type f 2>&1 || true
          exit 1
        fi

        cp "$ENVOY_BIN" $out/bin/envoy
        chmod +x $out/bin/envoy
        ${buildBinutils}/bin/readelf -h "$out/bin/envoy" >/dev/null

        ${
          if isLinuxCross
          then ''
            ${buildFile}/bin/file $out/bin/envoy | ${buildGrep}/bin/grep -q '${linuxFileArchitecture}'

            mkdir -p $out/lib
            for library in libstdc++.so.6 libgcc_s.so.1 libatomic.so.1; do
              test -e "${targetCxxLibraryDirectory}/$library"
              cp -L "${targetCxxLibraryDirectory}/$library" "$out/lib/$library"
            done

            # DT_RUNPATH is not transitive: the executable's path does not
            # help libstdc++ locate libgcc_s. Give the binary and its copied
            # runtime libraries a self-contained target runtime search path.
            for elf in "$out/bin/envoy" "$out/lib/"*.so.*; do
              chmod u+w "$elf"
              ${buildPatchelf}/bin/patchelf \
                --set-rpath "$out/lib:${glibc}/lib" \
                "$elf"
            done
          ''
          else ''
            # Patch the native ELF interpreter and RPATH.
            INTERP=$(cat "${buildBootstrapTools}/nix-support/dynamic-linker")
            BT_LIB=$(dirname "$INTERP")
            STDCXX_FILE=$(find "$BT_LIB" -name 'libstdc++.so.6' -not -name '*.py' 2>/dev/null | head -1)
            STDCXX_DIR=""
            if [ -n "$STDCXX_FILE" ]; then
              STDCXX_DIR=$(dirname "$STDCXX_FILE")
            fi
            RPATH="$BT_LIB"
            if [ -n "$STDCXX_DIR" ]; then
              RPATH="$RPATH:$STDCXX_DIR"
            fi
            ${buildPatchelf}/bin/patchelf --set-interpreter "$INTERP" --set-rpath "$RPATH" \
                     $out/bin/envoy 2>/dev/null || true
          ''
        }
      '';

    buildDeps = [buildPatchelf buildAntlr4Tool];
    # The Linux cross-toolchain embeds the target glibc interpreter in Envoy.
    # Retain that loader through reference scrubbing and in the runtime closure.
    runtimeDeps = lib.optional isLinuxCross glibc;
    propagatedDeps = [];

    meta = {
      description = "Envoy proxy — high-performance L7 proxy and communication bus";
      homepage = "https://www.envoyproxy.io";
      license = "Apache-2.0";
    };

    checks = import ./_envoy/checks.nix {inherit lib;};
  }
