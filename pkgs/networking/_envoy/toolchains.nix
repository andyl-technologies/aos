##! Bazel C++, Rust, and Starlark toolchain templates for Envoy builds.
{
  lib,
  stdenv,
  buildPackages,
  version,
  isCross,
  isDarwinCross,
  isLinuxCross,
  isSameTripleLinuxCross,
  buildBazel,
  buildBash,
  buildBinutils,
  buildGcc,
  buildLlvm,
  buildTar,
  glibc,
  targetGcc,
  targetTriple,
  targetCxxIncludePrefix,
  targetCxxLibraryDirectory,
  darwinBazelCpu,
  darwinBazelCpuConstraint,
  darwinTargetTriple,
  darwinMdnsResponderSrc,
  linuxBazelCpu,
  linuxBazelCpuConstraint,
  llvmMajor,
  nixBuildBazelTemplate,
}: let
  # Render a Starlark string list with stable indentation.
  renderStarlarkList = indent: items:
    if items == []
    then "[]"
    else
      "[\n"
      + lib.concatMapStringsSep "\n" (item: ''${indent}    "${item}",'') items
      + "\n${indent}]";

  # Render a Starlark string-to-string dictionary with sorted keys.
  renderStarlarkDict = indent: attrs:
    "{\n"
    + lib.concatMapStringsSep "\n" (
      name: ''${indent}    "${name}": "${attrs.${name}}",''
    ) (builtins.attrNames attrs)
    + "\n${indent}}";

  # Parameterized Bazel C++ crosstool BUILD.bazel generator shared by the
  # Darwin target, Linux native execution host, and Linux cross target.
  mkCcToolchainBuild = {
    cpu,
    compiler,
    toolchainIdentifier,
    hostSystemName,
    targetSystemName,
    targetLibc,
    abiVersion,
    abiLibcVersion,
    builtinSysroot ? "",
    targetCpuConstraint,
    targetOsConstraint,
    withTargetPlatform ? true,
    compilerFilesExtra ? "",
    objcopyFiles ? ":compiler-files",
    stripFiles ? ":compiler-files",
    includeDirs,
    toolPaths,
    compileFlags ? [],
    cxxFlags ? [],
  }: ''
    load(":unix_cc_toolchain_config.bzl", "cc_toolchain_config")
    load("@rules_cc//cc:defs.bzl", "cc_toolchain", "cc_toolchain_suite")

    package(default_visibility = ["//visibility:public"])
    ${lib.optionalString withTargetPlatform ''

      platform(
          name = "target-platform",
          constraint_values = [
              "@platforms//cpu:${targetCpuConstraint}",
              "@platforms//os:${targetOsConstraint}",
          ],
      )''}

    filegroup(name = "empty")
    filegroup(
        name = "compiler-files",
        srcs = ["compiler", "unix_cc_toolchain_config.bzl"]${compilerFilesExtra},
    )

    cc_toolchain_suite(
        name = "toolchain",
        toolchains = {
            "${cpu}": ":cc-compiler",
            "${cpu}|${compiler}": ":cc-compiler",
        },
    )

    cc_toolchain(
        name = "cc-compiler",
        toolchain_identifier = "${toolchainIdentifier}",
        toolchain_config = ":config",
        all_files = ":compiler-files",
        ar_files = ":compiler-files",
        as_files = ":compiler-files",
        compiler_files = ":compiler-files",
        dwp_files = ":empty",
        linker_files = ":compiler-files",
        objcopy_files = "${objcopyFiles}",
        strip_files = "${stripFiles}",
        supports_header_parsing = 1,
        supports_param_files = 1,
    )

    toolchain(
        name = "registered-toolchain",
        exec_compatible_with = [
            "@platforms//cpu:x86_64",
            "@platforms//os:linux",
        ],
        target_compatible_with = [
            "@platforms//cpu:${targetCpuConstraint}",
            "@platforms//os:${targetOsConstraint}",
        ],
        toolchain = ":cc-compiler",
        toolchain_type = "@bazel_tools//tools/cpp:toolchain_type",
    )

    cc_toolchain_config(
        name = "config",
        cpu = "${cpu}",
        compiler = "${compiler}",
        toolchain_identifier = "${toolchainIdentifier}",
        host_system_name = "${hostSystemName}",
        target_system_name = "${targetSystemName}",
        target_libc = "${targetLibc}",
        abi_version = "${abiVersion}",
        abi_libc_version = "${abiLibcVersion}",
        builtin_sysroot = "${builtinSysroot}",
        cxx_builtin_include_directories = ${renderStarlarkList "    " includeDirs},
        tool_paths = ${renderStarlarkDict "    " toolPaths},
        compile_flags = ${renderStarlarkList "    " compileFlags},
        dbg_compile_flags = ["-g"],
        opt_compile_flags = ["-O2", "-DNDEBUG"],
        conly_flags = [],
        cxx_flags = ${renderStarlarkList "    " cxxFlags},
        link_flags = [],
        archive_flags = [],
        link_libs = [],
        opt_link_flags = [],
        unfiltered_compile_flags = [],
        coverage_compile_flags = [],
        coverage_link_flags = [],
        supports_start_end_lib = False,
        extra_flags_per_feature = {},
    )
  '';

  # Small shell launcher that dispatches pure C/ObjC compilation to `cc` and
  # C++/ObjC++/linking actions to `c++`.
  mkCompilerDispatcher = {
    outputPath,
    ccBin,
    cxxBin,
    cExtensions,
    cxxExtensions,
  }: ''
    cat > ${outputPath} <<'AOS_COMPILER_DISPATCH_EOF'
    #!${buildBash}/bin/bash
    set -eu
    compiling=false
    c_source=false
    cxx_source=false
    for arg in "$@"; do
      case "$arg" in
        -c|-S|-E|-M|-MM|-fsyntax-only) compiling=true ;;
        ${cExtensions}) c_source=true ;;
        ${cxxExtensions}) cxx_source=true ;;
      esac
    done
    if [ "$compiling" = true ] && [ "$c_source" = true ] && [ "$cxx_source" = false ]; then
      exec ${ccBin} "$@"
    fi
    exec ${cxxBin} "$@"
    AOS_COMPILER_DISPATCH_EOF
    chmod +x ${outputPath}
  '';

  # Parameterized cross-target Rust + shell Bazel toolchain declaration.
  mkCrossRustToolchainBuild = {
    targetTriple,
    dylibExt,
    stdlibLinkflags,
    linker,
    targetCpuConstraint,
    targetOsConstraint,
  }: ''
    load("@bazel_tools//tools/sh:sh_toolchain.bzl", "sh_toolchain")
    load("@rules_rust//rust:toolchain.bzl", "rust_toolchain")
    load("@rules_rust//rust:defs.bzl", "rust_stdlib_filegroup")

    exports_files(["cargo", "rustdoc", "rustc"])

    rust_stdlib_filegroup(
        name = "rust_nix_target_stdlib",
        srcs = glob([
            "rustcroot/lib/rustlib/${targetTriple}/lib/**",
        ]),
    )

    rust_toolchain(
        name = "rust_nix_target_impl",
        binary_ext = "",
        dylib_ext = "${dylibExt}",
        exec_triple = "x86_64-unknown-linux-gnu",
        cargo = ":cargo",
        rust_doc = ":rustdoc",
        rust_std = ":rust_nix_target_stdlib",
        rustc = ":rustc",
        stdlib_linkflags = ${renderStarlarkList "    " stdlibLinkflags},
        staticlib_ext = ".a",
        target_triple = "${targetTriple}",
        extra_rustc_flags = ["-Clinker=${linker}"],
    )

    toolchain(
        name = "rust_nix_target",
        exec_compatible_with = [
            "@platforms//cpu:x86_64",
            "@platforms//os:linux",
        ],
        target_compatible_with = [
            "@platforms//cpu:${targetCpuConstraint}",
            "@platforms//os:${targetOsConstraint}",
        ],
        toolchain = ":rust_nix_target_impl",
        toolchain_type = "@rules_rust//rust:toolchain_type",
    )

    sh_toolchain(
        name = "local_sh_impl",
        path = "${buildBash}/bin/bash",
    )

    toolchain(
        name = "local_sh",
        toolchain = ":local_sh_impl",
        toolchain_type = "@bazel_tools//tools/sh:toolchain_type",
    )
  '';

  darwinToolchainBuild = mkCcToolchainBuild {
    cpu = darwinBazelCpu;
    compiler = "clang";
    toolchainIdentifier = "aos-${darwinBazelCpu}";
    hostSystemName = "x86_64-unknown-linux-gnu";
    targetSystemName = darwinTargetTriple;
    targetLibc = "macosx";
    abiVersion = "darwin";
    abiLibcVersion = "darwin";
    builtinSysroot = "${stdenv.sdk}";
    targetCpuConstraint = darwinBazelCpuConstraint;
    targetOsConstraint = "osx";
    compilerFilesExtra = ''+ glob(["include/**"])'';
    includeDirs = [
      "${stdenv.darwinRuntimes}/include/c++/v1"
      "${stdenv.cc}/lib/clang/aos-darwin/include"
      "${buildLlvm}/lib/clang/${llvmMajor}/include"
      "${stdenv.sdk}/usr/include"
      "${stdenv.sdk}/System/Library/Frameworks"
    ];
    toolPaths = {
      ar = "${stdenv.cc}/bin/ar";
      "c++filt" = "${buildLlvm}/bin/llvm-cxxfilt";
      cpp = "${stdenv.cc}/bin/cc";
      dwp = "${buildLlvm}/bin/llvm-dwp";
      gcc = "compiler";
      gcov = "${buildLlvm}/bin/llvm-cov";
      ld = "compiler";
      "llvm-cov" = "${buildLlvm}/bin/llvm-cov";
      "llvm-profdata" = "${buildLlvm}/bin/llvm-profdata";
      nm = "${stdenv.cc}/bin/nm";
      objcopy = "${stdenv.cc}/bin/objcopy";
      objdump = "${stdenv.cc}/bin/objdump";
      strip = "${stdenv.cc}/bin/strip";
    };
    compileFlags = ["-Iaos-darwin-toolchain/include" "-D__HAS_DISPATCH__=1"];
    cxxFlags = ["-stdlib=libc++" "-faligned-allocation"];
  };

  linuxHostToolchainBuild = mkCcToolchainBuild {
    cpu = "k8";
    compiler = "gcc";
    toolchainIdentifier = "aos-${stdenv.buildPlatform.config}";
    hostSystemName = stdenv.buildPlatform.config;
    targetSystemName = stdenv.buildPlatform.config;
    targetLibc = "glibc";
    abiVersion = "gnu";
    abiLibcVersion = "glibc";
    targetCpuConstraint = "x86_64";
    targetOsConstraint = "linux";
    withTargetPlatform = false;
    objcopyFiles = ":empty";
    stripFiles = ":empty";
    includeDirs = [
      "${buildPackages.glibc.dev}/include"
      "${buildGcc}/lib/gcc/${stdenv.buildPlatform.config}/${buildGcc.version}/include"
      "${buildGcc}/lib/gcc/${stdenv.buildPlatform.config}/${buildGcc.version}/include-fixed"
      "${buildGcc}/include"
      "${buildGcc}/include/c++/${buildGcc.version}"
      "${buildGcc}/include/c++/${buildGcc.version}/${stdenv.buildPlatform.config}"
    ];
    toolPaths = {
      ar = "${buildGcc}/bin/ar";
      "c++filt" = "${buildBinutils}/bin/c++filt";
      cpp = "${buildPackages.cc}/bin/cc";
      dwp = "${buildLlvm}/bin/llvm-dwp";
      gcc = "compiler";
      gcov = "${buildGcc}/bin/gcov";
      ld = "compiler";
      "llvm-cov" = "${buildLlvm}/bin/llvm-cov";
      "llvm-profdata" = "${buildLlvm}/bin/llvm-profdata";
      nm = "${buildGcc}/bin/nm";
      objcopy = "${buildGcc}/bin/objcopy";
      objdump = "${buildGcc}/bin/objdump";
      strip = "${buildGcc}/bin/strip";
    };
    compileFlags = ["-fno-omit-frame-pointer"];
  };

  linuxCrossToolchainBuild = mkCcToolchainBuild {
    cpu = linuxBazelCpu;
    compiler = "clang";
    toolchainIdentifier = "aos-${targetTriple}";
    hostSystemName = "x86_64-unknown-linux-gnu";
    targetSystemName = targetTriple;
    targetLibc = "glibc";
    abiVersion = "gnu";
    abiLibcVersion = "glibc";
    targetCpuConstraint = linuxBazelCpuConstraint;
    targetOsConstraint = "linux";
    includeDirs =
      ["${glibc.dev}/include"]
      ++ lib.optional isSameTripleLinuxCross "${buildPackages.glibc.dev}/include"
      ++ [
        "${targetGcc}/lib/gcc/${targetTriple}/${targetGcc.version}/include"
        "${targetGcc}/lib/gcc/${targetTriple}/${targetGcc.version}/include-fixed"
        "${targetCxxIncludePrefix}/include/c++/${targetGcc.version}"
        "${targetCxxIncludePrefix}/include/c++/${targetGcc.version}/${targetTriple}"
        "${buildLlvm}/lib/clang/${llvmMajor}/include"
      ];
    toolPaths = {
      ar = "${buildLlvm}/bin/llvm-ar";
      "c++filt" = "${buildLlvm}/bin/llvm-cxxfilt";
      cpp = "compiler";
      dwp = "${buildLlvm}/bin/llvm-dwp";
      gcc = "compiler";
      gcov = "${buildLlvm}/bin/llvm-cov";
      ld = "compiler";
      "llvm-cov" = "${buildLlvm}/bin/llvm-cov";
      "llvm-profdata" = "${buildLlvm}/bin/llvm-profdata";
      nm = "${buildLlvm}/bin/llvm-nm";
      objcopy = "${buildLlvm}/bin/llvm-objcopy";
      objdump = "${buildLlvm}/bin/llvm-objdump";
      strip = "${buildLlvm}/bin/llvm-strip";
    };
  };
in {
  # Bazel's repository and execution platforms remain native Linux.  This
  # crosstool is selected only for target C, C++, and link actions, so no
  # Mach-O helper is ever executed by the builder.
  darwinToolchainSetup = lib.optionalString isDarwinCross ''
    mkdir -p aos-darwin-toolchain/include
    cp "${buildBazel.src}/tools/cpp/unix_cc_toolchain_config.bzl" \
      aos-darwin-toolchain/
    ${buildTar}/bin/tar -xOf ${darwinMdnsResponderSrc} \
      --wildcards '*/mDNSShared/dns_sd.h' \
      > aos-darwin-toolchain/include/dns_sd.h

    # Envoy registers the upstream download-only LLVM toolchain even when an
    # explicit target crosstool is selected.  Its only remaining consumers are
    # two compiler-rt/libunwind build settings in .bazelrc; AOS supplies both
    # from the Darwin runtimes instead.  Remove the registration and settings
    # together so offline repository resolution remains fail closed.
    test "$(grep -Fc '    _toolchains_llvm()' bazel/repositories.bzl)" = 1
    test "$(grep -Fc -- '@toolchains_llvm//toolchain/config:' .bazelrc)" = 4
    sed -i '/^    _toolchains_llvm()$/d' bazel/repositories.bzl
    sed -i '\|@toolchains_llvm//toolchain/config:|d' .bazelrc

    # The generated macOS feature assumes `ar` is Apple's libtool and emits
    # `-static -o`. AOS uses LLVM ar, whose archive operation is `rcs`.
    if ! grep -q 'enabled = not is_linux,' \
      aos-darwin-toolchain/unix_cc_toolchain_config.bzl; then
      echo "Envoy ${version}: macOS libtool feature anchor is missing" >&2
      exit 1
    fi
    sed -i 's/enabled = not is_linux,/enabled = False,/' \
      aos-darwin-toolchain/unix_cc_toolchain_config.bzl

    ${mkCompilerDispatcher {
      outputPath = "aos-darwin-toolchain/compiler";
      ccBin = "${stdenv.cc}/bin/cc";
      cxxBin = "${stdenv.cc}/bin/c++";
      cExtensions = "*.c|*.m|*.s|*.S";
      cxxExtensions = "*.cc|*.cp|*.cpp|*.cxx|*.C|*.mm";
    }}

    cat > aos-darwin-toolchain/BUILD.bazel <<'DARWIN_TOOLCHAIN_EOF'
    ${darwinToolchainBuild}DARWIN_TOOLCHAIN_EOF
  '';

  linuxToolchainSetup = lib.optionalString isLinuxCross ''
    mkdir -p aos-linux-cross-toolchain aos-linux-host-toolchain
    cp "${buildBazel.src}/tools/cpp/unix_cc_toolchain_config.bzl" \
      aos-linux-cross-toolchain/
    cp aos-linux-cross-toolchain/unix_cc_toolchain_config.bzl \
      aos-linux-host-toolchain/unix_cc_toolchain_config.bzl

    # Bazel's local toolchain probe does not retain store-backed include
    # directories. Declare the native execution toolchain explicitly so
    # helper binaries use the AOS build compiler with complete include roots.
    ${mkCompilerDispatcher {
      outputPath = "aos-linux-host-toolchain/compiler";
      ccBin = "${buildPackages.cc}/bin/cc";
      cxxBin = "${buildPackages.cc}/bin/c++";
      cExtensions = "*.c|*.s|*.S";
      cxxExtensions = "*.cc|*.cp|*.cpp|*.cxx|*.C";
    }}

    cat > aos-linux-host-toolchain/BUILD.bazel <<'LINUX_HOST_TOOLCHAIN_EOF'
    ${linuxHostToolchainBuild}LINUX_HOST_TOOLCHAIN_EOF

    # Bazel executes this compiler launcher on x86_64 while every output it
    # produces targets the hosted Linux system.
    cat > aos-linux-cross-toolchain/compiler <<'LINUX_CROSS_COMPILER_EOF'
    #!${buildBash}/bin/bash
    set -eu
    target_gcc_dir="${targetGcc}/lib/gcc/${targetTriple}/${targetGcc.version}"
    target_cxx_lib_dir="${targetCxxLibraryDirectory}"
    target_libc="${glibc}"
    target_libc_dev="${glibc.dev}"
    target_dynamic_linker="${glibc}/lib/${stdenv.hostPlatform.dynamicLinker}"
    compiling=false
    c_source=false
    cxx_source=false
    for arg in "$@"; do
      case "$arg" in
        -c|-S|-E|-M|-MM|-fsyntax-only) compiling=true ;;
        *.c|*.s|*.S) c_source=true ;;
        *.cc|*.cp|*.cpp|*.cxx|*.C) cxx_source=true ;;
      esac
    done
    driver="${buildLlvm}/bin/clang++"
    if [ "$compiling" = true ] && [ "$c_source" = true ] && [ "$cxx_source" = false ]; then
      driver="${buildLlvm}/bin/clang"
    fi
    common_flags=(
      "--target=${targetTriple}"
      "--gcc-install-dir=$target_gcc_dir"
      "-idirafter" "$target_libc_dev/include"
      "-B$target_libc/lib" "-B$target_gcc_dir"
    )
    if [ "$compiling" = true ]; then
      # Some Envoy dependencies select GCC-only warning switches before their
      # own -Werror. Keep Clang's unknown-warning diagnostic non-fatal by
      # placing the exception after all Bazel-provided arguments.
      exec "$driver" "''${common_flags[@]}" "$@" -Wno-error=unknown-warning-option
    fi
    export LD_PRELOAD="$TMPDIR/linker-mmap-sync.so''${LD_PRELOAD:+:$LD_PRELOAD}"
    exec "$driver" "''${common_flags[@]}" "$@" \
      -fuse-ld=lld \
      -L"$target_libc/lib" -L"$target_gcc_dir" -L"$target_cxx_lib_dir" \
      -L${glibc.static}/lib \
      -latomic \
      -Wl,-dynamic-linker,"$target_dynamic_linker" \
      -Wl,-rpath,"$target_libc/lib" \
      -Wl,-rpath,"$target_cxx_lib_dir" \
      -Wl,-rpath,\$ORIGIN/../lib
    LINUX_CROSS_COMPILER_EOF
    chmod +x aos-linux-cross-toolchain/compiler

    cat > aos-linux-cross-toolchain/BUILD.bazel <<'LINUX_CROSS_TOOLCHAIN_EOF'
    ${linuxCrossToolchainBuild}LINUX_CROSS_TOOLCHAIN_EOF
  '';

  rustToolchainBuildScript =
    if isDarwinCross
    then ''
      cat > bazel/nix/BUILD.bazel <<'DARWIN_RUST_TOOLCHAIN_EOF'
      ${mkCrossRustToolchainBuild {
        targetTriple = darwinTargetTriple;
        dylibExt = ".dylib";
        stdlibLinkflags = [];
        linker = "${stdenv.cc}/bin/cc";
        targetCpuConstraint = darwinBazelCpuConstraint;
        targetOsConstraint = "osx";
      }}DARWIN_RUST_TOOLCHAIN_EOF
    ''
    else if isLinuxCross
    then ''
      cat > bazel/nix/BUILD.bazel <<'LINUX_RUST_TOOLCHAIN_EOF'
      ${mkCrossRustToolchainBuild {
        inherit targetTriple;
        dylibExt = ".so";
        stdlibLinkflags = ["-ldl" "-lpthread"];
        linker = "aos-linux-cross-toolchain/compiler";
        targetCpuConstraint = linuxBazelCpuConstraint;
        targetOsConstraint = "linux";
      }}LINUX_RUST_TOOLCHAIN_EOF
    ''
    else ''sed "s|@bash@|${buildBash}/bin/bash|g" ${nixBuildBazelTemplate} > bazel/nix/BUILD.bazel'';

  rulesRustPatchFragment = ''

    --- crate_universe/src/metadata/cargo_tree_rustc_wrapper.sh
    +++ crate_universe/src/metadata/cargo_tree_rustc_wrapper.sh
    @@ -1,4 +1,4 @@
    -#!/usr/bin/env bash
    +#!${buildBash}/bin/bash
     #
     # For details, see:
     # `@rules_rust//crate_universe/src/metadata/cargo_tree_resolver.rs - TreeResolver::create_rustc_wrapper`
  '';

  dummyToolchainsBzl = ''
    # AOS: toolchains_llvm disabled — using AOS-built GCC directly
    def envoy_toolchains():
        pass
  '';
}
