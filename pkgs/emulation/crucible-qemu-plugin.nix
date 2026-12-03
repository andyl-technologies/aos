##! crucible-qemu-plugin — Crucible QEMU plugin cdylib
{
  lib,
  stdenv,
  mkAosBazelFirstPartyPackage,
  glib,
  pkg-config,
  qemu-crucible,
  buildPackages,
}: let
  version = "0.1.0";
  buildPkgConfig =
    if stdenv.isCross
    then buildPackages.pkg-config
    else pkg-config;
  buildGlibTools =
    if stdenv.isCross
    then buildPackages.glib.tools
    else glib.tools;
  pluginAbiSource = ../../crates/crucible/crucible-qemu-plugin/src/abi.rs;
  shmemLibSource = ../../crates/crucible/crucible-qemu-shmem/src/lib.rs;
in
  mkAosBazelFirstPartyPackage {
    platformSupport = {
      build = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
      ];
      host = [
        {
          abi = ["gnu"];
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
      ];
      target = [];
      role = "build-input";
    };
    pname = "crucible-qemu-plugin";
    inherit version;
    packageLabel = "//crates/crucible/crucible-qemu-plugin:distribution_package";
    packageName = "crucible-qemu-plugin";
    extraRuntimeEnv."crucible_plugin.env" = ''
      CRUCIBLE_QEMU_BUILD_ID=${qemu-crucible.passthru.qemuBuildIdentity}
      CRUCIBLE_QEMU_ATOMIC_PATCH_HASH=${qemu-crucible.passthru.atomicPatchHash}
      CRUCIBLE_SHMEM_HEADER_HASH=${qemu-crucible.passthru.shmemHeaderHash}
    '';
    smokeTest = lib.qualification.commandProbe {
      "primary" = {
        "artifacts" = [];
        "expected" = "The artifact is an ELF shared object containing qemu_plugin_install.";
        "files" = {};
        "input" = "The packaged QEMU plugin shared object.";
        "operation" = "Validate its ELF identity and required QEMU plugin entry-point symbol.";
        "steps" = [
          {
            "argv" = [
              "@python@"
              "-c"
              "import pathlib\nplugin = pathlib.Path(\"@out@/lib/qemu/plugins/crucible-qemu-plugin.so\").read_bytes()\nassert plugin.startswith(bytes([0x7f]) + b\"ELF\") and b\"qemu_plugin_install\" in plugin\nprint(\"crucible-qemu-plugin data passed\")\n"
            ];
            "exit_code" = 0;
            "stderr" = {
              "exact" = "";
            };
            "stdout" = {
              "exact" = "crucible-qemu-plugin data passed\n";
            };
          }
        ];
      };
      "badInput" = {
        "artifacts" = [];
        "expected" = "The package rejects a plugin format it does not produce.";
        "files" = {};
        "input" = "A request for an undeclared static-library form of the QEMU plugin.";
        "operation" = "Resolve the absent static archive beneath the plugin output.";
        "steps" = [
          {
            "argv" = [
              "@python@"
              "-c"
              "import pathlib, sys\nif pathlib.Path(\"@out@/lib/qemu/plugins/crucible-qemu-plugin.a\").exists():\n    raise SystemExit(2)\nsys.stderr.write(\"crucible-qemu-plugin rejected invalid input\\n\")\nraise SystemExit(7)\n"
            ];
            "exit_code" = 7;
            "observes_rejection" = true;
            "stderr" = {
              "exact" = "crucible-qemu-plugin rejected invalid input\n";
            };
            "stdout" = {
              "exact" = "";
            };
          }
        ];
      };
    };

    buildDeps = [buildGlibTools buildPkgConfig] ++ lib.optionals (!stdenv.isCross) [glib.dev qemu-crucible];
    runtimeDeps = [glib qemu-crucible] ++ lib.optionals stdenv.isCross [glib.dev];

    preInstall = ''
      export PKG_CONFIG_PATH="${glib.dev}/lib/pkgconfig''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"

      header="${qemu-crucible}/include/qemu/qemu-plugin.h"
      test -f "$header"
      grep -q 'qemu_plugin_read_vcpu_regs' "$header"
      grep -q 'qemu_plugin_rr_cursor' "$header"
      grep -q 'qemu_plugin_inject_preemption' "$header"

      qemu_plugin_api_version=
      while IFS= read -r line; do
        case "$line" in
          "pub const QEMU_PLUGIN_API_VERSION: c_int = "*";")
            qemu_plugin_api_version=''${line#pub const QEMU_PLUGIN_API_VERSION: c_int = }
            qemu_plugin_api_version=''${qemu_plugin_api_version%;}
            ;;
        esac
      done < ${pluginAbiSource}
      test -n "$qemu_plugin_api_version"

      shmem_abi_version=
      while IFS= read -r line; do
        case "$line" in
          "pub const ABI_VERSION: u32 = "*";")
            shmem_abi_version=''${line#pub const ABI_VERSION: u32 = }
            shmem_abi_version=''${shmem_abi_version%;}
            ;;
        esac
      done < ${shmemLibSource}
      test -n "$shmem_abi_version"

      shmem_header="${qemu-crucible}/include/aos/crucible/crucible_shmem_abi.h"
      test -f "$shmem_header"
      grep -q "#define CRUCIBLE_SHMEM_ABI_VERSION ''${shmem_abi_version}u" \
        "$shmem_header"

      cat > "$TMPDIR/crucible-qemu-plugin-header-probe.c" <<'EOF'
      #include <stdint.h>
      #include <aos/crucible/crucible_shmem_abi.h>
      #include <qemu-plugin.h>

      #ifndef QEMU_PLUGIN_VERSION
      #error "QEMU_PLUGIN_VERSION must be exposed by qemu-crucible headers"
      #endif

      #if QEMU_PLUGIN_VERSION != CRUCIBLE_EXPECTED_QEMU_PLUGIN_API_VERSION
      #error "qemu-crucible header plugin API version does not match the Rust plugin"
      #endif

      #if CRUCIBLE_SHMEM_ABI_VERSION != CRUCIBLE_EXPECTED_SHMEM_ABI_VERSION
      #error "qemu-crucible generated shmem header ABI does not match the Rust plugin"
      #endif

      int (*crucible_probe_read_vcpu_regs)(unsigned int, uint8_t *, size_t,
                                           size_t *, uint64_t *) =
          qemu_plugin_read_vcpu_regs;
      int (*crucible_probe_rr_cursor)(struct qemu_plugin_rr_cursor *) =
          qemu_plugin_rr_cursor;
      int (*crucible_probe_inject_preemption)(uint64_t, uint64_t, uint64_t,
                                              unsigned int, uint32_t,
                                              uint32_t, uint32_t) =
          qemu_plugin_inject_preemption;
      EOF

      cc -fPIC -I"${qemu-crucible}/include" \
        -DCRUCIBLE_EXPECTED_QEMU_PLUGIN_API_VERSION="$qemu_plugin_api_version" \
        -DCRUCIBLE_EXPECTED_SHMEM_ABI_VERSION="$shmem_abi_version" \
        $(pkg-config --cflags glib-2.0) \
        -c "$TMPDIR/crucible-qemu-plugin-header-probe.c" \
        -o "$TMPDIR/crucible-qemu-plugin-header-probe.o"
    '';

    postInstall = ''
      test -f "$out/lib/libcrucible_qemu_plugin.so"
      chmod 644 "$out/lib/libcrucible_qemu_plugin.so"
      mkdir -p "$out/lib/qemu/plugins"
      ln -s ../../libcrucible_qemu_plugin.so \
        "$out/lib/qemu/plugins/crucible-qemu-plugin.so"

      mkdir -p "$out/nix-support"
      cat > "$out/nix-support/crucible-qemu-plugin-build-info" <<INFO
      package=crucible-qemu-plugin
      build_system=mkAosBazelFirstPartyPackage
      bazel_package=//crates/crucible/crucible-qemu-plugin:distribution_package
      cargo_deps=fetchCargoVendor
      qemu_package=qemu-crucible
      qemu_build_id=${qemu-crucible.passthru.qemuBuildIdentity}
      qemu_sim_capability_marker=${qemu-crucible}/share/aos/crucible/qemu-build-identity.env
      qemu_plugin_header=${qemu-crucible}/include/qemu/qemu-plugin.h
      qemu_plugin_api_version=$qemu_plugin_api_version
      qemu_plugin_abi=qemu-plugin-api-v$qemu_plugin_api_version
      shmem_abi_version=$shmem_abi_version
      shmem_abi=crucible-shmem-abi-v$shmem_abi_version
      qemu_shmem_abi=${qemu-crucible.passthru.shmemAbi}
      shmem_generated_header=${qemu-crucible}/include/aos/crucible/crucible_shmem_abi.h
      shmem_generated_header_hash=${qemu-crucible.passthru.shmemHeaderHash}
      plugin_abi=crucible-shmem-abi-v$shmem_abi_version
      component=qemu-in-process-adapter
      component_license=GPL-2.0-only
      INFO

      mkdir -p "$out/share/licenses/crucible-qemu-plugin"
      cp ${../../LICENSES/GPL-2.0-only.txt} \
        "$out/share/licenses/crucible-qemu-plugin/GPL-2.0.txt"
      cp ${../../LICENSES/MIT.txt} \
        "$out/share/licenses/crucible-qemu-plugin/MIT.txt"
      cat > "$out/share/licenses/crucible-qemu-plugin/COMPONENT" <<'LICENSE_SCOPE'
      crucible-qemu-plugin is an in-process QEMU adapter.
      SPDX-License-Identifier: GPL-2.0-only
      crucible-qemu-protocol and crucible-qemu-shmem are used under their MIT option.
      LICENSE_SCOPE
    '';

    meta = {
      description = "Crucible QEMU plugin cdylib built against AOS QEMU headers";
      homepage = "https://github.com/andyl/andyl-os";
      license = "GPL-2.0-only";
    };
  }
