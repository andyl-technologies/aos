# Build-only smoke coverage for the Linux-hosted AArch64 GNU cross toolchain.
{pkgs}: let
  buildSystem = pkgs.stdenv.buildPlatform.system;
  targetSystem = "aarch64-linux";
  cross = import ../.. {
    system = buildSystem;
    crossSystem = targetSystem;
  };
  sharedPhases = import ../../stdenv/phases.nix;
  compilerRuntimeDirectory = "${cross.stdenv.gccRuntime}/lib";
  targetBash = cross.pkgs.bash;
  targetCoreutils = cross.pkgs.coreutils;
  customFixup = cross.pkgs.mkDerivation {
    pname = "linux-cross-custom-fixup-smoke";
    version = "0";
    src = null;
    phases = [
      {
        name = "fixup";
        script = ''
          printf 'package fixup preserved\n' > "$out/custom-fixup"
        '';
      }
    ];
  };
  sharedFixup = cross.pkgs.mkDerivation {
    pname = "linux-cross-shared-fixup-smoke";
    version = "0";
    src = null;
    phases = [
      {
        name = "build";
        script = ''
          mkdir -p "$out/bin"
          printf '%s\n' \
            '#include <stdio.h>' \
            'const char *toolchain_reference(void) { return "${cross.stdenv.gcc}"; }' \
            'int main(void) { return puts("shared fixup") < 0; }' \
            > shared-fixup.c
          "$CC" -g shared-fixup.c -o "$out/bin/shared-fixup"

          "$CC" -g -c shared-fixup.c -o shared-fixup.o
          "$AR" rcs "$out/libshared-fixup.a" shared-fixup.o
          chmod 0444 "$out/libshared-fixup.a"
        '';
      }
      sharedPhases.fixupPhase
    ];
  };
  defaultFixup = cross.pkgs.mkDerivation {
    pname = "linux-cross-default-fixup-smoke";
    version = "0";
    src = null;
    phases = [
      {
        name = "build";
        script = ''
          mkdir -p "$out"
          printf '%s\n' \
            '#include <stdio.h>' \
            'const char *toolchain_reference(void) { return "${cross.stdenv.gcc}"; }' \
            'int readonly_archive(void) { return puts("default fixup"); }' \
            > default-fixup.c
          "$CC" -g -c default-fixup.c -o default-fixup.o
          "$AR" rcs "$out/libdefault-fixup.a" default-fixup.o
          chmod 0444 "$out/libdefault-fixup.a"
        '';
      }
    ];
  };
in
  assert cross.stdenv.isCross;
  assert cross.stdenv.system == targetSystem;
  assert cross.stdenv.cc.system == buildSystem;
  assert cross.stdenv.gcc.system == buildSystem;
  assert cross.stdenv.hostPlatform.system == targetSystem;
  assert cross.buildPackages.rust.system == buildSystem;
    cross.stdenv.mkDerivation {
      pname = "linux-cross-smoke-aarch64";
      version = "0";
      src = null;

      phases = [
        {
          name = "build-and-verify";
          script =
            ''
              READELF=${pkgs.lib.escapeShellArg "${cross.stdenv.binutils}/bin/readelf"}
              DYNAMIC_LINKER=${pkgs.lib.escapeShellArg "${cross.stdenv.glibc}/lib/${cross.stdenv.hostPlatform.dynamicLinker}"}
              TARGET_GLIBC_LIB=${pkgs.lib.escapeShellArg "${cross.stdenv.glibc}/lib"}
              LD_GOLD=${pkgs.lib.escapeShellArg "${cross.stdenv.binutils}/bin/${cross.stdenv.hostPlatform.config}-ld.gold"}
              COMPILER_RUNTIME_DIR=${pkgs.lib.escapeShellArg compilerRuntimeDirectory}
              TARGET_BASH=${pkgs.lib.escapeShellArg "${targetBash}"}
              TARGET_COREUTILS=${pkgs.lib.escapeShellArg "${targetCoreutils}"}
              TARGET_SYSTEM=${pkgs.lib.escapeShellArg targetSystem}
              CUSTOM_FIXUP=${pkgs.lib.escapeShellArg "${customFixup}"}
              SHARED_FIXUP=${pkgs.lib.escapeShellArg "${sharedFixup}"}
              DEFAULT_FIXUP=${pkgs.lib.escapeShellArg "${defaultFixup}"}
              CROSS_GCC=${pkgs.lib.escapeShellArg "${cross.stdenv.gcc}"}
            ''
            + builtins.readFile ./_linux-cross-smoke.sh;
        }
      ];
    }
