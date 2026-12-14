# Build-only smoke coverage for the Linux-hosted Darwin C/C++ toolchains.
{pkgs}: let
  buildSystem = pkgs.stdenv.buildPlatform.system;

  mkTargetSmoke = targetSystem: expectedCpu: expectedDarwinArch: let
    cross = import ../.. {
      system = buildSystem;
      crossSystem = targetSystem;
    };
  in
    cross.stdenv.mkDerivation {
      pname = "darwin-cross-smoke-${targetSystem}";
      version = "0";
      src = null;
      outputs = ["c" "cxx"];
      buildDeps = [
        cross.buildPackages.cmake
        cross.buildPackages.ninja
      ];
      runtimeDeps = [cross.stdenv.darwinRuntimes];
      dontNukeRefs = true;

      phases = [
        {
          name = "build-and-verify";
          script = ''
            export CFNETWORK_SMOKE_SRC="${./darwin-coreservices-cfnetwork-smoke.c}"
            export LAUNCHSERVICES_SMOKE_SRC="${./darwin-coreservices-launchservices-smoke.c}"
            export APPLICATIONSERVICES_SMOKE_SRC="${./darwin-applicationservices-reexports-smoke.c}"
            export AUDIO_CXX_SMOKE_SRC="${./darwin-audio-cxx-smoke.cc}"
            export QUARTZCORE_SMOKE_SRC="${./darwin-quartzcore-corevideo-smoke.c}"
            export JDK_SDK_SMOKE_SRC="${./darwin-jdk-sdk-smoke.m}"
            export JDK10_SDK_SMOKE_SRC="${./darwin-jdk10-sdk-smoke.m}"
            export JDK25_SDK_SMOKE_SRC="${./darwin-jdk25-sdk-smoke.m}"
            export JRS_SDK_SMOKE_SRC="${./darwin-jrs-sdk-smoke.m}"
            export DARWIN_CROSS_SMOKE_DIR="${./_darwin-cross-smoke}"
            export DARWIN_RUNTIMES="${cross.stdenv.darwinRuntimes}"
            export EXPECTED_CPU="${expectedCpu}"
            export EXPECTED_DARWIN_ARCH="${expectedDarwinArch}"

            exec "$CONFIG_SHELL" ${./_darwin-cross-smoke.bash}
          '';
        }
      ];
    };

  x86 = mkTargetSmoke "x86_64-darwin" "X86_64" "x86_64";
  arm = mkTargetSmoke "aarch64-darwin" "ARM64" "arm64";
in
  pkgs.mkDerivation {
    pname = "darwin-cross-smoke";
    version = "0";
    src = null;
    phases = [
      {
        name = "verify-target-metadata";
        script = ''
          test "$(cat ${x86.c}/nix-support/aos-target-platform)" = "x86_64-darwin"
          test "$(cat ${x86.cxx}/nix-support/aos-target-platform)" = "x86_64-darwin"
          test "$(cat ${arm.c}/nix-support/aos-target-platform)" = "aarch64-darwin"
          test "$(cat ${arm.cxx}/nix-support/aos-target-platform)" = "aarch64-darwin"

          mkdir -p "$out"
          printf 'PASS\n' > "$out/result"
        '';
      }
    ];
    passthru = {
      inherit x86 arm;
    };
  }
