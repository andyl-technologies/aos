# tests/build/_hardening-probe-builders.nix — Derivation builders for hardening probes
{
  pkgs,
  isX86,
  sources,
}: let
  assertHelpers = builtins.readFile ./_hardening-probe-asserts.sh;

  # Build a probe: compile probe.c under the given hardening attrs, then run
  # `checkScript` (with the assert_* helpers and ./probe in place).
  mkProbe = {
    name,
    hardeningEnable ? [],
    hardeningDisable ? [],
    extraCflags ? "",
    checkScript,
  }:
    pkgs.mkDerivation {
      pname = "hardening-probe-${name}";
      version = "0";
      src = null;
      inherit hardeningEnable hardeningDisable;
      phases = [
        {
          name = "check";
          script = ''
            set -eu
            cp ${sources.probeSrc} probe.c
            echo "AOS_HARDENING_ENABLE=[$AOS_HARDENING_ENABLE]"
            gcc ${extraCflags} -o probe probe.c

            ${assertHelpers}
            ${checkScript}

            mkdir -p $out
            echo "PASS" > $out/result
          '';
        }
      ];
    };

  # Compile-only probe: compile `src` with the given hardening attrs and
  # assert the compile succeeds (or, when expectSuccess is false, fails).
  mkCompileProbe = {
    name,
    src,
    hardeningEnable ? [],
    hardeningDisable ? [],
    isCxx ? false,
    expectSuccess ? true,
  }:
    pkgs.mkDerivation {
      pname = "hardening-probe-${name}";
      version = "0";
      src = null;
      inherit hardeningEnable hardeningDisable;
      phases = [
        {
          name = "check";
          script = ''
            set -eu
            cp ${src} src.${
              if isCxx
              then "cc"
              else "c"
            }
            echo "AOS_HARDENING_ENABLE=[$AOS_HARDENING_ENABLE]"
            if ${
              if isCxx
              then "g++"
              else "gcc"
            } -c src.${
              if isCxx
              then "cc"
              else "c"
            } -o out.o 2>compile.log; then
              status=0
            else
              status=1
            fi
            cat compile.log || true
            ${
              if expectSuccess
              then ''
                [ "$status" -eq 0 ] || { echo "FAIL: expected compile to succeed"; exit 1; }
                echo "ok: compiled"
              ''
              else ''
                [ "$status" -ne 0 ] || { echo "FAIL: expected compile to fail"; exit 1; }
                echo "ok: rejected as expected"
              ''
            }
            mkdir -p $out
            echo "PASS" > $out/result
          '';
        }
      ];
    };

  pcre2JitProbe =
    if isX86
    then
      pkgs.mkDerivation {
        pname = "hardening-probe-pcre2-jit-cet";
        version = "0";
        src = null;
        runtimeDeps = [pkgs.pcre2];
        phases = [
          {
            name = "check";
            script = ''
              set -eu
              cp ${sources.pcre2JitSrc} smoke.c
              echo "AOS_HARDENING_ENABLE=[$AOS_HARDENING_ENABLE]"
              gcc smoke.c -lpcre2-8 -o smoke
              # Execute the JIT match in a shadow-stack-enabled process.
              ./smoke
              mkdir -p $out
              echo "PASS" > $out/result
            '';
          }
        ];
      }
    else
      pkgs.mkDerivation {
        pname = "hardening-probe-pcre2-jit-cet";
        version = "0";
        src = null;
        phases = [
          {
            name = "check";
            script = ''
              echo "skip: PCRE2 JIT CET smoke is x86_64-only"
              mkdir -p $out
              echo "PASS" > $out/result
            '';
          }
        ];
      };

  # Unknown tokens must be rejected during evaluation, not at build time.
  badTokenThrows =
    !(
      builtins.tryEval
      (
        pkgs.mkDerivation {
          pname = "hardening-probe-bad-token";
          version = "0";
          src = null;
          hardeningEnable = ["totallybogus"];
          phases = [
            {
              name = "noop";
              script = "true";
            }
          ];
        }
      )
      .drvPath
    )
    .success;
in {
  inherit
    mkProbe
    mkCompileProbe
    pcre2JitProbe
    badTokenThrows
    ;
}
