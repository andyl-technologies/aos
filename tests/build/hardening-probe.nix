# tests/build/hardening-probe.nix — cc-wrapper hardening policy probes
#
# Each probe compiles a purpose-built source with the AOS stdenv and inspects
# the result with AOS binutils (readelf/objdump via the cc-wrapper). The
# probes prove that default hardening is applied, that opt-outs do what they
# claim, and that unknown tokens are rejected at evaluation time.
#
# Usage:
#   nix-build -A checks.build.hardening-probe
{
  pkgs,
  lib,
}: let
  system = pkgs.stdenv.system or pkgs.bash.system or "x86_64-linux";
  isX86 = builtins.match "x86_64-.*" system != null;
  isAarch64 = builtins.match "aarch64-.*" system != null;

  sources = import ./_hardening-probe-sources.nix;
  builders = import ./_hardening-probe-builders.nix {
    inherit pkgs isX86 sources;
  };
  inherit (builders) mkProbe mkCompileProbe pcre2JitProbe badTokenThrows;
in {
  # Default hardening: dynamic PIE with RELRO, BIND_NOW, non-executable
  # stack, and stack-protector coverage where the source forces it.
  default-c = mkProbe {
    name = "default-c";
    checkScript = ''
      assert_pie
      assert_relro
      assert_bindnow
      assert_noexecstack
      assert_ssp
      assert_fortify
    '';
  };

  # hardeningDisable = [ "all" ] clears wrapper hardening: the wrapper must
  # actively negate GCC's default PIE and stack protector.
  disable-all = mkProbe {
    name = "disable-all";
    hardeningDisable = ["all"];
    checkScript = ''
      assert_not_pie
      assert_no_ssp
    '';
  };

  # Disabling only pie produces a non-PIE executable; stack protector stays.
  pie-disabled = mkProbe {
    name = "pie-disabled";
    hardeningDisable = ["pie"];
    checkScript = ''
      assert_not_pie
      assert_ssp
    '';
  };

  # Disabling fortify3 downgrades Fortify to level 2.
  fortify2-fallback = mkCompileProbe {
    name = "fortify2-fallback";
    src = sources.fortify2Src;
    hardeningDisable = ["fortify3"];
  };

  # Disabling fortify removes _FORTIFY_SOURCE entirely.
  fortify-off = mkCompileProbe {
    name = "fortify-off";
    src = sources.fortifyOffSrc;
    hardeningDisable = ["fortify"];
  };

  # A non-literal format string is rejected under default hardening.
  format-negative = mkCompileProbe {
    name = "format-negative";
    src = sources.formatSrc;
    expectSuccess = false;
  };

  # The same source compiles when the format token is disabled.
  format-disabled = mkCompileProbe {
    name = "format-disabled";
    src = sources.formatSrc;
    hardeningDisable = ["format"];
  };

  # C++ sees _GLIBCXX_ASSERTIONS under default hardening.
  cxx-assertions = mkCompileProbe {
    name = "cxx-assertions";
    src = sources.cxxAssertSrc;
    isCxx = true;
  };

  # The compiler accepts -fstrict-flex-arrays=3 under default hardening.
  strict-flex-arrays = mkCompileProbe {
    name = "strict-flex-arrays";
    src = sources.flexSrc;
  };

  # x86_64 shadow stack. With the CET toolchain the final binary carries a
  # GNU property note advertising SHSTK; off x86_64 the token is filtered.
  shadowstack-x86_64 = mkProbe {
    name = "shadowstack-x86_64";
    hardeningEnable = ["shadowstack"];
    checkScript =
      if isX86
      then ''
        readelf -n ./probe | grep -qi 'SHSTK' || fail "expected a SHSTK GNU property note"
        echo "ok: shadowstack SHSTK note"
      ''
      else ''
        case " $AOS_HARDENING_ENABLE " in
          *" shadowstack "*) fail "shadowstack must be filtered out off x86_64" ;;
        esac
        echo "ok: shadowstack filtered on ${system}"
      '';
  };

  # aarch64 pointer-authentication return signing. On aarch64 the token emits
  # -mbranch-protection=pac-ret and the compiler signs returns in non-leaf
  # functions; on other platforms the token is a valid but filtered no-op.
  pacret-aarch64 = mkProbe {
    name = "pacret-aarch64";
    hardeningEnable = ["pacret"];
    checkScript =
      if isAarch64
      then ''
        objdump -d ./probe | grep -Eq 'paciasp|autiasp|pacia|retaa' || fail "expected PAC return signing"
        echo "ok: pacret"
      ''
      else ''
        case " $AOS_HARDENING_ENABLE " in
          *" pacret "*) fail "pacret must be filtered out off aarch64" ;;
        esac
        echo "ok: pacret filtered on ${system}"
      '';
  };

  pcre2-jit-cet = pcre2JitProbe;

  # Unknown tokens are an evaluation error.
  unknown-token = pkgs.mkDerivation {
    pname = "hardening-probe-unknown-token";
    version = "0";
    src = null;
    phases = [
      {
        name = "check";
        script = ''
          set -eu
          ${
            if badTokenThrows
            then ''echo "ok: unknown hardening token rejected at eval time"''
            else ''echo "FAIL: unknown hardening token was accepted"; exit 1''
          }
          mkdir -p $out
          echo "PASS" > $out/result
        '';
      }
    ];
  };
}
