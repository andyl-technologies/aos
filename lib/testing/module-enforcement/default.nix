# lib/testing/module-enforcement/default.nix — Focused module-engine regression checks.
#
# These synthetic evaluations exercise option types, merging, ownership,
# and authenticated package imports without constructing an entire system.
# Production image contracts are exercised by image qualification.
#
# Runs via `nix-build -A checks.module-enforcement`.
{
  pkgs,
  lib,
}: let
  checks =
    (import ./options.nix {inherit lib;})
    ++ (import ./submodules.nix {inherit lib;})
    ++ (import ./extensible.nix {inherit lib;})
    ++ (import ./operator-priority.nix {inherit lib;})
    ++ (import ./package-ownership.nix {inherit lib;})
    ++ (import ./runtime-options.nix {inherit lib;})
    ++ (import ./package-roots.nix {inherit lib;});

  evalAssertions =
    builtins.foldl' (result: check:
      lib.throwIfNot check.ok check.message result)
    true
    checks;
in
  pkgs.mkDerivation {
    pname = "module-enforcement-check";
    version = "0";
    src = null;
    phases = [
      {
        name = "check";
        script = ''
          set -eu
          : ${builtins.toString evalAssertions}
          echo "==> module-enforcement regression check"
          echo "  mkEnableOption — explicit value: OK"
          echo "  mkEnableOption — defaults to false: OK"
          echo "  mkPackageOption — default from pkgs: OK"
          echo "  types.pathInStore — accepts store paths: OK"
          echo "  types.pathInStore — rejects host paths: OK"
          echo "  types.pathInStore — rejects non-paths: OK"
          echo "  types.addCheck — validates merged scalar/submodule/list values: OK"
          echo "  types.submodule — hides engine metadata and preserves merge semantics: OK"
          echo "  extensible surface exposed, marker inert: OK"
          echo "  operator tier-75 beats package, mkForce beats operator: OK"
          echo "  no operatorModules means no priority lift: OK"
          echo "  package provenance cannot forge operator priority: OK"
          echo "  types.uniqEnum agree/conflict: OK"
          mkdir -p "$out"
          echo PASS > "$out/result"
        '';
      }
    ];
    meta.description = "Regression guard for Phase 1-3 lib additions";
  }
