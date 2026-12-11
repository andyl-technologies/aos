# lib/testing/default.nix — AOS test infrastructure library
#
# Provides test harness builders for VM and fleet tests, higher-level
# integration check wrappers, plus the composable check module system
# for reusable test assertions.
#
# mkVMTest supports two modes:
#   - System mode (system param): selected platform + agent, for module checks
#   - Headless mode (rootfsDeps param): test script IS init, for package checks
#
# Usage:
#   let testing = import ./lib/testing { inherit pkgs lib; };
#   in testing.mkVMTest { name = "boot"; system = ...; checks = [...]; }
#   in testing.mkVMTest { name = "zlib-link"; rootfsDeps = [...]; testScript = "..."; }
{
  pkgs,
  lib,
}: let
  vm = import ./vm.nix {inherit pkgs lib;};
  fleet = import ./fleet.nix {inherit pkgs lib;};
  darling = import ./darling.nix {inherit pkgs lib;};
  firecracker = import ./firecracker.nix {inherit pkgs lib;};
  integration = import ./integration.nix {
    inherit pkgs lib;
    inherit (vm) mkVMTest;
  };
  checks = import ./checks.nix;
  helpers = import ./helpers.nix;
in {
  inherit (helpers) verifyAll rejects;
  mkPassCheck = helpers.mkPassCheck pkgs;
  mkQualificationAbilityScenario = import ./qualification-ability.nix {inherit pkgs lib;};
  mkImageMatrix = import ./image-matrix.nix {inherit pkgs lib;};
  mkQualificationContainerScenario = import ./qualification-container.nix {inherit pkgs lib;};
  mkQualificationImageScenario = import ./qualification-image.nix {inherit pkgs lib;};
  mkQualificationPackageProbe = import ./qualification-package-probe.nix {inherit pkgs lib;};
  mkQualificationPackageScenario = import ./qualification-package.nix {inherit pkgs lib;};
  mkQualificationExecutor = import ./qualification.nix {inherit pkgs;};
  mkQualificationReportScenario = import ./qualification-report.nix {inherit pkgs;};
  inherit (vm) mkVMTest mkTestDisk;
  inherit (fleet) mkFleetTest uriEncode dataUrl;
  inherit (darling) mkDarlingFleetSpec mkDarlingFleetSuite;
  inherit (firecracker) mkFirecrackerRootfs mkFirecrackerTestInput;
  inherit
    (integration)
    mkLinkCheck
    mkToolCheck
    mkCompileCheck
    mkCxxCompileCheck
    mkSONAMECheck
    mkRPATHCheck
    mkSymbolCheck
    mkVersionCheck
    mkDynLinkerCheck
    ;
  inherit (checks) composeChecks;
}
