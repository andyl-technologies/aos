##! Pure, IFD-free release evaluation gate across all four supported platforms.
##!
##! Evaluates `releaseQualification`, `releasePackageInventory`,
##! `releasePackageDerivations` for all four release platforms,
##! `releaseTooling`, `systems.aos-experimental.config.aos.release`,
##! `systems.aos-experimental-staging.config.aos.release`,
##! `unsignedImageAssembly` recipe templates, and cross `aarch64-linux`
##! `aos-sandbox-base.targetSystem` without realizing any package or image
##! derivation (`builtins.toFile` fails if any string context remains).
{
  pkgs,
  lib,
  system,
  discoverSystems,
  releaseQualification,
  releaseTooling,
  hostedAarch64 ? null,
  ordinaryBuildPackages ? null,
}: let
  releasePlatforms = [
    "x86_64-linux"
    "aarch64-linux"
    "x86_64-darwin"
    "aarch64-darwin"
  ];

  # Reuse the ordinary (cache-free) native package set for x86_64-linux policy
  # and cross `buildPackages` so release-eval avoids redundant native package
  # graph evaluations without leaking shared-cache wrappers into cross builds.
  nativePackages =
    if ordinaryBuildPackages != null
    then ordinaryBuildPackages
    else pkgs;
  nativePlatformSupport = import ../../pkgs/_target-policy.nix {
    inherit lib releasePlatforms;
    packages = nativePackages;
  };
  nativeReleasePackageInventory =
    nativePlatformSupport.releaseInventory nativePackages.allPackageNames;
  nativeReleasePackageDerivations = nativePlatformSupport.releaseDerivations {
    system = nativePackages.stdenv.hostPlatform.system;
    packages = nativePackages;
    names = nativePackages.allPackageNames;
  };

  aarch64 =
    if hostedAarch64 != null && hostedAarch64.pkgs.platformSupport.platforms == releasePlatforms
    then hostedAarch64
    else
      import ../.. {
        inherit system releasePlatforms;
        crossSystem = "aarch64-linux";
        sharedBuildPackages = ordinaryBuildPackages;
        sharedReleaseQualification = releaseQualification;
      };
  x86_64Darwin = import ../.. {
    inherit system releasePlatforms;
    crossSystem = "x86_64-darwin";
    sharedBuildPackages = ordinaryBuildPackages;
  };
  aarch64Darwin = import ../.. {
    inherit system releasePlatforms;
    crossSystem = "aarch64-darwin";
    sharedBuildPackages = ordinaryBuildPackages;
    sharedFirmwarePackages = aarch64.pkgs;
  };

  discardJson = name: value:
    builtins.toFile name (
      builtins.unsafeDiscardStringContext (builtins.toJSON value)
    );

  sandboxBaseTargetSystem = aarch64.pkgs.aos-sandbox-base.targetSystem;
  releaseToolingDrv = builtins.unsafeDiscardStringContext releaseTooling.drvPath;
  experimentalAssemblyX86 = discoverSystems.aos-experimental.build.unsignedImageAssembly;
  experimentalAssemblyAarch64 = aarch64.systems.aos-experimental.build.unsignedImageAssembly;

  qualificationFile = discardJson "aos-release-qualification.json" releaseQualification;
  packageInventoryFile = discardJson "aos-release-package-inventory.json" nativeReleasePackageInventory;
  derivationFiles = {
    "x86_64-linux" = discardJson "aos-release-derivations-x86_64-linux.json" nativeReleasePackageDerivations;
    "aarch64-linux" = discardJson "aos-release-derivations-aarch64-linux.json" aarch64.releasePackageDerivations;
    "x86_64-darwin" = discardJson "aos-release-derivations-x86_64-darwin.json" x86_64Darwin.releasePackageDerivations;
    "aarch64-darwin" = discardJson "aos-release-derivations-aarch64-darwin.json" aarch64Darwin.releasePackageDerivations;
  };
  experimentalProfileX86File = discardJson "aos-experimental-release-x86_64-linux.json" discoverSystems.aos-experimental.config.aos.release;
  experimentalProfileAarch64File = discardJson "aos-experimental-release-aarch64-linux.json" aarch64.systems.aos-experimental.config.aos.release;
  experimentalStagingProfileX86File = discardJson "aos-experimental-staging-release-x86_64-linux.json" discoverSystems.aos-experimental-staging.config.aos.release;
  recipeTemplateX86File = discardJson "aos-experimental-assembly-recipe-template-x86_64-linux.json" experimentalAssemblyX86.passthru.assemblyRecipeTemplate;
  recipeTemplateAarch64File = discardJson "aos-experimental-assembly-recipe-template-aarch64-linux.json" experimentalAssemblyAarch64.passthru.assemblyRecipeTemplate;

  summaryFile = discardJson "aos-release-eval-summary.json" {
    inherit releasePlatforms releaseToolingDrv sandboxBaseTargetSystem;
    packageInventoryCount = builtins.length nativeReleasePackageInventory.packages;
    qualificationPackageRuleCount = builtins.length releaseQualification.package_rules;
    derivationCounts = {
      "x86_64-linux" = builtins.length nativeReleasePackageDerivations.packages;
      "aarch64-linux" = builtins.length aarch64.releasePackageDerivations.packages;
      "x86_64-darwin" = builtins.length x86_64Darwin.releasePackageDerivations.packages;
      "aarch64-darwin" = builtins.length aarch64Darwin.releasePackageDerivations.packages;
    };
    unsignedImageAssemblies = {
      "x86_64-linux" = builtins.unsafeDiscardStringContext experimentalAssemblyX86.drvPath;
      "aarch64-linux" = builtins.unsafeDiscardStringContext experimentalAssemblyAarch64.drvPath;
    };
  };
in
  assert sandboxBaseTargetSystem == "aarch64-linux";
  assert lib.hasPrefix "/nix/store/" releaseToolingDrv;
  assert nativeReleasePackageInventory.platforms == releasePlatforms;
  assert nativeReleasePackageDerivations.platform == "x86_64-linux";
  assert aarch64.releasePackageDerivations.platform == "aarch64-linux";
  assert x86_64Darwin.releasePackageDerivations.platform == "x86_64-darwin";
  assert aarch64Darwin.releasePackageDerivations.platform == "aarch64-darwin";
  assert experimentalAssemblyX86 != null;
  assert experimentalAssemblyAarch64 != null;
    pkgs.mkDerivation {
      pname = "aos-release-eval-check";
      version = "0";
      src = null;
      preferLocalBuild = true;
      allowSubstitutes = false;

      phases = [
        {
          name = "check";
          script = ''
            mkdir -p "$out"
            cp ${qualificationFile} "$out/release-qualification.json"
            cp ${packageInventoryFile} "$out/release-package-inventory.json"
            cp ${derivationFiles."x86_64-linux"} "$out/release-package-derivations-x86_64-linux.json"
            cp ${derivationFiles."aarch64-linux"} "$out/release-package-derivations-aarch64-linux.json"
            cp ${derivationFiles."x86_64-darwin"} "$out/release-package-derivations-x86_64-darwin.json"
            cp ${derivationFiles."aarch64-darwin"} "$out/release-package-derivations-aarch64-darwin.json"
            cp ${experimentalProfileX86File} "$out/aos-experimental-release-x86_64-linux.json"
            cp ${experimentalProfileAarch64File} "$out/aos-experimental-release-aarch64-linux.json"
            cp ${experimentalStagingProfileX86File} "$out/aos-experimental-staging-release-x86_64-linux.json"
            cp ${recipeTemplateX86File} "$out/assembly-recipe-template-x86_64-linux.json"
            cp ${recipeTemplateAarch64File} "$out/assembly-recipe-template-aarch64-linux.json"
            cp ${summaryFile} "$out/summary.json"
            printf 'PASS\n' > "$out/result"
          '';
        }
      ];
    }
