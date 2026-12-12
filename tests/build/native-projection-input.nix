##! Keeps projection source identity while excluding unselected payload outputs.
{
  lib,
  pkgs,
}: let
  schema = pkgs.mkDerivation {
    pname = "native-projection-schema";
    version = "1";
    src = null;
    module = ../../pkgs/tools/_aos-metadata-provider/facts;
    phases = [
      {
        name = "install";
        script = ''mkdir -p "$out"'';
      }
    ];
  };
  dependency = pkgs.mkDerivation {
    pname = "native-projection-available-dependency";
    version = "1";
    src = null;
    phases = [
      {
        name = "install";
        script = ''mkdir -p "$out"'';
      }
    ];
  };
  package = pkgs.mkDerivation {
    pname = "native-projection-payload";
    version = "1";
    src = null;
    module = ../effects/package-interface;
    moduleDeps = [schema];
    runtimeDeps = [dependency pkgs.binutils];
    outputs = ["out" "unused"];
    phases = [
      {
        name = "install";
        script = ''mkdir -p "$out" "$unused"'';
      }
    ];
  };
  custodySource = builtins.toFile "native-projection-custody.nix" ''
    throw "Retained source custody must not execute configuration."
  '';
  descriptor = retainPayloads:
    lib.build.evaluationInput {
      inherit lib pkgs retainPayloads;
      packages = [package];
      supplementalInputs = [custodySource];
      scope = ["projection-check"];
      system = pkgs.stdenv.hostPlatform.system;
    };
  full = descriptor true;
  projection = descriptor false;
  inventory = root: (lib.build.closureInfo {inherit pkgs;}) {rootPaths = [root];};
  fullInventory = inventory full;
  projectionInventory = inventory projection;
  capsule = import ../../pkgs/boot/_aos-host-evaluation-input/build.nix {
    inherit pkgs;
    evaluationInput = projection;
  };
  capsuleInventory = inventory capsule;
  bundle = selected: consumeAvailable: let
    evaluated = lib.evalPackageModules {
      packages = [selected];
      scope = ["projection-bundle"];
      modules = lib.optional consumeAvailable {
        aos.abilities.echo.operations.run = {
          handler.program = selected;
          effects.retained.input.message = "${package.unused}/marker:${dependency}/marker:${pkgs.binutils}/marker";
        };
      };
    };
  in
    import ../../pkgs/containers/_aos-oci-backend/deployment-bundle.nix {
      inherit lib pkgs;
      packages = [selected];
      inherit (evaluated.deployment) graph scope;
      system = pkgs.stdenv.hostPlatform.system;
    };
  sourceOnlyDescriptor = lib.build.evaluationInput {
    inherit lib pkgs;
    packages = [package];
    packageArtifacts = [];
    supplementalInputs = [custodySource];
    scope = ["source-only"];
    system = pkgs.stdenv.hostPlatform.system;
  };
  sourceOnlyBundle = consumeOwner: let
    evaluated = lib.evalPackageModules {
      packages = [package];
      packageArtifacts = [];
      scope = ["source-only"];
      modules = lib.optional consumeOwner {
        aos.abilities.echo.operations.run = {
          handler.program = package;
          effects.retained.input.message = "Retain the admitted owner's program.";
        };
      };
    };
  in
    import ../../pkgs/containers/_aos-oci-backend/deployment-bundle.nix {
      inherit lib pkgs;
      packages = [package];
      packageArtifacts = [];
      withProfileRecords = true;
      evaluationInput = sourceOnlyDescriptor;
      inherit (evaluated.deployment) graph scope;
      system = pkgs.stdenv.hostPlatform.system;
    };
  sourceOnly = sourceOnlyBundle false;
  sourceOnlyConsumed = sourceOnlyBundle true;
  sourceOnlyDescriptorInventory = inventory sourceOnlyDescriptor;
  sourceOnlyInventory = inventory sourceOnly;
  sourceOnlyConsumedInventory = inventory sourceOnlyConsumed;
  primaryBundle = bundle package false;
  alternateBundle = bundle package.unused false;
  consumedBundle = bundle package true;
  primaryBundleInventory = inventory primaryBundle;
  alternateBundleInventory = inventory alternateBundle;
  consumedBundleInventory = inventory consumedBundle;
  artifactText = lib.build.writeArtifact {
    inherit (pkgs.buildPackages or pkgs) bash coreutils;
    system = pkgs.stdenv.buildPlatform.system;
  };
  # Real toolchain siblings reproduce the scanner leak from a compiler-backed
  # text builder. Catalog locators remain inert; selected paths retain custody.
  companion = retainStatic:
    artifactText {
      name = "native-projection-toolchain-catalog-${
        if retainStatic
        then "selected"
        else "metadata"
      }";
      destination = "/catalog.json";
      text = builtins.toJSON {
        available = builtins.unsafeDiscardStringContext (toString pkgs.glibc.dev);
        selected =
          if retainStatic
          then toString pkgs.glibc.static
          else builtins.unsafeDiscardStringContext (toString pkgs.glibc.static);
        source = toString custodySource;
      };
    };
  metadataCompanion = companion false;
  selectedCompanion = companion true;
  metadataCompanionInventory = inventory metadataCompanion;
  selectedCompanionInventory = inventory selectedCompanion;
  glibcToolsEnvelopeInventory = inventory pkgs.glibc-tools.deploymentArtifact;
  ociDeployment = pkgs.ociTools.mkDeploymentArtifact {
    inherit pkgs;
    pname = "native-projection-oci-glibc";
    packages = [pkgs.glibc];
    scope = ["container" "native-projection-oci"];
    platform = {
      os = "linux";
      architecture = pkgs.stdenv.hostPlatform.go.arch;
    };
  };
  ociDeploymentInventory = inventory ociDeployment.artifact;
  glibcCatalog = lib.packageArtifacts.metadata (lib.packageArtifacts.canonicalReference pkgs.glibc);
  qualificationTool = pkgs.mkDerivation {
    pname = "native-projection-qualification-tool";
    version = "1";
    src = null;
    phases = [
      {
        name = "install";
        script = ''mkdir -p "$out"; echo probe > "$out/probe"'';
      }
    ];
  };
  qualificationSelector = name: output:
    lib.qualification.template [
      (lib.qualification.artifactRoot {
        artifact = {
          _type = "aos-package-output-selector";
          package = name;
          inherit output;
        };
      })
    ];
  qualificationOperation = rejectsInput:
    lib.qualification.operation {
      input = "The selected runtime output, qualification tool, and debug output.";
      operation = "Select exact release qualification artifacts.";
      expected = "Release qualification retains its artifacts independently of image admission.";
      files = {};
      artifacts = [];
      steps = [
        (lib.qualification.step {
          argv = [
            (qualificationSelector "native-projection-qualified-payload" "out")
            (qualificationSelector "native-projection-qualified-payload" "vmlinux")
            (qualificationSelector "native-projection-qualification-tool" "out")
          ];
          exit_code =
            if rejectsInput
            then 2
            else 0;
          observes_rejection = rejectsInput;
        })
      ];
    };
  qualifiedPackage = pkgs.mkDerivation {
    pname = "native-projection-qualified-payload";
    version = "1";
    src = null;
    module = ../effects/package-interface;
    buildDeps = [qualificationTool];
    runtimeDeps = [dependency];
    outputs = ["out" "vmlinux"];
    smokeTest = lib.qualification.packageProbe {
      primary = qualificationOperation false;
      badInput = qualificationOperation true;
    };
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out" "$vmlinux"
          printf '%s\n' ${dependency} > "$out/runtime-reference"
          echo debug > "$vmlinux/debug"
        '';
      }
    ];
  };
  qualifiedEvaluation = lib.evalPackageModules {
    packages = [qualifiedPackage];
    scope = ["projection-qualified-image"];
  };
  qualifiedImage = import ../../pkgs/containers/_aos-oci-backend/deployment-bundle.nix {
    inherit lib pkgs;
    packages = [qualifiedPackage];
    withProfileRecords = true;
    inherit (qualifiedEvaluation.deployment) graph scope;
    system = pkgs.stdenv.hostPlatform.system;
  };
  qualifiedImageInventory = inventory qualifiedImage;
  releaseQualificationInventory = inventory qualifiedPackage.qualificationArtifact;
in
  pkgs.mkDerivation {
    pname = "native-projection-input-check";
    version = "0";
    src = null;
    buildDeps = [
      pkgs.jq
      fullInventory
      projectionInventory
      capsuleInventory
      primaryBundleInventory
      alternateBundleInventory
      consumedBundleInventory
      metadataCompanionInventory
      selectedCompanionInventory
      glibcToolsEnvelopeInventory
      sourceOnlyDescriptorInventory
      sourceOnlyInventory
      sourceOnlyConsumedInventory
      ociDeploymentInventory
      qualifiedImageInventory
      releaseQualificationInventory
    ];
    phases = [
      {
        name = "check";
        script =
          ''
            JQ_BIN="${pkgs.jq}/bin/jq"
            FULL="${full}"
            PROJECTION="${projection}"
            PACKAGE_OUT=${lib.escapeShellArg (toString package)}
            PACKAGE_UNUSED=${lib.escapeShellArg (toString package.unused)}
            PACKAGE_MODULE=${lib.escapeShellArg (toString package.module)}
            PACKAGE_ENVELOPE=${lib.escapeShellArg (toString package.deploymentArtifact)}
            SCHEMA_OUT=${lib.escapeShellArg (toString schema)}
            SCHEMA_MODULE=${lib.escapeShellArg (toString schema.module)}
            SCHEMA_ENVELOPE=${lib.escapeShellArg (toString schema.deploymentArtifact)}
            CUSTODY_SOURCE=${lib.escapeShellArg (toString custodySource)}
            DEPENDENCY_OUT=${lib.escapeShellArg (toString dependency)}
            BINUTILS_OUT=${lib.escapeShellArg (toString pkgs.binutils)}
            FULL_INVENTORY="${fullInventory}"
            PROJECTION_INVENTORY="${projectionInventory}"
            CAPSULE="${capsule}"
            CAPSULE_INVENTORY="${capsuleInventory}"
            SOURCE_ONLY_DESCRIPTOR="${sourceOnlyDescriptor}"
            SOURCE_ONLY="${sourceOnly}"
            SOURCE_ONLY_CONSUMED="${sourceOnlyConsumed}"
            SOURCE_ONLY_DESCRIPTOR_INVENTORY="${sourceOnlyDescriptorInventory}"
            SOURCE_ONLY_INVENTORY="${sourceOnlyInventory}"
            SOURCE_ONLY_CONSUMED_INVENTORY="${sourceOnlyConsumedInventory}"
            PRIMARY_BUNDLE="${primaryBundle}"
            PRIMARY_BUNDLE_INVENTORY="${primaryBundleInventory}"
            ALTERNATE_BUNDLE_INVENTORY="${alternateBundleInventory}"
            CONSUMED_BUNDLE_INVENTORY="${consumedBundleInventory}"
            GLIBC_OUT=${lib.escapeShellArg (toString pkgs.glibc)}
            GLIBC_DEV=${lib.escapeShellArg (toString pkgs.glibc.dev)}
            GLIBC_STATIC=${lib.escapeShellArg (toString pkgs.glibc.static)}
            METADATA_COMPANION="${metadataCompanion}"
            METADATA_COMPANION_INVENTORY="${metadataCompanionInventory}"
            SELECTED_COMPANION_INVENTORY="${selectedCompanionInventory}"
            GLIBC_TOOLS_ENVELOPE_INVENTORY="${glibcToolsEnvelopeInventory}"
            OCI_DEPLOYMENT_ARTIFACT="${ociDeployment.artifact}"
            OCI_DEPLOYMENT_INVENTORY="${ociDeploymentInventory}"
            GLIBC_CATALOG_JSON=${lib.escapeShellArg (builtins.toJSON glibcCatalog)}
            QUALIFIED_PACKAGE_OUT=${lib.escapeShellArg (toString qualifiedPackage)}
            QUALIFIED_PACKAGE_ENVELOPE=${lib.escapeShellArg (toString qualifiedPackage.deploymentArtifact)}
            QUALIFIED_PACKAGE_QUALIFICATION=${lib.escapeShellArg (toString qualifiedPackage.qualificationArtifact)}
            QUALIFIED_PACKAGE_VMLINUX=${lib.escapeShellArg (toString qualifiedPackage.vmlinux)}
            QUALIFICATION_TOOL_OUT=${lib.escapeShellArg (toString qualificationTool)}
            QUALIFIED_IMAGE="${qualifiedImage}"
            QUALIFIED_IMAGE_INVENTORY="${qualifiedImageInventory}"
            RELEASE_QUALIFICATION_INVENTORY="${releaseQualificationInventory}"
          ''
          + builtins.readFile ./_native-projection-input.bash;
      }
    ];
  }
