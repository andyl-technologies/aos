##! tests/containers/oci-builders.nix -- focused hermetic OCI builder checks.
##!
##! The container.oci-builders check builds a real reference-graph delta,
##! two equivalent layers under different derivation names, typed metadata, two
##! platform manifests, and a multi-platform layout.
{
  pkgs,
  lib,
}: let
  oci = pkgs.ociTools;
  originResolution = import ./package-origin-resolution.nix {inherit pkgs lib;};
  nativeBackend =
    (lib.evalPackageModules {
      packages = [pkgs.aos-oci-backend];
      scope = ["profile" "system"];
    })
    .config
    .aos
    .artifacts
    .backend;
  malformedBackend = builtins.tryEval (builtins.deepSeq
    ((lib.evalModules {
        inherit lib;
        modules = [
          ../../pkgs/containers/_aos-oci-backend/backend-option.nix
          {
            config.aos.artifacts.backend = {
              _type = "aos-package-artifact-backend";
              name = "partial";
              package = "/nix/store/00000000000000000000000000000000-partial";
              buildDeploymentArtifact = _: {};
            };
          }
        ];
      })
      .config
      .aos
      .artifacts
      .backend)
    true);

  nativeHandler = pkgs.mkDerivation {
    pname = "oci-native-fixture";
    version = "1";
    src = null;
    module = ./_native-fixture;
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/bin"
          printf '%s\n' 'fixture handler' > "$out/bin/fixture-handler"
          chmod 0555 "$out/bin/fixture-handler"
        '';
      }
    ];
    meta = {
      mainProgram = "fixture-handler";
      license = "Apache-2.0";
    };
  };
  namedOutputFixture = pkgs.mkDerivation {
    pname = "oci-profile-output-fixture";
    version = "1";
    outputs = ["out" "dev"];
    src = null;
    smokeTest = lib.qualification.commandProbe {
      primary = {
        input = "The selected payload and development header.";
        operation = "Read both exact retained output files.";
        expected = "Both files contain their declared fixture bytes.";
        files = {};
        artifacts = [];
        steps = [
          {
            argv = ["@python@" "-c" "from pathlib import Path; assert Path('@out@/share/payload').read_text() == 'payload\\n'; assert Path('@output:dev@/include/header').read_text() == 'header\\n'"];
            exit_code = 0;
            stdout.exact = "";
            stderr.exact = "";
          }
        ];
      };
      badInput = {
        input = "A missing payload file.";
        operation = "Attempt to read an undeclared fixture member.";
        expected = "Opening the missing member fails.";
        files = {};
        artifacts = [];
        steps = [
          {
            argv = ["@python@" "-c" "from pathlib import Path; Path('@out@/share/missing').read_bytes()"];
            exit_code = 1;
            observes_rejection = true;
          }
        ];
      };
    };
    phases = [
      {
        name = "install";
        script = ''
          mkdir -p "$out/share" "$dev/include"
          printf '%s\n' payload > "$out/share/payload"
          printf '%s\n' header > "$dev/include/header"
        '';
      }
    ];
    meta.license = "Apache-2.0";
  };
  base = pkgs.runCommand "oci-builder-fixture-base" {} ''
    mkdir -p "$out/bin" "$out/share/nested"
    printf '%s\n' 'base payload' > "$out/bin/base-tool"
    chmod 0555 "$out/bin/base-tool"
    printf '%s\n' 'not executable' > "$out/share/non-executable"
    chmod 0444 "$out/share/non-executable"
    ln -s share "$out/share-link"
  '';
  application = pkgs.runCommand "oci-builder-fixture-application" {BASE = base;} ''
    mkdir -p "$out/bin" "$out/share"
    printf '%s\n' 'application payload' > "$out/bin/application"
    chmod 0555 "$out/bin/application"
    printf '%s' "$BASE" > "$out/share/base-reference"
  '';
  changedApplication = pkgs.runCommand "oci-builder-fixture-application-changed" {BASE = base;} ''
    mkdir -p "$out/bin" "$out/share"
    printf '%s\n' 'changed application payload' > "$out/bin/application"
    chmod 0555 "$out/bin/application"
    printf '%s' "$BASE" > "$out/share/base-reference"
  '';
  generatedRegistration = pkgs.runCommand "oci-builder-generated-registration" {} ''
    rmdir "$out"
    printf '%s\n' 'generated registration bytes' > "$out"
  '';

  baseLayerA = oci.mkClosureLayer {
    roots = [base];
    pname = "oci-fixture-base-layer-a";
    layerName = "fixture-base";
  };
  baseLayerB = oci.mkClosureLayer {
    roots = [base];
    pname = "oci-fixture-base-layer-b";
    layerName = "fixture-base";
  };
  applicationDelta = oci.mkClosureLayer {
    roots = [application];
    subtractRoots = [base];
    pname = "oci-fixture-application-delta";
    layerName = "fixture-application";
  };
  changedApplicationDelta = oci.mkClosureLayer {
    roots = [changedApplication];
    subtractRoots = [base];
    pname = "oci-fixture-application-changed-delta";
    layerName = "fixture-application";
  };
  abilityLayer = oci.mkClosureLayer {
    roots = [nativeHandler];
    pname = "oci-fixture-ability-layer";
    layerName = "fixture-ability";
  };
  metadata = oci.mkRootMetadataLayer {
    pname = "oci-fixture-metadata";
    layerName = "fixture-metadata";
    directories = [
      {
        path = "/tmp";
        mode = "1777";
      }
      {
        path = "/work";
        mode = "0755";
      }
    ];
    files = [
      {
        path = "/etc/os-release";
        mode = "0644";
        text = "ID=aos\nNAME=AOS\n";
      }
      {
        path = "/usr/libexec/aos-container-init";
        mode = "0555";
        text = "fixture init\n";
      }
      {
        path = "/usr/lib/aos/nix-registration";
        mode = "0444";
        source = generatedRegistration;
      }
    ];
    symlinks = [
      {
        path = "/bin/base-tool";
        target = "${base}/bin/base-tool";
        requireExecutable = true;
      }
      {
        path = "/usr/lib/base-runtime";
        target = builtins.toString base;
        targetType = "directory";
      }
    ];
    storeLayers = [baseLayerA applicationDelta abilityLayer];
  };
  runtimeAudit = lib.build.runtimeClosureAudit {
    inherit pkgs;
    name = "oci-builder-fixture";
    roots = [application nativeHandler];
    maxClosureMiB = 32;
    maxDevelopmentPayloadMiB = 1;
    allowTestArtifacts = true;
  };
  changedRuntimeAudit = lib.build.runtimeClosureAudit {
    inherit pkgs;
    name = "oci-builder-changed-fixture";
    roots = [changedApplication nativeHandler];
    maxClosureMiB = 32;
    maxDevelopmentPayloadMiB = 1;
    allowTestArtifacts = true;
  };
  profileScope = ["profile" "system"];
  profilePackages = [application nativeHandler namedOutputFixture.dev];
  profileDescriptor = lib.build.evaluationInput {
    inherit lib pkgs;
    packages = profilePackages;
    scope = profileScope;
    system = lib.platform.system;
  };
  profileEvaluation = lib.evalPackageModules {
    scope = profileScope;
    packages = profilePackages;
    evaluationInput = profileDescriptor;
    evaluationInputs = [lib.packageModuleLibrary profileDescriptor];
  };
  profileBundle = import ../../pkgs/containers/_aos-oci-backend/deployment-bundle.nix {
    inherit lib pkgs;
    packages = profilePackages;
    scope = profileScope;
    inherit (profileEvaluation.deployment) graph system inputs;
    evaluationInput = profileDescriptor;
    withProfileRecords = true;
  };
  artifactFor = architecture: applicationRoot:
    oci.mkDeploymentArtifact {
      inherit pkgs;
      pname = "oci-fixture-${architecture}-deployment";
      platform = {
        inherit architecture;
        os = "linux";
      };
      scope = ["container" "oci-fixture"];
      packages = [applicationRoot nativeHandler];
    };
  amd64Deployment = artifactFor "amd64" application;
  arm64Deployment = artifactFor "arm64" application;
  changedDeployment = artifactFor "amd64" changedApplication;
  aggregateDeployment = oci.mkDeploymentArtifact {
    pname = "oci-fixture-aggregate-deployment";
    contracts = [arm64Deployment amd64Deployment];
  };
  mkPlatformImage = architecture: pname: applicationLayer: audit: deploymentArtifact:
    oci.mkImageLayout {
      inherit pname deploymentArtifact;
      layers = [baseLayerA applicationLayer abilityLayer metadata];
      runtimeAudit = audit;
      referenceName = "aos-fixture:latest";
      config = {
        entrypoint = ["/bin/base-tool"];
        cmd = ["--version"];
        env = {
          HOME = "/root";
          PATH = "/bin:/usr/bin";
        };
        user = "0:0";
        workingDir = "/work";
        exposedPorts = ["8080/tcp"];
      };
    };
  amd64Image = mkPlatformImage "amd64" "oci-fixture-amd64-image" applicationDelta runtimeAudit amd64Deployment;
  equivalentAmd64Image = mkPlatformImage "amd64" "oci-fixture-equivalent-image" applicationDelta runtimeAudit amd64Deployment;
  changedAmd64Image = mkPlatformImage "amd64" "oci-fixture-changed-image" changedApplicationDelta changedRuntimeAudit changedDeployment;
  arm64Image = mkPlatformImage "arm64" "oci-fixture-arm64-image" applicationDelta runtimeAudit arm64Deployment;
  multiPlatform = oci.mkMultiPlatformIndex {
    images = [arm64Image amd64Image];
    deploymentArtifact = aggregateDeployment;
    referenceName = "aos-fixture:latest";
    pname = "oci-fixture-multi-platform";
  };
  singlePlatform = oci.mkMultiPlatformIndex {
    images = [amd64Image];
    deploymentArtifact = amd64Deployment;
    referenceName = "aos-fixture:latest";
    pname = "oci-fixture-single-platform";
  };
  dockerArchive = oci.mkDockerArchive {
    image = amd64Image;
    references = ["aos-fixture:latest"];
    pname = "oci-fixture-docker-archive";
  };
  tryBuilder = value: builtins.tryEval (builtins.deepSeq value true);
  aggregateContractMismatch = tryBuilder (oci.mkMultiPlatformIndex {
    images = [arm64Image amd64Image];
    deploymentArtifact = amd64Deployment;
  });
  validStickyMode = builtins.tryEval (oci.mkRootMetadataLayer {
    pname = "oci-valid-sticky-mode-eval";
    directories = [
      {
        path = "/tmp";
        mode = "1777";
      }
    ];
  });
  invalidMode = builtins.tryEval (oci.mkRootMetadataLayer {
    pname = "oci-invalid-mode-eval";
    directories = [
      {
        path = "/tmp";
        mode = "8888";
      }
    ];
  });
  unsafePath = builtins.tryEval (oci.mkRootMetadataLayer {
    pname = "oci-unsafe-path-eval";
    files = [
      {
        path = "/etc/../escape";
        text = "bad";
      }
    ];
  });
  symlinkParent = builtins.tryEval (oci.mkRootMetadataLayer {
    pname = "oci-symlink-parent-eval";
    files = [
      {
        path = "/redirect/file";
        text = "bad";
      }
    ];
    symlinks = [
      {
        path = "/redirect";
        target = "/tmp";
      }
    ];
  });
  missingFilePayload = builtins.tryEval (oci.mkRootMetadataLayer {
    pname = "oci-missing-file-payload-eval";
    files = [{path = "/missing";}];
  });
  ambiguousFilePayload = builtins.tryEval (oci.mkRootMetadataLayer {
    pname = "oci-ambiguous-file-payload-eval";
    files = [
      {
        path = "/ambiguous";
        text = "inline";
        source = generatedRegistration;
      }
    ];
  });
  hostFileSource = builtins.tryEval (oci.mkRootMetadataLayer {
    pname = "oci-host-file-source-eval";
    files = [
      {
        path = "/host";
        source = "/etc/passwd";
      }
    ];
  });
  referenceVectors = builtins.fromJSON (
    builtins.readFile ../../crates/artifacts/aos-oci-types/tests/reference-vectors.json
  );
  accepts = validator: value: (builtins.tryEval (validator "test vector" value)).success;
  openPlatform = oci.common.validatePlatform {
    os = "otheros";
    architecture = "riscv64";
  };
  tryPlatform = platform:
    builtins.tryEval (builtins.deepSeq (oci.common.validatePlatform platform) true);
  missingPlatformOs = tryPlatform {
    architecture = "riscv64";
  };
  inventedPlatformField = tryPlatform {
    os = "otheros";
    architecture = "riscv64";
    vendor = "forged";
  };
  evalContracts = assert originResolution;
  assert nativeBackend.name == "oci";
  assert builtins.toString nativeBackend.artifact == builtins.toString pkgs.aos-oci-backend;
  assert !malformedBackend.success;
  assert validStickyMode.success;
  assert !invalidMode.success;
  assert !unsafePath.success;
  assert !symlinkParent.success;
  assert !missingFilePayload.success;
  assert !ambiguousFilePayload.success;
  assert !hostFileSource.success;
  assert !missingPlatformOs.success;
  assert !inventedPlatformField.success;
  assert !aggregateContractMismatch.success;
  assert lib.all (accepts oci.common.validateRepository) referenceVectors.repositories.valid;
  assert lib.all (value: !accepts oci.common.validateRepository value) referenceVectors.repositories.invalid;
  assert lib.all (accepts oci.common.validateTag) referenceVectors.tags.valid;
  assert lib.all (value: !accepts oci.common.validateTag value) referenceVectors.tags.invalid;
  assert lib.all (accepts oci.common.validateTaggedReference) referenceVectors.taggedReferences.valid;
  assert lib.all (value: !accepts oci.common.validateTaggedReference value) referenceVectors.taggedReferences.invalid; true;
in
  builtins.deepSeq evalContracts (pkgs.mkDerivation {
    pname = "aos-oci-builder-check";
    version = "1";
    src = null;
    outputChecks.out = {};
    buildDeps = [
      pkgs.coreutils
      pkgs.diffutils
      pkgs.findutils
      pkgs.gzip
      pkgs.grep
      pkgs.jq
      pkgs.tar
      pkgs.aos-deployment-check
      profileBundle
      baseLayerA
      baseLayerB
      applicationDelta
      changedApplicationDelta
      metadata
      runtimeAudit
      changedRuntimeAudit
      amd64Image
      equivalentAmd64Image
      changedAmd64Image
      arm64Image
      multiPlatform
      singlePlatform
      dockerArchive
    ];
    dontStrip = true;
    dontNukeRefs = true;
    phases = [
      {
        name = "check";
        script =
          ''
            set -eu
            export LC_ALL=C
            fail() { echo "FAIL: $1" >&2; exit 1; }
            ${builtins.readFile ../../pkgs/containers/_aos-oci-backend/oci/deployment-validation.sh}
            ${oci.common.realizedStorePolicyScript}
            AMD64_DEPLOYMENT_ARTIFACT="${amd64Deployment.artifact}"
            AOS_DEPLOYMENT_CHECK="${pkgs.aos-deployment-check}/bin/aos-deployment-check"
            JQ="${pkgs.jq}/bin/jq"
            PROFILE_BUNDLE="${profileBundle}"
            SELECTED_OUTPUT=${lib.escapeShellArg (builtins.toString namedOutputFixture.dev)}
            BASE_LAYER_A="${baseLayerA}"
            BASE_LAYER_B="${baseLayerB}"
            APPLICATION_DELTA="${applicationDelta}"
            BASE="${base}"
            APPLICATION="${application}"
            NATIVE_HANDLER="${nativeHandler}"
            AMD64_IMAGE="${amd64Image}"
            EQUIVALENT_AMD64_IMAGE="${equivalentAmd64Image}"
            CHANGED_AMD64_IMAGE="${changedAmd64Image}"
            ARM64_IMAGE="${arm64Image}"
            METADATA="${metadata}"
            SINGLE_PLATFORM="${singlePlatform}"
            MULTI_PLATFORM="${multiPlatform}"
            DOCKER_ARCHIVE="${dockerArchive}"
          ''
          + builtins.readFile ./_oci-builders.bash;
      }
    ];
    meta.description = "Deterministic OCI builders with native deployment preflight";
  })
