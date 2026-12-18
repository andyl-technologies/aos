##! Package-owned typed OCI container definition assembler.
##!
##! Converts one evaluated container definition into deterministic closure
##! layers, scratch metadata, a platform OCI layout/archive, a Docker-load
##! archive, and a single-platform index. Multi-target flake composition can
##! combine the independently built platform images without repacking layers.
{
  lib,
  pkgs,
  buildPkgs,
  oci,
  runtimeClosureAudit,
  operatorModules ? [],
  configuration ? [],
  runtimeConfiguration ? [],
  evaluationInput ? null,
  container,
  systemIdentity,
  definitionAttribute,
}: let
  buildPackages = pkgs.buildPackages;
  hostOsRelease = {inherit (systemIdentity) name version;};
  releaseIdentity =
    systemIdentity.release
    or {
      enabled = false;
      tier = "production";
      registry = "andyl/main";
      channel = "stable";
    };
  releaseOsMetadata = lib.optionalString releaseIdentity.enabled (
    lib.concatStringsSep "\n" [
      "AOS_RELEASE_TIER=${releaseIdentity.tier}"
      "AOS_REGISTRY=${releaseIdentity.registry}"
      "AOS_CHANNEL=${releaseIdentity.channel}"
      "AOS_REGISTRY_ROOT_EPOCH=${toString releaseIdentity.rootEpoch}"
    ]
    + "\n"
  );
  uniqueByPath =
    lib.uniqueBy (value:
      builtins.unsafeDiscardStringContext (builtins.toString value));
  # The runtime is an admitted baked root. Keep its location in this replay
  # module without forcing the executable build merely to evaluate the module,
  # retain it via `builtins.toFile` (avoiding IFD), and evaluate the matching
  # in-memory module directly so read-only evaluation never imports from store.
  startupExecutable = builtins.unsafeDiscardStringContext "${pkgs.aos-package-runtime}/bin/aos-package-runtime";
  shellExecutable = builtins.unsafeDiscardStringContext "${pkgs.bash}/bin/bash";
  shellInitConfiguration = builtins.toFile "aos-container-shell-init-configuration" ''
    {lib, ...}: {
      aos.initSystem.container = true;
      aos.initSystem.containerStartupExecutable = "${startupExecutable}";
      aos.abilities.initSystem.operations.install.effects.default.input = {
        executable = lib.mkDefault "${shellExecutable}";
        arguments = lib.mkDefault [];
      };
    }
  '';
  shellInitModule = {lib, ...}: {
    _file = shellInitConfiguration;
    aos.initSystem.container = true;
    aos.initSystem.containerStartupExecutable = startupExecutable;
    aos.abilities.initSystem.operations.install.effects.default.input = {
      executable = lib.mkDefault shellExecutable;
      arguments = lib.mkDefault [];
    };
  };
  imageConfiguration = configuration ++ lib.optional container.filesystem.shell shellInitConfiguration;
  evaluatedImageConfiguration = configuration ++ lib.optional container.filesystem.shell shellInitModule;

  deploymentLayer = {
    name = "native-deployment";
    roots = [deploymentArtifact.artifact];
    subtractRoots = container.packageRoots;
  };
  imageLayers = container.layers ++ [deploymentLayer];
  auditRoots = uniqueByPath (builtins.concatMap (layer: layer.roots) imageLayers);
  packageRootPaths = map builtins.toString container.packageRoots;
  # Audits and OCI assemblers execute on the coordinator. Target packages stay
  # as data dependencies through exportReferencesGraph and store-path inputs.
  runtimeAudit = runtimeClosureAudit {
    inherit lib;
    pkgs = buildPkgs;
    name = "container-${container.name}";
    roots = auditRoots;
    inherit (container.runtimePolicy) allowTestArtifacts testArtifactRoots;
    inherit (container.budgets) maxClosureMiB maxDevelopmentPayloadMiB;
  };
  bakedRootInventory = buildPkgs.writeTextFile {
    name = "aos-container-${container.name}-baked-roots";
    text =
      builtins.concatStringsSep "\n" (map builtins.toString (container.packageRoots ++ [deploymentArtifact.artifact]))
      + "\n";
    destination = "/baked-roots";
  };
  configuredDirectoryPaths = map (directory: directory.path) container.filesystem.directories;
  configuredFilePaths = map (file: file.path) container.filesystem.files;
  needsStoreInit = container.packageManagement.enable || container.packageManagement.bakedGcRoots;
  standardDirectories =
    builtins.filter
    (directory: !builtins.elem directory.path configuredDirectoryPaths)
    [
      {
        path = "/bin";
        mode = "0755";
      }
      {
        path = "/etc";
        mode = "0755";
      }
      {
        path = "/etc/nix";
        mode = "0755";
      }
      {
        path = "/etc/pki";
        mode = "0755";
      }
      {
        path = "/etc/pki/tls";
        mode = "0755";
      }
      {
        path = "/etc/pki/tls/certs";
        mode = "0755";
      }
      {
        path = "/etc/ssl";
        mode = "0755";
      }
      {
        path = "/etc/ssl/certs";
        mode = "0755";
      }
      {
        path = "/lib";
        mode = "0755";
      }
      {
        path = "/nix";
        mode = "0755";
      }
      {
        path = "/nix/store";
        mode = "0755";
      }
      {
        path = "/nix/var";
        mode = "0755";
      }
      {
        path = "/nix/var/nix";
        mode = "0755";
      }
      {
        path = "/nix/var/nix/gcroots";
        mode = "0755";
      }
      {
        path = "/nix/var/nix/gcroots/aos-profiles";
        mode = "0755";
      }
      {
        path = "/nix/var/nix/profiles";
        mode = "0755";
      }
      # Shared runtime sockets must remain reachable after services drop privileges.
      {
        path = "/run";
        mode = "0755";
      }
      {
        path = "/usr";
        mode = "0755";
      }
      {
        path = "/usr/bin";
        mode = "0755";
      }
      {
        path = "/usr/lib";
        mode = "0755";
      }
      {
        path = "/usr/sbin";
        mode = "0755";
      }
      {
        path = "/var";
        mode = "0755";
      }
      {
        path = "/var/cache";
        mode = "0755";
      }
      {
        path = "/var/lib";
        mode = "0755";
      }
    ];

  # Point all standard CA bundle aliases at an `/etc` copy rather than straight
  # into `/nix/store` so an operator bind mount on `/etc/ssl/certs/ca-certificates.crt`
  # overrides every alias without mutating the immutable `ca-certificates` store
  # object verified during native container startup.
  compatibilitySymlinks =
    [
      {
        path = "/etc/ssl/certs/ca-certificates.crt";
        target = "/etc/ssl/certs/aos-ca-certificates.crt";
      }
      {
        path = "/etc/ssl/certs/ca-bundle.crt";
        target = "/etc/ssl/certs/aos-ca-certificates.crt";
      }
      {
        path = "/etc/pki/tls/certs/ca-bundle.crt";
        target = "/etc/ssl/certs/aos-ca-certificates.crt";
      }
      {
        path = "/var/lib/profiles";
        target = "/nix/var/nix/gcroots/aos-profiles";
      }
    ]
    ++ lib.optionals container.filesystem.shell [
      {
        path = "/bin/sh";
        target = "${pkgs.bash}/bin/bash";
        requireExecutable = true;
      }
      {
        path = "/bin/bash";
        target = "${pkgs.bash}/bin/bash";
        requireExecutable = true;
      }
    ];

  initScript = import ./init-script.nix {
    inherit lib pkgs;
    defaultCommand = container.runtime.command;
    deploymentPath = "/usr/lib/aos-container/native-deployment";
  };
  initSource = buildPkgs.writeTextFile {
    name = "aos-container-${container.name}-init";
    text = initScript;
    destination = "/init";
    executable = true;
  };
  deploymentEval = import ../eval-deployment.nix {
    inherit lib pkgs operatorModules runtimeConfiguration evaluationInput;
    configuration = imageConfiguration;
    evaluatedConfiguration = evaluatedImageConfiguration;
    osRelease = hostOsRelease;
    packages = container.packageModules;
    packageArtifacts = lib.packageModules.payloads container.packageRoots;
    scope = ["profile" "/var/lib/profiles/per-user/root"];
    system = lib.platform.system;
    buildBundle = false;
  };
  preparedInput = deploymentEval.preparedInput;
  evaluatedDeployment = deploymentEval.evaluatedDeployment;
  deploymentArtifact = oci.mkDeploymentArtifact {
    pname = "aos-container-${container.name}-deployment";
    withProfileRecords = true;
    inherit pkgs;
    osRelease = hostOsRelease;
    evaluated = evaluatedDeployment;
    evaluationInput = preparedInput;
    inherit runtimeConfiguration;
    configuration = imageConfiguration;
    generatedConfiguration = lib.optional container.filesystem.shell shellInitConfiguration;
    packages = container.packageModules;
    packageArtifacts = lib.packageModules.payloads container.packageRoots;
    scope = ["profile" "/var/lib/profiles/per-user/root"];
    platform = {inherit (container.platform) os architecture;};
    runtimeRoots = auditRoots;
    knownPackageCatalog = payloadEvidence.catalog;
    backendConfigurationInputs = lib.optional container.filesystem.shell shellInitConfiguration;
  };
  osRelease = ''
    NAME="${systemIdentity.name}"
    ID=aos
    VERSION="${systemIdentity.version}"
    VERSION_ID=${systemIdentity.version}
    PRETTY_NAME="${systemIdentity.name} ${systemIdentity.version}"
    HOME_URL="https://aos.dev"
    BUG_REPORT_URL="https://aos.dev/issues"
    AOS_CONTAINER=1
    AOS_SYSTEM=${container.platform.aosSystem}
    AOS_STATE_VERSION=${systemIdentity.stateVersion}
    AOS_PACKAGE_MODULE_LIBRARY=${lib.packageModuleLibrary}
    ${releaseOsMetadata}
  '';
  releaseAnnotations =
    container.annotations
    // {
      "org.opencontainers.image.version" = systemIdentity.version;
      "dev.andyl.aos.release.name" = systemIdentity.name;
      "dev.andyl.aos.release.version" = systemIdentity.version;
      "dev.andyl.aos.state-version" = systemIdentity.stateVersion;
    };
  referenceName = "${container.publication.repository}:${container.publication.referenceTag}";
  evidencePackageName =
    if container.publication.packageName != null
    then container.publication.packageName
    else pkgs.aos.pname;
  evidencePackageVersion =
    if container.publication.packageVersion != null
    then container.publication.packageVersion
    else pkgs.aos.version;

  payloadEvidence = import ./package-source-map.nix {
    inherit lib pkgs;
    # Build-only fixtures are not public target roots and may be specific to
    # the coordinator architecture. Evidence qualification still rejects any
    # runtime path without one unique package and source identity.
    packageNames = pkgs.platformSupport.publicationEligibleNames container.platform.aosSystem pkgs.allPackageNames;
    overrides = container.publication.evidenceOverrides;
  };

  packageEvidence = {
    catalog = payloadEvidence.catalog ++ deploymentArtifact.evidence.catalog;
    sourcePaths = uniqueByPath (payloadEvidence.sourcePaths ++ deploymentArtifact.evidence.sourcePaths);
  };

  mkPlatformBuild = suffix: let
    suffixPart =
      if suffix == ""
      then ""
      else "-${suffix}";
    closureLayers =
      map
      (layer:
        oci.mkClosureLayer {
          pname = "aos-container-${container.name}-layer-${layer.name}${suffixPart}";
          layerName = layer.name;
          inherit (layer) roots subtractRoots;
        })
      imageLayers;
    referenceGraph = oci.mkReferenceGraph {
      pname = "aos-container-${container.name}-runtime-reference-graph${suffixPart}";
      rootPaths = auditRoots;
    };
    facadeLayer = import ./facade-layer.nix {
      inherit lib oci referenceGraph;
      pkgs = buildPkgs;
      packageRoots = container.packageRoots;
      explicit = container.filesystem.facade;
      expectedCollisions = container.filesystem.allowedFacadeCollisions;
      pname = "aos-container-${container.name}-baked-facade${suffixPart}";
    };
    standardFiles =
      [
        {
          path = "/etc/group";
          mode = "0644";
          text = "root:x:0:\n";
        }
      ]
      ++ lib.optional needsStoreInit {
        path = "/etc/nix/nix.conf";
        mode = "0644";
        text = ''
          build-users-group =
          experimental-features = nix-command
          sandbox = false
          substituters =
        '';
      }
      ++ [
        {
          path = "/etc/os-release";
          mode = "0644";
          text = osRelease;
        }
        {
          path = "/etc/passwd";
          mode = "0644";
          text = "root:x:0:0:root:/root:/usr/bin/sh\n";
        }
        {
          path = "/etc/shadow";
          mode = "0600";
          text = "root:!:1::::::\n";
        }
        {
          path = "/etc/ssl/certs/aos-ca-certificates.crt";
          mode = "0444";
          source = "${pkgs.ca-certificates}/etc/ssl/certs/ca-certificates.crt";
        }
        {
          path = "/usr/lib/aos/toplevel/os-release";
          mode = "0444";
          text = osRelease;
        }
        {
          path = "/usr/lib/aos-container/deployment.json";
          mode = "0444";
          source = "${deploymentArtifact.artifact}/deployment.json";
        }
      ]
      # Service images exec their workload directly and do not carry the Nix
      # initialization script or references to its unrelated runtime tools.
      ++ lib.optionals needsStoreInit [
        {
          path = "/usr/lib/aos/nix-registration";
          mode = "0444";
          source = "${referenceGraph}/registration";
        }
        {
          path = "/nix/var/nix/.aos-container-init.lock";
          mode = "0600";
          text = "";
        }
        {
          path = "/usr/lib/aos-container/baked-roots";
          mode = "0444";
          source = "${bakedRootInventory}/baked-roots";
        }
        {
          path = "/usr/lib/aos-container/store-paths";
          mode = "0444";
          source = "${referenceGraph}/store-paths";
        }
        {
          path = "/usr/bin/aos-container-init";
          mode = "0555";
          source = "${initSource}/init";
        }
      ];
    reservedFilePaths = map (file: file.path) standardFiles;
    filePathCollisions = builtins.filter (path: builtins.elem path reservedFilePaths) configuredFilePaths;
    metadataFiles =
      if filePathCollisions == []
      then standardFiles ++ container.filesystem.files
      else throw "container filesystem files collide with reserved metadata paths: ${lib.concatStringsSep ", " filePathCollisions}";
    metadataLayer = oci.mkRootMetadataLayer {
      pname = "aos-container-${container.name}-root-metadata${suffixPart}";
      layerName = "root-metadata";
      directories = standardDirectories ++ container.filesystem.directories;
      files = metadataFiles;
      symlinks =
        compatibilitySymlinks
        ++ lib.optional needsStoreInit {
          path = "/usr/lib/aos-container/setup";
          target = "/usr/bin/aos-container-init";
          requireExecutable = true;
        }
        ++ [
          {
            path = "/usr/lib/aos-container/native-deployment";
            target = builtins.toString deploymentArtifact.artifact;
            targetType = "directory";
          }
        ];
      storeLayers = closureLayers;
    };
    emittedLayers = closureLayers ++ [facadeLayer metadataLayer];
    validatedLayers =
      if builtins.length emittedLayers <= container.budgets.maxLayers
      then emittedLayers
      else throw "container '${container.name}' emits ${toString (builtins.length emittedLayers)} layers, exceeding budgets.maxLayers (${toString container.budgets.maxLayers})";
    image = oci.mkImageLayout {
      pname = "aos-container-${container.name}-${container.platform.architecture}${suffixPart}";
      layers = validatedLayers;
      inherit runtimeAudit;
      deploymentArtifact = deploymentArtifact;
      inherit referenceName;
      annotations = releaseAnnotations;
      indexAnnotations = releaseAnnotations;
      config = {
        entrypoint = container.runtime.entrypoint;
        cmd = container.runtime.command;
        env = container.runtime.environment;
        user = container.runtime.user;
        workingDir = container.runtime.workingDirectory;
        stopSignal = container.runtime.stopSignal;
        labels = releaseAnnotations;
      };
    };
    dockerArchive = oci.mkDockerArchive {
      pname = "aos-container-${container.name}-${container.platform.architecture}-docker${suffixPart}";
      inherit image;
      references = [referenceName];
    };
    ociIndex = oci.mkMultiPlatformIndex {
      pname = "aos-container-${container.name}-${container.platform.architecture}-index${suffixPart}";
      images = [image];
      deploymentArtifact = deploymentArtifact;
      inherit referenceName;
      annotations = releaseAnnotations;
    };
    sourceGraph = oci.mkEvidenceSourceGraph {
      pname = "aos-container-${container.name}-source-reference-graph${suffixPart}";
      inherit referenceGraph;
      packageCatalog = packageEvidence.catalog;
      candidateSources = packageEvidence.sourcePaths;
    };
  in {
    inherit closureLayers referenceGraph facadeLayer metadataLayer image dockerArchive ociIndex sourceGraph;
  };
  primary = mkPlatformBuild "";
  repeat = mkPlatformBuild "repeat";

  mkEvidence = {
    pname,
    platformBuild,
  }:
    oci.mkEvidenceLayout {
      inherit pname;
      image = primary.ociIndex;
      deploymentArtifact = deploymentArtifact;
      inherit (platformBuild) referenceGraph sourceGraph closureLayers;
      packageCatalog = packageEvidence.catalog;
      inherit definitionAttribute;
      releaseIdentity = container.publication.releaseIdentity;
      packageName = evidencePackageName;
      packageVersion = evidencePackageVersion;
      imageName = container.name;
    };
  evidence = mkEvidence {
    pname = "aos-container-${container.name}-evidence";
    platformBuild = primary;
  };
  evidenceRepeat = mkEvidence {
    pname = "aos-container-${container.name}-evidence-repeat";
    platformBuild = repeat;
  };
  publicationInputs = import ./publication-inputs.nix {
    pkgs = buildPkgs;
    pname = "aos-container-${container.name}-${container.platform.architecture}-publication-inputs";
    index = primary.ociIndex;
    evidenceLayout = evidence;
  };
  publicationInputsRepeat = import ./publication-inputs.nix {
    pkgs = buildPkgs;
    pname = "aos-container-${container.name}-${container.platform.architecture}-publication-inputs-repeat";
    index = repeat.ociIndex;
    evidenceLayout = evidenceRepeat;
  };
  reproducibility = buildPkgs.mkDerivation {
    pname = "aos-container-${container.name}-${container.platform.architecture}-reproducibility";
    version = "1";
    src = null;
    buildDeps = [
      buildPkgs.coreutils
      buildPkgs.diffutils
      buildPkgs.jq
      primary.image
      repeat.image
      primary.dockerArchive
      repeat.dockerArchive
      primary.ociIndex
      repeat.ociIndex
      evidence
      evidenceRepeat
      publicationInputs
      publicationInputsRepeat
    ];
    outputChecks.out = {};
    unsafeDiscardReferences.out = true;
    phases = [
      {
        name = "qualify";
        script = ''
          set -eu
          export LC_ALL=C
          mkdir -p "$out"

          diff -r ${primary.image} ${repeat.image}
          cmp ${primary.image}/image.oci.tar ${repeat.image}/image.oci.tar
          diff -r ${primary.dockerArchive} ${repeat.dockerArchive}
          cmp ${primary.dockerArchive}/image.docker.tar ${repeat.dockerArchive}/image.docker.tar
          diff -r ${primary.ociIndex} ${repeat.ociIndex}
          cmp ${primary.ociIndex}/image.oci.tar ${repeat.ociIndex}/image.oci.tar
          diff -r ${evidence} ${evidenceRepeat}
          cmp ${evidence}/evidence.oci.tar ${evidenceRepeat}/evidence.oci.tar
          diff -r ${publicationInputs} ${publicationInputsRepeat}

          jq -S -n \
            --arg schema 'aos.container.production-reproducibility/v1' \
            --arg system ${lib.escapeShellArg container.platform.aosSystem} \
            --arg architecture ${lib.escapeShellArg container.platform.architecture} \
            --arg ociArchiveSha256 "$(sha256sum ${primary.image}/image.oci.tar | cut -d ' ' -f 1)" \
            --arg dockerArchiveSha256 "$(sha256sum ${primary.dockerArchive}/image.docker.tar | cut -d ' ' -f 1)" \
            --arg indexSha256 "$(sha256sum ${primary.ociIndex}/image-index.json | cut -d ' ' -f 1)" \
            --arg evidenceArchiveSha256 "$(sha256sum ${evidence}/evidence.oci.tar | cut -d ' ' -f 1)" \
            '{
              schema: $schema,
              platform: {aosSystem: $system, architecture: $architecture},
              comparisons: {
                ociLayoutAndArchive: true,
                dockerArchive: true,
                index: true,
                evidence: true
              },
              sha256: {
                ociArchive: $ociArchiveSha256,
                dockerArchive: $dockerArchiveSha256,
                index: $indexSha256,
                evidenceArchive: $evidenceArchiveSha256
              }
            }' > "$out/evidence.json"
        '';
      }
    ];
    meta.description = "Independent production container byte reproducibility for ${container.platform.aosSystem}";
  };

  metadataSpec = {
    schema = "aos.container.definition/v1";
    inherit (container) name;
    annotations = releaseAnnotations;
    inherit (container) platform runtime packageManagement budgets;
    publication = {
      inherit (container.publication) repository releaseIdentity referenceTag;
    };
    packageRoots = map builtins.toString container.packageRoots;
    layers =
      map (layer: {
        inherit (layer) name;
        roots = map builtins.toString layer.roots;
        subtractRoots = map builtins.toString layer.subtractRoots;
      })
      container.layers;
  };
  metadata = buildPkgs.mkDerivation {
    pname = "aos-container-${container.name}-metadata";
    version = "1";
    src = null;
    buildDeps = [buildPkgs.coreutils buildPkgs.jq];
    outputChecks.out = {};
    inherit metadataSpec;
    unsafeDiscardReferences.out = true;
    dontStrip = true;
    dontNukeRefs = true;
    phases = [
      {
        name = "assemble";
        script = ''
          mkdir -p "$out"
          jq -cS .metadataSpec "$NIX_ATTRS_JSON_FILE" > "$out/definition.with-newline.json"
          size=$(stat -c %s "$out/definition.with-newline.json")
          truncate -s "$((size - 1))" "$out/definition.with-newline.json"
          mv "$out/definition.with-newline.json" "$out/definition.json"
        '';
      }
    ];
    meta.description = "Evaluated metadata for the ${container.name} AOS container";
  };
in {
  config = container;
  definition = metadataSpec;
  platforms.${container.platform.aosSystem} = {
    ociLayout = primary.image;
    ociArchive = primary.image;
    dockerArchive = primary.dockerArchive;
    image = primary.image;
    inherit metadata evidence deploymentArtifact;
    inherit publicationInputs;
  };
  ociIndex = primary.ociIndex;
  inherit evidence publicationInputs deploymentArtifact;
  qualification = {
    primaryImage = primary.image;
    repeatImage = repeat.image;
    primaryDockerArchive = primary.dockerArchive;
    repeatDockerArchive = repeat.dockerArchive;
    primaryIndex = primary.ociIndex;
    repeatIndex = repeat.ociIndex;
    inherit evidence evidenceRepeat publicationInputs publicationInputsRepeat reproducibility;
    evidenceInputs = {
      inherit auditRoots;
      primaryClosureLayers = primary.closureLayers;
      repeatClosureLayers = repeat.closureLayers;
      packageCatalog = packageEvidence.catalog;
      candidateSources = packageEvidence.sourcePaths;
    };
  };
  coordination = {
    inherit (container) name;
    inherit (container.publication) repository releaseIdentity referenceTag;
    inherit (container.platform) aosSystem os architecture;
    packageName = evidencePackageName;
    packageVersion = evidencePackageVersion;
    inherit definitionAttribute;
    indexAnnotations = builtins.removeAttrs releaseAnnotations ["dev.andyl.aos.system"];
    inherit deploymentArtifact;
  };
  checks = {
    inherit runtimeAudit evidence evidenceRepeat reproducibility;
    referenceGraph = primary.referenceGraph;
    sourceGraph = primary.sourceGraph;
    facadeLayer = primary.facadeLayer;
    metadataLayer = primary.metadataLayer;
  };
}
