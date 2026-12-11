##! tests/containers/runtime.nix -- focused Phase-2 container runtime checks.
##!
##! Exercises the production init transaction against an isolated rooted local
##! store and validates the build-time selected-package facade without requiring
##! chroot, mounts, a container daemon, or host tools.
{
  pkgs,
  lib,
  containerImage,
  aosSystem,
  systemIdentity,
  bakedRoots,
  forbiddenRuntimeRoots,
}: let
  oci = pkgs.ociTools;
  firstPackage = pkgs.runCommand "container-runtime-first-package" {} ''
    mkdir -p "$out/bin" "$out/sbin"
    printf '#!${pkgs.bash}/bin/bash\nprintf first-only\\n\n' > "$out/bin/first-only"
    printf '#!${pkgs.bash}/bin/bash\nprintf first-wins\\n\n' > "$out/bin/shared"
    printf '#!${pkgs.bash}/bin/bash\nprintf hidden\\n\n' > "$out/bin/.hidden-internal"
    printf '#!${pkgs.bash}/bin/bash\nprintf first-sbin\\n\n' > "$out/sbin/first-sbin"
    chmod 0555 "$out/bin/first-only" "$out/bin/shared" \
      "$out/bin/.hidden-internal" "$out/sbin/first-sbin"
  '';
  secondPackage = pkgs.runCommand "container-runtime-second-package" {} ''
    mkdir -p "$out/bin" "$out/sbin"
    printf '#!${pkgs.bash}/bin/bash\nprintf shadowed\\n\n' > "$out/bin/shared"
    printf '#!${pkgs.bash}/bin/bash\nprintf second-only\\n\n' > "$out/sbin/second-only"
    chmod 0555 "$out/bin/shared" "$out/sbin/second-only"
    # Make the first fixture a real runtime reference, so registration covers
    # both a root and a referenced path rather than two unrelated leaves.
    printf '%s\n' ${lib.escapeShellArg (builtins.toString firstPackage)} > "$out/first-reference"
  '';
  roots = [firstPackage secondPackage];
  referenceGraph = oci.mkReferenceGraph {
    pname = "aos-container-runtime-test-reference-graph";
    rootPaths = roots;
  };
  bakedRootInventory = pkgs.writeTextFile {
    name = "aos-container-runtime-test-baked-roots";
    text = builtins.concatStringsSep "\n" (map builtins.toString roots) + "\n";
    destination = "/baked-roots";
  };
  facadeLayer = import ../../pkgs/containers/_aos-oci-backend/container/facade-layer.nix {
    inherit lib pkgs oci referenceGraph;
    packageRoots = roots;
    expectedCollisions = ["shared"];
    pname = "aos-container-runtime-test-facade";
  };
  recorder = pkgs.writeShellScriptBin "aos-container-runtime-recorder" ''
    : "''${AOS_CONTAINER_TEST_RECORD:?}"
    : > "$AOS_CONTAINER_TEST_RECORD"
    printf 'path=%s\n' "$PATH" >> "$AOS_CONTAINER_TEST_RECORD"
    printf 'nix-remote=%s\n' "''${NIX_REMOTE-unset}" >> "$AOS_CONTAINER_TEST_RECORD"
    printf 'read-only=%s\n' "''${AOS_CONTAINER_READ_ONLY-unset}" >> "$AOS_CONTAINER_TEST_RECORD"
    if [ -n "''${AOS_CONTAINER_TEST_LOCK-}" ]; then
      exec 8> "$AOS_CONTAINER_TEST_LOCK"
      if ${pkgs.util-linux}/bin/flock -n 8; then
        printf 'init-lock=released\n' >> "$AOS_CONTAINER_TEST_RECORD"
      else
        printf 'init-lock=held\n' >> "$AOS_CONTAINER_TEST_RECORD"
      fi
      exec 8>&-
    fi
    for argument in "$@"; do
      printf 'arg=%s\n' "$argument" >> "$AOS_CONTAINER_TEST_RECORD"
    done
  '';
  testRoot = "/build/aos-container-runtime-root";
  initText = import ../../pkgs/containers/_aos-oci-backend/container/init-script.nix {
    inherit lib pkgs;
    rootPrefix = testRoot;
    registrationPath = "${referenceGraph}/registration";
    storePathsPath = "${referenceGraph}/store-paths";
    bakedRootsPath = "${bakedRootInventory}/baked-roots";
    defaultCommand = ["${recorder}/bin/aos-container-runtime-recorder" "default argument"];
  };
  initProgram = pkgs.writeTextFile {
    name = "aos-container-runtime-test-init";
    text = initText;
    destination = "/init";
    executable = true;
  };
  unexpectedStartup = pkgs.writeShellScriptBin "aos-package-runtime" ''
    printf 'read-only startup attempted package mutation\n' >&2
    exit 99
  '';
  readOnlyInitProgram = pkgs.writeTextFile {
    name = "aos-container-read-only-runtime-test-init";
    text = import ../../pkgs/containers/_aos-oci-backend/container/init-script.nix {
      inherit lib;
      pkgs = pkgs // {aos = pkgs.aos // {packageRuntime = unexpectedStartup;};};
      rootPrefix = testRoot;
      registrationPath = "${referenceGraph}/registration";
      storePathsPath = "${referenceGraph}/store-paths";
      bakedRootsPath = "${bakedRootInventory}/baked-roots";
      deploymentPath = "${testRoot}/usr/lib/aos-container/native-deployment";
    };
    destination = "/init";
    executable = true;
  };
  productionMetadata = containerImage.checks.metadataLayer;
  productionFacade = containerImage.checks.facadeLayer;
  productionReferenceGraph = containerImage.checks.referenceGraph;
  productionImage = containerImage.platforms.${aosSystem}.image;
  productionDockerArchive = containerImage.platforms.${aosSystem}.dockerArchive;
  productionIndex = containerImage.ociIndex;
  forbiddenRuntimePathStrings =
    map
    (value: builtins.unsafeDiscardStringContext (builtins.toString value))
    forbiddenRuntimeRoots;
in
  pkgs.mkDerivation {
    pname = "aos-container-runtime-check";
    version = "1";
    src = null;
    buildDeps =
      [
        pkgs.bash
        pkgs.coreutils
        pkgs.findutils
        pkgs.grep
        pkgs.gzip
        pkgs.jq
        pkgs.nix
        pkgs.tar
        pkgs.util-linux
        bakedRootInventory
        facadeLayer
        initProgram
        readOnlyInitProgram
        productionFacade
        productionDockerArchive
        productionImage
        productionIndex
        productionMetadata
        productionReferenceGraph
        recorder
        referenceGraph
      ]
      ++ roots;
    dontStrip = true;
    dontNukeRefs = true;

    phases = [
      {
        name = "check";
        script =
          ''
            TEST_ROOT=${lib.escapeShellArg testRoot}
            REFERENCE_GRAPH="${referenceGraph}"
            INIT_PROGRAM="${initProgram}"
            READ_ONLY_INIT_PROGRAM="${readOnlyInitProgram}"
            RECORDER="${recorder}"
            FIRST_PACKAGE="${firstPackage}"
            SECOND_PACKAGE="${secondPackage}"
            FIRST_NAME=${lib.escapeShellArg (builtins.baseNameOf (builtins.toString firstPackage))}
            ROOTS=(${lib.concatMapStringsSep " " lib.escapeShellArg (map builtins.toString roots)})
            BAKED_ROOT_INVENTORY="${bakedRootInventory}"
            FACADE_LAYER="${facadeLayer}"
            PRODUCTION_METADATA="${productionMetadata}"
            PRODUCTION_FACADE="${productionFacade}"
            PRODUCTION_REFERENCE_GRAPH="${productionReferenceGraph}"
            PRODUCTION_IMAGE="${productionImage}"
            PRODUCTION_DOCKER_ARCHIVE="${productionDockerArchive}"
            PRODUCTION_INDEX="${productionIndex}"
            PACKAGE_MODULE_LIBRARY="${lib.packageModuleLibrary}"
            BAKED_ROOTS=(${lib.concatMapStringsSep " " lib.escapeShellArg (map builtins.toString bakedRoots)})
            DEPLOYMENT_ARTIFACT=${lib.escapeShellArg (builtins.toString containerImage.deploymentArtifact.artifact)}
            SYSTEM_VERSION=${lib.escapeShellArg systemIdentity.version}
            SYSTEM_STATE_VERSION=${lib.escapeShellArg systemIdentity.stateVersion}
            FORBIDDEN_RUNTIME_ROOTS=(${lib.concatMapStringsSep " " lib.escapeShellArg forbiddenRuntimePathStrings})
          ''
          + builtins.readFile ./_runtime.bash;
      }
    ];

    meta.description = "Focused daemonless AOS container runtime and facade checks";
  }
