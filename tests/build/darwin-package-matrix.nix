##! Complete, sharded build validation for the advertised Darwin package set.
##!
##! Every publication root and every named output is realized through a
##! deterministic shard. The checks inspect Darwin artifacts from Linux;
##! they never execute a target binary.
{pkgs}: let
  lib = pkgs.lib;
  helpers = import ../../lib/testing/helpers.nix;
  buildSystem = pkgs.stdenv.buildPlatform.system;
  shardCount = 5;
  shards = builtins.genList (index: index) shardCount;

  targetSystems = {
    x86_64-darwin = {
      expectedCpu = "X86_64";
      expectedElfArch = "x86_64";
      expectedElfFormat = "elf64-x86-64";
    };
    aarch64-darwin = {
      expectedCpu = "ARM64";
      expectedElfArch = "aarch64";
      expectedElfFormat = "elf64-littleaarch64";
    };
  };

  nativeToolNames = [
    "autoconf"
    "automake"
    "bash"
    "binutils"
    "bison"
    "cc"
    "cmake"
    "coreutils"
    "diffutils"
    "file"
    "findutils"
    "flex"
    "gawk"
    "gcc"
    "gcc-libs"
    "gccUnwrapped"
    "git-minimal"
    "gnumake"
    "go"
    "gperf"
    "grep"
    "llvm"
    "m4"
    "meson"
    "ninja"
    "nix"
    "nodejs"
    "patch"
    "perl"
    "pkg-config"
    "python3"
    "rust"
    "sed"
    "tar"
    "texinfo"
    "which"
  ];

  packageOutputs = packageName: package:
    builtins.map (outputName: {
      inherit packageName outputName;
      isPrimary = outputName == (package.outputName or "out");
      path = builtins.getAttr outputName package;
    }) (package.outputs or ["out"]);

  outputPaths = packages:
    lib.concatMap (
      name: builtins.map (entry: entry.path) (packageOutputs name packages.${name})
    ) (builtins.attrNames packages);

  nativeToolPackages =
    builtins.map (name: builtins.getAttr name pkgs) (
      builtins.filter (name: builtins.hasAttr name pkgs) nativeToolNames
    )
    ++ builtins.filter (
      package: builtins.isAttrs package && package ? outPath
    ) [
      pkgs.bootstrapTools
      pkgs.stdenv
    ];

  nativeToolOutputPaths = lib.unique (
    lib.concatMap (
      package:
        builtins.map (
          # These are blacklist keys for the structured target graph, not
          # inputs to the check itself. Discard string context so every shard
          # does not realize the complete native compiler/tool inventory just
          # to compare store-path names.
          outputName:
            builtins.unsafeDiscardStringContext (
              toString (builtins.getAttr outputName package)
            )
        ) (package.outputs or ["out"])
    )
    nativeToolPackages
  );

  pathScanner = pkgs.mkDerivation {
    pname = "darwin-ephemeral-path-scanner";
    version = "0";
    src = null;
    buildDeps = [pkgs.gawk];
    phases = [
      {
        name = "check";
        script = ''
          assert_classification() {
            expected="$1"
            file="$2"
            text="$3"
            if printf '%s\n' "$text" \
              | gawk -v file="$file" -f ${./fixtures/darwin-ephemeral-paths.awk}; then
              actual=leak
            else
              actual=clean
            fi
            if test "$actual" != "$expected"; then
              printf 'Expected %s, got %s in %s: %s\n' "$expected" "$actual" "$file" "$text" >&2
              exit 1
            fi
          }

          cmake=/nix/store/fixture-cmake-4/bin/cmake
          buildx=/nix/store/fixture-docker-buildx-1/bin/docker-buildx
          ordinary=/nix/store/fixture-other-1/bin/tool

          for method in commands targets; do
            assert_classification clean "$cmake" "/build/$method"
            assert_classification clean "$cmake" "/build/$method/"
            assert_classification leak "$cmake" "/build/$method/source.c"
            assert_classification leak "$cmake" "/build/$method /build/source.c"
            assert_classification leak "$ordinary" "/build/$method"
          done

          prune='/build/prune/containers//checkpoints'
          cancel='prefix /build/cancel/checkpoints//attestations'
          assert_classification clean "$buildx" "$prune"
          assert_classification clean "$buildx" "$cancel"
          assert_classification leak "$ordinary" "$prune"
          assert_classification leak "$ordinary" "$cancel"
          assert_classification leak "$buildx" '/build/prune/source.c'
          assert_classification leak "$buildx" '/build/cancel/source.c'
          assert_classification leak "$buildx" "$prune /build/source.c"
          assert_classification leak "$buildx" "$cancel /build/source.c"
          assert_classification leak "$ordinary" 'rpath=/build/lib'
          assert_classification clean "$ordinary" 'example.com/project/build/tool'

          mkdir -p "$out"
          printf 'PASS: 20 path classifications\n' > "$out/result"
        '';
      }
    ];
  };

  mkAggregate = name: checks:
    helpers.mkPassCheck pkgs {
      pname = "darwin-package-matrix-${name}";
      buildDeps = checks;
    };

  mkTargetChecks = targetSystem: targetConfig: let
    cross = import ../.. {
      system = buildSystem;
      crossSystem = targetSystem;
    };
    targetPackages = cross.pkgs.targetPackagesFor targetSystem;
    targetNames = cross.pkgs.targetPackageNamesFor targetSystem;
    compilerSdkPath = toString cross.pkgs.stdenv.cc.passthru.sdk;
    indexedTargetNames = builtins.genList (index: {
      inherit index;
      name = builtins.elemAt targetNames index;
    }) (builtins.length targetNames);
    namesForShard = shard:
      builtins.map (entry: entry.name) (
        builtins.filter (
          entry:
            entry.index
            - (builtins.div entry.index shardCount * shardCount)
            == shard
        )
        indexedTargetNames
      );
    partitionedNames = lib.concatMap namesForShard shards;
    partitionCounts =
      builtins.foldl' (
        counts: name:
          counts
          // {
            ${name} = (counts.${name} or 0) + 1;
          }
      ) {}
      partitionedNames;
    invalidPartition =
      builtins.filter (
        name: partitionCounts.${name} or 0 != 1
      )
      targetNames;
    partitionIsExact =
      builtins.length partitionedNames
      == builtins.length targetNames
      && invalidPartition == [];
    allTargetOutputPaths = builtins.map toString (outputPaths targetPackages);
    prohibitedNativePaths =
      builtins.filter (
        path: !(builtins.elem path allTargetOutputPaths)
      )
      nativeToolOutputPaths;

    mkShard = shard: let
      shardNames = namesForShard shard;
      shardPackages = builtins.listToAttrs (
        builtins.map (name: {
          inherit name;
          value = targetPackages.${name};
        })
        shardNames
      );
      shardOutputs =
        lib.concatMap (
          name: packageOutputs name shardPackages.${name}
        )
        shardNames;
      rootPaths = builtins.map (entry: entry.path) shardOutputs;
      auditCalls =
        lib.concatMapStringsSep "\n" (entry: ''
          audit_output \
            ${lib.escapeShellArg entry.packageName} \
            ${lib.escapeShellArg entry.outputName} \
            ${lib.escapeShellArg (
            if entry.isPrimary
            then "1"
            else "0"
          )} \
            ${lib.escapeShellArg (toString entry.path)}
        '')
        shardOutputs;
    in
      pkgs.mkDerivation {
        pname = "darwin-package-matrix-${targetSystem}-shard-${toString shard}";
        version = "0";
        src = null;

        # The structured graph realizes and describes the target outputs
        # without passing them through buildDeps, whose package-set splicing
        # would correctly replace executable dependencies with Linux tools.
        outputChecks = {};
        exportReferencesGraph.matrix = rootPaths;
        buildDeps = [
          pkgs.coreutils
          pkgs.findutils
          pkgs.gawk
          pkgs.grep
          pkgs.jq
          pkgs.llvm
        ];
        dontStrip = true;
        dontNukeRefs = true;

        phases = [
          {
            name = "audit";
            script =
              ''
                expected_platform=${lib.escapeShellArg targetSystem}
                expected_build_platform=${lib.escapeShellArg buildSystem}
                compiler_sdk_path=${lib.escapeShellArg compilerSdkPath}
                expected_cpu=${lib.escapeShellArg targetConfig.expectedCpu}
                expected_elf_arch=${lib.escapeShellArg targetConfig.expectedElfArch}
                expected_elf_format=${lib.escapeShellArg targetConfig.expectedElfFormat}
                LLVM_BIN="${pkgs.llvm}/bin"
                JQ="${pkgs.jq}/bin/jq"
                EPHEMERAL_PATHS_AWK="${./fixtures/darwin-ephemeral-paths.awk}"
                SHARD=${lib.escapeShellArg (toString shard)}
                PACKAGE_COUNT=${toString (builtins.length shardNames)}
                OUTPUT_COUNT=${toString (builtins.length shardOutputs)}

                run_audit_outputs() {
                  ${auditCalls}
                }

                PROHIBITED_NATIVE_PATHS=(${lib.concatMapStringsSep " " lib.escapeShellArg prohibitedNativePaths})
              ''
              + builtins.readFile ./_darwin-package-matrix.bash;
          }
        ];

        passthru = {
          inherit targetSystem shard shardNames;
          packageCount = builtins.length shardNames;
          outputCount = builtins.length shardOutputs;
        };
      };

    shardChecks = builtins.listToAttrs (
      builtins.map (shard: {
        name = "shard${toString shard}";
        value = mkShard shard;
      })
      shards
    );
  in
    assert partitionIsExact;
      shardChecks
      // {
        all = mkAggregate targetSystem (builtins.attrValues shardChecks);
      };

  matrices = builtins.mapAttrs mkTargetChecks targetSystems;
in
  matrices
  // {
    path-scanner = pathScanner;
    all = mkAggregate "all" (
      [pathScanner]
      ++ builtins.map (targetSystem: matrices.${targetSystem}.all) (
        builtins.attrNames targetSystems
      )
    );
  }
