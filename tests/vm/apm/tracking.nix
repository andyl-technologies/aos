# tests/vm/apm/tracking.nix — Registry tracking mode VM tests (7 tests)
#
# Tests for different registry tracking modes: branch, tag, version (~, ^),
# commit, default, and git-native clean-break behavior.  Each test creates a
# local git registry with appropriate refs/tags and verifies that
# `apm registry add` with the matching tracking flag produces the correct
# config, and that the tracking mode semantics are correct.
{
  testing,
  pkgs,
  aosPkg,
}: let
  fixtures = import ./fixtures.nix {inherit pkgs aosPkg;};

  mkTrackingPair = {
    rootName,
    version,
  }: let
    leaf = fixtures.mkDummyPkg {
      pname = "${rootName}-leaf";
      inherit version;
    };
    root = fixtures.mkDummyPkg {
      pname = rootName;
      inherit version;
      runtimeDeps = [leaf];
      body = ''
        leaf_output="$(${leaf}/bin/${rootName}-leaf)"
        printf "${rootName} ${version} via %s\n" "$leaf_output"
      '';
      extraScript = ''
        mkdir -p "$out/share/${rootName}"
        printf '%s\n' "${rootName} payload ${version}" \
          > "$out/share/${rootName}/payload.txt"
      '';
    };
  in {
    inherit leaf root;
  };

  branchV1 = mkTrackingPair {
    rootName = "branch-tool";
    version = "1.0.0";
  };
  branchV2 = mkTrackingPair {
    rootName = "branch-tool";
    version = "2.0.0";
  };
  branchV9 = mkTrackingPair {
    rootName = "branch-tool";
    version = "9.0.0";
  };

  tagV1 = mkTrackingPair {
    rootName = "tag-tool";
    version = "1.0.0";
  };
  tagV2 = mkTrackingPair {
    rootName = "tag-tool";
    version = "2.0.0";
  };

  vtilde100 = mkTrackingPair {
    rootName = "vtilde-tool";
    version = "1.0.0";
  };
  vtilde101 = mkTrackingPair {
    rootName = "vtilde-tool";
    version = "1.0.1";
  };
  vtilde102 = mkTrackingPair {
    rootName = "vtilde-tool";
    version = "1.0.2";
  };
  vtilde103 = mkTrackingPair {
    rootName = "vtilde-tool";
    version = "1.0.3";
  };
  vtilde110 = mkTrackingPair {
    rootName = "vtilde-tool";
    version = "1.1.0";
  };
  vtilde111 = mkTrackingPair {
    rootName = "vtilde-tool";
    version = "1.1.1";
  };

  vcaret100 = mkTrackingPair {
    rootName = "vcaret-tool";
    version = "1.0.0";
  };
  vcaret120 = mkTrackingPair {
    rootName = "vcaret-tool";
    version = "1.2.0";
  };
  vcaret130 = mkTrackingPair {
    rootName = "vcaret-tool";
    version = "1.3.0";
  };
  vcaret200 = mkTrackingPair {
    rootName = "vcaret-tool";
    version = "2.0.0";
  };
  vcaret210 = mkTrackingPair {
    rootName = "vcaret-tool";
    version = "2.1.0";
  };

  commitV1 = mkTrackingPair {
    rootName = "commit-tool";
    version = "1.0.0";
  };
  commitV2 = mkTrackingPair {
    rootName = "commit-tool";
    version = "2.0.0";
  };

  defaultV1 = mkTrackingPair {
    rootName = "default-tool";
    version = "1.0.0";
  };
  defaultV2 = mkTrackingPair {
    rootName = "default-tool";
    version = "2.0.0";
  };

  gitNative100 = mkTrackingPair {
    rootName = "git-native-tool";
    version = "1.0.0";
  };
  gitNative110 = mkTrackingPair {
    rootName = "git-native-tool";
    version = "1.1.0";
  };
  gitNative200 = mkTrackingPair {
    rootName = "git-native-tool";
    version = "2.0.0";
  };

  trackingWorkflowDeps =
    fixtures.commonDeps
    ++ fixtures.nixRuntimeDeps
    ++ [
      pkgs.findutils
      pkgs.iproute2
      pkgs.python3
      pkgs.zstd
    ];

  mkTrackingTest = {
    name,
    pairs,
    exports,
    script,
    entrypoint,
  }:
    testing.mkVMTest {
      inherit name;
      rootfsDeps =
        trackingWorkflowDeps
        ++ builtins.concatMap (pair: [pair.leaf pair.root]) pairs;
      memory = 2048;
      testScript =
        ''
          ${fixtures.setupPreamble}
          ${fixtures.setupNixEnv}
          IP="${pkgs.iproute2}/sbin/ip"
          ${exports}
        ''
        + builtins.readFile script
        + "\n${entrypoint}\n";
    };
in {
  tracking-branch = mkTrackingTest {
    name = "apm-tracking-branch";
    pairs = [branchV1 branchV2 branchV9];
    exports = ''
      BRANCH_TOOL_V1="${branchV1.root}"
      BRANCH_LEAF_V1="${branchV1.leaf}"
      BRANCH_TOOL_V2="${branchV2.root}"
      BRANCH_LEAF_V2="${branchV2.leaf}"
      BRANCH_TOOL_V9="${branchV9.root}"
      BRANCH_LEAF_V9="${branchV9.leaf}"
    '';
    script = ./tracking/_branch.bash;
    entrypoint = "run_tracking_branch";
  };

  tracking-tag = mkTrackingTest {
    name = "apm-tracking-tag";
    pairs = [tagV1 tagV2];
    exports = ''
      TAG_TOOL_V1="${tagV1.root}"
      TAG_LEAF_V1="${tagV1.leaf}"
      TAG_TOOL_V2="${tagV2.root}"
      TAG_LEAF_V2="${tagV2.leaf}"
    '';
    script = ./tracking/_tag.bash;
    entrypoint = "run_tracking_tag";
  };

  tracking-version-tilde = mkTrackingTest {
    name = "apm-tracking-version-tilde";
    pairs = [vtilde100 vtilde101 vtilde102 vtilde103 vtilde110 vtilde111];
    exports = ''
      VTILDE_TOOL_100="${vtilde100.root}"
      VTILDE_LEAF_100="${vtilde100.leaf}"
      VTILDE_TOOL_101="${vtilde101.root}"
      VTILDE_LEAF_101="${vtilde101.leaf}"
      VTILDE_TOOL_102="${vtilde102.root}"
      VTILDE_LEAF_102="${vtilde102.leaf}"
      VTILDE_TOOL_103="${vtilde103.root}"
      VTILDE_LEAF_103="${vtilde103.leaf}"
      VTILDE_TOOL_110="${vtilde110.root}"
      VTILDE_LEAF_110="${vtilde110.leaf}"
      VTILDE_TOOL_111="${vtilde111.root}"
      VTILDE_LEAF_111="${vtilde111.leaf}"
    '';
    script = ./tracking/_version-tilde.bash;
    entrypoint = "run_tracking_version_tilde";
  };

  tracking-version-caret = mkTrackingTest {
    name = "apm-tracking-version-caret";
    pairs = [vcaret100 vcaret120 vcaret130 vcaret200 vcaret210];
    exports = ''
      VCARET_TOOL_100="${vcaret100.root}"
      VCARET_LEAF_100="${vcaret100.leaf}"
      VCARET_TOOL_120="${vcaret120.root}"
      VCARET_LEAF_120="${vcaret120.leaf}"
      VCARET_TOOL_130="${vcaret130.root}"
      VCARET_LEAF_130="${vcaret130.leaf}"
      VCARET_TOOL_200="${vcaret200.root}"
      VCARET_LEAF_200="${vcaret200.leaf}"
      VCARET_TOOL_210="${vcaret210.root}"
      VCARET_LEAF_210="${vcaret210.leaf}"
    '';
    script = ./tracking/_version-caret.bash;
    entrypoint = "run_tracking_version_caret";
  };

  tracking-commit = mkTrackingTest {
    name = "apm-tracking-commit";
    pairs = [commitV1 commitV2];
    exports = ''
      COMMIT_TOOL_V1="${commitV1.root}"
      COMMIT_LEAF_V1="${commitV1.leaf}"
      COMMIT_TOOL_V2="${commitV2.root}"
      COMMIT_LEAF_V2="${commitV2.leaf}"
    '';
    script = ./tracking/_commit.bash;
    entrypoint = "run_tracking_commit";
  };

  tracking-default = mkTrackingTest {
    name = "apm-tracking-default";
    pairs = [defaultV1 defaultV2];
    exports = ''
      DEFAULT_TOOL_V1="${defaultV1.root}"
      DEFAULT_LEAF_V1="${defaultV1.leaf}"
      DEFAULT_TOOL_V2="${defaultV2.root}"
      DEFAULT_LEAF_V2="${defaultV2.leaf}"
    '';
    script = ./tracking/_default.bash;
    entrypoint = "run_tracking_default";
  };

  tracking-bundle-sync = mkTrackingTest {
    name = "apm-tracking-git-native-clean-break";
    pairs = [gitNative100 gitNative110 gitNative200];
    exports = ''
      GIT_NATIVE_TOOL_100="${gitNative100.root}"
      GIT_NATIVE_LEAF_100="${gitNative100.leaf}"
      GIT_NATIVE_TOOL_110="${gitNative110.root}"
      GIT_NATIVE_LEAF_110="${gitNative110.leaf}"
      GIT_NATIVE_TOOL_200="${gitNative200.root}"
      GIT_NATIVE_LEAF_200="${gitNative200.leaf}"
    '';
    script = ./tracking/_bundle-sync.bash;
    entrypoint = "run_tracking_bundle_sync";
  };
}
