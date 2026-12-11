# lib/testing/darling.nix — Darling-backed Darwin execution test specifications.
#
# Darling needs root privileges plus private mount and PID namespaces. These
# helpers deliberately produce ordinary KVM fleet specifications instead of
# running Darling in a Nix builder: the privileges stay inside a disposable
# AOS guest, while the existing fleet driver supplies boot supervision,
# command framing, timeouts, and retained serial/QEMU logs.
{
  pkgs,
  lib,
}: let
  validCaseName = name:
    builtins.isString name
    && builtins.match "[A-Za-z0-9][A-Za-z0-9._-]*" name != null;

  validRelativeProgram = program: let
    components = lib.splitString "/" program;
  in
    builtins.isString program
    && program
    != ""
    && !(lib.hasPrefix "/" program)
    && builtins.all (component: component != "" && component != "." && component != "..") components;

  normalizeCase = rawCase:
    if !builtins.isAttrs rawCase
    then throw "mkDarlingFleetSuite: every case must be an attribute set"
    else if !(rawCase ? name) || !validCaseName rawCase.name
    then throw "mkDarlingFleetSuite: case name must match [A-Za-z0-9][A-Za-z0-9._-]*"
    else if !(rawCase ? artifact)
    then throw "mkDarlingFleetSuite: case ${rawCase.name} is missing artifact"
    else if !(rawCase ? program) || !validRelativeProgram rawCase.program
    then throw "mkDarlingFleetSuite: case ${rawCase.name} program must be a normalized relative path"
    else if !builtins.isList (rawCase.args or []) || !builtins.all builtins.isString (rawCase.args or [])
    then throw "mkDarlingFleetSuite: every argument for case ${rawCase.name} must be a string"
    else if !builtins.isInt (rawCase.expectedExitCode or 0)
    then throw "mkDarlingFleetSuite: expectedExitCode for case ${rawCase.name} must be an integer"
    else if !((rawCase.expectedStdout or null) == null || builtins.isString rawCase.expectedStdout)
    then throw "mkDarlingFleetSuite: expectedStdout for case ${rawCase.name} must be null or a string"
    else if !((rawCase.expectedStderr or null) == null || builtins.isString rawCase.expectedStderr)
    then throw "mkDarlingFleetSuite: expectedStderr for case ${rawCase.name} must be null or a string"
    else {
      inherit (rawCase) name artifact program;
      args = rawCase.args or [];
      expectedExitCode = rawCase.expectedExitCode or 0;
      expectedStdout = rawCase.expectedStdout or null;
      expectedStderr = rawCase.expectedStderr or null;
    };

  normalizeCases = rawCases:
    if !builtins.isList rawCases
    then throw "mkDarlingFleetSuite: cases must be a list"
    else if rawCases == []
    then throw "mkDarlingFleetSuite: cases must not be empty"
    else let
      normalized = builtins.map normalizeCase rawCases;
      names = builtins.map (testCase: testCase.name) normalized;
    in
      if builtins.length names != builtins.length (lib.unique names)
      then throw "mkDarlingFleetSuite: case names must be unique"
      else normalized;

  # Produce a single-machine fleet specification that executes multiple
  # x86_64 Mach-O programs through one Darling prefix. The caller's system
  # remains responsible for Linux guest policy; this helper adds only the
  # Darling runtime and exact target artifact closures under test.
  mkDarlingFleetSuite = {
    name,
    system,
    cases,
    darling ? pkgs.darling,
    timeout ? 900,
    bootTimeout ? 300,
    runtimeTimeout ? 300,
    memoryMiB ? 4096,
    payloadSizeMiB ? 256,
  }: let
    checkedCases = normalizeCases cases;
    serializedCases =
      builtins.map (testCase: {
        inherit (testCase) name args expectedExitCode expectedStdout expectedStderr;
        target = "${testCase.artifact}/${testCase.program}";
      })
      checkedCases;
    serializedCasesJson = builtins.toJSON serializedCases;
    runnerCases =
      lib.concatMapStrings
      (testCase: ''
        run_case ${lib.escapeShellArgs ([testCase.name testCase.target] ++ testCase.args)}
      '')
      serializedCases;
    artifactGraphs =
      lib.concatMap (testCase: [
        "artifact-${testCase.name}-closure"
        testCase.artifact
      ])
      checkedCases;
    graphFiles = lib.concatStringsSep " " (
      builtins.map (testCase: "artifact-${testCase.name}-closure") checkedCases
      ++ ["darling-closure"]
    );
    payloadDisk = pkgs.mkDerivation {
      pname = "aos-darling-payload-${name}";
      version = "0";
      src = null;
      buildDeps = [
        pkgs.coreutils
        pkgs.e2fsprogs
        pkgs.fakeroot
        pkgs.grep
      ];
      exportReferencesGraph =
        artifactGraphs
        ++ [
          "darling-closure"
          darling
        ];
      phases = [
        {
          name = "build-payload";
          script = ''
            set -eu

            mkdir -p tree/nix/store "$out"
            grep -h '^/nix/store/' ${graphFiles} \
              | sort -u > payload-paths
            while IFS= read -r store_path; do
              cp -a "$store_path" tree/nix/store/
            done < payload-paths

            truncate -s ${toString payloadSizeMiB}M "$out/payload.img"
            fakeroot mkfs.ext4 -q -F -L aos-darwin-run \
              -d tree "$out/payload.img"

            # Nix store paths cannot retain setuid mode bits. Apply the mode to
            # the filesystem image itself: Darling uses the transition only
            # inside the isolated guest to create private namespaces before
            # returning to the invoking user.
            debugfs -w -R \
              "set_inode_field ${darling}/bin/darling mode 0104755" \
              "$out/payload.img"
          '';
        }
      ];
    };
    guestSystem = system.extendModules {
      modules = [
        {
          # The payload disk carries Darling and the Mach-O closures. These are
          # ordinary guest tools needed to mount that read-only disk. This
          # extended system is a test fixture, so explicitly admit the fleet
          # control agent without weakening the production server image.
          aos.image.allowTestArtifacts = true;
          aos.packages.aos-test-agent = {
            package = pkgs.aos-test-agent;
            bundle = true;
            preset = false;
          };
          environment.systemPackages = [
            pkgs.bash
            pkgs.coreutils
            pkgs.util-linux
          ];
        }
      ];
    };
  in {
    inherit name timeout bootTimeout;

    machines.darwin = {
      system = guestSystem;
      # Boot the production UKI so the signed dm-verity identity tuple stays
      # intact. Direct-kernel fleet boot cannot safely synthesize roothash.
      bootMode = "image";
      imageDiskMiB = 12288;
      varProvisioning = "repart";
      extraDisks = [
        {
          serial = "darling-payload";
          sizeMiB = payloadSizeMiB;
          source = "${payloadDisk}/payload.img";
          readOnly = true;
        }
      ];
      inherit memoryMiB;
    };

    testScript =
      ''
        BASH = ${builtins.toJSON "${pkgs.bash}"}
        BOOT_TIMEOUT = ${toString bootTimeout}
        CASES_JSON = ${builtins.toJSON serializedCasesJson}
        COREUTILS = ${builtins.toJSON "${pkgs.coreutils}"}
        DARLING = ${builtins.toJSON "${darling}/bin/darling"}
        DARLING_WARMUP = ${builtins.toJSON "${darling}/libexec/darling/usr/bin/plconvert"}
        RUNNER_CASES = ${builtins.toJSON runnerCases}
        RUNTIME_TIMEOUT = ${toString runtimeTimeout}
        SUITE_NAME = ${builtins.toJSON name}
        SYSTEMD = ${builtins.toJSON "${pkgs.systemd}"}
        UTIL_LINUX = ${builtins.toJSON "${pkgs.util-linux}"}
      ''
      + builtins.readFile ./_darling-driver.py;
  };

  # Backward-compatible one-program facade. It deliberately uses the same
  # suite engine so fixes to namespace setup, output isolation, and cleanup
  # apply uniformly to old and new callers.
  mkDarlingFleetSpec = {
    name,
    system,
    artifact,
    program,
    args ? [],
    darling ? pkgs.darling,
    expectedExitCode ? 0,
    expectedStdout ? null,
    expectedStderr ? null,
    timeout ? 900,
    bootTimeout ? 300,
    runtimeTimeout ? 120,
    memoryMiB ? 4096,
    payloadSizeMiB ? 256,
  }:
    mkDarlingFleetSuite {
      inherit name system darling timeout bootTimeout runtimeTimeout memoryMiB payloadSizeMiB;
      cases = [
        {
          name = "target";
          inherit artifact program args expectedExitCode expectedStdout expectedStderr;
        }
      ];
    };
in {
  inherit mkDarlingFleetSpec mkDarlingFleetSuite;
}
