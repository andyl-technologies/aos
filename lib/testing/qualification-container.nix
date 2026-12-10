##! Exercises a published OCI graph in an isolated native container runtime.
{
  pkgs,
  lib,
}: {
  name,
  identity,
  assessmentRoot ? "/etc/aos-release/qualification-assessments",
  lifecycleCycles ? 10,
  # A full-system guest cannot observe its outer host. Its operator collects
  # this report, adds the observed outer layers, then invokes respond host-side.
  reportOnly ? false,
}: let
  runtimePath = lib.makeBinPath [
    pkgs.bash
    pkgs.containerd
    pkgs.coreutils
    pkgs.curl
    pkgs.diffutils
    pkgs.findutils
    pkgs.gawk
    pkgs.grep
    pkgs.sed
    pkgs.jq
    pkgs.nerdctl
    pkgs.python3
    pkgs.runc
    pkgs.tar
  ];

  # Match the transfer service's unpack destination to the native snapshotter
  # selected for each qualification operation.
  containerPlatform =
    if pkgs.stdenv.hostPlatform.isAarch64
    then "linux/arm64"
    else "linux/amd64";
  containerdConfig = pkgs.writeTextFile {
    name = "qualification-containerd.toml";
    destination = "/config.toml";
    text = ''
      version = 3
      [[plugins."io.containerd.transfer.v1.local".unpack_config]]
        platform = "${containerPlatform}"
        snapshotter = "native"
    '';
  };
  scenario = pkgs.writeTextFile {
    name = "${name}-scenario.bash";
    destination = "/share/aos-release/qualification-container.bash";
    text = builtins.readFile ./qualification-container.bash;
    checkPhase = ''
      ${pkgs.bash}/bin/bash -n "$out/share/aos-release/qualification-container.bash"
    '';
  };
in
  assert identity != "";
  assert builtins.substring 0 1 assessmentRoot == "/";
  assert lifecycleCycles >= 10;
    pkgs.writeShellScriptBin name ''
      set -euo pipefail

      export PATH=${lib.escapeShellArg runtimePath}:${pkgs.runc}/sbin
      export AOS_QUALIFICATION_ASSESSMENTS=${lib.escapeShellArg assessmentRoot}
      export AOS_QUALIFICATION_CONTAINERD_CONFIG=${lib.escapeShellArg "${containerdConfig}/config.toml"}
      export AOS_QUALIFICATION_LIFECYCLE_CYCLES=${toString lifecycleCycles}

      ${pkgs.bash}/bin/bash ${scenario}/share/aos-release/qualification-container.bash

      ${
        if reportOnly
        then "${pkgs.coreutils}/bin/cat scenario-report.json"
        else ''
          exec ${pkgs.aos}/bin/aos maintain release step qualification respond \
            --request request.json \
            --scenarios scenario-registry.json \
            --report scenario-report.json \
            --identity ${lib.escapeShellArg identity}
        ''
      }
    ''
