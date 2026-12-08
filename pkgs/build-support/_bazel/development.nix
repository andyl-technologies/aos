##! Lightweight development entry points without first-party CLI dependencies.
{
  pkgs,
  lib,
  workspace,
}: let
  launcher = pkgs.writeShellScriptBin "aos-bazel" ''
    exec ${pkgs.python3}/bin/python3 ${../../../tools/bazel/launcher.py} \
      --config ${workspace.configuration} \
      --workspace "''${AOS_DEV_ROOT:?Enter the Bazel shell or use aos-dev bazel}" \
      --output-base "''${AOS_BAZEL_OUTPUT_BASE:?Use aos-dev bazel to select an output base}" \
      --lock ${workspace.preparedLock}/MODULE.bazel.lock --shadow-workspace "$@"
  '';

  bazelWrapperScript = pkgs.writeTextFile {
    name = "aos-bazel-wrapper.py";
    text = ''
      import json
      import os
      from pathlib import Path
      import sys

      config = json.loads(Path(sys.argv[1]).read_text())
      args = sys.argv[2:]

      startup_flags = [
          "--nosystem_rc",
          "--nohome_rc",
          f"--server_javabase={config['jdk']}",
      ]

      repo_commands = {
          "aquery", "build", "coverage", "cquery", "fetch",
          "mod", "query", "run", "sync", "test",
      }
      action_commands = {"aquery", "build", "coverage", "cquery", "run", "test"}
      all_commands = repo_commands | {
          "canonicalize-flags", "clean", "dump", "help", "info",
          "license", "mobile-install", "print_action", "shutdown",
          "vendor", "version",
      }

      command_index = None
      for index, token in enumerate(args):
          if token == "--":
              break
          if token in all_commands:
              command_index = index
              break

      if command_index is not None:
          subcommand = args[command_index]
          policy = []
          if subcommand in repo_commands:
              policy.extend([
                  "--repository_disable_download",
                  f"--registry=file://{config['registry']}",
                  f"--repo_env=BAZEL_SH={config['bash']}",
                  f"--repo_env=PATH={config['path']}",
              ])
          if subcommand in action_commands:
              policy.extend([
                  "--incompatible_strict_action_env",
                  "--sandbox_default_allow_network=false",
                  "--sandbox_block_path=/bin/sh",
                  "--sandbox_block_path=/usr/bin",
                  "--sandbox_block_path=/usr/local/bin",
                  f"--action_env=PATH={config['path']}",
                  "--action_env=LANG=C",
                  "--action_env=LC_ALL=C",
                  "--action_env=TZ=UTC",
                  "--action_env=SOURCE_DATE_EPOCH=1",
                  f"--host_action_env=PATH={config['path']}",
                  "--host_action_env=LANG=C",
                  "--host_action_env=LC_ALL=C",
                  "--host_action_env=TZ=UTC",
                  "--host_action_env=SOURCE_DATE_EPOCH=1",
                  f"--shell_executable={config['bash']}",
              ])
          if policy:
              try:
                  separator = args.index("--", command_index + 1)
              except ValueError:
                  separator = len(args)
              args = args[:separator] + policy + args[separator:]

      env = dict(os.environ)
      env["JAVA_HOME"] = config["jdk"]
      env["PATH"] = f"{config['path']}:{config['jdk']}/bin:{Path(config['bazel']).parent}"
      os.execve(config["bazel"], [config["bazel"], *startup_flags, *args], env)
    '';
  };

  # Hermetic wrapper for direct `bazel` invocations inside bazel-shell.nix so
  # developers cannot accidentally pull remote downloads or ambient host tools.
  # Keep `aos-bazel` as the primary entry point for shadow-workspace builds.
  bazelWrapper = pkgs.writeShellScriptBin "bazel" ''
    exec ${pkgs.python3}/bin/python3 ${bazelWrapperScript} ${workspace.configuration} "$@"
  '';

  devCommand = pkgs.writeShellScriptBin "aos-dev" ''
    exec ${pkgs.bash}/bin/bash "$AOS_DEV_ROOT/tools/dev/aos-dev" "$@"
  '';
in {
  inherit launcher bazelWrapper;
  shell = pkgs.mkShell {
    name = "aos-bazel-dev";
    buildDeps = [launcher devCommand bazelWrapper pkgs.python3 pkgs.bash pkgs.nix pkgs.coreutils pkgs.acl];
    shellHook = ''
      export AOS_DEV_ROOT="''${AOS_DEV_ROOT:-$PWD}"
    '';
  };
}
