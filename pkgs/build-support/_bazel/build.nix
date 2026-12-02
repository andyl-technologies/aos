##! Executes selected Bazel labels in a private Nix build tree.
{
  pkgs,
  lib,
  sharedBazelCacheDir,
  sharedBazelRemoteSocket ? null,
  sharedBazelRemoteExec ? false,
}: {
  pname,
  version ? "1",
  workspace,
  targets,
  bazelFlags ? [],
  command ? "build",
  sharedBuildCache ? true,
  outputBaseName ? "bazel",
  requiredSystemFeatures ? [],
}: let
  cache =
    if sharedBuildCache
    then sharedBazelCacheDir
    else null;
  remoteSocket =
    if sharedBuildCache
    then sharedBazelRemoteSocket
    else null;
  remoteExec = remoteSocket != null && sharedBazelRemoteExec;
in
  assert builtins.elem command ["build" "test"];
  assert builtins.match "[a-zA-Z0-9][a-zA-Z0-9_-]*" outputBaseName != null;
    pkgs.mkDerivation {
      inherit pname version requiredSystemFeatures;
      passthru.bazelSelection = {inherit workspace targets;};
      src = workspace.source;
      sharedBuildCache = false;
      buildDeps = [pkgs.bazel pkgs.openjdk pkgs.python3];
      dontStrip = true;
      dontPatchELF = true;
      dontNukeRefs = true;
      phases = [
        {
          name = "build";
          script = ''
            mkdir workspace
            cp -a "$src"/. workspace/
            chmod -R u+w workspace
            cp ${workspace.preparedLock}/MODULE.bazel.lock workspace/MODULE.bazel.lock
            ${pkgs.python3}/bin/python3 ${../../../tools/bazel/launcher.py} \
              --config ${workspace.configuration} --workspace "$PWD/workspace" \
              --output-base "$TMPDIR/${outputBaseName}" --nix-sandbox \
              --metrics "$TMPDIR/metrics.json" \
              ${lib.optionalString (cache != null) "--cache ${lib.escapeShellArg cache}"} \
              ${lib.optionalString (remoteSocket != null) "--remote-socket ${lib.escapeShellArg remoteSocket}"} \
              ${lib.optionalString remoteExec "--remote-exec"} \
              -- ${command} ${lib.escapeShellArgs bazelFlags} ${lib.escapeShellArgs targets} \
              --execution_log_json_file="$TMPDIR/execution.json" \
              --build_event_json_file="$TMPDIR/events.json"
            mkdir -p "$out/evidence"
            cp "$TMPDIR/execution.json" "$out/evidence/execution.json"
            cp "$TMPDIR/events.json" "$out/evidence/events.json"
            cp "$TMPDIR/metrics.json" "$out/evidence/metrics.json"
            ${pkgs.python3}/bin/python3 ${../../../tools/bazel/metadata/export_packages.py} \
              --events "$TMPDIR/events.json" --output "$out/packages"
          '';
        }
      ];
    }
