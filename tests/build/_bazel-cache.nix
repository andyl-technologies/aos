##! Separate Nix executions share only disk action results, never output bases.
{
  pkgs,
  workspace,
  trial ? "qualification-v1",
}: let
  lib = pkgs.lib;
  verifyScripts = builtins.path {
    path = ../../tools/bazel/tests;
    name = "aos-bazel-cache-verify-scripts";
    filter = path: _type:
      lib.elem (baseNameOf path) [
        "_events.py"
        "verify_cache.py"
      ];
  };
  toolchains = pkgs.mkAosBazelToolchains {identity = "cache-proof:${trial}";};
  configured = pkgs.mkAosBazelWorkspace {
    root = ../..;
    sourceDirectories = ["tools/bazel/toolchains" "tools/bazel/rules" "tools/bazel/tests/fixture"];
    inherit toolchains;
  };
  snapshot = edited:
    pkgs.runCommand "aos-bazel-cache-source-${
      if edited
      then "edited"
      else "original"
    }" {
      buildDeps = [pkgs.python3];
    } ''
      mkdir -p "$out"
      cp -a ${workspace.source}/. "$out/"
      chmod -R u+w "$out"
      ${lib.optionalString edited ''
        ${pkgs.python3}/bin/python3 ${../../tools/bazel/tests/mutate_fixture.py} "$out"
      ''}
    '';
  build = name: edited: sharedBuildCache:
    pkgs.mkAosBazelBuild {
      pname = "aos-bazel-cache-${name}";
      workspace = configured // {source = snapshot edited;};
      targets = ["//tools/bazel/tests/fixture:package"];
      inherit sharedBuildCache;
    };
in rec {
  producer = build "producer" false true;
  consumer = (build "consumer" true true).overrideAttrs (previous: {
    # Establish order without exposing the producer execution tree. The
    # launcher strips the stdenv environment before action construction.
    buildDeps = previous.buildDeps ++ [producer];
  });
  uncached = build "uncached" true false;
  verify =
    pkgs.runCommand "aos-bazel-cross-derivation-cache-proof" {
      buildDeps = [pkgs.python3];
    } ''
      ${pkgs.python3}/bin/python3 ${verifyScripts}/verify_cache.py \
        --producer ${producer} --consumer ${consumer} --uncached ${uncached} --output "$out"
    '';
}
