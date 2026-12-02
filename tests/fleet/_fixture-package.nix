##! Builds minimal zero-stdenv fixture packages with native deployment and
##! documentation companions so fleet `apr release` cache tests do not traverse
##! compiler-bootstrap source trees through `source_drv`.
{
  lib,
  pkgs,
}: {
  pname,
  version,
  script,
  description,
  maintainer ? "test@example.invalid",
  license ? "MIT",
  runtimeDeps ? [],
}: let
  system = pkgs.stdenv.hostPlatform.system;
  artifactLib = import ../../lib/packages/artifacts.nix {};
  writeArtifact = lib.build.writeArtifact {
    inherit (pkgs) bash coreutils;
    inherit system;
  };
  base =
    (builtins.derivation {
      name = "${pname}-${version}";
      inherit system;
      builder = "${pkgs.bash}/bin/bash";
      args = [
        "--noprofile"
        "--norc"
        "-euc"
        ''
          export PATH="${pkgs.coreutils}/bin"
          ${script}
        ''
      ];
      preferLocalBuild = true;
      allowSubstitutes = false;
    })
    // {
      inherit pname version runtimeDeps system;
      targetSystem = system;
      outputs = ["out"];
      outputName = "out";
      platformSupport = {
        build = [{os = ["linux"];}];
        host = [{os = ["linux"];}];
        target = [];
        role = "public-package";
      };
      meta = {
        inherit description license;
        maintainers = [maintainer];
      };
    };
  deployment = artifactLib.envelope base;
  documentation =
    (lib.evalPackageModules {
      scope = ["package" pname];
      packages = [base];
    })
    .documentation;
  # Retain string context only for runtime payloads, not `.drv` paths, so
  # `closureInfo` for 9p-mounted fleet guests never drags in compiler-bootstrap
  # source trees.
  deploymentText =
    builtins.appendContext
    (builtins.unsafeDiscardStringContext (builtins.toJSON deployment))
    (builtins.getContext (builtins.toJSON ([base] ++ runtimeDeps)));
  deploymentArtifact = writeArtifact {
    name = "${pname}-out-deployment";
    destination = "/deployment.json";
    text = deploymentText;
  };
  documentationArtifact = writeArtifact {
    name = "${pname}-documentation";
    destination = "/options.json";
    text = builtins.toJSON documentation;
  };
  result =
    base
    // {
      out = result;
      inherit deployment documentation deploymentArtifact documentationArtifact;
    };
in
  result
