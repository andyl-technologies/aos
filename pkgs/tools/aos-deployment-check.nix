##! Native package deployment validation for source-built artifact producers.
{
  lib,
  mkAosBazelPackage,
  gcc-libs,
  openssl,
  sqlite,
  libssh2,
  zlib,
  zstd,
}:
mkAosBazelPackage {
  pname = "aos-deployment-check";
  version = "0.1.0";
  packageLabel = "//crates/packages/aos-package-manager:deployment_check_package";
  runtimeDeps = [gcc-libs openssl sqlite libssh2 zlib zstd];
  smokeTest = lib.qualification.singleCommandProbe {
    primary = {
      input = "The native deployment validator executable.";
      operation = "Read its version without activation.";
      expected = "The validator identifies its native contract.";
      argv = ["@out@/bin/aos-deployment-check" "--version"];
      stdout = "aos-deployment-check 0.1.0\n";
    };
    badInput = {
      input = "An absent native deployment document.";
      operation = "Reject empty standard input.";
      expected = "Validation fails before any execution.";
      argv = ["@out@/bin/aos-deployment-check"];
      stdin = "";
    };
  };
  platformSupport = lib.packagePlatform.presets.linuxBuildInput;
  meta = {
    description = "Checks native package context, deferred graph, and generated reference identity";
    license = "Apache-2.0";
    mainProgram = "aos-deployment-check";
  };
}
