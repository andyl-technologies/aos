##! aos-kernel-tunable-provider - checked procfs convergence handler
{
  lib,
  buildPackages,
  mkAosBazelFirstPartyPackage,
}: let
  version = "0.1.0";
in
  mkAosBazelFirstPartyPackage {
    platformSupport = {
      build = [
        {
          abi = ["gnu"];
          os = ["linux"];
        }
      ];
      host = [
        {
          abi = ["gnu"];
          cpu = ["x86_64" "aarch64"];
          os = ["linux"];
        }
      ];
      target = [];
      role = "public-package";
    };
    pname = "aos-kernel-tunable-provider";
    packageName = "aos-activation-sysctl";
    inherit version;
    packageLabel = "//crates/activation/aos-activation-sysctl:package";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-kernel-tunable-provider";
      entryPoint = "bin/aos-kernel-tunable-provider";
    };

    buildDeps = [buildPackages.patchelf];
    runtimeDeps = [];
    module = ./_aos-kernel-tunable-provider;

    postInstall = ''
      test -x "$out/bin/aos-kernel-tunable-provider"
      if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/aos-kernel-tunable-provider" \
          > "$TMPDIR/aos-kernel-tunable-provider.interpreter" 2>/dev/null; then
        printf 'aos-kernel-tunable-provider unexpectedly has ELF interpreter: '
        cat "$TMPDIR/aos-kernel-tunable-provider.interpreter"
        exit 1
      fi
    '';

    meta = {
      description = "Checked kernel-tunable convergence provider";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-kernel-tunable-provider";
    };
  }
