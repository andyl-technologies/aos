##! aos-cryptsetup-provider - checked encrypted block-mapping provider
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
    pname = "aos-cryptsetup-provider";
    inherit version;
    packageLabel = "//crates/activation/aos-activation-storage:cryptsetup_package";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-cryptsetup-provider";
      entryPoint = "bin/aos-cryptsetup-provider";
    };

    buildDeps = [buildPackages.patchelf];
    runtimeDeps = [];
    module = ./_aos-cryptsetup-provider;

    postInstall = ''
      test -x "$out/bin/aos-cryptsetup-provider"
      if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/aos-cryptsetup-provider" \
          > "$TMPDIR/aos-cryptsetup-provider.interpreter" 2>/dev/null; then
        printf 'aos-cryptsetup-provider unexpectedly has ELF interpreter: '
        cat "$TMPDIR/aos-cryptsetup-provider.interpreter"
        exit 1
      fi
    '';

    meta = {
      description = "Checked encrypted block-mapping provider";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-cryptsetup-provider";
    };
  }
