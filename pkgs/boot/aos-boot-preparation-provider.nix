##! aos-boot-preparation-provider - transaction-scoped preparation handler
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
    pname = "aos-boot-preparation-provider";
    inherit version;
    packageLabel = "//crates/boot/aos-boot-runtime:boot_preparation_package";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-boot-preparation-provider";
      entryPoint = "bin/aos-boot-preparation-provider";
    };

    buildDeps = [buildPackages.patchelf];
    runtimeDeps = [];
    module = ./_aos-boot-preparation-provider;

    postInstall = ''
      test -x "$out/bin/aos-boot-preparation-provider"
      if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/aos-boot-preparation-provider" \
          > "$TMPDIR/aos-boot-preparation-provider.interpreter" 2>/dev/null; then
        printf 'aos-boot-preparation-provider unexpectedly has ELF interpreter: '
        cat "$TMPDIR/aos-boot-preparation-provider.interpreter"
        exit 1
      fi
    '';

    meta = {
      description = "Transaction-scoped AOS boot preparation provider";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-boot-preparation-provider";
    };
  }
