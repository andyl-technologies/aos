##! aos-boot-transaction-storage-provider - checked ESP journal view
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
    pname = "aos-boot-transaction-storage-provider";
    inherit version;
    packageLabel = "//crates/activation/aos-activation-storage:boot_transaction_storage_package";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-boot-transaction-storage-provider";
      entryPoint = "bin/aos-boot-transaction-storage-provider";
    };

    buildDeps = [buildPackages.patchelf];
    runtimeDeps = [];
    module = ./_aos-boot-transaction-storage-provider;

    postInstall = ''
      test -x "$out/bin/aos-boot-transaction-storage-provider"
      if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/aos-boot-transaction-storage-provider" \
          > "$TMPDIR/provider.interpreter" 2>/dev/null; then
        printf '%s unexpectedly has ELF interpreter: ' aos-boot-transaction-storage-provider
        cat "$TMPDIR/provider.interpreter"
        exit 1
      fi
    '';

    meta = {
      description = "Checked ESP-backed boot stage transaction-storage provider";
      mainProgram = "aos-boot-transaction-storage-provider";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
    };
  }
