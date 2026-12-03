##! aos-storage-format-provider - checked explicit storage-format provider
{
  lib,
  buildPackages,
  mkAosBazelFirstPartyPackage,
  util-linux,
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
    pname = "aos-storage-format-provider";
    inherit version;
    packageLabel = "//crates/activation/aos-activation-storage:storage_format_package";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-storage-format-provider";
      entryPoint = "bin/aos-storage-format-provider";
    };

    buildDeps = [buildPackages.patchelf];
    runtimeDeps = [util-linux];
    module = ./_aos-storage-format-provider;

    postInstall = ''
      test -x "$out/bin/aos-storage-format-provider"
      if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/aos-storage-format-provider" \
          > "$TMPDIR/aos-storage-format-provider.interpreter" 2>/dev/null; then
        printf 'aos-storage-format-provider unexpectedly has ELF interpreter: '
        cat "$TMPDIR/aos-storage-format-provider.interpreter"
        exit 1
      fi
    '';

    meta = {
      description = "Checked explicit storage-format provider";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-storage-format-provider";
    };
  }
