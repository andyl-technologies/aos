##! aos-configuration-lower - transaction-scoped preparation handler
{
  lib,
  buildPackages,
  mkAosBazelFirstPartyPackage,
  erofs-utils,
  util-linux,
  aos,
}: let
  version = "0.1.0";
  toolEnv = import ./_aos-configuration-lower/cargo-env.nix {
    inherit erofs-utils util-linux;
    packageRuntime = aos.packageRuntime;
  };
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
    pname = "aos-configuration-lower";
    packageName = "aos-configuration-image";
    inherit version;
    packageLabel = "//crates/boot/aos-configuration-image:package";
    extraRuntimeEnv = {
      "configuration_image.env" = lib.concatStringsSep "\n" (
        lib.mapAttrsToList (name: value: "${name}=${value}") toolEnv
      );
    };
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-configuration-lower";
      entryPoint = "bin/aos-configuration-lower";
    };

    buildDeps = [buildPackages.patchelf];
    runtimeDeps = [erofs-utils util-linux aos.packageRuntime];
    module = ./_aos-configuration-lower;

    postInstall = ''
      for binary in \
        aos-configuration-lower \
        aos-configuration-mount \
        aos-configuration-boot \
        aos-certificate-bundle; do
        test -x "$out/bin/$binary"
        if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/$binary" \
            > "$TMPDIR/$binary.interpreter" 2>/dev/null; then
          printf '%s unexpectedly has ELF interpreter: ' "$binary"
          cat "$TMPDIR/$binary.interpreter"
          exit 1
        fi
      done
    '';

    meta = {
      description = "Native OS configuration lower assembly, activation, and verified boot reader";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-configuration-lower";
    };
  }
