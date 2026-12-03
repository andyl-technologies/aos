##! aos-nix-store-provider - package-owned local Nix database handler
{
  lib,
  buildPackages,
  mkAosBazelFirstPartyPackage,
  coreutils,
  grep,
  nix,
  service-management,
  aos-filesystem-provider,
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
    pname = "aos-nix-store-provider";
    packageName = "aos-activation-nix-store";
    inherit version;
    packageLabel = "//crates/activation/aos-activation-nix-store:package";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-nix-store-provider";
      entryPoint = "bin/aos-nix-store-provider";
    };

    buildDeps = [buildPackages.patchelf];
    runtimeDeps = [coreutils grep nix];
    module = ./_aos-nix-store-provider;
    moduleDeps = [service-management aos-filesystem-provider];

    postInstall = ''
      mkdir -p "$out/libexec"
      ln -s ${nix}/bin/nix-store "$out/libexec/nix-store"
      test -x "$out/bin/aos-nix-store-provider"
      if ${buildPackages.patchelf}/bin/patchelf --print-interpreter "$out/bin/aos-nix-store-provider" \
          > "$TMPDIR/aos-nix-store-provider.interpreter" 2>/dev/null; then
        printf 'aos-nix-store-provider unexpectedly has ELF interpreter: '
        cat "$TMPDIR/aos-nix-store-provider.interpreter"
        exit 1
      fi
    '';

    meta = {
      mainProgram = "aos-nix-store-provider";
      description = "AOS package-owned local Nix store database provider";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
    };
  }
