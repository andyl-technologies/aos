##! aos-ability-crucible - optional baseline Crucible guest adapter for native abilities
{
  service-management,
  aos-filesystem-provider,
  lib,
  stdenv,
  mkAosBazelFirstPartyPackage,
  patchelf,
  buildPackages,
}: let
  version = "0.1.0";
  buildPatchelf =
    if stdenv.isCross
    then buildPackages.patchelf
    else patchelf;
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
    pname = "aos-ability-crucible";
    inherit version;
    packageLabel = "//crates/activation/aos-activation-crucible:package";
    packageName = "aos-activation-crucible";
    smokeTest = lib.qualification.providerExecutableProbe {
      name = "aos-ability-crucible";
      entryPoint = "bin/aos-ability-crucible";
    };
    module = ./_aos-ability-crucible;
    moduleDeps = [service-management aos-filesystem-provider];

    buildDeps = [buildPatchelf];
    runtimeDeps = [];

    postInstall = ''
      test -x "$out/bin/aos-ability-crucible"
      if patchelf --print-interpreter "$out/bin/aos-ability-crucible" \
          > "$TMPDIR/aos-ability-crucible.interpreter" 2>/dev/null; then
        printf 'aos-ability-crucible unexpectedly has ELF interpreter: '
        cat "$TMPDIR/aos-ability-crucible.interpreter"
        exit 1
      fi
    '';

    meta = {
      description = "Optional AOS ability adapter for generic Crucible guest markers";
      homepage = "https://github.com/andyl/andyl-os";
      license = "Apache-2.0";
      mainProgram = "aos-ability-crucible";
    };
  }
