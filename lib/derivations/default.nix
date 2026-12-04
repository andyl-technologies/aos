##! lib/derivations/default.nix — Clean derivation builder composition.
##!
##! Composes default phases, mkDerivation, mkShell, and fixed-output fetchers
##! from focused submodules while preserving the public `lib/derivations.nix`
##! interface.
{
  system,
  bash ? null,
}: let
  defaultSystem = system;

  # When an AOS-built bash is available, use it as the builder for all
  # derivations (FODs, mkDerivation default, mkShell). Falls back to
  # /bin/sh for early bootstrap stages where bash hasn't been built yet.
  builderPath =
    if bash != null
    then "${bash}/bin/bash"
    else "/bin/sh";

  inherit (import ../trivial.nix) throwIfNot isDerivation;
  inherit (import ../strings.nix) escapeShellArg;
  inherit
    (import ../platform.nix)
    satisfies
    canRun
    mkPlatform
    platformIsCompatible
    constraintsCompatible
    ;
  hardening = import ../hardening.nix;
  artifactLib = import ../packages/artifacts.nix {};
  packagePlatform = import ../package-platform.nix {
    lists = import ../lists.nix;
    platform = import ../platform.nix;
  };

  unique = values:
    builtins.foldl' (
      accumulated: value:
        if builtins.elem value accumulated
        then accumulated
        else accumulated ++ [value]
    ) []
    values;

  # Attach evaluation-only fixed-output identity without changing the
  # derivation's builder environment or store identity.
  annotateFixedOutput = drv: contract:
    drv
    // {
      passthru =
        (drv.passthru or {})
        // {
          aos =
            ((drv.passthru or {}).aos or {})
            // {
              fixedOutput =
                contract
                // {
                  schema = "aos.fixed-output/v1";
                  outputDerivation = contract.outputDerivation or drv.drvPath;
                };
            };
        };
    };

  makePath = deps:
    builtins.concatStringsSep ":" (
      builtins.concatLists (
        builtins.map (
          d: let
            p = builtins.toString d;
          in [
            "${p}/bin"
            "${p}/sbin"
          ]
        )
        deps
      )
    );

  makeLibPath = deps:
    builtins.concatStringsSep ":" (builtins.map (d: "${builtins.toString d}/lib") deps);

  makeIncPath = deps:
    builtins.concatStringsSep ":" (builtins.map (d: "${builtins.toString d}/include") deps);

  makeRpathFlags = deps:
    builtins.concatStringsSep " " (
      builtins.map (
        d: "-Wl,-rpath,${builtins.toString d}/lib -Wl,-rpath-link,${builtins.toString d}/lib"
      )
      deps
    );

  phaseLib = import ./phases.nix;

  derivationLib = import ./mk-derivation.nix {
    inherit
      defaultSystem
      builderPath
      throwIfNot
      isDerivation
      escapeShellArg
      satisfies
      canRun
      mkPlatform
      platformIsCompatible
      constraintsCompatible
      hardening
      artifactLib
      packagePlatform
      unique
      makePath
      makeLibPath
      makeIncPath
      makeRpathFlags
      phaseLib
      ;
  };

  mkShell = import ./mk-shell.nix {
    inherit defaultSystem builderPath makePath makeIncPath makeLibPath;
  };

  urlGitFetchers = import ./fetch-url-git.nix {
    inherit defaultSystem builderPath escapeShellArg annotateFixedOutput;
  };

  cargoFetchers = import ./fetch-cargo.nix {
    inherit defaultSystem builderPath annotateFixedOutput;
  };

  fetchGoModules = import ./fetch-go.nix {
    inherit defaultSystem builderPath annotateFixedOutput;
  };

  fetchNpmDeps = import ./fetch-npm.nix {
    inherit defaultSystem builderPath annotateFixedOutput;
  };

  fetchBazelDeps = import ./fetch-bazel.nix {
    inherit defaultSystem builderPath annotateFixedOutput;
  };
in {
  inherit
    (derivationLib)
    mkDerivation
    getOutput
    getBin
    getDev
    getExe
    getExe'
    ;
  inherit mkShell fetchGoModules fetchNpmDeps fetchBazelDeps;
  inherit (urlGitFetchers) fetchurl fetchgit fakeHash;
  inherit (cargoFetchers) fetchCargoDeps fetchCargoVendor;
  inherit
    (phaseLib)
    replacePhase
    addPhaseAfter
    addPhaseBefore
    removePhase
    defaultPhases
    phases
    ;
}
