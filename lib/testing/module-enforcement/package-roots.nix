# lib/testing/module-enforcement/package-roots.nix — Authenticated package import-root confinement checks.
{lib}: let
  # --- Authenticated package import roots -----------------------------
  authenticatedFixtureRecord = {
    name,
    source,
    dependencies ? {},
  }: let
    configRoot = builtins.path {
      path = source;
      name = "${name}-module";
    };
    artifact = artifactName: path: {
      name = artifactName;
      version = "1";
      inherit path;
      outputs.out = path;
      mainProgram = null;
    };
  in {
    inherit name configRoot;
    version = "1";
    module = "${configRoot}/module.nix";
    artifacts = {
      package = artifact name "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-${name}";
      dependencies = builtins.mapAttrs artifact dependencies;
    };
  };

  confinedPackageImport =
    (lib.evalModules {
      modules = [];
      packageModules = [
        (authenticatedFixtureRecord {
          name = "import-fixture";
          source = ../fixtures/package-import-confined;
        })
      ];
      lib = lib;
    })
    .config
    .importConfinement
    .value
    == "confined";
  evaluatedPackageImportAccepted =
    (builtins.tryEval (builtins.deepSeq (
        (lib.evalModules {
          modules = [];
          packageModules = [
            (authenticatedFixtureRecord {
              name = "import-fixture";
              source = ../fixtures/package-import-evaluated;
            })
          ];
          lib = lib;
        })
        .config
        .importConfinement
        .value
      )
      true))
    .success;
  lexicalStringPackageImportRejected =
    !(builtins.tryEval (builtins.deepSeq (
        (lib.evalModules {
          modules = [];
          packageModules = [
            (authenticatedFixtureRecord {
              name = "import-fixture";
              source = ../fixtures/package-import-string-escape;
            })
          ];
          lib = lib;
        })
        .config
        .importConfinement
        .value
      )
      true))
    .success;
  unlistedPackageOutputRejected =
    !(
      (lib.evalModules {
        modules = [];
        packageModules = [
          (authenticatedFixtureRecord {
            name = "output-fixture";
            source = ../fixtures/package-output-unlisted;
            dependencies.allowed = "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-allowed";
          })
        ];
        lib = lib;
      })
      .config
      .outputConfinement
      .hasForbidden
    );
in [
  {
    ok = confinedPackageImport && evaluatedPackageImportAccepted && lexicalStringPackageImportRejected;
    message = "authenticated package import-root confinement";
  }
  {
    ok = unlistedPackageOutputRejected;
    message = "authenticated package output-map confinement";
  }
]
