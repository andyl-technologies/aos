# lib/testing/module-enforcement/extensible.nix — Extensible surface and diagnostics checks.
{lib}: let
  # --- Extensible option surface -----------------------------------
  #
  # An owner marks the curated extension points `extensible = true` and
  # leaves `enable` / globals owner-only (the default). The marker is a pure
  # declaration field — it must not perturb the merged value — and is
  # surfaced via `result._optionDecls` / `lib.extensibleSurface`.
  f3bEval = lib.evalModules {
    modules = [
      ({lib, ...}: {
        options.nginx.enable = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Whether to enable nginx.";
          example = true;
        };
        options.nginx.virtualHosts = lib.mkOption {
          type = lib.types.attrsOf (lib.types.submodule {
            options.root = lib.mkOption {
              type = lib.types.str;
              default = "/";
            };
          });
          default = {};
          extensible = true;
        };
      })
      {config.nginx.enable = true;}
    ];
    lib = lib;
  };
  f3bSurfacePaths = builtins.map (d: d.pathStr) (lib.extensibleSurface f3bEval);
  # exactly the marked extension point is extensible
  f3bSurfaceIsVirtualHosts = f3bSurfacePaths == ["nginx.virtualHosts"];
  # the marker did not change the merged value
  f3bValueUnperturbed = f3bEval.config.nginx.enable == true;
  f3bBoolTypeSig =
    (builtins.head (builtins.filter (d: d.pathStr == "nginx.enable") f3bEval._optionDecls)).typeSig;
  f3bEnableDocumentation =
    builtins.head (builtins.filter (d: d.pathStr == "nginx.enable") f3bEval._optionDecls);
  f3bDocumentationIsStructured =
    f3bEnableDocumentation.type
    == {kind = "bool";}
    && f3bEnableDocumentation.description == "Whether to enable nginx."
    && f3bEnableDocumentation.default
    == {
      kind = "literal";
      value = false;
    }
    && f3bEnableDocumentation.example
    == {
      kind = "literal";
      value = true;
    }
    && f3bEnableDocumentation.visibility == "public"
    && !f3bEnableDocumentation.readOnly
    && !f3bEnableDocumentation.extensible;

  packageDiagnosticsEval = lib.evalModules {
    modules = [
      ({lib, ...}: {
        options.assertions = lib.mkOption {
          type = lib.types.listOf lib.types.attrs;
          default = [];
        };
        options.warnings = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [];
        };
      })
    ];
    packageModules = [
      {
        name = "diagnostic-fixture";
        module.config = {
          assertions = [
            {
              assertion = true;
              message = "package assertion";
            }
          ];
          warnings = ["package warning"];
        };
      }
    ];
    lib = lib;
  };
  packageEngineDiagnosticsAccepted =
    builtins.length packageDiagnosticsEval.config.assertions
    == 1
    && packageDiagnosticsEval.config.warnings == ["package warning"];
in [
  {
    ok = f3bSurfaceIsVirtualHosts && f3bValueUnperturbed && f3bBoolTypeSig == "boolean" && f3bDocumentationIsStructured;
    message = "extensible typed documentation surface";
  }
  {
    ok = packageEngineDiagnosticsAccepted;
    message = "package module engine diagnostics";
  }
]
