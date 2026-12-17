##! Projects conditional role requirements before admitting workload modules.
let
  lib = import ../../lib {system = "x86_64-linux";};
  evaluateApm = configuration:
    (lib.evalModules {
      inherit lib;
      enforceRuntimeDeclarations = false;
      modules = [
        {
          options.aos.boot.stage = lib.mkOption {
            type = lib.types.enum ["host" "initrd"];
            default = "host";
          };
        }
        ../../pkgs/system/_aos-host-policy/package-selection.nix
        ../../pkgs/system/_aos-host-policy/role-server.nix
        ../../pkgs/system/_aos-host-policy/role-edge.nix
        configuration
      ];
    })
    .config
    .aos
    .apm;
  evaluate = configuration: (evaluateApm configuration).desiredPackages;
  rejectsExtraCaches = caches: let
    attempted = builtins.tryEval (builtins.deepSeq (evaluateApm {aos.apm.extraCaches = caches;}).extraCaches true);
  in
    !attempted.success;
  expected = ["openssh" "chrony"];
in {
  disabledRolesDoNotAdmitWorkloads = evaluate {} == [];
  serverRequiresOriginalServices = evaluate {aos.roles.server.enable = true;} == expected;
  edgeRequiresOriginalServices = evaluate {aos.roles.edge.enable = true;} == expected;
  roleRequirementsPreserveOperatorSelection =
    evaluate {
      aos.roles.server.enable = true;
      aos.apm.desiredPackages = ["nginx"];
    }
    == ["nginx"] ++ expected;
  explicitSelectionReplacement =
    evaluate ({lib, ...}: {
      aos.roles.server.enable = true;
      aos.apm.desiredPackages = lib.mkForce ["nginx"];
    })
    == ["nginx"];
  initrdDoesNotSelectHostWorkloads =
    evaluate {
      aos.roles.server.enable = true;
      aos.roles.edge.enable = true;
      aos.boot.stage = "initrd";
    }
    == [];
  extraCachesDefaultEmpty = (evaluateApm {}).extraCaches == [];
  extraCachesPreservePriorityOrder =
    (evaluateApm {
      aos.apm.extraCaches = [
        "http://10.0.0.1:8080/cache"
        "https://mirror.internal.example/aos"
        "http://[::1]:9000/local"
      ];
    })
    .extraCaches
    == [
      "http://10.0.0.1:8080/cache"
      "https://mirror.internal.example/aos"
      "http://[::1]:9000/local"
    ];
  extraCachesRejectNonHttpAndMalformedUrls =
    rejectsExtraCaches ["file:///tmp/cache"]
    && rejectsExtraCaches ["s3://bucket/cache"]
    && rejectsExtraCaches ["https://user:pass@mirror.example/cache"]
    && rejectsExtraCaches ["https://mirror.example/cache#frag"]
    && rejectsExtraCaches ["https://mirror.example/a b"];
}
