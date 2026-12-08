##! Qualification entry points for the first-party Bazel workspace foundation.
{
  pkgs,
  crossAarch64Pkgs ? null,
  sharedBazelCacheDir ? null,
}: let
  workspaces = import ./_bazel-workspaces.nix {inherit pkgs;};
  rustSuites = import ./_bazel-rust-suites.nix {inherit pkgs workspaces;};
  crucibleSuites = import ./_bazel-crucible.nix {
    inherit pkgs;
    inherit (workspaces) crucibleWorkspace;
  };
  crossAndDev = import ./_bazel-cross-and-dev.nix {
    inherit pkgs workspaces crossAarch64Pkgs;
    inherit (crucibleSuites) crucible-guest-package;
  };
  reapiAndCache = import ./_bazel-reapi-and-cache.nix {
    inherit pkgs workspaces;
    inherit (rustSuites) rust-tests boot-identity-package;
  };
  suites =
    {
      toolchains = pkgs.aosBazelToolchains;
      crates = pkgs.aosBazelCrates;
    }
    // rustSuites
    // crucibleSuites
    // crossAndDev
    // reapiAndCache;
in
  suites
  // {
    all =
      pkgs.runCommand "aos-bazel-checks" {
        buildDeps = [
          suites.runtime
          suites.unit
          suites.disk-cache
          suites.workspace-rust
          suites.formats-and-boot
          suites.cli-and-native
          suites.activation-and-accache
          suites.hub-and-web
          suites.crucible
          suites.terrane
          suites.cross-static-ebpf
          suites.dev-parity
          suites.local-reapi
          suites.policy
        ];
      } ''
        mkdir -p "$out"
        printf 'PASS\n' > "$out/result"
      '';
  }
  // pkgs.lib.optionalAttrs (sharedBazelCacheDir != null) {
    cache = import ./_bazel-cache.nix {
      inherit pkgs;
      inherit (workspaces) workspace;
    };
  }
