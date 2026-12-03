##! Shared source and Cargo vendor inputs for accache.
##!
##! Kept separate from `pkgs/tools/accache.nix` so Bazel workspace repository
##! assembly (`@accache_crates`) can consume `cargoDeps` without depending on
##! the `pkgs.accache` derivation itself.
{
  lib,
  fetchCargoDeps,
}: let
  src = builtins.path {
    path = ../../crates/accache;
    name = "accache-source";
    # Integration fixtures and documentation are consumed outside the crate
    # build. Edits there should not rebuild the compiler wrapper itself.
    filter = path: type:
      !(builtins.elem (baseNameOf path) ["target" "__pycache__" "README.md" "UPSTREAM.md"])
      && !(lib.hasPrefix (toString ../../crates/accache/accache + "/tests/") path);
  };
  cargoDeps = fetchCargoDeps {
    inherit src;
    hash = "sha256-Z6Aeg4JVtgcBX2pC3vGMYMYn6OJA8irBBpRz/isDFuQ=";
  };
in {
  inherit src cargoDeps;
}
