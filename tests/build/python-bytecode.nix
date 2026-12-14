##! Keeps ordinary Python imports from mutating immutable-image store contents.
{pkgs}:
pkgs.mkDerivation {
  pname = "python-bytecode-check";
  version = "0";
  src = null;
  outputChecks = {};
  buildDeps = [pkgs.python3 pkgs.nix pkgs.coreutils];
  phases = [
    {
      name = "check";
      script =
        ''
          PYTHON3_PKG="${pkgs.python3}"
          PYTHON3_BIN="${pkgs.python3}/bin/python3"
          CP_BIN="${pkgs.coreutils}/bin/cp"
          CHMOD_BIN="${pkgs.coreutils}/bin/chmod"
          NIX_STORE_BIN="${pkgs.nix}/bin/nix-store"
        ''
        + builtins.readFile ./_python-bytecode.bash;
    }
  ];
}
