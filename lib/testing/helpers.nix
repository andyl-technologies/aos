##! lib/testing/helpers.nix — Shared evaluation-assertion and marker-check helpers.
let
  ## Assert recursively that every leaf in a nested attrset/list check value is `true`.
  verifyAll = prefix: path: value:
    if builtins.isAttrs value
    then builtins.all (name: verifyAll prefix (path ++ [name]) value.${name}) (builtins.attrNames value)
    else if builtins.isList value
    then builtins.all (item: verifyAll prefix path item) value
    else if value == true
    then true
    else throw "${prefix}: ${builtins.concatStringsSep "." path}";

  ## Return `true` iff forcing `value` recursively throws an evaluation error.
  rejects = value: !(builtins.tryEval (builtins.deepSeq value true)).success;

  ## Build a lightweight marker derivation that runs optional check commands
  ## and writes `PASS` to `$out/result`.
  mkPassCheck = pkgs: {
    pname,
    version ? "0",
    buildDeps ? [],
    runtimeDeps ? [],
    extraCheck ? "",
    postPass ? "",
  }:
    pkgs.mkDerivation (
      {
        inherit pname version;
        src = null;
        phases = [
          {
            name = "check";
            script =
              (
                if extraCheck != ""
                then "${extraCheck}\n"
                else ""
              )
              + ''
                mkdir -p "$out"
                echo PASS > "$out/result"
              ''
              + (
                if postPass != ""
                then "${postPass}\n"
                else ""
              );
          }
        ];
      }
      // (
        if buildDeps != []
        then {inherit buildDeps;}
        else {}
      )
      // (
        if runtimeDeps != []
        then {inherit runtimeDeps;}
        else {}
      )
    );
in {
  inherit verifyAll rejects mkPassCheck;
}
