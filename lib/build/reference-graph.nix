##! lib/build/reference-graph.nix -- realized closure inventory primitive.
##!
##! Produces the authoritative realized reference-graph delta for `rootPaths`
##! minus `subtractPaths`.  Both the legacy Nix database registration builder
##! and OCI layer builders consume this one representation, so build-only inputs
##! and scrubbed output references cannot be mistaken for runtime closure facts.
{
  lib,
  mkDerivation,
  coreutils,
  jq,
}: {
  rootPaths,
  subtractPaths ? [],
  pname ? "aos-reference-graph",
}: let
  roots = map builtins.toString rootPaths;
  subtract = map builtins.toString subtractPaths;
  validStorePath = path: builtins.match "^/nix/store/[0-9a-z]{32}-[^/]+$" path != null;
  validated =
    if !builtins.isList rootPaths || !builtins.isList subtractPaths
    then throw "reference-graph: rootPaths and subtractPaths must be lists"
    else if !lib.all validStorePath (roots ++ subtract)
    then throw "reference-graph: every root must be a canonical /nix/store path"
    else if builtins.length roots != builtins.length (lib.unique roots)
    then throw "reference-graph: duplicate rootPaths entry"
    else if builtins.length subtract != builtins.length (lib.unique subtract)
    then throw "reference-graph: duplicate subtractPaths entry"
    else true;
in
  builtins.deepSeq validated (mkDerivation {
    inherit pname;
    version = "1";
    src = null;
    buildDeps = [coreutils jq];

    outputChecks.out = {};
    exportReferencesGraph = {
      roots = rootPaths;
      subtract = subtractPaths;
    };

    dontStrip = true;
    dontNukeRefs = true;

    REQUESTED_ROOTS_JSON = builtins.toJSON roots;
    REQUESTED_SUBTRACT_ROOTS_JSON = builtins.toJSON subtract;

    phases = [
      {
        name = "build";
        script = builtins.readFile ./_reference-graph.sh;
      }
    ];

    passthru = {
      inherit roots subtract;
      referenceGraph = true;
    };

    meta.description = "Structured realized Nix reference graph and registration stream";
  })
