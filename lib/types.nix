##! lib/types.nix — Module option type definitions
##!
##! Each type is an attribute set with:
##!
##!     name        :: string         — human-readable type name
##!     description :: string         — longer description for docs
##!     check       :: a -> bool      — predicate testing if a value has this type
##!     merge       :: loc -> [def] -> a  — combine multiple option definitions
##!
##! Where:
##!
##!     loc  = [string]    — option path for error messages (e.g. ["services" "ssh" "port"])
##!     def  = { file :: string; value :: a; }  — a single definition with its source file
##!
##! Parameterized types (listOf, attrsOf, etc.) are functions returning a type.
##! Implementations are organized under `lib/types/`:
##!
##!     _merge.nix      — property peeling, merge helpers, and combinators
##!     primitives.nix  — scalar, string, path, enum, and opaque types
##!     collections.nix — lists, attribute sets, unions, nullables, and JSON
##!     modules.nix     — submodules, deferred modules, and deferred effect outputs
##!
##! `evalSubmodule` is an optional callback supplied by `lib/default.nix`. When
##! present, `submodule`'s merge function delegates to it so that nested
##! modules are evaluated with full nixpkgs semantics (defaults fire,
##! `mkIf`/`mkMerge`/`mkDefault` inside submodules take effect, per-option
##! type checking runs). When `null` (only during bootstrap, before the
##! modules engine is available), submodules fall back to a permissive deep
##! merge that preserves the definitions but skips option processing.
{
  evalSubmodule ? null,
  projectOptionType ? type: type._aosDocType,
}: let
  merge = import ./types/_merge.nix;
  primitives = import ./types/primitives.nix {inherit merge;};
  modules = import ./types/modules.nix {inherit merge evalSubmodule projectOptionType;};
  collections = import ./types/collections.nix {inherit merge modules;};
in
  {
    inherit (merge) mkOptionType refined mergeEqualOption addCheck uniq;
  }
  // primitives
  // collections
  // modules
