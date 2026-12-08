##! lib/derivations/mk-shell.nix — Development shell derivation builder.
{
  defaultSystem,
  builderPath,
  makePath,
  makeIncPath,
  makeLibPath,
}: let
  # ---------------------------------------------------------------------------
  # mkShell
  # ---------------------------------------------------------------------------
  # mkShell { buildDeps; runtimeDeps; shellHook; ... }
  #
  # Creates a development shell environment. Not meant to produce an installable
  # package; just sets up the environment for interactive development.
  mkShell = args @ {
    buildDeps ? [],
    runtimeDeps ? [],
    shellHook ? "",
    name ? "aos-dev-shell",
    system ? defaultSystem,
    shell ? builderPath,
    ...
  }: let
    allDeps = buildDeps ++ runtimeDeps;
    extraArgs = builtins.removeAttrs args [
      "buildDeps"
      "runtimeDeps"
      "shellHook"
      "name"
      "system"
      "shell"
    ];
  in
    builtins.derivation (
      {
        inherit name system;
        # `nix develop` writes the captured environment to every listed
        # output; without an explicit list it writes none and fails.
        outputs = ["out"];
        builder = shell;
        args = [
          "-c"
          ''
            echo "This derivation is a shell environment and is not meant to be built."
            echo "Use 'nix-shell' or 'nix develop' to enter this environment."
            exit 1
          ''
        ];

        # Environment setup
        PATH = makePath allDeps;
        C_INCLUDE_PATH = makeIncPath runtimeDeps;
        LIBRARY_PATH = makeLibPath runtimeDeps;
        inherit shellHook;

        # Mark as a shell environment
        _isShell = true;

        buildInputs = builtins.map builtins.toString runtimeDeps;
        nativeBuildInputs = builtins.map builtins.toString buildDeps;
      }
      // extraArgs
    )
    // {
      # For nix-shell compatibility, expose the input derivation
      inherit buildDeps runtimeDeps shellHook;
    };
in
  mkShell
