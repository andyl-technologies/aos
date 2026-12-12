##! Behavior of `toolchain-cache-check` against recorded Nix output.
##!
##! A stub replaces `nix`: it records its arguments and replays a dry-run
##! report chosen by `STUB_SCENARIO`. The cases cover a fully substitutable
##! set, a set with local builds, paths Nix cannot realize, a failing Nix
##! command, system selection, a separate store, and the `--max-jobs 0`
##! realization mode.
{pkgs}: let
  # Two trivial derivations stand in for each system's toolchain set; the
  # check embeds only their `.drv` paths.
  fakeToolchain = system: name:
    pkgs.writeTextFile {
      name = "fake-${system}-${name}";
      text = name;
    };
  toolchainSets = {
    x86_64-linux = {
      cc = fakeToolchain "x86_64-linux" "cc";
      go = fakeToolchain "x86_64-linux" "go";
    };
    aarch64-linux = {
      cc = fakeToolchain "aarch64-linux" "cc";
    };
  };

  stubNix = pkgs.writeShellScriptBin "nix" ''
    printf '%s\n' "$*" >> "$STUB_LOG"
    case "$STUB_SCENARIO" in
      substitutable)
        printf '%s\n' \
          'these 2 paths will be fetched (10.0 MiB download, 50.0 MiB unpacked):' \
          '  /nix/store/00000000000000000000000000000000-cc' \
          '  /nix/store/11111111111111111111111111111111-go' >&2
        ;;
      builds)
        printf '%s\n' \
          'these 2 derivations will be built:' \
          '  /nix/store/22222222222222222222222222222222-go.drv' \
          '  /nix/store/33333333333333333333333333333333-cc.drv' \
          'these 1 paths will be fetched (1.0 MiB download, 2.0 MiB unpacked):' \
          '  /nix/store/44444444444444444444444444444444-glibc' >&2
        ;;
      unknown)
        printf '%s\n' \
          "don't know how to build these paths:" \
          '  /nix/store/55555555555555555555555555555555-cc.drv' >&2
        ;;
      fails)
        echo 'error: cannot connect to the daemon' >&2
        exit 1
        ;;
    esac
  '';

  check = import ../../tools/toolchain-cache-check {
    inherit pkgs toolchainSets;
    inherit (pkgs) lib;
    nixExecutable = "${stubNix}/bin/nix";
  };
in
  pkgs.mkDerivation {
    pname = "aos-toolchain-cache-check-test";
    version = "0";
    src = null;
    phases = [
      {
        name = "check";
        script =
          ''
            TOOLCHAIN_CACHE_CHECK=${pkgs.lib.escapeShellArg "${check}/bin/toolchain-cache-check"}
          ''
          + builtins.readFile ./_toolchain-cache-check.sh;
      }
    ];
  }
