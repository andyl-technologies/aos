# tests/vm/apm/fixtures.nix — Test fixtures for APM/APR VM tests
#
# Provides shell preambles and helpers used by the registry, tracking, and
# package test suites.  Everything runs in a headless Firecracker microVM
# where the test script IS init (PID 1).
#
# Key conventions:
#   - HOME=/tmp so apm/apr discover ~/.local/share/apm/ at /tmp/.local/share/apm/
#   - git is available via rootfsDeps
#   - /nix/store paths for the "aos" tool are used directly
#   - Registry operations are purely local (git init, no network)
{
  pkgs,
  aosPkg,
}: let
  gitPkg = pkgs.git;
  grepPkg = pkgs.grep;
in rec {
  # Packages needed in the VM rootfs for all APM tests
  commonDeps = [
    aosPkg
    gitPkg
    grepPkg
    pkgs.coreutils
    pkgs.openssh
  ];

  # Shared Nix CLI runtime libraries required inside headless Firecracker VMs.
  nixRuntimeDeps = [
    pkgs.nix
    pkgs.brotli
    pkgs.curl
    pkgs.openssl
    pkgs.sqlite
    pkgs.boost
    pkgs.editline
    pkgs.libsodium
    pkgs.libarchive
    pkgs.gc
    pkgs.lowdown
    pkgs.bzip2
    pkgs.zlib
  ];

  nixLibPath = builtins.concatStringsSep ":" (map (pkg: "${pkg}/lib") nixRuntimeDeps);

  # Initializes an isolated local Nix store backed by the VM rootfs registration DB.
  mkSetupNixEnv = {
    extraNixConf ? "",
    loadRegistration ? true,
  }: ''
    export NIX_REMOTE=""
    export NIX_CONF_DIR=/tmp/nix-conf
    export LD_LIBRARY_PATH="${nixLibPath}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    mkdir -p "$NIX_CONF_DIR" /nix/var/nix/db /nix/var/nix/gcroots
    cat > "$NIX_CONF_DIR/nix.conf" << 'NIXCONF'
    experimental-features = nix-command
    sandbox = false
    ${extraNixConf}NIXCONF
    nix-store --init || true
    ${
      if loadRegistration
      then "nix-store --load-db < /usr/lib/aos/nix-registration"
      else ""
    }
  '';

  setupNixEnv = mkSetupNixEnv {};

  # Initializes an alternate-root Nix state directory while removing /nix/var/nix.
  mkSetupAltNixEnv = {
    aosRoot ? "/tmp/aos-alt-root",
    storeDir ? "/nix/store",
    stateDir ? "/tmp/apm-alt-nix-state/var/nix",
    loadRegistration ? true,
  }: ''
    export AOS_ROOT=${aosRoot}
    export AOS_NIX_STORE_DIR=${storeDir}
    export AOS_NIX_STATE_DIR=${stateDir}
    export NIX_REMOTE=""
    export NIX_CONF_DIR=/tmp/nix-conf
    export LD_LIBRARY_PATH="${nixLibPath}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    rm -rf /nix/var/nix
    mkdir -p "$NIX_CONF_DIR" "$AOS_NIX_STORE_DIR" "$AOS_NIX_STATE_DIR/db" "$AOS_NIX_STATE_DIR/gcroots"
    cat > "$NIX_CONF_DIR/nix.conf" << 'NIXCONF'
    experimental-features = nix-command
    sandbox = false
    substituters =
    NIXCONF
    NIX_STORE_DIR="$AOS_NIX_STORE_DIR" NIX_STATE_DIR="$AOS_NIX_STATE_DIR" \
      nix-store --init || true
    ${
      if loadRegistration
      then ''
        NIX_STORE_DIR="$AOS_NIX_STORE_DIR" NIX_STATE_DIR="$AOS_NIX_STATE_DIR" \
          nix-store --load-db < /usr/lib/aos/nix-registration
      ''
      else ""
    }
  '';

  # Builds a minimal executable fixture package for APM/APR VM lifecycle tests.
  mkDummyPkg = {
    pname,
    version ? "1.0.0",
    program ? pname,
    body ? null,
    shebang ? "#!${pkgs.bash}/bin/bash",
    runtimeDeps ? [],
    extraScript ? "",
    extraAttrs ? {},
  }: let
    scriptBody =
      if body != null
      then body
      else "printf '${pname} ${version}\\n'";
  in
    pkgs.mkDerivation ({
        inherit pname version runtimeDeps;
        src = null;
        buildDeps = [
          pkgs.coreutils
          pkgs.bash
        ];
        phases = [
          {
            name = "build";
            script = ''
              mkdir -p "$out/bin"
              printf '%s\n' \
                '${shebang}' \
                ${pkgs.lib.escapeShellArg scriptBody} \
                > "$out/bin/${program}"
              chmod +x "$out/bin/${program}"
              ${extraScript}
            '';
          }
        ];
      }
      // extraAttrs);

  # Shell preamble that sets up the test environment.
  # Creates a local git registry, configures apm to use it, and
  # provides helper functions for the test scripts.
  setupPreamble =
    ''
      # APR/APM binary paths
      APR="${aosPkg}/bin/apr"
      APM="${aosPkg}/bin/apm"
    ''
    + "\n"
    + builtins.readFile ./_fixtures.bash
    + "\n"
    + builtins.readFile ./_common.bash;

  # Create a bare git repo at a given path to act as a "remote" registry.
  # This is used by apr add (clone) tests.
  mkRemoteRegistry = ''
        create_remote_registry() {
          local path="$1"
          mkdir -p "$path"
          cd "$path"
          git init --bare --object-format=sha256
          cd /tmp

          # Clone, add structure, push
          git clone "$path" /tmp/remote-setup
          cd /tmp/remote-setup
          mkdir -p packages
          cat > registry.toml << 'REGEOF'
    [registry]
    name = "remote-test"
    description = "Test remote registry"
    REGEOF
          git add -A
          git commit -m "Initialize remote registry"
          git push --set-upstream origin "$(git branch --show-current)"
          cd /tmp
          rm -rf /tmp/remote-setup
        }
  '';
}
