# tests/vm/apm/_system-fixtures.nix — Mock toplevels, registries, and preambles
# shared by the APM system update lifecycle VM tests.
{
  apm,
  pkgs,
}: let
  fixtures = import ./fixtures.nix {
    pkgs = pkgs;
    aosPkg = apm;
  };
  inherit (fixtures) nixRuntimeDeps;

  toplevels = import ./_system-fixtures-toplevels.nix {inherit pkgs;};
  inherit (toplevels) toplevelV1 toplevelV2 toplevelV3;

  registries = import ./_system-fixtures-registries.nix {
    inherit pkgs toplevelV1 toplevelV2 toplevelV3;
  };

  testDeps =
    [
      apm
      pkgs.coreutils
      pkgs.jq
      pkgs.grep
      pkgs.git
    ]
    ++ nixRuntimeDeps;

  systemInstallWorkflowDeps =
    fixtures.commonDeps
    ++ nixRuntimeDeps
    ++ [
      pkgs.findutils
      pkgs.iproute2
      pkgs.jq
      pkgs.python3
      pkgs.zstd
      toplevelV1
    ];

  # Preamble for headless system tests.
  # These tests use rootfsDeps mode, where the test script is PID 1 and the
  # stage-2 aos-nix-db.service never runs. The headless rootfs still ships
  # /usr/lib/aos/nix-registration, so load that stream explicitly after setting up Nix's
  # runtime library path.
  nixLibPath = builtins.concatStringsSep ":" (map (p: "${p}/lib") [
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
  ]);

  mkSystemPreamble = {
    registryPath,
    stateJson ? null,
  }: ''
    export HOME=/tmp/home
    export LD_LIBRARY_PATH="${nixLibPath}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    mkdir -p $HOME/.config/apm/registries.d
    mkdir -p $HOME/.local/share/apm/registries
    mkdir -p $HOME/.local/share/apm/remote
    mkdir -p $HOME/.cache/apm
    mkdir -p /var/lib/profiles/system
    mkdir -p /var/lib/apm/remote
    mkdir -p /var/lib/apm/registries
    mkdir -p /etc/apm/registries.d

    cp -r ${registryPath} /var/lib/apm/registries/test
    chmod -R u+w /var/lib/apm/registries/test

    cat > /etc/apm/registries.d/test.toml << 'CFGEOF'
    [registry]
    name = "test"
    url = "file:///var/lib/apm/registries/test"
    priority = 500
    enabled = true

    [registry.signing]
    required = false
    CFGEOF

    ln -sfn /var/lib/apm/registries/test /var/lib/apm/remote/test
    ln -sfn /var/lib/apm/registries/test $HOME/.local/share/apm/remote/test

    ${
      if stateJson != null
      then ''
        cp ${builtins.toFile "state.json" (builtins.unsafeDiscardStringContext stateJson)} /var/lib/profiles/system/state.json
      ''
      else ""
    }

    # Headless rootfsDeps tests do not boot stage-2 systemd, so seed the
    # Nix DB from the same registration stream full images load at boot.
    export NIX_REMOTE=""
    nix-store --init || true
    nix-store --load-db < /usr/lib/aos/nix-registration
    mkdir -p /var/lib/profiles /nix/var/nix/gcroots/aos-profiles
    if ! ${pkgs.util-linux}/bin/mountpoint -q /nix/var/nix/gcroots/aos-profiles; then
      ${pkgs.util-linux}/bin/mount --bind \
        /var/lib/profiles /nix/var/nix/gcroots/aos-profiles
    fi
  '';

  setupRealSystemInstallWorkflow =
    ''
      ${fixtures.setupPreamble}
      NIX_LIB_PATH="${nixLibPath}"
      UTIL_LINUX_PKG="${pkgs.util-linux}"
      IPROUTE2_PKG="${pkgs.iproute2}"
      TOPLEVEL_STORE="${toplevelV1}"
    ''
    + builtins.readFile ./_system-install-workflow.sh;
in {
  inherit
    testDeps
    systemInstallWorkflowDeps
    toplevelV1
    toplevelV2
    toplevelV3
    mkSystemPreamble
    setupRealSystemInstallWorkflow
    ;
  inherit
    (registries)
    registryV1
    registryV2
    registryV3
    registryWithPkgX
    stateV1
    stateV1V2
    stateV1V2V3
    stateV1File
    stateV1V2File
    stateV1V2V3File
    ;
}
