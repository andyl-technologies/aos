# tests/vm/apm/image.nix - Image download VM tests
#
# Exercises the image maintainer and consumer workflow end to end:
#   * create a registry with apr
#   * publish a real sysroot store path with real image store paths
#   * generate a real static Nix cache
#   * sync the registry for user and system apm scopes
#   * delete the local image store path
#   * download, verify, import, and copy the image via apm image download
{
  testing,
  apm,
  pkgs,
}: let
  fixtures = import ./fixtures.nix {
    pkgs = pkgs;
    aosPkg = apm;
  };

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

  setupNixEnv = ''
    export NIX_REMOTE=""
    export NIX_CONF_DIR=/tmp/nix-conf
    export LD_LIBRARY_PATH="${nixLibPath}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    mkdir -p "$NIX_CONF_DIR" /nix/var/nix/db /nix/var/nix/gcroots
    cat > "$NIX_CONF_DIR/nix.conf" << 'NIXCONF'
    experimental-features = nix-command
    sandbox = false
    NIXCONF
    nix-store --init || true
    nix-store --load-db < /usr/lib/aos/nix-registration
  '';

  serverToplevel = pkgs.mkDerivation {
    pname = "apm-vm-server-toplevel";
    version = "2026.03";
    src = null;
    buildDeps = [pkgs.coreutils];
    phases = [
      {
        name = "build";
        script = ''
          mkdir -p "$out/etc"
          printf 'NAME=AOS VM image test\nVERSION=2026.03\n' > "$out/etc/aos-release"
        '';
      }
    ];
  };

  imageFixtures = import ./image-fixtures.nix {inherit pkgs;};
  inherit
    (imageFixtures)
    imageQcow2
    imageQcow2Disk
    imageQcow2Info
    imageRaw
    imageRawDisk
    imageRawInfo
    ;

  imageWorkflowDeps =
    fixtures.commonDeps
    ++ nixRuntimeDeps
    ++ [
      pkgs.findutils
      pkgs.iproute2
      pkgs.python3
      pkgs.zstd
      serverToplevel
      imageRaw
      imageRawDisk
      imageRawInfo
      imageQcow2
      imageQcow2Disk
      imageQcow2Info
    ];

  imageBody =
    builtins.readFile ./_image/_setup.bash
    + "\n"
    + builtins.readFile ./_image/_pull-and-list.bash;

  mkImageTest = {
    name,
    entrypoint,
  }:
    testing.mkVMTest {
      inherit name;
      rootfsDeps = imageWorkflowDeps;
      memory = 1024;
      testScript =
        ''
          ${fixtures.setupPreamble}
          ${setupNixEnv}
          IP="${pkgs.iproute2}/sbin/ip"
          IMAGE_RAW_STORE="${imageRaw}"
          IMAGE_QCOW2_STORE="${imageQcow2}"
          IMAGE_RAW_DISK_STORE="${imageRawDisk}"
          IMAGE_RAW_INFO_STORE="${imageRawInfo}"
          IMAGE_QCOW2_DISK_STORE="${imageQcow2Disk}"
          IMAGE_QCOW2_INFO_STORE="${imageQcow2Info}"
          SERVER_STORE="${serverToplevel}"
        ''
        + imageBody
        + "\n${entrypoint}\n";
    };
in {
  image-pull-raw = mkImageTest {
    name = "apm-image-pull-raw";
    entrypoint = "run_image_pull_raw";
  };

  image-pull-qcow2 = mkImageTest {
    name = "apm-image-pull-qcow2";
    entrypoint = "run_image_pull_qcow2";
  };

  image-list = mkImageTest {
    name = "apm-image-list";
    entrypoint = "run_image_list";
  };
}
